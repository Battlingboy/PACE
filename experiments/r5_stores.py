"""In-process six-store evaluation, with separately opened cold queries and verified file residency."""
import argparse
from contextlib import ExitStack, closing
from functools import partial
import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import sqlite3
from statistics import median
import sys
import time
from types import SimpleNamespace

import duckdb
from cptc_transfer import hash_file
from matched_plans import CASES, DuckWitness, SourceOracle, cpu_model_info, readonly, receipt
from physical_scale import advise, residency, thread_masks, topology
from r5_measure import (CACHE_KIB, MODES, absolute_batches, compare, counters_summary, ensure_copy,
                        native_plans, native_query, save, schedule, warm)


CASES_ORDER = ("caml", "ait_rm_full", "ait_fox", "ait_rm", "mta", "ait_fox_full")
SQL = ("separate_1", "inline_1", "separate_4", "inline_4")
PLANS = [p + "_" + m for p in ("P1", "P3") for m in MODES] + list(SQL)
REPS, COLD_REPS = 9, 3
BUDGET = CACHE_KIB * 1024


def sql_call(store, aid):
    return DuckWitness.query(store, aid, "P3"), None


def sql_paths(stores, case, copy_dir):
    # Each pair of read-only pathnames is the same inode. Separate database instances
    # can then keep independent thread pools without altering settings between trials.
    paths = {}
    for layout, suffix in (("separate", "_slm.duckdb"), ("inline", "_inline.duckdb")):
        original = stores/(case + suffix)
        alias = copy_dir/(case + "_" + layout + "_4.duckdb")
        if not alias.exists():
            os.link(original, alias)
        if not os.path.samefile(original, alias):
            raise ValueError(f"Alias is not the input file: {alias.name}")
        paths[layout + "_1"] = original
        paths[layout + "_4"] = alias
    return paths


def sql_settings(db, expected):
    db.execute("SET pin_threads='off'")
    db.execute(f"SET memory_limit='{BUDGET}B'")
    threads, mem, pin = db.execute("SELECT current_setting('threads'),current_setting('memory_limit'),"
                                   "current_setting('pin_threads')").fetchone()
    if threads != expected or mem != "64.0 MiB" or str(pin).lower() != "off":
        raise ValueError(f"Unexpected SQL limits: {threads}, {mem}, {pin}")
    return {"threads": threads, "memory": mem, "pin_threads": pin}


def constrain_background(cpus):
    # Imports and SQL libraries may start threads with custom affinity or inherit the
    # driver's temporary one-core mask. All SQL background workers get the four allowed cores.
    tid_main = os.getpid()
    for proc in Path("/proc/self/task").iterdir():
        tid = int(proc.name)
        if tid != tid_main:
            try:
                os.sched_setaffinity(tid, cpus)
            except ProcessLookupError:
                pass
    os.sched_setaffinity(0, cpus[:1])
    return thread_masks(cpus)


def sql_open_warm(stack, paths, precision, cpus, first):
    execute, texts, settings, eqp = {}, {}, {}, {}
    for name, path in paths.items():
        threads = int(name[-1])
        os.sched_setaffinity(0, cpus if threads == 4 else cpus[:1])
        st = DuckWitness(path, precision, 1_000_000, memory_mb=64, threads=threads, inline=name.startswith("inline"))
        stack.callback(st.db.close)
        settings[name] = sql_settings(st.db, threads)
        texts[name] = st.sql_p3
        eqp[name] = st.explain_plan(first, "P3")
        execute[name] = partial(sql_call, st)
    return execute, texts, settings, eqp


def choose_cold(roots, truth, case):
    ranked = sorted(roots, key=lambda i: hashlib.sha256(f"R5-cold-v1/{case}/{i}".encode()).digest())
    positives = [i for i in ranked if truth["P3"][str(i)]["packets"]][:2]
    zeros = [i for i in ranked if not truth["P3"][str(i)]["packets"]][:1]
    return positives + zeros


def cold_trials(store_type, native_path, paths, texts, truth, roots, widths, case, cpus):
    rng = random.Random("r5-file-cold/" + case)
    results = []
    enabled = gc.isenabled()
    try:
        gc.disable()
        for rep in range(COLD_REPS):
            cells = [(aid, plan) for aid in roots for plan in PLANS]
            rng.shuffle(cells)
            for aid, plan in cells:
                path = paths.get(plan, native_path)
                exposure = advise(path)
                proj = "P3" if plan in paths else plan[:2]
                with ExitStack() as stack:
                    os.sched_setaffinity(0, cpus if plan.endswith("_4") else cpus[:1])
                    begin = time.perf_counter_ns()
                    if plan in paths:
                        threads = int(plan[-1])
                        db = duckdb.connect(str(path), read_only=True,
                                            config={"threads": threads, "memory_limit": f"{BUDGET}B"})
                        stack.callback(db.close)
                        sql_settings(db, threads)
                        inline = plan.startswith("inline")
                        db.execute("PREPARE " + ("wp3_inline" if inline else "wp3") + " AS " + texts[plan])
                        call = partial(sql_call, SimpleNamespace(db=db, inline=inline))
                    else:
                        st = stack.enter_context(closing(store_type.open(path, readonly=True, cache_kib=CACHE_KIB, use_native=True)))
                        if not st.native_enabled:
                            raise RuntimeError("C11 kernel unavailable")
                        call = partial(native_query, st, proj, plan[3:], widths)
                    prepare_ns = time.perf_counter_ns() - begin
                    masks = constrain_background(cpus)
                    after_open = residency(path)
                    cpu_start = time.process_time_ns()
                    begin = time.perf_counter_ns()
                    ans, stats = call(aid)
                    service_ns = time.perf_counter_ns() - begin
                    cpu_ns = time.process_time_ns() - cpu_start
                    if receipt(ans, proj) != truth[proj][str(aid)]:
                        raise ValueError(f"Cold receipt mismatch: {case}/{aid}/{plan}/{rep}")
                    if stats is not None and stats.get("native_kernel") != 1:
                        raise ValueError(f"Cold trial used a Python path: {case}/{aid}/{plan}/{rep}")
                    results.append({"round": rep, "root": aid, "plan": plan, **exposure,
                                    "after_open": after_open, "after_query": residency(path),
                                    "open_prepare_ns": prepare_ns, "query_ns": service_ns,
                                    "process_cpu_ns": cpu_ns, "masks": masks})
    finally:
        os.sched_setaffinity(0, cpus[:1])
        if enabled:
            gc.enable()
    return results


def summarize(roots, truth, obs):
    result = {}
    T = obs["times_ns"]
    for tag, group in (("all", roots), ("positive", [i for i in roots if truth["P3"][str(i)]["packets"]])):
        if not group:
            result[tag] = {"n": 0}
            continue
        comparisons = {}
        for proj in ("P1", "P3"):
            for mode in ("run_sweep", "always_time"):
                comparisons[proj + "_" + mode] = compare(T, group, [proj + "_" + mode], proj + "_directory")
        for threads in (1, 4):
            comparisons[f"duck{threads}"] = compare(T, group, [p for p in SQL if p.endswith(str(threads))],
                                                    "P3_directory")
        # Paired best layout for each thread count, selected independently per root/round.
        one = comparisons["duck1"]["comparator_batch_ns"]
        four = comparisons["duck4"]["comparator_batch_ns"]
        result[tag] = {"n": len(group), "comparisons": comparisons,
                       "duck_one_over_four": [a/b for a, b in zip(one, four)],
                       "absolute_batch_ns": absolute_batches(T, group),
                       "absolute_process_cpu_ns": absolute_batches(obs["process_cpu_ns"], group),
                       "counters": counters_summary(obs["logical_counters"], group)}
    return result


def run_case(args, case, record, store_type, cpus):
    roots = record["roots"]
    native_file = args.copy_dir/(case + ".sqlite")
    source = args.revision/CASES[case][0]
    precision = record["uncertainty_us_by_source"]
    build = ensure_copy(args.stores/(case + "_sub16_cov.sqlite"), native_file, args.engine_dir, store_type)
    truth = {"P1": {}, "P3": {}}
    with closing(readonly(source)) as raw:
        oracle = SourceOracle(raw)
        for aid in roots:
            ans = oracle.query(aid, CASES[case][1], 1_000_000)
            for proj in truth:
                truth[proj][str(aid)] = receipt(ans, proj)
        del oracle
    if truth["P3"] != record["receipts"]:
        raise ValueError(f"Matched source manifest changed: {case}")
    paths = sql_paths(args.stores, case, args.copy_dir)
    cold_roots = choose_cold(roots, truth, case)
    scheduled = schedule(roots, PLANS, REPS, "r5-warm-v1/" + case)
    with ExitStack() as stack:
        execute, proj = native_plans(stack, store_type, native_file, precision)
        sql, texts, settings, eqp = sql_open_warm(stack, paths, CASES[case][1], cpus, roots[0])
        execute.update(sql)
        proj.update(dict.fromkeys(sql, "P3"))
        prepare_masks = constrain_background(cpus)
        if set(execute) != set(PLANS):
            raise ValueError("Missing scheduled plan")
        obs = warm(roots, execute, proj, truth, scheduled, lambda: thread_masks(cpus), collect_cpu=True)
    cold = cold_trials(store_type, native_file, paths, texts, truth, cold_roots, precision, case, cpus)
    sql_hashes = {p: hash_file(paths[p + "_1"]) for p in ("separate", "inline")}
    btree_path = args.stores / (case + "_btree.sqlite")
    if btree_path.is_file():
        sql_hashes["btree"] = hash_file(btree_path)
    return {"source_sha256": hash_file(source), "widths_us": precision, "build": build,
            "roots": roots, "receipts": truth, "sql_settings": settings, "sql_text": texts, "explain": eqp,
            "sql_file_sha256": sql_hashes,
            "prepare_masks": prepare_masks, "actual_order_warmup_then_measured": scheduled,
            **obs, "statistics": summarize(roots, truth, obs), "file_cold_roots": cold_roots, "file_cold": cold}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for k in ("revision", "stores", "matched", "engine-dir", "copy-dir", "out"):
        ap.add_argument("--" + k, type=Path, required=True)
    ap.add_argument("--cpus", help="Four distinct same-socket cores; otherwise select from inherited affinity")
    ap.add_argument("--cases", nargs="+", choices=CASES_ORDER, default=CASES_ORDER)
    args = ap.parse_args()
    if len(set(args.cases)) != len(args.cases):
        ap.error("Repeated case")
    cpus, cpudata = topology(args.cpus)
    sys.path.insert(0, str(args.engine_dir.resolve()))
    from unified_witness_store import UnifiedWitnessStore
    thread_masks(cpus, constrain=True)
    os.sched_setaffinity(0, cpus[:1])
    matched = json.loads(args.matched.read_bytes())
    if (matched["response_slack_us"], matched["window_us"]) != (1_000_000, 30_000_000):
        raise ValueError("Unexpected reference clock")
    metadata = {"host": cpu_model_info(), "topology": cpudata, "cpus": cpus, "sql": SQL, "plans": PLANS,
                "python": platform.python_version(), "sqlite": sqlite3.sqlite_version, "duckdb": duckdb.__version__,
                "reps": REPS, "warmup": 1, "file_cold_reps": COLD_REPS, "per_plan_cache_bytes": BUDGET,
                "matched_sha256": hash_file(args.matched),
                "engine_sha256": {f: hash_file(args.engine_dir/f) for f in
                                  ("unified_witness_store.py", "_witness_accel.so", "_witness_accel.c")},
                "driver_sha256": {f: hash_file(Path(__file__).with_name(f)) for f in
                                  ("r5_stores.py", "r5_measure.py", "matched_plans.py", "physical_scale.py", "cptc_transfer.py")},
                "requested_cases": list(args.cases), "cases": {},
                "protocol": "All historical matched roots. One warmed connection per plan, GC disabled. "
                            "In-process wall time includes query, grouped intervals and return-byte digest for P3. "
                            "Four workers receive four different physical cores on one socket; Python stays on the first. "
                            "OS-file-cache trials independently advise each main file for each plan/root/round, close all "
                            "connections between trials, inspect mincore after advice and preparation, and use predeclared "
                            "SQL specialization. Kernel filesystem residency does not inspect device caches."}
    for case in args.cases:
        print("starting", case, flush=True)
        metadata["cases"][case] = run_case(args, case, matched["cases"][case], UnifiedWitnessStore, cpus)
        save(args.out, metadata)
        print("verified", case, flush=True)


if __name__ == "__main__":
    main()
