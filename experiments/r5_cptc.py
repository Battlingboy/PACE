"""Frozen all-alert CPTC evaluation of directory certification and six same-answer SQL controls."""
import argparse
from collections import Counter
from contextlib import closing, ExitStack
from functools import partial
import json
import os
from pathlib import Path
import platform
import random
from statistics import median
import sqlite3
import sys

from cptc_btree import indexed_sql
from cptc_guard_evaluation import BTREE, CONTROL_GUARD_SQL, DUCK, GUARDED_BTREE, GuardedIndex, MAX_WIDTH, SQL_PLANS, indexed
from cptc_transfer import Corpus, D, W, WIDTH, duck_plan, hash_file, stable
from matched_plans import cpu_model_info, readonly, receipt
from physical_scale import thread_masks
from r5_measure import (CACHE_KIB, MODES, absolute_batches, compare, counters_summary,
                        ensure_copy, freeze, native_plans, save, schedule, warm)


SEED = "CPTC-R5-uniform-512-v1"
ORDER_SEED = "CPTC-R5-order-512-v1"
N, REPS = 512, 9
PLANS = [p + "_" + m for p in ("P1", "P3") for m in MODES] + list(SQL_PLANS)


def wrap_sql(query, aid):
    return query(aid), None


def controls(stack, stores, root):
    execute, sql, eqp, settings = {}, {}, {}, {}
    for name in BTREE + GUARDED_BTREE:
        db = stack.enter_context(closing(readonly(stores / "cptc_btree.sqlite")))
        db.execute("PRAGMA mmap_size=0")
        db.execute("PRAGMA cache_size=-65536")
        db.execute("PRAGMA temp_store=MEMORY")
        settings[name] = {k: db.execute("PRAGMA " + k).fetchone()[0] for k in ("mmap_size", "cache_size", "temp_store")}
        if settings[name] != {"mmap_size": 0, "cache_size": -CACHE_KIB, "temp_store": 2}:
            raise ValueError(f"Unexpected pager configuration: {name}")
        sql[name] = indexed_sql(name.removeprefix("guarded_"))
        eqp[name] = [r[-1] for r in db.execute("EXPLAIN QUERY PLAN " + sql[name], (root,))]
        for term in ("USING COVERING INDEX log_hp_time", "USING COVERING INDEX net_hp_time",
                     "USING COVERING INDEX net_hpp_time", "SEARCH b USING INTEGER PRIMARY KEY"):
            if not any(term in s for s in eqp[name]):
                raise ValueError(f"Missing covering control: {name}/{term}")
        if name in GUARDED_BTREE:
            query = GuardedIndex(db, sql[name]).query
            sql[name + "_probe"] = CONTROL_GUARD_SQL
            eqp[name + "_probe"] = [r[-1] for r in db.execute("EXPLAIN QUERY PLAN " + CONTROL_GUARD_SQL, (root, W, MAX_WIDTH, D))]
        else:
            query = partial(indexed, db, sql[name])
        execute[name] = partial(wrap_sql, query)
    for name in DUCK:
        db, query, sql[name] = duck_plan(stores / ("cptc_" + name + ".duckdb"), name == "inline")
        stack.callback(db.close)
        threads, mem = db.execute("SELECT current_setting('threads'),current_setting('memory_limit')").fetchone()
        if (threads, mem) != (1, "64.0 MiB"):
            raise ValueError(f"Unexpected DuckDB configuration {name}: {threads}, {mem}")
        settings[name] = {"threads": threads, "memory_limit": mem}
        eqp[name] = [r[-1] for r in db.execute("EXPLAIN " + sql[name], [root]).fetchall()]
        execute[name] = partial(wrap_sql, query)
    return execute, {"sql": sql, "plans": eqp, "settings": settings}


def summarize(roots, truth, observed, n_population):
    t = observed["times_ns"]
    subsets = {"sample": roots, "positive": [], "zero": [], "packets_1_63": [], "packets_ge64": []}
    for aid in roots:
        n = truth["P3"][str(aid)]["packets"]
        subsets["positive" if n else "zero"].append(aid)
        if n:
            subsets["packets_1_63" if n < 64 else "packets_ge64"].append(aid)
    result = {}
    for label, group in subsets.items():
        if not group:
            result[label] = {"n": 0}
            continue
        absolute = absolute_batches(t, group)
        best = min(SQL_PLANS, key=lambda p: median(absolute[p]))
        comparisons = {"free_six_sql": (SQL_PLANS, "P3_directory"), "fixed_sql": ([best], "P3_directory")}
        for proj in ("P1", "P3"):
            for m in ("run_sweep", "always_time"):
                comparisons[proj + "_" + m] = ([proj + "_" + m], proj + "_directory")
        result[label] = {"n": len(group), "best_fixed_sql_plan": best, "absolute_batch_ns": absolute,
                         "counters": counters_summary(observed["logical_counters"], group),
                         "comparisons": {k: compare(t, group, a, b, n_population if label == "sample" else None)
                                         for k, (a, b) in comparisons.items()}}
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "stores", "engine-dir", "copy-dir", "freeze", "out"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--freeze-only", action="store_true")
    ap.add_argument("--cpus", type=int, metavar="CPU", help="Use one allowed logical CPU; otherwise inherit taskset")
    args = ap.parse_args()
    if args.cpus is not None:
        if args.cpus not in os.sched_getaffinity(0):
            ap.error("Selected CPU is outside the allowed affinity mask")
        os.sched_setaffinity(0, [args.cpus])
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) != 1:
        ap.error("Select one allowed core with --cpus <id> or taskset -c <id>")
    sys.path.insert(0, str(args.engine_dir.resolve()))
    import duckdb
    from unified_witness_store import UnifiedWitnessStore

    masks = thread_masks(cpus, constrain=True)
    original = hash_file(args.source)
    if (args.stores/"source.sha256").read_text().strip() != original:
        raise ValueError("Store/source provenance marker mismatch")
    with closing(readonly(args.stores/"cptc_btree.sqlite")) as db:
        if db.execute("SELECT source_hash FROM provenance").fetchone() != (original,):
            raise ValueError("B-tree/source provenance marker mismatch")
    with closing(readonly(args.source)) as db:
        frame = [r[0] for r in db.execute("SELECT id FROM evidence WHERE kind='alert' ORDER BY id")]
        if len(frame) != 81_600 or len(set(frame)) != len(frame):
            raise ValueError("CPTC population frame changed")
        roots = random.Random(SEED).sample(frame, N)
        scheduled = schedule(roots, PLANS, REPS, ORDER_SEED)
        manifest = {"source_sha256": original, "population_alerts": len(frame), "frame_ids_sha256": stable(frame),
                    "seed": SEED, "order_seed": ORDER_SEED, "draw_order": roots, "draw_sha256": stable(roots),
                    "order_sha256": stable(scheduled), "per_plan_cache_kib": CACHE_KIB,
                    "warmup_rounds": 1, "timed_rounds": REPS, "cpu": cpus, "plans": PLANS,
                    "window_us": W, "slack_us": D, "widths_us": WIDTH}
        freeze(args.freeze, manifest)
        print("frozen", manifest["draw_sha256"], manifest["order_sha256"], flush=True)
        if args.freeze_only:
            return
        truth = {"P1": {}, "P3": {}}
        corpus = Corpus(db)
        cluster = {}
        for aid in roots:
            ans = corpus.answer(aid)
            for p in truth:
                truth[p][str(aid)] = receipt(ans, p)
            tick, host, peer = corpus.alerts[aid]
            cluster[str(aid)] = stable([host, peer, tick // 60_000_000])
        del corpus

    path = args.copy_dir/"cptc.sqlite"
    build = ensure_copy(args.stores/"cptc.sqlite", path, args.engine_dir, UnifiedWitnessStore)
    with ExitStack() as stack:
        execute, proj = native_plans(stack, UnifiedWitnessStore, path, WIDTH)
        sql, ctl = controls(stack, args.stores, roots[0])
        execute.update(sql)
        proj.update(dict.fromkeys(sql, "P3"))
        if list(execute) != PLANS:
            raise ValueError("Execution adapters differ from the frozen schedule")
        thread_masks(cpus, constrain=True)
        observed = warm(roots, execute, proj, truth, scheduled, lambda: thread_masks(cpus))
    report = {"manifest": manifest, "host": cpu_model_info(), "python": platform.python_version(),
              "sqlite": sqlite3.sqlite_version, "duckdb": duckdb.__version__, "import_masks": masks,
              "engine_sha256": build["engine_sha256"], "native_sha256": hash_file(args.engine_dir/"_witness_accel.so"),
              "native_source_sha256": hash_file(args.engine_dir/"_witness_accel.c"), "store_build": build,
              "sql_store_sha256": {f.name: hash_file(f) for f in [args.stores/"cptc_btree.sqlite",
                                   args.stores/"cptc_separated.duckdb", args.stores/"cptc_inline.duckdb"]},
              "driver_sha256": {n: hash_file(Path(__file__).with_name(n)) for n in
                                ("r5_cptc.py", "r5_measure.py", "matched_plans.py", "physical_scale.py",
                                 "cptc_btree.py", "cptc_guard_evaluation.py", "cptc_transfer.py")},
              "actual_order_warmup_then_measured": scheduled, "receipts": truth,
              "host_peer_minute_digest": cluster, "distinct_clusters": len(set(cluster.values())),
              "largest_cluster": max(Counter(cluster.values()).values()), "sql_controls": ctl, **observed,
              "statistics": summarize(roots, truth, observed, len(frame)),
              "interval_scope": "Finite-population SRS normal approximation for the ratio of root-mean service "
                                "times on these 81,600 alerts. Timed repetitions share a process and are technical "
                                "replicates. The alert interval does not describe transfer to different deployments."}
    save(args.out, report)
    print("verified", N, "roots;", len(PLANS), "plans;", REPS, "timed rounds", flush=True)


if __name__ == "__main__":
    main()
