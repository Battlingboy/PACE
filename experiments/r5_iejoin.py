"""Direct P1 comparison with native DuckDB ASOF and its published IEJoin operator."""
import argparse
from contextlib import ExitStack, closing
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import tempfile

import duckdb
from cptc_transfer import hash_file
from inequality_control import candidate_operators
from matched_plans import CASES, DuckWitness, SourceOracle, WINDOW, cpu_model_info, readonly, receipt
from physical_scale import thread_masks
from r5_measure import CACHE_KIB, absolute_batches, compare, ensure_copy, native_query, save, schedule, warm


NAMES = ("ait_fox", "ait_rm", "mta")
SQL = ("asof_integer", "asof_timestamp", "iejoin_timestamp")
PLANS = ["P1_run_sweep", "P1_directory", *SQL]
REPS = 15


def sql_query(conn, stmt, aid):
    rows = conn.execute(f"EXECUTE {stmt}({int(aid)})").fetchall()
    return ([i for i, p in rows if p is None], [(i, p) for i, p in rows if p is not None],
            [], 0, "", []), None


def compare_case(args, case, reference, stype, cpus):
    roots = reference["roots"]
    native_file = args.copy_dir/(case + ".sqlite")
    source, width = CASES[case]
    source = args.revision/source
    widths = reference["uncertainty_us_by_source"]
    build = ensure_copy(args.stores/(case + "_sub16_cov.sqlite"), native_file, args.engine_dir, stype)
    truth = {"P1": {}}
    with closing(readonly(source)) as db:
        oracle = SourceOracle(db)
        for aid in roots:
            truth["P1"][str(aid)] = receipt(oracle.query(aid, width, 1_000_000, want_raw=False), "P1")
    del oracle
    sqlfile = (args.stores/(case + "_slm.duckdb")).resolve()
    execute, details = {}, {}
    with ExitStack() as stack:
        for mode in ("run_sweep", "directory"):
            store = stack.enter_context(closing(stype.open(native_file, readonly=True, cache_kib=CACHE_KIB, use_native=True)))
            if not store.native_enabled:
                raise RuntimeError("C11 kernel is required")
            execute["P1_" + mode] = store.make_fast_plan("P1", mode, widths)
        for plan in SQL:
            alias = args.copy_dir/(case + "_" + plan + ".duckdb")
            if not alias.exists():
                os.link(sqlfile, alias)
            if not os.path.samefile(sqlfile, alias):
                raise ValueError("SQL control must use the same file")
            baseline = DuckWitness(alias, width, 1_000_000, threads=1)
            db = baseline.db
            stack.callback(db.close)
            db.execute("SET memory_limit='67108864B'")
            db.execute("SET pin_threads='off'")
            mem, threads = db.execute("SELECT current_setting('memory_limit'),current_setting('threads')").fetchone()
            if (mem, threads) != ("64.0 MiB", 1):
                raise ValueError((mem, threads))
            sql = baseline.sql_p1
            if plan != "asof_integer":
                if "n.lower_s<=k.s" not in sql:
                    raise ValueError("Timestamp comparison rewrite no longer applies to query")
                lo, hi = db.execute("""SELECT min(t),max(t) FROM (SELECT min(t) AS t FROM alert UNION ALL
                    SELECT max(t) FROM alert UNION ALL SELECT min(t) FROM log UNION ALL SELECT max(t) FROM log
                    UNION ALL SELECT min(t) FROM net UNION ALL SELECT max(t) FROM net)""").fetchone()
                slack = 1_000_000
                for bound in (lo - 2*WINDOW-width-slack, hi + 2*slack+width+WINDOW):
                    if db.execute("SELECT epoch_us(make_timestamp(?::BIGINT))", [bound]).fetchone()[0] != bound:
                        raise ValueError("Clock value is not lossless in microsecond TIMESTAMP")
                sql = sql.replace("n.lower_s<=k.s", "make_timestamp(n.lower_s)<=make_timestamp(k.s)")
            settings = {}
            if plan == "iejoin_timestamp":
                spill = stack.enter_context(tempfile.TemporaryDirectory())
                db.execute("SET temp_directory='" + spill.replace("'", "''") + "'")
                db.execute("SET max_temp_directory_size='512MB'")
                settings = {"prefer_range_joins": True, "nested_loop_join_threshold": 0, "merge_join_threshold": 0,
                            "debug_asof_iejoin": True, "asof_loop_join_threshold": 0}
                for k, v in settings.items():
                    db.execute(f"SET {k}={str(v).lower()}")
            db.execute("PREPARE r5_p1 AS " + sql)
            execute[plan] = partial(sql_query, db, "r5_p1")
            catalog, ids, operators = {}, {}, {}
            for aid in roots:
                payload = db.execute(f"EXPLAIN (FORMAT JSON) EXECUTE r5_p1({int(aid)})").fetchone()[1]
                digest = hashlib.sha256(payload.encode()).hexdigest()
                ids[str(aid)] = digest
                nodes = json.loads(payload)
                ops = candidate_operators(nodes, True)
                operators[str(aid)] = ops
                if plan == "iejoin_timestamp" and "IE_JOIN" not in ops:
                    raise ValueError(f"{case}/{aid}: IEJoin absent from the ordering predicate")
                if digest not in catalog:
                    catalog[digest] = nodes
            details[plan] = {"sql": sql, "settings": settings, "memory_limit": mem, "threads": threads,
                             "plans": catalog, "explain_per_root": ids, "ordering_operators": operators}
        scheduled = schedule(roots, PLANS, REPS, "r5-iejoin-v1/" + case)
        thread_masks(cpus, constrain=True)
        obs = warm(roots, execute, dict.fromkeys(PLANS, "P1"), truth, scheduled, lambda: thread_masks(cpus))
    return {"roots": roots, "receipts": truth, "store_build": build, "source_sha256": hash_file(source),
            "sql_file_sha256": hash_file(sqlfile), "sql": details, "actual_order_warmup_then_measured": scheduled, **obs}


def render(data):
    labels = ["Fox", "RM", "MTA"]
    rows, stats = [], {}
    if set(data["cases"]) != set(NAMES) or data["reps"] != REPS:
        raise ValueError("The IEJoin table requires all three stores and 15 paired rounds")
    for name, label in zip(NAMES, labels):
        d = data["cases"][name]
        roots = d["roots"]
        if d["actual_order_warmup_then_measured"] != schedule(roots, PLANS, REPS, "r5-iejoin-v1/" + name):
            raise ValueError("Incomplete or reordered paired schedule")
        for aid in roots:
            ops = d["sql"]["iejoin_timestamp"]["ordering_operators"][str(aid)]
            if "IE_JOIN" not in ops:
                raise ValueError(f"Forced control did not execute a verified IEJoin: {name}/{aid}")
            values = d["times_ns"][str(aid)]
            if set(values) != set(PLANS) or any(len(v) != REPS or min(v) <= 0 for v in values.values()):
                raise ValueError("Incomplete raw P1 timings")
        positive = [i for i in roots if d["receipts"]["P1"][str(i)]["packets"]]
        stats[name] = {}
        for tag, group in (("all", roots), ("positive", positive)):
            stats[name][tag] = {p: compare(d["times_ns"], group, [p], "P1_directory")
                                for p in PLANS if p != "P1_directory"}
            stats[name][tag]["best_sql"] = compare(d["times_ns"], group, SQL, "P1_directory")
            stats[name][tag]["absolute_batch_ns"] = absolute_batches(d["times_ns"], group)
        s = stats[name]["positive"]
        rows.append(f'{label} & {len(positive)}/{len(roots)} & {s["asof_integer"]["batch_median"]:.2f} & '
                    f'{s["asof_timestamp"]["batch_median"]:.2f} & {s["iejoin_timestamp"]["batch_median"]:.2f} & '
                    f'{s["best_sql"]["batch_median"]:.2f}' + r"\\")
    tex = [r"\begin{table}[t]\centering\small",
           r"\caption{Positive-root P1 batch time relative to directory execution. DuckDB ASOF uses integer or microsecond timestamp order. The IEJoin control forces DuckDB's published operator on the timestamp query. Best selects among all three SQL plans per root and round.}",
           r"\label{tab:r5iejoin}\setlength{\tabcolsep}{3pt}\begin{tabular}{lrrrrr}\toprule",
           r"Store & Pos./all & Int.\ ASOF & TS ASOF & IEJoin & Best\\\midrule",
           *rows, r"\bottomrule\end{tabular}\end{table}"]
    return stats, "\n".join(tex) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for k in ("revision", "stores", "matched", "engine-dir", "copy-dir"):
        ap.add_argument("--" + k, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--tex", required=True, type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--cpus", type=int, metavar="CPU", help="Use one allowed logical CPU; otherwise inherit taskset")
    args = ap.parse_args()
    if args.check:
        report = json.loads(args.out.read_bytes())
        stats, table = render(report)
        from r5_findings import validate_equal
        validate_equal(stats, report["statistics"])
        if args.tex.read_text(encoding="utf-8") != table:
            raise ValueError("IEJoin paper table differs from the paired trials")
        print("Verified IEJoin operators, raw paired timings and paper table.")
        return
    for k in ("revision", "stores", "matched", "engine_dir", "copy_dir"):
        if getattr(args, k) is None:
            ap.error(f"--{k.replace('_','-')} required for measurement")
    if args.cpus is not None:
        if args.cpus not in os.sched_getaffinity(0):
            ap.error("Selected CPU is outside the allowed affinity mask")
        os.sched_setaffinity(0, [args.cpus])
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) != 1:
        ap.error("Launch on one physical CPU with taskset")
    sys.path.insert(0, str(args.engine_dir.resolve()))
    from unified_witness_store import UnifiedWitnessStore
    m = json.loads(args.matched.read_bytes())
    if (m["window_us"], m["response_slack_us"]) != (30_000_000, 1_000_000):
        raise ValueError("Expected calibrated matched roots")
    report = {"host": cpu_model_info(), "python": platform.python_version(), "duckdb": duckdb.__version__,
              "reps": REPS, "per_plan_cache_kib": CACHE_KIB, "matched_sha256": hash_file(args.matched),
              "engine_sha256": {n: hash_file(args.engine_dir/n) for n in
                                ("unified_witness_store.py", "_witness_accel.c", "_witness_accel.so")},
              "driver_sha256": {n: hash_file(Path(__file__).with_name(n)) for n in
                                ("r5_iejoin.py", "r5_measure.py", "inequality_control.py", "matched_plans.py",
                                 "physical_scale.py", "cptc_transfer.py")}, "cases": {}}
    for case in NAMES:
        report["cases"][case] = compare_case(args, case, m["cases"][case], UnifiedWitnessStore, cpus)
        print("verified", case, flush=True)
    report["statistics"], tex = render(report)
    save(args.out, report)
    args.tex.parent.mkdir(parents=True, exist_ok=True)
    args.tex.write_text(tex, encoding="utf-8")


if __name__ == "__main__":
    main()
