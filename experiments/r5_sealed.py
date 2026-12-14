"""Second disjoint CPTC sample, comparing sealed prepared P3 with six equally privileged controls."""
import argparse
from contextlib import closing, ExitStack
from functools import partial
import json
import os
from pathlib import Path
import platform
import random
import sqlite3
from statistics import median
import sys
import time

from cptc_btree import indexed_sql
from cptc_guard_evaluation import BTREE, GUARDED_BTREE, DUCK, SQL_PLANS, indexed
from cptc_transfer import Corpus, W, WIDTH, D, duck_plan, hash_file, stable
from matched_plans import cpu_model_info, group_intersections, readonly, receipt
from physical_scale import thread_masks
from r5_measure import CACHE_KIB, absolute_batches, compare, freeze, native_query, save, schedule, warm


SEED = "CPTC-R5-sealed-disjoint-512-v1"
ORDER = "CPTC-R5-sealed-order-v1"
PLANS = ["sealed_directory", "live_directory", *SQL_PLANS]
N, REPS = 512, 9


def wrapped(query, aid):
    return query(aid), None


def draw(source, prior, cpus):
    original = hash_file(source)
    if original != prior["source_sha256"] or prior["seed"] != "CPTC-R5-uniform-512-v1":
        raise ValueError("Expected the first R5 preregistered all-alert draw")
    excluded = set(prior["draw_order"])
    if len(excluded) != N or stable(prior["draw_order"]) != prior["draw_sha256"]:
        raise ValueError("Invalid first R5 draw")
    with closing(readonly(source)) as db:
        frame = [r[0] for r in db.execute("SELECT id FROM evidence WHERE kind='alert' ORDER BY id")]
    if len(frame) != 81_600 or stable(frame) != prior["frame_ids_sha256"] or not excluded <= set(frame):
        raise ValueError("First cohort frame differs")
    eligible = [i for i in frame if i not in excluded]
    roots = random.Random(SEED).sample(eligible, N)
    order = schedule(roots, PLANS, REPS, ORDER)
    return {"source_sha256": original, "population_alerts": len(frame), "eligible": len(eligible),
            "first_draw_sha256": prior["draw_sha256"], "frame_ids_sha256": stable(frame),
            "eligible_ids_sha256": stable(eligible), "seed": SEED, "draw_order": roots,
            "draw_sha256": stable(roots), "order_seed": ORDER, "order_sha256": stable(order),
            "plans": PLANS, "reps": REPS, "warmup": 1, "cpu": cpus, "widths_us": WIDTH, "window_us": W,
            "slack_us": D, "connection_cache_kib": CACHE_KIB, "sealed_cache_kib": CACHE_KIB}, order


def make_seal(inputs, path, expected, api):
    # Immutable mode is only used on the backup image, never on the possibly WAL-backed input.
    if hash_file(inputs) != expected:
        raise ValueError(f"Unexpected source main file: {inputs.name}")
    start = time.perf_counter_ns()
    api.create_seal(inputs, path)
    elapsed = time.perf_counter_ns()-start
    sealed = api.SealedFile(path)
    return sealed, {"published": sealed.manifest, "source_main_sha256": expected, "backup_verify_publish_ns": elapsed}


def benchmark(args, prior_result, truth, manifest, order, cpus):
    import sealed_reader as api
    from unified_witness_store import UnifiedWitnessStore
    full = Path(args.live_store)
    native, native_build = make_seal(full, args.seal_dir/"native", prior_result["store_build"]["upgraded_sha256"], api)
    btree, sql_build = make_seal(args.stores/"cptc_btree.sqlite", args.seal_dir/"btree",
                                 prior_result["sql_store_sha256"]["cptc_btree.sqlite"], api)
    roots = manifest["draw_order"]
    eqp, sql, settings, execute = {}, {}, {}, {}
    with ExitStack() as stack:
        sealed = stack.enter_context(closing(api.SealedDirectoryReader(native, WIDTH, W, D, group_intersections)))
        sql["sealed_probe"] = sealed.guard.sql
        with closing(native.connect(CACHE_KIB//2)) as explain_db:
            eqp["sealed_probe"] = [r[-1] for r in explain_db.execute("EXPLAIN QUERY PLAN "+sql["sealed_probe"],(roots[0],))]
        execute["sealed_directory"] = partial(wrapped, sealed.query)
        live = stack.enter_context(closing(UnifiedWitnessStore.open(full, readonly=True, cache_kib=CACHE_KIB, use_native=True)))
        if not live.native_enabled:
            raise ValueError("Native live directory required")
        live_fast = live.make_fast_plan("P3", "directory", WIDTH, window=W, slack=D)
        def live_p3(aid):
            ans, _ = live_fast(aid)
            return ans, None
        execute["live_directory"] = live_p3
        settings["live_directory"] = {"query_cache_kib": CACHE_KIB, "native": True}
        settings["sealed_directory"] = {"query_cache_kib": CACHE_KIB, "native": True,
                                        "immutable": True, "journal_mode": "delete"}
        guards = {}
        for p in BTREE+GUARDED_BTREE:
            db = stack.enter_context(closing(btree.connect(CACHE_KIB)))
            if db.execute("SELECT source_hash FROM provenance").fetchone() != (manifest["source_sha256"],):
                raise ValueError("Published SQL B-tree source provenance differs")
            sql[p] = indexed_sql(p.removeprefix("guarded_"))
            eqp[p] = [r[-1] for r in db.execute("EXPLAIN QUERY PLAN " + sql[p], (roots[0],))]
            fn = partial(indexed, db, sql[p])
            if p in GUARDED_BTREE:
                guard_sql = api.empty_probe_sql(W, max(WIDTH.values()), D, native=False)
                guards[p] = api.PreparedEmptyP3(db, guard_sql, fn)
                fn = guards[p].query
                sql[p+"_probe"] = guard_sql
                eqp[p+"_probe"] = [r[-1] for r in db.execute("EXPLAIN QUERY PLAN " + guard_sql, (roots[0],))]
            execute[p] = partial(wrapped, fn)
            settings[p] = dict(immutable=True, cache_kib=-db.execute("PRAGMA cache_size").fetchone()[0],
                               mmap_size=db.execute("PRAGMA mmap_size").fetchone()[0], temp_store=db.execute("PRAGMA temp_store").fetchone()[0])
            if settings[p] != dict(immutable=True, cache_kib=CACHE_KIB, mmap_size=0, temp_store=2):
                raise ValueError(f"Unexpected SQL limits: {p}")
        for p in DUCK:
            path = args.stores/("cptc_"+p+".duckdb")
            if hash_file(path) != prior_result["sql_store_sha256"][path.name]:
                raise ValueError("DuckDB bytes differ from the first experiment")
            db, fn, sql[p] = duck_plan(path, p=="inline")
            stack.callback(db.close)
            eqp[p] = [r[-1] for r in db.execute("EXPLAIN "+sql[p], [roots[0]]).fetchall()]
            threads, mem = db.execute("SELECT current_setting('threads'),current_setting('memory_limit')").fetchone()
            if (threads,mem)!=(1,"64.0 MiB"):
                raise ValueError("Unexpected DuckDB budget")
            settings[p] = {"threads":threads,"memory":mem,"readonly":True}
            execute[p] = partial(wrapped, fn)
        if list(execute) != PLANS:
            raise ValueError("Plan inventory differs from preregistration")
        thread_masks(cpus, constrain=True)
        observed = warm(roots, execute, dict.fromkeys(PLANS,"P3"), truth, order, lambda:thread_masks(cpus))
        # Read route information outside timed rounds. Recheck P3 answers on all paths under inspection.
        hits = {}
        for aid in roots:
            key = str(aid)
            if receipt(sealed.query(aid),"P3") != truth["P3"][key]:
                raise ValueError("Sealed route audit failed")
            hit = sealed.guard.last_guard_hit
            for p,g in guards.items():
                if receipt(g.query(aid),"P3") != truth["P3"][key] or g.last_guard_hit != hit:
                    raise ValueError(f"Ordinary and compact probes differ {p}/{aid}")
            if hit and (truth["P3"][key]["logs"] or truth["P3"][key]["packets"]):
                raise ValueError("Probe incorrectly returned an empty result")
            hits[key] = hit
    return {**observed, "guard_hits": hits, "sql": sql, "explain": eqp, "settings": settings,
            "native_seal": native_build, "btree_seal": sql_build}


def render(report):
    m = report["manifest"]; roots = m["draw_order"]; t = report["times_ns"]
    scheduled = schedule(roots, PLANS, REPS, ORDER)
    if len(set(roots)) != N or report["actual_order_warmup_then_measured"] != scheduled or m["order_sha256"] != stable(scheduled):
        raise ValueError("Missing trial or schedule mismatch")
    if set(roots) & set(report["excluded_draw"]) or stable(report["excluded_draw"]) != m["first_draw_sha256"]:
        raise ValueError("Second sample overlaps the first")
    groups = {"all": roots, "zero": [], "positive": [], "hits": [], "misses": []}
    for i in roots:
        key=str(i)
        if set(t[key])!=set(PLANS) or any(len(x)!=REPS or min(x)<=0 for x in t[key].values()):
            raise ValueError("Incomplete trial")
        groups["positive" if report["receipts"]["P3"][key]["packets"] else "zero"].append(i)
        groups["hits" if report["guard_hits"][key] else "misses"].append(i)
    summary={}
    for label, group in groups.items():
        if not group:
            summary[label]={"n":0}
            continue
        totals = absolute_batches(t, group)
        fixed = min(SQL_PLANS, key=lambda p:median(totals[p]))
        summary[label]={"n":len(group), "absolute_ns":totals, "best_fixed":fixed,
                        "oracle":compare(t,group,SQL_PLANS,"sealed_directory",m["eligible"] if label=="all" else None),
                        "fixed":compare(t,group,[fixed],"sealed_directory"),
                        "live":compare(t,group,["live_directory"],"sealed_directory"),
                        "oracle_over_live":compare(t,group,SQL_PLANS,"live_directory")}
    a = summary["all"]["oracle"]
    ci = a["srs_ratio_95_normal"]
    interval = ("covers equal cost" if ci[0]<=1<=ci[1] else
                ("favors the sealed reader" if ci[0]>1 else "favors SQL"))
    table = [r"\begin{table}[t]\centering\small",
             r"\caption{Second CPTC draw on independent sealed copies. Medians of nine paired batches. Six SQL plans receive per-alert, per-round free selection. Wins use the median paired time ratio for each alert.}",
             r"\label{tab:r5sealed}\setlength{\tabcolsep}{3pt}\begin{tabular}{lrrrrr}\toprule",
             r"Alerts & $n$ & Wins & Sealed ms & Live/seal & SQL/seal\\\midrule"]
    for label,title in (("zero","Zero"),("positive","Positive"),("all","All")):
        r=summary[label]
        if not r["n"]:
            table.append(title + r" & 0 & -- & -- & -- & --\\")
            continue
        q=r["oracle"]
        table.append(f'{title} & {r["n"]} & {q["root_wins"]} & {median(q["target_batch_ns"])/1e6:.2f} & '
                     f'{r["live"]["batch_median"]:.2f} & {q["batch_median"]:.2f}' + r"\\")
    table += [r"\bottomrule\end{tabular}\end{table}", "",
              r"\noindent\textbf{Sealed snapshots.} "
              r"We separately freeze 512 uniformly sampled alerts after excluding the first draw. SQLite backup publishes two read-only rollback-journal files, including committed WAL records. "
              r"Both layouts use prepared first-hop probes on immutable handles. A hit hashes the original alert bytes. The compact reader uses a single 64\,MiB immutable native directory handle; each SQLite control uses a single 64\,MiB pager, and the two DuckDB layouts retain 64\,MiB each. "
              r"The compact and conventional guards agree on " + str(len(groups["hits"])) + r" early exits. "
              r"Table~\ref{tab:r5sealed} includes the cost of every miss. The estimated ratio of aggregate SQL to sealed service is "
              + f'{a["pooled_ratio"]:.3f}' + r". Its 95\% finite-population interval "
              + f'[{ci[0]:.3f}, {ci[1]:.3f}] {interval} on the remaining alert frame. '
              r"Snapshot publication and hash verification occur before the timed read workload."]
    return summary,"\n".join(table)+"\n"


def wal_check(api):
    """Held writer with a committed uncheckpointed row; later commits must not alter the seal."""
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as tmp:
        root=Path(tmp); src=root/"input.sqlite"; pub=root/"pub"
        try:
            with closing(sqlite3.connect(src)) as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA wal_autocheckpoint=0")
                db.execute("CREATE TABLE t(n INTEGER)")
                db.commit()
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                db.execute("INSERT INTO t VALUES(1)")
                db.commit()
                if Path(str(src)+"-wal").stat().st_size<=32:
                    raise ValueError("Regression needs a nonempty WAL")
                api.create_seal(src,pub)
                seal=api.SealedFile(pub)
                db.execute("INSERT INTO t VALUES(2)")
                db.commit()
                with closing(seal.connect()) as snapshot:
                    if snapshot.execute("SELECT n FROM t").fetchall()!=[(1,)]:
                        raise ValueError("WAL-backed committed record missing or later commit leaked")
        finally:
            if pub.exists():
                pub.chmod(0o755)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for k in ("source","stores","engine-dir","live-store","prior-result","prior-freeze","freeze","seal-dir","out","tex"):
        ap.add_argument("--"+k,type=Path)
    ap.add_argument("--cpus",type=int)
    ap.add_argument("--check",action="store_true")
    ap.add_argument("--freeze-only",action="store_true")
    args=ap.parse_args()
    if args.check:
        if not args.out or not args.tex:
            ap.error("--check needs --out and --tex")
        report=json.loads(args.out.read_bytes())
        s,tex=render(report)
        from r5_findings import validate_equal
        validate_equal(s,report["statistics"])
        if args.tex.read_text(encoding="utf-8")!=tex:
            raise ValueError("Sealed evidence/TeX mismatch")
        print("Validated disjoint sample, all paired trials, summary and paper table.")
        return
    for k in ("source","prior_freeze","freeze") if args.freeze_only else (
            "source","stores","engine_dir","live_store","prior_result","prior_freeze","freeze","seal_dir","out","tex"):
        if getattr(args,k) is None:
            ap.error("Missing --"+k.replace("_","-"))
    if args.cpus is not None:
        if args.cpus not in os.sched_getaffinity(0):
            ap.error("CPU outside allowed mask")
        os.sched_setaffinity(0,[args.cpus])
    cpus=sorted(os.sched_getaffinity(0))
    if len(cpus)!=1:
        ap.error("Use taskset or --cpus to bind one core")
    thread_masks(cpus,constrain=True)
    prior=json.loads(args.prior_freeze.read_bytes())
    manifest,order=draw(args.source,prior,cpus)
    freeze(args.freeze,manifest)
    print("frozen second draw",manifest["draw_sha256"],flush=True)
    if args.freeze_only:
        return
    sys.path.insert(0,str(args.engine_dir.resolve()))
    import sealed_reader
    import duckdb
    wal_check(sealed_reader)
    first=json.loads(args.prior_result.read_bytes())
    if first["manifest"]!=prior:
        raise ValueError("Prior full result differs from freeze")
    truth={"P3":{}}
    with closing(readonly(args.source)) as db:
        corpus=Corpus(db)
        for i in manifest["draw_order"]:
            truth["P3"][str(i)]=receipt(corpus.answer(i),"P3")
        del corpus
    observed=benchmark(args,first,truth,manifest,order,cpus)
    report={"host":cpu_model_info(),"sqlite":sqlite3.sqlite_version,"duckdb":duckdb.__version__,
            "python":platform.python_version(),"manifest":manifest,"excluded_draw":prior["draw_order"],"receipts":truth,
            "prior_result_sha256":hash_file(args.prior_result),"actual_order_warmup_then_measured":order,
            "engine_sha256":{n:hash_file(args.engine_dir/n) for n in ("sealed_reader.py","unified_witness_store.py","_witness_accel.c","_witness_accel.so")},
            "driver_sha256":{n:hash_file(Path(__file__).with_name(n)) for n in ("r5_sealed.py","r5_measure.py","cptc_transfer.py","matched_plans.py","physical_scale.py","cptc_btree.py","cptc_guard_evaluation.py")},
            "wal_backup_isolation_check":"passed",**observed}
    report["statistics"],tex=render(report)
    save(args.out,report)
    args.tex.parent.mkdir(parents=True,exist_ok=True)
    args.tex.write_text(tex,encoding="utf-8")


if __name__=="__main__":
    main()
