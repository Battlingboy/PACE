"""Equal-output CPTC controls with C-side SQL payload hashing on the frozen sealed cohort."""
import argparse
from contextlib import closing, ExitStack
from functools import partial
import json
import os
from pathlib import Path
import platform
import sqlite3
from statistics import median
import sys

from cptc_guard_evaluation import BTREE, GUARDED_BTREE, DUCK, SQL_PLANS
from cptc_transfer import W, WIDTH, D, Corpus, hash_file, stable
from matched_plans import cpu_model_info, group_intersections, readonly, receipt
from physical_scale import thread_masks
from r5_measure import absolute_batches, compare, freeze, save, schedule, warm


PLANS = ["sealed_directory", *SQL_PLANS]
SEED = "CPTC-R5-sealed-native-consumer-order-v1"
REPS = 9


def run_query(query,aid):
    return query(aid), None


def benchmark(args, frozen, sealed_data, initial, cpus):
    from r5_duck_native import DuckDigestPlan
    from r5_sql_native import SQLiteDigestPlan
    from sealed_reader import SealedDirectoryReader, SealedFile
    roots = frozen["draw_order"]
    actual = schedule(roots, PLANS, REPS, SEED)
    protocol = {"order_seed":SEED,"order_sha256":stable(actual),"plans":PLANS,"reps":REPS,
                "first_sealed_draw_sha256":frozen["draw_sha256"],"roots":roots,
                "source_sha256":frozen["source_sha256"],"cpu":cpus,"warmup":1,
                "eligible":frozen["eligible"],"sampling_seed":frozen["seed"]}
    if frozen != sealed_data["manifest"] or stable(roots)!=frozen["draw_sha256"] or len(set(roots))!=512:
        raise ValueError("Expected the frozen second draw with complete previous result")
    if sealed_data["prior_result_sha256"]!=hash_file(args.initial):
        raise ValueError("Initial CPTC result differs")
    if hash_file(args.source)!=protocol["source_sha256"]:
        raise ValueError("Input source changed")
    freeze(args.protocol,protocol)
    if args.freeze_only:
        return
    truth={"P3":{}}
    with closing(readonly(args.source)) as db:
        source=Corpus(db)
        for aid in roots:
            truth["P3"][str(aid)]=receipt(source.answer(aid),"P3")
        del source
    if truth!=sealed_data["receipts"]:
        raise ValueError("Independent source receipt differs from held-fixed previous result")
    native=SealedFile(args.seal_dir/"native")
    btree=SealedFile(args.seal_dir/"btree")
    if native.manifest!=sealed_data["native_seal"]["published"] or btree.manifest!=sealed_data["btree_seal"]["published"]:
        raise ValueError("Physical snapshot bytes differ")
    execute,settings,sql,plans={},{},{},{}
    hits={}
    with ExitStack() as stack:
        directory=stack.enter_context(closing(SealedDirectoryReader(native, WIDTH, W, D, group_intersections)))
        execute["sealed_directory"]=partial(run_query,directory.query)
        settings["sealed_directory"]=sealed_data["settings"]["sealed_directory"]
        controls={}
        for p in BTREE + GUARDED_BTREE:
            reader=stack.enter_context(closing(SQLiteDigestPlan(btree,p)))
            controls[p]=reader
            execute[p]=partial(run_query,reader.query)
            settings[p]=reader.settings
            sql[p]=reader.sql
            with closing(btree.connect()) as db:
                plans[p]=[r[-1] for r in db.execute("EXPLAIN QUERY PLAN "+reader.sql,(roots[0],))]
                if reader.guard_sql:
                    sql[p+"_probe"]=reader.guard_sql
                    plans[p+"_probe"]=[r[-1] for r in db.execute("EXPLAIN QUERY PLAN "+reader.guard_sql,(roots[0],))]
            if sql[p]!=sealed_data["sql"][p] or (reader.guard_sql and reader.guard_sql!=sealed_data["sql"][p+"_probe"]):
                raise ValueError("Native SQLite plans changed the executable SQL text")
        for p in DUCK:
            path=args.stores/("cptc_"+p+".duckdb")
            if hash_file(path)!=initial["sql_store_sha256"][path.name]:
                raise ValueError("Native DuckDB physical data differ")
            reader=stack.enter_context(closing(DuckDigestPlan(path,p)))
            execute[p]=partial(run_query,reader.query)
            settings[p],sql[p],plans[p]=reader.settings,reader.sql,reader.explain(roots[0])
            if reader.sql!=sealed_data["sql"][p]:
                raise ValueError("Native DuckDB plans changed the executable SQL text")
        if list(execute)!=PLANS:
            raise ValueError("Native comparison inventory differs")
        thread_masks(cpus,constrain=True)
        observed=warm(roots,execute,dict.fromkeys(PLANS,"P3"),truth,actual,lambda:thread_masks(cpus))
        for aid in roots:
            key=str(aid)
            for p in GUARDED_BTREE:
                if receipt(controls[p].query(aid),"P3")!=truth["P3"][key]:
                    raise ValueError("Guard audit receipt mismatch")
                if controls[p].last_guard_hit!=sealed_data["guard_hits"][key]:
                    raise ValueError("C SQLite and prepared Python guard route differ")
            hits[key]=controls[GUARDED_BTREE[0]].last_guard_hit
    import duckdb
    here=Path(__file__).resolve().parent
    import _duckdb
    report={"host":cpu_model_info(),"python":platform.python_version(),"duckdb":duckdb.__version__,
            "duckdb_binary_sha256":hash_file(Path(_duckdb.__file__)),"sqlite_python":sqlite3.sqlite_version,
            "manifest":protocol,"original_sealed_result_sha256":hash_file(args.sealed),"source_receipts":truth,
            "previous_same_roots":{k:sealed_data["statistics"][k]["oracle"]["batch_median"] for k in ("all","positive","zero")},
            "driver_sha256":{k:hash_file(here/k) for k in (
                "r5_native_controls.py","duck_digest.c","duck_digest.so","r5_duck_native.py","sql_digest.c",
                "sql_digest.so","r5_sql_native.py","r5_measure.py","matched_plans.py","cptc_transfer.py",
                "cptc_guard_evaluation.py","cptc_btree.py","physical_scale.py")},
            "engine_sha256":{k:hash_file(args.engine_dir/k) for k in ("sealed_reader.py","unified_witness_store.py","_witness_accel.so","_witness_accel.c")},
            "actual_order_warmup_then_measured":actual,"settings":settings,"sql":sql,"physical_plans":plans,
            "guard_hits":hits,"native_seal":native.manifest,"btree_seal":btree.manifest,**observed}
    report["statistics"],table=render(report)
    save(args.out,report)
    args.tex.parent.mkdir(parents=True,exist_ok=True)
    args.tex.write_text(table,encoding="utf-8")


def render(data):
    meta=data["manifest"]; t=data["times_ns"]; roots=meta["roots"]
    if stable(roots)!=meta["first_sealed_draw_sha256"] or len(set(roots))!=512:
        raise ValueError("Sealed cohort digest differs")
    expected=schedule(roots,PLANS,REPS,SEED)
    if data["actual_order_warmup_then_measured"]!=expected or stable(expected)!=meta["order_sha256"]:
        raise ValueError("Incomplete native control schedule")
    by={"all":roots,"positive":[],"zero":[]}
    for i in roots:
        key=str(i)
        if set(t[key])!=set(PLANS) or any(len(series)!=REPS or min(series)<=0 for series in t[key].values()):
            raise ValueError("Malformed native control trial")
        by["positive" if data["source_receipts"]["P3"][key]["packets"] else "zero"].append(i)
    summary={}
    for label,g in by.items():
        total=absolute_batches(t,g)
        fixed=min(SQL_PLANS,key=lambda p:median(total[p]))
        summary[label]={"n":len(g),"best_fixed_plan":fixed,"absolute_batch_ns":total,
                        "all":compare(t,g,SQL_PLANS,"sealed_directory",meta["eligible"] if label=="all" else None),
                        "fixed":compare(t,g,[fixed],"sealed_directory"),
                        "btree":compare(t,g,BTREE+GUARDED_BTREE,"sealed_directory"),
                        "duck":compare(t,g,DUCK,"sealed_directory")}
    cols = [r"\begin{table}[t]\centering\small",
            r"\caption{Native SQL result consumers on the same 512 sealed-snapshot roots. Each entry is the median ratio of paired P3 batch times to the sealed directory. Within each column, SQL receives the fastest eligible plan per root and round. Wins are directory wins against all six plans.}",
            r"\label{tab:r5nativecontrols}\setlength{\tabcolsep}{3pt}\begin{tabular}{lrrrrr}\toprule",
            r"Roots & $n$ & Wins & B-tree & DuckDB & All six\\\midrule"]
    for label,title in (("zero","Zero"),("positive","Positive"),("all","All")):
        s=summary[label]
        cols.append(f'{title} & {s["n"]} & {s["all"]["root_wins"]} & {s["btree"]["batch_median"]:.2f} & '
                    f'{s["duck"]["batch_median"]:.2f} & {s["all"]["batch_median"]:.2f}'+r"\\")
    a=summary["all"]["all"]; lo,hi=a["srs_ratio_95_normal"]
    interp="includes equal cost" if lo<=1<=hi else ("favors the sealed reader" if lo>1 else "favors SQL")
    old=data["previous_same_roots"]["all"]
    cols += [r"\bottomrule\end{tabular}\end{table}","",
             r"\noindent\textbf{Where the SQL digest runs.} "
             r"We rerun the four prepared SQLite statements and two DuckDB ASOF plans with the SQL texts, data files and alert IDs used in Table~\ref{tab:r5sealed}. "
             r"Native consumers hash original bytes directly from SQLite cursor values and DuckDB result vectors using OpenSSL. Both frame each ID and length in little-endian order. "
             r"Only IDs, intervals, sizes and digests cross the Python boundary. Group intersections are computed from returned metadata for SQLite and in the C vector consumer for DuckDB. "
             r"All materialization and grouping are timed. The sealed directory and the six native controls share a new randomized nine-round schedule. "
             r"The paired SQL/directory batch ratio with Python SQL result consumption was "
             +f'{old:.2f}'+r" on the same roots. With native consumption (Table~\ref{tab:r5nativecontrols}) it is "
             +f'{a["batch_median"]:.2f}'+r". These are separate timing runs on the same sample. The native-control ratio of totals is "
             +f'{a["pooled_ratio"]:.3f}'+r" and its 95\% finite-population interval "
             +f'[{lo:.3f}, {hi:.3f}] {interp}.']
    return summary,"\n".join(cols)+"\n"


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("source","stores","engine-dir","seal-dir","sealed","initial","freeze","protocol","out","tex"):
        p.add_argument("--"+k,type=Path)
    p.add_argument("--check",action="store_true")
    p.add_argument("--freeze-only",action="store_true")
    p.add_argument("--cpus",type=int)
    args=p.parse_args()
    if args.check:
        if not args.out or not args.tex: p.error("--check needs result and TeX")
        data=json.loads(args.out.read_bytes())
        summary,table=render(data)
        from r5_findings import validate_equal
        validate_equal(summary,data["statistics"])
        if table!=args.tex.read_text(encoding="utf-8"): raise ValueError("Native control paper table differs")
        print("Verified native consumers, frozen second cohort, nine paired rounds and paper table.")
        return
    if any(getattr(args,k) is None for k in ("source","stores","engine_dir","seal_dir","sealed","initial","freeze","protocol","out","tex")):
        p.error("Supply all measurement paths")
    if args.cpus is not None:
        if args.cpus not in os.sched_getaffinity(0): p.error("Invalid core")
        os.sched_setaffinity(0,[args.cpus])
    cpus=sorted(os.sched_getaffinity(0))
    if len(cpus)!=1: p.error("Select one core")
    sys.path.insert(0,str(args.engine_dir.resolve()))
    thread_masks(cpus,constrain=True)
    read=lambda path:json.loads(path.read_bytes())
    benchmark(args,read(args.freeze),read(args.sealed),read(args.initial),cpus)


if __name__=="__main__":
    main()
