"""Unified R7 7-corpus evaluation: equal-output C-native P3 (vs SQLite B-tree & DuckDB),
same-file factorized block-certificate ablation, set-valued feasible-parent certificates,
C2/C4 contract operators, and multi-epoch append + retention lifecycle."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, closing
from functools import partial
import gc
import json
import math
import multiprocessing
import os
from pathlib import Path
import platform
import random
import shutil
import sqlite3
from statistics import median
import sys
import tempfile
import time

from cptc_guard_evaluation import BTREE, DUCK, GUARDED_BTREE
from cptc_transfer import Corpus, D, W, WIDTH, duck_plan, hash_file, stable
from matched_plans import CASES, DuckWitness, SourceOracle, cpu_model_info, group_intersections, readonly, receipt
from physical_scale import thread_masks
from r5_duck_native import DuckDigestPlan
from r5_measure import CACHE_KIB, absolute_batches, compare, ensure_copy, save, schedule
from r5_sql_native import SQLiteDigestPlan

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "engine"))
from feasible_parents import query_feasible_parents_factorized
from sealed_reader import SealedDirectoryReader, SealedFile, create_seal
from unified_witness_store import EpochDroppedError, SUB_SLOT, UnifiedWitnessStore

ALL_CASES = ("cptc", "ait_fox", "ait_fox_full", "ait_rm", "ait_rm_full", "mta", "caml")
LABELS = {
    "cptc": "CPTC",
    "ait_fox": "Fox win.",
    "ait_fox_full": "Fox full",
    "ait_rm": "RM win.",
    "ait_rm_full": "RM full",
    "mta": "MTA",
    "caml": "CAM-LDS",
}
REPS = 9
RANGE_JOIN_CAP_NS = 3_500_000_000  # 3.5s single-batch cap for quadratic SQLite range_join


def _clean_readonly_tree(path: Path):
    if not path.exists():
        return
    for item in sorted(path.rglob("*"), reverse=True):
        try:
            item.chmod(0o700)
        except OSError:
            pass
    try:
        path.chmod(0o700)
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)


def _timed_rounds(roots, execute, schedule_rows, check_fn=None):
    timings = {str(i): {p: [] for p in execute} for i in roots}
    gc_was = gc.isenabled()
    try:
        gc.disable()
        for rep, rows in enumerate(schedule_rows):
            for aid, plans in rows:
                key = str(aid)
                for name in plans:
                    fn = execute[name]
                    t0 = time.perf_counter_ns()
                    ans = fn(aid)
                    dt = time.perf_counter_ns() - t0
                    if rep == 0 and check_fn is not None:
                        check_fn(aid, name, ans)
                    if rep > 0:
                        timings[key][name].append(dt)
                    del ans
    finally:
        if gc_was:
            gc.enable()
    return timings


def _count_c4_candidate_blocks(store: UnifiedWitnessStore, aid: int) -> int:
    row = store.db.execute(
        "SELECT t, h, p, (SELECT max(epoch) FROM clock) FROM alarm WHERE id=?", (aid,)
    ).fetchone()
    if not row or not row[1]:
        return 0
    at, ah, ap, head = row
    pkt_lo = at - 2 * W
    pkt_hi = at + 2 * D
    if ap is not None:
        peers = [ap]
    else:
        peers = [p for p, in store.db.execute("SELECT DISTINCT p FROM spans WHERE h=?", (ah,))]
    seen = set()
    for lp in peers:
        spans = [s for s, in store.db.execute("SELECT span FROM spans WHERE h=? AND p=?", (ah, lp))]
        for sp in spans:
            for gid, in store.db.execute(
                """SELECT g FROM blocks INDEXED BY blocks_starts
                   WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?""",
                (ah, lp, sp, pkt_lo - sp, pkt_hi, pkt_lo, head),
            ):
                seen.add(gid)
    return len(seen)


def _probe_range_join_worker(c_bt_seal_dir: Path, bp: str, roots: list[int], truth_p3: dict, q):
    s_bt = SealedFile(c_bt_seal_dir)
    t_p0 = time.perf_counter_ns()
    with closing(SQLiteDigestPlan(s_bt, bp)) as rd:
        for aid in roots:
            ans_probe = rd.query(aid)
            if receipt(ans_probe, "P3") != truth_p3[str(aid)]:
                q.put(("error", f"B-tree receipt mismatch {bp}/{aid}"))
                return
            if time.perf_counter_ns() - t_p0 > RANGE_JOIN_CAP_NS:
                q.put(("exceeded", time.perf_counter_ns() - t_p0))
                return
    q.put(("ok", time.perf_counter_ns() - t_p0))


def _probe_range_join(c_bt_seal_dir: Path, bp: str, roots: list[int], truth_p3: dict) -> tuple[bool, int]:
    """Run quadratic range_join probe in an isolated child process with a hard 3.5s wall-clock cap."""
    ctx = multiprocessing.get_context("fork")
    q = ctx.Queue()
    t0 = time.perf_counter_ns()
    proc = ctx.Process(target=_probe_range_join_worker, args=(c_bt_seal_dir, bp, roots, truth_p3, q))
    proc.start()
    proc.join(timeout=RANGE_JOIN_CAP_NS / 1e9)
    if proc.is_alive():
        proc.kill()
        proc.join()
        return True, max(RANGE_JOIN_CAP_NS, time.perf_counter_ns() - t0)
    if not q.empty():
        status, payload = q.get_nowait()
        if status == "error":
            raise ValueError(payload)
        if status == "exceeded":
            return True, int(payload)
        return False, int(payload)
    if proc.exitcode != 0:
        raise RuntimeError(f"range_join probe crashed with exitcode={proc.exitcode}")
    return False, time.perf_counter_ns() - t0


def evaluate_all(args, cpus):
    matched_meta = json.loads(args.matched.read_bytes())["cases"]
    sealed_report = json.loads(args.sealed_result.read_bytes())
    cptc_roots = sealed_report["manifest"]["draw_order"]

    seal_work = Path(tempfile.mkdtemp(prefix="r7_seals_", dir=args.copy_dir))
    try:
        native_p3_cases = {}
        factorized_cases = {}
        parent_set_cases = {}
        c2_c4_cases = {}

        for case in ALL_CASES:
            print(f"[R7 Unified] Evaluating {case} ...", flush=True)
            if case == "cptc":
                src_path = args.cptc_source
                roots = list(cptc_roots)
                widths = dict(WIDTH)
                orig_compact = args.stores / "cptc.sqlite"
                upg_path = args.copy_dir / "cptc.sqlite"
                btree_src = args.stores / "cptc_btree.sqlite"
                duck_sep = args.stores / "cptc_separated.duckdb"
                duck_inl = args.stores / "cptc_inline.duckdb"
                d_scalar = 999_999
            else:
                src_path = args.revision / CASES[case][0]
                rec = matched_meta[case]
                roots = list(rec["roots"])
                widths = dict(rec["uncertainty_us_by_source"])
                orig_compact = args.stores / f"{case}_sub16_cov.sqlite"
                upg_path = args.copy_dir / f"{case}.sqlite"
                btree_src = args.stores / f"{case}_btree.sqlite"
                duck_sep = args.stores / f"{case}_slm.duckdb"
                duck_inl = args.stores / f"{case}_inline.duckdb"
                d_scalar = CASES[case][1]

            build_info = ensure_copy(orig_compact, upg_path, args.engine_dir, UnifiedWitnessStore)

            # Ground-truth P3 & P2 receipts
            truth_p3 = {}
            truth_groups = {}
            with closing(readonly(src_path)) as sdb:
                if case == "cptc":
                    ora = Corpus(sdb)
                    for aid in roots:
                        ans = ora.answer(aid)
                        truth_p3[str(aid)] = receipt(ans, "P3")
                        truth_groups[str(aid)] = ans[5]
                else:
                    ora = SourceOracle(sdb)
                    for aid in roots:
                        ans = ora.query(aid, d_scalar, D)
                        truth_p3[str(aid)] = receipt(ans, "P3")
                        truth_groups[str(aid)] = ans[5]
                del ora

            pos_roots = [a for a in roots if truth_p3[str(a)]["packets"] > 0]

            # --- A. Equal-output C-native P3 across all 7 corpora ---
            c_nat_seal_dir = seal_work / f"{case}_native"
            c_bt_seal_dir = seal_work / f"{case}_btree"
            create_seal(upg_path, c_nat_seal_dir)
            create_seal(btree_src, c_bt_seal_dir)
            s_nat = SealedFile(c_nat_seal_dir)
            s_bt = SealedFile(c_bt_seal_dir)

            with ExitStack() as stack:
                sdir = stack.enter_context(closing(SealedDirectoryReader(s_nat, widths, W, D, group_intersections)))
                exec_p3 = {"sealed_directory": sdir.query}
                active_btree = []
                skipped_btree = {}
                for bp in BTREE + GUARDED_BTREE:
                    if bp in ("range_join", "guarded_range_join"):
                        exceeded, dt_probe = _probe_range_join(c_bt_seal_dir, bp, roots, truth_p3)
                        if exceeded:
                            skipped_btree[bp] = dt_probe
                            continue
                    rd = stack.enter_context(closing(SQLiteDigestPlan(s_bt, bp)))
                    exec_p3[bp] = rd.query
                    active_btree.append(bp)

                active_duck = []
                for dp, dpath, is_inl in (("separated", duck_sep, False), ("inline", duck_inl, True)):
                    if case == "cptc":
                        drd = stack.enter_context(closing(DuckDigestPlan(dpath, dp)))
                    else:
                        dw_tmp = DuckWitness(dpath, d_scalar, D, memory_mb=64, threads=1, inline=is_inl)
                        sql_txt = dw_tmp.sql_p3
                        dw_tmp.db.close()
                        drd = stack.enter_context(closing(DuckDigestPlan(dpath, sql=sql_txt)))
                    exec_p3[dp] = drd.query
                    active_duck.append(dp)

                p3_plans = list(exec_p3.keys())
                sched_p3 = schedule(roots, p3_plans, REPS, f"r7-native-p3-v1/{case}")
                thread_masks(cpus, constrain=True)

                def _chk_p3(aid, pname, ans):
                    if receipt(ans, "P3") != truth_p3[str(aid)]:
                        raise ValueError(f"R7 C-native P3 mismatch: {case}/{pname}/{aid}")

                times_p3 = _timed_rounds(roots, exec_p3, sched_p3, _chk_p3)

            all_sql_p3 = active_btree + active_duck
            native_p3_cases[case] = {
                "n_all": len(roots),
                "n_positive": len(pos_roots),
                "active_btree_plans": active_btree,
                "skipped_quadratic_btree_ns": skipped_btree,
                "active_duck_plans": active_duck,
                "all_roots": {
                    "vs_all_sql": compare(times_p3, roots, all_sql_p3, "sealed_directory"),
                    "vs_btree": compare(times_p3, roots, active_btree, "sealed_directory"),
                    "vs_duck": compare(times_p3, roots, active_duck, "sealed_directory"),
                    "absolute_ns": absolute_batches(times_p3, roots),
                },
                "positive_roots": {
                    "vs_all_sql": compare(times_p3, pos_roots, all_sql_p3, "sealed_directory"),
                    "vs_btree": compare(times_p3, pos_roots, active_btree, "sealed_directory"),
                    "vs_duck": compare(times_p3, pos_roots, active_duck, "sealed_directory"),
                    "absolute_ns": absolute_batches(times_p3, pos_roots),
                } if pos_roots else {"n": 0},
            }

            # --- B. Same-file Factorized P1+C2 Ablation + DuckDB P2 ---
            if pos_roots:
                with ExitStack() as stack:
                    st_alw = stack.enter_context(closing(UnifiedWitnessStore.open(upg_path, readonly=True, cache_kib=CACHE_KIB, use_native=True)))
                    st_swp = stack.enter_context(closing(UnifiedWitnessStore.open(upg_path, readonly=True, cache_kib=CACHE_KIB, use_native=True)))
                    st_dir = stack.enter_context(closing(UnifiedWitnessStore.open(upg_path, readonly=True, cache_kib=CACHE_KIB, use_native=True)))
                    if case == "cptc":
                        from types import SimpleNamespace
                        db_p2, _, sql_p3_sep = duck_plan(duck_sep, inline=False)
                        stack.callback(db_p2.close)
                        p3_tail = (
                            "\n        UNION ALL SELECT aid,NULL,NULL,NULL FROM r)\n"
                            "      SELECT q.id,q.par,q.lo,q.hi,payload.raw FROM q JOIN payload USING(id) ORDER BY q.id"
                        )
                        if not sql_p3_sep.endswith(p3_tail):
                            raise RuntimeError("Unexpected CPTC DuckDB separated SQL suffix")
                        sql_p2_cptc = sql_p3_sep[:-len(p3_tail)] + ")\n      SELECT id,par,lo,hi FROM q ORDER BY id"
                        db_p2.execute("PREPARE wp2 AS " + sql_p2_cptc)
                        adapter_p2 = SimpleNamespace(db=db_p2, inline=False)
                        duck_fac_fn = lambda a, _ad=adapter_p2: DuckWitness.query(_ad, a, "P2")
                    else:
                        dw_p2 = DuckWitness(duck_sep, d_scalar, D, memory_mb=64, threads=1, inline=False)
                        stack.callback(dw_p2.db.close)
                        duck_fac_fn = partial(dw_p2.query, proj="P2")

                    exec_fac = {
                        "fac_always": lambda a: st_alw.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="always_time", window=W, response_slack_us=D),
                        "fac_sweep": lambda a: st_swp.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="run_sweep", window=W, response_slack_us=D),
                        "fac_directory": lambda a: st_dir.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="directory", window=W, response_slack_us=D),
                        "duck_p2": duck_fac_fn,
                    }
                    fac_plans = list(exec_fac.keys())
                    sched_fac = schedule(pos_roots, fac_plans, REPS, f"r7-fac-c2-v1/{case}")

                    def _chk_fac(aid, pname, ans):
                        exp_g = truth_groups[str(aid)]
                        got_g = ans[5] if pname == "duck_p2" else ans["groups"]
                        if got_g != exp_g:
                            raise ValueError(f"Factorized C2 groups mismatch: {case}/{pname}/{aid}")

                    times_fac = _timed_rounds(pos_roots, exec_fac, sched_fac, _chk_fac)

                factorized_cases[case] = {
                    "n_positive": len(pos_roots),
                    "duck_comparator": "duck_p2_metadata",
                    "always_over_dir": compare(times_fac, pos_roots, ["fac_always"], "fac_directory"),
                    "sweep_over_dir": compare(times_fac, pos_roots, ["fac_sweep"], "fac_directory"),
                    "duck_over_dir": compare(times_fac, pos_roots, ["duck_p2"], "fac_directory"),
                    "absolute_ns": absolute_batches(times_fac, pos_roots),
                }

            # --- C. Set-Valued Complete Feasible-Parent Certificates & D. C2/C4 ---
            with closing(UnifiedWitnessStore.open(upg_path, readonly=True, cache_kib=CACHE_KIB, use_native=True)) as st_u:
                # Warmup parent sets
                for aid in roots[:min(8, len(roots))]:
                    query_feasible_parents_factorized(st_u, aid, window=W, response_slack_us=D, uncertainty_us=widths)
                ps_batch_ns = []
                tot_streams = 0
                tot_edges = 0
                tot_b_visit = 0
                tot_b_cert = 0
                tot_buckets = 0
                for rep in range(REPS):
                    t0 = time.perf_counter_ns()
                    s_acc = e_acc = bv_acc = bc_acc = bk_acc = 0
                    for aid in roots:
                        fps = query_feasible_parents_factorized(
                            st_u, aid, window=W, response_slack_us=D, uncertainty_us=widths, stream_policy="inner"
                        )
                        s_acc += fps.total_streams
                        e_acc += fps.total_edges
                        bv_acc += fps.block_visits
                        bc_acc += fps.certified_blocks
                        bk_acc += len(fps.buckets)
                    ps_batch_ns.append(time.perf_counter_ns() - t0)
                    if rep == 0:
                        tot_streams, tot_edges = s_acc, e_acc
                        tot_b_visit, tot_b_cert, tot_buckets = bv_acc, bc_acc, bk_acc

                parent_set_cases[case] = {
                    "n_roots": len(roots),
                    "total_streams": tot_streams,
                    "total_feasible_edges": tot_edges,
                    "total_equiv_buckets": tot_buckets,
                    "block_visits": tot_b_visit,
                    "certified_blocks": tot_b_cert,
                    "certified_share": (tot_b_cert / tot_b_visit) if tot_b_visit else 1.0,
                    "batch_ns": ps_batch_ns,
                    "median_ms": median(ps_batch_ns) / 1e6,
                }

                # C2 + C4 across positive roots
                c2_joint = 0
                c2_split = 0
                t_c2_0 = time.perf_counter_ns()
                for aid in pos_roots:
                    r_c2 = st_u.query_c2_branches(
                        aid, uncertainty_us=widths, clock="possible", mode="directory",
                        window=W, response_slack_us=D,
                    )
                    c2_joint += r_c2["joint_groups"]
                    c2_split += r_c2["split_groups"]
                c2_ms = (time.perf_counter_ns() - t_c2_0) / 1e6

                c4_weak = 0
                c4_strong = 0
                c4_cand_blocks = sum(_count_c4_candidate_blocks(st_u, aid) for aid in pos_roots)
                c4_decoded_blocks = 0
                t_c4_0 = time.perf_counter_ns()
                for aid in pos_roots:
                    r_c4 = st_u.query_c4_skew(
                        aid, skew_budget_us=500_000.0, uncertainty_us=widths,
                        window=W, response_slack_us=D, want_triples=False,
                        compute_max_budget=False,
                    )
                    c4_weak += int(r_c4["weak_survives"])
                    c4_strong += int(r_c4["strong_survives"])
                    c4_decoded_blocks += int(r_c4["two_probe_blocks_decoded"])
                c4_ms = (time.perf_counter_ns() - t_c4_0) / 1e6

                c2_c4_cases[case] = {
                    "n_positive": len(pos_roots),
                    "c2_joint_groups": c2_joint,
                    "c2_split_2_groups": c2_split,
                    "c2_batch_ms": c2_ms,
                    "c4_budget_us": 500_000,
                    "c4_weak_surviving_roots": c4_weak,
                    "c4_strong_surviving_roots": c4_strong,
                    "c4_candidate_blocks": c4_cand_blocks,
                    "c4_decoded_blocks": c4_decoded_blocks,
                    "c4_directory_skipped_blocks": max(0, c4_cand_blocks - c4_decoded_blocks),
                    "c4_skip_rate": (1.0 - c4_decoded_blocks / c4_cand_blocks) if c4_cand_blocks else 1.0,
                    "c4_batch_ms": c4_ms,
                }

        # --- E. Streaming Append, Online Directory Maintenance & Epoch Retention GC Lifecycle ---
        print("[R7 Unified] Evaluating multi-epoch append & retention GC lifecycle on CPTC ...", flush=True)
        with tempfile.TemporaryDirectory(dir=args.copy_dir) as ldir:
            lpath = Path(ldir) / "lifecycle_cptc.sqlite"
            with closing(readonly(args.cptc_source)) as sdb:
                all_rows = sdb.execute(
                    "SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id"
                ).fetchall()
            total_raw_bytes = sum(len(r[7]) for r in all_rows)
            n_ep = 16
            bsz = math.ceil(len(all_rows) / n_ep)
            batches = [all_rows[i:i + bsz] for i in range(0, len(all_rows), bsz)]

            st_life = UnifiedWitnessStore.create(lpath, b"", sub_group=4, use_blockchunk=True)
            t_ing0 = time.perf_counter_ns()
            # Ingest first 15 epochs, install directory, then stream epoch 16 online!
            for ix in range(15):
                st_life.append(f"life-{ix}", batches[ix])
            t_ing15_ns = time.perf_counter_ns() - t_ing0

            t_dir0 = time.perf_counter_ns()
            dir_backfilled = st_life.build_directory_summaries()
            t_dir_ns = time.perf_counter_ns() - t_dir0

            t_ep16_0 = time.perf_counter_ns()
            st_life.append("life-15", batches[15])
            t_ep16_ns = time.perf_counter_ns() - t_ep16_0
            unindexed = st_life.db.execute("SELECT count(*) FROM blocks WHERE dir_n IS NULL").fetchone()[0]
            if unindexed != 0:
                raise RuntimeError(f"Online post-directory append left {unindexed} unindexed blocks")

            t_comp0 = time.perf_counter_ns()
            st_life.compact_pages()
            t_comp_ns = time.perf_counter_ns() - t_comp0
            size_full_bytes = lpath.stat().st_size

            # Retire oldest 8 epochs (< 9) and verify floor + surviving alerts
            t_gc0 = time.perf_counter_ns()
            gc_stats = st_life.drop_epochs_before(9)
            st_life.checkpoint_truncate()
            t_gc_ns = time.perf_counter_ns() - t_gc0

            surv_aid = st_life.db.execute("SELECT id FROM alarm WHERE epoch >= 9 ORDER BY id LIMIT 1").fetchone()[0]
            st_life.close()

            with closing(UnifiedWitnessStore.open(lpath, readonly=True, cache_kib=CACHE_KIB, use_native=True)) as rd_life:
                ans_surv = rd_life.query(surv_aid, clock="possible", uncertainty_us=WIDTH,
                                         want_intervals=True, want_raw=True, want_groups=True,
                                         mode="directory", window=W, response_slack_us=D)
                assert ans_surv[-1]["pinned_epoch"] == 16
                dropped_raised = False
                try:
                    rd_life.query(surv_aid, as_of_epoch=4, clock="possible", uncertainty_us=WIDTH,
                                  mode="directory", window=W, response_slack_us=D)
                except EpochDroppedError:
                    dropped_raised = True
                if not dropped_raised:
                    raise RuntimeError("Native reader failed to enforce EpochDroppedError after retention GC")

            total_append_ns = t_ing15_ns + t_ep16_ns
            lifecycle = {
                "corpus": "cptc",
                "total_records": len(all_rows),
                "total_raw_payload_bytes": total_raw_bytes,
                "epochs": n_ep,
                "append_total_ms": total_append_ns / 1e6,
                "append_records_per_sec": len(all_rows) / (total_append_ns / 1e9),
                "append_raw_mib_per_sec": (total_raw_bytes / 2**20) / (total_append_ns / 1e9),
                "directory_build_ms": t_dir_ns / 1e6,
                "directory_backfilled_blocks": dir_backfilled,
                "online_epoch16_records": len(batches[15]),
                "online_epoch16_ms": t_ep16_ns / 1e6,
                "page_compact_ms": t_comp_ns / 1e6,
                "compacted_store_mib": size_full_bytes / 2**20,
                "retention_gc_min_epoch": 9,
                "retention_gc_ms": t_gc_ns / 1e6,
                "retention_gc_stats": gc_stats,
                "epoch_dropped_enforced": True,
            }
    finally:
        _clean_readonly_tree(seal_work)

    return {
        "host": cpu_model_info(),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "cpu": cpus,
        "reps": REPS,
        "driver_sha256": {
            k: hash_file(HERE / k)
            for k in ("r7_unified_eval.py", "r5_sql_native.py", "sql_digest.so", "r5_duck_native.py",
                      "duck_digest.so", "cptc_btree.py", "matched_plans.py", "r5_measure.py")
        },
        "engine_sha256": {
            k: hash_file(args.engine_dir / k)
            for k in ("unified_witness_store.py", "_witness_accel.so", "_witness_accel.c",
                      "feasible_parents.py", "sealed_reader.py", "empty_guard.py")
        },
        "equal_native_p3": native_p3_cases,
        "factorized_ablation": factorized_cases,
        "parent_sets": parent_set_cases,
        "c2_c4": c2_c4_cases,
        "lifecycle": lifecycle,
    }


def render_tex(report: dict) -> str:
    p3 = report["equal_native_p3"]
    fac = report["factorized_ablation"]
    ps = report["parent_sets"]
    cc = report["c2_c4"]
    lf = report["lifecycle"]

    lines = [
        "% Auto-generated by experiments/r7_unified_eval.py -- DO NOT EDIT MANUALLY",
        r"\begin{table*}[t]\centering\small",
        r"\caption{Seven-corpus evaluation (medians of nine paired rounds on one pinned physical core; CPTC uses the 512-alert sealed sample). Left: equal-output C-native $P_3$ across all roots (all engines hash raw payloads in C with zero payload bytes crossing Python FFI). Middle: positive-root factorized $P_1{+}C_2$ same-file C11 ablation (\emph{Always}/\emph{Dir.}, \emph{Sweep}/\emph{Dir.}) and cross-engine ratio against metadata-only DuckDB $P_2$. Right: C11 set-valued feasible-parent certification across all roots.}",
        r"\label{tab:r7unified}\setlength{\tabcolsep}{3.8pt}",
        r"\begin{tabular}{lrrrrrrrrrr}\toprule",
        r" & \multicolumn{4}{c}{Equal-output C-native $P_3$ (all roots)} & \multicolumn{2}{c}{Same-file $P_1{+}C_2$} & \multicolumn{1}{c}{vs.\ Duck $P_2$} & \multicolumn{3}{c}{Set-valued parent sets}\\",
        r"\cmidrule(lr){2-5}\cmidrule(lr){6-7}\cmidrule(lr){8-8}\cmidrule(lr){9-11}",
        r"Corpus & Dir.\ ms & B-tree/Dir. & Duck/Dir. & Wins & Always/Dir. & Sweep/Dir. & Duck/Dir. & Feasible edges & Cert.\ (\%) & Time ms\\\midrule",
    ]

    p3_bt_ratios, p3_dk_ratios, fac_alw_ratios, fac_dk_ratios = [], [], [], []
    for case in ALL_CASES:
        c_p3 = p3[case]["all_roots"]
        dir_ms = median(c_p3["vs_all_sql"]["target_batch_ns"]) / 1e6
        bt_r = c_p3["vs_btree"]["batch_median"]
        dk_r = c_p3["vs_duck"]["batch_median"]
        wins = c_p3["vs_all_sql"]["root_wins"]
        n_all = p3[case]["n_all"]
        p3_bt_ratios.append(bt_r)
        p3_dk_ratios.append(dk_r)

        c_fac = fac[case]
        alw_r = c_fac["always_over_dir"]["batch_median"]
        swp_r = c_fac["sweep_over_dir"]["batch_median"]
        dkf_r = c_fac["duck_over_dir"]["batch_median"]
        fac_alw_ratios.append(alw_r)
        fac_dk_ratios.append(dkf_r)

        c_ps = ps[case]
        edges_str = (
            f"{c_ps['total_feasible_edges'] / 1e9:.2f}B"
            if c_ps["total_feasible_edges"] >= 1_000_000_000
            else f"{c_ps['total_feasible_edges']:,}"
        )
        cert_pct = 100.0 * c_ps["certified_share"]
        ps_ms = c_ps["median_ms"]

        lines.append(
            f"{LABELS[case]} & {dir_ms:.2f} & {bt_r:.2f}$\\times$ & {dk_r:.2f}$\\times$ & {wins}/{n_all} & "
            f"{alw_r:.2f}$\\times$ & {swp_r:.2f}$\\times$ & {dkf_r:.2f}$\\times$ & "
            f"{edges_str} & {cert_pct:.1f} & {ps_ms:.2f}" + r"\\"
        )

    lines.extend([
        r"\bottomrule\end{tabular}\end{table*}",
        "",
        r"\begin{table}[t]\centering\small",
        r"\caption{Multi-quantifier contracts ($C_2$ joint vs.\ two-branch split groups; $C_4$ strong/weak skew survival at $b{=}0.5$\,s with directory extremal block skipping) across positive roots.}",
        r"\label{tab:r7contracts}\setlength{\tabcolsep}{2.0pt}",
        r"\begin{tabular}{lrrrrrr}\toprule",
        r"Corpus & $C_2$ jnt & $C_2$ spl & $C_4$ s/w & Skip\% & $C_2$ ms & $C_4$ ms\\\midrule",
    ])

    tot_c2_joint = tot_c2_split = tot_c4_cand = tot_c4_skip = 0
    for case in ALL_CASES:
        c = cc[case]
        tot_c2_joint += c["c2_joint_groups"]
        tot_c2_split += c["c2_split_2_groups"]
        tot_c4_cand += c["c4_candidate_blocks"]
        tot_c4_skip += c["c4_directory_skipped_blocks"]
        lines.append(
            f"{LABELS[case]} & {c['c2_joint_groups']:,} & {c['c2_split_2_groups']:,} & "
            f"{c['c4_strong_surviving_roots']}/{c['c4_weak_surviving_roots']} & "
            f"{100.0 * c['c4_skip_rate']:.1f} & {c['c2_batch_ms']:.2f} & {c['c4_batch_ms']:.2f}" + r"\\"
        )
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}",
        "",
        f"\\newcommand{{\\rsevenBtreeMin}}{{{min(p3_bt_ratios):.2f}}}",
        f"\\newcommand{{\\rsevenBtreeMax}}{{{max(p3_bt_ratios):.2f}}}",
        f"\\newcommand{{\\rsevenDuckMin}}{{{min(p3_dk_ratios):.2f}}}",
        f"\\newcommand{{\\rsevenDuckMax}}{{{max(p3_dk_ratios):.2f}}}",
        f"\\newcommand{{\\rsevenFacAlwaysMin}}{{{min(fac_alw_ratios):.2f}}}",
        f"\\newcommand{{\\rsevenFacAlwaysMax}}{{{max(fac_alw_ratios):.2f}}}",
        f"\\newcommand{{\\rsevenFacDuckMin}}{{{min(fac_dk_ratios):.2f}}}",
        f"\\newcommand{{\\rsevenFacDuckMax}}{{{max(fac_dk_ratios):.2f}}}",
        f"\\newcommand{{\\rsevenCamlEdgesB}}{{{ps['caml']['total_feasible_edges'] / 1e9:.2f}}}",
        f"\\newcommand{{\\rsevenCamlPsMs}}{{{ps['caml']['median_ms']:.1f}}}",
        f"\\newcommand{{\\rsevenCfourSkipPct}}{{{100.0 * tot_c4_skip / max(1, tot_c4_cand):.1f}}}",
        f"\\newcommand{{\\rsevenAppendKps}}{{{lf['append_records_per_sec'] / 1e3:.1f}}}",
        f"\\newcommand{{\\rsevenAppendMibPs}}{{{lf['append_raw_mib_per_sec']:.1f}}}",
        f"\\newcommand{{\\rsevenGcMs}}{{{lf['retention_gc_ms']:.1f}}}",
    ])
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("revision", "cptc-source", "stores", "copy-dir", "engine-dir", "matched", "sealed-result"):
        ap.add_argument("--" + name, type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tex", type=Path, required=True)
    ap.add_argument("--cpus", type=int, default=4)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if args.check:
        data = json.loads(args.out.read_bytes())
        expected_tex = render_tex(data)
        if args.tex.read_text(encoding="utf-8") != expected_tex:
            raise ValueError("generated_r7_unified.tex differs from results/r7_unified_eval.json")
        print("Verified R7 unified 7-corpus evaluation JSON and LaTeX tables.")
        return

    for req in ("revision", "cptc_source", "stores", "copy_dir", "engine_dir", "matched", "sealed_result"):
        if getattr(args, req) is None:
            ap.error(f"Missing --{req.replace('_', '-')}")
    os.sched_setaffinity(0, [args.cpus])
    cpus = sorted(os.sched_getaffinity(0))
    report = evaluate_all(args, cpus)
    tex = render_tex(report)
    save(args.out, report)
    args.tex.parent.mkdir(parents=True, exist_ok=True)
    args.tex.write_text(tex, encoding="utf-8")
    print("Completed R7 unified 7-corpus evaluation ->", args.out, flush=True)


if __name__ == "__main__":
    main()
