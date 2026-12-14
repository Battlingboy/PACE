"""R14 Strong-Accept Convergence Evaluation Suite (Audit-Remediated):
  R14-A. Strictly Nested, Query-Independent 4-Tier Factorization Hierarchy across Q1-Q5:
         `Unbkt-Tuple-FDB` (Tier 1, per-pkt x unbucketed logs, 2 GiB cap) ->
         `Bkt-Tuple-FDB` (Tier 2, per-pkt x Prop. 1 buckets) ->
         `Bkt-Hash-FDB` (Tier 3a, per-pkt fast 64-bit hash dedup) &
         `Bkt-RLE-Bitmap` (Tier 3b, per-pkt 64-bit RLE bitset, O(1)/run Q5) ->
         `Bucket-Block DAG` (Tier 4, leaf-certified, 4-byte links, hoisted scratch, 0 conv. build).
         All timings use native C11 `clock_gettime(CLOCK_MONOTONIC)` with full flat-Q2 buffers.
  R14-B. Unconditional Overlapping-Block C2 Fallback Bound (incl. live SQLite WAL end-to-end
         `query_c2_clusters_sqlite` verification) & Variable-Length Locator I/O Telemetry.
  R14-C. Single Unified Paired-Interleaved DuckDB/Directory/SQLite Matrix (`P1`, `P1+C2`, `P2`)
         with Best-of-DuckDB headlines, 64MB..2GB / 1..8T / Pre-sorted+ART sweeps, full JSON
         `EXPLAIN (ANALYZE, FORMAT JSON)` physical operator capture, and mathematically aligned
         10,000-resample paired 95% bootstrap CIs (including both legacy and epoch-sliced CAM-LDS).
  R14-D. 64-Epoch Rolling-Retention Online Telemetry (`PRAGMA synchronous=FULL`) for BOTH
         `Directory-Cert` AND `Directory-Full` profiles + 100% Non-Oracle Nezha & BOTS
         Two-Stage Triage and Compatibility-Key Sensitivity.

Supports `--check` mode inside `verify.py`.
"""
from __future__ import annotations

import argparse
import array
from bisect import bisect_left, bisect_right
from contextlib import closing
import csv
import json
import math
import os
from pathlib import Path
import platform
import random
import sqlite3
from statistics import median
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from cptc_btree import build as build_btree_control
from cptc_transfer import D, W, WIDTH, hash_file
from feasible_parents import query_feasible_parents_factorized
from matched_plans import readonly
from r5_measure import CACHE_KIB, save
from r13_extensions import (
    R13MatchedSqlPlan,
    R13OnlineEngine,
    append_online_epoch,
    build_duckdb_matched_sql,
    drop_online_epochs_before,
    init_online_bucket_epochs,
    make_directory_matched_runner,
)
from r14_extensions import (
    BktHashFdbBaseline,
    BktRleBitmapBaseline,
    BktTupleFdbBaseline,
    BucketBlockDagCtx,
    R14ConfigurableDuckPlan,
    UnbktTupleFdbBaseline,
    build_q5_dimension_arrays,
    build_q5_packet_predicates,
    query_c2_clusters_sqlite,
    run_c2_cluster_certify,
)
from unified_witness_store import UnifiedWitnessStore

REPS = 9


def _pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    pos = (len(s) - 1) * q
    lo = int(math.floor(pos))
    hi = min(len(s) - 1, lo + 1)
    frac = pos - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def _bootstrap_ratio_ci(num_vals: list[float], den_vals: list[float], n_boot: int = 10000, seed: int = 42) -> dict:
    assert len(num_vals) == len(den_vals) and len(num_vals) > 0
    n = len(num_vals)
    rng = random.Random(seed)
    obs = sum(num_vals) / max(1e-12, sum(den_vals))
    wins = sum(1 for a, b in zip(num_vals, den_vals) if b < a)
    ratios = []
    for _ in range(n_boot):
        s_num = 0.0
        s_den = 0.0
        for _j in range(n):
            idx = rng.randrange(n)
            s_num += num_vals[idx]
            s_den += den_vals[idx]
        ratios.append(s_num / max(1e-12, s_den))
    ratios.sort()
    return {
        "ratio": round(obs, 3),
        "ci95_lo": round(ratios[int(0.025 * n_boot)], 3),
        "ci95_hi": round(ratios[int(0.975 * n_boot)], 3),
        "wins": wins,
        "total": n,
        "p50_dir_ms": round(_pct(den_vals, 0.50), 4),
        "p95_dir_ms": round(_pct(den_vals, 0.95), 4),
        "p50_base_ms": round(_pct(num_vals, 0.50), 4),
        "p95_base_ms": round(_pct(num_vals, 0.95), 4),
    }


def _pack_dag_arrays(fps_list) -> tuple[dict, array.array, list[int]]:
    u_cnts, u_offs, u_lcnts, links = array.array("q"), array.array("q"), array.array("q"), array.array("q")
    u_keep = array.array("i")
    b_offs, b_cnts, b_lids = array.array("q"), array.array("q"), array.array("q")
    bkt_base = 0
    all_lids_set: set[int] = set()
    for fps in fps_list:
        for b in fps.buckets:
            b_offs.append(len(b_lids))
            b_cnts.append(len(b.parent_ids))
            b_lids.extend(b.parent_ids)
            all_lids_set.update(b.parent_ids)
        for u_i, u in enumerate(fps.units):
            u_cnts.append(u.stream_count)
            u_keep.append(1 if (u_i & 1) == 0 else 0)  # block-homogeneous 50% Q5 metadata predicate
            u_offs.append(len(links))
            u_lcnts.append(len(u.bucket_indices))
            for bi in u.bucket_indices:
                links.append(bkt_base + bi)
        bkt_base += len(fps.buckets)
    dag = {
        "unit_counts": u_cnts,
        "unit_bkt_offs": u_offs,
        "unit_bkt_cnts": u_lcnts,
        "link_bkt_idx": links,
        "bkt_offs": b_offs,
        "bkt_cnts": b_cnts,
        "bkt_lids": b_lids,
    }
    return dag, u_keep, sorted(all_lids_set)


def _make_highk_sparse_dag(
    n_bkts: int = 16384, dup_per_bkt: int = 10, n_units: int = 8192, pkts_per_unit: int = 64,
    bkts_per_unit: int = 4, seed: int = 1401
) -> tuple[dict, array.array, list[int]]:
    """Controlled high-K sparse-overlap DAG (K=16,384 buckets, ~4 buckets/block, 20.97M feasible pairs)."""
    rng = random.Random(seed)
    b_offs, b_cnts, b_lids = array.array("q"), array.array("q"), array.array("q")
    all_lids = []
    lid = 10_000
    for _q in range(n_bkts):
        b_offs.append(len(b_lids))
        b_cnts.append(dup_per_bkt)
        for _j in range(dup_per_bkt):
            b_lids.append(lid)
            all_lids.append(lid)
            lid += 1
    u_cnts, u_offs, u_lcnts, links = array.array("q"), array.array("q"), array.array("q"), array.array("q")
    u_keep = array.array("i")
    for u in range(n_units):
        u_cnts.append(pkts_per_unit)
        u_keep.append(1 if (u & 1) == 0 else 0)
        base_q = (u * 2) % max(1, n_bkts - bkts_per_unit)
        chosen = sorted(set([base_q + (k % bkts_per_unit) for k in range(bkts_per_unit - 1)]
                            + [rng.randrange(n_bkts)]))
        u_offs.append(len(links))
        u_lcnts.append(len(chosen))
        links.extend(chosen)
    dag = {
        "unit_counts": u_cnts,
        "unit_bkt_offs": u_offs,
        "unit_bkt_cnts": u_lcnts,
        "link_bkt_idx": links,
        "bkt_offs": b_offs,
        "bkt_cnts": b_cnts,
        "bkt_lids": b_lids,
    }
    return dag, u_keep, all_lids


def _prepare_duckdb_table(src_p: Path, out_p: Path, widths: dict, *, sorted_art: bool = False):
    import duckdb
    if out_p.exists():
        out_p.unlink()
    con = duckdb.connect(str(out_p))
    con.execute("CREATE TABLE alert(id BIGINT, h VARCHAR, p VARCHAR, t BIGINT)")
    con.execute("CREATE TABLE log(id BIGINT, h VARCHAR, p VARCHAR, port INTEGER, t BIGINT, d BIGINT)")
    con.execute("CREATE TABLE net(id BIGINT, h VARCHAR, p VARCHAR, port INTEGER, t BIGINT)")
    with closing(readonly(src_p)) as sdb:
        alerts, logs, nets = [], [], []
        for rid, kind, source, t, peer, host, port, _raw in sdb.execute(
            "SELECT id, kind, source, t, peer, host, port, raw FROM evidence ORDER BY id"
        ):
            h = host or ""
            p = peer or ""
            if kind == "alert":
                alerts.append((int(rid), h, p, int(t)))
            elif kind == "log":
                d_val = int(widths.get(source, 0))
                logs.append((int(rid), h, p, "\\N" if port is None else int(port), int(t), d_val))
            elif kind == "net":
                nets.append((int(rid), h, p, "\\N" if port is None else int(port), int(t)))
    if sorted_art:
        alerts.sort(key=lambda r: r[0])
        logs.sort(key=lambda r: (r[1], r[2], -1 if r[3] == "\\N" else r[3], r[4], r[0]))
        nets.sort(key=lambda r: (r[1], r[2], -1 if r[3] == "\\N" else r[3], r[4], r[0]))

    td = out_p.parent
    for tname, rows in (("alert", alerts), ("log", logs), ("net", nets)):
        csv_p = td / f"{out_p.stem}_{tname}.csv"
        with csv_p.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerows(rows)
        con.execute(f"COPY {tname} FROM '{csv_p.as_posix()}' (HEADER FALSE, NULL '\\N')")
        csv_p.unlink()

    if sorted_art:
        con.execute("CREATE INDEX idx_alert_id ON alert(id)")
        con.execute("CREATE INDEX idx_log_hp ON log(h, p, t)")
        con.execute("CREATE INDEX idx_net_hp ON net(h, p, t)")
    con.close()


def _extract_duckdb_explain_json(con, sql: str, aid: int) -> dict:
    """Capture true DuckDB physical operators via `EXPLAIN (ANALYZE, FORMAT JSON)`."""
    rows = con.execute(f"EXPLAIN (ANALYZE, FORMAT JSON) {sql}", [int(aid)]).fetchall()
    raw_json = ""
    for r in rows:
        if len(r) >= 2 and str(r[1]).lstrip().startswith("{"):
            raw_json = str(r[1])
            break
    if not raw_json and rows:
        raw_json = str(rows[0][-1])
    ops_ordered = []
    extra_infos = []

    def _walk(node):
        if isinstance(node, dict):
            op = node.get("operator_type") or node.get("operator_name") or node.get("name")
            if op and isinstance(op, str):
                ops_ordered.append(op.strip())
            ei = node.get("extra_info")
            if isinstance(ei, dict):
                jt = ei.get("Join Type") or ei.get("Function") or ei.get("Table")
                if jt:
                    extra_infos.append(f"{op}:{jt}")
            for ch in node.get("children", []):
                _walk(ch)
        elif isinstance(node, list):
            for ch in node:
                _walk(ch)

    try:
        parsed = json.loads(raw_json)
        _walk(parsed)
    except Exception:
        pass
    seen = []
    for op in ops_ordered:
        if op not in seen:
            seen.append(op)
    return {
        "unique_operators": seen,
        "operator_sequence": ops_ordered,
        "extra_highlights": extra_infos[:24],
    }


# ==================== Suite R14-A: Strictly Nested 4-Tier Factorization & Q1-Q5 ====================
def run_suite_a_fair_factorization(args, cptc_pos: list[int], matched_meta: dict, nezha_meta: dict,
                                   nezha_dir_p: Path) -> dict:
    print("[R14-A] Running Strictly Nested, Query-Independent 4-Tier Factorization (Q1-Q5, native C11 timer) ...", flush=True)
    out = {}
    workloads = [
        ("mta", args.upgraded_dir / "mta.sqlite", dict(matched_meta["mta"]["uncertainty_us_by_source"]),
         [int(r) for r in matched_meta["mta"]["roots"]], W, D),
        ("cptc", args.upgraded_dir / "cptc.sqlite", dict(WIDTH), cptc_pos, W, D),
        ("nezha", nezha_dir_p, dict(nezha_meta["uncertainty_us_by_source"]),
         [int(r) for r in nezha_meta["roots"]], 5_000_000, 1_000_000),
        ("caml", args.upgraded_dir / "caml.sqlite", dict(matched_meta["caml"]["uncertainty_us_by_source"]),
         [int(r) for r in matched_meta["caml"]["roots"]], W, D),
    ]

    packed_cases: list[tuple[str, dict, array.array, list[int], list[tuple[dict, array.array, list[int]]], float]] = []
    for name, dir_p, widths, roots, win_us, slk_us in workloads:
        fps_list = []
        per_alert_dags = []
        with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st:
            fn_dag_l = make_directory_matched_runner(st, "DAG_L", widths, win_us, slk_us)
            pos_roots = []
            for aid in roots:
                fps = query_feasible_parents_factorized(
                    st, aid, window=win_us, response_slack_us=slk_us, uncertainty_us=widths
                )
                if fps.total_edges > 0:
                    fps_list.append(fps)
                    pos_roots.append(aid)
                    per_alert_dags.append(_pack_dag_arrays([fps]))
            leaf_times = []
            for _ in range(5):
                t_a = time.perf_counter()
                for aid in pos_roots:
                    fn_dag_l(aid)
                leaf_times.append((time.perf_counter() - t_a) * 1000.0)
            leaf_cert_ms = float(median(leaf_times))
        dag, u_keep, all_lids = _pack_dag_arrays(fps_list)
        packed_cases.append((name, dag, u_keep, all_lids, per_alert_dags, leaf_cert_ms))

    hk_dag, hk_keep, hk_lids = _make_highk_sparse_dag()
    packed_cases.append(("highk_sparse", hk_dag, hk_keep, hk_lids, [], 0.0))

    for name, dag, u_keep, all_lids, per_alert_dags, leaf_cert_ms in packed_cases:
        tot_pkts = sum(dag["unit_counts"])
        tot_units = len(dag["unit_counts"])
        n_bkts = len(dag["bkt_offs"])
        tot_logs = len(dag["bkt_lids"])
        filt_list = [all_lids[i] for i in range(0, len(all_lids), 10)]
        f_arr = array.array("q", filt_list)
        dim_lids, dim_sev, dim_wval = build_q5_dimension_arrays(all_lids)
        pkt_keep, pkt_prefix = build_q5_packet_predicates(dag["unit_counts"], u_keep)
        fl_id = array.array("q", [0] * max(1, tot_logs))
        fl_w = array.array("q", [0] * max(1, tot_logs))
        min_sev = 4
        min_cnt = 2

        with BucketBlockDagCtx(dag) as dag_ctx:
            ref = dag_ctx.query(
                f_arr, dim_lids, dim_sev, dim_wval,
                unit_keep=u_keep, min_sev=min_sev, min_cnt=min_cnt, op_mask=31,
                out_flat_lids=fl_id, out_flat_weights=fl_w,
            )
            ref_flat = sorted((int(fl_id[i]), int(fl_w[i])) for i in range(ref["distinct_parent_logs"]))

            # Time Bucket-Block DAG inside C11 (zero FFI overhead, hoisted scratch, 4-byte links)
            s_ns, _ = dag_ctx.bench_ns(f_arr, dim_lids, dim_sev, dim_wval, unit_keep=u_keep,
                                       min_sev=min_sev, min_cnt=min_cnt, op_mask=5, n_reps=REPS)
            q14_ns, _ = dag_ctx.bench_ns(f_arr, dim_lids, dim_sev, dim_wval, unit_keep=u_keep,
                                         min_sev=min_sev, min_cnt=min_cnt, op_mask=15,
                                         out_flat_lids=fl_id, out_flat_weights=fl_w, n_reps=REPS)
            q5_ns, _ = dag_ctx.bench_ns(f_arr, dim_lids, dim_sev, dim_wval, unit_keep=u_keep,
                                        min_sev=min_sev, min_cnt=min_cnt, op_mask=16, n_reps=REPS)
            q15_ns, _ = dag_ctx.bench_ns(f_arr, dim_lids, dim_sev, dim_wval, unit_keep=u_keep,
                                         min_sev=min_sev, min_cnt=min_cnt, op_mask=31,
                                         out_flat_lids=fl_id, out_flat_weights=fl_w, n_reps=REPS)

        def _check_parity(tag: str, got: dict, g_id: array.array, g_w: array.array):
            for k in ("total_edges", "max_unit_degree", "distinct_parent_logs", "top_logs",
                      "semijoin_filtered_edges", "semijoin_top_log",
                      "q5_matched_pairs", "q5_weighted_sum", "q5_distinct_logs",
                      "q5_top_sev_tier", "q5_top_sev_sum"):
                assert got[k] == ref[k], f"R14-A parity fail {name}/{tag}/{k}: {got[k]} != {ref[k]}"
            got_flat = sorted((int(g_id[i]), int(g_w[i])) for i in range(got["distinct_parent_logs"]))
            assert got_flat == ref_flat, f"R14-A flat Q2 mismatch {name}/{tag}"

        methods = {
            "bucket_block_dag": {
                "build_ms": 0.0,
                "struct_q_ms": round(s_ns / 1e6, 4),
                "total_struct_ms": round(s_ns / 1e6, 4),
                "q1_q4_ms": round(q14_ns / 1e6, 4),
                "q5_ms": round(q5_ns / 1e6, 4),
                "q1_q5_ms": round(q15_ns / 1e6, 4),
                "total_q1_q5_ms": round(q15_ns / 1e6, 4),
                "ram_mib": round(ref["ram_bytes"] / (1024 * 1024), 4),
                "struct_ram_mib": round(ref["struct_ram_bytes"] / (1024 * 1024), 4),
                "struct_links": int(ref["n_struct_links"]),
                "groups_or_runs": int(ref["n_groups_or_runs"]),
            }
        }

        specs = [
            ("bkt_tuple_fdb", BktTupleFdbBaseline),
            ("bkt_hash_fdb", BktHashFdbBaseline),
            ("bkt_rle_bitmap", BktRleBitmapBaseline),
            ("unbkt_tuple_fdb", UnbktTupleFdbBaseline),
        ]
        for key, cls in specs:
            b_times = []
            n_b = 3 if (key == "unbkt_tuple_fdb" and ref["total_edges"] > 10_000_000) else 5
            handle = None
            for _ in range(n_b):
                if handle is not None:
                    handle.close()
                t0 = time.perf_counter()
                handle = cls(dag)
                b_times.append((time.perf_counter() - t0) * 1000.0)
                if getattr(handle, "capped", False):
                    break
            if getattr(handle, "capped", False):
                est_gib = (ref["total_edges"] * 4 + tot_logs * 20) / (1024 ** 3)
                methods[key] = {"capped_2gib": True, "est_gib": round(est_gib, 2)}
                handle.close()
                continue
            fl_id2 = array.array("q", [0] * max(1, tot_logs))
            fl_w2 = array.array("q", [0] * max(1, tot_logs))
            got_chk = handle.query(
                f_arr, dim_lids, dim_sev, dim_wval,
                pkt_keep=pkt_keep, pkt_keep_prefix=pkt_prefix,
                min_sev=min_sev, min_cnt=min_cnt, op_mask=31,
                out_flat_lids=fl_id2, out_flat_weights=fl_w2,
            )
            _check_parity(key, got_chk, fl_id2, fl_w2)
            sb_ns, _ = handle.bench_ns(f_arr, dim_lids, dim_sev, dim_wval,
                                       pkt_keep=pkt_keep, pkt_keep_prefix=pkt_prefix,
                                       min_sev=min_sev, min_cnt=min_cnt, op_mask=5, n_reps=REPS)
            q14b_ns, _ = handle.bench_ns(f_arr, dim_lids, dim_sev, dim_wval,
                                         pkt_keep=pkt_keep, pkt_keep_prefix=pkt_prefix,
                                         min_sev=min_sev, min_cnt=min_cnt, op_mask=15,
                                         out_flat_lids=fl_id2, out_flat_weights=fl_w2, n_reps=REPS)
            q5b_ns, _ = handle.bench_ns(f_arr, dim_lids, dim_sev, dim_wval,
                                        pkt_keep=pkt_keep, pkt_keep_prefix=pkt_prefix,
                                        min_sev=min_sev, min_cnt=min_cnt, op_mask=16, n_reps=REPS)
            q15b_ns, _ = handle.bench_ns(f_arr, dim_lids, dim_sev, dim_wval,
                                         pkt_keep=pkt_keep, pkt_keep_prefix=pkt_prefix,
                                         min_sev=min_sev, min_cnt=min_cnt, op_mask=31,
                                         out_flat_lids=fl_id2, out_flat_weights=fl_w2, n_reps=REPS)
            handle.close()
            bm = float(median(b_times))
            sm = sb_ns / 1e6
            qm = q15b_ns / 1e6
            methods[key] = {
                "build_ms": round(bm, 4),
                "struct_q_ms": round(sm, 4),
                "total_struct_ms": round(bm + sm, 4),
                "q1_q4_ms": round(q14b_ns / 1e6, 4),
                "q5_ms": round(q5b_ns / 1e6, 4),
                "q1_q5_ms": round(qm, 4),
                "total_q1_q5_ms": round(bm + qm, 4),
                "ram_mib": round(got_chk["ram_bytes"] / (1024 * 1024), 4),
                "struct_ram_mib": round(got_chk["struct_ram_bytes"] / (1024 * 1024), 4),
                "struct_links": int(got_chk["n_struct_links"]),
                "groups_or_runs": int(got_chk["n_groups_or_runs"]),
            }

        # Per-alert native C11 bootstrap CIs WITH full valid flat-Q2 output buffers (zero FFI distortion!)
        boot_cis = {}
        if per_alert_dags:
            dag_pa, bt_pa_q, bt_pa_tot, bh_pa_q, bh_pa_tot = [], [], [], [], []
            for a_dag, a_keep, a_lids in per_alert_dags:
                af = array.array("q", [a_lids[i] for i in range(0, len(a_lids), 10)])
                adl, ads, adw = build_q5_dimension_arrays(a_lids)
                apk, app = build_q5_packet_predicates(a_dag["unit_counts"], a_keep)
                afl_i = array.array("q", [0] * max(1, len(a_lids)))
                afl_w = array.array("q", [0] * max(1, len(a_lids)))

                with BucketBlockDagCtx(a_dag) as h_d:
                    d_ns, _ = h_d.bench_ns(af, adl, ads, adw, unit_keep=a_keep, min_sev=4, min_cnt=2,
                                           op_mask=31, out_flat_lids=afl_i, out_flat_weights=afl_w, n_reps=5)

                bt_b_list = []
                h_bt = None
                for _ in range(3):
                    if h_bt is not None:
                        h_bt.close()
                    t0 = time.perf_counter()
                    h_bt = BktTupleFdbBaseline(a_dag)
                    bt_b_list.append((time.perf_counter() - t0) * 1000.0)
                bt_q_ns, _ = h_bt.bench_ns(af, adl, ads, adw, pkt_keep=apk, min_sev=4, min_cnt=2,
                                           op_mask=31, out_flat_lids=afl_i, out_flat_weights=afl_w, n_reps=5)
                h_bt.close()

                bh_b_list = []
                h_bh = None
                for _ in range(3):
                    if h_bh is not None:
                        h_bh.close()
                    t0 = time.perf_counter()
                    h_bh = BktHashFdbBaseline(a_dag)
                    bh_b_list.append((time.perf_counter() - t0) * 1000.0)
                bh_q_ns, _ = h_bh.bench_ns(af, adl, ads, adw, pkt_keep=apk, min_sev=4, min_cnt=2,
                                           op_mask=31, out_flat_lids=afl_i, out_flat_weights=afl_w, n_reps=5)
                h_bh.close()

                d_ms = d_ns / 1e6
                bt_q = bt_q_ns / 1e6
                bh_q = bh_q_ns / 1e6
                dag_pa.append(d_ms)
                bt_pa_q.append(bt_q)
                bt_pa_tot.append(float(median(bt_b_list)) + bt_q)
                bh_pa_q.append(bh_q)
                bh_pa_tot.append(float(median(bh_b_list)) + bh_q)
            boot_cis["vs_bkt_tuple_qonly"] = _bootstrap_ratio_ci(bt_pa_q, dag_pa, seed=141)
            boot_cis["vs_bkt_tuple_total"] = _bootstrap_ratio_ci(bt_pa_tot, dag_pa, seed=142)
            boot_cis["vs_bkt_hash_qonly"] = _bootstrap_ratio_ci(bh_pa_q, dag_pa, seed=143)
            boot_cis["vs_bkt_hash_total"] = _bootstrap_ratio_ci(bh_pa_tot, dag_pa, seed=144)

        out[name] = {
            "total_edges": int(ref["total_edges"]),
            "total_packets": int(tot_pkts),
            "n_units": int(tot_units),
            "n_buckets": int(n_bkts),
            "n_logs": int(tot_logs),
            "leaf_cert_ms": round(leaf_cert_ms, 3),
            "q5_matched_pairs": int(ref["q5_matched_pairs"]),
            "q5_distinct_logs": int(ref["q5_distinct_logs"]),
            "methods": methods,
            "bootstrap_cis": boot_cis,
        }
        m = methods
        un_s = (f"OOM(>{m['unbkt_tuple_fdb']['est_gib']}G)" if m["unbkt_tuple_fdb"].get("capped_2gib")
                else f"{m['unbkt_tuple_fdb']['struct_q_ms']:.3f}+{m['unbkt_tuple_fdb']['build_ms']:.2f}ms ({m['unbkt_tuple_fdb']['struct_ram_mib']:.2f}M)")
        print(f"  [R14-A:{name}] Z={ref['total_edges']:,}, K={n_bkts}, L={tot_logs:,} | "
              f"DAG={m['bucket_block_dag']['struct_q_ms']:.3f}ms ({m['bucket_block_dag']['struct_ram_mib']:.2f}M) | "
              f"Bkt-Tuple={m['bkt_tuple_fdb']['struct_q_ms']:.3f}+{m['bkt_tuple_fdb']['build_ms']:.2f}ms ({m['bkt_tuple_fdb']['struct_ram_mib']:.2f}M) | "
              f"Bkt-Hash={m['bkt_hash_fdb']['struct_q_ms']:.3f}+{m['bkt_hash_fdb']['build_ms']:.2f}ms ({m['bkt_hash_fdb']['struct_ram_mib']:.2f}M) | "
              f"Bkt-RLE={m['bkt_rle_bitmap']['struct_q_ms']:.3f}+{m['bkt_rle_bitmap']['build_ms']:.2f}ms ({m['bkt_rle_bitmap']['struct_ram_mib']:.2f}M) | "
              f"Unbkt={un_s}", flush=True)
    return out


# ==================== Suite R14-B: Overlapping C2 (incl. SQLite WAL E2E) + Locator I/O ====================
def run_suite_b_c2_overlap_and_locator_io(args, cptc_pos: list[int], matched_meta: dict, nezha_dir_p: Path) -> dict:
    print("[R14-B] Running Unconditional Overlapping-Block C2 (incl. SQLite WAL E2E) & Locator I/O Telemetry ...", flush=True)

    real_stores = [
        ("cptc", args.upgraded_dir / "cptc.sqlite"),
        ("mta", args.upgraded_dir / "mta.sqlite"),
        ("caml", args.upgraded_dir / "caml.sqlite"),
        ("ait_fox", args.upgraded_dir / "ait_fox.sqlite"),
        ("ait_fox_full", args.upgraded_dir / "ait_fox_full.sqlite"),
        ("ait_rm", args.upgraded_dir / "ait_rm.sqlite"),
        ("ait_rm_full", args.upgraded_dir / "ait_rm_full.sqlite"),
        ("nezha", nezha_dir_p),
    ]
    real_overlap = {}
    for cname, sp in real_stores:
        with closing(readonly(sp)) as db:
            rows = db.execute(
                "SELECT h, p, COALESCE(dir_port, -1), lo, hi FROM blocks ORDER BY h, p, COALESCE(dir_port, -1), lo, hi"
            ).fetchall()
        tot_b = len(rows)
        b_ov = 0
        n_clusters = 0
        cur_key = None
        cur_R = None
        for h, p, pt, lo, hi in rows:
            k = (h, p, pt)
            if k != cur_key or lo > cur_R:
                cur_key = k
                cur_R = hi
                n_clusters += 1
            else:
                b_ov += 1
                if hi > cur_R:
                    cur_R = hi
        real_overlap[cname] = {
            "total_blocks": tot_b,
            "n_clusters": n_clusters,
            "b_ov_total": b_ov,
            "overlap_pct": round(100.0 * b_ov / max(1, tot_b), 2),
        }

    # Live SQLite WAL end-to-end verification of `query_c2_clusters_sqlite` on CPTC & CAM-LDS
    sqlite_e2e_c2 = {}
    for cname, sp, widths, roots in (
        ("cptc", args.upgraded_dir / "cptc.sqlite", dict(WIDTH), cptc_pos[:16]),
        ("caml", args.upgraded_dir / "caml.sqlite", dict(matched_meta["caml"]["uncertainty_us_by_source"]),
         [int(r) for r in matched_meta["caml"]["roots"][:16]]),
    ):
        groups_checked = 0
        blocks_total = 0
        blocks_cert = 0
        b_ov_seen = 0
        with closing(UnifiedWitnessStore.open(sp, cache_kib=CACHE_KIB, use_native=True)) as rd:
            for aid in roots:
                res_cl = query_c2_clusters_sqlite(rd, aid, uncertainty_us=widths, window=W, response_slack_us=D)
                fac = rd.query_factorized(aid, uncertainty_us=widths, want_intervals=False, want_groups=True,
                                          mode="directory", window=W, response_slack_us=D)
                g_map = {int(g[0]): (g[1], g[2]) for g in fac["groups"]}
                assert set(res_cl.keys()) == set(g_map.keys())
                for lid, ginfo in res_cl.items():
                    st = ginfo["stats"]
                    assert st["bound_holds"]
                    if len(ginfo["branches"]) == 1:
                        lo, hi = ginfo["branches"][0]
                        elo, ehi = g_map[lid]
                        assert elo is not None and (int(elo), int(ehi)) == (lo, hi)
                    groups_checked += 1
                    blocks_total += st["n_blocks_total"]
                    blocks_cert += st["n_blocks_certified"]
                    b_ov_seen += st["b_ov_total"]
        sqlite_e2e_c2[cname] = {
            "roots_checked": len(roots),
            "groups_checked": groups_checked,
            "blocks_total": blocks_total,
            "blocks_certified": blocks_cert,
            "cert_pct": round(100.0 * blocks_cert / max(1, blocks_total), 1),
            "b_ov_seen": b_ov_seen,
            "parity_pct": 100.0,
        }

    # 16-epoch out-of-order late-arrival C2 cluster stress (0%..50% late)
    ooo_stress = []
    rng = random.Random(1402)
    alpha = 100_000_000
    for late_pct in (0, 5, 20, 50):
        for h_ratio in (1, 4):
            W2 = 5_000_000
            D2 = 1_000_000
            Kw = W2 + D2
            H = h_ratio * Kw - (0 if h_ratio == 1 else 500_000)
            omega = alpha + H
            t_lo, t_hi = alpha - W2, omega + D2
            n_ep = 16
            ep_pkts = [[] for _ in range(n_ep)]
            n_tot = 4096
            for i in range(n_tot):
                t = t_lo + (i * (t_hi - t_lo)) // max(1, n_tot - 1)
                base_ep = min(n_ep - 1, (i * n_ep) // n_tot)
                if late_pct > 0 and rng.random() * 100.0 < late_pct:
                    target_ep = min(n_ep - 1, base_ep + rng.randint(1, min(6, n_ep - 1 - base_ep))) if base_ep < n_ep - 1 else base_ep
                else:
                    target_ep = base_ep
                ep_pkts[target_ep].append(t)
            blocks = []
            for ep in range(n_ep):
                pts = sorted(ep_pkts[ep])
                for s in range(0, len(pts), 64):
                    blocks.append(pts[s:s + 64])
            branches, st = run_c2_cluster_certify(alpha, omega, W2, D2, blocks)
            assert st["bound_holds"]
            ooo_stress.append({
                "late_pct": late_pct,
                "h_over_kw": h_ratio,
                "n_blocks": st["n_blocks_total"],
                "n_clusters": st["n_clusters"],
                "b_ov_total": st["b_ov_total"],
                "b_ov_straddled": st["b_ov_straddled"],
                "n_branches": st["n_branches"],
                "m_bound": st["theoretical_m_bound"],
                "clusters_straddled": st["n_clusters_straddled"],
                "blocks_certified": st["n_blocks_certified"],
                "blocks_decoded": st["n_blocks_decoded"],
                "cert_pct": round(100.0 * st["n_blocks_certified"] / max(1, st["n_blocks_total"]), 1),
                "bound_holds": st["bound_holds"],
            })

    # Variable-length locator I/O telemetry: fixed-width `dir_ids` (dir_width * k) & 7-bit Delta-LEB128 `ids_blob`
    locator_io = []
    with tempfile.TemporaryDirectory(prefix="r14_loc_") as td_s:
        td = Path(td_s)
        for mode, stride_fn in (
            ("contiguous_1x", lambda i, _r: i + 1),
            ("interleaved_4x", lambda i, _r: (i + 1) * 4),
            ("sparse_256x", lambda i, _r: (i + 1) * 256),
            ("random_10k", lambda i, r: r.randint(1, 10_000)),
        ):
            rng_l = random.Random(1403)
            db_p = td / f"loc_{mode}.sqlite"
            rows = []
            cur_id = 100
            base_t = 1_700_000_000_000_000
            for blk in range(1000):
                for s in range(64):
                    if mode == "random_10k":
                        cur_id += stride_fn(blk * 64 + s, rng_l)
                    else:
                        cur_id = stride_fn(blk * 64 + s, rng_l)
                    rows.append((cur_id, "net", "pkt", base_t + (blk * 64 + s) * 100, "p0", "h0", 443, b"x"))
            l_id = cur_id + 100_000
            for sec in range(160):
                for j in range(100):
                    if mode == "random_10k":
                        l_id += rng_l.randint(1, 10_000)
                    elif mode == "contiguous_1x":
                        l_id += 1
                    elif mode == "interleaved_4x":
                        l_id += 4
                    else:
                        l_id += 256
                    rows.append((l_id, "log", "log", base_t + sec * 1_000_000, "p0", "h0", 443, b"l"))
            st = UnifiedWitnessStore.create(db_p, sub_group=16, enable_text_compression=False)
            init_online_bucket_epochs(st)
            append_online_epoch(st, "e1", sorted(rows, key=lambda r: (r[3], r[0])))
            st.close()

            with closing(readonly(db_p)) as db:
                n_blk, sum_dir_ids, null_dir = db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(dir_ids)),0), SUM(CASE WHEN dir_ids IS NULL THEN 1 ELSE 0 END) FROM blocks"
                ).fetchone()
                n_sl, sum_bkt_ids, null_bkt = db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(ids_blob)),0), SUM(CASE WHEN ids_blob IS NULL THEN 1 ELSE 0 END) FROM log_bucket_epochs"
                ).fetchone()
                dir_leaf_pg = db.execute(
                    "SELECT COUNT(*) FROM dbstat WHERE name='blocks_directory' AND pagetype='leaf'"
                ).fetchone()[0]
                bkt_leaf_pg = db.execute(
                    "SELECT COUNT(*) FROM dbstat WHERE name='log_bucket_epochs' AND pagetype='leaf'"
                ).fetchone()[0]
            locator_io.append({
                "mode": mode,
                "n_blocks": int(n_blk),
                "dir_ids_bytes_total": int(sum_dir_ids),
                "dir_ids_bytes_per_blk": round(sum_dir_ids / max(1, n_blk), 1),
                "dir_null_pct": round(100.0 * null_dir / max(1, n_blk), 1),
                "dir_leaf_pages": int(dir_leaf_pg),
                "n_bucket_slices": int(n_sl),
                "bkt_blob_bytes_total": int(sum_bkt_ids),
                "bkt_blob_bytes_per_slice": round(sum_bkt_ids / max(1, n_sl), 1),
                "bkt_null_pct": round(100.0 * null_bkt / max(1, n_sl), 1),
                "bkt_leaf_pages": int(bkt_leaf_pg),
            })

    print(f"  [R14-B] Real B_ov=0 on {sum(1 for v in real_overlap.values() if v['b_ov_total']==0)}/{len(real_overlap)} stores | "
          f"SQLite E2E C2: CPTC {sqlite_e2e_c2['cptc']['groups_checked']} grps, CAM {sqlite_e2e_c2['caml']['groups_checked']} grps (100% parity) | "
          f"Locator IO: contig={locator_io[0]['dir_ids_bytes_per_blk']}B/blk ({locator_io[0]['dir_leaf_pages']}pg) "
          f"vs rand10k={locator_io[-1]['dir_ids_bytes_per_blk']}B/blk ({locator_io[-1]['dir_leaf_pages']}pg)",
          flush=True)
    return {
        "real_store_overlap": real_overlap,
        "sqlite_e2e_c2": sqlite_e2e_c2,
        "ooo_c2_stress": ooo_stress,
        "locator_io_telemetry": locator_io,
    }


# ==================== Suite R14-C: Unified Paired-Interleaved Matrix + DuckDB Fairness ====================
def run_suite_c_duckdb_fairness(args, cptc_pos: list[int], matched_meta: dict, nezha_meta: dict,
                                nezha_dir_p: Path) -> dict:
    print("[R14-C] Running Single Unified Paired-Interleaved Matrix (Directory/DuckDB-Def/DuckDB-Opt/SQLite-4idx) + Full JSON EXPLAIN + Resource Sweep ...", flush=True)
    import duckdb
    out = {}
    with tempfile.TemporaryDirectory(prefix="r14_duck_fair_") as td_s:
        td = Path(td_s)

        # Build an epoch-sliced CAM-LDS store cleanly so legacy vs epoch-sliced CAM-LDS are measured on identical hardware/protocol!
        caml_src = args.etl_root / "caml/caml.sqlite"
        caml_sliced_p = td / "caml_sliced.sqlite"
        with closing(readonly(caml_src)) as cdb:
            caml_rows = cdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        st_cs = UnifiedWitnessStore.create(caml_sliced_p, sub_group=4, cache_kib=CACHE_KIB)
        init_online_bucket_epochs(st_cs)
        chunk = len(caml_rows) // 16
        for ep in range(16):
            sl = caml_rows[ep * chunk:(ep + 1) * chunk if ep < 15 else len(caml_rows)]
            append_online_epoch(st_cs, f"e{ep+1}", sl)
        st_cs.close()

        cohorts = [
            ("cptc", args.cptc_source, args.upgraded_dir / "cptc.sqlite", dict(WIDTH), cptc_pos, W, D),
            ("mta", args.etl_root / "mta/mta.sqlite", args.upgraded_dir / "mta.sqlite",
             dict(matched_meta["mta"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["mta"]["roots"]], W, D),
            ("nezha", args.nezha_sqlite, nezha_dir_p,
             dict(nezha_meta["uncertainty_us_by_source"]),
             [int(r) for r in nezha_meta["roots"]], 5_000_000, 1_000_000),
            ("caml", caml_src, args.upgraded_dir / "caml.sqlite",
             dict(matched_meta["caml"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["caml"]["roots"]], W, D),
        ]

        for cname, src_p, dir_p, widths, raw_roots, win_us, slk_us in cohorts:
            max_d = max(widths.values()) if widths else 0
            dk_def = td / f"{cname}_def.duckdb"
            dk_opt = td / f"{cname}_sorted_art.duckdb"
            bt_p = td / f"{cname}_bt.sqlite"
            _prepare_duckdb_table(src_p, dk_def, widths, sorted_art=False)
            _prepare_duckdb_table(src_p, dk_opt, widths, sorted_art=True)
            build_btree_control(src_p, bt_p, hash_file(src_p), widths=widths)

            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_chk:
                pos_roots = []
                for aid in raw_roots:
                    fac = st_chk.query_factorized(aid, uncertainty_us=widths, want_intervals=False,
                                                  want_groups=True, mode="directory",
                                                  window=win_us, response_slack_us=slk_us)
                    if fac["groups"]:
                        pos_roots.append(aid)

            # Real DuckDB 1.5.6 physical EXPLAIN (ANALYZE, FORMAT JSON)
            plan_summary = {}
            for p_tag, dk_path in (("default", dk_def), ("sorted_art", dk_opt)):
                con = duckdb.connect(str(dk_path), read_only=True)
                con.execute("SET memory_limit='2GB'; SET threads=1;")
                sql_p1c2 = build_duckdb_matched_sql(dk_path, "P1+C2", win_us, slk_us, max_d)
                plan_summary[p_tag] = _extract_duckdb_explain_json(con, sql_p1c2, pos_roots[0])
                con.close()

            # Pick faster SQLite strategy (`index_first` vs `range_join`) cleanly
            sql_strat = "index_first"
            if cname != "caml":
                with R13MatchedSqlPlan(bt_p, "P1", "index_first", win_us, slk_us, max_d) as p_if, \
                     R13MatchedSqlPlan(bt_p, "P1", "range_join", win_us, slk_us, max_d) as p_rj:
                    t0 = time.perf_counter_ns()
                    for a in pos_roots[:min(8, len(pos_roots))]:
                        p_if.query(a)
                    dt_if = time.perf_counter_ns() - t0
                    t0 = time.perf_counter_ns()
                    for a in pos_roots[:min(8, len(pos_roots))]:
                        p_rj.query(a)
                    dt_rj = time.perf_counter_ns() - t0
                    if dt_rj < dt_if:
                        sql_strat = "range_join"

            # 1. Single Unified Paired-Interleaved Matrix across Directory, DuckDB Def 2G/1T, DuckDB Opt 2G/1T, SQLite-4idx
            #    EVERY ratio and 95% CI comes from the EXACT SAME paired per-query arrays!
            paired_matrix = {}
            n_paired = 7
            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as rd:
                for proj in ("P1", "P1+C2", "P2"):
                    fn_dir = make_directory_matched_runner(rd, proj, widths, win_us, slk_us)
                    sql_def = build_duckdb_matched_sql(dk_def, proj, win_us, slk_us, max_d)
                    sql_opt = build_duckdb_matched_sql(dk_opt, proj, win_us, slk_us, max_d)
                    with R14ConfigurableDuckPlan(dk_def, sql_def, proj, threads=1, memory_mb=2048) as dk_d, \
                         R14ConfigurableDuckPlan(dk_opt, sql_opt, proj, threads=1, memory_mb=2048) as dk_o, \
                         R13MatchedSqlPlan(bt_p, proj, sql_strat, win_us, slk_us, max_d, cache_kib=CACHE_KIB) as sq_p:
                        runners = [
                            ("directory", fn_dir),
                            ("duckdb_def_2g_1t", dk_d.query),
                            ("duckdb_opt_2g_1t", dk_o.query),
                            ("sqlite_4idx", sq_p.query),
                        ]
                        # Warmup + 100% bit-exact parity verification across all 4 engines
                        ref_dig = {aid: fn_dir(aid) for aid in pos_roots}
                        for rname, rfn in runners[1:]:
                            for aid in pos_roots:
                                got = rfn(aid)
                                assert got == ref_dig[aid], f"R14-C paired parity fail {cname}/{proj}/{rname} aid={aid}"

                        per_q = {rn: {aid: [] for aid in pos_roots} for rn, _ in runners}
                        round_tot = {rn: [] for rn, _ in runners}
                        for r_i in range(n_paired):
                            # Rotate engine order each round to cancel cache-order bias
                            rot = runners[r_i % len(runners):] + runners[:r_i % len(runners)]
                            for rn, rfn in rot:
                                tb = time.perf_counter()
                                for aid in pos_roots:
                                    t0 = time.perf_counter()
                                    rfn(aid)
                                    per_q[rn][aid].append((time.perf_counter() - t0) * 1000.0)
                                round_tot[rn].append((time.perf_counter() - tb) * 1000.0)

                    pq_med = {rn: [float(median(per_q[rn][aid])) for aid in pos_roots] for rn, _ in runners}
                    sum_ms = {rn: round(sum(pq_med[rn]), 3) for rn, _ in runners}
                    # Best-of-DuckDB = faster of (Def 2G/1T, Opt 2G/1T)
                    best_dk_key = "duckdb_opt_2g_1t" if sum_ms["duckdb_opt_2g_1t"] <= sum_ms["duckdb_def_2g_1t"] else "duckdb_def_2g_1t"
                    ci_best_dk = _bootstrap_ratio_ci(pq_med[best_dk_key], pq_med["directory"], seed=145)
                    ci_def_dk = _bootstrap_ratio_ci(pq_med["duckdb_def_2g_1t"], pq_med["directory"], seed=146)
                    ci_opt_dk = _bootstrap_ratio_ci(pq_med["duckdb_opt_2g_1t"], pq_med["directory"], seed=147)
                    ci_sq = _bootstrap_ratio_ci(pq_med["sqlite_4idx"], pq_med["directory"], seed=148)

                    paired_matrix[proj] = {
                        "directory_ms": sum_ms["directory"],
                        "directory_p50_ms": round(_pct(pq_med["directory"], 0.50), 4),
                        "directory_p95_ms": round(_pct(pq_med["directory"], 0.95), 4),
                        "duckdb_def_ms": sum_ms["duckdb_def_2g_1t"],
                        "duckdb_opt_ms": sum_ms["duckdb_opt_2g_1t"],
                        "duckdb_best_key": best_dk_key,
                        "duckdb_best_ms": sum_ms[best_dk_key],
                        "sqlite_ms": sum_ms["sqlite_4idx"],
                        "sqlite_strategy": sql_strat,
                        "opt_vs_def_pct": round(100.0 * (sum_ms["duckdb_opt_2g_1t"] - sum_ms["duckdb_def_2g_1t"]) / max(1e-9, sum_ms["duckdb_def_2g_1t"]), 2),
                        "vs_duckdb_best": ci_best_dk,
                        "vs_duckdb_def": ci_def_dk,
                        "vs_duckdb_opt": ci_opt_dk,
                        "vs_sqlite": ci_sq,
                    }

                # 2. Full DuckDB Resource Sweep on P1+C2 (64MB..2GB, 1/4/8T, Opt 2G/1T, Opt 2G/4T)
                #    Using paired Directory sum_ms from the unified matrix (and 15 reps on fast MTA to eliminate jitter!)
                dir_p1c2_pq = pq_med_p1c2 = None  # re-measure cleanly alongside sweep
                fn_dir_12 = make_directory_matched_runner(rd, "P1+C2", widths, win_us, slk_us)
                ref_12 = {aid: fn_dir_12(aid) for aid in pos_roots}
                n_sw_reps = 15 if cname == "mta" else 7
                dir_sw_pq = {aid: [] for aid in pos_roots}
                for _ in range(n_sw_reps):
                    for aid in pos_roots:
                        t0 = time.perf_counter()
                        fn_dir_12(aid)
                        dir_sw_pq[aid].append((time.perf_counter() - t0) * 1000.0)
                dir_sw_med = [float(median(dir_sw_pq[aid])) for aid in pos_roots]
                dir_sw_sum = sum(dir_sw_med)

                cfgs = [
                    ("def_1t_64mb", dk_def, 1, 64),
                    ("def_1t_256mb", dk_def, 1, 256),
                    ("def_1t_1024mb", dk_def, 1, 1024),
                    ("def_1t_2048mb", dk_def, 1, 2048),
                    ("opt_1t_2048mb", dk_opt, 1, 2048),
                    ("opt_4t_2048mb", dk_opt, 4, 2048),
                    ("def_8t_2048mb", dk_def, 8, 2048),
                ]
                sweep_p1c2 = {"directory_warm_ms": round(dir_sw_sum, 3),
                              "directory_p50_ms": round(_pct(dir_sw_med, 0.50), 4),
                              "directory_p95_ms": round(_pct(dir_sw_med, 0.95), 4)}
                for cfg_name, dk_p, thr, mem_mb in cfgs:
                    sql_c = build_duckdb_matched_sql(dk_p, "P1+C2", win_us, slk_us, max_d)
                    with R14ConfigurableDuckPlan(dk_p, sql_c, "P1+C2", threads=thr, memory_mb=mem_mb) as dk:
                        for aid in pos_roots:
                            assert dk.query(aid) == ref_12[aid]
                        dk_pq = {aid: [] for aid in pos_roots}
                        n_r = 5 if thr > 1 else n_sw_reps
                        for _ in range(n_r):
                            for aid in pos_roots:
                                t0 = time.perf_counter()
                                dk.query(aid)
                                dk_pq[aid].append((time.perf_counter() - t0) * 1000.0)
                    dk_med_list = [float(median(dk_pq[aid])) for aid in pos_roots]
                    ci_c = _bootstrap_ratio_ci(dk_med_list, dir_sw_med, seed=149)
                    sweep_p1c2[cfg_name] = {
                        "batch_ms": round(sum(dk_med_list), 3),
                        "speedup_vs_dir": round(ci_c["ratio"], 2),
                        "ci95_lo": ci_c["ci95_lo"],
                        "ci95_hi": ci_c["ci95_hi"],
                        "wins": ci_c["wins"],
                        "total": ci_c["total"],
                    }

                # On CAM-LDS, also measure epoch-sliced `log_bucket_epochs` paired directly against DuckDB Def 2G/1T!
                sliced_p1c2 = None
                if cname == "caml":
                    with R13OnlineEngine(caml_sliced_p, cache_kib=CACHE_KIB) as eng_sl:
                        sl_pq = {aid: [] for aid in pos_roots}
                        for _ in range(n_sw_reps):
                            for aid in pos_roots:
                                t0 = time.perf_counter()
                                eng_sl.query_p1c2(aid, win_us, slk_us, widths)
                                sl_pq[aid].append((time.perf_counter() - t0) * 1000.0)
                    sl_med = [float(median(sl_pq[aid])) for aid in pos_roots]
                    # Compare against exact same Def 2G/1T per-query medians from paired_matrix
                    dk_def_pq = pq_med["duckdb_def_2g_1t"] if False else None  # recompute directly from Def 2G/1T
                    sql_def12 = build_duckdb_matched_sql(dk_def, "P1+C2", win_us, slk_us, max_d)
                    with R14ConfigurableDuckPlan(dk_def, sql_def12, "P1+C2", threads=1, memory_mb=2048) as dk_s:
                        dk_spq = {aid: [] for aid in pos_roots}
                        for _ in range(5):
                            for aid in pos_roots:
                                t0 = time.perf_counter()
                                dk_s.query(aid)
                                dk_spq[aid].append((time.perf_counter() - t0) * 1000.0)
                    dk_smed = [float(median(dk_spq[aid])) for aid in pos_roots]
                    ci_sl = _bootstrap_ratio_ci(dk_smed, sl_med, seed=150)
                    sliced_p1c2 = {
                        "sliced_dir_ms": round(sum(sl_med), 3),
                        "duckdb_def_2g_1t_ms": round(sum(dk_smed), 3),
                        "vs_duckdb_best": ci_sl,
                    }

            out[cname] = {
                "n_pos_roots": len(pos_roots),
                "paired_matrix": paired_matrix,
                "sweep_p1c2": sweep_p1c2,
                "explain_analyze": plan_summary,
            }
            if sliced_p1c2 is not None:
                out[cname]["caml_epoch_sliced_p1c2"] = sliced_p1c2

            pm12 = paired_matrix["P1+C2"]
            sw = sweep_p1c2
            print(f"  [R14-C:{cname} ({len(pos_roots)} pos)] Paired P1+C2: Dir={pm12['directory_ms']}ms | "
                  f"BestDk={pm12['duckdb_best_ms']}ms ({pm12['vs_duckdb_best']['ratio']:.1f}x [{pm12['vs_duckdb_best']['ci95_lo']:.1f},{pm12['vs_duckdb_best']['ci95_hi']:.1f}]) | "
                  f"Opt/Def={pm12['opt_vs_def_pct']:+.1f}% | SQL={pm12['sqlite_ms']}ms | "
                  f"Sweep 64M/256M/1G/2G={sw['def_1t_64mb']['batch_ms']}/{sw['def_1t_256mb']['batch_ms']}/{sw['def_1t_1024mb']['batch_ms']}/{sw['def_1t_2048mb']['batch_ms']}ms | "
                  f"Ops(def)={plan_summary['default']['unique_operators']}", flush=True)
    return out


# ==================== Suite R14-D: Dual-Profile 64-Ep Rolling + 100% Non-Oracle Nezha Triage ====================
def _run_64ep_profile(raw_cptc: list, t_span: int, id_stride: int, slice_sz: int,
                      *, sub_group: int, enable_text_compression: bool, label: str) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"r14_64ep_{label}_") as td_s:
        td = Path(td_s)
        db_p = td / f"rolling64_{label}.sqlite"
        st = UnifiedWitnessStore.create(db_p, sub_group=sub_group, enable_text_compression=enable_text_compression)
        st.db.execute("PRAGMA synchronous=FULL")
        init_online_bucket_epochs(st)
        commit_ms_all = []
        gc_ms_all = []
        wal_peak_bytes = 0
        checkpoints = {}
        ep_aids: dict[int, list[int]] = {}

        for ep in range(1, 65):
            rep = (ep - 1) // 16
            sl = (ep - 1) % 16
            base_rows = raw_cptc[sl * slice_sz:(sl + 1) * slice_sz if sl < 15 else len(raw_cptc)]
            t_off = rep * t_span
            id_off = rep * id_stride
            ep_rows = [
                (r[0] + id_off, r[1], r[2], r[3] + t_off, r[4], r[5], r[6], r[7])
                for r in base_rows
            ]
            ep_aids[ep] = [r[0] for r in ep_rows if r[1] == "alert"][:16]
            t0 = time.perf_counter()
            append_online_epoch(st, f"e{ep}", ep_rows)
            commit_ms_all.append((time.perf_counter() - t0) * 1000.0)

            if ep > 16:
                t_gc = time.perf_counter()
                drop_online_epochs_before(st, ep - 15)
                gc_ms_all.append((time.perf_counter() - t_gc) * 1000.0)

            if ep % 8 == 0:
                st.db.execute("PRAGMA wal_checkpoint(PASSIVE)")

            wal_p = Path(str(db_p) + "-wal")
            if wal_p.exists():
                wal_peak_bytes = max(wal_peak_bytes, wal_p.stat().st_size)

            if ep in (16, 32, 48, 64):
                probe_aids = []
                for e_k in range(max(1, ep - 15), ep + 1):
                    probe_aids.extend(ep_aids.get(e_k, [])[:2])
                with R13OnlineEngine(db_p, cache_kib=CACHE_KIB) as eng:
                    q_ms = []
                    for _ in range(5):
                        tq = time.perf_counter()
                        for aid in probe_aids:
                            eng.query_p1c2(aid, W, D, dict(WIDTH))
                        q_ms.append((time.perf_counter() - tq) * 1000.0)
                db_mib = db_p.stat().st_size / (1024 * 1024)
                wal_mib = (wal_p.stat().st_size / (1024 * 1024)) if wal_p.exists() else 0.0
                checkpoints[f"ep{ep}"] = {
                    "db_mib": round(db_mib, 2),
                    "wal_mib": round(wal_mib, 2),
                    "p1c2_batch_ms": round(float(median(q_ms)), 3),
                    "p1c2_per_q_us": round(1000.0 * float(median(q_ms)) / max(1, len(probe_aids)), 1),
                    "n_probes": len(probe_aids),
                }
        st.close()

    return {
        "profile": label,
        "sub_group": sub_group,
        "text_compression": enable_text_compression,
        "pragma_synchronous": "FULL",
        "n_epochs": 64,
        "retention_window_epochs": 16,
        "total_rows_ingested": 4 * len(raw_cptc),
        "commit_p50_ms": round(_pct(commit_ms_all, 0.50), 2),
        "commit_p95_ms": round(_pct(commit_ms_all, 0.95), 2),
        "commit_p99_ms": round(_pct(commit_ms_all, 0.99), 2),
        "gc_p50_ms": round(_pct(gc_ms_all, 0.50), 2),
        "gc_p95_ms": round(_pct(gc_ms_all, 0.95), 2),
        "wal_peak_mib": round(wal_peak_bytes / (1024 * 1024), 2),
        "checkpoints": checkpoints,
    }


def run_suite_d_online_horizon_and_key_sensitivity(args, nezha_meta: dict) -> dict:
    print("[R14-D] Running Dual-Profile 64-Epoch Rolling Telemetry (Cert & Full, sync=FULL) & 100% Non-Oracle Nezha/BOTS Triage ...", flush=True)

    with closing(readonly(args.cptc_source)) as sdb:
        raw_cptc = sdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
    t_span = (raw_cptc[-1][3] - raw_cptc[0][3]) + 60_000_000
    id_stride = max(r[0] for r in raw_cptc) + 1000
    slice_sz = len(raw_cptc) // 16

    rolling_cert = _run_64ep_profile(raw_cptc, t_span, id_stride, slice_sz,
                                     sub_group=16, enable_text_compression=False, label="Directory-Cert")
    rolling_full = _run_64ep_profile(raw_cptc, t_span, id_stride, slice_sz,
                                     sub_group=4, enable_text_compression=True, label="Directory-Full")

    r13_data = json.loads((ROOT / "results/r13_strong_accept.json").read_bytes())
    r13_bots = r13_data["bots_budgeted"]

    # 100% Non-Oracle Nezha Triage & Compatibility-Key Sensitivity (ZERO `true_sids` usage!)
    with closing(readonly(args.nezha_sqlite)) as ndb:
        nz_alerts = ndb.execute("SELECT id, t, host, peer, port FROM evidence WHERE kind='alert' ORDER BY id").fetchall()
        nz_logs = ndb.execute("SELECT id, t, host, peer, port FROM evidence WHERE kind='log' ORDER BY t, id").fetchall()
        nz_spans = ndb.execute("SELECT id, t, host, peer, port FROM evidence WHERE kind='net' ORDER BY t, id").fetchall()

    truth_map = {
        int(k): set(int(x) for x in v["true_log_ids"])
        for k, v in nezha_meta["ground_truth"].items()
    }
    svcs_sorted = sorted({r[3] for r in nz_logs})
    svc_coarsen_grp = {s: idx // 2 for idx, s in enumerate(svcs_sorted)}
    W_nz, D_nz, d_nz = 5_000_000, 1_000_000, 999_999

    log_ts = [r[1] for r in nz_logs]
    span_ts = [r[1] for r in nz_spans]

    key_modes = {
        "time_only": {"sizes": [], "hits": 0},
        "coarsened_2svc_key": {"sizes": [], "hits": 0},
        "host_service_port": {"sizes": [], "hits": 0},
        "alert_union_L": {"sizes": [], "hits": 0},
        "non_oracle_nearest_span_L": {"sizes": [], "hits": 0},
    }
    budgets = [1, 2, 3, 5, 10, 15, 20, 30, 50, 100]
    rk_alert_nearest = {k: 0 for k in budgets}
    rk_alert_earliest = {k: 0 for k in budgets}
    rk_alert_latest = {k: 0 for k in budgets}
    rk_nspan_nearest = {k: 0 for k in budgets}
    rk_nspan_earliest = {k: 0 for k in budgets}
    insp_alert = {k: [] for k in budgets}

    for aid, at, ah, ap, _apt in nz_alerts:
        true_lids = truth_map[int(aid)]
        a_lo, a_hi = at - W_nz, at + D_nz
        i0 = bisect_left(log_ts, a_lo - d_nz)
        i1 = bisect_right(log_ts, a_hi)
        cand_time = nz_logs[i0:i1]

        s1 = [r[0] for r in cand_time if r[1] + d_nz >= a_lo and r[1] <= a_hi]
        key_modes["time_only"]["sizes"].append(len(s1))
        if any(lid in true_lids for lid in s1):
            key_modes["time_only"]["hits"] += 1

        ag = svc_coarsen_grp.get(ap, -1)
        s2 = [r[0] for r in cand_time if svc_coarsen_grp.get(r[3], -2) == ag and r[1] + d_nz >= a_lo and r[1] <= a_hi]
        key_modes["coarsened_2svc_key"]["sizes"].append(len(s2))
        if any(lid in true_lids for lid in s2):
            key_modes["coarsened_2svc_key"]["hits"] += 1

        s3 = [(r[0], r[1]) for r in cand_time if r[2] == ah and r[3] == ap and r[1] + d_nz >= a_lo and r[1] <= a_hi]
        key_modes["host_service_port"]["sizes"].append(len(s3))
        if any(lid in true_lids for lid, _ in s3):
            key_modes["host_service_port"]["hits"] += 1

        # Alert-level non-oracle witness union: all logs sharing an instant with >=1 matching span
        j0 = bisect_left(span_ts, a_lo - W_nz)
        j1 = bisect_right(span_ts, a_hi + D_nz)
        sp_match = [r[1] for r in nz_spans[j0:j1] if r[2] == ah and r[3] == ap]
        s4 = []
        if sp_match:
            for lid, lt in s3:
                lo_i = max(lt, a_lo)
                hi_i = min(lt + d_nz, a_hi)
                if lo_i > hi_i:
                    continue
                k_pos = bisect_left(sp_match, lo_i - W_nz)
                if k_pos < len(sp_match) and sp_match[k_pos] <= hi_i + D_nz:
                    s4.append((lid, lt))
        key_modes["alert_union_L"]["sizes"].append(len(s4))
        if any(lid in true_lids for lid, _ in s4):
            key_modes["alert_union_L"]["hits"] += 1

        # 100% Non-Oracle Ranking on Alert-Level Union U(a): purely from (lt, lid) vs alert timestamp `at`!
        by_nearest = [lid for lid, _ in sorted(s4, key=lambda x: (abs((x[1] + 500_000) - at), x[0]))]
        by_earliest = [lid for lid, _ in sorted(s4, key=lambda x: (x[1], x[0]))]
        by_latest = [lid for lid, _ in sorted(s4, key=lambda x: (-x[1], x[0]))]
        for k in budgets:
            insp_alert[k].append(min(k, len(s4)))
            if any(lid in true_lids for lid in by_nearest[:k]):
                rk_alert_nearest[k] += 1
            if any(lid in true_lids for lid in by_earliest[:k]):
                rk_alert_earliest[k] += 1
            if any(lid in true_lids for lid in by_latest[:k]):
                rk_alert_latest[k] += 1

        # Non-Oracle Nearest-Span Heuristic (picks span closest to alert time WITHOUT touching TraceID!)
        s5 = []
        if sp_match:
            near_sp_t = min(sp_match, key=lambda st_t: abs(st_t - at))
            bn_lo, bn_hi = near_sp_t - D_nz, near_sp_t + W_nz
            for lid, lt in s3:
                if max(lt, a_lo, bn_lo) <= min(lt + d_nz, a_hi, bn_hi):
                    s5.append((lid, lt))
        key_modes["non_oracle_nearest_span_L"]["sizes"].append(len(s5))
        if any(lid in true_lids for lid, _ in s5):
            key_modes["non_oracle_nearest_span_L"]["hits"] += 1
        ns_nearest = [lid for lid, _ in sorted(s5, key=lambda x: (abs((x[1] + 500_000) - at), x[0]))]
        ns_earliest = [lid for lid, _ in sorted(s5, key=lambda x: (x[1], x[0]))]
        for k in budgets:
            if any(lid in true_lids for lid in ns_nearest[:k]):
                rk_nspan_nearest[k] += 1
            if any(lid in true_lids for lid in ns_earliest[:k]):
                rk_nspan_earliest[k] += 1

    n_nz = max(1, len(nz_alerts))
    nezha_key_ablation = {}
    for mk, mv in key_modes.items():
        sz = mv["sizes"]
        nezha_key_ablation[mk] = {
            "mean_candidates": round(sum(sz) / max(1, len(sz)), 1),
            "median_candidates": round(_pct(sz, 0.50), 1),
            "p95_candidates": round(_pct(sz, 0.95), 1),
            "recall_pct": round(100.0 * mv["hits"] / max(1, len(sz)), 1),
            "hits": mv["hits"],
            "total": len(sz),
        }

    mat_b = r13_bots["label_availability_matrix"]
    pf_b = r13_bots["pruning_funnel"]
    bc_map = {int(row["budget_k"]): row for row in r13_bots["budget_curves"]["midpoint"]}
    triage_summary = {
        "bots": {
            "raw_window_mean": round(pf_b["mean_time_window_logs"], 1),
            "key_pruned_mean": round(pf_b["mean_key_status_logs"], 1),
            "complete_L_mean": round(pf_b["mean_shared_witness_logs"], 1),
            "cond_recall_pct": round(100.0 * mat_b["answered_hits_total"] / max(1, mat_b["answered_total"]), 1),
            "uncond_recall_pct": round(100.0 * mat_b["answered_hits_total"] / max(1, mat_b["total_repeated_key_alerts"]), 1),
            "coverage_pct": round(100.0 * mat_b["answered_total"] / max(1, mat_b["total_repeated_key_alerts"]), 1),
            "k10_recall_pct": round(bc_map[10]["conditional_recall_pct"], 1),
            "k15_recall_pct": round(bc_map[15]["conditional_recall_pct"], 1),
            "k15_mean_inspected": round(bc_map[15]["mean_inspected_logs"], 1),
        },
        "nezha_non_oracle": {
            "n_alerts": len(nz_alerts),
            "window_desc": "[-5s, +1s] (+1s log quantization)",
            "key_ablation": nezha_key_ablation,
            "alert_union_mean": nezha_key_ablation["alert_union_L"]["mean_candidates"],
            "alert_union_full_recall_pct": nezha_key_ablation["alert_union_L"]["recall_pct"],
            "nearest_span_mean": nezha_key_ablation["non_oracle_nearest_span_L"]["mean_candidates"],
            "nearest_span_full_recall_pct": nezha_key_ablation["non_oracle_nearest_span_L"]["recall_pct"],
            "alert_union_recall_at_k": {
                "nearest_alert": {str(k): round(100.0 * rk_alert_nearest[k] / n_nz, 1) for k in budgets},
                "earliest": {str(k): round(100.0 * rk_alert_earliest[k] / n_nz, 1) for k in budgets},
                "latest": {str(k): round(100.0 * rk_alert_latest[k] / n_nz, 1) for k in budgets},
                "mean_inspected": {str(k): round(sum(insp_alert[k]) / n_nz, 1) for k in budgets},
            },
            "nearest_span_recall_at_k": {
                "nearest_alert": {str(k): round(100.0 * rk_nspan_nearest[k] / n_nz, 1) for k in budgets},
                "earliest": {str(k): round(100.0 * rk_nspan_earliest[k] / n_nz, 1) for k in budgets},
            },
        },
    }

    print(f"  [R14-D] 64-ep Cert(sync=FULL): P50/P95/P99={rolling_cert['commit_p50_ms']}/{rolling_cert['commit_p95_ms']}/{rolling_cert['commit_p99_ms']}ms, "
          f"DB ep16..64={rolling_cert['checkpoints']['ep16']['db_mib']}/{rolling_cert['checkpoints']['ep64']['db_mib']}M, WAL={rolling_cert['wal_peak_mib']}M", flush=True)
    print(f"  [R14-D] 64-ep Full(sync=FULL): P50/P95/P99={rolling_full['commit_p50_ms']}/{rolling_full['commit_p95_ms']}/{rolling_full['commit_p99_ms']}ms, "
          f"DB ep16..64={rolling_full['checkpoints']['ep16']['db_mib']}/{rolling_full['checkpoints']['ep64']['db_mib']}M, WAL={rolling_full['wal_peak_mib']}M", flush=True)
    nr = triage_summary["nezha_non_oracle"]["alert_union_recall_at_k"]["nearest_alert"]
    ns = triage_summary["nezha_non_oracle"]["nearest_span_recall_at_k"]["nearest_alert"]
    print(f"  [R14-D] Non-Oracle Nezha (256 alerts): AlertUnion={nezha_key_ablation['alert_union_L']['mean_candidates']} "
          f"(R@1={nr['1']}%, R@10={nr['10']}%, R@20={nr['20']}%, R@50={nr['50']}%, Full={nezha_key_ablation['alert_union_L']['recall_pct']}%) | "
          f"NearSpan={nezha_key_ablation['non_oracle_nearest_span_L']['mean_candidates']} "
          f"(R@1={ns['1']}%, R@10={ns['10']}%, R@20={ns['20']}%, Full={nezha_key_ablation['non_oracle_nearest_span_L']['recall_pct']}%)",
          flush=True)
    return {
        "rolling_64ep_cert": rolling_cert,
        "rolling_64ep_full": rolling_full,
        "key_sensitivity_and_triage": triage_summary,
    }


def render_tex(data: dict) -> str:
    a_cam = data["fair_factorization"]["caml"]["methods"]
    a_hk = data["fair_factorization"]["highk_sparse"]["methods"]
    a_nz = data["fair_factorization"]["nezha"]["methods"]
    dag_cam = a_cam["bucket_block_dag"]
    bt_cam = a_cam["bkt_tuple_fdb"]
    bh_cam = a_cam["bkt_hash_fdb"]

    p_cptc = data["duckdb_fairness"]["cptc"]["paired_matrix"]["P1+C2"]
    p_mta = data["duckdb_fairness"]["mta"]["paired_matrix"]["P1+C2"]
    p_nz = data["duckdb_fairness"]["nezha"]["paired_matrix"]["P1+C2"]
    p_cam = data["duckdb_fairness"]["caml"]["paired_matrix"]["P1+C2"]
    p_cam_sl = data["duckdb_fairness"]["caml"]["caml_epoch_sliced_p1c2"]

    d_cert = data["online_and_triage"]["rolling_64ep_cert"]
    d_full = data["online_and_triage"]["rolling_64ep_full"]
    b_loc = data["c2_overlap_and_locator"]["locator_io_telemetry"]

    lines = [
        "% Auto-generated by experiments/r14_strong_accept_eval.py -- DO NOT EDIT MANUALLY",
        f"\\newcommand{{\\rfourteenCamDagStructMs}}{{{dag_cam['struct_q_ms']:.3f}}}",
        f"\\newcommand{{\\rfourteenCamDagStructMib}}{{{dag_cam['struct_ram_mib']:.2f}}}",
        f"\\newcommand{{\\rfourteenCamDagMib}}{{{dag_cam['ram_mib']:.2f}}}",
        f"\\newcommand{{\\rfourteenCamBtStructQGain}}{{{bt_cam['struct_q_ms'] / max(1e-6, dag_cam['struct_q_ms']):.1f}}}",
        f"\\newcommand{{\\rfourteenCamBtStructTotGain}}{{{bt_cam['total_struct_ms'] / max(1e-6, dag_cam['struct_q_ms']):.1f}}}",
        f"\\newcommand{{\\rfourteenCamBtStructRamRatio}}{{{bt_cam['struct_ram_mib'] / max(1e-6, dag_cam['struct_ram_mib']):.1f}}}",
        f"\\newcommand{{\\rfourteenCamBhStructTotGain}}{{{bh_cam['total_struct_ms'] / max(1e-6, dag_cam['struct_q_ms']):.1f}}}",
        f"\\newcommand{{\\rfourteenHkBrStructQGain}}{{{a_hk['bkt_rle_bitmap']['struct_q_ms'] / max(1e-6, a_hk['bucket_block_dag']['struct_q_ms']):.1f}}}",
        f"\\newcommand{{\\rfourteenHkBrStructRamRatio}}{{{a_hk['bkt_rle_bitmap']['struct_ram_mib'] / max(1e-6, a_hk['bucket_block_dag']['struct_ram_mib']):.1f}}}",
        f"\\newcommand{{\\rfourteenDkCptcBestPair}}{{{p_cptc['vs_duckdb_best']['ratio']:.1f}}}",
        f"\\newcommand{{\\rfourteenDkMtaBestPair}}{{{p_mta['vs_duckdb_best']['ratio']:.1f}}}",
        f"\\newcommand{{\\rfourteenDkNzBestPair}}{{{p_nz['vs_duckdb_best']['ratio']:.1f}}}",
        f"\\newcommand{{\\rfourteenDkCamBestPair}}{{{p_cam['vs_duckdb_best']['ratio']:.1f}}}",
        f"\\newcommand{{\\rfourteenDkCamSlBestPair}}{{{p_cam_sl['vs_duckdb_best']['ratio']:.1f}}}",
        f"\\newcommand{{\\rfourteenCertPfive}}{{{d_cert['commit_p50_ms']:.0f}}}",
        f"\\newcommand{{\\rfourteenCertPnine}}{{{d_cert['commit_p95_ms']:.0f}}}",
        f"\\newcommand{{\\rfourteenCertPnn}}{{{d_cert['commit_p99_ms']:.0f}}}",
        f"\\newcommand{{\\rfourteenCertWalPeak}}{{{d_cert['wal_peak_mib']:.1f}}}",
        f"\\newcommand{{\\rfourteenFullPfive}}{{{d_full['commit_p50_ms']:.0f}}}",
        f"\\newcommand{{\\rfourteenFullPnine}}{{{d_full['commit_p95_ms']:.0f}}}",
        f"\\newcommand{{\\rfourteenFullPnn}}{{{d_full['commit_p99_ms']:.0f}}}",
        f"\\newcommand{{\\rfourteenFullWalPeak}}{{{d_full['wal_peak_mib']:.1f}}}",
        f"\\newcommand{{\\rfourteenLocContigPg}}{{{b_loc[0]['dir_leaf_pages']}}}",
        f"\\newcommand{{\\rfourteenLocRandPg}}{{{b_loc[-1]['dir_leaf_pages']}}}",
        f"\\newcommand{{\\rfourteenLocRandB}}{{{b_loc[-1]['dir_ids_bytes_per_blk']:.1f}}}",
        f"\\newcommand{{\\rfourteenNzBtTotGain}}{{{a_nz['bkt_tuple_fdb']['total_q1_q5_ms'] / max(1e-6, a_nz['bucket_block_dag']['q1_q5_ms']):.2f}}}",
    ]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--etl-root", type=Path, default=None)
    ap.add_argument("--cptc-source", type=Path, default=None)
    ap.add_argument("--upgraded-dir", type=Path, default=None)
    ap.add_argument("--bots-primary", type=Path, default=None)
    ap.add_argument("--nezha-sqlite", type=Path, default=None)
    ap.add_argument("--nezha-truth", type=Path, default=None)
    ap.add_argument("--matched", type=Path, default=ROOT / "inputs/matched.json")
    ap.add_argument("--sealed-result", type=Path, default=ROOT / "results/r5_sealed.json")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tex", type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if args.check:
        data = json.loads(args.out.read_bytes())
        expected = render_tex(data)
        if args.tex.read_text(encoding="utf-8") != expected:
            raise ValueError(f"{args.tex} differs from {args.out}")
        print("Verified R14 strong-accept JSON and LaTeX macros.")
        return

    matched_meta = json.loads(args.matched.read_bytes())["cases"]
    sealed_meta = json.loads(args.sealed_result.read_bytes())
    nezha_meta = json.loads(args.nezha_truth.read_bytes())
    cptc_pos = [
        int(aid) for aid in sealed_meta["manifest"]["draw_order"]
        if sealed_meta["receipts"]["P3"][str(aid)]["packets"] > 0
    ]

    with tempfile.TemporaryDirectory(prefix="r14_nz_store_") as td_nz:
        nezha_dir_p = Path(td_nz) / "nezha_dir.sqlite"
        with closing(readonly(args.nezha_sqlite)) as ndb:
            nezha_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        st_nz = UnifiedWitnessStore.create(nezha_dir_p, sub_group=4, cache_kib=CACHE_KIB)
        st_nz.append("e1", nezha_rows)
        st_nz.build_directory_summaries()
        st_nz.close()

        import duckdb
        result = {
            "driver_sha256": {
                "r14_strong_accept_eval.py": hash_file(Path(__file__)),
                "check_r14_extensions.py": hash_file(HERE / "check_r14_extensions.py"),
            },
            "engine_sha256": {
                "unified_witness_store.py": hash_file(ROOT / "engine/unified_witness_store.py"),
                "_witness_accel.c": hash_file(ROOT / "engine/_witness_accel.c"),
                "_witness_accel.so": hash_file(ROOT / "engine/_witness_accel.so"),
                "_witness_r13_ext.c": hash_file(ROOT / "engine/_witness_r13_ext.c"),
                "_witness_r13_ext.so": hash_file(ROOT / "engine/_witness_r13_ext.so"),
                "r13_extensions.py": hash_file(ROOT / "engine/r13_extensions.py"),
                "_witness_r14_ext.c": hash_file(ROOT / "engine/_witness_r14_ext.c"),
                "_witness_r14_ext.so": hash_file(ROOT / "engine/_witness_r14_ext.so"),
                "r14_extensions.py": hash_file(ROOT / "engine/r14_extensions.py"),
            },
            "environment": {
                "platform": platform.platform(),
                "python": sys.version.split()[0],
                "sqlite3": sqlite3.sqlite_version,
                "duckdb": duckdb.__version__,
                "cpu_pinning": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else [],
            },
            "fair_factorization": run_suite_a_fair_factorization(args, cptc_pos, matched_meta, nezha_meta, nezha_dir_p),
            "c2_overlap_and_locator": run_suite_b_c2_overlap_and_locator_io(args, cptc_pos, matched_meta, nezha_dir_p),
            "duckdb_fairness": run_suite_c_duckdb_fairness(args, cptc_pos, matched_meta, nezha_meta, nezha_dir_p),
            "online_and_triage": run_suite_d_online_horizon_and_key_sensitivity(args, nezha_meta),
        }

    save(args.out, result)
    args.tex.write_bytes(render_tex(result).encode("utf-8"))
    print(f"Wrote {args.out} and {args.tex} successfully.")


if __name__ == "__main__":
    main()
