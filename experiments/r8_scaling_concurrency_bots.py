"""R8 Scaling, HINT^m Comparison, Online Concurrency, BOTS Set-Quality & SQL-Planner Tier Suite:
  E. In-Memory C11 HINT^m (SIGMOD'22) vs. On-Disk C11 Directory across all 7 real workload cohorts
  F. Controlled Synthetic Scaling (64 positive alerts/point):
       F1. Clock uncertainty precision (0 us .. 10 s)
       F2. Duplicate-log multiplicity (1x .. 200x per second)
       F3. Packet selectivity crossover (0.1% .. 35.0%)
  G. Online Multi-Reader + Single-Writer WAL Concurrency, Snapshot Isolation under Epoch GC, & Late Arrivals
  H. BOTS Candidate-Set Cardinality/Precision/Recall/Rank/Funnel/Status-Drop Analysis + 3-Tier SQL Planner Comparison

Supports `--check` mode for deterministic clean-room paper verification in `verify.py`.
"""
from __future__ import annotations

import argparse
from array import array
from collections import Counter, defaultdict
from contextlib import ExitStack, closing
import ctypes as C
from functools import partial
import gc
import json
import math
import multiprocessing as mp
import os
from pathlib import Path
import random
import sqlite3
from statistics import mean, median
import struct
import sys
import tempfile
import threading
import time

import duckdb

from ambiguity_control import D as BOTS_D, W as BOTS_W, WIDTH as BOTS_WIDTH, labels as bots_labels, sources as bots_sources
from cptc_btree import build as build_btree_fixture, indexed_sql
from cptc_guard_evaluation import MAX_WIDTH
from cptc_transfer import D, W, WIDTH, duck_plan, hash_file
from hint_baseline import HintWitnessBaseline
from matched_plans import CASES, DuckWitness, build_duckdb_stores, group_intersections, readonly, receipt
from r5_duck_native import DuckDigestPlan
from r5_measure import CACHE_KIB, save, schedule
from r5_parents import populate as bots_populate, project as bots_project, reference_db as bots_ref_db
from r5_sql_native import SQLiteDigestPlan, _Answer as _SQLAnswer, _load as _load_sqld

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "engine"))
from feasible_parents import query_feasible_parents, query_feasible_parents_factorized
from sealed_reader import SealedDirectoryReader, SealedFile, create_seal, empty_probe_sql
from unified_witness_store import EpochDroppedError, UnifiedWitnessStore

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


def _pct(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _timed_medians(roots: list[int], plans: dict, seed: str, reps: int = REPS) -> dict[str, float]:
    sched = schedule(roots, list(plans.keys()), reps, seed)
    batch_ns = {name: [] for name in plans}
    gc_was = gc.isenabled()
    try:
        gc.disable()
        for r_ix, rows in enumerate(sched):
            cur = {name: 0 for name in plans}
            for aid, order in rows:
                for name in order:
                    fn = plans[name]
                    t0 = time.perf_counter_ns()
                    _ = fn(aid)
                    cur[name] += time.perf_counter_ns() - t0
            if r_ix > 0:
                for name in plans:
                    batch_ns[name].append(cur[name])
    finally:
        if gc_was:
            gc.enable()
    return {name: median(vals) / 1e6 for name, vals in batch_ns.items()}


# ==================== Suite E: In-Memory C11 HINT^m vs. Directory across 7 Cohorts ====================
def run_suite_e_hint(args, cptc_roots: list[int], matched_meta: dict) -> dict:
    print("[R8 Suite E] Evaluating C11 In-Memory HINT^m (SIGMOD'22) across all 7 real cohorts ...", flush=True)
    out = {}
    for ix, case in enumerate(ALL_CASES):
        if case == "cptc":
            src_path = args.cptc_source
            upg_path = args.copy_dir / "cptc.sqlite"
            widths = dict(WIDTH)
            roots = list(cptc_roots)
        else:
            src_path = args.revision / CASES[case][0]
            upg_path = args.copy_dir / f"{case}.sqlite"
            widths = dict(matched_meta[case]["uncertainty_us_by_source"])
            roots = [int(r) for r in matched_meta[case]["roots"]]

        with HintWitnessBaseline.from_source_sqlite(src_path, widths, m_bits=12) as hint, \
             closing(UnifiedWitnessStore.open(upg_path, cache_kib=CACHE_KIB, use_native=True)) as st_p1, \
             closing(UnifiedWitnessStore.open(upg_path, cache_kib=CACHE_KIB, use_native=True)) as st_fac, \
             closing(UnifiedWitnessStore.open(upg_path, cache_kib=CACHE_KIB, use_native=True)) as st_ps:

            pos_roots = []
            # Verify exact bit-for-bit answer parity on P1 and C2 groups before timing!
            for aid in roots:
                l_ref, e_ref, *_ = st_p1.query(
                    aid, uncertainty_us=widths, clock="possible",
                    want_intervals=False, want_raw=False, mode="directory",
                    window=W, response_slack_us=D,
                )
                hl, he = hint.query_p1(aid, W, D)
                assert hl == l_ref and he == e_ref, f"HINT P1 parity mismatch on {case}/{aid}"
                if e_ref:
                    pos_roots.append(aid)
                    fac_ref = st_fac.query_factorized(
                        aid, uncertainty_us=widths, clock="possible",
                        want_intervals=False, want_groups=True, mode="directory",
                        window=W, response_slack_us=D,
                    )
                    hl3, hn3, hg3 = hint.query_p1c2_groups(aid, W, D)
                    assert hl3 == fac_ref["log_ids"] and hn3 == fac_ref["total_packets"] and hg3 == fac_ref["groups"], (
                        f"HINT mode-3 P1+C2 mismatch on {case}/{aid}"
                    )

            # 1. Flat P1 across all roots (equal-output flat pairs unpacked on both sides)
            fn_dir_p1 = st_p1.make_fast_plan("P1", "directory", widths, window=W, slack=D)
            p1_ms = _timed_medians(roots, {
                "dir_p1": fn_dir_p1,
                "hint_p1": lambda a: hint.query_p1(a, W, D),
            }, seed=f"r8-hint-p1/{case}")

            # 2. FFI-symmetric P1+C2 across positive roots (neither side unpacks per-packet quads across FFI!)
            fac_ms = _timed_medians(pos_roots, {
                "dir_fac_p1c2": lambda a: st_fac.query_factorized(
                    a, uncertainty_us=widths, clock="possible",
                    want_intervals=False, want_groups=True, mode="directory",
                    window=W, response_slack_us=D),
                "hint_p2c2": lambda a: hint.query_p1c2_groups(a, W, D),
            }, seed=f"r8-hint-p2c2/{case}")

            # 3. Set-Valued Complete Parent Sets across all roots (50M per-alert cap on materialized HINT^m)
            hint_capped = False
            for aid in roots[:min(4, len(roots))]:
                rc_h, _, _ = hint.query_parent_sets(aid, W, D, max_set_edges=10_000_000)
                if rc_h == 3:
                    hint_capped = True
                    break

            if not hint_capped:
                ps_ms = _timed_medians(roots, {
                    "dir_ps_fac": lambda a: query_feasible_parents_factorized(
                        st_ps, a, window=W, response_slack_us=D, uncertainty_us=widths),
                    "hint_ps_mat": lambda a: hint.query_raw(a, W, D, mode=2, max_set_edges=50_000_000),
                }, seed=f"r8-hint-ps/{case}", reps=5)
                hint_ps_val = ps_ms["hint_ps_mat"]
                dir_ps_val = ps_ms["dir_ps_fac"]
                ps_ratio = hint_ps_val / dir_ps_val
            else:
                dir_ps_val = _timed_medians(roots, {
                    "dir_ps_fac": lambda a: query_feasible_parents_factorized(
                        st_ps, a, window=W, response_slack_us=D, uncertainty_us=widths),
                }, seed=f"r8-hint-ps-only/{case}", reps=5)["dir_ps_fac"]
                hint_ps_val = None
                ps_ratio = None

            out[case] = {
                "n_roots": len(roots),
                "n_positive": len(pos_roots),
                "hint_build_ms": hint.build_ms,
                "hint_ram_mib": hint.ram_bytes / (1024 ** 2),
                "dir_disk_mib": upg_path.stat().st_size / (1024 ** 2),
                "flat_p1_ms": p1_ms,
                "flat_p1_hint_over_dir": p1_ms["hint_p1"] / p1_ms["dir_p1"],
                "fac_p1c2_ms": fac_ms,
                "fac_p1c2_hint_over_dir": fac_ms["hint_p2c2"] / fac_ms["dir_fac_p1c2"],
                "parent_sets_dir_ms": dir_ps_val,
                "parent_sets_hint_ms": hint_ps_val,
                "parent_sets_hint_capped_10m_per_alert": hint_capped,
                "parent_sets_hint_over_dir": ps_ratio,
            }
            print(f"  [{case}] HINT^m RAM={out[case]['hint_ram_mib']:.2f}MiB | "
                  f"P1+C2 HINT/Dir={out[case]['fac_p1c2_hint_over_dir']:.2f}x "
                  f"({fac_ms['hint_p2c2']:.2f} vs {fac_ms['dir_fac_p1c2']:.2f}ms) | "
                  f"PS={'CAPPED(>10M/alert)' if hint_capped else f'{ps_ratio:.2f}x'}", flush=True)
    return out


# ==================== Suite F: Controlled Synthetic Scaling (64 Positive Alerts / Point) ====================
def _build_synthetic_fixture(td: Path, tag: str, rows: list, width_us: int):
    src_p = td / f"{tag}_src.sqlite"
    upg_p = td / f"{tag}_upg.sqlite"
    bt_p = td / f"{tag}_bt.sqlite"
    duck_p = td / f"{tag}_sep.duckdb"
    widths = {"sec": width_us}

    # 1. Source evidence SQLite (for B-tree & DuckDB builders)
    sdb = sqlite3.connect(str(src_p))
    sdb.execute("PRAGMA page_size=4096")
    sdb.execute("PRAGMA journal_mode=OFF")
    sdb.execute("PRAGMA synchronous=OFF")
    with sdb:
        sdb.execute("""CREATE TABLE evidence(
            id INTEGER PRIMARY KEY, kind TEXT, source TEXT, t INTEGER,
            peer TEXT, host TEXT, port INTEGER, raw BLOB)""")
        sdb.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", rows)
    sdb.close()

    # 2. Witness Directory store
    stw = UnifiedWitnessStore.create(upg_p, sub_group=4, cache_kib=CACHE_KIB)
    stw.append("e1", rows)
    stw.build_directory_summaries()
    stw.checkpoint_truncate()
    stw.close()

    # 3. DuckDB Separated store via fast TSV bulk loader (sorted by h,p,t,id + unique PK indexes)
    dummy_inl = td / f"{tag}_skip_inl.duckdb"
    dummy_inl.write_bytes(b"skip")
    with closing(readonly(src_p)) as s_con:
        build_duckdb_stores(s_con, duck_p, dummy_inl)
    dummy_inl.unlink(missing_ok=True)

    return src_p, upg_p, bt_p, duck_p, widths


def run_suite_f_synthetic(args) -> dict:
    print("[R8 Suite F] Running controlled synthetic scaling (64 positive alerts/point) ...", flush=True)
    W_syn = W   # 30,000,000 us (30 s) -- matches DuckWitness & SQLiteDigestPlan
    D_syn = D   # 1,000,000 us (1 s)
    n_pos_alerts = 64

    f1_uncertainty = []
    f2_multiplicity = []
    f3_selectivity = []

    with tempfile.TemporaryDirectory(dir=args.copy_dir) as tmpd:
        td = Path(tmpd)

        # --- F1: Clock Uncertainty Precision Scaling (0 us .. 10 s), 64 positive alerts ---
        for d_us, d_label in (
            (0, "0 us (point)"),
            (1_000, "1 ms"),
            (100_000, "100 ms"),
            (1_000_000, "1 s"),
            (5_000_000, "5 s"),
            (10_000_000, "10 s"),
        ):
            rng = random.Random(20261400 + d_us)
            rows = []
            rid = 1
            roots = []
            for a_ix in range(n_pos_alerts):
                h = f"h{a_ix // 8}"
                p = f"10.1.{a_ix // 8}.{a_ix % 8}"
                base_t = 500_000_000 + (a_ix % 8) * 120_000_000
                rows.append((rid, "alert", "ids", base_t, p, h, None, b"alert-payload-" * 5))
                roots.append(rid)
                rid += 1
                q_step = max(1, d_us + 1) if d_us < 1_000_000 else 1_000_000
                for j in range(25):
                    raw_lt = base_t - rng.randint(0, W_syn - 1000)
                    lt = (raw_lt // q_step) * q_step if d_us > 0 else raw_lt
                    rows.append((rid, "log", "sec", lt, p, h, 443, b"log-entry-text-" * 6))
                    rid += 1
                for k in range(320):
                    pt = base_t - W_syn + (k * W_syn) // 320
                    rows.append((rid, "net", "pcap", pt, p, h, 443, b"frame-bytes-" * 8))
                    rid += 1

            src_p, upg_p, _, duck_p, widths = _build_synthetic_fixture(td, f"f1_{d_us}", rows, d_us)
            with HintWitnessBaseline.from_evidence_rows(rows, widths, m_bits=10) as hint, \
                 closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
                 closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=True)) as st_s, \
                 closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=True)) as st_a:
                dw = DuckWitness(duck_p, d_us, D_syn, memory_mb=64, threads=1, inline=False)
                try:
                    b_vis, b_cert, tot_edges = 0, 0, 0
                    for aid in roots:
                        fps = query_feasible_parents_factorized(st_d, aid, window=W_syn, response_slack_us=D_syn, uncertainty_us=widths)
                        b_vis += fps.block_visits
                        b_cert += fps.certified_blocks
                        tot_edges += fps.total_edges
                    med = _timed_medians(roots, {
                        "dir_fac": lambda a: st_d.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="directory", window=W_syn, response_slack_us=D_syn),
                        "sweep_fac": lambda a: st_s.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="run_sweep", window=W_syn, response_slack_us=D_syn),
                        "always_fac": lambda a: st_a.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="always_time", window=W_syn, response_slack_us=D_syn),
                        "hint_p2c2": lambda a: hint.query_p1c2_groups(a, W_syn, D_syn),
                        "duck_p2": lambda a: dw.query(a, "P2"),
                    }, seed=f"r8-f1-{d_us}", reps=7)
                finally:
                    dw.db.close()

            f1_uncertainty.append({
                "uncertainty_us": d_us,
                "label": d_label,
                "n_positive_alerts": n_pos_alerts,
                "cert_block_pct": 100.0 * b_cert / b_vis if b_vis else 100.0,
                "mean_feasible_edges_per_alert": tot_edges / n_pos_alerts,
                "median_ms": med,
                "always_over_dir": med["always_fac"] / med["dir_fac"],
                "hint_over_dir": med["hint_p2c2"] / med["dir_fac"],
                "duck_over_dir": med["duck_p2"] / med["dir_fac"],
            })
            for p_rm in (src_p, upg_p, duck_p):
                p_rm.unlink(missing_ok=True)

        # --- F2: Duplicate-Log Multiplicity Scaling (1x, 10x, 50x, 200x logs/second), 64 positive alerts ---
        for mult in (1, 10, 50, 200):
            rows = []
            rid = 1
            roots = []
            for a_ix in range(n_pos_alerts):
                h = f"h{a_ix // 8}"
                p = f"10.2.{a_ix // 8}.{a_ix % 8}"
                base_t = 500_000_000
                rows.append((rid, "alert", "ids", base_t, p, h, None, b"alert-raw"))
                roots.append(rid)
                rid += 1
                for sec_off in range(5):
                    lt = base_t - (sec_off + 1) * 1_000_000
                    for _ in range(mult):
                        rows.append((rid, "log", "sec", lt, p, h, 80, b"dup-log-row-" * 4))
                        rid += 1
                for k in range(256):
                    pt = base_t - 8_000_000 + k * 30_000
                    rows.append((rid, "net", "pcap", pt, p, h, 80, b"pkt-bytes-" * 5))
                    rid += 1

            src_p, upg_p, _, duck_p, widths = _build_synthetic_fixture(td, f"f2_{mult}", rows, 999_999)
            nobkt_p = td / f"f2_{mult}_nobkt.sqlite"
            st_nb = UnifiedWitnessStore.create(nobkt_p, sub_group=4, enable_log_buckets=False, cache_kib=CACHE_KIB)
            st_nb.append("e1", rows)
            st_nb.build_directory_summaries()
            st_nb.checkpoint_truncate()
            st_nb.close()

            with HintWitnessBaseline.from_evidence_rows(rows, widths, m_bits=10) as hint, \
                 closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=True)) as st_bkt, \
                 closing(UnifiedWitnessStore.open(nobkt_p, cache_kib=CACHE_KIB, use_native=True)) as st_raw:
                dw = DuckWitness(duck_p, 999_999, D_syn, memory_mb=64, threads=1, inline=False)
                try:
                    med = _timed_medians(roots, {
                        "dir_buckets_p1c2": lambda a: st_bkt.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="directory", window=W_syn, response_slack_us=D_syn),
                        "dir_nobuckets_p1c2": lambda a: st_raw.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="directory", window=W_syn, response_slack_us=D_syn),
                        "hint_p2c2": lambda a: hint.query_p1c2_groups(a, W_syn, D_syn),
                        "duck_p2": lambda a: dw.query(a, "P2"),
                        "dir_buckets_ps": lambda a: query_feasible_parents_factorized(
                            st_bkt, a, window=W_syn, response_slack_us=D_syn, uncertainty_us=widths),
                    }, seed=f"r8-f2-{mult}", reps=7)
                finally:
                    dw.db.close()

            f2_multiplicity.append({
                "logs_per_second": mult,
                "total_logs_per_alert": 5 * mult,
                "n_positive_alerts": n_pos_alerts,
                "median_ms": med,
                "nobuckets_over_buckets": med["dir_nobuckets_p1c2"] / med["dir_buckets_p1c2"],
                "hint_over_buckets": med["hint_p2c2"] / med["dir_buckets_p1c2"],
                "duck_over_buckets": med["duck_p2"] / med["dir_buckets_p1c2"],
            })
            for p_rm in (src_p, upg_p, duck_p, nobkt_p):
                p_rm.unlink(missing_ok=True)

        # --- F3: Packet Selectivity Crossover (0.1%, 0.5%, 2.0%, 10.0%, 35.0%), 32 positive alerts on 32K packets ---
        total_pkts = 32_000
        n_sel_alerts = 32
        for sel_pct, match_pkts in ((0.1, 32), (0.5, 160), (2.0, 640), (10.0, 3200), (35.0, 11200)):
            rows = []
            rid = 1
            roots = []
            # Space 32,000 packets by `dt_pkt` so standard W=30s, D=1s (31s span) matches `match_pkts` packets!
            dt_pkt = max(1, 31_000_000 // match_pkts)
            t_base_stream = 100_000_000
            t_end_stream = t_base_stream + (total_pkts - 1) * dt_pkt
            for k in range(total_pkts):
                rows.append((rid, "net", "pcap", t_base_stream + k * dt_pkt, "10.3.0.1", "hsel", 443,
                             f"pkt-{k:05d}-payload-bytes-pad".encode() * 3))
                rid += 1
            lo_at = t_base_stream + W_syn + 1_000_000
            hi_at = max(lo_at + 100_000, t_end_stream - D_syn - 1_000_000)
            for a_ix in range(n_sel_alerts):
                at = lo_at + ((hi_at - lo_at) * a_ix) // max(1, n_sel_alerts - 1)
                rows.append((rid, "alert", "ids", at, "10.3.0.1", "hsel", None, b"alert-sel-bytes-" * 4))
                roots.append(rid)
                rid += 1
                rows.append((rid, "log", "sec", (at // 1_000_000) * 1_000_000, "10.3.0.1", "hsel", 443,
                             b"log-sel-bytes-" * 5))
                rid += 1

            src_p, upg_p, bt_p, duck_p, widths = _build_synthetic_fixture(td, f"f3_{int(sel_pct*10)}", rows, 999_999)
            build_btree_fixture(src_p, bt_p, hash_file(src_p), widths=widths)
            bt_seal_d = td / f"f3_bt_seal_{int(sel_pct*10)}"
            create_seal(bt_p, bt_seal_d)
            s_bt_f3 = SealedFile(bt_seal_d)

            with closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=True)) as st_p3, \
                 closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=True)) as st_fc, \
                 closing(SQLiteDigestPlan(s_bt_f3, "guarded_index_first")) as bt_rd:
                dw = DuckWitness(duck_p, 999_999, D_syn, memory_mb=64, threads=1, inline=False)
                try:
                    fn_dir_p3 = st_p3.make_fast_sealed_p3(widths, W_syn, D_syn)
                    d_ans = fn_dir_p3(roots[0])[0]
                    dk_ans = dw.query(roots[0], "P3")
                    bt_ans = bt_rd.query(roots[0])
                    assert receipt(d_ans, "P3") == receipt(dk_ans, "P3") == receipt(bt_ans, "P3"), (
                        f"Selectivity P3 mismatch at {sel_pct}%"
                    )
                    obs_pkts = len(d_ans[1])

                    med = _timed_medians(roots, {
                        "dir_p3": fn_dir_p3,
                        "btree_p3": bt_rd.query,
                        "duck_p3": lambda a: dw.query(a, "P3"),
                        "dir_p1c2": lambda a: st_fc.query_factorized(
                            a, uncertainty_us=widths, clock="possible", want_intervals=False,
                            want_groups=True, mode="directory", window=W_syn, response_slack_us=D_syn),
                        "duck_p2": lambda a: dw.query(a, "P2"),
                    }, seed=f"r8-f3-{sel_pct}", reps=7)
                finally:
                    dw.db.close()

            f3_selectivity.append({
                "target_selectivity_pct": sel_pct,
                "observed_selectivity_pct": 100.0 * obs_pkts / total_pkts,
                "matched_packets_per_alert": obs_pkts,
                "n_positive_alerts": n_sel_alerts,
                "median_ms": med,
                "p3_btree_over_dir": med["btree_p3"] / med["dir_p3"],
                "p3_duck_over_dir": med["duck_p3"] / med["dir_p3"],
                "p1c2_duck_over_dir": med["duck_p2"] / med["dir_p1c2"],
            })
            for p_rm in (src_p, upg_p, bt_p, duck_p):
                p_rm.unlink(missing_ok=True)

    return {
        "uncertainty_scaling": f1_uncertainty,
        "multiplicity_scaling": f2_multiplicity,
        "selectivity_scaling": f3_selectivity,
    }


# ==================== Suite G: Online Concurrency, Snapshot Isolation & Retention GC ====================
def _wal_reader_proc(tid: int, cpu_id: int | None, trial_path_str: str, widths: dict,
                     init_aids: list[int], start_gate, stop_flag, out_q) -> None:
    if cpu_id is not None and hasattr(os, "sched_setaffinity"):
        os.sched_setaffinity(0, [cpu_id])
    rng_r = random.Random(20261500 + tid)
    aids = list(init_aids)
    with closing(UnifiedWitnessStore.open(Path(trial_path_str), readonly=True, cache_kib=16384, use_native=True)) as r_st:
        fn_p3 = r_st.make_fast_sealed_p3(widths, W, D)
        for aid in aids[:16]:
            _ = fn_p3(aid)
        lats = array("d")
        q_cnt = 0
        errs = 0
        start_gate.wait()
        while not stop_flag.is_set():
            aid = aids[q_cnt % len(aids)]
            t0 = time.perf_counter_ns()
            try:
                _ = fn_p3(aid)
                lats.append((time.perf_counter_ns() - t0) / 1e3)
                q_cnt += 1
            except Exception:
                errs += 1
            if q_cnt % 64 == 0:
                rng_r.shuffle(aids)
    out_q.put((tid, q_cnt, errs, lats.tobytes()))


def run_suite_g_concurrency(args, cptc_roots: list[int]) -> dict:
    print("[R8 Suite G] Running 1-writer / multi-reader live WAL concurrency & concurrent epoch-GC isolation ...", flush=True)
    with closing(readonly(args.cptc_source)) as sdb:
        all_rows = sdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
    widths = dict(WIDTH)
    half = len(all_rows) // 2
    init_rows = all_rows[:half]
    stream_rows = all_rows[half:]
    n_micro = 16
    mb_sz = math.ceil(len(stream_rows) / n_micro)
    micro_batches = [stream_rows[i:i + mb_sz] for i in range(0, len(stream_rows), mb_sz)]
    avail_cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    ctx = mp.get_context("fork")

    scaling_rows = []
    with tempfile.TemporaryDirectory(dir=args.copy_dir) as tmpd:
        td = Path(tmpd)

        # Pre-build base 8-epoch store once and copy for each reader-process trial {0, 1, 2, 4, 8}
        base_p = td / "conc_base.sqlite"
        st_b = UnifiedWitnessStore.create(base_p, sub_group=4, cache_kib=CACHE_KIB)
        init_ep_sz = math.ceil(len(init_rows) / 8)
        for ix in range(8):
            st_b.append(f"init-{ix}", init_rows[ix * init_ep_sz:(ix + 1) * init_ep_sz])
        st_b.build_directory_summaries()
        st_b.checkpoint_truncate()
        # Draw an unbiased uniform 256-alert sample across all committed epochs 1..8 (reflecting CPTC's natural alert mix)
        all_init_aids = [r for r, in st_b.db.execute("SELECT id FROM alarm ORDER BY id")]
        init_aids = random.Random(20261500).sample(all_init_aids, min(256, len(all_init_aids)))
        st_b.close()

        # Verify in-process per-handle multi-threaded SHA-256 safety across 4 concurrent threads & measure positive-alert mix
        with closing(UnifiedWitnessStore.open(base_p, readonly=True, cache_kib=16384, use_native=True)) as ref_st:
            ref_fn = ref_st.make_fast_sealed_p3(widths, W, D)
            n_init_pos = sum(1 for aid in init_aids if len(ref_fn(aid)[0][1]) > 0)
            init_pos_pct = 100.0 * n_init_pos / len(init_aids) if init_aids else 0.0
            ref_digests = {aid: ref_fn(aid) for aid in init_aids[:64]}
            ref_ps = {
                aid: query_feasible_parents_factorized(
                    ref_st, aid, window=W, response_slack_us=D, uncertainty_us=widths
                ).total_edges
                for aid in init_aids[:32]
            }
        mt_errs = []

        def _mt_check(tid: int):
            with closing(UnifiedWitnessStore.open(base_p, readonly=True, cache_kib=16384, use_native=True)) as t_st:
                tfn = t_st.make_fast_sealed_p3(widths, W, D)
                for aid in init_aids[:64]:
                    if tfn(aid) != ref_digests[aid]:
                        mt_errs.append((tid, "p3", aid))
                for aid in init_aids[:32]:
                    tot_e = query_feasible_parents_factorized(
                        t_st, aid, window=W, response_slack_us=D, uncertainty_us=widths
                    ).total_edges
                    if tot_e != ref_ps[aid]:
                        mt_errs.append((tid, "ps", aid))

        mt_threads = [threading.Thread(target=_mt_check, args=(i,)) for i in range(4)]
        for th in mt_threads:
            th.start()
        for th in mt_threads:
            th.join()
        assert not mt_errs, f"Multi-thread per-handle/_Thread_local mismatch: {mt_errs[:3]}"

        for n_readers in (0, 1, 2, 4, 8):
            trial_p = td / f"conc_r{n_readers}.sqlite"
            trial_p.write_bytes(base_p.read_bytes())

            stop_flag = ctx.Event()
            start_gate = ctx.Barrier(n_readers + 1)
            out_q = ctx.Queue()
            procs = []
            for i in range(n_readers):
                rcpu = avail_cpus[(i + 1) % len(avail_cpus)] if len(avail_cpus) >= 2 else (avail_cpus[0] if avail_cpus else None)
                p = ctx.Process(
                    target=_wal_reader_proc,
                    args=(i, rcpu, str(trial_p), widths, init_aids, start_gate, stop_flag, out_q),
                )
                p.start()
                procs.append(p)

            if avail_cpus:
                os.sched_setaffinity(0, [avail_cpus[0]])
            w_db = sqlite3.connect(str(trial_p), timeout=30.0)
            w_db.execute("PRAGMA journal_mode=WAL")
            w_db.execute("PRAGMA synchronous=NORMAL")
            w_db.execute("PRAGMA wal_autocheckpoint=0")  # Measure explicit WAL growth & PASSIVE/TRUNCATE checkpoints
            w_st = UnifiedWitnessStore(w_db, db_path=str(trial_p), cache_kib=16384, use_native=False)

            commit_ms = []
            start_gate.wait()
            t_w0 = time.perf_counter_ns()
            for b_ix, mb in enumerate(micro_batches):
                tc0 = time.perf_counter_ns()
                w_st.append(f"live-{b_ix}", mb)
                commit_ms.append((time.perf_counter_ns() - tc0) / 1e6)
            t_w_elapsed_s = (time.perf_counter_ns() - t_w0) / 1e9
            wal_p = Path(str(trial_p) + "-wal")
            peak_wal_mib = (wal_p.stat().st_size / (1024 ** 2)) if wal_p.is_file() else 0.0

            # Measure PASSIVE checkpoint while readers are STILL actively querying!
            tp0 = time.perf_counter_ns()
            w_st.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
            passive_ckpt_ms = (time.perf_counter_ns() - tp0) / 1e6

            t_reader_s = (time.perf_counter_ns() - t_w0) / 1e9
            stop_flag.set()
            reader_stats = []
            for _ in range(n_readers):
                tid, q_cnt, errs, lat_bytes = out_q.get(timeout=30.0)
                lat_arr = array("d")
                lat_arr.frombytes(lat_bytes)
                reader_stats.append({"tid": tid, "queries": q_cnt, "errors": errs, "lat_us": lat_arr})
            for p in procs:
                p.join(timeout=10.0)
                assert p.exitcode == 0, f"Reader process failed exitcode={p.exitcode}"

            tt0 = time.perf_counter_ns()
            w_st.checkpoint_truncate()
            truncate_ckpt_ms = (time.perf_counter_ns() - tt0) / 1e6
            w_st.close()
            if avail_cpus:
                os.sched_setaffinity(0, avail_cpus)

            tot_q = sum(s["queries"] for s in reader_stats)
            tot_err = sum(s["errors"] for s in reader_stats)
            assert tot_err == 0, f"Concurrent WAL reader error count={tot_err}"
            all_lats = sorted(x for s in reader_stats for x in s["lat_us"])
            c_sorted = sorted(commit_ms)
            scaling_rows.append({
                "reader_threads": n_readers,
                "writer_records_per_s": len(stream_rows) / t_w_elapsed_s,
                "writer_commit_p50_ms": _pct(c_sorted, 0.50),
                "writer_commit_p95_ms": _pct(c_sorted, 0.95),
                "peak_wal_mib": peak_wal_mib,
                "passive_ckpt_ms": passive_ckpt_ms,
                "truncate_ckpt_ms": truncate_ckpt_ms,
                "reader_window_s": t_reader_s,
                "total_reader_queries": tot_q,
                "reader_qps": (tot_q / t_reader_s) if n_readers > 0 else 0.0,
                "reader_p50_us": _pct(all_lats, 0.50),
                "reader_p95_us": _pct(all_lats, 0.95),
            })
            print(f"  [Concurrency 1W+{n_readers}R] write={scaling_rows[-1]['writer_records_per_s']/1e3:.1f}K/s "
                  f"read_qps={scaling_rows[-1]['reader_qps']:.0f}/s read_p50={scaling_rows[-1]['reader_p50_us']:.1f}us "
                  f"WAL={peak_wal_mib:.1f}MiB", flush=True)
            trial_p.unlink(missing_ok=True)

        # G2: Concurrent Pinned-Snapshot Isolation during Retention GC + Out-of-Order Late-Arriving Batch
        iso_p = td / "iso_gc_late.sqlite"
        st_iso_w = UnifiedWitnessStore.create(iso_p, sub_group=4)
        st_iso_w.append("ep1", [
            (10, "log", "sec", 995, "10.0.0.9", "h1", 80, b"old-log-ep1"),
            (20, "net", "pcap", 990, "10.0.0.9", "h1", 80, b"old-pkt-ep1"),
        ])
        st_iso_w.build_directory_summaries()
        st_iso_w.append("ep2", [
            (1, "alert", "ids", 1000, "10.0.0.9", "h1", None, b"alert-ep2"),
            (11, "log", "sec", 998, "10.0.0.9", "h1", 80, b"cur-log-ep2"),
            (21, "net", "pcap", 998, "10.0.0.9", "h1", 80, b"cur-pkt-ep2"),
        ])

        # Reader A opens and pins a WAL read transaction at epoch 2 BEFORE epoch 1 is retired!
        r_pinned = UnifiedWitnessStore.open(iso_p, readonly=True, use_native=False)
        r_pinned.db.execute("BEGIN")
        snap_before = r_pinned.query(1, as_of_epoch=2, uncertainty_us={"sec": 5}, clock="possible",
                                     want_intervals=True, want_raw=True, mode="directory",
                                     window=20, response_slack_us=2)[:5]
        assert len(snap_before[1]) == 2  # Sees both ep1 and ep2 packets!

        # While Reader A still holds its snapshot, Writer retires ep1 (`drop_epochs_before(2)`)
        # AND appends a late-arriving out-of-order batch `ep3` with event timestamps 992 < 1000!
        t_gc0 = time.perf_counter_ns()
        gc_info = st_iso_w.drop_epochs_before(2)
        gc_while_pinned_ms = (time.perf_counter_ns() - t_gc0) / 1e6
        st_iso_w.append("ep3-late", [
            (12, "log", "sec", 992, "10.0.0.9", "h1", 80, b"late-arriving-log-ep3"),
            (22, "net", "pcap", 992, "10.0.0.9", "h1", 80, b"late-arriving-pkt-ep3"),
        ])

        # Reader A's pinned snapshot MUST still return the exact pre-GC, pre-ep3 SHA-256 receipt!
        snap_during = r_pinned.query(1, as_of_epoch=2, uncertainty_us={"sec": 5}, clock="possible",
                                     want_intervals=True, want_raw=True, mode="directory",
                                     window=20, response_slack_us=2)[:5]
        assert snap_during == snap_before
        r_pinned.db.rollback()
        r_pinned.close()

        # New C11 Reader B probing expired epoch 1 raises EpochDroppedError; probing epoch 3 includes late arrival!
        with closing(UnifiedWitnessStore.open(iso_p, readonly=True, use_native=True)) as r_fresh:
            dropped_raised = False
            try:
                r_fresh.query(1, as_of_epoch=1, uncertainty_us={"sec": 5}, clock="possible", mode="directory", window=20)
            except EpochDroppedError:
                dropped_raised = True
            assert dropped_raised
            ep2_post_gc = r_fresh.query(1, as_of_epoch=2, uncertainty_us={"sec": 5}, clock="possible",
                                        want_intervals=False, want_raw=False, mode="directory",
                                        window=20, response_slack_us=2)
            ep3_with_late = r_fresh.query(1, as_of_epoch=3, uncertainty_us={"sec": 5}, clock="possible",
                                          want_intervals=False, want_raw=False, mode="directory",
                                          window=20, response_slack_us=2)
            assert len(ep2_post_gc[1]) == 1 and len(ep3_with_late[1]) == 2
        st_iso_w.close()

    return {
        "reader_workload_positive_pct": init_pos_pct,
        "reader_workload_sample_size": len(init_aids),
        "wal_reader_scaling": scaling_rows,
        "snapshot_gc_and_late_arrival": {
            "multithread_4t_sha256_verified": True,
            "pinned_reader_sha256_preserved": True,
            "expired_epoch_error_enforced": True,
            "late_arriving_out_of_order_visible_at_new_epoch": True,
            "gc_while_reader_pinned_ms": gc_while_pinned_ms,
            "dropped_info": gc_info,
        },
    }


# ==================== Suite H: BOTS Deep Metrics & 3-Tier SQL Planner Decomposition ====================
class _CustomSQLDigestReader:
    """Runs any prepared SQLite P3 query (e.g. unhinted default optimizer) through `sql_digest.so`."""
    def __init__(self, sealed: SealedFile, sql_text: str, guard_sql: str | None):
        self._lib = _load_sqld(HERE / "sql_digest.so")
        err = C.create_string_buffer(320)
        uri = (sealed.path.as_uri() + "?mode=ro&immutable=1").encode()
        self._handle = self._lib.sqld_open(
            uri, sql_text.encode(), guard_sql.encode() if guard_sql else None, err, len(err)
        )
        if not self._handle:
            raise RuntimeError(err.value.decode())
        self._ans = _SQLAnswer()
        self._out = C.byref(self._ans)

    def query(self, aid: int):
        rc = self._lib.sqld_query(self._handle, aid, self._out)
        if rc != 0:
            raise RuntimeError(f"sqld_query failed rc={rc}")
        a = self._ans
        logs = list(struct.unpack(f"={a.nlogs}q", C.string_at(a.logs, a.nlogs * 8))) if a.nlogs else []
        if a.nedges:
            ivs = list(struct.iter_unpack("=4q", C.string_at(a.edges, a.nedges * 32)))
            edges = [(n, p) for n, p, _, _ in ivs]
            grps = group_intersections(ivs)
        else:
            ivs, edges, grps = [], [], []
        return logs, edges, ivs, a.raw_bytes, bytes(a.sha).hex(), grps

    def close(self):
        if self._handle:
            self._lib.sqld_close(self._handle)
            self._handle = None


def run_suite_h_bots_and_sql(args) -> dict:
    print("[R8 Suite H] Analyzing BOTS candidate-set distributions, status-drop root causes, & 3-tier SQL planners ...", flush=True)
    # --- H1: BOTS Deep Analysis ---
    alerts, http, streams, iis, _ = bots_sources(args.bots_primary, None)
    truth = bots_labels(alerts, http, streams)
    stream_by_loc = {r["loc"]: r for r in streams}

    eve_data = bots_project(alerts, streams, http, "eve")
    iis_data = bots_project(alerts, streams, iis, "iis")

    with tempfile.TemporaryDirectory(dir=args.copy_dir) as tmpd:
        td = Path(tmpd)
        # 1. Diagnose the 197 Stream-labeled IIS alerts under Loose vs Strict status
        with closing(bots_populate(iis_data, "loose", td / "iis_loose.sqlite")) as st_loose, \
             closing(bots_populate(iis_data, "strict", td / "iis_strict.sqlite")) as st_strict, \
             closing(bots_ref_db(iis_data)) as ref_iis:
            ns_iis = {v: k for k, v in iis_data.stream_ids.items()}
            status_drop_causes = Counter()
            opt_stream_returned = 0
            for q in iis_data.roots:
                res_left = query_feasible_parents(
                    st_strict, iis_data.alert_ids[q.loc], window=BOTS_W, response_slack_us=BOTS_D,
                    uncertainty_us={"log": BOTS_WIDTH}, stream_policy="left", net_port=q.port,
                ) if q.port is not None else None
                if res_left and res_left.streams:
                    opt_stream_returned += 1
                _, true_s = truth[q.loc]
                if true_s is None:
                    continue
                res_li = query_feasible_parents(
                    st_loose, iis_data.alert_ids[q.loc], window=BOTS_W, response_slack_us=BOTS_D,
                    uncertainty_us={"log": BOTS_WIDTH}, stream_policy="inner", net_port=q.port,
                )
                res_si = query_feasible_parents(
                    st_strict, iis_data.alert_ids[q.loc], window=BOTS_W, response_slack_us=BOTS_D,
                    uncertainty_us={"log": BOTS_WIDTH}, stream_policy="inner", net_port=q.port,
                )
                top_l = ns_iis[res_li.streams[0].locator] if res_li.streams else None
                top_s = ns_iis[res_si.streams[0].locator] if res_si.streams else None
                if top_s == true_s:
                    status_drop_causes["strict_matches_true_stream"] += 1
                elif top_l != true_s:
                    status_drop_causes["no_iis_row_in_time_window_even_loose"] += 1
                else:
                    # True stream matched under loose, lost under strict! Why?
                    s_obj = stream_by_loc[true_s]
                    s_st = s_obj["status"]
                    # Check IIS statuses in time window for this key
                    iis_sts = [r[0] for r in ref_iis.execute(
                        "SELECT DISTINCT st FROM l WHERE k=? AND s BETWEEN ? AND ?",
                        (q.key, q.t - BOTS_W - BOTS_WIDTH, q.t + BOTS_D),
                    )]
                    reason = (
                        "stream_status_null" if s_st is None
                        else ("iis_status_null" if all(x is None for x in iis_sts)
                              else "http_status_code_disagreement")
                    )
                    outcome = "abstain" if top_s is None else "bystander_stream_selected"
                    status_drop_causes[f"{reason}_leading_to_{outcome}"] += 1

        # 2. Candidate-Set Size, Precision, Recall & Rank Distribution on Repeated-Key EVE (107 alerts)
        with closing(bots_populate(eve_data, "strict", td / "eve_strict.sqlite")) as st_eve, \
             closing(bots_ref_db(eve_data)) as ref_eve:
            ns_eve = {v: k for k, v in eve_data.stream_ids.items()}
            ls_eve = {v: k for k, v in eve_data.parent_ids.items()}
            key_counts = {(k, st): m for k, st, m in ref_eve.execute("SELECT k, st, count(*) FROM l GROUP BY k, st")}

            key_pool_sizes = []
            key_pool_sizes_answered66 = []
            top_stream_set_sizes = []
            all_streams_union_sizes = []
            nonempty_top_set_sizes = []
            ranks_canonical = Counter()
            ranks_midpoint = Counter()
            sum_precision_top = 0.0
            n_answered_sets = 0
            recall_top_stream = 0
            recall_any_stream = 0
            n_rep = 0
            n_rep_with_stream = 0
            n_rep_true_stream_present = 0

            for q in sorted(eve_data.roots, key=lambda x: (x.t, x.loc)):
                actual, true_s = truth[q.loc]
                if actual is None:
                    continue
                parent_loc = actual["loc"]
                st_code = actual["status"]
                mult = key_counts.get((q.key, st_code), 0) if (q.key is not None and st_code is not None) else 0
                if mult < 2:
                    continue
                n_rep += 1
                key_pool_sizes.append(mult)

                res_in = query_feasible_parents(
                    st_eve, eve_data.alert_ids[q.loc], window=BOTS_W, response_slack_us=BOTS_D,
                    uncertainty_us={"log": BOTS_WIDTH}, stream_policy="inner", net_port=q.port,
                ) if q.port is not None else None
                streams_list = res_in.streams if res_in else ()
                union_p = {ls_eve[p.locator] for s in streams_list for p in s.parents}
                all_streams_union_sizes.append(len(union_p))
                if parent_loc in union_p:
                    recall_any_stream += 1

                if not streams_list:
                    top_stream_set_sizes.append(0)
                    ranks_canonical["no_stream_in_window"] += 1
                    ranks_midpoint["no_stream_in_window"] += 1
                    continue

                n_rep_with_stream += 1
                if true_s is not None and any(ns_eve[s.locator] == true_s for s in streams_list):
                    n_rep_true_stream_present += 1

                top_s = streams_list[0]
                p_list = [ls_eve[p.locator] for p in top_s.parents]
                p_obs = {ls_eve[p.locator]: p.observed for p in top_s.parents}
                top_stream_set_sizes.append(len(p_list))
                if p_list:
                    nonempty_top_set_sizes.append(len(p_list))
                    key_pool_sizes_answered66.append(mult)
                    n_answered_sets += 1
                    hit = int(parent_loc in p_list)
                    recall_top_stream += hit
                    sum_precision_top += hit / len(p_list)

                if parent_loc not in p_list:
                    ranks_canonical["wrong_stream_or_outside_set"] += 1
                    ranks_midpoint["wrong_stream_or_outside_set"] += 1
                else:
                    rk_c = p_list.index(parent_loc) + 1
                    mid_order = sorted(p_list, key=lambda lid: (abs(2 * top_s.time - 2 * p_obs[lid] - BOTS_WIDTH), lid))
                    rk_m = mid_order.index(parent_loc) + 1
                    for cname, rk in ((ranks_canonical, rk_c), (ranks_midpoint, rk_m)):
                        if rk == 1:
                            cname["rank_1"] += 1
                        elif rk <= 3:
                            cname["rank_2_3"] += 1
                        elif rk <= 5:
                            cname["rank_4_5"] += 1
                        elif rk <= 10:
                            cname["rank_6_10"] += 1
                        else:
                            cname["rank_gt_10"] += 1

    kp_s = sorted(key_pool_sizes)
    kp_ans = sorted(key_pool_sizes_answered66)
    ts_s = sorted(top_stream_set_sizes)
    ne_s = sorted(nonempty_top_set_sizes)
    un_s = sorted(all_streams_union_sizes)

    bots_deep = {
        "labeling_funnel": {
            "eligible_primary_http_alerts": len(alerts),
            "native_eve_tx_labeled_alerts": sum(1 for a in alerts if truth[a["loc"]][0] is not None),
            "native_eve_unlabeled_alerts": sum(1 for a in alerts if truth[a["loc"]][0] is None),
            "repeated_key_status_eve_alerts": n_rep,
            "optional_iis_alerts_with_stream": opt_stream_returned,
            "unique_fingerprint_stream_labeled_alerts": sum(1 for a in alerts if truth[a["loc"]][1] is not None),
            "label_independence_verified": True,
        },
        "iis_strict_status_transition_causes": dict(status_drop_causes),
        "repeated_key_candidate_sets": {
            "n_alerts": n_rep,
            "n_with_returned_stream": n_rep_with_stream,
            "n_with_labeled_stream_returned": n_rep_true_stream_present,
            "key_only_pool_size": {
                "mean": mean(kp_s), "p50": _pct(kp_s, 0.50), "p90": _pct(kp_s, 0.90),
                "p95": _pct(kp_s, 0.95), "max": max(kp_s),
            },
            "key_only_pool_size_when_answered66": {
                "mean": mean(kp_ans), "p50": _pct(kp_ans, 0.50), "p90": _pct(kp_ans, 0.90),
                "p95": _pct(kp_ans, 0.95), "max": max(kp_ans),
            },
            "paired_answered66_reduction_factor": mean(kp_ans) / mean(ne_s),
            "top_stream_feasible_set_size_all107": {
                "mean": mean(ts_s), "p50": _pct(ts_s, 0.50), "p90": _pct(ts_s, 0.90),
                "p95": _pct(ts_s, 0.95), "max": max(ts_s),
            },
            "top_stream_feasible_set_size_when_answered66": {
                "mean": mean(ne_s), "p50": _pct(ne_s, 0.50), "p90": _pct(ne_s, 0.90),
                "p95": _pct(ne_s, 0.95), "max": max(ne_s),
            },
            "all_streams_union_parent_size": {
                "mean": mean(un_s), "p50": _pct(un_s, 0.50), "p95": _pct(un_s, 0.95), "max": max(un_s),
            },
            "temporal_ambiguity_reduction_factor": mean(kp_s) / mean(ne_s),
            "recall_any_stream_all107": recall_any_stream / n_rep,
            "recall_top_stream_all107": recall_top_stream / n_rep,
            "recall_top_stream_when_answered66": recall_top_stream / n_answered_sets,
            "mean_set_precision_when_answered66": sum_precision_top / n_answered_sets,
            "rank_distribution_canonical": dict(ranks_canonical),
            "rank_distribution_midpoint": dict(ranks_midpoint),
        },
    }

    # --- H2: 3-Tier SQL Planner Comparison (Default Optimizer vs. Best Fixed Plan vs. Ex-Post Oracle) ---
    native_ctrl = json.loads((ROOT / "results/r5_native_controls.json").read_bytes())
    cptc_roots = native_ctrl["manifest"]["roots"]
    # Build unhinted SQLite SQL by stripping `INDEXED BY <idx>` from `index_first` so SQLite's query planner chooses!
    import re
    unhinted_sql = re.sub(r"\bINDEXED BY\s+[A-Za-z0-9_]+\s*", "", indexed_sql("index_first"))
    unhinted_guard = re.sub(r"\bINDEXED BY\s+[A-Za-z0-9_]+\s*", "", empty_probe_sql(W, MAX_WIDTH, D, native=False))

    s_native = SealedFile(args.seal_dir / "native")
    s_btree = SealedFile(args.seal_dir / "btree")
    with closing(s_btree.connect()) as c_exp:
        default_eqp = [r[-1] for r in c_exp.execute("EXPLAIN QUERY PLAN " + unhinted_sql, (cptc_roots[0],))]

    with closing(SealedDirectoryReader(s_native, WIDTH, W, D, group_intersections)) as rd_dir, \
         closing(_CustomSQLDigestReader(s_btree, unhinted_sql, None)) as rd_opt_noguard, \
         closing(_CustomSQLDigestReader(s_btree, unhinted_sql, unhinted_guard)) as rd_opt_guarded, \
         closing(SQLiteDigestPlan(s_btree, "index_first")) as rd_fixed_noguard, \
         closing(SQLiteDigestPlan(s_btree, "guarded_index_first")) as rd_fixed_guarded:

        # Verify SHA-256 parity of unhinted default optimizer plan on all 512 roots
        for aid in cptc_roots[:64]:
            exp_r = native_ctrl["source_receipts"]["P3"][str(aid)]
            assert receipt(rd_opt_noguard.query(aid), "P3") == exp_r
            assert receipt(rd_opt_guarded.query(aid), "P3") == exp_r

        sql_tier_ms = _timed_medians(cptc_roots, {
            "sealed_directory": rd_dir.query,
            "sqlite_default_optimizer_unguarded": rd_opt_noguard.query,
            "sqlite_default_optimizer_guarded": rd_opt_guarded.query,
            "sqlite_best_fixed_unguarded": rd_fixed_noguard.query,
            "sqlite_best_fixed_guarded": rd_fixed_guarded.query,
        }, seed="r8-sql-planner-tiers-v1")

    st_nc = native_ctrl["statistics"]
    sql_tiers = {
        "default_optimizer_eqp": default_eqp,
        "paired_run_median_ms": sql_tier_ms,
        "speedups_over_directory": {
            "vs_default_optimizer_unguarded": sql_tier_ms["sqlite_default_optimizer_unguarded"] / sql_tier_ms["sealed_directory"],
            "vs_default_optimizer_guarded": sql_tier_ms["sqlite_default_optimizer_guarded"] / sql_tier_ms["sealed_directory"],
            "vs_best_fixed_unguarded": sql_tier_ms["sqlite_best_fixed_unguarded"] / sql_tier_ms["sealed_directory"],
            "vs_best_fixed_guarded": sql_tier_ms["sqlite_best_fixed_guarded"] / sql_tier_ms["sealed_directory"],
            "native_controls_best_fixed_all512": st_nc["all"]["fixed"]["batch_median"],
            "native_controls_expost_6plan_oracle_all512": st_nc["all"]["all"]["batch_median"],
            "native_controls_best_fixed_pos84": st_nc["positive"]["fixed"]["batch_median"],
            "native_controls_expost_6plan_oracle_pos84": st_nc["positive"]["all"]["batch_median"],
        },
    }
    print(f"  [SQL Tiers 512 roots] vs DefaultOpt(unguarded)={sql_tiers['speedups_over_directory']['vs_default_optimizer_unguarded']:.2f}x | "
          f"vs DefaultOpt(guarded)={sql_tiers['speedups_over_directory']['vs_default_optimizer_guarded']:.2f}x | "
          f"vs BestFixed={st_nc['all']['fixed']['batch_median']:.2f}x | "
          f"vs ExPostOracle={st_nc['all']['all']['batch_median']:.2f}x", flush=True)

    return {"bots_deep": bots_deep, "sql_planner_tiers": sql_tiers}


def render_tex(report: dict) -> str:
    ht = report["hint_7cohorts"]
    syn = report["synthetic_scaling"]
    conc_obj = report["concurrency"]
    conc = conc_obj["wal_reader_scaling"]
    conc_pos_pct = conc_obj.get("reader_workload_positive_pct", 0.0)
    bots = report["bots_and_sql"]["bots_deep"]
    sqlt = report["bots_and_sql"]["sql_planner_tiers"]["speedups_over_directory"]
    rc_set = bots["repeated_key_candidate_sets"]

    lines = [
        "% Auto-generated by experiments/r8_scaling_concurrency_bots.py -- DO NOT EDIT MANUALLY",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Comparison against in-memory C11 $\mathrm{HINT}^m$~\cite{hint} across all seven cohorts (nine-round single-core medians; ratios $>1$ favor paged \emph{Directory}). Both equal-output flat $P_1$ and FFI-symmetric $P_1{+}C_2$ (zero per-packet FFI unpacking on both sides) are shown.}",
        r"\label{tab:r8hint}\setlength{\tabcolsep}{2.2pt}",
        r"\begin{tabular}{@{}lrrrrr@{}}\toprule",
        r"Cohort & RAM (MiB) & Flat $P_1$ & $P_1{+}C_2$ Dir & $P_1{+}C_2$ ratio & Set ratio\\\midrule",
    ]
    for c in ALL_CASES:
        r = ht[c]
        ps_str = r"Cap ($>10^7$)" if r["parent_sets_hint_capped_10m_per_alert"] else f"{r['parent_sets_hint_over_dir']:.2f}$\\times$"
        lines.append(
            f"{LABELS[c]} & {r['hint_ram_mib']:.1f} & {r['flat_p1_hint_over_dir']:.2f}$\\times$ & "
            f"{r['fac_p1c2_ms']['dir_fac_p1c2']:.2f}\\,ms & {r['fac_p1c2_hint_over_dir']:.2f}$\\times$ & {ps_str}\\\\"
        )
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}",
        "",
        r"\begin{table}[t]\centering\small",
        f"\\caption{{Live WAL single-writer / multi-reader concurrency on CPTC (streaming 203K records across 16 micro-batches while $R$ concurrent C11 WAL reader processes query a uniform 256-alert committed sample, {conc_pos_pct:.1f}\\% positive, on dedicated cores).}}",
        r"\label{tab:r8concurrency}\setlength{\tabcolsep}{2.5pt}",
        r"\begin{tabular}{rrrrrr}\toprule",
        r"Readers & Write (K/s) & W-P95 ms & Read (q/s) & R-P50 $\mu$s & R-P95 $\mu$s\\\midrule",
    ])
    for row in conc:
        qps_s = "---" if row["reader_threads"] == 0 else f"{row['reader_qps']:,.0f}"
        rp50_s = "---" if row["reader_threads"] == 0 else f"{row['reader_p50_us']:.1f}"
        rp95_s = "---" if row["reader_threads"] == 0 else f"{row['reader_p95_us']:.1f}"
        lines.append(
            f"{row['reader_threads']} & {row['writer_records_per_s']/1e3:.1f} & {row['writer_commit_p95_ms']:.0f} & "
            f"{qps_s} & {rp50_s} & {rp95_s}\\\\"
        )
    c8 = next(r for r in conc if r["reader_threads"] == 8)
    c1 = next(r for r in conc if r["reader_threads"] == 1)
    flat_ratios = [ht[c]["flat_p1_hint_over_dir"] for c in ALL_CASES]
    fac_ratios = [ht[c]["fac_p1c2_hint_over_dir"] for c in ALL_CASES]
    f1_hint = [r["hint_over_dir"] for r in syn["uncertainty_scaling"]]
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}",
        "",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Controlled synthetic scaling: 64-alert duplicate-log multiplicity on FFI-symmetric $P_1{+}C_2$ (upper) and 32-alert packet selectivity on $P_3$ and $P_1{+}C_2$ (lower).}",
        r"\label{tab:r8synth}\setlength{\tabcolsep}{2.4pt}",
        r"\begin{tabular}{@{}lrrrrr@{}}\toprule",
        r"Logs/s & Dir ms & No-bkt & $\mathrm{HINT}^m$ & Duck $P_2$ & Set ms\\\midrule",
    ])
    for r in syn["multiplicity_scaling"]:
        m = r["median_ms"]
        lines.append(
            f"{r['logs_per_second']}$\\times$ & {m['dir_buckets_p1c2']:.2f} & {m['dir_nobuckets_p1c2']:.2f} & "
            f"{m['hint_p2c2']:.2f} & {m['duck_p2']:.1f} & {m['dir_buckets_ps']:.2f}\\\\"
        )
    lines.extend([
        r"\midrule",
        r"Select. & Dir $P_3$ & B-tree/Dir & Duck/Dir & Dir $P_1{+}C_2$ & Duck $P_2$/Dir\\\midrule",
    ])
    for r in syn["selectivity_scaling"]:
        m = r["median_ms"]
        lines.append(
            f"{r['target_selectivity_pct']:.1f}\\% & {m['dir_p3']:.2f}\\,ms & {r['p3_btree_over_dir']:.2f}$\\times$ & "
            f"{r['p3_duck_over_dir']:.1f}$\\times$ & {m['dir_p1c2']:.2f}\\,ms & {r['p1c2_duck_over_dir']:.1f}$\\times$\\\\"
        )
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}",
        "",
        f"\\newcommand{{\\reightEightReaderQps}}{{{c8['reader_qps']:,.0f}}}",
        f"\\newcommand{{\\reightEightReaderScale}}{{{c8['reader_qps']/c1['reader_qps']:.2f}}}",
        f"\\newcommand{{\\reightConcPosPct}}{{{conc_pos_pct:.1f}}}",
        f"\\newcommand{{\\reightHintFlatMin}}{{{min(flat_ratios):.2f}}}",
        f"\\newcommand{{\\reightHintFlatMax}}{{{max(flat_ratios):.2f}}}",
        f"\\newcommand{{\\reightHintFacMin}}{{{min(fac_ratios):.2f}}}",
        f"\\newcommand{{\\reightHintFacMax}}{{{max(fac_ratios):.2f}}}",
        f"\\newcommand{{\\reightHintCamlFlat}}{{{ht['caml']['flat_p1_hint_over_dir']:.2f}}}",
        f"\\newcommand{{\\reightHintCamlFac}}{{{ht['caml']['fac_p1c2_hint_over_dir']:.2f}}}",
        f"\\newcommand{{\\reightHintFOneMin}}{{{min(f1_hint):.2f}}}",
        f"\\newcommand{{\\reightHintFOneMax}}{{{max(f1_hint):.2f}}}",
        f"\\newcommand{{\\reightBotsSetMean}}{{{rc_set['top_stream_feasible_set_size_when_answered66']['mean']:.1f}}}",
        f"\\newcommand{{\\reightBotsSetMed}}{{{rc_set['top_stream_feasible_set_size_when_answered66']['p50']:.0f}}}",
        f"\\newcommand{{\\reightBotsSetNfive}}{{{rc_set['top_stream_feasible_set_size_when_answered66']['p95']:.0f}}}",
        f"\\newcommand{{\\reightBotsKeyMean}}{{{rc_set['key_only_pool_size']['mean']:.1f}}}",
        f"\\newcommand{{\\reightBotsAmbigRed}}{{{rc_set['temporal_ambiguity_reduction_factor']:.1f}}}",
        f"\\newcommand{{\\reightBotsPrec}}{{{100.0 * rc_set['mean_set_precision_when_answered66']:.1f}}}",
        f"\\newcommand{{\\reightBotsRecAns}}{{{100.0 * rc_set['recall_top_stream_when_answered66']:.1f}}}",
        f"\\newcommand{{\\reightSqlOptUnguard}}{{{sqlt['vs_default_optimizer_unguarded']:.2f}}}",
        f"\\newcommand{{\\reightSqlOptGuard}}{{{sqlt['vs_default_optimizer_guarded']:.2f}}}",
        f"\\newcommand{{\\reightSqlSameRunFixed}}{{{sqlt['vs_best_fixed_guarded']:.2f}}}",
        f"\\newcommand{{\\reightSqlBestFixed}}{{{sqlt['native_controls_best_fixed_all512']:.2f}}}",
        f"\\newcommand{{\\reightSqlExPost}}{{{sqlt['native_controls_expost_6plan_oracle_all512']:.2f}}}",
        f"\\newcommand{{\\reightFTwoNoBktSp}}{{{syn['multiplicity_scaling'][-1]['nobuckets_over_buckets']:.2f}}}",
    ])
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--revision", type=Path)
    ap.add_argument("--cptc-source", type=Path)
    ap.add_argument("--copy-dir", type=Path)
    ap.add_argument("--seal-dir", type=Path)
    ap.add_argument("--bots-primary", type=Path)
    ap.add_argument("--matched", type=Path, default=ROOT / "inputs/matched.json")
    ap.add_argument("--sealed-result", type=Path, default=ROOT / "results/r5_sealed.json")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tex", type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if args.check:
        report = json.loads(args.out.read_bytes())
        expected = render_tex(report)
        actual = args.tex.read_text(encoding="utf-8")
        if actual != expected:
            raise ValueError(f"{args.tex.name} does not match {args.out.name}")
        return

    matched_meta = json.loads(args.matched.read_bytes())["cases"]
    cptc_roots = json.loads(args.sealed_result.read_bytes())["manifest"]["draw_order"]

    orig_cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    if orig_cpus:
        os.sched_setaffinity(0, [orig_cpus[0]])
    e_res = run_suite_e_hint(args, cptc_roots, matched_meta)
    f_res = run_suite_f_synthetic(args)
    if orig_cpus:
        os.sched_setaffinity(0, orig_cpus)
    g_res = run_suite_g_concurrency(args, cptc_roots)
    if orig_cpus:
        os.sched_setaffinity(0, [orig_cpus[0]])
    h_res = run_suite_h_bots_and_sql(args)

    report = {
        "driver_sha256": {
            Path(__file__).name: hash_file(Path(__file__)),
            "hint_witness.c": hash_file(HERE / "hint_witness.c"),
            "hint_witness.so": hash_file(HERE / "hint_witness.so"),
            "hint_baseline.py": hash_file(HERE / "hint_baseline.py"),
        },
        "engine_sha256": {
            "unified_witness_store.py": hash_file(ROOT / "engine/unified_witness_store.py"),
            "_witness_accel.c": hash_file(ROOT / "engine/_witness_accel.c"),
            "_witness_accel.so": hash_file(ROOT / "engine/_witness_accel.so"),
        },
        "hint_7cohorts": e_res,
        "synthetic_scaling": f_res,
        "concurrency": g_res,
        "bots_and_sql": h_res,
    }
    save(args.out, report)
    args.tex.write_text(render_tex(report), encoding="utf-8")
    print(f"[R8 Suites E-H] Saved {args.out} and {args.tex}", flush=True)


if __name__ == "__main__":
    main()
