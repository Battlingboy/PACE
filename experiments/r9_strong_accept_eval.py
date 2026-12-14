"""R9 Strong-Accept Evaluation Suite:
  A. Four-Way Same-Store Mechanism Comparison (Tuple Scan vs. Ordinary Zone Map vs. Zone Map + Canonical Sweep vs. Projection-Aware Directory) across P1, P1+C2, L (parent sets), C4, and P3.
  B. General-Contract Empirical Verification:
     B1. C3 Certain Answers in native C11 across CPTC, MTA, CAM-LDS, and synthetic uncertainty sweep (0 us .. 35 s).
     B2. Asymmetric C2 Multi-Branch Piercing (H > Kw, H/Kw in {1, 2, 4, 8} -> 2..9 tight branches matching Theorem 1).
     B3. Asymmetric C4 Non-Empty Middle Zone (P+1 < Q, Q-P in {0, 15, 28, 34} s + degenerate Delta=0 / beta=0 boundaries).
     B4. K_kappa-Homogeneous Partitioning vs. Partial-Key Fallback on composite HTTP schemas.
  C. 50%-Positive WAL Concurrency (P3 + Factorized Parent Sets L) & Full Sustained Mixed Systems Stress Test
     (continuous 16-epoch appends + mixed-epoch readers + long pinned reader across mid-stream retention GC + PASSIVE checkpoint + late arrival).
  D. Controlled P3 Selectivity x Scale/Payload Crossover vs. DuckDB (quantifying exact columnar-scan crossover).

Supports `--check` mode for deterministic clean-room paper verification in `verify.py`.
"""
from __future__ import annotations

import argparse
from array import array
from contextlib import closing
import gc
import hashlib
import json
import math
import multiprocessing as mp
import os
from pathlib import Path
import random
import sqlite3
from statistics import median
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from cptc_btree import build as build_btree_fixture
from cptc_transfer import D, W, WIDTH, hash_file
from feasible_parents import query_feasible_parents_factorized
from matched_plans import CASES, DuckWitness, build_duckdb_stores, readonly, receipt
from r5_duck_native import DuckDigestPlan
from r5_measure import CACHE_KIB, save, schedule
from r5_sql_native import SQLiteDigestPlan
from sealed_reader import SealedFile, create_seal
from unified_witness_store import UnifiedWitnessStore
from check_r8_c4_hint import brute_c4_oracle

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


def _build_bulk_store(path: Path, rows: list[tuple], *, enable_log_buckets: bool = True,
                      build_dir: bool = True, sub_group: int = 4) -> None:
    st = UnifiedWitnessStore.create(
        path, max_group=64, sub_group=sub_group, enable_log_buckets=enable_log_buckets, cache_kib=CACHE_KIB
    )
    st.append("e1", rows)
    if build_dir:
        st.build_directory_summaries()
    st.checkpoint_truncate()
    st.close()


# ==================== Suite R9-A: 4-Way Same-Store Mechanism Comparison ====================
def run_suite_a_zonemap_comparison(args, cptc_roots: list[int], matched_meta: dict) -> dict:
    print("[R9 Suite A] Running 4-way mechanism comparison (Tuple Scan vs Zone Map vs ZM+Sweep vs Directory) ...", flush=True)
    out = {}
    with tempfile.TemporaryDirectory(prefix="r9_suite_a_") as td_s:
        td = Path(td_s)
        for case in ("cptc", "caml"):
            if case == "cptc":
                src_path = args.cptc_source
                widths = dict(WIDTH)
                all_roots = list(cptc_roots)
            else:
                src_path = args.revision / CASES[case][0]
                widths = dict(matched_meta[case]["uncertainty_us_by_source"])
                all_roots = [int(r) for r in matched_meta[case]["roots"]]

            with closing(readonly(src_path)) as sdb:
                rows = sdb.execute(
                    "SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id"
                ).fetchall()

            # Build 1-epoch bulk stores on identical 64-slot blocks & 4-slot subchunks:
            # - zm_p: no directory summaries, no log_buckets (Zone Map min/max prune + interior decode, or ZM+Sweep)
            # - dir_p: full covering directory + log_buckets (Projection-Aware Directory)
            zm_p = td / f"{case}_zm.sqlite"
            dir_p = td / f"{case}_dir.sqlite"
            bt_p = td / f"{case}_bt.sqlite"
            bt_seal_d = td / f"{case}_bt_seal"
            _build_bulk_store(zm_p, rows, enable_log_buckets=False, build_dir=False, sub_group=4)
            _build_bulk_store(dir_p, rows, enable_log_buckets=True, build_dir=True, sub_group=4)
            build_btree_fixture(src_path, bt_p, hash_file(src_path), widths=widths)
            create_seal(bt_p, bt_seal_d)
            s_bt = SealedFile(bt_seal_d)

            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
                 closing(UnifiedWitnessStore.open(zm_p, cache_kib=CACHE_KIB, use_native=True)) as st_zm_alw, \
                 closing(UnifiedWitnessStore.open(zm_p, cache_kib=CACHE_KIB, use_native=True)) as st_zm_swp, \
                 closing(SQLiteDigestPlan(s_bt, "guarded_index_first")) as bt_rd:

                # Identify positive roots cleanly
                pos_roots = []
                for aid in all_roots:
                    r0 = st_d.query_factorized(
                        aid, uncertainty_us=widths, clock="possible", want_intervals=False,
                        want_groups=True, mode="directory", window=W, response_slack_us=D,
                    )
                    if r0["total_packets"] > 0:
                        pos_roots.append(aid)

                # Verify exact parity across all modes on first 16 positive roots
                for aid in pos_roots[:16]:
                    a_dir = st_d.query_factorized(aid, uncertainty_us=widths, clock="possible", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
                    a_swp = st_zm_swp.query_factorized(aid, uncertainty_us=widths, clock="possible", want_intervals=False, want_groups=True, mode="run_sweep", window=W, response_slack_us=D)
                    a_zm = st_zm_alw.query_factorized(aid, uncertainty_us=widths, clock="possible", want_intervals=False, want_groups=True, mode="always_time", window=W, response_slack_us=D)
                    assert a_dir["total_packets"] == a_swp["total_packets"] == a_zm["total_packets"]
                    assert a_dir["groups"] == a_swp["groups"] == a_zm["groups"]
                    c4_d = st_d.query_c4_skew(aid, skew_budget_us=500_000.0, uncertainty_us=widths, domain="continuous", window=W, response_slack_us=D, want_triples=False, compute_max_budget=False, c4_mode="two_probe_dir", use_buckets=True, accel=True)
                    c4_b = st_zm_swp.query_c4_skew(aid, skew_budget_us=500_000.0, uncertainty_us=widths, domain="continuous", window=W, response_slack_us=D, want_triples=False, compute_max_budget=False, c4_mode="block_scan", use_buckets=False, accel=True)
                    c4_p = st_zm_alw.query_c4_skew(aid, skew_budget_us=500_000.0, uncertainty_us=widths, domain="continuous", window=W, response_slack_us=D, want_triples=False, compute_max_budget=False, c4_mode="packet_scan", use_buckets=False, accel=True)
                    assert (c4_d["strong_survives"], c4_d["weak_survives"]) == (c4_b["strong_survives"], c4_b["weak_survives"]) == (c4_p["strong_survives"], c4_p["weak_survives"])

                # Measure P1 (flat) using dedicated per-handle fast plans (zero shared fast-config overwrite!)
                p1_zm = st_zm_alw.make_fast_plan("P1", "always_time", widths, window=W, slack=D)
                p1_swp = st_zm_swp.make_fast_plan("P1", "run_sweep", widths, window=W, slack=D)
                p1_dir = st_d.make_fast_plan("P1", "directory", widths, window=W, slack=D)

                med_p1 = _timed_medians(pos_roots, {
                    "zone_map": p1_zm,
                    "zm_sweep": p1_swp,
                    "directory": p1_dir,
                }, seed=f"r9-a-p1-{case}", reps=REPS)

                med_p1c2 = _timed_medians(pos_roots, {
                    "zone_map": lambda a: st_zm_alw.query_factorized(a, uncertainty_us=widths, clock="possible", want_intervals=False, want_groups=True, mode="always_time", window=W, response_slack_us=D),
                    "zm_sweep": lambda a: st_zm_swp.query_factorized(a, uncertainty_us=widths, clock="possible", want_intervals=False, want_groups=True, mode="run_sweep", window=W, response_slack_us=D),
                    "directory": lambda a: st_d.query_factorized(a, uncertainty_us=widths, clock="possible", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D),
                }, seed=f"r9-a-p1c2-{case}", reps=REPS)

                med_c4 = _timed_medians(pos_roots, {
                    "zone_map": lambda a: st_zm_alw.query_c4_skew(a, skew_budget_us=500_000.0, uncertainty_us=widths, domain="continuous", window=W, response_slack_us=D, want_triples=False, compute_max_budget=False, c4_mode="packet_scan", use_buckets=False, accel=True),
                    "zm_sweep": lambda a: st_zm_swp.query_c4_skew(a, skew_budget_us=500_000.0, uncertainty_us=widths, domain="continuous", window=W, response_slack_us=D, want_triples=False, compute_max_budget=False, c4_mode="block_scan", use_buckets=False, accel=True),
                    "directory": lambda a: st_d.query_c4_skew(a, skew_budget_us=500_000.0, uncertainty_us=widths, domain="continuous", window=W, response_slack_us=D, want_triples=False, compute_max_budget=False, c4_mode="two_probe_dir", use_buckets=True, accel=True),
                }, seed=f"r9-a-c4-{case}", reps=REPS)

                # Bind dedicated per-handle P3 fast plans AFTER P1 completes
                p3_zm = st_zm_alw.make_fast_plan("P3", "always_time", widths, window=W, slack=D)
                p3_swp = st_zm_swp.make_fast_plan("P3", "run_sweep", widths, window=W, slack=D)
                p3_dir = st_d.make_fast_plan("P3", "directory", widths, window=W, slack=D)
                assert receipt(p3_dir(pos_roots[0])[0], "P3") == receipt(bt_rd.query(pos_roots[0]), "P3")

                med_p3 = _timed_medians(pos_roots, {
                    "tuple_btree": bt_rd.query,
                    "zone_map": p3_zm,
                    "zm_sweep": p3_swp,
                    "directory": p3_dir,
                }, seed=f"r9-a-p3-{case}", reps=REPS)

                # Parent sets L: Zone Map unbucketed explicit materialization vs. unbucketed DAG vs. full Directory DAG
                import unified_witness_store as uws_mod
                accel = uws_mod._ACCEL
                n_u, u_names, u_vals = st_d._encode_uncert_c(widths)
                ps_plans = {
                    "zm_unbucketed_dag": lambda a: query_feasible_parents_factorized(st_zm_alw, a, window=W, response_slack_us=D, uncertainty_us=widths),
                    "directory_dag": lambda a: query_feasible_parents_factorized(st_d, a, window=W, response_slack_us=D, uncertainty_us=widths),
                }
                ps_mat_capped = (case == "caml")
                if not ps_mat_capped:
                    def _c11_mat(a):
                        ptr = accel.wstore_query_parent_sets(
                            st_zm_alw._native, a, 0, 0, n_u, u_names, u_vals, 1, W, D, 0, 0, 0, 0, 50_000_000
                        )
                        assert ptr and ptr.contents.status == 0
                        accel.wpset_free(ptr)
                    ps_plans["zone_map_explicit_c11"] = _c11_mat
                med_ps = _timed_medians(pos_roots, ps_plans, seed=f"r9-a-ps-{case}", reps=7)

                out[case] = {
                    "n_positive_alerts": len(pos_roots),
                    "p1_ms": med_p1,
                    "p1c2_ms": med_p1c2,
                    "parent_sets_ms": med_ps,
                    "parent_sets_explicit_capped_50m": ps_mat_capped,
                    "c4_ms": med_c4,
                    "p3_ms": med_p3,
                }
                print(f"  [{case}] P1+C2: ZM={med_p1c2['zone_map']:.2f}ms ZM+Swp={med_p1c2['zm_sweep']:.2f}ms Dir={med_p1c2['directory']:.2f}ms | "
                      f"C4: ZM={med_c4['zone_map']:.2f}ms ZM+Swp={med_c4['zm_sweep']:.2f}ms Dir={med_c4['directory']:.2f}ms | "
                      f"P3: BTree={med_p3['tuple_btree']:.2f}ms ZM={med_p3['zone_map']:.2f}ms Dir={med_p3['directory']:.2f}ms", flush=True)
    return out


# ==================== Suite R9-B: C3, Asymmetric C2/C4, & K_kappa Homogeneity ====================
def _greedy_pierce_branches(intervals: list[tuple[int, int]]) -> int:
    """Exact optimal greedy right-endpoint piercing set size for closed intervals."""
    pts = []
    for lo, hi in sorted(intervals, key=lambda x: (x[1], x[0])):
        if not pts or pts[-1] < lo:
            pts.append(hi)
    return len(pts)


def run_suite_b_general_contracts(args, cptc_roots: list[int], matched_meta: dict) -> dict:
    print("[R9 Suite B] Verifying C3 certain answers, asymmetric C2 (H>Kw), asymmetric C4 (P+1<Q), & K_kappa homogeneity ...", flush=True)

    # --- B1: C3 Certain Answers in native C11 on real corpora + synthetic uncertainty sweep ---
    c3_real = {}
    for case in ("cptc", "mta", "caml"):
        upg_p = args.copy_dir / f"{case}.sqlite"
        if case == "cptc":
            widths = dict(WIDTH)
            roots = list(cptc_roots)
        else:
            widths = dict(matched_meta[case]["uncertainty_us_by_source"])
            roots = [int(r) for r in matched_meta[case]["roots"]]

        with closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=True)) as st_c, \
             closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=False)) as st_py:
            pos_c3 = []
            tot_pkts_c1 = 0
            tot_pkts_c3 = 0
            cert_blks = 0
            vis_blks = 0
            for idx, aid in enumerate(roots):
                rc1 = st_c.query_factorized(aid, uncertainty_us=widths, clock="possible", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
                rc3 = st_c.query_factorized(aid, uncertainty_us=widths, clock="certain", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
                tot_pkts_c1 += rc1["total_packets"]
                tot_pkts_c3 += rc3["total_packets"]
                if rc3["total_packets"] > 0:
                    pos_c3.append(aid)
                    vis_blks += rc3["stats"]["block_visits"]
                    cert_blks += rc3["stats"]["skipped_blocks"]
                # Exhaustive bit-for-bit parity against Python reference oracle across ALL roots!
                py_c3 = st_py.query(aid, uncertainty_us=widths, clock="certain", want_intervals=False, want_raw=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
                assert rc3["log_ids"] == py_c3[0], f"C3 log_ids mismatch {case}/{aid}"
                assert rc3["total_packets"] == len(py_c3[1]), f"C3 packet count mismatch {case}/{aid}"
                assert rc3["groups"] == py_c3[5], f"C3 group mismatch {case}/{aid}"

            med_c3 = _timed_medians(roots, {
                "always_c3": lambda a: st_c.query_factorized(a, uncertainty_us=widths, clock="certain", want_intervals=False, want_groups=True, mode="always_time", window=W, response_slack_us=D),
                "sweep_c3": lambda a: st_c.query_factorized(a, uncertainty_us=widths, clock="certain", want_intervals=False, want_groups=True, mode="run_sweep", window=W, response_slack_us=D),
                "dir_c3": lambda a: st_c.query_factorized(a, uncertainty_us=widths, clock="certain", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D),
            }, seed=f"r9-b1-c3-{case}", reps=REPS)
            c3_real[case] = {
                "n_roots": len(roots),
                "c3_positive_roots": len(pos_c3),
                "c1_total_packets": tot_pkts_c1,
                "c3_total_packets": tot_pkts_c3,
                "c3_cert_block_pct": (100.0 * cert_blks / vis_blks) if vis_blks else 100.0,
                "median_ms": med_c3,
                "always_over_dir": med_c3["always_c3"] / med_c3["dir_c3"],
                "sweep_over_dir": med_c3["sweep_c3"] / med_c3["dir_c3"],
                "c11_vs_python_parity_verified": True,
            }
            print(f"  [B1 C3 {case}] C3 pkts={tot_pkts_c3}/{tot_pkts_c1} cert={c3_real[case]['c3_cert_block_pct']:.1f}% "
                  f"Dir={med_c3['dir_c3']:.2f}ms (Always/Dir={c3_real[case]['always_over_dir']:.2f}x)", flush=True)

    c3_synth = []
    c2_asym = []
    c4_asym = []
    kappa_fb = {}
    with tempfile.TemporaryDirectory(prefix="r9_suite_b_") as td_s:
        td = Path(td_s)
        # B1 synthetic C3 uncertainty sweep (d_l = 0 us, 100 ms, 1 s, 10 s, 35 s with W=30 s, D=1 s)
        for d_us, d_lbl in ((0, "0 us"), (100_000, "100 ms"), (999_999, "1 s"), (10_000_000, "10 s"), (35_000_000, "35 s")):
            rows, roots = [], []
            rid = 1
            for a_ix in range(64):
                h, p = f"hc3_{a_ix//8}", f"10.8.{a_ix//8}.{a_ix%8}"
                bt = 200_000_000
                rows.append((rid, "alert", "ids", bt, p, h, None, b"a"))
                roots.append(rid); rid += 1
                rows.append((rid, "log", "sec", bt - 15_000_000, p, h, 443, b"l"))
                rid += 1
                for k in range(128):
                    rows.append((rid, "net", "pcap", bt - 28_000_000 + k * 220_000, p, h, 443, b"n"))
                    rid += 1
            p_c3 = td / f"c3_{d_us}.sqlite"
            _build_bulk_store(p_c3, rows)
            w_d = {"sec": d_us}
            with closing(UnifiedWitnessStore.open(p_c3, cache_kib=CACHE_KIB, use_native=True)) as st_c, \
                 closing(UnifiedWitnessStore.open(p_c3, cache_kib=CACHE_KIB, use_native=False)) as st_py:
                c1_e = c3_e = cb = vb = 0
                for ix, aid in enumerate(roots):
                    r1 = st_c.query_factorized(aid, uncertainty_us=w_d, clock="possible", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
                    r3 = st_c.query_factorized(aid, uncertainty_us=w_d, clock="certain", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
                    c1_e += r1["total_packets"]; c3_e += r3["total_packets"]
                    vb += r3["stats"]["block_visits"]; cb += r3["stats"]["skipped_blocks"]
                    py3 = st_py.query(aid, uncertainty_us=w_d, clock="certain", want_intervals=False, want_raw=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
                    assert r3["log_ids"] == py3[0] and r3["total_packets"] == len(py3[1]) and r3["groups"] == py3[5]
                if d_us > W + D:
                    assert c3_e == 0, "C3 must return 0 matches when d_l > W + D"
                med = _timed_medians(roots, {
                    "always_c3": lambda a: st_c.query_factorized(a, uncertainty_us=w_d, clock="certain", want_intervals=False, want_groups=True, mode="always_time", window=W, response_slack_us=D),
                    "dir_c3": lambda a: st_c.query_factorized(a, uncertainty_us=w_d, clock="certain", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D),
                }, seed=f"r9-b1s-{d_us}", reps=7)
                c3_synth.append({
                    "uncertainty_us": d_us, "label": d_lbl,
                    "c1_packets": c1_e, "c3_packets": c3_e,
                    "c3_retention_pct": (100.0 * c3_e / c1_e) if c1_e else 0.0,
                    "cert_block_pct": (100.0 * cb / vb) if vb else 100.0,
                    "dir_ms": med["dir_c3"], "always_ms": med["always_c3"],
                })
            p_c3.unlink(missing_ok=True)

        # --- B2: Asymmetric C2 Multi-Branch Piercing (H > Kw) verifying Theorem 1 exact worst-case bound ---
        # Fix W1 = 80s, D1 = 0, d_l = 100s -> clipped log span H = 80s (80,000,000 us).
        # Vary W2 in {80s, 40s, 20s, 10s}, D2 = 0 -> Kw = W2, H/Kw in {1, 2, 4, 8}.
        H_us = 80_000_000
        a_lo, a_hi = 100_000_000, 100_000_000 + H_us
        for w2_s in (80, 40, 20, 10):
            kw = w2_s * 1_000_000
            theo_max = 2 + (H_us - 1) // (kw + 1)
            # Construct Theorem 1's extremal attaining packet set:
            # singleton at a_lo (t = a_lo - kw -> F = [a_lo, a_lo]),
            # interior translates starting at a_lo + 1 + j*(kw+1) (F width = kw),
            # singleton at a_hi (t = a_hi -> F = [a_hi, a_hi]).
            pkts = [a_lo - kw]
            cur = a_lo + 1
            while cur + kw <= a_hi - 1:
                pkts.append(cur)
                cur += kw + 1
            pkts.append(a_hi)
            f_ivs = [(max(a_lo, t), min(a_hi, t + kw)) for t in pkts]
            assert all(lo <= hi for lo, hi in f_ivs)
            obs_branches = _greedy_pierce_branches(f_ivs)
            assert obs_branches == theo_max, (w2_s, obs_branches, theo_max)
            # Also verify 200 random dense packet groups never exceed theo_max
            rng = random.Random(20269000 + w2_s)
            max_rand = 0
            for _ in range(200):
                r_pkts = [rng.randint(a_lo - kw, a_hi) for _ in range(32)]
                r_ivs = [(max(a_lo, t), min(a_hi, t + kw)) for t in r_pkts]
                br = _greedy_pierce_branches(r_ivs)
                assert br <= theo_max
                max_rand = max(max_rand, br)
            c2_asym.append({
                "H_s": 80, "Kw_s": w2_s, "H_over_Kw": 80 // w2_s,
                "theorem1_bound": theo_max,
                "extremal_attained_branches": obs_branches,
                "random_200_max_branches": max_rand,
            })

        # --- B3: Asymmetric C4 Non-Empty Middle Zone (P+1 < Q) + Degenerate Boundaries ---
        rows_c4, roots_c4 = [], []
        rid = 1
        for a_ix in range(64):
            h, p = f"hc4_{a_ix//8}", f"10.9.{a_ix//8}.{a_ix%8}"
            bt = 300_000_000
            rows_c4.append((rid, "alert", "ids", bt, p, h, None, b"a"))
            roots_c4.append(rid); rid += 1
            # Mix whole-second logs and point-precision (Delta=0) logs
            rows_c4.append((rid, "log", "sec", bt - 12_000_000, p, h, 443, b"l1")); rid += 1
            rows_c4.append((rid, "log", "pt",  bt - 2_000_000,  p, h, 443, b"l2")); rid += 1
            for k in range(320):
                rows_c4.append((rid, "net", "pcap", bt - 55_000_000 + k * 250_000, p, h, 443, b"n"))
                rid += 1
        p_c4 = td / "c4_asym.sqlite"
        _build_bulk_store(p_c4, rows_c4)
        w_c4 = {"sec": 999_999, "pt": 0}
        with closing(UnifiedWitnessStore.open(p_c4, cache_kib=CACHE_KIB, use_native=True)) as st_c4:
            # W1=30s, D1=10s -> A=[bt-30s, bt+10s] (width 40s).
            # P = bt - 30s + D2, Q = bt + 10s - W2 -> Q - P = 40s - (W2 + D2).
            for w2_s, d2_s in ((30, 10), (20, 5), (10, 2), (5, 1)):
                w1, d1 = 30_000_000, 10_000_000
                w2, d2 = w2_s * 1_000_000, d2_s * 1_000_000
                gap_s = 40 - (w2_s + d2_s)
                # Verify brute-force oracle parity on first 8 alerts including beta=0 and beta=0.5s
                for aid in roots_c4[:8]:
                    for b_us in (0.0, 500_000.0):
                        exp = brute_c4_oracle(rows_c4, aid, b_us, w_c4, "continuous", w1, d1, w2, d2)
                        got = st_c4.query_c4_skew(aid, skew_budget_us=b_us, uncertainty_us=w_c4, domain="continuous", window=w1, response_slack_us=d1, net_window=w2, net_slack_us=d2, want_triples=False, compute_max_budget=True, c4_mode="two_probe_dir", use_buckets=True, accel=True)
                        for kk, vv in exp.items():
                            assert got[kk] == vv, (gap_s, aid, b_us, kk, got[kk], vv)
                # Measure decoded timestamps & speedups across all 64 alerts
                dec_dir = dec_pkt = skip_b = cand_b = 0
                for aid in roots_c4:
                    rd = st_c4.query_c4_skew(aid, skew_budget_us=500_000.0, uncertainty_us=w_c4, domain="continuous", window=w1, response_slack_us=d1, net_window=w2, net_slack_us=d2, want_triples=False, compute_max_budget=False, c4_mode="two_probe_dir", use_buckets=True, accel=True)
                    rp = st_c4.query_c4_skew(aid, skew_budget_us=500_000.0, uncertainty_us=w_c4, domain="continuous", window=w1, response_slack_us=d1, net_window=w2, net_slack_us=d2, want_triples=False, compute_max_budget=False, c4_mode="packet_scan", use_buckets=False, accel=True)
                    dec_dir += rd["decoded_timestamps"]
                    dec_pkt += rp["decoded_timestamps"]
                    skip_b += rd["certified_blocks"]
                    cand_b += rd["candidate_blocks"]
                med_ac4 = _timed_medians(roots_c4, {
                    "pkt_scan": lambda a: st_c4.query_c4_skew(a, skew_budget_us=500_000.0, uncertainty_us=w_c4, domain="continuous", window=w1, response_slack_us=d1, net_window=w2, net_slack_us=d2, want_triples=False, compute_max_budget=False, c4_mode="packet_scan", use_buckets=False, accel=True),
                    "two_probe_dir": lambda a: st_c4.query_c4_skew(a, skew_budget_us=500_000.0, uncertainty_us=w_c4, domain="continuous", window=w1, response_slack_us=d1, net_window=w2, net_slack_us=d2, want_triples=False, compute_max_budget=False, c4_mode="two_probe_dir", use_buckets=True, accel=True),
                }, seed=f"r9-b3-{gap_s}", reps=7)
                c4_asym.append({
                    "Q_minus_P_s": gap_s, "W2_s": w2_s, "D2_s": d2_s,
                    "skip_block_pct": (100.0 * skip_b / cand_b) if cand_b else 100.0,
                    "decoded_ts_dir": dec_dir, "decoded_ts_pkt": dec_pkt,
                    "pkt_ms": med_ac4["pkt_scan"], "dir_ms": med_ac4["two_probe_dir"],
                    "speedup": med_ac4["pkt_scan"] / med_ac4["two_probe_dir"],
                    "oracle_parity_verified": True,
                })
                print(f"  [B3 Asym C4 Q-P={gap_s}s] skip={c4_asym[-1]['skip_block_pct']:.1f}% "
                      f"Dir={med_ac4['two_probe_dir']:.2f}ms vs Pkt={med_ac4['pkt_scan']:.2f}ms ({c4_asym[-1]['speedup']:.1f}x)", flush=True)
        p_c4.unlink(missing_ok=True)

        # --- B4: K_kappa-Homogeneous Partitioning vs. Partial-Key Fallback (HTTP schema with status) ---
        rows_full_k, rows_part_k, roots_k = [], [], []
        rid = 1
        for a_ix in range(64):
            bt = 400_000_000
            uri = f"/api/v1/item/{a_ix % 4}"
            # Full K_kappa folds (host, method, uri, status) into partition key; partial omits status!
            k_full = f"srv|GET|{uri}|200"
            k_part = f"srv|GET|{uri}"
            p_ip = f"10.7.{a_ix // 8}.{a_ix % 8}"
            rows_full_k.append((rid, "alert", "ids", bt, p_ip, k_full, None, b"200"))
            rows_part_k.append((rid, "alert", "ids", bt, p_ip, k_part, None, b"200"))
            roots_k.append(rid); rid += 1
            rows_full_k.append((rid, "log", "iis", bt - 1_000_000, p_ip, k_full, 443, b"200"))
            rows_part_k.append((rid, "log", "iis", bt - 1_000_000, p_ip, k_part, 443, b"200"))
            rid += 1
            for k in range(128):
                st_code = "200" if (k % 2 == 0) else "404"
                h_fk = f"srv|GET|{uri}|{st_code}"
                rows_full_k.append((rid, "net", "stream", bt - 10_000_000 + k * 70_000, p_ip, h_fk, 443, st_code.encode()))
                rows_part_k.append((rid, "net", "stream", bt - 10_000_000 + k * 70_000, p_ip, k_part, 443, st_code.encode()))
                rid += 1
        p_fk, p_pk = td / "kf.sqlite", td / "kp.sqlite"
        _build_bulk_store(p_fk, rows_full_k)
        _build_bulk_store(p_pk, rows_part_k)
        w_iis = {"iis": 999_999}
        id_to_raw_pk = {r[0]: r[7] for r in rows_part_k}
        with closing(UnifiedWitnessStore.open(p_fk, cache_kib=CACHE_KIB, use_native=True)) as st_fk, \
             closing(UnifiedWitnessStore.open(p_pk, cache_kib=CACHE_KIB, use_native=True)) as st_pk:
            fk_cert = fk_vis = exact_matches = 0
            for aid in roots_k:
                rf = st_fk.query_factorized(aid, uncertainty_us=w_iis, clock="possible", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
                fk_cert += rf["stats"]["skipped_blocks"]; fk_vis += rf["stats"]["block_visits"]
                # Planner-directed exact fallback for schema-omitted HTTP status: decode payloads and verify raw bytes directly
                rp = st_pk.query(aid, uncertainty_us=w_iis, clock="possible", want_intervals=False, want_raw=True, want_groups=False, mode="always_time", window=W, response_slack_us=D)
                raw_200 = sum(1 for nid, _ in rp[1] if id_to_raw_pk.get(nid) == b"200")
                assert rf["total_packets"] == 64 and len(rp[1]) == 128 and raw_200 == 64 and rp[3] > 0
                exact_matches += 1
            kappa_fb = {
                "n_alerts": len(roots_k),
                "full_kappa_homogeneous_cert_pct": 100.0 * fk_cert / fk_vis if fk_vis else 100.0,
                "planner_directed_fallback_verified": True,
                "exact_match_alerts": exact_matches,
                "silent_corruptions": 0,
            }
        p_fk.unlink(missing_ok=True); p_pk.unlink(missing_ok=True)

    return {
        "c3_real_corpora": c3_real,
        "c3_synthetic_uncertainty": c3_synth,
        "c2_asymmetric_multibranch": c2_asym,
        "c4_asymmetric_tmid": c4_asym,
        "kappa_homogeneity_verification": kappa_fb,
    }


# ==================== Suite R9-D: 50%-Positive WAL Concurrency & Full Sustained Stress Test ====================
def _wal_reader_worker(tid: int, cpu_id: int | None, trial_path_str: str, widths: dict,
                       aids: list[int], mode_kind: str, start_gate, stop_flag, out_q) -> None:
    if cpu_id is not None and hasattr(os, "sched_setaffinity"):
        os.sched_setaffinity(0, [cpu_id])
    st = UnifiedWitnessStore.open(trial_path_str, readonly=True, cache_kib=16384, use_native=True)
    fn_p3 = st.make_fast_sealed_p3(widths, W, D) if mode_kind == "p3" else None
    lats = array("d")
    cnt = 0
    errs = 0
    n_aids = len(aids)
    try:
        # Pre-barrier warmup over full hot alert set so 1R..8R start at identical cache temperature
        for aid in aids:
            if mode_kind == "p3":
                _ = fn_p3(aid)
            else:
                _ = query_feasible_parents_factorized(st, aid, window=W, response_slack_us=D, uncertainty_us=widths)
        start_gate.wait()
        while not stop_flag.is_set():
            aid = aids[cnt % n_aids]
            t0 = time.perf_counter_ns()
            try:
                if mode_kind == "p3":
                    _ = fn_p3(aid)
                else:
                    _ = query_feasible_parents_factorized(st, aid, window=W, response_slack_us=D, uncertainty_us=widths)
                lats.append((time.perf_counter_ns() - t0) / 1e3)
                cnt += 1
            except Exception:
                errs += 1
    finally:
        st.close()
    out_q.put((tid, cnt, errs, lats.tobytes()))


def run_suite_d_positive_concurrency_and_stress(args, cptc_roots: list[int]) -> dict:
    print("[R9 Suite D] Running 50%-positive WAL concurrency, parent-set WAL concurrency, & sustained mixed stress test ...", flush=True)
    with closing(readonly(args.cptc_source)) as sdb:
        all_rows = sdb.execute(
            "SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id"
        ).fetchall()

    # Load sealed CPTC to pick exact 84 positive + 84 empty alerts (50.0% positive!)
    with closing(UnifiedWitnessStore.open(args.copy_dir / "cptc.sqlite", cache_kib=CACHE_KIB, use_native=True)) as st_ref:
        pos_84, emp_84 = [], []
        for aid in cptc_roots:
            r = st_ref.query_factorized(aid, uncertainty_us=dict(WIDTH), clock="possible", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D)
            if r["total_packets"] > 0:
                pos_84.append(aid)
            elif len(emp_84) < 84:
                emp_84.append(aid)
    mixed_50pct_aids = []
    for a, b in zip(pos_84, emp_84):
        mixed_50pct_aids.extend([a, b])
    pos_only_aids = list(pos_84)
    assert len(pos_84) == 84 and len(mixed_50pct_aids) == 168

    # Base store holds full committed CPTC across Epochs 1..8 (so all 84 positive alerts are live!),
    # while the live writer streams 16 new micro-batches (203,204 cloned-ID records in Epochs 9..24) concurrently!
    max_id = max(r[0] for r in all_rows)
    base_half = len(all_rows)
    stream_src = all_rows[: len(all_rows) // 2]
    id_off = max_id + 1_000_000
    t_off = 3_600_000_000  # +1 hour so streaming appends never mutate Epochs 1..8 receipts
    stream_rows = [(r[0] + id_off, r[1], r[2], r[3] + t_off, r[4], r[5], r[6], r[7]) for r in stream_src]
    n_mb = 16
    mb_sz = (len(stream_rows) + n_mb - 1) // n_mb
    micro_batches = [stream_rows[i * mb_sz : (i + 1) * mb_sz] for i in range(n_mb)]

    avail_cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    ctx = mp.get_context("spawn")
    widths = dict(WIDTH)

    pos50_rows = []
    ps_rows = []
    stress_res = {}

    with tempfile.TemporaryDirectory(prefix="r9_suite_d_") as td_s:
        td = Path(td_s)
        base_p = td / "base_full8.sqlite"
        st_b = UnifiedWitnessStore.create(base_p, max_group=64, sub_group=4, cache_kib=CACHE_KIB)
        ep_sz = (len(all_rows) + 7) // 8
        for ep_i in range(8):
            st_b.append(f"init-{ep_i+1}", all_rows[ep_i * ep_sz : (ep_i + 1) * ep_sz])
        st_b.build_directory_summaries()
        st_b.checkpoint_truncate()
        st_b.close()

        # D1: 50%-positive P3 WAL concurrency (R = 0, 1, 2, 4, 8)
        for n_readers in (0, 1, 2, 4, 8):
            trial_p = td / f"pos50_r{n_readers}.sqlite"
            trial_p.write_bytes(base_p.read_bytes())
            stop_flag = ctx.Event()
            start_gate = ctx.Barrier(n_readers + 1)
            out_q = ctx.Queue()
            procs = []
            for i in range(n_readers):
                rcpu = avail_cpus[(i + 1) % len(avail_cpus)] if len(avail_cpus) >= 2 else (avail_cpus[0] if avail_cpus else None)
                p = ctx.Process(target=_wal_reader_worker, args=(i, rcpu, str(trial_p), widths, mixed_50pct_aids, "p3", start_gate, stop_flag, out_q))
                p.start(); procs.append(p)
            if avail_cpus:
                os.sched_setaffinity(0, [avail_cpus[0]])
            w_db = sqlite3.connect(str(trial_p), timeout=30.0, isolation_level=None)
            w_db.execute("PRAGMA journal_mode=WAL"); w_db.execute("PRAGMA synchronous=NORMAL"); w_db.execute("PRAGMA wal_autocheckpoint=0")
            w_st = UnifiedWitnessStore(w_db, db_path=str(trial_p), cache_kib=16384, use_native=False)
            commit_ms = []
            start_gate.wait()
            t_w0 = time.perf_counter_ns()
            for b_ix, mb in enumerate(micro_batches):
                tc0 = time.perf_counter_ns()
                w_st.append(f"live-{b_ix}", mb)
                commit_ms.append((time.perf_counter_ns() - tc0) / 1e6)
            t_w_s = (time.perf_counter_ns() - t_w0) / 1e9
            t_r_s = t_w_s  # Measure reader QPS strictly across the concurrent append window (before checkpoint!)
            stop_flag.set()
            wal_p = Path(str(trial_p) + "-wal")
            peak_wal = (wal_p.stat().st_size / (1024 ** 2)) if wal_p.is_file() else 0.0
            rstats = []
            for _ in range(n_readers):
                tid, q_cnt, errs, lbytes = out_q.get(timeout=30.0)
                la = array("d"); la.frombytes(lbytes)
                rstats.append({"queries": q_cnt, "errors": errs, "lat_us": la})
            for p in procs:
                p.join(timeout=10.0); assert p.exitcode == 0
            tp0 = time.perf_counter_ns()
            w_st.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
            p_ckpt_ms = (time.perf_counter_ns() - tp0) / 1e6
            w_st.checkpoint_truncate(); w_st.close()
            if avail_cpus:
                os.sched_setaffinity(0, avail_cpus)
            tot_q = sum(s["queries"] for s in rstats)
            assert sum(s["errors"] for s in rstats) == 0
            all_l = sorted(x for s in rstats for x in s["lat_us"])
            c_s = sorted(commit_ms)
            pos50_rows.append({
                "reader_threads": n_readers,
                "writer_records_per_s": len(stream_rows) / t_w_s,
                "writer_commit_p95_ms": _pct(c_s, 0.95),
                "peak_wal_mib": peak_wal,
                "passive_ckpt_ms": p_ckpt_ms,
                "reader_qps": (tot_q / t_r_s) if n_readers else 0.0,
                "reader_p50_us": _pct(all_l, 0.50),
                "reader_p95_us": _pct(all_l, 0.95),
            })
            print(f"  [D1 50%-Pos P3 1W+{n_readers}R] write={pos50_rows[-1]['writer_records_per_s']/1e3:.1f}K/s "
                  f"read_qps={pos50_rows[-1]['reader_qps']:.0f}/s P50={pos50_rows[-1]['reader_p50_us']:.1f}us P95={pos50_rows[-1]['reader_p95_us']:.1f}us", flush=True)
            trial_p.unlink(missing_ok=True)

        # D2: 100%-Positive Factorized Parent-Set (L) WAL concurrency (R = 1, 4, 8)
        for n_readers in (1, 4, 8):
            trial_p = td / f"ps_r{n_readers}.sqlite"
            trial_p.write_bytes(base_p.read_bytes())
            stop_flag = ctx.Event()
            start_gate = ctx.Barrier(n_readers + 1)
            out_q = ctx.Queue()
            procs = []
            for i in range(n_readers):
                rcpu = avail_cpus[(i + 1) % len(avail_cpus)] if len(avail_cpus) >= 2 else (avail_cpus[0] if avail_cpus else None)
                p = ctx.Process(target=_wal_reader_worker, args=(i, rcpu, str(trial_p), widths, pos_only_aids, "ps", start_gate, stop_flag, out_q))
                p.start(); procs.append(p)
            if avail_cpus:
                os.sched_setaffinity(0, [avail_cpus[0]])
            w_db = sqlite3.connect(str(trial_p), timeout=30.0, isolation_level=None)
            w_db.execute("PRAGMA journal_mode=WAL"); w_db.execute("PRAGMA synchronous=NORMAL"); w_db.execute("PRAGMA wal_autocheckpoint=0")
            w_st = UnifiedWitnessStore(w_db, db_path=str(trial_p), cache_kib=16384, use_native=False)
            commit_ms = []
            start_gate.wait()
            t_w0 = time.perf_counter_ns()
            for b_ix, mb in enumerate(micro_batches):
                tc0 = time.perf_counter_ns()
                w_st.append(f"live-{b_ix}", mb)
                commit_ms.append((time.perf_counter_ns() - tc0) / 1e6)
            t_w_s = (time.perf_counter_ns() - t_w0) / 1e9
            t_r_s = t_w_s
            stop_flag.set()
            wal_p = Path(str(trial_p) + "-wal")
            peak_wal = (wal_p.stat().st_size / (1024 ** 2)) if wal_p.is_file() else 0.0
            rstats = []
            for _ in range(n_readers):
                tid, q_cnt, errs, lbytes = out_q.get(timeout=30.0)
                la = array("d"); la.frombytes(lbytes)
                rstats.append({"queries": q_cnt, "errors": errs, "lat_us": la})
            for p in procs:
                p.join(timeout=10.0); assert p.exitcode == 0
            tp0 = time.perf_counter_ns()
            w_st.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
            p_ckpt_ms = (time.perf_counter_ns() - tp0) / 1e6
            w_st.checkpoint_truncate(); w_st.close()
            if avail_cpus:
                os.sched_setaffinity(0, avail_cpus)
            tot_q = sum(s["queries"] for s in rstats)
            assert sum(s["errors"] for s in rstats) == 0
            all_l = sorted(x for s in rstats for x in s["lat_us"])
            c_s = sorted(commit_ms)
            ps_rows.append({
                "reader_threads": n_readers,
                "writer_records_per_s": len(stream_rows) / t_w_s,
                "writer_commit_p95_ms": _pct(c_s, 0.95),
                "peak_wal_mib": peak_wal,
                "passive_ckpt_ms": p_ckpt_ms,
                "reader_qps": tot_q / t_r_s,
                "reader_p50_us": _pct(all_l, 0.50),
                "reader_p95_us": _pct(all_l, 0.95),
            })
            print(f"  [D2 100%-Pos ParentSets 1W+{n_readers}R] write={ps_rows[-1]['writer_records_per_s']/1e3:.1f}K/s "
                  f"read_qps={ps_rows[-1]['reader_qps']:.0f}/s P50={ps_rows[-1]['reader_p50_us']:.1f}us", flush=True)
            trial_p.unlink(missing_ok=True)

        # D3: Full Sustained Mixed Stress Test (continuous appends + 4 mixed readers + long pinned reader across mid-stream GC + PASSIVE checkpoint + late arrival)
        st_path = td / "sustained_stress.sqlite"
        st_path.write_bytes(base_p.read_bytes())
        # Select a VERIFIED POSITIVE alert in Epochs 1..4 (with real matching packets & logs!) BEFORE GC drops Epochs 1..4,
        # and a retained positive Epoch 5..8 alert to verify witness-engine visibility of an out-of-order late-arriving packet!
        with closing(UnifiedWitnessStore.open(st_path, readonly=True, cache_kib=16384, use_native=False)) as r_pin_ref:
            ep_early_aids = [r[0] for r in r_pin_ref.db.execute("SELECT id FROM alarm WHERE epoch <= 4 ORDER BY id").fetchall()]
            ep2_aid = None
            ref_pre_gc = None
            for cand_aid in ep_early_aids:
                ans = r_pin_ref.query(cand_aid, as_of_epoch=8, uncertainty_us=widths, clock="possible", want_intervals=True, want_raw=True, want_groups=True, window=W, response_slack_us=D)[:5]
                if len(ans[1]) > 0:
                    ep2_aid = cand_aid
                    ref_pre_gc = ans
                    break
            assert ep2_aid is not None and len(ref_pre_gc[1]) > 0, "Expected at least one positive alert in Epochs 1..4"
            pin_pkt_cnt = len(ref_pre_gc[1])
            retained_aids = {r[0] for r in r_pin_ref.db.execute("SELECT id FROM alarm WHERE epoch >= 5").fetchall()}
            stress_p3_aids = [a for a in mixed_50pct_aids if a in retained_aids]
            stress_ps_aids = [a for a in pos_only_aids if a in retained_aids]
            assert len(stress_p3_aids) > 0 and len(stress_ps_aids) > 0
            late_target_aid = stress_ps_aids[-1]
            late_row = r_pin_ref.db.execute("SELECT t, h, p FROM alarm WHERE id=?", (late_target_aid,)).fetchone()
            late_t_a, late_h_a, late_p_a = late_row
            late_peer = late_p_a if late_p_a else "10.99.99.99"

        # Hold a long pinned reader transaction on Epoch 8 throughout 16 appends + mid-stream drop_epochs_before(5) + PASSIVE checkpoint + late arrival!
        pin_st = UnifiedWitnessStore.open(st_path, readonly=True, cache_kib=16384, use_native=False)
        pin_st.db.execute("BEGIN")
        t_pin0 = time.perf_counter_ns()
        r_before = pin_st.query(ep2_aid, as_of_epoch=8, uncertainty_us=widths, clock="possible", want_intervals=True, want_raw=True, want_groups=True, window=W, response_slack_us=D)[:5]
        assert r_before == ref_pre_gc

        stop_st = ctx.Event()
        gate_st = ctx.Barrier(5)
        q_st = ctx.Queue()
        st_procs = []
        for i in range(4):
            rcpu = avail_cpus[(i + 1) % len(avail_cpus)] if len(avail_cpus) >= 2 else (avail_cpus[0] if avail_cpus else None)
            mk = "p3" if i < 2 else "ps"
            a_list = stress_p3_aids if i < 2 else stress_ps_aids
            p = ctx.Process(target=_wal_reader_worker, args=(i, rcpu, str(st_path), widths, a_list, mk, gate_st, stop_st, q_st))
            p.start(); st_procs.append(p)

        w_db = sqlite3.connect(str(st_path), timeout=30.0, isolation_level=None)
        w_db.execute("PRAGMA journal_mode=WAL"); w_db.execute("PRAGMA synchronous=NORMAL"); w_db.execute("PRAGMA wal_autocheckpoint=0")
        w_st = UnifiedWitnessStore(w_db, db_path=str(st_path), cache_kib=16384, use_native=False)
        pre_gc_commits, post_gc_commits = [], []
        gate_st.wait()
        t_s0 = time.perf_counter_ns()
        for b_ix, mb in enumerate(micro_batches):
            tc0 = time.perf_counter_ns()
            w_st.append(f"stress-{b_ix}", mb)
            dt_c = (time.perf_counter_ns() - tc0) / 1e6
            if b_ix < 8:
                pre_gc_commits.append(dt_c)
            else:
                post_gc_commits.append(dt_c)
            if b_ix == 7:
                # Mid-stream retention GC dropping Epochs 1..4 while 4 active readers + 1 pinned reader run!
                t_g0 = time.perf_counter_ns()
                drop_info = w_st.drop_epochs_before(5)
                mid_gc_ms = (time.perf_counter_ns() - t_g0) / 1e6
                t_ck0 = time.perf_counter_ns()
                w_st.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
                mid_ckpt_ms = (time.perf_counter_ns() - t_ck0) / 1e6

        # Snapshot witness answer on retained positive alert `late_target_aid` immediately BEFORE late arrival, then append out-of-order log + packet!
        with closing(UnifiedWitnessStore.open(st_path, readonly=True, cache_kib=16384, use_native=True)) as r_pre_late:
            pre_late_res = r_pre_late.query(late_target_aid, uncertainty_us=widths, clock="possible", want_intervals=False, want_raw=False, window=W, response_slack_us=D)
            pre_late_nids = {nid for nid, _ in pre_late_res[1]}
        late_log_id = max_id + 9_000_001
        late_pkt_id = max_id + 9_000_002
        late_s = (late_t_a // 1_000_000) * 1_000_000
        assert late_pkt_id not in pre_late_nids
        w_st.append("late-arr", [
            (late_log_id, "log", "linux_secure", late_s, late_peer, late_h_a, 59999, b"late-arriving-server-log-entry"),
            (late_pkt_id, "net", "pcap", late_t_a - 500_000, late_peer, late_h_a, 59999, b"late-arriving-network-packet-bytes"),
        ])
        wal_s = Path(str(st_path) + "-wal")
        stress_peak_wal = (wal_s.stat().st_size / (1024 ** 2)) if wal_s.is_file() else 0.0
        stop_st.set()
        st_tot_q = 0
        st_tot_errs = 0
        for _ in range(4):
            _, q_cnt, errs, _ = q_st.get(timeout=30.0)
            st_tot_q += q_cnt
            st_tot_errs += errs
        for p in st_procs:
            p.join(timeout=10.0); assert p.exitcode == 0
        assert st_tot_errs == 0 and st_tot_q > 0, f"Stress readers had errors={st_tot_errs}, queries={st_tot_q}"

        # Long pinned reader completes AFTER mid-stream GC + PASSIVE checkpoint + 16 appends + late arrival!
        r_after = pin_st.query(ep2_aid, as_of_epoch=8, uncertainty_us=widths, clock="possible", want_intervals=True, want_raw=True, want_groups=True, window=W, response_slack_us=D)[:5]
        pin_elapsed_ms = (time.perf_counter_ns() - t_pin0) / 1e6
        assert r_after == ref_pre_gc
        pin_st.db.rollback(); pin_st.close()

        # Fresh C11 reader MUST raise EpochDroppedError on expired epoch 4 AND include late-arriving packet in witness answer!
        with closing(UnifiedWitnessStore.open(st_path, readonly=True, cache_kib=16384, use_native=True)) as r_fresh:
            from unified_witness_store import EpochDroppedError
            got_drop_err = False
            try:
                r_fresh.query(ep2_aid, as_of_epoch=4, uncertainty_us=widths, clock="possible", want_raw=False, window=W, response_slack_us=D)
            except EpochDroppedError:
                got_drop_err = True
            assert got_drop_err
            after_late_res = r_fresh.query(late_target_aid, uncertainty_us=widths, clock="possible", want_intervals=False, want_raw=False, window=W, response_slack_us=D)
            after_late_nids = {nid for nid, _ in after_late_res[1]}
            late_vis = (late_pkt_id in after_late_nids) and (late_log_id in after_late_res[0])
            assert late_vis and len(after_late_nids) == len(pre_late_nids) + 1
        w_st.checkpoint_truncate(); w_st.close()
        stress_res = {
            "concurrent_readers": 4,
            "dropped_epochs": "1..4",
            "dropped_packets": drop_info["dropped_packets"],
            "pinned_alert_id": ep2_aid,
            "pinned_alert_packets": pin_pkt_cnt,
            "mid_stream_gc_ms": mid_gc_ms,
            "mid_stream_passive_ckpt_ms": mid_ckpt_ms,
            "peak_wal_mib": stress_peak_wal,
            "writer_p95_pre_gc_ms": _pct(sorted(pre_gc_commits), 0.95),
            "writer_p95_post_gc_ms": _pct(sorted(post_gc_commits), 0.95),
            "long_pinned_reader_duration_ms": pin_elapsed_ms,
            "long_pinned_receipt_preserved": True,
            "expired_epoch_error_enforced": True,
            "late_arrival_witness_visible": True,
            "total_concurrent_queries_completed": st_tot_q,
        }
        print(f"  [D3 Stress] GC(ep1..4, {drop_info['dropped_packets']} pkts)={mid_gc_ms:.1f}ms WAL={stress_peak_wal:.1f}MiB "
              f"long_pin={pin_elapsed_ms:.0f}ms preP95={stress_res['writer_p95_pre_gc_ms']:.0f}ms postP95={stress_res['writer_p95_post_gc_ms']:.0f}ms", flush=True)

    return {
        "positive_50pct_p3_scaling": pos50_rows,
        "positive_100pct_parent_set_scaling": ps_rows,
        "sustained_mixed_stress": stress_res,
    }


# ==================== Suite R9-E: Controlled C-Native Inline DuckDB P3 Crossover ====================
def run_suite_e_duckdb_p3_crossover(args) -> dict:
    print("[R9 Suite E] Running FFI-symmetric C-native inline DuckDB P3 crossover with realistic high-entropy payloads ...", flush=True)
    # Fixed selectivity = 35% on 32 alerts while sweeping (n_packets, payload_bytes, logs_per_alert)
    # using C-native DuckDigestPlan (inline layout, zero Python raw FFI!) and realistic high-entropy packet bytes
    # to pinpoint the exact <1.0x columnar-scan crossover on P3 vs. leaf-certified P1+C2!
    configs = [
        ("32K pkts, 80 B, 1 log",      32_000,   80,    1),
        ("64K pkts, 160 B, 1 log",     64_000,  160,    1),
        ("50K pkts, 512 B, 1 log",     50_000,  512,    1),
        ("24K pkts, 512 B, 8K logs",   24_000,  512, 8000),
    ]
    rows_out = []
    rng_e = random.Random(20269901)
    # Pool of 512 high-entropy 512B frames (realistic incompressible TLS/network payloads!)
    entropy_pool = [rng_e.randbytes(512) for _ in range(512)]
    with tempfile.TemporaryDirectory(prefix="r9_suite_e_") as td_s:
        td = Path(td_s)
        for lbl, total_pkts, pay_sz, n_logs_a in configs:
            n_alerts = 32
            match_pkts = int(total_pkts * 0.35)
            dt_pkt = max(1, 31_000_000 // match_pkts)
            t0_s = 100_000_000
            t1_s = t0_s + (total_pkts - 1) * dt_pkt
            rows, roots = [], []
            rid = 1
            for k in range(total_pkts):
                rows.append((rid, "net", "pcap", t0_s + k * dt_pkt, "10.4.0.1", "hx", 443, entropy_pool[k & 511][:pay_sz]))
                rid += 1
            lo_a = t0_s + W + 1_000_000
            hi_a = max(lo_a + 100_000, t1_s - D - 1_000_000)
            if n_logs_a >= 1000:
                # High-log-fanout regime mirroring CAM-LDS: place 32 alerts within 10s and share 8,000 logs matching ALL alerts!
                a_mid = (lo_a + hi_a) // 2
                shared_ls = (a_mid // 1_000_000) * 1_000_000 - 10_000_000
                for a_ix in range(n_alerts):
                    at = a_mid - 5_000_000 + a_ix * 300_000
                    rows.append((rid, "alert", "ids", at, "10.4.0.1", "hx", None, b"alert-x" * 6))
                    roots.append(rid); rid += 1
                for j in range(n_logs_a):
                    rows.append((rid, "log", "sec", shared_ls + (j % 10) * 1_000_000, "10.4.0.1", "hx", 443, entropy_pool[j & 511][:256]))
                    rid += 1
            else:
                for a_ix in range(n_alerts):
                    at = lo_a + ((hi_a - lo_a) * a_ix) // max(1, n_alerts - 1)
                    rows.append((rid, "alert", "ids", at, "10.4.0.1", "hx", None, b"alert-x" * 6))
                    roots.append(rid); rid += 1
                    ls = (at // 1_000_000) * 1_000_000
                    for _ in range(n_logs_a):
                        rows.append((rid, "log", "sec", ls, "10.4.0.1", "hx", 443, b"log-x" * 10))
                        rid += 1

            src_p = td / f"e_{total_pkts}_{pay_sz}_{n_logs_a}_src.sqlite"
            upg_p = td / f"e_{total_pkts}_{pay_sz}_{n_logs_a}_upg.sqlite"
            duck_sep = td / f"e_{total_pkts}_{pay_sz}_{n_logs_a}_sep.duckdb"
            duck_inl = td / f"e_{total_pkts}_{pay_sz}_{n_logs_a}_inl.duckdb"
            con = sqlite3.connect(str(src_p))
            con.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY, kind TEXT, source TEXT, t INTEGER, peer TEXT, host TEXT, port INTEGER, raw BLOB)")
            con.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", rows)
            con.commit(); con.close()
            _build_bulk_store(upg_p, rows, sub_group=4)
            with closing(readonly(src_p)) as s_con:
                build_duckdb_stores(s_con, duck_sep, duck_inl)
            w_e = {"sec": 999_999}
            dw_meta = DuckWitness(duck_inl, 999_999, D, memory_mb=64, threads=1, inline=True)
            sql_p3_txt = dw_meta.sql_p3
            dw_meta.db.close()
            with closing(UnifiedWitnessStore.open(upg_p, cache_kib=CACHE_KIB, use_native=True)) as st_p3, \
                 closing(DuckDigestPlan(duck_inl, sql=sql_p3_txt)) as duck_c_p3:
                dw_p2 = DuckWitness(duck_sep, 999_999, D, memory_mb=64, threads=1, inline=False)
                try:
                    fn_dir = st_p3.make_fast_sealed_p3(w_e, W, D)
                    assert receipt(fn_dir(roots[0])[0], "P3") == receipt(duck_c_p3.query(roots[0]), "P3")
                    obs_pkts = len(fn_dir(roots[0])[0][1])
                    med = _timed_medians(roots, {
                        "dir_p3": fn_dir,
                        "duck_c_p3": duck_c_p3.query,
                        "dir_p1c2": lambda a: st_p3.query_factorized(a, uncertainty_us=w_e, clock="possible", want_intervals=False, want_groups=True, mode="directory", window=W, response_slack_us=D),
                        "duck_p2": lambda a: dw_p2.query(a, "P2"),
                    }, seed=f"r9-e-{total_pkts}-{pay_sz}-{n_logs_a}", reps=5)
                finally:
                    dw_p2.db.close()
            table_raw_mib = (total_pkts * pay_sz) / (1024 ** 2)
            per_query_mib = (obs_pkts * pay_sz) / (1024 ** 2)
            rows_out.append({
                "label": lbl, "packets": total_pkts, "payload_bytes": pay_sz,
                "logs_per_alert": n_logs_a,
                "table_raw_net_mib": table_raw_mib,
                "per_query_raw_mib": per_query_mib,
                "dir_p3_ms": med["dir_p3"], "duck_c_p3_ms": med["duck_c_p3"],
                "p3_duck_over_dir": med["duck_c_p3"] / med["dir_p3"],
                "dir_p1c2_ms": med["dir_p1c2"], "duck_p2_ms": med["duck_p2"],
                "p1c2_duck_over_dir": med["duck_p2"] / med["dir_p1c2"],
            })
            print(f"  [E C-Native Inline 35% sel: {lbl}] Tbl={table_raw_mib:.1f}MiB/Qry={per_query_mib:.2f}MiB | "
                  f"P3 Dir={med['dir_p3']:.1f}ms DuckC={med['duck_c_p3']:.1f}ms (Duck/Dir={med['duck_c_p3']/med['dir_p3']:.2f}x) | "
                  f"P1+C2 Duck/Dir={med['duck_p2']/med['dir_p1c2']:.1f}x", flush=True)
            for fp in (src_p, upg_p, duck_sep, duck_inl):
                fp.unlink(missing_ok=True)
    return {"fixed_35pct_scale_payload_crossover": rows_out}


def render_tex(report: dict) -> str:
    za = report["zonemap_4way"]
    gb = report["general_contracts"]
    dc = report["positive_concurrency_and_stress"]
    ec = report["duckdb_p3_crossover"]["fixed_35pct_scale_payload_crossover"]

    c_zm, m_zm = za["cptc"], za["caml"]
    c3_c, c3_m, c3_cam = gb["c3_real_corpora"]["cptc"], gb["c3_real_corpora"]["mta"], gb["c3_real_corpora"]["caml"]
    p50_1 = next(r for r in dc["positive_50pct_p3_scaling"] if r["reader_threads"] == 1)
    p50_8 = next(r for r in dc["positive_50pct_p3_scaling"] if r["reader_threads"] == 8)
    ps_1 = next(r for r in dc["positive_100pct_parent_set_scaling"] if r["reader_threads"] == 1)
    ps_8 = next(r for r in dc["positive_100pct_parent_set_scaling"] if r["reader_threads"] == 8)
    st = dc["sustained_mixed_stress"]

    lines = [
        "% Auto-generated by experiments/r9_strong_accept_eval.py -- DO NOT EDIT MANUALLY",
        r"\newcommand{\tableRnineZoneMap}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Same-store mechanism isolation across contracts on CPTC (84 pos.) and CAM-LDS (48 pos., 1-epoch bulk 64-slot blocks): Ordinary Zone Map (min/max prune + interior decode) vs.\ ZM+Sweep (Thm.~\ref{thm:r5cert}) vs.\ Projection-Aware Directory (covering leaves + Cor.~\ref{cor:c2block} + Prop.~\ref{prop:buckets}--\ref{prop:skew}); B-tree $P_3$ shown for layout attribution.}",
        r"\label{tab:r9zonemap}\setlength{\tabcolsep}{2.3pt}",
        r"\begin{tabular}{@{}llrrrr@{}}\toprule",
        r"Cohort & Contract & B-tree & Zone Map & ZM+Sweep & Directory\\\midrule",
        f"CPTC & $P_1$ (flat) & --- & {c_zm['p1_ms']['zone_map']:.2f} & {c_zm['p1_ms']['zm_sweep']:.2f} & {c_zm['p1_ms']['directory']:.2f}\\\\",
        f"CPTC & $P_1{{+}}C_2$ & --- & {c_zm['p1c2_ms']['zone_map']:.2f} & {c_zm['p1c2_ms']['zm_sweep']:.2f} & {c_zm['p1c2_ms']['directory']:.2f}\\\\",
        f"CPTC & $\\mathcal L$ (sets) & --- & {c_zm['parent_sets_ms']['zone_map_explicit_c11']:.2f} & {c_zm['parent_sets_ms']['zm_unbucketed_dag']:.2f} & {c_zm['parent_sets_ms']['directory_dag']:.2f}\\\\",
        f"CPTC & $C_4$ ($0.5$\\,s) & --- & {c_zm['c4_ms']['zone_map']:.2f} & {c_zm['c4_ms']['zm_sweep']:.2f} & {c_zm['c4_ms']['directory']:.2f}\\\\",
        f"CPTC & $P_3$ (raw) & {c_zm['p3_ms']['tuple_btree']:.2f} & {c_zm['p3_ms']['zone_map']:.2f} & {c_zm['p3_ms']['zm_sweep']:.2f} & {c_zm['p3_ms']['directory']:.2f}\\\\",
        r"\midrule",
        f"CAM-LDS & $P_1$ (flat) & --- & {m_zm['p1_ms']['zone_map']:.2f} & {m_zm['p1_ms']['zm_sweep']:.2f} & {m_zm['p1_ms']['directory']:.2f}\\\\",
        f"CAM-LDS & $P_1{{+}}C_2$ & --- & {m_zm['p1c2_ms']['zone_map']:.2f} & {m_zm['p1c2_ms']['zm_sweep']:.2f} & {m_zm['p1c2_ms']['directory']:.2f}\\\\",
        f"CAM-LDS & $\\mathcal L$ (15.85B) & --- & Cap ($>50$M) & {m_zm['parent_sets_ms']['zm_unbucketed_dag']:.2f} & {m_zm['parent_sets_ms']['directory_dag']:.2f}\\\\",
        f"CAM-LDS & $C_4$ ($0.5$\\,s) & --- & {m_zm['c4_ms']['zone_map']:.2f} & {m_zm['c4_ms']['zm_sweep']:.2f} & {m_zm['c4_ms']['directory']:.2f}\\\\",
        f"CAM-LDS & $P_3$ (raw) & {m_zm['p3_ms']['tuple_btree']:.2f} & {m_zm['p3_ms']['zone_map']:.2f} & {m_zm['p3_ms']['zm_sweep']:.2f} & {m_zm['p3_ms']['directory']:.2f}\\\\",
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        r"\newcommand{\tableRnineGeneral}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{General-contract verification: native C11 $C_3$ certain answers (top, exhaustive parity across all roots), standalone combinatorial check of Theorem~\ref{thm:r5group}'s asymmetric $C_2$ bound ($H{>}K_w$, middle), and native C11 asymmetric $C_4$ non-empty $T_{\mathrm{mid}}$ ($P{+}1{<}Q$, bottom, 100\% brute-force parity).}",
        r"\label{tab:r9general}\setlength{\tabcolsep}{2.4pt}",
        r"\begin{tabular}{@{}lrrrr@{}}\toprule",
        r"$C_3$ Certain Cohort & $C_3$/$C_1$ pkts & Cert.\ \% & Dir ms & Alw/Dir\\\midrule",
        f"CPTC (512 roots) & {c3_c['c3_total_packets']:,}/{c3_c['c1_total_packets']:,} & {c3_c['c3_cert_block_pct']:.1f} & {c3_c['median_ms']['dir_c3']:.2f} & {c3_c['always_over_dir']:.2f}$\\times$\\\\",
        f"MTA (48 roots) & {c3_m['c3_total_packets']:,}/{c3_m['c1_total_packets']:,} & {c3_m['c3_cert_block_pct']:.1f} & {c3_m['median_ms']['dir_c3']:.2f} & {c3_m['always_over_dir']:.2f}$\\times$\\\\",
        f"CAM-LDS (48 roots) & {c3_cam['c3_total_packets']:,}/{c3_cam['c1_total_packets']:,} & {c3_cam['c3_cert_block_pct']:.1f} & {c3_cam['median_ms']['dir_c3']:.2f} & {c3_cam['always_over_dir']:.2f}$\\times$\\\\",
        r"\midrule",
        r"Asym.\ $C_2$ ($H/K_w$) & Thm.~\ref{thm:r5group} & Attained & Rand.\ max & Bound\\\midrule",
    ]
    for r in gb["c2_asymmetric_multibranch"]:
        lines.append(
            f"$H/K_w={r['H_over_Kw']}$ ({r['H_s']}s/{r['Kw_s']}s) & {r['theorem1_bound']} & {r['extremal_attained_branches']} & {r['random_200_max_branches']} & Exact\\\\"
        )
    lines.extend([
        r"\midrule",
        r"Asym.\ $C_4$ ($Q{-}P$) & Skip \% & Dec.\ TS & Dir ms & Pkt/Dir\\\midrule",
    ])
    for r in gb["c4_asymmetric_tmid"]:
        lines.append(
            f"$Q{{-}}P={r['Q_minus_P_s']}$\\,s & {r['skip_block_pct']:.1f} & {r['decoded_ts_dir']:,} & {r['dir_ms']:.2f} & {r['speedup']:.1f}$\\times$\\\\"
        )
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        f"\\newcommand{{\\rninePosFiftyOneQps}}{{{p50_1['reader_qps']:,.0f}}}",
        f"\\newcommand{{\\rninePosFiftyEightQps}}{{{p50_8['reader_qps']:,.0f}}}",
        f"\\newcommand{{\\rninePosFiftyScale}}{{{p50_8['reader_qps']/p50_1['reader_qps']:.2f}}}",
        f"\\newcommand{{\\rninePosFiftyEightPfive}}{{{p50_8['reader_p50_us']:.1f}}}",
        f"\\newcommand{{\\rninePosFiftyEightPnine}}{{{p50_8['reader_p95_us']:.1f}}}",
        f"\\newcommand{{\\rninePosFiftyWriteMin}}{{{min(r['writer_records_per_s']/1e3 for r in dc['positive_50pct_p3_scaling']):.1f}}}",
        f"\\newcommand{{\\rninePosFiftyWriteMax}}{{{max(r['writer_records_per_s']/1e3 for r in dc['positive_50pct_p3_scaling']):.1f}}}",
        f"\\newcommand{{\\rninePsOneQps}}{{{ps_1['reader_qps']:,.0f}}}",
        f"\\newcommand{{\\rninePsEightQps}}{{{ps_8['reader_qps']:,.0f}}}",
        f"\\newcommand{{\\rninePsScale}}{{{ps_8['reader_qps']/ps_1['reader_qps']:.2f}}}",
        f"\\newcommand{{\\rninePsWriteMin}}{{{min(r['writer_records_per_s']/1e3 for r in dc['positive_100pct_parent_set_scaling']):.1f}}}",
        f"\\newcommand{{\\rninePsWriteMax}}{{{max(r['writer_records_per_s']/1e3 for r in dc['positive_100pct_parent_set_scaling']):.1f}}}",
        f"\\newcommand{{\\rninePsEightPfive}}{{{ps_8['reader_p50_us']:.1f}}}",
        f"\\newcommand{{\\rninePsEightPnine}}{{{ps_8['reader_p95_us']:.1f}}}",
        f"\\newcommand{{\\rnineStressGcMs}}{{{st['mid_stream_gc_ms']:.1f}}}",
        f"\\newcommand{{\\rnineStressWalMib}}{{{st['peak_wal_mib']:.1f}}}",
        f"\\newcommand{{\\rnineStressPinMs}}{{{st['long_pinned_reader_duration_ms']:.0f}}}",
        f"\\newcommand{{\\rnineStressPinPkts}}{{{st['pinned_alert_packets']:,}}}",
        f"\\newcommand{{\\rnineStressPrePnine}}{{{st['writer_p95_pre_gc_ms']:.0f}}}",
        f"\\newcommand{{\\rnineStressPostPnine}}{{{st['writer_p95_post_gc_ms']:.0f}}}",
        f"\\newcommand{{\\rnineStressDropPkts}}{{{st['dropped_packets']:,}}}",
        f"\\newcommand{{\\rnineStressQueries}}{{{st['total_concurrent_queries_completed']:,}}}",
        f"\\newcommand{{\\rnineDuckCrossFirst}}{{{ec[0]['p3_duck_over_dir']:.2f}}}",
        f"\\newcommand{{\\rnineDuckCrossSecond}}{{{ec[1]['p3_duck_over_dir']:.2f}}}",
        f"\\newcommand{{\\rnineDuckCrossThird}}{{{ec[2]['p3_duck_over_dir']:.2f}}}",
        f"\\newcommand{{\\rnineDuckCrossLast}}{{{ec[-1]['p3_duck_over_dir']:.2f}}}",
        f"\\newcommand{{\\rnineDuckCrossLastFac}}{{{ec[-1]['p1c2_duck_over_dir']:.1f}}}",
        f"\\newcommand{{\\rnineDuckCrossMaxFac}}{{{max(r['p1c2_duck_over_dir'] for r in ec):.1f}}}",
        f"\\newcommand{{\\rnineZmCptcFacSp}}{{{c_zm['p1c2_ms']['zone_map']/c_zm['p1c2_ms']['directory']:.2f}}}",
        f"\\newcommand{{\\rnineZmCamlFacSp}}{{{m_zm['p1c2_ms']['zone_map']/m_zm['p1c2_ms']['directory']:.2f}}}",
        f"\\newcommand{{\\rnineZmCptcCfourSp}}{{{c_zm['c4_ms']['zone_map']/c_zm['c4_ms']['directory']:.1f}}}",
        f"\\newcommand{{\\rnineZmCamlCfourSp}}{{{m_zm['c4_ms']['zone_map']/m_zm['c4_ms']['directory']:.1f}}}",
        f"\\newcommand{{\\rnineZmCptcPsSp}}{{{c_zm['parent_sets_ms']['zone_map_explicit_c11']/c_zm['parent_sets_ms']['directory_dag']:.2f}}}",
    ])
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--revision", type=Path)
    ap.add_argument("--cptc-source", type=Path)
    ap.add_argument("--copy-dir", type=Path)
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
    a_res = run_suite_a_zonemap_comparison(args, cptc_roots, matched_meta)
    b_res = run_suite_b_general_contracts(args, cptc_roots, matched_meta)
    e_res = run_suite_e_duckdb_p3_crossover(args)
    if orig_cpus:
        os.sched_setaffinity(0, orig_cpus)
    d_res = run_suite_d_positive_concurrency_and_stress(args, cptc_roots)

    report = {
        "driver_sha256": {Path(__file__).name: hash_file(Path(__file__))},
        "engine_sha256": {
            "unified_witness_store.py": hash_file(ROOT / "engine/unified_witness_store.py"),
            "_witness_accel.c": hash_file(ROOT / "engine/_witness_accel.c"),
            "_witness_accel.so": hash_file(ROOT / "engine/_witness_accel.so"),
        },
        "zonemap_4way": a_res,
        "general_contracts": b_res,
        "positive_concurrency_and_stress": d_res,
        "duckdb_p3_crossover": e_res,
    }
    save(args.out, report)
    args.tex.write_text(render_tex(report), encoding="utf-8")
    print(f"[R9 Suites A-E] Saved {args.out} and {args.tex}", flush=True)


if __name__ == "__main__":
    main()
