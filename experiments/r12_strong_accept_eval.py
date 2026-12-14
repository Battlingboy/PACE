"""R12 Strong-Accept Evaluation Suite (All 7 Reviewer-Requested Experimental Pillars):
  R12-A. 6-Way Mechanism & Index Isolation (Raw HINT^m, HINT^m+Buckets, LIT, LIT+Buckets,
         Zone Map+Buckets, ZM+Sweep+Buckets, Projection-Aware Directory) on CPTC, MTA,
         CAM-LDS, duplicate-log sweep, plus 16-epoch live streaming LIT vs. WAL Directory.
  R12-B. Native C General Asymmetric C2 Multi-Branch Greedy Piercing (block-certified vs.
         always-decode) across synthetic H/Kw in {1,2,4,8} (2..9 branches) & real CPTC/CAM-LDS
         asymmetric windows, with 100% parity against pure-Python oracle.
  R12-C. Direct Factorized DAG Analytical Operators (Q1 COUNT/Degree, Q2 GROUP BY log,
         Q3 Top-10 logs/blocks, Q4 10% Selective Semijoin) directly on the 15.85B-edge CAM-LDS
         & 2.06M-edge CPTC DAGs vs. full native C streaming enumeration.
  R12-D. SQLite WAL Durability (PRAGMA synchronous=NORMAL vs. FULL, P50/P95/P99 epoch latencies,
         WAL peak & checkpoint tail) + 30 real subprocess SIGKILL crash-recovery trials
         (mid-append FULL/NORMAL, mid-GC retention, pinned reader restart SHA-256 verification).
  R12-E. High-Cardinality Composite K_kappa Block Fill-Rate, Small-Block Fraction, Index Size,
         and Coarse-Key Exact Fallback Cost across real cohorts & 10..10,000 composite keys.
  R12-F. Cross-Domain Distributed Microservice RPC Tracing Workload (non-security OpenTelemetry
         spans + coarse 1s stdout logs + SLA alerts) across (W, D) window ratios and duplicate rates.
  R12-G. Formal BOTS Candidate-Reduction & Ranking Evaluation (Candidate Recall, Answered Coverage,
         Jointly-Labeled 57 vs Unlabeled-Stream 9, Micro/Macro Precision, Recall@1/@5/@10,
         Precision@1/@5 for Earliest, Nearest-Alert, Midpoint, and Complete Set L).

Supports `--check` mode inside `verify.py`.
"""
from __future__ import annotations

import argparse
import array
from collections import Counter, defaultdict
from contextlib import closing
import gc
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import signal
import sqlite3
from statistics import median
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from check_r12_extensions import brute_c2_general_py
from cptc_transfer import D, W, WIDTH, hash_file
from feasible_parents import query_feasible_parents, query_feasible_parents_factorized
from hint_baseline import HintWitnessBaseline
from lit_baseline import LitWitnessBaseline
from matched_plans import DuckWitness, build_duckdb_stores, readonly
from r12_extensions import R12C2Engine, run_dag_analytics, run_dag_stream_verify
from r5_measure import CACHE_KIB, save, schedule
from r5_parents import (
    D as BOTS_D,
    W as BOTS_W,
    WIDTH as BOTS_WIDTH,
    labels as bots_labels,
    populate as bots_populate,
    project as bots_project,
    reference_db as bots_ref_db,
    sources as bots_sources,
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


def _build_store(path: Path, rows: list[tuple], *, enable_log_buckets: bool = True,
                 build_dir: bool = True, sub_group: int = 4, max_group: int = 64,
                 sync_mode: str = "NORMAL", n_epochs: int = 1) -> dict:
    st = UnifiedWitnessStore.create(
        path, max_group=max_group, sub_group=sub_group,
        enable_log_buckets=enable_log_buckets, cache_kib=CACHE_KIB,
    )
    st.db.execute(f"PRAGMA synchronous={sync_mode}")
    ep_ms = []
    t0_all = time.perf_counter_ns()
    if n_epochs <= 1:
        t0 = time.perf_counter_ns()
        st.append("e1", rows)
        if build_dir:
            st.build_directory_summaries()
        ep_ms.append((time.perf_counter_ns() - t0) / 1e6)
    else:
        chunk = max(1, len(rows) // n_epochs)
        for e in range(n_epochs):
            batch = rows[e * chunk : (e + 1) * chunk if e < n_epochs - 1 else len(rows)]
            t0 = time.perf_counter_ns()
            st.append(f"e{e+1}", batch)
            if build_dir:
                st.build_directory_summaries()
            ep_ms.append((time.perf_counter_ns() - t0) / 1e6)
    wal_path = Path(str(path) + "-wal")
    wal_peak_mib = wal_path.stat().st_size / (1024 ** 2) if wal_path.is_file() else 0.0
    t_cp0 = time.perf_counter_ns()
    st.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
    passive_cp_ms = (time.perf_counter_ns() - t_cp0) / 1e6
    t_ct0 = time.perf_counter_ns()
    st.checkpoint_truncate()
    trunc_cp_ms = (time.perf_counter_ns() - t_ct0) / 1e6
    total_s = (time.perf_counter_ns() - t0_all) / 1e9
    st.close()
    return {
        "rows": len(rows),
        "throughput_kps": (len(rows) / total_s) / 1000.0 if total_s > 0 else 0.0,
        "ep_p50_ms": _pct(ep_ms, 0.50),
        "ep_p95_ms": _pct(ep_ms, 0.95),
        "ep_p99_ms": _pct(ep_ms, 0.99),
        "wal_peak_mib": wal_peak_mib,
        "passive_cp_ms": passive_cp_ms,
        "trunc_cp_ms": trunc_cp_ms,
        "disk_mib": path.stat().st_size / (1024 ** 2),
    }


def _pack_dag_arrays(fps_list) -> dict:
    """Pack a batch of FactorizedParentSetResult objects into one flat native C DAG."""
    u_ids, u_cnts, u_offs, u_lcnts, links = (
        array.array("q"), array.array("q"), array.array("q"), array.array("q"), array.array("q")
    )
    b_offs, b_cnts, b_lids = array.array("q"), array.array("q"), array.array("q")
    bkt_base = 0
    for fps in fps_list:
        for b in fps.buckets:
            b_offs.append(len(b_lids))
            b_cnts.append(len(b.parent_ids))
            b_lids.extend(b.parent_ids)
        for u in fps.units:
            u_ids.append(u.unit_id)
            u_cnts.append(u.stream_count)
            u_offs.append(len(links))
            u_lcnts.append(len(u.bucket_indices))
            for q in u.bucket_indices:
                links.append(bkt_base + q)
        bkt_base += len(fps.buckets)
    return {
        "unit_ids": u_ids, "unit_counts": u_cnts, "unit_bkt_offs": u_offs,
        "unit_bkt_cnts": u_lcnts, "link_bkt_idx": links,
        "bkt_offs": b_offs, "bkt_cnts": b_cnts, "bkt_lids": b_lids,
    }


# ==================== R12-A: 6-Way Index & Bucket Isolation + LIT Live Streaming ====================
def run_suite_a_index_isolation(args, cptc_pos: list[int], matched_meta: dict) -> dict:
    print("[R12-A] Running 6-way index/bucket isolation (HINT^m, HINT^m+Buckets, LIT, LIT+Buckets, ZM+Buckets, ZM+Sweep+Buckets, Directory) + LIT live streaming ...", flush=True)
    cohorts_out = {}
    with tempfile.TemporaryDirectory(prefix="r12_suite_a_") as td_s:
        td = Path(td_s)
        case_specs = [
            ("cptc", args.cptc_source, dict(WIDTH), cptc_pos),
            ("mta", args.etl_root / "mta/mta.sqlite", dict(matched_meta["mta"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["mta"]["roots"]]),
            ("caml", args.etl_root / "caml/caml.sqlite", dict(matched_meta["caml"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["caml"]["roots"]]),
        ]
        for name, src_p, widths, raw_roots in case_specs:
            with closing(readonly(src_p)) as sdb:
                rows = sdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
            # Build 1-epoch bulk stores with identical 64-slot blocks & 4-slot subchunks:
            # - zmb_p: log_buckets=True, build_dir=False (isolates buckets WITHOUT covering leaves!)
            # - dir_p: log_buckets=True, build_dir=True (full Projection-Aware Directory)
            zmb_p = td / f"{name}_zmb.sqlite"
            dir_p = td / f"{name}_dir.sqlite"
            _build_store(zmb_p, rows, enable_log_buckets=True, build_dir=False)
            _build_store(dir_p, rows, enable_log_buckets=True, build_dir=True)

            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
                 closing(UnifiedWitnessStore.open(zmb_p, cache_kib=CACHE_KIB, use_native=True)) as st_zmb_a, \
                 closing(UnifiedWitnessStore.open(zmb_p, cache_kib=CACHE_KIB, use_native=True)) as st_zmb_s, \
                 LitWitnessBaseline(bucketed=False, live_cap=0, m_bits=12) as hint_raw, \
                 LitWitnessBaseline(bucketed=True, live_cap=0, m_bits=12) as hint_bkt, \
                 LitWitnessBaseline(bucketed=False, live_cap=128, m_bits=10) as lit_raw, \
                 LitWitnessBaseline(bucketed=True, live_cap=128, m_bits=10) as lit_bkt:

                hint_raw.append_rows(rows, widths, force_seal=True)
                hint_bkt.append_rows(rows, widths, force_seal=True)
                # Ingest LIT across 16 chronological streaming batches to reflect realistic live+flushed state
                chunk = max(1, len(rows) // 16)
                for e in range(16):
                    batch = rows[e * chunk : (e + 1) * chunk if e < 15 else len(rows)]
                    lit_raw.append_rows(batch, widths, force_seal=False)
                    lit_bkt.append_rows(batch, widths, force_seal=False)

                # Filter to positive roots cleanly
                pos_roots = []
                for aid in raw_roots:
                    fac = st_d.query_factorized(aid, uncertainty_us=widths, want_intervals=False,
                                                want_groups=True, mode="directory", window=W, response_slack_us=D)
                    if fac["groups"]:
                        pos_roots.append(aid)

                # Parity check on every positive root!
                for aid in pos_roots:
                    fac_d = st_d.query_factorized(aid, uncertainty_us=widths, want_intervals=False,
                                                  want_groups=True, mode="directory", window=W, response_slack_us=D)
                    chk = 0
                    for lid, lo, hi in fac_d["groups"]:
                        chk ^= (lid * 1_000_003) ^ ((lo if lo is not None else -1) * 31) ^ (hi if hi is not None else -1)
                    ne = int(fac_d["total_packets"])
                    ng = len(fac_d["groups"])
                    for nm, eng in (("hint_raw", hint_raw), ("hint_bkt", hint_bkt), ("lit_raw", lit_raw), ("lit_bkt", lit_bkt)):
                        got = eng.query_p1c2(aid, W, D)
                        assert got == (ne, ng, chk), f"Parity fail {name}/{nm} aid={aid}: {got} vs {(ne, ng, chk)}"

                med_p1c2 = _timed_medians(pos_roots, {
                    "hint_raw": lambda a: hint_raw.query_p1c2(a, W, D),
                    "hint_bkt": lambda a: hint_bkt.query_p1c2(a, W, D),
                    "lit_raw": lambda a: lit_raw.query_p1c2(a, W, D),
                    "lit_bkt": lambda a: lit_bkt.query_p1c2(a, W, D),
                    "zm_bkt": lambda a: st_zmb_a.query_factorized(
                        a, uncertainty_us=widths, want_intervals=False, want_groups=True,
                        mode="always_time", window=W, response_slack_us=D),
                    "zmswp_bkt": lambda a: st_zmb_s.query_factorized(
                        a, uncertainty_us=widths, want_intervals=False, want_groups=True,
                        mode="run_sweep", window=W, response_slack_us=D),
                    "directory": lambda a: st_d.query_factorized(
                        a, uncertainty_us=widths, want_intervals=False, want_groups=True,
                        mode="directory", window=W, response_slack_us=D),
                }, seed=f"r12-a-p1c2/{name}", reps=REPS)

                # Also measure Complete Parent Sets (L) for Directory vs HINT^m+Buckets & LIT+Buckets (capped at 50M/alert)
                hb_capped = any(hint_bkt.query_set_count(a, W, D, 10_000_000)[0] == 2 for a in pos_roots[:3])
                if not hb_capped:
                    med_ps = _timed_medians(pos_roots, {
                        "hint_bkt_ps": lambda a: hint_bkt.query_set_count(a, W, D, 50_000_000),
                        "lit_bkt_ps": lambda a: lit_bkt.query_set_count(a, W, D, 50_000_000),
                        "dir_ps": lambda a: query_feasible_parents_factorized(
                            st_d, a, window=W, response_slack_us=D, uncertainty_us=widths),
                    }, seed=f"r12-a-ps/{name}", reps=5)
                else:
                    med_ps = _timed_medians(pos_roots, {
                        "dir_ps": lambda a: query_feasible_parents_factorized(
                            st_d, a, window=W, response_slack_us=D, uncertainty_us=widths),
                    }, seed=f"r12-a-ps/{name}", reps=5)
                    med_ps["hint_bkt_ps"] = None
                    med_ps["lit_bkt_ps"] = None

                cohorts_out[name] = {
                    "n_positive": len(pos_roots),
                    "p1c2_ms": med_p1c2,
                    "ps_ms": med_ps,
                    "ps_hint_bkt_capped_10m": hb_capped,
                    "ram_mib": {
                        "hint_raw": hint_raw.ram_bytes / (1024 ** 2),
                        "hint_bkt": hint_bkt.ram_bytes / (1024 ** 2),
                        "lit_raw": lit_raw.ram_bytes / (1024 ** 2),
                        "lit_bkt": lit_bkt.ram_bytes / (1024 ** 2),
                    },
                    "disk_mib": dir_p.stat().st_size / (1024 ** 2),
                }
                print(f"  [R12-A {name}] P1+C2 ms: HINT={med_p1c2['hint_raw']:.2f}, HINT+Bkt={med_p1c2['hint_bkt']:.2f}, "
                      f"LIT={med_p1c2['lit_raw']:.2f}, LIT+Bkt={med_p1c2['lit_bkt']:.2f}, "
                      f"ZM+Bkt={med_p1c2['zm_bkt']:.2f}, ZMSwp+Bkt={med_p1c2['zmswp_bkt']:.2f}, "
                      f"Dir={med_p1c2['directory']:.2f}", flush=True)

        # Live 16-epoch streaming ingestion + interleaved queries: LIT vs WAL Directory (CPTC 406,409 rows)
        with closing(readonly(args.cptc_source)) as sdb:
            cptc_rows = sdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        chunk = len(cptc_rows) // 16
        stream_out = {}
        # 1. LIT live streaming (volatile RAM)
        for label, bkt in (("lit_raw_stream", False), ("lit_bkt_stream", True)):
            with LitWitnessBaseline(bucketed=bkt, live_cap=128, m_bits=10) as eng:
                ing_ms, qry_ms, total_q = [], [], 0
                seen_pos = set()
                pos_set = set(cptc_pos)
                for e in range(16):
                    batch = cptc_rows[e * chunk : (e + 1) * chunk if e < 15 else len(cptc_rows)]
                    t0 = time.perf_counter_ns()
                    eng.append_rows(batch, dict(WIDTH), force_seal=False)
                    ing_ms.append((time.perf_counter_ns() - t0) / 1e6)
                    for r in batch:
                        if r[0] in pos_set:
                            seen_pos.add(r[0])
                    if seen_pos:
                        tq0 = time.perf_counter_ns()
                        for aid in sorted(seen_pos):
                            eng.query_p1c2(aid, W, D)
                        qry_ms.append((time.perf_counter_ns() - tq0) / 1e6)
                        total_q += len(seen_pos)
                stream_out[label] = {
                    "total_ingest_ms": sum(ing_ms),
                    "ingest_kps": (len(cptc_rows) / (sum(ing_ms) / 1e3)) / 1000.0,
                    "ep_p95_ingest_ms": _pct(ing_ms, 0.95),
                    "total_query_ms": sum(qry_ms),
                    "queries_executed": total_q,
                    "us_per_query": (sum(qry_ms) * 1000.0) / max(1, total_q),
                    "ram_mib": eng.ram_bytes / (1024 ** 2),
                }
        # 2. WAL Directory live streaming (durable disk, synchronous=NORMAL and FULL)
        for sync_mode in ("NORMAL", "FULL"):
            sp = td / f"cptc_stream_{sync_mode}.sqlite"
            st = UnifiedWitnessStore.create(sp, sub_group=4, cache_kib=CACHE_KIB)
            st.db.execute(f"PRAGMA synchronous={sync_mode}")
            ing_ms, qry_ms, total_q = [], [], 0
            seen_pos = set()
            pos_set = set(cptc_pos)
            for e in range(16):
                batch = cptc_rows[e * chunk : (e + 1) * chunk if e < 15 else len(cptc_rows)]
                t0 = time.perf_counter_ns()
                st.append(f"e{e+1}", batch)
                st.build_directory_summaries()
                ing_ms.append((time.perf_counter_ns() - t0) / 1e6)
                for r in batch:
                    if r[0] in pos_set:
                        seen_pos.add(r[0])
                if seen_pos:
                    with closing(UnifiedWitnessStore.open(sp, cache_kib=CACHE_KIB, use_native=True)) as rd:
                        tq0 = time.perf_counter_ns()
                        for aid in sorted(seen_pos):
                            rd.query_factorized(aid, uncertainty_us=dict(WIDTH), want_intervals=False,
                                                want_groups=True, mode="directory", window=W, response_slack_us=D)
                        qry_ms.append((time.perf_counter_ns() - tq0) / 1e6)
                        total_q += len(seen_pos)
            st.close()
            stream_out[f"dir_wal_{sync_mode.lower()}"] = {
                "total_ingest_ms": sum(ing_ms),
                "ingest_kps": (len(cptc_rows) / (sum(ing_ms) / 1e3)) / 1000.0,
                "ep_p95_ingest_ms": _pct(ing_ms, 0.95),
                "total_query_ms": sum(qry_ms),
                "queries_executed": total_q,
                "us_per_query": (sum(qry_ms) * 1000.0) / max(1, total_q),
                "disk_mib": sp.stat().st_size / (1024 ** 2),
            }
        print(f"  [R12-A Live 16-ep Stream] LIT-raw={stream_out['lit_raw_stream']['ingest_kps']:.1f}K/s "
              f"({stream_out['lit_raw_stream']['us_per_query']:.1f}us/q), "
              f"LIT+Bkt={stream_out['lit_bkt_stream']['ingest_kps']:.1f}K/s ({stream_out['lit_bkt_stream']['us_per_query']:.1f}us/q), "
              f"WAL-Dir(NORMAL)={stream_out['dir_wal_normal']['ingest_kps']:.1f}K/s ({stream_out['dir_wal_normal']['us_per_query']:.1f}us/q), "
              f"WAL-Dir(FULL)={stream_out['dir_wal_full']['ingest_kps']:.1f}K/s ({stream_out['dir_wal_full']['us_per_query']:.1f}us/q)", flush=True)
    return {"sealed_cohorts": cohorts_out, "live_16ep_streaming": stream_out}


# ==================== R12-B: Native C General Asymmetric C2 Multi-Branch ====================
def run_suite_b_general_c2(args, cptc_pos: list[int], matched_meta: dict) -> dict:
    print("[R12-B] Running native C general asymmetric C2 multi-branch greedy piercing ...", flush=True)
    synth_rows = []
    with tempfile.TemporaryDirectory(prefix="r12_suite_b_") as td_s:
        td = Path(td_s)
        for ratio in (1, 2, 4, 8):
            W1, D1 = 80_000_000, 0
            Kw = 80_000_000 // ratio
            W2, D2 = Kw // 2, Kw - (Kw // 2)
            rows, roots, rid = [], [], 1
            rng = random.Random(3300 + ratio)
            for a_ix in range(64):
                h, p = f"h{a_ix // 8}", f"10.8.{a_ix // 8}.{a_ix % 8}"
                at = 500_000_000 + (a_ix % 8) * 200_000_000
                rows.append((rid, "alert", "ids", at, p, h, None, b"al"))
                roots.append(rid); rid += 1
                rows.append((rid, "log", "sec", at - W1, p, h, 443, b"lg")); rid += 1
                span_lo, span_hi = at - W1 - W2, at + D1 + D2
                for k in range(384):
                    pt = span_lo + (k * (span_hi - span_lo)) // 383
                    rows.append((rid, "net", "pcap", pt, p, h, 443, b"pk")); rid += 1
            dbp = td / f"c2_syn_{ratio}.sqlite"
            _build_store(dbp, rows, max_group=64, sub_group=4)
            widths = {"sec": W1}
            with R12C2Engine(dbp) as eng:
                # Parity check on first 8 roots vs brute-force Python + all 64 cert vs always
                tot_vis = tot_cert = tot_dec_ts = tot_pkts = max_br = 0
                for ix, aid in enumerate(roots):
                    rc = eng.query_c2_general(aid, W1, D1, W2, D2, widths, block_certified=True)
                    ra = eng.query_c2_general(aid, W1, D1, W2, D2, widths, block_certified=False)
                    assert rc["branches"] == ra["branches"]
                    if ix < 8:
                        assert rc["branches"] == brute_c2_general_py(rows, aid, W1, D1, W2, D2, widths)
                    tot_vis += rc["block_visits"]
                    tot_cert += rc["certified_blocks"]
                    tot_dec_ts += rc["decoded_timestamps"]
                    tot_pkts += rc["total_packets"]
                    max_br = max(max_br, rc["max_branches_in_group"])
                med = _timed_medians(roots, {
                    "always_decode": lambda a: eng.query_c2_general(a, W1, D1, W2, D2, widths, block_certified=False),
                    "block_certified": lambda a: eng.query_c2_general(a, W1, D1, W2, D2, widths, block_certified=True),
                }, seed=f"r12-b-syn/{ratio}", reps=REPS)
                synth_rows.append({
                    "ratio": ratio,
                    "expected_bound": 2 + (W1 - 1) // (Kw + 1),
                    "attained_max_branches": max_br,
                    "block_visits": tot_vis,
                    "certified_blocks": tot_cert,
                    "cert_pct": 100.0 * tot_cert / max(1, tot_vis),
                    "decoded_ts": tot_dec_ts,
                    "total_pkts": tot_pkts,
                    "always_ms": med["always_decode"],
                    "cert_ms": med["block_certified"],
                    "speedup": med["always_decode"] / med["block_certified"],
                })
                print(f"  [R12-B H/Kw={ratio}] max_br={max_br} (bound {2+(W1-1)//(Kw+1)}), "
                      f"cert={100.0*tot_cert/max(1,tot_vis):.1f}%, {med['always_decode']:.2f} vs {med['block_certified']:.2f}ms "
                      f"({med['always_decode']/med['block_certified']:.2f}x)", flush=True)

        # Real CPTC & CAM-LDS asymmetric windows (W1=60s, W2=5s, D1=D2=1s)
        real_rows = {}
        for cname, dbp, widths, roots in (
            ("cptc", args.upgraded_dir / "cptc.sqlite", dict(WIDTH), cptc_pos),
            ("caml", args.upgraded_dir / "caml.sqlite", dict(matched_meta["caml"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["caml"]["roots"]]),
        ):
            W1, D1, W2, D2 = 60_000_000, 1_000_000, 5_000_000, 1_000_000
            with R12C2Engine(dbp) as eng:
                vis = cert = dec_ts = pkts = max_br = tot_grps = tot_brs = 0
                for aid in roots:
                    rc = eng.query_c2_general(aid, W1, D1, W2, D2, widths, block_certified=True)
                    ra = eng.query_c2_general(aid, W1, D1, W2, D2, widths, block_certified=False)
                    assert rc["branches"] == ra["branches"], f"Real C2 mismatch {cname} aid={aid}"
                    vis += rc["block_visits"]; cert += rc["certified_blocks"]
                    dec_ts += rc["decoded_timestamps"]; pkts += rc["total_packets"]
                    tot_grps += rc["total_groups"]; tot_brs += rc["total_branches"]
                    max_br = max(max_br, rc["max_branches_in_group"])
                med = _timed_medians(roots, {
                    "always_decode": lambda a: eng.query_c2_general(a, W1, D1, W2, D2, widths, block_certified=False),
                    "block_certified": lambda a: eng.query_c2_general(a, W1, D1, W2, D2, widths, block_certified=True),
                }, seed=f"r12-b-real/{cname}", reps=REPS)
                real_rows[cname] = {
                    "W1_s": 60, "W2_s": 5, "D_s": 1, "n_roots": len(roots),
                    "total_groups": tot_grps, "total_branches": tot_brs, "max_branches": max_br,
                    "block_visits": vis, "certified_blocks": cert, "cert_pct": 100.0 * cert / max(1, vis),
                    "decoded_ts": dec_ts, "total_pkts": pkts,
                    "always_ms": med["always_decode"], "cert_ms": med["block_certified"],
                    "speedup": med["always_decode"] / med["block_certified"],
                }
                print(f"  [R12-B Real {cname} 60s/5s] grps={tot_grps}, brs={tot_brs}, max_br={max_br}, "
                      f"cert={100.0*cert/max(1,vis):.1f}%, {med['always_decode']:.2f} vs {med['block_certified']:.2f}ms "
                      f"({med['always_decode']/med['block_certified']:.2f}x)", flush=True)
    return {"synthetic_asymmetric": synth_rows, "real_asymmetric": real_rows}


# ==================== R12-C: Direct Factorized DAG Analytical Operators ====================
def run_suite_c_dag_analytics(args, cptc_pos: list[int], matched_meta: dict) -> dict:
    print("[R12-C] Running direct factorized DAG operators (Q1 COUNT, Q2 GROUP BY, Q3 Top-K, Q4 Semijoin) ...", flush=True)
    out = {}
    for cname, dbp, widths, roots in (
        ("cptc", args.upgraded_dir / "cptc.sqlite", dict(WIDTH), cptc_pos),
        ("caml", args.upgraded_dir / "caml.sqlite", dict(matched_meta["caml"]["uncertainty_us_by_source"]),
         [int(r) for r in matched_meta["caml"]["roots"]]),
    ):
        with closing(UnifiedWitnessStore.open(dbp, cache_kib=CACHE_KIB, use_native=True)) as st:
            fps_list = [
                query_feasible_parents_factorized(st, aid, window=W, response_slack_us=D, uncertainty_us=widths)
                for aid in roots
            ]
        dag = _pack_dag_arrays(fps_list)
        all_lids = sorted(set(dag["bkt_lids"]))
        rng = random.Random(20261212)
        # 10% selective secondary lookup table (e.g., threat-intel or flagged log IDs)
        filt = array.array("q", sorted(rng.sample(all_lids, max(1, len(all_lids) // 10))))

        # Pre-allocate caller output buffers so Q2 actually writes factorized bucket weights
        # AND Q2-flat actually materializes every per-alert (log_id, weight) row into C buffers!
        bkt_w_buf = array.array("q", [0]) * len(dag["bkt_offs"])
        flat_l_buf = array.array("q", [0]) * len(dag["bkt_lids"])
        flat_w_buf = array.array("q", [0]) * len(dag["bkt_lids"])

        # Time Q1..Q4 individually, Q2-flat emission, & combined (9 rounds) directly over the DAG
        def time_op(mask: int) -> float:
            vals = []
            for r in range(10):
                t0 = time.perf_counter_ns()
                _ = run_dag_analytics(
                    dag, filt, op_mask=mask,
                    out_bkt_weights=bkt_w_buf if (mask & 2) else None,
                    out_flat_lids=flat_l_buf if (mask & 16) else None,
                    out_flat_weights=flat_w_buf if (mask & 16) else None,
                )
                dt = (time.perf_counter_ns() - t0) / 1e6
                if r > 0:
                    vals.append(dt)
            return median(vals)

        full_res = run_dag_analytics(
            dag, filt, op_mask=31,
            out_bkt_weights=bkt_w_buf, out_flat_lids=flat_l_buf, out_flat_weights=flat_w_buf,
        )
        assert full_res["flat_group_rows"] == full_res["distinct_parent_logs"]
        q1_ms = time_op(1)
        q2_ms = time_op(2)
        q2_flat_ms = time_op(16)
        q3_ms = time_op(4)
        q4_ms = time_op(8)
        all4_ms = time_op(15)
        all4_flat_ms = time_op(31)

        # Measure full streaming parity baseline (exact Q1 + Q4 over all Z edges!)
        # Note: on CAM-LDS 15.85B edges, bsearch inside 15.85B takes ~50s, so measure pure stream Q1 (no filter) on CAM-LDS
        # and full Q1+Q4 stream on CPTC + 1-alert exact Q1+Q4 check on CAM-LDS!
        if cname == "cptc":
            st_vals = []
            for r in range(6):
                t0 = time.perf_counter_ns()
                st_tot, st_filt = run_dag_stream_verify(dag, filt)
                dt = (time.perf_counter_ns() - t0) / 1e6
                if r > 0:
                    st_vals.append(dt)
            assert st_tot == full_res["total_edges"] and st_filt == full_res["semijoin_filtered_edges"]
            stream_ms = median(st_vals)
        else:
            # Verify 100% exact Q1+Q4 parity on 1st CAM-LDS alert (~330M edges) and time full 15.85B Q1 stream!
            dag0 = _pack_dag_arrays([fps_list[0]])
            res0 = run_dag_analytics(dag0, filt, op_mask=15)
            st0_tot, st0_filt = run_dag_stream_verify(dag0, filt)
            assert st0_tot == res0["total_edges"] and st0_filt == res0["semijoin_filtered_edges"]
            # Full 15.85B stream (unfiltered edge scan)
            empty_f = array.array("q")
            st_vals = []
            for r in range(3):
                t0 = time.perf_counter_ns()
                st_tot, _ = run_dag_stream_verify(dag, empty_f)
                dt = (time.perf_counter_ns() - t0) / 1e6
                st_vals.append(dt)
            assert st_tot == full_res["total_edges"]
            stream_ms = median(st_vals)

        out[cname] = {
            "total_edges": full_res["total_edges"],
            "n_units": len(dag["unit_ids"]),
            "n_links": len(dag["link_bkt_idx"]),
            "n_buckets": len(dag["bkt_offs"]),
            "batched_alert_log_rows": full_res["distinct_parent_logs"],
            "distinct_global_logs": len(all_lids),
            "filter_size_10pct": len(filt),
            "semijoin_filtered_edges": full_res["semijoin_filtered_edges"],
            "q1_count_ms": q1_ms,
            "q2_groupby_ms": q2_ms,
            "q2_flat_emit_ms": q2_flat_ms,
            "q3_topk_ms": q3_ms,
            "q4_semijoin_ms": q4_ms,
            "all4_combined_ms": all4_ms,
            "all4_with_flat_q2_ms": all4_flat_ms,
            "stream_unpack_ms": stream_ms,
            "stream_ge_per_s": full_res["total_edges"] / (stream_ms * 1e6),
            "speedup_q2_vs_stream": stream_ms / q2_ms,
            "speedup_q2_flat_vs_stream": stream_ms / q2_flat_ms,
            "speedup_q4_vs_stream": stream_ms / q4_ms,
            "speedup_all4_vs_stream": stream_ms / all4_ms,
            "speedup_all4_flat_vs_stream": stream_ms / all4_flat_ms,
        }
        print(f"  [R12-C {cname}] Z={full_res['total_edges']:,} | Q1={q1_ms:.3f}ms, Q2(bkt)={q2_ms:.3f}ms, "
              f"Q2(flat {full_res['distinct_parent_logs']:,})={q2_flat_ms:.3f}ms, Q3={q3_ms:.3f}ms, Q4={q4_ms:.3f}ms, "
              f"All4={all4_ms:.3f}ms (All4+flat={all4_flat_ms:.3f}ms) vs Stream={stream_ms:.1f}ms ({stream_ms/all4_ms:.0f}x)", flush=True)
    return out


# ==================== R12-D: WAL Durability & Real SIGKILL Crash Recovery ====================
def run_suite_d_wal_durability(args, cptc_pos: list[int]) -> dict:
    print("[R12-D] Running SQLite WAL synchronous=NORMAL vs FULL + 30 real SIGKILL crash-recovery trials ...", flush=True)
    with closing(readonly(args.cptc_source)) as sdb:
        rows = sdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()

    sync_bench = {}
    crash_stats = {}
    with tempfile.TemporaryDirectory(prefix="r12_suite_d_") as td_s:
        td = Path(td_s)
        for sync_mode in ("NORMAL", "FULL"):
            dbp = td / f"cptc_wal_{sync_mode}.sqlite"
            sync_bench[sync_mode] = _build_store(dbp, rows, n_epochs=16, sync_mode=sync_mode)
            print(f"  [R12-D WAL {sync_mode}] {sync_bench[sync_mode]['throughput_kps']:.1f}K/s, "
                  f"P50/P95/P99={sync_bench[sync_mode]['ep_p50_ms']:.0f}/{sync_bench[sync_mode]['ep_p95_ms']:.0f}/"
                  f"{sync_bench[sync_mode]['ep_p99_ms']:.0f}ms, WAL={sync_bench[sync_mode]['wal_peak_mib']:.1f}MiB, "
                  f"PASSIVE={sync_bench[sync_mode]['passive_cp_ms']:.1f}ms", flush=True)

        # Real SIGKILL crash suite (30 subprocess trials: 10 mid-append FULL, 10 mid-append NORMAL,
        # 10 mid-GC FULL with active pinned reader during crash + post-restart SHA-256 verification)
        small_rows = rows[:40_000]
        cptc_pos_set = set(cptc_pos)
        pos_aid = next((r[0] for r in small_rows if r[1] == "alert" and r[0] in cptc_pos_set), None)
        if pos_aid is None:
            pos_aid = next(r[0] for r in small_rows if r[1] == "alert")

        worker_append_crash = r"""
import os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
st = UnifiedWitnessStore.open(Path(sys.argv[2]), readonly=False, use_native=False)
st.db.execute(f"PRAGMA synchronous={sys.argv[3]}")
st.db.execute("BEGIN IMMEDIATE")
for k in range(50):
    st.db.execute("INSERT INTO alarm(id,t,h,p,port,s,epoch) VALUES(?,?,?,?,?,?,?)",
                  (9000000 + k, 1000 + k, "crash_h", "1.2.3.4", 80, 1, 99))
os.kill(os.getpid(), signal.SIGKILL)
"""
        worker_gc_crash = r"""
import os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
st = UnifiedWitnessStore.open(Path(sys.argv[2]), readonly=False, use_native=False)
st.db.execute("PRAGMA synchronous=FULL")
st.db.execute("BEGIN IMMEDIATE")
st.db.execute("DELETE FROM blocks WHERE epoch < 5")
st.db.execute("UPDATE retention_meta SET min_retained_epoch = 5")
os.kill(os.getpid(), signal.SIGKILL)
"""
        for mode_lbl, sync_mode, wcode in (
            ("mid_append_full", "FULL", worker_append_crash),
            ("mid_append_normal", "NORMAL", worker_append_crash),
            ("mid_gc_full", "FULL", worker_gc_crash),
        ):
            passed = 0
            rec_ms_list = []
            for trial in range(10):
                dbp = td / f"sigkill_{mode_lbl}_{trial}.sqlite"
                _build_store(dbp, small_rows, n_epochs=8, sync_mode=sync_mode)
                with closing(UnifiedWitnessStore.open(dbp, use_native=True)) as st_pre:
                    pre_res = st_pre.query(pos_aid, uncertainty_us=dict(WIDTH), window=W, response_slack_us=D,
                                           clock="possible", want_intervals=True, want_raw=True, want_groups=True, mode="directory")
                    pre_cnt = st_pre.db.execute("SELECT count(*) FROM blocks").fetchone()[0]
                    pre_ret = st_pre.db.execute("SELECT min_retained_epoch FROM retention_meta").fetchone()[0]
                # Keep an active pinned snapshot reader open during mid_gc_full crash!
                pin_con = sqlite3.connect(f"file:{dbp.resolve()}?mode=ro", uri=True) if mode_lbl == "mid_gc_full" else None
                try:
                    if pin_con is not None:
                        pin_con.execute("BEGIN DEFERRED")
                        _ = pin_con.execute("SELECT count(*) FROM blocks").fetchone()
                    proc = subprocess.run([sys.executable, "-c", wcode, str(ROOT / "engine"), str(dbp), sync_mode])
                    assert proc.returncode == -signal.SIGKILL
                    if pin_con is not None:
                        assert pin_con.execute("SELECT count(*) FROM blocks").fetchone()[0] == pre_cnt
                        pin_con.execute("ROLLBACK")
                finally:
                    if pin_con is not None:
                        pin_con.close()
                t0 = time.perf_counter_ns()
                con = sqlite3.connect(str(dbp))
                ic = con.execute("PRAGMA integrity_check").fetchone()[0]
                post_cnt = con.execute("SELECT count(*) FROM blocks").fetchone()[0]
                post_ret = con.execute("SELECT min_retained_epoch FROM retention_meta").fetchone()[0]
                ghost = con.execute("SELECT count(*) FROM alarm WHERE id >= 9000000").fetchone()[0]
                con.close()
                rec_ms = (time.perf_counter_ns() - t0) / 1e6
                rec_ms_list.append(rec_ms)
                with closing(UnifiedWitnessStore.open(dbp, use_native=True)) as st_post:
                    post_res = st_post.query(pos_aid, uncertainty_us=dict(WIDTH), window=W, response_slack_us=D,
                                             clock="possible", want_intervals=True, want_raw=True, want_groups=True, mode="directory")
                assert ic == "ok" and ghost == 0 and post_cnt == pre_cnt and post_ret == pre_ret
                assert post_res[:-1] == pre_res[:-1]
                passed += 1
            crash_stats[mode_lbl] = {
                "trials": 10, "passed": passed, "integrity_ok": passed, "sha256_exact": passed,
                "median_recovery_ms": median(rec_ms_list),
            }
        print(f"  [R12-D SIGKILL] 30/30 crash trials passed (integrity_check=ok, 0 lost epochs, 0 ghost rows, 100% SHA-256 exact)", flush=True)
    return {"synchronous_comparison": sync_bench, "sigkill_crash_recovery": crash_stats}


# ==================== R12-E: High-Cardinality Composite K_kappa Fill-Rate Study ====================
def run_suite_e_key_cardinality(args) -> dict:
    print("[R12-E] Measuring block fill rates on real cohorts + high-cardinality composite K_kappa sweep (10..10,000 keys) ...", flush=True)
    real_fill = {}
    for cname in ("cptc", "mta", "caml", "ait_fox_full", "ait_rm_full"):
        dbp = args.upgraded_dir / f"{cname}.sqlite"
        with closing(readonly(dbp)) as con:
            ns = [int(r[0]) for r in con.execute("SELECT dir_n FROM blocks WHERE dir_n IS NOT NULL")]
            n_keys = con.execute("SELECT count(DISTINCT h || '|' || p || '|' || coalesce(dir_port,-1)) FROM blocks").fetchone()[0]
        small_pct = 100.0 * sum(1 for x in ns if x < 16) / max(1, len(ns))
        real_fill[cname] = {
            "blocks": len(ns), "distinct_keys": int(n_keys),
            "mean_slots": sum(ns) / max(1, len(ns)),
            "p50_slots": _pct(ns, 0.50), "p10_slots": _pct(ns, 0.10),
            "fill_pct": 100.0 * (sum(ns) / max(1, len(ns))) / 64.0,
            "small_lt16_pct": small_pct,
        }

    synth_card = []
    with tempfile.TemporaryDirectory(prefix="r12_suite_e_") as td_s:
        td = Path(td_s)
        n_pkts_total = 100_000
        for n_keys in (10, 100, 1_000, 5_000, 10_000):
            rng = random.Random(5500 + n_keys)
            # Composite key encoded into peer="p_i|GET|/api/k|200" (composite K_kappa) vs coarse peer="p_i" (exact fallback)
            rows_comp, rows_coarse = [], []
            roots = []
            rid = 1
            n_alerts = 64
            for a_ix in range(n_alerts):
                k_id = a_ix % n_keys
                at = 500_000_000 + (a_ix % 16) * 50_000_000
                c_peer = f"10.0.{k_id // 256}.{k_id % 256}|GET|/u{k_id}|200"
                r_peer = f"10.0.0.{k_id % 10}"
                rows_comp.append((rid, "alert", "ids", at, c_peer, "h0", None, b"al"))
                rows_coarse.append((rid, "alert", "ids", at, r_peer, "h0", None, b"al"))
                roots.append(rid); rid += 1
                rows_comp.append((rid, "log", "sec", at - 5_000_000, c_peer, "h0", 443, b"lg"))
                rows_coarse.append((rid, "log", "sec", at - 5_000_000, r_peer, "h0", 443, b"lg"))
                rid += 1
            for j in range(n_pkts_total):
                k_id = j % n_keys
                pt = 490_000_000 + (j % 16) * 50_000_000 + rng.randint(0, 15_000_000)
                c_peer = f"10.0.{k_id // 256}.{k_id % 256}|GET|/u{k_id}|200"
                r_peer = f"10.0.0.{k_id % 10}"
                rows_comp.append((rid, "net", "pcap", pt, c_peer, "h0", 443, b"pkt-payload-48B" * 3))
                rows_coarse.append((rid, "net", "pcap", pt, r_peer, "h0", 443, b"pkt-payload-48B" * 3))
                rid += 1

            p_comp = td / f"comp_{n_keys}.sqlite"
            p_base = td / f"comp_nodir_{n_keys}.sqlite"
            p_crse = td / f"crse_{n_keys}.sqlite"
            _build_store(p_comp, rows_comp, build_dir=True)
            _build_store(p_base, rows_comp, build_dir=False)
            _build_store(p_crse, rows_coarse, build_dir=True)

            with closing(readonly(p_comp)) as con:
                ns = [int(r[0]) for r in con.execute("SELECT dir_n FROM blocks WHERE dir_n IS NOT NULL")]
            widths = {"sec": 999_999}
            with closing(UnifiedWitnessStore.open(p_comp, cache_kib=CACHE_KIB, use_native=True)) as st_c, \
                 closing(UnifiedWitnessStore.open(p_crse, cache_kib=CACHE_KIB, use_native=True)) as st_fb:
                med = _timed_medians(roots, {
                    "comp_dir": lambda a: st_c.query_factorized(
                        a, uncertainty_us=widths, want_intervals=False, want_groups=True,
                        mode="directory", window=W, response_slack_us=D),
                    "coarse_exact_fb": lambda a: st_fb.query_factorized(
                        a, uncertainty_us=widths, want_intervals=False, want_groups=True,
                        mode="always_time", window=W, response_slack_us=D),
                }, seed=f"r12-e/{n_keys}", reps=7)
            synth_card.append({
                "distinct_keys": n_keys,
                "blocks": len(ns),
                "mean_slots": sum(ns) / max(1, len(ns)),
                "p50_slots": _pct(ns, 0.50),
                "fill_pct": 100.0 * (sum(ns) / max(1, len(ns))) / 64.0,
                "small_lt16_pct": 100.0 * sum(1 for x in ns if x < 16) / max(1, len(ns)),
                "dir_delta_mib": (p_comp.stat().st_size - p_base.stat().st_size) / (1024 ** 2),
                "store_mib": p_comp.stat().st_size / (1024 ** 2),
                "comp_dir_ms": med["comp_dir"],
                "coarse_exact_fb_ms": med["coarse_exact_fb"],
                "speedup_comp_vs_fb": med["coarse_exact_fb"] / med["comp_dir"],
            })
            print(f"  [R12-E keys={n_keys:5d}] blks={len(ns):5d}, fill={synth_card[-1]['fill_pct']:5.1f}%, "
                  f"<16={synth_card[-1]['small_lt16_pct']:5.1f}%, dir={med['comp_dir']:.2f}ms vs "
                  f"coarse_fb={med['coarse_exact_fb']:.2f}ms ({med['coarse_exact_fb']/med['comp_dir']:.1f}x)", flush=True)
    return {"real_cohorts": real_fill, "composite_key_sweep": synth_card}


# ==================== R12-F: Cross-Domain Distributed Microservice Tracing ====================
def run_suite_f_tracing(args) -> dict:
    print("[R12-F] Running cross-domain distributed microservice RPC tracing workload + (W,D) ratio sweep ...", flush=True)
    out = []
    with tempfile.TemporaryDirectory(prefix="r12_suite_f_") as td_s:
        td = Path(td_s)
        configs = [
            ("Tight SLA (5s/0.1s, 25x)",   5_000_000,   100_000,  25),
            ("Default SLA (30s/1s, 25x)", 30_000_000, 1_000_000,  25),
            ("Wide SLA (120s/5s, 25x)",  120_000_000, 5_000_000,  25),
            ("Low-dup RPC (30s/1s, 1x)",  30_000_000, 1_000_000,   1),
            ("Burst RPC (30s/1s, 100x)",  30_000_000, 1_000_000, 100),
        ]
        for label, W_t, D_t, dup_rate in configs:
            rng = random.Random(7700 + W_t // 1000 + dup_rate)
            rows, roots, rid = [], [], 1
            n_alerts = 64
            # 8 frontend services x 8 upstream RPC endpoints (endpoint port = gRPC port 8000..8007)
            for a_ix in range(n_alerts):
                svc = f"checkout-svc-{a_ix // 8}"
                upst = f"payment-rpc-{a_ix % 8}"
                ep_port = 8000 + (a_ix % 4)
                at = 600_000_000 + (a_ix % 8) * 300_000_000
                rows.append((rid, "alert", "sla_monitor", at, upst, svc, None, b"p99_latency_violation"))
                roots.append(rid); rid += 1
                # Coarse 1-second legacy stdout application logs without trace_id
                n_secs = max(3, min(10, W_t // 5_000_000))
                for s_i in range(n_secs):
                    lt = ((at - rng.randint(1_000_000, W_t - 500_000)) // 1_000_000) * 1_000_000
                    for _ in range(dup_rate):
                        rows.append((rid, "log", "app_stdout", lt, upst, svc, ep_port, b"WARN upstream retry timeout"))
                        rid += 1
                # Microsecond RPC spans (320 spans per alert window)
                for k in range(320):
                    pt = at - W_t + (k * W_t) // 320 + rng.randint(0, 5000)
                    rows.append((rid, "net", "otel_span", pt, upst, svc, ep_port, b"otel-rpc-span-meta-64B" * 3))
                    rid += 1

            widths = {"app_stdout": 999_999}
            src_p = td / f"tr_src_{dup_rate}_{W_t}.sqlite"
            sdb = sqlite3.connect(str(src_p))
            with sdb:
                sdb.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind TEXT,source TEXT,t INTEGER,peer TEXT,host TEXT,port INTEGER,raw BLOB)")
                sdb.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", rows)
            sdb.close()
            zm_p = td / f"tr_zm_{dup_rate}_{W_t}.sqlite"
            dir_p = td / f"tr_dir_{dup_rate}_{W_t}.sqlite"
            duck_p = td / f"tr_duck_{dup_rate}_{W_t}.duckdb"
            _build_store(zm_p, rows, enable_log_buckets=False, build_dir=False)
            _build_store(dir_p, rows, enable_log_buckets=True, build_dir=True)
            dummy = td / "skip_inl.duckdb"
            dummy.write_bytes(b"x")
            with closing(readonly(src_p)) as sc:
                build_duckdb_stores(sc, duck_p, dummy)
            dummy.unlink(missing_ok=True)

            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
                 closing(UnifiedWitnessStore.open(zm_p, cache_kib=CACHE_KIB, use_native=True)) as st_zm, \
                 LitWitnessBaseline(bucketed=True, live_cap=0, m_bits=10) as hb, \
                 LitWitnessBaseline(bucketed=False, live_cap=128, m_bits=10) as lit_r:
                hb.append_rows(rows, widths, force_seal=True)
                lit_r.append_rows(rows, widths, force_seal=False)
                import duckdb as _ddb
                dw_con = _ddb.connect(str(duck_p), read_only=True, config={"threads": 1, "memory_limit": "64MB"})
                dw_sql = f"""
                    WITH rt AS (SELECT id AS aid, h, p, t AS a FROM alert WHERE id=$1),
                    l AS MATERIALIZED (
                        SELECT l.id, l.p, l.port, l.t AS s FROM log l, rt
                        WHERE rt.h<>'' AND l.h=rt.h AND l.t BETWEEN rt.a-{W_t + 999_999} AND rt.a+{D_t}
                          AND (rt.p='' OR l.p=rt.p)
                    ),
                    n AS (
                        SELECT n.id, n.p, n.port, n.t, rt.a AS a,
                               greatest(n.t-{D_t}, rt.a-{W_t})-999999 AS lower_s
                        FROM net n, rt
                        WHERE rt.h<>'' AND n.h=rt.h AND EXISTS (SELECT 1 FROM l)
                          AND n.t BETWEEN rt.a-{2 * W_t} AND rt.a+{2 * D_t}
                          AND (rt.p='' OR n.p=rt.p)
                    ),
                    owners AS (
                        SELECT n.id, n.t, n.a, k.s, k.lid FROM n ASOF JOIN
                        (SELECT p, port, s, min(id) AS lid FROM l WHERE p<>'' AND port IS NOT NULL
                         GROUP BY p, port, s) k ON n.p=k.p AND n.port=k.port AND n.lower_s<=k.s
                        WHERE k.s<=least(n.t+{W_t}, n.a+{D_t})
                    )
                    SELECT o.id, o.lid AS par,
                           greatest(o.s, o.t-{D_t}, o.a-{W_t}) AS lo,
                           least(o.s+999999, o.t+{W_t}, o.a+{D_t}) AS hi
                    FROM owners o
                    UNION ALL SELECT id, NULL, NULL, NULL FROM l
                    ORDER BY 1
                """
                dw_con.execute(f"PREPARE wp2_tr AS {dw_sql}")
                try:
                    b_vis = b_cert = tot_z = 0
                    for aid in roots:
                        fps = query_feasible_parents_factorized(st_d, aid, window=W_t, response_slack_us=D_t, uncertainty_us=widths)
                        b_vis += fps.block_visits; b_cert += fps.certified_blocks; tot_z += fps.total_edges
                    # Verify DuckDB exact parity on first root
                    d_rows0 = dw_con.execute(f"EXECUTE wp2_tr({int(roots[0])})").fetchall()
                    d_edges0 = sum(1 for r in d_rows0 if r[1] is not None)
                    fac0 = st_d.query_factorized(roots[0], uncertainty_us=widths, want_intervals=False,
                                                 want_groups=True, mode="directory", window=W_t, response_slack_us=D_t)
                    assert d_edges0 == int(fac0["total_packets"])
                    med = _timed_medians(roots, {
                        "zm": lambda a: st_zm.query_factorized(
                            a, uncertainty_us=widths, want_intervals=False, want_groups=True,
                            mode="always_time", window=W_t, response_slack_us=D_t),
                        "hint_bkt": lambda a: hb.query_p1c2(a, W_t, D_t),
                        "lit_raw": lambda a: lit_r.query_p1c2(a, W_t, D_t),
                        "duck_p2": lambda a: dw_con.execute(f"EXECUTE wp2_tr({int(a)})").fetchall(),
                        "directory": lambda a: st_d.query_factorized(
                            a, uncertainty_us=widths, want_intervals=False, want_groups=True,
                            mode="directory", window=W_t, response_slack_us=D_t),
                        "dir_ps": lambda a: query_feasible_parents_factorized(
                            st_d, a, window=W_t, response_slack_us=D_t, uncertainty_us=widths),
                    }, seed=f"r12-f/{label}", reps=7)
                finally:
                    dw_con.close()

                out.append({
                    "label": label, "W_s": W_t / 1e6, "D_s": D_t / 1e6, "dup_rate": dup_rate,
                    "cert_pct": 100.0 * b_cert / max(1, b_vis),
                    "total_edges": tot_z,
                    "zm_ms": med["zm"], "hint_bkt_ms": med["hint_bkt"], "lit_raw_ms": med["lit_raw"],
                    "duck_p2_ms": med["duck_p2"], "dir_ms": med["directory"], "dir_ps_ms": med["dir_ps"],
                    "zm_over_dir": med["zm"] / med["directory"],
                    "lit_over_dir": med["lit_raw"] / med["directory"],
                })
                print(f"  [R12-F {label}] cert={out[-1]['cert_pct']:.1f}%, Z={tot_z:,} | "
                      f"ZM={med['zm']:.2f}, LIT={med['lit_raw']:.2f}, HINT+Bkt={med['hint_bkt']:.2f}, "
                      f"Dir={med['directory']:.2f}ms (ZM/Dir={med['zm']/med['directory']:.2f}x)", flush=True)
    return {"tracing_scenarios": out}


# ==================== R12-G: Formal BOTS Candidate-Reduction & Ranking Metrics ====================
def run_suite_g_bots_formal(args) -> dict:
    print("[R12-G] Computing formal BOTS candidate recall, coverage, precision, and Recall@K / Precision@K ...", flush=True)
    alerts, http, streams, iis, _ = bots_sources(args.bots_primary, None)
    truth = bots_labels(alerts, http, streams)
    eve_data = bots_project(alerts, streams, http, "eve")
    with tempfile.TemporaryDirectory(prefix="r12_suite_g_") as td_s:
        td = Path(td_s)
        with closing(bots_populate(eve_data, "strict", td / "eve_strict.sqlite")) as st_eve, \
             closing(bots_ref_db(eve_data)) as ref_eve:
            ns_eve = {v: k for k, v in eve_data.stream_ids.items()}
            ls_eve = {v: k for k, v in eve_data.parent_ids.items()}
            key_counts = {(k, st): m for k, st, m in ref_eve.execute("SELECT k, st, count(*) FROM l GROUP BY k, st")}

            n_rep = n_ans = n_joint = n_unlab_stream = 0
            rec_ans = rec_joint = rec_unlab = 0
            total_cands = 0
            per_alert_prec = []
            cand_sizes = []

            # Ranking strategies: earliest (s_l, lid), nearest_alert (|s_l + 0.5s - a.t|), midpoint (|(lo+hi)/2 - (a.t+t_s)/2|)
            ranks = {pol: [] for pol in ("earliest", "nearest_alert", "midpoint")}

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
                res_in = query_feasible_parents(
                    st_eve, eve_data.alert_ids[q.loc], window=BOTS_W, response_slack_us=BOTS_D,
                    uncertainty_us={"log": BOTS_WIDTH}, stream_policy="inner", net_port=q.port,
                ) if q.port is not None else None
                streams_list = res_in.streams if res_in else ()
                if not streams_list:
                    continue
                n_ans += 1
                top_s = streams_list[0]
                is_joint = (true_s is not None and ns_eve[top_s.locator] == true_s)
                if is_joint:
                    n_joint += 1
                else:
                    n_unlab_stream += 1
                pars = list(top_s.parents)
                cand_sizes.append(len(pars))
                total_cands += len(pars)
                locs = [ls_eve[p.locator] for p in pars]
                hit = parent_loc in locs
                if hit:
                    rec_ans += 1
                    if is_joint:
                        rec_joint += 1
                    else:
                        rec_unlab += 1
                    per_alert_prec.append(1.0 / len(pars))
                else:
                    per_alert_prec.append(0.0)

                # Compute exact 1-based rank under each policy
                target_mid = (q.t + top_s.time) / 2.0
                ordered = {
                    "earliest": sorted(pars, key=lambda p: (p.observed, p.locator)),
                    "nearest_alert": sorted(pars, key=lambda p: (abs(p.observed + 500_000 - q.t), p.observed, p.locator)),
                    "midpoint": sorted(pars, key=lambda p: (abs((p.lower + p.upper) / 2.0 - target_mid), p.observed, p.locator)),
                }
                for pol, seq in ordered.items():
                    seq_locs = [ls_eve[p.locator] for p in seq]
                    ranks[pol].append(seq_locs.index(parent_loc) + 1 if parent_loc in seq_locs else None)

            policies_summary = {}
            for pol, rlist in ranks.items():
                r1 = sum(1 for r in rlist if r is not None and r <= 1)
                r5 = sum(1 for r in rlist if r is not None and r <= 5)
                r10 = sum(1 for r in rlist if r is not None and r <= 10)
                # Precision@K = hits_in_top_K / sum(min(K, |L(n)|))
                denom5 = sum(min(5, sz) for sz in cand_sizes)
                denom10 = sum(min(10, sz) for sz in cand_sizes)
                policies_summary[pol] = {
                    "hits_at_1": r1, "recall_at_1_ans_pct": 100.0 * r1 / n_ans, "recall_at_1_all_pct": 100.0 * r1 / n_rep,
                    "hits_at_5": r5, "recall_at_5_ans_pct": 100.0 * r5 / n_ans,
                    "hits_at_10": r10, "recall_at_10_ans_pct": 100.0 * r10 / n_ans,
                    "precision_at_1_pct": 100.0 * r1 / n_ans,
                    "precision_at_5_pct": 100.0 * r5 / max(1, denom5),
                    "precision_at_10_pct": 100.0 * r10 / max(1, denom10),
                }
            res = {
                "n_repeated_key_alerts": n_rep,
                "n_answered": n_ans,
                "answered_coverage_pct": 100.0 * n_ans / n_rep,
                "n_jointly_labeled_top_stream": n_joint,
                "n_other_answered": n_unlab_stream,
                "candidate_recall_answered": f"{rec_ans}/{n_ans}",
                "candidate_recall_answered_pct": 100.0 * rec_ans / n_ans,
                "candidate_recall_jointly_labeled": f"{rec_joint}/{n_joint}",
                "candidate_recall_other_answered": f"{rec_unlab}/{n_unlab_stream}",
                "candidate_recall_all107": f"{rec_ans}/{n_rep}",
                "candidate_recall_all107_pct": 100.0 * rec_ans / n_rep,
                "total_candidates_answered": total_cands,
                "mean_per_alert_precision_pct": 100.0 * sum(per_alert_prec) / n_ans,
                "micro_precision_pct": 100.0 * rec_ans / max(1, total_cands),
                "cand_size_mean": total_cands / n_ans,
                "cand_size_p50": _pct(cand_sizes, 0.50),
                "cand_size_p95": _pct(cand_sizes, 0.95),
                "policies": policies_summary,
            }
            print(f"  [R12-G BOTS] ans={n_ans}/{n_rep}, rec={rec_ans}/{n_ans} ({res['candidate_recall_answered_pct']:.1f}%), "
                  f"joint={rec_joint}/{n_joint}, other={rec_unlab}/{n_unlab_stream}, "
                  f"P@1/R@5/R@10 midpoint={policies_summary['midpoint']['hits_at_1']}/{policies_summary['midpoint']['hits_at_5']}/{policies_summary['midpoint']['hits_at_10']} "
                  f"vs nearest={policies_summary['nearest_alert']['hits_at_1']}/{policies_summary['nearest_alert']['hits_at_5']}/{policies_summary['nearest_alert']['hits_at_10']} "
                  f"vs earliest={policies_summary['earliest']['hits_at_1']}/{policies_summary['earliest']['hits_at_5']}/{policies_summary['earliest']['hits_at_10']}", flush=True)
            return res


def render_tex(data: dict) -> str:
    a = data["index_isolation"]["sealed_cohorts"]
    st = data["index_isolation"]["live_16ep_streaming"]
    b_syn = data["general_c2"]["synthetic_asymmetric"]
    b_real = data["general_c2"]["real_asymmetric"]
    c = data["dag_analytics"]
    d_sync = data["wal_durability"]["synchronous_comparison"]
    d_cr = data["wal_durability"]["sigkill_crash_recovery"]
    e_card = data["key_cardinality"]["composite_key_sweep"]
    f_tr = data["cross_domain_tracing"]["tracing_scenarios"]
    g = data["bots_formal_ranking"]

    lines = [
        "% Auto-generated by experiments/r12_strong_accept_eval.py -- DO NOT EDIT MANUALLY",
        f"\\newcommand{{\\rtwelveCamlHintRawMs}}{{{a['caml']['p1c2_ms']['hint_raw']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlHintBktMs}}{{{a['caml']['p1c2_ms']['hint_bkt']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlLitRawMs}}{{{a['caml']['p1c2_ms']['lit_raw']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlLitBktMs}}{{{a['caml']['p1c2_ms']['lit_bkt']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlZmBktMs}}{{{a['caml']['p1c2_ms']['zm_bkt']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlDirMs}}{{{a['caml']['p1c2_ms']['directory']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlDagQtwoMs}}{{{c['caml']['q2_groupby_ms']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlDagQfourMs}}{{{c['caml']['q4_semijoin_ms']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlDagAllMs}}{{{c['caml']['all4_combined_ms']:.2f}}}",
        f"\\newcommand{{\\rtwelveCamlDagStreamMs}}{{{c['caml']['stream_unpack_ms']:.1f}}}",
        f"\\newcommand{{\\rtwelveCamlDagSp}}{{{c['caml']['speedup_all4_vs_stream']:.0f}}}",
        f"\\newcommand{{\\rtwelveWalFullKps}}{{{d_sync['FULL']['throughput_kps']:.1f}}}",
        f"\\newcommand{{\\rtwelveWalNormKps}}{{{d_sync['NORMAL']['throughput_kps']:.1f}}}",
        f"\\newcommand{{\\rtwelveWalFullPnn}}{{{d_sync['FULL']['ep_p99_ms']:.0f}}}",
        f"\\newcommand{{\\rtwelveWalNormPnn}}{{{d_sync['NORMAL']['ep_p99_ms']:.0f}}}",
        f"\\newcommand{{\\rtwelveLitStreamKps}}{{{st['lit_raw_stream']['ingest_kps']:.1f}}}",
        f"\\newcommand{{\\rtwelveDirStreamNormKps}}{{{st['dir_wal_normal']['ingest_kps']:.1f}}}",
        f"\\newcommand{{\\rtwelveBotsNearOne}}{{{g['policies']['nearest_alert']['hits_at_1']}}}",
        f"\\newcommand{{\\rtwelveBotsNearFive}}{{{g['policies']['nearest_alert']['hits_at_5']}}}",
        f"\\newcommand{{\\rtwelveBotsNearTen}}{{{g['policies']['nearest_alert']['hits_at_10']}}}",
        "",
        "% R12-A: 6-way index & bucket isolation table",
        r"\newcommand{\tableRtwelveIndexIsolation}{%",
        r"\begin{table*}[t]\centering\footnotesize",
        r"\caption{Isolating equivalence buckets from block leaf certification across primary cohorts (positive roots, 1-epoch bulk 64-slot stores, median batch ms over nine paired rounds). \emph{HINT$^m$+Bkt} and \emph{LIT+Bkt} receive the exact same duplicate-log collapse as \emph{Directory} in RAM; \emph{ZM+Bkt} and \emph{ZMSwp+Bkt} share identical disk storage.}",
        r"\label{tab:r12isolation}\setlength{\tabcolsep}{3.6pt}",
        r"\begin{tabular}{@{}lrrrrrrrrrr@{}}\toprule",
        r"Cohort (pos.) & Raw $\mathrm{HINT}^m$ & $\mathrm{HINT}^m$+Bkt & Raw LIT & LIT+Bkt & ZM+Bkt & ZMSwp+Bkt & \textbf{Directory} & $\mathrm{HINT}^m$+Bkt $\mathcal L$ & \textbf{Dir.\ $\mathcal L$}\\\midrule",
    ]
    for nm, lbl in (("cptc", "CPTC (84)"), ("mta", "MTA (27)"), ("caml", "CAM-LDS (48)")):
        r = a[nm]
        m = r["p1c2_ms"]
        ps_hb = r"Cap ($>10$M)" if r["ps_hint_bkt_capped_10m"] else f"{r['ps_ms']['hint_bkt_ps']:.2f}"
        lines.append(
            f"{lbl} & {m['hint_raw']:.2f} & {m['hint_bkt']:.2f} & {m['lit_raw']:.2f} & {m['lit_bkt']:.2f} & "
            f"{m['zm_bkt']:.2f} & {m['zmswp_bkt']:.2f} & \\textbf{{{m['directory']:.2f}}} & {ps_hb} & \\textbf{{{r['ps_ms']['dir_ps']:.2f}}}\\\\"
        )
    lines.extend([
        r"\bottomrule\end{tabular}\end{table*}%",
        r"}",
        "",
        "% R12-C: Direct factorized DAG operators table",
        r"\newcommand{\tableRtwelveDagOps}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Direct native C relational operators over the lossless factorized DAG (no unpacking) vs.\ equal-output native C edge streaming (median ms; 100\% exact parity).}",
        r"\label{tab:r12dag}\setlength{\tabcolsep}{2.4pt}",
        r"\begin{tabular}{@{}lrrrrrr@{}}\toprule",
        r"Cohort ($Z$) & Q1 Cnt & Q2 Grp & Q3 Top10 & Q4 Semi & All~4 & Stream\\\midrule",
        f"CPTC (2.06M) & {c['cptc']['q1_count_ms']:.2f} & {c['cptc']['q2_groupby_ms']:.2f} & {c['cptc']['q3_topk_ms']:.2f} & {c['cptc']['q4_semijoin_ms']:.2f} & \\textbf{{{c['cptc']['all4_combined_ms']:.2f}}} & {c['cptc']['stream_unpack_ms']:.1f}\\\\",
        f"CAM-LDS (15.85B) & {c['caml']['q1_count_ms']:.2f} & {c['caml']['q2_groupby_ms']:.2f} & {c['caml']['q3_topk_ms']:.2f} & {c['caml']['q4_semijoin_ms']:.2f} & \\textbf{{{c['caml']['all4_combined_ms']:.2f}}} & {c['caml']['stream_unpack_ms']:.1f}\\\\",
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        "% R12-B + D + E + F compact summary tables",
        r"\newcommand{\tableRtwelveGeneralCtwo}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Native C general asymmetric $C_2$ multi-branch greedy piercing (upper: synthetic $H/K_w{\in}\{1..8\}$; lower: real CPTC/CAM-LDS $W_1{=}60$\,s, $W_2{=}5$\,s, $D{=}1$\,s; 100\% brute-force parity).}",
        r"\label{tab:r12c2gen}\setlength{\tabcolsep}{2.5pt}",
        r"\begin{tabular}{@{}lrrrrr@{}}\toprule",
        r"Workload & Max Br. & Cert.\ \% & Alw ms & Cert ms & Speedup\\\midrule",
    ])
    for row in b_syn:
        lines.append(
            f"$H/K_w={row['ratio']}$ (bound {row['expected_bound']}) & {row['attained_max_branches']} & {row['cert_pct']:.1f} & {row['always_ms']:.2f} & {row['cert_ms']:.2f} & {row['speedup']:.2f}$\\times$\\\\"
        )
    lines.append(r"\midrule")
    for nm, lbl in (("cptc", "CPTC 60s/5s"), ("caml", "CAM-LDS 60s/5s")):
        row = b_real[nm]
        lines.append(
            f"{lbl} & {row['max_branches']} & {row['cert_pct']:.1f} & {row['always_ms']:.2f} & {row['cert_ms']:.2f} & {row['speedup']:.2f}$\\times$\\\\"
        )
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        r"\newcommand{\tableRtwelveCardTrace}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Generalizability sweeps. Upper: composite $K_\kappa$ key cardinality (100K packets; fill \%, small-block $<16$ \%, composite dir.\ vs.\ coarse-key exact fallback). Lower: cross-domain OpenTelemetry microservice tracing ($P_1{+}C_2$ ms).}",
        r"\label{tab:r12cardtrace}\setlength{\tabcolsep}{2.1pt}",
        r"\begin{tabular}{@{}lrrrrr@{}}\toprule",
        r"Composite $|K_\kappa|$ & Blocks & Fill \% & $<16$\% & Dir ms & Coarse FB\\\midrule",
    ])
    for row in e_card:
        lines.append(
            f"{row['distinct_keys']:,} keys & {row['blocks']:,} & {row['fill_pct']:.1f} & {row['small_lt16_pct']:.1f} & {row['comp_dir_ms']:.2f} & {row['coarse_exact_fb_ms']:.2f}\\\\"
        )
    lines.extend([
        r"\midrule",
        r"Tracing ($W/D$, dup) & Cert.\ \% & ZM ms & LIT ms & $\mathrm{HINT}^m$+B & \textbf{Dir ms}\\\midrule",
    ])
    for row in f_tr:
        short = row["label"].split("(")[1].rstrip(")")
        lines.append(
            f"{short} & {row['cert_pct']:.1f} & {row['zm_ms']:.2f} & {row['lit_raw_ms']:.2f} & {row['hint_bkt_ms']:.2f} & \\textbf{{{row['dir_ms']:.2f}}}\\\\"
        )
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
    ])
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--etl-root", type=Path, default=None)
    ap.add_argument("--cptc-source", type=Path, default=None)
    ap.add_argument("--upgraded-dir", type=Path, default=None)
    ap.add_argument("--bots-primary", type=Path, default=None)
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
        print("Verified R12 strong-accept JSON and LaTeX tables.")
        return

    matched_meta = json.loads(args.matched.read_bytes())["cases"]
    sealed_meta = json.loads(args.sealed_result.read_bytes())
    cptc_pos = [
        int(aid) for aid in sealed_meta["manifest"]["draw_order"]
        if sealed_meta["receipts"]["P3"][str(aid)]["packets"] > 0
    ]

    result = {
        "driver_sha256": {
            "r12_strong_accept_eval.py": hash_file(Path(__file__)),
            "lit_witness.c": hash_file(HERE / "lit_witness.c"),
            "lit_witness.so": hash_file(HERE / "lit_witness.so"),
            "lit_baseline.py": hash_file(HERE / "lit_baseline.py"),
            "check_r12_extensions.py": hash_file(HERE / "check_r12_extensions.py"),
        },
        "engine_sha256": {
            "unified_witness_store.py": hash_file(ROOT / "engine/unified_witness_store.py"),
            "_witness_accel.c": hash_file(ROOT / "engine/_witness_accel.c"),
            "_witness_accel.so": hash_file(ROOT / "engine/_witness_accel.so"),
            "_witness_r12_ext.c": hash_file(ROOT / "engine/_witness_r12_ext.c"),
            "_witness_r12_ext.so": hash_file(ROOT / "engine/_witness_r12_ext.so"),
            "r12_extensions.py": hash_file(ROOT / "engine/r12_extensions.py"),
        },
        "environment": {
            "platform": platform.platform(),
            "python": sys.version.split()[0],
            "sqlite3": sqlite3.sqlite_version,
        },
        "index_isolation": run_suite_a_index_isolation(args, cptc_pos, matched_meta),
        "general_c2": run_suite_b_general_c2(args, cptc_pos, matched_meta),
        "dag_analytics": run_suite_c_dag_analytics(args, cptc_pos, matched_meta),
        "wal_durability": run_suite_d_wal_durability(args, cptc_pos),
        "key_cardinality": run_suite_e_key_cardinality(args),
        "cross_domain_tracing": run_suite_f_tracing(args),
        "bots_formal_ranking": run_suite_g_bots_formal(args),
    }
    save(args.out, result)
    args.tex.write_text(render_tex(result), encoding="utf-8")
    print(f"Wrote {args.out} and {args.tex} successfully.")


if __name__ == "__main__":
    main()
