"""R8 Comprehensive Component Attribution Suite:
  A. C4 Three-Strategy Evaluation (Packet-Scan vs. Block-Scan vs. Two-Probe+Directory, plus P < Q)
  B. 10-Tier Stepwise System Read, Write, Compression & Forensic-Receipt Cost Ablation
  C. Physical Parameter Sensitivity (Block capacity 16..256 slots; Subchunk size 1..64 slots)
  D. 15.85B-Edge Factorized Output Space, Per-Parent Degree Aggregation, Streaming Unpack & Materialization Crossover

Supports `--check` mode for deterministic clean-room paper verification in `verify.py`.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import gc
import hashlib
import json
import math
from pathlib import Path
import sqlite3
from statistics import median
import sys
import tempfile
import time

from cptc_transfer import D, W, WIDTH, hash_file
from matched_plans import CASES, readonly, receipt
from r5_measure import CACHE_KIB, save, schedule
from r5_sql_native import SQLiteDigestPlan

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "engine"))
from feasible_parents import query_feasible_parents, query_feasible_parents_factorized
from sealed_reader import SealedFile, create_seal
from unified_witness_store import UnifiedWitnessStore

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


def _percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _file_bytes(path: Path) -> int:
    total = 0
    for suf in ("", "-wal"):
        p = Path(str(path) + suf)
        if p.is_file():
            total += p.stat().st_size
    return total


def _timed_batch_medians(roots: list[int], plans: dict, seed, reps: int = REPS) -> dict[str, float]:
    """Run 1 warmup + `reps` paired randomized rounds (`schedule` yields `1 + reps` rounds) and return median batch ms."""
    sched = schedule(roots, list(plans.keys()), reps, str(seed))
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
                    dt = time.perf_counter_ns() - t0
                    cur[name] += dt
            if r_ix > 0:
                for name in plans:
                    batch_ns[name].append(cur[name])
    finally:
        if gc_was:
            gc.enable()
    return {name: median(vals) / 1e6 for name, vals in batch_ns.items()}


def run_suite_a_c4(args, cptc_roots: list[int], matched_meta: dict) -> dict:
    print("[R8 Suite A] Running 3-strategy C4 causal evaluation across 7 cohorts ...", flush=True)
    out_cases = {}
    for ix, case in enumerate(ALL_CASES):
        if case == "cptc":
            upg_path = args.copy_dir / "cptc.sqlite"
            widths = dict(WIDTH)
            roots = list(cptc_roots)
        else:
            upg_path = args.copy_dir / f"{case}.sqlite"
            widths = dict(matched_meta[case]["uncertainty_us_by_source"])
            roots = [int(r) for r in matched_meta[case]["roots"]]

        with closing(UnifiedWitnessStore.open(upg_path, cache_kib=CACHE_KIB, use_native=True)) as st:
            assert st.native_enabled
            pos_roots = []
            for aid in roots:
                _, edges, *_ = st.query(
                    aid, uncertainty_us=widths, clock="possible",
                    want_intervals=False, want_raw=False, mode="directory",
                    window=W, response_slack_us=D,
                )
                if edges:
                    pos_roots.append(aid)

            # 1. Verify exact parity & collect deterministic block/timestamp/byte counters across all 4 modes
            counters = {
                m: {"weak": 0, "strong": 0, "cand_blk": 0, "vis_blk": 0,
                    "cert_blk": 0, "dec_blk": 0, "dec_ts": 0, "meta_bytes": 0, "log_units": 0}
                for m in ("packet_scan", "block_scan", "two_probe_dir", "two_probe_maxb")
            }
            for aid in pos_roots:
                r_pkt = st.query_c4_skew(
                    aid, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=D, want_triples=False,
                    compute_max_budget=False, c4_mode="packet_scan", use_buckets=False,
                )
                r_blk = st.query_c4_skew(
                    aid, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=D, want_triples=False,
                    compute_max_budget=False, c4_mode="block_scan", use_buckets=True,
                )
                r_dir = st.query_c4_skew(
                    aid, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=D, want_triples=False,
                    compute_max_budget=False, c4_mode="two_probe_dir", use_buckets=True,
                )
                r_maxb = st.query_c4_skew(
                    aid, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=D, want_triples=False,
                    compute_max_budget=True, c4_mode="two_probe_dir", use_buckets=True,
                )
                assert (r_pkt["weak_survives"], r_pkt["strong_survives"]) == (r_blk["weak_survives"], r_blk["strong_survives"])
                assert (r_pkt["weak_survives"], r_pkt["strong_survives"]) == (r_dir["weak_survives"], r_dir["strong_survives"])
                assert (r_pkt["weak_survives"], r_pkt["strong_survives"]) == (r_maxb["weak_survives"], r_maxb["strong_survives"])

                for m_key, r_obj in (("packet_scan", r_pkt), ("block_scan", r_blk),
                                     ("two_probe_dir", r_dir), ("two_probe_maxb", r_maxb)):
                    c = counters[m_key]
                    c["weak"] += int(r_obj["weak_survives"])
                    c["strong"] += int(r_obj["strong_survives"])
                    c["cand_blk"] += r_obj["candidate_blocks"]
                    c["vis_blk"] += r_obj["visited_blocks"]
                    c["cert_blk"] += r_obj["certified_blocks"]
                    c["dec_blk"] += r_obj["two_probe_blocks_decoded"]
                    c["dec_ts"] += r_obj["decoded_timestamps"]
                    c["meta_bytes"] += r_obj["metadata_bytes"]
                    c["log_units"] += r_obj["log_units"]

                # Asymmetric P < Q check (W1=30s, D1=5s, W2=10s, D2=1s -> Q - P = 24s > 0)
                r_pq_pkt = st.query_c4_skew(
                    aid, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=5_000_000, net_window=10_000_000, net_slack_us=D,
                    want_triples=False, compute_max_budget=False, c4_mode="packet_scan", use_buckets=True,
                )
                r_pq_dir = st.query_c4_skew(
                    aid, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=5_000_000, net_window=10_000_000, net_slack_us=D,
                    want_triples=False, compute_max_budget=False, c4_mode="two_probe_dir", use_buckets=True,
                )
                assert (r_pq_pkt["weak_survives"], r_pq_pkt["strong_survives"]) == (
                    r_pq_dir["weak_survives"], r_pq_dir["strong_survives"]
                )

            # 2. Paired 9-round timing across the 4 C4 execution strategies
            plans_c4 = {
                "packet_scan": lambda a: st.query_c4_skew(
                    a, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=D, want_triples=False,
                    compute_max_budget=False, c4_mode="packet_scan", use_buckets=False,
                ),
                "block_scan": lambda a: st.query_c4_skew(
                    a, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=D, want_triples=False,
                    compute_max_budget=False, c4_mode="block_scan", use_buckets=True,
                ),
                "two_probe_dir": lambda a: st.query_c4_skew(
                    a, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=D, want_triples=False,
                    compute_max_budget=False, c4_mode="two_probe_dir", use_buckets=True,
                ),
                "two_probe_maxb": lambda a: st.query_c4_skew(
                    a, skew_budget_us=500_000.0, uncertainty_us=widths,
                    window=W, response_slack_us=D, want_triples=False,
                    compute_max_budget=True, c4_mode="two_probe_dir", use_buckets=True,
                ),
            }
            med_ms = _timed_batch_medians(pos_roots, plans_c4, seed=20261210 + ix)
            cand_b = counters["two_probe_dir"]["cand_blk"]
            dec_b = counters["two_probe_dir"]["dec_blk"]
            out_cases[case] = {
                "n_positive": len(pos_roots),
                "strong_surviving": counters["two_probe_dir"]["strong"],
                "weak_surviving": counters["two_probe_dir"]["weak"],
                "candidate_blocks": cand_b,
                "two_probe_decoded_blocks": dec_b,
                "skip_pct": 100.0 * (1.0 - dec_b / cand_b) if cand_b else 100.0,
                "packet_scan_decoded_ts": counters["packet_scan"]["dec_ts"],
                "two_probe_decoded_ts": counters["two_probe_dir"]["dec_ts"],
                "packet_scan_meta_bytes": counters["packet_scan"]["meta_bytes"],
                "block_scan_meta_bytes": counters["block_scan"]["meta_bytes"],
                "two_probe_meta_bytes": counters["two_probe_dir"]["meta_bytes"],
                "raw_log_units": counters["packet_scan"]["log_units"],
                "bucket_log_units": counters["two_probe_dir"]["log_units"],
                "median_ms": med_ms,
                "speedup_vs_packet_scan": med_ms["packet_scan"] / med_ms["two_probe_dir"],
                "speedup_vs_block_scan": med_ms["block_scan"] / med_ms["two_probe_dir"],
            }
            print(f"  [{case}] C4 Two-Probe+Dir={med_ms['two_probe_dir']:.2f}ms "
                  f"(vs Packet-Scan {med_ms['packet_scan']:.2f}ms = {out_cases[case]['speedup_vs_packet_scan']:.2f}x, "
                  f"vs Block-Scan {med_ms['block_scan']:.2f}ms = {out_cases[case]['speedup_vs_block_scan']:.2f}x, "
                  f"MaxBudget={med_ms['two_probe_maxb']:.2f}ms)", flush=True)
    return out_cases


def run_suite_b_ablation(args, cptc_roots: list[int], matched_meta: dict) -> dict:
    print("[R8 Suite B] Running 10-tier read/write/compression ablation & forensic receipt breakdown ...", flush=True)
    with closing(readonly(args.cptc_source)) as sdb:
        all_rows = sdb.execute(
            "SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id"
        ).fetchall()
    n_rows = len(all_rows)
    raw_payload_bytes = sum(len(r[7]) for r in all_rows)
    n_ep = 16
    bsz = math.ceil(n_rows / n_ep)
    batches = [all_rows[i:i + bsz] for i in range(0, n_rows, bsz)]
    widths = dict(WIDTH)

    with tempfile.TemporaryDirectory(dir=args.copy_dir) as tmpd:
        td = Path(tmpd)

        # 1. Write-path comparison: Raw SQLite vs. 4-Index SQLite B-tree vs. Witness Store variants
        def bench_raw_sqlite_write(with_indexes: bool) -> dict:
            p = td / ("btree_idx.sqlite" if with_indexes else "raw_unindexed.sqlite")
            db = sqlite3.connect(str(p))
            db.execute("PRAGMA page_size=4096")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute(f"PRAGMA cache_size=-{CACHE_KIB}")
            with db:
                db.executescript("""
                    CREATE TABLE alarm(id INTEGER PRIMARY KEY,t INTEGER,h TEXT,p TEXT);
                    CREATE TABLE log(id INTEGER PRIMARY KEY,t INTEGER,h TEXT,p TEXT,port INTEGER,d INTEGER);
                    CREATE TABLE net(id INTEGER PRIMARY KEY,t INTEGER,h TEXT,p TEXT,port INTEGER);
                    CREATE TABLE payload(id INTEGER PRIMARY KEY,raw BLOB NOT NULL);
                """)
                if with_indexes:
                    db.executescript("""
                        CREATE INDEX log_hp_time ON log(h,p,t,id,d,port);
                        CREATE INDEX log_h_time ON log(h,t,id,p,d,port);
                        CREATE INDEX net_hp_time ON net(h,p,t,id,port);
                        CREATE INDEX net_hpp_time ON net(h,p,port,t,id);
                    """)
            ep_ms = []
            t_all0 = time.perf_counter_ns()
            for batch in batches:
                a_b, l_b, n_b, p_b = [], [], [], []
                for rid, kind, src, t, peer, host, port, raw in batch:
                    p_b.append((rid, raw))
                    h_s = host or ""
                    p_s = peer or ""
                    if kind == "alert":
                        a_b.append((rid, t, h_s, p_s))
                    elif kind == "log":
                        l_b.append((rid, t, h_s, p_s, port, widths[src]))
                    else:
                        n_b.append((rid, t, h_s, p_s, port))
                t0 = time.perf_counter_ns()
                db.execute("BEGIN IMMEDIATE")
                db.executemany("INSERT INTO alarm VALUES(?,?,?,?)", a_b)
                db.executemany("INSERT INTO log VALUES(?,?,?,?,?,?)", l_b)
                db.executemany("INSERT INTO net VALUES(?,?,?,?,?)", n_b)
                db.executemany("INSERT INTO payload VALUES(?,?)", p_b)
                db.commit()
                ep_ms.append((time.perf_counter_ns() - t0) / 1e6)
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            tot_s = (time.perf_counter_ns() - t_all0) / 1e9
            db.close()
            ep_sorted = sorted(ep_ms)
            disk_b = _file_bytes(p)
            return {
                "path": p,
                "total_s": tot_s,
                "records_per_s": n_rows / tot_s,
                "raw_mib_per_s": (raw_payload_bytes / (1024 ** 2)) / tot_s,
                "epoch_p50_ms": _percentile(ep_sorted, 0.50),
                "epoch_p95_ms": _percentile(ep_sorted, 0.95),
                "disk_mib": disk_b / (1024 ** 2),
                "write_amp_vs_raw_payload": disk_b / raw_payload_bytes,
            }

        w_raw = bench_raw_sqlite_write(with_indexes=False)
        w_bt = bench_raw_sqlite_write(with_indexes=True)

        def build_witness_variant(label: str, *, sub_group: int, buckets: bool, zstd: bool, directory: bool) -> dict:
            p = td / f"{label}.sqlite"
            st = UnifiedWitnessStore.create(
                p, sub_group=sub_group, enable_log_buckets=buckets, enable_text_compression=zstd,
                cache_kib=CACHE_KIB,
            )
            # Install empty blocks_directory schema upfront when `directory=True` so all 16 epochs maintain it online!
            if directory:
                st.build_directory_summaries()
            ep_ms = []
            t_dict_ms = 0.0
            t_all0 = time.perf_counter_ns()
            for ix, batch in enumerate(batches):
                had_dict = len(st._zdicts)
                t0 = time.perf_counter_ns()
                st.append(f"{label}-{ix}", batch)
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                if zstd and had_dict == 0 and len(st._zdicts) > 0:
                    t_dict_ms = dt_ms
                ep_ms.append(dt_ms)
            st.checkpoint_truncate()
            tot_s = (time.perf_counter_ns() - t_all0) / 1e9
            dict_bytes = sum(len(v) for v in st._zdicts.values())
            st.close()
            ep_sorted = sorted(ep_ms)
            disk_b = _file_bytes(p)
            return {
                "path": p,
                "total_s": tot_s,
                "records_per_s": n_rows / tot_s,
                "raw_mib_per_s": (raw_payload_bytes / (1024 ** 2)) / tot_s,
                "epoch_p50_ms": _percentile(ep_sorted, 0.50),
                "epoch_p95_ms": _percentile(ep_sorted, 0.95),
                "first_epoch_with_dict_train_ms": t_dict_ms,
                "dict_ram_bytes": dict_bytes,
                "disk_mib": disk_b / (1024 ** 2),
                "write_amp_vs_raw_payload": disk_b / raw_payload_bytes,
            }

        v_base = build_witness_variant("v_base_16s_raw", sub_group=16, buckets=False, zstd=False, directory=False)
        v_dir_16s = build_witness_variant("v_dir_16s_raw", sub_group=16, buckets=False, zstd=False, directory=True)
        v_bkt_16s = build_witness_variant("v_bkt_16s_raw", sub_group=16, buckets=True, zstd=False, directory=True)
        v_bkt_4s = build_witness_variant("v_bkt_4s_raw", sub_group=4, buckets=True, zstd=False, directory=True)
        v_full = build_witness_variant("v_full_4s_zstd", sub_group=4, buckets=True, zstd=True, directory=True)

        # Partition CPTC 512 roots into positive (84) and empty (428) + small positive (1..63 pkts)
        with closing(UnifiedWitnessStore.open(v_full["path"], cache_kib=CACHE_KIB, use_native=True)) as st_chk:
            pos_roots, empty_roots, small_pos = [], [], []
            ref_p3 = {}
            for aid in cptc_roots:
                ans = st_chk.query(aid, uncertainty_us=widths, clock="possible",
                                   want_intervals=True, want_raw=True, want_groups=True,
                                   mode="directory", window=W, response_slack_us=D)
                ref_p3[aid] = ans[:6]
                n_pkts = len(ans[1])
                if n_pkts > 0:
                    pos_roots.append(aid)
                    if n_pkts < 64:
                        small_pos.append(aid)
                else:
                    empty_roots.append(aid)

        # Measure small-query decompression amplification on 16-slot vs 4-slot
        def measure_small_amp(db_p: Path) -> float:
            with closing(UnifiedWitnessStore.open(db_p, cache_kib=CACHE_KIB, use_native=True)) as st_a:
                uncomp_tot = 0
                needed_tot = 0
                # Compute exact needed packet payload bytes vs decompressed subchunk bytes
                for aid in small_pos:
                    res = st_a.query(aid, uncertainty_us=widths, clock="possible",
                                     want_intervals=True, want_raw=True, want_groups=True,
                                     want_stats=True, mode="directory", window=W, response_slack_us=D)
                    st_d = res[-1]
                    uncomp_tot += st_d["uncomp_bytes_decompressed"]
                    # Subtract alert & log text bytes by comparing against P3 output_raw_bytes minus text bytes
                    lids = res[0]
                    q_tids = [aid, *lids]
                    qs = ",".join("?" for _ in q_tids)
                    txt_b = 0
                    for codec, raw_b in st_a.db.execute(
                        f"SELECT {'codec, raw' if st_a.has_text_codec else '0, raw'} FROM textbody WHERE id IN ({qs})",
                        q_tids,
                    ):
                        txt_b += len(st_a.decode_text(codec, raw_b))
                    needed_tot += (res[3] - txt_b)
                return (uncomp_tot / needed_tot) if needed_tot > 0 else 1.0

        amp_16s = measure_small_amp(v_bkt_16s["path"])
        amp_4s = measure_small_amp(v_bkt_4s["path"])

        # Open all stepwise handles simultaneously for paired 9-round read ablation!
        bt_seal_dir = td / "bt_seal"
        create_seal(w_bt["path"], bt_seal_dir)
        s_bt = SealedFile(bt_seal_dir)

        with closing(SQLiteDigestPlan(s_bt, "index_first")) as p_bt_fixed, \
             closing(SQLiteDigestPlan(s_bt, "guarded_index_first")) as p_bt_guard, \
             closing(UnifiedWitnessStore.open(v_base["path"], cache_kib=CACHE_KIB, use_native=True)) as h_base, \
             closing(UnifiedWitnessStore.open(v_dir_16s["path"], cache_kib=CACHE_KIB, use_native=True)) as h_dir16, \
             closing(UnifiedWitnessStore.open(v_bkt_16s["path"], cache_kib=CACHE_KIB, use_native=True)) as h_bkt16, \
             closing(UnifiedWitnessStore.open(v_bkt_4s["path"], cache_kib=CACHE_KIB, use_native=True)) as h_bkt4, \
             closing(UnifiedWitnessStore.open(v_full["path"], cache_kib=CACHE_KIB, use_native=True)) as h_full:

            # Verify SHA-256 parity and pure empty-guard isolation (as_of_epoch=16 disables st_empty on s3..s6!)
            head_ep = 16
            fn_fast_guard = h_full.make_fast_sealed_p3(widths, W, D)
            emp_sample = next(a for a in cptc_roots if a not in set(pos_roots))
            assert h_full.query(emp_sample, as_of_epoch=head_ep, uncertainty_us=widths, clock="possible",
                                want_intervals=True, want_raw=True, want_groups=True, want_stats=True,
                                mode="directory", window=W, response_slack_us=D)[-1]["empty_shortcuts"] == 0
            assert h_full.query(emp_sample, as_of_epoch=None, uncertainty_us=widths, clock="possible",
                                want_intervals=True, want_raw=True, want_groups=True, want_stats=True,
                                mode="directory", window=W, response_slack_us=D)[-1]["empty_shortcuts"] == 1
            for aid in cptc_roots[:64]:
                assert h_base.query(aid, uncertainty_us=widths, clock="possible", want_intervals=True,
                                    want_raw=True, want_groups=True, want_stats=False,
                                    mode="always_time", window=W, response_slack_us=D)[:6] == ref_p3[aid]
                assert h_full.query(aid, as_of_epoch=head_ep, uncertainty_us=widths, clock="possible", want_intervals=True,
                                    want_raw=True, want_groups=True, want_stats=False,
                                    mode="directory", window=W, response_slack_us=D)[:6] == ref_p3[aid]
                assert h_full.query(aid, uncertainty_us=widths, clock="possible", want_intervals=True,
                                    want_raw=True, want_groups=True, want_stats=False,
                                    mode="directory", window=W, response_slack_us=D)[:6] == ref_p3[aid]
                assert fn_fast_guard(aid)[0] == ref_p3[aid]

            # Paired P3 timing across all 512 roots (s3..s6 pin as_of_epoch=16 so ONLY s7 activates st_empty on same FFI!)
            p3_plans = {
                "btree_index_first": p_bt_fixed.query,
                "btree_guarded": p_bt_guard.query,
                "s1_always_16s_raw": lambda a: h_base.query(
                    a, uncertainty_us=widths, clock="possible", want_intervals=True,
                    want_raw=True, want_groups=True, want_stats=False, mode="always_time",
                    window=W, response_slack_us=D),
                "s2_sweep_16s_raw": lambda a: h_base.query(
                    a, uncertainty_us=widths, clock="possible", want_intervals=True,
                    want_raw=True, want_groups=True, want_stats=False, mode="run_sweep",
                    window=W, response_slack_us=D),
                "s3_dir_16s_raw": lambda a: h_dir16.query(
                    a, as_of_epoch=head_ep, uncertainty_us=widths, clock="possible", want_intervals=True,
                    want_raw=True, want_groups=True, want_stats=False, mode="directory",
                    window=W, response_slack_us=D),
                "s4_bkt_16s_raw": lambda a: h_bkt16.query(
                    a, as_of_epoch=head_ep, uncertainty_us=widths, clock="possible", want_intervals=True,
                    want_raw=True, want_groups=True, want_stats=False, mode="directory",
                    window=W, response_slack_us=D),
                "s5_bkt_4s_raw": lambda a: h_bkt4.query(
                    a, as_of_epoch=head_ep, uncertainty_us=widths, clock="possible", want_intervals=True,
                    want_raw=True, want_groups=True, want_stats=False, mode="directory",
                    window=W, response_slack_us=D),
                "s6_bkt_4s_zstd_noguard": lambda a: h_full.query(
                    a, as_of_epoch=head_ep, uncertainty_us=widths, clock="possible", want_intervals=True,
                    want_raw=True, want_groups=True, want_stats=False, mode="directory",
                    window=W, response_slack_us=D),
                "s7_full_guarded": lambda a: h_full.query(
                    a, uncertainty_us=widths, clock="possible", want_intervals=True,
                    want_raw=True, want_groups=True, want_stats=False, mode="directory",
                    window=W, response_slack_us=D),
                "s7_fast_ffi_guarded": fn_fast_guard,
            }
            sched_p3 = schedule(cptc_roots, list(p3_plans.keys()), REPS, "r8-p3-ablation-v1")
            pos_set = set(pos_roots)
            p3_all = {k: [] for k in p3_plans}
            p3_pos = {k: [] for k in p3_plans}
            p3_emp = {k: [] for k in p3_plans}
            gc.disable()
            try:
                for r_ix, rows in enumerate(sched_p3):
                    c_all = {k: 0 for k in p3_plans}
                    c_pos = {k: 0 for k in p3_plans}
                    c_emp = {k: 0 for k in p3_plans}
                    for aid, order in rows:
                        is_pos = aid in pos_set
                        for name in order:
                            fn = p3_plans[name]
                            t0 = time.perf_counter_ns()
                            _ = fn(aid)
                            dt = time.perf_counter_ns() - t0
                            c_all[name] += dt
                            if is_pos:
                                c_pos[name] += dt
                            else:
                                c_emp[name] += dt
                    if r_ix > 0:
                        for k in p3_plans:
                            p3_all[k].append(c_all[k])
                            p3_pos[k].append(c_pos[k])
                            p3_emp[k].append(c_emp[k])
            finally:
                gc.enable()

            # Paired Factorized P1+C2 timing measured directly on every stepwise store
            fac_plans = {
                "s1_always": lambda a: h_base.query_factorized(
                    a, uncertainty_us=widths, clock="possible", want_intervals=False,
                    want_groups=True, mode="always_time", window=W, response_slack_us=D),
                "s2_sweep": lambda a: h_base.query_factorized(
                    a, uncertainty_us=widths, clock="possible", want_intervals=False,
                    want_groups=True, mode="run_sweep", window=W, response_slack_us=D),
                "s3_dir_nobkt": lambda a: h_dir16.query_factorized(
                    a, uncertainty_us=widths, clock="possible", want_intervals=False,
                    want_groups=True, mode="directory", window=W, response_slack_us=D),
                "s4_bkt_16s": lambda a: h_bkt16.query_factorized(
                    a, uncertainty_us=widths, clock="possible", want_intervals=False,
                    want_groups=True, mode="directory", window=W, response_slack_us=D),
                "s5_bkt_4s": lambda a: h_bkt4.query_factorized(
                    a, uncertainty_us=widths, clock="possible", want_intervals=False,
                    want_groups=True, mode="directory", window=W, response_slack_us=D),
                "s6_full": lambda a: h_full.query_factorized(
                    a, uncertainty_us=widths, clock="possible", want_intervals=False,
                    want_groups=True, mode="directory", window=W, response_slack_us=D),
            }
            fac_cptc_ms = _timed_batch_medians(pos_roots, fac_plans, seed=20261281)

        # Also isolate Equivalence Buckets on high-duplication CAM-LDS (658.9x collapse!)
        caml_src = args.revision / CASES["caml"][0]
        with closing(readonly(caml_src)) as cdb:
            caml_rows = cdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        caml_widths = dict(matched_meta["caml"]["uncertainty_us_by_source"])
        caml_roots = [int(r) for r in matched_meta["caml"]["roots"]]
        p_caml_nobkt = td / "caml_nobkt.sqlite"
        p_caml_bkt = td / "caml_bkt.sqlite"
        for p_c, en_b in ((p_caml_nobkt, False), (p_caml_bkt, True)):
            stw = UnifiedWitnessStore.create(p_c, sub_group=4, enable_log_buckets=en_b, enable_text_compression=True)
            stw.append("c1", caml_rows)
            stw.build_directory_summaries()
            stw.checkpoint_truncate()
            stw.close()
        with closing(UnifiedWitnessStore.open(p_caml_nobkt, cache_kib=CACHE_KIB, use_native=True)) as hc_no, \
             closing(UnifiedWitnessStore.open(p_caml_bkt, cache_kib=CACHE_KIB, use_native=True)) as hc_yes:
            caml_bkt_ms = _timed_batch_medians(caml_roots, {
                "ps_no_buckets": lambda a: query_feasible_parents_factorized(
                    hc_no, a, window=W, response_slack_us=D, uncertainty_us=caml_widths),
                "ps_with_buckets": lambda a: query_feasible_parents_factorized(
                    hc_yes, a, window=W, response_slack_us=D, uncertainty_us=caml_widths),
            }, seed=20261282)
        with closing(UnifiedWitnessStore.open(p_caml_nobkt, cache_kib=CACHE_KIB, use_native=True)) as hc_no2, \
             closing(UnifiedWitnessStore.open(p_caml_bkt, cache_kib=CACHE_KIB, use_native=True)) as hc_yes2:
            caml_fac_bkt_ms = _timed_batch_medians(caml_roots, {
                "fac_no_buckets": lambda a: hc_no2.query_factorized(
                    a, uncertainty_us=caml_widths, clock="possible", want_intervals=False,
                    want_groups=True, mode="directory", window=W, response_slack_us=D),
                "fac_with_buckets": lambda a: hc_yes2.query_factorized(
                    a, uncertainty_us=caml_widths, clock="possible", want_intervals=False,
                    want_groups=True, mode="directory", window=W, response_slack_us=D),
            }, seed=20261283)

        # Corpus-level log_buckets collapse ratios (archived for provenance)
        corpus_bucket_collapse = {}
        for cname in ("cptc", "mta", "caml"):
            cpath = args.copy_dir / f"{cname}.sqlite"
            if cpath.is_file():
                with closing(readonly(cpath)) as cdb:
                    n_logs_c = cdb.execute("SELECT COUNT(*) FROM log").fetchone()[0]
                    n_bkts_c = cdb.execute("SELECT COUNT(*) FROM log_buckets").fetchone()[0]
                corpus_bucket_collapse[cname] = {
                    "raw_logs": n_logs_c,
                    "buckets": n_bkts_c,
                    "collapse_ratio": (n_logs_c / n_bkts_c) if n_bkts_c else 1.0,
                }

        # End-to-End Forensic Receipt Workflow Breakdown:
        # (1) Snapshot seal creation (atomic immutable copy)
        seal_test_dir = td / "forensic_seal_bench"
        t_s0 = time.perf_counter_ns()
        create_seal(v_full["path"], seal_test_dir)
        seal_publish_ms = (time.perf_counter_ns() - t_s0) / 1e6

        # (2) Reader handle open + ZSTD DDict pre-digestion + statement preparation
        open_samples = []
        for _ in range(9):
            t_o0 = time.perf_counter_ns()
            h_tmp = UnifiedWitnessStore.open(v_full["path"], cache_kib=CACHE_KIB, use_native=True, immutable=True)
            open_samples.append((time.perf_counter_ns() - t_o0) / 1e6)
            h_tmp.close()
        handle_open_ms = median(open_samples)

        # (3) Query metadata certification (P2+C2) vs. (4) Payload inflate + OpenSSL SHA-256 (P3 - P2)
        with closing(UnifiedWitnessStore.open(v_full["path"], cache_kib=CACHE_KIB, use_native=True, immutable=True)) as h_rec1, \
             closing(UnifiedWitnessStore.open(v_full["path"], cache_kib=CACHE_KIB, use_native=True, immutable=True)) as h_rec2:
            total_receipt_raw_bytes = sum(ref_p3[a][3] for a in cptc_roots)
            rec_plans = {
                "p2_metadata_cert": h_rec1.make_fast_plan("P2", "directory", widths, window=W, slack=D),
                "p3_full_receipt": h_rec2.make_fast_sealed_p3(widths, W, D),
            }
            rec_ms = _timed_batch_medians(cptc_roots, rec_plans, seed=20261284)
        # Measure pure OpenSSL SHA-256 throughput on exact output byte volume
        dummy_chunk = b"X" * 4096
        n_hash_iters = max(1, total_receipt_raw_bytes // 4096)
        sha_samples = []
        for _ in range(9):
            t_h0 = time.perf_counter_ns()
            hh = hashlib.sha256()
            for _ in range(n_hash_iters):
                hh.update(dummy_chunk)
            _ = hh.hexdigest()
            sha_samples.append((time.perf_counter_ns() - t_h0) / 1e6)
        pure_sha256_ms = median(sha_samples)

        def clean_w(d: dict) -> dict:
            return {k: v for k, v in d.items() if k != "path"}

        return {
            "cptc_raw_payload_bytes": raw_payload_bytes,
            "cptc_raw_payload_mib": raw_payload_bytes / (1024 ** 2),
            "corpus_bucket_collapse": corpus_bucket_collapse,
            "dict_train_excess_ms": v_full["first_epoch_with_dict_train_ms"] - v_full["epoch_p50_ms"],
            "write_ablation": {
                "raw_sqlite_unindexed": clean_w(w_raw),
                "sqlite_btree_4index": clean_w(w_bt),
                "witness_16s_nobkt_nozstd_nodir": clean_w(v_base),
                "witness_16s_nobkt_nozstd_dir": clean_w(v_dir_16s),
                "witness_16s_bkt_nozstd_dir": clean_w(v_bkt_16s),
                "witness_4s_bkt_nozstd_dir": clean_w(v_bkt_4s),
                "witness_full_4s_bkt_zstd_dir": clean_w(v_full),
            },
            "small_query_read_amp": {
                "subchunk_16_slot": amp_16s,
                "subchunk_4_slot": amp_4s,
            },
            "cptc_read_p3_median_ms": {
                "all_512": {k: median(v) / 1e6 for k, v in p3_all.items()},
                "positive_84": {k: median(v) / 1e6 for k, v in p3_pos.items()},
                "empty_428": {k: median(v) / 1e6 for k, v in p3_emp.items()},
            },
            "cptc_factorized_p1c2_pos_ms": fac_cptc_ms,
            "caml_bucket_isolation_ms": {
                "parent_sets": caml_bkt_ms,
                "factorized_p1c2": caml_fac_bkt_ms,
                "disk_mib_no_buckets": _file_bytes(p_caml_nobkt) / (1024 ** 2),
                "disk_mib_with_buckets": _file_bytes(p_caml_bkt) / (1024 ** 2),
            },
            "forensic_receipt_workflow_ms": {
                "seal_snapshot_publish_ms": seal_publish_ms,
                "handle_open_ddict_prep_ms": handle_open_ms,
                "batch_512_p2_cert_ms": rec_ms["p2_metadata_cert"],
                "batch_512_p3_total_ms": rec_ms["p3_full_receipt"],
                "batch_512_decompress_and_io_ms": max(0.0, rec_ms["p3_full_receipt"] - rec_ms["p2_metadata_cert"] - pure_sha256_ms),
                "batch_512_sha256_ms": pure_sha256_ms,
                "batch_512_raw_bytes": total_receipt_raw_bytes,
                "batch_512_raw_mib": total_receipt_raw_bytes / (1024 ** 2),
            },
        }


def run_suite_c_sensitivity(args, cptc_roots: list[int], matched_meta: dict) -> dict:
    print("[R8 Suite C] Running block-capacity (16..256) and subchunk-granularity (1..64) sensitivity ...", flush=True)
    with closing(readonly(args.cptc_source)) as sdb:
        cptc_rows = sdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
    widths = dict(WIDTH)

    caml_src = args.revision / CASES["caml"][0]
    with closing(readonly(caml_src)) as cdb:
        caml_rows = cdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
    caml_widths = dict(matched_meta["caml"]["uncertainty_us_by_source"])
    caml_roots = [int(r) for r in matched_meta["caml"]["roots"]]

    block_grid = []
    subchunk_grid = []

    with tempfile.TemporaryDirectory(dir=args.copy_dir) as tmpd:
        td = Path(tmpd)

        # Identify CPTC positive & small-positive roots once
        pos_roots = []
        small_pos = []
        with closing(UnifiedWitnessStore.open(args.copy_dir / "cptc.sqlite", cache_kib=CACHE_KIB, use_native=True)) as st0:
            for aid in cptc_roots:
                _, edges, *_ = st0.query(aid, uncertainty_us=widths, clock="possible",
                                         want_intervals=False, want_raw=False, mode="directory",
                                         window=W, response_slack_us=D)
                if edges:
                    pos_roots.append(aid)
                    if len(edges) < 64:
                        small_pos.append(aid)

        # 1. Block capacity k_max in {16, 32, 64, 128, 256} (holding sub_group=4 fixed)
        for k_max in (16, 32, 64, 128, 256):
            p_k = td / f"cptc_k{k_max}.sqlite"
            stw = UnifiedWitnessStore.create(p_k, max_group=k_max, sub_group=4, cache_kib=CACHE_KIB)
            stw.append("e1", cptc_rows)
            stw.checkpoint_truncate()
            before_b = _file_bytes(p_k)
            stw.build_directory_summaries()
            stw.checkpoint_truncate()
            after_b = _file_bytes(p_k)
            n_blocks, = stw.db.execute("SELECT count(*) FROM blocks").fetchone()
            stw.close()

            with closing(UnifiedWitnessStore.open(p_k, cache_kib=CACHE_KIB, use_native=True)) as str1, \
                 closing(UnifiedWitnessStore.open(p_k, cache_kib=CACHE_KIB, use_native=True)) as str2:
                b_vis, b_cert = 0, 0
                for aid in pos_roots:
                    r_st = str1.query(aid, uncertainty_us=widths, clock="possible",
                                      want_intervals=False, want_raw=False, want_stats=True,
                                      mode="directory", window=W, response_slack_us=D)[-1]
                    b_vis += r_st["block_visits"]
                    b_cert += r_st["skipped_blocks"]

                ms_map = _timed_batch_medians(pos_roots, {
                    "fac_p1c2": lambda a: str1.query_factorized(
                        a, uncertainty_us=widths, clock="possible", want_intervals=False,
                        want_groups=True, mode="directory", window=W, response_slack_us=D),
                    "p3_pos": str2.make_fast_sealed_p3(widths, W, D),
                }, seed=20261290 + k_max)

            # Also measure CAM-LDS certified rate & factorized P1+C2 across k_max
            p_ck = td / f"caml_k{k_max}.sqlite"
            stcw = UnifiedWitnessStore.create(p_ck, max_group=k_max, sub_group=4, cache_kib=CACHE_KIB)
            stcw.append("e1", caml_rows)
            stcw.build_directory_summaries()
            stcw.checkpoint_truncate()
            stcw.close()
            with closing(UnifiedWitnessStore.open(p_ck, cache_kib=CACHE_KIB, use_native=True)) as stcr:
                cb_vis, cb_cert = 0, 0
                for aid in caml_roots:
                    fps = query_feasible_parents_factorized(stcr, aid, window=W, response_slack_us=D, uncertainty_us=caml_widths)
                    cb_vis += fps.block_visits
                    cb_cert += fps.certified_blocks
                caml_ms = _timed_batch_medians(caml_roots, {
                    "fac_p1c2": lambda a: stcr.query_factorized(
                        a, uncertainty_us=caml_widths, clock="possible", want_intervals=False,
                        want_groups=True, mode="directory", window=W, response_slack_us=D),
                }, seed=20261300 + k_max)["fac_p1c2"]

            block_grid.append({
                "max_group": k_max,
                "cptc_blocks": n_blocks,
                "cptc_store_mib": after_b / (1024 ** 2),
                "cptc_dir_delta_mib": max(0, after_b - before_b) / (1024 ** 2),
                "cptc_cert_pct": 100.0 * b_cert / b_vis if b_vis else 100.0,
                "cptc_fallback_pct": 100.0 * (1.0 - b_cert / b_vis) if b_vis else 0.0,
                "cptc_fac_p1c2_ms": ms_map["fac_p1c2"],
                "cptc_p3_pos_ms": ms_map["p3_pos"],
                "caml_cert_pct": 100.0 * cb_cert / cb_vis if cb_vis else 100.0,
                "caml_fac_p1c2_ms": caml_ms,
            })
            p_k.unlink(missing_ok=True)
            p_ck.unlink(missing_ok=True)

        # 2. Subchunk granularity g_sub in {1, 2, 4, 8, 16, 64} (holding max_group=64 fixed)
        for g_sub in (1, 2, 4, 8, 16, 64):
            p_s = td / f"cptc_sub{g_sub}.sqlite"
            stw = UnifiedWitnessStore.create(p_s, max_group=64, sub_group=g_sub, cache_kib=CACHE_KIB)
            stw.append("e1", cptc_rows)
            stw.build_directory_summaries()
            stw.checkpoint_truncate()
            store_b = _file_bytes(p_s)
            n_chunks, = stw.db.execute("SELECT count(*) FROM blockchunk").fetchone()
            stw.close()

            with closing(UnifiedWitnessStore.open(p_s, cache_kib=CACHE_KIB, use_native=True)) as strs:
                uncomp_tot, needed_tot = 0, 0
                for aid in small_pos:
                    res = strs.query(aid, uncertainty_us=widths, clock="possible",
                                     want_intervals=True, want_raw=True, want_groups=True,
                                     want_stats=True, mode="directory", window=W, response_slack_us=D)
                    uncomp_tot += res[-1]["uncomp_bytes_decompressed"]
                    q_tids = [aid, *res[0]]
                    qs = ",".join("?" for _ in q_tids)
                    txt_b = sum(len(strs.decode_text(c, rb)) for c, rb in strs.db.execute(
                        f"SELECT codec, raw FROM textbody WHERE id IN ({qs})", q_tids))
                    needed_tot += (res[3] - txt_b)
                amp = (uncomp_tot / needed_tot) if needed_tot > 0 else 1.0
                p3_ms = _timed_batch_medians(cptc_roots, {
                    "p3_all": strs.make_fast_sealed_p3(widths, W, D),
                }, seed=20261350 + g_sub)["p3_all"]

            subchunk_grid.append({
                "sub_group": g_sub,
                "chunk_rows": n_chunks,
                "store_mib": store_b / (1024 ** 2),
                "small_query_read_amp": amp,
                "cptc_p3_all_ms": p3_ms,
            })
            p_s.unlink(missing_ok=True)

    return {"block_capacity_grid": block_grid, "subchunk_granularity_grid": subchunk_grid}


def run_suite_d_factorized_15b(args, cptc_roots: list[int], matched_meta: dict) -> dict:
    print("[R8 Suite D] Measuring 15.85B factorized footprint, degree aggregation, streaming unpack & materialization crossover ...", flush=True)
    corpus_metrics = {}
    for case in ALL_CASES:
        upg_path = args.copy_dir / f"{case}.sqlite"
        if case == "cptc":
            widths = dict(WIDTH)
            roots = list(cptc_roots)
            unpack_cap_per_root = 20_000_000_000
        else:
            widths = dict(matched_meta[case]["uncertainty_us_by_source"])
            roots = [int(r) for r in matched_meta[case]["roots"]]
            unpack_cap_per_root = 20_000_000_000

        with closing(UnifiedWitnessStore.open(upg_path, cache_kib=CACHE_KIB, use_native=True)) as st:
            tot_streams = 0
            tot_edges = 0
            tot_fac_bytes = 0
            tot_exp_bytes = 0
            tot_cert_ms = 0.0
            tot_deg_ms = 0.0
            tot_unpacked = 0
            tot_unpack_ms = 0.0
            tot_units = 0
            tot_ubkts = 0
            tot_bkts = 0
            tot_blogs = 0
            xor_chk = 0
            for aid in roots:
                m = st.factorized_ps_metrics(
                    aid, uncertainty_us=widths, window=W, response_slack_us=D,
                    unpack_edge_cap=unpack_cap_per_root,
                )
                tot_streams += m["total_streams"]
                tot_edges += m["total_edges"]
                tot_fac_bytes += m["factorized_ram_bytes"]
                tot_exp_bytes += m["explicit_pair_bytes"]
                tot_cert_ms += m["cert_ms"]
                tot_deg_ms += m["degree_agg_ms"]
                tot_unpacked += m["unpacked_sample_edges"]
                tot_unpack_ms += m["unpack_sample_ms"]
                tot_units += m["n_cert_units"]
                tot_ubkts += m["n_unit_bkts"]
                tot_bkts += m["n_buckets"]
                tot_blogs += m["n_bkt_logs"]
                xor_chk ^= m["unpack_checksum"]
            assert tot_unpacked == tot_edges, f"Expected full unpack on {case}: {tot_unpacked} != {tot_edges}"

            ge_per_s = (tot_unpacked / 1e9) / (tot_unpack_ms / 1e3) if tot_unpack_ms > 0 else 0.0
            actual_full_unpack_s = tot_unpack_ms / 1e3
            corpus_metrics[case] = {
                "total_streams": tot_streams,
                "total_edges": tot_edges,
                "factorized_ram_kib": tot_fac_bytes / 1024.0,
                "explicit_pairs_mib": tot_exp_bytes / (1024 ** 2),
                "space_compression_ratio": (tot_exp_bytes / tot_fac_bytes) if tot_fac_bytes > 0 else 1.0,
                "dag_anatomy": {
                    "cert_units": tot_units,
                    "unit_bucket_links": tot_ubkts,
                    "buckets": tot_bkts,
                    "bucket_log_entries": tot_blogs,
                },
                "cert_ms": tot_cert_ms,
                "degree_agg_ms": tot_deg_ms,
                "unpacked_sample_edges": tot_unpacked,
                "actual_full_unpack_verified": True,
                "actual_full_unpack_s": actual_full_unpack_s,
                "unpack_sample_ms": tot_unpack_ms,
                "streaming_unpack_billion_edges_per_s": ge_per_s,
                "extrapolated_full_unpack_s": actual_full_unpack_s,
                "unpack_checksum": xor_chk,
            }
            print(f"  [{case}] edges={tot_edges:,} fac_ram={tot_fac_bytes/1024:.1f}KiB "
                  f"vs explicit={tot_exp_bytes/(1024**2):.1f}MiB ({corpus_metrics[case]['space_compression_ratio']:.1f}x), "
                  f"degree_agg={tot_deg_ms:.3f}ms, unpack={ge_per_s:.2f} Ge/s", flush=True)

    # Controlled Factorized vs. Explicit Materialization Scaling Crossover
    crossover = []
    with tempfile.TemporaryDirectory(dir=args.copy_dir) as tmpd:
        td = Path(tmpd)
        # Fix 500 packets in [990, 1010] and vary duplicate logs L in {20, 200, 2000, 20000, 80000}
        # -> exact edges Z = 500 * L in {10K, 100K, 1M, 10M, 40M} (plus 200M hitting safety cap!)
        for n_logs in (20, 200, 2_000, 20_000, 80_000, 400_000):
            p_x = td / f"xover_{n_logs}.sqlite"
            rows = [(1, "alert", "ids", 1_000_000, "10.0.0.1", "h1", None, b"a")]
            rid = 2
            for i in range(n_logs):
                rows.append((rid, "log", "sec", 1_000_000 - (i % 10) * 1_000_000, "10.0.0.1", "h1", 80, b"l"))
                rid += 1
            for i in range(500):
                rows.append((rid, "net", "pcap", 1_000_000 - (i % 20) * 100_000, "10.0.0.1", "h1", 80, b"p"))
                rid += 1
            stw = UnifiedWitnessStore.create(p_x, sub_group=4, cache_kib=CACHE_KIB)
            stw.append("e1", rows)
            stw.build_directory_summaries()
            stw.checkpoint_truncate()
            stw.close()

            with closing(UnifiedWitnessStore.open(p_x, cache_kib=CACHE_KIB, use_native=True)) as strx:
                import unified_witness_store as uws_mod
                accel = uws_mod._ACCEL
                w_x = {"sec": 999_999}
                n_u, u_names, u_vals = strx._encode_uncert_c(w_x)

                # Pure-C11 Factorized DAG vs. Pure-C11 Explicit Array Materialization (zero Python object creation!)
                c_fac_t = []
                for _ in range(7):
                    t0 = time.perf_counter_ns()
                    ptr = accel.wstore_query_parent_sets(
                        strx._native, 1, 0, 0, n_u, u_names, u_vals, 1,
                        30_000_000, 1_000_000, 0, 0, 0, 1, 50_000_000,
                    )
                    assert ptr and ptr.contents.status == 0
                    accel.wpset_free(ptr)
                    c_fac_t.append((time.perf_counter_ns() - t0) / 1e6)

                c_mat_ms = None
                c_capped = False
                fps = query_feasible_parents_factorized(strx, 1, window=30_000_000, response_slack_us=1_000_000, uncertainty_us=w_x)
                fm = strx.factorized_ps_metrics(1, uncertainty_us=w_x, window=30_000_000, response_slack_us=1_000_000, unpack_edge_cap=0)

                if fps.total_edges <= 50_000_000:
                    c_mat_t = []
                    for _ in range(5):
                        t0 = time.perf_counter_ns()
                        ptr = accel.wstore_query_parent_sets(
                            strx._native, 1, 0, 0, n_u, u_names, u_vals, 1,
                            30_000_000, 1_000_000, 0, 0, 0, 0, 50_000_000,
                        )
                        assert ptr and ptr.contents.status == 0 and ptr.contents.total_edges == fps.total_edges
                        accel.wpset_free(ptr)
                        c_mat_t.append((time.perf_counter_ns() - t0) / 1e6)
                    c_mat_ms = median(c_mat_t)
                else:
                    ptr = accel.wstore_query_parent_sets(
                        strx._native, 1, 0, 0, n_u, u_names, u_vals, 1,
                        30_000_000, 1_000_000, 0, 0, 0, 0, 50_000_000,
                    )
                    c_capped = bool(ptr and ptr.contents.status == 3)
                    if ptr:
                        accel.wpset_free(ptr)

                fac_t = []
                for _ in range(5):
                    t0 = time.perf_counter_ns()
                    _ = query_feasible_parents_factorized(strx, 1, window=30_000_000, response_slack_us=1_000_000, uncertainty_us=w_x)
                    fac_t.append((time.perf_counter_ns() - t0) / 1e6)

                mat_ms = None
                capped = False
                if fps.total_edges <= 50_000_000:
                    mat_t = []
                    for _ in range(3):
                        t0 = time.perf_counter_ns()
                        _ = query_feasible_parents(strx, 1, window=30_000_000, response_slack_us=1_000_000,
                                                   uncertainty_us=w_x, max_materialized_edges=50_000_000)
                        mat_t.append((time.perf_counter_ns() - t0) / 1e6)
                    mat_ms = median(mat_t)
                else:
                    try:
                        _ = query_feasible_parents(strx, 1, window=30_000_000, response_slack_us=1_000_000,
                                                   uncertainty_us=w_x, max_materialized_edges=50_000_000)
                    except MemoryError:
                        capped = True

                crossover.append({
                    "n_logs": n_logs,
                    "n_packets": 500,
                    "total_edges": fps.total_edges,
                    "c11_factorized_ms": median(c_fac_t),
                    "c11_materialized_ms": c_mat_ms,
                    "c11_exceeded_50m_cap": c_capped,
                    "c11_speedup_vs_materialized": (c_mat_ms / median(c_fac_t)) if c_mat_ms is not None else None,
                    "factorized_ms": median(fac_t),
                    "factorized_kib": fm["factorized_ram_bytes"] / 1024.0,
                    "materialized_ms": mat_ms,
                    "materialized_c_arrays_mib": (fps.total_edges * 40) / (1024 ** 2),
                    "exceeded_50m_cap": capped,
                    "speedup_vs_materialized": (mat_ms / median(fac_t)) if mat_ms is not None else None,
                })
            p_x.unlink(missing_ok=True)

    return {"corpora": corpus_metrics, "materialization_crossover": crossover}


def render_tex(report: dict) -> str:
    c4 = report["c4_causal"]
    ab = report["ablation"]
    wa = ab["write_ablation"]
    p3m = ab["cptc_read_p3_median_ms"]
    facm = ab["cptc_factorized_p1c2_pos_ms"]
    sens = report["sensitivity"]
    f15 = report["factorized_15b"]["corpora"]["caml"]
    rec = ab["forensic_receipt_workflow_ms"]

    lines = [
        "% Auto-generated by experiments/r8_ablations_and_c4.py -- DO NOT EDIT MANUALLY",
        r"\newcommand{\tableReightCfour}{%",
        r"\begin{table}[t]\centering\small",
        r"\caption{Contract $C_4$ ($\beta{=}0.5$\,s continuous skew) component ablation across positive roots (nine-round single-core medians): per-packet scan vs.\ block-decoded two-probe vs.\ Proposition~\ref{prop:skew} directory two-probe.}",
        r"\label{tab:r8c4}\setlength{\tabcolsep}{2.2pt}",
        r"\begin{tabular}{lrrrrrr}\toprule",
        r"Cohort & Pkt ms & Blk ms & Dir ms & Speedup & Skip\% & Dec.\ TS\\\midrule",
    ]
    min_c4_sp, max_c4_sp = 1e9, 0.0
    for c in ALL_CASES:
        row = c4[c]
        mp = row["median_ms"]["packet_scan"]
        mb = row["median_ms"]["block_scan"]
        md = row["median_ms"]["two_probe_dir"]
        sp = row["speedup_vs_packet_scan"]
        min_c4_sp = min(min_c4_sp, sp)
        max_c4_sp = max(max_c4_sp, sp)
        dts = f"{row['two_probe_decoded_ts']:,}/{row['packet_scan_decoded_ts']:,}"
        lines.append(
            f"{LABELS[c]} & {mp:.2f} & {mb:.2f} & {md:.2f} & {sp:.1f}$\\times$ & {row['skip_pct']:.1f} & {dts}\\\\"
        )
    raw_mib = ab.get("cptc_raw_payload_mib", 243.5)
    xover = report["factorized_15b"]["materialization_crossover"]
    x_first = xover[0]
    x_last_ok = [r for r in xover if r.get("c11_speedup_vs_materialized") is not None][-1]
    emp_inc_sp = p3m["empty_428"]["s7_full_guarded"] / p3m["empty_428"]["s7_fast_ffi_guarded"]
    emp_cum_sp = p3m["empty_428"]["s6_bkt_4s_zstd_noguard"] / p3m["empty_428"]["s7_fast_ffi_guarded"]
    dict_ex_ms = ab.get("dict_train_excess_ms", wa["witness_full_4s_bkt_zstd_dir"]["first_epoch_with_dict_train_ms"] - wa["witness_full_4s_bkt_zstd_dir"]["epoch_p50_ms"])
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        r"\begin{table*}[t]\centering\small",
        f"\\caption{{Stepwise system read, write, and storage ablation across 16 streaming CPTC epochs (406,409 records, {raw_mib:.1f}\\,MiB raw bytes; all latencies in ms; read medians over nine paired rounds on the 512-alert sealed sample: 84 positive, 428 empty). Rows~3--9 share the identical \\texttt{{store.query()}} FFI path to isolate \\texttt{{st\\_empty}} purely; Row~10 adds the pre-bound direct C11 fast-path.}}",
        r"\label{tab:r8ablation}\setlength{\tabcolsep}{2.8pt}",
        r"\begin{tabular}{lrrrrrrrr}\toprule",
        r"Configuration & Write (K/s) & Ep.\ P95 & Size MiB & Small amp. & $P_1{+}C_2$ pos & $P_3$ pos & $P_3$ emp & $P_3$ all\\\midrule",
        f"Raw SQLite (unindexed) & {wa['raw_sqlite_unindexed']['records_per_s']/1e3:.1f} & {wa['raw_sqlite_unindexed']['epoch_p95_ms']:.0f} & {wa['raw_sqlite_unindexed']['disk_mib']:.1f} & --- & --- & --- & --- & ---\\\\",
        f"SQLite B-tree (4 covering idx) & {wa['sqlite_btree_4index']['records_per_s']/1e3:.1f} & {wa['sqlite_btree_4index']['epoch_p95_ms']:.0f} & {wa['sqlite_btree_4index']['disk_mib']:.1f} & 1.00$\\times$ & --- & {p3m['positive_84']['btree_guarded']:.2f} & {p3m['empty_428']['btree_guarded']:.2f} & {p3m['all_512']['btree_guarded']:.2f}\\\\",
        f"Block base (64-slot blk, 16-subch.) & {wa['witness_16s_nobkt_nozstd_nodir']['records_per_s']/1e3:.1f} & {wa['witness_16s_nobkt_nozstd_nodir']['epoch_p95_ms']:.0f} & {wa['witness_16s_nobkt_nozstd_nodir']['disk_mib']:.1f} & {ab['small_query_read_amp']['subchunk_16_slot']:.2f}$\\times$ & {facm['s1_always']:.2f} & {p3m['positive_84']['s1_always_16s_raw']:.2f} & {p3m['empty_428']['s1_always_16s_raw']:.2f} & {p3m['all_512']['s1_always_16s_raw']:.2f}\\\\",
        f"+ Block extrema (Sweep, Thm.~\\ref{{thm:r5cert}}) & {wa['witness_16s_nobkt_nozstd_nodir']['records_per_s']/1e3:.1f} & {wa['witness_16s_nobkt_nozstd_nodir']['epoch_p95_ms']:.0f} & {wa['witness_16s_nobkt_nozstd_nodir']['disk_mib']:.1f} & {ab['small_query_read_amp']['subchunk_16_slot']:.2f}$\\times$ & {facm['s2_sweep']:.2f} & {p3m['positive_84']['s2_sweep_16s_raw']:.2f} & {p3m['empty_428']['s2_sweep_16s_raw']:.2f} & {p3m['all_512']['s2_sweep_16s_raw']:.2f}\\\\",
        f"+ Covering directory (Cor.~\\ref{{cor:c2block}}) & {wa['witness_16s_nobkt_nozstd_dir']['records_per_s']/1e3:.1f} & {wa['witness_16s_nobkt_nozstd_dir']['epoch_p95_ms']:.0f} & {wa['witness_16s_nobkt_nozstd_dir']['disk_mib']:.1f} & {ab['small_query_read_amp']['subchunk_16_slot']:.2f}$\\times$ & {facm['s3_dir_nobkt']:.2f} & {p3m['positive_84']['s3_dir_16s_raw']:.2f} & {p3m['empty_428']['s3_dir_16s_raw']:.2f} & {p3m['all_512']['s3_dir_16s_raw']:.2f}\\\\",
        f"+ Equivalence buckets (Prop.~\\ref{{prop:buckets}}) & {wa['witness_16s_bkt_nozstd_dir']['records_per_s']/1e3:.1f} & {wa['witness_16s_bkt_nozstd_dir']['epoch_p95_ms']:.0f} & {wa['witness_16s_bkt_nozstd_dir']['disk_mib']:.1f} & {ab['small_query_read_amp']['subchunk_16_slot']:.2f}$\\times$ & {facm['s4_bkt_16s']:.2f} & {p3m['positive_84']['s4_bkt_16s_raw']:.2f} & {p3m['empty_428']['s4_bkt_16s_raw']:.2f} & {p3m['all_512']['s4_bkt_16s_raw']:.2f}\\\\",
        f"+ 4-slot adaptive subchunks & {wa['witness_4s_bkt_nozstd_dir']['records_per_s']/1e3:.1f} & {wa['witness_4s_bkt_nozstd_dir']['epoch_p95_ms']:.0f} & {wa['witness_4s_bkt_nozstd_dir']['disk_mib']:.1f} & {ab['small_query_read_amp']['subchunk_4_slot']:.2f}$\\times$ & {facm['s5_bkt_4s']:.2f} & {p3m['positive_84']['s5_bkt_4s_raw']:.2f} & {p3m['empty_428']['s5_bkt_4s_raw']:.2f} & {p3m['all_512']['s5_bkt_4s_raw']:.2f}\\\\",
        f"+ ZSTD text dictionaries ($\\le$32\\,KiB) & {wa['witness_full_4s_bkt_zstd_dir']['records_per_s']/1e3:.1f} & {wa['witness_full_4s_bkt_zstd_dir']['epoch_p95_ms']:.0f} & {wa['witness_full_4s_bkt_zstd_dir']['disk_mib']:.1f} & {ab['small_query_read_amp']['subchunk_4_slot']:.2f}$\\times$ & {facm['s6_full']:.2f} & {p3m['positive_84']['s6_bkt_4s_zstd_noguard']:.2f} & {p3m['empty_428']['s6_bkt_4s_zstd_noguard']:.2f} & {p3m['all_512']['s6_bkt_4s_zstd_noguard']:.2f}\\\\",
        f"+ First-hop empty guard (same FFI) & {wa['witness_full_4s_bkt_zstd_dir']['records_per_s']/1e3:.1f} & {wa['witness_full_4s_bkt_zstd_dir']['epoch_p95_ms']:.0f} & {wa['witness_full_4s_bkt_zstd_dir']['disk_mib']:.1f} & {ab['small_query_read_amp']['subchunk_4_slot']:.2f}$\\times$ & {facm['s6_full']:.2f} & {p3m['positive_84']['s7_full_guarded']:.2f} & {p3m['empty_428']['s7_full_guarded']:.2f} & {p3m['all_512']['s7_full_guarded']:.2f}\\\\",
        f"+ Pre-bound C11 fast-path (Full) & {wa['witness_full_4s_bkt_zstd_dir']['records_per_s']/1e3:.1f} & {wa['witness_full_4s_bkt_zstd_dir']['epoch_p95_ms']:.0f} & {wa['witness_full_4s_bkt_zstd_dir']['disk_mib']:.1f} & {ab['small_query_read_amp']['subchunk_4_slot']:.2f}$\\times$ & {facm['s6_full']:.2f} & {p3m['positive_84']['s7_fast_ffi_guarded']:.2f} & {p3m['empty_428']['s7_fast_ffi_guarded']:.2f} & {p3m['all_512']['s7_fast_ffi_guarded']:.2f}\\\\",
        r"\bottomrule\end{tabular}\end{table*}",
        "",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Physical layout sensitivity across block capacity $k_{\max}$ (upper) and payload subchunk granularity $g_{\mathrm{sub}}$ (lower; 1-epoch bulk builds).}",
        r"\label{tab:r8sens}\setlength{\tabcolsep}{2.6pt}",
        r"\begin{tabular}{@{}lrrrrr@{}}\toprule",
        r"$k_{\max}$ slots & Blocks & Dir $\Delta$\,MiB & Cert.\ \% & CPTC $P_1{+}C_2$ & CAM $P_1{+}C_2$\\\midrule",
    ])
    for r in sens["block_capacity_grid"]:
        lines.append(
            f"{r['max_group']} & {r['cptc_blocks']:,} & {r['cptc_dir_delta_mib']:.2f} & "
            f"{r['cptc_cert_pct']:.1f} & {r['cptc_fac_p1c2_ms']:.2f}\\,ms & {r['caml_fac_p1c2_ms']:.2f}\\,ms\\\\"
        )
    lines.extend([
        r"\midrule",
        r"$g_{\mathrm{sub}}$ slots & Chunks & Store MiB & Small amp. & \multicolumn{2}{r}{CPTC all-512 $P_3$}\\\midrule",
    ])
    for r in sens["subchunk_granularity_grid"]:
        lines.append(
            f"{r['sub_group']} & {r['chunk_rows']:,} & {r['store_mib']:.1f} & "
            f"{r['small_query_read_amp']:.2f}$\\times$ & \\multicolumn{{2}}{{r}}{{{r['cptc_p3_all_ms']:.2f}\\,ms}}\\\\"
        )
    lines.extend([
        r"\bottomrule\end{tabular}\end{table}",
        "",
        f"\\newcommand{{\\reightCfourMinSp}}{{{min_c4_sp:.1f}}}",
        f"\\newcommand{{\\reightCfourMaxSp}}{{{max_c4_sp:.1f}}}",
        f"\\newcommand{{\\reightCamlCfourDirMs}}{{{c4['caml']['median_ms']['two_probe_dir']:.2f}}}",
        f"\\newcommand{{\\reightCamlCfourPktMs}}{{{c4['caml']['median_ms']['packet_scan']:.1f}}}",
        f"\\newcommand{{\\reightCamlFacRamKib}}{{{f15['factorized_ram_kib']:.1f}}}",
        f"\\newcommand{{\\reightCamlExpGib}}{{{f15['explicit_pairs_mib']/1024.0:.1f}}}",
        f"\\newcommand{{\\reightCamlDegMs}}{{{f15['degree_agg_ms']:.2f}}}",
        f"\\newcommand{{\\reightCamlUnpackGePs}}{{{f15['streaming_unpack_billion_edges_per_s']:.2f}}}",
        f"\\newcommand{{\\reightCamlUnpackFullS}}{{{f15.get('actual_full_unpack_s', f15['extrapolated_full_unpack_s']):.2f}}}",
        f"\\newcommand{{\\reightCamlDagUnits}}{{{f15.get('dag_anatomy', {}).get('cert_units', 0):,}}}",
        f"\\newcommand{{\\reightCamlDagLinks}}{{{f15.get('dag_anatomy', {}).get('unit_bucket_links', 0):,}}}",
        f"\\newcommand{{\\reightCamlDagBkts}}{{{f15.get('dag_anatomy', {}).get('buckets', 0):,}}}",
        f"\\newcommand{{\\reightCamlDagBktLogs}}{{{f15.get('dag_anatomy', {}).get('bucket_log_entries', 0):,}}}",
        f"\\newcommand{{\\reightCrossCFourK}}{{{x_first['c11_speedup_vs_materialized']:.1f}}}",
        f"\\newcommand{{\\reightCrossCMaxSp}}{{{x_last_ok['c11_speedup_vs_materialized']:.0f}}}",
        f"\\newcommand{{\\reightCrossCFacMs}}{{{x_last_ok['c11_factorized_ms']:.2f}}}",
        f"\\newcommand{{\\reightCrossCMatMs}}{{{x_last_ok['c11_materialized_ms']:.1f}}}",
        f"\\newcommand{{\\reightCrossPyMaxSp}}{{{x_last_ok['speedup_vs_materialized']:,.0f}}}",
        f"\\newcommand{{\\reightRawTotalMib}}{{{raw_mib:.1f}}}",
        f"\\newcommand{{\\reightReceiptRawMib}}{{{rec.get('batch_512_raw_mib', rec['batch_512_raw_bytes']/1048576.0):.2f}}}",
        f"\\newcommand{{\\reightDictSerKib}}{{{wa['witness_full_4s_bkt_zstd_dir']['dict_ram_bytes']/1024.0:.1f}}}",
        f"\\newcommand{{\\reightBtreeWriteKps}}{{{wa['sqlite_btree_4index']['records_per_s']/1e3:.1f}}}",
        f"\\newcommand{{\\reightFullWriteKps}}{{{wa['witness_full_4s_bkt_zstd_dir']['records_per_s']/1e3:.1f}}}",
        f"\\newcommand{{\\reightSealPubMs}}{{{rec['seal_snapshot_publish_ms']:.1f}}}",
        f"\\newcommand{{\\reightOpenPrepMs}}{{{rec['handle_open_ddict_prep_ms']:.2f}}}",
        f"\\newcommand{{\\reightEmpGuardIncSp}}{{{emp_inc_sp:.2f}}}",
        f"\\newcommand{{\\reightEmpGuardCumSp}}{{{emp_cum_sp:.2f}}}",
        f"\\newcommand{{\\reightDictExcessMs}}{{{dict_ex_ms:.0f}}}",
        f"\\newcommand{{\\reightCptcMaxbMs}}{{{c4['cptc']['median_ms']['two_probe_maxb']:.2f}}}",
    ])
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--revision", type=Path, help="Path to revision corpora root")
    ap.add_argument("--cptc-source", type=Path, help="Path to cptc2018.sqlite")
    ap.add_argument("--copy-dir", type=Path, help="Path to upgraded stores directory")
    ap.add_argument("--seal-dir", type=Path, help="Optional path to sealed stores directory")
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

    c4_res = run_suite_a_c4(args, cptc_roots, matched_meta)
    ab_res = run_suite_b_ablation(args, cptc_roots, matched_meta)
    sens_res = run_suite_c_sensitivity(args, cptc_roots, matched_meta)
    f15_res = run_suite_d_factorized_15b(args, cptc_roots, matched_meta)

    report = {
        "driver_sha256": {Path(__file__).name: hash_file(Path(__file__))},
        "engine_sha256": {
            "unified_witness_store.py": hash_file(ROOT / "engine/unified_witness_store.py"),
            "_witness_accel.c": hash_file(ROOT / "engine/_witness_accel.c"),
            "_witness_accel.so": hash_file(ROOT / "engine/_witness_accel.so"),
        },
        "c4_causal": c4_res,
        "ablation": ab_res,
        "sensitivity": sens_res,
        "factorized_15b": f15_res,
    }
    save(args.out, report)
    args.tex.write_text(render_tex(report), encoding="utf-8")
    print(f"[R8 Suite A-D] Saved {args.out} and {args.tex}", flush=True)


if __name__ == "__main__":
    main()
