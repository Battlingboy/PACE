"""Output-projection decode ladder and native C11 Dyadic factorization (Tziavelis et al., PVLDB'21) controls.

Runs two controlled experiments on the Xeon server (and supports `--check` for `verify.py`):
  1. Same-predicate output-projection decode ladder across all 8 SQLite witness stores
     (518 active (alert, key) instances): holds the tables, blocks, and join predicate
     fixed while varying ONLY the requested output projection:
       - Predicate-range only (Zone Map / range-provenance baseline: decodes all k >= 3, b < c)
       - Owner + per-event witness intervals (C1 x P2: owner test + F_l(b) == F_l(c))
       - Complete inner-join match set (L_in: (b, c] cap Delta_B == empty)
       - Scalar pair count (COUNT(*): (b, c] cap Delta_f == empty)
       - First-match owner ID (P1: (b, c] cap Delta_owner == empty)
     Also verifies against `blocks.exact` on every certified C1 x P2 block that all k
     true slot timestamps yield identical (owner, F_owner(t)) pairs (0 false certificates).
  2. Native C11 Coordinate-Compressed Dyadic Interval-Tree Factorization (Tziavelis et al.,
     PVLDB 2021, gifted with Proposition 1 log buckets) vs. Block DAG across MTA, CPTC,
     Nezha, CAM-LDS, and High-K sparse under identical C11 CLOCK_MONOTONIC Q1-Q5 harness
     with 100% exact Q1-Q5 + flat-Q2 output parity assertions.
"""
from __future__ import annotations

import argparse
import array
from bisect import bisect_right
from collections import defaultdict
from contextlib import closing
import ctypes as C
import hashlib
import heapq
import json
import os
from pathlib import Path
import random
import shlex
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

C_FILE = HERE / "dyadic_fdb_xeon.c"
I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1
REPS = 9


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ==================== Part 1: Output-Projection Decode Ladder ====================

BLOCK_SQL = """
SELECT g,lo,hi,dir_n,dir_port FROM blocks INDEXED BY blocks_directory
WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?
"""


def _merged_ranges(windows):
    ranges = []
    for low, high in sorted(windows):
        if ranges and low <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(high, ranges[-1][1]))
        else:
            ranges.append((low, high))
    return ranges


def _compile_projection_schedules(buckets, win_w2: int, slk_d2: int):
    """Given K buckets `(w_lo, w_hi, (s_l, min_lid), sz, clip_a, clip_b)`:
    returns `(cuts_b, cuts_f, cuts_owner, owner_runs)` where `owner_runs` maps
    run index `r` (via `bisect_right(cuts_owner, t)`) to `None` or `(okey, clip_a, clip_b)`.
    """
    if not buckets:
        return [], [], [], [None]
    ins = defaultdict(list)
    rem = defaultdict(list)
    ticks_set = set()
    for q_ix, (lo, hi, okey, sz, clip_a, clip_b) in enumerate(buckets):
        ins[lo].append((q_ix, okey, hi, sz, clip_a, clip_b))
        rem[hi + 1].append((q_ix, sz))
        ticks_set.add(lo)
        ticks_set.add(hi + 1)
    ticks = sorted(ticks_set)

    cuts_b = []
    weights_b = [0]
    cuts_owner = []
    owner_runs = [None]
    active_heap = []
    cur_f = 0
    prev_owner = None
    active_info = {}

    for t in ticks:
        changed_b = False
        for q_ix, sz in rem.get(t, ()):
            if q_ix in active_info:
                del active_info[q_ix]
                cur_f -= sz
                changed_b = True
        for q_ix, okey, hi, sz, clip_a, clip_b in ins.get(t, ()):
            active_info[q_ix] = (okey, clip_a, clip_b)
            cur_f += sz
            heapq.heappush(active_heap, (okey, hi, q_ix))
            changed_b = True
        while active_heap and active_heap[0][2] not in active_info:
            heapq.heappop(active_heap)
        if active_heap:
            top_q = active_heap[0][2]
            cur_owner = active_info[top_q][0]
            cur_meta = active_info[top_q]
        else:
            cur_owner = None
            cur_meta = None
        if changed_b:
            cuts_b.append(t)
            weights_b.append(cur_f)
        if cur_owner != prev_owner:
            cuts_owner.append(t)
            owner_runs.append(cur_meta)
            prev_owner = cur_owner

    cuts_f = []
    last_w = 0
    for j, t in enumerate(cuts_b):
        nxt = weights_b[j + 1]
        if nxt != last_w:
            cuts_f.append(t)
            last_w = nxt
    return cuts_b, cuts_f, cuts_owner, owner_runs


def _straddles(lo: int, hi: int, cuts: list[int]) -> bool:
    ix = bisect_right(cuts, lo)
    return ix < len(cuts) and cuts[ix] <= hi


def _audit_projection_ladder_one(db_path: Path, roots: list[int], widths: dict[str, int],
                                 window: int, slack: int) -> dict:
    from time_varint import decode as decode_exact_ts

    decodable = 0
    dec_p2 = 0
    dec_b = 0
    dec_f = 0
    dec_own = 0
    p2_certified_checked = 0
    instances = 0

    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        head, = db.execute("SELECT max(epoch) FROM clock").fetchone()
        max_w = max(widths.values(), default=0)

        for aid in roots:
            row = db.execute("SELECT t,h,p FROM alarm WHERE id=? AND epoch<=?", (aid, head)).fetchone()
            if not row or not row[1]:
                continue
            tick, host, peer = row
            start, end = tick - window, tick + slack
            sql = """SELECT l.t,l.id,l.p,l.port,s.name FROM log l JOIN sources s ON l.s=s.id
                     WHERE l.h=? AND l.t BETWEEN ? AND ? AND l.epoch<=?"""
            qargs = [host, max(I64_MIN, start - max_w), min(I64_MAX, end), head]
            if peer is not None:
                sql += " AND l.p=?"
                qargs.append(peer)

            by_peer_port_bkt = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
            for obs, lid, lpeer, port, sname in db.execute(sql, qargs):
                if sname not in widths or not lpeer:
                    continue
                d_l = widths[sname]
                e, f = max(start, obs), min(end, obs + d_l)
                if e <= f:
                    by_peer_port_bkt[lpeer][port][(obs, d_l)].append(lid)

            for lpeer, by_port in by_peer_port_bkt.items():
                wild_bkts = []
                for (obs, d_l), lids in by_port.get(None, {}).items():
                    e, f = max(start, obs), min(end, obs + d_l)
                    wild_bkts.append((e - window, f + slack, (obs, min(lids)), len(lids), e, f))

                all_win_ranges = []
                specific_ports = {pt for pt in by_port if pt is not None}
                port_bkts = {None: wild_bkts}
                for pt in specific_ports:
                    lst = list(wild_bkts)
                    for (obs, d_l), lids in by_port[pt].items():
                        e, f = max(start, obs), min(end, obs + d_l)
                        lst.append((e - window, f + slack, (obs, min(lids)), len(lids), e, f))
                    port_bkts[pt] = lst
                for lst in port_bkts.values():
                    for lo_w, hi_w, *_ in lst:
                        all_win_ranges.append((lo_w, hi_w))
                ranges = _merged_ranges(all_win_ranges)

                rows = {}
                for (span,) in db.execute("SELECT span FROM spans WHERE h=? AND p=? AND min_epoch<=?",
                                          (host, lpeer, head)):
                    for st_t, en_t in ranges:
                        low, high = max(st_t, I64_MIN), min(en_t, I64_MAX)
                        if low > high:
                            continue
                        bargs = (host, lpeer, span, max(I64_MIN, low - span), high, low, head)
                        for gid, lo, hi, n, bport in db.execute(BLOCK_SQL, bargs):
                            rows[gid] = (gid, lo, hi, n, bport)

                blocks_by_key = defaultdict(list)
                for gid, lo, hi, n, bport in rows.values():
                    if not n:
                        continue
                    sched_port = bport if bport in specific_ports else None
                    blocks_by_key[sched_port].append((gid, lo, hi, n))

                for sched_port, blks in blocks_by_key.items():
                    blks.sort(key=lambda x: (x[1], x[2], x[0]))
                    bkts = port_bkts[sched_port]
                    cuts_b, cuts_f, cuts_own, owner_runs = _compile_projection_schedules(bkts, window, slack)
                    instances += 1

                    for gid, lo, hi, n in blks:
                        if n < 3 or lo >= hi:
                            continue
                        decodable += 1
                        s_own = _straddles(lo, hi, cuts_own)
                        s_f = _straddles(lo, hi, cuts_f)
                        s_b = _straddles(lo, hi, cuts_b)
                        if s_own:
                            dec_own += 1
                        if s_f:
                            dec_f += 1
                        if s_b:
                            dec_b += 1

                        # C1 x P2: owner constant on [lo, hi] AND if matched, F_owner(lo) == F_owner(hi)
                        if s_own:
                            dec_p2 += 1
                        else:
                            rmeta = owner_runs[bisect_right(cuts_own, lo)]
                            if rmeta is None:
                                p2_ok = True
                            else:
                                _okey, alpha, omega = rmeta
                                f_lo = (max(alpha, lo - slack), min(omega, lo + window))
                                f_hi = (max(alpha, hi - slack), min(omega, hi + window))
                                p2_ok = (f_lo == f_hi)
                            if not p2_ok:
                                dec_p2 += 1
                            else:
                                # Oracle check against blocks.exact: every interior timestamp has identical (owner, F_l(t))!
                                p2_certified_checked += 1
                                blob, = db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                                ts_list = decode_exact_ts(blob, lo, hi, n)
                                ref_rmeta = owner_runs[bisect_right(cuts_own, ts_list[0])]
                                if ref_rmeta is None:
                                    for ts in ts_list[1:]:
                                        assert owner_runs[bisect_right(cuts_own, ts)] is None
                                else:
                                    ref_o, al, om = ref_rmeta
                                    ref_iv = (max(al, ts_list[0] - slack), min(om, ts_list[0] + window))
                                    for ts in ts_list[1:]:
                                        cur_rm = owner_runs[bisect_right(cuts_own, ts)]
                                        assert cur_rm is not None and cur_rm[0] == ref_o
                                        assert (max(al, ts - slack), min(om, ts + window)) == ref_iv

    return {
        "active_alert_key_instances": instances,
        "decodable_k3_blocks": decodable,
        "decoded_blocks_by_projection": {
            "predicate_only_zonemap": decodable,
            "owner_intervals_c1_p2": dec_p2,
            "all_matches_delta_b": dec_b,
            "pair_count_delta_f": dec_f,
            "first_match_p1_delta_owner": dec_own,
        },
        "p2_certified_blocks_oracle_verified": p2_certified_checked,
    }


# ==================== Part 2: C11 Dyadic Factorization vs. Block DAG ====================

class _CDyadicOut(C.Structure):
    _fields_ = [
        ("total_edges", C.c_int64),
        ("max_unit_degree", C.c_int64),
        ("distinct_parent_logs", C.c_int64),
        ("top_log_ids", C.c_int64 * 10),
        ("top_log_counts", C.c_int64 * 10),
        ("semijoin_filtered_edges", C.c_int64),
        ("semijoin_top_log_id", C.c_int64),
        ("semijoin_top_log_count", C.c_int64),
        ("q5_matched_pairs", C.c_int64),
        ("q5_weighted_sum", C.c_int64),
        ("q5_distinct_logs", C.c_int64),
        ("q5_top_sev_tier", C.c_int64),
        ("q5_top_sev_sum", C.c_int64),
        ("ram_bytes", C.c_int64),
        ("struct_ram_bytes", C.c_int64),
        ("n_struct_links", C.c_int64),
        ("n_groups_or_runs", C.c_int64),
    ]


def _i64p(arr):
    if arr is None or len(arr) == 0:
        return C.cast(0, C.POINTER(C.c_int64))
    return C.cast(arr.buffer_info()[0], C.POINTER(C.c_int64))


def _i32p(arr):
    if arr is None or len(arr) == 0:
        return C.cast(0, C.POINTER(C.c_int32))
    return C.cast(arr.buffer_info()[0], C.POINTER(C.c_int32))


def _i8p(arr):
    if arr is None or len(arr) == 0:
        return C.cast(0, C.POINTER(C.c_int8))
    return C.cast(arr.buffer_info()[0], C.POINTER(C.c_int8))


def _build_dyadic_lib(td: Path):
    so_path = td / "dyadic_fdb_xeon.so"
    cc_cmd = [
        *shlex.split(os.environ.get("CC", "gcc")),
        *shlex.split(os.environ.get("CFLAGS", "")),
        "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        str(C_FILE), "-o", str(so_path),
    ]
    subprocess.run(cc_cmd, check=True)
    lib = C.CDLL(str(so_path))
    _I64P = C.POINTER(C.c_int64)
    _I32P = C.POINTER(C.c_int32)
    _I8P = C.POINTER(C.c_int8)
    lib.dyadic_fdb_build.argtypes = [
        C.c_int, _I64P, _I64P, _I64P, _I64P,
        C.c_int, _I64P, _I64P, _I64P,
    ]
    lib.dyadic_fdb_build.restype = C.c_void_p
    lib.dyadic_fdb_free.argtypes = [C.c_void_p]
    q_tail = [
        C.c_int, _I64P,
        C.c_int, _I64P, _I32P, _I64P,
        C.c_int32, C.c_int64,
        C.c_int, _I64P, _I64P,
    ]
    lib.dyadic_fdb_query.argtypes = [C.c_void_p, _I8P, *q_tail, C.POINTER(_CDyadicOut)]
    lib.dyadic_fdb_query.restype = C.c_int
    lib.dyadic_fdb_bench_ns.argtypes = [C.c_void_p, _I8P, *q_tail, C.c_int, C.POINTER(_CDyadicOut)]
    lib.dyadic_fdb_bench_ns.restype = C.c_int64

    lib.block_dyadic_build.argtypes = [
        C.c_int, _I64P, _I64P, _I64P, _I64P,
        C.c_int, _I64P, _I64P, _I64P,
    ]
    lib.block_dyadic_build.restype = C.c_void_p
    lib.block_dyadic_free.argtypes = [C.c_void_p]
    lib.block_dyadic_query.argtypes = [C.c_void_p, _I32P, *q_tail, C.POINTER(_CDyadicOut)]
    lib.block_dyadic_query.restype = C.c_int
    lib.block_dyadic_bench_ns.argtypes = [C.c_void_p, _I32P, *q_tail, C.c_int, C.POINTER(_CDyadicOut)]
    lib.block_dyadic_bench_ns.restype = C.c_int64
    return lib


def _pack_dag_arrays(fps_list):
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
            u_keep.append(1 if (u_i & 1) == 0 else 0)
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
):
    rng = random.Random(seed)
    b_offs, b_cnts, b_lids = array.array("q"), array.array("q"), array.array("q")
    all_lids = []
    lid = 10_000
    for _q in range(n_bkts):
        b_offs.append(len(b_lids))
        b_cnts.append(dup_per_bkt)
        for _d in range(dup_per_bkt):
            b_lids.append(lid)
            all_lids.append(lid)
            lid += 1
    u_cnts, u_offs, u_lcnts, links = array.array("q"), array.array("q"), array.array("q"), array.array("q")
    u_keep = array.array("i")
    for u in range(n_units):
        u_cnts.append(pkts_per_unit)
        u_keep.append(1 if (u & 1) == 0 else 0)
        base_q = (u * 2) % max(1, n_bkts - bkts_per_unit)
        chosen = sorted(set([base_q + j for j in range(bkts_per_unit - 1)] + [rng.randrange(n_bkts)]))
        u_offs.append(len(links))
        u_lcnts.append(len(chosen))
        for q in chosen:
            links.append(q)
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


def render_tex(data: dict) -> str:
    pl = data["projection_ladder"]["cases"]
    dy = data["dyadic_factorization"]["cohorts"]
    nz = pl["nezha"]["decoded_blocks_by_projection"]
    cp = pl["cptc"]["decoded_blocks_by_projection"]
    cm_dy = dy["caml"]["dyadic_bkt_fdb"]
    cm_dg = dy["caml"]["bucket_block_dag"]
    hk_dy = dy["highk_sparse"]["dyadic_bkt_fdb"]
    nz_dy = dy["nezha"]["dyadic_bkt_fdb"]
    cp_dy = dy["cptc"]["dyadic_bkt_fdb"]
    mt_dy = dy["mta"]["dyadic_bkt_fdb"]

    cm_bd = dy["caml"]["block_dyadic_fdb"]
    hk_bd = dy["highk_sparse"]["block_dyadic_fdb"]
    nz_bd = dy["nezha"]["block_dyadic_fdb"]
    cp_bd = dy["cptc"]["block_dyadic_fdb"]
    mt_bd = dy["mta"]["block_dyadic_fdb"]

    lines = [
        f"\\newcommand{{\\rseventeenNezhaZmDec}}{{{nz['predicate_only_zonemap']:,}}}",
        f"\\newcommand{{\\rseventeenNezhaPtwoDec}}{{{nz['owner_intervals_c1_p2']:,}}}",
        f"\\newcommand{{\\rseventeenNezhaAllDec}}{{{nz['all_matches_delta_b']:,}}}",
        f"\\newcommand{{\\rseventeenNezhaOwnDec}}{{{nz['first_match_p1_delta_owner']:,}}}",
        f"\\newcommand{{\\rseventeenCptcZmDec}}{{{cp['predicate_only_zonemap']:,}}}",
        f"\\newcommand{{\\rseventeenCptcPtwoDec}}{{{cp['owner_intervals_c1_p2']:,}}}",
        f"\\newcommand{{\\rseventeenCptcAllDec}}{{{cp['all_matches_delta_b']:,}}}",
        f"\\newcommand{{\\rseventeenCptcOwnDec}}{{{cp['first_match_p1_delta_owner']:,}}}",
        f"\\newcommand{{\\rseventeenDyadicMtaTop}}{{{mt_dy['struct_q_ms']:.3f} ({mt_dy['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenDyadicCptcTop}}{{{cp_dy['struct_q_ms']:.3f} ({cp_dy['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenDyadicNezhaTop}}{{{nz_dy['struct_q_ms']:.3f} ({nz_dy['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenDyadicCamlTop}}{{{cm_dy['struct_q_ms']:.3f} ({cm_dy['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenDyadicHighkTop}}{{{hk_dy['struct_q_ms']:.3f} ({hk_dy['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenDyadicMtaBot}}{{{mt_dy['q1_q5_ms']:.2f} + {mt_dy['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenDyadicCptcBot}}{{{cp_dy['q1_q5_ms']:.2f} + {cp_dy['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenDyadicNezhaBot}}{{{nz_dy['q1_q5_ms']:.2f} + {nz_dy['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenDyadicCamlBot}}{{{cm_dy['q1_q5_ms']:.2f} + {cm_dy['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenDyadicHighkBot}}{{{hk_dy['q1_q5_ms']:.2f} + {hk_dy['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenBlkDyadicMtaTop}}{{{mt_bd['struct_q_ms']:.3f} ({mt_bd['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenBlkDyadicCptcTop}}{{{cp_bd['struct_q_ms']:.3f} ({cp_bd['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenBlkDyadicNezhaTop}}{{{nz_bd['struct_q_ms']:.3f} ({nz_bd['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenBlkDyadicCamlTop}}{{{cm_bd['struct_q_ms']:.3f} ({cm_bd['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenBlkDyadicHighkTop}}{{{hk_bd['struct_q_ms']:.3f} ({hk_bd['struct_ram_mib']:.2f})}}",
        f"\\newcommand{{\\rseventeenBlkDyadicMtaBot}}{{{mt_bd['q1_q5_ms']:.2f} + {mt_bd['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenBlkDyadicCptcBot}}{{{cp_bd['q1_q5_ms']:.2f} + {cp_bd['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenBlkDyadicNezhaBot}}{{{nz_bd['q1_q5_ms']:.2f} + {nz_bd['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenBlkDyadicCamlBot}}{{{cm_bd['q1_q5_ms']:.2f} + {cm_bd['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenBlkDyadicHighkBot}}{{{hk_bd['q1_q5_ms']:.2f} + {hk_bd['build_ms']:.2f}}}",
        f"\\newcommand{{\\rseventeenCamlDyadicRamRatio}}{{{cm_dy['struct_ram_mib'] / cm_dg['struct_ram_mib']:.1f}}}",
        f"\\newcommand{{\\rseventeenCamlDyadicStructSpeedup}}{{{cm_dy['struct_q_ms'] / cm_dg['struct_q_ms']:.1f}}}",
        f"\\newcommand{{\\rseventeenCamlBlkDyadicRamRatio}}{{{cm_dy['struct_ram_mib'] / cm_bd['struct_ram_mib']:.1f}}}",
        f"\\newcommand{{\\rseventeenNezhaBlkDyadicRamRatio}}{{{nz_dy['struct_ram_mib'] / nz_bd['struct_ram_mib']:.1f}}}",
    ]
    return "\n".join(lines) + "\n"


def run_all(work_dir: Path, results_dir: Path, out_json: Path, out_tex: Path) -> None:
    from cptc_transfer import D, W, WIDTH
    from feasible_parents import query_feasible_parents_factorized
    from r5_measure import CACHE_KIB
    from r14_extensions import (
        BucketBlockDagCtx,
        build_q5_dimension_arrays,
        build_q5_packet_predicates,
    )
    from unified_witness_store import UnifiedWitnessStore

    live = json.loads((results_dir / "r5_cptc.json").read_bytes())
    multi = json.loads((results_dir / "r5_stores.json").read_bytes())
    sealed_meta = json.loads((results_dir / "r5_sealed.json").read_bytes())
    matched_meta = json.loads((ROOT / "inputs/matched.json").read_bytes())["cases"]
    upgraded = work_dir / "upgraded"

    nz_raw_db = work_dir / "nezha/nezha.sqlite"
    nz_truth = json.loads((work_dir / "nezha/nezha_truth.json").read_bytes())

    with tempfile.TemporaryDirectory(prefix="r17_novelty_") as td_s:
        td = Path(td_s)
        dy_lib = _build_dyadic_lib(td)

        with closing(sqlite3.connect(nz_raw_db.resolve().as_uri() + "?mode=ro", uri=True)) as ndb:
            nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        nz_store_path = td / "nz_dir.sqlite"
        st = UnifiedWitnessStore.create(nz_store_path, enable_log_buckets=True, sub_group=4, cache_kib=65536)
        st.append("e1", nz_rows)
        st.build_directory_summaries()
        st.close()

        # --- Part 1: Projection Decode Ladder across all 8 stores ---
        ladder_cases = {}
        m_cptc = live["manifest"]
        ladder_cases["cptc"] = _audit_projection_ladder_one(
            upgraded / "cptc.sqlite", m_cptc["draw_order"],
            m_cptc["widths_us"], m_cptc["window_us"], m_cptc["slack_us"]
        )
        for cname in ("mta", "caml", "ait_fox", "ait_fox_full", "ait_rm", "ait_rm_full"):
            rec = multi["cases"][cname]
            ladder_cases[cname] = _audit_projection_ladder_one(
                upgraded / f"{cname}.sqlite", rec["roots"], rec["widths_us"], 30_000_000, 1_000_000
            )
        ladder_cases["nezha"] = _audit_projection_ladder_one(
            nz_store_path, [int(r) for r in nz_truth["roots"]],
            dict(nz_truth["uncertainty_us_by_source"]), 5_000_000, 1_000_000
        )

        # --- Part 2: C11 Dyadic Factorization vs. Block DAG across 5 cohorts ---
        cptc_pos = [
            int(aid) for aid in sealed_meta["manifest"]["draw_order"]
            if sealed_meta["receipts"]["P3"][str(aid)]["packets"] > 0
        ]
        workloads = [
            ("mta", upgraded / "mta.sqlite", dict(matched_meta["mta"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["mta"]["roots"]], W, D),
            ("cptc", upgraded / "cptc.sqlite", dict(WIDTH), cptc_pos, W, D),
            ("nezha", nz_store_path, dict(nz_truth["uncertainty_us_by_source"]),
             [int(r) for r in nz_truth["roots"]], 5_000_000, 1_000_000),
            ("caml", upgraded / "caml.sqlite", dict(matched_meta["caml"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["caml"]["roots"]], W, D),
        ]
        packed_cases = []
        for name, dir_p, widths, roots, win_us, slk_us in workloads:
            fps_list = []
            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_o:
                for aid in roots:
                    fps = query_feasible_parents_factorized(
                        st_o, aid, window=win_us, response_slack_us=slk_us, uncertainty_us=widths
                    )
                    if fps.total_edges > 0:
                        fps_list.append(fps)
            dag, u_keep, all_lids = _pack_dag_arrays(fps_list)
            packed_cases.append((name, dag, u_keep, all_lids))
        hk_dag, hk_keep, hk_lids = _make_highk_sparse_dag()
        packed_cases.append(("highk_sparse", hk_dag, hk_keep, hk_lids))

        dyadic_cohorts = {}
        for name, dag, u_keep, all_lids in packed_cases:
            tot_pkts = sum(dag["unit_counts"])
            tot_units = len(dag["unit_counts"])
            n_bkts = len(dag["bkt_offs"])
            tot_logs = len(dag["bkt_lids"])
            f_arr = array.array("q", [all_lids[i] for i in range(0, len(all_lids), 10)])
            dim_lids, dim_sev, dim_wval = build_q5_dimension_arrays(all_lids)
            pkt_keep, _ = build_q5_packet_predicates(dag["unit_counts"], u_keep)
            fl_id = array.array("q", [0] * max(1, tot_logs))
            fl_w = array.array("q", [0] * max(1, tot_logs))
            min_sev, min_cnt = 4, 2

            with BucketBlockDagCtx(dag) as dag_ctx:
                ref = dag_ctx.query(
                    f_arr, dim_lids, dim_sev, dim_wval,
                    unit_keep=u_keep, min_sev=min_sev, min_cnt=min_cnt, op_mask=31,
                    out_flat_lids=fl_id, out_flat_weights=fl_w,
                )
                ref_flat = sorted((int(fl_id[i]), int(fl_w[i])) for i in range(ref["distinct_parent_logs"]))
                s_ns, _ = dag_ctx.bench_ns(f_arr, dim_lids, dim_sev, dim_wval, unit_keep=u_keep,
                                           min_sev=min_sev, min_cnt=min_cnt, op_mask=5, n_reps=REPS)
                q15_ns, _ = dag_ctx.bench_ns(f_arr, dim_lids, dim_sev, dim_wval, unit_keep=u_keep,
                                             min_sev=min_sev, min_cnt=min_cnt, op_mask=31,
                                             out_flat_lids=fl_id, out_flat_weights=fl_w, n_reps=REPS)

            # Build & benchmark C11 Dyadic-FDB (median of 5 builds, 9 query reps)
            b_times = []
            vp = None
            for _ in range(5):
                if vp:
                    dy_lib.dyadic_fdb_free(vp)
                t0 = time.perf_counter()
                vp = dy_lib.dyadic_fdb_build(
                    tot_units, _i64p(dag["unit_counts"]),
                    _i64p(dag["unit_bkt_offs"]), _i64p(dag["unit_bkt_cnts"]), _i64p(dag["link_bkt_idx"]),
                    n_bkts, _i64p(dag["bkt_offs"]), _i64p(dag["bkt_cnts"]), _i64p(dag["bkt_lids"]),
                )
                b_times.append((time.perf_counter() - t0) * 1000.0)
                assert vp, f"dyadic_fdb_build failed on {name}"

            fl_id2 = array.array("q", [0] * max(1, tot_logs))
            fl_w2 = array.array("q", [0] * max(1, tot_logs))
            dout = _CDyadicOut()
            rc = dy_lib.dyadic_fdb_query(
                vp, _i8p(pkt_keep),
                len(f_arr), _i64p(f_arr),
                len(dim_lids), _i64p(dim_lids), _i32p(dim_sev), _i64p(dim_wval),
                min_sev, min_cnt, 31, _i64p(fl_id2), _i64p(fl_w2), C.byref(dout),
            )
            assert rc == 0
            # Verify 100% exact parity across all Q1-Q5 outputs + flat Q2!
            assert int(dout.total_edges) == ref["total_edges"]
            assert int(dout.max_unit_degree) == ref["max_unit_degree"]
            assert int(dout.distinct_parent_logs) == ref["distinct_parent_logs"]
            got_top = [(int(dout.top_log_ids[i]), int(dout.top_log_counts[i]))
                       for i in range(10) if dout.top_log_counts[i] > 0]
            assert got_top == ref["top_logs"], f"top_logs mismatch {name}: {got_top} vs {ref['top_logs']}"
            assert int(dout.semijoin_filtered_edges) == ref["semijoin_filtered_edges"]
            assert (int(dout.semijoin_top_log_id), int(dout.semijoin_top_log_count)) == ref["semijoin_top_log"]
            assert int(dout.q5_matched_pairs) == ref["q5_matched_pairs"]
            assert int(dout.q5_weighted_sum) == ref["q5_weighted_sum"]
            assert int(dout.q5_distinct_logs) == ref["q5_distinct_logs"]
            assert int(dout.q5_top_sev_tier) == ref["q5_top_sev_tier"]
            assert int(dout.q5_top_sev_sum) == ref["q5_top_sev_sum"]
            got_flat = sorted((int(fl_id2[i]), int(fl_w2[i])) for i in range(int(dout.distinct_parent_logs)))
            assert got_flat == ref_flat, f"flat Q2 mismatch {name}"

            dy_s_ns = dy_lib.dyadic_fdb_bench_ns(
                vp, _i8p(pkt_keep),
                len(f_arr), _i64p(f_arr),
                len(dim_lids), _i64p(dim_lids), _i32p(dim_sev), _i64p(dim_wval),
                min_sev, min_cnt, 5, C.cast(0, C.POINTER(C.c_int64)), C.cast(0, C.POINTER(C.c_int64)),
                REPS, C.byref(dout),
            )
            dy_q15_ns = dy_lib.dyadic_fdb_bench_ns(
                vp, _i8p(pkt_keep),
                len(f_arr), _i64p(f_arr),
                len(dim_lids), _i64p(dim_lids), _i32p(dim_sev), _i64p(dim_wval),
                min_sev, min_cnt, 31, _i64p(fl_id2), _i64p(fl_w2),
                REPS, C.byref(dout),
            )
            dy_lib.dyadic_fdb_free(vp)

            # Build & benchmark C11 Block-Dyadic Hybrid (median of 5 builds, 9 query reps)
            bd_times = []
            bd_vp = None
            for _ in range(5):
                if bd_vp:
                    dy_lib.block_dyadic_free(bd_vp)
                t0 = time.perf_counter()
                bd_vp = dy_lib.block_dyadic_build(
                    tot_units, _i64p(dag["unit_counts"]),
                    _i64p(dag["unit_bkt_offs"]), _i64p(dag["unit_bkt_cnts"]), _i64p(dag["link_bkt_idx"]),
                    n_bkts, _i64p(dag["bkt_offs"]), _i64p(dag["bkt_cnts"]), _i64p(dag["bkt_lids"]),
                )
                bd_times.append((time.perf_counter() - t0) * 1000.0)
                assert bd_vp, f"block_dyadic_build failed on {name}"

            fl_id3 = array.array("q", [0] * max(1, tot_logs))
            fl_w3 = array.array("q", [0] * max(1, tot_logs))
            bdout = _CDyadicOut()
            rc_bd = dy_lib.block_dyadic_query(
                bd_vp, _i32p(u_keep),
                len(f_arr), _i64p(f_arr),
                len(dim_lids), _i64p(dim_lids), _i32p(dim_sev), _i64p(dim_wval),
                min_sev, min_cnt, 31, _i64p(fl_id3), _i64p(fl_w3), C.byref(bdout),
            )
            assert rc_bd == 0
            assert int(bdout.total_edges) == ref["total_edges"]
            assert int(bdout.max_unit_degree) == ref["max_unit_degree"]
            assert int(bdout.distinct_parent_logs) == ref["distinct_parent_logs"]
            got_bd_top = [(int(bdout.top_log_ids[i]), int(bdout.top_log_counts[i]))
                          for i in range(10) if bdout.top_log_counts[i] > 0]
            assert got_bd_top == ref["top_logs"], f"block_dyadic top_logs mismatch {name}"
            assert int(bdout.semijoin_filtered_edges) == ref["semijoin_filtered_edges"]
            assert (int(bdout.semijoin_top_log_id), int(bdout.semijoin_top_log_count)) == ref["semijoin_top_log"]
            assert int(bdout.q5_matched_pairs) == ref["q5_matched_pairs"]
            assert int(bdout.q5_weighted_sum) == ref["q5_weighted_sum"]
            assert int(bdout.q5_distinct_logs) == ref["q5_distinct_logs"]
            assert int(bdout.q5_top_sev_tier) == ref["q5_top_sev_tier"]
            assert int(bdout.q5_top_sev_sum) == ref["q5_top_sev_sum"]
            got_bd_flat = sorted((int(fl_id3[i]), int(fl_w3[i])) for i in range(int(bdout.distinct_parent_logs)))
            assert got_bd_flat == ref_flat, f"block_dyadic flat Q2 mismatch {name}"

            bd_s_ns = dy_lib.block_dyadic_bench_ns(
                bd_vp, _i32p(u_keep),
                len(f_arr), _i64p(f_arr),
                len(dim_lids), _i64p(dim_lids), _i32p(dim_sev), _i64p(dim_wval),
                min_sev, min_cnt, 5, C.cast(0, C.POINTER(C.c_int64)), C.cast(0, C.POINTER(C.c_int64)),
                REPS, C.byref(bdout),
            )
            bd_q15_ns = dy_lib.block_dyadic_bench_ns(
                bd_vp, _i32p(u_keep),
                len(f_arr), _i64p(f_arr),
                len(dim_lids), _i64p(dim_lids), _i32p(dim_sev), _i64p(dim_wval),
                min_sev, min_cnt, 31, _i64p(fl_id3), _i64p(fl_w3),
                REPS, C.byref(bdout),
            )
            dy_lib.block_dyadic_free(bd_vp)

            bm = float(median(b_times))
            bd_bm = float(median(bd_times))
            dyadic_cohorts[name] = {
                "total_edges": int(ref["total_edges"]),
                "total_events": int(tot_pkts),
                "n_units": int(tot_units),
                "n_buckets": int(n_bkts),
                "bucket_block_dag": {
                    "build_ms": 0.0,
                    "struct_q_ms": round(s_ns / 1e6, 4),
                    "q1_q5_ms": round(q15_ns / 1e6, 4),
                    "total_q1_q5_ms": round(q15_ns / 1e6, 4),
                    "struct_ram_mib": round(ref["struct_ram_bytes"] / (1024 * 1024), 4),
                    "ram_mib": round(ref["ram_bytes"] / (1024 * 1024), 4),
                    "struct_links": int(ref["n_struct_links"]),
                },
                "block_dyadic_fdb": {
                    "build_ms": round(bd_bm, 4),
                    "struct_q_ms": round(bd_s_ns / 1e6, 4),
                    "q1_q5_ms": round(bd_q15_ns / 1e6, 4),
                    "total_q1_q5_ms": round(bd_bm + bd_q15_ns / 1e6, 4),
                    "struct_ram_mib": round(int(bdout.struct_ram_bytes) / (1024 * 1024), 4),
                    "ram_mib": round(int(bdout.ram_bytes) / (1024 * 1024), 4),
                    "struct_links": int(bdout.n_struct_links),
                    "elementary_runs": int(bdout.n_groups_or_runs),
                },
                "dyadic_bkt_fdb": {
                    "build_ms": round(bm, 4),
                    "struct_q_ms": round(dy_s_ns / 1e6, 4),
                    "q1_q5_ms": round(dy_q15_ns / 1e6, 4),
                    "total_q1_q5_ms": round(bm + dy_q15_ns / 1e6, 4),
                    "struct_ram_mib": round(int(dout.struct_ram_bytes) / (1024 * 1024), 4),
                    "ram_mib": round(int(dout.ram_bytes) / (1024 * 1024), 4),
                    "struct_links": int(dout.n_struct_links),
                    "elementary_runs": int(dout.n_groups_or_runs),
                },
            }

    payload = {
        "experiment": "projection_decode_ladder_and_dyadic_factorization_controls",
        "c_source": "experiments/dyadic_fdb_xeon.c",
        "c_source_sha256": sha256_file(C_FILE),
        "driver_sha256": {
            "r17_novelty_controls.py": sha256_file(Path(__file__).resolve()),
            "dyadic_fdb_xeon.c": sha256_file(C_FILE),
        },
        "compile_flags": "-std=c11 -O3 -Wall -Wextra -Werror",
        "projection_ladder": {
            "stores_audited": len(ladder_cases),
            "active_alert_key_instances": sum(c["active_alert_key_instances"] for c in ladder_cases.values()),
            "p2_certified_blocks_oracle_verified": sum(
                c["p2_certified_blocks_oracle_verified"] for c in ladder_cases.values()
            ),
            "cases": ladder_cases,
        },
        "dyadic_factorization": {
            "baseline_reference": "Tziavelis et al., PVLDB 2021 (coordinate-compressed dyadic interval tree + Proposition 1 log buckets)",
            "cohorts": dyadic_cohorts,
        },
    }
    out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    out_tex.write_text(render_tex(payload), encoding="utf-8")
    print(f"Wrote {out_json} and {out_tex} successfully.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work-dir", type=Path, default=ROOT / "work")
    ap.add_argument("--results", type=Path, default=ROOT / "results")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tex", type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        data = json.loads(args.out.read_bytes())
        if sha256_file(C_FILE) != data["c_source_sha256"]:
            raise ValueError("dyadic_fdb_xeon.c SHA-256 mismatch against results/r17_novelty_controls.json")
        assert data["projection_ladder"]["active_alert_key_instances"] == 518
        for cname, cinfo in data["projection_ladder"]["cases"].items():
            d = cinfo["decoded_blocks_by_projection"]
            assert d["first_match_p1_delta_owner"] <= d["owner_intervals_c1_p2"] <= d["predicate_only_zonemap"], cname
            assert d["pair_count_delta_f"] <= d["all_matches_delta_b"] <= d["predicate_only_zonemap"], cname
        expected = render_tex(data)
        actual = args.tex.read_text(encoding="utf-8")
        if actual != expected:
            raise ValueError(f"Generated TeX mismatch in {args.tex}")
        return
    run_all(args.work_dir, args.results, args.out, args.tex)


if __name__ == "__main__":
    main()
