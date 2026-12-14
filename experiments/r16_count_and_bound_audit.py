"""Per-(alert, key) decode-bound audit and real-store scalar COUNT(*) ablation (Delta_B vs. Delta_f).

Addresses two direct empirical questions across the real SQLite witness stores:
  1. Per-(alert, key) decode-bound audit (Lemma 1 / Theorems 1--2):
     Across every tested alert and every active event key in CPTC, MTA, Nezha,
     CAM-LDS, AIT Fox (window & full), and AIT RM (window & full), reconstructs
     the exact candidate blocks B, excess overlap B_ov, bucket count K, transition
     sets Delta_owner, Delta_f, and Delta_B, and failed block counts B_f(psi)
     (k >= 3 and b < c with (b, c] cap Delta_psi != empty), verifying 0 violations of:
       B_f(psi) <= min{B, |Delta_psi| + B_ov} <= min{B, 2K + B_ov}.
  2. Direct scalar COUNT(*) ablation on real SQLite witness stores (CPTC, MTA,
     Nezha, CAM-LDS) in compiled C11 (-O3 -std=c11 -lsqlite3):
     On the identical alert batches, compares driving COUNT(*) by:
       - Always-Decode (decodes `blocks.exact` LEB128 on every block with k >= 3, b < c),
       - Membership transitions Delta_B (decodes only when (b, c] cap Delta_B != empty),
       - Net-count transitions Delta_f (decodes only when (b, c] cap Delta_f != empty),
     reporting transition counts, decoded blocks, exact scalar pair-count parity Z,
     and batch execution latency (ms).

Supports `--check` mode for `verify.py`.
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import defaultdict
from contextlib import closing
import ctypes
import hashlib
import heapq
import json
import os
from pathlib import Path
import shlex
import sqlite3
from statistics import median
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from time_varint import decode as decode_exact_ts
from unified_witness_store import UnifiedWitnessStore

I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1

BLOCK_SQL = """
SELECT g,lo,hi,dir_n,dir_port FROM blocks INDEXED BY blocks_directory
WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?
"""

C_COUNT_RUNNER = r"""
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Public SQLite3 C ABI forward declarations (builds directly against libsqlite3.so.0). */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef long long sqlite3_int64;
enum { SQLITE_OK = 0, SQLITE_ROW = 100, SQLITE_OPEN_READONLY = 0x00000001, SQLITE_OPEN_NOMUTEX = 0x00008000 };
extern int sqlite3_open_v2(const char *, sqlite3 **, int, const char *);
extern int sqlite3_close_v2(sqlite3 *);
extern int sqlite3_prepare_v2(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
extern int sqlite3_exec(sqlite3 *, const char *, int (*)(void *, int, char **, char **), void *, char **);
extern int sqlite3_finalize(sqlite3_stmt *);
extern int sqlite3_reset(sqlite3_stmt *);
extern int sqlite3_bind_int64(sqlite3_stmt *, int, sqlite3_int64);
extern int sqlite3_step(sqlite3_stmt *);
extern int sqlite3_column_bytes(sqlite3_stmt *, int);
extern const void *sqlite3_column_blob(sqlite3_stmt *, int);

/* Decode blocks.exact (int64_le base + count-1 unsigned LEB128 deltas) and sum f(t_i). */
static int64_t eval_decoded_blob(const uint8_t *blob, int blob_len, int k,
                                 const int64_t *cuts, const int64_t *weights, int m) {
  if (k <= 0 || blob_len < 8) return 0;
  int64_t cur = 0;
  memcpy(&cur, blob, 8);
  const uint8_t *p = blob + 8;
  const uint8_t *end = blob + blob_len;
  int64_t total = 0;
  int j = 0;
  for (int s = 0; s < k; ++s) {
    if (s > 0) {
      uint64_t d = 0;
      unsigned shift = 0;
      while (p < end) {
        uint8_t byte = *p++;
        d |= (uint64_t)(byte & 0x7Fu) << shift;
        if (!(byte & 0x80u)) break;
        shift += 7;
      }
      cur += (int64_t)d;
    }
    while (j < m && cuts[j] <= cur) ++j;
    total += weights[j];
  }
  return total;
}

static inline int64_t eval_tick(int64_t t, const int64_t *cuts, const int64_t *weights, int m) {
  int lo = 0, hi = m;
  while (lo < hi) {
    int mid = lo + (hi - lo) / 2;
    if (cuts[mid] <= t) lo = mid + 1;
    else hi = mid;
  }
  return weights[lo];
}

/* Evaluates a batch of pre-probed block descriptors against SQLite `blocks.exact`
 * on demand. Mode 0 = certified by `cuts/weights` (Delta_B or Delta_f);
 * Mode 1 = always decode blocks with k >= 3 and lo < hi. */
int64_t run_batch_count(
    const char *db_path,
    int n_tasks,
    const int *task_blk_off,
    const int *task_blk_cnt,
    const int *task_cut_off,
    const int *task_cut_cnt,
    const int64_t *blk_g,
    const int64_t *blk_lo,
    const int64_t *blk_hi,
    const int *blk_k,
    const int64_t *all_cuts,
    const int64_t *all_weights,
    int always_decode,
    int *decoded_out) {
  sqlite3 *db = NULL;
  if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, NULL) != SQLITE_OK) {
    if (db) sqlite3_close_v2(db);
    return -1;
  }
  sqlite3_exec(db, "PRAGMA cache_size=-65536; PRAGMA mmap_size=0; BEGIN;", NULL, NULL, NULL);
  sqlite3_stmt *st_exact = NULL;
  if (sqlite3_prepare_v2(db, "SELECT t FROM exact WHERE g=?", -1, &st_exact, NULL) != SQLITE_OK) {
    sqlite3_close_v2(db);
    return -2;
  }

  int64_t z_sum = 0;
  int dec = 0;
  for (int t = 0; t < n_tasks; ++t) {
    const int b0 = task_blk_off[t], bn = task_blk_cnt[t];
    const int64_t *cuts = all_cuts + task_cut_off[t];
    const int64_t *weights = all_weights + task_cut_off[t];
    const int m = task_cut_cnt[t]; /* weights has m + 1 entries */

    int cur_j = 0;
    for (int bi = 0; bi < bn; ++bi) {
      const int idx = b0 + bi;
      const int64_t g = blk_g[idx], lo = blk_lo[idx], hi = blk_hi[idx];
      const int k = blk_k[idx];
      if (k <= 0) continue;
      if (k == 1) {
        z_sum += eval_tick(lo, cuts, weights, m);
        continue;
      }
      if (lo == hi) {
        z_sum += (int64_t)k * eval_tick(lo, cuts, weights, m);
        continue;
      }
      if (k == 2) {
        z_sum += eval_tick(lo, cuts, weights, m) + eval_tick(hi, cuts, weights, m);
        continue;
      }
      while (cur_j < m && cuts[cur_j] <= lo) ++cur_j;
      int straddles = (cur_j < m && cuts[cur_j] <= hi);
      if (!always_decode && !straddles) {
        z_sum += (int64_t)k * weights[cur_j];
      } else {
        dec++;
        sqlite3_reset(st_exact);
        sqlite3_bind_int64(st_exact, 1, g);
        if (sqlite3_step(st_exact) == SQLITE_ROW) {
          const uint8_t *blob = (const uint8_t *)sqlite3_column_blob(st_exact, 0);
          int blen = sqlite3_column_bytes(st_exact, 0);
          z_sum += eval_decoded_blob(blob, blen, k, cuts, weights, m);
        }
      }
    }
  }
  sqlite3_finalize(st_exact);
  sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
  sqlite3_close_v2(db);
  if (decoded_out) *decoded_out = dec;
  return z_sum;
}
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def merged_ranges(windows):
    ranges = []
    for low, high in sorted(windows):
        if ranges and low <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(high, ranges[-1][1]))
        else:
            ranges.append((low, high))
    return ranges


def compute_excess_overlap(spans: list[tuple[int, int]]) -> int:
    if not spans:
        return 0
    ordered = sorted(spans)
    clusters = 0
    cur_hi = None
    for lo, hi in ordered:
        if cur_hi is None or lo > cur_hi:
            clusters += 1
            cur_hi = hi
        else:
            if hi > cur_hi:
                cur_hi = hi
    return len(ordered) - clusters


def compile_transitions(buckets: list[tuple[int, int, tuple[int, int], int]]):
    """Given K buckets `(w_lo, w_hi, min_owner_key, bucket_size)`, compile:
      - `delta_b`: sorted ticks where active bucket set changes, plus run weights
      - `delta_f`: sorted ticks where net active log count f(t) changes, plus run weights
      - `delta_owner`: sorted ticks where min owner switches
    """
    if not buckets:
        return [], [0], [], [0], []
    ins = defaultdict(list)
    rem = defaultdict(list)
    ticks_set = set()
    for q_ix, (lo, hi, okey, sz) in enumerate(buckets):
        ins[lo].append((q_ix, okey, hi, sz))
        rem[hi + 1].append((q_ix, sz))
        ticks_set.add(lo)
        ticks_set.add(hi + 1)
    ticks = sorted(ticks_set)

    cuts_b = []
    weights_b = [0]
    cuts_owner = []
    active_heap = []
    cur_f = 0
    prev_owner = None
    active_set = set()

    for t in ticks:
        changed_b = False
        for q_ix, sz in rem.get(t, ()):
            if q_ix in active_set:
                active_set.remove(q_ix)
                cur_f -= sz
                changed_b = True
        for q_ix, okey, hi, sz in ins.get(t, ()):
            active_set.add(q_ix)
            cur_f += sz
            heapq.heappush(active_heap, (okey, hi, q_ix))
            changed_b = True
        while active_heap and active_heap[0][2] not in active_set:
            heapq.heappop(active_heap)
        cur_owner = active_heap[0][0] if active_heap else None
        if changed_b:
            cuts_b.append(t)
            weights_b.append(cur_f)
        if cur_owner != prev_owner:
            cuts_owner.append(t)
            prev_owner = cur_owner

    assert weights_b[-1] == 0
    cuts_f = []
    weights_f = [0]
    for j, t in enumerate(cuts_b):
        nxt = weights_b[j + 1]
        if nxt != weights_f[-1]:
            cuts_f.append(t)
            weights_f.append(nxt)
    assert weights_f[-1] == 0
    return cuts_b, weights_b, cuts_f, weights_f, cuts_owner


def count_straddling_blocks(blocks: list[tuple[int, int, int, int]], cuts: list[int]) -> int:
    """Count blocks with k >= 3 and lo < hi having (lo, hi] cap cuts != empty."""
    failed = 0
    for _g, lo, hi, k in blocks:
        if k >= 3 and lo < hi:
            ix = bisect_right(cuts, lo)
            if ix < len(cuts) and cuts[ix] <= hi:
                failed += 1
    return failed


def audit_store(case: str, db_path: Path, roots: list[int], widths: dict[str, int],
                window: int, slack: int, lib=None) -> dict:
    alert_key_instances = 0
    bound_violations = 0
    max_k = 0
    max_b = 0
    max_bov = 0
    sum_b_visits = 0
    sum_b_decodable = 0  # k >= 3 and lo < hi
    sum_delta_owner = 0
    sum_delta_f = 0
    sum_delta_b = 0
    sum_bf_owner = 0
    sum_bf_f = 0
    sum_bf_b = 0
    equal_cancel_ticks = 0
    total_pairs_exact = 0

    # Buffers for C11 SQLite COUNT(*) timing
    task_blk_off, task_blk_cnt = [], []
    task_cutb_off, task_cutb_cnt = [], []
    task_cutf_off, task_cutf_cnt = [], []
    blk_g_all, blk_lo_all, blk_hi_all, blk_k_all = [], [], [], []
    cutb_all, wb_all = [], []
    cutf_all, wf_all = [], []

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

            # Group compatible logs into exact equivalence buckets (peer, port, s_l, d_l)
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
                    wild_bkts.append((e - window, f + slack, (obs, min(lids)), len(lids)))

                all_win_ranges = []
                specific_ports = {pt for pt in by_port if pt is not None}
                port_bkts = {None: wild_bkts}
                for pt in specific_ports:
                    lst = list(wild_bkts)
                    for (obs, d_l), lids in by_port[pt].items():
                        e, f = max(start, obs), min(end, obs + d_l)
                        lst.append((e - window, f + slack, (obs, min(lids)), len(lids)))
                    port_bkts[pt] = lst
                for lst in port_bkts.values():
                    for lo_w, hi_w, _, _ in lst:
                        all_win_ranges.append((lo_w, hi_w))
                ranges = merged_ranges(all_win_ranges)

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

                # Partition candidate blocks by event key `(host, lpeer, schedule_port)`
                blocks_by_key = defaultdict(list)
                for gid, lo, hi, n, bport in rows.values():
                    if not n:
                        continue
                    sched_port = bport if bport in specific_ports else None
                    blocks_by_key[sched_port].append((gid, lo, hi, n))

                for sched_port, blks in blocks_by_key.items():
                    blks.sort(key=lambda x: (x[1], x[2], x[0]))
                    bkts = port_bkts[sched_port]
                    K = len(bkts)
                    B = len(blks)
                    b_ov = compute_excess_overlap([(b[1], b[2]) for b in blks])
                    cuts_b, wb, cuts_f, wf, cuts_own = compile_transitions(bkts)

                    bf_own = count_straddling_blocks(blks, cuts_own)
                    bf_f = count_straddling_blocks(blks, cuts_f)
                    bf_b = count_straddling_blocks(blks, cuts_b)

                    # Check Lemma 1(3) / Theorem 1--2 per-(alert, key) decode bounds!
                    for delta_len, bf in ((len(cuts_own), bf_own),
                                          (len(cuts_f), bf_f),
                                          (len(cuts_b), bf_b)):
                        if bf > min(B, delta_len + b_ov) or delta_len > 2 * K:
                            bound_violations += 1

                    # Verify exact Python pair count from `blocks.exact`
                    for gid, lo, hi, n in blks:
                        if n == 1:
                            ix = bisect_right(cuts_f, lo)
                            total_pairs_exact += wf[ix]
                        elif lo == hi:
                            ix = bisect_right(cuts_f, lo)
                            total_pairs_exact += n * wf[ix]
                        elif n == 2:
                            total_pairs_exact += wf[bisect_right(cuts_f, lo)] + wf[bisect_right(cuts_f, hi)]
                        else:
                            ix = bisect_right(cuts_f, lo)
                            if not (ix < len(cuts_f) and cuts_f[ix] <= hi):
                                total_pairs_exact += n * wf[ix]
                            else:
                                blob, = db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                                for ts in decode_exact_ts(blob, lo, hi, n):
                                    total_pairs_exact += wf[bisect_right(cuts_f, ts)]

                    alert_key_instances += 1
                    max_k = max(max_k, K)
                    max_b = max(max_b, B)
                    max_bov = max(max_bov, b_ov)
                    sum_b_visits += B
                    sum_b_decodable += sum(1 for _, lo, hi, n in blks if n >= 3 and lo < hi)
                    sum_delta_owner += len(cuts_own)
                    sum_delta_f += len(cuts_f)
                    sum_delta_b += len(cuts_b)
                    equal_cancel_ticks += (len(cuts_b) - len(cuts_f))
                    sum_bf_owner += bf_own
                    sum_bf_f += bf_f
                    sum_bf_b += bf_b

                    # Append task for C11 SQLite COUNT(*) timing
                    task_blk_off.append(len(blk_g_all))
                    task_blk_cnt.append(B)
                    for gid, lo, hi, n in blks:
                        blk_g_all.append(gid)
                        blk_lo_all.append(lo)
                        blk_hi_all.append(hi)
                        blk_k_all.append(n)

                    task_cutb_off.append(len(cutb_all))
                    task_cutb_cnt.append(len(cuts_b))
                    cutb_all.extend(cuts_b)
                    # Pad so weights slice at same offset has m + 1 entries
                    wb_all.extend(wb)
                    if len(cutb_all) < len(wb_all):
                        cutb_all.append(I64_MAX)

                    task_cutf_off.append(len(cutf_all))
                    task_cutf_cnt.append(len(cuts_f))
                    cutf_all.extend(cuts_f)
                    wf_all.extend(wf)
                    if len(cutf_all) < len(wf_all):
                        cutf_all.append(I64_MAX)

    if bound_violations != 0:
        raise AssertionError(f"{case}: found {bound_violations} decode-bound violations!")

    timing = None
    if lib is not None and task_blk_off:
        n_tasks = len(task_blk_off)
        c_int_p = ctypes.POINTER(ctypes.c_int)
        c_i64_p = ctypes.POINTER(ctypes.c_int64)

        def i32_arr(seq):
            return (ctypes.c_int * len(seq))(*seq)

        def i64_arr(seq):
            return (ctypes.c_int64 * len(seq))(*seq)

        a_boff = i32_arr(task_blk_off)
        a_bcnt = i32_arr(task_blk_cnt)
        a_cboff = i32_arr(task_cutb_off)
        a_cbcnt = i32_arr(task_cutb_cnt)
        a_cfoff = i32_arr(task_cutf_off)
        a_cfcnt = i32_arr(task_cutf_cnt)
        a_bg = i64_arr(blk_g_all)
        a_blo = i64_arr(blk_lo_all)
        a_bhi = i64_arr(blk_hi_all)
        a_bk = i32_arr(blk_k_all)
        a_cb = i64_arr(cutb_all)
        a_wb = i64_arr(wb_all)
        a_cf = i64_arr(cutf_all)
        a_wf = i64_arr(wf_all)
        db_bytes = str(db_path.resolve()).encode("utf-8")

        def run_mode(mode_name: str):
            dec = ctypes.c_int(0)
            if mode_name == "always":
                z = lib.run_batch_count(
                    db_bytes, n_tasks, a_boff, a_bcnt, a_cfoff, a_cfcnt,
                    a_bg, a_blo, a_bhi, a_bk, a_cf, a_wf, 1, ctypes.byref(dec)
                )
            elif mode_name == "delta_b":
                z = lib.run_batch_count(
                    db_bytes, n_tasks, a_boff, a_bcnt, a_cboff, a_cbcnt,
                    a_bg, a_blo, a_bhi, a_bk, a_cb, a_wb, 0, ctypes.byref(dec)
                )
            else:
                z = lib.run_batch_count(
                    db_bytes, n_tasks, a_boff, a_bcnt, a_cfoff, a_cfcnt,
                    a_bg, a_blo, a_bhi, a_bk, a_cf, a_wf, 0, ctypes.byref(dec)
                )
            if z != total_pairs_exact:
                raise ValueError(f"{case}/{mode_name}: C11 count {z} != exact {total_pairs_exact}")
            return int(dec.value)

        dec_always = run_mode("always")
        dec_b = run_mode("delta_b")
        dec_f = run_mode("delta_f")
        assert dec_b == sum_bf_b and dec_f == sum_bf_f and dec_always == sum_b_decodable

        modes = ["always", "delta_b", "delta_f"]
        samples = {m: [] for m in modes}
        for r in range(-2, 11):
            for ix in range(3):
                m = modes[(r + ix + 9) % 3]
                t0 = time.perf_counter_ns()
                _ = run_mode(m)
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                if r >= 0:
                    samples[m].append(dt_ms)
        timing = {
            "always_decode_ms": round(median(samples["always"]), 3),
            "delta_b_ms": round(median(samples["delta_b"]), 3),
            "delta_f_ms": round(median(samples["delta_f"]), 3),
        }

    return {
        "tested_alerts": len(roots),
        "active_alert_key_instances": alert_key_instances,
        "decode_bound_violations": bound_violations,
        "max_K_per_alert_key": max_k,
        "max_B_per_alert_key": max_b,
        "max_Bov_per_alert_key": max_bov,
        "total_block_visits": sum_b_visits,
        "decodable_k3_blocks": sum_b_decodable,
        "sum_transitions": {
            "delta_owner": sum_delta_owner,
            "delta_f": sum_delta_f,
            "delta_b": sum_delta_b,
            "cancelled_membership_ticks": equal_cancel_ticks,
        },
        "sum_decoded_blocks": {
            "owner": sum_bf_owner,
            "pair_count_delta_f": sum_bf_f,
            "full_set_delta_b": sum_bf_b,
        },
        "total_pairs_Z": total_pairs_exact,
        "sqlite_c11_count_batch_ms": timing,
    }


def render_tex(data: dict) -> str:
    tot_ak = data["totals"]["active_alert_key_instances"]
    viol = data["totals"]["decode_bound_violations"]
    cam = data["cases"]["caml"]
    return "\n".join([
        f"\\newcommand{{\\rsixteenAlertKeyInstances}}{{{tot_ak:,}}}",
        f"\\newcommand{{\\rsixteenBoundViolations}}{{{viol}}}",
        f"\\newcommand{{\\rsixteenCamMaxKPerKey}}{{{cam['max_K_per_alert_key']}}}",
        f"\\newcommand{{\\rsixteenCamMaxBPerKey}}{{{cam['max_B_per_alert_key']}}}",
    ]) + "\n"


def build_c_lib(td: Path):
    c_path = td / "count_runner.c"
    so_path = td / "count_runner.so"
    c_path.write_text(C_COUNT_RUNNER, encoding="utf-8")
    cc_cmd = [
        *shlex.split(os.environ.get("CC", "gcc")),
        *shlex.split(os.environ.get("CFLAGS", "")),
        "-std=c11", "-O3", "-shared", "-fPIC",
        str(c_path), "-L/usr/lib/x86_64-linux-gnu", "-Wl,-l:libsqlite3.so.0", "-o", str(so_path),
    ]
    subprocess.run(cc_cmd, check=True)
    lib = ctypes.CDLL(str(so_path))
    lib.run_batch_count.restype = ctypes.c_int64
    lib.run_batch_count.argtypes = [
        ctypes.c_char_p, ctypes.c_int,
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.c_int, ctypes.POINTER(ctypes.c_int),
    ]
    return lib


def run_audit(work_dir: Path, results_dir: Path, out_json: Path, out_tex: Path) -> None:
    live = json.loads((results_dir / "r5_cptc.json").read_bytes())
    multi = json.loads((results_dir / "r5_stores.json").read_bytes())
    upgraded = work_dir / "upgraded"

    with tempfile.TemporaryDirectory(prefix="r16_audit_") as td_s:
        td = Path(td_s)
        lib = build_c_lib(td)

        # Materialize Nezha upgraded witness store identically to R13-F
        nz_raw_db = work_dir / "nezha" / "nezha.sqlite"
        nz_truth = json.loads((work_dir / "nezha" / "nezha_truth.json").read_bytes())
        with closing(sqlite3.connect(nz_raw_db.resolve().as_uri() + "?mode=ro", uri=True)) as ndb:
            nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        nz_store_path = td / "nz_dir.sqlite"
        st = UnifiedWitnessStore.create(nz_store_path, enable_log_buckets=True, sub_group=4, cache_kib=65536)
        st.append("e1", nz_rows)
        st.build_directory_summaries()
        st.close()

        cases = {}
        # 1. CPTC
        m_cptc = live["manifest"]
        cases["cptc"] = audit_store(
            "cptc", upgraded / "cptc.sqlite", m_cptc["draw_order"],
            m_cptc["widths_us"], m_cptc["window_us"], m_cptc["slack_us"], lib=lib
        )
        # 2. Multi-dataset stores (mta, caml, ait_fox, ait_fox_full, ait_rm, ait_rm_full)
        for cname in ("mta", "caml", "ait_fox", "ait_fox_full", "ait_rm", "ait_rm_full"):
            rec = multi["cases"][cname]
            use_lib = lib if cname in ("mta", "caml") else None
            cases[cname] = audit_store(
                cname, upgraded / f"{cname}.sqlite", rec["roots"],
                rec["widths_us"], 30_000_000, 1_000_000, lib=use_lib
            )
        # 3. Nezha Kubernetes
        cases["nezha"] = audit_store(
            "nezha", nz_store_path, [int(r) for r in nz_truth["roots"]],
            dict(nz_truth["uncertainty_us_by_source"]), 5_000_000, 1_000_000, lib=lib
        )

    totals = {
        "stores_audited": len(cases),
        "tested_alerts_total": sum(c["tested_alerts"] for c in cases.values()),
        "active_alert_key_instances": sum(c["active_alert_key_instances"] for c in cases.values()),
        "decode_bound_violations": sum(c["decode_bound_violations"] for c in cases.values()),
    }
    payload = {
        "audit": "per_alert_key_decode_bound_and_real_store_count_ablation",
        "totals": totals,
        "cases": cases,
    }
    out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    out_tex.write_text(render_tex(payload), encoding="utf-8")
    print(f"Audited {totals['active_alert_key_instances']} (alert, key) instances across "
          f"{totals['stores_audited']} stores: {totals['decode_bound_violations']} violations.")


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
        if data["totals"]["decode_bound_violations"] != 0:
            raise ValueError("Nonzero decode-bound violations recorded!")
        for cname, cdata in data["cases"].items():
            if cdata["decode_bound_violations"] != 0:
                raise ValueError(f"{cname} recorded decode-bound violations!")
        expected = render_tex(data)
        actual = args.tex.read_text(encoding="utf-8")
        if actual != expected:
            raise ValueError(f"Generated TeX mismatch in {args.tex}")
        return
    run_audit(args.work_dir, args.results, args.out, args.tex)


if __name__ == "__main__":
    main()
