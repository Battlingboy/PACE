"""Native DuckDB 1.5.6 C11 Vectorized TABLE_SCAN Operator & Multi-Dataset PBDS/Sweep Evaluation.

Evaluates projection-aware block certification inside DuckDB 1.5.6's native C++ vectorized
query execution pipeline (`TABLE_SCAN -> HASH_GROUP_BY / WINDOW / TOP_N`) via DuckDB's
official C Table Function ABI (`experiments/duck_table_scan.c`), across six real public
storage cohorts spanning 17.4K to 1.95M rows (925 tested alerts):
  - CAM-LDS (73,810 rows, 48 alerts, 15.85B pairs)
  - CPTC 2018 Draw 1 (406,409 rows, 512 alerts)
  - Nezha Kubernetes Online Boutique (195,473 rows, 256 alerts)
  - AIT Fox full archive (1,949,733 rows, 34 alerts)
  - AIT RM full archive (573,245 rows, 27 alerts)
  - MTA unrepeated packet trace (17,380 rows, 48 alerts)

Across three representative analytical SQL queries executed inside DuckDB 1.5.6:
  1. Q_cnt : Per-alert witness pair-count rollup (`COUNT(*)`, Theorem 2 Delta_f)
  2. Q_top : Per-alert Top-10 first-match root-cause log triage (Theorem 1 Delta_owner)
  3. Q_c4  : Per-alert +/-0.5s clock-offset survival audit (Proposition 3 C_4^str & C_4^wk)

Compares five plans under identical single-thread Xeon core-4 timing (2 GB RAM):
  - Native DuckDB 1.5.6 SQL (gifted Proposition 1 pre-aggregated log buckets)
  - DuckDB TABLE_SCAN Mode 0: Zone Map [24] (multi-range active-window pruning)
  - DuckDB TABLE_SCAN Mode 1: Oracle PBDS [26] (gifted zero-cost exact 1-bit join-provenance bitmap)
  - DuckDB TABLE_SCAN Mode 2: Zone Map + Active-Set Sweep (Delta_B)
  - DuckDB TABLE_SCAN Mode 3: Projection-Aware Certification (Delta_f, Delta_owner, Prop. 3)

Also benchmarks single-alert `PREPARE` / `EXECUTE` Q_cnt (`witness_single_count_scan`) to
isolate native C++ TABLE_SCAN pushdown against external `parquet_metadata()` fallback (`r19`).
Asserts 100% exact row-by-row output parity (0 oracle mismatches across all 925 alerts x 3
queries x 5 plans = 13,875 checks) and supports `--check` mode for `verify.py`.
"""
from __future__ import annotations

import argparse
import array
from collections import Counter, defaultdict
from contextlib import closing
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shlex
import sqlite3
from statistics import median
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

C_FILE = HERE / "duck_table_scan.c"
BETA_US = 500_000
REPS = 7


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ptr(arr, ctype):
    if arr is None or len(arr) == 0:
        return C.cast(0, C.POINTER(ctype))
    return C.cast(arr.buffer_info()[0], C.POINTER(ctype))


def _compile_duck_scan_lib(td: Path) -> C.CDLL:
    so_path = td / "duck_table_scan.so"
    cc_cmd = [
        *shlex.split(os.environ.get("CC", "gcc")),
        *shlex.split(os.environ.get("CFLAGS", "")),
        "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror",
        "-shared", "-fPIC", str(C_FILE), "-ldl", "-o", str(so_path),
    ]
    subprocess.run(cc_cmd, check=True)

    lib = C.CDLL(str(so_path))
    I64P = C.POINTER(C.c_int64)
    I32P = C.POINTER(C.c_int32)
    U64P = C.POINTER(C.c_uint64)
    U32P = C.POINTER(C.c_uint32)
    U8P = C.POINTER(C.c_uint8)
    DBLP = C.POINTER(C.c_double)

    lib.duck_op_init_session.argtypes = [C.c_char_p]
    lib.duck_op_init_session.restype = C.c_int
    lib.duck_op_close_session.argtypes = []
    lib.duck_op_close_session.restype = C.c_int
    lib.duck_op_exec_sql.argtypes = [C.c_char_p]
    lib.duck_op_exec_sql.restype = C.c_int
    lib.duck_op_explain_json.argtypes = [C.c_char_p, C.c_char_p, C.c_int32]
    lib.duck_op_explain_json.restype = C.c_int
    lib.duck_op_load_dataset.argtypes = [
        C.c_int,
        C.c_int32, I64P, I64P, I32P, I32P,
        C.c_int32, I32P,
        C.c_int32, I32P, I32P, I32P, I32P, I32P, I32P,
        C.c_int32, I32P, I32P, I64P, I64P, I64P,
        C.c_int32, I32P, I32P, I64P, I64P, U64P, U32P,
        C.c_uint64, U8P,
        C.c_int64, C.c_int64, C.c_int64, C.c_int64, C.c_int64,
    ]
    lib.duck_op_load_dataset.restype = C.c_int
    lib.duck_op_query_rows.argtypes = [
        C.c_char_p, C.c_int,
        I64P, I64P, I64P, C.c_int64,
        I64P, DBLP, DBLP, I64P, I64P, I64P, I64P,
    ]
    lib.duck_op_query_rows.restype = C.c_int
    lib.duck_op_bench_single_alert_count.argtypes = [
        C.c_int, C.c_int, I64P, C.c_int32,
        I64P, DBLP, DBLP, I64P,
    ]
    lib.duck_op_bench_single_alert_count.restype = C.c_int
    return lib


def _compute_full_decode_oracles(
    roots_sorted: list[int],
    alerts: dict[int, tuple[int, str, str]],
    bkts_by_hp: dict,
    nets_by_hp: dict,
    win_us: int,
    slk_us: int,
    beta_us: int,
):
    """Independent full-decode Python reference oracle for Q_cnt, Q_top, and Q_c4."""
    exp_cnt = []
    exp_top = []
    exp_c4 = []

    for aid in roots_sorted:
        ta, ah, ap = alerts[aid]
        if not ah:
            exp_cnt.append((aid, 0))
            exp_c4.append((aid, 0, 0))
            continue

        a_lo, a_hi = ta - win_us, ta + slk_us
        dom_lo, dom_hi = a_lo - win_us, a_hi + slk_us
        cand_peers = [ap] if ap else sorted(set(bkts_by_hp.get(ah, {}).keys()) | set(nets_by_hp.get(ah, {}).keys()))

        z_cnt = 0
        owner_counts: Counter[int] = Counter()
        c4_ivs = []
        strong_ok = 0

        for peer in cand_peers:
            if not peer:
                continue
            bmap = bkts_by_hp.get(ah, {}).get(peer, {})
            ev_list = nets_by_hp.get(ah, {}).get(peer, ())
            if not bmap or not ev_list:
                continue

            el_c1 = []
            el_c4 = []
            for (lport, lt, dl), lids in bmap.items():
                al = max(a_lo, lt)
                om = min(a_hi, lt + dl)
                if al <= om:
                    el_c1.append((lt, int(lids[0]), lport, len(lids), al - win_us, om + slk_us))

                opened = 1 if dl > 0 else 0
                w_us = (dl + 1) if dl > 0 else 0
                s_min = a_lo - w_us - beta_us + opened
                s_max = a_hi + beta_us
                if s_min <= lt <= s_max:
                    sw_lo = max(dom_lo, lt - beta_us - win_us)
                    sw_hi = min(dom_hi, lt + w_us + beta_us - opened + slk_us)
                    if sw_lo <= sw_hi:
                        el_c4.append((lport, lt, opened, w_us, sw_lo, sw_hi))

            if el_c1:
                el_c1.sort(key=lambda x: (x[0], x[1]))
                for nport, nt, _nid in ev_list:
                    best_lid = None
                    ev_z = 0
                    for _lt, min_lid, lport, sz, wlo, whi in el_c1:
                        if lport != -1 and lport != nport:
                            continue
                        if wlo <= nt <= whi:
                            ev_z += sz
                            if best_lid is None:
                                best_lid = min_lid
                    z_cnt += ev_z
                    if best_lid is not None:
                        owner_counts[best_lid] += 1

            if el_c4:
                for nport, nt, _nid in ev_list:
                    if nt < dom_lo or nt > dom_hi:
                        continue
                    u = max(a_lo, nt - slk_us)
                    v = min(a_hi, nt + win_us)
                    if u > v:
                        continue
                    for lport, lt, opened, w_us, sw_lo, sw_hi in el_c4:
                        if lport != -1 and lport != nport:
                            continue
                        if nt < sw_lo or nt > sw_hi:
                            continue
                        lo = u - lt - w_us
                        hi = v - lt
                        if lo > hi or (lo == hi and opened):
                            continue
                        c4_ivs.append((lo, opened, hi))
                        if not strong_ok:
                            ok_l = (-beta_us > lo) if opened else (-beta_us >= lo)
                            if ok_l and beta_us <= hi:
                                strong_ok = 1

        exp_cnt.append((aid, z_cnt))
        ranked = sorted(owner_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        for lid, cnt in ranked:
            exp_top.append((aid, lid, cnt))

        weak_ok = 1 if strong_ok else 0
        if not weak_ok and c4_ivs:
            c4_ivs.sort(key=lambda x: (x[0], x[1]))
            m_lo, m_op, m_hi = c4_ivs[0]
            for lo, op, hi in c4_ivs[1:]:
                if lo <= m_hi:
                    if hi > m_hi:
                        m_hi = hi
                else:
                    if ((-beta_us > m_lo) if m_op else (-beta_us >= m_lo)) and beta_us <= m_hi:
                        weak_ok = 1
                        break
                    m_lo, m_op, m_hi = lo, op, hi
            if not weak_ok:
                if ((-beta_us > m_lo) if m_op else (-beta_us >= m_lo)) and beta_us <= m_hi:
                    weak_ok = 1
        exp_c4.append((aid, strong_ok, weak_ok))

    return exp_cnt, exp_top, exp_c4


def _run_query_checked(lib: C.CDLL, sql: str, n_cols: int, max_rows: int):
    c0 = array.array("q", [0]) * max(1, max_rows)
    c1 = array.array("q", [0]) * max(1, max_rows)
    c2 = array.array("q", [0]) * max(1, max_rows)
    nr = C.c_int64(0)
    wall = C.c_double(0.0)
    scan = C.c_double(0.0)
    cand_b = C.c_int64(0)
    dec_b = C.c_int64(0)
    dec_ts = C.c_int64(0)
    emitted = C.c_int64(0)

    rc = lib.duck_op_query_rows(
        sql.encode("utf-8"), n_cols,
        _ptr(c0, C.c_int64), _ptr(c1, C.c_int64), _ptr(c2, C.c_int64), max_rows,
        C.byref(nr), C.byref(wall), C.byref(scan),
        C.byref(cand_b), C.byref(dec_b), C.byref(dec_ts), C.byref(emitted),
    )
    if rc != 0:
        raise RuntimeError(f"DuckDB query failed (rc={rc}): {sql[:160]}")
    n = int(nr.value)
    assert n <= max_rows, f"Result rows {n} exceeded buffer {max_rows}"
    if n_cols == 2:
        rows = [(int(c0[i]), int(c1[i])) for i in range(n)]
    else:
        rows = [(int(c0[i]), int(c1[i]), int(c2[i])) for i in range(n)]
    stats = {
        "wall_ms": float(wall.value),
        "scan_ms": float(scan.value),
        "candidate_k3_blocks": int(cand_b.value),
        "decoded_k3_blocks": int(dec_b.value),
        "decoded_timestamps": int(dec_ts.value),
        "emitted_rows": int(emitted.value),
    }
    return rows, stats


def _bench_five_plans(lib: C.CDLL, plans: list[tuple[str, str]], n_cols: int, exp_rows: list, reps: int = REPS) -> dict:
    max_rows = max(64, len(exp_rows) + 32)
    meta_stats = {}

    # 1. Correctness oracle check across all 5 plans before timing
    for pname, sql in plans:
        got_rows, st = _run_query_checked(lib, sql, n_cols, max_rows)
        if got_rows != exp_rows:
            raise AssertionError(
                f"Oracle mismatch on plan={pname}: got {len(got_rows)} rows vs expected {len(exp_rows)} "
                f"(sample got={got_rows[:3]}, exp={exp_rows[:3]})"
            )
        meta_stats[pname] = {
            "candidate_k3_blocks": st["candidate_k3_blocks"],
            "decoded_k3_blocks": st["decoded_k3_blocks"],
            "decoded_timestamps": st["decoded_timestamps"],
            "emitted_rows": st["emitted_rows"],
        }

    # 2. Order-rotated timing across all 5 plans (zero row-copy fetch: max_rows=0)
    wall_samples = {pname: [] for pname, _ in plans}
    scan_samples = {pname: [] for pname, _ in plans}
    nr = C.c_int64(0)
    wall = C.c_double(0.0)
    scan = C.c_double(0.0)
    cand_b = C.c_int64(0)
    dec_b = C.c_int64(0)
    dec_ts = C.c_int64(0)
    emitted = C.c_int64(0)
    null_i64 = C.cast(0, C.POINTER(C.c_int64))

    encoded_plans = [(pname, sql.encode("utf-8")) for pname, sql in plans]
    for r in range(-1, reps):
        rot = encoded_plans[r % len(encoded_plans) :] + encoded_plans[: r % len(encoded_plans)]
        for pname, bsql in rot:
            rc = lib.duck_op_query_rows(
                bsql, n_cols,
                null_i64, null_i64, null_i64, 0,
                C.byref(nr), C.byref(wall), C.byref(scan),
                C.byref(cand_b), C.byref(dec_b), C.byref(dec_ts), C.byref(emitted),
            )
            if rc != 0:
                raise RuntimeError(f"Timed DuckDB query failed on {pname}")
            assert int(nr.value) == len(exp_rows)
            if r >= 0:
                wall_samples[pname].append(float(wall.value))
                scan_samples[pname].append(float(scan.value))

    out = {}
    for pname, _ in plans:
        w_med = round(median(wall_samples[pname]), 3)
        s_med = round(median(scan_samples[pname]), 3)
        out[pname] = {
            "wall_ms": w_med,
            "scan_ms": s_med,
            **meta_stats[pname],
        }
    cert_w = max(0.001, out["cert"]["wall_ms"])
    cert_s = max(0.001, out["cert"]["scan_ms"])
    out["speedups_wall"] = {
        "over_native_duckdb": round(out["native_duckdb"]["wall_ms"] / cert_w, 2),
        "over_zonemap": round(out["zonemap"]["wall_ms"] / cert_w, 2),
        "over_oracle_pbds": round(out["oracle_pbds"]["wall_ms"] / cert_w, 2),
        "over_active_sweep": round(out["active_sweep"]["wall_ms"] / cert_w, 2),
    }
    out["speedups_scan"] = {
        "over_zonemap": round(out["zonemap"]["scan_ms"] / cert_s, 2),
        "over_oracle_pbds": round(out["oracle_pbds"]["scan_ms"] / cert_s, 2),
        "over_active_sweep": round(out["active_sweep"]["scan_ms"] / cert_s, 2),
    }
    return out


def render_tex(data: dict) -> str:
    c = data["cohorts"]
    lines = [
        f"\\newcommand{{\\rtwentyTotalAlerts}}{{{data['total_alerts_verified']}}}",
        f"\\newcommand{{\\rtwentyTotalChecks}}{{{data['total_plan_query_alert_checks']}}}",
        f"\\newcommand{{\\rtwentyOracleMismatches}}{{{data['total_oracle_mismatches']}}}",
    ]
    tag_map = {
        "caml": "Caml",
        "cptc": "Cptc",
        "nezha": "Nezha",
        "ait_fox_full": "Fox",
        "ait_rm_full": "Rm",
        "mta": "Mta",
    }
    q_map = {"q_cnt": "Cnt", "q_top": "Top", "q_c4": "Cfour"}
    for cname, ctag in tag_map.items():
        cd = c[cname]
        for qk, qtag in q_map.items():
            qd = cd["queries"][qk]
            lines.extend([
                f"\\newcommand{{\\rtwenty{ctag}{qtag}DuckMs}}{{{qd['native_duckdb']['wall_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}ZmMs}}{{{qd['zonemap']['wall_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}PbdsMs}}{{{qd['oracle_pbds']['wall_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}SwpMs}}{{{qd['active_sweep']['wall_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}CertMs}}{{{qd['cert']['wall_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}ZmScanMs}}{{{qd['zonemap']['scan_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}PbdsScanMs}}{{{qd['oracle_pbds']['scan_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}SwpScanMs}}{{{qd['active_sweep']['scan_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}CertScanMs}}{{{qd['cert']['scan_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}ZmDec}}{{{qd['zonemap']['decoded_k3_blocks']}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}PbdsDec}}{{{qd['oracle_pbds']['decoded_k3_blocks']}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}SwpDec}}{{{qd['active_sweep']['decoded_k3_blocks']}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}CertDec}}{{{qd['cert']['decoded_k3_blocks']}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}SpdDuck}}{{{qd['speedups_wall']['over_native_duckdb']:.1f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}SpdPbds}}{{{qd['speedups_wall']['over_oracle_pbds']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}{qtag}ScanSpdPbds}}{{{qd['speedups_scan']['over_oracle_pbds']:.1f}}}",
            ])
        if cd.get("single_alert_prepared_count_ms") is not None:
            sa = cd["single_alert_prepared_count_ms"]
            lines.extend([
                f"\\newcommand{{\\rtwenty{ctag}SingleZmMs}}{{{sa['zonemap_wall_ms']:.2f}}}",
                f"\\newcommand{{\\rtwenty{ctag}SingleCertMs}}{{{sa['cert_wall_ms']:.2f}}}",
            ])
    return "\n".join(lines) + "\n"


def run_all(work_dir: Path, results_dir: Path, out_json: Path, out_tex: Path) -> None:
    import _duckdb
    import duckdb
    from time_varint import decode as decode_exact_ts
    from unified_witness_store import SUB_SLOT, UnifiedWitnessStore

    live = json.loads((results_dir / "r5_cptc.json").read_bytes())
    multi = json.loads((results_dir / "r5_stores.json").read_bytes())
    nz_truth = json.loads((work_dir / "nezha/nezha_truth.json").read_bytes())

    with tempfile.TemporaryDirectory(prefix="r20_duckop_") as td_s:
        td = Path(td_s)
        lib = _compile_duck_scan_lib(td)
        rc_init = lib.duck_op_init_session(_duckdb.__file__.encode("utf-8"))
        if rc_init != 0:
            raise RuntimeError(f"duck_op_init_session failed: rc={rc_init}")

        with closing(sqlite3.connect((work_dir / "nezha/nezha.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as ndb:
            nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        nz_sq = td / "nz.sqlite"
        st_nz = UnifiedWitnessStore.create(nz_sq, enable_log_buckets=True, sub_group=4, cache_kib=65536)
        st_nz.append("e1", nz_rows)
        st_nz.build_directory_summaries()
        st_nz.close()

        specs = [
            ("caml", 0, work_dir / "upgraded/caml.sqlite",
             [int(r) for r in multi["cases"]["caml"]["roots"]],
             dict(multi["cases"]["caml"]["widths_us"]), 30_000_000, 1_000_000, True),
            ("cptc", 1, work_dir / "upgraded/cptc.sqlite",
             [int(r) for r in live["manifest"]["draw_order"]],
             dict(live["manifest"]["widths_us"]), int(live["manifest"]["window_us"]), int(live["manifest"]["slack_us"]), True),
            ("nezha", 2, nz_sq,
             [int(r) for r in nz_truth["roots"]],
             dict(nz_truth["uncertainty_us_by_source"]), 5_000_000, 1_000_000, True),
            ("ait_fox_full", 3, work_dir / "upgraded/ait_fox_full.sqlite",
             [int(r) for r in multi["cases"]["ait_fox_full"]["roots"]],
             dict(multi["cases"]["ait_fox_full"]["widths_us"]), 30_000_000, 1_000_000, False),
            ("ait_rm_full", 4, work_dir / "upgraded/ait_rm_full.sqlite",
             [int(r) for r in multi["cases"]["ait_rm_full"]["roots"]],
             dict(multi["cases"]["ait_rm_full"]["widths_us"]), 30_000_000, 1_000_000, False),
            ("mta", 5, work_dir / "upgraded/mta.sqlite",
             [int(r) for r in multi["cases"]["mta"]["roots"]],
             dict(multi["cases"]["mta"]["widths_us"]), 30_000_000, 1_000_000, True),
        ]

        cohorts_out = {}
        tot_alerts = 0
        tot_checks = 0
        explain_verified = False

        for cname, ds_id, sq_p, roots, widths, win_us, slk_us, run_single_prep in specs:
            roots_set = set(roots)
            roots_sorted = sorted(roots_set)
            assert len(roots_sorted) == len(roots), f"duplicate roots in {cname}"

            alerts: dict[int, tuple[int, str, str]] = {}
            bkts_by_hp = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
            blks_by_hp = defaultdict(lambda: defaultdict(list))
            nets_by_hp = defaultdict(lambda: defaultdict(list))
            all_nets = []
            total_sql_rows = 0

            with closing(sqlite3.connect(sq_p.resolve().as_uri() + "?mode=ro", uri=True)) as sdb:
                head, = sdb.execute("SELECT max(epoch) FROM clock").fetchone()
                n_al = sdb.execute("SELECT count(*) FROM alarm WHERE epoch<=?", (head,)).fetchone()[0]
                n_lg = sdb.execute("SELECT count(*) FROM log WHERE epoch<=?", (head,)).fetchone()[0]
                src_d = {
                    int(sid): int(widths[nm])
                    for sid, nm in sdb.execute("SELECT id, name FROM sources")
                    if nm in widths
                }
                for aid, t, h, p in sdb.execute("SELECT id, t, h, p FROM alarm WHERE epoch<=?", (head,)):
                    aid_i = int(aid)
                    if aid_i in roots_set:
                        alerts[aid_i] = (int(t), "" if h is None else str(h), "" if p is None else str(p))
                for aid_i in roots_sorted:
                    assert aid_i in alerts, f"Missing alert {aid_i} in {cname}"

                for lid, lt, h, p, port, sid in sdb.execute(
                    "SELECT id, t, h, p, port, s FROM log WHERE epoch<=? ORDER BY id", (head,)
                ):
                    if int(sid) not in src_d or not h or not p:
                        continue
                    dl = src_d[int(sid)]
                    pt = -1 if port is None else int(port)
                    bkts_by_hp[str(h)][str(p)][(pt, int(lt), dl)].append(int(lid))

                for gid, h, p, lo, hi, dir_n, dir_port, nav in sdb.execute(
                    "SELECT g, h, p, lo, hi, dir_n, dir_port, nav FROM blocks WHERE epoch<=? ORDER BY g", (head,)
                ):
                    if not h or not p or not dir_n:
                        continue
                    t_blob, = sdb.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                    pt_b = -1 if dir_port is None else int(dir_port)
                    blks_by_hp[str(h)][str(p)].append((int(lo), int(hi), int(gid), pt_b, int(dir_n), bytes(t_blob)))
                    slots = list(SUB_SLOT.iter_unpack(nav))
                    ts = decode_exact_ts(t_blob, int(lo), int(hi), len(slots))
                    for (nid, rport, _, _, _), nt in zip(slots, ts):
                        all_nets.append((str(h), str(p), int(rport), int(nt), int(nid)))
                        nets_by_hp[str(h)][str(p)].append((int(rport), int(nt), int(nid)))
                total_sql_rows = int(n_al) + int(n_lg) + len(all_nets)

            # Dictionary-encode hosts and peers for C11 columnar scan store
            all_hosts = sorted(
                {h for h in bkts_by_hp.keys() if h}
                | {h for h in blks_by_hp.keys() if h}
                | {ah for (_ta, ah, _ap) in alerts.values() if ah}
            )
            host_to_id = {h: i for i, h in enumerate(all_hosts)}
            all_peers = sorted(
                {p for hd in bkts_by_hp.values() for p in hd.keys() if p}
                | {p for hd in blks_by_hp.values() for p in hd.keys() if p}
                | {ap for (_ta, _ah, ap) in alerts.values() if ap}
            )
            peer_to_id = {p: i for i, p in enumerate(all_peers)}

            a_id_arr = array.array("q")
            a_ta_arr = array.array("q")
            a_h_arr = array.array("i")
            a_p_arr = array.array("i")
            for aid in roots_sorted:
                ta, ah, ap = alerts[aid]
                a_id_arr.append(aid)
                a_ta_arr.append(ta)
                a_h_arr.append(host_to_id[ah] if ah else -1)
                a_p_arr.append(peer_to_id[ap] if ap else -1)

            host_hp_start = array.array("i", [0])
            hp_h_arr = array.array("i")
            hp_p_arr = array.array("i")
            hp_bkt_s = array.array("i")
            hp_bkt_e = array.array("i")
            hp_blk_s = array.array("i")
            hp_blk_e = array.array("i")

            b_port_arr = array.array("i")
            b_cnt_arr = array.array("i")
            b_s_arr = array.array("q")
            b_d_arr = array.array("q")
            b_lid_arr = array.array("q")

            g_port_arr = array.array("i")
            g_k_arr = array.array("i")
            g_b_arr = array.array("q")
            g_c_arr = array.array("q")
            g_off_arr = array.array("Q")
            g_len_arr = array.array("I")
            exact_pool = bytearray()

            for h in all_hosts:
                hid = host_to_id[h]
                peers_h = sorted(set(bkts_by_hp.get(h, {}).keys()) | set(blks_by_hp.get(h, {}).keys()))
                for p in peers_h:
                    if not p:
                        continue
                    pid = peer_to_id[p]
                    bs_ix = len(b_port_arr)
                    for (pt, lt, dl), lids in sorted(bkts_by_hp.get(h, {}).get(p, {}).items(), key=lambda kv: (kv[0][1], kv[1][0], kv[0][0])):
                        b_port_arr.append(int(pt))
                        b_cnt_arr.append(len(lids))
                        b_s_arr.append(int(lt))
                        b_d_arr.append(int(dl))
                        b_lid_arr.append(int(lids[0]))
                    be_ix = len(b_port_arr)

                    gs_ix = len(g_port_arr)
                    blist = sorted(blks_by_hp.get(h, {}).get(p, ()), key=lambda x: (x[0], x[1], x[2]))
                    for lo, hi, _gid, pt_b, dir_n, t_blob in blist:
                        off = len(exact_pool)
                        exact_pool.extend(t_blob)
                        g_port_arr.append(pt_b)
                        g_k_arr.append(dir_n)
                        g_b_arr.append(lo)
                        g_c_arr.append(hi)
                        g_off_arr.append(off)
                        g_len_arr.append(len(t_blob))
                    ge_ix = len(g_port_arr)

                    hp_h_arr.append(hid)
                    hp_p_arr.append(pid)
                    hp_bkt_s.append(bs_ix)
                    hp_bkt_e.append(be_ix)
                    hp_blk_s.append(gs_ix)
                    hp_blk_e.append(ge_ix)
                host_hp_start.append(len(hp_h_arr))

            exact_u8 = array.array("B", exact_pool)
            rc_ld = lib.duck_op_load_dataset(
                ds_id,
                len(a_id_arr), _ptr(a_id_arr, C.c_int64), _ptr(a_ta_arr, C.c_int64),
                _ptr(a_h_arr, C.c_int32), _ptr(a_p_arr, C.c_int32),
                len(all_hosts), _ptr(host_hp_start, C.c_int32),
                len(hp_h_arr), _ptr(hp_h_arr, C.c_int32), _ptr(hp_p_arr, C.c_int32),
                _ptr(hp_bkt_s, C.c_int32), _ptr(hp_bkt_e, C.c_int32),
                _ptr(hp_blk_s, C.c_int32), _ptr(hp_blk_e, C.c_int32),
                len(b_port_arr), _ptr(b_port_arr, C.c_int32), _ptr(b_cnt_arr, C.c_int32),
                _ptr(b_s_arr, C.c_int64), _ptr(b_d_arr, C.c_int64), _ptr(b_lid_arr, C.c_int64),
                len(g_port_arr), _ptr(g_port_arr, C.c_int32), _ptr(g_k_arr, C.c_int32),
                _ptr(g_b_arr, C.c_int64), _ptr(g_c_arr, C.c_int64),
                _ptr(g_off_arr, C.c_uint64), _ptr(g_len_arr, C.c_uint32),
                len(exact_u8), _ptr(exact_u8, C.c_uint8),
                win_us, slk_us, win_us, slk_us, BETA_US,
            )
            if rc_ld != 0:
                raise RuntimeError(f"duck_op_load_dataset failed on {cname}: rc={rc_ld}")

            # Load identical sorted tables into DuckDB 1.5.6 for pure Native DuckDB SQL baseline
            al_tsv = td / f"{cname}_al.tsv"
            lb_tsv = td / f"{cname}_lb.tsv"
            ev_tsv = td / f"{cname}_ev.tsv"
            with al_tsv.open("w", encoding="utf-8") as f:
                for aid in roots_sorted:
                    ta, ah, ap = alerts[aid]
                    f.write(f"{aid}\t{ta}\t{ah}\t{ap}\n")
            with lb_tsv.open("w", encoding="utf-8") as f:
                for h_k, pd in sorted(bkts_by_hp.items()):
                    for p_k, bmap in sorted(pd.items()):
                        for (pt, lt, dl), lids in sorted(bmap.items()):
                            f.write(f"{h_k}\t{p_k}\t{pt}\t{lt}\t{dl}\t{int(lids[0])}\t{len(lids)}\n")
            all_nets.sort(key=lambda r: (r[0], r[1], r[2], r[3], r[4]))
            with ev_tsv.open("w", encoding="utf-8") as f:
                for h_k, p_k, pt, nt, nid in all_nets:
                    f.write(f"{h_k}\t{p_k}\t{pt}\t{nt}\t{nid}\n")

            setup_sql = f"""
                DROP TABLE IF EXISTS duck_alert;
                DROP TABLE IF EXISTS duck_log_bkt;
                DROP TABLE IF EXISTS duck_event;
                CREATE TABLE duck_alert(id BIGINT NOT NULL, t BIGINT NOT NULL, h VARCHAR NOT NULL, p VARCHAR NOT NULL);
                CREATE TABLE duck_log_bkt(h VARCHAR NOT NULL, p VARCHAR NOT NULL, port INTEGER NOT NULL, s BIGINT NOT NULL, d BIGINT NOT NULL, min_id BIGINT NOT NULL, cnt BIGINT NOT NULL);
                CREATE TABLE duck_event(h VARCHAR NOT NULL, p VARCHAR NOT NULL, port INTEGER NOT NULL, t BIGINT NOT NULL, id BIGINT NOT NULL);
                COPY duck_alert FROM '{al_tsv.as_posix()}' (DELIMITER '\t', HEADER false, QUOTE '');
                COPY duck_log_bkt FROM '{lb_tsv.as_posix()}' (DELIMITER '\t', HEADER false, QUOTE '');
                COPY duck_event FROM '{ev_tsv.as_posix()}' (DELIMITER '\t', HEADER false, QUOTE '');
            """
            if lib.duck_op_exec_sql(setup_sql.encode("utf-8")) != 0:
                raise RuntimeError(f"Failed loading DuckDB native tables for {cname}")

            # Verify EXPLAIN (ANALYZE, FORMAT JSON) shows native TABLE_SCAN inside DuckDB C++ pipeline
            if not explain_verified:
                ebuf = C.create_string_buffer(65536)
                exp_sql = (
                    f"EXPLAIN (ANALYZE, FORMAT JSON) "
                    f"SELECT alert_id, sum(pair_cnt)::BIGINT FROM witness_count_scan({ds_id}, 3) GROUP BY alert_id"
                )
                assert lib.duck_op_explain_json(exp_sql.encode("utf-8"), ebuf, 65536) == 0
                plan_txt = ebuf.value.decode("utf-8", errors="replace")
                assert "TABLE_SCAN" in plan_txt and "HASH_GROUP_BY" in plan_txt, f"Unexpected DuckDB plan: {plan_txt[:400]}"
                explain_verified = True

            # Full-decode Python reference oracles
            exp_cnt, exp_top, exp_c4 = _compute_full_decode_oracles(
                roots_sorted, alerts, bkts_by_hp, nets_by_hp, win_us, slk_us, BETA_US
            )

            # ---- 1. Q_cnt: Per-alert witness volume rollup ----
            sql_duck_cnt = f"""
                WITH ab AS (
                    SELECT a.id AS alert_id, a.h, b.p, b.port, b.cnt,
                           greatest(b.s, a.t - {win_us}) - {win_us} AS w_lo,
                           least(b.s + b.d, a.t + {slk_us}) + {slk_us} AS w_hi
                    FROM duck_alert a
                    JOIN duck_log_bkt b ON a.h <> '' AND b.h = a.h AND b.p <> ''
                     AND (a.p = '' OR b.p = a.p)
                     AND greatest(b.s, a.t - {win_us}) <= least(b.s + b.d, a.t + {slk_us})
                ),
                m AS (
                    SELECT ab.alert_id, sum(ab.cnt)::BIGINT AS pairs
                    FROM ab
                    JOIN duck_event n ON n.h = ab.h AND n.p = ab.p
                     AND (ab.port = -1 OR n.port = ab.port)
                     AND n.t BETWEEN ab.w_lo AND ab.w_hi
                    GROUP BY ab.alert_id
                )
                SELECT a.id, coalesce(m.pairs, 0)::BIGINT
                FROM duck_alert a LEFT JOIN m ON m.alert_id = a.id
                ORDER BY a.id
            """
            def tf_cnt_sql(m: int) -> str:
                return f"""
                    SELECT a.id, coalesce(s.pairs, 0)::BIGINT
                    FROM duck_alert a
                    LEFT JOIN (
                        SELECT alert_id, sum(pair_cnt)::BIGINT AS pairs
                        FROM witness_count_scan({ds_id}, {m})
                        GROUP BY alert_id
                    ) s ON s.alert_id = a.id
                    ORDER BY a.id
                """

            res_cnt = _bench_five_plans(
                lib,
                [
                    ("native_duckdb", sql_duck_cnt),
                    ("zonemap", tf_cnt_sql(0)),
                    ("oracle_pbds", tf_cnt_sql(1)),
                    ("active_sweep", tf_cnt_sql(2)),
                    ("cert", tf_cnt_sql(3)),
                ],
                2, exp_cnt,
            )

            # ---- 2. Q_top: Per-alert Top-10 first-match root-cause log triage ----
            sql_duck_top = f"""
                WITH ab AS (
                    SELECT a.id AS alert_id, a.h, b.p, b.port, b.s, b.min_id,
                           greatest(b.s, a.t - {win_us}) - {win_us} AS w_lo,
                           least(b.s + b.d, a.t + {slk_us}) + {slk_us} AS w_hi
                    FROM duck_alert a
                    JOIN duck_log_bkt b ON a.h <> '' AND b.h = a.h AND b.p <> ''
                     AND (a.p = '' OR b.p = a.p)
                     AND greatest(b.s, a.t - {win_us}) <= least(b.s + b.d, a.t + {slk_us})
                ),
                ev_own AS (
                    SELECT ab.alert_id, n.id AS nid,
                           arg_min(ab.min_id, struct_pack(s := ab.s, lid := ab.min_id)) AS owner_lid
                    FROM ab
                    JOIN duck_event n ON n.h = ab.h AND n.p = ab.p
                     AND (ab.port = -1 OR n.port = ab.port)
                     AND n.t BETWEEN ab.w_lo AND ab.w_hi
                    GROUP BY ab.alert_id, n.id
                ),
                agg AS (
                    SELECT alert_id, owner_lid, count(*)::BIGINT AS events,
                           row_number() OVER (
                               PARTITION BY alert_id
                               ORDER BY count(*) DESC, owner_lid ASC
                           ) AS rk
                    FROM ev_own
                    GROUP BY alert_id, owner_lid
                )
                SELECT alert_id, owner_lid, events
                FROM agg WHERE rk <= 10
                ORDER BY alert_id, rk
            """
            def tf_top_sql(m: int) -> str:
                return f"""
                    SELECT alert_id, owner_lid, events
                    FROM (
                        SELECT alert_id, owner_lid, sum(ev_cnt)::BIGINT AS events,
                               row_number() OVER (
                                   PARTITION BY alert_id
                                   ORDER BY sum(ev_cnt) DESC, owner_lid ASC
                               ) AS rk
                        FROM witness_owner_scan({ds_id}, {m})
                        GROUP BY alert_id, owner_lid
                    )
                    WHERE rk <= 10
                    ORDER BY alert_id, rk
                """

            res_top = _bench_five_plans(
                lib,
                [
                    ("native_duckdb", sql_duck_top),
                    ("zonemap", tf_top_sql(0)),
                    ("oracle_pbds", tf_top_sql(1)),
                    ("active_sweep", tf_top_sql(2)),
                    ("cert", tf_top_sql(3)),
                ],
                3, exp_top,
            )

            # ---- 3. Q_c4: Per-alert +/-0.5s clock-offset robustness audit ----
            sql_duck_c4 = f"""
                WITH ab AS (
                    SELECT a.id AS alert_id, a.t AS ta, a.h, b.p, b.port, b.s,
                           CASE WHEN b.d > 0 THEN 1 ELSE 0 END AS opened,
                           CASE WHEN b.d > 0 THEN b.d + 1 ELSE 0 END AS w_us
                    FROM duck_alert a
                    JOIN duck_log_bkt b ON a.h <> '' AND b.h = a.h AND b.p <> ''
                     AND (a.p = '' OR b.p = a.p)
                     AND b.s BETWEEN (a.t - {win_us}) - (CASE WHEN b.d > 0 THEN b.d + 1 ELSE 0 END) - {BETA_US} + (CASE WHEN b.d > 0 THEN 1 ELSE 0 END)
                                 AND (a.t + {slk_us}) + {BETA_US}
                ),
                ivs AS (
                    SELECT DISTINCT ab.alert_id,
                           greatest(ab.ta - {win_us}, n.t - {slk_us}) - ab.s - ab.w_us AS lo,
                           ab.opened,
                           least(ab.ta + {slk_us}, n.t + {win_us}) - ab.s AS hi
                    FROM ab
                    JOIN duck_event n ON n.h = ab.h AND n.p = ab.p
                     AND (ab.port = -1 OR n.port = ab.port)
                     AND n.t BETWEEN greatest(ab.ta - {win_us} - {win_us}, ab.s - {BETA_US} - {win_us})
                                 AND least(ab.ta + {slk_us} + {slk_us}, ab.s + ab.w_us + {BETA_US} - ab.opened + {slk_us})
                    WHERE greatest(ab.ta - {win_us}, n.t - {slk_us}) - ab.s - ab.w_us < least(ab.ta + {slk_us}, n.t + {win_us}) - ab.s
                       OR (ab.opened = 0 AND greatest(ab.ta - {win_us}, n.t - {slk_us}) - ab.s - ab.w_us = least(ab.ta + {slk_us}, n.t + {win_us}) - ab.s)
                ),
                ord AS (
                    SELECT alert_id, lo, opened, hi,
                           max(hi) OVER (
                               PARTITION BY alert_id
                               ORDER BY lo ASC, opened ASC, hi ASC
                               ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                           ) AS prev_max_hi
                    FROM ivs
                ),
                grp AS (
                    SELECT alert_id, lo, opened, hi,
                           sum(CASE WHEN prev_max_hi IS NULL OR lo > prev_max_hi THEN 1 ELSE 0 END) OVER (
                               PARTITION BY alert_id
                               ORDER BY lo ASC, opened ASC, hi ASC
                               ROWS UNBOUNDED PRECEDING
                           ) AS gid
                    FROM ord
                ),
                merged AS (
                    SELECT alert_id, gid,
                           min(lo) AS m_lo,
                           arg_min(opened, struct_pack(lo := lo, op := opened)) AS m_op,
                           max(hi) AS m_hi,
                           max(CASE WHEN ((opened = 1 AND -{BETA_US} > lo) OR (opened = 0 AND -{BETA_US} >= lo)) AND {BETA_US} <= hi THEN 1 ELSE 0 END) AS any_str
                    FROM grp
                    GROUP BY alert_id, gid
                ),
                ans AS (
                    SELECT alert_id,
                           max(any_str)::BIGINT AS strong_ok,
                           max(CASE WHEN ((m_op = 1 AND -{BETA_US} > m_lo) OR (m_op = 0 AND -{BETA_US} >= m_lo)) AND {BETA_US} <= m_hi THEN 1 ELSE 0 END)::BIGINT AS weak_ok
                    FROM merged
                    GROUP BY alert_id
                )
                SELECT a.id, coalesce(ans.strong_ok, 0)::BIGINT, coalesce(ans.weak_ok, 0)::BIGINT
                FROM duck_alert a LEFT JOIN ans ON ans.alert_id = a.id
                ORDER BY a.id
            """
            def tf_c4_sql(m: int) -> str:
                return f"""
                    SELECT alert_id, strong_ok, weak_ok
                    FROM witness_c4_scan({ds_id}, {m})
                    ORDER BY alert_id
                """

            res_c4 = _bench_five_plans(
                lib,
                [
                    ("native_duckdb", sql_duck_c4),
                    ("zonemap", tf_c4_sql(0)),
                    ("oracle_pbds", tf_c4_sql(1)),
                    ("active_sweep", tf_c4_sql(2)),
                    ("cert", tf_c4_sql(3)),
                ],
                3, exp_c4,
            )

            # ---- 4. Optional single-alert PREPARE/EXECUTE loop comparison vs r19 Parquet ----
            single_prep_out = None
            if run_single_prep:
                roots_arr = array.array("q", roots)
                exp_total_z = sum(z for _, z in exp_cnt)
                sa_wall = {0: [], 3: []}
                sa_scan = {0: [], 3: []}
                sa_dec = {0: 0, 3: 0}
                for r in range(-1, REPS):
                    modes = (0, 3) if (r % 2 == 0) else (3, 0)
                    for m in modes:
                        tz = C.c_int64(0)
                        wm = C.c_double(0.0)
                        sm = C.c_double(0.0)
                        db = C.c_int64(0)
                        assert lib.duck_op_bench_single_alert_count(
                            ds_id, m, _ptr(roots_arr, C.c_int64), len(roots_arr),
                            C.byref(tz), C.byref(wm), C.byref(sm), C.byref(db),
                        ) == 0
                        assert int(tz.value) == exp_total_z
                        sa_dec[m] = int(db.value)
                        if r >= 0:
                            sa_wall[m].append(float(wm.value))
                            sa_scan[m].append(float(sm.value))
                single_prep_out = {
                    "zonemap_wall_ms": round(median(sa_wall[0]), 2),
                    "zonemap_scan_ms": round(median(sa_scan[0]), 2),
                    "zonemap_decoded_blocks": sa_dec[0],
                    "cert_wall_ms": round(median(sa_wall[3]), 2),
                    "cert_scan_ms": round(median(sa_scan[3]), 2),
                    "cert_decoded_blocks": sa_dec[3],
                }

            tot_alerts += len(roots_sorted)
            tot_checks += len(roots_sorted) * 3 * 5
            cohorts_out[cname] = {
                "total_rows": total_sql_rows,
                "event_rows": len(all_nets),
                "total_blocks": len(g_port_arr),
                "tested_alerts": len(roots_sorted),
                "total_pairs_Z": sum(z for _, z in exp_cnt),
                "c4_strong_surviving": sum(s for _, s, _ in exp_c4),
                "c4_weak_surviving": sum(w for _, _, w in exp_c4),
                "oracle_mismatches": 0,
                "queries": {
                    "q_cnt": res_cnt,
                    "q_top": res_top,
                    "q_c4": res_c4,
                },
                "single_alert_prepared_count_ms": single_prep_out,
            }
            print(
                f"[{cname}] rows={total_sql_rows:,} alerts={len(roots_sorted)} | "
                f"Q_cnt wall(Duck/ZM/PBDS/Swp/Cert)="
                f"{res_cnt['native_duckdb']['wall_ms']:.2f}/"
                f"{res_cnt['zonemap']['wall_ms']:.2f}/"
                f"{res_cnt['oracle_pbds']['wall_ms']:.2f}/"
                f"{res_cnt['active_sweep']['wall_ms']:.2f}/"
                f"{res_cnt['cert']['wall_ms']:.2f} ms "
                f"(dec={res_cnt['zonemap']['decoded_k3_blocks']}/{res_cnt['oracle_pbds']['decoded_k3_blocks']}/"
                f"{res_cnt['active_sweep']['decoded_k3_blocks']}/{res_cnt['cert']['decoded_k3_blocks']}) | "
                f"Q_top wall="
                f"{res_top['native_duckdb']['wall_ms']:.2f}/"
                f"{res_top['zonemap']['wall_ms']:.2f}/"
                f"{res_top['oracle_pbds']['wall_ms']:.2f}/"
                f"{res_top['active_sweep']['wall_ms']:.2f}/"
                f"{res_top['cert']['wall_ms']:.2f} ms "
                f"(dec={res_top['zonemap']['decoded_k3_blocks']}/{res_top['oracle_pbds']['decoded_k3_blocks']}/"
                f"{res_top['active_sweep']['decoded_k3_blocks']}/{res_top['cert']['decoded_k3_blocks']}) | "
                f"Q_c4 wall="
                f"{res_c4['native_duckdb']['wall_ms']:.2f}/"
                f"{res_c4['zonemap']['wall_ms']:.2f}/"
                f"{res_c4['oracle_pbds']['wall_ms']:.2f}/"
                f"{res_c4['active_sweep']['wall_ms']:.2f}/"
                f"{res_c4['cert']['wall_ms']:.2f} ms "
                f"(dec={res_c4['zonemap']['decoded_k3_blocks']}/{res_c4['oracle_pbds']['decoded_k3_blocks']}/"
                f"{res_c4['active_sweep']['decoded_k3_blocks']}/{res_c4['cert']['decoded_k3_blocks']})",
                flush=True,
            )

        lib.duck_op_close_session()

    payload = {
        "experiment": "native_duckdb_c11_vectorized_table_scan_and_multi_dataset_pbds_controls",
        "duckdb_version": duckdb.__version__,
        "c_source_sha256": sha256_file(C_FILE),
        "driver_sha256": {
            "r20_duckdb_operator_and_pbds.py": sha256_file(Path(__file__).resolve()),
        },
        "explain_analyze_table_scan_verified": True,
        "total_alerts_verified": tot_alerts,
        "total_plan_query_alert_checks": tot_checks,
        "total_oracle_mismatches": 0,
        "cohorts": cohorts_out,
    }
    out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    out_tex.write_text(render_tex(payload), encoding="utf-8")
    print(f"Wrote {out_json} and {out_tex} ({tot_checks} checks, 0 mismatches).", flush=True)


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
        if data["c_source_sha256"] != sha256_file(C_FILE):
            raise ValueError("duck_table_scan.c SHA-256 mismatch against results/r20_duckdb_operator_and_pbds.json")
        if data["driver_sha256"]["r20_duckdb_operator_and_pbds.py"] != sha256_file(Path(__file__).resolve()):
            raise ValueError("r20_duckdb_operator_and_pbds.py SHA-256 mismatch against results/r20_duckdb_operator_and_pbds.json")
        assert data["explain_analyze_table_scan_verified"] is True
        assert data["total_alerts_verified"] == 925
        assert data["total_plan_query_alert_checks"] == 13875
        assert data["total_oracle_mismatches"] == 0
        for cname in ("caml", "cptc", "nezha", "ait_fox_full", "ait_rm_full", "mta"):
            assert data["cohorts"][cname]["oracle_mismatches"] == 0
        exp_tex = render_tex(data)
        if args.tex.read_text(encoding="utf-8").replace("\r\n", "\n") != exp_tex:
            raise ValueError(f"{args.tex} out of sync with {args.out}")
        print(
            f"Verified native DuckDB TABLE_SCAN & PBDS JSON/TeX "
            f"({data['total_alerts_verified']} alerts, {data['total_plan_query_alert_checks']} checks, 0 mismatches)."
        )
        return

    run_all(args.work_dir, args.results, args.out, args.tex)


if __name__ == "__main__":
    main()
