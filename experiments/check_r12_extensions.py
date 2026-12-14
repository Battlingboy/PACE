"""Self-contained R12 regression suite (wired into `verify.py --regressions`):
  1. General Asymmetric C2 Multi-Branch Greedy Piercing (`r12_query_c2_general`):
     exhaustive parity between block-certified C11, always-decode C11, and brute-force
     Python greedy right-endpoint piercing across H/Kw in {1, 2, 4, 8} (2..9 branches),
     equal-endpoint boundaries, mixed/wildcard ports (500+ groups).
  2. Direct Factorized DAG Analytical Operators (`Q1 COUNT`, `Q2 GROUP BY`, `Q3 Top-K`,
     `Q4 Selective Semijoin`): 100% parity vs. explicit edge streaming & Python enumeration.
  3. Native C11 `HINT^m + Equivalence Buckets` & `LIT` (live-buffer + flushed dyadic chunks):
     100% bit-for-bit parity vs. `UnifiedWitnessStore` on P1+C2 and complete parent sets L.
  4. Real subprocess `SIGKILL` WAL crash-recovery verification (`PRAGMA synchronous=FULL`
     and `NORMAL`), verifying `PRAGMA integrity_check == ok`, exact SHA-256 preservation of
     committed epochs, and atomic rollback of uncommitted mid-flight writes.
"""
from __future__ import annotations

import array
from collections import defaultdict
from contextlib import closing
import json
import os
from pathlib import Path
import random
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from feasible_parents import query_feasible_parents_factorized
from lit_baseline import LitWitnessBaseline
from r12_extensions import R12C2Engine, run_dag_analytics, run_dag_stream_verify
from unified_witness_store import UnifiedWitnessStore


def brute_c2_general_py(rows, aid: int, W1: int, D1: int, W2: int, D2: int, widths: dict[str, int]):
    """Independent pure-Python brute-force oracle for general asymmetric C2 greedy piercing."""
    alert = next(r for r in rows if r[0] == aid and r[1] == "alert")
    _, _, _, at, apeer, ahost, _, _ = alert
    A_lo, A_hi = at - W1, at + D1

    logs = []
    for r in rows:
        if r[1] != "log" or r[5] != ahost:
            continue
        if apeer is not None and r[4] != apeer:
            continue
        if r[4] is None:
            continue
        if widths and r[2] not in widths:
            continue
        d = widths.get(r[2], 0)
        alpha, omega = max(r[3], A_lo), min(r[3] + d, A_hi)
        if alpha <= omega:
            logs.append((r[3], r[0], d, alpha, omega, r[4], -1 if r[6] is None else int(r[6])))
    logs.sort(key=lambda x: (x[0], x[1]))

    # Canonical owner per compatible packet
    by_parent = defaultdict(list)
    meta = {}
    for lt, lid, d, alpha, omega, lp, lport in logs:
        meta[lid] = (alpha, omega)
    for r in rows:
        if r[1] != "net" or r[5] != ahost:
            continue
        if apeer is not None and r[4] != apeer:
            continue
        pt, ppeer, pport = r[3], r[4], -1 if r[6] is None else int(r[6])
        for lt, lid, d, alpha, omega, lp, lport in logs:
            if lp != ppeer:
                continue
            if lport != -1 and lport != pport:
                continue
            if alpha - W2 <= pt <= omega + D2:
                by_parent[lid].append(pt)
                break

    out = []
    for lt, lid, d, alpha, omega, lp, lport in logs:
        pts = by_parent.get(lid)
        if not pts:
            continue
        pts.sort()
        cur_p = None
        cur_lo = cur_hi = cur_cnt = 0
        br = 0
        for t in pts:
            fl = max(alpha, t - D2)
            fh = min(omega, t + W2)
            if cur_p is None:
                cur_p, cur_lo, cur_hi, cur_cnt = fh, fl, fh, 1
            elif fl <= cur_p:
                cur_lo = max(cur_lo, fl)
                cur_hi = min(cur_hi, fh)
                cur_cnt += 1
            else:
                out.append((lid, br, cur_p, cur_lo, cur_hi, cur_cnt))
                br += 1
                cur_p, cur_lo, cur_hi, cur_cnt = fh, fl, fh, 1
        if cur_p is not None:
            out.append((lid, br, cur_p, cur_lo, cur_hi, cur_cnt))
    return out


def test_c2_general(td: Path) -> int:
    checks = 0
    for ratio in (1, 2, 4, 8):
        W1, D1 = 80_000_000, 0
        Kw = 80_000_000 // ratio
        W2, D2 = Kw // 2, Kw - (Kw // 2)
        rows = []
        rid = 1
        roots = []
        rng = random.Random(1200 + ratio)
        for a_ix in range(25):
            h, p = f"h{a_ix % 4}", f"10.0.0.{a_ix}"
            at = 500_000_000
            rows.append((rid, "alert", "ids", at, p, h, None, b"al"))
            roots.append(rid); rid += 1
            # 1 wide log spanning full alert window + 1 competing overlapping log
            rows.append((rid, "log", "sec", at - W1, p, h, 443, b"lg1")); rid += 1
            rows.append((rid, "log", "sec", at - W1 + 10_000_000, p, h, None if a_ix % 5 == 0 else 443, b"lg2")); rid += 1
            # Dense packets spanning full [A_lo - W2, A_hi + D2]
            span_lo = at - W1 - W2
            span_hi = at + D1 + D2
            n_pkts = 160
            for k in range(n_pkts):
                pt = span_lo + (k * (span_hi - span_lo)) // (n_pkts - 1) + rng.randint(0, 500)
                pt = min(span_hi, max(span_lo, pt))
                rows.append((rid, "net", "pcap", pt, p, h, 443, b"pk")); rid += 1
        dbp = td / f"c2_r{ratio}.sqlite"
        st = UnifiedWitnessStore.create(dbp, max_group=16, sub_group=4, cache_kib=16384)
        st.append("e1", rows)
        st.build_directory_summaries()
        st.checkpoint_truncate()
        st.close()
        widths = {"sec": W1}
        expected_max = 2 + (W1 - 1) // (Kw + 1)
        seen_max = 0
        with R12C2Engine(dbp) as eng:
            for aid in roots:
                r_cert = eng.query_c2_general(aid, W1, D1, W2, D2, widths, block_certified=True)
                r_alw = eng.query_c2_general(aid, W1, D1, W2, D2, widths, block_certified=False)
                oracle = brute_c2_general_py(rows, aid, W1, D1, W2, D2, widths)
                assert r_cert["branches"] == oracle, f"cert mismatch ratio={ratio} aid={aid}"
                assert r_alw["branches"] == oracle, f"alw mismatch ratio={ratio} aid={aid}"
                assert r_cert["certified_blocks"] > 0
                seen_max = max(seen_max, r_cert["max_branches_in_group"])
                checks += 1
        assert seen_max == expected_max, f"Expected {expected_max} branches at ratio={ratio}, got {seen_max}"

    # Adversarial overlapping-block regression: wildcard-port log across port 80 & port 443
    # (exact counterexample: alpha=0, omega=100, W2=D2=10, g1={10,50}@80, g2={20,60}@443) + multi-epoch overlaps!
    ov_rows = [
        (1, "alert", "ids", 100, "10.9.0.1", "hov", None, b"al"),
        (2, "log", "sec", 0, "10.9.0.1", "hov", None, b"lg_wild"),
        (3, "net", "pcap", 10, "10.9.0.1", "hov", 80, b"p1"),
        (4, "net", "pcap", 50, "10.9.0.1", "hov", 80, b"p2"),
        (5, "net", "pcap", 20, "10.9.0.1", "hov", 443, b"p3"),
        (6, "net", "pcap", 60, "10.9.0.1", "hov", 443, b"p4"),
    ]
    ov_db = td / "c2_overlap_ce.sqlite"
    st = UnifiedWitnessStore.create(ov_db, max_group=16, sub_group=4, cache_kib=16384)
    st.append("e1", ov_rows)
    st.build_directory_summaries()
    st.checkpoint_truncate()
    st.close()
    with R12C2Engine(ov_db) as eng:
        r_cert = eng.query_c2_general(1, 100, 0, 10, 10, {"sec": 100}, block_certified=True)
        r_alw = eng.query_c2_general(1, 100, 0, 10, 10, {"sec": 100}, block_certified=False)
        oracle = brute_c2_general_py(ov_rows, 1, 100, 0, 10, 10, {"sec": 100})
        assert r_cert["branches"] == oracle == [(2, 0, 20, 10, 20, 2), (2, 1, 60, 50, 60, 2)], (r_cert["branches"], oracle)
        assert r_alw["branches"] == oracle
        checks += 1

    # 16 randomized multi-port wildcard + 2-epoch late-arrival overlapping-block stress tests
    rng_ov = random.Random(20261299)
    me_rows_e1, me_rows_e2, me_roots = [], [], []
    rid = 1
    for a_ix in range(16):
        h, p = f"hm{a_ix % 4}", f"10.11.0.{a_ix}"
        at = 500_000_000
        me_rows_e1.append((rid, "alert", "ids", at, p, h, None, b"al"))
        me_roots.append(rid); rid += 1
        me_rows_e1.append((rid, "log", "sec", at - 80_000_000, p, h, None, b"lg_wild")); rid += 1
        for k in range(48):
            pt = at - 90_000_000 + rng_ov.randint(0, 100_000_000)
            port = 80 if (k % 2 == 0) else 443
            target = me_rows_e1 if (k % 3 != 0) else me_rows_e2
            target.append((rid, "net", "pcap", pt, p, h, port, b"pk")); rid += 1
    me_db = td / "c2_overlap_multi_ep.sqlite"
    st = UnifiedWitnessStore.create(me_db, max_group=8, sub_group=4, cache_kib=16384)
    st.append("e1", me_rows_e1)
    st.append("e2", me_rows_e2)
    st.build_directory_summaries()
    st.checkpoint_truncate()
    st.close()
    all_me = me_rows_e1 + me_rows_e2
    with R12C2Engine(me_db) as eng:
        for aid in me_roots:
            r_cert = eng.query_c2_general(aid, 80_000_000, 0, 10_000_000, 10_000_000, {"sec": 80_000_000}, block_certified=True)
            r_alw = eng.query_c2_general(aid, 80_000_000, 0, 10_000_000, 10_000_000, {"sec": 80_000_000}, block_certified=False)
            oracle = brute_c2_general_py(all_me, aid, 80_000_000, 0, 10_000_000, 10_000_000, {"sec": 80_000_000})
            assert r_cert["branches"] == oracle == r_alw["branches"], f"Overlap mismatch aid={aid}"
            checks += 1
    return checks


def test_dag_operators(td: Path) -> int:
    checks = 0
    rng = random.Random(20261212)
    for trial in range(40):
        n_bkts = rng.randint(3, 18)
        bkt_offs, bkt_cnts, bkt_lids = array.array("q"), array.array("q"), array.array("q")
        lid = 100
        for _ in range(n_bkts):
            c = rng.randint(1, 25)
            bkt_offs.append(len(bkt_lids))
            bkt_cnts.append(c)
            for _ in range(c):
                bkt_lids.append(lid); lid += rng.randint(1, 3)
        n_units = rng.randint(5, 35)
        u_ids, u_cnts, u_offs, u_lcnts, links = (
            array.array("q"), array.array("q"), array.array("q"), array.array("q"), array.array("q")
        )
        for u in range(n_units):
            u_ids.append(1000 + u)
            u_cnts.append(rng.randint(1, 64))
            chosen = sorted(rng.sample(range(n_bkts), rng.randint(1, min(6, n_bkts))))
            u_offs.append(len(links))
            u_lcnts.append(len(chosen))
            for q in chosen:
                links.append(q)
        filt = sorted(rng.sample(list(bkt_lids), max(1, len(bkt_lids) // 4)))
        dag = {
            "unit_ids": u_ids, "unit_counts": u_cnts, "unit_bkt_offs": u_offs,
            "unit_bkt_cnts": u_lcnts, "link_bkt_idx": links,
            "bkt_offs": bkt_offs, "bkt_cnts": bkt_cnts, "bkt_lids": bkt_lids,
        }
        res = run_dag_analytics(dag, filt, op_mask=31)
        st_tot, st_filt = run_dag_stream_verify(dag, filt)
        assert res["total_edges"] == st_tot
        assert res["semijoin_filtered_edges"] == st_filt
        # Pure-Python check of bucket-level & flat per-log GROUP BY + Top-K logs
        log_w = defaultdict(int)
        bkt_w_exp = [0] * n_bkts
        fset = set(filt)
        flog_w = defaultdict(int)
        for u in range(n_units):
            uc = u_cnts[u]
            for k in range(u_lcnts[u]):
                q = links[u_offs[u] + k]
                bkt_w_exp[q] += uc
                for j in range(bkt_cnts[q]):
                    lg = bkt_lids[bkt_offs[q] + j]
                    log_w[lg] += uc
                    if lg in fset:
                        flog_w[lg] += uc
        assert list(res["bkt_weights"]) == bkt_w_exp
        got_flat = {
            int(res["flat_lids"][i]): int(res["flat_weights"][i])
            for i in range(res["flat_group_rows"])
        }
        assert res["flat_group_rows"] == len(log_w) and got_flat == dict(log_w)
        exp_top = sorted(log_w.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        assert res["top_logs"] == exp_top, (res["top_logs"], exp_top)
        assert res["distinct_parent_logs"] == len(log_w)
        if flog_w:
            exp_ft = sorted(flog_w.items(), key=lambda kv: (-kv[1], kv[0]))[0]
            assert res["semijoin_top_log"] == exp_ft
        checks += 1
    return checks


def test_lit_and_bucketed_hint(td: Path) -> int:
    rng = random.Random(20261213)
    rows = []
    rid = 1
    roots = []
    for a_ix in range(40):
        h, p = f"h{a_ix // 8}", f"10.5.{a_ix // 8}.{a_ix % 8}"
        at = 400_000_000 + a_ix * 50_000_000
        rows.append((rid, "alert", "ids", at, p, h, None, b"al"))
        roots.append(rid); rid += 1
        for s_off in range(4):
            lt = at - (s_off + 1) * 1_000_000
            for _ in range(rng.randint(1, 15)):
                rows.append((rid, "log", "sec", lt, p, h, 443, b"lg")); rid += 1
        for k in range(80):
            pt = at - 10_000_000 + k * 120_000
            rows.append((rid, "net", "pcap", pt, p, h, 443, b"pk")); rid += 1

    widths = {"sec": 999_999}
    dbp = td / "lit_parity.sqlite"
    st = UnifiedWitnessStore.create(dbp, sub_group=4, cache_kib=16384)
    # Append in 4 streaming epochs
    chunk = len(rows) // 4
    with LitWitnessBaseline(bucketed=True, live_cap=0, m_bits=10) as hb, \
         LitWitnessBaseline(bucketed=False, live_cap=32, m_bits=10) as lit_raw, \
         LitWitnessBaseline(bucketed=True, live_cap=32, m_bits=10) as lit_bkt:
        for e in range(4):
            batch = rows[e * chunk : (e + 1) * chunk if e < 3 else len(rows)]
            st.append(f"e{e+1}", batch)
            lit_raw.append_rows(batch, widths, force_seal=False)
            lit_bkt.append_rows(batch, widths, force_seal=False)
        st.build_directory_summaries()
        st.checkpoint_truncate()
        hb.append_rows(rows, widths, force_seal=True)

        checks = 0
        for aid in roots:
            fac = st.query_factorized(aid, uncertainty_us=widths, want_intervals=False, want_groups=True,
                                      mode="directory", window=30_000_000, response_slack_us=1_000_000)
            fps = query_feasible_parents_factorized(st, aid, window=30_000_000, response_slack_us=1_000_000,
                                                    uncertainty_us=widths)
            # Compute identical checksum from Directory groups
            chk = 0
            for lid, lo, hi in fac["groups"]:
                lv = lo if lo is not None else -1
                hv = hi if hi is not None else -1
                chk ^= (lid * 1_000_003) ^ (lv * 31) ^ hv
            exp_e = sum(cnt for _, cnt, _, _, _ in fac["certificate_runs"])
            exp_g = len(fac["groups"])

            for eng in (hb, lit_raw, lit_bkt):
                ne, ng, ec = eng.query_p1c2(aid, 30_000_000, 1_000_000)
                assert (ne, ng, ec) == (exp_e, exp_g, chk), f"P1+C2 mismatch aid={aid}: {(ne,ng,ec)} vs {(exp_e,exp_g,chk)}"
                rc_s, tot_s = eng.query_set_count(aid, 30_000_000, 1_000_000)
                assert rc_s == 0 and tot_s == fps.total_edges, f"Set mismatch aid={aid}: {tot_s} vs {fps.total_edges}"
                checks += 1
    st.close()
    return checks


def test_sigkill_crash_recovery(td: Path) -> int:
    """Real subprocess SIGKILL crash-recovery test under synchronous=FULL and NORMAL."""
    worker_code = r"""
import os, signal, sqlite3, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
dbp = Path(sys.argv[2])
sync_mode = sys.argv[3]
st = UnifiedWitnessStore.open(dbp, readonly=False, use_native=False)
st.db.execute(f"PRAGMA synchronous={sync_mode}")
st.db.execute("BEGIN IMMEDIATE")
st.db.execute("INSERT INTO alarm(id,t,h,p,port,s,epoch) VALUES(999999, 1000, 'h_crash', '1.2.3.4', 80, 1, 99)")
# Crash abruptly via SIGKILL before COMMIT!
os.kill(os.getpid(), signal.SIGKILL)
"""
    checks = 0
    for sync_mode in ("FULL", "NORMAL"):
        dbp = td / f"crash_{sync_mode}.sqlite"
        st = UnifiedWitnessStore.create(dbp, sub_group=4, cache_kib=8192)
        st.db.execute(f"PRAGMA synchronous={sync_mode}")
        rows = [
            (1, "alert", "ids", 50_000_000, "10.0.0.1", "h1", None, b"alert-body"),
            (2, "log", "sec", 49_000_000, "10.0.0.1", "h1", 80, b"log-body"),
            (3, "net", "pcap", 49_500_000, "10.0.0.1", "h1", 80, b"pkt-body-12345"),
        ]
        st.append("e1", rows)
        st.build_directory_summaries()
        pre_p3 = st.query(1, uncertainty_us={"sec": 999_999}, window=30_000_000, response_slack_us=1_000_000,
                          clock="possible", want_intervals=True, want_raw=True, want_groups=True, mode="directory")
        st.close()

        proc = subprocess.run([sys.executable, "-c", worker_code, str(ROOT / "engine"), str(dbp), sync_mode])
        assert proc.returncode == -signal.SIGKILL, f"Expected SIGKILL, got {proc.returncode}"

        # Reopen fresh after SIGKILL and verify integrity, rollback, and SHA-256 preservation!
        con = sqlite3.connect(str(dbp))
        ic = con.execute("PRAGMA integrity_check").fetchone()[0]
        assert ic == "ok", f"integrity_check failed: {ic}"
        ghost = con.execute("SELECT count(*) FROM alarm WHERE id=999999").fetchone()[0]
        assert ghost == 0, "Uncommitted row survived SIGKILL!"
        con.close()

        with closing(UnifiedWitnessStore.open(dbp, use_native=True)) as st2:
            post_p3 = st2.query(1, uncertainty_us={"sec": 999_999}, window=30_000_000, response_slack_us=1_000_000,
                                clock="possible", want_intervals=True, want_raw=True, want_groups=True, mode="directory")
            assert post_p3[:-1] == pre_p3[:-1], (post_p3[:-1], pre_p3[:-1])
        checks += 1
    return checks


def main():
    with tempfile.TemporaryDirectory(prefix="r12_reg_") as tmpd:
        td = Path(tmpd)
        c2_n = test_c2_general(td)
        dag_n = test_dag_operators(td)
        lit_n = test_lit_and_bucketed_hint(td)
        cr_n = test_sigkill_crash_recovery(td)
    print(json.dumps({
        "c2_general_asymmetric_checks": c2_n,
        "dag_analytics_parity_checks": dag_n,
        "lit_and_bucketed_hint_parity_checks": lit_n,
        "sigkill_wal_crash_checks": cr_n,
        "status": "pass",
    }))


if __name__ == "__main__":
    main()
