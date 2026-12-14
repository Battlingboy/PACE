"""R8 automated regression suite:
1. Generalized Proposition 2 (C4) across asymmetric windows (both P >= Q and P < Q),
   all 3 execution strategies (packet_scan, block_scan, two_probe_dir), log_buckets vs. raw logs,
   compute_max_budget={True, False}, and C11 (accel=True) vs. Python (accel=False) vs. brute-force oracle.
2. In-memory C11 HINT^m (SIGMOD'22) exact parity on P1, P2/C2, and Set-Valued Parent Sets.
3. Parameterized block capacities (16..256 slots) and subchunk sizes (1..64 slots) SHA-256 P3 parity
   and C11 factorized parent-set RAM/degree/streaming-unpack verification.
"""
from contextlib import closing
import json
from pathlib import Path
import random
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "experiments"))

from feasible_parents import query_feasible_parents, query_feasible_parents_factorized
from hint_baseline import HintWitnessBaseline
from unified_witness_store import UnifiedWitnessStore


def brute_c4_oracle(rows, aid, B, widths, domain, w1, d1, w2, d2):
    alert = next(r for r in rows if r[1] == "alert" and r[0] == aid)
    at, ap, ah = alert[3], alert[4], alert[5]
    L_a, U_a = at - w1, at + d1
    intervals = []
    strong_hit = False
    for lid, kind, src, s_l, lp, lh, lport, _ in rows:
        if kind != "log" or lh != ah or not lp or (ap is not None and lp != ap):
            continue
        if widths is not None and src not in widths:
            continue
        prec = widths[src] if widths else 0
        opened = (domain == "continuous" and prec > 0)
        w_us = (prec + 1) if opened else prec
        for nid, nkind, _, nt, np_peer, nh, nport, _ in rows:
            if nkind != "net" or nh != ah or np_peer != lp:
                continue
            if lport is not None and lport != nport:
                continue
            u = max(L_a, nt - d2)
            v = min(U_a, nt + w2)
            if u > v:
                continue
            lo = float(u - s_l - w_us)
            hi = float(v - s_l)
            if lo > hi or (lo == hi and opened):
                continue
            intervals.append((lo, opened, hi))
            if ((-B > lo) if opened else (-B >= lo)) and B <= hi:
                strong_hit = True

    def max_at_zero(rngs):
        cands = [
            (min(-lo, hi), not (op and -lo <= hi))
            for lo, op, hi in rngs
            if (lo < 0.0 or (lo == 0.0 and not op)) and hi >= 0.0
        ]
        return max(cands, default=(None, False))

    merged = []
    for lo, op, hi in sorted(intervals, key=lambda x: (x[0], x[1])):
        if merged and lo <= merged[-1][2]:
            merged[-1][2] = max(hi, merged[-1][2])
        else:
            merged.append([lo, op, hi])

    weak_hit = any(
        ((-B > lo) if op else (-B >= lo)) and B <= hi
        for lo, op, hi in merged
    )
    mw, mw_att = max_at_zero(merged)
    ms, ms_att = max_at_zero(intervals)
    return {
        "weak_survives": weak_hit,
        "strong_survives": strong_hit,
        "max_strong_budget_us": ms,
        "max_strong_attained": ms_att,
        "max_weak_budget_us": mw,
        "max_weak_attained": mw_att,
    }


def main():
    rng = random.Random(20261210)
    c4_checks = 0
    hint_checks = 0
    layout_checks = 0

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)

        # --- 1. Generalized C4 (P >= Q and P < Q) across 3 modes, C11 & Python ---
        for trial in range(10):
            rows = []
            rid = 1
            for a_ix in range(3):
                rows.append((rid, "alert", "ids", 1000 + a_ix * 30,
                             None if a_ix == 0 else "10.0.0.2", "web1", None, b"alert-raw"))
                rid += 1
            for _ in range(45):
                rows.append((rid, "log", rng.choice(("sec", "app")),
                             rng.randint(940, 1080), rng.choice(("10.0.0.2", "10.0.0.3")),
                             "web1", rng.choice((80, 443, None)), b"log-raw-line-" * 5))
                rid += 1
            for _ in range(160):
                rows.append((rid, "net", "pcap", rng.randint(920, 1100),
                             rng.choice(("10.0.0.2", "10.0.0.3")), "web1",
                             rng.choice((80, 443, None)), b"pkt-frame-" * 6))
                rid += 1

            db_path = td_path / f"c4_trial_{trial}.sqlite"
            ws_w = UnifiedWitnessStore.create(db_path, max_group=16, sub_group=4)
            mid = len(rows) // 2
            ws_w.append("b1", rows[:mid])
            ws_w.build_directory_summaries()
            ws_w.append("b2", rows[mid:])
            ws_w.close()

            ws = UnifiedWitnessStore.open(db_path, use_native=True)
            assert ws.native_enabled
            widths = {"sec": 10, "app": 0}
            # Test ALL 4 pivot regimes: P=Q (25,5,25,5), P+1=Q (20,10,20,9), P>Q (15,10,25,15), and P+1<Q ((40,15,12,3),(30,10,8,2))
            win_configs = [(25, 5, 25, 5), (20, 10, 20, 9), (15, 10, 25, 15), (40, 15, 12, 3), (30, 10, 8, 2)]
            for aid in (1, 2, 3):
                for w1, d1, w2, d2 in win_configs:
                    for dom in ("continuous", "closed"):
                        for B in (0.0, 1.5, 6.0, 15.0):
                            exp = brute_c4_oracle(rows, aid, B, widths, dom, w1, d1, w2, d2)
                            for mode in ("packet_scan", "block_scan", "two_probe_dir"):
                                for ub in (True, False):
                                    for acc in (True, False):
                                        got = ws.query_c4_skew(
                                            aid, skew_budget_us=B, uncertainty_us=widths, domain=dom,
                                            window=w1, response_slack_us=d1, net_window=w2, net_slack_us=d2,
                                            want_triples=False, compute_max_budget=True,
                                            c4_mode=mode, use_buckets=ub, accel=acc,
                                        )
                                        for k, v in exp.items():
                                            assert got[k] == v, (trial, aid, w1, d1, w2, d2, dom, B, mode, ub, acc, k, got[k], v)
                                        c4_checks += 1
                                # Also check fast single-pass compute_max_budget=False
                                got_fast = ws.query_c4_skew(
                                    aid, skew_budget_us=B, uncertainty_us=widths, domain=dom,
                                    window=w1, response_slack_us=d1, net_window=w2, net_slack_us=d2,
                                    want_triples=False, compute_max_budget=False,
                                    c4_mode=mode, use_buckets=True, accel=True,
                                )
                                assert got_fast["weak_survives"] == exp["weak_survives"]
                                assert got_fast["strong_survives"] == exp["strong_survives"]
                                c4_checks += 1

            # --- 2. In-Memory C11 HINT^m exact parity on P1, P2/C2, and Parent Sets ---
            with HintWitnessBaseline.from_evidence_rows(rows, widths, m_bits=8) as hint:
                for aid in (1, 2, 3):
                    W, D = 25, 5
                    l1, e1, *_ = ws.query(aid, uncertainty_us=widths, clock="possible",
                                          want_intervals=False, want_raw=False, mode="directory",
                                          window=W, response_slack_us=D)
                    hl1, he1 = hint.query_p1(aid, W, D)
                    assert hl1 == l1 and he1 == e1, (trial, aid, "HINT P1 mismatch")

                    l2, _, iv2, _, _, g2, _ = ws.query(aid, uncertainty_us=widths, clock="possible",
                                                       want_intervals=True, want_raw=False, want_groups=True,
                                                       mode="directory", window=W, response_slack_us=D)
                    hl2, hiv2, hg2 = hint.query_p2(aid, W, D)
                    assert hl2 == l2 and hiv2 == iv2 and hg2 == g2, (trial, aid, "HINT P2/C2 mismatch")

                    hl3, hn3, hg3 = hint.query_p1c2_groups(aid, W, D)
                    assert hl3 == l2 and hn3 == len(iv2) and hg3 == g2, (trial, aid, "HINT mode-3 P1+C2 mismatch")

                    ps_ref = query_feasible_parents(ws, aid, window=W, response_slack_us=D, uncertainty_us=widths)
                    ref_pairs = sorted((s.locator, p.locator) for s in ps_ref.streams for p in s.parents)
                    rc_h, tot_h, hpairs = hint.query_parent_sets(aid, W, D)
                    assert rc_h == 0 and tot_h == len(ref_pairs) and sorted(hpairs) == ref_pairs
                    hint_checks += 4

            ws.close()

        # --- 3. Block-size (16..256) & subchunk-size (1..64) P3 SHA-256 parity + factorized unpack ---
        big_rows = []
        rid = 1
        big_rows.append((rid, "alert", "ids", 5000, "10.9.0.1", "srv", None, b"A" * 90)); rid += 1
        for i in range(60):
            big_rows.append((rid, "log", "sec", 4980 + (i % 5) * 4, "10.9.0.1", "srv", 443,
                             f"log-entry-{i}-payload".encode() * 4))
            rid += 1
        for i in range(320):
            big_rows.append((rid, "net", "pcap", 4970 + (i // 8), "10.9.0.1", "srv", 443,
                             f"frame-{i:04d}-bytes".encode() * 5))
            rid += 1

        ref_digest = None
        widths_b = {"sec": 10}
        for mg, sg, zc, lb in ((64, 4, True, True), (16, 1, False, False), (32, 2, True, False),
                               (128, 16, True, True), (256, 64, True, True)):
            p_cfg = td_path / f"cfg_{mg}_{sg}_{int(zc)}_{int(lb)}.sqlite"
            st_w = UnifiedWitnessStore.create(p_cfg, max_group=mg, sub_group=sg,
                                              enable_log_buckets=lb, enable_text_compression=zc)
            st_w.append("e1", big_rows)
            st_w.build_directory_summaries()
            st_w.close()
            with closing(UnifiedWitnessStore.open(p_cfg, use_native=True)) as st_r:
                assert st_r.native_enabled
                res_p3 = st_r.query(1, uncertainty_us=widths_b, clock="possible",
                                    want_intervals=True, want_raw=True, want_groups=True,
                                    mode="directory", window=40, response_slack_us=5)
                if ref_digest is None:
                    ref_digest = res_p3[:6]
                else:
                    assert res_p3[:6] == ref_digest, (mg, sg, zc, lb, "P3 SHA-256 parity mismatch")
                fm = st_r.factorized_ps_metrics(1, uncertainty_us=widths_b, window=40,
                                                response_slack_us=5, unpack_edge_cap=100_000)
                fps = query_feasible_parents_factorized(st_r, 1, window=40, response_slack_us=5,
                                                        uncertainty_us=widths_b)
                ps_mat = query_feasible_parents(st_r, 1, window=40, response_slack_us=5,
                                                uncertainty_us=widths_b)
                mat_edges = sum(len(s.parents) for s in ps_mat.streams)
                assert fm["total_edges"] == fps.total_edges == mat_edges > 0
                assert fm["unpacked_sample_edges"] == mat_edges
                assert fm["factorized_ram_bytes"] < fm["explicit_pair_bytes"] // 10
                layout_checks += 1

    print(json.dumps({
        "c4_general_mode_checks": c4_checks,
        "hint_parity_checks": hint_checks,
        "layout_sensitivity_checks": layout_checks,
        "status": "pass",
    }))


if __name__ == "__main__":
    main()
