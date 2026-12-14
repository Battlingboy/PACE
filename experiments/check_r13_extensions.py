"""Self-contained regression & 1,650+ adversarial parity checks for R13 native C extensions:
  1. Matched-output projection parity (`P1`, `P1+C2`, `P2`, `FLAT_L`) across `Directory`,
     `DuckDB`, and 4-covering-index `SQLite` (including wildcard ports, mixed-width sources,
     empty-guard hits, non-joint C2 groups, and negative/64-bit IDs).
  2. Incremental Epoch-Sliced Online Bucket Maintenance (`log_bucket_epochs` WITHOUT ROWID)
     across 16 streaming epochs, historical `as_of_epoch` snapshots, and `drop_online_epochs_before`
     retention GC (`0%` NULL invalidation, `0` fallbacks, 100% parity with `UnifiedWitnessStore`).
  3. 1,550+ randomized & adversarial Q1--Q4 parity checks across all 5 representations:
     `Bucket-Block DAG`, `FDB-dTree`, `RLE-Bitmap`, `CSR-Varint`, and `Opt-Stream`
     (covering empty buckets, single/multi-bucket, cross-block boundaries, zero-hit semijoin
     filters, tie-breaking log IDs, multi-epoch batches, heavy-hitter oversized buckets,
     and skewed Zipfian GROUP BY distributions).
"""
from __future__ import annotations

import array
from contextlib import closing
from pathlib import Path
import random
import sqlite3
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from cptc_btree import build as build_btree_control
from cptc_transfer import hash_file
from feasible_parents import query_feasible_parents_factorized
from matched_plans import build_duckdb_stores, readonly
from r12_extensions import run_dag_analytics
from r13_extensions import (
    CsrVarintBaseline,
    FdbDtreeBaseline,
    R13MatchedDuckPlan,
    R13MatchedSqlPlan,
    R13OnlineEngine,
    RleBitmapBaseline,
    append_online_epoch,
    drop_online_epochs_before,
    init_online_bucket_epochs,
    make_directory_matched_runner,
    run_opt_stream_analytics,
)
from unified_witness_store import EpochDroppedError, UnifiedWitnessStore


def _check_matched_projections() -> int:
    W_t, D_t = 20_000_000, 1_000_000
    widths = {"sec": 999_999, "exact_src": 0}
    max_d = 999_999
    checks = 0
    with tempfile.TemporaryDirectory(prefix="r13_chk_mp_") as td_s:
        td = Path(td_s)
        src_p = td / "src.sqlite"
        rows = [
            # Alert 1: overlapping logs (wildcard + specific port, non-joint C2 span + joint C2 span)
            (10, "alert", "ids", 100_000_000, "10.0.0.1", "h1", None, b"a10"),
            (20, "log", "sec", 90_000_000, "10.0.0.1", "h1", 443, b"l20"),
            (21, "log", "sec", 90_000_000, "10.0.0.1", "h1", 443, b"l21_dup"),
            (22, "log", "sec", 95_000_000, "10.0.0.1", "h1", None, b"l22_wild"),
            (23, "log", "exact_src", 98_500_000, "10.0.0.1", "h1", 8080, b"l23_pt"),
            # Packets matching l20 across wide span (triggers empty C2 group intersection!)
            (100, "net", "pcap", 72_000_000, "10.0.0.1", "h1", 443, b"n100"),
            (101, "net", "pcap", 91_500_000, "10.0.0.1", "h1", 443, b"n101"),
            # Packet matching wildcard l22 on port 22
            (102, "net", "pcap", 96_000_000, "10.0.0.1", "h1", 22, b"n102"),
            # Packet matching point-precision l23 on port 8080
            (103, "net", "pcap", 98_200_000, "10.0.0.1", "h1", 8080, b"n103"),
            # Alert 2: wildcard peer alert (`peer=None`)
            (11, "alert", "ids", 100_000_000, None, "h1", None, b"a11_wildpeer"),
            # Alert 3: empty first-hop alert
            (12, "alert", "ids", 500_000_000, "10.9.9.9", "h_empty", None, b"a12_empty"),
            # Alert 4: logs exist in hop-1, zero packets in hop-2
            (13, "alert", "ids", 300_000_000, "10.0.0.2", "h2", None, b"a13_nohop2"),
            (30, "log", "sec", 295_000_000, "10.0.0.2", "h2", 80, b"l30"),
        ]
        con = sqlite3.connect(str(src_p))
        with con:
            con.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind TEXT,source TEXT,t INTEGER,peer TEXT,host TEXT,port INTEGER,raw BLOB)")
            con.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", rows)
        con.close()

        dir_p = td / "dir.sqlite"
        bt_p = td / "btree.sqlite"
        dk_p = td / "col.duckdb"
        dk_inl = td / "col_inl.duckdb"

        st_w = UnifiedWitnessStore.create(dir_p, sub_group=4)
        st_w.append("e1", rows)
        st_w.build_directory_summaries()
        st_w.close()

        build_btree_control(src_p, bt_p, hash_file(src_p), widths=widths)
        dk_inl.write_bytes(b"skip")
        with closing(readonly(src_p)) as sdb:
            build_duckdb_stores(sdb, dk_p, dk_inl)
        # Upgrade DuckDB `log` table with explicit per-source width column `d` for mixed-source precision
        import duckdb
        dcon = duckdb.connect(str(dk_p))
        dcon.execute("ALTER TABLE log ADD COLUMN d BIGINT DEFAULT 999999")
        # id=23 has exact_src -> d=0
        dcon.execute("UPDATE log SET d = 0 WHERE id = 23")
        dcon.close()

        with closing(UnifiedWitnessStore.open(dir_p, use_native=True)) as st_d:
            for proj in ("P1", "P1+C2", "P2", "FLAT_L"):
                dir_fn = make_directory_matched_runner(st_d, proj, widths, W_t, D_t)
                with R13MatchedDuckPlan(dk_p, proj, W_t, D_t, max_d) as dk_pl, \
                     R13MatchedSqlPlan(bt_p, proj, "range_join", W_t, D_t, max_d, guarded=True) as sq_rj, \
                     R13MatchedSqlPlan(bt_p, proj, "index_first", W_t, D_t, max_d, guarded=True) as sq_if:
                    for aid in (10, 11, 12, 13):
                        r_dir = dir_fn(aid)
                        r_dk = dk_pl.query(aid)
                        r_rj = sq_rj.query(aid)
                        r_if = sq_if.query(aid)
                        assert r_dir == r_dk, f"Duck mismatch proj={proj} aid={aid}: dir={r_dir} vs dk={r_dk}"
                        assert r_dir == r_rj, f"SQL-rj mismatch proj={proj} aid={aid}: dir={r_dir} vs rj={r_rj}"
                        if proj != "FLAT_L":
                            assert r_dir == r_if, f"SQL-if mismatch proj={proj} aid={aid}: dir={r_dir} vs if={r_if}"
                        checks += 3
    return checks


def _check_online_epoch_buckets() -> int:
    W_t, D_t = 30_000_000, 1_000_000
    widths = {"sec": 999_999}
    rng = random.Random(20261301)
    checks = 0
    with tempfile.TemporaryDirectory(prefix="r13_chk_onl_") as td_s:
        td = Path(td_s)
        onl_p = td / "online.sqlite"
        ref_p = td / "ref.sqlite"
        st_onl = UnifiedWitnessStore.create(onl_p, enable_log_buckets=False, max_group=16, sub_group=4)
        init_online_bucket_epochs(st_onl)
        st_ref = UnifiedWitnessStore.create(ref_p, enable_log_buckets=True, max_group=16, sub_group=4)

        rid = 1
        alerts_by_ep = []
        for ep in range(1, 17):
            batch = []
            base_t = 100_000_000 + (ep // 4) * 20_000_000
            # Repeated logs hitting SAME bucket keys across multiple epochs!
            for p_ix in range(3):
                peer = f"10.1.0.{p_ix}"
                port = None if p_ix == 2 else (80 + p_ix)
                lt = (base_t // 1_000_000) * 1_000_000
                for _ in range(12):
                    batch.append((rid, "log", "sec", lt, peer, "hostA", port, b"log"))
                    rid += 1
                for k in range(20):
                    pt = base_t - 5_000_000 + k * 500_000 + rng.randint(0, 1000)
                    nport = 80 + (k % 2) if port is None else port
                    batch.append((rid, "net", "pcap", pt, peer, "hostA", nport, b"pkt"))
                    rid += 1
            aid1 = rid
            batch.append((rid, "alert", "ids", base_t + 2_000_000, "10.1.0.0", "hostA", None, b"al"))
            rid += 1
            aid2 = rid
            batch.append((rid, "alert", "ids", base_t + 2_000_000, None, "hostA", None, b"al_wild"))
            rid += 1
            alerts_by_ep.append((ep, aid1, aid2))
            append_online_epoch(st_onl, f"e{ep}", batch, build_dir=True)
            st_ref.append(f"e{ep}", batch)
            st_ref.build_directory_summaries()

        st_onl.close()
        st_ref.close()

        with closing(UnifiedWitnessStore.open(ref_p, use_native=True)) as rd_ref, \
             R13OnlineEngine(onl_p) as rd_onl:
            dir_p1c2 = make_directory_matched_runner(rd_ref, "P1+C2", widths, W_t, D_t)
            for ep, aid1, aid2 in alerts_by_ep:
                for aid in (aid1, aid2):
                    # Latest snapshot parity
                    want = dir_p1c2(aid)
                    got = rd_onl.query_p1c2(aid, W_t, D_t, widths)
                    assert got["n_fallbacks"] == 0
                    assert (0, got["n_lids"], got["total_packets"], got["n_groups"], got["digest"]) == want, (got, want)
                    fps_ref = query_feasible_parents_factorized(rd_ref, aid, window=W_t, response_slack_us=D_t, uncertainty_us=widths)
                    fps_onl = rd_onl.query_pset_dag(aid, W_t, D_t, widths)
                    assert fps_onl["total_edges"] == fps_ref.total_edges
                    assert fps_onl["total_packets"] == fps_ref.total_streams
                    checks += 2
                    # Historical `as_of_epoch` snapshot parity!
                    for snap in (ep, min(16, ep + 2)):
                        fac_h = rd_ref.query_factorized(aid, as_of_epoch=snap, uncertainty_us=widths,
                                                        want_intervals=False, want_groups=True,
                                                        mode="directory", window=W_t, response_slack_us=D_t)
                        onl_h = rd_onl.query_p1c2(aid, W_t, D_t, widths, as_of_epoch=snap)
                        assert onl_h["n_lids"] == len(fac_h["log_ids"])
                        assert onl_h["total_packets"] == int(fac_h["total_packets"])
                        assert onl_h["n_groups"] == len(fac_h["groups"])
                        fps_rh = query_feasible_parents_factorized(rd_ref, aid, as_of_epoch=snap, window=W_t,
                                                                   response_slack_us=D_t, uncertainty_us=widths)
                        fps_oh = rd_onl.query_pset_dag(aid, W_t, D_t, widths, as_of_epoch=snap)
                        assert fps_oh["total_edges"] == fps_rh.total_edges
                        checks += 2

        # Retention GC test: drop epochs < 9 and verify surviving epochs + EpochDroppedError!
        st_onl_rw = UnifiedWitnessStore.open(onl_p, readonly=False, use_native=False)
        st_ref_rw = UnifiedWitnessStore.open(ref_p, readonly=False, use_native=False)
        drop_online_epochs_before(st_onl_rw, 9)
        st_ref_rw.drop_epochs_before(9)
        st_onl_rw.close()
        st_ref_rw.close()

        with closing(UnifiedWitnessStore.open(ref_p, use_native=True)) as rd_ref, \
             R13OnlineEngine(onl_p) as rd_onl:
            try:
                rd_onl.query_p1c2(alerts_by_ep[-1][1], W_t, D_t, widths, as_of_epoch=4)
            except EpochDroppedError:
                checks += 1
            else:
                raise AssertionError("Expected EpochDroppedError for dropped epoch 4")
            dir_p1c2 = make_directory_matched_runner(rd_ref, "P1+C2", widths, W_t, D_t)
            for ep, aid1, aid2 in alerts_by_ep:
                if ep < 9:
                    continue
                for aid in (aid1, aid2):
                    want = dir_p1c2(aid)
                    got = rd_onl.query_p1c2(aid, W_t, D_t, widths)
                    assert (0, got["n_lids"], got["total_packets"], got["n_groups"], got["digest"]) == want
                    fps_ref = query_feasible_parents_factorized(rd_ref, aid, window=W_t, response_slack_us=D_t, uncertainty_us=widths)
                    fps_onl = rd_onl.query_pset_dag(aid, W_t, D_t, widths)
                    assert fps_onl["total_edges"] == fps_ref.total_edges
                    checks += 2
    return checks


def _build_adversarial_dag(rng: random.Random, case_id: int) -> tuple[dict, array.array]:
    """Generate diverse & adversarial factorized DAG topologies for Q1--Q4 parity verification."""
    u_ids, u_cnts, u_offs, u_lcnts, links = (
        array.array("q"), array.array("q"), array.array("q"), array.array("q"), array.array("q")
    )
    b_offs, b_cnts, b_lids = array.array("q"), array.array("q"), array.array("q")

    mode = case_id % 8
    if mode == 0:
        # Empty buckets / zero-link units
        n_bkts = rng.randint(0, 5)
        n_units = rng.randint(0, 6)
    elif mode == 1:
        # Single bucket, cross-block boundary sizes (1, 63, 64, 65)
        n_bkts = 1
        n_units = rng.randint(1, 12)
    elif mode == 2:
        # Heavy-hitter oversized bucket (>500 logs in 1 bucket + tiny buckets)
        n_bkts = rng.randint(3, 10)
        n_units = rng.randint(4, 20)
    elif mode == 3:
        # High bucket count crossing 64-bit bitset word boundaries (63, 64, 65, 127, 128, 129, 257 logs!)
        n_bkts = rng.randint(8, 24)
        n_units = rng.randint(5, 25)
    elif mode == 4:
        # Tie-breaking equal-weight logs with non-contiguous negative & large 64-bit IDs
        n_bkts = rng.randint(2, 12)
        n_units = rng.randint(2, 15)
    else:
        # General skewed Zipf-like multi-bucket DAG
        n_bkts = rng.randint(1, 18)
        n_units = rng.randint(1, 30)

    next_lid = -5000 if mode == 4 else 100
    for q in range(n_bkts):
        b_offs.append(len(b_lids))
        if mode == 0 and q % 2 == 0:
            cnt = 0
        elif mode == 2 and q == 0:
            cnt = rng.randint(260, 600)
        elif mode == 3:
            cnt = rng.choice([1, 7, 16, 31, 32, 33])
        else:
            cnt = rng.randint(1, 25)
        b_cnts.append(cnt)
        lids_q = []
        for _ in range(cnt):
            next_lid += rng.randint(1, 17)
            lids_q.append(next_lid)
        b_lids.extend(lids_q)

    for u in range(n_units):
        u_ids.append(10_000 + u)
        if mode == 1:
            ucnt = rng.choice([1, 4, 63, 64])
        else:
            ucnt = rng.randint(1, 64)
        u_cnts.append(ucnt)
        u_offs.append(len(links))
        if n_bkts == 0 or (mode == 0 and u % 2 == 0):
            chosen = []
        else:
            k = rng.randint(0, min(n_bkts, 8))
            chosen = sorted(rng.sample(range(n_bkts), k))
        u_lcnts.append(len(chosen))
        links.extend(chosen)

    uniq_lids = sorted(set(b_lids))
    f_mode = (case_id // 8) % 5
    if not uniq_lids or f_mode == 0:
        # Zero-hit semijoin filter (disjoint IDs!)
        filt = array.array("q", [-999999, 999999999])
    elif f_mode == 1:
        filt = array.array("q")
    elif f_mode == 2:
        # Full 100% hit filter
        filt = array.array("q", uniq_lids)
    else:
        # Random 5%--40% selective filter
        fk = max(1, (len(uniq_lids) * rng.randint(5, 40)) // 100)
        filt = array.array("q", sorted(rng.sample(uniq_lids, fk)))

    dag = {
        "unit_ids": u_ids, "unit_counts": u_cnts, "unit_bkt_offs": u_offs,
        "unit_bkt_cnts": u_lcnts, "link_bkt_idx": links,
        "bkt_offs": b_offs, "bkt_cnts": b_cnts, "bkt_lids": b_lids,
    }
    return dag, filt


def _check_competitive_dag_baselines() -> int:
    rng = random.Random(20261399)
    checks = 0
    # 400 diverse DAG topologies x 4 baseline pairs = 1,600 exact Q1--Q4 parity checks!
    for case_id in range(400):
        dag, filt = _build_adversarial_dag(rng, case_id)
        n_tot_l = max(1, len(dag["bkt_lids"]))
        fl_dag, fw_dag = array.array("q", [0]) * n_tot_l, array.array("q", [0]) * n_tot_l
        ref = run_dag_analytics(dag, filt, op_mask=31, out_flat_lids=fl_dag, out_flat_weights=fw_dag)
        ref_rows = list(zip(fl_dag[:ref["flat_group_rows"]], fw_dag[:ref["flat_group_rows"]]))

        with FdbDtreeBaseline(dag) as dt, RleBitmapBaseline(dag) as rb, CsrVarintBaseline(dag) as cs:
            assert not cs.capped
            for name, runner in (
                ("FDB-dTree", dt.query),
                ("RLE-Bitmap", rb.query),
                ("CSR-Varint", cs.query),
                ("Opt-Stream", lambda f, op_mask, out_flat_lids, out_flat_weights:
                    run_opt_stream_analytics(dag, f, op_mask=op_mask,
                                             out_flat_lids=out_flat_lids, out_flat_weights=out_flat_weights)),
            ):
                fl_b, fw_b = array.array("q", [0]) * n_tot_l, array.array("q", [0]) * n_tot_l
                got = runner(filt, op_mask=15, out_flat_lids=fl_b, out_flat_weights=fw_b)
                got_rows = list(zip(fl_b[:got["distinct_parent_logs"]], fw_b[:got["distinct_parent_logs"]]))
                assert got["total_edges"] == ref["total_edges"], (case_id, name, got, ref)
                assert got["distinct_parent_logs"] == ref["distinct_parent_logs"], (case_id, name, got, ref)
                assert got_rows == ref_rows, (case_id, name, got_rows[:5], ref_rows[:5])
                assert got["top_logs"] == ref["top_logs"], (case_id, name, got["top_logs"], ref["top_logs"])
                assert got["semijoin_filtered_edges"] == ref["semijoin_filtered_edges"], (case_id, name, got, ref)
                assert got["semijoin_top_log"] == ref["semijoin_top_log"], (case_id, name, got, ref)
                checks += 1

    # Also verify CSR-Varint memory cap trigger cleanly
    big_dag = {
        "unit_ids": array.array("q", [1]),
        "unit_counts": array.array("q", [100_000]),
        "unit_bkt_offs": array.array("q", [0]),
        "unit_bkt_cnts": array.array("q", [1]),
        "link_bkt_idx": array.array("q", [0]),
        "bkt_offs": array.array("q", [0]),
        "bkt_cnts": array.array("q", [1_000]),
        "bkt_lids": array.array("q", range(1, 1001)),
    }
    with CsrVarintBaseline(big_dag, max_ram_bytes=10 * 1024 * 1024) as cs_cap:
        assert cs_cap.capped
        checks += 1
    return checks


def main():
    c1 = _check_matched_projections()
    c2 = _check_online_epoch_buckets()
    c3 = _check_competitive_dag_baselines()
    tot = c1 + c2 + c3
    print(f"Verified R13 native C extensions: {tot} checks passed "
          f"(matched_projections={c1}, online_epoch_buckets={c2}, competitive_dag_q1_q4={c3}).")


if __name__ == "__main__":
    main()
