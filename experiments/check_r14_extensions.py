"""Self-contained regression & adversarial verification suite for R14 native C11 extensions.

Verifies:
  1. 4-Tier Fair Factorization (`Bucket-Block DAG`, `Bkt-Tuple-FDB`, `Bkt-Hash-FDB`,
     `Bkt-RLE-Bitmap`, `Unbkt-Tuple-FDB`) bit-exact parity across Q1-Q5 against an
     independent brute-force Python oracle over 400 randomized + adversarial graphs
     (empty units, duplicate bucket sets, sparse high-K, Q5 HAVING thresholds, flat Q2).
  2. Unconditional overlapping-block cluster-envelope multi-branch C2 certification
     (`r14_c2_cluster_certify`) over 2,000 randomized overlapping multi-epoch fixtures
     (varying H/K_w in 0..12, overlap depth 1..8, late-arrival inversions, boundary ties):
     100% parity with exact tuple greedy-piercing oracle + strict verification of
     `blocks_decoded <= (n_branches - 1) + b_ov_straddled <= (m - 1) + b_ov_total`.
  3. Configurable native C DuckDB runner (`threads in {1, 4}`, `memory_mb in {64, 512}`)
     100% digest parity against `UnifiedWitnessStore` on `P1`, `P1+C2`, `P2`.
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

from r13_extensions import build_duckdb_matched_sql, make_directory_matched_runner
from r14_extensions import (
    BktHashFdbBaseline,
    BktRleBitmapBaseline,
    BktTupleFdbBaseline,
    BucketBlockDagCtx,
    R14ConfigurableDuckPlan,
    UnbktTupleFdbBaseline,
    build_q5_dimension_arrays,
    build_q5_packet_predicates,
    query_c2_clusters_sqlite,
    run_c2_cluster_certify,
)
from unified_witness_store import UnifiedWitnessStore


def _brute_q1_q5(
    dag: dict, unit_keep: list[int], filter_set: set[int],
    dim_map: dict[int, tuple[int, int]], min_sev: int, min_cnt: int
) -> dict:
    bkt_lids_lists = []
    for q in range(len(dag["bkt_offs"])):
        off = dag["bkt_offs"][q]
        cnt = dag["bkt_cnts"][q]
        bkt_lids_lists.append(list(dag["bkt_lids"][off:off + cnt]))

    log_cnt: dict[int, int] = {}
    log_cnt_q5: dict[int, int] = {}
    total_e = 0
    max_udeg = 0
    for u in range(len(dag["unit_counts"])):
        uc = int(dag["unit_counts"][u])
        if uc <= 0:
            continue
        off = dag["unit_bkt_offs"][u]
        cnt = dag["unit_bkt_cnts"][u]
        udeg = 0
        for k in range(cnt):
            q = int(dag["link_bkt_idx"][off + k])
            lids = bkt_lids_lists[q]
            udeg += len(lids)
            for lid in lids:
                log_cnt[lid] = log_cnt.get(lid, 0) + uc
                if unit_keep[u]:
                    log_cnt_q5[lid] = log_cnt_q5.get(lid, 0) + uc
        total_e += uc * udeg
        if udeg > max_udeg:
            max_udeg = udeg

    top_logs = sorted(log_cnt.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    sj_edges = 0
    sj_best = (0, 0)
    for lid, w in log_cnt.items():
        if lid in filter_set:
            sj_edges += w
            if w > sj_best[1] or (w == sj_best[1] and (sj_best[1] == 0 or lid < sj_best[0])):
                sj_best = (lid, w)

    q5_pairs = 0
    q5_wsum = 0
    q5_dlogs = 0
    tier_sums = [0] * 8
    for lid, w5 in log_cnt_q5.items():
        if w5 >= min_cnt and w5 > 0 and lid in dim_map:
            sev, wv = dim_map[lid]
            if sev >= min_sev:
                q5_pairs += w5
                ws = w5 * wv
                q5_wsum += ws
                q5_dlogs += 1
                tier_sums[sev & 7] += ws
    best_t, best_s = -1, 0
    for t in range(8):
        if tier_sums[t] > best_s:
            best_s = tier_sums[t]
            best_t = t

    return {
        "total_edges": total_e,
        "max_unit_degree": max_udeg,
        "distinct_parent_logs": len(log_cnt),
        "top_logs": top_logs,
        "semijoin_filtered_edges": sj_edges,
        "semijoin_top_log": sj_best,
        "q5_matched_pairs": q5_pairs,
        "q5_weighted_sum": q5_wsum,
        "q5_distinct_logs": q5_dlogs,
        "q5_top_sev_tier": best_t,
        "q5_top_sev_sum": best_s,
        "flat_map": log_cnt,
    }


def check_four_tier_q1_q5() -> int:
    rng = random.Random(20261211)
    checks = 0
    for trial in range(400):
        if trial < 10:
            # Adversarial edge shapes: empty, single-bucket, large-K sparse (K=300), duplicate runs
            n_bkts = [0, 1, 2, 64, 65, 130, 300, 10, 5, 128][trial]
            n_units = [0, 1, 5, 12, 15, 20, 25, 0, 10, 16][trial]
        else:
            n_bkts = rng.randint(1, 90)
            n_units = rng.randint(1, 35)

        b_offs, b_cnts, b_lids = array.array("q"), array.array("q"), array.array("q")
        next_lid = 100
        all_lids = []
        for _ in range(n_bkts):
            sz = rng.randint(1, 8) if n_bkts < 150 else rng.randint(1, 3)
            b_offs.append(len(b_lids))
            b_cnts.append(sz)
            for _j in range(sz):
                next_lid += rng.randint(1, 5)
                b_lids.append(next_lid)
                all_lids.append(next_lid)

        u_cnts, u_offs, u_lcnts, links = array.array("q"), array.array("q"), array.array("q"), array.array("q")
        u_keep_list = []
        prev_choice: list[int] = []
        for u in range(n_units):
            uc = 0 if (trial == 8 and u % 2 == 0) else rng.randint(1, 16)
            u_cnts.append(uc)
            u_keep_list.append(rng.randint(0, 1))
            if n_bkts == 0:
                chosen = []
            elif prev_choice and rng.random() < 0.35:
                chosen = list(prev_choice)  # force identical bucket signatures for hash/RLE merges
            else:
                k = rng.randint(0, min(n_bkts, 12))
                chosen = sorted(rng.sample(range(n_bkts), k))
            prev_choice = chosen
            u_offs.append(len(links))
            u_lcnts.append(len(chosen))
            links.extend(chosen)

        dag = {
            "unit_counts": u_cnts,
            "unit_bkt_offs": u_offs,
            "unit_bkt_cnts": u_lcnts,
            "link_bkt_idx": links,
            "bkt_offs": b_offs,
            "bkt_cnts": b_cnts,
            "bkt_lids": b_lids,
        }
        unit_keep_arr = array.array("i", u_keep_list)
        all_lids_sorted = sorted(all_lids)
        f_list = sorted(rng.sample(all_lids_sorted, max(0, len(all_lids_sorted) // 4))) if all_lids_sorted else []
        f_arr = array.array("q", f_list)
        dim_lids, dim_sev, dim_wval = build_q5_dimension_arrays(all_lids_sorted)
        dim_map = {int(dim_lids[i]): (int(dim_sev[i]), int(dim_wval[i])) for i in range(len(dim_lids))}
        min_sev = rng.randint(0, 7)
        min_cnt = rng.randint(1, 20)

        exp = _brute_q1_q5(dag, u_keep_list, set(f_list), dim_map, min_sev, min_cnt)
        pkt_keep, pkt_prefix = build_q5_packet_predicates(u_cnts, unit_keep_arr)
        tot_l = max(1, len(all_lids_sorted))

        for cls in (BucketBlockDagCtx, BktTupleFdbBaseline, BktHashFdbBaseline, BktRleBitmapBaseline, UnbktTupleFdbBaseline):
            with cls(dag) as base:
                fl_id2 = array.array("q", [0] * tot_l)
                fl_w2 = array.array("q", [0] * tot_l)
                got = base.query(
                    f_arr, dim_lids, dim_sev, dim_wval,
                    unit_keep=unit_keep_arr, pkt_keep=pkt_keep, pkt_keep_prefix=pkt_prefix,
                    min_sev=min_sev, min_cnt=min_cnt, op_mask=31,
                    out_flat_lids=fl_id2, out_flat_weights=fl_w2,
                )
                got_flat2 = {int(fl_id2[i]): int(fl_w2[i]) for i in range(got["distinct_parent_logs"])}
                assert got_flat2 == exp["flat_map"], f"{cls.__name__} flat mismatch trial={trial}"
                for key in ("total_edges", "max_unit_degree", "distinct_parent_logs", "top_logs",
                            "semijoin_filtered_edges", "semijoin_top_log",
                            "q5_matched_pairs", "q5_weighted_sum", "q5_distinct_logs",
                            "q5_top_sev_tier", "q5_top_sev_sum"):
                    assert got[key] == exp[key], f"{cls.__name__} mismatch {key} trial={trial}: {got[key]} != {exp[key]}"
                # Also verify query-time predicate independence (inverted predicate on SAME built handle!)
                if trial < 30:
                    inv_list = [1 - v for v in u_keep_list]
                    inv_u = array.array("i", inv_list)
                    inv_pk, inv_pp = build_q5_packet_predicates(u_cnts, inv_u)
                    exp_inv = _brute_q1_q5(dag, inv_list, set(f_list), dim_map, min_sev, min_cnt)
                    _, got_inv = base.bench_ns(
                        f_arr, dim_lids, dim_sev, dim_wval,
                        unit_keep=inv_u, pkt_keep=inv_pk, pkt_keep_prefix=inv_pp,
                        min_sev=min_sev, min_cnt=min_cnt, op_mask=31,
                        out_flat_lids=fl_id2, out_flat_weights=fl_w2, n_reps=2,
                    )
                    assert got_inv["q5_matched_pairs"] == exp_inv["q5_matched_pairs"]
                    assert got_inv["q5_weighted_sum"] == exp_inv["q5_weighted_sum"]
                checks += 1
    return checks


def _oracle_greedy_c2(alpha: int, omega: int, W2: int, D2: int, all_times: list[int]) -> list[tuple[int, int]]:
    if not all_times:
        return []
    ts = sorted(all_times)
    out = []
    cur_lo = max(alpha, ts[0] - D2)
    cur_hi = min(omega, ts[0] + W2)
    for t in ts[1:]:
        fl = max(alpha, t - D2)
        fh = min(omega, t + W2)
        if fl <= cur_hi:
            cur_lo = max(cur_lo, fl)
            cur_hi = min(cur_hi, fh)
        else:
            out.append((cur_lo, cur_hi))
            cur_lo, cur_hi = fl, fh
    out.append((cur_lo, cur_hi))
    return out


def check_c2_overlapping_clusters() -> int:
    rng = random.Random(20261212)
    checks = 0
    for trial in range(2000):
        alpha = rng.randint(10_000, 20_000)
        W2 = rng.randint(10, 400)
        D2 = rng.randint(0, 200)
        Kw = W2 + D2
        # Sweep H/Kw from 0 up to 10
        ratio = (trial % 11)
        H = 0 if ratio == 0 else rng.randint(max(1, int((ratio - 0.5) * Kw)), int((ratio + 1.2) * Kw) + 5)
        omega = alpha + H
        t_lo = alpha - W2
        t_hi = omega + D2

        n_epochs = rng.randint(1, 6)
        blocks_times: list[list[int]] = []
        flat_times: list[int] = []
        for _ep in range(n_epochs):
            # Create chronologically ordered blocks per epoch, with random cross-epoch overlap!
            n_ep_pts = rng.randint(0, 64)
            if n_ep_pts == 0:
                continue
            pts = sorted(rng.randint(t_lo, t_hi) for _ in range(n_ep_pts))
            bsz = rng.randint(2, 16)
            for s in range(0, len(pts), bsz):
                chunk = pts[s:s + bsz]
                blocks_times.append(chunk)
                flat_times.extend(chunk)

        rng.shuffle(blocks_times)
        exp_br = _oracle_greedy_c2(alpha, omega, W2, D2, flat_times)
        got_br, st = run_c2_cluster_certify(alpha, omega, W2, D2, blocks_times)
        assert got_br == exp_br, f"C2 cluster mismatch trial={trial}: {got_br} != {exp_br}"
        assert st["bound_holds"], f"C2 unconditional bound violated trial={trial}: {st}"
        m = 1 if H == 0 else 2 + (H - 1) // (Kw + 1)
        assert st["n_branches"] <= m, f"Branch count exceeded m trial={trial}: {st['n_branches']} > {m}"
        assert st["n_clusters_straddled"] <= max(0, st["n_branches"] - 1)
        assert st["n_blocks_decoded"] <= max(0, st["n_branches"] - 1) + st["b_ov_straddled"]
        assert st["n_blocks_decoded"] <= (m - 1) + st["b_ov_total"]
        checks += 1
    return checks


def check_configurable_duckdb() -> int:
    import duckdb
    checks = 0
    with tempfile.TemporaryDirectory(prefix="r14_chk_dk_") as td_s:
        td = Path(td_s)
        src_p = td / "src.sqlite"
        dir_p = td / "dir.sqlite"
        dk_p = td / "col.duckdb"
        W, D = 5_000_000, 1_000_000
        widths = {"log": 999_999}
        rows = []
        rid = 1
        base_t = 1_700_000_000_000_000
        alerts = []
        for a_i in range(6):
            at = base_t + a_i * 10_000_000
            rows.append((rid, "alert", "alert", at, "p0", "h0", None, f"a{a_i}".encode()))
            alerts.append(rid)
            rid += 1
            for l_i in range(8):
                lt = (at - 2_000_000 + (l_i // 2) * 1_000_000) // 1_000_000 * 1_000_000
                rows.append((rid, "log", "log", lt, "p0", "h0", 443 if l_i % 3 else None, f"l{a_i}_{l_i}".encode()))
                rid += 1
            for n_i in range(25):
                nt = at - 3_000_000 + n_i * 150_000
                rows.append((rid, "net", "pkt", nt, "p0", "h0", 443, f"n{a_i}_{n_i}".encode()))
                rid += 1

        with closing(sqlite3.connect(src_p)) as db:
            db.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY, kind TEXT, source TEXT, t INTEGER, peer TEXT, host TEXT, port INTEGER, raw BLOB)")
            db.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", rows)
            db.commit()

        st = UnifiedWitnessStore.create(dir_p, sub_group=4)
        st.append("e1", sorted(rows, key=lambda r: (r[3], r[0])))
        st.build_directory_summaries()
        st.close()

        con = duckdb.connect(str(dk_p))
        con.execute("CREATE TABLE alert(id BIGINT, h VARCHAR, p VARCHAR, t BIGINT)")
        con.execute("CREATE TABLE log(id BIGINT, h VARCHAR, p VARCHAR, port INTEGER, t BIGINT, d BIGINT)")
        con.execute("CREATE TABLE net(id BIGINT, h VARCHAR, p VARCHAR, port INTEGER, t BIGINT)")
        con.executemany("INSERT INTO alert VALUES(?,?,?,?)", [(r[0], r[5], r[4], r[3]) for r in rows if r[1] == "alert"])
        con.executemany("INSERT INTO log VALUES(?,?,?,?,?,?)", [(r[0], r[5], r[4], r[6], r[3], 999_999) for r in rows if r[1] == "log"])
        con.executemany("INSERT INTO net VALUES(?,?,?,?,?)", [(r[0], r[5], r[4], r[6], r[3]) for r in rows if r[1] == "net"])
        con.close()

        with closing(UnifiedWitnessStore.open(dir_p, use_native=True)) as rd:
            # Also verify end-to-end SQLite WAL C2 cluster certification against native directory groups
            for aid in alerts:
                c2_cl = query_c2_clusters_sqlite(rd, aid, uncertainty_us=widths, window=W, response_slack_us=D)
                fac = rd.query_factorized(aid, uncertainty_us=widths, want_intervals=False, want_groups=True,
                                          mode="directory", window=W, response_slack_us=D)
                g_map = {int(g[0]): (g[1], g[2]) for g in fac["groups"]}
                assert set(c2_cl.keys()) == set(g_map.keys()), f"SQLite C2 cluster keys mismatch aid={aid}: got={c2_cl} exp={g_map}"
                for lid, ginfo in c2_cl.items():
                    assert ginfo["stats"]["bound_holds"]
                    if len(ginfo["branches"]) == 1:
                        lo, hi = ginfo["branches"][0]
                        elo, ehi = g_map[lid]
                        assert elo is not None and (int(elo), int(ehi)) == (lo, hi)
                checks += 1
            for proj in ("P1", "P1+C2", "P2"):
                fn_dir = make_directory_matched_runner(rd, proj, widths, W, D)
                sql = build_duckdb_matched_sql(dk_p, proj, W, D, 999_999)
                for threads, mem_mb in ((1, 64), (1, 512), (4, 512)):
                    with R14ConfigurableDuckPlan(dk_p, sql, proj, threads=threads, memory_mb=mem_mb) as dk:
                        for aid in alerts:
                            r_d = fn_dir(aid)
                            r_k = dk.query(aid)
                            assert r_d == r_k, f"DuckDB cfg mismatch proj={proj} t={threads} m={mem_mb} aid={aid}: {r_d} != {r_k}"
                            checks += 1
    return checks


def main():
    c1 = check_four_tier_q1_q5()
    c2 = check_c2_overlapping_clusters()
    c3 = check_configurable_duckdb()
    tot = c1 + c2 + c3
    print(f"Verified R14 native C11 extensions: {tot} checks passed "
          f"(four_tier_q1_q5={c1}, c2_overlapping_clusters={c2}, configurable_duckdb={c3}).")


if __name__ == "__main__":
    main()
