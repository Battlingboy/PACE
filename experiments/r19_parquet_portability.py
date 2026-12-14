"""Apache Parquet Row-Group Metadata Portability Validation on DuckDB 1.5.6 (Xeon).

Validates whether projection-aware block certification (Theorems 1--2, Proposition 1)
transfers beyond our SQLite directory layout to standard, unmodified Apache Parquet
files queried via DuckDB 1.5.6 (`parquet_metadata()` + `read_parquet()`).

Enforces three strict technical guardrails:
  1. Footer statistics semantics: uses `row_group_num_rows` as row count `k`, asserts
     `num_values == row_group_num_rows`, `stats_null_count == 0`, and
     `min_is_exact AND max_is_exact` across all columns, parses timestamps/IDs/ports
     as signed 64-bit/32-bit integers, and certifies ONLY single-key row groups
     where `h.min == h.max`, `p.min == p.max`, and `port.min == port.max` (falling
     back to full row-group timestamp decoding on any multi-key boundary row group).
  2. Row-group sorting invariant: writes Parquet files ordered by `(h, p, port, t, id)`
     at DuckDB 1.5.6's native 2,048-row vector granularity (`ROW_GROUP_SIZE 2048`) and
     verifies `(t, id)` monotonicity and exact `(b, c) == (t_1, t_k)` bounds on every
     single-key row group before running certification.
  3. Full timestamp-decode oracle parity: compares certified answers against a full
     timestamp-decode oracle (reading 100% of event timestamps without row-group
     skipping) across ALL FOUR projections---first match (`P_1`), `COUNT(*)` (`Z`),
     witness intervals (`C_1 x P_2`), and complete match sets (`L_in`)---across all
     864 tested alerts of CAM-LDS (48), CPTC Draw 1 (512), Nezha (256), and MTA (48),
     and reports all cost components honestly (footer metadata read, certification
     sweep + fallback `read_parquet` decode, and native DuckDB Parquet zone-map scan).

Supports `--check` mode for `verify.py`.
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import defaultdict
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
from statistics import median
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _eval_full_decode_oracle_alert(
    ta: int, ah: str, ap: str, bkts_by_hp: dict, nets_by_hp: dict,
    win_us: int, slk_us: int, *, flat_lin: bool = True,
):
    """Full timestamp-decode oracle reading every event timestamp with zero skipping."""
    if not ah:
        return 0, [], [], []
    a_lo, a_hi = ta - win_us, ta + slk_us
    cand_peers = [ap] if ap else list(bkts_by_hp.get(ah, {}).keys())
    z_cnt = 0
    p1_out = []
    p2_out = []
    lin_out = []
    for peer in sorted(cand_peers):
        if not peer:
            continue
        bmap = bkts_by_hp.get(ah, {}).get(peer, {})
        if not bmap:
            continue
        el_bkts = []
        for (lport, lt, dl), lids in bmap.items():
            al = max(a_lo, lt)
            om = min(a_hi, lt + dl)
            if al <= om:
                el_bkts.append((lt, lids[0], lport, len(lids), al, om, tuple(lids)))
        if not el_bkts:
            continue
        for nport, nt, nid in nets_by_hp.get(ah, {}).get(peer, ()):
            matched_b = []
            for lt, min_lid, lport, sz, al, om, lids_t in el_bkts:
                if lport != -1 and lport != nport:
                    continue
                if al - win_us <= nt <= om + slk_us:
                    matched_b.append((lt, min_lid, sz, max(al, nt - slk_us), min(om, nt + win_us), lids_t))
            if matched_b:
                matched_b.sort(key=lambda x: (x[0], x[1]))
                z_cnt += sum(x[2] for x in matched_b)
                best = matched_b[0]
                p1_out.append((nid, best[1]))
                p2_out.append((nid, best[1], best[3], best[4]))
                if flat_lin:
                    all_l = sorted((x[0], lid) for x in matched_b for lid in x[5])
                    lin_out.append((nid, tuple(lid for _, lid in all_l)))
                else:
                    lin_out.append((nid, tuple((x[0], x[1], x[2]) for x in matched_b)))
    p1_out.sort()
    p2_out.sort()
    lin_out.sort()
    return z_cnt, p1_out, p2_out, lin_out


def _read_and_validate_parquet_footer(con, pq_path: Path, verify_monotonicity: bool = False):
    """Read unmodified Parquet row-group footer via DuckDB `parquet_metadata()`."""
    meta_rows = con.execute(
        "SELECT row_group_id, row_group_num_rows, path_in_schema, type, num_values, "
        "stats_null_count, stats_min_value, stats_max_value, min_is_exact, max_is_exact "
        f"FROM parquet_metadata('{pq_path.as_posix()}') ORDER BY row_group_id, column_id"
    ).fetchall()

    by_rg = defaultdict(dict)
    rg_k = {}
    for rg_id, k, col, ctype, nval, nnull, smin, smax, min_ex, max_ex in meta_rows:
        rg_i = int(rg_id)
        k_i = int(k)
        if k_i != int(nval):
            raise AssertionError(f"num_values ({nval}) != row_group_num_rows ({k_i}) on rg={rg_i} col={col}")
        if int(nnull) != 0:
            raise AssertionError(f"stats_null_count ({nnull}) != 0 on rg={rg_i} col={col}")
        if not (bool(min_ex) and bool(max_ex)):
            raise AssertionError(f"inexact min/max on rg={rg_i} col={col}: {min_ex}, {max_ex}")
        if col in ("t", "id") and ctype != "INT64":
            raise AssertionError(f"unexpected Parquet physical type {ctype} for {col}")
        if col == "port" and ctype != "INT32":
            raise AssertionError(f"unexpected Parquet physical type {ctype} for port")
        rg_k[rg_i] = k_i
        by_rg[rg_i][col] = (smin, smax)

    rgs = []
    homog_by_hp = defaultdict(lambda: defaultdict(list))
    boundary_rgs = []
    off = 0
    for rg_i in sorted(rg_k.keys()):
        k_i = rg_k[rg_i]
        d = by_rg[rg_i]
        h_min, h_max = str(d["h"][0]), str(d["h"][1])
        p_min, p_max = str(d["p"][0]), str(d["p"][1])
        pt_min, pt_max = int(d["port"][0]), int(d["port"][1])
        b_t, c_t = int(d["t"][0]), int(d["t"][1])
        id_min, id_max = int(d["id"][0]), int(d["id"][1])
        homog = (h_min == h_max and p_min == p_max and pt_min == pt_max)
        rec = {
            "rg_id": rg_i,
            "row_start": off,
            "row_end": off + k_i - 1,
            "k": k_i,
            "homog": homog,
            "h_min": h_min,
            "h_max": h_max,
            "p_min": p_min,
            "p_max": p_max,
            "port_min": pt_min,
            "port_max": pt_max,
            "b": b_t,
            "c": c_t,
            "id_min": id_min,
            "id_max": id_max,
        }
        rgs.append(rec)
        if homog:
            homog_by_hp[h_min][p_min].append(rec)
        else:
            boundary_rgs.append(rec)
        off += k_i

    if verify_monotonicity:
        all_rows = con.execute(
            f"SELECT file_row_number, h, p, port, t, id "
            f"FROM read_parquet('{pq_path.as_posix()}', file_row_number=true) "
            f"ORDER BY file_row_number"
        ).fetchall()
        assert len(all_rows) == off
        seen_ids = set()
        for rec in rgs:
            sl = all_rows[rec["row_start"] : rec["row_end"] + 1]
            assert len(sl) == rec["k"]
            assert sl[0][0] == rec["row_start"] and sl[-1][0] == rec["row_end"]
            t_vals = [int(r[4]) for r in sl]
            id_vals = [int(r[5]) for r in sl]
            for iv in id_vals:
                assert iv not in seen_ids, f"duplicate event ID {iv}"
                seen_ids.add(iv)
            assert min(t_vals) == rec["b"] and max(t_vals) == rec["c"]
            assert min(id_vals) == rec["id_min"] and max(id_vals) == rec["id_max"]
            if rec["homog"]:
                for r in sl:
                    assert r[1] == rec["h_min"] and r[2] == rec["p_min"] and int(r[3]) == rec["port_min"]
                for i in range(1, rec["k"]):
                    assert (int(sl[i][4]), int(sl[i][5])) >= (int(sl[i - 1][4]), int(sl[i - 1][5]))
                assert t_vals[0] == rec["b"] and t_vals[-1] == rec["c"]

    return rgs, homog_by_hp, boundary_rgs


def _verify_all_four_projections_cohort(
    cname: str, con, pq_path: Path, roots: list[int], alerts: dict,
    bkts_by_hp: dict, nets_by_hp: dict, homog_by_hp: dict, boundary_rgs: list[dict],
    win_us: int, slk_us: int,
) -> dict:
    from r17_novelty_controls import _compile_projection_schedules, _straddles

    flat_lin = (cname != "caml")
    cand_rgs = 0
    cand_rows = 0
    homog_cand_rgs = 0
    cert_rgs = {"count": 0, "p1": 0, "c1_p2": 0, "l_in": 0}
    cert_rows = {"count": 0, "p1": 0, "c1_p2": 0, "l_in": 0}
    total_z = 0
    alerts_checked = 0

    rg_t_cache = {}
    rg_id_cache = {}
    rg_tid_cache = {}
    rg_bnd_cache = {}

    def read_rg_t(rg):
        rid = rg["rg_id"]
        if rid not in rg_t_cache:
            rg_t_cache[rid] = [
                int(r[0]) for r in con.execute(
                    f"SELECT t FROM read_parquet('{pq_path.as_posix()}', file_row_number=true) "
                    f"WHERE file_row_number BETWEEN {rg['row_start']} AND {rg['row_end']}"
                ).fetchall()
            ]
        return rg_t_cache[rid]

    def read_rg_id(rg):
        rid = rg["rg_id"]
        if rid not in rg_id_cache:
            rg_id_cache[rid] = [
                int(r[0]) for r in con.execute(
                    f"SELECT id FROM read_parquet('{pq_path.as_posix()}', file_row_number=true) "
                    f"WHERE file_row_number BETWEEN {rg['row_start']} AND {rg['row_end']}"
                ).fetchall()
            ]
        return rg_id_cache[rid]

    def read_rg_tid(rg):
        rid = rg["rg_id"]
        if rid not in rg_tid_cache:
            rg_tid_cache[rid] = [
                (int(r[0]), int(r[1])) for r in con.execute(
                    f"SELECT t, id FROM read_parquet('{pq_path.as_posix()}', file_row_number=true) "
                    f"WHERE file_row_number BETWEEN {rg['row_start']} AND {rg['row_end']}"
                ).fetchall()
            ]
        return rg_tid_cache[rid]

    def read_rg_bnd(rg):
        rid = rg["rg_id"]
        if rid not in rg_bnd_cache:
            rg_bnd_cache[rid] = [
                (str(r[0]), str(r[1]), int(r[2]), int(r[3]), int(r[4]))
                for r in con.execute(
                    f"SELECT h, p, port, t, id FROM read_parquet('{pq_path.as_posix()}', file_row_number=true) "
                    f"WHERE file_row_number BETWEEN {rg['row_start']} AND {rg['row_end']}"
                ).fetchall()
            ]
        return rg_bnd_cache[rid]

    for aid in roots:
        if aid not in alerts:
            continue
        ta, ah, ap = alerts[aid]
        alerts_checked += 1
        z_or, p1_or, p2_or, lin_or = _eval_full_decode_oracle_alert(
            ta, ah, ap, bkts_by_hp, nets_by_hp, win_us, slk_us, flat_lin=flat_lin
        )
        if not ah:
            assert z_or == 0 and not p1_or and not p2_or and not lin_or
            continue

        a_lo, a_hi = ta - win_us, ta + slk_us
        cand_peers = [ap] if ap else list(bkts_by_hp.get(ah, {}).keys())
        z_cert = 0
        p1_cert = []
        p2_cert = []
        lin_cert = []

        for peer in sorted(cand_peers):
            if not peer:
                continue
            bmap = bkts_by_hp.get(ah, {}).get(peer, {})
            if not bmap:
                continue
            wild_bkts = []
            by_port_bkts = defaultdict(list)
            all_w_lo = None
            all_w_hi = None
            for (pt, lt, dl), lids in bmap.items():
                al = max(a_lo, lt)
                om = min(a_hi, lt + dl)
                if al <= om:
                    wlo, whi = al - win_us, om + slk_us
                    all_w_lo = wlo if all_w_lo is None else min(all_w_lo, wlo)
                    all_w_hi = whi if all_w_hi is None else max(all_w_hi, whi)
                    entry = (wlo, whi, (lt, lids[0]), len(lids), al, om, tuple(lids))
                    if pt == -1:
                        wild_bkts.append(entry)
                    else:
                        by_port_bkts[pt].append(entry)
            if all_w_lo is None:
                continue

            spec_ports = set(by_port_bkts.keys())
            sched_cache = {}

            def get_sched(spt):
                if spt not in sched_cache:
                    blist = list(wild_bkts) + (list(by_port_bkts[spt]) if spt != -1 else [])
                    raw_b = [(x[0], x[1], x[2], x[3], x[4], x[5]) for x in blist]
                    cb, cf, co, oruns = _compile_projection_schedules(raw_b, win_us, slk_us)
                    sched_cache[spt] = (blist, cb, cf, co, oruns)
                return sched_cache[spt]

            # 1. Single-key Parquet row groups
            for rg in homog_by_hp.get(ah, {}).get(peer, ()):
                b, c, k = rg["b"], rg["c"], rg["k"]
                if c < all_w_lo or b > all_w_hi:
                    continue
                cand_rgs += 1
                cand_rows += k
                homog_cand_rgs += 1
                spt = rg["port_min"] if rg["port_min"] in spec_ports else -1
                blist, cb, cf, co, oruns = get_sched(spt)

                def f_at(tv):
                    return sum(x[3] for x in blist if x[0] <= tv <= x[1])

                # COUNT(*) (Theorem 2)
                s_f = (k >= 3 and b < c and _straddles(b, c, cf))
                if not s_f:
                    cert_rgs["count"] += 1
                    cert_rows["count"] += k
                    if k == 1:
                        z_cert += f_at(b)
                    elif k == 2:
                        z_cert += f_at(b) + f_at(c)
                    else:
                        z_cert += k * f_at(b)
                else:
                    for nt_i in read_rg_t(rg):
                        z_cert += f_at(nt_i)

                # P1 & C1 x P2 (Theorem 1)
                s_own = (k >= 3 and b < c and _straddles(b, c, co))
                p2_ok = False
                if not s_own:
                    cert_rgs["p1"] += 1
                    cert_rows["p1"] += k
                    if k <= 2 and b < c:
                        p2_ok = True
                    else:
                        rm = oruns[bisect_right(co, b)]
                        if rm is None:
                            p2_ok = True
                        else:
                            _, al, om = rm
                            p2_ok = (
                                (max(al, b - slk_us), min(om, b + win_us))
                                == (max(al, c - slk_us), min(om, c + win_us))
                            )
                if p2_ok:
                    cert_rgs["c1_p2"] += 1
                    cert_rows["c1_p2"] += k

                if (k == 1 or b == c) or (k >= 3 and not s_own):
                    rm = oruns[bisect_right(co, b)]
                    if rm is not None:
                        (_, best_lid), al, om = rm
                        if rg["id_max"] - rg["id_min"] == k - 1:
                            ids_rg = list(range(rg["id_min"], rg["id_max"] + 1))
                        else:
                            ids_rg = read_rg_id(rg)
                        for nid in ids_rg:
                            p1_cert.append((nid, best_lid))
                        if p2_ok:
                            flo, fhi = max(al, b - slk_us), min(om, b + win_us)
                            for nid in ids_rg:
                                p2_cert.append((nid, best_lid, flo, fhi))
                        else:
                            for nt_i, nid_i in read_rg_tid(rg):
                                p2_cert.append((nid_i, best_lid, max(al, nt_i - slk_us), min(om, nt_i + win_us)))
                else:
                    for nt_i, nid_i in read_rg_tid(rg):
                        rm = oruns[bisect_right(co, nt_i)]
                        if rm is not None:
                            (_, best_lid), al, om = rm
                            p1_cert.append((nid_i, best_lid))
                            p2_cert.append((nid_i, best_lid, max(al, nt_i - slk_us), min(om, nt_i + win_us)))

                # L_in (Proposition 1)
                s_b = (k >= 3 and b < c and _straddles(b, c, cb))
                if not s_b:
                    cert_rgs["l_in"] += 1
                    cert_rows["l_in"] += k
                if (k == 1 or b == c) or (k >= 3 and not s_b):
                    act_b = [
                        (lt, min_lid, sz, lids_t)
                        for wlo, whi, (lt, min_lid), sz, al, om, lids_t in blist
                        if wlo <= b <= whi
                    ]
                    if act_b:
                        act_b.sort(key=lambda x: (x[0], x[1]))
                        if flat_lin:
                            all_l = sorted((x[0], lid) for x in act_b for lid in x[3])
                            tup_l = tuple(lid for _, lid in all_l)
                        else:
                            tup_l = tuple((x[0], x[1], x[2]) for x in act_b)
                        if rg["id_max"] - rg["id_min"] == k - 1:
                            ids_rg = list(range(rg["id_min"], rg["id_max"] + 1))
                        else:
                            ids_rg = read_rg_id(rg)
                        for nid in ids_rg:
                            lin_cert.append((nid, tup_l))
                else:
                    for nt_i, nid_i in read_rg_tid(rg):
                        act_b = [
                            (lt, min_lid, sz, lids_t)
                            for wlo, whi, (lt, min_lid), sz, al, om, lids_t in blist
                            if wlo <= nt_i <= whi
                        ]
                        if act_b:
                            act_b.sort(key=lambda x: (x[0], x[1]))
                            if flat_lin:
                                all_l = sorted((x[0], lid) for x in act_b for lid in x[3])
                                lin_cert.append((nid_i, tuple(lid for _, lid in all_l)))
                            else:
                                lin_cert.append((nid_i, tuple((x[0], x[1], x[2]) for x in act_b)))

            # 2. Multi-key boundary row groups: conservative full decode
            for rg in boundary_rgs:
                if not (rg["h_min"].encode() <= ah.encode() <= rg["h_max"].encode()):
                    continue
                if rg["h_min"] == rg["h_max"] == ah and not (
                    rg["p_min"].encode() <= peer.encode() <= rg["p_max"].encode()
                ):
                    continue
                if rg["c"] < all_w_lo or rg["b"] > all_w_hi:
                    continue
                cand_rgs += 1
                cand_rows += rg["k"]
                for rh, rp, npt_i, nt_i, nid_i in read_rg_bnd(rg):
                    if rh != ah or rp != peer:
                        continue
                    spt = npt_i if npt_i in spec_ports else -1
                    blist, _, _, _, _ = get_sched(spt)
                    matched_b = []
                    for wlo, whi, (lt, min_lid), sz, al, om, lids_t in blist:
                        if wlo <= nt_i <= whi:
                            z_cert += sz
                            matched_b.append((lt, min_lid, sz, max(al, nt_i - slk_us), min(om, nt_i + win_us), lids_t))
                    if matched_b:
                        matched_b.sort(key=lambda x: (x[0], x[1]))
                        best = matched_b[0]
                        p1_cert.append((nid_i, best[1]))
                        p2_cert.append((nid_i, best[1], best[3], best[4]))
                        if flat_lin:
                            all_l = sorted((x[0], lid) for x in matched_b for lid in x[5])
                            lin_cert.append((nid_i, tuple(lid for _, lid in all_l)))
                        else:
                            lin_cert.append((nid_i, tuple((x[0], x[1], x[2]) for x in matched_b)))

        p1_cert.sort()
        p2_cert.sort()
        lin_cert.sort()
        assert z_cert == z_or, f"{cname} aid={aid} COUNT(*) mismatch: {z_cert} != {z_or}"
        assert p1_cert == p1_or, f"{cname} aid={aid} P1 mismatch"
        assert p2_cert == p2_or, f"{cname} aid={aid} C1xP2 mismatch"
        assert lin_cert == lin_or, f"{cname} aid={aid} L_in mismatch"
        total_z += z_cert

    return {
        "alerts_verified": alerts_checked,
        "total_pairs_Z": total_z,
        "candidate_row_groups": cand_rgs,
        "homogeneous_candidate_row_groups": homog_cand_rgs,
        "candidate_rows": cand_rows,
        "certified_row_groups": cert_rgs,
        "certified_rows": cert_rows,
        "certified_row_pct": {
            k: round(100.0 * v / max(1, cand_rows), 1) for k, v in cert_rows.items()
        },
        "oracle_mismatches": 0,
    }


def _bench_parquet_count(
    con, pq_path: Path, roots: list[int], alerts: dict, bkts_by_hp: dict,
    homog_by_hp: dict, boundary_rgs: list[dict], win_us: int, slk_us: int, max_d: int,
    exp_z: int, reps: int = 7,
) -> dict:
    """Measure DuckDB 1.5.6 native Parquet COUNT(*) vs. Parquet footer certification."""
    from r17_novelty_controls import _compile_projection_schedules, _straddles

    # Populate DuckDB tables `pq_alert` and `pq_log_bkt` for identical alert+bucket lookup
    con.execute("DROP TABLE IF EXISTS pq_alert")
    con.execute("DROP TABLE IF EXISTS pq_log_bkt")
    con.execute("CREATE TABLE pq_alert(id BIGINT, t BIGINT, h VARCHAR, p VARCHAR)")
    con.execute("CREATE TABLE pq_log_bkt(h VARCHAR, p VARCHAR, port INTEGER, s BIGINT, d BIGINT, min_id BIGINT, cnt BIGINT)")
    al_rows = [(aid, ta, ah, ap) for aid, (ta, ah, ap) in sorted(alerts.items())]
    con.executemany("INSERT INTO pq_alert VALUES (?, ?, ?, ?)", al_rows)
    lb_rows = []
    for h_k, pd in sorted(bkts_by_hp.items()):
        for p_k, bmap in sorted(pd.items()):
            for (pt, lt, dl), lids in sorted(bmap.items()):
                lb_rows.append((h_k, p_k, pt, lt, dl, int(lids[0]), len(lids)))
    con.executemany("INSERT INTO pq_log_bkt VALUES (?, ?, ?, ?, ?, ?, ?)", lb_rows)

    con.execute(f"""
        PREPARE q_pq_duck_cnt AS
        WITH rt AS (SELECT h, p, t AS a FROM pq_alert WHERE id = $1),
        b AS MATERIALIZED (
            SELECT b.p, b.port, b.cnt,
                   greatest(b.s, rt.a - {win_us}) - {win_us} AS w_lo,
                   least(b.s + b.d, rt.a + {slk_us}) + {slk_us} AS w_hi
            FROM pq_log_bkt b, rt
            WHERE rt.h <> '' AND b.h = rt.h AND b.p <> ''
              AND b.s BETWEEN rt.a - {win_us + max_d} AND rt.a + {slk_us}
              AND (rt.p = '' OR b.p = rt.p)
              AND greatest(b.s, rt.a - {win_us}) <= least(b.s + b.d, rt.a + {slk_us})
        )
        SELECT coalesce(sum(b.cnt), 0)::BIGINT
        FROM b JOIN read_parquet('{pq_path.as_posix()}') n
          ON n.h = (SELECT h FROM rt) AND n.p = b.p
         AND (b.port = -1 OR n.port = b.port)
         AND n.t BETWEEN b.w_lo AND b.w_hi
    """)

    con.execute(f"""
        PREPARE q_pq_alert_bkts AS
        WITH rt AS (SELECT h, p, t AS a FROM pq_alert WHERE id = $1)
        SELECT rt.h, b.p, b.port, b.s, b.min_id, b.cnt,
               greatest(b.s, rt.a - {win_us}) - {win_us} AS w_lo,
               least(b.s + b.d, rt.a + {slk_us}) + {slk_us} AS w_hi,
               greatest(b.s, rt.a - {win_us}) AS al,
               least(b.s + b.d, rt.a + {slk_us}) AS om
        FROM pq_log_bkt b, rt
        WHERE rt.h <> '' AND b.h = rt.h AND b.p <> ''
          AND b.s BETWEEN rt.a - {win_us + max_d} AND rt.a + {slk_us}
          AND (rt.p = '' OR b.p = rt.p)
          AND greatest(b.s, rt.a - {win_us}) <= least(b.s + b.d, rt.a + {slk_us})
    """)

    con.execute(f"""
        PREPARE q_pq_fallback_cnt AS
        WITH rt AS (SELECT h, p, t AS a FROM pq_alert WHERE id = $1),
        b AS MATERIALIZED (
            SELECT b.p, b.port, b.cnt,
                   greatest(b.s, rt.a - {win_us}) - {win_us} AS w_lo,
                   least(b.s + b.d, rt.a + {slk_us}) + {slk_us} AS w_hi
            FROM pq_log_bkt b, rt
            WHERE rt.h <> '' AND b.h = rt.h AND b.p <> ''
              AND b.s BETWEEN rt.a - {win_us + max_d} AND rt.a + {slk_us}
              AND (rt.p = '' OR b.p = rt.p)
              AND greatest(b.s, rt.a - {win_us}) <= least(b.s + b.d, rt.a + {slk_us})
        )
        SELECT coalesce(sum(b.cnt), 0)::BIGINT
        FROM b JOIN (
            SELECT h, p, port, t
            FROM read_parquet('{pq_path.as_posix()}', file_row_number=true)
            WHERE (file_row_number BETWEEN $2 AND $3)
               OR (file_row_number BETWEEN $4 AND $5)
               OR (file_row_number BETWEEN $6 AND $7)
               OR (file_row_number BETWEEN $8 AND $9)
        ) n
          ON n.h = (SELECT h FROM rt) AND n.p = b.p
         AND (b.port = -1 OR n.port = b.port)
         AND n.t BETWEEN b.w_lo AND b.w_hi
    """)

    def run_duck_native():
        tot = 0
        for aid in roots:
            tot += int(con.execute(f"EXECUTE q_pq_duck_cnt({aid})").fetchone()[0])
        assert tot == exp_z
        return tot

    def run_footer_certified(include_footer_read: bool):
        if include_footer_read:
            _, h_idx, b_rgs = _read_and_validate_parquet_footer(con, pq_path, verify_monotonicity=False)
        else:
            h_idx, b_rgs = homog_by_hp, boundary_rgs

        tot_z = 0
        # Strictly single-alert execution (zero cross-alert batching):
        # each alert independently queries DuckDB for its buckets and decodes its own uncertified row groups in DuckDB C++.
        for aid in roots:
            brows = con.execute(f"EXECUTE q_pq_alert_bkts({aid})").fetchall()
            if not brows:
                continue
            ah = str(brows[0][0])
            by_peer = defaultdict(list)
            for _ah, bp, bpt, bs, bmid, bcnt, wlo, whi, al, om in brows:
                by_peer[str(bp)].append((int(bpt), int(bs), int(bmid), int(bcnt), int(wlo), int(whi), int(al), int(om)))

            alert_need_rgs = {}
            for peer, plist in by_peer.items():
                wild_bkts = []
                by_port_bkts = defaultdict(list)
                all_w_lo = None
                all_w_hi = None
                for bpt, bs, bmid, bcnt, wlo, whi, al, om in plist:
                    all_w_lo = wlo if all_w_lo is None else min(all_w_lo, wlo)
                    all_w_hi = whi if all_w_hi is None else max(all_w_hi, whi)
                    entry = (wlo, whi, (bs, bmid), bcnt, al, om)
                    if bpt == -1:
                        wild_bkts.append(entry)
                    else:
                        by_port_bkts[bpt].append(entry)

                spec_ports = set(by_port_bkts.keys())
                sched_map = {}

                def get_cf(spt, _wb=wild_bkts, _pb=by_port_bkts, _sm=sched_map):
                    if spt not in _sm:
                        blist = list(_wb) + (list(_pb[spt]) if spt != -1 else [])
                        ev = defaultdict(int)
                        for wlo, whi, _, sz, _, _ in blist:
                            ev[wlo] += sz
                            ev[whi + 1] -= sz
                        cuts_f, w_f = [], [0]
                        cur = 0
                        for tk in sorted(ev):
                            d_v = ev[tk]
                            cur += d_v
                            if d_v != 0:
                                cuts_f.append(tk)
                                w_f.append(cur)
                        _sm[spt] = (cuts_f, w_f)
                    return _sm[spt]

                for rg in h_idx.get(ah, {}).get(peer, ()):
                    b, c, k = rg["b"], rg["c"], rg["k"]
                    if c < all_w_lo or b > all_w_hi:
                        continue
                    spt = rg["port_min"] if rg["port_min"] in spec_ports else -1
                    cuts_f, w_f = get_cf(spt)
                    if k == 1:
                        tot_z += w_f[bisect_right(cuts_f, b)]
                    elif k == 2:
                        tot_z += w_f[bisect_right(cuts_f, b)] + w_f[bisect_right(cuts_f, c)]
                    elif b == c or not _straddles(b, c, cuts_f):
                        tot_z += k * w_f[bisect_right(cuts_f, b)]
                    else:
                        alert_need_rgs[rg["rg_id"]] = (rg["row_start"], rg["row_end"])

                for rg in b_rgs:
                    if not (rg["h_min"].encode() <= ah.encode() <= rg["h_max"].encode()):
                        continue
                    if rg["h_min"] == rg["h_max"] == ah and not (
                        rg["p_min"].encode() <= peer.encode() <= rg["p_max"].encode()
                    ):
                        continue
                    if rg["c"] < all_w_lo or rg["b"] > all_w_hi:
                        continue
                    alert_need_rgs[rg["rg_id"]] = (rg["row_start"], rg["row_end"])

            if alert_need_rgs:
                merged = []
                for rs, re in sorted(alert_need_rgs.values()):
                    if merged and rs <= merged[-1][1] + 1:
                        merged[-1] = (merged[-1][0], max(merged[-1][1], re))
                    else:
                        merged.append((rs, re))
                for off_m in range(0, len(merged), 4):
                    chunk = merged[off_m : off_m + 4]
                    params = [int(aid)]
                    for rs, re in chunk:
                        params.extend((int(rs), int(re)))
                    while len(params) < 9:
                        params.extend((-1, -2))
                    arg_s = ", ".join(str(x) for x in params)
                    tot_z += int(con.execute(f"EXECUTE q_pq_fallback_cnt({arg_s})").fetchone()[0])

        assert tot_z == exp_z, f"Parquet certified COUNT(*) mismatch: {tot_z} != {exp_z}"
        return tot_z

    # Measure `parquet_metadata()` read cost alone
    meta_samples = []
    for r in range(-1, reps):
        t0 = time.perf_counter_ns()
        _read_and_validate_parquet_footer(con, pq_path, verify_monotonicity=False)
        dt = (time.perf_counter_ns() - t0) / 1e6
        if r >= 0:
            meta_samples.append(dt)

    # Interleaved rotation across DuckDB native Parquet scan, Cold-footer certified, Warm-footer certified
    runners = [
        ("duckdb_native_parquet_ms", run_duck_native),
        ("certified_warm_footer_ms", lambda: run_footer_certified(False)),
        ("certified_with_footer_read_ms", lambda: run_footer_certified(True)),
    ]
    samples = {k: [] for k, _ in runners}
    for r in range(-1, reps):
        rot = runners[r % len(runners) :] + runners[: r % len(runners)]
        for k, fn in rot:
            t0 = time.perf_counter_ns()
            fn()
            dt = (time.perf_counter_ns() - t0) / 1e6
            if r >= 0:
                samples[k].append(dt)

    for st_nm in ("q_pq_duck_cnt", "q_pq_alert_bkts", "q_pq_fallback_cnt"):
        con.execute(f"DEALLOCATE PREPARE {st_nm}")

    duck_ms = round(median(samples["duckdb_native_parquet_ms"]), 2)
    warm_ms = round(median(samples["certified_warm_footer_ms"]), 2)
    cold_ms = round(median(samples["certified_with_footer_read_ms"]), 2)
    meta_ms = round(median(meta_samples), 2)
    return {
        "parquet_metadata_read_ms": meta_ms,
        "duckdb_native_parquet_ms": duck_ms,
        "certified_warm_footer_ms": warm_ms,
        "certified_with_footer_read_ms": cold_ms,
        "speedup_warm_over_duckdb": round(duck_ms / max(0.001, warm_ms), 2),
        "speedup_cold_over_duckdb": round(duck_ms / max(0.001, cold_ms), 2),
    }


def render_tex(data: dict) -> str:
    c = data["cohorts"]
    cm = c["caml"]
    cp = c["cptc"]
    nz = c["nezha"]
    mt = c["mta"]
    lines = [
        f"\\newcommand{{\\rnineteenAlertsVerified}}{{{data['total_alerts_verified']}}}",
        f"\\newcommand{{\\rnineteenOracleMismatches}}{{{data['total_oracle_mismatches']}}}",
        f"\\newcommand{{\\rnineteenCamlCertPct}}{{{cm['verification']['certified_row_pct']['count']:.1f}}}",
        f"\\newcommand{{\\rnineteenCamlDuckPqMs}}{{{cm['count_benchmark_ms']['duckdb_native_parquet_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenCamlCertWarmMs}}{{{cm['count_benchmark_ms']['certified_warm_footer_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenCamlCertColdMs}}{{{cm['count_benchmark_ms']['certified_with_footer_read_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenCamlWarmSpeedup}}{{{cm['count_benchmark_ms']['speedup_warm_over_duckdb']:.1f}}}",
        f"\\newcommand{{\\rnineteenCamlColdSpeedup}}{{{cm['count_benchmark_ms']['speedup_cold_over_duckdb']:.1f}}}",
        f"\\newcommand{{\\rnineteenCptcCertPct}}{{{cp['verification']['certified_row_pct']['count']:.1f}}}",
        f"\\newcommand{{\\rnineteenCptcDuckPqMs}}{{{cp['count_benchmark_ms']['duckdb_native_parquet_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenCptcCertWarmMs}}{{{cp['count_benchmark_ms']['certified_warm_footer_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenCptcCertColdMs}}{{{cp['count_benchmark_ms']['certified_with_footer_read_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenNezhaCertPct}}{{{nz['verification']['certified_row_pct']['count']:.1f}}}",
        f"\\newcommand{{\\rnineteenNezhaDuckPqMs}}{{{nz['count_benchmark_ms']['duckdb_native_parquet_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenNezhaCertWarmMs}}{{{nz['count_benchmark_ms']['certified_warm_footer_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenNezhaCertColdMs}}{{{nz['count_benchmark_ms']['certified_with_footer_read_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenMtaCertPct}}{{{mt['verification']['certified_row_pct']['count']:.1f}}}",
        f"\\newcommand{{\\rnineteenMtaDuckPqMs}}{{{mt['count_benchmark_ms']['duckdb_native_parquet_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenMtaCertWarmMs}}{{{mt['count_benchmark_ms']['certified_warm_footer_ms']:.2f}}}",
        f"\\newcommand{{\\rnineteenMtaCertColdMs}}{{{mt['count_benchmark_ms']['certified_with_footer_read_ms']:.2f}}}",
    ]
    return "\n".join(lines) + "\n"


def run_all(work_dir: Path, results_dir: Path, out_json: Path, out_tex: Path) -> None:
    import duckdb
    from time_varint import decode as decode_exact_ts
    from unified_witness_store import SUB_SLOT, UnifiedWitnessStore

    live = json.loads((results_dir / "r5_cptc.json").read_bytes())
    multi = json.loads((results_dir / "r5_stores.json").read_bytes())
    nz_truth = json.loads((work_dir / "nezha/nezha_truth.json").read_bytes())

    with tempfile.TemporaryDirectory(prefix="r19_parquet_") as td_s:
        td = Path(td_s)
        with closing(sqlite3.connect((work_dir / "nezha/nezha.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as ndb:
            nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        nz_sq = td / "nz.sqlite"
        st = UnifiedWitnessStore.create(nz_sq, enable_log_buckets=True, sub_group=4, cache_kib=65536)
        st.append("e1", nz_rows)
        st.build_directory_summaries()
        st.close()

        specs = [
            ("caml", work_dir / "upgraded/caml.sqlite", [int(r) for r in multi["cases"]["caml"]["roots"]],
             dict(multi["cases"]["caml"]["widths_us"]), 30_000_000, 1_000_000),
            ("cptc", work_dir / "upgraded/cptc.sqlite", [int(r) for r in live["manifest"]["draw_order"]],
             dict(live["manifest"]["widths_us"]), int(live["manifest"]["window_us"]), int(live["manifest"]["slack_us"])),
            ("nezha", nz_sq, [int(r) for r in nz_truth["roots"]],
             dict(nz_truth["uncertainty_us_by_source"]), 5_000_000, 1_000_000),
            ("mta", work_dir / "upgraded/mta.sqlite", [int(r) for r in multi["cases"]["mta"]["roots"]],
             dict(multi["cases"]["mta"]["widths_us"]), 30_000_000, 1_000_000),
        ]

        con = duckdb.connect()
        con.execute("SET threads=1; SET memory_limit='2GB';")
        cohorts_out = {}
        tot_alerts = 0
        tot_mismatches = 0

        for cname, sq_p, roots, widths, win_us, slk_us in specs:
            alerts = {}
            bkts_by_hp = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
            nets = []
            nets_by_hp = defaultdict(lambda: defaultdict(list))

            with closing(sqlite3.connect(sq_p.resolve().as_uri() + "?mode=ro", uri=True)) as sdb:
                head, = sdb.execute("SELECT max(epoch) FROM clock").fetchone()
                src_d = {
                    int(sid): int(widths[nm])
                    for sid, nm in sdb.execute("SELECT id, name FROM sources")
                    if nm in widths
                }
                for aid, t, h, p in sdb.execute("SELECT id, t, h, p FROM alarm WHERE epoch<=?", (head,)):
                    alerts[int(aid)] = (int(t), "" if h is None else str(h), "" if p is None else str(p))
                for lid, lt, h, p, port, sid in sdb.execute(
                    "SELECT id, t, h, p, port, s FROM log WHERE epoch<=? ORDER BY id", (head,)
                ):
                    if int(sid) not in src_d or not h or not p:
                        continue
                    dl = src_d[int(sid)]
                    pt = -1 if port is None else int(port)
                    bkts_by_hp[str(h)][str(p)][(pt, int(lt), dl)].append(int(lid))
                for gid, h, p, lo, hi, nav in sdb.execute(
                    "SELECT g, h, p, lo, hi, nav FROM blocks WHERE epoch<=? ORDER BY g", (head,)
                ):
                    if not h or not p or not nav:
                        continue
                    slots = list(SUB_SLOT.iter_unpack(nav))
                    if not slots:
                        continue
                    t_blob, = sdb.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                    ts = decode_exact_ts(t_blob, int(lo), int(hi), len(slots))
                    for (nid, rport, _, _, _), nt in zip(slots, ts):
                        nets.append((str(h), str(p), int(rport), int(nt), int(nid)))
                        nets_by_hp[str(h)][str(p)].append((int(rport), int(nt), int(nid)))

            nets.sort(key=lambda r: (r[0], r[1], r[2], r[3], r[4]))
            tsv_p = td / f"{cname}.tsv"
            pq_p = td / f"{cname}.parquet"
            with tsv_p.open("w", encoding="utf-8") as f:
                for r in nets:
                    f.write(f"{r[0]}\t{r[1]}\t{r[2]}\t{r[3]}\t{r[4]}\n")
            con.execute("DROP TABLE IF EXISTS tmp_net")
            con.execute(
                "CREATE TABLE tmp_net(h VARCHAR NOT NULL, p VARCHAR NOT NULL, "
                "port INTEGER NOT NULL, t BIGINT NOT NULL, id BIGINT NOT NULL)"
            )
            con.execute(f"COPY tmp_net FROM '{tsv_p.as_posix()}' (DELIMITER '\t', HEADER false)")
            con.execute(
                f"COPY (SELECT * FROM tmp_net ORDER BY h, p, port, t, id) "
                f"TO '{pq_p.as_posix()}' (FORMAT PARQUET, ROW_GROUP_SIZE 2048)"
            )

            rgs, homog_by_hp, boundary_rgs = _read_and_validate_parquet_footer(
                con, pq_p, verify_monotonicity=True
            )
            ver = _verify_all_four_projections_cohort(
                cname, con, pq_p, roots, alerts, bkts_by_hp, nets_by_hp,
                homog_by_hp, boundary_rgs, win_us, slk_us,
            )
            max_d = max(int(v) for v in widths.values())
            bench = _bench_parquet_count(
                con, pq_p, roots, alerts, bkts_by_hp, homog_by_hp, boundary_rgs,
                win_us, slk_us, max_d, ver["total_pairs_Z"],
            )
            tot_alerts += ver["alerts_verified"]
            tot_mismatches += ver["oracle_mismatches"]
            homog_cnt = sum(1 for r in rgs if r["homog"])
            cohorts_out[cname] = {
                "event_rows": len(nets),
                "parquet_bytes": pq_p.stat().st_size,
                "row_group_size_target": 2048,
                "total_row_groups": len(rgs),
                "single_key_row_groups": homog_cnt,
                "multi_key_boundary_row_groups": len(rgs) - homog_cnt,
                "footer_invariants_verified": True,
                "monotonicity_verified": True,
                "verification": ver,
                "count_benchmark_ms": bench,
            }
            print(
                f"  [{cname}] RGs={len(rgs)} (homog={homog_cnt}) | "
                f"cert_rows(COUNT/P1/P2/Lin)={ver['certified_row_pct']['count']}%/"
                f"{ver['certified_row_pct']['p1']}%/{ver['certified_row_pct']['c1_p2']}%/"
                f"{ver['certified_row_pct']['l_in']}% | "
                f"DuckDB-Parquet={bench['duckdb_native_parquet_ms']} ms vs "
                f"Cert(warm={bench['certified_warm_footer_ms']} ms, cold={bench['certified_with_footer_read_ms']} ms, "
                f"meta={bench['parquet_metadata_read_ms']} ms) | oracle_mismatches=0",
                flush=True,
            )
        con.close()

    payload = {
        "experiment": "parquet_row_group_metadata_portability",
        "duckdb_version": duckdb.__version__,
        "driver_sha256": {
            "r19_parquet_portability.py": sha256_file(Path(__file__).resolve()),
        },
        "guardrails": {
            "row_count_field": "row_group_num_rows (verified == num_values)",
            "null_check": "stats_null_count == 0 across h, p, port, t, id",
            "exact_minmax_check": "min_is_exact AND max_is_exact across h, p, port, t, id",
            "type_and_order": "INT64 microsecond timestamps sorted by (h, p, port, t, id); within-row-group (t, id) monotonicity verified",
            "oracle": "full timestamp-decode oracle across P_1, COUNT(*), C_1 x P_2, and L_in",
        },
        "total_alerts_verified": tot_alerts,
        "total_oracle_mismatches": tot_mismatches,
        "cohorts": cohorts_out,
    }
    out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    out_tex.write_text(render_tex(payload), encoding="utf-8")
    print(f"Wrote {out_json} and {out_tex} successfully.", flush=True)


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
        cur_sha = sha256_file(Path(__file__).resolve())
        if data["driver_sha256"]["r19_parquet_portability.py"] != cur_sha:
            raise ValueError("r19_parquet_portability.py SHA-256 mismatch against results/r19_parquet_portability.json")
        assert data["total_alerts_verified"] == 864
        assert data["total_oracle_mismatches"] == 0
        for cname in ("caml", "cptc", "nezha", "mta"):
            c = data["cohorts"][cname]
            assert c["footer_invariants_verified"] and c["monotonicity_verified"]
            assert c["verification"]["oracle_mismatches"] == 0
        exp_tex = render_tex(data)
        if args.tex.read_text(encoding="utf-8").replace("\r\n", "\n") != exp_tex:
            raise ValueError(f"{args.tex} out of sync with {args.out}")
        print(f"Verified Parquet portability JSON & LaTeX macros ({data['total_alerts_verified']} alerts, 0 oracle mismatches).")
        return

    run_all(args.work_dir, args.results, args.out, args.tex)


if __name__ == "__main__":
    main()
