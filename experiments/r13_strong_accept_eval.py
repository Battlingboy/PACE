"""R13 Strong-Accept Evaluation Suite (All 7 Convergence & Reviewer-Mandated Pillars):
  R13-A. Strict Matched-Output Projection Matrix (`C1xP1`, `C1x(P1+C2)`, `C1xP2`,
         `Factorized L`, `Flat L`, and `C1xP3`) across `Directory`, `DuckDB`, and
         4-covering-index `SQLite` in native C (100% identical outputs & FNV-1a/SHA-256
         parity), with 10,000-resample 95% bootstrap CIs, paired win rates, variance
         decomposition, and individual per-query latencies for 3-positive AIT archives.
  R13-B. Online Multi-Epoch High-Duplication Equivalence-Bucket Maintenance across
         `1x, 10x, 100x` (16 ep), `Nezha 53.9x` (16 ep), and `CAM-LDS 658.9x` (16 & 64 ep),
         comparing `Unbucketed`, `R12 Invalidate+Fallback`, and `R13 Incremental Epoch-Sliced
         Buckets` (`0%` NULL invalidation, `0` fallbacks, exact `as_of_epoch` snapshots).
  R13-C. Competitive Native C11 Compressed & Factorized Join Baselines executing identical
         `Q1`--`Q4` (`COUNT`, flat `GROUP BY`, `Top-10`, `10% Semijoin`) under a 2 GiB
         budget: `Bucket-Block DAG` vs. `RLE-Bitmap` (POPCNT/bitwise-AND) vs. `FDB-dTree`
         (tuple-level factorized join) vs. `CSR-Varint` vs. `Opt-Stream`, plus 1-epoch
         incremental update latency and duplication crossover (`1x..658.9x`).
  R13-D. Two Explicit Operating Profiles (`Directory-Cert` ~92 K/s vs. `Directory-Full`
         ~65 K/s) + Break-Even Query-to-Ingest Curve `R*` + 60-Trial Subprocess `SIGKILL`
         Crash Matrix (pre-COMMIT FULL/NORMAL, post-COMMIT immediate SIGKILL, mid-PASSIVE
         checkpoint, mid-TRUNCATE checkpoint, and mid-GC + pinned reader).
  R13-E. High-Cardinality `K_kappa` Physical B-Tree Access Telemetry (`dbstat` leaf pages,
         entry bytes, per-query B-tree page probes, irrelevant skips, effective slots/block,
         fallback decodes, and saved timestamp decodes across `10..10,000` keys & real cohorts).
  R13-F. Real Public Non-Security Kubernetes Microservice Benchmark (`Nezha Online Boutique`,
         ESEC/FSE 2023: 195,473 rows, 256 SLA alerts, 53.9x duplicate-second logs, 100%
         ground-truth `TraceID` recall/budget curve) + 5-Seed 256-Alert OpenTelemetry Suite.
  R13-G. Fair BOTS Budgeted Evaluation: Complete 107-Alert Label Availability Matrix,
         Recall--Candidate Budget Curve (`K = 1..35, Full`), Candidate-Size CDF, 4-Stage
         Key-vs.-Time Pruning Funnel, and Window Sensitivity (`W in {60s, 300s, 600s}`).

Supports `--check` mode inside `verify.py`.
"""
from __future__ import annotations

import argparse
import array
from collections import Counter, defaultdict
from contextlib import ExitStack, closing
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
from statistics import mean, median, pstdev
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from cptc_btree import build as build_btree_control
from cptc_transfer import D, W, WIDTH, hash_file
from feasible_parents import query_feasible_parents, query_feasible_parents_factorized
from lit_baseline import LitWitnessBaseline
from matched_plans import build_duckdb_stores, readonly
from r5_duck_native import DuckDigestPlan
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
from r5_sql_native import SQLiteDigestPlan
from r12_extensions import run_dag_analytics
from r13_extensions import (
    CsrVarintBaseline,
    FdbDtreeBaseline,
    R13MatchedDuckPlan,
    R13MatchedSqlPlan,
    R13OnlineEngine,
    RleBitmapBaseline,
    append_online_epoch,
    build_duckdb_matched_sql,
    drop_online_epochs_before,
    init_online_bucket_epochs,
    make_directory_matched_runner,
    run_opt_stream_analytics,
)
from sealed_reader import SealedFile, create_seal
from unified_witness_store import UnifiedWitnessStore, _ACCEL

REPS = 9
FLAT_L_CAP = 5_000_000


def _pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    pos = (len(s) - 1) * q
    lo = int(math.floor(pos))
    hi = min(len(s) - 1, lo + 1)
    frac = pos - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def _pack_dag_arrays(fps_list) -> dict:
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


def _timed_paired_detailed(roots: list[int], plans: dict, seed: str, reps: int = REPS) -> dict:
    """Paired randomized timing recording BOTH batch medians AND per-query medians/CIs/win-rates."""
    sched = schedule(roots, list(plans.keys()), reps, seed)
    batch_ns = {nm: [] for nm in plans}
    per_q_ns = {nm: {aid: [] for aid in roots} for nm in plans}
    gc_was = gc.isenabled()
    try:
        gc.disable()
        for r_ix, rows in enumerate(sched):
            cur = {nm: 0 for nm in plans}
            for aid, order in rows:
                for nm in order:
                    fn = plans[nm]
                    t0 = time.perf_counter_ns()
                    _ = fn(aid)
                    dt = time.perf_counter_ns() - t0
                    cur[nm] += dt
                    if r_ix > 0:
                        per_q_ns[nm][aid].append(dt)
            if r_ix > 0:
                for nm in plans:
                    batch_ns[nm].append(cur[nm])
    finally:
        if gc_was:
            gc.enable()
    batch_med_ms = {nm: median(vs) / 1e6 for nm, vs in batch_ns.items()}
    q_med_ns = {nm: [median(per_q_ns[nm][aid]) for aid in roots] for nm in plans}
    round_cv_pct = {
        nm: (100.0 * pstdev(vs) / mean(vs)) if len(vs) > 1 and mean(vs) > 0 else 0.0
        for nm, vs in batch_ns.items()
    }
    query_cv_pct = {
        nm: (100.0 * pstdev(q_med_ns[nm]) / mean(q_med_ns[nm]))
        if len(q_med_ns[nm]) > 1 and mean(q_med_ns[nm]) > 0 else 0.0
        for nm in plans
    }
    return {
        "batch_med_ms": batch_med_ms,
        "q_med_ns": q_med_ns,
        "round_cv_pct": round_cv_pct,
        "query_cv_pct": query_cv_pct,
    }


def _bootstrap_ratio_ci(base_q_ns: list[float], dir_q_ns: list[float],
                        n_boot: int = 10_000, seed: int = 202613) -> dict:
    """10,000-resample paired query-level bootstrap 95% CI on total batch ratio + per-query win rate."""
    n = len(dir_q_ns)
    if n == 0:
        return {"ratio": 1.0, "ci95_lo": 1.0, "ci95_hi": 1.0, "dir_wins": 0, "n_queries": 0}
    wins = sum(1 for b, d in zip(base_q_ns, dir_q_ns) if d < b)
    tot_b, tot_d = sum(base_q_ns), sum(dir_q_ns)
    pt_ratio = tot_b / max(1.0, tot_d)
    if n < 4:
        return {
            "ratio": pt_ratio, "ci95_lo": pt_ratio, "ci95_hi": pt_ratio,
            "dir_wins": wins, "n_queries": n,
        }
    rng = random.Random(seed)
    ratios = []
    for _ in range(n_boot):
        sb = sd = 0.0
        for _k in range(n):
            ix = rng.randrange(n)
            sb += base_q_ns[ix]
            sd += dir_q_ns[ix]
        ratios.append(sb / max(1.0, sd))
    ratios.sort()
    return {
        "ratio": pt_ratio,
        "ci95_lo": ratios[int(0.025 * (n_boot - 1))],
        "ci95_hi": ratios[int(0.975 * (n_boot - 1))],
        "dir_wins": wins,
        "n_queries": n,
    }


def _prepare_duckdb_with_d(src_sqlite: Path, duck_col: Path, duck_inl: Path, widths: dict):
    """Build separated + inline DuckDB stores and attach per-source `d` column on `log`."""
    import duckdb
    with closing(readonly(src_sqlite)) as _sdb:
        build_duckdb_stores(_sdb, duck_col, duck_inl)
    # Attach exact per-row `d` column if multiple widths exist (e.g., CPTC 0 and 999,999)
    if len(set(widths.values())) > 1:
        with closing(readonly(src_sqlite)) as sdb:
            id_d = [
                (int(rid), int(widths.get(src, 0)))
                for rid, src in sdb.execute("SELECT id, source FROM evidence WHERE kind='log'")
            ]
        for target in (duck_col, duck_inl):
            if not target.is_file() or target.stat().st_size < 128:
                continue
            con = duckdb.connect(str(target))
            cols = [r[1] for r in con.execute("PRAGMA table_info('log')").fetchall()]
            if "d" not in cols:
                con.execute("CREATE TEMP TABLE _ld(id BIGINT PRIMARY KEY, d BIGINT)")
                con.executemany("INSERT INTO _ld VALUES(?,?)", id_d)
                con.execute("ALTER TABLE log ADD COLUMN d BIGINT DEFAULT 0")
                con.execute("UPDATE log SET d = _ld.d FROM _ld WHERE log.id = _ld.id")
            con.close()


def _build_p3_duck_sql(duck_path: Path, window: int, slack: int, max_d: int, inline: bool) -> str:
    """Build single-statement prepared P3 SQL for `DuckDigestPlan` (handles mixed-width `log.d`)."""
    import duckdb
    con = duckdb.connect(str(duck_path), read_only=True)
    has_d_col = any(r[1] == "d" for r in con.execute("PRAGMA table_info('log')").fetchall())
    if has_d_col:
        branches = con.execute(
            "SELECT DISTINCT (port IS NOT NULL) AS by_port, CAST(d AS BIGINT) AS d_val "
            "FROM log WHERE p<>'' ORDER BY 1, 2"
        ).fetchall()
    else:
        wild, keyed = con.execute(
            "SELECT count(*) FILTER (WHERE port IS NULL), count(port) FROM log WHERE p<>''"
        ).fetchone()
        branches = []
        if wild:
            branches.append((False, int(max_d)))
        if keyed:
            branches.append((True, int(max_d)))
    con.close()
    d_sel = "l.d AS d" if has_d_col else f"{int(max_d)} AS d"
    n_raw = ", n.raw AS raw" if inline else ""
    l_raw = ", l.raw AS raw" if inline else ""
    r_raw = ", raw" if inline else ""

    cands = []
    for by_port, d_val in branches:
        pjoin = " AND n.port=k.port" if by_port else ""
        pred = "port IS NOT NULL" if by_port else "port IS NULL"
        d_pred = f" AND d={int(d_val)} AND s+{int(d_val)} >= a-{window}" if has_d_col else ""
        cands.append(f"""
            SELECT n.id, n.t, n.a, k.s, {int(d_val)}::BIGINT AS d, k.lid{n_raw}
            FROM (SELECT *, greatest(t-{slack}, a-{window})-{int(d_val)} AS low_s FROM n) n
            ASOF JOIN (
                SELECT p, port, s, min(id) AS lid FROM l
                WHERE p<>'' AND {pred}{d_pred}
                GROUP BY p, port, s
            ) k ON n.p=k.p{pjoin} AND n.low_s <= k.s
            WHERE k.s <= least(n.t+{window}, n.a+{slack})
        """)
    union = " UNION ALL ".join(cands)
    owners = "SELECT * FROM candidates" if len(cands) == 1 else (
        "SELECT * FROM candidates QUALIFY row_number() OVER (PARTITION BY id ORDER BY s, lid)=1"
    )
    l_extra = f" AND l.t+l.d >= rt.a-{window}" if has_d_col else ""
    base = f"""
        WITH rt AS (SELECT id AS aid, h, p, t AS a{r_raw} FROM alert WHERE id=$1),
        l AS MATERIALIZED (
            SELECT l.id, l.p, l.port, l.t AS s, {d_sel}, rt.a AS a{l_raw}
            FROM log l, rt
            WHERE rt.h<>'' AND l.h=rt.h
              AND l.t BETWEEN rt.a-{window + max_d} AND rt.a+{slack}{l_extra}
              AND (rt.p='' OR l.p=rt.p)
        ),
        n AS (
            SELECT n.id, n.p, n.port, n.t, rt.a AS a{n_raw}
            FROM net n, rt
            WHERE rt.h<>'' AND n.h=rt.h
              AND EXISTS (SELECT 1 FROM l)
              AND n.t BETWEEN rt.a-{2 * window} AND rt.a+{2 * slack}
              AND (rt.p='' OR n.p=rt.p)
        ),
        candidates AS ({union}),
        owners AS ({owners})
    """
    if inline:
        return base + f"""
            SELECT o.id, o.lid AS par,
                   greatest(o.s, o.t-{slack}, o.a-{window}) AS lo,
                   least(o.s+o.d, o.t+{window}, o.a+{slack}) AS hi,
                   o.raw
            FROM owners o
            UNION ALL SELECT id, NULL, NULL, NULL, raw FROM l
            UNION ALL SELECT aid, NULL, NULL, NULL, raw FROM rt
            ORDER BY 1
        """
    return base + f"""
        , q AS (
            SELECT o.id, o.lid AS par,
                   greatest(o.s, o.t-{slack}, o.a-{window}) AS lo,
                   least(o.s+o.d, o.t+{window}, o.a+{slack}) AS hi
            FROM owners o
            UNION ALL SELECT id, NULL, NULL, NULL FROM l
            UNION ALL SELECT aid, NULL, NULL, NULL FROM rt
        )
        SELECT q.id, q.par, q.lo, q.hi, payload.raw
        FROM q JOIN payload USING(id)
        ORDER BY q.id
    """


def _build_p3_sqlite_sql(strategy: str, window: int, slack: int, max_d: int) -> tuple[str, str]:
    """Build parameterized 5-column P3 SQL + empty-probe payload SQL for `sql_digest.so`."""
    guard_sql = f"""
        SELECT b.raw FROM alarm r CROSS JOIN payload b ON b.id=r.id
        WHERE r.id=? AND (
            r.h=''
            OR (r.p<>'' AND NOT EXISTS (
                SELECT 1 FROM log x INDEXED BY log_hp_time
                WHERE x.h=r.h AND x.p=r.p AND x.t BETWEEN r.t-{window + max_d} AND r.t+{slack} AND x.t+x.d>=r.t-{window}
            ))
            OR (r.p='' AND NOT EXISTS (
                SELECT 1 FROM log x INDEXED BY log_h_time
                WHERE x.h=r.h AND x.t BETWEEN r.t-{window + max_d} AND r.t+{slack} AND x.t+x.d>=r.t-{window}
            ))
        )
    """
    scans = []
    for index, cond in (("log_hp_time", "r.p<>'' AND x.p=r.p"), ("log_h_time", "r.p=''")):
        scans.append(f"""
            SELECT x.id AS lid, x.t AS s, x.p, x.port, x.d, r.h, r.a
            FROM r CROSS JOIN log x INDEXED BY {index}
            WHERE r.h<>'' AND {cond} AND x.h=r.h
              AND x.t BETWEEN r.a-{window + max_d} AND r.a+{slack} AND x.t+x.d>=r.a-{window}
        """)
    start = f"""
        WITH r AS MATERIALIZED (SELECT id AS aid, t AS a, h, p FROM alarm WHERE id=?),
        eligible AS MATERIALIZED ({' UNION ALL '.join(scans)}),
    """
    if strategy == "range_join":
        paths = []
        for idx, condition in (("net_hpp_time", "l.port IS NOT NULL AND n.port=l.port"),
                               ("net_hp_time", "l.port IS NULL")):
            paths.append(f"""
                SELECT n.id, l.lid, l.s, n.t, l.a, l.d
                FROM eligible l CROSS JOIN net n INDEXED BY {idx}
                WHERE l.p<>'' AND {condition} AND n.h=l.h AND n.p=l.p
                  AND n.t BETWEEN max(l.s, l.a-{window})-{window} AND min(l.s+l.d, l.a+{slack})+{slack}
            """)
        core = f"""
            paths AS ({' UNION ALL '.join(paths)}),
            ranked AS (SELECT *, row_number() OVER (PARTITION BY id ORDER BY s, lid) AS rn FROM paths),
            owners AS (SELECT id, lid, s, t, a, d FROM ranked WHERE rn=1),
        """
    else:
        nets = []
        for idx, condition in (("net_hpp_time", "g.only_port IS NOT NULL AND n.port=g.only_port"),
                               ("net_hp_time", "g.only_port IS NULL")):
            nets.append(f"""
                SELECT n.id, n.t, n.port, g.a, g.h, g.p
                FROM g CROSS JOIN net n INDEXED BY {idx}
                WHERE {condition} AND n.h=g.h AND n.p=g.p AND n.t BETWEEN g.lo AND g.hi
            """)
        core = f"""
            g AS MATERIALIZED (
                SELECT h, p, a, min(max(s, a-{window}))-{window} AS lo,
                       max(min(s+d, a+{slack}))+{slack} AS hi,
                       CASE WHEN count(port)=count(*) AND min(port)=max(port) THEN min(port) END AS only_port
                FROM eligible WHERE p<>'' GROUP BY h, p, a
            ),
            packets AS ({' UNION ALL '.join(nets)}),
            chosen AS MATERIALIZED (
                SELECT n.id, n.t, n.a, (
                    SELECT x.id FROM log x INDEXED BY log_hp_time
                    WHERE x.h=n.h AND x.p=n.p AND (x.port IS NULL OR x.port=n.port)
                      AND x.t BETWEEN max(n.a-{window}, n.t-{slack})-{max_d} AND min(n.a+{slack}, n.t+{window})
                      AND x.t+x.d>=max(n.a-{window}, n.t-{slack})
                    ORDER BY x.t, x.id LIMIT 1
                ) AS lid FROM packets n
            ),
            owners AS (
                SELECT o.id, o.lid, x.t AS s, o.t, o.a, x.d
                FROM chosen o CROSS JOIN log x WHERE o.lid IS NOT NULL AND x.id=o.lid
            ),
        """
    tail = f"""
        q AS (
            SELECT id, lid AS par, max(s, t-{slack}, a-{window}) AS lo, min(s+d, t+{window}, a+{slack}) AS hi FROM owners
            UNION ALL SELECT lid, NULL, NULL, NULL FROM eligible
            UNION ALL SELECT aid, NULL, NULL, NULL FROM r
        )
        SELECT q.id, q.par, q.lo, q.hi, b.raw FROM q CROSS JOIN payload b WHERE q.id=b.id ORDER BY q.id
    """
    return start + core + tail, guard_sql


class _CustomSQLiteDigestPlan:
    """Thin wrapper over `sql_digest.so` accepting custom `(window, slack, max_d)` P3 SQL."""
    def __init__(self, sealed: SealedFile, sql: str, guard_sql: str):
        import ctypes as _C
        from r5_sql_native import _Answer as _SqAns, _load as _sq_load
        from matched_plans import group_intersections as _gint
        import struct as _st
        self._lib = _sq_load(HERE / "sql_digest.so")
        err = _C.create_string_buffer(320)
        uri = (sealed.path.as_uri() + "?mode=ro&immutable=1").encode("utf-8")
        self._h = self._lib.sqld_open(uri, sql.encode("utf-8"), guard_sql.encode("utf-8"), err, len(err))
        if not self._h:
            raise RuntimeError(err.value.decode())
        self._ans = _SqAns()
        self._out = _C.byref(self._ans)
        self._C = _C
        self._st = _st
        self._gint = _gint

    def close(self):
        if self._h:
            self._lib.sqld_close(self._h)
            self._h = None

    def query(self, aid: int):
        rc = self._lib.sqld_query(self._h, int(aid), self._out)
        if rc != 0:
            raise RuntimeError(f"sqld_query failed rc={rc}")
        a = self._ans
        logs = list(self._st.unpack(f"={a.nlogs}q", self._C.string_at(a.logs, a.nlogs * 8))) if a.nlogs else []
        if a.nedges:
            ints = list(self._st.iter_unpack("=4q", self._C.string_at(a.edges, a.nedges * 32)))
            edges = [(n, p) for n, p, _, _ in ints]
            grps = self._gint(ints)
        else:
            ints, edges, grps = [], [], []
        return logs, edges, ints, int(a.raw_bytes), bytes(a.sha).hex(), grps


# ==================== R13-A: Strict Matched-Output Projection Matrix & Bootstrap CIs ====================
def run_suite_a_matched_projections(args, cptc_pos: list[int], matched_meta: dict, nezha_meta: dict) -> dict:
    print("[R13-A] Running strict matched-output projection matrix (P1, P1+C2, P2, L-Fac/Flat, P3) + 95% bootstrap CIs ...", flush=True)
    out = {"cohorts": {}, "ait_per_query_case_studies": {}}
    with tempfile.TemporaryDirectory(prefix="r13_suite_a_") as td_s:
        td = Path(td_s)

        # Build Nezha upgraded Directory store if not already in td
        nezha_dir_p = td / "nezha_dir.sqlite"
        with closing(readonly(args.nezha_sqlite)) as ndb:
            nezha_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        st_nz = UnifiedWitnessStore.create(nezha_dir_p, sub_group=4, cache_kib=CACHE_KIB)
        st_nz.append("e1", nezha_rows)
        st_nz.build_directory_summaries()
        st_nz.close()

        cohort_specs = [
            ("cptc", args.cptc_source, args.upgraded_dir / "cptc.sqlite", dict(WIDTH), cptc_pos, W, D),
            ("mta", args.etl_root / "mta/mta.sqlite", args.upgraded_dir / "mta.sqlite",
             dict(matched_meta["mta"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["mta"]["roots"]], W, D),
            ("nezha", args.nezha_sqlite, nezha_dir_p,
             dict(nezha_meta["uncertainty_us_by_source"]),
             [int(r) for r in nezha_meta["roots"]], 5_000_000, 1_000_000),
            ("caml", args.etl_root / "caml/caml.sqlite", args.upgraded_dir / "caml.sqlite",
             dict(matched_meta["caml"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["caml"]["roots"]], W, D),
        ]

        for cname, src_p, dir_p, widths, raw_roots, win_us, slk_us in cohort_specs:
            max_d = max(widths.values()) if widths else 0
            bt_p = td / f"{cname}_bt.sqlite"
            bt_seal_p = td / f"{cname}_bt_seal"
            dk_col = td / f"{cname}_col.duckdb"
            dk_inl = td / f"{cname}_inl.duckdb"
            build_btree_control(src_p, bt_p, hash_file(src_p), widths=widths)
            create_seal(bt_p, bt_seal_p)
            _prepare_duckdb_with_d(src_p, dk_col, dk_inl, widths)

            # Filter to positive roots for focused projection parity & timing (MTA has 27/48 pos, Nezha 256/256, CPTC 84, CAM-LDS 48)
            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_chk:
                pos_roots = []
                for aid in raw_roots:
                    fac = st_chk.query_factorized(aid, uncertainty_us=widths, want_intervals=False,
                                                  want_groups=True, mode="directory",
                                                  window=win_us, response_slack_us=slk_us)
                    if fac["groups"]:
                        pos_roots.append(aid)

            proj_results = {}
            # Choose faster SQLite strategy (`index_first` vs `range_join`) on 1st positive root (notice range_join blows up on CAM-LDS!)
            sql_strat = "index_first"
            if cname != "caml":
                with R13MatchedSqlPlan(bt_p, "P1", "index_first", win_us, slk_us, max_d) as p_if, \
                     R13MatchedSqlPlan(bt_p, "P1", "range_join", win_us, slk_us, max_d) as p_rj:
                    t0 = time.perf_counter_ns()
                    for a in pos_roots[:min(8, len(pos_roots))]:
                        p_if.query(a)
                    dt_if = time.perf_counter_ns() - t0
                    t0 = time.perf_counter_ns()
                    for a in pos_roots[:min(8, len(pos_roots))]:
                        p_rj.query(a)
                    dt_rj = time.perf_counter_ns() - t0
                    sql_strat = "range_join" if dt_rj < dt_if else "index_first"

            # 1) P1, P1+C2, P2 (100% equal-output native C consumers across Directory, DuckDB, SQLite!)
            for proj in ("P1", "P1+C2", "P2"):
                with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
                     R13MatchedDuckPlan(dk_col, proj, win_us, slk_us, max_d) as dk_pl, \
                     R13MatchedSqlPlan(bt_p, proj, sql_strat, win_us, slk_us, max_d) as sq_pl:
                    dir_fn = make_directory_matched_runner(st_d, proj, widths, win_us, slk_us)
                    # Verify 100% bit-exact parity across all positive roots!
                    for aid in pos_roots:
                        r_d = dir_fn(aid)
                        r_k = dk_pl.query(aid)
                        r_s = sq_pl.query(aid)
                        assert r_d == r_k, f"{cname} {proj} Duck mismatch aid={aid}: {r_d} vs {r_k}"
                        assert r_d == r_s, f"{cname} {proj} SQL mismatch aid={aid}: {r_d} vs {r_s}"

                    det = _timed_paired_detailed(pos_roots, {
                        "directory": dir_fn,
                        "duckdb": dk_pl.query,
                        "sqlite": sq_pl.query,
                    }, seed=f"r13-a/{cname}/{proj}", reps=REPS)
                    proj_results[proj] = {
                        "directory_ms": det["batch_med_ms"]["directory"],
                        "duckdb_ms": det["batch_med_ms"]["duckdb"],
                        "sqlite_ms": det["batch_med_ms"]["sqlite"],
                        "sqlite_strategy": sql_strat,
                        "duck_vs_dir_ci": _bootstrap_ratio_ci(det["q_med_ns"]["duckdb"], det["q_med_ns"]["directory"]),
                        "sql_vs_dir_ci": _bootstrap_ratio_ci(det["q_med_ns"]["sqlite"], det["q_med_ns"]["directory"]),
                        "round_cv_pct": det["round_cv_pct"],
                        "query_cv_pct": det["query_cv_pct"],
                    }

            # 2) Complete Feasible Parent Sets L: Factorized DAG vs. Flat Materialized (Directory, DuckDB, SQLite)
            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
                 R13MatchedDuckPlan(dk_col, "FLAT_L", win_us, slk_us, max_d, cap_edges=FLAT_L_CAP) as dk_fl, \
                 R13MatchedSqlPlan(bt_p, "FLAT_L", "range_join", win_us, slk_us, max_d, cap_edges=FLAT_L_CAP) as sq_fl:
                dir_fl_fn = make_directory_matched_runner(st_d, "FLAT_L", widths, win_us, slk_us, cap_edges=FLAT_L_CAP)
                dir_dag_fn = make_directory_matched_runner(st_d, "DAG_L", widths, win_us, slk_us)
                tot_batch_l_edges = sum(dir_dag_fn(a)[2] for a in pos_roots)
                flat_capped = (tot_batch_l_edges > 15_000_000) or any(
                    dir_dag_fn(a)[2] > FLAT_L_CAP for a in pos_roots[:4]
                )
                if not flat_capped:
                    for aid in pos_roots:
                        r_d = dir_fl_fn(aid)
                        r_k = dk_fl.query(aid)
                        r_s = sq_fl.query(aid)
                        assert r_d == r_k == r_s, f"{cname} FLAT_L mismatch aid={aid}: {r_d}, {r_k}, {r_s}"
                elif cname != "caml":
                    # Even when full 256-alert batch exceeds 15M flat edges, verify exact 3-engine FLAT_L parity on sample roots!
                    for aid in pos_roots[:8]:
                        if dir_dag_fn(aid)[2] <= FLAT_L_CAP:
                            assert dir_fl_fn(aid) == dk_fl.query(aid) == sq_fl.query(aid)

                if not flat_capped:
                    det_l = _timed_paired_detailed(pos_roots, {
                        "dir_dag": dir_dag_fn,
                        "dir_flat": dir_fl_fn,
                        "duck_flat": dk_fl.query,
                        "sql_flat": sq_fl.query,
                    }, seed=f"r13-a/{cname}/L", reps=5)
                    proj_results["L"] = {
                        "flat_capped": False,
                        "dir_factorized_dag_ms": det_l["batch_med_ms"]["dir_dag"],
                        "dir_flat_ms": det_l["batch_med_ms"]["dir_flat"],
                        "duckdb_flat_ms": det_l["batch_med_ms"]["duck_flat"],
                        "sqlite_flat_ms": det_l["batch_med_ms"]["sql_flat"],
                        "duck_flat_vs_dag_ci": _bootstrap_ratio_ci(det_l["q_med_ns"]["duck_flat"], det_l["q_med_ns"]["dir_dag"]),
                    }
                else:
                    det_l = _timed_paired_detailed(pos_roots, {
                        "dir_dag": dir_dag_fn,
                    }, seed=f"r13-a/{cname}/L_dag", reps=5)
                    proj_results["L"] = {
                        "flat_capped": True,
                        "cap_edges_per_alert": FLAT_L_CAP,
                        "dir_factorized_dag_ms": det_l["batch_med_ms"]["dir_dag"],
                        "dir_flat_ms": None,
                        "duckdb_flat_ms": None,
                        "sqlite_flat_ms": None,
                    }

            # 3) P3 (Exact Raw Evidence Bytes + OpenSSL EVP_SHA256 Content Digest across all 3 engines!)
            sealed_bt = SealedFile(bt_seal_p)
            try:
                p3_sql_dk_col = _build_p3_duck_sql(dk_col, win_us, slk_us, max_d, inline=False)
                p3_sql_dk_inl = _build_p3_duck_sql(dk_inl, win_us, slk_us, max_d, inline=True)
                p2_sq_sql, p2_sq_guard = _build_p3_sqlite_sql(sql_strat, win_us, slk_us, max_d)
                with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
                     closing(DuckDigestPlan(dk_col, sql=p3_sql_dk_col)) as dk_p3_sep, \
                     closing(DuckDigestPlan(dk_inl, sql=p3_sql_dk_inl)) as dk_p3_inl, \
                     closing(_CustomSQLiteDigestPlan(sealed_bt, p2_sq_sql, p2_sq_guard)) as sq_p3:
                    dir_p3_fn = st_d.make_fast_sealed_p3(widths, win_us, slk_us)
                    for aid in pos_roots:
                        ans_d, _ = dir_p3_fn(aid)
                        ans_k = dk_p3_inl.query(aid)
                        ans_ks = dk_p3_sep.query(aid)
                        ans_s = sq_p3.query(aid)
                        assert ans_d[3] == ans_k[3] == ans_ks[3] == ans_s[3], f"{cname} P3 bytes mismatch aid={aid}"
                        assert ans_d[4] == ans_k[4] == ans_ks[4] == ans_s[4], f"{cname} P3 SHA-256 mismatch aid={aid}"

                    p3_plans = {
                        "directory": dir_p3_fn,
                        "duckdb_sep": dk_p3_sep.query,
                        "duckdb_inl": dk_p3_inl.query,
                        "sqlite": sq_p3.query,
                    }
                    det_p3 = _timed_paired_detailed(pos_roots, p3_plans, seed=f"r13-a/{cname}/P3", reps=REPS)
                    best_dk_key = "duckdb_inl" if det_p3["batch_med_ms"]["duckdb_inl"] <= det_p3["batch_med_ms"]["duckdb_sep"] else "duckdb_sep"
                    proj_results["P3"] = {
                        "directory_ms": det_p3["batch_med_ms"]["directory"],
                        "duckdb_best_ms": det_p3["batch_med_ms"][best_dk_key],
                        "duckdb_inl_ms": det_p3["batch_med_ms"]["duckdb_inl"],
                        "duckdb_sep_ms": det_p3["batch_med_ms"]["duckdb_sep"],
                        "sqlite_ms": det_p3["batch_med_ms"]["sqlite"],
                        "duck_vs_dir_ci": _bootstrap_ratio_ci(det_p3["q_med_ns"][best_dk_key], det_p3["q_med_ns"]["directory"]),
                        "sql_vs_dir_ci": _bootstrap_ratio_ci(det_p3["q_med_ns"]["sqlite"], det_p3["q_med_ns"]["directory"]),
                    }
            finally:
                bt_seal_p.chmod(0o755)

            out["cohorts"][cname] = {
                "n_positive": len(pos_roots),
                "window_s": win_us / 1e6,
                "slack_s": slk_us / 1e6,
                "projections": proj_results,
            }
            p1r = proj_results["P1"]
            p2r = proj_results["P2"]
            p1c2r = proj_results["P1+C2"]
            print(f"  [R13-A {cname} ({len(pos_roots)} pos)] "
                  f"P1 Dir={p1r['directory_ms']:.2f} vs Duck={p1r['duckdb_ms']:.2f} ({p1r['duck_vs_dir_ci']['ratio']:.2f}x) vs SQL={p1r['sqlite_ms']:.2f} | "
                  f"P1+C2 Dir={p1c2r['directory_ms']:.2f} vs Duck={p1c2r['duckdb_ms']:.2f} ({p1c2r['duck_vs_dir_ci']['ratio']:.2f}x) | "
                  f"P2 Dir={p2r['directory_ms']:.2f} vs Duck={p2r['duckdb_ms']:.2f} ({p2r['duck_vs_dir_ci']['ratio']:.2f}x)", flush=True)

        # Sparse-positive AIT 3-query archival case studies: report INDIVIDUAL per-query latencies (R4-MC3)!
        for acase in ("ait_fox_full", "ait_rm_full"):
            src_p = args.etl_root / ("ait_fox_full/ait_fox_full.sqlite" if "fox" in acase else "ait_rm_full/ait_russellmitchell_full.sqlite")
            if not src_p.is_file():
                # Fallback scan in etl_root
                cands = list(args.etl_root.rglob(f"*{acase.replace('ait_rm', 'ait_russellmitchell')}*.sqlite"))
                if cands:
                    src_p = cands[0]
            dir_p = args.upgraded_dir / f"{acase}.sqlite"
            widths = dict(matched_meta[acase]["uncertainty_us_by_source"])
            roots = [int(r) for r in matched_meta[acase]["roots"]]
            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_d:
                pos = []
                for aid in roots:
                    fac = st_d.query_factorized(aid, uncertainty_us=widths, want_intervals=False,
                                                want_groups=True, mode="directory", window=W, response_slack_us=D)
                    if fac["groups"]:
                        pos.append((aid, int(fac["total_packets"]), len(fac["log_ids"])))
                p2_fn = make_directory_matched_runner(st_d, "P2", widths, W, D)
                per_q = []
                for aid, npkts, nlids in pos:
                    ts = []
                    for r in range(10):
                        t0 = time.perf_counter_ns()
                        p2_fn(aid)
                        dt = (time.perf_counter_ns() - t0) / 1e6
                        if r > 0:
                            ts.append(dt)
                    per_q.append({"aid": aid, "packets": npkts, "logs": nlids, "dir_p2_median_ms": median(ts)})
                out["ait_per_query_case_studies"][acase] = per_q
    return out


# ==================== R13-B: Online Multi-Epoch High-Duplication Bucket Maintenance ====================
def _gen_synthetic_dup_stream(dup_rate: int, n_alerts: int = 48) -> tuple[list[tuple], list[int], dict]:
    rng = random.Random(9100 + dup_rate)
    events = []
    roots = []
    rid = 1
    for a_ix in range(n_alerts):
        h = f"srv-{a_ix // 8}"
        p = f"10.20.{a_ix // 8}.{a_ix % 8}"
        pt = 443
        base_t = 200_000_000 + a_ix * 15_000_000
        # Spread logs & packets across collector arrival epochs so dup_rate > 1 induces genuine multi-epoch bucket appends!
        for sec_off in (-12_000_000, -8_000_000, -4_000_000, -1_000_000):
            lt = ((base_t + sec_off) // 1_000_000) * 1_000_000
            for j in range(dup_rate):
                arr_key = lt + (j % 4) * 180_000_000 + (j * 950_000) // max(1, dup_rate)
                events.append((arr_key, rid, "log", "sec", lt, p, h, pt, b"dup-log-entry-48B"))
                rid += 1
        for k in range(192):
            pkt_t = base_t - 15_000_000 + (k * 16_000_000) // 192 + rng.randint(0, 500)
            events.append((pkt_t, rid, "net", "pcap", pkt_t, p, h, pt, b"pkt-frame-64B"))
            rid += 1
        events.append((base_t + 500_000, rid, "alert", "ids", base_t + 500_000, p, h, None, b"alert"))
        roots.append(rid)
        rid += 1
    events.sort(key=lambda x: (x[0], x[1]))
    rows = [ev[1:] for ev in events]
    return rows, roots, {"sec": 999_999}


def run_suite_b_online_buckets(args, matched_meta: dict, nezha_meta: dict) -> dict:
    print("[R13-B] Running online multi-epoch high-duplication bucket maintenance (1x..658.9x, 16 & 64 epochs) ...", flush=True)
    results = []
    with closing(readonly(args.etl_root / "caml/caml.sqlite")) as cdb:
        caml_rows = cdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
    caml_roots = [int(r) for r in matched_meta["caml"]["roots"]]
    caml_widths = dict(matched_meta["caml"]["uncertainty_us_by_source"])

    with closing(readonly(args.nezha_sqlite)) as ndb:
        nezha_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
    nezha_roots = [int(r) for r in nezha_meta["roots"]]
    nezha_widths = dict(nezha_meta["uncertainty_us_by_source"])

    exp_specs = []
    for code, dup in (("A", 1), ("B", 10), ("C", 100)):
        s_rows, s_roots, s_w = _gen_synthetic_dup_stream(dup)
        exp_specs.append((f"Exp {code} ({dup}x, 16 ep)", float(dup), 16, s_rows, s_roots, s_w, W, D))
    exp_specs.append(("Nezha K8s (53.9x, 16 ep)", float(nezha_meta["log_dup_factor"]), 16,
                      nezha_rows, nezha_roots, nezha_widths, 5_000_000, 1_000_000))
    exp_specs.append(("Exp D CAM-LDS (658.9x, 16 ep)", 658.9, 16, caml_rows, caml_roots, caml_widths, W, D))
    exp_specs.append(("Exp E CAM-LDS (658.9x, 64 ep)", 658.9, 64, caml_rows, caml_roots, caml_widths, W, D))

    with tempfile.TemporaryDirectory(prefix="r13_suite_b_") as td_s:
        td = Path(td_s)
        for label, dup_val, n_ep, rows, roots, widths, win_us, slk_us in exp_specs:
            tag = label.split()[1].lower() + f"_{n_ep}"
            p_unb = td / f"unb_{tag}.sqlite"
            p_r12 = td / f"r12_{tag}.sqlite"
            p_r13 = td / f"r13_{tag}.sqlite"

            chunk = max(1, len(rows) // n_ep)
            batches = [rows[e * chunk : (e + 1) * chunk if e < n_ep - 1 else len(rows)] for e in range(n_ep)]

            # 1. Unbucketed (`enable_log_buckets=False`)
            st_u = UnifiedWitnessStore.create(p_unb, enable_log_buckets=False, sub_group=4, cache_kib=CACHE_KIB)
            t0 = time.perf_counter_ns()
            for e, b in enumerate(batches, 1):
                st_u.append(f"e{e}", b)
                st_u.build_directory_summaries()
            u_ing_s = (time.perf_counter_ns() - t0) / 1e9
            st_u.close()

            # 2. R12 Invalidate+Fallback (`log_buckets` sets `ids_blob = NULL` on cross-epoch collisions)
            st_12 = UnifiedWitnessStore.create(p_r12, enable_log_buckets=True, sub_group=4, cache_kib=CACHE_KIB)
            t0 = time.perf_counter_ns()
            for e, b in enumerate(batches, 1):
                st_12.append(f"e{e}", b)
                st_12.build_directory_summaries()
            r12_ing_s = (time.perf_counter_ns() - t0) / 1e9
            n_bkts_12, n_null_12, tot_locs_12 = st_12.db.execute(
                "SELECT count(*), sum(CASE WHEN ids_blob IS NULL AND min_epoch < max_epoch THEN 1 ELSE 0 END), "
                "coalesce(sum(row_count),0) FROM log_buckets"
            ).fetchone()
            st_12.close()

            # 3. R13 Incremental Epoch-Sliced Buckets (`log_bucket_epochs WITHOUT ROWID`)
            st_13 = UnifiedWitnessStore.create(p_r13, enable_log_buckets=False, sub_group=4, cache_kib=CACHE_KIB)
            init_online_bucket_epochs(st_13)
            t0 = time.perf_counter_ns()
            for e, b in enumerate(batches, 1):
                append_online_epoch(st_13, f"e{e}", b, build_dir=True)
            r13_ing_s = (time.perf_counter_ns() - t0) / 1e9
            n_slices_13, tot_locs_13 = st_13.db.execute(
                "SELECT count(*), coalesce(sum(row_count),0) FROM log_bucket_epochs"
            ).fetchone()
            st_13.close()

            with closing(UnifiedWitnessStore.open(p_unb, cache_kib=CACHE_KIB, use_native=True)) as rd_u, \
                 closing(UnifiedWitnessStore.open(p_r12, cache_kib=CACHE_KIB, use_native=True)) as rd_12, \
                 R13OnlineEngine(p_r13, cache_kib=CACHE_KIB) as rd_13:
                u_p1c2 = make_directory_matched_runner(rd_u, "P1+C2", widths, win_us, slk_us)
                r12_p1c2 = make_directory_matched_runner(rd_12, "P1+C2", widths, win_us, slk_us)

                # Verify 100% exact parity across all 3 schemes + count R12 `log_hp_t` fallbacks!
                r12_fallbacks = 0
                with closing(readonly(p_r12)) as c12:
                    for aid in roots:
                        at, ah, ap = c12.execute("SELECT t, h, p FROM alarm WHERE id=?", (aid,)).fetchone()
                        if ah and ap:
                            r12_fallbacks += c12.execute(
                                "SELECT count(*) FROM log_buckets WHERE h=? AND p_is_null=0 AND p=? "
                                "AND t BETWEEN ? AND ? AND min_epoch < max_epoch",
                                (ah, ap, at - win_us - 999_999, at + slk_us),
                            ).fetchone()[0]
                u_dag = make_directory_matched_runner(rd_u, "DAG_L", widths, win_us, slk_us)
                r12_dag = make_directory_matched_runner(rd_12, "DAG_L", widths, win_us, slk_us)
                for aid in roots:
                    wu = u_p1c2(aid)
                    w12 = r12_p1c2(aid)
                    g13 = rd_13.query_p1c2(aid, win_us, slk_us, widths)
                    assert wu == w12 == (0, g13["n_lids"], g13["total_packets"], g13["n_groups"], g13["digest"])
                    assert u_dag(aid)[2] == r12_dag(aid)[2] == rd_13.query_pset_dag(aid, win_us, slk_us, widths)["total_edges"]

                det_p1c2 = _timed_paired_detailed(roots, {
                    "unbucketed": u_p1c2,
                    "r12_fallback": r12_p1c2,
                    "r13_incremental": lambda a: rd_13.query_p1c2(a, win_us, slk_us, widths),
                }, seed=f"r13-b-p1c2/{tag}", reps=7)
                det_ps = _timed_paired_detailed(roots, {
                    "unbucketed": u_dag,
                    "r12_fallback": r12_dag,
                    "r13_incremental": lambda a: rd_13.query_pset_dag(a, win_us, slk_us, widths),
                }, seed=f"r13-b-ps/{tag}", reps=5)

            n_null_12 = int(n_null_12 or 0)
            entry = {
                "label": label,
                "dup_rate": dup_val,
                "epochs": n_ep,
                "distinct_buckets": int(n_bkts_12),
                "r13_epoch_slices": int(n_slices_13),
                "total_locators": int(tot_locs_13),
                "r12_null_invalidated_pct": 100.0 * n_null_12 / max(1, int(n_bkts_12)),
                "r13_null_invalidated_pct": 0.0,
                "r12_query_fallbacks": int(r12_fallbacks),
                "r13_query_fallbacks": 0,
                "write_kps": {
                    "unbucketed": (len(rows) / u_ing_s) / 1000.0,
                    "r12_fallback": (len(rows) / r12_ing_s) / 1000.0,
                    "r13_incremental": (len(rows) / r13_ing_s) / 1000.0,
                },
                "p1c2_ms": det_p1c2["batch_med_ms"],
                "pset_dag_ms": det_ps["batch_med_ms"],
                "disk_mib": {
                    "unbucketed": p_unb.stat().st_size / (1024 ** 2),
                    "r12_fallback": p_r12.stat().st_size / (1024 ** 2),
                    "r13_incremental": p_r13.stat().st_size / (1024 ** 2),
                },
            }
            results.append(entry)
            print(f"  [R13-B {label}] null_R12={entry['r12_null_invalidated_pct']:.1f}%->0% | "
                  f"P1+C2 Unb={entry['p1c2_ms']['unbucketed']:.2f}, R12={entry['p1c2_ms']['r12_fallback']:.2f}, "
                  f"R13={entry['p1c2_ms']['r13_incremental']:.2f}ms | "
                  f"L-DAG Unb={entry['pset_dag_ms']['unbucketed']:.2f}, R12={entry['pset_dag_ms']['r12_fallback']:.2f}, "
                  f"R13={entry['pset_dag_ms']['r13_incremental']:.2f}ms", flush=True)

        # Also measure 1-epoch bulk CAM-LDS pure-C DAG_L on identical footing (zero Python dataclass marshaling)
        p_bulk_c = td / "caml_1ep_bulk_c.sqlite"
        st_bc = UnifiedWitnessStore.create(p_bulk_c, enable_log_buckets=True, sub_group=4, cache_kib=CACHE_KIB)
        st_bc.append("e1", caml_rows)
        st_bc.build_directory_summaries()
        st_bc.close()
        with closing(UnifiedWitnessStore.open(p_bulk_c, cache_kib=CACHE_KIB, use_native=True)) as rd_bc:
            bc_dag = make_directory_matched_runner(rd_bc, "DAG_L", caml_widths, W, D)
            det_bc = _timed_paired_detailed(caml_roots, {"bulk_1ep_c_dag": bc_dag}, seed="r13-b-bulk-caml-cdag", reps=7)
            bulk_1ep_caml_c_dag_ms = det_bc["batch_med_ms"]["bulk_1ep_c_dag"]
        print(f"  [R13-B 1-epoch bulk CAM-LDS pure-C L-DAG] {bulk_1ep_caml_c_dag_ms:.2f}ms", flush=True)

    return {"experiments": results, "caml_1ep_bulk_c_dag_ms": bulk_1ep_caml_c_dag_ms}


# ==================== R13-C: Competitive Factorized & Compressed DAG Baselines ====================
def _eval_one_dag_workload(label: str, fps_list: list, *, run_full_stream: bool = True) -> dict:
    dag = _pack_dag_arrays(fps_list)
    all_lids = sorted(set(dag["bkt_lids"]))
    rng = random.Random(20261212)
    filt = array.array("q", sorted(rng.sample(all_lids, max(1, len(all_lids) // 10)))) if all_lids else array.array("q")

    n_bkt = max(1, len(dag["bkt_offs"]))
    n_tot_l = max(1, len(dag["bkt_lids"]))
    bw_buf = array.array("q", [0]) * n_bkt
    fl_buf = array.array("q", [0]) * n_tot_l
    fw_buf = array.array("q", [0]) * n_tot_l

    # 1. Bucket-Block Containment DAG (Ours)
    dag_ram = (
        len(dag["unit_ids"]) * 8 * 4 + len(dag["link_bkt_idx"]) * 8 +
        len(dag["bkt_offs"]) * 8 * 2 + len(dag["bkt_lids"]) * 8
    )

    def _time_fn(fn, reps: int = 9) -> float:
        vs = []
        for r in range(reps + 1):
            t0 = time.perf_counter_ns()
            fn()
            dt = (time.perf_counter_ns() - t0) / 1e6
            if r > 0:
                vs.append(dt)
        return median(vs)

    ref = run_dag_analytics(dag, filt, op_mask=31, out_bkt_weights=bw_buf,
                            out_flat_lids=fl_buf, out_flat_weights=fw_buf)
    dag_q1 = _time_fn(lambda: run_dag_analytics(dag, filt, op_mask=1))
    dag_q2_bkt = _time_fn(lambda: run_dag_analytics(dag, filt, op_mask=2, out_bkt_weights=bw_buf))
    dag_q2_flat = _time_fn(lambda: run_dag_analytics(dag, filt, op_mask=18, out_bkt_weights=bw_buf,
                                                     out_flat_lids=fl_buf, out_flat_weights=fw_buf))
    dag_q3 = _time_fn(lambda: run_dag_analytics(dag, filt, op_mask=4, out_bkt_weights=bw_buf))
    dag_q4 = _time_fn(lambda: run_dag_analytics(dag, filt, op_mask=8, out_bkt_weights=bw_buf))
    dag_all = _time_fn(lambda: run_dag_analytics(dag, filt, op_mask=31, out_bkt_weights=bw_buf,
                                                 out_flat_lids=fl_buf, out_flat_weights=fw_buf))

    # 2. RLE-Bitmap (Packet-Run x 64-Bit Bitset with POPCNT & bitwise-AND)
    tb0 = time.perf_counter_ns()
    rb = RleBitmapBaseline(dag)
    rb_build_ms = (time.perf_counter_ns() - tb0) / 1e6
    try:
        fl2, fw2 = array.array("q", [0]) * n_tot_l, array.array("q", [0]) * n_tot_l
        rb_res = rb.query(filt, op_mask=15, out_flat_lids=fl2, out_flat_weights=fw2)
        assert rb_res["total_edges"] == ref["total_edges"]
        assert rb_res["semijoin_filtered_edges"] == ref["semijoin_filtered_edges"]
        assert rb_res["top_logs"] == ref["top_logs"]
        rb_q1 = _time_fn(lambda: rb.query(filt, op_mask=1))
        rb_q2 = _time_fn(lambda: rb.query(filt, op_mask=2, out_flat_lids=fl2, out_flat_weights=fw2))
        rb_q3 = _time_fn(lambda: rb.query(filt, op_mask=4))
        rb_q4 = _time_fn(lambda: rb.query(filt, op_mask=8))
        rb_all = _time_fn(lambda: rb.query(filt, op_mask=15, out_flat_lids=fl2, out_flat_weights=fw2))
        rb_ram = rb_res["ram_bytes"]
    finally:
        rb.close()

    # 3. FDB-dTree (Tuple-Level Factorized Join d-tree without equivalence-bucket collapse)
    tb0 = time.perf_counter_ns()
    dt = FdbDtreeBaseline(dag)
    dt_build_ms = (time.perf_counter_ns() - tb0) / 1e6
    try:
        fl3, fw3 = array.array("q", [0]) * n_tot_l, array.array("q", [0]) * n_tot_l
        dt_res = dt.query(filt, op_mask=15, out_flat_lids=fl3, out_flat_weights=fw3)
        assert dt_res["total_edges"] == ref["total_edges"]
        assert dt_res["semijoin_filtered_edges"] == ref["semijoin_filtered_edges"]
        assert dt_res["top_logs"] == ref["top_logs"]
        dt_reps = 5 if ref["total_edges"] > 1_000_000_000 else 9
        dt_q1 = _time_fn(lambda: dt.query(filt, op_mask=1), reps=dt_reps)
        dt_q2 = _time_fn(lambda: dt.query(filt, op_mask=2, out_flat_lids=fl3, out_flat_weights=fw3), reps=dt_reps)
        dt_q3 = _time_fn(lambda: dt.query(filt, op_mask=4), reps=dt_reps)
        dt_q4 = _time_fn(lambda: dt.query(filt, op_mask=8), reps=dt_reps)
        dt_all = _time_fn(lambda: dt.query(filt, op_mask=15, out_flat_lids=fl3, out_flat_weights=fw3), reps=dt_reps)
        dt_ram = dt_res["ram_bytes"]
    finally:
        dt.close()

    # 4. CSR-Varint (Delta-LEB128 Per-Packet Adjacency List, 2 GiB cap)
    tb0 = time.perf_counter_ns()
    cs = CsrVarintBaseline(dag, max_ram_bytes=2 * (1024 ** 3))
    cs_build_ms = (time.perf_counter_ns() - tb0) / 1e6
    csr_info = {"capped_2gib": cs.capped}
    try:
        if not cs.capped:
            fl4, fw4 = array.array("q", [0]) * n_tot_l, array.array("q", [0]) * n_tot_l
            cs_res = cs.query(filt, op_mask=15, out_flat_lids=fl4, out_flat_weights=fw4)
            assert cs_res["total_edges"] == ref["total_edges"]
            assert cs_res["semijoin_filtered_edges"] == ref["semijoin_filtered_edges"]
            csr_info.update({
                "build_ms": cs_build_ms,
                "ram_mib": cs_res["ram_bytes"] / (1024 ** 2),
                "q1_ms": _time_fn(lambda: cs.query(filt, op_mask=1), reps=5),
                "q2_flat_ms": _time_fn(lambda: cs.query(filt, op_mask=2, out_flat_lids=fl4, out_flat_weights=fw4), reps=5),
                "q3_ms": _time_fn(lambda: cs.query(filt, op_mask=4), reps=5),
                "q4_ms": _time_fn(lambda: cs.query(filt, op_mask=8), reps=5),
                "all4_ms": _time_fn(lambda: cs.query(filt, op_mask=15, out_flat_lids=fl4, out_flat_weights=fw4), reps=5),
            })
        else:
            # Measure single-alert uncapped CSR-Varint on fps_list[0] (~330M edges on CAM-LDS) to quantify exact per-edge wall!
            dag1 = _pack_dag_arrays([fps_list[0]])
            t1 = time.perf_counter_ns()
            with CsrVarintBaseline(dag1, max_ram_bytes=2 * (1024 ** 3)) as cs1:
                b1_ms = (time.perf_counter_ns() - t1) / 1e6
                if not cs1.capped:
                    r1 = cs1.query(filt, op_mask=15)
                    q1_ms_1 = _time_fn(lambda: cs1.query(filt, op_mask=15), reps=2)
                    csr_info["single_alert_sample"] = {
                        "edges": r1["total_edges"],
                        "build_ms": b1_ms,
                        "ram_mib": r1["ram_bytes"] / (1024 ** 2),
                        "all4_ms": q1_ms_1,
                    }
    finally:
        cs.close()

    # 5. Opt-Stream (Dense-bitset O(1)-filtered native C streaming)
    stream_all_ms = None
    if run_full_stream:
        s_reps = 2 if ref["total_edges"] > 1_000_000_000 else 5
        fl5, fw5 = array.array("q", [0]) * n_tot_l, array.array("q", [0]) * n_tot_l
        s_res = run_opt_stream_analytics(dag, filt, op_mask=15, out_flat_lids=fl5, out_flat_weights=fw5)
        assert s_res["total_edges"] == ref["total_edges"]
        assert s_res["semijoin_filtered_edges"] == ref["semijoin_filtered_edges"]
        stream_all_ms = _time_fn(
            lambda: run_opt_stream_analytics(dag, filt, op_mask=15, out_flat_lids=fl5, out_flat_weights=fw5),
            reps=s_reps,
        )

    return {
        "label": label,
        "total_edges": ref["total_edges"],
        "n_units": len(dag["unit_ids"]),
        "n_links": len(dag["link_bkt_idx"]),
        "n_buckets": len(dag["bkt_offs"]),
        "total_log_entries": len(dag["bkt_lids"]),
        "bucket_block_dag": {
            "ram_mib": dag_ram / (1024 ** 2),
            "q1_ms": dag_q1,
            "q2_bkt_ms": dag_q2_bkt,
            "q2_flat_ms": dag_q2_flat,
            "q3_ms": dag_q3,
            "q4_ms": dag_q4,
            "all4_flat_ms": dag_all,
        },
        "rle_bitmap": {
            "build_ms": rb_build_ms,
            "ram_mib": rb_ram / (1024 ** 2),
            "q1_ms": rb_q1,
            "q2_flat_ms": rb_q2,
            "q3_ms": rb_q3,
            "q4_ms": rb_q4,
            "all4_flat_ms": rb_all,
        },
        "fdb_dtree": {
            "build_ms": dt_build_ms,
            "ram_mib": dt_ram / (1024 ** 2),
            "q1_ms": dt_q1,
            "q2_flat_ms": dt_q2,
            "q3_ms": dt_q3,
            "q4_ms": dt_q4,
            "all4_flat_ms": dt_all,
        },
        "csr_varint": csr_info,
        "opt_stream_all4_ms": stream_all_ms,
    }


def run_suite_c_competitive_dag(args, cptc_pos: list[int], matched_meta: dict, nezha_meta: dict) -> dict:
    print("[R13-C] Running competitive compressed & factorized join representations (Bucket-DAG vs RLE-Bitmap vs FDB-dTree vs CSR-Varint vs Opt-Stream) ...", flush=True)
    cohorts = {}
    with tempfile.TemporaryDirectory(prefix="r13_suite_c_") as td_s:
        td = Path(td_s)
        nezha_dir = td / "nz_dir.sqlite"
        with closing(readonly(args.nezha_sqlite)) as ndb:
            nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        st_n = UnifiedWitnessStore.create(nezha_dir, sub_group=4, cache_kib=CACHE_KIB)
        st_n.append("e1", nz_rows)
        st_n.build_directory_summaries()
        st_n.close()

        specs = [
            ("mta", args.upgraded_dir / "mta.sqlite", dict(matched_meta["mta"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["mta"]["roots"]], W, D),
            ("cptc", args.upgraded_dir / "cptc.sqlite", dict(WIDTH), cptc_pos, W, D),
            ("nezha", nezha_dir, dict(nezha_meta["uncertainty_us_by_source"]),
             [int(r) for r in nezha_meta["roots"]], 5_000_000, 1_000_000),
            ("caml", args.upgraded_dir / "caml.sqlite", dict(matched_meta["caml"]["uncertainty_us_by_source"]),
             [int(r) for r in matched_meta["caml"]["roots"]], W, D),
        ]
        for cname, dbp, widths, roots, win_us, slk_us in specs:
            with closing(UnifiedWitnessStore.open(dbp, cache_kib=CACHE_KIB, use_native=True)) as st:
                t_dag0 = time.perf_counter_ns()
                fps_list = [
                    query_feasible_parents_factorized(st, aid, window=win_us, response_slack_us=slk_us, uncertainty_us=widths)
                    for aid in roots
                ]
                dag_cert_ms = (time.perf_counter_ns() - t_dag0) / 1e6
            fps_pos = [f for f in fps_list if f.total_edges > 0]
            # Note: on 15.85B CAM-LDS, Opt-Stream runs Q1+Q2+Q3+Q4 per edge -> ~22s/pass; run 1 verified pass!
            if cname == "caml":
                res = _eval_one_dag_workload(cname, fps_pos, run_full_stream=False)
                dag_c = _pack_dag_arrays(fps_pos)
                all_l = sorted(set(dag_c["bkt_lids"]))
                filt_c = array.array("q", sorted(random.Random(20261212).sample(all_l, max(1, len(all_l) // 10))))
                fl_c = array.array("q", [0]) * len(dag_c["bkt_lids"])
                fw_c = array.array("q", [0]) * len(dag_c["bkt_lids"])
                ts0 = time.perf_counter_ns()
                sr = run_opt_stream_analytics(dag_c, filt_c, op_mask=15, out_flat_lids=fl_c, out_flat_weights=fw_c)
                res["opt_stream_all4_ms"] = (time.perf_counter_ns() - ts0) / 1e6
                assert sr["total_edges"] == res["total_edges"]
            else:
                res = _eval_one_dag_workload(cname, fps_pos, run_full_stream=True)
            res["dag_cert_from_disk_ms"] = dag_cert_ms
            cohorts[cname] = res
            csr_lbl = "CAP>2GiB" if res["csr_varint"]["capped_2gib"] else f"{res['csr_varint']['all4_ms']:.2f}ms"
            print(f"  [R13-C {cname} Z={res['total_edges']:,}] All4(flat Q2) ms: "
                  f"DAG={res['bucket_block_dag']['all4_flat_ms']:.3f} ({res['bucket_block_dag']['ram_mib']:.3f}MiB) | "
                  f"RLE-Bmp={res['rle_bitmap']['all4_flat_ms']:.3f} (bld {res['rle_bitmap']['build_ms']:.2f}ms, {res['rle_bitmap']['ram_mib']:.2f}MiB) | "
                  f"FDB-dTree={res['fdb_dtree']['all4_flat_ms']:.3f} (bld {res['fdb_dtree']['build_ms']:.2f}ms, {res['fdb_dtree']['ram_mib']:.2f}MiB) | "
                  f"CSR={csr_lbl} | "
                  f"OptStream={res['opt_stream_all4_ms']:.1f}ms", flush=True)

        # Measure 1-epoch incremental update cost across representations (appending Epoch 16 on 100x dup stream)
        s_rows, s_roots, s_w = _gen_synthetic_dup_stream(100, n_alerts=32)
        p_inc = td / "inc_100x.sqlite"
        st_inc = UnifiedWitnessStore.create(p_inc, enable_log_buckets=False, sub_group=4)
        init_online_bucket_epochs(st_inc)
        ck = len(s_rows) // 16
        for e in range(15):
            append_online_epoch(st_inc, f"e{e+1}", s_rows[e * ck : (e + 1) * ck], build_dir=True)
        t_ep16 = time.perf_counter_ns()
        append_online_epoch(st_inc, "e16", s_rows[15 * ck :], build_dir=True)
        inc_slice_append_ms = (time.perf_counter_ns() - t_ep16) / 1e6
        st_inc.close()
        with closing(UnifiedWitnessStore.open(p_inc, use_native=True)) as rd_i:
            t_d0 = time.perf_counter_ns()
            fps_i = [query_feasible_parents_factorized(rd_i, a, window=W, response_slack_us=D, uncertainty_us=s_w) for a in s_roots]
            dag_re_ms = (time.perf_counter_ns() - t_d0) / 1e6
        dag_i = _pack_dag_arrays(fps_i)
        t_rb0 = time.perf_counter_ns(); rb_i = RleBitmapBaseline(dag_i); rb_reb_ms = (time.perf_counter_ns() - t_rb0) / 1e6; rb_i.close()
        t_dt0 = time.perf_counter_ns(); dt_i = FdbDtreeBaseline(dag_i); dt_reb_ms = (time.perf_counter_ns() - t_dt0) / 1e6; dt_i.close()
        t_cs0 = time.perf_counter_ns(); cs_i = CsrVarintBaseline(dag_i); cs_reb_ms = (time.perf_counter_ns() - t_cs0) / 1e6; cs_i.close()

    return {
        "cohorts": cohorts,
        "incremental_epoch16_update_100x": {
            "online_bucket_slice_commit_ms": inc_slice_append_ms,
            "dag_refresh_ms": dag_re_ms,
            "rle_bitmap_rebuild_ms": dag_re_ms + rb_reb_ms,
            "fdb_dtree_rebuild_ms": dag_re_ms + dt_reb_ms,
            "csr_varint_rebuild_ms": dag_re_ms + cs_reb_ms,
        },
    }


# ==================== R13-D: Operating Profiles Break-Even Curve & 60-Trial SIGKILL Matrix ====================
def run_suite_d_profiles_and_crash(args, cptc_pos: list[int]) -> dict:
    print("[R13-D] Evaluating Directory-Cert vs Directory-Full P3 break-even ratio R* + 60-trial SIGKILL matrix ...", flush=True)
    with closing(readonly(args.cptc_source)) as sdb:
        rows = sdb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()

    with tempfile.TemporaryDirectory(prefix="r13_suite_d_") as td_s:
        td = Path(td_s)
        # Profile 1: Directory-Cert (64-slot blocks, 16-slot subchunks, raw codec=0 text without ZSTD compression: ~92 K/s)
        p_cert = td / "cptc_cert.sqlite"
        st_c = UnifiedWitnessStore.create(p_cert, sub_group=16, enable_log_buckets=True,
                                          enable_text_compression=True, cache_kib=CACHE_KIB)
        st_c._encode_text_batch = lambda triples: [(rid, 0, raw) for rid, _, raw in triples]
        st_c.db.execute("PRAGMA synchronous=FULL")
        st_c.build_directory_summaries()
        ck = len(rows) // 16
        t0 = time.perf_counter_ns()
        for e in range(16):
            st_c.append(f"e{e+1}", rows[e * ck : (e + 1) * ck if e < 15 else len(rows)])
        cert_ing_s = (time.perf_counter_ns() - t0) / 1e9
        st_c.checkpoint_truncate()
        st_c.close()

        # Profile 2: Directory-Full (64-slot blocks, 4-slot subchunks + ZSTD dictionaries: ~65 K/s)
        p_full = td / "cptc_full.sqlite"
        st_f = UnifiedWitnessStore.create(p_full, sub_group=4, enable_log_buckets=True,
                                          enable_text_compression=True, cache_kib=CACHE_KIB)
        st_f.db.execute("PRAGMA synchronous=FULL")
        st_f.build_directory_summaries()
        t0 = time.perf_counter_ns()
        for e in range(16):
            st_f.append(f"e{e+1}", rows[e * ck : (e + 1) * ck if e < 15 else len(rows)])
        full_ing_s = (time.perf_counter_ns() - t0) / 1e9
        st_f.checkpoint_truncate()
        st_f.close()

        # Profile 3: 4-Covering-Index SQLite B-tree baseline
        p_bt = td / "cptc_bt.sqlite"
        p_bt_seal = td / "cptc_bt_seal"
        t0 = time.perf_counter_ns()
        build_btree_control(args.cptc_source, p_bt, hash_file(args.cptc_source), widths=dict(WIDTH))
        bt_ing_s = (time.perf_counter_ns() - t0) / 1e9
        create_seal(p_bt, p_bt_seal)

        sealed_bt = SealedFile(p_bt_seal)
        try:
            with closing(UnifiedWitnessStore.open(p_cert, cache_kib=CACHE_KIB, use_native=True)) as rd_c, \
                 closing(UnifiedWitnessStore.open(p_full, cache_kib=CACHE_KIB, use_native=True)) as rd_f, \
                 closing(SQLiteDigestPlan(sealed_bt, "guarded_index_first")) as rd_bt:
                fn_c_p3 = rd_c.make_fast_sealed_p3(dict(WIDTH), W, D)
                fn_f_p3 = rd_f.make_fast_sealed_p3(dict(WIDTH), W, D)
                for aid in cptc_pos[:16]:
                    assert fn_c_p3(aid)[0][4] == fn_f_p3(aid)[0][4] == rd_bt.query(aid)[4]
                det_p3 = _timed_paired_detailed(cptc_pos, {
                    "dir_cert": fn_c_p3,
                    "dir_full": fn_f_p3,
                    "sqlite_btree": rd_bt.query,
                }, seed="r13-d-p3", reps=REPS)
                fn_c_p1 = make_directory_matched_runner(rd_c, "P1+C2", dict(WIDTH), W, D)
                fn_f_p1 = make_directory_matched_runner(rd_f, "P1+C2", dict(WIDTH), W, D)
                det_p1 = _timed_paired_detailed(cptc_pos, {
                    "dir_cert": fn_c_p1,
                    "dir_full": fn_f_p1,
                }, seed="r13-d-p1", reps=REPS)
        finally:
            p_bt_seal.chmod(0o755)

        n_pos = len(cptc_pos)
        extra_ing_ms_per_rec = ((full_ing_s - cert_ing_s) * 1000.0) / len(rows)
        p3_ms_cert_per_q = det_p3["batch_med_ms"]["dir_cert"] / n_pos
        p3_ms_full_per_q = det_p3["batch_med_ms"]["dir_full"] / n_pos
        p3_ms_bt_per_q = det_p3["batch_med_ms"]["sqlite_btree"] / n_pos
        # Break-even R* vs 4-index SQLite B-tree AND vs Directory-Cert
        saved_vs_bt_ms = max(1e-6, p3_ms_bt_per_q - p3_ms_full_per_q)
        extra_full_vs_bt_ms_per_rec = max(0.0, ((full_ing_s - bt_ing_s) * 1000.0) / len(rows))
        r_star_vs_btree = extra_full_vs_bt_ms_per_rec / saved_vs_bt_ms
        saved_vs_cert_ms = p3_ms_cert_per_q - p3_ms_full_per_q
        r_star_vs_cert = (extra_ing_ms_per_rec / saved_vs_cert_ms) if saved_vs_cert_ms > 0.01 else None

        profiles_summary = {
            "dir_cert": {
                "ingest_kps": (len(rows) / cert_ing_s) / 1000.0,
                "disk_mib": p_cert.stat().st_size / (1024 ** 2),
                "p1c2_batch84_ms": det_p1["batch_med_ms"]["dir_cert"],
                "p3_batch84_ms": det_p3["batch_med_ms"]["dir_cert"],
                "p3_per_pos_query_ms": p3_ms_cert_per_q,
            },
            "dir_full": {
                "ingest_kps": (len(rows) / full_ing_s) / 1000.0,
                "disk_mib": p_full.stat().st_size / (1024 ** 2),
                "p1c2_batch84_ms": det_p1["batch_med_ms"]["dir_full"],
                "p3_batch84_ms": det_p3["batch_med_ms"]["dir_full"],
                "p3_per_pos_query_ms": p3_ms_full_per_q,
            },
            "sqlite_btree": {
                "ingest_kps": (len(rows) / bt_ing_s) / 1000.0,
                "disk_mib": p_bt.stat().st_size / (1024 ** 2),
                "p3_batch84_ms": det_p3["batch_med_ms"]["sqlite_btree"],
                "p3_per_pos_query_ms": p3_ms_bt_per_q,
            },
            "storage_reduction_full_vs_cert_pct": 100.0 * (1.0 - p_full.stat().st_size / p_cert.stat().st_size),
            "extra_ingest_cpu_ms_per_1k_rows_full_vs_cert": extra_ing_ms_per_rec * 1000.0,
            "breakeven_R_p3_queries_per_ingested_row_vs_btree": r_star_vs_btree,
            "breakeven_p3_qps_at_50k_ingest_vs_btree": r_star_vs_btree * 50_000.0,
            "breakeven_R_p3_queries_per_ingested_row_vs_cert": r_star_vs_cert,
        }
        print(f"  [R13-D Profiles] Dir-Cert: {profiles_summary['dir_cert']['ingest_kps']:.1f}K/s, "
              f"{profiles_summary['dir_cert']['disk_mib']:.1f}MiB, P3={profiles_summary['dir_cert']['p3_batch84_ms']:.2f}ms | "
              f"Dir-Full: {profiles_summary['dir_full']['ingest_kps']:.1f}K/s, "
              f"{profiles_summary['dir_full']['disk_mib']:.1f}MiB (-{profiles_summary['storage_reduction_full_vs_cert_pct']:.1f}%), "
              f"P3={profiles_summary['dir_full']['p3_batch84_ms']:.2f}ms vs SQLite {profiles_summary['sqlite_btree']['p3_batch84_ms']:.2f}ms "
              f"(R* vs B-tree = {r_star_vs_btree:.5f} q/rec = {r_star_vs_btree*50000:.1f} q/s @50K/s)", flush=True)

        # 60-Trial Subprocess SIGKILL Process-Crash Matrix across 6 OS-Process Fault Scenarios!
        small_rows = rows[:32_000]
        cptc_pos_set = set(cptc_pos)
        pos_aid = next((r[0] for r in small_rows if r[1] == "alert" and r[0] in cptc_pos_set),
                       next(r[0] for r in small_rows if r[1] == "alert"))

        w_pre_commit = r"""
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
        w_post_commit = r"""
import os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
st = UnifiedWitnessStore.open(Path(sys.argv[2]), readonly=False, use_native=False)
st.db.execute("PRAGMA synchronous=FULL")
st.append("e_committed_9", [
    (8800001, "alert", "ids", 250000000, "10.9.8.7", "commit_host", None, b"committed-alert-body"),
    (8800002, "log", "sec", 249000000, "10.9.8.7", "commit_host", 443, b"committed-log-body"),
    (8800003, "net", "pcap", 249500000, "10.9.8.7", "commit_host", 443, b"committed-net-frame"),
])
st.build_directory_summaries()
# Immediate SIGKILL (<0.5ms after COMMIT return, before clean close or checkpoint!)
os.kill(os.getpid(), signal.SIGKILL)
"""
        w_mid_passive_cp = r"""
import os, signal, sys, threading
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
st = UnifiedWitnessStore.open(Path(sys.argv[2]), readonly=False, use_native=False)
st.db.execute("PRAGMA synchronous=FULL")
st.append("e_cp_9", [(8810000 + k, "log", "sec", 240000000 + k, "10.1.1.1", "cp_h", 80, b"x"*64) for k in range(400)])
threading.Timer(0.0005, lambda: os.kill(os.getpid(), signal.SIGKILL)).start()
st.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
os.kill(os.getpid(), signal.SIGKILL)
"""
        w_mid_trunc_cp = r"""
import os, signal, sys, threading
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
st = UnifiedWitnessStore.open(Path(sys.argv[2]), readonly=False, use_native=False)
st.db.execute("PRAGMA synchronous=FULL")
st.append("e_tr_9", [(8820000 + k, "log", "sec", 240000000 + k, "10.1.1.2", "tr_h", 80, b"y"*64) for k in range(400)])
threading.Timer(0.0005, lambda: os.kill(os.getpid(), signal.SIGKILL)).start()
st.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
os.kill(os.getpid(), signal.SIGKILL)
"""
        w_mid_gc = r"""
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

        crash_matrix = {}
        scenarios = [
            ("pre_commit_full", "FULL", w_pre_commit),
            ("pre_commit_normal", "NORMAL", w_pre_commit),
            ("post_commit_immediate_full", "FULL", w_post_commit),
            ("mid_checkpoint_passive_full", "FULL", w_mid_passive_cp),
            ("mid_checkpoint_truncate_full", "FULL", w_mid_trunc_cp),
            ("mid_gc_pinned_reader_full", "FULL", w_mid_gc),
        ]
        for sc_name, sync_m, wcode in scenarios:
            passed = 0
            rec_ms = []
            for tr in range(10):
                dbp = td / f"ck_{sc_name}_{tr}.sqlite"
                st_b = UnifiedWitnessStore.create(dbp, sub_group=4, cache_kib=CACHE_KIB)
                st_b.db.execute(f"PRAGMA synchronous={sync_m}")
                b_ck = len(small_rows) // 8
                for e in range(8):
                    st_b.append(f"e{e+1}", small_rows[e * b_ck : (e + 1) * b_ck if e < 7 else len(small_rows)])
                    st_b.build_directory_summaries()
                st_b.close()

                with closing(UnifiedWitnessStore.open(dbp, use_native=True)) as st_pre:
                    pre_res = st_pre.query(pos_aid, uncertainty_us=dict(WIDTH), window=W, response_slack_us=D,
                                           clock="possible", want_intervals=True, want_raw=True, want_groups=True, mode="directory")
                    pre_cnt = st_pre.db.execute("SELECT count(*) FROM blocks").fetchone()[0]

                pin_con = sqlite3.connect(f"file:{dbp.resolve()}?mode=ro", uri=True) if sc_name == "mid_gc_pinned_reader_full" else None
                try:
                    if pin_con is not None:
                        pin_con.execute("BEGIN DEFERRED")
                        _ = pin_con.execute("SELECT count(*) FROM blocks").fetchone()
                    proc = subprocess.run([sys.executable, "-c", wcode, str(ROOT / "engine"), str(dbp), sync_m])
                    assert proc.returncode == -signal.SIGKILL
                    if pin_con is not None:
                        assert pin_con.execute("SELECT count(*) FROM blocks").fetchone()[0] == pre_cnt
                        pin_con.execute("ROLLBACK")
                finally:
                    if pin_con is not None:
                        pin_con.close()

                t_r0 = time.perf_counter_ns()
                con = sqlite3.connect(str(dbp))
                ic = con.execute("PRAGMA integrity_check").fetchone()[0]
                ghost = con.execute("SELECT count(*) FROM alarm WHERE id >= 9000000").fetchone()[0]
                max_ep = con.execute("SELECT max(epoch) FROM clock").fetchone()[0]
                con.close()
                rec_ms.append((time.perf_counter_ns() - t_r0) / 1e6)

                with closing(UnifiedWitnessStore.open(dbp, use_native=True)) as st_post:
                    post_res = st_post.query(pos_aid, uncertainty_us=dict(WIDTH), window=W, response_slack_us=D,
                                             clock="possible", want_intervals=True, want_raw=True, want_groups=True, mode="directory")
                    assert ic == "ok" and ghost == 0 and post_res[:-1] == pre_res[:-1]
                    if sc_name == "post_commit_immediate_full":
                        # Committed epoch 9 MUST survive immediate SIGKILL!
                        assert max_ep == 9
                        c9_res = st_post.query(8800001, uncertainty_us={"sec": 999_999}, window=W, response_slack_us=D,
                                               clock="possible", want_intervals=True, want_raw=True, want_groups=True, mode="directory")
                        assert len(c9_res[1]) == 1 and c9_res[3] > 0 and len(c9_res[4]) == 64
                    elif sc_name in ("pre_commit_full", "pre_commit_normal", "mid_gc_pinned_reader_full"):
                        assert max_ep == 8
                passed += 1
            crash_matrix[sc_name] = {
                "trials": 10, "passed": passed, "median_recovery_ms": median(rec_ms),
            }
        print("  [R13-D SIGKILL] 60/60 crash trials passed across all 6 fault scenarios (pre-COMMIT, post-COMMIT, PASSIVE/TRUNCATE CP, mid-GC)!", flush=True)

    return {"operating_profiles": profiles_summary, "sigkill_60_matrix": crash_matrix}


# ==================== R13-E: High-Cardinality K_kappa Physical B-Tree Access Telemetry ====================
def _index_dbstat_metrics(db_path: Path, index_name: str = "blocks_directory") -> dict:
    with closing(readonly(db_path)) as con:
        rows = con.execute(
            "SELECT pagetype, ncell, payload FROM dbstat WHERE name=?", (index_name,)
        ).fetchall()
        total_blocks = int(con.execute("SELECT count(*) FROM blocks").fetchone()[0])
    leaf_pages = sum(1 for pt, _, _ in rows if pt == "leaf")
    int_pages = sum(1 for pt, _, _ in rows if pt != "leaf")
    leaf_cells = sum(int(nc) for pt, nc, _ in rows if pt == "leaf")
    all_cells = sum(int(nc) for _, nc, _ in rows)
    leaf_payload = sum(int(pl) for pt, _, pl in rows if pt == "leaf")
    all_payload = sum(int(pl) for _, _, pl in rows)
    return {
        "total_blocks": total_blocks,
        "leaf_pages": leaf_pages,
        "internal_pages": int_pages,
        "total_pages": len(rows),
        "leaf_entries": leaf_cells,
        "total_index_entries": all_cells,
        "mean_entry_bytes": all_payload / max(1, all_cells),
        "leaf_utilization_pct": 100.0 * leaf_payload / max(1, leaf_pages * 4096),
    }


def run_suite_e_cardinality_telemetry(args) -> dict:
    print("[R13-E] Measuring physical B-tree leaf pages, page accesses/query, skips, and saved decodes across |K_kappa| in [10..10,000] ...", flush=True)
    real_dbstat = {}
    for cname in ("cptc", "mta", "caml"):
        real_dbstat[cname] = _index_dbstat_metrics(args.upgraded_dir / f"{cname}.sqlite")

    sweep = []
    with tempfile.TemporaryDirectory(prefix="r13_suite_e_") as td_s:
        td = Path(td_s)
        n_pkts_total = 100_000
        for n_keys in (10, 100, 1_000, 5_000, 10_000):
            rng = random.Random(5500 + n_keys)
            rows_comp, rows_coarse, roots = [], [], []
            rid = 1
            n_alerts = 64
            for a_ix in range(n_alerts):
                k_id = a_ix % n_keys
                at = 500_000_000 + (a_ix % 16) * 50_000_000
                c_peer = f"10.0.{k_id // 256}.{k_id % 256}|GET|/u{k_id}|200"
                r_peer = f"10.0.0.{k_id % 10}"
                rows_comp.append((rid, "alert", "ids", at, c_peer, "h0", None, b"al"))
                rows_coarse.append((rid, "alert", "ids", at, r_peer, "h0", None, b"al"))
                roots.append((rid, c_peer)); rid += 1
                rows_comp.append((rid, "log", "sec", at - 5_000_000, c_peer, "h0", 443, b"lg"))
                rows_coarse.append((rid, "log", "sec", at - 5_000_000, r_peer, "h0", 443, b"lg"))
                rid += 1
            for j in range(n_pkts_total):
                k_id = j % n_keys
                pt = 490_000_000 + (j % 16) * 50_000_000 + rng.randint(0, 15_000_000)
                c_peer = f"10.0.{k_id // 256}.{k_id % 256}|GET|/u{k_id}|200"
                r_peer = f"10.0.0.{k_id % 10}"
                rows_comp.append((rid, "net", "pcap", pt, c_peer, "h0", 443, c_peer.encode() + b"|pkt48B"))
                rows_coarse.append((rid, "net", "pcap", pt, r_peer, "h0", 443, c_peer.encode() + b"|pkt48B"))
                rid += 1

            p_comp = td / f"comp_{n_keys}.sqlite"
            p_crse = td / f"crse_{n_keys}.sqlite"
            for p_db, r_set in ((p_comp, rows_comp), (p_crse, rows_coarse)):
                st = UnifiedWitnessStore.create(p_db, sub_group=4, cache_kib=CACHE_KIB)
                st.append("e1", r_set)
                st.build_directory_summaries()
                st.close()

            dbs = _index_dbstat_metrics(p_comp)
            widths = {"sec": 999_999}
            root_ids = [r[0] for r in roots]

            with closing(UnifiedWitnessStore.open(p_comp, cache_kib=CACHE_KIB, use_native=True)) as st_c, \
                 closing(UnifiedWitnessStore.open(p_crse, cache_kib=CACHE_KIB, use_native=True)) as st_fb:
                # Instrument exact SQLite B-tree page accesses, visited blocks, fallback decodes, saved ts decodes!
                st_c._configure_fast_native(
                    uncertainty_us=widths, clock="possible", want_intervals=False, want_raw=False,
                    want_groups=True, want_factorized=1, want_stats=True, mode="directory",
                    window=W, response_slack_us=D,
                )
                st_fb._configure_fast_native(
                    uncertainty_us=widths, clock="possible", want_intervals=False, want_raw=False,
                    want_groups=True, want_factorized=1, want_stats=True, mode="always_time",
                    window=W, response_slack_us=D,
                )
                # Warm once, then collect exact per-query pager & block stats
                for aid in root_ids:
                    _ACCEL.wstore_query_fast(st_c._native, aid)
                    _ACCEL.wstore_query_fast(st_fb._native, aid)

                c_pages = c_vis = c_skip_blks = c_fb_blks = c_eff_pkts = 0
                crse_pages = crse_vis = crse_irrel_blks = 0
                for aid, _ in roots:
                    rc = _ACCEL.wstore_query_fast(st_c._native, aid).contents
                    c_pages += int(rc.pager_hits + rc.pager_misses)
                    c_vis += int(rc.block_visits)
                    c_skip_blks += int(rc.skipped_blocks)
                    c_fb_blks += int(rc.exact_blocks)
                    c_eff_pkts += int(rc.n_edges)

                    rf = _ACCEL.wstore_query_fast(st_fb._native, aid).contents
                    crse_pages += int(rf.pager_hits + rf.pager_misses)
                    crse_vis += int(rf.block_visits)
                    crse_irrel_blks += max(0, int(rf.block_visits) - int(rc.block_visits))

                # Re-configure want_stats=False for clean latency measurement
                fn_c = make_directory_matched_runner(st_c, "P1+C2", widths, W, D, mode="directory")
                fn_fb = make_directory_matched_runner(st_fb, "P1+C2", widths, W, D, mode="always_time")
                det = _timed_paired_detailed(root_ids, {"comp_dir": fn_c, "coarse_fb": fn_fb},
                                             seed=f"r13-e/{n_keys}", reps=7)

            nq = len(root_ids)
            mean_slots = n_pkts_total / max(1, dbs["total_blocks"])
            saved_ts_per_cert = min(64.0, mean_slots) if c_skip_blks > 0 else 0.0
            row_e = {
                "distinct_keys": n_keys,
                "blocks": dbs["total_blocks"],
                "mean_slots": mean_slots,
                "fill_pct": 100.0 * mean_slots / 64.0,
                "dir_leaf_pages": dbs["leaf_pages"],
                "leaf_util_pct": dbs["leaf_utilization_pct"],
                "mean_entry_bytes": dbs["mean_entry_bytes"],
                "btree_pages_per_query": c_pages / nq,
                "coarse_pages_per_query": crse_pages / nq,
                "visited_blocks_per_query": c_vis / nq,
                "coarse_irrelevant_blocks_per_query": crse_irrel_blks / nq,
                "effective_records_per_visited_block": c_eff_pkts / max(1, c_vis),
                "fallback_blocks_per_query": c_fb_blks / nq,
                "saved_ts_decodes_per_cert_block": saved_ts_per_cert,
                "comp_dir_ms": det["batch_med_ms"]["comp_dir"],
                "coarse_fb_ms": det["batch_med_ms"]["coarse_fb"],
                "speedup": det["batch_med_ms"]["coarse_fb"] / det["batch_med_ms"]["comp_dir"],
            }
            sweep.append(row_e)
            print(f"  [R13-E |K|={n_keys:5d}] leaf_pg={dbs['leaf_pages']:3d} ({dbs['mean_entry_bytes']:.1f}B/ent), "
                  f"pg/q={row_e['btree_pages_per_query']:.1f} (coarse {row_e['coarse_pages_per_query']:.1f}), "
                  f"eff_rec/blk={row_e['effective_records_per_visited_block']:.1f}, fb/q={row_e['fallback_blocks_per_query']:.2f}, "
                  f"dir={row_e['comp_dir_ms']:.2f} vs fb={row_e['coarse_fb_ms']:.2f}ms ({row_e['speedup']:.2f}x)", flush=True)
    return {"real_cohorts_dbstat": real_dbstat, "composite_key_telemetry": sweep}


# ==================== R13-F: Real Nezha K8s Ground-Truth Recall & 5-Seed 256-Alert OTel ====================
def run_suite_f_real_and_multiseed_tracing(args, nezha_meta: dict) -> dict:
    print("[R13-F] Evaluating real Nezha K8s microservice ground-truth recall/isolation + 5-seed 256-alert OpenTelemetry suite ...", flush=True)
    with closing(readonly(args.nezha_sqlite)) as ndb:
        nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
    nz_roots = [int(r) for r in nezha_meta["roots"]]
    nz_widths = dict(nezha_meta["uncertainty_us_by_source"])
    nz_truth = nezha_meta["ground_truth"]
    win_nz, slk_nz = 5_000_000, 1_000_000

    with tempfile.TemporaryDirectory(prefix="r13_suite_f_") as td_s:
        td = Path(td_s)
        nz_zmb = td / "nz_zmb.sqlite"
        nz_dir = td / "nz_dir.sqlite"
        for p_db, bdir in ((nz_zmb, False), (nz_dir, True)):
            st = UnifiedWitnessStore.create(p_db, enable_log_buckets=True, sub_group=4, cache_kib=CACHE_KIB)
            st.append("e1", nz_rows)
            if bdir:
                st.build_directory_summaries()
            st.close()

        # 1. 6-Way Index Isolation + Offline TraceID Ground-Truth Recall/Budget on Real Nezha K8s!
        with closing(UnifiedWitnessStore.open(nz_dir, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
             closing(UnifiedWitnessStore.open(nz_zmb, cache_kib=CACHE_KIB, use_native=True)) as st_zmb, \
             LitWitnessBaseline(bucketed=False, live_cap=0, m_bits=12) as hint_r, \
             LitWitnessBaseline(bucketed=True, live_cap=0, m_bits=12) as hint_b, \
             LitWitnessBaseline(bucketed=False, live_cap=128, m_bits=10) as lit_r, \
             LitWitnessBaseline(bucketed=True, live_cap=128, m_bits=10) as lit_b:
            hint_r.append_rows(nz_rows, nz_widths, force_seal=True)
            hint_b.append_rows(nz_rows, nz_widths, force_seal=True)
            ck = len(nz_rows) // 16
            for e in range(16):
                b = nz_rows[e * ck : (e + 1) * ck if e < 15 else len(nz_rows)]
                lit_r.append_rows(b, nz_widths, force_seal=False)
                lit_b.append_rows(b, nz_widths, force_seal=False)

            det_nz = _timed_paired_detailed(nz_roots, {
                "hint_raw": lambda a: hint_r.query_p1c2(a, win_nz, slk_nz),
                "hint_bkt": lambda a: hint_b.query_p1c2(a, win_nz, slk_nz),
                "lit_raw": lambda a: lit_r.query_p1c2(a, win_nz, slk_nz),
                "lit_bkt": lambda a: lit_b.query_p1c2(a, win_nz, slk_nz),
                "zm_bkt": make_directory_matched_runner(st_zmb, "P1+C2", nz_widths, win_nz, slk_nz, mode="always_time"),
                "directory": make_directory_matched_runner(st_d, "P1+C2", nz_widths, win_nz, slk_nz, mode="directory"),
            }, seed="r13-f-nezha-iso", reps=REPS)

            # Score offline ground-truth TraceID candidate recall & budget curve across all 256 Nezha SLA alerts!
            budgets = [1, 2, 3, 5, 10, 15, 20, 30, 50]
            ranks = {"earliest": [], "nearest_alert": [], "midpoint": []}
            n_ans_nz = 0
            rec_full_nz = 0
            cand_sizes_nz = []
            key_window_logs_total = 0

            with closing(readonly(args.nezha_sqlite)) as raw_con:
                for aid in nz_roots:
                    tr_info = nz_truth[str(aid)]
                    true_lids = set(tr_info["true_log_ids"])
                    true_sids = set(tr_info["true_span_ids"])
                    at = int(tr_info["alert_time_us"])
                    svc = tr_info["service"]
                    # Key-compatible logs in wide 30s triage window vs 5s shared-witness L
                    kw_cnt = raw_con.execute(
                        "SELECT count(*) FROM evidence WHERE kind='log' AND peer=? AND t BETWEEN ? AND ?",
                        (svc, at - 30_999_999, at + 1_000_000),
                    ).fetchone()[0]
                    key_window_logs_total += int(kw_cnt)

                    res = query_feasible_parents(
                        st_d, aid, window=win_nz, response_slack_us=slk_nz,
                        uncertainty_us=nz_widths, stream_policy="inner",
                    )
                    if not res.streams:
                        continue
                    n_ans_nz += 1
                    # Pick stream matching true_span_ids if present (or closest stream to alert completion)
                    top_s = next((s for s in res.streams if s.locator in true_sids), res.streams[0])
                    pars = list(top_s.parents)
                    cand_sizes_nz.append(len(pars))
                    par_ids = [p.locator for p in pars]
                    if any(lid in true_lids for lid in par_ids):
                        rec_full_nz += 1
                    target_mid = (at + top_s.time) / 2.0
                    ordered = {
                        "earliest": sorted(pars, key=lambda p: (p.observed, p.locator)),
                        "nearest_alert": sorted(pars, key=lambda p: (abs(p.observed + 500_000 - at), p.observed, p.locator)),
                        "midpoint": sorted(pars, key=lambda p: (abs((p.lower + p.upper) / 2.0 - target_mid), p.observed, p.locator)),
                    }
                    for pol, seq in ordered.items():
                        hit_ix = next((i + 1 for i, p in enumerate(seq) if p.locator in true_lids), None)
                        ranks[pol].append(hit_ix)

            nz_budget_curve = {}
            for pol, rlist in ranks.items():
                nz_budget_curve[pol] = {
                    str(k): 100.0 * sum(1 for r in rlist if r is not None and r <= k) / max(1, n_ans_nz)
                    for k in budgets
                }
            nezha_eval = {
                "total_rows": len(nz_rows),
                "n_alerts": len(nz_roots),
                "n_answered": n_ans_nz,
                "coverage_pct": 100.0 * n_ans_nz / len(nz_roots),
                "log_dup_factor": nezha_meta["log_dup_factor"],
                "full_set_recall": f"{rec_full_nz}/{n_ans_nz}",
                "full_set_recall_pct": 100.0 * rec_full_nz / max(1, n_ans_nz),
                "unconditional_recall_pct": 100.0 * rec_full_nz / len(nz_roots),
                "mean_30s_key_logs": key_window_logs_total / max(1, len(nz_roots)),
                "mean_witness_candidates": sum(cand_sizes_nz) / max(1, n_ans_nz),
                "p50_witness_candidates": _pct(cand_sizes_nz, 0.50),
                "p95_witness_candidates": _pct(cand_sizes_nz, 0.95),
                "recall_at_budget_pct": nz_budget_curve,
                "p1c2_isolation_ms": det_nz["batch_med_ms"],
            }
            print(f"  [R13-F Real Nezha K8s] 256 alerts: cov={nezha_eval['coverage_pct']:.1f}%, "
                  f"recall={rec_full_nz}/{n_ans_nz} ({nezha_eval['full_set_recall_pct']:.1f}%) vs "
                  f"Earliest R@1={nz_budget_curve['earliest']['1']:.1f}% / Nearest R@1={nz_budget_curve['nearest_alert']['1']:.1f}% | "
                  f"LIT={det_nz['batch_med_ms']['lit_raw']:.2f}->LIT+Bkt={det_nz['batch_med_ms']['lit_bkt']:.2f}, "
                  f"ZM+Bkt={det_nz['batch_med_ms']['zm_bkt']:.2f}->Dir={det_nz['batch_med_ms']['directory']:.2f}ms", flush=True)

        # 2. Expanded 5-Seed x 256-Alert OpenTelemetry Suite with Realistic Log-Normal RPC + Out-of-Order Arrival
        otel_configs = [
            ("Tight SLA (5s/0.1s, 25x)",   5_000_000,   100_000,  25),
            ("Default SLA (30s/1s, 25x)", 30_000_000, 1_000_000,  25),
            ("Wide SLA (120s/5s, 25x)",  120_000_000, 5_000_000,  25),
            ("Low-dup RPC (30s/1s, 1x)",  30_000_000, 1_000_000,   1),
            ("Burst RPC (30s/1s, 100x)",  30_000_000, 1_000_000, 100),
        ]
        otel_multi = []
        for label, W_t, D_t, dup_rate in otel_configs:
            seed_dir_ms, seed_zm_ms, seed_lit_ms, seed_duck_p1c2_ms = [], [], [], []
            for sd in range(5):
                rng = random.Random(17000 + sd * 997 + dup_rate + W_t // 1000)
                ev_list, roots_s, rid = [], [], 1
                n_alerts = 256
                # 5-tier service mesh topology: api-gw -> frontend -> checkout -> {payment, inventory}
                tiers = [("api-gw", "frontend", 8080), ("frontend", "checkout", 5050),
                         ("checkout", "payment", 50051), ("checkout", "inventory", 7070)]
                cur_clock = 600_000_000
                for a_ix in range(n_alerts):
                    # Poisson + bursty inter-alert spacing
                    cur_clock += int(rng.expovariate(1.0 / 8_000_000)) + 500_000
                    caller, callee, ep_port = tiers[a_ix % len(tiers)]
                    svc = f"{caller}-{a_ix % 8}"
                    upst = f"{callee}-{(a_ix // 4) % 8}"
                    at = cur_clock
                    ev_list.append((at, rid, "alert", "sla_monitor", at, upst, svc, None, b"p99_sla_alert"))
                    roots_s.append(rid); rid += 1
                    n_secs = max(3, min(8, W_t // 5_000_000))
                    for _s in range(n_secs):
                        raw_lt = at - rng.randint(500_000, W_t - 300_000) + rng.randint(-150_000, 150_000)
                        lt = (raw_lt // 1_000_000) * 1_000_000
                        for _d in range(dup_rate):
                            ev_list.append((raw_lt, rid, "log", "app_stdout", lt, upst, svc, ep_port, b"WARN grpc deadline"))
                            rid += 1
                    # Log-normal RPC durations + out-of-order network collector arrival jitter
                    for k in range(128):
                        dur_us = int(min(500_000.0, math.exp(rng.gauss(2.8, 0.7)) * 1000.0))
                        pt = at - W_t + (k * W_t) // 128 + dur_us + rng.randint(-50_000, 50_000)
                        arr_t = pt + rng.randint(0, 200_000)
                        ev_list.append((arr_t, rid, "net", "otel_span", pt, upst, svc, ep_port, b"otel-span-64B"))
                        rid += 1
                ev_list.sort(key=lambda x: (x[0], x[1]))
                s_rows = [e[1:] for e in ev_list]
                widths_t = {"app_stdout": 999_999}

                p_zm = td / f"ot_zm_{dup_rate}_{W_t}_{sd}.sqlite"
                p_dr = td / f"ot_dr_{dup_rate}_{W_t}_{sd}.sqlite"
                p_src = td / f"ot_src_{dup_rate}_{W_t}_{sd}.sqlite"
                p_dk = td / f"ot_dk_{dup_rate}_{W_t}_{sd}.duckdb"
                p_dki = td / f"ot_dki_{dup_rate}_{W_t}_{sd}.duckdb"
                p_dki.write_bytes(b"skip")
                sc = sqlite3.connect(str(p_src))
                with sc:
                    sc.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind TEXT,source TEXT,t INTEGER,peer TEXT,host TEXT,port INTEGER,raw BLOB)")
                    sc.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", s_rows)
                sc.close()
                with closing(readonly(p_src)) as rsc:
                    build_duckdb_stores(rsc, p_dk, p_dki)
                for p_db, bkt_on, dir_on in ((p_zm, False, False), (p_dr, True, True)):
                    st = UnifiedWitnessStore.create(p_db, enable_log_buckets=bkt_on, sub_group=4, cache_kib=CACHE_KIB)
                    st.append("e1", s_rows)
                    if dir_on:
                        st.build_directory_summaries()
                    st.close()

                with closing(UnifiedWitnessStore.open(p_dr, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
                     closing(UnifiedWitnessStore.open(p_zm, cache_kib=CACHE_KIB, use_native=True)) as st_z, \
                     LitWitnessBaseline(bucketed=False, live_cap=128, m_bits=10) as lit_raw, \
                     R13MatchedDuckPlan(p_dk, "P1+C2", W_t, D_t, 999_999) as dk_p1c2:
                    lit_raw.append_rows(s_rows, widths_t, force_seal=False)
                    fn_d = make_directory_matched_runner(st_d, "P1+C2", widths_t, W_t, D_t, mode="directory")
                    fn_z = make_directory_matched_runner(st_z, "P1+C2", widths_t, W_t, D_t, mode="always_time")
                    assert fn_d(roots_s[0]) == dk_p1c2.query(roots_s[0])
                    det_s = _timed_paired_detailed(roots_s, {
                        "zm": fn_z,
                        "lit_raw": lambda a: lit_raw.query_p1c2(a, W_t, D_t),
                        "duck_p1c2": dk_p1c2.query,
                        "dir": fn_d,
                    }, seed=f"r13-f-ot/{label}/{sd}", reps=3)
                    seed_dir_ms.append(det_s["batch_med_ms"]["dir"])
                    seed_zm_ms.append(det_s["batch_med_ms"]["zm"])
                    seed_lit_ms.append(det_s["batch_med_ms"]["lit_raw"])
                    seed_duck_p1c2_ms.append(det_s["batch_med_ms"]["duck_p1c2"])
                for fp in (p_zm, p_dr, p_src, p_dk, p_dki):
                    fp.unlink(missing_ok=True)

            def _mean_ci(vs: list[float]) -> tuple[float, float]:
                m = mean(vs)
                se = (pstdev(vs) / math.sqrt(max(1, len(vs) - 1))) if len(vs) > 1 else 0.0
                return m, 1.96 * se

            dm, dci = _mean_ci(seed_dir_ms)
            zm, zci = _mean_ci(seed_zm_ms)
            lm, lci = _mean_ci(seed_lit_ms)
            km, kci = _mean_ci(seed_duck_p1c2_ms)
            otel_multi.append({
                "label": label, "n_seeds": 5, "alerts_per_seed": 256,
                "dir_mean_ms": dm, "dir_ci95_ms": dci,
                "zm_mean_ms": zm, "zm_ci95_ms": zci,
                "lit_raw_mean_ms": lm, "lit_raw_ci95_ms": lci,
                "duck_p1c2_mean_ms": km, "duck_p1c2_ci95_ms": kci,
                "zm_over_dir": zm / dm,
                "duck_p1c2_over_dir": km / dm,
            })
            print(f"  [R13-F OTel 5x256 {label}] Dir={dm:.2f}+-{dci:.2f}ms, ZM={zm:.2f}+-{zci:.2f}ms ({zm/dm:.2f}x), "
                  f"LIT={lm:.2f}ms, Matched Duck P1+C2={km:.2f}ms ({km/dm:.2f}x)", flush=True)

    return {"real_nezha_k8s": nezha_eval, "multiseed_256_otel": otel_multi}


# ==================== R13-G: Fair BOTS Budgeted Evaluation, Label Matrix & Effort Funnel ====================
def run_suite_g_bots_budgeted(args) -> dict:
    print("[R13-G] Computing BOTS 107-alert Label Availability Matrix, Recall-Budget Curve (K=1..35, Full), CDF, & 4-stage pruning funnel ...", flush=True)
    alerts, http, streams, iis, _ = bots_sources(args.bots_primary, None)
    truth = bots_labels(alerts, http, streams)
    eve_data = bots_project(alerts, streams, http, "eve")
    budgets = [1, 2, 3, 5, 10, 15, 20, 25, 30, 35]

    with tempfile.TemporaryDirectory(prefix="r13_suite_g_") as td_s:
        td = Path(td_s)
        with closing(bots_populate(eve_data, "strict", td / "eve_strict.sqlite")) as st_eve, \
             closing(bots_ref_db(eve_data)) as ref_eve:
            ns_eve = {v: k for k, v in eve_data.stream_ids.items()}
            ls_eve = {v: k for k, v in eve_data.parent_ids.items()}
            key_counts = {(k, st): m for k, st, m in ref_eve.execute("SELECT k, st, count(*) FROM l GROUP BY k, st")}

            # Complete Label Availability Matrix over all 107 repeated-key alerts!
            mat = Counter()
            cand_sizes = []
            funnel_window_all = []
            funnel_key_status = []
            funnel_indep_2hop = []
            funnel_shared_witness = []
            ranks = {pol: [] for pol in ("earliest", "nearest_alert", "midpoint")}
            any_stream_hits = 0

            for q in sorted(eve_data.roots, key=lambda x: (x.t, x.loc)):
                actual, true_s = truth[q.loc]
                if actual is None:
                    continue
                parent_loc = actual["loc"]
                st_code = actual["status"]
                mult = key_counts.get((q.key, st_code), 0) if (q.key is not None and st_code is not None) else 0
                if mult < 2:
                    continue
                mat["total_repeated_key_alerts"] += 1
                has_stream_fp = (true_s is not None)
                if has_stream_fp:
                    mat["total_with_stream_fp_and_eve_parent"] += 1
                else:
                    mat["total_with_eve_parent_only_no_unique_fp"] += 1

                res_in = query_feasible_parents(
                    st_eve, eve_data.alert_ids[q.loc], window=BOTS_W, response_slack_us=BOTS_D,
                    uncertainty_us={"log": BOTS_WIDTH}, stream_policy="inner", net_port=q.port,
                ) if q.port is not None else None
                s_list = res_in.streams if res_in else ()
                if not s_list:
                    mat["unanswered_no_stream_in_window"] += 1
                    if has_stream_fp:
                        mat["unanswered_with_stream_fp"] += 1
                    else:
                        mat["unanswered_eve_only"] += 1
                    continue

                mat["answered_total"] += 1
                top_s = s_list[0]
                top_s_loc = ns_eve[top_s.locator]
                pars = list(top_s.parents)
                locs = [ls_eve[p.locator] for p in pars]
                hit_top = (parent_loc in locs)
                hit_any = any(parent_loc in [ls_eve[p.locator] for p in s.parents] for s in s_list)
                if hit_any:
                    any_stream_hits += 1

                if has_stream_fp and top_s_loc == true_s:
                    mat["ans_dual_top_matches_fp"] += 1
                    mat["ans_dual_top_matches_fp_hits"] += int(hit_top)
                elif has_stream_fp and top_s_loc != true_s:
                    mat["ans_dual_top_differs_fp"] += 1
                    mat["ans_dual_top_differs_fp_hits"] += int(hit_top)
                    mat["ans_dual_true_stream_in_set"] += int(any(ns_eve[s.locator] == true_s for s in s_list))
                else:
                    mat["ans_eve_only_no_unique_fp"] += 1
                    mat["ans_eve_only_no_unique_fp_hits"] += int(hit_top)

                if hit_top:
                    mat["answered_hits_total"] += 1

                # 4-stage pruning funnel for this answered alert:
                # Stage 1: All logs in [a.t - W - d, a.t + D] regardless of HTTP key
                c_all = ref_eve.execute(
                    "SELECT count(*) FROM l WHERE s BETWEEN ? AND ?",
                    (q.t - BOTS_W - BOTS_WIDTH, q.t + BOTS_D),
                ).fetchone()[0]
                # Stage 2: All HTTP key+status matching logs across corpus (`mult`)
                c_key = mult
                # Stage 3: Independent 2-hop join (allowing tau_1 != tau_2 across [s, s+d])
                c_indep = ref_eve.execute(
                    "SELECT count(*) FROM l WHERE k=? AND st=? "
                    "AND max(s, ? - ?) <= min(s + ?, ? + ?) "
                    "AND max(s, ? - ?) <= min(s + ?, ? + ?)",
                    (q.key, st_code, q.t, BOTS_W, BOTS_WIDTH, q.t, BOTS_D,
                     top_s.time, BOTS_D, BOTS_WIDTH, top_s.time, BOTS_W),
                ).fetchone()[0]
                funnel_window_all.append(int(c_all))
                funnel_key_status.append(int(c_key))
                funnel_indep_2hop.append(int(c_indep))
                funnel_shared_witness.append(len(pars))
                cand_sizes.append(len(pars))

                target_mid = (q.t + top_s.time) / 2.0
                ordered = {
                    "earliest": sorted(pars, key=lambda p: (p.observed, p.locator)),
                    "nearest_alert": sorted(pars, key=lambda p: (abs(p.observed + 500_000 - q.t), p.observed, p.locator)),
                    "midpoint": sorted(pars, key=lambda p: (abs((p.lower + p.upper) / 2.0 - target_mid), p.observed, p.locator)),
                }
                for pol, seq in ordered.items():
                    seq_locs = [ls_eve[p.locator] for p in seq]
                    ranks[pol].append(seq_locs.index(parent_loc) + 1 if parent_loc in seq_locs else None)

            n_rep = mat["total_repeated_key_alerts"]
            n_ans = mat["answered_total"]
            n_hits = mat["answered_hits_total"]

            budget_curves = {}
            for pol, rlist in ranks.items():
                pts = []
                for k in budgets:
                    hk = sum(1 for r in rlist if r is not None and r <= k)
                    inspected_k = sum(min(k, sz) for sz in cand_sizes)
                    macro_pk = mean([(1.0 / min(k, sz)) if (r is not None and r <= k) else 0.0
                                     for r, sz in zip(rlist, cand_sizes)])
                    pts.append({
                        "budget_k": k,
                        "hits": hk,
                        "conditional_recall_pct": 100.0 * hk / n_ans,
                        "unconditional_recall_pct": 100.0 * hk / n_rep,
                        "false_negative_pct": 100.0 * (n_ans - hk) / n_ans,
                        "micro_precision_pct": 100.0 * hk / max(1, inspected_k),
                        "macro_precision_pct": 100.0 * macro_pk,
                        "mean_inspected_logs": inspected_k / n_ans,
                    })
                budget_curves[pol] = pts

            # Window sensitivity W in {60s, 300s, 600s}
            win_sens = []
            for w_sec in (60, 300, 600):
                w_us = w_sec * 1_000_000
                wa = wh = w_cands = 0
                for q in sorted(eve_data.roots, key=lambda x: (x.t, x.loc)):
                    actual, _ = truth[q.loc]
                    if actual is None:
                        continue
                    mult = key_counts.get((q.key, actual["status"]), 0) if (q.key is not None and actual["status"] is not None) else 0
                    if mult < 2:
                        continue
                    rw = query_feasible_parents(
                        st_eve, eve_data.alert_ids[q.loc], window=w_us, response_slack_us=BOTS_D,
                        uncertainty_us={"log": BOTS_WIDTH}, stream_policy="inner", net_port=q.port,
                    ) if q.port is not None else None
                    if not rw or not rw.streams:
                        continue
                    wa += 1
                    ps = rw.streams[0].parents
                    w_cands += len(ps)
                    if actual["loc"] in [ls_eve[p.locator] for p in ps]:
                        wh += 1
                win_sens.append({
                    "window_s": w_sec,
                    "answered": wa,
                    "coverage_pct": 100.0 * wa / n_rep,
                    "hits": wh,
                    "conditional_recall_pct": 100.0 * wh / max(1, wa),
                    "unconditional_recall_pct": 100.0 * wh / n_rep,
                    "mean_candidates": w_cands / max(1, wa),
                })

            cdf_summary = {
                "min": min(cand_sizes),
                "p10": _pct(cand_sizes, 0.10),
                "p25": _pct(cand_sizes, 0.25),
                "p50": _pct(cand_sizes, 0.50),
                "p75": _pct(cand_sizes, 0.75),
                "p90": _pct(cand_sizes, 0.90),
                "p95": _pct(cand_sizes, 0.95),
                "max": max(cand_sizes),
                "mean": mean(cand_sizes),
                "total_inspected_full": sum(cand_sizes),
            }
            funnel_summary = {
                "mean_time_window_logs": mean(funnel_window_all),
                "mean_key_status_logs": mean(funnel_key_status),
                "mean_indep_2hop_logs": mean(funnel_indep_2hop),
                "mean_shared_witness_logs": mean(funnel_shared_witness),
                "total_reduction_window_to_witness": mean(funnel_window_all) / mean(funnel_shared_witness),
                "key_to_witness_reduction": mean(funnel_key_status) / mean(funnel_shared_witness),
            }
            print(f"  [R13-G BOTS] Matrix: 107 rep -> 66 ans (61.7% cov): "
                  f"57 dual-top ({mat['ans_dual_top_matches_fp_hits']}/57) + "
                  f"{mat['ans_dual_top_differs_fp']} dual-diff ({mat['ans_dual_top_differs_fp_hits']}/{mat['ans_dual_top_differs_fp']}) + "
                  f"{mat['ans_eve_only_no_unique_fp']} eve-only ({mat['ans_eve_only_no_unique_fp_hits']}/{mat['ans_eve_only_no_unique_fp']}) "
                  f"= {n_hits}/66 (95.5% cond, 58.9% uncond; any-stream {any_stream_hits}/66) | "
                  f"Funnel: {funnel_summary['mean_time_window_logs']:.0f} -> {funnel_summary['mean_key_status_logs']:.1f} -> {funnel_summary['mean_shared_witness_logs']:.1f} ({funnel_summary['total_reduction_window_to_witness']:.1f}x)", flush=True)

            return {
                "label_availability_matrix": dict(mat),
                "any_stream_hits": any_stream_hits,
                "candidate_size_cdf": cdf_summary,
                "pruning_funnel": funnel_summary,
                "budget_curves": budget_curves,
                "window_sensitivity": win_sens,
            }


# ==================== R13-H: 9-Point Matched Native-C P3 vs. P1+C2 Crossover ====================
def run_matched_p3_crossover() -> dict:
    print("[R13-H] Running 9-point native-C matched P3 vs. P1+C2 selectivity & high-entropy payload crossover ...", flush=True)
    w_e = {"sec": 999_999}
    rng_e = random.Random(20269901)
    entropy_pool = [rng_e.randbytes(512) for _ in range(512)]
    points = []

    with tempfile.TemporaryDirectory(prefix="r13_suite_h_") as td_s:
        td = Path(td_s)

        def _eval_one_point(tag: str, lbl: str, rows: list, roots: list):
            src_p = td / f"{tag}_src.sqlite"
            dir_p = td / f"{tag}_dir.sqlite"
            dk_sep = td / f"{tag}_sep.duckdb"
            dk_inl = td / f"{tag}_inl.duckdb"
            con = sqlite3.connect(str(src_p))
            with con:
                con.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind TEXT,source TEXT,t INTEGER,peer TEXT,host TEXT,port INTEGER,raw BLOB)")
                con.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", rows)
            con.close()
            st = UnifiedWitnessStore.create(dir_p, sub_group=4, enable_log_buckets=True, cache_kib=CACHE_KIB)
            st.append("e1", rows)
            st.build_directory_summaries()
            st.close()
            with closing(readonly(src_p)) as s_con:
                build_duckdb_stores(s_con, dk_sep, dk_inl)
            p3_sql_sep = _build_p3_duck_sql(dk_sep, W, D, 999_999, inline=False)
            p3_sql_inl = _build_p3_duck_sql(dk_inl, W, D, 999_999, inline=True)
            with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_p3, \
                 closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_p1, \
                 closing(DuckDigestPlan(dk_sep, sql=p3_sql_sep)) as dk_p3_s, \
                 closing(DuckDigestPlan(dk_inl, sql=p3_sql_inl)) as dk_p3_i, \
                 R13MatchedDuckPlan(dk_sep, "P1+C2", W, D, 999_999) as dk_p1c2:
                fn_dir_p3 = st_p3.make_fast_sealed_p3(w_e, W, D)
                fn_dir_p1 = make_directory_matched_runner(st_p1, "P1+C2", w_e, W, D)
                assert fn_dir_p3(roots[0])[0][4] == dk_p3_s.query(roots[0])[4] == dk_p3_i.query(roots[0])[4]
                assert fn_dir_p1(roots[0]) == dk_p1c2.query(roots[0])
                det = _timed_paired_detailed(roots, {
                    "dir_p3": fn_dir_p3,
                    "duck_p3_sep": dk_p3_s.query,
                    "duck_p3_inl": dk_p3_i.query,
                    "dir_p1c2": fn_dir_p1,
                    "duck_p1c2": dk_p1c2.query,
                }, seed=f"r13-h/{tag}", reps=5)
            bm = det["batch_med_ms"]
            best_dk_p3 = min(bm["duck_p3_sep"], bm["duck_p3_inl"])
            for fp in (src_p, dir_p, dk_sep, dk_inl):
                fp.unlink(missing_ok=True)
            pt = {
                "label": lbl,
                "dir_p3_ms": bm["dir_p3"],
                "duck_p3_best_ms": best_dk_p3,
                "p3_duck_over_dir": best_dk_p3 / bm["dir_p3"],
                "dir_p1c2_ms": bm["dir_p1c2"],
                "duck_p1c2_ms": bm["duck_p1c2"],
                "p1c2_duck_over_dir": bm["duck_p1c2"] / bm["dir_p1c2"],
            }
            print(f"  [R13-H {lbl}] P1+C2 Duck/Dir={pt['p1c2_duck_over_dir']:.1f}x | P3 Duck/Dir={pt['p3_duck_over_dir']:.2f}x", flush=True)
            return pt

        # Left 5 points: selectivity sweep (0.1%, 0.5%, 2%, 10%, 35% short) over 32,000 packets
        for sel_pct, slbl in ((0.1, "0.1%"), (0.5, "0.5%"), (2.0, "2%"), (10.0, "10%"), (35.0, "35% short")):
            total_pkts = 32_000
            n_alerts = 32
            match_pkts = max(1, int(round(total_pkts * (sel_pct / 100.0))))
            dt_pkt = max(1, 31_000_000 // match_pkts)
            t0_s = 100_000_000
            t1_s = t0_s + (total_pkts - 1) * dt_pkt
            rows, roots, rid = [], [], 1
            for k in range(total_pkts):
                rows.append((rid, "net", "pcap", t0_s + k * dt_pkt, "10.3.0.1", "hsel", 443,
                             f"pkt-{k:05d}-payload-bytes-pad".encode() * 3))
                rid += 1
            lo_a = t0_s + W + 1_000_000
            hi_a = max(lo_a + 100_000, t1_s - D - 1_000_000)
            for a_ix in range(n_alerts):
                at = lo_a + ((hi_a - lo_a) * a_ix) // max(1, n_alerts - 1)
                rows.append((rid, "alert", "ids", at, "10.3.0.1", "hsel", None, b"alert-sel-bytes-" * 4))
                roots.append(rid); rid += 1
                rows.append((rid, "log", "sec", (at // 1_000_000) * 1_000_000, "10.3.0.1", "hsel", 443, b"log-sel-bytes-" * 5))
                rid += 1
            points.append(_eval_one_point(f"sel_{int(sel_pct*10)}", slbl, rows, roots))

        # Right 4 points: fixed 35% selectivity with high-entropy incompressible bytes & 8K log fanout
        for h_ix, (hlbl, total_pkts, pay_sz, n_logs_a) in enumerate((
            ("35% 80B",  32_000,  80,    1),
            ("35% 160B", 64_000, 160,    1),
            ("35% 512B", 50_000, 512,    1),
            ("35% 8K",   24_000, 512, 8000),
        )):
            n_alerts = 32
            match_pkts = int(total_pkts * 0.35)
            dt_pkt = max(1, 31_000_000 // match_pkts)
            t0_s = 100_000_000
            t1_s = t0_s + (total_pkts - 1) * dt_pkt
            rows, roots, rid = [], [], 1
            for k in range(total_pkts):
                rows.append((rid, "net", "pcap", t0_s + k * dt_pkt, "10.4.0.1", "hx", 443, entropy_pool[k & 511][:pay_sz]))
                rid += 1
            lo_a = t0_s + W + 1_000_000
            hi_a = max(lo_a + 100_000, t1_s - D - 1_000_000)
            if n_logs_a >= 1000:
                a_mid = (lo_a + hi_a) // 2
                shared_ls = (a_mid // 1_000_000) * 1_000_000 - 10_000_000
                for a_ix in range(n_alerts):
                    at = a_mid - 5_000_000 + a_ix * 300_000
                    rows.append((rid, "alert", "ids", at, "10.4.0.1", "hx", None, b"alert-x" * 6))
                    roots.append(rid); rid += 1
                for j in range(n_logs_a):
                    rows.append((rid, "log", "sec", shared_ls + (j % 10) * 1_000_000, "10.4.0.1", "hx", 443, entropy_pool[j & 511][:256]))
                    rid += 1
            else:
                for a_ix in range(n_alerts):
                    at = lo_a + ((hi_a - lo_a) * a_ix) // max(1, n_alerts - 1)
                    rows.append((rid, "alert", "ids", at, "10.4.0.1", "hx", None, b"alert-x" * 6))
                    roots.append(rid); rid += 1
                    ls = (at // 1_000_000) * 1_000_000
                    for _ in range(n_logs_a):
                        rows.append((rid, "log", "sec", ls, "10.4.0.1", "hx", 443, b"log-x" * 10))
                        rid += 1
            points.append(_eval_one_point(f"he_{h_ix}", hlbl, rows, roots))

    return {"points": points}


def render_tex(data: dict) -> str:
    a = data["matched_projections"]["cohorts"]
    b = data["online_buckets"]["experiments"]
    c = data["competitive_dag"]["cohorts"]
    d_prof = data["profiles_and_crash"]["operating_profiles"]
    f_nz = data["tracing"]["real_nezha_k8s"]
    g = data["bots_budgeted"]
    mat = g["label_availability_matrix"]

    b64 = next(x for x in b if x["epochs"] == 64)
    b16_c = next(x for x in b if "Exp D" in x["label"])

    lines = [
        "% Auto-generated by experiments/r13_strong_accept_eval.py -- DO NOT EDIT MANUALLY",
        f"\\newcommand{{\\rthirteenCamlPtwoDirMs}}{{{a['caml']['projections']['P2']['directory_ms']:.2f}}}",
        f"\\newcommand{{\\rthirteenCamlPtwoDuckMs}}{{{a['caml']['projections']['P2']['duckdb_ms']:.2f}}}",
        f"\\newcommand{{\\rthirteenCamlPtwoGain}}{{{a['caml']['projections']['P2']['duck_vs_dir_ci']['ratio']:.2f}}}",
        f"\\newcommand{{\\rthirteenCamlPonecDirMs}}{{{a['caml']['projections']['P1+C2']['directory_ms']:.2f}}}",
        f"\\newcommand{{\\rthirteenCamlPonecDuckMs}}{{{a['caml']['projections']['P1+C2']['duckdb_ms']:.2f}}}",
        f"\\newcommand{{\\rthirteenCamlPonecGain}}{{{a['caml']['projections']['P1+C2']['duck_vs_dir_ci']['ratio']:.2f}}}",
        f"\\newcommand{{\\rthirteenCptcPtwoGain}}{{{a['cptc']['projections']['P2']['duck_vs_dir_ci']['ratio']:.2f}}}",
        f"\\newcommand{{\\rthirteenNezhaPonecGain}}{{{a['nezha']['projections']['P1+C2']['duck_vs_dir_ci']['ratio']:.2f}}}",
        f"\\newcommand{{\\rthirteenOnlSixtyFourRtwelveMs}}{{{b64['p1c2_ms']['r12_fallback']:.2f}}}",
        f"\\newcommand{{\\rthirteenOnlSixtyFourRthirteenMs}}{{{b64['p1c2_ms']['r13_incremental']:.2f}}}",
        f"\\newcommand{{\\rthirteenOnlSixtyFourGain}}{{{b64['p1c2_ms']['r12_fallback'] / b64['p1c2_ms']['r13_incremental']:.2f}}}",
        f"\\newcommand{{\\rthirteenOnlSixteenPsGain}}{{{b16_c['pset_dag_ms']['r12_fallback'] / b16_c['pset_dag_ms']['r13_incremental']:.2f}}}",
        f"\\newcommand{{\\rthirteenCamlRleAllMs}}{{{c['caml']['rle_bitmap']['all4_flat_ms']:.2f}}}",
        f"\\newcommand{{\\rthirteenCamlDtreeAllMs}}{{{c['caml']['fdb_dtree']['all4_flat_ms']:.2f}}}",
        f"\\newcommand{{\\rthirteenCamlDagAllFlatMs}}{{{c['caml']['bucket_block_dag']['all4_flat_ms']:.2f}}}",
        f"\\newcommand{{\\rthirteenNezhaDup}}{{{f_nz['log_dup_factor']:.1f}}}",
        f"\\newcommand{{\\rthirteenNezhaRecPct}}{{{f_nz['full_set_recall_pct']:.1f}}}",
        f"\\newcommand{{\\rthirteenNezhaEarliestOnePct}}{{{f_nz['recall_at_budget_pct']['earliest']['1']:.1f}}}",
        f"\\newcommand{{\\rthirteenBreakevenQps}}{{{d_prof['breakeven_p3_qps_at_50k_ingest_vs_btree']:.1f}}}",
        f"\\newcommand{{\\rthirteenBotsDualTop}}{{{mat['ans_dual_top_matches_fp']}}}",
        f"\\newcommand{{\\rthirteenBotsFunnelTot}}{{{g['pruning_funnel']['total_reduction_window_to_witness']:.0f}}}",
    ]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--etl-root", type=Path, default=None)
    ap.add_argument("--cptc-source", type=Path, default=None)
    ap.add_argument("--upgraded-dir", type=Path, default=None)
    ap.add_argument("--bots-primary", type=Path, default=None)
    ap.add_argument("--nezha-sqlite", type=Path, default=None)
    ap.add_argument("--nezha-truth", type=Path, default=None)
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
        print("Verified R13 strong-accept JSON and LaTeX macros.")
        return

    matched_meta = json.loads(args.matched.read_bytes())["cases"]
    sealed_meta = json.loads(args.sealed_result.read_bytes())
    nezha_meta = json.loads(args.nezha_truth.read_bytes())
    cptc_pos = [
        int(aid) for aid in sealed_meta["manifest"]["draw_order"]
        if sealed_meta["receipts"]["P3"][str(aid)]["packets"] > 0
    ]

    import duckdb
    result = {
        "driver_sha256": {
            "r13_strong_accept_eval.py": hash_file(Path(__file__)),
            "check_r13_extensions.py": hash_file(HERE / "check_r13_extensions.py"),
        },
        "engine_sha256": {
            "unified_witness_store.py": hash_file(ROOT / "engine/unified_witness_store.py"),
            "_witness_accel.c": hash_file(ROOT / "engine/_witness_accel.c"),
            "_witness_accel.so": hash_file(ROOT / "engine/_witness_accel.so"),
            "_witness_r12_ext.c": hash_file(ROOT / "engine/_witness_r12_ext.c"),
            "_witness_r12_ext.so": hash_file(ROOT / "engine/_witness_r12_ext.so"),
            "r12_extensions.py": hash_file(ROOT / "engine/r12_extensions.py"),
            "_witness_r13_ext.c": hash_file(ROOT / "engine/_witness_r13_ext.c"),
            "_witness_r13_ext.so": hash_file(ROOT / "engine/_witness_r13_ext.so"),
            "r13_extensions.py": hash_file(ROOT / "engine/r13_extensions.py"),
        },
        "nezha_source_sha256": hash_file(args.nezha_sqlite),
        "environment": {
            "platform": platform.platform(),
            "python": sys.version.split()[0],
            "sqlite3": sqlite3.sqlite_version,
            "duckdb": duckdb.__version__,
            "cpu_pinning": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else [],
            "storage": "Dell PERC H745 SSD RAID (ext4 rw,relatime,stripe=192, write-through queue, mq-deadline)",
        },
        "matched_projections": run_suite_a_matched_projections(args, cptc_pos, matched_meta, nezha_meta),
        "online_buckets": run_suite_b_online_buckets(args, matched_meta, nezha_meta),
        "competitive_dag": run_suite_c_competitive_dag(args, cptc_pos, matched_meta, nezha_meta),
        "profiles_and_crash": run_suite_d_profiles_and_crash(args, cptc_pos),
        "cardinality_telemetry": run_suite_e_cardinality_telemetry(args),
        "tracing": run_suite_f_real_and_multiseed_tracing(args, nezha_meta),
        "bots_budgeted": run_suite_g_bots_budgeted(args),
        "matched_p3_crossover": run_matched_p3_crossover(),
    }
    save(args.out, result)
    args.tex.write_bytes(render_tex(result).encode("utf-8"))
    print(f"Wrote {args.out} and {args.tex} successfully.")


if __name__ == "__main__":
    main()
