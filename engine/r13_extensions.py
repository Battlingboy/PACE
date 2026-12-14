"""Python ctypes bindings & SQL/store helpers for `engine/_witness_r13_ext.so` (R13):
  1. Strict Matched-Output Native C Consumers (`P1`, `P1+C2`, `P2`, `Flat L`) for
     Directory, DuckDB, and 4-index SQLite with bit-exact 64-bit FNV-1a parity checks.
  2. Incremental Epoch-Sliced Online Equivalence-Bucket Maintenance (`log_bucket_epochs`
     WITHOUT ROWID) + Native C Snapshot Reader (`0%` NULL invalidation, `0` fallbacks).
  3. Competitive Compressed & Factorized Join Baselines (`FDB-dTree`, `RLE-Bitmap`,
     `CSR-Varint`, and `Opt-Stream`) executing identical `Q1`--`Q4` analytics.
"""
from __future__ import annotations

import array
from collections import defaultdict
import ctypes as C
from pathlib import Path
import sqlite3

from unified_witness_store import (
    EpochDroppedError,
    UnifiedWitnessStore,
    _ACCEL,
    _encode_id_deltas,
)

HERE = Path(__file__).resolve().parent


class _CProjSummary(C.Structure):
    _fields_ = [
        ("status", C.c_int),
        ("n_lids", C.c_int64),
        ("n_edges", C.c_int64),
        ("n_groups", C.c_int64),
        ("digest", C.c_uint64),
    ]


class _COnlineResult(C.Structure):
    _fields_ = [
        ("status", C.c_int),
        ("pinned_epoch", C.c_int64),
        ("n_buckets", C.c_int64),
        ("n_slices_read", C.c_int64),
        ("n_fallbacks", C.c_int64),
        ("n_lids", C.c_int64),
        ("total_packets", C.c_int64),
        ("n_groups", C.c_int64),
        ("total_edges", C.c_int64),
        ("block_visits", C.c_int64),
        ("certified_blocks", C.c_int64),
        ("digest", C.c_uint64),
    ]


class _CCompOut(C.Structure):
    _fields_ = [
        ("total_edges", C.c_int64),
        ("max_unit_degree", C.c_int64),
        ("distinct_parent_logs", C.c_int64),
        ("top_log_ids", C.c_int64 * 10),
        ("top_log_counts", C.c_int64 * 10),
        ("semijoin_filtered_edges", C.c_int64),
        ("semijoin_top_log_id", C.c_int64),
        ("semijoin_top_log_count", C.c_int64),
        ("ram_bytes", C.c_int64),
    ]


def _load_r13():
    so = HERE / "_witness_r13_ext.so"
    if not so.is_file():
        return None
    lib = C.CDLL(str(so))
    i64p = C.POINTER(C.c_int64)

    lib.r13_digest_canonical.argtypes = [
        C.c_int, C.c_int64, i64p, C.c_int64, i64p, C.c_int64, i64p
    ]
    lib.r13_digest_canonical.restype = C.c_uint64
    lib.r13_digest_pset_c.argtypes = [
        C.c_int64, i64p, i64p, i64p, i64p, i64p, i64p, i64p
    ]
    lib.r13_digest_pset_c.restype = C.c_uint64

    lib.r13_matched_open_sqlite.argtypes = [
        C.c_char_p, C.c_char_p, C.c_char_p, C.c_int, C.c_int64, C.c_int
    ]
    lib.r13_matched_open_sqlite.restype = C.c_void_p
    lib.r13_matched_open_duckdb.argtypes = [
        C.c_char_p, C.c_char_p, C.c_char_p, C.c_int, C.c_int64, C.c_int
    ]
    lib.r13_matched_open_duckdb.restype = C.c_void_p
    lib.r13_matched_query.argtypes = [C.c_void_p, C.c_int64, C.POINTER(_CProjSummary)]
    lib.r13_matched_query.restype = C.c_int
    lib.r13_matched_close.argtypes = [C.c_void_p]
    lib.r13_matched_close.restype = None

    lib.r13_online_open.argtypes = [C.c_char_p, C.c_int]
    lib.r13_online_open.restype = C.c_void_p
    lib.r13_online_close.argtypes = [C.c_void_p]
    lib.r13_online_close.restype = None
    lib.r13_online_query.argtypes = [
        C.c_void_p, C.c_int64, C.c_int, C.c_int64,
        C.c_int64, C.c_int64, C.c_int, C.POINTER(C.c_char_p), i64p,
        C.c_int, C.POINTER(_COnlineResult),
    ]
    lib.r13_online_query.restype = C.c_int

    dag_build_args = [
        C.c_int, i64p, i64p, i64p, i64p,
        C.c_int, i64p, i64p, i64p,
    ]
    comp_q_args = [
        C.c_void_p, C.c_int, i64p, C.c_int, i64p, i64p, C.POINTER(_CCompOut)
    ]

    lib.r13_dtree_build.argtypes = dag_build_args
    lib.r13_dtree_build.restype = C.c_void_p
    lib.r13_dtree_query.argtypes = comp_q_args
    lib.r13_dtree_query.restype = C.c_int
    lib.r13_dtree_free.argtypes = [C.c_void_p]
    lib.r13_dtree_free.restype = None

    lib.r13_rle_build.argtypes = dag_build_args
    lib.r13_rle_build.restype = C.c_void_p
    lib.r13_rle_query.argtypes = comp_q_args
    lib.r13_rle_query.restype = C.c_int
    lib.r13_rle_free.argtypes = [C.c_void_p]
    lib.r13_rle_free.restype = None

    lib.r13_csr_build.argtypes = dag_build_args + [C.c_int64, C.POINTER(C.c_int)]
    lib.r13_csr_build.restype = C.c_void_p
    lib.r13_csr_query.argtypes = comp_q_args
    lib.r13_csr_query.restype = C.c_int
    lib.r13_csr_free.argtypes = [C.c_void_p]
    lib.r13_csr_free.restype = None

    lib.r13_opt_stream_query.argtypes = dag_build_args + [
        C.c_int, i64p, C.c_int, i64p, i64p, C.POINTER(_CCompOut)
    ]
    lib.r13_opt_stream_query.restype = C.c_int
    return lib


_R13 = _load_r13()

PROJ_MODE_MAP = {"P1": 1, "P1+C2": 2, "P2": 3, "FLAT_L": 4, "DAG_L": 5}


def _arr_ptr(a: array.array | None):
    if a is None or len(a) == 0:
        return C.POINTER(C.c_int64)()
    addr, _ = a.buffer_info()
    return C.cast(addr, C.POINTER(C.c_int64))


# ==================== 1. Native C Matched-Output Projection Suite ====================
def make_directory_matched_runner(
    store: UnifiedWitnessStore, proj: str, widths: dict,
    window: int, slack: int, *, mode: str = "directory", cap_edges: int = 50_000_000,
):
    """Return a zero-Python-tuple native C closure `fn(aid) -> (status, nlids, nedges, ngroups, digest)`."""
    if _R13 is None or _ACCEL is None or store._native is None:
        raise RuntimeError("Native C _witness_accel.so and _witness_r13_ext.so required")
    pmode = PROJ_MODE_MAP[proj]
    _dig = _R13.r13_digest_canonical
    _null_p = C.POINTER(C.c_int64)()

    if proj in ("P1", "P1+C2", "P2"):
        want_ints = (proj == "P2")
        want_grps = (proj in ("P1+C2", "P2"))
        want_fac = 1 if proj == "P1+C2" else 0
        store._configure_fast_native(
            uncertainty_us=widths, clock="possible",
            want_intervals=want_ints, want_raw=False, want_groups=want_grps,
            want_factorized=want_fac, want_stats=False,
            mode=mode, window=window, response_slack_us=slack,
        )
        _wqf = _ACCEL.wstore_query_fast
        _nat = store._native

        def _run_dir(aid: int):
            r = _wqf(_nat, aid).contents
            if r.status != 0:
                if r.status == 1:
                    raise KeyError(aid)
                raise RuntimeError(f"Directory native status={r.status}")
            ep_or_iq = r.edge_pairs if pmode == 1 else (r.int_quads if pmode == 3 else _null_p)
            gp = r.grp_quads if pmode in (2, 3) else _null_p
            d = int(_dig(pmode, r.n_lids, r.lids, r.n_edges, ep_or_iq, r.n_groups, gp))
            return (0, int(r.n_lids), int(r.n_edges), int(r.n_groups), d)

        return _run_dir

    # proj == "FLAT_L" or "DAG_L": complete feasible-parent pairs or pure-C factorized DAG
    has_u = int(bool(widths))
    if widths:
        n_u, u_names, u_vals = store._encode_uncert_c(widths)
    else:
        n_u, u_names, u_vals = 0, None, None
    _wps = _ACCEL.wstore_query_parent_sets
    _wfree = _ACCEL.wpset_free
    _dpset = _R13.r13_digest_pset_c
    _nat = store._native

    if proj == "DAG_L":
        def _run_dir_dag_l(aid: int):
            ptr = _wps(_nat, int(aid), 0, 0, n_u, u_names, u_vals, has_u,
                       int(window), int(slack), 0, 0, 0, 1, 0)
            if not ptr:
                raise RuntimeError("wstore_query_parent_sets(factorize_only=1) returned NULL")
            try:
                r = ptr.contents
                if r.status != 0:
                    raise RuntimeError(f"wstore_query_parent_sets status={r.status}")
                return (0, int(r.n_buckets), int(r.total_edges), int(r.n_cert_units), int(r.total_streams))
            finally:
                _wfree(ptr)

        return _run_dir_dag_l

    def _run_dir_flat_l(aid: int):
        ptr = _wps(_nat, int(aid), 0, 0, n_u, u_names, u_vals, has_u,
                   int(window), int(slack), 0, 0, 0, 0, int(cap_edges))
        if not ptr:
            raise RuntimeError("wstore_query_parent_sets returned NULL")
        try:
            r = ptr.contents
            if r.status == 3:
                return (3, 0, int(r.total_edges), 0, 0)
            if r.status != 0:
                raise RuntimeError(f"wstore_query_parent_sets status={r.status}")
            ns = int(r.n_streams)
            np = int(r.n_parents)
            if np == 0 or ns == 0:
                return (0, 0, 0, 0, int(_dig(4, 0, _null_p, 0, _null_p, 0, _null_p)))
            ne_c = C.c_int64(0)
            d = int(_dpset(ns, r.stream_nids, r.stream_offs, r.stream_cnts,
                           r.par_lids, r.par_los, r.par_his, C.byref(ne_c)))
            return (0, 0, int(ne_c.value), 0, d)
        finally:
            _wfree(ptr)

    return _run_dir_flat_l


def build_duckdb_matched_sql(duck_path: Path, proj: str, window: int, slack: int, max_d: int) -> str:
    """Build single-statement prepared DuckDB SQL for `P1`, `P1+C2`, `P2`, or `FLAT_L`."""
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

    if proj == "FLAT_L":
        return f"""
            WITH rt AS (SELECT id AS aid, h, p, t AS a FROM alert WHERE id=$1),
            l AS MATERIALIZED (
                SELECT l.id AS lid, l.p, l.port, l.t AS s, {d_sel}, rt.a AS a
                FROM log l, rt
                WHERE rt.h<>'' AND l.h=rt.h
                  AND l.t BETWEEN rt.a-{window + max_d} AND rt.a+{slack}
                  AND (rt.p='' OR l.p=rt.p)
            )
            SELECT n.id AS nid, l.lid,
                   greatest(l.s, n.t-{slack}, l.a-{window}) AS lo,
                   least(l.s+l.d, n.t+{window}, l.a+{slack}) AS hi
            FROM l JOIN net n ON l.p<>'' AND n.h=(SELECT h FROM rt) AND n.p=l.p
                 AND (l.port IS NULL OR n.port=l.port)
                 AND n.t BETWEEN greatest(l.s, l.a-{window})-{window}
                             AND least(l.s+l.d, l.a+{slack})+{slack}
            WHERE greatest(l.s, n.t-{slack}, l.a-{window}) <= least(l.s+l.d, n.t+{window}, l.a+{slack})
        """

    cands = []
    for by_port, d_val in branches:
        pjoin = " AND n.port=k.port" if by_port else ""
        pred = "port IS NOT NULL" if by_port else "port IS NULL"
        d_pred = f" AND d={int(d_val)} AND s+{int(d_val)} >= a-{window}" if has_d_col else ""
        cands.append(f"""
            SELECT n.id, n.t, n.a, k.s, {int(d_val)}::BIGINT AS d, k.lid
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
    l_filter_extra = f" AND l.t+l.d >= rt.a-{window}" if has_d_col else ""
    base = f"""
        WITH rt AS (SELECT id AS aid, h, p, t AS a FROM alert WHERE id=$1),
        l AS MATERIALIZED (
            SELECT l.id, l.p, l.port, l.t AS s, {d_sel}, rt.a AS a
            FROM log l, rt
            WHERE rt.h<>'' AND l.h=rt.h
              AND l.t BETWEEN rt.a-{window + max_d} AND rt.a+{slack}{l_filter_extra}
              AND (rt.p='' OR l.p=rt.p)
        ),
        n AS (
            SELECT n.id, n.p, n.port, n.t, rt.a AS a,
                   greatest(n.t-{slack}, rt.a-{window})-{max_d} AS lower_s
            FROM net n, rt
            WHERE rt.h<>'' AND n.h=rt.h
              AND EXISTS (SELECT 1 FROM l)
              AND n.t BETWEEN rt.a-{2 * window} AND rt.a+{2 * slack}
              AND (rt.p='' OR n.p=rt.p)
        ),
        candidates AS ({union}),
        owners AS ({owners})
    """
    if proj == "P1":
        return base + """
            SELECT id, lid AS par FROM owners
            UNION ALL SELECT id, NULL FROM l
            ORDER BY 1
        """
    if proj == "P1+C2":
        return base + f"""
            SELECT 0::BIGINT AS kind, id AS item_id, 0::BIGINT AS cnt, 0::BIGINT AS lo, 0::BIGINT AS hi FROM l
            UNION ALL
            SELECT 1::BIGINT AS kind, o.lid AS item_id, count(*)::BIGINT AS cnt,
                   max(greatest(o.s, o.t-{slack}, o.a-{window}))::BIGINT AS lo,
                   min(least(o.s+o.d, o.t+{window}, o.a+{slack}))::BIGINT AS hi
            FROM owners o GROUP BY o.lid
            ORDER BY 1, 2
        """
    if proj == "P2":
        return base + f"""
            SELECT o.id, o.lid AS par,
                   greatest(o.s, o.t-{slack}, o.a-{window}) AS lo,
                   least(o.s+o.d, o.t+{window}, o.a+{slack}) AS hi
            FROM owners o
            UNION ALL SELECT id, NULL, NULL, NULL FROM l
            ORDER BY 1
        """
    raise ValueError(f"Unsupported proj={proj}")


def build_sqlite_matched_sql(proj: str, strategy: str, window: int, slack: int, max_d: int) -> tuple[str, str]:
    """Build 4-covering-index SQLite SQL + first-hop empty guard SQL for `P1`, `P1+C2`, `P2`, or `FLAT_L`."""
    guard = f"""
        SELECT 1 FROM alarm r WHERE r.id=?1 AND (
            r.h='' OR (r.p<>'' AND NOT EXISTS (
                SELECT 1 FROM log x INDEXED BY log_hp_time
                WHERE x.h=r.h AND x.p=r.p AND x.t BETWEEN r.a_tmp AND r.a_hi
            ))
        )
    """
    # Clean exact first-hop empty guard over alarm(id,t,h,p) and log(h,p,t,id,d,port)
    guard = f"""
        SELECT 1 FROM alarm r WHERE r.id=?1 AND (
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
        WITH r AS MATERIALIZED (SELECT id AS aid, t AS a, h, p FROM alarm WHERE id=?1),
        eligible AS MATERIALIZED ({' UNION ALL '.join(scans)}),
    """
    if proj == "FLAT_L":
        paths = []
        for idx, condition in (("net_hpp_time", "l.port IS NOT NULL AND n.port=l.port"),
                               ("net_hp_time", "l.port IS NULL")):
            paths.append(f"""
                SELECT n.id AS nid, l.lid,
                       max(l.s, n.t-{slack}, l.a-{window}) AS lo,
                       min(l.s+l.d, n.t+{window}, l.a+{slack}) AS hi
                FROM eligible l CROSS JOIN net n INDEXED BY {idx}
                WHERE l.p<>'' AND {condition} AND n.h=l.h AND n.p=l.p
                  AND n.t BETWEEN max(l.s, l.a-{window})-{window} AND min(l.s+l.d, l.a+{slack})+{slack}
            """)
        sql = start + f"paths AS ({' UNION ALL '.join(paths)}) SELECT nid, lid, lo, hi FROM paths WHERE lo<=hi"
        return sql, guard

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
            owners AS (SELECT id, lid, s, t, a, d FROM ranked WHERE rn=1)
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
            )
        """
    if proj == "P1":
        tail = " SELECT id, lid AS par FROM owners UNION ALL SELECT lid, NULL FROM eligible ORDER BY 1"
    elif proj == "P1+C2":
        tail = f"""
            SELECT 0 AS kind, lid AS item_id, 0 AS cnt, 0 AS lo, 0 AS hi FROM eligible
            UNION ALL
            SELECT 1 AS kind, lid AS item_id, count(*) AS cnt,
                   max(max(s, t-{slack}, a-{window})) AS lo,
                   min(min(s+d, t+{window}, a+{slack})) AS hi
            FROM owners GROUP BY lid
            ORDER BY 1, 2
        """
    elif proj == "P2":
        tail = f"""
            SELECT id, lid AS par,
                   max(s, t-{slack}, a-{window}) AS lo,
                   min(s+d, t+{window}, a+{slack}) AS hi
            FROM owners
            UNION ALL SELECT lid, NULL, NULL, NULL FROM eligible
            ORDER BY 1
        """
    else:
        raise ValueError(proj)
    return start + core + tail, guard


class R13MatchedSqlPlan:
    def __init__(self, sqlite_path: Path, proj: str, strategy: str, window: int, slack: int,
                 max_d: int, *, guarded: bool = True, cap_edges: int = 50_000_000, cache_kib: int = 65536):
        if _R13 is None:
            raise RuntimeError("_witness_r13_ext.so not loaded")
        pmode = PROJ_MODE_MAP[proj]
        sql, guard = build_sqlite_matched_sql(proj, strategy, window, slack, max_d)
        uri = (sqlite_path.resolve().as_uri() + "?mode=ro").encode("utf-8")
        self._h = _R13.r13_matched_open_sqlite(
            uri, sql.encode("utf-8"), guard.encode("utf-8") if guarded else None,
            pmode, int(cap_edges), int(cache_kib),
        )
        if not self._h:
            raise RuntimeError(f"Failed to open SQLite matched plan ({proj}, {strategy})")
        self._out = _CProjSummary()
        self._byref = C.byref(self._out)
        self._q = _R13.r13_matched_query

    def close(self):
        if self._h:
            _R13.r13_matched_close(self._h)
            self._h = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query(self, aid: int):
        rc = self._q(self._h, int(aid), self._byref)
        o = self._out
        if rc not in (0, 3):
            raise RuntimeError(f"SQLite matched query failed rc={rc}")
        return (int(o.status), int(o.n_lids), int(o.n_edges), int(o.n_groups), int(o.digest))


class R13MatchedDuckPlan:
    def __init__(self, duck_path: Path, proj: str, window: int, slack: int, max_d: int,
                 *, cap_edges: int = 50_000_000, mem_mb: int = 64):
        if _R13 is None:
            raise RuntimeError("_witness_r13_ext.so not loaded")
        import _duckdb
        pmode = PROJ_MODE_MAP[proj]
        sql = build_duckdb_matched_sql(duck_path, proj, window, slack, max_d)
        self._h = _R13.r13_matched_open_duckdb(
            str(_duckdb.__file__).encode("utf-8"),
            str(duck_path.resolve()).encode("utf-8"),
            sql.encode("utf-8"),
            pmode, int(cap_edges), int(mem_mb),
        )
        if not self._h:
            raise RuntimeError(f"Failed to open DuckDB matched plan ({proj})")
        self._out = _CProjSummary()
        self._byref = C.byref(self._out)
        self._q = _R13.r13_matched_query

    def close(self):
        if self._h:
            _R13.r13_matched_close(self._h)
            self._h = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query(self, aid: int):
        rc = self._q(self._h, int(aid), self._byref)
        o = self._out
        if rc not in (0, 3):
            raise RuntimeError(f"DuckDB matched query failed rc={rc}")
        return (int(o.status), int(o.n_lids), int(o.n_edges), int(o.n_groups), int(o.digest))


# ==================== 2. Online Incremental Epoch-Sliced Bucket Maintenance ====================
ONLINE_BUCKET_DDL = """
CREATE TABLE IF NOT EXISTS log_bucket_epochs(
    h TEXT NOT NULL,
    p_is_null INTEGER NOT NULL,
    p TEXT NOT NULL,
    t INTEGER NOT NULL,
    port INTEGER NOT NULL,
    s INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    min_id INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    ids_blob BLOB,
    PRIMARY KEY(h, p_is_null, p, t, port, s, epoch)
) WITHOUT ROWID;
"""


def init_online_bucket_epochs(store: UnifiedWitnessStore):
    with store.db:
        store.db.executescript(ONLINE_BUCKET_DDL)


def append_online_epoch(store: UnifiedWitnessStore, token: str, rows: list[tuple], *, build_dir: bool = True) -> int:
    """Append one chronological epoch and maintain immutable per-epoch bucket slices in `log_bucket_epochs`."""
    store.append(token, rows)
    if build_dir:
        store.build_directory_summaries()
    ep = int(store.db.execute("SELECT epoch FROM receipts WHERE token=?", (token,)).fetchone()[0])
    src_ids = {nm: int(sid) for sid, nm in store.db.execute("SELECT id, name FROM sources")}

    grouped = defaultdict(list)
    for row in rows:
        # row: (id, kind, source, t, peer, host, port[, raw])
        if row[1] != "log":
            continue
        rid, _, sname, lt, peer, host, port = row[:7]
        if not host:
            continue
        p_isnull = 1 if (peer is None or peer == "") else 0
        p_norm = "" if p_isnull else str(peer)
        pt_norm = -1 if port is None else int(port)
        grouped[(str(host), p_isnull, p_norm, int(lt), pt_norm, src_ids[sname])].append(int(rid))

    slice_rows = []
    for (h, p_isnull, p_norm, lt, pt_norm, sid), ids in grouped.items():
        ids.sort()
        iblob = _encode_id_deltas(ids)
        slice_rows.append((h, p_isnull, p_norm, lt, pt_norm, sid, ep, ids[0], len(ids), iblob))

    if slice_rows:
        with store.db:
            store.db.executemany(
                "INSERT INTO log_bucket_epochs VALUES(?,?,?,?,?,?,?,?,?,?)",
                slice_rows,
            )
    return len(slice_rows)


def drop_online_epochs_before(store: UnifiedWitnessStore, new_min_epoch: int) -> dict:
    res = store.drop_epochs_before(new_min_epoch)
    with store.db:
        cur = store.db.execute("DELETE FROM log_bucket_epochs WHERE epoch < ?", (int(new_min_epoch),))
        res["dropped_bucket_slices"] = cur.rowcount
    return res


class R13OnlineEngine:
    """Native C reader over `log_bucket_epochs` (0% NULL invalidation, 0 `log_hp_t` fallbacks)."""
    def __init__(self, db_path: Path, cache_kib: int = 65536):
        if _R13 is None:
            raise RuntimeError("_witness_r13_ext.so not loaded")
        self._h = _R13.r13_online_open(str(Path(db_path).resolve()).encode("utf-8"), int(cache_kib))
        if not self._h:
            raise RuntimeError(f"r13_online_open failed on {db_path}")
        self._ucache = {}
        self._out = _COnlineResult()
        self._byref = C.byref(self._out)

    def close(self):
        if self._h:
            _R13.r13_online_close(self._h)
            self._h = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _enc_u(self, widths: dict):
        key = tuple(sorted(widths.items()))
        got = self._ucache.get(key)
        if got is None:
            n = len(key)
            b_arr = [k.encode("utf-8") for k, _ in key]
            c_names = (C.c_char_p * n)(*b_arr)
            c_vals = (C.c_int64 * n)(*(int(v) for _, v in key))
            got = (n, c_names, c_vals, b_arr)
            self._ucache[key] = got
        return got[0], got[1], got[2]

    def query_p1c2(self, aid: int, W: int, D: int, widths: dict, *, as_of_epoch: int | None = None) -> dict:
        n_u, c_names, c_vals = self._enc_u(widths)
        rc = _R13.r13_online_query(
            self._h, int(aid), 1 if as_of_epoch is not None else 0, int(as_of_epoch or 0),
            int(W), int(D), n_u, c_names, c_vals, 0, self._byref,
        )
        o = self._out
        if rc == 1:
            raise KeyError(aid)
        if rc == 2:
            raise EpochDroppedError(f"Epoch {as_of_epoch} < retained floor")
        if rc != 0:
            raise RuntimeError(f"r13_online_query P1+C2 failed rc={rc}")
        return {
            "pinned_epoch": int(o.pinned_epoch),
            "n_buckets": int(o.n_buckets),
            "n_slices_read": int(o.n_slices_read),
            "n_fallbacks": int(o.n_fallbacks),
            "n_lids": int(o.n_lids),
            "total_packets": int(o.total_packets),
            "n_groups": int(o.n_groups),
            "block_visits": int(o.block_visits),
            "certified_blocks": int(o.certified_blocks),
            "digest": int(o.digest),
        }

    def query_pset_dag(self, aid: int, W: int, D: int, widths: dict, *, as_of_epoch: int | None = None) -> dict:
        n_u, c_names, c_vals = self._enc_u(widths)
        rc = _R13.r13_online_query(
            self._h, int(aid), 1 if as_of_epoch is not None else 0, int(as_of_epoch or 0),
            int(W), int(D), n_u, c_names, c_vals, 1, self._byref,
        )
        o = self._out
        if rc == 1:
            raise KeyError(aid)
        if rc == 2:
            raise EpochDroppedError(f"Epoch {as_of_epoch} < retained floor")
        if rc != 0:
            raise RuntimeError(f"r13_online_query L failed rc={rc}")
        return {
            "pinned_epoch": int(o.pinned_epoch),
            "n_buckets": int(o.n_buckets),
            "n_slices_read": int(o.n_slices_read),
            "n_fallbacks": int(o.n_fallbacks),
            "n_lids": int(o.n_lids),
            "total_packets": int(o.total_packets),
            "total_edges": int(o.total_edges),
            "block_visits": int(o.block_visits),
            "certified_blocks": int(o.certified_blocks),
            "digest": int(o.digest),
        }


# ==================== 3. Competitive Factorized & Compressed Join Baselines ====================
def _unpack_comp_out(out: _CCompOut) -> dict:
    top_l = [(int(out.top_log_ids[i]), int(out.top_log_counts[i]))
             for i in range(10) if out.top_log_counts[i] > 0]
    return {
        "total_edges": int(out.total_edges),
        "max_unit_degree": int(out.max_unit_degree),
        "distinct_parent_logs": int(out.distinct_parent_logs),
        "top_logs": top_l,
        "semijoin_filtered_edges": int(out.semijoin_filtered_edges),
        "semijoin_top_log": (int(out.semijoin_top_log_id), int(out.semijoin_top_log_count)),
        "ram_bytes": int(out.ram_bytes),
    }


def _dag_c_args(dag: dict):
    return (
        len(dag["unit_counts"]),
        _arr_ptr(dag["unit_counts"]),
        _arr_ptr(dag["unit_bkt_offs"]),
        _arr_ptr(dag["unit_bkt_cnts"]),
        _arr_ptr(dag["link_bkt_idx"]),
        len(dag["bkt_offs"]),
        _arr_ptr(dag["bkt_offs"]),
        _arr_ptr(dag["bkt_cnts"]),
        _arr_ptr(dag["bkt_lids"]),
    )


class FdbDtreeBaseline:
    """Generic Tuple-Level Factorized Join Representation (log -> matched packet-unit runs)."""
    def __init__(self, dag: dict):
        if _R13 is None:
            raise RuntimeError("_witness_r13_ext.so not loaded")
        self._p = _R13.r13_dtree_build(*_dag_c_args(dag))
        if not self._p:
            raise RuntimeError("r13_dtree_build failed")
        self._out = _CCompOut()

    def close(self):
        if self._p:
            _R13.r13_dtree_free(self._p)
            self._p = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query(self, filter_lids: array.array, op_mask: int = 15,
              out_flat_lids: array.array | None = None,
              out_flat_weights: array.array | None = None) -> dict:
        rc = _R13.r13_dtree_query(
            self._p, len(filter_lids), _arr_ptr(filter_lids), int(op_mask),
            _arr_ptr(out_flat_lids), _arr_ptr(out_flat_weights), C.byref(self._out),
        )
        if rc != 0:
            raise RuntimeError(f"r13_dtree_query rc={rc}")
        return _unpack_comp_out(self._out)


class RleBitmapBaseline:
    """Packet-Run x 64-Bit Bitset Factorized Representation with hardware POPCNT & bitwise-AND."""
    def __init__(self, dag: dict):
        if _R13 is None:
            raise RuntimeError("_witness_r13_ext.so not loaded")
        self._p = _R13.r13_rle_build(*_dag_c_args(dag))
        if not self._p:
            raise RuntimeError("r13_rle_build failed")
        self._out = _CCompOut()

    def close(self):
        if self._p:
            _R13.r13_rle_free(self._p)
            self._p = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query(self, filter_lids: array.array, op_mask: int = 15,
              out_flat_lids: array.array | None = None,
              out_flat_weights: array.array | None = None) -> dict:
        rc = _R13.r13_rle_query(
            self._p, len(filter_lids), _arr_ptr(filter_lids), int(op_mask),
            _arr_ptr(out_flat_lids), _arr_ptr(out_flat_weights), C.byref(self._out),
        )
        if rc != 0:
            raise RuntimeError(f"r13_rle_query rc={rc}")
        return _unpack_comp_out(self._out)


class CsrVarintBaseline:
    """Per-Packet Delta-LEB128 Compressed CSR Adjacency List (under `max_ram_bytes` budget)."""
    def __init__(self, dag: dict, max_ram_bytes: int = 2 * (1024 ** 3)):
        if _R13 is None:
            raise RuntimeError("_witness_r13_ext.so not loaded")
        capped_c = C.c_int(0)
        self._p = _R13.r13_csr_build(*_dag_c_args(dag), int(max_ram_bytes), C.byref(capped_c))
        self.capped = bool(capped_c.value)
        if not self.capped and not self._p:
            raise RuntimeError("r13_csr_build failed")
        self._out = _CCompOut()

    def close(self):
        if self._p:
            _R13.r13_csr_free(self._p)
            self._p = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query(self, filter_lids: array.array, op_mask: int = 15,
              out_flat_lids: array.array | None = None,
              out_flat_weights: array.array | None = None) -> dict:
        if self.capped:
            raise MemoryError("CSR-Varint exceeded max_ram_bytes cap")
        rc = _R13.r13_csr_query(
            self._p, len(filter_lids), _arr_ptr(filter_lids), int(op_mask),
            _arr_ptr(out_flat_lids), _arr_ptr(out_flat_weights), C.byref(self._out),
        )
        if rc != 0:
            raise RuntimeError(f"r13_csr_query rc={rc}")
        return _unpack_comp_out(self._out)


def run_opt_stream_analytics(
    dag: dict, filter_lids: array.array, op_mask: int = 15,
    out_flat_lids: array.array | None = None,
    out_flat_weights: array.array | None = None,
) -> dict:
    if _R13 is None:
        raise RuntimeError("_witness_r13_ext.so not loaded")
    out = _CCompOut()
    rc = _R13.r13_opt_stream_query(
        *_dag_c_args(dag), len(filter_lids), _arr_ptr(filter_lids), int(op_mask),
        _arr_ptr(out_flat_lids), _arr_ptr(out_flat_weights), C.byref(out),
    )
    if rc != 0:
        raise RuntimeError(f"r13_opt_stream_query rc={rc}")
    return _unpack_comp_out(out)
