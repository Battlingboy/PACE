"""Python wrappers for R14 native C11 extensions (`engine/_witness_r14_ext.so`):
  1. Strictly Nested, Query-Independent 4-Tier Factorization & Q1-Q5 Engine:
     - `BucketBlockDagCtx` (Tier 4, Ours: leaf-certified block-to-bucket DAG, 4-byte links, hoisted scratch)
     - `BktTupleFdbBaseline` (Tier 2: Bucket-Aware Tuple FDB-dTree, per-packet nodes)
     - `BktHashFdbBaseline` (Tier 3a: Bucket-Aware Post-Hoc Hash-FDB, fast 64-bit word hash)
     - `BktRleBitmapBaseline` (Tier 3b: Bucket-Aware RLE 64-Bit Bitset, per-packet build, O(1)/run Q5)
     - `UnbktTupleFdbBaseline` (Tier 1: Unbucketed Per-Packet Tuple FDB-dTree, Theta(Z) links, 2 GiB cap)
     All five share `bench_ns()` calling C11 `clock_gettime(CLOCK_MONOTONIC)` with valid flat-Q2 buffers.
  2. Unconditional Cluster-Envelope Multi-Branch `C2` Certification (`run_c2_cluster_certify`,
     plus SQLite WAL end-to-end integration `query_c2_clusters_sqlite`).
  3. Configurable Native C DuckDB Runner (`R14ConfigurableDuckPlan`: arbitrary threads & memory_limit).
"""
from __future__ import annotations

import array
import ctypes as C
from pathlib import Path

HERE = Path(__file__).resolve().parent
_R14_SO = HERE / "_witness_r14_ext.so"
_R14 = C.CDLL(str(_R14_SO)) if _R14_SO.is_file() else None

_I64P = C.POINTER(C.c_int64)
_I32P = C.POINTER(C.c_int32)
_I8P = C.POINTER(C.c_int8)
_NULL_I64 = C.cast(0, _I64P)
_NULL_I32 = C.cast(0, _I32P)
_NULL_I8 = C.cast(0, _I8P)


class _CR14AnalyticsOut(C.Structure):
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


class _CR14C2ClusterStats(C.Structure):
    _fields_ = [
        ("n_branches", C.c_int),
        ("theoretical_m_bound", C.c_int),
        ("n_blocks_total", C.c_int),
        ("n_clusters", C.c_int),
        ("n_clusters_certified", C.c_int),
        ("n_clusters_straddled", C.c_int),
        ("n_blocks_certified", C.c_int),
        ("n_blocks_decoded", C.c_int),
        ("b_ov_total", C.c_int),
        ("b_ov_straddled", C.c_int),
        ("bound_holds", C.c_int),
    ]


class _CR14DuckOut(C.Structure):
    _fields_ = [
        ("status", C.c_int),
        ("n_lids", C.c_int64),
        ("n_edges", C.c_int64),
        ("n_groups", C.c_int64),
        ("digest", C.c_uint64),
    ]


if _R14 is not None:
    _BUILD_ARGS = [
        C.c_int, _I64P, _I64P, _I64P, _I64P,
        C.c_int, _I64P, _I64P, _I64P,
    ]
    _Q_TAIL = [
        C.c_int, _I64P,
        C.c_int, _I64P, _I32P, _I64P,
        C.c_int32, C.c_int64,
        C.c_int, _I64P, _I64P, C.POINTER(_CR14AnalyticsOut),
    ]

    _R14.r14_dag_wrap.argtypes = _BUILD_ARGS
    _R14.r14_dag_wrap.restype = C.c_void_p
    _R14.r14_dag_free.argtypes = [C.c_void_p]
    _R14.r14_dag_query_ctx.argtypes = [C.c_void_p, _I32P] + _Q_TAIL
    _R14.r14_dag_query_ctx.restype = C.c_int

    _R14.r14_bkt_tuple_fdb_build.argtypes = _BUILD_ARGS + [C.c_int64, C.POINTER(C.c_int)]
    _R14.r14_bkt_tuple_fdb_build.restype = C.c_void_p
    _R14.r14_bkt_tuple_fdb_free.argtypes = [C.c_void_p]
    _R14.r14_bkt_tuple_fdb_query.argtypes = [C.c_void_p, _I8P] + _Q_TAIL
    _R14.r14_bkt_tuple_fdb_query.restype = C.c_int

    _R14.r14_bkt_hash_fdb_build.argtypes = _BUILD_ARGS
    _R14.r14_bkt_hash_fdb_build.restype = C.c_void_p
    _R14.r14_bkt_hash_fdb_free.argtypes = [C.c_void_p]
    _R14.r14_bkt_hash_fdb_query.argtypes = [C.c_void_p, _I8P] + _Q_TAIL
    _R14.r14_bkt_hash_fdb_query.restype = C.c_int

    _R14.r14_bkt_rle_build.argtypes = _BUILD_ARGS
    _R14.r14_bkt_rle_build.restype = C.c_void_p
    _R14.r14_bkt_rle_free.argtypes = [C.c_void_p]
    _R14.r14_bkt_rle_query.argtypes = [C.c_void_p, _I64P] + _Q_TAIL
    _R14.r14_bkt_rle_query.restype = C.c_int

    _R14.r14_unbkt_fdb_build.argtypes = _BUILD_ARGS + [C.c_int64, C.POINTER(C.c_int)]
    _R14.r14_unbkt_fdb_build.restype = C.c_void_p
    _R14.r14_unbkt_fdb_free.argtypes = [C.c_void_p]
    _R14.r14_unbkt_fdb_query.argtypes = [C.c_void_p, _I8P] + _Q_TAIL
    _R14.r14_unbkt_fdb_query.restype = C.c_int

    _R14.r14_bench_query_ns.argtypes = [
        C.c_int, C.c_void_p, _I32P, _I8P, _I64P,
        C.c_int, _I64P,
        C.c_int, _I64P, _I32P, _I64P,
        C.c_int32, C.c_int64,
        C.c_int, _I64P, _I64P,
        C.c_int, C.POINTER(_CR14AnalyticsOut),
    ]
    _R14.r14_bench_query_ns.restype = C.c_int64

    _R14.r14_c2_cluster_certify.argtypes = [
        C.c_int64, C.c_int64, C.c_int64, C.c_int64,
        C.c_int, _I64P, _I64P, _I64P, _I32P, _I64P,
        C.c_int, _I64P, _I64P, C.POINTER(_CR14C2ClusterStats),
    ]
    _R14.r14_c2_cluster_certify.restype = C.c_int

    _R14.r14_duck_open_cfg.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p, C.c_int, C.c_int, C.c_int]
    _R14.r14_duck_open_cfg.restype = C.c_void_p
    _R14.r14_duck_close.argtypes = [C.c_void_p]
    _R14.r14_duck_query_cfg.argtypes = [C.c_void_p, C.c_int64, C.POINTER(_CR14DuckOut)]
    _R14.r14_duck_query_cfg.restype = C.c_int


def _i64_ptr(arr: array.array | None):
    if arr is None or len(arr) == 0:
        return _NULL_I64
    return C.cast(arr.buffer_info()[0], _I64P)


def _i32_ptr(arr: array.array | None):
    if arr is None or len(arr) == 0:
        return _NULL_I32
    return C.cast(arr.buffer_info()[0], _I32P)


def _i8_ptr(arr: array.array | None):
    if arr is None or len(arr) == 0:
        return _NULL_I8
    return C.cast(arr.buffer_info()[0], _I8P)


def _unpack_out(o: _CR14AnalyticsOut) -> dict:
    top_l = [(int(o.top_log_ids[i]), int(o.top_log_counts[i]))
             for i in range(10) if o.top_log_counts[i] > 0]
    return {
        "total_edges": int(o.total_edges),
        "max_unit_degree": int(o.max_unit_degree),
        "distinct_parent_logs": int(o.distinct_parent_logs),
        "top_logs": top_l,
        "semijoin_filtered_edges": int(o.semijoin_filtered_edges),
        "semijoin_top_log": (int(o.semijoin_top_log_id), int(o.semijoin_top_log_count)),
        "q5_matched_pairs": int(o.q5_matched_pairs),
        "q5_weighted_sum": int(o.q5_weighted_sum),
        "q5_distinct_logs": int(o.q5_distinct_logs),
        "q5_top_sev_tier": int(o.q5_top_sev_tier),
        "q5_top_sev_sum": int(o.q5_top_sev_sum),
        "ram_bytes": int(o.ram_bytes),
        "struct_ram_bytes": int(o.struct_ram_bytes),
        "n_struct_links": int(o.n_struct_links),
        "n_groups_or_runs": int(o.n_groups_or_runs),
    }


def _dag_build_args(dag: dict):
    return (
        len(dag["unit_counts"]),
        _i64_ptr(dag["unit_counts"]),
        _i64_ptr(dag["unit_bkt_offs"]),
        _i64_ptr(dag["unit_bkt_cnts"]),
        _i64_ptr(dag["link_bkt_idx"]),
        len(dag["bkt_offs"]),
        _i64_ptr(dag["bkt_offs"]),
        _i64_ptr(dag["bkt_cnts"]),
        _i64_ptr(dag["bkt_lids"]),
    )


def build_q5_dimension_arrays(all_lids_sorted: list[int]) -> tuple[array.array, array.array, array.array]:
    """Build deterministic sorted log dimension table (dim_lids, dim_sev in 0..7, dim_wval in 1..16)."""
    dim_lids = array.array("q", all_lids_sorted)
    dim_sev = array.array("i", [int(((lid * 2654435761) >> 13) & 7) for lid in all_lids_sorted])
    dim_wval = array.array("q", [int(1 + (((lid * 11400714819323198485) >> 17) & 15)) for lid in all_lids_sorted])
    return dim_lids, dim_sev, dim_wval


def build_q5_packet_predicates(
    unit_counts: array.array, unit_keep: array.array | None
) -> tuple[array.array, array.array]:
    """Expand query-time block-homogeneous predicate to per-packet mask + prefix sum for O(1)/run RLE Q5."""
    pkt_keep = array.array("b")
    pkt_prefix = array.array("q", [0])
    acc = 0
    for u, uc in enumerate(unit_counts):
        if uc <= 0:
            continue
        k = 1 if (unit_keep is None or unit_keep[u] != 0) else 0
        pkt_keep.extend([k] * int(uc))
        if k:
            pkt_prefix.extend(range(acc + 1, acc + int(uc) + 1))
            acc += int(uc)
        else:
            pkt_prefix.extend([acc] * int(uc))
    return pkt_keep, pkt_prefix


class _R14FactorizedBase:
    _rep_kind: int = -1
    _fn_free = None

    def __init__(self, ptr):
        self._p = ptr
        self._out = _CR14AnalyticsOut()

    def close(self):
        if self._p:
            self._fn_free(self._p)
            self._p = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query(
        self,
        filter_lids: array.array,
        dim_lids: array.array,
        dim_sev: array.array,
        dim_wval: array.array,
        *,
        unit_keep: array.array | None = None,
        pkt_keep: array.array | None = None,
        pkt_keep_prefix: array.array | None = None,
        min_sev: int = 4,
        min_cnt: int = 2,
        op_mask: int = 31,
        out_flat_lids: array.array | None = None,
        out_flat_weights: array.array | None = None,
    ) -> dict:
        if not self._p:
            raise RuntimeError("Handle closed or capped")
        _R14.r14_bench_query_ns(
            self._rep_kind, self._p,
            _i32_ptr(unit_keep), _i8_ptr(pkt_keep), _i64_ptr(pkt_keep_prefix),
            len(filter_lids), _i64_ptr(filter_lids),
            len(dim_lids), _i64_ptr(dim_lids), _i32_ptr(dim_sev), _i64_ptr(dim_wval),
            int(min_sev), int(min_cnt),
            int(op_mask), _i64_ptr(out_flat_lids), _i64_ptr(out_flat_weights),
            1, C.byref(self._out),
        )
        return _unpack_out(self._out)

    def bench_ns(
        self,
        filter_lids: array.array,
        dim_lids: array.array,
        dim_sev: array.array,
        dim_wval: array.array,
        *,
        unit_keep: array.array | None = None,
        pkt_keep: array.array | None = None,
        pkt_keep_prefix: array.array | None = None,
        min_sev: int = 4,
        min_cnt: int = 2,
        op_mask: int = 31,
        out_flat_lids: array.array | None = None,
        out_flat_weights: array.array | None = None,
        n_reps: int = 7,
    ) -> tuple[int, dict]:
        """Run `n_reps` inside native C11 (zero FFI overhead) returning (median_ns, last_out)."""
        if not self._p:
            raise RuntimeError("Handle closed or capped")
        med_ns = int(_R14.r14_bench_query_ns(
            self._rep_kind, self._p,
            _i32_ptr(unit_keep), _i8_ptr(pkt_keep), _i64_ptr(pkt_keep_prefix),
            len(filter_lids), _i64_ptr(filter_lids),
            len(dim_lids), _i64_ptr(dim_lids), _i32_ptr(dim_sev), _i64_ptr(dim_wval),
            int(min_sev), int(min_cnt),
            int(op_mask), _i64_ptr(out_flat_lids), _i64_ptr(out_flat_weights),
            int(n_reps), C.byref(self._out),
        ))
        return med_ns, _unpack_out(self._out)


class BucketBlockDagCtx(_R14FactorizedBase):
    """Tier 4 (Ours): Leaf-certified Bucket-Block DAG (4-byte links, hoisted scratch, 0 conversion build)."""
    _rep_kind = 0

    def __init__(self, dag: dict):
        if _R14 is None:
            raise RuntimeError("_witness_r14_ext.so not loaded")
        self._fn_free = _R14.r14_dag_free
        ptr = _R14.r14_dag_wrap(*_dag_build_args(dag))
        if not ptr:
            raise RuntimeError("r14_dag_wrap failed")
        self.capped = False
        super().__init__(ptr)


class BktTupleFdbBaseline(_R14FactorizedBase):
    """Tier 2: Bucket-Aware Tuple FDB-dTree (exact Proposition 1 buckets, per-packet nodes)."""
    _rep_kind = 1

    def __init__(self, dag: dict, max_ram_bytes: int = 2 * (1024 ** 3)):
        if _R14 is None:
            raise RuntimeError("_witness_r14_ext.so not loaded")
        self._fn_free = _R14.r14_bkt_tuple_fdb_free
        capped_c = C.c_int(0)
        ptr = _R14.r14_bkt_tuple_fdb_build(*_dag_build_args(dag), int(max_ram_bytes), C.byref(capped_c))
        self.capped = bool(capped_c.value)
        if not self.capped and not ptr:
            raise RuntimeError("r14_bkt_tuple_fdb_build failed")
        super().__init__(ptr)


class BktHashFdbBaseline(_R14FactorizedBase):
    """Tier 3a: Bucket-Aware Post-Hoc Hash-Grouped FDB-dTree (fast 64-bit word hash, query-independent)."""
    _rep_kind = 2

    def __init__(self, dag: dict):
        if _R14 is None:
            raise RuntimeError("_witness_r14_ext.so not loaded")
        self._fn_free = _R14.r14_bkt_hash_fdb_free
        ptr = _R14.r14_bkt_hash_fdb_build(*_dag_build_args(dag))
        if not ptr:
            raise RuntimeError("r14_bkt_hash_fdb_build failed")
        self.capped = False
        super().__init__(ptr)


class BktRleBitmapBaseline(_R14FactorizedBase):
    """Tier 3b: Bucket-Aware RLE 64-Bit Bitset (per-packet build, O(1)/run prefix Q5)."""
    _rep_kind = 3

    def __init__(self, dag: dict):
        if _R14 is None:
            raise RuntimeError("_witness_r14_ext.so not loaded")
        self._fn_free = _R14.r14_bkt_rle_free
        ptr = _R14.r14_bkt_rle_build(*_dag_build_args(dag))
        if not ptr:
            raise RuntimeError("r14_bkt_rle_build failed")
        self.capped = False
        super().__init__(ptr)


class UnbktTupleFdbBaseline(_R14FactorizedBase):
    """Tier 1: Unbucketed Per-Packet Tuple FDB-dTree (Theta(Z) links, 2 GiB cap)."""
    _rep_kind = 4

    def __init__(self, dag: dict, max_ram_bytes: int = 2 * (1024 ** 3)):
        if _R14 is None:
            raise RuntimeError("_witness_r14_ext.so not loaded")
        self._fn_free = _R14.r14_unbkt_fdb_free
        capped_c = C.c_int(0)
        ptr = _R14.r14_unbkt_fdb_build(*_dag_build_args(dag), int(max_ram_bytes), C.byref(capped_c))
        self.capped = bool(capped_c.value)
        if not self.capped and not ptr:
            raise RuntimeError("r14_unbkt_fdb_build failed")
        super().__init__(ptr)


def run_c2_cluster_certify(
    alpha: int, omega: int, W2: int, D2: int, blocks_times: list[list[int]]
) -> tuple[list[tuple[int, int]], dict]:
    """Run unconditional overlapping-block cluster-envelope multi-branch C2 certification in C11."""
    if _R14 is None:
        raise RuntimeError("_witness_r14_ext.so not loaded")
    nb = len(blocks_times)
    b_arr = array.array("q")
    c_arr = array.array("q")
    offs = array.array("q")
    cnts = array.array("i")
    all_t = array.array("q")
    for bt in blocks_times:
        s = sorted(bt)
        b_arr.append(s[0])
        c_arr.append(s[-1])
        offs.append(len(all_t))
        cnts.append(len(s))
        all_t.extend(s)
    max_br = max(64, 2 + (max(0, omega - alpha) // max(1, W2 + D2 + 1)) + 8)
    br_lo = array.array("q", [0] * max_br)
    br_hi = array.array("q", [0] * max_br)
    st = _CR14C2ClusterStats()
    rc = _R14.r14_c2_cluster_certify(
        int(alpha), int(omega), int(W2), int(D2),
        nb, _i64_ptr(b_arr), _i64_ptr(c_arr), _i64_ptr(offs), _i32_ptr(cnts), _i64_ptr(all_t),
        max_br, _i64_ptr(br_lo), _i64_ptr(br_hi), C.byref(st),
    )
    if rc != 0:
        raise RuntimeError(f"r14_c2_cluster_certify rc={rc}")
    branches = [(int(br_lo[i]), int(br_hi[i])) for i in range(int(st.n_branches))]
    stats = {
        "n_branches": int(st.n_branches),
        "theoretical_m_bound": int(st.theoretical_m_bound),
        "n_blocks_total": int(st.n_blocks_total),
        "n_clusters": int(st.n_clusters),
        "n_clusters_certified": int(st.n_clusters_certified),
        "n_clusters_straddled": int(st.n_clusters_straddled),
        "n_blocks_certified": int(st.n_blocks_certified),
        "n_blocks_decoded": int(st.n_blocks_decoded),
        "b_ov_total": int(st.b_ov_total),
        "b_ov_straddled": int(st.b_ov_straddled),
        "bound_holds": bool(st.bound_holds),
    }
    return branches, stats


def query_c2_clusters_sqlite(
    store,
    aid: int,
    *,
    uncertainty_us: dict[int, int],
    window: int = 30_000_000,
    response_slack_us: int = 1_000_000,
    W2: int | None = None,
    D2: int | None = None,
) -> dict[int, dict]:
    """End-to-end SQLite WAL multi-branch C2 cluster certification wired over `blocks_directory`.

    Uses canonical P1 ownership over the store's SQLite `blocks_directory` and `exact` streams,
    groups each canonical parent log's assigned blocks, and invokes `r14_c2_cluster_certify` so
    multi-epoch overlapping blocks are handled unconditionally end-to-end against SQLite WAL.
    """
    from unified_witness_store import SUB_SLOT, decode_times

    w2 = window if W2 is None else W2
    d2 = response_slack_us if D2 is None else D2
    arow = store.db.execute("SELECT t, h, p FROM alarm WHERE id=?", (int(aid),)).fetchone()
    if not arow:
        return {}
    at, ah, ap = int(arow[0]), arow[1], arow[2]
    al, au = at - window, at + response_slack_us

    # Fetch canonical P1 edges and log intervals directly from SQLite WAL
    _lids, edges, _ints, _ob, _dig, _st = store.query(
        int(aid), uncertainty_us=uncertainty_us, clock="possible", want_intervals=False, want_raw=False,
        want_groups=False, mode="directory", window=window, response_slack_us=response_slack_us,
    )
    if not edges:
        return {}

    pkt_owner = {int(nid): int(lid) for nid, lid in edges}
    lids = sorted(set(pkt_owner.values()))
    src_map = {int(r[0]): r[1] for r in store.db.execute("SELECT id, name FROM sources").fetchall()}
    log_meta: dict[int, tuple[int, int]] = {}
    for lid in lids:
        lr = store.db.execute("SELECT t, s FROM log WHERE id=?", (lid,)).fetchone()
        if lr:
            lt, lsrc = int(lr[0]), lr[1]
            sname = src_map.get(int(lsrc), lsrc)
            d_l = int(uncertainty_us.get(sname, uncertainty_us.get(lsrc, 0)))
            log_meta[lid] = (max(lt, al), min(lt + d_l, au))

    max_d = max((int(v) for v in uncertainty_us.values()), default=0)
    # Gather blocks from SQLite WAL covering the alert's packet window
    blk_rows = store.db.execute(
        "SELECT g, lo, hi, nav FROM blocks WHERE h IS ? AND p IS ? AND lo <= ? AND hi >= ? ORDER BY lo, hi, g",
        (ah, ap, au + max_d + d2, al - w2),
    ).fetchall()
    owner_blocks: dict[int, list[list[int]]] = {lid: [] for lid in lids}
    for gid, blo, bhi, nav_blob in blk_rows:
        slots = list(SUB_SLOT.iter_unpack(nav_blob))
        t_blob, = store.db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
        ts = decode_times(t_blob, int(blo), int(bhi), len(slots), store.time_codec)
        by_owner: dict[int, list[int]] = {}
        for (nid, _port, _, _, _), t_val in zip(slots, ts):
            ow = pkt_owner.get(int(nid))
            if ow is not None:
                by_owner.setdefault(ow, []).append(int(t_val))
        for ow, tlist in by_owner.items():
            owner_blocks[ow].append(tlist)

    results = {}
    for lid, blks in owner_blocks.items():
        if not blks or lid not in log_meta:
            continue
        alpha, omega = log_meta[lid]
        branches, stats = run_c2_cluster_certify(alpha, omega, w2, d2, blks)
        results[lid] = {"branches": branches, "stats": stats}
    return results


def _find_duckdb_so() -> str:
    import _duckdb
    return str(_duckdb.__file__)


class R14ConfigurableDuckPlan:
    """Native C DuckDB runner with configurable `threads` and `memory_limit` (MB)."""
    _PROJ_MAP = {"P1": 1, "P1+C2": 2, "P2": 3}

    def __init__(self, db_path: Path, sql: str, proj: str, *, threads: int = 1, memory_mb: int = 64):
        if _R14 is None:
            raise RuntimeError("_witness_r14_ext.so not loaded")
        mode = self._PROJ_MAP[proj]
        lib_path = _find_duckdb_so()
        self._p = _R14.r14_duck_open_cfg(
            lib_path.encode("utf-8"),
            str(Path(db_path).resolve()).encode("utf-8"),
            sql.encode("utf-8"),
            int(mode), int(threads), int(memory_mb),
        )
        if not self._p:
            raise RuntimeError(f"r14_duck_open_cfg failed (threads={threads}, mem={memory_mb}MB)")
        self._out = _CR14DuckOut()

    def close(self):
        if self._p:
            _R14.r14_duck_close(self._p)
            self._p = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query(self, aid: int) -> tuple[int, int, int, int, int]:
        rc = _R14.r14_duck_query_cfg(self._p, int(aid), C.byref(self._out))
        if rc != 0:
            raise RuntimeError(f"r14_duck_query_cfg rc={rc}")
        o = self._out
        return (int(o.status), int(o.n_lids), int(o.n_edges), int(o.n_groups), int(o.digest))
