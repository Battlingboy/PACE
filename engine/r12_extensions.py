"""Python ctypes wrapper for R12 Native C11 Extensions (`_witness_r12_ext.so`):
  1. General Asymmetric C2 Multi-Branch Greedy Piercing (`r12_query_c2_general`)
  2. Direct Factorized DAG Analytical Operators (`r12_dag_analytics`: COUNT, GROUP BY, Top-K, Semijoin)
"""
from __future__ import annotations

import array
import ctypes
from pathlib import Path

HERE = Path(__file__).resolve().parent


class _RC2BranchRow(ctypes.Structure):
    _fields_ = [
        ("parent_id", ctypes.c_int64),
        ("branch_idx", ctypes.c_int64),
        ("witness_instant", ctypes.c_int64),
        ("joint_lo", ctypes.c_int64),
        ("joint_hi", ctypes.c_int64),
        ("pkt_count", ctypes.c_int64),
    ]


class _RC2Result(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("block_visits", ctypes.c_int64),
        ("certified_blocks", ctypes.c_int64),
        ("straddle_owner_blocks", ctypes.c_int64),
        ("straddle_branch_blocks", ctypes.c_int64),
        ("decoded_timestamps", ctypes.c_int64),
        ("total_packets", ctypes.c_int64),
        ("total_groups", ctypes.c_int64),
        ("total_branches", ctypes.c_int64),
        ("max_branches_in_group", ctypes.c_int64),
        ("n_rows", ctypes.c_int),
        ("rows", ctypes.POINTER(_RC2BranchRow)),
    ]


class _RDagOut(ctypes.Structure):
    _fields_ = [
        ("total_edges", ctypes.c_int64),
        ("max_unit_degree", ctypes.c_int64),
        ("sum_unit_degrees", ctypes.c_int64),
        ("distinct_parent_logs", ctypes.c_int64),
        ("flat_group_rows", ctypes.c_int64),
        ("top_log_ids", ctypes.c_int64 * 10),
        ("top_log_counts", ctypes.c_int64 * 10),
        ("top_unit_ids", ctypes.c_int64 * 10),
        ("top_unit_counts", ctypes.c_int64 * 10),
        ("semijoin_filtered_edges", ctypes.c_int64),
        ("semijoin_nonempty_units", ctypes.c_int64),
        ("semijoin_top_log_id", ctypes.c_int64),
        ("semijoin_top_log_count", ctypes.c_int64),
    ]


_LIB = None


def _load_r12_lib():
    global _LIB
    if _LIB is not None:
        return _LIB
    so = HERE / "_witness_r12_ext.so"
    if not so.is_file():
        raise FileNotFoundError(f"Missing {so}; compile _witness_r12_ext.c first")
    lib = ctypes.CDLL(str(so))
    lib.r12_open.argtypes = [ctypes.c_char_p, ctypes.c_int]
    lib.r12_open.restype = ctypes.c_void_p
    lib.r12_close.argtypes = [ctypes.c_void_p]
    lib.r12_close.restype = None
    lib.r12_query_c2_general.argtypes = [
        ctypes.c_void_p, ctypes.c_int64,
        ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64,
        ctypes.c_int, ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_int64),
        ctypes.c_int, ctypes.POINTER(_RC2Result),
    ]
    lib.r12_query_c2_general.restype = ctypes.c_int
    lib.r12_dag_analytics.argtypes = [
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.c_int, ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.c_int, ctypes.POINTER(ctypes.c_int64),
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(_RDagOut),
    ]
    lib.r12_dag_analytics.restype = ctypes.c_int
    lib.r12_dag_stream_verify.argtypes = [
        ctypes.c_int, ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.c_int, ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.c_int, ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
    ]
    lib.r12_dag_stream_verify.restype = ctypes.c_int
    _LIB = lib
    return lib


class R12C2Engine:
    """Native C11 General Asymmetric C2 Multi-Branch Engine over UnifiedWitnessStore."""

    def __init__(self, path: Path | str, cache_kib: int = 65536):
        self._lib = _load_r12_lib()
        self._h = self._lib.r12_open(str(Path(path).resolve()).encode("utf-8"), int(cache_kib))
        if not self._h:
            raise RuntimeError(f"r12_open failed for {path}")
        self._res = _RC2Result()

    def close(self):
        if self._h:
            self._lib.r12_close(self._h)
            self._h = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query_c2_general(self, aid: int, W1: int, D1: int, W2: int, D2: int,
                         widths: dict[str, int] | None = None, *, block_certified: bool = True) -> dict:
        widths = widths or {}
        names = [k.encode("utf-8") for k in widths]
        vals = [int(widths[k]) for k in widths]
        n_src = len(names)
        c_names = (ctypes.c_char_p * n_src)(*names) if n_src else None
        c_vals = (ctypes.c_int64 * n_src)(*vals) if n_src else None
        rc = self._lib.r12_query_c2_general(
            self._h, int(aid), int(W1), int(D1), int(W2), int(D2),
            n_src, c_names, c_vals, 1 if block_certified else 0, ctypes.byref(self._res),
        )
        if rc != 0:
            raise RuntimeError(f"r12_query_c2_general failed rc={rc}")
        r = self._res
        branches = [
            (
                int(r.rows[i].parent_id),
                int(r.rows[i].branch_idx),
                int(r.rows[i].witness_instant),
                int(r.rows[i].joint_lo),
                int(r.rows[i].joint_hi),
                int(r.rows[i].pkt_count),
            )
            for i in range(r.n_rows)
        ]
        return {
            "branches": branches,
            "block_visits": int(r.block_visits),
            "certified_blocks": int(r.certified_blocks),
            "straddle_owner_blocks": int(r.straddle_owner_blocks),
            "straddle_branch_blocks": int(r.straddle_branch_blocks),
            "decoded_timestamps": int(r.decoded_timestamps),
            "total_packets": int(r.total_packets),
            "total_groups": int(r.total_groups),
            "total_branches": int(r.total_branches),
            "max_branches_in_group": int(r.max_branches_in_group),
        }


def run_dag_analytics(dag_arrays: dict, filter_lids: array.array | list[int], op_mask: int = 15,
                      *, out_bkt_weights: array.array | None = None,
                      out_flat_lids: array.array | None = None,
                      out_flat_weights: array.array | None = None) -> dict:
    """Run direct factorized DAG operators Q1-Q4 (and optional flat per-log Q2 emit) in native C11."""
    lib = _load_r12_lib()
    f_arr = filter_lids if isinstance(filter_lids, array.array) else array.array("q", sorted(filter_lids))

    def pq(a: array.array | None):
        return (ctypes.c_int64 * len(a)).from_buffer(a) if (a is not None and len(a)) else None

    n_bkts = len(dag_arrays["bkt_offs"])
    if out_bkt_weights is None and (op_mask & 2):
        out_bkt_weights = array.array("q", [0]) * n_bkts
    if (op_mask & 16) and (out_flat_lids is None or out_flat_weights is None):
        n_l = len(dag_arrays["bkt_lids"])
        out_flat_lids = array.array("q", [0]) * n_l
        out_flat_weights = array.array("q", [0]) * n_l

    out = _RDagOut()
    rc = lib.r12_dag_analytics(
        len(dag_arrays["unit_ids"]),
        pq(dag_arrays["unit_ids"]),
        pq(dag_arrays["unit_counts"]),
        pq(dag_arrays["unit_bkt_offs"]),
        pq(dag_arrays["unit_bkt_cnts"]),
        pq(dag_arrays["link_bkt_idx"]),
        n_bkts,
        pq(dag_arrays["bkt_offs"]),
        pq(dag_arrays["bkt_cnts"]),
        pq(dag_arrays["bkt_lids"]),
        len(f_arr),
        pq(f_arr),
        int(op_mask),
        pq(out_bkt_weights),
        pq(out_flat_lids),
        pq(out_flat_weights),
        ctypes.byref(out),
    )
    if rc != 0:
        raise RuntimeError(f"r12_dag_analytics failed rc={rc}")
    return {
        "total_edges": int(out.total_edges),
        "max_unit_degree": int(out.max_unit_degree),
        "sum_unit_degrees": int(out.sum_unit_degrees),
        "distinct_parent_logs": int(out.distinct_parent_logs),
        "flat_group_rows": int(out.flat_group_rows),
        "bkt_weights": out_bkt_weights,
        "flat_lids": out_flat_lids,
        "flat_weights": out_flat_weights,
        "top_logs": [(int(out.top_log_ids[i]), int(out.top_log_counts[i])) for i in range(10) if out.top_log_counts[i] > 0],
        "top_units": [(int(out.top_unit_ids[i]), int(out.top_unit_counts[i])) for i in range(10) if out.top_unit_counts[i] > 0],
        "semijoin_filtered_edges": int(out.semijoin_filtered_edges),
        "semijoin_nonempty_units": int(out.semijoin_nonempty_units),
        "semijoin_top_log": (int(out.semijoin_top_log_id), int(out.semijoin_top_log_count)),
    }


def run_dag_stream_verify(dag_arrays: dict, filter_lids: array.array | list[int]) -> tuple[int, int]:
    """Stream every edge of the DAG in native C11 for exact verification & speedup baseline."""
    lib = _load_r12_lib()
    f_arr = filter_lids if isinstance(filter_lids, array.array) else array.array("q", sorted(filter_lids))

    def pq(a: array.array):
        return (ctypes.c_int64 * len(a)).from_buffer(a) if len(a) else None

    tot = ctypes.c_int64(0)
    filt = ctypes.c_int64(0)
    lib.r12_dag_stream_verify(
        len(dag_arrays["unit_counts"]),
        pq(dag_arrays["unit_counts"]),
        pq(dag_arrays["unit_bkt_offs"]),
        pq(dag_arrays["unit_bkt_cnts"]),
        pq(dag_arrays["link_bkt_idx"]),
        len(dag_arrays["bkt_offs"]),
        pq(dag_arrays["bkt_offs"]),
        pq(dag_arrays["bkt_cnts"]),
        pq(dag_arrays["bkt_lids"]),
        len(f_arr),
        pq(f_arr),
        ctypes.byref(tot),
        ctypes.byref(filt),
    )
    return int(tot.value), int(filt.value)
