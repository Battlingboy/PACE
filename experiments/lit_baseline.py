"""Python ctypes wrapper for Native C11 Bucketed-HINT^m and LIT (SIGMOD 2024) Baselines."""
from __future__ import annotations

import array
import ctypes
from pathlib import Path

HERE = Path(__file__).resolve().parent


class _CLitQueryOut(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("n_buckets", ctypes.c_int64),
        ("n_canonical_edges", ctypes.c_int64),
        ("n_groups", ctypes.c_int64),
        ("total_set_edges", ctypes.c_int64),
        ("grp_checksum", ctypes.c_int64),
    ]


_LIB = None


def _load_lit_lib():
    global _LIB
    if _LIB is not None:
        return _LIB
    so = HERE / "lit_witness.so"
    if not so.is_file():
        raise FileNotFoundError(f"Missing {so}; compile lit_witness.c first")
    lib = ctypes.CDLL(str(so))
    lib.lit_create.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
    lib.lit_create.restype = ctypes.c_void_p
    lib.lit_free.argtypes = [ctypes.c_void_p]
    lib.lit_free.restype = None
    lib.lit_append_batch.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int, ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
        ctypes.c_int, ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
        ctypes.c_int, ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
    ]
    lib.lit_append_batch.restype = ctypes.c_double
    lib.lit_query.argtypes = [
        ctypes.c_void_p, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64,
        ctypes.c_int, ctypes.c_int64, ctypes.POINTER(_CLitQueryOut),
    ]
    lib.lit_query.restype = ctypes.c_int
    lib.lit_ram_bytes.argtypes = [ctypes.c_void_p]
    lib.lit_ram_bytes.restype = ctypes.c_size_t
    _LIB = lib
    return lib


class LitWitnessBaseline:
    """Native C11 LIT (live_cap>0) or Bucketed-HINT^m (live_cap=0, bucketed=1) engine."""

    def __init__(self, *, bucketed: bool = False, live_cap: int = 128, m_bits: int = 10):
        self._lib = _load_lit_lib()
        self._h = self._lib.lit_create(1 if bucketed else 0, int(live_cap), int(m_bits))
        self._out = _CLitQueryOut()
        self._host_map: dict[str, int] = {}
        self._peer_map: dict[str, int] = {}

    def close(self):
        if self._h:
            self._lib.lit_free(self._h)
            self._h = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _hid(self, h):
        if h is None or h == "":
            return -1
        v = self._host_map.get(h)
        if v is None:
            v = len(self._host_map)
            self._host_map[h] = v
        return v

    def _pid(self, p):
        if p is None or p == "":
            return -1
        v = self._peer_map.get(p)
        if v is None:
            v = len(self._peer_map)
            self._peer_map[p] = v
        return v

    def append_rows(self, rows, widths: dict[str, int], *, force_seal: bool = False) -> float:
        a_ids, a_ts = array.array("q"), array.array("q")
        a_hs, a_ps = array.array("i"), array.array("i")
        l_ids, l_ss, l_es = array.array("q"), array.array("q"), array.array("q")
        l_hs, l_ps, l_pts = array.array("i"), array.array("i"), array.array("i")
        p_ids, p_ts = array.array("q"), array.array("q")
        p_hs, p_ps, p_pts = array.array("i"), array.array("i"), array.array("i")

        for rid, kind, source, t, peer, host, port, *_ in rows:
            if kind == "alert":
                a_ids.append(rid); a_ts.append(t)
                a_hs.append(self._hid(host)); a_ps.append(self._pid(peer))
            elif kind == "log":
                if widths and source not in widths:
                    continue
                d = widths[source] if widths else 0
                l_ids.append(rid); l_ss.append(t); l_es.append(t + d)
                l_hs.append(self._hid(host)); l_ps.append(self._pid(peer))
                l_pts.append(-1 if port is None else int(port))
            elif kind == "net":
                p_ids.append(rid); p_ts.append(t)
                p_hs.append(self._hid(host)); p_ps.append(self._pid(peer))
                p_pts.append(-1 if port is None else int(port))

        def pq(a): return (ctypes.c_int64 * len(a)).from_buffer(a) if len(a) else None
        def pi(a): return (ctypes.c_int * len(a)).from_buffer(a) if len(a) else None

        return float(self._lib.lit_append_batch(
            self._h,
            len(a_ids), pq(a_ids), pq(a_ts), pi(a_hs), pi(a_ps),
            len(l_ids), pq(l_ids), pq(l_ss), pq(l_es), pi(l_hs), pi(l_ps), pi(l_pts),
            len(p_ids), pq(p_ids), pq(p_ts), pi(p_hs), pi(p_ps), pi(p_pts),
            1 if force_seal else 0,
        ))

    def query_p1c2(self, aid: int, window: int, slack: int) -> tuple[int, int, int]:
        rc = self._lib.lit_query(self._h, int(aid), int(window), int(slack), 0, 0, ctypes.byref(self._out))
        if rc != 0:
            raise RuntimeError(f"lit_query P1+C2 failed rc={rc}")
        o = self._out
        return int(o.n_canonical_edges), int(o.n_groups), int(o.grp_checksum)

    def query_set_count(self, aid: int, window: int, slack: int, max_set_edges: int = 50_000_000) -> tuple[int, int]:
        rc = self._lib.lit_query(self._h, int(aid), int(window), int(slack), 1, int(max_set_edges), ctypes.byref(self._out))
        return int(rc), int(self._out.total_set_edges)

    @property
    def ram_bytes(self) -> int:
        return int(self._lib.lit_ram_bytes(self._h))
