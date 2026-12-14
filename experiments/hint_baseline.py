"""Python ctypes wrapper for the C11 In-Memory HINT^m (SIGMOD 2022) Witness Baseline."""
import array
import ctypes
from pathlib import Path
import sqlite3
import struct

HERE = Path(__file__).resolve().parent


class _CHintQueryOut(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("n_lids", ctypes.c_int64),
        ("lids", ctypes.POINTER(ctypes.c_int64)),
        ("n_edges", ctypes.c_int64),
        ("edges", ctypes.POINTER(ctypes.c_int64)),
        ("n_groups", ctypes.c_int64),
        ("groups", ctypes.POINTER(ctypes.c_int64)),
        ("total_set_edges", ctypes.c_int64),
    ]


def _load_hint_lib():
    so_path = HERE / "hint_witness.so"
    if not so_path.is_file():
        raise FileNotFoundError(f"Missing {so_path}; compile hint_witness.c first")
    lib = ctypes.CDLL(str(so_path))
    lib.hint_engine_build.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int64),
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
    ]
    lib.hint_engine_build.restype = ctypes.c_void_p
    lib.hint_engine_free.argtypes = [ctypes.c_void_p]
    lib.hint_engine_free.restype = None
    lib.hint_engine_ram_bytes.argtypes = [ctypes.c_void_p]
    lib.hint_engine_ram_bytes.restype = ctypes.c_size_t
    lib.hint_engine_build_ms.argtypes = [ctypes.c_void_p]
    lib.hint_engine_build_ms.restype = ctypes.c_double
    lib.hint_engine_query.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.c_int,
        ctypes.c_int64,
        ctypes.POINTER(_CHintQueryOut),
    ]
    lib.hint_engine_query.restype = ctypes.c_int
    return lib


class HintWitnessBaseline:
    """In-memory C11 HINT^m baseline built from raw evidence rows or an upgraded witness SQLite store."""

    def __init__(self, handle: int, lib):
        self._handle = handle
        self._lib = lib
        self._out = _CHintQueryOut()

    @classmethod
    def from_evidence_rows(cls, rows, widths: dict, m_bits: int = 12):
        lib = _load_hint_lib()
        host_map = {}
        peer_map = {}

        def hid_of(h):
            if h is None or h == "":
                return -1
            idx = host_map.get(h)
            if idx is None:
                idx = len(host_map)
                host_map[h] = idx
            return idx

        def pid_of(p):
            if p is None or p == "":
                return -1
            idx = peer_map.get(p)
            if idx is None:
                idx = len(peer_map)
                peer_map[p] = idx
            return idx

        a_ids, a_ts, a_hs, a_ps = array.array("q"), array.array("q"), array.array("i"), array.array("i")
        l_ids, l_ss, l_es = array.array("q"), array.array("q"), array.array("q")
        l_hs, l_ps, l_pts = array.array("i"), array.array("i"), array.array("i")
        p_ids, p_ts = array.array("q"), array.array("q")
        p_hs, p_ps, p_pts = array.array("i"), array.array("i"), array.array("i")

        for rid, kind, source, t, peer, host, port, *_ in rows:
            if kind == "alert":
                a_ids.append(rid)
                a_ts.append(t)
                a_hs.append(hid_of(host))
                a_ps.append(pid_of(peer))
            elif kind == "log":
                if widths and source not in widths:
                    continue
                d = widths[source] if widths else 0
                l_ids.append(rid)
                l_ss.append(t)
                l_es.append(t + d)
                l_hs.append(hid_of(host))
                l_ps.append(pid_of(peer))
                l_pts.append(-1 if port is None else int(port))
            elif kind == "net":
                p_ids.append(rid)
                p_ts.append(t)
                p_hs.append(hid_of(host))
                p_ps.append(pid_of(peer))
                p_pts.append(-1 if port is None else int(port))

        def ptr_q(arr):
            if not arr:
                return None
            return (ctypes.c_int64 * len(arr)).from_buffer(arr)

        def ptr_i(arr):
            if not arr:
                return None
            return (ctypes.c_int * len(arr)).from_buffer(arr)

        handle = lib.hint_engine_build(
            len(host_map),
            len(a_ids), ptr_q(a_ids), ptr_q(a_ts), ptr_i(a_hs), ptr_i(a_ps),
            len(l_ids), ptr_q(l_ids), ptr_q(l_ss), ptr_q(l_es), ptr_i(l_hs), ptr_i(l_ps), ptr_i(l_pts),
            len(p_ids), ptr_q(p_ids), ptr_q(p_ts), ptr_i(p_hs), ptr_i(p_ps), ptr_i(p_pts),
            int(m_bits),
        )
        if not handle:
            raise RuntimeError("hint_engine_build returned NULL")
        return cls(handle, lib)

    @classmethod
    def from_source_sqlite(cls, sqlite_path: Path, widths: dict, m_bits: int = 12):
        con = sqlite3.connect(f"file:{Path(sqlite_path).resolve()}?mode=ro", uri=True)
        try:
            rows = con.execute("SELECT id, kind, source, t, peer, host, port FROM evidence").fetchall()
        finally:
            con.close()
        return cls.from_evidence_rows(rows, widths, m_bits=m_bits)

    @property
    def ram_bytes(self) -> int:
        return int(self._lib.hint_engine_ram_bytes(self._handle))

    @property
    def build_ms(self) -> float:
        return float(self._lib.hint_engine_build_ms(self._handle))

    def close(self):
        if self._handle:
            self._lib.hint_engine_free(self._handle)
            self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def query_raw(self, aid: int, window: int, slack: int, mode: int = 0, max_set_edges: int = 50_000_000):
        """Low-overhead C11 call returning `(status, n_lids, n_edges, n_groups, total_set_edges)` without Python tuple unpacking."""
        rc = self._lib.hint_engine_query(
            self._handle, int(aid), int(window), int(slack), int(mode), int(max_set_edges), ctypes.byref(self._out)
        )
        o = self._out
        return rc, int(o.n_lids), int(o.n_edges), int(o.n_groups), int(o.total_set_edges)

    def query_p1(self, aid: int, window: int, slack: int):
        rc = self._lib.hint_engine_query(
            self._handle, int(aid), int(window), int(slack), 0, 0, ctypes.byref(self._out)
        )
        if rc == 1:
            raise KeyError(aid)
        if rc != 0:
            raise RuntimeError(f"hint_engine_query P1 failed rc={rc}")
        o = self._out
        nl = int(o.n_lids)
        lids = list(struct.unpack(f"={nl}q", ctypes.string_at(o.lids, nl * 8))) if nl else []
        ne = int(o.n_edges)
        edges = list(struct.iter_unpack("=2q", ctypes.string_at(o.edges, ne * 16))) if ne else []
        return lids, edges

    def query_p2(self, aid: int, window: int, slack: int):
        rc = self._lib.hint_engine_query(
            self._handle, int(aid), int(window), int(slack), 1, 0, ctypes.byref(self._out)
        )
        if rc == 1:
            raise KeyError(aid)
        if rc != 0:
            raise RuntimeError(f"hint_engine_query P2 failed rc={rc}")
        o = self._out
        nl = int(o.n_lids)
        lids = list(struct.unpack(f"={nl}q", ctypes.string_at(o.lids, nl * 8))) if nl else []
        ne = int(o.n_edges)
        intervals = list(struct.iter_unpack("=4q", ctypes.string_at(o.edges, ne * 32))) if ne else []
        ng = int(o.n_groups)
        groups = []
        if ng:
            for lid, glo, ghi, jnt in struct.iter_unpack("=4q", ctypes.string_at(o.groups, ng * 32)):
                groups.append((lid, glo, ghi) if jnt else (lid, None, None))
        return lids, intervals, groups

    def query_p1c2_groups(self, aid: int, window: int, slack: int):
        """FFI-symmetric C11 P1+C2 summary query returning `(lids, n_packets, groups)` without per-packet tuple unpacking."""
        rc = self._lib.hint_engine_query(
            self._handle, int(aid), int(window), int(slack), 3, 0, ctypes.byref(self._out)
        )
        if rc == 1:
            raise KeyError(aid)
        if rc != 0:
            raise RuntimeError(f"hint_engine_query P1+C2 failed rc={rc}")
        o = self._out
        nl = int(o.n_lids)
        lids = list(struct.unpack(f"={nl}q", ctypes.string_at(o.lids, nl * 8))) if nl else []
        ng = int(o.n_groups)
        groups = []
        if ng:
            for lid, glo, ghi, jnt in struct.iter_unpack("=4q", ctypes.string_at(o.groups, ng * 32)):
                groups.append((lid, glo, ghi) if jnt else (lid, None, None))
        return lids, int(o.n_edges), groups

    def query_parent_sets(self, aid: int, window: int, slack: int, max_set_edges: int = 50_000_000):
        rc = self._lib.hint_engine_query(
            self._handle, int(aid), int(window), int(slack), 2, int(max_set_edges), ctypes.byref(self._out)
        )
        if rc == 1:
            raise KeyError(aid)
        o = self._out
        ne = int(o.n_edges)
        pairs = list(struct.iter_unpack("=2q", ctypes.string_at(o.edges, ne * 16))) if ne else []
        return rc, int(o.total_set_edges), pairs
