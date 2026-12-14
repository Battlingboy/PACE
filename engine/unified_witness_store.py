"""Unified Epoch-Tagged, Port-Homogeneous, Sub-Chunk Isolated Witness Storage & Query Engine (v4 / R7).

Key architectural mechanisms:
1. Port-homogeneous 64-slot block partitioning (`(h, p, port_norm)`) + byte-adaptive 4-slot
   physical sub-chunk isolation (`blockchunk(chunk_id INTEGER PRIMARY KEY, codec, body)` where
   `chunk_id = (g << 8) | sub_ix`) + deterministic per-kind preset-dictionary raw-DEFLATE
   `textbody(id, codec, raw)` (`dict_meta(kind_id, zdict)`).
2. Full covering indexes (`blocks_directory` including inline `dir_ids`, `log_guard_hpt`, and
   `log_hp_t` covering `port, s, id, epoch`) eliminating B-tree table-page probes during log
   equivalence-bucket aggregation and certified block scans.
3. Native C11 execution kernel (`_witness_accel.so`, ABI v7) with Temporal Equivalence Buckets,
   zero-probe certified directory scans, C11 parent-group intersection (`C2`), factorized
   block-certificate projection, and C11 factorized/materialized complete feasible-parent sets,
   with bit-identical pure-Python fallback.
4. Full C1-C4 contract operator suite (`query`, `query_factorized`, `query_c2_branches`,
   `query_c4_skew` with directory-certified extremal boundary skipping) and snapshot-safe
   epoch retention (`drop_epochs_before`).
"""
import array
import bisect
import collections
import ctypes
import hashlib
import json
import math
import os
import re
import sqlite3
import struct
import sys
import time
import zlib
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from engine import MAX_BLOCK_SPAN, MAX_BYTES, MAX_GROUP, WINDOW, span_bound
from empty_guard import (
    TEXT_CODEC_RAW,
    TEXT_CODEC_ZLIB_ALERT,
    TEXT_CODEC_ZLIB_LOG,
    TEXT_CODEC_ZLIB_STANDALONE,
    TEXT_CODEC_ZSTD_ALERT,
    TEXT_CODEC_ZSTD_LOG,
    TEXT_CODEC_ZSTD_STANDALONE,
    TEXT_KIND_ALERT,
    TEXT_KIND_LOG,
    ZDICT_MAX_BYTES,
    ZSTD_LIB,
    decode_text_payload,
    train_text_dictionary,
    zstd_compress_row,
)
from pcap_contract import FORMATS, SLOT, pcap_time, encode_times, decode_times
from pcap_witness import Parent, ParentRuns, merged_ranges

# Slim slot inside 64-frame directory block: (id: int64, port: int32, sub_ix: uint16, sub_off: uint32, length: uint32)
SUB_SLOT = struct.Struct("<qiHII")
DEFAULT_SUB_GROUP = 4
SUBCHUNK_TARGET_BYTES = 1024
SUBCHUNK_MAX_SLOTS = 16
LOG_BUCKET_US = 1_000_000

SQLITE_MIN = -(1 << 63)
SQLITE_MAX = (1 << 63) - 1

# Default LODO-calibrated linear cost-model parameters (microseconds):
DEFAULT_ROUTER_PARAMS = (1.8, 6.0, 4.0, 0.25)


class EpochDroppedError(LookupError):
    """Raised when querying an as_of_epoch older than the store's retained epoch floor."""


def _sql_tick(value: int) -> int:
    """Clamp integer arithmetic bound to signed 64-bit SQLite integer range."""
    return max(SQLITE_MIN, min(value, SQLITE_MAX))


def _compute_groups_py(intervals):
    groups = {}
    for _, parent, left, right in intervals:
        if parent in groups:
            lo, hi = groups[parent]
            left, right = max(lo, left), min(hi, right)
        groups[parent] = (left, right)
    return [
        (parent, lo, hi) if lo <= hi else (parent, None, None)
        for parent, (lo, hi) in sorted(groups.items())
    ]


# ==================== Native C Accelerator Binding (ABI v7) ====================
class _CWResult(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("pinned_epoch", ctypes.c_int64),
        ("n_lids", ctypes.c_int64),
        ("lids", ctypes.POINTER(ctypes.c_int64)),
        ("n_edges", ctypes.c_int64),
        ("edge_pairs", ctypes.POINTER(ctypes.c_int64)),
        ("int_quads", ctypes.POINTER(ctypes.c_int64)),
        ("n_groups", ctypes.c_int64),
        ("grp_quads", ctypes.POINTER(ctypes.c_int64)),
        ("n_bruns", ctypes.c_int64),
        ("brun_quints", ctypes.POINTER(ctypes.c_int64)),
        ("out_bytes", ctypes.c_int64),
        ("digest", ctypes.c_char * 65),
        ("dir_probe_us", ctypes.c_double),
        ("used_covering", ctypes.c_int64),
        ("b_dir", ctypes.c_int64),
        ("b_uncert", ctypes.c_int64),
        ("block_visits", ctypes.c_int64),
        ("skipped_blocks", ctypes.c_int64),
        ("exact_blocks", ctypes.c_int64),
        ("exact_bytes", ctypes.c_int64),
        ("nav_bytes", ctypes.c_int64),
        ("body_blocks", ctypes.c_int64),
        ("subchunks_read", ctypes.c_int64),
        ("comp_bytes_decompressed", ctypes.c_int64),
        ("uncomp_bytes_decompressed", ctypes.c_int64),
        ("pager_misses", ctypes.c_int64),
        ("pager_hits", ctypes.c_int64),
        ("nav_certified_blocks", ctypes.c_int64),
        ("directory_id_bytes", ctypes.c_int64),
        ("empty_shortcuts", ctypes.c_int64),
        ("equiv_buckets", ctypes.c_int64),
    ]


class _CParentSetResult(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("pinned_epoch", ctypes.c_int64),
        ("total_streams", ctypes.c_int64),
        ("total_edges", ctypes.c_int64),
        ("n_buckets", ctypes.c_int64),
        ("block_visits", ctypes.c_int64),
        ("certified_blocks", ctypes.c_int64),
        ("exact_blocks", ctypes.c_int64),
        ("n_streams", ctypes.c_int64),
        ("stream_nids", ctypes.POINTER(ctypes.c_int64)),
        ("stream_times", ctypes.POINTER(ctypes.c_int64)),
        ("stream_offs", ctypes.POINTER(ctypes.c_int64)),
        ("stream_cnts", ctypes.POINTER(ctypes.c_int64)),
        ("n_parents", ctypes.c_int64),
        ("par_lids", ctypes.POINTER(ctypes.c_int64)),
        ("par_sids", ctypes.POINTER(ctypes.c_int64)),
        ("par_obs", ctypes.POINTER(ctypes.c_int64)),
        ("par_los", ctypes.POINTER(ctypes.c_int64)),
        ("par_his", ctypes.POINTER(ctypes.c_int64)),
        ("n_cert_units", ctypes.c_int64),
        ("unit_kinds", ctypes.POINTER(ctypes.c_int64)),
        ("unit_ids", ctypes.POINTER(ctypes.c_int64)),
        ("unit_counts", ctypes.POINTER(ctypes.c_int64)),
        ("unit_bkt_offs", ctypes.POINTER(ctypes.c_int64)),
        ("unit_bkt_cnts", ctypes.POINTER(ctypes.c_int64)),
        ("n_unit_bkts", ctypes.c_int64),
        ("unit_bkts", ctypes.POINTER(ctypes.c_int64)),
        ("bkt_obs", ctypes.POINTER(ctypes.c_int64)),
        ("bkt_log_offs", ctypes.POINTER(ctypes.c_int64)),
        ("bkt_log_cnts", ctypes.POINTER(ctypes.c_int64)),
        ("n_bkt_logs", ctypes.c_int64),
        ("bkt_log_lids", ctypes.POINTER(ctypes.c_int64)),
    ]


class _CFactorizedMetrics(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("total_streams", ctypes.c_int64),
        ("total_edges", ctypes.c_int64),
        ("n_buckets", ctypes.c_int64),
        ("n_bkt_logs", ctypes.c_int64),
        ("n_cert_units", ctypes.c_int64),
        ("n_unit_bkts", ctypes.c_int64),
        ("factorized_ram_bytes", ctypes.c_int64),
        ("explicit_pair_bytes", ctypes.c_int64),
        ("cert_ms", ctypes.c_double),
        ("degree_agg_ms", ctypes.c_double),
        ("unpacked_sample_edges", ctypes.c_int64),
        ("unpack_sample_ms", ctypes.c_double),
        ("unpack_checksum", ctypes.c_uint64),
    ]


class _CC4Result(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("pinned_epoch", ctypes.c_int64),
        ("weak_survives", ctypes.c_int),
        ("strong_survives", ctypes.c_int),
        ("max_strong_budget_us", ctypes.c_double),
        ("has_max_strong", ctypes.c_int),
        ("max_strong_attained", ctypes.c_int),
        ("max_weak_budget_us", ctypes.c_double),
        ("has_max_weak", ctypes.c_int),
        ("max_weak_attained", ctypes.c_int),
        ("candidate_blocks", ctypes.c_int64),
        ("visited_blocks", ctypes.c_int64),
        ("certified_blocks", ctypes.c_int64),
        ("decoded_blocks", ctypes.c_int64),
        ("decoded_timestamps", ctypes.c_int64),
        ("metadata_bytes", ctypes.c_int64),
        ("log_units", ctypes.c_int64),
    ]


def _load_native_accel():
    if os.environ.get("WITNESS_DISABLE_NATIVE") == "1":
        return None
    so_path = HERE / "_witness_accel.so"
    if not so_path.is_file():
        return None
    try:
        lib = ctypes.CDLL(str(so_path))
        if lib.waccel_version() != 10 or lib.waccel_init() != 0:
            return None
        lib.wstore_open.argtypes = [ctypes.c_char_p, ctypes.c_int]
        lib.wstore_open.restype = ctypes.c_void_p
        lib.wstore_close.argtypes = [ctypes.c_void_p]
        lib.wstore_close.restype = None
        lib.wstore_reset_pager_stats.argtypes = [ctypes.c_void_p]
        lib.wstore_reset_pager_stats.restype = None
        lib.wstore_configure_fast.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int64,
            ctypes.POINTER(ctypes.c_double),
        ]
        lib.wstore_configure_fast.restype = ctypes.c_int
        lib.wstore_query_fast.argtypes = [ctypes.c_void_p, ctypes.c_int64]
        lib.wstore_query_fast.restype = ctypes.POINTER(_CWResult)
        lib.wstore_query.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int64,
            ctypes.POINTER(ctypes.c_double),
        ]
        lib.wstore_query.restype = ctypes.POINTER(_CWResult)
        lib.wresult_free.argtypes = [ctypes.POINTER(_CWResult)]
        lib.wresult_free.restype = None

        lib.wstore_query_parent_sets.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.c_int64,
        ]
        lib.wstore_query_parent_sets.restype = ctypes.POINTER(_CParentSetResult)
        lib.wpset_free.argtypes = [ctypes.POINTER(_CParentSetResult)]
        lib.wpset_free.restype = None

        lib.wstore_factorized_ps_metrics.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int64,
            ctypes.c_int64,
            ctypes.POINTER(_CFactorizedMetrics),
        ]
        lib.wstore_factorized_ps_metrics.restype = ctypes.c_int

        lib.wstore_query_c4.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.c_int,
            ctypes.c_double,
            ctypes.c_int,
            ctypes.c_int64,
            ctypes.c_int64,
            ctypes.c_int64,
            ctypes.c_int64,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
        ]
        lib.wstore_query_c4.restype = ctypes.POINTER(_CC4Result)
        lib.wc4_free.argtypes = [ctypes.POINTER(_CC4Result)]
        lib.wc4_free.restype = None
        return lib
    except (AttributeError, OSError):
        return None


_ACCEL = _load_native_accel()


class ConnectionProxy:
    """Thin proxy over sqlite3.Connection tracking active trace/authorizer callbacks."""
    __slots__ = ("_conn", "_trace_active")

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn
        self._trace_active = False

    def set_trace_callback(self, fn):
        self._trace_active = fn is not None
        return self._conn.set_trace_callback(fn)

    @property
    def in_transaction(self):
        return self._conn.in_transaction

    def execute(self, *args):
        return self._conn.execute(*args)

    def executemany(self, *args):
        return self._conn.executemany(*args)

    def executescript(self, *args):
        return self._conn.executescript(*args)

    def commit(self):
        return self._conn.commit()

    def rollback(self):
        return self._conn.rollback()

    def close(self):
        return self._conn.close()

    def __enter__(self):
        return self._conn.__enter__()

    def __exit__(self, exc_type, exc_val, exc_tb):
        return self._conn.__exit__(exc_type, exc_val, exc_tb)

    def __getattr__(self, name):
        return getattr(self._conn, name)


@dataclass(frozen=True, order=True)
class WindowParent(Parent):
    window: int
    slack: int

    def feasible(self, packet_time):
        return (_sql_tick(max(self.earliest, packet_time - self.slack)),
                _sql_tick(min(self.latest, packet_time + self.window)))


def _packet_window(observed, record_id, precision, alert_time, clock, window, slack):
    end = observed + precision
    earliest = max(observed, alert_time - window)
    latest = min(end, alert_time + slack)
    if earliest > latest:
        return None
    parent = WindowParent(observed, record_id, earliest, latest, window, slack)
    if clock == "certain":
        if earliest != observed or latest != end:
            return None
        return parent, end - window, observed + slack
    return parent, earliest - window, latest + slack


def encode_subchunk(raw_part: bytes):
    """Compress a single sub-chunk independently (codec 1 = zlib, 0 = verbatim)."""
    comp = zlib.compress(raw_part, 1)
    if len(comp) < len(raw_part):
        return 1, comp
    return 0, raw_part


def pack_subchunks(chunks_bytes):
    """Pack k compressed sub-chunks with a small header (retained for legacy compatibility & chunk replay)."""
    k = len(chunks_bytes)
    hdr = bytearray(struct.pack("<H", k))
    payload = bytearray()
    meta = []
    for raw_part in chunks_bytes:
        flag, part = encode_subchunk(raw_part)
        payload.extend(part)
        meta.append((flag, len(payload)))
    for flag, end_off in meta:
        hdr.extend(struct.pack("<BI", flag, end_off))
    return bytes(hdr + payload)


def unpack_selected_subchunks(blob, needed_sub_indices):
    """Decompress ONLY the requested sub-chunk indices from a legacy packed blockbody."""
    (k,) = struct.unpack_from("<H", blob, 0)
    meta_off = 2
    hdr_end = 2 + 5 * k
    starts_ends = []
    prev = 0
    for ix in range(k):
        flag, end_off = struct.unpack_from("<BI", blob, meta_off + 5 * ix)
        starts_ends.append((flag, hdr_end + prev, hdr_end + end_off))
        prev = end_off
    out = {}
    comp_bytes_read = 0
    uncomp_bytes = 0
    for ix in needed_sub_indices:
        flag, s, e = starts_ends[ix]
        part = blob[s:e]
        comp_bytes_read += len(part)
        dec = zlib.decompress(part) if flag else part
        uncomp_bytes += len(dec)
        out[ix] = dec
    return out, comp_bytes_read, uncomp_bytes


def _encode_id_deltas(sorted_ids: list[int]) -> bytes | None:
    """Encode sorted distinct int64 IDs as unsigned LEB128 deltas from `sorted_ids[0]` (None if contiguous)."""
    cnt = len(sorted_ids)
    if cnt <= 1 or (sorted_ids[-1] - sorted_ids[0] == cnt - 1):
        return None
    buf = bytearray()
    prev = sorted_ids[0]
    for cur in sorted_ids[1:]:
        d = cur - prev
        prev = cur
        while d >= 0x80:
            buf.append((d & 0x7F) | 0x80)
            d >>= 7
        buf.append(d)
    return bytes(buf)


class UnifiedWitnessStore:
    def __init__(self, db, sub_group: int = DEFAULT_SUB_GROUP, *,
                 db_path: str = None, cache_kib: int = 2048,
                 router_params: tuple = DEFAULT_ROUTER_PARAMS,
                 use_native: bool = True, max_group: int = MAX_GROUP):
        self.db = db if isinstance(db, ConnectionProxy) else ConnectionProxy(db)
        row = self.db.execute("SELECT header, retain_time, time_codec, sub_group FROM store_meta").fetchone()
        self.header = row[0]
        self.retain_time = bool(row[1])
        self.time_codec = row[2]
        self.sub_group = int(row[3])
        self.max_group = int(max_group)
        self.fmt = FORMATS[self.header[:4]] if self.header else None
        self.router_params = tuple(float(x) for x in router_params)
        self._router_c = (ctypes.c_double * 4)(*self.router_params)

        table_sql = {
            r[0]: (r[1] or "")
            for r in self.db.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")
        }
        self.has_blockchunk = "blockchunk" in table_sql
        self.blockchunk_packed = self.has_blockchunk and ("chunk_id" in table_sql["blockchunk"])
        self.has_blockbody = "blockbody" in table_sql
        self.has_cov_meta = "cov_meta" in table_sql
        self.has_retention = "retention_meta" in table_sql
        self.has_log_buckets = "log_buckets" in table_sql
        self.has_log_buckets_v2 = self.has_log_buckets and ("ids_blob" in table_sql["log_buckets"])
        self.has_covering = "pkt_cov" in table_sql
        self.has_dict_meta = "dict_meta" in table_sql
        self.has_text_codec = "codec" in table_sql.get("textbody", "")
        self._zdicts = {}
        self._zstd_state = {}
        self._zstd_cctx = None
        self._zstd_cdicts = {}
        if self.has_dict_meta:
            for kid, zd in self.db.execute("SELECT kind_id, zdict FROM dict_meta"):
                self._zdicts[int(kid)] = bytes(zd)

        self._cov_cache = None
        self._uncert_c_cache = {}
        self._source_names_cache = None
        self._db_path = db_path
        self._cache_kib = cache_kib
        self._native = None
        if use_native and _ACCEL is not None and db_path is not None:
            self._native = _ACCEL.wstore_open(db_path.encode("utf-8"), int(cache_kib))

    @property
    def native_enabled(self) -> bool:
        return self._native is not None

    @classmethod
    def create(cls, path: Path, global_header: bytes = b"", retain_time: bool = True,
               time_codec: str = "varint", sub_group: int = DEFAULT_SUB_GROUP,
               cache_kib: int = 2048, use_blockchunk: bool = True,
               max_group: int = MAX_GROUP, enable_log_buckets: bool = True,
               enable_text_compression: bool = True):
        path = Path(path)
        for suf in ("", "-wal", "-shm"):
            Path(str(path) + suf).unlink(missing_ok=True)
        db = sqlite3.connect(str(path))
        db.execute("PRAGMA page_size=4096")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute(f"PRAGMA cache_size=-{cache_kib}")
        db.execute("PRAGMA mmap_size=0")
        body_ddl = (
            """CREATE TABLE blockchunk(
                   chunk_id INTEGER PRIMARY KEY,
                   codec INTEGER NOT NULL,
                   body BLOB NOT NULL
               );"""
            if use_blockchunk
            else "CREATE TABLE blockbody(g INTEGER PRIMARY KEY, body BLOB NOT NULL);"
        )
        dict_ddl = "CREATE TABLE dict_meta(kind_id INTEGER PRIMARY KEY, zdict BLOB NOT NULL);" if enable_text_compression else ""
        text_ddl = (
            "CREATE TABLE textbody(id INTEGER PRIMARY KEY, codec INTEGER NOT NULL, raw BLOB NOT NULL);"
            if enable_text_compression
            else "CREATE TABLE textbody(id INTEGER PRIMARY KEY, raw BLOB NOT NULL);"
        )
        bkt_ddl = (
            """CREATE TABLE log_buckets(
                   h TEXT NOT NULL,
                   p_is_null INTEGER NOT NULL,
                   p TEXT NOT NULL,
                   t INTEGER NOT NULL,
                   port INTEGER NOT NULL,
                   s INTEGER NOT NULL,
                   min_id INTEGER NOT NULL,
                   max_id INTEGER NOT NULL,
                   row_count INTEGER NOT NULL,
                   min_epoch INTEGER NOT NULL,
                   max_epoch INTEGER NOT NULL,
                   ids_blob BLOB,
                   PRIMARY KEY(h, p_is_null, p, t, port, s)
               );
               CREATE INDEX log_buckets_ht ON log_buckets(h, t);"""
            if enable_log_buckets
            else ""
        )
        with db:
            db.executescript(f"""
                CREATE TABLE store_meta(
                    header BLOB NOT NULL,
                    retain_time INTEGER NOT NULL,
                    time_codec TEXT NOT NULL,
                    sub_group INTEGER NOT NULL
                );
                CREATE TABLE retention_meta(min_retained_epoch INTEGER NOT NULL);
                INSERT INTO retention_meta VALUES(1);
                CREATE TABLE clock(epoch INTEGER PRIMARY KEY, rows_added INTEGER NOT NULL);
                CREATE TABLE receipts(token TEXT PRIMARY KEY, epoch INTEGER UNIQUE, contents BLOB NOT NULL);
                CREATE TABLE identities(id INTEGER PRIMARY KEY);
                CREATE TABLE sources(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
                {dict_ddl}

                CREATE TABLE alarm(
                    id INTEGER PRIMARY KEY,
                    t INTEGER NOT NULL,
                    h TEXT,
                    p TEXT,
                    port INTEGER,
                    s INTEGER NOT NULL,
                    epoch INTEGER NOT NULL
                );
                CREATE TABLE log(
                    id INTEGER PRIMARY KEY,
                    t INTEGER NOT NULL,
                    h TEXT,
                    p TEXT,
                    port INTEGER,
                    s INTEGER NOT NULL,
                    epoch INTEGER NOT NULL
                );
                CREATE INDEX log_hp_t ON log(h, t, p, port, s, id, epoch);

                {bkt_ddl}
                {text_ddl}

                CREATE TABLE spans(
                    h TEXT NOT NULL,
                    p TEXT NOT NULL,
                    span INTEGER NOT NULL,
                    min_epoch INTEGER NOT NULL,
                    PRIMARY KEY(h, p, span)
                ) WITHOUT ROWID;

                CREATE TABLE blocks(
                    g INTEGER PRIMARY KEY,
                    h TEXT,
                    p TEXT,
                    span INTEGER NOT NULL,
                    lo INTEGER NOT NULL,
                    hi INTEGER NOT NULL,
                    epoch INTEGER NOT NULL,
                    nav BLOB NOT NULL
                );
                CREATE INDEX blocks_starts ON blocks(h, p, span, lo, hi, epoch, g);

                {body_ddl}
                CREATE TABLE exact(g INTEGER PRIMARY KEY, t BLOB NOT NULL);
            """)
            db.execute("INSERT INTO store_meta VALUES(?,?,?,?)",
                       (global_header, int(retain_time), time_codec, int(sub_group)))
        return cls(db, sub_group=sub_group, db_path=str(path.resolve()),
                   cache_kib=cache_kib, use_native=False, max_group=max_group)

    @classmethod
    def open(cls, path: Path, readonly: bool = True, cache_kib: int = 2048,
             router_params: tuple = DEFAULT_ROUTER_PARAMS, use_native: bool = True,
             immutable: bool = False):
        resolved = Path(path).resolve()
        if readonly:
            uri = resolved.as_uri() + ("?mode=ro&immutable=1" if immutable else "?mode=ro")
        else:
            uri = resolved.as_uri() + "?mode=rw"
        db = sqlite3.connect(uri, uri=True)
        db.execute(f"PRAGMA cache_size=-{cache_kib}")
        db.execute("PRAGMA mmap_size=0")
        db.execute("PRAGMA temp_store=MEMORY")
        return cls(db, db_path=uri if readonly else str(resolved),
                   cache_kib=cache_kib, router_params=router_params,
                   use_native=(use_native and readonly))

    def close(self):
        if self._native is not None:
            _ACCEL.wstore_close(self._native)
            self._native = None
        if ZSTD_LIB is not None:
            for cd in self._zstd_cdicts.values():
                if cd:
                    ZSTD_LIB.ZSTD_freeCDict(cd)
            self._zstd_cdicts.clear()
            if self._zstd_cctx:
                ZSTD_LIB.ZSTD_freeCCtx(self._zstd_cctx)
                self._zstd_cctx = None
            for k, v in list(self._zstd_state.items()):
                if k == "_dctx" and v:
                    ZSTD_LIB.ZSTD_freeDCtx(v)
                elif isinstance(k, tuple) and k[0] == "_ddict" and v:
                    ZSTD_LIB.ZSTD_freeDDict(v)
            self._zstd_state.clear()
        self.db.close()

    def decode_text(self, codec: int, blob: bytes) -> bytes:
        return decode_text_payload(self.db, self._zdicts, codec, blob, self._zstd_state)

    def _encode_text_batch(self, text_triples):
        """Encode `(id, kind_id, raw)` rows with pre-digested ZSTD dictionaries (or raw-DEFLATE fallback)."""
        if not self.has_text_codec:
            return [(rid, raw) for rid, _, raw in text_triples]
        use_zstd = ZSTD_LIB is not None
        if use_zstd and not self._zstd_cctx:
            self._zstd_cctx = ZSTD_LIB.ZSTD_createCCtx()
        dict_id_map = (
            {TEXT_KIND_ALERT: TEXT_CODEC_ZSTD_ALERT, TEXT_KIND_LOG: TEXT_CODEC_ZSTD_LOG}
            if use_zstd
            else {TEXT_KIND_ALERT: TEXT_CODEC_ZLIB_ALERT, TEXT_KIND_LOG: TEXT_CODEC_ZLIB_LOG}
        )
        standalone_codec = TEXT_CODEC_ZSTD_STANDALONE if use_zstd else TEXT_CODEC_ZLIB_STANDALONE

        if self.has_dict_meta:
            by_kind = {TEXT_KIND_ALERT: [], TEXT_KIND_LOG: []}
            for _, kid, raw in text_triples:
                if len(raw) >= 48:
                    by_kind[kid].append(raw)
            for kid, payloads in by_kind.items():
                did = dict_id_map[kid]
                if did not in self._zdicts and len(payloads) >= 16 and sum(len(x) for x in payloads) >= 2048:
                    _, zdict = train_text_dictionary(payloads, use_zstd=use_zstd)
                    if zdict:
                        self.db.execute("INSERT OR REPLACE INTO dict_meta VALUES(?,?)", (did, zdict))
                        self._zdicts[did] = zdict

        out = []
        for rid, kid, raw in text_triples:
            if len(raw) < 48:
                out.append((rid, TEXT_CODEC_RAW, raw))
                continue
            did = dict_id_map[kid]
            zdict = self._zdicts.get(did)
            if use_zstd:
                if zdict is not None:
                    cdict = self._zstd_cdicts.get(did)
                    if not cdict:
                        cdict = ZSTD_LIB.ZSTD_createCDict(zdict, len(zdict), 3)
                        self._zstd_cdicts[did] = cdict
                    comp = zstd_compress_row(raw, self._zstd_cctx, cdict, 3)
                    if comp is not None and len(comp) + 4 < len(raw):
                        out.append((rid, did, comp))
                        continue
                else:
                    comp = zstd_compress_row(raw, self._zstd_cctx, None, 3)
                    if comp is not None and len(comp) + 4 < len(raw):
                        out.append((rid, standalone_codec, comp))
                        continue
            else:
                if zdict is not None:
                    c = zlib.compressobj(6, zlib.DEFLATED, -15, zdict=zdict)
                    comp = c.compress(raw) + c.flush()
                    if len(comp) + 4 < len(raw):
                        out.append((rid, did, comp))
                        continue
                else:
                    c = zlib.compressobj(6, zlib.DEFLATED, -15)
                    comp = c.compress(raw) + c.flush()
                    if len(comp) + 4 < len(raw):
                        out.append((rid, standalone_codec, comp))
                        continue
            out.append((rid, TEXT_CODEC_RAW, raw))
        return out

    @staticmethod
    def _directory_summary(nav):
        slots = list(SUB_SLOT.iter_unpack(nav))
        ids = sorted(row[0] for row in slots)
        base = ids[0]
        port = slots[0][1] if all(row[1] == slots[0][1] for row in slots) else None
        if ids[-1] - base == len(ids) - 1:
            return len(ids), base, port, 0, None
        width = ((ids[-1] - base).bit_length() + 7) // 8
        return len(ids), base, port, width, b"".join((i - base).to_bytes(width, "little") for i in ids)

    def build_directory_summaries(self):
        """Install the full covering directory index (including inline `dir_ids`) and covering peer-log index atomically."""
        self.db.execute("BEGIN IMMEDIATE")
        with self.db:
            columns = {row[1] for row in self.db.execute("PRAGMA table_info(blocks)")}
            for name, kind in (("dir_n", "INTEGER"), ("dir_base", "INTEGER"),
                               ("dir_port", "INTEGER"), ("dir_width", "INTEGER"), ("dir_ids", "BLOB")):
                if name not in columns:
                    self.db.execute(f"ALTER TABLE blocks ADD COLUMN {name} {kind}")
            statement = "UPDATE blocks SET dir_n=?,dir_base=?,dir_port=?,dir_width=?,dir_ids=? WHERE g=?"
            last = 0
            count = 0
            while True:
                rows = self.db.execute("SELECT g,nav FROM blocks WHERE g>? AND dir_n IS NULL "
                                       "ORDER BY g LIMIT 512", (last,)).fetchall()
                if not rows:
                    break
                self.db.executemany(statement, ((*self._directory_summary(nav), gid) for gid, nav in rows))
                last = rows[-1][0]
                count += len(rows)
            self.db.execute("CREATE INDEX IF NOT EXISTS blocks_directory ON blocks"
                            "(h,p,span,lo,hi,epoch,g,dir_n,dir_base,dir_port,dir_width,dir_ids)")
            from indexed_empty_guard import install_index
            install_index(self.db)
        return count

    def build_cold_covering_index(self, up_to_epoch: int = None):
        """Atomically (re)build optional in-database cold covering B-tree up to `up_to_epoch`."""
        if up_to_epoch is not None and (type(up_to_epoch) is not int or up_to_epoch < 0):
            raise ValueError("up_to_epoch must be a nonnegative integer")
        t0 = time.perf_counter()
        self.db.execute("BEGIN IMMEDIATE")
        with self.db:
            head, = self.db.execute("SELECT coalesce(max(epoch), 0) FROM clock").fetchone()
            max_ep = head if up_to_epoch is None else min(up_to_epoch, head)
            self.db.execute("DROP TABLE IF EXISTS pkt_cov")
            self.db.execute("DROP TABLE IF EXISTS cov_meta")
            self.db.execute(f"""
                CREATE TABLE pkt_cov(
                    h TEXT NOT NULL,
                    p TEXT NOT NULL,
                    t INTEGER NOT NULL,
                    port INTEGER NOT NULL,
                    id INTEGER NOT NULL,
                    epoch INTEGER NOT NULL,
                    g INTEGER NOT NULL,
                    sub_ix INTEGER NOT NULL,
                    sub_off INTEGER NOT NULL,
                    length INTEGER NOT NULL,
                    PRIMARY KEY(h, p, t, id),
                    CONSTRAINT covering_prefix CHECK(epoch <= {max_ep})
                ) WITHOUT ROWID
            """)
            rows_to_insert = []
            for g, h, p, lo, hi, ep, nav in self.db.execute(
                "SELECT g, h, p, lo, hi, epoch, nav FROM blocks WHERE epoch <= ? AND h IS NOT NULL AND p IS NOT NULL",
                (max_ep,),
            ):
                slots = list(SUB_SLOT.iter_unpack(nav))
                t_blob, = self.db.execute("SELECT t FROM exact WHERE g=?", (g,)).fetchone()
                ts = decode_times(t_blob, lo, hi, len(slots), self.time_codec)
                for (nid, port, sub_ix, sub_off, length), pkt_t in zip(slots, ts):
                    rows_to_insert.append((h, p, pkt_t, port, nid, ep, g, sub_ix, sub_off, length))
                    if len(rows_to_insert) >= 16384:
                        self.db.executemany("INSERT INTO pkt_cov VALUES(?,?,?,?,?,?,?,?,?,?)", rows_to_insert)
                        rows_to_insert.clear()
            if rows_to_insert:
                self.db.executemany("INSERT INTO pkt_cov VALUES(?,?,?,?,?,?,?,?,?,?)", rows_to_insert)
            self.db.execute("CREATE TABLE cov_meta(covered_epoch INTEGER NOT NULL)")
            self.db.execute("INSERT INTO cov_meta VALUES(?)", (max_ep,))
        self.has_covering = True
        self.has_cov_meta = True
        self._cov_cache = None
        return time.perf_counter() - t0

    def extend_cold_covering_index(self, up_to_epoch: int = None):
        """Incrementally seal newly committed epochs `(prev_ep, target_ep]` into `pkt_cov`."""
        if up_to_epoch is not None and (type(up_to_epoch) is not int or up_to_epoch < 0):
            raise ValueError("up_to_epoch must be a nonnegative integer")
        t0 = time.perf_counter()
        self.db.execute("BEGIN IMMEDIATE")
        with self.db:
            head, = self.db.execute("SELECT coalesce(max(epoch), 0) FROM clock").fetchone()
            target_ep = head if up_to_epoch is None else min(up_to_epoch, head)
            has_tbl = self.db.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='pkt_cov'"
            ).fetchone()
            has_meta = self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cov_meta'"
            ).fetchone()
            if not has_tbl or ("CONSTRAINT covering_prefix" in (has_tbl[0] or "")) or not has_meta:
                prev_ep = 0
                if not has_tbl:
                    self.db.execute("""
                        CREATE TABLE pkt_cov(
                            h TEXT NOT NULL, p TEXT NOT NULL, t INTEGER NOT NULL,
                            port INTEGER NOT NULL, id INTEGER NOT NULL, epoch INTEGER NOT NULL,
                            g INTEGER NOT NULL, sub_ix INTEGER NOT NULL, sub_off INTEGER NOT NULL,
                            length INTEGER NOT NULL, PRIMARY KEY(h, p, t, id)
                        ) WITHOUT ROWID
                    """)
                    self.db.execute("DROP TABLE IF EXISTS cov_meta")
                    self.db.execute("CREATE TABLE cov_meta(covered_epoch INTEGER NOT NULL)")
                    self.db.execute("INSERT INTO cov_meta VALUES(0)")
                else:
                    self.db.rollback()
                    self.create_incremental_covering_index(up_to_epoch=target_ep)
                    return time.perf_counter() - t0
            else:
                prev_ep, = self.db.execute("SELECT covered_epoch FROM cov_meta LIMIT 1").fetchone()
                if target_ep <= prev_ep:
                    return time.perf_counter() - t0

            rows_to_insert = []
            for g, h, p, lo, hi, ep, nav in self.db.execute(
                "SELECT g, h, p, lo, hi, epoch, nav FROM blocks WHERE epoch > ? AND epoch <= ? AND h IS NOT NULL AND p IS NOT NULL",
                (prev_ep, target_ep),
            ):
                slots = list(SUB_SLOT.iter_unpack(nav))
                t_blob, = self.db.execute("SELECT t FROM exact WHERE g=?", (g,)).fetchone()
                ts = decode_times(t_blob, lo, hi, len(slots), self.time_codec)
                for (nid, port, sub_ix, sub_off, length), pkt_t in zip(slots, ts):
                    rows_to_insert.append((h, p, pkt_t, port, nid, ep, g, sub_ix, sub_off, length))
                    if len(rows_to_insert) >= 16384:
                        self.db.executemany("INSERT INTO pkt_cov VALUES(?,?,?,?,?,?,?,?,?,?)", rows_to_insert)
                        rows_to_insert.clear()
            if rows_to_insert:
                self.db.executemany("INSERT INTO pkt_cov VALUES(?,?,?,?,?,?,?,?,?,?)", rows_to_insert)
            self.db.execute("UPDATE cov_meta SET covered_epoch=?", (target_ep,))
        self.has_covering = True
        self.has_cov_meta = True
        self._cov_cache = None
        return time.perf_counter() - t0

    def create_incremental_covering_index(self, up_to_epoch: int = None):
        """Create an extensible `pkt_cov` + `cov_meta` structure supporting O(delta) `extend_cold_covering_index`."""
        self.db.execute("BEGIN IMMEDIATE")
        with self.db:
            self.db.execute("DROP TABLE IF EXISTS pkt_cov")
            self.db.execute("DROP TABLE IF EXISTS cov_meta")
            self.db.execute("""
                CREATE TABLE pkt_cov(
                    h TEXT NOT NULL, p TEXT NOT NULL, t INTEGER NOT NULL,
                    port INTEGER NOT NULL, id INTEGER NOT NULL, epoch INTEGER NOT NULL,
                    g INTEGER NOT NULL, sub_ix INTEGER NOT NULL, sub_off INTEGER NOT NULL,
                    length INTEGER NOT NULL, PRIMARY KEY(h, p, t, id)
                ) WITHOUT ROWID
            """)
            self.db.execute("CREATE TABLE cov_meta(covered_epoch INTEGER NOT NULL)")
            self.db.execute("INSERT INTO cov_meta VALUES(0)")
        self.has_covering = True
        self.has_cov_meta = True
        self._cov_cache = None
        return self.extend_cold_covering_index(up_to_epoch=up_to_epoch)

    def drop_epochs_before(self, min_retained_epoch: int) -> dict:
        """Retire sealed historical epochs `< min_retained_epoch` cleanly across all epoch-tagged tables."""
        if type(min_retained_epoch) is not int or min_retained_epoch < 1:
            raise ValueError("min_retained_epoch must be a positive integer")
        self.db.execute("BEGIN IMMEDIATE")
        with self.db:
            if not self.has_retention:
                self.db.execute("CREATE TABLE IF NOT EXISTS retention_meta(min_retained_epoch INTEGER NOT NULL)")
                if not self.db.execute("SELECT 1 FROM retention_meta").fetchone():
                    self.db.execute("INSERT INTO retention_meta VALUES(1)")
                self.has_retention = True
            cur_min, = self.db.execute("SELECT min_retained_epoch FROM retention_meta").fetchone()
            new_min = max(cur_min, min_retained_epoch)
            old_gids = []
            old_nids = []
            for g, nav in self.db.execute("SELECT g, nav FROM blocks WHERE epoch < ?", (new_min,)):
                old_gids.append(g)
                old_nids.extend(slot[0] for slot in SUB_SLOT.iter_unpack(nav))
            old_tids = (
                [i for i, in self.db.execute("SELECT id FROM log WHERE epoch < ?", (new_min,))]
                + [i for i, in self.db.execute("SELECT id FROM alarm WHERE epoch < ?", (new_min,))]
            )
            for off in range(0, len(old_gids), 480):
                part = old_gids[off:off + 480]
                qs = ",".join("?" for _ in part)
                if self.has_blockchunk:
                    if self.blockchunk_packed:
                        self.db.executemany(
                            "DELETE FROM blockchunk WHERE chunk_id BETWEEN ? AND ?",
                            [((g << 8), (g << 8) | 255) for g in part],
                        )
                    else:
                        self.db.execute(f"DELETE FROM blockchunk WHERE g IN ({qs})", part)
                if self.has_blockbody:
                    self.db.execute(f"DELETE FROM blockbody WHERE g IN ({qs})", part)
                self.db.execute(f"DELETE FROM exact WHERE g IN ({qs})", part)
            for off in range(0, len(old_nids), 480):
                part = old_nids[off:off + 480]
                qs = ",".join("?" for _ in part)
                self.db.execute(f"DELETE FROM identities WHERE id IN ({qs})", part)
            for off in range(0, len(old_tids), 480):
                part = old_tids[off:off + 480]
                qs = ",".join("?" for _ in part)
                self.db.execute(f"DELETE FROM textbody WHERE id IN ({qs})", part)
                self.db.execute(f"DELETE FROM identities WHERE id IN ({qs})", part)
            self.db.execute("DELETE FROM blocks WHERE epoch < ?", (new_min,))
            self.db.execute("DELETE FROM log WHERE epoch < ?", (new_min,))
            self.db.execute("DELETE FROM alarm WHERE epoch < ?", (new_min,))
            if self.has_covering:
                self.db.execute("DELETE FROM pkt_cov WHERE epoch < ?", (new_min,))
            if old_gids:
                self.db.execute("""
                    DELETE FROM spans WHERE min_epoch < ? AND NOT EXISTS (
                        SELECT 1 FROM blocks b
                        WHERE b.h = spans.h AND b.p = spans.p AND b.span = spans.span
                    )
                """, (new_min,))
                self.db.execute("""
                    UPDATE spans SET min_epoch = (
                        SELECT min(b.epoch) FROM blocks b
                        WHERE b.h = spans.h AND b.p = spans.p AND b.span = spans.span
                    ) WHERE min_epoch < ?
                """, (new_min,))
            if self.has_log_buckets_v2:
                self.db.execute("DELETE FROM log_buckets WHERE max_epoch < ?", (new_min,))
                straddlers = self.db.execute(
                    "SELECT h, p_is_null, p, t, port, s FROM log_buckets WHERE min_epoch < ?",
                    (new_min,),
                ).fetchall()
                for bh, bp_null, bp, bt, bpt, bs in straddlers:
                    rem = self.db.execute(
                        """SELECT id, epoch FROM log
                           WHERE h=? AND t=? AND ((?=1 AND p IS NULL) OR (?=0 AND p=?))
                             AND ((?=-1 AND port IS NULL) OR (?!=-1 AND port=?)) AND s=?
                           ORDER BY id""",
                        (bh, bt, bp_null, bp_null, bp, bpt, bpt, bpt, bs),
                    ).fetchall()
                    if not rem:
                        self.db.execute(
                            "DELETE FROM log_buckets WHERE h=? AND p_is_null=? AND p=? AND t=? AND port=? AND s=?",
                            (bh, bp_null, bp, bt, bpt, bs),
                        )
                    else:
                        rem_ids = [r[0] for r in rem]
                        rem_eps = [r[1] for r in rem]
                        min_ep, max_ep = min(rem_eps), max(rem_eps)
                        iblob = _encode_id_deltas(rem_ids) if min_ep == max_ep else None
                        self.db.execute(
                            """UPDATE log_buckets SET min_id=?, max_id=?, row_count=?, min_epoch=?, max_epoch=?, ids_blob=?
                               WHERE h=? AND p_is_null=? AND p=? AND t=? AND port=? AND s=?""",
                            (rem_ids[0], rem_ids[-1], len(rem_ids), min_ep, max_ep, iblob,
                             bh, bp_null, bp, bt, bpt, bs),
                        )
            elif self.has_log_buckets:
                self.db.execute("DELETE FROM log_buckets WHERE max_epoch < ?", (new_min,))
                straddlers = self.db.execute(
                    "SELECT h, p, port, s_bucket FROM log_buckets WHERE min_epoch < ?",
                    (new_min,),
                ).fetchall()
                for bh, bp, bpt, sb in straddlers:
                    t_lo = sb * LOG_BUCKET_US
                    t_hi = t_lo + LOG_BUCKET_US - 1
                    if bpt == -1:
                        agg = self.db.execute(
                            "SELECT min(id), count(*), min(epoch), max(epoch) FROM log "
                            "WHERE h=? AND p=? AND port IS NULL AND t BETWEEN ? AND ?",
                            (bh, bp, t_lo, t_hi),
                        ).fetchone()
                    else:
                        agg = self.db.execute(
                            "SELECT min(id), count(*), min(epoch), max(epoch) FROM log "
                            "WHERE h=? AND p=? AND port=? AND t BETWEEN ? AND ?",
                            (bh, bp, bpt, t_lo, t_hi),
                        ).fetchone()
                    if not agg or not agg[1]:
                        self.db.execute(
                            "DELETE FROM log_buckets WHERE h=? AND p=? AND port=? AND s_bucket=?",
                            (bh, bp, bpt, sb),
                        )
                    else:
                        self.db.execute(
                            "UPDATE log_buckets SET min_id=?, row_count=?, min_epoch=?, max_epoch=? "
                            "WHERE h=? AND p=? AND port=? AND s_bucket=?",
                            (agg[0], agg[1], agg[2], agg[3], bh, bp, bpt, sb),
                        )
            self.db.execute("UPDATE retention_meta SET min_retained_epoch=?", (new_min,))
        return {
            "min_retained_epoch": new_min,
            "dropped_blocks": len(old_gids),
            "dropped_packets": len(old_nids),
            "dropped_text_rows": len(old_tids),
        }

    def checkpoint_truncate(self):
        """Truncate WAL completely to 0 bytes for zero-WAL historical auditing verification."""
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def compact_pages(self):
        """Pack B-tree pages after multi-epoch non-monotonic ID ingestion, then restore zero-WAL mode."""
        self.checkpoint_truncate()
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("VACUUM")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.checkpoint_truncate()

    def _write_block(self, h, p, items, epoch: int, directory=False):
        nav = bytearray()
        sub_chunks = []
        cur_sub = bytearray()
        sub_ix = 0
        in_sub_cnt = 0
        sg = self.sub_group
        adaptive = sg >= 4
        for t, nid, port, raw, _ in items:
            cut = (
                ((in_sub_cnt >= sg and len(cur_sub) >= SUBCHUNK_TARGET_BYTES) or in_sub_cnt >= max(sg, SUBCHUNK_MAX_SLOTS))
                if adaptive
                else (in_sub_cnt == sg)
            )
            if cut:
                sub_chunks.append(bytes(cur_sub))
                cur_sub = bytearray()
                sub_ix += 1
                in_sub_cnt = 0
            nav.extend(SUB_SLOT.pack(nid, -1 if port is None else port, sub_ix, len(cur_sub), len(raw)))
            cur_sub.extend(raw)
            in_sub_cnt += 1
        if cur_sub or not sub_chunks:
            sub_chunks.append(bytes(cur_sub))

        lo, hi = items[0][0], items[-1][0]
        span = span_bound(hi - lo)
        values = (h, p, span, lo, hi, epoch, bytes(nav))
        if directory:
            g = self.db.execute("INSERT INTO blocks(h,p,span,lo,hi,epoch,nav,dir_n,dir_base,"
                                "dir_port,dir_width,dir_ids) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                                (*values, *self._directory_summary(nav))).lastrowid
        else:
            g = self.db.execute("INSERT INTO blocks(h,p,span,lo,hi,epoch,nav) VALUES(?,?,?,?,?,?,?)",
                                values).lastrowid
        if h is not None and p is not None:
            self.db.execute(
                """INSERT INTO spans(h,p,span,min_epoch) VALUES(?,?,?,?)
                   ON CONFLICT(h,p,span) DO UPDATE SET min_epoch=min(min_epoch, excluded.min_epoch)""",
                (h, p, span, epoch),
            )
        if self.has_blockchunk:
            chunk_rows = []
            if self.blockchunk_packed:
                for six, raw_part in enumerate(sub_chunks):
                    codec, blob = encode_subchunk(raw_part)
                    chunk_rows.append(((g << 8) | six, codec, blob))
                self.db.executemany("INSERT INTO blockchunk VALUES(?,?,?)", chunk_rows)
            else:
                for six, raw_part in enumerate(sub_chunks):
                    codec, blob = encode_subchunk(raw_part)
                    chunk_rows.append((g, six, codec, blob))
                self.db.executemany("INSERT INTO blockchunk VALUES(?,?,?,?)", chunk_rows)
        else:
            packed_body = pack_subchunks(sub_chunks)
            self.db.execute("INSERT INTO blockbody VALUES(?,?)", (g, packed_body))
        if self.retain_time:
            t_blob = encode_times([r[0] for r in items], lo, hi, self.time_codec)
            self.db.execute("INSERT INTO exact VALUES(?,?)", (g, t_blob))

    def append(self, token: str, rows):
        rows = list(rows)
        fp = hashlib.sha256()
        for r in rows:
            i, kind, source, t, peer, h, port, raw = r
            if port is not None and (type(port) is not int or port < 0):
                raise ValueError("port must be a nonnegative integer or None")
            meta = json.dumps([i, kind, source, t, peer, h, port], separators=(",", ":")).encode()
            fp.update(struct.pack("<QQ", len(meta), len(raw)))
            fp.update(meta)
            fp.update(raw)
        digest = fp.digest()

        self.db.execute("BEGIN IMMEDIATE")
        try:
            ex = self.db.execute("SELECT epoch, contents FROM receipts WHERE token=?", (token,)).fetchone()
            if ex:
                if ex[1] != digest:
                    raise ValueError("idempotency token conflict")
                self.db.commit()
                return ex[0]
            epoch, = self.db.execute("SELECT coalesce(max(epoch), 0) + 1 FROM clock").fetchone()
            self.db.executemany("INSERT INTO identities VALUES(?)", ((r[0],) for r in rows))
            self.db.executemany("INSERT OR IGNORE INTO sources(name) VALUES(?)",
                                ((s,) for s in sorted({r[2] for r in rows})))
            sources = dict(self.db.execute("SELECT name, id FROM sources"))
            self._source_names_cache = None
            groups = collections.defaultdict(list)
            text_triples = []
            log_rows = []
            alarm_rows = []
            bucket_agg = collections.defaultdict(list) if self.has_log_buckets_v2 else {}
            for i, kind, source, t, p, h, port, raw in rows:
                sid = sources[source]
                if kind == "net":
                    port_norm = -1 if port is None else int(port)
                    groups[(h, p, port_norm)].append((t, i, port, raw, sid))
                elif kind == "log":
                    log_rows.append((i, t, h, p, port, sid, epoch))
                    text_triples.append((i, TEXT_KIND_LOG, raw))
                    if self.has_log_buckets_v2:
                        if h is not None and h != "":
                            bkey = (h, 1 if p is None else 0, "" if p is None else p, t,
                                    -1 if port is None else int(port), sid)
                            bucket_agg[bkey].append(i)
                    elif self.has_log_buckets and h is not None and p is not None:
                        bkey = (h, p, -1 if port is None else port, t // LOG_BUCKET_US)
                        cur = bucket_agg.get(bkey)
                        if cur is None:
                            bucket_agg[bkey] = [i, 1]
                        else:
                            if i < cur[0]:
                                cur[0] = i
                            cur[1] += 1
                else:
                    alarm_rows.append((i, t, h, p, port, sid, epoch))
                    text_triples.append((i, TEXT_KIND_ALERT, raw))
            if log_rows:
                log_rows.sort(key=lambda r: r[0])
                self.db.executemany("INSERT INTO log VALUES(?,?,?,?,?,?,?)", log_rows)
            if bucket_agg and self.has_log_buckets_v2:
                bkt_rows = []
                for (bh, bp_null, bp, bt, bpt, bs), id_list in bucket_agg.items():
                    id_list.sort()
                    bkt_rows.append((
                        bh, bp_null, bp, bt, bpt, bs,
                        id_list[0], id_list[-1], len(id_list), epoch, epoch,
                        _encode_id_deltas(id_list),
                    ))
                self.db.executemany(
                    """INSERT INTO log_buckets(h,p_is_null,p,t,port,s,min_id,max_id,row_count,min_epoch,max_epoch,ids_blob)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(h,p_is_null,p,t,port,s) DO UPDATE SET
                           min_id=min(min_id, excluded.min_id),
                           max_id=max(max_id, excluded.max_id),
                           row_count=row_count + excluded.row_count,
                           min_epoch=min(min_epoch, excluded.min_epoch),
                           max_epoch=max(max_epoch, excluded.max_epoch),
                           ids_blob=NULL""",
                    bkt_rows,
                )
            elif bucket_agg and self.has_log_buckets:
                self.db.executemany(
                    """INSERT INTO log_buckets(h,p,port,s_bucket,min_id,row_count,min_epoch,max_epoch)
                       VALUES(?,?,?,?,?,?,?,?)
                       ON CONFLICT(h,p,port,s_bucket) DO UPDATE SET
                           min_id=min(min_id, excluded.min_id),
                           row_count=row_count + excluded.row_count,
                           min_epoch=min(min_epoch, excluded.min_epoch),
                           max_epoch=max(max_epoch, excluded.max_epoch)""",
                    ((h, p, pt, sb, mid, cnt, epoch, epoch)
                     for (h, p, pt, sb), (mid, cnt) in bucket_agg.items()),
                )
            if alarm_rows:
                alarm_rows.sort(key=lambda r: r[0])
                self.db.executemany("INSERT INTO alarm VALUES(?,?,?,?,?,?,?)", alarm_rows)
            if text_triples:
                encoded_text = self._encode_text_batch(text_triples)
                encoded_text.sort(key=lambda r: r[0])
                if self.has_text_codec:
                    self.db.executemany("INSERT INTO textbody VALUES(?,?,?)", encoded_text)
                else:
                    self.db.executemany("INSERT INTO textbody VALUES(?,?)", encoded_text)

            directory = bool(groups) and self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' AND name='blocks_directory'"
            ).fetchone() is not None
            for (h, p, _), items in groups.items():
                chunk = []
                octets = 0
                for entry in sorted(items, key=lambda x: (x[0], x[1])):
                    if chunk and (len(chunk) == self.max_group or octets + len(entry[3]) > MAX_BYTES
                                  or entry[0] - chunk[0][0] > MAX_BLOCK_SPAN):
                        self._write_block(h, p, chunk, epoch, directory)
                        chunk = []
                        octets = 0
                    chunk.append(entry)
                    octets += len(entry[3])
                if chunk:
                    self._write_block(h, p, chunk, epoch, directory)

            self.db.execute("INSERT INTO clock VALUES(?,?)", (epoch, len(rows)))
            self.db.execute("INSERT INTO receipts VALUES(?,?,?)", (token, epoch, digest))
            self.db.commit()
            return epoch
        except BaseException:
            self.db.rollback()
            raise

    def _check_retention_floor(self, as_of_epoch):
        if as_of_epoch is not None and self.has_retention:
            row = self.db.execute("SELECT min_retained_epoch FROM retention_meta").fetchone()
            if row and as_of_epoch < row[0]:
                raise EpochDroppedError(
                    f"Requested epoch {as_of_epoch} < retained floor {row[0]}"
                )

    def _encode_uncert_c(self, uncertainty_us):
        if not uncertainty_us:
            return 0, None, None
        key = tuple(uncertainty_us.items())
        cached = self._uncert_c_cache.get(key)
        if cached is not None:
            return cached[:3]
        n_u = len(key)
        encoded_bytes = [k.encode("utf-8") for k, _ in key]
        u_names = (ctypes.c_char_p * n_u)(*encoded_bytes)
        u_vals = (ctypes.c_int64 * n_u)(*(int(v) for _, v in key))
        entry = (n_u, u_names, u_vals, encoded_bytes)
        self._uncert_c_cache[key] = entry
        return entry[:3]

    def query(self, aid: int, *, as_of_epoch: int = None, uncertainty_us: dict = None,
              clock: str = "point", want_intervals: bool = False, want_raw: bool = True,
              want_groups: bool = False, want_stats: bool = True, mode: str = "auto",
              window: int = WINDOW, response_slack_us: int = 0):
        """Execute witness query on pinned latest snapshot or historical zero-WAL `epoch <= as_of_epoch`."""
        if type(window) is not int or window <= 0:
            raise ValueError("window must be a positive integer in microseconds")
        if type(response_slack_us) is not int or response_slack_us < 0:
            raise ValueError("response_slack_us must be a nonnegative integer")
        if clock not in ("point", "possible", "certain"):
            raise ValueError("unknown log clock")
        if mode not in ("run_sweep", "always_time", "covering", "auto", "header_time", "directory"):
            raise ValueError(f"unknown execution mode: {mode}")
        if uncertainty_us and any(type(d) is not int or d < 0 for d in uncertainty_us.values()):
            raise ValueError("source uncertainty must be a nonnegative integer")

        if (self._native is not None and not self.db.in_transaction and not self.db._trace_active
                and SQLITE_MIN <= aid <= SQLITE_MAX and window <= SQLITE_MAX and response_slack_us <= SQLITE_MAX
                and (as_of_epoch is None or SQLITE_MIN <= as_of_epoch <= SQLITE_MAX)
                and all("\x00" not in key and width <= SQLITE_MAX for key, width in (uncertainty_us or {}).items())):
            return self._query_native(
                aid,
                as_of_epoch=as_of_epoch,
                uncertainty_us=uncertainty_us,
                clock=clock,
                want_intervals=want_intervals,
                want_raw=want_raw,
                want_groups=want_groups,
                want_stats=want_stats,
                want_factorized=False,
                mode=mode,
                window=window,
                response_slack_us=response_slack_us,
            )

        params = dict(as_of_epoch=as_of_epoch, uncertainty_us=uncertainty_us, clock=clock,
                      want_intervals=(want_intervals or want_groups), want_raw=want_raw, mode=mode,
                      window=window, response_slack_us=response_slack_us)
        if self.db.in_transaction:
            self._check_retention_floor(as_of_epoch)
            ans = self._query_snapshot(aid, **params)
        else:
            self.db.execute("BEGIN")
            try:
                self._check_retention_floor(as_of_epoch)
                ans = self._query_snapshot(aid, **params)
            finally:
                self.db.rollback()
        if want_groups:
            lids, edges, intervals_out, out_bytes, digest, stats = ans
            groups = _compute_groups_py(intervals_out)
            if not want_intervals:
                intervals_out = []
            return lids, edges, intervals_out, out_bytes, digest, groups, stats
        return ans

    def query_factorized(self, aid: int, *, as_of_epoch: int = None, uncertainty_us: dict = None,
                         clock: str = "possible", want_intervals: bool = False,
                         want_groups: bool = False, mode: str = "directory",
                         window: int = WINDOW, response_slack_us: int = 0,
                         block_certificates: bool = True) -> dict:
        """Execute factorized block-certificate witness projection in C11 without materializing
        redundant per-packet `(nid, lid)` Python tuples on certified blocks."""
        if type(window) is not int or window <= 0:
            raise ValueError("window must be a positive integer in microseconds")
        if type(response_slack_us) is not int or response_slack_us < 0:
            raise ValueError("response_slack_us must be a nonnegative integer")
        if clock not in ("point", "possible", "certain"):
            raise ValueError("unknown log clock")
        if mode not in ("run_sweep", "always_time", "covering", "auto", "header_time", "directory"):
            raise ValueError(f"unknown execution mode: {mode}")
        if uncertainty_us and any(type(d) is not int or d < 0 for d in uncertainty_us.values()):
            raise ValueError("source uncertainty must be a nonnegative integer")

        can_native = (
            self._native is not None and not self.db.in_transaction and not self.db._trace_active
            and SQLITE_MIN <= aid <= SQLITE_MAX and window <= SQLITE_MAX and response_slack_us <= SQLITE_MAX
            and (as_of_epoch is None or SQLITE_MIN <= as_of_epoch <= SQLITE_MAX)
            and all("\x00" not in key and width <= SQLITE_MAX for key, width in (uncertainty_us or {}).items())
        )
        if not can_native:
            owned = not self.db.in_transaction
            if owned:
                self.db.execute("BEGIN")
            try:
                res = self.query(aid, as_of_epoch=as_of_epoch, uncertainty_us=uncertainty_us,
                                 clock=clock, want_intervals=want_intervals, want_raw=False,
                                 want_groups=want_groups, mode=mode, window=window,
                                 response_slack_us=response_slack_us)
                if want_groups:
                    lids, edges, intervals, _, _, groups, stats = res
                else:
                    lids, edges, intervals, _, _, stats = res
                    groups = []
                split_bounds = {}
                split_lids = [lid for lid, lo, _ in groups if lo is None]
                if split_lids:
                    at, = self.db.execute("SELECT t FROM alarm WHERE id=?", (aid,)).fetchone()
                    for off in range(0, len(split_lids), 480):
                        part = split_lids[off:off + 480]
                        qs = ",".join("?" for _ in part)
                        for lid, lt, sname in self.db.execute(
                            f"SELECT l.id, l.t, s.name FROM log l JOIN sources s ON s.id=l.s WHERE l.id IN ({qs})",
                            part,
                        ):
                            d = 0 if clock == "point" or not uncertainty_us else uncertainty_us[sname]
                            split_bounds[lid] = (max(lt, at - window), min(lt + d, at + response_slack_us))
            finally:
                if owned:
                    self.db.rollback()
            runs = [(nid, 1, lid, flo, fhi) for (nid, lid, flo, fhi) in intervals] if want_intervals else [(nid, 1, lid, 0, 0) for nid, lid in edges]
            return {
                "pinned_epoch": stats["pinned_epoch"],
                "log_ids": lids,
                "total_packets": len(edges),
                "certificate_runs": runs,
                "groups": groups,
                "split_bounds": split_bounds,
                "equiv_buckets": len(lids),
                "stats": stats,
            }
        return self._query_native(
            aid,
            as_of_epoch=as_of_epoch,
            uncertainty_us=uncertainty_us,
            clock=clock,
            want_intervals=want_intervals,
            want_raw=False,
            want_groups=want_groups,
            want_stats=True,
            want_factorized=(2 if block_certificates else 1),
            mode=mode,
            window=window,
            response_slack_us=response_slack_us,
        )

    def query_receipt(self, aid: int, **kwargs) -> dict:
        """Execute `query()` and package a self-contained `(aid, pinned_epoch, ...)` replay receipt."""
        lids, edges, intervals, out_bytes, digest, stats = self.query(aid, **kwargs)
        return {
            "alert_id": aid,
            "pinned_epoch": stats["pinned_epoch"],
            "log_ids": lids,
            "edges": edges,
            "intervals": intervals,
            "raw_bytes": out_bytes,
            "raw_sha256": digest,
            "stats": dict(stats),
        }

    def _query_native(self, aid, *, as_of_epoch, uncertainty_us, clock,
                      want_intervals, want_raw, want_groups, want_stats,
                      want_factorized, mode, window, response_slack_us):
        clock_id = {"point": 0, "possible": 1, "certain": 2}[clock]
        mode_id = {"run_sweep": 0, "always_time": 1, "covering": 2, "auto": 3, "header_time": 4, "directory": 5}[mode]
        has_uncert = int(bool(uncertainty_us))
        if uncertainty_us:
            n_u, u_names, u_vals = self._encode_uncert_c(uncertainty_us)
        else:
            n_u, u_names, u_vals = 0, None, None

        res_ptr = _ACCEL.wstore_query(
            self._native,
            int(aid),
            1 if as_of_epoch is not None else 0,
            int(as_of_epoch or 0),
            n_u,
            u_names,
            u_vals,
            has_uncert,
            clock_id,
            1 if want_intervals else 0,
            1 if want_raw else 0,
            1 if want_groups else 0,
            int(want_factorized),
            mode_id,
            int(window),
            int(response_slack_us),
            self._router_c,
        )
        if not res_ptr:
            raise RuntimeError("Native _witness_accel.wstore_query returned NULL")
        r = res_ptr.contents
        if r.status == 1:
            raise KeyError(aid)
        if r.status == 2:
            raise EpochDroppedError(f"Requested epoch {as_of_epoch} < retained floor")
        if r.status != 0:
            raise RuntimeError(f"Native query error status={r.status}")

        n_lids = r.n_lids
        if n_lids == 0:
            lids = []
        elif n_lids <= 256:
            lids = list(struct.unpack(f"={n_lids}q", ctypes.string_at(r.lids, n_lids * 8)))
        else:
            a_lids = array.array("q")
            a_lids.frombytes(ctypes.string_at(r.lids, n_lids * 8))
            lids = a_lids.tolist()

        split_bounds = {}
        if want_groups and r.n_groups > 0:
            ng = r.n_groups
            groups_out = []
            for lid, lo, hi, j in struct.iter_unpack("=4q", ctypes.string_at(r.grp_quads, ng * 32)):
                if j:
                    groups_out.append((lid, lo, hi))
                else:
                    groups_out.append((lid, None, None))
                    split_bounds[lid] = (lo, hi)
        else:
            groups_out = []

        out_bytes = int(r.out_bytes)
        if want_stats:
            stats = {
                "pinned_epoch": int(r.pinned_epoch),
                "native_kernel": 1,
                "dir_probe_us": float(r.dir_probe_us),
                "used_covering": int(r.used_covering),
                "b_dir": int(r.b_dir),
                "b_uncert": int(r.b_uncert),
                "block_visits": int(r.block_visits),
                "skipped_blocks": int(r.skipped_blocks),
                "exact_blocks": int(r.exact_blocks),
                "exact_bytes": int(r.exact_bytes),
                "nav_bytes": int(r.nav_bytes),
                "body_blocks": int(r.body_blocks),
                "subchunks_read": int(r.subchunks_read),
                "comp_bytes_decompressed": int(r.comp_bytes_decompressed),
                "uncomp_bytes_decompressed": int(r.uncomp_bytes_decompressed),
                "pager_misses": int(r.pager_misses),
                "pager_hits": int(r.pager_hits),
                "nav_certified_blocks": int(r.nav_certified_blocks),
                "directory_id_bytes": int(r.directory_id_bytes),
                "empty_shortcuts": int(r.empty_shortcuts),
            }
            if want_raw:
                stats["output_raw_bytes"] = out_bytes
        else:
            stats = int(r.empty_shortcuts)

        if want_factorized:
            nb = r.n_bruns
            if nb > 0:
                raw_b = ctypes.string_at(r.brun_quints, nb * 40)
                if want_intervals or want_groups:
                    bruns = list(struct.iter_unpack("=5q", raw_b))
                else:
                    bruns = [(b, c, l) for b, c, l, _, _ in struct.iter_unpack("=5q", raw_b)]
            else:
                bruns = []
            return {
                "pinned_epoch": int(r.pinned_epoch),
                "log_ids": lids,
                "total_packets": int(r.n_edges),
                "certificate_runs": bruns,
                "groups": groups_out,
                "split_bounds": split_bounds,
                "equiv_buckets": int(r.equiv_buckets),
                "stats": stats,
            }

        n_edges = r.n_edges
        if n_edges > 0:
            if want_intervals:
                quads = list(struct.iter_unpack("=4q", ctypes.string_at(r.int_quads, n_edges * 32)))
                edges = [(n, p) for n, p, _, _ in quads]
                intervals_out = quads
            else:
                edges = list(struct.iter_unpack("=2q", ctypes.string_at(r.edge_pairs, n_edges * 16)))
                intervals_out = []
        else:
            edges = []
            intervals_out = []

        digest = r.digest.decode("ascii") if want_raw else ""
        if want_groups:
            return lids, edges, intervals_out, out_bytes, digest, groups_out, stats
        return lids, edges, intervals_out, out_bytes, digest, stats

    def _configure_fast_native(self, *, uncertainty_us, clock: str, want_intervals: bool,
                               want_raw: bool, want_groups: bool, want_factorized: int,
                               want_stats: bool, mode: str, window: int, response_slack_us: int):
        if self._native is None:
            raise RuntimeError("Native accelerator is not enabled on this handle")
        clock_id = {"point": 0, "possible": 1, "certain": 2}[clock]
        mode_id = {"run_sweep": 0, "always_time": 1, "covering": 2, "auto": 3, "header_time": 4, "directory": 5}[mode]
        has_uncert = int(bool(uncertainty_us))
        if uncertainty_us:
            n_u, u_names, u_vals = self._encode_uncert_c(uncertainty_us)
        else:
            n_u, u_names, u_vals = 0, None, None
        rc = _ACCEL.wstore_configure_fast(
            self._native,
            n_u,
            u_names,
            u_vals,
            has_uncert,
            clock_id,
            1 if want_intervals else 0,
            1 if want_raw else 0,
            1 if want_groups else 0,
            int(want_factorized),
            1 if want_stats else 0,
            mode_id,
            int(window),
            int(response_slack_us),
            self._router_c,
        )
        if rc != 0:
            raise RuntimeError(f"wstore_configure_fast failed rc={rc}")

    def make_fast_sealed_p3(self, widths: dict, window: int, slack: int):
        """Bind a pre-configured 2-arg C11 P3 closure returning `(p3_6tuple, guard_hit)`."""
        self._configure_fast_native(
            uncertainty_us=widths, clock="possible", want_intervals=True,
            want_raw=True, want_groups=True, want_factorized=0, want_stats=False,
            mode="directory", window=window, response_slack_us=slack,
        )
        _wqf = _ACCEL.wstore_query_fast
        _nat = self._native
        _str_at = ctypes.string_at
        _iunpack = struct.iter_unpack
        _unpack = struct.unpack

        def _fast_p3(aid: int):
            r = _wqf(_nat, aid).contents
            if r.status != 0:
                if r.status == 1:
                    raise KeyError(aid)
                raise RuntimeError(f"Native query error status={r.status}")
            n_lids = r.n_lids
            n_edges = r.n_edges
            if n_lids == 0 and n_edges == 0:
                return ([], [], [], int(r.out_bytes), r.digest.decode("ascii"), []), bool(r.empty_shortcuts)
            if n_lids == 0:
                lids = []
            elif n_lids <= 256:
                lids = list(_unpack(f"={n_lids}q", _str_at(r.lids, n_lids * 8)))
            else:
                al = array.array("q")
                al.frombytes(_str_at(r.lids, n_lids * 8))
                lids = al.tolist()
            if n_edges > 0:
                quads = list(_iunpack("=4q", _str_at(r.int_quads, n_edges * 32)))
                edges = [(n, p) for n, p, _, _ in quads]
            else:
                quads = []
                edges = []
            ng = r.n_groups
            if ng > 0:
                groups_out = [
                    (lid, lo, hi) if j else (lid, None, None)
                    for lid, lo, hi, j in _iunpack("=4q", _str_at(r.grp_quads, ng * 32))
                ]
            else:
                groups_out = []
            return (lids, edges, quads, int(r.out_bytes), r.digest.decode("ascii"), groups_out), bool(r.empty_shortcuts)

        return _fast_p3

    def make_fast_plan(self, projection: str, mode: str, widths: dict,
                       window: int = 30_000_000, slack: int = 1_000_000):
        """Bind a pre-configured 2-arg C11 benchmark plan closure returning `(answer_6tuple, stats_dict)`."""
        full = (projection == "P3")
        want_ints = (projection in ("P2", "P3"))
        self._configure_fast_native(
            uncertainty_us=widths, clock="possible", want_intervals=want_ints,
            want_raw=full, want_groups=want_ints, want_factorized=0, want_stats=False,
            mode=mode, window=window, response_slack_us=slack,
        )
        _wqf = _ACCEL.wstore_query_fast
        _nat = self._native
        _str_at = ctypes.string_at
        _iunpack = struct.iter_unpack
        _unpack = struct.unpack

        def _plan(aid: int):
            r = _wqf(_nat, aid).contents
            if r.status != 0:
                if r.status == 1:
                    raise KeyError(aid)
                raise RuntimeError(f"Native query error status={r.status}")
            out_bytes = int(r.out_bytes)
            stats = {
                "pinned_epoch": int(r.pinned_epoch),
                "native_kernel": 1,
                "dir_probe_us": float(r.dir_probe_us),
                "used_covering": int(r.used_covering),
                "b_dir": int(r.b_dir),
                "b_uncert": int(r.b_uncert),
                "block_visits": int(r.block_visits),
                "skipped_blocks": int(r.skipped_blocks),
                "exact_blocks": int(r.exact_blocks),
                "exact_bytes": int(r.exact_bytes),
                "nav_bytes": int(r.nav_bytes),
                "body_blocks": int(r.body_blocks),
                "subchunks_read": int(r.subchunks_read),
                "comp_bytes_decompressed": int(r.comp_bytes_decompressed),
                "uncomp_bytes_decompressed": int(r.uncomp_bytes_decompressed),
                "pager_misses": int(r.pager_misses),
                "pager_hits": int(r.pager_hits),
                "nav_certified_blocks": int(r.nav_certified_blocks),
                "directory_id_bytes": int(r.directory_id_bytes),
                "empty_shortcuts": int(r.empty_shortcuts),
            }
            if full:
                stats["output_raw_bytes"] = out_bytes
            n_lids = r.n_lids
            n_edges = r.n_edges
            if n_lids == 0 and n_edges == 0:
                dig = r.digest.decode("ascii") if full else ""
                return ([], [], [], out_bytes, dig, []), stats
            if n_lids == 0:
                lids = []
            elif n_lids <= 256:
                lids = list(_unpack(f"={n_lids}q", _str_at(r.lids, n_lids * 8)))
            else:
                al = array.array("q")
                al.frombytes(_str_at(r.lids, n_lids * 8))
                lids = al.tolist()
            if n_edges > 0:
                if want_ints:
                    quads = list(_iunpack("=4q", _str_at(r.int_quads, n_edges * 32)))
                    edges = [(n, p) for n, p, _, _ in quads]
                else:
                    quads = []
                    edges = list(_iunpack("=2q", _str_at(r.edge_pairs, n_edges * 16)))
            else:
                quads = []
                edges = []
            if want_ints and r.n_groups > 0:
                ng = r.n_groups
                groups_out = [
                    (lid, lo, hi) if j else (lid, None, None)
                    for lid, lo, hi, j in _iunpack("=4q", _str_at(r.grp_quads, ng * 32))
                ]
            else:
                groups_out = []
            dig = r.digest.decode("ascii") if full else ""
            return (lids, edges, quads, out_bytes, dig, groups_out), stats

        return _plan

    def _get_source_names_by_id(self):
        if self._source_names_cache is None:
            self._source_names_cache = dict(self.db.execute("SELECT id, name FROM sources"))
        return self._source_names_cache

    def _covering_prefix(self, head):
        """Return the last epoch fully covered inside the current read snapshot (cached via schema_version)."""
        generation, = self.db.execute("PRAGMA schema_version").fetchone()
        if self._cov_cache is not None and self._cov_cache[0] == generation:
            _, cached_ep, has_meta = self._cov_cache
            if has_meta:
                row = self.db.execute("SELECT covered_epoch FROM cov_meta LIMIT 1").fetchone()
                return int(row[0]) if row else -1
            return cached_ep

        has_meta = bool(
            self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cov_meta'").fetchone()
        )
        self.has_cov_meta = has_meta
        row = self.db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='pkt_cov'"
        ).fetchone()
        self.has_covering = row is not None
        if not row:
            self._cov_cache = (generation, -1, False)
            return -1
        if has_meta:
            mrow = self.db.execute("SELECT covered_epoch FROM cov_meta LIMIT 1").fetchone()
            ep = int(mrow[0]) if mrow else -1
            self._cov_cache = (generation, ep, True)
            return ep
        match = re.search(r"CONSTRAINT covering_prefix CHECK\(epoch <= (\d+)\)", row[0] or "")
        if match:
            ep = int(match[1])
            self._cov_cache = (generation, ep, False)
            return ep
        indexed, = self.db.execute("SELECT coalesce(max(epoch),0) FROM pkt_cov").fetchone()
        gap, = self.db.execute(
            "SELECT min(epoch) FROM blocks WHERE epoch>? AND h IS NOT NULL AND p IS NOT NULL",
            (indexed,),
        ).fetchone()
        ep = head if gap is None else gap - 1
        self._cov_cache = (generation, ep, False)
        return ep

    def _query_snapshot(self, aid, *, as_of_epoch, uncertainty_us, clock, want_intervals,
                        want_raw, mode, window, response_slack_us):
        stats = collections.Counter()
        root = self.db.execute(
            "SELECT t, h, p, epoch, (SELECT max(epoch) FROM clock) FROM alarm WHERE id=?",
            (aid,),
        ).fetchone()
        if root is None:
            raise KeyError(aid)
        at, ah, ap, root_epoch, head = root
        ep_bound = head if as_of_epoch is None else min(as_of_epoch, head)
        if root_epoch > ep_bound:
            raise KeyError(aid)
        stats["pinned_epoch"] = ep_bound
        if mode in ("auto", "covering") and ep_bound > self._covering_prefix(head):
            mode = "run_sweep"

        max_d = 0 if clock == "point" or not uncertainty_us else max(uncertainty_us.values(), default=0)
        l_lo = _sql_tick(at - window - max_d)
        l_hi = _sql_tick(at + response_slack_us)
        if not ah:
            lrows = []
        elif ap is not None:
            has_bkt = True
            if self.has_log_buckets_v2:
                has_bkt = self.db.execute(
                    """SELECT 1 FROM log_buckets
                       WHERE h=? AND p_is_null=0 AND p=? AND t BETWEEN ? AND ? AND min_epoch<=? LIMIT 1""",
                    (ah, ap, l_lo, l_hi, ep_bound),
                ).fetchone() is not None
            elif self.has_log_buckets:
                sb_lo = l_lo // LOG_BUCKET_US
                sb_hi = l_hi // LOG_BUCKET_US
                has_bkt = self.db.execute(
                    """SELECT 1 FROM log_buckets
                       WHERE h=? AND p=? AND s_bucket BETWEEN ? AND ? AND min_epoch<=? LIMIT 1""",
                    (ah, ap, sb_lo, sb_hi, ep_bound),
                ).fetchone() is not None
            lrows = self.db.execute(
                """SELECT l.id, l.t, l.p, l.port, s.name FROM log l JOIN sources s ON s.id=l.s
                   WHERE l.h=? AND l.t BETWEEN ? AND ? AND l.p=? AND l.epoch<=?""",
                (ah, l_lo, l_hi, ap, ep_bound),
            ).fetchall() if has_bkt else []
        else:
            lrows = self.db.execute(
                """SELECT l.id, l.t, l.p, l.port, s.name FROM log l JOIN sources s ON s.id=l.s
                   WHERE l.h=? AND l.t BETWEEN ? AND ? AND l.epoch<=?""",
                (ah, l_lo, l_hi, ep_bound),
            ).fetchall()

        lids = []
        bucket_min = {}  # (lp, lport, lt, d) -> min_lid
        for lid, lt, lp, lport, sname in lrows:
            if clock != "point" and uncertainty_us and sname not in uncertainty_us:
                continue
            d = 0 if clock == "point" or not uncertainty_us else uncertainty_us[sname]
            entry = _packet_window(lt, lid, d, at, clock, window, response_slack_us)
            if entry is not None:
                lids.append(lid)
                if lp is not None and lp != "":
                    bkey = (lp, lport, lt, d)
                    cur_min = bucket_min.get(bkey)
                    if cur_min is None or lid < cur_min:
                        bucket_min[bkey] = lid
        lids.sort()

        by_peer = collections.defaultdict(lambda: collections.defaultdict(list))
        for (lp, lport, lt, d), min_lid in bucket_min.items():
            entry = _packet_window(lt, min_lid, d, at, clock, window, response_slack_us)
            if entry is not None:
                by_peer[lp][lport].append(entry)

        selected = {}
        locations = {}

        peer_runs = {}
        peer_ranges = {}
        for lp, groups in by_peer.items():
            wild = groups.get(None, [])
            default_run = ParentRuns(wild)
            spec_runs = {pt: ParentRuns([*wild, *ents]) for pt, ents in groups.items() if pt is not None}
            all_runs = [default_run, *spec_runs.values()]
            ranges = [
                (max(low, SQLITE_MIN), min(high, SQLITE_MAX))
                for low, high in merged_ranges(e for ents in groups.values() for e in ents)
                if low <= SQLITE_MAX and high >= SQLITE_MIN
            ]
            peer_runs[lp] = (default_run, spec_runs, all_runs)
            peer_ranges[lp] = ranges

        t_dir0 = time.perf_counter_ns()
        cand_blocks_by_peer = {}
        b_dir = 0
        b_uncert = 0
        auto_check = (mode == "auto" and self.has_covering)

        if mode != "covering":
            for lp, ranges in peer_ranges.items():
                if not ranges:
                    continue
                spans = [s for s, in self.db.execute(
                    "SELECT span FROM spans WHERE h=? AND p=? AND min_epoch<=?", (ah, lp, ep_bound)
                )]
                seen_g = {}
                for low, high in ranges:
                    for sp in spans:
                        for gid, lo, hi in self.db.execute(
                            """SELECT g, lo, hi FROM blocks INDEXED BY blocks_starts
                               WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?""",
                            (ah, lp, sp, max(SQLITE_MIN, low - sp), high, low, ep_bound),
                        ):
                            if gid not in seen_g:
                                seen_g[gid] = (lo, hi)
                cand_blocks_by_peer[lp] = sorted(seen_g.items())
                b_dir += len(seen_g)

        use_covering = (mode == "covering")
        if auto_check and b_dir > 0:
            b_hit = 0
            est_cov_blocks = 0.0
            for lp, blk_list in cand_blocks_by_peer.items():
                _, _, all_runs = peer_runs[lp]
                ranges = peer_ranges[lp]
                for _, (blo, bhi) in blk_list:
                    certs = [r.certify(blo, bhi, want_intervals) for r in all_runs]
                    if not all(c[0] for c in certs):
                        b_uncert += 1
                        b_hit += 1
                        span = max(1, bhi - blo)
                        ov = sum(max(0, min(bhi, rhi) - max(blo, rlo) + 1) for rlo, rhi in ranges)
                        est_cov_blocks += min(1.0, ov / (span + 1.0))
                    elif any(c[1] is not None for c in certs):
                        b_hit += 1
                        est_cov_blocks += 1.0
            a_nav, a_exact, b_base, b_row = self.router_params
            c_sweep_rem = a_nav * b_hit + a_exact * b_uncert
            c_cov = b_base + b_row * (est_cov_blocks * 64.0)
            use_covering = (b_uncert > 0 and c_cov < c_sweep_rem)

        stats["dir_probe_us"] = (time.perf_counter_ns() - t_dir0) / 1000.0
        stats["used_covering"] = int(use_covering)
        stats["b_dir"] = b_dir

        if use_covering:
            for lp, ranges in peer_ranges.items():
                default_run, spec_runs, _ = peer_runs[lp]
                if not spec_runs:
                    for low, high in ranges:
                        for pkt_t, nid, gid, sub_ix, sub_off, length in self.db.execute(
                            """SELECT t, id, g, sub_ix, sub_off, length FROM pkt_cov
                               WHERE h=? AND p=? AND t BETWEEN ? AND ? AND epoch<=?""",
                            (ah, lp, low, high, ep_bound),
                        ):
                            parent = default_run.at(pkt_t)
                            if parent is None:
                                continue
                            feas = parent.feasible(pkt_t) if want_intervals else None
                            if nid not in selected or parent < selected[nid][0]:
                                selected[nid] = (parent, feas)
                                locations[nid] = (gid, sub_ix, sub_off, length)
                else:
                    for low, high in ranges:
                        for pkt_t, port, nid, gid, sub_ix, sub_off, length in self.db.execute(
                            """SELECT t, port, id, g, sub_ix, sub_off, length FROM pkt_cov
                               WHERE h=? AND p=? AND t BETWEEN ? AND ? AND epoch<=?""",
                            (ah, lp, low, high, ep_bound),
                        ):
                            run = spec_runs.get(port, default_run) if port != -1 else default_run
                            parent = run.at(pkt_t)
                            if parent is None:
                                continue
                            feas = parent.feasible(pkt_t) if want_intervals else None
                            if nid not in selected or parent < selected[nid][0]:
                                selected[nid] = (parent, feas)
                                locations[nid] = (gid, sub_ix, sub_off, length)
        elif mode == "header_time":
            for lp, blk_list in cand_blocks_by_peer.items():
                default_run, spec_runs, _ = peer_runs[lp]
                for gid, _ in blk_list:
                    stats["block_visits"] += 1
                    nav, = self.db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
                    stats["nav_bytes"] += len(nav)
                    slots = list(SUB_SLOT.iter_unpack(nav))
                    parts = {}
                    stats["body_blocks"] += 1
                    if self.has_blockchunk:
                        if self.blockchunk_packed:
                            rows_c = self.db.execute(
                                "SELECT chunk_id & 255, codec, body FROM blockchunk WHERE chunk_id BETWEEN ? AND ?",
                                ((gid << 8), (gid << 8) | 255),
                            ).fetchall()
                        else:
                            rows_c = self.db.execute(
                                "SELECT sub_ix, codec, body FROM blockchunk WHERE g=?", (gid,)
                            ).fetchall()
                        for six, codec, cblob in rows_c:
                            stats["subchunks_read"] += 1
                            stats["comp_bytes_decompressed"] += len(cblob)
                            dec = zlib.decompress(cblob) if codec else cblob
                            stats["uncomp_bytes_decompressed"] += len(dec)
                            parts[six] = dec
                    else:
                        blob, = self.db.execute("SELECT body FROM blockbody WHERE g=?", (gid,)).fetchone()
                        needed_subs = sorted({s[2] for s in slots})
                        parts, c_b, u_b = unpack_selected_subchunks(blob, needed_subs)
                        stats["subchunks_read"] += len(needed_subs)
                        stats["comp_bytes_decompressed"] += c_b
                        stats["uncomp_bytes_decompressed"] += u_b
                    for nid, raw_port, sub_ix, sub_off, length in slots:
                        pkt_t = pcap_time(parts[sub_ix], sub_off, length, self.fmt)
                        run = spec_runs.get(raw_port, default_run) if (spec_runs and raw_port != -1) else default_run
                        parent = run.at(pkt_t)
                        if parent is None:
                            continue
                        feas = parent.feasible(pkt_t) if want_intervals else None
                        if nid not in selected or parent < selected[nid][0]:
                            selected[nid] = (parent, feas)
                            locations[nid] = (gid, sub_ix, sub_off, length)
            b_uncert = stats["block_visits"]
        else:
            always_read = (mode == "always_time")
            uncert_cnt = 0
            for lp, blk_list in cand_blocks_by_peer.items():
                default_run, spec_runs, _ = peer_runs[lp]
                if not spec_runs:
                    for gid, (lo, hi) in blk_list:
                        stats["block_visits"] += 1
                        if not always_read:
                            proof, parent, feas = default_run.certify(lo, hi, want_intervals)
                            if proof:
                                stats["skipped_blocks"] += 1
                                if parent is None:
                                    continue
                                nav, = self.db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
                                stats["nav_bytes"] += len(nav)
                                pf = (parent, feas)
                                for nid, _, sub_ix, sub_off, length in SUB_SLOT.iter_unpack(nav):
                                    if nid not in selected or parent < selected[nid][0]:
                                        selected[nid] = pf
                                        locations[nid] = (gid, sub_ix, sub_off, length)
                                continue
                            uncert_cnt += 1
                        nav, = self.db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
                        stats["nav_bytes"] += len(nav)
                        slots = list(SUB_SLOT.iter_unpack(nav))
                        t_blob, = self.db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                        stats["exact_blocks"] += 1
                        stats["exact_bytes"] += len(t_blob)
                        times = decode_times(t_blob, lo, hi, len(slots), self.time_codec)
                        for (nid, _, sub_ix, sub_off, length), pkt_t in zip(slots, times):
                            parent = default_run.at(pkt_t)
                            if parent is None:
                                continue
                            feas = parent.feasible(pkt_t) if want_intervals else None
                            if nid not in selected or parent < selected[nid][0]:
                                selected[nid] = (parent, feas)
                                locations[nid] = (gid, sub_ix, sub_off, length)
                else:
                    for gid, (lo, hi) in blk_list:
                        stats["block_visits"] += 1
                        if not always_read:
                            def_c = default_run.certify(lo, hi, want_intervals)
                            port_c = {pt: r.certify(lo, hi, want_intervals) for pt, r in spec_runs.items()}
                            all_c = def_c[0] and all(c[0] for c in port_c.values())
                            if all_c:
                                stats["skipped_blocks"] += 1
                                if def_c[1] is None and all(c[1] is None for c in port_c.values()):
                                    continue
                                nav, = self.db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
                                stats["nav_bytes"] += len(nav)
                                for nid, raw_port, sub_ix, sub_off, length in SUB_SLOT.iter_unpack(nav):
                                    _, parent, feas = port_c.get(raw_port, def_c) if raw_port != -1 else def_c
                                    if parent is None:
                                        continue
                                    if nid not in selected or parent < selected[nid][0]:
                                        selected[nid] = (parent, feas)
                                        locations[nid] = (gid, sub_ix, sub_off, length)
                                continue
                            uncert_cnt += 1
                        else:
                            def_c = (False, None, None)
                            port_c = {}
                        nav, = self.db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
                        stats["nav_bytes"] += len(nav)
                        slots = list(SUB_SLOT.iter_unpack(nav))
                        times = None
                        for ix, (nid, raw_port, sub_ix, sub_off, length) in enumerate(slots):
                            if not always_read:
                                proof, parent, feas = port_c.get(raw_port, def_c) if raw_port != -1 else def_c
                            else:
                                proof = False
                                parent = feas = None
                            if not proof:
                                if times is None:
                                    t_blob, = self.db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                                    stats["exact_blocks"] += 1
                                    stats["exact_bytes"] += len(t_blob)
                                    times = decode_times(t_blob, lo, hi, len(slots), self.time_codec)
                                run = spec_runs.get(raw_port, default_run) if raw_port != -1 else default_run
                                parent = run.at(times[ix])
                                if parent is not None and want_intervals:
                                    feas = parent.feasible(times[ix])
                            if parent is None:
                                continue
                            if nid not in selected or parent < selected[nid][0]:
                                selected[nid] = (parent, feas)
                                locations[nid] = (gid, sub_ix, sub_off, length)
                        if times is None:
                            stats["skipped_blocks"] += 1
            if not auto_check:
                b_uncert = uncert_cnt
        stats["b_uncert"] = b_uncert

        edges = sorted((nid, par.record_id) for nid, (par, _) in selected.items())
        intervals_out = sorted((nid, par.record_id, *feas) for nid, (par, feas) in selected.items()) if want_intervals else []

        digest = ""
        out_bytes = 0
        if want_raw:
            records = {}
            t_ids = [aid, *lids]
            for off in range(0, len(t_ids), 480):
                part_ids = t_ids[off:off + 480]
                qs = ",".join("?" for _ in part_ids)
                if self.has_text_codec:
                    for rid, codec, blob in self.db.execute(f"SELECT id, codec, raw FROM textbody WHERE id IN ({qs})", part_ids):
                        records[rid] = self.decode_text(codec, blob)
                else:
                    records.update(self.db.execute(f"SELECT id, raw FROM textbody WHERE id IN ({qs})", part_ids))

            if self.has_blockchunk:
                by_sub = collections.defaultdict(list)
                touched_gids = set()
                for nid, (gid, sub_ix, sub_off, length) in locations.items():
                    by_sub[(gid, sub_ix)].append((nid, sub_off, length))
                    touched_gids.add(gid)
                stats["body_blocks"] += len(touched_gids)
                for (gid, sub_ix), reqs in sorted(by_sub.items()):
                    if self.blockchunk_packed:
                        codec, part = self.db.execute(
                            "SELECT codec, body FROM blockchunk WHERE chunk_id=?",
                            ((gid << 8) | sub_ix,),
                        ).fetchone()
                    else:
                        codec, part = self.db.execute(
                            "SELECT codec, body FROM blockchunk WHERE g=? AND sub_ix=?",
                            (gid, sub_ix),
                        ).fetchone()
                    stats["subchunks_read"] += 1
                    stats["comp_bytes_decompressed"] += len(part)
                    dec = zlib.decompress(part) if codec else part
                    stats["uncomp_bytes_decompressed"] += len(dec)
                    for nid, sub_off, length in reqs:
                        frame = dec[sub_off:sub_off + length]
                        if len(frame) != length:
                            raise ValueError("corrupt sub-chunk slice")
                        records[nid] = frame
            else:
                by_block = collections.defaultdict(list)
                for nid, (gid, sub_ix, sub_off, length) in locations.items():
                    by_block[gid].append((nid, sub_ix, sub_off, length))
                for gid, reqs in by_block.items():
                    blob, = self.db.execute("SELECT body FROM blockbody WHERE g=?", (gid,)).fetchone()
                    needed_subs = sorted({r[1] for r in reqs})
                    sub_map, c_bytes, u_bytes = unpack_selected_subchunks(blob, needed_subs)
                    stats["body_blocks"] += 1
                    stats["subchunks_read"] += len(needed_subs)
                    stats["comp_bytes_decompressed"] += c_bytes
                    stats["uncomp_bytes_decompressed"] += u_bytes
                    for nid, sub_ix, sub_off, length in reqs:
                        frame = sub_map[sub_ix][sub_off:sub_off + length]
                        if len(frame) != length:
                            raise ValueError("corrupt sub-chunk slice")
                        records[nid] = frame

            acc = hashlib.sha256()
            for rid, raw_b in sorted(records.items()):
                out_bytes += len(raw_b)
                acc.update(struct.pack("<qI", rid, len(raw_b)))
                acc.update(raw_b)
            digest = acc.hexdigest()
            stats["output_raw_bytes"] = out_bytes

        return lids, edges, intervals_out, out_bytes, digest, stats

    # ==================== Contract C2: Joint Feasibility & 2-Branch Partition ====================
    def query_c2_branches(self, aid: int, *, as_of_epoch: int = None, uncertainty_us: dict = None,
                          clock: str = "possible", mode: str = "directory",
                          window: int = WINDOW, response_slack_us: int = 0) -> dict:
        """Group tight intervals and read parent bounds in the same SQLite snapshot."""
        # Fast C11-backed C2 evaluation when not inside caller transaction or custom query hook
        if (self._native is not None and not self.db.in_transaction and not self.db._trace_active
                and "query" not in self.__dict__):
            fac = self.query_factorized(
                aid, as_of_epoch=as_of_epoch, uncertainty_us=uncertainty_us,
                clock=clock, want_intervals=False, want_groups=True, mode=mode,
                window=window, response_slack_us=response_slack_us,
                block_certificates=False,
            )
            ep_bound = fac["pinned_epoch"]
            lids = fac["log_ids"]
            bruns = fac["certificate_runs"]
            groups_c = fac["groups"]
            stats = fac["stats"]
            if not bruns:
                return {
                    "alert_id": aid, "pinned_epoch": ep_bound, "log_ids": lids, "edges": [],
                    "joint_groups": 0, "split_groups": 0, "groups": [], "stats": dict(stats),
                }
            # Reconstruct edges + evaluate split groups in O(n_bruns)
            edges = []
            runs_by_parent = collections.defaultdict(list)
            for base_nid, cnt, lid, flo, fhi in bruns:
                runs_by_parent[lid].append((base_nid, cnt, flo, fhi))
                if cnt == 1:
                    edges.append((base_nid, lid))
                else:
                    edges.extend((base_nid + k, lid) for k in range(cnt))
            edges.sort()

            parent_meta = fac["split_bounds"]

            groups_out = []
            n_joint = 0
            n_split = 0
            for lid, lo, hi in groups_c:
                pruns = runs_by_parent[lid]
                if lo is not None:
                    n_joint += 1
                    pkts = []
                    for base_nid, cnt, _, _ in pruns:
                        if cnt == 1:
                            pkts.append(base_nid)
                        else:
                            pkts.extend(range(base_nid, base_nid + cnt))
                    pkts.sort()
                    groups_out.append({
                        "parent_id": lid, "status": "joint",
                        "joint_interval": (lo, hi), "packets": pkts,
                    })
                else:
                    n_split += 1
                    e_l, f_l = parent_meta[lid]
                    early_pkts, late_pkts = [], []
                    e_lo, e_hi = SQLITE_MIN, SQLITE_MAX
                    l_lo, l_hi = SQLITE_MIN, SQLITE_MAX
                    for base_nid, cnt, flo, fhi in pruns:
                        seq = [base_nid] if cnt == 1 else list(range(base_nid, base_nid + cnt))
                        if flo == e_l:
                            early_pkts.extend(seq)
                            if flo > e_lo: e_lo = flo
                            if fhi < e_hi: e_hi = fhi
                        else:
                            late_pkts.extend(seq)
                            if flo > l_lo: l_lo = flo
                            if fhi < l_hi: l_hi = fhi
                    early_pkts.sort()
                    late_pkts.sort()
                    groups_out.append({
                        "parent_id": lid, "status": "split_2",
                        "early_branch": {"witness_instant": e_l, "joint_interval": (e_lo, e_hi), "packets": early_pkts},
                        "late_branch": {"witness_instant": f_l, "joint_interval": (l_lo, l_hi), "packets": late_pkts},
                    })
            return {
                "alert_id": aid, "pinned_epoch": ep_bound, "log_ids": lids, "edges": edges,
                "joint_groups": n_joint, "split_groups": n_split, "groups": groups_out, "stats": dict(stats),
            }

        owned = not self.db.in_transaction
        if owned:
            self.db.execute("BEGIN")
        try:
            return self._query_c2_snapshot(aid, as_of_epoch, uncertainty_us, clock, mode,
                                           window, response_slack_us)
        finally:
            if owned:
                self.db.rollback()

    def _query_c2_snapshot(self, aid, as_of_epoch, uncertainty_us, clock, mode, window, response_slack_us):
        lids, edges, intervals, _, _, stats = self.query(
            aid,
            as_of_epoch=as_of_epoch,
            uncertainty_us=uncertainty_us,
            clock=clock,
            want_intervals=True,
            want_raw=False,
            mode=mode,
            window=window,
            response_slack_us=response_slack_us,
        )
        ep_bound = stats["pinned_epoch"]
        at, = self.db.execute("SELECT t FROM alarm WHERE id=?", (aid,)).fetchone()

        by_parent = collections.defaultdict(list)
        for nid, lid, flo, fhi in intervals:
            by_parent[lid].append((nid, flo, fhi))

        parent_meta = {}
        parent_ids = sorted(by_parent)
        for off in range(0, len(parent_ids), 480):
            part = parent_ids[off:off + 480]
            qs = ",".join("?" for _ in part)
            for lid, lt, sname in self.db.execute(
                f"SELECT l.id, l.t, s.name FROM log l JOIN sources s ON s.id=l.s WHERE l.id IN ({qs})",
                part,
            ):
                d = 0 if clock == "point" or not uncertainty_us else uncertainty_us[sname]
                e_l = max(lt, at - window)
                f_l = min(lt + d, at + response_slack_us)
                parent_meta[lid] = (e_l, f_l)

        groups_out = []
        n_joint = 0
        n_split = 0
        for lid in parent_ids:
            members = by_parent[lid]
            e_l, f_l = parent_meta[lid]
            L = max(m[1] for m in members)
            U = min(m[2] for m in members)
            if L <= U:
                n_joint += 1
                groups_out.append({
                    "parent_id": lid,
                    "status": "joint",
                    "joint_interval": (L, U),
                    "packets": [m[0] for m in members],
                })
            else:
                n_split += 1
                early = [m for m in members if m[1] == e_l]
                late = [m for m in members if m[1] > e_l]
                groups_out.append({
                    "parent_id": lid,
                    "status": "split_2",
                    "early_branch": {
                        "witness_instant": e_l,
                        "joint_interval": (max(m[1] for m in early), min(m[2] for m in early)),
                        "packets": [m[0] for m in early],
                    },
                    "late_branch": {
                        "witness_instant": f_l,
                        "joint_interval": (max(m[1] for m in late), min(m[2] for m in late)),
                        "packets": [m[0] for m in late],
                    },
                })
        return {
            "alert_id": aid,
            "pinned_epoch": ep_bound,
            "log_ids": lids,
            "edges": edges,
            "joint_groups": n_joint,
            "split_groups": n_split,
            "groups": groups_out,
            "stats": dict(stats),
        }

    def factorized_ps_metrics(self, aid: int, *, uncertainty_us: dict = None,
                              window: int = WINDOW, response_slack_us: int = 0,
                              unpack_edge_cap: int = 50_000_000) -> dict:
        """Measure C11 factorized parent-set RAM bytes, per-parent degree aggregation, and streaming unpack throughput."""
        if self._native is None or _ACCEL is None:
            raise RuntimeError("factorized_ps_metrics requires native C11 accelerator")
        has_uncert = int(bool(uncertainty_us))
        if uncertainty_us:
            n_u, u_names, u_vals = self._encode_uncert_c(uncertainty_us)
        else:
            n_u, u_names, u_vals = 0, None, None
        m = _CFactorizedMetrics()
        rc = _ACCEL.wstore_factorized_ps_metrics(
            self._native, int(aid), n_u, u_names, u_vals, has_uncert,
            int(window), int(response_slack_us), int(unpack_edge_cap), ctypes.byref(m),
        )
        if rc == 1:
            raise KeyError(aid)
        if rc == 2:
            raise EpochDroppedError(f"Requested epoch < retained floor")
        if rc != 0:
            raise RuntimeError(f"wstore_factorized_ps_metrics failed rc={rc}")
        return {
            "total_streams": int(m.total_streams),
            "total_edges": int(m.total_edges),
            "n_buckets": int(m.n_buckets),
            "n_bkt_logs": int(m.n_bkt_logs),
            "n_cert_units": int(m.n_cert_units),
            "n_unit_bkts": int(m.n_unit_bkts),
            "factorized_ram_bytes": int(m.factorized_ram_bytes),
            "explicit_pair_bytes": int(m.explicit_pair_bytes),
            "cert_ms": float(m.cert_ms),
            "degree_agg_ms": float(m.degree_agg_ms),
            "unpacked_sample_edges": int(m.unpacked_sample_edges),
            "unpack_sample_ms": float(m.unpack_sample_ms),
            "unpack_checksum": int(m.unpack_checksum),
        }

    # ==================== Contract C4: Continuous Skew-Budget Controllability ====================
    def _probe_extremal_packets_c4(self, ah: str, lp: str, pkt_lo: int, pkt_hi: int,
                                   p_piv: int, q_piv: int, ep_bound: int, needed_ports: set,
                                   c4_mode: str = "two_probe_dir") -> tuple[dict, list, dict]:
        """Generalized Proposition 2 packet extraction over arbitrary asymmetric windows (W1, D1, W2, D2),
        covering both P >= Q (two extremal probes) and P < Q (two tail probes + interior (P, Q) fallback),
        across `two_probe_dir`, `block_scan`, and `packet_scan`."""
        extremes = {pt: [None, None] for pt in needed_ports}
        interior_pkts = []
        stats = {
            "candidate_blocks": 0, "visited_blocks": 0, "certified_blocks": 0,
            "decoded_blocks": 0, "decoded_timestamps": 0, "metadata_bytes": 0,
        }
        if pkt_lo > pkt_hi:
            return extremes, interior_pkts, stats

        use_dir = (c4_mode == "two_probe_dir") and (
            self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' AND name='blocks_directory'"
            ).fetchone() is not None
        )
        spans = [s for s, in self.db.execute(
            "SELECT span FROM spans WHERE h=? AND p=? AND min_epoch<=?", (ah, lp, ep_bound)
        )]
        seen_g = {}
        if use_dir:
            for sp in spans:
                for gid, lo, hi, dir_port in self.db.execute(
                    """SELECT g, lo, hi, dir_port FROM blocks INDEXED BY blocks_directory
                       WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?""",
                    (ah, lp, sp, max(SQLITE_MIN, pkt_lo - sp), pkt_hi, pkt_lo, ep_bound),
                ):
                    seen_g[gid] = (lo, hi, dir_port)
                    stats["metadata_bytes"] += 28
        else:
            for sp in spans:
                for gid, lo, hi in self.db.execute(
                    """SELECT g, lo, hi FROM blocks INDEXED BY blocks_starts
                       WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?""",
                    (ah, lp, sp, max(SQLITE_MIN, pkt_lo - sp), pkt_hi, pkt_lo, ep_bound),
                ):
                    seen_g[gid] = (lo, hi, None)
                    stats["metadata_bytes"] += 24
        if not seen_g:
            return extremes, interior_pkts, stats

        stats["candidate_blocks"] = len(seen_g)
        r_cut = (p_piv + 1) if p_piv >= q_piv else q_piv
        has_interior = (p_piv + 1 < q_piv)
        block_cache = {}
        visited_set = set()

        def get_block_pkts(gid, blo, bhi):
            if gid not in block_cache:
                nav, = self.db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
                slots = list(SUB_SLOT.iter_unpack(nav))
                t_blob, = self.db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                ts = decode_times(t_blob, blo, bhi, len(slots), self.time_codec)
                stats["decoded_blocks"] += 1
                stats["decoded_timestamps"] += len(slots)
                stats["metadata_bytes"] += len(nav) + len(t_blob)
                block_cache[gid] = [
                    (nid, nt, None if raw_port == -1 else raw_port)
                    for (nid, raw_port, _, _, _), nt in zip(slots, ts)
                    if pkt_lo <= nt <= pkt_hi
                ]
            return block_cache[gid]

        if c4_mode == "packet_scan":
            for gid, (blo, bhi, _) in sorted(seen_g.items()):
                visited_set.add(gid)
                interior_pkts.extend(get_block_pkts(gid, blo, bhi))
            stats["visited_blocks"] = len(visited_set)
            return extremes, interior_pkts, stats

        if c4_mode == "block_scan" or not use_dir:
            for gid, (blo, bhi, _) in sorted(seen_g.items()):
                visited_set.add(gid)
                for nid, nt, nport in get_block_pkts(gid, blo, bhi):
                    if nt <= p_piv:
                        for pt in needed_ports:
                            if pt is None or pt == nport:
                                cur = extremes[pt][0]
                                if cur is None or nt > cur[1]:
                                    extremes[pt][0] = (nid, nt, nport)
                    elif nt >= r_cut:
                        for pt in needed_ports:
                            if pt is None or pt == nport:
                                cur = extremes[pt][1]
                                if cur is None or nt < cur[1]:
                                    extremes[pt][1] = (nid, nt, nport)
                    else:
                        interior_pkts.append((nid, nt, nport))
            stats["visited_blocks"] = len(visited_set)
            return extremes, interior_pkts, stats

        # Mode: two_probe_dir (Proposition 2(1) + 2(2))
        if has_interior:
            for gid, (blo, bhi, dpt) in seen_g.items():
                if bhi > p_piv and blo < q_piv:
                    if dpt is not None:
                        nport = None if dpt == -1 else dpt
                        if None not in needed_ports and nport not in needed_ports:
                            continue
                    visited_set.add(gid)
                    for nid, nt, nport in get_block_pkts(gid, blo, bhi):
                        if nt <= p_piv:
                            for pt in needed_ports:
                                if pt is None or pt == nport:
                                    cur = extremes[pt][0]
                                    if cur is None or nt > cur[1]:
                                        extremes[pt][0] = (nid, nt, nport)
                        elif nt >= r_cut:
                            for pt in needed_ports:
                                if pt is None or pt == nport:
                                    cur = extremes[pt][1]
                                    if cur is None or nt < cur[1]:
                                        extremes[pt][1] = (nid, nt, nport)
                        else:
                            interior_pkts.append((nid, nt, nport))

        left_blks = sorted(
            [(gid, blo, bhi, dpt) for gid, (blo, bhi, dpt) in seen_g.items() if blo <= p_piv],
            key=lambda x: (min(x[2], p_piv), x[1]),
            reverse=True,
        )
        pending_left = set(needed_ports)
        for gid, blo, bhi, dpt in left_blks:
            ub = min(bhi, p_piv)
            pending_left = {pt for pt in pending_left if extremes[pt][0] is None or extremes[pt][0][1] < ub}
            if not pending_left:
                break
            if dpt is not None:
                nport = None if dpt == -1 else dpt
                if None not in pending_left and nport not in pending_left:
                    continue
                visited_set.add(gid)
                if bhi <= p_piv:
                    for pt in pending_left:
                        if pt is None or pt == nport:
                            cur = extremes[pt][0]
                            if cur is None or bhi > cur[1]:
                                extremes[pt][0] = (0, bhi, nport)
                    continue
            else:
                visited_set.add(gid)
            for nid, nt, nport in get_block_pkts(gid, blo, bhi):
                if nt > p_piv:
                    continue
                for pt in pending_left:
                    if pt is None or pt == nport:
                        cur = extremes[pt][0]
                        if cur is None or nt > cur[1]:
                            extremes[pt][0] = (nid, nt, nport)

        right_blks = sorted(
            [(gid, blo, bhi, dpt) for gid, (blo, bhi, dpt) in seen_g.items() if bhi >= r_cut],
            key=lambda x: (max(x[1], r_cut), x[2]),
        )
        pending_right = set(needed_ports)
        for gid, blo, bhi, dpt in right_blks:
            lb = max(blo, r_cut)
            pending_right = {pt for pt in pending_right if extremes[pt][1] is None or extremes[pt][1][1] > lb}
            if not pending_right:
                break
            if dpt is not None:
                nport = None if dpt == -1 else dpt
                if None not in pending_right and nport not in pending_right:
                    continue
                visited_set.add(gid)
                if blo >= r_cut:
                    for pt in pending_right:
                        if pt is None or pt == nport:
                            cur = extremes[pt][1]
                            if cur is None or blo < cur[1]:
                                extremes[pt][1] = (0, blo, nport)
                    continue
            else:
                visited_set.add(gid)
            for nid, nt, nport in get_block_pkts(gid, blo, bhi):
                if nt < r_cut:
                    continue
                for pt in pending_right:
                    if pt is None or pt == nport:
                        cur = extremes[pt][1]
                        if cur is None or nt < cur[1]:
                            extremes[pt][1] = (nid, nt, nport)

        stats["visited_blocks"] = len(visited_set)
        stats["certified_blocks"] = stats["candidate_blocks"] - stats["decoded_blocks"]
        return extremes, interior_pkts, stats

    def query_c4_skew(self, aid: int, *, skew_budget_us: float,
                      as_of_epoch: int = None, uncertainty_us: dict = None,
                      domain: str = "continuous", window: int = WINDOW,
                      response_slack_us: int = 0, net_window: int = None,
                      net_slack_us: int = None, want_triples: bool = True,
                      compute_max_budget: bool = True, c4_mode: str = "two_probe_dir",
                      use_buckets: bool = True, accel: bool = True) -> dict:
        """Evaluate Contract C4 over real clock offsets `delta in [-B, B]_R` across general hop windows."""
        w1, d1 = window, response_slack_us
        w2 = w1 if net_window is None else net_window
        d2 = d1 if net_slack_us is None else net_slack_us
        if (type(w1) is not int or w1 <= 0 or type(d1) is not int or d1 < 0
                or type(w2) is not int or w2 <= 0 or type(d2) is not int or d2 < 0):
            raise ValueError("windows must be positive integers and slacks nonnegative integers")
        if not math.isfinite(skew_budget_us) or skew_budget_us < 0:
            raise ValueError("skew_budget_us must be finite and nonnegative")
        if domain not in ("continuous", "closed"):
            raise ValueError("domain must be 'continuous' or 'closed'")
        if c4_mode not in ("two_probe_dir", "block_scan", "packet_scan"):
            raise ValueError("c4_mode must be 'two_probe_dir', 'block_scan', or 'packet_scan'")
        if uncertainty_us:
            for sname, d in uncertainty_us.items():
                if type(d) is not int or d < 0:
                    raise ValueError("source uncertainty must be a nonnegative integer")
        B = float(skew_budget_us)

        # Fast native C11 single-snapshot path when explicit strong_triples enumeration is not requested
        if (accel and not want_triples and self._native is not None and _ACCEL is not None
                and not self.db.in_transaction and not self.db._trace_active
                and SQLITE_MIN <= aid <= SQLITE_MAX
                and w1 <= SQLITE_MAX and d1 <= SQLITE_MAX and w2 <= SQLITE_MAX and d2 <= SQLITE_MAX
                and (as_of_epoch is None or SQLITE_MIN <= as_of_epoch <= SQLITE_MAX)
                and (not uncertainty_us or all("\x00" not in k and v <= SQLITE_MAX for k, v in uncertainty_us.items()))):
            mode_code = {"packet_scan": 0, "block_scan": 1, "two_probe_dir": 2}[c4_mode]
            has_uncert = int(bool(uncertainty_us))
            if uncertainty_us:
                n_u, u_names, u_vals = self._encode_uncert_c(uncertainty_us)
            else:
                n_u, u_names, u_vals = 0, None, None
            ptr = _ACCEL.wstore_query_c4(
                self._native, int(aid),
                1 if as_of_epoch is not None else 0, int(as_of_epoch or 0),
                n_u, u_names, u_vals, has_uncert,
                B, 1 if domain == "continuous" else 0,
                int(w1), int(d1), int(w2), int(d2),
                1 if compute_max_budget else 0, mode_code, 1 if use_buckets else 0,
            )
            if not ptr:
                raise RuntimeError("Native wstore_query_c4 returned NULL")
            try:
                r = ptr.contents
                if r.status == 1:
                    raise KeyError(aid)
                if r.status == 2:
                    raise EpochDroppedError(f"Requested epoch {as_of_epoch} < retained floor")
                if r.status != 0:
                    raise RuntimeError(f"Native wstore_query_c4 failed status={r.status}")
                return {
                    "alert_id": aid,
                    "pinned_epoch": int(r.pinned_epoch),
                    "skew_budget_us": B,
                    "domain": domain,
                    "weak_survives": bool(r.weak_survives),
                    "strong_survives": bool(r.strong_survives),
                    "strong_triples": [],
                    "max_strong_budget_us": float(r.max_strong_budget_us) if r.has_max_strong else None,
                    "max_strong_attained": bool(r.max_strong_attained),
                    "max_weak_budget_us": float(r.max_weak_budget_us) if r.has_max_weak else None,
                    "max_weak_attained": bool(r.max_weak_attained),
                    "two_probe_blocks_decoded": int(r.decoded_blocks),
                    "candidate_blocks": int(r.candidate_blocks),
                    "visited_blocks": int(r.visited_blocks),
                    "certified_blocks": int(r.certified_blocks),
                    "decoded_timestamps": int(r.decoded_timestamps),
                    "metadata_bytes": int(r.metadata_bytes),
                    "log_units": int(r.log_units),
                }
            finally:
                _ACCEL.wc4_free(ptr)

        own_tx = not self.db.in_transaction
        if own_tx:
            self.db.execute("BEGIN")
        try:
            self._check_retention_floor(as_of_epoch)
            root = self.db.execute(
                "SELECT t, h, p, epoch, (SELECT max(epoch) FROM clock) FROM alarm WHERE id=?",
                (aid,),
            ).fetchone()
            if root is None:
                raise KeyError(aid)
            at, ah, ap, root_epoch, head = root
            ep_bound = head if as_of_epoch is None else min(as_of_epoch, head)
            if root_epoch > ep_bound:
                raise KeyError(aid)
            if not ah:
                return {
                    "alert_id": aid, "pinned_epoch": ep_bound, "skew_budget_us": B,
                    "domain": domain, "weak_survives": False, "strong_survives": False,
                    "strong_triples": [], "max_strong_budget_us": None,
                    "max_strong_attained": False, "max_weak_budget_us": None,
                    "max_weak_attained": False, "two_probe_blocks_decoded": 0,
                    "candidate_blocks": 0, "visited_blocks": 0, "certified_blocks": 0,
                    "decoded_timestamps": 0, "metadata_bytes": 0, "log_units": 0,
                }

            if uncertainty_us:
                widths = {}
                for sname, d in uncertainty_us.items():
                    is_open = (domain == "continuous" and d > 0)
                    widths[sname] = (d + 1 if is_open else d, is_open)
                max_w = max((w for w, _ in widths.values()), default=0)
            else:
                widths = None
                max_w = 0

            L_a = at - w1
            U_a = at + d1
            p_piv = L_a + d2
            q_piv = U_a - w2
            pkt_lo = _sql_tick(L_a - w2)
            pkt_hi = _sql_tick(U_a + d2)

            def fetch_log_buckets_in(lo_t: int, hi_t: int):
                by_p = collections.defaultdict(list)
                n_units = 0
                if use_buckets and self.has_log_buckets_v2:
                    smap = self._get_source_names_by_id()
                    if ap is not None:
                        rows_b = self.db.execute(
                            """SELECT t, port, s FROM log_buckets
                               WHERE h=? AND p_is_null=0 AND p=? AND t BETWEEN ? AND ? AND min_epoch<=?""",
                            (ah, ap, lo_t, hi_t, ep_bound),
                        ).fetchall()
                        for lt, bport, sid in rows_b:
                            sname = smap.get(sid)
                            if widths is not None and sname not in widths:
                                continue
                            n_units += 1
                            w_us, left_open = widths[sname] if widths is not None else (0, False)
                            by_p[ap].append((0, lt, None if bport == -1 else bport, w_us, left_open))
                    else:
                        rows_b = self.db.execute(
                            """SELECT t, p_is_null, p, port, s FROM log_buckets
                               WHERE h=? AND t BETWEEN ? AND ? AND min_epoch<=?""",
                            (ah, lo_t, hi_t, ep_bound),
                        ).fetchall()
                        for lt, p_null, lp, bport, sid in rows_b:
                            if p_null or not lp:
                                continue
                            sname = smap.get(sid)
                            if widths is not None and sname not in widths:
                                continue
                            n_units += 1
                            w_us, left_open = widths[sname] if widths is not None else (0, False)
                            by_p[lp].append((0, lt, None if bport == -1 else bport, w_us, left_open))
                    return by_p, n_units
                return fetch_raw_logs_in(lo_t, hi_t)

            def fetch_raw_logs_in(lo_t: int, hi_t: int):
                if ap is not None:
                    rows_l = self.db.execute(
                        """SELECT l.id, l.t, l.p, l.port, s.name FROM log l JOIN sources s ON s.id=l.s
                           WHERE l.h=? AND l.t BETWEEN ? AND ? AND l.p=? AND l.epoch<=?""",
                        (ah, lo_t, hi_t, ap, ep_bound),
                    ).fetchall()
                else:
                    rows_l = self.db.execute(
                        """SELECT l.id, l.t, l.p, l.port, s.name FROM log l JOIN sources s ON s.id=l.s
                           WHERE l.h=? AND l.t BETWEEN ? AND ? AND l.epoch<=?""",
                        (ah, lo_t, hi_t, ep_bound),
                    ).fetchall()
                by_p = collections.defaultdict(list)
                n_units = 0
                for lid, lt, lp, lport, sname in rows_l:
                    if widths is not None and sname not in widths:
                        continue
                    if lp is None or lp == "":
                        continue
                    n_units += 1
                    w_us, left_open = widths[sname] if widths is not None else (0, False)
                    by_p[lp].append((lid, lt, lport, w_us, left_open))
                return by_p, n_units

            def merge_survival(intervals_list):
                intervals_list.sort(key=lambda x: (x[0], x[1]))
                m = []
                for lo, lo_op, hi, hi_op in intervals_list:
                    if not m:
                        m.append([lo, lo_op, hi, hi_op])
                        continue
                    cur = m[-1]
                    if lo < cur[2] or (lo == cur[2] and not (cur[3] and lo_op)):
                        if hi > cur[2] or (hi == cur[2] and not hi_op):
                            cur[2] = hi
                            cur[3] = hi_op
                    else:
                        m.append([lo, lo_op, hi, hi_op])
                return m

            margin_lo = int(math.ceil(B)) + 2
            margin_hi = int(math.ceil(B)) + 2
            extremes_cache = {}
            agg_stats = collections.Counter()
            last_log_units = 0
            fixed_strong_hit = False

            while True:
                l_lo = _sql_tick(L_a - max_w - margin_lo)
                l_hi = _sql_tick(U_a + margin_hi)
                logs_by_peer, last_log_units = fetch_log_buckets_in(l_lo, l_hi)

                surv_intervals = []
                best_strong = None
                fixed_strong_hit = False
                for lp, plogs in logs_by_peer.items():
                    needed_ports = {lport for _, _, lport, _, _ in plogs}
                    cached = extremes_cache.get(lp)
                    if cached is None or (c4_mode != "packet_scan" and not needed_ports.issubset(cached[0])):
                        union_ports = needed_ports | (cached[0] if cached else set())
                        ext, int_pkts, st_blk = self._probe_extremal_packets_c4(
                            ah, lp, pkt_lo, pkt_hi, p_piv, q_piv, ep_bound, union_ports, c4_mode=c4_mode
                        )
                        for k_s, v_s in st_blk.items():
                            agg_stats[k_s] += v_s
                        extremes_cache[lp] = (union_ports, ext, int_pkts)
                    _, ext_map, int_pkts = extremes_cache[lp]

                    seen_bkt = set()
                    for _, s_l, lport, w_us, left_open in plogs:
                        bkey = (s_l, lport, w_us, left_open)
                        if bkey in seen_bkt:
                            continue
                        seen_bkt.add(bkey)
                        if c4_mode == "packet_scan":
                            pair_cands = [p for p in int_pkts if lport is None or lport == p[2]]
                        else:
                            pair_cands = [p for p in ext_map.get(lport, (None, None)) if p is not None]
                            if int_pkts:
                                pair_cands.extend(p for p in int_pkts if lport is None or lport == p[2])
                        for _, nt, _ in pair_cands:
                            u_bound = max(L_a, nt - d2)
                            v_bound = min(U_a, nt + w2)
                            if u_bound > v_bound:
                                continue
                            d_lo = u_bound - s_l - w_us
                            d_hi = v_bound - s_l
                            if d_lo > d_hi or (d_lo == d_hi and left_open):
                                continue
                            surv_intervals.append((d_lo, left_open, d_hi, False))
                            ok_minus_b = (-B > d_lo) if left_open else (-B >= d_lo)
                            if ok_minus_b and B <= d_hi:
                                fixed_strong_hit = True
                            if d_lo <= 0.0 <= d_hi and not (left_open and d_lo == 0.0):
                                cand_b = min(-d_lo, d_hi)
                                cand_strict = left_open and (-d_lo <= d_hi)
                                if best_strong is None or (cand_b, not cand_strict) > best_strong:
                                    best_strong = (cand_b, not cand_strict)

                merged = merge_survival(surv_intervals)
                zero_comp = None
                for lo, lo_op, hi, hi_op in merged:
                    if (lo < 0.0 or (lo == 0.0 and not lo_op)) and (hi > 0.0 or (hi == 0.0 and not hi_op)):
                        zero_comp = (lo, lo_op, hi, hi_op)
                        break

                if not compute_max_budget or zero_comp is None:
                    break
                z_lo, _, z_hi, _ = zero_comp
                req_margin_lo = int(math.ceil(z_hi)) + 2
                req_margin_hi = int(math.ceil(-z_lo)) + 2
                need_more_lo = (req_margin_lo > margin_lo and l_lo > SQLITE_MIN)
                need_more_hi = (req_margin_hi > margin_hi and l_hi < SQLITE_MAX)
                if not need_more_lo and not need_more_hi:
                    break
                if need_more_lo:
                    margin_lo = max(req_margin_lo + 4, margin_lo * 2)
                if need_more_hi:
                    margin_hi = max(req_margin_hi + 4, margin_hi * 2)

            weak_survives = False
            for lo, lo_op, hi, hi_op in merged:
                covers_minus = (-B > lo) if lo_op else (-B >= lo)
                covers_plus = (B < hi) if hi_op else (B <= hi)
                if covers_minus and covers_plus:
                    weak_survives = True
                    break

            max_weak = None
            max_weak_attained = False
            if zero_comp is not None:
                z_lo, z_lo_op, z_hi, z_hi_op = zero_comp
                max_weak = min(-z_lo, z_hi)
                strict_left = z_lo_op and (-z_lo <= z_hi)
                strict_right = z_hi_op and (z_hi <= -z_lo)
                max_weak_attained = not (strict_left or strict_right)

            strong_exists_2probe = fixed_strong_hit

            strong_triples = []
            if want_triples and strong_exists_2probe:
                b_lo_log = _sql_tick(L_a - max_w - (int(math.ceil(B)) + 2))
                b_hi_log = _sql_tick(U_a + (int(math.ceil(B)) + 2))
                b_logs_by_peer, _ = fetch_raw_logs_in(b_lo_log, b_hi_log)
                for lp, plogs in b_logs_by_peer.items():
                    spans = [s for s, in self.db.execute(
                        "SELECT span FROM spans WHERE h=? AND p=? AND min_epoch<=?", (ah, lp, ep_bound)
                    )]
                    seen_g = {}
                    for sp in spans:
                        for gid, lo, hi in self.db.execute(
                            """SELECT g, lo, hi FROM blocks INDEXED BY blocks_starts
                               WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?""",
                            (ah, lp, sp, max(SQLITE_MIN, pkt_lo - sp), pkt_hi, pkt_lo, ep_bound),
                        ):
                            seen_g[gid] = (lo, hi)
                    pkts = []
                    for gid, (blo, bhi) in sorted(seen_g.items()):
                        nav, = self.db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
                        slots = list(SUB_SLOT.iter_unpack(nav))
                        t_blob, = self.db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                        ts = decode_times(t_blob, blo, bhi, len(slots), self.time_codec)
                        for (nid, raw_port, _, _, _), nt in zip(slots, ts):
                            if pkt_lo <= nt <= pkt_hi:
                                pkts.append((nid, nt, None if raw_port == -1 else raw_port))
                    for lid, s_l, lport, w_us, left_open in plogs:
                        for nid, nt, nport in pkts:
                            if lport is not None and lport != nport:
                                continue
                            u_bound = max(L_a, nt - d2)
                            v_bound = min(U_a, nt + w2)
                            if u_bound > v_bound:
                                continue
                            d_lo = u_bound - s_l - w_us
                            d_hi = v_bound - s_l
                            if d_lo > d_hi or (d_lo == d_hi and left_open):
                                continue
                            ok_minus_B = (-B > d_lo) if left_open else (-B >= d_lo)
                            if ok_minus_B and B <= d_hi:
                                strong_triples.append((nid, lid))
                strong_triples.sort()

            return {
                "alert_id": aid,
                "pinned_epoch": ep_bound,
                "skew_budget_us": B,
                "domain": domain,
                "weak_survives": weak_survives,
                "strong_survives": strong_exists_2probe,
                "strong_triples": strong_triples,
                "max_strong_budget_us": best_strong[0] if best_strong is not None else None,
                "max_strong_attained": best_strong[1] if best_strong is not None else False,
                "max_weak_budget_us": max_weak,
                "max_weak_attained": max_weak_attained,
                "two_probe_blocks_decoded": int(agg_stats["decoded_blocks"]),
                "candidate_blocks": int(agg_stats["candidate_blocks"]),
                "visited_blocks": int(agg_stats["visited_blocks"]),
                "certified_blocks": int(agg_stats["certified_blocks"]),
                "decoded_timestamps": int(agg_stats["decoded_timestamps"]),
                "metadata_bytes": int(agg_stats["metadata_bytes"]),
                "log_units": int(last_log_units),
            }
        finally:
            if own_tx:
                self.db.rollback()
