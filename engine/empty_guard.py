"""Optional C1/P3 reader for verified empty host-log ranges + shared ZSTD/DEFLATE text codec."""
import ctypes
import hashlib
import struct
import zlib


MAX_I64 = (1 << 63) - 1
FRAME = struct.Struct("<qI")

TEXT_KIND_ALERT = 1
TEXT_KIND_LOG = 2
TEXT_CODEC_RAW = 0
TEXT_CODEC_ZLIB_ALERT = 1
TEXT_CODEC_ZLIB_LOG = 2
TEXT_CODEC_ZLIB_STANDALONE = 3
TEXT_CODEC_ZSTD_ALERT = 4
TEXT_CODEC_ZSTD_LOG = 5
TEXT_CODEC_ZSTD_STANDALONE = 6
ZDICT_MAX_BYTES = 16384


def _load_zstd():
    for soname in ("libzstd.so.1", "libzstd.so"):
        try:
            lib = ctypes.CDLL(soname)
            lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
            lib.ZSTD_isError.restype = ctypes.c_uint
            lib.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
            lib.ZSTD_compressBound.restype = ctypes.c_size_t
            lib.ZSTD_createCCtx.argtypes = []
            lib.ZSTD_createCCtx.restype = ctypes.c_void_p
            lib.ZSTD_freeCCtx.argtypes = [ctypes.c_void_p]
            lib.ZSTD_freeCCtx.restype = ctypes.c_size_t
            lib.ZSTD_createDCtx.argtypes = []
            lib.ZSTD_createDCtx.restype = ctypes.c_void_p
            lib.ZSTD_freeDCtx.argtypes = [ctypes.c_void_p]
            lib.ZSTD_freeDCtx.restype = ctypes.c_size_t
            lib.ZSTD_createCDict.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
            lib.ZSTD_createCDict.restype = ctypes.c_void_p
            lib.ZSTD_freeCDict.argtypes = [ctypes.c_void_p]
            lib.ZSTD_freeCDict.restype = ctypes.c_size_t
            lib.ZSTD_createDDict.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
            lib.ZSTD_createDDict.restype = ctypes.c_void_p
            lib.ZSTD_freeDDict.argtypes = [ctypes.c_void_p]
            lib.ZSTD_freeDDict.restype = ctypes.c_size_t
            lib.ZSTD_compress_usingCDict.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p,
            ]
            lib.ZSTD_compress_usingCDict.restype = ctypes.c_size_t
            lib.ZSTD_compressCCtx.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int,
            ]
            lib.ZSTD_compressCCtx.restype = ctypes.c_size_t
            lib.ZSTD_decompress_usingDDict.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p,
            ]
            lib.ZSTD_decompress_usingDDict.restype = ctypes.c_size_t
            lib.ZSTD_decompressDCtx.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t,
            ]
            lib.ZSTD_decompressDCtx.restype = ctypes.c_size_t
            lib.ZSTD_getFrameContentSize.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
            lib.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
            if hasattr(lib, "ZDICT_trainFromBuffer"):
                lib.ZDICT_trainFromBuffer.argtypes = [
                    ctypes.c_void_p, ctypes.c_size_t,
                    ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_uint,
                ]
                lib.ZDICT_trainFromBuffer.restype = ctypes.c_size_t
            return lib
        except (OSError, AttributeError):
            continue
    return None


ZSTD_LIB = _load_zstd()


def build_raw_preset_dict(payloads: list[bytes]) -> bytes:
    n = len(payloads)
    step = max(1, n // 64)
    sampled = payloads[::step][:64]
    per_item = max(128, ZDICT_MAX_BYTES // max(1, len(sampled)))
    buf = bytearray()
    for raw in sampled:
        if len(raw) <= per_item:
            buf.extend(raw)
        else:
            half = per_item // 2
            buf.extend(raw[:half])
            buf.extend(raw[-half:])
        if len(buf) >= ZDICT_MAX_BYTES:
            break
    return bytes(buf[:ZDICT_MAX_BYTES])


def train_text_dictionary(payloads: list[bytes], use_zstd: bool = True) -> tuple[bool, bytes]:
    """Deterministically train a ZSTD entropy dictionary (or raw preset dictionary fallback)."""
    if use_zstd and ZSTD_LIB is not None and hasattr(ZSTD_LIB, "ZDICT_trainFromBuffer"):
        step = max(1, len(payloads) // 512)
        sampled = payloads[::step][:512]
        tot = sum(len(x) for x in sampled)
        dcap = min(ZDICT_MAX_BYTES, max(2048, tot // 8))
        if len(sampled) >= 16 and tot >= dcap * 4:
            concat = b"".join(sampled)
            sizes = (ctypes.c_size_t * len(sampled))(*(len(x) for x in sampled))
            dbuf = ctypes.create_string_buffer(dcap)
            sz = ZSTD_LIB.ZDICT_trainFromBuffer(dbuf, dcap, concat, sizes, len(sampled))
            if not ZSTD_LIB.ZSTD_isError(sz) and sz >= 256:
                return True, ctypes.string_at(dbuf, sz)
    return (use_zstd and ZSTD_LIB is not None), build_raw_preset_dict(payloads)


def zstd_compress_row(raw: bytes, cctx, cdict=None, level: int = 3) -> bytes | None:
    if ZSTD_LIB is None or not cctx:
        return None
    bound = ZSTD_LIB.ZSTD_compressBound(len(raw))
    out = ctypes.create_string_buffer(bound)
    if cdict:
        sz = ZSTD_LIB.ZSTD_compress_usingCDict(cctx, out, bound, raw, len(raw), cdict)
    else:
        sz = ZSTD_LIB.ZSTD_compressCCtx(cctx, out, bound, raw, len(raw), level)
    if ZSTD_LIB.ZSTD_isError(sz):
        return None
    return ctypes.string_at(out, sz)


def zstd_decompress_row(blob: bytes, dctx, ddict=None) -> bytes:
    if ZSTD_LIB is None or not dctx:
        raise RuntimeError("libzstd unavailable to decode ZSTD textbody row")
    fcs = ZSTD_LIB.ZSTD_getFrameContentSize(blob, len(blob))
    if fcs in (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE) or fcs > (1 << 28):
        cap = max(65536, len(blob) * 8)
    else:
        cap = int(fcs)
    while True:
        out = ctypes.create_string_buffer(max(1, cap))
        if ddict:
            sz = ZSTD_LIB.ZSTD_decompress_usingDDict(dctx, out, cap, blob, len(blob), ddict)
        else:
            sz = ZSTD_LIB.ZSTD_decompressDCtx(dctx, out, cap, blob, len(blob))
        if not ZSTD_LIB.ZSTD_isError(sz):
            return ctypes.string_at(out, sz)
        if fcs not in (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE) or cap >= (1 << 28):
            raise ValueError("Corrupt ZSTD textbody payload")
        cap *= 2


def decode_text_payload(db, zdicts: dict, codec: int, blob: bytes, zstd_state: dict = None) -> bytes:
    if not codec:
        return blob
    if codec == TEXT_CODEC_ZLIB_STANDALONE:
        return zlib.decompress(blob, -15)
    if codec in (TEXT_CODEC_ZLIB_ALERT, TEXT_CODEC_ZLIB_LOG):
        zdict = zdicts.get(codec)
        if zdict is None:
            row = db.execute("SELECT zdict FROM dict_meta WHERE kind_id=?", (codec,)).fetchone()
            if row is None:
                raise ValueError(f"Missing preset dictionary for codec {codec}")
            zdict = bytes(row[0])
            zdicts[codec] = zdict
        d = zlib.decompressobj(-15, zdict)
        return d.decompress(blob) + d.flush()
    if codec in (TEXT_CODEC_ZSTD_ALERT, TEXT_CODEC_ZSTD_LOG, TEXT_CODEC_ZSTD_STANDALONE):
        if ZSTD_LIB is None:
            raise RuntimeError("libzstd required for codec 4..6")
        if zstd_state is None:
            zstd_state = zdicts
        dctx = zstd_state.get("_dctx")
        if not dctx:
            dctx = ZSTD_LIB.ZSTD_createDCtx()
            zstd_state["_dctx"] = dctx
        if codec == TEXT_CODEC_ZSTD_STANDALONE:
            return zstd_decompress_row(blob, dctx, None)
        ddict = zstd_state.get(("_ddict", codec))
        if not ddict:
            zdict = zdicts.get(codec)
            if zdict is None:
                row = db.execute("SELECT zdict FROM dict_meta WHERE kind_id=?", (codec,)).fetchone()
                if row is None:
                    raise ValueError(f"Missing ZSTD dictionary for codec {codec}")
                zdict = bytes(row[0])
                zdicts[codec] = zdict
            ddict = ZSTD_LIB.ZSTD_createDDict(zdict, len(zdict))
            zstd_state[("_ddict", codec)] = ddict
        return zstd_decompress_row(blob, dctx, ddict)
    raise ValueError(f"Unknown textbody codec {codec}")


EMPTY_SQL = """
SELECT q.id, b.codec, b.raw, (SELECT max(epoch) FROM clock)
FROM (
  SELECT a.id FROM alarm AS a
  WHERE a.id = ?1
    AND coalesce(instr(a.h, char(0)), 0) = 0
    AND coalesce(instr(a.p, char(0)), 0) = 0
    AND (a.h IS NULL OR a.h = '' OR NOT EXISTS (
        SELECT 1 FROM log AS l
        WHERE l.h = a.h AND l.t BETWEEN CAST(a.t - ?2 - ?3 AS INTEGER)
                                    AND CAST(a.t + ?4 AS INTEGER)
          AND (a.p IS NULL OR l.p = a.p)
    ))
) AS q CROSS JOIN textbody AS b
WHERE b.id = q.id
"""

EMPTY_SQL_LEGACY = """
SELECT q.id, 0 AS codec, b.raw, (SELECT max(epoch) FROM clock)
FROM (
  SELECT a.id FROM alarm AS a
  WHERE a.id = ?1
    AND coalesce(instr(a.h, char(0)), 0) = 0
    AND coalesce(instr(a.p, char(0)), 0) = 0
    AND (a.h IS NULL OR a.h = '' OR NOT EXISTS (
        SELECT 1 FROM log AS l
        WHERE l.h = a.h AND l.t BETWEEN CAST(a.t - ?2 - ?3 AS INTEGER)
                                    AND CAST(a.t + ?4 AS INTEGER)
          AND (a.p IS NULL OR l.p = a.p)
    ))
) AS q CROSS JOIN textbody AS b
WHERE b.id = q.id
"""


class EmptyGuardReader:
    """Latest, possible-clock, complete P3 reads on a caller-owned UnifiedWitnessStore."""

    def __init__(self, store, *, uncertainty_us, window, response_slack_us, group_intersections):
        if type(window) is not int or not 0 < window <= MAX_I64:
            raise ValueError("window must be a positive signed 64-bit integer in microseconds")
        if type(response_slack_us) is not int or not 0 <= response_slack_us <= MAX_I64:
            raise ValueError("response_slack_us must be a nonnegative signed 64-bit integer")
        if uncertainty_us is not None:
            uncertainty_us = dict(uncertainty_us)
            for source, width in uncertainty_us.items():
                if not isinstance(source, str) or type(width) is not int or not 0 <= width <= MAX_I64:
                    raise ValueError("uncertainty_us maps source names to nonnegative signed 64-bit microseconds")
                source.encode("utf-8")
        if not callable(group_intersections):
            raise TypeError("group_intersections must be callable")
        self._store = store
        self._widths = uncertainty_us
        self._max_width = max((uncertainty_us or {}).values(), default=0)
        self._window = window
        self._slack = response_slack_us
        self._groups = group_intersections
        self._zdicts = {}
        self._zstd_state = {}
        real_db = getattr(store, "_real_db", store.db)
        self._real_db = real_db
        cols = {r[1] for r in real_db.execute("PRAGMA table_info(textbody)")}
        self._probe_sql = EMPTY_SQL if "codec" in cols else EMPTY_SQL_LEGACY
        self.last_guard_hit = False
        self.last_epoch = None

    def close(self):
        if ZSTD_LIB is not None and self._zstd_state:
            for k, v in list(self._zstd_state.items()):
                if k == "_dctx" and v:
                    ZSTD_LIB.ZSTD_freeDCtx(v)
                elif isinstance(k, tuple) and k[0] == "_ddict" and v:
                    ZSTD_LIB.ZSTD_freeDDict(v)
            self._zstd_state.clear()

    def query(self, aid, *, as_of_epoch=None):
        self.last_guard_hit = False
        self.last_epoch = None
        if as_of_epoch is None:
            row = self._store.db.execute(self._probe_sql, (aid, self._window, self._max_width, self._slack)).fetchone()
            if row is not None:
                rid, codec, blob, epoch = row
                raw = decode_text_payload(self._real_db, self._zdicts, codec, blob, self._zstd_state)
                digest = hashlib.sha256(FRAME.pack(rid, len(raw)))
                digest.update(raw)
                self.last_guard_hit = True
                self.last_epoch = epoch
                return [], [], [], len(raw), digest.hexdigest(), []

        logs, edges, intervals, size, digest, stats = self._store.query(
            aid, as_of_epoch=as_of_epoch, uncertainty_us=self._widths, window=self._window,
            response_slack_us=self._slack, clock="possible", want_intervals=True,
            want_raw=True, mode="run_sweep")
        groups = self._groups(intervals)
        self.last_epoch = stats["pinned_epoch"]
        return logs, edges, intervals, size, digest, groups
