"""Publish independent SQLite snapshots and query complete P3 evidence on a sealed file."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import struct
import tempfile
from types import SimpleNamespace

from empty_guard import decode_text_payload
from unified_witness_store import UnifiedWitnessStore


FRAME = struct.Struct("<qI")
MAX_I64 = 2**63 - 1


def file_sha(path):
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(2**20), b""):
            h.update(chunk)
    return h.hexdigest()


def create_seal(source, target):
    """SQLite backup includes committed WAL data while obtaining a consistent snapshot."""
    source, target = Path(source).resolve(), Path(target).resolve()
    if target.exists() or source == target:
        raise FileExistsError("Sealing requires a new, independent directory")
    target.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".sealing-", dir=target.parent))
    try:
        path = stage / "snapshot.sqlite"
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src:
            with closing(sqlite3.connect(path)) as dest:
                src.backup(dest)
                if dest.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower() != "delete":
                    raise RuntimeError("Cannot publish a rollback-journal-mode snapshot")
                if dest.execute("PRAGMA quick_check").fetchone() != ("ok",):
                    raise ValueError("Snapshot integrity check failed")
        if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
            raise RuntimeError("Sealed snapshot has sidecars")
        marker = stage / "seal.json"
        marker.write_text(json.dumps({"format": 1, "bytes": path.stat().st_size, "sha256": file_sha(path)}) + "\n")
        path.chmod(0o444)
        marker.chmod(0o444)
        stage.chmod(0o555)
        os.rename(stage, target)
    except BaseException:
        if stage.exists():
            stage.chmod(0o700)
            shutil.rmtree(stage)
        raise


class SealedFile:
    """Validate a published snapshot once before allowing immutable read handles."""
    def __init__(self, directory):
        directory = Path(directory)
        path, marker = directory / "snapshot.sqlite", directory / "seal.json"
        for item in (directory, path, marker):
            if item.is_symlink() or item.stat().st_mode & 0o222:
                raise ValueError("A seal must use read-only files in a read-only directory")
        if set(p.name for p in directory.iterdir()) != {"snapshot.sqlite", "seal.json"}:
            raise ValueError("Unexpected sidecar or content in sealed directory")
        for item in (path, marker):
            st = item.stat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ValueError("Sealed files must be independently owned ordinary files")
        contents = json.loads(marker.read_bytes())
        with path.open("rb") as fp:
            header = fp.read(20)
        if header[:16] != b"SQLite format 3\0" or header[18:20] != b"\x01\x01":
            raise ValueError("Sealed database requires a checkpointed rollback-format header")
        if contents != {"format": 1, "bytes": path.stat().st_size, "sha256": file_sha(path)}:
            raise ValueError("Sealed file does not match its publication manifest")
        self.manifest = contents
        self.path = path.resolve()

    def connect(self, cache_kib=65_536):
        if type(cache_kib) is not int or cache_kib <= 0:
            raise ValueError("Positive pager cache target required")
        db = sqlite3.connect(self.path.as_uri() + "?mode=ro&immutable=1", uri=True, cached_statements=128)
        db.execute(f"PRAGMA cache_size=-{cache_kib}")
        db.execute("PRAGMA mmap_size=0")
        db.execute("PRAGMA temp_store=MEMORY")
        return db


def empty_probe_sql(window, width, slack, *, native):
    """Fixed-width, reusable statement for a sealed compact or canonical SQL schema."""
    for value in (window, width, slack):
        if type(value) is not int or not 0 <= value <= MAX_I64:
            raise ValueError("Clock parameters must be nonnegative signed 64-bit integers")
    if window == 0:
        raise ValueError("Positive lookback required")
    host_time, peer_time = ("log_hp_t", "log_guard_hpt") if native else ("log_h_time", "log_hp_time")
    wildcard = "a.p IS NULL" if native else "a.p=''"
    bounds = f"l.t BETWEEN CAST(a.t-{window}-{width} AS INTEGER) AND CAST(a.t+{slack} AS INTEGER)"
    if not native:
        return f"""SELECT b.raw FROM alarm AS a CROSS JOIN payload AS b WHERE a.id=? AND b.id=a.id
      AND coalesce(instr(a.h,char(0)),0)=0 AND coalesce(instr(a.p,char(0)),0)=0
      AND CASE WHEN a.h IS NULL OR a.h='' THEN 1
        WHEN {wildcard} THEN NOT EXISTS(SELECT 1 FROM log AS l INDEXED BY {host_time}
          WHERE l.h=a.h AND {bounds})
        ELSE NOT EXISTS(SELECT 1 FROM log AS l INDEXED BY {peer_time}
          WHERE l.h=a.h AND l.p=a.p AND {bounds}) END"""
    return f"""SELECT b.codec, b.raw FROM (
      SELECT a.id FROM alarm AS a WHERE a.id=?
        AND coalesce(instr(a.h,char(0)),0)=0 AND coalesce(instr(a.p,char(0)),0)=0
        AND CASE WHEN a.h IS NULL OR a.h='' THEN 1
          WHEN {wildcard} THEN NOT EXISTS(SELECT 1 FROM log AS l INDEXED BY {host_time}
            WHERE l.h=a.h AND {bounds})
          ELSE NOT EXISTS(SELECT 1 FROM log AS l INDEXED BY {peer_time}
            WHERE l.h=a.h AND l.p=a.p AND {bounds}) END
    ) AS q CROSS JOIN textbody AS b WHERE b.id=q.id"""


class PreparedEmptyP3:
    """Prepared Python empty-root probe for canonical SQL controls (and Python fallback)."""
    def __init__(self, db, sql, fallback):
        self._db = db
        self._cursor = db.cursor()
        self._execute = self._cursor.execute
        self._fetch = self._cursor.fetchone
        self.sql = sql
        self._fallback = fallback
        self._zdicts = {}
        self.last_guard_hit = False

    def query(self, aid):
        self._execute(self.sql, (aid,))
        row = self._fetch()
        self.last_guard_hit = row is not None
        if row is not None:
            if len(row) == 2:
                raw = decode_text_payload(self._db, self._zdicts, row[0], row[1])
            else:
                raw = row[0]
            size = len(raw)
            digest = hashlib.sha256(FRAME.pack(aid, size))
            digest.update(raw)
            return [], [], [], size, digest.hexdigest(), []
        return self._fallback(aid)


class SealedDirectoryReader:
    """Unified single-pager immutable C11 P3 reader on an explicitly published snapshot."""
    def __init__(self, seal, widths, window, slack, group_intersections, cache_kib=65_536):
        if not isinstance(seal, SealedFile):
            raise TypeError("A validated SealedFile is required")
        self._widths = dict(widths)
        for source, width in self._widths.items():
            if type(source) is not str or "\0" in source or type(width) is not int or not 0 <= width <= MAX_I64:
                raise ValueError("Invalid source precision")
        self._window, self._slack = window, slack
        self._group = group_intersections
        if type(cache_kib) is not int or cache_kib < 2:
            raise ValueError("Positive pager cache budget required")
        probe_sql = empty_probe_sql(window, max(self._widths.values(), default=0), slack, native=True)
        self._native = UnifiedWitnessStore.open(
            seal.path, readonly=True, cache_kib=cache_kib, use_native=True, immutable=True
        )
        if not self._native.native_enabled:
            self._native.close()
            raise RuntimeError("The native directory kernel is required")
        self.guard = SimpleNamespace(sql=probe_sql, last_guard_hit=False)
        self._fast_p3 = self._native.make_fast_sealed_p3(self._widths, self._window, self._slack)

    def query(self, aid):
        ans, hit = self._fast_p3(aid)
        self.guard.last_guard_hit = hit
        return ans

    def close(self):
        self._native.close()
