"""Complete P3 over the published SQLite B-trees with cursor-local SHA-256."""
from contextlib import ExitStack, closing
import ctypes as C
from pathlib import Path
import sqlite3
import struct
import sys
from tempfile import TemporaryDirectory

from cptc_btree import indexed_sql
from cptc_guard_evaluation import BTREE, GUARDED_BTREE, MAX_WIDTH
from cptc_transfer import W, D
from matched_plans import group_intersections

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "engine"))
from sealed_reader import SealedFile, create_seal, empty_probe_sql


class _Answer(C.Structure):
    _fields_ = [("logs", C.c_void_p), ("edges", C.c_void_p), ("nlogs", C.c_size_t), ("nedges", C.c_size_t),
                ("raw_bytes", C.c_uint64), ("sha", C.c_ubyte * 32), ("guard_hit", C.c_int)]


def _load(path):
    lib = C.CDLL(str(path))
    lib.sqld_open.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p, C.c_char_p, C.c_size_t]
    lib.sqld_open.restype = C.c_void_p
    lib.sqld_query.argtypes = [C.c_void_p, C.c_int64, C.POINTER(_Answer)]
    lib.sqld_query.restype = C.c_int
    lib.sqld_close.argtypes = [C.c_void_p]
    lib.sqld_close.restype = None
    lib.sqld_error.argtypes = [C.c_void_p]
    lib.sqld_error.restype = C.c_char_p
    lib.sqld_version.argtypes = []
    lib.sqld_version.restype = C.c_char_p
    return lib


class SQLiteDigestPlan:
    """One native immutable connection per plan; use one reader per query thread."""
    def __init__(self, sealed, plan_name, library=HERE/"sql_digest.so"):
        if not isinstance(sealed, SealedFile):
            raise TypeError("Pass the validated SealedFile object")
        if plan_name not in BTREE + GUARDED_BTREE:
            raise ValueError(f"Unknown SQLite control: {plan_name}")
        self._lib = _load(library)
        self.sql = indexed_sql(plan_name.removeprefix("guarded_"))
        self.guard_sql = empty_probe_sql(W, MAX_WIDTH, D, native=False) if plan_name in GUARDED_BTREE else None
        err = C.create_string_buffer(320)
        uri = (sealed.path.as_uri() + "?mode=ro&immutable=1").encode()
        self._handle = self._lib.sqld_open(uri, self.sql.encode(), self.guard_sql.encode() if self.guard_sql else None,
                                          err, len(err))
        if not self._handle:
            raise RuntimeError(err.value.decode())
        self.settings = dict(sqlite=self._lib.sqld_version().decode(), cache_kib=65536, mmap_size=0,
                             temp_store=2, immutable=True, raw_bytes_crossing_ffi=0,
                             digest="OpenSSL EVP SHA-256", raw_frame="<qI")
        self.last_guard_hit = False
        self._answer = _Answer()
        self._out = C.byref(self._answer)
        self._query = self._lib.sqld_query

    def close(self):
        if self._handle:
            self._lib.sqld_close(self._handle)
            self._handle = None

    def query(self, aid):
        if not self._handle:
            raise ValueError("Closed SQLite reader")
        if not -(1 << 63) <= aid < (1 << 63):
            raise OverflowError("SQLite root ID exceeds signed 64 bits")
        status = self._query(self._handle, aid, self._out)
        if status == 1:
            raise KeyError(aid)
        if status:
            raise RuntimeError(self._lib.sqld_error(self._handle).decode())
        a = self._answer
        self.last_guard_hit = bool(a.guard_hit)
        # The native cursor retains all raw bytes inside SQLite. Copy only
        # compact numeric metadata before the next call reuses its buffers.
        if a.nlogs:
            logs = list(struct.unpack(f"={a.nlogs}q", C.string_at(a.logs, a.nlogs*8)))
        else:
            logs = []
        if a.nedges:
            intervals = list(struct.iter_unpack("=4q", C.string_at(a.edges, a.nedges*32)))
            edges = [(n,p) for n,p,_,_ in intervals]
            groups = group_intersections(intervals)
        else:
            intervals, edges, groups = [], [], []
        return logs, edges, intervals, a.raw_bytes, bytes(a.sha).hex(), groups


def self_test():
    from cptc_btree import build
    from cptc_transfer import Corpus, hash_file
    from matched_plans import readonly
    with TemporaryDirectory() as temp:
        root = Path(temp)
        source, control = root/"evidence.sqlite", root/"control.sqlite"
        with closing(sqlite3.connect(source)) as db:
            db.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind,source,t,host,peer,port,raw BLOB)")
            db.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", [
                (-9,"net","pcap",11,"h","p",80,b"\0\1"),
                (0,"alert","ids",12,"h","p",None,b""),
                (1,"log","apache_error",10,"h","p",None,b"\xff\x00"),
                (3,"log","apache_error",12,"h","p",80,b"row"),
                (5,"alert","ids",12,"absent","p",None,b"empty-probe"),
                (6,"alert","ids",12,"h",None,None,b"wildcard"),
                (7,"net","pcap",10,"h","p",443,bytes(range(256))*64)])
            db.commit()
        build(source,control,hash_file(source))
        sealed_path = root/"published"
        create_seal(control,sealed_path)
        try:
            sealed = SealedFile(sealed_path)
            with ExitStack() as stack:
                raw = stack.enter_context(closing(readonly(source)))
                truth = Corpus(raw)
                for plan in BTREE + GUARDED_BTREE:
                    reader = stack.enter_context(closing(SQLiteDigestPlan(sealed,plan)))
                    for aid in (0,5,6,0):
                        answer = reader.query(aid)
                        assert answer == truth.answer(aid), (plan,aid)
                        assert reader.last_guard_hit == (aid == 5 and plan in GUARDED_BTREE)
                    try:
                        reader.query(999)
                    except KeyError:
                        pass
                    else:
                        raise AssertionError("Absent root was accepted")
                    assert reader.query(0) == truth.answer(0)
        finally:
            sealed_path.chmod(0o755)
    print("Verified all four native SQL controls against the source rows, including framing, guard, reuse and empty bytes.")


if __name__ == "__main__":
    self_test()
