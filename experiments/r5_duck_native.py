"""DuckDB prepared P3 with native vector SHA-256 and native intersection grouping."""
import ctypes as C
import json
from pathlib import Path
import struct
import tempfile

import _duckdb
import duckdb
from cptc_transfer import duck_plan


HERE = Path(__file__).resolve().parent


class _Answer(C.Structure):
    _fields_ = [(k, C.c_void_p) for k in ("logs","edges","groups")] + [
        (k, C.c_uint64) for k in ("nlogs","nedges","ngroups","bytes")] + [("sha", C.c_char*65)]


def load(path):
    lib = C.CDLL(str(path))
    for name, args, ret in (
        ("wd_open", [C.c_char_p]*3, C.c_void_p), ("wd_close", [C.c_void_p], None),
        ("wd_error", [], C.c_char_p), ("wd_query", [C.c_void_p,C.c_int64], C.POINTER(_Answer)),
        ("wd_free_answer", [C.POINTER(_Answer)], None), ("wd_text", [C.c_void_p,C.c_char_p,C.c_uint64], C.c_void_p),
        ("wd_free_text", [C.c_void_p], None)):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = ret, args
    return lib


class DuckDigestPlan:
    def __init__(self, path, plan=None, *, sql=None):
        if sql is None:
            meta,_,sql = duck_plan(path, plan=="inline")
            meta.close()
        self.sql = sql
        self.lib = load(HERE/"duck_digest.so")
        self.handle = self.lib.wd_open(str(_duckdb.__file__).encode(),str(path.resolve()).encode(),sql.encode())
        if not self.handle:
            raise RuntimeError(self.lib.wd_error().decode())
        try:
            settings=self.text("SELECT current_setting('threads')::VARCHAR||':'||current_setting('memory_limit')")
            if settings != "1:64.0 MiB":
                raise ValueError(f"Unexpected DuckDB settings: {settings}")
            self.settings={"threads":1,"memory_limit":"64.0 MiB","readonly":True,
                           "backend":"DuckDB C result chunks and native OpenSSL EVP SHA-256",
                           "digest_frame":"<qI","raw_bytes_crossing_python":0,"groups":"native parent intersections"}
        except BaseException:
            self.close()
            raise

    def text(self, sql, col=0):
        ptr = self.lib.wd_text(self.handle,sql.encode(),col)
        if not ptr:
            raise RuntimeError(self.lib.wd_error().decode())
        try:
            return C.string_at(ptr).decode()
        finally:
            self.lib.wd_free_text(ptr)

    def explain(self, aid):
        return json.loads(self.text("EXPLAIN (FORMAT JSON) "+self.sql.replace("$1",str(int(aid))),1))

    def query(self, aid):
        ptr = self.lib.wd_query(self.handle,aid)
        if not ptr:
            raise RuntimeError(self.lib.wd_error().decode())
        try:
            a = ptr.contents
            logs = list(struct.unpack(f"={a.nlogs}q", C.string_at(a.logs,8*a.nlogs))) if a.nlogs else []
            ints = list(struct.iter_unpack("=4q",C.string_at(a.edges,32*a.nedges))) if a.nedges else []
            gr = struct.iter_unpack("=3q",C.string_at(a.groups,24*a.ngroups)) if a.ngroups else []
            groups = [(p,lo,hi) if lo<=hi else (p,None,None) for p,lo,hi in gr]
            return logs,[(i,p) for i,p,_,_ in ints],ints,a.bytes,a.sha.decode(),groups
        finally:
            self.lib.wd_free_answer(ptr)

    def close(self):
        if self.handle:
            self.lib.wd_close(self.handle)
            self.handle=None


def self_test():
    from matched_plans import hash_records, group_intersections
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"example.duckdb"
        db=duckdb.connect(str(path))
        data=[(-4,None,None,None,b""),
              (2,None,None,None,b"\0"*11),
              (6,2,-7,-1,b"a"*12),(7,2,2,5,b"\0"*13),
              (8,2,-4,9,bytes(range(256))*5)]
        db.execute("CREATE TABLE evidence(id BIGINT,par BIGINT,lo BIGINT,hi BIGINT,raw BLOB)")
        db.executemany("INSERT INTO evidence VALUES(?,?,?,?,?)", data)
        db.close()
        q=DuckDigestPlan(path,sql="SELECT * FROM evidence WHERE id>=$1 ORDER BY id")
        try:
            size,sha=hash_records((r[0],r[-1]) for r in data)
            ints=[r[:-1] for r in data if r[1] is not None]
            wanted=([2],[(r[0],r[1]) for r in ints],ints,size,sha,group_intersections(ints))
            if q.query(-4)!=wanted:
                raise ValueError("DuckDB vector framing, binary payload or group mismatch")
        finally:
            q.close()
    print("Verified DuckDB native ABI, inline and out-of-line blobs, signed IDs, empty digest frame and disjoint group.")


if __name__=="__main__":
    self_test()
