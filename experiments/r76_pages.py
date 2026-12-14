"""Projection-aware and cost-based adaptive scans over indexed Apache Parquet pages, including Fin-TAQ."""
from __future__ import annotations
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from contextlib import closing
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shlex
import sqlite3
from statistics import median
import subprocess
import sys
import tempfile
from time import perf_counter_ns

import duckdb
import pyarrow as pa

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(HERE), str(ROOT / "engine"), str(ROOT / "etl" / "fintaq")):
    if p not in sys.path:
        sys.path.insert(0, p)

PAGE_ROWS = 128
CPP = HERE / "r76_pages.cpp"
PLANS = ("full", "active", "projection", "adapt", "duckdb")
METRICS = (
    "candidate_visits certified_visits decoded_visits candidate_rows certified_rows "
    "pages_touched pages_read rows_read compressed_touched compressed_read "
    "indexed_pages mixed_pages_read key_bytes_read read_calls requested_bytes decoder_pages "
    "adapt_group_certs adapt_fallbacks ns_scan ns_query"
).split()

I = C.c_int64
P = C.c_char_p
V = C.c_void_p


class A(C.Structure):
    _fields_ = [("h", P), ("p", P), ("aid", I), ("t", I)]


class B(C.Structure):
    _fields_ = [("h", P), ("p", P), ("port", I), ("s", I), ("d", I), ("lid", I), ("n", I)]


class Out(C.Structure):
    _fields_ = [("aid", I), ("lid", I), ("n", I)]


class Metrics(C.Structure):
    _fields_ = [(x, I) for x in METRICS]


def require(ok, err):
    if not ok:
        raise RuntimeError(err)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build(so: Path):
    libdir = Path(pa.__file__).resolve().parent
    libs = []
    for x in ("parquet", "arrow"):
        choices = sorted(libdir.glob(f"lib{x}.so.*")) + list(libdir.glob(f"lib{x}.so"))
        require(choices, f"missing lib{x}.so in {libdir}")
        libs.append(str(choices[0]))
    cxx = shlex.split(os.environ.get("CXX", "g++"))
    version = subprocess.check_output(cxx + ["--version"], text=True).splitlines()[0]
    std = "c++20" if int(pa.__version__.split(".")[0]) >= 23 else "c++17"
    cmd = cxx + [
        f"-std={std}", "-O3", "-fPIC", "-shared", "-Wall", "-Wextra",
        "-isystem", pa.get_include(), str(CPP), *libs,
        f"-Wl,-rpath,{libdir}", "-Wl,-z,defs", "-o", str(so),
    ]
    if b"ParquetFileReader8OpenFileERKSsb" in Path(libs[0]).read_bytes():
        cmd.insert(len(cxx), "-D_GLIBCXX_USE_CXX11_ABI=0")
    first = subprocess.run(cmd, capture_output=True, text=True)
    if first.returncode:
        print(first.stderr[-2600:], file=sys.stderr)
        if "undefined reference" not in first.stderr:
            first.check_returncode()
        cmd.insert(len(cxx), "-D_GLIBCXX_USE_CXX11_ABI=0")
        subprocess.run(cmd, check=True)
    return dict(
        compiler=version,
        standard=std,
        wheel_libraries=[Path(x).name for x in libs],
        legacy_string_abi=any("GLIBCXX_USE" in x for x in cmd),
    )


def bind(so: Path):
    lib = C.CDLL(str(so))
    lib.r76_error.argtypes = []
    lib.r76_error.restype = P
    lib.r76_open.argtypes = [P, C.POINTER(A), I, C.POINTER(B), I, I, I, I]
    lib.r76_open.restype = V
    lib.r76_query.argtypes = [V, C.c_int, C.c_int, C.POINTER(Out), I, C.POINTER(Metrics)]
    lib.r76_query.restype = I
    lib.r76_close.argtypes = [V]
    lib.r76_close.restype = None
    lib.r76_validate.argtypes = [V]
    lib.r76_validate.restype = I
    return lib


def ro(path: Path):
    return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True))


def data(name: str, work: Path, results: Path, td: Path, divisor: int, fintaq_cache: Path):
    if name == "selfcheck":
        aa = [("a", "b", 1, 100), ("b", "", 2, 100), ("c", "d", 3, 100), ("x", "d", 4, 100)]
        bb = [
            ("a", "b", -1, 88, 10, 10, 2), ("a", "b", 1, 94, 0, 20, 1),
            ("b", "c", 1, 90, 0, 31, 1), ("b", "c", 1, 94, 0, 32, 1),
            ("c", "d", -1, 96, 1, 41, 2), ("c", "d", 1, 96, 1, 40, 1), ("x", "d", 1, 92, 0, 50, 2),
        ]
        nn = [("a", "b", 1, 85 + (i + 13) % 14 if i < 2046 else 93, i + 1) for i in range(2048)]
        nn += [("b", "c", 1, 87 + i % 8 if i < 2042 else 94, 2049 + i) for i in range(2048)]
        nn += [("c", "d", 1 + i % 2, 90 + i % 10, 4097 + i) for i in range(2048)]
        nn += [("x", "d", 1, 88, 6145), ("x", "d", 1, 91, 6146)]
        return aa, bb, sorted(nn), 20, 3, 0
    if name == "fintaq":
        from build_fintaq import load_fintaq_tuples
        aa, bb, nn, w1, w2, slk = load_fintaq_tuples(fintaq_cache)
        return aa, bb, nn, w1, max(1, w2 // divisor), slk

    from time_varint import decode
    from unified_witness_store import SUB_SLOT, UnifiedWitnessStore

    if name == "nezha":
        obj = json.loads((work / "nezha/nezha_truth.json").read_bytes())
        roots = obj["roots"]
        widths = obj["uncertainty_us_by_source"]
        win, slk = 5_000_000, 1_000_000
        with ro(work / "nezha/nezha.sqlite") as db:
            rows = db.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
        sq = td / "nezha.sqlite"
        st = UnifiedWitnessStore.create(sq, enable_log_buckets=True, sub_group=4, cache_kib=65536)
        try:
            st.append("e1", rows)
            st.build_directory_summaries()
        finally:
            st.close()
    elif name == "cptc":
        obj = json.loads((results / "r5_cptc.json").read_bytes())["manifest"]
        roots = obj["draw_order"]
        widths = obj["widths_us"]
        win, slk = int(obj["window_us"]), int(obj["slack_us"])
        sq = work / "upgraded/cptc.sqlite"
    else:
        obj = json.loads((results / "r5_stores.json").read_bytes())["cases"][name]
        roots = obj["roots"]
        widths = obj["widths_us"]
        win, slk = 30_000_000, 1_000_000
        sq = work / "upgraded" / f"{name}.sqlite"
    aa, nn = [], []
    bkts = defaultdict(list)
    targets = set(map(int, roots))
    with ro(sq) as db:
        (epoch,) = db.execute("SELECT max(epoch) FROM clock").fetchone()
        source = {int(k): int(widths[v]) for k, v in db.execute("SELECT id,name FROM sources") if v in widths}
        for aid, t, h, p in db.execute("SELECT id,t,h,p FROM alarm WHERE epoch<=? ORDER BY id", (epoch,)):
            if int(aid) in targets:
                aa.append((str(h or ""), str(p or ""), int(aid), int(t)))
        for lid, t, h, p, port, sid in db.execute("SELECT id,t,h,p,port,s FROM log WHERE epoch<=? ORDER BY id", (epoch,)):
            if int(sid) in source and h and p:
                bkts[(str(h), str(p), -1 if port is None else int(port), int(t), source[int(sid)])].append(int(lid))
        for g, h, p, lo, hi, nav in db.execute("SELECT g,h,p,lo,hi,nav FROM blocks WHERE epoch<=? ORDER BY g", (epoch,)):
            if not h or not p or not nav:
                continue
            slots = list(SUB_SLOT.iter_unpack(nav))
            if not slots:
                continue
            (stream,) = db.execute("SELECT t FROM exact WHERE g=?", (g,)).fetchone()
            times = decode(stream, int(lo), int(hi), len(slots))
            nn.extend((str(h), str(p), int(slot[1]), int(t), int(slot[0])) for slot, t in zip(slots, times))
    bb = [(*k, lids[0], len(lids)) for k, lids in sorted(bkts.items())]
    require(len(aa) == len(roots) == len(targets), f"{name} missing or duplicated roots")
    return aa, bb, sorted(nn), win, max(1, win // divisor), slk


def reference(aa, bb, nn, w, we, d):
    events = defaultdict(list)
    by_h = defaultdict(list)
    for h, p, port, t, nid in nn:
        events[h, p].append((t, port, nid))
    for x in events.values():
        x.sort()
    for h, p, port, s, width, lid, n in sorted(bb, key=lambda x: (x[3], x[5])):
        by_h[h].append((p, port, s, width, lid, n))
    counts, ranks = [], []
    for h, p, aid, ta in aa:
        own = {}
        z = 0
        for peer, pt, s, width, lid, n in by_h[h]:
            if p and p != peer:
                continue
            alpha = max(s, ta - w)
            omega = min(s + width, ta + d)
            if alpha > omega:
                continue
            x = events[h, peer]
            for j in range(bisect_left(x, (alpha - we,)), bisect_left(x, (omega + d + 1,))):
                t, port, eid = x[j]
                if pt == -1 or port == pt:
                    own.setdefault(eid, lid)
                    z += n
        counts.append((aid, 0, z))
        cnt = Counter(own.values())
        ranks.extend((aid, lid, n) for lid, n in sorted(cnt.items(), key=lambda kv: (-kv[1], kv[0]))[:10])
    return {"count": counts, "top": ranks}


def make_table(con, name, cols, rows):
    types = {"h": pa.string(), "p": pa.string(), "port": pa.int32()}
    batch = pa.table({k: pa.array(x, type=types.get(k, pa.int64())) for k, x in zip(cols, zip(*rows))})
    con.register("input_temp", batch)
    con.execute(f"CREATE TEMP TABLE {name} AS SELECT * FROM input_temp")
    con.unregister("input_temp")


def prepare(con, file: Path, aa, bb, nn, w, we, d):
    import pyarrow.parquet as pq

    make_table(con, "a", ("h", "p", "aid", "ta"), aa)
    make_table(con, "b", ("h", "p", "port", "s", "d", "lid", "n"), bb)
    file_sql = str(file).replace("'", "''")
    schema = pa.schema(
        [pa.field(k, t, nullable=False) for k, t in zip(
            ("h", "p", "port", "t", "id"), (pa.string(), pa.string(), pa.int32(), pa.int64(), pa.int64())
        )]
    )
    table = pa.Table.from_arrays([pa.array(v, type=f.type) for f, v in zip(schema, zip(*nn))], schema=schema)
    pq.write_table(
        table, str(file), row_group_size=2048, data_page_size=8 * PAGE_ROWS, write_batch_size=PAGE_ROWS,
        use_dictionary=["h", "p", "port"], compression="zstd", write_statistics=True, write_page_index=True,
        data_page_version="1.0",
    )
    changed = con.execute(
        f"SELECT h,p,port,t,id FROM read_parquet('{file_sql}',file_row_number=true) ORDER BY file_row_number"
    ).fetchall()
    require(changed == nn and len({r[4] for r in nn}) == len(nn), "Parquet row/order/ID mismatch")
    meta = pq.ParquetFile(file).metadata
    offset = 0
    mixed = 0
    all_bytes = 0
    for j in range(meta.num_row_groups):
        rg = meta.row_group(j)
        rows = nn[offset : offset + rg.num_rows]
        offset += rg.num_rows
        mixed += int(rows[0][:3] != rows[-1][:3])
        for col, vals in enumerate(zip(*rows)):
            ch = rg.column(col)
            st = ch.statistics
            require(
                st and st.has_min_max and st.null_count == 0 and ch.num_values == rg.num_rows
                and (st.min, st.max) == (min(vals), max(vals)),
                "footer mismatch",
            )
        tc = rg.column(3)
        require(
            tc.physical_type == "INT64" and tc.has_column_index and tc.has_offset_index
            and not tc.has_dictionary_page,
            "missing page indexes or dictionary timestamps",
        )
        all_bytes += tc.total_compressed_size
    require(offset == len(nn), "invalid row group lengths")
    windows = f"""WITH windows AS MATERIALIZED (
          SELECT a.aid, b.h,b.p,b.port,b.lid,b.s,b.n,
                 greatest(b.s,a.ta-{w})-{we} AS lo, least(b.s+b.d,a.ta+{d})+{d} AS hi
          FROM a JOIN b ON a.h=b.h AND (a.p='' OR a.p=b.p)
          WHERE a.h<>'' AND greatest(b.s,a.ta-{w})<=least(b.s+b.d,a.ta+{d})),
        pairs AS (
          SELECT x.aid,e.id,x.s,x.lid,x.n
          FROM windows x JOIN read_parquet('{file_sql}') e
          ON e.h=x.h AND e.p=x.p AND (x.port=-1 OR x.port=e.port) AND e.t BETWEEN x.lo AND x.hi)"""
    con.execute(
        f"""PREPARE pq_count AS {windows},
          counts AS (SELECT aid,sum(n)::BIGINT AS z FROM pairs GROUP BY aid)
          SELECT a.aid,0::BIGINT,coalesce(counts.z,0)::BIGINT FROM a LEFT JOIN counts USING(aid)
          ORDER BY a.aid"""
    )
    con.execute(
        f"""PREPARE pq_top AS {windows},
          owners AS (SELECT aid,id,arg_min(lid,(s,lid)) AS lid FROM pairs GROUP BY aid,id),
          scores AS (SELECT aid,lid,count(*) AS n FROM owners GROUP BY aid,lid)
          SELECT aid,lid,n FROM scores
          QUALIFY row_number() OVER (PARTITION BY aid ORDER BY n DESC,lid)<=10
          ORDER BY aid,n DESC,lid"""
    )
    return dict(
        row_groups=meta.num_row_groups, mixed_groups=mixed, timestamp_column_bytes=all_bytes,
        parquet_bytes=file.stat().st_size, parquet_sha256=sha(file), event_rows=len(nn),
        alerts=len(aa), log_buckets=len(bb), window_us=w, event_lookback_us=we, slack_us=d,
    )


def paired(a, b, seed):
    rng = random.Random(seed)
    n = len(a)
    vals = []
    for _ in range(10000):
        ix = rng.choices(range(n), k=n)
        vals.append(median(a[i] for i in ix) / median(b[i] for i in ix))
    vals.sort()
    return dict(ratio=median(a) / median(b), lo=vals[249], hi=vals[9749])


def measure(con, lib, reader, expected, args):
    results = {}
    for qid, q in enumerate(("count", "top")):
        ref = expected[q]
        m = Metrics()
        out = (Out * max(10, 10 * len(expected["count"])))()
        rows = {p: [] for p in PLANS}
        diagnostics = {}
        orders = []
        nplans = len(PLANS)
        for r in range(-args.warmups, args.rounds):
            k = r % nplans
            order = PLANS[k:] + PLANS[:k]
            if r >= 0:
                orders.append(order)
            for plan in order:
                start = perf_counter_ns()
                if plan == "duckdb":
                    got = con.execute("EXECUTE pq_" + q).fetchall()
                else:
                    nr = lib.r76_query(reader, PLANS.index(plan), qid, out, len(out), C.byref(m))
                    if nr < 0:
                        raise RuntimeError(lib.r76_error().decode())
                    got = [(out[i].aid, out[i].lid, out[i].n) for i in range(nr)]
                rec = {"wall_ms": (perf_counter_ns() - start) / 1e6}
                require(got == ref, f"{q} {plan} round {r} answer mismatch: {len(got)} vs {len(ref)} rows")
                if plan != "duckdb":
                    rec.update(scan_ms=m.ns_scan / 1e6, cpp_ms=m.ns_query / 1e6)
                    diag = {x: getattr(m, x) for x in METRICS if not x.startswith("ns_")}
                    require(
                        m.decoded_visits + m.certified_visits == m.candidate_visits
                        and m.pages_read <= m.pages_touched,
                        "inconsistent scan counters",
                    )
                    require(diag == diagnostics.setdefault(plan, diag), "counter drift")
                if r >= 0:
                    rows[plan].append(rec)
        f, ac, pr, ad = (diagnostics[p] for p in PLANS[:4])
        for x in ("candidate_visits", "candidate_rows", "pages_touched", "compressed_touched"):
            require(f[x] == ac[x] == pr[x] == ad[x], x + " differs by plan")
        for x in ("decoded_visits", "pages_read", "compressed_read"):
            require(f[x] >= ac[x] >= pr[x], x + " invalid ordering")
            require(f[x] >= ad[x] >= pr[x], x + " invalid adapt ordering")
        for x in diagnostics.values():
            x["compressed_saved"] = x["compressed_touched"] - x["compressed_read"]
        summary = {p: {k: median(a[k] for a in runs) for k in runs[0]} for p, runs in rows.items()}
        ratios = {}
        for target in ("projection", "adapt"):
            for p in ("full", "active", "duckdb"):
                ratios[f"{p}_over_{target}"] = {}
                for field in summary[p]:
                    a, b = ([x[field] for x in rows[name]] for name in (p, target))
                    if min(b) > 0:
                        ratios[f"{p}_over_{target}"][field] = paired(a, b, 7611 + qid)
        results[q] = dict(
            median_ms=summary, ratios=ratios, diagnostics=diagnostics, rounds=rows, orders=orders,
            reference_rows=len(ref), reference_sha256=hashlib.sha256(json.dumps(ref).encode()).hexdigest(),
            results_checked=len(PLANS) * (args.rounds + args.warmups), mismatches=0,
        )
        print(
            q, *(f"{p}={summary[p]['wall_ms']:.4f}" for p in PLANS),
            "pages", *(diagnostics[p]["pages_read"] for p in PLANS[:4]),
            "group_certs", ad["adapt_group_certs"], "fallbacks", ad["adapt_fallbacks"],
            flush=True,
        )
    return results


def run(lib, name, args, td):
    with closing(duckdb.connect()) as con:
        con.execute("SET threads=1; SET memory_limit='2GB'")
        aa, bb, nn, w, we, d = data(name, args.work_dir, args.results, td, args.event_window_divisor, args.fintaq_cache)
        info = prepare(con, td / f"{name}.parquet", aa, bb, nn, w, we, d)
        print(name, info, flush=True)
        expect = reference(aa, bb, nn, w, we, d)
        info["pair_count"] = sum(x[-1] for x in expect["count"])
        av = (A * len(aa))(*(A(h.encode(), p.encode(), *x) for h, p, *x in aa))
        bv = (B * len(bb))(*(B(h.encode(), p.encode(), *x) for h, p, *x in bb))
        start = perf_counter_ns()
        reader = lib.r76_open(os.fsencode(td / f"{name}.parquet"), av, len(av), bv, len(bv), w, we, d)
        info["open_and_bucket_index_ms"] = (perf_counter_ns() - start) / 1e6
        if not reader:
            raise RuntimeError(lib.r76_error().decode())
        try:
            n_pages = lib.r76_validate(reader)
            if n_pages < 0:
                raise RuntimeError(lib.r76_error().decode())
            require(n_pages > 0, "empty Parquet page directory")
            info["page_count"] = n_pages
            info["page_size_target_rows"] = PAGE_ROWS
            info["queries"] = measure(con, lib, reader, expect, args)
            for q in ("count", "top"):
                for x in info["queries"][q]["diagnostics"].values():
                    require(
                        0 <= x["pages_read"] == x["decoder_pages"] <= x["pages_touched"] <= n_pages
                        and x["requested_bytes"] == x["compressed_read"] <= x["compressed_touched"] <= info["timestamp_column_bytes"],
                        "page audit",
                    )
        finally:
            lib.r76_close(reader)
        if name == "selfcheck":
            for q in ("count", "top"):
                x = info["queries"][q]["diagnostics"]
                require(x["projection"]["pages_read"] < x["active"]["pages_read"] <= x["full"]["pages_read"], f"selfcheck {q}")
        if w <= we:
            z = info["queries"]["count"]["diagnostics"]
            require(z["active"]["pages_read"] == z["projection"]["pages_read"], "shared witness tick precludes cancellation")
        return info


def main():
    global PAGE_ROWS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--page-rows", type=int, choices=[128, 256], default=128)
    parser.add_argument("--work-dir", type=Path, default=ROOT / "work")
    parser.add_argument("--results", type=Path, default=ROOT / "results")
    parser.add_argument("--fintaq-cache", type=Path, default=ROOT / "work" / "fintaq_cache")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cohorts", default="caml,cptc,nezha,mta,fintaq")
    parser.add_argument("--event-window-divisor", type=int, default=1)
    parser.add_argument("--rounds", type=int, default=21)
    parser.add_argument("--warmups", type=int, default=3)
    parser.add_argument("--selfcheck", action="store_true")
    parser.add_argument("--lib", type=Path)
    parser.add_argument("--keep-lib", type=Path)
    args = parser.parse_args()
    PAGE_ROWS = args.page_rows
    names = ["selfcheck"] if args.selfcheck else args.cohorts.split(",")
    require(set(names) <= {"selfcheck", "caml", "cptc", "nezha", "mta", "fintaq"} and len(set(names)) == len(names), "bad cohorts")
    with tempfile.TemporaryDirectory(prefix="pace-pq76-") as tmp:
        td = Path(tmp)
        so = (args.lib or args.keep_lib or td / "r76_pages.so").resolve()
        compiler = {} if args.lib else build(so)
        lib = bind(so)
        info = dict(
            experiment="Parquet C++ direct page ranges with PACE-Adapt and Fin-TAQ, one batch per query, no decoded-column cache",
            python=platform.python_version(), duckdb=duckdb.__version__, pyarrow=pa.__version__,
            build=compiler, affinity=sorted(os.sched_getaffinity(0)), rounds=args.rounds, warmups=args.warmups,
            bootstrap="10000 paired whole-round resamples, ratio of medians, percentile 95% CI",
            file_layout="PyArrow Zstd, 2048-row groups, indexed PLAIN INT64 timestamps in h p port t id order",
            digests={x.name: sha(x) for x in (CPP, Path(__file__), so)},
            cohorts={},
        )
        for name in names:
            info["cohorts"][name] = run(lib, name, args, td)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(info, indent=2) + "\n", encoding="utf8")
        print("PASS", args.out, flush=True)


if __name__ == "__main__":
    main()
