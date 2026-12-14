"""Five paired P_grp ablations on the same SQLite files.

Place next to r75_disk_scan.inc under experiments/. See r75_disk.md.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import ctypes as C
import gc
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
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ENGINE = ROOT / "engine"
ARMS = ("zone_nav", "active_nav", "owner_nav", "active_inline", "owner_inline")
SIZE = {"cptc": 84, "mta": 27, "nezha": 256, "caml": 48}
SEED = 7501
NBOOT = 10_000


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for buf in iter(lambda: f.read(2**20), b""):
            h.update(buf)
    return h.hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def patch():
    src = (ENGINE / "_witness_accel.c").read_text(encoding="utf-8")
    branch = (HERE / "r75_disk_scan.inc").read_text(encoding="utf-8")
    # In active-set mode all distinct bucket boundary ticks are retained.
    # Both sweeps already compute the earliest log in each segment. The
    # certificate, rather than how the minimum is maintained, is varied.
    for old, new in [
        ("static void runs_init(",
         "static int r75_plan = -1;\n"
         "void r75_set(int i) { r75_plan=i; }\n"
         "static void runs_init("),
        ("if (cur_owner != prev_owner) {",
         "if (r75_plan == 1 || r75_plan == 3 || cur_owner != prev_owner) {"),
        ("if (ws->dir_has_inline_ids && !want_raw && want_factorized != 2",
         "if ((r75_plan < 0 || r75_plan >= 3) && ws->dir_has_inline_ids && !want_raw && want_factorized != 2"),
        ("if (want_groups) gmap_update(&fac_gmap,",
         "if (r75_plan < 0 && want_groups) gmap_update(&fac_gmap,"),
        ("    if (use_covering) {", branch + "    if (use_covering) {"),
    ]:
        if src.count(old) != 1:
            raise RuntimeError(f"Unexpected engine version at {old!r}")
        src = src.replace(old, new)
    # A failed intersection triggers the exact second pass *inside* the
    # timed query. Testing the flag in C avoids materializing group lists.
    return src + """
int r75_split(WResult *r) {
    for (i64 j=0; j<r->n_groups; ++j) {
        if (!r->grp_quads[4*j + 3]) return 1;
    }
    return 0;
}
"""


def build(td):
    src = td / "r75_disk.c"
    src.write_text(patch(), encoding="utf-8")
    cc = shlex.split(os.environ.get("CC", "gcc"))
    flags = ["-O3", "-std=c11", "-fPIC", "-shared"]
    subprocess.run([*cc, *flags, str(src), "-o", str(td / "_witness_accel.so"),
                    "-lz", "-ldl"], check=True)
    # Load the temporary kernel via the existing ctypes ABI. No installed
    # shared object, source file or existing store is modified.
    sys.path.insert(0, str(ENGINE))
    os.environ["WITNESS_DISABLE_NATIVE"] = "1"
    import unified_witness_store as ws
    os.environ.pop("WITNESS_DISABLE_NATIVE")
    saved = ws.HERE
    ws.HERE = td
    try:
        ws._ACCEL = so = ws._load_native_accel()
    finally:
        ws.HERE = saved
    if so is None:
        raise RuntimeError("Could not initialize compiled witness engine")
    so.r75_set.argtypes = [C.c_int]
    so.r75_set.restype = None
    so.r75_split.argtypes = [C.POINTER(ws._CWResult)]
    so.r75_split.restype = C.c_int
    meta = {"compiler": subprocess.check_output([*cc, "--version"], text=True).splitlines()[0],
            "flags": flags, "source_sha256": {
                p.name: sha(p) for p in [Path(__file__), HERE / "r75_disk_scan.inc",
                    ENGINE / "_witness_accel.c", ENGINE / "unified_witness_store.py", src]}}
    return ws, meta


def prepare(ws, args, td, cohort):
    db = args.work_dir / "upgraded" / (cohort + ".sqlite")
    w, d = 30_000_000, 1_000_000
    if cohort == "cptc":
        meta = read_json(args.results / "r5_sealed.json")
        # This is B (84 positives out of 512), as in r12 suite A.
        tested = meta["manifest"]["draw_order"]
        roots = [int(a) for a in tested if meta["receipts"]["P3"][str(a)]["packets"]]
        widths = meta["manifest"]["widths_us"]
        w, d = meta["manifest"]["window_us"], meta["manifest"]["slack_us"]
    elif cohort == "nezha":
        nz = args.work_dir / "nezha"
        truth = read_json(nz / "nezha_truth.json")
        tested = truth["roots"]
        roots = list(map(int, tested))
        widths = truth["uncertainty_us_by_source"]
        w = 5_000_000
        db = td / "r75_nezha.sqlite"
        with closing(sqlite3.connect((nz / "nezha.sqlite").resolve().as_uri()+"?mode=ro", uri=True)) as con:
            rows = con.execute("SELECT id,kind,source,t,peer,host,port,raw "
                               "FROM evidence ORDER BY t,id").fetchall()
        with closing(ws.UnifiedWitnessStore.create(db, enable_log_buckets=True, sub_group=4,
                                                   cache_kib=65536)) as st:
            st.append("e1", rows)
            st.build_directory_summaries()
    else:
        meta = read_json(ROOT / "inputs/matched.json")["cases"][cohort]
        tested = meta["roots"]
        roots = [int(a) for a in tested if meta["receipts"][str(a)]["packets"]]
        widths = meta["uncertainty_us_by_source"]
    if len(roots) != SIZE[cohort] or len(set(roots)) != len(roots):
        raise AssertionError((cohort, len(roots)))
    if args.smoke:
        roots = roots[:2] + [a for a in roots[2:] if a == 358031]
    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro", uri=True)) as con:
        epochs = con.execute("SELECT count(*) FROM clock").fetchone()[0]
        codec = con.execute("SELECT time_codec FROM store_meta").fetchone()[0]
        blocks, invalid = con.execute("SELECT count(*),sum(dir_n IS NULL OR dir_n<1 OR dir_n>256 "
                                     "OR dir_port IS NULL OR dir_width IS NULL) FROM blocks").fetchone()
        if invalid:
            raise RuntimeError(f"{cohort} requires homogeneous blocks and inline directory")
    return db, roots, dict(window=int(w), response_slack_us=int(d), uncertainty_us=widths), {
        "tested": len(tested), "matched": SIZE[cohort], "timed": len(roots), "epochs": epochs,
        "file_sha256": sha(db), "codec": codec, "blocks": blocks}


def partition(intervals):
    # For a fixed log the two endpoints are monotone in event time. Sorting
    # by (right,left) therefore puts every branch in a contiguous range.
    out = []
    for lid, seq in sorted(intervals.items()):
        branch = []
        for hi, lo, nid in sorted(seq):
            if branch and lo > pivot:
                out.append((lid, lower, pivot, tuple(sorted(branch))))
                branch = []
            if not branch:
                lower, pivot = lo, hi
            lower = max(lower, lo)
            branch.append(nid)
        if branch:
            out.append((lid, lower, pivot, tuple(sorted(branch))))
    return out


def reference_groups(r, selected=None):
    intervals = defaultdict(list)
    flat = r.int_quads[:4*r.n_edges]
    for k in range(0, len(flat), 4):
        nid, lid, lo, hi = flat[k:k+4]
        if selected is None or lid in selected:
            intervals[lid].append((hi, lo, nid))
    return partition(intervals)


def expand(r, split):
    # Check actual IDs, owner assignments and group intervals. Do not rely on
    # cardinalities or one checksum of owner IDs.
    ids = defaultdict(list)
    row = r.brun_quints[:5*r.n_bruns]
    for k in range(0, len(row), 5):
        base, n, lid = row[k:k+3]
        ids[lid].extend(range(base, base+n))
    q = r.grp_quads[:4*r.n_groups]
    out = []
    for k in range(0, len(q), 4):
        lid, lo, hi, common = q[k:k+4]
        members = tuple(sorted(ids.pop(lid)))
        if common:
            out.append((lid, lo, hi, members))
        else:
            parts = [x for x in split if x[0] == lid]
            if len(parts) < 2 or tuple(sorted(i for x in parts for i in x[3])) != members:
                raise AssertionError("Bad split assignments")
            out.extend(parts)
    if ids or r.n_edges != sum(len(x[3]) for x in out):
        raise AssertionError("Bad event counts")
    return sorted(out)


def run_cohort(ws, args, td, name):
    path, roots, query, info = prepare(ws, args, td, name)
    lib = ws._ACCEL
    route, check, run = lib.r75_set, lib.r75_split, lib.wstore_query_fast
    def opened():
        return closing(ws.UnifiedWitnessStore.open(path, cache_kib=65536, use_native=True))
    with opened() as test, opened() as oracle:
        for st, full in [(test, False), (oracle, True)]:
            st._configure_fast_native(**query, clock="possible", want_intervals=full,
                                      want_groups=not full, want_factorized=int(not full),
                                      want_raw=False, want_stats=False,
                                      mode="always_time" if full else "directory")
        nat, ref = test._native, oracle._native

        def exact(aid):
            route(-1)
            r = run(ref, aid).contents
            if r.status != 0 or r.n_edges <= 0:
                raise AssertionError((aid, r.status, r.n_edges))
            return r

        def execute(aid, plan):
            ptr = run(nat, aid)
            r = ptr.contents
            if r.status != 0:
                raise RuntimeError((name, aid, plan, r.status))
            split = None
            second = None
            if check(ptr):
                q = r.grp_quads[:4*r.n_groups]
                owners = {q[j] for j in range(0, len(q), 4) if not q[j+3]}
                second = exact(aid)
                split = reference_groups(second, owners)
                route(plan)
            return r, split, second

        counters = {k: Counter() for k in ARMS}
        digest = hashlib.sha256()
        checks = 0
        for aid in roots:
            truth = sorted(reference_groups(exact(aid)))
            digest.update(json.dumps([aid, truth], separators=(",", ":")).encode())
            sizes = []
            for plan, arm in enumerate(ARMS):
                route(plan)
                r, split, second = execute(aid, plan)
                if expand(r, split) != truth:
                    raise AssertionError(f"{name}: {aid} {arm} ID or group mismatch")
                checks += 1
                sizes.append(r.exact_blocks)
                c = counters[arm]
                for key in ("b_dir","block_visits","exact_blocks","exact_bytes","nav_bytes",
                            "directory_id_bytes","nav_certified_blocks","n_groups","n_edges"):
                    c[key] += getattr(r, key)
                c["split_alerts"] += int(bool(split))
                c["branches"] += len(truth)
                c["fallback_blocks"] += second.exact_blocks if second else 0
                c["fallback_exact_bytes"] += second.exact_bytes if second else 0
                c["fallback_nav_bytes"] += second.nav_bytes if second else 0
            if not (sizes[0] >= sizes[1] >= sizes[2] and sizes[1:3] == sizes[3:]):
                raise AssertionError((name, aid, sizes))
        if len({c["block_visits"] for c in counters.values()}) != 1:
            raise AssertionError("Candidate sets are not aligned")
        print(name, "parity", checks, "blocks", [c["exact_blocks"] for c in counters.values()],
              "fallback", counters["owner_nav"]["fallback_blocks"], flush=True)
        rng = random.Random(f"{SEED}-{name}")
        rounds = []
        gc.collect()
        gc.disable()
        try:
            for j in range(-args.warmup, args.rounds):
                order = list(range(len(ARMS)))
                rng.shuffle(order)
                sample = {}
                for plan in order:
                    route(plan)
                    start = time.perf_counter_ns()
                    for aid in roots:
                        execute(aid, plan)
                    sample[ARMS[plan]] = time.perf_counter_ns()-start
                rounds.append({"round":j, "order":[ARMS[p] for p in order], "ns":sample})
        finally:
            gc.enable()
            route(-1)
    med, ratio = paired(rounds)
    print(name, "ms", {k:round(v,3) for k,v in med.items()},flush=True)
    return dict(info=info, query=query, roots=roots, verified=checks, sha256=digest.hexdigest(),
                counts=counters, rounds=rounds, median_ms=med, ratios=ratio)


def paired(rounds):
    rows = [x["ns"] for x in rounds if x["round"] >= 0]
    vals = {k: [x[k] for x in rows] for k in ARMS}
    meds = {k:median(v)/1e6 for k,v in vals.items()}
    if len(rows)<5:
        return meds, {}
    rng = random.Random(SEED)
    stats = {k:[] for k in ARMS}
    # Resample whole measurement rounds. This conditions on the actual fixed
    # alert batch and says nothing about generalization to new workloads.
    for _ in range(NBOOT):
        ix = rng.choices(range(len(rows)), k=len(rows))
        for k, a in vals.items():
            stats[k].append(median(a[j] for j in ix))
    out = {}
    for x,y in [(0,1),(0,2),(0,4),(1,2),(3,4),(2,4),(1,3)]:
        a,b = ARMS[x],ARMS[y]
        ratios = sorted(u/v for u,v in zip(stats[a],stats[b]))
        diffs = sorted((u-v)/1e6 for u,v in zip(stats[a],stats[b]))
        out[a+"/"+b] = {"ratio":meds[a]/meds[b],"lo":ratios[249],"hi":ratios[9749],
                        "delta_ms":meds[a]-meds[b],"delta_lo":diffs[249],"delta_hi":diffs[9749]}
    return meds,out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work-dir", type=Path, default=ROOT/"work")
    ap.add_argument("--results", type=Path, default=ROOT/"results")
    ap.add_argument("--cohorts", nargs="+", choices=SIZE, default=list(SIZE))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--rounds", type=int, default=31)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--smoke", action="store_true")
    args = ap.parse_args()
    if args.smoke:
        args.rounds,args.warmup=2,1
    if args.out.exists() or args.rounds < 1 or args.warmup < 0:
        ap.error("Use a new output path, at least one round and nonnegative warmup")
    with tempfile.TemporaryDirectory(prefix="r75_disk_") as tmp:
        td = Path(tmp)
        ws, meta = build(td)
        meta.update(seed=SEED, nboot=NBOOT, smoke=args.smoke, rounds=args.rounds,
                    warmup=args.warmup, python=platform.python_version(),
                    sqlite=sqlite3.sqlite_version, cpus=sorted(os.sched_getaffinity(0)))
        cases = {cohort:run_cohort(ws,args,td,cohort) for cohort in args.cohorts}
        with args.out.open("x",encoding="utf-8") as f:
            json.dump({"meta":meta,"cases":cases},f,indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
