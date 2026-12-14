"""Controlled compression experiment with DuckDB table functions.

Place this driver and r75_duck.c under experiments/. The driver uses the
same evidence, roots, clock widths and compatible keys as the r20 harness.
It validates every materialized output against full decoding and retains
paired query rounds as well as interval estimates. See r75_duck.md.
"""
import random
import platform
import argparse
import array
from collections import Counter, defaultdict
from contextlib import closing
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shlex
import sqlite3
from statistics import median
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

C_FILE = HERE / "r75_duck.c"
BETA_US = 500_000
COHORTS = ("caml", "cptc", "nezha", "ait_fox_full", "ait_rm_full", "mta")
QUERIES = ("cnt", "top", "int", "off")
CODECS = ("leb128", "zstd")
PLANS = {0: "decode", 1: "oracle", 2: "membership", 3: "pace"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ptr(arr, ctype):
    if arr is None or len(arr) == 0:
        return C.cast(0, C.POINTER(ctype))
    return C.cast(arr.buffer_info()[0], C.POINTER(ctype))


def _compile_duck_scan_lib(td: Path) -> C.CDLL:
    so_path = td / "r75_duck.so"
    cc_cmd = [
        *shlex.split(os.environ.get("CC", "gcc")),
        *shlex.split(os.environ.get("CFLAGS", "")),
        "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror",
        "-shared", "-fPIC", str(C_FILE), "-ldl", "-o", str(so_path),
    ]
    subprocess.run(cc_cmd, check=True)

    lib = C.CDLL(str(so_path))
    I64P = C.POINTER(C.c_int64)
    I32P = C.POINTER(C.c_int32)
    U64P = C.POINTER(C.c_uint64)
    U32P = C.POINTER(C.c_uint32)
    U8P = C.POINTER(C.c_uint8)
    DBLP = C.POINTER(C.c_double)

    lib.duck_op_init_session.argtypes = [C.c_char_p]
    lib.duck_op_init_session.restype = C.c_int
    lib.duck_op_close_session.argtypes = []
    lib.duck_op_close_session.restype = C.c_int
    lib.duck_op_exec_sql.argtypes = [C.c_char_p]
    lib.duck_op_exec_sql.restype = C.c_int
    lib.duck_op_explain_json.argtypes = [C.c_char_p, C.c_char_p, C.c_int32]
    lib.duck_op_explain_json.restype = C.c_int
    lib.duck_op_load_dataset.argtypes = [
        C.c_int,
        C.c_int32, I64P, I64P, I32P, I32P,
        C.c_int32, I32P,
        C.c_int32, I32P, I32P, I32P, I32P, I32P, I32P,
        C.c_int32, I32P, I32P, I64P, I64P, I64P,
        C.c_int32, I32P, I32P, I64P, I64P, U64P, U32P,
        C.c_uint64, U8P,
        C.c_int64, C.c_int64, C.c_int64, C.c_int64, C.c_int64,
    ]
    lib.duck_op_load_dataset.restype = C.c_int
    lib.duck_op_query_rows.argtypes = [
        C.c_char_p, C.c_int,
        I64P, I64P, I64P, C.c_int64,
        I64P, DBLP, DBLP, I64P, I64P, I64P, I64P,
    ]
    lib.duck_op_query_rows.restype = C.c_int
    lib.r75_init_zstd.argtypes = []
    lib.r75_init_zstd.restype = C.c_uint
    lib.r75_layout.argtypes = [C.c_int, I64P, C.c_int64, C.c_int]
    lib.r75_layout.restype = C.c_int64
    lib.r75_codec.argtypes = [C.c_int, C.c_int]
    lib.r75_codec.restype = None
    lib.r75_bytes.argtypes = [C.c_int]
    lib.r75_bytes.restype = C.c_int64
    return lib


def _compute_full_decode_oracles(
    roots_sorted: list[int],
    alerts: dict[int, tuple[int, str, str]],
    bkts_by_hp: dict,
    nets_by_hp: dict,
    win_us: int,
    slk_us: int,
    beta_us: int,
    w2_us: int,
):
    """Independent full-decode Python reference oracle for Q_cnt, Q_top, Q_off and P_int."""
    exp_cnt = []
    exp_top = []
    exp_c4 = []
    exp_int = array.array("q")

    for aid in roots_sorted:
        ta, ah, ap = alerts[aid]
        if not ah:
            exp_cnt.append((aid, 0))
            exp_c4.append((aid, 0, 0))
            continue

        a_lo, a_hi = ta - win_us, ta + slk_us
        dom_lo, dom_hi = a_lo - w2_us, a_hi + slk_us
        cand_peers = [ap] if ap else sorted(set(bkts_by_hp.get(ah, {}).keys()) | set(nets_by_hp.get(ah, {}).keys()))

        z_cnt = 0
        owner_counts: Counter[int] = Counter()
        c4_ivs = []
        groups = defaultdict(list)
        strong_ok = 0

        for peer in cand_peers:
            if not peer:
                continue
            bmap = bkts_by_hp.get(ah, {}).get(peer, {})
            ev_list = nets_by_hp.get(ah, {}).get(peer, ())
            if not bmap or not ev_list:
                continue

            el_c1 = []
            el_c4 = []
            for (lport, lt, dl), lids in bmap.items():
                al = max(a_lo, lt)
                om = min(a_hi, lt + dl)
                if al <= om:
                    el_c1.append((lt, int(lids[0]), lport, len(lids), al, om))

                opened = 1 if dl > 0 else 0
                w_us = (dl + 1) if dl > 0 else 0
                s_min = a_lo - w_us - beta_us + opened
                s_max = a_hi + beta_us
                if s_min <= lt <= s_max:
                    sw_lo = max(dom_lo, lt - beta_us - w2_us)
                    sw_hi = min(dom_hi, lt + w_us + beta_us - opened + slk_us)
                    if sw_lo <= sw_hi:
                        el_c4.append((lport, lt, opened, w_us, sw_lo, sw_hi))

            if el_c1:
                el_c1.sort(key=lambda x: (x[0], x[1]))
                for nport, nt, _nid in ev_list:
                    best_lid = None
                    ev_z = 0
                    for _lt, min_lid, lport, sz, low, high in el_c1:
                        if lport != -1 and lport != nport:
                            continue
                        if low <= nt + w2_us and nt - slk_us <= high:
                            ev_z += sz
                            if best_lid is None:
                                best_lid = min_lid
                                groups[min_lid].append((min(high, nt + w2_us),
                                                        max(low, nt - slk_us), _nid))
                    z_cnt += ev_z
                    if best_lid is not None:
                        owner_counts[best_lid] += 1

            if el_c4:
                for nport, nt, _nid in ev_list:
                    if nt < dom_lo or nt > dom_hi:
                        continue
                    u = max(a_lo, nt - slk_us)
                    v = min(a_hi, nt + w2_us)
                    if u > v:
                        continue
                    for lport, lt, opened, w_us, sw_lo, sw_hi in el_c4:
                        if lport != -1 and lport != nport:
                            continue
                        if nt < sw_lo or nt > sw_hi:
                            continue
                        lo = u - lt - w_us
                        hi = v - lt
                        if lo > hi or (lo == hi and opened):
                            continue
                        c4_ivs.append((lo, opened, hi))
                        if not strong_ok:
                            ok_l = (-beta_us > lo) if opened else (-beta_us >= lo)
                            if ok_l and beta_us <= hi:
                                strong_ok = 1

        # Resolve each owner's intervals across all event keys. Work from
        # decoded timestamps, independently of the block summaries and tests.
        for owner, triples in sorted(groups.items()):
            triples.sort()
            first = 0
            while first < len(triples):
                pivot, latest, _ = triples[first]
                stop = first+1
                while stop < len(triples) and triples[stop][1] <= pivot:
                    latest = max(latest, triples[stop][1])
                    stop += 1
                for hi, lo, nid in triples[first:stop]:
                    assert lo <= latest <= pivot <= hi
                    exp_int.extend((aid, owner, nid, lo, hi, latest, pivot))
                first = stop

        exp_cnt.append((aid, z_cnt))
        ranked = sorted(owner_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        for lid, cnt in ranked:
            exp_top.append((aid, lid, cnt))

        weak_ok = 1 if strong_ok else 0
        if not weak_ok and c4_ivs:
            c4_ivs.sort(key=lambda x: (x[0], x[1]))
            m_lo, m_op, m_hi = c4_ivs[0]
            for lo, op, hi in c4_ivs[1:]:
                if lo <= m_hi:
                    if hi > m_hi:
                        m_hi = hi
                else:
                    if ((-beta_us > m_lo) if m_op else (-beta_us >= m_lo)) and beta_us <= m_hi:
                        weak_ok = 1
                        break
                    m_lo, m_op, m_hi = lo, op, hi
            if not weak_ok:
                if ((-beta_us > m_lo) if m_op else (-beta_us >= m_lo)) and beta_us <= m_hi:
                    weak_ok = 1
        exp_c4.append((aid, strong_ok, weak_ok))

    return dict(cnt=exp_cnt, top=exp_top, off=exp_c4, int=exp_int)


def _run_query_checked(lib: C.CDLL, sql: str, n_cols: int, max_rows: int, intervals=None):
    if intervals is not None:
        c0, c1, c2 = intervals, None, None
    else:
        c0, c1, c2 = (array.array("q", [0])*max(1, max_rows) for _ in range(3))
    nr = C.c_int64(0)
    wall = C.c_double(0.0)
    scan = C.c_double(0.0)
    cand_b = C.c_int64(0)
    dec_b = C.c_int64(0)
    dec_ts = C.c_int64(0)
    emitted = C.c_int64(0)

    rc = lib.duck_op_query_rows(
        sql.encode("utf-8"), n_cols,
        _ptr(c0, C.c_int64), _ptr(c1, C.c_int64), _ptr(c2, C.c_int64), max_rows,
        C.byref(nr), C.byref(wall), C.byref(scan),
        C.byref(cand_b), C.byref(dec_b), C.byref(dec_ts), C.byref(emitted),
    )
    if rc != 0:
        raise RuntimeError(f"DuckDB query failed (rc={rc}): {sql[:160]}")
    n = int(nr.value)
    assert n <= max_rows, f"Result rows {n} exceeded buffer {max_rows}"
    if n_cols == 7:
        rows = intervals  # r75_duck.c compares all seven columns outside timing.
    elif n_cols == 2:
        rows = [(int(c0[i]), int(c1[i])) for i in range(n)]
    else:
        rows = [(int(c0[i]), int(c1[i]), int(c2[i])) for i in range(n)]
    stats = {
        "wall_ms": float(wall.value),
        "scan_ms": float(scan.value),
        "candidate_bytes": lib.r75_bytes(1),
        "decoded_bytes": lib.r75_bytes(0),
        "candidate_k3_blocks": int(cand_b.value),
        "decoded_k3_blocks": int(dec_b.value),
        "decoded_timestamps": int(dec_ts.value),
        "emitted_rows": int(emitted.value),
    }
    return rows, stats



def summarize(plans, raw, sample):
    """Ratio of batch medians and its percentile interval over paired rounds."""
    med = {m: {key: median(r[m][key] for r in raw)
               for key in ("scan_ms","wall_ms")} for m in plans}
    effects = {}
    for m in plans:
        if m == "pace":
            continue
        effects[m] = {}
        for metric in ("scan_ms","wall_ms"):
            a = [r[m][metric] for r in raw]
            b = [r["pace"][metric] for r in raw]
            ratios, differences = [], []
            for ii in sample:
                am = median([a[i] for i in ii])
                bm = median([b[i] for i in ii])
                ratios.append(am/bm)
                differences.append(am-bm)
            def ci(xs):
                xs.sort()
                return [xs[len(xs)//40],xs[len(xs)-1-len(xs)//40]]
            effects[m][metric] = {
                "ratio": med[m][metric]/med["pace"][metric], "ci95": ci(ratios),
                "difference_ms": med[m][metric]-med["pace"][metric],
                "difference_ci95_ms": ci(differences),
            }
    return med,effects


def bench(lib, ds_id, codec, q, expected, args, sample, rng):
    def sql(m):
        if q == "off":
            return f"SELECT * FROM witness_c4_scan({ds_id}, {m}) ORDER BY alert_id"
        if q == "int":
            return f"SELECT * FROM witness_int_scan({ds_id}, {m})"
        if q == "cnt":
            return f"""
                SELECT a.id, coalesce(s.pairs, 0)::BIGINT
                FROM duck_alert a
                LEFT JOIN (
                    SELECT alert_id, sum(pair_cnt)::BIGINT AS pairs
                    FROM witness_count_scan({ds_id}, {m})
                    GROUP BY alert_id
                ) s ON s.alert_id = a.id
                ORDER BY a.id"""
        return f"""
            SELECT alert_id, owner_lid, events
            FROM (
                SELECT alert_id, owner_lid, sum(ev_cnt)::BIGINT AS events,
                       row_number() OVER (
                           PARTITION BY alert_id
                           ORDER BY sum(ev_cnt) DESC, owner_lid ASC
                       ) AS rk
                FROM witness_owner_scan({ds_id}, {m})
                GROUP BY alert_id, owner_lid
            )
            WHERE rk <= 10
            ORDER BY alert_id, rk"""
    ncols = dict(cnt=2,int=7,top=3,off=3)[q]
    nrows = len(expected)//7 if q == "int" else len(expected)
    modes = [0,1 if q=="off" else 2,3]
    lib.r75_codec(ds_id,int(codec=="zstd"))
    raw,counts=[],{}
    # Pair all plans within a round. Every complete cycle of three rounds
    # balances the execution position of each plan.
    for rep in range(-3,args.rounds):
        if rep%3 == 0:
            rng.shuffle(modes)
        order = modes[rep%3:]+modes[:rep%3]
        times = {"order":[PLANS[m] for m in order]}
        for mode in order:
            name = PLANS[mode]
            rows,stats = _run_query_checked(lib,sql(mode),ncols,nrows,
                                             expected if q=="int" else None)
            if q != "int" and rows != expected:
                raise RuntimeError(f"Incorrect {q} result for {name}, {codec}")
            assert 0 < stats["scan_ms"] <= stats["wall_ms"]
            times[name] = {k:stats.pop(k) for k in ("wall_ms","scan_ms")}
            assert counts.setdefault(name,stats)==stats
            assert stats["candidate_bytes"] >= stats["decoded_bytes"]
        if rep>=0:
            raw.append(times)
    assert len({v['candidate_bytes'] for v in counts.values()})==1
    assert counts["decode"]["candidate_bytes"]==counts["decode"]["decoded_bytes"]
    med,effects=summarize(list(counts),raw,sample)
    print(codec,q,{k:[v["decoded_k3_blocks"],v["decoded_bytes"],round(med[k]["wall_ms"],4)]
                   for k,v in counts.items()},flush=True)
    return dict(validated_rows=nrows, counts=counts, medians=med,
                baseline_over_pace=effects, paired_rounds=raw)

def run_all(args):
    work_dir, results_dir=args.work_dir,args.results
    sample_rng = random.Random(args.seed)
    sample = [sample_rng.choices(range(args.rounds),k=args.rounds) for _ in range(10000)]
    rng = random.Random(args.seed+1)
    import _duckdb
    import duckdb
    from time_varint import decode as decode_exact_ts
    from unified_witness_store import SUB_SLOT, UnifiedWitnessStore

    live = json.loads((results_dir / "r5_cptc.json").read_bytes())
    multi = json.loads((results_dir / "r5_stores.json").read_bytes())
    nz_truth = json.loads((work_dir / "nezha/nezha_truth.json").read_bytes())

    with tempfile.TemporaryDirectory(prefix="r75_duck_") as td_s:
        td = Path(td_s)
        lib = _compile_duck_scan_lib(td)
        rc_init = lib.duck_op_init_session(_duckdb.__file__.encode("utf-8"))
        if rc_init != 0:
            raise RuntimeError(f"duck_op_init_session failed: rc={rc_init}")

        z_version = lib.r75_init_zstd() if "zstd" in args.codecs else 0
        if "zstd" in args.codecs and not z_version:
            raise RuntimeError("libzstd.so.1 unavailable")
        nz_sq = td / "nz.sqlite"
        if "nezha" in args.cohorts:
            with closing(sqlite3.connect((work_dir / "nezha/nezha.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as ndb:
                nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
            st_nz = UnifiedWitnessStore.create(nz_sq, enable_log_buckets=True, sub_group=4, cache_kib=65536)
            st_nz.append("e1", nz_rows)
            st_nz.build_directory_summaries()
            st_nz.close()

        specs = [
            ("caml", 0, work_dir / "upgraded/caml.sqlite",
             [int(r) for r in multi["cases"]["caml"]["roots"]],
             dict(multi["cases"]["caml"]["widths_us"]), 30_000_000, 1_000_000, True),
            ("cptc", 1, work_dir / "upgraded/cptc.sqlite",
             [int(r) for r in live["manifest"]["draw_order"]],
             dict(live["manifest"]["widths_us"]), int(live["manifest"]["window_us"]), int(live["manifest"]["slack_us"]), True),
            ("nezha", 2, nz_sq,
             [int(r) for r in nz_truth["roots"]],
             dict(nz_truth["uncertainty_us_by_source"]), 5_000_000, 1_000_000, True),
            ("ait_fox_full", 3, work_dir / "upgraded/ait_fox_full.sqlite",
             [int(r) for r in multi["cases"]["ait_fox_full"]["roots"]],
             dict(multi["cases"]["ait_fox_full"]["widths_us"]), 30_000_000, 1_000_000, False),
            ("ait_rm_full", 4, work_dir / "upgraded/ait_rm_full.sqlite",
             [int(r) for r in multi["cases"]["ait_rm_full"]["roots"]],
             dict(multi["cases"]["ait_rm_full"]["widths_us"]), 30_000_000, 1_000_000, False),
            ("mta", 5, work_dir / "upgraded/mta.sqlite",
             [int(r) for r in multi["cases"]["mta"]["roots"]],
             dict(multi["cases"]["mta"]["widths_us"]), 30_000_000, 1_000_000, True),
        ]

        cohorts_out = {}
        result = dict(
            experiment="DuckDB single-thread materialized query, compressed per-block timestamps",
            duckdb=duckdb.__version__, python=platform.python_version(), zstd_version=z_version,
            compiler=subprocess.check_output([*shlex.split(os.environ.get("CC","gcc")),"--version"],text=True).splitlines()[0],
            cpu_affinity=sorted(os.sched_getaffinity(0)), platform=platform.platform(),
            python_sha256=sha256_file(Path(__file__)),c_sha256=sha256_file(C_FILE),
            rounds=args.rounds, warmups=3, bootstrap_reps=len(sample), seed=args.seed,
            estimand="baseline median / PACE median, paired batch resampling; intervals measure timing variation",
            offset_beta_us=BETA_US, w2_divisor=args.w2_divisor,
            cohorts=cohorts_out, queries=args.queries, codecs=args.codecs,
        )

        for cname, ds_id, sq_p, roots, widths, win_us, slk_us, _ in specs:
            if cname not in args.cohorts:
                continue
            w2_us = win_us // args.w2_divisor
            assert w2_us > 0
            print("Loading",cname,"W1 W2 D1 D2",win_us,w2_us,slk_us,slk_us,flush=True)
            roots_set = set(roots)
            roots_sorted = sorted(roots_set)
            assert len(roots_sorted) == len(roots), f"duplicate roots in {cname}"

            alerts: dict[int, tuple[int, str, str]] = {}
            bkts_by_hp = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
            blks_by_hp = defaultdict(lambda: defaultdict(list))
            nets_by_hp = defaultdict(lambda: defaultdict(list))
            event_rows = 0
            total_sql_rows = 0

            with closing(sqlite3.connect(sq_p.resolve().as_uri() + "?mode=ro", uri=True)) as sdb:
                head, = sdb.execute("SELECT max(epoch) FROM clock").fetchone()
                n_al = sdb.execute("SELECT count(*) FROM alarm WHERE epoch<=?", (head,)).fetchone()[0]
                n_lg = sdb.execute("SELECT count(*) FROM log WHERE epoch<=?", (head,)).fetchone()[0]
                src_d = {
                    int(sid): int(widths[nm])
                    for sid, nm in sdb.execute("SELECT id, name FROM sources")
                    if nm in widths
                }
                for aid, t, h, p in sdb.execute("SELECT id, t, h, p FROM alarm WHERE epoch<=?", (head,)):
                    aid_i = int(aid)
                    if aid_i in roots_set:
                        alerts[aid_i] = (int(t), "" if h is None else str(h), "" if p is None else str(p))
                for aid_i in roots_sorted:
                    assert aid_i in alerts, f"Missing alert {aid_i} in {cname}"

                for lid, lt, h, p, port, sid in sdb.execute(
                    "SELECT id, t, h, p, port, s FROM log WHERE epoch<=? ORDER BY id", (head,)
                ):
                    if int(sid) not in src_d or not h or not p:
                        continue
                    dl = src_d[int(sid)]
                    pt = -1 if port is None else int(port)
                    bkts_by_hp[str(h)][str(p)][(pt, int(lt), dl)].append(int(lid))

                for gid, h, p, lo, hi, dir_n, dir_port, nav in sdb.execute(
                    "SELECT g, h, p, lo, hi, dir_n, dir_port, nav FROM blocks WHERE epoch<=? ORDER BY g", (head,)
                ):
                    if not h or not p or not dir_n:
                        continue
                    t_blob, = sdb.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                    pt_b = -1 if dir_port is None else int(dir_port)
                    blks_by_hp[str(h)][str(p)].append((int(lo), int(hi), int(gid), pt_b, int(dir_n), bytes(t_blob),tuple(slot[0] for slot in SUB_SLOT.iter_unpack(nav))))
                    slots = list(SUB_SLOT.iter_unpack(nav))
                    assert len(slots)==dir_n and all(int(sl[1])==pt_b for sl in slots), (gid,pt_b,slots[:2])
                    ts = decode_exact_ts(t_blob, int(lo), int(hi), len(slots))
                    for (nid, rport, _, _, _), nt in zip(slots, ts):
                        event_rows += 1
                        nets_by_hp[str(h)][str(p)].append((int(rport), int(nt), int(nid)))
                total_sql_rows = int(n_al) + int(n_lg) + event_rows

            # Dictionary-encode hosts and peers for C11 columnar scan store
            all_hosts = sorted(
                {h for h in bkts_by_hp.keys() if h}
                | {h for h in blks_by_hp.keys() if h}
                | {ah for (_ta, ah, _ap) in alerts.values() if ah}
            )
            host_to_id = {h: i for i, h in enumerate(all_hosts)}
            all_peers = sorted(
                {p for hd in bkts_by_hp.values() for p in hd.keys() if p}
                | {p for hd in blks_by_hp.values() for p in hd.keys() if p}
                | {ap for (_ta, _ah, ap) in alerts.values() if ap}
            )
            peer_to_id = {p: i for i, p in enumerate(all_peers)}

            a_id_arr = array.array("q")
            a_ta_arr = array.array("q")
            a_h_arr = array.array("i")
            a_p_arr = array.array("i")
            for aid in roots_sorted:
                ta, ah, ap = alerts[aid]
                a_id_arr.append(aid)
                a_ta_arr.append(ta)
                a_h_arr.append(host_to_id[ah] if ah else -1)
                a_p_arr.append(peer_to_id[ap] if ap else -1)

            host_hp_start = array.array("i", [0])
            hp_h_arr = array.array("i")
            hp_p_arr = array.array("i")
            hp_bkt_s = array.array("i")
            hp_bkt_e = array.array("i")
            hp_blk_s = array.array("i")
            hp_blk_e = array.array("i")

            b_port_arr = array.array("i")
            b_cnt_arr = array.array("i")
            b_s_arr = array.array("q")
            b_d_arr = array.array("q")
            b_lid_arr = array.array("q")

            g_port_arr = array.array("i")
            g_k_arr = array.array("i")
            g_b_arr = array.array("q")
            g_c_arr = array.array("q")
            g_off_arr = array.array("Q")
            g_len_arr = array.array("I")
            exact_pool = bytearray()
            event_ids = array.array("q")

            for h in all_hosts:
                hid = host_to_id[h]
                peers_h = sorted(set(bkts_by_hp.get(h, {}).keys()) | set(blks_by_hp.get(h, {}).keys()))
                for p in peers_h:
                    if not p:
                        continue
                    pid = peer_to_id[p]
                    bs_ix = len(b_port_arr)
                    for (pt, lt, dl), lids in sorted(bkts_by_hp.get(h, {}).get(p, {}).items(), key=lambda kv: (kv[0][1], kv[1][0], kv[0][0])):
                        b_port_arr.append(int(pt))
                        b_cnt_arr.append(len(lids))
                        b_s_arr.append(int(lt))
                        b_d_arr.append(int(dl))
                        b_lid_arr.append(int(lids[0]))
                    be_ix = len(b_port_arr)

                    gs_ix = len(g_port_arr)
                    blist = sorted(blks_by_hp.get(h, {}).get(p, ()), key=lambda x: (x[0], x[1], x[2]))
                    for lo, hi, _gid, pt_b, dir_n, t_blob, nids in blist:
                        event_ids.extend(nids)
                        off = len(exact_pool)
                        exact_pool.extend(t_blob)
                        g_port_arr.append(pt_b)
                        g_k_arr.append(dir_n)
                        g_b_arr.append(lo)
                        g_c_arr.append(hi)
                        g_off_arr.append(off)
                        g_len_arr.append(len(t_blob))
                    ge_ix = len(g_port_arr)

                    hp_h_arr.append(hid)
                    hp_p_arr.append(pid)
                    hp_bkt_s.append(bs_ix)
                    hp_bkt_e.append(be_ix)
                    hp_blk_s.append(gs_ix)
                    hp_blk_e.append(ge_ix)
                host_hp_start.append(len(hp_h_arr))

            exact_u8 = array.array("B", exact_pool)
            rc_ld = lib.duck_op_load_dataset(
                ds_id,
                len(a_id_arr), _ptr(a_id_arr, C.c_int64), _ptr(a_ta_arr, C.c_int64),
                _ptr(a_h_arr, C.c_int32), _ptr(a_p_arr, C.c_int32),
                len(all_hosts), _ptr(host_hp_start, C.c_int32),
                len(hp_h_arr), _ptr(hp_h_arr, C.c_int32), _ptr(hp_p_arr, C.c_int32),
                _ptr(hp_bkt_s, C.c_int32), _ptr(hp_bkt_e, C.c_int32),
                _ptr(hp_blk_s, C.c_int32), _ptr(hp_blk_e, C.c_int32),
                len(b_port_arr), _ptr(b_port_arr, C.c_int32), _ptr(b_cnt_arr, C.c_int32),
                _ptr(b_s_arr, C.c_int64), _ptr(b_d_arr, C.c_int64), _ptr(b_lid_arr, C.c_int64),
                len(g_port_arr), _ptr(g_port_arr, C.c_int32), _ptr(g_k_arr, C.c_int32),
                _ptr(g_b_arr, C.c_int64), _ptr(g_c_arr, C.c_int64),
                _ptr(g_off_arr, C.c_uint64), _ptr(g_len_arr, C.c_uint32),
                len(exact_u8), _ptr(exact_u8, C.c_uint8),
                win_us, slk_us, w2_us, slk_us, BETA_US,
            )
            if rc_ld != 0:
                raise RuntimeError(f"duck_op_load_dataset failed on {cname}: rc={rc_ld}")

            zsize=lib.r75_layout(ds_id, _ptr(event_ids,C.c_int64),len(event_ids),int(bool(z_version)))
            if zsize<0:
                raise RuntimeError(f"Layout validation error {zsize}")
            roots_sql=",".join(f"({aid})" for aid in roots_sorted)
            setup_sql = ("DROP TABLE IF EXISTS duck_alert; CREATE TABLE duck_alert(id BIGINT NOT NULL);"
                         f"INSERT INTO duck_alert VALUES {roots_sql};")
            if lib.duck_op_exec_sql(setup_sql.encode()):
                raise RuntimeError("DuckDB setup failed")
            expected = _compute_full_decode_oracles(
                roots_sorted,alerts,bkts_by_hp,nets_by_hp,win_us,slk_us,BETA_US,w2_us
            )
            result_hash = {}
            for key,rows in expected.items():
                data=rows if key=="int" else array.array("q",(n for row in rows for n in row))
                result_hash[key]=hashlib.sha256(data).hexdigest()
            cohort=cohorts_out[cname]=dict(
                total_rows=total_sql_rows, event_rows=event_rows, alerts=len(roots_sorted),
                blocks=len(g_k_arr),leb128_bytes=len(exact_u8),zstd_bytes=zsize if z_version else None,
                w1_us=win_us,w2_us=w2_us,d1_us=slk_us,d2_us=slk_us,
                leb128_sha256=hashlib.sha256(exact_u8).hexdigest(),outputs_sha256=result_hash,
                total_pairs=sum(v for _,v in expected["cnt"]),
                strong=sum(v for _,v,_ in expected["off"]),
                weak=sum(v for _,_,v in expected["off"]), codecs={}
            )
            for codec in args.codecs:
                cohort["codecs"][codec] = {
                    q:bench(lib,ds_id,codec,q,expected[q],args,sample,rng) for q in args.queries
                }
            if len(args.codecs)==2:
                for q in args.queries:
                    for mode,st in cohort["codecs"]["leb128"][q]["counts"].items():
                        other=cohort["codecs"]["zstd"][q]["counts"][mode]
                        for k in st:
                            if not k.endswith("bytes"):
                                assert st[k]==other[k],(q,mode,k)
            lib.duck_op_free_dataset(ds_id)
            result["complete"]=len(cohorts_out)==len(args.cohorts)
            tmp=args.out.with_suffix(".json.part")
            tmp.write_text(json.dumps(result,indent=2)+"\n")
            tmp.replace(args.out)
            del expected
        lib.duck_op_close_session()
        print("Complete",args.out,flush=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work-dir",type=Path, default=ROOT/"work")
    ap.add_argument("--results",type=Path,default=ROOT/"results")
    ap.add_argument("--out",type=Path,required=True)
    ap.add_argument("--rounds",type=int,default=21)
    ap.add_argument("--seed",type=int,default=7527)
    ap.add_argument("--w2-divisor",type=int,default=1)
    ap.add_argument("--cohorts",nargs="+",choices=COHORTS,default=COHORTS)
    ap.add_argument("--codecs",nargs="+",choices=CODECS,default=CODECS)
    ap.add_argument("--queries",nargs="+",choices=QUERIES,default=QUERIES)
    args=ap.parse_args()
    if not __debug__:
        ap.error("Validation requires assertions enabled")
    if args.w2_divisor<1 or args.rounds<3:
        ap.error("Need a positive W2 divisor and at least three rounds")
    for items in [args.cohorts,args.codecs,args.queries]:
        if len(set(items))!=len(items):
            ap.error("Duplicate option")
    args.out.parent.mkdir(exist_ok=True,parents=True)
    run_all(args)


if __name__=="__main__":
    main()
