"""Check indexed feasible-parent lookup against source rows or the released R5 reader."""
import argparse
from contextlib import ExitStack, closing
from dataclasses import astuple
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import statistics
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
import feasible_parents as indexed
from unified_witness_store import UnifiedWitnessStore


def fixture():
    # The independent specification loops over source rows; there are no block,
    # candidate-range or bisect operations in the oracle.
    batch = []
    for aid, peer in ((1, None), (2, ""), (3, "p"), (4, "no-logs")):
        batch.append((aid, "alert", "ids", 100, peer, "host", None, b"alert"))
    i = 10
    for peer in (None, "", "p", "q", "no-logs"):
        for time in (78, 80, 90, 100, 101, 102, 103, 200):
            for port in (None, 80, 81):
                batch.append((i, "net", "stream", time, peer, "host", port, b"net"))
                i += 1
    for t, peer, port, src in [(87, "p", None, "coarse"), (90, "p", 80, "point"),
                               (101, "p", 81, "point"), (100, "q", None, "point"),
                               (100, "", None, "point"), (100, None, None, "point")]:
        batch.append((i, "log", src, t, peer, "host", port, b"log"))
        i += 1
    late = [(i, "log", "coarse", 89, "q", "host", 80, b"log"),
            (i+1, "net", "stream", 85, "p", "host", None, b"net")]
    with TemporaryDirectory() as folder, closing(UnifiedWitnessStore.create(Path(folder) / "tiny.db")) as store:
        first = store.append("first", batch)
        second = store.append("late", late)
        checks = 0
        for epoch, records in ((first, batch), (second, batch+late)):
            for root in batch[:4]:
                for policy in ("left", "inner"):
                    for port in (None, -1, 80, 81):
                        for widths in ({}, {"coarse": 3}, {"point": 0, "coarse": 3}):
                            expect = []
                            for nid, kind, _, t, peer, host, p, _ in records:
                                if (kind != "net" or host != root[5]
                                        or root[4] is not None and root[4] != peer
                                        or port is not None and port != (-1 if p is None else p)):
                                    continue
                                parents = []
                                for lid, role, src, s, lp, lh, lport, _ in records:
                                    if (role != "log" or not lp or lp != peer or lh != host
                                            or lport is not None and lport != p or widths and src not in widths):
                                        continue
                                    lo = max(90, t-1, s)
                                    hi = min(101, t+10, s+widths.get(src, 0))
                                    if lo <= hi:
                                        parents.append((lid, src, s, lo, hi))
                                if (policy == "left" and 90 <= t <= 101) or (policy == "inner" and parents):
                                    parents.sort(key=lambda r: (r[2], r[0]))
                                    expect.append((nid, t, tuple(parents)))
                            expect.sort(key=lambda r: (abs(r[1]-100), r[0]))
                            got = indexed.query_feasible_parents(store, root[0], window=10, response_slack_us=1,
                                      uncertainty_us=widths, as_of_epoch=epoch, stream_policy=policy, net_port=port)
                            if astuple(got) != (epoch, tuple(expect)):
                                raise AssertionError((root[0], epoch, policy, port, widths))
                            checks += 1
    print(f"Verified {checks} complete parent-set answers against source enumeration.", flush=True)


def digest(file):
    h = hashlib.sha256()
    with file.open("rb") as inp:
        for part in iter(lambda: inp.read(1 << 20), b""):
            h.update(part)
    return h.hexdigest()


def benchmark(args):
    baseline_hash = digest(args.baseline)
    if baseline_hash != "4163c5aeca4e2f6c3a2c89b33ee9a7aa9c0e9d978a810c14a87a9e5ac2fa8cfa":
        raise ValueError("Supply the original R5 engine/feasible_parents.py as --baseline")
    spec = importlib.util.spec_from_file_location("released_feasible_parents", args.baseline)
    original = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = original
    spec.loader.exec_module(original)
    draw = json.loads(args.draw.read_bytes())
    roots = draw["draw_order"][:args.limit]
    if not roots or len(set(roots)) != len(roots):
        raise ValueError("Expected a nonempty list of distinct drawn roots")
    rng = random.Random(291803)
    options = dict(window=draw["window_us"], response_slack_us=draw["slack_us"],
                   uncertainty_us=draw["widths_us"])
    observations = {policy: [] for policy in ("inner", "left")}
    receipts = {}
    with ExitStack() as stack:
        plans = {}
        for name, impl in (("indexed", indexed), ("released", original)):
            conn = stack.enter_context(closing(UnifiedWitnessStore.open(args.store, use_native=False, cache_kib=65536)))
            plans[name] = (conn, impl.query_feasible_parents)
        for round_id in range(args.rounds+1):
            work = [(root, p) for root in roots for p in observations]
            rng.shuffle(work)
            for aid, policy in work:
                names = list(plans)
                rng.shuffle(names)
                times = {}
                answers = []
                for name in names:
                    reader, query = plans[name]
                    start = perf_counter_ns()
                    answer = query(reader, aid, stream_policy=policy, **options)
                    times[name] = perf_counter_ns()-start
                    answers.append(astuple(answer))
                if answers[0] != answers[1]:
                    raise AssertionError((aid, policy, round_id))
                if round_id == 0:
                    packed = json.dumps(answers[0], separators=(",", ":")).encode()
                    receipts[f"{policy}/{aid}"] = hashlib.sha256(packed).hexdigest()
                else:
                    observations[policy].append(dict(round=round_id, aid=aid, order=names, ns=times))
    ratios = {}
    for policy, rows in observations.items():
        sums = [{"released": 0, "indexed": 0} for _ in range(args.rounds)]
        for row in rows:
            for name, cost in row["ns"].items():
                sums[row["round"]-1][name] += cost
        ratios[policy] = statistics.median(s["released"]/s["indexed"] for s in sums)
    result = dict(roots=roots, rounds=args.rounds, warmups=1, seed=291803, options=options,
                  baseline_sha256=baseline_hash, indexed_sha256=digest(Path(indexed.__file__)),
                  store_sha256=digest(args.store), draw_sha256=digest(args.draw),
                  receipts_sha256=receipts, paired_ns=observations, median_batch_speedup=ratios)
    args.out.write_text(json.dumps(result, separators=(",", ":"))+"\n")
    print("Paired parent-set lookup (released/indexed):", ratios, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("store", "baseline", "draw", "out"):
        parser.add_argument("--"+flag, type=Path)
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--limit", type=int, help="Prefix of the preregistered draw (default: all)")
    args = parser.parse_args()
    values = (args.store, args.baseline, args.draw, args.out)
    if any(values) and not all(values):
        parser.error("supply --store, --baseline, --draw, and --out together")
    if args.rounds < 1 or args.limit is not None and args.limit < 1:
        parser.error("rounds and limit must be positive")
    fixture()
    if args.store:
        benchmark(args)
