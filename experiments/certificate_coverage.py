"""Classify P1 directory visits on the measured stores, checking the archived C11 counters."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from contextlib import closing
import hashlib
import heapq
import json
from pathlib import Path
import sqlite3


BLOCK_SQL = """
SELECT g,lo,hi,dir_n,dir_port,dir_width FROM blocks INDEXED BY blocks_directory
WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?
"""
CATEGORIES = ("mixed_or_missing", "gap", "owner_changes", "single_window", "overlapping_windows")
I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class Schedule:
    """Inclusive integer packet windows, sorted by start and by canonical ownership."""
    def __init__(self, windows):
        self.starts = sorted(lo for lo, hi, key in windows)
        self.ends = sorted(hi for lo, hi, key in windows)
        insert = defaultdict(list)
        for lo, hi, key in windows:
            insert[lo].append((key, hi))
        ticks = sorted(set(insert) | {hi + 1 for hi in self.ends})
        self.changes = []
        self.owners = []
        active = []
        previous = None
        for t in ticks:
            for entry in insert.get(t, ()):
                heapq.heappush(active, entry)
            while active and active[0][1] < t:
                heapq.heappop(active)
            owner = active[0][0] if active else None
            if owner != previous:
                self.changes.append(t)
                self.owners.append(owner)
                previous = owner

    def intersections(self, lo, hi):
        return bisect_right(self.starts, hi) - bisect_left(self.ends, lo)

    def classify(self, lo, hi):
        after = bisect_right(self.changes, lo)
        if after < len(self.changes) and self.changes[after] <= hi:
            return "owner_changes"
        if after == 0 or self.owners[after - 1] is None:
            return "gap"
        return "single_window" if self.intersections(lo, hi) == 1 else "overlapping_windows"


def merged_ranges(windows):
    ranges = []
    for low, high, _ in sorted(windows):
        if ranges and low <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(high, ranges[-1][1]))
        else:
            ranges.append((low, high))
    return ranges


def check_classifier():
    # The lower keyed interior winner changes ownership twice although both endpoints agree.
    vectors = (
        ([(0, 10, (1, 2)), (4, 6, (1, 1))], (0, 10), "owner_changes"),
        ([(0, 10, (1, 1)), (10, 14, (2, 2))], (0, 10), "overlapping_windows"),
        ([(0, 10, (1, 1)), (10, 14, (2, 2))], (0, 9), "single_window"),
        ([(3, 3, (1, 1))], (0, 2), "gap"),
    )
    for windows, bounds, expected in vectors:
        if Schedule(windows).classify(*bounds) != expected:
            raise ValueError(f"Classifier boundary regression on {windows}, {bounds}")


def count_root(db, aid, widths, window, slack, head):
    counts = Counter(dict.fromkeys(CATEGORIES, 0))
    slots = Counter(dict.fromkeys(CATEGORIES, 0))
    offset_bytes = 0
    tick, host, peer = db.execute("SELECT t,h,p FROM alarm WHERE id=? AND epoch<=?", (aid, head)).fetchone()
    if not host:
        return counts, slots, offset_bytes
    start, end = tick - window, tick + slack
    sql = """SELECT l.t,l.id,l.p,l.port,s.name FROM log l JOIN sources s ON l.s=s.id
             WHERE l.h=? AND l.t BETWEEN ? AND ? AND l.epoch<=?"""
    args = [host, max(I64_MIN, start - max(widths.values(), default=0)), min(I64_MAX, end), head]
    if peer is not None:
        sql += " AND l.p=?"
        args.append(peer)
    by_peer = defaultdict(lambda: defaultdict(list))
    for observed, lid, log_peer, port, name in db.execute(sql, args):
        if name not in widths or not log_peer:
            continue
        e, f = max(start, observed), min(end, observed + widths[name])
        if e <= f:
            by_peer[log_peer][port].append((e - window, f + slack, (observed, lid)))

    for log_peer, by_port in by_peer.items():
        wild = by_port.get(None, [])
        specific = {port for port in by_port if port is not None}
        schedules = {None: Schedule(wild)}
        rows = {}
        windows = [w for matches in by_port.values() for w in matches]
        ranges = merged_ranges(windows)
        for (span,) in db.execute("SELECT span FROM spans WHERE h=? AND p=? AND min_epoch<=?",
                                  (host, log_peer, head)):
            for start_tick, end_tick in ranges:
                low, high = max(start_tick, I64_MIN), min(end_tick, I64_MAX)
                if low > high:
                    continue
                query_args = (host, log_peer, span, max(I64_MIN, low - span), high, low, head)
                for gid, lo, hi, n, port, width in db.execute(BLOCK_SQL, query_args):
                    rows[gid] = (lo, hi, n, port, width)
        for lo, hi, n, port, width in rows.values():
            if not n or n > 64 or (specific and port is None):
                label = "mixed_or_missing"
            else:
                schedule_port = port if port in specific else None
                if schedule_port not in schedules:
                    schedules[schedule_port] = Schedule(wild + by_port[schedule_port])
                label = schedules[schedule_port].classify(lo, hi)
            counts[label] += 1
            slots[label] += n or 0
            if label in ("single_window", "overlapping_windows"):
                offset_bytes += n * width
    return counts, slots, offset_bytes


def summarize(case, path, record, roots, widths, build, window, slack):
    if Path(str(path) + "-wal").exists() and Path(str(path) + "-wal").stat().st_size:
        raise ValueError(f"{case}: expected checkpointed database")
    actual = sha(path)
    if actual != build["upgraded_sha256"]:
        raise ValueError(f"{case}: database differs from archived upgraded file")
    per_root = {}
    totals, total_slots = Counter(), Counter()
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        head, = db.execute("SELECT max(epoch) FROM clock").fetchone()
        for aid in roots:
            counts, slots, offsets = count_root(db, aid, widths, window, slack, head)
            archived = record["logical_counters"][str(aid)]["P1_directory"]
            checks = {"pinned_epoch": head, "block_visits": sum(counts.values()),
                      "nav_certified_blocks": counts["gap"] + counts["single_window"] + counts["overlapping_windows"],
                      "directory_id_bytes": offsets, "native_kernel": 1}
            for key, value in checks.items():
                if archived[key] != value:
                    raise ValueError(f"{case}/{aid}/{key}: reconstructed {value}, archived {archived[key]}")
            totals.update(counts)
            total_slots.update(slots)
            per_root[str(aid)] = {"blocks": dict(counts), "slots": dict(slots)}
    return {"database_sha256": actual, "sample_size": len(roots), "visits": sum(totals.values()),
            "roots_with_overlap_certificate": sum(r["blocks"]["overlapping_windows"] > 0 for r in per_root.values()),
            "blocks": dict(totals), "slots": dict(total_slots), "by_alert": per_root}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=Path("results"))
    parser.add_argument("--store", action="append", required=True, metavar="CASE=SQLITE")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    check_classifier()
    reports = [args.results / "r5_cptc.json", args.results / "r5_stores.json"]
    live, multi = (json.loads(p.read_bytes()) for p in reports)
    cases = {}
    for spec in args.store:
        name, path = spec.split("=", 1)
        if name in cases:
            parser.error(f"Duplicate store {name}")
        if name == "cptc":
            record = live
            m = live["manifest"]
            roots, widths, build = m["draw_order"], m["widths_us"], live["store_build"]
            window, slack = m["window_us"], m["slack_us"]
        else:
            record = multi["cases"][name]
            roots, widths, build = record["roots"], record["widths_us"], record["build"]
            # These are the literal P1 parameters of r5_measure.native_query.
            window, slack = 30_000_000, 1_000_000
        cases[name] = summarize(name, Path(path), record, roots, widths, build, window, slack)
        print(name, cases[name]["blocks"], flush=True)
    data = {"projection": "possible P1", "unit": "one (alert, candidate block) visit",
            "driver_sha256": sha(Path(__file__)), "inputs": {p.name: sha(p) for p in reports}, "cases": cases}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, separators=(",", ":"))
        stream.write("\n")


if __name__ == "__main__":
    main()
