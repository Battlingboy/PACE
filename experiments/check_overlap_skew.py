"""Compare the public C4 operator with full log/packet enumeration across overlapping epochs."""
import argparse
import hashlib
import importlib.util
import json
import random
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))


def load_engine(path):
    spec = importlib.util.spec_from_file_location("overlap_engine", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def row(key, role, time, port):
    return (key, role, "sensor", time, "peer", "host", port, b"x")


def oracle(rows, budget, precision, domain, window, slack):
    alert = rows[0][3]
    intervals, triples = [], []
    for lid, role, _, stamp, *_ in rows:
        if role != "log":
            continue
        port = next(r[6] for r in rows if r[0] == lid)
        for nid, kind, _, tick, _, _, packet_port, _ in rows:
            if kind != "net" or (port is not None and port != packet_port):
                continue
            lower, upper = max(alert - window, tick - slack), min(alert + slack, tick + window)
            if lower > upper:
                continue
            opened = domain == "continuous" and precision > 0
            lo, hi = lower - stamp - precision - int(opened), upper - stamp
            intervals.append((lo, opened, hi))
            if (lo < -budget or (lo == -budget and not opened)) and hi >= budget:
                triples.append((nid, lid))

    def budget_at_zero(ranges):
        candidates = [
            (min(-lo, hi), not (opened and -lo <= hi))
            for lo, opened, hi in ranges if (lo < 0 or (lo == 0 and not opened)) and hi >= 0
        ]
        return max(candidates, default=(None, False))

    merged = []
    for lo, opened, hi in sorted(intervals):
        if merged and lo <= merged[-1][2]:  # previous right endpoint is closed
            merged[-1][2] = max(hi, merged[-1][2])
        else:
            merged.append([lo, opened, hi])
    weak_max, weak_attained = budget_at_zero(merged)
    strong_max, strong_attained = budget_at_zero(intervals)
    return dict(weak_survives=weak_max is not None and (budget < weak_max or (budget == weak_max and weak_attained)),
                strong_survives=bool(triples), strong_triples=sorted(triples),
                max_strong_budget_us=strong_max, max_strong_attained=strong_attained,
                max_weak_budget_us=weak_max, max_weak_attained=weak_attained)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, default=ROOT / "engine/unified_witness_store.py")
    args = parser.parse_args()
    engine = load_engine(args.engine)
    primary = [row(1, "alert", 100, None), row(2, "log", 105, 80),
               row(10, "net", 90, 80), row(11, "net", 100, 443)]
    overlap = [row(12, "net", 97, 80), row(13, "net", 98, 80)]
    # Mirror the construction so that the missed extreme is a right successor.
    mirror = [[row(r[0], r[1], 201 - r[3] if r[1] == "net" else 200 - r[3], r[6])
               for r in epoch] for epoch in (primary, overlap)]
    fixtures = [[primary, overlap], mirror]
    rng = random.Random(20261208)
    for _ in range(12):
        base = [row(1, "alert", 100, None)]
        base.extend(row(i, "log", rng.randint(87, 113), rng.choice((80, 443, None))) for i in range(2, 6))
        batches = [base, [], []]
        for i in range(10, 34):
            batches[i % 3].append(row(i, "net", rng.randint(80, 120), rng.choice((80, 443, None))))
        fixtures.append(batches)

    checks = 0
    with TemporaryDirectory() as folder:
        for i, batches in enumerate(fixtures):
            path = Path(folder) / f"case-{i}.sqlite"
            writer = engine.UnifiedWitnessStore.create(path, sub_group=2, use_blockchunk=True)
            for e, batch in enumerate(batches, start=1):
                writer.append(str(e), batch)
            writer.close()
            db = engine.UnifiedWitnessStore.open(path)
            try:
                for epoch in range(1, len(batches) + 1):
                    rows = sum(batches[:epoch], [])
                    for domain, precision in (("closed", 0), ("closed", 3), ("continuous", 3)):
                        for budget in (0, 0.5, 2, 3, 5):
                            actual = db.query_c4_skew(1, as_of_epoch=epoch, skew_budget_us=budget,
                                uncertainty_us={"sensor": precision}, domain=domain, window=10, response_slack_us=10)
                            expected = oracle(rows, budget, precision, domain, 10, 10)
                            if expected != {k: actual[k] for k in expected}:
                                raise AssertionError((i, epoch, domain, precision, budget, expected,
                                                      {k: actual[k] for k in expected}))
                            checks += 1
            finally:
                db.close()
    print(json.dumps({"fixtures": len(fixtures), "full_enumeration_comparisons": checks,
                      "engine_sha256": hashlib.sha256(args.engine.read_bytes()).hexdigest(),
                      "status": "pass"}, indent=2))


if __name__ == "__main__":
    main()
