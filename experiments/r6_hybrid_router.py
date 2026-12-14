"""Four-source-family leave-one-family-out evaluation of candidate-slot routing.

The estimator sums dir_n over unique candidate blocks from the covering blocks_directory
index. It reads no packet navigation, exact-time, or payload records. Its result is an
upper bound on matching packets because a candidate block can contain false positives.
"""
from contextlib import ExitStack, closing
import argparse
import json
import os
from pathlib import Path
import platform
import sqlite3
from statistics import mean, median
import sys
import time

from cptc_transfer import hash_file
from matched_plans import CASES, SourceOracle, cpu_model_info, readonly, receipt
from physical_scale import thread_masks, topology
from r5_measure import compare, ensure_copy, save, schedule
from r5_stores import CASES_ORDER, SQL, constrain_background, sql_open_warm, sql_paths

ROOT = Path(__file__).resolve().parents[1]
REPS = 9
PROBE_CACHE_KIB = 8_192
DIRECTORY_CACHE_KIB = 57_344
POLICY_THRESHOLDS = (0, 64, 128, 256, 512, 1_024, 2_048, 4_096,
                     8_192, 16_384, 32_768, 65_536)
FIT_PLANS = ("candidate_probe", "P3_directory", "P3_run_sweep", *SQL)
SOURCE_GROUPS = {
    "ait_fox_family": ("ait_fox", "ait_fox_full"),
    "ait_rm_family": ("ait_rm", "ait_rm_full"),
    "mta": ("mta",),
    "caml": ("caml",),
}


def engine_helpers():
    if str(ROOT / "engine") not in sys.path:
        sys.path.insert(0, str(ROOT / "engine"))
    from pcap_witness import merged_ranges
    from unified_witness_store import SQLITE_MIN, SUB_SLOT, UnifiedWitnessStore, _packet_window, _sql_tick
    return merged_ranges, SQLITE_MIN, SUB_SLOT, UnifiedWitnessStore, _packet_window, _sql_tick


def deny_payload(action, table, column, database, trigger):
    if action == sqlite3.SQLITE_READ:
        if table in {"textbody", "blockbody", "blockchunk", "exact"}:
            return sqlite3.SQLITE_DENY
        if table == "blocks" and column in {"nav", "dir_ids"}:            return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class CandidateBlockProbe:
    def __init__(self, path, cache_kib=PROBE_CACHE_KIB):
        self.path = Path(path).resolve()
        self.db = readonly(self.path)
        self.db.execute(f"PRAGMA cache_size=-{cache_kib}")
        self.db.execute("PRAGMA mmap_size=0")
        self.db.execute("PRAGMA temp_store=MEMORY")
        names = {row[0] for row in self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        if "blocks_directory" not in names:
            self.db.close()
            raise ValueError(f"{self.path.name} has no blocks_directory index")
        rows = self.db.execute(
            "EXPLAIN QUERY PLAN SELECT g,lo,hi,dir_n FROM blocks INDEXED BY blocks_directory "
            "WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?",
            ("h", "p", 0, 0, 1, 0, 0)).fetchall()
        self.explain = [row[-1] for row in rows]
        if not any("COVERING INDEX BLOCKS_DIRECTORY" in item.upper() for item in self.explain):
            self.db.close()
            raise RuntimeError(f"Candidate count is not index-covered: {self.explain}")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def close(self):
        self.db.close()

    def ranges(self, aid, widths, window=30_000_000, slack=1_000_000):
        merged_ranges, _, _, _, packet_window, sql_tick = engine_helpers()
        root = self.db.execute(
            "SELECT t,h,p,epoch,(SELECT max(epoch) FROM clock) FROM alarm WHERE id=?",
            (aid,)).fetchone()
        if root is None:
            raise KeyError(aid)
        at, host, alert_peer, root_epoch, head_epoch = root
        epoch = head_epoch
        if root_epoch > epoch:
            raise KeyError(aid)
        low = sql_tick(at - window - max(widths.values(), default=0))
        high = sql_tick(at + slack)
        if not host:
            logs = []
        elif alert_peer is not None:
            logs = self.db.execute(
                "SELECT l.id,l.t,l.p,l.port,s.name FROM log l JOIN sources s ON s.id=l.s "
                "WHERE l.h=? AND l.t BETWEEN ? AND ? AND l.p=? AND l.epoch<=?",
                (host, low, high, alert_peer, epoch)).fetchall()
        else:
            logs = self.db.execute(
                "SELECT l.id,l.t,l.p,l.port,s.name FROM log l JOIN sources s ON s.id=l.s "
                "WHERE l.h=? AND l.t BETWEEN ? AND ? AND l.epoch<=?",
                (host, low, high, epoch)).fetchall()
        by_peer = {}
        for lid, tick, peer, port, source in logs:
            width = widths.get(source)
            if width is None:
                continue
            entry = packet_window(tick, lid, width, at, "possible", window, slack)
            if entry is not None and peer not in (None, ""):
                by_peer.setdefault(peer, []).append(entry)
        return host, epoch, {peer: merged_ranges(entries) for peer, entries in by_peer.items()}

    def estimate(self, aid, widths, window=30_000_000, slack=1_000_000):
        _, sqlite_min, _, _, _, _ = engine_helpers()
        self.db.set_authorizer(deny_payload)
        try:
            host, epoch, ranges = self.ranges(aid, widths, window, slack)
            selected = {}
            for peer, intervals in ranges.items():
                spans = [row[0] for row in self.db.execute(
                    "SELECT span FROM spans WHERE h=? AND p=? AND min_epoch<=?",
                    (host, peer, epoch))]
                for low, high in intervals:
                    for span in spans:
                        rows = self.db.execute(
                            "SELECT g,dir_n FROM blocks INDEXED BY blocks_directory "
                            "WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? "
                            "AND hi>=? AND epoch<=?",
                            (host, peer, span, max(sqlite_min, low-span),
                             high, low, epoch))
                        for group_id, dir_n in rows:
                            if dir_n is None:
                                raise ValueError(f"Missing dir_n for candidate block {group_id}")
                            selected.setdefault(group_id, int(dir_n))
            return {"candidate_slots": sum(selected.values()), "candidate_blocks": len(selected)}
        finally:
            self.db.set_authorizer(None)


def independent_candidate_scan(probe, aid, widths):
    _, sqlite_min, sub_slot, _, _, _ = engine_helpers()
    host, epoch, ranges = probe.ranges(aid, widths)
    blocks = probe.db.execute(
        "SELECT g,h,p,span,lo,hi,epoch,dir_n,nav FROM blocks").fetchall()
    selected = {}
    for peer, intervals in ranges.items():
        for gid, block_host, block_peer, span, lo, hi, block_epoch, count, nav in blocks:
            if block_host != host or block_peer != peer or block_epoch > epoch:
                continue
            if any(max(sqlite_min, low-span) <= lo <= high and hi >= low
                   for low, high in intervals):
                selected[gid] = count, nav
    packet_ids, slot_count = set(), 0
    for count, nav in selected.values():
        slots = list(sub_slot.iter_unpack(nav))
        if count != len(slots):            raise AssertionError("dir_n differs from independently decoded slot count")
        slot_count += len(slots)
        packet_ids.update(slot[0] for slot in slots)
    return slot_count, len(selected), packet_ids


def truth_for_case(case, record, revision):
    source = revision / CASES[case][0]
    if hash_file(source) != record["source_sha256"]:
        raise ValueError(f"Source hash changed for {case}")
    with closing(readonly(source)) as raw:
        oracle = SourceOracle(raw)
        result = {str(aid): receipt(
            oracle.query(aid, CASES[case][1], 1_000_000), "P3")
            for aid in record["roots"]}
    archived = record["receipts"].get("P3", record["receipts"])
    if result != archived:
        raise ValueError(f"R5 P3 source receipts changed for {case}")
    return result


def measure_case(case, record, args, store_type, cpus, policy=None, check_only=False):
    roots, widths = list(record["roots"]), record["widths_us"]
    receipts = truth_for_case(case, record, args.revision)
    native_path = args.copy_dir / (case + ".sqlite")
    if not check_only:
        ensure_copy(args.stores / (case + "_sub16_cov.sqlite"), native_path,
                    args.engine_dir, store_type)
    if not native_path.is_file():
        raise FileNotFoundError(native_path)
    with CandidateBlockProbe(native_path) as probe:
        estimates = {str(aid): probe.estimate(aid, widths) for aid in roots}
        explain = list(probe.explain)
    for aid in roots:
        if estimates[str(aid)]["candidate_slots"] < receipts[str(aid)]["packets"]:
            raise ValueError(f"Candidate bound excludes a true P3 packet: {case}/{aid}")
    if check_only:
        return {"estimates": estimates, "receipts": receipts, "candidate_index_explain": explain}

    plans = list(FIT_PLANS) + (["hybrid"] if policy else [])
    seed = ("R6-hybrid-fit-v1/" if policy is None else "R6-hybrid-test-v1/") + case
    order = schedule(roots, plans, REPS, seed)
    times = {str(aid): {plan: [] for plan in plans} for aid in roots}
    routes = {str(aid): [] for aid in roots}
    seen_estimates = {str(aid): [] for aid in roots}

    with ExitStack() as stack:
        native = stack.enter_context(closing(store_type.open(
            native_path, readonly=True, cache_kib=DIRECTORY_CACHE_KIB, use_native=True)))
        if not native.native_enabled:
            raise RuntimeError("The native C11 kernel is required")
        from r5_measure import native_query
        execute = {
            "P3_directory": lambda aid: (native_query(native, "P3", "directory", widths, aid)[0], None),
            "P3_run_sweep": lambda aid: (native_query(native, "P3", "run_sweep", widths, aid)[0], None),
        }
        paths = sql_paths(args.stores, case, args.copy_dir)
        sql_execute, _, sql_settings, sql_explain = sql_open_warm(
            stack, paths, CASES[case][1], cpus, roots[0])
        execute.update(sql_execute)
        if set(SQL) != set(sql_execute):
            raise ValueError(f"Unexpected DuckDB baseline plans for {case}")
        thread_masks(cpus, constrain=True)
        constrain_background(cpus)
        with CandidateBlockProbe(native_path) as probe:
            for rep, rows in enumerate(order):
                for aid, plan_order in rows:
                    key = str(aid)
                    for plan in plan_order:
                        started = time.perf_counter_ns()
                        if plan == "candidate_probe":
                            estimate = probe.estimate(aid, widths)
                            if estimate != estimates[key]:
                                raise ValueError(f"Estimate changed for {case}/{aid}")
                            seen_estimates[key].append(estimate)
                            answer = None
                        elif plan == "hybrid":
                            estimate = probe.estimate(aid, widths)
                            if estimate != estimates[key]:
                                raise ValueError(f"Estimate changed for {case}/{aid}")
                            target = ("P3_directory" if
                                      estimate["candidate_slots"] >= policy["threshold"]
                                      else policy["fallback_sql"])
                            routes[key].append(target)
                            seen_estimates[key].append(estimate)
                            answer, _ = execute[target](aid)
                        else:
                            answer, _ = execute[plan](aid)
                        elapsed = time.perf_counter_ns() - started
                        if rep:
                            times[key][plan].append(elapsed)
                        if answer is not None and receipt(answer, "P3") != receipts[key]:
                            raise ValueError(f"P3 receipt mismatch: {case}/{aid}/{plan}/{rep}")
                print(f"{case}: round {rep}/{REPS}", flush=True)

    result = {"roots": roots, "receipts": receipts, "estimates": estimates,
              "candidate_index_explain": explain, "times_ns": times,
              "sql_settings": sql_settings, "sql_explain": sql_explain, "order": order}
    if policy:
        route_map = {}
        for aid in roots:
            key = str(aid)
            if len(routes[key]) != REPS + 1 or len(set(routes[key])) != 1:
                raise ValueError(f"Unstable routing decision: {case}/{aid}")
            if len(set(tuple(sorted(row.items())) for row in seen_estimates[key])) != 1:
                raise ValueError(f"Unstable candidate estimate: {case}/{aid}")
            route_map[key] = {"target": routes[key][0], **estimates[key]}
        result["routes"] = route_map
    return result


def fit_policy(training, train_groups):
    train_cases = [case for cases in train_groups.values() for case in cases]
    max_count = max(
        (value["candidate_slots"] for case in train_cases
         for value in training[case]["estimates"].values()), default=0)
    thresholds = sorted(set(POLICY_THRESHOLDS) | {max_count + 1})
    scores = []
    for threshold in thresholds:
        for fallback in SQL:
            group_costs = {}
            for group_name, cases in train_groups.items():
                case_costs = []
                for case in cases:
                    data, roots = training[case], training[case]["roots"]
                    nrounds = len(data["times_ns"][str(roots[0])]["candidate_probe"])
                    round_costs = []
                    for rep in range(nrounds):
                        total = 0
                        for aid in roots:
                            key = str(aid)
                            target = ("P3_directory" if
                                      data["estimates"][key]["candidate_slots"] >= threshold
                                      else fallback)
                            total += (data["times_ns"][key]["candidate_probe"][rep]
                                      + data["times_ns"][key][target][rep])
                        round_costs.append(total / len(roots))
                    case_costs.append(median(round_costs))
                group_costs[group_name] = mean(case_costs)
            scores.append({"threshold": threshold, "fallback_sql": fallback,
                           "macro_ns_per_source_group": mean(group_costs.values()),
                           "source_group_ns_per_root": group_costs})
    best = min(scores, key=lambda row: (row["macro_ns_per_source_group"],
                                        -row["threshold"], row["fallback_sql"]))
    return {"threshold": best["threshold"], "fallback_sql": best["fallback_sql"],
            "training_macro_ns_per_source_group": best["macro_ns_per_source_group"],
            "training_source_group_ns_per_root": best["source_group_ns_per_root"], "scores": scores}

def bootstrap_ci(times, roots, competitors, target, seed):
    import random
    rng = random.Random(seed)
    x, y = [], []
    for aid in roots:
        per_round_x = [min(times[str(aid)][name][rep] for name in competitors)
                       for rep in range(REPS)]
        per_round_y = times[str(aid)][target]
        x.append(sum(per_round_x) / REPS)
        y.append(sum(per_round_y) / REPS)
    observed = sum(x) / sum(y)
    values = []
    for _ in range(10_000):
        picks = [rng.randrange(len(roots)) for _ in roots]
        denom = sum(y[i] for i in picks)
        values.append(sum(x[i] for i in picks) / denom)
    values.sort()
    return {"ratio_of_root_means": observed,
            "root_bootstrap_95": [values[249], values[9_749]],
            "roots": len(roots), "resamples": 10_000,
            "scope": "query roots within this heldout store"}


def summarize_fold(case, test, policy):
    times, roots = test["times_ns"], test["roots"]
    comparisons = {
        "all_four_duckdb": compare(times, roots, SQL, "hybrid"),
        "fixed_fallback_sql": compare(times, roots, [policy["fallback_sql"]], "hybrid"),
        "directory": compare(times, roots, ["P3_directory"], "hybrid"),
        "same_file_sweep": compare(times, roots, ["P3_run_sweep"], "hybrid"),
    }
    comparisons["all_four_duckdb"]["root_bootstrap"] = bootstrap_ci(
        times, roots, SQL, "hybrid", "R6-bootstrap/" + case)
    directory_n = sum(row["target"] == "P3_directory" for row in test["routes"].values())
    positive_n = sum(row["packets"] > 0 for row in test["receipts"].values())
    return {"heldout_case": case, "n_roots": len(roots), "n_actual_positive": positive_n,
            "n_routed_directory": directory_n, "directory_route_fraction": directory_n / len(roots),
            "candidate_slots_median": median(
                row["candidate_slots"] for row in test["estimates"].values()),
            "actual_packets_median": median(row["packets"] for row in test["receipts"].values()),
            "comparisons": comparisons}


def check_report(args, report, baseline):
    if report.get("cases_order") != list(CASES_ORDER):
        raise ValueError("Report does not cover all six store configurations")
    if report.get("source_groups") != {name: list(cases) for name, cases in SOURCE_GROUPS.items()}:
        raise ValueError("Underlying-source grouping changed")
    if report.get("driver_sha256") != hash_file(Path(__file__)):
        raise ValueError("Driver hash changed")
    if report.get("baseline_sha256") != hash_file(args.r5_results):
        raise ValueError("R5 baseline changed")
    if set(report.get("folds", {})) != set(SOURCE_GROUPS):
        raise ValueError("Missing held-out source-family fold")
    for heldout_group, heldout_cases in SOURCE_GROUPS.items():
        train_groups = {name: cases for name, cases in SOURCE_GROUPS.items()
                        if name != heldout_group}
        training = [case for cases in train_groups.values() for case in cases]
        policy = fit_policy(report["fit_measurements"], train_groups)
        fold = report["folds"][heldout_group]
        if (policy["threshold"], policy["fallback_sql"]) != (
                fold["policy"]["threshold"], fold["policy"]["fallback_sql"]):
            raise ValueError(f"Policy mismatch in {heldout_group}")
        if fold["train_cases"] != training or fold["heldout_cases"] != list(heldout_cases):
            raise ValueError(f"Source-family leakage in {heldout_group}")
        if set(fold["tests"]) != set(heldout_cases):
            raise ValueError(f"Missing held-out store configuration in {heldout_group}")
        for case in heldout_cases:
            test = fold["tests"][case]
            if test["roots"] != baseline["cases"][case]["roots"]:
                raise ValueError(f"Root sample changed in {case}")
            for aid in test["roots"]:
                key = str(aid)
                count = test["estimates"][key]["candidate_slots"]
                if count < test["receipts"][key]["packets"]:
                    raise ValueError(f"Estimate excludes true output: {case}/{aid}")
                expected = ("P3_directory" if count >= fold["policy"]["threshold"]
                            else fold["policy"]["fallback_sql"])
                if test["routes"][key]["target"] != expected:
                    raise ValueError(f"Routing used outcome labels: {case}/{aid}")
            expected_summary = summarize_fold(case, test, fold["policy"])
            if expected_summary != fold["summaries"][case]:
                raise ValueError(f"Summary mismatch for {case}")
    print("Verified four source-family folds, six held-out store configurations, policies, receipts and summaries.")

def run(args):
    baseline = json.loads(args.r5_results.read_bytes())
    if baseline.get("matched_sha256") != hash_file(args.matched):
        raise ValueError("Matched-workload manifest differs from R5")
    if set(baseline["cases"]) != set(CASES_ORDER):
        raise ValueError("R5 results must contain all six stores")
    cpus, cpu_data = topology(args.cpus)
    sys.path.insert(0, str(args.engine_dir.resolve()))
    from unified_witness_store import UnifiedWitnessStore
    thread_masks(cpus, constrain=True)
    os.sched_setaffinity(0, cpus[:1])
    if args.check:
        report = json.loads(args.out.read_bytes())
        check_report(args, report, baseline)
        for case in CASES_ORDER:
            checked = measure_case(case, baseline["cases"][case], args,
                                   UnifiedWitnessStore, cpus, check_only=True)
            observed = report["fit_measurements"][case]
            if (checked["estimates"] != observed["estimates"]
                    or checked["receipts"] != observed["receipts"]):
                raise ValueError(f"Input evidence changed for {case}")
            for group in SOURCE_GROUPS:
                if case in SOURCE_GROUPS[group]:
                    test = report["folds"][group]["tests"][case]
                    if (checked["estimates"] != test["estimates"]
                            or checked["receipts"] != test["receipts"]):
                        raise ValueError(f"Held-out evidence changed for {case}")
                    break
        return

    progress_path = args.out.resolve().parent.parent / "run" / "r6_hybrid_router_progress.json"
    fit_data = {}
    if progress_path.is_file():
        previous = json.loads(progress_path.read_bytes())
        if (previous.get("baseline_sha256") == hash_file(args.r5_results)
                and set(previous.get("fit_measurements", {})) == set(CASES_ORDER)):
            print("Checking completed fit measurements before resume", flush=True)
            for case in CASES_ORDER:
                checked = measure_case(case, baseline["cases"][case], args,
                                       UnifiedWitnessStore, cpus, check_only=True)
                prior = previous["fit_measurements"][case]
                if (checked["estimates"] != prior["estimates"]
                        or checked["receipts"] != prior["receipts"]):
                    raise ValueError(f"Cannot resume changed fit measurements for {case}")
            fit_data = previous["fit_measurements"]
            print("Resuming with six verified fit datasets", flush=True)
    for case in CASES_ORDER:
        if case in fit_data:
            continue
        print("training data", case, flush=True)
        fit_data[case] = measure_case(case, baseline["cases"][case], args,
                                      UnifiedWitnessStore, cpus)
        save(progress_path, {
            "format": "r6-hybrid-family-progress-v2",
            "baseline_sha256": hash_file(args.r5_results),
            "completed_fit_cases": [name for name in CASES_ORDER if name in fit_data],
            "fit_measurements": fit_data,
        })
    report = {
        "format": "r6-hybrid-lo-family-v2", "cases_order": list(CASES_ORDER),
        "source_groups": {name: list(cases) for name, cases in SOURCE_GROUPS.items()},
        "baseline_sha256": hash_file(args.r5_results), "matched_sha256": hash_file(args.matched),
        "driver_sha256": hash_file(Path(__file__)), "host": cpu_model_info(),
        "cpu_topology": cpu_data, "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "engine_sha256": {name: hash_file(args.engine_dir / name)
                          for name in ("unified_witness_store.py", "_witness_accel.c", "_witness_accel.so")},
        "protocol": {
            "fold": "Fit one threshold and one DuckDB P3 fallback on the other three underlying source families. AIT window/full configurations are held out together.",
            "estimator": "Sum dir_n once for each candidate block using the covering blocks_directory index.",
            "probe_reads": "alarm, log, spans and index fields only. SQLite authorizer denies nav, exact and payload reads.",
            "estimate": "Upper bound on matching packets. Per-record port and timestamp false positives remain.",
            "latency": "Heldout hybrid time includes the candidate probe and selected query.",
            "warmups": 1, "timed_rounds": REPS, "probe_cache_kib": PROBE_CACHE_KIB,
            "directory_cache_kib": DIRECTORY_CACHE_KIB, "thresholds": list(POLICY_THRESHOLDS),
            "sql_plans": list(SQL),
        },
        "inputs": {"baseline": str(args.r5_results.resolve()), "stores": {
            case: {"source_sha256": baseline["cases"][case]["source_sha256"],
                   "native_sha256": hash_file(args.copy_dir / (case + ".sqlite")),
                   "separate_duckdb_sha256": hash_file(args.stores / (case + "_slm.duckdb")),
                   "inline_duckdb_sha256": hash_file(args.stores / (case + "_inline.duckdb"))}
            for case in CASES_ORDER}},
        "fit_measurements": fit_data, "folds": {},
    }
    for heldout_group, heldout_cases in SOURCE_GROUPS.items():
        train_groups = {name: cases for name, cases in SOURCE_GROUPS.items()
                        if name != heldout_group}
        training = [case for cases in train_groups.values() for case in cases]
        policy = fit_policy(fit_data, train_groups)
        print("held-out source family", heldout_group, policy["threshold"],
              policy["fallback_sql"], flush=True)
        tests, summaries = {}, {}
        for case in heldout_cases:
            test = measure_case(case, baseline["cases"][case], args,
                                UnifiedWitnessStore, cpus, policy=policy)
            tests[case] = test
            summaries[case] = summarize_fold(case, test, policy)
        report["folds"][heldout_group] = {
            "heldout_cases": list(heldout_cases), "train_cases": training,
            "train_groups": {name: list(cases) for name, cases in train_groups.items()},
            "policy": policy, "tests": tests, "summaries": summaries}
        save(args.out, report)
    check_report(args, json.loads(args.out.read_bytes()), baseline)

def self_test():
    from tempfile import TemporaryDirectory
    from replay_small import ROOTS as FIXTURE_ROOTS, create_input
    from cptc_transfer import Corpus
    _, _, _, UnifiedWitnessStore, _, _ = engine_helpers()
    widths = {"apache_error": 0, "linux_secure": 999_999}
    with TemporaryDirectory() as folder:
        root = Path(folder)
        source, native_path = root / "source.sqlite", root / "native.sqlite"
        create_input(source)
        with closing(readonly(source)) as raw:
            corpus = Corpus(raw)
            store = UnifiedWitnessStore.create(native_path)
            rows = raw.execute(
                "SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
            store.append("fixture", rows)
            store.build_directory_summaries()
            store.checkpoint_truncate()
            store.close()
            with CandidateBlockProbe(native_path) as probe:
                for aid in FIXTURE_ROOTS:
                    estimate = probe.estimate(aid, widths)
                    scan_slots, scan_blocks, packet_ids = independent_candidate_scan(probe, aid, widths)
                    answer = corpus.answer(aid)
                    output_ids = {row[0] for row in answer[1]}
                    if (estimate["candidate_slots"], estimate["candidate_blocks"]) != (scan_slots, scan_blocks):
                        raise AssertionError(f"Candidate count mismatch for alert {aid}")
                    if not output_ids.issubset(packet_ids):
                        raise AssertionError(f"Candidate blocks omit a true packet for alert {aid}")
                    if estimate["candidate_slots"] < len(output_ids):
                        raise AssertionError(f"Candidate bound too small for alert {aid}")
    print("Verified dir_n candidate counts against full block enumeration and source P3 receipts.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("revision", "stores", "matched", "engine-dir", "copy-dir", "r5-results", "out"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--cpus", help="Four physical cores, matching R5 DuckDB controls")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    required = ("revision", "stores", "matched", "engine_dir", "copy_dir", "r5_results", "out")
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("Missing required arguments: " + ", ".join("--" + name.replace("_", "-") for name in missing))
    run(args)


if __name__ == "__main__":
    main()






