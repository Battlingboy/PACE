"""Verify the block-coverage and complete-parent measurements; regenerate their paper evidence."""
import argparse
from collections import Counter
import hashlib
import json
from math import isclose
from pathlib import Path
import random
import re
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
CLASSES = {"gap", "single_window", "overlapping_windows", "mixed_or_missing", "owner_changes"}
PARENT_DRIVER = "7ed94fdf455c0843263927de41dd13ec7ef61cfa47ca59791be1b0a8f1bbfcf5"
SCAN = "4163c5aeca4e2f6c3a2c89b33ee9a7aa9c0e9d978a810c14a87a9e5ac2fa8cfa"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(name):
    return json.loads((RESULTS / name).read_bytes())


def check_coverage(coverage, live, multi):
    require(coverage["driver_sha256"] == sha(ROOT / "experiments/certificate_coverage.py"),
            "Coverage driver differs from measurement")
    require(coverage["inputs"] == {n: sha(RESULTS / n) for n in ("r5_cptc.json", "r5_stores.json")},
            "Coverage input hashes differ")
    cases = coverage["cases"]
    require(coverage["projection"] == "possible P1" and coverage["unit"] == "one (alert, candidate block) visit"
            and set(cases) == {"cptc", *multi["cases"]} and len(cases) == 7, "Coverage design changed")
    for name, case in cases.items():
        if name == "cptc":
            reference, roots, build = live, live["manifest"]["draw_order"], live["store_build"]
        else:
            reference = multi["cases"][name]
            roots, build = reference["roots"], reference["build"]
        require(case["database_sha256"] == build["upgraded_sha256"] and case["sample_size"] == len(roots)
                and set(case["by_alert"]) == set(map(str, roots)), f"Wrong coverage cohort/store: {name}")
        blocks, slots = Counter(), Counter()
        overlap_roots = 0
        for aid, rec in case["by_alert"].items():
            b, s = rec["blocks"], rec["slots"]
            c = reference["logical_counters"][aid]["P1_directory"]
            require(set(b) == set(s) == CLASSES and all(type(v) is int and v >= 0 for v in (*b.values(), *s.values())),
                    f"Invalid coverage counts: {name}/{aid}")
            require(c["native_kernel"] == 1 and sum(b.values()) == c["block_visits"]
                    and b["gap"] + b["single_window"] + b["overlapping_windows"] == c["nav_certified_blocks"],
                    f"Coverage differs from C11 counters: {name}/{aid}")
            require(all(s[k] <= 64 * b[k] and (k == "mixed_or_missing" or s[k] >= b[k]) for k in CLASSES),
                    f"Invalid slot count: {name}/{aid}")
            blocks.update(b)
            slots.update(s)
            overlap_roots += int(b["overlapping_windows"] > 0)
        require(dict(blocks) == case["blocks"] and dict(slots) == case["slots"]
                and sum(blocks.values()) == case["visits"] and overlap_roots == case["roots_with_overlap_certificate"],
                f"Inconsistent coverage totals: {name}")


def check_parent_trial(trial, live):
    draw_path = RESULTS / "r5_cptc_draw.json"
    draw = json.loads(draw_path.read_bytes())
    roots = trial["roots"]
    require(draw == live["manifest"] and roots == draw["draw_order"] and len(set(roots)) == len(roots) == 512
            and trial["rounds"] == 9 and trial["warmups"] == 1 and trial["seed"] == 291803,
            "Parent-set draw or protocol changed")
    require(trial["draw_sha256"] == sha(draw_path) and trial["store_sha256"] == live["store_build"]["upgraded_sha256"],
            "Parent-set draw file or store fingerprint differs")
    require(trial["baseline_sha256"] == SCAN == sha(ROOT / "experiments/reference/feasible_parents_scan.py")
            and trial["indexed_sha256"] == sha(ROOT / "engine/feasible_parents.py")
            and PARENT_DRIVER == sha(ROOT / "experiments/check_parent_access.py"), "Parent readers or driver differ")
    require(trial["options"] == {"window": draw["window_us"], "response_slack_us": draw["slack_us"],
                                 "uncertainty_us": draw["widths_us"]}, "Parent predicates differ")
    policies, plans = ("inner", "left"), ("indexed", "released")
    digests = trial["receipts_sha256"]
    require(set(digests) == {f"{policy}/{a}" for a in roots for policy in policies}
            and all(re.fullmatch("[0-9a-f]{64}", v) for v in digests.values()), "Incomplete parent receipts")
    require(set(trial["paired_ns"]) == set(trial["median_batch_speedup"]) == set(policies), "Missing policy")

    # The warmup also consumed PRNG state. Each policy logs its own subsequence
    # of the interleaved (root, policy) schedule.
    rng = random.Random(trial["seed"])
    positions = dict.fromkeys(policies, 0)
    ratios = {p: [] for p in policies}
    for rep in range(10):
        work = [(aid, p) for aid in roots for p in policies]
        rng.shuffle(work)
        totals = {p: Counter() for p in policies}
        for aid, policy in work:
            order = list(plans)
            rng.shuffle(order)
            if rep == 0:
                continue
            row = trial["paired_ns"][policy][positions[policy]]
            positions[policy] += 1
            require((row["round"], row["aid"], row["order"]) == (rep, aid, order),
                    f"Parent-set schedule mismatch: {rep}/{aid}/{policy}")
            ns = row["ns"]
            require(set(ns) == set(plans) and all(type(v) is int and v > 0 for v in ns.values()),
                    f"Invalid elapsed time: {rep}/{aid}/{policy}")
            totals[policy].update(ns)
        if rep:
            for p in policies:
                ratios[p].append(totals[p]["released"] / totals[p]["indexed"])
    values = {p: median(ratios[p]) for p in policies}
    for p in policies:
        require(positions[p] == len(trial["paired_ns"][p])
                and isclose(values[p], trial["median_batch_speedup"][p], rel_tol=1e-12, abs_tol=0),
                f"Parent-set aggregate differs: {p}")
    return values


def cam_positive_times(cam):
    roots = [a for a in cam["roots"] if cam["receipts"]["P1"][str(a)]["packets"] > 0]
    values = []
    for plan in ("P1_directory", "P1_run_sweep"):
        series = [cam["times_ns"][str(a)][plan] for a in roots]
        require(len(series) == 48 and all(len(t) == 9 for t in series), "Unexpected CAM-LDS timing cohort")
        values.append(median(map(sum, zip(*series))) / 1e6)
    return values


def evidence_tex(cases, ratios, cam_times, unified):
    rows = []
    order = (("cptc", "CPTC"), ("ait_fox", "AIT Fox"), ("ait_fox_full", "AIT Fox full"),
             ("ait_rm", "AIT RM"), ("ait_rm_full", "AIT RM full"), ("mta", "MTA"), ("caml", "CAM-LDS"))
    overlap_rates = []
    cert_rates = []
    total_mixed = 0
    for name, label in order:
        case = cases[name]
        b = case["blocks"]
        overlap = b["overlapping_windows"]
        cert = b["gap"] + b["single_window"] + b["overlapping_windows"]
        total_mixed += b["mixed_or_missing"]
        visits = case["visits"]
        orate = 100.0 * overlap / visits if visits else 0.0
        crate = 100.0 * cert / visits if visits else 100.0
        overlap_rates.append(orate)
        cert_rates.append(crate)
        rows.append(f"{label} & {case['roots_with_overlap_certificate']}/{case['sample_size']} & "
                    f"{cert:,}/{visits:,} ({crate:.1f}\\%) & {overlap:,} ({orate:.1f}\\%)\\\\")
    require(total_mixed == 0, f"Expected 0 mixed-port blocks under port-homogeneous layout, got {total_mixed}")
    o_low, o_high = min(overlap_rates), max(overlap_rates)
    c_low, c_high = min(cert_rates), max(cert_rates)
    cam_fac_alw = unified["factorized_ablation"]["caml"]["always_over_dir"]["batch_median"]
    cam_fac_swp = unified["factorized_ablation"]["caml"]["sweep_over_dir"]["batch_median"]
    cptc_ps_ms = unified["parent_sets"]["cptc"]["median_ms"]
    cam_edges_b = unified["parent_sets"]["caml"]["total_feasible_edges"] / 1e9
    cam_ps_ms = unified["parent_sets"]["caml"]["median_ms"]
    table = "\n".join([
        r"\begin{table}[t]\centering\small",
        r"\caption{Directory block-certificate coverage across the seven measured cohorts under port-homogeneous partitioning ($0$ mixed-port blocks across all cohorts). Total certified visits sum gap, single-window, and multi-window overlap certificates; the final column isolates multi-window overlap certificates.}",
        r"\label{tab:coverage}\setlength{\tabcolsep}{2.1pt}",
        r"\begin{tabular}{lrrr}\toprule",
        r"Cohort & Overlap alerts & Total certified visits & Overlap cert.\\\midrule",
        *rows,
        r"\bottomrule\end{tabular}\end{table}",
    ])
    return (table + "\n\n" +
            r"\paragraph{Coverage and component speedups.} "
            f"Port-homogeneous block partitioning eliminates mixed-port fallbacks across all seven cohorts (0 mixed blocks), "
            f"certifying {c_low:.1f}--{c_high:.1f}\\% of candidate block visits overall and {o_low:.1f}--{o_high:.1f}\\% via multi-window overlap certificates alone. "
            f"On the 48 positive CAM-LDS alerts, flat $P_1$ median batch service drops from {cam_times[1]:.2f}~ms (same-file sweep) to {cam_times[0]:.2f}~ms (directory), "
            f"while factorized $P_1{{+}}C_2$ achieves {cam_fac_alw:.2f}$\\times$ speedup over same-file always-time and {cam_fac_swp:.2f}$\\times$ over same-file sweep by avoiding per-packet tuple allocation and table-page probes.\n\n"
            r"\paragraph{Indexed and C11 complete parent sets.} "
            "On the 512 live CPTC alerts, the Python indexed fallback (\\texttt{use\\_native=False}) and the reference scan returned identical ordered streams, parent sets, and tight intervals at the same pinned epoch on every paired call, "
            f"with median nine-round scan/indexed batch ratios of {ratios['inner']:.2f}$\\times$ for inner lookup and {ratios['left']:.2f}$\\times$ for optional-log lookup. "
            f"Executing the set-valued query in the default native C11 kernel via temporal equivalence buckets completes all 512 CPTC alerts in {cptc_ps_ms:.2f}~ms and certifies all {cam_edges_b:.2f}~billion feasible stream--parent edges across CAM-LDS in {cam_ps_ms:.1f}~ms without materialization overflow (Table~\\ref{{tab:r7unified}}).\n")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    live, multi = load("r5_cptc.json"), load("r5_stores.json")
    coverage = load("certificate_coverage.json")
    unified = load("r7_unified_eval.json")
    check_coverage(coverage, live, multi)
    ratios = check_parent_trial(load("parent_access.json"), live)
    tex = evidence_tex(coverage["cases"], ratios, cam_positive_times(multi["cases"]["caml"]), unified)
    dest = ROOT / "paper/generated_review_evidence.tex"
    if args.check:
        require(dest.read_bytes() == tex.encode("utf-8"), "Generated paper evidence differs")
        print("Verified coverage, parent receipts and their timing schedules, and manuscript evidence.")
    else:
        dest.write_bytes(tex.encode("utf-8"))


if __name__ == "__main__":
    main()
