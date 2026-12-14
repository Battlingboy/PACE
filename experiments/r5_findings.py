"""Validate frozen draw, complete paired trials, source receipts and regenerate paper tables."""
import argparse
import hashlib
import json
import math
from pathlib import Path
from statistics import mean, median

import r5_cptc
import r5_stores
from cptc_transfer import stable
from r5_measure import schedule


LABELS = {"ait_fox": "Fox win.", "ait_fox_full": "Fox full", "ait_rm": "RM win.",
          "ait_rm_full": "RM full", "mta": "MTA", "caml": "CAM-LDS"}


def validate_equal(expected, observed, path="statistic"):
    if isinstance(expected, dict):
        if set(expected) != set(observed):
            raise ValueError(f"Different keys at {path}")
        for key in expected:
            validate_equal(expected[key], observed[key], f"{path}/{key}")
    elif isinstance(expected, list):
        if len(expected) != len(observed):
            raise ValueError(f"Different lengths at {path}")
        for i, (a, b) in enumerate(zip(expected, observed)):
            validate_equal(a, b, f"{path}/{i}")
    elif isinstance(expected, float):
        if not math.isclose(expected, observed, rel_tol=1e-10, abs_tol=1e-12):
            raise ValueError(f"Different numerical statistic at {path}: {expected}, {observed}")
    elif expected != observed:
        raise ValueError(f"Different values at {path}: {expected}, {observed}")


def validate_raw(row, roots, plans, seed):
    order = schedule(roots, plans, 9, seed)
    if row["actual_order_warmup_then_measured"] != order:
        raise ValueError("Actual order differs from the published RNG seed")
    keys = {str(i) for i in roots}
    if keys != set(row["times_ns"]) or keys != set(row["logical_counters"]):
        raise ValueError("Missing measured roots or counters")
    for proj in ("P1", "P3"):
        if keys != set(row["receipts"][proj]):
            raise ValueError(f"Missing source receipts for {proj}")
    for i in keys:
        measurement = row["times_ns"][i]
        if set(measurement) != set(plans):
            raise ValueError(f"Missing plans for {i}")
        for p, samples in measurement.items():
            if len(samples) != 9 or any(type(v) is not int or v <= 0 for v in samples):
                raise ValueError(f"Missing or malformed timing for {i}/{p}")
        required_native = {p for p in plans if p.startswith(("P1_", "P3_"))}
        if set(row["logical_counters"][i]) != required_native:
            raise ValueError(f"Native counter set incomplete for {i}")
        rec = row["receipts"]["P3"][i]
        for p in required_native:
            c = row["logical_counters"][i][p]
            if c["native_kernel"] != 1 or any(v < 0 for v in c.values()):
                raise ValueError(f"Invalid native counters {p}/{i}")
            if c["empty_shortcuts"] and (rec["logs"] or rec["packets"]):
                raise ValueError(f"Unexpected nonempty native shortcut {p}/{i}")
        if rec["packets"] != row["receipts"]["P1"][i]["packets"]:
            raise ValueError(f"Different projections returned different packet counts for {i}")


def read(path):
    return json.loads(path.read_bytes())


def cptc(data, frozen):
    manifest = data["manifest"]
    validate_equal(frozen, manifest, "cohort freeze")
    roots = manifest["draw_order"]
    if (len(roots), len(set(roots)), manifest["population_alerts"], manifest["seed"],
            manifest["draw_sha256"]) != (512, 512, 81600, r5_cptc.SEED, stable(roots)):
        raise ValueError("Invalid CPTC sample")
    validate_raw(data, roots, r5_cptc.PLANS, r5_cptc.ORDER_SEED)
    if stable(data["actual_order_warmup_then_measured"]) != manifest["order_sha256"]:
        raise ValueError("CPTC schedule digest differs")
    summary = r5_cptc.summarize(roots, data["receipts"], data, 81600)
    validate_equal(summary, data["statistics"], "CPTC")
    all_roots = summary["sample"]
    free = all_roots["comparisons"]["free_six_sql"]
    ci = free["srs_ratio_95_normal"]
    samples = data["times_ns"]
    mean_wins = sum(mean(min(values) for values in zip(*(samples[str(i)][p] for p in r5_cptc.SQL_PLANS))) >
                    mean(samples[str(i)]["P3_directory"]) for i in roots)
    macro = {"CptcN": len(roots), "CptcPositive": summary["positive"]["n"], "CptcNegative": summary["zero"]["n"],
             "CptcRootWins": free["root_wins"], "CptcRootWinsMean": mean_wins,
             "CptcFreeRatio": f'{free["batch_median"]:.2f}', "CptcPooled": f'{free["pooled_ratio"]:.2f}',
             "CptcLo": f'{ci[0]:.3f}', "CptcHi": f'{ci[1]:.3f}',
             "CptcFixedRatio": f'{all_roots["comparisons"]["fixed_sql"]["batch_median"]:.2f}',
             "CptcEmptyHits": all_roots["counters"]["P3_directory"]["empty_shortcuts"],
             "CptcAddedMiB": f'{data["store_build"]["delta_bytes"]/2**20:.2f}',
             "CptcBuildSeconds": f'{data["store_build"]["build_and_checkpoint_ns"]/1e9:.2f}',
             "CptcPoneGain": f'{all_roots["comparisons"]["P1_run_sweep"]["batch_median"]:.3f}',
             "CptcPthreeGain": f'{all_roots["comparisons"]["P3_run_sweep"]["batch_median"]:.3f}',
             "CptcClusters": data["distinct_clusters"]}
    if ci[0] > 1:
        macro["CptcIntervalReading"] = "The lower endpoint exceeds equal aggregate time on this capture."
    elif ci[1] < 1:
        macro["CptcIntervalReading"] = "The entire interval favors the six-plan SQL comparator on this capture."
    else:
        macro["CptcIntervalReading"] = "The interval includes equal aggregate time on this capture."
    lines = [r"\begin{table}[t]\centering\small",
             r"\caption{CPTC uniform draw. Full-evidence (P3) times are median batch milliseconds over nine paired rounds. SQL receives the fastest of six plans per alert and round. Wins count alerts with median paired SQL/directory time above one.}",
             r"\label{tab:r5cptc}\setlength{\tabcolsep}{3pt}",
             r"\begin{tabular}{lrrrrr}\toprule",
             r"Packets & Alerts & Wins & Dir.\ ms & SQL ms & SQL/dir.\\\midrule"]
    for label, desc in (("zero", "0"), ("packets_1_63", "1--63"), ("packets_ge64", "$64+$"), ("sample", "All")):
        row = summary[label]
        if not row["n"]:
            lines.append(f"{desc} & 0 & -- & -- & -- & --" + r"\\")
            continue
        v = row["comparisons"]["free_six_sql"]
        lines.append(f'{desc} & {row["n"]} & {v["root_wins"]} & {median(v["target_batch_ns"])/1e6:.2f} & '
                     f'{median(v["comparator_batch_ns"])/1e6:.2f} & {v["batch_median"]:.2f}' + r"\\")
    lines.append(r"\bottomrule\end{tabular}\end{table}")
    return macro, lines


def cold_ratio(rows, roots, threads, include_open):
    lookup = {(r["root"], r["round"], r["plan"]): r for r in rows}
    def duration(aid, rep, plan):
        r = lookup[aid, rep, plan]
        return r["query_ns"] + (r["open_prepare_ns"] if include_open else 0)
    ratios = []
    for rep in range(3):
        sql = sum(min(duration(i, rep, p) for p in r5_stores.SQL if p.endswith(str(threads))) for i in roots)
        directory = sum(duration(i, rep, "P3_directory") for i in roots)
        ratios.append(sql / directory)
    return median(ratios)


def stores(data, matched=None):
    if set(data["cases"]) != set(r5_stores.CASES_ORDER):
        raise ValueError("Six completed store results required")
    table = [r"\begin{table}[t]\centering\small",
             r"\caption{Positive-root batch ratios. Warm columns give time relative to the directory plan. Sweep uses the same file. DuckDB receives the faster of two layouts per root and round. Fresh 4C measures first-query service for two fixed positive roots per store when available.}",
             r"\label{tab:r5stores}\setlength{\tabcolsep}{3pt}",
             r"\begin{tabular}{lrrrrr}\toprule",
             r"Store & P1 sweep & P3 sweep & 1C SQL & 4C SQL & Fresh 4C\\\midrule"]
    slowdowns, max_after, max_after_open, cold_open = [], [], [], []
    dir_gains = {p: [] for p in ("P1", "P3")}
    retained = {p: [] for p in ("P1", "P3")}
    absolute_examples = {}
    for name in r5_stores.CASES_ORDER:
        row = data["cases"][name]
        roots = row["roots"]
        if matched:
            reference = matched["cases"][name]
            validate_equal(reference["roots"], roots)
            validate_equal(reference["receipts"], row["receipts"]["P3"])
        validate_raw(row, roots, r5_stores.PLANS, "r5-warm-v1/" + name)
        summary = r5_stores.summarize(roots, row["receipts"], row)
        validate_equal(summary, row["statistics"], name)
        selected = r5_stores.choose_cold(roots, row["receipts"], name)
        if selected != row["file_cold_roots"]:
            raise ValueError(f"{name}: selective file-cache root set")
        rows = row["file_cold"]
        required = {(i, r, p) for i in selected for r in range(3) for p in r5_stores.PLANS}
        actual = {(t["root"], t["round"], t["plan"]) for t in rows}
        if actual != required or len(rows) != len(required):
            raise ValueError(f"{name}: incomplete file-cache trial set")
        for trial in rows:
            for key in ("before_advice", "after_advice", "after_open", "after_query"):
                v = trial[key]
                if not 0 <= v["resident"] <= v["pages"] or v["pages"] < 1:
                    raise ValueError(f"{name}: invalid mincore counter")
        max_after.extend(t["after_advice"]["resident"]/t["after_advice"]["pages"] for t in rows)
        max_after_open.extend(t["after_open"]["resident"]/t["after_open"]["pages"] for t in rows)
        positive = [i for i in selected if row["receipts"]["P3"][str(i)]["packets"]]
        warm = summary["positive"]
        values = [warm["comparisons"][key]["batch_median"] for key in ("P1_run_sweep", "P3_run_sweep", "duck1", "duck4")]
        for proj in ("P1", "P3"):
            dir_gains[proj].append(warm["comparisons"][proj + "_run_sweep"]["batch_median"])
            directory = warm["counters"][proj + "_directory"]["exact_nav_and_id_bytes"]
            sweep = warm["counters"][proj + "_run_sweep"]["exact_nav_and_id_bytes"]
            retained[proj].append(100 * directory / sweep)
        # The protocol named these two cases before the R5 timing: dense CAM-LDS
        # and full RM, the difficult full-store raw comparison in the earlier study.
        if name in ("caml", "ait_rm_full"):
            absolute_examples[name] = warm
        values.append(cold_ratio(rows, positive, 4, False))
        cold_open.append(cold_ratio(rows, positive, 4, True))
        table.append(LABELS[name] + " & " + " & ".join(f"{v:.2f}" for v in values) + r"\\")
        slowdowns.append(1 / median(warm["duck_one_over_four"]))
    table.append(r"\bottomrule\end{tabular}\end{table}")
    table.append("")
    table.append(r"\noindent\textbf{Does the smaller ID read save time?} "
                 r"For two fixed positive batches, we report absolute $P_1$ service on the same upgraded file. "
                 r"The three times below are median total milliseconds per batch over nine rounds, in directory, sweep and always-time order.")
    for name, label in (("caml", "CAM-LDS"), ("ait_rm_full", "Full RM")):
        case = absolute_examples[name]
        times = case["absolute_batch_ns"]
        ms = [median(times["P1_"+plan])/1e6 for plan in ("directory", "run_sweep", "always_time")]
        sweep = case["comparisons"]["P1_run_sweep"]["paired_batch_ratios"]
        always = case["comparisons"]["P1_always_time"]["paired_batch_ratios"]
        table.append(f'{label} ({case["n"]} positive roots) takes {ms[0]:.3f}, {ms[1]:.3f} and {ms[2]:.3f}' +
                     r"\,ms. The nine paired sweep/directory ratios span " +
                     f'{min(sweep):.3f}--{max(sweep):.3f} ({sum(r>1 for r in sweep)}/9 above one), ' +
                     r"and always-time/directory spans " +
                     f'{min(always):.3f}--{max(always):.3f} ({sum(r>1 for r in always)}/9 above one).')
    table.append("These ranges describe repeated service of the specified roots.")
    macros = {"FourSlowerN": sum(v > 1 for v in slowdowns), "FourMin": f"{min(slowdowns):.2f}",
            "FourMax": f"{max(slowdowns):.2f}", "ColdMaxResidentPct": f"{100*max(max_after):.2f}",
            "ColdMaxOpenResidentPct": f"{100*max(max_after_open):.2f}", "ColdOpenMin": f"{min(cold_open):.2f}",
            "ColdOpenMax": f"{max(cold_open):.2f}"}
    for proj, name in (("P1", "Pone"), ("P3", "Pthree")):
        macros[name + "FasterStores"] = sum(v > 1 for v in dir_gains[proj])
        macros[name + "MinRetained"] = f"{min(retained[proj]):.1f}"
        macros[name + "MaxRetained"] = f"{max(retained[proj]):.1f}"
        lo, hi = macros[name + "MinRetained"], macros[name + "MaxRetained"]
        macros[name + "RetainedRange"] = lo if lo == hi else f"{lo}--{hi}"
    return macros, table


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for key in ("cptc", "freeze", "stores", "paper-dir"):
        ap.add_argument("--" + key, required=True, type=Path)
    ap.add_argument("--matched", type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    results = read(args.stores)
    matched = None
    if args.matched:
        raw = args.matched.read_bytes()
        if hashlib.sha256(raw).hexdigest() != results["matched_sha256"]:
            raise ValueError("Matched roots file differs")
        matched = json.loads(raw)
    cmacro, ctable = cptc(read(args.cptc), read(args.freeze))
    smacro, stable_lines = stores(results, matched)
    numbers = [rf"\newcommand{{\rFive{k}}}{{{v}}}" for k, v in {**cmacro, **smacro}.items()]
    for name, lines in (("numbers", numbers), ("cptc", ctable), ("stores", stable_lines)):
        path = args.paper_dir/f"generated_r5_{name}.tex"
        content = "\n".join(lines) + "\n"
        if args.check:
            if path.read_text(encoding="utf-8") != content:
                raise ValueError(f"Paper and artifact differ: {path}")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    print("Validated frozen CPTC sample, raw paired trials, all six stores and all paper tables.")


if __name__ == "__main__":
    main()
