"""Direct sorted-event run-mapping crossover and scalar COUNT(*) net-transition ablation on Xeon.

Compiles and executes the standalone C11 benchmark `experiments/runs_xeon.c` (`-std=c11 -O3`):
  1. Five-method sorted-event run-mapping & pair-counting crossover across
     K in {64, 512, 4096, 32768, 131072}, 5 PRNG seeds x (3 warmups + 15 rotated trials)
     = 1,875 timed oracle-verified runs (+ 375 warmups = 2,250 runs), recording ALL 1,875
     per-round raw latencies, cut-per-block distributions (0, 1, >=2 interior cuts), and
     exact slot comparisons performed by `Dir` vs. N = 2^20.
  2. Scalar COUNT(*)-only direct ablation comparing full-membership transitions (Delta_B)
     against nonzero net-multiplicity transitions (Delta_f) and sequential scan across
     random vs. coarse-grid variable/steady multiplicities (5 seeds x 15 rotated trials x
     3 regimes x 5 methods = 1,125 timed oracle-verified runs).

Supports `--check` mode for `verify.py` deterministic table and provenance verification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
from statistics import median
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
C_FILE = HERE / "runs_xeon.c"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def render_tex(data: dict) -> str:
    rows = data["summary_by_k"]
    lines = [
        r"\newcommand{\tableRfourteenScanCrossover}{%",
        r"\begin{table}[t]\centering\small",
        r"\caption{In-memory time ($\mu$s) to map bucket changes onto $2^{20}$ sorted events. \emph{Split}: share of blocks with a change in $(b,c]$.}",
        r"\label{tab:runs}\setlength{\tabcolsep}{2.4pt}",
        r"\begin{tabular*}{\columnwidth}{@{\extracolsep{\fill}}rrrrrrr@{}}\toprule",
        r"Buckets & Split & Scan & Gallop & \textbf{Dir} & Scan-LEB & \textbf{Dir-LEB}\\\midrule",
    ]
    for r in rows:
        k = r["K"]
        sp = r["split_pct_median"]
        sc = r["methods"]["scan"]["median_us"]
        ga = r["methods"]["gallop"]["median_us"]
        di = r["methods"]["directory"]["median_us"]
        sl = r["methods"]["scan_leb"]["median_us"]
        dl = r["methods"]["dir_leb"]["median_us"]

        best_arr = min(sc, ga, di)
        best_leb = min(sl, dl)
        f_sc = f"\\textbf{{{sc:,.1f}}}" if sc == best_arr else f"{sc:,.1f}"
        f_ga = f"\\textbf{{{ga:,.1f}}}" if ga == best_arr else f"{ga:,.1f}"
        f_di = f"\\textbf{{{di:,.1f}}}" if di == best_arr else f"{di:,.1f}"
        f_sl = f"\\textbf{{{sl:,.1f}}}" if sl == best_leb else f"{sl:,.1f}"
        f_dl = f"\\textbf{{{dl:,.1f}}}" if dl == best_leb else f"{dl:,.1f}"
        lines.append(f"{k:,} & {sp:.2f}\\% & {f_sc} & {f_ga} & {f_di} & {f_sl} & {f_dl}\\\\")
    lines.append(r"\bottomrule\end{tabular*}\end{table}}")

    by_k = {r["K"]: r for r in rows}
    k64, k4k, k32k, k131k = by_k[64], by_k[4096], by_k[32768], by_k[131072]

    def _m(val: float) -> str:
        return f"{val:,.1f}".replace(",", "{,}")

    macros = [
        f"\\newcommand{{\\rfifteenDirSixtyFourUs}}{{{_m(k64['methods']['directory']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenGallopSixtyFourUs}}{{{_m(k64['methods']['gallop']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenScanSixtyFourUs}}{{{_m(k64['methods']['scan']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenDirFourKUs}}{{{_m(k4k['methods']['directory']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenScanFourKUs}}{{{_m(k4k['methods']['scan']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenDirThirtyTwoKUs}}{{{_m(k32k['methods']['directory']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenScanThirtyTwoKUs}}{{{_m(k32k['methods']['scan']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenDirLebSixtyFourUs}}{{{_m(k64['methods']['dir_leb']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenScanLebSixtyFourUs}}{{{_m(k64['methods']['scan_leb']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenDirLebFourKUs}}{{{_m(k4k['methods']['dir_leb']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenScanLebFourKUs}}{{{_m(k4k['methods']['scan_leb']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenDirLebThirtyTwoKUs}}{{{_m(k32k['methods']['dir_leb']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenScanLebThirtyTwoKUs}}{{{_m(k32k['methods']['scan_leb']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenDirMaxKUs}}{{{_m(k131k['methods']['directory']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenScanMaxKUs}}{{{_m(k131k['methods']['scan']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenDirLebMaxKUs}}{{{_m(k131k['methods']['dir_leb']['median_us'])}}}",
        f"\\newcommand{{\\rfifteenScanLebMaxKUs}}{{{_m(k131k['methods']['scan_leb']['median_us'])}}}",
    ]
    return "\n".join([*lines, *macros]) + "\n"


def run_benchmark(out_json: Path, out_tex: Path) -> None:
    if not C_FILE.is_file():
        raise FileNotFoundError(f"Missing standalone C source: {C_FILE}")
    with tempfile.TemporaryDirectory() as td:
        bin_file = Path(td) / "runs_xeon"
        cflags = ["-std=c11", "-O3"]
        cc_cmd = [
            *shlex.split(os.environ.get("CC", "gcc")),
            *shlex.split(os.environ.get("CFLAGS", "")),
            *cflags,
            str(C_FILE),
            "-o",
            str(bin_file),
        ]
        subprocess.run(cc_cmd, check=True)
        proc = subprocess.run([str(bin_file)], check=True, capture_output=True, text=True)

    per_seed: dict[tuple[int, int], dict] = {}
    per_count: dict[tuple[str, int], dict] = {}
    timed_cross = 0
    timed_count = 0

    for line in proc.stdout.strip().splitlines():
        parts = line.split(",")
        tag = parts[0]
        if tag == "CROSS":
            (_, s_str, k_str, m_str, sp_str, b1_str, b2_str,
             slots_str, leb_str, r_str, m_name, z_str, us_str) = parts
            key = (int(k_str), int(s_str))
            entry = per_seed.setdefault(key, {
                "cuts": int(m_str),
                "split_blocks": int(sp_str),
                "blocks_0_cuts": 16384 - int(sp_str),
                "blocks_1_cut": int(b1_str),
                "blocks_2plus_cuts": int(b2_str),
                "dir_slots_checked": int(slots_str),
                "leb_bytes": int(leb_str),
                "pairs": int(z_str),
                "trials_by_round": {},
            })
            entry["trials_by_round"].setdefault(m_name, {})[int(r_str)] = round(float(us_str), 4)
            timed_cross += 1
        elif tag == "COUNT":
            (_, reg_name, k_reg_str, s_str, mb_str, mf_str, decb_str, decf_str,
             r_str, m_name, z_str, us_str) = parts
            ckey = (reg_name, int(s_str))
            centry = per_count.setdefault(ckey, {
                "K": int(k_reg_str),
                "cuts_delta_b": int(mb_str),
                "cuts_delta_f": int(mf_str),
                "decoded_blocks_delta_b": int(decb_str),
                "decoded_blocks_delta_f": int(decf_str),
                "pairs": int(z_str),
                "trials_by_round": {},
            })
            centry["trials_by_round"].setdefault(m_name, {})[int(r_str)] = round(float(us_str), 4)
            timed_count += 1
        else:
            raise ValueError(f"Unexpected output row: {line}")

    assert timed_cross == 5 * 5 * 15 * 5, f"Expected 1875 crossover rows, got {timed_cross}"
    assert timed_count == 4 * 5 * 15 * 5, f"Expected 1500 count-ablation rows, got {timed_count}"

    ks = [64, 512, 4096, 32768, 131072]
    methods = ["scan", "gallop", "directory", "scan_leb", "dir_leb"]
    summary_by_k = []
    raw_crossover_records = {}
    for k in ks:
        splits = [per_seed[(k, s)]["split_blocks"] / 16384.0 * 100.0 for s in range(1, 6)]
        b1_pcts = [per_seed[(k, s)]["blocks_1_cut"] / 16384.0 * 100.0 for s in range(1, 6)]
        b2_pcts = [per_seed[(k, s)]["blocks_2plus_cuts"] / 16384.0 * 100.0 for s in range(1, 6)]
        slot_pcts = [per_seed[(k, s)]["dir_slots_checked"] / float(1 << 20) * 100.0 for s in range(1, 6)]
        cuts_l = [per_seed[(k, s)]["cuts"] for s in range(1, 6)]
        leb_b = [per_seed[(k, s)]["leb_bytes"] for s in range(1, 6)]
        m_summary = {}
        raw_crossover_records[str(k)] = {}
        for s in range(1, 6):
            e = per_seed[(k, s)]
            raw_crossover_records[str(k)][f"seed_{s}"] = {
                "cuts": e["cuts"],
                "split_blocks": e["split_blocks"],
                "blocks_0_cuts": e["blocks_0_cuts"],
                "blocks_1_cut": e["blocks_1_cut"],
                "blocks_2plus_cuts": e["blocks_2plus_cuts"],
                "dir_slots_checked": e["dir_slots_checked"],
                "leb_bytes": e["leb_bytes"],
                "pairs": e["pairs"],
                "rounds_us": {
                    m_name: [e["trials_by_round"][m_name][r] for r in range(15)]
                    for m_name in methods
                },
            }
        for m_name in methods:
            seed_meds = [
                round(median(per_seed[(k, s)]["trials_by_round"][m_name].values()), 3)
                for s in range(1, 6)
            ]
            m_summary[m_name] = {
                "median_us": round(median(seed_meds), 2),
                "seed_min_us": round(min(seed_meds), 2),
                "seed_max_us": round(max(seed_meds), 2),
                "seed_medians_us": seed_meds,
            }
        summary_by_k.append({
            "K": k,
            "cuts_median": int(median(cuts_l)),
            "split_pct_median": round(median(splits), 2),
            "one_cut_block_pct_median": round(median(b1_pcts), 2),
            "multi_cut_block_pct_median": round(median(b2_pcts), 2),
            "dir_slots_checked_pct_median": round(median(slot_pcts), 2),
            "leb_stream_bytes_median": int(median(leb_b)),
            "methods": m_summary,
        })

    regimes = ["random_ticks_w1_32", "coarse_grid_w124", "coarse_grid_random_w4", "periodic_steady_w4"]
    cmethods = ["dir_b_arr", "dir_f_arr", "scan_arr", "dir_b_leb", "dir_f_leb"]
    count_ablation = []
    for reg in regimes:
        k_reg = per_count[(reg, 1)]["K"]
        cb = [per_count[(reg, s)]["cuts_delta_b"] for s in range(1, 6)]
        cf = [per_count[(reg, s)]["cuts_delta_f"] for s in range(1, 6)]
        db = [per_count[(reg, s)]["decoded_blocks_delta_b"] for s in range(1, 6)]
        df = [per_count[(reg, s)]["decoded_blocks_delta_f"] for s in range(1, 6)]
        cm_summary = {}
        for m_name in cmethods:
            smeds = [
                round(median(per_count[(reg, s)]["trials_by_round"][m_name].values()), 3)
                for s in range(1, 6)
            ]
            cm_summary[m_name] = {
                "median_us": round(median(smeds), 2),
                "seed_min_us": round(min(smeds), 2),
                "seed_max_us": round(max(smeds), 2),
                "seed_medians_us": smeds,
            }
        count_ablation.append({
            "regime": reg,
            "K": k_reg,
            "cuts_delta_b_median": int(median(cb)),
            "cuts_delta_f_median": int(median(cf)),
            "decoded_blocks_delta_b_median": int(median(db)),
            "decoded_blocks_delta_f_median": int(median(df)),
            "methods": cm_summary,
        })

    result = {
        "experiment": "in_memory_run_mapping_crossover_and_count_ablation",
        "c_source": "experiments/runs_xeon.c",
        "c_source_sha256": sha256_file(C_FILE),
        "compile_flags": "-std=c11 -O3",
        "aggregation_protocol": "3 warmups + 15 order-rotated trials per (seed, K); per-seed median over 15 trials, then cross-seed median over 5 seeds",
        "events_n": 1 << 20,
        "block_capacity": 64,
        "blocks_b": 16384,
        "extrema_bytes": 16384 * 16,
        "uncompressed_events_bytes": (1 << 20) * 8,
        "seeds": 5,
        "warmups_per_seed": 3,
        "trials_per_seed": 15,
        "timed_oracle_verified_runs": timed_cross,
        "total_oracle_verified_runs": 5 * 5 * (3 + 15) * 5,
        "count_ablation_timed_runs": timed_count,
        "summary_by_k": summary_by_k,
        "count_ablation_by_regime": count_ablation,
        "raw_crossover_records": raw_crossover_records,
    }
    out_json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    out_tex.write_text(render_tex(result), encoding="utf-8")
    print(f"Wrote {out_json} and {out_tex} ({timed_cross} crossover + {timed_count} count runs verified).")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tex", type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        data = json.loads(args.out.read_bytes())
        assert data["timed_oracle_verified_runs"] == 1875
        assert data["count_ablation_timed_runs"] == 1500
        if sha256_file(C_FILE) != data["c_source_sha256"]:
            raise ValueError("runs_xeon.c SHA-256 mismatch against results/r15_scan_crossover.json")
        # Verify cross-seed medians directly from the archived 1,875 per-round raw records.
        for row in data["summary_by_k"]:
            k_str = str(row["K"])
            for m_name, m_info in row["methods"].items():
                recomputed_seeds = [
                    round(median(data["raw_crossover_records"][k_str][f"seed_{s}"]["rounds_us"][m_name]), 3)
                    for s in range(1, 6)
                ]
                if recomputed_seeds != m_info["seed_medians_us"]:
                    raise ValueError(f"Raw trial median mismatch for K={k_str} method={m_name}")
                if round(median(recomputed_seeds), 2) != m_info["median_us"]:
                    raise ValueError(f"Cross-seed median mismatch for K={k_str} method={m_name}")
        expected = render_tex(data)
        actual = args.tex.read_text(encoding="utf-8")
        if actual != expected:
            raise ValueError(f"Generated TeX mismatch in {args.tex}")
        return
    run_benchmark(args.out, args.tex)


if __name__ == "__main__":
    main()
