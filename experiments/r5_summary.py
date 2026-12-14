"""Generate the abstract's comparator and sealed-snapshot numbers from the trial results."""
import argparse
import json
from pathlib import Path


def summary(root):
    def load(stem):
        return json.loads((root / ("r5_" + stem + ".json")).read_bytes())

    stores = load("stores")["cases"]
    ie = load("iejoin")["statistics"]
    sealed = load("sealed")["statistics"]["all"]["oracle"]
    native = load("native_controls")["statistics"]["all"]["all"]
    one_core = [row["statistics"]["positive"]["comparisons"]["duck1"]["batch_median"]
                for row in stores.values()]
    best = [group["positive"]["best_sql"]["batch_median"] for group in ie.values()]
    id_ratios = [row["statistics"]["positive"]["comparisons"]["P1_run_sweep"]["batch_median"]
                 for row in stores.values()]
    if len(one_core) != 6 or len(best) != 3 or sealed["roots"] != 512 or native["roots"] != 512:
        raise ValueError("Unexpected comparator cohorts")
    low, high = sealed["srs_ratio_95_normal"]
    native_low, native_high = native["srs_ratio_95_normal"]
    numbers = {
        "OneLow": min(one_core), "OneHigh": max(one_core),
        "IEBestLow": min(best), "IEBestHigh": max(best),
        "SealedPool": sealed["pooled_ratio"], "SealedLo": low, "SealedHi": high,
        "NativePool": native["pooled_ratio"], "NativeLo": native_low, "NativeHi": native_high,
        "IDMin": min(id_ratios), "IDMax": max(id_ratios),
    }
    lines = [r"\newcommand{\result" + key + "}{" + format(val, ".3f" if key.endswith(("Lo", "Hi")) else ".2f") + "}"
             for key, val in numbers.items()]
    lines.append(r"\newcommand{\resultSealedWins}{" + str(sealed["root_wins"]) + "}")
    lines.append(r"\newcommand{\resultNativeWins}{" + str(native["root_wins"]) + "}")
    counts = [sum(ratio > 1 for ratio in item["positive"]["best_sql"]["paired_batch_ratios"])
              for item in ie.values()]
    lines.append(r"\newcommand{\resultIEWinningRounds}{" + str(min(counts)) + "}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    content = summary(args.results)
    if args.check:
        if args.out.read_text(encoding="utf-8") != content:
            raise ValueError("Paper summary differs from recorded comparisons")
    else:
        args.out.write_text(content, encoding="utf-8")
