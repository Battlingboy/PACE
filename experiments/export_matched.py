"""Extract the frozen matched roots, clock settings and independent P3 receipts."""
import argparse
import json
from pathlib import Path


CASES = ("ait_fox", "ait_rm", "caml", "mta", "ait_fox_full", "ait_rm_full")
FIELDS = ("logs", "packets", "groups", "empty_groups", "raw_bytes", "raw_sha256", "semantic_sha256")


def extract(report):
    result = {key: report[key] for key in ("window_us", "response_slack_us")}
    result["cases"] = {}
    for name in CASES:
        source = report["cases"][name]
        roots = source["roots"]
        if not roots or any(type(root) is not int for root in roots) or len(set(roots)) != len(roots):
            raise ValueError(f"Invalid root list for {name}")
        receipts = {str(root): {key: source["receipts"][str(root)][key] for key in FIELDS} for root in roots}
        result["cases"][name] = dict(roots=roots, uncertainty_us_by_source=source["uncertainty_us_by_source"],
                                     receipts=receipts)
    return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    data = extract(json.loads(args.source.read_bytes()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")
