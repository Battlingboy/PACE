"""Measure complete feasible-parent-set ambiguity on the six frozen R5 store cohorts.

The inner result is checked against each R5 P3 receipt's packet count. The left
result separately records directly time-matched network records with no parent.
Certificate coverage is copied from the independently verified seven-cohort R5
result. No timing or attribution-accuracy claims are derived from these counts.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import platform
import sys

SCRIPT = Path(__file__).resolve()
DEFAULT_ROOT = SCRIPT.parents[1]
CASE_ORDER = ("ait_fox", "ait_rm", "ait_fox_full", "ait_rm_full", "mta", "caml")
COVERAGE_ORDER = ("cptc", *CASE_ORDER)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def summarize_roots(rows: list[dict]) -> dict:
    return {
        "roots": len(rows),
        "inner_streams": sum(row["inner_streams"] for row in rows),
        "parent_edges": sum(row["parent_edges"] for row in rows),
        "multi_parent_streams": sum(row["multi_parent_streams"] for row in rows),
        "left_streams": sum(row["left_streams"] for row in rows),
        "left_streams_without_parent": sum(row["left_streams_without_parent"] for row in rows),
        "max_parent_set_size": max((row["max_parent_set_size"] for row in rows), default=0),
        "roots_with_multi_parent_stream": sum(row["multi_parent_streams"] > 0 for row in rows),
    }


def coverage_summary(coverage_data: dict) -> dict:
    if set(coverage_data["cases"]) != set(COVERAGE_ORDER):
        raise ValueError("The seven-cohort certificate-coverage inventory changed")
    result = {}
    for name in COVERAGE_ORDER:
        row = coverage_data["cases"][name]
        visits = row["visits"]
        overlap = row["blocks"]["overlapping_windows"]
        result[name] = {
            "sample_size": row["sample_size"],
            "candidate_block_visits": visits,
            "overlap_owner_certificate_visits": overlap,
            "roots_with_overlap_owner_certificate": row["roots_with_overlap_certificate"],
            "certificate_share": overlap / visits if visits else 0.0,
            "slots_in_overlap_owner_certificate_visits": row["slots"]["overlapping_windows"],
        }
    return result


def render_coverage_tex(coverage: dict) -> str:
    names = {
        "cptc": "CPTC",
        "ait_fox": "AIT Fox window",
        "ait_rm": "AIT RM window",
        "ait_fox_full": "AIT Fox full",
        "ait_rm_full": "AIT RM full",
        "mta": "MTA",
        "caml": "CAM-LDS",
    }
    lines = [
        r"\begin{table*}[t]\centering\small",
        r"\caption{Cross-cohort occurrence of canonical-owner certificates. A certified visit has at least two compatible log windows intersecting the candidate block extrema while one canonical owner remains valid throughout the block.}",
        r"\label{tab:r6coverage}\setlength{\tabcolsep}{5pt}",
        r"\begin{tabular}{lrrrrr}\toprule",
        r"Store & Alerts & Candidate visits & Certified visits & Share (\%) & Alerts covered\\\midrule",
    ]
    for name in COVERAGE_ORDER:
        row = coverage[name]
        lines.append(
            f"{names[name]} & {row['sample_size']} & {row['candidate_block_visits']} & "
            f"{row['overlap_owner_certificate_visits']} & "
            f"{100 * row['certificate_share']:.1f}\\% & "
            f"{row['roots_with_overlap_owner_certificate']}" + r"\\"
        )
    total_visits = sum(coverage[name]["candidate_block_visits"] for name in COVERAGE_ORDER)
    total_certified = sum(coverage[name]["overlap_owner_certificate_visits"] for name in COVERAGE_ORDER)
    total_sample = sum(coverage[name]["sample_size"] for name in COVERAGE_ORDER)
    total_roots = sum(coverage[name]["roots_with_overlap_owner_certificate"] for name in COVERAGE_ORDER)
    lines.extend([
        r"\midrule",
        f"Total & {total_sample} & {total_visits} & {total_certified} & "
        f"{100 * total_certified / total_visits:.1f}\\% & {total_roots}" + r"\\",
        r"\bottomrule\end{tabular}\end{table*}",
    ])
    return "\n".join(lines) + "\n"


def render_ambiguity_tex(cases: dict) -> str:
    names = {
        "ait_fox": "AIT Fox window",
        "ait_rm": "AIT RM window",
        "ait_fox_full": "AIT Fox full",
        "ait_rm_full": "AIT RM full",
        "mta": "MTA",
        "caml": "CAM-LDS",
    }
    lines = [
        r"\begin{table*}[t]\centering\small",
        r"\caption{Complete feasible-parent enumeration on the fixed R5 cohorts. A stream is ambiguous when two or more retained logs satisfy the same-instant two-hop contract.}",
        r"\label{tab:r6ambiguity}\setlength{\tabcolsep}{5pt}",
        r"\begin{tabular}{lrrrrrr}\toprule",
        r"Store & Alerts & Inner streams & Parent edges & Multi-parent streams & Max parents & Left-empty streams\\\midrule",
    ]
    for name in CASE_ORDER:
        summary = cases[name]["summary"]
        lines.append(
            f"{names[name]} & {summary['roots']} & {summary['inner_streams']} & "
            f"{summary['parent_edges']} & {summary['multi_parent_streams']} & "
            f"{summary['max_parent_set_size']} & {summary['left_streams_without_parent']}" + r"\\"
        )
    lines.append(r"\bottomrule\end{tabular}\end{table*}")
    return "\n".join(lines) + "\n"


def build_report(package_root: Path, store_dir: Path) -> dict:
    package_root = package_root.resolve()
    store_dir = store_dir.resolve()
    sys.path.insert(0, str(package_root / "engine"))
    sys.path.insert(0, str(package_root / "experiments"))
    from feasible_parents import query_feasible_parents
    from unified_witness_store import UnifiedWitnessStore
    from cptc_transfer import W, D

    cases_path = package_root / "results" / "r5_stores.json"
    coverage_path = package_root / "results" / "certificate_coverage.json"
    cases_data = json.loads(cases_path.read_bytes())
    if set(cases_data["cases"]) != set(CASE_ORDER):
        raise ValueError("The R5 frozen six-store cohort inventory changed")
    coverage_data = json.loads(coverage_path.read_bytes())
    coverage = coverage_summary(coverage_data)

    files = {
        "case_results": cases_path,
        "coverage_results": coverage_path,
        "matched_input": package_root / "inputs" / "matched.json",
        "query": package_root / "engine" / "feasible_parents.py",
        "store_engine": package_root / "engine" / "unified_witness_store.py",
        "clock_contract": package_root / "experiments" / "cptc_transfer.py",
        "driver": SCRIPT,
    }
    manifest = {
        "format": 1,
        "package": "VLDB-Witness-R6",
        "query": {
            "window_us": W,
            "response_slack_us": D,
            "clock": "possible",
            "inner_policy": "inner",
            "optional_policy": "left",
            "parent_order": ["observed_log_time", "log_id"],
        },
        "python": platform.python_version(),
        "source_sha256": {name: sha256(path) for name, path in files.items()},
        "store_sha256": {},
        "cohort_sha256": hashlib.sha256(
            canonical_json({name: cases_data["cases"][name]["roots"] for name in CASE_ORDER})
        ).hexdigest(),
    }

    cases = {}
    for name in CASE_ORDER:
        case = cases_data["cases"][name]
        store_path = store_dir / f"{name}.sqlite"
        if not store_path.is_file():
            raise FileNotFoundError(f"Missing database for {name}: {store_path}")
        manifest["store_sha256"][name] = sha256(store_path)
        roots = case["roots"]
        receipts = case["receipts"]["P3"]
        if len(roots) != len(set(roots)):
            raise ValueError(f"Duplicate frozen root in {name}")
        rows = []

        with closing(UnifiedWitnessStore.open(
                store_path, use_native=False, cache_kib=65536)) as store:
            for aid in roots:
                options = {
                    "window": W,
                    "response_slack_us": D,
                    "uncertainty_us": case["widths_us"],
                }
                inner = query_feasible_parents(store, aid, stream_policy="inner", **options)
                left = query_feasible_parents(store, aid, stream_policy="left", **options)
                packet_count = receipts[str(aid)]["packets"]
                if len(inner.streams) != packet_count:
                    raise ValueError(
                        f"{name}/{aid}: parent-set inner count {len(inner.streams)} "
                        f"does not match R5 P3 packet count {packet_count}"
                    )

                parent_sizes = [len(stream.parents) for stream in inner.streams]
                left_parent_sizes = [len(stream.parents) for stream in left.streams]
                rows.append({
                    "alert_id": aid,
                    "p3_packet_receipt": packet_count,
                    "inner_streams": len(inner.streams),
                    "parent_edges": sum(parent_sizes),
                    "multi_parent_streams": sum(size >= 2 for size in parent_sizes),
                    "max_parent_set_size": max(parent_sizes, default=0),
                    "left_streams": len(left.streams),
                    "left_streams_without_parent": sum(size == 0 for size in left_parent_sizes),
                })

        cases[name] = {
            "source_sha256": case["source_sha256"],
            "widths_us": case["widths_us"],
            "sample_roots": roots,
            "per_root": rows,
            "summary": summarize_roots(rows),
        }

    return {
        "manifest": manifest,
        "certificate_coverage": coverage,
        "cases": cases,
    }


def validate_report(report: dict, package_root: Path, store_dir: Path) -> None:
    rebuilt = build_report(package_root, store_dir)
    if rebuilt != report:
        raise ValueError("Parent-ambiguity report differs from a fresh recomputation")
    for name, case in report["cases"].items():
        summary = summarize_roots(case["per_root"])
        if summary != case["summary"]:
            raise ValueError(f"Invalid aggregate summary for {name}")
        for row in case["per_root"]:
            if row["inner_streams"] != row["p3_packet_receipt"]:
                raise ValueError(f"R5 P3 receipt mismatch for {name}/{row['alert_id']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--store-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--tex-coverage", type=Path)
    parser.add_argument("--tex-ambiguity", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    coverage_tex = args.tex_coverage or args.package_root / "paper" / "generated_r6_coverage.tex"
    ambiguity_tex = args.tex_ambiguity or args.package_root / "paper" / "generated_r6_ambiguity.tex"

    if args.check:
        existing = json.loads(args.out.read_bytes())
        validate_report(existing, args.package_root, args.store_dir)
        expected_coverage = render_coverage_tex(existing["certificate_coverage"])
        expected_ambiguity = render_ambiguity_tex(existing["cases"])
        if coverage_tex.read_text(encoding="utf-8") != expected_coverage:
            raise ValueError("Generated coverage table differs from archived measurements")
        if ambiguity_tex.read_text(encoding="utf-8") != expected_ambiguity:
            raise ValueError("Generated parent-set table differs from archived measurements")
        print("Verified six-store parent sets, seven-store coverage, P3 receipts, hashes, and tables.")
        return

    report = build_report(args.package_root, args.store_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    coverage_tex.parent.mkdir(parents=True, exist_ok=True)
    coverage_tex.write_text(render_coverage_tex(report["certificate_coverage"]), encoding="utf-8")
    ambiguity_tex.parent.mkdir(parents=True, exist_ok=True)
    ambiguity_tex.write_text(render_ambiguity_tex(report["cases"]), encoding="utf-8")
    for name, case in report["cases"].items():
        summary = case["summary"]
        print(
            f"{name}: roots={summary['roots']}, streams={summary['inner_streams']}, "
            f"parent_edges={summary['parent_edges']}, "
            f"multi_parent_streams={summary['multi_parent_streams']}, "
            f"max_parent_set={summary['max_parent_set_size']}, "
            f"left_empty={summary['left_streams_without_parent']}",
            flush=True,
        )
    total_visits = sum(row["candidate_block_visits"] for row in report["certificate_coverage"].values())
    total_certified = sum(row["overlap_owner_certificate_visits"] for row in report["certificate_coverage"].values())
    print(f"certificate coverage: {total_certified}/{total_visits} candidate block visits across seven cohorts", flush=True)


if __name__ == "__main__":
    main()

