"""Verify the PVLDB release archive, recompute paper evidence, and optionally check source corpora."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
EXPERIMENTS = ROOT / "experiments"
ENGINE = ROOT / "engine"
RESULTS = ROOT / "results"
PAPER = ROOT / "paper"


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for data in iter(lambda: f.read(1 << 20), b""):
            h.update(data)
    return h.hexdigest()


def verify_digest(path, expected):
    if sha(path) != expected:
        raise ValueError(f"SHA-256 mismatch for {path.name}")


def verify_manifest():
    manifest = ROOT / "SHA256SUMS"
    seen = set()
    for line in manifest.read_text().splitlines():
        digest, name = line.split("  ", 1)
        path = (ROOT / name).resolve()
        if ROOT not in path.parents or name in seen:
            raise ValueError(f"Invalid manifest name {name}")
        verify_digest(path, digest)
        seen.add(name)


def report(name):
    return json.loads((RESULTS / f"r5_{name}.json").read_bytes())


def bind_sources(mapping):
    for name, digest in mapping.items():
        files = [path for path in (EXPERIMENTS / name, ENGINE / name) if path.is_file()]
        if len(files) != 1:
            raise ValueError(f"Unresolved measured source {name}")
        verify_digest(files[0], digest)


def run(script, *arguments):
    subprocess.run([sys.executable, "-B", str(EXPERIMENTS / script), *map(str, arguments)], cwd=ROOT, check=True)


def verify_sources():
    cptc = report("cptc")
    sys.path.insert(0, str(EXPERIMENTS))
    from check_input_rows import read_manifest
    input_rows = read_manifest(ROOT / "inputs/source_rows.json")
    original_hashes = {name: case["source_sha256"] for name, case in report("stores")["cases"].items()}
    original_hashes["cptc"] = cptc["manifest"]["source_sha256"]
    if {name: row["file_sha256"] for name, row in input_rows.items()} != original_hashes:
        raise ValueError("Logical evidence manifests were generated from different physical source files")
    bind_sources(cptc["driver_sha256"])
    bind_sources(dict(zip(("unified_witness_store.py", "_witness_accel.so", "_witness_accel.c"),
                          (cptc["engine_sha256"], cptc["native_sha256"], cptc["native_source_sha256"]))))
    for group in ("stores", "iejoin"):
        data = report(group)
        bind_sources(data["driver_sha256"])
        bind_sources(data["engine_sha256"])
        verify_digest(ROOT / "inputs/matched.json", data["matched_sha256"])
    bind_sources(report("parents")["sha256_scripts"])
    bind_sources(report("payload_ranking")["sources"])
    costs = report("footprint")
    verify_digest(EXPERIMENTS / "r5_footprint.py", costs["driver_sha256"])
    for key, group in (("cptc", "cptc"), ("multi", "stores")):
        verify_digest(RESULTS / f"r5_{group}.json", costs["timing_results_sha256"][key])
    sealed = report("sealed")
    bind_sources(sealed["driver_sha256"])
    bind_sources(sealed["engine_sha256"])
    verify_digest(RESULTS / "r5_cptc.json", sealed["prior_result_sha256"])
    if report("sealed_draw") != sealed["manifest"]:
        raise ValueError("Sealed trial and its frozen manifest differ")
    native = report("native_controls")
    bind_sources(native["driver_sha256"])
    bind_sources(native["engine_sha256"])
    verify_digest(RESULTS / "r5_sealed.json", native["original_sealed_result_sha256"])
    if (native["manifest"] != report("native_controls_draw") or
            native["manifest"]["roots"] != sealed["manifest"]["draw_order"] or
            native["source_receipts"] != sealed["receipts"]):
        raise ValueError("Native control cohorts or answer receipts differ from the sealed experiment")
    for key in ("native_seal", "btree_seal"):
        if native[key] != sealed[key]["published"]:
            raise ValueError("Native comparison used different snapshot bytes")
    expected_ratios = {key: sealed["statistics"][key]["oracle"]["batch_median"] for key in ("all", "positive", "zero")}
    if native["previous_same_roots"] != expected_ratios:
        raise ValueError("Reported prior ratios differ from the sealed experiment")
    unified = json.loads((RESULTS / "r7_unified_eval.json").read_bytes())
    bind_sources(unified["driver_sha256"])
    bind_sources(unified["engine_sha256"])
    for r8_name in ("r8_ablations_c4.json", "r8_scaling_concurrency_bots.json", "r9_strong_accept.json",
                    "r12_strong_accept.json", "r13_strong_accept.json", "r14_strong_accept.json"):
        r8_data = json.loads((RESULTS / r8_name).read_bytes())
        bind_sources(r8_data["driver_sha256"])
        bind_sources(r8_data["engine_sha256"])
    r15_data = json.loads((RESULTS / "r15_scan_crossover.json").read_bytes())
    verify_digest(EXPERIMENTS / "runs_xeon.c", r15_data["c_source_sha256"])
    r17_data = json.loads((RESULTS / "r17_novelty_controls.json").read_bytes())
    verify_digest(EXPERIMENTS / "dyadic_fdb_xeon.c", r17_data["c_source_sha256"])
    if "driver_sha256" in r17_data:
        bind_sources(r17_data["driver_sha256"])
    r18_data = json.loads((RESULTS / "r18_complete_controls.json").read_bytes())
    bind_sources(r18_data["driver_sha256"])
    bind_sources(r18_data["engine_sha256"])
    r19_data = json.loads((RESULTS / "r19_parquet_portability.json").read_bytes())
    bind_sources(r19_data["driver_sha256"])
    r20_data = json.loads((RESULTS / "r20_duckdb_operator_and_pbds.json").read_bytes())
    verify_digest(EXPERIMENTS / "duck_table_scan.c", r20_data["c_source_sha256"])
    bind_sources(r20_data["driver_sha256"])


def verify_tables():
    cptc, stores = RESULTS / "r5_cptc.json", RESULTS / "r5_stores.json"
    run("r5_findings.py", "--cptc", cptc, "--freeze", RESULTS / "r5_cptc_draw.json", "--stores", stores,
        "--matched", ROOT / "inputs/matched.json", "--paper-dir", PAPER, "--check")
    run("r5_iejoin.py", "--out", RESULTS / "r5_iejoin.json", "--tex", PAPER / "generated_r5_iejoin.tex", "--check")
    run("r5_footprint.py", "--out", RESULTS / "r5_footprint.json", "--tex", PAPER / "generated_r5_footprint.tex", "--check")
    run("r5_semantic_findings.py", "--parents", RESULTS / "r5_parents.json",
        "--payload", RESULTS / "r5_payload_ranking.json", "--out", PAPER / "generated_r5_parents.tex", "--check")
    run("r5_figures.py", "--cptc", cptc, "--stores", stores, "--out", PAPER / "fig_r5_mechanism.pdf", "--check")
    run("r5_sealed.py", "--out", RESULTS / "r5_sealed.json", "--tex", PAPER / "generated_r5_sealed.tex", "--check")
    run("r5_native_controls.py", "--out", RESULTS / "r5_native_controls.json",
        "--tex", PAPER / "generated_r5_native_controls.tex", "--check")
    run("r7_unified_eval.py", "--out", RESULTS / "r7_unified_eval.json",
        "--tex", PAPER / "generated_r7_unified.tex", "--check")
    run("r8_ablations_and_c4.py", "--out", RESULTS / "r8_ablations_c4.json",
        "--tex", PAPER / "generated_r8_ablations_c4.tex", "--check")
    run("r8_scaling_concurrency_bots.py", "--out", RESULTS / "r8_scaling_concurrency_bots.json",
        "--tex", PAPER / "generated_r8_scaling_concurrency_bots.tex", "--check")
    run("r9_strong_accept_eval.py", "--out", RESULTS / "r9_strong_accept.json",
        "--tex", PAPER / "generated_r9_strong_accept.tex", "--check")
    run("r12_strong_accept_eval.py", "--out", RESULTS / "r12_strong_accept.json",
        "--tex", PAPER / "generated_r12_strong_accept.tex", "--check")
    run("r12_figures_and_tables.py", "--results", RESULTS, "--paper-dir", PAPER, "--check")
    run("r13_strong_accept_eval.py", "--out", RESULTS / "r13_strong_accept.json",
        "--tex", PAPER / "generated_r13_strong_accept.tex", "--check")
    run("r13_figures_and_tables.py", "--results", RESULTS, "--paper-dir", PAPER, "--check")
    run("r14_strong_accept_eval.py", "--out", RESULTS / "r14_strong_accept.json",
        "--tex", PAPER / "generated_r14_strong_accept.tex", "--check")
    run("r14_figures_and_tables.py", "--results", RESULTS, "--paper-dir", PAPER, "--check")
    run("r15_scan_crossover.py", "--out", RESULTS / "r15_scan_crossover.json",
        "--tex", PAPER / "generated_r15_crossover.tex", "--check")
    run("r16_count_and_bound_audit.py", "--results", RESULTS,
        "--out", RESULTS / "r16_count_and_bound_audit.json",
        "--tex", PAPER / "generated_r16_audit.tex", "--check")
    run("r17_novelty_controls.py", "--results", RESULTS,
        "--out", RESULTS / "r17_novelty_controls.json",
        "--tex", PAPER / "generated_r17_novelty.tex", "--check")
    run("r18_complete_controls.py", "--results", RESULTS,
        "--out", RESULTS / "r18_complete_controls.json",
        "--tex", PAPER / "generated_r18_controls.tex", "--check")
    run("r19_parquet_portability.py", "--results", RESULTS,
        "--out", RESULTS / "r19_parquet_portability.json",
        "--tex", PAPER / "generated_r19_parquet.tex", "--check")
    run("r20_duckdb_operator_and_pbds.py", "--results", RESULTS,
        "--out", RESULTS / "r20_duckdb_operator_and_pbds.json",
        "--tex", PAPER / "generated_r20_duckop.tex", "--check")
    run("r16_figures.py", "--paper-dir", PAPER, "--check")
    run("r5_summary.py", "--results", RESULTS, "--out", PAPER / "generated_r5_summary.tex", "--check")
    run("review_results.py", "--check")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--revision", type=Path, help="Check all six matched inputs by evidence-row SHA-256")
    ap.add_argument("--cptc-source", type=Path, help="Check the CPTC input by evidence-row SHA-256")
    ap.add_argument("--exact-source-files", action="store_true", help="Also require identical original SQLite files")
    ap.add_argument("--bots-primary", type=Path, help="Check a materialized primary BOTS projection")
    ap.add_argument("--bots-heldout", type=Path, help="Check the materialized later BOTS projection")
    ap.add_argument("--nezha-raw", type=Path, help="Check deterministic Nezha Kubernetes ETL against expected_rows.json")
    ap.add_argument("--regressions", action="store_true", help="Run the self-contained native and Python checks")
    args = ap.parse_args()
    if bool(args.bots_primary) != bool(args.bots_heldout):
        ap.error("Supply --bots-primary and --bots-heldout together")
    if args.exact_source_files and not (args.revision or args.cptc_source):
        ap.error("--exact-source-files requires --revision or --cptc-source")
    verify_manifest()
    verify_sources()
    verify_tables()
    if args.regressions:
        for script in ("check_r5_engine.py", "r5_parents_regression.py", "check_r5_theory.py", "check_contracts.py",
                       "check_overlap_skew.py", "check_ait_import.py", "r5_sql_native.py", "r5_duck_native",
                       "replay_small.py", "check_parent_access.py", "check_r8_c4_hint.py", "check_r12_extensions.py",
                       "check_r13_extensions.py", "check_r14_extensions.py", "check_r14_math_repairs.py",
                       "check_r20_separation.py"):
            if not script.endswith(".py"):
                script = script + ".py"
            run(script)
    if args.revision or args.cptc_source:
        source_options = ["--check", ROOT / "inputs/source_rows.json"]
        if args.revision:
            source_options.extend(("--revision", args.revision.resolve()))
        if args.cptc_source:
            source_options.extend(("--cptc-source", args.cptc_source.resolve()))
        if args.exact_source_files:
            source_options.append("--exact-file")
        run("check_input_rows.py", *source_options)
    if args.bots_primary:
        subprocess.run([sys.executable, "-B", str(ROOT / "etl/bots/build.py"), "--primary", str(args.bots_primary.resolve()),
                        "--heldout", str(args.bots_heldout.resolve()), "--expected",
                        str(ROOT / "etl/bots/expected_rows.json")], cwd=ROOT, check=True)
    if args.nezha_raw:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            subprocess.run([sys.executable, "-B", str(ROOT / "etl/nezha/build.py"),
                            "--raw-dir", str(args.nezha_raw.resolve()),
                            "--out-sqlite", str(td_path / "nezha.sqlite"),
                            "--out-truth", str(td_path / "nezha_truth.json"),
                            "--expected", str(ROOT / "etl/nezha/expected_rows.json")], cwd=ROOT, check=True)
    print("Verified release hashes, measurement provenance and paper evidence.")


if __name__ == "__main__":
    main()
