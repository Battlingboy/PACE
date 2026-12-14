"""Create a deterministic PVLDB single-blind release ZIP from a completed R26 tree."""
import argparse
import hashlib
from pathlib import Path
import re
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED


def select(root):
    files = set()
    def required(name):
        path = root / name
        if path.is_symlink() or not path.is_file() or root not in path.resolve().parents:
            raise ValueError(f"Missing or external release member: {name}")
        files.add(path.relative_to(root).as_posix())

    for name in ("README.md", "verify.py", "requirements.txt", "package_release.py", "inputs/matched.json",
                 "inputs/source_rows.json", "experiments/certificate_coverage.md",
                 "experiments/runs_xeon.c", "experiments/dyadic_fdb_xeon.c", "experiments/duck_table_scan.c",
                 "experiments/reference/feasible_parents_scan.py"):
        required(name)
    for name in ("_witness_accel.c", "_witness_accel.so", "_witness_r12_ext.c", "_witness_r12_ext.so",
                 "r12_extensions.py", "_witness_r13_ext.c", "_witness_r13_ext.so", "r13_extensions.py",
                 "_witness_r14_ext.c", "_witness_r14_ext.so", "r14_extensions.py",
                 "online_atomic_epochs.py", "unified_witness_store.py", "engine.py", "rules.py",
                 "feasible_parents.py", "sealed_reader.py", "bench.py", "empty_guard.py", "indexed_empty_guard.py",
                 "pcap_contract.py", "pcap_witness.py", "time_varint.py"):
        required("engine/" + name)
    for stem in ("check_r5_engine", "check_r5_theory", "r5_parents_regression", "check_contracts", "check_overlap_skew",
                 "check_ait_import", "check_input_rows", "r5_summary", "r5_sql_native", "r5_duck_native",
                 "r5_native_controls", "replay_small", "certificate_coverage", "check_parent_access", "review_results",
                 "r7_unified_eval", "hint_baseline", "lit_baseline", "check_r8_c4_hint", "check_r12_extensions",
                 "check_r13_extensions", "check_r14_extensions", "check_r14_math_repairs", "r8_ablations_and_c4", "r8_scaling_concurrency_bots",
                 "r9_strong_accept_eval", "r12_strong_accept_eval", "r13_strong_accept_eval", "r14_strong_accept_eval",
                 "r15_scan_crossover", "r16_count_and_bound_audit", "r16_figures", "r17_novelty_controls", "r18_complete_controls",
                 "r19_parquet_portability", "r20_duckdb_operator_and_pbds", "check_r20_separation",
                 "r11_figures_and_tables", "r12_figures_and_tables", "r13_figures_and_tables", "r14_figures_and_tables",
                 "export_matched", "r5_build_inputs", "r5_cptc", "r5_stores", "r5_measure", "r5_iejoin",
                 "r5_footprint", "r5_sealed", "r5_figures", "mechanism_diagram", "r5_findings", "r5_parents",
                 "r5_semantic_findings", "r5_payload_ranking", "matched_plans", "cptc_transfer", "cptc_btree",
                 "cptc_guard_evaluation", "inequality_control", "physical_scale", "ambiguity_control"):
        required(f"experiments/{stem}.py")
    for stem in ("sql_digest", "duck_digest", "hint_witness", "lit_witness"):
        for suffix in ("c", "so"):
            required(f"experiments/{stem}.{suffix}")
    for name in ("acmart.cls", "pvldb.sty", "authors.tex", "paper.tex", "paper.pdf", "semantics.tex", "theory.tex", "storage.tex",
                 "evaluation.tex", "related.tex", "references_shared.tex",
                 "fig_r26_example.pdf", "fig_r26_skew.pdf", "fig_r26_overview.pdf", "fig_r26_crossover.pdf", "fig_r26_costs.pdf",
                 "fig_directory.pdf", "fig_c4_band.pdf", "fig_r5_mechanism.pdf",
                 "fig_r11_motivation.pdf", "fig_r11_metadata.pdf", "fig_r12_isolation_dag.pdf", "fig_r12_c4_wal.pdf",
                 "fig_r13_isolation_dag.pdf", "fig_r13_c4_wal.pdf",
                 "fig_r14_factorization_duckdb.pdf", "fig_r14_systems_triage.pdf",
                 "generated_review_evidence.tex", "generated_r7_unified.tex",
                 "generated_r8_ablations_c4.tex", "generated_r8_scaling_concurrency_bots.tex",
                 "generated_r9_strong_accept.tex", "generated_r12_strong_accept.tex", "generated_r12_tables.tex",
                 "generated_r13_strong_accept.tex", "generated_r13_tables.tex",
                 "generated_r14_strong_accept.tex", "generated_r14_tables.tex",
                 "generated_r15_crossover.tex", "generated_r16_audit.tex", "generated_r17_novelty.tex",
                 "generated_r18_controls.tex", "generated_r19_parquet.tex", "generated_r20_duckop.tex"):
        required("paper/" + name)
    for name in ("numbers", "parents", "footprint", "iejoin", "cptc", "stores", "sealed", "summary",
                 "native_controls"):
        required(f"paper/generated_r5_{name}.tex")
    for name in ("cptc_draw", "cptc", "stores", "footprint", "iejoin", "parents", "payload_ranking",
                 "sealed", "sealed_draw", "native_controls", "native_controls_draw"):
        required(f"results/r5_{name}.json")
    for name in ("certificate_coverage", "parent_access", "r7_unified_eval",
                 "r8_ablations_c4", "r8_scaling_concurrency_bots", "r9_strong_accept",
                 "r12_strong_accept", "r13_strong_accept", "r14_strong_accept",
                 "r15_scan_crossover", "r16_count_and_bound_audit", "r17_novelty_controls",
                 "r18_complete_controls", "r19_parquet_portability", "r20_duckdb_operator_and_pbds"):
        required(f"results/{name}.json")
    for family, names in {
        "ait": ("fetch.py", "build.py", "audit.py", "ingest.py", "range_zip.py"),
        "bots": ("build.py", "README.md", "expected_rows.json"),
        "cptc": ("cptc_import.py", "cptc_clock_audit.py"),
        "fixtures": ("bots.py", "fetch_window.py", "get_remote_zip.py", "fetch_mta.py", "import_evidence.py", "verify.py"),
        "nezha": ("build.py", "expected_rows.json"),
    }.items():
        for name in names:
            required(f"etl/{family}/{name}")
    return sorted(files)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--prefix", default="VLDB-Witness-R26")
    ap.add_argument("--write-sums", action="store_true", help="Also update SHA256SUMS in --root")
    args = ap.parse_args()
    root, output = args.root.resolve(), args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    files = select(root)
    # Strip any working-tree directory ancestry from names. Check source and
    # outputs for author home directories, workstation IDs and draft records.
    denied = re.compile(rb"(?:/(?:home|Users)/[A-Za-z0-9_.-]+/|[A-Z]:\\Users\\[A-Za-z0-9_.-]+\\|"
                        rb"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----)", re.I)
    with tempfile.TemporaryDirectory(dir=output.parent) as td:
        archive = Path(td) / "archive.zip"
        with ZipFile(archive, "w") as z:
            manifest = []
            def put(name, raw):
                info = ZipInfo(f"{args.prefix}/{name}", (2026, 1, 1, 0, 0, 0))
                info.compress_type = ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                z.writestr(info, raw, compresslevel=6)
            for name in files:
                raw = (root / name).read_bytes()
                if denied.search(raw):
                    raise ValueError(f"Private draft or machine identifier in {name}")
                put(name, raw)
                manifest.append(f"{hashlib.sha256(raw).hexdigest()}  {name}\n")
            sums_bytes = "".join(manifest).encode()
            put("SHA256SUMS", sums_bytes)
            if args.write_sums:
                (root / "SHA256SUMS").write_bytes(sums_bytes)
        with ZipFile(archive) as z:
            if z.testzip():
                raise ValueError("ZIP member checksum failed")
        archive.replace(output)
    print(f"Packaged {len(files)} files plus SHA256SUMS -> {output}")


if __name__ == "__main__":
    main()
