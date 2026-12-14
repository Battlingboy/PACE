"""Build all benchmark store layouts from archived source-schema SQLite files."""
import argparse
from contextlib import closing
from pathlib import Path
import sys

from cptc_btree import build as build_btree
from cptc_transfer import build_stores, hash_file
from matched_plans import CASES, ensure_stores, readonly

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
from unified_witness_store import UnifiedWitnessStore


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--revision", type=Path, help="Root containing the six source-schema SQLite files")
    ap.add_argument("--cptc-source", type=Path)
    ap.add_argument("--stores", type=Path, required=True)
    args = ap.parse_args()
    if not (args.revision or args.cptc_source):
        ap.error("Supply --revision or --cptc-source or both")
    args.stores.mkdir(exist_ok=True, parents=True)
    if args.revision:
        import json
        matched_meta = json.loads((ROOT / "inputs/matched.json").read_bytes())["cases"]
        for case, (rel, _) in CASES.items():
            src_path = args.revision / rel
            with closing(readonly(src_path)) as source:
                ensure_stores(case, source, args.stores, UnifiedWitnessStore, False, None)
            build_btree(
                src_path,
                args.stores / f"{case}_btree.sqlite",
                hash_file(src_path),
                widths=matched_meta[case]["uncertainty_us_by_source"],
            )
            print(f"Built {case} (+ SQLite B-tree baseline)", flush=True)
    if args.cptc_source:
        source_hash = hash_file(args.cptc_source)
        with closing(readonly(args.cptc_source)) as source:
            build_stores(source, args.stores, UnifiedWitnessStore, source_hash)
        build_btree(args.cptc_source, args.stores / "cptc_btree.sqlite", source_hash)
        print("Built CPTC", flush=True)


if __name__ == "__main__":
    main()
