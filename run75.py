"""Replay all R75 experiments on Linux using private, hash-checked input copies."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
EX = ROOT / "experiments"
REF = ROOT / "results"


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def copy_input(source, target, expected):
    if source.suffix == ".sqlite":
        for ext in ("-wal", "-journal"):
            side = Path(str(source) + ext)
            if side.exists() and side.stat().st_size:
                raise ValueError(f"Need a clean offline checkpoint of {source}")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    if sha(target) != expected:
        raise ValueError(f"Input SHA-256 mismatch for {source}")


def prepare(work, stores, tmp):
    digests = {n: h for h, n in (s.split() for s in (ROOT/"data.sha256").read_text().splitlines() if s)}
    if stores:
        sys.path[:0] = [str(ROOT/"engine"), str(EX)]
        from r5_measure import ensure_copy
        from unified_witness_store import UnifiedWitnessStore
    cases = json.loads((REF/"r5_stores.json").read_bytes())["cases"]
    cptc = json.loads((REF/"r5_cptc.json").read_bytes())["store_build"]
    for name in ("caml", "cptc", "mta", "ait_fox_full", "ait_rm_full"):
        meta = cptc if name == "cptc" else cases[name]["build"]
        rel = f"upgraded/{name}.sqlite"
        expected = digests["work/"+rel]
        if meta["upgraded_sha256"] != expected:
            raise ValueError(f"Conflicting input manifests for {name}")
        if stores:
            src = "cptc.sqlite" if name == "cptc" else f"{name}_sub16_cov.sqlite"
            compact = tmp/"compact"/src
            copy_input(stores/src, compact, meta["original_sha256"])
            built = ensure_copy(compact, tmp/rel, ROOT/"engine", UnifiedWitnessStore)
            if built["upgraded_sha256"] != expected:
                raise ValueError(f"Upgraded SHA-256 mismatch for {name}")
        else:
            copy_input(work/rel, tmp/rel, expected)
    for rel in ("nezha/nezha.sqlite", "nezha/nezha_truth.json"):
        copy_input(work/rel, tmp/rel, digests["work/"+rel])
    print("Input SHA-256 checks passed.", flush=True)


def replay(args, tmp, out):
    def run(driver, output, *options):
        print("Running", output, flush=True)
        cmd = ["taskset", "-c", str(args.cpu), sys.executable, "-B", EX/driver,
               "--work-dir", tmp, "--results", REF, "--out", out/output, *options]
        subprocess.run(cmd, cwd=ROOT, check=True)

    run("r75_disk.py", "r75_disk.json", "--rounds", "31", "--warmup", "3")
    run("r75_duck.py", "r75_duck.json", "--rounds", "21")
    run("r75_duck.py", "r75_asym.json", "--rounds", "21", "--queries", "cnt", "--w2-divisor", "4")
    for mode, fixture in [("parquet", "pqcheck"), ("pages", "pagecheck")]:
        driver = f"r75_{mode}.py"
        lib = tmp/f"r75_{mode}.so"
        run(driver, fixture+".json", "--selfcheck", "--rounds", "2", "--warmups", "1", "--keep-lib", lib)
        run(driver, f"r75_{mode}.json", "--rounds", "21", "--warmups", "3", "--lib", lib)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, required=True, help="Prepared work tree")
    parser.add_argument("--out-dir", type=Path, required=True, help="New path outside the archive and inputs")
    parser.add_argument("--cpu", type=int, default=4, help="Allowed logical CPU number")
    parser.add_argument("--stores", type=Path, help="Upgrade compact stores privately instead of using work/upgraded")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or sys.version_info < (3, 10) or not __debug__:
        parser.error("Replay requires Linux and Python 3.10+ with assertions enabled")
    if not shutil.which("taskset") or args.cpu not in os.sched_getaffinity(0):
        parser.error("Install taskset and choose a CPU in the current affinity mask")
    out = args.out_dir.resolve()
    if any(out.is_relative_to(p.resolve()) for p in (REF, args.work_dir, args.stores) if p):
        parser.error("Choose a fresh output directory outside results and the input directories")
    if out.exists():
        parser.error("Output directory already exists")
    sys.dont_write_bytecode = True
    os.environ.update(OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1", MKL_NUM_THREADS="1")
    with tempfile.TemporaryDirectory(prefix="pace-r75-") as temp:
        root = Path(temp).resolve()
        prepare(args.work_dir, args.stores, root)
        out.mkdir(parents=True, exist_ok=False)
        replay(args, root, out)
    subprocess.run([sys.executable, "-B", ROOT/"verify75.py", "--results", out], check=True)


if __name__ == "__main__":
    main()
