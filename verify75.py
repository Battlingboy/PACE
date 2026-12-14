"""Offline checks of the R75 experiment records. Requires Python 3.10+ only."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
EX = ROOT / "experiments"
REF = ROOT / "results"
SIX = {"caml", "cptc", "mta", "nezha", "ait_fox_full", "ait_rm_full"}
FOUR = SIX - {"ait_fox_full", "ait_rm_full"}


def load(path):
    return json.loads(path.read_bytes())


def manifests():
    pairs = dict((n, h) for h, n in (s.split() for s in (ROOT/"data.sha256").read_text().splitlines() if s))
    cases = load(REF/"r5_stores.json")["cases"]
    builds = {name: rec["build"] for name, rec in cases.items()}
    builds["cptc"] = load(REF/"r5_cptc.json")["store_build"]
    assert len(builds) == 7
    for name, meta in builds.items():
        assert pairs[f"work/upgraded/{name}.sqlite"] == meta["upgraded_sha256"], name
    for name in ("nezha.sqlite", "nezha_truth.json"):
        assert len(bytes.fromhex(pairs["work/nezha/"+name])) == 32


def check_script(name, *args):
    """Keep full tracebacks on failure but suppress verbose timing tables on success."""
    print("Checking", name, *(Path(x).name for x in args), flush=True)
    p = subprocess.run([sys.executable, "-B", str(EX/name), *map(str, args)], cwd=ROOT,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if p.returncode:
        print(p.stdout.decode("utf-8", errors="replace"))
        p.check_returncode()
    if not args:
        print(p.stdout.decode("utf-8").strip())


def disk(results):
    source = results/"r75_disk.json"
    d = load(source)
    meta = d["meta"]
    assert set(d["cases"]) == FOUR
    assert (meta["rounds"], meta["warmup"], meta["smoke"]) == (31, 3, False)
    sys.path.insert(0, str(EX))
    from r75_disk import patch
    for name, sha in meta["source_sha256"].items():
        if name == "r75_disk.c":
            content = patch().encode("utf-8")
        else:
            content = ((ROOT/"engine" if name.startswith(("_", "unified")) else EX)/name).read_bytes()
        assert hashlib.sha256(content).hexdigest() == sha, name
    check_script("r75_disk_check.py", source, "--archive")
    archived = load(REF/source.name)
    for name, case in d["cases"].items():
        prior = archived["cases"][name]
        for key in ("sha256", "counts", "roots"):
            assert case[key] == prior[key], (name, key)
    assert sum(c["info"]["timed"] for c in d["cases"].values()) == 415


def duck(results, filename, divisor):
    source = results/filename
    d = load(source)
    assert (d["rounds"], d["warmups"], d["w2_divisor"]) == (21, 3, divisor)
    assert d["queries"] == (["cnt", "top", "int", "off"] if divisor == 1 else ["cnt"])
    assert set(d["cohorts"]) == SIX and d["codecs"] == ["leb128", "zstd"]
    check_script("verify_r75_duck.py", source)
    archived = load(REF/filename)["cohorts"]
    old = load(REF/"r20_duckdb_operator_and_pbds.json")["cohorts"]
    assert sum(v["alerts"] for v in d["cohorts"].values()) == 925
    for name, info in d["cohorts"].items():
        prev = old[name]
        for key in ("outputs_sha256", "leb128_sha256", "blocks", "event_rows", "alerts",
                    "w1_us", "d1_us", "d2_us", "total_pairs", "strong", "weak"):
            assert info[key] == archived[name][key], (filename, name, key)
        for query, run in info["codecs"]["leb128"].items():
            assert run["counts"] == archived[name]["codecs"]["leb128"][query]["counts"]
        if divisor != 1:
            continue
        assert info["total_pairs"] == prev["total_pairs_Z"]
        assert info["strong"] == prev["c4_strong_surviving"]
        assert info["weak"] == prev["c4_weak_surviving"]
        for q, old_q in (("cnt","q_cnt"), ("top","q_top"), ("off","q_c4")):
            st = info["codecs"]["leb128"][q]["counts"]
            before = prev["queries"][old_q]
            base = ("oracle","oracle_pbds") if q=="off" else ("membership","active_sweep")
            for plan, old_plan in [base, ("pace","cert"), ("decode","zonemap")]:
                for k in ("candidate_k3_blocks", "decoded_k3_blocks", "decoded_timestamps"):
                    assert st[plan][k] == before[old_plan][k], (name,q,plan,k)
    if divisor==1:
        for q, expected in [("cnt",1619), ("top",1313), ("int",15188), ("off",294)]:
            assert sum(c["codecs"]["leb128"][q]["counts"]["pace"]["decoded_k3_blocks"]
                       for c in d["cohorts"].values()) == expected, q


def parquet(results, mode):
    source = results/f"r75_{mode}.json"
    fixture = results/("pqcheck.json" if mode=="parquet" else "pagecheck.json")
    unit = "chunks_read" if mode=="parquet" else "pages_read"
    d, s = load(source), load(fixture)
    assert set(d["cohorts"]) == FOUR
    assert set(s["cohorts"]) == {"selfcheck"}
    assert (d["rounds"], d["warmups"]) == (21, 3)
    assert (s["rounds"], s["warmups"]) == (2, 1)
    assert d["digests"] == s["digests"]
    if mode == "pages":
        assert all(c["page_size_target_rows"] == 128 for c in d["cohorts"].values())
    for r in s["cohorts"]["selfcheck"]["queries"].values():
        stats = r["diagnostics"]
        if mode=="parquet":
            assert [stats[k][unit] for k in ("full","active","projection")] == [4,3,2]
        else:
            assert stats["projection"][unit] < stats["active"][unit] <= stats["full"][unit]
    check_script(f"check_r75_{mode}.py", source, fixture)
    archive = load(REF/source.name)
    for name, cohort in d["cohorts"].items():
        for q in ("count", "top"):
            ref = archive["cohorts"][name]["queries"][q]
            for plan, result in cohort["queries"][q]["diagnostics"].items():
                for key in (unit, "candidate_visits", "certified_visits", "decoded_visits"):
                    assert result[key] == ref["diagnostics"][plan][key], (name,q,plan,key)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=REF, help="Archive or a fresh run directory")
    args = parser.parse_args()
    if not __debug__ or sys.version_info < (3,10):
        parser.error("Use Python 3.10+ with assertions enabled")
    out = args.results.resolve(strict=True)
    manifests()
    check_script("check_windows.py")
    check_script("check_r75_windows.py")
    disk(out)
    duck(out, "r75_duck.json", 1)
    duck(out, "r75_asym.json", 4)
    parquet(out, "parquet")
    parquet(out, "pages")
    print("PASS. R75 counters, source digests, paired timings and finite checks verified.")


if __name__ == "__main__":
    main()
