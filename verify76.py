"""Offline verification of all R75 + R76 experiment records, adaptive scan invariants, and Fin-TAQ results."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
REF = ROOT / "results"


def load(path: Path):
    return json.loads(path.read_bytes())


def check_r76():
    # 1. Verify r76_crossover.json adaptive occupancy & latency invariants
    cross = load(REF / "r76_crossover.json")
    assert (cross["N"], cross["B"], cross["C"], cross["seeds"], cross["trials"]) == (1 << 20, 16384, 64, 5, 15)
    by_k = cross["by_K"]
    assert set(by_k) == {"64", "512", "4096", "32768", "131072"}
    for k, rec in by_k.items():
        assert abs(rec["split_pct"] - rec["predicted_split_pct"]) < 1.0, (k, rec)
    # At K=131072 (100% split), adaptive policies eliminate directory overhead on array and LEB128
    assert by_k["131072"]["median_us"]["adapt_arr"] < by_k["131072"]["median_us"]["directory"]
    assert by_k["131072"]["median_us"]["adapt_leb"] < by_k["131072"]["median_us"]["dir_leb"]
    # At K=64 (0.73% split), adaptive policies capture sparse speedups across all three codecs
    assert by_k["64"]["median_us"]["adapt_leb"] * 40.0 < by_k["64"]["median_us"]["scan_leb"]
    assert by_k["64"]["median_us"]["adapt_zstd"] * 100.0 < by_k["64"]["median_us"]["scan_zstd"]

    # 2. Verify r76_pages.json & r76_pagecheck.json source digests and counter invariants
    pages = load(REF / "r76_pages.json")
    chk = load(REF / "r76_pagecheck.json")
    assert pages["digests"] == chk["digests"]
    for name in ("r76_pages.cpp", "r76_pages.py"):
        actual = hashlib.sha256((ROOT / "experiments" / name).read_bytes()).hexdigest()
        assert actual == pages["digests"][name], (name, actual, pages["digests"][name])
    assert set(pages["cohorts"]) == {"caml", "cptc", "nezha", "mta", "fintaq"}
    assert (pages["rounds"], pages["warmups"]) == (21, 3)

    for cname, cohort in pages["cohorts"].items():
        w1, w2 = cohort["window_us"], cohort["event_lookback_us"]
        for q in ("count", "top"):
            qrec = cohort["queries"][q]
            assert qrec["mismatches"] == 0 and qrec["results_checked"] == 5 * 24
            diag = qrec["diagnostics"]
            f, ac, pr, ad = (diag[p] for p in ("full", "active", "projection", "adapt"))
            for k in ("candidate_visits", "candidate_rows", "pages_touched", "compressed_touched"):
                assert f[k] == ac[k] == pr[k] == ad[k], (cname, q, k)
            for k in ("decoded_visits", "pages_read", "compressed_read"):
                assert f[k] >= ac[k] >= pr[k], (cname, q, k)
                assert f[k] >= ad[k] >= pr[k], (cname, q, k)
        if w1 <= w2:
            cdiag = cohort["queries"]["count"]["diagnostics"]
            assert cdiag["active"]["pages_read"] == cdiag["projection"]["pages_read"], cname

    # Fin-TAQ (W1=120s > W2=30s) exhibits both natural count cancellation and first-match page savings
    ft_cnt = pages["cohorts"]["fintaq"]["queries"]["count"]["diagnostics"]
    ft_top = pages["cohorts"]["fintaq"]["queries"]["top"]["diagnostics"]
    assert ft_cnt["projection"]["pages_read"] < ft_cnt["active"]["pages_read"] < ft_cnt["full"]["pages_read"]
    assert ft_top["projection"]["pages_read"] < ft_top["active"]["pages_read"] < ft_top["full"]["pages_read"]
    print("PASS. R76 adaptive crossover, Parquet PACE-Adapt, and Fin-TAQ market records verified.")


def main():
    subprocess.run([sys.executable, "-B", str(ROOT / "verify75.py")], cwd=ROOT, check=True)
    check_r76()


if __name__ == "__main__":
    main()
