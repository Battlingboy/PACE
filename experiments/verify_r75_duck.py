"""Validate and summarize a completed r75_duck.json, without database dependencies."""
import argparse
import csv
import json
from pathlib import Path
import random
import sys

import r75_duck as d


def verify(data, driver_path):
    if not __debug__:
        raise ValueError("Assertions must be enabled")
    assert data["complete"] and data["cohorts"]
    assert data["python_sha256"] == d.sha256_file(driver_path)
    assert data["c_sha256"] == d.sha256_file(driver_path.with_suffix(".c"))
    reps = data["rounds"]
    assert reps >= 3 and data["bootstrap_reps"] == 10000
    order_rng = random.Random(data["seed"]+1)
    rng = random.Random(data["seed"])
    sample = [rng.choices(range(reps),k=reps) for _ in range(data["bootstrap_reps"])]
    rows = []
    for cname, cohort in data["cohorts"].items():
        assert cohort["alerts"] > 0
        assert cohort["w1_us"]//data["w2_divisor"] == cohort["w2_us"]
        assert set(cohort["codecs"]) == set(data["codecs"])
        for codec in data["codecs"]:
            assert cohort[codec+"_bytes"] > 0
            settings = cohort["codecs"][codec]
            assert set(settings) == set(data["queries"])
            for q in data["queries"]:
                t = settings[q]
                baseline = "oracle" if q=="off" else "membership"
                modes = ["decode",baseline,"pace"]
                raw, counts = t["paired_rounds"], t["counts"]
                assert len(raw)==reps and set(modes)==set(counts)
                assert t["validated_rows"]==cohort["alerts"] if q in {"cnt","off"} else t["validated_rows"]>=0
                assert len({m["candidate_bytes"] for m in counts.values()})==1
                assert len({m["candidate_k3_blocks"] for m in counts.values()})==1
                for m in counts:
                    st = counts[m]
                    assert st["candidate_bytes"] >= st["decoded_bytes"] >= 0
                    assert st["candidate_k3_blocks"] >= st["decoded_k3_blocks"] >= 0
                    assert st["decoded_timestamps"] >= 3*st["decoded_k3_blocks"]
                    if m=="decode":
                        assert st["candidate_bytes"] == st["decoded_bytes"]
                        assert st["candidate_k3_blocks"] == st["decoded_k3_blocks"]
                    if codec!="leb128" and "leb128" in data["codecs"]:
                        other = cohort["codecs"]["leb128"][q]
                        assert other["validated_rows"] == t["validated_rows"]
                        for k in st:
                            if not k.endswith("_bytes"):
                                assert st[k]==other["counts"][m][k]
                for rep in range(-3,reps):
                    if rep%3==0:
                        order_rng.shuffle(modes)
                    if rep>=0:
                        assert raw[rep]["order"] == modes[rep%3:]+modes[:rep%3]
                        for m in modes:
                            assert 0<raw[rep][m]["scan_ms"]<=raw[rep][m]["wall_ms"]
                med,effects=d.summarize(modes,raw,sample)
                assert med==t["medians"] and effects==t["baseline_over_pace"]
                if q!="off":
                    for k in ["decoded_k3_blocks","decoded_bytes"]:
                        assert counts[baseline][k] >= counts["pace"][k]
                if q=="cnt" and cohort["w1_us"]+cohort["d1_us"]<=cohort["w2_us"]+cohort["d2_us"]:
                    # Every nonempty window contains a common event tick.
                    assert counts["membership"] == counts["pace"]
                for base in ["decode",baseline]:
                    row = dict(cohort=cname,codec=codec,query=q,base=base,rows=t["validated_rows"])
                    for k in ["decoded_k3_blocks","decoded_bytes","decoded_timestamps"]:
                        row["base_"+k]=counts[base][k]
                        row["pace_"+k]=counts["pace"][k]
                        row["saved_"+k]=counts[base][k]-counts["pace"][k]
                    for k in ["scan_ms","wall_ms"]:
                        row["base_"+k]=med[base][k]
                        row["pace_"+k]=med["pace"][k]
                        r=effects[base][k]
                        row[k+"_speedup"]=r["ratio"]
                        row[k+"_ci_low"],row[k+"_ci_high"]=r["ci95"]
                        row[k+"_delta"]=r["difference_ms"]
                        row[k+"_delta_low"],row[k+"_delta_high"]=r["difference_ci95_ms"]
                    rows.append(row)
    return rows


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file",type=Path)
    ap.add_argument("--csv",type=Path)
    args = ap.parse_args()
    result=json.loads(args.file.read_bytes())
    rows=verify(result,Path(d.__file__))
    if args.csv:
        with args.csv.open("w",newline="",encoding="utf-8") as f:
            writer=csv.DictWriter(f,fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    print("Verified",len(rows),"comparisons over",len(result["cohorts"]),"cohorts.")
    for r in rows:
        if r["base"]=="decode":
            continue
        print("{cohort:14s} {codec:7s} {query:4s} saved {saved_decoded_bytes:10d} bytes "
              "scan {scan_ms_speedup:.3f} [{scan_ms_ci_low:.3f}, {scan_ms_ci_high:.3f}] "
              "query {wall_ms_speedup:.3f} [{wall_ms_ci_low:.3f}, {wall_ms_ci_high:.3f}]".format(**r))
