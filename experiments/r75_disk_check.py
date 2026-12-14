"""Check the saved disk measurements and exercise the split-group procedure."""
from itertools import combinations
from pathlib import Path
import json
import random
import sys
from r75_disk import ARMS, SIZE, ROOT, paired, partition


def check(ok, why):
    if not ok:
        raise AssertionError(why)


def test_groups():
    n = 0
    for h in range(6):
        for w in range(1, 4):
            for d in range(3):
                ticks = range(-w, h+d+1)
                fs = {t:(min(h,t+w),max(0,t-d),t) for t in ticks}
                for k in range(1,len(ticks)+1):
                    for times in combinations(ticks,k):
                        rows = [fs[t] for t in times]
                        ref = []
                        while rows:
                            p = min(t[0] for t in rows)
                            members = [t for t in rows if t[1] <= p <= t[0]]
                            rows = [t for t in rows if t not in members]
                            ref.append((1,max(t[1] for t in members),p,
                                        tuple(sorted(t[2] for t in members))))
                        check(ref == partition({1:[fs[t] for t in reversed(times)]}), times)
                        n += 1
    print("Greedy partitions verified on", n, "groups")


def main(path, archived=False):
    test_groups()
    raw = json.loads(path.read_bytes())
    meta = raw["meta"]
    for name, result in raw["cases"].items():
        info = result["info"]
        n = info["timed"]
        if archived and name != "nezha":
            def load(m):
                return json.loads((ROOT/"results"/(m+".json")).read_bytes())
            if name=="cptc":
                live, sealed = load("r5_cptc"),load("r5_sealed")
                check(not set(live["manifest"]["draw_order"]).intersection(sealed["manifest"]["draw_order"]),
                      "CPTC alert samples overlap")
                expected = live["store_build"]["upgraded_sha256"]
                check(expected==sealed["native_seal"]["source_main_sha256"], "CPTC store hashes differ")
            else:
                expected = load("r5_stores")["cases"][name]["build"]["upgraded_sha256"]
            check(expected==info["file_sha256"] and info["epochs"]==16, "Not the archived 16-epoch store")
        check(info["matched"] == SIZE[name], "Matched cohort changed")
        check(result["verified"] == n*len(ARMS), "Not all plans verified")
        check(len(set(result["roots"])) == n, "Duplicate or missing alerts")
        if not meta["smoke"]:
            check(n == SIZE[name], "Incomplete cohort")
        counts = result["counts"]
        for k in ("n_edges", "n_groups", "branches", "split_alerts", "b_dir",
                  "block_visits", "fallback_blocks", "fallback_exact_bytes", "fallback_nav_bytes"):
            check(len({counts[a][k] for a in ARMS}) == 1, (name,k))
        if not meta["smoke"] and name != "nezha":
            # Archive-level check independent of the new decoder.
            if name == "cptc":
                receipts = json.loads((ROOT/"results/r5_sealed.json").read_bytes())["receipts"]["P3"]
            else:
                receipts = json.loads((ROOT/"inputs/matched.json").read_bytes())["cases"][name]["receipts"]
            for field,k in [("packets","n_edges"),("groups","n_groups")]:
                check(sum(v[field] for v in receipts.values()) == counts[ARMS[0]][k], (name,k))
            check({int(k) for k,v in receipts.items() if v["packets"]} ==
                  set(result["roots"]), "Matched alert set differs from archive")
        for field in ("exact_blocks","exact_bytes"):
            values = [counts[x][field] for x in ARMS]
            check(values[0]>=values[1]>=values[2] and values[1:3]==values[3:],field)
        check(len({counts[x]["nav_bytes"] for x in ARMS[:3]})==1,"ID control")
        for arm in ARMS[:3]:
            check(counts[arm]["nav_certified_blocks"]==0,"Unexpected inline reads")
        for arm in ARMS[3:]:
            check(counts[arm]["nav_bytes"] <= counts["zone_nav"]["nav_bytes"],"ID volume")
        samples = result["rounds"]
        check([x["round"] for x in samples]==list(range(-meta["warmup"],meta["rounds"])),"Round index")
        rng = random.Random(f"{meta['seed']}-{name}")
        for sample in samples:
            order = list(ARMS)
            rng.shuffle(order)
            check(sample["order"]==order,"Plan order differs")
            check(all(sample["ns"][a]>0 for a in ARMS),"Nonpositive time")
        med, ratio = paired(samples)
        check(med==result["median_ms"] and ratio==result["ratios"], "Statistics differ")
        print(name, n, "matched alerts", counts[ARMS[0]]["n_edges"], "event IDs verified",
              "primary decodes", [counts[x]["exact_blocks"] for x in ARMS],
              "additional decodes", counts[ARMS[0]]["fallback_blocks"])
        for pair, d in ratio.items():
            print(f'  {pair:28s} {d["ratio"]:.4f} [{d["lo"]:.4f},{d["hi"]:.4f}]')
    print("PASS")


if __name__=="__main__":
    main(Path(sys.argv[1]), "--archive" in sys.argv[2:])
