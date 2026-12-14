"""Check saved reader results without loading any trace or compiled library."""
import hashlib
import json
import math
import random
import sys
from pathlib import Path
from statistics import median

HERE=Path(__file__).resolve().parent
DEFAULTS={"caml":(48,15_853_979_660),"cptc":(512,1_376_521),"nezha":(256,47_467_080),"mta":(48,481_647)}
PLANS=["full","active","projection","duckdb"]
def check(path):
    d=json.loads(path.read_bytes())
    n,w=d["rounds"],d["warmups"]
    assert n>0 and w>=0
    for f in ("r75_parquet.cpp","r75_parquet.py","r19_parquet_portability.py"):
        assert d["digests"][f]==hashlib.sha256((HERE/f).read_bytes()).hexdigest(),f
    print(path.name,n,"rounds",w,"warmups")
    print("cohort query | times in ms (full/active/projection/SQL) | unique chunks read | compressed bytes avoided vs full | active/projection 95% CI")
    for name,c in d["cohorts"].items():
        equal=c['window_us']==c['event_lookback_us']
        if name in DEFAULTS:
            assert c['alerts']==DEFAULTS[name][0]
            if equal:assert c['pair_count']==DEFAULTS[name][1]
        for qid,q in enumerate(("count","top")):
            r=c["queries"][q]
            assert r['mismatches']==0 and r['results_checked']==4*(n+w)
            assert r['orders']==[PLANS[i%4:]+PLANS[:i%4] for i in range(n)]
            if q=="count":assert r['reference_rows']==c['alerts']
            ds=r["diagnostics"]
            if equal and q=="count":assert ds["active"]==ds["projection"]
            for m in ds.values():
                assert m["candidate_visits"]==m["certified_visits"]+m["decoded_visits"]
                assert m["chunks_read"]<=m["chunks_touched"]<=c["row_groups"]
                assert m["compressed_read"]+m["compressed_saved"]==m["compressed_touched"]
            for key in ("compressed_read","decoded_visits","chunks_read"):
                assert ds["full"][key]>=ds["active"][key]>=ds["projection"][key]
            times={}
            for plan in PLANS:
                seq=r["rounds"][plan]
                assert len(seq)==n
                times[plan]=[row["wall_ms"] for row in seq]
                for field,val in r['median_ms'][plan].items():
                    assert math.isclose(median(x[field] for x in seq),val)
            for plan in ("active","full","duckdb"):
                a,b=times[plan],times["projection"]
                ci=r["ratios"][plan+"_over_projection"]["wall_ms"]
                gen=random.Random(7511+qid)
                v=[]
                for _ in range(10_000):
                    idx=gen.choices(range(n),k=n)
                    v.append(median(a[j] for j in idx)/median(b[j] for j in idx))
                v.sort()
                assert math.isclose(median(a)/median(b),ci['ratio'])
                assert math.isclose(v[249],ci['lo']) and math.isclose(v[9749],ci['hi'])
            ci=r["ratios"]["active_over_projection"]["wall_ms"]
            print(name,q,"|", "/".join(f"{median(times[p]):.4f}" for p in PLANS),"|",
                  "/".join(str(ds[p]["chunks_read"]) for p in PLANS[:3]),"|",
                  ds["projection"]["compressed_saved"],"|",
                  f"{ci['ratio']:.3f} [{ci['lo']:.3f}, {ci['hi']:.3f}]")
    print("PASS")
if __name__=="__main__":
    if not __debug__ or len(sys.argv)<2:raise SystemExit("Run python check_r75_parquet.py pq.json [more files]")
    for source in sys.argv[1:]:check(Path(source))
