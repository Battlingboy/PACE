"""Rebuild both layouts from a native SQLite corpus and validate exact answers against a separate oracle."""
import argparse
import bisect
import hashlib
import itertools
import json
import math
import random
import sqlite3
import statistics
import struct
import time
from collections import defaultdict
from pathlib import Path
from engine import WINDOW, build, connect, query

ROOT=Path(__file__).resolve().parent
MASK=(1<<63)-1

class Truth:
    def __init__(self,src):
        self.db=sqlite3.connect(f'file:{src}?mode=ro',uri=True)
        self.logs=defaultdict(list)
        self.net=defaultdict(list)
        self.alert={}
        for i,k,h,p,t,port in self.db.execute('select id,kind,host,peer,t,port from evidence order by t,id'):
            if k=='log' and h:self.logs[h].append((t,i,p,port))
            elif k=='net' and h and p:self.net[h,p].append((t,i,port))
            elif k=='alert':self.alert[i]=(t,h,p)

    def expected(self,aid,context,forward=False):
        t,h,p=self.alert[aid]
        all_logs=self.logs[h]
        l=bisect.bisect_left(all_logs,((t if forward else t-WINDOW),))
        r=bisect.bisect_left(all_logs,((t+WINDOW if forward else t)+1,))
        logs=[row for row in all_logs[l:r] if not p or row[2]==p]
        by=defaultdict(lambda:defaultdict(list))
        for lt,i,peer,port in logs:
            if peer:by[peer][port].append((lt,i))
        edges=[]
        for peer,ports in by.items():
            rows=self.net[h,peer]
            start=bisect.bisect_left(rows,((t if forward else t-2*WINDOW),))
            stop=bisect.bisect_left(rows,(t+(2*WINDOW if forward else WINDOW if context else 0)+1,))
            for nt,ni,np in rows[start:stop]:
                lower=nt-WINDOW if context or forward else nt
                upper=nt if forward else nt+WINDOW
                best=None
                for service in {np,None}:
                    matched=ports.get(service,[])
                    ix=bisect.bisect_left(matched,(lower,))
                    if ix<len(matched) and matched[ix][0]<=upper:
                        cand=matched[ix]
                        if best is None or cand<best:best=cand
                if best:edges.append((ni,best[1]))
        lids=sorted(r[1] for r in logs)
        edges.sort()
        ids=sorted([aid]+lids+[x[0] for x in edges])
        digest=hashlib.sha256()
        size=0
        for ix in range(0,len(ids),500):
            sub=ids[ix:ix+500]
            qs=','.join('?' for _ in sub)
            for i,data in self.db.execute(f'select id,raw from evidence where id in ({qs}) order by id',sub):
                digest.update(struct.pack('<qI',i,len(data)))
                digest.update(data)
                size+=len(data)
        return lids,edges,size,digest.hexdigest()

def qtile(values,p):
    return sorted(values)[math.ceil(len(values)*p)-1]

def run(src,name,n,reps,rebuild):
    truth=Truth(src)
    ids=sorted(truth.alert,key=lambda i:hashlib.sha256(f'{name}/{i}'.encode()).digest())[:n]
    if not ids:raise ValueError(f'no real alert seeds in {name}')
    out=ROOT/'results'/name
    out.mkdir(parents=True,exist_ok=True)
    stores=ROOT/'stores'
    stores.mkdir(exist_ok=True)
    plans={}
    builds={}
    for layout in ('row','rowz','pack'):
        target=stores/f'{name}-{layout}.sqlite'
        receipt=out/f'{layout}-build.json'
        if rebuild or not target.exists() or not receipt.exists():
            builds[layout]=build(src,target,layout)
            receipt.write_text(json.dumps(builds[layout],indent=2))
        else:builds[layout]=json.loads(receipt.read_text())
        plans[layout]=connect(target)
    counts=dict(truth.db.execute('select kind,count(*) from evidence group by kind'))
    rng=random.Random(43019)
    logs=[]
    for aid in ids:
        for context in (False,True):
            expected=truth.expected(aid,context)
            for raw in (False,True):
                for rep in range(reps):
                    order=list(plans);rng.shuffle(order)
                    for layout in order:
                        db=plans[layout]
                        start=time.perf_counter_ns()
                        db.execute('begin')
                        observed=query(db,layout,aid,context,raw)
                        db.commit()
                        us=(time.perf_counter_ns()-start)/1000
                        assert observed[:2]==expected[:2] and (not raw or observed[2:]==expected[2:]),(name,aid,layout)
                        logs.append(dict(aid=aid,context=context,raw=raw,rep=rep,layout=layout,us=us,
                                         logs=len(expected[0]),net=len(expected[1]),bytes=observed[2]))
    with (out/'queries.jsonl').open('w') as f:
        for item in logs:f.write(json.dumps(item)+'\n')
    summary=[]
    for context,raw in itertools.product((False,True),repeat=2):
        for layout in plans:
            q=[x for x in logs if (x['context'],x['raw'],x['layout'])==(context,raw,layout)]
            once=[x for x in q if x['rep']==0]
            times=[x['us'] for x in q]
            pos=[x['us'] for x in q if x['net']]
            summary.append(dict(layout=layout,context=context,raw=raw,nonempty_chains=sum(bool(x['net']) for x in once),
                 logs=sum(x['logs'] for x in once),net=sum(x['net'] for x in once),bytes=sum(x['bytes'] for x in once),
                 p50_us=statistics.median(times),p95_us=qtile(times,.95),
                 positive_p95_us=qtile(pos,.95) if pos else None))
    from engine import resolve
    # Returned IDs continue to retrieve exact bodies when reopened without the query's in-memory locators.
    for layout,db in plans.items():
        for kind in ('alert','log','net'):
            for rid,body in truth.db.execute('select id,raw from evidence where kind=? order by id limit 16',(kind,)):
                assert resolve(db,layout,rid)==body
        db.close()
    obj=dict(corpus=name,source=str(src),rows=counts,seeds=len(ids),checks=len(logs),build=builds,results=summary,
             sqlite=sqlite3.sqlite_version,median_unique='hash sample by source ID independent of outputs')
    (out/'summary.json').write_text(json.dumps(obj,indent=2))
    print(name,counts,len(ids),summary[0]['nonempty_chains'],builds,flush=True)
if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('src',type=Path)
    ap.add_argument('name')
    ap.add_argument('--n',type=int,default=96)
    ap.add_argument('--reps',type=int,default=3)
    ap.add_argument('--rebuild',action='store_true')
    a=ap.parse_args()
    run(a.src.resolve(),a.name,a.n,a.reps,a.rebuild)
