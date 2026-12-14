"""CPTC 2018 deployment transfer: source-clock-specific C1/P3 and complete event bytes."""
import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import statistics
import sys
import tempfile
import time

W, D = 30_000_000, 1_000_000
WIDTH = {"apache_error": 0, "linux_secure": 999_999}
PLANS = ("sweep", "separated", "inline")


def stable(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def hash_file(path):
    d = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1024*1024), b""):
            d.update(chunk)
    return d.hexdigest()


class Corpus:
    def __init__(self, src):
        self.db = src
        self.alerts, self.log_info = {}, {}
        self.logs, self.net = defaultdict(list), defaultdict(list)
        self.net_times = defaultdict(list)
        self.counts = Counter()
        for i, kind, source, t, h, p, port in src.execute(
                "SELECT id,kind,source,t,host,peer,port FROM evidence ORDER BY t,id"):
            self.counts[source] += 1
            if kind == "alert":
                self.alerts[i] = (t, h, p)
            elif kind == "log":
                precision = WIDTH[source]
                if source == "linux_secure" and t % 1_000_000:
                    raise ValueError("syslog source timestamp is not whole seconds")
                self.log_info[i] = (t,h,p,port,precision)
                if h:
                    self.logs[h].append((t,i))
            elif kind == "net" and h and p:
                self.net[h,p].append((t,i,port))
                self.net_times[h,p,"any"].append(t)
                self.net_times[h,p,port].append(t)

    def eligible(self, aid):
        a,h,p = self.alerts[aid]
        logs = self.logs.get(h, ())
        lo = bisect.bisect_left(logs, (a-W-max(WIDTH.values()),))
        hi = bisect.bisect_left(logs, (a+D+1,))
        for s,i in logs[lo:hi]:
            _,_,lp,port,d = self.log_info[i]
            if (not p or lp == p) and s+d >= a-W:
                yield s,i,lp,port,d

    def positive(self, aid):
        a,h,_ = self.alerts[aid]
        for s,_,p,port,d in self.eligible(aid):
            if not p:
                continue
            ticks = self.net_times.get((h,p,port if port is not None else "any"), ())
            ix = bisect.bisect_left(ticks, max(s,a-W)-W)
            if ix < len(ticks) and ticks[ix] <= min(s+d,a+D)+D:
                return True
        return False

    def answer(self, aid):
        from matched_plans import group_intersections, hash_records
        a,h,_ = self.alerts[aid]
        owners, logs = {}, []
        for s,lid,p,port,d in self.eligible(aid):
            logs.append(lid)
            if not p:
                continue
            rows = self.net.get((h,p), ())
            # Enumerate individually clipped triples in chronological parent order.
            lo = bisect.bisect_left(rows, (max(s,a-W)-W,))
            hi = bisect.bisect_left(rows, (min(s+d,a+D)+D+1,))
            for t,nid,nport in rows[lo:hi]:
                lower, upper = max(s,a-W,t-D), min(s+d,a+D,t+W)
                if lower <= upper and (port is None or port == nport):
                    owners.setdefault(nid, (lid,lower,upper))
        intervals = [(i,*owners[i]) for i in sorted(owners)]
        ids = sorted([aid, *logs, *owners])
        def bodies():
            for start in range(0,len(ids),500):
                chunk = ids[start:start+500]
                marks = ",".join("?" for _ in chunk)
                yield from self.db.execute(f"SELECT id,raw FROM evidence WHERE id IN ({marks}) ORDER BY id",chunk)
        nbytes,digest = hash_records(bodies())
        return sorted(logs), [r[:2] for r in intervals], intervals, nbytes, digest, group_intersections(intervals)


def build_stores(src, dest, store_type, source_sha):
    from matched_plans import build_duckdb_stores
    dest.mkdir(parents=True,exist_ok=True)
    compact, side, inline = [dest / p for p in ("cptc.sqlite","cptc_separated.duckdb","cptc_inline.duckdb")]
    marker=dest/"source.sha256"
    if marker.is_file() and marker.read_text().strip()!=source_sha:
        raise RuntimeError("Existing store directory was built from another input")
    if not marker.exists():
        if any(p.exists() for p in (compact,side,inline)):
            raise RuntimeError("Existing stores have no source hash marker; supply a new output directory")
        marker.write_text(source_sha+"\n")
    if not compact.is_file():
        with tempfile.TemporaryDirectory(dir=dest) as td:
            temp=Path(td)/"cptc.sqlite"
            st=store_type.create(temp, b"", sub_group=4, use_blockchunk=True)
            try:
                rows=src.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id")
                size=math.ceil(src.execute("SELECT count(*) FROM evidence").fetchone()[0]/16)
                index=0
                while batch:=rows.fetchmany(size):
                    st.append(f"cptc-{index}",batch)
                    index+=1
                st.compact_pages()
            finally:
                st.close()
            temp.replace(compact)
    build_duckdb_stores(src,side,inline)
    return compact,side,inline


def duck_plan(path,inline):
    """Specialize ASOF independently by source width and wildcard/bound port, then merge winners."""
    import duckdb
    from matched_plans import DuckWitness
    from types import SimpleNamespace
    db=duckdb.connect(str(path),read_only=True,config={"threads":1,"memory_limit":"67108864B"})
    branches=[]
    for source, bound in db.execute("SELECT DISTINCT source, (port IS NOT NULL) FROM log WHERE p<>'' ORDER BY 1,2").fetchall():
        width=WIDTH[source]
        port_condition="n.port=k.port AND " if bound else ""
        port_filter="port IS NOT NULL" if bound else "port IS NULL"
        body=",n.raw" if inline else ""
        branches.append(f"""SELECT n.id,n.t,n.a,k.s,k.lid,{width}::BIGINT AS d{body}
          FROM n ASOF JOIN (SELECT p,port,s,min(id) AS lid FROM l WHERE p<>''
               AND source='{source}' AND {port_filter} GROUP BY p,port,s) k
          ON n.p=k.p AND {port_condition} n.lower_bound-{width}<=k.s
          WHERE k.s<=least(n.t+{W}, n.a+{D})""")
    source_width="CASE WHEN l.source='linux_secure' THEN 999999 ELSE 0 END"
    raw=lambda alias: f",{alias}.raw" if inline else ""
    sql=f"""WITH r AS (SELECT id AS aid,t AS a,h,p{',raw' if inline else ''} FROM alert WHERE id=$1),
      l AS MATERIALIZED (SELECT l.id,l.source,l.p,l.port,l.t AS s{raw('l')} FROM log l,r
        WHERE r.h<>'' AND l.h=r.h AND (r.p='' OR l.p=r.p) AND l.t BETWEEN r.a-{W+999999} AND r.a+{D}
          AND l.t+({source_width})>=r.a-{W}),
      n AS (SELECT n.id,n.t,n.p,n.port,r.a,greatest(n.t-{D}, r.a-{W}) AS lower_bound{raw('n')}
        FROM net n,r WHERE r.h<>'' AND n.h=r.h AND (r.p='' OR n.p=r.p) AND EXISTS(SELECT 1 FROM l)
          AND n.t BETWEEN r.a-{2*W} AND r.a+{2*D}),
      candidates AS ({' UNION ALL '.join(branches)}),
      owners AS (SELECT * FROM candidates QUALIFY row_number() OVER(PARTITION BY id ORDER BY s,lid)=1),
      q AS (SELECT o.id,o.lid AS par,greatest(o.s,o.t-{D},o.a-{W}) AS lo,
        least(o.s+o.d,o.t+{W},o.a+{D}) AS hi{raw('o')} FROM owners o
        UNION ALL SELECT id,NULL,NULL,NULL{',raw' if inline else ''} FROM l
        UNION ALL SELECT aid,NULL,NULL,NULL{',raw' if inline else ''} FROM r)
      """+("SELECT * FROM q ORDER BY id" if inline else
             "SELECT q.id,q.par,q.lo,q.hi,payload.raw FROM q JOIN payload USING(id) ORDER BY q.id")
    db.execute("PREPARE "+("wp3_inline" if inline else "wp3")+" AS "+sql)
    adapter=SimpleNamespace(db=db,inline=inline)
    return db, lambda aid:DuckWitness.query(adapter,aid,"P3"), sql
