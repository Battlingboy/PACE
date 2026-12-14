"""CPTC transfer control with two indexed SQLite plans, verified against the frozen P3 cohort."""
import argparse
from contextlib import closing, ExitStack
import json
import os
from pathlib import Path
import platform
import random
import sqlite3
import statistics
import sys
import tempfile
import time

from cptc_transfer import W, D, WIDTH, hash_file

PLANS = ("range_join","index_first","sweep","separated","inline")


def build(source, path, source_hash, widths=None):
    if path.exists():
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)) as db:
            if db.execute("SELECT source_hash FROM provenance").fetchone() != (source_hash,):
                raise ValueError("Existing B-tree fixture uses different data")
        return
    wmap = WIDTH if widths is None else dict(widths)
    if not wmap:
        d_expr = "0"
    else:
        clauses = []
        for k, v in sorted(wmap.items()):
            if type(v) is not int or not 0 <= v <= 999_999:
                raise ValueError(f"Unsupported source width for B-tree baseline: {k}={v}")
            esc = k.replace("'", "''")
            clauses.append(f"WHEN '{esc}' THEN {v}")
        d_expr = f"CASE source {' '.join(clauses)} END"
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        new=Path(tmp)/"control.sqlite"
        with closing(sqlite3.connect(new.resolve().as_uri(),uri=True)) as db:
            db.execute("ATTACH DATABASE ? AS src",(source.resolve().as_uri()+"?mode=ro",))
            db.executescript(f"""
            PRAGMA page_size=4096;
            CREATE TABLE provenance(source_hash TEXT NOT NULL);
            CREATE TABLE alarm(id INTEGER PRIMARY KEY,t INTEGER,h TEXT,p TEXT);
            CREATE TABLE log(id INTEGER PRIMARY KEY,t INTEGER,h TEXT,p TEXT,port INTEGER,d INTEGER);
            CREATE TABLE net(id INTEGER PRIMARY KEY,t INTEGER,h TEXT,p TEXT,port INTEGER);
            CREATE TABLE payload(id INTEGER PRIMARY KEY,raw BLOB NOT NULL);
            INSERT INTO alarm SELECT id,t,coalesce(host,''),coalesce(peer,'') FROM src.evidence WHERE kind='alert';
            INSERT INTO log SELECT id,t,coalesce(host,''),coalesce(peer,''),port,
                {d_expr}
                FROM src.evidence WHERE kind='log';
            INSERT INTO net SELECT id,t,coalesce(host,''),coalesce(peer,''),port FROM src.evidence WHERE kind='net';
            INSERT INTO payload SELECT id,raw FROM src.evidence ORDER BY id;
            CREATE INDEX log_hp_time ON log(h,p,t,id,d,port);
            CREATE INDEX log_h_time ON log(h,t,id,p,d,port);
            CREATE INDEX net_hp_time ON net(h,p,t,id,port);
            CREATE INDEX net_hpp_time ON net(h,p,port,t,id);
            ANALYZE main;
            """)
            if db.execute("SELECT count(*) FROM log WHERE d IS NULL").fetchone()[0]:
                raise ValueError("Unknown source precision")
            db.execute("INSERT INTO provenance VALUES(?)",(source_hash,))
            db.commit()
        new.replace(path)


def indexed_sql(strategy):
    # Separate the exact-peer and wildcard-root scans to preserve the leading index prefix.
    scans=[]
    for index,cond in (("log_hp_time","r.p<>'' AND x.p=r.p"),("log_h_time","r.p=''")):
        scans.append(f"""SELECT x.id AS lid,x.t AS s,x.p,x.port,x.d,r.h,r.a FROM r
            CROSS JOIN log x INDEXED BY {index}
            WHERE r.h<>'' AND {cond} AND x.h=r.h
              AND x.t BETWEEN r.a-{W+999999} AND r.a+{D} AND x.t+x.d>=r.a-{W}""")
    start = f"""WITH r AS MATERIALIZED (SELECT id AS aid,t AS a,h,p FROM alarm WHERE id=?),
            eligible AS MATERIALIZED ({' UNION ALL '.join(scans)}),"""
    if strategy == "range_join":
        paths=[]
        for idx,condition in (("net_hpp_time","l.port IS NOT NULL AND n.port=l.port"),("net_hp_time","l.port IS NULL")):
            paths.append(f"""SELECT n.id,l.lid,l.s,n.t,l.a,l.d
              FROM eligible l CROSS JOIN net n INDEXED BY {idx}
              WHERE l.p<>'' AND {condition} AND n.h=l.h AND n.p=l.p
                AND n.t BETWEEN max(l.s,l.a-{W})-{W} AND min(l.s+l.d,l.a+{D})+{D}""")
        core=f"""paths AS ({' UNION ALL '.join(paths)}),
          ranked AS (SELECT *, row_number() OVER (PARTITION BY id ORDER BY s,lid) AS rn FROM paths),
          owners AS (SELECT id,lid,s,t,a,d FROM ranked WHERE rn=1),"""
    else:
        # A group with a single bound port admits a tighter network index. The
        # candidate packet is visited just once before its earliest-parent probe.
        nets=[]
        for idx,condition in (("net_hpp_time","g.only_port IS NOT NULL AND n.port=g.only_port"),
                              ("net_hp_time","g.only_port IS NULL")):
            nets.append(f"""SELECT n.id,n.t,n.port,g.a,g.h,g.p FROM g CROSS JOIN net n INDEXED BY {idx}
              WHERE {condition} AND n.h=g.h AND n.p=g.p AND n.t BETWEEN g.lo AND g.hi""")
        core=f"""g AS MATERIALIZED (
            SELECT h,p,a,min(max(s,a-{W}))-{W} AS lo,max(min(s+d,a+{D}))+{D} AS hi,
             CASE WHEN count(port)=count(*) AND min(port)=max(port) THEN min(port) END AS only_port
            FROM eligible WHERE p<>'' GROUP BY h,p,a),
          packets AS ({' UNION ALL '.join(nets)}),
          chosen AS MATERIALIZED (
            SELECT n.id,n.t,n.a,(SELECT x.id FROM log x INDEXED BY log_hp_time
             WHERE x.h=n.h AND x.p=n.p AND (x.port IS NULL OR x.port=n.port)
               AND x.t BETWEEN max(n.a-{W},n.t-{D})-999999 AND min(n.a+{D},n.t+{W})
               AND x.t+x.d>=max(n.a-{W},n.t-{D}) ORDER BY x.t,x.id LIMIT 1) AS lid
            FROM packets n),
          owners AS (SELECT o.id,o.lid,x.t AS s,o.t,o.a,x.d FROM chosen o
                     CROSS JOIN log x WHERE o.lid IS NOT NULL AND x.id=o.lid),"""
    tail=f"""q AS (SELECT id,lid AS par,max(s,t-{D},a-{W}) AS lo,min(s+d,t+{W},a+{D}) AS hi FROM owners
                    UNION ALL SELECT lid,NULL,NULL,NULL FROM eligible UNION ALL SELECT aid,NULL,NULL,NULL FROM r)
              SELECT q.id,q.par,q.lo,q.hi,b.raw FROM q CROSS JOIN payload b WHERE q.id=b.id ORDER BY q.id"""
    return start+core+tail
