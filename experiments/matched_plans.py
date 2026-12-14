"""Matched projections, independent enumerator, and native-format SQL store builders."""
from __future__ import annotations

import argparse
import bisect
import csv
import gc
import hashlib
import json
import math
import os
import platform
import random
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from collections import defaultdict
from pathlib import Path

import duckdb

CASES = {
    "ait_fox":      ("submission/cases/ait_fox.sqlite", 999_999),
    "ait_rm":       ("submission/cases/ait_russellmitchell.sqlite", 999_999),
    "caml":         ("fixtures_b/caml.sqlite", 999_999),
    "mta":          ("fixtures_b/mta.sqlite", 0),
    "ait_fox_full": ("submission/cases/ait_fox_full.sqlite", 999_999),
    "ait_rm_full":  ("submission/cases/ait_russellmitchell_full.sqlite", 999_999),
}
DEFAULT_CASES = ("ait_fox", "ait_rm", "caml", "mta", "ait_fox_full", "ait_rm_full")
WINDOW = 30_000_000
def cpu_model_info() -> dict:
    info = {
        "platform": platform.platform(),
        "processor": platform.processor(),
    }
    try:
        out = subprocess.check_output(["lscpu"], text=True, timeout=5)
        for line in out.splitlines():
            if ":" in line:
                k, v = [x.strip() for x in line.split(":", 1)]
                if k in ("Model name", "CPU(s)", "Core(s) per socket", "Socket(s)", "L3 cache"):
                    info[k] = v
    except Exception:
        pass
    if hasattr(os, "sched_getaffinity"):
        try:
            info["cpu_affinity"] = sorted(os.sched_getaffinity(0))
        except Exception:
            pass
    return info


def readonly(path: Path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def hash_records(records):
    digest = hashlib.sha256()
    byte_count = 0
    for rid, raw in records:
        digest.update(struct.pack("<qI", rid, len(raw)))
        digest.update(raw)
        byte_count += len(raw)
    return byte_count, digest.hexdigest()


def group_intersections(intervals):
    groups = {}
    for _, parent, left, right in intervals:
        if parent in groups:
            lo, hi = groups[parent]
            left, right = max(lo, left), min(hi, right)
        groups[parent] = (left, right)
    return [
        (parent, lo, hi) if lo <= hi else (parent, None, None)
        for parent, (lo, hi) in sorted(groups.items())
    ]


def receipt(answer, proj: str):
    logs, edges, intervals, raw_bytes, digest, groups = answer
    if proj == "P1":
        sem_obj = [logs, edges]
    else:
        sem_obj = [logs, edges, intervals, groups]
    semantic = hashlib.sha256(json.dumps(sem_obj, separators=(",", ":")).encode()).hexdigest()
    return dict(
        logs=len(logs),
        packets=len(edges),
        groups=len(groups) if proj != "P1" else 0,
        empty_groups=sum(lo is None for _, lo, _ in groups) if proj != "P1" else 0,
        raw_bytes=raw_bytes if proj == "P3" else 0,
        raw_sha256=digest if proj == "P3" else "",
        semantic_sha256=semantic,
    )


class SourceOracle:
    """Ground-truth three-way intersection enumerator over native immutable fixtures."""
    def __init__(self, db):
        self.db = db
        self.alerts = {}
        self.logs = defaultdict(list)
        self.packets = defaultdict(list)
        for rid, kind, t, h, p, port in db.execute(
            "SELECT id,kind,t,host,peer,port FROM evidence ORDER BY t,id"
        ):
            if kind == "alert":
                self.alerts[rid] = (t, h, p)
            elif kind == "log" and h:
                self.logs[h].append((t, rid, p, port))
            elif kind == "net" and h and p:
                self.packets[h, p].append((t, rid, port))

    def query(self, aid, d, slack, want_raw: bool = True):
        a, host, peer = self.alerts[aid]
        logs = self.logs[host]
        lo = bisect.bisect_left(logs, (a - WINDOW - d,))
        hi = bisect.bisect_left(logs, (a + slack + 1,))
        eligible = [row for row in logs[lo:hi] if peer is None or row[2] == peer]
        lids = sorted(r[1] for r in eligible)
        distinct = set()
        owner = {}
        for s, lid, p, port in eligible:
            key = (s, p, port)
            if not p or key in distinct:
                continue
            distinct.add(key)
            nets = self.packets[host, p]
            start = bisect.bisect_left(nets, (max(s, a - WINDOW) - WINDOW,))
            stop = bisect.bisect_left(nets, (min(s + d, a + slack) + slack + 1,))
            for k in range(start, stop):
                t, nid, nport = nets[k]
                left, right = max(s, a - WINDOW, t - slack), min(s + d, a + slack, t + WINDOW)
                if left <= right and (port is None or port == nport) and nid not in owner:
                    owner[nid] = (lid, left, right)
        intervals = [(nid, *owner[nid]) for nid in sorted(owner)]
        size, dig = 0, ""
        if want_raw:
            ids = sorted([aid, *lids, *owner])

            def records():
                for i in range(0, len(ids), 500):
                    chunk = ids[i:i + 500]
                    marks = ",".join("?" for _ in chunk)
                    yield from self.db.execute(
                        f"SELECT id,raw FROM evidence WHERE id IN ({marks}) ORDER BY id", chunk
                    )

            size, dig = hash_records(records())
        by_parent = defaultdict(list)
        for _, parent, left, right in intervals:
            by_parent[parent].append((left, right))
        groups = []
        for parent, bounds in sorted(by_parent.items()):
            left = max(row[0] for row in bounds)
            right = min(row[1] for row in bounds)
            groups.append((parent, left, right) if left <= right else (parent, None, None))
        return lids, [row[:2] for row in intervals], intervals, size, dig, groups


class DuckWitness:
    """Expert single-statement prepared DuckDB ASOF baseline supporting:
      - `P1` (IDs only — zero payload table touch!)
      - `P2` (IDs + Tight Intervals + C2 — zero payload table touch!)
      - `P3` (Full Raw Evidence Bytes + SHA-256, either `inline=False` separated payload
              or `inline=True` co-located raw bytes on `alert`/`log`/`net` with zero payload JOIN!)
    """
    def __init__(self, path: Path, d: int, slack: int, *, memory_mb: int = 64,
                 threads: int = 1, inline: bool = False):
        self.db = duckdb.connect(
            str(path),
            read_only=True,
            config={"threads": int(threads), "memory_limit": f"{int(memory_mb)}MB"},
        )
        self.inline = inline
        self.d = d
        self.slack = slack
        wild, keyed = self.db.execute(
            "SELECT count(*) FILTER (WHERE port IS NULL), count(port) FROM log WHERE p<>''"
        ).fetchone()

        candidates = []
        for by_port, count in [(False, wild), (True, keyed)]:
            if count:
                port_join = " AND n.port=k.port" if by_port else ""
                pred = "port IS NOT NULL" if by_port else "port IS NULL"
                raw_col = ", n.raw AS raw" if inline else ""
                candidates.append(f"""
                    SELECT n.id, n.t, n.a, k.s, k.lid{raw_col} FROM n ASOF JOIN
                    (SELECT p, port, s, min(id) AS lid FROM l WHERE p<>'' AND {pred}
                     GROUP BY p, port, s) k ON n.p=k.p{port_join} AND n.lower_s<=k.s
                    WHERE k.s<=least(n.t+{WINDOW}, n.a+{slack})
                """)
        union = " UNION ALL ".join(candidates)
        if len(candidates) == 1:
            owners = "SELECT * FROM candidates"
        elif len(candidates) == 2:
            owners = (
                "SELECT * FROM candidates QUALIFY "
                "row_number() OVER (PARTITION BY id ORDER BY s, lid)=1"
            )
        else:
            raise ValueError("No routable log keys in DuckDB fixture")

        n_raw = ", n.raw" if inline else ""
        l_raw = ", l.raw" if inline else ""
        r_raw = ", raw" if inline else ""

        # Single-statement prepared plans (root lookup fused inside CTE `rt` — zero extra round-trips!)
        base_cte = f"""
            WITH rt AS (SELECT id AS aid, h, p, t AS a{r_raw} FROM alert WHERE id=$1),
            l AS MATERIALIZED (
                SELECT l.id, l.p, l.port, l.t AS s{l_raw}
                FROM log l, rt
                WHERE rt.h<>'' AND l.h=rt.h
                  AND l.t BETWEEN rt.a-{WINDOW + d} AND rt.a+{slack}
                  AND (rt.p='' OR l.p=rt.p)
            ),
            n AS (
                SELECT n.id, n.p, n.port, n.t, rt.a AS a,
                       greatest(n.t-{slack}, rt.a-{WINDOW})-{d} AS lower_s{n_raw}
                FROM net n, rt
                WHERE rt.h<>'' AND n.h=rt.h
                  AND EXISTS (SELECT 1 FROM l)
                  AND n.t BETWEEN rt.a-{2 * WINDOW} AND rt.a+{2 * slack}
                  AND (rt.p='' OR n.p=rt.p)
            ),
            candidates AS ({union}),
            owners AS ({owners})
        """

        if not inline:
            self.sql_p1 = base_cte + """
                SELECT id, lid AS par FROM owners
                UNION ALL SELECT id, NULL FROM l
                ORDER BY 1
            """
            self.sql_p2 = base_cte + f"""
                SELECT o.id, o.lid AS par,
                       greatest(o.s, o.t-{slack}, o.a-{WINDOW}) AS lo,
                       least(o.s+{d}, o.t+{WINDOW}, o.a+{slack}) AS hi
                FROM owners o
                UNION ALL SELECT id, NULL, NULL, NULL FROM l
                ORDER BY 1
            """
            self.sql_p3 = base_cte + f"""
                , q AS (
                    SELECT o.id, o.lid AS par,
                           greatest(o.s, o.t-{slack}, o.a-{WINDOW}) AS lo,
                           least(o.s+{d}, o.t+{WINDOW}, o.a+{slack}) AS hi
                    FROM owners o
                    UNION ALL SELECT id, NULL, NULL, NULL FROM l
                    UNION ALL SELECT aid, NULL, NULL, NULL FROM rt
                )
                SELECT q.id, q.par, q.lo, q.hi, payload.raw
                FROM q JOIN payload USING(id)
                ORDER BY q.id
            """
            self.db.execute(f"PREPARE wp1 AS {self.sql_p1}")
            self.db.execute(f"PREPARE wp2 AS {self.sql_p2}")
            self.db.execute(f"PREPARE wp3 AS {self.sql_p3}")
        else:
            self.sql_p3 = base_cte + f"""
                SELECT o.id, o.lid AS par,
                       greatest(o.s, o.t-{slack}, o.a-{WINDOW}) AS lo,
                       least(o.s+{d}, o.t+{WINDOW}, o.a+{slack}) AS hi,
                       o.raw
                FROM owners o
                UNION ALL SELECT id, NULL, NULL, NULL, raw FROM l
                UNION ALL SELECT aid, NULL, NULL, NULL, raw FROM rt
                ORDER BY 1
            """
            self.db.execute(f"PREPARE wp3_inline AS {self.sql_p3}")

    def explain_plan(self, sample_aid: int, proj: str = "P3") -> str:
        sql = self.sql_p3 if (self.inline or proj == "P3") else (self.sql_p1 if proj == "P1" else self.sql_p2)
        bound = sql.replace("$1", str(int(sample_aid)))
        rows = self.db.execute("EXPLAIN " + bound).fetchall()
        return "\n".join(f"{r[0]}:\n{r[1]}" for r in rows)

    def query(self, aid: int, proj: str = "P3"):
        if proj == "P1":
            rows = self.db.execute(f"EXECUTE wp1({int(aid)})").fetchall()
            logs = [i for i, par in rows if par is None]
            edges = [(i, par) for i, par in rows if par is not None]
            return logs, edges, [], 0, "", []
        if proj == "P2":
            rows = self.db.execute(f"EXECUTE wp2({int(aid)})").fetchall()
            logs = [i for i, par, _, _ in rows if par is None]
            intervals = [(i, par, lo, hi) for i, par, lo, hi in rows if par is not None]
            return logs, [r[:2] for r in intervals], intervals, 0, "", group_intersections(intervals)
        stmt = "wp3_inline" if self.inline else "wp3"
        rows = self.db.execute(f"EXECUTE {stmt}({int(aid)})").fetchall()
        logs = [i for i, par, _, _, _ in rows if par is None and i != aid]
        intervals = [(i, par, lo, hi) for i, par, lo, hi, _ in rows if par is not None]
        size, dig = hash_records((row[0], row[4]) for row in rows)
        return logs, [r[:2] for r in intervals], intervals, size, dig, group_intersections(intervals)


def build_duckdb_stores(src, columnar: Path, columnar_inline: Path):
    """Build native-format DuckDB separated-payload (+ 64-pkt zone metadata) AND inline-payload stores."""
    columnar.parent.mkdir(parents=True, exist_ok=True)
    for target, is_inline in [(columnar, False), (columnar_inline, True)]:
        if target.is_file():
            continue
        with tempfile.TemporaryDirectory(dir=target.parent) as scratch:
            tmp = Path(scratch) / "built.duckdb"
            tsv = Path(scratch) / "data.tsv"
            db = duckdb.connect(str(tmp))
            try:
                if not is_inline:
                    for table in ("alert", "log", "net", "payload"):
                        if table == "payload":
                            cur = src.execute("SELECT id,raw FROM evidence ORDER BY id")
                            fields = "{'id':'BIGINT','hexbytes':'VARCHAR'}"
                            columns = "id,from_hex(coalesce(hexbytes,'')) AS raw"
                            ordering = "id"
                            rows = ((rid, raw.hex()) for rid, raw in cur)
                        else:
                            cur = src.execute(
                                "SELECT id,source,coalesce(host,''),coalesce(peer,''),t,port "
                                "FROM evidence WHERE kind=? ORDER BY coalesce(host,''),coalesce(peer,''),t,id",
                                (table,),
                            )
                            fields = (
                                "{'id':'BIGINT','source':'VARCHAR','h':'VARCHAR','p':'VARCHAR',"
                                "'t':'BIGINT','port':'INTEGER'}"
                            )
                            columns = "id,source,coalesce(h,'') AS h,coalesce(p,'') AS p,t,port"
                            ordering = "h,p,t,id"
                            rows = cur
                        with tsv.open("w", newline="", encoding="utf8") as dest:
                            csv.writer(dest, delimiter="\t", lineterminator="\n").writerows(rows)
                        db.execute(
                            f"""CREATE TABLE {table}_raw AS SELECT {columns} FROM read_csv(?,
                                auto_detect=false,header=false,delim='\t',quote='"',escape='"',
                                columns={fields}) ORDER BY {ordering}""",
                            [str(tsv)],
                        )
                        if table == "net":
                            # Assign 64-packet zone ID `g` strictly per `(h, p)` peer!
                            net_rows = []
                            zrows = []
                            cur_hp = None
                            cur_gid = -1
                            buf = []

                            def flush_z(gid_num, hp, items):
                                id_b = struct.pack(f"<{len(items)}q", *(x[0] for x in items))
                                pt_b = struct.pack(f"<{len(items)}i", *(-1 if x[2] is None else x[2] for x in items))
                                zrows.append((gid_num, hp[0], hp[1], items[0][1], items[-1][1], id_b.hex(), pt_b.hex()))

                            for rid, s_v, h_v, p_v, t_v, pt_v in db.execute(
                                "SELECT id, source, h, p, t, port FROM net_raw ORDER BY h, p, t, id"
                            ).fetchall():
                                hp = (h_v, p_v)
                                if hp != cur_hp or len(buf) == 64:
                                    if buf:
                                        flush_z(cur_gid, cur_hp, buf)
                                        buf = []
                                    cur_hp = hp
                                    cur_gid += 1
                                buf.append((rid, t_v, pt_v))
                                net_rows.append((rid, s_v, h_v, p_v, t_v, "" if pt_v is None else pt_v, cur_gid))
                            if buf:
                                flush_z(cur_gid, cur_hp, buf)
                            db.execute("DROP TABLE net_raw")
                            with tsv.open("w", newline="", encoding="utf8") as dest:
                                csv.writer(dest, delimiter="\t", lineterminator="\n").writerows(net_rows)
                            db.execute(
                                """CREATE TABLE net AS
                                   SELECT id, source, coalesce(h,'') AS h, coalesce(p,'') AS p, t, port, g
                                   FROM read_csv(?, auto_detect=false, header=false, delim='\t',
                                       columns={'id':'BIGINT','source':'VARCHAR','h':'VARCHAR','p':'VARCHAR',
                                                't':'BIGINT','port':'INTEGER','g':'BIGINT'})
                                   ORDER BY h, p, t, id""",
                                [str(tsv)],
                            )
                            with tsv.open("w", newline="", encoding="utf8") as dest:
                                csv.writer(dest, delimiter="\t", lineterminator="\n").writerows(zrows)
                            db.execute(
                                """CREATE TABLE net_zones AS
                                   SELECT g, coalesce(h,'') AS h, coalesce(p,'') AS p, lo, hi,
                                          from_hex(ids_hex) AS ids, from_hex(pts_hex) AS ports
                                   FROM read_csv(?, auto_detect=false, header=false, delim='\t',
                                       columns={'g':'BIGINT','h':'VARCHAR','p':'VARCHAR','lo':'BIGINT',
                                                'hi':'BIGINT','ids_hex':'VARCHAR','pts_hex':'VARCHAR'})
                                   ORDER BY h, p, lo, hi""",
                                [str(tsv)],
                            )
                            db.execute("CREATE INDEX net_g_idx ON net(g)")
                        else:
                            db.execute(f"ALTER TABLE {table}_raw RENAME TO {table}")
                    db.execute("CREATE UNIQUE INDEX payload_pk ON payload(id)")
                    db.execute("CREATE UNIQUE INDEX alert_pk ON alert(id)")
                else:
                    # Co-located inline-payload DuckDB schema (no separate `payload` table!)
                    for table in ("alert", "log", "net"):
                        cur = src.execute(
                            "SELECT id,source,coalesce(host,''),coalesce(peer,''),t,port,raw "
                            "FROM evidence WHERE kind=? ORDER BY coalesce(host,''),coalesce(peer,''),t,id",
                            (table,),
                        )
                        rows = ((rid, s, h, p, t, pt, raw.hex()) for rid, s, h, p, t, pt, raw in cur)
                        fields = (
                            "{'id':'BIGINT','source':'VARCHAR','h':'VARCHAR','p':'VARCHAR',"
                            "'t':'BIGINT','port':'INTEGER','hexbytes':'VARCHAR'}"
                        )
                        columns = (
                            "id,source,coalesce(h,'') AS h,coalesce(p,'') AS p,t,port,"
                            "from_hex(coalesce(hexbytes,'')) AS raw"
                        )
                        with tsv.open("w", newline="", encoding="utf8") as dest:
                            csv.writer(dest, delimiter="\t", lineterminator="\n").writerows(rows)
                        db.execute(
                            f"""CREATE TABLE {table} AS SELECT {columns} FROM read_csv(?,
                                auto_detect=false,header=false,delim='\t',quote='"',escape='"',
                                columns={fields}) ORDER BY h,p,t,id""",
                            [str(tsv)],
                        )
                    db.execute("CREATE UNIQUE INDEX alert_pk ON alert(id)")
                db.execute("CHECKPOINT")
            finally:
                db.close()
            os.replace(tmp, target)


def ensure_stores(name: str, src, dest: Path, unified, rebuild: bool, duck_dir: Path | None,
                  n_epochs: int = 16):
    compact = dest / (name + "_sub16_cov.sqlite")
    d_folder = duck_dir or dest
    columnar = d_folder / (name + "_slm.duckdb")
    columnar_inline = d_folder / (name + "_inline.duckdb")

    need_compact = rebuild or not compact.is_file()
    if not need_compact:
        chk = readonly(compact)
        cols = {r[1] for r in chk.execute("PRAGMA table_info(blockchunk)")}
        tcols = {r[1] for r in chk.execute("PRAGMA table_info(textbody)")}
        has_cov = chk.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pkt_cov'").fetchone() is not None
        sg_row = chk.execute("SELECT sub_group FROM store_meta LIMIT 1").fetchone()
        chk.close()
        if "chunk_id" not in cols or "codec" not in tcols or has_cov or not sg_row or sg_row[0] != 4:
            need_compact = True

    if need_compact:
        dest.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest) as temp:
            tables = {r[0] for r in src.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            hdr_sql = (
                "SELECT global_header FROM pcap_object LIMIT 1" if "pcap_object" in tables
                else "SELECT header FROM container LIMIT 1"
            )
            tmp = Path(temp) / "built.sqlite"
            store = unified.create(tmp, src.execute(hdr_sql).fetchone()[0], sub_group=4, use_blockchunk=True)
            # Chronological multi-epoch streaming ingestion (`n_epochs` batches ordered by (t, id))
            all_ev = src.execute(
                "SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t, id"
            ).fetchall()
            batch_sz = max(1, math.ceil(len(all_ev) / max(1, n_epochs)))
            for b_ix in range(0, len(all_ev), batch_sz):
                store.append(f"{name}-ep-{b_ix // batch_sz}", all_ev[b_ix:b_ix + batch_sz])
            store.compact_pages()
            store.close()
            os.replace(tmp, compact)

    if rebuild:
        columnar.unlink(missing_ok=True)
        columnar_inline.unlink(missing_ok=True)
    build_duckdb_stores(src, columnar, columnar_inline)
    return compact, columnar, columnar_inline
