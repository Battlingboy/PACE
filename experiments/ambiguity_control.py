"""Evaluate ambiguous HTTP-key lookups on BOTS under frozen temporal parameters.

Real IIS rows have no shared request ID. The separate blinded EVE replay uses
actual alert, HTTP and Stream records. Only the scorer joins native EVE IDs.
The replay coarsens the EVE HTTP clock and hides its client port and identifiers.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import platform
import sqlite3
import sys
from tempfile import TemporaryDirectory

HOST = "192.168.250.70"
W = 300_000_000
D = 1_000_000
WIDTH = 999_999


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def key_and_port(row):
    if row["src"] == HOST:
        parts = (row["src"], row["dst"], row["sp"], row["method"], row["uri"])
        port = row["dp"]
    else:
        parts = (row["dst"], row["src"], row["dp"], row["method"], row["uri"])
        port = row["sp"]
    return http_key(parts), port


def http_key(parts):
    if parts[0] != HOST or parts[2] != 80 or None in parts:
        return None
    return json.dumps(parts, separators=(",", ":"))


def tx_id(row):
    fields = (row["proto"], row["flow"], row["tx"], row["src"], row["sp"], row["dst"], row["dp"])
    if None in fields:
        return None
    return fields[:3] + tuple(sorted((fields[3:5], fields[5:7])))


def response_fingerprint(row):
    fields = tuple(row[k] for k in ("src", "sp", "dst", "dp", "method", "uri", "status", "size"))
    return fields if None not in fields and fields[-1] > 0 else None


def sources(path, day):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        tables = {}
        for table in ("eve", "stream", "iis"):
            sql = f"select * from {table}"
            tables[table] = list(db.execute(sql + (" where date_hr=?" if day else ""), (day,) if day else ()))
        columns = {t: [r[1] for r in db.execute(f"pragma table_info({t})")] for t in tables}
    alerts, http = [], []
    for row in tables["eve"]:
        if row["type"] == "http":
            http.append(row)
        elif row["type"] == "alert":
            server, port = (row["src"], row["sp"]) if row["src"] == HOST else (row["dst"], row["dp"])
            if (server, port) == (HOST, 80):
                alerts.append(row)
    return alerts, http, tables["stream"], tables["iis"], columns


def labels(alerts, http, streams):
    by_tx, by_signature = defaultdict(list), defaultdict(list)
    eve_signatures = Counter()
    for r in http:
        tx = tx_id(r)
        if tx is not None:
            by_tx[tx].append(r)
        sig = response_fingerprint(r)
        if r["proto"] == "TCP" and sig is not None:
            eve_signatures[sig] += 1
    for r in streams:
        sig = response_fingerprint(r)
        if sig is not None:
            by_signature[sig].append(r["loc"])
    truth = {}
    for r in alerts:
        rows = by_tx.get(tx_id(r), ())
        parent = rows[0] if len(rows) == 1 else None
        net = None
        if parent is not None and parent["proto"] == "TCP":
            sig = response_fingerprint(parent)
            if sig is not None and eve_signatures[sig] == 1 and len(by_signature[sig]) == 1:
                net = by_signature[sig][0]
        truth[r["loc"]] = (parent, net)
    return truth


@dataclass(frozen=True)
class Lookup:
    loc: int
    t: int
    key: str | None
    port: int | None


def populate(alerts, streams, logs, surface, directory, store_class):
    # Preserve publisher locator order within each role for canonical tie breaks.
    # The compact store enforces a single identity space across the three roles.
    queries = [Lookup(r["loc"], r["t"], *key_and_port(r)) for r in alerts]
    net_rows, log_rows = [], []
    for r in streams:
        k, cp = key_and_port(r)
        if k is not None and cp is not None and r["status"] is not None:
            net_rows.append((r["loc"], k, cp, r["end"], r["status"]))
    for r in logs:
        if surface == "iis":
            k = http_key((r["dst"], r["src"], r["dp"], r["method"], r["uri"]))
            s = r["t"]
        else:
            k, _ = key_and_port(r)
            s = r["t"] // 1_000_000 * 1_000_000
        if k is not None and r["status"] is not None:
            log_rows.append((r["loc"], k, s, r["status"]))
    net_rows.sort()
    log_rows.sort()
    sql = sqlite3.connect(":memory:")
    sql.executescript("""
        create table n(id integer primary key,k text,cp integer,t integer,st integer);
        create table l(id integer primary key,k text,s integer,st integer);
        create index n_by_root on n(k,cp,t);
        create index l_by_root on l(k,st,s,id);
    """)
    sql.executemany("insert into n values(?,?,?,?,?)", net_rows)
    sql.executemany("insert into l values(?,?,?,?)", log_rows)
    net_ids = {r[0]: i + 1 for i, r in enumerate(net_rows)}
    log_ids = {r[0]: i + len(net_rows) + 1 for i, r in enumerate(log_rows)}
    root_ids = {q.loc: i + len(net_rows) + len(log_rows) + 1 for i, q in enumerate(queries)}
    data = ([(net_ids[nid], "net", "stream", t, str(st), k, cp, b"x") for nid, k, cp, t, st in net_rows] +
            [(log_ids[lid], "log", "log", s, str(st), k, None, b"x") for lid, k, s, st in log_rows] +
            [(root_ids[q.loc], "alert", "ids", q.t, None, q.key or "", None, b"x") for q in queries])
    path = directory / (surface + ".sqlite")
    writer = store_class.create(path)
    try:
        writer.append("coarsened" if surface == "eve" else "original", data)
    finally:
        writer.close()
    store = store_class.open(path, use_native=True)
    if not store.native_enabled:
        raise RuntimeError("The differential control requires the native C11 engine")
    native_map = ({v: k for k, v in net_ids.items()}, {v: k for k, v in log_ids.items()},
                  {i: (cp, t) for i, _, cp, t, _ in net_rows}, root_ids)
    return queries, sql, store, native_map


def predictions(q, db, store, native_map):
    # Both the ordinary two-hop query and C1 use the same status, HTTP key,
    # client port, lookback and slack. A final nearest-Stream tie break is common.
    empty = (None, None)
    key = q.key
    port = q.port
    a = q.t
    methods = {}
    net = db.execute("""select id,st from n where k=? and cp=? and t between ? and ?
                        order by abs(t-?),id limit 1""", (key, port, a-W, a+D, a)).fetchone()
    unique = []
    if net:
        unique = db.execute("select id from l where k=? and st=? limit 2", (key, net[1])).fetchall()
    methods["unique_key_status"] = (net[0] if net else None, unique[0][0] if len(unique) == 1 else None)
    # Include every pair eligible for independent copies of the coarse clock.
    # A preliminary n bound follows from the two hop constraints and WIDTH.
    rows = db.execute("""
        select n.id,n.t,l.id,l.s,
               max(l.s,?,n.t-?) <= min(l.s+?,?,n.t+?) as common_instant
          from n join l on n.k=l.k and n.st=l.st
         where n.k=? and n.cp=? and n.t between ? and ?
           and l.s between ? and ? and l.s between n.t-? and n.t+?
         order by abs(n.t-?),n.id,l.s,l.id
        """, (a-W, D, WIDTH, a+D, W, key, port, a-2*W-WIDTH, a+2*D+WIDTH,
              a-W-WIDTH, a+D, D+WIDTH, W, a))
    ind_first = shared_first = closest = None
    first_net_parents = 0
    candidates = {"two_hop": 0, "c1": 0}
    sql_edges = {}
    for nid, nt, lid, s, common in rows:
        candidates["two_hop"] += 1
        if ind_first is None:
            ind_first = (nid, lid)
        if not common:
            continue
        candidates["c1"] += 1
        sql_edges.setdefault(nid, lid)
        if shared_first is None:
            shared_first = (nid, lid)
        if nid == shared_first[0]:
            first_net_parents += 1
            rank = (abs(2*nt-2*s-WIDTH), lid)
            if closest is None or rank < closest:
                closest = rank
    methods["two_hop_earliest"] = ind_first or empty
    methods["sql_c1_earliest"] = shared_first or empty
    methods["sql_c1_nearest_midpoint"] = (shared_first[0], closest[1]) if closest else empty
    methods["c1_singleton"] = ((shared_first[0], shared_first[1] if first_net_parents == 1 else None)
                               if shared_first else empty)
    nmap, lmap, ports, roots = native_map
    # Filtering the client port after per-packet ownership leaves that ownership
    # unchanged. It masks a field absent from the server-side log representation.
    _, edges, *_ = store.query(roots[q.loc], clock="possible", uncertainty_us={"log": WIDTH},
                               window=W, response_slack_us=D, want_intervals=False,
                               want_raw=False, mode="run_sweep")
    native = {nmap[n]: lmap[l] for n, l in edges if ports[nmap[n]][0] == port}
    if native != sql_edges:
        raise AssertionError((q.loc, "C1 canonical edges disagree", len(native), len(sql_edges)))
    if native:
        first = min(native, key=lambda n: (abs(ports[n][1]-a), n))
        methods["native_c1_earliest"] = (first, native[first])
    else:
        methods["native_c1_earliest"] = empty
    return methods, candidates, native


def tally(counter, name, output, reference):
    if reference is not None:
        counter[name + "_labeled"] += 1
        state = "abstain" if output is None else ("correct" if output == reference else "wrong")
        counter[name + "_" + state] += 1


def score_methods(totals, methods, parent, stream):
    for method, (n, l) in methods.items():
        c = totals[method]
        c["parent_emitted"] += l is not None
        c["parent_abstained"] += l is None
        tally(c, "parent", l, parent)
        tally(c, "stream", n, stream)
        joint_label = (stream, parent) if stream is not None and parent is not None else None
        tally(c, "joint", (n, l) if n is not None and l is not None else None, joint_label)


def evaluate(alerts, http, streams, iis, surface, directory, store_class):
    log_source = iis if surface == "iis" else http
    queries, sql, store, mapping = populate(alerts, streams, log_source, surface, directory, store_class)
    outcomes = {}
    try:
        for q in queries:
            outcomes[q.loc] = predictions(q, sql, store, mapping)
        # Native identity, Stream signatures and label-dependent cohort extraction
        # are accessed only after every lookup has emitted its answer.
        truth = labels(alerts, http, streams)
        bins = {}
        native_seen, stream_seen = defaultdict(set), defaultdict(set)
        multiplicities = dict(((key, st), count) for key, st, count in
                              sql.execute("select k,st,count(*) from l group by k,st"))
        receipts = []
        for q in sorted(queries, key=lambda x: (x.t, x.loc)):
            actual, stream = truth[q.loc]
            status = actual["status"] if actual is not None else None
            m = multiplicities.get((q.key, status), 0) if status is not None and q.key is not None else None
            parent = actual["loc"] if actual is not None and surface == "eve" else None
            groups = ["all"]
            if m is not None:
                groups.append("repeated" if m >= 2 else ("unique" if m == 1 else "missing"))
            else:
                groups.append("multiplicity_unresolved")
            methods, candidates, edges = outcomes[q.loc]
            # Check the independent triplet against admissibility as well as
            # comparing first-ranked parents. Labels are only introduced here.
            pair_c1 = pair_two_hop = None
            if parent is not None and stream is not None:
                check = sql.execute("""
                    select l.s between ? and ? and l.s between n.t-? and n.t+?,
                           max(l.s,?,n.t-?) <= min(l.s+?,?,n.t+?)
                      from n join l on n.k=l.k and n.st=l.st
                     where n.id=? and l.id=? and n.k=? and n.cp=?
                    """, (q.t-W-WIDTH, q.t+D, D+WIDTH, W, q.t-W, D, WIDTH, q.t+D, W,
                          stream, parent, q.key, q.port)).fetchone()
                pair_two_hop, pair_c1 = tuple(map(bool, check)) if check is not None else (False, False)
            receipts.append((q.loc, m, parent, stream, methods, candidates, pair_two_hop, pair_c1))
            for group in groups:
                b = bins.setdefault(group, {"counts": Counter(), "methods": defaultdict(Counter),
                                            "earliest_alert_per_native_tx": defaultdict(Counter)})
                counts = b["counts"]
                counts["alerts"] += 1
                counts["native_http_labeled"] += actual is not None
                counts["stream_labeled"] += stream is not None
                counts["parent_labeled"] += parent is not None
                counts["joint_labeled"] += pair_c1 is not None
                counts["true_joint_in_c1"] += bool(pair_c1)
                counts["true_joint_in_two_hop"] += bool(pair_two_hop)
                counts["true_stream_in_c1"] += stream is not None and stream in edges
                counts["c1_admissible_pairs"] += candidates["c1"]
                counts["two_hop_admissible_pairs"] += candidates["two_hop"]
                counts["c1_canonical_edges"] += len(edges)
                score_methods(b["methods"], methods, parent, stream)
                if actual is not None and actual["loc"] not in native_seen[group]:
                    native_seen[group].add(actual["loc"])
                    score_methods(b["earliest_alert_per_native_tx"], methods, parent, stream)
                if stream is not None:
                    stream_seen[group].add(stream)
        for group, b in bins.items():
            b["counts"]["distinct_labeled_native_transactions"] = len(native_seen[group])
            b["counts"]["distinct_labeled_stream_rows"] = len(stream_seen[group])
        return {"groups": bins, "verified_native_sql_query_roots": len(queries),
                "root_receipts": receipts}
    finally:
        sql.close()
        store.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for key in ("primary", "heldout", "engine-dir", "out"):
        ap.add_argument("--"+key, required=True, type=Path)
    args = ap.parse_args()
    sys.path.insert(0, str(args.engine_dir.resolve()))
    from unified_witness_store import UnifiedWitnessStore
    result = {"host": platform.node(), "script_sha256": sha(Path(__file__)),
              "engine_sha256": sha(args.engine_dir/"unified_witness_store.py"),
              "lookback_us": W, "slack_us": D, "width_us": WIDTH,
              "ranking": "nearest Stream end to alert, then Stream locator; canonical log is earliest start, then locator",
              "cohorts": "multiplicity of the alert HTTP key and scoring HTTP status in the capture, classified after prediction",
              "transaction_weighting": "Within each reported cohort, use the earliest (alert time, locator) "
                                       "for each native-labeled HTTP transaction; excludes roots without a unique native link.",
              "truth": "EVE HTTP row identified by unique native alert/HTTP transport, flow, tx and endpoints. "
                       "Cross-sensor Stream labels further require unique matching response fingerprints. "
                       "Real IIS parent identities are unscored; EVE replay coarsens EVE HTTP, masks flow, tx and client port. "
                       "Replay is a controlled projection, not an original IIS observation.",
              "datasets": {}}
    for name, path, day in (("primary", args.primary, None), ("later", args.heldout, "2016-08-24")):
        alerts, http, streams, iis, columns = sources(path, day)
        with TemporaryDirectory() as directory:
            item = {"columns": columns, "input_sha256": sha(path)}
            for surface in ("iis", "eve"):
                item[surface] = evaluate(alerts, http, streams, iis, surface, Path(directory), UnifiedWitnessStore)
            result["datasets"][name] = item
    args.out.parent.mkdir(exist_ok=True, parents=True)
    tmp = args.out.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, sort_keys=True, separators=(",", ":"))+"\n", encoding="utf-8")
    tmp.replace(args.out)
    for name, item in result["datasets"].items():
        for surface in ("iis", "eve"):
            print(name, surface, json.dumps(item[surface]["groups"].get("repeated", {}), sort_keys=True))


if __name__ == "__main__":
    main()
