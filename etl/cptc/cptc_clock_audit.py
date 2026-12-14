"""Recount native CPTC roots using the two published representations of log time."""
import calendar
import gzip
import json
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE
WINDOW = 60_000_000
MODES = ("before_index_second", "end_index_second", "historical_past", "session_context")
TIME_NAMES = ("export_log_time", "raw_log_time")


def micros(timestamp):
    return calendar.timegm(timestamp.utctimetuple()) * 1_000_000 + timestamp.microsecond


def log_clock(source, record):
    published = record["_time"]
    assert published.endswith(" UTC")
    anchor = datetime.fromisoformat(published[:-4]).replace(tzinfo=timezone.utc)
    raw = record["_raw"]
    if source == "apache_error":
        wall = datetime.strptime(raw[1:raw.index("]")], "%a %b %d %H:%M:%S.%f %Y")
    else:
        wall = datetime.strptime(str(anchor.year) + " " + raw[:15], "%Y %b %d %H:%M:%S")
    return micros(anchor), micros(wall.replace(tzinfo=timezone.utc))


def inputs(db):
    logs = defaultdict(list)
    networks = defaultdict(list)
    clock_stats = {}
    for source in ("apache_error", "linux_secure"):
        member = source + ".json.gz"
        with gzip.open(ROOT / "inputs" / "cptc2018" / member, "rt", encoding="utf-8") as archive:
            records = json.load(archive)
        deltas = Counter()
        q = """select o.ordinal, e.id, e.host, e.peer, l.client_port, o.indexed_sec, e.raw
               from origin o join evidence e using(id) join hostlog l using(id)
               where o.archive=? order by o.ordinal"""
        for ordinal, row_id, host, peer, port, indexed, raw in db.execute(q, (member,)):
            record = records[ordinal]
            assert raw == record["_raw"].encode() and indexed == int(record["_indextime"])
            exported, native = log_clock(source, record)
            deltas[native - exported] += 1
            if peer is not None and port is not None:
                logs[host, peer, port].append((row_id, indexed, exported, native))
        assert len(records) == sum(deltas.values())
        clock_stats[source] = dict(rows=len(records), equal=deltas[0],
                                   raw_minus_export_us_min=min(deltas),
                                   raw_minus_export_us_max=max(deltas))

    q = """select e.id,e.t,e.host,n.flow_id,n.proto,n.src,n.sport,n.dst,n.dport,
                  n.tx_id,o.indexed_sec
           from network n join evidence e using(id) join origin o using(id)"""
    for row_id, moment, host, flow, proto, src, sport, dst, dport, tx, indexed in db.execute(q):
        key = (host, flow, proto, src, sport, dst, dport)
        if None not in key:
            networks[key].append((row_id, indexed, moment, tx))
    return logs, networks, clock_stats


def verify_eve_clock(db):
    clocks = defaultdict(Counter)
    for source, timestamp, raw in db.execute("select source,t,raw from evidence where kind in ('net','alert')"):
        stamp = json.loads(raw)["timestamp"]
        parsed = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%f%z")
        assert micros(parsed) == timestamp
        clocks[source][parsed.strftime("%z")] += 1
    return dict(clocks)


def counts(db, logs, networks):
    roots = defaultdict(dict)
    strata = defaultdict(set)
    per_signature = Counter()
    per_root = {}
    q = """select e.id,e.t,e.host,e.peer,a.flow_id,a.proto,a.src,a.sport,a.dst,a.dport,
                  a.tx_id,o.indexed_sec,a.sid
           from alarm a join evidence e using(id) join origin o using(id)"""
    total = 0
    for alert, time, host, peer, flow, proto, src, sport, dst, dport, tx, indexed, sid in db.execute(q):
        total += 1
        key = (host, flow, proto, src, sport, dst, dport)
        net = [r for r in networks.get(key, ()) if (tx is None or tx == r[3]) and abs(r[2]-time) <= WINDOW]
        if not net:
            continue
        candidates = [r for r in logs.get((host, peer, sport), ())
                      if min(abs(r[2]-time), abs(r[3]-time)) <= WINDOW]
        if not candidates:
            continue
        for name, pos in zip(TIME_NAMES, (2, 3)):
            for mode in MODES:
                lo = time - WINDOW
                hi = time + WINDOW if mode == "session_context" else time
                ceiling = indexed - 1 if mode == "before_index_second" else indexed
                use_index = mode in ("before_index_second", "end_index_second")
                n = [r[0] for r in net if lo <= r[2] <= hi and (not use_index or r[1] <= ceiling)]
                l = [r[0] for r in candidates if lo <= r[pos] <= hi and (not use_index or r[1] <= ceiling)]
                if not n or not l:
                    continue
                triples = len(n) * len(l)
                roots[name, mode][alert] = triples
                if name == "raw_log_time" and mode == "end_index_second":
                    for dimension, value in (("host", host), ("peer", peer), ("directed_flow", key),
                                             ("signature", sid)):
                        strata[dimension].add(value)
                    strata["log_id"].update(l)
                    strata["network_id"].update(n)
                    per_signature[sid] += 1
                    per_root[alert] = triples

    totals = {name: {mode: dict(roots=len(roots[name, mode]), triples=sum(roots[name, mode].values()))
                     for mode in MODES} for name in TIME_NAMES}
    changes = {}
    for mode in MODES:
        old, new = (roots[name, mode] for name in TIME_NAMES)
        changes[mode] = dict(roots_lost=len(old.keys() - new.keys()), roots_gained=len(new.keys() - old.keys()),
                             roots_with_changed_count=sum(old.get(a, 0) != new.get(a, 0)
                                                          for a in old.keys() | new.keys()))
    top_root, top_count = max(per_root.items(), key=lambda item: item[1])
    return dict(all_alerts=total, counts=totals, changes=changes,
                raw_time_end_second=dict(distinct={k: len(v) for k, v in strata.items()},
                                         largest_signature=per_signature.most_common(1)[0],
                                         largest_root_by_triples=[top_root, top_count]))


def main():
    location = (ROOT / "corpora" / "cptc2018.sqlite").as_uri() + "?mode=ro&immutable=1"
    with sqlite3.connect(location, uri=True) as db:
        logs, networks, clock_stats = inputs(db)
        result = counts(db, logs, networks)
        result["host_clock_checks"] = clock_stats
        result["verified_eve_offsets"] = verify_eve_clock(db)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
