"""Evaluate complete feasible parents, status ablation, and parent-optional streams.

Usage: python experiments/r5_parents.py --db INPUT --heldout INPUT2 --output OUT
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

from ambiguity_control import D, W, WIDTH, Lookup, http_key, key_and_port, labels, sha, sources

ENGINE = Path(__file__).resolve().parents[1] / "engine"
sys.path.insert(0, str(ENGINE))
from feasible_parents import query_feasible_parents
from unified_witness_store import UnifiedWitnessStore


@dataclass
class Inputs:
    roots: list
    streams: list
    logs: list
    stream_ids: dict
    parent_ids: dict
    alert_ids: dict


def project(alerts, network, logs, surface):
    queries = [Lookup(r["loc"], r["t"], *key_and_port(r)) for r in alerts]
    streams, parents = [], []
    for r in network:
        key, port = key_and_port(r)
        if key is not None and port is not None and r["end"] is not None:
            streams.append((r["loc"], key, port, r["end"], r["status"]))
    for r in logs:
        if surface == "iis":
            key = http_key((r["dst"], r["src"], r["dp"], r["method"], r["uri"]))
            observed = r["t"]
        else:
            key, _ = key_and_port(r)
            observed = r["t"] // 1_000_000 * 1_000_000
        if key is not None:
            parents.append((r["loc"], key, observed, r["status"]))
    streams.sort()
    parents.sort()
    # Contiguous global ids preserve source locator tie breaks within each role.
    ns = {row[0]: i+1 for i, row in enumerate(streams)}
    ls = {row[0]: i+1+len(ns) for i, row in enumerate(parents)}
    rs = {q.loc: i+1+len(ns)+len(ls) for i, q in enumerate(queries)}
    return Inputs(queries, streams, parents, ns, ls, rs)


def populate(data, status_policy, path):
    def peer(status, role):
        if status_policy == "loose":
            return "*"
        return "status:"+str(status) if status is not None else "missing:"+role
    rows = [(data.stream_ids[i], "net", "stream", t, peer(st, "stream"), k, cp, b"x")
            for i, k, cp, t, st in data.streams]
    rows.extend((data.parent_ids[i], "log", "log", t, peer(st, "log"), k, None, b"x")
                for i, k, t, st in data.logs)
    rows.extend((data.alert_ids[q.loc], "alert", "ids", q.t, None, q.key or "", None, b"x")
                for q in data.roots)
    with closing(UnifiedWitnessStore.create(path)) as writer:
        writer.append("source-projection", rows)
    return UnifiedWitnessStore.open(path, use_native=True)


def reference_db(data):
    db = sqlite3.connect(":memory:")
    db.executescript("""
        create table n(id integer primary key,k text,cp integer,t integer,st integer);
        create table l(id integer primary key,k text,s integer,st integer);
        create index nk on n(k,cp,t);
        create index lk on l(k,s);
    """)
    db.executemany("insert into n values(?,?,?,?,?)", data.streams)
    db.executemany("insert into l values(?,?,?,?)", data.logs)
    return db


def sql_answers(db, q, strict, left):
    """Identity and interval equality against scalar MAX/MIN in ordinary SQLite."""
    op = "left join" if left else "join"
    equality = "and n.st=l.st" if strict else ""
    rows = db.execute(f"""
        select n.id,n.t,l.id,l.s,max(l.s,:al,n.t-:d),min(l.s+:w,:au,n.t+:v)
          from n {op} l on n.k=l.k {equality} and l.s between :al-:w and :au
           and max(l.s,:al,n.t-:d)<=min(l.s+:w,:au,n.t+:v)
         where n.k=:k and n.cp=:cp and n.t between :nl and :nu
         order by abs(n.t-:a),n.id,l.s,l.id""",
         dict(al=q.t-W, au=q.t+D, d=D, v=W, w=WIDTH, k=q.key, cp=q.port,
              nl=q.t-(W if left else 2*W), nu=q.t+(D if left else 2*D), a=q.t))
    out = {}
    for n, t, l, s, lo, hi in rows:
        parents = out.setdefault((n, t), [])
        if l is not None:
            parents.append((l, s, lo, hi))
    return out


def predictions(data, store, db, status_policy):
    ns = {v: k for k, v in data.stream_ids.items()}
    ls = {v: k for k, v in data.parent_ids.items()}
    net_ports = {r[0]: r[2] for r in data.streams}
    base = dict(window=W, response_slack_us=D, uncertainty_us={"log": WIDTH})
    if not store.native_enabled:
        raise RuntimeError("canonical projection check requires native C11")
    answers = {}
    digest = hashlib.sha256()
    for q in data.roots:
        cases = {}
        for policy in ("inner", "left"):
            entries = {}
            if q.port is not None:
                result = query_feasible_parents(store, data.alert_ids[q.loc], net_port=q.port,
                                                stream_policy=policy, **base)
                for n in result.streams:
                    entries[ns[n.locator], n.time] = [
                        (ls[p.locator], p.observed, p.lower, p.upper) for p in n.parents]
            expected = sql_answers(db, q, status_policy == "strict", policy == "left")
            if list(entries.items()) != list(expected.items()):
                raise AssertionError((q.loc, status_policy, policy, "full interval sets differ"))
            for (n, t), parents in entries.items():
                digest.update(json.dumps([q.loc,policy,n,t,parents],
                                          separators=(",", ":")).encode()+b"\n")
            cases[policy] = entries
        _, canonical, *_ = store.query(data.alert_ids[q.loc], clock="possible", want_intervals=False,
                                       want_raw=False, mode="run_sweep", **base)
        native = {ns[n]: ls[l] for n, l in canonical if net_ports[ns[n]] == q.port}
        if native != {n: parents[0][0] for (n, t), parents in cases["inner"].items()}:
            raise AssertionError((q.loc, status_policy, "native canonical projection differs"))
        answers[q.loc] = cases
    return answers, digest.hexdigest()


def triage(counter, metric, value, truth):
    if truth is not None:
        counter[metric+"_labeled"] += 1
        state = "abstain" if value is None else ("correct" if value == truth else "wrong")
        counter[metric+"_"+state] += 1


def score(rows, q, native_parent, true_stream):
    out = Counter(roots=1, stream_candidates=len(rows),
                  candidate_pairs=sum(map(len, rows.values())))
    (n, t), parents = next(iter(rows.items()), ((None, None), []))
    parent = parents[0][0] if parents else None
    middle = min(parents, key=lambda p: (abs(2*t-2*p[1]-WIDTH), p[0]))[0] if parents else None
    triage(out, "stream_top1", n, true_stream)
    triage(out, "parent_earliest", parent, native_parent)
    triage(out, "parent_midpoint", middle, native_parent)
    triage(out, "parent_singleton", parent if len(parents)==1 else None, native_parent)
    out["roots_with_stream"] += n is not None
    out["top_stream_with_parent"] += bool(parents)
    out["top_stream_empty"] += n is not None and not parents
    out["top_stream_multi_parent"] += len(parents)>1
    out["top_stream_parent_count"] += len(parents)
    if native_parent is not None:
        out["parent_in_top_stream_set"] += any(p[0]==native_parent for p in parents)
        out["parent_in_any_stream_set"] += any(p[0]==native_parent for ps in rows.values() for p in ps)
    if true_stream is not None:
        true_parents = next((ps for (i, nt), ps in rows.items() if i==true_stream), None)
        out["true_stream_in_set"] += true_parents is not None
        if native_parent is not None:
            out["joint_labeled"] += 1
            out["true_pair_in_set"] += any(p[0]==native_parent for p in true_parents or ())
    return out, dict(top_stream=n, top_earliest=parent, top_midpoint=middle,
                     top_parent_count=len(parents), stream_candidates=len(rows),
                     candidate_pairs=out["candidate_pairs"])


def evaluate(alerts, http, streams, logs, surface, directory):
    data = project(alerts, streams, logs, surface)
    variants = ("strict", "loose") if surface == "iis" else ("strict",)
    predictions_by_policy, hashes = {}, {}
    with closing(reference_db(data)) as db:
        for status in variants:
            path = directory / (surface+"-"+status+".sqlite")
            with closing(populate(data, status, path)) as store:
                predictions_by_policy[status], hashes[status] = predictions(data, store, db, status)
        # The native transaction / response-fingerprint labels and strata first
        # enter the pipeline here, after every blinded lookup has completed.
        truth = labels(alerts, http, streams)
        counts = {(k,st):m for k,st,m in db.execute("select k,st,count(*) from l group by k,st")}
    groups = defaultdict(lambda: defaultdict(Counter))
    paired_status = Counter()
    receipts = []
    for q in sorted(data.roots, key=lambda q: (q.t, q.loc)):
        actual, stream = truth[q.loc]
        parent = actual["loc"] if surface == "eve" and actual is not None else None
        st = actual["status"] if actual is not None else None
        multiplicity = counts.get((q.key,st), 0) if q.key is not None and st is not None else None
        cohort = ("unknown" if multiplicity is None else
                  "repeated" if multiplicity>=2 else "unique" if multiplicity==1 else "missing")
        receipt = dict(root=q.loc, native_parent=parent, stream_label=stream, multiplicity=multiplicity)
        for status, predicted in predictions_by_policy.items():
            for p, rows in predicted[q.loc].items():
                name = status+"_"+p
                stats, detail = score(rows, q, parent, stream)
                for group in ("all", cohort):
                    groups[group][name].update(stats)
                receipt[name] = detail
        if surface == "iis" and stream is not None:
            strict = predictions_by_policy["strict"][q.loc]["inner"]
            loose = predictions_by_policy["loose"][q.loc]["inner"]
            strict_ids = {n for n, _ in strict}
            loose_ids = {n for n, _ in loose}
            for key, parents in strict.items():
                if not set(parents).issubset(loose.get(key, ())):
                    raise AssertionError((q.loc,"strict rows not contained in loose rows"))
            def state(top):
                return "abstain" if top is None else ("correct" if top==stream else "wrong")
            before = state(receipt["loose_inner"]["top_stream"])
            after = state(receipt["strict_inner"]["top_stream"])
            paired_status["loose_"+before+"_strict_"+after] += 1
            paired_status["labeled_streams"] += 1
            paired_status["anchor_has_only_status_incompatible_parents"] += (
                stream in loose_ids and stream not in strict_ids)
            paired_status["anchor_has_no_loose_time_parent"] += stream not in loose_ids
            paired_status["anchor_has_status_compatible_parent"] += stream in strict_ids
        receipts.append(receipt)
    return dict(groups=groups, root_receipts=receipts, verified_roots=len(data.roots),
                projected_streams=len(data.streams), projected_logs=len(data.logs),
                sql_native_differences=0, stream_parent_interval_sha256=hashes,
                strict_loose_transition_on_stream_labels=paired_status)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", "--primary", type=Path, required=True)
    ap.add_argument("--heldout", type=Path)
    ap.add_argument("--output", "--out", type=Path, required=True)
    args = ap.parse_args()
    datasets = [("primary", args.db, None)]
    if args.heldout:
        datasets.append(("later", args.heldout, "2016-08-24"))
    report = dict(architecture=platform.machine(), window_us=W, slack_us=D, width_us=WIDTH,
                  sha256_scripts={p.name:sha(p) for p in (Path(__file__), ENGINE/"feasible_parents.py",
                                  ENGINE/"unified_witness_store.py", Path(__file__).with_name("ambiguity_control.py"))},
                  truth="Real IIS lacks a cross-sensor parent identifier. EVE parent labels use unique native transaction identity; Stream labels additionally require unique response fingerprints.",
                  policies="Strict uses equal non-null HTTP status. Loose ignores status, including missing values. Inner requires a common-time parent. Left enriches each directly matching Stream in [a-W,a+D] with zero or more common-time parents.",
                  datasets={})
    for name, path, day in datasets:
        a, h, n, l, _ = sources(path, day)
        with TemporaryDirectory() as directory:
            item = dict(input_sha256=sha(path))
            for surface, logs in (("iis",l), ("eve",h)):
                item[surface] = evaluate(a,h,n,logs,surface,Path(directory))
                print(name, surface, item[surface]["verified_roots"], flush=True)
            report["datasets"][name] = item
    args.output.parent.mkdir(exist_ok=True, parents=True)
    tmp = args.output.with_suffix(".tmp")
    tmp.write_text(json.dumps(report, sort_keys=True, separators=(",",":"))+"\n", encoding="utf-8")
    tmp.replace(args.output)


if __name__ == "__main__":
    main()
