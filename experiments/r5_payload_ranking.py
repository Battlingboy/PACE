"""Response-length disambiguation on blinded EVE parents, scored by native identity.

The predictor uses the same directly selected Stream for every method. Labels use
only EVE's native alert/HTTP transaction identity. No Stream fingerprint enters
any reported endpoint. The IIS projection has no response-length field.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from fractions import Fraction
import json
from math import comb
from pathlib import Path
import platform
from tempfile import TemporaryDirectory

from ambiguity_control import D, W, WIDTH, sources, tx_id, sha
from r5_parents import ENGINE, populate, project, query_feasible_parents, reference_db


def choose(ids, net, parent_attrs, singleton):
    if net is None or net["size"] is None or net["size"] <= 0:
        return None
    matching = [i for i in ids if parent_attrs[i][1] == net["size"]]
    if not matching or (singleton and len(matching) != 1):
        return None
    return min(matching, key=lambda i: (abs(2*parent_attrs[i][0]+WIDTH-2*net["end"]),i))


def infer(data, streams, http, store, db):
    network = {r["loc"]: r for r in streams}
    size = {r["loc"]:r["size"] for r in http}
    attrs = {i:(s,size[i]) for i,k,s,st in data.logs}
    parent_map = {v:k for k,v in data.parent_ids.items()}
    net_map = {v:k for k,v in data.stream_ids.items()}
    db.execute("alter table l add column response_length integer")
    db.executemany("update l set response_length=? where id=?", ((v,i) for i,v in size.items()))
    db.execute("create index kst_length on l(k,st,response_length,s,id)")
    predictions = {}
    for q in data.roots:
        result = (query_feasible_parents(store, data.alert_ids[q.loc], window=W,
                    response_slack_us=D, uncertainty_us={"log":WIDTH},
                    stream_policy="left", net_port=q.port).streams if q.port is not None else ())
        first = result[0] if result else None
        direct = db.execute("""select id from n where k=? and cp=? and t between ? and ?
                               order by abs(t-?),id limit 1""",
                            (q.key,q.port,q.t-W,q.t+D,q.t)).fetchone()
        nid = net_map[first.locator] if first is not None else None
        if (direct[0] if direct else None) != nid:
            raise AssertionError((q.loc,"direct Stream differs"))
        net = network.get(nid)
        feasible = [parent_map[p.locator] for p in first.parents] if first else []
        all_key = ([r[0] for r in db.execute("select id from l where k=? and st=?",
                   (q.key,net["status"]))] if net is not None else [])
        out = dict(time_earliest=feasible[0] if feasible else None,
                   time_midpoint=(min(feasible, key=lambda i:
                       (abs(2*attrs[i][0]+WIDTH-2*net["end"]),i)) if feasible else None))
        for scope, ids in (("key",all_key),("time",feasible)):
            out[scope+"_length_singleton"] = choose(ids,net,attrs,True)
            out[scope+"_length_midpoint"] = choose(ids,net,attrs,False)
            # SQL uses the observed query fields only, implements the same
            # optional temporal filter, and compares both emitted locators.
            clause = ("and max(s,:al,:t-:d)<=min(s+:w,:au,:t+:v)" if scope=="time" else "")
            matches = [] if net is None else list(db.execute(f"""
                select id from l where k=:k and st=:st and response_length=:length and :length>0
                {clause} order by abs(2*s+:w-2*:t),id limit 2""",
                dict(k=q.key,st=net["status"],length=net["size"],al=q.t-W,au=q.t+D,
                     t=net["end"],d=D,v=W,w=WIDTH)))
            for label, sql_id in (("midpoint",matches[0][0] if matches else None),
                                  ("singleton",matches[0][0] if len(matches)==1 else None)):
                if out[scope+"_length_"+label] != sql_id:
                    raise AssertionError((q.loc,scope,label))
        predictions[q.loc] = (nid,out)
    return predictions


def exact_two_sided(b, c):
    n = b+c
    if not n:
        return 1.0
    tail = Fraction(sum(comb(n,i) for i in range(min(b,c)+1)), 2**n)
    return float(min(1, 2*tail))


def summarize(receipts):
    methods = defaultdict(Counter)
    for r in receipts:
        for m, pred in r["predictions"].items():
            state = "abstained" if pred is None else ("correct" if pred==r["parent"] else "wrong")
            methods[m][state] += 1
    contrasts = []
    for a,b in (("time_length_singleton","key_length_singleton"),
                ("time_length_midpoint","key_length_midpoint"),
                ("time_length_midpoint","time_midpoint")):
        a_only = b_only = 0
        for r in receipts:
            truth = r["parent"]
            ap, bp = (r["predictions"][name]==truth for name in (a,b))
            a_only += ap and not bp
            b_only += bp and not ap
        contrasts.append(dict(a=a,b=b,a_only=a_only,b_only=b_only,
                              paired_exact_p_unadjusted=exact_two_sided(a_only,b_only)))
    return dict(roots=len(receipts), methods=methods, contrasts=contrasts)


def evaluate(path,day):
    alerts,http,streams,_,_ = sources(path,day)
    data = project(alerts,streams,http,"eve")
    with TemporaryDirectory() as sd, closing(reference_db(data)) as db:
        with closing(populate(data,"strict",Path(sd)/"eve.sqlite")) as store:
            p = infer(data,streams,http,store,db)
        multi = {(k,st):m for k,st,m in db.execute("select k,st,count(*) from l group by k,st")}
    # Only now reveal native IDs. No response length, status, temporal distance,
    # or cross-sensor fingerprint participates in the native identity join.
    parents = defaultdict(list)
    for h in http:
        key = tx_id(h)
        if key is not None:
            parents[key].append(h)
    roots = {r["loc"]:r for r in alerts}
    rows = []
    for q in sorted(data.roots,key=lambda r:(r.t,r.loc)):
        candidates = parents.get(tx_id(roots[q.loc]),())
        if len(candidates)!=1:
            continue
        parent = candidates[0]
        nid,pred = p[q.loc]
        multiplicity = multi.get((q.key,parent["status"]),0) if q.key is not None and parent["status"] is not None else 0
        rows.append(dict(alert=q.loc,parent=parent["loc"],top_stream=nid,
                         multiplicity=multiplicity,predictions=pred))
    groups = {}
    for group,cohort in (("all",rows),("repeated",[r for r in rows if r["multiplicity"]>=2])):
        distinct = {}
        for r in cohort:
            distinct.setdefault(r["parent"],r)
        groups[group] = dict(per_alert=summarize(cohort),
                             first_alert_per_native_tx=summarize(list(distinct.values())))
    return dict(input_sha256=sha(path),all_roots=len(data.roots),native_labeled=len(rows),
                ordinary_sql_mismatches=0,groups=groups,root_receipts=rows)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db","--primary",type=Path,required=True)
    ap.add_argument("--heldout",type=Path)
    ap.add_argument("--output","--out",type=Path,required=True)
    args=ap.parse_args()
    datasets=[("primary",args.db,None)]
    if args.heldout:
        datasets.append(("later",args.heldout,"2016-08-24"))
    out=dict(architecture=platform.machine(),window_us=W,slack_us=D,width_us=WIDTH,
             inputs="Nearest direct Stream chosen by key, port and clock. Parent lookups use key, equal status, and for length policies exact positive response-length agreement. Time-restricted policies also require a feasible common instant. Missing or conflicting lengths can lead to abstention.",
             truth="A unique native transport/flow/transaction/endpoints match scores EVE parents. No fingerprint label is used. Real IIS response length is unavailable in these projections.",
             comparisons="Conditional on this capture. Exact two-sided paired test of top-1 correctness versus all other outcomes; exploratory, unadjusted, with first-alert-per-transaction results as a dependence check.",
             sources={p.name:sha(p) for p in (Path(__file__),Path(__file__).with_name("r5_parents.py"),
                     Path(__file__).with_name("ambiguity_control.py"),ENGINE/"feasible_parents.py")},
             datasets={})
    for name,path,day in datasets:
        out["datasets"][name]=evaluate(path,day)
        print(name,json.dumps(out["datasets"][name]["groups"]["repeated"]),flush=True)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    tmp=args.output.with_suffix(".tmp")
    tmp.write_text(json.dumps(out,sort_keys=True,separators=(",",":"))+"\n",encoding="utf-8")
    tmp.replace(args.output)


if __name__ == "__main__":
    main()
