"""Independently compare returned source locators and certify raw evidence against archive members."""
import argparse
import bisect
import contextlib
import hashlib
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

from fetch import CASES, HERE

sys.path.insert(0, str(HERE.parents[1] / 'engine'))
from bench import Truth
from rules import WINDOW

CONTRACTS = {'past': (False,False), 'context': (True,False), 'forward': (False,True)}


def raw_audit(db,root):
    """Every retained raw body and publisher annotation is compared with its original."""
    counts = Counter()
    with contextlib.ExitStack() as stack:
        handles={}
        def check(name,offset,raw):
            if name not in handles:
                handles[name]=stack.enter_context((root/name).open('rb'))
            stream=handles[name]
            if stream.tell()!=offset:
                stream.seek(offset)
            if stream.read(len(raw))!=raw:
                raise ValueError((name,offset))
        for kind,name,off,raw in db.execute('select kind,name,offset,raw from evidence join origin using(id) order by id'):
            check(name,off,raw)
            counts[kind]+=1
        for member,head in db.execute('select member,header from container'):
            check(member,0,head)
            counts['container']+=1
        for name,number,off,raw,original_line in db.execute(
                'select p.name,p.line_number,p.label_offset,p.raw,l.member_line from published_label p join log_line l using(id)'):
            check(name,off,raw)
            if json.loads(raw)['line']!=number or number!=original_line:
                raise ValueError('label locator mismatch')
            counts['published_labels']+=1
    return counts


def digest(wires):
    h=hashlib.sha256()
    for values in sorted(wires):
        h.update(json.dumps(values,separators=(',',':')).encode()+b'\n')
    return h.hexdigest()


def external_answer(oracle,aid,context,forward):
    logs,edges,size,_=oracle.expected(aid,context,forward)
    records={}
    nums=[aid]+logs+[n for n,l in edges]
    for start in range(0,len(nums),400):
        chunk=nums[start:start+400]
        tokens=','.join('?' for _ in chunk)
        for e,n,off in oracle.db.execute(f'select id,name,offset from origin where id in ({tokens})',chunk):
            records[e]=(n,off)
    assert len(records)==len(nums)
    body=digest(records.values())
    witness=digest(list(records[n])+list(records[l]) for n,l in edges)
    return dict(logs=len(logs),packets=len(edges),body_bytes=size,source_locator_digest=body,
                edge_locator_digest=witness),logs,edges


def apache_time_bounds(oracle,aid):
    """Past packet membership when Apache's printed second permits any contained microsecond."""
    r,host,peer=oracle.alert[aid]
    extra=999_999
    logs=oracle.logs[host]
    l=bisect.bisect_left(logs,(r-WINDOW-extra,))
    u=bisect.bisect_left(logs,(r+1,))
    by=defaultdict(lambda:defaultdict(list))
    for t,_,p,port in logs[l:u]:
        if p and (not peer or peer==p):
            by[p][port].append(t)
    robust=possible=0
    def contains(times,start,end):
        pos=bisect.bisect_left(times,start)
        return pos<len(times) and times[pos]<=end
    for p,ports in by.items():
        packets=oracle.net[host,p]
        low=bisect.bisect_left(packets,(r-2*WINDOW,))
        high=bisect.bisect_left(packets,(r+1,))
        for n,_,port in packets[low:high]:
            earliest=max(r-WINDOW,n)
            latest=min(r,n+WINDOW)
            candidates=[ports[s] for s in {None,port} if s in ports]
            robust+=any(contains(times,earliest,latest-extra) for times in candidates)
            possible+=any(contains(times,earliest-extra,latest) for times in candidates)
    return dict(one_witness_valid_for_every_subsecond=robust,
                at_least_one_witness_for_some_subsecond=possible)


def run(case):
    fullname='ait_'+case+'_full'
    full=Truth(HERE/(fullname+'.sqlite'))
    partial=Truth(HERE/('ait_'+case+'.sqlite'))
    manifest=json.loads((HERE/(fullname+'.json')).read_text())
    assert partial.alert==full.alert
    root=HERE/'input'/case
    raw_ok=raw_audit(full.db,root)
    partial_ok=raw_audit(partial.db,root)
    labeled={i:tuple(json.loads(raw)['labels']) for i,raw in full.db.execute('select id,raw from published_label')}
    totals=dict(full.db.execute('select kind,count(*) from evidence group by kind'))
    by_day={k:sum(r[k] for r in manifest['complete_source_rows_per_utc_date'].values()) for k in totals}
    assert by_day==totals
    answers=[]
    for metadata in manifest['roots']:
        aid=metadata['id']
        t,h,p=full.alert[aid]
        data=dict(metadata,host=h,peer=p)
        candidates=full.db.execute("""select count(*), count(distinct peer),
                       coalesce(sum(case when peer is not ? then 1 else 0 end),0)
                       from evidence where kind='net' and host=? and t between ? and ?""",(p,h,t-2*WINDOW,t)).fetchone()
        data['past_two_hop_time_band']=dict(host_packets=candidates[0],distinct_nonnull_peers=candidates[1],
                                             packets_with_other_or_missing_peer=candidates[2])
        modes={}
        for mode,(context,forward) in CONTRACTS.items():
            result,logs,edges=external_answer(full,aid,context,forward)
            sliced,_,_=external_answer(partial,aid,context,forward)
            if result!=sliced:
                raise ValueError((aid,mode,'source-locator mismatch between complete and support-only'))
            result.update(labeled_logs=sum(l in labeled for l in logs),
                          packets_whose_witness_log_is_publisher_labeled=sum(l in labeled for n,l in edges),
                          publisher_log_labels=dict(Counter(tag for l in logs for tag in labeled.get(l,()))))
            modes[mode]=result
        data['apache_second_sensitivity_past']=apache_time_bounds(full,aid)
        bounds=data['apache_second_sensitivity_past']
        assert bounds['one_witness_valid_for_every_subsecond']<=modes['past']['packets']<=bounds['at_least_one_witness_for_some_subsecond']
        data['contracts']=modes
        answers.append(data)
    summary={}
    for stratum in ('published_attack_window','outside_published_window'):
        group=[a for a in answers if a['stratum']==stratum]
        rollup={}
        for mode in CONTRACTS:
            rows=[a['contracts'][mode] for a in group]
            rollup[mode]=dict(roots=len(rows),roots_with_packets=sum(x['packets']>0 for x in rows),
                              roots_with_publisher_labeled_packet_witness=sum(
                                  x['packets_whose_witness_log_is_publisher_labeled']>0 for x in rows),
                              logs_per_root=[x['logs'] for x in rows],
                              packets_per_root=[x['packets'] for x in rows])
        summary[stratum]=rollup
    output=dict(case=case,root_selection='all native intranet_server fast.log records in the publisher simulation period',
                full_records_byte_verified=raw_ok,support_records_byte_verified=partial_ok,
                support_equivalence_root_contracts=len(answers)*len(CONTRACTS),
                summary=summary,rows=answers)
    (HERE/('ait_'+case+'.audit.json')).write_text(json.dumps(output,indent=2)+'\n')
    print(case,'on-window',summary['published_attack_window'],'off-window roots=',len(answers)-summary['published_attack_window']['past']['roots'],flush=True)
    full.db.close()
    partial.db.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('case',choices=CASES)
    run(parser.parse_args().case)
