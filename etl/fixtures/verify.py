"""Verify every native witness byte and compute a separate sorted-vector existence oracle."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from contextlib import ExitStack
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
from zipfile import ZipFile
from import_evidence import BASE, DATA, CAML_ARCHIVE

LOOKBACK=300_000_000


def make_index(groups):
    # Sorting ties by descending ID makes the last preceding item the lowest ID on ties.
    return {key: sorted((t,-i) for t,i in vals) for key,vals in groups.items()}


def past(index, key, t):
    ordered=index.get(key,[])
    p=bisect_right(ordered,(t,0))-1
    if p>=0 and ordered[p][0]>=t-LOOKBACK:
        return -ordered[p][1]
    return None


def verify(case):
    with sqlite3.connect(f'file:{BASE}/{case}.sqlite?mode=ro',uri=True) as db, ExitStack() as stack:
        db.row_factory=sqlite3.Row
        if case=='caml':
            archive=stack.enter_context(ZipFile(CAML_ARCHIVE))
        source_streams={}
        packets=defaultdict(list)
        packet_exact=set()
        logs=[]
        alerts=[]
        counts=Counter()
        total_octets=0
        for r in db.execute('select * from evidence join origin using(id) order by id'):
            member,pos=r['member'],r['position']
            if member not in source_streams:
                if case=='bots':
                    native=DATA/'bots'/(r['source']+'.jsonl.gz')
                    f=stack.enter_context(gzip.open(native,'rb'))
                elif case=='caml' and member.startswith('manifestations_filtered/'):
                    f=stack.enter_context(archive.open(member))
                else:
                    local=member
                    if case=='mta' and member.endswith('.pcap'):
                        local='mta.pcap'
                    if case=='mta' and member.endswith('snort-logs.txt'):
                        local='mta-snort-logs.txt'
                    f=stack.enter_context((DATA/local).open('rb'))
                source_streams[member]=f
                if member.endswith('.pcap'):
                    header=db.execute('select header from container where member=?',(member,)).fetchone()[0]
                    assert f.read(24)==header
            f=source_streams[member]
            if case=='bots':
                row=json.loads(f.readline())
                assert int(row['offset'])==pos
                expected=row['result']['_raw'].encode('utf-8')
            else:
                f.seek(pos)
                expected=f.read(r['octets'])
            assert expected==r['raw'] and len(expected)==r['octets']
            assert hashlib.sha256(expected).digest()==r['sha256']
            t,i,h,p,v=r['t'],r['id'],r['host'],r['peer'],r['port']
            counts[r['kind']]+=1
            total_octets+=len(expected)
            if r['kind']=='net' and h is not None and p is not None:
                packets[h,p,None].append((t,i))
                if v is not None:
                    packets[h,p,v].append((t,i))
                packet_exact.add((h,p,t))
            elif r['kind']=='alert':
                alerts.append((t,i,h,p,v))
            elif r['kind']=='log':
                logs.append((t,i,h,p,v))
        packet_ix=make_index(packets)
        eligible=defaultdict(list)
        net_for_log={}
        for t,i,h,p,v in logs:
            n=past(packet_ix,(h,p,v),t)
            if n is not None:
                net_for_log[i]=n
                eligible[h,None].append((t,i))
                if p is not None:
                    eligible[h,p].append((t,i))
        log_ix=make_index(eligible)
        paths=[]
        for t,i,h,p,v in alerts:
            ln=past(log_ix,(h,p),t) if h is not None else None
            if ln is not None:
                paths.append([i,ln,net_for_log[ln]])
        file_report=json.loads((BASE/(case+'.json')).read_text())
        assert paths[:4]==file_report['examples_ids']
        assert len(paths)==file_report['roots_with_closed_past_triple']
        report={'origin_rows_checked':sum(counts.values()),'source_octets_checked':total_octets,'counts':counts,'nonempty_roots':len(paths),
                'empty_roots':len(alerts)-len(paths),'closed_300s_eligible_logs':len(net_for_log),
                'roots_with_same_host_peer_network_microsecond':sum((h,p,t) in packet_exact for t,i,h,p,v in alerts),
                'all_representative_path_ids_sha256':hashlib.sha256(json.dumps(paths,separators=(',',':')).encode()).hexdigest()}
        print(case,report,flush=True)
        return report

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('cases', nargs='+',choices=['caml','mta','bots'])
    cases=ap.parse_args().cases
    for c in cases:
        (BASE/(c+'.audit.json')).write_text(json.dumps(verify(c),indent=2)+'\n')
