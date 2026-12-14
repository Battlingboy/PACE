"""Preserve the complete source/time support for every AIT intranet alert and two-hop query."""
import argparse
import bisect
import hashlib
import json
import os
import re
import sqlite3
import sys
import zlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from fetch import BASE, CASES, HERE, HOST, PREFIX

sys.path.insert(0, str(HERE.parents[1] / 'engine'))
from ingest import DDL, Ingest, binding, frames, ip, lines, micros
from rules import WINDOW

FAST = re.compile(rb'^(\S+)\s+\[\*\*\] \[(\d+):(\d+):(\d+)\] (.*?) \[\*\*\] \[Classification: (.*?)\] \[Priority: (\d+)\] \{([^}]+)\} (\S+) -> (\S+)')
APACHE = re.compile(rb'^(\S+) .*?\[([^\]]+)\]')


def clock(text):
    return micros(datetime.fromisoformat(text).replace(tzinfo=timezone.utc))


def iso(t):
    return datetime.fromtimestamp(t / 1e6, timezone.utc).isoformat()


def parse_fast(raw):
    m = FAST.match(raw)
    if not m:
        raise ValueError(f'invalid Suricata fast record: {raw[:100]!r}')
    t = micros(datetime.strptime(m[1].decode(), '%m/%d/%Y-%H:%M:%S.%f').replace(tzinfo=timezone.utc))
    def endpoint(token):
        text = token.decode()
        if ip(text):
            return ip(text), None
        addr, _, port = text.rpartition(':')
        if not ip(addr) or not port.isdigit():
            raise ValueError(token)
        return ip(addr), int(port)
    a,p = endpoint(m[9])
    b,q = endpoint(m[10])
    return t,a,b,p,q,int(m[3]),int(m[4]),m[5].decode(),int(m[7]),m[6].decode()


def checksums(path, archive):
    crc = 0
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(8<<20),b''):
            h.update(block)
            crc = zlib.crc32(block, crc)
    if path.stat().st_size != archive['size'] or crc != archive['crc']:
        raise ValueError(f'archive integrity: {path}')
    return h.hexdigest()


def extract(case, full=False, input_dir=None, output_dir=None):
    name = 'ait_' + case + ('_full' if full else '')
    root = (input_dir or HERE / 'input') / case
    output_dir = output_dir or HERE
    output_dir.mkdir(parents=True, exist_ok=True)
    idx = json.loads((root/'index.json').read_bytes())
    source = {n:dict(v,sha256=checksums(root/n,v)) for n,v in idx['members'].items()}
    facts = json.loads((root/PREFIX/'facts.json').read_bytes())
    address = facts['ansible_default_ipv4']['address']
    assert facts['facter_timezone'] == 'UTC'
    start,end,attack_begin,attack_end_minute = map(clock,CASES[case])
    attack_end = attack_end_minute + 60_000_000
    final = output_dir/(name+'.sqlite')
    tmp = final.with_suffix('.building')
    tmp.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    db.executescript(DDL + '''
        CREATE VIEW container AS SELECT name AS member,global_header AS header FROM pcap_object;
        CREATE TABLE published_label(id INTEGER PRIMARY KEY REFERENCES evidence(id),name TEXT,line_number INTEGER,
          label_offset INTEGER,raw BLOB);
        CREATE TABLE log_line(id INTEGER PRIMARY KEY REFERENCES evidence(id),member_line INTEGER);
    ''')
    ins = Ingest(db)
    counts = Counter()
    raw_ranges = {}
    def count(kind,t):
        counts[(kind,t//86_400_000_000)] += 1
    def bounds(member,t):
        if member not in raw_ranges:
            raw_ranges[member]=[t,t]
        else:
            span=raw_ranges[member]
            span[0]=min(span[0],t)
            span[1]=max(span[1],t)
    roots = []
    fast = PREFIX+'logs/suricata/fast.log'
    for number,(off,raw) in enumerate(lines(root/fast),1):
        t,a,b,p,q,sid,rev,signature,severity,category = parse_fast(raw)
        if start <= t < end:
            count('alert',t)
            key = binding(a,b,p,q,{address})
            ins.alert(t,*key,raw,fast,off,sid,rev,signature,severity,category,'suricata-publisher-fast')
            db.execute('INSERT INTO log_line VALUES(?,?)',(ins.eid,number))
            roots.append(dict(id=ins.eid,t=t,utc=iso(t),sid=sid,line=number,
                         stratum='published_attack_window' if attack_begin<=t<attack_end else 'outside_published_window'))
    if not roots:
        raise ValueError('publisher alerts missing')
    windows=[]
    for t in sorted(a['t'] for a in roots):
        left, right = max(start,t-2*WINDOW), min(end-1,t+2*WINDOW)
        if windows and left<=windows[-1][1]+1:
            windows[-1][1]=max(windows[-1][1],right)
        else:
            windows.append([left,right])
    lefts=[a for a,b in windows]
    def keep(t):
        if full:
            return start <= t < end
        ix=bisect.bisect_right(lefts,t)-1
        return ix>=0 and t<=windows[ix][1]
    for member in sorted(source):
        if member.startswith(PREFIX) and '/apache2/' in member:
            retained={}
            for number,(off,raw) in enumerate(lines(root/member),1):
                m=APACHE.match(raw)
                if not m:
                    raise ValueError((member,number,raw[:72]))
                t=micros(datetime.strptime(m[2].decode(),'%d/%b/%Y:%H:%M:%S %z'))
                if start<=t<end:
                    count('log',t)
                if keep(t):
                    ins.log(t,ip(m[1].decode()),address,None,raw,member,off,'apache-access','request',HOST,None)
                    db.execute('INSERT INTO log_line VALUES(?,?)',(ins.eid,number))
                    retained[number]=ins.eid
            label_member = member.replace('gather/','labels/',1)
            if label_member in source:
                for off,raw in lines(root/label_member):
                    label=json.loads(raw)
                    if label['line'] in retained:
                        db.execute('INSERT INTO published_label VALUES(?,?,?,?,?)',
                                   (retained[label['line']],label_member,label['line'],off,raw))
        if member.startswith(PREFIX) and '/log.pcap.' in member:
            stream=frames(root/member)
            hdr,link=next(stream)
            db.execute('INSERT INTO pcap_object VALUES(?,?,?)',(member,hdr,link))
            for off,t,raw,fields in stream:
                bounds(member,t)
                if start<=t<end:
                    count('net',t)
                if keep(t):
                    a,b,proto,p,q,n,wire=fields
                    key=binding(a,b,p,q,{address})
                    eid=ins.add('net','pcap',t,*key,raw,member,off)
                    db.execute('INSERT INTO packet VALUES(?,?,?,?,?,?,?,?)',(eid,*fields))
    db.executescript('''
        CREATE INDEX ehp ON evidence(kind,host,peer,t);
        CREATE INDEX eht ON evidence(kind,host,t);
    ''')
    db.commit()
    assert db.execute('PRAGMA integrity_check').fetchone()==('ok',)
    assert not db.execute('PRAGMA foreign_key_check').fetchall()
    retained = {kind:dict(rows=n,bytes=sz) for kind,n,sz in db.execute(
        'SELECT kind,count(*),sum(length(raw)) FROM evidence GROUP BY kind')}
    numlabels = db.execute('select count(*) from published_label').fetchone()[0]
    db.close()
    os.replace(tmp,final)
    output = dict(case=name,producer='AIT-LDSv2.0',publication='https://zenodo.org/records/5789064',
                  url=BASE+case+'.zip',host=HOST,host_ipv4=address,calendar_utc=CASES[case],
                  scope='complete simulation' if full else 'union of two-hop alert query time bands',
                  notes='Published end minute inclusive for attack-window stratification. Simulation end exclusive. All in-simulation native fast alerts retained.',
                  complete_source_rows_per_utc_date={str(datetime.fromtimestamp(d*86400,timezone.utc).date()):{
                      kind:counts[kind,d] for kind in ['net','log','alert']} for d in sorted({d for k,d in counts})},
                  support_windows_us=windows,pcap_member_time_extents_us=raw_ranges,retained=retained,
                  retained_publisher_labeled_log_lines=numlabels,roots=roots,archive_members=source)
    (output_dir/(name+'.json')).write_text(json.dumps(output,indent=2)+'\n')
    (output_dir/(name+'.roots.json')).write_text(json.dumps({name:[a['id'] for a in roots]},indent=2)+'\n')
    print(name,retained,'roots:',len(roots),'labels:',numlabels,flush=True)


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('case',choices=CASES)
    ap.add_argument('--full',action='store_true',help='keep all rows throughout the published simulation')
    ap.add_argument('--input-dir',type=Path,help='Parent of the case-specific archive member directories')
    ap.add_argument('--output-dir',type=Path,help='Store generated SQLite and audit files here')
    args=ap.parse_args()
    extract(args.case,args.full,args.input_dir,args.output_dir)
