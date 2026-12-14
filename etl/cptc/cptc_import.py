"""Ingest RIT CPTC 2018 team 1's complete five Splunk exports without a flat-file intermediate."""
import argparse
import calendar
import gzip
import hashlib
import json
import os
import re
import sqlite3
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ARCHIVES = ROOT/'inputs'/'cptc2018'
DEST = ROOT/'corpora'/'cptc2018.sqlite'
FILES = ['suricata_http','suricata_ssh','apache_error','linux_secure','suricata_alert']
CLIENT = re.compile(r'\[client ([0-9.]+):(\d+)\]')
SSH = re.compile(r'\bfrom ([0-9.]+) port (\d+)')
SOURCE = 'https://cptc.rit.edu/cptc3/t1/events/'
SCHEMA = """
CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,source TEXT NOT NULL,t INTEGER NOT NULL,
 peer TEXT,host TEXT,port INTEGER,raw BLOB NOT NULL);
CREATE TABLE origin(id INTEGER PRIMARY KEY REFERENCES evidence,archive TEXT,ordinal INTEGER,cd TEXT,
 indexed_sec INTEGER NOT NULL,UNIQUE(archive,ordinal));
CREATE TABLE network(id INTEGER PRIMARY KEY REFERENCES evidence, flow_id TEXT,proto TEXT,src TEXT,sport INTEGER,
 dst TEXT,dport INTEGER,tx_id INTEGER,app TEXT);
CREATE TABLE hostlog(id INTEGER PRIMARY KEY REFERENCES evidence,task TEXT,pid INTEGER,client_port INTEGER,collector_us INTEGER NOT NULL,source_us INTEGER NOT NULL);
CREATE TABLE alarm(id INTEGER PRIMARY KEY REFERENCES evidence,flow_id TEXT,sid INTEGER,rev INTEGER,
 category TEXT,severity INTEGER,src TEXT,sport INTEGER,dst TEXT,dport INTEGER,proto TEXT,tx_id INTEGER);
"""

def objects(f):
    decoder=json.JSONDecoder()
    buf=''
    eof=False
    while True:
        if not eof and len(buf)<65536:
            s=f.read(131072)
            buf+=s
            eof=not s
        buf=buf.lstrip(' \n\t\r[,')
        if buf.startswith(']'):return
        if not buf and eof:raise ValueError('unterminated archive')
        try: obj,i=decoder.raw_decode(buf)
        except json.JSONDecodeError:
            if eof:raise
            s=f.read(131072)
            buf+=s
            eof=not s
            continue
        yield obj
        buf=buf[i:]

def microseconds(dt):
    return calendar.timegm(dt.utctimetuple())*1_000_000+dt.microsecond

def source_log_time(source,body,published):
    """CPTC publisher UTC anchors Apache's zone and unzoned syslog's year and zone."""
    if source=='apache_error':
        raw_stamp=body[1:body.index(']')]
        native=datetime.strptime(raw_stamp,'%a %b %d %H:%M:%S.%f %Y')
    elif source=='linux_secure':
        native=datetime.strptime(str(published.year)+' '+body[:15],'%Y %b %d %H:%M:%S')
    else:
        raise ValueError(f'unknown CPTC log source {source}')
    exact=microseconds(native)
    if exact//1_000_000!=microseconds(published)//1_000_000:
        raise ValueError('native timestamp disagrees with the publisher UTC second')
    return exact

def main(archives=ARCHIVES, dest=DEST, manifest=ROOT/'results'/'cptc-input.json'):
    import urllib.request
    archives.mkdir(parents=True,exist_ok=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    manifest.parent.mkdir(parents=True, exist_ok=True)
    tmp=dest.with_suffix('.building')
    if tmp.exists():tmp.unlink()
    db=sqlite3.connect(tmp)
    db.executescript(SCHEMA)
    counts=Counter()
    digests={}
    for source in FILES:
        name=source+'.json.gz'
        path=archives/name
        if not path.exists():urllib.request.urlretrieve(SOURCE+name,path)
        digests[name]=hashlib.sha256(path.read_bytes()).hexdigest()
        with gzip.open(path,'rt',encoding='utf-8') as f:
            for i,rec in enumerate(objects(f)):
                body=rec['_raw']
                host=rec['host']
                if source.startswith('suricata_'):
                    obj=json.loads(body)
                    t=microseconds(datetime.strptime(obj['timestamp'],'%Y-%m-%dT%H:%M:%S.%f%z'))
                    peer=obj.get('src_ip')
                    port=obj.get('dest_port')
                    kind='alert' if source=='suricata_alert' else 'net'
                else:
                    published=datetime.fromisoformat(rec['_time'].removesuffix(' UTC'))
                    collector_us=microseconds(published)
                    t=source_log_time(source,body,published)
                    m=(CLIENT if source=='apache_error' else SSH).search(body)
                    peer=m[1] if m else None
                    port=22 if source=='linux_secure' and 'sshd[' in body else None
                    kind='log'
                rid=db.execute('insert into evidence(kind,source,t,peer,host,port,raw) values(?,?,?,?,?,?,?)',
                               (kind,source,t,peer,host,port,body.encode())).lastrowid
                db.execute('insert into origin values(?,?,?,?,?)',(rid,name,i,rec.get('_cd'),int(rec['_indextime'])))
                if kind=='log':
                    task=re.search(r'([\w-]+)\[(\d+)\]',body)
                    pid=re.search(r'\[pid (\d+)\]',body)
                    db.execute('insert into hostlog values(?,?,?,?,?,?)',(rid,task[1] if task else source,
                               int(task[2]) if task else int(pid[1]) if pid else None,int(m[2]) if m else None,collector_us,t))
                else:
                    fid=str(obj['flow_id']) if 'flow_id' in obj else None
                    sock=(obj.get('src_ip'),obj.get('src_port'),obj.get('dest_ip'),obj.get('dest_port'))
                    if kind=='net':
                        db.execute('insert into network values(?,?,?,?,?,?,?,?,?)',
                                   (rid,fid,obj.get('proto'),*sock,obj.get('tx_id'),obj['event_type']))
                    else:
                        a=obj['alert']
                        db.execute('insert into alarm values(?,?,?,?,?,?,?,?,?,?,?,?)',(rid,fid,
                                   a.get('signature_id'),a.get('rev'),a.get('category'),a.get('severity'),
                                   *sock,obj.get('proto'),obj.get('tx_id')))
                counts[source]+=1
        db.commit()
    db.execute('create index native_flow on network(flow_id,src,sport,dst,dport)')
    db.execute('create index native_logs on evidence(kind,host,peer,t)')
    db.commit()
    assert db.execute('pragma integrity_check').fetchone()==('ok',)
    db.close()
    os.replace(tmp,dest)
    manifest.write_text(json.dumps(dict(source=SOURCE,counts=counts,sha256=digests),indent=2))
    print(counts,flush=True)
if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archives', type=Path, default=ARCHIVES)
    parser.add_argument('--out', type=Path, default=DEST)
    parser.add_argument('--manifest', type=Path, default=ROOT/'results'/'cptc-input.json')
    args = parser.parse_args()
    main(args.archives, args.out, args.manifest)
