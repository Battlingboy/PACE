"""Snapshot-local witness queries over immutable binary, log and alarm bodies held inside SQLite."""
import bisect
import hashlib
import itertools
import os
import sqlite3
import struct
import time
import zlib
from collections import defaultdict
from pathlib import Path
from rules import CONTEXT,FORWARD,PAST,WINDOW

REC = struct.Struct('<qqiII')  # event time in microseconds, evidence ID, service port, body start and length
MAX_GROUP = 64
MAX_BYTES = 128*1024
BATCH = 8192

def connect(path):
    db=sqlite3.connect(path)
    db.execute('pragma cache_size=-2048')
    db.execute('pragma mmap_size=0')
    db.execute('pragma synchronous=FULL')
    return db

def init(path, layout):
    db=connect(path)
    db.execute('pragma journal_mode=WAL')
    db.executescript("""
    CREATE TABLE clock(epoch INTEGER PRIMARY KEY,rows_added INTEGER NOT NULL);
    CREATE TABLE sources(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE);
    CREATE TABLE log(id INTEGER PRIMARY KEY,t INTEGER NOT NULL,h TEXT,p TEXT,port INTEGER,s INTEGER);
    CREATE TABLE alarm(id INTEGER PRIMARY KEY,t INTEGER NOT NULL,h TEXT,p TEXT,port INTEGER,s INTEGER);
    CREATE TABLE textbody(id INTEGER PRIMARY KEY,raw BLOB NOT NULL);
    CREATE INDEX lp ON log(h,p,t,id,port);
    CREATE INDEX lh ON log(h,t,id,p,port);
    """)
    if layout=='pack':
        db.executescript("""
        CREATE TABLE blocks(g INTEGER PRIMARY KEY,h TEXT,p TEXT,span INTEGER,lo INTEGER,hi INTEGER,
                            nav BLOB NOT NULL);
        CREATE INDEX starts ON blocks(h,p,span,lo,hi);
        CREATE TABLE spans(h TEXT,p TEXT,span INTEGER,PRIMARY KEY(h,p,span)) WITHOUT ROWID;
        CREATE TABLE blockbody(g INTEGER PRIMARY KEY,compressed INTEGER,body BLOB NOT NULL);
        CREATE TABLE net_source(id INTEGER PRIMARY KEY,s INTEGER,g INTEGER,slot INTEGER);
        """)
    else:
        db.executescript("""
        CREATE TABLE net(id INTEGER PRIMARY KEY,t INTEGER NOT NULL,h TEXT,p TEXT,port INTEGER,s INTEGER);
        CREATE INDEX nk ON net(h,p,t,id,port);
        CREATE TABLE netbody(id INTEGER PRIMARY KEY,raw BLOB NOT NULL);
        """)
    if layout in ('rowp','rowzp'):db.execute('create index nk_port on net(h,p,port,t,id)')
    db.commit()
    return db

# A wider sorted block would need a geometric bound outside SQLite INTEGER.
MAX_BLOCK_SPAN = 1 << 62

def span_bound(delta):
    if not delta:return 0
    # Geometric buckets; the seek includes BOTH window limits even in the presence of late appends.
    return 1 << (delta-1).bit_length()

def emit_group(db,h,p,items):
    nav=bytearray()
    body=bytearray()
    for t,i,port,raw,source_id in items:
        nav.extend(REC.pack(t,i,-1 if port is None else port,len(body),len(raw)))
        body.extend(raw)
    lo,hi=items[0][0],items[-1][0]
    bound=span_bound(hi-lo)
    g=db.execute('insert into blocks(h,p,span,lo,hi,nav) values(?,?,?,?,?,?)',(h,p,bound,lo,hi,nav)).lastrowid
    if h is not None and p is not None:
        db.execute('insert or ignore into spans values(?,?,?)',(h,p,bound))
    encoded=zlib.compress(body,1)
    compressed=len(encoded)<len(body)
    db.execute('insert into blockbody values(?,?,?)',(g,int(compressed),encoded if compressed else body))
    db.executemany('insert into net_source values(?,?,?,?)',((item[1],item[4],g,slot) for slot,item in enumerate(items)))

def append(db,layout,rows,epoch,native_writer=None):
    with db:
        if not db.in_transaction:db.execute('begin immediate')
        previous=db.execute('select max(epoch) from clock').fetchone()[0]
        if previous is not None and epoch<=previous:raise ValueError('epoch must advance')
        ids={r[0] for r in rows}
        if len(ids)!=len(rows):raise sqlite3.IntegrityError('duplicate input evidence ID')
        # The two primary keys are separate physical structures but share one public ID space.
        net_table='net_source' if layout=='pack' else 'net'
        for other,keys in [('textbody',[r[0] for r in rows if r[1]=='net']),
                           (net_table,[r[0] for r in rows if r[1]!='net'])]:
            for ix in range(0,len(keys),480):
                subset=keys[ix:ix+480]
                params=','.join('?' for _ in subset)
                if db.execute(f'select 1 from {other} where id in ({params}) limit 1',subset).fetchone():
                    raise sqlite3.IntegrityError('evidence ID already belongs to another kind')
        _append(db,layout,rows,epoch)
        if native_writer is not None:native_writer(db,rows)

def _append(db,layout,rows,epoch):
    distinct={r[2] for r in rows}
    db.executemany('insert or ignore into sources(name) values(?)',[(s,) for s in sorted(distinct)])
    src=dict(db.execute('select name,id from sources'))
    networks=defaultdict(list)
    for i,kind,s,t,p,h,port,raw in rows:
        if kind not in ('net','log','alert') or t is None or not isinstance(raw,bytes):
            raise ValueError(f'unusable input record {i} in epoch {epoch}')
        if kind=='net' and layout=='pack':
            networks[h,p].append((t,i,port,raw,src[s]))
            continue
        table={'net':'net','log':'log','alert':'alarm'}[kind]
        db.execute(f'insert into {table} values(?,?,?,?,?,?)',(i,t,h,p,port,src[s]))
        body='netbody' if kind=='net' else 'textbody'
        if layout in ('rowz','rowzp') and kind=='net':
            encoded=zlib.compress(raw,1)
            raw=b'Z'+encoded if len(encoded)<len(raw) else b'R'+raw
        db.execute(f'insert into {body} values(?,?)',(i,raw))
    for (h,p),items in networks.items():
        group=[]
        size=0
        for item in sorted(items,key=lambda r:r[:2]):
            if group and (len(group)==MAX_GROUP or size+len(item[3])>MAX_BYTES
                          or item[0]-group[0][0]>MAX_BLOCK_SPAN):
                emit_group(db,h,p,group)
                group=[]
                size=0
            group.append(item)
            size+=len(item[3])
        if group:emit_group(db,h,p,group)
    db.execute('insert into clock values(?,?)',(epoch,len(rows)))

def batches(src):
    db=sqlite3.connect(f'file:{src}?mode=ro',uri=True)
    # Import replay ordered by recorded event time. A separate benchmark tests late transport.
    cur=db.execute('select id,kind,source,t,peer,host,port,raw from evidence order by t,id')
    while True:
        batch=cur.fetchmany(BATCH)
        if not batch:break
        yield batch
    db.close()

def build(src,target,layout):
    target=Path(target)
    tmp=target.with_suffix('.building')
    if tmp.exists():tmp.unlink()
    db=init(tmp,layout)
    start=time.perf_counter()
    for idx,rows in enumerate(batches(src),1):
        append(db,layout,rows,idx)
    db.execute('pragma wal_checkpoint(truncate)')
    assert db.execute('pragma quick_check').fetchone()==('ok',)
    db.close()
    tmp.replace(target)
    return {'seconds':time.perf_counter()-start,'bytes':target.stat().st_size,'batches':idx}

def windows(logs,context,forward=False):
    rule=FORWARD if forward else CONTEXT if context else PAST
    groups=defaultdict(list)
    for i,t,h,p,port in logs:
        if h and p:groups[h,p,port].append((t,i))
    for (h,p,port),parents in groups.items():
        parents.sort()
        spans=[]
        for t,_ in parents:
            lo,hi=rule.network(t)
            if spans and lo<=spans[-1][1]+1:spans[-1]=(spans[-1][0],max(hi,spans[-1][1]))
            else:spans.append((lo,hi))
        for lo,hi in spans:
            yield h,p,port,lo,hi,parents

def packed(db,h,p,lo,hi):
    lo=max(-(1<<63),lo)
    hi=min((1<<63)-1,hi)
    if lo>hi:return
    for (span,) in db.execute('select span from spans where h=? and p=?',(h,p)):
        for g,nav in db.execute('''select g,nav from blocks indexed by starts
                where h=? and p=? and span=? and lo between ? and ? and hi>=?''',(h,p,span,max(-(1<<63),lo-span),hi,lo)):
            for t,i,port,off,n in REC.iter_unpack(nav):
                if lo<=t<=hi:yield i,t,None if port<0 else port,(g,off,n)

def read_rows(db,table,ids):
    it=iter(sorted(ids))
    while True:
        sub=list(itertools.islice(it,500))
        if not sub:break
        qs=','.join('?' for _ in sub)
        yield from db.execute(f'select id,raw from {table} where id in ({qs})',sub)

def unpack_row(data):
    return zlib.decompress(data[1:]) if data[:1]==b'Z' else data[1:]

def resolve(db,layout,i):
    row=db.execute('select raw from textbody where id=?',(i,)).fetchone()
    if row:return row[0]
    if layout!='pack':
        row=db.execute('select raw from netbody where id=?',(i,)).fetchone()
        if not row:raise KeyError(i)
        return unpack_row(row[0]) if layout in ('rowz','rowzp') else row[0]
    row=db.execute('select n.slot,b.nav,p.compressed,p.body from net_source n join blocks b on n.g=b.g join blockbody p on n.g=p.g where n.id=?',(i,)).fetchone()
    if not row:raise KeyError(i)
    slot,nav,codec,payload=row
    t,rid,port,off,size=REC.unpack_from(nav,slot*REC.size)
    if rid!=i:raise ValueError('locator mismatch')
    body=zlib.decompress(payload) if codec else payload
    return body[off:off+size]

def query(db,layout,aid,context=False,want_raw=False,forward=False):
    root=db.execute('select t,h,p from alarm where id=?',(aid,)).fetchone()
    if root is None:raise KeyError(aid)
    a,h,p=root
    q='select id,t,h,p,port from log where h=? and t between ? and ?'
    rule=FORWARD if forward else CONTEXT if context else PAST
    args=[h,*rule.logs(a)]
    if p:
        q+=' and p=?'
        args.append(p)
    logs=db.execute(q,args).fetchall() if h else []
    parents={}
    locs={}
    for h,p,port,lo,hi,group in windows(logs,context,forward):
        if layout=='pack':
            candidates=packed(db,h,p,lo,hi)
        else:
            if layout in ('rowp','rowzp') and port is not None:
                candidates=db.execute('select id,t,port,NULL from net indexed by nk_port where h=? and p=? and port=? and t between ? and ?',(h,p,port,lo,hi))
            else:
                candidates=db.execute('select id,t,port,NULL from net indexed by nk where h=? and p=? and t between ? and ?',(h,p,lo,hi))
        for i,t,service,loc in candidates:
            if port is not None and service!=port:continue
            lower,upper=rule.parent_bounds(t)
            j=bisect.bisect_left(group,(lower,))
            if j==len(group) or group[j][0]>upper:continue
            parent=group[j]
            if i not in parents or parent<parents[i]:
                parents[i]=parent
                locs[i]=loc
    lids=sorted(r[0] for r in logs)
    edges=sorted((i,pid) for i,(_,pid) in parents.items())
    digest=hashlib.sha256()
    outbytes=0
    if want_raw:
        bodies=dict(read_rows(db,'textbody',lids+[aid]))
        if layout!='pack':
            for i,data in read_rows(db,'netbody',parents):
                bodies[i]=unpack_row(data) if layout in ('rowz','rowzp') else data
        else:
            fetch=defaultdict(list)
            for i,(g,off,n) in locs.items():fetch[g].append((i,off,n))
            for g,items in fetch.items():
                compressed,data=db.execute('select compressed,body from blockbody where g=?',(g,)).fetchone()
                if compressed:data=zlib.decompress(data)
                for i,off,n in items:bodies[i]=data[off:off+n]
        for i,data in sorted(bodies.items()):
            digest.update(struct.pack('<qI',i,len(data)))
            digest.update(data)
            outbytes+=len(data)
    return lids,edges,outbytes,digest.hexdigest() if want_raw else ''
