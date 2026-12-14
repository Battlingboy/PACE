"""PCAP witness contract ablation on persisted stores with an optional exact-time column."""
import argparse
import bisect
import collections
import hashlib
import json
import os
import sqlite3
import struct
import zlib
from pathlib import Path

from bench import Truth
from engine import REC, WINDOW, windows, read_rows

HERE = Path(__file__).resolve().parent
SLOT = struct.Struct('<qiII')
STAMP = struct.Struct('<q')
FORMATS = {bytes.fromhex(m):(struct.Struct(e+'IIII'),div) for m,e,div in (
    ('d4c3b2a1','<',1),('a1b2c3d4','>',1),('4d3cb2a1','<',1000),('a1b23c4d','>',1000))}
STRATEGIES = ('always_read_time','guarded_column','guarded_header')


def ro(path):
    return sqlite3.connect(f'file:{path}?mode=ro',uri=True)


def pcap_time(raw, offset, octets, fmt):
    decoder,divisor = fmt
    sec,subsec,caplen,_ = decoder.unpack_from(raw,offset)
    if caplen+16 != octets:
        raise ValueError('invalid PCAP record extent')
    return sec*1_000_000 + subsec//divisor


def make_stores(case, fixture):
    src = ro(fixture)
    if case == 'dapt':
        hdrs = dict(src.execute('SELECT name,global_header FROM pcap_object'))
    else:
        hdrs = dict(src.execute('SELECT member,header FROM container'))
    # This experimental operator has a single codec per store. Reject mixed container codecs.
    magic, = {hdr[:4] for hdr in hdrs.values()}
    fmt = FORMATS[magic]
    verified = 0
    for t,body in src.execute("SELECT t,raw FROM evidence WHERE kind='net'"):
        if pcap_time(body,0,len(body),fmt) != t:
            raise ValueError('original capture disagrees with event time')
        verified += 1
    src.close()
    orig = HERE/'stores'/f'{case}-pack.sqlite'
    primary = HERE/'stores'/f'{case}-contract.sqlite'
    side = HERE/'stores'/f'{case}-contract-time.sqlite'
    stages = [x.with_suffix('.stage') for x in (primary,side)]
    for path in stages:
        path.unlink(missing_ok=True)
    source = ro(orig)
    db,col = (sqlite3.connect(path) for path in stages)
    source.backup(db)
    db.execute('PRAGMA journal_mode=DELETE')
    db.execute('CREATE TABLE pcap_header(member TEXT PRIMARY KEY,header BLOB)')
    db.executemany('INSERT INTO pcap_header VALUES(?,?)',hdrs.items())
    col.execute('CREATE TABLE exact(g INTEGER PRIMARY KEY,t BLOB NOT NULL)')
    blocks = rows = 0
    for g,nav in source.execute('SELECT g,nav FROM blocks ORDER BY g'):
        slim, times = bytearray(), bytearray()
        for t,i,port,offset,length in REC.iter_unpack(nav):
            slim.extend(SLOT.pack(i,port,offset,length))
            times.extend(STAMP.pack(t))
            rows += 1
        blocks += 1
        db.execute('UPDATE blocks SET nav=? WHERE g=?',(slim,g))
        col.execute('INSERT INTO exact VALUES(?,?)',(g,times))
    if rows != verified:
        raise ValueError('capture/packing cardinality mismatch')
    for conn in (db,col):
        conn.commit()
        conn.execute('VACUUM')
        if conn.execute('PRAGMA integrity_check').fetchone() != ('ok',):
            raise ValueError('failed compact database integrity check')
        conn.close()
    source.close()
    for stage,target in zip(stages,(primary,side)):
        os.replace(stage,target)
    return primary,side,dict(verified_packet_headers=verified,blocks=blocks,magic=magic.hex(),
           central_store_bytes=primary.stat().st_size,sidecar_store_bytes=side.stat().st_size,
           retained_time_layout_bytes=primary.stat().st_size+side.stat().st_size,
           original_interleaved_file_bytes=orig.stat().st_size,time_blob_bytes=8*rows)


def encode_times(values,lo,hi,codec):
    if codec=='varint':
        from time_varint import encode
        return encode(values,lo,hi)
    if codec=='absolute':return b''.join(STAMP.pack(t) for t in values)
    if codec!='delta':raise ValueError('unknown time-column encoding')
    width=((hi-lo).bit_length()+7)//8
    return b''.join((t-lo).to_bytes(width,'little') for t in values)

def decode_times(blob,lo,hi,count,codec):
    if codec=='varint':
        from time_varint import decode
        return decode(blob,lo,hi,count)
    if codec=='absolute':
        if len(blob)!=count*STAMP.size:raise ValueError('invalid absolute time column')
        return [v for v, in STAMP.iter_unpack(blob)]
    if codec!='delta':raise ValueError('unknown time-column encoding')
    width=((hi-lo).bit_length()+7)//8
    if len(blob)!=width*count:raise ValueError('invalid delta time column')
    if not width:return [lo]*count
    return [lo+int.from_bytes(blob[i:i+width],'little') for i in range(0,len(blob),width)]

def legal(group, t):
    ix=bisect.bisect_left(group,(t,))
    return group[ix] if ix<len(group) and group[ix][0]<=t+WINDOW else None


def certified_parent(group, low, high, a, b):
    if not low<=a<=b<=high:
        return None
    # With a common lookback width, the first legal log stays first until its timestamp.
    first = legal(group, a)
    return first if first is not None and first[0] >= b else None


def check_closed_boundary_cases():
    # For each small parent set, probe each change point and the immediately adjacent integer ticks.
    observations=[(0,8),(15_000_000,12),(15_000_000,4),(26_000_000,19),
                  (40_000_000,2),(75_000_000,5)]
    cases=certified=0
    for mask in range(1,1 << len(observations)):
        group=sorted(row for ix,row in enumerate(observations) if mask & (1 << ix))
        points=sorted({x+j for t,_ in group for x in (t-WINDOW,t) for j in (-1,0,1)})
        for ix,a in enumerate(points):
            for j,b in enumerate(points[ix:],ix):
                cases+=1
                assert certified_parent(group,a+1,b,a,b) is None
                assert certified_parent(group,a,b-1,a,b) is None
                parent=certified_parent(group,a,b,a,b)
                if parent is not None:
                    certified+=1
                    for ts in points[ix:j+1]:
                        assert min((row for row in group if ts<=row[0]<=ts+WINDOW),default=None)==parent
    return dict(parent_sets=(1 << len(observations))-1,block_ranges=cases,certified_ranges=certified)


def lookup(db, col, aid, strategy, want_raw, fmt, time_codec='absolute', *, return_records=False):
    stats = collections.Counter({k:0 for k in (
        'block_visits','constant_visits','ambiguous_visits','nav_blob_bytes','time_blob_bytes',
        'header_decoded_blocks','header_raw_record_checks','header_new_body_bytes',
        'header_new_uncompressed_bytes','output_new_body_bytes','output_new_uncompressed_bytes',
        'text_blob_bytes','output_raw_bytes','unique_selected_network','selected_logs',
        'exact_column_blocks','output_body_blocks')})
    start,h,p = db.execute('SELECT t,h,p FROM alarm WHERE id=?',(aid,)).fetchone()
    logs = db.execute('SELECT id,t,h,p,port FROM log WHERE h=? AND t BETWEEN ? AND ? '
                      'AND (? IS NULL OR p=?)',(h,start-WINDOW,start,p,p)).fetchall() if h else []
    nav_cache,time_cache,body_cache,header_cache = {},{},{},{}
    selected, locations = {},{}

    def body(g,phase):
        if g not in body_cache:
            codec,blob=db.execute('SELECT compressed,body FROM blockbody WHERE g=?',(g,)).fetchone()
            data=zlib.decompress(blob) if codec else blob
            stats[phase+'_new_body_bytes'] += len(blob)
            stats[phase+'_new_uncompressed_bytes'] += len(data)
            stats['output_body_blocks' if phase=='output' else 'header_decoded_blocks'] += 1
            body_cache[g]=data
        return body_cache[g]

    def times(g,slots,lo,hi,use_header):
        if use_header:
            if g not in header_cache:
                raw=body(g,'header')
                header_cache[g]=[pcap_time(raw,off,n,fmt) for _,_,off,n in slots]
                stats['header_raw_record_checks'] += len(slots)
            return header_cache[g]
        if g not in time_cache:
            value,=col.execute('SELECT t FROM exact WHERE g=?',(g,)).fetchone()
            stats['exact_column_blocks'] += 1
            stats['time_blob_bytes'] += len(value)
            time_cache[g]=decode_times(value,lo,hi,len(slots),time_codec)
        return time_cache[g]

    for host,peer,port,low,high,group in windows(logs,False):
        for span, in db.execute('SELECT span FROM spans WHERE h=? AND p=?',(host,peer)):
            for g,lo,hi in db.execute('SELECT g,lo,hi FROM blocks INDEXED BY starts WHERE h=? AND p=? '
                                       'AND span=? AND lo BETWEEN ? AND ? AND hi>=?',
                                       (host,peer,span,low-span,high,low)):
                stats['block_visits'] += 1
                fixed=None
                if strategy!='always_read_time':
                    fixed=certified_parent(group,low,high,lo,hi)
                    stats['constant_visits' if fixed is not None else 'ambiguous_visits'] += 1
                if g not in nav_cache:
                    encoded,=db.execute('SELECT nav FROM blocks WHERE g=?',(g,)).fetchone()
                    stats['nav_blob_bytes'] += len(encoded)
                    nav_cache[g]=tuple(SLOT.iter_unpack(encoded))
                slots=nav_cache[g]
                if not any(port is None or service==port for _,service,_,_ in slots):
                    continue
                timestamps=None
                if fixed is None:
                    use_header=strategy=='guarded_header'
                    if strategy=='output_aware' and want_raw and g not in time_cache:
                        # A nonempty interval union covers every integer tick between low and high.
                        # If the block lies inside it, a compatible slot already guarantees body delivery.
                        # Otherwise its first/last slot has a known exact time and can prove delivery.
                        inside=low<=lo and hi<=high
                        endpoint_hit=any(low<=t<=high and (port is None or slot[1]==port)
                                         for t,slot in ((lo,slots[0]),(hi,slots[-1])))
                        use_header=g in body_cache or inside or endpoint_hit
                    timestamps=times(g,slots,lo,hi,use_header)
                for ix,(i,service,offset,length) in enumerate(slots):
                    if port is not None and service!=port:
                        continue
                    if timestamps is not None:
                        t=timestamps[ix]
                        parent=legal(group,t) if low<=t<=high else None
                    else:
                        parent=fixed
                    if parent is not None and (i not in selected or parent<selected[i]):
                        selected[i]=parent
                        locations[i]=(g,offset,length)

    lids=sorted(r[0] for r in logs)
    edges=sorted((i,parent[1]) for i,parent in selected.items())
    stats['unique_selected_network']=len(edges)
    stats['selected_logs']=len(lids)
    output=None
    if want_raw:
        records=dict(read_rows(db,'textbody',lids+[aid]))
        stats['text_blob_bytes']=sum(map(len,records.values()))
        for i,(g,off,n) in locations.items():
            frame=body(g,'output')[off:off+n]
            if len(frame)!=n:
                raise ValueError('packet extent exceeds stored block')
            records[i]=frame
        stats['output_raw_bytes']=sum(map(len,records.values()))
        if return_records:
            output=records
        else:
            accum=hashlib.sha256()
            for i,raw in sorted(records.items()):
                accum.update(struct.pack('<qI',i,len(raw)))
                accum.update(raw)
            output=accum.hexdigest()
    return lids,edges,output,stats


def run(case):
    fixture=HERE/('fixtures_a' if case=='dapt' else 'fixtures_b')/(case+'.sqlite')
    primary,side,metadata=make_stores(case,fixture)
    truth=Truth(fixture)
    seeds=sorted(truth.alert,key=lambda i:hashlib.sha256(f'{case}/{i}'.encode()).digest())[:48]
    db,col=ro(primary),ro(side)
    fmt=FORMATS[bytes.fromhex(metadata['magic'])]
    result=dict(dataset=case,storage=metadata,population=len(truth.alert),sample=len(seeds),
                roots=seeds,positive_roots=0,contracts={},oracle_checks=0)
    for aid in seeds:
        lids,edges,size,digest=truth.expected(aid,context=False,forward=False)
        result['positive_roots']+=bool(edges)
        for want_raw in (False,True):
            totals=result['contracts'].setdefault('raw' if want_raw else 'ids',{})
            for method in STRATEGIES:
                rows,links,got,stats=lookup(db,None if method=='guarded_header' else col,
                                            aid,method,want_raw,fmt)
                if rows!=lids or links!=edges or (want_raw and (got!=digest or stats['output_raw_bytes']!=size)):
                    raise AssertionError((case,aid,method,want_raw,len(links),len(edges)))
                result['oracle_checks']+=1
                if method not in totals:
                    totals[method]=collections.Counter()
                totals[method].update(stats)
    for methods in result['contracts'].values():
        for st in methods.values():
            st['fetched_blob_bytes']=sum(st[k] for k in ('nav_blob_bytes','time_blob_bytes','header_new_body_bytes',
                                                         'output_new_body_bytes','text_blob_bytes'))
    db.close()
    col.close()
    truth.db.close()
    print(case,metadata,'roots',len(seeds),'positive',result['positive_roots'],flush=True)
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('datasets',nargs='*',default=['caml','mta','dapt'])
    args=parser.parse_args()
    result=dict(operator='backward, 30 s per hop, earliest legal (log time,ID), closed bounds',
                sample='48 smallest SHA256(dataset/decimal alert ID), or entire population if smaller',
                boundary_sanity=check_closed_boundary_cases(),
                counters='BLOB payload lengths returned by SQLite per query with group-local reuse. Directory rows, '
                         'SQLite page overhead, physical I/O, OS cache, and latency are excluded.',
                datasets=[])
    for case in args.datasets:
        result['datasets'].append(run(case))
    report=HERE/'results/pcap-contract.json'
    temporary=report.with_suffix('.new')
    temporary.write_text(json.dumps(result,indent=2)+'\n')
    os.replace(temporary,report)
