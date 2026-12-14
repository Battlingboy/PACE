"""Import public Splunk BOTSv1 JSON exports for the investigated endpoint and fixed time window."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

import requests
from import_evidence import BASE, DATA, Sink, utc_us

SOURCES = ['stream-http', 'iis', 'XmlWinEventLog-Microsoft-Windows-Sysmon-Operational', 'suricata']
URL = 'https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/botsv1.{}.json.gz'
TARGET = '192.168.250.70'
START = utc_us(datetime(2016, 8, 10, 21, 30, tzinfo=timezone.utc))
END = utc_us(datetime(2016, 8, 10, 22, 30, tzinfo=timezone.utc))
CASE = DATA / 'bots'
CATEGORIES = {'stream-http':'net', 'iis':'log', 'suricata':'alert', SOURCES[2]:'log'}


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def stream_fields(raw):
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # Some Stream _raw payload strings contain non-JSON backslash escapes.
        # Escape only unsupported members of an odd-length backslash run in the parse view.
        def literal_backslash(m):
            slashes, char = m.group(1), m.group(2)
            return slashes + ('\\' if len(slashes) % 2 and char not in '"\\/bfnrtu' else '') + char
        return json.loads(re.sub(r'(\\+)(.)', literal_backslash, raw, flags=re.DOTALL), strict=False)


def native_record(name, event):
    """Select native start/end semantics and field roles for each source as published."""
    raw = event['_raw']
    if name == 'iis':
        date, time, server, method, uri, query, port, user, client, *_ = raw.split()
        src, sp, dst, dp = client, None, server, port
        dt = datetime.fromisoformat(date + 'T' + time + '+00:00')
    elif name == SOURCES[2]:
        x = ElementTree.fromstring(raw)
        if x.findtext('{*}System/{*}EventID') != '3':
            return None
        fields = {f.get('Name'):f.text for f in x.findall('{*}EventData/{*}Data')}
        src, sp = fields.get('SourceIp'), fields.get('SourcePort')
        dst, dp = fields.get('DestinationIp'), fields.get('DestinationPort')
        dt = datetime.fromisoformat(fields['UtcTime'] + '+00:00')
    else:
        x = stream_fields(raw) if name == 'stream-http' else json.loads(raw)
        if name == 'suricata' and x.get('event_type') != 'alert':
            return None
        src, sp = x.get('src_ip'), x.get('src_port')
        dst, dp = x.get('dest_ip'), x.get('dest_port')
        clock = x['endtime'] if name == 'stream-http' else x['timestamp']
        if name == 'suricata' and clock[-5:-4] in ('+', '-'):
            clock = clock[:-2] + ':' + clock[-2:]
        dt = datetime.fromisoformat(clock.replace('Z','+00:00'))
    if dst == TARGET and str(dp) == '80':
        peer = src
    elif src == TARGET and str(sp) == '80':
        peer = dst
    else:
        return None
    t = utc_us(dt)
    if START <= t < END:
        return t, peer, raw.encode('utf-8')
    return None


def select(args):
    CASE.mkdir(parents=True, exist_ok=True)
    def one(name):
        packed=args.archives/(name+'.gz')
        if not packed.exists():
            with requests.get(URL.format(name),stream=True,timeout=(20,180)) as r, packed.with_suffix('.part').open('wb') as f:
                r.raise_for_status()
                for chunk in r.iter_content(1 << 20):
                    f.write(chunk)
            packed.with_suffix('.part').replace(packed)
        dest = CASE/(name+'.jsonl.gz')
        rows=kept=0
        with gzip.open(packed,'rb') as source, gzip.open(dest,'wb',compresslevel=2) as subset:
            for line in source:
                rows += 1
                # Necessary lexical predicates in these publisher JSON exports; final predicates parse the native payload.
                if b'192.168.250.70' not in line or b'2016-08-10' not in line:
                    continue
                if name=='suricata' and b'alert' not in line:
                    continue
                event=json.loads(line)['result']
                if native_record(name,event) is not None:
                    kept += 1
                    subset.write(line)
        print(name,'read',rows,'selected',kept,flush=True)
        return {'file':name, 'url':URL.format(name),'rows_read':rows,'rows_selected':kept,
                'archive_bytes':packed.stat().st_size,'archive_sha256':digest(packed),'subset_sha256':digest(dest)}
    args.archives.mkdir(parents=True,exist_ok=True)
    with ThreadPoolExecutor(4) as pool:
        manifest=list(pool.map(one,SOURCES))
    (CASE/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')


def build():
    manifest=json.loads((CASE/'manifest.json').read_text())
    dest=BASE/'bots.sqlite'
    tmp=dest.with_suffix('.building')
    tmp.unlink(missing_ok=True)
    s=Sink(tmp)
    for item in manifest:
        name=item['file']
        p=CASE/(name+'.jsonl.gz')
        assert digest(p)==item['subset_sha256']
        with gzip.open(p,'rb') as f:
            for line in f:
                doc=json.loads(line)
                t,peer,raw=native_record(name,doc['result'])
                s.put(CATEGORIES[name], name, t, peer, TARGET, 80, raw, URL.format(name), int(doc['offset']))
    s.metadata('bots',{'source':'https://github.com/splunk/botsv1','window_utc':['2016-08-10T21:30:00Z','2016-08-10T22:30:00Z'],
                       'endpoint':'192.168.250.70:80', 'network':'native Splunk Stream HTTP transaction, native endtime, no full packet',
                       'log':'native IIS W3C server access log and Sysmon event 3 XML UtcTime when present',
                       'alert':'native EVE alert, timestamp parsed using supplied UTC offset',
                       'raw':'published JSON export _raw decoded to UTF-8; origin.position is exporter offset, not byte position',
                       'manifests':manifest})
    result=s.finish(tmp)
    tmp.replace(dest)
    (BASE/'bots.json').write_text(json.dumps(result,indent=2)+'\n')
    print({k:v for k,v in result.items() if k!='metadata'})

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('action',choices=['fetch','build'])
    ap.add_argument('--archives',type=Path)
    a=ap.parse_args()
    if a.action=='fetch':
        if a.archives is None:
            with TemporaryDirectory() as td:
                a.archives=Path(td)
                select(a)
        else:
            select(a)
    else:
        build()
