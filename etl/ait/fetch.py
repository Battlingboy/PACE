"""Fetch only the intranet host's native evidence and its publisher labels."""
import argparse
import hashlib
import json
import struct
import sys
import threading
import time
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
from range_zip import HTTPFile

CASES = {
    'russellmitchell': ['2022-01-21', '2022-01-25', '2022-01-24 03:01', '2022-01-24 04:39'],
    'fox': ['2022-01-15', '2022-01-20', '2022-01-18 11:59', '2022-01-18 13:15'],
}
BASE = 'https://zenodo.org/records/5789064/files/'
HOST = 'intranet_server'
PREFIX = f'gather/{HOST}/'
LOCAL = threading.local()


def selected(n):
    relative = n.removeprefix(PREFIX)
    return (n == PREFIX + 'facts.json' or
            n.startswith(PREFIX) and ('apache2/' in relative and '-access.log' in relative or
            'suricata/log.pcap.' in relative or relative == 'logs/suricata/fast.log') or
            n.startswith(f'labels/{HOST}/logs/apache2/') and '-access.log' in n or
            n == f'labels/{HOST}/logs/suricata/fast.log')


def archive_index(case):
    root = HERE / 'input' / case
    root.mkdir(parents=True, exist_ok=True)
    cache = root / 'index.json'
    if cache.exists():
        return json.loads(cache.read_text())
    url = BASE + case + '.zip'
    remote = HTTPFile(url)
    with zipfile.ZipFile(remote) as arc:
        members = {i.filename: dict(offset=i.header_offset, size=i.file_size,
                   compressed=i.compress_size, crc=i.CRC, method=i.compress_type)
                   for i in arc.infolist() if selected(i.filename) and i.file_size}
    result = dict(url=url, archive_bytes=remote.length, members=members)
    cache.write_text(json.dumps(result, indent=2) + '\n')
    return result


def range_get(index, start, end):
    if not hasattr(LOCAL, 'session'):
        LOCAL.session = requests.Session()
    for attempt in range(6):
        try:
            url = index['url'] + f'?bytes={start}-{end}'
            with LOCAL.session.get(url, headers={'Range':f'bytes={start}-{end}'}, timeout=(25, 150)) as response:
                if response.status_code != 206 or response.headers.get('Content-Range') != f'bytes {start}-{end}/{index["archive_bytes"]}':
                    raise IOError(f'range {start}-{end}: {response.status_code} {response.headers.get("Content-Range")}')
                result = response.content
                if len(result) != end-start+1:
                    raise IOError('short range')
                return result
        except (requests.RequestException, IOError):
            if attempt == 5:
                raise
            time.sleep(2**attempt)


def fetch_member(case, index, name, item):
    path = HERE / 'input' / case / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.stat().st_size == item['size']:
        return
    off = item['offset']
    header = range_get(index, off, off+29)
    assert header[:4] == b'PK\x03\x04'
    fname_size, ext_size = struct.unpack_from('<HH', header, 26)
    base = off + 30 + fname_size + ext_size
    chunk = 8 << 20
    parts = [(base+i, base+min(i+chunk, item['compressed'])-1) for i in range(0,item['compressed'],chunk)]
    def get_part(bounds):
        start,end = bounds
        cache = path.parent / (path.name + f'.{start}.part')
        if not cache.exists() or cache.stat().st_size != end-start+1:
            temp = cache.with_suffix('.part.tmp')
            temp.write_bytes(range_get(index,start,end))
            temp.replace(cache)
        return cache

    crc = 0
    decoder = zlib.decompressobj(-15) if item['method'] == 8 else None
    if item['method'] not in (8, 0):
        raise ValueError(item['method'])
    temp = path.with_suffix(path.suffix + '.building')
    with ThreadPoolExecutor(max_workers=4) as pool, temp.open('wb') as out:
        for cache in pool.map(get_part, parts):
            data = cache.read_bytes()
            if decoder:
                data = decoder.decompress(data)
            out.write(data)
            crc = zlib.crc32(data, crc)
        if decoder:
            assert decoder.eof
    assert temp.stat().st_size == item['size'] and crc == item['crc']
    temp.replace(path)
    for start,end in parts:
        (path.parent / (path.name + f'.{start}.part')).unlink()
    print(case, name, item['size'], flush=True)


def fetch(case):
    index = archive_index(case)
    print(case, 'selected',len(index['members']), 'members', flush=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(fetch_member,case,index,name,item) for name,item in sorted(index['members'].items(),key=lambda x:-x[1]['compressed'])]
        for job in jobs:
            job.result()


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('case', choices=CASES)
    fetch(ap.parse_args().case)
