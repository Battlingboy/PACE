"""Read one published deflate member in parallel and retain only complete PCAP records in a UTC window."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import struct, requests, zlib, tempfile
from zipfile import ZipFile
from get_remote_zip import RangeView,URL,SIZE
BASE=Path(__file__).resolve().parent
# The publisher's step 4 begins at 18:31:35 UTC. The preceding file rotation runs through 18:31:43.
LO,HI=1758565894,1758565903
WINDOW=BASE/'input'/'caml-step4-window.pcap'
MEMBER='scenario_1_autostart_localaccount/inetfw/logs/log/suricata/log.pcap.1758565260'
def main():
    (BASE/'input').mkdir(exist_ok=True)
    view=RangeView(URL,SIZE)
    info=ZipFile(view).getinfo(MEMBER)
    view.seek(info.header_offset);head=view.read(30);n,x=struct.unpack_from('<HH',head,26)
    start=info.header_offset+30+n+x; size=info.compress_size
    # Bounded disk buffering of downloaded chunks avoids retaining a 1 GiB ZIP in process memory.
    with tempfile.TemporaryDirectory(dir=BASE/'input') as td:
        td=Path(td)
        def fetch(i):
            a=start+i*16*1024*1024;b=min(start+size,a+16*1024*1024)-1
            for attempt in range(3):
                try:
                    with requests.get(URL,params={'piece':f'{a}-{b}'},headers={'Range':f'bytes={a}-{b}'},stream=True,timeout=75) as r:
                        r.raise_for_status()
                        assert r.status_code==206 and r.headers['Content-Range']==f'bytes {a}-{b}/{SIZE}'
                        p=td/str(i)
                        with p.open('wb') as f:
                            for chunk in r.iter_content(131072): f.write(chunk)
                        assert p.stat().st_size==b-a+1
                        return p
                except (requests.RequestException,AssertionError):
                    if attempt==2:raise
        with ThreadPoolExecutor(max_workers=10) as pool, WINDOW.open('wb') as out:
            d=zlib.decompressobj(-15);pending=b'';hashead=False;crc=0;written=0;total=0
            for fn in pool.map(fetch,range((size+16*1024*1024-1)//(16*1024*1024))):
                with fn.open('rb') as chunk:
                    while compressed:=chunk.read(1024*1024):
                        raw=d.decompress(compressed);crc=zlib.crc32(raw,crc);total+=len(raw)
                        data=pending+raw; pos=0
                        if not hashead and len(data)>=24:
                            assert data[:4]==b'\xd4\xc3\xb2\xa1';out.write(data[:24]);pos=24;hashead=True
                        while pos+16<=len(data):
                            sec,us,n,_=struct.unpack_from('<IIII',data,pos)
                            if pos+16+n>len(data):break
                            if LO<=sec<HI:
                                out.write(data[pos:pos+16+n]);written+=1
                            pos+=16+n
                        pending=data[pos:]
                fn.unlink()
            assert d.eof and not pending and crc==info.CRC and total==info.file_size
            print('window packets',written,flush=True)
if __name__=='__main__':main()
