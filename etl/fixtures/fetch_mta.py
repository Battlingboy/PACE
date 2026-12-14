"""Read selected publisher ZIP members and produce PCAP replay transaction logs."""
import hashlib
from pathlib import Path
import tempfile
import requests
import subprocess
from zipfile import ZipFile
BASE=Path(__file__).resolve().parent
DATA=BASE/'input'
DATE='2016-02-06'
URL='https://www.malware-traffic-analysis.net/2016/02/06/'
def main():
    DATA.mkdir(exist_ok=True)
    for ext,ending,out in [('pcap.zip','.pcap','mta.pcap'),('emails-and-alerts.zip','-snort-logs.txt','mta-snort-logs.txt')]:
        name=DATE+'-traffic-analysis-exercise'+('.' if ext=='pcap.zip' else '-')+ext
        with tempfile.TemporaryFile(dir=DATA) as tmp:
            with requests.get(URL+name,stream=True,timeout=60) as r:
                r.raise_for_status()
                for chunk in r.iter_content(1<<20):tmp.write(chunk)
            tmp.seek(0)
            with ZipFile(tmp) as z:
                member=next(m for m in z.namelist() if m.endswith(ending))
                # Password convention for the public exercise is specified on the publisher's about page.
                with z.open(member,pwd=b'infected_20160206') as f,(DATA/out).open('wb') as dst:
                    while block:=f.read(1<<20):dst.write(block)
    args=['tshark','-n','-r',str(DATA/'mta.pcap'),'-Y','http.request or (dns.flags.response == 0) or tls.handshake.type == 1','-T','ek']
    for field in ['frame.number','frame.time_epoch','ip.src','ip.dst','tcp.srcport','tcp.dstport','udp.srcport','udp.dstport','http.request.method','dns.qry.name','tls.handshake.extensions_server_name']:
        args.extend(['-e',field])
    with (DATA/'mta.protocol.ek').open('wb') as f:subprocess.run(args,stdout=f,check=True)
if __name__=='__main__':main()
