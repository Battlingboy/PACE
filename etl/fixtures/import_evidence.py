"""Binary PCAP, original multi-line IDS records, and typed log adapters for two published cases."""
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
import argparse, hashlib, ipaddress, json, re, socket, sqlite3, struct, subprocess, zipfile

BASE=Path(__file__).resolve().parent
DATA=BASE/'input'
CAML_ARCHIVE=DATA/'manifestations_filtered.zip'
CAML_STEP='manifestations_filtered/steps/1_autostart_localaccount-4/'
CAML_HOST='172.17.100.121'
MTA_HOST='10.41.245.114'
def utc_us(dt):
    delta=dt.astimezone(timezone.utc)-datetime(1970,1,1,tzinfo=timezone.utc)
    return (delta.days*86400+delta.seconds)*1000000+delta.microseconds

def sha(raw):return hashlib.sha256(raw).hexdigest()

def endpoints(src,dst,sp,dp,host):
    if src==host:return dst,src,sp if host==CAML_HOST else dp
    if dst==host:return src,dst,dp if host==CAML_HOST else sp
    return None,None,None

class Sink:
    def __init__(self,path):
        self.db=sqlite3.connect(path)
        self.db.executescript("""
        CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,source TEXT NOT NULL,t INTEGER NOT NULL,
            peer TEXT, host TEXT, port INTEGER, raw BLOB NOT NULL);
        CREATE TABLE origin(id INTEGER PRIMARY KEY, member TEXT, position INTEGER, octets INTEGER, sha256 BLOB);
        CREATE TABLE container(member TEXT PRIMARY KEY, header BLOB);
        CREATE TABLE audit(name TEXT PRIMARY KEY,value TEXT);
        """)
        self.events=0
    def put(self,kind,source,t,peer,host,port,raw,member,position):
        self.events+=1
        self.db.execute('INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?)',(self.events,kind,source,t,peer,host,port,raw))
        self.db.execute('INSERT INTO origin VALUES(?,?,?,?,?)',(self.events,member,position,len(raw),hashlib.sha256(raw).digest()))
    def metadata(self,key,value):self.db.execute('INSERT INTO audit VALUES (?,?)',(key,json.dumps(value,ensure_ascii=False)))
    def finish(self,path):
        self.db.execute('CREATE INDEX by_native_key ON evidence(kind,host,peer,t,port,id)')
        self.db.commit()
        assert self.db.execute('pragma integrity_check').fetchone()==('ok',)
        for raw,digest in self.db.execute('SELECT raw,sha256 FROM evidence JOIN origin USING(id)'):
            assert hashlib.sha256(raw).digest()==digest
        by={k:[n,l] for k,n,l in self.db.execute('SELECT kind,count(*),sum(length(raw)) FROM evidence GROUP BY kind')}
        # Existence (one legitimate log + packet), event-time antecedents, no future edge.
        match="""
          SELECT a.id,(SELECT l.id FROM evidence AS l
           WHERE l.kind='log' AND l.host=a.host AND (a.peer IS NULL OR l.peer=a.peer)
             AND l.t BETWEEN a.t-300000000 AND a.t
             AND EXISTS(SELECT 1 FROM evidence AS p WHERE p.kind='net' AND p.host=l.host AND p.peer=l.peer
                     AND (l.port IS NULL OR l.port=p.port) AND p.t BETWEEN l.t-300000000 AND l.t)
           ORDER BY l.t DESC,l.id LIMIT 1) log_id
          FROM evidence AS a WHERE a.kind='alert' ORDER BY a.id
        """
        rows=list(self.db.execute(match))
        examples=[]
        for aid,lid in rows:
            if lid is None:continue
            packet=self.db.execute("""SELECT n.id FROM evidence l JOIN evidence n ON n.kind='net' AND n.host=l.host AND n.peer=l.peer
                    AND (l.port IS NULL OR n.port=l.port) AND n.t BETWEEN l.t-300000000 AND l.t WHERE l.id=?
                    ORDER BY n.t DESC,n.id LIMIT 1""",(lid,)).fetchone()
            assert packet; examples.append([aid,lid,packet[0]])
            if len(examples)==4:break
        res={'counts_bytes':by,'alert_roots':len(rows),'roots_with_closed_past_triple':sum(l is not None for _,l in rows),
             'examples_ids':examples,'file_bytes':path.stat().st_size,'metadata':dict(self.db.execute('SELECT name,value FROM audit'))}
        self.db.close();return res

def frames(s,stream,host,member,allow_incomplete=False):
    hdr=stream.read(24);sig=hdr[:4]
    endian='< ' if sig==b'\xd4\xc3\xb2\xa1' else '> ' if sig==b'\xa1\xb2\xc3\xd4' else None
    if endian is None or struct.unpack_from(endian+'I',hdr,20)[0]!=1:raise ValueError('unsupported PCAP format')
    s.db.execute('INSERT INTO container VALUES(?,?)',(member,hdr));stats=Counter()
    while True:
        offset=stream.tell(); h=stream.read(16)
        if not h:break
        if len(h)!=16:
            if allow_incomplete:break
            raise ValueError('truncated record')
        sec,us,n,wire=struct.unpack(endian+'IIII',h);buf=stream.read(n)
        if len(buf)!=n:
            if allow_incomplete:break
            raise ValueError('truncated frame')
        peer=addr=port=None
        if len(buf)>=34:
            proto,st=struct.unpack_from('!H',buf,12)[0],14
            while proto in (0x8100,0x88a8) and st+4<=len(buf):
                proto=struct.unpack_from('!H',buf,st+2)[0];st+=4
            if proto==0x800 and st+20<=len(buf):
                src=socket.inet_ntoa(buf[st+12:st+16]);dst=socket.inet_ntoa(buf[st+16:st+20]);sp=dp=None
                at=st+4*(buf[st]&15)
                if at>=st+20 and buf[st+9] in (6,17) and (struct.unpack_from('!H',buf,st+6)[0]&0x1fff)==0 and at+4<=len(buf):
                    sp,dp=struct.unpack_from('!HH',buf,at)
                peer,addr,port=endpoints(src,dst,sp,dp,host)
        s.put('net','ethernet-pcap',sec*1000000+us,peer,addr,port,h+buf,member,offset)
        stats['records']+=1
    return stats
def mta(s, data=DATA):
    filename='2016-02-06-traffic-analysis-exercise'
    pcap=data/'mta.pcap'
    with pcap.open('rb') as f:frames(s,f,MTA_HOST,filename+'.pcap')
    name=filename+'-emails-and-alerts/'+filename+'-snort-logs.txt'
    raw=(data/'mta-snort-logs.txt').read_bytes()
    starts=[m.start() for m in re.finditer(rb'(?m)^\[\*\*\]',raw)]+[len(raw)]
    for off,end in zip(starts,starts[1:]):
        chunk=raw[off:end]
        m=re.search(rb'(?m)^(\d\d/\d\d-\d\d:\d\d:\d\d\.\d+) (\d+\.\d+\.\d+\.\d+)(?::(\d+))? -> (\d+\.\d+\.\d+\.\d+)(?::(\d+))?',chunk)
        if not m:raise ValueError('unrecognized Snort alert')
        t=utc_us(datetime.strptime('2016/'+m[1].decode(),'%Y/%m/%d-%H:%M:%S.%f').replace(tzinfo=timezone.utc))
        peer,host,port=endpoints(m[2].decode(),m[4].decode(),int(m[3]) if m[3] else None,int(m[5]) if m[5] else None,MTA_HOST)
        s.put('alert','publisher-snort-full',t,peer,host,port,chunk,name,off)
    with (data/'mta.protocol.ek').open('rb') as f:
        while True:
            pos=f.tell();line=f.readline()
            if not line:break
            x=json.loads(line)
            if 'layers' not in x:continue
            j=x['layers']
            if 'ip_src' not in j or 'ip_dst' not in j:continue
            a=j['ip_src'][0];b=j['ip_dst'][0]
            sp=int((j.get('tcp_srcport') or j.get('udp_srcport'))[0]);dp=int((j.get('tcp_dstport') or j.get('udp_dstport'))[0])
            peer,h,port=endpoints(a,b,sp,dp,MTA_HOST)
            s.put('log','offline-tshark-protocol-ek',int(Decimal(j['frame_time_epoch'][0])*1000000),peer,h,port,line,'mta.protocol.ek',pos)
    s.metadata('mta',{'case':'Cupid’s Arrow Online','log_derivation':'offline tshark DNS request, HTTP request and TLS ClientHello transactions from same full capture; no independent host log',
                             'source':'https://www.malware-traffic-analysis.net/2016/02/06/index.html',
                             'endpoint_role':'host is PCAP single affected workstation, port is remote service port; unknown endpoint retained as NULL',
                             'alert_time_assumption':'publisher Snort wall clock rendered as UTC, fractional seconds retained; untimed email material unused; no CSV accessed'})
def caml(s, data=DATA, archive=CAML_ARCHIVE):
    pcap=data/'caml-step4-window.pcap'
    with pcap.open('rb') as f:frames(s,f,CAML_HOST,pcap.name)
    with zipfile.ZipFile(archive) as z:
        for path,kind in [('videoserver/logs/access.log.2','log'),('inetfw/logs/log/suricata/fast.log','alert')]:
            member=CAML_STEP+path
            with z.open(member) as f:
                pos=0
                for line in f:
                    if kind=='log':
                        m=re.search(rb'^(\S+) \S+ \S+ \[([^\]]+)\]',line)
                        assert m
                        dt=datetime.strptime(m[2].decode(),'%d/%b/%Y:%H:%M:%S %z')
                        peer=m[1].decode();host=CAML_HOST;port=None;source='apache-combined'
                    else:
                        m=re.search(rb'^(\S+) .*?\{(\w+)\}\s+([0-9.]+)(?::(\d+))? -> ([0-9.]+)(?::(\d+))?',line)
                        assert m
                        dt=datetime.strptime(m[1].decode(),'%m/%d/%Y-%H:%M:%S.%f').replace(tzinfo=timezone.utc)
                        peer,host,port=endpoints(m[3].decode(),m[5].decode(),int(m[4]) if m[4] else None,int(m[6]) if m[6] else None,CAML_HOST)
                        source='publisher-suricata-fast'
                    s.put(kind,source,utc_us(dt),peer,host,port,line,member,pos);pos+=len(line)
    s.metadata('caml',{'case':'scenario 1 autostart/localaccount, publisher step 4','window_of_pcap_utc_seconds':[1758565894,1758565903],'log_alerts':'all published filtered step 4 access.log.2 + fast.log',
                    'local_server':'videoserver 172.17.100.121 from corresponding Wazuh agent metadata; access log omits service port so it is NULL',
                    'source':'https://zenodo.org/records/18861762','pcaps':'https://zenodo.org/records/18701095',
                    'clock':'Apache explicitly +0000; fast.log treated as UTC, checked against corresponding Suricata timestamp embedded in Wazuh metadata',
                    'source_relation':'PCAP and NIDS observe packet traffic; webserver access log is separate instrument'})
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('case',choices=['mta','caml'])
    ap.add_argument('--input-dir',type=Path,default=DATA)
    ap.add_argument('--output-dir',type=Path,default=BASE)
    ap.add_argument('--caml-archive',type=Path)
    a=ap.parse_args()
    a.output_dir.mkdir(parents=True,exist_ok=True)
    dest=a.output_dir/(a.case+'.sqlite');tmp=dest.with_suffix('.building');tmp.unlink(missing_ok=True);s=Sink(tmp)
    if a.case=='mta':
        mta(s,a.input_dir)
    else:
        caml(s,a.input_dir,a.caml_archive or a.input_dir/'manifestations_filtered.zip')
    res=s.finish(tmp);tmp.replace(dest)
    (a.output_dir/(a.case+'.json')).write_text(json.dumps(res,indent=2)+'\n')
    print(json.dumps({k:v for k,v in res.items() if k!='metadata'}),flush=True)
if __name__=='__main__':main()
