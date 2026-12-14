"""SQLite schema, byte-preserving PCAP reader, and AIT source record writer."""
from datetime import datetime, timezone
import hashlib
import ipaddress
import struct
UTC = timezone.utc
EPOCH = datetime(1970,1,1,tzinfo=UTC)
SERVICE={20,21,22,23,25,53,67,68,80,88,111,123,135,137,138,139,143,161,389,443,445,464,465,514,587,636,993,995,1433,3306,3389,5432,5985,8000,8080,8443,9000,9001,9002,9003,9200}
DDL="""
CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('alert','log','net')),
 source TEXT NOT NULL,t INTEGER NOT NULL,peer TEXT,host TEXT,port INTEGER,raw BLOB NOT NULL);
CREATE TABLE origin(id INTEGER PRIMARY KEY REFERENCES evidence(id),name TEXT NOT NULL,offset INTEGER NOT NULL);
CREATE TABLE pcap_object(name TEXT PRIMARY KEY,global_header BLOB NOT NULL,link_type INTEGER NOT NULL);
CREATE TABLE packet(id INTEGER PRIMARY KEY REFERENCES evidence(id),src TEXT,dst TEXT,proto INTEGER,
 sport INTEGER,dport INTEGER,caplen INTEGER NOT NULL,wirelen INTEGER NOT NULL);
CREATE TABLE signal(id INTEGER PRIMARY KEY REFERENCES evidence(id),signature_id INTEGER,rev INTEGER,
 signature TEXT,severity INTEGER,category TEXT,producer TEXT NOT NULL);
CREATE TABLE host_log(id INTEGER PRIMARY KEY REFERENCES evidence(id),family TEXT NOT NULL,record_type TEXT,
 observer TEXT,principal TEXT);
"""
def micros(x):
    d=x-EPOCH
    return (d.days*86400+d.seconds)*1000000+d.microseconds
def ip(s):
    try:return str(ipaddress.ip_address(s))
    except (ValueError,TypeError):return None

def binding(a,b,p,q,hosts):
    if not (a and b):return (None,None,None)
    recognized=[port for port in (p,q) if port in SERVICE]
    service=recognized[0] if len(set(recognized))==1 else None
    if a in hosts and b not in hosts:return b,a,service
    if b in hosts and a not in hosts:return a,b,service
    # When both endpoints are monitored, favour the identifiable server role.
    if a in hosts and b in hosts and service is not None:
        if p==service and q!=service:return b,a,service
        if q==service and p!=service:return a,b,service
    return None,None,service

def frames(path):
    with path.open('rb') as f:
        gh=f.read(24)
        variants={b'\xd4\xc3\xb2\xa1':('<',1),b'\xa1\xb2\xc3\xd4':('>',1),
                  b'\x4d\x3c\xb2\xa1':('<',1000),b'\xa1\xb2\x3c\x4d':('>',1000)}
        en,factor=variants[gh[:4]];link=struct.unpack_from(en+'I',gh,20)[0]
        if link not in (1,113):raise ValueError((path,link))
        yield gh,link
        while True:
            pos=f.tell();hdr=f.read(16)
            if not hdr:break
            ts,sub,n,wire=struct.unpack(en+'IIII',hdr);fr=f.read(n)
            if len(fr)!=n:raise ValueError('truncated')
            src=dst=proto=p=q=None
            l2=14 if link==1 else 16
            if len(fr)>=l2:
                tag=int.from_bytes(fr[l2-2:l2],'big')
                while tag in (0x8100,0x88a8) and len(fr)>=l2+4:
                    l2+=4;tag=int.from_bytes(fr[l2-2:l2],'big')
                if tag==0x0800 and len(fr)>=l2+20 and fr[l2]>>4==4:
                    src=str(ipaddress.IPv4Address(fr[l2+12:l2+16]));dst=str(ipaddress.IPv4Address(fr[l2+16:l2+20]))
                    proto=fr[l2+9];l3=(fr[l2]&15)*4;frag=int.from_bytes(fr[l2+6:l2+8],'big')&8191
                    if proto in (6,17) and not frag and l3>=20 and len(fr)>=l2+l3+4:
                        p,q=struct.unpack_from('>HH',fr,l2+l3)
            yield pos,ts*1000000+sub//factor,hdr+fr,(src,dst,proto,p,q,n,wire)

def lines(path):
    with path.open('rb') as h:
        while True:
            off=h.tell();line=h.readline()
            if not line:return
            yield off,line

class Ingest:
    def __init__(self,db):
        self.db=db;self.eid=0;self.time_ranges=[];self.digest=hashlib.sha256()
    def add(self,kind,source,ts,peer,host,port,raw,name,offset):
        self.eid+=1
        self.db.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)',(self.eid,kind,source,ts,peer,host,port,raw))
        self.db.execute('INSERT INTO origin VALUES(?,?,?)',(self.eid,name,offset))
        self.digest.update(len(raw).to_bytes(8,'big')+raw)
        return self.eid
    def log(self,t,peer,host,port,raw,name,off,family,typ,observer,principal):
        e=self.add('log',family,t,peer,host,port,raw,name,off)
        self.db.execute('INSERT INTO host_log VALUES(?,?,?,?,?)',(e,family,typ,observer,principal))
    def alert(self,t,peer,host,port,raw,name,off,sid,rev,signature,severity,category,producer):
        e=self.add('alert',producer,t,peer,host,port,raw,name,off)
        self.db.execute('INSERT INTO signal VALUES(?,?,?,?,?,?,?)',(e,sid,rev,signature,severity,category,producer))
