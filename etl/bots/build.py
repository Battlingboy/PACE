"""Project pinned, complete Splunk BOTS v1 exports into the two R5 scoring databases."""
import argparse
from contextlib import closing, ExitStack
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
from urllib.request import urlopen


ARCHIVES = {
    "iis": ("iis",636848,"b009878a79061cc3bd1f0c1a732659bfbd67ebd78a7df6985658576ee39f4b71"),
    "stream": ("stream-http",42902718,"f6bfd137d7d1239db2315e4a7363b7817bc208f64141faa596f9eb0a55b3a7db"),
    "eve": ("suricata",581318741,"8bd95ad6947e3d92e0ca4fdf3939e3fd0c210d884df49463f1cbef116f8d90e2"),
}
URL = "https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/botsv1.{}.json.gz"
TARGET = "192.168.250.70"
DAY = "2016-08-24"
EPOCH = datetime(1970,1,1,tzinfo=timezone.utc)
SCHEMA = {
    "eve": "loc INTEGER PRIMARY KEY,t INTEGER,date_hr TEXT,type TEXT,src TEXT,sp INTEGER,dst TEXT,dp INTEGER,proto TEXT,flow INTEGER,tx INTEGER,method TEXT,uri TEXT,status INTEGER,size INTEGER,sid INTEGER",
    "stream": "loc INTEGER PRIMARY KEY,start INTEGER,end INTEGER,date_hr TEXT,src TEXT,sp INTEGER,dst TEXT,dp INTEGER,method TEXT,uri TEXT,status INTEGER,size INTEGER",
    "iis": "loc INTEGER PRIMARY KEY,t INTEGER,date_hr TEXT,src TEXT,dst TEXT,dp INTEGER,method TEXT,uri TEXT,status INTEGER",
}
# Fields used by the R5 engine, independent labels, strata and disambiguation.
# Source fields unused by both R5 experiments are omitted from this projection.
COMMON = {k:[spec.split()[0] for spec in v.split(",") if spec.split()[0]!="date_hr"] for k,v in SCHEMA.items()}


def micros(value):
    if value.endswith("Z"):
        value = value[:-1]+"+00:00"
    if value[-5:-4] in ("-","+"):
        value = value[:-2]+":"+value[-2:]
    dt = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+",r"\1",value))
    delta = dt.astimezone(timezone.utc)-EPOCH
    return (delta.days*86400+delta.seconds)*1_000_000+delta.microseconds


START = micros("2016-08-10T21:30:00Z")
END = micros("2016-08-10T22:30:00Z")


def number(x):
    return int(x) if isinstance(x,(int,str)) and str(x).isdigit() else None


def scalar(x):
    return x if isinstance(x,str) else None


def stream_fields(raw):
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        def literal_backslash(m):
            slashes,char=m.group(1),m.group(2)
            return slashes+("\\" if len(slashes)%2 and char not in '"\\/bfnrtu' else "")+char
        return json.loads(re.sub(r"(\\+)(.)",literal_backslash,raw,flags=re.DOTALL),strict=False)


def archive_path(directory, role, fetch):
    name,size,pin = ARCHIVES[role]
    path = directory/(name+".gz")
    if not path.exists():
        if not fetch:
            raise FileNotFoundError(f"{path}: provide the complete archive or use --fetch")
        directory.mkdir(parents=True,exist_ok=True)
        with TemporaryDirectory(dir=directory) as temp:
            partial = Path(temp)/(name+".gz")
            with urlopen(URL.format(name),timeout=180) as response, partial.open("wb") as out:
                for chunk in iter(lambda:response.read(1<<20),b""):
                    out.write(chunk)
            verify_archive(partial,size,pin)
            partial.replace(path)
    else:
        verify_archive(path,size,pin)
    return path


def verify_archive(path,size,pin):
    if path.stat().st_size!=size:
        raise ValueError(f"{path}: unexpected size for the complete publisher export")
    digest = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda:src.read(1<<20),b""):
            digest.update(chunk)
    if digest.hexdigest()!=pin:
        raise ValueError(f"{path}: publisher archive digest mismatch")


def project(role,raw,loc,servers,primary_candidate,later_candidate):
    if role=="iis":
        f=raw.split()
        if len(f)!=15 or f[0].startswith("#"):
            return None
        servers.add(f[2])
        t=micros(f[0]+"T"+f[1]+"Z")
        inside=START<=t<END and f[2]==TARGET
        date=f[0]
        row=(loc,t,date,f[8],f[2],number(f[6]),f[3],
             f[4] if f[5]=="-" else f[4]+"?"+f[5],number(f[11]))
    else:
        x=stream_fields(raw) if role=="stream" else json.loads(raw)
        endpoints=(scalar(x.get("src_ip")),number(x.get("src_port")),
                   scalar(x.get("dest_ip")),number(x.get("dest_port")))
        ips=(endpoints[0],endpoints[2])
        if not any(ip in servers for ip in ips) and TARGET not in ips:
            return None
        t=micros(x["endtime"] if role=="stream" else x["timestamp"])
        inside=START<=t<END and TARGET in ips
        date=datetime.fromtimestamp(t/1e6,tz=timezone.utc).strftime("%Y-%m-%d")
        if not inside and not (date==DAY and any(ip in servers for ip in ips)):
            return None
        if role=="stream":
            row=(loc,micros(x["timestamp"]),t,date,*endpoints,scalar(x.get("http_method")),
                 scalar(x.get("uri")),number(x.get("status")),number(x.get("http_content_length")))
        else:
            h=x.get("http",{})
            if x.get("event_type") not in ("alert","http"):
                return None
            tx=x.get("tx_id",x.get("fileinfo",{}).get("tx_id")) if inside else x.get("tx_id")
            row=(loc,t,date,x["event_type"],*endpoints,x.get("proto"),number(x.get("flow_id")),
                 number(tx),scalar(h.get("http_method")),scalar(h.get("url")),
                 number(h.get("status")),number(h.get("length")),number(x.get("alert",{}).get("signature_id")))
    if inside and primary_candidate:
        return "primary",row
    if not inside and date==DAY and later_candidate:
        return "later",row
    return None


def build(directory,paths,fetch):
    servers=set()
    with ExitStack() as stack:
        dbs={k:stack.enter_context(closing(sqlite3.connect(v))) for k,v in paths.items()}
        for role in ARCHIVES:
            for db in dbs.values():
                db.execute(f"create table {role}({SCHEMA[role]})")
            bios=archive_path(directory,role,fetch)
            targets=[ip.encode() for ip in servers|{TARGET}]
            with gzip.open(bios,"rb") as src:
                for line in src:
                    if b'"result":' not in line:
                        continue
                    # The historical primary projector uses these lexical gates.
                    # Later EVE also uses the publisher envelope's *unescaped*
                    # alert/http tokens before it parses the embedded raw JSON.
                    primary=b"2016-08-10" in line and TARGET.encode() in line
                    later=role=="iis" or (any(ip in line for ip in targets) and
                          (role!="eve" or b'"alert"' in line or b'"http"' in line))
                    if not primary and not later:
                        continue
                    doc=json.loads(line)
                    projected=project(role,doc["result"]["_raw"],int(doc["offset"]),servers,primary,later)
                    if projected is not None:
                        scope,row=projected
                        dbs[scope].execute(f"insert into {role} values({','.join('?' for _ in row)})",row)
            for db in dbs.values():
                db.commit()
            print("projected",role,flush=True)
        for db in dbs.values():
            if db.execute("pragma integrity_check").fetchone()!=("ok",):
                raise ValueError("SQLite integrity check failed")


def fingerprint(path,scope):
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        result={}
        for role,columns in COMMON.items():
            conditions=["type in ('alert','http')"] if role=="eve" else []
            if scope=="later":
                conditions.append("date_hr='2016-08-24'")
            where=" where "+" and ".join(conditions) if conditions else ""
            rows=db.execute(f"select {','.join(columns)} from {role}{where} order by loc")
            h=hashlib.sha256()
            n=0
            for row in rows:
                h.update(json.dumps(row,ensure_ascii=False,separators=(",",":")).encode("utf-8")+b"\n")
                n+=1
            result[role]=dict(columns=columns,rows=n,sha256=h.hexdigest())
        return result


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--archives",type=Path)
    ap.add_argument("--output-dir",type=Path)
    ap.add_argument("--fetch",action="store_true")
    ap.add_argument("--primary",type=Path,help="fingerprint an existing primary database")
    ap.add_argument("--heldout",type=Path,help="fingerprint an existing later database")
    ap.add_argument("--manifest",type=Path,help="write the logical row fingerprints")
    ap.add_argument("--expected",type=Path,help="verify row fingerprints against the measured projection")
    args=ap.parse_args()
    if args.primary or args.heldout:
        if not (args.primary and args.heldout) or args.archives or args.output_dir or args.fetch:
            ap.error("fingerprinting takes --primary and --heldout together")
        measured={"primary":fingerprint(args.primary,"primary"),"later":fingerprint(args.heldout,"later")}
    else:
        if not args.archives or not args.output_dir:
            ap.error("building takes --archives and --output-dir")
        args.output_dir.mkdir(parents=True,exist_ok=True)
        with TemporaryDirectory(dir=args.output_dir) as temp:
            paths={"primary":Path(temp)/"bots_case.sqlite","later":Path(temp)/"bots_heldout.sqlite"}
            build(args.archives,paths,args.fetch)
            measured={scope:fingerprint(path,scope) for scope,path in paths.items()}
            if args.expected and measured!=json.loads(args.expected.read_text(encoding="utf-8")):
                raise ValueError("rebuilt tables differ from measured logical input fingerprints")
            for path in paths.values():
                path.replace(args.output_dir/path.name)
    if args.expected and measured!=json.loads(args.expected.read_text(encoding="utf-8")):
        raise ValueError("measured logical input fingerprints differ")
    report=json.dumps(measured,indent=2,sort_keys=True)+"\n"
    if args.manifest:
        args.manifest.parent.mkdir(parents=True,exist_ok=True)
        args.manifest.write_text(report,encoding="utf-8")
    print(report,end="")


if __name__=="__main__":
    main()
