"""Exercise the standalone AIT import from archive members to byte-exact SQL rows."""
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import struct
import sys
from tempfile import TemporaryDirectory
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "etl/ait"))
import build


def main():
    header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    tick = int(datetime(2022, 1, 18, 12, tzinfo=timezone.utc).timestamp())
    frame = bytes(14)
    packet = struct.pack("<IIII", tick, 0, len(frame), len(frame)) + frame
    alert = (b"01/18/2022-12:00:00.000000  [**] [1:100:1] Example [**] "
             b"[Classification: test] [Priority: 1] {TCP} 192.0.2.2:42000 -> 192.0.2.1:80\n")
    log = b'192.0.2.2 - - [18/Jan/2022:12:00:00 +0000] "GET / HTTP/1.1" 200 0\n'
    p = build.PREFIX
    sources = {p+"facts.json": json.dumps({"ansible_default_ipv4": {"address": "192.0.2.1"},
                                           "facter_timezone": "UTC"}).encode(),
               p+"logs/suricata/fast.log": alert, p+"logs/apache2/site-access.log": log,
               p.replace("gather/", "labels/", 1)+"logs/apache2/site-access.log": b'{"line":1}\n',
               p+"logs/suricata/log.pcap.1": header+packet}
    with TemporaryDirectory() as folder:
        root = Path(folder)
        source_dir = root / "input/fox"
        for name, raw in sources.items():
            dest = source_dir / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        index = {"members": {key: {"size": len(raw), "crc": zlib.crc32(raw)} for key, raw in sources.items()}}
        (source_dir / "index.json").write_text(json.dumps(index))
        build.extract("fox", input_dir=root / "input", output_dir=root / "out")
        with closing(sqlite3.connect(root / "out/ait_fox.sqlite")) as db:
            assert dict(db.execute("SELECT kind,raw FROM evidence")) == {"alert": alert, "log": log, "net": packet}
            assert db.execute("SELECT global_header FROM pcap_object").fetchone() == (header,)
            assert db.execute("SELECT count(*) FROM published_label").fetchone() == (1,)
    print("Verified AIT public-adapter imports, CRC/SHA, PCAP header, raw bytes and publisher label.")


if __name__ == "__main__":
    main()
