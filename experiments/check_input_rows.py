"""Compare the consumed evidence rows and physical files of normalized SQLite inputs."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import struct


COLUMNS = ("id", "kind", "source", "t", "peer", "host", "port", "raw")
FORMAT = "sqlite-evidence-v1"
MATCHED = {
    "ait_fox": "submission/cases/ait_fox.sqlite",
    "ait_fox_full": "submission/cases/ait_fox_full.sqlite",
    "ait_rm": "submission/cases/ait_russellmitchell.sqlite",
    "ait_rm_full": "submission/cases/ait_russellmitchell_full.sqlite",
    "caml": "fixtures_b/caml.sqlite",
    "mta": "fixtures_b/mta.sqlite",
}
NAMES = set(MATCHED) | {"cptc"}
HEADER = struct.Struct(">cQ")
SINT = struct.Struct(">q")
REAL = struct.Struct(">d")


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def field(value):
    if value is None:
        return b"N", b""
    if isinstance(value, int):
        return b"I", SINT.pack(value)
    if isinstance(value, float):
        return b"F", REAL.pack(value)
    if isinstance(value, str):
        return b"T", value.encode("utf-8")
    if isinstance(value, bytes):
        return b"B", value
    raise TypeError(f"Unexpected SQLite storage class: {type(value).__name__}")


def fingerprint(path):
    path = Path(path).resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        h = hashlib.sha256((FORMAT + "\0" + ",".join(COLUMNS) + "\0").encode("ascii"))
        count = 0
        previous = None
        for row in db.execute("SELECT " + ",".join(COLUMNS) + " FROM evidence ORDER BY id"):
            if type(row[0]) is not int or (previous is not None and row[0] <= previous):
                raise ValueError(f"Expected distinct ascending integer locators in {path.name}")
            previous = row[0]
            buf = bytearray()
            for value in row:
                tag, payload = field(value)
                buf.extend(HEADER.pack(tag, len(payload)))
                buf.extend(payload)
            h.update(buf)
            count += 1
        wal = Path(str(path) + "-wal")
        physical = None if wal.exists() and wal.stat().st_size else file_sha256(path)
    return {"rows": count, "rows_sha256": h.hexdigest(), "file_sha256": physical}


def read_manifest(path):
    manifest = json.loads(path.read_bytes())
    if (manifest["format"] != FORMAT or manifest["columns"] != list(COLUMNS) or
            set(manifest["cases"]) != NAMES):
        raise ValueError("Unexpected evidence input manifest")
    return manifest["cases"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", type=Path, metavar="MANIFEST")
    mode.add_argument("--check", type=Path, metavar="MANIFEST")
    parser.add_argument("--revision", type=Path, help="Select all six matched normalized inputs")
    parser.add_argument("--cptc-source", type=Path)
    parser.add_argument("--case", action="append", nargs=2, default=[], metavar=("NAME", "DB"))
    parser.add_argument("--exact-file", action="store_true", help="Also require the original SQLite file hash")
    args = parser.parse_args()
    cases = {name: args.revision / rel for name, rel in MATCHED.items()} if args.revision else {}
    if args.cptc_source:
        cases["cptc"] = args.cptc_source
    for name, file in args.case:
        if name not in NAMES or name in cases:
            parser.error(f"Unexpected or repeated case {name}")
        cases[name] = Path(file)
    if not cases or (args.write and (set(cases) != NAMES or args.exact_file)):
        parser.error("--write requires all seven original cases; --check requires at least one case")
    refs = read_manifest(args.check) if args.check else {}
    results = {}
    for name, path in cases.items():
        result = fingerprint(path)
        results[name] = result
        if args.write:
            if result["file_sha256"] is None:
                raise ValueError(f"{name}: checkpoint original source before capturing the physical hash")
            print(f"{name}: recorded {result['rows']} evidence rows", flush=True)
        else:
            expected = refs[name]
            if any(result[k] != expected[k] for k in ("rows", "rows_sha256")):
                raise ValueError(f"{name}: evidence count or logical SHA-256 differs")
            same = result["file_sha256"] == expected["file_sha256"]
            if args.exact_file and not same:
                raise ValueError(f"{name}: different SQLite file or active WAL")
            print(f"{name}: {result['rows']} exact evidence rows; "
                  f"SQLite file {'identical' if same else 'differs or has an active WAL'}", flush=True)
    if args.write:
        document = {"format": FORMAT, "columns": list(COLUMNS), "cases": results}
        args.write.parent.mkdir(parents=True, exist_ok=True)
        pending = args.write.with_suffix(".tmp")
        pending.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        pending.replace(args.write)


if __name__ == "__main__":
    main()
