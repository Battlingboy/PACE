"""Measure evaluated physical store sizes and packet-only raw reconstruction amplification."""
import argparse
from collections import defaultdict
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
from statistics import median


LABELS = {"cptc": "CPTC", "ait_fox": "Fox window", "ait_rm": "RM window", "mta": "MTA",
          "ait_fox_full": "Fox full", "ait_rm_full": "RM full", "caml": "CAM-LDS"}
MIB = 2**20


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for part in iter(lambda: fp.read(2**20), b""):
            h.update(part)
    return h.hexdigest()


def identify(path, expected):
    actual = digest(path)
    if expected != actual:
        raise ValueError(f"Physical input differs from the measured file: {path.name}")
    return {"sha256": actual, "bytes": path.stat().st_size}


def sqlite_meta(path):
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)) as db:
        objects = dict(db.execute("SELECT name,sum(pgsize) FROM dbstat GROUP BY name"))
        indexes = {k: v for k, v in db.execute(
            "SELECT name,sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL ORDER BY name")}
        return {"sqlite_objects_bytes": objects, "indexes": indexes,
                "free_pages": db.execute("PRAGMA freelist_count").fetchone()[0]}


def duck_meta(path):
    import duckdb
    db = duckdb.connect(str(path), read_only=True)
    try:
        return {"tables": [r[0] for r in db.execute(
                "SELECT table_name FROM duckdb_tables() WHERE schema_name='main' ORDER BY 1").fetchall()],
                "indexes": dict(db.execute(
                "SELECT index_name,sql FROM duckdb_indexes() WHERE schema_name='main' ORDER BY 1").fetchall())}
    finally:
        db.close()


def network_bytes(db, answer):
    # Source-record IDs are unique across alert/log/net kinds. Read only byte lengths for selected net IDs.
    ids = [nid for nid, _ in answer[1]]
    out = 0
    for off in range(0, len(ids), 400):
        subset = ids[off:off+400]
        marks = ",".join("?" for _ in subset)
        n, size = db.execute("SELECT count(*),coalesce(sum(length(raw)),0) FROM evidence "
                             f"WHERE kind='net' AND id IN ({marks})", subset).fetchone()
        if n != len(subset):
            raise ValueError("Unknown network-record ID")
        out += size
    return out


def casespec(args, name, result):
    from matched_plans import CASES
    if name == "cptc":
        files = ((f, args.cptc_stores/n, result["sql_store_sha256"][n]) for f, n in (
                 ("separate", "cptc_separated.duckdb"), ("inline", "cptc_inline.duckdb"),
                 ("btree", "cptc_btree.sqlite")))
        return (args.cptc_source, result["manifest"]["source_sha256"], args.cptc_stores/"cptc.sqlite",
                result["store_build"], result["manifest"]["draw_order"], files)
    specs = [("separate", "_slm.duckdb"), ("inline", "_inline.duckdb")]
    if "btree" in result["sql_file_sha256"]:
        specs.append(("btree", "_btree.sqlite"))
    files = ((kind, args.stores/(name+suffix), result["sql_file_sha256"][kind]) for kind, suffix in specs)
    return (args.revision/CASES[name][0], result["source_sha256"], args.stores/(name+"_sub16_cov.sqlite"),
            result["build"], result["roots"], files)


def measure_case(args, name, data):
    from cptc_transfer import Corpus
    from matched_plans import CASES, SourceOracle, readonly, receipt
    source, source_hash, original, build, roots, sql = casespec(args, name, data)
    upgrade = args.copy_dir/(name + ".sqlite")
    files = {"source": identify(source, source_hash), "native_original": identify(original, build["original_sha256"]),
             "native_directory": identify(upgrade, build["upgraded_sha256"])}
    for label, path in (("native_original", original), ("native_directory", upgrade)):
        files[label].update(sqlite_meta(path))
    if files["native_directory"]["bytes"] - files["native_original"]["bytes"] != build["delta_bytes"]:
        raise ValueError("Backfill bytes differ from build metadata")
    for label, path, checksum in sql:
        files[label] = identify(path, checksum)
        files[label].update(sqlite_meta(path) if label == "btree" else duck_meta(path))
    small = []
    with closing(readonly(source)) as db:
        counts = dict(db.execute("SELECT kind,count(*) FROM evidence GROUP BY kind"))
        selected = [i for i in roots if 1 <= data["receipts"]["P3"][str(i)]["packets"] <= 63]
        if selected:
            oracle = Corpus(db) if name == "cptc" else SourceOracle(db)
            for i in selected:
                ans = oracle.answer(i) if name == "cptc" else oracle.query(i, CASES[name][1], 1_000_000)
                r = receipt(ans, "P3")
                if r != data["receipts"]["P3"][str(i)]:
                    raise ValueError(f"P3 source receipt differs: {name}/{i}")
                stats = data["logical_counters"][str(i)]["P3_directory"]
                returned = network_bytes(db, ans)
                if stats["uncomp_bytes_decompressed"] < returned or r["raw_bytes"] < returned:
                    raise ValueError("Packet payload coverage/units do not match")
                small.append({"root": i, "net_records": r["packets"], "returned_net_bytes": returned,
                              "total_returned_bytes": r["raw_bytes"], "uncompressed_chunk_bytes": stats["uncomp_bytes_decompressed"],
                              "compressed_chunk_bytes": stats["comp_bytes_decompressed"], "chunks": stats["subchunks_read"]})
    fresh = []
    if name != "cptc":
        positive = {i for i in data["file_cold_roots"] if data["receipts"]["P3"][str(i)]["packets"]}
        for row in data["file_cold"]:
            if row["root"] in positive and row["plan"] in ("P1_always_time", "P1_run_sweep", "P3_always_time", "P3_run_sweep"):
                fresh.append({key: row[key] for key in ("plan", "root", "round", "query_ns", "open_prepare_ns",
                                                       "after_advice", "after_open")})
    return {"source_counts": counts, "roots": roots, "positive_n": sum(data["receipts"]["P3"][str(i)]["packets"] > 0 for i in roots),
            "files": files, "backfill_delta_bytes": build["delta_bytes"], "build_checkpoint_ns": build["build_and_checkpoint_ns"],
            "small_positive": small, "fresh_positive": fresh}


def fresh_ratios(rows, projection):
    by = defaultdict(dict)
    for row in rows:
        if row["plan"].startswith(projection + "_"):
            by[row["round"], row["root"]][row["plan"]] = row["query_ns"]
    pairs = {}
    for (rep, i), m in by.items():
        a, b = m[projection+"_always_time"], m[projection+"_run_sweep"]
        if min(a,b) <= 0:
            raise ValueError("Missing cold service timing")
        totals = pairs.setdefault(rep, [0,0])
        totals[0] += a
        totals[1] += b
    if sorted(pairs) != [0,1,2]:
        raise ValueError("Missing cold round")
    return [x/y for x,y in pairs.values()]


def render(report):
    if set(report["cases"]) != set(LABELS):
        raise ValueError("Seven complete footprints required")
    lines = [r"\begin{table*}[t]\centering\small",
             r"\caption{Source records, evaluated roots and checkpointed main-file sizes (MiB). Delta is measured file growth over the unmodified compact store after building directory summaries and the first-hop index. Expansion is the ratio of total uncompressed subchunk bytes examined to selected network-record bytes over positive roots returning fewer than 64 records. A dash denotes an unmeasured layout or an empty subset.}",
             r"\label{tab:r5footprint}\setlength{\tabcolsep}{4pt}",
             r"\begin{tabular}{lrrrrrrrrrr}\toprule",
             r"Store & Alerts & Logs & Network & Pos./roots & Directory & Delta & Duck sep. & Duck inline & SQLite B-tree & Expansion\\\midrule"]
    fresh = {"P1": [], "P3": []}
    for name, display in LABELS.items():
        data = report["cases"][name]
        counts = data["source_counts"]
        files = data["files"]
        growth = files["native_directory"]["bytes"] - files["native_original"]["bytes"]
        if growth != data["backfill_delta_bytes"] or "blocks_directory" not in files["native_directory"]["indexes"]:
            raise ValueError("Required directory/index delta differs")
        small = data["small_positive"]
        n_net = sum(row["returned_net_bytes"] for row in small)
        chunk = sum(row["uncompressed_chunk_bytes"] for row in small)
        amp = f"{chunk/n_net:.2f} ({len(small)})" if n_net else "--"
        if name != "cptc":
            for p in fresh:
                fresh[p].append(median(fresh_ratios(data["fresh_positive"], p)))
        sizes = [f'{files[p]["bytes"]/MIB:.1f}' if p in files else "--" for p in ("separate", "inline", "btree")]
        lines.append(" & ".join([display, f'{counts["alert"]:,}', f'{counts["log"]:,}', f'{counts["net"]:,}',
                                f'{data["positive_n"]}/{len(data["roots"])}', f'{files["native_directory"]["bytes"]/MIB:.1f}',
                                f"{growth/MIB:.2f}", *sizes, amp]) + r"\\")
    lines.append(r"\bottomrule\end{tabular}\end{table*}")
    lines.extend(["", r"\noindent\textbf{Storage and first reads.} "
                  r"Table~\ref{tab:r5footprint} measures the files actually queried, including their physical indexes. "
                  r"The separated DuckDB file includes its payload table and zone metadata. "
                  r"The inline layout stores the bytes with each row. "
                  r"The compact file stores adaptive subchunks, pre-digested dictionary text payloads, and the covering block directory. Each SQLite B-tree control has a separate payload table and four covering log/network indexes. "
                  r"Expansion counts uncompressed subchunk bytes even when a chunk uses the raw codec. The denominator is the sum of network payload lengths independently recovered from the source. Log and alert text use another access path. Parenthesized counts give the number of small positive roots. "
                  r"Using the same file and the same positive first-service roots as Table~\ref{tab:r5stores}, "
                  r"unconditional timestamp reads divided by certificate-enabled sweep give median batch ratios of "
                  + f'{min(fresh["P1"]):.2f}--{max(fresh["P1"]):.2f}' + r" for $P_1$ and "
                  + f'{min(fresh["P3"]):.2f}--{max(fresh["P3"]):.2f}' + r" for $P_3$ across the six stores. "
                  r"Each service timer starts after opening the connection."])
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for key in ("cptc", "multi", "cptc-source", "cptc-stores", "revision", "stores", "copy-dir"):
        ap.add_argument("--"+key, type=Path)
    for key in ("out", "tex"):
        ap.add_argument("--"+key, type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        report = json.loads(args.out.read_bytes())
        if args.tex.read_text(encoding="utf-8") != render(report):
            raise ValueError("Paper footprint differs from physical-file ledger and measurements")
        print("Verified seven footprint rows, packet-only expansion and first-service ratios.")
        return
    if any(getattr(args, key) is None for key in ("cptc", "multi", "cptc_source", "cptc_stores", "revision", "stores", "copy_dir")):
        ap.error("Measurement requires all input paths")
    cptc = json.loads(args.cptc.read_bytes())
    multi = json.loads(args.multi.read_bytes())
    report = {"driver_sha256": digest(Path(__file__)), "timing_results_sha256":
              {"cptc": digest(args.cptc), "multi": digest(args.multi)}, "cases": {}}
    for name in LABELS:
        report["cases"][name] = measure_case(args, name, cptc if name=="cptc" else multi["cases"][name])
        print("verified physical layout", name, flush=True)
    output = render(report)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    temp = args.out.with_suffix(".tmp")
    temp.write_text(json.dumps(report, separators=(",",":"))+"\n", encoding="utf-8")
    temp.replace(args.out)
    args.tex.parent.mkdir(parents=True,exist_ok=True)
    args.tex.write_text(output, encoding="utf-8")


if __name__ == "__main__":
    main()
