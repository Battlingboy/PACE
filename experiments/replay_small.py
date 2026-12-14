"""Run the directory and six native SQL consumers on a self-contained synthetic evidence store."""
from contextlib import closing, ExitStack
from functools import partial
import json
from pathlib import Path
import sqlite3
from statistics import median
import sys
from tempfile import TemporaryDirectory

from cptc_btree import build as build_btree
from cptc_guard_evaluation import BTREE, GUARDED_BTREE, DUCK
from cptc_transfer import Corpus, D, W, WIDTH, build_stores, hash_file
from matched_plans import group_intersections, readonly, receipt
from r5_duck_native import DuckDigestPlan
from r5_measure import schedule, warm
from r5_sql_native import SQLiteDigestPlan
from r5_native_controls import PLANS, run_query

ENGINE = Path(__file__).resolve().parents[1] / "engine"
sys.path.insert(0, str(ENGINE))
from sealed_reader import SealedDirectoryReader, SealedFile, create_seal
from unified_witness_store import UnifiedWitnessStore


ROOTS = {
    1: ("mixed service ports", 2, 40),
    2: ("absent peer", 0, 0),
    3: ("wildcard log port", 1, 2),
    4: ("eligible log without network records", 1, 0),
    5: ("wildcard alert peer", 4, 42),
}


def create_input(path):
    host = "web"
    rows = [(aid, "alert", "ids", 100_000_000, peer, host, None, ROOTS[aid][0].encode("ascii"))
            for aid, peer in ((1, "a"), (2, "missing"), (3, "b"), (4, "c"), (5, None))]
    rows.extend([
        (10, "log", "linux_secure", 99_000_000, "a", host, 443, b"whole second"),
        (11, "log", "apache_error", 99_500_000, "a", host, 80, b"point time"),
        (12, "log", "apache_error", 99_000_000, "b", host, None, b"any port"),
        (13, "log", "apache_error", 99_000_000, "c", host, None, b"log only"),
    ])
    for i in range(60):
        port = (443, 80, 53)[i % 3]
        rows.append((100 + i, "net", "flow", 99_000_000 + i, "a", host, port,
                     bytes((0, i, 255)) * (1 + i)))
    rows.extend([(200, "net", "flow", 99_000_001, "b", host, 80, b""),
                 (201, "net", "flow", 99_000_002, "b", host, 443, b"\x00\xfe\xff")])
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY,kind TEXT,source TEXT,t INTEGER,"
                   "peer TEXT,host TEXT,port INTEGER,raw BLOB NOT NULL)")
        db.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", rows)
        db.commit()


def run(root):
    source = root / "source.sqlite"
    create_input(source)
    source_hash = hash_file(source)
    with closing(readonly(source)) as db:
        corpus = Corpus(db)
        truth = {str(aid): receipt(corpus.answer(aid), "P3") for aid in ROOTS}
        for aid, (_, nlogs, nnets) in ROOTS.items():
            ref = truth[str(aid)]
            if (ref["logs"], ref["packets"]) != (nlogs, nnets):
                raise ValueError(f"Unexpected synthetic workload for root {aid}")
        compact, separated, inline = build_stores(db, root / "stores", UnifiedWitnessStore, source_hash)
    with closing(UnifiedWitnessStore.open(compact, readonly=False, use_native=False)) as store:
        store.build_directory_summaries()
        store.checkpoint_truncate()
    btree = root / "btree.sqlite"
    build_btree(source, btree, source_hash)
    with ExitStack() as stack:
        def seal(path, name):
            target = root / name
            create_seal(path, target)
            stack.callback(target.chmod, 0o700)
            return SealedFile(target)
        compact_seal = seal(compact, "sealed-compact")
        btree_seal = seal(btree, "sealed-btree")
        directory = stack.enter_context(closing(
            SealedDirectoryReader(compact_seal, WIDTH, W, D, group_intersections)))
        execute = {"sealed_directory": partial(run_query, directory.query)}
        for plan in BTREE + GUARDED_BTREE:
            reader = stack.enter_context(closing(SQLiteDigestPlan(btree_seal, plan)))
            execute[plan] = partial(run_query, reader.query)
        paths = {"inline": inline, "separated": separated}
        for plan in DUCK:
            reader = stack.enter_context(closing(DuckDigestPlan(paths[plan], plan)))
            execute[plan] = partial(run_query, reader.query)
        roots = list(ROOTS)
        result = warm(roots, execute, dict.fromkeys(PLANS, "P3"), {"P3": truth},
                      schedule(roots, PLANS, 3, "synthetic-replay-v1"), lambda: {})
    print("Synthetic replay. Times are median microseconds from three calls per plan and root.")
    for aid, (scenario, _, _) in ROOTS.items():
        values = result["times_ns"][str(aid)]
        times = {name: round(median(values[name]) / 1000, 2) for name in PLANS}
        print(json.dumps({"root": aid, "scenario": scenario, "verified_p3": truth[str(aid)],
                          "median_us": times}, sort_keys=True))


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        run(Path(folder))
