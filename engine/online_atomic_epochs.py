"""Single-WAL-transaction atomic online epoch ingestion and rolling retention.

Closes the multi-transaction gap in `r13_extensions.append_online_epoch` /
`drop_online_epochs_before` while preserving historical SHA-256 frozen files:
  1. `init_atomic_online_store`: installs `blocks_directory`, `log_guard_hpt`,
     `retention_meta`, and `log_bucket_epochs` (`WITHOUT ROWID`), and optionally
     drops the ablation-only prefix index `blocks_starts` so block writes update
     only `blocks` and `blocks_directory`.
  2. `atomic_append_online_epoch`: commits all epoch rows (`identities`, `sources`,
     `log`, immutable `log_bucket_epochs` slices, `alarm`, `textbody`, `blocks`
     with inline `blocks_directory` fields, `spans`, `blockchunk`, `exact`,
     `clock`, and `receipts`) inside ONE `BEGIN IMMEDIATE ... COMMIT` WAL
     transaction (`ROLLBACK` on any exception).
  3. `atomic_drop_online_epochs_before`: advances `retention_meta.min_retained_epoch`
     and reclaims expired slices, blocks, timestamps, payload subchunks, logs,
     alerts, and spans inside ONE `BEGIN IMMEDIATE ... COMMIT` WAL transaction.
"""
from __future__ import annotations

import collections
import hashlib
import json
from pathlib import Path
import struct

from engine import MAX_BLOCK_SPAN, MAX_BYTES
from indexed_empty_guard import install_index
from r13_extensions import ONLINE_BUCKET_DDL
from unified_witness_store import (
    SUB_SLOT,
    TEXT_KIND_ALERT,
    TEXT_KIND_LOG,
    UnifiedWitnessStore,
    _encode_id_deltas,
)


def create_atomic_online_store(
    path: Path,
    *,
    sub_group: int = 16,
    cache_kib: int = 65536,
    synchronous: str = "FULL",
    drop_ablation_prefix_index: bool = True,
) -> UnifiedWitnessStore:
    """Create a fresh online WAL witness store with `enable_log_buckets=False`
    (using immutable `log_bucket_epochs` slices instead of mutable `log_buckets`)."""
    st = UnifiedWitnessStore.create(
        path,
        enable_log_buckets=False,
        sub_group=sub_group,
        cache_kib=cache_kib,
    )
    st.db.execute(f"PRAGMA synchronous={synchronous}")
    init_atomic_online_store(st, drop_ablation_prefix_index=drop_ablation_prefix_index)
    return st


def init_atomic_online_store(
    store: UnifiedWitnessStore,
    *,
    drop_ablation_prefix_index: bool = True,
) -> None:
    """Atomically install `blocks_directory`, `log_guard_hpt`, `retention_meta`,
    and `log_bucket_epochs` (`WITHOUT ROWID`)."""
    store.db.execute("BEGIN IMMEDIATE")
    try:
        columns = {row[1] for row in store.db.execute("PRAGMA table_info(blocks)")}
        for name, kind in (
            ("dir_n", "INTEGER"),
            ("dir_base", "INTEGER"),
            ("dir_port", "INTEGER"),
            ("dir_width", "INTEGER"),
            ("dir_ids", "BLOB"),
        ):
            if name not in columns:
                store.db.execute(f"ALTER TABLE blocks ADD COLUMN {name} {kind}")
        store.db.execute(
            "CREATE INDEX IF NOT EXISTS blocks_directory ON blocks"
            "(h,p,span,lo,hi,epoch,g,dir_n,dir_base,dir_port,dir_width,dir_ids)"
        )
        install_index(store.db)
        store.db.executescript(ONLINE_BUCKET_DDL)
        store.db.execute("CREATE TABLE IF NOT EXISTS retention_meta(min_retained_epoch INTEGER NOT NULL)")
        if not store.db.execute("SELECT 1 FROM retention_meta").fetchone():
            store.db.execute("INSERT INTO retention_meta VALUES(1)")
        store.has_retention = True
        if drop_ablation_prefix_index:
            store.db.execute("DROP INDEX IF EXISTS blocks_starts")
        store.db.commit()
    except BaseException:
        store.db.rollback()
        raise


def atomic_append_online_epoch(
    store: UnifiedWitnessStore,
    token: str,
    rows,
) -> tuple[int, int]:
    """Commit one entire ingestion epoch—including inline `blocks_directory`
    entries, `exact` timestamps, `blockchunk` payloads, and immutable
    `log_bucket_epochs` slices—in ONE single SQLite WAL transaction.

    Returns `(epoch, n_bucket_slices)`.
    """
    rows = list(rows)
    fp = hashlib.sha256()
    for r in rows:
        i, kind, source, t, peer, h, port, raw = r
        if port is not None and (type(port) is not int or port < 0):
            raise ValueError("port must be a nonnegative integer or None")
        meta = json.dumps([i, kind, source, t, peer, h, port], separators=(",", ":")).encode()
        fp.update(struct.pack("<QQ", len(meta), len(raw)))
        fp.update(meta)
        fp.update(raw)
    digest = fp.digest()

    store.db.execute("BEGIN IMMEDIATE")
    try:
        ex = store.db.execute("SELECT epoch, contents FROM receipts WHERE token=?", (token,)).fetchone()
        if ex:
            if ex[1] != digest:
                raise ValueError("idempotency token conflict")
            n_sl, = store.db.execute(
                "SELECT count(*) FROM log_bucket_epochs WHERE epoch=?", (ex[0],)
            ).fetchone()
            store.db.commit()
            return int(ex[0]), int(n_sl)

        epoch, = store.db.execute("SELECT coalesce(max(epoch), 0) + 1 FROM clock").fetchone()
        store.db.executemany("INSERT INTO identities VALUES(?)", ((r[0],) for r in rows))
        store.db.executemany(
            "INSERT OR IGNORE INTO sources(name) VALUES(?)",
            ((s,) for s in sorted({r[2] for r in rows})),
        )
        sources = dict(store.db.execute("SELECT name, id FROM sources"))
        store._source_names_cache = None

        groups = collections.defaultdict(list)
        text_triples = []
        log_rows = []
        alarm_rows = []
        slice_grouped = collections.defaultdict(list)

        for i, kind, source, t, p, h, port, raw in rows:
            sid = int(sources[source])
            if kind == "net":
                port_norm = -1 if port is None else int(port)
                groups[(h, p, port_norm)].append((t, i, port, raw, sid))
            elif kind == "log":
                log_rows.append((i, t, h, p, port, sid, epoch))
                text_triples.append((i, TEXT_KIND_LOG, raw))
                if h is not None and h != "":
                    p_isnull = 1 if (p is None or p == "") else 0
                    p_norm = "" if p_isnull else str(p)
                    pt_norm = -1 if port is None else int(port)
                    slice_grouped[(str(h), p_isnull, p_norm, int(t), pt_norm, sid)].append(int(i))
            else:
                alarm_rows.append((i, t, h, p, port, sid, epoch))
                text_triples.append((i, TEXT_KIND_ALERT, raw))

        if log_rows:
            log_rows.sort(key=lambda r: r[0])
            store.db.executemany("INSERT INTO log VALUES(?,?,?,?,?,?,?)", log_rows)

        slice_rows = []
        for (bh, p_isnull, p_norm, lt, pt_norm, sid), ids in slice_grouped.items():
            ids.sort()
            iblob = _encode_id_deltas(ids)
            slice_rows.append((bh, p_isnull, p_norm, lt, pt_norm, sid, epoch, ids[0], len(ids), iblob))
        if slice_rows:
            store.db.executemany(
                "INSERT INTO log_bucket_epochs VALUES(?,?,?,?,?,?,?,?,?,?)",
                slice_rows,
            )

        if alarm_rows:
            alarm_rows.sort(key=lambda r: r[0])
            store.db.executemany("INSERT INTO alarm VALUES(?,?,?,?,?,?,?)", alarm_rows)

        if text_triples:
            encoded_text = store._encode_text_batch(text_triples)
            encoded_text.sort(key=lambda r: r[0])
            if store.has_text_codec:
                store.db.executemany("INSERT INTO textbody VALUES(?,?,?)", encoded_text)
            else:
                store.db.executemany("INSERT INTO textbody VALUES(?,?)", encoded_text)

        for (h, p, _), items in groups.items():
            chunk = []
            octets = 0
            for entry in sorted(items, key=lambda x: (x[0], x[1])):
                if chunk and (
                    len(chunk) == store.max_group
                    or octets + len(entry[3]) > MAX_BYTES
                    or entry[0] - chunk[0][0] > MAX_BLOCK_SPAN
                ):
                    store._write_block(h, p, chunk, epoch, directory=True)
                    chunk = []
                    octets = 0
                chunk.append(entry)
                octets += len(entry[3])
            if chunk:
                store._write_block(h, p, chunk, epoch, directory=True)

        store.db.execute("INSERT INTO clock VALUES(?,?)", (epoch, len(rows)))
        store.db.execute("INSERT INTO receipts VALUES(?,?,?)", (token, epoch, digest))
        store.db.commit()
        return int(epoch), len(slice_rows)
    except BaseException:
        store.db.rollback()
        raise


def atomic_drop_online_epochs_before(
    store: UnifiedWitnessStore,
    min_retained_epoch: int,
) -> dict:
    """Reclaim all epochs `< min_retained_epoch`—including `log_bucket_epochs`
    slices, blocks, timestamps, subchunks, logs, alerts, and spans—in ONE
    single SQLite WAL transaction."""
    if type(min_retained_epoch) is not int or min_retained_epoch < 1:
        raise ValueError("min_retained_epoch must be a positive integer")

    store.db.execute("BEGIN IMMEDIATE")
    try:
        if not store.has_retention:
            store.db.execute("CREATE TABLE IF NOT EXISTS retention_meta(min_retained_epoch INTEGER NOT NULL)")
            if not store.db.execute("SELECT 1 FROM retention_meta").fetchone():
                store.db.execute("INSERT INTO retention_meta VALUES(1)")
            store.has_retention = True

        cur_min, = store.db.execute("SELECT min_retained_epoch FROM retention_meta").fetchone()
        new_min = max(int(cur_min), int(min_retained_epoch))

        old_gids = []
        old_nids = []
        for g, nav in store.db.execute("SELECT g, nav FROM blocks WHERE epoch < ?", (new_min,)):
            old_gids.append(g)
            old_nids.extend(slot[0] for slot in SUB_SLOT.iter_unpack(nav))
        old_tids = (
            [i for i, in store.db.execute("SELECT id FROM log WHERE epoch < ?", (new_min,))]
            + [i for i, in store.db.execute("SELECT id FROM alarm WHERE epoch < ?", (new_min,))]
        )

        for off in range(0, len(old_gids), 480):
            part = old_gids[off : off + 480]
            qs = ",".join("?" for _ in part)
            if store.has_blockchunk:
                if store.blockchunk_packed:
                    store.db.executemany(
                        "DELETE FROM blockchunk WHERE chunk_id BETWEEN ? AND ?",
                        [((g << 8), (g << 8) | 255) for g in part],
                    )
                else:
                    store.db.execute(f"DELETE FROM blockchunk WHERE g IN ({qs})", part)
            if store.has_blockbody:
                store.db.execute(f"DELETE FROM blockbody WHERE g IN ({qs})", part)
            store.db.execute(f"DELETE FROM exact WHERE g IN ({qs})", part)

        for off in range(0, len(old_nids), 480):
            part = old_nids[off : off + 480]
            qs = ",".join("?" for _ in part)
            store.db.execute(f"DELETE FROM identities WHERE id IN ({qs})", part)

        for off in range(0, len(old_tids), 480):
            part = old_tids[off : off + 480]
            qs = ",".join("?" for _ in part)
            store.db.execute(f"DELETE FROM textbody WHERE id IN ({qs})", part)
            store.db.execute(f"DELETE FROM identities WHERE id IN ({qs})", part)

        cur_sl = store.db.execute("DELETE FROM log_bucket_epochs WHERE epoch < ?", (new_min,))
        dropped_slices = int(cur_sl.rowcount)
        store.db.execute("DELETE FROM blocks WHERE epoch < ?", (new_min,))
        store.db.execute("DELETE FROM log WHERE epoch < ?", (new_min,))
        store.db.execute("DELETE FROM alarm WHERE epoch < ?", (new_min,))
        if store.has_covering:
            store.db.execute("DELETE FROM pkt_cov WHERE epoch < ?", (new_min,))
        if old_gids:
            store.db.execute(
                """DELETE FROM spans WHERE min_epoch < ? AND NOT EXISTS (
                       SELECT 1 FROM blocks b
                       WHERE b.h = spans.h AND b.p = spans.p AND b.span = spans.span
                   )""",
                (new_min,),
            )
            store.db.execute(
                """UPDATE spans SET min_epoch = (
                       SELECT min(b.epoch) FROM blocks b
                       WHERE b.h = spans.h AND b.p = spans.p AND b.span = spans.span
                   ) WHERE min_epoch < ?""",
                (new_min,),
            )
        store.db.execute("UPDATE retention_meta SET min_retained_epoch = ?", (new_min,))
        store.db.commit()
        return {
            "min_retained_epoch": new_min,
            "dropped_blocks": len(old_gids),
            "dropped_packets": len(old_nids),
            "dropped_records": len(old_tids),
            "dropped_bucket_slices": dropped_slices,
        }
    except BaseException:
        store.db.rollback()
        raise
