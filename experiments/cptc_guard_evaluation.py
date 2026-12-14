"""Symmetric native SQL controls with optional same-snapshot empty-root probes."""
import hashlib
import struct
from matched_plans import group_intersections, hash_records
from cptc_transfer import W, D, WIDTH

BTREE = ("range_join", "index_first")
GUARDED_BTREE = ("guarded_range_join", "guarded_index_first")
DUCK = ("separated", "inline")
SQL_PLANS = BTREE+GUARDED_BTREE+DUCK
# (host,peer,time) ranges separately so each branch has an appropriate prefix.
CONTROL_GUARD_SQL = """
  SELECT a.id,b.raw
    FROM alarm a CROSS JOIN payload b
   WHERE a.id=?1 AND b.id=a.id
     AND coalesce(instr(a.h,char(0)),0)=0 AND coalesce(instr(a.p,char(0)),0)=0
     AND (a.h='' OR CASE WHEN a.p='' THEN NOT EXISTS (
          SELECT 1 FROM log l INDEXED BY log_h_time
           WHERE l.h=a.h AND l.t BETWEEN CAST(a.t-?2-?3 AS INTEGER) AND CAST(a.t+?4 AS INTEGER)
        ) ELSE NOT EXISTS (
          SELECT 1 FROM log l INDEXED BY log_hp_time
           WHERE l.h=a.h AND l.p=a.p
             AND l.t BETWEEN CAST(a.t-?2-?3 AS INTEGER) AND CAST(a.t+?4 AS INTEGER)
        ) END)
"""
FRAME = struct.Struct("<qI")
MAX_WIDTH = max(WIDTH.values())


class GuardedIndex:
    def __init__(self, db, fallback):
        self.db = db
        self.fallback = fallback
        self.last_guard_hit = None

    def query(self, aid):
        record = self.db.execute(CONTROL_GUARD_SQL, (aid, W, MAX_WIDTH, D)).fetchone()
        self.last_guard_hit = record is not None
        if record is None:
            return indexed(self.db, self.fallback, aid)
        i, raw = record
        digest = hashlib.sha256(FRAME.pack(i, len(raw)))
        digest.update(raw)
        return [], [], [], len(raw), digest.hexdigest(), []

def indexed(db, sql, aid):
    rows = db.execute(sql, (aid,)).fetchall()
    logs = [i for i, parent, _, _, _ in rows if parent is None and i != aid]
    ints = [(i, p, lo, hi) for i, p, lo, hi, _ in rows if p is not None]
    size, sha = hash_records((r[0], r[4]) for r in rows)
    return logs, [r[:2] for r in ints], ints, size, sha, group_intersections(ints)
