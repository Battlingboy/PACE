"""Covering peer/time B-tree for the latest-snapshot empty-log guard and exact-peer log scan."""
from types import SimpleNamespace

from empty_guard import EMPTY_SQL, EMPTY_SQL_LEGACY, EmptyGuardReader


INDEX_NAME = "log_guard_hpt"
INDEX_COLS = ("h", "p", "t", "port", "s", "id", "epoch")
INDEXED_EMPTY_SQL = """
SELECT q.id, b.codec, b.raw, (SELECT max(epoch) FROM clock)
FROM (
  SELECT a.id FROM alarm AS a
  WHERE a.id = ?1
    AND coalesce(instr(a.h, char(0)), 0) = 0
    AND coalesce(instr(a.p, char(0)), 0) = 0
    AND CASE
      WHEN a.h IS NULL OR a.h = '' THEN 1
      WHEN a.p IS NULL THEN NOT EXISTS (
          SELECT 1 FROM log AS l INDEXED BY log_hp_t
          WHERE l.h = a.h AND l.t BETWEEN CAST(a.t - ?2 - ?3 AS INTEGER)
                                      AND CAST(a.t + ?4 AS INTEGER))
      ELSE NOT EXISTS (
          SELECT 1 FROM log AS l INDEXED BY log_guard_hpt
          WHERE l.h = a.h AND l.p = a.p
            AND l.t BETWEEN CAST(a.t - ?2 - ?3 AS INTEGER) AND CAST(a.t + ?4 AS INTEGER))
    END
) AS q CROSS JOIN textbody AS b
WHERE b.id = q.id
"""

INDEXED_EMPTY_SQL_LEGACY = """
SELECT q.id, 0 AS codec, b.raw, (SELECT max(epoch) FROM clock)
FROM (
  SELECT a.id FROM alarm AS a
  WHERE a.id = ?1
    AND coalesce(instr(a.h, char(0)), 0) = 0
    AND coalesce(instr(a.p, char(0)), 0) = 0
    AND CASE
      WHEN a.h IS NULL OR a.h = '' THEN 1
      WHEN a.p IS NULL THEN NOT EXISTS (
          SELECT 1 FROM log AS l INDEXED BY log_hp_t
          WHERE l.h = a.h AND l.t BETWEEN CAST(a.t - ?2 - ?3 AS INTEGER)
                                      AND CAST(a.t + ?4 AS INTEGER))
      ELSE NOT EXISTS (
          SELECT 1 FROM log AS l INDEXED BY log_guard_hpt
          WHERE l.h = a.h AND l.p = a.p
            AND l.t BETWEEN CAST(a.t - ?2 - ?3 AS INTEGER) AND CAST(a.t + ?4 AS INTEGER))
    END
) AS q CROSS JOIN textbody AS b
WHERE b.id = q.id
"""


def install_index(writable_db):
    """Install covering exact-peer log index on a writer connection."""
    writable_db.execute(
        "CREATE INDEX IF NOT EXISTS main.log_guard_hpt ON log(h,p,t,port,s,id,epoch)"
    )
    definitions = writable_db.execute("PRAGMA main.index_list('log')")
    if not any(name == INDEX_NAME and not unique and not partial
               for _, name, unique, _, partial in definitions):
        raise ValueError("log_guard_hpt must be a non-unique, complete index on log")
    keys = writable_db.execute("PRAGMA main.index_xinfo('log_guard_hpt')")
    found = [(name, desc, collation) for _, _, name, desc, collation, key in keys if key]
    expected_cov = [(name, 0, "BINARY") for name in INDEX_COLS]
    expected_min = [(name, 0, "BINARY") for name in ("h", "p", "t")]
    if found not in (expected_cov, expected_min):
        raise ValueError("log_guard_hpt exists with another index definition")


class _IndexedProbe:
    """Substitute only the probe statement issued by the measured EmptyGuardReader."""

    def __init__(self, db):
        self._execute = db.execute

    def execute(self, statement, parameters):
        if statement == EMPTY_SQL:
            return self._execute(INDEXED_EMPTY_SQL, parameters)
        if statement == EMPTY_SQL_LEGACY:
            return self._execute(INDEXED_EMPTY_SQL_LEGACY, parameters)
        raise ValueError("Unexpected probe statement from EmptyGuardReader")


class IndexedEmptyGuardReader(EmptyGuardReader):
    """Use the covering peer/time index for exact peers, and host/time index for wildcard roots."""

    def __init__(self, store, *, uncertainty_us, window, response_slack_us, group_intersections):
        reader = SimpleNamespace(db=_IndexedProbe(store.db), _real_db=store.db, query=store.query)
        super().__init__(reader, uncertainty_us=uncertainty_us, window=window,
                         response_slack_us=response_slack_us, group_intersections=group_intersections)
