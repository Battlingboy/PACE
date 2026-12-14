"""R5 directory, native anti-probe, upgrade, and WAL snapshot regressions."""
from contextlib import closing
from pathlib import Path
import hashlib
import json
import struct
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
from unified_witness_store import EpochDroppedError, SQLITE_MAX, SQLITE_MIN, UnifiedWitnessStore


def row(i, role, t, peer="p", host="h", port=None, source="s"):
    return (i, role, source, t, peer, host, port, str(i).encode())


def run():
    comparisons = 0
    with TemporaryDirectory() as folder:
        path = Path(folder) / "check.sqlite"
        w = UnifiedWitnessStore.create(path)
        rows = [row(1, "alert", 12), row(2, "log", 10),
                row(3, "alert", 12, peer="empty"), row(4, "alert", 12, peer=None),
                row(5, "alert", 12, peer="\x00peer", host="\x00h"),
                row(6, "log", 10, peer="\x00peer", host="\x00h"),
                row(7, "log", 10, peer="other", host="\x00h"),
                row(8, "alert", 12, peer=None, host="\x00h"),
                row(9, "alert", 12, peer="sport"), row(10, "log", 10, peer="sport", port=443),
                row(11, "alert", 12, peer="absentport"),
                row(12, "log", 10, peer="absentport", port=443),
                row(13, "alert", 12, peer="mixed"), row(14, "log", 10, peer="mixed", port=443),
                row(15, "alert", 12, peer="unicode"), row(16, "log", 10, peer="unicode", source="s\x00z"),
                row(17, "alert", SQLITE_MAX, peer="wide"), row(18, "log", SQLITE_MAX, peer="wide")]
        rows.extend(row(i, "net", t, peer, host, port) for i, t, peer, host, port in
                    [(100, 8, "p", "h", None), (102, 8, "p", "h", None), (101, 9, "p", "h", None),
                     (110, 8, "\x00peer", "\x00h", None), (112, 8, "other", "\x00h", None),
                     (200, 8, "sport", "h", 443), (500, 9, "sport", "h", 443),
                     (510, 8, "absentport", "h", 80), (520, 8, "mixed", "h", 443),
                     (521, 8, "mixed", "h", 80), (530, 8, "unicode", "h", None),
                     (540, SQLITE_MIN, "wide", "h", None), (541, SQLITE_MAX, "wide", "h", None)])
        w.append("a", rows)
        q = dict(clock="point", window=6)
        with closing(UnifiedWitnessStore.open(path)) as legacy:
            assert legacy.native_enabled
            legacy_ans = legacy.query(1, mode="directory", **q)
            assert legacy_ans[1] == [(100, 2), (101, 2), (102, 2)]
            assert legacy_ans[-1]["nav_certified_blocks"] == 0
            assert legacy_ans[-1]["nav_bytes"] == 66
        nblocks = w.db.execute("SELECT count(*) FROM blocks").fetchone()[0]
        assert w.build_directory_summaries() == nblocks
        assert w.build_directory_summaries() == 0
        w.append("b", [row(503, "net", 8, peer="sport", port=443)])
        assert w.db.execute("SELECT count(*) FROM blocks WHERE dir_n IS NULL").fetchone()[0] == 0

        with closing(UnifiedWitnessStore.open(path)) as r, closing(UnifiedWitnessStore.open(path, use_native=False)) as py:
            assert r.native_enabled
            for aid in (1, 3, 4, 5, 8, 9, 11, 13, 15, 17):
                for clock, widths in (("point", None), ("possible", {}), ("possible", {"s": 2}),
                                      ("certain", {"s": 2}), ("possible", {"s\x00z": 2})):
                    for intervals, raw in ((False, False), (True, False), (True, True)):
                        options = dict(clock=clock, uncertainty_us=widths, want_intervals=intervals,
                                       want_raw=raw, window=6)
                        truth = py.query(aid, mode="always_time", **options)
                        for mode in ("always_time", "run_sweep", "directory"):
                            answer = r.query(aid, mode=mode, **options)
                            assert answer[:5] == truth[:5], (aid, options, mode, answer[:5], truth[:5])
                            assert answer[-1]["pinned_epoch"] == truth[-1]["pinned_epoch"]
                            comparisons += 1
            for aid, expected in ((1, [100, 101, 102]), (9, [200, 500, 503]), (11, [])):
                answer = r.query(aid, mode="directory", want_intervals=True, want_raw=False, **q)
                assert [nid for nid, _ in answer[1]] == expected
                stats = answer[-1]
                assert stats["nav_certified_blocks"] > 0 and stats["nav_bytes"] == stats["exact_bytes"] == 0
                assert stats["directory_id_bytes"] == (4 if aid == 9 else 0)
            assert r.query(13, mode="directory", **q)[1] == [(520, 14)]
            assert r.query(17, mode="directory", **q)[1] == [(541, 18)]
            assert r.query(5, mode="directory", **q)[1] == [(110, 6)]
            assert r.query(8, mode="directory", **q)[1] == [(110, 6), (112, 7)]
            assert w.db.execute("SELECT count(*) FROM blocks WHERE p='wide'").fetchone() == (2,)
            assert r.query(1, mode="directory", want_raw=True, **q)[-1]["nav_bytes"] == 66
            fast = r.query(3, mode="directory", want_raw=True, **q)
            assert fast[-1]["empty_shortcuts"] == 1 and fast[-1]["pinned_epoch"] == 2
            assert fast[4] == hashlib.sha256(struct.pack("<qI", 3, 1) + b"3").hexdigest()
            historical = r.query(3, mode="directory", want_raw=True, as_of_epoch=1, **q)
            assert fast[:5] == historical[:5] and historical[-1]["empty_shortcuts"] == 0
            # Interleave physical deletion after C1 but before C2 reads alarm and parent.
            query = r.query
            def interleave(*args, **kwargs):
                value = query(*args, **kwargs)
                w.drop_epochs_before(2)
                return value
            r.query = interleave
            grouped = r.query_c2_branches(1, as_of_epoch=1, **q)
            assert grouped["pinned_epoch"] == 1 and grouped["edges"] == legacy_ans[1]
            assert not r.db.in_transaction
            r.query = query
            r.db.execute("BEGIN")
            try:
                r.query_c2_branches(1, as_of_epoch=1, **q)
            except EpochDroppedError:
                assert r.db.in_transaction
            else:
                raise AssertionError("retention floor was ignored")
            r.db.rollback()
        w.close()

        # Verify native C11 single-snapshot split-group C2 under concurrent retention GC.
        split_path = Path(folder) / "split_c2.sqlite"
        ws = UnifiedWitnessStore.create(split_path)
        ws.append("s1", [
            row(901, "alert", 109, peer="sp", source="coarse"),
            row(902, "log", 100, peer="sp", source="coarse"),
            row(910, "net", 80, peer="sp"),
            row(911, "net", 109, peer="sp"),
        ])
        ws.build_directory_summaries()
        ws.append("s2", [row(903, "alert", 200, peer="sp", source="coarse")])
        with closing(UnifiedWitnessStore.open(split_path)) as rs:
            assert rs.native_enabled
            orig_fac = rs.query_factorized
            def interleave_fac(*f_args, **f_kwargs):
                fac_res = orig_fac(*f_args, **f_kwargs)
                ws.drop_epochs_before(2)
                return fac_res
            rs.query_factorized = interleave_fac
            c2_split = rs.query_c2_branches(901, as_of_epoch=1, clock="possible",
                                            uncertainty_us={"coarse": 9}, window=20, response_slack_us=0)
            assert c2_split["pinned_epoch"] == 1 and c2_split["split_groups"] == 1
            grp = c2_split["groups"][0]
            assert grp["status"] == "split_2"
            assert grp["early_branch"]["witness_instant"] == 100 and grp["early_branch"]["packets"] == [910]
            assert grp["late_branch"]["witness_instant"] == 109 and grp["late_branch"]["packets"] == [911]
            # Verify embedded-NUL uncertainty_us fallback parity in query_factorized.
            fac_nul = rs.query_factorized(903, clock="possible", uncertainty_us={"s\x00z": 5}, window=20)
            assert fac_nul["pinned_epoch"] == 2 and "split_bounds" in fac_nul
        ws.close()
    return {"projection_and_mode_comparisons": comparisons, "status": "pass"}


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
