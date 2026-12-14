"""Boundary, port, identity and snapshot regression for the feasible-parent API."""
from contextlib import closing
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"engine"))
from feasible_parents import query_feasible_parents
from unified_witness_store import UnifiedWitnessStore, EpochDroppedError, SQLITE_MAX, SQLITE_MIN


def footprint(result):
    return [(n.locator, [(p.locator, p.lower, p.upper) for p in n.parents])
            for n in result.streams]


def expect_error(err, call):
    try:
        call()
    except err:
        return
    raise AssertionError(f"expected {err.__name__}")


def main():
    with TemporaryDirectory() as directory:
        path = Path(directory)/"store.sqlite"
        with closing(UnifiedWitnessStore.create(path)) as writer:
            writer.append("before-root", [])
            epoch = writer.append("first", [
                (1,"alert","ids",100,None,"k",None,b"x"),
                (2,"alert","ids",100,"p","k",None,b"x"),
                (3,"alert","ids",100,None,"",None,b"x"),
                (10,"log","coarse",88,"p","k",None,b"x"),
                (11,"log","point",91,"p","k",80,b"x"),
                (12,"log","point",91,"p","k",80,b"x"),
                (13,"log","masked",92,"p","k",None,b"x"),
                (14,"log","point",101,"p","k",81,b"x"),
                (15,"log","point",99,"","k",None,b"x"),
                (20,"net","stream",91,"p","k",80,b"x"),
                (21,"net","stream",91,"p","k",81,b"x"),
                (22,"net","stream",80,"p","k",None,b"x"),
                (23,"net","stream",100,"other","k",80,b"x"),
                (24,"net","stream",99,"","k",80,b"x"),
                (25,"net","stream",103,"p","k",81,b"x"),
            ])
            options = dict(window=10,response_slack_us=1, uncertainty_us={"coarse":3,"point":0})
            with closing(UnifiedWitnessStore.open(path, use_native=False)) as reader:
                def query(aid=1, **opts):
                    return query_feasible_parents(reader, aid, **(options | opts))
                inner = footprint(query())
                assert inner == [
                    (20,[(10,90,91),(11,91,91),(12,91,91)]),
                    (21,[(10,90,91),(14,101,101)]),
                    (22,[(10,90,90)])], inner
                assert footprint(query(stream_policy="left")) == [
                    (23,[]), (24,[]), *inner[:2]]
                assert footprint(query(2,stream_policy="left")) == inner[:2]
                assert footprint(query(net_port=81)) == [inner[1]]
                assert footprint(query(3)) == []
                assert footprint(query(3,stream_policy="left")) == []
                assert footprint(query(uncertainty_us={"point":0})) == [
                    (20,[(11,91,91),(12,91,91)]),(21,[(14,101,101)])]
                assert query(as_of_epoch=epoch+100).epoch == epoch
                expect_error(KeyError, lambda: query(as_of_epoch=epoch-1))
                # Pin the read transaction, append a newly feasible earlier
                # parent with a second WAL connection, and verify both horizons.
                reader.db.execute("BEGIN")
                assert footprint(query()) == inner
                epoch2 = writer.append("late-parent", [(30,"log","point",90,"p","k",None,b"y")])
                assert footprint(query()) == inner and reader.db.in_transaction
                reader.db.rollback()
                assert query().epoch == epoch2
                assert footprint(query(as_of_epoch=epoch)) == inner
                assert footprint(query())[0][1] == [(10,90,91),(30,90,90),(11,91,91),(12,91,91)]
                writer.drop_epochs_before(epoch2)
                expect_error(EpochDroppedError, lambda: query(as_of_epoch=epoch))
            # Distinct host keys avoid huge intra-block timestamp spans.
            extremes = []
            for start, tick, h in ((41,SQLITE_MIN,"lo"), (51,SQLITE_MAX,"hi")):
                extremes += [(start,"alert","ids",tick,"p",h,None,b"x"),
                             (start+1,"log","coarse",tick,"p",h,None,b"x"),
                             (start+2,"net","stream",tick,"p",h,80,b"x")]
            writer.append("extremes", extremes)
            for aid, tick in ((41,SQLITE_MIN), (51,SQLITE_MAX)):
                got = query_feasible_parents(writer, aid, **options)
                assert footprint(got) == [(aid+2, [(aid+1, tick, min(tick+1,SQLITE_MAX))])]
        with closing(UnifiedWitnessStore.create(Path(directory)/"without-times.sqlite",retain_time=False)) as no_times:
            expect_error(ValueError, lambda: query_feasible_parents(no_times,1,**options))
    print("feasible-parent regression passed: ties, ports, source widths, empty parents, integer boundaries, snapshots and retention")


if __name__ == "__main__":
    main()
