"""Set-valued possible-clock query over a UnifiedWitnessStore with retained times.

The inner policy returns each Stream with at least one admissible log. The left
policy starts from the independent, directly matched alert--Stream relation.
It retains an empty parent list when that Stream has no admissible log.
"""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from heapq import merge

from pcap_contract import decode_times
from unified_witness_store import SUB_SLOT, _sql_tick


@dataclass(frozen=True)
class FeasibleParent:
    locator: int
    source: str
    observed: int
    lower: int
    upper: int


@dataclass(frozen=True)
class StreamParents:
    locator: int
    time: int
    parents: tuple[FeasibleParent, ...]


@dataclass(frozen=True)
class ParentSetResult:
    epoch: int
    streams: tuple[StreamParents, ...]


def query_feasible_parents(store, aid, *, window, response_slack_us=0,
                           uncertainty_us=None, stream_policy="inner",
                           net_port=None, as_of_epoch=None):
    """Return all (parent locator, closed feasible interval) pairs in one snapshot.

    Streams sort by distance from the root then locator; parents sort by observed
    start then locator. This order reproduces canonical ownership as a projection.
    A nonempty uncertainty map selects the specified sources only. Null log
    ports are wildcards. The optional net_port restricts the reported Streams.
    The two policies have different time windows as specified above.
    """
    if stream_policy not in ("inner", "left"):
        raise ValueError("stream_policy must be inner or left")
    if type(window) is not int or window <= 0:
        raise ValueError("window must be a positive integer")
    if type(response_slack_us) is not int or response_slack_us < 0:
        raise ValueError("response_slack_us must be a nonnegative integer")
    widths = uncertainty_us or {}
    if any(type(d) is not int or d < 0 for d in widths.values()):
        raise ValueError("source widths must be nonnegative integers")
    if not store.retain_time:
        raise ValueError("the set-valued query requires retained packet times")
    db = store.db
    owned = not db.in_transaction
    if owned:
        db.execute("BEGIN")
    try:
        store._check_retention_floor(as_of_epoch)
        root = db.execute("""select t,h,p,epoch,(select max(epoch) from clock)
                             from alarm where id=?""", (aid,)).fetchone()
        if root is None:
            raise KeyError(aid)
        at, host, root_peer, born, head = root
        epoch = head if as_of_epoch is None else min(head, as_of_epoch)
        if born > epoch:
            raise KeyError(aid)
        if not host:
            return ParentSetResult(epoch, ())
        return _enumerate(store, at, host, root_peer, epoch, widths, window,
                          response_slack_us, stream_policy, net_port)
    finally:
        if owned:
            db.rollback()


def _enumerate(store, at, host, root_peer, epoch, widths, window, slack, policy, net_port):
    max_width = max(widths.values(), default=0)
    al, au = at - window, at + slack
    by_key = defaultdict(list)
    log_rows = store.db.execute("""
        select l.t,l.id,l.p,l.port,s.name from log l join sources s on s.id=l.s
         where l.h=? and l.t between ? and ? and l.epoch<=?
         order by l.t,l.id""", (host, _sql_tick(al-max_width), _sql_tick(au), epoch))
    for t, lid, peer, port, source in log_rows:
        if not peer or (root_peer is not None and peer != root_peer):
            continue
        if widths and source not in widths:
            continue
        width = widths.get(source, 0)
        if t + width >= al:
            by_key[peer, port].append((t, lid, source, width))
    if policy == "inner" and not by_key:
        return ParentSetResult(epoch, ())
    nl, nu = (al, au) if policy == "left" else (al-window, au+slack)
    blocks = store.db.execute("""
        select b.p,b.lo,b.hi,b.nav,x.t from blocks b join exact x on x.g=b.g
         where b.h=? and b.hi>=? and b.lo<=? and b.epoch<=?""",
                              (host, _sql_tick(nl), _sql_tick(nu), epoch))
    streams = []
    for peer, blo, bhi, nav, blob in blocks:
        if root_peer is not None and peer != root_peer:
            continue
        slots = list(SUB_SLOT.iter_unpack(nav))
        times = decode_times(blob, blo, bhi, len(slots), store.time_codec)
        for (nid, port, *_), t in zip(slots, times, strict=True):
            if not nl <= t <= nu or (net_port is not None and port != net_port):
                continue
            low, high = max(al, t-slack), min(au, t+window)
            candidates = []
            if low <= high:
                groups = [by_key.get((peer, None), ())]
                if port != -1:
                    groups.append(by_key.get((peer, port), ()))
                for group in groups:
                    start = bisect_left(group, (low-max_width,))
                    stop = bisect_right(group, (high, float("inf")))
                    candidates.append(group[start:stop])
            parents = tuple(FeasibleParent(lid, source, observed, max(low, observed),
                                           _sql_tick(min(high, observed+width)))
                            for observed, lid, source, width in merge(*candidates)
                            if observed+width >= low)
            if parents or policy == "left":
                streams.append(StreamParents(nid, t, parents))
    streams.sort(key=lambda row: (abs(row.time-at), row.locator))
    return ParentSetResult(epoch, tuple(streams))
