"""Set-valued and factorized possible-clock parent queries over UnifiedWitnessStore.

Supports two physical execution tiers sharing identical set-valued semantics:
1. `query_feasible_parents(...)` -> `ParentSetResult(epoch, streams)`:
   Materializes every `(stream, FeasibleParent(locator, source, observed, lower, upper))`
   tuple sorted by `(abs(time - alert_time), stream_id)` and `(observed, parent_id)`.
2. `query_feasible_parents_factorized(...)` -> `FactorizedParentSetResult`:
   Uses Set-Valued Block-Boundary Certificates (`blocks_directory`) + Temporal Equivalence
   Buckets (`(peer, port, observed, width) -> sorted parent IDs`) in C11 to certify and
   return complete feasible-parent DAGs in O(|B_dir| + |Buckets|) without per-edge blowup
   (handling 10^10+ feasible edges in milliseconds and kilobytes of RAM).
"""
import array
from bisect import bisect_left, bisect_right
from collections import defaultdict
import ctypes
from dataclasses import dataclass

from pcap_contract import decode_times
from unified_witness_store import (
    EpochDroppedError,
    SQLITE_MAX,
    SQLITE_MIN,
    SUB_SLOT,
    _ACCEL,
    _sql_tick,
)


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


@dataclass(frozen=True)
class EquivalenceBucket:
    observed: int
    parent_ids: tuple[int, ...]


@dataclass(frozen=True)
class CertifiedStreamUnit:
    is_block: bool
    unit_id: int
    stream_count: int
    bucket_indices: tuple[int, ...]


@dataclass(frozen=True)
class FactorizedParentSetResult:
    epoch: int
    total_streams: int
    total_edges: int
    block_visits: int
    certified_blocks: int
    exact_blocks: int
    buckets: tuple[EquivalenceBucket, ...]
    units: tuple[CertifiedStreamUnit, ...]


def _validate_args(store, window, response_slack_us, uncertainty_us, stream_policy):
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
    return widths


def query_feasible_parents(store, aid, *, window, response_slack_us=0,
                           uncertainty_us=None, stream_policy="inner",
                           net_port=None, as_of_epoch=None,
                           max_materialized_edges=50_000_000):
    """Return all `(parent locator, closed feasible interval)` pairs in one snapshot."""
    widths = _validate_args(store, window, response_slack_us, uncertainty_us, stream_policy)

    if (store._native is not None and _ACCEL is not None
            and not store.db.in_transaction and not store.db._trace_active
            and SQLITE_MIN <= aid <= SQLITE_MAX and window <= SQLITE_MAX and response_slack_us <= SQLITE_MAX
            and (as_of_epoch is None or SQLITE_MIN <= as_of_epoch <= SQLITE_MAX)
            and (net_port is None or SQLITE_MIN <= net_port <= SQLITE_MAX)
            and all("\x00" not in k and v <= SQLITE_MAX for k, v in widths.items())):
        return _query_native_parents(
            store, aid, widths, window, response_slack_us,
            stream_policy, net_port, as_of_epoch,
            factorize_only=False, max_materialized_edges=max_materialized_edges,
        )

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
        return _enumerate_python(store, at, host, root_peer, epoch, widths, window,
                                 response_slack_us, stream_policy, net_port)
    finally:
        if owned:
            db.rollback()


def query_feasible_parents_factorized(store, aid, *, window, response_slack_us=0,
                                      uncertainty_us=None, stream_policy="inner",
                                      net_port=None, as_of_epoch=None) -> FactorizedParentSetResult:
    """Execute block-certified + equivalence-bucket factorized complete feasible-parent query."""
    widths = _validate_args(store, window, response_slack_us, uncertainty_us, stream_policy)
    if (store._native is not None and _ACCEL is not None
            and not store.db.in_transaction and not store.db._trace_active
            and SQLITE_MIN <= aid <= SQLITE_MAX and window <= SQLITE_MAX and response_slack_us <= SQLITE_MAX
            and (as_of_epoch is None or SQLITE_MIN <= as_of_epoch <= SQLITE_MAX)
            and (net_port is None or SQLITE_MIN <= net_port <= SQLITE_MAX)
            and all("\x00" not in k and v <= SQLITE_MAX for k, v in widths.items())):
        return _query_native_parents(
            store, aid, widths, window, response_slack_us,
            stream_policy, net_port, as_of_epoch,
            factorize_only=True, max_materialized_edges=0,
        )
    # Pure-Python fallback wraps materialized result into factorized representation
    mat = query_feasible_parents(
        store, aid, window=window, response_slack_us=response_slack_us,
        uncertainty_us=uncertainty_us, stream_policy=stream_policy,
        net_port=net_port, as_of_epoch=as_of_epoch, max_materialized_edges=0,
    )
    bkt_map = {}
    buckets = []
    units = []
    total_edges = 0
    for st in mat.streams:
        by_obs = defaultdict(list)
        for p in st.parents:
            by_obs[p.observed].append(p.locator)
        b_idxs = []
        for obs, plids in sorted(by_obs.items()):
            key = (obs, tuple(plids))
            bix = bkt_map.get(key)
            if bix is None:
                bix = len(buckets)
                bkt_map[key] = bix
                buckets.append(EquivalenceBucket(obs, tuple(plids)))
            b_idxs.append(bix)
        total_edges += len(st.parents)
        units.append(CertifiedStreamUnit(False, st.locator, 1, tuple(b_idxs)))
    return FactorizedParentSetResult(
        epoch=mat.epoch,
        total_streams=len(mat.streams),
        total_edges=total_edges,
        block_visits=0,
        certified_blocks=0,
        exact_blocks=0,
        buckets=tuple(buckets),
        units=tuple(units),
    )


def _query_native_parents(store, aid, widths, window, slack, policy, net_port,
                          as_of_epoch, *, factorize_only, max_materialized_edges):
    has_uncert = int(bool(widths))
    if widths:
        n_u, u_names, u_vals = store._encode_uncert_c(widths)
    else:
        n_u, u_names, u_vals = 0, None, None

    ptr = _ACCEL.wstore_query_parent_sets(
        store._native,
        int(aid),
        1 if as_of_epoch is not None else 0,
        int(as_of_epoch or 0),
        n_u,
        u_names,
        u_vals,
        has_uncert,
        int(window),
        int(slack),
        1 if policy == "left" else 0,
        1 if net_port is not None else 0,
        int(net_port or 0),
        1 if factorize_only else 0,
        int(max_materialized_edges),
    )
    if not ptr:
        raise RuntimeError("Native wstore_query_parent_sets returned NULL")
    try:
        r = ptr.contents
        if r.status == 1:
            raise KeyError(aid)
        if r.status == 2:
            raise EpochDroppedError(f"Requested epoch {as_of_epoch} < retained floor")
        if r.status == 3:
            raise MemoryError(
                f"Materialized parent-set exceeded safety cap ({max_materialized_edges} edges); "
                "use query_feasible_parents_factorized() for billion-edge queries"
            )
        if r.status != 0:
            raise RuntimeError(f"Native parent-set query failed with status={r.status}")

        epoch = int(r.pinned_epoch)
        if factorize_only:
            nb = int(r.n_buckets)
            buckets = []
            if nb > 0:
                b_obs = array.array("q"); b_obs.frombytes(ctypes.string_at(r.bkt_obs, nb * 8))
                b_off = array.array("q"); b_off.frombytes(ctypes.string_at(r.bkt_log_offs, nb * 8))
                b_cnt = array.array("q"); b_cnt.frombytes(ctypes.string_at(r.bkt_log_cnts, nb * 8))
                n_bl = int(r.n_bkt_logs)
                b_lids = array.array("q")
                if n_bl > 0:
                    b_lids.frombytes(ctypes.string_at(r.bkt_log_lids, n_bl * 8))
                lids_list = b_lids.tolist()
                buckets = [
                    EquivalenceBucket(obs, tuple(lids_list[off:off + cnt]))
                    for obs, off, cnt in zip(b_obs, b_off, b_cnt)
                ]
            nu = int(r.n_cert_units)
            units = []
            if nu > 0:
                u_k = array.array("q"); u_k.frombytes(ctypes.string_at(r.unit_kinds, nu * 8))
                u_id = array.array("q"); u_id.frombytes(ctypes.string_at(r.unit_ids, nu * 8))
                u_c = array.array("q"); u_c.frombytes(ctypes.string_at(r.unit_counts, nu * 8))
                u_bo = array.array("q"); u_bo.frombytes(ctypes.string_at(r.unit_bkt_offs, nu * 8))
                u_bc = array.array("q"); u_bc.frombytes(ctypes.string_at(r.unit_bkt_cnts, nu * 8))
                nub = int(r.n_unit_bkts)
                ub_arr = array.array("q")
                if nub > 0:
                    ub_arr.frombytes(ctypes.string_at(r.unit_bkts, nub * 8))
                ub_list = ub_arr.tolist()
                units = [
                    CertifiedStreamUnit(bool(k), uid, cnt, tuple(ub_list[bo:bo + bc]))
                    for k, uid, cnt, bo, bc in zip(u_k, u_id, u_c, u_bo, u_bc)
                ]
            return FactorizedParentSetResult(
                epoch=epoch,
                total_streams=int(r.total_streams),
                total_edges=int(r.total_edges),
                block_visits=int(r.block_visits),
                certified_blocks=int(r.certified_blocks),
                exact_blocks=int(r.exact_blocks),
                buckets=tuple(buckets),
                units=tuple(units),
            )

        ns = int(r.n_streams)
        if ns == 0:
            return ParentSetResult(epoch, ())
        src_map = store._get_source_names_by_id()
        s_nids = array.array("q"); s_nids.frombytes(ctypes.string_at(r.stream_nids, ns * 8))
        s_times = array.array("q"); s_times.frombytes(ctypes.string_at(r.stream_times, ns * 8))
        s_offs = array.array("q"); s_offs.frombytes(ctypes.string_at(r.stream_offs, ns * 8))
        s_cnts = array.array("q"); s_cnts.frombytes(ctypes.string_at(r.stream_cnts, ns * 8))

        np = int(r.n_parents)
        if np > 0:
            p_lids = array.array("q"); p_lids.frombytes(ctypes.string_at(r.par_lids, np * 8))
            p_sids = array.array("q"); p_sids.frombytes(ctypes.string_at(r.par_sids, np * 8))
            p_obs = array.array("q"); p_obs.frombytes(ctypes.string_at(r.par_obs, np * 8))
            p_los = array.array("q"); p_los.frombytes(ctypes.string_at(r.par_los, np * 8))
            p_his = array.array("q"); p_his.frombytes(ctypes.string_at(r.par_his, np * 8))
            all_parents = [
                FeasibleParent(lid, src_map[sid], obs, lo, hi)
                for lid, sid, obs, lo, hi in zip(p_lids, p_sids, p_obs, p_los, p_his)
            ]
        else:
            all_parents = []

        streams = tuple(
            StreamParents(nid, st, tuple(all_parents[off:off + cnt]) if cnt else ())
            for nid, st, off, cnt in zip(s_nids, s_times, s_offs, s_cnts)
        )
        return ParentSetResult(epoch, streams)
    finally:
        _ACCEL.wpset_free(ptr)


def _overlapping_blocks_py(db, has_dir, host, peer, epoch, lower, upper):
    seen = set()
    for (span,) in db.execute(
        "SELECT span FROM spans WHERE h=? AND p=? AND min_epoch<=?",
        (host, peer, epoch),
    ):
        if has_dir:
            for gid, blo, bhi, dir_n, dir_port in db.execute(
                """SELECT g, lo, hi, dir_n, dir_port FROM blocks INDEXED BY blocks_directory
                   WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?""",
                (host, peer, span, _sql_tick(lower - span), _sql_tick(upper), _sql_tick(lower), epoch),
            ):
                if gid not in seen:
                    seen.add(gid)
                    yield gid, peer, blo, bhi, dir_n, dir_port
        else:
            for gid, blo, bhi in db.execute(
                """SELECT g, lo, hi FROM blocks INDEXED BY blocks_starts
                   WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=? AND epoch<=?""",
                (host, peer, span, _sql_tick(lower - span), _sql_tick(upper), _sql_tick(lower), epoch),
            ):
                if gid not in seen:
                    seen.add(gid)
                    yield gid, peer, blo, bhi, None, None


def _enumerate_python(store, at, host, root_peer, epoch, widths, window, slack, policy, net_port):
    db = store.db
    max_width = max(widths.values(), default=0)
    al, au = at - window, at + slack
    src_map = store._get_source_names_by_id()

    has_guard_idx = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name='log_guard_hpt'"
    ).fetchone() is not None
    has_dir = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name='blocks_directory'"
    ).fetchone() is not None

    if root_peer is not None and has_guard_idx:
        log_rows = db.execute(
            """SELECT t, id, p, port, s FROM log INDEXED BY log_guard_hpt
               WHERE h=? AND p=? AND t BETWEEN ? AND ? AND epoch<=?""",
            (host, root_peer, _sql_tick(al - max_width), _sql_tick(au), epoch),
        )
    elif root_peer is not None:
        log_rows = db.execute(
            """SELECT t, id, p, port, s FROM log
               WHERE h=? AND t BETWEEN ? AND ? AND epoch<=? AND p=?""",
            (host, _sql_tick(al - max_width), _sql_tick(au), epoch, root_peer),
        )
    else:
        log_rows = db.execute(
            """SELECT t, id, p, port, s FROM log
               WHERE h=? AND t BETWEEN ? AND ? AND epoch<=?""",
            (host, _sql_tick(al - max_width), _sql_tick(au), epoch),
        )

    # Collapse logs into Temporal Equivalence Buckets: (peer, port_norm, t, width) -> [(lid, sname)]
    bkt_members = defaultdict(list)
    peer_bounds = {}
    for t, lid, peer, port, sid in log_rows:
        if not peer or (net_port is not None and port is not None and port != net_port):
            continue
        source = src_map.get(sid)
        if source is None:
            store._source_names_cache = None
            src_map = store._get_source_names_by_id()
            source = src_map[sid]
        if widths and source not in widths:
            continue
        width = widths.get(source, 0)
        if t + width >= al:
            pnorm = -1 if port is None else port
            bkt_members[(peer, pnorm, t, width)].append((lid, source))
            if policy == "inner":
                lower = max(al, t) - window
                upper = min(au, t + width) + slack
                if peer in peer_bounds:
                    old_lower, old_upper = peer_bounds[peer]
                    lower, upper = min(lower, old_lower), max(upper, old_upper)
                peer_bounds[peer] = (lower, upper)

    # Organize sorted buckets per (peer, port_norm)
    by_key = defaultdict(list)
    peer_all_bkts = defaultdict(list)
    for (peer, pnorm, t, width), mems in bkt_members.items():
        mems.sort()
        eb = max(al, t)
        fb = min(au, t + width)
        b_entry = (t, width, eb - window, fb + slack, tuple(mems))
        by_key[(peer, pnorm)].append(b_entry)
        peer_all_bkts[peer].append((pnorm, eb - window, fb + slack))
    for k in by_key:
        by_key[k].sort(key=lambda x: (x[0], x[4][0][0]))

    nl, nu = (al, au) if policy == "left" else (al - window, au + slack)

    def iter_blocks():
        if policy == "inner":
            for peer, (lower, upper) in peer_bounds.items():
                yield from _overlapping_blocks_py(db, has_dir, host, peer, epoch, lower, upper)
        elif root_peer is not None:
            yield from _overlapping_blocks_py(db, has_dir, host, root_peer, epoch, nl, nu)
        else:
            for (peer,) in db.execute(
                "SELECT DISTINCT p FROM spans WHERE h=? AND min_epoch<=?", (host, epoch)
            ):
                yield from _overlapping_blocks_py(db, has_dir, host, peer, epoch, nl, nu)
            for gid, blo, bhi in db.execute(
                """SELECT g, lo, hi FROM blocks INDEXED BY blocks_starts
                   WHERE h=? AND p IS NULL AND hi>=? AND lo<=? AND epoch<=?""",
                (host, _sql_tick(nl), _sql_tick(nu), epoch),
            ):
                yield gid, None, blo, bhi, None, None

    streams = []
    for gid, peer, blo, bhi, dir_n, dir_port in iter_blocks():
        if dir_n is not None and dir_port is not None:
            if net_port is not None and dir_port != net_port:
                continue
            if bhi < nl or blo > nu:
                continue
            if policy == "inner":
                if not any(
                    (bp == -1 or bp == dir_port) and not (bhi < b_plo or blo > b_phi)
                    for bp, b_plo, b_phi in peer_all_bkts.get(peer, ())
                ):
                    continue
        nav, = db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
        blob, = db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
        slots = SUB_SLOT.iter_unpack(nav)
        times = decode_times(blob, blo, bhi, len(nav) // SUB_SLOT.size, store.time_codec)
        for (nid, port, *_), t in zip(slots, times, strict=True):
            if not nl <= t <= nu or (net_port is not None and port != net_port):
                continue
            low, high = max(al, t - slack), min(au, t + window)
            par_list = []
            if low <= high and peer:
                groups = [by_key.get((peer, -1), ())]
                if port != -1:
                    groups.append(by_key.get((peer, port), ()))
                for grp in groups:
                    if not grp:
                        continue
                    start = bisect_left(grp, (low - max_width,))
                    stop = bisect_right(grp, (high, SQLITE_MAX))
                    for obs, width, b_plo, b_phi, mems in grp[start:stop]:
                        if b_plo <= t <= b_phi and obs + width >= low:
                            clo = max(low, obs)
                            chi = _sql_tick(min(high, obs + width))
                            for lid, sname in mems:
                                par_list.append((obs, lid, FeasibleParent(lid, sname, obs, clo, chi)))
                if len(par_list) > 1:
                    par_list.sort(key=lambda x: (x[0], x[1]))
            parents = tuple(x[2] for x in par_list)
            if parents or policy == "left":
                streams.append(StreamParents(nid, t, parents))
    streams.sort(key=lambda row: (abs(row.time - at), row.locator))
    return ParentSetResult(epoch, tuple(streams))
