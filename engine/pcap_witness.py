"""Execute backward packet investigations with a shared, source-precision log instant."""
import bisect
from collections import Counter, defaultdict
from dataclasses import dataclass
import heapq
import zlib

from engine import WINDOW, read_rows
from pcap_contract import SLOT, decode_times, pcap_time


@dataclass(frozen=True, order=True)
class Parent:
    observed: int
    record_id: int
    earliest: int
    latest: int

    def feasible(self, packet_time):
        return max(self.earliest, packet_time), min(self.latest, packet_time + WINDOW)


def log_interval(observed, record_id, uncertainty, alert_time, clock):
    """Return the clipped latent log time and its eligible closed packet-time range."""
    end = observed + uncertainty
    low, high = max(observed, alert_time - WINDOW), min(end, alert_time)
    if low > high:
        return None
    parent = Parent(observed, record_id, low, high)
    if clock == "certain":
        if (low, high) != (observed, end):
            return None
        return parent, end - WINDOW, observed
    return parent, low - WINDOW, high


class ParentRuns:
    """Maximal runs of one canonical parent, including unowned gaps."""
    def __init__(self, intervals):
        starts = defaultdict(list)
        changes = set()
        for parent, low, high in intervals:
            if low <= high:
                starts[low].append((parent, high))
                changes.update((low, high + 1))
        heap = []
        self.starts, self.owners = [], []
        previous = None
        for tick in sorted(changes):
            for entry in starts.get(tick, ()):
                heapq.heappush(heap, entry)
            while heap and heap[0][1] < tick:
                heapq.heappop(heap)
            current = heap[0][0] if heap else None
            if current != previous:
                self.starts.append(tick)
                self.owners.append(current)
                previous = current

    def position(self, tick):
        return bisect.bisect_right(self.starts, tick) - 1

    def at(self, tick):
        ix = self.position(tick)
        return self.owners[ix] if ix >= 0 else None

    def certify(self, low, high, want_interval):
        """A span must stay in one run; an interval result must also be invariant."""
        ix = self.position(low)
        if ix + 1 < len(self.starts) and self.starts[ix + 1] <= high:
            return False, None, None
        parent = self.owners[ix] if ix >= 0 else None
        interval = None
        if parent and want_interval:
            interval = parent.feasible(low)
            if interval != parent.feasible(high):
                return False, None, None
        return True, parent, interval


def merged_ranges(intervals):
    merged = []
    for low, high in sorted((lo, hi) for _, lo, hi in intervals if lo <= hi):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


def query_clocked(store, alert_id, uncertainty_us, clock, intervals=False,
                  raw=False, always_read=False):
    """Use the named log sources and their truncation bounds. Point mode with no bindings accepts all log sources."""
    if clock not in ("point", "possible", "certain"):
        raise ValueError("unknown log clock")
    if any(type(d) is not int or d < 0 or d > (1 << 62) for d in uncertainty_us.values()):
        raise ValueError("source uncertainty must be an integer number of microseconds")
    db = store.db
    stats = Counter()
    with store.snapshot() as epoch:
        row = db.execute("SELECT t,h,p FROM alarm WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            raise KeyError(alert_id)
        alarm_time, host, peer = row
        max_error = 0 if clock == "point" else max(uncertainty_us.values(), default=0)
        if clock != "point" and not uncertainty_us:
            raise ValueError("name the log sources and their native truncation bounds")
        params = [host, max(-(1 << 63), alarm_time-WINDOW-max_error), alarm_time]
        log_sql = """SELECT l.id,l.t,l.p,l.port,s.name FROM log l JOIN sources s ON s.id=l.s
                     WHERE l.h=? AND l.t BETWEEN ? AND ?"""
        if uncertainty_us:
            log_sql += " AND s.name IN (" + ",".join("?" for _ in uncertainty_us) + ")"
            params.extend(uncertainty_us)
        if peer is not None:
            log_sql += " AND l.p=?"
            params.append(peer)
        logs = []
        by_peer = defaultdict(lambda: defaultdict(list))
        for lid, time, log_peer, port, source in (db.execute(log_sql, params) if host else ()):
            delta = 0 if clock == "point" else uncertainty_us[source]
            entry = log_interval(time, lid, delta, alarm_time, clock)
            if entry is not None:
                logs.append(lid)
                if log_peer is not None:
                    by_peer[log_peer][port].append(entry)

        edges, explanations = [], []
        bodies = dict(read_rows(db, "textbody", [alert_id, *logs])) if raw else None
        for log_peer, groups in by_peer.items():
            wild = groups.get(None, [])
            default = ParentRuns(wild)
            specific = {p: ParentRuns([*wild, *entries]) for p, entries in groups.items() if p is not None}
            spans = [s for s, in db.execute("SELECT span FROM spans WHERE h=? AND p=?", (host, log_peer))]
            seen = set()
            for low, high in merged_ranges(entry for entries in groups.values() for entry in entries):
                for span in spans:
                    blocks = db.execute("""SELECT g,lo,hi FROM blocks INDEXED BY starts
                              WHERE h=? AND p=? AND span=? AND lo BETWEEN ? AND ? AND hi>=?""",
                              (host, log_peer, span, max(-(1 << 63),low-span), high, low))
                    for gid, first, last in blocks:
                        if gid in seen:
                            continue
                        seen.add(gid)
                        stats["blocks"] += 1
                        nav, = db.execute("SELECT nav FROM blocks WHERE g=?", (gid,)).fetchone()
                        slots = list(SLOT.iter_unpack(nav))
                        times = body = None
                        certificates = {}
                        for ix, (nid, service, offset, length) in enumerate(slots):
                            run = specific.get(service, default)
                            proof = False
                            if not always_read:
                                if run not in certificates:
                                    certificates[run] = run.certify(first, last, intervals)
                                proof, parent, feasible = certificates[run]
                            if not proof:
                                if times is None:
                                    if store.retain_time:
                                        blob, = db.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
                                        times = decode_times(blob, first, last, len(slots), store.time_codec)
                                        stats["exact_bytes"] += len(blob)
                                    else:
                                        body = read_body(db, gid)
                                        times = [pcap_time(body,o,n,store.fmt) for _,_,o,n in slots]
                                    stats["exact_blocks"] += 1
                                parent = run.at(times[ix])
                                if parent is not None and intervals:
                                    feasible = parent.feasible(times[ix])
                            if parent is None:
                                continue
                            edges.append((nid, parent.record_id))
                            if intervals:
                                explanations.append((nid, parent.record_id, *feasible))
                            if raw:
                                if body is None:
                                    body = read_body(db, gid)
                                frame = body[offset:offset+length]
                                if len(frame) != length:
                                    raise ValueError("packet extent exceeds stored block")
                                bodies[nid] = frame
        return dict(epoch=epoch, log_ids=sorted(logs), packet_id_and_parent=sorted(edges),
                    feasible_intervals=sorted(explanations), originals=bodies, stats=dict(stats))


def read_body(db, gid):
    compressed, blob = db.execute("SELECT compressed,body FROM blockbody WHERE g=?", (gid,)).fetchone()
    return zlib.decompress(blob) if compressed else blob
