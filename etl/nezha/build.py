"""Deterministic ETL for the public ESEC/FSE'23 Nezha Online Boutique Kubernetes dataset.

Source repository (MIT License):
  Yu et al., "Nezha: Interpretable Fine-Grained Root Causes Analysis for Microservices
  on Multi-modal Data," ESEC/FSE 2023.
  https://github.com/IntelligentDDS/Nezha (rca_data/2022-08-22: 03_53, 04_02, 04_27, 04_52)

Projects four real Kubernetes fault-injection windows (cpu_contention, return, and two
network_delay incidents across Online Boutique microservices) into:
  1. `nezha.sqlite`: blinded `evidence(id, kind, source, t, peer, host, port, raw)` table
     where all `TraceID`, `SpanID`, `http.req.id`, `session`, and sub-second log timestamps
     are masked out, and container `stdout` logs are quantized to whole seconds (`d = 999,999 us`)
     while OpenTelemetry/gRPC spans keep microsecond timestamps.
  2. `nezha_truth.json`: external offline-only ground-truth mapping (never read by any query
     engine) recording each SLA alert's true `TraceID`, target microservice span IDs, and
     true same-trace container log IDs for offline recall/budget evaluation.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from urllib.request import Request, urlopen

WINDOWS = ("03_53", "04_02", "04_27", "04_52")
BASE_URL = "https://raw.githubusercontent.com/IntelligentDDS/Nezha/main/rca_data/2022-08-22"

PINNED_SHA256 = {
    "03_53_trace.csv": "5f93b4bd4f67f07f",
    "03_53_log.csv":   "6ebb688dc094121d",
    "04_02_trace.csv": "24fcfd6de86a274f",
    "04_02_log.csv":   "686424bdcd1359fc",
    "04_27_trace.csv": "781e45fdf141fcab",
    "04_27_log.csv":   "7348337a88b22fe4",
    "04_52_trace.csv": "cdfeb06f813fb0ed",
    "04_52_log.csv":   "d8633aa9d8f96093",
}

SERVICE_PORT = {
    "frontend": 8080,
    "cartservice": 7070,
    "productcatalogservice": 3550,
    "currencyservice": 7000,
    "paymentservice": 50051,
    "shippingservice": 50052,
    "emailservice": 5000,
    "checkoutservice": 5050,
    "recommendationservice": 8081,
    "adservice": 9555,
}

HEX_ID_RE = re.compile(r"\b[0-9a-f]{16,32}\b|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
SUBSEC_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.\d+Z")


def _mask_payload(text: str) -> bytes:
    cleaned = SUBSEC_RE.sub(r"\1Z", HEX_ID_RE.sub("<MASKED_ID>", text))
    return cleaned.encode("utf-8", errors="replace")


def _ensure_file(raw_dir: Path, fname: str, kind: str, fetch: bool) -> Path:
    p = raw_dir / fname
    if not p.is_file():
        if not fetch:
            raise FileNotFoundError(f"Missing {p} (pass --fetch to download from IntelligentDDS/Nezha)")
        raw_dir.mkdir(parents=True, exist_ok=True)
        url = f"{BASE_URL}/{kind}/{fname}"
        req = Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urlopen(req, timeout=60) as resp:
            p.write_bytes(resp.read())
    h16 = hashlib.sha256(p.read_bytes()).hexdigest()[:16]
    if h16 != PINNED_SHA256[fname]:
        raise ValueError(f"SHA-256 prefix mismatch for {fname}: got {h16}, expected {PINNED_SHA256[fname]}")
    return p


def build_nezha(raw_dir: Path, out_sqlite: Path, out_truth: Path, *, fetch: bool = False, n_alerts: int = 256) -> dict:
    spans_raw = []
    logs_raw = []

    for w in WINDOWS:
        tp = _ensure_file(raw_dir, f"{w}_trace.csv", "trace", fetch)
        lp = _ensure_file(raw_dir, f"{w}_log.csv", "log", fetch)
        with tp.open("r", encoding="utf-8", errors="replace") as f:
            for r in csv.DictReader(f):
                svc = r["PodName"].split("-")[0].strip().lower()
                if svc not in SERVICE_PORT:
                    continue
                st_us = int(r["StartTimeUnixNano"]) // 1_000
                en_us = int(r["EndTimeUnixNano"]) // 1_000
                dur_us = int(r["Duration"])
                spans_raw.append((
                    st_us, en_us, dur_us, svc, SERVICE_PORT[svc],
                    r["OperationName"].strip(), r["TraceID"].strip(),
                    r["SpanID"].strip(), r["ParentID"].strip(), w,
                ))
        with lp.open("r", encoding="utf-8", errors="replace") as f:
            for r in csv.DictReader(f):
                svc = r["PodName"].split("-")[0].strip().lower()
                if svc not in SERVICE_PORT:
                    continue
                t_ns = int(r["TimeUnixNano"])
                sec_us = (t_ns // 1_000_000_000) * 1_000_000
                logs_raw.append((
                    sec_us, t_ns // 1_000, svc, SERVICE_PORT[svc],
                    r.get("TraceID", "").strip(), r.get("SpanID", "").strip(),
                    r.get("Log", ""), w,
                ))

    # Index traces -> services that have BOTH a server/service span AND a container log in that trace
    trace_svc_logs: dict[tuple[str, str], list[int]] = {}
    for idx, lg in enumerate(logs_raw):
        tid, svc = lg[4], lg[2]
        if len(tid) >= 16:
            trace_svc_logs.setdefault((tid, svc), []).append(idx)

    trace_svc_spans: dict[tuple[str, str], list[int]] = {}
    for idx, sp in enumerate(spans_raw):
        tid, svc = sp[6], sp[3]
        if len(tid) >= 16:
            trace_svc_spans.setdefault((tid, svc), []).append(idx)

    # Candidate SLA alerts: high-duration downstream service calls (excluding frontend root if possible,
    # or covering all services with both trace spans & container logs) stratified across the 4 fault windows!
    by_win_cands: dict[str, list[tuple]] = {w: [] for w in WINDOWS}
    seen_trace_svc = set()
    for idx, sp in enumerate(spans_raw):
        st_us, en_us, dur_us, svc, port, op_name, tid, spid, par_id, w = sp
        if len(tid) < 16 or (tid, svc) in seen_trace_svc:
            continue
        if (tid, svc) not in trace_svc_logs:
            continue
        # Prefer downstream services & tail-latency calls
        is_downstream = 1 if svc != "frontend" else 0
        seen_trace_svc.add((tid, svc))
        by_win_cands[w].append((is_downstream, dur_us, en_us, svc, port, op_name, tid, spid, w))

    per_win = n_alerts // len(WINDOWS)
    chosen_alerts = []
    for w in WINDOWS:
        cands = sorted(by_win_cands[w], key=lambda x: (-x[0], -x[1], x[2], x[6]))
        chosen_alerts.extend(cands[:per_win])
    chosen_alerts.sort(key=lambda x: (x[2], x[6]))

    # Build unified chronological `evidence` rows with strictly masked identifiers!
    # Cluster host = "ob-k8s", peer = microservice name, port = gRPC service port.
    events = []
    for idx, sp in enumerate(spans_raw):
        st_us, en_us, dur_us, svc, port, op_name, tid, spid, _, w = sp
        raw_b = _mask_payload(f"otel_span service={svc} op={op_name} dur_us={dur_us} win={w}")
        events.append((st_us, 0, "net", "otel_span", svc, "ob-k8s", port, raw_b, tid, spid))

    for idx, lg in enumerate(logs_raw):
        sec_us, exact_us, svc, port, tid, spid, log_txt, w = lg
        raw_b = _mask_payload(log_txt)
        events.append((sec_us, 1, "log", "k8s_stdout", svc, "ob-k8s", port, raw_b, tid, spid))

    for a_ix, al in enumerate(chosen_alerts):
        _, dur_us, en_us, svc, port, op_name, tid, spid, w = al
        # SLA monitor fires within ~50ms of tail-latency span completion
        alert_t = en_us + 20_000
        raw_b = _mask_payload(f"sla_violation service={svc} op={op_name} p99_dur_us={dur_us} win={w}")
        events.append((alert_t, 2, "alert", "sla_monitor", svc, "ob-k8s", None, raw_b, tid, spid))

    events.sort(key=lambda x: (x[0], x[1]))

    out_sqlite.parent.mkdir(parents=True, exist_ok=True)
    out_sqlite.unlink(missing_ok=True)
    con = sqlite3.connect(str(out_sqlite))
    alert_truth = []
    log_id_by_tid_svc: dict[tuple[str, str], list[int]] = {}
    span_id_by_tid_svc: dict[tuple[str, str], list[int]] = {}
    log_exact_us_by_id: dict[int, int] = {}

    evi_rows = []
    for rid, ev in enumerate(events, start=1):
        t_us, _, kind, source, peer, host, port, raw_b, tid, spid = ev
        evi_rows.append((rid, kind, source, t_us, peer, host, port, raw_b))
        if kind == "log" and len(tid) >= 16:
            log_id_by_tid_svc.setdefault((tid, peer), []).append(rid)
        elif kind == "net" and len(tid) >= 16:
            span_id_by_tid_svc.setdefault((tid, peer), []).append(rid)
        elif kind == "alert":
            alert_truth.append((rid, t_us, peer, tid, spid))

    with con:
        con.execute("PRAGMA page_size=4096")
        con.execute(
            "CREATE TABLE evidence("
            "id INTEGER PRIMARY KEY, kind TEXT, source TEXT, t INTEGER, "
            "peer TEXT, host TEXT, port INTEGER, raw BLOB)"
        )
        con.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", evi_rows)
    con.close()

    roots = []
    truth_records = {}
    for aid, at_us, svc, tid, spid in alert_truth:
        roots.append(aid)
        truth_records[str(aid)] = {
            "alert_time_us": at_us,
            "service": svc,
            "true_log_ids": sorted(log_id_by_tid_svc.get((tid, svc), [])),
            "true_span_ids": sorted(span_id_by_tid_svc.get((tid, svc), [])),
        }

    # Compute exact duplicate-second log collapse factor on `k8s_stdout`
    distinct_bkts = len({(r[4], r[5], r[6], r[3]) for r in evi_rows if r[1] == "log"})
    n_logs_tot = sum(1 for r in evi_rows if r[1] == "log")
    n_nets_tot = sum(1 for r in evi_rows if r[1] == "net")

    meta = {
        "dataset": "Nezha Online Boutique (ESEC/FSE 2023, real Kubernetes fault-injection windows)",
        "windows": list(WINDOWS),
        "total_rows": len(evi_rows),
        "n_alerts": len(roots),
        "n_logs": n_logs_tot,
        "n_spans": n_nets_tot,
        "distinct_log_buckets": distinct_bkts,
        "log_dup_factor": n_logs_tot / max(1, distinct_bkts),
        "uncertainty_us_by_source": {"k8s_stdout": 999_999},
        "roots": roots,
        "ground_truth": truth_records,
    }
    out_truth.parent.mkdir(parents=True, exist_ok=True)
    out_truth.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return meta


def _evidence_rows_sha256(sqlite_path: Path) -> str:
    h = hashlib.sha256()
    con = sqlite3.connect(str(sqlite_path))
    try:
        for row in con.execute("SELECT id, kind, source, t, peer, host, port, hex(raw) FROM evidence ORDER BY id"):
            h.update((json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8"))
    finally:
        con.close()
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw-dir", type=Path, required=True)
    ap.add_argument("--out-sqlite", type=Path, required=True)
    ap.add_argument("--out-truth", type=Path, required=True)
    ap.add_argument("--expected", type=Path, default=None, help="Verify built evidence rows against expected_rows.json")
    ap.add_argument("--fetch", action="store_true")
    ap.add_argument("--n-alerts", type=int, default=256)
    args = ap.parse_args()
    meta = build_nezha(args.raw_dir, args.out_sqlite, args.out_truth, fetch=args.fetch, n_alerts=args.n_alerts)
    row_sha = _evidence_rows_sha256(args.out_sqlite)
    if args.expected is not None:
        exp = json.loads(args.expected.read_text(encoding="utf-8"))
        actual = {
            "dataset": meta["dataset"],
            "windows": meta["windows"],
            "total_rows": meta["total_rows"],
            "n_alerts": meta["n_alerts"],
            "n_logs": meta["n_logs"],
            "n_spans": meta["n_spans"],
            "distinct_log_buckets": meta["distinct_log_buckets"],
            "log_dup_factor": round(meta["log_dup_factor"], 4),
            "evidence_rows_sha256": row_sha,
        }
        if actual != exp:
            raise ValueError(f"Nezha ETL mismatch vs {args.expected}: got {actual}")
    print(f"Built Nezha benchmark: rows={meta['total_rows']:,} "
          f"(alerts={meta['n_alerts']}, logs={meta['n_logs']:,}, spans={meta['n_spans']:,}, "
          f"dup={meta['log_dup_factor']:.2f}x, row_sha={row_sha[:16]}) -> {args.out_sqlite}")


if __name__ == "__main__":
    main()
