"""Deterministic, SHA-256-verified ETL for public Financial Market Quotes & Microsecond Trades (Fin-TAQ).

Upstream source: Official Binance Public Spot Market Archive (https://data.binance.vision),
2025-03-01 daily 1-second quote bars (klines/1s, interval [open_time, close_time] = [s, s + 999,999] us)
and exact microsecond aggregated spot trades (aggTrades, 16-digit microsecond transact_time).
"""
from __future__ import annotations

from collections import defaultdict
import csv
import hashlib
import io
from pathlib import Path
import urllib.request
import zipfile

BASE_URL = "https://data.binance.vision/data/spot/daily"
DATE = "2025-03-01"
SYMBOLS = ("BTCUSDT", "ETHUSDT", "SOLUSDT", "XRPUSDT")

# Peak 2-hour trading window on 2025-03-01 (hours 483553..483555 since Unix epoch = 17:00..19:00 UTC)
T0_US = 483553 * 3600 * 1_000_000
T1_US = T0_US + 2 * 3600 * 1_000_000
QUOTE_SHOCK_USD = 50_000.0
W1_US = 120_000_000   # 120s market episode probe lookback
W2_US = 30_000_000    # 30s per-trade quote-reaction lookback (W1 > W2 => Q > P)
SLACK_US = 1_000_000  # 1s clock/settlement slack

OFFICIAL_SHA256 = {
    "aggTrades/BTCUSDT/BTCUSDT-aggTrades-2025-03-01.zip": "99fd5218c12d08b29bd2f913be3c6ff1ec6e50472aff7dadc5994f420010cac7",
    "aggTrades/ETHUSDT/ETHUSDT-aggTrades-2025-03-01.zip": "b5d0c23cea0d98302c10940291df264080f4b317d85e67923913ca7b8621b0a2",
    "aggTrades/SOLUSDT/SOLUSDT-aggTrades-2025-03-01.zip": "305785ddd5c3b26c20af9f3326afe9cb04c8f2327db46142f01de39b6a18c6d6",
    "aggTrades/XRPUSDT/XRPUSDT-aggTrades-2025-03-01.zip": "ccf0469c4da6b80232e481f52ebcea6a13da93ea4fc325216591a1b416966775",
    "klines/BTCUSDT/1s/BTCUSDT-1s-2025-03-01.zip": "c3097000dc560bcde608b903f915acaac85e86b3ba9f7826a83f748fde4eb3a9",
    "klines/ETHUSDT/1s/ETHUSDT-1s-2025-03-01.zip": "0296568186dc80aaec3fd6ce0c87050fbb425f2d71008f222c1df00e8dc48d23",
    "klines/SOLUSDT/1s/SOLUSDT-1s-2025-03-01.zip": "60a2f18869241695e3900bb5341e4cfef97db5c02f7a935d0e857799c79b0761",
    "klines/XRPUSDT/1s/XRPUSDT-1s-2025-03-01.zip": "abb278f104c1b52401c08a657730f3168c4917cd7dd02624cf2191f856b4357f",
}


def load_verified_zip(rel_path: str, cache_dir: Path) -> bytes:
    expected = OFFICIAL_SHA256[rel_path]
    cache_dir.mkdir(parents=True, exist_ok=True)
    local = cache_dir / rel_path.replace("/", "__")
    if local.exists():
        raw = local.read_bytes()
    else:
        raw = urllib.request.urlopen(f"{BASE_URL}/{rel_path}", timeout=90).read()
        local.write_bytes(raw)
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected:
        raise ValueError(f"SHA-256 mismatch for {rel_path}: {actual} != {expected}")
    return raw


def load_fintaq_tuples(cache_dir: Path):
    """Return (aa, bb, nn, W1_US, W2_US, SLACK_US) in PACE's standard relational schema."""
    aa = []
    bb = []
    nn = []
    lid_seq = 1
    aid_seq = 1

    for sym_idx, sym in enumerate(SYMBOLS, start=1):
        k_raw = load_verified_zip(f"klines/{sym}/1s/{sym}-1s-{DATE}.zip", cache_dir)
        t_raw = load_verified_zip(f"aggTrades/{sym}/{sym}-aggTrades-{DATE}.zip", cache_dir)

        episode_vol = defaultdict(float)
        with zipfile.ZipFile(io.BytesIO(k_raw)) as zk:
            for row in csv.reader(io.TextIOWrapper(zk.open(zk.namelist()[0]), "utf-8")):
                s = int(row[0])
                if not (T0_US <= s < T1_US):
                    continue
                qvol = float(row[7])
                if qvol < QUOTE_SHOCK_USD:
                    continue
                c_end = int(row[6])
                vol = float(row[5])
                tbuy = float(row[9])
                side = "BUY" if (2.0 * tbuy >= vol) else "SELL"
                bb.append((sym, side, 0, s, c_end - s, lid_seq, 1))
                lid_seq += 1
                episode_vol[(sym, side, s // 120_000_000)] += qvol

        for side in ("BUY", "SELL"):
            peaks = sorted(
                ((v, ep) for (sy, sd, ep), v in episode_vol.items() if sy == sym and sd == side),
                reverse=True,
            )
            for _, ep in peaks[:24]:
                aa.append((sym, side, aid_seq, ep * 120_000_000 + 90_000_000))
                aid_seq += 1

        id_prefix = sym_idx * 10_000_000_000
        with zipfile.ZipFile(io.BytesIO(t_raw)) as zt:
            for row in csv.reader(io.TextIOWrapper(zt.open(zt.namelist()[0]), "utf-8")):
                t = int(row[5])
                if not (T0_US <= t < T1_US):
                    continue
                side = "SELL" if row[6] == "True" else "BUY"
                eid = id_prefix + int(row[0])
                nn.append((sym, side, 0, t, eid))

    aa.sort(key=lambda x: x[2])
    bb.sort()
    nn.sort()
    return aa, bb, nn, W1_US, W2_US, SLACK_US
