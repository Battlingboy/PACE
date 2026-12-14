# PACE: Projection-Aware Block Certification for Temporal Witness Joins

Official artifact and reference implementation for **PACE** (*Projection-Aware Certification Engine*), an execution engine and columnar/B-tree scan framework for temporal witness joins over heterogeneous timestamp precisions.

---

## Repository Structure

```text
PACE/
├── engine/          # ISO C11 execution kernels, covering block directory, immutable epoch slices, & WAL store
├── experiments/     # Controlled baselines (Zone Map, Oracle 1-bit, Active-Set Sweep, Dyadic, HINT^m, LIT),
│                    # DuckDB C Table Function scan (duck_table_scan.c), & Apache Parquet/Arrow C++ page reader
├── etl/             # Data preparation & normalization pipelines for all seven public datasets
├── inputs/          # Alert probe schedules & row-count manifests (no private raw payloads)
├── results/         # Archived Xeon Gold 6354 measurement records & cryptographic source SHA-256 bindings
├── figures/         # Vector figure generator (draw.py) and summary plot data (figure-data.json)
├── docs/            # Paired multi-round benchmark summary tables (CSV)
├── verify75.py      # Fast offline mathematical enumeration, hash-binding, & bootstrap CI verifier (Python 3.10+)
├── verify.py        # Full engine digest, snapshot-isolation, crash-recovery, & regression suite
├── run75.py         # End-to-end benchmark driver for SQLite, DuckDB, and Apache Parquet/Arrow experiments
└── requirements.txt # Python dependencies for full replay (duckdb==1.5.6, numpy==1.26.4, pyarrow==17.0.0)
```

---

## 1. Quick Offline Verification (No External Datasets or Compiler Needed)

Requires **Python 3.10+** (standard library only, assertions enabled):

```bash
python -B verify75.py
```

`verify75.py` runs in ~20 seconds on Linux, macOS, or Windows and verifies:
1. **Exhaustive finite-domain window-width & completion enumerations** (`2,546,772` integer window families across `72` width settings + `734,259` families across `300` settings for $\Delta_f = \Delta_{\mathcal{B}} \iff W_1 + D_1 \le W_2 + D_2$ and the tightened $K + 1 + B_{\mathrm{ov}}$ first-match bound);
2. **Cryptographic SHA-256 source bindings** between archived measurement records (`results/*.json`) and the exact C11/C++/Python kernel and benchmark driver sources;
3. **Dataset & store manifest digests** (`data.sha256`, `results/r5_stores.json`, `results/r5_cptc.json`); and
4. **Paired multi-round medians, decode counters, and 10,000-resample bootstrap 95% confidence intervals** across SQLite, DuckDB (LEB128 and Zstandard), and Apache Parquet (Snappy row groups and indexed 128-row Zstandard pages).

---

## 2. Full Engine & Native Kernel Build (Linux x86-64)

### System Prerequisites
- Linux x86-64, GCC / G++ 11+, CPython 3.10+
- SQLite 3.37+ (`dbstat` enabled), `zlib`, OpenSSL 3 (`libcrypto`), Zstandard (`libzstd`)
- Python packages:
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  python -m pip install -r requirements.txt
  python -m pip install duckdb==1.5.6 numpy==1.26.4 pyarrow==17.0.0
  ```

### Compile Native C11 Kernels & Baselines
```bash
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_accel.c -lz -ldl -o engine/_witness_accel.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r12_ext.c -ldl -o engine/_witness_r12_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r13_ext.c -ldl -o engine/_witness_r13_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r14_ext.c -ldl -o engine/_witness_r14_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared experiments/hint_witness.c -o experiments/hint_witness.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared experiments/lit_witness.c -o experiments/lit_witness.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared experiments/dyadic_fdb_xeon.c -o dyadic_fdb_xeon.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared experiments/duck_table_scan.c -ldl -o duck_table_scan.so
gcc -O3 -std=c11 -Wall -Wextra experiments/runs_xeon.c -o runs_xeon
```

Then run the full self-contained engine & theorem regression suite (`673,392` finite-domain proof checks + `204,204` digest/WAL/recovery checks):
```bash
python -B verify.py --regressions
```

---

## 3. Replaying Benchmarks on Public Datasets

Seven public datasets are supported via `etl/`:
1. **CPTC 2018** (`etl/cptc/`)
2. **MTA** (`etl/fixtures/fetch_mta.py`)
3. **CAM-LDS v2** (`etl/fixtures/fetch_window.py`)
4. **AIT Log Data Sets — Fox & Russellmitchell** (`etl/ait/`)
5. **Nezha Online Boutique** (`etl/nezha/build.py`)
6. **Splunk BOTS v1** (`etl/bots/`)

Once the normalized SQLite stores are materialized under `/path/to/work` (verified against `data.sha256`), execute the full multi-round SQLite, DuckDB (LEB128 & Zstd), and C++ Apache Parquet/Arrow 17 page-index benchmark suite pinned to a physical core:

```bash
python -B run75.py --work-dir /path/to/work --out-dir /path/to/run_out --cpu 4
python -B verify75.py --results /path/to/run_out
```

To regenerate all seven vector figures (`fig1.pdf`–`fig7.pdf`) from `figures/figure-data.json`:
```bash
python figures/draw.py
```
