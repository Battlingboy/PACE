# PACE: Projection-Aware Block Certification for Temporal Witness Joins

Official artifact and reference implementation for **PACE** (*Projection-Aware Certification Engine*), a columnar and block-indexed execution framework for temporal witness joins across heterogeneous timestamp precisions.

---

## Repository Structure

```text
PACE/
├── engine/          # ISO C11 execution kernels, covering block directory, immutable epoch slices, & WAL store
├── experiments/     # Controlled baselines (Zone Map, Oracle 1-bit, Active-Set Sweep, Dyadic, HINT^m, LIT),
│                    # DuckDB C Table Function scan (r75_duck.c), Apache Parquet/Arrow 17 C++ page readers
│                    # (r75_pages.cpp, r76_pages.cpp with PACE-Adapt), & C11 adaptive crossover (r76_crossover.c)
├── etl/             # Data preparation & SHA-256 verification pipelines for all eight public workloads
│                    # (including Fin-TAQ financial market 1s quote bars & microsecond trades in etl/fintaq/)
├── inputs/          # Probe schedules & row-count manifests (no private raw payloads)
├── results/         # Archived Xeon Gold 6354 measurement records & cryptographic source SHA-256 bindings
├── figures/         # Vector figure generator (draw.py) and summary plot data (figure-data.json)
├── docs/            # Paired multi-round benchmark summary tables (CSV)
├── verify76.py      # Complete offline verifier (runs verify75.py + R76 PACE-Adapt & Fin-TAQ checks)
├── verify75.py      # Fast offline 3.28M-family window enumeration, hash-binding, & bootstrap CI verifier
├── verify.py        # Full engine digest, snapshot-isolation, crash-recovery, & regression suite
├── run75.py         # End-to-end benchmark driver for SQLite, DuckDB, and Apache Parquet/Arrow experiments
└── requirements.txt # Python dependencies for full replay (duckdb==1.5.6, numpy==1.26.4, pyarrow==17.0.0)
```

---

## 1. Quick Offline Verification (No External Datasets or Compiler Needed)

Requires **Python 3.10+** (standard library only, assertions enabled):

```bash
python -B verify76.py
```

`verify76.py` executes `verify75.py` plus all new R76 invariants in ~20 seconds on Linux, macOS, or Windows, verifying:
1. **Exhaustive finite-domain window-width & completion enumerations** (`2,546,772` integer window families across `72` width settings + `734,259` families across `300` settings for $\Delta_f = \Delta_{\mathcal{B}} \iff W_1 + D_1 \le W_2 + D_2$ and the tightened $K + 1 + B_{\mathrm{ov}}$ first-match bound);
2. **Cryptographic SHA-256 source bindings** between archived measurement records (`results/*.json`) and the exact C11/C++17/Python kernel and benchmark driver sources;
3. **Cost-Based Adaptive Execution (`PACE-Adapt`) & Financial Market (`Fin-TAQ`) invariants** across raw arrays, LEB128, Zstandard, and indexed 128-row Apache Parquet Zstandard pages (`results/r76_crossover.json`, `results/r76_pages.json`, `results/r76_pagecheck.json`); and
4. **Paired multi-round medians, decode counters, and 10,000-resample bootstrap 95% confidence intervals** across SQLite, DuckDB (LEB128 and Zstandard), and Apache Parquet.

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

### Compile Native C11 / C++17 Kernels & Baselines
```bash
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_accel.c -lz -ldl -o engine/_witness_accel.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r12_ext.c -ldl -o engine/_witness_r12_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r13_ext.c -ldl -o engine/_witness_r13_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r14_ext.c -ldl -o engine/_witness_r14_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared experiments/hint_witness.c -o experiments/hint_witness.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared experiments/lit_witness.c -o experiments/lit_witness.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared experiments/dyadic_fdb_xeon.c -o dyadic_fdb_xeon.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared experiments/duck_table_scan.c -ldl -o duck_table_scan.so
gcc -O3 -std=c11 -Wall -Wextra -Werror experiments/r76_crossover.c -ldl -o r76_crossover
```

Then run the full self-contained engine & theorem regression suite (`673,392` finite-domain proof checks + `204,204` digest/WAL/recovery checks):
```bash
python -B verify.py --regressions
```

---

## 3. Replaying Benchmarks Across All Eight Public Workloads

Eight public workloads are supported via `etl/`:
1. **Fin-TAQ (Binance Spot Market 1s Quote Bars & Microsecond Trades)** (`etl/fintaq/build_fintaq.py`, auto-downloads and SHA-256-verifies official `2025-03-01` archives)
2. **Nezha Online Boutique Microservice Telemetry** (`etl/nezha/build.py`)
3. **CAM-LDS v2** (`etl/fixtures/fetch_window.py`)
4. **CPTC 2018** (`etl/cptc/`)
5. **AIT Log Data Sets — Fox & Russellmitchell** (`etl/ait/`)
6. **MTA** (`etl/fixtures/fetch_mta.py`)
7. **Splunk BOTS v1** (`etl/bots/`)

Execute the multi-round SQLite, DuckDB (LEB128 & Zstd), C11 adaptive crossover, and C++17 Apache Parquet/Arrow 17 `PACE-Adapt` page-index benchmarks pinned to a physical core:

```bash
taskset -c 4 ./r76_crossover > results/r76_crossover.csv
python -B experiments/r76_pages.py --selfcheck --warmups 1 --rounds 2 --keep-lib out/r76_pages.so --out out/r76_pagecheck.json
taskset -c 4 python -B experiments/r76_pages.py --lib out/r76_pages.so --work-dir /path/to/work --cohorts caml,cptc,nezha,mta,fintaq --warmups 3 --rounds 21 --out out/r76_pages.json
python -B run75.py --work-dir /path/to/work --out-dir /path/to/run_out --cpu 4
python -B verify76.py
```

To regenerate all seven vector figures (`fig1.pdf`–`fig7.pdf`) from `figures/figure-data.json`:
```bash
python figures/draw.py
```
