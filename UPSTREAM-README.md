# PACE: Temporal Witness Joins with Projection-Aware Block Directories (PVLDB Replication Package)

This archive contains the complete source code, native ISO C11 execution kernels, ETL pipelines, benchmark drivers, archived Xeon Gold 6354 measurement JSONs, LaTeX manuscript sources (`paper/`), and automated clean-room verification suite (`verify.py`) for **PACE: Temporal Witness Joins with Projection-Aware Block Directories** (**PACE** = *Projection-Aware Certification Engine*).

* **Manuscript**: `paper/paper.pdf` (compiled from `paper/paper.tex` + `paper/pvldb.sty`)
* **Storage engine & C11 kernels (~10.6K LOC)**: `engine/` (`_witness_accel.c`, `_witness_r12_ext.c`, `_witness_r13_ext.c`, `_witness_r14_ext.c`, `unified_witness_store.py`, `online_atomic_epochs.py`, `r12_extensions.py`, `r13_extensions.py`, `r14_extensions.py`)
* **Standalone C11 baselines, DuckDB C table-function scan, & microbenchmarks**: `experiments/duck_table_scan.c` (C11 vectorized table-function scan registered via DuckDB 1.5.6's C Table Function ABI, evaluating `Zone Map`, `Oracle PBDS`, `Active-Set Sweep`, and `Projection-Aware Certification`), `experiments/runs_xeon.c` (uncompressed array vs. LEB128 scan/gallop/directory crossovers & net-count $\Delta_f$ cancellation), `experiments/dyadic_fdb_xeon.c` (tuple-level `Dyadic` [Tziavelis et al., PVLDB 2021] and hybrid `Block + dyadic`), `experiments/hint_witness.c` (`HINT^m`), `experiments/lit_witness.c` (`LIT`), `experiments/sql_digest.c`, `experiments/duck_digest.c`
* **Seven public datasets**:
  1. **Nezha Online Boutique** (Yu et al., ESEC/FSE 2023): Kubernetes microservice container logs (1 s, withheld `TraceID`) + gRPC spans ($\mu$s) + 256 service alerts (`etl/nezha/build.py`).
  2. **CPTC 2018**: Mixed-precision collegiate intrusion trace (`406,409` rows, two disjoint 512-alert draws: Draw 1 `95/512` in the 8-store `986`-alert single-file benchmarks and bound audit; Draw 2 `84/512` as the held-out transfer sample in Table 7, `1,498` tested alerts across both draws, `etl/cptc/`).
  3. **MTA**: Unrepeated packet and alert trace (`17,380` rows, `48` alerts, `etl/fixtures/fetch_mta.py`).
  4. **CAM-LDS** (Landauer et al., 2026): High-duplication (`658.9x`) virtual-testbed host and packet benchmark (`73,810` rows, `48` alerts, `15.85B` pairs, `etl/fixtures/fetch_window.py`).
  5. **AIT Fox** (window & full archive cohorts, `111,971` and `1,949,733` rows, `etl/ait/`).
  6. **AIT Russellmitchell (RM)** (window & full archive cohorts, `37,439` and `573,245` rows, `etl/ait/`).
  7. **Splunk BOTS v1**: `589` day-one enterprise HTTP investigation alerts (`etl/bots/`).

---

## 1. Quick Clean-Room Verification (No External Data Download Needed)

On Linux x86-64 with Python 3.10+, SQLite 3, zlib, Zstandard (`libzstd.so.1`, optional with automatic DEFLATE fallback), OpenSSL 3 (`libcrypto.so.3`), and Poppler (`pdfinfo`, `pdftotext`):

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -B verify.py --regressions
```

`verify.py --regressions` executes in under 60 seconds and verifies:
1. Every `SHA256SUMS` file digest across all 201 archived files;
2. Cryptographic SHA-256 bindings between every archived result JSON (`results/*.json`) and the exact C11/Python engine and benchmark driver sources that produced it;
3. Bit-exact regeneration (`--check`) of all LaTeX measurement macro files (`paper/generated_*.tex`) and PDF vector figures (`paper/fig_r26_*.pdf`); and
4. All 16 self-contained mathematical enumeration and engine regression suites (`673,392` finite-domain mathematical proof & formal separation checks + `204,204` engine digest, snapshot, concurrency, and crash-recovery checks + `13,875` DuckDB vectorized `TABLE_SCAN` parity checks).

To activate the **PVLDB Artifact Availability** block on Page 1 once this archive is hosted at a public GitHub or Zenodo URL, set `\renewcommand\vldbavailabilityurl{https://...}` in `paper/authors.tex` and recompile `paper/paper.tex`.

---

## 2. Paper Figure & Table -> Script -> Result JSON Traceability

| Paper Artifact | Section | Benchmark / Generator Script | Archived Result JSON | Generated TeX / Figure |
|---|---|---|---|---|
| **Figure 1** (Worked counterexample) | Sec. 1, 3.2 | `experiments/r16_figures.py`, `experiments/check_r14_math_repairs.py` | Verified analytically (`671,376` checks) | `paper/fig_r26_example.pdf` |
| **Figure 2** (System overview) | Sec. 1, 6 | `experiments/r16_figures.py` | Architecture diagram | `paper/fig_r26_overview.pdf` |
| **Figure 3** ($C_4$ clock-offset band) | Sec. 5.2 | `experiments/r16_figures.py`, `experiments/check_r8_c4_hint.py` | `results/r8_ablations_c4.json` | `paper/fig_r26_skew.pdf` |
| **Figure 4(a)--(b)** (Array & LEB128 scan crossovers) | Sec. 7.2 | `experiments/runs_xeon.c`, `experiments/r15_scan_crossover.py`, `experiments/r16_figures.py` | `results/r15_scan_crossover.json` | `paper/generated_r15_crossover.tex`, `paper/fig_r26_crossover.pdf` |
| **Figure 4(c)** (Same-predicate projection decode %) | Sec. 7.2 | `experiments/r17_novelty_controls.py`, `experiments/r16_figures.py` | `results/r17_novelty_controls.json` | `paper/generated_r17_novelty.tex`, `paper/fig_r26_crossover.pdf` |
| **Figure 5** (Block DAG vs. bucketed tuples) | Sec. 7.3 | `experiments/r14_strong_accept_eval.py`, `experiments/r16_figures.py` | `results/r14_strong_accept.json` | `paper/fig_r26_costs.pdf` |
| **Table 1 & Table 2** (Rules, projections, block tests) | Sec. 2.2, 4.1 | `experiments/check_contracts.py`, `experiments/check_r14_math_repairs.py` | Formal specifications (`pass`) | `paper/semantics.tex`, `paper/theory.tex` |
| **Table 3** (8 storage cohorts & legacy speedups) | Sec. 7.1 | `experiments/r5_cptc.py`, `experiments/r5_stores.py`, `experiments/r5_footprint.py`, `experiments/r13_strong_accept_eval.py` | `results/r5_cptc.json`, `results/r5_stores.json`, `results/r5_footprint.json`, `results/r13_strong_accept.json` | `paper/generated_r14_tables.tex` |
| **Table 4** (One-epoch disk & RAM index isolation) | Sec. 7.2 | `experiments/r12_strong_accept_eval.py`, `experiments/r18_complete_controls.py` | `results/r12_strong_accept.json`, `results/r18_complete_controls.json` | `paper/generated_r18_controls.tex` |
| **Table 5 & E2E `COUNT(*)`** ($\Delta_{\mathcal B}$ vs. $\Delta_f$ & E2E / DuckDB) | Sec. 7.2 | `experiments/r16_count_and_bound_audit.py`, `experiments/r15_scan_crossover.py`, `experiments/r18_complete_controls.py` | `results/r16_count_and_bound_audit.json`, `results/r15_scan_crossover.json`, `results/r18_complete_controls.json` | `paper/generated_r16_audit.tex`, `paper/generated_r18_controls.tex` |
| **Table 6** (7 representations incl. `Block+dyadic` & `Dyadic`) | Sec. 7.3 | `experiments/r14_strong_accept_eval.py`, `experiments/dyadic_fdb_xeon.c`, `experiments/r17_novelty_controls.py` | `results/r14_strong_accept.json`, `results/r17_novelty_controls.json` | `paper/generated_r17_novelty.tex`, `paper/generated_r14_tables.tex` |
| **Table 7, Table 8 (Native DuckDB `TABLE_SCAN` & `Oracle PBDS`), & Parquet Portability** | Sec. 7.4 | `experiments/r13_strong_accept_eval.py`, `experiments/r14_strong_accept_eval.py`, `experiments/r18_complete_controls.py`, `experiments/r19_parquet_portability.py`, `experiments/duck_table_scan.c`, `experiments/r20_duckdb_operator_and_pbds.py` | `results/r13_strong_accept.json`, `results/r14_strong_accept.json`, `results/r18_complete_controls.json`, `results/r19_parquet_portability.json`, `results/r20_duckdb_operator_and_pbds.json` | `paper/generated_r14_tables.tex`, `paper/generated_r18_controls.tex`, `paper/generated_r19_parquet.tex`, `paper/generated_r20_duckop.tex` |
| **Table 9, Atomic WAL `SIGKILL`, & Triage** | Sec. 7.5 | `experiments/r8_ablations_and_c4.py`, `experiments/r14_strong_accept_eval.py`, `engine/online_atomic_epochs.py`, `experiments/r18_complete_controls.py` | `results/r8_ablations_c4.json`, `results/r14_strong_accept.json`, `results/r18_complete_controls.json` | `paper/generated_r14_tables.tex`, `paper/generated_r18_controls.tex` |
| **Table 10** (6-dimension mechanism comparison) | Sec. 8 | Qualitative & quantitative mechanism matrix across Sections 3--8 | Verified against Theorem 3 & Section 7 controls | `paper/related.tex` |

---

## 3. Formal Result -> Implementation -> Automated Proof/Test Traceability

| Formal Result in Paper | Implementation Location | Automated Verification Suite & Scale |
|---|---|---|
| Shared-instant witness $F_\ell(t)$ (Eq. 1) & event windows $J_q^{\mathrm{pos}}, J_q^{\mathrm{cert}}$ (Eqs. 2--3) | `engine/unified_witness_store.py`, `engine/_witness_accel.c` | `experiments/check_contracts.py` (`25` separation cells), `experiments/check_r14_math_repairs.py` (`295,680` exhaustive interval comparisons) |
| **Theorem 1** (Slot certification), ID-order descent domains $[b{+}d_i, c{-}d_k{+}d_i]$, **Theorem 2** (`COUNT(*)` bounds $Z_g^-, Z_g^+$ & $\Delta_f$), **Theorem 3** (Formal $B{:}0$ separation from Zone Maps, Oracle PBDS, & Active-Set Sweeps), & **Eq. (6)** ($B_f(\psi) \le \min\{B, |\Delta_\psi|{+}B_{\mathrm{ov}}\}$) | `runs_certify` (`engine/_witness_accel.c`), `experiments/duck_table_scan.c`, `blocks_directory`, `experiments/runs_xeon.c` | `experiments/check_r14_math_repairs.py` (`15,795` summary tests + `251,505` ID-order descent checks + `95,550` 3-block overlap checks), `experiments/check_r20_separation.py` (`2,016` constructive separation checks), `experiments/r16_count_and_bound_audit.py` (`518` active `(alert, key)` real-store instances, `0` violations) |
| **Proposition 1** & **Algorithm 1** (Pre-decode `Block DAG` & `Block + dyadic` composition) | `wstore_query_parent_sets`, `engine/_witness_r14_ext.c`, `experiments/dyadic_fdb_xeon.c` | `experiments/r5_parents_regression.py`, `experiments/check_r14_extensions.py` (`2,000` $Q_1$--$Q_5$ parity checks), `experiments/r17_novelty_controls.py` (`100%` $Q_1$--$Q_5$ parity across `Block DAG`, `Dyadic`, and `Block+dyadic`) |
| **Proposition 2** ($C_2$ group branch bound $m^\star$ & cluster-bounded decodes) | `runs_certify(cert_mode=2)`, `engine/_witness_r14_ext.c` | `experiments/check_contracts.py` (`46,313` groups), `experiments/check_r14_extensions.py` (`2,000` out-of-order cluster checks), `experiments/check_r14_math_repairs.py` (`5,664` plateau/group checks) |
| **Proposition 3** ($C_4$ shared clock-offset certificates & tightness for $P < Q$ and $P \ge Q$) | `wstore_query_c4` (`engine/_witness_accel.c`) | `experiments/check_contracts.py` (`28,224` continuous checks), `experiments/check_r8_c4_hint.py` (`18,000` checks), `experiments/check_r14_math_repairs.py` (`7,182` width-0/width-3 strong & weak checks) |
| Single-WAL-transaction `log_bucket_epochs` & **Eq. (8)** (Distinct 4 KiB page union) | `engine/online_atomic_epochs.py`, `engine/_witness_r13_ext.c` | `experiments/r18_complete_controls.py` (`30/30` atomic online `SIGKILL` trials + `480` concurrent WAL snapshot reads with `0` torn snapshots), `experiments/r14_strong_accept_eval.py` (`60/60` base `SIGKILL` trials + `dbstat` locator audit) |

---

## 4. Reference Hardware, Recompiling C11 Libraries, and Full Replay

All archived timings in `results/*.json` were collected on a dual-socket Intel Xeon Gold 6354 server (36 physical cores at 3.00 GHz, 1.25 MiB L2/core, 78 MiB L3, 991 GiB RAM, ext4 Dell PERC H745 SSD RAID, Linux x86-64, GCC 11.4 `-O3 -std=c11`, Python 3.10.12, SQLite 3.37.2 with 4 KiB pages, 64 MiB cache, `mmap_size=0`, and DuckDB 1.5.6), pinning single-thread runs via `taskset -c 4` and multi-thread runs to NUMA-0 cores `4,6,...,18`.

### Recompile all native C11 shared libraries & microbenchmarks from source

```sh
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_accel.c -lz -ldl -o engine/_witness_accel.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r12_ext.c -ldl -o engine/_witness_r12_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r13_ext.c -ldl -o engine/_witness_r13_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared engine/_witness_r14_ext.c -ldl -o engine/_witness_r14_ext.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared experiments/hint_witness.c -o experiments/hint_witness.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared experiments/lit_witness.c -o experiments/lit_witness.so
gcc -O3 -std=c11 -fPIC -shared experiments/sql_digest.c \
  -Wl,-l:libsqlite3.so.0 -Wl,-l:libcrypto.so.3 -o experiments/sql_digest.so
gcc -O3 -std=c11 -Wall -Wextra -fPIC -shared experiments/duck_digest.c \
  -lcrypto -ldl -o experiments/duck_digest.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared experiments/dyadic_fdb_xeon.c -o dyadic_fdb_xeon.so
gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared experiments/duck_table_scan.c -ldl -o duck_table_scan.so
gcc -O3 -std=c11 -Wall -Wextra experiments/runs_xeon.c -o runs_xeon
```

### Compile the manuscript PDF

```sh
cd paper
tectonic -X compile paper.tex
cd ..
```

### Rebuild datasets from public raw sources and replay all benchmarks

* **Splunk BOTS v1**: Follow `etl/bots/README.md` to materialize `bots_case.sqlite` and `bots_heldout.sqlite` from Splunk's public BOTS v1 exports, then verify with `python -B verify.py --bots-primary inputs/bots_case.sqlite --bots-heldout inputs/bots_heldout.sqlite`.
* **Nezha Online Boutique**:
  ```sh
  python -B etl/nezha/build.py --raw-dir "$PWD/data/nezha_raw" --fetch \
    --out-sqlite "$PWD/data/nezha/nezha.sqlite" --out-truth "$PWD/data/nezha/nezha_truth.json" \
    --expected etl/nezha/expected_rows.json
  python -B verify.py --nezha-raw "$PWD/data/nezha_raw"
  ```
* **CPTC 2018, AIT Fox/RM, CAM-LDS, and MTA**:
  Build via `etl/cptc/cptc_import.py`, `etl/ait/fetch.py` + `etl/ait/build.py`, `etl/fixtures/fetch_window.py` + `etl/fixtures/import_evidence.py caml`, and `etl/fixtures/fetch_mta.py` + `etl/fixtures/import_evidence.py mta`, then verify row-level SHA-256 manifests and replay:
  ```sh
  REV="$PWD/data/revision"
  CPTC="$PWD/etl/cptc/corpora/cptc2018.sqlite"
  STORES="$PWD/data/stores"
  RUN="$PWD/replay"
  mkdir -p "$RUN/out" "$RUN/copies"
  python -B experiments/r5_build_inputs.py --revision "$REV" --cptc-source "$CPTC" --stores "$STORES"
  python -B verify.py --revision "$REV" --cptc-source "$CPTC"

  ONE=4
  NINE=4,6,8,10,12,14,16,18,20
  taskset -c "$ONE" python -B experiments/r12_strong_accept_eval.py --etl-root "$REV" --cptc-source "$CPTC" \
    --upgraded-dir "$RUN/copies" --bots-primary inputs/bots_case.sqlite \
    --matched inputs/matched.json --sealed-result results/r5_sealed.json \
    --out "$RUN/out/r12_strong_accept.json" --tex paper/generated_r12_strong_accept.tex
  taskset -c "$ONE" python -B experiments/r13_strong_accept_eval.py --etl-root "$REV" --cptc-source "$CPTC" \
    --upgraded-dir "$RUN/copies" --bots-primary inputs/bots_case.sqlite \
    --nezha-sqlite "$PWD/data/nezha/nezha.sqlite" --nezha-truth "$PWD/data/nezha/nezha_truth.json" \
    --matched inputs/matched.json --sealed-result results/r5_sealed.json \
    --out "$RUN/out/r13_strong_accept.json" --tex paper/generated_r13_strong_accept.tex
  taskset -c 4,6,8,10,12,14,16,18 python -B experiments/r14_strong_accept_eval.py --etl-root "$REV" --cptc-source "$CPTC" \
    --upgraded-dir "$RUN/copies" --bots-primary inputs/bots_case.sqlite \
    --nezha-sqlite "$PWD/data/nezha/nezha.sqlite" --nezha-truth "$PWD/data/nezha/nezha_truth.json" \
    --matched inputs/matched.json --sealed-result results/r5_sealed.json \
    --out "$RUN/out/r14_strong_accept.json" --tex paper/generated_r14_strong_accept.tex
  taskset -c "$ONE" python -B experiments/r15_scan_crossover.py \
    --out "$RUN/out/r15_scan_crossover.json" --tex paper/generated_r15_crossover.tex
  taskset -c "$ONE" python -B experiments/r16_count_and_bound_audit.py \
    --work-dir work --results "$RUN/out" \
    --out "$RUN/out/r16_count_and_bound_audit.json" --tex paper/generated_r16_audit.tex
  taskset -c "$ONE" python -B experiments/r17_novelty_controls.py \
    --work-dir work --results "$RUN/out" \
    --out "$RUN/out/r17_novelty_controls.json" --tex paper/generated_r17_novelty.tex
  taskset -c "$ONE" python -B experiments/r18_complete_controls.py \
    --work-dir work --results "$RUN/out" \
    --out "$RUN/out/r18_complete_controls.json" --tex paper/generated_r18_controls.tex
  taskset -c "$ONE" python -B experiments/r19_parquet_portability.py \
    --work-dir work --results "$RUN/out" \
    --out "$RUN/out/r19_parquet_portability.json" --tex paper/generated_r19_parquet.tex
  taskset -c "$ONE" python -B experiments/r20_duckdb_operator_and_pbds.py \
    --work-dir work --results "$RUN/out" \
    --out "$RUN/out/r20_duckdb_operator_and_pbds.json" --tex paper/generated_r20_duckop.tex
  python -B experiments/r16_figures.py --paper-dir paper
  ```
