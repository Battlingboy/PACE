# PACE experiments for R75

Start here for the new experiments. Run commands from the unpacked project root. The package includes source, input manifests, raw timing records and checkers. It omits private payloads and prebuilt shared objects. Older scripts and records support cross-checks. Their paper layout and table numbers may differ.

## Verify without the traces

Use Python 3.10 or newer on Windows or Linux, with assertions enabled. Keep the original source line endings because the drivers record SHA-256 digests. No packages, compiler or network access are required for this check.

    python -B verify75.py

The verifier runs both finite window checks, checks recorded source hashes, compares the stored manifests, checks selected event and block counts against earlier records and recomputes paired statistics from raw rounds. It also checks the recorded outcomes of both Parquet fixtures. It cannot re-evaluate query answers or verify the private inputs from timing records alone. For a detailed table, run an individual checker, for example

    python -B experiments/verify_r75_duck.py results/r75_duck.json
    python -B experiments/check_r75_pages.py results/r75_pages.json results/pagecheck.json

## Replay on private inputs

The reference host used Linux x86-64, CPython 3.10.12, GCC and G++ 11, SQLite 3.37.2 with dbstat, zlib development files, OpenSSL 3, libzstd.so.1 (1.4.8) and taskset. The PyArrow wheel supplies the Arrow and Parquet headers and C++ libraries. Use a fresh virtual environment and an executable, private temporary filesystem with space for copies and generated files. Set TMPDIR if needed. Set CC and CXX if the default compiler names are unavailable.

    python -m pip install duckdb==1.5.6 numpy==1.26.4 pyarrow==17.0.0
    python -B run75.py --work-dir /private/work --out-dir /private/run01 --cpu 4

Supply a new output path and an available logical CPU. Use an offline checkpoint with no active writers. The launcher copies the following files to a private temporary directory and checks their SHA-256 digests against data.sha256 before benchmarking. The two shorter AIT cohorts listed there are unused.

    work/upgraded/{caml,cptc,mta,ait_fox_full,ait_rm_full}.sqlite
    work/nezha/{nezha.sqlite,nezha_truth.json}

The launcher compiles temporary libraries, runs all five experiments and two synthetic fixtures, then calls the offline verifier on the new directory. Each reader uses the same compiled library for its fixture and measured run. Existing result directories are rejected. To repeat only the last check, run

    python -B verify75.py --results /private/run01

### Starting from normalized data

Use the dataset importers in etl/ on authorized, private copies of the traces. REV must contain the six normalized databases at the relative paths in experiments/matched_plans.py. CPTC points to the separate CPTC database. Place the Nezha CSV inputs in a private directory. The following commands assume a fresh destination tree.

    REV=/private/revision
    CPTC=/private/cptc2018.sqlite
    python -B experiments/check_input_rows.py --revision "$REV" --cptc-source "$CPTC" --check inputs/source_rows.json
    python -B experiments/r5_build_inputs.py --revision "$REV" --cptc-source "$CPTC" --stores /private/compact
    python -B etl/nezha/build.py --raw-dir /private/nezha_raw --out-sqlite /private/work/nezha/nezha.sqlite --out-truth /private/work/nezha/nezha_truth.json --expected etl/nezha/expected_rows.json
    python -B run75.py --work-dir /private/work --stores /private/compact --out-dir /private/run02 --cpu 4

The build script creates compact stores and comparison layouts. With --stores the launcher checks the compact digests in results/r5_stores.json and results/r5_cptc.json, then calls ensure_copy from experiments/r5_measure.py to build the upgraded directories in private copies. SQLite file hashes can depend on library versions even when the rows agree. The launcher stops at a mismatch to preserve the recorded physical layout.

## Interpreting the records

| Record in results/ | Workload | Controlled comparison |
|---|---|---|
| r75_disk.json | 415 matched alerts, 31 rounds | Compare active_nav and owner_nav with identical ID access. The two inline variants isolate the additional layout change. Include fallback reads in total work. |
| r75_duck.json | 925 alerts, 21 rounds | The same table function evaluates pair counts, top ten first matches, witness intervals and both offset rules at a fixed 500,000 microseconds. |
| r75_asym.json | Same alerts, 21 rounds | Count only, with one quarter of the original event lookback. |
| r75_parquet.json | 864 alerts, 21 rounds | The C++ reader selects timestamp chunks in Snappy row groups. |
| r75_pages.json | 864 alerts, 21 rounds | The C++ reader selects indexed Zstandard timestamp pages with a target of 128 rows per page. |

The measured runs use three warm-up rounds. The two synthetic controls use one warm-up and two measured rounds. Timings vary with the host. The 95% intervals resample 10,000 sets of paired rounds for the same batch. They describe timing variation on this input. They do not estimate variation across workloads.

In the DuckDB experiment, plans share schedule construction and ID access. The offset comparator uses a precomputed hit bit for each alert and block. The timer excludes bit construction. Compressed bytes count visits to resident timestamp buffers. The Parquet readers fetch each unresolved unit once per batch. Their byte counts describe logical requests. Each file also has a native DuckDB SQL control. Compare the three C++ arms within a file to isolate the change in the test. The two files differ in both encoding and granularity.

## Comparing both runs

The paper reports the first run. The second run starts in a clean source tree on the same host and CPU, with independent timings and identical inputs. R75-disk.csv and R75-parquet.csv give both sets of medians. R75-recheck.csv shows 196 comparisons, including contrasts against full decoding. Blank fields for native SQL mean that reader counters were unavailable. The two runs are separate trials on the same inputs, so their confidence intervals do not measure variation between datasets.

    mkdir replay
    tar -xzf r75_replay.tgz -C replay
    python -B verify75.py --results replay
    python -B compare75.py replay checks

The last command compares output digests and decode counters across runs and regenerates the three CSV files under checks/. The DuckDB CSVs in results/ also report scan times. The terms membership, owner and projection correspond to Active, the PACE first-match test and the selected PACE test, respectively. In the disk CSV, nav and inline bytes describe the first pass. Add the fallback counters for total timestamp work. In the Parquet CSV, parquet denotes Snappy row groups and pages denotes indexed Zstd pages.
