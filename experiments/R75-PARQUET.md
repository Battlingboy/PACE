# Parquet row-group experiment

This experiment implements an application-level C++ scan on the public Apache Parquet C++ reader. The scan decides whether to request each timestamp column chunk before constructing its column reader. It uses the original library and the original Parquet format. DuckDB runs a separate native SQL control. The experiment does not patch DuckDB or Arrow, use a Parquet page index, or measure disk transfers.

## Running it

Place `r75_parquet.py` and `r75_parquet.cpp` alongside `r19_parquet_portability.py` under `experiments/`. Use a Linux environment with Python 3.10, g++ 11, DuckDB 1.5.6, NumPy and PyArrow 17.0.0. The driver compiles against the include folder and both shared libraries bundled in the PyArrow wheel. Set `CXX` if the compiler is outside PATH. Use a normal Python interpreter with assertions enabled.

From the repository root, run the first command to exercise the real reader on a synthetic file. It checks an owner-preserving arrival, an equal-weight replacement, a mixed-key group, two-event endpoints, wildcard ports, ties and ranking. It does not require any source datasets.

    python experiments/r75_parquet.py --selfcheck --rounds 2 --warmups 1 --out pq-check.json
    taskset -c 4 python experiments/r75_parquet.py --work-dir work --results results --out pq.json
    python experiments/check_r75_parquet.py pq.json

The full run reads the existing prepared evidence and manifests. The required files, relative to the two input roots, are

- `work/upgraded/{caml,cptc,mta}.sqlite`
- `work/nezha/nezha.sqlite` and `work/nezha/nezha_truth.json`
- `results/r5_stores.json` and `results/r5_cptc.json`

The supplied engine modules reconstruct the event times and load the Nezha records into a temporary store. Real event data and logs remain local. Each file uses the same key ordering and target group size as the original portability check. All C++ and SQL variants use the same Snappy-compressed file. The default run includes 48 CAM-LDS, 512 CPTC sample A, 256 Nezha, and 48 MTA alerts. A short check can select one dataset with `--cohorts caml`. The optional `--event-window-divisor 2` halves only the event lookback, changing the query predicate. Keep any such results separate from the default workload.

## What the plans share

Each query processes a batch of all alerts in the cohort. All variants receive the same log buckets. The three C++ variants share the same open Parquet reader, footer, in-memory bucket index, key and time range pruning, grouping and result construction. Every batch performs bucket lookup, clips windows, builds schedules and aggregates answers. The three variants do not retain decoded event columns across batches.

- **full** reads the timestamp column of every candidate row group after key and time filtering.
- **active** certifies a homogeneous row-group visit if no bucket enters or leaves inside the open-left, closed-right span. It also handles known timestamps from one or two rows or equal extrema.
- **projection** combines simultaneous changes before comparing the count or owner. It ignores boundaries that preserve the chosen output, with the same direct evaluation for known timestamps.
- **duckdb** runs one prepared SQL statement per output per batch against the same file and source buckets on one thread. SQL and C++ differ in execution, indexing, and materialization. Isolate certification by comparing the three C++ variants.

For both the pair count and the top ten logs by first matches, the independent reference evaluates windows against source events. First matches minimize the pair (log base time, ID). Ties in the ranking break by increasing ID. Each timed and warm-up execution must produce the exact reference rows. The generated file must match all source events in (host, peer, port, event time, ID) order. The driver verifies unique IDs, exact extrema, row and value counts, zero nulls and physical types. The C++ reader uses the file footer directly, loading the key columns and timestamps for mixed-key groups.

## Timing and counters

By default two warm-ups precede twelve measured rounds for each query. The four plans rotate by one position each round. Timing excludes file construction, source validation, one-time reader initialization, SQL preparation, and answer checks. It assumes warm files. `wall_ms` includes the language boundary and returning result rows to Python. `cpp_ms` records time in the native query up to output construction. `scan_ms` covers candidate selection, schedule construction, column decoding and partial aggregation, after bucket lookup and before the final sort. The CI resamples entire paired rounds 10,000 times and reports the 2.5th and 97.5th percentiles of the ratio of medians. It represents run-to-run variation on these fixed inputs.

A visit combines one alert, a compatible host pair and a candidate row group. Multiple visits may share the same physical column chunk. Any unresolved visit forces the reader to request that chunk for the entire batch, at most once. Counters distinguish visits from distinct chunks. Compressed bytes sum the timestamp chunks' total compressed sizes in footer metadata. They include Parquet page headers and describe the selected encoded columns, independent of the operating system cache, read-ahead or device traffic. Mixed-key reads have their own key-byte counter. A high percentage of certified visits need not imply many skipped column chunks.

For equal alert and event lookbacks and slacks, every nonempty possible window contains the common tick at the alert time minus the lookback plus the slack. No exit can coincide with an arrival. Both the membership rule and count certification then have identical cuts, so the harness requires their counters to agree on these workloads.

## Independent boundary check

Run `python experiments/check_r75_windows.py` to enumerate small possible and certain windows. The script verifies the shared-tick condition, a pair of point logs that cancels when the alert span is greater than the event-window span, and the owner-change bound for possible matches with a shared tick. These finite checks cover unit-weight buckets and do not replace general proofs. They are separate from the benchmark and its alert counts.
