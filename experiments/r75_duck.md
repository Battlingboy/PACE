# Compressed timestamps in a DuckDB table function

Run from the project root with the environment and data preparation used for the original table-function experiment. The driver uses a C11 compiler, DuckDB 1.5.6 with its Python shared library, and, for the second encoding, libzstd.so.1. It compiles its own shared object in a temporary directory. Use a quiet machine and one pinned CPU for measured runs.

    taskset -c 4 python3 experiments/r75_duck.py --cohorts nezha --rounds 3 --out results/r75_duck_smoke.json
    taskset -c 4 python3 experiments/r75_duck.py --rounds 21 --out results/r75_duck.json
    python3 experiments/verify_r75_duck.py results/r75_duck.json --csv results/r75_duck.csv

A separate sensitivity test shortens the event lookback to one quarter of the default. Keep it separate from the default workload.

    taskset -c 4 python3 experiments/r75_duck.py --w2-divisor 4 --queries cnt --rounds 21 --out results/r75_duck_asym.json
    python3 experiments/verify_r75_duck.py results/r75_duck_asym.json --csv results/r75_duck_asym.csv

The verifier reads the raw rounds, checks the source hashes and counter invariants, reconstructs the plan order, and repeats the paired bootstrap. To rerun against different roots, pass --work-dir and --results pointing to the prepared stores and manifests. The script writes each completed cohort to the selected output file. A complete run has complete=true. Timings can vary between runs. The script accepts --cohorts, --queries, and --codecs with space-separated lists.

## Data and measurement scope

Use results/r5_cptc.json and results/r5_stores.json, the prepared work/upgraded/{caml,cptc,ait_fox_full,ait_rm_full,mta}.sqlite stores, and work/nezha/{nezha.sqlite,nezha_truth.json}. The original directory layout requires one host pair and port per block. Rows without the required host and peer do not enter the event store. Dataset counts in the JSON refer to the loaded input. The experiment keeps the original alert samples, visible rows, event keys, block boundaries and source precisions. The new scripts leave the stores intact. Nezha is rematerialized in a temporary directory.

The existing timestamp column in the DuckDB experiment already consists of delta-LEB128 blocks, each starting with an int64 timestamp. The second encoding compresses the same int64 timestamps with one level-1 Zstandard frame per block. The driver verifies each frame by round trip. Larger compressed sizes are possible for short blocks. There is no page cache simulation. Both buffers are resident in process memory. The experiment does not establish residency in CPU cache. Candidate and decoded bytes count the encoded timestamp payloads of block visits. Repeated visits count repeatedly. The figures do not include directory or ID bytes, filesystem traffic, compressed log data, or physical I/O. k <= 2 or equal endpoints determine all times directly and contribute no candidate payload bytes. The Zstd read path uses a single-frame decompression call per unresolved block. Results therefore also reflect per-frame overhead.

Every plan within a codec uses the same in-memory directory, log buckets, event IDs, scan callbacks, and SQL. Only the decision to read the timestamp payload changes. Where relevant, the scan computes membership, multiplicity and owner change schedules for all plans, including the full-decode control. This controls the cost of schedule construction and measures the effect of the decision. It does not compare optimally specialized schedule builders. This is an extension through the DuckDB C table-function API. The experiment does not modify the built-in Parquet reader.

## Outputs

- cnt returns one pair count per alert, including zero. The membership plan tests the active set. PACE tests multiplicity.
- top ranks up to ten logs per alert by first-match count in descending order with log ID breaking ties. The reference selects the minimum (log time, ID). The membership plan tests the active set. PACE tests the owner. DuckDB aggregates weighted owner counts and computes the rank.
- int returns one row per matched event with alert, owner and event ID, individual feasible endpoints, and the two endpoints of the shared witness interval in the greedy branch. Branches of an owner have distinct right endpoints. Sorting and forming the minimum groups across keys are included inside the scan. Each plan reads the same IDs from the same array. Both tests verify equality of the owner's witness intervals at the block endpoints. The control requires fixed membership and PACE requires a fixed owner. A membership test alone is insufficient for this query.
- off evaluates both survival conditions at a fixed radius of 500,000 microseconds. The comparator is a precomputed bit per alert and block indicating whether an event can match for some offset within the radius. It is an idealized one-bit control. Changes in membership under zero offset do not implement the audit. No maximum radius search is timed.

All queries also include a decode control. It skips disjoint ranges and directly resolves known timestamps, then reads all other candidates. For the default symmetric windows, all the nonempty windows for an alert have a common tick. An arrival and a departure cannot coincide on the discrete time axis in that case. Membership and multiplicity have identical change sets, so the count controls must agree in block visits and bytes.

## Validation and estimates

Before timing, the driver decodes the stores and independently computes the rows in Python. The C code compares all seven interval columns with this reference after materialization. The driver compares all other rows in Python. Every warm-up and every timed execution must agree. The driver also checks that counters other than bytes agree between codecs. Output hashes cover ordered rows as native int64 values on the measurement host.

DuckDB runs with one thread and a 2 GB memory limit. The wall timer covers duckdb_query, including SQL setup within that call, execution and result materialization. The scan timer sums C table-function callbacks, including output generation. Both exclude loading, encoding, the hit-bit oracle, validation, and copying the final result to Python. Each query and cohort has three warm-up rounds followed by the selected number of measured rounds per codec. Each group of three rounds rotates a seeded shuffle to balance plan positions. For a given baseline the speedup is its median wall time divided by PACE's median, and likewise for the scan. We report differences of medians in milliseconds and percentile intervals from 10,000 resamples of paired batch rounds. Intervals measure repeat timing variation on this workload and host. They do not measure variation across alerts or datasets. Multiple comparisons are descriptive.
