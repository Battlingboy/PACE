# Grouped first matches on a shared SQLite layout

The experiment asks how many timestamp reads an output-specific test saves over a membership test and how the event ID path affects latency. It reports separate controls for the two questions. It reuses the C11 executor and one read-only SQLite directory connection for all five plans in a cohort.

## Reproduction

Place r75_disk.py, r75_disk_scan.inc and r75_disk_check.py in experiments/. Run the following commands from the project root on a quiet Linux host. Choose an available core if core 4 is reserved or unavailable. Each run needs a fresh output path.

    taskset -c 4 python3 -B experiments/r75_disk.py --smoke --out results/r75_disk_smoke.json
    python3 -B experiments/r75_disk_check.py results/r75_disk_smoke.json
    taskset -c 4 python3 -B experiments/r75_disk.py --out results/r75_disk.json
    python3 -B experiments/r75_disk_check.py results/r75_disk.json

The driver uses Python 3.10, GCC with -O3 -std=c11, the existing ctypes binding, SQLite, zlib and libdl. It requires the engine/ tree, inputs/matched.json and results/r5_sealed.json. Use --work-dir to point to a prepared directory with upgraded/cptc.sqlite, upgraded/mta.sqlite, upgraded/caml.sqlite and nezha/{nezha.sqlite,nezha_truth.json}. Use --results to redirect the input manifest directory. The Nezha file is built in temporary storage from events ordered by timestamp and ID, with a single epoch, four slots per subchunk and a covering block directory. Existing files are opened read-only. The driver uses an ephemeral copy of _witness_accel.c and fails if its patch locations have changed. It never modifies the original kernel or its installed shared library.

For a short test select --smoke. For a subset use --cohorts followed by any of cptc mta nezha caml. The full workload reuses the matched alerts for the index comparison. CPTC uses sample B, with 84 matched alerts out of 512 from r5_sealed.json. MTA uses 27 of 48, Nezha 256 of 256, and CAM-LDS 48 of 48. The six-workload DuckDB experiment uses a different CPTC sample and includes unmatched alerts. Do not mix denominators.

The measured CPTC, MTA and CAM-LDS stores have sixteen epochs apiece. They were prepared by ordering the source rows by (time, ID), appending batches of ceiling(row count / 16), compacting and installing directory summaries on a private copy. The archived file hashes are in results/r5_cptc.json (store_build.upgraded_sha256), results/r5_sealed.json (native_seal.source_main_sha256) and results/r5_stores.json (cases.<name>.build.upgraded_sha256). Pass --archive after the JSON path to check these against the recorded run and verify the disjoint CPTC samples. SQLite file bytes can change when rebuilt with different tool versions. Use the ordinary check for a fresh rebuild. It still checks event and owner counts against the receipts.

## Plan isolation

All plans probe the same blocks_directory and use identical logs, window boundaries, event keys, rules, connection cache size (64 MiB), group accumulator and event ID encoder. Each plan constructs a minimum-owner heap over bucket window boundaries. The membership test retains all distinct boundary ticks. The owner test retains only ticks where the minimum owner changes. Thus a sweep that coalesces consecutive equal owners implements exactly the owner test. These are implementations in our executor. They are not timings of code released by the authors of prior interval joins.

* zone_nav uses the block extent to reject windows that cannot overlap. On overlapping blocks it evaluates all rows and fetches IDs from blocks.nav.
* active_nav avoids reading an interior timestamp stream when the matching bucket set remains constant throughout the span.
* owner_nav applies the corresponding test to the first matching log. Both nav plans use the same slot descriptors as zone_nav.
* active_inline and owner_inline use the corresponding two tests with directory IDs for uniform blocks. The directory sorts IDs independently of time, so blocks requiring per-slot decisions still use blocks.nav. A zero-width list represents consecutive IDs with a base and a count.

All five plans recover timestamps directly when the block contains at most two rows or its timestamps are equal. They use the same test for rejecting disjoint windows after checking the event key. Compiled schedules are located by binary search. Counter exact_blocks measures primary-pass decodes and exact_bytes measures the encoded timestamp bytes read from SQLite's exact table. nav_bytes counts the slot descriptor bytes and directory_id_bytes counts used variable-width ID offsets. The latter excludes the directory base word, fixed metadata and prefetched but unused offsets. These figures describe logical column accesses. File residency, the SQLite page cache and the OS page cache can all affect time. The inline path may change the order in which IDs arrive at the common run encoder. Its timing difference therefore includes any change in run compression.

## Output and validation

The output consists of lossless runs of (event ID, owner ID) and owner groups across keys. For a certified block with a fixed owner, the latest event gives the maximum lower endpoint and the earliest event gives the minimum upper endpoint. The accumulator intersects these bounds across all blocks of the owner. Every arm uses the same list encoder. Each arm incurs the same conservative fallback policy. If an intersection is empty the driver evaluates all individual intervals for that alert through a separately prepared read-only full-decoding connection, then partitions the affected owners greedily in Python. Both operations are timed. This control measures a full-alert fallback, not a selective cluster reread. Runs require immutable input during measurement.

Before timing, the driver evaluates an unmodified full-decoding path on each alert, recovers intervals for all matched events, and checks each plan's complete sorted event IDs, owners, partitions and endpoints against this reference. It saves a hash of the canonical output. The validation step expands the returned runs for comparison. Timing excludes this expansion and the independent reference checks. Timings include the query call, probing, grouping, run construction and any required fallback. The fallback_blocks, fallback_exact_bytes and fallback_nav_bytes counters are additional reads. Add them to the primary counters when reporting total decoding work. The checker also verifies greedy partitions against explicit earliest-endpoint grouping on a finite grid and checks archived counts on three datasets.

## Timing and inference

The default is three warm-up rounds and 31 measured rounds. Each round shuffles the order of five plans with a fixed seed. Each plan processes the same ordered alert batch serially. The JSON file contains order and nanoseconds for every batch, including warm-ups with negative indices. Summary latency is the median measured batch time. Ratios are the median time of the numerator plan divided by the median time of the denominator plan. The paired percentile bootstrap resamples rounds, drawing the same indices for all plans 10,000 times and recomputing the ratio and the difference of medians. The 95% intervals describe timing variation for this fixed batch. They do not estimate variability across new datasets or independent alert samples.

## Relation to earlier controls

The comparison in r12_strong_accept_eval.py, suite A, builds different stores with and without a directory. The Nezha control in r18_complete_controls.py uses analogous stores. The original run_sweep already coalesces owner changes and uses a grouping-pivot test. Its query reads blocks.nav through the non-covering lookup route. The original directory mode additionally consults homogeneous port metadata, uses covering probes, and can emit an entire consecutive ID run directly. Original timings therefore compare several changes at once. In the controlled experiment the first three arms share the identical nav path and covering probe. The two inline arms isolate the ID path under the same certificate. The prior in-memory index controls report the owner intersection or a conflict marker. They do not time greedy reconstruction of a conflicted group.
