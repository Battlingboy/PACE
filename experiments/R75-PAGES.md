# Timestamp page selection in a native C++ Parquet scan

## Build and run

Place `r75_pages.cpp`, `r75_pages.py` and `check_r75_pages.py` together under `experiments/`. These are separate files from the row-group control. The page experiments need the same prepared input stores, manifest files, engine modules and Linux environment documented in R75-PARQUET.md. Run the following commands from the project root. Choose an available CPU core if core 4 is unavailable. Use a new result directory for each experiment.

    mkdir -p out-pages
    python experiments/r75_pages.py --selfcheck --warmups 1 --rounds 2 --keep-lib out-pages/r75_pages.so --out out-pages/check.json
    taskset -c 4 python experiments/r75_pages.py --lib out-pages/r75_pages.so --work-dir work --results results --rounds 21 --warmups 3 --page-rows 128 --out out-pages/pages128.json
    python experiments/check_r75_pages.py out-pages/check.json out-pages/pages128.json

Omitting `--lib` compiles the C++ scan in a temporary directory. The driver uses `$CXX` or g++, C++17 for the PyArrow 17 wheel, optimization level 3, and the Arrow and Parquet libraries shipped with that wheel. It detects the string ABI of the PyArrow 17 Linux wheel. A second experiment can specify `--page-rows 256` with a distinct output filename. The SQL control uses the installed DuckDB on one thread. Both engines query the same file in each execution. Only the three C++ variants isolate the choice of page test.

## File layout

The file uses a flat, non-null schema sorted by host, peer, port, event time and ID. PyArrow writes 2,048-row groups, Zstandard compression, a ColumnIndex and an OffsetIndex, with PLAIN INT64 event times and no timestamp dictionary. The nominal timestamp data page size is eight bytes per target row. The page's actual row range comes from the next first-row offset or the row-group end. Keys can use dictionaries. Index granularity and compression differ from the Snappy row-group experiment. Compare arms within a file and avoid attributing differences between the two files to page size alone.

Before timing, DuckDB returns the entire file in physical order. The driver compares it against the sorted source tuples, verifies ID uniqueness and exact footer extrema, and checks both page indexes for every timestamp column. The C++ scan reads the timestamp ColumnIndex, checks that each compressed range is contiguous, validates the total length against the chunk, and verifies each page's extrema against a separate full decode. It retains only footer and page metadata, with no predecoded column cache.

## Timed evaluation

The three C++ arms share one open Parquet file and cached indexes. Each processes one cohort-wide batch of all alerts for one query. All plans prune with the same key and time envelope. Mixed-key row groups pay for reading key columns within the timed scan. Sorted key columns allow a test of page homogeneity by comparing the keys at both ends of the timestamp page. A mixed-key page remains unresolved and is decoded when it has any candidate visit.

1. Full reads every candidate timestamp page.
2. Active tests whether a matching bucket enters or leaves inside the span of a single-key page.
3. Projection tests whether the count or first owner changes there. Active and Projection both handle the known timestamps of pages with at most two rows or equal time extrema.

The independent native SQL control uses one prepared statement per batch over the same Parquet file and log buckets. All plans must exactly reproduce the independent per-alert reference counts and top-ten results on every trial.

The query groups unresolved visits by page. If any visit needs a timestamp, the reader requests that page once for the batch. Adjacent requested pages are coalesced into a contiguous byte range. For each range the code reads only those bytes through Arrow ReadAt, passes this bounded buffer to parquet-cpp's PageReader and decodes the expected rows. A page-header callback verifies the number of values on every delivered page. The driver checks the requested byte sum against actual ReadAt lengths and the reader's page count against the range plan.

The `pages_read` and `decoder_pages` fields count distinct timestamp pages requested and received per batch. `compressed_read` measures bytes delivered by ReadAt for those pages, including page headers. `compressed_saved` compares the same reader's Full arm. Excluded are file metadata, cached page indexes, operating-system read-ahead and device-level I/O. Key column chunk bytes are reported separately. Do not equate a reduction in logical visits with the same reduction in timestamp bytes.

The paired confidence intervals resample complete rounds of fixed input batches, using 10,000 paired bootstrap replicates of the ratio of median times. They measure timing variation on one host and workload. The controlled self-check uses unequal lookbacks and deliberately constructed owner-preserving arrivals and count-preserving replacements. Its timings have no role in the trace comparisons.
