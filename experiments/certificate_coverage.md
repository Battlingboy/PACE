# Block coverage for the ID projection

Run from the extracted artifact root. Supply the checkpointed, directory-upgraded SQLite copies produced by the measured runs. Each file SHA-256 is checked against the upgraded file recorded in the corresponding input report. The experiment uses Python's standard library.

    python3 -B experiments/certificate_coverage.py --results results \
        --store cptc="$RUN/copies/cptc.sqlite" --store caml="$RUN/copies/caml.sqlite" \
        --out coverage.json

The other store names are `ait_fox`, `ait_rm`, `ait_fox_full`, `ait_rm_full` and `mta`. Pass one `--store` per file and choose a fresh output path. CPTC uses the original 512-alert live draw. The other cases each use every root specified in the original fixed workload. The program reads the per-source clock widths and pinned epoch for the measured P1 (ID-only, possible-edge) projection. It opens the database read-only in one snapshot and derives compatible packet windows from the first-hop logs.

Each count refers to an (alert, candidate block) visit. A given on-disk block can appear once for each alert. The `blocks` totals partition these visits into five classes.

| Class | Condition |
| --- | --- |
| `mixed_or_missing` | The directory lacks a usable slot count, or its mixed ports require refinement for a port-specific schedule. |
| `gap` | No compatible log is active anywhere within the block's timestamp extrema. |
| `owner_changes` | The canonical owner changes at least once inside the extrema, including transitions between a gap and an occupied run. |
| `single_window` | One compatible log window intersects the extrema and that log owns the whole block. |
| `overlapping_windows` | At least two compatible log windows intersect the extrema and one log is the canonical owner at every tick in the closed block interval. |

The last class counts the positive certificates that a test requiring exactly one compatible intersecting window would miss. It is relative to that specific baseline. It is possible that a competing window intersects the extrema only between observed packet times. The certificate intentionally depends on the extrema. The same classification accumulates slot counts separately; for a fallback block these count its slots before refinement. The report also identifies how many alerts had any overlap certificate.

For **each alert**, the driver checks the independently classified visit count, total direct certificates (gaps plus the two positive classes), and exact directory-offset bytes against the archived C11 counters. A changed schedule or database that fails a check aborts the command. The JSON includes per-alert classes, source-report fingerprints, database fingerprints, and the diagnostic's own fingerprint. Direct coverage counts do not estimate time saved by certification or the performance of a different index.
