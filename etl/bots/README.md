# Rebuild the BOTS scoring inputs

The two R5 parent experiments use three complete public Splunk BOTS v1 exports. The builder fetches each compressed archive, verifies the SHA-256 recorded for the measured corpus, and projects the fields used by both experiments. It requires Python 3.10 or later and the standard library. [BOTS v1](https://github.com/splunk/botsv1)

Run this command from the artifact root. It reads about 625 MB of compressed input and writes two SQLite files under `inputs/`.

```sh
python3 etl/bots/build.py --fetch --archives data/bots-v1 --output-dir inputs --expected etl/bots/expected_rows.json
```

For an offline build, place the three complete files below in `data/bots-v1` and omit `--fetch`. The shorter target-hour `.jsonl.gz` extracts contain only selected alerts from Suricata. Reconstructing the native transaction labels also requires its HTTP events.

| Local name | Bytes | SHA-256 |
|---|---:|---|
| `iis.gz` | 636848 | `b009878a79061cc3bd1f0c1a732659bfbd67ebd78a7df6985658576ee39f4b71` |
| `stream-http.gz` | 42902718 | `f6bfd137d7d1239db2315e4a7363b7817bc208f64141faa596f9eb0a55b3a7db` |
| `suricata.gz` | 581318741 | `8bd95ad6947e3d92e0ca4fdf3939e3fd0c210d884df49463f1cbef116f8d90e2` |

**Cohorts and locators.** The primary file covers `192.168.250.70` from 2016-08-10 21:30 UTC inclusive to 22:30 exclusive. The later file covers UTC date 2016-08-24. The later extractor first discovers the server IPs present in valid, 15-field IIS records throughout the publisher export. It then keeps Stream and eligible Suricata events touching those IPs. The alert query applies the same server and port-80 restriction as in the primary study. Both files preserve the per-export `offset` as the source locator.

**Transformation.** The primary projection follows the original case-index extractor and the later projection follows the frozen external-date extractor. IIS uses W3C host, client, service port, verbatim stem plus query, status, and printed UTC second. Stream uses native start and end clocks, directed endpoints, method, URI, response status, and `http_content_length`. EVE alerts and HTTP events supply native clocks, endpoints, transport, flow and transaction IDs, HTTP fields, and signature ID. The primary EVE transaction fallback and the later envelope filter are preserved. Flow/transaction identity enters scoring only after prediction.

**Verification.** The historical databases also contain data unused by R5, including other dates, event types, audit fields or tables. SQLite file hashes also depend on schema, indexes, and page layout. The logical fingerprint checks every input column consumed by either parent experiment, including locators, over all primary rows of the three selected roles and over the full later query date. Each role is sorted by locator, encoded as UTF-8 JSON arrays with compact separators and a newline per row, and hashed with SHA-256. The manifest names every selected column, its order, and the expected row count and digest. The three held-out projection tables retain the date column used by the queries.

To check another copy of the materialized inputs directly, run

```sh
python3 etl/bots/build.py --primary inputs/bots_case.sqlite --heldout inputs/bots_heldout.sqlite --expected etl/bots/expected_rows.json
```

Both files can be passed directly to the R5 experiments.

```sh
python3 experiments/r5_parents.py --db inputs/bots_case.sqlite --heldout inputs/bots_heldout.sqlite --output results/parents.json
python3 experiments/r5_payload_ranking.py --db inputs/bots_case.sqlite --heldout inputs/bots_heldout.sqlite --output results/payload.json
```
