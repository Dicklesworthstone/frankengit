# FrankenGit Storage Amplification Baseline

- **Bead:** `frankengit-epic-zy8q.49`
- **Baseline date:** `2026-12-10`
- **Measured `fg` commit SHA:** `c9fec6f14d89d547bafeab0968fe46828768739f`
- **Measured `fg` binary:** `--profile release-perf`, `sha256:2afc1bbafe68ec24edeea9b4c24a62361917c10a84b5c3380f1e5ae3a9d3f1aa`
- **Historical Git version** was `git version 2.54.0`. The original `oracle_pin_matched=true` checked the version string against [the pins](../scripts/e2e/oracle/pins.tsv). That field alone cannot establish which binary ran.
- **Deterministic repack profile:** `git -c pack.threads=1 -c pack.packSizeLimit=0 repack -a -d -f --window=10 --depth=50`
- **Host:** `Linux 7.0.0-44-generic x86_64 (cpus=64)` (4 KiB filesystem allocation blocks)
- **Ladder manifest:** [`scripts/bench/amplification_ladder.tsv`](../scripts/bench/amplification_ladder.tsv)
- **Measurement harness:** [`scripts/bench/amplification_ladder.py`](../scripts/bench/amplification_ladder.py)
- **Raw NDJSON evidence:** [`docs/evidence/amplification-ladder-2026-12-10.ndjson`](evidence/amplification-ladder-2026-12-10.ndjson) (`frankengit.amplification.v1`)
- **Smoke / full e2e suite:** [`scripts/e2e/suites/storage/amplification_ladder_smoke.sh`](../scripts/e2e/suites/storage/amplification_ladder_smoke.sh)

## 1. Definitions and Accounting

Each pinned repository in [`scripts/bench/amplification_ladder.tsv`](../scripts/bench/amplification_ladder.tsv) is materialized as the exact reachable closure of its single pinned 40-hex commit on `refs/heads/main` and repacked deterministically with the pinned oracle Git (`git 2.54.0`). True uncompressed object payload sizes and size quantiles come from `git cat-file --batch-check='%(objectname) %(objecttype) %(objectsize)' --batch-all-objects`; source delta-chain depths come from `git verify-pack -v` (cross-checked on exact object count).

A fresh storage root is initialized (`fg init`), imported with the largest bounded import profile (`fg import --max-expanded-mib 16384`), measured, indexed (`fg index ... build genesis`), and measured again. Every file and top-level directory under the storage root must map into one of six closed components:

| Component | Paths accounted |
| --- | --- |
| `objects` | `objects/**`, `segments/**`, `compacted/**`, `object-publication-v1.lock`, `manifests/**`, `retention/**` |
| `authority_db` | `authority/**` and the [closed authority image filenames](../crates/fgit-authority-fsqlite/src/companions.rs), including the WAL recovery data and lock |
| `derived_index` | `derived-index-store/**` (lexical search index), `derived-index-generations/**` (graph index) |
| `received_pack_cache` | `received-pack-cache/**` |
| `staging` | `staging/**`, `quarantine/**`, `staging-owner-v1.lock` |
| `maintenance` | `maintenance/**`, `repair/**`, `raptorq/**`, `.restore-intent`, `.restore-lock` |

Native restore retains the [intent and lock](RESUMABLE_SOURCE_RECOVERY.md#what-can-resume) for retries. PERF-009 records `storage_at_close` before opening the restored store for inspection and `storage_after_readback` after native fsck, clone, fetch and server shutdown. Both snapshots count the retained files and report cache bytes separately. Filesystem allocation can change between observations even for unchanged logical contents.

The `clone` and `fetch` records separate HTTP response bytes by operation and reconcile the combined request count with the server drain receipt. These diagnostics are outside recovery time and leave the PERF-010 import baseline unchanged.

Any unrecognized file, symlink, or top-level directory aborts the measurement fail-closed (exit code 2), so new on-disk state cannot silently evade accounting.

Ratios are defined over deterministic `packed_bytes` (`pack-*.pack` apparent byte length):

- **`A_obj`** = `objects.apparent_bytes / packed_bytes`
- **`A_obj (alloc)`** = `objects.allocated_bytes / packed_bytes` (`st_blocks * 512`)
- **`A_total (no idx)`** = `(sum(all components apparent_bytes) - derived_index.apparent_bytes) / packed_bytes`
- **`A_total (with idx)`** = `sum(all components apparent_bytes) / packed_bytes` for a complete index
- **`A_total (with idx, alloc)`** = `sum(all components allocated_bytes) / packed_bytes`

### Checking a measurement against its source

For each fresh or reused store the ladder checks that `fg refs` returns exactly `refs/heads/main` at the manifest tip. It runs `fg fsck --expected-head` against that snapshot and requires a complete native graph check, one checked ref, and the same object count and payload bytes as the reachable Git closure. A successful index activation must identify the same snapshot. Each repository row records the tip, snapshot token, selected closure root and verified totals in `source_audit`. Independent imports can have different authority heads. A/A compares their selected closure roots.

Use a quiescent, trusted local benchmark store. The ladder runs both native readers in network-disabled Bubblewrap sandboxes with disposable writable overlays (`--tmp-overlay`). The source directory supplies the measured bytes. Database recovery and reader locks stay in the overlays. The ladder rejects duplicate file inodes within a store and checks the file and directory identities, sizes and change times again after the audit. This detects concurrent changes without locking out writers. Native verification covers selected objects. Physical accounting includes all classified files, even unselected ones.

The audit adds time to each measurement. The native limits are one million objects, 1 TiB of payload and 134,217,728 edges; the ladder gives `fsck` at most 3,600 seconds. If verification or the overlay is unavailable, the run stops before emitting that row. Standalone `measure-root` remains a filesystem inspection and makes no source identity claim.

### Reading index results

Each new import records the apparent bytes before indexing. A whole-tree build must return an activation for the pinned source commit. When it reports omissions, the ladder records `index_outcome=partial` and the omitted file and source byte counts in `index_coverage`. The component bytes still describe the files on disk. Both full-index ratios stay null for skipped, refused or partial builds, including a group with any such member. A group with different member outcomes reports `mixed`.

An existing root supplied for read-only measurement has no build receipt. Its index status is `unobserved` and the component counts remain available. The small-repository aggregate includes verified reused stores. If any member was reused, both the pre-index total and the full-index ratios stay null.

Use a fresh `--work-dir` to retain the test stores for inspection. If publication is uncertain, the ladder stops and preserves the candidate token from the native error. Use [index recovery](NATIVE_SOURCE_INDEX.md) with that exact token on the retained store. Without a work directory the per-repository stores are temporary.

`--import-timeout-secs` passes a separate native time budget to import, estimation and index construction. A cancellation, uncertain publication, shutdown failure or invalid receipt stops the measurement. Only an explicit lexical limit can count as an index capacity refusal. These rules apply to new measurements. The historical rows below retain their original labels.

### Reading current forecasts

When the native importer refuses an expanded-byte or single-object size limit before sealing, the ladder runs `fg estimate --json` on that same Git source. It checks the estimate against the packed byte length, commit count, object count and expanded payload, then reconciles the component and framing totals. The estimator accounts for segmented batches and loose objects. The loose-object identity in the historical baseline below applies only to its original layout.

In a `predicted` row, `components.objects.apparent_bytes` and `a_obj` use the forecast. The `prediction` field carries the model version, component estimates and totals. Physical allocation, file counts and observed non-object costs are unknown and remain null. A/A comparison excludes these rows from non-object drift. Operational errors, uncertain publication and invalid estimates stop the run.

PERF-010 captures the estimate before each import. Its `predicted_minus_imported_bytes` compares the forecast without lexical indexing to the complete closed import. A positive value means the estimate was high. The measured ratio still uses the entire packed Git object directory, while the ladder denominator above is the pack file alone.

The `scripts/e2e/suites/storage/estimate_footprint.sh` suite uses the same verified offline source and checks the estimate against it before comparing native import and index sizes. Set `ESTIMATE_MIRROR_ROOT` to a prepared cache or `ESTIMATE_LOCAL_MIRRORS` to a directory of local mirrors for missing entries. Missing sources fail without a network fetch. The suite records each pack digest, audit and index coverage. Its post-build error includes the bytes of an actual partial build when files were omitted. Only complete builds can establish a full-index footprint.

Omit `ESTIMATE_REPOS` to run all 12 repositories. For a focused check, include both an admitted repository and the above-limit input, for example `ESTIMATE_REPOS=thiserror,asupersync`. The same error bounds and refusal checks apply to the selection.

The suite supplies its 1,800-second per-command deadline to native estimation, import and indexing. The index command takes the global flag before `index`. Without it the database budget can cancel a large build after 15 seconds. A cancellation stops the run, even if the process exits within the outer deadline.

## 2. Baseline Results (`c9fec6f14`)

All 12 manifest rows plus the combined `many_small_repositories_set` aggregate row are recorded in [`docs/evidence/amplification-ladder-2026-12-10.ndjson`](evidence/amplification-ladder-2026-12-10.ndjson):

| Repo | ADR-0004 Class | Mode | Index | Objects | Packed (MiB) | Expanded (MiB) | `A_obj` | `A_obj` (alloc) | `A_total` (no idx) | `A_total` (with idx) | `A_total` (with idx, alloc) |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `frankengit` | `agent_driven_small_write` | `measured` | `pass` | 45,661 | 26.96 | 5,102.13 | 189.58x | 194.09x | 190.71x | 191.55x | 196.06x |
| `asupersync` | `agent_driven_small_write` | `predicted` | `skipped` | 207,443 | 275.50 | 186,676.96 | 677.72x | n/a | n/a | n/a | n/a |
| `beads_rust` | `agent_driven_small_write` | `measured` | `refused` | 34,934 | 97.98 | 4,229.65 | 43.23x | 44.20x | 43.25x | n/a | n/a |
| `jq` | `large_deep_history` | `measured` | `pass` | 12,076 | 4.39 | 135.04 | 31.24x | 38.60x | 32.51x | 33.02x | 40.39x |
| `ripgrep` | `large_deep_history` | `measured` | `pass` | 14,262 | 3.43 | 122.79 | 36.58x | 48.39x | 37.97x | 38.36x | 50.17x |
| `serde` | `large_deep_history` | `measured` | `pass` | 31,050 | 5.86 | 204.75 | 35.90x | 51.69x | 37.33x | 37.45x | 53.24x |
| `image` | `binary_heavy` | `measured` | `pass` | 24,911 | 20.43 | 179.18 | 8.99x | 12.50x | 10.09x | 10.34x | 13.86x |
| `rust-artwork` | `binary_heavy` | `measured` | `refused` | 204 | 26.68 | 30.00 | 1.13x | 1.15x | 2.14x | n/a | n/a |
| `thiserror` | `many_small_repositories` | `measured` | `pass` | 4,109 | 0.95 | 6.56 | 7.66x | 20.35x | 9.29x | 9.48x | 22.20x |
| `anyhow` | `many_small_repositories` | `measured` | `pass` | 3,799 | 0.99 | 12.85 | 13.63x | 24.55x | 15.23x | 15.39x | 26.35x |
| `memchr` | `many_small_repositories` | `measured` | `pass` | 1,825 | 12.18 | 63.78 | 5.26x | 5.71x | 6.30x | 6.54x | 6.98x |
| `serde_json` | `many_small_repositories` | `measured` | `pass` | 9,117 | 2.20 | 66.20 | 30.77x | 42.66x | 32.22x | 32.42x | 44.31x |
| `many_small_repositories_set` | `many_small_repositories` | `measured_aggregate` | `pass` | 18,850 | 16.33 | 149.39 | 9.36x | 12.69x | 10.52x | 10.74x | 14.09x |

### Headline Summary Statistics

- **All 12 repositories (`A_obj`):** median **31.01x** (range **1.13x** on `rust-artwork` to **677.72x** predicted on `asupersync`).
- **Agent-written repositories (`agent_driven_small_write`, 3 repos):** median **`A_obj` = 189.58x** (`43.23x`, `189.58x`, `677.72x` predicted).
- **Conventional repositories (9 repos across `large_deep_history`, `binary_heavy`, `many_small_repositories`):** median **`A_obj` = 13.63x** (range `1.13x`–`36.58x`).
- **Exact loose-FGOB framing identity:** Across all 11 live-imported repositories (**181,948** real SHA-1 Git objects), `objects.apparent_bytes == expanded_bytes + (objects * 187)` holds with **0 bytes error** on every repository.

## 3. Component Breakdown (Apparent Bytes)

| Repo | `objects` | `authority_db` | `derived_index` | `received_pack_cache` | `staging` | `maintenance` | Non-object / Packed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `frankengit` | 5,358,505,281 | 2,349,569 | 23,864,840 | 29,590,061 | 0 | 0 | 1.97x |
| `beads_rust` | 4,441,636,965 | 1,856,201 | 299,466 | 0 | 0 | 0 | 0.02x |
| `jq` | 143,862,520 | 887,073 | 2,371,004 | 4,955,351 | 0 | 0 | 1.78x |
| `ripgrep` | 131,417,023 | 969,281 | 1,393,365 | 4,005,883 | 0 | 0 | 1.77x |
| `serde` | 220,501,598 | 1,696,385 | 743,184 | 7,041,836 | 0 | 0 | 1.54x |
| `image` | 192,546,804 | 1,429,377 | 5,454,423 | 22,149,038 | 0 | 0 | 1.36x |
| `rust-artwork` | 31,495,949 | 332,097 | 2,890 | 27,980,826 | 0 | 0 | 1.01x |
| `thiserror` | 7,649,999 | 509,185 | 191,150 | 1,117,840 | 0 | 0 | 1.82x |
| `anyhow` | 14,185,575 | 509,185 | 174,096 | 1,151,078 | 0 | 0 | 1.76x |
| `memchr` | 67,215,852 | 431,097 | 3,047,864 | 12,823,629 | 0 | 0 | 1.28x |
| `serde_json` | 71,120,701 | 755,617 | 475,365 | 2,575,536 | 0 | 0 | 1.65x |
| `many_small_repositories_set` | 160,172,127 | 2,205,084 | 3,888,475 | 17,668,083 | 0 | 0 | 1.39x |

Observations:
- `received_pack_cache` accounts for **1.00x–1.15x** of `packed_bytes` whenever the imported pack fits inside the cache ceiling; `beads_rust` (97.98 MiB pack) leaves `received_pack_cache` at `0` bytes because its pack exceeds the default cache bound.
- `authority_db` adds `0.33 MB`–`2.35 MB` per repository (`0.01x`–`0.51x` packed bytes).
- `derived_index` adds `0.17 MB`–`23.86 MB` (`0.08x`–`0.84x` packed bytes) on the 9 repositories where `fg index` succeeded (`frankengit` lexical + graph index = `23.86 MB`, `0.84x` packed bytes).
- Filesystem 4 KiB block slack inflates `objects` **allocated** bytes over apparent bytes by **1.36x–2.66x** on small-object conventional repos (`thiserror`: `7.66x` apparent → `20.35x` allocated; `serde`: `35.90x` → `51.69x`), whereas large-blob repos (`frankengit`: `189.58x` → `194.09x`) are dominated by uncompressed whole-object expansion rather than block slack. Whole-object microsegment compaction (`frankengit-root-doctrine-x2mv.4.87`) can reclaim block slack (`A_obj (alloc)` → `A_obj`) while leaving apparent `A_obj` largely unchanged; reaching `A_total <= 5x` (`frankengit-epic-zy8q.13`) requires delta-aware or block-deduplicating physical storage (`frankengit-epic-zy8q.50` / `zy8q.51`).

## 4. ADR-0004 Corpus Traces (Size Quantiles & Delta-Chain Depths)

Full 9-bucket object-size histograms and 8-bucket delta-chain depth histograms are committed per repository in [`docs/evidence/amplification-ladder-2026-12-10.ndjson`](evidence/amplification-ladder-2026-12-10.ndjson):

| Repo | Class | Objects | Delta Share | Max Depth | `p50` (B) | `p95` (B) | `p99` (B) | `max` (B) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `frankengit` | `agent_driven_small_write` | 45,661 | 65.8% | 50 | 1,106 | 38,661 | 7,057,707 | 11,272,657 |
| `asupersync` | `agent_driven_small_write` | 207,443 | 73.3% | 50 | 3,501 | 362,297 | 32,563,997 | 49,494,779 |
| `beads_rust` | `agent_driven_small_write` | 34,934 | 67.5% | 50 | 1,385 | 558,760 | 3,141,432 | 18,108,416 |
| `jq` | `large_deep_history` | 12,076 | 68.4% | 50 | 1,008 | 66,080 | 138,748 | 1,416,382 |
| `ripgrep` | `large_deep_history` | 14,262 | 73.6% | 50 | 842 | 50,014 | 94,254 | 594,933 |
| `serde` | `large_deep_history` | 31,050 | 72.3% | 50 | 468 | 42,768 | 98,163 | 136,558 |
| `image` | `binary_heavy` | 24,911 | 66.8% | 47 | 611 | 39,542 | 78,092 | 5,898,146 |
| `rust-artwork` | `binary_heavy` | 204 | 28.9% | 4 | 807 | 816,149 | 2,291,678 | 5,447,323 |
| `thiserror` | `many_small_repositories` | 4,109 | 65.6% | 39 | 569 | 8,033 | 20,595 | 26,207 |
| `anyhow` | `many_small_repositories` | 3,799 | 66.4% | 48 | 818 | 20,847 | 36,572 | 53,837 |
| `memchr` | `many_small_repositories` | 1,825 | 56.0% | 37 | 496 | 32,615 | 212,234 | 33,335,253 |
| `serde_json` | `many_small_repositories` | 9,117 | 68.7% | 42 | 485 | 49,562 | 76,708 | 91,238 |

The `agent_driven_small_write` tail (`p99 = 3.14–32.56 MiB`, `65.8%–73.3%` deltas up to depth 50) directly explains why whole-object storage amplifies by `43x–678x`: append-heavy tracked JSONL/state files produce thousands of multi-megabyte blob versions that Git collapses into kilobyte deltas.

## 5. Recorded Refusals (Never Skipped)

Three real typed refusals occurred during the baseline run and are preserved verbatim in the NDJSON artifact:

1. **`asupersync` (`fg import --max-expanded-mib 16384`, exit 2, 2.50s):** Refused fail-closed with `ObjectSizeLimit { actual: 49494779, limit: 33554432 }` because a 47.20 MiB blob exceeds `fg import`'s 32 MiB per-object bound even before reaching the 16,384 MiB total expanded ceiling (total closure is 182.30 GiB). Recorded with `mode: "predicted"`, `outcome: "refused"`, and predicted `objects.apparent_bytes = 195,783,770,136` (`expanded_bytes + 207,443 * 187`, `A_obj = 677.72x`).
2. **`beads_rust` (`fg index`, exit 1, 4.89s):** `fg import` succeeded cleanly (`A_obj = 43.23x`, `A_total (no idx) = 43.25x`), and `fg index` refused with `Operation failed: node workspace refused: SourceIndex(Lexical(Limit("segment bytes")))`. Recorded with `index_outcome: "refused"` and `a_total_with_index: null`.
3. **`rust-artwork` (`fg index`, exit 1, 2.52s):** `fg import` succeeded cleanly (`A_obj = 1.13x`, `A_total (no idx) = 2.14x`), and `fg index` refused with `Operation failed: node workspace refused: SourceIndex(Lexical(Limit("dictionary terms")))`. Recorded with `index_outcome: "refused"` and `a_total_with_index: null`.

## 6. A-A Reproducibility Control

Two independent full 12-repository runs (Run A → [`docs/evidence/amplification-ladder-2026-12-10.ndjson`](evidence/amplification-ladder-2026-12-10.ndjson) and Run B → fresh storage roots at the exact same `fg` binary `sha256:2afc1bbafe68ec24edeea9b4c24a62361917c10a84b5c3380f1e5ae3a9d3f1aa` and SHA `c9fec6f14d89d547bafeab0968fe46828768739f`) were compared with `scripts/bench/amplification_ladder.py check-aa`:

- **Rows compared:** `13` (all 12 pinned repositories + `many_small_repositories_set`)
- **`objects_exact_match`:** `true` (`0` bytes difference on every row)
- **`packed_exact_match`:** `true` (`0` bytes difference on every row)
- **`max_non_object_diff_pct`:** `0.0%` (`0` bytes difference on `authority_db + derived_index + received_pack_cache + staging + maintenance` across all 13 rows)
- **Recorded A-A tolerance:** `0` bytes for `objects.apparent_bytes` and `packed_bytes`; `<= 1.0%` conservative gate for non-object apparent bytes on cross-run reruns (`0.0%` observed on this host).

## 7. Non-Claims and Applicability Limits

- **Single-ref closure only:** Each measurement imports only the reachable object closure of the pinned commit on `refs/heads/main`, not arbitrary multi-branch or unreferenced packs.
- **SHA-1 only:** All 12 pinned public repositories are SHA-1; SHA-256 envelope overhead differs by digest length and is not claimed by this baseline.
- **`asupersync` exceeded the historical import bounds.** Its `677.72x` `A_obj` is labelled `mode: "predicted"` and carries no `A_total` claim. An existing store can earn a measurement only within the native audit limits above.
- **Two repositories lack post-index totals:** `beads_rust` and `rust-artwork` hit typed `fg index` lexical bounds, so `A_total (with idx)` is `null` rather than estimated.
- **Filesystem allocation sensitivity:** `allocated_bytes` (`st_blocks * 512`) reflects the measurement host's 4 KiB block allocation and will vary across filesystems with different block sizes or transparent compression.
- **No future storage-savings claim:** This baseline measures the current whole-object layout only. Reruns after `frankengit-root-doctrine-x2mv.4.87` and `frankengit-epic-zy8q.50` / `zy8q.51` are acceptance obligations of those beads, governed by [`docs/ADR-0004-SEGMENT-AND-COMPACTION-PROFILES.md`](ADR-0004-SEGMENT-AND-COMPACTION-PROFILES.md).
- **Licensing:** FrankenGit is governed by `LicenseRef-MIT-OpenAI-Anthropic-Rider` (see [`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)); these terms are not OSI-approved.

## 8. Replay Commands

### Size repositories before import

Set `FGIT_ORACLE_ROOT` to the [verified Git installation](../scripts/e2e/oracle/README.md) root. Use local mirrors named `<repo>` or `<repo>.git`, a prepared bare cache, or both. To size two repositories and retain their prepared packs, run

```bash
export FGIT_ORACLE_ROOT=/path/to/git-oracle FG_BIN=/path/to/fg
export FG_SHA='replace-with-fg-build-revision'
python3 scripts/bench/amplification_ladder.py run --estimate-only \
  --fg-bin "$FG_BIN" --fg-sha "$FG_SHA" --repos thiserror anyhow \
  --local-mirror-dir /path/to/mirrors --bare-cache-dir /path/to/prepared \
  --output /tmp/forecast.ndjson
python3 scripts/bench/amplification_ladder.py summarize /tmp/forecast.ndjson
```

`--estimate-only` implies `--offline`. It can prepare Git inputs and writes the requested report. It never initializes a FrankenGit store, attempts import or builds a search index. Each `predicted` row records `outcome=estimated`. The forecast table shows estimated bytes with and without indexing. `prediction.import_admission` reports the native estimator's default limits. A smaller import profile can still refuse. Actual import refusals retain `outcome=refused`.

### Reproduce measurements

Offline runs use the verified Git 2.54.0 snapshot in a network-disabled sandbox. Missing sources and custom Git overrides stop the run. A cache hit saves the fetch and repack. The ladder still checks the single pinned ref, reachable object set, pack and index, byte length, object statistics and delta depths. Older cache entries without a digest undergo the same inspection. Use a fresh cache directory if an entry is incomplete or disagrees with its pack.

The smoke suite measures two fresh stores per repository and keeps both runs alongside the A/A report. To check independent repacks, supply only `--local-mirror-dir` in place of the prepared cache.

```bash
bash scripts/e2e/suites/storage/amplification_ladder_smoke.sh \
  --offline --bare-cache-dir /path/to/prepared
```

To measure all 12 repositories, add `--full` and supply the remaining mirrors. For example,

```bash
bash scripts/e2e/suites/storage/amplification_ladder_smoke.sh \
  --full --offline --local-mirror-dir /path/to/mirrors
```

New A/A comparisons bind the host, executable digests, oracle provenance and per-repository pack digest. Compare two fresh artifacts from the same build. Without `--offline` the original mirror acquisition path can access the network and never earns verified oracle credit. Supply `--fg-sha` for prebuilt binaries since the default revision comes from the checkout.

### Finding the file histories that account for the most bytes

Add `--top-paths 10` to a `run` command, including `--estimate-only` or a read-only store measurement. It requires the pinned offline oracle. Use the same option for both runs of an A/A pair. For example, to inspect a prepared repository before import, run

```bash
python3 scripts/bench/amplification_ladder.py run --estimate-only --top-paths 10 \
  --fg-bin "$FG_BIN" --fg-sha "$FG_SHA" --bare-cache-dir /path/to/prepared \
  --repos frankengit --output /tmp/fg-paths.ndjson
python3 scripts/bench/amplification_ladder.py summarize /tmp/fg-paths.ndjson
```

Each repository row gains `top_blob_paths`. The limit is 1 to 100. The default omits paths. Enabling it discloses file names in the report and summary. The driver reads Git's NUL-delimited traversal and percent-encodes path bytes for display. It counts a shared blob once under the first path Git reports for that object. A rename or copy can therefore affect the name used. Ranking uses descending expanded bytes, then ascending raw path bytes.

The table compares uncompressed Git blob payloads with their actual entries in the source pack, including delta encoding. The driver checks all object kinds and sizes against the inspected corpus and reconciles the pack including its header and trailer. The displayed paths are a subset. Their costs describe the Git input and cannot establish physical FrankenGit allocation or achievable savings.

### Reading progress and retrying a failed run

With `--bare-cache-dir`, the driver fetches, repacks and verifies each missing source in a private directory. It writes `fg-amplification.stats.json` inside that repository before renaming the directory to `<repo>-<commit-prefix>.bare`. Concurrent preparations can duplicate work. The first complete entry wins and the other driver reinspects it. A hard stop can leave a private `.fg-prepare-*` directory. Retries ignore those directories, which may belong to active writers.

Older entries with a separate `<repo>-<commit-prefix>.stats.json` remain readable. Every reuse checks the source ref, object closure, pack, index and recorded statistics. An incomplete or ambiguous entry stops the run without changing the cache. Use another cache directory to retry a legacy partial entry. Keep reports outside prepared repositories and their metadata. These renames provide atomic visibility on the same filesystem without promising power-loss durability.

Use a separate output file for each invocation. The ladder prints its `run_id` and the number of selected repositories to stderr. Each completed repository makes a new NDJSON snapshot visible by rename. While work remains, `run_rows` is null. After cleanup the final snapshot records the total row count, including any tenant aggregate. `selected_repositories` counts only the requested repositories. The rename keeps readers from seeing a half-written file. It gives no power-loss durability guarantee.

If the process stops before the first snapshot, an older file at the same path remains unchanged. Check the exit status and match the run ID to the invocation. Use `summarize` to inspect progress or historical results. `check-aa` requires two distinct completed runs, even when comparing a single requested repository. Two copies of the same run or two runs interrupted at the same repository cannot establish repeatability. The IDs distinguish invocations only. They do not certify independent inputs or reviewers.

When interrupted during a native import or index build, the driver requests shutdown with SIGTERM and allows five seconds for cleanup before forcing termination. Resolve the outcome of any uncertain publication before treating a retained store as quiescent. For a fresh retry, use a new work directory and reuse the verified bare cache. The read-only option below can remeasure completed imports without repeating them. Its rows have a different measurement mode and provide no index activation evidence.

To remeasure a retained ladder import, give each selected repository its own absolute path. Each `--existing-root` implies `--offline` for the whole run. Keep output and scratch directories outside those stores.

```bash
python3 scripts/bench/amplification_ladder.py run --fg-bin "$FG_BIN" --fg-sha "$FG_SHA" \
  --bare-cache-dir /path/to/prepared --repos thiserror \
  --existing-root thiserror=/path/to/work/storage-thiserror --output reused.ndjson
```

For direct A/A verification, read-only root inspection and historical summary, run

```bash
for run in a b; do
  python3 scripts/bench/amplification_ladder.py run --offline \
    --fg-bin "$FG_BIN" --fg-sha "$FG_SHA" --local-mirror-dir /path/to/mirrors \
    --output "/tmp/amplification-run-$run.ndjson"
done

python3 scripts/bench/amplification_ladder.py check-aa \
  /tmp/amplification-run-a.ndjson /tmp/amplification-run-b.ndjson \
  --max-non-object-pct-drift 1.0

python3 scripts/bench/amplification_ladder.py measure-root /path/to/storage-root
python3 scripts/bench/amplification_ladder.py summarize docs/evidence/amplification-ladder-2026-12-10.ndjson
```
