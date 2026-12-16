# FrankenGit Delta Storage Prototype Evaluation

- **Bead:** `frankengit-epic-zy8q.50`
- **Evaluation date:** `2026-12-10`
- **Measured source commit SHA:** `5143ff2911fb33fc573ac39f947cc95040762e26`
- **Measured `fgit-benchmark` binary:** `--profile release-perf`, `sha256:dcf76efff6c73dd0dd8c667d3a48fc032878cd30b39415e489cf2fe12ac46d20`
- **Measured `fg` binary (smoke `fg import` root):** `--profile release-perf`, `sha256:53d513a3f826d384f0fdacb4ff4a58fb950ea489088fe26cee000499affddb17`
- **Toolchain:** `nightly-2026-08-31` (`rust-toolchain.toml`), pure Rust, `#![forbid(unsafe_code)]`, zero new external dependencies
- **Pinned oracle Git:** `git version 2.54.0` ([`scripts/e2e/oracle/pins.tsv`](../scripts/e2e/oracle/pins.tsv))
- **Host:** `Linux 7.0.0-44-generic x86_64 (cpus=64)` (`--threads 24 --aa-passes 2`)
- **Ladder manifest (unmodified, owned by `frankengit-epic-zy8q.49`):** [`scripts/bench/amplification_ladder.tsv`](../scripts/bench/amplification_ladder.tsv)
- **Baseline reference:** [`docs/STORAGE_AMPLIFICATION.md`](STORAGE_AMPLIFICATION.md) ([`docs/evidence/amplification-ladder-2026-12-10.ndjson`](evidence/amplification-ladder-2026-12-10.ndjson))
- **Prototype engine:** [`crates/fgit-benchmark/src/delta_prototype/`](../crates/fgit-benchmark/src/delta_prototype/mod.rs) (exposing `IndexedDeltaBase::build` and `encode_delta_program` from [`crates/fgit-pack/src/writer.rs`](../crates/fgit-pack/src/writer.rs))
- **Runner harness:** [`scripts/bench/delta_prototype_runner.py`](../scripts/bench/delta_prototype_runner.py)
- **Smoke e2e suite (`fge_kind benchmark`):** [`scripts/e2e/suites/storage/delta_prototype_smoke.sh`](../scripts/e2e/suites/storage/delta_prototype_smoke.sh)
- **Raw NDJSON artifact (108 rows: 12 repos × 9 encodings):** [`docs/evidence/delta-storage-prototype-2026-12-10.ndjson`](evidence/delta-storage-prototype-2026-12-10.ndjson) (`frankengit.delta-prototype.v1`)
- **Governance:** [`docs/ADR-0004-SEGMENT-AND-COMPACTION-PROFILES.md`](ADR-0004-SEGMENT-AND-COMPACTION-PROFILES.md), `AGENTS.md` §7
- **Licensing:** `LicenseRef-MIT-OpenAI-Anthropic-Rider` ([`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md); non-OSI)

## 1. Pre-Declared Decision Protocol (ADR-0004)

Before running the 12-repository ladder, the evaluation locked the following decision rule from [`docs/ADR-0004-SEGMENT-AND-COMPACTION-PROFILES.md`](ADR-0004-SEGMENT-AND-COMPACTION-PROFILES.md) and `frankengit-epic-zy8q.50`:

- **Primary metric:** `A_obj = stored_bytes / packed_bytes`, where `stored_bytes` includes all encoded payload bytes plus explicit store-level index, record-framing, delta-base-reference, and block-manifest overhead, and `packed_bytes` is the pinned `git 2.54.0` deterministic repack size (`git -c pack.threads=1 -c pack.packSizeLimit=0 repack -a -d -f --window=10 --depth=50`).
- **Headline metric:** Median `A_obj` across the three `agent_driven_small_write` repositories (`frankengit`, `asupersync`, `beads_rust`).
- **Latency constraint:** Cold object reconstruction `reconstruct_ms_p99` (alongside `p50`, `max`, `reconstruct_bytes_read_p99`, and `chain_depth_p50/p99/max`), paired with an A-A control (`--aa-passes 2`) reporting per-row encode and reconstruction `p99` noise plus exact byte equality (`aa_bytes_exact`).
- **Correctness invariant (zero tolerance):** Every single object (`389,391` objects across the 12 repositories; `3,504,519` total reconstructions across 9 encodings) is reconstructed from the candidate encoding and rehashed to its native SHA-1 (or SHA-256 in unit tests) Git object ID. A single mismatch (`oid_mismatches > 0`) fails the run.
- **Read-only invariant:** Every input mirror (`--git-mirror`) and live `fg import` storage root (`--fg-root`) is SHA-256-hashed recursively before and after the run; any mutation fails the run.
- **ADR-0004 decision threshold:** A candidate replaces the interim whole-object baseline only if it is materially better on `A_obj` on **at least 3 of the 4** ADR-0004 corpus classes (`agent_driven_small_write`, `large_deep_history`, `binary_heavy`, `many_small_repositories`) with no regression beyond noise on the remaining class, bounded reconstruction tail, and exact identity equivalence.

### Explicit Per-Object Overhead Accounting

Every candidate pays realistic durable-store framing and index bytes (defined in [`crates/fgit-benchmark/src/delta_prototype/candidates.rs`](../crates/fgit-benchmark/src/delta_prototype/candidates.rs)):

| Encoding | Per-Object / Per-Block Overhead Formula (SHA-1) | Compression |
| --- | --- | --- |
| `baseline_whole_fgob` | Exact loose `FGOB` framing: `187 B / object` (`199 B` SHA-256), verified `0 B` error against live `fg import` | None |
| `candidate_a_git_delta` | `64 B` object index + `8 B` record header (`72 B` base); `+ 20 B` base OID (`32 B` SHA-256) per delta (`92 B` / delta) | `raw` or `fgit-deflate` |
| `candidate_b_cdc_blocks` | `64 B` object index + `8 B` manifest header + `32 B × chunk_refs` per object; `40 B` block index + `8 B` block header per unique block | `fgit-deflate` |
| `candidate_c_deflate_only` | `64 B` object index + `8 B` record header (`72 B / object`) | `fgit-deflate` |

All compression uses first-party `fgit-deflate` (`zlib` framing, `FIXED_OR_STORED`). No `zstd` crate is admitted to `registries/dependency_policy.tsv`, and no external `zstd` figure is used in the decision.

## 2. Executive Result and Selection

**Outcome: QUALIFIED — SELECT `candidate_a_git_delta` (`window=10`, `depth=50`, `compression=fgit-deflate`) as primary profile (with `depth=10` retained as the low-tail bound option for `ADR-0004` amendment `frankengit-epic-zy8q.52`).**

### ADR-0004 4-Class Summary Table (All 12 Repositories, 108 Rows, 0 OID Mismatches, 100% A-A Byte-Exact)

| Encoding | Params | `agent_driven` (3) Med `A_obj` | `large_deep` (3) Med `A_obj` | `binary_heavy` (2) Med `A_obj` | `many_small` (4) Med `A_obj` | All-12 Med `A_obj` | Med `p99` (ms) | Max `p99` (ms) | Med Clone Delta Reuse | ADR-0004 Verdict |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `baseline_whole_fgob` | `fgob_uncompressed` | 189.58x | 35.91x | 5.06x | 10.65x | 31.01x | 1.29 | 163.53 | 0.00% | Interim baseline |
| **`candidate_a_git_delta`** | **`depth=50, window=10, fgit-deflate`** | **1.80x** | **1.63x** | **1.12x** | **1.46x** | **1.48x** | **7.25** | **3,238.77** | **63.66%** | **SELECTED (wins 4/4)** |
| `candidate_a_git_delta` | `depth=10, window=10, fgit-deflate` | 1.90x | 2.04x | 1.17x | 1.69x | 1.85x | 5.74 | 2,603.06 | 63.61% | Qualified low-tail option (wins 4/4) |
| `candidate_a_git_delta` | `depth=50, window=10, raw` | 4.79x | 3.43x | 1.66x | 2.35x | 3.29x | 0.58 | 5,941.72 | 88.33% | Rejected ([`NEG-055`](NEGATIVE_EVIDENCE_LEDGER.md#neg-055-uncompressed-git-delta-storage-candidate_a_git_delta-raw-leaves-insufficient-headroom-below-cg2b-and-regresses-large-blob-reconstruction-tails-frankengit-epic-zy8q50)) |
| `candidate_a_git_delta` | `depth=10, window=10, raw` | 5.01x | 4.81x | 1.88x | 3.10x | 4.01x | 0.41 | 1,707.03 | 88.39% | Rejected ([`NEG-055`](NEGATIVE_EVIDENCE_LEDGER.md#neg-055-uncompressed-git-delta-storage-candidate_a_git_delta-raw-leaves-insufficient-headroom-below-cg2b-and-regresses-large-blob-reconstruction-tails-frankengit-epic-zy8q50)) |
| `candidate_b_cdc_blocks` | `target=4kib, fgit-deflate` | 4.86x | 4.94x | 1.59x | 3.33x | 3.90x | 5.49 | 1,523.94 | 0.00% | Rejected ([`NEG-054`](NEGATIVE_EVIDENCE_LEDGER.md#neg-054-content-defined-block-deduplication-candidate_b_cdc_blocks-loses-to-compressed-git-deltas-on-all-four-adr-0004-corpus-classes-blows-up-manifest-cardinality-and-yields-0-clone-delta-reuse-frankengit-epic-zy8q50)) |
| `candidate_b_cdc_blocks` | `target=16kib, fgit-deflate` | 5.04x | 6.09x | 1.79x | 3.80x | 4.63x | 4.42 | 1,287.15 | 0.00% | Rejected ([`NEG-054`](NEGATIVE_EVIDENCE_LEDGER.md#neg-054-content-defined-block-deduplication-candidate_b_cdc_blocks-loses-to-compressed-git-deltas-on-all-four-adr-0004-corpus-classes-blows-up-manifest-cardinality-and-yields-0-clone-delta-reuse-frankengit-epic-zy8q50)) |
| `candidate_b_cdc_blocks` | `target=64kib, fgit-deflate` | 7.06x | 8.11x | 1.94x | 4.07x | 5.90x | 4.08 | 1,121.06 | 0.00% | Rejected ([`NEG-054`](NEGATIVE_EVIDENCE_LEDGER.md#neg-054-content-defined-block-deduplication-candidate_b_cdc_blocks-loses-to-compressed-git-deltas-on-all-four-adr-0004-corpus-classes-blows-up-manifest-cardinality-and-yields-0-clone-delta-reuse-frankengit-epic-zy8q50)) |
| `candidate_c_deflate_only` | `fgit-deflate` | 61.36x | 9.52x | 1.92x | 3.76x | 7.07x | 3.43 | 1,064.36 | 0.00% | Rejected ([`NEG-053`](NEGATIVE_EVIDENCE_LEDGER.md#neg-053-per-object-deflate-without-cross-version-deltas-candidate_c_deflate_only-cannot-control-agent-driven-or-deep-history-storage-amplification-frankengit-epic-zy8q50)) |

### Why `candidate_a_git_delta` (`depth=50, window=10, fgit-deflate`) Wins Decisively

1. **Clears ADR-0004's 3-of-4 threshold with a 4-of-4 sweep:**
   - `agent_driven_small_write` (headline): **`189.58x` → `1.80x`** (`105.1x` reduction; `1.18x` on `beads_rust`, `1.80x` on `frankengit`, `8.97x` on `asupersync` — see §4 for the exact `asupersync` `BaseDeltaIndex` mechanism).
   - `large_deep_history`: **`35.91x` → `1.63x`** (`22.0x` reduction; `1.47x` `jq`, `1.63x` `ripgrep`, `1.83x` `serde`).
   - `binary_heavy`: **`5.06x` → `1.12x`** (`4.5x` reduction; `1.001x` `rust-artwork`, `1.24x` `image`).
   - `many_small_repositories`: **`10.65x` → `1.46x`** (`7.3x` reduction; `1.05x` `memchr`, `1.43x` `thiserror`, `1.49x` `anyhow`, `1.71x` `serde_json`).
2. **Leaves clear headroom under Exit Test CG2b (`A_total <= 5x`):** Across the live-measured baseline in [`docs/STORAGE_AMPLIFICATION.md`](STORAGE_AMPLIFICATION.md) §3, non-object storage (`authority_db + derived_index + received_pack_cache`) contributes `1.01x–1.97x` of `packed_bytes` (median `1.65x`, and `received_pack_cache` shrinks or becomes redundant once deltas live directly in the physical store). Adding `1.65x` non-object bytes to `1.48x` `A_obj` puts projected median `A_total` around `3.1x` — well below CG2b's `5x` gate. By contrast, CDC (`3.90x–5.90x`), raw deltas (`3.29x–4.01x`), and DEFLATE-only (`7.07x`) leave little or zero margin for `A_total <= 5x`.
3. **Eliminates CDC's index/manifest cardinality blow-up (ADR-0004's explicit failure mode):** On `frankengit`, `4 KiB` CDC emits `1,080,682` chunk references (`41.38 MiB` metadata = `30.1%` of stored bytes vs `3.87 MiB` for Candidate A). On `asupersync`, `4 KiB` CDC emits `38,496,064` chunk references (`1.27 GiB` metadata = `64.8%` of stored bytes vs `17.88 MiB` for Candidate A — **70.9x** larger metadata!). On tiny repos (`thiserror`), all three CDC sizes (`3.18x–3.39x`) actually lose to plain `candidate_c_deflate_only` (`3.05x`) due to block-manifest framing.
4. **Directly unlocks clone-pack delta reuse (`frankengit-1tl9` / `frankengit-s1sk`):** Compressed Candidate A achieves **63.66% median direct clone-pack delta reuse** (range `31.37%` on `rust-artwork` up to `70.93%` on `asupersync`; `63.51%` on `frankengit` = `28,998` of `45,661` objects served without re-deltaing). Both Candidate B (CDC) and Candidate C (DEFLATE-only) yield **0.00%** direct Git pack delta reuse, forcing the server to reconstruct and re-delta every object on every clone.
5. **Bounded `depth=50` vs `depth=10` tradeoff:** On 11 of 12 repositories, `depth=50` improves `A_obj` over `depth=10` by `0%–26.7%` (median `1.48x` vs `1.85x`, e.g. `jq` `2.00x → 1.47x`, `ripgrep` `2.04x → 1.63x`, `serde` `2.17x → 1.83x`, `frankengit` `1.90x → 1.80x`) at a modest `p99` reconstruction increase (`5.74 ms → 7.25 ms` median; `543.9 ms → 756.8 ms` on `frankengit`; `2,603 ms → 3,239 ms` on `asupersync`). Both `depth=50` and `depth=10` clear ADR-0004 4/4; `depth=50` is recommended as the primary compaction profile matching Git's `--depth=50`, with `depth=10` available if ADR-0004 amendment `frankengit-epic-zy8q.52` imposes a stricter cold-read `p99` ceiling or smaller repair fan-out cap.

## 3. Complete Per-Repository Results (`docs/evidence/delta-storage-prototype-2026-12-10.ndjson`)

### 3.1 `A_obj` Across All 12 Repositories and All 9 Encodings

| Repo | Class | Objects | Packed (MiB) | Base FGOB | A d10 raw | A d10 def | A d50 raw | **A d50 def** | B 4K | B 16K | B 64K | C def |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `frankengit` | `agent_driven` | 45,661 | 26.96 | 189.58x | 5.01x | 1.90x | 4.79x | **1.80x** | 4.86x | 5.30x | 7.60x | 61.36x |
| `asupersync` | `agent_driven` | 207,443 | 275.50 | 677.72x | 32.84x | 9.18x | 32.38x | **8.97x** | 6.77x | 5.04x | 7.06x | 182.40x |
| `beads_rust` | `agent_driven` | 34,934 | 97.98 | 43.23x | 3.71x | 1.27x | 3.56x | **1.18x** | 2.18x | 2.35x | 3.25x | 11.33x |
| `jq` | `large_deep` | 12,076 | 4.39 | 31.24x | 4.31x | 2.00x | 3.15x | **1.47x** | 4.36x | 5.86x | 8.11x | 9.52x |
| `ripgrep` | `large_deep` | 14,262 | 3.43 | 36.58x | 4.81x | 2.04x | 3.43x | **1.63x** | 5.43x | 7.35x | 9.85x | 9.88x |
| `serde` | `large_deep` | 31,050 | 5.86 | 35.90x | 6.66x | 2.17x | 3.92x | **1.83x** | 4.94x | 6.09x | 7.19x | 7.05x |
| `image` | `binary_heavy` | 24,911 | 20.43 | 8.99x | 2.64x | 1.35x | 2.22x | **1.24x** | 2.14x | 2.56x | 2.88x | 2.83x |
| `rust-artwork` | `binary_heavy` | 204 | 26.68 | 1.13x | 1.11x | 1.00x | 1.11x | **1.00x** | 1.03x | 1.01x | 1.01x | 1.02x |
| `thiserror` | `many_small` | 4,109 | 0.95 | 7.66x | 2.07x | 1.58x | 1.77x | **1.43x** | 3.18x | 3.39x | 3.38x | 3.05x |
| `anyhow` | `many_small` | 3,799 | 0.99 | 13.63x | 2.75x | 1.80x | 2.08x | **1.49x** | 3.47x | 4.21x | 4.75x | 4.46x |
| `memchr` | `many_small` | 1,825 | 12.18 | 5.26x | 4.49x | 1.06x | 4.48x | **1.05x** | 1.50x | 1.27x | 1.18x | 1.13x |
| `serde_json` | `many_small` | 9,117 | 2.20 | 30.77x | 3.44x | 1.97x | 2.62x | **1.71x** | 4.33x | 5.93x | 7.37x | 7.09x |

### 3.2 Selected Profile Detail (`candidate_a_git_delta`, `depth=50, window=10, compression=fgit-deflate`)

| Repo | Stored (B) | Overhead (B) | Encode (ms) | `p50` (ms) | `p99` (ms) | `max` (ms) | `p99` Read (B) | Depth `p50`/`p99`/`max` | Clone Reuse | Peak RSS (MiB) | A-A Enc Noise (ms) | A-A `p99` Noise (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| `frankengit` | 50,969,190 | 3,867,652 | 1,666.6 | 0.576 | 756.840 | 946.895 | 4,062,408 | 2 / 50 / 50 | 63.51% | 5,540.8 | 123.8 | 32.488 |
| `asupersync` | 2,590,080,074 | 17,878,936 | 56,393.3 | 0.754 | 3,238.768 | 5,437.857 | 21,399,035 | 5 / 50 / 50 | 70.93% | 114,975.1 | 3,824.4 | 556.995 |
| `beads_rust` | 121,687,836 | 2,961,088 | 14,912.1 | 0.775 | 315.338 | 952.889 | 2,186,751 | 4 / 50 / 50 | 63.81% | 4,839.7 | 177.1 | 1.550 |
| `jq` | 6,759,292 | 1,031,512 | 286.4 | 0.210 | 7.776 | 52.099 | 59,392 | 5 / 50 / 50 | 67.09% | 197.3 | 9.5 | 0.276 |
| `ripgrep` | 5,850,330 | 1,219,664 | 382.7 | 0.130 | 6.728 | 29.608 | 50,803 | 3 / 50 / 50 | 67.59% | 163.4 | 14.7 | 0.245 |
| `serde` | 11,250,766 | 2,643,480 | 872.2 | 0.104 | 5.527 | 16.465 | 38,687 | 2 / 50 / 50 | 65.68% | 284.3 | 1.3 | 0.017 |
| `image` | 26,591,279 | 2,100,072 | 744.2 | 0.108 | 5.987 | 248.115 | 42,710 | 2 / 50 / 50 | 61.51% | 387.5 | 3.4 | 0.073 |
| `rust-artwork` | 27,997,131 | 15,968 | 420.4 | 0.092 | 175.876 | 189.814 | 2,179,209 | 0 / 6 / 7 | 31.37% | 233.4 | 21.8 | 4.389 |
| `thiserror` | 1,428,835 | 344,208 | 206.5 | 0.083 | 1.171 | 1.886 | 8,894 | 1 / 39 / 50 | 58.84% | 31.3 | 0.9 | 0.033 |
| `anyhow` | 1,546,963 | 322,268 | 226.9 | 0.111 | 3.187 | 3.808 | 25,267 | 3 / 50 / 50 | 64.14% | 38.4 | 1.5 | 0.203 |
| `memchr` | 13,464,503 | 151,640 | 2,168.9 | 0.087 | 8.948 | 992.501 | 61,007 | 1 / 35 / 43 | 55.45% | 606.4 | 15.1 | 0.073 |
| `serde_json` | 3,944,340 | 767,544 | 397.0 | 0.088 | 4.778 | 6.170 | 35,993 | 2 / 50 / 50 | 60.94% | 92.5 | 3.0 | 0.056 |

Notes on exact timing and memory measurement:
- **Peak RSS (`VmHWM`):** Because all 9 candidates execute sequentially inside one `fgit-benchmark` invocation per repository, `peak_rss_bytes` reports the process high-water mark (`VmHWM`) reached up to that candidate; on `asupersync` (`186.7 GiB` expanded), parallel delta workers holding multi-version `32–49 MiB` JSONL windows in RAM drove process `VmHWM` to `115 GiB`. Production compaction in `frankengit-epic-zy8q.51` must cap window bytes and worker concurrency explicitly (see §6).
- **Stratified cold timing on multi-GiB repos:** For the 9 repositories with `<= 1 GiB` expanded bytes, every single object (`cold_timed_objects == objects`) is timed cold. For the 3 multi-GiB repositories (`frankengit`, `beads_rust`, `asupersync`), **100% of objects are still reconstructed and OID-verified**, while cold latency quantiles sample all max-depth objects + top 128 largest objects + 2,048 deterministic stride objects (conservative upper bound on `p99` because max-depth and largest blobs are over-represented in the timed sample).
- **A-A control (`--aa-passes 2`):** Every row executes two full encode + reconstruct passes inside the same invocation and records raw `aa_encode_ms_samples`, `aa_reconstruct_p99_ms_samples`, absolute deltas, and `aa_bytes_exact`. Across all `108` rows (`216` passes), **`aa_bytes_exact == true` on 108/108 rows** and **`oid_mismatches == 0` on 108/108 rows**. All 12 recursive pre/post mirror SHA-256 digests matched (`0` bytes mutated).

## 4. Mechanism Finding on `asupersync` (`8.97x` vs `1.80x` on `frankengit`)

On 11 of 12 repositories, compressed Candidate A (`depth=50`) already achieves **`A_obj = 1.00x–1.83x`** (`<= 2.0x`). On `asupersync` (`207,443` objects, `186.68 GiB` expanded, `275.50 MiB` packed), Candidate A reduces stored bytes by **75.6x** (`182.34 GiB` → `2.41 GiB`, `A_obj = 8.97x`), yet trails `asupersync` CDC `16 KiB` (`5.04x`) and exceeds `frankengit-epic-zy8q.51`'s acceptance target (`A_obj <= 2.0x` on both `frankengit` and `asupersync`).

Inspecting [`crates/fgit-pack/src/writer.rs`](../crates/fgit-pack/src/writer.rs#L2855-L2876) exposes the exact mechanism — and proves it is an encoder-index limitation in current `fgit-pack`, **not** a fundamental flaw in Git-style deltas (upstream Git `2.54.0` already packs `asupersync` to `1.00x` = `275.50 MiB` using the exact same Git delta format at `window=10, depth=50`):

1. **Coarse `BaseDeltaIndex` sampling stride on `>1 MiB` blobs (`writer.rs:2863-2869`):** `PackLimits::default().max_index_entries = 65_536` fixes `stride = 16 * ceil((base_len / 16) / 65_536)`. On `asupersync`'s `32–49.5 MiB` `.beads/issues.jsonl` blobs, `stride` stretches to **`768 B`** (vs `16 B` for `<= 1 MiB` blobs). Any edit that shifts JSONL lines across a 768 B grid loses match alignment until the next exact 768-byte-aligned 16-byte fingerprint, emitting large literal inserts instead of copy instructions.
2. **Parallel chunk boundary bases in the offline prototype:** To encode `asupersync`'s thousands of sequential `.beads/issues.jsonl` versions across 24 threads, the prototype partitions groups exceeding `16 MiB` and `128` objects into 128-object chunks, forcing a fresh full compressed base every 128 versions (~`30–40` extra `~4–6 MiB` bases ≈ `~0.6x` of packed bytes). A production compactor using Git's size-sorted windowing with a larger `BaseDeltaIndex` budget (or rolling Rabin/rabin-karp 16 B hash table sized proportionally to blob length under a bounded RAM cap) avoids chunk splits cleanly.
3. **`fgit-deflate` fixed-Huffman framing overhead:** `fgit-deflate` emits `FIXED_OR_STORED` blocks (no dynamic Huffman tables yet), adding ~`15%–35%` over `zlib` level 6 on text deltas (`thiserror` `1.43x`, `jq` `1.47x`, `ripgrep` `1.63x`, `frankengit` `1.80x`).

Upgrading `BaseDeltaIndex` for multi-megabyte blobs in `frankengit-epic-zy8q.51` directly closes `asupersync` toward `<= 2.0x` while preserving `0%` manifest blow-up and `~71%` clone-pack delta reuse.

## 5. Rejected Candidates (Recorded in Negative-Evidence Ledgers)

Every failing candidate is recorded 1-to-1 in [`docs/NEGATIVE_EVIDENCE_LEDGER.md`](NEGATIVE_EVIDENCE_LEDGER.md) and [`registries/negative_evidence.tsv`](../registries/negative_evidence.tsv):

- **[`NEG-053`](NEGATIVE_EVIDENCE_LEDGER.md#neg-053-per-object-deflate-without-cross-version-deltas-candidate_c_deflate_only-cannot-control-agent-driven-or-deep-history-storage-amplification-frankengit-epic-zy8q50) — `candidate_c_deflate_only` (`fgit-deflate`):** Fails on agent-driven (`61.36x` median; `182.40x` / `52.7 GiB` on `asupersync`) and deep-history (`9.52x` median) repositories, yields `7.07x` all-12 median `A_obj` (cannot meet CG2b `A_total <= 5x`), and provides `0.00%` clone-pack delta reuse.
- **[`NEG-054`](NEGATIVE_EVIDENCE_LEDGER.md#neg-054-content-defined-block-deduplication-candidate_b_cdc_blocks-loses-to-compressed-git-deltas-on-all-four-adr-0004-corpus-classes-blows-up-manifest-cardinality-and-yields-0-clone-delta-reuse-frankengit-epic-zy8q50) — `candidate_b_cdc_blocks` (`4 KiB`, `16 KiB`, `64 KiB` + `fgit-deflate`):** Loses to compressed Candidate A on **4 of 4** ADR-0004 corpus classes (`3.90x–5.90x` all-12 median vs `1.48x`; `4.86x–7.06x` agent median vs `1.80x`), suffers severe chunk-manifest cardinality blow-up (`38.5M` chunk refs / `1.27 GiB` metadata on `asupersync` 4 KiB = `64.8%` of stored bytes; `1.08M` refs / `41.4 MiB` on `frankengit` = `30.1%`), loses to plain `deflate_only` on small-file repos (`thiserror`: `3.18x–3.39x` vs `3.05x`), and yields `0.00%` direct clone-pack delta reuse.
- **[`NEG-055`](NEGATIVE_EVIDENCE_LEDGER.md#neg-055-uncompressed-git-delta-storage-candidate_a_git_delta-raw-leaves-insufficient-headroom-below-cg2b-and-regresses-large-blob-reconstruction-tails-frankengit-epic-zy8q50) — `candidate_a_git_delta` (`depth=10/50, window=10, compression=raw`):** Leaves `3.29x–4.01x` all-12 median `A_obj` and `4.79x–5.01x` agent median (`32.38x–32.84x` on `asupersync`), leaving insufficient margin below CG2b `A_total <= 5x` once `1.3x–2.0x` non-object overhead is added; moreover on `asupersync`, `depth=50, raw` hits `p99 = 5,941.7 ms` (worse than compressed `3,238.8 ms` because `p99` bytes read are `3.4x` larger: `72.7 MiB` vs `21.4 MiB`).

## 6. Engineering Estimate for `frankengit-epic-zy8q.51` (Delta-Aware Physical Store)

Based on the measured prototype and existing workspace crates (`fgit-pack`, `fgit-deflate`, `fgit-object-fabric`, `fgit-node`, `fgit-authority-fsqlite`), the production delta store breaks into four coherent vertical slices after ADR-0004 amendment `frankengit-epic-zy8q.52` is accepted:

1. **Encoder & `BaseDeltaIndex` Upgrade (`crates/fgit-pack`):**
   - Lift `BaseDeltaIndex` sampling precision for large blobs (e.g. adaptive index cap / two-pass rolling hash with explicit byte memory budget so `32–50 MiB` `.beads/issues.jsonl` blobs keep dense block indexing instead of a `768 B` stride), plus full-path-hash window sorting without 128-object chunk breaks.
   - Add bounded window-memory accounting (`max_window_bytes`, e.g. `256 MiB` per worker) so compaction RSS stays bounded even on `186 GiB` histories (the offline prototype peaked at `115 GiB` on `asupersync` with unconstrained 24-thread windows).
   - Optional follow-up if needed for `asupersync <= 2.0x`: dynamic Huffman block emission in `fgit-deflate` (pure Rust, zero new deps).
   - *Scope estimate:* 1 focused bead (~600–900 LOC + differential/property/memory-bound tests against pinned `git 2.54.0`).

2. **Immutable Delta Segment Format & Root-Last Compaction Publication (`crates/fgit-object-fabric`, building on `frankengit-root-doctrine-x2mv.4.87`):**
   - Extend root-last immutable segment manifests to carry typed `Base` and `Delta { base_oid, chain_depth }` records (pack-delta program compressed with `fgit-deflate`, `depth <= 50` or ADR-0004-ratified bound), keeping `LogicalObjectId` / `InternalObjectId` / native Git OID invariant.
   - Enforce read-side chain reconstruction + mandatory native SHA-1/SHA-256 OID rehash before bytes leave the store, with bounded reconstruction cache and explicit `delta_chain_depth` limit.
   - Record intra-segment and cross-segment base-dependency edges in authenticated segment manifests so GC (`AGENTS.md` §5.5) never collects a base referenced by any live delta, and repair fan-out stays bounded per ADR-0004 (at most `depth` descendants per root base chain, or tighter if `max_fanout` caps out-degree).
   - Support interruptible, resumable background re-encoding and bidirectional rollback (`whole <-> delta`), with crash-point and anti-rollback fail-closed tests at every publication epoch (`staged -> visible -> durable`).
   - *Scope estimate:* 2 beads — segment format + verified reader/dependency manifest (~1,200–1,600 LOC) and interruptible root-last compactor + crash/anti-rollback/repair-quarantine campaign (~1,000–1,400 LOC).

3. **Direct Stored-Delta Reuse in Pack Serving (`crates/fgit-node` + `crates/fgit-pack`):**
   - When `upload-pack` / `fg export` selects a closure, reuse stored `fgit-deflate`-compressed Git delta payloads directly whenever the delta's base OID is either inside the emitted pack or in the client's authenticated `have` set (under Git's thin-pack rules); fall back to full base / fresh delta only for the remaining `~30–40%` boundary entries.
   - Preserve deterministic pack bytes for identical repository state and verify full `git fsck --strict` parity + A-A clone speedup against `frankengit-1tl9` (`146.552 s` wall / `117.49 s` CPU) and `frankengit-s1sk` (`8,288 MiB`).
   - *Scope estimate:* 1 bead (~700–1,000 LOC + `scripts/e2e/suites/storage/` + `clone_ladder` A-A campaign).

4. **Import-Time Streaming Compaction / Ceiling Relief (`crates/fgit-node`):**
   - Allow `fg import` to stream directly into compacted delta segments (or compact incrementally per batch) so repositories with `>16 GiB` expanded history (`asupersync`) can be admitted within realistic disk and RAM bounds.
   - *Scope estimate:* 1 bead (~500–800 LOC) once the delta segment writer lands.

## 7. Smoke Suite Verification (`delta_prototype_smoke.sh`)

`scripts/e2e/suites/storage/delta_prototype_smoke.sh` (`fge_kind benchmark`) passed **9/9 assertions (`DPROTO-001`..`DPROTO-009`)** in `14.6 s` using `fgit-benchmark` (`sha256:dcf76eff...`), `fg` (`sha256:53d513a3...`), and pinned oracle `git 2.54.0`:

- `thiserror` (`4,109` objects): populated via real `fg init` + `fg import`, measured read-only via `--fg-root`, recursive storage-root SHA-256 identical before and after (`DPROTO-002` / `DPROTO-008`), `9/9` rows, `0` OID mismatches, `aa_bytes_exact == true`.
- `anyhow` (`3,799` objects): measured read-only via `--git-mirror`, recursive mirror SHA-256 identical before and after (`DPROTO-003` / `DPROTO-009`), `9/9` rows, `0` OID mismatches, `aa_bytes_exact == true`.
- Unit and integration suite (`cargo test --profile release-perf -p fgit-benchmark --lib -- delta_prototype`): **5/5 PASS in 1.92 s** (SHA-1 and SHA-256 delta + CDC round trips, byte-identical CDC boundaries across runs, strict depth bounds 10 and 50, planted corrupt delta base / corrupt delta program / corrupt CDC block rejected by OID verification beside passing clean twins, 200-version rewritten JSONL and binary-heavy histories).

### 7.1 Post-`pc9g` Segment-Stored Root Addendum (`2026-12-12`)

After `frankengit-pc9g` (`cccda5926` / `538b514db`) moved `fg import` from loose per-object `FGOB` files (`objects/`) to immutable batch microsegments (`segments/<ns>/*.seg`, `<= 4 MiB` per object, `<= 12 MiB` raw payload / `<= 4,096` records per `.seg`), `ObjectCorpus::open_fg_root` in [`crates/fgit-benchmark/src/delta_prototype/source.rs`](../crates/fgit-benchmark/src/delta_prototype/source.rs) was updated to read `fg` storage roots strictly read-only through [`LocalFilesystemFabric`](../crates/fgit-object-fabric/src/local.rs) (`discover_namespaces_read_only`, `open_read_only_for_inspection`, `active_compacted_object_ids`, `list_batch_segment_candidates`, `list_untrusted_physical_object_candidates`, `read_header_bounded`, and `read_whole_bounded`) with zero directory walking or raw `FGOB` framing code in `fgit-benchmark`.

**Decision validity on `pc9g` segment-stored roots: UNCHANGED (still selects `candidate_a_git_delta`, `depth=50, window=10, fgit-deflate`, 4/4 ADR-0004 classes).**

- `pc9g` batch microsegments still store every Git object whole and uncompressed with zero cross-version deltas. Per-object logical framing rises slightly from `187 B/object` (loose `FGOB`) to `~302 B/object` (envelope + segment index + Merkle tree + footer), while eliminating filesystem inode/fsync overhead and `4 KiB` block slack. On agent-driven histories (`frankengit` `5.35 GiB` expanded, `asupersync` `186.68 GiB` expanded), expanded uncompressed payloads remain `>99.8%` of stored object bytes, so baseline `A_obj` changes by `<0.2%` (`frankengit` `189.58x → ~189.77x`, `asupersync` `677.72x → ~677.80x`) and every candidate encoding (`A`, `B`, `C`) produces identical byte counts because it encodes the verified Git object payloads.
- Re-verified end-to-end on top of `pc9g` via `scripts/e2e/suites/storage/delta_prototype_smoke.sh` (**9/9 PASS**, `DPROTO-001`..`DPROTO-009`, `21.2 s`, `fgit-benchmark` `sha256:2f750467f7a7cd0ea14bde10fd0d721c6dc4de7b2303013bfb203fa1c53ead1e`, `fg` `sha256:0679fdc35df6a6c87d54c67fecc77b58298d459d7ac3d00987f75d4a97c85a45`): `thiserror` imported live into `pc9g` batch microsegments (`4,201` objects) measured `7.71x` baseline (`8,240,482 B`) → **`1.41x`** (`1,505,842 B`) under `candidate_a_git_delta` (`depth=50, window=10, fgit-deflate`), with `0` OID mismatches, `aa_bytes_exact == true`, and identical pre/post recursive storage-root digest (`fe6b2b21...`). Unit coverage expanded to `6/6` (`delta_prototype`, adding `fg_root_corpus_reads_pc9g_batch_microsegments_read_only`) plus `open_read_only_and_discover_namespaces_read_batch_segments_without_mutation` in `fgit-object-fabric`.

## 8. Non-Claims and Applicability Limits

- **Offline measurement only:** This prototype does not mutate or replace FrankenGit's durable object store. No durable format row is added to `registries/durable_objects.tsv` until ADR-0004 amendment `frankengit-epic-zy8q.52` and epic `frankengit-epic-zy8q.51`.
- **`A_obj`, not `A_total`:** Stored bytes cover objects plus per-object/per-block store index and framing overhead; `authority_db`, `derived_index`, `received_pack_cache`, and filesystem block slack (`allocated_bytes`) are measured separately in [`docs/STORAGE_AMPLIFICATION.md`](STORAGE_AMPLIFICATION.md) and gated end-to-end by `frankengit-epic-zy8q.13` (CG2b).
- **SHA-1 ladder corpus:** All 12 pinned public repositories are SHA-1; SHA-256 round-trip, delta/CDC encoding, and corruption detection are verified in unit tests (`delta_and_cdc_round_trips_preserve_exact_sha1_and_sha256_identities`), not on external SHA-256 mirrors.
- **Repair fan-out and GC cost:** Offline encoding establishes compression, reconstruction latency, metadata cardinality, and clone delta reuse; live repair-fan-out drills and GC-cost measurements on durable delta segments remain explicit ADR-0004 acceptance obligations of `frankengit-epic-zy8q.51`.
- **Single-host shared timing:** Latency and encode times reflect one 64-core Linux x86_64 host with `--threads 24`; absolute millisecond numbers are hardware-dependent, while byte counts (`stored_bytes`, `packed_bytes`, `a_obj`, `direct_delta_reuse_pct`) are deterministic and exact.

## 9. Replay Commands

Unit & integration tests:

```bash
cargo test --profile release-perf -p fgit-benchmark --lib -- delta_prototype
```

The runner and smoke suite use the [storage ladder's verified offline inputs](STORAGE_AMPLIFICATION.md#reproduce-measurements). Set `FGIT_ORACLE_ROOT` to the root of the verified Git 2.54.0 installation. Supply a prepared ladder cache, or provide local repositories named `<repo>` or `<repo>.git` under `--local-mirror-dir` (default `/data/projects`). Missing sources stop the run. The runner no longer accepts custom Git binaries or fetches from the network.

Use the smoke suite to exercise a real `fg import`, the read-only storage root and a separate bare mirror. Set `DELTA_PROTO_LOCAL_MIRRORS` to override the local source directory.

```bash
export FGIT_ORACLE_ROOT=/path/to/oracle
DELTA_PROTO_MIRROR_ROOT=/path/to/bare-cache \
  FG_BIN=/path/to/fg FG_BENCH_BIN=/path/to/fgit-benchmark \
  bash scripts/e2e/suites/storage/delta_prototype_smoke.sh
```

Full 12-repository ladder run with A-A control:

```bash
python3 scripts/bench/delta_prototype_runner.py run \
  --manifest scripts/bench/amplification_ladder.tsv \
  --bench-bin /path/to/fgit-benchmark \
  --mirror-root /path/to/bare-cache \
  --output /tmp/delta-prototype-run.ndjson \
  --summary /tmp/delta-prototype-summary.json \
  --threads 24 \
  --aa-passes 2
```

For a smaller comparison, add `--repos thiserror,anyhow`. To read an existing single-ref SHA-1 ladder import instead of modeling loose FGOB bytes from Git, add `--existing-root thiserror=/absolute/path/to/storage-thiserror --fg-bin /path/to/fg`. Repeat the root option for each existing import. Other selected repositories use their verified mirrors. Use the benchmark build with batch segment support described in §7.1.

The runner checks each store's native tip and object graph against the selected source and binds the packed denominator to the inspected pack. In the summary, `sources` distinguishes an imported root from a Git mirror. For imports, `live_object_bytes` and `live_total_bytes` are the measured apparent bytes at inspection. A candidate's `stored_bytes` estimates its encoded objects and framing. It cannot establish what a deployed store would allocate or how long it would take to compact.

Each repository must return all nine encodings with the expected object, expanded and packed byte counts, complete reconstruction checks and at least two identical-size passes. The default benchmark timeout is four hours per repository. Use `--timeout-secs` to set it explicitly. The default `sha` labels the driver checkout. Supply `--sha` to identify a separately built benchmark. Check the recorded executable digest before comparing builds.

When invoking `fgit-benchmark delta-prototype` directly, supply the matching positive Git pack length with `--packed-bytes` for `--fg-root`. The native command cannot check which pack provided that number. Prefer the runner for its pinned pack and graph checks. With `--git-mirror`, the native command measures the packs itself and refuses overrides or objects present only as loose files. Both paths require a positive worker count and at least two passes. Repeated measurements must agree on payload and framing lengths, reuse, chain depths and block counts. Timings may vary. Use stdout or give the native command a fresh `--out` path outside the measured tree.

Use distinct output names for concurrent runs. The runner publishes each checked prefix atomically with `run_rows` set to null until completion. Match the printed run ID to both the final NDJSON and the summary. Early failures can leave an earlier report in place. To recompute the medians from a completed run, use `python3 scripts/bench/delta_prototype_runner.py summarize --input /tmp/delta-prototype-run.ndjson`. Historical v1 rows have no run receipt or recorded source kind. Their summaries only describe the groups present.

New summaries preserve the benchmark digest, driver revision and dirty flag, host, thread count and Git build identity. Recounting checks the recorded Git version, commit and archive digest against the pin and checks for consistent executable digests. Verifying the installed tools requires running the comparison again.

### Compare an import with its source pack

The smoke suite measures `thiserror` through both readers and retains the separate `anyhow` mirror control. From the directory containing its three completed runs, use the following command with the runner path adjusted to your checkout.

```bash
python3 /path/to/frankengit/scripts/bench/delta_prototype_runner.py compare-sources \
  --roots thiserror-fg-root.ndjson --mirrors thiserror-mirror.ndjson
```

For a larger comparison, supply one or more completed files after each flag. Use only imports on the first side and only mirrors on the second. Each repository must appear once on each side. Files can group repositories differently. The command checks the manifest, recorded build and execution context, distinct run IDs, pack digest, object and byte counts, and the native graph receipt for each import. Historical unattributed rows cannot be paired.

Exit 0 means the eight re-encodings agree on stored bytes, payload, framing, delta reuse, chain depths and chunk counts. Exit 3 prints JSON with both values for each differing measurement. Exit 1 indicates invalid or incomparable inputs. The comparison excludes timings, peak memory and the slowest sampled object. Matching counts and sizes do not establish identical encoded byte streams. The output preserves the two whole-object baselines and measured store sizes separately.

For objects with multiple names, the current reader groups Git deltas by the first matching entry in the parent tree with the lowest native object ID. Earlier binaries took the first matching tree encountered. A repack could then change the candidate sizes for an unchanged object set. The published tables retain the original measurements. Compare like builds when testing the new rule. Whole-object baselines still differ because imported stores include their actual framing.
