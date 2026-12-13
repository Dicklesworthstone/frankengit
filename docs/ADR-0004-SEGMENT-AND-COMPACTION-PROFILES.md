# ADR-0004: Segment, Block, and Compaction Profiles Are Measured, Not Chosen Up Front

- **Status:** **accepted 2026-08-21 by GoldLotus ruling (fg061 comment 1093)**; **Amendment 1 (`frankengit-epic-zy8q.52`, `2026-12-13`): accepted 2026-12-13 by PlumMink ruling (frankengit-epic-zy8q.52 comment 6948, clarification comment 6950, two binding conditions on `frankengit-epic-zy8q.51`, reversible by repository owner)**
- **Date:** 2026-08-21
- **Decision owners:** FrankenGit architecture (object fabric, search, graph)
- **Scope:** plan decision D5 — source block, microsegment, pack, checkpoint, and graph/search tier sizing, plus the compaction trigger
- **Binds:** `frankengit-fg020-microsegment-kj9`, `frankengit-fg020b-microsegment-evidence-664`, `frankengit-fg079-compaction-protocol-8v5g`, `frankengit-fg077a-raptorq-microsegment-checkpoint-ko1i`, `frankengit-fg032a-search-impl-koh`
- **Spec sections:** plan §D5 and §20 (object fabric), §7 (performance rules) of `AGENTS.md`, `docs/NORMATIVE_PROTOCOL_CONTRACTS.md` §9 (publication epochs)

## Context

Every layer of the fabric has a size knob: the source block a blob is split into, the microsegment those blocks are packed into, the checkpoint bundle, and the tier boundaries in the search and graph stores. These knobs interact — a smaller block improves dedup and repair granularity while inflating index cardinality and per-object overhead — and the interaction is workload-dependent, not derivable from first principles.

`AGENTS.md` §7 forbids adopting a performance profile without a mechanism hypothesis and an oracle. A number picked now would be exactly that: a guess wearing a constant's clothing, frozen into a durable format where changing it later is a migration rather than a tuning pass.

## Settled

- Logical identity is invariant across physical re-encoding. A block, segment, or tier boundary change must never change an `InternalObjectId`, a Git object identity, or an anchor identity. This is what makes the decision deferrable at all.
- Compaction publishes through the same authority path as any other change (`docs/NORMATIVE_PROTOCOL_CONTRACTS.md` §9): staged, visible, durable are distinct, and a compaction that has not reached the selected durability profile is not complete.
- Repair and GC read the *authenticated* basis, never a compaction-derived index, so a profile change cannot widen what GC may delete.

## Remaining choice

The numeric profile itself, and the compaction trigger function.

## Decision (proposed)

Do not fix the numbers in this ADR. Fix the **process and the interim profile**, and bind the real choice to measurement.

1. **Collection corpus.** The profile is derived from four traced workloads, each recorded as a replayable artifact rather than a summary statistic: a large monorepo with deep history; a many-small-repository tenant; a binary-heavy repository dominated by large blobs; and an agent-driven workload with high small-write frequency. Traces record object size distribution, delta chain depth, read locality, and write batching.
2. **Interim conservative profile.** Until measurement lands, implementation uses the conservative end of each knob — larger blocks, larger segments, less aggressive compaction. Conservative here means *fewer objects and fewer moving parts*, because the failure mode of an over-fragmented fabric (index blow-up, repair fan-out, GC cost) is materially worse and harder to reverse than the failure mode of an over-coarse one (some wasted bytes).
3. **Decision threshold.** A candidate profile replaces the interim one only when it shows, on at least three of the four corpora, a materially better result on a pre-declared primary metric with no regression beyond noise on the others, and when the equivalence obligations of `AGENTS.md` §7 are discharged — identical output, ordering, and tie-breaks.
4. **Revisit trigger.** The profile is re-opened when any of these is observed: a corpus class appears that is not represented above; measured repair fan-out exceeds its budget; index cardinality growth outpaces object growth; or a compaction run cannot complete inside its durability window.

## Alternatives and why they are rejected

**A. Pick industry-typical constants now.** Rejected: it converts an unmeasured guess into a durable format commitment, and `AGENTS.md` §7 exists precisely to stop that. The numbers would also be inherited from systems with different identity and repair models.

**B. Make every knob runtime-configurable and let operators tune.** Rejected: it multiplies the state space every conformance and repair campaign must cover, and it moves a correctness-adjacent decision to people with no visibility into the repair budget. A profile is a small closed set, not a free parameter.

**C. Derive the profile analytically from a cost model alone.** Rejected as *sufficient*, retained as *input*: a cost model cannot see read locality or delta-chain shape, and §7 requires an oracle and raw samples, not a model result.

**D. Defer the whole fabric until measurement exists.** Rejected: the interim conservative profile is enough to build and test against, and blocking implementation on a tuning input would stall five beads for no correctness gain.

## Evidence required before acceptance

- the four corpus traces, committed as replayable artifacts with their collection method;
- a measured baseline for the interim profile on each corpus;
- for any candidate profile, raw samples and tails rather than means, plus the A-A control §7 requires;
- proof that identity is unchanged across a re-encode at every candidate boundary;
- a repair-fan-out and GC-cost measurement at each candidate, not only a read/write benchmark.

## Migration and rollback

Because logical identity is invariant across physical layout, a profile change is a background re-encode, not a format break. Rollback is re-encoding under the previous profile; both directions must be demonstrated on a populated repository before acceptance, and the demonstration must include an interrupted re-encode that is resumed.

## Dependency, target, and unsafe consequences

None. This decision adds no dependency, changes no target matrix, and introduces no unsafe surface. Tracing tooling is repository-owned and must not add a runtime dependency to the fabric crates.

## Non-claims

- No performance claim is made by this ADR. The interim profile is *conservative*, not *good*, and calling it a baseline would be proof-class inflation.
- The four corpora are a bounded sample of real workloads and do not establish behaviour on workloads unlike them.
- Nothing here claims the interim profile is safe at arbitrary scale; it claims the failure mode is the recoverable one.

## Supersession rule

A future ADR may set the numeric profile once the evidence above exists. It may not weaken the identity-invariance requirement, and it may not adopt a profile whose repair fan-out is unmeasured.

---

## Amendment 1 (`2026-12-13`, `frankengit-epic-zy8q.52`): Selected Stored-Object Delta Encoding and Compaction Profile

- **Amendment status:** **accepted 2026-12-13** by independent ruling of `PlumMink` (Claude Opus 5.5; verifier appointed under D8 `frankengit-root-doctrine-x2mv.4.14` and extended `2026-12-09`; not the author `TanBluff`) recorded in **`frankengit-epic-zy8q.52 comment 6948`** (clarified in **`comment 6950`**), following the precedent of `fg061 comment 1093` for decision owner `FrankenGit architecture`, with two binding conditions on `frankengit-epic-zy8q.51` (section A1.9 below). Reversible by the repository owner.
- **Prototype evidence cited:** [`docs/DELTA_STORAGE_PROTOTYPE.md`](DELTA_STORAGE_PROTOTYPE.md) and raw NDJSON artifact [`docs/evidence/delta-storage-prototype-2026-12-10.ndjson`](evidence/delta-storage-prototype-2026-12-10.ndjson) (`frankengit.delta-prototype.v1`, 108 rows = 12 pinned repositories × 9 encodings, `389,391` objects, `3,504,519` reconstructions, `0` OID mismatches, `108/108` `aa_bytes_exact == true`), measured at source commit SHA **`5143ff2911fb33fc573ac39f947cc95040762e26`** (`fgit-benchmark --profile release-perf` `sha256:dcf76efff6c73dd0dd8c667d3a48fc032878cd30b39415e489cf2fe12ac46d20`, pinned oracle `git 2.54.0` from [`scripts/e2e/oracle/pins.tsv`](../scripts/e2e/oracle/pins.tsv), unmodified ladder [`scripts/bench/amplification_ladder.tsv`](../scripts/bench/amplification_ladder.tsv)), plus the `2026-12-12` post-`frankengit-pc9g` segment-stored root addendum (`cccda5926` / `538b514db`, confirming unchanged selection on live `pc9g` batch microsegments).
- **Baseline reference:** [`docs/STORAGE_AMPLIFICATION.md`](STORAGE_AMPLIFICATION.md) and [`docs/evidence/amplification-ladder-2026-12-10.ndjson`](evidence/amplification-ladder-2026-12-10.ndjson) (`frankengit-epic-zy8q.49`, measured at `c9fec6f14d89d547bafeab0968fe46828768739f`).
- **Durable object class:** [`DUR-025`](../registries/durable_objects.tsv) (`delta_object_segment`, status `specified`), extending the multi-tier compaction pipeline of `frankengit-root-doctrine-x2mv.4.87`.
- **Implementation epic governed:** `frankengit-epic-zy8q.51` (gates Exit Test CG2b `frankengit-epic-zy8q.13`). No store implementation code lands with this amendment.
- **Licensing:** `LicenseRef-MIT-OpenAI-Anthropic-Rider` ([`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md); non-OSI).

### A1.1 Pre-Declared Primary Metric, Secondary Footprint Metric, and Noise Rule

All candidate encodings in `frankengit-epic-zy8q.50` were evaluated under one pre-declared decision protocol locked prior to running the 12-repository ladder:

- **Primary metric (`A_obj`):** `A_obj = stored_bytes / packed_bytes`, where `stored_bytes` includes all encoded object payloads **plus** explicit store-level object/block index, record-framing, delta-base-reference, and manifest bytes, and `packed_bytes` is the deterministic pinned `git 2.54.0` repack apparent byte length (`git -c pack.threads=1 -c pack.packSizeLimit=0 repack -a -d -f --window=10 --depth=50`).
- **Headline metric:** median `A_obj` across the three `agent_driven_small_write` repositories (`frankengit`, `asupersync`, `beads_rust`).
- **End-to-end commercial total-footprint gate (`A_total`, CG2b `frankengit-epic-zy8q.13`):** `A_total = total_apparent_storage_bytes / packed_bytes` across all six closed storage-root components (`objects`, `authority_db`, `derived_index`, `received_pack_cache`, `staging`, `maintenance`, defined in [`docs/STORAGE_AMPLIFICATION.md`](STORAGE_AMPLIFICATION.md) §1), with target median `A_total <= 5.0x` across all ladder repositories and across agent-written repositories, and live `A_obj <= 2.0x` on both `frankengit` and `asupersync`.
- **Equivalence and noise rule (`AGENTS.md` §7):**
  - **Deterministic byte equivalence:** every candidate executes `--aa-passes 2` inside the same invocation; stored byte counts must satisfy `aa_bytes_exact == true` (`0 B` variance between pass 1 and pass 2) and `oid_mismatches == 0` across 100% of objects (`389,391` objects per encoding).
  - **Timing noise rule:** encode wall time (`encode_ms`), cold object reconstruction latency tails (`reconstruct_ms_p50`, `p99`, `max`), and clone wall/CPU measurements compare candidate raw sample distributions against same-host A-A control deltas (`|pass_1 - pass_2|`). A candidate replaces the interim whole-object baseline only when it materially improves `A_obj` on **at least 3 of the 4** ADR-0004 corpus classes (`agent_driven_small_write`, `large_deep_history`, `binary_heavy`, `many_small_repositories`) with no regression beyond the A-A noise band on the remaining class.

### A1.2 Selected Stored-Object Encoding, Closed Profile Parameters, and Rejected Candidates

**Selected primary profile:** **`delta_a_d50_deflate`** (`candidate_a_git_delta` with `window = 10`, `max_chain_depth = 50`, `compression = fgit-deflate` `zlib` framing, first-party pure Rust, zero new dependencies).

**Qualified low-tail closed-set option:** **`delta_a_d10_deflate`** (`candidate_a_git_delta` with `window = 10`, `max_chain_depth = 10`, `compression = fgit-deflate`). Retained strictly as the sole alternative within a closed two-profile set should live repair fan-out or cold-read `p99` budgets in `frankengit-epic-zy8q.51` require a shorter chain bound. Operators do not tune raw knobs independently (preserving Rejected Alternative B above).

#### Measured Prototype Comparison (`5143ff2911fb33fc573ac39f947cc95040762e26`, 12 Repositories, 108 Rows, 0 OID Mismatches)

| Candidate / Profile | Params | `agent_driven` (3) Med `A_obj` | `large_deep` (3) Med `A_obj` | `binary_heavy` (2) Med `A_obj` | `many_small` (4) Med `A_obj` | All-12 Med `A_obj` | Med Cold `p99` (ms) | Med Clone Delta Reuse | Disposition |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `baseline_whole_fgob` | `fgob_uncompressed` | 189.58x | 35.90x | 5.06x | 10.65x | 31.01x | 1.29 | 0.00% | Interim baseline |
| **`delta_a_d50_deflate`** (`candidate_a_git_delta`) | **`window=10, depth=50, fgit-deflate`** | **1.80x** | **1.63x** | **1.12x** | **1.46x** | **1.48x** | **7.25** | **63.66%** | **Selected primary (wins 4/4)** |
| `delta_a_d10_deflate` (`candidate_a_git_delta`) | `window=10, depth=10, fgit-deflate` | 1.90x | 2.04x | 1.17x | 1.69x | 1.85x | 5.74 | 63.61% | Qualified low-tail option (wins 4/4) |
| `candidate_a_git_delta` (raw d50) | `window=10, depth=50, raw` | 4.79x | 3.43x | 1.66x | 2.35x | 3.29x | 0.58 | 88.33% | Rejected ([`NEG-055`](NEGATIVE_EVIDENCE_LEDGER.md#neg-055-uncompressed-git-delta-storage-candidate_a_git_delta-raw-leaves-insufficient-headroom-below-cg2b-and-regresses-large-blob-reconstruction-tails-frankengit-epic-zy8q50)) |
| `candidate_a_git_delta` (raw d10) | `window=10, depth=10, raw` | 5.01x | 4.81x | 1.88x | 3.10x | 4.01x | 0.41 | 88.39% | Rejected ([`NEG-055`](NEGATIVE_EVIDENCE_LEDGER.md#neg-055-uncompressed-git-delta-storage-candidate_a_git_delta-raw-leaves-insufficient-headroom-below-cg2b-and-regresses-large-blob-reconstruction-tails-frankengit-epic-zy8q50)) |
| `candidate_b_cdc_blocks` (4 KiB) | `target=4 KiB, fgit-deflate` | 4.86x | 4.94x | 1.59x | 3.33x | 3.90x | 5.49 | 0.00% | Rejected ([`NEG-054`](NEGATIVE_EVIDENCE_LEDGER.md#neg-054-content-defined-block-deduplication-candidate_b_cdc_blocks-loses-to-compressed-git-deltas-on-all-four-adr-0004-corpus-classes-blows-up-manifest-cardinality-and-yields-0-clone-delta-reuse-frankengit-epic-zy8q50)) |
| `candidate_b_cdc_blocks` (16 KiB) | `target=16 KiB, fgit-deflate` | 5.04x | 6.09x | 1.79x | 3.80x | 4.63x | 4.42 | 0.00% | Rejected ([`NEG-054`](NEGATIVE_EVIDENCE_LEDGER.md#neg-054-content-defined-block-deduplication-candidate_b_cdc_blocks-loses-to-compressed-git-deltas-on-all-four-adr-0004-corpus-classes-blows-up-manifest-cardinality-and-yields-0-clone-delta-reuse-frankengit-epic-zy8q50)) |
| `candidate_b_cdc_blocks` (64 KiB) | `target=64 KiB, fgit-deflate` | 7.06x | 8.11x | 1.94x | 4.07x | 5.90x | 4.08 | 0.00% | Rejected ([`NEG-054`](NEGATIVE_EVIDENCE_LEDGER.md#neg-054-content-defined-block-deduplication-candidate_b_cdc_blocks-loses-to-compressed-git-deltas-on-all-four-adr-0004-corpus-classes-blows-up-manifest-cardinality-and-yields-0-clone-delta-reuse-frankengit-epic-zy8q50)) |
| `candidate_c_deflate_only` | `fgit-deflate` | 61.36x | 9.52x | 1.92x | 3.76x | 7.07x | 3.43 | 0.00% | Rejected ([`NEG-053`](NEGATIVE_EVIDENCE_LEDGER.md#neg-053-per-object-deflate-without-cross-version-deltas-candidate_c_deflate_only-cannot-control-agent-driven-or-deep-history-storage-amplification-frankengit-epic-zy8q50)) |

Summary of rejected candidates (all recorded in [`docs/NEGATIVE_EVIDENCE_LEDGER.md`](NEGATIVE_EVIDENCE_LEDGER.md) and [`registries/negative_evidence.tsv`](../registries/negative_evidence.tsv)):

- **`NEG-053` (`candidate_c_deflate_only`):** fails agent-driven (`61.36x` median; `182.40x` / `52.69 GiB` on `asupersync`, `61.36x` on `frankengit`) and deep-history (`9.52x` median) corpora, leaves all-12 median `A_obj = 7.07x` (cannot clear CG2b `A_total <= 5x`), and provides `0.00%` direct clone-pack delta reuse.
- **`NEG-054` (`candidate_b_cdc_blocks`, 4/16/64 KiB):** loses to compressed Git deltas on **4/4** ADR-0004 classes (`3.90x–5.90x` all-12 median vs `1.48x`; `4.86x–7.06x` agent median vs `1.80x`), triggers ADR-0004's explicit index-blow-up failure mode (`38.5M` chunk refs / `1.27 GiB` metadata = `64.8%` of stored bytes on `asupersync` 4 KiB; `1.08M` refs / `41.4 MiB` = `30.1%` on `frankengit`), loses to plain DEFLATE on tiny repos (`thiserror`: `3.18x–3.39x` vs `3.05x`), and yields `0.00%` direct clone-pack delta reuse.
- **`NEG-055` (`candidate_a_git_delta`, `raw` d10/d50):** leaves all-12 median `A_obj = 3.29x–4.01x` and agent median `4.79x–5.01x` (`32.38x–32.84x` on `asupersync`), leaving insufficient margin under CG2b `A_total <= 5x` once `1.0x–2.0x` non-object overhead is included, and worsens `asupersync` `p99` reconstruction latency to `5,941.7 ms` (`72.7 MiB` read) vs `3,238.8 ms` (`21.4 MiB` read) compressed.

#### Closed Multi-Tier Segment Sizes and Encoder Memory Bounds

Production storage in `frankengit-epic-zy8q.51` uses one closed four-tier physical layout (one whole-object ingest tier plus three compressed `DUR-025` delta compaction tiers):

| Tier | Durable Class | Purpose | Per-Object Raw Bound | Max Segment File Size | Max Records / Segment | Encoding |
| --- | --- | --- | --- | --- | ---: | --- |
| **Tier 0 (Ingest)** | `DUR-016` (`git_object_microsegment`) | Fast single-fsync push/import ingest (`frankengit-pc9g`) | `<= 4 MiB` (oversize staged loose `DUR-001`) | `<= 16 MiB` (`<= 12 MiB` raw payload) | `4,096` | Whole uncompressed (`FGOB` envelope) |
| **Tier 1 (Small Delta)** | `DUR-025` (`delta_object_segment`) | Compacted small-object delta microsegments | `<= 64 KiB` | `<= 4 MiB` compressed | `4,096` | Git delta + `fgit-deflate`, `window=10`, `depth<=50` |
| **Tier 2 (Medium Delta)** | `DUR-025` (`delta_object_segment`) | Compacted medium-object delta segments | `> 64 KiB .. <= 4 MiB` | `<= 16 MiB` compressed | `1,024` | Git delta + `fgit-deflate`, `window=10`, `depth<=50` |
| **Tier 3 (Large Delta)** | `DUR-025` (`delta_object_segment`) | Compacted large-blob delta segments (lifts `> 4 MiB` `DocumentedDrop`) | `> 4 MiB` (compressed record `<= 64 MiB`) | `<= 64 MiB` compressed | `256` | Git delta + `fgit-deflate`, `window=10`, `depth<=50` |

Objects whose single **compressed** base record exceeds `64 MiB` remain explicit `OutputDisposition::DocumentedDrop` whole placements (`DUR-001`) until chunked large-blob/LFS erasure coding is separately admitted (`NEG-049`, `NEG-054`). Tier assignment follows each object's uncompressed raw payload length; when a file's history crosses a tier boundary (`64 KiB` or `4 MiB`), the encoder either co-locates the chain in the higher tier's self-contained segment or starts a fresh `Base` record at the boundary, preserving A1.4 intra-segment locality.

**Mandatory encoder requirements for `frankengit-epic-zy8q.51` (mechanism proved in [`docs/DELTA_STORAGE_PROTOTYPE.md`](DELTA_STORAGE_PROTOTYPE.md) §4):**
1. **Dense large-blob `BaseDeltaIndex`:** `crates/fgit-pack/src/writer.rs` currently fixes `max_index_entries = 65_536`, stretching stride to `768 B` on `32–49.5 MiB` `.beads/issues.jsonl` blobs and driving `asupersync` to `8.97x` (versus `1.00x–1.83x` on the other 11 ladder repos). `zy8q.51` must upgrade `BaseDeltaIndex` for multi-megabyte blobs and remove the offline prototype's 128-object chunk-split boundary bases so `asupersync` achieves live `A_obj <= 2.0x`.
2. **Bounded compaction window memory:** every compaction worker must enforce an explicit `max_window_bytes` ceiling (`256 MiB` default per worker) and bounded worker concurrency so multi-hundred-gigabyte expanded histories (`asupersync` `186.68 GiB`) cannot replicate the unconstrained prototype's `115 GiB` peak RSS.

### A1.3 Mandatory Read-Path Verification Invariant

Logical identity invariance is enforced on **every** read leaving the store:

1. **Authenticated segment lookup:** reading an object from a `DUR-025` segment verifies the segment's active-generation binding (`active.ptr` / `hwm.seq` anti-rollback check), Merkle leaf commitment, and record framing before inflating any payload.
2. **Bounded chain reconstruction:** for a `Delta` record, the reader resolves its base chain strictly within `chain_depth <= max_chain_depth` (`50`, or `10` under `delta_a_d10_deflate`), enforcing bounded inflated delta-instruction work and bounded output size (`raw_len` declared in the envelope) prior to allocation.
3. **Mandatory cryptographic rehash before return:** every reconstructed object payload MUST be verified against **both** its strong SHA-256 `ObjectEnvelope` digest (`DUR-001`) **and** its native Git object identity (`GitOid` — typed SHA-1 or SHA-256 over canonical `"<type> <len>\0<payload>"` framing) before any byte is returned to a caller (`upload-pack`, `fg export`, `fg scrub`, search indexing, or TreeFS workspace checkout).
4. **Zero-tolerance typed refusal:** any mismatch in Merkle leaf, `fgit-deflate` framing, delta instruction bounds, chain depth, envelope digest, or native `GitOid` returns a typed `StoreRefusal` immediately; it never emits unverified bytes and never silently falls back to an older generation.

### A1.4 Physical Dependency Model and GC Root Separation

1. **Authenticated segment manifest schema (`DUR-025`):** every immutable delta segment seals a domain-separated manifest and Merkle footer recording each entry as either:
   - `Base { oid, kind, raw_len, compressed_offset, compressed_len, envelope_digest }` (`chain_depth = 0`), or
   - `Delta { oid, kind, raw_len, base_oid, base_locator, chain_depth, compressed_offset, compressed_len, envelope_digest }` (`1 <= chain_depth <= max_chain_depth`).
2. **Self-contained v1 segments (`cross_segment_dependencies = []`):** in `DUR-025` v1, every `Delta` record MUST reference a `base_oid` stored at a strictly earlier record index (`base_index < record_index`) inside the **same** immutable `.seg` file. Delta chains are therefore strictly acyclic by construction, and cross-segment delta references are forbidden in v1 (zero cross-segment read amplification and zero cross-segment GC lock chains). If a future amendment ever admits cross-segment delta links, the manifest MUST record a sorted, acyclic `base_segment_dependencies: Vec<SegmentManifestId>` list committing every external base segment digest.
3. **GC roots stay strictly the authenticated basis (`AGENTS.md` §5.5, INV-021):** logical liveness roots come **exclusively** from the authenticated `RepositoryAuthorityHead` (cumulative admission closure, live refs, administrative/legal holds, and pinned checkpoint/index generations). Derived location indexes and delta manifests may accelerate lookups, never authorize deletion.
4. **Physical dependency closure prevents premature base reclamation:** physical deletion computes the transitive physical closure of all logically retained objects through authenticated `Delta -> base_oid` edges (and any segment-level dependency list). A base object or segment whose own logical Git object is no longer directly reachable MUST NOT be reclaimed while any logically live delta depends on it. Under v1 self-contained segments, a segment stays retained as long as at least one object in it is logically live; when live occupancy drops below the compaction reclaim threshold, compaction re-encodes only the logically live objects into a new generation (re-basing surviving deltas onto live bases or promoting them to fresh `Base` records), activates the new generation root-last, and only then reclaims the superseded segment after fenced async authority revalidation and fresh readback.

### A1.5 Repair Model and Explicit Repair Fan-Out Budget

1. **Quarantine reconstruction and authority revalidation (`AGENTS.md` §5.5):** when `ScrubWorker` or a read detects a missing or corrupt `DUR-025` delta segment (or base record inside it), recovery decodes the segment from external RaptorQ symbol custody (`DUR-002` `adaptive_segment_v1`, `crates/fgit-node/src/storage_maintenance/raptorq_repair.rs`) or peer replica strictly inside `quarantine/`, verifies the segment digest, Merkle footer, and every reconstructed object's native `GitOid` + `ObjectEnvelope` digest, and revalidates current `RepositoryAuthorityHead` and retention state before promoting the repaired segment into active storage.
2. **Explicit Repair Fan-Out Budget (enforced at compaction encode time — non-negotiable):**
   - **Maximum delta chain depth (`max_chain_depth`):** `50` (`delta_a_d50_deflate`) or `10` (`delta_a_d10_deflate`).
   - **Maximum transitive descendant fan-out per base object (`max_base_descendants`):** **`64` objects**. Once a base object's transitive delta tree reaches 64 dependent objects, the encoder MUST emit a fresh `Base` record for the next object in that group rather than attaching a 65th dependent. Losing any single base record therefore bounds blast radius to at most 64 dependent objects.
   - **Cross-segment repair fan-out (`max_cross_segment_fanout`):** **`0` external segments in v1** (guaranteed by A1.4 self-contained segments). Losing any single `.seg` file affects at most that one segment (`<= 4,096` Tier-1, `<= 1,024` Tier-2, or `<= 256` Tier-3 objects) and triggers zero cascading repairs in any other segment.
   - **Budget enforcement and revisit trigger:** compaction refuses to seal any segment violating `max_chain_depth`, `max_base_descendants`, or `cross_segment_dependencies = []`. If live repair campaigns in `frankengit-epic-zy8q.51` observe quarantine decode latency or symbol-custody overhead exceeding the ADR-0004 durability window, the profile is re-opened (falling back to `delta_a_d10_deflate` or tighter segment tiers).

### A1.6 Serving Reuse Rules (Git Pack Compatibility and Thin-Pack Safety)

Stored delta payloads use native Git pack-delta opcodes (`COPY`/`INSERT`, identical to `fgit-pack`) compressed with `fgit-deflate` (`zlib`), enabling direct wire reuse in `upload-pack` and `fg export` without re-running delta search (`63.66%` median direct reuse measured in `zy8q.50`: `63.51%` on `frankengit`, `70.93%` on `asupersync`), subject to four strict rules:

1. **Strict base-availability gate:** a stored compressed delta may be copied directly into an outgoing Git pack (`OBJ_OFS_DELTA` or `OBJ_REF_DELTA`) **only if** its `base_oid` is EITHER (a) already included earlier in the same outgoing pack, OR (b) present in the client's authenticated `have` closure **and** the client negotiated Git's `thin-pack` capability during protocol negotiation.
2. **Non-thin and standalone exports:** `fg export`, archival bundles, and `upload-pack` sessions where the client did **not** negotiate `thin-pack` MUST NEVER emit a delta whose base is outside the pack. For any boundary delta whose base is absent from the outgoing closure, the server reconstructs the object (with full OID verification per A1.3) and emits a fresh base or a fresh delta against an in-closure base.
3. **Wire chain-depth and integrity guarantees:** direct reuse preserves the outgoing pack's `<= 50` depth bound, checks the stored segment record's Merkle leaf and envelope commitment prior to emission, and must produce packs that pass `git fsck --strict` under pinned oracle `git 2.54.0`.
4. **Determinism (`AGENTS.md` §7):** for identical `RepositoryAuthorityHead`, `want`/`have` sets, and negotiated capability flags, pack object ordering and emitted bytes must be deterministic across repeated runs.

### A1.7 Relationship to `frankengit-root-doctrine-x2mv.4.87` and Impact on Bound Beads

**Foundation in `frankengit-root-doctrine-x2mv.4.87` (closed `2026-12-11` at `320c63b78`) and `frankengit-pc9g` (closed `2026-12-12` at `35d8f7172`):**

`x2mv.4.87` already implemented and verified the root-last compaction publication and anti-rollback substrate in `crates/fgit-object-fabric/src/local_compacted.rs` and `crates/fgit-node/src/storage_maintenance/compaction.rs`: `fgit-compaction` (`StagedCompaction::publish_async` -> `VisibleCompaction::confirm_durability` -> `DurableCompaction`), `compacted/<ns_hex>/` activation with `.activate-v1.lock`, `active.ptr`, monotonic `hwm.seq` fail-closed anti-rollback (`INV-012`), fenced loose-object reclamation (`reclaim_compacted_loose_objects_in`), and dynamic `compaction_toolchain_identity()`. `pc9g` added content-addressed whole-object ingest microsegments (`segments/<ns_hex>/*.seg`, `crates/fgit-object-fabric/src/local_segments.rs`).

`frankengit-epic-zy8q.51` builds directly on top of that exact publication, activation, anti-rollback, and reclamation spine — replacing the interim uncompressed compacted segments (Tier 1 `<= 64 KiB`, Tier 2 `<= 4 MiB`, `> 4 MiB DocumentedDrop`) with compressed `DUR-025` delta segments across Tiers 1–3, and draining/reclaiming `pc9g` Tier-0 ingest batch microsegments alongside loose files after durable activation.

**Explicit impact on the five beads bound by ADR-0004 (all five are closed; none are reopened, and all compatibility invariants remain binding on `frankengit-epic-zy8q.51`):**

1. **`frankengit-fg020-microsegment-kj9` (closed — `DUR-016` envelope and deterministic microsegment):** unchanged for `DUR-016` whole-object envelopes and Tier-0 ingest microsegments (`pc9g`). `zy8q.51` adds versioned `DUR-025` delta segment decoding alongside `DUR-016` without breaking backward reads of existing `DUR-016` `.seg` files.
2. **`frankengit-fg020b-microsegment-evidence-664` (closed — microsegment adversarial corpus and economics):** historical whole-object microsegment evidence stays intact; `zy8q.51` extends adversarial testing to `DUR-025` delta-specific faults (corrupt delta instructions, cycle/depth `> 50`, truncated `fgit-deflate`, decompression/reconstruction length bombs, mismatched SHA-1/SHA-256 base domains) and re-runs the 12-repository amplification ladder.
3. **`frankengit-fg079-compaction-protocol-8v5g` (closed — decision-log and segment compaction protocol):** state-machine and publication contracts (`StagedCompaction`, `VisibleCompaction`, `DurableCompaction`, `LogicalEquivalenceProof`, `SourceOutputTotalityMap`) remain unchanged. `zy8q.51` adds the `delta_a_d50_deflate` / `delta_a_d10_deflate` `CompactionProfile` variants and extends compaction eligibility from `<= 4 MiB` to Tier 3 (`<= 64 MiB` compressed).
4. **`frankengit-fg077a-raptorq-microsegment-checkpoint-ko1i` (closed — RaptorQ protection for microsegments and checkpoints; extended by `frankengit-fg077-raptorq-permeation-2zav.1`):** existing `DUR-016` / `DUR-002` protection stays intact; `zy8q.51` integrates `DUR-025` Tier-1/Tier-2 (`<= 16 MiB`) segments into `adaptive_segment_v1` protection, defines bounded RaptorQ striping or explicit external custody for Tier-3 (`<= 64 MiB`) segments consistent with `NEG-049`, and proves quarantine recovery of a lost delta segment.
5. **`frankengit-fg032a-search-impl-koh` (closed — lexical/symbol indexing, segments, progressive protocol):** zero search-index schema or protocol changes. Search indexing consumes verified object bytes through `LocalFilesystemFabric`'s read API, which transparently reconstructs and OID-verifies `DUR-025` objects; `zy8q.51` validates that indexing latency and memory stay bounded over delta-backed storage.

### A1.8 Re-Encode, Rollback (`whole <-> delta`), and Interrupted-Resume Procedure

Because logical object identities (`InternalObjectId`, native SHA-1/SHA-256 `GitOid`) and canonical repository state are invariant across physical layouts, both forward migration and rollback execute as root-last compaction generations:

1. **Forward re-encode (`interim_whole -> delta_a_d50_deflate`):**
   - Enumerates live objects from the authenticated `RepositoryAuthorityHead` basis (reading loose `DUR-001`, Tier-0 `DUR-016` batch microsegments, and any active whole `compacted/` segments).
   - Delta-encodes partitions under bounded `max_window_bytes` into staged `DUR-025` `.seg` files in `staging/`, verifying 100% full reconstruction and native `GitOid` parity before staging completion.
   - Publishes root-last (`StagedCompaction::publish_async`), confirms durability (`fsync` segments, manifests, descriptor, directories), and atomically advances `active.ptr` + `hwm.seq` under `.activate-v1.lock`.
   - Reclaims superseded loose / batch / old compacted segments only after activation succeeds and fresh readback from the new generation passes under GC fence + async authority revalidation.
2. **Rollback (`delta_a_d50_deflate -> interim_whole`):**
   - **Never** rewinds `hwm.seq` or reverts `active.ptr` to an older sequence number (doing so violates anti-rollback `INV-012` and must fail closed).
   - Instead, rollback executes a **forward-monotone compaction generation (`sequence + 1`)** that reconstructs and OID-verifies every live object from the active `DUR-025` generation, writes immutable whole-object `DUR-016`/`DUR-002` segments, publishes root-last, confirms durability, advances `active.ptr` + `hwm.seq`, and only then reclaims the superseded `DUR-025` segments.
3. **Interrupted-resume procedure:**
   - Re-encoding persists a checksummed checkpoint cursor under `maintenance/` recording `target_profile`, `basis_authority_head`, completed partition keys with their synced staged `.seg` `SegmentManifestId` digests, and remaining partitions.
   - **Interruption before authority publication (`AfterSegmentWriteBeforePublish`):** the previously active generation remains untouched and fully readable. Resuming validates already-staged immutable `.seg` files against their recorded digests and continues from the remaining partitions; aborting or switching target profile cleans unreferenced staging files safely through `sweep_abandoned_staging` under live custody checks.
   - **Interruption after authority publication, before pointer activation (`AfterAuthorityPublishBeforePointer`):** all segments and manifests referenced by the committed successor `RepositoryAuthorityHead` are already durable on disk. Recovery re-verifies the committed generation's manifests and segments and completes `active.ptr` + `hwm.seq` activation atomically without re-encoding.

### A1.9 Remaining Evidence Required from `frankengit-epic-zy8q.51` and Explicit Non-Claims

This amendment selects the target encoding and physical contract so `frankengit-epic-zy8q.51` builds against one written architecture decision. Before `frankengit-epic-zy8q.51` or Exit Test CG2b (`frankengit-epic-zy8q.13`) may claim completion, the implementation epic must still deliver:

1. **Live amplification-ladder evidence (Ruling Condition 1 — binding revisit trigger from `frankengit-epic-zy8q.52 comment 6948` / `comment 6950`):** run the live 12-repository ladder with **both** mandatory production constraints enforced — the `64`-descendant-per-base cap (A1.5, unmeasured in the prototype) and self-contained tier segments with zero cross-segment bases (A1.4.2; the prototype instead used 128-object chunk-split boundary bases in groups over 16 MiB) — and report per-class `A_obj` side-by-side with the prototype numbers alongside live `A_total <= 5.0x` (median across all 12 ladder repositories and across agent-written repositories) with raw samples, tails, and A-A control. **Revisit trigger:** if `delta_a_d50_deflate` under both enforced production constraints misses live `A_obj <= 2.0x` on `frankengit` or `asupersync`, or loses the 4/4 ADR-0004 class result against `delta_a_d10_deflate`, the profile is re-opened (in addition to A1.5's repair-latency trigger).
2. **End-to-end Git identity equivalence:** byte-for-byte identical refs and objects across `fg export` and stock full clone before and after re-encode on all in-profile ladder repositories plus `frankengit` and `asupersync`, passing pinned `git 2.54.0` `git fsck --strict`.
3. **Live clone and serving-latency performance with A-A control (Ruling Condition 2 from `frankengit-epic-zy8q.52 comment 6948`):** measure live clone throughput against the recorded baselines of `frankengit-1tl9` (`146.552 s` wall / `117.49 s` server CPU on the `5,349,966,674 B` corpus at `40519591`) and `frankengit-s1sk` (`8,288 MiB`, `69,155` objects refused at `62b09bd15`), **and** report live serving latency — cold `upload-pack` and per-object read `p99` — with an A-A control, explicitly tracking the accepted ~20x storage reduction vs cold single-object reconstruction latency trade-off (median cold `p99` `1.29 ms -> 7.25 ms`; `3.2 s` on `asupersync`'s 32–49 MiB blobs).
4. **Crash, anti-rollback, and quarantine-repair drills:** deterministic crash-point tests at every publication epoch (`staged`, `visible`, `durable`), an anti-rollback fail-closed test where a corrupt newest generation refuses rather than rolling back, and a quarantine repair drill rebuilding a lost base/segment with all original commitments verified.
5. **Measured repair fan-out and GC cost:** live repair fan-out (verifying `<= 64` descendants per base and `0` cross-segment fan-out) and live GC mark/re-base/sweep costs across candidate boundaries, plus replayable four-corpus trace artifacts (extending [`docs/evidence/amplification-ladder-2026-12-10.ndjson`](evidence/amplification-ladder-2026-12-10.ndjson) and [`docs/evidence/delta-storage-prototype-2026-12-10.ndjson`](evidence/delta-storage-prototype-2026-12-10.ndjson)).
6. **Bidirectional re-encode and interrupted-resume demonstration:** live `whole -> delta -> whole` transitions on a populated repository, including a mid-flight interruption and clean resume.

#### Amendment 1 Non-Claims

- **No store implementation code:** this amendment adds zero runtime or storage code and makes no claim that `asupersync A_obj <= 2.0x`, CG2b `A_total <= 5.0x`, or production clone speedup is implemented today.
- **Offline prototype scope:** the `5143ff2911fb33fc573ac39f947cc95040762e26` prototype measures `A_obj`, reconstruction tails, metadata overhead, and theoretical clone delta reuse offline on one 64-core x86_64 Linux host; live `A_total`, bounded compaction RSS, live repair fan-out, and GC cost remain open obligations of `frankengit-epic-zy8q.51`.
- **SHA-1 ladder corpus:** all 12 public ladder repositories are SHA-1; SHA-256 delta encoding and corruption rejection were verified in unit tests in `frankengit-epic-zy8q.50` and must be verified end-to-end on durable `DUR-025` segments in `frankengit-epic-zy8q.51`.
- **Scope of independent acceptance:** Amendment 1 was independently accepted on `2026-12-13` by `PlumMink` (`frankengit-epic-zy8q.52 comment 6948`, clarification `comment 6950`, reversible by the repository owner). That ruling accepts the recorded prototype measurements and the written design under the two binding conditions above; it does not attest an implementation.
