# ADR-0019: Clustered AuthorityStore Backend Evaluation and `fgit-authorityd` Vertical Slice (Plan §47 D2)

- **Status:** proposed for owner ratification (implemented vertical slice under `frankengit-rs36`, Risk R3 fallback)
- **Date:** 2026-12-19
- **Decision owners:** Repository owner (evaluation & vertical slice implemented by `AntigravityBridge` for `frankengit-rs36`)
- **Scope:** multi-node clustered `AuthorityStore` / `AsyncAuthorityStore` backend for hosted and HA deployments (`crates/fgit-authorityd/`, wired behind `AsyncAuthorityStore` in `crates/fgit-node/`)
- **Binds:** `frankengit-rs36`, `frankengit-k1hfq`, `frankengit-zyut`, `frankengit-fg036-distributed-ejy`, `frankengit-fg065-hosted-ops-fsai`, Plan §14, Plan §47 Decision D2, Plan §49 DoD 20
- **Spec sections:** [`AGENTS.md`](../AGENTS.md) §§3.1–3.3, 4, 5.1–5.5, 16.1; [`docs/NORMATIVE_PROTOCOL_CONTRACTS.md`](NORMATIVE_PROTOCOL_CONTRACTS.md) §§4, 5.2, 8.3, 14; [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) §§1–3, 5, 8; [`VERIFY_SPEC.md`](../VERIFY_SPEC.md) §7

## Context

Single-node embedded deployments of FrankenGit run canonical repository authority over `FsqliteAuthorityStore` (`crates/fgit-authority-fsqlite`), which implements both synchronous [`AuthorityStore`](../crates/fgit-authority/src/contract.rs) and asynchronous [`AsyncAuthorityStore`](../crates/fgit-authority/src/async_contract.rs) with all-or-nothing [`publish_head_with_outcomes`](../crates/fgit-authority/src/async_contract.rs) (NPC §5.2).

Hosted and multi-node deployments require a clustered `AuthorityStore` backend (Plan §47 Decision D2; Risk R3) that preserves the **exact same canonical authority semantics** without forking state-machine rules, without introducing a second database competing with the authority-head decision stream, and without violating FrankenGit's non-negotiable construction rules:

1. **Pure Rust & `#![forbid(unsafe_code)]`** in all first-party crates, zero C/C++/Go FFI or native links ([`AGENTS.md`](../AGENTS.md) §3.1).
2. **One async runtime (`asupersync`)** — zero Tokio, async-std, smol, or transitive alternate runtime ([`AGENTS.md`](../AGENTS.md) §3.2).
3. **Closed dependency universe** — zero ad-hoc external crates for consensus or RPC ([`AGENTS.md`](../AGENTS.md) §3.3).
4. **Full `AuthorityStore` + `AsyncAuthorityStore` conformance** (`AC-01` through `AC-20` in [`crates/fgit-authority/src/suite.rs`](../crates/fgit-authority/src/suite.rs)):
   - strong `put_if_absent` (complete-or-absent immutable bodies);
   - linearizable exact-predecessor `compare_exchange_head` with unique, non-content-derived ABA-safe `AuthorityVersionToken`s;
   - atomic single-linearization-point `publish_head_with_outcomes` (replacing the head and inserting every outcome key in one indivisible decision, or mutating zero slots);
   - strict monotone `HeadGeneration` and explicit `HigherAcknowledgedRootUnresolved` anti-rollback enforcement ([`AGENTS.md`](../AGENTS.md) §5.5);
   - explicit `Staged -> Visible -> Durable` publication epochs ([`AGENTS.md`](../AGENTS.md) §5.4);
   - faithful `AuthorityFailure::Ambiguous` reporting on mid-flight disconnect or cancellation rather than false-negative refusal (NPC §14).

## Candidates Evaluated

### Candidate A: Owned Pure-Rust Replicated Consensus Service (`crates/fgit-authorityd`) — **SELECTED**

- **Design:** A small, auditable, `#![forbid(unsafe_code)]` L2 crate (`crates/fgit-authorityd`) adding **zero new external dependencies** (reusing only workspace `asupersync`, `fgit-authority`, `fgit-codec`, `fgit-crypto`, and `fgit-types`).
  - Replicates every `AuthorityStore` mutation (`PutIfAbsent`, `InitializeHead`, `CompareExchangeHead`, `PublishHeadWithOutcomes`) plus Raft Figure-8 election `NoOp` barriers through a deterministic SHA-256-checksummed append-only WAL (`log.fgad`) and atomic `fsync`-persisted metadata (`meta.fgad`) across `>= 3` replicas.
  - Enforces strict term/epoch leader fencing, majority quorum ReadIndex barriers before linearizable reads, majority quorum WAL `fsync` before acknowledging writes (`Staged -> Visible -> Durable`), and monotonic `highest_acked_generations` persistence (`HigherAcknowledgedRootUnresolved` fail-closed anti-rollback).
  - Derives ABA-safe `AuthorityVersionToken`s deterministically from `SHA-256("frankengit/authorityd/token/v1\0" || instance_id || log_term || log_index || token_seq)` so every replica and every newly elected leader authenticates receipts minted by any prior leader identically without wall-clock or RNG divergence.
  - Implements both `AuthorityStore` and `AsyncAuthorityStore<Context = asupersync::Cx>` on `ClusteredAuthorityStore`, with automatic leader discovery and failover on node crash (`SIGKILL`) or network partition.
- **Assessment against D2 criteria:**
  - **Single-linearization-point `publish_head_with_outcomes`:** **PASS.** One committed log entry validates every outcome key against existing state and intra-batch duplicates before mutating any slot, then atomically applies all outcomes and head replacement identically on every replica.
  - **Split-brain fencing & quorum loss:** **PASS.** An isolated minority leader verifies quorum BEFORE staging and fails closed with `AuthorityRefusal::Unavailable`; stale reads are fenced by ReadIndex quorum confirmation and current-term commit check; partitioned leaders stepping down on higher term reject stale appends.
  - **Pure Rust / Asupersync / Zero new deps:** **PASS.** `#![forbid(unsafe_code)]`, zero FFI, zero Tokio, zero new external packages in `Cargo.lock`.
  - **Local reproducibility:** **PASS.** Runs as standalone `fgit-authorityd` processes over loopback TCP with zero cloud or hosted-service dependency.
  - **Tail latency profile:** Local 3-node loopback quorum round-trip is bounded by 1 leader WAL `fsync` + 1 parallel follower `AppendEntries` RTT + follower WAL `fsync` (single-digit milliseconds on NVMe, deterministic under fault injection).

### Candidate B: Pure-Rust Object-Store Conditional-PUT (`If-Match`) Authority — **REJECTED for primary authority**

- **Design:** Store each immutable slot and each head key as an S3/R2/GCS object and implement `compare_exchange_head` via HTTP conditional PUT (`If-Match: <etag>`).
- **Why rejected for primary `AuthorityStore`:**
  1. **Cannot implement single-linearization-point `publish_head_with_outcomes` (NPC §5.2):** Object stores offer per-key conditional PUT, not multi-key atomic transactions spanning both the repository head key and arbitrary `outcome/<tx_id>` keys. Emulating multi-key publication with staged objects + head CAS re-opens partial-visibility windows and violates the `publish_head_with_outcomes` single-commit contract when outcome keys conflict with the head transition.
  2. **ETag / ABA token semantics vary across object-store implementations:** Content-derived MD5/SHA ETags fail `AC-10` (ABA byte-identical restore) unless wrapped in an extra sidecar version manifest, which itself cannot execute multi-key CAS atomically.
  3. **TLS admission blocker (`TlsTransportNotAdmitted`):** `crates/fgit-object-store/src/lib.rs:184` currently refuses outbound HTTPS until a pure-Rust TLS client satisfying `AGENTS.md §3.1` is registry-admitted.
  4. **Higher p99 write latency & hosted-service dependence:** Cloud object-store conditional PUTs carry 30–150 ms cross-AZ tails and break local reproducibility ([`AGENTS.md`](../AGENTS.md) §1).
- **Retained role:** Object stores remain valid exclusively for **immutable content-addressed object/segment/bundle storage** (outside the authority CAS critical path), never as primary multi-key authority head storage.

### Candidate C: External Consensus / KV Engines (`etcd`, `FoundationDB`, `TiKV`, `PostgreSQL`/`libpq`, `openraft`/`raft-rs`) — **REJECTED**

- **Why rejected:**
  - `FoundationDB` and `libpq` require native C/C++ client libraries (violates [`AGENTS.md`](../AGENTS.md) §3.1).
  - `etcd` and `TiKV` require gRPC/protobuf + Tokio runtimes or external Go/C++ processes outside FrankenGit's closed pure-Rust dependency universe (violates [`AGENTS.md`](../AGENTS.md) §§3.2–3.3).
  - External Rust Raft crates (`openraft`, `tikv/raft-rs`) pull Tokio/prost/serde graphs and still require FrankenGit to own the deterministic `AuthorityStore` state machine, WAL framing, and anti-rollback floor anyway.

## Decision

1. **Adopt Candidate A (`crates/fgit-authorityd`)** as the Plan §47 D2 clustered `AuthorityStore` / `AsyncAuthorityStore` backend (Risk R3 fallback realized as a final-abstraction vertical slice).
2. **Preserve one unified authority abstraction in `crates/fgit-node`:** Node canonical publication, `publish_head_with_outcomes`, and RCR replay run generically over `AsyncAuthorityStore<Context = asupersync::Cx>` (see `crates/fgit-node/src/clustered_authority.rs`), proving byte-for-byte RCR replay equivalence between single-node `FsqliteAuthorityStore` and 3-node clustered `ClusteredAuthorityStore` across both SHA-1 and SHA-256 object formats.
3. **Preserve `registries/crate_layers.tsv` layering:** `fgit-authorityd` resides at layer `L2` (allowed deps `L0,L1,L2`, matching `fgit-authority-fsqlite`), allowing `fgit-node` (`L4`) to compose both embedded and clustered backends without circular dependencies.
4. **Preserve clean upgrade and rollback boundaries:** Because `fgit-authorityd` implements the exact `AuthorityStore` / `AsyncAuthorityStore` traits without inventing custom canonical body formats, repositories can migrate between `FsqliteAuthorityStore` and `ClusteredAuthorityStore` by replaying canonical heads and immutable decision batches under `fgit-authority::outcome` without rewriting Git object identities or RCR schemas.

## Verification Obligations

This ADR is backed by executable verification artifacts (no prose-only claims):

1. **Shared conformance suite (`AC-01`..`AC-20`):** `crates/fgit-authorityd/tests/cluster_cas_unit.rs` runs unmodified `fgit_authority::suite::run_authority_conformance` against a live 3-node `fgit-authorityd` cluster.
2. **Term fencing, split-brain, quorum loss, anti-rollback, and RCR equivalence:** `crates/fgit-authorityd/tests/cluster_cas_unit.rs` proves isolated minority leader refusal, surviving majority election in higher term, healing step-down/catchup, 1-of-3 minority fail-closed refusal, `HigherAcknowledgedRootUnresolved` refusal, atomic `publish_head_with_outcomes` rollback on conflicting outcome keys, and exact RCR replay equivalence vs `FsqliteAuthorityStore` in both SHA-1 and SHA-256.
3. **Multi-process `SIGKILL` leader failover chaos:** `crates/fgit-authorityd/tests/cluster_failover_chaos.rs` spawns 3 real `fgit-authorityd` OS processes, executes concurrent SHA-1 & SHA-256 commits, kills the active leader with `SIGKILL` mid-flight, and proves automatic election, zero lost committed decisions, zero split-brain, leader restart catchup, and clean drain.
4. **Live multi-node cluster E2E suite:** `scripts/e2e/suites/authority/authorityd_cluster.sh` launches 3 real `fgit-authorityd` processes plus 2 live `fg serve-http` nodes across SHA-1 and SHA-256, drives concurrent Git pushes + forge writes + clustered RCR head transitions, kills the active `fgit-authorityd` leader mid-flight, and verifies failover, zero lost decisions, `fg doctor` / `fg fsck` integrity parity, and clean drain with zero orphan processes.

## Explicit Non-Claims and Applicability Limits

- **Log compaction / snapshotting & dynamic joint-consensus membership changes** are deferred to follow-on clustered scale beads (`frankengit-k1hfq` Merkle-interval anti-entropy and multi-region placement beads); this vertical slice covers static `>= 3`-node consensus groups with durable SHA-256-checksummed WAL replay.
- **Mutual TLS between cluster peers** is NOT claimed by this vertical slice while `TlsTransportNotAdmitted` holds (`ADR-0018`); non-loopback cluster peer networks MUST run inside an operator-authenticated private mesh or admitted transport boundary until pure-Rust TLS is registry-admitted (`frankengit-root-doctrine-x2mv.4.30`).
- **Multi-region WAN tail-latency SLOs** are NOT claimed from local loopback tests; loopback verification proves protocol safety, linearizability, split-brain fencing, crash recovery, and RCR equivalence, not WAN RTT economics.
- **Licensing** remains `LicenseRef-MIT-OpenAI-Anthropic-Rider` (`osi-approved: no`; see [`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)).
