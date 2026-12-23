# Single-Node Security Overview

This document summarizes the verified security architecture, memory-safety
boundaries, serving constraints, non-claims, and artifact verification workflow
of FrankenGit's ratified single-node, single-tenant release profile
(`frankengit-epic-zy8q.2`, `frankengit-epic-zy8q.56`, `frankengit-epic-zy8q.74`).

## 1. Pure-Rust memory-safety boundary and dependency constitution

- **First-party `#![forbid(unsafe_code)]`:** Every first-party crate under
  `crates/` and `tools/` carries `#![forbid(unsafe_code)]`. No raw-pointer
  shortcuts, inline assembly, FFI shims, or foreign VCS engines (`git`,
  `libgit2`, JGit, Dulwich) are permitted in production paths.
- **Single async runtime:** Asupersync is the sole async runtime; structured
  cancellation follows request -> drain -> finalize with typed obligations.
- **Closed dependency universe:** Every external crate is ledgered in
  [`registries/dependency_policy.tsv`](../registries/dependency_policy.tsv) and
  checked by [`tools/registry-check/src/main.rs`](../tools/registry-check/src/main.rs)
  under [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md).
- **Single ledgered transitive native-assembly carve-out (Owner Decision OD-4):**
  Ratified on 2026-11-11 and audited in
  [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md)
  §5 and `NEG-046`: `fsqlite-core 0.4.13 -> stacker 0.1.25 -> psm 0.1.32`
  (`DEP-262`) assembles its architecture-specific stack-pointer probe stub
  `psm_s` via `cc 1.4.3` (`DEP-182`). No other C/C++ or assembly build artifact
  is admitted into `fg`.

## 2. Canonical authority and quarantine invariants

- **Single authority head:** Only conditional compare-and-exchange of the exact
  predecessor `RepositoryAuthorityHead` publishes repository state. Indexes,
  projections, caches, and routing catalogs are derived hints and never grant
  access or override canonical truth
  ([`docs/NORMATIVE_PROTOCOL_CONTRACTS.md`](NORMATIVE_PROTOCOL_CONTRACTS.md)).
- **Bounded quarantine before admission:** Incoming pack streams, objects,
  deltas, pkt-line framing, HTTP heads (64-field ceiling), and file inputs are
  validated against finite size, entry, edge, and depth budgets in quarantine
  before any ref or forge event publishes.
- **Typed refusal over silent fallback:** Unsupported protocol options, budget
  exhaustion, stale pins, missing credentials, and corrupted bytes fail closed
  with typed refusals and never silently fall back to older roots or external
  binaries.
- **Single-node power-cut durability semantics (`NORMATIVE_PROTOCOL_CONTRACTS.md` §9.1):**
  Every writable `FsqliteAuthorityStore` connection runs `PRAGMA synchronous = FULL`
  from its first statement. When `fg` acknowledges (`ok` / HTTP `200`) a Git push,
  merge, branch deletion, PR approval, token/credential revocation, or `fg agent settle`
  acknowledgement, the authority WAL (and, for `fg agent settle`, the effect journal)
  has been `fsync`/`fdatasync`'d to local disk, first-opener `-shm` rebuild (`owayu`)
  preserves WAL recovery on restart, and `fsqlite 0.4.13` (`iq68j`) syncs the WAL
  before checkpoint database writes. A revoked token therefore stays revoked across
  a sudden power cut. If a WAL sync fails at `COMMIT`, `fg` reports an unknown
  outcome (`outcome_unknown` / HTTP `503`), taints and tears down that connection
  without checkpointing, and requires retrying with the same idempotency key so
  reconciliation yields at most one canonical decision. Single-node WAL sync does
  not claim multi-node replication (`NEG-023`).

## 3. Threat-model summary

The full threat model lives in
[`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md). Core controls for a
single-node deployment include:

- **Explicit credentials and scoped grants:** Git Smart HTTP authenticates via
  `Authorization: Bearer <64-hex>` or HTTP Basic token-as-password; native APIs
  require explicit Bearer credentials only and refuse ambient Basic auth.
  Credentials are stored as SHA-256 digests in private (`0600`, no-symlink)
  files, and scopes are non-implied (`read`, `receive`, `source_read`, etc.).
- **Cross-site protection:** Non-GET/HEAD requests with browser `Origin` or
  `Sec-Fetch-Site` headers must match the listener's own loopback origin or the
  explicitly configured `--trusted-origin`; forwarded identity headers never
  convey authority.
- **Authorization before disclosure:** Hidden/private refs, search indexes,
  pull-request diffs, notifications, and artifacts filter against current
  authenticated grants before disclosing any bytes or counts.
- **Private-file custody:** Secrets, credentials, stop files, and display-only
  entitlement files (`docs/ENTITLEMENT_FILE.md`) open with
  `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK` and verify `(dev, ino)`
  identity and `0600` permissions before reading within hard byte ceilings.

## 4. Supported serving profiles and non-claims

`fg serve-http` binds numeric loopback addresses only and refuses non-loopback
plaintext listeners (`crates/fgit-cli/src/smart_http_server.rs:474-475`). See
[`docs/SERVING_PROFILES.md`](SERVING_PROFILES.md) for worked configurations of:

- **Profile 1 (implemented):** Cloudflare Tunnel terminating TLS and forwarding
  to loopback.
- **Profile 2 (implemented):** On-host TLS proxy (Caddy/nginx) forwarding to
  loopback.
- **Profile 3 and isolation-only mode (planned, `frankengit-epic-zy8q.58`):**
  Private-interface listener behind an authenticated proxy or firewall-isolated
  load balancer; not yet implemented in current `fg`.

### Explicit non-claims

This single-node, single-tenant profile makes **no claim** for:

- distributed multi-node operation or partition/region-loss recovery
  (`frankengit-fg036b-distributed-faults-3ab`);
- networked ATP-Git (`frankengit-root-doctrine-x2mv.4.88`);
- Git LFS (`frankengit-fg053-lfs-i3h`);
- multi-tenant / cross-tenant isolation
  (`frankengit-fg071-cross-tenant-oracle-nrpg`);
- native TLS termination inside `fg` (`frankengit-root-doctrine-x2mv.4.30`);
- untrusted hostile CI runners outside the explicit `--workflow-trusted-local`
  host-user trust boundary.

## 5. Verifying DSR release artifacts (`FG-035`)

FrankenGit releases are built and signed locally via Doodlestein Self-Releaser
(DSR, `frankengit-fg035-dsr-release-crz`) — never GitHub Actions. Once the
first single-node release cuts and the offline Ed25519 release-signing key
fingerprint is pinned in [`SECURITY.md`](../SECURITY.md), operators verify a
downloaded release bundle before installing:

1. **Checksums:** Verify archive and binary digests against the signed
   `SHA256SUMS` manifest (`sha256sum -c SHA256SUMS`).
2. **Ed25519 signature (`minisign`):** Verify the detached `minisign` Ed25519
   signature on `SHA256SUMS` against the public key pinned in
   [`SECURITY.md`](../SECURITY.md) (`minisign -Vm SHA256SUMS -P <pinned public key>`).
   Refuse any archive whose signature fails or names an unpinned key.
3. **SBOM and provenance:** Inspect the accompanying CycloneDX/SPDX SBOM and
   DSR build provenance attestation to confirm the commit SHA, dated nightly
   toolchain (`rust-toolchain.toml`), target triple, and zero unadmitted native
   dependencies outside OD-4.
4. **Local verification lane:** Run `./scripts/verify.sh constitution` and
   `./scripts/license_gate.sh` on the matching source tag when building from
   source.

## 6. Licence

FrankenGit is licensed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` (the MIT
licence plus the OpenAI/Anthropic rider). Because the rider withholds rights
from named parties, FrankenGit is **not** OSI-approved open source. See
[`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md).
