# ADR-0018: External Product-Plane Profile, Closed Component List, and Zero-Authority Boundary

- **Status:** accepted (owner ruling `2026-12-09`, `frankengit-epic-zy8q.1 comment 6493`; reversible by the repository owner)
- **Date:** 2026-12-09
- **Decision owners:** Repository owner (recorded by `PlumMink` on `frankengit-epic-zy8q.1`, codified by `frankengit-epic-zy8q.76`)
- **Scope:** hosted and self-hosted product plane outside `fg` (`web/worker.js`, `web/src/viewer/*`, and small companion services)
- **Binds:** `frankengit-epic-zy8q.1`, `frankengit-epic-zy8q.25`, `frankengit-epic-zy8q.36`, `frankengit-epic-zy8q.43`, `frankengit-epic-zy8q.68`, `frankengit-epic-zy8q.76`, `frankengit-epic-zy8q.77`, `frankengit-sbmj`, and `frankengit-root-doctrine-x2mv.4.14` (D10)
- **Spec sections:** [`AGENTS.md`](../AGENTS.md) §§3.1–3.3, 5.1, 15; [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) §§1, 2.3, 8.1, 8.2; [`registries/dependency_policy.tsv`](../registries/dependency_policy.tsv) (`DEP-266`, `DEP-267`)

## Context

`fg` has no admitted TLS client: `crates/fgit-object-store/src/lib.rs:184` returns `TransportSetupRefusal::TlsTransportNotAdmitted`, `Cargo.lock` contains no TLS crate, and Asupersync's `tls` feature depends on `ring`, which [`AGENTS.md`](../AGENTS.md) §3.1 and the dependency constitution forbid. Under those rules, `fg` cannot make outbound HTTPS requests (to GitHub OAuth, transactional email providers, billing providers, identity providers, or off-site object storage) until a pure-Rust TLS client satisfying the constitution is admitted.

Without an explicit, closed boundary, outbound and browser-facing commercial features would either stay completely blocked or drift into ad-hoc external scripts that silently accumulate repository authority or pull foreign runtimes into `fg`. On `2026-12-09`, the repository owner ruled `frankengit-epic-zy8q.1` to ratify a bounded external product plane outside `fg` with a closed component list, a strict zero-authority contract, explicit limits on stock `git`, a defined replacement path, and a hard stop condition.

## Decision

### 1. Closed component list

The external product plane (the `frankengit.com` Cloudflare Worker in `web/`, Bun page-generation/operator scripts, and small companion services) is ratified as one documented profile whose **closed** component list is exactly these eight components:

1. **GitHub OAuth sign-in** with sessions handed to `fg` as principals;
2. **the transactional email sender**;
3. **the GitHub migration-archive fetcher and its host-side placer**;
4. **the billing control plane** that signs capacity entitlements;
5. **the hosted SSO broker and its SCIM 2.0 endpoint** (`frankengit-epic-zy8q.43`);
6. **the signed-in account-settings and import pages** (`frankengit-epic-zy8q.68`, `frankengit-epic-zy8q.36`);
7. **the off-site backup copier**;
8. **the fetcher of edge and identity-provider public keys** for self-hosted SSO.

No other component is ratified by this ADR.

### 2. Zero-authority and single-channel contract

- Every component in the product plane hands `fg` **only** typed intents, short-lived signed assertions, or files staged on local disk, over the one authenticated channel defined by `frankengit-epic-zy8q.25`.
- **No component writes repository state or holds repository authority.** Only successful conditional replacement of the exact predecessor `RepositoryAuthorityHead` inside `fg` publishes canonical repository state ([`AGENTS.md`](../AGENTS.md) §5.1).
- `fg` itself stays free of TLS (see [`DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md#81-non-local-serving-profiles-and-tls-boundary)) and free of stock `git` in all production paths ([`AGENTS.md`](../AGENTS.md) §3.1).
- The runtimes backing the product plane — Cloudflare Workers (`DEP-266`, `web/worker.js`, `web/wrangler.jsonc`) and Bun (`DEP-267`, `web/src/viewer/*`, `web/src/build.ts`, `web/scripts/*`) — are recorded in [`registries/dependency_policy.tsv`](../registries/dependency_policy.tsv) with `scope = plane_only` and `decision = external_tool`, and `fgit-registry-check` refuses any first-party crate `Cargo.toml` or `build.rs` that references them (`frankengit-epic-zy8q.77`).

### 3. Explicit exclusions: stock `git`, JavaScript importers, and generated pages

- **Stock `git` and JavaScript importers:** operator-side stock `git` and the existing JavaScript importers may run **only** in owner-operated, non-custodial trial migrations in which GitHub stays the system of record. They may run in **no production path**, and never over repositories imported by third parties.
- **Generated forge pages:** page generation moves to the forge source API (`frankengit-sbmj`, raised from P3 to P1 under `frankengit-epic-zy8q.1` Question 3) before the hosted service generates pages for any repository imported by someone other than the owner.

### 4. Replacement path

This profile is a bounded accommodation to the absence of an admitted pure-Rust TLS client, not a permanent split of authority. Any component in the closed list above may move inside `fg` once a pure-Rust TLS client satisfying [`AGENTS.md`](../AGENTS.md) §§3.1–3.3 and [`DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) §7 is registry-admitted (tracked under `frankengit-root-doctrine-x2mv.4.30`).

### 5. Stop condition

Work **must stop and escalate for a new owner ruling** ([`AGENTS.md`](../AGENTS.md) §15) before:

- adding any component outside the eight-component closed list above;
- allowing any plane component to write repository state, move refs, bypass `fg` admission, or hold repository authority;
- running stock `git` or the JavaScript importers in any production path or over any repository where GitHub is not the owner-operated, non-custodial system of record;
- linking or invoking any plane runtime (`DEP-266`, `DEP-267`) from a first-party Rust crate or build script.

## Non-claims

This ADR does not admit a TLS library into `Cargo.lock`, does not grant authentication trust to forwarded headers (which never authenticate; `crates/fgit-cli/src/smart_http_server.rs:389-391`), and does not relax any canonical-state, memory-safety, or dependency-admission rule for `fg`.
