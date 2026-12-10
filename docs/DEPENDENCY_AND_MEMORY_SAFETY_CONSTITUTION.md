# FrankenGit Dependency and Memory-Safety Constitution

**Status:** normative constitution  
**Version:** 1.2  
**Last revised:** 2026-12-09

FrankenGit is a clean-room, pure-Rust implementation of Git hosting and forge semantics. It does not wrap the C Git implementation, `libgit2`, JGit, Dulwich, or another production Git engine. It does not link C/C++ libraries through FFI to obtain protocol, packfile, diff, compression, storage, TLS, database, or sandbox behavior. Existing Git implementations are permitted only as separately executed differential oracles inside conformance lanes; they never enter a FrankenGit production process or define an internal data structure by ABI accident.

This constitution makes dependency restraint and memory safety architectural properties rather than aspirations.

## 1. Non-negotiable rules

1. Every first-party Rust crate MUST declare `#![forbid(unsafe_code)]`.
2. No first-party crate may relax that lint through a local override.
3. No production feature may depend on a C or C++ library, a system `libgit2`, a dynamically loaded Git implementation, or a subprocess invocation of `git`.
4. Git’s observable formats and protocols are implemented from public specifications, source-derived behavioral analysis, and differential conformance—not by translating C control flow line by line.
5. Asupersync is the only async runtime. Tokio, async-std, smol, glommio, monoio, and hidden Tokio-bearing SDKs are prohibited from the production graph.
6. FrankenSuite crates are preferred over parallel local substitutes when their contract and evidence level fit the need.
7. A dependency is admitted for a capability, not for convenience. Every admitted non-Franken dependency has one registry row, one owner, one removal cost, one security review, and one reason a smaller in-tree implementation is not superior.
8. Empty crates, placeholder modules, and abstractions that merely rename an external dependency are prohibited.
9. The scalar, portable, safe-Rust implementation is the correctness oracle for every optimized path.
10. Performance work may alter representation or algorithm, but never memory-safety posture or the declared observable contract.

## 2. Dependency classes

### 2.1 Constitutional first-party dependencies

The preferred dependency universe is:

- `asupersync` for structured concurrency, capability-bearing contexts, obligations, deterministic lab execution, ATP, native transport, cancellation, and resource budgets;
- FrankenKernel / FrankenEvidence / FrankenDecision components where their versioned contracts are suitable;
- FrankenSQLite for embedded MVCC materializations, derived indexes, local queues, and single-node authority storage;
- FrankenFS for safe filesystem/materialization machinery and optional FUSE-backed workspaces;
- FrankenSearch for progressive lexical/semantic retrieval and immutable generation discipline;
- FrankenNetworkX for deterministic graph storage and graph algorithms;
- FrankenGraphDB for temporal graph projections, append-only graph state, evidence/claim machinery, and graph query execution;
- franken_markdown for source-spanned parsing and safe deterministic rendering;
- other FrankenSuite crates only through an explicit, pinned constellation.

The initial 2026-08 web/UI sibling adoptions and their guardrails named: `fastapi_rust` for the gateway/API; `sqlmodel_rust`, restricted to its `sqlmodel-frankensqlite` backend plus the exact core/query/schema/macros/session/pool closure needed for DERIVED projections only; and `frankentui` kernel crates for the TUI and optional alternate web surface. Under **Owner Decision OD-1 (`2026-11-11`, formerly cited as Owner Decision D1; distinct from Plan §47 D1 canonical codec)**, FrankenGit ships its own pure-Rust HTTP gateway and embedded vanilla browser UI as the primary web surface on `main` (without linking `fastapi_rust` on `main`, while preserving the generated TypeScript/React alternative and future WASM/TUI options; see [`ADR-0011`](ADR-0011-WEB1-GATEWAY-FRAMEWORK.md) and [`ADR-0013`](ADR-0013-WEB3-PRIMARY-WEB-UI.md)). The `sqlmodel` C-SQLite/Postgres/MySQL backends, `ftui` demo/showcase closures, Tokio, and any unrelated default feature remain excluded. “Adopted” does not bypass admission: all consumed siblings must converge on the one admitted `asupersync 0.5.0` runtime constellation (`fsqlite 0.4.10`, `sqlmodel-frankensqlite 0.5.0`, published `ftui-runtime 0.10.0` / `ftui-a11y 0.10.0`, and published `fastapi-rust 0.5.0`), avoid unpublished local path patches, and pass the registry, unsafe, build-script/proc-macro, license, target, and conformance gates. `ftui-*` rows remain `specified` until a first-party TUI crate links them.

There is no client or WASM exception to rules 1–2. Every first-party Rust crate, including L4 browser adapters, forbids unsafe. Unsafe emitted or linked by wasm-bindgen, a proc macro, or another admitted dependency remains transitive/generated dependency surface: it must be pinned, expanded where practicable, audited, feature-bounded, and recorded in the unsafe ledger. A feature that requires first-party unsafe or a lint relaxation is blocked pending an upstream correction.

A sibling dependency is not automatically trusted because it is in the family. Every admitted sibling's exact version, Cargo.lock content checksum, feature set, public-contract fingerprint, unsafe inventory, and claim state are pinned in the checked-in [`constellation.lock`](../constellation.lock) evidence manifest (`state = admitted`) and verified by `fgit-registry-check`.

The operational caller contract for Asupersync and FrankenSQLite—including production `Cx` creation, budget/outcome propagation, node lifecycle, obligation leak policy, connection ownership, whole-transaction retry, concurrency support limits, and shutdown—is maintained in [`ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md`](ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md). Dependency admission must satisfy that contract as well as the graph-level checks here.

### 2.2 Fundamental pure-Rust dependencies

A small number of foundational crates may be admitted when implementing them in-tree would increase risk or create a cryptographic/protocol maintenance burden. Examples include:

- `serde` and narrowly scoped serialization adapters;
- audited cryptographic primitives and signature implementations;
- `zeroize`-class secret-memory hygiene;
- pure-Rust Unicode tables or normalization data;
- standards-compliant compression primitives when no FrankenSuite implementation is ready;
- platform bindings that expose safe Rust APIs without linking foreign runtime code.

“Fundamental” is not a catch-all. HTTP frameworks, ORMs, generic object-store SDKs, Git libraries, graph libraries, search engines, templating engines, task schedulers, cloud SDKs, and broad utility crates do not qualify merely because they are popular.

### 2.3 Tooling-only dependencies

Fuzzers, coverage tools, mutation testers, benchmark harnesses, and conformance oracles may use a wider development-only universe if they are quarantined from all production feature graphs. Tooling dependencies still receive license, supply-chain, and execution-boundary review.

The upstream `git` executable is allowed only in this class. A differential test starts it as an untrusted external oracle with pinned version, bounded resources, controlled environment, and captured transcript. A production binary must build and run correctly on a system with no Git installation.

### 2.4 Prohibited classes

The following are prohibited in production:

- C/C++ Git engines or bindings;
- OpenSSL, libcurl, zlib, PCRE, ICU, libssh2, or other native libraries reached through FFI;
- database servers or clients needed to establish repository truth;
- cloud-provider SDKs that pull broad async/runtime stacks;
- ambient global executors;
- dependencies that perform network access in `build.rs`;
- proc-macro frameworks that generate opaque authority-sensitive code without a checked expansion artifact;
- crates whose default features silently add native code, Tokio, telemetry exporters, or network clients;
- crates with unresolved soundness advisories in an enabled path;
- dynamically loaded plugins inside the truth plane.

## 3. Latest-nightly policy without unreproducible releases

Development targets the latest Rust nightly because FrankenGit expects to use edition 2024, portable SIMD, strict linting, and rapidly improving compiler optimization. “Latest” does not mean “unrecorded.”

- `rust-toolchain.toml` pins one nightly date for the repository.
- A local toolchain-refresh lane proposes the next nightly, runs the complete gate matrix, and records compiler/LLVM fingerprints.
- Release artifacts bind the exact `rustc -vV`, Cargo version, target spec, enabled CPU contract, lockfile digest, constellation digest, and build profile.
- The pinned nightly is refreshed frequently, but only by an explicit commit whose evidence pack proves behavior and performance did not regress.
- A developer may experiment with a newer nightly locally; evidence from an unpinned compiler cannot promote a release claim.

## 4. Safe performance doctrine

FrankenGit rejects the false choice between safety and performance. Its main performance levers are architectural:

- immutable append-oriented records instead of in-place mutation;
- content-addressed deduplication;
- object-aware and graph-aware segmentation;
- per-core preparation lanes and flat-combined publication;
- integer-indexed hot graph structures with stable external identities;
- columnar ingest and sort-based index construction;
- bounded arena reuse through safe ownership APIs;
- copy-on-write tree overlays;
- zero-copy *logical* slicing over owned byte buffers rather than unchecked pointers;
- portable SIMD through safe FrankenSuite facades;
- cache-aware layouts and explicit working-set budgets;
- precomputed deterministic plans and witnesses;
- batch, swarm, and fountain-coded transport;
- progressive results instead of latency-amplifying all-or-nothing pipelines.

No optimization is admitted solely because a benchmark is faster. It must carry:

1. an exact behavior-isomorphism or accepted-divergence proof;
2. scalar-oracle comparison;
3. deterministic repeated-run evidence;
4. memory and cancellation bounds;
5. target-family measurements;
6. a rollback artifact;
7. a negative-result entry if the hypothesis fails.

## 5. Unsafe transitive code

Rust dependencies may internally contain `unsafe` while still exposing a sound memory-safe API. FrankenGit nevertheless treats transitive unsafe as a cost, not as invisible implementation detail.

Every admitted dependency records:

- whether enabled code contains `unsafe`;
- why the capability cannot currently be obtained from safe FrankenSuite code;
- audit status and soundness history;
- fuzz/Miri/sanitizer coverage where available;
- the exact feature graph that keeps unrelated unsafe modules disabled;
- a replacement or containment plan.

The V1 target is zero first-party unsafe, zero foreign-language runtime engines, and a sharply minimized, ledgered transitive unsafe surface. Cryptographic or platform primitives do not receive blanket exemptions. **Owner-approved constitutional carve-out (Owner Decision OD-4, `2026-11-11`, formerly cited as Owner Decision D4; distinct from Plan §47 D4 pure-Rust DEFLATE):** `psm 0.1.32` (`DEP-262`, reached transitively via `fsqlite-core 0.4.10 -> stacker 0.1.25 -> psm 0.1.32` for deep SQL parser/evaluator recursion stack guards) is permitted to invoke `cc 1.4.3` (`DEP-182`) at build time solely to assemble and link its architecture-specific stack-pointer probe stub (`psm_s`). `blake3 1.8.7` remains forced pure-Rust (`DEP-181`/`DEP-220`), and `fgit-registry-check` audits native-linkage build-script outputs so any undeclared native object linkage fails closed.

## 6. Build-script and proc-macro policy

A dependency with `build.rs` or proc macros expands the trusted build surface.

- Build scripts may not access the network, execute downloaded binaries, inspect undeclared host secrets, or vary output by wall clock.
- Generated source and schemas must be reproducible from tracked inputs.
- Authority-sensitive generated code has a checked-in schema fingerprint and golden expansion test.
- Proc macros are not used to hide transaction state machines, authorization decisions, canonical encodings, or cancellation boundaries.
- The local verifier enumerates every enabled build script and proc macro and compares it with the dependency registry.

## 7. Dependency admission procedure

A proposed dependency must answer:

1. What exact capability is missing?
2. Which FrankenSuite crates were evaluated?
3. What is the smallest viable feature set?
4. Does it add an async runtime, FFI, build script, proc macro, native binary, or network acquisition?
5. What unsafe code becomes reachable?
6. What canonical bytes or behavior could it influence?
7. What is the conformance oracle?
8. What is the supply-chain and license history?
9. Can it be replaced without changing durable formats?
10. What evidence closes the admission gate?

The registry checker fails when a manifest dependency lacks an accepted row, when a prohibited crate appears transitively, or when a dependency’s enabled feature set drifts from its declared contract.

## 8. Git implementation boundary

FrankenGit owns:

- object header and object-ID calculation;
- blob, tree, commit, and tag parsing/encoding;
- SHA-1 and SHA-256 repository formats;
- pack parsing, delta resolution, indexing, bitmap/MIDX/commit-graph materializations;
- pkt-line and sideband framing;
- upload-pack and receive-pack negotiation;
- shallow and partial-clone semantics;
- refs, namespaces, atomic pushes, symrefs, notes, tags, and hidden refs;
- diff/merge algorithms and deterministic tie-break policies;
- quarantine, reachability, collision defense, and resource limits.

The C Git project remains a behavioral oracle and interoperability peer. It is never a linked library, embedded process, or hidden fallback. An unsupported FrankenGit operation returns a typed refusal; it does not shell out to Git and pretend the feature is native.

### 8.1 Non-local serving profiles and TLS boundary

Under the 2026-12-09 owner ruling on `frankengit-epic-zy8q.3` (satisfying the recording obligation of `frankengit-root-doctrine-x2mv.4.30` and `frankengit-epic-zy8q.78`), `fg` itself still terminates no TLS; pure-Rust native TLS inside `fg` remains open for later under `frankengit-root-doctrine-x2mv.4.30` option (a). Four non-local serving arrangements are ratified:

1. **Profile 1 — Tunnel to loopback:** an operator tunnel forwarding to `fg serve-http` bound on loopback (ratified now; requires no new `fg` code).
2. **Profile 2 — On-host TLS proxy to loopback:** a same-host TLS reverse proxy forwarding to `fg serve-http` bound on loopback (ratified now; requires no new `fg` code).
3. **Profile 3 — Non-loopback listener behind an authenticated trusted proxy:** `fg serve-http` on a private non-loopback address behind a trusted proxy, ratified only with an authenticated proxy contract (`frankengit-epic-zy8q.58`): the proxy source IP range is checked at accept, and a per-installation proxy credential is compared in constant time.
4. **Profile 3 — Isolation-only mode:** ratified for a cloud load balancer that cannot inject a per-installation request header, solely when all four mandatory conditions hold together:
   - the cloud firewall or security group admits the `fg` port only from the load balancer;
   - `fg` logs at startup, at warn level, that the proxy hop is unauthenticated and the boundary is network isolation;
   - in that mode `fg` trusts no forwarded header for identity or authorization: only `fg`'s own bearer tokens and signature-verified edge assertions authenticate, and forwarded headers serve logs and origin checks only;
   - [`SECURITY_THREAT_MODEL.md`](../SECURITY_THREAT_MODEL.md#75-authentication-capability-and-confused-deputy-attacks) records the threat (another host inside the private network reaching `fg` directly) and these four mitigations.

The profile file names the serving mode explicitly, and `fg` refuses to start in any mode this ruling does not ratify (`frankengit-epic-zy8q.58` implements the serving-mode enforcement). Forwarded identity headers never authenticate in any serving profile (`crates/fgit-cli/src/smart_http_server.rs:389-391`): in every profile the client's bearer token (or signature-verified edge assertion) passes through to `fg`, which authenticates it directly.

### 8.2 External product-plane boundary

Under the 2026-12-09 owner ruling on `frankengit-epic-zy8q.1`, codified normatively in [`ADR-0018`](ADR-0018-PRODUCT-PLANE-PROFILE.md) (`frankengit-epic-zy8q.76`), a bounded external product plane outside `fg` (running on Cloudflare Workers `DEP-266` and Bun `DEP-267`, recorded as `scope = plane_only` in [`registries/dependency_policy.tsv`](../registries/dependency_policy.tsv) and enforced by `fgit-registry-check` under `frankengit-epic-zy8q.77`) may perform only the closed eight-component set of outbound-TLS and browser-facing tasks that `fg` cannot perform while `TlsTransportNotAdmitted` holds (`crates/fgit-object-store/src/lib.rs:184`). Every plane component hands `fg` only typed intents, short-lived signed assertions, or files staged on local disk over the authenticated channel of `frankengit-epic-zy8q.25`; no plane component writes repository state or holds repository authority, `fg` remains free of TLS and stock `git`, and adding any component or widening authority requires a new owner ruling.

## 9. Memory-safety release gate

A release is blocked unless:

- every first-party crate contains `#![forbid(unsafe_code)]`;
- the workspace lint also forbids unsafe;
- no production binary links a non-Rust object or shared library beyond the operating system ABI allowed by the target contract and the ledgered `psm_s` stack-pointer probe stub authorized by Owner Decision OD-4 / formerly D4 (`DEP-262`);
- no production feature invokes `git` or another foreign engine;
- the dependency graph matches `registries/dependency_policy.tsv`;
- all enabled transitive unsafe is acknowledged in the generated dependency evidence report;
- malformed/adversarial Git, archive, Markdown, workflow, package, webhook, and object-store inputs remain within declared memory/time/decompression bounds;
- cancellation and panic campaigns leave no orphan process, task, lock, reservation, or partially published root.

## 10. Constitutional non-claims

This document does not claim that Rust alone prevents logic errors, that `forbid(unsafe_code)` audits dependencies, that pure Rust makes cryptography correct, or that a clean-room implementation automatically matches Git. It establishes the minimum construction rules under which the later evidence can be meaningful.
