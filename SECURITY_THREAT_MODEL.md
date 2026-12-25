# FrankenGit Security Threat Model

**Status:** architecture draft; no implementation or audit claim  
**Architecture version:** 3.0  
**Applies to:** embedded, self-hosted cluster, FrankenGit.com, agents, CI, federation, and release tooling

FrankenGit combines a source-of-truth service, identity/policy system, hostile-input protocol/parser stack, immutable storage fabric, build platform, graph/search engine, agent capability broker, and software release pipeline. The design assumes malformed bytes, malicious repositories, compromised collaborators, prompt-injected agents, hostile runners, faulty storage, stale caches, malicious repair symbols, operator mistakes, dependency/toolchain compromise, and remote-service failure will all occur.

Security cannot depend on one parser, local repository, cloud provider, model, graph, runner, operator, workflow badge, or decoder behaving perfectly.

## 1. Security objectives

### 1.1 Canonical integrity and non-equivocation

- A repository state is canonical only if reachable from the verified `RepositoryAuthorityHead` selected by an exact predecessor conditional replacement.
- One sealed logical transaction has at most one terminal decision.
- Ref and forge transitions belonging to one operation publish atomically in one RCR.
- Symbolic HEAD, including its absence or unborn target, is authenticated by
  whole-body ref roots or the explicit V2 ref Merkle layout. Historical V1
  Merkle roots authenticate only direct refs and are refused for live node
  state. Changing or removing an unbound HEAD must not redirect clones or
  remove default-branch deletion protection under an unchanged authority head.
- V2 ref roots authenticate total leaf count as well as the tree apex. Proof
  indices and counts cannot be relabelled across odd-width tree shapes to
  turn a later ref into the first direct ref and forge an absence claim.
- No unpublished object, candidate batch, local row, cache, gossip message, or materialization may be reported as committed.
- Head predecessor/generation, decision sequence, repository sequence, and authenticated roots cannot roll back or fork silently.
- A higher acknowledged unresolved root fails closed rather than falling back quietly.

### 1.2 Git and immutable-byte integrity

- Native Git object identity and format are preserved exactly.
- SHA-1 and SHA-256 are separate typed domains.
- Pack/delta/DEFLATE/wire parsing is bounded and rejects ambiguity, overflow, recursion, expansion, and malformed structure.
- Hybrid served packs may reuse only a dependency-closed subset of the exact
  authorized selection, with independently proven held bases where negotiated.
  Newly encoded entries cannot depend on retained entries or vice versa.
  Both source frames/checksums and combined count, output and expansion limits
  must verify before the joined private spool becomes consumable.
- Internal objects, segments, manifests, evidence, generations, and capsules verify canonical identity/length/structure.
- Repair reproduces exact committed bytes or fails closed.

### 1.3 Authorization integrity

- Every authority attempt binds an authenticated principal snapshot and effective capability root.
- A remote atomic branch writer can pin the tenant, repository, incarnation,
  and expected writer in its prepared form. The gateway checks those identities
  against the authenticated receive request before registering a transaction.
  The outcome reader independently authenticates the same original principal.
  The form assertion constrains publication and confers no grant.
- Capabilities are scoped by tenant/repository/ref/path/object/effect/secret/network/time/budget and revocable handle.
- Delegation can only narrow authority.
- Changing the canonical default branch requires a trusted-local operator and,
  when review protection is installed, membership in its current administrator
  set. A Git push grant, narrowed ref-write credential or canonically declared
  agent principal cannot acquire this authority. Every CAS rechecks policy and
  the exact old HEAD and new branch tip before publishing the HEAD-only RCR.
  Hidden HEAD/branch names remain unavailable to administrators through this
  operation. An exact historical terminal retry retains its earlier decision
  after administrator rotation without reexecuting the change.
- Canonical policy uses one exact input root and does not consult mutable projections, wall clock, network calls, or unversioned model output.
- Stale/replayed/confused-deputy/cross-tenant capabilities fail deterministically.
- Native issue assignments are bounded metadata links to opaque principal IDs.
  Naming a principal neither verifies account existence nor grants membership,
  repository access, credentials, or notification delivery. Assignment commands
  require the adapter's existing issue-write grant and retain the authenticated
  actor separately. Tests assign an existing read-only principal and verify its
  write request remains forbidden; body-supplied actor overrides are rejected.
- Native issue discussion locks use the existing repository issue-write grant
  and exact aggregate predecessor. The canonical reducer refuses both strict
  comments and append intents against a locked predecessor, including after a
  losing authority-head CAS. No browser control, imported source actor or issue
  author bypasses this gate. Edits and close/reopen preserve the independent lock.
  Immutable terminal recovery still returns an earlier comment's original
  committed or refused result; later lock changes cannot reinterpret that result.
- Native PR labels use a separate exact-version aggregate and the existing
  repository PR-write grant. Every CAS rechecks current canonical credentials,
  native PR existence, both branch visibility rules and the labels predecessor.
  Label changes cannot move refs, refresh PR tips, alter the opener or invalidate
  code reviews. Full replacement, actor, PR and predecessor are sealed together;
  a concurrent labels winner makes a stale command refuse, while an exact
  terminal retry retains its original outcome. Missing or corrupt selected
  label evidence cannot become an empty label set. Label-filtered reads enforce
  current visibility, one pinned authority head and finite work before pagination.

### 1.4 Confidentiality and privacy

- Issue and discussion notification preferences are separate, recipient-owned
  canonical aggregates. Equal thread numbers cannot alias preferences, sealed
  requests, read prefixes or projection markers. Discussion inbox reads require
  current discussion disclosure; issue grants do not imply it. Preference writes
  also require their own notification grant and bind the authenticated owner.
  Retained snapshot tokens never supply an owner or authorization. Both private
  preference kinds are excluded from shared event feeds and webhook batches.
- Private source, refs, metadata, graph/search/vector data, context, logs, evidence, artifacts, repair symbols, and secrets remain inside authorization/encryption domains.
- Dedup, caches, timing, range requests, embeddings, and error messages do not become cross-tenant existence or membership oracles.
- Secrets are brokered, least privilege, short lived, redacted, and absent from prompts/context/logs unless explicitly authorized.
- The existing JavaScript GitHub source reader returns a typed decode refusal
  without raw parser messages or causes that could quote private response bytes.
  Its controlled HTTP regressions check both rejected bodies and unchanged valid
  content; they do not establish live-GitHub access or a broader security assessment.
- Private GitHub issue inventory, capture, selection and retained migration/
  session records also replace UTF-8/JSON parser failures with stable codes.
  The migration CLI must not echo private record fragments in preparation or
  inspection errors. Real CLI file regressions cover malformed inputs and
  unchanged valid private text; other error/output classes remain separate.
- Training/external model use is separate opt-in authority, never inferred from hosting or indexing permission.

### 1.5 Availability and bounded work

- Every untrusted parser/algorithm/protocol has CPU, memory, bytes, objects, recursion/depth, expansion, fanout, peers/paths, wall time, and output limits.
- Authority contention, ATP, graph/search expansion, TreeFS pages, CI, agent work, repair, GC, outbox, and release attempts are quota/budget governed.
- Cancellation has a route to quiescence or explicit containment failure; no orphan task/process/VM/tunnel/upload/secret/credential/obligation remains invisible.

### 1.6 Auditability and recoverability

- Seals, prepared evidence, decisions, RCRs, outbox, repairs, deletions, overrides, policy epochs, and releases emit immutable evidence.
- Native forge delivery accepts a configured capability whose audience must
  match the canonical outbox entry; repository text cannot select an endpoint.
  The original Strong driver requires durable downstream idempotency. The
  separate explicitly owned Weak profile first publishes its complete selected
  route intent and deferral together. Only the acknowledged marker CAS winner
  may send. Recovered markers grant probes, never new send ownership; non-probing
  HTTP Unknown escalates and remains active. Local journals and registrations
  cannot establish completion or erase an owed sibling. Legacy observations
  without canonical markers refuse rather than being retroactively credited.
  This is trusted-local routing intent, not subscriber discovery or hosted
  authorization. HTTP evidence commits actual transport evidence (a response or
  typed refusal) without publishing secrets or response text. SSRF and unsupported
  TLS refusals publish definite failure before connection, never delivery.
  SMTP notifications and signed push digests bind the network policy at
  deferral. A different policy or missing historical policy commitment
  refuses a resume before marking a send or publishing a terminal failure.
  Recovery validates
  committed progress order, exact lifecycle predecessors, the original payload,
  the persisted retry ceiling, and bounded receipt evidence. Staged progress,
  missing evidence aliases, refused settlements, and corrupt advanced roots
  authorize no call. A transport adapter remains responsible for honoring its
  request context and draining acquired responsibility. The embedded profile
  retains immutable authority bodies; distributed outbox GC and arbitrary
  webhook transport are not established by this integration.
- Active outbox retirement requires a canonically published acknowledgement
  or definite terminal refusal and preserves its RCR, progress, payload and
  receipt closure. An absent active key alone proves neither non-delivery nor
  completion. Retired-key recovery authenticates the removal transition and
  original receipt; missing history fails closed and authorizes no resend.
  Unresolved escalations retain their active responsibility. Any future GC or
  history compactor must retain this closure or provide a verified checkpoint
  replacement before deleting it.
- Canonical manual replay creates a separate sealed one-send obligation from
  an authenticated failed/uncertain ORIGINAL forge-event route. Source effect,
  payload, destination and route commitments are retained in the RCR-bound
  semantic request. Original outcome and budgets never reopen. Replay parents
  cannot be other replay obligations; repeated explicit requests use the original
  source and new keys, bounding provenance depth. Source eligibility is checked
  at creation and every fresh marker CAS basis, including replans. Staged source
  receipts, a delivered sibling, or local diagnostics alone grant no send.
  Indeterminate canonical routes need no invented local diagnostic. Recovery
  of a replay marker probes Unknown and cannot silently send again.
- Replay completeness is explicit.
- Backups/capsules/restores use the same commitments as normal reads.
- Security incidents can reconstruct actor/capability/input/basis/decision/publication/effect history subject to confidentiality policy.

## 2. Explicit non-objectives

The architecture alone does not promise to:

- prevent an authorized maintainer from intentionally accepting malicious code;
- prove source correctness or vulnerability absence;
- protect plaintext after an authorized endpoint receives it;
- make a compromised endpoint or release host trustworthy;
- guarantee anonymity against operator/provider traffic analysis;
- recover keys destroyed without an authorized recovery policy;
- make legacy Git SHA-1 semantics disappear;
- infer malicious intent from anomaly scores;
- withstand an arbitrarily large upstream volumetric attack;
- turn signatures into proof of trustworthy code;
- turn memory-safe Rust into proof of correct logic, cryptography, or resource use.

Product and incident language must state these limits instead of hiding behind “immutable,” “verified,” “zero trust,” or “self-healing.”

## 3. Protected assets

| Asset | Compromise impact |
|---|---|
| Authority head/version tokens | forged, rolled-back, or equivocated repository truth |
| Seals/decisions/RCRs/batches | duplicate/lost/fabricated transaction outcomes |
| Git objects/refs/pack material | source/history corruption or malicious substitution |
| Forge events/projections | false approvals, PR/issue/release/policy history |
| Policy/capability/identity state | unauthorized access or confused deputy |
| Tenant encryption/signing keys | disclosure, forgery, or permanent loss |
| Object/segment manifests and placements | missing/corrupt/unrecoverable data or existence leakage |
| RaptorQ symbols/repair evidence | corruption amplification or stale resurrection |
| TreeFS workspaces/build inputs | path escape, source substitution, secret theft |
| Search/graph/vector/context generations | private-code leakage or stale/misleading decisions |
| Runner/build/release credentials | supply-chain compromise |
| Artifacts/packages/releases/SBOM/provenance | downstream dependency substitution |
| Audit/evidence/negative evidence | incident opacity or claim laundering |
| Local DSR manifests and release assets | malicious update distribution |
| Operator/admin configuration | systemic bypass or destructive outage |

## 4. Adversaries and assumed capabilities

### 4.1 External low-privilege attacker

Can create accounts/public repositories/forks/PRs/issues, invoke Git/API/webhook/package surfaces, send malformed streams, measure timing/cache behavior, and attempt resource exhaustion.

### 4.2 Malicious or compromised collaborator

May hold legitimate write/review/package/runner/admin capability. The system limits blast radius and preserves attribution but cannot prove an action explicitly allowed by policy is benevolent.

### 4.3 Compromised agent

May be prompt-injected, induced to request secrets/effects, fabricate evidence, recursively delegate, exceed budgets, or misunderstand base/identity. Model text is untrusted; only capabilities and receipts govern effects.

### 4.4 Malicious repository/artifact

May contain parser/decompression/delta bombs, path/symlink/submodule/case/Unicode tricks, huge graphs, active Markdown/SVG/images, hostile workflows/packages, generated files that manipulate reviewers, and content designed to poison context/embeddings.

### 4.5 Compromised runner/workspace/cache/materializer

May steal credentials, retain tenant data, fabricate checks, poison caches, serve stale/corrupt files, or tamper with artifacts. These workers are disposable and non-authoritative.

### 4.6 Faulty/malicious storage or network

May lose, corrupt, truncate, replay, delay, duplicate, reorder, ambiguously acknowledge, throttle, misroute across tenants/endpoints, or resurrect versioned/lifecycle objects. Gossip and listings may be incomplete or stale.

### 4.7 Malicious federation peer

May replay/equivocate, advertise unavailable/corrupt objects, withhold symbols, flood gossip, exploit schema skew, impersonate identities, or spam social state.

### 4.8 Operator/provider/toolchain attacker

May misuse privilege or compromise KMS, authority/object endpoints, compiler, dependency, build script, proc macro, local DSR host, SSH channel, installer, signing key, package registry, or release mirror.

## 5. Trust zones

1. Untrusted Internet/client edge.
2. Pure-Rust protocol termination and bounded decoding.
3. Authentication/capability issuance.
4. Canonical transaction/policy/reference model.
5. AuthorityStore client and repository head key.
6. Immutable object/segment/decision/evidence fabric.
7. Local FrankenSQLite projections/caches/materializers.
8. TreeFS workspaces and adapters.
9. Search/graph/document generation pipeline.
10. Agent context/effect broker.
11. CI runners/build hosts/package proxy.
12. Repair/checkpoint/GC/archive infrastructure.
13. Operator/key/billing/control plane.
14. Local DSR/signing/release distribution plane.
15. Federation peers and remote integrations.

Data crossing zones carries typed identity, authorization/confidentiality, integrity, budget, source position, and replay class where applicable.

## 6. Release-blocking security invariants

1. Only an exact-version conditional head replacement publishes repository state.
2. Head predecessor/generation and decision/RCR sequences cannot fork/rollback silently.
3. One seal identity cannot own two semantic requests or terminal outcomes.
4. Client cancellation/lost response cannot create duplicate or unknown canonical effects.
5. Policy basis and actor capability are immutable inputs to a decision.
6. No staged/quarantined bytes become canonical retention roots before commit.
7. No committed closure is absent from authenticated retention roots.
8. Pure-Rust production contains no foreign-Git/FFI/subprocess fallback or first-party unsafe.
9. Untrusted parsing/expansion is bounded before or during allocation/work.
10. Derived projections/graphs/models cannot grant authority or disclose beyond canonical authorization.
11. Repair verifies original commitments and current authority before placement publication.
12. GC cannot sweep authenticated or grace-period roots.
13. Agent/runner/workspace effects are capability-bounded and obligation-owned.
14. Secrets are non-ambient and revocable.
15. Generation/checkpoint/release root publication is anti-rollback and root-last.
16. Local signed release manifest, not hosted workflow/remote asset state, defines an official release.
17. Cross-tenant dedup/cache/search/repair cannot become an existence/disclosure oracle.
18. Admin overrides and break-glass actions are explicit immutable events with scope and evidence.

## 7. Threat analysis and required controls

### 7.1 Git object, pack, delta, and wire attacks

**Threats**

- integer overflow, malformed pkt-line/sideband/pack/trailer;
- DEFLATE bomb, delta cycle/depth/fanout/aggregate amplification;
- thin-pack base confusion or missing-object smuggling;
- tree ordering/mode/name/path edge cases;
- commit/tag header/encoding abuse;
- SHA-1 collision tricks and hash-format confusion;
- hidden-ref probing and capability downgrade;
- non-atomic/atomic push semantic confusion;
- resource exhaustion by object count/graph closure.

**Controls**

- clean-room pure-Rust codecs/state machines with checked arithmetic;
- quarantine before reachability/retention;
- declared byte/object/depth/fanout/work/memory/time limits;
- duplex receive boundary scanning drains inflated output in bounded pieces,
  checks cancellation within decode work, and applies the input ceiling to
  post-pack suffixes too. Its first refusal is terminal and releases tentative
  buffers. A framing result cannot substitute for quarantine integrity checks;
- receive ingress and processing have independent finite clocks; processing
  starts only after the complete trailer and includes writer-capacity waits.
  Authority contexts inherit remaining phase time, so queueing cannot mint
  another full allowance. Response delivery gets one bounded network phase;
  expiry never establishes non-commit or erases a known canonical outcome;
- native typed hash domains and collision-defense profile;
- exact hidden-ref authorization and advertisement policy;
- received-pack reuse requires a freshly authorized exact object set. Joining
  cached packs requires a disjoint complete cover, a verified combined delta
  graph, aggregate limits, and verification of bytes plus parent metadata.
  Selective reuse may choose individual verified entries from overlapping
  sources, but each selected identity is emitted exactly once. Original spans,
  headers and delta prefixes are bound to the verified native associations;
  an omitted entry remains inside its source's full integrity check. OFS-to-REF
  conversion names only the already verified parent and preserves zlib data.
  Selected parents must resolve in the output graph even if also held, and
  root-first selection plus final graph validation refuses cycles. Scratch,
  queue work, selected expansion and output bytes remain bounded.
  Only a negotiated full-history, unfiltered thin response may resolve external
  REF parents against identity-and-kind proofs of authorized client-held objects
  at that same basis. External fanout remains bounded. Cached presence never
  authorizes an extra object or an external thin base;
- persisted received-pack custody is disposable, namespace-bound input, never
  a serialized authority or integrity receipt. Cold reuse reconstructs every
  native identity and compares its strong payload commitment against a
  canonical descriptor verified at exact EOF. Missing or corrupt canonical
  bytes cannot be repaired from this cache. External bases require current
  selected/client-held membership before reads. Fixed slots, private regular
  files, descriptor-relative no-symlink traversal, atomic records, nonblocking
  writer ownership, and shared read/inflation/resolution limits bound both
  successful and failed candidates; zero capacity performs no custody I/O;
- protocol/service/capability matrix; no fictional protocol-v2 push assumption;
- fuzz/source-derived/adversarial differential corpus;
- no shell command/path construction from repository data.

### 7.2 Authority-head, retry, and stale-publication attacks

**Threats**

- forged/stale version token;
- ABA through byte-identical restored head;
- two contenders both believe they committed;
- ambiguous timeout after server-side CAS success;
- proxy/gateway caches stale head reads;
- lifecycle/versioning resurrects retired head;
- candidate batch/local row/gossip mistaken for canonical;
- idempotency-key reuse with different request;
- policy TOCTOU across retries;
- callers interleave transaction statements on a shared database connection, observe uncommitted head/outcome rows, or reuse a connection whose abandoned transaction has not drained;
- lost-response plus accelerator-lag double-terminal: a publisher wins the head CAS but loses its response before the derived outcome accelerator is written, and a second contender reads the absent accelerator as "undecided" and publishes a different terminal decision for the same `TxId` — a TOCTOU that promotes a derived index to authority.

**Controls**

- backend conformance for strong create/read/CAS and ABA-safe tokens;
- canonical predecessor-linked monotone head body;
- exact-key authority reads before sensitive operations;
- seal put-if-absent and immutable outcome index;
- additive issue/PR comment profiles use distinct complete seals; final preparation
  reconstructs the original author, subject, body and optional source anchor.
  Only the planned event position may change across a head-CAS loss. Current
  disclosure and immutable source coordinates are revalidated; strict comments
  cannot be relabeled as append intents, and a later read cannot supply a
  fabricated version for an earlier publication receipt;
- lost-response resolution by rereading head/outcome;
- no local projection or notification authority;
- prepared-capsule witness revalidation and deterministic policy basis;
- fail closed on inconsistent authority responses;
- exclusive ownership for each complete embedded authority operation, including reads; retain uncertain transaction state across future drop, then drain and finalize before reuse or refuse it;
- terminal outcome record and successor-head CAS publish as one atomic conditional replacement, and duplicate detection resolves from the authenticated decision stream rather than from accelerator presence or absence (`docs/NORMATIVE_PROTOCOL_CONTRACTS.md` §8.4).

### 7.3 Immutable storage attacks

**Threats**

- wrong tenant/object returned under valid locator;
- truncation/bit flip/range splicing;
- stale manifest/location/catalog;
- deletion/lifecycle/restore resurrection;
- untrusted endpoint/redirect;
- cross-tenant dedup existence oracle;
- encrypted object copied into wrong key domain;
- listing incompleteness causes recovery omission.

**Controls**

- verify exact identity/length/type/tenant/encryption on every read;
- follow known authenticated roots, never listing for correctness;
- minimal owned storage adapters and endpoint allowlists;
- separate logical identity from mutable placement records;
- tenant-scoped dedup/encryption by default;
- lifecycle/versioning conformance and tombstone evidence;
- obligations for replication/archive/repair debt;
- independent archive profiles for high-value data.

The native import syscall-stage suite plants real process death before selected
immutable placement operations and before the completed response. Successful
twins and cold authenticated head/ref witnesses distinguish unselected staging
residue from committed authority; identical-key recovery must preserve the
original terminal result and avoid another head transition. Exact tracer
identity and real ptrace/ordinal controls bound applicability. Separate owned
process groups are checkpointed immediately and killed/reaped on deadline or
termination; unresolved containment remains a failure with the PID retained.
This test-only strace lane does not simulate power loss or all SQLite/CAS stages,
and its Python physical payload checks do not independently authenticate full
object envelopes (`VERIFY_SPEC.md` §12).

### 7.4 Materialization and TreeFS attacks

**Threats**

- poisoned bare repository/pack/index/cache;
- stale materialization served as current;
- path traversal, symlink/hardlink/mount escape;
- case-folding/Unicode normalization collision;
- submodule or archive escape;
- workspace overlay leaks across run/tenant;
- stale workspace snapshots or recycled handles authorize a native merge, or a dropped response frees edits while its publication can still complete;
- local file existence mistaken for publication;
- cancelled tool leaves output/credential/process.

**Controls**

- immutable source receipts and currentness modes;
- source package acquisition binds both native joined channel envelopes to the
  same selected coordinates and accepts only matching declared file/excerpt
  lineage; opaque labels never become portable authority evidence;
- quarantine/rebuild corrupt derived state;
- descriptor-relative path capabilities and platform profiles;
- explicit symlink/submodule/case/Unicode rules;
- isolated overlay/cache namespaces;
- semantic intents/export; local files have no authority;
- explicit local source capture v4 verifies retained parent metadata against the
  independently selected commit and reconstructs the complete result root; sibling
  names/modes/IDs remain private, unchanged bodies are not fetched, and evidence
  never grants publication authority or widens native affected paths;
- source outcome readers settle only a recognized same-inode temporary link before
  strict single-link reads; stranded or unrelated links remain refusals without
  deletion, fresh keys or native resubmission;
- node-owned workspace records/leases, principal and opaque-handle checks, exact sealed snapshot and candidate-tree binding, and pending publication recovery before session reuse;
- staged/visible/durable output epochs;
- Asupersync obligation/quiescence checks and forced containment.

### 7.5 Authentication, capability, and confused-deputy attacks

**Threats**

- token substitution across tenant/repo/ref/effect;
- delegation widens scope;
- stale revocation/expiry;
- service or agent uses sponsor/admin ambient token;
- weak auth used for high-impact override;
- replayed signed request;
- SSH route substitution across tenants, path aliases selecting a different
  repository, or a recreated storage root inheriting an old route's grants;
- capability serialized into logs/context/cache;
- cross-site request forgery: a page in the operator's browser sends a
  state-changing request that rides an ambient, browser-cached credential;
- Profile 3 authenticated trusted-proxy private-hop exposure: the private hop
  between an external TLS-terminating load balancer and a non-loopback
  `fg serve-http` listener is plaintext HTTP carrying client bearer tokens;
  another host on the private network remains in the threat model and could
  attempt direct connections, header forgery, or secret replay
  (`frankengit-epic-zy8q.58`);
- Profile 3 isolation-only direct-reach bypass: another host inside the private
  network reaches a non-loopback `fg serve-http` listener directly without
  traversing the load balancer, attempting to bypass proxy controls or spoof
  forwarded headers (`frankengit-epic-zy8q.3`, `frankengit-epic-zy8q.78`).

**Controls**

- typed audience/scope/operation/budget/expiry/revocation handles;
- delegation attenuation proof;
- principal/auth-strength snapshot in canonical policy input;
- brokered secrets/effects; no ambient sponsor token/cloud metadata;
- idempotency/nonces according to protocol;
- redaction and secret-taint tests;
- explicit multi-repository SSH catalogs bind exact parsed paths to one
  authenticated tenant/repository/incarnation and live deploy-key source.
  Authorization and dispatch share the immutable route entry; no repository
  node is leased before the route's command grant. Duplicate identities and
  overlapping canonical roots refuse startup, while cold opens recheck the
  expected incarnation. Unknown routes, denied services and source failures
  share one refusal. Global, route and credential write ceilings all apply.
  This operator-controlled profile does not provide canonical account/key
  administration, constant-time route secrecy, or protection from replacement
  of all authority inputs by a privileged operator
  ([deployment contract](docs/MULTI_REPOSITORY_SSH.md));
- stock HTTP attempt aliases preserve ordinary routing and authentication
  error ordering: malformed aliases are not rejected based on the configured
  repository prefix, and recognized aliases authenticate before retry-header
  rewriting. Shared Origin/`Sec-Fetch-Site` refusal runs before any attempt
  adapter can challenge credentials, rewrite headers or draw entropy. Real
  TCP and native smoke twins compare existing/missing routes
  with absent and wrong credentials, then retain valid push and replay paths
  (`frankengit-g8fo.1`). These are response-disclosure controls, not a claim of
  constant-time authentication or hosted multi-tenant isolation;
- high-impact dual/independent approval policy and immutable overrides;
- a request other than GET/HEAD whose browser-reported Origin or
  Sec-Fetch-Site names another origin is refused before any route runs; own
  origins derive from the listener's socket and one exact operator-declared
  origin (an external TLS terminator's), never from request headers; native
  APIs accept only explicit Bearer credentials, never ambient Basic ones
  (frankengit-root-doctrine-x2mv.4.31).
- Profile 3 authenticated trusted-proxy serving mode (`frankengit-epic-zy8q.58`,
  [`docs/TRUSTED_PROXY_PROFILE.md`](docs/TRUSTED_PROXY_PROFILE.md)): a
  non-loopback `fg serve-http` listener starts only on an admitted private
  numeric address matching an operator-owned private profile file (`0600`,
  regular file, single link, no final symlink). Enforcement runs in order:
  (1) normalized source-CIDR allowlist check at `accept` before reading any
  request byte (closing out-of-range connections immediately and counting the
  refusal); (2) constant-time SHA-256 verification of the declared proxy
  credential header against a per-request-reread private secret file before
  cross-site checks, route lookup, or repository authentication (failing closed
  on missing/invalid secret replacements with no fallback). `X-Forwarded-Proto`
  and `Forwarded` `proto`/`host` are honored only after both checks pass and
  only for browser origin checks and logs; forwarded identity headers never
  authenticate. Because the private hop remains plaintext HTTP carrying client
  bearer tokens, other hosts on the private network stay in the threat model
  and network isolation/VPC firewalls remain complementary defense in depth.
- Profile 3 isolation-only serving mode (`frankengit-epic-zy8q.3`,
  `frankengit-epic-zy8q.58`, `frankengit-epic-zy8q.78`) for load balancers
  that cannot inject a per-installation proxy credential is ratified only under
  four mandatory mitigations, all required together: (1) the cloud firewall or
  security group admits the `fg` port only from the load balancer; (2) `fg`
  logs at startup, at warn level, that the proxy hop is unauthenticated and the
  boundary is network isolation; (3) in that mode `fg` trusts no forwarded
  header for identity or authorization — only `fg`'s own bearer tokens and
  signature-verified edge assertions authenticate, while forwarded headers
  serve logs and origin checks only (`crates/fgit-cli/src/smart_http_server.rs:389-391`);
  and (4) this threat-model entry records the private-network direct-reach
  threat and these mitigations. The profile file names the mode explicitly and
  `fg` refuses to start in any unratified mode; `fg` terminates no TLS under
  this ruling (native TLS stays open under `frankengit-root-doctrine-x2mv.4.30`).
- review-policy HTTP administration requires both its explicit deployment
  ceiling and independent protection scopes; ordinary code/review/merge grants
  imply neither inspection nor replacement. Remote callers cannot bootstrap
  ownership. Replacements recheck current canonical administrators and exact
  version/epoch inside native admission; proposed administrators cannot authorize
  themselves. The separate trusted-local MCP administration profile explicitly
  identifies its principal as operator asserted. Original-key terminal recovery
  preserves historical decisions without granting new publication authority.
- administrator review dismissal retains the original reviewer and exact old
  decision while recording the authenticated administrator separately. Current
  canonical administrator membership and the submitted authorization epoch are
  checked on every metadata publication attempt; a competing revocation forces
  revalidation. No installed policy means no dismissal authority. Ordinary
  reviewer grants and sponsored/canonically declared agents cannot publish the
  administrator profile. Exact predecessor checks prevent dismissal of a newer
  replacement vote; terminal recovery cannot retract a later approval. Inbox
  activity is attributed to the administrator and retains all historical branch
  disclosure requirements ([contract](docs/NORMATIVE_PROTOCOL_CONTRACTS.md#2031-administrator-dismissal-of-exact-native-reviews)).

### 7.5a Account takeover and interactive authentication lifecycle

**Threats**

- credential stuffing and password reuse against human accounts;
- MFA enrollment, reset, and recovery-flow abuse;
- session fixation, hijacking, and cookie theft;
- OAuth/OIDC authorization-code interception and token theft;
- phishing of maintainers and organization owners;
- registration-flow abuse creating throwaway attack identities;
- account takeover of a high-privilege maintainer as the cheapest path to every other control in this model.

**Controls**

- phishing-resistant authentication (WebAuthn/passkeys) available from v1 and requirable by organization policy for protected-ref and release capabilities;
- rate-limited, breach-list-aware credential validation and bounded login attempts per identity/source class; in `fg serve-http`, `PreHeadPool` isolates sockets that have not yet delivered a complete HTTP head from request worker slots (`--max-in-flight` default 4) under a separate `--head-timeout-secs` deadline (default 10 s, range 1..300), `--max-pre-head-total` (default 64, range 1..4096), and `--max-pre-head-per-peer` (default 8, range 1..512; bypassed under `--trusted-proxy-profile` where all clients share one proxy address, keeping the total bound active), evicting the oldest idle pre-head socket on saturation (`408 Request Timeout` on head timeout, never locking out honest clients); `AuthFailureLimiter` bounds refused credential attempts per peer address (`--auth-failure-limit` default 32, `--auth-failure-window-secs` default 60; disabled behind a trusted proxy) returning `429 Too Many Requests` with `Retry-After` without counting credential-less probes; transient `accept()` errors (`ConnectionAborted`/`EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`/`EPROTO`) back off and count instead of terminating HTTP, metrics, SSH, or raw git-daemon listeners (`frankengit_http_head_timeouts_total`, `frankengit_http_pre_request_refusals_total`, `frankengit_http_transient_accept_errors_total`, `frankengit_http_auth_rate_limited_total`);
- MFA recovery through named, audited, delay-and-notify flows; recovery can never silently downgrade authentication strength recorded in the principal snapshot;
- session tokens bound to authentication strength and rotation policy; privilege elevation re-authenticates rather than reusing an old session;
- OAuth/OIDC flows use PKCE, exact redirect-URI matching, and audience-bound short-lived tokens;
- canonical policy input records authentication strength, so branch protection can require strong-auth principals and the decision is replayable;
- HTTP, browser, and MCP merge routes (`POST /pulls/N/merge`, `frankengit_pull_merge_reviewed`) treat caller-supplied `required_reviewer` lists as optional additive requirements on top of canonical branch protection (`frankengit-solo-maintainer-merge-wupkt`). Omitting or shortening the caller list can never weaken or bypass an installed branch protection rule, path review rule, merge-queue requirement, or check gate: the single canonical `enforce_merge_with_witnesses_and_tree_at` check runs at every attempted publication basis and again on every CAS retry. When no branch review rule applies, both the sealed request (`merge.policy-governed-review.v1`) and the receipt bind the exact policy digest (`no review required by policy <digest>`); a branch rule added between preparation and first publication refuses at the new basis, while a lost-reply retry recovers the original committed seal without re-evaluating later policy changes. Submitter and opener approvals are excluded by canonical `PrincipalId` at the merge gate, so self-approval via a second token for the same account is always refused; legacy sealed requests with explicit `merge.required-candidate-reviewers.v1` lists retain bit-identical seal bytes and replay to their original outcome;
- new or downgraded authentication factors trigger notification events and a policy-configurable high-impact-action cooldown;
- maintainer-account anomaly evidence (new factor, new geography class, dormant-account reactivation) can tighten required review through deterministic policy, never loosen it.

The hosted GitHub path in `web/src/auth/` resolves a verified provider's numeric ID against
canonical fg account state. It requests `user:email`, checks S256 PKCE and browser-bound,
single-use state, discards provider tokens, and records single-factor strength rather than
assuming the provider performed MFA. Its SQLite Durable Object stores callback custody and
exact pending signed messages, never account authority or issued credentials. Cookie-bearing
mutations require the exact public Origin; account and secret-bearing replies are not cached.

The plane query domain has explicit per-key capabilities, separate from mutation capabilities;
legacy key files authorize no reads. Lookup and recovery bind one canonical head and disclose
neither secret material nor token hashes. Only the attempt that actually wins credential
publication may return its secret. A lost native response is reconciled by exact sender/frame
identity; the hosted broker revokes an undelivered committed session before another sign-in
proceeds, even when the principal is temporarily deprovisioned. Credential delivery rechecks
the original incarnation and exact live session. Exact terminal-refusal receipts and a
same-basis monotone account-version/sender fence can discharge obsolete pending work without
guessing non-commit. Unprovable refusals stay unknown and retain custody until resolved or the
session lifetime ends. A browser response lost after the verified native reply cannot recover
the one-time secret; that session remains bounded by its canonical expiry.
These controls require native integration verification before a hosted rollout; the recorded
provider and disk-reopen tests do not establish live-provider or Cloudflare-runtime behavior.

### 7.6 Agent prompt injection and tool abuse

**Threats**

- repository/web/package text instructs secret disclosure or capability widening;
- tool output injects commands/evidence;
- agent edits policy/workflow/security files outside intent;
- recursive agents exceed budget or evade verifier independence;
- fabricated test/review/explanation;
- context retrieval leaks inaccessible neighbors/embeddings.

**Controls**

- text/data structurally separated from capability/control channels;
- exact Intent Run and non-textual effect broker;
- path/effect/secret/network/budget scopes;
- Context Packets with authorization, provenance, transforms, omissions;
- Evidence-Carrying Change with tool/effect/check receipts;
- verifier independence classification/enforcement;
- sensitive-file policy and explicit publication review;
- red-team prompt/tool/context suites;
- canonical revalidation of any agent proposal.

The implemented agent-context read boundary uses the native authenticated
receipt, invocation-only read run and ContextPacket across CLI, HTTP and MCP.
Ordinary HTTP sponsorship is fixed by the current repository-read credential;
trusted-local MCP requires an independent launch grant, principal and incarnation
pin. Canonical sponsored HTTP and MCP instead retain the verified agent and
human or service sponsor as distinct identities and require the independent
`SOURCE_READ` operation. MCP also intersects its exact source/context tool
allowlist with separate launch ceilings. Neither metadata permission nor a
completed response reservation can become source authority for another call.
The MCP bridge checks the original request lifetime and exact tenant, repository,
incarnation and object format; missing active requests cannot fall back to local
operator attribution. Canonical revocation is checked on every call, and nested
retrieval and response disclosure retain the original finite deadline.
Caller fields and repository text cannot replace these identities or add operations.
Sponsored task-branch creation requires the independent `SOURCE_BRANCH_CREATE`
grant, its finite target-ref ceiling and the transport's source-write deployment
ceiling. Neither `SOURCE_PUBLISH` nor read/candidate/metadata scopes imply it.
The native sealed request requires an absent destination and an exact verified
current visible branch tip. Every publication basis rechecks that membership,
destination visibility, canonical credential and branch protection. A hidden-only,
retained or guessed object cannot become disclosed by creating a branch.
Creation changes no source files and grants no update, delete, rename, initial
history or arbitrary Git receive authority. Original-request deadlines survive
authority I/O; historical terminal recovery preserves the original identity
witness without treating a later branch state as the earlier outcome.
Sponsored milestone planning similarly uses independent `MILESTONES_READ` and
`MILESTONES_WRITE` operations. Existing issue/source credential masks acquire no
milestone access; milestone scopes expose metadata and aggregate issue counts,
not issue text or issue mutation. HTTP and MCP intersect these scopes with their
issue-service launch ceilings. The original request lifetime survives reads,
publication and response output; admission revalidates the current credential at
the publication basis, and retries retain original agent/sponsor evidence across
rotation. An absent or completed MCP request cannot become trusted-local authority.
Historical source analysis uses a separate `SOURCE_HISTORY_READ` credential bit.
The HTTP and MCP hosts admit only bounded log, blame, historical tree/blob and
reference-comparison queries under it; old metadata and current-source masks do
not acquire it. Historical commits must remain reachable from a currently
visible selected ref, and both comparison refs pass current disclosure policy.
The grant cannot enable arbitrary-object reads, candidate work, PR metadata or
review mutations. History work and response output retain the same finite
authenticated request lifetime, with fresh revocation checks on every new call.
MCP index maintenance is a separate local-operator launch responsibility. It
requires an exact incarnation, explicit ref/profile scope and private progress
ownership; neither a source credential nor a tool call starts or configures it.
All controller launch gates stay closed until initialization output is flushed.
Exit and output failure stop and join the existing controllers before node
shutdown, preserving original deadlines, checkpoint floors and unresolved
publication candidates. Background failure signals sibling cancellation and is
reported at the next synchronous stdio boundary; idle input is not preempted.
Explicit `current-native-v1` index reuse independently authenticates current
visibility and native commit/tree identity. Each immutable index retains its
original source positions and generations; those old positions cannot replace
the current run receipt. Hydration rechecks current path/blob membership and
original row/anchor lineage before returning exact bytes. Missing backing,
changed source, substituted labels, expired requests and budget exhaustion abort
the entire result. The selector adds no source-read capability or index-writing
permission, and an absent selector retains strict source-position matching.
Exact source bytes remain separate untrusted data, and omissions remain visible.
This read path grants no durable agent credential, effect or publication right.

#### Agent verifier trust root, check-receipt provenance, and autonomous merge boundary (`ATK-023`)

- **Threat (`ATK-023`):** A single local operator or compromised agent mints an
  undeclared Ed25519 key, fabricates a passing candidate manifest for a failing
  workflow, omits producer/sponsor keys, manipulates `--verifier-facts-seed` /
  `--producer-facts-seed` flags, supplies forged `--policy-json` or
  `--check-result` arguments to `fg queue land-autonomous`, replays a pre-change
  v1 attestation, or exploits a verifier key revoked between signing and
  publication.
- **Controls:**
  1. Verifier keys live in canonical repository state (`AggregateId::VerifierKey`,
     admin-controlled when review protection is installed) with explicit
     operation (`ecc`, `autonomous_merge`) and branch (`ref_scope_spec`) scopes
     and irreversible revocation, re-checked at BOTH verification and final
     publication basis (`reverify_enrolled_verifiers_at_final_basis_in`).
  2. `producer_pubkey` and `sponsor_pubkey` are mandatory non-zero inputs;
     self-signed or sponsor-signed attestations fail closed.
  3. Verifier independence facts come exclusively from canonical enrollment
     (`EnrolledVerifierFacts`, with unset dimensions recorded as
     `"not_established"` and counted as non-independent) and server-derived
     producer facts — never from caller seeds or attestation flags.
  4. Caller-supplied candidate manifests enter as `CheckReceiptProvenance::OperatorAsserted`
     and cannot satisfy required independent/executed checks unless matched
     byte-for-byte against `OneNode`'s own persisted `NodeProduced` workflow
     execution record.
  5. Autonomous merge (`fg queue land-autonomous` / `land_queue_head_autonomous_durable_in`)
     reads branch policy and trusted check publishers exclusively from canonical
     `AggregateId::AutonomousMergePolicy` and newest exact-commit
     `WorkflowCheckObservedNative` / `CandidateWorkflowCheckObservedNative`
     records, explicitly refusing `--policy-json`, `--check-result`,
     `--producer-facts-seed`, and `--current-attestation-epoch`.
  6. Expiry uses the single-node real authority clock (`current_authority_unix_seconds()`);
     legacy schema v1 attestations stay readable and always count as unverified;
     canonical publication refusals (including `ProtectedRefTransitionDenied`)
     always exit non-zero (`3`).

### 7.7 CI runner, workflow, cache, and supply-chain execution attacks

**Threats**

- runner/VM escape or cloud-metadata access;
- fork obtains protected secrets;
- cache poisoning across trust domains;
- workflow expression/injection or incompatible lowering;
- fabricated green check/artifact/log;
- orphan process/tunnel/credential after cancellation;
- package proxy/dependency substitution;
- malicious artifact published as release.

**Controls**

- immutable BuildInputCapsule and pinned runner image/toolchain;
- VM/sandbox profile, no metadata, explicit egress/proxy;
- short-lived brokered secrets under fork/trust policy;
- immutable trust-domain cache keys and verification;
- typed workflow lowering and unsupported-expression refusal;
- check/artifact receipts with source/toolchain/host/output/resource identity;
- cancellation/reaping/containment campaign;
- artifact/provenance/signature policy before canonical check/publication.

Native workflow output bindings consume only successful, complete and settled
observations. A step-level `steps.ID.outputs.NAME` environment reference must
name an earlier step in the same job; self, forward and unrelated references
refuse during compilation. Matrix instances cannot consume sibling captures.
Missing or failed producer values refuse before consumer execution, including
an otherwise eligible `always()` step. Resolved values share the existing
environment byte and name limits and enter only as literal environment data,
never script interpolation or recursively evaluated expressions. Captures are
immutable observations: later changes to an old output file cannot replace the
value used by a consumer or retained in check evidence.

Native matrix result conditions use only complete groups bound by the compiled
source identities. Every selected member must have a terminal observation;
generated-name prefixes and partial member sets cannot substitute. The same
reducer feeds execution and coordinator admission. Failure dominates skips,
but cancelled or refused dependencies still block downstream execution under
every status gate. Derived group values never create check facts or replace
the individual execution evidence, and matrix output aggregation remains refused.

The Unix [durable build-output store](docs/DURABLE_BUILD_OUTPUT_STORE.md)
reconstructs exact capsules and original receipt evidence, then replays reuse
operations within a caller-selected tenant/repository/store scope. It retains
class quarantine and its freshness fence across reopen. A structural refusal
does not append. A write or sync failure, or failure to retain a validated adverse
observation, disables the handle's reuse reads and requires caller reconciliation.
Private single-link custody, exclusive ownership, bounded records and current
lookup policy protect this local profile. An independently retained minimum pin
detects rollback of known records; an unpinned open or an in-file pin cannot
establish freshness. This is derived metadata, not a hostile same-account
boundary, payload authorization, signed remote attestation, or canonical check.
Trusted shell-workflow receipts do not acquire BuildInputCapsule reuse rights.

The native HTTP PR-collection controller is an explicit trusted-host profile.
Its execution acknowledgement covers every current and future visible
same-repository PR targeting the configured branch. Neither an HTTP token nor
workflow text can enable discovery or change its execution contract. A durable
grow-only inventory retains closed and hidden members' original responsibility;
missing execution custody or unknown closure stops the controller. Ordinary
head movement defers discovery without admitting a partial set. Source-head
results do not supply exact merge-candidate evidence or hostile-code isolation.

Native queue automatic landing is also an explicit trusted-host opt-in. Its
landing identity is configured separately from the CI writer and check
publisher and bound to permanent queue custody. Repository text cannot select
it. Every selected workflow must have a verified complete successful execution
and original committed check decisions; local completion/reporting markers are
insufficient. Read-only readiness consumes no seal and grants no permission.
Actual landing rechecks current authentication, reviews, checks and exact
queue/PR/ref/policy guards through ordinary atomic native admission. Original
attempts are synchronized before submission and reconcile before new work;
missing responses cannot mint refreshed retry keys. Corrupt or unresolved
custody blocks progress. Private-file checks and bounded records protect this
trusted operator profile; they do not isolate hostile scripts from their host
account or grant any remote token a landing permission.

The external GitHub PR capture/discovery CLIs and collection input guard check
both supplied and resolved parent ancestry before reading private inputs or
publishing outputs. A parent symlink cannot hide a Git worktree; aliases outside
worktrees remain permitted.
Final-file symlink, owner, single-link and create-only checks remain separate.
This assumes a cooperative local filesystem, not a hostile same-account parent
that races directory replacement. These paths grant no native authority.

The Linux sparse-directory candidate in `fgit-runner::sparse_workspace`
uses a broker-owned private parent descriptor, no-symlink/no-cross-mount
resolution, exclusive creates and workspace leases, and manifest-directed
output import. Hardlinks, special files, unexpected permissions, mutable
read observations and undeclared input changes refuse beside permitted
regular-file cases. Root-last staging is local derived state; its marker is
neither authorization nor a repository commit. Cleanup failures remain
unsettled obligations. The broker must quiesce trusted tools before import
and protect the parent from concurrent rename. This adapter does not supply
the hostile runner boundary; those requirements remain with the registered
containment substrate and its independent campaign.

Uninitialized submodules retain their exact parent-tree gitlink identities and
materialize only as empty private directories. Their foreign commits are never
read, fetched or granted inherited credentials. Declared outputs cannot replace
or descend into them. After trusted processes quiesce, bounded descriptor-relative
checks reject replacement, symlink substitution, changed permissions and nonempty
directories before edit import, artifact capture or a successful workflow result.
The same checks run on reopen; cleanup remains a separate obligation after refusal.
This permits work on the parent repository, not recursive submodule execution.

The opt-in `selected-file-link-copies-v1` host projection creates ordinary
private copies for Git file links. Resolution uses only the already selected
manifest and separately authorized regular target; unselected, external,
directory, chained and gitlink targets refuse. No host link is created or
followed. Alias paths and their targets cannot overlap outputs or artifact
selections. Expanded copy bytes and retained identity handles consume finite
budgets; mutation, replacement, hard links and symlink substitution refuse
before accepting output. The original Git symlink text and OID remain unchanged
in export. The profile is bound into host/cache identity and the CLI execution
request. It is an explicit immutable input projection for trusted local tools,
not POSIX symlink emulation or a change to the TreeFS DataOnly capability.

### 7.8 ATP-Git and peer/cache attacks

**Threats**

- false have summary causes missing bytes;
- malicious delta basis or reconstruction map;
- path/relay/tunnel privacy downgrade;
- peer lies about pieces/availability or sends corrupt data;
- swarm amplification/endgame DoS;
- trust-scoped cache poisoning;
- adaptive controller chooses unsafe overhead/path;
- RaptorQ decoder bomb.

**Controls**

- final closure and native object identity verification;
- authenticated profile/manifest/basis identity;
- typed path security/privacy/budget constraints;
- bounded paths/peers/pieces/duplicates/memory/work;
- peer/cache trust ledgers and quarantine;
- deterministic fallback to ordinary transfer;
- identity-bound policy/regime/hard floors/ceilings;
- original commitment verification and decoder limits;
- loser cancellation/drain obligations.

### 7.9 Webhooks, integrations, imports, and SSRF

**Threats**

- callback reaches loopback/private/link-local/metadata/admin endpoints;
- DNS rebinding/redirect/IPv6 encoding bypass;
- signature/replay/confused tenant;
- unbounded retries/fanout/payload;
- imported forge state bypasses policy or drops semantics;
- integration token overbroad or leaked.

**Controls**

- URL canonicalization, DNS/IP revalidation, redirect caps, restricted-range policy;
- signed stable delivery IDs, timestamps/nonces, at-least-once idempotency;
- egress capabilities and network budgets;
- bounded queues/backoff/dead letter/evidence;
- migration adapters produce explicit unsupported/loss reports;
- narrow integration tokens and immutable audit.

### 7.10 Markdown, diff, image, SVG, and document attacks

**Threats**

- script/active content/XSS;
- malicious links/images/data URIs/remote fetch;
- parser/layout/font/image/decompression resource exhaustion;
- source-span/review-anchor misattachment;
- renderer differs across human/API/agent surfaces;
- generated content hides security-relevant text.

**Controls**

- one safe source-spanned AST lineage;
- raw active content escaped/disabled by default;
- host-brokered remote assets and policy;
- strict bytes/nesting/table/code/font/image/layout/output budgets;
- deterministic rendering/goldens;
- exact/remapped/ambiguous/outdated review-anchor states;
- no renderer/network/file ambient authority.

### 7.11 Search, graph, vector, and Context Packet attacks

**Threats**

- unauthorized content leaks through snippet/embedding/neighbor/aggregate;
- mixed or stale generation influences security decision;
- graph edge/model hallucination treated as exact;
- adversarial repository poisons ranking/context;
- query fanout/graph traversal DoS;
- cache/view revision confusion;
- tie-break nondeterminism changes reviewer/context choice.

**Controls**

- authorization before candidate disclosure and inherited labels;
- Initial reads check an independent host read context before index/source I/O;
  retained result labels bind namespace, checked host/principal, source and
  generation vector, including independent old index provenance on revalidation;
- context hydration retains original row-label membership and saved verified
  file/anchor/excerpt commitments under the original result budget. These
  unkeyed derived digests never grant access, authenticate a source, or permit
  cross-principal cache reuse; standalone search APIs are outside this profile;
- immutable predecessor-linked anti-rollback generations;
- query pins one generation vector;
- exact/deterministic/statistical edge types;
- canonical revalidation for authority-sensitive operations;
- bounded candidate/fanout/depth/token budgets;
- closed tie-break policy and decision-path/complexity witness;
- source spans/provenance/omissions in Context Packets;
- deterministic fallback when models unavailable.

### 7.12 RaptorQ, repair, checkpoint, and GC attacks

**Threats**

- wrong-source/malicious/stale symbols;
- decoder resource attack;
- valid old bytes overwrite newer placement;
- repair resurrects deleted/expired data;
- scrub/repair loop causes DoS;
- capsule/checkpoint signature or root rollback;
- GC omits PR/legal-hold/migration/backup/in-flight root;
- approximate filter false negative authorizes deletion.

**Controls**

- authenticated source/profile/symbol identity and strict decoder budgets;
- verify all original commitments/codec/tenant;
- reread authority/retention before placement commit;
- repair as normal authority-governed effect with obligation/evidence;
- rate/debt/governor/kill switch;
- body-first/root-last and highest-ack anti-rollback;
- root registry, exact reachability, tombstone/grace/revalidation;
- model/property/fault/clean-restore campaigns;
- approximate structures only as accelerators.

### 7.13 Federation and local-first attacks

**Threats**

- signed peer equivocation/replay/key rollback;
- CRDT last-writer-wins applied to protected refs;
- spam/moderation abuse;
- remote object advertisement without availability;
- offline proposal assumes stale policy/base still valid;
- foreign evidence replayed from an older commit, a different repository incarnation, or past its expiry window to satisfy a protected-branch rule on newer merges or direct pushes, exporter-chosen claim ranks exceeding local trust ceilings, or weaker superseding records ignored (`frankengit-evidence-bound-to-commit-8d3np`, `ATK-022`);
- schema skew or unknown required event.

**Controls**

- signed key history, domain/version/sequence, equivocation evidence;
- operation-class CALM registry; protected refs remain local coordinated admission;
- observations/proposals/mirror namespaces rather than remote authority;
- foreign evidence binds its subject (`repository_incarnation`, `object_format`, `commit_id`, and optional `tree_id`) as typed canonical fields in schema v1.1; legacy v1.0 records without a typed subject stay readable and never satisfy branch rules. Each rule explicitly selects `Candidate` (exact commit, with opt-in `allow_same_tree` for squash/rebase) or `Dependency` (named upstream incarnation/format/commit, never satisfying candidate rules). Policy enforces per-signer maximum claim ranks (failing closed to `Benchmark` when omitted) and authority-clock age bounds stamped at import time; any verified superseding record from the same origin invalidates its predecessor even when weaker; evaluation reruns at every attempted basis while terminal lost-reply retries retain their original decision (`frankengit-evidence-bound-to-commit-8d3np`, `ATK-022`);
- local policy/moderation and rate limits;
- availability/repair evidence distinct from identity;
- offline bundle revalidation against current head/policy;
- unknown required version fails closed.

### 7.14 Operator, key, dependency, and release compromise

**Threats**

- admin edits local repository/SQLite/bucket/root manually;
- signing/KMS/release key stolen;
- dependency/compiler/build script/proc macro compromised;
- local DSR host/SSH route/source checkout tampered;
- partial/mismatched assets uploaded;
- a local signed artifact changes after its prefix was read, while filesystem
  timestamp observations remain indistinguishable;
- GitHub account or release page altered;
- rollback to vulnerable binary/toolchain/configuration.

**Controls**

- all supported mutation/repair/migration through typed protocols;
- break-glass capabilities, dual control where policy, immutable audit;
- key purpose separation, rotation/revocation/threshold/archive recovery;
- closed dependency registry, one lock/constellation, transitive unsafe/build evidence;
- dated nightly and intentional advancement;
- DSR exact source/host/toolchain/target attempt identities;
- exact asset allowlist/checksums/SBOM/provenance/signatures/installer smoke;
- streamed source attestations compare two complete content traversals through
  one descriptor, with identity checks and the original cancellation/deadline
  bounds; authenticated copies additionally verify quarantine before install.
  Matching reads require a quiescent operator filesystem and do not establish
  an atomic snapshot or protection against arbitrary concurrent writers;
- local signed release manifest published last;
- remote mirror reconciliation and update anti-rollback;
- independent rebuild/verification for high assurance.

## 8. Cryptographic architecture

- Native Git identity uses repository hash format exactly.
- Internal IDs are domain-separated, versioned, algorithm-typed canonical digests.
- Signatures bind unsigned logical bodies; mutable placement/acknowledgements do not create circular identity.
- AEAD/envelope encryption binds tenant/repository/object class/key purpose/version.
- TLS/authenticated transport uses approved pure-Rust Asupersync/Rust ecosystem primitives under dependency policy.
- Keys are separated for identity, authority/admin, capsule, evidence, package/release, webhook, tenant encryption, and recovery.
- Rotation/revocation/mixed-version/algorithm deprecation are explicit formats and tested state machines.
- Fundamental pure-Rust crypto dependencies are preferred over bespoke unreviewed primitive implementation.

Content address proves byte identity, not authorship; signature proves key use, not benevolence; encryption does not replace authorization or deletion evidence.

## 9. Privacy and data minimization

- Tenant/repository/security/encryption/dedup domains are explicit.
- Private content is excluded from telemetry by default; keyed digests replace raw content hashes when membership tests matter.
- Context Packets minimize disclosed content and record authorization/omissions.
- Logs/evidence use structured redaction and tenant-controlled encryption/selective disclosure.
- Cross-tenant physical dedup is initially disfavored.
- Deletion language distinguishes logical invisibility, grace/tombstone, physical placements, backups/repair material, and cryptographic erasure.
- Hosted documentation discloses operator decryption capability per key profile.

## 10. Security-critical state machines

### 10.1 Object admission

```text
Received -> Quarantined -> BoundedParsed -> NativeIdentityVerified
         -> Closure/PolicyAccepted -> Staged -> Visible -> DurabilitySatisfied
```

Failures are typed. Duplicate exact identity is idempotent. Staging does not imply visibility.

### 10.2 Repository mutation

```text
Received -> Authenticated -> Canonicalized -> Sealed
         -> BasisRead -> Prepared -> Batched -> CASAttempted
         -> Committed | Refused | RetrySameSeal
         -> Outbox/MaterializationDrain -> Response
```

Ambiguous response resolves through authority/outcome lookup.

### 10.3 Agent Intent Run

```text
Draft -> Sponsored -> CapabilitiesIssued -> Context/TreeFSReady -> Running
      -> EvidenceSubmitted -> Verification -> PublicationDecision
      -> Quiescent | ContainedFailure
```

Cancel/budget/refusal do not become terminal until obligations resolve or containment is explicit.

### 10.4 CI job

```text
Admitted -> BuildInputCapsuleVerified -> Isolated -> Running
         -> OutputsSealed -> Attested -> PolicyAccepted -> Published
         -> Quiescent
```

Unattested/debug outputs cannot satisfy protected checks.

### 10.5 Repair

```text
Detected -> Quarantined -> SymbolsGathered -> Decoded -> CommitmentsVerified
         -> Authority/RetentionRevalidated -> PlacementCommitted | Discarded
         -> Attested
```

### 10.6 Release

```text
RunCreated -> TargetAttempts -> AssetsVerified -> Tests/Smoke/SBOM/Signatures
           -> CompleteMatrix -> LocalManifestSigned/Published
           -> RemoteMirrorsReconciled
```

No complete matrix means no authoritative release.

## 11. Detection and adaptive controls

E-processes/conformal/change-point/no-regret systems may monitor authorization denials/replays, force/ref conflict regimes, corruption/repair demand, cache/generation divergence, runner indicators, secret scanning, exfiltration volume, webhook/federation behavior, and rollout/resource regimes.

Automatic actions are bounded/reversible: reduce budgets/concurrency, disable/quarantine cache or worker, stop rollout, increase sampling, require stronger review, or route to human incident handling.

Every detector binds population/selection/window/regime/candidate/fallback/assumptions and maximum action. It cannot solely drive permanent identity sanction, public accusation, history mutation, deletion, access grant, or billing.

## 12. Security verification program

Required lanes include:

1. constitutional dependency/unsafe/FFI/subprocess/runtime scans;
2. Git/object/pack/wire/archive/document/workflow/package/webhook fuzzing and resource tests;
3. authority/seal/outcome/head/CAS model and fault tests;
4. differential Git and declared API/workflow compatibility;
5. deterministic distributed/concurrency/cancellation/obligation simulation;
6. storage corruption/endpoint/tenant/lifecycle/anti-rollback campaigns;
7. TreeFS path/adapter/workspace isolation and materialization poisoning;
8. ATP peer/path/cache/swarm/adaptive/decoder adversarial suites;
9. repair/GC/checkpoint/restore and legal-hold races;
10. agent prompt/tool/context/secret/capability/verifier red teams;
11. runner escape/cache/fork-secret/egress/orphan campaigns;
12. search/graph authorization, generation, tie-break, poisoning, and fanout tests;
13. cryptographic vector/domain/key rotation/revocation failure tests;
14. DSR host/source/SSH/asset/signature/SBOM/remote-reconciliation attacks;
15. independent review before hosted production and after authority/key/runner/federation changes.

See [`VERIFY_SPEC.md`](VERIFY_SPEC.md).

## 13. Severity and response

| Severity | Examples | Response |
|---|---|---|
| Critical | unauthorized head/ref mutation; cross-tenant private-code disclosure; release-signing/manifest compromise | stop affected publication/distribution, revoke/contain, preserve evidence, rotate/recover, notify under policy, public post-incident scope |
| High | runner escape with credential access; authority rollback ambiguity; policy bypass; capsule equivocation | quarantine domains, revoke capabilities, determine full exposure window, repair/restore/validate |
| Medium | bounded DoS; stale derived generation; durability below target without canonical loss | mitigate, narrow affected claims/SLO, clear debt, add regression |
| Low | unreachable defense-in-depth defect | track and fix through normal evidence gates |

Severity follows demonstrated capability/blast radius, not intent.

## 14. Incident evidence and disclosure

A private reporting channel and stable encrypted evidence identity are required before production code. Incident packs include, subject to confidentiality:

- affected namespaces/cells/backends/hosts/time/sequence window;
- exact head/RCR/capsule/policy/configuration/binary/toolchain/dependency identities;
- actor/capability/secret/effect history;
- detection, containment, repair, restore, and release timeline;
- integrity/confidentiality/availability/claim impact;
- replay completeness and missing artifact classes;
- failed invariant/control/test assumption;
- permanent fix, negative evidence, and new release gate.

“Human error” is not a root cause; the analysis identifies why one mistake had that effect.

## 15. Residual risks

1. Full Git compatibility is a large semantic/parser surface.
2. Authorized malicious changes remain possible.
3. Legacy SHA-1 names remain legacy SHA-1 names.
4. Host OS/hypervisor runner isolation is platform-specific and high risk.
5. Agents/verifiers/tests can agree on wrong logic within their authority.
6. Key/operator/binary control remains powerful despite audit/attenuation.
7. New decision/ATP/TreeFS/repair protocols require long adversarial maturation.
8. Aggregate economic denial of service can remain costly despite bounded operations.
9. Signed federation proves origin, not truth or availability.
10. Statistical governance can drift toward overreach under operational pressure.
11. First-party safe Rust does not audit all transitive dependency unsafe or compiler defects.
12. Object-store CAS guarantees can be invalidated by undocumented provider/gateway changes; continuous conformance is required.

## 16. Security definition of done for production v1

Production v1 requires:

- release-blocking authority/transaction/repair/GC/capability invariants at E4 or stronger where specified;
- declared pure-Rust Git conformance and hostile resource matrix;
- no first-party unsafe/FFI/foreign-Git/runtime/dependency violation;
- deterministic crash/partition/retry/cancel/obligation campaigns with no ambiguous canonical outcomes;
- cross-tenant storage/cache/index/context/runner/log/repair isolation campaign;
- independent review of authority, Git codec, capability, TreeFS, runner, key, repair/GC, and release boundaries;
- signed root-last local DSR release with rollback/reconciliation protection;
- clean independent capsule/object-fabric restore and measured scoped RPO/RTO;
- tested key loss/rotation/compromise/break-glass and incident response;
- no unbounded critical/high finding without explicit time-bounded owner exception and claim demotion;
- product/security wording matching the exact tested deployment profile.

Until then, security statements remain architecture proposals or scoped evidence claims.
