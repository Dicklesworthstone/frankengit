# FrankenGit Normative Protocol Contracts

**Status:** normative architecture contract for the pre-implementation phase  
**Version:** 2.0  
**Last revised:** 2026-08-19  
**Precedence:** this document governs identity, admission, ordering, publication, recovery, retry, cancellation, Git compatibility, memory safety, agent authority, repair, generation activation, and release evidence. When a summary, diagram, backlog item, or older exploratory passage disagrees, this document wins until the conflict is removed.

FrankenGit preserves ordinary Git behavior while making repository truth independent of one mutable bare repository, one C Git process, one external metadata database, or one elected materialization primary. The production implementation is pure Rust, uses Asupersync as its sole runtime, forbids first-party unsafe code, and never links or invokes another Git engine in production.

## 1. Normative vocabulary

The words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are normative.

- **Git object** means a blob, tree, commit, or annotated tag encoded according to the repository’s declared Git object format.
- **Git object ID** means `(hash_algorithm, digest_bytes)`. SHA-1 and SHA-256 domains are distinct typed values.
- **internal object ID** means a domain-separated digest over one FrankenGit canonical body. It never replaces a Git OID.
- **transaction seal** is the immutable object that binds one logical mutation identity to one exact semantic request.
- **prepared transaction capsule** is reusable validation/policy/effect evidence against one authority-head basis.
- **repository decision** is the immutable terminal `Committed` or `Refused` result for one sealed transaction.
- **repository decision batch** is the immutable ordered publication body containing one or more terminal decisions and zero or more committed Repository Commit Records.
- **Repository Commit Record (RCR)** is the canonical source/forge mutation record for one committed logical transaction.
- **repository authority head** is the small authenticated root selected by one linearizable conditional write.
- **authority version token** is an opaque backend conditional-write token obtained from a previously authenticated head read and protected against ABA by the head’s monotone generation/predecessor checks.
- **decision sequence** orders every canonical terminal decision, including refusals.
- **repository sequence** orders committed RCRs only.
- **forge position** is the authenticated logical position of every canonical forge stream.
- **materialization** is a disposable Git-compatible or workspace representation derived from canonical truth.
- **generation authority** is an anti-rollback root that selects one immutable search, graph, compaction, policy, workspace, or release generation.
- **request rejection** occurs before a transaction seal and is not repository history.
- **transaction refusal** is a canonical terminal decision after sealing.
- **staged, visible, and durable** are distinct publication epochs defined in §9.

## 2. Constitutional implementation boundary

### 2.1 Pure-Rust Git engine

FrankenGit MUST implement in safe Rust:

- Git object parsing and encoding;
- native OID computation;
- pack parsing/writing and delta resolution;
- pack indexes, MIDX, bitmaps, and commit-graph materializations where supported;
- pkt-line, sideband, upload-pack, and receive-pack behavior;
- refs, symrefs, namespaces, atomic push, shallow/partial clone, tags, notes, and hidden refs;
- diff/merge behavior promised by the compatibility registry;
- quarantine, collision defense, reachability, and resource limits.

A production feature MUST NOT link `libgit2`, C Git, JGit, Dulwich, or another Git engine; invoke `git` as a subprocess; or hide an external engine behind a fallback. The upstream Git executable MAY run as a separately pinned, sandboxed differential oracle in development/conformance lanes.

### 2.2 Runtime and unsafe code

- Asupersync is the sole async runtime.
- Every first-party crate declares `#![forbid(unsafe_code)]`.
- No first-party production crate links foreign-language runtime code through FFI.
- Optimized paths retain a safe scalar/reference oracle.
- Dependency exceptions follow `DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md` and the checked registry.

## 3. Identity domains

### 3.1 Native Git identity

A repository has one declared object format. Every API that can cross repository context carries the hash algorithm explicitly. Equal digest bytes under different algorithms are not equal identities. FrankenGit MUST NOT silently translate SHA-1 to SHA-256 or expose an internal digest as a Git OID.

An internal Git envelope MAY bind the native OID, type, length, exact canonical object bytes, and a stronger internal digest for collision/corruption defense. Native compatibility identity remains unchanged.

### 3.2 Internal immutable identities

Every immutable FrankenGit body uses a versioned domain-separated encoding:

```text
InternalObjectId = H(
    domain_tag ||
    schema_id ||
    canonical_body_bytes
)
```

The typed identity includes algorithm and domain. Canonical body bytes exclude mutable placement, transport framing, store version tokens, and signatures unless the specific schema says otherwise.

### 3.3 Request and transaction identities

A `RequestId` traces one network attempt and has no idempotency authority.

There is exactly one normative derivation of the logical mutation identity:

```text
TxId = H(
    "frankengit/ref-txn/v2" ||
    tenant_id ||
    repository_id ||
    authenticated_principal_id ||
    idempotency_key ||
    canonical_request_digest
)
```

The canonical request digest binds every client-visible semantic field: expected-old refs, proposed new native OIDs, force/atomic flags, push options, requested forge transitions, policy-visible metadata, path/effect scope, and schema version. Pack encoding, quarantine placement, derived object-closure manifest, retry count, receiving node, connection, wall-clock timestamp, random server nonce, and authority-head basis are excluded. Equivalent retries may supply different valid pack encodings for the same requested object identities; the validated closure belongs to prepared evidence, not logical request identity.

Reusing an idempotency key with a different canonical request digest is a typed pre-decision rejection and MUST NOT alias the first request.

## 4. Authority-store contract

Canonical publication requires an `AuthorityStore` implementation that proves:

- strong `put_if_absent` for transaction seals;
- read-after-write consistency for known keys;
- linearizable compare-and-swap replacement of one repository head key;
- no lost updates through gateways, proxies, failover, or replication;
- monotone/ABA-safe version tokens or an equivalent body-generation check;
- complete-or-absent immutable object puts;
- bounded and typed errors;
- authenticated endpoint/credential scope;
- recovery from a known root without relying on object listing.

“S3-compatible” is not a proof. Each backend passes the authority conformance and fault suite. The embedded profile implements the same semantics with FrankenSQLite. A weaker backend cannot be used for canonical mutation merely because it stores bytes durably.

## 5. Sealing and admission

### 5.1 Pre-seal request rejection

Authentication failure, malformed framing, unsupported capability, request-size/resource violation, tenant suspension, and coarse ingress throttling MAY reject before a seal exists. Such a response MUST NOT claim `Committed`, `Refused`, or non-commit after an ambiguous attempt.

### 5.2 Transaction seal

The gateway canonicalizes the semantic request, derives `TxId`, and conditionally creates:

```rust
struct TransactionSealBody {
    tx_id: TxId,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    authenticated_principal_id: PrincipalId,
    idempotency_key_digest: Digest,
    canonical_request_digest: Digest,
    request_schema: SchemaId,
}
```

The deterministic seal key is scoped by tenant/repository/`TxId`.

- absent → create the stable request-identity body;
- present with matching principal/request/idempotency/schema fields → retry continues using the existing seal;
- present with any conflicting stable field → `IdempotencyKeyReuse` rejection.

Admission capability, policy epoch, issuer, and first-seen time are separate immutable admission receipts over the seal ID; they are not fields a retry must regenerate. Commit policy is reevaluated against the current pinned authority snapshot. A seal is durable identity, not a commit or ordering event. Request-scoped object staging may expire; the seal/request digest persists according to policy so a retry can safely re-upload equivalent missing bodies.

### 5.3 Exactly one terminal decision

A sealed transaction eventually appears at most once in the authenticated decision history as:

```rust
enum DecisionOutcome {
    Committed { repository_commit_id: RepositoryCommitId },
    Refused { code: RefusalCode, refusal_record_id: RefusalRecordId },
}
```

There is no canonical `Cancelled` terminal outcome. Infrastructure interruption before publication leaves the sealed transaction undecided and retryable. Client cancellation cannot erase or redefine a decision.

## 6. Prepared transaction capsule

Validation emits an immutable capsule against one authority-head basis:

```rust
struct PreparedTxnCapsule {
    tx_id: TxId,
    seal_id: TransactionSealId,
    basis_head_id: RepositoryAuthorityHeadId,
    basis_rcr_id: Option<RepositoryCommitId>,
    normalized_intent_root: Digest,
    net_effect_root: Digest,
    object_closure_root: Digest,
    read_witness_root: Digest,
    write_witness_root: Digest,
    policy_input_root: Digest,
    policy_decision_root: Digest,
    resource_receipt_root: Digest,
    verifier_root: Digest,
    preparation_profile: PreparationProfileId,
}
```

The capsule MUST bind all inputs needed to decide whether it remains reusable after a lost CAS. It cannot authorize publication by itself.

Preparation includes:

- full Git quarantine/object validation;
- exact native OID and strong-digest checks;
- object closure/reachability;
- expected-old refs and force semantics;
- candidate forge transitions;
- one pinned policy/configuration snapshot;
- capability and quota checks;
- normalized intent/effect construction;
- conflict/read/write witnesses;
- deterministic decision evidence.

## 7. Repository Commit Record

Each successful logical transaction emits one RCR:

```rust
struct RepositoryCommitRecord {
    repository_id: RepositoryId,
    repository_sequence: RepositorySequence,
    parent_rcr_id: Option<RepositoryCommitId>,
    tx_id: TxId,
    principal_snapshot_id: PrincipalSnapshotId,
    canonical_request_digest: Digest,
    ref_delta_root: Digest,
    resulting_ref_root: Digest,
    object_closure_root: Digest,
    forge_event_batch_root: Digest,
    resulting_forge_position_root: Digest,
    policy_epoch: PolicyEpoch,
    policy_decision_root: Digest,
    invariant_evidence_root: Digest,
    outbox_effect_root: Digest,
    retention_delta_root: Digest,
}
```

`object_closure_root` commits this decision's closure only: the native objects
the transaction admits, plus already-selected objects it names. It is not the
repository's complete reachable closure. The authority-selected (serving)
closure at a head is the union of the closures of every committed RCR back to
genesis, so naming an already-selected object leaves that union unchanged. An
explicit admitted-membership capsule profile (§23) may checkpoint a complete
prefix of that same union; it does not change this per-decision commitment.
- Receive names its uploaded objects and every reused ref root.
- A merge, squash or fast-forward names the objects it adds above the selected
  closure, plus its base, both parents and its candidate.
- A pull-request, review, anchored-comment or workflow-check record names only
  the already-selected objects its event refers to.
- Issue, protection and unanchored-comment records commit an empty closure.

The RCR identity hashes the unsigned canonical body. `parent_rcr_id` equals the previously committed RCR except repository creation. Source-control ref effects and associated forge transitions are one record. A PR merge cannot become visible without its target ref update, and an RCR classified as a PR merge cannot move the ref without the corresponding forge event batch.

## 8. Repository decision batch and authority head

### 8.1 Decision batch

```rust
struct RepositoryDecisionBatchBody {
    repository_id: RepositoryId,
    predecessor_head_id: RepositoryAuthorityHeadId,
    predecessor_head_generation: u64,
    first_decision_sequence: DecisionSequence,
    decisions: Vec<RepositoryDecision>,
    committed_rcrs: Vec<RepositoryCommitRecord>,
    resulting_ref_root: Digest,
    resulting_forge_position_root: Digest,
    resulting_outcome_index_root: Digest,
    resulting_retention_root: Digest,
    resulting_outbox_root: Digest,
    resulting_policy_epoch: PolicyEpoch,
    batch_evidence_root: Digest,
    compaction_generation_link: Option<Digest>,
}
```

A decision sequence is gap-free across all terminal decisions. Repository sequence is gap-free across committed RCRs. Batch order is deterministic and each decision is evaluated with read-your-own-prior-decisions within the batch.

`batch_evidence_root` has one meaning: a Merkle commitment over this batch's
decision evidence. Its leaves follow `decisions` in canonical decision-sequence
order. A committed leaf carries that decision (including its final
`RepositoryCommitId`) followed by the canonical payload of its matching RCR,
which binds the policy, invariant, outbox, retention, and forge evidence roots.
A refused leaf carries that decision and its `RefusalRecordId`; the immutable
refusal record identity binds the refusal's evidence root. Leaves use the
registered `MerkleLeaf` domain, interior nodes use the registered `MerkleNode`
domain, both use schema family `decision-batch-evidence-merkle` version `1.0`,
and an odd-width level duplicates its final child. One decision has its leaf as
the root. `PublicationPlan::seal` derives and verifies this root from final
stamped records; no admission provider or caller may mint it.

`compaction_generation_link` is separately optional. It is `Some` exactly for
a compaction publication and carries that compaction record's generation
identity digest; ordinary decision batches carry `None`. Compaction validates
this linkage field and never repurposes `batch_evidence_root` for it.

### 8.2 Authority head

```rust
struct RepositoryAuthorityHeadBody {
    repository_id: RepositoryId,
    generation: u64,
    predecessor_head_id: Option<RepositoryAuthorityHeadId>,
    decision_tail_id: Option<RepositoryDecisionBatchId>,
    latest_decision_sequence: DecisionSequence,
    latest_committed_rcr_id: Option<RepositoryCommitId>,
    latest_repository_sequence: RepositorySequence,
    ref_root: Digest,
    forge_position_root: Digest,
    outcome_index_root: Digest,
    retention_root: Digest,
    outbox_root: Digest,
    configuration_root: Digest,
    policy_epoch: PolicyEpoch,
    format_registry_epoch: RegistryEpoch,
    last_checkpoint_id: Option<RepositoryCapsuleId>,
}
```

### 8.3 Linearization point

The mutation linearizes at the successful conditional replacement of the repository head from the exact predecessor authority version token to the new authenticated head bytes.

That successful conditional replacement of the repository head simultaneously makes canonical:

- every terminal decision in the referenced batch;
- each committed RCR in order;
- resulting ref and forge-position roots;
- outcome-index root;
- retention and outbox roots;
- policy/configuration position encoded in the head.

Bodies may be staged earlier but are unreachable canonically. External effects occur later through outbox obligations. Refusals consume decision sequence but do not advance repository sequence or source/forge roots.

### 8.4 Outcome accelerators

A direct `TxId` → decision pointer is a repairable accelerator, not a second truth. If missing after a crash, replay from the authority head reconstructs it. A conflicting accelerator fails closed.

The terminal decision record and the successor-head conditional replacement are **one atomic publication**: the outcome entry is part of what the head CAS makes durable, never a separate write issued after it. §8.3 already makes the referenced batch's terminal decisions canonical at that single linearization point, and this clause states the consequence a publisher must not evade — completing a decision with a second write that can be lost creates a window in which a head is canonical while its decision record is not. Duplicate-decision detection therefore consults the **authenticated decision stream reachable from the current head, never the presence or absence of an accelerator entry**. A missing accelerator row means "resolve this authoritatively from the head", never "no decision exists"; that inference is a time-of-check/time-of-use error which promotes a derived projection to authority, and a derived index may accelerate but never decide. A CAS loser reuses, revalidates, and reprepares the same sealed request and converges on the one terminal outcome. Ruled on bead `frankengit-fg007b-seal-races-ujf`, comment 1243, after an independent seal-race campaign exhibited a lost-response schedule that admitted a second terminal decision for a single `TxId`.

## 9. Publication epochs

Every persistent pipeline distinguishes **staged**, **visible**, and **durable**, but FrankenGit does not impose one universal ordering that would contradict different acknowledgement profiles.

- **staged:** immutable candidate bodies exist but no authority root references them;
- **visible:** an authority or generation root references them and clients may observe them;
- **durable:** the declared placement/repair/failure-domain predicate is satisfied.

Allowed transition graphs are profile-versioned. The default canonical source-code profile is:

```text
Absent -> Staged -> DurabilitySatisfied -> Visible
```

A lower-value derived generation MAY use:

```text
Absent -> Staged -> Visible(with DurabilityObligation) -> Durable
```

A workspace MAY have a local-visible overlay before a root-last durable snapshot. Every acknowledgement names the exact state/profile and outstanding obligation. Upload completion never implies visibility or durability, and visibility never implies a stronger durability class unless the profile proves it.

### 9.1 Single-node embedded durability profile (`FsqliteAuthorityStore`)

Under the ratified single-node release profile (`frankengit-epic-zy8q.2`, `frankengit-push-ack-before-durable-9kt0k`), the embedded `FsqliteAuthorityStore` implements the default ordering `Absent -> Staged -> DurabilitySatisfied -> Visible` for single-node local power-cut durability:

- **Default `PRAGMA synchronous = FULL` from statement 1:** Every writable authority connection executes `PRAGMA synchronous = FULL` (`WalCommitSyncPolicy::PerCommit`) before DDL or any repository write, so every committing write transaction flushes `authority.fsqlite-wal` to local storage before returning.
- **Explicit pre-head staging opt-out:** Only immutable body staging transactions whose frames are immediately covered by a subsequent `SyncedFull` head-publication commit in the same WAL stream may opt out of intermediate WAL fsyncs, and only when explicitly named at the call site and listed in `fgit_authority_fsqlite::durability::DEFERRED_SYNC_OPT_OUTS`. Every transaction whose reply reports a persisted change — head publication, terminal outcomes, repository/account/token/credential changes, PR approvals, merges, branch deletions, `fg agent settle` acknowledgements, and delivery records — stays `SyncedFull`.
- **Crash and power-cut recovery closure:** WAL commit sync (`9kt0k`), first-opener stale `-shm` rebuild (`frankengit-stale-wal-index-owayu`), and WAL pre-sync before checkpoint database overwrites (`frankengit-checkpoint-log-sync-iq68j`) compose so an acknowledged push, merge, branch deletion, approval, token/credential revocation, or `fg agent settle` acknowledgement survives a sudden power cut on a local filesystem honoring `fsync`/`fdatasync`.
- **COMMIT-time sync failure is `Ambiguous`, never `Refused`:** An I/O or sync error observed during `COMMIT` returns `AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse)` (surfaced as `outcome_unknown` / HTTP `503`), permanently taints that connection against reuse (`EngineError::CommitSyncTainted`), and closes without checkpointing so a fresh connection reconciles committed state from disk. Pre-COMMIT I/O failures remain `AuthorityFailure::Refused(AuthorityRefusal::Unavailable)`.
- **Explicit non-claims:** Local single-node WAL durability proves single-node storage persistence on a filesystem/device that honors `fsync`/`fdatasync`. It does **not** claim whole-log checkpoint backfill into the main `.fsqlite` image (`NEG-023`), nor multi-node / multi-region replication (`frankengit-fg036b-distributed-faults-3ab`).

## 10. Canonical transaction algorithm

```text
handle(request, authenticated_principal, request_context):
  1. Perform bounded framing/protocol/size/coarse authorization checks.
  2. Canonicalize the complete semantic request.
  3. Derive the one TxId defined in §3.3.
  4. Query the outcome accelerator and authenticated outcome index.
  5. Conditionally create the stable TransactionSeal or verify the existing seal’s stable fields.
  6. Reserve object/quota/preparation obligations.
  7. Read one authenticated RepositoryAuthorityHead H and required immutable roots.
  8. Validate quarantine/object graph and compute exact closure C.
  9. Evaluate intents in source order against snapshot H with read-your-own-writes.
 10. Pin one policy/configuration epoch and evaluate deterministic policy.
 11. Produce target-disjoint net effects, witnesses, and PreparedTxnCapsule P.
 12. Publish P to a bounded per-core ready slot.
 13. A combiner rereads current head Hc and selects compatible ready capsules.
 14. Revalidate/refine witnesses and sequentially execute candidates on scratch state.
 15. Stage the RepositoryDecisionBatch B, RCR bodies, roots, and candidate head Hn.
 16. Attempt compare_exchange(head_key, Hc.version_token, canonical(Hn)).
 17. If CAS wins, settle publication obligations and return/query terminal outcome.
 18. If CAS loses, reread authority; if TxId is now terminal, return it.
 19. Otherwise deterministically preserve, refine, rebase, or re-evaluate the same sealed request.
 20. Drain outbox/materialization effects after commit under separate obligations.
```

No step shells out to Git in production. No policy decision reads mutable external network state inside the publication boundary.

## 11. Per-core preparation and microbatching

- A transaction remains owned by one preparation lane after parsing begins.
- Lane-local buffers and object validators avoid shared hot-path mutation.
- Ready-slot publication is reserve/commit/abort.
- A combiner may batch multiple compatible decisions into one head CAS.
- The deterministic selection/tie-break policy is versioned and receipted.
- Interactive latency, bytes, decisions, witness work, and policy epochs bound a batch.
- Two combiners may race; the head CAS, not combiner identity, establishes authority.

Each logical transaction retains its own `TxId`, terminal outcome, and RCR. Batching never changes client atomicity.

## 12. Conflict witnesses and value-of-information refinement

Prepared transactions begin with conservative witnesses over:

- exact or family-level refs;
- forge entities/streams;
- protection/CODEOWNERS/check policy;
- quotas and billing reservations;
- retention/legal-hold state;
- merge-queue prefix;
- object-closure assumptions;
- graph/search generation inputs used by policy.

After a lost CAS, exact changed roots are compared. If coarse witnesses collide, refinement MAY compute finer path, entity, symbol, subtree, or counter witnesses when expected saved abort/revalidation cost exceeds bounded refinement cost.

Refinement obeys:

1. it can only reduce a conservative false-conflict set;
2. it cannot change the sealed request;
3. it cannot waive policy or expected-old semantics;
4. inconclusive/failed/over-budget refinement retains the coarse conflict;
5. every refinement decision and input root is receipted.

## 13. Intent/effect semantics

Canonical commands are intents, not pre-baked effects. Evaluation is source-ordered and supports explicit mismatch policies:

- `NoOp`;
- `StatementError` where the transaction schema permits statement-local failure;
- `TxnAbort`.

Finalization folds intermediate intents/effects against basis and after-image into target-disjoint net-effect normal form. Every source intent maps to a surviving effect, identity/inverse/absorption no-op, statement error, or transaction abort. Sorting serialized effects MUST NOT alter semantic applicability.

Identity at evaluation takes precedence over last-writer provenance. When two source intents address the same target and the later intent's requested after-state already equals the scratch state at its own evaluation point, the later intent is the identity no-op and the earlier intent is the surviving effect — uniformly, and regardless of whether that scratch state arose from the basis or from the earlier intent. The identity classification is a local predicate on the pair (requested after-state, scratch state at evaluation) under read-your-own-writes; making it depend on how the scratch state came to hold that value would destroy that locality and make the disposition of an intent a function of history it cannot observe. Absorption by a succeeding intent is therefore reserved for a succeeding intent that requests a *different* after-state, which is a real overwrite. The surviving source MUST be the intent that produced the final transition: a later coincidental restatement did not produce it, and attributing the transition to it would make the recorded provenance causally false while leaving the folded effect and the total source map unchanged — which is precisely why the ambiguity is invisible to a normal-form equality check and must be fixed here rather than left to an implementation. In the reference vocabulary the two dispositions are `Absorbed(IdentityEffect)` and `Absorbed(OverwrittenBySucceedingIntent)`. Ruled on bead `frankengit-fg008a-normalform-impl-txh`, comment 1133, after a differential disagreement whose minimised case is pinned as permanent regression seed `0x5eed0008b00b1f2`.

Git receive-pack atomic capability maps all commands to one transaction. Without atomic capability, the mapping from a session to independently terminal ref transactions is explicit and replayable.

### 13.1 Bounded non-atomic receive-session recovery

The continuing receive coordinator admits at most 16,384 independent commands;
atomic receive and source-import transactions retain the 4,096-command semantic
request limit. Lower operator limits and independent byte/work/storage budgets
remain binding. A session is not a transaction: only each child seal and its
canonical outcome can establish a ref decision.

Sessions with at most 4,096 commands retain their v1 canonical request, whole-key
binding identity, 1 MiB descriptor encoding and descriptor key. Larger sessions
use descriptor version 2 under the same immutable key namespace, with a 4 MiB
bound. The v2 encoding is a canonical u32 version, a sequence of two to four
byte-framed canonical receive requests, and a sequence of u16 indices mapping
original wire order to globally ref-sorted order. Every nonfinal chunk contains
exactly 4,096 commands; all chunks share object format and ordered push options,
contain no scoped entries, and collectively contain unique ref names. The
permutation covers every command exactly once. Unknown versions or noncanonical
encodings MUST refuse.

The original key is bound through the existing TxId derivation to an unsealed
`receive-session-binding/v2.0` SemanticRequest. Its `receive-session` scoped
entries bind the u32 command count, each canonical request digest under
`chunk-NNNN`, and consecutive canonical u16 permutation bytes under
`wire-order-NNNN` (at most 4,096 bytes per scoped value). No separate hash or
publication rule is introduced. Each child retains the established receive
schema, original-index retry key and complete one-command semantics.

All carrier validation, child correspondence and byte/work checks MUST precede
any key reservation. The original binding and every child binding MUST precede
the immutable descriptor; the complete descriptor MUST precede the first child
seal or decision. Recovery verifies the original binding and every child
binding/seal against reconstructed semantics before reporting completeness.
Cancellation can leave retryable reservations or a published prefix, but never
proves non-commit. A descriptor, including its versioned whole binding, is an
untrusted recovery carrier and MUST NOT become a second state authority.

## 14. Cancellation and ambiguity

1. **Before seal:** cancellation may leave no canonical trace.
2. **After seal, before head CAS:** cancellation stops new work, drains effects, and may abandon staged candidates; the sealed request remains retryable and undecided.
3. **After head CAS:** canonical decision remains; only response/outbox/materialization work may cancel.

An API MUST NOT return `cancelled` in a form that proves non-commit after the CAS could have occurred. Ambiguous disconnects resolve by `TxId` lookup.

Asupersync regions own every child task, socket, process, credential, reservation, and obligation. Region close ends in quiescence or an explicit non-cooperative containment failure.

## 15. CALM and coordination

Every operation is registered according to `CALM_AND_OBLIGATIONS.md`.

Coordination-free after authentication:

- immutable verified object/segment/symbol/evidence puts;
- authorized cache warming;
- candidate generation bodies;
- replica/gossip hints.

Head/generation authority required:

- terminal outcomes;
- ref movement/deletion;
- forge state transitions;
- policy/generation activation;
- retention removal;
- package/release uniqueness;
- destructive GC publication.

Non-canonical replicas use conflict-absorbing lattices. Canonical refs/order are never last-writer-wins CRDT state.

## 16. Git transport and admission

### 16.1 Service precision

- clone/fetch negotiate with `git-upload-pack` over smart HTTP or SSH;
- push negotiates with `git-receive-pack` over smart HTTP or SSH;
- Git protocol v2 capability/commands apply where standardized, especially fetch-oriented `ls-refs` and `fetch`;
- FrankenGit MUST NOT claim a standardized “protocol v2 push” command.

ATP-Git is a separate FrankenGit-native capability, not a reinterpretation of Git protocol v2.

Network upload-pack selected-work admission MUST use the exact authenticated
disclosure basis and the final want/have, shallow, filter and tag selection.
It MUST check complete expanded bytes and per-object serving limits before
reading selected bodies, then materialize that same private selection. Work
credit MUST stay within the operator's finite extension cap, MUST NOT compound
on repeated selection, and MUST NOT revive cancellation or exhausted work.
Adjusting the Transfer wall clock MUST preserve remaining poll/cost quotas and
priority. Any separate terminal-write allowance MUST be finite and one-shot;
it MUST NOT authorize further Git input, pack work, disclosure or publication.

### 16.2 Quarantine

Incoming bytes remain transaction-scoped and non-retained until bounded validation covers:

- pkt-line and sideband framing;
- pack header/trailer/checksum;
- decompression and expansion ratio;
- delta depth/fan-out/aggregate work and cycles;
- thin-pack bases;
- object header/type/declared length;
- tree ordering/mode/name rules;
- commit/tag headers and encoding limits;
- native hash format;
- missing objects and exact reachability;
- hidden/advertised ref authorization;
- expected-old/force/atomic semantics;
- signed-push certificate policy;
- quotas, cancellation checkpoints, and wall/memory budgets.

Promotion is by verified identity and canonical retention root, never mutable directory rename as truth.

### 16.3 Fetch and partial clone

Partial clone/promisor state is a transfer/materialization optimization. Canonical retention remains complete. Probabilistic have summaries may reduce first-round bytes but cannot prove closure; final exact verification requests missing objects.

### 16.4 Ref-anchored complete blob proofs

The `verified-blob` schema 1.0, domain
`frankengit/verified-blob/v1`, carries one canonical `VerifiedReadEnvelope`
ref-membership frame, the exact repository byte path, the original commit body,
the original tree bodies in root-to-parent order, and the complete blob body.
It uses the canonical codec's byte strings and ordered sequence framing. It
MUST NOT change the existing verified-read envelope's bytes or identity.

The consumer supplies an independently trusted `RepositoryAuthorityHeadId`,
ref name, and path. The verifier MUST recompute the response head identity and
match that exact pin, authenticate the selected configuration and ref inclusion
under that head, then verify every original Git commit/tree/blob identity in
the repository's selected SHA-1 or SHA-256 domain. The response cannot supply
its own trust pin. A valid old proof establishes content at the supplied head;
it does not establish currentness, authorship, signatures, or authorization.

The selected ref tip MUST be a commit with one unambiguous tree header. Each
path component MUST select exactly one immediate child in its corresponding
tree. Intermediate entries MUST be directories. The final entry MUST be a
regular file, executable file, or symlink blob; symlink bytes remain data and
MUST NOT be followed or materialized as a host symlink. Directories, gitlinks,
partial byte ranges, missing or extra tree bodies, and mismatched native hash
domains cannot satisfy this profile. Repository paths preserve raw bytes and
MUST NOT be interpreted as host paths or normalized.

The closed v1 limits are 4,096 path bytes, 255 bytes per component, 64
components, 64 KiB for the nested ref proof, 16 MiB for all commit/tree bodies
combined, 16 MiB for the complete blob, and 100,000 tree entries combined.
The complete canonical frame is bounded to 32 MiB plus 128 KiB and MUST be
fully consumed. Hashing checks caller cancellation at least every 64 KiB;
bounded parsing checks it before and after. No verified bytes may be returned
after cancellation or failed verification. Full original trees are carried,
so Git-path witness size includes all sibling entries in traversed directories.

A server MUST apply the authenticated source-read grant and canonical ref
visibility policy before disclosure, and construct the complete proof from
one selected authority basis. A current read with a different expected head
MUST refuse. Whole-body legacy ref layouts MUST NOT be silently reinterpreted
as Merkle layouts or disclosed as a fallback. Selecting an existing supported
Merkle layout during new repository initialization is distinct from migrating
an existing repository.

### 16.5 Authenticated symbolic HEAD and ref Merkle layout V2

The authority-selected `ref_root` MUST commit to the exact symbolic `HEAD`
target, including the distinction between no target and an unborn target.
Direct refs alone cannot authorize a default-branch advertisement or the
deletion protection associated with `HEAD`.

Root-layout code points 0, 1 and 2 retain their historical meanings. Code 0
(`LegacyWholeBody`) commits to the complete canonical ref-state body. Codes 1
and 2 commit only to sorted direct refs and do not authenticate the body's
`head_target`; a live node MUST refuse those layouts even when the decoded
target is absent. Historical direct-ref proofs remain verifiable under their
original definitions. Code point 3 (`AuthorityBoundForgePositionMerkleV2`)
cumulatively carries V2 head-aware ref-state Merkle roots, cumulative
authority-bound object-closure Merkle roots (§16.7), and cardinality-wrapped
forge-position Merkle v2.0 roots (§16.8).

Codes 4 (`RefStateMerkleV2`), 5 (`RefStateAndObjectClosureMerkleV2`), and 6
(`AuthorityBoundObjectClosureMerkleV2`) use schema family `ref-state-merkle`,
version `2.0`, for every ref-tree leaf and interior node. Index zero is always
the HEAD leaf. Its payload parts are discriminator `0`, option tag `0` for no
target or `1` followed by the big-endian `u32` target-byte length and the exact
target bytes. A present target MUST be a valid `refs/heads/*` reference. Each
remaining leaf has discriminator `1`, the big-endian `u32` ref-name length,
the exact ref-name bytes, the native hash algorithm's big-endian `u16` code point,
and the native OID bytes. Direct refs follow canonical raw-byte name order;
duplicates refuse. The registered Merkle identity domains, hash algorithms,
part framing and odd-width node rule remain unchanged. No fake Git OID or
configuration-field alias represents HEAD.

After folding the leaves, V2 wraps the raw apex in the registered `MerkleNode`
identity domain with schema `ref-state-merkle` version `2.0` and payload
`02 || u64be(total_leaf_count) || raw_apex32`. The count includes HEAD and is
at least one. This 41-byte root payload is distinct from a 64-byte interior
node payload. A verifier MUST reconstruct the raw apex and wrap it using the
proof's count before comparing with `ref_root`. Authenticating the count is
required: odd-node promotion otherwise permits relabelling a final leaf as
the first direct ref and claiming an existing earlier ref absent.

Code 4 leaves other root families unchanged from code 1. Code 5 retains the
per-commit whole-body object-closure root of code 2 and does not bind a
cumulative Merkle object-closure root to `RepositoryAuthorityHead`. Code 6
(`AuthorityBoundObjectClosureMerkleV2`) retains the V2 head-aware ref-state
Merkle layout of code 4 while binding `RepositoryCommitRecord.object_closure_root`
to the cumulative `object_closure_merkle_root` across the repository's admitted
object closure (§16.7). V2 direct-ref membership proofs MUST
have an index above zero. Ordered absence uses direct neighbours beginning at
index one; a state with no direct refs is represented by the single HEAD leaf.
The verified-read absence tag `4` (`HeadOnly`) carries that exact optional
target and verifies the wrapped one-leaf root; it is valid only under V2.
Existing absence tags and frame meanings
remain unchanged. A server MUST authorize every disclosed neighbour, and
both HEAD and its target when a HeadOnly witness discloses them. A proof's
validity never grants disclosure permission.

New repositories may explicitly select `ref-merkle-v2`; the default whole-body
layout remains valid. Initialization MUST refuse the old Merkle layouts before
staging anything. Reopening or reading a historical V1 node MUST NOT infer a
default, erase the target, relabel the old root, or silently migrate it.
Existing V1 data require an explicitly authorized recovery from independently
verified source and an independently selected default branch. This repair
does not provide an in-place migration or authenticate a past target that was
never committed.

### 16.6 Canonical default-branch changes

An explicit default-branch change is a repository-administration intent in the
ordinary sealed decision stream. It MUST publish through the exact predecessor
authority-head CAS and one RCR. The command contains the exact expected optional
old symbolic target, a new full `refs/heads/*` target and that branch's exact
expected nonzero native commit OID. An absent target and a named unborn target
are distinct preconditions. The selected new branch MUST already exist, be
visible under canonical policy and point to an admitted, independently verified
native Commit in the repository's object-format domain. No conventional branch
name, refreshed expectation, fake direct-ref OID or mutable configuration default
may substitute for these inputs.

The semantic-request schema is `default-branch-admission` version `1.0` in the
existing semantic-request identity domain. The atomic request contains no direct
ref commands or push options and exactly one scoped metadata entry: namespace
`ref-state`, key `default-branch.v1`. Its value uses the canonical codec to write,
in order, the optional old RefName, the new RefName and the expected GitOid. The
ordinary tenant/repository/authenticated-principal/idempotency-key derivation
defines TxId. A preparation basis and policy witness MUST NOT enter the sealed
request identity; a losing CAS revalidates the same command against a new basis.
Key reuse with different command semantics MUST fail closed.

The trusted-local operation requires operator-asserted authentication and no
narrowed ref-write credential scope. With no installed review-protection policy,
the explicitly authorized local operator may establish the default. With an
installed policy, the actor MUST be one of its current canonical administrators.
The trusted-local entry point MUST continue to refuse HTTP-token, SSH and
sponsored-agent provenance.

The separate HTTP administrator profile requires host-verified `HttpToken`
authentication, an independently enabled administration surface and a dedicated
`default-branch-write` grant. The grant MUST NOT be inferred from Git receive,
source publication or protection-edit permission. A narrowed ref-write credential
MUST be refused. An installed canonical review-protection policy is mandatory;
the remote profile MUST NOT bootstrap administrator authority from its absence.
At every CAS preparation, the authenticated principal MUST be one of the selected
policy's current administrators. Its canonical principal snapshot MUST retain
the actual HTTP-token provenance, never relabel it as an operator assertion.
The command, request-identity schema and HEAD-transition schema remain the same
across these profiles; credential fields are not client-supplied command data.

Both profiles MUST refuse canonically declared agent principals, including agents
presented with operator or ordinary HTTP-token provenance. Proposed or historical
administrators cannot authorize a new decision. This authority does not follow
from agent sponsorship, branch review approval or a model recommendation. Each
CAS preparation checks the currently selected policy before reading target
objects. Canonical visibility of HEAD, its old target and the new target applies
independently of administrator status.

The canonical symbolic-ref delta has domain
`frankengit/admission-head-delta/v1`, schema family `admission-head-delta`, version
`1.0` (DUR-024). Its canonical payload order is tenant ID, repository ID,
authenticated principal ID, TxId, canonical request digest, exact basis head ID,
root-layout code point, previous ref root, resulting ref root, the three command
fields above, and an optional protection-witness digest. When present, that last
digest identifies a canonical single-event ForgeEventBatch containing the exact
selected ReviewProtection event. The authenticated basis and forge reader, not
the existence of that staged witness, establish the event's authority. An absent
witness records that no protection policy was installed at that basis.

The RCR's `ref_delta_root` and `invariant_evidence_root` both identify this genuine
HEAD-transition body. It is staged in the repository-scoped
`frankengit/admission/head-delta/v1/` and existing invariant-evidence namespaces.
Verifiers MUST independently authenticate the named basis, the selected layout
from its configuration root and the selected administrator policy; then recompute
the exact request binding, old/new HEAD and both ref roots. Merely decoding the
body does not establish publication. Existing direct-ref delta encodings and
domain IDs retain their meanings.

Only layouts that authenticate HEAD (§16.5) may publish this operation. Direct
refs MUST be identical before and after it. Forge-position, policy-epoch,
configuration, outbox and retention state remain selected from the predecessor;
under whole-body closure layouts (`0`–`5`) the RCR stages an empty incremental
object closure while retaining the existing reachable closure, and under code 6
(`AuthorityBoundObjectClosureMerkleV2`) the RCR carries forward the cumulative
admitted object-closure Merkle commitment unchanged. A same-target command is an authorized, separately audited
terminal no-op with equal ref roots. It still checks the exact target tip and
current administrator policy. Deletion/rename protection thereafter follows the
new canonical HEAD, and advertisements and historical reads select that same
authenticated state.

Exact historical terminal recovery MUST precede current administrator, quota,
readiness and target-existence checks once authentication for the selected entry
point and the original scoped principal, key and request identity are established.
Recovery preserves the original decision's recorded provenance and does not
claim that a new decision was authorized by the current policy. Later policy
rotation, branch deletion or default selection cannot rewrite an earlier
decision. A cancellation, failed receipt write or disconnect cannot establish
non-commit. The caller recovers the original scoped TxId or retries the exact
command and key, without refreshing
either expectation. Reads report absent, unborn and resolved states distinctly,
bound to one authenticated head, and authorize disclosure of both HEAD and its
target.

### 16.7 Authority-bound object-closure Merkle proofs (`RootLayoutVersion` 6 and `VerifiedReadEnvelopeV2`)

Code point 6 (`AuthorityBoundObjectClosureMerkleV2`) binds object-closure
membership and authorized non-membership proofs directly to the client's
independently pinned `RepositoryAuthorityHeadBody`, without any caller-supplied
or server-chosen out-of-band `object_closure_root` pin:

1. **Cumulative Merkle commitment**: Under code 6, every committed
   `RepositoryCommitRecord` sets `object_closure_root` to the canonical
   `object_closure_merkle_root` over the cumulative union of all objects
   admitted through that repository commit (sorted by `(algorithm_code_point,
   raw_oid_bytes)`). Forge-only, policy-only, and default-branch transitions
   carry forward the predecessor's cumulative object closure unchanged;
   refusal-only and checkpoint transitions advance `RepositoryAuthorityHead`
   while preserving `latest_committed_rcr_id`.
2. **Envelope V2 and query wire frames**:
   - `VerifiedReadQueryEnvelope` (`frankengit/verified-read-query/v1`, schema
     family `verified-read-query`, version `1.0`) frames the client capability
     tier (`VerifiedReadCapability`) alongside `Ref(RefName)`, `Outcome(TxId)`,
     and `Object(GitOid)` queries canonically.
   - `VerifiedReadEnvelopeV2` (`frankengit/verified-read-envelope/v2`, schema
     family `verified-read-envelope-v2`, version `2.0`) carries version `2`,
     `RepositoryAuthorityHeadBody`, optional exact configuration evidence, and
     `VerifiedReadAnswerV2`. `VerifiedReadEnvelope` (`v1`) remains byte-identical
     for ref and outcome answers and MUST refuse object-proof serving.
3. **Authority-bound witness verification**: Object membership (`tag 3`) and
   authorized object absence (`tag 4`) in `VerifiedReadAnswerV2` carry an
   `ObjectClosureWitness`:
   - `GenesisEmpty` (`tag 0`): valid iff `pinned.latest_committed_rcr_id == None`
     and `pinned.latest_repository_sequence == None`, binding the empty
     `object_closure_merkle_root(&[])`.
   - `SelectedCommitRecord(RepositoryCommitRecord)` (`tag 1`): valid iff the
     record's `repository_id` and `repository_sequence` match `pinned` and its
     recomputed `RepositoryCommitId` equals `pinned.latest_committed_rcr_id`,
     binding `record.object_closure_root` directly from the pinned head.
4. **Layout and neighbour-disclosure gates**: Object-proof serving and
   `verify_envelope_v2` MUST refuse root layouts `0, 1, 2, 4, 5` on object
   answers. Ordered object-absence proofs (`frankengit/object-non-membership-proof/v1`,
   schema family `object-non-membership-proof`, version `1.0`) MUST authorize
   both the queried OID and every disclosed bracketing neighbour OID before
   constructing the response, returning `ObjectNotFoundOrUnauthorized` on any
   denied neighbour so neighbour existence is never leaked by refusal shape.

### 16.8 Authority-bound forge-position Merkle proofs (`RootLayoutVersion` 3 and `forge-position-merkle` v2.0)

Code point 3 (`AuthorityBoundForgePositionMerkleV2`) cumulatively retains V2
head-aware ref-state Merkle roots (§16.5) and cumulative authority-bound
object-closure Merkle roots (§16.7), while binding
`RepositoryAuthorityHeadBody::forge_position_root` and
`RepositoryCommitRecord::resulting_forge_position_root` to a cardinality-wrapped
`forge-position-merkle` v2.0 tree over canonical `CanonicalForgePositionState`
entries:

1. **Leaf and apex commitment**: Every leaf commits all four canonical fields
   of `ForgePositionStateEntry` in ascending raw-byte order of `stream`
   (`AsciiSlug`, duplicates refused, `event_count >= 1`,
   `predecessor_position.checked_add(event_count)` representable):
   `stream_len_u32be || stream_bytes || predecessor_position_u64be || event_count_u32be || batch_root_alg_u16be || batch_root_digest_bytes`
   under the registered `MerkleLeaf` identity domain with schema family
   `forge-position-merkle`, version `2.0`. An empty forge-position state uses
   the canonical empty-tree raw apex (`0` bytes in `MerkleLeaf`). Every raw
   apex (including the `0`-leaf empty tree) is wrapped in the registered
   `MerkleNode` identity domain with schema `forge-position-merkle` version
   `2.0` and 41-byte payload `02 || u64be(total_leaf_count) || raw_apex32`,
   preventing odd-node promotion forgery on ordered absence proofs while
   remaining distinct from 64-byte interior node payloads.
2. **Wire frames and query/answer tags**:
   - `VerifiedReadQueryTarget::ForgePosition(AsciiSlug)` (`tag 4`) extends
     `VerifiedReadQueryEnvelope` without altering existing tags `1..=3`.
   - `VerifiedReadAnswerV2::ForgePositionMembership` (`tag 6`, carrying
     `ForgePositionLeafV2` and `MerkleProof`) and
     `VerifiedReadAnswerV2::AuthorizedForgePositionAbsence` (`tag 7`, carrying
     `AuthorizedForgePositionAbsence` and `ForgePositionNonMembershipProofV2`)
     extend `VerifiedReadEnvelopeV2`. `VerifiedReadEnvelope` (`v1`) MUST refuse
     forge-position proof serving.
   - `ForgePositionNonMembershipProofV2Body`
     (`frankengit/verified-read-forge-position-non-membership-proof/v2`, schema
     family `verified-read-forge-position-non-membership-proof`, version `2.0`)
     frames `EmptyState` (`tag 0`), `BeforeFirst` (`tag 1`), `Between`
     (`tag 2`), and `AfterLast` (`tag 3`).
3. **Layout and disclosure gates**: Forge-position proof serving and
   `verify_envelope_v2` MUST verify directly against
   `pinned.body.forge_position_root` (no separate commit-record witness is
   needed) and MUST refuse layouts `0, 1, 2, 4, 5, 6` without migrating or
   reinterpreting historical whole-body roots. Any nonempty snapshot, caller,
   or current-canonical hidden-ref policy MUST refuse every forge-position
   query with `ForgePositionNotFoundOrUnauthorized` before inspecting
   forge-position storage, and every disclosed bracketing neighbour in an
   ordered absence proof MUST independently pass the disclosure policy.

## 17. Object fabric and segmentation

Canonical Git objects preserve native OIDs and exact logical bytes. Internal envelopes may add strong digest/type/length. Object-aware segments provide:

- deterministic object ordering/profile;
- Merkle/index footer;
- range reads;
- content-addressed identity;
- immutable compaction inputs/outputs;
- RaptorQ profile where registered;
- rebuildable OID-to-location indexes.

Segment layout cannot alter logical object identity. Small-object, large-blob/LFS, hot/cold, and pack-view lanes are explicit profiles.

## 18. ATP-Git

FrankenGit-native transfer follows `ATP_GIT_PROFILE.md`:

- object/segment manifests;
- bounded exact/probabilistic have summaries;
- unique-payload deduplication;
- object/segment/pack delta plans and typed full fallback;
- typed path graph and bounded race/loser drain;
- swarm piece verification, rarity, and endgame caps;
- trust-scoped caches;
- RaptorQ transport with adaptive policy and hard bounds;
- deterministic receipts and path-trace replay.

Ordinary Git clients still receive standard Git streams.

## 19. TreeFS workspaces

`GIT_TREE_FS.md` is normative for sparse workspaces:

- immutable base commit/tree plus COW overlay;
- descriptor/capability-relative paths;
- no host traversal through Git symlinks;
- explicit case/Unicode/host representability behavior;
- lazy authorized fetch;
- source-ordered edit intents and total net-effect mapping;
- hierarchical conflict witnesses and proof-ordered merge ladder;
- staged/visible/durable workspace epochs;
- FUSE/FrankenFS or deterministic sparse-directory adapters;
- no ambient sponsor token or cloud metadata.

A workspace snapshot is a derived identity and cannot move repository refs without a normal sealed transaction.

## 20. Forge events and projections

Canonical forge entities are immutable events included in RCR batches. Issues, PRs, reviews, protections, queues, releases, packages, and administrator overrides use stable entity IDs and stream sequences.

Read models, counters, notifications, web views, search, and graphs are projections. Each records source RCR/forge position and may lag. A stale projection cannot authorize mutation without canonical revalidation.

Outbox delivery is at least once unless a downstream protocol proves stronger semantics. Stable delivery IDs and obligations prevent canonical event duplication. A failed webhook never rolls back an RCR.

### 20.1 Native PR conversation streams

Append-only PR conversation comments advance `PullRequestConversation(number)`,
independently of PR metadata and reviewer streams. A comment cannot change a PR's
content version, invalidate a review, move a Git ref, or change the policy epoch.
Admission resolves the native PR at the exact publication basis and checks both
branches against current disclosure policy; closed and merged native PRs remain
valid conversation subjects. An absent or legacy-only PR cannot be invented by
posting a comment. For the exact-version profile, the discussion predecessor,
authenticated actor, PR number, original text and optional original source anchor
form the sealed command; retries never refresh these values. The separate
version-independent append profile in §20.2.2 selects only the conversation
position during admission, retaining every original source-anchor precondition.

The canonical owner is `fgit-forge/src/event/pull_request_comment.rs`. The new
required aggregate kind is **8** after the existing zero escape, followed by the
positive PR number; its stream label is `conversation/N`. Required event kind
**12** carries the exact 16-byte actor and bounded UTF-8 body without an anchor.
Required event kind **15** carries that actor and body followed by the exact
source anchor defined below. Both are `PullRequestCommentedNative` events in
the same conversation stream. The reference trace and transaction normal form
retain append marker **9**, `PullRequestCommented`, naming the conversation
entity with no required ref effect. An absent anchor adds no presence flag,
profile string or other bytes to kind 12; existing event roots and sealed plain
comment identities remain unchanged. Earlier readers refuse unfamiliar required
kind 15 rather than reinterpret it as kind 12, PR lifecycle or review evidence.

Conversation projections carry the selected authority head, discussion high-water
version and exact version cursor. Missing accepted history, conflicting events at
one version, or resource/cancellation failure cannot become a complete empty or
partial timeline. Comment editing/deletion, thread resolution, source remapping
and comment federation remain outside this append-only event type.

#### 20.1.1 Exact original source comments

Kind 15 fixes profile `frankengit.source-comment.myers-lines.v1`. Its canonical
owner is `fgit-forge/src/event/pull_request_comment/anchor.rs`. The profile is
implied by the required event kind, not a caller-selected string. The following
fields are encoded in this order after the actor and body, using the existing
canonical scalar, ref-name, native-OID and byte-string codecs:

| Field | Canonical type and meaning |
|---|---|
| `pull_request_version` | Positive `u64` PR metadata aggregate version; independent of the discussion predecessor. |
| `source_ref` | Exact `RefName` bytes for the recorded source branch. |
| `target_ref` | Exact `RefName` bytes for the recorded target branch. |
| `source_tip` | Typed native `GitOid` for the recorded source commit. |
| `target_tip` | Typed native `GitOid` for the recorded target commit. |
| `compared_base` | Typed native `GitOid` for the before-side comparison commit. |
| `comparison` | `u8`: 0 is direct, 1 is unique merge base; other values refuse. |
| `path` | Exact raw repository-relative path bytes. |
| `side` | `u8`: 0 is before, 1 is after; other values refuse. |
| `blob` | Typed native `GitOid` for the selected side's exact blob. |
| `mode` | `u32` Git mode: `0o100644`, `0o100755` or `0o120000`. |
| `byte_start` | `u64` inclusive zero-based byte offset. |
| `byte_end` | `u64` exclusive byte offset. |
| `line_start` | `u64` zero-based source-line index. |
| `line_count` | Positive `u64` count of complete source lines. |

All four object IDs MUST be nonzero and in the repository's single configured
SHA-1 or SHA-256 domain. References MUST be distinct valid `refs/heads/*` names,
within the existing 1,024-byte `RefName` bound. Paths MUST contain 1–4,096 bytes
and at most 64 components, with no NUL, empty component, `.` or `..`. Raw
non-UTF-8 path, reference and source bytes remain exact; no Unicode conversion
or path normalization may replace them.

At each fresh publication basis, admission MUST resolve the existing native PR
and match the anchor's PR metadata version, both references and both recorded
tips exactly. A mismatch is stale evidence. An ordinary branch advance or
deletion does not retarget the PR's recorded comparison. Closed and merged PRs
retain their recorded source. The same authenticated admission path independently
verifies the comparison from its selected immutable object closure:

- Direct comparison requires `compared_base == target_tip`. Merge-base
  comparison requires the unique best common ancestor of the recorded tips to
  equal `compared_base`; absent or multiple bases are refused.
- The before tree is the compared base's tree; the after tree is the recorded
  source tip's tree. The path must change identity or mode between those trees.
  The selected side must exist and match the submitted blob and mode. Any real
  line of that changed file may be selected, including unchanged context.
- Whole LF-delimited lines determine the byte span. An LF belongs to its line;
  CRLF and an unterminated final line retain their original bytes. A final LF
  creates no phantom empty line. The verifier recomputes the exact start and end
  offsets from `line_start` and `line_count`; caller-supplied excerpts, rendered
  diffs and line numbers alone are insufficient.
- Each compared blob is at most 1,048,576 bytes and contains no NUL. The selected
  span contains 1–128 lines, is nonempty, and is at most 65,536 bytes.
  `byte_end` cannot exceed the blob limit. Structural validation also requires
  `byte_start == 0` exactly when `line_start == 0`,
  `line_start <= byte_start`, `line_count <= byte_end - byte_start`, and checked
  `line_start + line_count <= 1,048,576`.
- The fixed raw Myers-line comparison is recomputed with at most 2,097,152
  combined input bytes, 100,000 units, 1,000,000 work and 512,000 trace cells.
  Both path walks share a 100,000-entry bound. Merge-base traversal admits at
  most 4,096 commits and 16,384 edges. Node object intake, selected closure,
  deadline and cancellation bounds also apply before work or allocation can
  exceed their profiles. Exhaustion or unavailable evidence is not a successful
  partial validation.

Symlink payloads remain inert source bytes; symlinks are never followed.
Directories and gitlinks are not selectable blob anchors. No attributes, hooks,
text conversion, external diff driver, whitespace normalization or heuristic
remapping participates in this profile. The source anchor grants no review vote,
write permission, object admission or Git-ref effect.

Conversation rows with an anchor expose the fixed profile and the original
coordinates plus a derived `anchor_status`. It is `exact` only when the anchor's
PR version, references and tips match the PR metadata at that page's selected
`source_head`; otherwise it is `outdated`. Thus a metadata-only PR version change
can make the latest page outdated while a retained earlier page stays exact.
Moving branches alone do not change this status. Status is neither approval nor
a claim about the current tips, and never modifies the original anchor.

Both the selected PR's references and every comment anchor's references in that
selected conversation MUST satisfy current caller and canonical disclosure policy
before any discussion body, actor, anchor or count is disclosed, including on a
historical read.
If an anchor is undisclosed, hide the whole conversation rather than create a
version gap or leak its count. Plain rows omit anchor and status fields.
Publication receipts may echo the original anchor but do not invent a read-time
status. A known immutable terminal result is resolved using the original complete
command before fresh PR-basis validation; retrying after PR changes must not
refresh an anchor, body, discussion version or idempotency key.

#### 20.1.2 Independent native pull-request labels

Label replacement advances the separate `PullRequestLabels(number)` aggregate.
It never advances the PR content version, changes its opener or lifecycle,
refreshes recorded branch tips, invalidates reviews, moves Git refs or changes
policy. Open, closed and merged PRs with retained native metadata are valid
subjects; an absent, legacy-only or standalone merge receipt cannot acquire
invented native PR metadata through this operation.

The canonical owner is `fgit-forge/src/event/pull_request_labels.rs`. Required
aggregate escape **15**, following the zero `u64` escape, carries the positive
big-endian `u64` PR number and has stream label `pull-request-labels/N`.
Required event kind **27** carries the exact 16-byte authenticated actor,
followed by a big-endian `u32` label count and that many canonical length-prefixed
UTF-8 byte strings. The count is at most 32, checked before allocation; each
label is at most 64 UTF-8 bytes, nonblank and contains no control characters.
Labels MUST be strictly increasing in exact UTF-8 byte order. Duplicates,
noncanonical order and invalid text refuse. Case, whitespace within nonblank
labels and Unicode spelling are preserved; no trimming or normalization changes
identity. The reference trace and transaction normal form use required marker
**15**, `PullRequestLabelsChanged`, naming only the independent labels entity
and requiring no ref effect. Existing aggregate/event/normal-form bytes are
unchanged; older readers refuse unfamiliar required tags.

`PullRequestLabelsCommand` binds the PR number, exact labels predecessor and
complete replacement set. A never-written stream uses `NewStream`; subsequent
commands use its exact positive label version. An empty set explicitly clears
labels and retains its new version. Every accepted replacement advances this
version, including replacement by an identical set. The actor and complete
event are bound by the single-event batch root in the `forge` scoped request
entry `pull-request-labels.event-batch-root.v1`, using the existing receive
admission schema. Final preparation independently reconstructs and compares the
complete seal. Neither a PR content command nor a comment seal can substitute
for the labels profile.

Every authority-head CAS attempt rechecks current authenticated write authority,
native PR existence, disclosure of both current PR branch identities and the
exact labels predecessor against one authenticated publication basis. Sponsored
credentials require current `PULLS_WRITE` authority at that same basis. This
repository metadata permission is not an opener-only permission and grants no
ref-write authority. A head-CAS loser retains the same actor, complete label
set, expected version, seal and transaction identity. Concurrent PR lifecycle
or content changes are preserved; concurrent labels changes produce a stale
predecessor refusal. The event and its outbox obligation publish atomically.
Known terminal retries recover their original decision before fresh intake,
quota or subject checks, while still verifying the original complete command.
Unavailable selected evidence and cancellation remain undecided, never a
fabricated successful clear or permanent business refusal.

Native list/detail projections read metadata and the complete labels frontier
at the same selected authority head. An absent labels frontier yields an empty
set and no label version or actor; a retained clear has an explicit version and
actor. A selected frontier with missing, invalid or mismatched event bytes MUST
fail rather than become an empty set. Label filters require all supplied exact
labels and run before pagination and continuation selection. Current disclosure
policy also applies to retained snapshots. Scans retain the existing 65,536
candidate/event bound, additionally charge all loaded label-batch bytes against
a 128 MiB budget, and charge retained label bytes against the 32 MiB page budget.
Cancellation or exhaustion refuses the whole read rather than returning a
complete-looking partial result.

##### 20.1.2.1 Explicit additive pull-request label intent

`PullRequestLabelsIntent` binds the PR number and a nonempty exact set of labels
to add, without a caller-selected label predecessor. Its labels obey the same
32-label, 64-byte, canonical-order and text rules as replacement. It uses the
separate `forge` request scope `pull-request.add-labels.v1`. The scope commits a
single-event batch whose label aggregate has version one and required event
kind **29**. This commitment template is not a claim about the publication
version or the current labels. Exact replacement kind 27 and its original
request scope retain their existing semantics and bytes.

Required kind 29 encodes the 16-byte actor, then the original additions, then
the complete resulting label set. Each set uses the same bounded `u32` count
and length-prefixed UTF-8 strings as kind 27. The additions MUST be nonempty
and a subset of the complete set. The independent label aggregate and normal
form marker 15 are shared with replacement; unfamiliar required kinds refuse.

Only the explicit `AddPullRequestLabelsV1` CALM profile permits replanning this
intent. On each authenticated CAS basis, admission derives the next label
version and the sorted union of the selected labels and the original additions.
The validator independently checks that exact union and the 32-label limit,
after checking current PR visibility and sponsored `PULLS_WRITE` authority.
It does not silently drop old labels, trim additions, or reuse a prior basis's
permission decision. Overlapping additions remain valid and every accepted
request emits one event at one new label version. Strict replacements remain
exact-predecessor operations, including when racing an additive intent.

The original actor, PR, additions, scope, idempotency key and transaction identity
MUST remain unchanged across every CAS loss. Final preparation reconstructs
the original version-one commitment from the emitted additions and verifies
the complete seal independently. A concurrent replacement may remove old
labels; a losing new addition unions only its original additions into that
replacement's resulting set. A known terminal retry returns its historical
outcome without re-adding labels that a later replacement removed. Resource
exhaustion refuses; unavailable evidence and cancellation stay undecided.

Both event kinds carry complete bounded frontiers, so selected-head list,
detail, filter, notification and authorized event-feed reads retain the same
bounded behavior and disclosure policy after arbitrarily many additions.
The additive operation preserves native PR content, lifecycle, review subjects,
Git refs, policy and atomic delivery obligations exactly as replacement does.

#### 20.1.3 Native pull-request rebase-and-merge

The explicit `rebase/v1` native merge method applies only to an existing open
PR with an exact positive content version. Its immutable request binds the
original source and target refs/tips, original common base, reviewed candidate
and method. A successful authority-head replacement publishes the target update,
native PR merge event and delivery obligation together. The source ref MUST NOT
be rewritten as an implicit part of this operation.

Both the original source-to-base suffix and candidate-to-target series MUST be
independently checked as nonempty single-parent chains of at most 256 commits.
The base MUST also be an ancestor of the target. Candidate native identities,
intermediate trees and all required object edges MUST verify under aggregate
object, byte, edge and cancellation limits; selected intermediate commits do not
terminate series validation. Candidate commit bodies admit at most 16 MiB in
total. An entirely dropped series, a multi-parent step or a stale current PR/ref
subject refuses rather than selecting another merge method.

The preparation artifact names the target and has the target tip as its sole
prerequisite. Whole-series inspection MUST expose every rewritten commit and
parent-to-child difference, including changes absent from the final tree.
Candidate review remains bound to the exact PR subject, base and final commit
identity; existing review-event bytes are unchanged. Path-specific protection
MUST consider the union of changes across all intermediate commits and MUST
reject substitution of a final-tree-only path witness.

Preparation and inspection grant no publication authority. Current native
review, check, visibility, quota and ref policy gates remain in force on every
publication basis. Existing seals and recorded outcomes retain their identity
and retry semantics. See [the native PR rebase workflow](NATIVE_PULL_REQUEST_REBASE.md)
for the bounded client and unsupported-surface contract.

#### 20.1.4 Explicit native PR retargeting

`Retarget` changes the target branch of an existing open native PR at its exact
positive predecessor version. It MUST preserve the source branch and MUST name
a different target branch. The complete desired metadata, explicit current
source/new-target tips, authenticated actor and action form the existing sealed
metadata request. Admission MUST verify both submitted live tips and current
disclosure policy for the source, original target and replacement target. A
missing original target does not prevent retargeting; a missing source or new
target does. Retargeting MUST NOT move or recreate any Git ref.

The canonical owner is `fgit-forge/src/event/pull_request.rs`. Retarget uses
required action code **5** in `PullRequestChangedNative`; codes 1 through 4 keep
their original bytes and semantics. Update and Reopen still cannot change either
branch identity. Closed, merged and legacy-only streams cannot be retargeted.
Readers MUST support code 5 before writers activate it; unknown required actions
refuse rather than being reinterpreted as Update.

Publication advances the PR content version and coupled outbox through the
ordinary single authority-head CAS, preserving PR number, original opener and
independent conversation/labels streams. Previous reviews remain bound to their
original exact subject and cannot authorize the new target, even if target tips
or candidate bytes happen to match. Original source-comment anchors remain
historical coordinates, never silently retargeted. Existing original-outcome
recovery precedes fresh-state evaluation: repeating the same command/key after
later target changes or closure returns its original decision without publishing
another event. See [the retarget workflow](PULL_REQUEST_RETARGET.md).

### 20.2 Native issue assignment deltas

The native issue stream uses the same aggregate version for opening, field
edits, comments, close/reopen and assignment. Assignment is a metadata relation
from an issue to opaque `PrincipalId` values. It does not establish that a
principal exists, authenticate a caller, grant membership or access, change
policy, or select a notification destination. Adapters require their existing
repository issue-write grant; the authenticated actor remains distinct from
the principals named in the action.

The canonical owner is `fgit-forge/src/event/issue.rs`. Within the existing
native issue event payload, required `IssueAction` tags **6** (`Assign`) and
**7** (`Unassign`) extend tags 1–5 without changing any existing bytes. Each
new tag is a big-endian `u32`, followed by a big-endian `u32` count and that
many raw 16-byte principal IDs. The count is 1–16 and is checked before
allocation. IDs must be strictly increasing in byte order; duplicates and
noncanonical order refuse. Human-facing adapters may sort supplied IDs before
sealing but must reject duplicates. Earlier readers refuse the unfamiliar
required tags. New readers replay all historical issue events unchanged;
histories without assignment events yield an empty derived assignment set.
No historical event body or identity is rewritten.

`Assign` adds only the supplied principals and preserves other assignees;
`Unassign` removes only the supplied principals and preserves the rest. Both
apply to open or closed issues at an exact positive predecessor version.
Each accepted action advances the issue version even when its set operation
leaves membership unchanged. The complete resulting set has at most 16 IDs;
exceeding it produces `ResourceBudgetExceeded` before any partial assignment
is published. Missing or stale issue predecessors produce `EvidenceStale`.
Assignment does not modify title, body, labels, comment count, issue state,
opening actor, Git refs, or policy epoch.

The action, selected predecessor, issue number and authenticated actor remain
in the ordinary sealed issue command. Exact retries recover the original
terminal decision, including refusals; key reuse cannot replace its delta.
The existing authority-head publication includes the issue event and outbox
obligation atomically. Derived snapshots expose the sorted `assignees` set at
their selected authority head, while history retains the original deltas.
Cancellation and missing evidence cannot become partial successful snapshots.

### 20.2.1 Native issue append-comment intents

`IssueCommentIntent` is a separate version-independent request profile for adding
one comment to an existing issue. It binds the issue number, authenticated actor
and exact UTF-8 body (at most 65,536 bytes), together with the ordinary tenant,
repository, object format and idempotency key. It carries no selected issue
predecessor. Adapters MUST reject an `expected_version` field for this profile;
legacy exact-version `IssueCommand` requests with `IssueAction::Comment` and
saved receipts retain
their original encoding and stale-predecessor behavior.

The profile uses the existing canonical native Comment event encoding with a
fixed **version 2** solely as an identity commitment template. Version 1 remains
reserved for issue creation. The single-event batch root of that template is
the value of the `forge` scoped request entry `issue.append-comment.v1`; legacy
commands retain `issue.event-batch-root`. The append request has no ref updates
or push options and retains atomic admission. The fixed template is neither a
publication position nor an expected predecessor. Independent preparation MUST
reconstruct and compare the complete append seal, including actor, issue, body
and request profile, before admitting a planned event. A Comment payload alone
does not authorize relaxing the predecessor of a strict request.

At each preparation attempt, the shared metadata owner authenticates the current
authority head, reads its forge positions and canonical issue history, and plans
the next checked issue version. The ordinary issue validator then applies the
comment against that same history. Missing issues refuse with `EvidenceStale`;
version exhaustion refuses with `ResourceBudgetExceeded`. Comments may be added
to unlocked open or closed issues and do not change title, body, labels, assignments,
lifecycle state, Git refs or policy epoch. Any intervening edit is preserved.

A head-CAS loser repeats this validation with the **same sealed request, TxId,
actor and body**. Neither the observed head nor the newly planned event position
enters its original request digest. Cancellation, unavailable evidence, exhausted
CAS-replan budgets and ambiguous storage responses retain the existing
undecided/recovery contract; they do not fabricate a terminal refusal. Exact
retries recover the original canonical terminal outcome, including after
restart or stopped intake. Reusing a key with a different body, issue or request
profile cannot create another comment. Two different request identities with
the same text remain two comments.

The CALM rule table classifies this explicit profile, the PR append profile
in §20.2.2, and the assignee-addition profile in §20.2.5 as eligible for additive
replanning; unknown profiles, strict comments, field replacement,
exact-version assignment, lifecycle changes and all other current forge operations preserve
their existing preconditions. Every operation remains `HeadCasRequired` for
canonical publication. Logical comment membership grows by transaction identity;
the serialized history, event positions, event roots, authorization and terminal
outcomes still depend on the chosen authority head. This does not claim a
commutative canonical history root or implement observed-remove label sets.
The shared publication owner atomically records each admitted event and its
single outbox obligation; retries cannot manufacture a second terminal decision.

### 20.2.2 Native pull-request append-comment intents

`PullRequestAppendCommentCommand` adds one comment to an existing native PR
without selecting a conversation predecessor. It binds the PR number,
authenticated actor, exact bounded UTF-8 body and optional complete source anchor,
together with the ordinary tenant, repository, object format and idempotency key.
Adapters MUST reject `expected_version` for this explicit profile. Historical
`PullRequestCommentCommand` requests and their saved receipts remain strict.

The commitment template uses the existing kind-12 or kind-15 native event at
fixed conversation **version 1**. Its single-event batch root is the value of
the `forge` request entry `pull-request.append-comment.v1`, distinct from the
legacy `pull-request-comment.event-batch-root.v1` scope. The template is neither
a publication position nor a selected predecessor. The request has no ref
updates or push options and retains atomic admission. Final preparation MUST
independently reconstruct and compare the complete original seal; the presence
of a comment payload alone cannot opt a strict request into additive replanning.

Each attempt selects the next checked conversation position from authenticated
current forge positions, then verifies the native PR, its current disclosure
policy and the complete conversation frontier at that same basis. A missing
conversation begins at version 1 only when the native PR exists. Missing native
PR metadata refuses with `EvidenceMissing`; version exhaustion refuses with
`ResourceBudgetExceeded`. Open, closed and merged PRs permit comments. All
source-anchor rules in §20.1.1 remain exact: replanning MUST NOT refresh the PR
metadata version, references, recorded tips, comparison, blob or source span.

A head-CAS loser revalidates the same sealed intent and changes only its planned
conversation position. Historical terminal recovery precedes fresh intake,
quota and PR validation, and still verifies the original seal. Changed text,
actor, PR, source anchor or strict/append profile under a previously bound key
cannot create another comment. Different keys with identical text remain
different comments. Cancellation, budget exhaustion and ambiguous publication
retain the existing undecided/recovery semantics; no extra terminal is invented.

The event, conversation position and one outbox obligation publish together
through the ordinary authority-head CAS. PR metadata, review streams, Git refs
and policy epochs remain unchanged. `HeadCasRequired` remains the CALM class;
additive replanning does not claim an order-independent canonical history root.
Receipts MUST NOT infer the assigned comment version from a later conversation
read. A receipt limited to the original terminal decision reports a null comment
version and names its exact TxId, decision sequence and RCR instead.

### 20.2.3 Native issue discussion locks

The canonical issue owner adds payloadless required `IssueAction` tags **8**
(`Lock`) and **9** (`Unlock`), each encoded as a big-endian `u32`. Existing tags
1–7 and all previously sealed requests retain their bytes. Older readers refuse
these unfamiliar required tags. New readers derive `locked: false` from opening
an issue and replay historical streams without lock events unchanged; the derived
snapshot field is not an alternate canonical storage format.

Lock and unlock require an existing issue and an exact positive predecessor.
They are independent of open/closed state. Locking an already locked issue or
unlocking an unlocked issue refuses with `ProtectedRefTransitionDenied`; a stale
predecessor refuses with `EvidenceStale`. Successful transitions advance the one
issue aggregate version and preserve its text, labels, assignments, comment count
and lifecycle state. Metadata edits, assignment and close/reopen preserve the
current lock. The adapters require their existing repository issue-write grant;
this profile creates no moderator role, author exemption or new access grant.

Both strict comments and version-independent append intents MUST pass the shared
issue reducer at the exact authenticated publication basis. A locked predecessor
refuses new comments with `ProtectedRefTransitionDenied`. A losing append attempt
rechecks that gate at the next basis with its original seal, actor and body;
lock and unlock retain their original predecessor and never opt into additive
replanning. CALM classifies both moderation actions as `HeadCasRequired` with
`PreservePreconditions`. A refusal publishes no comment or forge outbox entry.

Recovery of an existing immutable terminal decision precedes fresh-state
validation. A committed comment retry after a lock returns its original outcome;
a refused comment retry after an unlock returns its original refusal. Neither
retry adds an event. Browser controls, API snapshots, archive projections and
imported provenance are not authority for this gate. Snapshots expose a boolean
`locked` at their selected head; legacy JSON snapshots that omit the field mean
false, while a supplied nonboolean must refuse. Archive replay must validate lock
transitions and reject comments published while locked before accepting a final
snapshot. Historical raw JSON retained in archives is never rewritten to insert
the compatibility default.

### 20.2.4 Native milestones and issue membership

Milestones are repository-local canonical aggregates, independent of issue
streams. Their lifecycle is open, edit, close and reopen. Metadata consists of a
nonblank UTF-8 title of at most 256 bytes with no control characters, a UTF-8 body
of at most 65,536 bytes without NUL, and an optional UTC Unix-second due date in
`0..=253402300799`. A due date is descriptive metadata and cannot authorize an
automatic transition. An edit preserves omitted fields; explicit empty body
clears text, and an explicit absent date clears the due date. Empty edits refuse.
Close and reopen require the corresponding open and closed predecessor states;
they never close, reopen, detach or otherwise mutate member issues.

The canonical owner is `fgit-forge/src/event/milestone.rs`. Required aggregate
escape kind **9**, after the existing zero `u64`, carries the positive milestone
number as a big-endian `u64`; its stream label is `milestone/N`. Required event
kind **22**, `MilestoneChangedNative`, carries the raw 16-byte authenticated actor
followed by the action. Action tags are big-endian `u32`: **1** open, **2** edit,
**3** close, **4** reopen. Open writes the ordinary canonical length-prefixed
title and body, then a canonical presence boolean and optional `u64` due date.
Edit writes title presence and optional text, body presence and optional text,
then date-edit presence and, when present, the same optional-date encoding.
Close and reopen have no action payload. The reference/transaction append marker
is **11**, `MilestoneChanged`, followed by its canonical forge entity string.
Every existing aggregate, event, action, marker and sealed request keeps its
bytes. Older readers refuse unfamiliar required kinds instead of ignoring them.

Milestone commands seal their actor, number, exact predecessor and complete action
under the `forge` scope `milestone.event-batch-root.v1`. Creation requires a new
stream; later mutations require an exact positive version. Independent final
preparation reconstructs the entire command and seal. The existing metadata
admission owner publishes the milestone event, forge position and one outbox
obligation through the ordinary authority-head CAS. These commands preserve
preconditions after contention and never gain additive-comment replanning.
Historical terminal recovery precedes new intake: a retry returns its original
committed or refused outcome, and changed semantics under an existing key refuse.

Within an issue event, new required action tag **10** is `SetMilestone`, followed
by the positive milestone number and selected positive milestone version, both
big-endian `u64`. Payloadless tag **11** is `ClearMilestone`. These actions retain
the issue command's exact predecessor, actor and ordinary sealed issue identity.
Set admission MUST resolve the selected milestone at the same authenticated
publication basis as the issue and require both its selected version and open
state. A missing or stale milestone yields `EvidenceStale`; a closed one yields
`ProtectedRefTransitionDenied`. Set replaces the one optional membership; clear
removes it without requiring that the former milestone remain open. Both operate
on open, closed or locked issues, advance the issue version even when membership
is unchanged, and preserve all other issue metadata. They neither authenticate
nor grant authority to any principal and never alter the milestone version.

Issue snapshots expose `milestone: null` or a positive number. A missing field in
historical JSON means no membership, while malformed supplied values refuse.
Milestone open/closed issue counts are derived by complete bounded issue replay
at the **same selected authority head** as the milestone, not stored as another
authoritative counter or fetched from a newer projection. Retained-snapshot
continuations preserve both lifecycle and membership history; incomplete replay,
missing evidence, cancellation or exhausted bounds refuse the read. Issue search
can conjunctively select a milestone number or explicitly unassigned issues.

Native HTTP and MCP adapters retain their issue-service launch ceilings. Ordinary
operator credentials require the existing independent issue-read or issue-write
grants for milestone metadata. Canonical sponsored credentials instead require
the independent `MILESTONES_READ` or `MILESTONES_WRITE` operation; issue membership
still requires `ISSUES_WRITE`. Legacy masks MUST NOT acquire milestone authority.
Git read/write never implies either milestone scope. Reads include same-snapshot
issue counts, not issue text. Every sponsored mutation MUST revalidate its exact
credential at the publication basis and retain the original agent/sponsor evidence
and request expiry.
The milestone's selected number, title, body and date cannot select the actor or
widen capabilities. The frozen issue archive/import v1/v2 profiles do not define
cross-repository milestone mappings: they MUST explicitly refuse milestone-bearing
snapshots or membership history rather than drop it or rebind numbers. The
`issues-pulls-v1` scoped event feed does not silently gain milestone aggregates;
the granted milestone history API exposes their lifecycle directly.

### 20.2.5 Native issue assignee-addition intents

`IssueAssigneesIntent` explicitly adds a bounded set of principals to an existing
issue without selecting an issue predecessor. It carries the issue number and
1–16 sorted, distinct principal IDs. Adapters canonicalize input order, reject
duplicates, and MUST reject `expected_version` for this profile. Assignment is
metadata: it never grants access, membership, agent authority or work execution.
The existing exact-version `Assign` and `Unassign` commands remain unchanged.

The canonical request binds the existing native `Assign` event encoding at fixed
**version 2**, used only as an identity template. Its single-event batch root is
the `forge` scoped entry `issue.add-assignees.v1`. The tenant, repository, object
format, authenticated actor and original idempotency key retain the ordinary
transaction-identity contract. The request has no ref updates or push options.
Independent preparation MUST reconstruct the complete request from the planned
event and compare its seal; recognizing an `Assign` payload alone cannot weaken
an exact-version request's precondition.

Each attempt selects the authenticated current issue frontier, plans its next
checked version, and runs the existing issue validator against that same basis.
It unions only the named principals with current assignments. The final union
MUST fit the existing 16-assignee bound; reaching the bound is permitted, and
exceeding it refuses with `ResourceBudgetExceeded`. Already-present principals
do not enlarge the union. An entirely overlapping addition still records one
ordinary assignment event for its distinct transaction. Missing issues refuse
with `EvidenceStale`; version exhaustion refuses with `ResourceBudgetExceeded`.
Open/closed state and discussion locks do not disable assignment metadata.

A head-CAS loser may replan only the event's position, preserving its sealed
subject, actor and assignee set. Concurrent permitted additions retain their
union, subject to the current cardinality limit. An exact-version removal or
other edit remains ordered by the same authority; an old terminal addition is
never replayed to undo a later removal. The event and outbox obligation publish
atomically. Exact retries, including after restart, recover the original terminal
outcome before attempting a new effect. A changed issue, actor, set or profile
cannot reuse that identity. Cancellation and storage ambiguity preserve the
existing outcome-recovery contract rather than claiming non-commit.

The CALM table admits this named profile for bounded replanning and retains
`HeadCasRequired`. This is not a general observed-remove set, a last-writer-wins
assignment store or a commutative canonical event order. Historical strict
assignment bytes and saved requests retain their original meaning.

### 20.2.6 Native issue label-addition intents

`IssueLabelsIntent` explicitly unions 1–32 sorted, distinct labels into an
existing issue without selecting its predecessor. Labels retain the existing
64-byte UTF-8, nonblank, no-control-character contract. Human adapters sort
input by UTF-8 bytes and reject duplicates. This profile MUST reject
`expected_version`. Exact-version `IssueEdit.labels` still replaces or clears
the complete label set; existing request and event bytes remain unchanged.

The canonical issue action `AddLabels` has required action tag **12**, followed
by the existing bounded label-sequence encoding. Earlier readers refuse the
unknown required action. Its canonical request uses the native event at fixed
**version 2** solely as an identity template, under the single `forge` scoped
entry `issue.add-labels.v1`. The ordinary transaction derivation binds tenant,
repository, native object format, authenticated actor, exact issue, label set
and original key. No ref updates or push options are present. Independent seal
verification reconstructs this complete intent; an exact-version `AddLabels`
event under another request profile cannot acquire permission to replan.

Every attempt authenticates the current issue frontier, selects its next
checked version, and unions the exact additions with its current labels.
The resulting set MUST fit 32 labels before any publication. Filling the last
slot succeeds; overflow or version exhaustion refuses with
`ResourceBudgetExceeded`. Already-present labels consume no additional slots;
a distinct entirely overlapping request still records one ordinary event.
Missing issues refuse with `EvidenceStale`. Open/closed state and discussion
locks do not disable label metadata. All other issue fields are preserved.

Only the named addition profile may replan after head-CAS loss. It preserves
its seal, actor and label set while revalidating current policy and capacity.
The event and outbox obligation publish atomically through the existing head
CAS. A known terminal retry, including after restart, returns the original
outcome before new intake or quota checks. It MUST NOT re-add a label removed
by a later exact replacement. A terminal capacity refusal remains refused even
if capacity later becomes available; a genuinely new attempt needs a new key.
Cancellation and lost replies retain the ordinary outcome-recovery contract.

The CALM table retains `HeadCasRequired`: this is bounded position replanning,
not an observed-remove set or commutative event ordering. Only independent
additions whose union fits the bound have order-independent membership. Exact
replacements and removals retain their original ordered preconditions.

### 20.2.7 Native standalone discussions

The canonical owner is `fgit-forge/src/event/discussion.rs`. A discussion is a
repository-scoped aggregate distinct from an issue, PR conversation, milestone,
or notification preference. Required aggregate escape kind **11**, after the
existing zero `u64`, carries its positive discussion number as a big-endian
`u64`; its stream label is `discussion/N`. Required event kind **24** carries a
16-byte authenticated actor followed by a big-endian `u32` action tag. Existing
aggregate and event encodings remain byte-identical. Older readers MUST refuse
these unknown required kinds rather than silently omit discussion state.

| Action tag | Action | Remaining canonical fields |
| --- | --- | --- |
| 1 | Open | Length-prefixed UTF-8 title, then body |
| 2 | Edit | Title-present boolean and selected title, then body-present boolean and selected body |
| 3 | Close | None |
| 4 | Reopen | None |
| 5 | Comment | Length-prefixed UTF-8 body |
| 6 | Lock | None |
| 7 | Unlock | None |

Titles contain 1..256 UTF-8 bytes, must not be blank, and exclude control
characters. Bodies contain at most 65,536 UTF-8 bytes and exclude NUL. Opening
and replacement bodies may be empty; comments must contain non-whitespace text.
An edit selects at least one field. Omission preserves a field; a selected empty
body clears it. Text is untrusted data and never selects the actor, grants
permissions, changes Git refs, or becomes a policy instruction.

Creation requires `ExpectedVersion::NewStream`. Every subsequent exact-version
`DiscussionCommand`, including a strict comment, requires the exact positive predecessor version. Missing
or stale predecessors refuse with `EvidenceStale`. Closing requires an open
discussion; reopening requires a closed one. Locking requires an unlocked
discussion; unlocking requires a locked one. Repeating these transitions under
a new key, or commenting while locked, refuses with
`ProtectedRefTransitionDenied`. Closed discussions can receive comments while
unlocked. Locking only stops new comments: title/body maintenance and
open/closed state changes remain independently available. Opening authorship
and all accepted comment events are immutable; later edits do not rewrite them.

The canonical event batch root is sealed under the distinct `forge` scope
`discussion.event-batch-root.v1`, including the aggregate number, actor,
expected version, action and exact text. Native admission replays authenticated
current discussion history, enforces current policy, and publishes the event,
forge position and one outbox obligation through the ordinary exact authority
head CAS. Exact-version discussion commands preserve their strict CALM
preconditions; a Comment payload alone never opts into append replanning. The reference
and transaction codecs use new metadata-only trace tag **13**. Discussion
effects cannot substitute for an issue or PR event even when numeric identifiers
coincide, and cannot imply a reference effect.

`DiscussionCommentIntent` is a separate, explicit predecessor-independent
profile for one authored comment on an existing discussion. It binds the
discussion number, authenticated actor and exact body together with the ordinary
tenant, repository, object format and idempotency key. Adapters MUST reject an
`expected_version` field for this profile. Its single-event batch root uses the
existing Comment encoding at fixed **version 2** solely as a commitment template,
under the distinct `forge` entry `discussion.append-comment.v1`. This template
is neither a selected predecessor nor a publication position. The request stays
atomic and has no ref updates or push options. The legacy strict seal and every
stored event encoding remain unchanged.

For each preparation attempt, admission authenticates the current authority
head, selects the next checked discussion version, reconstructs and verifies
the complete original append seal, and replays the same current canonical
discussion history used by strict mutations. Only the event position may change.
Missing discussions refuse with `EvidenceStale`; exhausted versions refuse with
`ResourceBudgetExceeded`; current locks refuse with
`ProtectedRefTransitionDenied`. Current permissions and resource/cancellation
budgets remain mandatory. Intervening edits, state changes and other comments
are preserved. Closed but unlocked discussions accept this profile too.

The CALM table permits this explicit profile to revalidate after a head-CAS loss
with the same TxId, actor, number, body and request digest. It remains
`HeadCasRequired`; no second authority or commutative history root is introduced.
One successful decision publishes exactly one Comment event and its outbox
obligation. Two distinct original keys with equal text are two comments, whereas
an exact retry recovers its original terminal decision. Unavailable evidence,
cancellation, exhausted replans and ambiguous store replies preserve the ordinary
undecided/recovery contract. Append publication receipts use action
`append-comment` and `expected_version: null`; history records the ordinary
Comment event at its actual canonical version.

A retry MUST retain its original key and complete command. A known terminal
outcome is recovered, with the original seal rechecked, before new native
intake or quota checks. A later edit, lock, close or reopen does not alter that
historical outcome. A changed command under an existing key refuses. A lost
reply, cancellation or nonterminal lookup never proves non-commit; callers
retain the original recovery identity. Remote authentication and current
transport grants still precede both mutation and recovery requests.

List and history reads are bounded projections of one authenticated current
or retained authority head, with no second canonical store. Lists use ascending
discussion numbers; history uses contiguous aggregate versions. Every nonzero
cursor requires the original snapshot token. Native pages contain 1..100 items;
the scan bounds remain 65,536 events, 128 MiB of scanned bytes and 32 MiB retained
for the selected discussion fold. Incomplete or malformed history refuses;
pagination does not turn a prefix into complete aggregate state.

HTTP deployment explicitly enables discussions and requires independent
`discussions-read` or `discussions-write` credential scopes. Issue, source, PR,
and Git grants do not imply either. MCP similarly enables discussion reads and
writes independently of issue grants; mutation authorship comes from the
launch-bound principal. Trusted-local CLI calls require explicit acknowledgement
of operator-asserted identity. Rendered document presentations are derived and
accompany unchanged raw text. Discussion categories, accepted answers, typed
cross-references and migration are outside this initial lifecycle profile.
Discussion-specific notification preferences follow §20.2.8.

### 20.2.8 Self-owned discussion notification preferences

Notification commands select a typed target: `Issue(IssueNumber)`,
`Discussion(DiscussionNumber)`, or `PullRequest(PullRequestNumber)` (§20.2.9). The canonical preference owner is the
authenticated principal. A target's kind is part of its identity; equal numeric
issue and discussion identifiers MUST NOT alias preference state, activity,
predecessors, source bindings or sealed commands.

Existing issue preferences retain aggregate escape **10**, stream
`notify/{principal}/{issue}`, and their exact canonical encoding. Discussion
preferences use required aggregate escape **12**, after the zero `u64` escape,
followed by a 16-byte principal and positive big-endian `u64` discussion number.
Their stream label is `dnotify/{principal}/{discussion}`. Both use existing
required payload kind **23**, with the actor equal to the preference owner.
The existing mode/read-prefix action encoding and
`notification.event-batch-root.v1` seal domain remain unchanged; the event root
commits the distinct aggregate. Readers lacking escape 12 MUST refuse it.

Every preference mutation requires its exact independent predecessor, or zero
for an absent stream. It validates the existence and complete canonical history
of the selected target. A read acknowledgement supplies a positive observed
target version no greater than the current canonical target version. Admission
MUST NOT substitute the version at arrival: later activity remains unread.
`unread` clears only the read prefix; mode changes preserve it. The strict
notification CALM profile and metadata effect trace tag **12** remain in force;
the full preference stream identity distinguishes each effect and predecessor.
Publication uses the ordinary exact authority-head CAS, with immutable original
key recovery before fresh intake and quota checks.

A discussion opener is an author and participant; accepted comments establish
participation. Other metadata edits do not. Explicit subscription adds its own
selection reason. Muting removes the thread from the default inbox without
discarding its read state. Unread state compares the latest version authored by
another principal with the caller's read prefix. Own activity and preference
changes do not fabricate other-actor activity. Discussion state and locks do not
erase preferences, and discussion threads have no issue-assignment reason.

Inbox reconstruction selects one explicit target kind and only the authenticated
principal's preferences at one authenticated current or retained head. It retains
the existing complete-source scan limits. The disposable sqlmodel projection
binds tenant, repository, incarnation, principal, target kind, authority
head/generation and forge/outbox roots in its complete marker. It is never a
publication or authorization source. Current disclosure checks precede reads of
both current and retained state. Discussion HTTP reads require the independent
discussion service and `discussions-read`; preference writes additionally
require `notifications-write`. MCP enforces the corresponding selected-kind
launch grant on each call. Issue grants never imply discussion disclosure.
Both private preference aggregates remain excluded from shared event feeds and
repository webhook batches, including wildcard subscriptions.

### 20.2.9 Self-owned pull request activity preferences

Pull request preferences use required aggregate escape **14**, after the zero
`u64` escape, followed by a 16-byte principal and positive big-endian `u64` PR
number. The canonical aggregate is
`PullRequestNotificationPreference { principal, pull_request }` and the stream
label is `pnotify/{principal}/{pull_request}`. Existing issue escape **10**,
discussion escape **12**, notification payload kind **23**, action encoding and
`notification.event-batch-root.v1` seal domain remain unchanged. A reader that
does not understand escape 14 MUST refuse it. Actor and preference owner MUST
match the authenticated principal. Private preferences MUST NOT enter shared
repository event feeds or webhook batches, including wildcard subscriptions.

The native PR inbox derives an append-stable positive `activity_version` by
replaying PR lifecycle, conversation, labels and individual-reviewer events in exact
authenticated RCR/event order. It MUST NOT sort independent aggregates to assign
activity ordinals, conflate their aggregate versions, or publish a second
canonical activity stream. The selected source MUST verify the full history
and each selected stream's final event root and range against the canonical
forge frontier. Activity includes native open/update/close/reopen, comments,
review changes, label replacements and successful native merges. Label events
advance this activity prefix without changing the PR content version, and a
label writer alone does not acquire a participant subscription. A merge's actor MUST come from
its RCR-bound principal snapshot with verified identity and repository binding.
The current reader and current credentials MUST NOT substitute for that actor.

An acknowledgement's positive `read_through` refers to this derived PR activity
prefix and MUST NOT exceed the activity present at the preference event's own
canonical position. Replaying later activity MUST NOT retroactively validate a
future acknowledgement. Admission uses the exact independent preference
predecessor and the existing metadata publication path. Own activity and
preference events do not advance the other-actor unread cursor. Native openers,
commenters and reviewers participate; explicit subscription adds its own reason.
Closed and merged state retain preferences and prefixes. PR threads have no
issue-assignment reason. No activity ordinal depends on caller credentials.

Current disclosure of both source and target refs MUST be enforced before
returning current or retained inbox state and at preference admission. HTTP
requires the enabled PR service, `pulls-read` and `reviews-read`; preference
writes additionally require `notifications-write`. MCP uses its existing
PR/review read group and the independent notification-write grant. A retained
head or subscription MUST NOT confer current disclosure authority.

Reconstruction uses one bounded authenticated history traversal. The initial
profile permits at most 4,096 authority-history edges, 65,536 scanned events,
128 MiB scanned event and merge-principal bytes, 32 MiB retained event bytes and
16,384 PR subjects, with cancellation checkpoints. A bound or incomplete native
history MUST produce a refusal rather than a partial successful inbox. Legacy
digest-only PRs and standalone merge receipts without a native opener remain
outside this profile. Disposable inbox markers bind target kind as well as
principal, repository/incarnation and exact authenticated source roots.

### 20.3 Native protected-review quorums

Repository review protection binds a sorted set of eligible reviewer principals
and an explicit `required_approvals: u16` to each protected branch. For a rule
with (M > 0) reviewers, the count must be in `1..=M`; (M) remains bounded
by 32. A check-only rule has no reviewers and count zero. Historical protection
kinds require a reviewer or required check on every branch; the explicit
queue-required extension in §20.4 and path-review extension in §20.6 also permit
queue-only and path-only rules with zero branch-wide reviewers and approvals. Administrator and branch limits,
strictly increasing unique lists, ownership, exact predecessor versions and
policy-epoch advancement retain their existing contracts.

The canonical owner is `fgit-forge/src/event/protection.rs`. Historical event
kind **9** (review-only protection) and required kind **13** (protection with
workflow checks) keep every existing byte. Both infer the approval count from
the number of reviewers; historical policies therefore remain unanimous.
Required event kind **14** encodes a policy containing at least one genuinely
non-unanimous rule. After each branch name and its existing `u32` reviewer
count plus raw 16-byte IDs, kind 14 writes a big-endian `u16` approval count,
then the existing `u32` required-check count and selector sequence. These
fields are present on **every** branch in kind 14, including unanimous and
check-only branches and branches with zero checks. The aggregate, actor,
expected epoch and administrator encoding are unchanged.

A kind-14 body with no non-unanimous rule is a redundant alternate encoding
and must refuse. Unanimous policies use kind 9 when they contain no checks,
otherwise kind 13. Counts outside the permitted bounds refuse before use.
Older readers refuse the new required kind; no old event, body identity or
retry seal is rewritten. Human-facing omission of the count means unanimity;
explicitly supplying the inferred default produces the same canonical policy
and sealed intent as omission.

Mandatory admission at each authority-selected publication basis counts each
eligible principal's **latest** canonical exact `Approve` decision once.
It must match the PR number and version, source and target ref bytes and native
tips, policy epoch, merge-base OID and candidate-commit OID. Source-only or
stale reviews contribute zero. The PR opening actor and merge submitter are
excluded without reducing the required count. A latest `RequestChanges` or
`Withdraw` contributes zero for that reviewer; neither introduces a separate
veto over sufficient approvals from other eligible reviewers. Conversation
comments are not review votes.

An absent configured review stream contributes zero. Missing or corrupt bytes
selected by an accepted frontier, invalid frontier ranges or payloads, and
cancellation remain unavailable failures; they cannot be treated as absent
votes. True quorum admission authenticates every eligible configured frontier
even after enough approvals have been counted. Insufficient true-quorum
approvals produce `ProtectedRefTransitionDenied`. Unanimous rules preserve
the original named-reviewer refusal behavior. Caller-selected
`ReviewRequirements` continue to require every named reviewer and retain
their existing bytes; repository quorum cannot weaken those additional
sealed requirements.

The native merge CAS retry loop re-evaluates the current policy and votes
after any competing publication, so a losing attempt cannot reuse an earlier
quorum. Workflow check requirements remain independently mandatory. Review
protection continues to deny ordinary direct ref changes. Previously recorded
terminal decisions retain their original outcomes under their original keys.

### 20.3.1 Administrator dismissal of exact native reviews

An installed review-protection policy's current administrators may dismiss an
exact active reviewer decision. The authenticated administrator is the actor;
the original reviewer remains the owner of its `PullRequestReview` aggregate.
The command seals the target reviewer, positive predecessor review version,
complete original `ReviewSubject`, original optional `CandidateBinding`, current
authorization policy epoch and a nonblank, NUL-free UTF-8 reason of at most
16 KiB. The old subject's policy epoch is not the authorization epoch and MUST
NOT be refreshed. Caller text cannot supply the acting principal.

Required native review payload kind **7** gains additive inner profile **3**,
named `administrator-review-dismissal-v1`. Existing profiles **1** and **2**
retain their bytes. Profile 3 writes the existing common reviewer and subject
fields through the old subject policy epoch, decision `u32 = 4`, the existing
length-prefixed reason, a length-prefixed administrator ID of exactly 16 bytes,
the current authorization policy epoch as `u64`, and a candidate-present `u32`
of **0** or **1**. A present candidate uses the existing candidate-binding
encoding. Other presence values refuse. Profile 3 accepts only dismissal;
profiles 1 and 2 cannot encode dismissal. Old readers must be upgraded before
the profile is used; no previous event, identity or request seal is rewritten.

Dismissal appends exactly one successor event to the target reviewer's stream.
The authenticated predecessor MUST be an active `Approve` or `RequestChanges`
with identical subject and optional candidate. Missing stream, wrong version,
changed coordinates and an already withdrawn or dismissed decision refuse.
It never deletes or rewrites the original event. An ordinary reviewer may
subsequently record a new decision at the next stream version under the normal
current-subject and candidate-validation rules. The ordinary review command
profiles MUST NOT publish a dismissal.

The native metadata CAS driver checks current hidden-ref policy, authenticates
the exact predecessor and reads the installed canonical administrator set and
authorization epoch at every selected publication basis. An absent policy does
not grant bootstrap dismissal authority. Sponsored credentials and canonically
declared agents cannot acquire this operation through another transport or an
administrator list. Any lost head CAS repeats these checks without changing the
sealed command. Dismissal changes no Git ref and consumes no Git object or
candidate bundle; an exact historical decision may be dismissed after PR
closure, retarget, branch deletion or policy advancement. Terminal recovery
precedes fresh authorization, so an original completed result survives later
administrator rotation without publishing another dismissal.

The latest dismissed decision contributes zero approvals to named-reviewer,
quorum and path-review gates. It is not an independent veto over sufficient
other approvals. Read surfaces preserve reviewer, original subject/candidate,
administrator actor, authorization epoch and reason, with `dismissed` freshness
even when the old subject is stale. Notification activity belongs to the
administrator; the historical branch disclosure set remains required. Retained
snapshot pages retain their original pre-dismissal contents and cannot authorize
a current merge. HTTP requires both native-pulls and explicit protection-admin
deployment opt-ins and independent `protection-write` scope; trusted-local MCP exposes the operation only through
the separate protection-administration write grant.

### 20.4 Native queue-required branch protection

Each exact native protected branch may set `require_merge_queue: bool`. The
default is false, including when decoding any historical protection kind. A
true value requires a canonically validated queue landing targeting that exact
branch. The requirement does not select a queue number: distinct queues may
target the same branch, but each landing must independently validate its actual
queue and selected head. A branch with no reviewers, workflow checks or path
rules is valid only when this flag is true; its `required_approvals` is zero. All existing
administrator, reviewer, check, branch-namespace and sorted-set bounds remain
mandatory.

Required forge event kind **19** carries a policy with at least one queue-required
branch and no later candidate-check or path-review extension. Its actor, predecessor policy epoch, administrator vector and branch
vector prefixes retain their existing encodings. Each branch encodes its exact
ref name and reviewer vector, an explicit big-endian `u16` approval count, the
existing `u32` check count and check selectors, then one canonical boolean byte
for `require_merge_queue` (`0x00` or `0x01`). The approval, check and boolean
fields are present on every branch, including queue-only branches and branches
whose flag is false. Other boolean bytes, missing fields and an all-false
kind-19 body refuse; no redundant spelling of an older policy is accepted.

Policies without a true queue flag or later required extension retain every byte of kinds **9**, **13** and
**14** and continue to use their existing smallest encoding. The compiled DSL
wrappers **16**, **17** and **18** may name base kind **19** in addition to their
historical bases. They retain their exact reference-facts, actor-ID and
authentication profile checks, canonical snapshot bytes and all existing
bounds. A wrapper with no true queue flag keeps its original base and bytes.
An older reader refuses the unfamiliar required kind or inner base kind; it
must not discard the queue requirement. Upgrade every writer before activation.

The requirement is checked against the policy selected by each attempted
publication's authenticated predecessor. Ordinary receive, import, branch,
workspace, rebase and non-queue merge publication cannot change the protected
ref, including creating, deleting or renaming it. Surviving ref effects govern
this check: a metadata-only operation or a ref identity operation does not gain
a mutation merely because protection is configured. Administrators may replace
the policy through its existing exact-version, predecessor-authorized canonical
transition; administrator status alone does not bypass a required queue.

The permitted path authenticates the current queue state, queue order, exact
PR/version and native source/target coordinates, current policy epoch and the
one coupled queue/merge publication. Queue authority is internal to that exact
validated attempt. Caller-provided flags, generic evidence receipts, event
shape alone and a generic native-merge classification cannot grant it. A
competing publication requires validation at the new basis. Queue qualification
does not waive required approvals, actual canonical workflow checks, native
object validation or authentication policy. Ref movement, the PR merge event
and queue advancement remain one publication decision.

The new policy flag is part of the canonical protection event and its sealed
request identity. Enabling or disabling it advances the policy epoch through
the existing authorized replacement protocol. Exact retries recover their
original terminal decision under the original policy, including after restart
or subsequent policy changes; an old decision is never reinterpreted as a new
queue-authorized operation.

### 20.5 Verified unpublished-candidate workflow checks

The candidate-check profile binds one trusted job observation to an exact
existing native pull request and candidate without requiring a canonical ref
to name that candidate. Its original subject is the PR number and predecessor
version, exact source and target ref bytes and native tips, and policy epoch.
The candidate adds the merge-base and candidate-commit OIDs. A raw 32-byte
SHA-256 additionally pins the supplied candidate bundle. These coordinates
remain separate from execution provenance and from the final protected-ref
effect. The retained execution authority head is provenance; it is not required
to equal the current publication head.

Required forge payload kind **20**, owned by
`fgit-forge/src/event/workflow_check/candidate.rs`, encodes the authenticated
publisher (16 bytes), PR number and version (big-endian u64), source and target
refs, source and target native OIDs, policy epoch (u64), merge-base and candidate
OIDs, raw bundle SHA-256, then the existing workflow-check record fields without
a second actor. The embedded check's source ref is exactly the original target
anchor and its source commit is exactly the candidate commit. It does not claim
that the target currently names the candidate. The existing bounded ref, native
OID, job, conclusion and retained-evidence encodings and validation rules apply.
Every original kind-11 byte remains unchanged.

Candidate and ordinary observations share the existing full
publisher/run/attempt/job check identity and singleton aggregate version.
Changing profile, subject, bundle pin, evidence or conclusion cannot mint a
second stream for the same execution. A conflicting observation must refuse;
a deliberate rerun has a distinct attempt identity. Canonical evidence retains
the original job bytes. A local succeeded job becomes canonical Success only
after verification against that actual saved execution; skipped or unsuccessful
jobs cannot become Success through caller-selected fields.

Fresh candidate-check admission authenticates the reporting principal, verifies
the independent bundle digest and real merge/squash/fast-forward object shape,
and validates the exact current PR, source/target tips and policy epoch at each
selected publication basis. The statement is published through the ordinary
sealed metadata operation and authority-head CAS. It neither stages candidate
objects nor moves refs, records an approval, acknowledges delivery, or grants a
merge. Exact terminal recovery uses the original principal, key, subject, pin
and retained execution record before fresh bundle or current-eligibility
checks. An undecided recovery lookup creates no new seal or observation.
A losing CAS attempt revalidates at its new basis.

An explicitly selected rebase candidate-check path MUST instead apply the
complete-series rules in §20.1.3. The artifact names the target and has only the
target tip as its prerequisite. Original-source history MUST NOT satisfy
uploaded object edges or external delta bases. Both the original source suffix
and the rewritten target-based series are nonempty single-parent chains of at
most 256 commits; all intermediate objects and the cumulative commit-body bound
MUST verify even when their changes disappear from the final tree. Validation
for a check need not render a human diff and MUST NOT substitute a final-tree-only
proof or infer a rebase profile after another validator refuses.

This explicit selection changes the required native validation, not the
candidate-check canonical encoding or identity. The exact subject, base,
candidate commit, bundle digest and retained execution evidence remain the
bindings. No separate merge-method attestation is inferred for a compatible
candidate tree. Original terminal recovery still precedes fresh bundle and
profile validation, so changing a caller's validation selection cannot turn a
recorded refusal into success or republish a completed observation.

Each protected branch may independently contain a strictly sorted unique
`required_candidate_checks` vector. A selector contains publisher, raw 32-byte
workflow graph commitment and exact bounded UTF-8 job name; it contains no CI
source ref. Ordinary and candidate selector counts **combined** are at most
32 per branch. All configured selectors remain mandatory alongside reviews,
reviewer independence, queue requirements and any compiled ref policy.

Required protection kind **21** is used exactly when at least one branch has a
candidate selector and no branch has a path-review rule from §20.6. Each branch writes its existing name and reviewer vector,
an explicit u16 approval count, ordinary check count and selectors, canonical
queue boolean, then a u32 candidate-selector count and its publisher/graph/job
entries. These fields occur on every branch. A kind-21 policy without any
candidate selector is a redundant alternate encoding and must refuse. A
candidate-only branch has no reviewers and zero required approvals. Empty
candidate vectors preserve every existing byte of kinds **9**, **13**, **14**
and **19**. Compiled-policy wrappers **16**, **17** and **18** may select base
kind 21 with their existing profile and snapshot checks. No ForgeEvent family
or codec version changes; unknown required kinds and inner bases fail closed.

At an authenticated native PR or queue-landing basis, protection reconstructs
the original PR subject and exact candidate from the independently validated
merge intent. A reverse canonical-history scan requires the latest matching
publication from each configured publisher/graph/job to be Success. Later exact
non-success results supersede earlier success; unrelated subjects or publishers
do not. All configured ordinary selectors retain their canonical source-ref
lease and can be satisfied only by ordinary observations. Candidate observations
can satisfy only candidate selectors. A generic direct ref write, candidate
shape alone or caller assertion cannot supply the validated PR subject and
therefore cannot satisfy candidate-check protection. Ref/PR/policy movement
invalidates stale applicability; unrelated metadata publication does not.

Old readers must be upgraded before activation. Complete policy replacements
must deliberately preserve every requirement intended to remain. Built-in
policy clients preserve candidate selectors during unrelated edits and expose
their removal in the complete replacement preview. The profile does not grant
multi-PR prefix review or atomic prefix landing authority, independent runner
attestation, or an implicit execution/retry permission.

### 20.6 Native path-specific required reviews

A protected branch may additionally require independent reviewer quorums for
exact native source paths. Each `path_reviews` rule contains raw path bytes,
`Exact` or `Subtree` scope, a strictly sorted unique eligible-principal vector,
and a big-endian `u16` required approval count in `1..=reviewers.len()`. The
reviewer bound remains 32. Rules are strictly sorted and unique by **(raw path
bytes, scope)**, with `Exact` ordered before `Subtree`; changing the reviewer
set cannot create a second rule for the same selector. There are at most 32
rules per branch, 256 in one complete policy, 4096 bytes per selector path and
64 KiB of selector path bytes across the policy. These aggregate limits are
checked while decoding before allocating the corresponding path/rule data.

A selector is a nonempty relative native Git path: no NUL, empty slash
component, `.` component or `..` component is permitted. Non-UTF-8 names remain
valid. Unicode normalization, case folding, host filesystem canonicalization,
glob expansion and inferred ownership are not part of this profile. `Exact`
matches identical path bytes. `Subtree` matches those identical bytes and any
descendant separated by `/`; `src/security` never matches `src/security-old`.
Every matching rule is required, alongside branch-wide reviews, required
ordinary and candidate workflow checks, ref policy and queue requirements.
There is no override, first-match, last-match or implicit fallback rule. The
same independently eligible exact approval may satisfy several overlapping
quorums. A path-only branch has zero branch-wide reviewers and approvals.

Required forge payload kind **26** is owned by
`fgit-forge/src/event/protection.rs`. It is used exactly when some branch has a
path-review rule. Every branch first writes the complete kind-21 fields,
including empty ordinary and candidate check counts and the queue boolean,
then a big-endian `u32` path-rule count. Each rule writes the existing canonical
byte-string encoding of its path, scope byte **0** (`Exact`) or **1**
(`Subtree`), a big-endian `u32` reviewer count, raw 16-byte reviewer IDs and the
big-endian `u16` approval count. Other scope bytes refuse. The actor, epoch,
administrators and aggregate retain their existing encoding. A kind-26 policy
with no path rules is a redundant spelling and refuses. Empty path vectors
preserve every historical kind and byte. Compiled-policy wrappers **16**,
**17** and **18** may name inner base kind 26; unknown required kinds or inner
bases still fail closed. Existing writers/readers must be upgraded before
activating this profile, and complete replacements must deliberately retain
all requirements intended to remain.

At each native merge attempt, the node independently authenticates the exact
target-before and actual candidate commit and tree bytes, using the candidate
staging source already subjected to native merge validation. It computes a
complete direct target-to-candidate structural delta. It does not substitute
the PR source diff, a merge-base comparison, a caller list, a search index,
review recommendations, or a previously inspected candidate. Changes to blob,
symlink and gitlink entry identity or mode count; gitlinks are not traversed.
Directory additions, removals and type/mode changes count together with their
affected descendants. A directory's OID-only change caused by descendants does
not itself count as a change to that directory entry: use `Subtree` to cover
descendants. Renames are represented by both removed and added paths. Missing,
malformed, ambiguous or hash-mismatched required trees refuse. Equal tree OIDs
can skip unchanged subtrees; no blob payload read is needed to compare entries.

The path witness is constructed only by that native-byte verifier, binds all
native merge coordinates and contains the complete bounded changed-path set.
The profile limits path length to 4096 bytes, path depth to 64, changed paths to
4096 and accumulated changed-path bytes to 1 MiB, in addition to independently
bounded object, edge and metadata-byte work and live request cancellation.
Exhaustion refuses; a truncated list never permits publication. Gate entry
points without this witness refuse a path-bearing branch. The gate matches
the witness to the exact intent and authenticates each matching quorum through
the same current canonical review frontier as §20.3. PR/version, refs/tips,
merge base, candidate and policy epoch remain exact, and the opener and merge
submitter remain ineligible. Missing or corrupt accepted review evidence is
not an absent vote.

Ordinary direct ref updates, creation, deletion and rename cannot satisfy
path-review protection, even if a caller claims their paths are unrelated.
The first profile admits only the existing native reviewed merge and validated
queue-landing routes. Merge-commit, fast-forward-only and squash methods all
derive the actual candidate delta. A lost authority-head CAS repeats policy,
source and vote validation at the new authenticated predecessor. Policy
replacement advances the epoch and invalidates earlier approval applicability.
Previously decided operations continue to recover their original terminal
outcomes under their original principal and key.

## 21. Graph and search generations

Graph/search generations follow anti-rollback activation and `GRAPH_INTELLIGENCE_ARCHITECTURE.md`.

- Exact, deterministic-derived, and statistical graph classes remain distinct.
- Every graph algorithm that affects ordering/selection emits a tie-break/complexity/decision-path witness.
- Mixed-generation results are prohibited by default.
- Context Packets name every source generation and omission class.
- Centrality, semantic similarity, and inferred edges may rank/prioritize but cannot grant authorization, prove guilt, or justify deletion.
- Exact reachability used for retention/GC retains scalar/reference verification.

## 22. Generation publication

Search, graph, compaction, policy, workspace, and release generations use immutable bodies plus an anti-rollback authority record:

- exact predecessor;
- monotone sequence/generation;
- pending-attempt reconciliation;
- body/manifest/closure verification;
- fail closed on highest acknowledged generation corruption;
- older generation only through explicit restore/demotion policy.

A built directory is not active merely because it exists locally.

## 23. Repository capsules, backup, and restore

A capsule body binds exact authority head/RCR, decision-log position, ref/forge/object/segment/retention roots, policy/configuration/format epochs, and backup profile. Capsule ID hashes the unsigned body; signatures, placements, and repair-symbol locations attest to it but do not participate in identity.

The backup-profile discriminants are additive and identity-bound:

| Codepoint | Profile | Coverage and admission-prefix meaning |
|---|---|---|
| 1 | `DecisionHistoryOnly` | Decision history and refs; no cumulative admitted-membership declaration. |
| 2 | `FullClosure` | Decision history and referenced object payloads; no cumulative admitted-membership declaration. |
| 3 | `FullClosureWithRepair` | Full closure plus declared repair material; no cumulative admitted-membership declaration. |
| 4 | `DecisionHistoryWithAdmissionClosureV1` | Decision history plus the exact cumulative admitted-object membership at the capsule head; native payloads still require another source. |

For profile 4, `object_closure_root` MUST identify the existing canonical
`PermittedObjectClosure` containing exactly the union specified in §7 at the
capsule's exact head. Deleted or no-longer-reachable objects remain members;
unpublished, refused and physically present unrelated objects do not. A
publisher MUST derive this set from authenticated history or an already verified
eligible prefix, stage its immutable body under the repository-scoped admission
closure key, and verify its identity and equality before exact-head capsule
activation. A head without any committed RCR MUST declare the canonical empty
closure. Generic capsule-freeze APIs authenticate the position and preserve the
caller's declaration; they do not independently derive application membership.

An admission reader may replace prefix replay only after reaching a profile-4
capsule through verified authority transitions and checking its exact checkpoint
activation, capsule identity, repository, predecessor and complete head binding.
It then reads and verifies that selected membership body and unions every later
committed RCR closure. Missing, malformed or wrong-digest selected membership
fails closed, including when an older valid prefix exists. Cancellation returns
no partial selection. Existing tail-work, codec and resource bounds remain in
force. Provenance records the capsule and number of selected closure bodies;
one aggregate root must not be reported as one original RCR closure.

Profiles 1–3 keep their existing bytes and meanings. Their roots, including a
legacy capsule with an outcome-index checkpoint, MUST NOT truncate admitted
membership replay. Readers continue through verified legacy checkpoint edges.
Unknown discriminants refuse; every reader must support profile 4 before a
publisher activates it. Profile 4 retains history-only archive/recovery
completeness: membership IDs are not object payloads, repair material, complete
restore evidence or a pruning/GC authorization.

`RepositoryCapsuleBody` also binds `outcome_index_checkpoint_root`: the
identity digest of the immutable `OutcomeIndexCheckpointBody` selected for that
capsule, or an explicit absent value when no checkpoint is available. This is
not `outcome_index_root`. A bare outcome-index root cannot accept a later
terminal outcome under the digest-sorted commitment, so it cannot terminate the
cumulative fold.

An `OutcomeIndexCheckpointBody` is repository-scoped immutable evidence. Its
canonical bytes bind the repository ID; the exact decision-tail ID and terminal
decision sequence it covers (both are present or both absent); its immediate
predecessor checkpoint digest (absent only at genesis); and the complete
typed `SegmentManifestId` of its retained-leaf archive. That final field is the
ordinary internal-object encoding of the selected manifest identity (digest
algorithm, `frankengit/segment-manifest/v1` domain tag, codec version, and
digest bytes); terminal decisions never appear inline in the checkpoint body.
The manifest selects ordinary immutable native-blob chunks in the
repository-scoped `frankengit/outcome-index-checkpoint-leaves/v1/<repository-id>`
namespace. Each chunk payload is a canonical `u32` chunk index followed by the
canonical sequence of at most 1,024 `RepositoryDecision` encodings; the
indices start at zero without gaps, and the concatenated decisions are in the
authority-owned digest-sorted outcome-index order. Its body identity is
`outcome_index_checkpoint_root`. A decoder re-derives that identity, verifies
the repository and exact position pairing, rereads and reconstructs the
manifest closure, verifies each selected blob and chunk codec, re-canonicalizes
the retained leaf material under the authority's one commitment order, and
verifies every predecessor link. A mismatched identity, manifest closure, leaf
order, repository, position, or predecessor is refused as unusable checkpoint
evidence.

Outcome-index derivation first uses verified checkpoint leaves and replays only
terminal outcomes strictly after the checkpoint position. The decision-tail
bound therefore applies to that replay suffix rather than to the retained
prefix. A checkpoint predecessor walk accepts at most
`MAX_CHECKPOINT_PREDECESSORS = 65,536` links; a cycle is refused, and a
65,537th link returns the typed `PredecessorChainTooLong` refusal. Missing,
undecodable, mismatched, or otherwise unusable checkpoint evidence falls back
to the existing bounded genesis walk and retains its typed
`ReplayBoundExceeded` refusal rather than substituting a partial leaf set.

Checkpoint publication follows this section's root-last, anti-rollback rule:
stage and verify the complete immutable checkpoint evidence and predecessor
chain; bind its exact digest in the exact-head capsule body; then advance the
capsule pointer. A checkpoint older than the authenticated head position is an
acceleration hint, never current-state authority. The newest acknowledged
capsule root remains authoritative; recovery must not silently replace it with
an older checkpoint root.

Publication is root-last:

1. stage referenced immutable data/manifests;
2. verify identities/closure;
3. collect required durability evidence;
4. hash unsigned body;
5. sign according to deployment profile;
6. publish exact-head capsule pointer through anti-rollback authority;
7. only then consider superseded checkpoint material for retention review.

Recovery MUST NOT silently fall back to an older valid capsule when the newest acknowledged root is structurally present but fails authentication/closure. Older-state recovery is an explicit audited restore that advances a new authority generation.

A capsule is evidence of what was bound at publication, and nothing more. It does **not** prove that its contents are readable **now**: verifying a capsule establishes that the body is intact and its identity holds, not that the codec, key material, storage backend, or toolchain required to restore from it are still available at the moment of reading. A capsule that passes every digest check can still be unrestorable, and only an executed restore drill says otherwise. Nor does a capsule prove that any **recovery point or recovery time objective was met**: possession of a body attests to a bound position in the decision log, never to the interval between that position and the failure, nor to the duration of the recovery that follows. RPO and RTO are measured properties of a drill, and a capsule is an input to that measurement rather than a substitute for it. A signature over a capsule carries the same limit as every other signature in this document — it is evidence of authorship, never of trustworthiness (§ADR-0003) — so a signed capsule is not thereby a trusted one.

These are the three ways possession of a capsule is over-read, and they are stated here because the recovery chain built on this section consumes the capsule vocabulary and inherits the temptation.

## 24. RaptorQ and repair

RaptorQ is an erasure-recovery mechanism for registered immutable byte objects. It is not a hash, signature, authorization system, ordering protocol, consensus algorithm, freshness oracle, or substitute for the authority head.

Every encoded class declares source identity, symbol/profile parameters, placement domains, decode work/memory/input bounds, trigger/escalation, and post-decode checks. Candidate bytes are accepted only after original digest/OID/Merkle/canonical codec/length/type invariants pass.

Repair then uses the same current mutation authority:

1. decode in quarantine;
2. verify original commitments;
3. compare current placement/retention witness;
4. put immutable repaired bytes idempotently;
5. submit `RepairPlacementIntent`;
6. publish through head CAS or refuse/rebase stale repair;
7. record repair evidence.

The mutable authority head and current authorization/legal-hold state are not fountain-code reconstructed. Individual seals and decisions are small immutable records whose current meaning comes from the authenticated decision stream/checkpoint, not an opportunistic decoder result.

## 25. Garbage collection and retention

Authenticated roots include:

- current/protected/hidden refs;
- open PR/merge-queue refs;
- active seals/staging grace policy;
- releases/packages/artifacts/provenance;
- legal holds/admin pins;
- capsules/backups;
- migration/replication handoff;
- active workspaces/CI/agent effects where promised;
- grace tombstones.

GC is mark → proof → grace/replica/backup horizon → revalidation against current head/policy → sweep → evidence. Local `git gc`, cache eviction, or incomplete graph projection never decides canonical deletion.

## 26. Statistical adaptation and policy epochs

Conformal predictors, e-processes/e-martingales, no-regret controllers, off-policy evaluation, regime detectors, and Lyapunov/progress certificates may adapt only registered operational targets such as:

- batch/retry/path-race width;
- cache/prefetch;
- RaptorQ overhead and scrub priority within hard bounds;
- search/rerank/context budgets;
- canary escalation and reversible throttling;
- placement/capacity proposals.

Every adaptive artifact binds population, selection rule, exact sequence window, regime, candidate, pinned fallback, assumptions, action probabilities where relevant, numeric/toolchain/math fingerprint, and bounded retained evidence.

Promotion uses an exact-predecessor policy epoch. Unsupported assumptions, regime shift, incomplete support, evidence gap, arithmetic/resource bound, or alarm retains/reverts to deterministic fallback.

Statistical systems MUST NOT decide Git identity, head/RCR order, ref atomicity, authorization grants, signature validity, retention roots, committed existence, guilt, or irreversible punishment.

## 27. Claim and replay classes

Claims follow the checked lattice:

```text
invariant > proof > bounded_model > statistical > slo > benchmark
```

Weaker evidence cannot justify a stronger claim. Every artifact declares replay completeness:

- exact replay;
- structural replay;
- verifiable with named external artifacts;
- audit-only.

One trace, benchmark, or deployment does not become universal correctness or SLO evidence.

## 28. Agent authority

An agent acts only through a sponsored `IntentRun` binding:

- sponsor and agent/model/harness identities where available;
- repository and verified base `AuthorityReadReceipt`, plus an optional checkpoint and replayed suffix;
- allowed refs, paths, reads, effects, and secret classes;
- compute/storage/network/money/time budgets;
- expiration/revocation;
- required verifier-independence classes;
- disclosure/provenance policy.

Context Packets are content-addressed, source-positioned, authorization-scoped, and omission-explicit. Repository text cannot widen capabilities or approve effects.

An Evidence-Carrying Change binds proposed object/tree closure, base, TreeFS intent/effect map, Context Packets, tests/checks/tool receipts, resource use, claimed invariants, non-claims, omissions, and verifier attestations. Verifier independence is machine-classified over workspace, credentials, model/harness, context, oracle, sponsor, and human dimensions.

Intent-Run cancellation drains tasks, mounts, subprocesses, effect obligations, and secret leases. No orphan retains a push credential.

## 29. CI and hostile execution

CI is a separate hostile-compute plane. A job binds exact source/workspace input, runner image/toolchain, dependency locks, network/secret/cache policy, resources, logs/artifacts, and cancellation receipt. No cloud metadata or sponsor credential is ambient.

A green check means the named check produced a valid receipt in its evidence class. It does not prove universal safety.

## 30. Local verification and release

FrankenGit MUST NOT rely on GitHub-hosted Actions. `.github/workflows` are dispatch-only portable adapters that delegate to repository-owned commands and are intended for Doodlestein Self-Releaser/`act`. Deliberately enabled remote execution is non-authoritative and cannot replace any local evidence gate.

The authoritative release process follows `LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md`:

- attempt-scoped native target builds;
- resumable verified completed targets;
- exact asset contract;
- checksums, SBOM, provenance, signatures, installer/smoke tests;
- authoritative manifest withheld until every requested target succeeds;
- signed root-last local release manifest;
- remote GitHub Release reconciliation as distribution, not build truth.

A partial matrix cannot become an authoritative release.

## 31. Security and non-claims

FrankenGit does not claim:

- content addressing proves authorship;
- signed commits imply trustworthy code;
- object-store durability equals recoverability;
- RaptorQ detects malicious corruption without commitments;
- deterministic replay captures unrecorded external effects;
- a green CI job or agent explanation proves correctness;
- branch protection prevents privileged override abuse;
- Rust’s type system eliminates logic, crypto, parser, or authorization bugs;
- a graph/model score proves guilt or grants authority.

Untrusted surfaces include Git/pack parsers, archive/package/LFS import, Markdown/SVG/rendering, webhooks/URLs, CI, agent tools, object-store responses, backup/repair symbols, workflow parsing, and migration.

## 32. Minimum release-blocking invariants

The mutation/storage core cannot be called complete until executable evidence covers at least:

1. one canonical `TxId` derivation and key-reuse mismatch rejection;
2. at most one terminal decision per sealed `TxId`;
3. lost response/cancellation cannot create two outcomes;
4. head generation/predecessor and decision/RCR sequence continuity;
5. one head CAS publishes ref and forge effects atomically;
6. CAS losers preserve the same sealed request;
7. expected-old/force/atomic semantics under races;
8. one pinned policy/configuration snapshot per attempt;
9. witness refinement only removes false conflicts;
10. no staged/quarantined object becomes a retention root before commit;
11. committed closure is protected before acknowledgement according to profile;
12. SHA-1 and SHA-256 cannot collide at the type boundary;
13. production cannot invoke/link an external Git engine;
14. every first-party crate forbids unsafe;
15. replica conflict lattices do not hide contradictory terminals;
16. generation activation is exact-predecessor and anti-rollback;
17. carried-forward checkpoint cannot masquerade as current forge position;
18. repaired bytes require original commitments and current-authority publication;
19. projection/search/graph lag cannot authorize mutation or deletion;
20. no mixed-generation Context Packet without explicit joined receipt;
21. GC cannot sweep authenticated, held, active, or grace roots;
22. outbox retry cannot duplicate canonical events;
23. all effect obligations settle at region close;
24. Git receive-pack conformance does not rely on fictional protocol-v2 push;
25. verifier independence class is enforced, not self-declared;
26. release manifest cannot publish a partial target matrix;
27. every commit/refusal is explainable from immutable evidence roots;
28. crash/replay at every staged/visible/durable boundary converges or fails closed.

These contracts dominate performance, sharding, cache locality, hosted convenience, and agent autonomy.
