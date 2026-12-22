# Durable agent effect responsibility

The native agent host can retain the existing effect broker's accepted requests,
obligation bindings, lifecycle transitions, output commitments and reconciliation
observations across process death. This implements the journal prerequisite of
`frankengit-audit-agent-execution-p7sa`. It does not complete that bead's action
executor, task persistence, runner, ECC assembly or publication requirements.

## Native entry points

`OneNode::create_restorable_agent_broker_in` additionally stores the complete
original run in an immutable `<run-id>.fg-agent-run` checkpoint before exposing
the checked journal-backed broker. It accepts the original backend
`HeadReadReceipt`, reauthenticates it through this node's existing authority
store, and requires it to reproduce the run's exact authenticated receipt.
The checkpoint retains the original token, head key, head bytes, generation,
observation time, verifier profile, operation scope, every budget grade and
expiry. It creates no repository authority, task claim or new capability.

After process restart, `OneNode::recover_agent_journal_in` needs only the run
ID, an independently retained complete run commitment, and the independently
retained acknowledged journal tail. It loads the bounded checkpoint,
reauthenticates the original receipt against the real persisted issuance ledger,
reconstructs the exact original run, and reads the anchored journal. The caller
does not need to reconstruct an `IntentRun` from memory or fixture inputs.
The returned `RecoveredAgentJournal` provides the original run, inspected
history and `reconciliation_report`; it never returns an issuing broker.

The embedded authority provider retains issuance records across reopen and
authenticates superseded receipts by their exact opaque token, key, generation
and bytes. Recovery therefore remains possible after the current repository
head advances, without relabeling an old observation as current. An expired run
can still expose cleanup debt; restoration never refreshes expiry, increases
scope or resets spent-resource history. A wrong store, slot, token, body or
complete-run pin refuses before a recovered run is returned.

The existing lower-level entry points remain available when the caller already
has the original independently authenticated run:

`fgit_node::agent_journal::create_checked_broker_in` takes a runtime-owned
`asupersync::Cx`, an existing absolute operator-owned directory, the complete
authenticated `IntentRun`, a region and an agent instance. It creates a new
single-writer journal and returns the existing
`CurrentAuthorityRevocationCheckedEffectBroker`. All existing capability,
revocation and irreversible-start checks still apply. The host exposes no raw
high-value grant constructor.

The file name contains the numeric run identity. Creation uses `create_new`:
neither a retry nor another body using the same run ID can open a fresh issuing
broker in that directory. Existing files are never truncated, overwritten or
automatically repaired. `File::try_lock` retains process-bound exclusive custody
until the broker and every still-owned effect have released their journal
references. A second reader or writer refuses while that custody is live.

The host performs bounded synchronous I/O on its caller's owned blocking lane.
It spawns no detached work and creates no runtime. It checks the supplied context
before work and after synchronization; an OS sync already in progress is drained
before returning. This local filesystem profile therefore has finite byte/work
limits and cooperative cancellation, not a hard deadline for an unresponsive OS
filesystem operation. The directory and its ancestors belong to the operator;
hostile namespace replacement and filesystems without reliable local locking and
sync are outside this profile.

The run checkpoint is a separate immutable local recovery input, using profile
`frankengit-agent-run-checkpoint` version 1. Its total bound is 64 KiB, including
at most 32 KiB of original head bytes and a 256-byte head key; lengths are checked
before copying. Unknown versions, truncation and trailing bytes refuse. Both
checkpoint and journal creation use `create_new`, file synchronization and
directory synchronization. A crash or cancellation between their creation
steps may leave one or both files; no broker has escaped, and another creation
refuses instead of overwriting the uncertain setup. A checkpoint file is never
itself an independent run commitment or journal-tail anchor. Hostile replacement
of local files cannot supply those externally retained pins.

## Responsibility before successful return

The optional `EffectJournalSink` is attached beneath all checked broker facades.
An acceptance, binding or lifecycle transition must be appended and synchronized
before its API call can report success. A file's initial header and its directory
entry are synchronized before the host exposes its writer. Each later frame is
written and synchronized on the same locked descriptor.

An append can fail after writing bytes. Every append failure therefore stops new
issuance and prevents a stale acknowledged prefix from being returned as the
complete journal. In-memory records still retain the observed transition. A
grant whose acceptance was not acknowledged never escapes to the caller, and
its budget reservation is explicitly released.

A post-commit failure returns the existing deferred obligation. Reconciliation
checks journal health before calling a downstream, so recovering that value
cannot bypass a failed persistence boundary. A failure after terminal settlement
retains the observed terminal record and reports the persistence error. An
escalation is still live responsibility: `AfterEscalation` preserves the actual
named-owner obligation, including both authorization layers in checked facades.
Cleanup remains available after a journal failure, with further persistence
failures reported explicitly.

Acknowledgement, escalation and permanent-failure observations have zero new
resource cost. They preserve the actual cost already charged at commit rather
than overwriting it with zero. Independent journal replay reconstructs that same
consumed budget. Resource-region quiescence from `close()` is separate from
journal durability; the caller must also retain a successful `durable_position()`
result when it needs a complete acknowledged history.

## Format and finite bounds

The local derived format is `frankengit-agent-effect-journal-v1`; it is not a new
canonical repository body or authority root. Its immutable header commits the
numeric run, complete `IntentRunCommitment`, exact authenticated-read identity and
format version. It cannot be decoded as another run with the same numeric ID.

Every frame includes its length, dense sequence, predecessor digest, typed event
payload and SHA-256 frame digest. Recovery checks every byte, every tag and the
chain, then requires decode/re-encode equality and replays the ordinary broker
state machine. It reconstructs reconciliation observations through the existing
resource state machine. The historical record did not retain its retry ceiling;
the decoder checks the ceiling relation needed for each recorded transition and
does not manufacture a runnable retry plan.

The profile admits at most 16 MiB per journal, 256 KiB per frame, 32,768 events,
4,096 accepted effects, 1,024 output commitments per lifecycle event and 2,048
reconciliation transitions per event. Declared lengths and counts are checked
before allocation or copying. Unknown versions, impossible transitions,
over-limit payloads, changed sequences, corrupt frames and incomplete suffixes
refuse. Recovery never silently discards a damaged tail or replaces the file.
There is no v0 migration or permissive unknown-field interpretation.

## Recovery and the independent tail anchor

`fgit_node::agent_journal::recover_in` reopens the existing file after obtaining
exclusive custody. Its caller supplies the original independently authenticated
run; the journal cannot create an `AuthorityReadReceipt`, reauthenticate a head,
mint capability or widen scope. The run's original logical observation, expiry,
budget and operation set remain part of its commitment.

The returned `RecoveredEffectJournal` provides event and record inspection. It
never returns an issuing broker, live grant or downstream adapter. It never
dispatches, repeats a request, resets a budget or infers that an ambiguous effect
did not commit. Expired runs can still be inspected and reconciled for cleanup.

A digest chain detects damaged and reordered frames, but cannot by itself detect
replacement by an older valid complete prefix. The caller must independently
retain the exact acknowledged `EffectJournalPosition` (event count, byte length
and final digest), such as in the surrounding run controller's durable receipt.
`recover_in(..., Some(expected_tail))` requires exact equality, including refusal
of both a shorter prefix and an unacknowledged longer suffix. With no anchor,
inspection is permitted but `reconciliation_report` refuses. Only an anchored
history can produce the existing `RunReconciliationReport` consumed by handoff
and cancellation. Obtaining a position from the same untrusted file is not an
independent anchor.

An interrupted append can leave a valid longer suffix or an incomplete frame.
The general recovery API preserves this uncertainty instead of choosing a
last-good prefix on the operator's behalf. The narrow canonical-submission
cleanup operation below can finish only its one independently proven ACK.
This profile does not implement an authority-rooted run catalog, automatic
tail-anchor publication, resumed issuance or general settlement of recovered
external effects. Capability-chain and dispatch authorization objects still
require their own durable codecs; a retained capability identity is not a
reconstructed authorization proof.

## Cleanup of recovered canonical ref submissions

`OneNode::settle_recovered_agent_ref_transaction_in` closes the gap between
observing a canonical outcome after restart and durably clearing that original
submission's journal debt. Supply the original run ID, independently retained
complete-run commitment and journal tail, the effect ID, and a fresh finite
cleanup request context. Its logical observation time dates reconciliation;
it does not refresh the original run's expiry or authority.

The node reauthenticates the original immutable run checkpoint and obtains
exclusive custody of the existing journal. It verifies the exact anchored
prefix while retaining custody through the ordinary authority lookup. The
original effect supplies the full seal, transaction ID and native custody
binding; callers cannot substitute another transaction. No issuing broker,
capability proof, new resource reservation or admission request is created.
Cleanup remains possible after expiry or revocation.

The original-TxId lookup uses the native retained outcome checkpoint when the
authenticated head selects one. Its complete terminal set is verified against
the exact current head and outcome root before the original run and full seal
can produce an acknowledgement. This permits cleanup without replaying older
decision batches covered by that checkpoint; the original run's historical
head body, issuance evidence and seal must still be retained. Head changes
trigger bounded recollection within the same cleanup context. Missing or
invalid optional checkpoint evidence falls back to authoritative history;
incomplete history may recover a proven terminal but cannot establish absence.
Cancellation leaves the original journal debt pending.

The result is `NativeRecoveredRefTransactionSettlement`:

- `Undecided` returns only the original effect and transaction identities. It
  leaves the journal unchanged and exposes no incomplete prefix as a complete
  recovered inventory. It gives no permission to resubmit the transaction.
- `Acknowledged` returns the authenticated ordinary observation and a
  `RecoveredAgentJournal` containing the synchronized successor. Inspect the
  ordinary terminal to distinguish a committed ref update from a canonical
  refusal. Both outcomes clear submission responsibility. Retain the new
  `recovered.journal().position()` independently for subsequent recovery.

Only `Committed`, `DeferredExternally` or `Escalated` ref-submission obligations
can gain the existing acknowledgement lifecycle event. An already acknowledged
prefix must contain the exact same terminal commitment. The preparation checks
the complete predecessor and successor inventories through the ordinary
reconciliation engine. Original charged resources and every other effect remain
unchanged; settling one submission does not establish whole-run quiescence.

The host permits bytes after the supplied tail only when they are an exact
prefix of that one deterministic ACK frame. An empty suffix is appended; a
partial matching suffix is completed; a complete matching ACK is synchronized
without appending a duplicate. Any different, extra or duplicate suffix refuses
without truncation or overwrite. The original bytes are checked again after
the authority await. This is not permission to salvage arbitrary journal tails.
General `recover_agent_journal_in` continues to reject a longer suffix.

Every successful cleanup, including a no-op, synchronizes the file and checks
cancellation afterward. A write, sync or cancellation failure retains cleanup
debt. `NativeRecoveredRefTransactionRefusal::Persistence` retains the terminal,
exact proposed frame and both positions; retry with the original independent
pins and a fresh context. A lost successful response can use the old tail again
without duplicating the ACK. Once the new tail is retained, the same operation
returns `already_acknowledged: true`; this flag describes the supplied prefix,
not whether a previous uncertain write happened to finish its bytes.

The core `prepare_recovered_ref_transaction_acknowledgement` and
`RefTransactionAcknowledgementSink` provide this same cleanup contract to other
durable hosts. A candidate exposes no successor inventory until its sink confirms
the exact synchronized position. The native host uses append-only access to an
existing regular file and retains the ordinary local locking, operator-owned
directory and drained-sync requirements described above.

### CLI publication settlement

`fg agent settle` is the explicit trusted-local host for this cleanup operation.
`fg agent recover` retains its read-only inspection contract. Supply the same
independent original-run and journal pins, the original principal, and a cleanup
observation in the original host's logical-time domain. Omission of `--action`
or explicit `--action acknowledge` selects canonical acknowledgement:

```bash
frankengit agent settle ./node TENANT_ID REPOSITORY_ID /absolute/journal-directory \
  --trusted-local --principal ORIGINAL_PRINCIPAL_ID \
  --run-id ORIGINAL_RUN_ID --effect-id ORIGINAL_EFFECT_ID \
  --expected-run ORIGINAL_RUN_COMMITMENT \
  --expected-tail-entries ORIGINAL_ENTRIES \
  --expected-tail-bytes ORIGINAL_BYTES \
  --expected-tail-digest ORIGINAL_TAIL_DIGEST \
  --observed-at CLEANUP_LOGICAL_TIME \
  --object-format sha256
```

All IDs/digests use their documented lowercase hexadecimal widths. Counts and
logical time use canonical unsigned decimal. The default object format is
SHA-1; select SHA-256 explicitly for that repository. `--observed-at` is not an
implicit Unix timestamp and grants no new lifetime or authority. A finite
30-second request owns cancellation and shutdown; a leading global
`--timeout-secs` can shorten it. The existing 16 MiB/32,768-event journal bounds
remain. `--max-output-bytes` defaults to 65,536 and accepts 8,192..1,048,576;
smaller ceilings refuse before opening the journal. Output is one complete JSON
document with its final newline included in the selected bound.

The CLI calls
`OneNode::settle_recovered_agent_ref_transaction_for_principal_in`. That additive
node entry point compares the supplied principal to the original seal while
holding the journal lock, before terminal lookup or ACK synchronization. A
different principal cannot acknowledge even a matching partial or complete ACK
suffix. It must not first use the strict read-only recovery API: that reader
correctly rejects the very suffix which cleanup may safely complete. The
existing trusted-host node method keeps its original signature and contract.

The version-1 `agent_settlement` receipt uses profile
`native-agent-publication-settlement-v1`. Its `publication.canonical_status`
separates the original Git decision from journal acknowledgement. The `journal`
object carries `input_tail`, `current_tail`, `acknowledgement_confirmed`,
`input_already_acknowledged`, and `inventory_complete`. Retain a confirmed
`current_tail` independently for the next inspection. If the transaction is
undecided, `current_tail` and `input_already_acknowledged` are null and
`inventory_complete` is false: the private prefix cannot prove a complete
inventory when an unknown suffix remains.

| Exit | Meaning |
| --- | --- |
| 0 | Original transaction committed and its ACK is confirmed durable. |
| 3 | Original transaction was canonically refused and its ACK is confirmed durable. |
| 4 | Original transaction is undecided; the journal was not changed. |
| 2 | Invalid input, refusal, persistence uncertainty, or incomplete cleanup/output. |

Both committed and refused terminals clear this submission's responsibility.
The receipt reports its original charged resources and whether the recovered
journal still contains unsettled effects. It always keeps
`run_quiescence_established=false`: an acknowledged publication does not prove
that unrelated processes, external effects or the whole run have stopped.

A lost stdout receipt, failed flush or cleanup failure does not undo an ACK.
The error retains known transaction/durability facts where available. Retry the
same cleanup with the original independent pins and a fresh finite context;
never resubmit the transaction to recover an ACK. Repeating with the old tail
may return `input_already_acknowledged=false` even when a previous attempt wrote
all bytes; repeating with the confirmed successor tail returns true. Other
suffixes still refuse unchanged. No issuing broker, replacement bundle, new
capability, task claim or source-write grant is accepted by this command.

### Abort a recovered pre-start reservation

The explicit `--action abort-reserved` action durably releases one recovered
native publication reservation that never reached the write-ahead start
boundary. It addresses process death after reservation but before submission.
Acknowledgement remains the default action; an undecided transaction never
automatically selects abort.

```bash
frankengit agent settle ./node TENANT_ID REPOSITORY_ID /absolute/journal-directory \
  --trusted-local --principal ORIGINAL_PRINCIPAL_ID \
  --run-id ORIGINAL_RUN_ID --effect-id ORIGINAL_EFFECT_ID \
  --expected-run ORIGINAL_RUN_COMMITMENT \
  --expected-tail-entries ORIGINAL_ENTRIES \
  --expected-tail-bytes ORIGINAL_BYTES \
  --expected-tail-digest ORIGINAL_TAIL_DIGEST \
  --observed-at CLEANUP_LOGICAL_TIME \
  --action abort-reserved --object-format sha256
```

The node's `abort_recovered_agent_ref_transaction_for_principal_in` restores
the authenticated original run and takes exclusive custody of its journal.
Before any write, it checks the original principal, repository, tenant and
native custody commitment. The core `prepare_recovered_ref_transaction_abort`
requires the exact journal-bound `PublishRefTransaction` request and a
`RefTransactionSubmission` obligation in `Reserved` state, with no consumed
resources or external/terminal evidence. An already aborted prefix is a
durability-confirmed no-op. A started, deferred, escalated, acknowledged,
failed or leaked obligation refuses. The complete before/after inventories
must pass the existing reconciliation engine; other effects and original
budget accounting remain unchanged.

The only admitted mutation is the existing deterministic lifecycle Abort
frame. The native host shares the acknowledgement path's bounded append/sync
implementation, while the core exposes a separate sealed preparation and
`RefTransactionAbortSink`. The successor inventory stays private until that
sink confirms its exact durable position. A stale Reserved anchor cannot hide
a later complete Commit or Defer: a suffix must be an exact prefix of this
particular Abort frame. An unknown, different or duplicate suffix refuses
unchanged. This does not relax the general journal reader or permit truncation.
Retries use the same action and independent original pins. A changed cleanup
observation time does not change the persisted Abort bytes.

The receipt uses profile `native-agent-reservation-abort-v1`, action
`abort-reserved` and scope `one_publication_reservation`. Exit 0 confirms only
that reservation's durable Abort; exit 2 retains uncertainty or refusal.
`journal.current_tail` is the new independently retainable anchor,
`abort_confirmed` is true and `input_already_aborted` describes the supplied
prefix. As with ACK, a complete earlier uncertain append after that old prefix
can return false without being appended again.

Reservation cleanup **does not observe, cancel or establish the absence of a
canonical transaction**. An independent attempt may already have published the
same ordinary TxId. Accordingly `publication.canonical_status` is
`not_observed`, `canonical_terminal` is null and
`canonical_cancellation_established` is false. Use read-only recovery separately
to inspect canonical status. No fresh broker, capability, task claim, resource
budget or permission to resubmit is produced. Cleanup works after expiry or
revocation and retains `run_quiescence_established=false`. An output or shutdown
failure preserves the synchronized-tail fact; retry the same cleanup rather
than treating a missing receipt as rollback.

## Concrete validation surfaces

`crates/fgit-node/src/agent_journal/effect_journal_tests.rs` exercises the owning
native file module directly as node unit cases: real writes, syncs, lock contention,
reopen and a child process
that exits without destructors while holding an unresolved outbox obligation.
The acknowledged tail crosses that process boundary separately; the receiving
process reconstructs the original-run debt without a downstream call.

Other cases cover checked-facade adoption, same-ID run substitution, duplicate
writer creation, corruption, truncation, complete-prefix rollback, unanchored
inspection, output bounds, cancellation, and injected ambiguous appends at
acceptance, commit, acknowledgement and escalation. The injected sink cases are
fault-model tests, not claims about real disk hardware failures. The authority
source in these focused tests is the repository's reference authority engine,
not a persisted-node or full agent-run execution test. Test source alone is not
a revision-bound execution result.

`crates/fgit-node/src/agent_journal/run_checkpoint_tests.rs` exercises the native
checkpoint and journal modules in their owning crate with the reference authority
provider. It covers
complete original-run restoration, changed current heads, expired-run cleanup,
wrong-store and forged receipt refusals, scope/budget/expiry substitution,
independent pins, every truncated prefix, version and size bounds, cancellation,
create-new refusal and nonempty journal recovery without the original run object.

`crates/fgit-node/tests/agent_journal_checkpoint.rs` exercises the actual embedded
provider: create a checked broker and nonempty journal, advance authority through
ordinary native merge admission, close the node, reopen storage, and recover the
original run and history in a fresh child process in both Git hash formats. The
independent run and tail pins cross that process boundary separately. It also checks exact retries,
wrong pins, cancellation and unchanged repository authority during recovery.
Execution of that integration test is a separate gate; its presence and successful
type checking alone do not establish an executed persisted-node result.

`crates/fgit-agent/src/ref_publication/tests/recovery.rs` compares recovered ACK
bytes with the live broker path for both canonical outcomes, expiry and
revocation, unchanged budgets and unrelated debt, exact bindings, legal lifecycle
states, idempotence and persistence refusals. The reference authority supplies
real seals and canonical decisions; the core sink models persistence faults.

`crates/fgit-node/src/agent_journal/settlement_tests.rs` exercises the production
file owner with real files, locks and synchronization. It covers exact partial
and complete suffix retry, extra/different suffix refusal, cancellation before
and after append, already-acknowledged cleanup and same-length interference.
Its authority source is the reference engine. This component suite can be
compiled against the same locked first-party libraries independently of the
node runtime; such a run does not establish the native-node gate.

`crates/fgit-node/src/agent_publication/cleanup_tests.rs` separately covers the
native consumer. A child process prepares and admits through the production
native paths, then exits before ACK while holding the real journal lock. The
parent reopens the embedded authority and uses independently passed controller
pins for cleanup in both Git formats. Cases cover commit/refusal, expired-run
cleanup, partial ACK interruption, exact retry, cancellation, unchanged authority
and budget, and undecided outcomes that expose no complete inventory. Execution
of these native tests remains a separate revision-bound gate.

`crates/fgit-cli/tests/agent_settle_cli.rs` invokes fresh `fg` processes over real
persisted node/journal state. Its synthetic test approval/ECC inputs are not
claims of a real verifier or model run; the broker reservation, original
admission, original-outcome lookup and ACK persistence use production owners.
The cases pair committed/refused cleanup in both Git formats with undecided,
wrong-pin/principal, interrupted ACK, exact retry, retained-tail inspection and
failed-output behavior. The existing `agent_recover_cli` integration target
continues to check the unchanged read-only contract.
