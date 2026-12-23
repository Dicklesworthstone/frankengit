# Durable exact-capsule build-output custody

On Unix, `fgit_runner::output_store::FileOutputStore` retains the existing
`OutputStore` across process restarts. Its successful lookups preserve the
original producing run, exact `BuildInputCapsule`, ordered artifact commitments
and check evidence. A failed spot check quarantines the entire trust-scoped step
class durably; reopening the store does not clear that quarantine.

This is private local custody for derived output metadata. Artifact bytes remain
with their existing payload owner. A cache hit is a `ReuseReceipt`, not a new
`CheckReceipt`, a successful new execution, or a canonical check publication.
The trusted shell-workflow executor does not supply this capsule contract and
does not gain cache reuse from this API. A registered containment substrate and
production workflow reuse integration remain separate work.

## Ownership and lifecycle

The embedding application selects an absolute file path beneath a stable private
directory, a scope and finite limits. `OutputStoreScope` binds a tenant ID,
repository ID and independently selected store-instance commitment. The expected
scope comes from the caller's configuration, not from the file being opened.
The scope identifies custody; it is not an authentication credential.

`create` uses an exclusive create and synchronizes both the header and parent
directory before returning. It never overwrites an existing store. `open`
requires the existing file, checks the supplied scope, reconstructs its state
from complete valid operations and synchronizes the recovered file. Neither
operation repairs or silently replaces damaged custody. The handle retains an
exclusive advisory lock for its lifetime.

| Operation | Result and responsibility |
| --- | --- |
| `record_execution` | Retains an eligible successful receipt and its exact original inputs. An exact retry preserves the producer and does not append another record. |
| `decide` | Applies the current declaration, reuse policy, trust domain, exact capsule and retained quarantine before returning a hit or execution requirement. |
| `retained_execution` | Inspects the original capsule, run and check receipt without granting reuse permission. |
| `complete_spot_check` | Validates a scheduled independent reexecution against this store's original output and durably records any resulting quarantine. |
| `reverify_class` | Applies complete fresh reverification to the current quarantined class and durably retains either restoration or newer adverse evidence. |
| `pin` | Returns the synchronized byte length and chained digest for independent retention. |

The caller still owns execution, advancing logical orders, checking payload
availability and integrity, and satisfying any publication policy. A metadata
hit cannot establish that artifact bytes are available, permitted for disclosure,
or covered by an appropriate retention contract.

## Reopening validates operations

The `FGOS0001` file begins with its exact scope and contains bounded
length-prefixed, hash-chained records. Records encode semantic operations rather
than a serialized map declared authoritative on load. Reopening reconstructs
the original capsule from its complete inputs, validates receipt bindings and
canonical evidence, and reapplies the existing `OutputStore` transitions.
Derived identifiers are recomputed. Malformed encodings, trailing bytes,
unrecognized values, invalid transitions and changed evidence refuse the open.

The same rules therefore govern live and recovered reuse:

- The complete capsule, step and trust domain must match. A fork trust domain
  cannot populate the trusted domain's entry.
- The workflow must explicitly declare determinism, and current policy must
  permit that step. A stored policy does not replace lookup-time policy.
- Release-verification policy always requires execution.
- A different producing run cannot replace an occupied exact output key.
- Sampled reexecution must be independent and have a logical order newer than
  the producing execution. A failed execution and mismatching output both
  retain negative evidence and quarantine the class.
- Class restoration requires fresh, independent matching evidence for every
  current entry, including entries recorded after quarantine. Stale or partial
  coverage cannot clear it. A new adverse result advances the freshness fence.

An external `ReuseReceipt` must match this store's retained producer and outputs
before it can complete a spot check. A receipt from another store cannot select
a different original producer for this store's quarantine evidence.

## Durable completion, cancellation and rollback

Mutation is prepared before any append. Structural refusal and cancellation
before admitting an adverse observation leave the journal and visible cache
state unchanged. Once append begins, the store completes the bounded record and
synchronizes it before reporting success or exposing the updated state.
Cancellation does not abandon an owned append halfway through settlement.

A valid failed or mismatching observation that cannot be retained also disables
the handle, including capacity exhaustion and cancellation after validation.
Further lookups cannot expose the old positive entry, and older reverification
cannot clear an outdated quarantine fence. This failure is not a durable
quarantine receipt: the caller must reconcile the failed observation or discard
the derived cache before reopening for reuse. Reopen can reconstruct only the
operations actually retained in custody.

A failed write or synchronization poisons the handle. It cannot subsequently
serve reuse decisions or original receipts as though the uncertain mutation had
completed. Reopen is the recovery boundary: a complete response-lost record is
validated and synchronized; a truncated record refuses without truncation or
fallback to an older prefix. In particular, an uncertain quarantine write is
not converted into a reusable output by the same handle.

Keep `OutputStorePin` independently of the journal when previously observed
history must not disappear. Pass that pin as `open`'s minimum. The new log must
contain that exact length-and-digest prefix and may extend it. A shorter log, a
different history of the same length, a pin inside a record, or a pin from
another scoped store refuses. Retain the newest pin after observing a durable
quarantine if rollback of that quarantine must be detectable.

Opening without a minimum accepts any complete valid history, including an
older one. A pin recovered from the same file does not establish freshness.
The chain provides integrity under private custody and independent pinning; it
is not a signed remote execution attestation or protection against a hostile
account that controls both custody and its independently retained pin.

## Resource and platform boundaries

`OutputStoreLimits` bounds total journal bytes, historical record count,
individual record bytes and cached entry count for a single `FGOS0001` segment.
The default envelope is 128 MiB, 4,096 records, 4 MiB per record and 1,024
entries. Within one `FileOutputStore` file, capacity includes history and there
is no in-place compaction, eviction, or quarantine reset; reaching capacity is
a typed `JournalFull` refusal so older evidence is never silently dropped.

## Trusted-workflow custody: per-run handle, segment rotation, non-fatal omission, and quarantine recovery

When `fgit-node` trusted local shell workflows capture artifacts (`--artifact`)
or logs (`--artifact-logs`), they record canonical `BuildInputCapsule` and
`CheckReceipt` evidence for successful jobs in a scope-isolated directory
(`<artifact-root>/output-store-<store-id-hex>/`) while keeping
`cache_reuse_authorized = false`. Four operational rules govern this wiring:

1. **One open handle per run.** Each workflow run opens `custody.fgos` lazily on
   its first successful recorded job and keeps that single handle open for the
   duration of the run, so per-job append cost is O(1) and does not replay the
   journal once per job. Failed, cancelled, timed-out, or output-limited jobs
   are never passed to `FileOutputStore::record_execution` (their saved
   artifacts and logs still persist under `LocalArtifactStore` with their real
   non-green job outcome intact).
2. **Automatic chained segment rotation.** When the active `custody.fgos`
   segment reaches its entry, record, or byte ceiling (`OutputStoreRefusal::JournalFull`,
   configurable per run via `fg workflow run --output-store-max-entries <1..16384>`),
   the active non-empty segment and its final pin are archived as
   `custody.seg-NNNNNN.fgos` and `custody.seg-NNNNNN.pin`, a hash-chained link
   binding `(segment_number, archived_byte_len, archived_tail)` to the store
   scope and predecessor chain tip is atomically persisted in `custody.chain`
   (`FGOC0001`), and a fresh `custody.fgos` + `custody.pin` segment is opened
   before recording the new job. Rotation never runs on `CorruptJournal`,
   `CheckpointMismatch`, or `ScopeMismatch`. `fg artifact inspect` searches the
   active segment and then verifies and searches archived segments through
   `custody.chain` so historical receipts remain inspectable across rotations.
3. **Non-fatal omission while reuse is off.** While `cache_reuse_authorized` is
   `false`, a damaged, rolled-back, or otherwise unavailable output store never
   turns a successful workflow job into a failed or refused one (cooperative
   cancellation still propagates). Instead, the workflow run report and the
   per-job receipt JSON set `"output_store_record_missing": true` and
   `"output_store_omitted_reason"` naming the typed refusal and recovery path.
4. **Quarantining a damaged store.** A damaged `custody.fgos`, `custody.pin`,
   or `custody.chain` fails closed and is never silently deleted or rewritten.
   To set the damaged output-store directory aside without deleting any files
   or altering retained artifacts, run:

   ```bash
   ./fg artifact quarantine-output-store <private-artifact-root> \
     <tenant-id> <repository-id> <incarnation-id> \
     --trusted-local --trust-domain <label>
   ```

   This atomically renames `output-store-<store-id-hex>` to
   `output-store-<store-id-hex>.quarantined-<unix-secs>-<pid>-<seq>` and syncs
   the artifact root so subsequent workflow runs start a clean active segment
   while preserving the damaged files for forensic inspection.

Reopen checks record lengths before allocating payload buffers and checks a
cooperative `live` predicate during bounded reads and replay. Callers choose
limits appropriate to their memory and execution budget. Reaching capacity in
a single `FileOutputStore` file is a typed refusal; the store never drops older
evidence to make room.

This profile requires Unix private regular files with one link and a private
parent, a filesystem honoring synchronization, and cooperating owners honoring
the advisory lock. The caller owns the stable parent and its ancestors. It does
not provide hostile same-account filesystem isolation or permit untrusted
workflow code to share the custody account. No dependency, runtime or foreign
execution engine is introduced.
