# Native garbage collection

`fg gc <storage-root> <tenant-id> <repository-id> --trusted-local` inspects the
embedded node's object placements. Add `--apply` to reclaim eligible objects
and abandoned staging files. SHA-256 repositories require
`--object-format sha256`, as with other native maintenance commands.

The object collector reads the authenticated cumulative admission closure and
explicit `--hold` pins. Objects in historical committed closures remain
retained. A directory listing supplies candidates, never deletion authority;
the worker checks exact retention and revalidates authority before deletion.
An inventory exceeding the finite scan limit refuses instead of silently
treating a truncated directory as the complete candidate set.
Managed object directories are checked for links before inventory and again
at deletion. Maintenance log appends likewise require a regular file with a
single link and verified identity, so a tombstone log cannot redirect a write
into an object or block on a FIFO. The operator-selected storage root may use
filesystem aliases; maintenance opens that root once and resolves managed
subdirectories relative to its descriptor without following their links.

## Staging custody

Local object placement acquires a shared filesystem lease before creating a
`leased-v1-<pid>-<start>-<sequence>.stage` file. The lease remains
owned while a staged batch waits for publication, including after its data
descriptor closes or moves to a sync worker. Cloned fabric handles share the
keeper, so a large batch does not retain one extra descriptor per staged file.

Reclamation takes the exclusive side of that same persistent lease. If a
writer still owns staging, the staging sweep makes no changes. Otherwise it
inventories a bounded set of exact versioned stage names, checks regular-file
identity and cancellation, and removes only those names. A process crash
releases the kernel lease, allowing a later sweep to collect its residue.

Legacy stage names, unknown files, directories and symlinks remain untouched.
Old writers did not participate in the lease protocol, so their filenames
cannot establish abandonment. The store root must remain stable and owned by
the operator. Staging reclamation currently requires Unix file identities;
other platforms return a typed refusal.

Reported staging bytes are logical bytes with no remaining hard link after
the stage is removed. Unlinking a staging name already linked to a published
object contributes no freed body bytes. These counters are not allocated-block
or filesystem free-space measurements. An interrupted sweep retains its
completed-prefix counts in the typed refusal.

## Durable grace and publication

`--grace-generations N` measures grace in authenticated authority transitions,
not elapsed wall-clock time. The first applied unreachable observation records
its original generation and horizon. Repeating the command at the same head
does not restart the clock. After enough real repository transitions, the
original horizon can mature, including after the node reopens. A larger grace
extends the promise from the first observation; a smaller value cannot shorten
an existing promise. A dry run may read the observations but does not change
them or begin a new grace period.

The bounded snapshot binds the repository, tenant, incarnation, native hash
format and exact authority head. The checksum detects accidental corruption,
not an authorized observation. Reopening verifies it and the canonical
encoding; moving to a newer head verifies the predecessor chain. Held or newly
retained objects lose old unreachable observations. A replacement physical
placement of the same Git object also starts a new window. Mature marks are
retired durably before any physical deletion. A crash before unlink may cause
the surviving orphan to wait a fresh grace period, preserving safety.

Native admission holds shared publication custody through preparation, CAS
retries and outcome resolution. Newly introduced object bytes are checked
under that custody. GC acquires exclusive custody for the final authority
check and unlink; a live publication defers deletion with a typed refusal.
Thus a head read and a later unlink cannot straddle a cooperating publication
that makes the object live. The explicit low-level node publication entrypoint
uses the same lease and object checks.

Dropping an admission future does not prove that a queued database commit has
stopped. When its authority operation is still ambiguous, the node retains one
shared lease until the same worker completes its recovery barrier. Repeated
abandonment does not accumulate leases. A failed authority shutdown returns
the complete node in `AuthorityShutdownBlocked` so the caller can recover it
and retry. As with the existing node lifecycle, callers must retain that owner
and await successful shutdown; discarding a node is not a quiescence receipt.

The snapshot remains supplementary local evidence, not authenticated creation
or an alternative retention authority. Every deletion still checks current
authenticated retention. Snapshot access is serialized across cooperating GC
processes; malformed or foreign state refuses before deletion. This profile
requires stable Unix placement identities and operator-owned storage. It does
not authorize changing or replacing lock files while a node is running.

## Derived cache ownership

Received-pack custody already has bounded eviction in its own store. The
generic GC command preserves ancestry generations and unknown cache
directories; absence of a head digest in a filename does not establish that a
cache is superseded or unused. Accordingly, the generic cache reclamation
counters remain zero until an owning store supplies a reclamation protocol.

## Scope

This is the bounded trusted-local embedded collector. It does not establish
multi-region replica or backup expiry, canonical retention for every planned
root class, or completion of `frankengit-root-doctrine-x2mv.4.10`. The governing
contracts remain [plan §19](../COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md#19-garbage-collection-and-retention)
and [normative retention §25](NORMATIVE_PROTOCOL_CONTRACTS.md#25-garbage-collection-and-retention).
