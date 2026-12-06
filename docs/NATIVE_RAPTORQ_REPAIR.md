# Native RaptorQ protection and repair

The one-node maintenance API and `fg repair` protect eligible objects in the
selected authenticated Git closure with the existing `microsegment_v1` coding
profile. Repair reconstructs bytes in quarantine, verifies their original
commitments, and revalidates current authority and retention before placement.
The normative repair contract remains in
[NORMATIVE_PROTOCOL_CONTRACTS.md §24](NORMATIVE_PROTOCOL_CONTRACTS.md), with the
broader integration inventory in [RAPTORQ_PERMEATION_MAP.md](RAPTORQ_PERMEATION_MAP.md).

## Commands

```text
fg repair protect <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--expected-head <snapshot-token>]

fg repair run <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--apply] [--expected-head <snapshot-token>]
  [--max-targets <1..65535>] [--drop-source-symbols <N>]
```

`protect` reports the selected authority head, protected and skipped object
counts, manifest identities, and exact storage-amplification quantities. `run`
defaults to a dry run; `--apply` permits verified repair placement. The source
symbol drop option is a reconstruction drill applied to the symbols passed to
the decoder; it does not delete persisted symbol custody.

## Bounded coverage

The current profile limits each encoded microsegment to 8 KiB, including record
framing. An individual object that cannot fit is reported in
`objects_oversized_skipped`. Protection reads object envelope metadata first and
can skip an oversized body without buffering it. That metadata check gives no
integrity or protection credit to the skipped payload. Every included body still
takes the verified object-read path, under the node's read limit and the coding
profile limit.

Repair inventories at most **4,096 directory entries**, counting unrelated names
as well as `.rq` bundles. It refuses a larger directory before beginning repair;
it never treats the first 4,096 entries as a complete repository inventory.
Protection can produce more bundles when a repository has many small objects,
and this slice does not increase or paginate the custody inventory limit.
`--max-targets` controls the worker's page size only, so increasing it does not
remove that directory limit. A zero page size is refused even when the directory
is absent or empty.

Each protected bundle is bounded to **12,472 bytes** before allocation. This is
the maximum `FGRQMS01` frame accepted by the existing decoder, including a
256-byte namespace, at most 72 symbols with 128-byte payloads, the fixed frame
fields, and the appended 32-byte custody checksum. Passing the byte bound alone
does not establish a valid bundle: the checksum, codec, scope, manifest, and
original commitments must also verify.

## Complete custody before repair

A missing custody directory represents no local protected targets. An unreadable
directory, entry error, invalid `.rq` name, duplicate manifest identity, or
missing/corrupt referenced manifest produces a typed refusal. A valid manifest
outside the currently retained closure is excluded from the selected repair
targets.

Before walking any selected target, repair completes the bounded inventory,
loads and authenticates its selected bundles, and verifies that the custody
directory has not changed. A malformed later target therefore cannot cause an
earlier prefix to be repaired and then reported as a successful complete walk.
Target order follows the manifest identity, independently of directory
enumeration order. Worker pages copy only their selected targets.

The Unix local-store profile opens managed directories and files relative to
retained descriptors without following symbolic links. Bundle reads require a
regular file with one link, reject oversize files before allocation, check
liveness between bounded reads, and compare the opened file with the final
named entry. Directory replacement and observed file replacement or mutation
refuse the operation. Platforms without this custody profile return an explicit
unsupported I/O refusal.

## Cancellation and retry

Final repair publication acquires the node's exclusive native publication/GC
lease. Under that custody it authenticates the current authority head again,
requires the original exact head, and checks every candidate object against
the originally authenticated membership proof. The earlier protocol
revalidation is a preflight, not permission to publish after the basis moves.
A competing publisher or GC operation makes this repair attempt refuse and
permits an explicit retry after custody is released.

Outcome-index and full repository checkpoint activation take the same shared
publication custody through their authority update and receipt construction.
They therefore cannot advance the head while repair holds exclusive custody.
An already-current checkpoint remains a read-only no-op and does not need a
publication lease.

`protect_raptorq_microsegments_controlled_in` adds a caller liveness callback to
the existing request cancellation checks. Protection checks between metadata
and body reads, encodes, and durable bundle publications. Cancellation can leave
a completed immutable prefix. A retry under the same selected closure preserves
the segment boundaries, manifest identities, and bundle bytes of that prefix.
The maintenance writer removes unpublished temporary files and verifies the
published name before reporting success.

Repair also checks liveness while inventorying, reading bundles, probing native
objects, revalidating authority, publishing replacements and recording health.
Cancellation is latched; a callback becoming live again cannot convert the
same attempt into a successful report. Each completed physical replacement is
counted when it succeeds, and liveness is checked after probing immediately
before a missing or corrupt object's replacement. An observed
failed liveness check returns `Cancelled`; a kernel `Interrupted` error while
the callback remains live is an I/O refusal. Neither result is a clean-health
report. Cancellation does not establish that previously completed placements
were undone.

## Limits of the result

Local symbol custody is repair material, never a second source of repository
authority. A successful walk describes the selected protected targets, not
unprotected objects, an independent backup, arbitrary repository-size coverage,
or completion of the broader retention/repair bead
`frankengit-root-doctrine-x2mv.4.10`. The source and tests for this bounded slice
live under `crates/fgit-node/src/storage_maintenance/raptorq_repair/` and
`crates/fgit-node/tests/storage_maintenance/raptorq_custody.rs`.
The publication race, cancellation, occupied-custody and missing-object reopen
regressions live in `raptorq_repair/publication_tests.rs`. This local replacement
fence does not implement the separate distributed `RepairPlacementIntent`
publication protocol.
