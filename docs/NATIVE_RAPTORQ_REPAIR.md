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
  [--profile striped-v2|multi-tier|microsegment]
  [--stripe-k <2..16>] [--stripe-m <1..8>]
  [--domain-store <dir>...] [--allow-logical-domain-test-only]
  [--migrate-from-unstriped]
  [--repair-store <external-dir>] [--failure-domain <label>]
  [--require-distinct-failure-domain] [--require-distinct-device]
  [--key-file <private-key-file>] [--allow-oversized-skip]

fg repair run <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--apply] [--expected-head <snapshot-token>]
  [--repair-store <external-dir> | --domain-store <dir>...]
  [--key-file <private-key-file>] [--no-heal-domains]
  [--max-targets <1..65535>] [--max-pages <1..65536>] [--cursor <fgrq1-token>]
  [--drop-source-symbols <N>]
```

Give `fg repair run` the same folders as `fg repair protect`.

### What is covered, and where the repair data lies

The folders that you name decide the layout. Nothing is chosen silently: the
command prints the layout, its place and its cost before it writes.

| Folders | Layout | May be lost | Largest covered object |
| --- | --- | --- | --- |
| none | one set of repair data inside the store (`multi-tier`) | damaged files; **not** the disk | 4.125 MiB |
| one `--repair-store` | one set of repair data in that folder (`multi-tier`) | the store, or that folder | 4.125 MiB |
| 3 to 5 `--domain-store` | every object cut into one piece per folder (`striped-v2`) | the store and any one folder | 1 GiB |
| 6 to 18 `--domain-store` | the same with two spare pieces (`striped-v2`) | the store and any two folders | 1 GiB |

One or two `--domain-store` folders are refused: two pieces of which either is
enough would be two full copies, and `--repair-store` does that better. Each
`--domain-store` folder must be on its own device, because a disk that holds two
pieces takes both with it. `--stripe-k` and `--stripe-m` choose another split of
the same number of folders. `--profile` selects a layout by name.

**An object without repair data is always named.** The JSON result lists it under
`not_protected` with its size, `protection_complete` is `false`, stderr names the
first ten, and the exit status is `5`. `--allow-oversized-skip` accepts the gap
and gives exit status `0`; the list stays in the result.

Protection covers the objects that exist when it runs. Objects of a later push
have no repair data until the next `fg repair protect`. `fg repair run` counts
them under `objects_without_repair_data`; if one of them is lost, it is named
under `not_repaired` with the reason, and all others are still restored.

The LRC profiles are never chosen by default.

### What it costs

The repair data comes **in addition to** the store, which keeps its own copy of
every object. `repair_data_per_mille` in the result is the size of the repair
data divided by the size of the objects, in thousandths, and has the same
meaning in every layout. Measured on
[beads_rust](https://github.com/Dicklesworthstone/beads_rust), the files of commit
`e69db8ba` without the history (4,341 objects, 223 MB before compression):

| Layout | Repair data | Covered objects |
| --- | --- | --- |
| one set of repair data | 1.19 times the objects | 4,325 of 4,341 |
| 3 folders (2+1) | 1.58 times | all |
| 4 folders (3+1) | 1.42 times | all |
| 5 folders with `--stripe-m 2` (3+2) | 1.82 times | all |
| 6 folders (4+2) | 1.64 times | all |
| 8 folders (6+2) | 1.49 times | all |

Small objects cost more than large ones: every piece has a header, and every
symbol in it has a 32-byte authentication tag. The pieces are also many small
files, about 48,000 for this repository in eight folders, and each takes at least
one block of the file system.

Do not compare `total_storage_amplification_per_mille` between layouts. For one
set of repair data it includes the store's own copy; for pieces it does not. The
published pair of 2.19 and 1.41 comes from these two fields: counted the same
way, the pair is 1.19 and 1.41, and pieces cost more disk, not less. What they buy
is the loss of two folders together with the store, and files over 4.125 MiB.

### Converting an existing unstriped store to `striped-v2`

Run `fg repair protect` with three or more `--domain-store` folders and
`--migrate-from-unstriped`. With eight folders:

```sh
frankengit repair protect "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" --trusted-local \
  --domain-store /mnt/dom0 --domain-store /mnt/dom1 --domain-store /mnt/dom2 \
  --domain-store /mnt/dom3 --domain-store /mnt/dom4 --domain-store /mnt/dom5 \
  --domain-store /mnt/dom6 --domain-store /mnt/dom7 \
  --migrate-from-unstriped
```

Migration encodes every object in the current closure into the striped failure
domains, verifies readback of every manifest and shard digest across all
`k + m` domains before writing the root-last `striped_profile.active` marker,
and keeps legacy `.rq` custody intact on disk (`"legacy_unstriped_retained": true`)
so old copies are never removed before the new ones are verified. A conversion
that is stopped or killed leaves the old repair data as it was and usable with
`fg repair run`; run the same command again to finish it. That field looks only
inside the store: old repair data on a spare disk (`--repair-store`) is not
touched either, but the command does not know of it and reports `false`.

`protect` reports the selected authority head, protected and skipped object
counts, manifest identities, and exact storage-amplification quantities. `run`
defaults to a dry run; `--apply` permits verified repair placement. The source
symbol drop option is a reconstruction drill applied to the symbols passed to
the decoder; it does not delete persisted symbol custody.

## Bounded windows and continuation

Without `--max-pages`, repair walks the complete selected suffix as before.
With it, a successful call processes at most that many worker pages and returns
`next_cursor` when more selected targets remain. For example:

```sh
frankengit repair run "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --apply --max-targets 64 --max-pages 2

# Copy next_cursor from the JSON report, preserving its complete value.
frankengit repair run "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --apply --max-targets 128 --max-pages 2 \
  --cursor "$NEXT_CURSOR"
```

The next call may use a different page size or page budget, or omit
`--max-pages` to finish the suffix. The node API exposes the same behavior as
`NodeRepairOptions.max_pages` and `.cursor`. `NodeRepairCursor::parse` returns a
focused `NodeRepairCursorRefusal` for malformed tokens; `.encode()` produces
the canonical form. The native maintenance API maps this refusal into its
existing `InvalidQuery` category.

Each call authenticates current authority and performs complete inventory
preflight again before processing pages. The cursor binds the exact authority
head, content digest of the complete owned inventory, last selected manifest,
number of preceding selected targets, apply/dry-run mode and symbol-drop drill
setting. Changing any of those bindings refuses before worker or health-log
effects. A moved authority head returns `StaleAuthorityBasis`. A supplied
`--expected-head` must also match. A zero or oversized page budget refuses even
when no protected inventory exists.

The inventory digest streams canonically ordered owned bundle names, their
eligibility, and the length and SHA-256 digest of every selected bundle. It is
independent of inode numbers, timestamps and machine-specific allocation sizes,
so restart and identical-byte replacement can preserve a continuation. Each
new call still captures and checks fresh file stamps. Unrelated names consume
the complete inventory work bound but do not enter this content identity.

The bounded textual `fgrq1` profile accepts at most 512 bytes. Its fields are:

```text
fgrq1/alg:<head-alg>:<head-hex>/<inventory-sha256-hex>/alg:<manifest-alg>:<manifest-hex>/<skipped>/<apply|dry-run>/<drop-source-symbols>
```

It requires canonical lowercase hexadecimal and unsigned decimal fields. A
cursor is an untrusted position selector, not a credential or proof that its
claimed earlier prefix was inspected. The node verifies the exact position
against the complete selected inventory and refuses terminal or out-of-range
selectors. Every report separates `skipped_before_cursor` from the targets
actually checked by this call. `inventory_complete` means the selected suffix
was exhausted; it does not certify a caller-selected earlier prefix or imply
that every suspect was repaired.

Only a successfully completed window, after final authority and custody
validation, returns a continuation. Cancellation, changed custody and other
refusals do not produce a success cursor. An applying call may already have
completed physical repairs or appended health records before an error; retry
from the last successful cursor, or start a fresh full walk. Full preflight
still costs work proportional to the complete bounded inventory, so
`--max-pages` limits worker pages rather than total inventory-read work.

| Exit status | Meaning |
| --- | --- |
| `0` | The selected suffix completed with no unresolved suspects in this call (or `protect` completed with zero skipped objects / `--allow-oversized-skip`). |
| `5` | `fg repair protect` left out one or more objects that are too large for the layout, and `--allow-oversized-skip` was not given. They are listed under `not_protected`. |
| `4` | This window completed cleanly and `next_cursor` selects remaining targets. |
| `3` | This call has unresolved suspects, including dry-run repairable, refused or deferred repairs; this takes precedence over status 4. |
| `2` | Invalid request, cancellation, stale basis, changed custody or another refusal. |

Continue from `next_cursor` to inspect later targets, but retain unresolved
counts from every window. Reaching the end does not clear earlier refused or
budget-deferred repairs; retry those through a fresh walk after addressing the
cause. The report's health and repaired-object counters describe only this
call, never a fabricated cumulative success across cursor submissions.

## Bounded coverage

The 8 KiB limits in this section belong to `--profile microsegment`. The default
layout `multi-tier` also takes larger objects, up to 4.125 MiB.

The microsegment profile limits each encoded microsegment to 8 KiB, including record
framing. An individual object that cannot fit is reported in
`objects_oversized_skipped` and named under `not_protected`. Protection reads object envelope metadata first and
can skip an oversized body without buffering it. That metadata check gives no
integrity or protection credit to the skipped payload. Every included body still
takes the verified object-read path, under the node's read limit and the coding
profile limit.

Repair now separates the complete inventory from decoded repair payloads. It
accepts at most **65,536 directory entries**, counting unrelated names as well as
`.rq` bundles, and refuses an oversized directory before attempting repair. The
sorted manifest identities and filenames have a **16 MiB logical allocation
budget**; selected bundle descriptors have a separate **16 MiB budget**. The
latter retain only an inventory index, checksum, file stamp, and allocation
charges. They do not retain manifests or symbol payloads.

After complete preflight, each worker page loads at most **512 targets** and
**8 MiB of logical decoded target storage**. `--max-targets` can lower the page
size; larger values remain an upper bound and cannot force the complete
inventory into memory. Pages may also contain fewer targets to respect the
byte budget. The default is still 512. A zero page size is refused even when
the directory is absent or empty.

Manifest reads enforce **1 MiB before buffering**, at most 8,192 entries and
256 placements, and the fabric's own smaller limits when applicable. Those are
conservative limits for this 8 KiB source profile. Manifest record counts and
record ranges must agree with the protected scope before a target is selected.
Native object probes and replacement checks likewise use the known small
source/payload bound rather than the node's general object-size allowance.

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
checks every referenced manifest, validates each retained bundle's checksum,
codec and scope, discards its decoded payloads, and verifies the selected file
stamps and custody directory again. A malformed later target therefore refuses
before an earlier target can be repaired or a health record can be written.
Target order follows the manifest identity, independently of directory order.

Worker pages reload only their selected targets. Each reload must reproduce the
preflight checksum, file stamp, manifest identity and allocation charges. Moving
symbol ownership into the worker avoids copying a second full page. After the
last page, every selected bundle stamp and the directory are checked again, so
mutations to an already processed file cannot yield a successful final report.
Stamps detect changes; they are not a substitute for cryptographic verification
and do not claim to lock out an arbitrary external filesystem writer.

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
permits an explicit retry after custody is released. Final report construction
also holds this custody and reauthenticates the exact selected head, including
healthy-only and empty walks. If it moved, the call returns
`StaleAuthorityBasis` instead of a completed report. Earlier completed repairs
or appended diagnostic records may remain; an error does not imply rollback.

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

### Pieces in several folders

`fg repair protect` writes to all folders at the same time, in groups of about 64
files per folder. The pieces of a group are durable before any of its
descriptions is written, so a description never names a piece that a power cut
lost.

A run that is stopped, is killed, or reaches its time limit (300 seconds, or the
value of `fg --timeout-secs`) keeps every finished file, and the same command goes
on from there: a file that is there already with the same bytes is not written
again. `files_written` in the result counts the new files, so a repeated run of a
complete protection shows `0`. A killed run can leave one temporary file named
`.striped.*.pending` in each folder; nothing reads it.

`fg repair run --apply` keeps every restored object in the same way.

## Report accounting

`fg repair run` and `NodeRepairReport` retain the existing selected-target,
health and repair counts and add:

- `inventory_digest`: the content identity used for continuation matching;
- `skipped_before_cursor`: selected targets before the requested suffix;
- `remaining_targets`, `inventory_complete` and `next_cursor`: whether this
  window reached the end of that suffix and how to continue;
- `inventory_entries`: all names examined, including unrelated entries;
- `inventory_metadata_bytes`: allocated identity/name storage plus compact
  selected descriptors, bounded by the two 16 MiB budgets;
- `peak_loaded_targets`: largest decoded worker page;
- `peak_loaded_bundle_bytes`: encoded bundle bytes represented by that page;
- `peak_loaded_target_bytes`: largest logical retained decoded page, including
  target structs, manifest entries/placements, symbols, namespaces and payloads.

The CLI also reports the number of `scrub_pages` and `repairs_deferred` by the
worker budget. Health metrics are folded incrementally after each successful
append; the node does not accumulate every health record in memory. A checked
target is not necessarily a repaired target: refused or deferred repairs remain
visible, and the CLI returns status 3 while suspects in this call remain unresolved.

These byte counts are logical allocation accounting, not total process RSS.
They exclude allocator/Arc headers, kernel directory state, transient wire and
manifest decoding/identity buffers, and other node/runtime state. Full preflight
and selected file-stamp checks still require work proportional to the complete
bounded inventory; loading pages does not remove that validation work.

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

Continuation codec tests live in `raptorq_repair/cursor.rs`; real-node bounded
window, restart, changed-settings, changed-content, forged-position and stale-head
cases live in `tests/storage_maintenance/raptorq_continuation.rs`.
