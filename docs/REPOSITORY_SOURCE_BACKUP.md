# Bounded repository source recovery

`fg-repository-backup` addresses the source-data gap in FG-033a. It transports
one portable embedded authority snapshot **and every Git object in the exact
same authority-selected closure**, including admitted history no longer
reachable from current refs. Physical orphan files are not recovery roots.
An optional, independently pinned LFS companion includes all payloads referenced
by the Git blobs in that same snapshot; the default remains source-only.

This is a trusted-local source-recovery transport, not a Repository Capsule,
signed backup profile, latest-checkpoint selection protocol, or complete service
backup. It does not create a canonical body schema, change canonical identities,
advance the checkpoint head, sign evidence, or publish routing. The format's
SHA-256 is an ordinary whole-file trust pin, not a new authority identifier.

## Commands

```sh
cargo run --locked -p fgit-node --bin fg-repository-backup -- \
  export ./fgit-data ./source-backup.fg \
  11111111111111111111111111111111 22222222222222222222222222222222 \
  --trusted-local --object-format sha1

cargo run --locked -p fgit-node --bin fg-repository-backup -- \
  restore ./source-backup.fg ./recovered-node --trusted-local \
  --expected-sha256 "$INDEPENDENTLY_TRUSTED_SHA256" \
  --destination-instance "$UNUSED_DESTINATION_INSTANCE"
```

The same operations are available as `fg backup export` and `fg backup restore`.
An explicit `--donor-backup` with its independently retained SHA-256 can supply
missing or corrupt historical Git objects while exporting the **current** source
snapshot. The donor must pass complete native preflight and exact canonical-head
ancestry checks in the same repository incarnation. Current refs, forge state,
outcomes and retained checkpoint remain authoritative; live placements stay
unchanged. See [donor-assisted current export](DONOR_BACKUP_EXPORT.md) for the
required scratch custody, bounds and recovery command.

`fg backup attest` adds a detached operator approval after complete native
verification of an existing archive. It reads the private key only after the
archive's authority, inventory, graph and operator declarations agree, retains
one input descriptor and deadline, and publishes the approval without replacing
an existing file. The archive bytes and recovery format are unchanged. See
[native verified attestation](SIGNED_REPOSITORY_BACKUPS.md#native-verified-attestation)
for the explicit trust inputs, private-key profile and signed recovery commands.

`fg backup catalog` records the existing `FGCHNK01` range hashes after signed
native verification. `fg backup reconstruct` can then recover the original
approved archive from intact ranges of explicitly supplied damaged copies. The
reconstructed file must pass its original whole-file pin and complete native
preflight before create-only publication. See
[native backup reconstruction](NATIVE_BACKUP_RECONSTRUCTION.md) for the commands,
aggregate read allowance and replica failure rules.

`fg backup verify-selected` and `fg backup recover` authenticate an explicit set
of signed approvals before reading payloads and select the highest unambiguous
generation. They refuse an unusable newer checkpoint instead of falling back to
an older supplied one, and use the same native preflight/restore engine and exact
resume binding. See [native checkpoint recovery](NATIVE_CHECKPOINT_RECOVERY.md).
An optional `--witness` retains higher or conflicting authenticated observations
across invocations. Initialize or inspect it with `fg backup witness init|inspect`;
missing witness state is never recreated automatically.
Selected verification and recovery also support explicit `--replica-failover`
among copies of the identical highest signed statement, with one aggregate
`--max-read-bytes` ledger and the original approval/resume binding preserved.
The paired `--reconstruct-catalog` and `--reconstruction-root` options recover
directly from complementary intact ranges under that same signed commitment,
with a private assembled input passed to the native engine and no intermediate
archive publication.

`fg backup replicate` runs complete native preflight and publishes another exact
copy of the selected signed backup. It verifies and synchronizes the archive
before publishing the original approval, supports inode-preserving exact retry,
and returns a candidate pair usable by `verify-selected` and `recover`. All
archive passes share the original finite read allowance. See
[native verified replication](NATIVE_BACKUP_REPLICATION.md).

Export, verification, attestation and restore accept `--max-archive-bytes`, `--max-blob-bytes`,
`--max-objects` and `--timeout-secs`. For a 2 GiB archive containing up to
250,000 objects and blobs up to 512 MiB, with a 30-minute cooperative operation
deadline, append the following to each command:

```sh
--max-archive-bytes 2147483648 --max-blob-bytes 536870912 \
  --max-objects 250000 --timeout-secs 1800
```

Limits are explicit operator input and are never enlarged automatically to fit
an archive. Integers must be positive canonical decimal; duplicate or
unsupported flags refuse. Omitting `--max-blob-bytes` retains the 32 MiB per-blob
default, independently of the archive budget. Omitting `--max-objects` retains
the 100,000-object default; values from 1 through 1,000,000 explicitly select
the inventory budget. Raising either limit does not widen another.

The command deadline includes opening the portable authority database.
Export, preflight, restore and each reopen use the time left on the original
clock. The database retains its poll and cost limits. Closing the store uses
a separate finite cleanup budget, even after the command expires.

Export's native format defaults to SHA-1; SHA-256 is explicit. A mismatch with
the authenticated repository configuration refuses. Restore takes repository,
tenant, incarnation and native format from the checksum-pinned archive, and
checks them against the restored node's canonical materialization. It preserves
canonical body bytes and generations while the existing portable-store importer
remints backend tokens under a distinct destination instance.

Keep the checksum through an independently trusted channel. Reading an attacker-
controlled checksum beside the archive does not establish provenance. Pinning an
exact archive does not prove it was the newest checkpoint. Restoring an older
source snapshot here is a new isolated copy, never an in-place rollback or an
activation of production routing.

## Optional Git LFS companion

The native `export`, `verify` and `restore` commands can carry LFS custody alongside
the source archive. The source file keeps its existing `FGSRC001` or `FGSRC002`
encoding, and the companion uses the existing `FGLF` transport. The files retain
separate whole-file SHA-256 checksums; neither checksum replaces the other.

Export requires both `--lfs-root` and `--lfs-output`. The root selects an existing
LFS custody store for the source tenant, repository and incarnation. Both output
files must be new, distinct paths under trusted, stable parents:

```sh
frankengit backup export ./fgit-data ./source-backup.fg \
  11111111111111111111111111111111 22222222222222222222222222222222 \
  --trusted-local --object-format sha1 \
  --lfs-root "$EXISTING_LFS_ROOT" --lfs-output ./source-backup.lfs
```

These LFS options can be combined with the explicit donor options. A verified
ancestor donor can supply a missing or corrupt historical Git pointer, while
the complete **current** source archive still selects the LFS inventory and
companion identity. Every selected LFS payload must remain intact in the current
LFS custody root; Git pointer recovery cannot supply external payload bytes.
Donor, both outputs and verification scratch must be mutually separate and
outside both read-only source roots. LFS custody may be nested in the node root,
as it is after a paired restore. The pinned source directories and output parents
are rechecked before each publication. See [donor-assisted paired
recovery](DONOR_BACKUP_EXPORT.md#recover-git-pointers-and-the-current-lfs-companion)
for the combined command and independent checksum inputs.

The inventory is derived from every verified Git blob in the complete native
archive, including admitted historical objects no longer reachable from refs.
It recognizes the supported canonical Git LFS v1 pointers, deduplicates identical
OID/length pairs, and includes exactly that payload set. Unsupported or malformed
pointer candidates, conflicting sizes for one OID, missing selected payloads and
corrupt custody refuse the export. Physical custody files that are not selected
by these pointers do not enter the companion.

Both streams are staged and independently verified before the source head is
revalidated and the node closes. Publication then creates the companion first
and the source archive second. **The two files are not published atomically.**
A later failure may leave the verified companion even if source publication
fails; the error identifies that possibility. Inspect both named paths before
retrying. Neither file is overwritten, and an existing companion does not imply
that its source archive was successfully published.

Save the source checksum and `lfs_companion.sha256` from the successful export
receipt through independently trusted custody. Verification and restore require
the companion path and its checksum together, in addition to the unchanged
source checksum:

```sh
frankengit backup verify ./source-backup.fg ./new-verification-scratch \
  --trusted-local --expected-sha256 "$INDEPENDENTLY_TRUSTED_SHA256" \
  --verification-instance "$UNUSED_VERIFICATION_INSTANCE" \
  --lfs-archive ./source-backup.lfs \
  --expected-lfs-sha256 "$INDEPENDENTLY_TRUSTED_LFS_SHA256"

frankengit backup restore ./source-backup.fg ./recovered-node \
  --trusted-local --expected-sha256 "$INDEPENDENTLY_TRUSTED_SHA256" \
  --destination-instance "$UNUSED_DESTINATION_INSTANCE" \
  --lfs-archive ./source-backup.lfs \
  --expected-lfs-sha256 "$INDEPENDENTLY_TRUSTED_LFS_SHA256"
```

The companion must match the source archive's **original** tenant, repository,
incarnation, Git format, authority-head generation, token and head-body checksum.
Its complete sorted OID/length inventory must equal the source's native pointer
inventory; missing and extra objects both refuse. Destination CAS-token reminting
does not change this source binding. The checksum and exact selection join are
checked before the restore destination or verification scratch is created.

`verify` checks source and companion bytes without installing Git or LFS payloads.
`restore` installs LFS payloads in the private restore quarantine, verifies actual
stored bytes, and moves custody to `./recovered-node/lfs` before final authority
publication. Final-location readback must also succeed. Authority publication
does not authorize skipping custody verification, and a later failure explicitly
reports that the destination authority is already visible.
When serving the restored repository, select that retained directory explicitly
with `fg serve-http --lfs-root ./recovered-node/lfs` and the other required
service arguments. Restore does not enable or activate the LFS HTTP service.

For `restore --resume`, supply the same source checksum, destination instance and
optional LFS checksum as the first attempt. The immutable intent binds whether
LFS was selected as well as its checksum, so retry cannot add, drop or replace
the companion. An input file may move to another pathname if its bytes still
match the original pin. An already-published retry verifies both native source
and LFS custody read-only; missing or corrupt payloads are refused without repair.
The existing source-only intent bytes remain unchanged.

If signed approval options are supplied, the existing approval authenticates the
**source archive only**. LFS is independently pinned and bound to the native Git
pointers; this does not extend that signature to the companion or create a
signed pair. The optional companion is available on the direct `export`,
`verify` and `restore` native commands, not native checkpoint selection,
replication or attestation. The JavaScript operator export/sign and approved
verify/restore commands also carry the explicit companion, including its restart
binding; see [paired LFS backup recovery](PAIRED_LFS_BACKUP_RECOVERY.md).
Existing source-only flows retain their scope.

This custody lane requires a Unix host and shares the original operation
deadline. `--max-archive-bytes` bounds each archive independently, including the
companion's aggregate payload and framing; it is not a combined two-file limit.
`--max-objects` also bounds the unique LFS inventory. Each LFS payload retains
the native custody limit of 512 MiB. `--max-blob-bytes` controls Git blob bodies
and does not change that LFS limit.

Successful receipts add `lfs_companion` with its checksum, archive bytes, object
count, payload bytes and `exact_snapshot: true`. The operation-specific
`lfs_payloads_included`, `lfs_payloads_verified` or `lfs_payloads_restored` flag
describes only this selected LFS scope. The general `external_artifacts_*` field
remains false: packages, workflow artifacts and other external payload classes
are outside this profile. For independent custody inspection or import into a
different repository incarnation, use [portable Git LFS custody](GIT_LFS_PORTABILITY.md).

## Scope and limits

Included: the single-head authority bundle's immutable rows and issuance ledger,
plus the complete cumulative admitted Git object set for that same head. Source
objects are read by canonical ID through the verified fabric, never by scanning
source directories. Native identities and original independent payload
commitments are preserved and checked. Commit/tree/tag edge types, reference
kinds, local connectivity and acyclicity use the existing graph checker.
Gitlinks are external commit data, not local traversal permission.

With the explicit companion, the selected LFS payloads above are also included.
Not included: physical orphans, other external artifacts/packages, signing
keys, credentials, host configuration outside authority, runner workspaces,
materialized search/graph indexes, external-effect delivery, or routing. Review
restored outbox state and external dependencies before serving or executing
workers. The command does not certify full service readiness, retention/GC
safety, all signed capsule requirements, or `git fsck --strict` parity.

The complete uncompressed transport budget defaults to **1 GiB**, with explicit
values from 1 byte through 1 TiB. This replaces the former 64 MiB whole-archive
buffer ceiling. Blob payloads have a separate `--max-blob-bytes` ceiling:
32 MiB by default, with explicit values from 1 byte through 1 TiB. Commit, tree
and tag bodies retain their 32 MiB limit even when a larger blob is allowed.
The inventory defaults to 100,000 objects and accepts an explicit
`--max-objects` budget from 1 through 1,000,000. Export checks the complete
authority-selected object count before iterating payloads; the streaming
encoder and decoder enforce the same chosen bound. The decoder checks the
declared count before visiting records. Complete graph validation and every
restore recheck use that original inventory budget. Missing or extra objects
still refuse against the exact authority-selected set; a larger budget cannot
authorize unrelated records.

Refs remain bounded at 100,000 and inspected graph edges at 134,217,728 (1,000,000
before frankengit-p95tk). Each edge takes 8 bytes of memory once it is found. Increasing
the inventory allowance does not increase either bound or the metadata-body,
archive-byte, blob-byte or deadline allowances. Authority metadata keeps its separate 64 MiB
encoded-field bound; portable-store row/body and canonical-codec limits
additionally apply and can refuse sooner. Both blob and total archive limits
must hold, so a payload exactly as large as the archive ceiling cannot fit once
framing and authority metadata are included. An export must fit the same
selected decoder profile that verification and restore use.

The cooperative deadline defaults to 300 seconds, with explicit values from
1 through 86,400 seconds. All verification passes share one original deadline;
starting a later pass does not renew it. Blocking filesystem calls cannot be
forcibly interrupted, and inherited runtime budgets may refuse earlier. Cleanup
still runs when the operation refuses. Partial results are refused, never
silently truncated or downgraded to a byte-only audit.

Blob payloads stream through bounded chunks during export, verification and
restore, including immutable fabric placement and readback. Raising the blob
ceiling does not allocate a blob-sized buffer. Native object identity and the
original independent payload commitment are checked against the complete bytes;
record visitors cannot publish authority before the entire archive checksum and
exact EOF also validate. Commit, tree and tag parsing retains one bounded
metadata-object buffer. Authority metadata, graph object/edge tables, storage
and runtime state have their own bounds. The archive byte counter is not a
measurement or limit of total process memory.

Inventory and graph metadata remain bounded in memory by the selected object,
edge and authority limits. Raising `--max-objects` permits more native objects;
it is not an unbounded-memory or disk-backed-index claim. Blob and archive bodies
continue to stream. Per-record transfer and graph-verification buffers use at
most 64 KiB and shrink to the declared record length, with one byte retained for
the exact-EOF probe. Small records therefore do not initialize a full 64 KiB
buffer on each pass. This changes allocation work without changing encoded
bytes, identities, checksums or EOF requirements. Archives above the former fixed 100,000-object ceiling use
the existing wire format and require a sufficient explicit inventory budget for
each export, verification and restore invocation.

## Snapshot and publication rules

Export obtains metadata in the backend's SQL snapshot, closes that store, opens
the node, then matches head **key, token, generation and exact bytes**. It writes
objects one at a time through a private file handle, hashing the successfully
written bytes. It rewinds that same file and independently decodes, rehashes,
and graph-checks the actual staged bytes. Exact EOF and the writer's checksum
must agree before the source head is revalidated and the node closes. Only then
is the synced temporary file hard-linked into a previously absent destination.
A short write, failed flush, failed readback, cancellation, or changed source
head cannot produce a final backup path. A racing destination is never replaced.
The source may advance after the final observation; a backup is a checkpoint,
not a lock on future mutation.

Restore opens the input once and retains that handle throughout the operation.
It first streams the independently trusted SHA-256 check, then streams framing,
native identities and original payload commitments before creating a destination.
The validated metadata and checksum are retained, not the Git payloads. A later
pathname replacement does not switch the open input. Every later pass rewinds
that same handle, matches the original metadata, verifies each record, and
recomputes the complete original file checksum through exact EOF. An in-place
change cannot reuse a prior pass's validation, even if the modified records have
individually valid native identities and commitments. These protections do not
make an attacker-controlled checksum trustworthy.

Restore atomically reserves a new private root, imports authority into
`.restore-quarantine`, and materializes that imported head. Archive record IDs
must equal the canonical selected set exactly; missing **and extra** records
refuse. A complete graph-and-checksum pass precedes all object placement. A
separate, rehashed pass places objects only inside the selected set and reads
each back against the archive's native identity, kind, length and original
independent payload commitment. Visitor results remain tentative until the pass's
checksum and EOF validate; neither tentative metadata nor an object placement
publishes final authority. The quarantined node is closed, reopened, verified
again and closed again.

During placement, commit, tree and tag records share a directory sync after
each staged file has been synced. A group holds at most 32 records and 1 MiB
of payload. A larger metadata record is placed alone under the existing
32 MiB per-object ceiling. The decoder checks every record in native ID order.
Intervening blobs stream directly to private staging and are read back
immediately while the bounded metadata group stays in memory. Consequently
the private files can appear in a different order from the archive. Each
blob and each metadata group holds a shared publication lease through
placement and readback. The final group drains after the archive scan.

A failed group can leave verified objects in quarantine for a checked retry.
It cannot publish the destination head.

Only this verified closed image can enter publication. Object storage and any
closed-image WAL are installed first and synced; a remaining nonempty rollback
journal refuses. The process-local shared-memory cache is not copied. The final
`authority.fsqlite` is installed by a no-replace hard link **last**. A fresh node
open at the final path verifies the same head, selection and bytes before its
shutdown and success receipt. This avoids silently dropping a WAL merely because
close was successful.

Repeated reads are an explicit tradeoff for bounded memory and detecting changed
inputs without trusting an earlier pass. Export reads back its staged file;
restore uses a raw checksum pass, an initial decoder pass, graph validation,
installation, quarantine-reopen verification, and final-reopen verification.
No throughput, RPO/RTO, or peak-RSS benchmark claim is made from this design.

No archive-controlled host paths are interpreted. Parent directories must be
trusted and stable, and the reserved target/quarantine must not be concurrently
opened or modified. This is not hostile-same-UID filesystem containment. The
existing object-fabric writer owns per-object placement/durability semantics;
these commands do not establish a new cross-filesystem durability profile.

Failures leave the reserved restore directory for investigation. Before head
publication, the public root has no authority database. Failures after the head
link explicitly report that authority is visible, and never delete the target
or pretend the operation rolled back. A dropped preparation does not publish.
The public root is not routed automatically, even after successful verification.

## Transport layout: FGSRC001

All lengths/counts use unsigned big-endian 64-bit fields. The transport has no
archive paths, compression, relative offsets or alternate encodings:

```
8 bytes     literal FGSRC001
16 bytes    tenant ID
16 bytes    repository ID
16 bytes    repository incarnation ID
1 byte      native format: 1 = SHA-1, 2 = SHA-256
8 bytes     authority bundle byte length
N bytes     existing canonical ExportBundle encoding (unchanged)
8 bytes     object count
repeated in strictly increasing native-ID order:
  20/32 bytes native object ID, width fixed by format
  1 byte      kind: 1 commit, 2 tree, 3 blob, 4 tag
  8 bytes     payload byte length
  32 bytes    original independent payload commitment
  N bytes     exact payload
EOF           required; no suffix permitted
```

Streaming does not change this layout. The original buffered encoder and decoder
remain test-only compatibility oracles, and tests compare exact emitted bytes
in both hash domains. Existing small FGSRC001 archives are readable. Older
binaries still refuse archives exceeding their former 64 MiB envelope; the
unchanged format does not imply that every historical implementation supports
the newer resource profile. The blob ceiling changes no wire bytes: newer
binaries read large blob records only when the operator explicitly selects a
sufficient `--max-blob-bytes` value. Commit/tree/tag limits remain separate.
Likewise, `--max-objects` changes only the accepted inventory profile, not the
encoded count, object ordering, native identities or archive checksum rules.
Older binaries and the default profile continue to refuse larger inventories.

The transport is intentionally not a `CanonicalBody`. Host file locations and
these transport bytes never replace the existing canonical authority, object,
closure, repository or transaction identities.

## Verification status and commands

The implementation and tests were authored with source/API review, but Rust
compilation and execution were unavailable in the editing environment. No Rust
pass, conformance, crash-matrix, or production-readiness claim is made here.

```sh
cargo test --locked -p fgit-node --lib source_retrieval::backup::
cargo test --locked -p fgit-node --test repository_backup_command
cargo test --locked -p fgit-node --test repository_backup_large
```

Unit regressions cover both native domains, every truncation, unsupported format,
length/count bounds, independent native/strong commitment damage, cancellation,
exact snapshot joins, checksum gating, no-replace publication, closed-image WAL
ordering, and the pre-head interruption boundary. Streaming regressions add
partial/interrupted reads and writes, failed flushes, poisoned codecs, exact
byte budgets, changed-but-individually-valid records, unchanged trust pins,
path replacement, and deadlines shared across passes.

The original process/node integration case removes its entire isolated source,
restores from the archive alone, checks deleted-branch history and omitted
physical residue, and publishes a new branch after restore. Its refusal twin
removes a record while keeping valid framing and a recomputed trusted test
checksum; the final destination head must remain absent. The added large-source
case writes three 24 MiB SHA-256 blobs, exports/restores from disk after removing
the isolated source, and requires explicit 64 MiB budgets to refuse without a
published backup or a created restore root. These Rust scenarios are authored,
not executed results. Tests using opaque filesystem fixtures demonstrate file
ordering only, not FrankenSQLite semantics; the process integration owns the
real-engine claim when executed.
