# Sign a current recovery backup composed with an older donor

The operator's `export-sign` command can use an independently pinned native
source backup to recover selected Git bytes while preserving the current
repository's authority, refs, forge state and retained outcomes. It can also
include the current snapshot's exact LFS companion.

This composes the existing native donor reader with export, independent native
verification and detached approval. The operator does not decode the donor,
construct repository state, repair live object placements, or infer provenance
from a checksum file found beside the archive.

## Select explicit inputs

The donor's SHA-256 must come from an independently retained backup record or
approval. The identity and head generation below describe the **current**
repository being recovered, not the older donor. Both verification instances
are explicit positive SQL integers; the native donor preflight also refuses
reuse of the donor's original store instance.

Use existing private parent directories and new output and scratch names:

```sh
node scripts/attest_repository_backup.mjs export-sign \
  /private/damaged-node /private/recovery/current.fgit /private/recovery/current.approval \
  --fg "$FG" --trusted-local --verification-instance 992 \
  --private-key /private/backup-signing.pem \
  --tenant-id "$TENANT" --repository-id "$REPOSITORY" \
  --incarnation-id "$INCARNATION" --object-format sha256 \
  --head-generation "$CURRENT_HEAD_GENERATION" \
  --donor-backup /private/history/older.fgit \
  --donor-sha256 "$INDEPENDENTLY_RETAINED_DONOR_SHA256" \
  --donor-scratch /private/recovery/new-donor-verification \
  --donor-verification-instance 991 \
  --lfs-root /private/current-lfs --lfs-output /private/recovery/current.lfs
```

Omit both LFS flags for a source-only recovery. All four required donor flags
must appear together. `--donor-max-ancestry-hops` defaults to 4096 and permits
an explicit bound through 65536; exceeding it refuses rather than increasing
the budget or accepting a merely older generation.

The native archive reader proves that the donor's exact head is an ancestor of
the captured current authority head in the same tenant, repository,
incarnation and Git hash domain. Current selected Git objects absent from the
donor must remain available locally. The LFS inventory comes from the final
graph-verified current archive, including donor-supplied historical pointers
and any newer current-only pointers. A donor pointer does not replace a missing
LFS payload: the selected payload must exist in the specified LFS custody root.

## Verification and signing order

The operator first checks namespace separation, rejects donor aliases of the
private signing key, and streams the donor against the independent checksum.
Native export then verifies the donor, current authority, composed source graph
and optional exact LFS set. The operator requires the native donor receipt to
match the requested pin and validates the counts, ancestry bound, head identity
format and explicit statement that live objects were not repaired.

The resulting source archive and optional companion are independently verified
through ordinary native `backup verify`. That second verification receives the
new source and companion, not the old donor. Only afterward does the operator
read the private signing key and sign the exact verified source bytes. A final
signing pass must match the independent verification.

The existing Ed25519 DSSE statement is unchanged: it signs the source archive.
Donor provenance is an operation receipt, not a new signed statement field.
The LFS companion retains its separate whole-file pin and exact source-pointer
verification. Keep the approval, trust policy and companion checksum
independently. The result reports `donor_backup`, and paired results retain
`lfs_companion_signed: false`.

## Custody, interruption and retry

Donor, scratch and all three possible outputs must be mutually separate and
outside the live source and LFS roots. Read-only LFS custody may itself reside
inside the node, as it does after a paired restore. Output parents and the
donor scratch parent must be private to the operator. Existing outputs or
scratch refuse; a later operation never recursively deletes or reuses unknown
verification state.

Native publication remains companion first and source second. Approval is a
third publication. Interruption can therefore leave a companion, an unsigned
source/companion pair, or an already visible approval. These are retained for
inspection. Errors report archive publication state and the requested donor
scratch path; they never trigger a blind export retry. A success receipt with
unexpected retained donor-verification custody is refused before signing.

One deadline spans donor hashing, native export, independent verification and
signing. `--max-archive-bytes` bounds each archive independently, not aggregate
I/O across repeated verification passes. The native object, graph, ancestry and
per-payload bounds remain in effect.

After inspecting a retained current pair, use the existing explicit
`verify-sign` operation to approve it. Restore uses the ordinary signed source
recovery path with the separately pinned companion. The donor is not required
to verify or restore the completed current backup.

See [native donor export](DONOR_BACKUP_EXPORT.md),
[paired LFS recovery](PAIRED_LFS_BACKUP_RECOVERY.md), and
[repository source recovery](REPOSITORY_SOURCE_BACKUP.md). This operation
does not activate serving, restore deployment credentials, implement in-place
repair, or establish a complete site-loss recovery guarantee.

## Focused validation

```sh
node --test --test-concurrency=2 \
  scripts/tests/repository-backup-export.test.mjs \
  scripts/tests/repository-backup-export-lfs.test.mjs \
  scripts/tests/repository-backup-export-donor.test.mjs
```

The donor operator tests exercise real files, owned child processes and Ed25519
signatures with explicitly simulated native protocol peers. They are not native
archive-engine execution evidence. The separate Rust donor/LFS tests exercise
real archive construction, corrupt historical pointers, newer forge/LFS state,
independent restore, cancellation and namespace substitution.
