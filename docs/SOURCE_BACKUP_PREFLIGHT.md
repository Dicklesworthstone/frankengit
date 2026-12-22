# Source backup preflight

`fg backup verify` checks a source recovery archive before committing
storage and time to payload restoration. It uses the existing source archive
reader, FrankenSQLite portable-import verifier, authority materializer and native
object graph audit. It does not substitute a second parser or a mock store.

```sh
frankengit backup verify source.fg /trusted/parent/new-verification-scratch \
  --trusted-local \
  --expected-sha256 <independently-saved-64-character-lowercase-checksum> \
  --verification-instance 991 \
  --max-archive-bytes 1073741824 --timeout-secs 300
```

In the default source-only profile, the archive is the only recovery input.
The original node and Git directory may
be unavailable. The scratch root must not exist, and its parent must be stable
and trusted. The instance identifier is a fresh positive SQL-range identifier,
not the source store's identifier. There is no resume or overwrite mode.

## What is checked

The original checksum is checked before decoding the authority transport or
creating scratch state. Framing, exact EOF, sorted native identities and original
independent payload commitments are checked on the same open archive. Every
later pass rechecks that pin, so pathname replacement cannot switch the input and
in-place changes cannot pass as the original file.

Only bounded authority metadata is imported into
`<scratch>/.verify-quarantine`. The real backend checks the portable image and
remints local CAS tokens; exact source head key, bytes and generation are retained.
The node authenticates that head, materializes its selected refs and cumulative
object closure, and checks the archive's exact inventory and required-kind graph
against those canonical selections. A valid checksum over an archive that omits
an authority-selected object is not sufficient.

Preflight is a third mode of the same graph routine used to install objects and
read them back during restore. It calls neither payload placement nor final
publication. No `authority.fsqlite` is installed at the scratch root, no restore
intent is created, and no routing or outbox effects are activated.

### Optional LFS preflight

Add `--lfs-archive FILE --expected-lfs-sha256 HASH` together to verify the native
LFS companion. Its independent checksum, exact original source identity and
complete pointer-selected inventory must match the source archive before scratch
creation. The source `--expected-sha256` remains required. LFS payloads are
streamed and checked without creating payload custody or installing them into
the scratch root. A signed source approval, when supplied, does not sign the
companion; its separate pin and native Git pointer binding remain required.
All passes share the invocation's deadline, and each archive must fit the
selected archive-byte bound. See the complete
[optional LFS workflow](REPOSITORY_SOURCE_BACKUP.md#optional-git-lfs-companion)
for commands, separate payload limits and receipt scope.

## Bounds, cleanup and outcome

All passes share one cooperative deadline. The archive ceiling defaults to
1 GiB and `--max-archive-bytes` permits at most 1 TiB. Blob payloads default to
32 MiB each; `--max-blob-bytes` explicitly selects a value from 1 byte through
1 TiB. A larger archive ceiling does not enlarge the blob ceiling. Commit, tree
and tag bodies retain their separate 32 MiB limit, as do the existing authority
metadata, inventory, reference and edge bounds.

Blob payloads are hashed and audited in bounded chunks without a blob-sized
buffer. Metadata object parsing retains a bounded reusable buffer. Git payloads
are not copied into scratch storage, including blobs larger than 32 MiB.
Metadata backend/runtime limits can refuse earlier than the archive-byte
ceiling. Use the same explicit blob profile for later restore; preflight does
not change restore defaults.

Success requires explicit store/node closure and removal of the scratch tree.
The JSON receipt is then emitted and flushed. Exit 0 means complete preflight and
cleanup; exit 2 includes invalid inputs, incomplete verification, cleanup failure
and output failure. Output failure after success names the verified/cleaned state.
A failure after scratch creation retains that private tree for diagnosis and
never grants permission to reuse it. Existing directories are never removed.

The receipt deliberately distinguishes verified source inputs from a completed
restore: destination disk readback, newest-checkpoint selection, signatures,
external artifacts, routing and permission to replay external effects are NOT
established. A later restore must reverify the archive and its actual destination.

This is a bounded implementation slice related to
`frankengit-root-doctrine-x2mv.4.11`; it does not close that bead or establish a
release gate. The normative authority/root-last rules remain in
[NORMATIVE_PROTOCOL_CONTRACTS.md](NORMATIVE_PROTOCOL_CONTRACTS.md).


## One recovery implementation in the main executable

`fg backup export`, `fg backup verify` and `fg backup restore` call the shared
`fgit_node::source_retrieval::backup::run` host adapter directly. Installing `fg`
is sufficient; no backup helper executable or foreign Git engine is launched.
`fg-repository-backup` remains a compatible alternate executable with the same
arguments, JSON receipts, refusal rules and root-last publication behavior.

The adapter owns its runtime lifecycle and must not be called inside an existing
node request. Source archive transport, canonical schemas, checksums, token
reminting, original object commitments and resume-intent bytes are unchanged.
Only explicit `restore` can publish a new destination. `verify` has no resume
mode, and no successful preflight grants permission to skip restore validation.

The implementation and its tests live under
`crates/fgit-node/src/source_retrieval/backup/`. Unit tests compile once in the
owning library, where they can exercise private checkpoint helpers without
exposing authority internals. The compatibility executable delegates to that
same library and is exercised by the process-based command tests. Run:

```sh
cargo test -p fgit-node --lib source_retrieval::backup::
cargo test -p fgit-node --test repository_backup_command
```

The native primary-command campaign uses a prebuilt `fg` only (stock Git builds
its deterministic fixture, never implements recovery). It removes the original
source, verifies/restores the archive, recovers the original transaction, admits
new branch work, and requires an old resume to refuse without rewinding it:

```sh
FG_BIN=/absolute/path/to/fg bash scripts/e2e/suites/recovery/source_backup_preflight.sh
```

The campaign requires both SHA-1 and SHA-256, explicit refusal/permitted twins,
no-overwrite export, pre-publication checksum/budget refusals and cleanup. Its
source is not an execution certificate; record the binary/source revision and
actual result when running it.
