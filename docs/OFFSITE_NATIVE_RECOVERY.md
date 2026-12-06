# Offsite acquisition through signed native recovery

Related bead: `frankengit-root-doctrine-x2mv.4.21` remains partial.
Selected local-companion integration: `frankengit-srxn`.
Comprehensive plan sections 21.3, 21.6 and 21.8 require verified recovery materials,
independently retained checkpoint constraints, and a native restore boundary.

`recover_repository_backup.mjs` connects the existing HTTPS downloader and local
replica publisher to the existing signed native backup adapter. One existing
checkpoint witness remains exclusively owned across acquisition, native preflight,
restore/resume, socket and child drain, and control-file cleanup. The operator
neither parses a native archive nor implements a competing authority store.
A downloaded or cached file is never by itself permission to restore a repository.

## Restore from an explicit offsite source

Initialize the independent witness separately through
`scripts/repository_backup_witness.mjs init`. Choose an existing private cache
and stable, owner-controlled parent directories for the new native destination
and its separate approval record. Keep the Ed25519 key and original signed
approval independent of the source URL file and the cache.

```sh
node scripts/recover_repository_backup.mjs restore \
  --cache-directory /private/recovery-cache \
  --sources /private/backup-source-urls.json \
  --approval /independent/repository.approval.json \
  --trust-key /independent/operator-ed25519.pub \
  --witness /independent/checkpoint-witness \
  --fg /absolute/path/to/fg --trusted-local --verification-instance 11 \
  --tenant-id "$TENANT_ID" --repository-id "$REPOSITORY_ID" \
  --incarnation-id "$INCARNATION_ID" --object-format sha256 \
  --minimum-head-generation "$MINIMUM_GENERATION" \
  --destination /private/restored-repository --destination-instance 12 \
  --approval-record /private/native-restore-approval.json \
  --max-archive-bytes 1073741824 --max-acquisition-bytes 4294967296 \
  --timeout-secs 300 --progress-json
```

The source file has the same bounded private JSON-array format as
[SIGNED_BACKUP_HTTPS_ACQUISITION.md](SIGNED_BACKUP_HTTPS_ACQUISITION.md).
The existing downloader enforces TLS verification, explicit mirror preference,
exact signed content, protocol refusals, URL redaction and bounded transfer.
An optional `--ca-file` supplies an independently trusted private-service CA.
Raw signed URLs are never command arguments or diagnostic fields.

Use `verify` instead of `restore`, omitting `--destination`,
`--destination-instance`, `--approval-record` and `--resume`, to execute native
signed preflight only. The cache can be populated in either mode. The native
`fg backup verify` command owns its verification scratch, and the existing
adapter validates the exact signed identity and the complete native receipt.
`verify` never submits a native restore.

## Include an independently retained LFS companion

Add both flags when recovering the signed source together with its LFS payloads:

```sh
--lfs-archive /independent/repository.fglfs \
--expected-lfs-sha256 "$ORIGINAL_LFS_SHA256"
```

These flags work with `verify` and `restore`, and with HTTPS, local-copy,
reconstructed or cached source acquisition. The companion is an explicit local
read-only input, kept separate from the source cache, witness, native destination,
approval record and original control files. The recovery command does not download,
reconstruct, publish into the cache or remove this companion. The existing paired
acquisition tools can prepare it separately before recovery.

To download and restore both artifacts in one command, place these options beside
the selected approval or inside its `--candidate` group.

```sh
--sources /private/archive-urls.json --lfs-sources /private/lfs-urls.json \
--expected-lfs-sha256 "$ORIGINAL_LFS_SHA256" --expected-lfs-bytes "$ORIGINAL_LFS_BYTES"
```

Supply the companion checksum and exact byte length retained at export. Each
owner-private URL file lists that component's approved HTTPS mirrors. Recovery
selects the witnessed checkpoint first. If either body is absent from the cache,
the paired downloader stages both artifacts in quarantine, verifies them together
against the selected source with `fg backup verify`, and publishes by content
address before the normal signed restore preflight. Existing conflicting files
cause refusal and retain their contents. With both cached artifacts present,
the same command can resume using the original checkpoint after the URL files
and private CA expire or disappear. The native verification and restore inventory
limits also apply during paired publication.

For a paired cache produced by `download_repository_backup.mjs` or
`replicate_repository_backup_native.mjs`, use only
`--cached-lfs-sha256 HEX` on the selected candidate. Supply the independently
retained companion digest. Recovery opens the exact `lfs-sha256-HEX.fglf`
entry in `--cache-directory`, checks the bytes under the normal archive limit,
and passes them to the same signed native preflight and restore. An intact cache
supports offline recovery after the remote URL capabilities expire. Supply the
same digest for a resumed restore. A missing, corrupt or mismatched companion
stops recovery at the selected checkpoint.

The checksum is an independent equality constraint, not authority to add arbitrary
LFS objects. The existing signed approval authenticates the source archive. Native
preflight derives that source's exact LFS inventory and verifies the complete
source/companion pair before native restore may publish. Its validated receipt
includes `lfs_companion` and `lfs_payloads_verified` or `lfs_payloads_restored`.

For explicit highest-checkpoint selection, put the companion flags inside the
corresponding `--candidate APPROVAL_FILE` group, along with that candidate's source
acquisition flags. Every supplied approval authenticates before selection. Only the
selected candidate's companion path or parent is resolved; unavailable companions
belonging to losing candidates are never opened. A missing, oversized, corrupt or
mismatched selected companion fails closed after the higher signed source has been
retained by the witness. It never triggers a lower checkpoint or a different
candidate's companion. An exact source pin can select an equivalent highest
approval serialization, but cannot override newer retained evidence.

## Native handoff and retained trust

All options, policy fields and paths are snapshotted before the first await.
Every native integer and operation choice is validated before file/network work;
the actual content-addressed cache paths then enter the complete existing native
option validator before remote acquisition. No dummy paths or guessed native
receipts stand in for validation.

The independently supplied approval is inspected and its signed observation is
retained before freshness, archive-size, cache or remote-availability checks.
Expired, unavailable and oversized higher checkpoints remain constraining after
failure. Invalid signatures do not become observations. The witness must require
the exact retained statement; equal-generation conflicts and a weaker retained
minimum cannot be bypassed by cache reuse or by `--resume`.

The original approval digest and independent trusted-key ID are passed as equality
pins to both the acquisition/publisher and the native adapter. Another valid
approval cannot retarget the native call after acquisition. The adapter reopens
and authenticates the acquired bytes, stages the original signed controls, runs
native verification, records the exact restore intent, and invokes native restore
only after its preflight. Native signed checks, source commitments, authority
publication, exact resume and receipt validation remain native responsibilities.
No native failure triggers a different mirror, checkpoint or automatic native retry.

Lexical and resolved physical paths separate the witness, cache, native
destination and approval record from one another and from original input/control
files, the optional LFS companion and the native executable. Companion hard-link
aliases to original controls and any supplied approval are also refused. The cache
directory remains open and its identity is checked across phases. Parent redirection and cache-directory replacement are
rechecked after trusted observers. This detects observed changes, not malicious
same-user writes between arbitrary filesystem operations: stable owner-controlled
ancestors and a trusted executable remain requirements.

## Offline continuation and exact resume

A correctly named cached archive is reauthenticated and synchronized through the
existing replica publisher, not accepted on filename or existence. A missing
cached approval can be published from the original independently signed envelope
after the archive bytes verify. Wrong bytes, unsafe permissions, symlinks or
conflicting cached approvals refuse. They never authorize overwriting the cache
or silently downloading a replacement over conflicting files.

A cache hit does not read the URL or TLS-CA file and opens no network connection.
These flags may be omitted entirely when the acquired archive remains available.
The independent approval, Ed25519 key and witness are still required. The operation
can therefore continue after signed URLs expire or their files are removed.
Nonexistent paths explicitly left in the command must still have stable existing
parents for physical separation checks.

After an interrupted native restore, repeat the original destination, destination
instance, approval record and policy, adding:

```sh
--resume --checkpoint "$ORIGINAL_APPROVAL_SHA256" "$ORIGINAL_TRUSTED_KEY_ID"
```

Take the pins from the original complete/partial receipt or the
`checkpoint_pinned` progress record. The existing native approval record must
match exactly: version 2 for source-only recovery, version 3 when a companion is
included. Paired resume requires the original companion bytes and checksum as well
as the original source pins; omitting the companion or substituting other bytes is
not a resume. The local companion remains required even when source acquisition is
fully offline. Neither destination changes nor re-signed input are a resume.
A repeated native command is an explicit original-intent resume, not an inferred
rollback or a new-key retry. The native adapter still runs preflight and verifies
its `already_published` result. The operator adds no second restore engine or
parallel persistent job database.

If no native restore was attempted and no approval record exists, a fresh restore
can consume the verified cache. A cache miss requires an explicit HTTPS, local-copy
or repair source plan; there is no directory listing, remote discovery or trust in
an abandoned partial download. Selection considers the supplied approvals and
independently retained observations. It cannot reveal newer checkpoints the
operator has never observed.

## Failure, drain and result delivery

A confirmed acquisition is recorded before calling a progress observer or native
preflight. Errors retain the original checkpoint, expected candidate, acquisition
receipt, phase, native state and available native completion information. Failed
native restore may have published: inspect `state`, the native approval record and
the native resume result instead of deleting the destination.

Exit **0** means the requested native operation completed and its report was
delivered. Exit **1** means refusal, interruption or uncertainty; it is not rollback.
Exit **4** means native completion was observed but local cleanup or report delivery
failed. `completed_result` or `native_receipt` retains that knowledge. The result
includes `native` (the existing adapter's validated receipt), `acquisition`,
`checkpoint`, `candidate`, and `recovery_witness`. A completed acquisition alone
never qualifies for exit 4 or native completion.

With `--progress-json`, at most six redacted phase records are written to stderr.
A broken progress channel refuses further work. A broken final stdout channel
retains the completed result through the error protocol when stderr is available.
SIGTERM/SIGINT request the existing network and child drain. The witness lease is
released only after those owners and local resources settle. A SIGKILL or failed
child containment can leave the witness lease blocking; no lock stealing, PID-age
heuristic, reset or deletion of unknown children is introduced. A killed parent is
not proof that remote work or a separately grouped native child has stopped.

## Bounds and verification scope

The per-archive limit (default 1 GiB, maximum 1 TiB) remains distinct from the
acquisition payload limit (default four times the archive limit, or seven times when paired HTTPS acquisition is enabled, maximum 19 TiB).
The per-archive limit applies independently to the source and local LFS companion.
The acquisition limit covers the existing downloader/publisher or cache publisher only. For
a healthy N-byte source, fresh acquisition uses 4N payload work; verified cached
reuse uses 2N. Companion hashing, native preflight and restore retain their existing
limits and are **not** included in acquisition read accounting. One monotonic
cooperative deadline covers the whole operation; child drain retains the process owner's
separate bounded shutdown phase. Filesystem calls, trusted observers and output
consumers must themselves make progress; they are not forcibly preempted.

Run focused verification:

```sh
node --test --test-concurrency=1 \
  scripts/tests/repository-backup-recovery.test.mjs \
  scripts/tests/repository-backup-recovery-cli.test.mjs \
  scripts/tests/repository-backup-recovery-lfs.test.mjs \
  scripts/tests/repository-backup-download.test.mjs \
  scripts/tests/repository-backup-download-cli.test.mjs \
  scripts/tests/repository-backup-replication.test.mjs
```

Tests use actual TLS, Ed25519 signatures, files and reaped command/child processes.
The executable native-schema peer is explicitly **not fg** and does not parse
native archives or implement authority. Its companion oracle uses an opaque
test-only source marker, not an FGLF inventory implementation. Its output directory
is labelled as a fixture, not a restored repository. Tests establish operator composition, exact bindings,
owned lifetimes and preservation of observed results; they do not establish Rust
compilation, native Git/forge restore, actual authorization/CAS, full-workspace
acceptance, public-provider interoperability, hardware power-loss behavior,
independent failure domains or complete capsule recovery. The native receipt's
existing `authority_and_selected_git_objects` scope remains unchanged; routing,
external effects and complete capsule restoration are not claimed.
