# Recover from damaged backup replicas

Related bead: `frankengit-root-doctrine-x2mv.4.21` remains partial.
This extends [offsite/native recovery](OFFSITE_NATIVE_RECOVERY.md) with explicit
local and HTTPS reconstruction under the same retained checkpoint witness and native trust
boundary. It does not implement another Git engine, archive parser or authority.

## Select reconstruction explicitly

Use the existing recovery command, replacing HTTPS sources with a chunk catalog
and 1..64 explicit damaged or truncated copies:

```sh
node scripts/recover_repository_backup.mjs verify \
  --cache-directory /private/recovery-cache \
  --repair-catalog /independent/repository.chunks \
  --repair-replica /damaged/copy-a.fgbackup \
  --repair-replica /damaged/copy-b.fgbackup \
  --approval /independent/repository.approval.json \
  --trust-key /independent/operator-ed25519.pub \
  --witness /independent/checkpoint-witness \
  --fg /absolute/path/to/fg --trusted-local --verification-instance 11 \
  --tenant-id "$TENANT_ID" --repository-id "$REPOSITORY_ID" \
  --incarnation-id "$INCARNATION_ID" --object-format sha256 \
  --minimum-head-generation "$MINIMUM_GENERATION" \
  --max-archive-bytes 1073741824 --max-acquisition-bytes 6442450944
```

For `restore`, additionally supply the explicit destination, destination instance
and separate approval record described in the linked recovery guide. Native
preflight always precedes restore. Neither native failure nor missing repair
material triggers an automatic network fallback or another checkpoint selection.
Use `--sources` for whole-file downloads. Use `--repair-sources` when the
source archive must be assembled from ranges.

## Recover from damaged HTTPS replicas

With a retained catalog and copies in remote object storage, replace the repeated
`--repair-replica` flags in the command above with
`--repair-sources /private/source-mirrors.json`. The file is an owner-private
JSON array of 1 to 16 HTTPS URLs in preference order. Supply `--ca-file`
when the endpoints use an independent private CA. Keep signed URL query strings
in the private file. Receipts identify each endpoint by a digest.

For each catalog chunk, recovery requests the exact inclusive byte range. The
server must return HTTP 206, one matching `Content-Range`, and the exact `Content-Length` with identity
encoding. A truncated mirror can supply complete chunks inside its reported
length. When a requested chunk extends past its end, recovery tries the next
listed mirror. Recovery
can take the first chunk from one damaged copy and the next chunk from another.
Each chunk must match its catalog digest, then the assembled archive must match
the digest and length in the signed checkpoint. Bytes read from unsuccessful
attempts count against the same acquisition allowance. HTTPS source repair alone
defaults to five times the individual archive bound.

For a damaged offsite LFS companion, supply `--lfs-repair-catalog`,
`--lfs-repair-sources /private/companion-mirrors.json`, `--expected-lfs-bytes`
and `--expected-lfs-sha256`. The two artifacts can use different mirrors or one
can use local copies. A successful paired restore can resume with the same
checkpoint after both endpoint lists go offline.

## Original commitments and bounded work

Generate the catalog with `catalogRepositoryBackupChunks` in
`scripts/lib/repository-backup-chunks.mjs` while an intact approved archive exists.
It supplies fixed 4 MiB chunk hints, not authority or erasure-coding redundancy.
Every chunk must survive in a supplied copy. A missing, invalid or irrecoverable
catalog/range refuses rather than inventing data. The full reconstructed result
must match the original independently signed digest and length, even when a
forged catalog is internally self-consistent.

The reconstructor writes only owned quarantine and a create-only cache output.
The existing replica publisher reauthenticates and synchronizes the result before
publishing original approval bytes; native signed checks then remain mandatory.
Original copies and conflicting cache files are never overwritten or deleted.
The witness, cache, native outputs, controls and fragment inputs must satisfy the
existing lexical/physical separation and stable owner-controlled-parent rules.

One acquisition budget covers successful and failed fragment reads, complete
readback and cache publication. An N-byte archive needs at least 4N payload work;
failed probes need additional allowance. Publication work is reserved before
staging. Catalog/control reads are separately bounded; native-engine reads retain
their native limits. Replica paths are unique, canonical and bounded to 256 KiB.

## Interruption and exact continuation

A completed reconstruction is retained in `recovery.reconstruction` before later
observers or native work. Unrecoverable-range errors expose the chunk index and
bounded source diagnostics. Reconstruction alone is never native completion.
SIGTERM drains owned work; SIGKILL can leave quarantine and a blocking witness
lease. No lock stealing, reset or deletion of another process's scratch occurs.

An authenticated cache hit skips repair and network reads. The fragment/catalog
arguments can be omitted on explicit offline continuation. You can also repeat
the original repair arguments after a donor volume has been unmounted. Recovery
uses the verified cache, or reads intact chunks from the surviving named donors
if the cache is empty. A missing donor contributes no bytes.

After authenticating the approval, recovery records its signed generation in
the witness before inspecting the selected acquisition paths. An unreadable
donor, URL list or TLS CA file can stop this attempt, but the recorded generation
still constrains a later attempt with an older backup.

Native `--resume` still requires the original checkpoint equality pins, destination, policy and
version-2 approval record. Exit 4 remains reserved for observed native completion
followed by local cleanup/output failure; other refusals/uncertainty use exit 1.

## Focused verification

```sh
node --test --test-concurrency=1 \
  scripts/tests/repository-backup-recovery-range.test.mjs \
  scripts/tests/repository-backup-recovery-repair.test.mjs \
  scripts/tests/repository-backup-recovery-repair-cli.test.mjs \
  scripts/tests/repository-backup-recovery.test.mjs \
  scripts/tests/repository-backup-recovery-cli.test.mjs
```

Tests use real files, Ed25519 signatures, subprocesses and signals, but their
native executable is explicitly a schema fixture, not Rust `fg`. Opaque payloads
are not native archives. These tests do not establish native authority/forge
restoration, Rust compilation, full-workspace acceptance or power-loss survival.

## Restore when every Git LFS companion copy is damaged

Retain the independently recorded LFS byte count and SHA-256 with the original
signed Git checkpoint. Before damage, use the [companion catalog command](BACKUP_CHUNK_RECONSTRUCTION.md#recover-a-damaged-git-lfs-companion)
to catalog a healthy companion. Add these options to the normal witnessed
`recover_repository_backup.mjs verify` or `restore` command.

```bash
--lfs-repair-catalog /private/lfs.catalog \
--lfs-repair-replica /disk-a/checkpoint.fglf \
--lfs-repair-replica /disk-b/checkpoint.fglf \
--expected-lfs-bytes "$LFS_BYTES" --expected-lfs-sha256 "$LFS_SHA256"
```

The signed Git archive can come from the cache, whole local copies, HTTPS, or
its own chunk reconstruction. A candidate's LFS inputs belong to that candidate.
Once the witness has retained the highest signed checkpoint, the operator
acquires the selected source and assembles the companion's surviving 4 MiB
ranges on a cache miss. It checks the full output against both independent
pins before durable publication under its content-addressed cache name.
Native preflight then checks the recovered LFS payloads against the signed Git
source. Restore uses the same checked pair.

One deadline and one acquisition byte allowance cover both artifacts. On an LFS
cache miss, the operator reserves at least two companion lengths for incoming
chunks and the final disk readback. Reads of corrupt chunks and all source
acquisition passes also count. `--max-acquisition-bytes` defaults to eight times
the individual archive bound when a companion repair plan is present. The receipt
reports the combined payload bytes read, the source acquisition mode and
`lfs_mode` (`reconstructed` or `cached`). Native preflight and restore have
their own archive and inventory limits.

A failed companion reconstruction can leave an already authenticated source
archive in the cache. On explicit retry the operator authenticates that cached
source again. A successful companion can be reused after the original damaged
copies or catalog disappear. A conflicting file at the expected cache name
causes refusal. Resume still requires the original checkpoint and destination.
