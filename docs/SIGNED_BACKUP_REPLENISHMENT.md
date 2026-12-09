# Signed backup redundancy replenishment

Related bead: `frankengit-root-doctrine-x2mv.4.21` (partial, not closed).
Comprehensive plan: §20.6 (scrub evidence), §21.6 (verified recovery materials),
§21.8 (independently controlled recovery copies).

[Scrubbing](SIGNED_BACKUP_SCRUB.md) detects damaged copies. Replenishment creates
replacement copies in explicitly selected private directories using the existing
[replica publisher](SIGNED_BACKUP_REPLICA_PUBLICATION.md). It does not overwrite
or delete the damaged originals, repair canonical object-fabric placement,
re-sign an archive, or change repository authority or routing. Paired LFS
publication runs the configured native verifier.
A conflict at an existing content-addressed output refuses: nominate a fresh
location instead of expecting automatic destructive repair.

## One command, one signed checkpoint

```sh
node scripts/replenish_repository_backups.mjs \
  --candidate /source/repository.backup /source/repository.approval \
  --replica-directory /backup-a/repository \
  --replica-directory /backup-b/repository \
  --trust-key /trusted/operator-ed25519.pub \
  --tenant-id "$TENANT_ID" --repository-id "$REPOSITORY_ID" \
  --incarnation-id "$INCARNATION_ID" --object-format sha256 \
  --minimum-head-generation "$MINIMUM_GENERATION" \
  --max-archive-bytes 1073741824 --max-total-read-bytes 9663676416 \
  --progress-json
```

All 1..16 destination directories must already exist, be owner-private, and
support no-follow opens, create-only hard links, file synchronization and
directory synchronization. Destination order is canonical, not caller order.
Aliased/nested directories and duplicate directory identities refuse before the
first publication. Open directory identities remain checked across the operation.
Place copies under independently controlled storage according to operator policy;
the implementation does not prove that two directories have independent failures.

All supplied approvals authenticate, and the highest uniquely signed checkpoint
is selected before any destination is written. Missing or corrupt payloads may
use another copy of that same signed statement, never an older checkpoint.
The exact selected envelope digest and independently trusted key ID are pinned
across every subsequent copy. Substituting another valid checkpoint, key or
serialization cannot retarget later copies. Each publication still performs
full signature, freshness, hash, length, readback and durability checks.

After publication, the complete output set is scrubbed again. Success requires
every destination's original approval bytes and a distinct authenticated file
at each location. Late corruption, changed approvals and hard-link aliases
cannot be hidden by an earlier successful publication receipt. This sequential
verification is not a simultaneous snapshot or a guarantee of future availability.
The original selected source must remain available until copying finishes;
previously completed output can be nominated explicitly as a retry's source.

## Replenish Git and LFS together

For a source checkpoint with a separate LFS archive, add the companion and
its independently retained SHA-256 to the same command:

```sh
--lfs-archive "$COMPANION" --expected-lfs-sha256 "$LFS_SHA256" \
--fg "$ABSOLUTE_FG" --verification-instance 42 --trusted-local
```

If the original companion export is gone, supply its independently retained
length and SHA-256 and nominate the surviving replica locations as candidates.
Use either this pair of flags or the explicit companion path above.

```sh
--candidate /vault/a/source.fgbackup /vault/a/checkpoint.approval \
--candidate /vault/b/source.fgbackup /vault/b/checkpoint.approval \
--expected-lfs-bytes "$LFS_BYTES" --expected-lfs-sha256 "$LFS_SHA256" \
--fg "$ABSOLUTE_FG" --verification-instance 42 --trusted-local
```

The selector authenticates each candidate's approval, chooses the highest unique
signed checkpoint, and looks for `lfs-sha256-<digest>.fglf` beside the archives
with that same signed statement. It can use the Git body from one vault and the
LFS body from the other, even when neither vault holds a complete pair. The
selection report records both donor paths. If every eligible companion is
missing or corrupt, replenishment stops before publishing. An older signed
checkpoint cannot supply the companion.

Each publisher verifies the signed Git checkpoint and its exact LFS snapshot
through the native verifier before it makes either file visible. Optional
`--max-objects` and `--max-blob-bytes` set the native inventory limits.
The original approval signs the Git archive. Retain the independent LFS digest
with the checkpoint pins and supply both again for a retry. The final scrub
re-reads both bodies in every destination and checks for distinct files across
the entire set. The receipt includes each destination's LFS path and the final
per-file observations. A conflict leaves existing files available for inspection.

For S source bytes, L companion bytes and D fresh destinations, a clean run
charges `S + D × (4S + 3L)` payload bytes for source selection, publication,
readback and final scrubbing when the operator supplies an explicit LFS path.
When selecting both donors, the clean cost is `S + L + D × (4S + 3L)`.
Corrupt donor reads count against the same budget. Once both donors are
selected, the full publication and final-scrub reservation must fit before
work starts at any destination. With an explicit path, the default budget is
`(1 + 7D) × archive ceiling` and the maximum is 176 TiB. With candidate
companions the default is `(2 + 7D) × archive ceiling` and the maximum is
240 TiB. Native preflight reads for each destination have
their own archive, inventory and deadline limits and are outside this meter.
Sealed v1 jobs retain their source-only intent.

## Partial completion and exact restart

Exit **0** returns one complete JSON report. Exit **1** is a refusal or incomplete
operation, not rollback: inspect `replenishment.completed_replicas`,
`active_destination`, the active publisher's `publication_state`, `replica`, and
cleanup information. The group is deliberately **not atomic**. Confirmed copies
are recorded before callbacks or the next destination begins and are never
removed to simulate rollback. Exact existing files are read back and synchronized
without rewriting their inode. Bad conflicting files are not replaced.

For a restart of the original intent, append:

```sh
--checkpoint "$ORIGINAL_APPROVAL_SHA256" "$ORIGINAL_TRUSTED_KEY_ID"
```

The two strings come from the original report's `checkpoint`, a partial error
report, or the `checkpoint_pinned` progress record. Pins only constrain intent;
they do not authorize untrusted/expired/below-floor input or bypass native checks.
Without a pin, a new invocation selects again from its supplied set. There is
no durable multi-destination job index or automatic discovery of old outputs.

`--progress-json` emits at most 17 milestone records on stderr: one checkpoint
pin before copying, followed by each confirmed destination. A broken progress
stream refuses further work. A broken final stdout stream retains the completed
result in the error protocol. Loss of either channel never proves non-publication.
SIGTERM/SIGINT request drain; a hard process kill can leave owned temporary files.
A subsequent invocation neither claims nor deletes that killed process's scratch.

## Independent retained checkpoint witness

Append `--witness DIRECTORY` to use an existing independently initialized
[checkpoint witness](RECOVERY_CHECKPOINT_WITNESS.md). Its exclusive lease spans
selection, copying, output scrubbing and owned descriptor cleanup. Higher or
conflicting signed observations remain constraining on subsequent runs, even
when their archive is unavailable. Missing/corrupt state and killed-owner leases
refuse; no reset, lock stealing, PID-age heuristic or unsigned fallback exists.

The witness must be physically separate from destinations, the independent key,
and the selected source/control files. Parent aliases are checked before backup publication
and again after observers. Stable, owner-controlled parents remain a requirement;
this is not containment against malicious same-user filesystem writers. The
witness records retained recovery evidence, not canonical repository authority
or proof of the newest checkpoint beyond the explicitly supplied/retained set.

## Bounded work and evidence

`--max-archive-bytes` limits one archive, at most 1 TiB. The separate total read
budget covers initial source selection, each publisher's source authentication,
copying, destination readback, and final output scrub. At most 64 source candidates
and 16 destinations are admitted. Source-only replenishment has a 128 TiB
aggregate ceiling.
Small control reads and bounded one-byte EOF probes have separate fixed bounds.
The source-only default is `(1 + 4 × destinations) × archive ceiling`.

After source selection, fresh-copy worst-case work for **all** targets and the
final scrub must fit before any target is staged, including on retries. For two
fresh destinations and a healthy N-byte source, exactly 9N payload bytes suffice;
9N−1 refuses before publication. Reusing both outputs actually reads 7N, but the
same conservative upfront reservation still applies. A corrupt source probe
adds its actual payload reads. A larger aggregate budget never raises a single
archive limit. One monotonic deadline spans the witness and every phase.
Trusted observers and pipe consumers must make progress; they are not preempted.

Run the focused tests:

```sh
node --test --test-concurrency=1 \
  scripts/tests/repository-backup-replication.test.mjs \
  scripts/tests/repository-backup-replenishment.test.mjs \
  scripts/tests/repository-backup-replenishment-cli.test.mjs
```

Tests use actual Node processes, filesystem operations, Ed25519 approvals,
retained witness state, SIGTERM and SIGKILL with child reaping, and exact restart
through the real CLI. Payloads are opaque test bytes, **not native `fg` archives**.
No Rust build, native archive/forge restore, whole-workspace gate, independent
failure-domain assurance, hardware-power-loss guarantee, global-currentness or
complete capsule recovery is established by these operator tests.

The separate `scripts/e2e/suites/operator/backup_jobs.sh` campaign joins the
shipped replenishment CLI to actual signed native archives in both Git hash
formats. After all original source paths disappear and one designated job output
is deliberately damaged, it replenishes fresh private locations from the intact
copy with exact approval/key pins. Wrong-pin and insufficient-budget attempts
must leave both fresh locations empty; permitted copies and exact retries must
retain original signed bytes and healthy file identities while preserving the
damaged original. A copy then enters the actual signed native restore adapter,
and separate Rust reads check exact Git bytes/IDs/modes and canonical issue
history. This campaign requires a separately qualified prebuilt `FG_BIN`, pinned
Node and sandboxed Git 2.54.0, and binds the native digest in its receipt. Local
copies and retained diagnostic originals do not establish destructive fault,
independent failure-domain, hardware-power-loss, HTTPS, full-capsule, independent
verification or full-workspace qualification.
