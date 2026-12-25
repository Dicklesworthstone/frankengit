# Single-Node Upgrade, Rollback, and Mixed-Version Recovery

This document defines the normative upgrade, rollback, and mixed-version recovery
contract for the single-node, single-tenant FrankenGit release profile
(`frankengit-root-doctrine-x2mv.4.62`, DoD item 14; exit test
`frankengit-epic-zy8q.14` / `CG2c`; storage-feature rollback guard
`frankengit-rollback-after-bulk-push-015yy`).

## 1. Plain-Language Operator Rollback Guide

**Always take a verified backup before upgrading `fg`.** Do not treat a binary
swap as a guaranteed in-place downgrade once the new binary has written to the
store.

### Keeping a merge reproducible across the default change

New preparations use `builtin-attributes-v1` when the algorithm is omitted.
Pin it explicitly in clients, compare it with the response and retain it with
the candidate. For a preparation made before the switch, use the following
selectors to reconstruct the legacy comparison.

| Caller | Legacy comparison |
| --- | --- |
| `fg merge prepare`, `fg merge resolve`, `fg queue prepare` | `--profile path-v1` |
| Pull and queue HTTP preparation, queue prefix, pull resolution | `profile=path-merge-v1` |
| MCP pull and queue preparation or pull resolution | `merge_profile: "path-merge-v1"` |
| Workflow merge watcher | `--merge-profile path` |
| Cherry-pick, revert and rebase | Keep the operation's required `profile`. Select `--merge-profile path-merge-v1` on the CLI or `merge_profile=path-merge-v1` over HTTP and MCP. |

Preparation is a read with no publication key. Repeating an old unpinned read
can select different rules. Reuse the original bundle for an existing review
or publication and retain the exact candidate, subject and idempotency key
for a retry. A lost reply leaves the outcome uncertain. Recover the original
request before starting another publication. Queue-prefix preparation IDs
and watcher configurations bind their profile, even when the resulting Git
tree is identical. Preserve that setting when resuming an existing run.

To check a specific pair of executables, run the merge smoke suite from
the checkout that matches the new executable.

```bash
FG_OLD_BIN=/path/to/old/fg FG_BIN=/path/to/new/fg \
  scripts/e2e/suites/smokes/merge_preparation.sh
```

The old executable initializes a temporary node, imports a history without
attributes and prepares a `path-v1` bundle. The new executable checks the
candidate, applies the original bundle and repeats the same publication.
The suite records the checkout revision and each binary digest in
`merge-attributes.ndjson`. Without `FG_OLD_BIN`, it tests only one executable.

### Which operations allow an in-place downgrade vs. require a backup restore

Each repository tracks post-baseline on-disk file formats in an authenticated
record (`<storage_root>/storage-features.v1`) written strictly **before** the
first file of that format becomes visible. Run `fg doctor <storage-root> <tenant> <repo>`
at any time to inspect the active `storage_features` and the
`oldest_supported_release` that can open the store directly.

- **In-place rollback still works** when `fg doctor` reports
  `storage_features=none` (only baseline loose objects and compatible canonical
  bodies were written since the upgrade, such as small pushes under 64 objects).
- **Rolling back to an older release requires restoring your pre-upgrade backup**
  after ANY of the following operations runs on the upgraded binary:
  1. **A push of 64 or more objects** (`SEGMENT_BATCH_MIN_OBJECTS`), which
     activates `batch-segments-v1` (`segments/<ns>/<digest>.seg`).
  2. **A `fg import` of 64 or more objects**, which also activates
     `batch-segments-v1`.
  3. **`fg compact --apply`**, which activates `compacted-generation-v1`
     (`compacted/<ns>/`).
  4. **Attaching a cross-repository deduplication pool** (`fg dedup`), which
     activates `dedup-pool-v1` (`dedup_pool_binding.fgdp`).

Any release containing the `storage-features.v1` check (`>= 0.1.0-rc1`) refuses
to open a store naming an unknown storage feature — for both reads and writes —
with exit `2`, the feature name, and the oldest release that understands it,
without modifying a single byte in the store. Pre-check builds (such as
`8f85a91ae`, `4254b6f8c`, and `fc7715ffc`) predate this record and **must not**
be pointed at a store that has written `batch-segments-v1`,
`compacted-generation-v1`, or `dedup-pool-v1` files: restore the pre-upgrade
backup instead.

### What happens to work done since the upgrade

Rolling back by restoring a pre-upgrade backup returns the repository to the
exact canonical state captured when that backup was taken. **Commits, refs,
issues, pull requests, and reviews published after the backup are NOT present in
the restored store.** Before switching back to the older binary, stop writers,
preserve the newer storage root aside (do not overwrite it in place), and export
any post-upgrade commits you need (for example via `git bundle create` or
`git push` to a mirror) so you can replay them after restoring.

### Restoring cleanly (exclude `index/`)

When restoring a storage copy for rollback:
1. Stop the running `fg` service so no process is writing to the store.
2. Move the newer storage root aside rather than deleting it until the rollback
   is verified.
3. Restore the pre-upgrade backup into place, **leaving out any copied `index/`
   directory** (its ownership marker is bound to the lock file's device and
   inode, so a copied `index/` is refused on startup; `fg` rebuilds derived
   indexes cleanly from canonical storage).
4. Start the older `fg` binary and verify with `fg doctor`, `fg fsck`, and a
   test `git clone`.

### Never let two different `fg` versions write to one store

Stop the running server before a different `fg` version starts on the same
store, and do not run commands of one version that write (`fg branch`,
`fg issue`, `fg token`, imports) beside a server of another.

Since `frankengit-fmpze`, one process at a time writes to the authority
database: each write transaction holds an exclusive lock on
`authority.fsqlite-write-gate.lock`. Processes of versions that have this lock
wait for each other, and `authority.fsqlite-write-queue.lock` makes them take
turns. A version without the lock ignores it, and two processes that write at
the same moment can then damage the database: `fsqlite 0.4.13` and older store
one row in two places, and the store can refuse every later read. Commands that
only read are not affected.

### Authority engine upgrade (`fsqlite 0.4.10` to `0.4.13`, `frankengit-checkpoint-log-sync-iq68j`)

Upgrading from a build carrying `fsqlite 0.4.10` to `fsqlite 0.4.13` (which
syncs `authority.fsqlite-wal` before the first checkpoint database page write)
was tested live on both SHA-1 and SHA-256 stores in
[`scripts/e2e/suites/recovery/checkpoint_log_sync.sh`](../scripts/e2e/suites/recovery/checkpoint_log_sync.sh):

- **Forward (`0.4.10` -> `0.4.13`):** An existing store initialized and written
  by a `0.4.10` binary opens in place under `0.4.13`, serves reads and passes
  `fg doctor`, and accepts subsequent pushes cleanly in both SHA-1 and SHA-256.
- **Reverse (`0.4.13` -> `0.4.10`):** When no post-baseline storage feature
  (`batch-segments-v1`, `compacted-generation-v1`, `dedup-pool-v1`) has
  activated, a cleanly closed `0.4.13` store reopened under the `0.4.10`
  baseline binary with `fg doctor` exit `0` and `fg at ... latest refs` exit `0`
  in both SHA-1 and SHA-256. However, **rolling back to `0.4.10` re-exposes the
  checkpoint WAL-sync power-cut bug** (checkpoints on `0.4.10` write database
  pages without syncing the WAL first). Always keep a pre-upgrade backup and
  prefer restoring or moving forward rather than running `0.4.10` in production.

## 2. Upgrade Classes for Canonical Bodies and Storage Features

Every canonical body in FrankenGit is framed with the `FGC1` envelope
([`crates/fgit-codec/src/wire.rs`](../crates/fgit-codec/src/wire.rs)) carrying an
explicit `(schema_family, schema_major, schema_minor)` triple:

- **Unknown `codec_major` or unknown `schema_major`** MUST fail closed with a
  typed codec refusal (`CodecRefusal::UnsupportedSchemaMajor` / exit `2`). No
  build may silently misread or reinterpret a future major version.
- **Higher `schema_minor`** is additive and preserves trailing fields in
  `DecodedBody::unknown_suffix` when read through preserving decoders, or fails
  closed on strict exact-minor decoders when silent omission would weaken a
  security guard (e.g., hidden-ref visibility rules).
- **Post-baseline storage file kinds** in `crates/fgit-object-fabric/src/` MUST
  be declared in [`scripts/upgrade_schema_policy.json`](../scripts/upgrade_schema_policy.json)
  (`storage_features`) with their upgrade class and oldest supported release,
  and MUST be recorded in `<storage_root>/storage-features.v1` strictly before
  their first file becomes visible.

Any commit that changes a production `CanonicalBody`'s `SCHEMA_MAJOR` OR adds a
new on-disk storage file kind under `crates/fgit-object-fabric/src/` MUST
declare its upgrade class in
[`scripts/upgrade_schema_policy.json`](../scripts/upgrade_schema_policy.json):

| Upgrade Class | Normative Behavior Across `(old_fg, new_fg)` |
| --- | --- |
| `compatible` | `new_fg` opens `old_fg` storage in place; rolling back to `old_fg` reads both pre-upgrade and post-upgrade state in place without misreading, passing `fg fsck`, `fg doctor`, and stock `git clone`. |
| `migrate-forward` | `new_fg` opens `old_fg` storage and may write forward-migrated canonical bodies or storage files; `old_fg` refuses newer bodies/features with a typed error (exit `2`) without misreading, and downgrade requires restoring a pre-upgrade backup. |
| `refuse-older` | `new_fg` introduces a breaking schema major or post-baseline storage feature; `old_fg` MUST refuse newer bodies/features with a typed error (exit `2`) naming the unsupported format/feature and oldest supported release, and never misread. |

If any production canonical body family's `SCHEMA_MAJOR` changes between
`sha_old` and `sha_new`, OR any production source file under
`crates/fgit-object-fabric/src/` can write a storage file kind absent from
[`scripts/upgrade_schema_policy.json`](../scripts/upgrade_schema_policy.json),
`./scripts/verify.sh upgrade` fails closed (`undeclared_schema_major_change` or
`undeclared_storage_feature_file_kind`, exit `2`).

## 3. Canonical Verification Entrypoint (`LANE-013`)

Run the repository-owned two-binary upgrade campaign via:

```bash
./scripts/verify.sh upgrade
```

Optional overrides for release verification (`EXIT TEST CG2c` /
`frankengit-epic-zy8q.14`):

- `FG_OLD_SHA` / `FG_OLD_BIN` / `FG_OLD_SHA_SELECTION`: select the exact older
  release candidate or live deployed binary (and record how `old_sha` was
  chosen). Defaults to the pinned pre-commercial baseline recorded in
  [`scripts/upgrade_schema_policy.json`](../scripts/upgrade_schema_policy.json)
  until the first tagged single-node release candidate is cut.
- `FG_NEW_SHA` / `FG_NEW_BIN`: select the candidate binary at the verified
  commit SHA (defaults to `HEAD`).
- **Two builds of the same SHA or identical binary digests are refused**
  (`same_sha_refused` / `same_binary_digest_refused`, exit `2`).
- When building `old_fg` from source, [`scripts/verify_upgrade.py`](../scripts/verify_upgrade.py)
  exports an isolated `git archive <old_sha>` tree outside the checkout — it
  never creates a `git worktree` or side branch.

## 4. Campaign Stages (SHA-1 and SHA-256)

For both `sha1` and `sha256` repositories, `./scripts/verify.sh upgrade` runs:

1. **Schema-family & storage-feature policy audit:** extracts all production
   `CanonicalBody` families at both `sha_old` and `sha_new`, records every
   `SCHEMA_MAJOR` change with its declared upgrade class, scans
   `crates/fgit-object-fabric/src/` for every on-disk storage file kind and
   `KnownStorageFeature`, and fails closed on any undeclared major change or
   undeclared storage file kind (naming the source file).
2. **Stage 1 (`old_create`):** populates a real repository with `old_fg`
   (`fg init`, `fg import`, `fg issue open` + `comment`, `fg protection set`,
   real `fg workflow run` -> `recover` -> `publish`, `fg backup export`,
   `fg fsck`, `fg doctor`, and baseline `fg bundle export`).
3. **Stage 2 (`upgrade_in_place`):** stops `old_fg` and opens the exact same
   storage root with `new_fg`; verifies `fg fsck`, `fg doctor`, issue &
   protection visibility, byte-identical baseline `fg bundle export`, live
   `fg serve-http --allow-receive` + stock `git clone` + stock `git push` (small
   push staying below 64 objects), and a post-upgrade `fg issue open`.
4. **Stage 3 (`rollback_to_old`):** stops `new_fg` and re-opens the small-push
   upgraded storage with `old_fg` under the declared rollback rule (`compatible`
   forward-compatible read + `fg fsck` + `fg doctor` + stock `git clone`, or
   typed exit-2 refusal for `migrate-forward` / `refuse-older`).
5. **Stage 3b (`storage_feature_drills`):** forks three isolated post-upgrade
   copies of the upgraded store and exercises each declared storage-feature
   trigger independently on `new_fg`:
   - a push of at least 64 objects (`batch-segments-v1`);
   - a `fg import` of at least 64 objects (`batch-segments-v1`);
   - `fg compact --apply` (`compacted-generation-v1`).
   Verifies `storage-features.v1` and `fg doctor` report the active feature and
   oldest release, verifies `new_fg` reads every object cleanly, and enforces
   the declared rollback class against `old_fg` (typed exit-2 refusal with zero
   store mutation for builds carrying the storage-feature check, or explicit
   backup-required policy verification for pre-check historical builds).
6. **Stage 4 (`planted_future_major`):** mutates ONLY `schema_major` of the
   `authority-head` `FGC1` frame in `authority.fsqlite` (`fgit_head_slot` and
   matching `fgit_version_issuance`) to unknown future major `99`; verifies BOTH
   `old_fg` and `new_fg` refuse `fg fsck` and `fg doctor` with exit `2` and a
   typed schema/major error, while an unmodified permitted twin passes on both.
7. **Stage 5 (`mixed_version_restore`):** restores `old_fg`'s backup archive
   into a fresh storage root (`--destination-instance 2`) using `new_fg backup
   restore` and verifies `new_fg doctor`, `new_fg fsck`, preserved issues and
   branch protection, and byte-identical `fg bundle export`.

Every run writes:

- Per-step NDJSON (`steps.ndjson`) with `sha_old`, `sha_new`, `repo`, `stage`,
  `step`, `elapsed_ms`, `outcome`, and `refusal_cause`.
- Machine-readable receipt (`upgrade_receipt.json`, schema
  `frankengit.upgrade_campaign.v1`) carrying both SHAs, both binary SHA-256
  digests, `old_sha_selection`, the schema-family audit, and the storage-feature
  audit and drill results.

## 5. Explicit Non-Claims

- This contract and `LANE-013` cover **single-node, single-tenant** upgrades,
  rollback, and mixed-version recovery only.
- Converting batch segments or compacted generations back into loose single-file
  objects is out of scope; rolling back after those features activate uses a
  pre-upgrade backup restore.
- Hosted multi-node rolling upgrades (`frankengit-fg036b-distributed-faults-3ab`)
  and multi-region mixed-version operation are explicitly excluded.

## 6. Licence

FrankenGit is licensed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` (the MIT
licence plus the OpenAI/Anthropic rider; **not** OSI-approved open source — see
[`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)).
