# Import a native discussion archive as new discussions

The external operator connects a complete standalone-discussion archive to the
shipped native discussion client and exact-request sender. It migrates discussion
data into ordinary destination discussions. The archive supplies input and
attribution; the destination credential supplies the authority for every new
command.

Related scope: the plan's native issues/discussions and import/export surfaces.
Issue conversations use the existing [native issue importer](NATIVE_ISSUE_IMPORT.md).
Standalone discussions have their own aggregate, grants, routes, request-key
domain and import schema.

## What moves

Preparation reads every archived page, verifies the independently retained
archive manifest pin, and checks the complete history against each current
snapshot using `readDiscussionArchive`. It then compiles:

- The current title and body into an ordinary `open` command.
- Every original comment, in source-version order, into strict-version
  `comment` commands.
- A final `close` command when the source is closed.
- A final `lock` command when the source is locked.

Comments are imported before closing or locking. A newly opened destination
discussion is unlocked, so an unlocked source needs no unlock command.
Destination versions begin at zero and advance through the new commands.
An explicit nonnegative offset maps source number `n` to destination number
`n + offset`; overflow refuses. Existing destination discussions are never
overwritten or merged. A conflicting open or later stale version receives the
normal canonical refusal and stops the migration.

Titles are retained exactly. The opening body and each comment receive a clearly
labelled provenance prefix followed by the exact original body text. Provenance
contains the source endpoint, tenant/repository, snapshot token, source head,
archive SHA-256, discussion number, source version and applicable source actors.
Those identities remain data. The authenticated destination caller owns the new
events; the importer cannot impersonate source actors, create credentials, grant
permissions or recreate original audit history. Earlier edits, reopen/unlock
cycles and original canonical events remain in the archive. Retain that archive
when the original history is needed.

This operation is neither canonical backup/restore nor an atomic transaction.
A partial run can leave imported discussions open or unlocked until its remaining
saved commands commit. Continue from the original prepared plan.

## Operator workflow

Use Node.js 22.16 or later and stable, owner-controlled POSIX directories.
Credential files and custody files must be private and owner-controlled; the
helpers reject linked, replaced or publicly accessible files. Paths are
absolute. Source and destination token files may be different.

First export a complete source observation using the existing read-only
[discussion archive operator](NATIVE_DISCUSSION_ARCHIVE.md):

```sh
node scripts/archive_native_discussions.mjs export \
  --workdir /private/source-discussions \
  --url https://source.example/repo/ui/discussions/ \
  --tenant SOURCE_TENANT_32_HEX --repository SOURCE_REPOSITORY_32_HEX \
  --token-file /private/source-read-token
```

Retain the returned `archive_sha256` independently. Preparation requires that
original pin, an absent migration directory, the explicit destination scope and
the destination credential:

```sh
node scripts/migrate_native_discussions.mjs prepare \
  --archive /private/source-discussions --archive-sha256 ORIGINAL_ARCHIVE_SHA256 \
  --workdir /private/discussion-migration \
  --url https://destination.example/repo/ui/discussions/ \
  --tenant DESTINATION_TENANT_32_HEX --repository DESTINATION_REPOSITORY_32_HEX \
  --token-file /private/destination-discussion-token --offset 1000
```

Preparation is offline. It validates the entire source and every expanded native
form before generating request keys. It writes private source captures and
original per-command requests, verifies all children again, then publishes
`migration.json` last. Retain its returned `plan_sha256` independently. An
interrupted or failed preparation retains partial custody and cannot be run
without a complete pinned root; it is never silently overwritten.

Inspect the complete prepared migration before sending:

```sh
node scripts/migrate_native_discussions.mjs inspect \
  --workdir /private/discussion-migration --confirm ORIGINAL_PLAN_SHA256 \
  --url https://destination.example/repo/ui/discussions/ \
  --tenant DESTINATION_TENANT_32_HEX --repository DESTINATION_REPOSITORY_32_HEX \
  --token-file /private/destination-discussion-token
```

Inspection is offline. It validates the root pin, source capture commitments,
complete ordered population, every child plan and request, destination scope,
original credential fingerprint, totals and private custody. A changed later
batch prevents even the first destination outcome query.

Replace `inspect` with `run --max-mutations 100` to submit at most 100 new
command attempts across all batches. Repeat `run` with the same plan pin, original
credential and workdir to continue. Replace it with `status` to query original
outcomes without submitting mutations. Once preparation succeeds, source service
availability and the original archive directory are unnecessary for execution;
the independently retained archive remains the original historical record.

## Interrupted requests and recovery

Every command is staged once using the shipped `DiscussionClient`. Its original
key, exact form body, expected version, destination binding and credential
fingerprint remain in the private child request record. Runs query that original
key before dispatch. Known terminal outcomes are persisted and checked again on
restart. Neither an absent outcome nor a lost HTTP reply proves non-commit.

A locally started request without a known terminal stops at
`unresolved_original_request`. Inspect its status first. If an explicit resend
is appropriate, add `--retry-unresolved` to `run`; this resends only the original
request. There is no automatic new-key retry, credential substitution, number
remapping or reprepare-to-retry path. A canonical refusal stops all later
commands. A known terminal survives later cancellation or output failure.

The root sender lock serializes migration runs. Child sender locks retain the
existing per-batch ownership rules. Status can inspect original outcomes while
a root owner exists; it cannot steal a lock or authorize a competing send.
Do not delete uncertain custody or locks to force a new execution identity.

`SIGINT`, `SIGTERM` and library cancellation share one finite operation lifetime.
Preparation and inspection permit up to 300,000 ms. Run/status permit up to
3,600,000 ms, with each child call bounded by the remaining parent time.
The default is 300,000 ms.

## Bounds and schemas

The complete archive reader permits at most 4,096 discussions, 65,536 source
events and 64 MiB of archived data. The migration permits at most 128 batches and
10,000 new commands. Each batch permits 100 discussions, 2,000 comments, 2,200
commands, a 1-MiB source capture, a 1-MiB compiled plan and 16 MiB of saved request
records. Aggregate source captures are bounded by 64 MiB and saved requests by
128 MiB. Preparation can lower the aggregate limits with `--max-steps`,
`--max-capture-bytes` and `--max-request-bytes`.

Partitioning counts actual encoded bytes, including provenance and JSON
delimiters. A discussion is indivisible. An oversized body, comment, expanded
native form or whole discussion refuses without truncation or splitting across
destination numbers. An archive that fits export limits can exceed import
limits. Empty archives refuse explicitly with
`native_discussion_source_empty_archive`; no empty success or fabricated request
is created. Request-byte exhaustion after key creation retains incomplete
private custody without publishing a runnable migration root.

The new closed profiles are:

| Record | Schema |
| --- | --- |
| Source capture | `frankengit-native-discussion-capture-v1` |
| Child import plan | `frankengit-native-discussion-import-v1` |
| Complete migration plan | `frankengit-native-discussion-migration-v1` |
| Native request custody | Existing `frankengit-discussion-operator-v1` |

Issue and milestone captures, plans, native request bytes and recovery identities
keep their existing profiles. A discussion plan cannot select an issue or
milestone handler through custody data.

## Library and exit status

`scripts/lib/native-discussion-source.mjs` exports
`partitionNativeDiscussionArchive`, `nativeDiscussionCaptureBytes`,
`parseNativeDiscussionCapture` and `nativeDiscussionImportSteps`.
The partitioner accepts the complete result of `readDiscussionArchive` plus an
optional nonnegative offset.

`scripts/lib/native-discussion-import.mjs` exposes
`prepareNativeDiscussionImport`, `inspectPreparedNativeDiscussionImport` and
`runNativeDiscussionImport` for a single private capture. Complete migrations
use `prepareNativeDiscussionMigration`, `inspectNativeDiscussionMigration` and
`runNativeDiscussionMigration` from
`scripts/lib/native-discussion-migration.mjs`. The complete coordinator verifies
every child before a network call and shares one mutation budget and deadline
across the run. Library `retryUnresolved: true` corresponds to
`--retry-unresolved`.

All CLI results are bounded JSON with terminal controls escaped. Exit statuses
match the existing native migration operator:

| Exit | Meaning |
| --- | --- |
| 0 | Preparation/inspection completed, or every selected command is observed committed |
| 1 | Canonical terminal refusal; later commands were stopped |
| 2 | Invalid input, read/verification failure, or failure before custody creation |
| 3 | Incomplete or uncertain preparation/execution; retain original custody |
| 4 | Known completed work or terminal progress followed by an error |

A status result is an observation of original native outcomes, not a complete
destination repository snapshot. Local manifests and progress are custody,
never native repository authority.

## Verification

```sh
node --test --test-concurrency=1 \
  tests/operator/native_discussion_source.test.mjs \
  tests/operator/native_discussion_migration.test.mjs \
  tests/operator/native_discussion_migration_cli.test.mjs
```

Source tests cover canonical captures, exact text, provenance, native request
versions, all final state/lock combinations, offsets and byte/partition bounds.
Migration tests use the production archive reader, discussion client, private
custody helpers and shared sender against loopback response-schema peers. They
exercise complete multibatch execution, later-batch preflight, interruption,
original-key recovery, canonical refusal, pins, credential custody, cancellation
and CLI behavior. These peers do not execute a Rust node, prove live deployment
compatibility or simulate physical power loss.
