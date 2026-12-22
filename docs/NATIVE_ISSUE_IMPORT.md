# Import a native issue archive as new issues

This external operator connects `readIssueArchive` to the existing native issue
request client and exact-key issue sender. It is an issue-data migration, **not
canonical backup/restore**, original audit-event replay, or an authority grant.
Related product work: FG-049 and the plan's import/export API surface.

The bounded archive reader shares the complete traversal, page commitments,
state/history consistency checks and original independent manifest pin with
`inspectIssueArchive`. It returns owned current snapshots and discussion comments
only after the ENTIRE archive validates. No caller callback sees a valid-looking
prefix. Existing archive v1 bytes and results remain unchanged. The explicit
milestone profile adds a versioned archive and migration path described below.

`partitionNativeIssueArchive` compiles current issue title/body/labels, every
comment in source-version order, final open/closed state and discussion lock into
normal native `open`, `comment`, optional `close`, and optional final `lock`
commands. The lock is always last so it cannot block imported discussion. An explicit nonnegative number
offset selects destination numbers. Destination expected versions start at zero;
source versions and principals are never used as destination authority.

Partitions from archive v1 use capture-v2, which requires a boolean `locked` on every source
snapshot. Legacy archives that omit the field mean false; a malformed supplied
value refuses. A currently locked source is imported as locked, whether open or
closed. An unlocked source needs no unlock command because its new destination
issue starts unlocked. The destination's existing issue-write grant authorizes
the new lock; source attribution supplies no permission or actor override.

The frozen capture-v1 schema remains accepted with its original field set and
does not gain a lock coordinate. Its bytes, generated commands, provenance,
saved plans and retry identities remain unchanged. Existing issue-only import
and migration journals also remain unchanged: their source and request
commitments already bind the capture dialect. These versions apply only to native
captures; GitHub capture-v1 retains its existing behavior.

The opening body and each comment retain clearly labelled provenance: archive
pin, exact source endpoint/repository/snapshot, original issue number, source
version and actors. Source assignees are retained in that metadata, NOT applied
as destination assignments. Labels retain their names, not permissions. Prior
edit/reopen/assignment history remains in the original archive, not reconstructed
as destination audit history. The destination's authenticated caller owns new
events. Keep the original archive separately when that history is needed.

## Library path

`readIssueArchive({ workdir, confirm, signal, timeoutMs })` is exported from
`scripts/lib/forge-issue-archive.mjs`. `confirm` is the independently retained
archive manifest SHA-256, not one recomputed from an untrusted replacement.

Pass its complete result and the chosen offset to `partitionNativeIssueArchive`
from `scripts/lib/native-issue-source.mjs`. Every returned batch owns validated
`bytes`, `sha256`, issue membership and a step count. It uses the source-specific
`frankengit-native-issue-capture-v2` schema; it never pretends to be a GitHub
capture. `parseNativeIssueCapture` and `nativeIssueImportSteps` accept the frozen
issue-only versions and the explicit milestone-aware v3 described below.
The existing exported `NATIVE_CAPTURE_SCHEMA` continues to name v1;
`NATIVE_CAPTURE_SCHEMA_V2` names the new schema. Empty archives produce a typed
refusal rather than an empty import.

Save each selected batch privately, then the APIs in
`scripts/lib/native-issue-import.mjs` expose:

- `prepareNativeIssueImport`: explicit destination URL ending in `/ui/issues/`,
  tenant/repository, native token file, absent private workdir, capture file and
  offset. Optional paired `principal` and `incarnation` select scoped requests.
  Preparation contacts no server. Retain its returned `plan_sha256`.
- `inspectPreparedNativeIssueImport`: verifies all retained requests and source
  bytes, including every key/body commitment, against that plan without network
  access. Legacy plans require the original credential; scoped plans can use a
  replacement credential, whose actual authority is checked later by the server.
- `runNativeIssueImport`: `operation: 'run'` or `'status'` and the original
  `confirm` pin. Status makes outcome queries, never issue mutations. A run
  queries original keys before dispatch; `retryUnresolved: true` explicitly
  authorizes retrying an uncertain original request, never replacing it.

These are the same native request framing, key commitment, create-only custody,
per-step starts/terminals, sender ownership, budgets and recovery used by the
existing issue importer, factored in `issue-import-engine.mjs`. Native and GitHub
source schemas cannot be interchanged on restart. A known refusal stops later
commands. A missing reply is not non-commit. A parsed terminal is retained across
later cancellation/output errors. Do not delete an occupied or uncertain workdir
or its locks to obtain another execution identity.

## Bounds and validation

Complete source bounds remain 4,096 archived issues and 65,536 source events.
The import profile permits at most 128 batches and 10,000 NEW command steps.
Each batch permits 100 issues, 2,000 comments, a 1-MiB source package, a 1-MiB
compiled plan, at most 2,200 commands and the sender's 16-MiB saved-request allowance. Partitioning counts
actual encoded bytes including attribution expansion and delimiters. One issue
is indivisible. An oversized issue, comment or provenance-expanded body refuses;
no body is truncated or silently split into a different discussion. An archive
that can be exported is not guaranteed to fit the import envelope.

Final lock commands count toward both the per-batch and 10,000-command total.
A mutation-budget stop before the lock leaves the same saved lock request for
the next run. If the lock commits but its reply is lost, recovery queries the
original key and observes that terminal outcome without issuing a second lock.
Whole-plan inspection checks every later batch before any destination I/O, so a
tampered lock request cannot turn a valid earlier prefix into an executable plan.

Source files must remain stable, private and owner-controlled. The output is
create-only. These are not hostile same-UID isolation or power-loss proofs.
Use the repository-pinned Node runtime (`node scripts/verify_js.mjs runtime`)
for qualification. The operator consumes the native issue API; it creates no
Git objects, PRs, reviews, credentials or outbox settlement authority.

Run `node --test tests/operator/native_issue_import.test.mjs`. The tests execute
the complete production archive reader, native issue client, source compiler,
private-file operations and exact-key sender against a loopback response-schema
peer. They are not a Rust fg server, live deployment or whole-workspace test.

## Complete archive-to-destination command

The `scripts/migrate_native_issues.mjs` command runs the complete bounded
archive import without hand-writing capture files or calling each batch.
Use the repository-pinned Node runtime with stable owner-private POSIX directories. Export
and independently review the source archive first using `archive_native_issues.mjs`.
Keep its original `archive_sha256` as `ARCHIVE_SHA`. The destination requires its
own current scoped native credential; source archive possession is never a grant.

```sh
node scripts/migrate_native_issues.mjs prepare \
  --archive /srv/migration/source-archive --archive-sha256 "$ARCHIVE_SHA" \
  --workdir /srv/migration/native-prepared \
  --url https://forge.example/repository/ui/issues/ \
  --tenant 11111111111111111111111111111111 \
  --repository 22222222222222222222222222222222 \
  --token-file /srv/operator/native-token --offset 1000
```

Replace the example path, URL, identities and offset with the selected deployment.
The exact URL ends in **`/ui/issues/`**, as required by the shipped issue client.
The output directory must be absent and disjoint from the archive and token.
One source issue remains indivisible: its entire discussion fits one batch or
preparation refuses, rather than silently dropping comments. The complete source
is validated and compiled before a destination request key is created.

Preparation owns copies of the selected current snapshots and discussion
comments in `capture-NNNNNN.json`. Each corresponding `batch-NNNNNN/` holds the
shared import engine's original requests, keys and immutable plan. After all
captures and child plans pass a second readback, `migration.json` is synchronized
last. Retain its returned `plan_sha256` independently as `PLAN_SHA`. A partial
preparation keeps diagnostic custody without a runnable root; the command never
overwrites it, automatically starts execution, or implicitly retries preparation.

### Prepare for credential rotation

For an issue-only archive, add paired
`--principal-id ORIGINAL_PRINCIPAL_HEX --repository-incarnation ORIGINAL_INCARNATION_HEX`
to `prepare`. Both IDs are exactly 32 lowercase hexadecimal characters. The
library equivalents are `principal` and `incarnation`. They constrain the
destination; offline preparation does not authenticate a principal or grant
permission. Native admission checks the authenticated caller and incarnation.

The scoped root uses `frankengit-native-issue-migration-v3`; its child batches use
`frankengit-native-issue-import-v3`. Each child retains
`frankengit-issue-operator-v2` / `frankengit-issue-retry-v2` receipts, with the
expected principal and incarnation in the original form body and all four
destination IDs in the key commitment. Existing issue-only v1 and milestone-aware
v2 migration/import schemas remain distinct and retain their original bytes and
credential restrictions.

After rotation, use the unchanged original pin, directory and destination flags
with the replacement token file. `status` only observes original outcomes;
`run` first recovers each saved key and may continue with a credential for the
same principal and incarnation. Even an absent key must match both identities.
An uncertain started request still requires explicit `--retry-unresolved` before
one exact resend; absence never establishes non-commit. Scope cannot be added or
changed on restart, and no key, fingerprint, body or expected version is replaced.

The complete coordinator refuses scoped preparation of archive v2 or a
`--milestone-map`: those archives require milestone create/close children whose
legacy requests do not carry this scoped issue contract. The direct issue-batch
library can accept a mapped issue capture-v3 with the pair because that capture
contains only issue mutations, including explicit milestone membership against
an existing destination milestone. It does not create or close milestones, and
it does not confer rotation support on the milestone migration coordinator.

```sh
node scripts/migrate_native_issues.mjs inspect \
  --workdir /srv/migration/native-prepared --confirm "$PLAN_SHA" \
  --url https://forge.example/repository/ui/issues/ \
  --tenant 11111111111111111111111111111111 \
  --repository 22222222222222222222222222222222 \
  --token-file /srv/operator/native-token

node scripts/migrate_native_issues.mjs run \
  --workdir /srv/migration/native-prepared --confirm "$PLAN_SHA" \
  --url https://forge.example/repository/ui/issues/ \
  --tenant 11111111111111111111111111111111 \
  --repository 22222222222222222222222222222222 \
  --token-file /srv/operator/native-token --max-mutations 100
```

`inspect` is offline. Every capture, ordered source population, original request,
key/body commitment, identity binding, count and byte total is checked. `run` performs that complete
preflight before the first outcome query, then submits through the same issue
API and exact-key operator used by GitHub imports. Target number collisions
remain native refusals. The tool never overwrites an existing issue or refreshes
an expected version to evade a collision.

After preparation, no source server, source credential, or external archive path
is needed to run, inspect or recover. The import retains the selected snapshots
and comments, **not the original complete edit/assignment/reopen history**. Keep
the original full archive separately when historical evidence matters. Imported
body text contains a labelled provenance prefix followed by the complete source
body; it is not claimed to be byte-identical to an unprefixed source body.

## Restart, uncertainty and shared ownership

Run the same command after a mutation-budget stop to continue at the original
keys. Previously committed requests are queried rather than resent. A started
request with an unknown outcome stops execution unless the operator explicitly
adds `--retry-unresolved`. That choice queries and may resend the exact original
request through the native retry protocol; it cannot re-key or reprepare it.
A terminal refusal stops new sending, including with explicit retry.

Use the same destination flags and pin with `status` to query every prepared
batch. It does not submit issue mutations, including while the parent sender
lock is retained. Within each child it retains the original contiguous-prefix
outcome walk, not an independent query of every later unstarted request. It may
save newly observed terminal receipts locally; `remote_read_only` does not mean
that local custody is unchanged. Neither a missing key nor any exit code proves
non-commit. Results observed at different times are not one canonical snapshot.

A create-only `migration.sender.lock` owns a complete sending invocation, and
each child retains its existing `sender.lock`. Source-specific schemas distinguish
native from GitHub plans. The shared `issue-import-engine.mjs` and
`issue-migration-execute.mjs` own both lifecycles; the GitHub entrypoints are thin
compatibility wrappers preserving their original schemas and request bytes.
Do not independently run a child importer alongside the full coordinator:
legacy child callers do not acquire the parent lock.

SIGTERM/SIGINT cancel further work and drain the current HTTP operation. Known
terminal decisions survive late cancellation and output errors. SIGKILL can
leave both locks and original start markers; no PID-based lock stealing or
automatic lock deletion is implemented. Reconcile the original sender before
explicit repair. Directory/lock substitutions are refused, not cleaned up as
the original owner. Preserve the complete private directory and independent pins.

## Whole-migration limits and command outcomes

Preparation can lower `--max-steps` (10,000 maximum), `--max-capture-bytes`
(64 MiB) and `--max-request-bytes` (128 MiB). The latter counts all saved child
request records; every child receives only the remaining allowance, capped by
its 16-MiB ceiling. All source packages remain subject to the bounds above.
Each complete issue archive may still contain a discussion too large to import.

`--max-mutations` covers all children in one invocation (default 100, maximum
10,000). It counts calls to the existing retry operation, which may find a
committed outcome without an HTTP mutation; it is not a count of POST requests.
After exhaustion, only status queries are allowed. One absolute deadline covers
preflight and all children: `--timeout-ms` defaults to 300,000, capped at 300,000
for prepare/inspect and 3,600,000 for run/status. A child receives the remaining
time, never a replenished allowance. Unknown submission accounting is reported
as incomplete, never as zero work.

Output is one JSON row, bounded to 4 MiB and a ten-second write wait, with terminal
controls escaped. Exit 0 means the explicit offline phase completed or every
native step was observed committed; 1 means canonical refusal; 3 means bounded
incomplete/uncertain progress; 2 means invalid input or read failure before
validated progress (including an unavailable sender lock); 4 means a returned
operation or committed progress was known but later work, output or cleanup
failed. Error output preserves original pins, known progress and terminal
coordinates where available. A broken consumer does not restart execution.

## Reproducible evidence scope

```sh
bash scripts/verify_native_issue_import.sh
```

The tests run the full production archive reader, source compiler, child sender,
complete-migration preparer/inspector/executor, CLI, issue client and POSIX custody
without replacing those imports. Actual loopback HTTP peers supply native
response schemas, not Rust implementation or authority. Real CLI child-process
tests exercise restart, SIGTERM/SIGINT, SIGKILL after dispatch starts, locks,
collisions, deadlines and output failures. Source-only boundary tests check
4,096 issues and exactly 10,000 new commands; they are not a full native migration
throughput benchmark. One explicit coordinator compatibility test injects its
old inspector/child boundary to pin the GitHub wrapper's unchanged envelope.

The fixed-input GitHub golden is derived from original import source blob
`5772c2dfce213bb1e91d2e2278c70d38381a77d3`. With a test-only deterministic RNG,
every retained capture, request and plan byte hash is unchanged after extraction.
Production continues to use cryptographic randomness. Separate tests drive the
actual GitHub wrapper through native HTTP response-schema peers as well.

This is not a Rust fg server run, native admission/CAS proof, live deployment,
whole-workspace pass, canonical restore or filesystem power-loss evidence. No
Rust source or dependency changed. The broader import/compatibility work remains
partial; Git objects, PRs, reviews, permissions and original native audit identity
are not recreated by this issue-data migration.

## Preserve milestones with an explicit number map

Export with `--include-milestones` to select archive v2. This includes every
visible milestone and its complete history, all issue histories including set
and clear actions, and final membership counts at one retained repository head.
The source needs only `issues-read`. Keep the original independently retained
archive pin and the archive itself when historical evidence matters.

```sh
node scripts/archive_native_issues.mjs export \
  --url https://source.example/project/ui/issues/ \
  --tenant 11111111111111111111111111111111 \
  --repository 22222222222222222222222222222222 \
  --token-file /srv/operator/source-read-token \
  --workdir /srv/migration/source-archive --include-milestones
```

Migration of a v2 archive requires a private canonical JSON map file. The exact
schema is `frankengit-native-milestone-map-v1`; the file is compact JSON in the
shown key order followed by one newline. Rows must be sorted by source number.
Source and destination numbers must be unique positive JavaScript safe integers.
There must be exactly one row for **every archived milestone**, including closed
and unreferenced milestones. A map with `mappings: []` is valid only when the
archive contains zero milestones.

```json
{"schema":"frankengit-native-milestone-map-v1","mappings":[{"source":7,"destination":107},{"source":9,"destination":109}]}
```

Save that example as a private file only if source milestones 7 and 9 are the
complete intended source population. There is no default same-number mapping,
title-based matching or merge into an existing milestone. The existing issue
`--offset` applies only to issue numbers and is independent of this map.

```sh
node scripts/migrate_native_issues.mjs prepare \
  --archive /srv/migration/source-archive --archive-sha256 "$ARCHIVE_SHA" \
  --milestone-map /srv/migration/milestone-map.json \
  --workdir /srv/migration/native-prepared \
  --url https://destination.example/project/ui/issues/ \
  --tenant 33333333333333333333333333333333 \
  --repository 44444444444444444444444444444444 \
  --token-file /srv/operator/destination-token --offset 1000
```

The destination URL still ends in `/ui/issues/`. The closed milestone client
uses the native milestone routes in that same repository and credential scope;
the map cannot provide a new endpoint or permission. Execution needs the
destination's `issues-write` and `outcomes-read` grants under `--allow-issues`
and `--allow-outcomes`. Any reads it performs also require `issues-read`.

The versioned plan owns three ordered phases:

1. Open every mapped milestone at destination version zero, with its current
   title, body, due date and labelled source provenance. Even a source-closed
   milestone starts open so its issues can be assigned through normal admission.
2. Import issues and comments, set current membership using the mapped number
   and exact destination milestone version one, and apply each issue's final
   close and discussion lock. A source issue whose membership was cleared stays
   unassigned; the original archive retains that historical set/clear sequence.
3. Close the milestones whose final source state was closed, at exact version
   one, after all issue imports are observed committed. Milestone closure keeps
   membership and native progress counts.

A collision, concurrent edit or close receives the normal native refusal and
stops later mutations. The importer never refreshes an expected version or
chooses a different number to evade a refusal. One plan may migrate milestones
without any issues. A wholly empty source refuses explicitly.

The coordinator publishes `frankengit-native-issue-migration-v2` only after all
phase captures and original prepared requests pass complete readback. Its
prepared and verified reports retain the existing `native_issue_migration_*`
types and add `schema_version: 2`, `milestones` and the retained `milestone_map`.
Batch descriptions identify their aggregate kind and phase. Issue batches use
`frankengit-native-issue-capture-v3`; milestone batches use
`frankengit-native-milestone-capture-v1` and the same exact-key sender machinery.
The v3 issue captures require `frankengit-native-issue-import-v2` child manifests
and their corresponding start/terminal records; a legacy import-v1 manifest
cannot reinterpret a mapped source package.
The complete mapping is committed in the root and the relevant source captures.
Legacy archive v1, captures v1/v2 and issue-only saved plans remain recoverable
with their original bytes, keys and schemas.

Use the same `inspect`, `run`, `status`, `--confirm`, `--max-mutations` and
`--retry-unresolved` commands described above. The map is accepted only during
preparation; restart reads the retained map from the pinned plan. The source
server, external map file and external archive directory are no longer needed.
Every phase shares the existing whole-operation step, byte, request, time and
mutation budgets. Inspection checks **all phases** before any destination I/O,
including milestone closes that would run after the issues. An unresolved
original request prevents later phases from starting. A budget stop leaves the
same request identities for the next run; a completed status/run only observes
their original terminal outcomes.

This migrates final data and attribution. It does not recreate source milestone
versions, source actors as destination principals, original lifecycle events,
or an atomic transaction covering the whole migration. Keep both the original
archive and the prepared request directory for their different recovery roles.

The focused milestone archive, source compiler, client, migration and CLI tests
use real loopback HTTP response-schema peers with the production code. The
discovered `scripts/e2e/suites/operator/native_milestone_migration.sh` campaign
uses an actual prebuilt `fg`, the pinned Node runtime, native HTTP, and independent
canonical Rust readback in both object formats. It covers closed and unreferenced
milestones, cleared historical membership, comments and locked issues, explicit
mapping, stopped-source offline inspection, budget-stop/resume and unchanged
request keys. Checked-in coverage is not an executed result; qualification must
identify the tested revision and binary.
