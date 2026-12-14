# GitHub issue and comment migration

`node scripts/import_github_issues.mjs` captures selected GitHub issues and imports
them through the shipped FrankenGit issue API. It does not open a local node,
write its database, invoke a foreign Git engine, or impersonate source authors.
The destination server owns authentication, policy, expected-version validation
and every canonical terminal decision.

## Supported migration

The imported native state includes issue titles, literal source bodies, label
names, every captured current comment in source-ID order, and final open/closed
and locked/unlocked state for new captures. A provenance block precedes each
imported body. It retains original URLs,
repository/issue/comment numeric aliases, author IDs and logins, creation/update
times, label details, assignees, milestone summary, state reason and locked flag.
The original body is an unchanged suffix, including its line endings.

**Source identities and history remain attribution only.** All new native events belong to the
principal authenticated by the destination token. Source authors are not enrolled
as native accounts; assignees become native assignments only through the explicit
mapping profile below. Source timestamps
do not become audit timestamps, and a source lock grants no access or permission.
The destination's existing issue-write grant authorizes a separate ordinary lock
command after the imported discussion and final close. Locked open issues remain
open; locked closed issues remain closed. Unlocked sources require no unlock
because every new destination issue starts unlocked.
GitHub IDs remain source aliases, separate from native authority identities.

New `capture` and `capture-batch` operations use
`frankengit-github-issue-capture-v2`. V2 retains the same exact source field set
and provenance, and its compiler preserves the final lock. Capture v1 stays
frozen: its source lock is attribution only, and its compiled commands, saved
request bodies, plan hashes and retry keys remain unchanged. Readers accept both
dialects and reject malformed lock values or unknown versions. Never rewrite a
saved capture or plan to upgrade it after native requests have been prepared.
The source capture digest already binds the dialect in every import manifest;
there is no additional destination publication format or permission bypass.

The optional `frankengit-github-issue-capture-v3` profile additionally preserves
assignments through an explicit, independently reviewed principal mapping.
Source acquisition continues to produce v2; it never guesses this mapping.

This is an issue/comment snapshot migration, **not a full GitHub repository
import**. Pull requests are explicitly refused. Git commits, reviews, reactions,
projects, attachments, edit/deletion history, timeline events, releases, actions,
webhooks and other unsupported surfaces are not migrated. Linked attachments
remain literal links; the importer never fetches them or sends credentials to
those links. No link rewriting is performed. Source PR-number gaps are retained.

## Capture and review

Use the repository-pinned Node runtime (`node scripts/verify_js.mjs runtime`)
for qualification; source capture requires JSON reviver source context. It pins
GitHub REST API version `2026-03-10`, reads `api.github.com` only, and does not
follow redirects. The source credential may be omitted for public repositories.
Prepare private files and a private directory on a supported Unix filesystem:

```sh
umask 077
mkdir migration
# Provision source-token and native-token privately; do not put tokens in argv.

node scripts/import_github_issues.mjs capture \
  --repository example/project --issue 12 --issue 19 \
  --token-file migration/source-token --out migration/capture.json

node scripts/import_github_issues.mjs inspect \
  --capture migration/capture.json --offset 1000
```

### Preserve assignments with an explicit map

Retain the SHA-256 returned by capture and choose the destination principal for
every distinct source assignee. The mapping uses canonical decimal **strings**
for GitHub numeric user IDs, including IDs wider than JavaScript's safe-integer
range. Logins are attribution and cannot select a destination. Destination IDs
are exactly 32 lowercase hexadecimal characters. This profile does not enroll
accounts, check that principals exist, authenticate them or grant permissions;
ordinary destination admission still authorizes the importing principal.

Write an owner-private mapping file in this closed shape, replacing the example
capture digest and IDs with independently reviewed values. Pretty JSON is
accepted; duplicate keys, extra fields and malformed UTF-8 refuse.

```json
{
  "schema": "frankengit-github-assignee-map-v1",
  "capture_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "mappings": [
    {"source_user_id": "9007199254740993", "destination_principal_id": "11111111111111111111111111111111"},
    {"source_user_id": "18446744073709551615", "destination_principal_id": "22222222222222222222222222222222"}
  ]
}
```

There must be exactly one row per encountered source assignee across the capture.
Missing or unselected users, repeated source IDs and repeated destination IDs
refuse. This is a one-to-one mapping profile; it does not merge accounts.
An empty mapping is valid only when every source issue is unassigned. Each issue
must fit the native limit of 16 assignees; the existing attribution-only v1/v2
profiles retain their original larger source allowance. Mapping input is bounded
to 256 KiB and 1,600 rows, and the resulting capture still must fit 1 MiB.

```sh
node scripts/import_github_issues.mjs map-assignees \
  --capture migration/capture.json --map migration/assignees.json \
  --out migration/mapped-capture.json

node scripts/import_github_issues.mjs inspect \
  --capture migration/mapped-capture.json --offset 1000
```

This operation is offline and creates a new private file. Its output SHA-256 pins
the v3 capture; the original v2 file is unchanged. Every v3 reader reconstructs
the exact original canonical v2 capture and verifies its hash against the map,
so a source edit or different capture population requires a new mapping review.
The source IDs and native IDs remain distinct namespaces.

Pass the new capture to the existing `prepare` command, or use its path and new
digest in a reviewed multi-batch migration source list. Preparation seals the
whole command sequence before destination access. Each assigned issue opens at
version zero, then receives one ordinary `assign` against version one. Comments
follow with consecutive expected versions; close and lock remain last. Unassigned
issues receive no assignment command. Native command, form, body, complete-plan
and migration-wide step budgets include these additional mutations.

The existing sender and restart recovery retain every original request body,
version and key. Never change a prepared request or reuse its approval for a
different map. Existing v1/v2 captures, compiled commands and saved keys stay
byte-stable; `map-assignees` accepts only a v2 source and cannot relabel v1 history
or replace a map already retained in a v3 capture.

The focused `bash scripts/verify_github_issue_capture.sh` gate includes compiler,
real CLI/private-file, frozen v1/v2 custody, and mapped migration/restart tests.
The migration tests use an HTTP schema peer with the production clients and
custody code; they do not establish native Rust authority or live GitHub results.

Issue numbers are explicit: there is no implicit whole-repository crawl.
The capture includes two complete observations of the selected repository
identity, issue metadata and current comments; they must be identical after
normalization. Comment counts, unique IDs, scope and pagination are checked.
This detects many concurrent edits but **does not establish an atomic snapshot**
or exclude changes that revert between observations. Quiesce the selected issues
while capturing. A failed/rate-limited/changed source is refused without automatic
retry or a partial usable package. Select and recapture explicitly.

The source API may spell a continuation with a numeric repository ID. Such a
link must still have the same host, repository identity, issue, page size and next
page number. The importer then constructs its own canonical request URL; it never
uses a server-provided URL as a credential destination.

The shared source reader returns `github_import_source_json` when UTF-8 or JSON
decoding fails. It omits raw parser messages and causes, which can quote private
response content. Existing typed numeric/identity refusals remain distinct;
decode failure does not trigger a source retry or create a usable capture.

Private inventory, capture, source-selection and retained issue-import/session
JSON records use the same diagnostic boundary: malformed JSON or UTF-8 returns
a stable code without the native parser's message or cause. This also applies
when `migrate_github_issues.mjs` reports preparation or inspection errors; private
record fragments do not belong in stderr. Valid source text and full-width
aliases are preserved, and existing pin, canonical-encoding and semantic checks
still run. This is a decode-error boundary, not general redaction of filesystem
errors or explicitly requested inspection output.

Limits are explicit: 100 issues, 2,000 total comments, a canonical 1 MiB package,
8 MiB per source reply and 64 MiB aggregate source reads by default. The aggregate
ceiling can be selected with `--max-read-bytes` up to 256 MiB. Both passes count.
Source IDs retain exact full-width unsigned-64-bit decimal values; destination
issue numbers and versions must fit the shipped client's exact safe-integer
profile. Native title, body, label and encoded-form limits also apply **after**
adding provenance. Nothing is silently truncated. The native step proposal itself
must fit 1 MiB and 2,200 commands, including final closes and locks. A source
package can fit its input limits and still exceed this compiled-command envelope;
it refuses before becoming a usable capture. Large migrations require explicitly
selected disjoint batches.

## Prepare a destination plan

The destination token file contains either 64 lowercase hexadecimal characters
or the admitted `fgagent_` prefix followed by 64 lowercase hexadecimal characters,
optionally followed by one newline. Its principal needs independent issue-read,
issue-write and outcome-read grants, and the corresponding server endpoints must
be enabled. Native permission checks happen on the server, not during preparation.

```sh
node scripts/import_github_issues.mjs prepare \
  --capture migration/capture.json --workdir migration/job \
  --url https://forge.example/team/project.git/ui/issues/ \
  --tenant-id TENANT_HEX --repository-id REPOSITORY_HEX \
  --token-file migration/native-token --offset 1000
```

Preparation performs no network requests or mutations. It copies the exact
capture into a **new** private directory, compiles all native steps, and saves
every original request/key before publishing a synced manifest last. The manifest binds the source and compiled-step hashes,
exact URL, tenant/repository IDs, offset, original native credential fingerprint
and the hash of every prepared request. The complete request set is bounded to
16 MiB, with a 256 KiB manifest ceiling.
It contains no access token. Record the returned `plan_sha256` independently and
review the `inspect` output before sending. The example maps issues 12 and 19 to
1012 and 1019, rather than discovering or renumbering occupied targets.

If preparation is interrupted, its partial directory is retained and cannot be
run without a complete valid manifest. Preparation never overwrites that directory.
The original source package can disappear after successful preparation; restart
uses the exact retained copy, not GitHub or the original capture path.

### Prepare for credential rotation

Add both `--principal-id ORIGINAL_PRINCIPAL_HEX` and
`--repository-incarnation ORIGINAL_INCARNATION_HEX` to **prepare** to select the
new scoped profile. Each value is exactly 32 lowercase hexadecimal characters.
They are independently selected destination constraints, not a grant or a claim
that offline preparation authenticated the caller. The native API checks the
current authenticated principal and repository incarnation before admission.

This creates `frankengit-github-issue-import-v2` custody containing
`frankengit-issue-operator-v2` records and `frankengit-issue-retry-v2` receipts.
Every original form includes `expected_principal` and `expected_incarnation`;
the v2 key commits the four destination IDs, original credential fingerprint,
route and exact command bytes. The manifest pins the same scope and all original
requests. Preparation remains offline.

For this profile, a replacement credential for the **same principal and
incarnation** may use the unchanged `run` or `status` command and original plan
pin. Every restored request first queries its original outcome. Even an absent
outcome must match the saved principal and incarnation, and absence never proves
non-commit. An uncertain started request still requires explicit
`--retry-unresolved` before one exact resend. A terminal request is recovered
without replay. No request, key, fingerprint, expected version or plan is rewritten.

Omitting the pair preserves the original v1 profile, which requires its original
credential. The pair is accepted only during preparation; an existing plan cannot
be upgraded or retargeted on restart. Whole-plan preflight verifies every saved
receipt's key/body commitment with the shipped client before any destination
network request, including requests in later steps.

## Publish and resume

```sh
node scripts/import_github_issues.mjs run \
  --workdir migration/job --confirm PREPARED_PLAN_SHA256 \
  --url https://forge.example/team/project.git/ui/issues/ \
  --tenant-id TENANT_HEX --repository-id REPOSITORY_HEX \
  --token-file migration/native-token --max-mutations 100
```

Supply the destination independently on every invocation. It must equal the
prepared URL and scope. Legacy plans require the original destination token
fingerprint; scoped v2 plans allow the replacement credential described above.
Source GitHub credentials are never used for destination publication.
HTTPS is mandatory except for explicit trusted-loopback HTTP.

Offline preparation constrains each request to the explicitly expected native
repository. This is an intent constraint, not an authenticated repository view
or a grant; the shipped client uses it only to tighten later response checks.

For each issue, the plan opens version zero, appends comments against exact
successive predecessor versions, then closes it if the captured source is closed.
For capture v2, a source-locked issue is locked last using its next exact
predecessor version. Locking earlier would block the imported comments. A
mutation-budget stop before this command leaves the existing request for the
next invocation. A lost lock response is resolved through its original key;
neither a new key nor a second moderation command is generated.
It neither overwrites occupied issues nor adapts to another writer's version.
All original request records are already sealed by preparation. Run verifies the
complete set against the manifest before network access, then uses the shipped
operator's original-key outcome lookup before sending any request. Each sender
also establishes its own exact-file and parent sync barrier. A durable `started`
marker records local dispatch responsibility; it never replaces a missing
receipt. A validated terminal is saved with its original receipt hash before
another planned mutation is considered.

Restart rechecks original canonical outcomes, including previously retained
terminals; a mutable local success index is not enough. Refusal stops the batch.
Missing or substituted earlier decisions also stop it. A lost response that the
server subsequently reports committed is recovered without resending the command.
An original already attempted locally whose outcome remains unknown stops at
that step by default. A transient lookup failure before any local dispatch
marker does not strand the job: its exact presealed request remains available.

Because every step's outcome is looked up again, a resumed batch spends one
request per committed step before its first new one, and `serve-http` allows a
principal 120 requests a minute. A 429 quota refusal is returned before
admission with `Retry-After: 60`. When it answers an outcome lookup (a status
query, or the lookup that opens a send), `run` waits one quota window and asks
again, within its `--timeout-ms` lifetime. Without that, a plan with more than
120 committed steps could never resume: each run would exhaust the window on
lookups and stop before reaching new work. A 429 that answers the send itself
is not repeated: that step stops as an attempted original, like any other
unknown outcome, and needs `--retry-unresolved`.

```sh
# Observe only; may retain validated local terminal observations, never sends.
node scripts/import_github_issues.mjs status \
  --workdir migration/job --confirm PREPARED_PLAN_SHA256 \
  --url https://forge.example/team/project.git/ui/issues/ \
  --tenant-id TENANT_HEX --repository-id REPOSITORY_HEX \
  --token-file migration/native-token

# Explicitly permit exact retry of an unresolved ORIGINAL request.
# Add --retry-unresolved to the same run command, without changing its plan.
```

`--retry-unresolved` invokes the existing operator's outcome-first, single exact
resend. It does not generate another request/key, refresh policy/versions, or
claim absence proves non-commit. Later untouched steps may run only after the
original is observed committed. `--max-mutations` (1–2200, default 100) bounds
mutation-capable operator calls in that invocation; earlier outcome checks do
not consume it. The whole-operation timeout defaults to 300 seconds and covers
file intake, checks and requests. A timeout is not a rollback certificate.

A batch is **not atomic**: earlier issue/comment commits remain even if a later
step conflicts, is refused, times out or fails locally. Preserve the entire
private work directory and confirmation hash across interruptions. Do not delete
step records to restart work. Any missing or changed prepared request requires operator investigation, even
if it belongs to a later untouched step. It is deliberately not auto-repaired
into a new request. `not_started_locally` means no local dispatch was recorded,
not proof that nobody else could have submitted an exported original.

## Ownership, signals and limitations

Only one `run` owns a job's sender lock. Normal completion/error/SIGTERM cancels
local waits and releases the owned lock; a SIGKILL leaves it blocking. No
age-based lock stealing occurs. `status` can still recover an original outcome
with the stale lock present. Before manually removing a killed sender's lock,
the operator must independently establish that its process is no longer running
and preserve every other job/step file. Do not remove locks based on time alone.

Files and directories are owner-private; inputs are regular single-link files,
final symlinks are refused and exact descriptors/parent directories are synced.
This trusted-local POSIX profile is not a hostile same-UID sandbox or a hardware
power-loss proof. Blocking filesystem operations can delay cancellation and
cleanup beyond the nominal deadline. Do not modify files inside an active job.

Legacy v1 plans retain their original credential restriction and require stable
token-to-principal mapping and repository incarnation. Scoped v2 plans refuse
principal reassignment and repository re-creation, including when the original
key has not been observed. The replacement credential still needs the current
native grants; possession of an old plan never bypasses revocation or policy.

Exit codes: 0 for successful capture/inspection/preparation or all planned steps
observed committed; 1 for a bounded prefix, not-started or unresolved original;
3 for a canonical refusal; 2 for an error. Error reports retain partial progress
and any just-validated terminal. If stdout fails after completion, the error
separately carries `completed_result`; the exit status does not undo publication.

## Verification and remaining acceptance

```sh
node --test \
  tests/operator/issue-native-absence.test.mjs \
  tests/operator/github-issue-source.test.mjs \
  tests/operator/github-issue-import.test.mjs \
  tests/operator/github_issue_capture_compatibility.test.mjs \
  tests/operator/github_issue_lock_capture.test.mjs \
  tests/operator/github_issue_lock_migration.test.mjs
```

These tests execute the shipped JavaScript capture/compiler, IssueClient,
runIssueOperation, filesystem custody and real CLI child processes. Source HTTP
responses are controlled GitHub fixtures; the loopback receiver is explicitly a
native-schema contract peer, **not `fg`**. They do not establish native
policy/CAS correctness, live GitHub compatibility, production TLS behavior,
hardware crash durability or full FG-049 acceptance.

The lock regressions cover all open/closed and locked/unlocked combinations,
source changes between observations, exact command limits, complete migration
preflight, interruption before the final lock, lost replies, explicit original-key
retry and changed later requests. Frozen v1 data from `5ddaab7c` checks every
capture, compiled-plan, request and retry-key commitment, including already locked
sources. A pre-upgrade acquisition-session regression resumes only its missing
batch in the original v1 dialect.

The native destination campaign is
`scripts/e2e/suites/operator/github_issue_migration.sh`, discovered by
`./scripts/verify.sh operator`. It runs this CLI and the complete migration CLI
against a prebuilt Rust node in both object formats, then reads the resulting
issue histories independently through `fg issue`. Source inputs are synthetic
GitHub captures; there is no native response peer in this campaign. It checks
literal bodies/comments and authenticated native authorship, original-request
recovery, mutation bounds, occupied destinations, denied writes, tampered later
requests and a disabled issue service. The disabled-service response is the
documented 403; enabling the service permits only an explicit retry of the
unchanged original request. Every native listener must drain normally.

See [the complete migration guide](GITHUB_ISSUE_MIGRATION_EXECUTION.md#native-destination-campaign)
for the focused command and proof boundaries. These checks do not establish
live GitHub acquisition, production TLS, hardware crash durability or complete
FG-049/every-entrypoint acceptance.

## Preserve native milestone membership

Use `map-milestones` to place imported issues in existing destination milestones.
Select an open destination milestone and its observed version for each distinct
GitHub milestone ID in the capture. Record the full decimal GitHub ID as a
string. For example, this private mapping selects destination milestone 7 at
version 3 for every captured issue belonging to GitHub milestone 12345678.

```json
{
  "schema": "frankengit-github-milestone-map-v1",
  "capture_sha256": "<sha256 of the selected V2 or V3 capture>",
  "mappings": [
    { "source_milestone_id": "12345678", "destination_milestone": 7, "expected_milestone_version": 3 }
  ]
}
```

```sh
node scripts/import_github_issues.mjs map-milestones \
  --capture capture.json --map milestones.json --out mapped-v4.json
node scripts/import_github_issues.mjs inspect --capture mapped-v4.json
```

The offline command writes a new capture. Use its path and digest when preparing
a single import or selecting captures for a whole migration. To preserve both
assignees and milestones, run `map-assignees` first and pin the resulting V3
capture in the milestone map. Different source milestones require distinct
destination numbers within each map. Source and destination issue numbers may
differ by the selected import offset. Destination milestone numbers are absolute.

The importer opens each issue, applies any mapped assignees, then sends one
version-checked `set-milestone` request for each issue with a mapped milestone.
It imports comments and applies the source close and lock states afterward.
Original milestone details remain in the issue attribution. If the destination
milestone closes or changes version, native admission can refuse membership.
Earlier committed steps remain visible. Resume and status use the prepared keys.
