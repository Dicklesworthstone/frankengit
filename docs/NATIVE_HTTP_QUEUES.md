# Authenticated HTTP merge queues

The smart HTTP server exposes durable queue reads, enqueue, dequeue, reorder,
guarded queue-head target refresh and independently authorized fast-forward,
prepared two-parent, squash or complete-series rebase queue-head landing through the native
repository authority. Writes use the same canonical commands, exact predecessor
checks and recoverable outcomes as `fg queue`. No separate queue database is
introduced.

## Enable the surface

Start the existing smart HTTP server with `--credentials-file` and
`--allow-queues`. Queue access is disabled by default. The listening receipt
reports `queues_enabled`.

Enable queue-head publication separately with `--allow-queue-landings`. It also
requires `--credentials-file` and is disabled by default. Its listening receipt
field is `queue_landings_enabled`. Either deployment switch can be enabled
without the other.

Add the required independent scopes to a credential row:

| Scope | Permission |
|---|---|
| `queues-read` | List/read queues; with `read,pulls-read`, prepare an exact queue-head candidate |
| `queues-write` | Enqueue, dequeue and reorder; with `pulls-write`, refresh the exact queue head's recorded target |
| `queues-land` | Land exactly the first queued PR by fast-forward or an uploaded two-parent, squash or complete rebase candidate, subject to its target ref ceiling and canonical protection |
| `outcomes-read` | Recover a prior transaction through the separate outcome API |

The credential scope order extends the existing grammar by appending
`queues-read,queues-write,queues-land` after `artifact-read`. Existing credentials keep
their original permissions. Neither `receive`, PR, review nor merge scopes
implicitly grant queue access. A write-only queue token does not grant reads.
Neither `queues-write` nor `merges-write` grants queue landing, and `queues-land`
grants no reads, membership management, reviews, Git pushes or ordinary PR merges.
The server's static token profile does not grant queue scopes.

The authenticated token supplies the principal. Requests cannot supply an actor,
principal or trusted-local assertion. Queue management changes queue metadata;
it does not publish a ref move, merge a PR or bypass protected merge admission.
A v2 credential with ref-write ceiling `none` can therefore manage queue intent.
Landing requires a ceiling that permits the target branch; selecting only the
source branch is insufficient. The source is read and retained, not rewritten.

Credential files are revalidated using the existing request authentication path.
Revoked tokens, corrupt tables and foreign-incarnation tables refuse. Credentials,
route, grant and deployment ceiling are checked before accepting a request body
or sending `100 Continue`.
For candidate landings, the target reference ceiling is checked after decoding
the closed command fields and before native bundle intake or outcome recovery.

## Routes

The paths below follow the configured repository route, for example
`/project.git/api/v1/queues`.

| Method | Path | Operation |
|---|---|---|
| `GET` | `/api/v1/queues` | List complete visible queues |
| `GET` | `/api/v1/queues/{number}` | Read one visible queue |
| `POST` | `/api/v1/queues/{number}/enqueue` | Insert or replace an exact PR candidate |
| `POST` | `/api/v1/queues/{number}/dequeue` | Remove an entry with an explicit reason |
| `POST` | `/api/v1/queues/{number}/reorder` | Set the complete nonempty execution order |
| `POST` | `/api/v1/queues/{number}/refresh` | Update only the current head PR's recorded target, preserving queue state |
| `POST` | `/api/v1/queues/{number}/prepare` | Read-only preparation of the exact queue-head/PR candidate at one authority head |
| `POST` | `/api/v1/queues/{number}/prepare-rebase` | Prepare a complete linear replay or inspect its first stop for the exact idle queue head |
| `POST` | `/api/v1/queues/{number}/land` | Atomically fast-forward the exact queue head and merge its PR |
| `POST` | `/api/v1/queues/{number}/land-candidate` | Atomically publish an uploaded two-parent candidate for the exact queue head |
| `POST` | `/api/v1/queues/{number}/land-squash` | Atomically publish an uploaded single-parent squash candidate for the exact queue head |
| `POST` | `/api/v1/queues/{number}/land-rebase` | Atomically publish an uploaded complete linear rebase series for the exact queue head |

Use `Authorization: Bearer <token>`. List/show reads accept no body or idempotency header.
Every write requires the original client `Idempotency-Key` header. Management
and fast-forward landing use `Content-Type: application/x-www-form-urlencoded`.
Candidate landing uses the closed multipart profile below. Unknown or inapplicable fields, duplicate scalar
fields, malformed encodings and noncanonical integer spellings refuse.

Candidate preparation is a body-bearing read requiring `--allow-pulls` and
`--allow-queues`, plus `read,pulls-read,queues-read` on the same credential. It
accepts no idempotency key and returns the existing binary candidate bundle
profile with exact original queue landing coordinates. See
[HTTP queue-head preparation](NATIVE_HTTP_QUEUE_PREPARATION.md) for its closed
input, finite bounds and independent review/landing permissions.

## Exact write coordinates

Every write includes these form fields:

| Field | Meaning |
|---|---|
| `expected_incarnation` | Exact current repository incarnation, lowercase hexadecimal |
| `object_format` | `sha1` or `sha256`, matching the repository |
| `expected_version` | Exact queue version; `0` only for a first enqueue |
| `target_ref` or `target_ref_hex` | Exactly one encoding of the full target branch name |

Enqueue additionally requires `pull_request`, `expected_pull_request_version`,
`source_ref` or `source_ref_hex`, `expected_source_tip`, and
`expected_target_tip`. Optional `priority` is an unsigned 32-bit integer,
defaulting to zero. Object IDs must be nonzero, lowercase and native to the
repository format. The open PR, its exact version, its recorded branches/tips
and both live refs must agree with the request.

```bash
curl --fail-with-body "$BASE/api/v1/queues/1/enqueue" \
  -H "Authorization: Bearer $QUEUE_TOKEN" \
  -H 'Idempotency-Key: enqueue-pr-42-observation-1' \
  --data-urlencode "expected_incarnation=$INCARNATION" \
  --data-urlencode 'object_format=sha1' \
  --data-urlencode 'expected_version=0' \
  --data-urlencode 'target_ref=refs/heads/main' \
  --data-urlencode 'pull_request=42' \
  --data-urlencode 'expected_pull_request_version=1' \
  --data-urlencode 'source_ref=refs/heads/feature' \
  --data-urlencode "expected_source_tip=$SOURCE_COMMIT" \
  --data-urlencode "expected_target_tip=$TARGET_COMMIT" \
  --data-urlencode 'priority=10'
```

Dequeue requires `pull_request` and `reason`, one of `withdrawn`, `conflict`,
`check-failed`, `base-moved`, `evicted` or `admin-override`. Reasons describe the
action and do not grant permissions.

Reorder requires one repeated `entry` field for each current PR, exactly once,
in the intended order. An empty, incomplete, duplicated or foreign membership
refuses. Higher priority normally enters first, with FIFO among equal priorities;
an explicit reorder persists its supplied order.

The target branch remains bound to the queue number after all entries are
removed. An empty existing queue requires its current positive version.

## Refresh the next queue head after a target move

`POST /api/v1/queues/{number}/refresh` updates the current idle queue head's
recorded target to an explicitly observed live target. Enable both
`--allow-queues` and `--allow-pulls`, and grant both `queues-write` and
`pulls-write` to the same credential. A queue-only, PR-only, read or landing
credential does not authorize this operation. A v2 ref-write ceiling of `none`
is sufficient because refresh publishes no Git ref change.

Refresh requires all common write coordinates and the following exact original
observations:

| Field | Meaning |
|---|---|
| `pull_request` | Current first queued PR |
| `expected_pull_request_version` | Exact current PR version, with room for one successor |
| `expected_policy_epoch` | Exact current repository policy epoch |
| `source_ref` or `source_ref_hex` | Exactly one encoding of the unchanged source branch |
| `expected_source_tip` | Unchanged source commit, matching the PR, queue entry and live ref |
| `expected_recorded_target_tip` | Target commit currently recorded in the PR |
| `expected_target_tip` | Newly observed live target commit, distinct from the recorded target |
| `title` | Exact current PR title |
| `body` | Exact current PR body, including an explicitly empty value |

The full original title and body are part of the sealed request. The server
does not fill them from the latest PR state or overwrite a concurrent edit.
Queue and PR versions and the policy epoch must be positive. The queue version
does not advance and needs no successor capacity.

```bash
curl --fail-with-body "$BASE/api/v1/queues/1/refresh" \
  -H "Authorization: Bearer $QUEUE_AND_PULL_TOKEN" \
  -H 'Idempotency-Key: refresh-pr-43-target-observation-1' \
  --data-urlencode "expected_incarnation=$INCARNATION" \
  --data-urlencode "object_format=$OBJECT_FORMAT" \
  --data-urlencode "expected_version=$QUEUE_VERSION" \
  --data-urlencode "expected_policy_epoch=$POLICY_EPOCH" \
  --data-urlencode 'pull_request=43' \
  --data-urlencode "expected_pull_request_version=$PR_VERSION" \
  --data-urlencode 'source_ref=refs/heads/next-feature' \
  --data-urlencode 'target_ref=refs/heads/main' \
  --data-urlencode "expected_source_tip=$SOURCE_COMMIT" \
  --data-urlencode "expected_recorded_target_tip=$RECORDED_TARGET_COMMIT" \
  --data-urlencode "expected_target_tip=$LIVE_TARGET_COMMIT" \
  --data-urlencode "title=$EXACT_PR_TITLE" \
  --data-urlencode 'body@exact-pr-body.txt'
```

Success publishes one native PR Update event and one Repository Commit Record.
It advances the PR by one version while preserving its other metadata and the
entire queue, including membership, version, order, priorities and enqueue
actors. The response records `proposed_action.name: "refresh"`, both target
observations, `refs_changed: false`, `queue_changed: false` and
`pull_request_changed: true`. A canonical refusal reports the latter as
`false`.

Prepare the new exact PR version against the new target, then obtain the
required evidence for that candidate before landing. Refresh supplies no
review, workflow check, merge authority or automatic workflow execution.
Changed source content, a different head, an active queue batch, stale
versions, changed policy and mismatched metadata refuse. Refresh is an explicit
operator or client action. The [workflow watcher](NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md)
performs it only when its separate automatic-refresh principal is explicitly
configured; an HTTP queue grant does not enable that controller.

The refresh form is bounded to 256 KiB so a percent-encoded native PR body of up
to 64 KiB fits. Titles retain the native 256-byte bound. Smaller configured
server limits take precedence. Both content-length and chunked framing follow
the existing bounded form parser.

If the response is lost, retry the complete original form and key. A terminal
result remains the original result after a subsequent PR edit, queue landing
or restart. Current credential and deployment grants still apply before
recovery; `outcomes-read` remains an independent recovery path for the original
principal and key.

## Exact queue-head landing

The landing form includes every common write coordinate, plus `pull_request`,
`expected_pull_request_version`, `expected_policy_epoch`, exactly one of
`source_ref` or `source_ref_hex`, `expected_source_tip`, and
`expected_target_tip`. The queue, PR and policy versions must be positive. The
queue version must leave room for two events and the PR version for one. The
source and target branch names and tips must be distinct. There is no `priority`
field for landing.

```bash
curl --fail-with-body "$BASE/api/v1/queues/1/land" \
  -H "Authorization: Bearer $LAND_TOKEN" \
  -H 'Idempotency-Key: land-pr-42-observation-1' \
  --data-urlencode "expected_incarnation=$INCARNATION" \
  --data-urlencode 'object_format=sha1' \
  --data-urlencode 'expected_version=5' \
  --data-urlencode "expected_policy_epoch=$POLICY_EPOCH" \
  --data-urlencode 'pull_request=42' \
  --data-urlencode 'expected_pull_request_version=3' \
  --data-urlencode 'source_ref=refs/heads/feature' \
  --data-urlencode 'target_ref=refs/heads/main' \
  --data-urlencode "expected_source_tip=$SOURCE_COMMIT" \
  --data-urlencode "expected_target_tip=$TARGET_COMMIT"
```

Admission verifies that this is the first queued PR, its open canonical state
and version match, the recorded and live branch tips agree, and the selected
policy epoch is current. It proves target ancestry from native Git objects and
enforces current branch policy, required reviews and workflow checks. A transport
grant supplies permission to submit; it cannot supply an approval or successful
check. There is no merge-method fallback, force option, bundle upload or
caller-supplied batch result in this endpoint.

Successful landing moves the target to the existing source commit and publishes
queue `BatchFormed`, PR `MergeCommittedNative`, and queue `BatchLanded` together
in one Repository Commit Record. The queue advances by two versions, the PR by
one, and remaining entries retain their order. No source ref, synthetic ref or
new commit is created. Divergent candidates refuse this fast-forward profile.

## Prepared two-parent candidate landing

Use `POST /api/v1/queues/{number}/land-candidate` for a prepared divergent queue
head. It has the same independent `queues-land` grant, `--allow-queue-landings`
deployment switch and v2 target reference ceiling as fast-forward landing.
The server retains the credential's real authentication provenance. Neither
`queues-write` nor ordinary PR merge permission authorizes this endpoint.

The request uses `multipart/form-data` with exactly one `command` part and at
most one `bundle` part, in either order. The command's media type is
`application/x-www-form-urlencoded` (also accepted with `; charset=utf-8`);
the bundle's is `application/x-git-bundle` or the existing
`application/octet-stream` alias.
The existing bounded candidate-upload parser owns the framing. Filenames are
ignored; they are never server filesystem paths. Unknown/duplicate parts,
nested multipart, transfer encodings, preambles, epilogues and invalid boundaries
refuse.

The command includes all fast-forward landing coordinates above and these two
additional required native object IDs:

| Field | Meaning |
|---|---|
| `merge_base` | Exact common ancestor used to construct the candidate |
| `expected_commit` | Exact prepared two-parent commit to publish |

The method is fixed to `merge-commit`. There is no caller-selected method,
squash fallback, force flag, priority, actor, reviewer list, check result or
batch-success assertion. A candidate must be distinct from the source, target
and merge base. Source/target refs and tips must remain distinct, and all IDs
must use the repository's native hash format.

Prepare the candidate with `fg queue prepare` or the native preparation APIs,
and retain its exact bundle and observations. Put the complete URL-encoded
command in `queue-candidate.form`, including the two fields above, then submit:

```bash
curl --fail-with-body "$BASE/api/v1/queues/1/land-candidate" \
  -H "Authorization: Bearer $LAND_TOKEN" \
  -H 'Idempotency-Key: land-pr-42-candidate-1' \
  -F 'command=<queue-candidate.form;type=application/x-www-form-urlencoded' \
  -F 'bundle=@queue-candidate.bundle;type=application/x-git-bundle'
```

The node privately quarantines new bundle bytes, verifies native object identity,
ordered parents `[target-before, source]`, common ancestry and closure, and
rechecks the exact queue head, PR version, live refs and policy epoch at every
publication basis. It enforces the actual candidate's required reviews, canonical
workflow checks and authentication policy. Queue-required branch protection is
satisfied only by that authenticated canonical queue selection.

Success publishes the target move, queue formation, native PR merge and queue
completion as one decision and one RCR. The queue advances by two versions and
the PR by one. The source ref and remaining queue order stay intact. The retained
receipt has `proposed_action.name: "land-candidate"`, `method: "merge-commit"`,
`merge_base` and `expected_commit`; it never substitutes today's queue state.

A bundle is needed for new work. After a terminal decision, the identical command
and original principal/key can recover it with an absent or empty bundle part;
new-work quarantine and current repository policy do not rewrite that decision.
Current HTTP credentials, deployment switches and target reference ceilings
still apply before native recovery. If the target ceiling was narrowed, use
separately granted `outcomes-read`. Missing bytes, a disconnect or an unknown
transport result do not prove that an earlier attempt failed to publish.

The command remains bounded to 64 KiB and the bundle to 64 MiB within the shared
bounded multipart envelope. A smaller configured server body limit takes
precedence. This endpoint publishes an already prepared candidate; it does not
start workflows, synthesize approval, refresh stale observations or automatically
retry a different candidate.

## Prepared squash candidate landing

Use `POST /api/v1/queues/{number}/land-squash` for an explicitly prepared squash
candidate. It accepts the same multipart command fields and upload bounds as
`land-candidate`, including the exact `merge_base` and `expected_commit`, and
requires the same independent `queues-land` grant, deployment switch and target
reference ceiling. The method is fixed by the endpoint to `squash`; the command
accepts no method override.

Prepare with `method=squash` on the [queue preparation endpoint](NATIVE_HTTP_QUEUE_PREPARATION.md)
or `fg queue prepare --method squash`. Preserve the returned landing path and
command form alongside the exact bundle. Then submit that form and bundle to
the returned `/land-squash` path with a caller-owned original key. Inspection,
reviews and required workflow checks remain independent operations bound to
this exact candidate.

Native quarantine verifies that the candidate has exactly one parent, the
original target tip, and checks its native identity, common ancestry and object
closure. Publication rechecks the same queue-head, PR, ref and policy guards
and atomically advances the target, merges the PR and completes the queue head.
The source ref is unchanged. Its receipt records
`proposed_action.name: "land-squash"` and `method: "squash"`.

The squash request retains a distinct sealed method identity. A two-parent
candidate cannot enter this path, a squash candidate cannot use
`land-candidate`, and a key sealed for either method cannot be reused for the
other. Known-terminal retry accepts an absent or empty bundle under the same
original method, coordinates and key, including after later queue/policy
changes. HTTP credentials and target-write ceilings are still checked before
native recovery. Unknown work with missing or corrupt bytes cannot publish.

## Complete rebased-series landing

Use `POST /api/v1/queues/{number}/land-rebase` to retain the individual commits
of the exact queue-head PR on the target's current history. It takes the same
closed multipart command fields and bounds as `land-candidate`, including
`merge_base` for the original replay upstream and `expected_commit` for the
final rewritten commit. The method is fixed to `rebase`; the body cannot select
a method, supply an actor, claim approval or assert that checks passed.

Prepare the series with a form-encoded `POST /api/v1/queues/{number}/prepare-rebase`.
Use the same PR rebase fields for the exact refs, tips, PR version, policy epoch,
upstream, committer, timestamp and empty policy as the
[PR rebase HTTP workflow](NATIVE_PULL_REQUEST_REBASE.md). Add `pull_request`,
`expected_queue_version` and `expected_incarnation`. Use the three preparation
read grants on one credential and omit the idempotency key. The server requires
the named PR to be first in the idle queue and verifies the PR and queue
coordinates at the same authority head. A moved subject returns HTTP 409.
Refresh a stale recorded target explicitly before preparing it again.

The response metadata uses `type: "queue_rebase_preparation"` and a `queue`
object containing `number` and `expected_version`. A clean response includes
the complete binary bundle and final candidate commit in the ordinary rebase
multipart format. A stopped response carries the original stopped commit and
provisional steps as JSON. Inspect a clean artifact through the PR
`inspect-rebase` endpoint and retain its original coordinates for landing.

Put the complete original form in `queue-rebase.form`, with the same twelve
required coordinates as candidate landing (using exactly one text or hexadecimal
encoding for each ref), then submit the inspected bundle:

```bash
curl --fail-with-body "$BASE/api/v1/queues/1/land-rebase" \
  -H "Authorization: Bearer $LAND_TOKEN" \
  -H 'Idempotency-Key: land-pr-42-rebase-1' \
  -F 'command=<queue-rebase.form;type=application/x-www-form-urlencoded' \
  -F 'bundle=@queue-rebase.bundle;type=application/x-git-bundle'
```

The independent `queues-land` credential scope, `--allow-queue-landings`
deployment switch and target-write ceiling are required. Queue membership
permissions and ordinary PR merge grants do not authorize landing. Required
reviews use the existing PR review endpoint with `method=rebase`; required
candidate workflow checks must name this exact complete series.

Native admission verifies the original source ancestry and every rewritten
commit, including each single parent and complete object closure. The chain
starts at the observed target tip and ends at `expected_commit`. Intermediate
path changes remain visible to review-policy selection even if a later commit
removes the path. Queue, PR, live ref and policy observations are rechecked at
each publication basis. Only the target ref moves; the source keeps its original
commits. The PR merge, queue formation and queue completion share one authority
decision and one RCR. The PR advances once and the queue advances twice.

The response records `proposed_action.name: "land-rebase"` and `method: "rebase"`
with the original guards. Rebase retains a separate sealed method identity from
merge-commit, squash and fast-forward. A two-commit rebased series cannot be
submitted as a squash candidate, and changing a decided method or guard under
the same principal/key refuses.

After a terminal result, an identical retry can omit the bundle or send an empty
bundle part, including after restart or later queue movement. A prior refusal
remains refused after subsequent approval. Current HTTP credentials, deployment
switches and target-write ceilings still apply before native recovery; use the
independent outcome API when the write ceiling has been narrowed. A fresh
request without valid complete bundle bytes cannot publish. A lost response
or `outcome_unknown` does not establish rollback.

### Browser rebase workflow

The queue page at `/ui/queues/` supports the complete rebase lifecycle. Enable
the queue and PR read surfaces and use a credential with the independent
`read,pulls-read,queues-read` grants to prepare and inspect. Landing still
requires the separately enabled `queues-land` authority and target-write
ceiling described above.

1. Load the queue, select **Prepare rebase series** on its first entry, and load
   the head PR's coordinates at the selected queue snapshot. Retain the exact
   queue version, PR version, native source/target reference bytes and tips, and
   explicitly enter the expected policy epoch. A stale target requires an
   explicit target refresh and new observations before preparation.
2. Enter the upstream boundary excluded from the replayed source suffix, the
   committer and timestamp, and an explicit empty-commit policy (`stop`, `drop`
   or `keep`). Choose direct path matching or exact rename detection. Rebase
   preserves original authors and messages; it does not use the merge/squash
   author or message controls.
3. Choose **Prepare and inspect complete candidate**. Queue-scoped
   `prepare-rebase` returns the original queue and PR observations with the
   candidate bytes. The PR `inspect-rebase` endpoint verifies the full
   series against those observations. Both requests use bounded reads.
4. Inspect every rewritten commit's hash, native author/message bytes, single
   parent, tree, and intermediate changes. The original source-to-final
   comparison is shown separately, so a temporary protected-path change cannot
   disappear behind an empty final diff. Native commit text previews share a
   512 KiB display budget; clipping is explicit, while the complete inspection
   download retains every verified commit body and comparison.
5. Export the exact candidate for independent review on the Pull requests
   page, and collect any required checks for that complete series. Text and
   native byte reference identities survive this handoff. Stage the inspected
   landing, save its private recovery receipt, then explicitly confirm and send
   it to `/queues/{number}/land-rebase`. Native admission rechecks the original
   queue, PR, refs, policy and evidence before the coupled publication.

A conflict or `became_empty` result shows the stopped source commit and any
provisional completed steps, but exposes no publishable bundle or staging
control. An empty stop can be prepared again after an explicit policy choice.
A conflict can be resolved through the PR rebase workflow and its completed
candidate exported for import here. Changing the source instead requires new
queue/PR observations and any corresponding evidence.

**Import an independently prepared candidate** accepts the existing
`frankengit-browser-candidate-v1` JSON artifact, bounded to 24 MiB with the
existing 16 MiB bundle limit. First select the exact queue head, landing method,
PR coordinates and policy epoch. The artifact must match that repository
incarnation, method and complete subject. The browser verifies the checksum and
always sends the original bundle through a fresh native inspection; an
exported report or checksum never substitutes for verification. A rebase uses
`inspect-rebase`, and a generic merge inspection cannot unlock its staging
control. Imported artifacts do not need new author, message or replay inputs;
the page identifies the absent preparation receipt instead of inventing one.

Candidate reads and imports create no transaction. Draft or method edits clear
the inspected candidate but retain any already-staged request. A lost response,
reload or later queue movement preserves its original `land-rebase` action,
exact command and bundle bytes, and original recovery key. Receipt restoration
does not inspect, prepare or send a replacement. An explicit identical retry
uses the original credential; an explicitly selected rotated recovery-only
credential can query only the original outcome. The ordered-prefix browser
preview continues to use merge commits.

## Read consistency and bounds

List queries accept `limit=1..100` (default `50`), `after`, and `expected_head`.
Use the first page's `snapshot_token` as `expected_head` for continuation;
`after` greater than zero requires it. Single-queue reads also accept
`expected_head`. Tokens pin one retained repository head across later ordinary
publications. An unavailable snapshot returns a typed conflict; it is never
silently replaced by current state.

Current hidden-ref policy applies before disclosure, including for a retained
snapshot. If a target or any source entry is hidden, the entire queue is hidden.
Single hidden and absent queues share the same `404` response. Responses include
lossless `*_ref_hex` fields for non-UTF-8 reference names.

Membership and landing forms are bounded to 64 KiB; target refresh forms to
256 KiB. Candidate uploads have the separate bundle/envelope limits above. The queue is bounded to 1,024 entries, and complete
JSON responses to the smaller of 8 MiB and the server response limit. The native
history scan bounds documented in [NATIVE_MERGE_QUEUE.md](NATIVE_MERGE_QUEUE.md)
also apply. Request a smaller list page if its complete response is too large.

## Terminal outcomes and retries

A committed write returns `200`; a canonical refused write returns `409` with
the transaction ID, decision sequence and refusal identity. A write receipt
describes that original decision. Management reports `refs_changed: false`;
landing reports `true` only for a committed decision and includes the immutable
landing guards and the fixed `method` in `proposed_action`: `fast-forward-only`
for `/land`, `merge-commit` for `/land-candidate`, `squash` for
`/land-squash`, or `rebase` for `/land-rebase`. It does
not perform a latest-state read after publication. Use a separate read for
today's queue state.

If a response is lost, retry the identical command coordinates with the same
token principal and `Idempotency-Key`. Recovery retains the original outcome
after later queue edits and process restart. Changing a sealed coordinate while
reusing a key refuses; multipart framing and form-field order are not semantic
coordinates. A decided candidate retry may omit its bundle bytes as described
above. Do not refresh versions or replace the key while recovering an ambiguous
attempt.
The outcome API is independently available when enabled with `--allow-outcomes`
and granted `outcomes-read`, including to a principal without queue scopes.

Every landing request revalidates its current deployment and credential grants.
The v2 target reference ceiling is checked before admission, including an
identical retry. If a token's ceiling no longer permits the target, resubmission
returns `403 ref_write_scope_denied`; use separately granted `outcomes-read`
with the original principal and key to recover the historical outcome. This
does not reauthorize the write. A refusal solely from the ceiling binds no
transaction, so the same command and key may be submitted after the operator
grants the target. These are the same rules as the other
[HTTP reference publishers](HTTP_REF_WRITE_SCOPES.md).

Invalid multipart framing or command fields return a pre-admission `400`;
size limits return `413`. A native missing/malformed candidate bundle that does
not produce a terminal admission result follows the established reviewed-merge
transport contract: `503 outcome_unknown`, not a canonical queue refusal or
evidence that an earlier attempt did not commit.

Authentication, malformed-envelope and resource errors are not canonical queue
refusals. A transport failure or `outcome_unknown` response is not evidence that
the publication did not commit. The existing outcome and identical-retry
contracts apply.

## Implementation and focused tests

The adapter lives in `fgit-node/src/smart_http/server/queues`; it invokes
`OneNode::admit_queue_durable_in` and the canonical snapshot APIs directly.
Fast-forward landing invokes `OneNode::land_queue_head_durable_in`; two-parent
landing invokes `OneNode::land_queue_head_bundle_durable_in`, squash invokes
`OneNode::receive_queue_squash_bundle_in`, and complete-series rebase invokes
`OneNode::receive_queue_rebase_bundle_in`. Target refresh
invokes `OneNode::refresh_queue_head_durable_in`. These paths retain the
credential's authenticated session and unchanged original key.
`crates/fgit-node/tests/queue_http.rs` exercises real TCP requests, both object
formats, live credential changes, exact retries, disconnect recovery, pagination,
restart and unchanged refs. Parser tests cover hostile envelopes and bounded
forms. Test source presence does not imply that a particular revision passed.
`crates/fgit-node/tests/queue_landing_http.rs` exercises real TCP landing in both
hash domains, atomic ref/PR/queue post-state, stale and nonhead refusals, actual
candidate review, target scope expansion and narrowing, independent outcome
recovery, lost responses and process restart. Parser and credential tests cover
strict fields, version exhaustion, equal-tip rejection and independent grants.

`crates/fgit-node/tests/queue_landing_http/candidate.rs` covers uploaded real
two-parent candidates with queue-required protection, both hash formats,
malformed/stale/scoped refusals, atomic native post-state, a lost reply and
bundle-free original recovery after process restart. These test sources do not
establish a runtime result unless executed at the named revision.

`crates/fgit-node/tests/queue_landing_http/rebase.rs` uses actual two-commit
rebased series in both hash domains. It covers required exact-series review,
one-decision target/PR/queue publication, independent deployment and credential
grants before body acceptance, live target ceiling changes, method substitution,
stale queue guards, pre-seal missing bytes, lost responses and original
committed/refused recovery without bundle bytes after restart.

`crates/fgit-node/tests/queue_landing_http/refresh.rs` covers both hash formats,
minimal dual-scope credentials with no ref-write permission, exact target-only
publication, unchanged FIFO and refs, stale observations, lost-response retry,
subsequent PR edits, original refused/committed outcomes and process restart.
Parser and credential tests cover both deployment ceilings, same-credential
grants before body acceptance, raw ref bytes and full-size encoded PR bodies.

`tests/browser/queues-rebase.test.mjs` and `queues-view.test.mjs` exercise the
browser queue rebase lifecycle with controlled HTTP/DOM peers and real native
commit hashes: both object formats, byte references, complete-series inspection,
conflict/empty stops, imported artifacts, independent PR review handoff,
substituted-method refusal, explicit staging, lost replies and original-key
recovery. They also prove that queue transport additions do not admit PR merge,
review or source publication routes. These are browser protocol/controller
tests; the native TCP suites above establish repository publication behavior.
