# Merge queues in the browser

Open `<repository-route>/ui/queues/` to inspect and manage the native merge
queues and land an exact queue head by fast-forward, an inspected native
two-parent merge commit, or an explicitly selected squash commit. This is a client
of the existing authenticated queue and outcome APIs. Queue order, PR state,
branch protection and publication remain owned by native admission.

The page is served when either `--allow-queues` or `--allow-queue-landings` is
enabled. Its local static assets work without enabling the PR or source browser.
The deployment switches and token scopes still govern each API independently:

| Operation | Required token scope |
| --- | --- |
| List or inspect queues | `queues-read` |
| Enqueue, dequeue or reorder | `queues-write` |
| Load an exact PR observation | `pulls-read`, with the PR API enabled |
| Prepare a queue-head merge or squash candidate | Independent `read`, `pulls-read`, and `queues-read` on one credential; PR and queue APIs enabled |
| Inspect the complete candidate bundle | Independent `read` and `pulls-read`; PR API enabled |
| Submit an exact queue-head landing | `queues-land`, with queue landings enabled |
| Recover the original transaction outcome | `outcomes-read`, with outcome recovery enabled |

Queue management permission does not authorize landing. Landing also checks the
target reference ceiling and current native protection, review and workflow
requirements. Tokens are never combined to manufacture a larger grant.

## Inspect and prepare

List pagination retains its original snapshot. Selecting a queue shows its
version, target branch, full execution order and current first entry. An entry
being first does not establish that its checks or reviews permit publication.
Refresh explicitly to observe a newer snapshot; prepared requests retain their
original coordinates.

The first enqueue creates a queue at version zero. An existing empty queue still
has its original target and a positive version. Enqueue binds the exact open PR
version, source and target branches and observed tips. Existing PR observations
can supply those values when the credential has the separate read grant.
Reference byte fields preserve names that cannot be represented as UTF-8.

Dequeue requires an explicit reason. Reorder supplies the complete membership
once each in the intended order. Neither operation moves a Git reference.

Fast-forward landing additionally binds the exact first queued PR and a positive
policy epoch. The caller supplies the observed policy epoch; the browser does
not infer approval from queue position or a green-looking row. Divergence or a
stale observation remains a native refusal. There is no force or automatic
merge-method fallback.

## Diverged queue heads: prepare, inspect and land

Select **Prepare merge candidate** or **Prepare squash candidate** on the first
queue entry, or choose the corresponding explicit action. Squash produces one
commit with the exact target tip as its sole parent; merge-commit retains the
ordered target and source parents. Load the PR coordinates at the selected snapshot,
enter the observed policy epoch, and supply the author, committer, positive Unix
timestamp and exact commit message. The browser supports text or hex-encoded
message bytes and the native merge profiles offered by the selector.

**Prepare and inspect complete candidate** first sends a read-only request to
`queues/{number}/prepare`. It retains the queue version and first entry, exact
PR version, policy epoch, repository incarnation, both branch byte names, and
both tips. It validates the native multipart envelope, complete metadata,
candidate/bundle identities, the selected method, and the entire returned landing
command, including its method-specific route. It then
uploads those exact bytes to `pulls/{number}/inspect`, using raw reference hex
alternatives throughout. Neither request carries a publication key or creates
a transaction. Conflicts and already-up-to-date results produce no candidate;
the single-head operation always uses the first PR.

The complete native inspection must bind the same PR/policy/ref/tip subject,
bundle SHA-256 and candidate identity. The browser also checks the native Git
commit-body hash, the selected method's parent shape, direct target-to-candidate
comparison, every changed path, and every text-hunk span. A squash candidate
must have exactly the target parent; a merge commit must have the ordered target
and source parents. A different method or parent shape cannot substitute for the
selected candidate. When inspection advances to a later repository snapshot,
the browser reads the queue at that exact snapshot and checks the original
queue version, target branch and first entry again. Rebase preparation sends the
queue version and repository incarnation to the queue endpoint, which selects
the head PR and replays its commits at one snapshot.
Unrelated repository writes can proceed. A changed queue requires a fresh
selection before the candidate can be exported or staged. The page displays every returned changed
path and hunk using literal text. Binary changes retain exact object identities
and sizes; the native report excludes their object bodies.

Download the exact bundle and complete inspection with the original native
landing form. **Export candidate for independent PR review** produces the PR
browser's import format for text and byte-only branch references. A reviewer
uses their own credential on the Pull requests page; import performs native
reinspection before any explicit approval, changes requested or withdrawal.
The subject retains exactly one text or hex encoding per reference. Native
reply validation compares exact bytes, including when a reference has no text
label. The candidate commit, merge base and exact bundle remain unchanged
through export, reinspection and subsequent candidate sharing. The selected merge
method is preserved in the exported artifact. The queue owner
retains the original landing guards and stages that same candidate after its
independent reviews. Preparation and inspection do not manufacture reviews,
workflow checks, or a landing grant. See the
[PR review workflow](PR_BROWSER_MERGE_WORKFLOW.md) for its separate metadata
editing and fast-forward publication limits.

**Stage this inspected candidate landing** prepares a local multipart request
to `queues/{number}/land-candidate` for merge-commit or
`queues/{number}/land-squash` for squash. Save its private recovery receipt, review
the exact coordinates, then confirm and send. Landing rechecks the canonical
queue head, both versions/tips, policy, eligible independent reviews and
required checks, then atomically publishes the target update, PR merge and
queue completion. Draft changes, selection changes, cancellation and disconnect
invalidate the inspected candidate; they cannot rewrite an already staged or
dispatched command. No uninspected candidate can be staged through the ordinary
queue management method.

## Continue after a target move

Load the latest queue and select **Refresh target for PR** on its first entry.
Enter the expected policy epoch and choose **Read target and prepare PR refresh**.
The browser reads the open PR and the target branch at the selected snapshot
using their exact byte names. The prepared form retains the original PR title
and body, source and target names, source tip, old and live target tips, queue
and PR versions, and policy epoch. Preparation requires queue-read, PR-read and
source read access. Inspect the two target IDs, save the private recovery receipt
and confirm before sending. The server requires both queue-write and PR-write
grants on the same credential.

A committed refresh advances the PR version by one. Load the queue again and
prepare the next landing against the new subject. If the reply is interrupted,
import the saved receipt and look up or retry the original request. Recovery
retains the complete original title and body and needs no new branch or PR read.
[Native refresh semantics](NATIVE_HTTP_QUEUES.md#refresh-the-next-queue-head-after-a-target-move)

## Test an ordered prefix

Select a queue and choose **Test an ordered prefix of this queue**. Enter the
number of PRs, expected policy epoch and commit parameters. The browser reads
each of the first 1–16 PRs at the displayed queue snapshot. The original
sources, target and recorded tips must agree across these reads.

**Prepare ordered prefix** submits those guards to the native prefix endpoint.
Each projected merge uses its predecessor as its first parent. The browser
checks the ordered subjects, projected parents, final commit and tree, bundle
length and SHA-256. A complete preview offers the bundle (up to 16 MiB) and a
JSON report for download. A stopped preview identifies the first unfinished
PR and lists any conflict paths. Draft edits and disconnect clear the preview.
Queue-head landing uses its separate candidate inspection and publication flow.
[Native protocol](NATIVE_HTTP_QUEUE_PREFIX_PREPARATION.md)

## Save, send and recover

Preparing a change performs no mutation. Review its exact coordinates, save its
private recovery receipt and then send explicitly. Subsequent form edits cannot
change the prepared body or idempotency key.

The receipt binds the repository route, tenant, repository incarnation, native
object format, credential fingerprint, selected landing action, complete command
and original key. It
contains no bearer token. Protect it as private repository data. Restoring a
receipt validates its commitment and does not dispatch work.

Target-refresh receipts allow up to 512 KiB for escaped PR body text. Existing management/fast-forward receipts retain the
`frankengit-queue-retry-v1` format and 256 KiB limit. Candidate landings use
`frankengit-queue-candidate-retry-v1` with a 24 MiB limit, including the exact
original method-specific landing action, landing form and base64 bundle.
Changing the action or method cannot reuse the original key. Its deterministic multipart boundary,
original nonce and fingerprint reconstruct identical request bytes and the
original key after reopening. Import validates those commitments without
preparing a replacement candidate, reading the current queue, or claiming new
inspection. A native historical terminal receipt describes that original
decision even if the queue, tips or policy have since changed.

An interrupted request remains unresolved until a validated native terminal
decision settles it. Retrying uses the original body and key. Outcome recovery
only looks up that original key and does not resubmit the change. Missing seals,
undecided outcomes and lost replies do not prove that nothing committed.

An explicitly selected recovery-only connection can use a replacement token
for the original principal when it has the independent outcome grant. That
connection cannot read queues, prepare changes or resend writes. Ordinary
reconnection retains the original credential-fingerprint requirement.

Committed queue management reports no reference changes. A committed landing
reports the original atomic target move, PR merge and queue transition; it is
not reconstructed from today's queue. A canonical refusal remains the same
refusal when retried. Prepare a new request with a new key only for an explicitly
new attempt.

## Boundaries and verification

The page uses literal DOM text, same-origin authenticated requests, finite
response budgets and checked numeric coordinates. Tokens remain in memory;
disconnect clears visible private observations while retaining unresolved
token-free custody. Cancelling reads does not discard or establish rollback of
a write.

Queue candidate bundles are limited to 16 MiB, preparation metadata to 2 MiB,
and full inspection responses to 8 MiB. Preparation and inspection share a
60-second total browser read deadline in addition to individual transport
deadlines. Cancellation, credential changes and late hash/read completions
cannot select an obsolete candidate. Downloads use inert MIME types and
temporary object URLs that are revoked on disconnect and page exit.

Focused client and controller tests live in
`tests/browser/queues-native.test.mjs`,
`tests/browser/queues-candidate.test.mjs`, and
`tests/browser/queues-view.test.mjs`; raw-reference independent review and
recovery coverage also lives in `tests/browser/pulls-raw-references.test.mjs`.
Run each directly with the selected Node
runtime to see its registered cases. These tests use explicit API/DOM doubles.
They do not establish live-browser interoperability or native queue correctness.
The existing `queue_http`, `queue_landing_http` and `queue_preparation_http`
native integration targets cover the corresponding service boundaries.

The native wire contracts are documented in
[`NATIVE_HTTP_QUEUES.md`](NATIVE_HTTP_QUEUES.md) and
[`NATIVE_HTTP_QUEUE_PREPARATION.md`](NATIVE_HTTP_QUEUE_PREPARATION.md).
