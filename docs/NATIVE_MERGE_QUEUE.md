# Native merge queues and atomic head landing

`fg queue` manages durable, versioned merge queues through the same repository
authority and admission path used by pull requests. Each accepted enqueue,
dequeue or reorder is a canonical forge event with an outbox obligation and one
recoverable terminal transaction outcome. `fg queue land` executes an exact
queue-head PR through native fast-forward admission and atomically publishes the
target move, PR merge and queue completion.

`fg queue refresh` updates the current head PR's recorded target after the target
branch advances. It preserves the queue's order, priority and membership, and
requires the original complete PR metadata and exact observations.

`fg queue prepare` constructs a real two-parent merge candidate by default, or
an explicit single-parent candidate with `--method squash`. The matching
`fg queue land-candidate` and `fg queue land-squash` commands validate their
respective parent shapes and publish the same atomic queue/PR/ref transition.
`fg queue land-rebase` publishes an independently prepared and reviewed complete
linear rebase series through that same queue-head protocol. It uses the existing
PR rebase preparation, inspection, review and candidate workflow commands.
The native `prepare_queue_head_rebase_bundle_in` and
`prepare_queue_head_rebase_bundle_with_profile_in` APIs additionally bind
preparation to the exact idle queue version and first PR at one authenticated
authority head.
All landing profiles handle one exact queue head. A [queue workflow watcher](NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md)
can select the current head, prepare its real candidate, execute it on a fixed
CI branch and publish exact checks. With single-head automatic landing explicitly
enabled, the watcher can land that exact candidate after its required checks
complete. A separately configured refresh principal can then update the next
head's recorded target so the same queue pipeline continues. The read-only
[HTTP prefix preparation endpoint](NATIVE_HTTP_QUEUE_PREFIX_PREPARATION.md) can
construct up to 16 ordered PRs against successive projected candidates and
return their complete native bundle. Multi-PR landing and evidence and synthetic
queue refs remain separate work under
`frankengit-fg083a-merge-queue-impl-95fm`. Queue membership and
preparation do not grant approval; landing enforces current review, check,
authentication and protected-ref rules.

## Operator boundary

Every command requires `--trusted-local`. The operator supplies the principal
for writes; this is the existing explicit operator-asserted authentication
profile, not a remote credential or an agent capability. Authenticated remote
membership management, fast-forward landing, two-parent, squash and complete
rebase candidate landing are available through the separately scoped
[HTTP queue API](NATIVE_HTTP_QUEUES.md). MCP clients can prepare and land
two-parent or squash candidates, and land independently prepared rebase series,
through the [exact queue-head tools](MCP_QUEUE_CANDIDATES.md).
Each candidate endpoint
accepts an exact prepared bundle with the queue/PR/ref/policy observations;
HTTP publication does not construct or refresh that candidate implicitly.
Queue-head rebase publication is available through the trusted-local CLI,
native node API, authenticated HTTP and the independently granted
`frankengit_queue_land_rebase` MCP tool. The trusted queue workflow watcher can
also prepare, execute, report checks and automatically land a complete rebase
series using explicit `--merge-method rebase`, `--merge-upstream`,
`--merge-committer`, `--merge-timestamp` and `--merge-empty` configuration.
Its fixed upstream is reused across queue heads and must remain an ancestor of
the selected source and target; conflicts, unsupported merge topology and an
entirely dropped series stop before CI publication. It inspects every rewritten
commit before CI intake and retains the original native bundle, commit parents
and metadata digests through recovery. See the
[queue watcher configuration](NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md) for explicit
CI/check/landing/refresh principals and the watcher's merge profile options.
Standalone MCP callers retain the exact queue-head guards separately.

Writes also require the repository's exact incarnation, an original client
idempotency key, the queue number, its target branch and expected queue version.
Queue version `0` means that the stream must not exist and is accepted only for
the first enqueue. Existing queues require their exact positive version.

The queue number remains bound to its original target branch even after every
entry is removed. An empty existing queue is not a new stream.

## Require queue landing on a protected branch

An administrator can add `--require-merge-queue refs/heads/main` to a complete
`fg protection set` replacement. The branch may require only a queue, or combine
that requirement with exact candidate reviews and workflow checks. Preserve all
other intended branch rules and administrators when replacing the policy; see
[mandatory branch protection](MANDATORY_REVIEW_PROTECTION.md).

Ordinary receive, imports, branch changes, workspace/rebase publication and
ordinary PR merges cannot supply queue authority. Only a validated canonical
queue landing at the selected repository basis can satisfy the requirement.
The `land`, `land-candidate`, explicit `land-squash` and `land-rebase` paths can
qualify, and each has an authenticated HTTP counterpart. Any native queue targeting that exact branch can qualify, but only
its current head may land. Queue membership, a synthetic-looking event batch,
a successful local workflow journal or a caller-supplied receipt is insufficient.

Installing or replacing protection advances the policy epoch. A newly intended
landing must name the current epoch; an already decided request keeps its
original outcome. Upgrade all writers before activating the required policy
encoding. Queue preparation, inspection, review votes and workflow execution
remain available because they do not publish a protected target move.

## Enqueue an exact pull request

Obtain the current PR version, source branch and source/target commit IDs from
the native PR view. Then submit the exact observation:

```bash
frankengit queue enqueue "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --idempotency-key queue-pr-42-v1 \
  --expected-version 0 --target-ref refs/heads/main \
  --pull-request 42 --expected-pull-version 1 \
  --source-ref refs/heads/feature \
  --expected-source-tip "$SOURCE_COMMIT" \
  --expected-target-tip "$TARGET_COMMIT" \
  --priority 10
```

The PR must be open, visible and at the named aggregate version. Its recorded
source branch, target branch and both tips must match the request, and both
live refs must still name those tips. A moved branch requires an explicit PR
refresh and a new command based on the new observation. Validation runs against
the exact authority predecessor selected for each publication attempt.

The actor comes from the authenticated publication session. Queue event bytes,
the observed PR version and expected target tip all participate in the sealed
request, preventing retry from silently selecting a different candidate.

Higher priority enters before lower priority; equal priority uses enqueue order.
Re-enqueueing an already queued PR with a new key and exact current versions
replaces its source/tip, actor, priority and FIFO position. The queue holds at
most 1,024 entries. Replacement remains possible when the queue is full.

## Read and paginate

```bash
frankengit queue show "$STORAGE" "$TENANT" "$REPOSITORY" 1 --trusted-local
frankengit queue list "$STORAGE" "$TENANT" "$REPOSITORY" --trusted-local --limit 20
```

Responses include `source_head`, an opaque `snapshot_token`, queue versions,
entries and explicit execution order. Reference names also include hexadecimal
bytes so a non-UTF-8 Git ref is not silently replaced by a lossy display string.

Use the first page's token when continuing:

```bash
frankengit queue list "$STORAGE" "$TENANT" "$REPOSITORY" --trusted-local \
  --after "$NEXT_AFTER" --limit 20 --expected-head "$SNAPSHOT_TOKEN"
```

`--after` greater than zero requires a snapshot token. A token selects that exact
retained ancestor across ordinary publications; it never silently selects newer
state. The existing retained-metadata read contract bounds historical traversal
and refuses unavailable snapshots, policy/configuration epoch changes and
compaction boundaries.

Current canonical hidden-ref policy and caller visibility apply before any
queue is disclosed. A queue with a hidden target or source entry is omitted as
a whole. Hidden and absent queues have the same single-queue response. Pages
contain up to 100 complete visible queues, ordered by queue number. CLI output
is bounded to 8 MiB; request a smaller page if a complete response exceeds it.

Queue reads reconstruct state from canonically committed events. The active
outbox provides a fast path. Successful delivery may retire its entries, so
missing queue events are recovered from the verified repository record history
at the selected head. Acknowledgment does not erase the queue's prior state.

A request scans at most 65,536 forge events and 128 MiB of encoded event and
decision batches, and retains at most 32 MiB of selected queue events. History
recovery additionally bounds traversal to 4,096 predecessor steps and 65,536
decisions. Refusals and checkpoint steps count toward the work bounds even
though they do not change a queue. Listing reconstructs all queues after the
cursor before selecting the visible page, so a small page limit does not avoid
these history limits. Single-queue reads and writes also scan the outbox and
may require history recovery. Exceeding a bound produces an explicit resource
refusal; unavailable or compacted required history also refuses. Indexed,
incremental queue reconstruction remains future work.

## Reorder and remove

Reorder supplies the complete set of current PR numbers, exactly once, in the
desired order. It persists that order without changing their priority fields:

```bash
frankengit queue reorder "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --idempotency-key queue-order-v3 \
  --expected-version 3 --target-ref refs/heads/main \
  --entry 43 --entry 42
```

Unknown, duplicated or omitted entries are refused. Existing historical queue
events retain their prefix-reorder replay semantics; this command requires a
complete order so the operator's intended membership is explicit.

Removal records its reason and actor:

```bash
frankengit queue dequeue "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --idempotency-key queue-remove-42-v4 \
  --expected-version 4 --target-ref refs/heads/main \
  --pull-request 42 --reason withdrawn
```

Reasons are `withdrawn`, `conflict`, `check-failed`, `base-moved`, `evicted` and
`admin-override`. They are recorded classifications, not permission grants.
Removing an absent entry refuses. Membership changes refuse while a canonical
batch is active; replay requires that batch's exact identity and ordered
membership when accepting its terminal event.

## Land the exact queue head

Read the current queue and its first PR, then supply all observed guards. Landing
requires a positive queue version, the actual current PR version, current policy
epoch, and the exact source and target tips:

```bash
frankengit queue land "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --idempotency-key land-queue-1-pr-42-observation-1 \
  --expected-version "$QUEUE_VERSION" \
  --expected-policy-epoch "$POLICY_EPOCH" \
  --pull-request 42 --expected-pull-version "$PR_VERSION" \
  --source-ref refs/heads/feature --target-ref refs/heads/main \
  --expected-source-tip "$SOURCE_COMMIT" \
  --expected-target-tip "$TARGET_COMMIT"
```

The PR must be open, visible, at the exact requested version, and the first entry
in the queue's persisted execution order. Both the queued entry and canonical
PR must name the requested source candidate. The queue must be idle and bound to
the requested target. Live source and target refs must still match their observed
tips. A stale queue, PR or policy observation refuses; a lower-priority or reordered
non-head entry cannot skip ahead. A valid landing needs a new target tip, with
the expected target commit proven to be its ancestor by the native object reader.

Landing uses **FastForwardOnly**. It does not manufacture a merge commit, fall back
to another merge method, run a workflow, or accept a caller assertion that checks
passed. Required checks and reviews must already exist as valid evidence for the
exact native candidate. Withdrawn approval, missing checks, disallowed
authentication, hidden refs and divergent histories refuse through the ordinary
native merge rules. These rules are reevaluated at each selected authority head
if publication races with another transaction.

A successful landing publishes one RCR, one terminal decision and one outbox
obligation containing this ordered event batch:

| Event | Aggregate version | Result |
|---|---|---|
| `BatchFormed` | Queue `q + 1` | Identify the one exact selected entry |
| `MergeCommittedNative` | PR `p + 1` | Record the native fast-forward merge |
| `BatchLanded` | Queue `q + 2` | Complete that batch and remove only its entry |

The target ref advances in that same publication. No intermediate formation,
partially merged PR or separately dequeued state is authoritative. Remaining
entries preserve their order; their next landing must explicitly account for
the moved target and the PR's current observation. This profile does not create
synthetic queue refs or move the source branch.

The sealed request commits to the entire event batch, exact non-force ref move,
policy epoch and authenticated principal. Retrying the original landing cannot
silently select a new queue head or new candidate. Two competing requests for the
same queue predecessor can produce only one successful landing; the loser is a
durable stale refusal. An identical retry of the winning request recovers the
original decision even after later queue edits, policy replacement or restart.

Successful landing receipts report `refs_changed: true`. Membership command
receipts, head-refresh receipts and canonical refusals report `false`. Receipt
output failure preserves
the known terminal transaction identity in the diagnostic; recover it with the
original key instead of interpreting the failure as rollback.

## Refresh the surviving head after the target moves

When an earlier entry lands, the next PR still records its previous target tip.
Read the current queue, PR and live refs, then explicitly update only that PR's
recorded target. Retain the exact current title and body from the PR view:

```bash
frankengit queue refresh "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --idempotency-key refresh-queue-1-pr-43-observation-1 \
  --expected-version "$QUEUE_VERSION" \
  --expected-policy-epoch "$POLICY_EPOCH" \
  --pull-request 43 --expected-pull-version "$PR_VERSION" \
  --source-ref refs/heads/next-feature --target-ref refs/heads/main \
  --expected-source-tip "$SOURCE_COMMIT" \
  --expected-recorded-target-tip "$PR_RECORDED_TARGET" \
  --expected-target-tip "$LIVE_TARGET_COMMIT" \
  --title "$EXACT_CURRENT_TITLE" --body-file retained-pr-body.txt
```

`--expected-recorded-target-tip` is the PR's old recorded target;
`--expected-target-tip` is the newly observed live target. They must differ.
Supply exactly one of `--body` or `--body-file`; `--body ''` explicitly retains
an empty body. A body file must be regular, valid UTF-8, contain no NUL and be at
most 65,536 bytes. The CLI reads it completely before opening the repository.

Admission checks the exact queue and PR versions, current policy epoch, the
idle queue's first entry, both live refs and the PR's old recorded target against
one publication basis. The PR must still be open and visible. Its source branch,
source tip, target branch, title and body must be identical to the submitted
values. A source change needs a separate explicit PR update and re-enqueue;
refresh cannot silently replace the queued candidate or edit its text.

Success publishes one ordinary PR update and one recoverable terminal decision.
The PR version advances by one. Queue version, order, priorities, enqueue actor,
FIFO positions and every Git ref remain unchanged. Read or calculate the new PR
version before preparing or landing this head; keep the queue version unchanged
unless another queue command has published. Existing reviews and checks for the
old PR version or candidate cannot substitute for evidence required by the new
subject. Refresh grants no review, check result or protected-ref permission.

Keep the entire original command, including the old target, expected versions,
title and body bytes, when retrying after a lost response. The exact decided
request recovers its original outcome even after later queue changes, another
target move, policy replacement or restart. The CLI never rereads today's PR to
reconstruct an earlier payload. If the retained body file is unavailable, recover
with `fg outcome` and the original principal/key. A new refresh after resolving
that outcome is a new intended operation with a new key and current observations.

## Prepare and land a divergent head

Independent PRs commonly diverge after an earlier queue entry moves the target.
First use `fg queue refresh` to update the surviving head's recorded target to
the observed live target while preserving its queue position. Use the resulting
PR version and unchanged queue version. This is a new intended operation; never
refresh guards merely to recover an earlier request.
The queue's first entry then supplies the exact preparation subject:

```bash
frankengit queue prepare "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --expected-incarnation "$INCARNATION" \
  --expected-version "$QUEUE_VERSION" --expected-policy-epoch "$POLICY_EPOCH" \
  --pull-request 43 --expected-pull-version "$PR_VERSION" \
  --source-ref refs/heads/next-feature --target-ref refs/heads/main \
  --expected-source-tip "$SOURCE_COMMIT" --expected-target-tip "$TARGET_COMMIT" \
  --profile path-v1 --author 'Integrator <integrator@example.invalid>' \
  --timestamp 1700000000 --message 'Integrate the reviewed queue head' \
  --output-bundle queue-head.bundle
```

Preparation reads the idle queue, exact first entry, open PR, policy and native
objects from the same authenticated authority head. A concurrent publication
between these selections refuses instead of combining observations. The
operation leaves repository authority unchanged. It never reserves a canonical
batch, updates a ref, writes a check or seals a landing request.

The example pins the legacy path comparison. Omit `--profile` to use the
default [built-in attribute rules](NATIVE_BUILTIN_ATTRIBUTES_MERGE.md).
For example, a stable `* text=auto` declaration allows independent edits to
the first and last lines of a text file to merge. With `--profile path-v1`,
the same file can stop with `AttributesRequireDriver`. To reproduce the
original attribute-aware comparison across upgrades, specify
`--profile builtin-attributes-v1`. Use `--profile exact-renames-v1` for
unique content-identical regular file moves. These profiles run without
ambient drivers and make no claim of full Git `ort` parity.

Record the receipt's `profile` alongside the bundle. Repeating preparation
with an omitted profile after an upgrade uses the installed default. To
retry a landing, keep the reviewed bytes, original guards and idempotency
key. See the [upgrade procedure](SINGLE_NODE_UPGRADE.md).

Author, timestamp and message are required. The committer defaults to the author
unless `--committer` is supplied. Identical trees, parents and commit metadata
produce the same native candidate identity. The default commit has two parents.
`--method squash` selects one parent, the exact target tip.

A clean result returns `candidate_commit`, `merge_base`, `root_tree`, exact queue
and PR guards, source/target tips and the selected snapshot token. The complete
bundle is created atomically as a new regular file; an existing destination is
never replaced. Local bundles are bounded to 128 MiB and complete JSON to 8 MiB.
Conflicts return structured path/conflict information and exit `5`, with no
bundle. An already-integrated source returns `already_up_to_date` with no bundle.

Review the actual candidate using the existing
[exact candidate review workflow](EXACT_CANDIDATE_REVIEW_WORKFLOW.md). When policy
requires CI, the existing [merge-candidate workflow watcher](NATIVE_PULL_REQUEST_MERGE_WORKFLOW_WATCH.md)
can prepare, admit to a fixed CI branch, execute and canonically publish checks
for that same commit. Use identical source/target observations, merge profile,
author, committer, timestamp and message. A source-head check or a successful
local journal without its canonical check publication cannot satisfy the exact
candidate's required checks. The CI branch must still select that candidate.

Submit the reviewed bundle with the candidate coordinates from preparation:

```bash
frankengit queue land-candidate "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" --idempotency-key land-queue-1-pr-43-candidate-1 \
  --expected-version "$QUEUE_VERSION" --expected-policy-epoch "$POLICY_EPOCH" \
  --pull-request 43 --expected-pull-version "$PR_VERSION" \
  --source-ref refs/heads/next-feature --target-ref refs/heads/main \
  --expected-source-tip "$SOURCE_COMMIT" --expected-target-tip "$TARGET_COMMIT" \
  --merge-base "$MERGE_BASE" --expected-commit "$CANDIDATE_COMMIT" \
  --bundle queue-head.bundle
```

For authenticated remote publication, send the same exact observations and
bundle to `POST /api/v1/queues/{number}/land-candidate` using the
[bounded multipart profile](NATIVE_HTTP_QUEUES.md#prepared-two-parent-candidate-landing).
The remote bundle limit is 64 MiB, subject to a smaller configured HTTP limit.
The `queues-land` grant and current target reference ceiling apply independently
of queue management and ordinary PR merge permissions.

The node privately quarantines the bundle, verifies the actual commit and
closure, proves ordered parents `[target-before, source]` and common ancestry,
and applies current native review/check/authentication policy. A received
ref-only proof is never admitted separately. The exact queue head, PR, live
refs and policy are independently checked again against each publication basis.
Candidate bytes and earlier preparation do not waive those guards.

Success produces the same three-event batch as fast-forward landing, with
`MergeCommittedNative` and `BatchLanded` naming the actual two-parent candidate.
One RCR and one decision advance the target, queue by two versions and PR by one.
The source ref and other queued entries remain intact. The seal binds the full
event batch, policy and `two-parent-head/v1` profile; it cannot alias the existing
`fast-forward-head/v1` request. Batch identity alone is not candidate evidence:
different commit metadata may produce a different candidate for the same entry.

The native `land_queue_head_bundle_durable_in` API retains the publication
session's authentication provenance and resolves an exact decided request before
quarantine, new-work quota or current policy checks. A known decision therefore
does not require retained bundle bytes. The CLI reads the bounded bundle first;
if it is unavailable, recover with `fg outcome` and the original principal/key.
Different candidate coordinates under an already used key refuse. A prior
canonical refusal remains that refusal after a later approval or check; use a
deliberate new key only after resolving the original outcome.


## Prepare and land a squash candidate

A queue-required protected branch can land a reviewed squash candidate through
the same canonical queue-head admission. Select the method during preparation:

```bash
frankengit queue prepare "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --expected-incarnation "$INCARNATION" \
  --expected-version "$QUEUE_VERSION" --expected-policy-epoch "$POLICY_EPOCH" \
  --pull-request 43 --expected-pull-version "$PR_VERSION" \
  --source-ref refs/heads/next-feature --target-ref refs/heads/main \
  --expected-source-tip "$SOURCE_COMMIT" --expected-target-tip "$TARGET_COMMIT" \
  --profile path-v1 --method squash \
  --author 'Queue Author <queue@example.invalid>' --timestamp 1700000000 \
  --message 'Reviewed squash candidate' --output-bundle queue-squash.bundle
```

All existing tree merge profiles accept the explicit parent style. Preparation
remains read-only and create-only: a clean result writes a new bundle and names
`method:"squash"`; it does not publish a ref or grant a check or review. Keep the
returned exact `candidate_commit`, `merge_base`, queue/PR versions, policy epoch
and branch tips. Candidate reviews and required checks must apply to those
exact coordinates and candidate bytes.

Publish that candidate with the distinct command:

```bash
frankengit queue land-squash "$STORAGE" "$TENANT" "$REPOSITORY" 1 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" --idempotency-key queue-1-pr-43-squash-1 \
  --expected-version "$QUEUE_VERSION" --expected-policy-epoch "$POLICY_EPOCH" \
  --pull-request 43 --expected-pull-version "$PR_VERSION" \
  --source-ref refs/heads/next-feature --target-ref refs/heads/main \
  --expected-source-tip "$SOURCE_COMMIT" --expected-target-tip "$TARGET_COMMIT" \
  --merge-base "$MERGE_BASE" --expected-commit "$CANDIDATE_COMMIT" \
  --bundle queue-squash.bundle
```

The candidate must be distinct from the source, target and common-base commits.
The existing native squash validator requires its sole parent to equal the
exact target tip. A two-parent candidate cannot enter this path, and a squash
candidate cannot use `land-candidate`. Neither landing command accepts a method
override. The sealed squash request uses `squash-head/v1` and `squash/v1`,
distinct from the existing fast-forward and two-parent request identities.
Reusing an already registered key for a different method refuses.

Current queue-head selection, open PR and versions, source visibility, branch
tips, policy epoch, exact approvals, required checks and all quarantine budgets
remain mandatory. One successful decision publishes `BatchFormed`,
`MergeCommittedNative` and `BatchLanded`, advances the queue twice and the PR
once, and updates the target to the squash commit. The source ref is unchanged.
Exact retry and outcome recovery use the original principal, key and complete
command; a known terminal outcome is recovered before new bundle work.

The native preparation API is
`prepare_queue_head_bundle_with_options_in(..., profile, MergeCommitStyle::Squash)`;
existing preparation wrappers retain their two-parent default. Native publication
uses `QueueSquashLandingCommand` and `receive_queue_squash_bundle_in`.
HTTP preparation accepts `method=squash` and returns the exact
`/api/v1/queues/{number}/land-squash` handoff. MCP preparation accepts
`method: "squash"` and returns `frankengit_queue_land_squash`. Both use the
existing independent queue-landing grant and the same native command. Retain
the returned route/tool with the original guards and key for outcome recovery.
Automatic queue watchers also accept explicit squash through preparation, CI,
readiness, landing and original-outcome recovery; see the
[queue workflow guide](NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md). Their default remains
merge-commit. Multi-PR prefix preparation retains its merge-commit method.

## Prepare and land a complete rebased series

An exact queue-head PR can retain its individual commits while landing on a
queue-required target. First inspect the queue, current open PR, policy epoch
and both live branch tips. If the PR still records an older target after the
previous head landed, complete the explicit refresh described above and use its
new PR version.

Supply the queue number, version and repository incarnation during preparation.
The node checks that the PR is first in the idle queue and reads the PR, refs
and policy at the same snapshot. A later reorder requires a fresh observation.
Inspect the returned series with the ordinary PR rebase command.

```bash
frankengit pr prepare-rebase "$STORAGE" "$TENANT" "$REPOSITORY" "$PR" queue-rebase.bundle \
  --trusted-local --profile path-v1 --expected-version "$PR_VERSION" \
  --queue "$QUEUE" --expected-queue-version "$QUEUE_VERSION" --expected-incarnation "$INCARNATION" \
  --source-ref "$SOURCE_REF" --expected-source "$SOURCE_COMMIT" \
  --target-ref "$TARGET_REF" --expected-target "$TARGET_COMMIT" \
  --policy-epoch "$POLICY_EPOCH" --upstream "$MERGE_BASE" \
  --committer 'Queue integrator <queue@example.invalid>' --timestamp "$TIMESTAMP" \
  --empty stop

frankengit pr inspect-rebase "$STORAGE" "$TENANT" "$REPOSITORY" "$PR" queue-rebase.bundle \
  --trusted-local --expected-version "$PR_VERSION" \
  --source-ref "$SOURCE_REF" --expected-source "$SOURCE_COMMIT" \
  --target-ref "$TARGET_REF" --expected-target "$TARGET_COMMIT" \
  --policy-epoch "$POLICY_EPOCH" --upstream "$MERGE_BASE" \
  --candidate "$CANDIDATE_COMMIT"
```

Use the complete candidate returned by preparation and inspection. Apply any
required exact-candidate approval with `fg pr review --method rebase`. Required
checks use [rebase-candidate workflow execution](TRUSTED_REBASE_WORKFLOW.md):
`fg workflow run-rebase-candidate` validates the complete series, and
`fg workflow publish-candidate --method rebase` publishes its retained check
evidence. A source-head check, local execution result without canonical
publication or approval of another candidate does not satisfy these guards.

Land the inspected series with its fixed method and the exact queue predecessor:

```bash
frankengit queue land-rebase "$STORAGE" "$TENANT" "$REPOSITORY" "$QUEUE" \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" --idempotency-key "$ORIGINAL_LANDING_KEY" \
  --expected-version "$QUEUE_VERSION" --expected-policy-epoch "$POLICY_EPOCH" \
  --pull-request "$PR" --expected-pull-version "$PR_VERSION" \
  --source-ref "$SOURCE_REF" --target-ref "$TARGET_REF" \
  --expected-source-tip "$SOURCE_COMMIT" --expected-target-tip "$TARGET_COMMIT" \
  --merge-base "$MERGE_BASE" --expected-commit "$CANDIDATE_COMMIT" \
  --bundle queue-rebase.bundle
```

Native admission independently validates the original source ancestry and every
rewritten commit, its parent and complete object closure. The final candidate
ID binds the ordered parent chain. The union of intermediate path changes
selects applicable review rules even when a later commit removes a changed
path. The existing bounded linear-series rules and exact candidate checks apply
unchanged. The original source branch retains its original commits.

The command seals `rebase-head/v1` and `rebase/v1` together with the native
coordinates, queue and PR predecessors, policy epoch and authenticated
principal. There is no method selector or implicit fallback. Changing the
candidate, method or guards under an already registered key refuses. Success
publishes the existing `BatchFormed`, `MergeCommittedNative` and `BatchLanded`
events in one authority decision: only the target ref moves, the PR advances
once and the queue advances twice.

Retain the original command and key for recovery. An identical decided
`land-rebase` retry may explicitly omit `--bundle`; it recovers the original
terminal result before new-work quota, bundle intake or today's queue, PR and
branch guards. This also works after restart or after the queue has advanced.
A first attempt without a valid bundle cannot publish. A supplied bundle path
must remain readable, so omit the flag when recovering after discarding the
file. A prior refusal remains that refusal after a later approval or policy
change; resolve it before starting a deliberate new operation.

Native callers use `QueueRebaseLandingCommand` with
`OneNode::receive_queue_rebase_bundle_in`. The additive
`inspect_queue_head_rebase_in` observes current complete landing readiness
without sealing a key or publishing a refusal; like other candidate readiness
APIs, it requires candidate objects already available to the projection.
Readiness does not recover an earlier outcome or grant future publication
permission. The actual landing rechecks queue-head selection, all current
protection and the complete series against each selected authority basis.

Remote clients can submit the same complete series to
`POST /api/v1/queues/{number}/land-rebase` with an independently granted
`queues-land` credential, enabled queue landings and a target ref write ceiling.
The closed multipart command uses the original queue/PR/ref/policy coordinates,
`merge_base` and final `expected_commit`; the route fixes the method to rebase.
Use the existing PR HTTP rebase preparation, inspection and `method=rebase`
review flow before landing. A known-terminal retry may omit or empty the bundle
under the original command and key; current gateway credentials and target
ceilings remain enforced before native recovery. See
[complete rebased-series HTTP landing](NATIVE_HTTP_QUEUES.md#complete-rebased-series-landing).

For operator-bound MCP clients, `frankengit_queue_land_rebase` uses the existing
`--allow-queue-landings` grant and a complete inline bundle of at most 24 KiB.
The [MCP rebase handoff](MCP_QUEUE_CANDIDATES.md#land-a-complete-rebase-series)
maps the existing PR preparation and review artifact to the exact queue-head
command. The tool fixes the method to rebase and preserves the original key and
all guards when recovering a terminal outcome without another upload.

## Retry and recovery

A response describes the original terminal decision, not necessarily today's
queue state. Retrying the identical command with the same principal and key
recovers the same transaction and outcome, including after process restart or
later queue mutations. Recovery precedes new-publication intake and quota gates.
Reusing a key with different command bytes is refused.

After a timeout, lost response or output failure, retry the **identical** command
or use `fg outcome`. Do not replace the key or refresh versions while recovering
an ambiguous attempt. Once its outcome is known, a new intended action receives
a new key and freshly observed versions.

| Exit code | Meaning |
|---|---|
| `0` | Complete read, prepared/no-op candidate, or committed queue command |
| `2` | Input, infrastructure, cleanup or output error; not evidence of rollback |
| `3` | Canonical terminal refusal |
| `4` | Single requested queue unavailable or absent |
| `5` | Candidate preparation conflicts; no bundle was created |

Both SHA-1 and SHA-256 repositories use this interface. Pass
`--object-format sha256` for SHA-256 repositories; mixed or zero object IDs are
refused before publication.

## Implementation and verification entrypoints

The queue model owns bounded replay and command construction in
`fgit-forge::merge_queue`. Native admission owns exact sealing, current PR and
ref validation, canonical replay and publication in
`fgit_admission::merge::native::queue`. `OneNode` adds authenticated session
provenance, visibility, retained snapshots and outcome recovery. `fg queue`
calls those APIs directly; no queue side file or separate authoritative table
is introduced.

Focused tests cover model transitions, command guards, persistent node
lifecycle, hash formats, conflicting observations, visibility and restart.
Landing tests also cover atomic coupled stream advancement, real ancestry,
review withdrawal and reapproval, missing required checks, competing attempts,
and activated authentication policies with recorded evidence.
Candidate tests exercise real divergent histories, two-parent object validation,
exact subject selection, malformed bundles, stale guards and original outcomes.
Refresh tests cover complete explicit metadata, both recorded and live target
guards, unchanged queue ordering, one PR-version advance and original outcomes
after later landing and policy changes.
`scripts/e2e/suites/product/merge_queue.sh` drives the prebuilt `FG_BIN` across
fresh CLI processes, including a fast-forward head followed by guarded refresh,
preparation and two-parent landing of its divergent successor. It reports its own
results; presence of the suite is not a
claim that the full speculative merge-queue acceptance has passed.
