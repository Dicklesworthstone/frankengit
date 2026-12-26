# Native latest-ref workflow triggering

Branch-selected execution is documented in [native branch filters](NATIVE_WORKFLOW_BRANCH_FILTERS.md).
Release-tag selection, verified peeling, and raw tag identity are documented in
[native tag workflows](NATIVE_TAG_WORKFLOW_WATCH.md).

For the current head of a canonical merge queue, use
[`--merge-queue` candidate CI](NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md). That mode
watches a fixed target and selects the head's PR/source dynamically under one
queue-wide custody scope.


The native node `poll_trusted_ref_workflows_in` composes authenticated decision
history with the existing trusted workflow dispatcher. It is not a wire-push
receipt, a canonical event queue, an authorization service, or a green-check
issuer. The caller is a whole-repository local operator who trusts every selected
script with host-user privileges.

## Selection and identity

One configured `refs/heads/*` branch or `refs/tags/*` tag is observed. Its latest committed net ref
change is selected from verified history, and the current authority head is
rechecked after that scan. Dispatch requires the same observed head and commit.
For tags, the commit is the verified peeled target and the raw tag tip is bound
separately. Import, merge and receive updates all qualify. Matching uses native `on: push`
definitions in the configured directory; a caller-supplied push story is not used.

This is a latest-state profile: intermediate tips that came and went between
polls are coalesced, not reported as tested. A check, comment, checkpoint or change
to an unrelated ref cannot create a new event for this branch. A later return to
an earlier tip is a distinct decision batch and therefore a distinct event.

Selection walks backward from the authenticated current head and stops at the
latest decision batch whose net ref state changes the watched reference.
Every traversed decision or checkpoint edge is verified. The selected batch's
predecessor ref map supplies the exact previous tip, including absence after
deletion; the selector does not reconstruct every older snapshot or read
unrelated forge event payloads. Both canonical ref layouts use their existing
repository and digest validation.

The event remains the batch's net change: multiple writes within one batch
collapse to its before/after values, and a batch returning the ref to its
original value creates no new event. Tag events retain their raw old/new tips
before the existing verified peeling step. The authenticated current head is
still reread before reservation, so a race selects `source_moved` without
creating execution custody.

The existing history-step ceiling and request cancellation remain binding.
Missing or corrupt evidence on the required suffix refuses selection; no
cached polling observation replaces canonical evidence. History older than
the selected change is outside this query's proof and is not read. This
bounds selection work by the suffix needed for the latest change; it does
not remove the independent materialization bounds, retain an all-events queue,
or establish an end-to-end throughput claim.

The watch scope binds tenant, repository, incarnation, raw branch bytes and raw
workflow-directory bytes. Each event binds that scope and its canonical decision
batch. Input selectors, time limits and output settings cannot create a second
execution identity for an already observed event. Changing the explicit parent
or deleting/rolling back records defeats local suppression; retain custody across
restart, backup and restore.

## Execution custody

The existing private run parent contains `watch-<scope-sha256>`. A private stable
`owner.lock` grants one local poll exclusive custody. Each creation-only
`event-<event-sha256>` directory saves `event.json` and establishes directory/file
durability before the ordinary native dispatch can start. The normal dispatch
marker, per-job process ownership, artifact handoff, evidence journals and reports
remain the execution implementation; no subprocess invocation of fg or Git and
no JavaScript supervisor is involved.

For ordinary branch, tag and PR-head dispatch, the dispatcher verifies the
observed authority head and source commit. A source move at that boundary
returns `source_moved` without acquiring event custody or executing a script.
The same immutable snapshot supplies discovery and execution. Read-only
preflight checks source, definition and workspace bounds before the watch
reserves its event. A resource refusal leaves the latest watch free to select
a corrected successor. An ordered branch watch processes the oldest pending
reachable update. If that exact tree contains more than 32 workflow definitions,
the ordered watch records a settled non-green `workflow_definition_limit` result
with the observed count, zero children and zero checks, then can process the next
commit. Other unresolved preflight errors stop catch-up.
The watch durably reserves an admitted dispatch, including a recorded
definition refusal, before writing the dispatch batch or opening a child.
Merge candidates retain custody before their publication effect. Every failure
after custody creation remains subject to the unresolved-event fence.

A settled marker is written only after the dispatch returned and all observed
workspace/process ownership settled without interruption. It is not a passing
check: an ordinary failed build can settle safely, and zero selected workflows
create no check. A repeated settled event returns `previously_settled` without
executing or claiming its report succeeded. A missing or invalid settlement
cannot be promoted from a process exit, candidate file or report snippet.

For a branch push watch, a definition rejected by the native compiler or its
UTF-8 decoder settles as `definition_refused` with zero jobs and zero checks.
The dispatch plan retains the exact source commit, workflow path and blob, and
a bounded diagnostic in hex. This lets a corrected push advance the same watch.
An ordered watch also retains a refused intermediate commit before moving on to
its successor. An incomplete changed-path comparison refuses during read-only
preflight. Uncertain execution after reservation still blocks later events.

A missing final settlement can be recovered automatically when the original
`check-sources` completion handoff and every original closed execution receipt
and journal pin verify. Polling, retained check publication and owned service
startup share this bounded verification; no script is rerun. Closed failures
retain their failure checks. See [completed-watch recovery](NATIVE_WORKFLOW_WATCH_RECOVERY.md)
for the exact proof, limits and remaining unresolved cases.

Any event without that verified completion boundary blocks ALL later events in
the same watch scope, including after ref movement and restart. No force retry
or record pruning is provided. Inspect the retained event/dispatch and use the
existing workflow recover/publish commands for completed job evidence. A file
lock is not hostile-code containment, and SIGKILL cannot perform cooperative
process drain.

The custody scan is bounded to 1024 retained events; source-history and dispatch
retain their existing finite work/byte limits. Filesystem parents must remain
stable and operator-owned. No directory scan or local marker is repository truth.


## Selection regression coverage

The focused native test definitions compare reverse selection with the existing
complete-history projection over the same embedded authority. They include
branch creation, unrelated changes, repeated values, deletion/recreation,
checkpoints, both Git object formats, stopped requests and missing/corrupt
required evidence. A selected suffix can succeed without consulting older
history; this is selection evidence, separate from actual workflow execution
and whole-service throughput.

```sh
cargo test --locked -p fgit-node --lib ref_selection::tests -- --test-threads=1
```

## Native CLI

`fg workflow watch <storage-root> <tenant> <repository> refs/heads/main
--trusted-local --workflow ci --input ci --run-parent /private/runs` performs
one native poll. Add `--polls 100 --interval-ms 1000` for a bounded foreground
watch, or select SHA-256 with `--object-format sha256`. Byte-name and artifact
capture/input flags match `fg workflow dispatch`. The global leading
`fg --timeout-secs 300 workflow watch ...` bounds the whole watch, including
idle waits; no poll resets that request budget. Defaults are one poll, 1000 ms
between polls, the native workflow limits, and the configured command deadline.

Use `--workflow-step-timeout-secs`, `--workflow-run-timeout-secs`,
`--workflow-stream-bytes`, and `--workflow-total-output-bytes` to select the
execution profile for each dispatched workflow. The same options work in finite
and continuous mode, including PR source and merge candidates, merge queues,
ordered branch changes, and artifact-enabled attempts. Exact ranges and the
relationship to the outer attempt deadline are documented in
[native workflow budgets](NATIVE_WORKFLOW_DEADLINES.md#selecting-operator-limits).
The selected values are part of retained execution configuration; they cannot
rewrite a saved result or silently change a pending attempt after restart.

### Ordered branch execution after a restart

Add `--ordered-branch-updates` to a trusted local branch watch or to one
explicit `--pull-request NUMBER` source-head watch. Keep its run parent, branch,
workflow directory and PR selection across restarts. The first
poll starts at the latest change. Later polls authenticate history to the
nearest settled change and execute one pending commit per poll, oldest first.
The existing scope and decision batch still identify each execution. A failed
or interrupted execution follows the normal custody and settlement rules.
The first ordered poll records the choice in the existing private watch
directory before accepting new work. It keeps all prior settlements. Later
polls in that scope require the ordered option so a latest-only restart
cannot skip a pending push. Retain the order binding alongside the event
directories when backing up or restoring custody. When upgrading a running
ordered watch, retain its existing ordered option on the first start so it
can record the binding.

An older commit must be reachable from the currently visible branch at the
selected head. Discovery and execution use that commit's exact tree. The
watch stops if the required history or source is unavailable or exceeds its
existing bounds. Ref removal has no commit to execute. A recreation is a
distinct event. A force-push that makes the first pending commit unreachable
stops catch-up before reserving it. The unit of delivery is still one net ref
change per canonical decision batch.

The ordered profile retains local execution and check-source records.
Use `fg serve-http --workflow-ordered-branch-updates` for the same profile
on the [HTTP-owned controller](NATIVE_HTTP_WORKFLOW_SERVICE.md#replay-missed-branch-updates).
Add `--publish-checks` with the explicit publisher and incarnation to report
through [ordinary check admission](NATIVE_WATCH_CHECK_PUBLICATION.md#interrupted-publication-and-source-movement).
By default, a superseded commit receives a canonical refusal and the watch
retains its original execution. To report those older executions while their
commits remain reachable from the same visible branch, also select
`--allow-ancestor-checks`. This option requires `--ordered-branch-updates`,
`--publish-checks`, `--principal-id` and `--expected-incarnation`; it is available
for a plain branch or one explicit PR source-head watch. Select the source policy when first configuring
the scope's check publisher and retain it on restart. An established publisher
cannot switch policies by adding or removing the flag. See
[historical check publication](NATIVE_WATCH_CHECK_PUBLICATION.md#historical-checks-for-ordered-branch-replay)
for the bounded ancestry proof, exact-commit check identity and retry contract.
Automatic PR collections support the same source replay through the
[HTTP-owned collection controller](NATIVE_PULL_REQUEST_WORKFLOW_COLLECTION.md#replay-missed-source-changes-for-every-discovered-pr).
Merge candidates, queues and tags cannot select ordered replay.

#### Ordered PR source changes

```sh
frankengit --timeout-secs 300 workflow watch NODE TENANT REPOSITORY refs/heads/topic \
  --trusted-local --pull-request 7 --workflow ci --input ci \
  --run-parent /private/pr-runs --ordered-branch-updates \
  --polls 100 --interval-ms 1000
```

The PR must currently be open, retain the selected source branch, and have a
visible current target. Each replay executes the original source commit's
workflow and inputs against that current PR selection. The target branch and
metadata come from the same authenticated head used for source selection;
this does not replay historical PR lifecycle events or construct merge
candidates. Closing or hiding the PR suppresses new execution while preserving
original execution and publication custody.

The cursor binds each original settled source batch and native commit, so a
PR metadata refresh or target movement cannot skip pending source changes.
After catching up, a metadata or target change retains the ordinary behavior
of checking the current source once under its new PR event identity. Enabling
ordered replay in an existing latest-only scope begins after its most recent
settled source change; it does not infer executions for earlier skipped work.
Original event metadata and check-source handoffs must remain intact. Missing,
altered or out-of-scope records refuse replay instead of creating a new
baseline. One poll bounds this metadata to 8 MiB across the existing retained
event limit.

Use the explicit publisher options above with `--allow-ancestor-checks` to
publish checks for reachable historical sources. Each check still names its
original executed commit; it cannot satisfy a newer PR source tip's required
checks. Existing current-tip publishers cannot change policy on restart.

### Continuous service

Use an explicit service lifetime for sustained trusted CI:

```sh
frankengit workflow watch NODE TENANT REPOSITORY refs/heads/main \
  --trusted-local --workflow ci --input ci --run-parent /private/runs \
  --continuous --stop-file /private/control/workflow.stop \
  --attempt-timeout-secs 300 --interval-ms 1000
```

The stop file must initially be absent and its parent must already exist. Create
that regular file, or send SIGTERM/SIGINT, to stop admission and drain active
execution. The watcher never deletes or rewrites it; a pre-existing entry refuses
before repository open. A replaced parent, symlink, special file or failed stop
observation stops work with an error. These controls govern the local service,
not repository authorization.

### Let the current step finish on a stop file

Add `--drain-current-step` to the continuous command above when a normal
operator stop should allow an already admitted trusted step to finish. By
default the stop file interrupts the step immediately. SIGTERM and SIGINT
always interrupt it, including while draining. A failed stop-file observation
or an expired deadline also interrupts the request. Poll selection, check
publication and idle waits receive no extra time. This option applies only to
`fg workflow watch --continuous --stop-file ...`.

After observing the file, the owner admits no later step. A successful
step can belong to a cancelled job. Inspect the poll's `execution_settled`
and the final `requires_reconciliation` before restarting. An interrupted
dispatch exits nonzero even if its workspace closed. Keep the run parent
and original publisher configuration, then restart with a fresh, absent
stop path. When closure and the retained plan verify, the new owner can
publish the cancelled check once without rerunning the script. A step that had
to be ended by force settles in the same way once every process of its group was
seen to end. If that was not seen, or the watch itself was killed, the event stays
unresolved and blocks later work until `fg workflow events settle` records it as
not successful. See
[workflow recovery](NATIVE_WORKFLOW_WATCH_RECOVERY.md#cooperative-cancellation-after-proved-closure).

### Continuous watch limits and observations

`--continuous` and `--polls` are mutually exclusive. Without an explicit global
`--timeout-secs`, the service has no fixed lifetime deadline. Each attempt still
has a fresh finite request: pending check recovery, one poll/dispatch, and the
resulting check publication share that request's deadline and work budgets.
`--attempt-timeout-secs` accepts 1–3600 seconds and defaults to 300; it is only
available in continuous mode. An explicit leading `--timeout-secs` remains an
absolute limit on the **whole service**, including idle waits, and narrows each
new attempt to the remaining time. No active attempt renews its authority.

The continuous service emits `workflow_watch_ready` with its configured attempt
and optional lifetime limits before any poll or check publication. Its final
summary adds `continuous` and `operator_stopped`. An idle operator stop exits 0;
non-green execution, exhausted deadlines or unresolved custody remain nonzero.
Stop observation runs as an owned child of the node's existing runtime during
synchronous execution and joins before node shutdown. Signal subscriptions and
stop state remain live across attempts and idle intervals.

All existing trust, latest-state/coalescing, permanent event identity, canonical
check publication and restart rules apply. This mode does not increase the 1024
retained-event limit, prune custody, automatically retry interrupted scripts, or
turn trusted-host execution into a sandbox. `--publish-checks` and native PR
selection compose with the same service lifetime. The real-binary
`scripts/e2e/suites/workflow/watch_continuous.sh` campaign exercises successive
source updates, canonical checks, restart suppression, finite attempt/whole-service
deadlines and active process drain in SHA-1 and SHA-256 repositories.

The CLI installs one runtime-owned signal observer for the complete watch.
SIGTERM/SIGINT stop future polls, reach active synchronous native execution,
and leave cleanup/retained journals to their existing owners. An idle watcher
also responds without waiting out its poll interval. Every poll is flushed as
one `workflow_watch_poll` JSON line; the final `workflow_watch_result` separately
records node shutdown, non-green execution, interruption, reconciliation and
operation/cleanup errors. No raw output is accumulated across polls.
If a stop arrives while stdout is still delivering an already settled poll,
the summary records the interruption and preserves the verified settlement.
The next watch can publish the original check through normal admission without
executing the workflow again.

A verified source-head race detected BEFORE reservation returns `source_moved`
without creating an event or executing a script. A later bounded poll can select
again. Once an event is reserved, source changes or errors remain unresolved;
this path is never automatically retried. This distinction keeps normal branch
updates from terminating an idle watcher without weakening replay suppression.

An exit of zero means the requested observations completed, not that all history
or any unexecuted workflow has passed. Ordinary failed builds return non-green
and may settle; a restart reports `previously_settled`, not historical success.
Unresolved events stop the loop and require reconciliation: `fg workflow events
list` shows them and `fg workflow events settle` settles one. No event, caller run
ID, fixed head or commit may be supplied to override canonical selection.
By default this command does not publish checks or grant merge authority; completed
jobs remain available through the native recover/publish boundary. Explicit
`--publish-checks --principal-id ... --expected-incarnation ...` connects settled
events to canonical checks without rerunning scripts. See
[`NATIVE_WATCH_CHECK_PUBLICATION.md`](NATIVE_WATCH_CHECK_PUBLICATION.md) for the
durable handoff, restart, identity, limits and legacy-state refusal contract.

The discovered `scripts/e2e/suites/workflow/watch.sh` drives the real Rust binary
in both object formats, including new refs observed during polling, restart and
unrelated-update suppression, ordinary failure and unmatched-workflow behavior,
idle deadlines, repeated signals, real child drain and later-event blocking.
It is functional trusted-local evidence, not a pinned Git compatibility campaign,
universal process containment, an all-events queue or a full release gate.

## Native pull-request selection

Optional `--pull-request NUMBER` selects an actual open native PR whose source
matches the explicit watched branch. It uses separate PR/version-scoped custody
and `on: pull_request` definitions, while retaining the same execution and opt-in
check-reporting boundaries. This is current **source-head-only** testing, not a
synthetic merge. See [`NATIVE_PULL_REQUEST_WORKFLOW_WATCH.md`](NATIVE_PULL_REQUEST_WORKFLOW_WATCH.md)
for lifecycle selection, stale recorded PR coordinates, artifacts and recovery.
