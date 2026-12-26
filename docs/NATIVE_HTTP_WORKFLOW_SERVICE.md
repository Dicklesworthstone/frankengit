# Native CI owned by the HTTP service

On Linux, `fg serve-http` can own one native workflow controller alongside its
accepted HTTP sessions. The operator selects its branch or PR collection, workflow directory,
source inputs, private run parent and optional check publisher at startup. The
controller uses the same canonical source selection, execution custody and check
admission as [`fg workflow watch`](NATIVE_REF_WORKFLOW_WATCH.md).

## Explicit host execution authority

This is trusted local execution. Every future selected script runs with the
service account's host privileges. Trust every principal and every write path
that can change those scripts or their inputs. The input list selects copied
source files; it does not constrain scripts' access to the host.

`--workflow-trusted-local` is a separate required acknowledgement. The existing
HTTP `--trusted-local` transport acknowledgement alone cannot enable execution.
No HTTP request, bearer token, workflow text or repository file can select the
controller's run parent, publisher, watched branch or execution configuration.
There is no workflow-execution HTTP endpoint, and this profile does not provide
hostile-code isolation or an untrusted pull-request runner.

## Starting a service

Provision the ordinary incarnation-bound scoped credentials described by
`fg serve-http --help`, and create the private run directory with mode 0700.
The stop file must be absent in an existing operator-owned directory.

```sh
frankengit serve-http NODE TENANT REPOSITORY 127.0.0.1:8080 \
  --trusted-local --credentials-file /private/http-credentials \
  --continuous --stop-file /private/control/http.stop \
  --expected-incarnation INCARNATION \
  --workflow-trusted-local --workflow-format sha256 \
  --workflow-ref refs/heads/main --workflow-dir ci \
  --workflow-input ci --workflow-input src \
  --workflow-run-parent /private/workflow-runs \
  --workflow-interval-ms 1000 --workflow-attempt-timeout-secs 900 \
  --workflow-step-timeout-secs 300 --workflow-run-timeout-secs 600 \
  --workflow-stream-bytes 1048576 --workflow-total-output-bytes 8388608 \
  --workflow-publish-checks --workflow-principal PUBLISHER \
  --allow-pulls --allow-receive
```

All workflow selection flags are explicit. `--workflow-input` repeats for distinct,
non-overlapping repository paths, including [nested prefixes](TRUSTED_WORKFLOW_INPUTS.md);
the workflow directory must be included in those inputs.
Supply exactly one ref selector. `--workflow-ref` takes a full branch or tag
name. `--workflow-ref-hex` takes the exact full name encoded as lowercase byte pairs.
The byte selector preserves non-UTF-8 Git names through execution, settlement and
optional check publication.
`--workflow-format` must match the repository's SHA-1 or SHA-256 object format.
The polling interval accepts 10–60000 milliseconds and defaults to 1000. Each
attempt accepts a 1–3600 second deadline and defaults to 300. Pending publication,
one source poll and its resulting publication share that finite request; an
active attempt never renews its budget.

The four workflow execution options shown above select the native per-step,
per-run, per-stream, and cumulative-output limits. Their defaults remain 60
seconds, 600 seconds, 256 KiB, and 16 MiB respectively. See
[operator budget ranges](NATIVE_WORKFLOW_DEADLINES.md#selecting-operator-limits)
for exact bounds and all supported command surfaces. The complete profile is
validated before opening the service. These options require the full explicit
workflow service configuration, and cannot enable execution on their own.
They do not grant a publisher, queue landing authority, or an HTTP capability.
A shorter attempt deadline, remaining service lifetime, or YAML deadline still
wins over a larger execution cap. Saved pending execution retains its original
profile and recovery identity.

The CLI requires `--continuous --stop-file` so its signal and file controls own
execution drain. Create the regular stop file or send SIGTERM/SIGINT to stop the
listener and its controller. The file is retained. The native library also
offers a bounded listener wrapper for embedding owners that manage their own
process controls.

The workflow service requires `--credentials-file`. Each network endpoint remains
independently disabled until its ordinary enable flag is present, and each token
still needs that endpoint's scope. A workflow controller does not enable source
queries, Git receive, PR writes or artifact downloads. The example enables PR
APIs and Git receive explicitly; omit those flags to keep them disabled. Credential
rotation/revocation governs network grants; it does not replace the local
operator's explicit workflow service configuration.

### Replay missed branch updates

Add `--workflow-ordered-branch-updates` to a plain branch controller, an
explicit `--workflow-pull-request NUMBER` source-head controller, or an automatic
`--workflow-pull-requests` source-head collection, and retain
its private run parent across restarts. The first poll starts at the latest
change. Subsequent polls use settled event identities to replay the earliest
pending net branch change, one per poll. An older commit must still be
reachable from the current visible branch. The selected commit's tree supplies
the workflow and inputs.

The first ordered poll binds the delivery mode in the existing watch directory.
Keep the ordered flag on future starts using that directory and scope. A
latest-only restart of a bound controller refuses before HTTP readiness,
leaving the pending branch updates for the next ordered start.

For an explicit PR, `--workflow-ref` remains its source branch. The PR must
currently be open with visible source and target branches. Original settled
source batches remain the replay cursor across PR metadata refreshes and
target movement. Each pending original source tree executes with the current
PR metadata and target pinned at one head. In collection mode, `--workflow-ref`
remains the target branch and each discovered source has its own replay position.
The collection binds ordered mode and source policy before readiness, even when
empty; existing latest-only collections may upgrade while retaining current-tip
publication. See [collection restart and upgrades](NATIVE_PULL_REQUEST_WORKFLOW_COLLECTION.md#replay-missed-source-changes-for-every-discovered-pr).
Merge candidates, queues and tags cannot use this mode.

The same trusted-local acknowledgement, authority checks, custody recovery,
request limits and HTTP capability flags apply.
See [ordered branch selection](NATIVE_REF_WORKFLOW_WATCH.md#ordered-branch-execution-after-a-restart)
for reachability and history limits.

## Checks, PRs and retained logs

Execution alone does not publish checks. Supply **both**
`--workflow-publish-checks --workflow-principal PUBLISHER`, together with
`--expected-incarnation`, to use the existing canonical check publication path.
The original reporting identity remains permanently bound to its custody scope.
Pending publication recovers under original identities before new execution;
failed or skipped job observations are never promoted to success.
Ordered replay can use the same publisher. By default, a superseded job receives
the ordinary `TargetRefMoved` decision and counts as non-green. The controller
continues through settled events and can publish the exact current tip. A
graceful stop exits 1 if the service observed a refusal.

For a plain branch, explicit PR source-head controller or source-head collection, add
`--workflow-allow-ancestor-checks` together
with `--workflow-ordered-branch-updates`, `--workflow-publish-checks`,
`--workflow-principal PUBLISHER` and `--expected-incarnation INCARNATION` to
publish an older execution when its commit remains a verified ancestor of that
same visible source branch. Tags and merge-queue/candidate
profiles cannot select this option. The existing native proof bounds still
apply; a force push that removes an undecided check's source from the branch
refuses that publication. A check remains tied to the exact executed commit
and cannot satisfy required checks for a newer tip.

Choose the policy when first configuring the scope's check publisher. Its
private custody identity binds both publisher and source policy, and a restart
that adds or removes the flag from an established publisher refuses before
HTTP readiness or new execution. Saved check retries use the original policy,
keys and evidence; already-decided keys recover their original canonical
outcomes. The default current-tip identity remains unchanged. Check-set,
publication and `workflow_service_drained` receipts name `source_policy` as
`current_tip` or `reachable_branch_ancestor`. See the
[native historical-check contract](NATIVE_WATCH_CHECK_PUBLICATION.md#historical-checks-for-ordered-branch-replay).

Optional `--workflow-pull-request NUMBER` selects the native same-repository PR
profile. The PR must be open and its source branch must match `--workflow-ref`.
By default it executes the current source head and retains separate PR custody.
See [native PR workflow selection](NATIVE_PULL_REQUEST_WORKFLOW_WATCH.md).

### Discover open pull requests automatically

Use `--workflow-pull-requests` to discover visible open same-repository PRs
targeting `--workflow-ref`. This mode requires `--expected-incarnation` even
without a check publisher. By default it executes current source heads, rotates through
retained PRs one member per poll, and reuses the ordinary PR execution and
canonical check-publication paths. It cannot be combined with a fixed PR or
merge queue.

To test each discovered PR's actual combined tree, supply the complete merge
writer/metadata option group below with
`--workflow-merge-candidate-ref-prefix refs/heads/ci/collection` instead of an
exact candidate ref. Each PR owns `<prefix>/pr-<number>`; the prefix is a stem
without a trailing slash, and `--workflow-merge-candidate-ref-prefix-hex` supports
raw bytes. Both merge and squash styles work. Reserve that entire namespace for
the controller and keep PR source/target branches outside it. Candidate mode
and template identity are durably bound to the original collection scope, so
changing the mode or namespace cannot abandon earlier executions. See the
[collection candidate guide](NATIVE_PULL_REQUEST_WORKFLOW_COLLECTION.md#execute-every-discovered-prs-combined-tree)
for exact checks, namespace restrictions and recovery.

`--workflow-max-pull-requests` accepts 1–64 and defaults to 64. The limit applies
to the durable retained inventory, including closed or hidden PRs. New members
are persisted before their custody can acquire execution responsibility; every
retained member's original custody is checked before restart readiness.
Incomplete discovery or insufficient capacity refuses new admission, and
unknown execution stops the controller. The execution acknowledgement covers
scripts from every current and future eligible PR. See the
[collection guide](NATIVE_PULL_REQUEST_WORKFLOW_COLLECTION.md) for complete
commands, current visibility, recovery and the bounded retention profile.

### Execute the actual merge or squash candidate

Add the explicit merge-candidate option group to test the combined PR tree:

```sh
frankengit serve-http NODE TENANT REPOSITORY 127.0.0.1:8080 \
  --trusted-local --credentials-file /private/http-credentials \
  --continuous --stop-file /private/control/http.stop \
  --expected-incarnation INCARNATION \
  --workflow-trusted-local --workflow-format sha256 \
  --workflow-ref refs/heads/topic --workflow-pull-request 7 \
  --workflow-dir ci --workflow-input ci --workflow-input src \
  --workflow-run-parent /private/merge-runs \
  --workflow-merge-candidate-ref refs/heads/ci-main \
  --workflow-merge-principal CI_WRITER \
  --workflow-merge-author 'CI <ci@example.test>' \
  --workflow-merge-committer 'CI <ci@example.test>' \
  --workflow-merge-timestamp 1700000000 \
  --workflow-merge-message 'Test the exact candidate' \
  --workflow-merge-method merge-commit --workflow-merge-profile path \
  --workflow-publish-checks --workflow-principal CHECK_PUBLISHER
```

The CI branch, writer, author, committer, timestamp and message are mandatory
when any merge option is supplied. This exact-ref group also requires an explicit native
PR and repository incarnation. Collection mode uses its explicit prefix option
as described above. `--workflow-merge-method` accepts `merge-commit`
(default) or `squash`; `--workflow-merge-profile` accepts `path` (default),
`exact-renames`, `builtin-attributes-v1`, `recursive-path-merge-v1`, or
[`compact-path-merge-v1`](NATIVE_COMPACT_MERGE.md). The selected algorithm is
part of the durable watch identity. Use `--workflow-merge-candidate-ref-hex` instead of the text
reference flag for exact raw branch bytes. Literal merge messages beginning
with `--` remain data and are preserved exactly.

This configuration authorizes ordinary exact-old creation/replacement of a
CI branch distinct from both PR branches. Candidate publication and script
execution both wait for successful listener readiness. Failed readiness cannot
publish a CI ref. The check publisher remains independently configured, and
no HTTP endpoint is enabled by the merge group. The example enables no
optional network endpoints.

Definitions and source files come from the actual combined tree. PR branch/path
filters retain the original target and incoming change. Optional results name
the admitted CI commit and fixed CI branch, so existing exact-candidate protection
can gate a later separately submitted merge. Ordinary PR check views retain
their source-head coordinates.

Retain identical deterministic metadata and merge configuration across restart.
Conflicts and stale recorded PR tips produce non-green observations without
candidate publication or scripts. A failure after reservation retains the
original bundle/key/lease. New versioned intents can resume only their first
dispatch when exact custody proves execution never started; all other unresolved
events still stop later work. See
[exact PR candidate CI](NATIVE_PULL_REQUEST_MERGE_WORKFLOW_WATCH.md) for
protected-merge setup, immutable configuration and recovery.

### Execute the current merge-queue head

Use `--workflow-merge-queue NUMBER` instead of `--workflow-pull-request`, and
set `--workflow-ref` to the queue's fixed target branch. Queue mode requires
the complete merge-candidate group, explicit incarnation and `merge-commit`
style. The controller selects the current head PR/source, prepares and executes
the exact two-parent candidate, and optionally publishes its canonical checks.
The CI ref must differ from the target and selected source.

One queue-wide custody scope fences unresolved work even after the head changes;
settled check publication can recover after dequeue or an empty queue. Candidate
publication and execution still wait for listener readiness and drain with the
service. No target landing, queue-management grant or remote execution endpoint
is implied. See the [queue candidate CI guide](NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md)
for complete commands, exact check/landing coordinates and recovery behavior.

Automatic landing requires the explicit
`--workflow-land-queue-head --workflow-landing-principal LANDING_PRINCIPAL`
pair, together with the queue/candidate selection, check publisher and exact
incarnation. To refresh the next head's recorded target and continue that
pipeline, also supply
`--workflow-refresh-queue-head --workflow-refresh-principal REFRESH_PRINCIPAL`.
These are separate operator authorities; neither grants any HTTP endpoint
permission.

The refresh controller durably retains the complete original PR metadata and
queue/PR/policy/target observations before submission. It preserves queue order,
priority, source content and refs, and advances only the PR version. Candidate
preparation, execution, current reviews and exact checks still govern the next
landing. Pending original refreshes recover before later candidate work, and
missing or changed refresh authority on restart cannot abandon their custody.
Startup validates this custody without admitting a fresh or undecided PR update
before listener readiness. See the queue guide for retention bounds and outcome
recovery.

### File outputs and dependent jobs

The owned HTTP controller can capture exact output files and deliver them to
direct dependent jobs using the same contract as foreground `fg workflow`
commands. For example, commit this workflow as `ci/build.yml`:

```yaml
name: build and test
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - run: printf 'build-output\n' > package.bin
  test:
    needs: build
    runs-on: fgit-trusted-local
    steps:
      - run: test -s .fgit-artifacts/package.bin; cp .fgit-artifacts/package.bin tested.bin
```

Configure the producer output, consumer input and optional tested output when
starting the service:

```sh
frankengit serve-http NODE TENANT REPOSITORY 127.0.0.1:8080 \
  --trusted-local --credentials-file /private/http-credentials \
  --continuous --stop-file /private/control/http.stop \
  --expected-incarnation INCARNATION \
  --workflow-trusted-local --workflow-format sha256 \
  --workflow-ref refs/heads/main --workflow-dir ci --workflow-input ci \
  --workflow-run-parent /private/runs \
  --workflow-publish-checks --workflow-principal CHECK_PUBLISHER \
  --artifact-root /private/artifacts \
  --workflow-artifact ci/build.yml:build:package.bin \
  --workflow-artifact ci/build.yml:test:tested.bin \
  --workflow-artifact-input ci/build.yml:test:build:package.bin:package.bin \
  --workflow-artifact-logs
```

Create the run and artifact roots as private `0700` directories before starting.
Output selectors are `workflow:job:output`; input selectors are
`workflow:consumer:producer:output:destination`. They are repeatable, with at
most 64 output selections and 64 input selections. Matrix jobs use their exact
expanded IDs. For raw path bytes, use `--workflow-artifact-hex` and
`--workflow-artifact-input-hex`: encode each path field as hexadecimal and keep
the job fields as their ASCII IDs. Duplicate output selections, overlapping
consumer destinations and invalid paths refuse before the listener starts.

Every same-run input must name an explicitly captured output from the consumer's direct
`needs` dependency. The native dispatcher validates that relationship against
the selected workflow before starting jobs. After a successful producer closes,
the consumer receives verified copies in its fresh `.fgit-artifacts/` namespace.
The original producer workspace is already gone. Source paths cannot be
overwritten, and inputs from a failed producer or another attempt cannot supply
successful dependency evidence. Missing, unsafe or oversized selected outputs
prevent producer success; input verification or delivery exhaustion prevents
the consumer from starting. Original failure/refusal conclusions remain in the
normal canonical check publication path.

To deliver an immutable output from an earlier run, use
`--workflow-artifact-retained-input 'WORKFLOW:CONSUMER:MANIFEST_SHA256:ARTIFACT_SHA256:OUTPUT:DESTINATION'`
with the same private `--artifact-root`. Read the producer manifest ID, artifact
ID and original output path from the saved per-job artifact receipt. The
`--workflow-artifact-retained-input-hex` form encodes the workflow, output and
destination path fields in hex. Both IDs remain 64 lowercase hex digits.
Retained inputs can be configured without new output or log capture.

The native dispatcher verifies the original manifest, selected output,
repository and trust scope, then delivers the checked bytes beneath
`.fgit-artifacts/` before the selected consumer starts. The producer's run
directory can be archived. An incorrect pin or unavailable payload refuses the
consumer before its steps run. The consumer executes and reports its own result.
Retained inputs share the 64 input selections, destination overlap rules, and
cumulative delivery budget with same-run inputs. The watcher binds these pins
to its existing configuration identity. To select different pins, use a fresh
private run parent and preserve the original custody.

| Server flag | Default | Accepted MiB |
|---|---:|---:|
| `--workflow-max-artifact-mib` | 16 | 1–64 |
| `--workflow-max-artifact-total-mib` | 64 | 1–512 |
| `--workflow-max-artifact-input-total-mib` | 64 | 1–512 |

Files and logs share the capture allowance across all selected workflows in
one dispatch. Every delivered copy charges the separate cumulative input
allowance, including fan-out. An input limit requires explicit input selections;
capture limits require file selectors or log capture. The combined input/output
path limit is 64 KiB. Supplying only `--artifact-root` keeps the existing
download-only behavior and does not enable workflow capture.

Saved `report.json`, per-job artifact receipts and input receipts identify the
original output, producing manifest, source, run and exact delivered
destination. Their artifact IDs can be read through
`GET /api/v1/artifacts/ID` and `GET /api/v1/artifacts/ID/content`. Each HTTP read
verifies immutable custody and bytes and requires the independent
`artifact-read` grant. A Git/source read grant cannot disclose artifacts, and
configuring local capture does not add a token grant. The artifact permission
covers the entire configured repository-incarnation namespace, including
hidden-ref outputs. Retaining the node, run parent and artifact root permits
restart to serve those same bytes and recover original checks without rerunning
scripts. Artifact custody does not authorize deterministic cache reuse.

### Retained logs

Optional `--workflow-artifact-logs --artifact-root /private/artifacts` captures
bounded raw stdout/stderr using existing immutable artifact custody. Defaults
are 16 MiB per payload and 64 MiB cumulative payloads per dispatch. Logs may
contain secrets printed by trusted scripts; they are not redacted. The HTTP
artifact surface still requires the independent `artifact-read` scope. See
[HTTP workflow artifacts](HTTP_WORKFLOW_ARTIFACTS.md) for its entire-incarnation
disclosure boundary. The server file-capture and artifact-input options above
use the same native contracts as the dedicated foreground workflow commands.

## Readiness, stop and recovery

The worker authenticates the exact repository incarnation, obtains exclusive
controller ownership, validates existing execution custody and reconciles
pending checks before HTTP readiness. It then waits for the listener's readiness
callback to succeed before starting scripts. A broken readiness output cannot
start a workflow. This lifetime lock supplements the existing per-event custody
locks; permanent event identities remain the protection against duplicate work.

Git serving does not depend on workflows. Before readiness the server refuses to
start only for a cause that waiting cannot repair: wrong options, a run parent or
scope folder that is missing, foreign or not private, another check publisher
than the stored one, or a second service on the same scope. Everything else
leaves the HTTP service running, before and after readiness. An event without a
result, a busy folder, a full or failing disk, or an attempt that used up its
time ends only the current run of the workflow service. The server then:

- closes that run's native node and releases its locks;
- writes the cause to stderr, once per new cause, and says that Git requests are
  still served;
- waits and starts the next run. The pause begins at `--workflow-interval-ms` and
  doubles up to 60 seconds. Every run verifies the retained events again before
  it starts a script, so waiting never repeats a job;
- shows `frankengit_workflow_service_running 0` and counts the interruption in
  `frankengit_workflow_service_interruptions_total`.

One case needs a new server process: if the workflow service's own node does not
confirm its shutdown, the workflow part stays off, says so on stderr, and Git is
still served.

`smart_http_listening` includes `workflow_enabled`. On stop, HTTP acceptance
retires and the controller receives a cooperative stop before accepted sessions
are joined. Active workflow processes drain under their existing native owners.
The worker's node closes before the listener emits `workflow_service_drained`;
the usual `smart_http_drained` follows the outer node's close. The workflow receipt
reports observed execution/check counts, non-green results, interruption,
reconciliation, publication pending, and node/service failure separately. The
counts cover every run of the service since the server started.

An ordinary failed build can settle and the service can execute a later source
event. So does a job that was ended by force, because of a time or output limit,
a signal, a process that it left behind, or a stop, once the runner has seen every
process of its group end. Its check says how it ended and is never green, its
folder is kept and never used again, and later events run in new folders. One
bounded terminal handoff keeps the original checks of a stopped dispatch for the
next live publisher. Restart uses those
same receipts and never reruns the original scripts. A stop while diagnostic
reports drain preserves the completed status of an already settled successful
dispatch. Pending check publication remains visible in the drain receipt.
Unknown or unclosed execution, damaged event custody and incomplete publication
interrupt the workflow service as described above and never end the HTTP service.

An idle clean stop exits 0. A requested shutdown that drains normally exits 1 if
a workflow was not green, an execution was interrupted, an event is unresolved, a
publication is known to be pending, or the workflow service was interrupted and
had not completed a poll again. Startup, output and cleanup failures exit 2.
A successful transport close is not proof of green CI. A cancelled read-only
publication scan alone does not invent pending work; that field retains observed
publication responsibility until a complete recovery pass clears it. After the
pre-dispatch recovery scan completes, the service tracks the exact event it
dispatches. Its verified, durable reporting marker clears that event's
responsibility even if a stop interrupts a later part of the publication scan.

Retain the run parent across restarts and restores. The existing 1024 retained
event limit per scope remains enforced; no automatic deletion, identity reset,
retry of interrupted scripts or all-events delivery queue is introduced.
Intermediate branch tips may coalesce between polls. Startup can recover a
missing final settlement from the original durable completed-dispatch handoff
and verified closed execution/journal records before readiness. This performs
no script execution or CI-ref publication. See
[native-watch recovery](NATIVE_WORKFLOW_WATCH_RECOVERY.md) for its finite
verification profile.

Stopped dispatch handoffs bind the original selected count, terminal reason and
exact dispatch-plan digest. This also supports a stopped dispatch that selected
work but terminated before its first child, when that explicit terminal record
exists. Missing children alone do not prove a stop. An interruption during
earlier source discovery or an unfinished execution owner remains fenced.

For new merge-candidate events, startup may also defer a versioned intent whose
original scope, candidate artifacts and complete execution configuration verify
and whose execution-start fence and dispatch directories are absent. Such an
event remains `pending_execution`; it is never treated as settled or reported.
The startup check publisher only skips and counts it. Its original CI publication
retry and first script dispatch occur after the HTTP readiness callback succeeds,
using the original key, old-tip lease, candidate and head guard. Failed readiness
or a startup stop performs neither effect. Legacy events without that intent,
begun executions and corrupt or mismatched events stay blocked: the HTTP service
starts, and the workflow part waits for the operator.

### An event without a result

A server that is killed in the middle of a job cannot know what the job did. The
next start serves Git, never starts that event again, and starts no later event
of the same scope. With a pull-request collection, one such event holds up the
whole collection. The same holds when the runner could not see the processes of a
job end. To continue:

1. `fg workflow events list ROOT TENANT REPO --trusted-local --run-parent DIR`
   names each blocked event, its branch and commit, and its `custody_directory`.
   This works while the server runs.
2. Look for processes that the job left behind, for example with
   `ps -eo pid,args` and the working directories below `/proc`, and end them. No
   `fg` command does this for you.
3. `fg workflow events settle ... --event ID --not-successful` records the event
   as stopped. The running server continues by itself after its current pause.
   No restart and no new run parent is needed.

Workflows of that event that had finished keep their results, and the service
reports them. A workflow that was cut short reports **no** check, because nothing
is known about it. If the branch requires that check, it stays missing until a new
commit is pushed. No option records success, repeats a script, or removes a file.
[Native-watch recovery](NATIVE_WORKFLOW_WATCH_RECOVERY.md) describes what is
stored.

Source index maintenance can run alongside CI with its existing explicit flags.
Both workers belong to the same listener's stop/drain path; enabling CI grants
no source access and does not replace index progress ownership.

## Focused service test entrypoints

```sh
cargo test --locked -p fgit-cli --bin fg smart_http_server::workflow
cargo test --locked -p fgit-cli --test workflow_pull_request_merge -- --test-threads=1
cargo test --locked -p fgit-cli --test workflow_http_artifacts -- --test-threads=1
FG_BIN=/absolute/path/to/fg scripts/e2e/suites/workflow/pull_request_merge_service.sh
FG_BIN=/absolute/path/to/fg scripts/e2e/suites/workflow/http_artifacts.sh
```

The actual-process campaign covers both Git object formats and both candidate
styles, readiness-output failure before ref publication, independent HTTP grants,
canonical candidate checks through HTTP, ordered shutdown and restart without
reexecution. These are test definitions and entrypoints; they do not claim a
native pass for a revision that has not executed them.

The artifact campaign uses actual `fg` processes in both Git hash formats. It
covers binary producer/consumer delivery after workspace cleanup, exact original
checks, independently authorized HTTP metadata/downloads and live credential
revocation, fresh-server restart without execution replay, and failed, missing,
oversized or delivery-budget-exhausted outputs. The campaign's presence and type
checking alone do not establish a native execution result.
