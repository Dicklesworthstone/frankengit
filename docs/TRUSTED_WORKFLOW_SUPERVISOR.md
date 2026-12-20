# Supervise execution and publication across selected branches

`node scripts/fg_workflow_supervisor.mjs` connects the existing branch watcher
and workflow-check publisher into one bounded, restartable operator. Each lane
selects exactly one repository branch and its original publisher principal.
The controller drains prior publications, executes the selected branch through
the Rust watcher path, and publishes its completed observations. A workflow
failure still reaches the publisher; an unrelated lane can continue.

This is an **external trusted-local Linux operator**, not a native executor,
forge database, sandbox or second publication authority. Node.js 22+ and the
native `fg` executable are required. Every selected revision executes with the
operator account's host privileges. Do not select untrusted branches. The native
publisher reports verified trusted-local successes as `success`; skipped jobs remain
`action_required`. Their original custody proposals are preserved. Neither
conclusion grants merge permission or closes the required-check authority decision.

## Configuration

Use a private 0600 JSON file with this envelope:

```json
{
  "schema": "frankengit-workflow-supervisor-v1",
  "state_directory": "/srv/ci/supervisor",
  "lanes": [
    {
      "name": "main",
      "publisher": {
        "schema": "frankengit-workflow-check-publisher-v1",
        "watch": {},
        "state_directory": "/srv/ci/main-publication",
        "principal_id": "55555555555555555555555555555555"
      }
    }
  ]
}
```

Replace `watch: {}` with the **complete existing watcher configuration** described
in [TRUSTED_WORKFLOW_WATCH.md](TRUSTED_WORKFLOW_WATCH.md). Replace the example
principal with the original actor selected for native trusted-local publication,
as described in [TRUSTED_WORKFLOW_CHECK_AUTOMATION.md](TRUSTED_WORKFLOW_CHECK_AUTOMATION.md).
This deliberately embeds rather than follows a mutable watch-config pathname.
No implicit branch discovery, principal selection or execution permission exists.

Configure 1–64 lanes with unique lowercase names. Two lanes cannot select the
same store/tenant/repository/ref. Every lane needs separate watcher, run-parent
and publisher directories; all must be disjoint from the supervisor directory,
other lanes' custody, every store and every executable. Different lanes may
share the exact native storage root. Create custody directories as owner-private
0700 directories before starting. The original watcher and publisher enforce
all their existing native-scope, input-selection and immutable journal rules.

```sh
node scripts/fg_workflow_supervisor.mjs once \
  --config /srv/ci/supervisor.json --trusted-local

node scripts/fg_workflow_supervisor.mjs status \
  --config /srv/ci/supervisor.json
```

`once` admits lanes in name order, subject to native-store availability. `status` is read-only and summarizes native
custody instead of copying every historical run. Exit codes are 0 for a settled
pass, 1 for a reported failure/refusal, and 2 for pending or stopped work. A zero
exit code is not a statement that a protected merge is authorized. Publication
counts are historical observations, not a current-branch success verdict.

When the watcher finishes a dispatch, `lanes[].execution.watch_id` identifies
that exact observation. Keep it alongside the commit. Use it as `--watch-id`
to [select a saved output or step log](OPERATOR_WORKFLOW_LOG_CUSTODY.md#select-a-saved-run)
or to inspect the matching check plan. A later publication failure leaves the
execution ID available. An idle poll can have no new ID.

`status` and `reconcile` compare completed watcher run IDs with the publisher's
saved plan IDs. Each lane's `publication.unplanned_runs` counts completed
watcher runs whose plan is still missing, including runs that will produce a
zero-job plan. These runs keep the command pending (exit 2) even when
`publication.pending`, which counts jobs in existing plans, is zero. Offline
reconciliation can restore the completed watcher summary; the next `once`
creates its original plan and submits the eligible checks through native
admission.

Budgets can be reduced with `--max-publications` (1–128 per publisher pass),
`--read-timeout-ms` (1–30000), `--dispatch-timeout-ms` (1–660000), and
`--publication-timeout-ms` (1–660000). Each lane has at most two publisher passes
and one watcher pass. `--concurrency` (1–16, default 1) permits independent native
stores to progress in parallel; all lanes sharing a store remain serialized
through both publication passes and execution. A pending or budget-limited pre-publication pass prevents
new execution on that lane; it does not prevent processing another lane.

## Continuous service and bounded parallelism

```sh
node scripts/fg_workflow_supervisor.mjs serve \
  --config /srv/ci/supervisor.json --trusted-local \
  --concurrency 4 --interval-ms 5000

# A bounded run for an external scheduler or a supervised smoke check:
node scripts/fg_workflow_supervisor.mjs serve \
  --config /srv/ci/supervisor.json --trusted-local \
  --concurrency 2 --interval-ms 1000 --max-cycles 3
```

`serve` holds one supervisor owner for the entire service, including the polling
wait and report delivery. It performs complete bounded cycles with a fixed delay
between them, not overlapping timer callbacks. `--interval-ms` accepts 1–3600000
(default 5000); `--max-cycles` accepts 0–1000000 (default 0, run until stopped).
The first admission position rotates each cycle so a fixed lane-name ordering
does not always get priority. A busy store does not prevent admission of a later
lane using an independent store. Each cycle drains all admitted operations
before beginning the next cycle. Sharing a store therefore does not introduce
parallel mutation of the same native publication owner.

The original watcher still decides whether a selected commit is new or already
observed. Polling an unchanged revision returns its native idle observation;
the supervisor does not invent execution retries or new run identities.

A contained failure during the watcher's read-only source observation gets
another poll on the next cycle. The service quarantines the lane after three
consecutive observation failures and resets that count after a successful
observation. Each failed cycle remains visible in the report.

If releasing the watcher owner also failed, the error includes
`cleanup_failed: true` and the lane is quarantined immediately. A completed
watcher result or a publisher summary that preceded a release error stays
in its original `execution`, `before` or `after` slot alongside the error.
That observation does not allow the next stage to start.

Other execution and publication errors and unknown publications quarantine the
lane for the remainder of that service invocation.
Healthy lanes continue; the affected lane is reported as `recovery_required`.
When every lane is quarantined, the service exits rather than polling forever.
A fresh supervisor reconciles completed runs from retained native evidence in
its publication pass before observing the branch again. An unresolved run with
missing or invalid completion evidence keeps the lane blocked. Unknown check
submissions and retained owner fences still require explicit recovery.
Ordinary, safely observed workflow failures are still published and do not
quarantine the lane. Known publication-budget backpressure can clear on a later
cycle without automatically resuming an uncertain request.

Each completed cycle emits one bounded JSON line. A final
`workflow_supervisor_service` record contains the cycle count, latest per-lane
observations, quarantined lane names and a failure flag that remains set if any
cycle failed. In-memory service state is bounded by the selected lane count,
not elapsed service time. JSON output is capped at 1 MiB per record. Reporting
waits for the stream's write callback; a stalled reader stops the service after
a 30-second reporting deadline instead of accumulating unbounded output or
starting more executions without reporting the prior cycle.
Failed or timed-out reporting stops admission and releases ordinary writable
streams. Thrown failures never count as delivered observations, even when their
error value is `null` or `undefined`. Their error listener remains until close
so asynchronous destruction errors cannot escape after the original report
failure has been returned.
After awaited supervisor cleanup, the CLI reports the failure to stderr
and exits explicitly: Node keeps stdout's descriptor open even after destroying
that stream, so a blocked pipe write must not keep the failed process alive.
Error reporting itself has a one-second fallback when stderr cannot drain.
Successfully delivered reports leave the output stream open for the next cycle.

If output fails after a cycle or final result, or supervisor owner cleanup
fails after completion, inspect stderr for a `workflow_supervisor_error` JSON
record. Its `retained_operation` contains the completed observation. A second
failure releasing the lock is reported separately as `cleanup_error`. If the
diagnostic would exceed the record size limit, it reports
`retained_operation_exceeds_limit` and omits the observation. Use `status`
and the original custody records when either output stream is unavailable.

SIGINT/SIGTERM interrupts the polling wait and stops new native admissions while
already admitted owners drain. A stop observed during publication custody
discovery or execution reports the stopped outcome (exit 2). An independent
custody or cleanup failure still reports failure (exit 1).
If a lane reports unknown containment, no later
execution or publication stage is admitted on any lane; operations already
admitted on independent stores are drained before the supervisor returns.
The supervisor retains its own containment fence even if reporting then fails.

## Custody, interruption and recovery

The supervisor keeps only an immutable configuration binding and its owner lock.
Before writing its initial binding, it checks the combined native dispatch
argument envelope for every lane. An oversized lane leaves the unused custody
available for a corrected configuration.
The watcher and publisher retain the original run identities, start records,
native evidence, publication keys and outcomes. If dispatch lost its reply, its
original native finalization record must match the saved report before the
supervisor can install a completion summary and publish its check proposals.
Reordering lanes is safe. Changing a bound branch, principal or path is rejected
before native work.

One supervisor owner spans the entire pass or continuous service. SIGINT/SIGTERM stops admission of
new work and lets the existing native owner drain the active operation.
Cancellation observed before the initial binding write leaves unused custody
available for a later configuration and returns the stopped result. If a branch
lookup drains successfully after a stop request, the cycle reports stopped and
the watcher and supervisor release their owners for restart. If a native
operation cannot establish containment, the supervisor retains its own lock,
stops subsequent lanes and leaves every child operator's custody intact. No
stale lock is deleted automatically. Inspect native custody and use the existing
watcher reconciliation or publisher recovery tools explicitly; a check outcome
receipt does not prove that a native process was reaped.

For an unresolved check publication, use
`fg_workflow_checks.mjs recover --supervisor-config /srv/ci/supervisor.json --lane main`
with the explicit endpoint, credential and trust options in the
[check-outcome recovery guide](WORKFLOW_CHECK_OUTCOME_RECOVERY.md). The recovery
command selects the original publisher from the saved supervisor binding.

After publisher ownership is available, explicit `resume` can finish the
original saved requests with the original principal and keys.

```sh
node scripts/fg_workflow_checks.mjs resume \
  --supervisor-config /srv/ci/supervisor.json --lane main --trusted-local
```

Resume leaves supervisor and watcher locks in place. It uses the saved
publication plan and keeps the original workflow execution and journal pins.

Changing the lane set requires stopping the old supervisor and selecting a new,
empty supervisor directory while retaining the original lane directories and
configuration. Do not run a second watcher or publisher service for the same
lane: the existing child locks reject competing ownership, not coordinate it.

## Tests

```sh
node --test scripts/fg_workflow_supervisor*.test.mjs
```

These deterministic tests use the production POSIX custody implementation with
an injected watcher/publisher boundary. They test orchestration, branch isolation,
backpressure, cancellation, custody fencing, bounded parallel scheduling,
service quarantine, reporting backpressure and CLI validation. They do not
replace the existing native workflow execution/publication integration gates.

The discovered [`operator/workflow_supervisor.sh`](../scripts/e2e/suites/operator/workflow_supervisor.sh)
campaign now exercises the shipped `once`, `status`, `serve` and `reconcile`
commands through the existing native workflow fixture in both hash domains.
A failing workflow still publishes exact success/failure/skipped observations;
independent Rust PR-check reads verify their IDs, evidence and conclusions.
Restarting the operator preserves deduplication. A distinct permitted revision
advances through native bundle synchronization with an explicit expected old
tip; two service cycles execute it once and retain six original job decisions.
The original failed input and conclusions are preserved. Relocating the private
source store and retaining one completed summary outside its original pathname
demonstrates read-side reconciliation from native reports without execution,
publication, lock deletion or a canonical-head change. The source store and
original summary bytes remain retained. The campaign also loses a real native
reply after finalization. A fresh `once` publishes the original jobs and stays
idle on the original commit. Temporarily hiding the finalization record leaves
the run unresolved and the original PR checks empty.

At client/harness source `649394e06290b49d126b30d37000e9502d903baa`, this campaign's
17 assertions and the existing watcher/publisher campaign's 15 assertions all
complete without failures or skips. Their union receipt is
`/data/frankengit-targets/noble_operator_supervisor_649394e0_20261102/receipt.ndjson`,
SHA-256 `e5907b6dc9e6a265e0d75714cd8415928bf1135706c9190c223c07cf7d2089ef`.
The supplied Rust binary is explicitly older source
`a9d65885fde8a996c229827b3a86e136b2583bba`, SHA-256
`95d06ddd1e10f696f4212df08c0c6d0e11b3e3e0a495cd435afb05f44633f2d1`.
Pinned sandboxed Git 2.54.0 checks the fixture objects and creates the permitted
bundle; these operations are not a full Git differential campaign.

A separate control delegates every command to that same Rust binary while
removing explicit host-execution consent only from workflow dispatch. The
supervisor reports native exit `2`, preserves unresolved start custody and
performs no retry; no job marker or publication plan appears. This is a
consent-disabled control, not a route-removed build or the full negative matrix.
The workflow driver's NDJSON calls now use the existing request/drain owner:
interruption lets Node drain its detached child, and array/null observations
refuse. Fourteen actual-process owner cases and 53 module/controller cases
complete separately at the same client source; the owner workers are synthetic
cooperative executables, not native-forge evidence.

This is a single selected lane with fixed secret-free trusted-host scripts.
Native multi-lane contention, artifacts, hostile isolation, required-check
authority, current-source native qualification, D10 and the full operator/release
matrix remain separate. Original `x2mv.4.59` acceptance remains open.
