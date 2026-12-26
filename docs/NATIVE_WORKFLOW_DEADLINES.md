# Native workflow time and output budgets

Trusted workflows accept `timeout-minutes` on a job or a `run` step. Each value
is a literal decimal integer from **1 through 60**. It is an additional ceiling
on time already granted by the operator; it cannot grant more execution time.

```yaml
name: bounded build and test
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    timeout-minutes: 8
    steps:
      - run: cargo build --locked
        timeout-minutes: 6
      - run: cargo test --locked
        timeout-minutes: 2
  package:
    runs-on: fgit-trusted-local
    needs: build
    timeout-minutes: 2
    steps:
      - run: ./scripts/package.sh
        timeout-minutes: 1
```

The existing default operator profile allows **60 seconds per step** and
**600 seconds per workflow**. Under those defaults, the six-minute build step
above still gets at most 60 seconds. An operator-selected profile must already
permit longer execution for a larger YAML cap to have any effect. The trusted
coordinator also intersects its configured time and runner-resource ceilings
before calling the workflow interpreter.

## Selecting operator limits

The native execution commands accept the same four options:

| Option | Default | Accepted range |
| --- | --- | --- |
| `--workflow-step-timeout-secs` | `60` | `1`–`3600`, no greater than the selected run limit |
| `--workflow-run-timeout-secs` | `600` | `1`–`3600` |
| `--workflow-stream-bytes` | `262144` (256 KiB) | `1`–`2097152` (2 MiB) |
| `--workflow-total-output-bytes` | `16777216` (16 MiB) | `2`–`16777216` (16 MiB) |

These options work with `fg workflow run`, `run-candidate`,
`run-merge-candidate`, `run-rebase-candidate`, `dispatch`,
`dispatch-merge-candidate`, and both finite and continuous `watch`. The
HTTP-owned workflow service accepts the same names with its existing explicit
service configuration. Direct execution, candidate execution, dispatch,
artifact-enabled execution, and every watched source receive the selected
native profile.

For example, allow a five-minute command within a fifteen-minute workflow:

```sh
frankengit workflow run NODE TENANT REPOSITORY refs/heads/main \
  --trusted-local --workflow ci/build.yml --input ci --input src \
  --run-parent /private/workflow-runs \
  --run-id 00112233445566778899aabbccddeeff00 \
  --workflow-step-timeout-secs 300 --workflow-run-timeout-secs 900 \
  --workflow-stream-bytes 1048576 --workflow-total-output-bytes 8388608
```

The run parent must satisfy the existing private-directory requirements, and
the example run ID must be replaced with an unused ID for a new execution.
The selected workflow profile allows five minutes per step, fifteen minutes for
the workflow, 1 MiB per captured stream, and 8 MiB of cumulative retained output.
The whole command may then take twenty minutes: the fifteen of the workflow, and
five for opening the repository, saving the result and closing.

Values are canonical positive decimal integers: leading zeros, signs,
whitespace, fractions, unit suffixes, overflow, duplicates, and missing values
refuse during argument parsing. Omitted options keep their native defaults.
The complete resulting profile is validated before repository access. For
example, a step cap of `900` also requires a run cap of at least `900`; leaving
the default run cap of `600` refuses instead of silently changing either value.

### Workflow limits and outer request limits

An execution limit and an outer request deadline are separate ceilings. Raising
a workflow cap cannot extend an already shorter command request, caller
cancellation, or a watch/service attempt:

- A foreground command (`workflow run`, `run-candidate`, `run-merge-candidate`,
  `run-rebase-candidate`, `dispatch`, `dispatch-merge-candidate`) may take its
  selected run limit plus 300 seconds. A leading `fg --timeout-secs N` replaces
  that sum. It always wins, also when it is shorter than the run limit.
- A leading `fg --timeout-secs N` also governs an explicitly bounded service
  lifetime.
- Continuous `workflow watch` uses `--attempt-timeout-secs N` for each owned
  poll, execution, and publication attempt; its default is 300 seconds.
- `serve-http` uses `--workflow-attempt-timeout-secs N` for the corresponding
  controller attempt; its default is also 300 seconds.
- YAML job and step `timeout-minutes` values can further shorten execution.

For a continuous watcher to use a nine-hundred-second workflow profile, select
an attempt timeout large enough for that execution and its other owned work.
When an outer request has less time remaining, its deadline still wins. A
running attempt never receives a renewed budget between stages.

### Which limit ended a workflow

When a time limit ends a foreground workflow, the command prints one JSON line
on stderr. The result on stdout and exit code `1` stay as they are:

```json
{"type":"workflow_time_limit","schema_version":1,"limit":"run","limit_seconds":"900","message":"the workflow run reached its time limit of 900 s: choose a longer one with --workflow-run-timeout-secs (at most 3600)"}
```

`limit` is `step`, `run` or `command`. For `step`, `limit_seconds` is the
operator's limit of a step; a smaller `timeout-minutes` in the workflow file may
have ended it earlier. An ordinary failure and a stop by a signal print no such
line. When the command ends without a result, its error text names the limit.

`fg workspace run`, `run-batch` and `bench-shared` follow the same rule with
the `--timeout-secs` after their name: the whole command may take that limit plus
300 seconds, a leading `fg --timeout-secs N` replaces the sum, and the error text
names the limit that ended the tool.

### Output accounting and saved profiles

`--workflow-stream-bytes` bounds one captured stdout or stderr stream.
`--workflow-total-output-bytes` bounds cumulative retained output across jobs
and steps, including native output-value capture and exports under their
existing accounting rules. Matrix variants share that allowance. A directory
dispatch shares one run deadline and one total-output allowance across all
selected child workflows; starting another child does not reset either budget.
The outer dispatch request and cumulative artifact delivery/capture budgets
remain independent. These options do not create OS disk quotas or change
artifact storage limits.

The selected execution profile is retained in reports and trusted check
evidence. It also participates in existing watch prestart and collection
configuration identities. Recovery continues from the exact saved observation;
changing command options does not revise that evidence or permit rerunning an
occupied attempt. A retained execution binding may refuse a restart with a
different profile. Reconcile pending custody using the original configuration.

## Budget meaning

A job's clock starts immediately before workspace startup. Startup, execution
of all its steps, and artifact capture consume one absolute job duration; the
clock is never reset between steps. A step receives the minimum of:

- the operator's per-step limit;
- its own optional `timeout-minutes` cap;
- the remaining job duration, if a job cap exists;
- the remaining whole-workflow duration.

A step's duration starts before its execution adapter performs process-context
and capture setup. Each step gets its own step cap, within the remaining job
and workflow time. Each expanded static-matrix job gets an independent job
clock, while all variants continue to share the original workflow ceiling.

Workspace cleanup always runs for a successfully started job, including when
its time has expired. Cleanup receives no cancellable predicate. A normal
startup refusal owns its own cleanup and is not closed a second time. The
interpreter checks the deadline again after cleanup before reporting success.
Durable terminal observation then follows the existing custody/drain protocol;
the job deadline does not cancel that protocol or erase a terminal record.

These are cooperative deadlines. A synchronous adapter must bound its own
operations and honor the supplied liveness predicate and step limit; the
interpreter cannot preempt an arbitrary blocked filesystem call. The trusted
process adapter applies the limit through its existing process-group cleanup.

## Outcomes and replay

Cap exhaustion reports `TimedOut`, and so does a job that was running when the
whole run had used up its limit. Time spent on reading the source counts towards
that limit. A worker that observes a deadline through
its supplied liveness predicate may report cancellation internally; the
interpreter distinguishes that deadline from actual caller cancellation.
Observed caller cancellation stays latched even if a caller callback later
returns true again. An independent worker cancellation, corrupt success
observation, or containment failure is never reclassified as an ordinary
timeout.

A timed-out job does not make ordinary dependent jobs eligible. Independent
jobs may continue when the executor reports clean containment and the overall
request remains live. Existing containment rules still apply: the trusted host
process adapter retains a workspace after forced termination because it cannot
prove that an escaped descendant released access. Such a retained scope stops
later jobs of that dispatch. If every process of the step's group was seen to
end, a workflow watch still settles the event with its non-green results and goes
on with later events. That is safe without proof about an escaped descendant,
because the retained folder is never used again and every later job starts in a
new one. A script that daemonizes leaves such a process behind after a successful
job too; nothing here detects or stops it. Only an execution whose end was not
seen requires reconciliation.

The limit of a whole watch attempt (`--attempt-timeout-secs`) is a deadline of the
request, not of the job. A job that it cuts off is therefore recorded as
cancelled, not as timed out.

Graph version `fgit-workflow/v4` commits every explicitly declared job and step
cap, together with existing context and matrix bindings. Graphs without either
field retain their exact v1, v2, or v3 canonical bytes. An explicit cap remains
part of the identity even when a tighter operator limit makes it redundant.
Retries use the original graph and observation; they do not acquire a new job
deadline by silently rerunning completed work.

All fields in all jobs are validated before execution. Zero, negative,
fractional, padded, exponent, expression, duplicate, and over-60 values refuse
with a source span. Plain and quoted decimal values have the same meaning.
The command-only coordinator profile refuses capped graphs before allocating
a run, idempotency entry, slot, or check proposal. Native foreground, trusted
coordinator, and durable trusted-workflow paths share the enforcing interpreter.

## Coverage

`fgit-schema/tests/workflow_deadlines.rs` covers canonical identity, exact
legacy bytes, value and shape refusals, context composition, and matrix caps.
`fgit-runner/src/workflow/deadline_tests.rs` advances a private test clock through
the real interpreter to cover exact deadline boundaries, cumulative startup and
step time, capture and cleanup, independent continuation, and cancellation and
containment precedence. Coordinator tests cover whole-graph command-profile
refusal and unchanged observation on retry. The Linux
`fgit-runner/tests/workflow_deadlines.rs` test runs real trusted shells with a
shorter operator deadline and confirms that YAML cannot extend it.

This extends the trusted workflow execution slice in
`frankengit-root-doctrine-x2mv.4.12`. It does not add hostile-code isolation,
canonical event scheduling, or a new authorization or resource-grant mechanism.
