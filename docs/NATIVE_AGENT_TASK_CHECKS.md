# Check a retained native task candidate

The native task CLI can run an explicitly approved workflow against a recovered
patch candidate before the candidate is published:

- `fg agent task native check-patch` verifies the original task, candidate
  effect and retained bundle, then invokes the existing native candidate
  workflow runner.
- `fg agent task native recover-check` verifies a retained check receipt against
  its original native execution custody. It never starts a process.

This is the Linux trusted-local execution profile. The operator must review the
**candidate's** workflow and every script it invokes; those scripts run with the
host user's privileges. Read prefixes select materialized repository inputs.
They are not a host filesystem or network sandbox.

## Separate execution approval

Candidate preparation consumes the original task run's admitted budget. Check
execution is a separate, explicitly approved local workflow operation. It does
not resume the original issuing broker, extend its lease, replenish its budget,
or infer execution permission from the task's descriptive check text.

The check continuation binds the original request and run commitments, candidate
input and exact effect journal position, retained bundle identity, pinned check
specification, and a separate operator approval root. Changing any of those
coordinates selects different work and requires deliberate approval.

The original task and candidate journals remain read-only during checking.
Task descriptions cannot supply commands, widen the input selection, replace a
check specification or approve their own execution. The selected YAML and source
files come from the native candidate tree after full bundle and source
validation.

## Prepare a private check specification

Use an operator-controlled regular file with private permissions. The schema is
closed and has exactly these fields:

| Field | Required value or bound |
| --- | --- |
| `schema` | `native-task-check-v1` |
| `workflow_path` | Exact repository workflow path as UTF-8 text |
| `read_prefixes` | Explicit top-level repository input names covering the workflow |
| `expires_at_unix_nanos` | Independent absolute approval expiry as an unsigned nanosecond timestamp |
| `run_timeout_secs` | 1 through 3600 |
| `step_timeout_secs` | 1 through the run timeout |
| `stream_bytes` | 1 through 2097152 retained bytes per stream |
| `total_output_bytes` | At least `max(2, stream_bytes)`, at most 16777216 retained bytes |

The limits bound time and retained output. They do not establish an OS CPU,
memory, filesystem or network quota. Workflow compilation and host preflight use
the same supported grammar and `fgit-trusted-local` runner label as ordinary
[trusted candidate execution](TRUSTED_CANDIDATE_WORKFLOW_CLI.md).

For example, this creates a specification for a reviewed candidate containing
`ci/local.yml` and its `src` inputs. Adjust the selected paths and limits to the
actual reviewed workflow before approving the resulting file:

~~~sh
python3 - "$CHECK_SPEC" <<'PY'
import json
import os
import sys
import time

spec = {
    "schema": "native-task-check-v1",
    "workflow_path": "ci/local.yml",
    "read_prefixes": ["ci", "src"],
    "expires_at_unix_nanos": time.time_ns() + 600_000_000_000,
    "run_timeout_secs": 300,
    "step_timeout_secs": 60,
    "stream_bytes": 262144,
    "total_output_bytes": 1048576,
}
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as stream:
    json.dump(spec, stream, separators=(",", ":"))
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
PY
~~~

Independently retain the SHA-256 of those **exact file bytes** as
`CHECK_SPEC_SHA256`, and the separate approval evidence root as
`CHECK_APPROVAL_ROOT`. JSON whitespace changes the pinned file hash. The approval
root records a local operator assertion; it is not a remotely authenticated
signature or an independent verifier attestation.

## Execute the exact retained candidate

Use the original pins from
[native task candidate preparation](NATIVE_AGENT_TASK_PATCHES.md):

~~~sh
frankengit --timeout-secs 300 agent task native check-patch \
  "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" \
  --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --request-file "$TASK_REQUEST_FILE" \
  --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN_COMMITMENT" \
  --expected-input "$CANDIDATE_INPUT" \
  --expected-effect-entries "$EFFECT_ENTRIES" \
  --expected-effect-bytes "$EFFECT_BYTES" \
  --expected-effect-digest "$EFFECT_DIGEST" \
  --check-spec "$CHECK_SPEC" --expected-check-spec "$CHECK_SPEC_SHA256" \
  --check-approval-root "$CHECK_APPROVAL_ROOT"
~~~

The command requires an acknowledged retained candidate outcome and verifies its
bundle and receipt against the original effect. A failed or unresolved candidate
attempt cannot become an executable input. Native source validation still checks
the selected branch and original base before running the candidate workflow.

The check's own expiry, workflow limits and global command deadline all apply.
Preparation consumes the same execution lifetime; starting the workflow does not
renew it. After execution returns, settling its native evidence has a separate
30-second drain allowance that cannot authorize more workflow execution. The
global timeout caps execution at one hour. Other native task commands retain
their existing 30-second ceiling.

One deterministic continuation owns one create-only attempt directory in the
original node-owned patch custody. An occupied attempt is never silently
replayed, including after command-output failure or restart. Preserve the
reported continuation and receipt pins independently.

The candidate workflow reads current source, so `check-patch` brings the
reopened node into `VerifiedReadOnly` before it can create that attempt, as
candidate preparation does. If the node cannot authenticate its authority head,
the command refuses with `native source read activation refused` and creates no
attempt. `recover-check` stays passive and never activates reads or receive
intake.

## Recover without rerunning

Repeat the exact original and check selectors using `recover-check`, and add:

~~~text
--expected-check-receipt "$CHECK_RECEIPT_SHA256"
~~~

`CHECK_RECEIPT_SHA256` is the independently retained `check_receipt_sha256` from
execution. Recovery verifies that receipt against the actual native execution
owner's completed record and retained check journal; receipt JSON alone is not
execution evidence. A changed receipt, changed execution custody or inconsistent
journal refuses. A missing or partial receipt remains unresolved and does not
permit automatic retry.

Recovery does not issue a new candidate effect or workflow execution. Expiry of
the new approval prevents new execution; it does not erase retained evidence.
The original task may have been released, and source may have advanced, without
authorizing another execution or rewriting the historical result.

## Meaning of the result

The result distinguishes actual workflow execution, its outcome and cleanup,
original candidate provenance, and the independent continuation approval.
A failed check is retained as a failed check, not converted into success by
recovery.

| Status | Exit | Meaning |
| --- | --- | --- |
| `check_completed` / `check_recovered` | 0 | Verified completed workflow with successful checks and cleanup |
| `check_failed` / `failed_check_recovered` | 1 | Verified completed workflow with a non-green result |
| Refusal | 2 | Input or approval refused before a new attempt, an attempt already exists, or command cleanup failed |
| `check_needs_reconciliation` | 4 | Retained execution or receipt custody is unresolved; do not replay |

`check_observation_complete` distinguishes an observed terminal execution from
an unresolved attempt. `check_succeeded` describes its check result, while
`process_execution_started` describes this invocation and remains false during
recovery. `observed_process_execution_started` is true when the verified historical
execution proves a process ran, false for wholly skipped work, and null when the
observations cannot establish whether a process started. Silent timeouts and
cancellations can therefore remain null even with a terminal check observation.
An unresolved invocation may also report unknown process state; it must not
imply that no command ran. `execution_retried` remains false. The original agent run's execution and publication authority are
not widened by these fields.

This command does not publish repository refs or canonical workflow checks,
create an Evidence-Carrying Change certificate, declare every descriptive task
requirement satisfied, or close the task. Separately authorized publication still
uses ordinary native admission and its current policy and expected-old guards.

## Validation

The focused option, specification and process-observation tests accompany a real
binary campaign for SHA-1 and SHA-256 repositories. The campaign changes both
candidate workflow and source, observes actual process side effects, retains
non-green results, checks no-replay behavior across copied task custody, and
refuses altered receipt or native journal evidence.

~~~sh
cargo test --locked -p fgit-cli --test native_task_check_smoke -- --nocapture
python3 scripts/e2e/native_task_check_smoke.py --fg /absolute/path/to/fg
~~~

This feature's native tests have been authored and independently source-reviewed
but **have not executed in this session**. The offline build with the pinned
compiler was terminated with SIGKILL while compiling the libc dependency, before
project type checking; the execution environment subsequently became unavailable.
Source review does not qualify a successful native build or execution.

## Publish a successfully checked candidate

Use [native task publication](NATIVE_AGENT_TASK_PUBLICATION.md) for an explicitly
approved source update of the exact checked candidate. `publish-patch` uses
ordinary native admission; `recover-publication` resolves the original decision
without rerunning checks or requiring the old execution artifacts. This separate
operator approval does not resume the original run or close the task.
