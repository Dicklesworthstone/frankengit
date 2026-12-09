# Native workflow output values

Trusted native workflows can pass bounded literal values between steps and
jobs. A named step writes records to its fresh `FGIT_OUTPUT` file. Later steps
in that job can bind the captured values into their environments. A job can also
explicitly export selected values for a direct dependent job. The native
workflow compiler, executor, retained reports and check recovery share this
contract.

[Native conditions](NATIVE_WORKFLOW_CONDITIONS.md) can also select a job or step
by comparing one of these captured values with an exact string. Comparisons use
the same successful-producer rules and distinguish an absent value from a
present empty value.

```yaml
name: package and consume
on: workflow_dispatch
jobs:
  package:
    runs-on: fgit-trusted-local
    outputs:
      version: ${{ steps.manifest.outputs.version }}
      channel: ${{ steps.manifest.outputs.channel }}
    steps:
      - id: manifest
        run: |
          printf 'version=1.2.3\n' >> "$FGIT_OUTPUT"
          printf 'channel=preview\n' >> "$FGIT_OUTPUT"
      - env:
          PACKAGE_VERSION: ${{ steps.manifest.outputs.version }}
        run: printf 'built %s\n' "$PACKAGE_VERSION"
  consume:
    runs-on: fgit-trusted-local
    needs: package
    env:
      PACKAGE_VERSION: ${{ needs.package.outputs.version }}
      PACKAGE_CHANNEL: ${{ needs.package.outputs.channel }}
    steps:
      - run: printf '%s %s\n' "$PACKAGE_VERSION" "$PACKAGE_CHANNEL"
```

Run this source through the existing `fg workflow run` or
`fg workflow dispatch --event workflow_dispatch` commands with their existing
trusted-local selection, source inputs and private run parent. Event-triggered
workflow service jobs use the same native executor. No new execution endpoint,
credential or permission is required.

## Declarations and dependency selection

A step's `id` is distinct from its display `name`. IDs are unique within a job.
An output name or step ID has at most 64 ASCII bytes, starts with a letter or
underscore, and continues with letters, digits, underscores or hyphens.

A step can use a whole-value `${{ steps.ID.outputs.NAME }}` reference in
its `env` mapping. The named producer must precede that consumer in the same
job. Self references, forward references and names from another job refuse
during compilation, before any script starts. This binding is allowed only in
step `env`; workflow and job environment declarations cannot refer to steps,
even if a later declaration would override them. A local consumer does not need
a job `outputs` declaration.

Job `outputs` maps explicit export names to whole-value
`${{ steps.ID.outputs.NAME }}` references. The named step must belong to that
job. A consumer in another job uses whole-value
`${{ needs.JOB.outputs.NAME }}` references in job or step `env` values.
The producer must be an explicitly named direct dependency, and the referenced
output must be declared by that producer. Unknown steps, unknown exports,
unrelated jobs and dependency cycles refuse during compilation.

Environment precedence remains step, then job, then workflow defaults. Dynamic
values are selected by the scheduler immediately before the consuming step,
only after the relevant producer has completed and settled. Literal values,
dependency outputs and local step outputs share the effective environment's
limits of 64 names, 8,192 bytes per value and 64 KiB of name/value bytes. A
missing value or an exceeded limit refuses before the consumer command starts.

The process adapter refuses any unresolved output binding. Resolved values
enter the process environment API; they are never substituted into a script or
evaluated as another expression. For example, a value containing
`$(touch file)` stays those literal characters when passed as `"$VALUE"`.
A captured empty string remains a present environment value.

The closed subset supports earlier-step environment bindings, job exports,
direct-dependency environment bindings, and bounded condition comparisons.
General expressions, partial
interpolation, script interpolation and multiline output-file commands remain
unsupported. Earlier-step references work within each expanded matrix job:
each instance reads only its own prior observations. A `needs` output producer
must be a nonmatrix job; an output name never chooses an arbitrary matrix
instance.

## Writing a named step's output file

Only a step with an `id` receives `FGIT_OUTPUT`. It names a newly created private
file owned by that attempt. Subsequent steps receive their own capture if named;
an unnamed step has no output-channel environment variable. Each job continues
to have its own private workspace.

Write UTF-8 `NAME=VALUE` records separated by LF or CRLF. The final line may omit
its newline. The first `=` separates the name from its value, so later equals
signs are literal. `empty=` exports a present empty string. An empty file is
valid; it exports no values.

The file admits at most 64 distinct names, at most 8,192 bytes in one value,
and at most 64 KiB of raw file bytes. Decoded name/value bytes also share a
64 KiB map limit. Duplicate names refuse even when their values agree. Invalid
identifiers, malformed UTF-8, NUL, blank lines, comment lines and heredoc-style
records refuse. The runtime does not guess a missing value or truncate it into
a usable output.

Raw capture bytes, stdout, stderr and exported job values consume the workflow's
existing cumulative output allowance. A step may receive less than the maximum
file allowance when that shared budget is nearly exhausted. A zero allowance
permits an empty file; any write exceeds it. Exceeding a bound produces an
output-limit observation and supplies no values to dependent work.

Values are ordinary workflow data retained in reports and check evidence. The
output channel supplies no secret lookup or redaction service. Existing
reserved environment names, including `FGIT_`, cannot be overridden by workflow
configuration.

## Successful producers and failed consumers

A local binding or exported value must come from a successfully observed named
step with exit code zero, complete output and settled process custody. A
missing local value refuses before the consuming command starts; a missing
export fails the exporting job. Skipped, failed, cancelled, timed-out,
output-limited or containment-failed steps supply no values. An ordinary
nonzero exit tolerated by `continue-on-error` still cannot supply that failed
step's data. A consumer's `if: always()` does not bypass these requirements.
Raw capture bytes remain charged even when the step fails.

A job's exports become available only when the whole job succeeds and its
cleanup completes. A consumer with an unavailable dependency value refuses
before its command runs, including when `if: always()` makes the job otherwise
eligible. Other independent jobs retain their ordinary scheduling behavior.

Output files are read only after process-group completion. Captured values are
immutable observations: changing an earlier step's file later cannot replace
its already observed value. The native adapter checks that the capture remains
a private regular file bound to its original descriptor; symlink substitution,
path replacement and extra hardlinks refuse. Unproved cleanup retains custody;
cancellation or containment loss never turns unsettled value bytes into outputs.
This remains the existing explicitly trusted host-user execution profile.

## Reports, restart and publication

Workflows using earlier-step environment bindings select
`fgit-workflow/v12`, with graph-bound `step-env-step-output` records.
Workflows using only the earlier named-capture, job-export and dependency-output
features retain their version 11 canonical bytes. Other existing graph versions
retain their bytes as well.

Adding a result/output comparison selects version 13 as described in the
[condition identity contract](NATIVE_WORKFLOW_CONDITIONS.md#identity-recovery-and-execution-profiles).

Execution report schema 4 remains unchanged: it includes each step ID, raw
captured byte count, exact output values and the job's exported map. Values use
UTF-8 bytes encoded as hex in reports. Workflows without output declarations
retain their previous report bytes.

Completed output observations survive the existing private execution journal and
fresh-process recovery. Recovery verifies the saved report and evidence; it
does not reopen old output files or rerun a producer. Successful cleanup removes
the capture files with the other job captures. An occupied attempt ID still
refuses a new execution.

The PR check-evidence browser accepts schema 4 observations through its existing
artifact-read grant. It verifies the evidence digest and byte span, checks output
maps and cumulative bounds, and displays output values as literal text. Previews
share a 64 KiB display allowance; exact recorded value bytes remain downloadable.

Canonical check publication continues through the existing exact-source
workflow observation and ordinary repository admission. Output values do not
grant a passing check, an approval or a source write. This feature passes data
within a workflow execution; durable cross-run build-output reuse has its
separate capsule and policy contract.
