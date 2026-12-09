# Native workflow conditions

Trusted native workflows can select jobs and steps from settled job results,
earlier step outcomes, captured output values and the current job’s matrix values. The compiler accepts a small,
typed comparison language. The native workflow executor and trusted coordinator
use the same evaluator, and the complete condition is bound into workflow
identity before execution.

```yaml
name: select package work
on: workflow_dispatch
jobs:
  package:
    runs-on: fgit-trusted-local
    outputs:
      channel: ${{ steps.manifest.outputs.channel }}
    steps:
      - id: manifest
        run: printf 'channel=preview\n' > "$FGIT_OUTPUT"
      - if: steps.manifest.outputs.channel == 'preview'
        run: printf 'validate preview package\n'
  preview:
    runs-on: fgit-trusted-local
    needs: package
    if: needs.package.outputs.channel == 'preview'
    steps:
      - run: printf 'publish preview package\n'
  diagnose:
    runs-on: fgit-trusted-local
    needs: package
    if: failure() && needs.package.result == 'failure'
    steps:
      - run: printf 'report package failure\n'
```

The scripts above print the selected action; they do not publish an artifact.
Use this source with the existing trusted-local `fg workflow run`, workflow
dispatch, or native workflow service. Condition support requires no new runner
endpoint or permission. [Workflow output values](NATIVE_WORKFLOW_OUTPUT_VALUES.md)
describes the capture and export contract used in the example.

## Accepted syntax

A condition is a status gate (`success()`, `failure()`, or `always()`) or a
sequence of comparisons using `==` or `!=` against single-quoted strings. A
leading status gate may be joined to the comparisons by `&&`.

```yaml
if: needs.build.result == 'success'
if: success() && needs.build.outputs.channel != 'stable'
if: failure() && steps.compile.outcome == 'failure'
if: always() && needs.optional.result == 'skipped'
if: ${{ steps.manifest.outputs.channel == 'preview' }}
```

These are alternative field values, not multiple `if` keys in one mapping.
The optional `${{ ... }}` wrapper must enclose the entire expression. An omitted
gate means `success()`. Equivalent whitespace, wrapping, and an explicit default
gate produce the same semantic graph. Exact source bytes remain separately
bound into the workflow run.

Comparisons use **exact, case-sensitive UTF-8 values**. `preview` differs from
`Preview`; `01` differs from `1`. The parser does not perform numeric conversion,
truthiness, expression interpolation, or shell evaluation. Write a literal
single quote by doubling it, as in `steps.emit.outputs.name == 'it''s ready'`.
Backslashes and shell-looking text remain data. An empty literal is `''`.

| Reference | Where it is allowed | Required producer |
| --- | --- | --- |
| `matrix.NAME` | Step condition in a matrix job | The named value in every selected row |
| `needs.JOB.result` | Job or step condition | Declared direct dependency, including its complete matrix group |
| `needs.JOB.outputs.NAME` | Job or step condition | Declared output of that direct, nonmatrix dependency |
| `steps.ID.outcome` | Step condition | Earlier explicitly named step in the same job |
| `steps.ID.conclusion` | Step condition | Earlier explicitly named step in the same job |
| `steps.ID.outputs.NAME` | Step condition | Earlier explicitly named step in the same job |

Job conditions cannot refer to their own steps. A display `name` does not create
a step ID. Self references, forward references, unrelated jobs, undeclared
dependency exports, and ambiguous matrix output selection refuse during compilation.
Validation occurs both before and after matrix expansion. A generated matrix
job name cannot bypass the original source's dependency rules. Local step
references work independently within each expanded matrix instance.

The condition parser caps an expression at 16 KiB and a decoded literal at
8,192 bytes. The YAML parser's configured scalar bound also applies; its default
8 KiB scalar cap can be the tighter expression limit. These are byte bounds,
including UTF-8 multibyte characters. NUL in a literal refuses.

### Selecting steps within a matrix

Each selected job variant can run its own build or test steps. Compare the
variant’s bound matrix values to literals, including values added by
`strategy.matrix.include`. For example, this workflow runs the desktop and
service checks in their respective variants.

```yaml
name: test each target
on: workflow_dispatch
jobs:
  test:
    runs-on: fgit-trusted-local
    strategy:
      matrix:
        target: [desktop, service]
    steps:
      - if: matrix.target == 'desktop'
        run: ./test-desktop.sh
      - if: matrix.target == 'service'
        run: ./test-service.sh
```

The compiler checks every referenced matrix name in every selected row, even
inside an alternative that could short-circuit. The runner reads the value
from the compiled variant. The ordinary status gate still applies, and matrix
comparisons can be combined with earlier step outcomes or direct dependency
outputs. For example, `failure() && matrix.target == 'service'` selects the
service variant’s diagnostics after a failed command.

### Selecting work after an entire matrix

Use the original matrix job name to inspect the result of all its selected
variants. Every member must settle before the result is available. The same
reference works in a downstream job condition or a step condition, including
when that downstream job is itself a matrix.

```yaml
name: build and diagnose targets
on: workflow_dispatch
jobs:
  build:
    runs-on: fgit-trusted-local
    strategy:
      fail-fast: false
      matrix:
        target: [desktop, service]
    env:
      TARGET: ${{ matrix.target }}
    steps:
      - run: ./build-target.sh "$TARGET"
  package:
    runs-on: fgit-trusted-local
    needs: build
    if: needs.build.result == 'success'
    steps:
      - run: ./package-targets.sh
  diagnose:
    runs-on: fgit-trusted-local
    needs: build
    if: failure() && needs.build.result == 'failure'
    steps:
      - run: ./report-build-failure.sh
```

The commands above are repository-owned scripts supplied by the workflow
author. Matrix inputs enter their literal environment; the runner does not
interpolate them into shell source.

The native group reduction is explicit and independent of completion order:

| Settled members, considered in this order | Group result |
| --- | --- |
| Any member is missing or refused | Unavailable |
| Any member failed, timed out, or exhausted output limits | `failure` |
| Otherwise, any member was cancelled | `cancelled` |
| Otherwise, any member was skipped | `skipped` |
| Every member succeeded | `success` |

A fail-fast failure followed by skipped siblings therefore remains `failure`.
A successful member beside a skipped member does not establish complete
success. A skipped **step** does not by itself make its enclosing job skipped;
the group's input is each job's final outcome after its workspace closes.
Tolerated ordinary command failures retain their raw evidence and contribute
the final job outcome under the existing `continue-on-error` rules.

The ordinary gates still apply. In particular, a cancelled or refused direct
member prevents downstream execution even if another member makes the reduced
value `failure`; `always()` cannot override cancellation or lost containment.
Use an explicit failure or always gate to select work after ordinary failure
or skips. A bare result comparison retains the default success gate.

The compiler binds membership through each variant's original source job and
requires every member in the consumer's direct dependencies. A generated row
name cannot select only one variant or impersonate a group. Single-row and
include-selected matrices follow the same rules and existing expansion limits.
`needs.JOB.outputs.NAME` still requires a nonmatrix producer: this feature does
not choose one variant's output or merge ambiguous exports. Group values exist
only in the private predicate context; no extra job, execution, receipt or
canonical check is manufactured for the original matrix name.

### Combining results and outputs

Use up to sixteen comparisons to select a job or step. For example, a diagnostic
job that declares direct dependencies on both `build` and `test` can run after
either fails.

```yaml
needs: [build, test]
if: failure() && (needs.build.result == 'failure' || needs.test.result == 'failure')
```

Comparisons joined by `&&` form a group. Groups joined by `||` are
alternatives. The runner evaluates from left to right, skips the rest of a
false group, and stops after the first true group. A result guard can therefore
protect an unavailable output, as in
`always() && (needs.build.result == 'success' && needs.build.outputs.channel == 'release')`.
An unavailable output in an evaluated comparison still refuses the consumer.
Source binding checks validate every reference, including short-circuited ones.

The status gate applies to the entire expression. With an explicit gate, put
the alternatives inside a single outer pair of parentheses. A bare expression
has the ordinary success gate. Parentheses around individual groups, nested
expressions, arbitrary functions and interpolation remain unsupported. Quoted
literal contents may contain operators, parentheses or doubled single quotes.

## Status gates and results

For a job, `success()` requires all direct dependencies to have succeeded;
`failure()` requires an ordinary failed, timed-out, or output-limited dependency;
`always()` permits settled dependencies including condition-skipped jobs. For a
step, these gates inspect whether an earlier command in that job has an
untolerated ordinary failure. They do not rewrite the job's earlier outcome.
An absent dependency observation cannot make a job eligible.

Result comparisons accept only `success`, `failure`, `skipped`, or `cancelled`.
Native timed-out and output-limited observations map to `failure` for a result
comparison. Their original typed observations remain unchanged in evidence.

An ordinary failed command still fails its job after a successful diagnostic
step. To run diagnostics after such a failure, include the explicit failure or
always gate:

```yaml
steps:
  - id: compile
    run: exit 7
  - if: failure() && steps.compile.outcome == 'failure'
    run: printf 'compile failed\n'
```

The bare comparison `steps.compile.outcome == 'failure'` retains the implicit
success gate and therefore skips after that untolerated failure. Likewise,
`needs.build.result == 'failure'` alone does not enable a downstream job after
the build fails. The leading gate is evaluated before any referenced value is
looked up; a false gate skips without trying to resolve an unavailable output.

### Raw outcomes, conclusions, and skipped steps

With [step `continue-on-error`](NATIVE_WORKFLOW_CONTINUE_ON_ERROR.md), an ordinary
failed command can have `outcome == 'failure'` and `conclusion == 'success'`:

```yaml
steps:
  - id: probe
    continue-on-error: true
    run: exit 7
  - if: steps.probe.outcome == 'failure'
    run: printf 'the optional command failed\n'
  - if: steps.probe.conclusion == 'success'
    run: printf 'the workflow may continue\n'
```

The saved step observation retains the nonzero exit and explicit tolerance
decision. Only the conclusion incorporates that tolerance. A condition-skipped
named step has both status values `skipped`. The scheduler records that private
selection state without fabricating a process execution or a `StepReport`.

Status gates never override request cancellation, a run or job deadline, output
budgets, matrix fail-fast, or unsettled process custody. A cancelled or refused
dependency remains ineligible even under `always()`. A predicate cannot resume
later work after containment is lost.

## Missing values are different from empty values

The producer and output availability rules match environment bindings. A step
output is available only after a successful raw command with complete capture
and settled process custody. A tolerated failure does not make its captured
values usable. A dependency export is available only after the entire producer
job succeeds and its cleanup completes.

`empty=` in `FGIT_OUTPUT` supplies a present empty string and can satisfy
`steps.emit.outputs.empty == ''`. An unwritten output is unavailable. When the
status gate permits evaluation, an unavailable value refuses the consumer; it
does not become an empty string, a false equality, or a successful inequality.

For example, `always() && needs.build.outputs.channel != ''` refuses when
`build` skipped and exported no value. It cannot select work accidentally. A
missing job-condition value refuses before a consumer workspace opens. A
missing step-condition value refuses before that conditional command starts;
normal workspace cleanup still runs. `continue-on-error` cannot tolerate an
input-resolution refusal. Independent jobs retain their normal scheduling
behavior.

Unknown bindings are compile-time errors. A declared, valid binding whose
producer supplies no usable value is an execution-time refusal. Both differ
from a well-defined comparison whose result is false, which simply skips work.

## Identity, recovery, and execution profiles

A result reference to a matrix source group selects `fgit-workflow/v16`. The
graph commits the original group bindings, every selected variant, complete
dependency edges and the predicates. Graphs without this new reference retain
their previous version and bytes.

A step condition that reads a matrix value selects `fgit-workflow/v15`, binding
the predicate and each variant’s matrix inputs. For comparisons using only
needs or step observations, a single term selects `fgit-workflow/v13`. Multiple
terms select `fgit-workflow/v14` and commit their order, grouping and operators. Its canonical graph
includes the gate, reference, comparison operator, and exact literal, with
record delimiters escaped. Changing a selected output, result, literal, or
operator changes the graph commitment. Status-only conditions and workflows
without the new predicates keep their existing canonical bytes.

The existing execution-report encodings remain unchanged. Reports retain raw
step outcomes, tolerance decisions, exact output observations, selected step
indices, job outcomes, and the graph commitment. The trusted execution journal
binds these observations to the admitted source and graph. Reopening completed
evidence does not reevaluate the workflow, reread output files, or execute a
previously skipped command. Existing exact-attempt refusal and idempotent check
publication still apply.

The trusted coordinator retains successful settled job exports and evaluates
job eligibility with the same function used by the workflow executor. Its
older command-only execution profile rejects comparisons anywhere in the
graph before queue admission, runner reservation, or check-fact creation;
it cannot silently discard a condition it cannot execute.

Conditions select trusted work. They do not independently grant check success,
repository write authority, secret access, or a stronger process-isolation
profile. Canonical publication still uses the existing exact-source check
admission path.

## Compatibility boundary

The `needs`, `steps`, outcome/conclusion names, and default status gate follow
the familiar shape documented in the GitHub
[contexts reference](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts)
and [expressions reference](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions).
This is a bounded native profile. In particular, exact case-sensitive comparison,
missing-output refusal, bounded comparison lists, complete direct matrix result
selection, nonmatrix output selection, and the existing containment gates are explicit native rules. This
implementation does not claim general GitHub expression compatibility.
