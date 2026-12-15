# Typed native workflow dispatch inputs

Native manual workflows can declare `string`, `boolean`, and `choice` inputs
under `on.workflow_dispatch.inputs`. Definition compilation validates the
schema and every reference. A separate binding operation validates one manual
invocation and resolves its complete typed input map before execution. Each
value becomes ordinary, owned process environment data; it cannot select
credentials, secret scopes, deployment authority, or a runner isolation profile.

```yaml
name: manual package
on:
  workflow_dispatch:
    inputs:
      version:
        description: Version label recorded in the package
        type: string
        required: true
      publish_notes:
        type: boolean
        default: false
      target:
        type: choice
        options: [debug, release]
        default: release
env:
  PACKAGE_VERSION: '${{ inputs.version }}'
jobs:
  package:
    runs-on: fgit-trusted-local
    env:
      PACKAGE_TARGET: '${{ inputs.target }}'
    steps:
      - env:
          WRITE_NOTES: '${{ inputs.publish_notes }}'
        run: |
          printf '%s\n' "$PACKAGE_VERSION"
          printf '%s\n' "$PACKAGE_TARGET"
          if test "$WRITE_NOTES" = true; then
            printf '%s\n' "$PACKAGE_VERSION" > release-notes.txt
          fi
```

The native runner remains explicitly trusted local execution. Scripts can
choose to interpret an environment value, but the input binder neither parses
that value again nor inserts it into the script. Input values are not a secret
channel: the canonical graph commits their actual bytes, and execution records
can expose them. Use reviewed repository commands and ordinary nonsecret data.

## Declaration and value contract

Each input declaration requires an explicit `type`. The only other fields are
`description`, `required`, `default`, and, for choices, `options`. Unknown fields,
duplicate names, malformed declarations, and unrecognized types refuse. Input
names are 1–64 ASCII bytes matching `[A-Za-z_][A-Za-z0-9_-]*`.

| Type | Supplied values | Without a supplied value |
| --- | --- | --- |
| `string` | Any bounded UTF-8 string without NUL, including the empty string | Use the explicit default; otherwise an optional input becomes `""` |
| `boolean` | Exactly `true` or `false`, with no case folding, numeric coercion, or whitespace trimming | Use the explicit default; otherwise an optional input becomes `false` |
| `choice` | Exact, case-sensitive equality with one declared option | Use the explicit allowed default; an optional choice without such a default refuses at definition compilation |

`required` accepts only literal `true` or `false` and defaults to `false`.
A required input must have a supplied value or an explicit default. An empty
string satisfies a required string, and `false` satisfies a required boolean:
requiredness concerns presence. A required choice may omit its default and then
requires a supplied allowed value.

Choice options are a nonempty sequence of at most 64 distinct, nonempty literal
strings. Their declared order is retained. Defaults undergo the same type and
value validation as supplied inputs. Descriptions are bounded literal text.
The `number` and `environment` input types return named unsupported-construct
refusals. Numeric precision and normalization are not inferred; deployment
environment names do not establish deployment authority.

## References and execution boundaries

Workflow, job, and step `env` values accept exactly one whole-value reference
such as `${{ inputs.version }}`. More specific environment layers override less
specific ones using the existing workflow → job → step precedence. Every source
layer is validated before overrides: an unknown input in a workflow or job map
still refuses when a child replaces that environment name.

Static matrix expansion preserves typed input references and resolves only its
own `${{ matrix.name }}` values. The manual binder subsequently applies the same
invocation values to every selected variant. Dependency-output and earlier-step
output references keep their existing typed resolution stages. Input binding
does not impersonate those producers or mark an output successful.

Partial strings such as `prefix-${{ inputs.version }}` refuse. Input references
in `if`, matrix axes, working directories, and shell selection remain outside
this subset. The native runner refuses executable workflow expressions in
`run`; use an explicit environment value and quote its shell expansion instead.
All existing environment-name restrictions remain, including the `FGIT_`,
`GITHUB_`, `RUNNER_`, `LD_`, and `DYLD_` prefixes and shell startup variables.

A supplied or defaulted string resembling `${{ secrets.TOKEN }}`, shell
substitution, or another input reference remains literal after binding. It is
never interpreted as a second expression. No host environment or secret lookup
participates in resolution.

The execution adapter selects the manual event explicitly. A definition may
compile without values so an unselected manual workflow can coexist with other
definitions. It cannot execute with an unbound nonempty schema, even when no
step references a declared input. In this bounded profile, a selected
nonmanual event with a nonempty dispatch-input schema refuses rather than
inventing values for that event. An explicitly empty schema keeps legacy
behavior.

## API and immutable identity

`fgit_schema::workflow::compile(source, limits)` returns a validated definition
graph. For a nonempty input schema it reports `has_dispatch_inputs() == true`
and `has_unbound_dispatch_inputs() == true`.

`WorkflowGraph::bind_dispatch_inputs(&[(String, String)])` returns a new graph
with owned resolved environments. It rejects unknown names, duplicate supplied
names, missing required inputs, malformed booleans, disallowed choices, and
budget excess before execution. The original definition remains unbound and
can be used to prepare a different explicit invocation. A resolved graph itself
cannot be rebound, including with identical values.

`resolved_dispatch_inputs()` returns the complete typed map after binding.
Its `DispatchInputValue` entries retain the `String`, `Boolean`, or `Choice`
variant. `as_str()` supplies the environment representation; booleans become
`"true"` or `"false"`. `kind()` supplies the stable lowercase type name.

Any nonempty schema selects canonical graph version `fgit-workflow/v17`.
The canonical record sequence adds:

| Record | Committed data |
| --- | --- |
| `dispatch-input-state` | `unbound` or `resolved` |
| `dispatch-input` | Sorted input name, type, and requiredness |
| `dispatch-input-description` | An explicitly declared description, including empty text |
| `dispatch-input-default` | An explicitly declared typed default's textual value |
| `dispatch-input-option` | Each choice option in declared order |
| `dispatch-input-value` | Every resolved name, type, and value, including unused inputs |
| `step-env-input` | Each unbound environment name and referenced input |

Binding replaces each `step-env-input` with the existing literal `step-env`
record and retains the complete schema and resolved-value records. Backslash,
tab, and newline use the existing escaped canonical field representation.
Changing an unused value changes the graph identity. Supplying the same value
as a default produces the same resolved graph, and the order of input names or
supplied pairs does not affect canonical bytes. Choice-option order and
explicit declaration changes remain committed. Definition and resolved graph
identities are distinct.

Workflows without declared inputs, including `inputs: {}`, retain every previous
canonical byte when bound with an empty argument list. Supplying a name to such
a workflow refuses. The source commitment remains independently bound by the
runner; the graph commitment does not replace immutable source provenance.

## Bounds and focused checks

There are at most 64 declarations and 64 supplied pairs. Every value and
description is at most 8,192 UTF-8 bytes with no NUL. Declaration names plus
description/default/option data have a 65,536-byte aggregate allowance.
Supplied name/value bytes and complete resolved name/value bytes each have the
same 65,536-byte allowance; defaults count in the latter even when unused.

Each effective step retains the existing 64-entry and 65,536-byte environment
limits. Before cloning a bound graph or copying input values into many steps,
the binder accounts for its complete graph representation, resolved contexts,
schema, input map, matrix bindings, dependency/output references, conditions,
scripts, and conservative entry overhead under the existing 8 MiB expanded
workflow allowance. This is a bounded allocation policy, not a measured peak
memory claim. Existing YAML scan limits also apply independently.

`crates/fgit-schema/tests/workflow_dispatch_inputs.rs` exercises typed success,
required presence, defaults, unknown/duplicate/refused bindings, named
unsupported types, hidden invalid references, reserved environment names,
inheritance, matrix/output composition, literal expression-shaped data,
canonical identity and escaping, legacy compatibility, and resource boundaries.
Run the repository's native verification lane for revision-bound evidence;
test source by itself does not establish a successful run.
