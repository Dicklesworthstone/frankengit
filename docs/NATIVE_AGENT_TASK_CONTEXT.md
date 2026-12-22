# Source context for native agent tasks

`fg agent task native prepare-claim --context-spec` retrieves real indexed source
for the original task run and saves it with the immutable claim request. The
claim plan binds the resulting ContextPacket, including its exact source bytes
and supporting evidence. Later patch candidates bind that same request identity.

`fg agent task native context` inspects the saved observation using the original
request/run pins. It works after the run expires or the current repository head
advances, provided the original authority receipt can still be authenticated.
It does not retrieve source again or refresh the run.

This is the trusted-local `native-task-source-context-v1` profile. Start with
[Native agent task coordination](NATIVE_AGENT_TASKS.md) for repository coordinates,
private task directories, generation/tail pins, and independently supplied
operator grants.

## Select the source explicitly

Create a private regular JSON file, normally mode `0600`, outside repository
content. Its path must be absolute. A complete example is:

```json
{
  "reference": "refs/heads/main",
  "terms": ["cancellation"],
  "path_prefixes": ["crates/"],
  "token_profile": "ascii-word-postings-v1",
  "selection": "context-weighted-rrf-q16-v1",
  "symbol": {
    "name": "Cancel",
    "match": "prefix",
    "policy": "optional"
  }
}
```

`reference`, `terms`, and `path_prefixes` are required. Terms are complete lexical
tokens, with at most 32 entries. Path prefixes are explicit UTF-8 selections,
with at most 64 entries; an empty array selects the whole authorized repository.
They narrow selection and do not grant access or expand the task's write paths.

The optional token profile defaults to `ascii-word-postings-v1`; the other
supported value is `unicode-word-postings-v1`. Selection defaults to
`raw-path-prefix`; `context-weighted-rrf-q16-v1` ranks files using agreement
between returned channels. A symbol selection must contain exactly `name`,
`match` (`exact` or `prefix`), and `policy` (`required` or `optional`). Optional
symbol retrieval preserves a typed unavailable-channel omission; it does not
suppress authorization, integrity, cancellation, or resource failures.

The repository and required lexical indexes must already exist. This task
profile uses **strict source matching**: index authority positions must match
the run's original authenticated source. A source change or even an unrelated
metadata publication can make an older index unsuitable. Build or refresh the
indexes separately before preparing the run. This command neither rebuilds
indexes nor selects the standalone context command's `current-native-v1` reuse
mode. A missing required symbol index also refuses preparation.

The specification is bounded to 16 KiB. Unknown fields, duplicate JSON members,
unsupported profiles, and attempts to supply grants or resource overrides refuse.
Repository text cannot supply this independent operator specification.

## Prepare a context-bound claim

Use the task's actual `snapshot.generation` and `journal_position` from `show`.
The original run must explicitly include both `read_canonical_object` and
`read_derived_generation`. For a run that will also prepare a patch candidate,
use the combined grant and budget below:

```sh
frankengit agent task native prepare-claim "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --expected-tail-entries "$TASK_ENTRIES" --expected-tail-bytes "$TASK_BYTES" \
  --expected-tail-digest "$TASK_TAIL_DIGEST" --expected-generation "$TASK_GENERATION" \
  --allow-operations read_canonical_object,read_derived_generation,treefs_workspace,create_candidate_object \
  --budget-bytes 428867584 --budget-cpu-micros 60000000 --lease-secs 3600 \
  --approval-root "$TASK_APPROVAL_ROOT" --request-file "$TASK_NEW_REQUEST_FILE" \
  --context-spec "$TASK_CONTEXT_SPEC"
```

All variables are operator-selected values. The request parent and task
directory must already be private, ordinarily `0700`; the new request file must
be outside the task directory. Retain the returned `request.file`,
`request.request_id`, `request.expected_run`, and journal positions independently
before calling `claim` with those original pins.

Preparation acquires source once before saving the request and before any task
claim mutation. It enables only the node's `VerifiedReadOnly` state for this
source acquisition. It does not enable repository write intake. The original
source head is checked again after retrieval, and new claims and patch work
retain their existing current-source checks.

The response includes `context_preparation.coverage_complete`, the fixed limits,
the preparation allowance, and `request.context_packet_ids`. Partial coverage
is retained with explicit channel, index, and file-selection omissions. A
successful preparation means the request was prepared, not that the selected
context covers every file or that task checks have passed.

## Fixed resource profile

These are aggregate bounds for this one CLI acquisition; the specification
cannot override them.

| Resource | Bound |
| --- | --- |
| Results per retrieval channel | 8 |
| Retrieval work units | 100,000 |
| Index payload reads | 16 MiB |
| Retrieval result and lineage metadata | 32 KiB |
| Hydrated files | 4 |
| Excerpt radius | 128 bytes |
| Source bytes read for hydration | 8 MiB |
| Retained excerpt bytes | 8 KiB |
| Retained evidence, including selection and allowance | 32 KiB |
| Command lifetime | At most 30 seconds, shortened by global `--timeout-secs` |

Preparation requires at least **26,214,400 bytes (25 MiB)** and **30,000,000 CPU
microseconds** in the original run. These are conservative preparation
allowances, not measured memory or CPU consumption. This read is outside the
effect journal; the allowance is not a complete run-controller spend ledger.

For a subsequent [native patch candidate](NATIVE_AGENT_TASK_PATCHES.md), the
original grant must also cover the existing candidate allowance: **428,867,584
bytes (409 MiB)** and **60,000,000 CPU microseconds** for this one context packet.
The patch broker charges the original full-run budget once when the attempt
starts. Native candidate preparation enters `VerifiedReadOnly` before it can
create or consume its permanent attempt slot, so a fresh command can read the
original source. It does not issue a fresh preparation budget. A smaller existing run
cannot acquire the missing grants or budget during recovery.

## Inspect the original context

Set `TASK_REQUEST_FILE`, `TASK_REQUEST_ID`, and `TASK_RUN` from the independently
retained preparation response, then run:

```sh
frankengit agent task native context "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN"
```

The command checks the request digest, repository and sponsor bindings, and the
original complete run through the native authority backend. It reconstructs the
packet against that original authenticated receipt and verifies its identity.
It performs no source-service activation, index read, task claim, capability
renewal, or work dispatch. The returned packet remains tied to its original head
and expiry; it makes no current-source claim.

`source_context.packets` contains packet identities, the original authority
receipt, request-intent and ranking commitments, retained evidence, and
`untrusted_sources`. Excerpts have exact hex bytes and UTF-8 text when valid.
Evidence retains source/ref/commit/tree positions, lexical and symbol generations,
authorization lineage, paths, spans, rankings, coverage and omissions. It also
retains the canonical operator selection and fixed limits in
`task_context_request`, with `preparation_allowance` alongside them.

The response reports `source_reads_reissued: false`, `observation_only: true`,
and `current_source_revalidated: false`. Exit 0 means the saved observation was
read successfully. Inspect its coverage and omission fields to assess usefulness;
this is not a new statement about current source. Output remains bounded by
`--max-output-bytes` and is buffered until command cleanup completes.

## Custody and compatibility

The canonical context specification contributes to the original run identity.
The packet commits to its exact source excerpts and retained evidence; its
identity enters the task plan and claim envelope. The private request identity
also enters the later candidate-input commitment. Replacing source bytes,
evidence, the packet, the authority receipt, or the complete run cannot reuse
the original claim identity.

Context-backed requests use `FGTREQ02`. The library bounds all retained packet
control, source bytes and evidence together to 64 KiB, with at most eight
packets; this CLI creates one. The complete request remains bounded to 128 KiB.
Requests prepared without `--context-spec` keep the `FGTREQ01` encoding and
original empty-context plan identities. Existing requests and task journals need
no migration. Inspecting an older request reports zero packets without inventing
source evidence.

Source excerpts remain untrusted data. Retained context supplies planning input;
it does not establish completed verification, verifier independence, or a full
Evidence-Carrying Change. It does not populate the native situation's other
unconfigured collectors or authorize publication. The standalone
[`fg agent context`](AGENT_CONTEXT_COMMAND.md) continues to provide its separate
invocation-local query interface.

## Verification scope

The real `fgit-agent` native-task target passed **34 tests**, including six new
context tests, for the foundation committed as `ddc8184`. These cover canonical
encoding, original-run scope, substitution refusal, persisted/reopened claims,
exact retries, historical cleanup and recovery, and legacy request compatibility.
The command was `cargo test --offline --locked --jobs 1 -p fgit-agent native_tasks --lib`.
The actual native CLI options module and its unchanged production lifetime helper
also compiled against the real pinned dependency libraries in a focused harness:
**15 tests passed**, including the new preparation and passive-context flags.
This module result does not qualify the source-acquisition command dispatcher.

Native node and CLI tests are authored for real indexed-source acquisition,
retention, original-run recovery, and refusal cases. Their passing execution is
not established by the library results. The node/CLI build has been blocked by
SIGKILL while compiling the pinned Asupersync dependency; no native/CLI passing
result is claimed here.
