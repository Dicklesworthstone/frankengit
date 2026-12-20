# Retained logs in trusted operator workflow automation

Related work: `frankengit-root-doctrine-x2mv.4.12` (still open).

The operator watcher can request the native log-capture contract without
selecting output files. Add this `artifacts` object to a new watcher configuration:

```json
{
  "root": "/private/workflow-artifacts",
  "selections": [],
  "capture_logs": true,
  "maximum_file_mib": 16,
  "total_payload_mib": 64
}
```

The root must satisfy the existing owner-private, nonsymlink artifact-directory
rules. `capture_logs` is an explicit boolean, not a truthy string. Omitting it
or setting it to false preserves the old normalized file-only configuration,
argument list and immutable binding bytes. An empty selection list without
log capture still refuses. Existing explicit output selections and same-attempt
input delivery can be combined with logs; logs cannot substitute for a selected
producer output or authorize cross-run reuse.

The adapter passes `--artifact-logs` to native dispatch and verifies the exact
`log_capture` schema/stream list in both the dispatch and child attempt contracts.
Changing capture in an already-bound watcher namespace refuses rather than
replaying a previous attempt under a new contract. Select a new namespace
explicitly; preserve all unresolved custody from the old one.

## Receipt verification and budget accounting

The shared artifact-report gate checks each `artifact_logs` job against the
already-validated execution report. Every recorded step has exactly one stdout
and one stderr receipt in native order, including zero-length streams. Step
index, optional UTF-8 name, SHA-256 script commitment, stream, outcome, exit code
and completeness must agree. Payload length and SHA-256 are checked against the
exact binary bytes in that execution report. Unknown, duplicate, missing,
partial, unrequested or contradictory receipts refuse settlement.

Files and logs consume the same cumulative `total_payload_mib` allowance across
all workflow children. `maximum_file_mib` applies to each retained payload;
the native execution stream ceiling is not increased. Input delivery remains
separately charged for every consumer copy. Empty payloads are valid, not an
excuse to omit a stream receipt.

A successful job with recorded steps must have complete retained logs. Jobs that
failed or stopped may have no receipt if custody failed; they stay non-successful.
The native log receipt precedes final custody/deadline settlement, so an observed
success can legitimately end refused, cancelled or timed out. An observed failure
may end cancelled or timed out. The gate permits these native downgrades, never a
promotion to success. Skipped or pre-start jobs have no executed-stream receipt.

This is verification of consistency between retained observations, not independent
execution attestation or a replacement for native artifact-store verification.
No receipt grants check publication, cache reuse or repository authority. Logs
remain unredacted binary data and may include secrets printed by trusted scripts.
The host-execution trust boundary and artifact-read authorization are unchanged.

## Check-publication preparation and recovery

Publication preparation first runs the complete dispatch/receipt validation, then
compares each child with its original `attempt.json`. `artifact_logs`, like output
and delivery receipts, is a post-execution field: it is not expected in a marker
written before the job ran. The immutable `artifact_contract.log_capture`, source,
workflow, attempt identity and compiled execution plan still have to match.

The original marker bytes remain unchanged and select the same journal digest.
This change does not regenerate publication keys, rewrite retained plans, retry
an uncertain submission, or turn logs into successful check evidence. The native
journal, existing check-conclusion rules and canonical admission still decide
whether a check can be published.

A watcher that saved a complete native report but lost its reply can reconcile
that report without the source repository, artifact root or native executable.
Incomplete or altered log evidence leaves the original attempt unresolved and
blocks automatic redispatch. Failed/stopped outcomes remain non-green, and a
second reconciliation leaves the settled result and original marker unchanged.

## Select a saved run

Use `node scripts/fg_workflow_watch.mjs status --config "$WATCH" --trusted-local`
to find a record's full `id`. Keep the commit alongside it for review. A
child workflow's shorter `run_id` identifies a different level of the dispatch.
If a supervisor owns the lane, the saved check plans also expose their
`runs[].id` through `node scripts/fg_workflow_checks.mjs status
--supervisor-config "$SUPERVISOR" --lane "$LANE" --trusted-local`.

If you have the commit instead, use `--commit "$COMMIT"` in place of
`--watch-id "$WATCH_ID"` for listing, downloading, verifying or binding a
file. Supply the full lowercase SHA-1 or SHA-256 object ID with an optional
matching `sha1:` or `sha256:` prefix. The operator derives the same watch
ID as dispatch using the normalized commit and the complete configuration
digest. It checks the saved binding, intent and result before reading the
report. This works without a check plan or access to the current branch.
Abbreviations, symbolic refs and all-zero object IDs are refused. An
unobserved or unfinished commit has no selectable report.

```sh
node scripts/fg_workflow_watch.mjs artifact-list \
  --supervisor-config "$SUPERVISOR" --lane "$LANE" --watch-id "$WATCH_ID" --limit 8

node scripts/fg_workflow_watch.mjs artifact-download \
  --supervisor-config "$SUPERVISOR" --lane "$LANE" --watch-id "$WATCH_ID" \
  --select "$SELECTOR" --endpoint "$REPOSITORY_URL" \
  --token-file "$ARTIFACT_TOKEN_FILE" --output "$PRIVATE_DIR/step.stderr"

node scripts/fg_workflow_watch.mjs artifact-verify \
  --supervisor-config "$SUPERVISOR" --lane "$LANE" --watch-id "$WATCH_ID" \
  --select "$SELECTOR" --output "$PRIVATE_DIR/step.stderr"
```

For a standalone watcher substitute `--watch-config "$WATCH"` for the
supervisor and lane arguments. Use one configuration source throughout.
Supervisor selection requires its complete original binding, including other
lanes. It works with the individual watcher configuration file offline.
Keep the private watcher state directory and native run parent intact.
Use a new filename in a separate, owner-only `0700` output directory.

Choose `SELECTOR` from the matching list item's `selector`. Streams include
the observed step and job outcomes at capture, the later `final_job_outcome`,
and the completeness flag. The list omits log contents and local directories.
Pages contain up to 32 items. Supply the returned `next_after` as `--after`
until it is null. Within each child the operator visits output receipts first
and log receipts second, preserving each array's order. The selector binds
this position to the watcher's SHA-256 of the encoded report. It grants no
access. Listing reads the saved report locally and leaves the store untouched.
Even a listed file may have expired or become unavailable.

The operator checks the bound configuration, original intent and settled
result. For a download or offline comparison it also resolves the job's
ordinal in the complete execution plan, checks the exact `attempt.json` bytes
against the receipt's digest, and joins the producer, workflow, manifest ID
and entire file or log array to the report. A changed sibling stream in the
same receipt invalidates the selection. The operator never obtains an endpoint
or token from the report. The existing [download checks](TRUSTED_WORKFLOW_ARTIFACTS.md#inspect-or-export-after-cleanup)
still apply, including the separate `artifact-read` grant. Offline verification
checks local bytes only. These comparisons assume trusted private custody and
do not independently authenticate a manifest or its producer.

An unknown or unfinished run returns `artifact_watch_unsettled`. Inspect
watcher status and use the original reconciliation procedure if needed.
For `artifact_watch_custody_invalid`, preserve the original files and check
the configuration and recorded attempt. Repeating these read commands
cannot settle an execution, submit a check or restore a missing receipt.
If only the original job receipt remains, use the separate explicit
`--input` and `--receipt` form with an independently supplied scope.

## Focused regression command

```sh
node --test tests/operator/workflow_artifact_logs.test.mjs \
  tests/operator/workflow_artifact_report.test.mjs \
  tests/operator/workflow_attempt_report.test.mjs \
  tests/operator/workflow_watch_logs.test.mjs
```

These tests run the production JavaScript configuration, report, receipt,
original-marker and watcher paths against explicit native-schema fixtures. They cover legacy byte stability,
binary/empty streams, failed/stopped jobs, contract and receipt substitutions,
combined file/input/log custody, exact cumulative budget boundaries, actual
subprocess argument delivery, retained file recovery, and duplicate polling.
The subprocess is a Node fixture, **not `fg`**. These are not native Rust, full
canonical check-publication, process-containment, or physical power-loss tests,
and they do not close the broader CI product-loop acceptance.

The separate [live operator join](HTTP_WORKFLOW_ARTIFACTS.md#live-javascript-operator-join)
now exercises these same file/input/log contracts through the actual native
watcher pipeline. The successful producer's stdout and binary stderr, the failed
consumer's stdout and empty stderr all match independently selected bytes,
Rust inspect/export and JavaScript downloads. The consumer still exits 7,
its published check remains failure, and its skipped dependent acquires no
executed-stream receipt. Read access and artifact presence grant no successful
check. The linked receipt identifies the exact client source, older native
provider and qualification limits; the focused schema-peer tests above retain
their own evidence class.

The underlying native custody semantics and inspect/export interfaces are in
[`TRUSTED_WORKFLOW_ARTIFACTS.md`](TRUSTED_WORKFLOW_ARTIFACTS.md).
