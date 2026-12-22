# Native task-bound patch candidates

`fg agent task native prepare-patch` applies an explicitly supplied patch through
the native TreeFS evaluator and retains a real Git candidate bundle. The work
belongs to an existing, durably claimed native task and its original bounded
run. `recover-patch` verifies that original attempt and exports its retained
bundle without evaluating the patch again.
`reconcile-patch` can finish an interrupted outcome acknowledgement when the
caller retained both the committed journal prefix and the live typed receipt.

This is a useful local edit-and-review path: the exported bundle can be checked
by `fg workspace inspect` and submitted separately through ordinary workspace
admission. Candidate preparation does not move a ref, create a publication
proposal, grant approval, run task check descriptions, or create an execution
correctness certificate. It starts bounded in-process candidate work, not an
arbitrary shell command or a resumed autonomous controller.

Use [retained candidate checks](NATIVE_AGENT_TASK_CHECKS.md) to execute an
explicitly approved candidate workflow with separate local host authority and
recover its actual execution evidence without rerunning it. Candidate preparation
itself still issues no process execution or publication authority.

See [Native agent task coordination](NATIVE_AGENT_TASKS.md) for task creation,
request custody, exact claims and cleanup. Both native SHA-1 and SHA-256
repositories are supported; use the repository's actual format throughout.

## An explicit grant for the original run

The existing task definition must include every file the patch changes in its
exact `paths` list. That list constrains the plan; it supplies no permission.
The local operator separately grants all three candidate operations:

```text
read_canonical_object,treefs_workspace,create_candidate_object
```

The original run must have at least **402,653,184 bytes (384 MiB)** and
**30,000,000 CPU microseconds**. These numbers are a conservative whole-attempt
budget, including input, source reads, native evaluation, export and retained
artifacts. They are not measured memory or CPU consumption. The entire original
run's consumable budget is charged when the attempt starts, including any
amount granted above those minimums. A started attempt that later fails keeps
that charge. The CLI grants only byte and CPU grades; the typed candidate
lifecycle refuses returnable resource grades it cannot retain through work.

When the original request includes [retained source context](NATIVE_AGENT_TASK_CONTEXT.md),
add `read_derived_generation` to the grant and include its fixed preparation
allowance. For the CLI's one-packet context profile, the combined minimum is
**428,867,584 bytes (409 MiB)** and **60,000,000 CPU microseconds**. Add
`--context-spec /absolute/private-context.json` to `prepare-claim`. The candidate
input already binds the original request, so it also binds that context's source
bytes, generations, spans, selection and omissions. Patch preparation validates
the retained acquisition profile; it does not reacquire context or replenish the
budget. The preparation allowance is retained outside the effect journal and is
not a measurement or a complete controller spend ledger.

An existing planning-only claim cannot add a missing operation or enlarge its
budget. Release it and prepare a new explicitly granted claim. The new request
must retain its own original run and source pins.

For a task that is currently open, independently retain `snapshot.generation`
and all three `journal_position` values from `show`. With real operator-selected
repository coordinates, prepare and retain the request before claiming:

```sh
frankengit agent task native prepare-claim "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --expected-tail-entries "$TASK_ENTRIES" --expected-tail-bytes "$TASK_BYTES" \
  --expected-tail-digest "$TASK_TAIL_DIGEST" --expected-generation "$TASK_GENERATION" \
  --allow-operations read_canonical_object,treefs_workspace,create_candidate_object \
  --budget-bytes 402653184 --budget-cpu-micros 30000000 --lease-secs 3600 \
  --approval-root "$TASK_APPROVAL_ROOT" --request-file "$TASK_NEW_REQUEST_FILE"

frankengit agent task native claim "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN"
```

Set `TASK_REQUEST_FILE`, `TASK_REQUEST_ID` and `TASK_RUN` from the independently
retained preparation response's `request.file`, `request.request_id` and
`request.expected_run`. Use the returned canonical file path. The task and
request parent directories must already be private, ordinarily mode `0700`.
Sponsorship and the approval commitment remain explicit local assertions; these
commands do not authenticate a remote account or external approver.

New candidate work requires the original claimed task position to remain the
exact current position and the original authenticated repository head to remain
current. A metadata publication can advance that head even if the branch tip
does not change. The command holds the task journal's exclusive lock through
candidate work and settlement, rechecks its directory binding, and uses the
actual original `ActiveTaskClaim`. It never substitutes a fresh source receipt
into the old run.

## Supply the patch and its independent scope

The patch specification is a private regular JSON file, normally mode `0600`,
with exactly eight fields. Replace the commit placeholder below with the actual
40-character SHA-1 or 64-character SHA-256 source commit, as appropriate:

```json
{
  "reference": "refs/heads/main",
  "expected_commit": "ACTUAL_NATIVE_COMMIT_ID",
  "paths": ["src/target.txt"],
  "read_prefixes": ["README.md", "src"],
  "author": "Task Host <host@example.invalid>",
  "committer": "Task Host <host@example.invalid>",
  "timestamp": 1700000001,
  "message": "Bounded native task patch\n"
}
```

`paths` grants exact relative file names. Every changed path, including both
sides of a rename, must appear in both this independent grant and the original
task plan. A directory prefix in the plan or a check description cannot widen
that write scope.

`read_prefixes` separately grants 1–64 explicit top-level file or directory
names. Each write path must be covered by one of those read grants. Give the
native exporter enough read scope to disclose the complete trees it needs,
including untouched siblings: the example grants the root `README.md` and the
`src` subtree, while allowing edits only to `src/target.txt`. Read scope is never
inferred from task text. A repository whose required disclosure cannot fit this
bounded prefix profile must use another supported workspace host.

The `reference` must be a full `refs/heads/...` branch and `expected_commit` must
be its exact existing native commit. The author, committer, timestamp and message
are explicit candidate metadata. The timestamp is positive Unix seconds; the
native commit uses `+0000` and preserves the supplied message bytes, including
whether the message ends in a newline.

For the example, a regular patch file can contain:

```diff
diff --git a/src/target.txt b/src/target.txt
--- a/src/target.txt
+++ b/src/target.txt
@@ -1 +1 @@
-before native patch
+after native patch
```

Then start the one bounded attempt:

```sh
frankengit agent task native prepare-patch "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN" \
  --patch-spec "$TASK_PATCH_SPEC" --patch-file "$TASK_PATCH_FILE"
```

All filesystem arguments are absolute. The specification is bounded to 64 KiB,
the patch to 16 MiB, and each path list to 1–64 unique entries. Source fetches
have a 32 MiB byte limit and a 10,000-file limit. Retained candidate bundles are
bounded to 128 MiB and outcome receipts to 64 KiB. The ordinary native patch,
object and export limits still apply within those outer bounds. A finite command
deadline of at most 30 seconds, optionally shortened by global
`--timeout-secs`, also bounds evaluation; the original run and lease expiry can
shorten it further.

## One durable attempt per original run

The node creates one private `patch-<original-run-id>` directory directly under
its storage root. Creation is exclusive. A second invocation, even one using a
copied task journal, cannot open another issuing broker for that run. A new
patch or a repaired patch requires a new explicitly granted run. Recovery never
removes or resets the original directory.

The slot contains the canonical `input.json`, the original durable effect
journal, and either `candidate.fgpatch` or `failure.json` when an outcome has
been retained. `candidate.fgpatch` binds the actual native bundle and host
receipt. The receipt covers the original request and run, exact patch identity,
read/write grants through the input commitment, source and candidate identities,
bundle and commit bytes, and the absence of checks or repository publication.

The typed `WorkspaceAttempt` obligation has a distinct stable class, documented
in [CALM and obligations](CALM_AND_OBLIGATIONS.md). Its transitions record
acceptance, binding, start and acknowledged local outcome. Start commits the
conservative consumable charge before native evaluation can begin.
Acknowledgement means this local attempt has a retained outcome; that outcome
may be a candidate or an explicit failed attempt with `candidate: null`.

A confirmed abort before start releases its reservation. A failure after start
does not refund its charge or fabricate a candidate. In either case an existing
issuing slot must not be deleted to retry. If a write or settlement is ambiguous,
the original responsibility remains unresolved and recovery will not start the
work again.

A successful preparation reports `status: "candidate_prepared"`, native commit
and tree identities, artifact and bundle hashes, `effect_receipt`, and the exact
`effect_position`. It reports `agent_execution_started: true` for the bounded
native attempt, `process_execution_started: false`, `checks_executed: false`,
and `publication_authorized: false`. Task check descriptions remain unexecuted
obligations; the candidate receipt does not satisfy them.

Independently retain the original request/run pins and these preparation fields:

| Field | Use |
| --- | --- |
| `candidate_input` | Exact canonical candidate input commitment supplied to `recover-patch --expected-input`. |
| `effect_input` | The broker's separate domain-bound input commitment; it is not the recovery command's input argument. |
| `effect_position.entries`, `.bytes`, `.digest` | The complete acknowledged effect tail, supplied as three independent recovery pins. |
| `effect_reconciliation_basis.entries`, `.bytes`, `.digest` | The exact committed prefix captured before evaluation and before ACK persistence; retain these three pins for `reconcile-patch`. |
| `effect_receipt` | Identity of the actual retained candidate or failed outcome from the live typed receipt, including an error response whose ACK persistence failed. Supply it separately as `reconcile-patch --expected-effect-receipt`. |
| `attempt_directory` | Location of retained original custody, not permission to reissue or reset it. |
| `candidate` | Actual candidate identities and retained byte hashes when a candidate exists. |

The original task prefix pins stay inside the independently pinned claim
artifact. Keep recovery pins separately from the files they authenticate. If an
output was lost or a terminal tail was never independently retained, do not
invent a terminal tail from the current files or rerun the work. The available
facts may require operator reconciliation instead of automatic export.

## Finish an interrupted outcome acknowledgement

The native host first retains `candidate.fgpatch` or `failure.json`, then writes
the effect ACK. A journal write error, incomplete write, or cancellation after
sync can leave the local outcome retained while its acknowledgement remains
unconfirmed. Both successful preparation and an ACK-failure response retain
`effect_reconciliation_basis` and `effect_receipt`. On failure, `effect_position`
can be `null` because the failed writer no longer claims a final durable tail.

Retain those two independent facts from the response. Set the three
`TASK_COMMITTED_*` values below from `effect_reconciliation_basis`, and
`TASK_EFFECT_RECEIPT` from the live `effect_receipt`:

```sh
frankengit agent task native reconcile-patch "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN" \
  --expected-input "$TASK_CANDIDATE_INPUT" \
  --expected-effect-entries "$TASK_COMMITTED_ENTRIES" --expected-effect-bytes "$TASK_COMMITTED_BYTES" \
  --expected-effect-digest "$TASK_COMMITTED_DIGEST" --expected-effect-receipt "$TASK_EFFECT_RECEIPT"
```

The command reauthenticates the full original run, verifies the original task
prefix, and selects only that run's node-owned `patch-<run-id>` directory. It
holds task custody and the journal's exclusive file lock while reading the
retained input and actual outcome bytes. The candidate or failure must match
the original request, input, charge, and independently retained typed receipt.
Internally consistent replacement artifacts still cannot satisfy a different
live receipt. Missing outcomes, simultaneous candidate and failure files, or
an absent outcome pin refuse recovery.

Only the exact original ACK may follow the pinned committed prefix. An absent
ACK is appended; a partial matching ACK is completed; an already complete
matching ACK is synchronized without duplication. Any different or extra suffix
refuses without truncation or overwrite. The ordinary full-journal reader stays
strict and does not treat the old prefix as a complete inventory. Unix file
custody rejects symbolic links and verifies that the opened journal remains the
same named file before writing and after synchronization.

`status: "outcome_acknowledged"` and exit `0` mean that acknowledgement cleanup
completed. Retain its `effect_position` as the exact final tail for the ordinary
`recover-patch` command below. An acknowledged failure still has
`candidate: null`; cleanup success does not turn it into successful candidate
work. A retry may use the same committed prefix and receipt, or the now-retained
acknowledged tail and same receipt. An already acknowledged prefix reports
`already_acknowledged: true`. A persistence or cancellation failure retains
reconciliation debt and returns exit `4`.

This operation remains available after original lease/run expiry, task release,
later task ownership, or source advancement. It never evaluates a patch,
recreates a broker, refunds or grants budget, activates a claim, exports a
bundle, or publishes repository state. The original attempt slot remains
permanently consumed.

A hard kill that loses the committed-prefix or live-receipt pin is outside this
recovery path. Locally observed journal/artifact bytes cannot recreate those
independent facts. Startup failures, interrupted evaluation without a retained
outcome, and pre-start reservations also remain explicit cleanup debt; the
command does not synthesize a successful outcome or run the attempt again.

## Recover and review the retained bundle

Recovery authenticates the original run and its historical authority receipt,
checks the independent effect tail, and verifies the retained outcome against
that acknowledged effect. It does not refresh scope, budget, source basis or
expiry, reconstruct a started token, or open an issuing broker. It can therefore
export a settled candidate after the task is released, the current repository
head advances, or the original lease expires.

Choose a new absolute output file in an existing private parent directory,
outside both task and node storage custody:

```sh
frankengit agent task native recover-patch "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN" \
  --expected-input "$TASK_CANDIDATE_INPUT" \
  --expected-effect-entries "$TASK_EFFECT_ENTRIES" --expected-effect-bytes "$TASK_EFFECT_BYTES" \
  --expected-effect-digest "$TASK_EFFECT_DIGEST" --bundle-output "$TASK_RECOVERED_BUNDLE"
```

`candidate_recovered` returns the exact original bundle bytes and original
effect receipt. A second recovery may write the same bytes to another new
destination; existing output files are never overwritten. Tampered artifacts,
wrong input commitments and incorrect tail pins refuse export.

`failed_attempt_recovered` reports the original failure with `candidate: null`
and exit `2`. The original budget remains consumed and the acknowledged local
responsibility remains settled. No bundle is written. A missing acknowledged
outcome remains reconciliation debt; recovery never evaluates a replacement
patch to make it appear successful.

The recovered bundle is an ordinary untrusted input to the existing review
boundary. Use the exact source and candidate commits to inspect it:

```sh
frankengit workspace inspect "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" \
  "$TASK_REFERENCE" "$TASK_RECOVERED_BUNDLE" --trusted-local \
  --expected-base "$TASK_SOURCE_COMMIT" --expected-commit "$TASK_CANDIDATE_COMMIT"
```

That command verifies native bundle/commit/tree contents and presents the actual
source comparison. Inspection does not stage the objects or publish the branch.
If the candidate is approved for publication, a separately authorized
`fg workspace apply` can submit the exact bundle through ordinary admission:

```sh
frankengit workspace apply "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" \
  "$TASK_REFERENCE" "$TASK_RECOVERED_BUNDLE" --trusted-local --principal "$TASK_SPONSOR" \
  --idempotency-key "$TASK_PUBLICATION_KEY" \
  --expected-base "$TASK_SOURCE_COMMIT" --expected-commit "$TASK_CANDIDATE_COMMIT"
```

The source ref must still satisfy that command's ordinary expected-base check.
The native task claim and candidate receipt confer no publication permission.

Release the original task lease with the existing pinned `release` command when
the controller is finished or needs a new run. Release alone does not certify
process cancellation, completed checks, or settlement of an unfinished effect.

## Results and interruption

The commands use the native task JSON schema and retain observed persistence
facts even when later cleanup fails. Exit `0` means the requested operation
completed; `2` covers refusal, a recorded failed candidate, or incomplete
cleanup; `3` denotes an exact task-state conflict where reported; `4` denotes
persistence or responsibility requiring reconciliation. A nonzero exit does not
mean no work started or no bytes were retained.

Inspect `agent_execution_started`, `candidate_retained`, `effect_settled`,
`attempt_budget_consumed`, `effect_position`, and
`effect_responsibility_quiescent` when present. A persisted candidate whose ACK
is unresolved is still a retained local result with outstanding responsibility.
It is not a completed recoverable attempt merely because its file exists.
Cleanup failures preserve the original pins and known outcome; they cannot
replace them with a fresh run.

## Validation

The real subprocess campaign covers both native object formats, a nested edit
with untouched siblings, explicit operation/budget/path refusals, a copied task
journal targeting the same node-owned slot, recovery after task release and an
actual canonical head advance, ordinary workspace inspection of recovered
bytes, input/tail/artifact tampering, export custody, and a real hunk mismatch
after durable start. It also checks that task check text never executes.

Run it with the actual built binary:

```sh
python3 scripts/e2e/native_task_patch_smoke.py --fg /absolute/path/to/fg
cargo test --locked -p fgit-cli --test native_task_patch_smoke -- --nocapture
```

At authoring time, the constrained environment could not finish the full native
`fg` dependency build, so this subprocess campaign has **not been executed
here**. Python syntax checks and the actual tests of the smaller typed
agent/resource packages do not qualify the complete CLI/node integration.
The campaign uses real `fg` processes and native loose Git fixtures; it does not
replace a failed native build with a simulated command, evaluator or transport.

## Publish a successfully checked candidate

Use [native task publication](NATIVE_AGENT_TASK_PUBLICATION.md) for an explicitly
approved source update of the exact checked candidate. `publish-patch` uses
ordinary native admission; `recover-publication` resolves the original decision
without rerunning checks or requiring the old execution artifacts. This separate
operator approval does not resume the original run or close the task.
