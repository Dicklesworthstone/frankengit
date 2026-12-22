# One verified candidate, one workflow dispatch

`OneNode::dispatch_trusted_merge_workflows_in` connects native merge/squash
validation to the existing multi-workflow dispatch engine. It does not prepare
another candidate or execute definitions from the canonical parents. The supplied
bundle, exact candidate, target/source refs and tips, merge base and chosen parent
style are verified before any batch reservation or script.

All direct YAML children of the selected candidate directory are compiled before
execution. The explicit event is `pull_request` or `workflow_dispatch`; no push
is synthesized. PR branch filters inspect the verified target ref. PR path filters
inspect the complete incoming canonical change against its unique merge base,
not the union of target and source changes and not caller-provided filenames.
The authenticated head used for that comparison must match candidate validation.
Candidate-only workflow changes affect the compiled definitions, not those
canonical changed-path coordinates. This is local selection intent, not proof
that a PR event occurred or a PR-version attestation.

The existing dispatch owns exclusive batch IDs, stable child IDs, preflight,
fresh per-job workspaces, bounded process-group cleanup, captured output,
artifact custody, immutable attempt journals and final reports. Workflows share
one absolute run deadline and the existing aggregate jobs, steps, materialization,
output and artifact allowances. No bound is increased. Ordinary failed jobs do
not suppress independent workflows; refusal, timeout, cancellation, output
exhaustion or unproved containment stops subsequent work. Zero matches stay
explicit and do not manufacture a passing check.

Candidate dispatch plans additionally record actual executed commit/tree, exact
bundle hash and both canonical parent selections. Historical canonical dispatch
plan bytes are unchanged. The candidate remains unpublished: no temporary ref,
canonical check, approval, or candidate object retention is created. An occupied
batch always refuses, even if a process died before its first child. Recover
original child journals without rerunning scripts; retain custody across restore.
Existing check-publication policy is not relaxed by these observations.

For automatic PR candidate preparation, canonical CI-ref admission and optional
check publication, use [exact PR merge-candidate watch](NATIVE_PULL_REQUEST_MERGE_WORKFLOW_WATCH.md).
That opt-in path executes the admitted candidate through the canonical dispatcher;
the manual unpublished-candidate command described here retains its behavior.

## Native command

```
frankengit workflow dispatch-merge-candidate NODE TENANT REPOSITORY refs/heads/main \
  --trusted-local --event pull_request --method merge-commit \
  --bundle reviewed.bundle --candidate-commit CANDIDATE \
  --expected-commit TARGET_TIP --source-ref refs/heads/topic \
  --expected-source SOURCE_TIP --merge-base COMMON_BASE \
  --workflow ci --input ci --input src \
  --run-parent /private/runs --run-id RUN_ID
```

Use `--method squash` only for an independently reviewed single-parent squash
bundle. Nothing infers a style or silently reconstructs a stale candidate.
`--expected-head`, incarnation pins, SHA-256, raw-byte paths, artifact selectors
and producer-to-consumer delivery use the existing single-workflow options.
The directory rather than an individual YAML file is selected by `--workflow`.

The command uses the same request-owned signal monitor and node shutdown path as
single-workflow execution. SIGTERM/SIGINT stop later work and drain the active
process group. Cleanup failures retain the original outcome. Stdout contains the
existing `workflow_dispatch_result` envelope only after shutdown, with the whole
saved batch; a lost output stream does not undo completion or authorize replay.
Child attempts can be inspected with `fg workflow recover` and their original
marker hash. Check-publication prerequisites still apply: these observations do
not authorize publishing an unpublished candidate's checks under a parent tip.

The native campaign `scripts/e2e/suites/workflow/merge_dispatch.sh` requires a
prebuilt `FG_BIN`. It uses actual Rust commands and host processes, independent
Python native-object identities, both hash formats and parent styles, parent-only
failure twins, candidate artifact export, journal recovery without final reports,
occupied batch/report-loss refusal, manual-event filtering and repeated SIGTERM
and SIGINT. Child liveness is checked before fixture cleanup. The wrapper emits
repository-owned E2E records and retains diagnostics. No mock node or Git engine
participates. This does not change source-head watcher behavior.

Tests in `trusted_merge_dispatch` execute the real node and host processes across
SHA-1/SHA-256, merge/squash, correct and excluded filters, malformed late definitions,
corrupt and stale candidate pins, fresh-process replay refusal, failed independent
jobs, cumulative output and artifact limits. Existing `trusted_merge_workflow`
remains the single-run regression suite. These checks do not establish hostile
isolation, automatic synthetic-merge watching, or completion of the entire CI
product-loop bead. No new dependency, runtime, Git fallback or unsafe code is added.
