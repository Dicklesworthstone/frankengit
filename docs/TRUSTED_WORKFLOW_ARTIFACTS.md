# Retained outputs and logs from trusted workflows

`fg workflow run`, `dispatch`, `run-candidate`, `run-merge-candidate`,
`dispatch-merge-candidate` and `watch` can retain explicitly selected output files
and opt-in step logs through the existing immutable `LocalArtifactStore`.
The runner copies and verifies selected files after the job's processes have
settled and before its private TreeFS workspace is closed. Logs preserve the
runner's already bounded stdout/stderr bytes during job finalization. A completed
report includes exact artifact IDs that can be inspected or exported after the
workspaces and producing node are gone.

This is the trusted local script execution profile. Review every script and
protect the run parent, artifact root and their ancestors against replacement;
scripts still run with the host user's privileges. Artifact custody provides
verified immutable bytes and bound producing-attempt provenance. The recorded
capsule and check IDs do not authorize a cache hit, skip execution, or independently
attest that a job succeeded. Explicit artifact-input selectors can deliver verified
copies to successful producers' direct dependent jobs in the same attempt.
Separate retained-input selectors can deliver an exactly pinned earlier output
to a later workflow. Every consumer still executes its own scripts and checks.

## Select the producing workflow, expanded job and file

For a trusted `ci/build.yml` whose `build` job writes `dist/program`:

```sh
# These are operator-supplied paths and the existing node's scope identities.
mkdir -m 700 -- "$RUN_PARENT" "$ARTIFACT_ROOT"
frankengit workflow run "$NODE" "$TENANT_ID" "$REPOSITORY_ID" refs/heads/main \
  --trusted-local --workflow ci/build.yml --input ci --input src \
  --run-parent "$RUN_PARENT" --run-id 95c2b893f2af47cba2f89bdd9ec9e220 \
  --artifact-root "$ARTIFACT_ROOT" \
  --artifact ci/build.yml:build:dist/program
```

The root must already be an absolute, nonsymlink, private directory with mode
`0700`. Each repeated `--artifact` names exactly
`workflow-path:expanded-job-id:relative-output-path`; selectors are not globs.
A matrix expansion uses IDs such as `build__matrix_007`. Jobs must exist in the
compiled selected workflow. Use `--artifact-hex` for raw-byte or colon-containing
paths: its syntax is `workflow-path-hex:job-id:output-path-hex`, with the job ID
still literal. Paths use the same bounded TreeFS path policy as native sources.
They cannot be absolute, contain traversal, or name the workspace ownership
marker.

Select up to 64 distinct files. Each path is at most 4096 bytes; workflow and
output path bytes across all selectors are at most 64 KiB. Defaults are 16 MiB
per payload and 64 MiB of combined raw file/log payloads per invocation. Configure these with
`--max-artifact-mib 1..64` and `--max-artifact-total-mib 1..512`. Zero-length
regular files are valid. Provenance is bounded separately to 1 MiB per producing
job, with at most 64 selected jobs. These limits bound this collection operation;
an operator-managed filesystem quota is still needed for total retained data.

The same options work with `fg workflow dispatch`. Its exact source head/commit
pins, workflow-directory selection, event matching and input-prefix flags remain
mandatory as described in `TRUSTED_WORKFLOW_CHECK_AUTOMATION.md`. Every artifact
selector must name an event-selected workflow and an expanded job in that graph.
The whole contract is checked before reserving the batch or starting a child.
The total output allowance is shared by every workflow in the dispatch; it is
not reset for each child.

Capture is opt-in: calls without a contract keep their original attempt identity
and result fields. Candidate modes use the same file validation, custody and
job-settlement code, not an alternate artifact store or publication path.

## Retain stdout and stderr, including failed steps

Use the valueless `--artifact-logs` flag with the private artifact root to retain
logs without selecting any output files:

```sh
frankengit workflow run "$NODE" "$TENANT_ID" "$REPOSITORY_ID" refs/heads/main \
  --trusted-local --workflow ci/build.yml --input ci --input src \
  --run-parent "$RUN_PARENT" --run-id "$RUN_ID" \
  --artifact-root "$ARTIFACT_ROOT" --artifact-logs
```

This captures stdout and stderr separately for every recorded step in each
selected workflow job. It includes observations from failed, cancelled,
timed-out and output-limited steps. A job with no executed steps produces no log
receipt. An executed step's empty stream is retained as an empty payload.
`--artifact` and `--artifact-hex` remain optional and can be combined with logs;
`--artifact-input` still requires an explicitly selected producer output file.
The same flag works with dispatch, both candidate execution commands, merge
candidate dispatch, and push/PR watch executions.

The retained bytes are exactly the bounded binary bytes already captured by the
runner. They are not decoded, redacted, reconstructed from shell commands or read
from files in the workspace. Default execution limits remain 256 KiB per stream
and 16 MiB across captured output; artifact retention does not increase them.
`output_complete` preserves the runner's completeness observation for that step's
combined capture; the same value accompanies both streams. A false value means
the retained payload must not be treated as the full process stream.

Files and logs share `--max-artifact-mib` and `--max-artifact-total-mib`; retaining
logs consumes the same cumulative allowance as selected output files. A dispatch
shares that allowance across its children. Separate artifact-input delivery
budgets are unchanged. `--artifact-logs` is part of the immutable attempt and
batch capture contract, so it cannot be silently enabled on a previously reserved
run. Omitting it preserves the existing file-only contract and report fields.

Reports use a separate `artifact_logs` array. Each entry names the exact expanded
job with `job_id_hex`, its immutable `manifest_id_sha256`, the
`observed_job_outcome`, and a `logs` array containing each retained step stream:

| Field | Meaning |
|---|---|
| `step_index`, `step_name_hex`, `script_sha256` | The recorded step's position, optional exact name (`null` when unnamed) and script commitment. |
| `stream` | `stdout` or `stderr`; each is a separate immutable payload. |
| `observed_step_outcome`, `exit_code` | The runner's observed step result and optional process exit code. |
| `output_complete` | Whether the runner reported complete captured output for the step. |
| `artifact_id_sha256` | Exact log identity used for inspect, export, HTTP or MCP reads. |
| `payload_sha256`, `payload_bytes` | Digest and length of the retained raw bytes. |

Each producing job also receives a synced, create-only `job-NNN-logs.json` receipt
that links its immutable log provenance manifest. The receipt preserves custody
independently of a later workflow report write. The manifest binds the exact
attempt, workflow, job, executed source and per-step observations, including
unpublished candidate provenance when relevant. Logs use `BuildLog` payloads;
log manifests use `Provenance` and the same `trusted-workflow-local-owner` scope.

`observed_job_outcome` records the job outcome before log custody settlement; the
final report and journal still own the result if a later custody or cleanup
operation fails. Log custody can preserve these owned observations even when
unproved containment requires retaining the original workspace; it never reopens
live process captures or workspace paths. All jobs in one workflow share a separate, cumulative 30-second allowance for
log finalization after job close. Execution cancellation does not skip this drain
of already captured bytes, and it never permits another step to run. A custody
failure prevents an otherwise successful job from reporting success; existing
failed or stopped results remain non-successful. The log ID, manifest and receipt
do not grant check publication or cache reuse. Logs may contain
secrets printed by trusted scripts; artifact-read access exposes these raw bytes
under the same repository-incarnation grant as other workflow artifacts.

## Retain an unpublished candidate's build output

```sh
frankengit workflow run-candidate "$NODE" "$TENANT_ID" "$REPOSITORY_ID" refs/heads/main \
  --trusted-local --workflow ci/build.yml --input ci --input src \
  --expected-commit "$BASE_COMMIT" --candidate-commit "$CANDIDATE_COMMIT" \
  --bundle "$CANDIDATE_BUNDLE" --run-parent "$RUN_PARENT" --run-id "$RUN_ID" \
  --artifact-root "$ARTIFACT_ROOT" --artifact ci/build.yml:build:dist/program
```

The candidate's workflow and input tree, not the base script, produce these
bytes. The native bundle, exact base and candidate, current ref, optional head
and output contract are checked before an attempt starts. Each output manifest
records `input_kind: "unpublished_candidate"`, actual executed commit/tree and
bundle SHA-256 separately from canonical base head/RCR/commit/tree. Capture
neither imports the candidate objects nor creates a temporary reference.

The same output options work with `fg workflow run-merge-candidate`; its exact
source/target tips, common base, ordered parents and bundle prerequisites remain
mandatory. Provenance records both parents and the actual merged candidate.
All selectors must name the one selected workflow and existing expanded jobs.
See `TRUSTED_CANDIDATE_WORKFLOW_CLI.md` and `TRUSTED_MERGE_WORKFLOW_CLI.md` for
candidate input flags and their trust boundary.

After job cleanup, use the ordinary artifact inspect/export commands below.
Neither the candidate bundle nor the original import directory is needed to
export retained bytes. `fg workflow recover` reads the unchanged attempt marker
and journal, including the output contract, without executing the workflow.
An occupied run ID still refuses execution. Artifact custody and offline
recovery never promote a candidate observation into a canonical green check.

## Pass verified outputs to dependent jobs

A consumer can explicitly receive a captured output from a successful direct
dependency in the same workflow attempt. Its source workspace remains fresh.
The output is copied into the reserved `.fgit-artifacts/` directory before the
consumer's first script starts:

```yaml
name: build and test
on: push
jobs:
  build:
    runs-on: fgit-trusted-local
    steps:
      - run: mkdir -p dist; printf 'built payload' > dist/result
  test:
    runs-on: fgit-trusted-local
    needs: build
    steps:
      - run: test "$(cat .fgit-artifacts/build/result)" = 'built payload'
```

Run this reviewed workflow with both the output selection and delivery selection:

```sh
frankengit workflow run "$NODE" "$TENANT_ID" "$REPOSITORY_ID" refs/heads/main \
  --trusted-local --workflow ci/build.yml --input ci --input src \
  --run-parent "$RUN_PARENT" --run-id "$RUN_ID" \
  --artifact-root "$ARTIFACT_ROOT" \
  --artifact ci/build.yml:build:dist/result \
  --artifact-input ci/build.yml:test:build:dist/result:build/result
```

Each repeated `--artifact-input` contains
`workflow:consumer:producer:output:destination`. The destination is relative to
`.fgit-artifacts/`, so `build/result` becomes
`.fgit-artifacts/build/result`. For arbitrary byte paths or paths containing a
colon, use `--artifact-input-hex` with
`workflow-hex:consumer:producer:output-hex:destination-hex`. Expanded job IDs
remain literal, including matrix expansion suffixes.

The producer output must also appear in `--artifact` or `--artifact-hex`.
Consumer and producer must exist in the selected workflow, and the consumer's
`needs` must directly name that producer. An indirect dependency does not grant
delivery. Every workflow, output selector and consumer edge is validated before
any attempt or dispatch batch is reserved. The same flags work with dispatch
and both candidate modes; candidate manifests retain their exact unpublished
input provenance.

`--artifact-input` delivery requires the producer's completed successful job observation and the
output custody receipt from this attempt. Retained files from another run,
failed-producer diagnostic outputs, or a guessed artifact ID cannot satisfy it.
Before each consumer opens, the node reconstructs and verifies the producer's
exact immutable manifest, then verifies the full stored payload's scope,
identity, length and digest. A corrupt or substituted payload or manifest refuses
that consumer before any script starts. The producer workspace may already have
been removed.

Each consumer receives a separate regular file with the captured executable
mode. Editing a delivered file affects only that workspace; later consumers
receive newly verified copies from immutable storage. Destinations in one
consumer cannot be equal or nested under one another. Absolute paths, traversal
and the workspace ownership marker are rejected. A selected source entry under
`.fgit-artifacts` refuses preflight; the check uses the authorized selected source
manifest and does not inspect unrelated repository paths.

Delivery has its own cumulative payload allowance, separate from capture.
`--max-artifact-input-total-mib 1..512` configures it; the default is 64 MiB.
Every consumer copy counts, even when several consumers use the same immutable
object. Dispatch shares one allowance across all selected workflows. A charged
delivery is not refunded if a later verification or preparation step refuses.
There are at most 64 delivery selections, with destinations at most 4000 bytes,
and combined capture/delivery path bytes at most 64 KiB. The existing sparse
workspace bounds also apply: each delivered file is at most 16 MiB, and selected
source bytes plus all delivered bytes in one workspace are at most 64 MiB.
Increasing the capture limit does not increase these workspace limits.
All source replicas and delivered files together also stay within the existing
256 MiB and 100,000-entry aggregate materialization profile. Dispatch reserves
the complete batch's source allowance before the first delivery, so an earlier
consumer cannot consume capacity promised to a later workflow's source inputs.

The immutable input contract is included in attempt and dispatch identity.
Before materialization, a synced, create-only
`job-NNN-artifact-inputs.json` records `state: "verified_inputs_prepared"`,
the attempt digest, producer manifest and output IDs, destination, mode and
augmented workspace-plan digest. This prepared receipt alone does not assert
that the consumer started or succeeded. After its workspace materializes, the
run report's `artifact_inputs` array includes the actual delivered set. If that
consumer subsequently produces retained outputs, its output manifest embeds
this delivery receipt, preserving the build-to-test-to-package lineage.

Input staging is cleaned on success, failure and cancellation. A cancellation
or materialization failure cannot start the consumer's first script. Retained
workspaces verify supplemental bytes, modes and file identities on reopening.
Supplemental-input plans cannot import workspace edits as canonical Git source;
delivery adds no source-authoring capability. Calls without input selectors keep
their existing capture-only marker, report and manifest bytes.

## Use a retained output in a later workflow

A later test or packaging workflow can consume a selected output after the
producing workspace and run directory have been removed, including after the
node reopens. Select the original `manifest_id_sha256` from the producer's
`artifacts` entry and the exact output's `artifact_id_sha256`. Both identities
are mandatory. The output path must name that same entry in the original
manifest; it is not a filesystem path beneath the old run directory.

For an original `dist/program` output, a reviewed `ci/package.yml` workflow can
read `.fgit-artifacts/bin/program` using:

```sh
frankengit workflow run "$NODE" "$TENANT_ID" "$REPOSITORY_ID" refs/heads/main \
  --trusted-local --workflow ci/package.yml --input ci --input packaging \
  --run-parent "$RUN_PARENT" --run-id "$NEW_RUN_ID" \
  --artifact-root "$ARTIFACT_ROOT" \
  --artifact-retained-input "ci/package.yml:package:$PRODUCER_MANIFEST_ID:$OUTPUT_ARTIFACT_ID:dist/program:bin/program"
```

Each repeated `--artifact-retained-input` contains
`workflow:consumer:manifest-sha256:artifact-sha256:output:destination`.
The consumer is an exact expanded job ID in the newly selected workflow.
Both IDs must contain exactly 64 lowercase hexadecimal digits. For raw-byte or
colon-containing paths, `--artifact-retained-input-hex` accepts
`workflow-hex:consumer:manifest-sha256:artifact-sha256:output-hex:destination-hex`;
job IDs and SHA-256 identities remain literal. New output capture and log capture
are optional: a workflow may request retained inputs alone. The same selectors
work with directory dispatch, candidate runs, merge-candidate dispatch and watch
executions through their shared artifact configuration.

The existing artifact root must contain the original immutable objects in this
node's exact tenant, repository, incarnation and `trusted-workflow-local-owner`
scope. Before opening the consumer workspace, the node verifies the complete
stored manifest, its scope and identity metadata, the original capture selection,
the selected output path and identity, and the payload's full length and digest.
The original source RCR, native object format and executable mode must agree with
the immutable provenance. A copied foreign-scope container, substituted output,
changed payload, malformed manifest or missing object refuses the consumer
before its first script. No fallback reads an old workspace or searches for a
similarly named output.

This is explicit input custody selected by the trusted local operator. A retained
manifest records `job_success_asserted: false`; the operator may deliberately
select a diagnostic output from a failed producer. Delivery therefore does not
require or imply that the original job succeeded. A same-attempt dependency
selected with `--artifact-input` retains its separate successful-producer and
direct-`needs` requirements. Both kinds can appear in one configuration. Every
consumer executes normally, and canonical check publication uses its ordinary
completed execution evidence. No BuildInputCapsule cache hit or skipped check is
created.

The two kinds share the existing 64-input count, 64 KiB aggregate path allowance,
destination collision rules, per-file and workspace bounds, and
`--max-artifact-input-total-mib` allowance. Every delivered copy is charged, even
when multiple consumers select the same immutable payload. All children in one
dispatch share this allowance. Each verified provenance read is bounded to
1 MiB; it does not increase the payload or workspace limits. All selected
workflows and consumer jobs are validated before reserving an attempt or batch.
No selected source entry may occupy `.fgit-artifacts/`.

The immutable attempt and dispatch contract add `retained_input_delivery`,
including both original IDs, output and destination paths, consumer, and shared
delivery budget. Existing contracts without retained selectors keep their
original bytes. The synced `job-NNN-artifact-inputs.json` and the report's
`artifact_inputs` entries retain the original manifest and payload identities.
A prior-run entry also includes `retained_producer`: original run ID, attempt
digest, workflow path, complete source RCR and executed commit, with
`producer_success_asserted: false`. Any new captured output embeds this input
receipt in its own provenance. This preserves the build-to-test-to-package
lineage without presenting the producer as a newly executed job.

Each consumer receives a separate verified copy with the recorded executable
mode. Editing one copy cannot change the stored payload or a later consumer's
copy. Cancellation before preparation prevents execution; input staging is
cleaned on both success and refusal. An occupied run ID refuses both an identical
retry and a changed retained-input contract, preserving the original marker and
report for inspection.


## What is retained

Capture adds an `artifact_contract` to the immutable attempt. Successfully
retained selected files appear in the run report's `artifacts` array, separately
from `artifact_logs`. Each file-producing job's array member contains a
`job_id_hex`, a `manifest_id_sha256` and output entries with:

| Field | Meaning |
|---|---|
| `path_hex` | Exact relative path in the producing job's workspace. |
| `artifact_id_sha256` | Immutable identity used for inspect/export. |
| `payload_sha256` | SHA-256 of the raw payload bytes. |
| `payload_bytes` | Exact payload length. |
| `executable` | Whether the captured regular file was executable. |

The immutable provenance manifest binds the full producing attempt identity,
its SHA-256, tenant/repository/incarnation, canonical source head/RCR/commit/tree,
source ref, workflow path/blob, graph and source commitments, run ID, declared
inputs, output contract and exact expanded job. It lists the retained output IDs
and raw digests. The complete algorithm-qualified source RCR is always present
in provenance; the optional payload identity RCR field is populated only when
its digest is compatible with the existing store's SHA-256 profile.

The manifest explicitly records `cache_reuse_authorized: false` and
`job_success_asserted: false`. Current manifests include `build_input_capsule_id`
and `check_receipt_id`. These identify local records and cannot establish
process isolation, denied network access or measured resource consumption.
Files may come from a contained job whose command failed, so a manifest alone
does not claim success. The final workflow report and existing durable job
journal own execution outcomes and later explicit check publication.

Each job also leaves a synced, create-only `job-NNN-artifacts.json` receipt in
its attempt directory. That receipt links the full immutable provenance manifest
only after all selected payloads and the manifest itself have been stored and
verified. It precedes the durable successful job observation. Raw staging files
are removed after each verified store operation; ordinary cleanup removes the
workspace even when collection refuses.

## Inspect or export after cleanup

The existing workflow-watch operator also has a remote download command. It
requires a separately retained private `job-NNN-artifacts.json` receipt and
independently selected endpoint and scope; it needs no server filesystem root
or local `fg` executable. Put this input in a private JSON file, replacing all
placeholder IDs and selecting the exact job/path bytes from the receipt:

```json
{
  "endpoint": "https://forge.example/team/repo.git",
  "scope": {
    "tenant_id": "11111111111111111111111111111111",
    "repository_id": "22222222222222222222222222222222",
    "repository_incarnation_id": "33333333333333333333333333333333",
    "trust_domain": "trusted-workflow-local-owner"
  },
  "job_id_hex": "6275696c64",
  "path_hex": "646973742f726573756c74"
}
```

```sh
node scripts/fg_workflow_watch.mjs artifact-download \
  --input /private/operator/selected-output.json \
  --receipt /private/operator/job-000-artifacts.json \
  --token-file /private/operator/artifact-token \
  --output /private/operator/downloaded-output
```

Input, receipt and token must be owned private regular files in owned nonsymlink
`0700` directories. The output parent must already have the same protection;
the destination must be new. The token is exactly 64 lowercase hex characters,
optionally followed by one LF. It must carry the independently provisioned
`artifact-read` grant, which authorizes the complete selected custody namespace,
including hidden-ref outputs. A source/Git grant does not substitute for it.

The command selects the receipt's exact job and raw path, rejects ambiguous
outputs and compares its producer scope with the separately supplied scope.
It fetches metadata by **artifact ID**, checks scope, kind, digest and length,
then downloads the payload and verifies complete HTTP framing, exact byte count
and raw SHA-256 before synced create-only publication. Empty and arbitrary binary
payloads work. The file is private `0600`; the receipt's executable bit is never
applied and content is never executed. An existing or racing destination is
preserved.

For both files and logs, the HTTP metadata must agree with the receipt’s
build capsule and check receipt IDs. Older receipts with both IDs null or
both absent require null metadata for both. The producer’s qualified
`source_rcr` supplies `source_rcr_sha256` only for a SHA-256 source record.
Other digest algorithms require null in that slot, even for a digest of
the same length. A mismatch stops the download before the content request.
Offline verification has no server metadata to compare.

Only canonical HTTPS or numeric-loopback HTTP is accepted. TLS certificate and
hostname checks remain enabled; `--ca-file` may select an explicit private CA
bundle. `--timeout-ms 1..300000` bounds both network requests together (default
30000). Supplied options require nonempty values; omit an optional flag to use
its default. SIGINT/SIGTERM cancel outstanding reads. A refusal, corrupt/partial
response or cancellation before publication leaves no new destination. There is
no redirect, retry, alternate-ID or local-custody fallback. Once verified file
publication begins it completes through cleanup; a late stop or output/sync
failure cannot erase a visible file. Error output conservatively reports that
the destination may exist.

Use `artifact-verify` with the same private selector and receipt to check the
existing destination after a lost CLI reply:

```sh
node scripts/fg_workflow_watch.mjs artifact-verify \
  --input /private/operator/selection.json \
  --receipt /private/operator/job-000-artifacts.json \
  --output /private/operator/downloaded-file
```

Verification works offline and reads the owner-private `0600` file in bounded
blocks. It checks the exact length and SHA-256, confirms the opened file still
occupies the selected path, and emits a `workflow_artifact_verification` receipt.
The receipt reports a local byte match against the saved expectation. The same
command works with a selected log stream and preserves its observed completeness.

The saved receipt is an operator-selected expectation, not authenticated
provenance or proof that a job succeeded. This client verifies raw payload
bytes against that expectation; it does not reconstruct the native container
or verify its artifact/manifest identity independently. Downloading never
publishes a canonical check, authorizes cache reuse or enforces retention.
Diagnostic outputs from a failed job can be downloaded under the same rule.

To download a retained step stream, use the same `artifact-download` command
with its `job-NNN-logs.json` receipt. In the private input, replace `path_hex`
with `"step_index": 0` and `"stream": "stdout"` (or `"stderr"`). The exact
job, nonnegative integer step index and stream select one log; mixed file/log
selectors or receipt kinds refuse. The client requires consistent stdout/stderr
pairs in the receipt and matching `build_log` metadata before downloading.
It preserves arbitrary binary and empty stream bytes with the same scope,
length/digest, TLS, cancellation and create-only output rules as file downloads.
The reader bounds the compact decoded manifest to 1 MiB and reserves the fixed
native receipt envelope separately; neither bound authenticates its identity.

The result's `log_observation` copies the receipt's job/step outcome, exit code,
script commitment and `output_complete` flag. These are retained observations,
not authenticated execution. In particular, `output_complete: false` stays
false even after the complete **retained payload** is downloaded and verified;
the original process stream may have been truncated. A successful download of
failed, cancelled or output-limited logs never changes the job or publishes a
green check. Files without a log selector keep their original result fields.

Exit 0 means the verified file was published and its result written; exit 2 is a
refused input/response and exit 3 is cancellation/deadline or a local/output
failure whose destination may already be visible. `bash
scripts/verify_workflow_artifact_download.sh` runs the bounded client/CLI
contract tests with explicit HTTP peers. This is not native HTTP acceptance,
filesystem power-loss proof or the complete `verify.sh operator` lane.

The existing native artifact-custody campaign also drives this command with
actual producing-job receipts and the native HTTP listener, in both Git hash
formats. It checks expected bytes, independent scope, live revocation, corrupted
storage refusal/restoration and unchanged refs. Run it through
`scripts/e2e/suites/object-fabric/artifact_custody.sh` with a qualified current
`FG_BIN` and `NODE_BIN` matching `tests/node-version` (or that exact Node on
`PATH`). A mismatched Node refuses with exit 3 before native commands start.
The campaign requires the native artifact routes; a client-only test pass does
not satisfy it.

For authenticated remote inspection and downloads on Linux, the operator can
start `fg serve-http` with this existing `--artifact-root` and grant a separate
`artifact-read` credential. Use the result or saved receipt's exact output, log or
manifest ID. This explicitly grants the complete repository incarnation's fixed
workflow namespace, including hidden-ref outputs; ordinary Git/source grants
never imply it. See [Authenticated workflow artifact downloads](HTTP_WORKFLOW_ARTIFACTS.md)
for provisioning, metadata and binary routes, bounds and authority limits.

Use the producing run's exact tenant, repository and incarnation, together with
the fixed trust domain `trusted-workflow-local-owner`. Both payload and manifest
IDs use the same store and scope:

```sh
frankengit artifact inspect "$ARTIFACT_ROOT" "$TENANT_ID" "$REPOSITORY_ID" "$INCARNATION_ID" \
  --trusted-local --trust-domain trusted-workflow-local-owner \
  --id "$ARTIFACT_ID"

frankengit artifact export "$ARTIFACT_ROOT" "$TENANT_ID" "$REPOSITORY_ID" "$INCARNATION_ID" \
  --trusted-local --trust-domain trusted-workflow-local-owner \
  --id "$ARTIFACT_ID" --output "$EXPORT_PARENT/program"
```

The export parent must already exist with mode `0700`, and its destination must
not exist. Export verifies the whole retained payload before installing the new
file. Export the `manifest_id_sha256` in the same way to read its exact JSON
provenance. The raw file payload stores no executable filesystem mode; consumers
can review the report's executable flag before applying their own permissions.
See `NATIVE_ARTIFACT_COMMANDS.md` and `LOCAL_ARTIFACT_STORAGE.md` for the storage
identity, verification and no-overwrite rules.

Selected files use the existing `CiArtifact` payload kind; step stdout/stderr use
`BuildLog`; file and log manifests use `Provenance`. Their retention identity is `HotEphemeral` with 86400-second TTL
metadata. This feature does not automatically delete files or register retention
authority. Repeated exact payload custody verifies an existing immutable object;
it never skips the producing scripts or treats an object name as authorization.

## Failure, cancellation and recovery

Missing outputs, per-file or aggregate overflow, symlinks in any output path
component, hard links, directories and other nonregular files refuse capture.
Reads remain relative to the owned workspace descriptor, validate the ownership
marker and file identity, and poll cancellation between chunks. A poisoned or
truncated retained artifact refuses verified storage; it is never healed by
overwriting the immutable name.

A capture or storage failure makes the job non-successful before its durable
observation is saved. Dependent jobs skip; independent diagnostic jobs may
continue under the normal workflow policy. Cancellation and timeout keep their
non-green outcomes. Output reads never begin when process containment is
uncertain, and workspace settlement remains non-cancellable.

Completed raw payloads or a final receipt can remain if a later operation fails
or the process crashes. They are immutable custody observations, not evidence of
a completed job or permission to replay. A missing report is still unknown
execution progress. Retain the original attempt slot and inspect its receipt,
journal and any external effects with `fg workflow recover`; do not remove it
or change the run ID merely to repeat execution after a lost response.

The complete root, sorted selectors, limits and retention/trust profile are bound
into attempt and dispatch identity. Changing a contract cannot reuse an occupied
run or batch slot. Existing offline journal inspection authenticates the exact
marker bytes, including this contract.

## Implementation and validation

The node embedding API exposes `TrustedWorkflowArtifactConfig` and exact
`TrustedWorkflowArtifactSelection` values through
`run_trusted_workflow_with_artifacts_in` and
`dispatch_trusted_workflows_with_artifacts_in`. Candidate embeddings use
`run_trusted_candidate_workflow_with_artifacts_in` or
`run_trusted_merge_workflow_with_artifacts_in`. Existing entry points delegate
with no contract. `TrustedWorkflowRun.artifacts` and dispatch `runs()` expose
completed custody observations.

For delivery, construct exact `TrustedWorkflowArtifactInput` selectors and call
`TrustedWorkflowArtifactConfig::with_inputs` with the shared byte allowance.
`TrustedWorkflowRun.artifact_inputs` exposes the verified consumer receipts;
`TrustedWorkflowArtifactInputReceipt` binds each producer manifest/output to its
private destination. The runner uses its existing `JobInput` plan capability,
with no cache lookup, artifact-ID execution API or new source authority.

Focused tests cover real SHA-1/SHA-256 imports and child processes, binary and
executable outputs exported after workspace cleanup/reopen, exact provenance,
poisoned stored bytes, missing and unsafe files, refusal before successful
journal evidence, source stability, occupied-attempt contract changes, whole-batch
preflight and a shared dispatch byte budget. Runner and workspace tests cover
capture/cancellation/containment ordering and descriptor-relative refusal;
staging tests preserve cleanup responsibility after cancellation.

The dependent-input suite exercises real binary/executable fan-out after producer
cleanup in both native formats, downstream provenance, separate consumer copies,
poisoned producer payloads and manifests with intact twins, failed-producer
refusal, exact delivery budgets across consumers and dispatch children, early
cancellation, graph preflight and changed-contract refusal. Contract/parser tests
cover unsafe paths, overlapping destinations, bounded selectors and direct-edge
requirements. Retained-input reopen tests cover byte, mode and alias tampering.

```sh
cargo test --locked -p fgit-runner --lib workflow::settlement_tests
cargo test --locked -p fgit-runner --test sparse_workspace
cargo test --locked -p fgit-node --lib treefs_workspace::trusted_workflow::artifacts
cargo test --locked -p fgit-node --test trusted_workflow
cargo test --locked -p fgit-cli --bin fg workflow_command::
cargo test --locked -p fgit-node --test candidate_artifact_custody
cargo test --locked -p fgit-cli --test workflow_candidate_artifacts
```

These commands identify the focused checks, not a full-workspace release gate.
The candidate suite executes native SHA-1 and SHA-256 single-parent and merge
inputs, exports payload/provenance after reopen, checks actual changed candidate
scripts, and pairs missing/oversized/mismatched/cancelled cases with permitted
runs. The CLI suite invokes real `fg` processes for capture, retained export,
offline recovery and no-replay checks after original inputs move offline.
Source refs and authority generations must remain unchanged, and the candidate
commit must remain absent from admitted object storage. Run IDs, root paths and
artifact identities in these fixtures are test-local, not service configuration.
Broader BuildInputCapsule-based reuse, remote artifact authorization, canonical
retention management and hostile execution remain separate capabilities.
