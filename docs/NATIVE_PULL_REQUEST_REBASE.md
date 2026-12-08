# Native pull-request rebase-and-merge

The bounded native PR workflow can prepare, inspect, review and land a linear
rebased series. It implements the rebase-and-merge method in comprehensive-plan
§25.7 through the existing repository authority, not a source-branch rewrite
followed by a separate PR close.

## What publishes

An exact existing open PR supplies its original source and target branches,
tips, content version and policy epoch. Preparation replays the explicitly
selected source suffix `(upstream, source]` onto the target. The supplied
upstream must also be an ancestor of the target. The native planner preserves
each original author header, message and encoding, and uses the explicitly
supplied committer and timestamp. Original signatures are not copied to
rewritten bytes.

For an exact idle queue head, the native
`OneNode::prepare_queue_head_rebase_bundle_in` API binds this preparation to the
queue number/version, first entry and the same authenticated PR/ref/policy
observation. Its `with_profile` variant supports path or exact-rename replay.
The [trusted queue workflow watcher](NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md) can
prepare and inspect the complete series, publish it on a fixed CI branch,
execute its canonical workflow files, report checks and land the original tested
candidate through native queue admission. Replay uses an explicit fixed upstream,
committer, timestamp and empty-commit policy. The watcher retains every actual
rewritten parent/tree/body digest with its original bundle and revalidates them
before first execution after recovery. Automatic rebase selection is currently
limited to queue heads; fixed-PR and PR-collection watchers reject that mode.

The artifact names the **target** branch and has the target tip as its sole
bundle prerequisite. Preparing and inspecting it stage no objects, acquire no
publication seal and move neither branch. Landing advances only the target,
records the PR's native merge event and enqueues its delivery obligation in one
RCR and one successful predecessor-head CAS. The source branch remains at its
original tip.

`NativeMergeMethod::Rebase` is explicitly sealed as `merge.method=rebase/v1`.
Existing merge-commit, squash and fast-forward seals retain their bytes. The
same principal/key cannot select a different method or different reviewed
coordinates. Known terminal results retain the existing recovery behavior:
an identical retry can recover after later branch changes or restart without
re-reading a discarded candidate bundle. An uncertain return is not evidence
of non-commit.

## Prepare and inspect

Obtain the positive PR version, branch names and tips using `fg pr show` and
the current policy epoch using `fg pr reviews`. Pass these inspected values
explicitly; preparation refuses if they no longer describe the same current
subject. For example, with the named shell variables set to those values:

```bash
fg pr prepare-rebase "$STORAGE" "$TENANT" "$REPOSITORY" "$PR" "$BUNDLE" \
  --trusted-local --profile path-v1 --expected-version "$VERSION" \
  --source-ref "$SOURCE_REF" --expected-source "$SOURCE_TIP" \
  --target-ref "$TARGET_REF" --expected-target "$TARGET_TIP" \
  --policy-epoch "$POLICY_EPOCH" --upstream "$BASE" \
  --committer 'Maintainer <maintainer@example.invalid>' --timestamp "$TIMESTAMP" \
  --empty stop

fg pr inspect-rebase "$STORAGE" "$TENANT" "$REPOSITORY" "$PR" "$BUNDLE" \
  --trusted-local --expected-version "$VERSION" \
  --source-ref "$SOURCE_REF" --expected-source "$SOURCE_TIP" \
  --target-ref "$TARGET_REF" --expected-target "$TARGET_TIP" \
  --policy-epoch "$POLICY_EPOCH" --upstream "$BASE" --candidate "$CANDIDATE"
```

Preparation returns the candidate ID and original-to-rewritten step mapping.
Its destination must not already exist; output uses the existing no-clobber
bundle publisher after explicit node shutdown. `--source-ref-hex` and
`--target-ref-hex` preserve non-UTF-8 branch names.

Preparation and resolution optionally accept
`--merge-profile exact-renames-v1`. This follows unique exact-content moves of
regular files while replaying edits onto the target, including an executable
mode change at the moved destination. The accumulated result of each replay is
the next step's parent, so later source edits follow the same moved file. The
default remains `path-merge-v1`; selecting that value explicitly has the same
construction behavior. Ambiguous correspondences, divergent destinations,
rename/delete and unsupported type or attribute interactions remain typed
refusals. This is exact identity matching, not similarity-based rename detection.
The existing finite preparation limits apply to correspondence discovery and
resolution together; CLI callers can tighten `--max-tree-entries` as well as the
existing commit, edge and output limits.

The envelope still uses `--profile path-v1`. An explicit merge algorithm appears
as `merge_profile` on every preparation receipt, including conflict and empty
stops. Omission retains the previous receipt shape. Retain and repeat the exact
selection when resolving a stopped preparation; changing it reconstructs a
different merge and cannot adopt the earlier choices implicitly. Inspection,
review and publication consume the actual candidate bytes and accept no such
algorithm selector.

Inspection independently validates the complete bundle and returns exact
native commit bodies, the old-source-to-candidate comparison and every
parent-to-child comparison in chronological order. A temporary change that is
removed by a later rewritten commit therefore remains visible. Path filters
and merge-base comparison mode are not supported by this inspection profile.
All comparisons share one finite review budget; truncated results do not
become a complete inspection receipt.

## Resolve original-commit conflicts

`fg pr resolve-rebase` reconstructs the entire original source suffix with
explicit conflict choices. Supply the same exact subject, `path-v1` profile,
optional merge profile, upstream, committer, timestamp, empty policy and bounds as preparation, plus
`--expected-head` set to the stopped preparation's `snapshot_token`. At least
one original-commit recipe is required:

```text
--resolve ORIGINAL_OID:PATH_HEX:base|ours|theirs|delete
--resolve-file ORIGINAL_OID:PATH_HEX:100644|100755:LOCAL_FILE
```

Repeat these options for every conflict being resolved. `ours` is the accumulated
rebased tree, `theirs` is the original commit being replayed, and `base` is that
original commit's parent. Paths are exact Git bytes. A provisional rewritten ID
or step number cannot replace the original commit ID. File choices use the
existing bounded local-file reader; target-bundle output remains no-clobber.

Resolving an early conflict can reveal a later one. A stopped result exits with
status 3, includes the original-bound consumed `resolution_decisions`, and
creates no partial candidate. Retain earlier choices and add the next original
commit's choices to reconstruct again from the same snapshot. A complete result
exits with status 0, consumes every supplied recipe and has
`resolution_profile=original-commit-path-v1`. An unrelated authority publication
also invalidates the pin; obtain a fresh stopped preparation instead of silently
updating its head. The source branch and original author/message bytes remain
unchanged throughout preparation and resolution.

The native entry point is
`OneNode::prepare_resolved_pull_request_rebase_bundle_in`. It requires a typed
authority head and returns the ordinary prepared PR rebase bundle together with
`Vec<RebaseResolvedStep>`. It validates the current open PR, policy and both tips
at that head before invoking the shared source-rebase resolution engine.
Publication still requires complete native inspection and ordinary protection.
The additive `prepare_pull_request_rebase_bundle_with_profile_in` and
`prepare_resolved_pull_request_rebase_bundle_with_profile_in` methods take a
final `ReplayProfile` argument. The original methods retain their path behavior.

## Review and land

Use the existing exact-candidate review command with `--method rebase`:

```text
fg pr review ... --method rebase ...
fg merge apply-reviewed ... --method rebase ...
```

Run those commands with `--help` for their complete principal, original retry
key, PR subject, review-stream version, policy epoch and reviewer arguments.
`fg merge apply --method rebase` is also available and still enforces canonical
repository protection. Neither command invents an approval or bypasses required
checks, reviewer quorums, author exclusion or current ref policy. Preparation
and inspection receipts are not write authorization.

Review submission uses `admit_rebase_candidate_review_durable_in`, which
inspects every commit before storing the existing exact-candidate vote. The
vote remains bound to the original PR subject, common base and actual final
candidate ID. That ID commits to the entire ordered parent chain; it does not
merely identify a final tree. Withdrawal and immutable historical vote recovery
keep their existing semantics.

Path-specific protection uses the union of changes across **every** rewritten
commit. Adding a protected path and removing it later still selects its review
rule. A private series-proof marker prevents another projection from replacing
this witness with only a final-tree comparison.

## Boundaries and refusal behavior

- Both the original suffix and rewritten candidate series contain 1–256
  single-parent commits. A narrower caller limit remains effective. Native
  preparation clamps the generic preparation allowance to this series ceiling.
- Candidate commit bodies have a cumulative 16 MiB ceiling. Existing aggregate
  object, tree, edge, byte, output, policy and request-lifetime limits also apply.
  Each intermediate tree is validated, even when a candidate commit was already
  present in the selected closure.
- The original common base and both branch tips must belong to the selected
  canonical history. Original-source history is unavailable as an implicit
  external delta base: bundle unpacking and coverage first prove target-only
  prerequisites before source bytes become available for review.
- Merge commits in the original suffix or rewritten chain refuse. A conflict
  or a newly empty change under `--empty stop` returns a stopped preparation and
  no bundle. `drop` omits newly empty steps; `keep` retains them. An entirely
  dropped series refuses instead of claiming a merge with no target movement.
- Current PR, source, target, policy, checks and reviews are revalidated during
  admission and CAS replanning. Stale input is not silently refreshed.
- Queue-required branches continue to refuse direct PR publication. The
  trusted-local `fg queue land-rebase` command and separately authorized
  `POST /api/v1/queues/{number}/land-rebase` HTTP endpoint and operator-bound
  `frankengit_queue_land_rebase` MCP tool can publish the same inspected series
  for the exact queue head with its original queue, PR, ref and policy guards.
  HTTP requires `queues-land`, the queue-landings deployment switch and the
  target ref write ceiling. MCP requires its independent `--allow-queue-landings`
  grant and keeps the 24 KiB inline bundle ceiling. Preparation, inspection,
  review and rebase-candidate workflow checks remain the same; see
  [queue-head rebase landing](NATIVE_MERGE_QUEUE.md#prepare-and-land-a-complete-rebased-series).

The delivered clients include the trusted-local CLI/native APIs and the
authenticated HTTP workflow. The PR browser offers **Rebase and merge** with an
explicit upstream and empty-commit policy. It prepares the candidate, sends the
entire bundle through the separate series inspector, verifies each returned
native commit identity and parent chain, and displays every intermediate change.
Original authors/messages are displayed from those exact commit bytes. Display
clipping is explicit; the complete bounded inspection remains downloadable.
Imported candidate receipts always undergo native reinspection, and an uncertain
review or merge retains the original method, command, bundle and recovery key.

For rebases, **File matching → Follow exact file renames** selects
`exact-renames-v1`. The default **Match unchanged file paths** preserves the
original request shape. The selected behavior travels with every retained
original-commit resolution, including multipart replacement files. The browser
requires the preparation response to echo an explicit selection exactly before
inspecting a candidate or opening a conflict editor. Changing file matching
clears the candidate and accumulated resolution recipes while preserving the
selected PR and its pinned tips. Inspection, review and publication continue to
bind the actual bundle and complete series; they do not take a merge selector.

HTTP uses `prepare-rebase`, `resolve-rebase` and `inspect-rebase` under
`/api/v1/pulls/{number}/`. All require Git-read and PR-read on the same token.
The existing review and merge endpoints require their existing write grants and
explicit `method=rebase`; merging also enforces the target-ref write ceiling.
The [preparation](HTTP_CANDIDATE_PREPARATION_API.md),
[original-commit resolution](HTTP_PULL_REBASE_RESOLUTION_API.md),
[inspection](HTTP_CANDIDATE_INSPECTION_API.md), and
[review/merge](HTTP_REVIEW_MERGE_API.md) guides specify exact fields and receipts.
HTTP preparation and resolution accept optional `merge_profile` with the closed
values `path-merge-v1` and `exact-renames-v1`, and echo an explicit selection in
the preparation metadata. A conflicted original
commit opens the explicit resolution editor: **Original parent** selects base,
**Current rebased parent** selects ours, and **Original commit** selects theirs.
Deletion and exact regular/executable replacement files are also available.
Later conflicts retain the earlier original-commit recipes and the same
authority snapshot; every request reconstructs the complete suffix. A stopped
prefix grants no review or publication controls. A complete result must pass
separate whole-series inspection before either action becomes available.

The browser limits replacement files to 1 MiB each, with 128 choices and 16 MiB
of decoded path/file bytes across all retained recipes. It retains its 16 MiB
bundle and 8 MiB inspection-response limits, and uses one cumulative display
budget across the series. A newly empty stop requires an explicit new
preparation with the intended empty policy. This does not widen the service's
loopback deployment or credential model.

[Required rebase-candidate checks](TRUSTED_REBASE_WORKFLOW.md) connect an already
prepared series to `fg workflow run-rebase-candidate` and `fg workflow
publish-candidate --method rebase`. Execution verifies all intermediate object
closures; retained completed jobs can satisfy configured protected-merge checks
for the exact PR subject and bundle without creating a CI ref.

MCP clients use `frankengit_source_candidate` with
`operation: "prepare_pull_rebase"`, `"resolve_pull_rebase"` or
`"inspect_pull_rebase"`. Resolution requires `expected_head` and original-bound
`resolutions: [{original, paths: [{path_hex, choice, mode?, bytes_hex_chunks?}]}]`.
The MCP resolution profile admits at most 64 total paths and 24 KiB of decoded
paths plus replacement bytes. Preparation and resolution accept the same
optional `merge_profile` selection; inspection rejects it. These operations
require ordinary source-read and PR-read grants together and return separate explicit
inspection, review and publication arguments. The existing review and merge
tools accept `method: "rebase"` with their existing write grants; preparation
does not grant either permission. The MCP profile deliberately caps bundles
at 24 KiB and applies its smaller aggregate reply and inspection limits. See
[MCP preparation](MCP_PULL_CANDIDATES.md),
[MCP inspection](MCP_PULL_INSPECTION.md), and
[MCP writes](MCP_PULL_REQUEST_WRITES.md) for schemas and recovery behavior.
Sponsored read-only agent credentials cannot invoke these operations.
For a queue-required target, use the separate
[`frankengit_queue_land_rebase` handoff](MCP_QUEUE_CANDIDATES.md#land-a-complete-rebase-series)
with the exact observed queue head and its queue version. PR preparation does
not implicitly select, reserve or refresh that queue.

The dedicated rebase planner constructs the replay; publication validates the
independently reviewed series, its content, topology and original ancestry.
Publication does not claim to reproduce an arbitrary supplied author's replay
algorithm, resolve conflicts automatically, preserve merge topology, or meet
an unexecuted Git differential or performance target.

## Ownership and verification

This extends the existing PR workflow owner
`frankengit-root-doctrine-x2mv.4.20`, native admission and publication primitives
`PUB-001`/`PUB-002`. It adds no authority store, event codec, dependency or registry
claim promotion. The original bead's remaining acceptance and ownership are
unchanged.

Regressions live in `fgit-admission/tests/native_rebase_merge.rs`,
`fgit-node/tests/native_rebase_merge.rs` (including its queue-head child tests),
`fgit-node/tests/native_pull_rebase_http.rs`, the path-review verifier tests,
`fgit-node/tests/queue_landing_http/rebase.rs`,
CLI parser/receipt tests and `tests/browser/pulls-rebase.test.mjs`. They
distinguish native validators, file-backed TCP integration and browser
protocol/DOM peers; authored tests alone do not qualify an executed native gate.
