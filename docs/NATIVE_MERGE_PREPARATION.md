# Native merge preparation

`fg merge prepare` constructs a native two-parent merge candidate by default
from two branches selected at one authenticated repository head. Select
`--method squash` for a one-parent candidate; see
[native squash merges](NATIVE_SQUASH_MERGES.md). `fg merge apply`
remains the separate operation that publishes an independently reviewed
candidate through the coupled Ref + Forge + Outbox transaction.

The production path uses FrankenGit's own object, merge, pack and authority
components. It does not invoke Git, run repository hooks or merge drivers, or
write a temporary mutable Git repository. This implementation adds no external
dependencies.

## Prepare an artifact

For an existing imported node with `main` and `topic` branches:

```bash
frankengit merge prepare ./fgit-data \
  11111111111111111111111111111111 \
  22222222222222222222222222222222 \
  refs/heads/main \
  ./candidate.bundle \
  --trusted-local \
  --profile path-v1 \
  --source-ref refs/heads/topic \
  --author 'Operator <operator@example.invalid>' \
  --timestamp 1788883200 \
  --message 'Merge topic into main' \
  > ./candidate-receipt.json
```

The author, timestamp and message are explicit reproducibility inputs. The
committer defaults to the supplied author; `--committer` selects a different
explicit identity. `--object-format sha1|sha256` selects the repository's native
hash format, defaulting to SHA-1. Both timestamps use UTC. Neither local Git configuration
nor the current wall clock supplies hidden metadata.

`--trusted-local` acknowledges the local operator's authority to read the
repository and create the artifact. It is not a remote authentication service
or a hostile-filesystem sandbox. Omitting `--profile` selects
`builtin-attributes-v1` (while `frankengit-merge-gitattributes-default-jom8r`
completes verification). Select `builtin-attributes-compact-v2` for built-in
`.gitattributes` rules with common prefix/suffix trimming, 4-byte compact
reachable-diagonal Myers traces (8,000,000 cells = 32 MB), and per-file /
whole-merge ceilings of 16 MiB per file (base, target, and source combined),
400,000 lines per diff pair, 100,000,000 per-file work steps, 64 MiB cumulative
text bytes, 200,000,000 cumulative work steps, and a 128 MiB process-wide
shared concurrent merge memory budget. Select `path-v1` for the legacy path
merge, `exact-renames-v1` for unique content-identical moves,
[`recursive-path-merge-v1`](NATIVE_RECURSIVE_MERGE.md) to combine multiple best
ancestors when their recursive comparison merges are clean, or
[`compact-path-merge-v1`](NATIVE_COMPACT_MERGE.md) for legacy compact path
merging. Legacy profile names keep their exact historical limits and tie-breaks
so sealed candidates remain reproducible. When a merge hits a size, work, or
shared-memory limit, the refusal stays distinct from a conflict and names the
file path as readable text, the limit, the observed size, and the remedy:
`merge locally and push`.

The target and source must be distinct fully qualified branch names. Missing
and hidden refs share one refusal, and caller visibility can only narrow the
authenticated repository policy. Every original object read must belong to
the selected authority history and reproduce its native identity and kind.

## What path-v1 does

The planner computes all best common ancestors using the existing bounded
commit-graph implementation. Exactly one base is required. Unrelated histories,
shallow or unavailable dependencies, cycles, malformed graph references and
multiple best bases are errors rather than reasons to choose an arbitrary base.

It recursively merges exact paths. A path changed on only one side takes that
change, including deletion. Identical changes are reused. Regular-file content
that changed on both sides uses the existing deterministic line merge, with
executable-bit changes evaluated independently. Directories use native Git
entry ordering; unchanged subtrees and files are referenced by identity rather
than materialized as new payloads.

With the default `merge-commit` method, the resulting commit has target-before
as its first parent and source as its second parent. A fast-forward-capable
input still creates an explicit candidate. Squash keeps only target-before as
its parent while using the same resulting tree. An already integrated source produces `already_up_to_date`, with no
candidate, bundle or repository mutation.

The profile is not Git `ort` equivalence. It does not infer renames, copy
relationships, directory renames, virtual merge bases, custom merge drivers,
filters or hooks. Rename operations are interpreted as their exact-path
add/delete changes. Divergent symlinks and gitlinks are not line-merged. NUL-
containing content requiring a two-sided merge is a binary conflict. When a
`.gitattributes` file in a participating directory or ancestor could affect a
required content merge, the planner reports `AttributesRequireDriver` rather
than executing a driver or pretending its semantics were applied. Unchanged
and one-sided content can still be reused without a content merge.

## Receipts and conflicts

A successful clean result writes one JSON object containing:

- the pinned source authority head and repository identity;
- source and target ref names as lossless hexadecimal bytes;
- `expected_source`, `expected_target`, `merge_base`, `candidate_commit` and
  `root_tree` as native Git identities;
- bundle path, byte count and constructed-object count;
- the selected `profile` (`"path-v1"` in the example), `outcome: "prepared"`, `node_closed: true`, and
  `published_to_repository: false`.

SHA-1 repositories produce a v2 Git bundle. SHA-256 repositories produce a v3
bundle with `object-format=sha256`. Both original branch tips are prerequisites, including for squash, so a
review repository must already have their reachable history. The artifact
contains the constructed objects, not a second copy of all unchanged history.

Conflicted results print `outcome: "conflicted"`, a merge base, and a bounded
array of raw path bytes, conflict kinds and base/ours/theirs native identities
and modes. They return a nonzero exit status. **No conflicted result carries a
candidate commit or a bundle, and conflict-marker bytes are never presented as
a clean merge.** Use the retained inputs for explicit resolution and review.

An already integrated source prints `outcome: "already_up_to_date"` and
`bundle_created: false`, returning success without creating the output path.

## Artifact and repository lifecycle

Preparation performs no seal, native-object staging, ref update, forge event
append or outbox transition. Generated objects remain in memory while the
candidate is independently checked by the production native merge validator.
That check re-hashes every object the candidate adds, checks the kind of each
already-selected object those reference, verifies ordered parents, and proves
common ancestry by an exact frontier traversal over selected commits. It does
not walk the already-selected history again; that was verified when it was
admitted (frankengit-lh8z).

The node is explicitly closed before the CLI publishes the artifact. A node
shutdown failure leaves no output bundle. The output destination must be absent;
existing files, symlinks and directories are never overwritten. A complete
same-directory temporary file is synchronized and published with a create-only
hard link. Filesystems that do not support that operation refuse rather than
falling back to an overwriting rename. Unix file creation is restricted to the
owner and the parent directory is synchronized after publication.

An error after the link becomes visible says that the complete artifact exists
but finalization was not fully acknowledged. Receipt-output errors also retain
that distinction. Neither error means the repository was changed: preparation
never attempted repository publication. Temporary-file cleanup failures retain
the temporary path and original error rather than hiding them.

## Review, then apply

Review the candidate independently. The preparation receipt identifies what to
review; it is not approval, verification of project tests, or permission for an
agent to approve its own changes. A review repository must have both prerequisite
histories before it can inspect all unchanged objects referenced by the bundle.

After review, supply the exact receipt coordinates explicitly to the existing
mutation command:

```bash
frankengit merge apply "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  refs/heads/main ./candidate.bundle \
  --trusted-local \
  --principal "$PRINCIPAL_ID" \
  --idempotency-key "$REVIEWED_ATTEMPT_KEY" \
  --source-ref refs/heads/topic \
  --expected-source "$EXPECTED_SOURCE" \
  --expected-target "$EXPECTED_TARGET" \
  --merge-base "$MERGE_BASE" \
  --expected-commit "$CANDIDATE_COMMIT" \
  --pull-request "$PULL_REQUEST_NUMBER" \
  --expected-version "$EXPECTED_AGGREGATE_VERSION"
```

The apply path reauthenticates current authority and independently validates
the reviewed bundle. If either branch moved, the earlier preparation does not
authorize overwriting it. Identical retries recover the original canonical
outcome. A version of zero explicitly creates a merge-receipt stream; it does
not invent earlier PR opening, review or approval events. See
[`MERGE_BUNDLE_COMMAND.md`](MERGE_BUNDLE_COMMAND.md) and the
[merge delivery contract](MERGE_FORGE_EVENT_DELIVERY_CONTRACT.md) for publication
and recovery semantics.

## Finite profile

The initial profile admits at most 4,096 ancestor commits, 16,384 graph edges,
100,000 cumulatively decoded tree entries, depth 64 and 4,096-byte paths.
The commit and edge ceilings count what merge-base discovery reads, not the
repository's total history. It reads the commits between both tips and their
best bases, plus the frontier that proves those bases best, so a long history
with a recent base fits. Committer dates only order that walk. Once a common
ancestor is established, its domination mark propagates immediately through
already-read parent edges without loading new objects. This retires obsolete
one-sided work even with equal or missing dates; it does not require a persisted
ancestry index or increase the commit/edge ceilings. Date-priority traversal
also services the oldest pending entry at least once every 64 selections, so
skewed or reversed timestamps cannot indefinitely starve the other side of a
recent-base query. The independent fixtures include 100,000-commit histories
with reversed and extreme hints, both tip orders, and exact read-budget twins.
Wide ancestry regions can still exhaust the ceiling; exhaustion returns the
typed limit, never a different base.
Two incomparable best bases are proved incomparable by reading their shared
history, so a
criss-cross pair over a long history refuses at the ceiling. Multiple bases
refuse under the original profiles. The explicit recursive profile charges
its initial and recursive graph queries against the same aggregate ceilings.
Admission revalidates only what the candidate adds above the
authority-selected closure, plus the already-selected objects it references
directly (frankengit-lh8z). The 100,000-object, 400,000-edge and 128 MiB
ceilings bound that work and the ancestry walk, not repository size. A merge
whose new trees reference more than those ceilings, for example one changing a
directory with more entries than that, still refuses with the typed budget.
It limits content merges to 64, each with a 1 MiB combined-input ceiling,
a separate 1 MiB output ceiling and explicit diff/merge work limits. There
are at most 128 reported conflicts, 10,000 constructed objects and 64 MiB
of constructed object bytes. The node's selected-source reads also have a
128 MiB cumulative byte ceiling and retain the node's per-object limit,
capped at 32 MiB. Runtime cancellation and finite request budgets remain
additional limits; none are silently extended.

Within each content comparison, one assembly allowance covers both diff edit
streams, every visit while collecting overlapping changes, and the edits kept
as conflict evidence. A large connected conflict therefore spends work for its
individual changes. Assembly consumes the existing edit streams directly and
borrows contiguous conflict ranges, avoiding a second complete hunk copy.
Each inner loop checks cancellation, and conflict-side bytes are checked against
the output limit before they are copied. The pairwise diff computations retain
their separate diff-work allowances. These checks can refuse a request that
previously overran its assembly allowance; completed results preserve the same
edit grouping, conflict ordering, source spans and candidate bytes.

These are acceptance ceilings, not a peak-memory or performance guarantee.
Programmatic callers may narrow `PreparationLimits`, not exceed its v1 maxima.

Preparation preserves the first source refusal observed while merging content,
including a budget refusal delivered through the content engine's cancellation
probe. A later successful checkpoint cannot erase that refusal. Content-input,
output, hunk, conflict, work and depth limits, plus nested diff limits and
allocation failures, retain their resource classification. Direct and nested
content cancellation retain their cancellation classification. Invalid spans,
malformed inputs and arithmetic failures remain distinct. These rules also
apply when squash, cherry-pick, revert and rebase use the shared planner.

## Code and verification

`fgit-forge::preparation::prepare_merge` owns the pure construction rules.
`OneNode::prepare_merge_bundle_in` owns authenticated object selection, native
revalidation and artifact encoding. `fg merge prepare` owns the local file and
receipt lifecycle. The existing merge apply path remains the only mutation
step in this workflow.

The changes add thirteen Rust test functions: eight pure merge tests, two
embedded-node preparation/application tests, and three CLI parser/artifact
tests. The binary-level campaign independently derives exact expected blob,
tree, mode, parent and commit bytes for both hash formats, then exercises
prepare, deterministic repetition, explicit apply, idempotent retry, stale
competition, no-op and conflict cases in fresh processes:

```bash
python3 scripts/e2e/merge_preparation_smoke.py --fg /absolute/path/to/fg
```

The campaign refuses a missing executable. Its separate `--self-test` mode
checks only Python fixture construction and the full-object bundle inspector;
it explicitly does not report Rust execution.

In this editing session, Python syntax and helper checks were executed, including
corrupt/truncated/wrong-target bundle negatives. Independently constructed
SHA-1 and SHA-256 candidate bundles were also verified and fetched by installed
Git, with resulting content, executable mode and unchanged source refs checked.
Those are fixture/envelope compatibility checks, not execution of the Rust
implementation or pinned-oracle conformance.

Cargo, rustc, a built `fg`, Rust tests, rustfmt and Clippy were unavailable in
this editing environment. The native tests and full CLI campaign remain
unexecuted here. This source integration does not close a bead or establish the
full Git merge compatibility matrix.

Candidate inspection and trusted workflow inputs use bounded, parent-scoped
original-object proofs; see [Bounded candidate inspection](BOUNDED_CANDIDATE_INSPECTION.md)
for disclosure, thick-bundle coverage, and the remaining comparison limits.
