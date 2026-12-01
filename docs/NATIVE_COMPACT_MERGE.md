# Native compact-trace merge preparation

`compact-path-merge-v1` prepares exact-path merges with a Myers diff trace that
retains only reachable diagonals. It supports SHA-1 and SHA-256 repositories,
ordinary two-parent merges, squash candidates, queue heads and queue prefixes.
It uses the existing authority-selected object reader, candidate validator and
publication path. Preparation produces a candidate without publishing it.

## The capability this adds

The original Myers trace retains an input-width frontier at every edit distance.
A long file with modest, scattered changes can exhaust its trace allowance,
switch to linear-space LCS refinement and exhaust the work allowance. Increasing
the file-size limit does not address that mechanism.

The compact trace stores `d + 1` reachable cells at distance `d`. Retaining all
rows through edit distance `D` needs `(D + 1) * (D + 2) / 2` cells, plus `O(D)` row
descriptors. Unchanged lines still consume input storage and comparison work,
but do not widen every retained trace row. The ordinary native limits remain
16,384 combined diff units, 262,144 trace cells and 1,000,000 diff work units per
pairwise diff. The existing content, ancestry, object and output ceilings
also remain in effect.

The committed native construction regression uses 4,000-line files with 50
scattered replacements per branch. Under the same limits the original profile
exhausts diff work; the compact profile constructs the independently expected
merged tree. The queue-prefix regression applies two such incoming branches
while preserving the shared content-merge budget. These are bounded functional
regressions, not a repository-wide throughput or latency measurement.

## Choose the profile

Use the existing preparation arguments, replacing the selected profile with
`compact-path-merge-v1`:

| Entry point | Selection |
| --- | --- |
| `fg merge prepare` | `--profile compact-path-merge-v1` |
| `fg queue prepare` | `--profile compact-path-merge-v1` |
| PR, queue-head and queue-prefix HTTP preparation | `profile=compact-path-merge-v1` |
| PR and queue MCP preparation | `"merge_profile":"compact-path-merge-v1"` |
| Pull-request and queue browser pages | Choose the compact path merge profile |
| Trusted workflow watch | `--merge-profile compact-path-merge-v1` |
| HTTP service workflow watch | `--workflow-merge-profile compact-path-merge-v1` |

For local merge preparation, see [the complete command and trust
requirements](NATIVE_MERGE_PREPARATION.md). Add `--method squash` for a one-parent
candidate. Queue preparation keeps its existing two-parent method.

The selected profile appears in the existing preparation response. Browser
review rejects a response that substitutes another profile. Queue-prefix
preparation identity and durable workflow-watch configuration identity also
bind this new profile distinctly, even when two profiles produce identical
native object bytes.

## Determinism and compatibility

The pure diff API exposes `DiffProfile::MyersCompact` and
`DiffOptions::myers_compact_lines`. Successful trace execution reports
`DiffAlgorithm::MyersCompactTrace`. The frontier recurrence, greedy equal-token
matching and deletion-preferred tie rule match the original Myers trace.
Exhaustive small inputs and deterministic generated corpora compare complete
edit scripts against that original trace with sufficient space.

If the compact cell allowance is exhausted, the same operation uses the
existing deterministic Hirschberg refinement, reporting
`MyersLinearRefinement`. Work spent attempting the trace is not refunded.
Cancellation, checked arithmetic and fallible trace allocation return typed
errors without a partial edit script or merge candidate.

The new profile is explicit because changing when refinement occurs can change
which equally minimal edit script is selected. Existing `path-v1` /
`path-merge-v1`, exact-renames, built-in-attributes and recursive profiles retain
their original diff path and defaults. Review anchors and source diffs retain
their established profiles. No existing frozen profile silently acquires a
different trace threshold.

## Scope and refusals

This profile requires one best common ancestor and merges exact paths. The
existing binary, symlink, gitlink, mode, attribute-driver and content-conflict
rules still apply. It does not combine compact tracing with rename inference,
built-in attribute drivers or recursive virtual bases. Rebase and explicit
conflict resolution retain their existing restrictions.

The profile grants no review, check, write or publication authority. Resource
exhaustion, unavailable selected objects, ambiguous ancestry and cancellation
remain refusals. A conflicted result has no candidate or partial bundle. The
implementation is not a claim of Git `ort` equivalence.

## Regression targets

```bash
cargo test -p fgit-diff --test compact_trace
cargo test -p fgit-forge --test compact_preparation
node --test tests/browser/pulls-profiles.test.mjs tests/browser/queues-candidate.test.mjs
```

The diff tests cover edit-stream equivalence, exact resource boundaries,
fallback, cancellation, binary/line inputs and sparse large-file changes. The
forge integration test exercises the public preparation API and real native
object identities, including both hash formats, both commit styles, complete
queue prefixes, legacy candidate-byte parity, conflicts and cancellation.
Those core tests do not substitute for durable-node or HTTP integration tests.
