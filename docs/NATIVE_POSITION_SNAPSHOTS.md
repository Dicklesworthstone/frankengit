# Native PR and workflow observations at repository positions

`fg at` reads persisted authority history and the existing native PR/check
read models. Current queries include real native PR metadata and lifecycle
state, including merge-only receipts. They no longer substitute an empty PR
map for `latest`, the current decision, or the current authority head.

```text
fg at <storage-root> <tenant> <repository> <position>
fg at <storage-root> <tenant> <repository> <position> refs
fg at <storage-root> <tenant> <repository> <position> prs
fg at <storage-root> <tenant> <repository> <position> issues
fg at <storage-root> <tenant> <repository> <position> checks <pr-number>
fg at <storage-root> <tenant> <repository> <position> reviews <pr-number>
fg at <storage-root> <tenant> <repository> <position> comments <pr-number>
fg at <storage-root> <tenant> <repository> <position> diff <other-position>
```

The existing `--actor <principal>` and `--expected-incarnation <id>` options
remain available. This is the existing local operator command surface; a
principal spelling is not a replacement for an authenticated deployment policy.

Positions use `latest`, `decision:N`, `sequence:N`, `commit:<RCR-id>`,
`head:<authority-head-id>` or `capsule:<repository-capsule-id>`. Each typed
selector accepts the full identity printed for its domain and codec version
or the compact `alg:<code>:<digest>` form. A plain hex digest retains the
legacy algorithm 1 interpretation. Keep the algorithm from the receipt.

Append `--pin` to render the exact `head:<authority-head-id>` selected
inside this read. It applies to both endpoints of a diff, in input order.
The resulting label can be passed back as a position. Without the flag,
the headings retain the requested position type, including `latest`.
Neither form creates a lease or keeps an ancestor from being pruned.
The summary's `Retention Root` is a commitment at the selected position.
Only current authority can decide what to retain.

## Reading a checkpoint receipt

For a newly published checkpoint (`published: true`), three fields make the
distinction between captured state and publication observable.

| Position | Selected state |
| --- | --- |
| `capsule:$capsule_id` | The exact predecessor covered by the verified capsule |
| `head:$source_head` | The same predecessor addressed directly |
| `head:$published_head` | The activation, one generation later at the same decision |

The history walker records a capsule only at the verified activation edge.
Subsequent decisions can carry the same checkpoint pointer. A staged body or
an archive digest cannot select a snapshot. The walker retains at most the
two requested bases, so both diff endpoints use one authenticated history.

Selection and replay are separate. The capsule supplies an exact position.
The CLI still reconstructs the state from authenticated genesis refs and
complete batches through the covered decision. The summary's replay line
therefore reports genesis. This path requires retained history, including
after a backup restore. It cannot reconstruct a pruned prefix from a
standalone capsule. Unknown positions, inconsistent roots, and exhausted
history budgets refuse the request.

## Native state and historical selection

The summary counts the union of visible native PRs and the historical
Digest-valued compatibility view. Its detailed text identifies the two views.
`prs` displays native titles and open/closed/merged state. A merge-only receipt
keeps its real source/target refs and merge commit; it does not invent a title,
opener, or prior metadata. Git SHA-1 and SHA-256 tips retain their typed domains.
A native row takes precedence over a compatibility row at the same PR number.

`diff` compares the complete native PR read models at both selected endpoints.
Metadata edits, close/reopen transitions, changed tips and merge state count as
changes. Ref differences still come from the position-addressed ref projection.
A direction change is honored, including a PR present only at the first endpoint.

`checks N` reads the workflow observations attached to PR N's recorded source
ref and commit at the selected head. It reports the exact selected head,
source tip, whether that source is current at that position, each check ID,
publisher, job, terminal conclusion, and original evidence SHA-256/length.
It does not disclose the evidence body. A changed or deleted source at the
selected head yields an empty check list with `source_current=false`, following
the native check-reader contract. Missing or currently hidden PRs are reported
as having no visible native PR. An observation is not a green merge decision;
merge admission still evaluates its own policy and evidence.

### Review decisions at a position

`reviews N` selects the latest event from each visible reviewer stream at
the requested head, in reviewer ID order. The selected PR version and
policy epoch appear in the heading. Each row identifies the vote's own
version, subject PR version, policy epoch and candidate commit or source-only
scope. A reviewer can withdraw an approval without changing either branch.
Comparing the review rows at two positions exposes that change even if
`diff` reports no ref or PR metadata changes.

Freshness uses both branch tips at the selected head. An old approval can
therefore display as current *at that position*. Only merge admission can
evaluate today's requirements. A visible PR with zero votes returns an empty
list. An absent or hidden PR yields the same non-disclosure response. The
separate `comments N` view contains conversation and line annotations.

Explicit historical reads can cross authenticated checkpoints and policy
changes. Ordinary pagination cursors keep their original epoch limits.
Unavailable history fails the query without substituting live data. Current
canonical hidden-ref policy gates both source and target. The existing actor
option additionally restricts these views to refs present in the current
materialization. Historical policy is data, not renewed disclosure authority.

### Issue state at a position

The `issues` view reports each issue's number, state, aggregate version,
quoted title, comment count and lock flag. It omits bodies and timelines.
Current repository metadata access governs an actor's read, including a
read of a checkpoint from before a revocation. Issue visibility has no
implicit relationship to the existence of a branch.

The node selects numeric issue keys from the historical forge frontier
before folding the page's native events. A lookahead key signals another
page. The next read starts strictly after the last number returned, using
the same head. The CLI checks head identity, increasing issue numbers,
cursor progress and a complete-answer bound of 65,536 rows and 32 MiB of
row structures and title bytes. The current read model cannot fill in a
missing historical row. Regular issue cursors keep their existing epoch
rules across checkpoints.

## One exact read basis

One original command context covers authentication, complete history, every
native page, and final readback. The materialized admission receipt must equal
the initial authenticated receipt. The command verifies the same receipt after
loading history and again after constructing the complete answer. Concurrent
head movement therefore refuses the whole query before rendering any answer.
The node is explicitly shut down on success and refusal; shutdown failure does
not return an apparently complete snapshot.

Canonical RCR inventory order is not aggregate causal order. Legacy projection
orders events by aggregate/version within each authenticated decision batch and
refuses conflicting bodies at one version. Native metadata and check projection
use their existing typed authority-frontier readers. A checkpoint-only head
advance preserves its actual current head identity and generation without
fabricating a decision batch or erasing PR state.

The existing complete history/replay bounds remain. Each native PR, review, comment or check
walk accepts at most 65,536 rows and a 32 MiB row-content budget, in pages of at
most 100. A diff owns two independently bounded native walks. The node's own
history, event, page-memory, cancellation and deadline limits also apply. These
are work/content bounds, not a total process RSS claim; no partial answer is
returned when a bound is exhausted.

## Scope and regression coverage

This slice exposes native PR lifecycle, review decisions, conversation,
issue listings, retention commitments and workflow observations. The diff
counts only refs and PRs. Broader issue history, queue coverage and replay
from a capsule alone remain outside this view. Replayed current refs must
agree with the same-head materialization.

The native regression sources exercise real SHA-1 and SHA-256 import and PR
publications, current aliases, historical open/closed state, reopen differences,
source-directory removal and reopen. On Linux they execute a real trusted-local
workflow, publish its verified check, compare before/after decision positions,
and query the actual `fg` process with an empty executable search path. Separate
real-authority cases cover stale read fences, cancellation and event ordering.
These source cases require the repository's native test gate; their presence is
not evidence that an unbuilt revision has passed it.
