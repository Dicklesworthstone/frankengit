# Native issue commands

`fg issue` connects the existing native issue event model, authority admission,
canonical replay, and node APIs to a complete trusted-local command surface.
There is no CLI-owned issue database, alternate event log, new dependency, or
production Git subprocess. These are FrankenGit repository issues, not operations
on the hosting GitHub repository's issue tracker.

## Open, discuss, edit, close, and reopen

All mutations supply an explicit positive issue number, principal, and stable
idempotency key. Exact-version actions also require an expected predecessor;
opening uses version zero. `append-comment`, `add-assignees`, and `add-labels` explicitly omit
the issue version.
The node decides whether an exact predecessor is still current and selects the
append intent's predecessor inside canonical admission.
Numbers are supplied by the caller; this interface does not allocate one by a
racy read of the current maximum.

```sh
frankengit issue open "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-open --expected-version 0 \
  --title 'Fetch fails after reconnect' --body-file ./report.md \
  --label bug --label transport

frankengit issue comment "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-comment-1 --expected-version 1 \
  --body 'Reproduced using the exact supplied repository.'

frankengit issue edit "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-title-1 --expected-version 2 \
  --title 'Reconnect discards the negotiated fetch state'

frankengit issue close "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-close-1 --expected-version 3

frankengit issue reopen "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-reopen-1 --expected-version 4
```

These examples form one sequential history. Do not substitute guessed versions
when other writers may have advanced it. A genuinely changed command requires
its own key and deliberately selected predecessor; an uncertain retry does not.
Add `--object-format sha256` to every command for a SHA-256 node. SHA-1 is the
explicitly documented default, not an inferred conversion between repositories.

`edit` changes only supplied fields. Omitting `--body` preserves the body;
`--body ''` clears it. Omitting labels preserves them; repeated `--label` options
replace the complete label set, while `--clear-labels` replaces it with empty.
Label order is canonicalized before sealing. Duplicates are rejected, not silently
lost. Clearing and supplying labels together is rejected. An empty edit is invalid.

A comment retains its exact text as a versioned action. It does not overwrite the
opening body. Comments, edits, close and reopen all advance the same issue version,
so competing operations cannot silently lose one another. Closing an already
closed issue and reopening an open issue do not create invented transitions.

## Append discussion independently of issue edits

```sh
frankengit issue append-comment "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-append-1 \
  --body 'Additional reproduction details, independent of the title edit.'
```

Use `append-comment` when adding discussion should not depend on an issue version
observed earlier. It accepts an existing issue number and nonblank literal body
(or `--body-file`), and rejects `--expected-version`. Independent issue edits do
not invalidate this intent. Admission selects the issue predecessor and records
an ordinary versioned comment through the same canonical publication boundary.
The issue's other fields survive; the comment advances its version and count.

The original `comment` command continues to require an exact positive version.
An existing pending `comment` request must be recovered or retried as `comment`,
with its original version, body and key. Switching it to `append-comment` changes
the intent. For an append retry, retain the identical issue number, body, principal
and original key; a later issue edit or close does not duplicate the comment.
Use `fg outcome` with that principal and key when the original body is unavailable.

Both comment forms preserve exact text and use the same body bounds. The append
receipt identifies `action.name: "append-comment"` and `expected_version: null`;
it does not invent a caller-selected predecessor or report a guessed current
version. Read `fg issue show` for the canonical event and current issue state.

## Add labels while other writers update the issue

`fg issue add-labels` unions the requested labels with the current issue state,
without an expected version. It preserves other writers' labels and unrelated
edits. Supply repeated `--label` options and a stable idempotency key; retries
recover the original result even after a later label removal. The complete
result must fit the existing 32-label bound. See
[native label additions](NATIVE_ISSUE_LABELS.md) for CLI, HTTP, MCP, browser and
remote operator usage. Exact `edit --label` replacement and `--clear-labels`
retain their original version requirements.

## Assign and unassign issue work

Use `add-assignees` when independent additions should survive concurrent issue
updates. Admission selects the current predecessor and preserves other
assignments; it still refuses a final set larger than 16 principals.

```sh
frankengit issue add-assignees "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-add-assignees-1 \
  --assignee "$ASSIGNEE_PRINCIPAL_ID"
```

This action rejects `--expected-version`. Retry with the same issue, principal,
assignee set and key; input order does not change the set's identity. A retry
after someone removes an assignee returns the original outcome without adding
that person again. Receipts name `add-assignees` and `expected_version: null`;
the canonical history contains an ordinary versioned `assign` delta.

For changes that must depend on a specific observed issue version, retain the
existing `assign` and `unassign` commands:

```sh
frankengit issue assign "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-assign-1 --expected-version 5 \
  --assignee "$ASSIGNEE_PRINCIPAL_ID"

frankengit issue unassign "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-unassign-1 --expected-version 6 \
  --assignee "$ASSIGNEE_PRINCIPAL_ID"
```

Repeat `--assignee` to name 1–16 distinct principals, each encoded as exactly
32 lowercase hexadecimal characters. Input order is sorted before sealing;
duplicates and malformed IDs refuse. `assign` adds only the named principals;
`unassign` removes only those named, preserving all other assignments. The
resulting set can contain at most 16 principals. Removing an absent principal
or assigning an existing principal leaves that membership unchanged but still
records the explicitly requested action and advances the issue version.

Assignments work on open and closed issues. They are metadata: they neither
check account existence nor grant access, membership or credentials. The
command's authenticated `--principal` remains its actor. Assignment changes
share the exact version and retry contract of the existing versioned actions.
Snapshots expose `assignees: []` for unassigned issues, including histories
created before these actions were supported, and history retains each delta.
The byte and upgrade contract is [normative §20.2](NORMATIVE_PROTOCOL_CONTRACTS.md#202-native-issue-assignment-deltas).

## Plan issues with milestones

Issues also support exact-version milestone membership through
`fg issue set-milestone --milestone N --expected-milestone-version V` and
`fg issue clear-milestone`. Both require the ordinary issue predecessor and retry
identity. Setting requires an open milestone at the selected version in the same
publication basis; clearing remains available after milestone closure. The
snapshot exposes `milestone: null` or the positive repository-local number.
See [native milestones](NATIVE_MILESTONES.md) for lifecycle, due dates,
same-snapshot progress counts, history and milestone-filtered issue search.

## Lock and unlock discussion

```sh
frankengit issue lock "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-lock-1 --expected-version "$ISSUE_VERSION"

frankengit issue unlock "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-unlock-1 --expected-version "$LOCKED_ISSUE_VERSION"
```

Use the exact positive version returned by `show` for each new operation.
Neither action accepts a title, body, label or assignee payload. Locking an
already locked issue or unlocking an unlocked issue canonically refuses with
`ProtectedRefTransitionDenied`; a stale predecessor refuses with `EvidenceStale`.
An accepted action advances the issue version once.

The lock is independent of the issue's open/closed state. Either state can be
locked or unlocked. Both `comment` and `append-comment` refuse new publication
while locked; edits, assignments, close and reopen remain available and preserve
the lock. Closing an issue does not lock it, and reopening does not unlock it.
List, show and search snapshots expose boolean `locked`, initially `false` for
new issues and histories predating locking. History retains payloadless `lock`
and `unlock` actions in the same canonical version sequence.

Retry the original action, version, principal and key after an uncertain reply.
Recovery returns its original terminal outcome even if a later operation has
changed the lock. A comment committed before locking still recovers that commit;
a comment refused while locked remains refused under its original key after
unlocking. A new comment attempt needs a new key.

## Read current state and the exact discussion history

```sh
frankengit issue list "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --limit 25

frankengit issue show "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --limit 25
```

`list` returns issues in numeric order. `show` returns the requested issue's current
snapshot plus a page of its original versioned actions, including comments and
which actor authored each action. The issue snapshot is at `source_head`, not at
the last event on a partial page. Missing numbers return `found:false`, a null
issue and no history; a neighboring issue is never substituted.

For a list continuation, pass `--after` with `next_after`. For a history
continuation, pass `--after-version` with `next_after_version`. Both require the
first response's exact `snapshot_token` in `--expected-head`. Page sizes are 1–100.
The CLI checks aggregate identity, numeric order, contiguous event versions,
limits, cursors and the supplied snapshot equality before emitting a result.

A token selects that exact retained ancestor of the current head, with the same
bounded retained-snapshot selector as the HTTP API (`docs/HTTP_ISSUE_API.md`,
"Retained snapshot bounds and authorization"). Ordinary intervening
publications, including changes to other issues, do not force a restart: a
continuation still shows the list and history as they were at the pinned head,
never a mix of heads. A token that names no retained ancestor within the
bounded walk (unknown, too old, or across a policy, configuration, checkpoint or
compaction boundary) is refused rather than substituted; restart the read at a
new snapshot then. A token is not permission to read an arbitrary historical
database snapshot, and neither reading nor pagination mutates canonical state.

## Publication, retry, and lost responses

An issue action is encoded in the existing forge event batch and admitted through
the existing sealed transaction and authority-head CAS. The batch and actor are
bound into the request identity. Publication includes its existing outbox
obligation but does not modify Git refs. An outbox obligation is not delivery:
receipts deliberately report `delivery_acknowledged:null`.

Successful mutations return `issue_publication` JSON with `tx_id`, canonical
`decision_sequence`, repository commit or refusal identity, number, action, and
cleanup state. `expected_version` is the supplied integer for exact-version actions
and `null` for the explicit append intent. The raw idempotency key is not echoed. A retry
of the identical scoped command recovers its original result even after the issue
has changed. It cannot append a duplicate comment, reopen something again, or
rewrite an earlier canonical refusal into success. Changing bytes under an existing
key is an error, not permission to reuse that key for a different operation.

Historical decision recovery takes precedence over new-publication intake checks
inside the node API. The CLI does not discard such a decision merely because
entering service now refuses. New, undecided commands must still pass intake.

When the command body/file is no longer available, use the existing read-only
key recovery interface:

```sh
frankengit outcome "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --principal "$PRINCIPAL_ID" \
  --idempotency-key issue-17-open
```

A missing response, output failure or transport error is not proof of non-commit.
Write/flush and shutdown errors retain the known terminal transaction and decision.
Read results are emitted only after explicit node shutdown succeeds. The CLI never
reports successful cleanup merely because its business operation completed.

Exit codes are 0 for committed mutations/successful reads, 3 for canonical refusal,
4 for a missing issue, and 2 for input, infrastructure, cleanup or output failure.

## Input and authorization boundaries

Titles are bounded to 256 UTF-8 bytes. Bodies/comments are bounded to 65,536 bytes;
comments must contain non-whitespace text. At most 32 labels of 64 bytes each are
accepted. Body files must be stable, operator-controlled regular files, not links,
devices or directories. Actual opened-file metadata and a bounded read are checked
before opening the node; overflow, NUL and invalid UTF-8 refuse without lossy
conversion. CRLF, Unicode and a missing final newline are retained. This is not a
hostile-filesystem isolation API or a promise to interrupt an OS read in progress.

JSON quoting preserves decoded content while escaping control and bidi-formatting
characters that could otherwise alter terminal presentation. Text is never executed
or interpreted as authentication, policy or agent instructions.

`--trusted-local` is mandatory. This surface assumes an authorized local operator
controls repository access; it is not a remote identity provider or an issue-specific
ACL. Git hidden-ref policy does not grant or deny issue metadata access. Remote
adapters must supply authenticated repository metadata access before exposing it.

Canonical issue replay currently retains the admission layer's finite 4,096-event
and 32 MiB history envelope. This is not a claim of indexed large-forge scalability.
Repository-wide mandatory Git protection, remote ACLs, issue attachments and
milestones remain separate work. Assignment and discussion locking are
also exposed by the [HTTP API](HTTP_ISSUE_API.md),
[MCP metadata tools](MCP_METADATA_WRITES.md), and
[native browser](BROWSER_ISSUE_WORKFLOW.md).

## Native regression entrypoints

```sh
cargo check --locked -p fgit-cli --all-targets
cargo test --locked -p fgit-cli --bin fg issues::
cargo test --locked -p fgit-cli --test native_issue_smoke
cargo test --locked -p fgit-node --lib issues
cargo test --locked -p fgit-reference -p fgit-txn -p fgit-forge --all-targets
```

The process campaign uses a real built `fg`; every operation opens and closes the
file-backed node. It covers both native hash formats, complete lifecycle, preserved
fields, exact comments, historical retries, changed-key refusal, missing issues,
pinned issue/history pages, stale snapshots, invalid body files and artifact-free
outcome recovery. Assignment coverage includes sorted deltas, preserved other
assignees, pinned history, restart, stale versions and malformed IDs. Presence
of the campaign is not an execution claim.

The prerequisite repairs removed a duplicate `IssueChanged` enum insertion and
completed its missing normal-form encoding using the existing reference trace tag
6. Existing event tags 1–5 were preserved. Four new transaction regressions check
exact bytes, distinct entities/event kinds, ordered effects plus outbox application,
and each statement mismatch policy. Before CLI integration, source
`99dbd4679192ead4d95a09ede4b21146ca6dba78` passed CLI all-target checking, 348 tests
across reference/transaction/forge targets (one separately declared ignored test),
and all four existing file-backed issue tests. The admission `issue` filter matched
zero tests and is not counted as test execution. Later CLI execution must be
reported against its own source revision. No bead is closed by this guide.
