# Recent file and directory history on large repositories

`fg log --first-parent --path`, HTTP `source/log` with `first_parent=true` and
`path_hex`, MCP `frankengit_source_log` with the same fields, and the
[history browser](BROWSER_SOURCE_HISTORY.md) return recent
exact-path changes without traversing the complete ancestor DAG. This removes
the full-DAG profile's requirement that all reachable history fit inside the
4,096-commit budget before even one matching row can be returned.

## Use the profile

```bash
frankengit log "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" refs/heads/main \
  --trusted-local --first-parent --path src/lib.rs --limit 20

frankengit log "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" refs/heads/main \
  --trusted-local --first-parent --path src/lib.rs --limit 20 \
  --cursor "$NEXT_CURSOR"
```

`--path-hex` accepts canonical lowercase hex for arbitrary Git path bytes.
Use one path encoding. HTTP uses a URL-encoded POST form at
`{repository-route}/api/v1/source/log`:

```text
object_format=sha256&ref=refs/heads/main&first_parent=true&path_hex=737263&limit=20
```

The equivalent MCP query selects the directory `src`:

```json
{"reference":"refs/heads/main","first_parent":true,"path_hex":"737263","limit":5}
```

For continuation, keep the same path and reference and add the returned
`next_cursor`. Do not supply `after`. Message search cannot be combined with
this profile. Omitting `first_parent` retains the existing complete-DAG,
any-parent path history. Omitting the path retains ordinary first-parent
history and its unchanged `fgfp1` cursor.

In `/ui/history/`, choose **Recent first-parent chain — large repositories**
and enter the exact file or directory path before connecting or reopening.
The first request includes that path and profile. **Next first-parent path
page** and **Restart first-parent path pages** retain the applied path and
page size even if the form is edited afterward. The browser checks returned
native commit hashes and headers and displays matching rows separately from
scanned positions and comparison work.

## Exact selection and merge semantics

The reader walks the selected tip's stored first-parent chain. It compares the
path's exact `(mode, native object ID)` with that first parent and returns the
commit when the entry differs. A root matches when it contains the path.
Additions, deletion, recreation, type changes and executable-bit changes are
included. Directories compare subtree IDs. Symlinks and gitlinks are opaque
entries: their contents and targets are not followed.

A merge that has the same path entry as its first parent does not match this
profile, even if another parent differs. The existing any-parent profile does
match that merge. Returned commits retain **all** their original parent IDs in
stored order; filtering does not rewrite their metadata. Matches may be
separated by many unchanged commits, and the selected tip need not be returned.

Paths are 1–4,096 raw bytes with at most 64 components. Empty, `.` and `..`
components, NUL and leading/trailing slashes refuse. No rename/copy inference,
host path normalization, timestamp ordering or authorship authentication is
performed. Both SHA-1 and SHA-256 native object domains are supported.

## Results and work accounting

The profile is `first-parent-path-prefix-v1`. HTTP uses
`type: "source_first_parent_path_log"`; all interfaces echo `path_hex` and
`path_selection: "changed-against-first-parent-v1"`, and preserve their usual
repository identity, snapshot, exact commit body and read-only fields.

| Field | Meaning |
| --- | --- |
| `after` | First-parent positions evaluated by preceding pages, including nonmatches. |
| `limit` | Maximum matching commits returned by this page. |
| `scanned_commits` | Positions evaluated after `after` in this request, including nonmatches. |
| `visited_commits` | Revisited prefix, evaluated positions, and any parent read for the final comparison. |
| `visited_parent_edges` | Every original parent header in visited commits, including side-parent headers. |
| `metadata_bytes` | Logical verified commit-body bytes for all visited commits. |
| `tree_entries` | Cumulative entries examined during exact-path tree selection. |
| `cached_bytes` | Logical payload retained by the path-selection cache. |
| `root_reached` | The root has been evaluated, or the cursor is exactly at the chain's end. |
| `next_cursor` | A query-bound continuation, or null after the root. |

The parent needed to decide whether the last returned commit changed is charged
even when it is outside the returned page. For a nonterminal page:

```text
visited_commits = after + scanned_commits + 1
next cursor offset = after + scanned_commits
```

For a terminal page the extra lookahead term is absent. Loading the root only
to compare its child does not mark the root as evaluated. Thus the next page
may correctly be empty when that root does not contain the path.

There is no `total_commits` or public `next_after`. A completed page has its
requested number of matches or has reached the root. Unread history is not
counted, and a nonterminal cursor does not guarantee that older matches exist
or will fit the next request's budget.

## Bounds, authority and failures

Each request has the unchanged ceilings of 4,096 visited commits, 16,384 parent
headers, 100,000 tree entries, 32 MiB of logical path cache and 4 MiB of logical
commit metadata. Each commit body is bounded to 64 KiB before the native read
allocation. Trees retain the normal selected-reader object-size/parser bounds;
metadata and tree reads share its cumulative physical-read allowance. CLI and
HTTP may lower the applicable history limits. MCP retains its narrower 128 KiB
metadata and 1–20 returned-row limits.

The canonical `fgfpp1` cursor binds the exact authority head, raw reference,
native format/tip, raw path and evaluated-chain offset. Its parser allows at
most 12 KiB including hex expansion. It is a comparison precondition and grants
no read authority. Every call checks the current visible reference and starts
again at its authenticated tip. A changed authority head, even after a
forge-only write, refuses the continuation; explicitly restart to read a new
snapshot. Changing the path requires a fresh query.

Recent pages can succeed with arbitrarily larger unread ancestry, but a sparse
path or deep continuation can still exhaust the per-call prefix budget.
Exhaustion, cancellation and missing/corrupt required objects fail the entire
request. They never become a truncated success or a false empty history. A
never-present path returns an empty result only after reaching the chain's root
within the limits. Existing source-history grants and hidden-reference policy
remain the authority boundary. These reads create no publication or transaction.

The owning pure reader is
`fgit_forge::history::first_parent::path::first_parent_path_history`; the node
entry point is `OneNode::read_first_parent_path_history_in`. Core regressions
cover long histories, sparse matches, first-parent merge semantics, exact path
types/bytes, cursor bindings, lookahead and resource refusals. Native adapter
and listener tests additionally exercise authenticated selection and restart.
