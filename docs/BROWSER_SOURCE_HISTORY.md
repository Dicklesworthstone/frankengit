# Native source-history investigation

Related product scope: FG-050 Web UI and comprehensive-plan source/forge
interfaces. This is read-only composition, not a new history authority or a
completion claim for the broader forge.

`HistoryClient` connects the existing source log, exact path log, line blame,
and historical tree/blob endpoints. An explicit reference-open selects one
repository incarnation, native hash format, authority snapshot, and current
ref tip. Every later request retains that selection until an explicit reopen;
no stale page is silently refreshed. A source-read grant is required by the
native gateway. No mutation endpoint, idempotency key, token persistence, or
ambient browser credential is part of this client.

## Read semantics

Log pages retain native child-before-parent order and original parent headers.
Exact path filtering includes changes against any parent and does not claim
rename following or simplified history. A filtered path can have zero matches;
an empty full ancestry cannot be fabricated as a successful empty repository.
Pagination applies the original filter and authority head before disclosure.

### Commit-message search

In **All parents** mode, clear the path filter and enter **Commit message
contains**. The query is a literal, case-sensitive byte substring of the message
body after the commit header separator. Author, committer, signature and parent
headers are excluded. Spaces and newlines remain significant. Choose raw
lowercase hex for non-UTF-8 or NUL bytes; the decoded query must contain 1–4,096
bytes. A blank input disables the filter.

The client API uses the same byte-preserving request:

```javascript
await client.log({ message_contains_hex: '666978', limit: 20 }); // literal "fix"
```

Filtering occurs in the native history reader before pagination. Counts and
offsets describe matching commits, and the first result may be older than the
selected tip. Zero matches is a complete empty search result. The browser binds
the echoed query, byte-matching profile and matching-count scope, recomputes
each returned commit's native ID, and checks its exact message bytes against
the query. These checks do not independently prove the server's complete
ancestry or result count.

Previous/next controls retain the applied query, page size and snapshot even
when the form is edited. Historical-file navigation still uses the original
authorized ref tip. Message search cannot be combined with exact-path history
or the blame form. Incompatible selections
refuse before networking. Disconnect, credential rejection and page exit clear
the query with other private inputs.

The complete bounded ancestry scan and its metadata limits still apply to
nonmatching commits. A search can therefore exceed the existing work limits
even when its result page is small. This is exact native history search, without
a regex, case-folding, semantic index or unbounded-history claim.

### Search recent commit messages on a long branch

Choose **Recent first-parent chain**, enter the message text or raw hex, clear
the path, and connect or reopen the reference. The first request searches the
selected branch immediately. **Commits per page** limits the number of matches.
**Commits to scan per recent message page** defaults to 256 new
commits. A page with zero matches can still offer **Search older commits**.
That action keeps the original query bytes, snapshot, ref tip, page size and
scan window even if you edit the form.

The browser checks each returned commit against its native Git ID, extracts
the message from those bytes and verifies the literal match. A continuation
binds the query's SHA-256 and the exact position in the selected first-parent
chain. The node rechecks the prefix under its cumulative work bounds. The page
distinguishes reaching the root from reaching the 4,096-commit horizon when
older history remains. Side-parent commits are outside this search.

### Recent first-parent history

Choose **Recent first-parent chain — large repositories** before connecting or
explicitly reopening a reference. This uses `source/log` with
`first_parent=true` immediately; opening does not first require a complete DAG
read. **All parents** remains the default view. The API client equivalent is
`client.open(ref, objectFormat, { first_parent: true })`.

The recent view follows only the first parent stored in each commit. Merge
records still show every original parent, but side-parent histories are not
included. Each page reports the visited prefix's commit count, parent-header
count and logical metadata bytes, and whether its root was reached. It makes no
claim about the total reachable history. The client checks every native commit
hash, decoded parent order, first-parent link, root boundary and work counter
before displaying the page.

**Next first-parent page** retains the validated opaque cursor and applied page
size, even if the form is edited. Its head, raw ref, hash domain, tip and offset
must match the exact selection before a request is sent. The server independently
authorizes that current ref and re-walks its prefix. A cursor does not grant
arbitrary object access or make deep pagination constant cost. Prefix and page
share the existing 4,096-commit, 16,384-parent-header and 4 MiB metadata budgets;
older pages can still refuse. **Restart first-parent pages** starts again at the
same pinned tip; selecting a new head requires an explicit reopen.

For unfiltered recent history, use a cursor returned by the current browser
selection. The client remembers the expected first parent, cumulative parent
count and metadata byte count at each returned offset. It checks the next
page against those values, including when a merge ends the preceding page.
You can retry an earlier cursor with a different page size. Reopening or
disconnecting clears the saved offsets. To resume from an offset the browser
has never seen, start at the tip and follow the returned pages. The native
HTTP, CLI and MCP cursor format is unchanged.

Exact-path filtering is also available in the recent profile, as described
below. Existing blame, historical-file and
comparison tools keep their own traversal limits and all-parent semantics;
opening a recent page does not relax those limits. Sponsored-agent credentials
require an explicit source-history-read scope at the native gateway.

### Recent first-parent file and directory changes

Choose **Recent first-parent chain — large repositories** and enter an exact
file or directory path before connecting or reopening. The first request
already carries both selections, so there is no preliminary complete-DAG query
that could exceed the repository's history bound. UTF-8 and raw lowercase-hex
path inputs use the same byte-preserving controls as all-parent history.

```javascript
const first = await client.open(ref, objectFormat, {
  first_parent: true, path_hex: '737263', limit: 20, // exact path "src"
});
if (first.nextCursor !== null) {
  await client.log({
    first_parent: true, path_hex: first.path_hex,
    limit: first.limit, cursor: first.nextCursor,
  });
}
```

This profile compares the exact path's mode and native object ID with its
first parent. Directories compare subtree identity. A root matches when the
path exists. The native reader handles additions, deletions, mode changes and
recreation without following renames, symlinks or gitlinks. A merge whose entry
equals its first parent does not match solely because another parent differs.
The all-parent path profile retains its original any-parent comparison.

The displayed rows are matches; the cursor offset counts evaluated chain
positions, including nonmatches. A page can begin below the selected ref tip
and its returned commits need not be adjacent. `scanned_commits` counts the
positions evaluated after the incoming offset. `visited_commits` additionally
includes the skipped prefix and any first parent loaded for comparison. The
lookahead is charged even when it is the root; `root_reached` becomes true only
when the root itself was evaluated. A subsequent terminal page may therefore
be empty. A never-present path likewise returns a complete empty terminal
result when the bounded walk reaches the root.

The distinct `fgfpp1` cursor binds the exact raw path, head, ref, hash domain,
tip and chain position. **Next first-parent path page** and **Restart first-parent
path pages** preserve the applied path and page size even after form edits.
The client refuses a changed cursor binding before networking and requires the
response's exact continuation and accounting. It checks every returned native
commit hash and original tree/parent headers. When every scanned position
matches, the returned commits must also form a continuous first-parent chain.
The authenticated native reader still owns the path comparison and the
traversal of omitted commits. The browser cannot prove those steps from
the returned rows alone.

The same 4,096-commit, 16,384-parent-header and 4 MiB metadata ceilings cover
skipped, evaluated and lookahead work. Path comparison additionally retains the
native 100,000-tree-entry and 32 MiB cache limits. Cursor text is bounded to
12 KiB, including hex expansion of a maximum 4,096-byte path and 1,024-byte ref.
Sparse changes or deep continuations can exhaust those budgets before filling
a page. The client presents the refusal and clears previous output; it does
not display a partial page or silently select another snapshot. Message search
and exact-path filtering cannot be combined in one request.

The client recomputes each returned commit's native SHA-1/SHA-256 identity and
checks its tree/parent summary against the exact body. Arbitrary message and
identity bytes are retained, including signature continuation lines. Author
and committer strings are untrusted claims, not authenticated identities.
This does not independently reconstruct the complete server ancestry graph.

The browser distinguishes the native `line-frontier-v1` blame traversal from
`full-dag-v1` and older full-DAG replies that omitted the field. It displays
visited commits and explicitly identifies unread unrelated ancestry for the
frontier profile. Unknown explicit traversal values refuse before display.

Blame preserves zero-based half-open line and byte ranges, including CRLF and
missing final newlines. All returned origin commits are checked, every output
line must have an exact contiguous span, and complete-file results reproduce
the native blob ID. A narrow range is not represented as a complete blob hash
verification. The native all-parent same-path algorithm owns provenance; no
client rename or author heuristic substitutes for it.

Opening a blame origin reads that exact historical commit and path through
the currently selected visible ref, authority head, and ref tip. The server
still owns ancestry/disclosure checks; a digest is never permission. Returned
origin bytes must reproduce the attributed line and its native blob identity.
Historical directory/file continuations retain both the current ref tip and
the historical commit. Symlink payloads are inert bytes; links and gitlinks
are not followed.

## Resource and lifecycle contract

Native history ceilings remain 4,096 commits, 16,384 parent headers, 4 MiB
logical commit metadata (including the skipped first-parent prefix), 64 KiB
per commit, 20,000 file lines, 1 MiB blame
content, and 128 content comparisons. Client responses are streamed under
8 MiB. Historical file pages are at most 1 MiB and are never presented as an
unread complete file. Bounds are checked before retaining derived records.

All requests are exact same-origin POST reads, without cookies or redirects.
HTTPS is mandatory outside trusted loopback. A new view or explicit cancel
aborts obsolete work. The read deadline covers body reads, native hashing
and copying the result for delivery. The client checks cancellation and
elapsed time before making a new page, comparison, change report or blame
available for follow-up reads. Disconnect clears the token, selected scope
and retained blame.
Read failures never become empty success, mutations, or rollback assertions.

## Verification boundary

Run `node --test tests/browser/history.test.mjs`. These tests use real native
hash computations and actual client/validator modules, but HTTP responses are
explicit doubles. They do not establish live Rust-node ancestry, browser
rendering, authorization deployment, full-workspace, or release conformance.
No production Git subprocess or dependency is introduced.

## Browser workflow

The source-enabled gateway serves `<repository-route>/ui/history/`, linked
from the current source browser. Connect a source-read token and explicitly
open a full reference. To inspect or compare a byte-named ref, enter `hex:` followed by the entire ref in lowercase hex in either reference field. For example, `hex:726566732f68656164732fff` selects the branch whose final byte is `ff`. The cursor, blame origins, historical downloads and comparison sides continue to use those exact bytes. Use the path form for exact file/directory history,
then browse a commit's tree and its immutable file ranges. Byte-valued paths
can be entered as lowercase hex and stay lossless during navigation.

Blame always names the selected current ref tip, not whichever historical
file happens to be on screen. Supply zero-based first/end line coordinates,
with an exclusive end or a blank end for the complete remaining file. Origin
buttons verify the exact old bytes before displaying a historical source view.
Current ref tip and historical commit remain separately labeled.

Blame tables show at most 200 rows at once with local pagination over the
already validated response. Source previews are capped at 64 KiB and commit
previews are narrower; explicit clipping messages and a complete validated
JSON download preserve the distinction between a preview and a full result.
Downloads contain repository data, not credentials. No repository markup is
interpreted as HTML, Markdown, paths on the host, or executable commands.

Static assets use the existing CSP/no-store/same-origin policy and require the
source endpoint switch. Existing PR, issue, initial-authoring, and source-write
gates are unchanged. Three Rust handler tests exercise exact routes, disabled
profiles, framing, body limits and inert assets. The pinned Rust toolchain is
available, but workspace resource exhaustion stopped native checks before
source validation; these Rust tests remain unexecuted.

The focused JavaScript suite is
`node --test --test-concurrency=1 tests/browser/history*.test.mjs` with the
repository's pinned Node version. It includes direct first-parent opening,
cursor/profile conflicts, direct first-parent path opening, sparse matching
rows, raw paths, both native hashes, merge-parent order, malformed accounting,
empty terminal path results, stale snapshots, cancellation and form-independent
continuation.
It exercises actual client, validator and controller modules with HTTP/DOM
doubles, not browser-rendering or native-node deployment evidence.

### Changed paths in a commit

Choose **Show changed paths** on a history row to compare its tree with a parent recorded in the checked commit body. Merge commits accept a parent number in Git's stored order. For a root commit, every entry is an addition. The comparison covers the full commit even when a path or message filter selected the history row.

The browser reads historical directories through the original visible ref, tip and authority snapshot, skips matching tree IDs, and checks each expanded directory against its native Git hash. If the selected parent is outside the displayed page, the historical service supplies its root tree. The report records whether a checked parent commit header was available. Side-by-side entries preserve modes and raw path bytes. Each readable side opens at its recorded commit and object ID. Gitlinks stay inert.

One comparison shares a deadline and limits of 128 tree pages, 12,800 directory entries, 4 MiB of tree data, 512 changed paths and 2 MiB of result path bytes. An exhausted budget, stale snapshot or invalid tree aborts the comparison. Equal content under two names appears as deletion and addition.

**Show unified diff** on a regular or executable file opens its exact change against the selected parent. The browser reads each present side at the pinned ref tip and snapshot, checks its tree, kind, and complete Git blob, and generates a unified patch with the bounded Myers line-diff profile. Additions and deletions use the empty side; changes of executable mode retain the Git modes. **Download exact patch** saves the complete patch, including raw path quoting, line endings, and missing-final-newline markers.

The diff accepts NUL-free UTF-8 files up to 1 MiB per side. It shows up to 64 KiB of the generated patch in the page. Files that exceed the byte, line, edit-distance, or diff-work limits can still be opened separately from the changed-path list.
