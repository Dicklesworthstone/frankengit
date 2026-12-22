# Related source from commit history

The related-source reader discovers current regular files that changed in the
same first-parent commits as exact seed paths. It provides concrete history
evidence for expanding a source-reading task. Its deterministic-derived profile
is `source-first-parent-cochange-v1`; every score carries all of its witness
commit IDs. Cochange does not establish a dependency, causality, ownership,
semantic similarity, or permission to read another file.

## Selection and ranking

One visible reference selects one authenticated repository authority snapshot.
An optional expected authority head rejects movement, including a forge-only
write with an unchanged Git tip. HTTP and MCP also accept an expected source
commit. Preserve the returned snapshot token when combining discovery with
subsequent source reads.

Supply 1–16 exact raw-byte seed paths. The reader sorts and deduplicates them.
A deleted seed can still match historical changes. A directory path does not
implicitly include its descendants. Paths are repository-relative bytes, never
host filesystem paths; responses encode them as lowercase hexadecimal.

The default window analyzes 64 change commits, with a maximum of 100. Each
commit is compared to its first parent; the root is compared to an empty tree.
Side-parent history is not traversed. Comparing the oldest included commit may
read one additional predecessor under the same resource limits.

A commit contributes once to each other changed file when at least one seed
changes. Multiple changed seeds in that commit do not multiply its vote.
Candidates must be regular or executable files in the selected current tree.
Seeds, deleted files, directories, symlinks and gitlinks are excluded. Returned
blob IDs and modes identify the current files, not their historical versions.

Results use descending shared-commit count, then ascending raw path bytes. The
default result limit is 10; the maximum is 32. Witnesses retain newest-to-oldest
first-parent order. Every adapter names this ordering as
`shared-commits-descending-raw-path-ascending` in `order`.

An initial repository import can associate many otherwise unrelated files,
because they were introduced together. The explicit witnesses expose that
effect. A shorter history window can exclude the import when appropriate.

## Interfaces

### Local CLI

```sh
frankengit related ./node-storage "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --ref refs/heads/main --path src/parser.rs \
  --max-commits 64 --limit 10
```

Repeat `--path` for UTF-8 paths or `--path-hex` for exact raw paths. Use
`--ref-hex` for a raw reference, `--object-format sha256` for a SHA-256
repository, and `--head` or `--expected-head` for an authority snapshot pin.
The command opens an existing node and closes it before printing successful
JSON output.

### MCP

`frankengit_source_related` accepts:

```json
{
  "reference": "refs/heads/main",
  "paths_hex": ["7372632f7061727365722e7273"],
  "max_commits": 64,
  "limit": 10
}
```

Supply exactly one of `reference` and `reference_hex`. Optional `expected_head`
and `expected_commit` pin the selection. The ordinary MCP request limit remains
64 KiB overall: the maximum seed count and individual 4,096-byte decoded path
limit do not override that aggregate limit. Related output is bounded to 1 MiB.
MCP work counters and shared-commit counts use decimal strings, matching the
existing native MCP convention; CLI and HTTP use JSON numbers.

### HTTP

Submit an authenticated, form-encoded POST to
`{repository-route}/api/v1/source/related`:

```text
object_format=sha1&ref=refs%2Fheads%2Fmain&path_hex=7372632f7061727365722e7273&max_commits=64&limit=10
```

Repeat `path_hex` for more seeds. Other fields are single-valued. `ref_hex` is
available instead of `ref`; `expected_head` and `expected_commit` pin the
selection. HTTP additionally accepts tighter `max_tree_entries`,
`max_cached_bytes`, `max_work_units` and `max_metadata_bytes` limits. Unknown,
duplicate scalar, malformed and out-of-range fields refuse. Query strings and
mutation envelopes are not accepted.

## Authorization and work bounds

Remote discovery requires `SOURCE_HISTORY_READ`. A current-source read grant
or path-scoped publication grant does not confer history access. The local CLI
requires explicit `--trusted-local`.

The native reader uses the authority-selected object closure and existing
hidden-reference policy. It does not create a transaction, publish repository
state, or enlarge grants. Commit bodies are limited to 64 KiB before native
allocation. Comparisons skip identical subtrees and never load file blobs.
Commit, edge, comparison, tree-entry, metadata, cache and work budgets apply
throughout, with cancellation checkpoints during traversal and HTTP rendering.
Exhaustion returns a refusal rather than a partial successful result.

`visited_tree_entries` counts entries in uniquely loaded tree metadata. Shared
immutable subtrees can appear at multiple paths, so that counter is not a cap
on the number of distinct current file paths.

## Completeness and context expansion

- `history_complete` identifies whether analysis reached the first-parent root.
  A false value means the requested recent window completed without analyzing
  all older history.
- `total_related_files` counts qualifying paths within that window before the
  result limit. `results_truncated` identifies a bounded highest-ranked prefix.

An empty result can be valid: no seed changed in the window, no peer changed
alongside it, or the peers are no longer current regular files. Inspect the
witnesses, preserve the source pins, and request chosen file contents through
the existing source-read interface and its grants. Discovery does not
automatically hydrate files or broaden a context packet's authority.

This is the bounded history-discovery slice of FG-032c and FG-064. It does not
complete semantic retrieval, repository-wide ownership inference, or the full
context-routing roadmap.
