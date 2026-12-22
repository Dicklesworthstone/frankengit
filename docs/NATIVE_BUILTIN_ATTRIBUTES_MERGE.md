# Native merges with built-in attributes

The `builtin-attributes-v1` preparation profile and the large-file
`builtin-attributes-compact-v2` profile permit ordinary text merges in
repositories containing `.gitattributes`. They evaluate supported rules
for the particular path being merged. For example, an unchanged declaration

```gitattributes
*.bin filter=lfs diff=lfs merge=lfs -text
```

does not prevent a clean two-sided merge of `src/main.rs`. A two-sided content
merge of a matching `.bin` file still reports `AttributesRequireDriver`: the
native planner never executes the LFS merge driver or another external program.

`builtin-attributes-compact-v2` builds on `builtin-attributes-v1` with common
prefix/suffix trimming (`MyersCompactTrimmed`), 4-byte `i32` compact Myers
traces (8,000,000 cells = 32 MB), per-file ceilings of 16 MiB (three versions
combined), 400,000 lines, and 100,000,000 work steps, whole-merge cumulative
ceilings of 64 MiB and 200,000,000 work steps, and a shared 128 MiB concurrent
merge memory budget across CLI, HTTP, browser, queue, and MCP surfaces. Legacy
`builtin-attributes-v1` retains its original 1 MiB / 16,384-line / 262,144-cell
/ 1,000,000-step limits unchanged.

The comparison uses only the named snapshots. `path-v1` / `path-merge-v1` retain
their conservative refusal when ancestor attributes affect a content merge;
`exact-renames-v1` retains its existing content-identical rename semantics.
The profile does not combine rename detection with attribute evaluation,
and it does not claim Git `ort` equivalence.

## Prepare a candidate

```sh
frankengit merge prepare "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  refs/heads/main /tmp/attributes-candidate.bundle \
  --trusted-local --profile builtin-attributes-compact-v2 \
  --source-ref refs/heads/topic \
  --author 'Reviewer <reviewer@example.test>' \
  --timestamp 1788883200 --message 'Merge topic with native attribute rules'
```

The receipt identifies the selected profile, exact source/target/base and
candidate commit. A clean result creates a new bundle; conflicts create no
bundle. Preparation does not move a ref or publish a forge event. Inspect and
apply the candidate through the existing native merge admission flow.
`--method squash` selects the existing single-parent construction with the same
attribute evaluation. Both SHA-1 and SHA-256 repositories are supported.

Omitting the algorithm selects `builtin-attributes-v1` for merge, queue
preparation, workflow watch, cherry-pick, revert and rebase; pass
`builtin-attributes-compact-v2` to opt into the large-file compact trace and
limits until `frankengit-merge-gitattributes-default-jom8r` completes. The
browser sends its selection explicitly and checks the echo before inspection.
Changing the selection invalidates the pending inspection and any prepared
work. See the
[upgrade notes](SINGLE_NODE_UPGRADE.md#keeping-a-merge-reproducible-across-the-default-change)
for the precise CLI, HTTP and MCP fields. In particular, MCP uses
`merge_profile` for pull and queue preparation.

`builtin-attributes-compact-v2`, `builtin-attributes-v1`, and the legacy path
profile all support explicit resolution. Use the original algorithm again. The
two passes share the same attribute context and limits. A path merged
automatically in the first pass cannot be supplied as an override in the second.
Exact rename matching remains a separate preparation choice.

A blocked content merge retains the machine-readable
`attributes_require_driver` kind over HTTP. An optional `attribute_message`
explains which declaration changed or which rule selected the unsupported
driver. The latter includes a one-based line number, counting blank lines
and comments. The display escapes raw bytes and abbreviates long names.
Use `path_hex` as the exact path in any subsequent request.

## Attribute selection

Only repository-native, identity-verified blobs participate. For each ancestor
directory of a path requiring a two-sided content merge, `.gitattributes` must
be absent from all three input snapshots or be the identical regular-file entry
in base, target and source. Changed, newly introduced, deleted, nonregular or
otherwise inconsistent declarations produce `AttributesRequireDriver` for the
affected content merge. Trivial, identical and one-sided paths still reuse their
original objects without interpreting attributes.

Rules follow the declared subset of Git's
[attribute precedence](https://git-scm.com/docs/gitattributes) and
[path matching](https://git-scm.com/docs/gitignore): a nearer directory overrides
an ancestor, later matching lines override earlier lines for each attribute,
and later assignments on a line win. Paths and literals are raw bytes.

| Declaration for a matching path | Native content decision |
| --- | --- |
| No selected `merge`, `merge`, `merge=text`, or `!merge` | Existing bounded line merge; binary/NUL content still refuses as binary |
| `-merge` or `merge=binary` | `Binary` conflict when both sides need content merging |
| Built-in `binary` macro | Selects the built-in binary merge behavior, subject to ordinary assignment precedence |
| A later `-binary`, `!binary`, or a value assigned to `binary` | Suppresses an earlier expansion of that macro; other independently selected `merge` assignments retain their precedence |
| `merge=lfs`, `merge=union`, or another driver name | `AttributesRequireDriver`; no driver is invoked |
| Ordinary metadata such as `diff`, `text`, `eol`, `filter`, or `working-tree-encoding` | Does not execute a filter, normalize bytes, convert encoding, or select an external program |

The line merger consumes the exact native blob bytes, including CRLF. Attribute
evaluation does not introduce worktree normalization or ambient configuration.
No worktree, index fallback, global attributes file, `.git/info/attributes`,
`merge.default`, user hook or custom macro expansion participates.

Supported patterns include literals, `*`, `?`, directory-relative paths, leading
`/` anchors and `**` directory components. A pattern without `/` matches a
basename below its attribute directory. A trailing directory `/` does not
recursively apply to files beneath it. Quoted/escaped patterns, bracket patterns,
negative patterns, all-star components longer than `**`, custom macro declarations and other unsupported syntax
conservatively refuse content merging in their applicable attribute context.
They are never reinterpreted as a simpler literal. An unrelated, well-formed
custom-driver rule does not block a path it does not match.

## Bounded execution and failure

The existing graph, tree-depth, path, content-merge, conflict, object and output
limits remain in force. Attribute evaluation adds these fixed ceilings:

| Resource | Ceiling |
| --- | ---: |
| One attribute blob | 64 KiB |
| Distinct parsed attribute bytes | 1 MiB |
| Distinct parsed attribute blobs | 128 |
| Rules in one file / total rules | 1,024 / 8,192 |
| Pattern bytes | 1,024 |
| Assignments on one rule | 64 |
| Matching work | 4,194,304 charged steps |

Matching uses bounded dynamic programming with cancellation checkpoints, never
recursive wildcard backtracking. Parsed rules and work accounting are shared
across paths, candidates within one queue-prefix preparation and steps within a rebase. A limit
failure returns the existing typed preparation budget error; it never silently
ignores a rule or publishes a partial candidate.

Regression coverage includes unrelated LFS rules, applicable driver and binary
refusals, nested precedence and resets, stable snapshot requirements, native byte
preservation, wildcard boundaries, cancellation, each new resource boundary,
legacy profile preservation, explicit selectors and distinct durable identity.
The profile is a native implementation slice, not a pinned-client differential
compatibility claim or a release gate result.
