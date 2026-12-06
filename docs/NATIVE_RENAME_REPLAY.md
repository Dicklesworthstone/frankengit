# Native rename-aware replay

Cherry-pick, revert, and source linear rebase can follow a file that was moved
on the other side of the replay. Select `exact-renames-v1` explicitly. The
default remains the existing path merge, including its original result bytes.

For example, the selected commit edits `src/config`, while the current target
moved the unchanged base file to `lib/config`. Exact rename replay applies the
edit to `lib/config`, preserves the target move and its compatible mode change,
and does not recreate `src/config`. Revert performs the inverse comparison:
it can undo an edit after the edited file was moved. Rebase repeats this
alignment for each original commit in the linear suffix, including later
commits that edit the original path again.

## Selecting the algorithm

The existing `profile` identifies the request grammar. The separate optional
`merge_profile` selects the merge algorithm.

| Surface | Existing required profile | Optional algorithm selector |
| --- | --- | --- |
| CLI cherry-pick/revert prepare or resolve | `--profile path-v1` | `--merge-profile exact-renames-v1` |
| CLI source rebase prepare, including `--resolve` choices | `--profile path-v1` | `--merge-profile exact-renames-v1` |
| HTTP cherry-pick/revert prepare or resolve | `profile=path-v1` | `merge_profile=exact-renames-v1` |
| HTTP source rebase prepare or resolve | `profile=linear-v1` | `merge_profile=exact-renames-v1` |
| MCP `prepare_replay` / `resolve_replay` | `"profile":"path-v1"` | `"merge_profile":"exact-renames-v1"` |
| MCP `prepare_rebase` / `resolve_rebase` | `"profile":"linear-v1"` | `"merge_profile":"exact-renames-v1"` |

The only accepted replay algorithms are `path-merge-v1` and
`exact-renames-v1`. Omission chooses path merge and omits the new response
field. An explicit selection is echoed as `merge_profile` on clean,
conflicted, no-change, stopped, and resolved results. Clients must verify that
echo before using a result.

For example, prepare one historical cherry-pick:

```bash
fg cherry-pick prepare "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  refs/heads/main ./picked.bundle \
  --trusted-local --profile path-v1 --merge-profile exact-renames-v1 \
  --source-ref refs/heads/topic \
  --expected-target "$TARGET_TIP" --expected-source "$SOURCE_TIP" \
  --commit "$SELECTED_COMMIT" \
  --author 'Author <author@example.invalid>' \
  --committer 'Replayer <replayer@example.invalid>' \
  --timestamp "$UNIX_SECONDS" --message 'Apply selected change'
```

Or prepare the complete source suffix onto a branch that moved the file:

```bash
fg rebase prepare "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  refs/heads/topic ./rebased.bundle \
  --trusted-local --profile path-v1 --merge-profile exact-renames-v1 \
  --onto-ref refs/heads/main \
  --expected-source "$SOURCE_TIP" --expected-onto "$ONTO_TIP" \
  --upstream "$UPSTREAM" --empty stop \
  --committer 'Rebaser <rebaser@example.invalid>' --timestamp "$UNIX_SECONDS"
```

HTTP uses the same form field on
`/api/v1/source/cherry-pick/prepare`,
`/api/v1/source/revert/prepare`, and
`/api/v1/source/rebase/prepare`, and their corresponding `resolve` routes.
Keep all existing exact ref, tip, metadata, and optional snapshot inputs.

## Conflicts and reruns

Retain the original merge algorithm, selected refs/tips, snapshot, metadata,
and earlier conflict choices on every resolution rerun. Choices apply to the
conflicts actually returned by that algorithm. A recipe from exact rename
replay cannot be assumed valid for path merge: path merge may also report the
old path as modify/delete.

Exact rename resolution reconstructs the same aligned trees before applying
choices. For example, a clean moved-file edit and a separate content conflict
remain independent; resolving the content conflict must retain the moved edit.
Rebase choices continue to bind original commit IDs, and a later unresolved
step returns no partial bundle or publishable intermediate tip.

The algorithm matches unique deleted/added regular files by equal native blob
identity. It supports cross-directory and raw-byte paths and compatible mode
changes. It does not guess similarity, copies, directory renames, symlink
moves, gitlink moves, or a move whose content changed on the moving side.
Ambiguous correspondence, divergent destinations, rename/delete or type
changes, destination collisions, and unsupported attribute scopes refuse.
Explicit conflict choices cannot override these discovery refusals.

## Bounds and publication

All discovery, alignment, content merging, generated objects, and repeated
resolution work consume the existing preparation limits. A rebase shares one
allowance across the whole suffix; each step does not receive a fresh budget.
CLI now also accepts `--max-tree-entries`; HTTP and MCP retain their existing
`max_tree_entries` controls. Lowering a bound never silently switches back to
path merge.

Preparation still selects visible history at one authenticated snapshot.
A selected historical commit must be reachable from the visible source ref.
Stale tips or snapshot pins refuse. No preparation stages objects, changes refs,
creates publication authority, or grants sponsored agents a new capability.

A clean artifact uses the existing native bundle format. Cherry-pick/revert
produce one target-parent commit; source rebase produces the complete
onto-parented chain. Inspect the artifact and publish it through the existing
independent source or source-rebase admission API. Inspection and publication
do not accept `merge_profile`; they validate the actual native bytes and
existing exact leases. A preparation echo is not a proof of replay equivalence
or permission to publish.

This selector applies to standalone replay and source rebase. PR rebase keeps
its existing profile.
