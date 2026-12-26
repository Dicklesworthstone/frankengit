# Repeatable local Git fetch

`fg import` accepts explicit mappings to fetch selected refs from an ordinary
local Git repository into an existing FrankenGit repository. A mapping supplies
the source ref, destination ref and the destination's **independently observed
old object ID**. Use `absent` only when the destination should not exist.

Without mappings, `fg import` retains its initial-import behavior: all source
refs are imported under the same names, with absent destinations required. Its
existing JSON receipt is unchanged.

## Create and advance a tracking ref

These commands use an already initialized destination. The source can be a bare
Git directory, a checkout or a linked worktree, with loose objects, native
index/pack pairs or both. See [source layouts and limits](LOCAL_SOURCE_IMPORT_PROFILES.md).

```sh
storage=./fgit-data
tenant=11111111111111111111111111111111
repository=22222222222222222222222222222222
principal=33333333333333333333333333333333
source=../upstream-checkout

frankengit import "$storage" "$tenant" "$repository" "$principal" fetch-origin-first "$source" \
  --map refs/heads/main refs/remotes/origin/main absent --json

frankengit refs "$storage" "$tenant" "$repository" --trusted-local \
  --ref refs/remotes/origin/main
```

Copy the exact native tip from the inventory receipt into `old_tip`. After the
source advances, fetch again with a new operation key and that observed tip:

```sh
frankengit import "$storage" "$tenant" "$repository" "$principal" fetch-origin-next "$source" \
  --map refs/heads/main refs/remotes/origin/main "$old_tip" --json
```

The expected old ID is never refreshed inside the fetch. If another writer
moves the destination before admission, the whole request receives the
canonical `ExpectedOldRefMismatch` refusal. After resolving that operation,
read the new state and deliberately form a new request.

The authenticated destination format determines whether IDs must be SHA-1 or
SHA-256. Hex IDs must be complete, lowercase and nonzero. Source and destination
must have the same native object format; fetch does not translate identities.

## Multiple mappings and byte-exact names

Repeat `--map` to update several destinations in one atomic transaction:

```sh
frankengit import "$storage" "$tenant" "$repository" "$principal" fetch-release "$source" \
  --map refs/heads/main refs/remotes/origin/main "$old_tip" \
  --map refs/heads/main refs/heads/review absent \
  --map refs/tags/v1 refs/tags/upstream-v1 absent --json
```

A source may feed several destinations. Every destination appears exactly once;
text and hex spellings of the same destination are duplicates. There are at
most 4,096 mappings, subject to a 1 MiB aggregate argument bound. Reordering
equivalent mappings leaves the canonical request and retry result unchanged.

`--map-hex SOURCE_HEX DESTINATION_HEX OLD` accepts lowercase hex encodings of
the full ref-name bytes. It shares the same destination uniqueness rules as
`--map` and preserves names that cannot be represented in UTF-8. Ref names remain
bounded to 1,024 bytes and must satisfy the native Git ref-name rules. This flag
changes name encoding only; `OLD` is still `absent` or a native object ID.

A source can be a complete `refs/` name or the selected worktree's `HEAD`.
For example, `--map HEAD refs/remotes/build/checkout absent` selects the
checked-out commit even when a CI checkout has a detached HEAD. For an
attached HEAD, fetch resolves its branch from the same ref snapshot as the
other mappings. An unborn HEAD refuses the entire request if selected.
A separate named ref can still be fetched. Mapping HEAD to a tag also requires
a commit at HEAD.

Destinations are restricted to
`refs/heads/`, `refs/remotes/` and `refs/tags/`. Mappings are exact. Destination HEAD and unmapped refs retain their values.

### Prune a deleted upstream branch

When an upstream branch disappears, pass `--prune` with the same explicit
mapping and the independently observed tracking tip:

```sh
frankengit import "$storage" "$tenant" "$repository" "$principal" fetch-prune-topic "$source" \
  --map refs/heads/topic refs/remotes/origin/topic "$old_topic_tip" --prune --json
```

Pruning applies only to absent `refs/heads/` sources mapped to
`refs/remotes/` with an exact old ID. The importer rechecks the source
inventory after verifying the selected objects. A present source follows the
ordinary fast-forward rules. Include additional mappings to publish their
updates and the deletion in one transaction. A stale destination tip refuses
the whole transaction. Initial import and mapped fetch without `--prune`
retain all tracking refs. Use `--force --prune` when a single upstream refresh includes both a
rewritten branch and a deleted branch. Supply explicit mappings and the old
destination ID for each existing ref. The rewrite and deletion commit in the
same transaction. Only present source mappings request force. A missing branch
can still delete only its explicitly mapped tracking ref at the leased old ID.

## Ancestry and publication

For branches and remote-tracking refs, the new target must be a commit. When an
old ID is supplied, it must be reachable through actual commit-parent edges
from the selected new tip. A commit merely present in the source, a tree link
or an annotated-tag target is insufficient. Merge parents are all considered.
Missing history, including a shallow boundary that prevents closure validation,
refuses the request. An existing tag may only be reasserted at its identical
target; a different tag value is refused.

### Deliberately accept rewritten history

Use `--force` with explicit mappings when the source branch was rebased or a
tag was replaced. Supply the destination's independently observed old ID just
as for a fast-forward fetch:

```sh
frankengit import "$storage" "$tenant" "$repository" "$principal" fetch-origin-rewrite "$source" \
  --map refs/heads/main refs/remotes/origin/main "$old_tip" --force --json
```

This permits non-fast-forward branch updates and tag replacement for each
present source mapping. It still requires the complete selected object graph,
commit targets for branch destinations, exact old IDs, current hidden-ref
authorization and protected-branch policy. A stale old ID refuses the entire
atomic request, including companion mappings. Force never refreshes an old ID
or grants a policy exception. `--force` without a mapping is invalid.

The force bit on each present source mapping is part of canonical request
identity even when that update would also be valid without it. A prune-only
batch has ordinary delete commands under either flag combination. Retain the
same flags when retrying. Changing a sealed update’s force bit under the
original key is refused.

### Verification and admission

Selection retains source namespace kind requirements too: mapping an invalid
source branch to a tag cannot make it valid. Unselected source object closures
are not imported. The complete bounded source ref advertisement and HEAD are
still read and revalidated, so malformed source controls or drift in an
unselected ref can refuse the request.

The importer verifies the selected native object graph before proving ancestry.
Both proofs and placement read the same private, re-identified spool. Placement
does not reread mutable source object paths. Before placement, the complete
source layout, HEAD and refs are compared with the original source snapshot.
A packed source still verifies and charges every member of each loaded pack;
an unrelated malformed member cannot be used to avoid pack authentication.

The existing source-import admission seals the sorted destination old/new
commands and publishes them atomically. Current repository incarnation,
hidden-ref authorization, protected-branch policy and exact old tips are checked
there. Selecting another source name or using the local fetch API does not
grant an authorization exception. Source bytes remain quarantined until this
ordinary publication path permits them.

The principal is an attribution supplied by a trusted local operator. This
entrypoint does not authenticate a remote server or implement a network fetch
transport. Its authority is the destination's existing native admission.

## Bounds, receipts and uncertain responses

The default native-body ceiling remains 512 MiB.
`--max-expanded-mib 1..1048576` selects the existing bounded import profile.
Packed-input, per-object, graph and ref limits remain independent. A single
ancestry work allowance covers every mapping, so adding a mapping cannot
renew the proof budget. Branch and tracking mappings with identical new and
expected-old tips share a verified ancestry walk within that fetch. Each
destination still consumes one work unit and carries its own expected-old check
through admission. A local or leading global `--timeout-secs` covers the
whole operation; when both are supplied the smaller ceiling wins. Source reads,
proofs, private custody, admission and cooperative signal cancellation share
the caller's original request context.

Mapped `--json` output uses `"type":"local_git_fetch_outcome"`. Its remaining
fields have the existing atomic import receipt semantics: immutable transaction
and decision IDs, command count, terminal commit or refusal, and a separate
node cleanup observation. It never prints the retry key or source path.
A committed result exits 0, a canonical refusal exits 3, and an input, staging,
I/O or cleanup error exits 2. A terminal decision can remain valid even if
cleanup later reports an error.

After a lost response, keep the original principal, key, force flag and exact
destination old/new commands. Repeating that request can recover the original decision
even after later operations advance the repository. Equivalent source paths,
direct versus symbolic source aliases and mapping order do not create a new
request identity when they produce the same commands. A changed selected tip
under a previously sealed key is a different request and is refused.

If the source has moved or is unavailable, recover without reading it:

```sh
frankengit outcome "$storage" "$tenant" "$repository" --trusted-local \
  --principal "$principal" --idempotency-key fetch-origin-next
```

For a SHA-256 destination, add `--object-format sha256` to `fg refs` and
`fg outcome`. Neither an error nor an absent or nonterminal observation proves
rollback. Resolve the original request before replacing its key or expectations.

## Library entrypoints and coverage

`OneNode::fetch_loose_git_directory_durable_in` accepts
`&[BundleRefMapping]` under the default body ceiling.
`fetch_loose_git_directory_with_byte_limit_durable_in` adds an explicit ceiling.
`fetch_loose_git_directory_with_policy_durable_in` additionally accepts
`LocalGitFetchUpdatePolicy::AllowRewrites` and an optional body ceiling. The
existing entrypoints retain `FastForwardOnly` semantics and request identities.
Callers create the matching import request context once, then retain it through
the complete operation. These APIs reuse the existing mapping type, quarantine
and source-import admission; they do not introduce another authority store.

```sh
cargo test -p fgit-node --lib loose_import::fetch:: -- --test-threads=2
cargo test -p fgit-node --lib loose_import::mapped_native_tests:: -- --test-threads=1
cargo test -p fgit-node --lib mapped_fetch_ancestry_consumes_verified_disk_custody
cargo test -p fgit-cli --bin fg import_command:: -- --test-threads=2
cargo test -p fgit-cli --test local_git_fetch -- --test-threads=1
```

The native cases use actual loose and index/pack files in both hash formats,
canonical admission, source deletion and cold reopen. They cover repeated
updates, alias-equivalent retry, changed-target key reuse, atomic old-tip
conflicts, current hidden/protected-ref policy, cancellation, byte limits,
source snapshot drift and tampered private spool bytes. Rewrite cases also cover
branch and tag replacement, stale leases, current policy, force-bound retry keys
and recovery after later updates and source removal. The CLI integration drives
fresh `fg` processes through create, advance, rewrite, refusal and original-outcome
recovery in both hash formats. These checked-in cases describe intended coverage; execution results
must be reported against the tested revision.
