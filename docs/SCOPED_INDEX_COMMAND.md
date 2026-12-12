# Native scoped-index operator command

`fg-index-scope` builds, queries and recovers the explicit path-scoped lexical
indexes described in [SCOPED_SOURCE_INDEXES.md](SCOPED_SOURCE_INDEXES.md). It
opens an EXISTING repository node, authenticates its authority head and uses
the native scoped APIs; it does not create a repository or call external Git.
All commands require `--trusted-local`. This is an operator interface, not an
HTTP permission or a grant derived from a search prefix.

Build the binary using the repository's pinned toolchain:

```bash
cargo build --locked -p fgit-node --bin fg-index-scope
```

The unified `fg index scope` command uses the same implementation. Both forms
require a trusted local node. Use a private candidate directory outside the
repository and retain each record for recovery.

## Build only the selected code subtree

```bash
mkdir -m 700 "$CANDIDATE_DIR"
fg-index-scope build "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 \
  refs/heads/main --trusted-local --prefix crates/fgit-node \
  --candidate-file "$CANDIDATE_DIR/node-index-first.json"
```

Use the repository's actual hash format. Repeat `--prefix` for a union, or use
`--prefix-hex` for exact non-UTF-8 repository path bytes. This creates a distinct
scope history, not a replacement for the whole-repository index. An existing
scope requires `--predecessor-token` with its exact prior index token and a NEW
candidate-record filename. `--expected-head` and `--expected-commit` optionally
pin canonical source. The source can move after selection; a build receipt
names its original source, not guaranteed freshness when stdout is delivered.

An unrelated oversized tracker or fixture outside the union is not read as a
source blob. Selected regular files above the per-file limit are verified and
recorded as explicit omissions; their bytes still consume the source budget.
Host limits, corruption and exhausted aggregate limits refuse the build.
Build limits can be reduced with `--max-file-bytes`,
`--max-source-bytes`, `--max-files`, `--max-entries` and `--max-depth`.

When the selected union has omissions, build and refresh return schema 2 for
ASCII or schema 4 for Unicode
with `coverage_complete: false`, `omitted_files` and `omitted_source_bytes`.
Both counts are decimal strings. Search the same scope and check the
`index_token` to inspect the paths and reasons for that generation.
Complete publications use schema 1 for ASCII or 3 for Unicode. Candidate
records and recovery keep schema 1 for both profiles.

### Search Unicode words in a large repository

Choose the [Unicode word profile](UNICODE_SOURCE_SEARCH.md) explicitly on
build and every search page. This example uses a fresh scope.

```bash
base=("$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 refs/heads/main --trusted-local --prefix src)
profile=(--token-profile unicode-word-postings-v1)
env fg index scope build "${base[@]}" "${profile[@]}" --candidate-file "$CANDIDATE_DIR/src-unicode.json"
env fg index scope search "${base[@]}" "${profile[@]}" --term 'İSTANBUL'
```

Unicode results name `token_profile`. The match above spans nine original
bytes for the spelling `İSTANBUL` even though its lowercase form needs ten.
Repeat the original query bytes on continuation. A query under a different
profile fails even for an ASCII term. To change profiles, rebuild the same
scope with its exact `--predecessor-token` and a fresh candidate file.
Refresh inherits the authenticated predecessor's profile. Refresh and
recovery both reject `--token-profile`.

### When the snapshot exceeds whole-tree limits

For a file-count or total-source refusal, choose a smaller explicit scope.
For example, to search `src` and `tests` independently, select the same
authority head and commit for both builds. The following Bash example
uses a SHA-1 node and requires `jq`. It stops if the first branch page
does not contain main. Use the branch listing's continuation for a larger
inventory and keep the head fixed across pages. Use `env fg` to select
the executable on PATH because Bash also has an `fg` job-control builtin.

```bash
set -euo pipefail
node=("$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX")
page=$(env fg branch list "${node[@]}" --trusted-local --object-format sha1 --limit 100)
head=$(jq -er '.snapshot_token' <<<"$page")
tip=$(jq -er '.branches[] | select(.reference_hex == "726566732f68656164732f6d61696e") | .tip' <<<"$page")
base=("${node[@]}" sha1 refs/heads/main --trusted-local --expected-head "$head" --expected-commit "$tip")
for scope in src tests; do
  env fg index scope build "${base[@]}" --prefix "$scope" \
    --candidate-file "$CANDIDATE_DIR/$scope-first.json"
  env fg index scope search "${base[@]}" --prefix "$scope" --term runtimebuilder --limit 100
done
```

Each scope has its own index token, cursor and omission inventory. This example
prints the first page per scope. It leaves whole-tree lexical and symbol heads
unchanged. A second build needs the corresponding predecessor and a fresh
record. To reuse postings, use `fg index scope refresh` with the same scope,
`--predecessor-token` and a new `--candidate-file`.

### Include the other root entries and read every page

Use the same `node`, `head`, `tip` and `base` as above. This alternative
builds one union for `src` and `tests` together and a second for the remaining
root entries, including dotfiles. Use fresh candidate paths and previously
unpublished scopes. Both groups must fit their own budgets. The example
requires a single complete root page with both directories and at least one
other entry. For larger roots, finish paging the pinned tree before grouping
entries. Keep names in hex throughout.

```bash
root=$(env fg --timeout-secs 300 tree "${node[@]}" --trusted-local --object-format sha1 \
  --ref refs/heads/main --expected-head "$head" --expected-commit "$tip" --limit 100)
jq -e '(.has_more == false) and (.next_after_hex == null) and
  (.entries | length > 2) and
  (any(.entries[]; .name_hex == "737263" and .kind == "directory")) and
  (any(.entries[]; .name_hex == "7465737473" and .kind == "directory"))' \
  <<<"$root" >/dev/null
names=$(jq -er '.entries[].name_hex' <<<"$root")
code=()
rest=()
while IFS= read -r hex; do
  case "$hex" in
    737263|7465737473) code+=(--prefix-hex "$hex") ;;
    *) rest+=(--prefix-hex "$hex") ;;
  esac
done <<<"$names"
for group in code rest; do
  if [[ $group == code ]]; then paths=("${code[@]}"); else paths=("${rest[@]}"); fi
  built=$(env fg --timeout-secs 300 index scope build "${base[@]}" "${paths[@]}" \
    --candidate-file "$CANDIDATE_DIR/$group-union.json" --pack-max-blob-mib 64)
  token=$(jq -er '.index_token' <<<"$built")
  number=$(jq -er '.index_number' <<<"$built")
  cursor=()
  while true; do
    result=$(env fg --timeout-secs 300 index scope search "${base[@]}" "${paths[@]}" \
      --term runtimebuilder --limit 100 --index-token "$token" --index-number "$number" \
      "${cursor[@]}")
    jq -c '{scope_sha256, hits, omissions, complete_within_scope, next_after}' <<<"$result"
    after=$(jq -r '.next_after // empty' <<<"$result")
    [[ -n $after ]] || break
    cursor=(--after "$after")
  done
done
```

An empty cursor ends pagination for that group. Check the omissions on
each scope before interpreting missing matches. Even if every root name
was selected, a verified oversized file can still contain the term.
These two publications are independent. If one fails, retain the other
receipt and recover the failed candidate before retrying. Enumerate the
root again at a new source selection so newly added entries are visible.

### When one selected blob exceeds the local storage allowance

For a new repository, [choose an import path that admits the blob](LOCAL_SOURCE_IMPORT_PROFILES.md#reachable-object-byte-profiles)
before building the index. A file-backed bundle import can use
`--max-blob-mib 64`. That allowance applies only during import.

If the serving node admitted large blobs, the standalone writer must also
open storage with a sufficient allowance. For example, append
`--pack-max-blob-mib 64` to **build and refresh** for a 45 MiB blob.
The writer accepts canonical decimal values from 1 to 256 MiB. With no
option it retains the default 32 MiB storage ceiling. Explicit values select
the normal pack storage profile including separate framing space, with the
ordinary buffered ceiling as a floor. This option does not reduce that floor,
raise the 32 MiB buffer or change the 8 MiB default indexing limit.

The writer streams and verifies oversized blobs before recording a
`file_bytes` omission. The full verified length still counts against the
corpus and fetch budgets. An invalid commitment or exhausted budget refuses
publication. Search and recovery reject the writer option.

## Search, paginate and retain independent floors

```bash
fg-index-scope search "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 \
  refs/heads/main --trusted-local --prefix crates/fgit-node \
  --term needle --channel content --limit 100
```

Terms are whole words under the selected profile, folded and ANDed within
`content` or `path`. The default is `ascii-word-postings-v1`.
Repeat `--term` or use `--term-hex`. Optional `--filter-prefix` and
`--filter-prefix-hex` further restrict the query INSIDE the indexed union; they
do not select a different index. Work and payload reads can be narrowed with
`--max-work` and `--max-payload-bytes`.

Output explicitly states `coverage: "explicit-path-union"`,
`whole_repository: false`, the canonical `scope_prefixes_hex`, and scope SHA-256.
`complete_within_scope` is not a negative answer about the rest of the repository.
For omission-bearing generations, schemas 2 and 4 report `coverage_complete: false`,
the omission inventory and a separate `page_complete` flag;
`complete_within_scope` stays false even after the final matching page.
All counters, including document IDs, generation numbers, offsets and cursors,
are decimal JSON strings. Preserve their exact values rather than round them.
Paths and terms are hex, so raw name bytes never become terminal control text.

To continue a page, repeat the identical scope, token profile, terms, channel and query
filters, then pass the returned `next_after` as `--after`, `snapshot_token` as
`--expected-head`, `source_commit` as `--expected-commit`, and `index_token` /
`index_number` as `--index-token` / `--index-number`. Both parts of a checkpoint
are mandatory. `--minimum-index-token` / `--minimum-index-number` retain an
independent anti-rollback floor, including when reading an older exact generation.
A bare cursor refuses before opening the node. This interface, like the native
API, carries explicit repeated query inputs, not a signed query-bound cursor.

Every query authenticates current visibility before index disclosure. Metadata
changes can make the scoped index stale; there is no automatic refresh, source
scan, revalidation, fallback, retry or checkpoint reset. Whole-tree CLI/HTTP and
browser readers remain separate and unchanged.

## Write-ahead candidate record and recovery

Before any index payload staging or head update, the build's native barrier
writes the original candidate token with the namespace, repository incarnation,
full reference bytes, canonical scope, supplied source pins and predecessor.
It exclusively creates the named file with mode 0600, synchronizes its contents
and synchronizes the parent directory before native publication may proceed.
An existing filename, partial write or synchronization failure refuses without
allowing this invocation's index effects. Suspect files remain for inspection;
the command never overwrites, deletes, takes over or resets a candidate record.

The parent must already be a real private 0700 directory under trusted operator
control. This durable-record profile is Unix-only; unsupported hosts refuse
build rather than weaken it. It is not a hostile-same-user filesystem sandbox,
a lease or protection against independent changes to ancestor directories.
A record is NOT evidence that publication happened, even after a crash.

```bash
fg-index-scope recover "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 \
  refs/heads/main --trusted-local --prefix crates/fgit-node \
  --candidate "$ORIGINAL_CANDIDATE_TOKEN"
```

Copy the original token and exact scope from the retained record, checking its
namespace and incarnation against the node. Recovery never publishes or retries.
`active` and `superseded` establish membership in the selected verified history
and exit zero. `uninitialized` and `not_in_selected_history` emit JSON and exit 2;
they do not prove an earlier write was canceled. Failure exits 1. A missing or
hidden current ref still prevents disclosure, including during recovery.

Each command waits for its existing finite native request to settle and shuts
down the node before writing stdout. Default OS termination is not a cooperative
drain protocol; after interruption inspect the candidate record and use recovery.
Output or shutdown failure does not roll back a confirmed index. Keep the record
even after a successful build. Simultaneous server/operator access still needs
native backend integration evidence; this command adds no new locking authority.

The focused authored coverage includes parser refusals, lossless u64 boundaries,
exclusive filesystem records and real-process build/search/recovery over native
TreeFS/Fsqlite fixtures. It does not establish native test passes, crash safety
under power loss, whole-repository scale, automatic maintenance or index GC.
