# Unicode source and path search

`unicode-word-postings-v1` adds explicit Unicode word indexing to the existing
native lexical index. The default remains `ascii-word-postings-v1`; existing
ASCII generations, segment encodings and query behavior remain compatible.
Queries must select the same token profile as the retained generation, even
when the query text itself happens to be ASCII.

This profile is available to native whole-repository and scoped builders,
incremental refresh, exact and current-source reads, ranked queries, Initial
retrieval, excerpt hydration, and authenticated Agent Protocol context packets.
CLI, HTTP and MCP selectors are described below. The JavaScript
[source package](SELECTED_SOURCE_PACKAGE_OPERATOR.md) and
[byte proof](SPARSE_SOURCE_PROOFS.md) commands can consume a saved native
Unicode context, including one with file omissions. Their verification
covers selected source bytes. The [remote source context operator](REMOTE_SOURCE_CONTEXT.md#query-and-source-constraints)
can also query these indexes directly, inspect captures offline and continue
from the pinned profile in a session. In the [code browser](BROWSER_INDEXED_SEARCH.md),
select **Unicode 17** under **Indexed words** for content, paths or combined
search. The browser checks its local tokenizer tables before sending the query.

## Word semantics and byte spans

The profile pins Unicode 17.0.0 alphanumeric characters, combining marks and
underscore as word characters. A word is a complete consecutive sequence of
those characters. Each character is lowercased independently. This deliberately
does not perform Unicode normalization, full case folding, stemming or
language-specific segmentation. For example, composed `é` and decomposed
`e` followed by an acute mark remain distinct tokens, and consecutive CJK
characters form one word until a delimiter is encountered.

Invalid UTF-8 bytes delimit words without discarding valid text elsewhere in a
Git blob or raw path. Path prefixes and path order continue to use original
bytes and slash-component boundaries. No path is normalized as a host path.

Queries accept 1–32 complete tokens of at most 128 input bytes each. Lowercase
expansion may occupy up to 384 normalized bytes. Unicode source words can occupy
up to 1,152 original bytes, provided their normalized representation fits the
384-byte limit. This source envelope preserves equivalent spellings that shrink
when lowercased, such as the Kelvin sign. A whole oversized word is skipped;
the tokenizer never creates a match from its truncated prefix or suffix.
ASCII retains its existing 128-byte word limit.

Every posting retains the original byte offset **and original byte length**.
For example, `İSTANBUL` occupies nine source bytes but lowercases to the ten-byte
`i` + combining dot + `stanbul` token. Its result span still covers exactly nine
source bytes. Hydration verifies the original token boundaries and normalized
contents before exposing an excerpt. Refresh, caches, compaction and ranking
preserve those original spans.

## Build or rebuild explicitly

Use the normal trusted-local index command with a trailing profile selector:

```bash
frankengit index "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 refs/heads/main \
  build genesis --token-profile unicode-word-postings-v1
```

`genesis` requires that no lexical generation is active. To switch an existing
ASCII index to Unicode, supply the exact preceding generation token instead:

```bash
frankengit index "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 refs/heads/main \
  build "$PREVIOUS_INDEX_TOKEN" --token-profile unicode-word-postings-v1
```

Use `sha256` for a SHA-256 repository. `fg-index` accepts the same arguments.
The existing source-selection, predecessor CAS, cancellation and ambiguous
publication recovery rules still apply. Building a derived index does not
create a Git commit or advance a repository reference.

Incremental `refresh` inherits its predecessor's token profile. It does not
silently switch an ASCII generation to Unicode or rewrite the original source
provenance. An explicit rebuild performs a profile migration.

To create Unicode indexes automatically, use
`fg index maintain --token-profile unicode-word-postings-v1` or add
`--index-token-profile unicode-word-postings-v1` to HTTP or MCP lexical
maintenance. Repeat the selector on resume. An unpinned worker inherits an
existing Unicode generation. See [worker setup and migration](SOURCE_INDEX_WORKER.md#maintain-a-unicode-index).

For [explicit path unions](SCOPED_INDEX_COMMAND.md#search-unicode-words-in-a-large-repository),
`fg index scope build` and `fg index scope search` take the same selector.
Scoped refresh reports the profile of the activated generation, including
when oversized files have been omitted. Scope tokens and candidate records
belong to that path union alone.

## Query from the CLI

```bash
frankengit search --indexed-current "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" refs/heads/main \
  --trusted-local --token-profile unicode-word-postings-v1 --term 'İSTANBUL'

frankengit search --ranked --indexed-current "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" refs/heads/main \
  --trusted-local --token-profile unicode-word-postings-v1 --term '東京' --term 'naïve'

frankengit index "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 refs/heads/main \
  query path 'İstanbul' --token-profile unicode-word-postings-v1
```

`fg agent context` accepts the same `--token-profile` selector alongside its
existing trusted-local sponsor, source, budget and term options. The selected
profile is bound into the sealed intent and returned context evidence.
Existing source and generation pins remain mandatory for continuation; repeat
the selected profile along with the original query.

## HTTP and MCP

The existing source forms accept `token_profile=unicode-word-postings-v1`.
Terms are still supplied as original UTF-8 bytes in lowercase hexadecimal.
For example, the word `東京` is `term_hex=e69db1e4baac`. The field is supported by
indexed search and the shared Initial/context/agent-context grammar.

The MCP tools accept the same optional `token_profile` string alongside their
existing `terms_hex` array. They forward original query bytes to the native
parser, rather than feeding a potentially longer normalized term back through
the 128-byte input limit. Source-read grants, sponsor credentials, visibility,
generation selection, output limits and cancellation remain independently
checked. An unknown profile or a query/index profile mismatch refuses the read.

| Result | ASCII schema | Unicode schema |
| --- | --- | --- |
| Indexed search, complete coverage | 1 | 3 |
| Indexed search, retained file omissions | 2 | 4 |
| Initial retrieval and hydrated context | 1 | 2 |
| Agent context document | 1 | 2 |

Unicode responses name `token_profile` explicitly. The omission profile is
`unicode-word-postings-omissions-v1`. Pagination completion still does not imply
coverage of omitted files, and omission inventories remain bound to the whole
generation. Exact/current-source modes continue to keep original and current
source provenance distinct.

## Persistent identity and compatibility

Unicode postings use segment format 2 with an original-length column. Complete
Unicode manifests/evidence use version 3; Unicode generations with file
omissions use version 4. Empty and omission-only generations also bind the
profile, so they cannot be mistaken for legacy ASCII indexes. The builder
fingerprint binds the Unicode version, mark-table source commitment, and token
limits. Ranked continuation fingerprints bind the token profile as well.

The implementation uses the pinned Rust Unicode tables and a checked-in,
licensed Unicode 17 mark-range table. A compiler with a different Unicode
table version refuses this profile instead of silently changing persisted
index semantics. No new runtime, external tokenizer or database is introduced.
