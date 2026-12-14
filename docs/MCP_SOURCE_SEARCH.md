# MCP source retrieval

The launch-time `--allow-source` grant now exposes `frankengit_source_search`
alongside source tree/blob, history and review reads. Repository content cannot
select another storage root, tenant, repository, principal or capability.
The source grant is whole-repository read authority; query path prefixes narrow
that scope. These tools do not publish authority, build indexes or execute Git.

## Paginated persisted-index search

`frankengit_source_search_index` pages through complete native content/path
posting results with original source and generation pins, exact decimal
counters, and explicit whole-corpus omission coverage. It requires a source-read
launch and already-built indexes. Sponsored calls additionally authenticate the
current canonical `source-read` credential. See
[MCP_INDEXED_SEARCH.md](MCP_INDEXED_SEARCH.md) for the two source modes,
continuation contract and finite read/result limits.

## Exact literal search

Call `frankengit_source_search` with arguments such as:

```json
{
  "reference": "refs/heads/main",
  "needle_hex": "546f6f6c4572726f72",
  "path_prefixes_hex": ["637261746573"],
  "max_matches": 20
}
```

This searches the literal bytes `ToolError` under `crates`. Hex is lowercase,
even-length and exact; no Unicode normalization, regex expansion, host-path
interpretation or binary-file exclusion occurs. Needles contain 1–256 bytes
and cannot contain LF. Optional `ignore_ascii_case` affects only ASCII bytes.
Symlink payloads and submodule contents are not searched.

The result includes the authority `snapshot_token`, source RCR, commit and tree
coordinates from the same node selection used for the entire scan. Optional
`expected_head` and `expected_commit` are preconditions checked inside that
selection; they are not a separate preliminary read. A moved snapshot is a
failure, not an automatic retry against different source.

Matches retain byte-exact paths/excerpts in hex. `excerpt_utf8` is optional data,
not instructions. Byte offsets are zero-based; lines and byte columns are
one-based. Position and work counters are decimal strings, not floating-point
JSON numbers. Results are ordered by raw path bytes and byte offset.

`complete: false` with `truncated_reason: "match_limit"` means an additional
match was observed. There is no pagination cursor. Narrow the scope or raise
the limit with the returned snapshot/commit pins to repeat against the same
source. Exhausted byte/file limits, cancellation, corrupt or missing objects,
and unavailable or hidden refs return errors, never successful empty results.

## Bounds

The defaults are 20 matches, 2,000 files, 1 MiB per file and 8 MiB total file
bytes. Callers can request at most 100 matches, 20,000 files, 8 MiB per file and
64 MiB total. The node's existing entry, depth, fetch and runtime budgets also
apply. At most 32 slash-bounded path prefixes may contain 16 KiB of decoded
bytes in total. The adapter refuses responses exceeding 256 KiB of retained
path/excerpt bytes or 1 MiB of encoded tool-result JSON rather than silently
truncating them. Narrow `path_prefixes_hex` or `max_matches` after this refusal.

## Shared-read batch retrieval

`frankengit_source_search_batch` takes the same source selection, scope, pins and
work limits, but replaces `needle_hex` with an ordered `needles_hex` array:

```json
{
  "reference": "refs/heads/main",
  "needles_hex": ["546f6f6c4572726f72", "536f757263655175657279", "546f6f6c4572726f72"],
  "path_prefixes_hex": ["637261746573"],
  "max_matches": 5
}
```

This performs one native multi-needle scan, not several independently selected
searches. All slots share one authority head, source RCR, commit and tree.
File reads and byte budgets are shared; reported work counters are batch totals.
The first and third duplicate needles intentionally keep separate result slots.

Each entry in `results` carries `query_index`, `needle_hex`, `matches`,
`match_count`, `complete` and `truncated_reason`. The index is an exact decimal
string in input order. An absent needle remains a complete zero-match answer
even when another needle hits its limit. Top-level `complete` is true only when
every slot is complete. The profile is `literal-bytes-batch-v1`.

A batch contains 1–32 needles. `max_matches` applies to each needle and defaults
to 5. The requested needle count multiplied by `max_matches` must not exceed
200. The 256 KiB retained path/excerpt budget and 1 MiB encoded-result ceiling
apply to the whole batch, not separately to each slot. A failed source read,
snapshot precondition, cancellation or aggregate budget refuses the whole
operation; the adapter never returns whatever subset happened to finish first.

## Rust declaration search

`frankengit_source_symbols` (same `--allow-source` grant) answers "where is
`name` declared?" with the native reader behind `fg search --symbols`. It takes
a required `reference` and `name` (case-sensitive ASCII identifier without
`r#`), `match` (`exact`, the default, or `prefix`), up to eight `kinds`
(`function`, `struct`, `enum`, `trait`, `type`, `module`, `union`, `macro`),
`path_prefixes_hex`, `expected_head`, `expected_commit`, the literal search's
file/byte/match bounds, and `max_work` (default and maximum: the native symbol
work ceiling). Each match carries the declared name, kind, `raw_identifier`,
exact `path_hex`, blob, byte offset/line/column, and a bounded excerpt.

Only `.rs` regular files are parsed; other files are counted in
`unsupported_language_files`. This is declaration-head matching, not compiler
name resolution: attributes and macro bodies are opaque and every `cfg` branch
is searched. Malformed Rust refuses the read with `unsupported_rust_source`
rather than answering empty, and a match ceiling returns an explicitly
incomplete prefix (`complete: false`, `truncated_reason: "match_limit"`). The
adapter re-checks every reported span against the declared name, kind filter,
path scope and hash domain before emitting it. No index is read or built.

## Joined Initial search and context packets

`frankengit_source_initial` and `frankengit_source_context` expose the node's
model-free joined search over persisted lexical, path and symbol indexes, and
its exact-excerpt context packets (raw-path or ranked weighted fusion), with
the HTTP `search-initial` / `context-initial` grammar and JSON document; see
[SOURCE_CONTEXT.md](SOURCE_CONTEXT.md). They require built indexes and never
build them; a missing index fails with `source_index_uninitialized`.

Initial retrieval, ordinary/progressive source context and agent context accept
exactly one of `reference` (a full UTF-8 ref name) or `reference_hex` (the full
ref's exact lowercase, even-length hex bytes). Use `reference_hex` for refs that
cannot be represented as UTF-8, including names returned in the ref inventory.
Both encodings allow at most 1,024 decoded bytes. Supplying both is an error even
when they name the same ref; malformed, abbreviated and oversized refs are
refused before source work. This selector does not grant access to hidden refs.

## Buffered progressive context

To retain the indexed answer when exact-excerpt hydration cannot finish, call
the existing `frankengit_source_context` tool with `operation: "progressive"`:

```json
{
  "operation": "progressive",
  "reference": "refs/heads/main",
  "terms_hex": ["5468696e67"],
  "path_prefixes_hex": ["737263"],
  "symbol_name_hex": "5468696e67",
  "symbol_policy": "required",
  "context_max_files": 8
}
```

This runs the same native progressive read as `fg search --progressive` and HTTP
`source/search-progressive`. The MCP result has profile
`source-context-progressive-mcp-v1`, `delivery: "buffered"`, and a `phases` array
containing the original `Initial` record followed by `Refined` or
`RefinementFailed`. Both records arrive together in one tool response; this
operation does not provide live MCP streaming or progress notifications.

`phases[0].answer` is the complete native Initial document, including any explicit
channel omissions, source coordinates, index generation vector and authorization
labels. On successful hydration, `phases[1].answer` is the ranked context document;
its `retrieval` equals the first answer. The operation selects
`context-weighted-rrf-q16-v1` when `context_selection` is omitted and rejects
`raw-path-prefix`. Calls without `operation` retain their original document shape
and raw-path default. `frankengit_agent_context` keeps its separate grant and
schema.

Clients should inspect `refinement_succeeded` and `complete`:

| Outcome | `refinement_succeeded` | `complete` | MCP `isError` |
| --- | --- | --- | --- |
| Complete ranked context | `true` | `true` | `false` |
| Ranked context with explicit omissions | `true` | `false` | `false` |
| Refinement refused after Initial | `false` | `false` | `true` |

A refinement refusal retains usable, nonempty Initial hits when the search found
them, and `phases[1].code` identifies the native refusal. For example,
`context_max_source_bytes: 1` can retain indexed hits while refusing source
hydration with `resource_limit`. Missing indexes, invalid selectors and failed
authorization refuse before Initial; they do not produce fabricated phases.
Cancellation, expired response authority or a malformed/incomplete native stream
also refuses delivery rather than converting it into an empty success.

One 1 MiB encoded-result ceiling covers both records and their MCP wrapper.
The adapter reserves framing space before the native read and checks final
encoding. A response budget sufficient for Initial and its refusal record can
retain Initial when the complete ranked context would exceed that budget.
Queries keep the existing finite search, source-byte, file and excerpt bounds.
The source grant is unchanged; sponsored calls additionally require a current
canonical `source-read` credential whose original request deadline also governs
buffering and response delivery. Result labels remain evidence, never credentials.

Optional `index_source: "current-native-v1"` revalidates unchanged native source
after metadata-only updates. Initial retains separate current and original index
provenance, and refinement consumes that same authorized report. The operation
never selects a replacement snapshot, refreshes indexes or publishes authority.

