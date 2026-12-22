# Exact source context from Initial retrieval

`source-initial-context-v1` connects persisted Initial retrieval to verified
native source bytes. `OneNode::hydrate_source_initial_local_in` consumes an
`InitialReport`, an independent `&SourceReadContext`, and
`source_retrieval::context::ContextLimits`. It does not
initialize, refresh, publish, or silently change either index generation.

The embedding must already authorize whole-repository reads. The supplied
context must match the report's retained host/namespace labels before planning
or source I/O. A saved report is not a capability. Hydration reselects current canonical visibility with the
report's exact authority-head and commit pins, checks repository/incarnation/hash
format and the source RCR/tree/forge position, then resolves only selected paths
through the existing bounded TreeFS source. Symlinks and gitlinks cannot become
context files. A source or policy move is a refusal, not an automatic retry.

Candidates are the union of content, path, and available symbol results, deduped
by raw path. Conflicting identities or lengths cannot merge. By default, the first
`max_files` distinct raw-byte paths are selected; `candidate_files` and
`omitted_files` make this deliberate selection visible. Omitted index coverage,
result truncation and unavailable optional symbols remain in the original
retrieval, not replaced by successful empty channels.

Every selected blob is decoded and commitment-checked once per path. Lexical
spans must match complete words under the index's ASCII or
[Unicode](UNICODE_SOURCE_SEARCH.md) profile. Symbol names and raw-identifier
markers must agree with original source bytes. Path spans address path bytes,
never content offsets. Source spans get bounded byte-radius windows; overlapping
and adjacent windows are merged. Path-only hits get a bounded preamble, including
an empty excerpt for an actual empty file. Excerpts are exact bytes, not UTF-8
normalizations or line/column approximations.

Defaults: eight files, 128 bytes on each side of source spans, 64 MiB total source
allowance, 256 KiB retained excerpts. Hard ceilings: 32 files, 4096-byte radius,
64 MiB source, 1 MiB excerpts, 4096 anchors and 128 merged windows. Before I/O,
source allowance is evenly partitioned over the selected paths; the native blob
allocation ceiling is min(8 MiB, total allowance / selected files). Unused shares
are not borrowed. Authority, commits and directory trees retain their existing
independent shared native-read ceilings. A small excerpt does not authorize an
unbounded source decode. Source counters describe blob reads, not all metadata I/O.

Only the declared file selection is partial. Missing/corrupt backing, false
spans, cancellation, exhausted source/excerpt/window budgets or incomplete
hydration abort the whole response. `complete()` also requires the original
retrieval's full coverage; it never asserts excerpts contain entire files.

Repository text is available through `untrusted_bytes()`. This output is not an
Agent Protocol ContextPacket, run authorization, prompt-injection detector,
compiler-resolved graph, signed proof, durable context archive, or retention pin.

## Native reference bytes

The browser search reference field and the operator query's `reference`
accept a full native ref such as `refs/heads/main`, or `hex:` followed by its
exact lowercase hex bytes. For example, `hex:726566732f68656164732fff`
selects the non-UTF-8 ref whose last byte is `ff`. The same spelling works
through literal, batch, regex, indexed, combined and progressive search, context
acquisition, pinned membership proofs and source packages. Native package proof
capture forwards hex spellings through `fg verify-read --ref-hex`.

The limit is 1024 decoded bytes in either spelling. Names are never trimmed or
Unicode-normalized. Requests contain exactly one of `ref` or `ref_hex`; source
responses must return matching bytes and the exact UTF-8 text, or `null` when
those bytes are not valid UTF-8. Operator selection files keep the existing
`ref` field with the same text-or-`hex:` value; they do not gain a second
`ref_hex` field. Keep the original reference spelling when replaying a saved
sparse context proof, whose independent selection record is bound exactly.

## Result lineage and the original allowance

Hydration retains each contributing original row label. Files expose ordered
`authorization_labels()` and one `anchor_authorization_labels()` reference per
unchanged anchor. A saved `lineage_commitment()` binds the verified path, blob,
length, original labels, ordered anchors and exact excerpt offsets/bytes. The
commitment is minted after native blob/path/span verification and checked
against both saved bytes and original report membership before native return
and rendering. It does not authorize disclosure or claim a signed proof.

New lineage storage and wire metadata are conservatively reserved before native
source I/O under the original Initial `max_result_bytes`; no second result
allowance is introduced. `lineage_metadata_bytes()` exposes that reservation.
The nested retrieval keeps its original exact row-and-label byte count, so
rehydrating it does not accumulate charges for an earlier context. Excerpt and
source limits remain independent and unchanged.

The browser preserves the declared profile and checks row/file membership,
position domains, excerpt references and exact budget accounting. It does not
recompute native commitments or authenticate these unkeyed digests. Older
schema-1 responses without the profile remain explicitly `legacy-unlabelled`;
partial or mixed label declarations refuse. Context report downloads retain
the labels without treating them as reusable access credentials.

## Authenticated HTTP context

### Reuse after metadata-only changes

`index_source=current-native-v1` explicitly selects current-source revalidation
for `search-initial`, `context-initial` and `search-progressive`. It is also available as the same JSON
argument in `frankengit_source_initial` and `frankengit_source_context`, and as a
`field=value` argument to `fg search --initial`, `fg search --context` or
`fg search --progressive`.

The current visible native commit and tree must still match the original index
source. A metadata-only head movement can then reuse those immutable generations.
The returned current source and each index's original authority head, RCR, forge
position and generation remain distinct. Code changes, current visibility
failures, missing indexes, generation-floor mismatches and stale current-head
pins refuse. No read builds an index, rewrites its provenance or retries source
selection. Absent `index_source` retains the strict profile and its old encoding;
unknown selector values refuse with `unsupported_index_source`.

Native callers first obtain a `RevalidatedInitialReport` through
`search_source_initial_revalidated_local_in`, then pass it with independent read
authority to `hydrate_source_initial_revalidated_local_in`. The result is a
distinct `RevalidatedInitialContext`, with the same exact-file, excerpt, omission
and lineage accessors as `InitialContext`. It reports
`source-initial-context-revalidated-v1` on the wire. The shared hydration verifies
current native path/blob membership and every original row/anchor label. Its
additional lineage metadata is reserved against the retained original
`max_result_bytes` before source I/O; source/excerpt ceilings and the original
request deadline remain in force.

Both source modes support the default `raw-path-prefix` selection and the
explicit `context-weighted-rrf-q16-v1` ranked selection. Ranked current-source
hydration uses `hydrate_source_initial_revalidated_ranked_local_in` and returns
`ranked::RevalidatedRankedContext`, containing a `RevalidatedInitialContext` and
the same `ContextRanking` receipt used by the strict profile. It ranks only the
rows of its original revalidated Initial report, preserves every index source
and row label, and retains the current head and native commit pins during
hydration. Selecting ranking does not change the revalidated wire profile or
the original retrieval embedded in it.

For a real Agent Protocol packet with the same explicit reuse mode, see
[agent context](AGENT_CONTEXT_COMMAND.md#read-after-unrelated-metadata-changes).

### Request and result

```text
POST {repository-route}/api/v1/source/context-initial
Content-Type: application/x-www-form-urlencoded
Authorization: Bearer <read-scoped credential>
```

The endpoint reuses the complete `search-initial` grammar: `object_format`, full
`ref`, repeated `term_hex`, optional `path_prefix_hex`, exact source pins,
independent lexical/symbol checkpoint pairs, optional/required symbol options,
and aggregate retrieval limits. It adds four optional context budget fields
and one explicit selection profile:

| Field | Default | Range |
| --- | --- | --- |
| `context_max_files` | 8 | 1-32 |
| `context_radius_bytes` | 128 | 0-4096 |
| `context_max_source_bytes` | 67108864 | 1-67108864 |
| `context_max_excerpt_bytes` | 262144 | 1-1048576 |
| `context_selection` | `raw-path-prefix` | `raw-path-prefix`, `context-weighted-rrf-q16-v1` or `context-celf-v1` |

Zero radius preserves source matches themselves; path-only hits still receive a
two-byte-or-shorter preamble. All fields and both sets of limits are checked
before I/O. The existing `search-initial` endpoint rejects context fields and
remains index-only: requesting context never silently changes that contract.
The source gateway retains independent read scope, source-service enablement,
current credential-file checks, per-principal quota and transaction-key refusal.
No `Idempotency-Key` is allowed because this operation is not a transaction.

Retrieval and hydration run under one session request and one deadline. Source
movement between the phases fails without retrying against a new snapshot. A
response is buffered and bounded in full before sending; source evidence or
byte-budget failure cannot disclose a successful prefix of context files.

```bash
curl --fail-with-body --silent --show-error \
  -H "Authorization: Bearer ${FG_READ_TOKEN}" \
  --data-urlencode 'object_format=sha1' \
  --data-urlencode 'ref=refs/heads/main' \
  --data-urlencode 'term_hex=5468696e67' \
  --data-urlencode 'symbol_name_hex=5468696e67' \
  --data-urlencode 'symbol_match=prefix' \
  --data-urlencode 'context_max_files=4' \
  --data-urlencode 'context_radius_bytes=128' \
  "${FG_URL}${FG_REPOSITORY_ROUTE}/api/v1/source/context-initial"
```

The result has type `source_context_initial`, schema 1 and the context profile.
`retrieval` is the original joined response, using the unchanged lexical/symbol
response validators and retaining exact source, generation vector, coverage,
omissions and per-channel query evidence. Its zero source-read counters describe
index retrieval only. **Top-level** `source_blobs_read` and `source_bytes_read`
report actual context source reads. `source_file_limit` reports the fixed
per-selected-path allocation share. `candidate_files`, `returned_files`,
`omitted_files`, `selection` and `complete` expose selection
and coverage without confusing an omitted file with an empty one.

Each `files` entry has `path_hex`, native `blob`, `source_bytes`, typed `anchors`
and ordered `excerpts`, plus original `authorization_labels` and its saved
`lineage_commitment`. Each anchor includes `authorization_label` and
`position_domain`; `path` offsets apply to raw path bytes. Each excerpt has its
original `byte_offset`, lossless `untrusted_bytes_hex`, source-blob position
domain and reference to its file's commitment. The outer
`lineage_metadata_bytes` reports the additional reservation. Repository bytes never become control fields,
markup, commands, a JSON fragment or authorization. Hex conversion is chunked,
bounded and cancellation-checked; all output shares the existing gateway response
ceiling, including the nested retrieval. Neither a large requested excerpt limit
nor a successful native read overrides that final encoded-response ceiling.

## Opt-in deterministic document fusion

Use `OneNode::hydrate_source_initial_ranked_local_in(request, read, report, limits)`
in native code, or add this field to the HTTP request above:

```text
context_selection=context-weighted-rrf-q16-v1
```

The native method returns a `RankedContext` containing the unchanged source
context and a `ContextRanking`. For a `RevalidatedInitialReport`, use
`hydrate_source_initial_revalidated_ranked_local_in` to receive its distinct
`RevalidatedRankedContext` without changing the report's provenance. The
unranked native methods and omitted or
explicit `context_selection=raw-path-prefix` keep alphabetical selection and
the same selection behavior. `search-initial` remains index-only and rejects this field.
Unknown profiles, duplicate selectors and caller-supplied weights are refused.

For each available channel, collapse consecutive hits to distinct raw paths and
assign one-based document ranks in the reader's existing order. Multiple symbol
declarations in one file contribute once and do not push later document ranks
back. For each document, sum the following integer contribution over its channels:

```text
contribution_q16 = floor(weight * 65536 / (60 + document_rank))
weights: content = 1, path = 1, symbol = 2
score_q16 = sum(contribution_q16)
```

Sort by descending score, breaking ties by ascending raw path bytes, then select
at most `context_max_files`. The complete fixed profile owns constants, weights,
rounding, deduplication and tie breaks; changing them requires another profile.
There is no floating-point accumulation or clock-dependent ordering. Identical
native blobs at different paths remain distinct candidates, while conflicting
blob identities for one path fail before deduplication or selection.

**Input channel order is raw-path order, not BM25 or semantic relevance.** This
profile rewards cross-channel agreement and weights an explicitly requested
symbol channel; it is not a measured relevance improvement or compiler resolution.
It ranks only the channel hits actually returned, not hidden, omitted, truncated
or otherwise unsearched source. Changing upstream result limits may change the
candidate universe. The original query, generation vector, coverage omissions,
optional-channel state and truncation remain attached; fusion never upgrades
`complete` or manufactures an unavailable channel's contribution.

For example, a code file with content rank 2, path rank 1 and symbol rank 1
receives `1057 + 1074 + 2148 = 4279` Q16 units. An alphabetical file mentioned
only by content at rank 1 receives 1074. With one context slot, the corroborated
code file is selected instead of the alphabetical distraction. This example is
an arithmetic fixture, not a corpus benchmark.

Ranked HTTP responses set `selection` to the named profile and append `ranking`.
It includes the profile, rank constant, score scale, input order, tie break,
`ranked_over: returned-channel-hits`, `semantic_relevance: false`, and `selected`
entries in priority order. Each entry carries one-based `position`, `path_hex`,
native `blob`, `score_q16`, and per-channel `document_rank`, fixed `weight` and
`score_q16` contributions. The gateway checks identity joins, contribution sums
and order before sending. Excerpts in `files` remain in raw-path order; use the
receipt's selected order for presentation. Both parts share the final response
ceiling. These are auditable derived receipts, not signed or canonical proofs.

All selected paths still pass through the same current-source TreeFS hydrator.
An oversized, unavailable or corrupt winner fails the whole request; ranking
cannot silently substitute a cheaper lower-ranked file. Source shares are fixed
before decoding exactly as for the default strategy. Rank collection admits at
most 1024 input hits per channel and 2 MiB of distinct path bytes, and checkpoints
cancellation throughout the bounded preparation and encoding.

The fusion regressions cover exact arithmetic, duplicate declarations, channel
arrival-order parity, raw-byte ties, conflicting identities, rank/byte ceilings
and cancellation. Native/TCP scenarios require a tight context budget to choose
corroborated code, preserve legacy behavior, reproduce receipts after reopen,
and retain source pins, budget failures, scope, revocation and no-match behavior.
These tests are included in the existing commands below; their presence is not
an assertion that they have run at an arbitrary later revision.

## Packet selection and read limits

Set `context_selection=context-celf-v1` on a context read or a progressive
read. The same string works in the `frankengit_source_context` MCP arguments.
This choice enables hybrid refinement by default with `refine_budget_ms=50`
and `celf_token_budget=8192`. The other selection profiles keep their own
file choices even when refinement is requested.

1. Weighted fusion ranks the distinct files in the authorized Initial hits.
   At most 32 enter the refinement pool, even when `candidate_files` is
   larger. The pool can exceed `context_max_files`.
2. The selector spends the path feature token budget and stops at the file
   cap. A small pool, lexical-only mode or zero time budget uses deterministic
   top-K selection within the same caps. Inspect `refinement.celf_packet.mode`
   and `fallback_reason` to see which rule ran.
3. The node joins each selected path and blob to the original labeled rows.
   Both exact and current-source reads use the pinned native tree. The
   selector has no read authority. A changed source, failed read or
   exhausted byte allowance refuses hydration of the whole selection.

Use `refinement.celf_packet.selected_paths_hex` for the final choices.
The greedy trace can describe a losing alternative if a singleton wins.
The response has no separate `ranking` field. Its `files` array contains
exactly those paths in ascending raw byte order. Budgeting counts path
features independently of decoded source bytes, excerpt sizes and model
tokenization. If none fit, the node still validates the source and returns
zero files and zero blob reads. Any omitted hits make `complete` false.

### Checking a packet in the browser

Open the repository's `/ui/search/` page, connect with read access and
choose **Combined indexed search**. Check **Include source excerpts**
and select **Token-budgeted packet (CELF)**. The path feature allowance
and refinement work allowance appear only for this selection. Switching
back to raw paths or weighted fusion clears the result and leaves both
allowances out of the request. The ordinary default still reads only
the indexes.

For a connected `CodeSearch` client, this asks for the word `recover`,
shows matches as soon as the Initial record arrives and limits the final
selection to two files.

```js
const result = await client.search({
  mode: 'initial',
  termsHex: ['7265636f766572'],
  context: {
    selection: 'context-celf-v1',
    maxFiles: 2,
    celfTokenBudget: 128,
    refineBudgetMs: 50,
  },
}, { progressive: true, onInitial: initial => console.log(initial.content.hits.length) });
if (result.context) console.log(result.context.packet.selected_paths_hex);
```

The first record has no selected excerpts. A terminal refusal leaves the
Initial matches available. Even a successful terminal record stays private
until the stream ends cleanly. A buffered read uses the same validation.
Both delivery modes support the explicit current-source option described
[above](#reuse-after-metadata-only-changes).

The browser rebuilds the weighted candidate pool from the labeled hits.
It checks each rank change against that pool, then uses the
[same verifier as the remote operator](../crates/fgit-node/src/smart_http/server/browser/search-context-packet.mjs)
to score every remaining path after each choice. With at most 32 candidates
the client can afford this simple independent check on the node's lazy
priority queue. It replays the budget, tie breaks, singleton comparison,
objective and upper bound. It also checks the exact files, labels, byte
anchors and omitted count. A response that silently substitutes another
path to the same blob fails these checks.

Read `packet.refinement_fallback_reason` for the node's scoring decision
and `packet.fallback_reason` for the selection algorithm. A small pool
can have semantic scores and still use deterministic top-K selection.
The browser recomputes the native packet digest before displaying excerpts.
If the digest differs, a buffered search returns no result. A progressive
search keeps only the incomplete Initial preview. Even a matching terminal
record must wait for the stream to end cleanly.

The report includes both reasons, the ordered paths and the feature cost.
It omits the full trace and leaves `certificate_verified` false. The digest
checks internal consistency. Anyone able to replace the entire response
could also recompute it. The check cannot authenticate the node, confirm
its score adjustments or establish search coverage. Full-blob verification
separately checks bytes at the selected paths and snapshot.

### Comparing token budgets without another search

Expand **Compare token budgets** under a packet result, change the path
feature allowance and press **Compare locally**. The comparison starts
from the same authorized pool, including candidates without excerpts.
It runs only when that pool contains at least one file. Changing this
field leaves the original search form, excerpts and download untouched.
The comparison disappears when you discard the result.

Each row shows the feature cost, captured and proposed positions and
the initial weighted rank. If refinement succeeded, the row also shows
the refined rank and the node's graph and semantic contributions in Q16.
The final packet can have a different order because coverage per token
depends on the files already chosen. A winning singleton can displace
the entire greedy set. In that case the greedy steps explain the alternative.

**Would add** means the file would enter the selection at this allowance.
The browser makes no blob request and cannot predict whether the file
will fit the separate source and excerpt limits. To read its bytes,
set the desired budget in the main form and submit a new search.

### Candidate filtering in native refinement

The local `OneNode::refine_source_initial_local_in` API first checks the
whole-repository read and the original Initial row labels. The caller can
narrow that view with a `CandidateAuthorizer`. The node checks all input
limits, raw paths, order and blob identities even for excluded rows. It then
checks each distinct path and blob against the same authorization scope
before assigning document ranks in each channel. Only admitted paths earn
scores, occupy file slots or supply graph and semantic annotations. The
refinement pipeline independently checks the selected candidates and graph
nodes before using them. Keep the authorization view stable for the call.

For example, if the two content hits are `alpha.rs` and `beta.rs` and only
`beta.rs` is allowed, a one-file selection returns `beta.rs` at rank 1
with 1074 units. The filter works within the returned Initial rows. It
cannot recover hits excluded by the original query limits, change index
coverage or grant a read. Cancellation during selection stops before the
first frame. After Initial, a failed refinement preserves the emitted frame.

## The same read in process: CLI and MCP

`fgit_node::source_retrieval_json` runs the exact `search-initial` /
`context-initial` implementation (form grammar, validation, one request
deadline across retrieval and hydration, JSON document) without HTTP framing;
it requires the caller's explicit read context. HTTP, CLI and
MCP call the shared implementation with their own distinct host attestations.
The node supplies `object_format`; a caller-supplied one is refused.

- `fg search --initial` / `fg search --context <root> <tenant> <repository>
  --trusted-local field=value...` takes the route fields verbatim (repeat
  `term_hex`, `path_prefix_hex`, `symbol_kind`). Exit 0 is a complete document,
  3 an explicitly truncated channel, 2 a refusal carrying the route code.
- MCP `frankengit_source_initial` and `frankengit_source_context` (source grant)
  take the same fields as JSON (`reference`, `terms_hex`, `path_prefixes_hex`,
  `symbol_kinds` as arrays; limits as integers) and return the node's document
  as structured content, after checking it is read-only and bound to the
  launch's tenant, repository and object format. Request-shape codes are
  invalid arguments; index state (`source_index_uninitialized`, stale or
  mismatched generations) is a failure, never an empty answer.

Neither builds or refreshes indexes. `scripts/e2e/suites/search/initial_retrieval_cli.sh`
builds both indexes with `fg index` / `fg symbol-index` and checks the
complete, truncated, ranked, raw-path and refusal cases through the binary.

## Progressive ranked context

Use `fg search --progressive` for a trusted-local read, or send an authenticated
form to `POST {repository-route}/api/v1/source/search-progressive`. Both take
the shared context fields and default to `context-weighted-rrf-q16-v1`. Omit
`index_source` for the strict authority-head contract, or set
`index_source=current-native-v1` to reuse unchanged native source after an
unrelated metadata update while retaining original index generations.
For example, to search the indexed SHA-256 branch for `Thing`, run

```sh
frankengit search --progressive "$storage" "$tenant" "$repository" --trusted-local \
  --object-format sha256 ref=refs/heads/main term_hex=5468696e67
```

Read one JSON object per line. The first has `phase: "Initial"` and an `answer`
containing the authorized hits, their spans, and the immutable generation vector.
The service flushes this record before reading the selected source files. A
`Refined` record carries the ranked context, its excerpts and the same original
rows. A `RefinementFailed` record carries the refusal code. In that case the
Initial answer is still usable. EOF after just one record means delivery ended
before the client received the refinement outcome.

In current-source mode, Initial includes `current_source`, separate
`index_sources` and the revalidated authorization labels. The service selects
that source once, flushes this original document, then moves the same owned
report into ranked hydration. An authority or native-source movement, expired
read grant, cancellation or budget failure after the flush produces
`RefinementFailed`; it never retries retrieval, selects a new source or rewrites
Initial. On success, Refined retains that Initial document as its `retrieval`.

HTTP requires the source-read grant. A failure before Initial uses its ordinary
HTTP status. Once Initial starts a successful `application/x-ndjson` response,
read the terminal record to determine the outcome. Both phases share one
deadline and response-body allowance. The CLI exits 0 for complete ranked
context, 3 for partial coverage and 2 for a refusal. The default profile ranks
the returned lexical, path and symbol rows. Packet selection can also use
local semantic refinement. Neither profile expands history.

### Buffered MCP delivery

`frankengit_source_context` accepts the explicit JSON selector
`"operation": "progressive"` under its existing source grant. It calls this same
native progressive implementation and returns the two original records in
`phases`, with profile `source-context-progressive-mcp-v1` and
`delivery: "buffered"`. The MCP response arrives after native work ends; the
phase array is not live transport streaming. The original Initial answer and
its immutable source/index labels are preserved exactly, including under
`index_source: "current-native-v1"`.

A `RefinementFailed` terminal record retains Initial in structured content,
sets `refinement_succeeded: false`, `complete: false` and MCP `isError: true`.
A successful `Refined` record sets `refinement_succeeded: true`; `complete` can
still be false for explicit result/file omissions. Invalid or unauthorized
Initial requests emit no phases. Cancellation and expired authenticated response
authority refuse delivery. Both native records plus wrapper fit one 1 MiB result
budget, with framing reserved before work and final encoding checked.

Omitting `operation` retains the existing context document and raw-path default.
Progressive accepts `context-weighted-rrf-q16-v1` (default) and `context-celf-v1`. The
separate `frankengit_agent_context` tool is unchanged. See
[MCP_SOURCE_SEARCH.md](MCP_SOURCE_SEARCH.md#buffered-progressive-context) for an
example and the result/error contract.

## Verification and scope

Verification uses production-native imports, patch admission, indexes, source
objects and reopen in SHA-1/SHA-256. Tests cover channel deduplication, raw paths,
CRLF/raw bytes, exact-limit/refusal twins, saved-source movement, optional channel
status, empty answers, cancellation, overlap merging, invalid spans and raw IDs.
The HTTP tests execute actual credentialed TCP sessions with framed/chunked bodies,
scope restrictions, invalid fields, retained checkpoint refusal, budgets, revoked
credentials and disabled source service. Existing index-only behavior remains a
permitted twin rather than being rewritten to require context reads.

```bash
cargo test --locked -p fgit-node --lib source_retrieval::context
cargo test --locked -p fgit-node --lib smart_http::server::source::retrieval
cargo test --locked -p fgit-node --test source_context
bash scripts/verify_symbol_index.sh native
```

Compilation and runtime results must be read at the actual revision. Static
blob/whitespace checks do not establish a passing native suite. FG-032 remains
open; agent-run binding and persisted ContextPacket publication remain separate.
