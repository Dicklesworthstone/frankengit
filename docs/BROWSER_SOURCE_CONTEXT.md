# Browser source context

The existing `/ui/search/` page can request exact source excerpts together with
combined Initial search. Enable **Include source excerpts** under combined search;
choose separate limits for distinct files, radius, source decoding and retained
excerpt bytes. No new access grant, mutation, index build or fallback is used.
The same source observation, generation checkpoints and absolute request deadline
span retrieval, hydration and complete-response validation.

Before displaying Initial, the browser checks declaration excerpts against
the first content positions for the same file. This includes files outside
the hydration limit. A complete earlier word contradicts the posting, even
in a window around another term. A word cut by a window edge may be part of
a longer word. The browser also compares every byte shared by a declaration
excerpt and a hydrated window, including surrounding source. A disagreement
invalidates the context. In progressive search, a contradiction in Initial
prevents the first notification. A contradiction introduced by refinement
leaves the validated Initial available. These checks require no extra reads
and cannot establish what appears in the gaps between windows.

## File selection

Hydration is off by default. When enabled, **Raw-path prefix** preserves the native
compatibility default. **Corroborated documents** explicitly requests
`context_selection=context-weighted-rrf-q16-v1` from the existing
`source/context-initial` endpoint. It is not an index-only search followed by a
second request using independently selected file paths.

Ranked selection uses the fixed native profile in
`crates/fgit-node/src/source_retrieval/context/ranked.rs`. For each channel, the
one-based rank counts distinct returned paths in raw-path order. Content and path
have weight 1; declarations have weight 2. Each contribution is
`floor(weight * 65536 / (60 + document_rank))`. Sum per file, sort by decreasing
score, break ties by raw path bytes, then take the requested file-count prefix.
Repeated declarations in one file contribute once. Native file/excerpt response
ordering remains raw-path ascending regardless of the selection priority.

This is deterministic cross-channel agreement, **not semantic relevance**. It
ranks only returned hits; unavailable channels, index omissions and truncated
results remain explicitly incomplete. A small file-count budget can omit files
with valid matches. Source-byte shares and excerpt bounds do not expand with a
file's score. Ranking does not grant permission or authenticate partial excerpts.

The browser recomputes selection from every returned channel before accepting the
receipt. It checks every winner, score, contribution, channel rank, identity and
tie-break; a plausible total is insufficient. Ranked responses without ranking
evidence, downgrades to alphabetical selection, mixed identities, reordered input
channels and arbitrary weights are refused. Invalid ordinary context responses do not advance the
source pin or generation checkpoints, and do not trigger retries or fallback.
Progressive requests install a validated Initial before refinement, as described
below.

Native replies spell blob identities as `sha1:<digest>` or `sha256:<digest>`,
while validated Initial results retain bare digests. The context join validates
the selected hash domain and exact digest before comparing either spelling;
file membership and ranked-selection receipts use the same identity rule.
The wire receipt is not rewritten, and this comparison is not a substitute
for full-file hash verification.

## Reuse after metadata changes

Combined search requires an exact index snapshot by default. For example,
opening an issue can advance the repository head while leaving every source
file unchanged. Select **Reuse indexes after metadata changes** to let the
server check whether the current reference still names the indexed commit
and tree. This choice is separate from the standalone **Current Git source**
selector. It resets on disconnect or when leaving combined search.

The controller accepts `indexSource: 'current-native-v1'` for combined search
with or without excerpts, including ranked and progressive reads. It sends
[`index_source=current-native-v1`](SOURCE_CONTEXT.md#reuse-after-metadata-only-changes)
only on request. The response must identify the current source and each
original index position. Content and paths share a lexical position.
Declarations may come from another position on the same Git commit and tree.
The page displays the snapshots separately and retains them in
`initialSources` in the source report and verification summary.

File opens, byte verification and package reads use the current snapshot.
Revalidation preserves the existing snapshot pin and generation floors.
Release the snapshot explicitly before selecting a newer head. The browser
does not refresh indexes, retry a refused query or replace the original
index positions with the current one. These are server-reported positions.

## Progressive results

With combined search, source excerpts and **Corroborated documents** selected,
enable **Show initial matches while ranked excerpts load**. This is an explicit
opt-in to one `source/search-progressive` POST. The browser validates and displays
the Initial content/path/declaration matches as soon as the first complete NDJSON
record arrives. The same request then hydrates ranked excerpts from the same
native snapshot; the browser does not issue a second search.

The stream must contain exactly two newline-terminated records. The first is
`Initial`; the second is either `Refined` or `RefinementFailed`. A refined
answer must retain the original Initial receipt exactly, including its ordered
hits, budgets, authorization labels, source identity and generation vector.
Object-key order is immaterial; array order is significant. The browser then
applies the existing ranked-selection and excerpt validators. It accepts the
refined result only after the stream ends with valid framing and length, so a
third record or truncated response cannot enable reports or context verification.

The view distinguishes these outcomes:

- **Initial received:** validated matches are visible while ranked excerpts load.
  Navigation waits until that read completes or is canceled.
- **Refined:** ranked excerpts passed receipt validation and the full stream
  completed. Existing coverage and hydration omissions remain visible.
- **Refinement failed:** a well-formed terminal refusal supplies a bounded static
  error identifier. Initial matches remain available for file navigation; there
  are no context excerpts, context reports or context-verification controls.
- **Stream incomplete:** a missing/malformed terminal, receipt disagreement,
  interrupted body or deadline prevents acceptance of refinement. A previously
  validated Initial remains available and is explicitly labeled incomplete.

An accepted Initial establishes the repository/source pin and generation
checkpoints even if refinement later fails. This differs from the ordinary JSON
context response, which installs results only after the whole join validates.
A malformed Initial installs nothing. Query changes, explicit cancellation,
disconnect, credential revocation and superseding reads clear live partial
results and prevent old callbacks from restoring them. Disconnect also clears
the retained pin and credentials. The same absolute operation deadline covers
both phases; a new record does not renew it.

Initial and refined data remain server-reported source observations. Early
display, a completed stream and deterministic ranking do not independently prove
source authority, search coverage or complete-file bytes.

## Inspection and report export

The priority table shows each selected file's fixed-point score and channel
contributions. The source-file list stays raw-path sorted and labels the priority
separately. Path byte coordinates never become file coordinates. Display clipping
is explicit, and does not remove returned bytes from the downloaded report.

**Download exact source-context report** is a local, explicit action. The report
contains source/repository/generation bindings, selected profile, independent
budgets, completeness and omission counters, exact anchors and excerpt bytes. A
ranked report additionally retains the complete selection receipt and every
returned channel's ordered `(pathHex, blob)` identities, including repeated
symbols and candidates omitted by the hydration file limit. These inputs permit
reproduction of the bounded selection rather than merely trusting its winners.

Reports contain private repository/source data, but no ambient bearer credential.
They are neither signed proofs nor Agent Protocol ContextPackets. Partial source
excerpts remain untrusted data, not instructions or execution authority. Existing
explicit complete-file navigation retains its independent full-blob hash checks.

Changing selection or any query/limit invalidates in-flight results and download
URLs while retaining the existing snapshot pin. Selecting another snapshot is
explicit. Disconnect clears results, revokes download URLs and resets hydration
and ranking to their defaults, and turns progressive display off.

## Verification boundary

`node --test tests/browser/search-context*.test.mjs tests/browser/search-progressive*.test.mjs`
runs the focused tests.
Ranking golden values follow native test source at
`9da3ef87c0ccd6ca061a3e6b00a72f9b9c9ba166`, including the exact `4279` corroborated
late-path example and raw-byte ties. The earlier decoder fixtures assume a
prevalidated Initial result, and the isolated controller/view tests substitute
shared dependencies or use a fake DOM; they cannot establish that the complete
production request path is connected.

`search-context-transport.test.mjs` imports the real shared Transport and uses
Fetch, WebCrypto and loopback HTTP sockets. `search-context-production.test.mjs`
imports the complete CodeSearch dependency graph unchanged and exercises actual
request framing, nested Initial validation, hydration/ranking joins, checkpoint
retention, report export and paged full-file hashing. Its independently defined
operator fixtures use native-schema replies with hash-qualified object IDs;
no shared production import is replaced and no response is prevalidated.
These tests detect both the missing transport route and the qualified/bare
identity mismatch that the earlier isolated tests missed.

`search-progressive.test.mjs` and `search-progressive-view.test.mjs` import the
production controller, transport and validators unchanged. Their independent
native-schema fixtures exercise SHA-1/SHA-256 Initial delivery, exact terminal
receipt preservation, ranked joins, EOF validation, useful failure results,
deadlines, supersession and disconnect. The view checks use a small DOM oracle,
not a rendering engine. `search-progressive-transport.test.mjs` checks the
streaming transport boundary separately.

The HTTP peers are explicit protocol fixtures, not live Rust servers. These
checks are not real-browser, Rust-refinement, native authorization/CAS, or
full-workspace acceptance evidence. No bead closure follows from them.
