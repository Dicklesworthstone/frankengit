# Persistent lexical search in the existing code browser

`<repository-route>/ui/search/` offers **Indexed content words (AND)**,
**Indexed path words (AND)**, **Ranked content words (ANY)** and
**Ranked path words (ANY)** alongside the existing literal, batch and native
byte-regex modes. These use the existing authenticated `source/search-index`
API and persisted native index, not a browser-built index or a replacement scan.
See `INDEXED_SEARCH_HTTP.md` for operator setup and the native protocol.

## Query and navigate

Connect a source-read token, a complete commit-valued ref and the repository's
SHA-1 or SHA-256 format. Choose an indexed mode and enter one whole word per
line as UTF-8 text or lowercase hex bytes. Set **Indexed words** to the profile
used to build the index, even when the query contains only ASCII.

- **ASCII** is the default. It accepts letters, digits and underscore and folds
  A–Z to a–z. Existing queries keep their original wire format.
- **Unicode 17** selects [Unicode word postings](UNICODE_SOURCE_SEARCH.md).
  Letters, numbers, combining marks and underscore stay together. Enter
  `東京` on one line and `İSTANBUL` on the next to require both words.
  Lowercasing applies to each character independently. Composed and decomposed
  spellings remain distinct. Invalid UTF-8 bytes in source files or paths
  separate words.

The browser displays the sorted, deduplicated terms and the selected AND/ANY
semantics. Path prefixes match slash-component boundaries on the original bytes.
Standalone AND searches support both **Current Git source** and **Exact index
snapshot**; ranked searches require **Current Git source**. In
**Combined indexed search**, the profile applies to content, paths, excerpts
and progressive results. Combined search defaults to an exact snapshot and
has a [separate option for reuse after metadata changes](BROWSER_SOURCE_CONTEXT.md#reuse-after-metadata-changes).
The optional Rust declaration name remains case-sensitive ASCII.

Before its first Unicode request, the browser checks its word characters and
lowercase mappings against the pinned Unicode 17 table digest. A mismatch
stops the request. Changing the profile clears results and keeps the snapshot
and index checkpoints. Selecting a different profile never rebuilds the index.

Each result is one indexed regular file with its absolute document ID, raw path,
blob identity, file size and the first byte span of each matched query term.
Path-channel spans are checked against the returned path before accepting the
page. Results contain no invented source excerpts. The page shows the queried
index, observed index head, corpus size, excluded non-regular entries and actual
reported index work/read counts. Those are not relabeled as live source scanning.

An index can retain verified omissions for files above its per-file size limit.
The browser displays these paths, source sizes and limits beside useful hits,
and continues to show incomplete source coverage after the final matching page.
Zero hits in such a result are not evidence that omitted files lack the term.
The client validates the versioned omission inventory, shared corpus/result
bounds and unchanged coverage across continuation and Initial channels before
rendering it. Omission paths are rendered as text and never treated as commands.

In [progressive search](BROWSER_SOURCE_CONTEXT.md#progressive-results), the
first page of omitted files appears with the initial matches. A declaration
limit shows both the byte offset and the declaration ceiling. File navigation
and local paging wait for the stream to finish. If refinement fails, you can
still inspect the retained omissions without repeating the search.

Open a result to fetch its complete file in snapshot-pinned bounded pages. Only
regular/executable files are accepted; symlinks are not followed. Every page must
retain the original path, blob, source snapshot, commit, root tree and mode. The
client hashes the complete Git blob in its native domain, then independently
reproduces every first whole-word position in one byte scan. Content and path
positions are deliberately distinct: a filename match never highlights unrelated
content at the same offset. Empty and binary files retain their exact bytes.

Previews escape controls, directional characters and non-UTF-8 bytes. They are
bounded even when a complete large file has been verified. Explicit download
saves those exact bytes as an inert `application/octet-stream` attachment under
a fixed name. Repository strings are never HTML, executable code or URL paths.
Download handles and file buffers are cleared on replacement, cancellation,
query changes, disconnect and page exit.

## Ranked exploratory search

Choose **Ranked content words (ANY)** or **Ranked path words (ANY)** to find
files containing any of the entered words. For example, `admission`, `retry`
and `budget` on separate lines can find related files even when no file contains
all three terms. The browser selects Current Git source and disables the exact
snapshot selector for these modes.

The native scorer ranks by the number of distinct matching query words, then
by the words' rarity within the selected indexed paths, then by raw path bytes.
The page shows each file's matched-word count and rarity, the total matching
population and the number of indexed documents in the selected scope. The
[native ranking profile](PERSISTENT_LEXICAL_INDEX.md#ranked-exploratory-queries)
defines the exact fixed-point score; repeated occurrences do not raise it.

The requested document limit selects a top-k after a complete bounded candidate
scan. A limited result has no **Next indexed page** action. Increase the limit
(up to 100) or narrow the query and run a new search. The source snapshot and
observed index checkpoint stay pinned; the new query can select a newer valid
index generation. Current source provenance, original index provenance and
omitted-file coverage remain visible even when all indexed matches fit.

Before accepting a response, the browser checks the profile, scoped corpus
counts, per-term frequencies, score arithmetic, rank ordering, unique document
identities and sparse term spans. Complete results must reconcile their full
term frequencies; top-k results may include frequencies for matching files
outside the returned selection. These checks establish internal consistency,
not independent proof of the server's entire corpus or ranking completeness.

Opening a content result hashes the complete native Git blob and checks all
query terms against those exact bytes. The verifier confirms the claimed first
matches and rejects an additional matching term hidden by the response. If some
query terms are absent, verification scans to EOF with bounded cancellation
checkpoints. Path results receive the equivalent check against their raw path
bytes. Match navigation keeps original query indices even when the first or
middle query terms are absent; it never highlights a different word by shifting
the sparse list. Download remains available only after full-file verification.

## Two independent pins and a retained checkpoint

The first successful query selects a canonical source snapshot and an immutable
index identity/authority-position pair. In an AND search, **Next indexed page** sends the original
profile, one bounded input spelling per term, source head, source commit, index token, index number and last
absolute document ID. It does not reread the form or substitute the newest index.
Both document IDs and raw paths must advance. Corpus metadata must stay fixed.
The server's extra-hit guarantee permits continuation only after a full limited
page; an empty next page, repeated result, missing cursor or generation switch
refuses rather than becoming successful completion. Only the current result page
is retained. Native completeness remains a server claim, not a browser proof.

When you choose **Next indexed page**, the previous page stays visible with
its buttons disabled. Any open file and its download handle are released.
If you cancel, the operation times out, or the server returns HTTP 429 or
503, you can open a previous hit or choose **Next indexed page** again.
That explicit retry uses the same query, source, index and cursor. It still
requires a fresh authorized response. A stale checkpoint, malformed response
or denied request clears the result and cursor. The client never retries on
its own.

The deadline covers copying the result for display. The page, source pin
and observed index checkpoint advance together only after this copy and
the final cancellation check. Progressive search can still display a
validated Initial result while refinement runs.

A newer selected index head may be observed while querying the original immutable
index. The latest observed identity/position is retained in page memory and sent
as the minimum checkpoint on following queries and continuations. A lower head
or a different token at the same position refuses. Native generation ancestry
verification remains the server's job; the client does not authenticate these
opaque tokens independently.

Changing the query releases results but retains the source selection. **Release
snapshot** explicitly releases source pins while preserving repository identity
and the observed index checkpoint. Disconnect clears the whole session, including
that checkpoint. There is no persisted cross-session anti-rollback claim. HTTP
conflicts explain the missing/stale-index or unresolved-checkpoint possibilities;
an authorized operator must repair/build/refresh the native index when needed.
Neither an HTTP error nor a missing index produces a successful empty result.
No query builds or refreshes an index, retries automatically, or falls back to
literal/regex scanning. Those other modes remain explicit user choices.

## Limits and authority

The browser admits 1–32 terms of at most 128 input bytes each. Unicode
lowercase keys can occupy up to 384 bytes. The browser checks the original
source span (up to 1,152 bytes), so the nine source bytes of `İSTANBUL` still
highlight correctly when its lowercase key occupies ten bytes.

When opening a hit or checking a complete Initial context, the browser
reproduces content matches on the same byte snapshot it hashed. Long ASCII
and Unicode scans let the browser handle cancellation at 64 KiB boundaries,
finishing the current scalar first. A word crossing a boundary keeps its
original position and length. The scan records each first occurrence's line
and byte column before counting any terminating LF. CR and every byte of a
multibyte character count toward the column. The preview can display terms
in query order without scanning the file again. Path hits have no file
coordinates. Verification can stop scanning once it has checked the first
complete occurrence of every query term. Ranked queries with absent terms
scan the full file to verify that no match was omitted. Every mode hashes the
entire file.
Cancelling the read discards partial checks. Retrying uses the same result,
source snapshot and index checkpoint.

Other limits include up to 128 prefixes (4096 bytes
each, 32 KiB combined), at most 100 documents per page, 16,777,216 native query
work units and 33,554,432 index payload bytes per request. Users can narrow work
and payload budgets. Complete-file navigation uses the indexed size to request
1 MiB pages for files of at least 1 MiB and 64 KiB pages for smaller files.
Each response must match the pinned file size and exact requested range up to
EOF. The 8 MiB navigation limit can be narrowed separately. An oversized
indexed hit remains a result but
cannot initiate a file download above that limit. Each read operation has one
end-to-end deadline across all HTTP pages and verification work, in addition to
per-request transport limits. JSON responses are bounded to 8 MiB.

The existing source-enabled static route serves the added module; each API call
still requires native read authorization and applies current hidden-ref policy.
The search transport permits only bounded bodyful same-origin POST reads, omits
cookies, refuses redirects, and has no idempotency-key, mutation, outcome, build
or index-refresh route. Existing write-capable browser profiles gain no indexed
search operation. No dependency, runtime, new native authority or store is added.
Object hashes and reproduced word positions do not authenticate the source
server, index coverage, authority signatures or other documents.

## Executable evidence and limits

```sh
node --test tests/browser/search-index.test.mjs tests/browser/search-index-view.test.mjs tests/browser/search-unicode.test.mjs
node --test tests/browser/search-index-ranked.test.mjs
node --test tests/browser/search-context-production.test.mjs
```

The Unicode tests exercise the browser controller and mounted controls with
protocol fixtures. They check native blob identities, original spans, coverage
and continuation pins. They require the project's pinned Node runtime.

With `FG_NATIVE_BIN` set to an absolute path to `fg`, run
`node --test scripts/tests/source_package_native.test.mjs` to check the
checkout controller against a native listener. Both object formats place
the first byte of `İ東京` at offset 65,535. Cancellation must interrupt
verification and a retry must reproduce the original eight bytes while
preserving the index omission.

The real Chrome suite in `scripts/e2e/suites/browser/pages.sh` uses a
prebuilt `FG_BIN`. It indexes a SHA-1 repository before creating an issue
and a pull request, then selects Unicode 17 through the served page. The
page must revalidate the unchanged commit, retain the original index token
and highlight `İSTANBUL` and `東京` at the byte ranges read from a stock
Git clone. A second grant without repository read permission must receive
HTTP 403 on both literal and indexed search without requesting any blob.

### Ranked browser implementation run

On December 14, 2026, the 22 new ranked browser-module tests passed. The focused
regression run covering the touched indexed, current-source, omission, Unicode,
full-file verification, Initial, ordinary-search and mounted-view paths passed
453 tests with zero failures, skips or cancellations. The run used Node 24.24.0;
it does not qualify the project's pinned Node 26.8.1 full-browser profile.
The ranked fixtures independently compute small-corpus scores and original byte
positions, and the UI tests mount the shipped controls. They are explicit HTTP
and DOM doubles, not native-server or live-browser E2E evidence. Unicode-specific
ranked checks exercise the production validator and verifier directly; they do
not establish that this host passed the separate Unicode 17 runtime guard.

### Historical ASCII implementation run

The implementation run passed 82 focused tests: 64 client/protocol cases and 18
mounted-interface/import-route cases. The combined selected-file browser suite
passed 314 tests (232 retained regressions), with zero failures, cancellations or
skips. Both native hash formats, multi-page index/file reads, raw paths, binary
and empty files, first-word semantics, hostile responses, checkpoint forks,
resource limits, cancellation and existing literal/batch/regex behavior are
covered. A real loopback Node HTTP/fetch test checks request encoding and pins
against an explicitly labeled protocol double, not the native Rust server.

All relevant search source baselines were refreshed to their exact GitHub file
hashes. The wider retained browser fixture is not a complete current repository
checkout. HTTP and DOM fixtures are test doubles; no performance improvement,
native index execution or live-browser rendering is claimed. Existing Rust
static-route tests include the added asset but were not executed because
Rust/Cargo was unavailable. Native compilation, live-node/browser integration,
full-workspace tests, Clippy and release acceptance remain unverified. This is a
user-facing lexical slice, not completion of FG-032a or the broader forge bead.
