# Persistent lexical source generations

`fgit_graph::lexical` implements `ascii-word-postings-v1`: immutable source
metadata and content/path posting segments with native blob validation, bounded
conjunction queries, persistence and exact generation selection. This is a real
index over supplied source documents, not a loop over the literal source scanner.
An explicit `unicode-word-postings-v1` profile extends the same lifecycle with
Unicode words and original byte lengths; see [Unicode source search](UNICODE_SOURCE_SEARCH.md).
The ASCII behavior described below remains the default.
It advances FG-032a without declaring symbol extraction, semantic ranking,
progressive refinement or the complete search acceptance campaign finished.

## Document and query behavior

Build `LexicalSegment` from raw-path-sorted, already authorized documents. Each
source blob is checked against its declared SHA-1/SHA-256 identity. Only complete
ASCII alphanumeric/underscore words are indexed; A-Z is folded. High bytes and
punctuation are separators, never Unicode normalization. Content and path are
separate channels. The first original byte span for each term/document is kept
in equally sized, sorted document-ID and offset columns. Source contents are
not retained in the index. The scanner skips a whole word longer than 128
bytes and indexes the surrounding words at their original byte offsets. A long
word contributes no prefix match. The same rules apply to binary files.

`LexicalQuery` ANDs 1–32 whole tokens, normalized, sorted and deduplicated. It is
not substring, phrase, regex, symbol or fuzzy search. The rarest posting list is
the pivot; equal counts break ties by normalized term index. Other lists are
intersected by bounded binary search. Results have ascending absolute document
IDs, which also preserves the raw-path order required by the builder. Query
prefixes use slash-component boundaries and confer no read permission.

The caller assigns each segment's first positive document ID. Compaction
concatenates disjoint ordered ID/path ranges without renumbering or overwriting
postings. Partitioning a corpus with the same consecutive IDs, then compacting,
produces the same canonical bytes/root as rebuilding it. This is not a global
cross-generation document-ID allocator, update/tombstone engine or merge policy.
IDs used in continuations are scoped to the exact selected index generation.

Pagination requires a further matching document before returning `complete:
false` and `next_after`. Filling the requested result count alone is not evidence
of truncation. A continuation keeps the exact generation, normalized query and
last returned ID. A caller changing those parameters is issuing another query,
not continuing the same result. The library does not mint an HTTP cursor token.

## Ranked exploratory queries

`fg search --ranked --indexed-current` adds the explicit
`source-lexical-coverage-rarity-v1` query profile over the same persisted index.
It matches **any** normalized query term and ranks the complete matching
population before selecting the requested result count. This helps exploratory
queries whose terms occur across several files, and prevents an early raw-path
prefix from hiding a later file that matches more of the query.

```bash
frankengit search --ranked --indexed-current "$STORE" "$TENANT" "$REPOSITORY" refs/heads/main \
  --trusted-local --term admission --term retry --term budget \
  --path crates --max-results 20
```

The complete ordering is descending distinct matched-term count, descending
inverse-frequency weight, then ascending raw path. The weight is the integer
sum `floor((N + 1) * 65536 / (df + 1))` over matched terms. `N` counts all indexed
documents inside the requested path scope, including documents with no matching
terms; each `df` counts scoped documents containing that normalized term.
Repeated occurrences do not amplify the score. This profile does not claim
BM25, logarithmic IDF, embeddings or semantic dependency analysis: the existing
postings retain first spans rather than token frequencies.

The JSON response names the profile, normalized terms, scoped corpus size,
matching-document count and per-term document frequencies. Each selected hit
includes its matched-term count, decimal-string `rarity_q16` and exact original
byte spans. The native current-source reader authenticates current visibility
and verifies the indexed commit/tree before using the index. Original index
provenance and the current authority basis remain distinct when forge-only
metadata changes. The existing generation pins and independent minimum
checkpoints remain available.

Every selected segment is authenticated before ranking succeeds, including
segments visited after a likely top result was found. Complete scoped candidate
metadata is bounded to 32 MiB; the selection heap retains at most the requested
result count. Work, payload and final 2 MiB result allowances remain cumulative.
Late corruption, missing payloads, cancellation and resource refusal return no
successful prefix. The scoring stage operates on one immutable generation and
coherent corpus statistics, following the same separation used by FrankenGraphDB's
Beacon index, without adding that database or a runtime dependency.

`candidate_scan_complete:true` means the selected indexed corpus was scanned;
the unchanged omission inventory separately reports incomplete source coverage.
Exit 3 identifies top-k truncation or omitted files. Ranked queries have no
document-ID continuation: `--after` refuses. Request more results with a larger
`--max-results`, retaining source and generation pins to repeat the same query.
Ordinary `--indexed-current` AND matching and pagination remain unchanged.
The same scorer is available through authenticated
[`POST .../source/search-index`](INDEXED_SEARCH_HTTP.md#ranked-any-term-queries)
with `ranked=true` and the
[`frankengit_source_search_index` MCP tool](MCP_INDEXED_SEARCH.md#ranked-any-term-queries)
with `ranked:true`. Both require current-source revalidation, retain the existing
source-read grants and refuse document-ID cursors. HTTP and MCP independently
validate the complete ranking metadata, ordering and score arithmetic before
disclosure; the MCP result keeps all counters as canonical decimal strings.

## Explicit omissions and source coverage

Native builders enumerate every selected regular file and verify its native
blob before deciding whether its body fits the configured per-file indexing
limit. Each `LexicalOmission` binds the exact raw path, native blob ID,
verified source-byte count, reason and applied limit. `FileBytes` records a
file above the selected byte limit. If a file fits that limit but cannot fit
in a segment **by itself**, the [native packer](NATIVE_SOURCE_INDEX.md)
records `SegmentTerms` (32,768 dictionary entries) or `SegmentBytes` (1 MiB
encoded). Its document ID stays unused. A refresh must read and check the
file again even when its blob ID is unchanged. Paths are
strictly ordered, unique and disjoint from indexed documents. Binary bytes
retain the existing tokenization behavior; no new binary-file exclusion applies.

`PreparedLexicalIndex::with_omissions` and the corresponding scoped/refresh
constructors accept these records from the native source owner. The original
constructors remain strict. Omission-free preparations preserve their original
v1 bytes. Nonempty omissions select `source-lexical-index` schema 2.0 and v2
manifest/evidence frames, bound to `ascii-word-postings-omissions-v1`;
document/posting catalogs and segments retain their existing encoding. Readers
check the matching generation, profile and catalogs before returning results.

`IndexedLexicalReport.coverage_complete` is independent of result pagination.
`results.complete` means the selected postings have no further matching page;
it does not establish coverage of an omitted file. Every page retains the same
authenticated omission inventory, including queries with no matching documents.
The combined indexed-plus-omitted corpus remains bounded to 20,000 files and
256 MiB. Omission metadata and returned hits share the 2 MiB result allowance.
Preparation and manifest decoding reject an omission inventory that cannot
fit that allowance on its own, so it cannot publish an unqueryable generation.
Source corruption, missing objects, host limits, exhausted aggregate budgets
and cancellation remain errors, never omission reasons. Oversized query tokens refuse;
oversized source words are skipped whole, without indexing a truncated match.

## Persistence and generation lifecycle

`PreparedLexicalIndex::new` consumes complete segments plus the exact source
namespace/ref/head/RCR/forge-position/commit/tree and excluded non-regular count.
Preparation writes nothing. Source coordinates are caller-supplied facts:
verifying blob IDs does not establish authorization or prove the supplied files
exhaust the named tree. The native source owner must establish those properties.

`LexicalIndexStore` derives bounded keys from tenant, repository, incarnation,
object format and the full reference. Payloads are content-addressed in that
namespace. A publish stages segment bodies and distinct document, posting,
evidence and manifest catalogs before invoking the existing generation authority.
The catalogs reference the same segment bodies, with distinct canonical schema
families. Evidence records builder/source/count commitments; it is not an
independent completeness attestation. Existing v1 encodings remain unchanged;
the explicit omission profile uses the versioned metadata described above.
No external dependency, new runtime or competing store is added.

The resulting graph generation is `DeterministicDerived`, bound to the explicit
builder profile and source stamp. Generation CAS, predecessor checks, receipt
validation and ambiguity use the shared `GenerationAuthority` machinery.
`candidate_id` can be saved before publication; `recover`/`recover_async` resolve
that exact candidate from selected history without reexecuting it. Staged-only
bytes do not establish activation. A returned root-publication confirmation is
not converted to cancellation afterward, nor does it promise stronger durability.

`select`/`select_async` authenticate one generation selection and verify the
persisted manifest and all three supporting catalogs. Supplying an exact
activation invokes `read_at`, independently checking an optional newer or older
anti-rollback checkpoint. Continuing an older index never substitutes a newer
manifest. `search`/`search_async` then verify and inspect one selected segment at
a time, sharing byte, comparison-work and result bounds across segments. A
selection cannot be reused on another store instance, namespace or reference.
Metadata counters name the whole indexed corpus, not just a query prefix.

Every async operation receives the invocation's store context. The library has
no blocking adapter, ambient runtime, listing, retry loop, filesystem checkout,
or Git subprocess. Missing/substituted payloads, malformed catalogs, cross-scope
reuse and cancellation refuse the whole read; an authenticated empty index is
distinct from an uninitialized index. On `OneNode`, heavy derived payloads live
under `<storage_root>/derived-index-store/bodies/` (with seamless read fallback
to legacy `authority.sqlite` rows), active readers pin their selected generation
in-process and via cross-process `flock` pin files, and `fg gc` / `OneNode::run_gc_in`
reclaims unpinned superseded index payloads after revalidating live heads and
active pins under the build fence. Holding an unpinned external selection token
alone does not prevent GC or grant access.

## Bounds and deployment boundary

A segment has at most 2048 documents, 32768 dictionary entries, 65536 postings
and 1 MiB of encoded data. A complete generation has at most 256 segments,
20000 documents, 256 MiB of source data and 128 MiB of encoded payloads. A file is
at most 8 MiB for indexing, a path 4096 bytes and a word 128 bytes. The
verified bytes of all omitted files still count against the aggregate
budget. Exceeding a shared work, output or segment-count limit is a hard
refusal. Empty indexes contain no segment but still have
all metadata catalogs and a generation root.

Queries retain at most 4096 hits and 2 MiB of result metadata. Their shared work
budget counts token setup, posting comparisons, candidate visits and prefix
checks; it is not a measurement of CPU instructions or a latency guarantee.
Decoding and hashing are independently bounded by payload byte/count ceilings.
Read byte counters include catalog work from selection, rather than granting a
fresh full allowance to each segment. Generation ancestry has its own existing
bounded and reported read allowance. Backends must bound read allocation before
returning a buffer. Live probes bracket bounded work; hashing primitives are
bounded synchronous calls, not forcibly interruptible tasks.

The store is an internal library capability. Its caller must authorize the
entire namespace before retrieving metadata, postings, paths or statistics and
revalidate current visibility at any remote boundary. Existing source HTTP
endpoints are unchanged by this library commit. This is not yet their persistent
index adapter, a cross-repository search service, a full-text language parser,
or a production-readiness claim.

## Verification boundary

Twelve segment tests cover both object formats, exact offsets, distinct channels,
byte paths, prefix boundaries, compaction/rebuild equality, independent scalar
conjunction parity, malformed structures with matching commitments, corruption,
pagination and resource/cancellation twins. Twelve stored-index tests cover real
reference-store payload persistence, exact old-generation reads, lost-root-reply
recovery, staged-only versus empty state, corrupt/missing catalogs and segments,
shared cross-segment budgets, foreign selection reuse, genuine async suspension,
per-call contexts and wrong generation classes. Async/fault adapters are explicit
test doubles; source stamps in these tests are fixtures, not a live node builder.

The pinned nightly graph test lane covers codec compatibility, omission
integrity, scope and refresh behavior, empty and paginated partial coverage,
and exact shared result-budget boundaries. These graph tests do not by
themselves establish native durability, full-workspace or release conformance.
Focused checks in the pinned build lane:

```bash
cargo check --locked -p fgit-graph --all-targets
cargo test --locked -p fgit-graph lexical
```

With a prebuilt `FG_BIN`, its full revision in `FG_SOURCE` and the verified
Git 2.54.0 oracle, run `scripts/e2e/suites/search/scattered_omissions.sh`.
It compares a cold build with a refresh from a complete 400-file tree after
adding 300 interleaved files that each exceed the dictionary limit. Each
hash format and token profile must preserve all 400 hits in Git tree order,
report the same omissions even on a miss, and write one identical new
segment. The suite gives each index operation a 300-second deadline.
