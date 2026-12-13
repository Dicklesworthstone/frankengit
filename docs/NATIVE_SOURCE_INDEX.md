# Native source indexing

`OneNode` now composes `fgit_graph::lexical` with the node's verified Git object
fabric and existing asynchronous FrankenSQLite authority store. The node builds
its own source inventory instead of accepting caller-supplied files or stamps.
This is the native source integration for FG-032a, not full FG-032 completion.

## Build, query, recover

`build_source_index_local_in` is an explicitly trusted-local operator API.
It takes a full ref, optional expected source head/commit, explicit predecessor
index ID, and bounded source-read limits. `None` as predecessor requires an
uninitialized index; an existing index requires its exact predecessor. Building
never changes Git refs, forge events, repository decision history or outcomes.
It does write derived payloads and activate a derived generation, so it is not
an operation granted by an HTTP read credential.

The shared native source selector authenticates one repository authority head,
checks canonical hidden refs, resolves the commit and root tree through the
selected closure, and derives the read grants from that same tree. The builder
retains its exact forge position as well as head/RCR/commit/tree. A separate
preliminary source read is not used to manufacture the stamp.

Every selected regular file is enumerated through verified TreeFS. Executable
files are included; symlinks and gitlinks are counted but never followed.
An otherwise valid blob exceeding `max_file_bytes` is verified and recorded
with its exact path, blob, byte count and applied limit as an authenticated
omission. It still consumes file, fetch and total-source budgets. This lets
remaining files be indexed without claiming complete source coverage. When a
stored blob exceeds the buffered `max_object_bytes` ceiling while remaining
within the node's admitted stored-object ceiling (for example, raised by
`--receive-max-blob-mib`), the remaining snapshot corpus budget, and the
remaining fetch budget, the builder verifies every byte against its native
identity and strong commitment via bounded chunked streaming without buffering
the full payload in memory before recording the `file_bytes` omission. The
admitted stored-object ceiling and shared fetch/corpus budgets still constrain
intake; metadata retains its separate 8 MiB ceiling.

For standalone `fg index` build and refresh, append `--pack-max-blob-mib N`
after any token profile to select the [stored-blob allowance](SCOPED_INDEX_COMMAND.md#when-one-selected-blob-exceeds-the-local-storage-allowance).
The server's settings do not persist into a separate command. When build or
refresh exhausts the regular file count or total source bytes, the command
reports the whole-snapshot limit alongside the cause. Increasing the blob
allowance cannot help. You can [select explicit paths](SCOPED_INDEX_COMMAND.md#when-the-snapshot-exceeds-whole-tree-limits)
and search each published scope separately.

A successful `fg index` build or refresh can publish a partial index.
In that case the activation JSON adds `schema_version: 2`,
`coverage_complete: false`, `omitted_files` and `omitted_source_bytes`.
The counts come from the prepared generation, including files skipped for
segment capacity. A complete build keeps its existing output. For individual
paths and reasons, run a query and compare its `index_token` with the writer's
token before using the inventory. Another writer may have advanced the index.

When planning a long refresh, set the [foreground index deadline](OPERATOR_INDEX_DEADLINES.md)
explicitly. Without an override these commands keep their runtime class's
finite budget. Put the time option before `index` and the storage option last.

```sh
env fg --timeout-secs 300 index "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" \
  sha256 refs/heads/main refresh "$INDEX_TOKEN" --pack-max-blob-mib 64
```

The deadline includes opening the node and preparing the index. Extra time
does not increase the file, byte or segment limits. If activation is
uncertain after cancellation, use `recover` with the exact candidate token
to check its state before retrying.

Missing objects, unsupported paths/modes, incomplete scope, cancellation or
exhausted budgets fail the entire build. Words beyond the selected token
profile's representable bounds are consumed whole without false prefix/suffix
postings; their files and source-byte accounting remain in the inventory. `max_matches` does
not truncate an inventory. Empty regular files contribute path terms; a truly
empty committed tree has an authenticated empty index, not an uninitialized one.
An index whose regular files are all omitted is also queryable, but explicitly
has `coverage_complete: false` and a nonempty omission inventory.
An unborn reference still refuses because it does not select a commit.

Files are sorted by raw path bytes, and each takes the positive document ID of
its position in that order within this generation. Documents are packed into
segments first-fit, by the same `fgit_graph::lexical::pack_segments_with_live` in the full
build and the incremental refresh, so both cut a corpus identically. Each attempt
offers up to 2,048 documents from the current position. When a segment-capacity
bound refuses document k, the first k documents fit together and form a
prefix. Packing resumes at k. No other refusal cuts a window, so no
malformed document can be skipped by splitting. A document is processed at most
three times. The earlier left-first bisection re-read a large file once per
halving level, and on beads_rust (21 files of 1-8 MiB) it exceeded the 1 GiB
work budget. At most 1,024 build attempts and 1 GiB of input processing, summed
over every attempt including the first pass, are admitted, alongside the
256-segment and 128 MiB encoded-index ceilings. Source buffers are dropped
before the asynchronous staging phase. This is bounded
whole-tree rebuilding, not incremental/tombstone indexing or a claim of bounded
peak RSS/throughput.

When an individual file exceeds segment capacity, the packer retains the
preceding prefix and tries the previous run length after the gap. This avoids
a failed large window at every other path in an alternating tree. Ordinary
windows resume after the probe. Sparse prefixes separated by omissions and
the continuation of a probe can share one segment. The builder joins their
ordered posting columns once, with cancellation checks and no source reread.
It preserves absolute IDs across gaps. Readers already require increasing IDs
and verify membership in the document table.

The sum of the input frame sizes bounds the joined frame size because shared
terms need only one dictionary entry. The packer charges both inputs and
output against 1 MiB of encoded work space. Prefixes that cannot share that
budget keep separate cuts. Each output still obeys the document and source
ceilings. The 256-segment limit counts final outputs. The 1,024-attempt limit
includes probes and isolated refusals. This fixes the case where hundreds of
small sources separated by generated files exhausted the segment count
despite very few indexed terms (frankengit-aq57).

A file can exceed a segment by itself: it is refused even as the first
document of a window, so no packing can place it. Its own distinct terms pass
the 32,768-term segment dictionary, or its own encoding passes the 1 MiB
segment bound. Admission charges the exact encoded size, not an estimate: each
distinct word costs its length plus 21 bytes (9 of term framing and a 12-byte
posting; 14 under the Unicode profile below). The second bound can therefore
be passed below 1 MiB of source: 32,000 distinct 12-byte words, about 416 KB,
encode past 1 MiB. The file is
recorded as an authenticated `segment_terms` or `segment_bytes` omission with
its exact path, blob, byte count and that fixed bound as `limit` (32768 or
1048576). Its document ID stays unused and its neighbours keep theirs, so the
rest of the tree is indexed and the generation reports
`coverage_complete: false`. Only these two single-file bounds become
omissions. The builder verifies a blob's native identity before tokenizing it,
so a file that is not the blob it names still fails the build, as do the
shared attempt, work, segment-count and index-byte budgets. A refresh never
reuses such an omission: the next generation reads and tokenizes the file
again. Before frankengit-1v5k one such file failed the whole build; in the
2026-12-10 storage ladder that refused the beads_rust (`segment bytes`) and
rust-artwork (`dictionary terms`) indexes.

Persisted omission reason codes are 1 `file_bytes`, 2 `segment_terms` and
3 `segment_bytes`. Each code fixes how its `limit` is validated on decode, and
an unknown code refuses the manifest. A reader that predates codes 2 and 3 thus
refuses such a generation as an invalid omission reason rather than misreading
it.

All payloads are staged before the existing generation authority activates the
root. The return carries the exact original source and confirmed activation.
A concurrent source write can make that build stale before it finishes; the
receipt does not pretend to select newer source. Publication failures retain
`SourceIndexPublication { candidate, error }`. Neither this error nor staged
payload existence proves rollback. `recover_source_index_local_in` resolves the
saved candidate through authenticated generation history without rebuilding or
reexecuting publication. No cancellation check follows confirmed publication.

`search_source_index_local_in` is read-only. It authenticates current repository
source and visibility before selecting any index data. The stored source head,
commit, RCR and forge position must match that source selection exactly; otherwise
`SourceIndexStale` is returned. Even a forge-only write invalidates an index in
this conservative profile. It never silently rebuilds, scans files, or substitutes
old-source results for current ones. A missing index reports `Uninitialized`, not
an empty successful query.

The explicit current-native readers support immutable-index reuse after
metadata-only changes while retaining those original source positions. Joined
Initial, hydrated context and agent-context HTTP/MCP requests select this mode
with `index_source=current-native-v1`; `fg agent context` uses
`--index-source current-native-v1`. They authenticate current visibility and
require the original native commit and tree to match. Current disclosure
positions and original index positions are both preserved in response evidence.
Source changes remain stale until indexed. See [exact source context](SOURCE_CONTEXT.md#reuse-after-metadata-only-changes)
for hydration, provenance and budget rules. The strict reader above is unchanged.

An optional exact index activation and independent minimum checkpoint use the
existing `read_at`/anti-rollback machinery. Same-source rebuilds can advance the
active index while a continuation retains the original index. A continuation
with `after` requires its original source head, source commit and index activation.
Terms/channel/prefixes are repeated explicitly; changing them defines another
query, not an automatically validated cursor continuation. Native IDs and spans
remain generation-scoped. The node does not offer historical-source fallback.

Queries read persisted catalogs/postings, not source blobs. Payload, ancestry,
query-work and result ceilings remain independent and shared across segments.
No partial result escapes a resource, corruption or cancellation error. Search
semantics are the explicitly selected complete-token profile documented in
`PERSISTENT_LEXICAL_INDEX.md`; content and raw-path channels remain separate.

### Explicit Unicode token profiles

Existing builders and `LexicalQuery::new` retain `ascii-word-postings-v1`.
`build_source_index_with_profile_local_in` and
`build_scoped_source_index_with_profile_local_in` accept a final
`LexicalTokenProfile::UnicodeWordV1` argument. Their guarded counterparts keep
the same pre-staging publication barrier. `LexicalQuery::new_with_profile` and
`InitialQuery::new_with_profile` select the matching query semantics explicitly.
A profile mismatch refuses, including for an empty or omission-only generation.

`unicode-word-postings-v1` uses Unicode 17.0.0 alphanumeric scalars, combining
marks and underscore, with scalar lowercase expansion. Query input tokens are
bounded to 128 bytes and normalized terms to 384 bytes. Original source spans
may contain up to 1152 bytes: Unicode lowercase can shrink UTF-8 by 3:1, so a
longer spelling such as repeated Kelvin signs must still match its shorter
ASCII query. Invalid UTF-8 bytes delimit tokens. There is no normalization,
stemming, full case folding or language-dependent word segmentation. Indexing,
exact and ranked queries, and native context hydration share these semantics
and retain the original byte offsets and lengths.

Unicode segment frames use major 2; complete and omission-bearing manifest,
evidence and index schemas use majors 3 and 4. Existing ASCII frames and
fingerprints remain unchanged. Incremental refresh preserves its authenticated
predecessor's profile, including reused postings and empty replacements. An
operator chooses a different profile through an explicit complete rebuild.
Unicode agent-context requests bind the profile into their sealed intent and
packet evidence and emit schema 2 with `token_profile`; default ASCII intent
bytes and documents retain their existing shape. See
[Unicode source search](UNICODE_SOURCE_SEARCH.md) for the CLI and transport selectors.

These local APIs require an already authorized operator with whole-repository
scope. They do not mint credentials or support persisting a sparse caller's
capability as a whole-repository index. Any remote adapter must independently
authorize repository reads; a query prefix is not authorization. Current ref
visibility is also checked before recovery can disclose generation history.
Retaining an activation does not pin payloads against GC or certify durability
beyond the selected store/generation publication profile.

## Integration and verification

The only new dependency edge is `fgit-node -> fgit-graph`, an existing admitted
first-party crate. The lockfile adds that edge only: versions, checksums and all
283 packages are unchanged by that original integration. Unicode profile
versioning adds no external dependency, runtime or store implementation.

Seven native integration tests in `tests/source_index.rs` cover both Git hash
formats, full inventories, native blob spans, real-node shutdown/reopen, binary
names, independent path/content channels, exact generation continuation,
failed-build atomicity, original-candidate recovery, forge-only staleness and
invalid source selection. Three unit tests cover deterministic capacity splitting,
unsupported-document refusal, empty inventories and cancellation. Integration
tests use the existing actual node/Fsqlite harness; they are not executed here.

Rust/Cargo/rustfmt are unavailable in this implementation environment. Compilation,
all Rust tests, Clippy, real durable execution, full-workspace and release gates
remain unverified. Exact baseline/uploaded Git blob checks, lockfile semantic
comparison and changed-file whitespace checks are not substitutes.

Focused verification in the repository's pinned/offloaded build lane:

```bash
cargo check --locked -p fgit-node --all-targets
cargo test --locked -p fgit-node --test source_index
cargo test --locked -p fgit-node --lib treefs_workspace::source_search
```

Automatic outbox rebuild scheduling, incremental updates, symbol extraction,
semantic refinement, public index-management authorization and the full FG-032
acceptance campaign remain separate unfinished capabilities.
