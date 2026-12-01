# Verified lexical read cache

Native source-index readers now share a disposable cache of verified manifests,
catalog commitments, and decoded lexical segments. Repeating an ordinary,
scoped, or ranked query can avoid reading and decoding those immutable payloads
again. The node uses a 32 MiB cache by default; an embedded deployment can select
a different finite byte allowance with
`NodeConfig::with_lexical_read_cache_bytes`. Zero disables retention. Cloned
service configurations and independently reopened request children share the
same cache.

This completes a production read-reuse slice of
`frankengit-root-doctrine-x2mv.4.19`. It changes neither the persisted lexical
format nor the index activation protocol.

## Selection and isolation

Every selection still reads and authenticates the generation authority. Exact
generation pins, minimum checkpoints, historical ancestry, missing or unresolved
current roots, and source authorization use the existing paths. Native readers
still authenticate repository state and disclosure before returning results;
current-source readers still verify that the chosen index covers that source.

A cache entry is bound to the backend's `StoreInstanceId`, an independent
endpoint/custody scope, tenant, repository, incarnation, Git object format, ref,
graph view, and complete graph-generation identity. Segment entries also bind
the segment commitment. A generation identity commits the schema, builder and
parser profile, source stamps, manifest/catalog/evidence roots, and predecessor.
Full-tree and scoped indexes retain distinct view identities.

The graph API requires an explicit `with_read_cache(cache, store_scope)` call.
The caller must use distinct scope bytes for distinct backend custody or
credential scopes, including stores that reuse the same numeric instance ID.
Native node wiring captures the canonical absolute storage-root path at every
open and uses its lossless process-local OS bytes, in addition to the instance
and repository identifiers. This separates relative configurations opened from
different host working directories without changing their public storage paths.
If canonical scope capture fails, that node's cache is disabled. It does not key entries
by a borrowed pointer or an allocation address. Scope keys longer than 4 KiB
disable reuse and retain the ordinary verified read path.

Only complete verification admits material: manifests must reproduce all
generation roots and match their source; all three companion metadata payloads
must match their canonical bytes; segments must verify their commitment,
namespace, catalog counts and extents, and disjointness from omission evidence.
The cache stores these immutable facts, not authorization decisions or query
answers. A new generation, missing fresh generation body, or refused authority
read cannot fall back to a cached older selection. Once verified material is
retained, a warm hit need not reread its physical payload location. Corruption or
loss at that location is observed by a cold read or integrity scrub; it cannot
change the already verified immutable value. This cache is not an integrity
scrub or a durable availability receipt.

## Budgets and failure behavior

`LexicalReadLimits`, query work, result limits, ordering, pagination, ranked
scores, source provenance, and omission evidence retain their original meaning.
Metadata hits replay the original encoded byte charges in manifest/catalog
order; segment hits charge their authenticated encoded lengths and consume the
same logical segment allowance. Query algorithms run unchanged over the
verified decoded segment. Cancellation is checked around cache access and
through the normal selection and query loops; a late query failure returns no
successful prefix.

The existing `payload_bytes_read` and `segments_read` report fields are logical
materialization charges, including cache hits. They are not physical backend I/O
counters. `generation_bytes_read` still comes from the fresh generation read.

Retention is bounded by both the configured byte allowance and 256 entries.
Accounting includes keys, decoded vector capacities, postings columns,
conservative tree/allocation overhead, and reserved cache bookkeeping. FIFO
eviction removes cache custody. A request may retain an immutable Arc after
eviction, and request-local manifest copies remain subject to the existing
index bounds; the cache allowance is not a total process RSS ceiling. Too-large
entries, disabled retention, lock contention, and lock poisoning select a cold
verified read. None changes repository state or grants authority.

## Validation scope

`crates/fgit-graph/src/lexical/stored/tests/cache.rs` uses the real generation and
lexical codecs with the reference authority adapter. It compares complete cold
and warm reports for SHA-1 and SHA-256, synchronous and asynchronous readers,
ranked scores, and scoped coverage. It counts backend calls independently of the
logical report counters. The three-segment fixture avoids four metadata reads
and three segment reads on a warm repeat while retaining fresh authority reads.

Negative cases cover byte, segment and work limits; early and late cancellation;
unavailable authority; a missing generation body; new and historical generation
selection; distinct endpoints reusing an instance number; different store
instances; disabled/tiny caches and eviction; and corrupt or absent cold
payloads. Native source readers, ranked retrieval, scoped readers, and index
maintenance attach the shared cache at their existing store construction sites.
Refresh still rereads and verifies old posting segments through its existing
reuse admission; its metadata selection can benefit from this cache. Native
configuration tests also cover shared child caches, canonical scope capture,
and disabling reuse when the scope cannot be resolved. The external graph test
`lexical_cache_public` constructs both readers using only the public
`fgit_graph::lexical` API, including the cache type and default allowance.

These tests establish result equivalence and the physical read mechanism in the
reference adapter. They do not establish a native-database latency improvement,
multi-process cache sharing, disk cache persistence, or a whole-service memory
bound. Current revision-bound gate results belong in the implementation handoff.
