# Verified PR and issue history coordinates

Native PR list/detail, search, source-review and queue-prefix reads share
verified aggregate-history coordinates at an exact authority head. Candidate
validation can reuse the same PR coordinates. Issue list/timeline readers retain
their own verified coordinates in a separate cache slot. This addresses repeated
unrelated-payload replay in `frankengit-root-doctrine-x2mv.4.7` without adding
canonical state, a database, an event schema, or a publication path.

## Cold construction and warm reads

The ordinary selected-history reader authenticates the selected frontier
ranges, scans every active outbox payload to detect conflicting duplicate
versions, and follows verified predecessor history when retired versions are
missing. It checks contiguous coverage through each selected frontier before
returning. That complete validation remains the cold-read oracle.

Optional index construction accompanies that same scan. It records only each
selected aggregate/version, a verified event identity, and one batch root
containing that event, plus the exact selected frontier coordinates. It adds no
storage reads and retains no titles, bodies, comments, credentials, grants, or
rendered pages. Only private construction through a successful complete replay
can produce `VerifiedAggregateHistory`.

A warm reader requires the same authority-head identity, repository and store
instance, with complete coverage of all currently selected aggregate frontiers.
It still reads and verifies the selected frontier batches and all selected
historical payload roots. It checks event identities and complete version
coverage against the retained coordinates. An absent or corrupt selected body
is a refusal; cached metadata cannot supply its text. A list index can serve a
subset of its aggregates, including an issue timeline, without retaining or
reusing the earlier output page.

Conflicting versions in another active outbox payload are still detected during
cold construction, even when the selected frontier alone appears complete.
Previously verified unrelated immutable payloads need not be read again at the
same head. A changed head may reuse the coordinates only through the verified
extension below. An uncovered existing selection performs the ordinary replay.

## Incremental reads on an active repository

The reader can extend a prior index across at most 64 authority-head edges.
Generation distance only selects candidates: every predecessor/checkpoint edge
is authenticated until the exact source-head identity is reached. A valid
different lineage is a cache miss. Invalid or missing history is a refusal.

The source head's canonical forge and outbox maps are authenticated again. Every
currently selected aggregate that existed there must have complete coverage in
the old index at that exact frontier. A newly created aggregate may be added
only when the authenticated source map proves it was absent. This prevents a
smaller old selection from silently supplying incomplete history.

The current forge map must also preserve every previous stream and its version
upper bound before unchanged active payloads can be skipped. A missing or
regressed stream triggers ordinary replay, including its complete active-payload
validation; cached verification cannot hide an invalid unrelated stream.

Extension reads all newly committed event roots and every current active payload
whose root was absent from the source outbox. It then rereads the selected old
payloads and checks their original event digests, detecting conflicting versions
even when a new payload already supplied that version. Coverage must be contiguous
through every current selected frontier before replacement coordinates are
returned. Previously verified unrelated payloads that remain in the active outbox
do not need another body read. Delivery state changes are compared by payload
identity, not delivery key or lifecycle state.

The result is still a disposable projection of the one canonical authority
history. No cached page, authorization decision or event text is trusted.

## Native integration and custody

The indexed admission APIs are:

- `pull_request::read_page_filtered_indexed_at`;
- `issues::read_page_indexed_at`;
- `issues::read_history_indexed_at`.

Their existing non-indexed counterparts retain the ordinary replay contract.
The new APIs accept optional prior coordinates and a retained-byte allowance,
then return the page and an optional newly verified index. Same-head reuse
returns no replacement; a complete extension returns coordinates bound to the
new head. Zero or insufficient optional retention disables
capture without refusing an otherwise valid canonical read.

The node selects and authenticates the live/retained basis before lookup. The
shared native PR reader accepts that already selected `PublicationBasis`, the
original request resource scope and the current caller's visibility predicate.
It never selects a second head. PR visibility and labels are reevaluated before
disclosure. An index contains no authorization decision. Storage root, tenant,
repository, incarnation and object format also bind node cache custody; equal
store-instance numbers do not establish interchangeable host configurations.

`NodeConfig::with_aggregate_history_index_cache_bytes` sets the total retained
allowance. The default is 16 MiB, divided equally between one PR slot and one
issue slot. Each allowance includes index vector capacities, actual owned path
capacity and conservative entry/allocation overhead. Service children sharing
that configuration can reuse coordinates within the complete storage scope.
Zero disables retention. A fresh configuration or process can rebuild from
canonical data without these indexes.

No cache lock spans storage I/O. Contention or poisoning causes a miss. The node
retains a new index only after the complete owning operation succeeds.
Cancellation, invalid pagination and later fold failures do not replace the
previous index. Search keeps at most one newly built pending index until all
source pages and predicates succeed. Source review also waits for exact PR
version validation and native comparison. Queue-prefix preparation waits for
every PR subject, native construction and bundle packing before retaining its
pending index.

The shared candidate validator can reuse a previously retained index but drops
new coordinates. It is an intermediate stage of preparation, inspection and
workflow selection, so success there does not establish that its caller's
complete operation will succeed.

A late read at an older generation cannot evict newer same-scope coordinates.
Different selections at the same exact head may replace each other. Already
admitted readers can temporarily hold an evicted `Arc`, and an operation can
hold one pending replacement, so the allowance bounds cache custody rather than
total process RSS.

## Work and resource limits

The hypothesis is reduced payload I/O: after one complete validation, repeated
reads load the selected frontier/history batches instead of every unrelated
active outbox payload. A shared batch can contain other events, so this bounds
work by selected batch contents, not solely by returned row count.

Canonical forge/outbox maps are still authenticated on each read, and frontier
selection still depends on the aggregate map. Cold reads retain the existing
history, event and byte limits. Page payload limits, current disclosure checks,
request cancellation and request I/O budgets still apply to warm reads. Index
allocation uses checked arithmetic and actual vector capacities; optional
retention does not widen a replay or page budget. An ancestry probe and any
subsequent fallback share the same history-step, decision and scan-byte budgets;
a miss does not reset work already spent.

This is process-local exact-head reuse with bounded cross-head maintenance.
Canonical metadata maps are still read, so this reduces unrelated payload I/O
without claiming constant-time reads. Persistent indexing, arbitrary-age cold
lookup, removal of canonical map ceilings, and full history-independent
list/search cost remain outside this increment. Disjoint source pages can still
need independent cold replay; the pending index is not a second mutable search
index or a promise that later pages are covered. This does not close `.4.7`,
establish the 50,000-event acceptance
campaign, or claim a measured latency/throughput improvement.

## Regression coverage

Core index tests compare the visitor output with full replay, count payload
reads independently of unrelated history, and exercise conflicting duplicates,
retired history, stale bindings, selected-payload corruption, cancellation and
optional retention limits. PR and issue indexed-reader tests compare complete
pages and timeline windows with their canonical counterparts, including both
native Git hash formats for PRs. Native tests exercise real file-backed nodes,
current visibility, shared configuration/reopen, disabled caches, scope changes
and late pinned readers. Incremental tests cover real publication/CAS, checkpoint
edges, retired deliveries, conflicting new payloads, common-ancestor forks,
uncovered selections, corruption, cancellation, and insufficient retention.
Native extension tests compare updated PR metadata, new PRs and issue timeline
windows with cache-disabled reads after service reopen in both Git hash formats.
Consumer tests compare native search and source review with cache-disabled reads,
measure immutable authority reads for warmed exact-basis pages and candidate
validation, and cover changed heads, pinned results, current visibility, rejected
PR versions, cancellation before retention, and zero/insufficient optional
custody. Execution results must be reported against the tested revision; this
list is a description of authored coverage.
