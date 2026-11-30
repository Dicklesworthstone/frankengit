# Forge event cursor reads

Owning work: `frankengit-root-doctrine-x2mv.4.35` and the bounded-read gap
`frankengit-root-doctrine-x2mv.4.7`; plan sections 24 and 31.

## Cursor-scoped history replay

Resuming a nonzero cursor verifies the decision suffix from the selected head
through the complete batch containing that cursor's repository sequence. It no
longer replays unrelated decision batches before that position. Every traversed
predecessor and batch retains the ordinary content-identity and pair checks.
The payload reader still loads and verifies the cursor's own event batch, even
at EOF: a real RCR with an empty batch or an invented event index is not a valid
cursor. A future repository sequence refuses before history I/O.

The replay envelope remains 4,096 examined decision batches and 65,536 examined
RCRs. Refusal-only batches count, and every RCR in the boundary microbatch is
charged even when it precedes the cursor. Cancellation returns no partial page.
An initial read still verifies to genesis. A resumed read is not a whole-history
integrity scan: corruption strictly before its verified boundary is outside
that read, while a missing or corrupt boundary/suffix body still refuses.

The event-history part now costs O(decision suffix), not O(repository age), for
recent-cursor polling. This is a mechanism statement, not a measured latency or
throughput result. It does not by itself remove the node's admission-materializer
cost or implement the indexed O(limit) acceptance. Model-store regressions count
actual authority reads, compare every fixture cursor with full replay, and plant
missing/corrupt bodies and cancellation. They require native execution before
being cited as passing evidence.

## Thin node selection

Both `fg events` and the scoped HTTP/MCP feed now select directly from one
runtime-context-bound authority head read and its authenticated receipt. The
node checks the receipt's key/store binding, the decoded head's repository,
the requested head pin, and the immutable configuration's incarnation and
native object format. Configuration readers preserve supported historical
2.0/2.1/2.2 carriers without interpreting missing bytes as defaults.

The same selected configuration supplies hidden-ref policy. Its commitment is
checked before rules are applied, and any missing, corrupt, mismatched or
cancelled read refuses. A successful earlier request provides no cache fallback.
A policy-free supported configuration is distinct from an unresolved policy.
The event history reader receives the exact same head as the policy reader;
there is no second head lookup between them.

This path no longer materializes refs, Git-object closure, outcomes, retention
or the outbox. Those bodies are not event disclosure authorities. Event reads
still verify their own required decision and event bodies and retain current
cell readiness, request budgets, cancellation, caller grants and output bounds.
This is not a weakening of source publication or an alternative admission path.

Together the two changes bound recent polling by its decision suffix plus
configuration/policy reads, rather than adding a complete source/outbox replay.
Cold initial reads and uncached old-cursor backfills can still be O(history).
The disposable index below accelerates repeated reads of one already-verified
head and can catch up across at most 64 unobserved canonical publications. Optional
[bounded tail waits](SCOPED_FORGE_EVENT_FEED.md#bounded-waits-for-new-events)
reuse this reader and authenticate the live head without rereading an unchanged
event page. No new canonical format is added. Cold node opening may have
other initialization costs. The bead remains open until its complete bounded
lookup, real-binary execution and independent verification acceptance is met.

Ten additional authored tests cover exact I/O selection, head pins, independent
repository/incarnation/format bindings, missing/corrupt/replayed configuration
and policy, cancellation at each I/O boundary, forged receipts, historical
configuration, and raw/scoped parity on reopened native SHA-1/SHA-256 nodes.
They have not been run in the toolchain-less editing environment.

## Reusing verified history metadata

The shared node reader used by CLI, HTTP and MCP can retain a
`VerifiedEventIndex` after a successful initial or resumed page. Construction
uses the existing authenticated history walk. An initial page proves history
to genesis; a resumed page verifies only the suffix through the cursor's full
decision batch. Its private rows contain committed
repository sequences, transaction identities, policy epochs and event roots;
they contain no event text, credentials, hidden-ref rules or rendered pages.

Coverage is explicit. `coverage_start() == None` denotes complete history;
`Some(sequence)` is the inclusive floor of a verified suffix. Even a suffix
starting at sequence 1 cannot answer an initial page without proving genesis.
Covered requests may name an earlier event offset in the same boundary RCR,
but the actual payload still has to validate that offset. An older cursor or
initial page widens coverage by constructing the history it needs. A suffix
never produces a truncated successful answer for an uncovered request.

Both canonical empty-event schemas are recognized by their exact commitments,
and each referenced empty body is verified once during construction. Empty
records are omitted from the searchable rows. A warm page binary-searches the
cursor and reads only its event batch plus the nonempty batches needed for the
page and lookahead. Both paths use the same payload reader, preserving content
commitments, cursor offsets, EOF verification, byte ceilings and cancellation.
The bound concerns event-batch reads, not measured latency or throughput.

`NodeConfig::with_event_history_index_cache_bytes` sets the retention allowance,
16 MiB by default; zero disables it. At most one exact-head index is retained,
shared with service children opened from cloned configuration. Scope includes
storage root, store instance, tenant, repository, incarnation and hash format.
Index capacity and scope overhead are charged. An active reader may retain its
immutable index after eviction; this is a custody allowance, not an RSS limit.
No cache lock spans storage I/O.

Every request authenticates its head and configuration, resolves hidden-ref
policy at that same head, and applies its own grants before disclosure. Missing
policy cannot fall back to an earlier successful read. Selected event bodies
are reread, including the cursor body at EOF, so cached coordinates cannot
conceal missing or corrupt selected payloads.

A later head can reuse the retained prefix after verifying every intervening
canonical edge: predecessor body plus decision batch or checkpoint capsule.
The generation gap is only an eligibility preflight and is capped at 64 edges,
including refusal-only and checkpoint publications. The verifier must reach the
exact retained head identity; matching generation or repository sequence alone
cannot join unrelated histories. The new index checks repository and store
binding, each transition, committed sequence progression, and the existing
verification ceilings for its coverage. A private receipt retains the actual
number of examined edges and RCRs, including refusal/checkpoint edges and every
RCR in the boundary microbatch before the cursor. Extension charges that work
plus every new edge and RCR against the unchanged 4,096-edge/65,536-RCR limits;
it cannot infer the charge from sparse nonempty descriptors. Full-history
indexes still charge their entire prefix. Refusal-only decisions and checkpoints advance the index without
inventing events. Both newly referenced empty schemas are verified before their
rows are omitted. Cancellation and retention checks also cover extending the
retained descriptors. Storage work is proportional to the unobserved edges plus
at most two empty bodies, independently of the verified prefix length. New
microbatches retain their internal canonical order.

Retained descriptors use immutable blocks of 256 rows in a balanced binary
forest, followed by an incomplete tail. Catch-up shares every completed block
with the older index. It copies at most 255 old tail rows and a logarithmic
number of tree roots, then adds the newly verified rows. Refusal-only and
checkpoint publications cannot create a linked chain of empty index nodes.
The balanced trees bound both lookup depth and destruction depth; cursor lookup
still requires an exact committed sequence, so an omitted empty-event row never
becomes a valid cursor. Older readers keep their original head and rows.

The retention allowance charges every node and row reachable from one index,
even when an earlier reader shares those allocations. It includes the forest,
tail and conservative per-allocation bookkeeping allowances. The layout and
charge depend on row count, not on how many catch-up calls built the index.
Preflight and final construction use the same accounting. This is a custody
bound, not a process-RSS measurement; active readers may retain shared data
after the host replaces its cache entry.

The node uses this extension for covered initial and resumed pages, only within
the same complete storage scope. A suffix keeps its original coverage floor
after extension. The node retains the result after a successful page read.
Corrupt or missing edge evidence refuses; an exhausted optional retention
allowance falls back to the canonical reader without a second speculative
build. An invalid cursor or cancelled page does not replace the previous index.

Same or older heads, gaps exceeding 64 edges, unrelated histories and different
storage scopes do not reuse a prefix. An initial read may rebuild; a cold
resumed cursor can retain its independently verified suffix without reading an
unrelated older prefix. A slower request completing at an older generation
cannot evict a newer index in the same scope. At the exact same head, only a
strictly broader result replaces retained coverage; a late narrower read cannot
discard an earlier cursor's work or replace complete coverage with a suffix.
This rule affects cache custody only; every
request still returns the page at its own authenticated selected head.
A conservative sequence-based preflight charges the inclusive requested suffix
or complete history and skips builds that cannot be guaranteed to fit, before
any history I/O. Other construction failures never supply a
page: fallback uses canonical reading with the same remaining request budget,
which may already have been partially consumed. Cancellation retains no partial
index. Fresh processes rebuild from canonical history; cursors do not depend
on cache lifetime.

Reference tests in `feed/history_tests/index.rs` compare full pages to canonical
replay and count actual store reads across history lengths, both empty schemas,
corruption, cancellation, stale bindings and memory bounds. The adjacent
`extension_tests.rs` compares every cursor with replay, counts new-edge I/O
independently of prefix length, and exercises invalid transitions, checkpoints,
empty histories, damaged metadata, cancellation and full-history limits.
`catch_up_tests.rs` extends those checks to missed publications, exact ancestor
matching, corruption in intermediate edges and the 64-edge boundary.
`suffix_index.rs` adds covered-cursor parity, exact suffix I/O counts, invalid
and uncovered cursor refusals, payload integrity at EOF, cancellation, binding
isolation, and boundary-microbatch/refusal/checkpoint accounting at exact limits.
Native tests in `events/tests/cache.rs` cover both hash domains, reopen,
discarded caches, advancing heads, skipped heads, refusal/checkpoint edges,
identical history in another storage root, retention exhaustion and per-request
grants. Its `cache/suffix.rs` cases cover cold resumed reuse, coverage widening,
late narrower results, restart reconstruction, and extension without granting
complete coverage. These are authored tests, not a passing execution claim. Persistent
indexing, arbitrary-age cold lookup and the full Bead acceptance remain open.
The 64-edge catch-up mechanism does not establish a latency, throughput or
whole-feed O(limit) claim.

The private record-container tests additionally cover block carries, exact
cursor gaps, immutable old views, shared-prefix ownership, cancellation and
equivalent retention accounting across different append schedules. The opt-in
`measure_verified_event_index_catch_up_and_tail_read` test measures a complete
authenticated catch-up plus tail-page read at several retained-prefix sizes.
It emits raw samples, checks canonical page parity, and asserts the same four
authority reads per sample. It uses the reference store; its timings do not
qualify native HTTP/MCP throughput, disk behavior, or an operational SLO.
