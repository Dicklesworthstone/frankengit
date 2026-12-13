# Production upload-pack visibility and annotated tags

## Current visible scope, not cumulative historical admission

The node-owned daemon derives one private `VisibleUploadPack` from the exact
`MaterializedAdmission` used for advertisement. Visible ref roots are filtered
by that snapshot's authenticated hidden-ref policy. The production walk requires
every native dependency to belong to the admitted object set, verifies native
bytes and required kinds, and rejects incomplete graphs. Historical admission
or physical object presence alone grants no network disclosure permission.

The same scope governs wants, common-have acknowledgments, and the selected
pack's want-minus-have traversal. Deleted or hidden-only objects are neither
acknowledged as common nor subtracted from another client's response. Objects
shared with a still-visible history remain usable. Gitlinks are foreign-repo
data and are not followed. A hidden symbolic HEAD target is not reintroduced
through protocol-v2 unborn metadata. A proof naming another authority basis is
refused; the canonical historical closures and trusted local exporter remain
unchanged.

This is an exact-snapshot serving boundary. It does not claim immediate
revocation of a transfer when another transaction changes policy after the
snapshot was selected. The current profile eagerly verifies the complete
visible graph before advertising and retains the existing finite node, edge,
byte and deadline envelopes. It is not a streaming large-repository or latency
optimization by itself. No end-to-end throughput or side-channel-freedom claim
is made.

## Disclosure read budget

A cold discovery can open many small files before it reaches a large tree.
The Database clock starts at the session greeting. A completed, checked
blob header in that walk earns 1024 times the configured per-byte allowance,
independent of the length in the header. At 953 ns per byte this gives
975,872 ns per header. After the base timeout, a walk doing only that work
must sustain roughly 1,025 headers per second. A zero rate gives no extension.

The work count is the largest number of successful blob header reads in
one walk of the session. Each walk queues a given admitted ID once. A full
walk after an abandoned delta starts its own count at zero. Advice, cache
hits, failed reads and metadata from a previous projection add nothing.
Header work and verified payload bytes share the Database extension cap,
including when a later phase opens a new context. The outer session,
remaining poll and cost quotas, and graph bounds still apply. A stopped
context cannot earn more time. A selected blob still requires verification
through EOF before it contributes payload bytes.

For cold discovery diagnostics, set `FGIT_TRACE_UPLOAD_VISIBILITY=1` on
the server. The walk owner writes an `upload_visibility_reads` JSON line to
standard error at the end of graph and tag derivation, including refusals.
`elapsed_us` and `armed_us` are measured from the same session start.
`load_us` measures the file probe and verification. `walk_us` measures
graph construction, including a delta attempt and any fallback. An exact
disk hit has zero walk time. A memory hit does not own another proof.
`body_reads` and `blob_headers` count completed reads during this proof,
including retries. `verified_bytes` and `credited_headers` are the session
counters used to compute the allowance. The event contains no identities
or payloads. It excludes later persistence, negotiation and pack production.
The clone ladder enables this for its listeners and keeps the counters in
`visibility_reads` for each advertisement attempt and clone. An empty list
means no such event was observed, including when running older binaries.

With the same setting, a successful selection emits
`upload_visibility_selection` with elapsed microseconds, selected and
held object counts and expanded bytes. The state distinguishes ordinary
traversal (`walk`), shallow selection (`shallow`), full tip reuse (`tip`)
and a proved difference (`change`). The timer ends before body reads by
the pack writer. No object or client identifiers are logged.

## Shared immutable upload indexes

Sessions opened from the same service configuration reuse a complete visible
projection only when its authenticated basis, advertised roots, object format,
and limits match. They now also share the projection's immutable membership
and path-hint allocations. Previously, even a warm `ls-remote` or fetch copied
the full visible membership twice and its path-hint map once; cloning the
repository adapter copied membership again. The selected session and its
negotiation adapter now pin the same membership, alongside the already shared
native object and edge facts.

The ownership change removes those history-sized copies. It does not remove
the initial graph verification, per-request ref processing, want/have traversal,
pack selection, or payload verification. There is no new persistent index,
storage format, protocol, or authority source.

A later head creates a separate immutable projection, even when its refs have
returned to the same values. Existing transfers keep their previously selected
graph; it cannot satisfy a materialization at another basis. New sessions
obtain independent deadline and work counters. Replacing membership through
the public adapter builder clears its shallow, object-info, and ref-in-want
proofs, without changing another adapter. Failed or cancelled preparation does
not publish a projection.

The native projection-cache tests cover SHA-1 and SHA-256 session/child reuse,
deleted-ref and changed-generation isolation, strict-limit refusal, cancellation,
adapter replacement, and independent deadlines. A component test builds a
4,096-commit native history and verifies that 64 cloned adapters retain one
membership allocation; it is an ownership check, not a transport throughput or
process-RSS measurement.

### Selecting from one advertised tip

When all advertised roots name one tip, the complete visibility walk
establishes that the tip reaches every member of the in-memory projection.
For an unfiltered, non-shallow request wanting exactly that tip with no
haves, the node can copy the sorted member IDs directly. This saves a
second traversal of repeated tree edges and a temporary visited set.
An empty want list never selects the full projection.

A successful incremental walk checks current admission, proves the old
tip remains reachable and verifies every addition. A fresh client can
use the resulting membership too. If a client reports the previous tip
as a have and no have among the additions, the node can instead select
just the sorted added IDs. It retains at most one such difference of
up to 4,096 IDs.

A decoded checkpoint alone establishes neither shortcut. The first
complete unfiltered request for the sole tip after restart uses the
ordinary walk. With no haves, every ID it finds belongs to the projection
and appears once. If its count equals the entire membership before any
tag expansion or partial-clone processing, the walk proves there are no
disconnected members. After selection and size checks succeed, later
sessions on that same projection can reuse this result. A checked
advance can use it as a base. A new projection always gets a separate
slot, so a late reader cannot update another generation.

Both shortcuts require
at most 4,096 advertised roots and 4,096 haves. The member count must
fit both node and frontier budgets, and the visibility walk's edge count
must fit the selection ceiling. Other requests use the ordinary walks.
The node still checks cancellation for each have and each member while
reconstructing the complete held set for thin packs. This work scales with
the number of visible objects. It avoids visiting the original tree edges
twice. Pack ordering, tag inclusion, selected byte limits, body checks and
the exact authority basis remain in force.

Deleting a merged branch can leave every object visible. For example, if
`main` descends from `topic`, deleting `topic` removes the name from the next
advertisement while its tip remains reachable. The incremental walk first
checks current admission for the entire retained set and validates the
new objects. When an earlier root is missing from the resulting frontier,
the node can follow previously verified commit parents and annotated tag
targets to prove that every old root is still reachable. It checks all
parents of a merge as needed. It never expands a tree or follows a gitlink
for this proof.

This additional search starts only with at most 4,096 frontier objects and
at most 4,096 missing roots. It inspects at most 4,096 cached edges in
breadth-first order, counting duplicates and skipped tree edges. Cancellation
or deadline exhaustion stops the request. An inconclusive search, including
one that hits the work limit, takes the ordinary seeded walk under the
original limits. That walk prunes unreachable objects after a real rewind.
The new view always has its own basis and advertisement.

Restoring an exact checkpoint and advancing a warm view both check the
sorted retained IDs against the current admitted set. A dense match uses
a linear merge. After skipping as many admitted IDs as there are bits in
the admitted count, the merge seeks directly to the next required ID.
The ID returned by that seek must still match exactly. The check polls
before each seek and every 4,096 inspected entries, including entries
that appear only in historical admission.

The full and incremental walks keep one kind constraint per admitted ID
they visit. If an edge reaches the object first, its read must agree with
that edge. If an advertised root is read first, its observed kind constrains
all later edges, even after it leaves the queue. Only completed reads or
revalidated cached facts enter the visible graph.

Consecutive names that require the same object and kind share a lookup.
The walk still charges and polls every edge. A change of kind forces a new
check. The graph retains every name and edge in order. The pack-order
hint uses the minimum across all names, including nonadjacent ones.

### Bounded reuse of the on-disk checkpoint

With persistence enabled, the listener can leave an earlier `.fguv1` file in
place after a small advance. The live projection always names the requested
head. On restart the node verifies the whole file, checks the current
admitted closure and proves reachability from the current advertised roots
before it can reuse any earlier facts. An older file counts as a seed.
Only an exact match can count as a persisted hit.

The node may skip a rewrite only after a successful incremental walk from
a saved or fully decoded checkpoint with at least 65,536 charged edges.
The allowance is cumulative from that checkpoint, including across process
restarts. All four limits apply together.

| Growth since the saved generation | Maximum |
| --- | ---: |
| Head generations | 64 |
| Objects | 1,024 |
| Charged edges | The smaller of 65,536 and one sixteenth of the base |
| Charged body bytes | 4 MiB |

A full walk, a missing file, a changed length or trailer, or exceeding
any allowance takes the ordinary guarded save path. A matching length and
trailer influence write scheduling only. The reader recomputes the checksum
even if the file length and trailer stayed the same. Cancellation can stop
reads and hashing between 1 MiB chunks and decoding during a wide tree.
A cancelled or failed save leaves the exact in-memory result independent
of the file. The existing `--no-persistent-upload-visibility` option disables
both disk reads and writes.

To check the boundary with a prebuilt candidate and the pinned Git client,
set `FG_BIN` and `FG_SOURCE` to the executable and its full source revision.
Run the following from the checkout.

```sh
VISIBILITY_REQUIRE_SELECTION=1 VISIBILITY_PROFILE=checkpoint VISIBILITY_ADVANCE=8 \
  scripts/e2e/suites/benchmark/visibility_scaling.sh
```

This profile compares both Git hash formats with persistence on, off and
on again. Its 66,303-edge history admits another 4,143 edges. The sixteenth
commit brings the cumulative change to 4,144 edges. On both sides of that
boundary the original client must advertise its previous tip and receive
exactly the objects missing from that tip. A separate fresh client fetches
the complete history. The check requires checkpoint replacement at the
sixteenth commit and after a rewind, while still comparing the advertised
tip, negotiated wants, fetched objects and names with stock Git. The full
profile checks immediate replacement on its small history and reuse on
the larger histories, including the 10,242,500-tree-edge case.

The checkpoint profile also fetches the same tip into two empty clients
after restart and compares negotiation and pack bytes. For every fetch,
the driver independently counts missing objects and sums their expanded
sizes using Git. It checks selection records against those totals and
the remaining held count. Require selection traces for candidate runs as
shown above. Older controls can omit the setting and report zero traced
fetches. Partial traces always fail. The recorded drain duration covers
the stop request through process exit, including shutdown overhead.

On restart, the node decodes the base, checks current membership and proves
that all earlier roots remain reachable before applying a delta. It can
then extend privately owned object and fact tables in place. The same
insertion loop adds each new object ID to the retained membership set.
Existing readers keep their snapshot through copy-on-write. A ref-only
update can share all tables. The new projection always gets the current
binding and a separate checkpoint decision.

The merge polls for interruption between changed tables and every 4,096
entries during insertion. Cancellation discards the private result.
A failed reachability proof leaves the seed intact for the ordinary walk.
Decoding and the admission check still depend on the base size, as does
copying a changed table pinned by an earlier reader.

A running server can also reuse the tables after a small push. Once the
walk has proved that an advance retains the old graph and adds objects,
it can take ownership of the idle cache entry. This requires a newer
generation, the exact entry used for the proof, and no other owner of
the projection, membership or object table. If a reader still holds
one of these or the cache lock is busy, the walk uses copy-on-write.
No graph traversal or table updates run under the handoff lock.

During the handoff the cache remembers the last published generation.
An older session can finish its own fetch but cannot install its results
in the empty slot or replace the newer checkpoint. Cancellation after
handoff discards the private merge. The next request may have to reload
the verified checkpoint or rebuild the graph. Ref-only changes, rewinds
and failed reachability proofs never take ownership this way.

The two-advance test in `projection_cache/incremental.rs` pins the
original reader across one push, releases the next reader before another
push and checks map allocation identity on the idle advance. It compares
both results with independent full walks in both hash formats. These
checks cover ownership and equivalence. They do not measure fetch latency.

Use `VISIBILITY_PROFILE=merged` with the same command to add a branch at
the previous main tip, remove it, restart, then rewind main. The first two
edits must preserve the large checkpoint. Rewinding must replace it.
The pinned client checks the advertised names, compares negotiation and
pack bytes with the original fetches, and checks the resulting inventories
and strict object integrity. `VISIBILITY_PROFILE=merged-top` repeats the
sequence on the 10,242,500-tree-edge history. Both profiles accept
`VISIBILITY_ADVANCE=1` or `8`.

`VISIBILITY_PROFILE=second-parent` exercises the same operations on a real
merge. A side commit forks one commit before the base. Its tree and marker
blob occur only in the second parent's history. The extra branch names that
parent. Deleting the branch must preserve all three objects even after a
restart. A fresh fetch after rewinding main to the base must contain none
of them. The advance counts first-parent commits.

To reproduce a missing cached base, add `VISIBILITY_COLD_BASE=absent` to
the second-parent profile. Use `VISIBILITY_LAYOUT=distinct` and
`VISIBILITY_ADVANCE=8` for the overlapping delta case. After the initial
server drains, the driver checks the private cache records against the
wire digests, sets aside the base representation if present and requires
the incremental pack to remain. The observation records whether the base
was already absent. Canonical objects, the visibility checkpoint, client
state and all wire comparisons stay intact. The default is `ordinary`.

To isolate repeated object IDs during fetch, keep the profile, advance and
binary fixed and change `VISIBILITY_LAYOUT`. The default `shared` keeps
the original input bytes. The `grouped` and `alternating` histories use
the same two blobs, each in half the fixed file entries. A 4,096-file tree
has 4,094 adjacent equal pairs in the grouped case and zero when alternating.
The `distinct` control uses a different blob at every fixed path. Every
layout also has one changing marker.

```sh
for layout in shared grouped alternating distinct; do
  VISIBILITY_PROFILE=smoke VISIBILITY_LAYOUT="$layout" \
    scripts/e2e/suites/benchmark/visibility_scaling.sh || exit 1
done
```

The pinned client checks the actual base tree before measuring. For each
layout, fetch stage and hash format, persistence on, off and repeated runs
must agree on negotiation, object count and exact pack bytes. The received
pack must contain exactly the missing objects. Compare timings within a
layout across builds. Smoke runs establish correctness on small histories.

The benchmark requests the same diagnostics as the clone ladder. A writer
that reaches temporary-file staging reports `upload_visibility_write` after
releasing the commit lock. `index_us` covers dense IDs and name interning,
`encode_us` covers encoding through the checksum, and `file_sync_us` covers
the temporary file's sync call alone. `total_us` includes all of those
intervals and the remaining publication work. `encoded_bytes` measures the
prepared buffer, even on a stopped write. Earlier exits can produce no
event. The benchmark also compares file metadata independently and keeps
end-to-end request durations separate from these component timings.

## Partial-clone extension

The current node adds filtered packs and capability-gated lazy retrieval as
specified in [Partial-clone serving](PARTIAL_CLONE_SERVING.md). In particular,
it now advertises `allow-reachable-sha1-in-want`; the advertisement-bound legacy
behavior described below is the earlier implementation's measured baseline,
not the current production capability set. The strict no-capability refusal
remains covered in wire tests. Current visibility and historical-retention
boundaries are unchanged.

## Optional protocol-v2 extensions

`serve`, `serve-ssh` and `serve-http` omit `ref-in-want` and `object-info` by
default, matching the default Git 2.54.0 advertisement. Operators can select
either extension independently:

| Service flag | Enabled protocol surface | Upstream Git setting |
| --- | --- | --- |
| `--enable-ref-in-want` | `fetch=... ref-in-want ...` and `want-ref` arguments | `uploadpack.allowRefInWant=true` |
| `--enable-object-info` | `object-info` command and size queries | `transfer.advertiseObjectInfo=true` |

Embedded callers use `NodeConfig::with_upload_pack_ref_in_want(true)` and
`NodeConfig::with_upload_pack_object_info(true)`. Passing `false` disables the
corresponding extension again. These are runtime service selections, inherited
by reopened request children; no repository format or authority state changes.
The same flags apply to repositories served through HTTP and SSH catalogs.

An unadvertised `want-ref` argument or `object-info` command is refused before
its result or pack is produced. Ordinary object-ID wants, shallow and filtered
fetches retain their existing behavior. Enabling an extension still requires
the request's exact authenticated visible graph and original finite deadline.
Shared immutable projection caches never enable a disabled command, and
disabling the extensions does not remove ordinary negotiation deadline checks.

## Protocol-v2 object-size queries

With `--enable-object-info`, `serve`, `serve-ssh` and `serve-http` advertise
`object-info` after preparing their exact authorized visible graph. A v2 client
can send
`command=object-info`, the capability/argument delimiter, `size`, one or more
`oid <full-native-id>` arguments, and the request flush. It receives the size
attribute, one size row for each requested identity, and a response flush.
This metadata-only command does not construct or transmit a pack and can
precede `ls-refs`, another metadata query or `fetch` on the same connection.
Each HTTP RPC remains one independent command.

The implemented profile follows Git **2.54.0**
[`protocol-caps.c`](https://github.com/git/git/blob/v2.54.0/protocol-caps.c) and
its [`pkt-line.c`](https://github.com/git/git/blob/v2.54.0/pkt-line.c) writer:
textual response payloads omit the optional terminal LF, duplicate OIDs retain
their order, repeated `size` arguments are idempotent, and a request with no
OID arguments returns only the flush. Omitting `size` echoes the requested
identities without querying metadata. Later Git object-type attributes and
other unknown arguments return a typed refusal; they are not silently ignored.

Sizes report uncompressed native object-body lengths from the authenticated
visible projection. Commit, tree and tag lengths come from the verified native
body walk. Blob lengths come from bounded envelope reads that check the fabric
namespace and requested OID, and compare the declared payload length with the
stored file's payload length. Blob payloads are not read or rehashed. A size
response does not establish that
a stored blob payload still matches its OID. Body-serving paths retain their
verification checks and refuse corrupted payloads. The query performs no
additional graph walk or blob-body read. A visible blob larger than the selected
pack's per-blob payload ceiling remains queryable, without authorizing a later
fetch beyond that ceiling.

Hidden-only, deleted-only and unknown objects all receive the same empty size
value: the supplied OID followed by one space. An empty visible blob instead
returns numeric `0`. Authorization is checked before metadata lookup; physical
storage, a historical admission inventory or a prior visibility cache cannot
disclose size. The generic hidden-ref wrapper also guards its metadata seam.
Replacing the node view's disclosure closure clears its metadata proof, so a
caller-supplied object list cannot inherit the capability.

Every OID argument, including repetitions, consumes the existing `max_wants`
allowance (16,384 by default). Responses retain the existing pkt-line and total
outbound byte limits. The provider checks the original connection deadline
before and after response work, including hidden-object and attribute-free
queries; errors release no partial command response. The operation inherits
the existing exact-snapshot revocation boundary above and grants no write or
retention authority.

Regressions live in
[`fgit-wire/tests/object_info.rs`](../crates/fgit-wire/tests/object_info.rs)
and
[`upload_visibility/tests/object_info.rs`](../crates/fgit-node/src/upload_visibility/tests/object_info.rs).
They cover both native object formats, packet fragmentation, repetitions,
resource-boundary twins, cancellation, stateless HTTP framing and real native
TCP disclosure before and after policy changes and reopening. Their existence
does not imply a current executed compatibility or release gate.

## Verified basename grouping for served packs

The visible-graph walk retains a deterministic packing hint from each verified
tree entry's raw basename. Equal names group versions across directories without
retaining names or reading additional object bodies. The frozen byte-hash
definition lives in [`basename_path_hash`](../crates/fgit-pack/src/writer/ordering.rs).
If an object has several visible names, the smallest hash wins independent of
root or traversal order. Unnamed objects use zero; recency remains zero. Mode
type bits exclude gitlinks even under unusual accepted import spellings.

Hints belong to this exact visible proof. Hidden-only, deleted-only, unadmitted
and foreign-repository objects cannot contribute them. The map retains at most
one integer per named visible object and shares the walk's object, edge, byte
and cancellation bounds. A hash collision can change delta candidates; it cannot
authorize an object or bypass native verification.

Wants, common haves, filters, shallow boundaries and tag inclusion still decide
the selected set. Preparation records the corresponding hints in its ID-sorted
keys, and materialization uses those same keys through `PackOrderingSource`.
The adapter changes only ordering metadata on the source's owned result: it
does not copy a body, add a source read, buffer a streamed blob or relabel an ID
or type. External client-held thin bases keep their original metadata. All Git,
SSH and HTTP upload-pack paths share this consumer; local export retains its
existing zero hints.

The pack profile's comparator, delta rules, codec, window and resource limits
are unchanged. **Served pack bytes may change**, because the caller now supplies
meaningful path hints instead of zeros. The same selection and hints must still
produce identical planned and streamed packs independent of input order. A
large streamed base still clears the candidate window and never becomes a
buffered delta candidate.

The regression in [`path_grouping.rs`](../crates/fgit-pack/tests/path_grouping.rs)
uses actual native IDs, encoding and unpacking for SHA-1 and SHA-256. Its
deliberately dispersed synthetic object set checks that related versions which
miss the 32-entry ID-ordered window become useful delta candidates with hints.
This is component evidence, not a stock-client clone benchmark. The server
still reads and verifies selected expanded bodies; persistent reuse of stored
pack/delta representations and the original large-history cold-clone campaign
remain separate work.

### Component evidence and remaining integration gate

Pack-component source: `59b2b411aa55de91fb2c2a29acb517e829f43153`, with
the six published pack-source blob IDs identical to the tested candidate.
On 2026-10-30, `cargo test -p fgit-pack --all-targets --locked --offline`
completed all 33 targets: **278 passed, zero failed, nine ignored**. The ignored
`measure_basename_grouping_interleaved_a_b_a` was then run explicitly and passed.
The normal run includes both new native grouping regressions and ten ordering
adapter tests, including thin bases, corruption and a 33 MiB streamed blob.

The experiment uses 263 genuine blobs / 539,072 expanded bytes: four seeded
16 KiB file families with eight versions each, separated by unrelated 64-byte
blobs in native-ID order. Both arms use `git-pack-compressed-v5`, fresh
planners/encoders and no computation cache. The already resident fixture and
prepared keys are outside the timer, as is the independent native unpack check.
The timed work includes the source's owned body copies and in-memory pack sink.
This tests a cold computation cache, not cold disk or a transport session.

| Native format | Zero-hint pack bytes | Basename-hint pack bytes | Deltas, zero → basename |
| --- | ---: | ---: | ---: |
| SHA-1 | 542,543 | 88,284 | 0 → 28 |
| SHA-256 | 542,556 | 88,421 | 0 → 28 |

Every sample in an arm produced identical bytes and receipts. Raw interleaved
elapsed samples, in milliseconds (A = zero hints, B = basename hints):

| Format | Round | A before | B | A after |
| --- | ---: | ---: | ---: | ---: |
| SHA-1 | 0 | 242.630212 | 172.425577 | 282.645889 |
| SHA-1 | 1 | 234.092159 | 167.124556 | 283.764240 |
| SHA-1 | 2 | 234.871020 | 165.647354 | 227.165326 |
| SHA-256 | 0 | 313.657387 | 222.843999 | 265.931807 |
| SHA-256 | 1 | 333.978076 | 222.000303 | 320.651060 |
| SHA-256 | 2 | 345.560644 | 194.119414 | 303.476320 |

Host/target: `x86_64-unknown-linux-gnu`; pinned nightly-2026-08-31,
`rustc 1.100.0-nightly (908501772 2026-08-30)`, LLVM 23.1.0. This is an
unoptimized test-profile run in a shared container, not release throughput or
a statistically supported tail estimate. CPU time, RSS, disk I/O, network
requests and economic cost were not measured. Reproduction settings:

```bash
env CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  CARGO_PROFILE_TEST_OPT_LEVEL=0 CARGO_INCREMENTAL=0 \
  RUSTFLAGS='-Z unstable-options --jobs=1' \
  MALLOC_CONF='narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false' \
  cargo test -p fgit-pack --test path_grouping --locked --offline \
  measure_basename_grouping_interleaved_a_b_a -- --ignored --exact --nocapture
```

The node integration passed scoped rustfmt parsing and independent source
review. Its native tests were **not compiled or executed** in this session:
the pinned `asupersync` 0.5.0 dependency's metadata build was killed by the
container memory limit during earlier one-job, no-debuginfo attempts. No
dependency, feature or limit was weakened to obtain a green result. The full
node/transport suite and original repository cold-clone comparison remain
required. Reverting the serving hint wiring restores zero-hint input without
changing canonical state or requiring a storage migration.

## Native annotated-tag serving

The graph walk retains the already-verified tag edges and derives request-local
metadata without reading object bodies twice. Nested peels are memoized with a
cycle refusal. This metadata is derived from the private serving proof, not a
second source of canonical refs or an unverified caller-provided peel map.
The materialized admission snapshot's separate tag-evidence API is unchanged.

Legacy v0/v1 advertisements include bounded, sorted `refs/tags/name^{}` records
for annotated tags. The legacy negotiation machine sees the same expanded
advertisement the client received. This matters for a tag-only repository:
its advertised peeled commit is a legitimate want even without a branch at
that commit. Other unadvertised historical wants retain `WantNotAdvertised`;
the daemon does not advertise `allow-reachable-sha1-in-want`.

Protocol v2 receives only actual refs and emits `peeled:<oid>` attributes when
`ls-refs` requests `peel`. It does not receive invented `^{}` ref names. Its
non-advertised wants must still pass the current visible-closure gate.

The legacy daemon now advertises `include-tag`. Both legacy capability
negotiation and the existing v2 `include-tag` argument drive real pack
selection. After normal want-minus-have selection, a bounded reverse walk
adds annotated tags rooted in current visible `refs/tags/*` chains whose
referents are actually transmitted. Nested tag chains are supported. An
unrelated historical tag or a deleted tag pointing at a public commit is not
automatically resurrected. A referent excluded as common does not cause tags
to be sent. Expansion is cancellation-aware, respects the selected-pack object
ceiling, and installs its selected set only after the complete walk succeeds.
The existing native planner, writer and checksum remain responsible for bytes.

## Native regression coverage

The 13 visibility/tag tests include real import, ref deletion, reopen, exact-head
mismatch, hidden policy, shared ancestors, malformed typed graphs, gitlinks,
inclusive resource limits, cancellation, common-have negotiation, and actual
TCP fetch/ls-refs across SHA-1 and SHA-256 and protocol v0/v1/v2. Tag-only
repositories exercise peel metadata, requested tag delivery, deleted-tag
exclusion, and checksum-verified empty packs when a wanted referent is common.
The tests compare actual emitted object bodies, not just success statuses.

The broader native run also exposed a pre-existing external-base fixture that
budgeted two 64-byte originals but omitted the two reconstructed one-byte
outputs. Its correction leaves production accounting untouched: original
intake refuses at 127 and succeeds at 128; reconstruction refuses at aggregate
128 and 129, then succeeds at 130 while the original-input ceiling stays 128.
Every refusal still asserts that neither output was staged.

## Recorded verification

All commands below use the repository-pinned nightly-2026-08-31 toolchain and
locked dependencies. Existing compiler warnings are not a passing lint gate.

At `062cb4e1dedc355c14431df0774318d0530c356d`, `cargo check --locked -p
fgit-node --all-targets` exited 0. The broad `cargo test --locked -p fgit-node
--all-targets --no-fail-fast` invocation reached its 600-second command limit
(exit 124). Its library target reported 224 passed and one failed (the
external-base fixture above); multiple integration targets completed before
the time limit. That run is not a successful full node suite.

At `21feced9df14e258dddd1e7804f7f6c437fecb15`, `cargo check --locked -p
fgit-node --all-targets` exited 0, `cargo test --locked -p fgit-node --lib
upload_visibility -- --nocapture` exited 0 (13 passed, zero failed), and
`cargo test --locked -p fgit-wire --all-targets` exited 0. Existing
pinned-oracle-dependent wire tests remained ignored by their own declarations;
no full pinned-Git differential campaign was executed by that command.

Final source revision: `b0379ba3e52ea7e67bfe6d0f228c06021b1d8d59`.

| Command | Exit | Passed | Failed | Ignored |
|---|---:|---:|---:|---:|
| `cargo test --locked -p fgit-node --lib` | 0 | 229 | 0 | 0 |
| `cargo test --locked -p fgit-node --test git_daemon_deadline --test git_daemon_receive_transport --test git_daemon_v1 --test git_daemon_v2 --test hidden_ref_policy_end_to_end --no-fail-fast` | 0 | 27 | 0 | 0 |
| `cargo test --locked -p fgit-wire --all-targets` | 0 | 227 | 0 | 6 |

Counts above sum completed test-target summaries only. Exit 124 denotes an
interrupted command, not a passing suite. Full target summaries follow.

### node-library

```text
test result: ok. 229 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 195.98s
```

### daemon-integration

```text
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 7.39s
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.80s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.04s
```

### wire-all-targets

```text
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
test result: ok. 2 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 8 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 27 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

These measurements do not certify the entire workspace, Clippy/rustfmt gates,
release gates, remote authentication, protected-branch policy activation,
shallow/partial clone serving, or all Git features. No bead is closed by this
integration. No dependency, lockfile, or canonical schema was changed.
