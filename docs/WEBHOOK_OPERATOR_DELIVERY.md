# Canonical webhook operator delivery

Owning product work: FG-046. This is a trusted-local operator surface, not a
new repository authority or an automatically running webhook service.

## Find a committed delivery

```
frankengit webhook outbox ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local --limit 20
```

The command opens the existing repository using the supplied tenant/repository
identity. It authenticates the selected head, verifies the outbox and retained
dependencies, and returns bounded JSON with delivery IDs, original destinations,
payload roots, effect-state roots, a snapshot token, and an optional next cursor.
It lists retained entries, including settled entries: it is not a pending queue.

Pass `--after DELIVERY_ID --expected-head SNAPSHOT_TOKEN` for the next page.
Outbox order is canonical delivery-key order, not commit order. An unpinned
cursor is not append-stable; use the snapshot token across pages. A moved pin
refuses instead of mixing snapshots. SHA-256 repositories require
`--object-format sha256` (the default is `sha1`). Limits are 1 through 100.

## Inspect exact native event bytes

```
frankengit webhook inspect ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local \
  --delivery-id DELIVERY_ID --destination CANONICAL_DESTINATION \
  --expected-head SNAPSHOT_TOKEN
```

Use the ID, destination, and token from `outbox`. The selector does not accept a
caller-supplied root or event body. It reads the batch named by the authenticated
outbox, retains every original delivery parameter, and rejects missing keys,
destination mismatches, unsupported effect classes, corrupt/missing bodies,
cancellation, and budget exhaustion. Staging a body without publishing its root
does not make it selectable. Legacy non-native evidence that would require a
replacement/normalized batch is outside this inspection profile and refuses.

The result includes the complete ordered canonical event frames as lowercase
hex. Decode each with `fgit_codec::decode_body::<ForgeEvent>`. This is not the
GitHub webhook JSON schema. Output is capped at 64 MiB. Repository shutdown
must complete before any successful result is emitted. Both commands are
read-only; neither sends a webhook nor acknowledges an obligation.

## Reclaim outbox space without dropping a webhook

The active outbox is [bounded by the codec](../crates/fgit-codec/src/canonical_state.rs).
If publication reaches that limit, inspect the retained entries and the
intended readers before reclaiming space.

```sh
frankengit webhook outbox ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local
frankengit webhook list ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local
frankengit webhook compact ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local \
  --principal PRINCIPAL_ID --max-entries 1024
```

Plain `compact` moves entries with canonical terminal receipts into immutable
history. It keeps unfinished work. A successful reply with
`no_eligible_settled_entries` frees no slots. A canonical dispatcher can
also retire a completed delivery in the same publication that records its
receipt. In that case the slot is already free.

The snapshot token from `outbox` can pin a subsequent `inspect` read.
`compact` can retry against a new authority head and rejects
`--expected-head`. A prior inspection cannot pin a compaction decision.

Use `--settle-projection` only when the built-in projection is the sole
remaining reader of those forge events. Reading an event into the projection
does not establish that a webhook received it. While a local webhook is
active, this command refuses projection settlement for retained
`forge-event` entries addressed to `forge-projection`. The diagnostic names
the lowest active registration ID and gives the total number of retained
entries of that class. This is a conservative hold across filters and
registration dates. The count includes entries a legacy sweep may already
have sent. It is **not** a per-webhook backlog. An unreadable or busy
registration store also blocks projection settlement.

Disabling every registration removes the local hold. An event already
claimed for delivery still belongs to its original worker. On each attempt
to publish a checkpoint, the compactor checks the event's canonical state
again. It can issue a projection receipt only for a `Committed` event.
A `DeferredExternally` event keeps its active slot, including its pending
retry or in-flight marker. If nothing else can be compacted, the command
reports `"compacted":false` and leaves the authority head unchanged.
Restore the original routing configuration before resuming that delivery.

The projection receipt covers one authority head. If another write wins
between synchronization and checkpoint publication, the command can report
`AuthorityReceiptStale`. Run the command again to synchronize the new head.
This check keeps a receipt for an older projection from acknowledging new
events that the projection has yet to read.

For new deliveries, choose the complete intended route set **before the
first send** and use [canonical dispatch or fanout](WEBHOOK_DISPATCHER.md#canonical-dispatch-with-an-explicit-route-intent).
If a canonical sweep pauses with an outstanding route, resume with the same
principal and route set. Check the retired receipt after the last route
finishes. An existing legacy journal cannot be converted into a canonical
acknowledgement. Keep that history and the retained outbox intact. There
is no automatic migration or forced discard in this command. The local
registration check does not establish completion for other readers such
as notification or event-feed consumers.

## Read canonical route progress

```sh
frankengit webhook progress ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local \
  --delivery-id DELIVERY_ID --destination CANONICAL_DESTINATION \
  --object-format sha256 --expected-head SNAPSHOT_TOKEN
```

Use the original pair from `outbox` or a saved receipt. Omit the
optional head pin to read the current view. The response includes the exact
source head, its snapshot token and the same `progress_root` that a canonical
sweep reports for that plan revision. An intervening send, settlement or
unrelated repository publication can invalidate an old head pin.

This operation reads the authority-selected dispatch history for active and
retired deliveries. It has no sender and requires no live registration.
The route IDs identify the original plan members. Changing a filter or
rotating a secret cannot change that history. The result omits URLs, signing
material, event bodies, response bytes and raw delivery evidence. The local
`dispatch-status` command separately describes the legacy journal.

| Route state | Interpretation |
| --- | --- |
| `pending` | The ordinal names the next attempt. A nonzero `not_before_millis` gives its earliest time in Unix milliseconds. |
| `in_flight` | The send marker was published. The outcome may already be observable at the receiver. |
| `probing` | The worker needs to reconcile a prior attempt before another send can be considered. |
| `delivered` | Acceptance or duplicate suppression was recorded at the indicated attempt. |
| `undeliverable` | The destination refused permanently or the attempt allowance ran out. |
| `indeterminate` | The outcome remains unknown. Automatic sending has stopped. |

`route_id` and `not_before_millis` are decimal strings to preserve all 64 bits.
`attempt_ordinal` and `attempt_limit` are bounded integers. A pending ordinal
of 1 can describe a route with zero sends. `finished` records publication of
the final decision, which can include escalation. Use `receipt` to confirm
retirement. An unclaimed entry, legacy observation or missing plan grants no
retry rights. Missing plans, mismatched destinations, stale pins and
unverifiable history return a refusal. The same bounded history walks used
for replay apply here.

## Recover a retired delivery receipt

```
frankengit webhook receipt ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local \
  --delivery-id DELIVERY_ID --destination CANONICAL_DESTINATION \
  --object-format sha256
```

Keep the original delivery ID and destination when dispatching. A settled entry
that has been retired no longer appears in `outbox`, and `inspect` does not
select it for another send. `receipt` authenticates the terminal removal in
decision history, the original delivery binding, progress chain and receipt.
It returns the original canonical receipt frame as lowercase hex, its root,
terminal disposition, effect root and current source snapshot. Decode the
frame with `fgit_codec::decode_body::<CanonicalOutboxDeliveryReceipt>`.

`--expected-head SNAPSHOT_TOKEN` pins this read's source snapshot. An active or
unknown key, wrong audience, stale pin, missing/corrupt evidence, cancellation
or exhausted history budget refuses. Map absence and staged receipts never
establish delivery. The history walks retain their existing 4,096-head-edge
and 65,536-record bounds; this is not unbounded-age receipt indexing.

This command accepts no endpoint, secret, attempt or send flag. It closes the
node before emitting a successful result, makes no transport call and does not
advance authority. `canonical_settled:true` describes the authenticated prior
terminal outcome, including definite refusal; check `disposition` to distinguish
acknowledgement from refusal. Explicit canonical dispatch and new sealed replay
use this receipt reader; legacy observation-only commands do not settle state.

## Send a selected delivery

```
frankengit webhook deliver ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local \
  --id WEBHOOK_ID --delivery-id DELIVERY_ID --destination CANONICAL_DESTINATION \
  --at-least-once --expected-head SNAPSHOT_TOKEN
```

The registered endpoint is an explicit operator binding for the original
canonical destination. The delivery ID is not a destination, and the command
never rewrites the selected key, destination, or payload commitment. It closes
the repository runtime before invoking the existing signed HTTP adapter with
the verified batch. No caller-supplied event file or dummy batch is accepted.
The registration must be active and must admit every event in the batch.

`--at-least-once` is mandatory: this is **one explicitly requested manual
attempt**, not an automatic worker or an exactly-once guarantee. A successful
HTTP observation is not canonical outbox settlement. Results carry
`canonical_settled:false`, `automatic_retry:false`, the original root and source
snapshot, the observed verdict, and the attempt number. A failed output stream
may lose a receipt after the receiver has already accepted the request.

Supported subscription families are `pull_request`, `pull_request_review`,
`pull_request_commented`, `issue`, `discussion`, `milestone`,
`review_protection`, `merge_queue`, `workflow_check`, and
`candidate_workflow_check` (case-insensitive).
An exact `kind:N` filter selects a canonical numeric event kind. `all`/`*` remains
the wildcard registration. The manual path refuses an entire mixed batch when
any event fails the filter; it does not remove events while retaining the old
batch commitment. This does not yet implement per-subscription canonical fan-out.
Discussion events use kind 24; issue subscriptions do not admit them. Private
notification preferences remain undeliverable even under wildcard or exact-kind
subscriptions, including when mixed with public discussion or issue events.

Default egress uses the existing strict SSRF policy. `--permissive-for-tests`
permits loopback tests only under the adapter's existing policy. HTTPS still
refuses without verified TLS; no downgrade is performed. No retry is launched
by this command. Exit codes are 0 for observed acceptance, 1 for transient
failure, 2 for refusal/rejection, and 3 for an ambiguous outcome. Do not treat
exit 3 or lost stdout as proof that the receiver did nothing.

## Canonical replay with a new sealed intent

```sh
frankengit webhook dead-letter replay ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local \
  --id WEBHOOK_ID --delivery-id ORIGINAL_DELIVERY_ID --destination CANONICAL_DESTINATION \
  --at-least-once --canonical-principal PRINCIPAL_ID --replay-key STABLE_NEW_REQUEST_KEY
```

Use the original canonically dispatched event's ID. The selected original route
must be canonically Undeliverable or Indeterminate with the same endpoint,
incarnation, strict/permissive SSRF profile and original schedule binding.
A delivered sibling does not qualify. A local diagnostic, when present, must
match and is retained. Missing replies and killed in-flight workers may have no
local diagnostic; their authenticated Indeterminate route state suffices.
Legacy journal observations alone cannot qualify a source.

This publishes a new sealed `forge-replay` obligation and NEW delivery ID with
one send allowance. It preserves the original outcome, original automatic
budget and exact historical event bytes. The envelope's delivery ID and HMAC
change to bind the new request; event frames/payload commitment stay identical.
`--attempt` is refused: this is not a reset of the old attempt sequence.

Retain the replay key and original ID. Repeating the same request key recovers
the same new delivery, marker and outcome without another send. A changed
request under the same key refuses. Another intentionally requested attempt
uses the ORIGINAL event ID and a different replay key. A replay ID cannot itself
become a replay parent, keeping source verification bounded. Keys are scoped
by the existing authenticated transaction identity; use one stable principal
for retries. An acknowledged or changed original source does not authorize
another admission; retained new receipts remain inspectable by their new IDs.

`--expected-head` pins admission of a new replay to that exact authority head,
including a retry of a failed compare-and-swap. If another publication wins,
new work refuses with `EvidenceStale`; select the current head before requesting
it again. Recovery of an already committed identical replay runs before this
fresh-admission check. Keep the original pin when retrying after a lost reply:
the replay's own publication and settlement advanced the head, but do not grant
another send. The head pin is a publication precondition, not part of the replay
key or the six-field sealed intent.

The node stays open with one finite background context through HTTP drain and
canonical settlement. The shared route fence lasts through awaited shutdown.
SIGINT/SIGTERM request drain; a crash/lost reply cannot prove non-delivery.
Non-probing HTTP recovery publishes Escalated and performs no automatic resend.
Both acknowledged and definitely failed replay slots retire; unresolved ones
stay active. JSON returns original/new IDs, source effect/payload commitments,
canonical progress/head, actual invocation attempts, retirement and diagnostic
retention. Exit 0/2/3 distinguishes acknowledgement/definite failure/unknown.
No HTTPS, receiver-side exactly-once or power-loss qualification is implied.

The exact protocol and replay-source bounds are in
[MERGE_FORGE_EVENT_DELIVERY_CONTRACT.md](MERGE_FORGE_EVENT_DELIVERY_CONTRACT.md#new-sealed-manual-replay-intent).
Current revision-bound execution and independent batch acceptance are required;
this profile does not change the legacy commands below.

## Legacy replay of an actual dead letter

```
frankengit webhook dead-letter replay ./fgit-data TENANT_ID REPOSITORY_ID --trusted-local \
  --id WEBHOOK_ID --delivery-id DELIVERY_ID --destination CANONICAL_DESTINATION \
  --at-least-once
```

Replay now reselects the canonical payload and contacts the receiver. It does
not delete a diagnostic and print a fictitious success. The retained record's
delivery ID, webhook ID, exact endpoint URL, and algorithm-tagged payload root
must match the selected request and current registration before any network I/O.
Missing, stale, or retargeted diagnostics refuse. Older records containing
placeholder roots cannot authorize a replay.

Diagnostic dead letters remain retained, including after observed acceptance:
the local diagnostic store is not a canonical settlement ledger. The replay uses the
next diagnostic attempt ordinal (1..16); an explicit `--attempt` must match it.
Attempt headers and local diagnostics do not create a durable retry reservation,
and do not reset or bypass the automatic worker's canonical retry protocol.
Repeated manual invocations can duplicate effects. A retained diagnostic is not
proof that a previous attempt failed, nor proof that the next send is safe.

An exhausted automatic schedule does not disable explicit recovery. Once the
canonical selection and diagnostic checks pass, replay grants the adapter one
invocation-only allowance for that next ordinal. For example, a retained fifth
attempt under an automatic limit of five replays as attempt six, not attempt
one. The owned adapter configuration receives a ceiling of six; the stored
registration and every automatic worker retain their original limit of five.
There is still at most one HTTP attempt and no automatic retry loop. Ordinary
`deliver` does not receive this override. Zero limits, invalid diagnostics,
overflow, mismatched explicit ordinals, and ordinals beyond 16 refuse.

Observation JSON distinguishes `automatic_attempt_limit` (the saved schedule)
from `invocation_attempt_limit` (this adapter's temporary ceiling). A successful
replay preserves the existing diagnostic; these counters are not a durable
reservation or a count of every historical network send. The original payload
and HMAC remain unchanged by attempt metadata; the HMAC does not cover headers.

## Limits and verification

Pagination bounds output, not total verification work: the existing canonical
reader still verifies the retained outbox and its dependencies. This slice does
not remove the repository-history scaling limits, supply TLS, configure a
canonical subscription fan-out, or make generic HTTP receivers strongly idempotent. The separate
canonical settlement worker still requires a strong downstream contract.

Focused tests:

```
cargo test -p fgit-node treefs_workspace::outbox_delivery::selection::tests
cargo test -p fgit-cli webhook_commands::delivery
```

Tests cover SHA-1/SHA-256 selection and reopen, exact event/root preservation,
disjoint pinned pages, stale pins, missing/differently addressed keys, staged-only
bodies, CLI input/output budgets, explicit manual opt-in, bounded attempts,
whole-batch subscription checks, and dead-letter identity mismatch. Additional
Unix CLI-path loopback tests exercise actual committed-event delivery and HMAC,
real replay with diagnostic retention, refusal before connecting, and a lost
receiver acknowledgement without an automatic retry. They were added but not executed in the
implementation session: no Rust compiler or Cargo was available. No gate pass,
FG-046 closure, or production-readiness claim follows from source inspection.

Replay-budget unit tests additionally cover unchanged ordinary-delivery ceilings,
exact next-ordinal allowances, all bounded ordinal combinations, overflow,
zero limits, and refused ordinal resets. The existing real loopback replay test
covers the exhausted five-attempt schedule followed by an attempt-six send.
The budget correction itself still requires native Cargo execution; its source
review does not establish that these tests have passed on this revision.
