# Scoped canonical forge event feed

`frankengit_events` exposes canonical collaboration history to MCP
integrations. Launch `fg mcp` or `fg-mcp` with the existing `--trusted-local`
and one or more of `--allow-issues`, `--allow-pulls` and `--allow-discussions`.
Each read grant discloses only its own event families. Write, source, merge and outcome grants do not imply
an event read grant. The fixed tool registry advertises this tool only when
at least one of these read grants exists.

```json
{"name":"frankengit_events","arguments":{"after":"0","limit":20}}
```

The default `issues-pulls-v1` profile retains its original event families and
response fields. Select `collaboration-v2` explicitly to include milestones,
discussions, PR conversations and review votes under their existing grants:

```json
{"name":"frankengit_events","arguments":{"profile":"collaboration-v2","after":"0","limit":20}}
```

Selecting a profile never grants permission. A discussion-only MCP process must
select `collaboration-v2`; the default profile has no authorized families for it
and refuses with `events_not_granted`.

Continue with `next_after` while `has_more` is true. Retain `resume_after` even
when `next_after` is null: it is the watermark for polling after later commits.
An empty event array does **not** mean EOF; a filtered page can still have a
continuation. Omitting `after` or using `"0"` starts from the beginning. Other
cursors are canonical decimal `repository-sequence:event-index` strings,
including the complete u64/u32 ranges without floating-point conversion.

Pass the first response's `snapshot_token` as `expected_head` to require that
same authority head on later pages. A changed head refuses with `snapshot_moved`;
it never silently switches a pinned read. Omit the pin for append-stable polling.
The node reconstructs the cursor from committed history, not process memory, so
restarting a server does not invalidate an existing position. Keep cursors with
the repository incarnation, disclosure profile **and** the effective read grants. Broadening a grant or switching profiles does
not retroactively return events already skipped by that cursor; restart from
`0` to backfill newly authorized history.

## Bounded waits for new events

HTTP and MCP accept optional `wait_ms`, an integer from 0 through 30000. The
default is 0 and preserves the existing immediate page read. A positive value
waits only when the requested cursor is already at an empty tail:

```json
{"name":"frankengit_events","arguments":{"profile":"collaboration-v2","after":"12:0","limit":20,"wait_ms":30000}}
```

Any scanned cursor progress returns immediately, including a page whose events
are all hidden by the caller's grants or the canonical ref policy. Continue
using `next_after` and retain `resume_after` exactly as for immediate reads;
waiting never scans extra pages to fill a visible-event quota. If no progress
arrives before the wait expires, the response is a successful empty page with
the same resume cursor. Publications from another node instance are visible.

The optional snapshot pin remains active throughout a wait. Supplying
`expected_head` returns `snapshot_moved` if authority advances; omit the pin
when waiting for new events across later publications. The original request
deadline, cancellation state and work budgets apply to all probes and reads.
Idle probes use the native runtime timer at intervals of at most 50 ms and
reauthenticate the current head and disclosure policy. An unchanged head does
not replay history or reread the canonical event page. No background task or
separate event authority is created.

`wait_ms` bounds idle waiting, not a hard transport completion time. An
in-flight canonical read is awaited through completion rather than abandoned
when the wait expires, and the original request deadline can end a wait
earlier. MCP processes calls serially, so a waiting call occupies that session
until it completes. HTTP waits occupy an admitted request slot; disconnects
are detected at response write, and listener shutdown drains accepted waits
under the existing request ownership rules.

HTTP also reloads credentials before disclosing a waited-on response. A revoked
token refuses as unauthorized. A changed principal or effective event grant
refuses with `event_grant_changed`; the client must obtain a fresh grant and
choose whether to restart from `0` to backfill newly authorized families. The
MCP process uses its fixed launch-time grants.

## Disclosure and exact bytes

The profiles disclose the following native event families. HTTP scopes are
intersected with the corresponding deployment switches; MCP uses its existing
trusted-local launch grants, including `--allow-pulls` for review reads.

| Event family | `issues-pulls-v1` | `collaboration-v2` | HTTP credential scope | MCP read grant |
| --- | --- | --- | --- | --- |
| Issue lifecycle and comments | Included | Included | `issues-read` | `--allow-issues` |
| Milestone lifecycle | Omitted | Included | `issues-read` | `--allow-issues` |
| PR lifecycle and merges | Included | Included | `pulls-read` | `--allow-pulls` |
| PR plain and anchored comments | Omitted | Included | `pulls-read` | `--allow-pulls` |
| Review votes | Omitted | Included | `reviews-read` | `--allow-pulls` |
| Discussion lifecycle and comments | Omitted | Included | `discussions-read` | `--allow-discussions` |

Review votes have an independent HTTP read scope; `pulls-read` cannot substitute
for `reviews-read`. Notification preferences, protection, workflow checks, merge
queues, organization, team, legacy and future event families remain omitted in
both profiles. V2 adds `discussions_read` and `reviews_read` response booleans;
v1 keeps its existing shape. The JSON envelope remains `schema_version: 1`;
`disclosure_profile` identifies the selected disclosure contract.

A native PR or merge event is omitted when either of its refs is hidden by the
canonical policy at the same authority basis. Legacy events without complete
native ref coordinates are never used to bypass that disclosure check. V2 review
votes additionally require matching PR/reviewer coordinates, visible recorded
review-subject refs and a currently visible native PR at that same basis. PR
conversation events use the existing canonical conversation reader: the current
PR and **every historical anchor** must be visible, even anchors outside the
requested event page. A hidden historical anchor hides the whole conversation,
including plain comments. A corrupt required stream refuses the read; it does
not become a partial success.

This is an
explicitly filtered integration feed, not a complete forge backup. There is no
wildcard authorization, event append, acknowledgement or webhook settlement.

Every returned row contains `event_frame_hex`, the exact canonical event bytes
used by the trusted-local `fg events` command. Authorization filtering precedes
encoding and disclosure. An omitted event's payload, kind, aggregate, actor,
transaction and version are never returned. Repository positions and head tokens
**do reveal activity and gaps**, including positions consumed by filtering; the
response labels this with `cursor_discloses_repository_activity: true`.
This is not a traffic-analysis-resistant cursor or an absence proof.

All sequence, policy and aggregate-version values are decimal **strings** on
this remote profile. `fg events` retains its original numeric presentation;
canonical frame bytes, rather than JSON whitespace or number presentation, are
the parity contract. Repository text remains inert data inside hex frames.

## Bounds and failure semantics

`limit` is 1..100 (default 20) and bounds **canonical events examined** in a page,
not only visible results. Filtering never loops through additional history to
fill a page. A frame is bounded to 256 KiB; retained canonical frame bytes are
bounded to 512 KiB and encoded JSON/tool results to 2 MiB. A page byte boundary
stops before the next event and preserves it for the next cursor. An individual
oversized event refuses rather than being silently skipped. Input, authority,
cancellation and encoding failures return sanitized errors, not empty success.
The MCP adapter constructs response values directly: its small hostile-input
JSON parser is not reused for large output frames and its request bounds are
not relaxed.

V2 performs additional canonical metadata reads for distinct review subjects and
PR conversations in the selected page. Each lookup shares the selected authority
basis and the request's cancellation/deadline. The number of subjects is bounded
by the page limit, but the underlying readers may walk retained history; this
does not establish an O(limit) total-work bound.

## HTTP integration

The same filtered feed is available at
`GET <repository-url>/api/v1/events?after=0&limit=20` through `fg serve-http`.
Use `--credentials-file` with the required `--allow-issues`, `--allow-pulls`
and/or `--allow-discussions` endpoint switches. Those
existing endpoint switches are ceilings, not grants: each request also needs
the corresponding Bearer read scopes from the table above. Review votes require
both `--allow-pulls` and `reviews-read`, independently of `pulls-read`. The
response reports the intersection. Static Git tokens, source reads, metadata
writes, merge and outcome-recovery permissions never substitute for read scopes.

```text
GET /repo.git/api/v1/events?profile=collaboration-v2&after=12%3A0&limit=20&wait_ms=30000 HTTP/1.1
Host: 127.0.0.1:9419
Authorization: Bearer <operator-provisioned-token>
```

Use the repository URL from the service's readiness receipt, not the example
route. `after`, `limit`, `expected_head`, `profile` and `wait_ms` are the only query fields.
Omitting `profile` selects `issues-pulls-v1`; unknown or empty profiles refuse.
The handler rejects duplicate decoded fields, malformed decimal cursors,
unknown parameters, request bodies, `Expect: 100-continue`, and Git protocol
headers. The endpoint accepts GET only and advertises `Allow: GET` on 405.
Malformed or out-of-range waits refuse with `invalid_event_wait`; decimal
fractions, exponents, signs, leading zeros and duplicate fields are rejected.
Unauthorized responses challenge Bearer only; cached browser Basic credentials
are not accepted. Existing cross-site and connection-lifetime handling remains
unchanged, and no CORS permission or TLS implementation is introduced.

HTTP and MCP response data are identical for the same profile and effective
grants (JSON key order is irrelevant).
Typed HTTP errors use `type: event_error`, `read_only: true`, and
`outcome_unknown: false`; no event or request body is echoed in a refusal.
Bad input is 400, missing credentials 401, insufficient scope 403, a mismatched
repository route 404, a moved snapshot 409, and an output limit 413. Internal
history/authority errors remain sanitized 503 failures, never empty success.
Responses are length-delimited JSON with `Cache-Control: no-store`,
`Vary: Authorization`, and `X-Content-Type-Options: nosniff`.

Authentication, endpoint ceilings, request validation and read quota precede
node leasing. Event reads share the existing expensive-source-read quota, not
the mutation or outcome-recovery quota. They do not acquire a writer permit.
The handler uses the existing bounded node pool and request/drain lifecycle;
a successfully completed response returns its node to the pool, while a read or
response failure closes that node. A failed output never causes a second,
contradictory response or a publication retry. Credential tables are reloaded by
the existing authentication boundary on each request, including after rotation.

### Real-binary campaign

```bash
FG_BIN=/absolute/path/to/fg scripts/e2e/suites/forge/scoped_event_feed.sh
```

The discovered suite calls `scripts/e2e/scoped_events_smoke.py` and drives only
the supplied prebuilt binary. For SHA-1 and SHA-256 it creates and retries native
issue events, compares exact CLI/HTTP/MCP frames, walks hidden pages, checks
independent credential grants and malformed-query refusals with permitted twins,
restarts both transports, checks ready and empty-tail waits, holds concurrent
HTTP readers while a native CLI command appends, refuses both a waiting and an
old snapshot pin, and checks every HTTP service's drain accounting. The wait
cases also check the live MCP schema and malformed wait bounds. Commands and HTTP operations
record their paths, durations, outcomes and retained transcripts; the shared
harness emits `EVENT-FEED-001` through `EVENT-FEED-005` acceptance records.
Missing tooling is a non-pass disposition, never a mock replacement. The
campaign's issue-only fixture does not establish live PR hidden-ref filtering;
that boundary has native unit cases and still needs a real-binary PR campaign.

## Browser activity reader

At `<repository-url>/ui/activity/`, select **All granted collaboration
activity** before connecting to request `collaboration-v2`. The original
**Issues and pull requests** selection keeps the v1 request and response
contract. The page displays the selected profile and each effective read
grant, including independent discussion and review permissions. Frames remain
opaque; the browser does not decode canonical payloads or authenticate them as
inclusion proofs.

The selection stays fixed while connected. Disconnect before changing it and
start at cursor `0` to backfill the newly selected families. A response with a
different profile, incarnation or effective grants clears the connection and
the displayed observation rather than reusing a cursor across scopes.

**Load from cursor** and **Refresh after watermark** accept a wait from 0 to
30000 milliseconds. **Next page at same snapshot** remains an immediate pinned
read. A wait does not add automatic polling or retries; **Cancel read** aborts
it. The browser's finite request deadline still applies to the response,
including its body, and callers that supply a shorter deadline retain that
bound. The default browser timeout is 35 seconds so the maximum idle wait has
time to return a response. Repository history reads can still exhaust it.

## Implementation and verification boundary

Owning bead: `frankengit-root-doctrine-x2mv.4.35`; plan §§24 and 31.
The shared node read uses one authenticated head for configuration, disclosure
policy and event history, without materializing unrelated source/outbox state.
Recent-cursor cache misses walk only the verified decision suffix through that
cursor and can retain that explicitly bounded coverage after a successful page.
At a retained exact head, covered requests seek to the cursor and reread the
required nonempty event batches. Earlier cursors widen verified coverage;
initial reads require complete history, even when the retained suffix starts
at repository sequence 1. A later head can
extend that index across at most 64 intervening publications after verifying
every canonical history edge and the exact retained ancestor,
including refusal-only decisions and checkpoints. Extension preserves the
coverage floor and charges the original examined work plus each new edge and
RCR against the existing verification ceilings. Cold initial reads
and uncached old-cursor backfills can still be **O(history)**. See
[the cursor-read contract](FORGE_EVENT_CURSOR_READS.md) for required-body checks,
work bounds and explicit non-claims. No second event database or canonical
schema is added. The warm event-batch bound does not include V2's separate
canonical visibility readers. Persistent indexing and arbitrary-age cold lookup
remain outstanding. These changes do not close the bead.

Authored tests cover exact cursors, independent grants, hidden-ref filtering, filtering before
encoding, empty-page progression, byte-budget continuation, cancellation,
malformed pages, deterministic output, canonical-frame parity, full tool-registry
capacity, large response frames, and persisted SHA-1/SHA-256 restart/append.
HTTP tests also cover per-request credential reload, endpoint ceilings, typed
response headers, successful reads from persisted SHA-1/SHA-256 nodes, output
failure followed by a safe retry, and response-bound refusal/permitted twins.
The v2 tests additionally cover the complete grant matrix, recipient-private
preference exclusion, mismatched review identities, current PR visibility,
native milestone/discussion/PR/conversation histories, exact frame parity,
credential rotation and reopening in both Git object formats. The canonical
conversation reader's existing retired-history regression covers hidden
historical anchors outside the returned window.
Bounded-wait tests cover immediate visible and hidden progress, empty-tail
timeouts, delayed publication, independent reader nodes, snapshot movement,
original request cancellation/deadlines, unchanged-head page-read avoidance,
strict bounds, and HTTP credential revocation, reassignment and grant changes.

Focused native test targets are:

```bash
cargo test -p fgit-node --lib treefs_workspace::events::scoped
cargo test -p fgit-node --lib treefs_workspace::events::tests::wait
cargo test -p fgit-node --lib smart_http::server::events
cargo test -p fgit-cli --lib mcp::backend::events
cargo test -p fgit-admission --lib retired_conversation_still_refuses_gaps_and_hides_older_private_anchors
```

The real-binary campaign above retains its v1 profile. Its bounded-wait cases
cover HTTP and MCP request contracts, with delayed publication exercised
through concurrent HTTP readers. The independent MCP reader also has a native
regression test. Authored tests do not themselves establish a passing campaign,
indexed lookup or closure of the broader event-feed bead.
