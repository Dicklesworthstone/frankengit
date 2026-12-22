# Native issue, discussion and pull request notifications

FrankenGit provides repository issue, discussion and pull request inboxes for an explicit principal, with
automatic participation, subscription, mute and read-prefix controls. The
browser, authenticated HTTP API, remote `forge_inbox.mjs` operator, local
`fg inbox` commands and MCP adapters use
the same canonical thread histories and principal-owned preference events.

Preferences are durable forge metadata. The inbox is a disposable projection of
one authenticated source snapshot. Rebuilding that projection cannot subscribe
someone, change a read cursor, edit an issue or publish a repository decision.
This profile covers native issue, discussion and pull request activity. Email
delivery and push delivery remain separate work.

## Pull request activity inboxes

Pull request notifications combine native lifecycle changes, conversation
comments and reviewer activity into one `activity_version` per PR. The version
is a derived ordinal in authenticated repository-commit/event order. It is not
the PR metadata version, comment version, or an individual reviewer's version.
Appending an event cannot renumber an earlier prefix. No new canonical activity
stream or mutable notification counter is introduced.

The native PR opener receives `author` and `participant` reasons. Commenting or
publishing a review establishes participation, and explicit subscription adds
`subscribed`. PRs have no issue-assignment reason. Other actors' changes can be
unread; the principal's own activity and preference changes never create new
other-actor activity. The inbox retains subscriptions and read state when a PR
is closed, reopened or merged, and reports `open`, `closed` or `merged` state.
The merge actor comes from the original commit's authenticated principal
snapshot, not the current reader or a later credential configuration.

| Surface | Pull request selection |
| --- | --- |
| CLI | Add `--kind pull_request` to any `fg inbox` command |
| Remote operator | Use `--kind pull_request` and the exact PR inbox URL with `node scripts/forge_inbox.mjs` |
| MCP | Add `"kind":"pull_request"` to any of the seven `frankengit_inbox_*` tools |
| Browser | Open `/{repository}/ui/pull-notifications/` |
| HTTP list | `GET /api/v1/notifications/pulls` |
| HTTP thread | `GET /api/v1/notifications/pulls/{number}` |
| HTTP preference | `POST /api/v1/notifications/pulls/{number}/{action}` |

The actions are `subscribe`, `mute`, `automatic`, `read` and `unread`.
Thread rows include `target_kind:"pull_request"` and `activity_version`. HTTP
response types are `pull_request_notification_page`,
`pull_request_notification_thread` and `pull_request_notification_publication`;
CLI and MCP use `pull_request_notification_inbox` for lists. Existing issue and
discussion response fields and default selections are unchanged.

HTTP requires the enabled PR service and **both `pulls-read` and
`reviews-read`**, because activity counters and unread state disclose that a
review occurred. Preference changes additionally require `notifications-write`.
A content-write grant does not imply any of those grants. MCP's existing
`--allow-pulls` group already includes review reads; inbox calls also require
the launch-bound principal and incarnation, with
`--allow-notification-writes` for changes. Current hidden-ref policy must permit
both the PR's source and target refs, including when reading a retained
snapshot. Canonical admission checks both refs again before a new preference
publication. Subscription and participation grant no extra disclosure rights.

A read acknowledgement uses the exact observed activity prefix. For example,
if opening a PR is activity 1, a comment is activity 2 and a review is activity
3, `read_through=2` leaves the review unread. A reviewer's second event can be
activity 5 even though that review stream's own version is 2. Observing activity
3 and then marking 3 read never acknowledges a concurrent activity 4. Future
prefixes and stale preference predecessors are refused. Own comments can
advance `activity_version` without advancing `latest_other_version`.

```sh
frankengit inbox read "$ROOT" "$TENANT" "$REPOSITORY" 7 \
  --kind pull_request --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --expected-version 0 --read-through 3 \
  --idempotency-key pull-7-read-through-3
```

Keep the original kind, PR number, preference version, activity prefix, identity
guards and key after an uncertain response. An identical retry recovers the
original decision even after later comments, reviews or preference changes.
Browser actions capture the displayed prefix and preserve pending requests
through disconnects. PR retry receipts use their own digest domain, `fgpn`
prefix and schema; equal issue, discussion and PR numbers cannot alias receipts.

PR preferences use required aggregate escape **14**,
`PullRequestNotificationPreference { principal, pull_request }`, and canonical
stream `pnotify/{principal}/{pull_request}`. They reuse notification payload
kind **23**, the metadata seal and the exact authority-head CAS. Issue escape
10 and discussion escape 12 keep their existing bytes. All three preference
families remain private and excluded from shared event feeds and webhooks.

Reconstruction verifies the authenticated repository history once, replays
selected events in commit/event order, and checks every selected stream against
its canonical frontier. It accepts only complete native PR histories with an
opener; legacy digest-only PRs and standalone merge receipts are outside this
profile. Missing native predecessors or invalid original principal evidence
produce a typed refusal, not invented activity. The initial profile is bounded
by 4,096 authority-history edges, 65,536 scanned events, 128 MiB of scanned event
and merge-principal bytes, 32 MiB of retained event bytes, and 16,384 native PRs.
Exceeding a bound refuses the read rather than silently returning a partial
inbox. Checkpoints preserve request cancellation throughout reconstruction.

## Discussion inboxes

Standalone discussions have the same subscription, mute, automatic participation,
read and unread controls as issues. The two thread namespaces are distinct:
issue 7 and discussion 7 have separate activity, preferences, read prefixes and
transaction seals for the same principal. Changing one never changes the other.

The discussion opener receives `author` and `participant` reasons. Commenters
receive `participant`; explicit followers receive `subscribed`. Discussion
metadata edits alone do not make their actor a participant. Discussions have no
assignee reason. Activity by another actor, including edits, lifecycle changes
and locks, can be unread. A principal's own activity never creates a notification
from another actor. Closing or locking does not discard subscriptions or read
state.

Select the namespace explicitly:

| Surface | Discussion selection |
| --- | --- |
| CLI | Add `--kind discussion` to any `fg inbox` command |
| Remote operator | Use `--kind discussion` and the exact discussion inbox URL with `node scripts/forge_inbox.mjs` |
| MCP | Add `"kind":"discussion"` to any of the seven `frankengit_inbox_*` tools |
| Browser | Open `/{repository}/ui/discussion-notifications/` |
| HTTP list | `GET /api/v1/notifications/discussions` |
| HTTP thread | `GET /api/v1/notifications/discussions/{number}` |
| HTTP preference | `POST /api/v1/notifications/discussions/{number}/{action}` |

The actions are `subscribe`, `mute`, `automatic`, `read` and `unread`. Existing
issue routes and default CLI/MCP calls retain their issue-only behavior and
response fields. Discussion responses include `target_kind:"discussion"` and
use `discussion_version`; they never relabel that counter as `issue_version`.
HTTP response types are `discussion_notification_page`,
`discussion_notification_thread` and `discussion_notification_publication`.
CLI and MCP use `discussion_notification_inbox` for the list response.

HTTP discussion inboxes require the independently enabled discussion service
and `discussions-read`. Preference writes additionally require
`notifications-write`. They work when the issue service is disabled.
`issues-read`, `discussions-write`, or `notifications-write` alone cannot read
the discussion inbox. MCP similarly requires `--allow-discussions`, the
launch-bound principal and incarnation, plus `--allow-notification-writes` for
preferences. Every tool invocation checks its selected kind; discovering an
inbox tool through an issue grant does not authorize a discussion call.

For example, after observing discussion 7 at version 4 with no explicit
preference stream:

```sh
frankengit inbox read "$ROOT" "$TENANT" "$REPOSITORY" 7 \
  --kind discussion --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --expected-version 0 --read-through 4 \
  --idempotency-key discussion-7-read-through-4
```

This acknowledges only the observed discussion prefix. A concurrent reply at
version 5 remains unread. Keep the original kind, number, preference version,
prefix, identity guards and key for recovery, including after a restart.

The discussion browser links to this inbox and provides unread/muted filters,
thread lookup, subscriptions, read acknowledgements and outcome recovery.
Actions capture the displayed discussion and preference versions. Interrupted
writes keep the exact original request for retry or receipt export; reconnecting
does not silently replace it. The discussion inbox uses its own retry-key digest
domain, `fgdn` prefix and receipt schema, so an issue receipt cannot be restored
as a discussion preference even when the number, action and form bytes coincide.
Receipt imports are bound to the connection that selected the file. Tokens stay
in memory, and repository titles are displayed as literal text.

Discussion preferences use required aggregate escape **12**,
`DiscussionNotificationPreference { principal, discussion }`, and canonical
stream `dnotify/{principal}/{discussion}`. They reuse notification payload kind
**23** and the existing sealed metadata admission path. The issue aggregate
escape **10** and its bytes remain unchanged. Readers must understand the new
required aggregate before accepting its canonical state. The complete derived
inbox marker also binds its thread kind; identical numeric IDs and authority
roots cannot make an issue projection stand in for a discussion projection.

## What appears in the inbox

The absent preference stream means automatic participation. Reasons are derived
from canonical issue state at the selected source:

| Reason | Selection rule |
| --- | --- |
| `author` | The principal opened the issue. |
| `participant` | The principal opened the issue or authored a comment. |
| `assignee` | The principal is assigned at the selected snapshot. |
| `subscribed` | The principal explicitly subscribed to the issue. |

Several reasons can describe one thread. For example, an issue's opener has
both author and participant reasons. The inbox still contains one row per issue.
Assignment is evaluated at the selected snapshot; it is not a permanent
subscription. Assignment and participation grant no additional repository access.

The three modes are `automatic`, `subscribed` and `muted` in the HTTP surface.
The canonical automatic mode is named `Participating`. Explicit subscription
selects a thread even without participation or assignment. Muting suppresses it
from the default list; `include_muted=true` includes it for inspection. Returning
to automatic removes the explicit subscription while preserving participation,
assignment and the independent read prefix.

An exact thread lookup also returns the implicit automatic preference for an
existing issue that is not currently in the caller's inbox. This lets a reader
subscribe by issue number. Missing issues return an explicit not-found result.
`unread_only=true` filters the already selected threads; it does not turn an
unrelated issue into a subscription.

## Read prefixes and exact preference versions

Each thread exposes its `issue_version` and independent `preference_version`.
The latter is `null` until this principal first changes a preference. Mutations
require `expected_version=0` for that absent stream, or the exact positive
preference version afterward. An issue comment advances the issue stream;
subscribing or marking read advances only the caller's preference stream.

`read` requires a positive `read_through` issue version. Admission refuses a
cursor beyond the current canonical issue version. The command marks precisely
the supplied prefix; it does not replace it with whatever version happens to be
current when the request arrives. For example:

1. A reader observes issue version 7 and preference version 2.
2. Another actor publishes a comment at issue version 8.
3. The reader submits `expected_version=2&read_through=7`.
4. A successful publication advances the preference to version 3. Activity at
   issue version 8 remains unread.

Unread state compares `latest_other_version` with `read_through`, using zero for
an absent cursor. The principal's own issue activity and preference changes do
not fabricate new activity from another actor. `unread` clears the read prefix;
it preserves the mode. Mode changes preserve the read prefix. An exact-version
conflict is a refusal, not an implicit merge of competing preference writes.

After an uncertain response, retain the original action, issue number, expected
preference version, read prefix, identity guards and idempotency key. Retry that
same request or use the ordinary principal-scoped outcome lookup. A recovered
terminal result describes the original decision even if newer issue or
preference events now exist. An outcome receipt does not acknowledge delivery to
an external recipient.

## Authenticated HTTP and browser

Routes are relative to the repository's existing HTTP route. Use the forge HTTP
entry point that enables issue APIs; the legacy Git-only HTTP entry point keeps
notification routes disabled.

| Method | Route | Result or action |
| --- | --- | --- |
| GET | `/api/v1/notifications` | The authenticated principal's inbox page |
| GET | `/api/v1/notifications/{number}` | Exact issue thread and caller preference |
| POST | `/api/v1/notifications/{number}/subscribe` | Set subscribed mode |
| POST | `/api/v1/notifications/{number}/mute` | Set muted mode |
| POST | `/api/v1/notifications/{number}/automatic` | Restore automatic participation |
| POST | `/api/v1/notifications/{number}/read` | Set the explicit observed read prefix |
| POST | `/api/v1/notifications/{number}/unread` | Clear the read prefix |

GET requires the existing `issues-read` credential scope. POST requires **both
`issues-read` and `notifications-write`**. `issues-write`, Git scopes, or
`notifications-write` alone do not satisfy that requirement. Outcome recovery
uses its independent `outcomes-read` scope. Current credential authorization is
checked on every request, including a retained-snapshot read or an identical
mutation retry.

Every POST uses `application/x-www-form-urlencoded`, an `Idempotency-Key` header,
and these mandatory fields:

| Field | Contract |
| --- | --- |
| `expected_version` | Exact preference predecessor; `0` means no stream yet. |
| `expected_principal` | The 32-hex principal returned by the authenticated read. |
| `expected_incarnation` | The 32-hex repository incarnation returned by that read. |
| `read_through` | Required only for `read`; the explicitly observed positive issue version. |

The principal and incarnation fields are equality guards. The actor still comes
from the authenticated credential; a form cannot choose another recipient. The
server compares both guards before canonical admission and refuses a mismatch
with `notification_identity_changed`. A saved request therefore cannot follow a
bearer that has been reassigned to another principal or a repository that has
been recreated under the same route. Missing, duplicate, unknown and
inapplicable fields refuse. Fields such as `principal` and `recipient` do not
provide an alternate actor-selection API.

For example, after reading this principal's thread and observing preference
version 2 and issue version 7:

```sh
curl --fail-with-body \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -H 'Idempotency-Key: issue-42-read-through-7' \
  --data-urlencode 'expected_version=2' \
  --data-urlencode "expected_principal=$PRINCIPAL" \
  --data-urlencode "expected_incarnation=$INCARNATION" \
  --data-urlencode 'read_through=7' \
  "$REPOSITORY_URL/api/v1/notifications/42/read"
```

The browser notification controls use the authenticated inbox identity and exact
observed versions for these same operations. A pending request belongs to that
original principal and incarnation; changing credentials is not permission to
rewrite or redispatch it as another user. Existing Origin, bearer credential,
body framing, cancellation and response-size rules continue to apply.

Disconnect, page hide and authentication expiry discard displayed recipient
data, the cached inbox page and lookup fields. An unresolved preference request
remains as exact token-free recovery custody; it is never discarded or changed
into a new request. The page warns before navigation while that responsibility
remains. Recovery files are byte-bounded, decoded as strict UTF-8 and restored
only into the session that selected the file. A late read or import from an old
session cannot restore its display or cancel a new connection. A known committed
preference remains reported as saved if its subsequent inbox refresh fails.

## Snapshot pages and source completeness

List queries accept `limit` (1–100, default 20), `after`, `expected_head`,
`unread_only` and `include_muted`. Rows are ordered by numeric issue number.
Follow `next_after` using the original `snapshot_token` as `expected_head` and
retain the same filter choices. A nonzero `after` without a snapshot token
refuses. Exact thread reads also accept `expected_head`.

The token selects an authenticated retained ancestor permitted by the current
configuration, policy and retention epoch. Intervening comments, new issues or
preference changes do not silently change that page's source. A requested source
that is unavailable or outside those retained-snapshot rules refuses with
`snapshot_moved`; it is not replaced by a fresh page. A token never supplies
another principal's identity or bypasses current disclosure grants.

Responses name the principal and repository incarnation, selected authority
head, authority generation, forge-position root and outbox root. Their
`source_positions.complete=true` means that the bounded source was fully
reconstructed at **that selected head**. It does not assert that the selected
head is still the latest head after another writer publishes. Read current state
explicitly when preparing a new action.

The node emits `next_after` only after observing another matching thread.
When following that cursor, the browser and the remote operator require a
nonempty page with the same generation, forge-position root and outbox root.
An empty continuation can mean visibility changed. The browser keeps the
previous page and offers the same cursor for retry. Apply the filters again
to start a new read with current visibility. A fresh read can legitimately
return no matches.

Use **Previous page** to revisit a page, or **Back to inbox** after looking
up a thread by number. The browser re-reads the selected page with the
original snapshot, recipient and applied filters. The server checks current
visibility on every read. A successful **Refresh inbox** starts a new list
and applies any edits to the filter controls.

The browser retains the current view and, for each page in the list, a
cursor, row count and SHA-256 digest of the validated rows, source positions
and pagination fields. It keeps this history in memory and bounds it by the
16,384-row source limit. If a previously viewed page changes under the same
snapshot, the browser asks for a reload and leaves the displayed page alone.
This comparison can detect a changed reply on a revisit. It cannot establish
whether the first reply included every authorized thread. Disconnecting
clears the history.

HTTP IDs and versions use integer tokens. Clients must preserve full unsigned
64-bit precision. MCP issue numbers, versions and continuation positions use
decimal strings; its page `limit` is a bounded JSON integer from 1 through 100.
Do not round a version or continuation number through a lossy floating-point
representation. The browser currently accepts only exactly representable
JavaScript safe integers and refuses larger numeric IDs or versions.
The browser and remote operator use the original number token supplied by the
`JSON.parse` reviver's `context.source` for inbox replies and retry receipts.
They refuse numbers if the runtime lacks that support. A fraction or exponent
cannot stand in for an integer, even when parsing would yield the same number.

List pages require HTTP 200. An exact lookup requires HTTP 200 with
`found:true` or HTTP 404 with a validated `found:false` reply and a null
thread. An incomplete or inconsistent reply leaves the previous page and
its cursor available for retry.

## Remote operator

[`scripts/forge_inbox.mjs`](../scripts/forge_inbox.mjs) provides authenticated
remote `list`, `show`, `subscribe`, `mute`, `automatic`, `read`, `unread`, `status`
and exact-request `retry` commands. It uses the shipped notification clients,
requires an explicit issue, discussion or pull request kind, pins multi-page reads to one source,
and carries principal/incarnation guards across saved continuations. New
preference requests require exact observed versions and a new private custody
file synchronized before dispatch. Interrupted operations recover with the
original credential-bound request and key; a later retry never silently changes
the target, predecessor or read prefix.

See [the remote inbox operator guide](REMOTE_INBOX_OPERATOR.md) for connection
scopes, examples, snapshot continuation, file requirements, exit codes and
restart recovery. The remote operator authenticates with a scoped bearer; its
identity guards constrain that authenticated caller.

## Local CLI and MCP parity

The local operator interface is `fg inbox list|show|subscribe|mute|automatic|read|unread`.
Every invocation requires `--trusted-local --principal <principal-id>`; the
principal is an explicit operator assertion, not a remote login mechanism.
`--expected-incarnation` can pin the local repository, and
`--object-format sha256` selects a SHA-256 repository.

```sh
frankengit inbox list "$ROOT" "$TENANT" "$REPOSITORY" \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" --limit 20 --unread-only

frankengit inbox show "$ROOT" "$TENANT" "$REPOSITORY" 42 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION"

frankengit inbox subscribe "$ROOT" "$TENANT" "$REPOSITORY" 42 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --expected-version 0 --idempotency-key issue-42-subscribe

frankengit inbox read "$ROOT" "$TENANT" "$REPOSITORY" 42 \
  --trusted-local --principal "$PRINCIPAL" \
  --expected-incarnation "$INCARNATION" \
  --expected-version 1 --read-through 7 \
  --idempotency-key issue-42-read-through-7
```

Use the observed versions for the actual repository. List supports `--after`,
`--limit`, `--expected-head`, `--unread-only` and `--include-muted`; show supports
the selected snapshot. Mutations preserve the same exact preference-version and
original-key recovery semantics as HTTP. They do not edit issue content.

MCP exposes `frankengit_inbox_list`, `frankengit_inbox_show`,
`frankengit_inbox_subscribe`, `frankengit_inbox_mute`,
`frankengit_inbox_automatic`, `frankengit_inbox_read` and
`frankengit_inbox_unread`. Reads require the selected kind's launch grant:
`--allow-issues`, `--allow-discussions`, or `--allow-pulls`, together with the
launch-bound principal/incarnation. Preference writes add the independent
`--allow-notification-writes` grant; content-write permission does not imply it. Outcome recovery remains independently granted. Tool
arguments cannot select a recipient or widen the process's launch grants.

## Canonical durability, projection and privacy

The canonical preference aggregate is kind 10,
`NotificationPreference { principal, issue }`, with stream label
`notify/{principal}/{issue}`. Event kind 23 records the native actor and either a
mode change or an explicit optional read cursor. Canonical admission binds that
actor to the same principal, validates the exact predecessor and existing issue,
and publishes through the ordinary immutable seal and authority-head CAS. Old
formats retain their encodings; readers that do not support these required new
kinds must refuse them.

The node opens a request-owned FrankenSQLite/sqlmodel session under
`<storage-root>/projections/inbox/`. Each request reconstructs the authorized
threads from canonical events. The session reuses the stored projection only
when its marker and all rows match that source. Otherwise it installs the
complete generation in one transaction. The marker binds tenant, repository,
incarnation, selected head and generation, forge and outbox roots, principal,
thread kind, schema, row count and content digest.

### What changes on disk after one notification

When the inbox belongs to the same tenant, repository, incarnation, principal
and thread kind, synchronization walks the stored and freshly authorized rows
in thread-number order. A row present only in storage disappears. A newly
visible row is inserted. If the number occurs in both sets, all fields must
match to leave the row untouched. This includes mute state, read position,
selection reasons and the latest activity by another principal. The comparison
also covers threads outside the requested page.

For example, marking one thread read in an otherwise unchanged large inbox
replaces that thread and the complete marker. An unrelated publication can
advance the head with only a marker replacement. Repeating the same snapshot
without a visibility change writes nothing. Current visibility can also remove
a thread at a retained head, so equal head IDs alone never justify reuse.

The merge takes linear work in the two ordered lists. If individual deletes
and inserts would require as many statements as clearing the thread table
and repopulating it, the session replaces all rows. It also replaces them
when the recipient changes, the stored count disagrees or the existing
generation cannot be compared. The new marker is written last in the same
transaction. These savings apply to database writes. Every request still
constructs the complete authorized input.

The session retains the normalized input through the page read. In a separate
read transaction it checks the marker, total count and ordered matches against
that input, including the extra match that determines the next cursor. This
detects a change that hides a thread between synchronization and paging even
when the stored count stays unchanged. The page check covers the requested
window. Full row comparison happens at synchronization. The node awaits
session close on success and failure and can rebuild once from the authorized
snapshot on recoverable projection failure while the request is live. A
transient database conflict or unacknowledged commit or rollback stops that
request without wiping the projection. Display
fields come from that same source. The file is disposable and grants no access.

Automatic repair and `fg inbox rebuild` reset the selected database in place
and remove its known data sidecars. Neighboring files, including saved copies of the WAL,
and FrankenSQLite's persistent namespace locks survive a rebuild. All node
processes using this version hold the same per-inbox `.inbox-lock` file through
session close and recovery. A competing process can retry after the holder
finishes. A failed close, an unusable file slot or a cleanup error stops the
operation. Keep the local storage directory under operator control and stop
older processes before upgrading since they do not participate in this lock.

Source construction is deliberately bounded:

| Resource | Current ceiling |
| --- | --- |
| Complete selected-kind repository threads / projection rows | 16,384 |
| Scanned events across unique canonical batches | 65,536 |
| Verified batch frames scanned | 128 MiB |
| Retained event bytes | 32 MiB |
| Returned rows per page | 100 |

Exceeding a complete-source bound refuses the read; it does not report a partial
inbox as complete. Smaller page sizes limit output but do not turn the current
implementation into an incremental background index. Request cancellation and
the existing adapter output/body budgets remain independent limits.

Recipient preferences are excluded from the scoped shared issue/PR event feed,
even when both event-family read grants are present. Repository webhooks refuse
a batch containing a private preference event, including wildcard subscriptions
and exact `kind:23` selectors. They do not remove private entries while claiming
to deliver the original immutable batch root. Existing public issue and PR
event delivery remains governed by its own subscription and disclosure rules.

## Trusted-local delivery sweeps

The separate `fg notification dispatch` command starts a canonical delivery
plan with every active notification route, up to 32 per event. Check
`fg notification list` before dispatch. The first sweep fixes the plan even
when you set a low `--max-deliveries` or select a single `--route-id`.
Use `--destination` to restrict which outbox entries the sweep considers.

For example, with active routes 1 and 2, `--route-id 2` schedules fresh sends
only for route 2. A successful send leaves route 1 pending. Exit 1 and
`canonical_settled: false` indicate unfinished work. Repeating the selection
cannot resend a completed member. Run the next sweep with `--route-id 1` or
omit the selector. Use the same canonical principal and route configuration.
The dispatcher still reconciles uncertain sends across the plan. Exit 3
reports an indeterminate result. Inspect terminal evidence with
`fg notification receipt` after retirement.

If a plan started with one route and you later registered another, select the
original route ID to finish that plan. A later registration cannot add a
recipient to an existing plan. Use the original outbound network policy for
every attempt. Switching into or out of the loopback test profile refuses
the retry before it can spend an attempt or settle the event.

**Before upgrading**, stop scheduling new sends and drain pending notification
plans with the original dispatcher, configuration and policy. Older notification
plans omitted the network policy from their route commitments. This version
refuses to resume those plans because it cannot verify the original policy.
Keep unresolved entries for reconciliation. Editing local registrations cannot
repair missing canonical evidence. Stored registrations and retired receipts
remain readable, and events already retired by an older dispatcher stay retired.

Rust callers can supply fractional milliseconds. The initial delay must be
at most the maximum delay, and neither may exceed 24 hours. Registration and
dispatch check those bounds before rounding each delay up to the next whole
millisecond. Existing whole-millisecond settings are unchanged. Earlier
stores discarded fractions, so re-register affected routes from their
original settings after draining any outstanding plans.

## Validation scope and remaining work

Checked-in tests cover native event identity and source reconstruction,
projection bindings and filters, exact preference versions, later unread
activity, HTTP scopes and identity guards, stable retries, retained pagination,
credential rotation and reopened canonical state. Discussion cases additionally
cover same-number issue/discussion isolation, target-bound keys, independent
grants and operation with the issue service disabled. Privacy regressions cover the
shared event feed and every webhook filter family, with permitted public-event
twins. Browser tests exercise the request and recovery contract separately.

Coverage descriptions identify regression source; executable evidence must name
the tested revision and exact checks. Compilation metadata and adapter tests do
not substitute for native node/HTTP/projection runtime cases. This slice
does not close the broader notification work or claim email or push delivery,
background delivery workers, or measured large-repository inbox performance.
