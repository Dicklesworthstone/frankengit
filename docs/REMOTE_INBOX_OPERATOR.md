# Remote issue, discussion and pull request inbox operator

`node scripts/forge_inbox.mjs` reads an authenticated principal's inbox and
publishes subscription, mute and read-prefix changes through the existing native
HTTP notification API. It supports issue, discussion and pull request inboxes, retained
snapshot pagination, and recovery from a saved original request after an
interruption or a process restart. It does not need access to the server's
storage directory.

The operator uses the shipped `NotificationClient` and
`DiscussionNotificationClient` and `PullRequestNotificationClient`. Their form encoding, request-key
domains, credential binding, response checks and outcome lookup remain in
charge. The HTTP server authenticates the actor on every request. The
`expected-principal` and `expected-incarnation` options are equality guards;
they cannot select another recipient.

## Connection and private files

Use Node 22.16 or newer and an operator-controlled Unix filesystem with file and
directory synchronization. Prepare a private directory outside your worktree
for token files and request custody. Token and record files must be owned by
the current user, be regular files with one hard link, and grant no permissions
to group or other users. Records require an already existing private parent
directory. Symbolic-link record and token files refuse.

The token file contains exactly 64 lowercase hexadecimal characters, optionally
followed by one newline. Pass its path through `--token-file`; the CLI has no
token argument and does not put the token in the request record or output.
Custody records still contain private recipient identity and preference intent,
so keep them private after completion too.

Select the target kind and its exact UI URL explicitly:

| `--kind` | `--url` suffix | Required read scope |
| --- | --- | --- |
| `issue` | `/REPOSITORY_ROUTE/ui/notifications/` | `issues-read` |
| `discussion` | `/REPOSITORY_ROUTE/ui/discussion-notifications/` | `discussions-read` |
| `pull_request` | `/REPOSITORY_ROUTE/ui/pull-notifications/` | `pulls-read` and `reviews-read` |

The corresponding native service must be enabled. Preference writes additionally
require `notifications-write`; status and retry outcome lookup require the
independent `outcomes-read` scope. Existing service grants and current
authorization apply to historical reads and retries too. The operator does not
provision credentials or expand their grants.

URLs require HTTPS except for explicit loopback HTTP. The exact canonical route
must have its trailing slash, with no credentials, query or fragment. Redirects
are refused, cookies are omitted, and requests use the project's
`frankengit-agent` User-Agent. `--tenant-id` and `--repository-id` are mandatory
32-character lowercase hexadecimal identities, checked against every observed
response and saved request.

## Read and paginate

The examples assume `TOKEN_FILE`, `TENANT` and `REPOSITORY` identify the intended
connection. Start with a current read to observe the principal, incarnation,
thread version and preference version. For PRs, `activity_version` is the
observed prefix across lifecycle changes, comments and reviews; it is independent
of the PR metadata version and each reviewer's own version:

```sh
node scripts/forge_inbox.mjs list \
  --kind issue --url https://forge.example/repo/ui/notifications/ \
  --tenant-id "$TENANT" --repository-id "$REPOSITORY" \
  --token-file "$TOKEN_FILE" --unread-only --limit 20 --max-pages 5

node scripts/forge_inbox.mjs show \
  --kind discussion --url https://forge.example/repo/ui/discussion-notifications/ \
  --tenant-id "$TENANT" --repository-id "$REPOSITORY" \
  --token-file "$TOKEN_FILE" --number 7
```

`list` defaults to one page of 20 rows. `--limit` accepts 1–100 and
`--max-pages` accepts 1–100. `--unread-only` filters unread threads;
`--include-muted` includes muted threads in the selected list. `show` reads one
exact number, including an existing thread outside the current inbox so that
the caller can subscribe to it. A list or present thread requires HTTP 200.
Only HTTP 404 with a validated `found:false` reply and a null thread counts
as a successful read of an absent thread.

Output is one JSON object containing `pages`, identity, the selected
`snapshot_token`, `complete`, and `stop_reason`. A multi-page invocation fixes
its first snapshot for every later page. Activity that arrives while it runs
cannot silently move the remaining pages to a new source. The shipped client
checks row ordering, filters, target kind, unread arithmetic, source completeness
and response identity before the operator returns any result. The operator also
requires every page at that snapshot to retain the same authority generation,
forge-position root and outbox root.

When the page budget ends with more rows available, the command exits **4** and
returns `complete:false` with a `continuation`. To resume in a fresh process,
pass that object as compact JSON. For example, if the previous command's
output is in a private file named `page.json`, run

```sh
cursor=$(node -p 'JSON.stringify(JSON.parse(require("node:fs").readFileSync("page.json", "utf8")).continuation)')
node scripts/forge_inbox.mjs list \
  --kind issue --url https://forge.example/repo/ui/notifications/ \
  --tenant-id "$TENANT" --repository-id "$REPOSITORY" \
  --token-file "$TOKEN_FILE" --continuation "$cursor" --max-pages 5
```

Supply the same connection and kind independently. The operator compares
them with the saved values before making a request. The cursor supplies
the principal, incarnation, snapshot, source positions, offset, page size and
filters. Combining it with overrides for those fields fails. Page, output and
time budgets can change between invocations. The continuation contains private
metadata and no credential. Use the exact object from trusted output. It is
unsigned and grants no access.

A cursor promises another matching thread. An empty continuation
(`inbox_read_continuation_empty`) or changed generation or roots
(`inbox_read_source_positions_changed`) stops the read without printing
any pages. Start a fresh list if visibility changed.

The explicit offset form also works with older output that lacks
`source_positions` in its continuation. It allows arbitrary offsets, including
one past the last match. It cannot check the previous process's source
positions or promised next match. For example, for an offset of 42, run

```sh
node scripts/forge_inbox.mjs list \
  --kind issue --url https://forge.example/repo/ui/notifications/ \
  --tenant-id "$TENANT" --repository-id "$REPOSITORY" \
  --token-file "$TOKEN_FILE" --after 42 --expected-head "$SNAPSHOT" \
  --expected-principal "$PRINCIPAL" --expected-incarnation "$INCARNATION" \
  --limit 20 --max-pages 5 --unread-only
```

Preserve `--include-muted` too when the original read selected it. A nonzero
cursor requires its original head. Any explicit historical head, including for
`show`, also requires both observed identity guards. That prevents the first
page of a resumed process from being rebound to a reassigned credential or a
recreated repository. An expired snapshot or identity mismatch refuses; it does
not restart pagination at the current head.

Reads have no custody record. `--max-output-bytes` bounds the entire returned
JSON object, from 1 through 8,388,608 bytes, defaulting to that maximum. Exceeding
this bound or failing a later page returns an error without emitting an
apparently complete prefix. The operator exports only validated inbox fields,
not arbitrary additional fields from a server response, and escapes terminal
control characters without changing the parsed string values.

## Change a preference

Every new mutation requires a new `--record` path, the exact observed preference
version, and both observed identity guards. The preference version is independent
of the issue or discussion version and the PR activity prefix. Use `--expected-version 0` when the returned
`preference_version` is `null`.

| Operation | Change |
| --- | --- |
| `subscribe` | Set explicit subscribed mode; preserve the read prefix. |
| `mute` | Set muted mode; preserve the read prefix. |
| `automatic` | Restore automatic participation; preserve the read prefix. |
| `read` | Set precisely `--read-through` to the positive observed thread version. |
| `unread` | Clear the read prefix; preserve the mode. |

For example, after observing issue 7 at issue version 4 and preference version 2:

```sh
node scripts/forge_inbox.mjs read \
  --kind issue --url https://forge.example/repo/ui/notifications/ \
  --tenant-id "$TENANT" --repository-id "$REPOSITORY" \
  --token-file "$TOKEN_FILE" --number 7 --expected-version 2 \
  --expected-principal "$PRINCIPAL" --expected-incarnation "$INCARNATION" \
  --read-through 4 --record "$PRIVATE_DIR/issue-7-read-through-4.json"
```

The operator rechecks the current authenticated thread before preparing custody.
It refuses a missing thread, moved preference version, changed identity, or read
prefix beyond the observed thread version. It never replaces the supplied
preference version or read prefix with newly observed values. The server still
performs canonical admission after that check: a racing preference write can
produce a terminal refusal, while a new comment at thread version 5 remains
unread after a successful acknowledgement through version 4.

Issue 7, discussion 7 and PR 7 have independent state and request-key domains.
Changing the URL or kind cannot reinterpret one kind's saved request as another
kind's preference. For PR `read` operations, pass the observed `activity_version`
as `--read-through`; concurrent review or comment activity remains unread.

## Durable request custody and recovery

Before sending a mutation, the operator exports the shipped client's token-free
receipt into a new file opened exclusively with mode `0600`. It synchronizes
the file, verifies its exact contents and identity, synchronizes its private
parent directory, and closes the descriptors before proceeding. Every sender,
including a later retry, independently rereads and synchronizes the exact record
and its parent. A readable record alone does not establish that a previous
process completed its durability barriers.

Retain this file after success, refusal or interruption. Its bytes include the
original form, key, kind, connection, recipient binding and credential
fingerprint. The operator never overwrites it or changes its request to resolve
a newer conflict. A partial, corrupt or substituted file refuses recovery and
must be investigated; do not replace it with a newly generated retry key.

```sh
node scripts/forge_inbox.mjs status \
  --kind issue --url https://forge.example/repo/ui/notifications/ \
  --tenant-id "$TENANT" --repository-id "$REPOSITORY" \
  --token-file "$TOKEN_FILE" --record "$PRIVATE_DIR/issue-7-read-through-4.json"

node scripts/forge_inbox.mjs retry \
  --kind issue --url https://forge.example/repo/ui/notifications/ \
  --tenant-id "$TENANT" --repository-id "$REPOSITORY" \
  --token-file "$TOKEN_FILE" --record "$PRIVATE_DIR/issue-7-read-through-4.json"
```

`status` only looks up the original principal-scoped outcome. It never submits a
preference mutation. `retry` observes that same outcome first. If it observes a
terminal commit or refusal, it reports it without resending. For a valid
nonterminal observation, it may send the exact saved request and key once after
its own durability barriers. Outcome lookup failure stops retry. Neither mode
accepts a new number, version, read prefix or identity guard.

A missing seal or key is **not proof of non-commit**. Cancellation, disconnection,
a killed process, and an invalid reply can all leave an uncertain remote result.
No automatic mutation retry occurs. Terminal recovery reports the original
decision even if a later preference has changed; it does not undo the later
change. Current authentication and recipient/incarnation binding still apply.
After writer rotation, pass the replacement token to `status --token-file`.
An outcomes-read grant for the same principal and repository incarnation suffices.
The client reconstructs the original key using the fingerprint in the receipt
and checks the recipient on the reply. A lookup never sends the preference form.
Retry accepts an optional `--outcome-token-file` for an independently granted
reader. Pass the original writer in `--token-file`. The reader performs the
original-key lookup. If the decision is terminal, the command returns it
immediately. After a valid nonterminal observation, only the original writer
can resend the exact saved request. A failed lookup stops the command.

The local SHA-256 record digest detects accidental substitution when compared
with a separately retained value. It is not a server signature, repository
authority, or protection against a party that can rewrite every local file.
This filesystem profile assumes control of the parent paths and does not claim
containment against a hostile process with the same user identity.

## Limits, exit codes and validation

`--timeout-ms` bounds the whole invocation, with a 30-second default and a
300-second maximum. Cancellation aborts outstanding HTTP work; it does not roll
back a server transaction. Synchronous work and blocking host filesystem calls
cannot be preempted. A fully parsed terminal observation wins over later
cancellation of the operation. Asynchronous stdout delivery remains subject to
the invocation deadline and SIGINT/SIGTERM; a blocked consumer cannot retain the
CLI indefinitely. If output fails after completion, the CLI exits 2 with
`operation_completed:true` and preserves the original request record for recovery.
Final diagnostics have a separate drain capped at 250 ms; blocked stderr is
abandoned too. This finalization window permits no additional remote work.

The JavaScript client accepts exact unsigned safe-integer tokens only.
`inbox_invalid_integer` means a reply or receipt contained a fractional,
exponential, negative or out-of-range number. A failed multi-page read
prints no pages, even if earlier pages were valid. The client bounds each
response. Receipt exports are at most 512 KiB and private custody files
at most 1 MiB. All argument and file bounds are checked before use.

| Exit | Meaning |
| --- | --- |
| `0` | Complete read, or an observed committed original transaction. |
| `3` | Observed terminal refusal. |
| `4` | Valid bounded read prefix with an explicit continuation. |
| `2` | Nonterminal/unknown outcome, interruption, or validation/transport/IO error. |

Run the focused operator suite with:

```sh
node --test tests/operator/forge-inbox.test.mjs
```

The suite exercises the production operator and shipped clients through real
loopback HTTP, private files, synchronization failures and fresh CLI processes.
It covers all three namespaces, all five preference actions, snapshot and identity
drift, bounded reads, racing activity, original-key retry, a lost reply,
`SIGKILL` restart, malformed terminal replies, tampering, cancellation and
unsafe file permissions. Its HTTP authority is deliberately simulated; these
tests are not a native Rust server campaign or evidence that every platform's
storage durability profile has been qualified. See
[native notifications](NATIVE_NOTIFICATIONS.md) for the server protocol and
remaining notification functionality, including external notification delivery.

The discovered `scripts/e2e/suites/operator/remote_issue.sh` campaign also runs
the shipped inbox CLI against `fg serve-http`, with separate `fg inbox` reads
checking canonical preferences and source positions. Both namespace cases cover
the five preference actions, older read prefixes with newer unread activity,
retained pagination, original-key recovery after later preferences, stale/owner
refusals, independent notification-write grant restoration, and the selected
native service being disabled while the other namespace stays enabled. Equal
issue/discussion numbers retain separate canonical preferences. Issue read grants
cannot disclose discussion inboxes, nor discussion read grants issue inboxes;
each permitted disclosure twin adds only its missing read scope. The receipt
binds each selected entrypoint's client and native
binary digests and actual successful/expected-nonzero invocation counts.
The default evidence directory lives inside the checkout. The campaign keeps
the command journal there and creates a separate private directory outside
Git for its temporary repositories and retry requests. It removes that
directory after a successful run and records its path in the summary for
recovery after a failure. Set `TMPDIR` to a writable location outside Git if
the system temporary directories are also inside checkouts. A private campaign
directory already outside Git continues to hold its own fixtures.
`./scripts/verify.sh operator` selects this campaign with its one native build and
pinned Node runtime. A direct campaign run against a retained binary qualifies
only that named producer, not the current source, crash
durability, independent verification or the complete operator matrix.
