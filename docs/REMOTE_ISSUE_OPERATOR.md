# Authenticated issue operations from a terminal

`node scripts/forge_issues.mjs` uses FrankenGit's existing authenticated HTTP API
and its shipped `IssueClient`. It never opens a local node, accepts a principal
argument, invents a mutation codec, or treats local files as repository authority.
The server authenticates the bearer token and enforces its configured scopes at
each request. This supplies a network operator alternative; it does not change
the trusted-local principal semantics of the native `fg` or MCP commands.

The command supports issue opening, partial edits, independent label and assignee additions,
strict and predecessor-independent comments,
closing, reopening, locking/unlocking discussion, assigning and unassigning
principals, outcome lookup and explicit same-request retry. Mutation
semantics and terminal-response validation are the same as the served issue UI.
All commands require the exact issue-page URL and expected tenant/repository IDs.
HTTPS is required except for loopback HTTP. Redirects are refused; no cookies,
environment-token fallback or credentials in arguments/URLs are used. This does
not add TLS to the native server; remote HTTPS needs a separately trusted TLS
endpoint. HTTP responses remain trusted-server claims, not authenticated roots.
Node operator requests use the `frankengit-agent` project User-Agent while
preserving the shipped client's authentication, redirect and cancellation policy.

## First mutation

Use a token with `issues-read`, `issues-write` and `outcomes-read` scopes for the
same repository. Store its 64 lowercase hexadecimal characters in a private
regular file (optionally with one final newline). The file must belong to the
current user, have no group/other permissions and have exactly one hard link.

```sh
mkdir -m 700 "$PRIVATE_DIR"
# Provision $PRIVATE_DIR/token securely; never put the bearer token in argv.
node scripts/forge_issues.mjs open \
  --url "$ISSUE_PAGE_URL" --tenant-id "$TENANT_HEX" \
  --repository-id "$REPOSITORY_HEX" --token-file "$PRIVATE_DIR/token" \
  --record "$PRIVATE_DIR/open-1.json" \
  --number 1 --expected-version 0 --title 'First issue' \
  --body-file "$PRIVATE_DIR/draft.txt" --label bug
```

`ISSUE_PAGE_URL` is the exact URL ending in `/ui/issues/`, including the repository
route, with no query, fragment or credentials. For exact-version actions, the caller
chooses the issue number and expected version. Before staging, the command reads that issue,
checks tenant/repository identity and refuses a moved version. The native server
still enforces the exact expected version if state changes after this observation.
No client read is an authorization grant and no race refreshes the request.

## Concurrent replies

Use `append-comment` when a reply should survive intervening edits or other
comments without choosing a predecessor:

```sh
node scripts/forge_issues.mjs append-comment \
  --url "$ISSUE_PAGE_URL" --tenant-id "$TENANT_HEX" \
  --repository-id "$REPOSITORY_HEX" --token-file "$PRIVATE_DIR/token" \
  --record "$PRIVATE_DIR/reply-1.json" \
  --number 1 --body-file "$PRIVATE_DIR/reply.txt"
```

This explicit operation rejects `--expected-version` and unrelated title, label
or assignee fields. Before staging, it verifies the expected repository and
that the issue exists. Its saved request has `action: "append-comment"` and
`expected_version: null`; the HTTP form contains only the exact original body.
The existing native append profile selects the current publication position and
records an ordinary authored Comment event. Intervening title, body, label,
assignment and lifecycle changes are retained.

Independent replies with distinct original keys can both commit after observing
the same version. Two new records containing identical text represent two
distinct comment intents. Recovery of one original record observes or resends
that record's exact original key and body, so it cannot append a second comment.
The same rule applies after a lost acknowledgment or an intervening close or lock.

`comment --expected-version V` retains the strict contract: it refuses a moved
predecessor and never becomes an append. Its saved record schema, form and key
derivation are unchanged. Both modes allow replies on closed, unlocked issues
and refuse new comments while locked. A refused append remains refused under
its original key after unlocking; a new reply requires a new record.

Bodies must be nonblank UTF-8 text of at most 65,536 bytes without NUL. A private
body file preserves literal text and is useful for multiline replies. `--body`
and `--body-file` cannot be combined. See
[the native append contract](NORMATIVE_PROTOCOL_CONTRACTS.md#2021-native-issue-append-comment-intents)
for the sealed intent, actor binding and shared admission semantics.

## Labels, assignees and locks

Add labels without choosing a predecessor using a fresh private record:

```sh
node scripts/forge_issues.mjs add-labels \
  --url "$ISSUE_PAGE_URL" --tenant-id "$TENANT_HEX" \
  --repository-id "$REPOSITORY_HEX" --token-file "$PRIVATE_DIR/token" \
  --record "$PRIVATE_DIR/labels-1.json" \
  --number 1 --label bug --label transport
```

`add-labels` rejects `--expected-version` and `--clear-labels`. It verifies that
the issue exists, then preserves the requested delta while admission selects the
current predecessor. Supply 1–32 distinct nonblank labels of at most 64 UTF-8 bytes
each, without control characters; the final union must fit 32 labels. Terminal
receipts have `expected_version: null` and `command_profile: "issue.add-labels.v1"`.
Use `status` or `retry` with the original record after a lost reply. Recovery never
restores labels removed by a later edit. `edit --expected-version V --label ...`
still replaces the whole set, and `--clear-labels` clears it. See
[native label additions](NATIVE_ISSUE_LABELS.md).

Assignment uses the same connection options and a fresh record for each command:

```sh
node scripts/forge_issues.mjs assign \
  --url "$ISSUE_PAGE_URL" --tenant-id "$TENANT_HEX" \
  --repository-id "$REPOSITORY_HEX" --token-file "$PRIVATE_DIR/token" \
  --record "$PRIVATE_DIR/assign-1.json" \
  --number 1 --expected-version 1 --assignee "$ASSIGNEE_HEX"
```

Repeat `--assignee` for up to 16 distinct principal IDs, each exactly 32 lowercase
hexadecimal characters. `assign` adds those IDs while preserving other assignees;
`unassign` removes only those IDs. Both require a positive exact issue version
and reject unrelated issue fields. Assignment records issue metadata; it does
not create a principal, grant access or establish a notification destination.
The native server also limits the resulting issue to 16 assignees.

Use `add-assignees` with the same `--assignee` flags and a fresh record to add
principals without selecting a predecessor. Omit `--expected-version`; this
operation rejects it. The operator checks that the issue exists, then stages
the existing native `issue.add-assignees.v1` intent with `expected_version: null`.
Independent additions preserve their union within the 16-assignee bound, and
closed or locked discussions still permit assignment metadata. `assign` and
`unassign` retain their exact-version preconditions.

```sh
node scripts/forge_issues.mjs add-assignees \
  --url "$ISSUE_PAGE_URL" --tenant-id "$TENANT_HEX" \
  --repository-id "$REPOSITORY_HEX" --token-file "$PRIVATE_DIR/token" \
  --record "$PRIVATE_DIR/add-assignees-1.json" \
  --number 1 --assignee "$ASSIGNEE_HEX"
```

After interruption, keep the original record for `status` or `retry`. Recovery
uses its exact delta and original key; a recovered committed addition never
re-adds an assignee removed by a later command. An unavailable outcome remains
unknown, including when the write grant was denied. Assignment metadata grants
no permissions or work execution.

`lock` and `unlock` use the same connection, credential and record options with
`--number` and a positive exact `--expected-version`. They accept no title,
body, label or assignee fields and require the existing `issues-write` grant.
The lock is independent of open/closed state. Both strict and append comments
refuse new publication while locked; other edits, assignments and state changes
remain available and retain the lock. Reads expose boolean `locked`.

A new immutable record is created with exclusive file creation, synchronized,
read back and followed by parent-directory synchronization and file close before
the first mutation HTTP request. Failure at any of those stages prevents that
submission. The record includes the original form, exact key, route, expected
identity and credential fingerprint, but never the token. It contains private
issue text: do not publish it. Existing records, partial records and symlinks are
not overwritten. The existing parent must be owner-private and trusted. This
Unix filesystem profile is not a sandbox against a malicious same-UID writer.

Every submitting invocation rechecks the saved bytes and independently
synchronizes that same opened file and its private parent before sending. This
includes a retry that sees a complete record while its creator is still syncing:
readability alone never proves the creator completed its persistence barrier.
A file-sync, directory-sync, identity-check or close failure prevents that
invocation's submission. Read-only status and already-terminal recovery do not
need a persistence barrier and remain available when synchronization fails.
The command keeps the record on success as well as failure. No automatic retry
follows a network failure, cancellation, malformed reply or nonterminal HTTP 409. A valid canonical
refusal is a terminal result, not success and not a missing reply.

## Recovery after lost replies or process death

Run `status` with the same URL, identity, token file and original record:

```sh
node scripts/forge_issues.mjs status \
  --url "$ISSUE_PAGE_URL" --tenant-id "$TENANT_HEX" \
  --repository-id "$REPOSITORY_HEX" --token-file "$PRIVATE_DIR/token" \
  --record "$PRIVATE_DIR/open-1.json"
```

It restores the shipped client's exact credential-bound request and queries the
native outcome endpoint. It never submits an issue mutation. A local file or an
absent outcome cannot establish that the original request failed to commit.
The server's terminal observation can resolve a lost response without resending.

`retry` performs the same lookup first. If it is terminal, no write follows.
Otherwise this explicitly requested operation can send the **same request and
key once**. It never creates a fresh key, selects a new expected version, edits
private text or silently abandons the original request.
Concurrent retries retain the same native idempotency identity; the immutable
record is not a client-side authority lock. Outcome lookup failures stop retry.
Records are not retired automatically. Legacy v1 records require the original
credential; their original form and key cannot be upgraded in place.
These rules also apply after lock changes: retrying a committed lock or comment
recovers its original result, while a comment refused under a lock keeps that
refusal under its original key after unlocking. A new operation needs a fresh
record and key; recovery never refreshes its predecessor.

### Scoped importer records and replacement credentials

The issue importers can prepare `frankengit-issue-operator-v2` records containing
`frankengit-issue-retry-v2` receipts. Select paired `--principal-id` and
`--repository-incarnation` during importer preparation. Those exact 32-hex IDs
are offline expectations, not authentication. The native form includes
`expected_principal` and `expected_incarnation`; the new key commitment also
binds tenant and repository. The server checks the current authenticated caller
and incarnation before admitting that original request.

`forge_issues.mjs status|retry` can consume these retained importer records with
a replacement credential for the same principal and incarnation. The original
receipt, credential fingerprint, body and key stay unchanged. Every restored
scoped receipt must complete an original-key outcome lookup before one explicit
send, and even a nonterminal or absent outcome must match all saved identities.
An outcome failure prevents sending; a send failure requires recovery again.
Current grants and revocation still apply. A different principal or recreated
repository refuses, and an absent outcome never proves that an earlier attempt
did not commit. Direct `forge_issues.mjs` actions retain their existing v1 profile.

Use a fresh record only for a genuinely new operation. An exported/prepared
record is treated as potentially sent. A crash while initially writing a record
can leave a partial file, which refuses recovery rather than fabricating a key.
Inspect that file; never infer a remote result from its apparent filesystem phase.

## Bounds and results

`--timeout-ms` covers command intake, reads, persistence, network work and
asynchronous stdout delivery, with a
30-second default and a 300-second maximum. Cancellation aborts the outstanding
HTTP request; that does not cancel a possibly committed server transaction.
Blocking host filesystem calls and synchronous work are not preemptible. A
confirmed terminal result is not retroactively rolled back by later cancellation
or failed stdout. Output errors return failure with `operation_completed` set
when the command had already produced its result; the original record survives.
SIGINT/SIGTERM also releases a blocked output write after command work drains.
Final diagnostics have a separate drain capped at 250 ms; blocked stderr is
abandoned too, without authorizing further remote work.

Titles, bodies, labels, assignees, safe-integer counters and response limits retain the
shipped client profile. This does not expand it to the native u64 domain. Body
files can be empty when clearing an issue body and have a 64-KiB ceiling. Token
files and all control files are bounded before allocation. A prepared receipt
that cannot fit the client's own recovery limit is refused before submission.
JSON output escapes terminal control/bidi characters without changing data.

Exit codes: **0** committed terminal result; **3** canonical terminal refusal;
**2** unresolved outcome, validation, I/O, transport, cancellation or output error.

## Evidence boundary

```sh
node --test tests/operator/forge-issues.test.mjs
```

The tests execute the shipped issue client, real fetch/HTTP sockets,
private filesystem operations and separate CLI processes, including SIGKILL
after the simulated server receives a mutation. Their HTTP authority is explicitly
simulated. Overlapping append submissions preserve both original replies, while
overlapping strict comments retain their exact predecessor and terminal refusal.
Append cases also exercise lost acknowledgments, intervening edits and locks,
private body files, exact original-key recovery and refusal of profile/body
substitution. Additional deterministic fault-injection tests require both file and
parent synchronization before retry submission and pause a creator in `fsync`
while a concurrent retry establishes its own barrier. They are not native
Rust/node/authority integration or a power-loss campaign, and do not close the
broader CLI/MCP authentication work. The wrapper uses the native mutation grammar
and does not define additional permissions, codecs or authority.

The discovered `scripts/e2e/suites/operator/remote_issue.sh` campaign additionally
runs both `remote_issue.mjs` and this command against an actual prebuilt native
HTTP listener in SHA-1 and SHA-256. It checks all supported mutation actions,
original-record status/retry, Rust canonical readback, independent grants,
list/history/search continuation, retained history after publication, unknown-pin
refusal and owned service drain.
It requires the repository's pinned Node and an explicit `FG_BIN`; the captured
binary digest identifies the executable used. An older executable is diagnostic
evidence only. This bounded campaign does not cover every operator entrypoint,
browser UI execution, TLS, power loss or complete authentication acceptance.

## Read, inspect and search before choosing a version

The same entrypoint now supports `list`, `show` and native issue `search`. These
operations need `issues-read`, not issue-write scope, and neither accept nor
create mutation records. No idempotency key is generated or attached to a read.
`search` uses the native read-only POST endpoint; it does not scan issue bodies
locally or broaden the native title/body/label/principal predicate.

```sh
node scripts/forge_issues.mjs show \
  --url "$ISSUE_PAGE_URL" --tenant-id "$TENANT_HEX" \
  --repository-id "$REPOSITORY_HEX" --token-file "$PRIVATE_DIR/token" \
  --number 1 --limit 20 --max-pages 5

node scripts/forge_issues.mjs search \
  --url "$ISSUE_PAGE_URL" --tenant-id "$TENANT_HEX" \
  --repository-id "$REPOSITORY_HEX" --token-file "$PRIVATE_DIR/token" \
  --state open --query 'release blocker' --label bug \
  --max-scan 200 --limit 20 --max-pages 5
```

`list` enumerates issue snapshots. `show --number N` reads the issue snapshot and
its event history. Their `--after` values are, respectively, the last issue number
and last event version. Search cursors identify the last **examined candidate**,
not the last match. A page with no matching issues can still have a continuation;
the command advances it instead of silently terminating early.

By default a read returns at most one page. `--max-pages` explicitly authorizes
up to 100 pages; `--limit` is 1..100, and search `--max-scan` is 1..1000 per page.
There is no unbounded `--all`. The original query is captured before yielding.
The first verified reply selects a snapshot; every subsequent request supplies
that exact expected head, with the same query and original identity. A changed
head/identity, inconsistent ordering/predicate, bad response or cancelled later
page fails the whole operation without printing a success-looking prefix.

Successful output includes the native pages, exact snapshot, completion flag,
stopping reason and a continuation object. `complete: false` with exit **4** is
an intentional page-budget prefix, not a complete list or history. Continue with
its `--after` and `--expected-head` and the same operation, number (for history),
query and limits (for search). Nonzero `--after` without a snapshot is refused
before I/O. These caller-visible tokens are not authorization or proof of data
retention; the server reauthorizes each request and can refuse an old snapshot.

`--max-output-bytes` (default and ceiling 8 MiB) limits the combined JSON response,
including its envelope and terminal escaping, independently of page/scan limits.
Exhaustion is an error, not omitted pages. All pages share the command deadline.
Complete reads exit **0**; read errors exit **2**, without changing repository
state. Native JSON and safe-integer limits of the existing client are unchanged.

Read-specific tests execute the unchanged client over real sockets with a
simulated authority. They cover empty search pages, cross-page pins and predicate
checks, history/list ordering, whole-operation deadlines, output bounds, explicit
partial results, cancellation and real CLI processes. They are not a native
Rust server or authenticated-root conformance result:

```sh
node --test tests/operator/forge-issues.test.mjs tests/operator/forge-issues-read.test.mjs
```
