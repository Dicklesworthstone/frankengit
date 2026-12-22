# Native milestones and issue planning

Milestones group repository issues with a title, description, optional due date
and an open/closed lifecycle. Their history and issue memberships are canonical
forge events admitted through the existing repository authority. Open and closed
issue counts come from one selected repository snapshot, including when reading
a retained historical snapshot. There is no milestone database or mutable
counter competing with that history.

## Create and maintain a milestone

```sh
frankengit milestone open "$ROOT" "$TENANT" "$REPOSITORY" 7 \
  --trusted-local --principal "$PRINCIPAL" \
  --idempotency-key release-7-open --expected-version 0 \
  --title 'Release 1.0' --body-file ./release-goals.md \
  --due-at 1798761600

frankengit milestone edit "$ROOT" "$TENANT" "$REPOSITORY" 7 \
  --trusted-local --principal "$PRINCIPAL" \
  --idempotency-key release-7-edit --expected-version 1 \
  --title 'Release 1.0 acceptance' --clear-due-at

frankengit milestone close "$ROOT" "$TENANT" "$REPOSITORY" 7 \
  --trusted-local --principal "$PRINCIPAL" \
  --idempotency-key release-7-close --expected-version 2

frankengit milestone reopen "$ROOT" "$TENANT" "$REPOSITORY" 7 \
  --trusted-local --principal "$PRINCIPAL" \
  --idempotency-key release-7-reopen --expected-version 3
```

These examples are one sequential history. Use the actual version when starting
a new action. After an uncertain response, retry the **identical command and
key**, retaining both its original content and expected version, or use `fg
outcome`. Refreshing a predecessor would change the request. Recovery returns
the original terminal decision even if the milestone has since changed.

Numbers are positive, repository-local and caller-selected; this interface does
not race to allocate the current maximum plus one. Add `--object-format sha256`
for a SHA-256 node; SHA-1 remains the default. Open requires `--expected-version 0`;
all later changes require the exact positive predecessor. The title is at most
256 UTF-8 bytes and the body at most 65,536 bytes. Text is data, including literal
Markdown and HTML. Body files must be regular files under the local operator's
control, with valid UTF-8 and no NUL.

Due dates use UTC Unix seconds from zero through `253402300799`. They do not run
timers, close milestones or change permissions. Editing preserves every omitted
field. Use `--body ''` to clear the description, `--due-at N` to set the date, or
`--clear-due-at` to remove it. A milestone can be edited while closed. Closing an
already closed milestone, or reopening an open one, refuses; exact retries still
recover their original decision.

## Attach, move and detach issues

Read the issue and milestone versions, then submit both explicitly:

```sh
frankengit issue set-milestone "$ROOT" "$TENANT" "$REPOSITORY" 42 \
  --trusted-local --principal "$PRINCIPAL" \
  --idempotency-key issue-42-release-7 --expected-version 5 \
  --milestone 7 --expected-milestone-version 4

frankengit issue clear-milestone "$ROOT" "$TENANT" "$REPOSITORY" 42 \
  --trusted-local --principal "$PRINCIPAL" \
  --idempotency-key issue-42-clear-release --expected-version 6

frankengit issue search "$ROOT" "$TENANT" "$REPOSITORY" --trusted-local \
  --milestone 7 --state open --limit 50

frankengit issue search "$ROOT" "$TENANT" "$REPOSITORY" --trusted-local \
  --milestone none
```

Each issue has zero or one milestone. Setting another milestone moves the
membership. Set validates the issue predecessor and the selected open milestone
at one publication basis; a concurrent milestone edit or close cannot be silently
ignored. A stale or missing milestone refuses with `EvidenceStale`, and a closed
milestone refuses with `ProtectedRefTransitionDenied`.

Closing a milestone preserves all memberships. Clearing membership remains
available afterward. Both membership commands work on closed or discussion-locked
issues and preserve their title, body, labels, assignments, comments, lifecycle
and lock. Even a repeated set or clear submitted as a **new request** advances the
issue version. Neither changes the milestone's own version. An exact retry creates
no extra event.

The milestone filter combines with the existing state, author, label and text
filters. `none` selects unassigned issues; omission imposes no milestone filter.
Search keeps its independent result and scan ceilings. A partial empty page still
requires continuation with the original filters and snapshot token.

## Read history and progress consistently

```sh
frankengit milestone list "$ROOT" "$TENANT" "$REPOSITORY" --trusted-local --limit 20
frankengit milestone show "$ROOT" "$TENANT" "$REPOSITORY" 7 --trusted-local --limit 20
```

List rows include `number`, `version`, `title`, `body`, `due_at`, `state`,
`opened_by`, `last_actor`, `open_issues` and `closed_issues`. Show returns the same
summary plus exact paged lifecycle actions. Progress reflects issue membership
and issue open/closed state, not the milestone's own state. The source head and
algorithm-qualified `snapshot_token` bind all those values together.

Continue lists with `--after` and histories with `--after-version`, always passing
the original `--expected-head` token. Limits are 1–100, default 50. Ordinary later
publications do not change that retained snapshot. Unavailable history, unknown
tokens, changed retention/policy boundaries and exhausted replay limits produce
explicit refusals, never a successful partial count. Reads create no transaction.

CLI exit codes are 0 for committed/read, 3 for a canonical refusal, 4 for an absent
milestone, and 2 for input, infrastructure or output failures. A failed receipt
write after publication still reports the original committed/refused transaction;
it does not turn the outcome into non-commit.

## Authenticated HTTP and MCP

The native HTTP server and stdio MCP expose the same lifecycle, exact-version
membership commands and snapshot reads. Ordinary operator credentials reuse the
existing independent issue grants: `issues-read` for milestone reads and
`issues-write` for milestone mutations and issue membership. Sponsored agent
credentials instead require independent `milestones-read` and `milestones-write`
scopes for milestone metadata; issue membership still requires `issues-write`.
A write grant does not imply read, and Git grants imply neither. HTTP and MCP use
the authenticated principal; sponsored requests retain the verified agent and
sponsor. No title, body, identifier or tool argument may impersonate one.

Both credential profiles retain the existing issue-service switches. MCP uses
`--allow-issues` for milestone reads and `--allow-issue-writes` for mutations.
These launch ceilings cannot widen an agent's canonical grant. A milestone-only
agent sees lifecycle metadata and same-snapshot issue counts without gaining
issue text, issue mutation, source or publication authority. Existing sponsored
issue grants do not gain milestone access; issue a new credential with the
explicit scopes. See [sponsored credentials](SPONSORED_AGENT_CREDENTIALS.md) for
issuance, revocation, retained evidence and upgrade behavior.

With the existing `--allow-issues` service enabled, HTTP exposes:

| Method | Route under the configured repository URL | Purpose |
| --- | --- | --- |
| GET | `/api/v1/milestones` | Numeric milestone page and same-snapshot counts |
| GET | `/api/v1/milestones/{number}` | Summary and paged lifecycle history |
| POST | `/api/v1/milestones/{number}/open` | Explicit new-stream creation |
| POST | `/api/v1/milestones/{number}/edit` | Exact-version metadata edit |
| POST | `/api/v1/milestones/{number}/close` | Close without detaching issues |
| POST | `/api/v1/milestones/{number}/reopen` | Reopen the exact closed predecessor |
| POST | `/api/v1/issues/{number}/set-milestone` | Set membership with both selected versions |
| POST | `/api/v1/issues/{number}/clear-milestone` | Clear membership at the exact issue version |

Mutations use `application/x-www-form-urlencoded`, an explicit
`expected_version`, and the existing `Idempotency-Key` header. Opening requires
`title` and `body`; `due_at` is optional. An edit accepts supplied `title`, `body`
and `due_at`, or `clear_due_at=true` to remove the date. Setting membership also
requires `milestone` and `expected_milestone_version`. Unknown, duplicate and
inapplicable fields refuse before publication. Read pagination uses the existing
`limit`, `after`/`after_version` and `expected_head` conventions. HTTP issue search
accepts `milestone=NUMBER` or `milestone=none` alongside its other conjunctive
filters. Existing Origin, framing, body, output, cancellation and credential
revocation checks apply to these routes.

MCP milestone tools are `frankengit_milestone_list`, `frankengit_milestone_show`,
`frankengit_milestone_open`, `frankengit_milestone_edit`,
`frankengit_milestone_close` and `frankengit_milestone_reopen`. MCP retains its
decimal-string convention for 64-bit integers. Native CLI/HTTP JSON uses integer
tokens; clients must preserve integer precision when handling large IDs.
Issue membership uses `frankengit_issue_set_milestone` and
`frankengit_issue_clear_milestone`. In an MCP edit, omit `due_at` to preserve the
date, supply its decimal string to replace it, or supply `null` to clear it.

Milestone webhook selection uses the explicit `milestone` family or `kind:22`.
An issue-only subscription does not silently gain milestone lifecycle events.
The existing scoped `issues-pulls-v1` event API retains its declared families;
milestone history is available through the milestone read surface. Integrations
can also select the explicit [`collaboration-v2` event profile](SCOPED_FORGE_EVENT_FEED.md)
to include milestone lifecycle events under the existing issue-read grant.

## Browser planning

With `--allow-issues` enabled, open `<repository-route>/ui/milestones/` from
the source browser or issue page. The page and its complete module graph use
the existing issue service switch. Source or pull-request enablement alone
does not enable milestone assets, and loading the static page grants no access
to repository data. Ordinary repository tokens use their explicit `issues-read`
and `issues-write` grants. Sponsored `fgagent_` credentials require independent
`milestones-read` and `milestones-write` grants; issue membership changes still
require `issues-write`. Outcome recovery retains its separate `outcomes-read`
requirement. The issue and milestone browser clients and network operators
accept both token forms without changing native scope checks. Private operator
token files accept one optional final LF. Saved request receipts bind the full
original token fingerprint; a replacement credential cannot resend or restore
them through this browser custody profile.

The milestone list shows each selected milestone's state, due date and open/
closed issue counts. Opening a milestone shows its current summary at the
selected snapshot and exact paged lifecycle actions. List and history
continuations retain their original snapshot and applied page size. Reloading
explicitly selects current state. Counts are canonical snapshot projections;
the browser does not maintain or increment a second set of counters.

Create a milestone with an explicit positive number and expected version zero.
Editing, closing and reopening use the exact displayed positive predecessor.
An edit preserves fields that were not selected for replacement; clearing a
description or due date is explicit. Dates retain native UTC Unix-second
semantics. Closing preserves issue membership. Titles and canonical bodies
remain data; any provided Markdown presentation uses the existing bounded safe
renderer without executing repository markup.

Every mutation is prepared before sending. Review the exact request and save
its token-free recovery receipt before sending it. A lost response retains
the original bytes, expected version and idempotency key for an explicit retry
or outcome lookup. Restoring a receipt prepares the same unresolved request
without sending it. Cancellation, disconnect and absent outcome evidence never
prove non-commit. Authentication stays in page memory; no credential enters a
URL, download, cookie or persistent browser storage.

The issue page at `<repository-route>/ui/issues/` shows current milestone
membership and can filter issues by a milestone number or by no membership.
Attaching or moving an issue selects an open milestone and its exact version
along with the issue's predecessor. Clearing membership requires the exact
issue predecessor. Search continuation retains the original milestone filter
and snapshot after form edits. The server rechecks every membership transition
at publication, including whether the chosen milestone was changed or closed
after selection.

The browser supports exact JavaScript safe integers and refuses larger native
identifiers or versions before rounding them. Existing response, form, text,
pagination and lifecycle bounds remain in force. The static gateway serves
only exact bounded GET routes with the existing CSP and `no-store` policy;
native mutations continue through the authenticated APIs.

## Compatibility and verification scope

The [normative byte and publication contract](NORMATIVE_PROTOCOL_CONTRACTS.md#2024-native-milestones-and-issue-membership)
adds required aggregate kind 9, event kind 22, and issue action tags 10/11. Old
encodings and request identities remain unchanged. Older readers refuse new
required kinds. Legacy issue JSON without `milestone` means no membership.

The frozen issue archive v1 and issue capture v1/v2 formats keep their original
behavior: they refuse active membership or membership history rather than
reinterpret another repository's milestone number. The explicit
[`--include-milestones` archive profile](NATIVE_ISSUE_ARCHIVE.md) adds archive v2
with complete pinned milestone and issue histories. The
[native migration command](NATIVE_ISSUE_IMPORT.md#preserve-milestones-with-an-explicit-number-map)
uses an explicit source/destination map, issue capture v3 and a versioned phased
migration plan. It creates all mapped milestones, imports current issue
membership, and then closes source-closed milestones. Original source actors and
versions remain attribution; the destination admits new ordinary commands.
Browser milestone controls use those same native lifecycle and membership
commands. [Native issue notifications](NATIVE_NOTIFICATIONS.md) now provide
principal-owned preferences and a selected-source issue inbox; email delivery
and PR notifications remain outside that profile.

The `native_milestones` CLI integration target and discovered
`scripts/e2e/suites/forge/milestones.sh` campaign run actual `fg` processes for both
object formats. They cover lifecycle, due-date clearing, issue moves, same-head
progress, retained snapshots, exact retries after close/reopen, stale and closed
milestone refusals, locked/closed issue maintenance, pagination, malformed body
files and stable-key recovery after source files disappear. Core and adapter
tests cover canonical encodings, independent admission and grants. Checked-in
coverage is not an executed result; use revision-bound verification outcomes.

Browser client/controller tests exercise snapshot pagination, exact prepared
requests and recovery, issue membership selection, stale asynchronous results,
and safe rendering with HTTP/DOM doubles. The Rust milestone asset tests invoke
the native static handler for the complete page/module closure, independent
profile switches, response types and security headers, exact route boundaries,
framing and response size. They do not substitute for a real listener/browser
deployment run; their checked-in source is not a claim that they executed.
