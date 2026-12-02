# Authenticated remote pull-request commands

This external Node.js operator client completes native PR lifecycle, discussion,
and fast-forward-only publication without opening the node's canonical storage.
It calls the existing FrankenGit API, not GitHub. Related work is
`frankengit-root-doctrine-x2mv.4.13` and `.4.20`; this does not close either bead.
The existing branch-tip synchronization tool remains separate and unchanged.

The same client and CLI now also support exact-candidate approval, change
requests, withdrawal and reviewed merge-commit/squash. Their separate bundle
intent schema, confirmations and durable workflow are documented in
[REMOTE_REVIEWED_MERGES.md](REMOTE_REVIEWED_MERGES.md). The six original form-only
commands retain their existing intent bytes, keys and requirements. The explicit
`append-comment` action adds version-independent discussion through the same
durable request and original-key recovery workflow.

For remote PR selection and failure diagnosis, use
[`scripts/forge_checks.mjs`](REMOTE_PULL_CHECKS.md). Its `list`, `show`, `checks`,
`evidence` and `log` commands retain exact snapshots and check identities, with
explicit credentials for evidence disclosure. It can supply metadata coordinates
for these mutation commands and export exact retained stdout/stderr bytes.

## Supported commands

`preparePull` in `scripts/operator/remote_pull.mjs` accepts an explicit endpoint,
expected scope, PR number, action, and exact command fields. Preparation is local
and produces no repository transaction. Scope contains `tenant_id`,
`repository_id`, `repository_incarnation`, `principal_id`, and `object_format`.
The four identities are 32 lowercase hex characters; format is `sha1` or `sha256`.
Numbers and versions are canonical decimal **strings**, including values above
JavaScript's safe integer range.

| Action | Required fields |
| --- | --- |
| `open` | `expected_version:"0"`, source/target refs and tips, title, body |
| `update`, `retarget`, `close`, `reopen` | Nonzero `expected_version`, source/target refs and tips, title, body |
| `comment` | `expected_version` of the separate discussion stream, body; optional complete source `anchor` |
| `append-comment` | Body; optional complete source `anchor`; `expected_version` is forbidden, including null |
| `fast-forward` | `pull_request_version`, source/target refs and tips |

Open, update, close, reopen and retarget each require the complete metadata.
For each branch, supply exactly one of `source_ref` or `source_ref_hex`, and
one of `target_ref` or `target_ref_hex`. Hex values encode the entire Git
name, including `refs/heads/`, in lowercase. The saved intent retains the
original spelling for retry. Fast-forward accepts the same exact text or hex
aliases, including a byte-only source, target, or both. Supplying both aliases
for one side refuses even when they encode identical bytes. Publication receipts
must match the saved ref bytes and their native UTF-8 display or null; a display
label, replacement character, or Unicode-normalized name cannot substitute.
Input tips are full, raw lowercase native OIDs in the selected hash domain. These form-only commands
accept no arbitrary route, force, review assertion, policy override, bundle, or
alternative merge-method field. Candidate review/merge is a separate explicit
action profile, never a fallback for a failed fast-forward.
Titles are bounded to 256 UTF-8 bytes; bodies to 64 KiB. Encoded forms are bounded
to 256 KiB (8 KiB for fast-forward); retained intents to 1 MiB, independently of
the 32 KiB publication response limit. The larger intent bound accounts for both
JSON escaping and the saved URL-encoded body.

Use `append-comment` when adding a new discussion entry should survive another
writer adding a comment first. It posts the exact saved body to
`/api/v1/pulls/NUMBER/comments/append`, with no conversation predecessor. Native
admission revalidates the current PR and permission and assigns the publication
position, retaining the same sealed request across an authority-head race under
[the normative append contract](NORMATIVE_PROTOCOL_CONTRACTS.md#2022-native-pull-request-append-comment-intents).
The existing `comment` action still requires an exact predecessor and can refuse
a stale version. Neither action is automatically converted into the other, and
their saved keys bind the distinct action. This operator supports plain
discussion bodies and exact source-anchored comments through either action.

### Replace PR labels

Use `action: "set-labels"` and fields such as
`{"expected_version":"0","labels":["needs review","release"]}`.
Supply the current label-stream version from the PR labels read. Version zero
creates the stream. An empty array clears it. Labels are case-sensitive, sorted
by their exact UTF-8 bytes, and bounded to 32 distinct names of 64 bytes each.
The receipt reports the resulting label version on commit. A stale predecessor
refuses and can be recovered with the original key.

## Exact source comments

An optional `fields.anchor` binds a discussion entry to the PR's recorded source
comparison. The selected PR metadata version is independent of the strict
comment's discussion predecessor. An append comment can survive another comment
arriving first, but it never refreshes the PR version, refs, tips, blob, path or
source span. The complete original anchor participates in the saved request key.

Use the fixed `frankengit.source-comment.myers-lines.v1` profile and all fifteen
coordinates from the native PR comparison. Ref and path fields carry lowercase
hex for the original raw bytes, including non-UTF-8 names; OIDs are full bare
lowercase hex in the scope's hash domain. Every counter is a canonical decimal
string, including `byte_start`, `byte_end`, `line_start` and `line_count`. The PR
metadata version retains the full native u64 range. For example, an anchored
append uses the usual endpoint, scope and number, with these command fields
(replace every illustrative coordinate with the actual selected source):

```json
{
  "action": "append-comment",
  "fields": {
    "body": "Please review these exact source lines.",
    "anchor": {
      "profile": "frankengit.source-comment.myers-lines.v1",
      "pull_request_version": "2",
      "source_ref_hex": "726566732f68656164732f746f706963",
      "target_ref_hex": "726566732f68656164732f6d61696e",
      "source_tip": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "target_tip": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "compared_base": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "comparison": "direct",
      "path_hex": "7372632f6c69622e7273",
      "side": "after",
      "blob": "cccccccccccccccccccccccccccccccccccccccc",
      "mode": "100755",
      "byte_start": "2",
      "byte_end": "7",
      "line_start": "1",
      "line_count": "2"
    }
  }
}
```

The client validates the closed shape and resource bounds before creating a
request. Native admission still authenticates the PR, both original trees, the
comparison and the exact whole-line range under
[the normative source-anchor contract, §20.1.1](NORMATIVE_PROTOCOL_CONTRACTS.md).
No rendered excerpt or caller assertion proves source membership, and symlinks
remain inert source bytes. The HTTP form contains the fifteen `anchor_*` fields;
the fixed profile is selected by the protocol and is not sent as `anchor_profile`.

An anchored publication must echo the complete original anchor, with no
read-time `anchor_status`. A missing, extra or changed anchor is refused. Plain
comment requests and receipts omit the anchor entirely and retain their original
bytes and keys. The CLI saves anchored intents and result records through the
same private-file workflow; recovery reads only the original transaction even
when the PR or source has changed afterward.

## Submission and recovery

`submitPull(intent, token, {confirmKey: intent.key})` verifies the frozen request
and original credential fingerprint, then uses the shared `lookupOutcome` client
to check the original key before publishing. Fast-forward additionally requires
`confirmFastForward:true`. This is consent to submit those exact coordinates,
not an assertion that the merge is allowed. The native endpoint independently
requires the merge-publication grant and checks ancestry, current refs, PR
version and branch protection. A refusal never falls back to merge-commit,
squash, force-update, branch deletion, or another principal.

A historical terminal suppresses publication. Otherwise a submission makes one
mutation request and checks the matching native outcome afterward. The reply
must bind scope, principal, action, number, predecessor, transaction and decision;
fast-forward also binds both text/byte refs and native tips. A strict comment
receipt must retain its separate next version and explicitly change no refs.
An append receipt binds `action:"append-comment"`, `expected_version:null`,
`comment_version:null` and `refs_changed:false`, together with the original
transaction, decision sequence and RCR or refusal. The native PR receipt identifies
this profile by its action and does not carry a `command_profile` field. The
operator rejects a strict-comment receipt for an append request and never infers
the assigned comment position from a later discussion read. Native
refusal receipts and pre-decision HTTP errors are different outcomes.

`recoverPull(intent, originalOrRotatedToken)` only looks up the original key.
A rotated credential must still authenticate as the expected original principal;
it cannot resubmit. Optional `known` outcome and `publication` receipt retain
prior observations and refuse regression. A retained publication prevents
resending even when its subsequent outcome lookup is unavailable. Errors after
a valid publication preserve that receipt on `error.publication`. A timeout,
missing key, cancelled request, malformed reply, or HTTP error never proves
non-commit. The caller must retain the original intent and reconcile uncertainty.
No retry, new key, tip refresh or expected-version refresh happens automatically.

All network work shares one finite deadline (default 30 s, maximum 300 s).
`signal` supports cancellation; `ca` accepts a copied bounded PEM trust root.
HTTPS verifies certificates and hostnames. Cleartext is restricted to canonical
numeric loopback addresses. No redirects, cookies, ambient proxy credentials,
connection pools, arbitrary headers, TLS-disable option or third-party requests
are used. Full native u64 counters remain exact; duplicate publication JSON keys,
wrong scopes, conflicting decisions and oversized/truncated bodies refuse.

## Boundaries and validation

The prepared key is a client idempotency key, **not** a native transaction ID or
seal. Saved local state is not authority. Only the node authenticates principals,
checks grants and policy, and atomically publishes refs and forge state.
The native forms do not carry an atomic expected-incarnation precondition. A
preflight read and a receipt check cannot add that server-side guarantee; an
operator must not replace an endpoint's repository identity during a command.
This client does not remove trusted-local CLI/MCP privileges, implement native
IAM, run checks, or grant authority. Its separate exact-candidate operations can
submit an authenticated reviewer statement or request a reviewed merge; the
native engine still decides whether any review or merge may be published.

Run the focused client tests:

```sh
node --test --test-concurrency=1 tests/operator/remote_pull.test.mjs tests/operator/remote_pull_cli.test.mjs \
  tests/operator/pull_comment_anchor.test.mjs tests/operator/remote_pull_anchor.test.mjs \
  tests/operator/remote_pull_anchor_cli.test.mjs
```

Use the Node version pinned in [`tests/node-version`](../tests/node-version).
The original client checkpoint used Node 22.16.0. Tests import complete normal production
modules and use real HTTP/TLS sockets with explicit native-schema peers. OpenSSL
is used only by the test to generate ephemeral certificates. These tests are not
a live Rust-node, native authorization/ancestry, full-workspace or deployment
pass. The shared outcome module remains unchanged at blob `9d497c67e0b2f49895efd4259d7a28c5129f7541`.
The append cases cover both Git hash domains, strict-command identity
compatibility, rejected predecessor injection and substituted receipts, bounded
literal bodies, dropped replies, credential rotation, retained-publication
recovery, and actual CLI processes interrupted by SIGTERM/SIGKILL. Their HTTP
peers exercise client protocol and persistence behavior; they do not establish
native concurrent admission or authorization.
Source-anchor cases also cover raw non-UTF-8 coordinates, actual native numeric
wire counters, full u64 PR versions, both comment modes, exact anchor echoes,
changed request keys and retained receipts, and fresh-process recovery after a
lost reply. Structural checks do not replace native source validation.

## Live native campaign

`scripts/e2e/suites/operator/remote_pull.sh` is discovered by the existing E2E
runner. With an explicit prebuilt `FG_BIN`, the pinned Node and the installed
Git 2.54.0 sandbox, it exercises the ten original lifecycle, strict discussion,
candidate and publication actions in SHA-1 and SHA-256. That campaign does not
yet include this operator's `append-comment` action.
Canonical Rust reads check metadata, the independent discussion stream and the
complete ref map. The campaign includes original-key recovery/replay, stale and
current predecessors, denied/restored outcome grants, divergent fast-forward
refusal and an exact permitted fast-forward requiring the code-publication
grant. Exact-candidate approvals, change requests, withdrawal and reviewed
merge-commit publication use distinct opener, reviewer and submitter identities.
Missing/withdrawn approval, stale reviewer predecessor and a mismatched squash
method refuse without changing the canonical PR or refs; permitted twins use
the exact original subject. Recovery retains the original outcome even when the
saved bundle is unavailable. The native service must drain every accepted
connection.

The same campaign drives `fg_pull_review.mjs` capture/inspect/draft and
`fg_pull_candidate.mjs` capture/inspect/draft/stage. Independent read grants and
retained manifest pins are checked before the inspected package becomes a saved
sender request. Staging does not publish repository state. Only the separately
confirmed sender requests native publication, followed by Rust PR/ref readback.

Four additional cases construct a real content conflict, retain its noncandidate
package, and resolve it to explicit binary bytes with executable mode. SHA-1 and
SHA-256 each exercise merge-commit and squash. A revoked source-read grant must
refuse resolution; restoring it permits the same original package. Independent
expected Git objects and canonical Rust file reads check the resolved bytes,
mode, unchanged sibling, commit/tree/parents and complete ref map. Independent
review and original-key publication/recovery remain mandatory.

The Git oracle checks fixture integrity and both ancestry predicates inside its
repository-owned sandbox; it is not a production Git dependency or a universal
compatibility result. Campaign summaries identify the supplied executable by
digest. An older executable supplies diagnostic evidence, not qualification of
later Rust changes. These bounded conflict/method cases do not establish every
operator entrypoint, general merge compatibility, TLS or deployment acceptance.

## Durable command-line workflow

The CLI uses private files rather than token arguments, environment credentials,
or access to the node's storage root. Its filesystem profile requires POSIX
semantics. Create an owner-private directory outside a Git
worktree, provision a 64-character lowercase hexadecimal bearer token in a mode
0600 file, and write an input JSON file in that directory. An optional final
newline is accepted in the token file. Do not put a real token in shell history.

For example, this input opens PR 37. Replace the illustrative IDs and OIDs with
independently obtained repository/principal identity and current native tips:

```json
{
  "endpoint": "https://forge.example/repo.git",
  "scope": {
    "tenant_id": "11111111111111111111111111111111",
    "repository_id": "22222222222222222222222222222222",
    "repository_incarnation": "33333333333333333333333333333333",
    "principal_id": "44444444444444444444444444444444",
    "object_format": "sha1"
  },
  "number": "37",
  "action": "open",
  "fields": {
    "expected_version": "0",
    "source_ref": "refs/heads/topic",
    "target_ref": "refs/heads/main",
    "source_tip": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "target_tip": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "title": "Review the topic branch",
    "body": "Explicit PR description."
  }
}
```

```sh
node scripts/remote_pull.mjs prepare --input /private/pr-input.json \
  --token-file /private/token --request-dir /private/pr-37
node scripts/remote_pull.mjs inspect --request-dir /private/pr-37
node scripts/remote_pull.mjs send --request-dir /private/pr-37 \
  --token-file /private/token --confirm-key EXACT_KEY_FROM_PREPARE \
  --record /private/pr-37-first-result.json
```

The existing native PR API/browser supplies current metadata and discussion
versions. `inspect` above inspects the saved local intent, not live state. It
prints private command data; do not route its output into public logs. `prepare`
prints only identifying receipt fields, not the token or PR body. All JSON output
escapes control/bidirectional formatting characters; repository text stays data.

For a version-independent discussion entry, retain the same endpoint, scope and
PR number, set `action` to `"append-comment"`, and use only
`"fields":{"body":"The exact comment to publish."}`. Prepare, inspect and send
it using the same commands above. Do not include `expected_version`, even as
null, and retain the original request directory if the response is lost. The
confirmed result deliberately leaves `comment_version` null while preserving the
native terminal decision.

A fast-forward input uses `action:"fast-forward"` and only
`pull_request_version`, `source_ref`, `target_ref`, `source_tip`, `target_tip`
inside `fields`. Its send command additionally requires `--fast-forward-only`.
That switch is refused for other actions. The server can refuse a protected or
non-fast-forward merge; there is no fallback or second strategy submission.

Recover an interrupted command using the **same request directory**:

```sh
node scripts/remote_pull.mjs recover --request-dir /private/pr-37 \
  --token-file /private/original-or-rotated-token \
  --record /private/pr-37-recovered.json \
  --known /private/pr-37-first-result.json
```

Omit `--known` when interruption produced no complete prior record. Recovery
never sends a mutation. `--known` binds a retained observation to this exact
request and refuses changed transactions, seals, terminal decisions or scope.
When a later lookup fails or returns a conflicting observation, its error record
retains the last verified seal or decision. Use that record as `--known` on the
next attempt. If preflight had already observed the seal, a failed confirmation
also retains a compatible publication reply. Recovery checks both before it
accepts the decision. A preflight key miss carries no seal to retain.
Both network commands require a **new** `--record` destination. Existing files
are never overwritten. `--ca-file PRIVATE_PEM` provides an explicit CA, and
`--timeout-ms` bounds the combined preflight/publication/confirmation network
operation. Bounded filesystem operations are outside that network deadline and
cannot be preempted as a hard real-time filesystem guarantee.

The entire canonical intent is saved and synced before sending; later commands
revalidate and resync it before I/O. Files must be owner-private, regular and
singly linked, with stable device/inode, size and nanosecond timestamp checks.
Aliases, symlinks, special files, unsafe parents and worktree locations refuse.
This is an operator-controlled-filesystem profile, not confinement against a
hostile writer swapping parent directories or rolling retained files back.

Preparation creates its slot once. Interrupted/partial intent files refuse and
are retained for diagnosis, not erased or silently replaced. A killed process
never justifies choosing another key. The native original-key endpoint remains
the recovery source even when local result publication was interrupted.

A result is written and synced under a new private staging name before a
create-only hard link publishes the final name. The staging link is then removed
and the directory synced. An interrupted publication may retain a `.pending`
file or a temporarily multiply-linked final file; those are not silently fixed
or accepted as stable records. Retain them and recover from the original request
into a different new record. A result-name race leaves the existing file intact
and emits the newly observed native evidence in the error diagnostic. Lost
stdout after a completed result write leaves that result available on disk.
These checks are not a universal hardware power-loss durability guarantee.

Exit codes: **0** for local preparation/inspection or confirmed native commit,
**1** for a native terminal refusal, **2** for local validation/file failure
before network admission, **3** for incomplete/unknown network work or result
output failure. No nonzero exit proves rollback. A valid publication whose
confirmation fails is retained in its result record, and supplying that record
on a later send suppresses resubmission while checking the original outcome.

Run the combined client, filesystem and actual-process tests:

```sh
bash scripts/verify_remote_pulls.sh
```

At the candidate-CLI checkpoint, the combined suite has 241 tests: all 129
original tests, 69 candidate client tests and 43 candidate CLI/file tests.
It includes real processes killed
with SIGTERM/SIGKILL, credential rotation, broken pipes, immutable-file races,
unsafe file refusal, and both hash domains. HTTP replies are explicit native
contract fixtures; no live `fg` or native admission/policy execution is claimed.
