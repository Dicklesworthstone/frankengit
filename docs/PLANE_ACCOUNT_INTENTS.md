# Account operations over the signed plane channel

The signed plane channel accepts account creation, attribution updates, session
creation and termination, personal access token (PAT) creation and revocation,
SSH key changes, and sponsored agent-credential creation and revocation through
the node's ordinary canonical commands. A successful operation publishes the
account, token, or agent-credential transition and the sender's sequence
high-water mark in **one repository authority publication**. A transport
acknowledgement therefore refers to the same durable decision as the change.

For credential creation, `fg` generates the secret and returns it only after
confirming canonical publication. The plane supplies neither a secret nor a
chosen secret digest. The request types `StartAccountSessionIntent`,
`CreateAccountTokenIntent`, and `CreateAgentCredentialIntent` implement this
boundary; the generic
`AccountPlaneIntent` codec continues to refuse `AccountAction::StartSession`.

This implements the native account/session/PAT and sponsored-agent intent
surface of `frankengit-epic-zy8q.68`. The existing
`revoke_agent_credential` operation retains its original body and behavior.
The hosted broker's pre-provisioned GitHub sign-in flow uses the canonical
lookup and own-outcome query protocol below. Email sign-in, invitation/terms
signup and identity provisioning remain separate `.27` work.

## Deployment and authorization

[ADR-0018](ADR-0018-PRODUCT-PLANE-PROFILE.md) places account settings in the product
plane and keeps canonical authority in the core. Send a signed frame to
`POST <repository-route>/api/v1/plane/intent`, using the existing
`application/vnd.frankengit.plane-message.v1` media type and DSSE payload type.
The listener uses the operator's `--plane-keys-file` configuration; the signed
channel is intended for the loopback product-plane boundary. Grant each pinned
plane key only the intent kinds its sender needs.

Session, PAT, and sponsored-agent credential creation additionally require
`--plane-credential-key-file <private-file>`. This flag requires
`--plane-keys-file`; its seed is a separate, node-owned secret, independent of
the plane's Ed25519 signing keys. Session termination, PAT revocation, and the
other non-secret operations do not load or require this minting key. See
[Minting-key preparation](#minting-key-preparation) for the exact format.

The version 1 pinned key file's final column is the comma-separated intent
capability list. Version 2 adds the separate query grant column described below.
Include `start_account_session`, `create_account_token`,
`revoke_account_token`, `create_agent_credential`, and/or
`revoke_agent_credential` only for senders authorized to request those operations.
Each is an independent capability; granting session creation does not grant
PAT creation, agent creation, or revocation. A key's validity window, signature,
and intent
grant are checked before its intent body is decoded. The minting-key
fingerprint in a body is not a sender key ID or an authorization grant.

A signature establishes the sender and its allowed intent kinds. It does not
bypass account or token policy. The `actor` goes through ordinary admission,
including current repository protection, administrator or account-owner
permission, expected-version checks, identity uniqueness, session state, and
SSH key uniqueness. Under configured protection, an account owner may mint
their own PAT but cannot grant themselves `protection-write`; an administrator
retains the canonical administrative permission. A registered agent principal
cannot be presented as a privileged operator through this transport.

The node resolves a new PAT's principal from its canonical account. Revocation
also verifies that the named token belongs to that account. PAT creation
requires an active account. Canonical token admission rechecks account
lifecycle on each deciding publication basis, including for token rotation
through other APIs; the initial node read is not the authority for this check.
Revocation remains available while an account is read-only or closing. Session
creation retains the account domain's recovery behavior: read-only and closing
accounts may start sessions, but deleted accounts may not. Those sessions do
not restore write access denied by account lifecycle.

Agent issuance requires the named account's principal to equal `actor` and the
account to be active. An administrator cannot select somebody else's account
as sponsor. Ordinary agent-credential admission also enforces current
administrator policy, the actual repository incarnation, sponsor lifecycle,
the configured active-credential cap, and historical anti-delegation rules on
each deciding publication basis. The sponsor kind comes from the account:
human accounts produce `Human` sponsorship and organization accounts produce
`Service` sponsorship. Neither sponsor kind nor grant root is supplied by the
plane. Agent principals cannot sponsor themselves or other agents through this
operation.

Serialize sends for each `key_id`. Sequence numbers are positive and strictly
increasing for that sender. Equality with the persisted high-water mark is a
replay; a lower number is reordered. Gaps are allowed, but the channel does not
queue or reorder messages on behalf of the sender.

## Canonical account lookup and own-outcome recovery

The hosted [broker](../web/src/auth/broker.ts) and its
[native client](../web/src/auth/plane.ts) can authenticate a pre-provisioned
GitHub identity before they have a native session. It uses the same pinned Ed25519 channel, with a separate read protocol:
`POST <repository-route>/api/v1/plane/query`. These reads do not mint a
credential, stage a file, create a transaction seal, advance a sender sequence,
or publish an authority head. The broker must still prove the external identity
with its configured OAuth provider before requesting a session.

Read authority is explicitly granted. Existing version 1 key files and the
in-memory `PlaneKeyRing::new` constructor grant no queries. Version 2 adds one
column; each rotation entry retains its own independent grants:

```text
frankengit-plane-keys-v2 <tenant_hex_32> <repository_hex_32>
<key_id> <ed25519_pub_hex_64> <not_before> <not_after> <allowed_intents_csv|none> <allowed_queries_csv|none>
```

The closed query capabilities are `lookup_account_identity` and
`resolve_own_outcome`. Giving a key `start_account_session` does not implicitly
grant either read capability. A hosted sign-in sender normally needs both
queries plus `start_account_session` and `end_account_session`, so it can
revoke an orphaned committed session whose initial credential response was
lost. Private regular-file ownership, size, no-symlink, key validity and
signature checks remain those of the existing plane channel. Queries also
require the loopback listener. Replies use `Cache-Control: no-store`.

### Query wire format

The DSSE payload type is
`application/vnd.frankengit.plane-query.v1`. The signature covers canonical
query bytes using that domain, not the mutation payload type. The wire frame is
a 64-byte Ed25519 signature followed by these unsigned canonical bytes:

| Field | Encoding |
| --- | --- |
| Magic | Exactly eight ASCII bytes `FGPLQ001` |
| Version | `u32`, value 1 |
| Tenant ID | 16 bytes |
| Repository ID | 16 bytes |
| Sender key ID | `string`, existing 1–64-byte plane label grammar |
| Issued at | `u64` Unix epoch seconds |
| Expires at | `u64` Unix epoch seconds |
| Query kind | `string`, one closed query name |
| Body length | `u32` |
| Body | Exactly the declared number of bytes |

Integers are big-endian and `string` retains its two-byte UTF-8 byte length.
There is no sequence, nonce, staged-file selector or trailing padding. The
existing ceilings apply: at most 2,048 body bytes, 4,096 unsigned bytes and 4,160
signed bytes. The half-open validity interval has a duration of 1–300 seconds.
The query must be valid when authenticated. Per-entry query permission is
checked before typed body decoding and before the node is opened.

A query may be replayed within its validity interval. Each invocation can
observe a newer canonical head; no artificial nonce registry or read-side
replay publication is introduced.

| Query kind | Body, in order |
| --- | --- |
| `lookup_account_identity` | `provider: string`, `external_id: u64`, `session_selector: u8`; selector 0 has no tail, selector 1 adds `session_id: u64` |
| `resolve_own_outcome` | `original_actor: [u8;16]`, `original_sequence: u64`, `original_body_sha256: [u8;32]`, `original_message_sha256: [u8;32]` |

The external numeric ID, selected session ID and original sequence must be
positive. The provider must satisfy the canonical provider-slug grammar. A
lookup matches the immutable provider/numeric-ID pair exactly; a display login,
email guess or caller-selected principal cannot substitute for it.
`original_message_sha256` hashes the complete original signed mutation frame,
including its signature. Outcome recovery always uses the current query's
authenticated sender key ID; there is no arbitrary sender selector.

### Snapshot response and disclosure bounds

Successful responses have schema `frankengit.plane-query.v1`. Common fields
are `query_kind`, `query_sha256` (SHA-256 of the complete signed query frame),
`tenant_id`, `repository_id`, `repository_incarnation_id`, `source_head`,
`head_generation`, and:

```json
{
  "sender": {
    "key_id": "hosted",
    "high_water": "12",
    "last_message_sha256": "<64 lowercase hex characters>",
    "last_intent_kind": "start_account_session"
  }
}
```

The three sender observation fields are null before that sender's first
accepted mutation. They describe only the authenticated sender. Every u64 in a
successful response is encoded as a decimal JSON string, including versions,
sequences, account/session numbers, numeric external identities and timestamps.

Identity lookup adds `account: null`, or an object containing
`account_number`, `principal_id`, `version`, `next_session_id`, `active_sessions`,
`session_limit`, `kind`,
`lifecycle`, `principal_status`, `identity`, and `selected_session`.
The identity object contains `kind: "external_numeric_id"`, `provider`,
`external_id` and current display `login`. Account kind is `human` or
`organisation`; lifecycle is `active`, `read_only`, `closing` or
`deleted`. Principal status is `active` or `deprovisioned`; absence of a
principal lifecycle stream means active, as in ordinary credential admission.
A session still cannot bypass canonical account or principal lifecycle policy.
An exhausted session-ID range returns `next_session_id: null`.

`active_sessions` uses the exact canonical session-capacity rule at the signed
query's `issued_at`: count non-revoked sessions whose `expires_at` is strictly
later, including future-issued sessions. `session_limit` comes directly from
`MAX_ACCOUNT_SESSIONS` (currently 128). Both fields are decimal strings. The
broker checks capacity before journaling a new creation so an already-full
account cannot strand the shared sender on a preflight quota refusal. Use a
creation timestamp no earlier than the lookup timestamp; later expiry only
makes this count conservative. Concurrent session creation or revocation
changes the account version, preserving the exact-version conflict proof.

The selected session is null if omitted or absent. If present, it contains only
`session_id`, `issued_at`, `expires_at` and the boolean `revoked`.
Expired and revoked records remain visible for cleanup; their presence does
not imply usable authentication. The endpoint returns no bearer, bearer hash,
session label, revocation reason, SSH records, full session list or unrelated
account list. Canonical account replay retains its existing event/byte limits
and request cancellation deadline.

Account state, principal lifecycle, sender state and returned outcome evidence
all refer to the one authenticated authority basis named by `source_head`.
The identity authority is the repository explicitly addressed by the request;
the query does not introduce a second identity directory or silently follow
another authority repository.

### Lost-response recovery

Own-outcome lookup returns:

```json
{
  "outcome": {
    "status": "committed",
    "tx_id": "<canonical transaction ID>",
    "refusal_code": null
  }
}
```

The native reader derives the original idempotency key from the authenticated
sender label, original sequence and original body digest. Existing recovery
validates its immutable binding and seal against the original actor and this
tenant/repository. A commit is disclosed only after bounded authenticated
history replay from the query's selected head proves that the same
transaction's RCR contains the exact sender, sequence and complete signed-frame
digest. An independently selected recovery outcome or matching idempotency-key
string is not enough. No query can recover a raw credential.

Currently an unproven result is
`{"status":"unknown","tx_id":null,"refusal_code":null}`. A retained refusal
seal contains the overall request digest, not the semantic frame-hash entry,
so it cannot establish the supplied complete-frame identity. Such refusals
also remain unknown; the endpoint does not invent an exact-frame refusal
certificate. Missing keys, missing seals and undisclosed terminal evidence are
observations, never proof that a request cannot commit.

A broker must persist the exact signed mutation frame before sending it and
serialize one unresolved mutation for each sender key. It may retry that exact
frame while valid. If issuance is proven committed but the credential response
was lost, it can read the selected session and current version, revoke that
orphaned session canonically, and then issue a replacement. It must never
replay a recovered secret into another browser callback. A greater sender
sequence or equal sequence with a different frame hash is a conflict requiring
reconciliation. Session metadata alone cannot prove which issuer won a race
for a session ID. Credential expiry limits access power; it is not a
transaction-abort certificate.

The mutation endpoint can additionally return HTTP 409 with
`outcome: "terminal_refused"` when admission has positively observed an actual
`TerminalOutcome::Refused` for the exact request it derived. This response
contains `refusal_cause: "terminal_intent_refused"`, the symbolic `refusal_code`
(for example `EvidenceStale`), `tx_id`, `key_id`, decimal-string `sequence`,
`intent_kind` and `message_sha256`. The last four fields bind the response to
the complete journaled signed frame. A client must verify all of them before
treating this as an abort certificate. No credential is returned. Ordinary
validation errors, expiry, replay/reorder and transport errors retain the
generic `outcome: "refused"`; they do not claim a canonical terminal refusal.
Losing a terminal-refusal response does not strengthen a later unknown query.

Account-version contention normally fails before sealing, so it needs a
different, explicit proof. The hosted broker retains the expected account
version from its original signed bytes. A single fresh lookup establishes
that a pending frame cannot publish when all of the following hold together:

- The repository incarnation, account number and principal still match the
  journaled request and verified external identity.
- This sender's canonical high-water is strictly less than the pending
  sequence (null means no accepted sequence).
- The canonical account version is strictly greater than the original
  expected version.

The high-water proves the frame has not committed at that basis. Account
versions cannot decrease within an incarnation; a publication attempt against
an earlier head must lose its authority CAS and revalidate the obsolete exact
version. This fences in-flight attempts as well as future retries. An obsolete
session creation can release its pending slot while retaining its allocated
sender sequence. An obsolete session revocation must preserve the cleanup duty
and prepare a new version-checked revocation if its selected session remains
live. A changed incarnation, missing identity, equality of versions, or a
higher sender high-water does not satisfy this proof.

## Supported operations

| Intent kind | Canonical action | Expected version |
| --- | --- | --- |
| `create_account` | `AccountAction::Create` | `0`, meaning `NewStream` |
| `update_account_attribution` | `AccountAction::UpdateAttribution` | Current positive account version |
| `start_account_session` | `AccountAction::StartSession`, with node-minted secret digest | Current positive account version |
| `end_account_session` | `AccountAction::EndSession` | Current positive account version |
| `end_all_account_sessions` | `AccountAction::EndAllSessions` | Current positive account version |
| `add_account_ssh_key` | `AccountAction::AddSshKey` | Current positive account version |
| `remove_account_ssh_key` | `AccountAction::RemoveSshKey` | Current positive account version |
| `create_account_token` | `PrincipalTokenAction::Create`, with node-minted secret digest | Implicit `NewStream` for the exact positive token number |
| `revoke_account_token` | `PrincipalTokenAction::Revoke` | Current positive token version |
| `create_agent_credential` | `AgentCredentialAction::issuance`, preserving the exact operation and optional source ceiling | Implicit `NewStream` for the node-derived credential ID |
| `revoke_agent_credential` | Existing `AgentCredentialAction::revocation`, retaining the original grant and source ceiling | Current positive credential version; unchanged body |

Attribution updates change the display login, not an external identity's
provider or numeric ID. Two distinct external identities can share a login.
Account creation still rejects duplicate canonical identities or principals.
SSH key uniqueness includes historical registrations: removing a key does not
make it available to a different account.

## Version 1 body encoding

The outer signed frame remains the version 1 format documented in
[`plane_channel.rs`](../crates/fgit-node/src/plane_channel.rs). This document
defines `intent_body` for the ten account/session/PAT/agent-creation kinds and
restates the unchanged agent-revocation body. The ten former kinds do not
consume a staged file; including one refuses the request. The existing
agent-revocation staged-file behavior is unchanged.

All integers are unsigned and big-endian. Fixed byte arrays are copied exactly.
A `string` is a two-byte unsigned **byte length**, followed by exactly that many
UTF-8 bytes. No NUL terminator, alignment padding, normalization, or trailing
bytes are permitted.

### Existing non-secret account operations

The six operations in this section use `AccountPlaneIntent` and begin with
the following 32-byte header:

| Field | Size | Meaning |
| --- | --- | --- |
| `actor` | 16 bytes | Principal requesting the canonical account change |
| `account_number` | 8 bytes | Positive account aggregate number |
| `expected_version` | 8 bytes | Zero for `NewStream`; otherwise an exact positive aggregate version |

The header is followed immediately by the tail for its signed intent kind:

| Intent kind | Tail, in order |
| --- | --- |
| `create_account` | `principal: [u8; 16]`, `account_kind: u8`, `identity_kind: u8`, identity fields below |
| `update_account_attribution` | `login: string` |
| `end_account_session` | `session_id: u64`, `reason: string` |
| `end_all_account_sessions` | `reason: string` |
| `add_account_ssh_key` | `key_id: u64`, `public_key: [u8; 32]`, `label: string` |
| `remove_account_ssh_key` | `key_id: u64`, `reason: string` |

`account_kind` is `1` for a human account or `2` for an organization account.
The identity discriminator selects these exact fields:

| `identity_kind` | Identity | Remaining fields |
| --- | --- | --- |
| `1` | External numeric identity | `provider: string`, `external_id: u64`, `login: string` |
| `2` | Email identity | `email: string` |
| `3` | Handle identity | `handle: string` |

Unknown tags, truncated fields, invalid UTF-8, or any extra bytes refuse the
message. The claimed kind must be granted to the verified sender before the
account body is decoded.

### `start_account_session`

`StartAccountSessionIntent` encodes these fields in exactly this order:

| Field | Size | Meaning |
| --- | --- | --- |
| `actor` | 16 bytes | Nonzero requesting principal |
| `account_number` | 8 bytes | Positive existing account number |
| `expected_version` | 8 bytes | Exact positive account version |
| `session_id` | 8 bytes | Positive, unused session ID on that account |
| `strength_tag` | 1 byte | Canonical authentication-strength tag, `1..=4` |
| `issued_at` | 8 bytes | Positive Unix epoch seconds for the session |
| `expires_at` | 8 bytes | Session expiry, strictly after `issued_at` |
| `label` | `string` | Session label; empty is allowed |
| `credential_key_id` | 32 bytes | Nonzero public commitment to the configured minting key |

The fixed part, including the label's two-byte length, is 91 bytes. These
session timestamps are separate from the outer message's short validity
window. There is no secret, digest, or optional field in this body.

### `create_account_token`

`CreateAccountTokenIntent` encodes these fields in exactly this order:

| Field | Size | Meaning |
| --- | --- | --- |
| `actor` | 16 bytes | Nonzero requesting principal |
| `account_number` | 8 bytes | Positive existing account number |
| `token_number` | 8 bytes | Exact positive new principal-token aggregate number |
| `scope_count` | 2 bytes | Positive number of scope strings, at most 36 |
| `scopes` | `scope_count` strings | Known scope names in strictly ascending, unique order |
| `ref_scope_spec` | `string` | Canonical token ref-write ceiling |
| `has_expires_at` | 1 byte | Exactly `0` or `1` |
| `expires_at` | 8 bytes only when the preceding tag is `1` | Positive Unix epoch seconds; omitted for no expiry |
| `label` | `string` | Nonempty token label after trimming |
| `credential_key_id` | 32 bytes | Nonzero public commitment to the configured minting key |

No expected-version field is present: the exact token number must identify a
new stream. The node does not allocate a number for a zero or omitted value.
The canonical account supplies the token principal. Scope strings are checked
against `KNOWN_TOKEN_SCOPES` in
[`event/principal_token.rs`](../crates/fgit-forge/src/event/principal_token.rs);
the sender must sort them rather than relying on normalization by the node.
For example, `["read", "receive"]` is ordered correctly. There is no secret or
digest in this body.

### `revoke_account_token`

`RevokeAccountTokenIntent` encodes these fields in exactly this order:

| Field | Size | Meaning |
| --- | --- | --- |
| `actor` | 16 bytes | Nonzero requesting principal |
| `account_number` | 8 bytes | Positive account number owning the token |
| `token_number` | 8 bytes | Positive existing token aggregate number |
| `expected_version` | 8 bytes | Exact positive token version |
| `reason` | `string` | Canonical revocation reason; empty is allowed |

The fixed part, including the reason's two-byte length, is 42 bytes. Revocation
does not accept or need the minting-key fingerprint. It returns no credential.

### `create_agent_credential`

`CreateAgentCredentialIntent` encodes these fields in exactly this order:

| Field | Size | Meaning |
| --- | --- | --- |
| `actor` | 16 bytes | Nonzero requesting principal; must be the canonical account's sponsor principal |
| `account_number` | 8 bytes | Positive existing sponsor account number |
| `agent_principal` | 16 bytes | Nonzero agent principal, distinct from the sponsor |
| `expected_incarnation` | 16 bytes | Nonzero canonical repository incarnation ID; must equal the node's current incarnation |
| `issued_at` | 8 bytes | Positive Unix epoch seconds for the grant |
| `expires_at` | 8 bytes | Grant expiry, strictly after `issued_at` and no more than 30 days later |
| `operations` | 4 bytes | Nonzero `u32` bitmask from the existing 22-operation vocabulary below |
| `has_source_scope` | 1 byte | Exactly `0` or `1`; must agree with the requested operations |
| `source_ref_scope` | `string`, only for tag `1` | Canonically ordered finite reference selectors |
| `source_path_count` | 2 bytes, only for tag `1` | Positive count of native-byte path prefixes, at most 64 |
| `source_path_prefixes` | Repeated `u16` byte length plus that many raw bytes, only for tag `1` | Canonically ordered, unique native path prefixes |
| `credential_key_id` | 32 bytes | Nonzero public commitment to the configured minting key |

An unscoped body is exactly 109 bytes. A scoped body adds four bytes for the
ref-text length and path count, the ref text, and two length bytes plus payload
for each path. The entire body is still limited to 2,048 bytes. Path prefixes
are **raw native bytes**, not UTF-8 strings, JSON escapes, or hexadecimal text;
non-UTF-8 path bytes retain their exact meaning.

The body has no expected aggregate version: the node derives a fresh credential
ID from the minted token and admits a new credential stream. It also has no
credential ID, chosen digest, sponsor-kind field, tenant/repository override,
or grant root. Tenant and repository come from the authenticated outer frame
and node; the expected incarnation is checked against canonical configuration.

The `operations` field preserves every existing operation bit. Each permission
is independent; a write bit does not imply its corresponding read bit. Zero
and unknown bits refuse the request.

| Bit | Canonical constant | Bit | Canonical constant |
| --- | --- | --- | --- |
| 0 | `ISSUES_READ` | 11 | `MILESTONES_WRITE` |
| 1 | `ISSUES_WRITE` | 12 | `SOURCE_PUBLISH` |
| 2 | `PULLS_READ` | 13 | `SOURCE_VERIFIED_READ` |
| 3 | `PULLS_WRITE` | 14 | `PULLS_DIFF_READ` |
| 4 | `DISCUSSIONS_READ` | 15 | `PULLS_FEEDBACK_READ` |
| 5 | `DISCUSSIONS_WRITE` | 16 | `SOURCE_BRANCH_CREATE` |
| 6 | `OUTCOMES_READ` | 17 | `PULLS_CHECK_EVIDENCE_READ` |
| 7 | `SOURCE_READ` | 18 | `RELEASES_READ` |
| 8 | `SOURCE_HISTORY_READ` | 19 | `RELEASES_WRITE` |
| 9 | `SOURCE_CANDIDATES` | 20 | `ATTACHMENTS_READ` |
| 10 | `MILESTONES_READ` | 21 | `ATTACHMENTS_WRITE` |

The source of truth is
[`event/agent_credential.rs`](../crates/fgit-forge/src/event/agent_credential.rs).
The known mask is `(1 << 22) - 1`; the transport does not narrow it to metadata
operations or to the legacy 16-bit subset. Existing canonical action encodings
remain unchanged; `AgentCredentialAction::issuance` selects the appropriate
canonical action for the grant.

#### Exact source ceiling

`has_source_scope` must be `1` if and only if `SOURCE_PUBLISH` or
`SOURCE_BRANCH_CREATE` is set. Those operations require the immutable
`SourcePublicationScope`; other operation combinations must use tag `0`.

The reference text is a comma-separated, lexicographically sorted, unique
list of `exact:<lowercase-hex-native-ref>` and/or
`prefix:<lowercase-hex-native-namespace>` selectors. An exact selector names
a valid full `refs/...` reference. A prefix selector ends in a slash and names
a valid namespace root. `all`, `none`, an empty string, malformed selectors,
and noncanonical order refuse. For example,
`exact:726566732f68656164732f6167656e74` selects exactly `refs/heads/agent`.
The existing `RefWriteScope` bounds of 64 selectors and 4,096 total decoded
reference bytes also apply, subject to the smaller transport body limit.

Path prefixes must be sorted by their raw bytes with no duplicates. Matching
is by path component: `src` allows `src` and `src/lib.rs`, but not
`src-other/lib.rs`. A single zero-length prefix explicitly permits the whole
tree; it cannot be combined with another prefix. NUL bytes, empty path
components, `.` or `..` components, and case-insensitive `.git` components
refuse. The canonical domain allows at most 64 prefixes and 4,096 total path
bytes; this channel's 2,048-byte body bound remains stricter. These rules come
from
[`agent_credential/source_scope.rs`](../crates/fgit-forge/src/event/agent_credential/source_scope.rs).

The ceiling constrains the existing native publication and branch-creation
paths. It does not authorize arbitrary Git push, force updates, review
decisions, merges, or administration. All ordinary policy, predecessor,
visibility, and current credential checks still apply, and the host must
establish and enforce its sponsored `IntentRun` before acting.

### `revoke_agent_credential` (unchanged)

The original `RevokeAgentCredentialIntent` remains exactly 56 bytes:
`actor[16] || credential_id[32] || expected_version:u64`, with a nonzero
credential ID and positive exact version. It carries no account number,
minting-key ID, secret, or replacement scope. The node reads the original
canonical grant and source ceiling and retains them in the revocation event.
It returns no credential and does not require the minting key.

## Bounds and canonical validation

The transport retains the existing hard limits:

| Item | Limit |
| --- | --- |
| Unsigned canonical message | 4,096 bytes |
| Signed frame | 4,160 bytes, including the 64-byte Ed25519 signature |
| Any account/session/PAT/agent-creation intent body | 2,048 bytes |
| Message validity window | 1 through 300 seconds, half-open `[issued_at, expires_at)` |
| Sender key ID and intent-kind names | 64 bytes each, restricted to the channel's ASCII identifier grammar |

The channel reuses `AccountCommand::proposed_event()`,
`PrincipalTokenCommand::proposed_event()`, and the canonical agent grant/event
validators for field validation. The
sources of truth are
[`event/account.rs`](../crates/fgit-forge/src/event/account.rs) and
[`event/principal_token.rs`](../crates/fgit-forge/src/event/principal_token.rs),
plus the agent-credential sources linked above.
Its existing constraints include positive account, session, and SSH-key IDs;
a nonzero created principal; validated Ed25519 public keys; and these UTF-8 byte
limits:

| Field | Maximum bytes |
| --- | --- |
| External provider | 64 |
| Login, session label, SSH-key label, or PAT label | 128 |
| Email | 254 |
| Handle | 64 |
| Termination, removal, or PAT revocation reason | 256 |
| PAT ref-scope text | 2,048, also constrained by the total 2,048-byte body limit |

The account validator also enforces each field's existing grammar, including
control-character restrictions. A two-byte wire length is not permission to
exceed the narrower domain limit. PAT ref-scope field validation bounds its
text and rejects control characters; the consuming credential authorizer
interprets its ref-write rules. Account transitions retain the existing
128-active-SSH-key bound. Sessions have a maximum seven-day lifetime and the
canonical bound of 128 unexpired, unrevoked sessions counted at the proposed
session's `issued_at`. Duplicate session IDs and secret digests are refused.
PAT admission also rejects duplicate secret digests, including revoked tokens.
These operations use the same records and validators as the ordinary APIs.

Agent grants have a maximum 30-day lifetime. The canonical registry retains
its existing 256-credential bound, including historical revoked records.
Where an active-agent cap is configured, admission counts that sponsor's
canonical, non-revoked credentials whose expiry is after the **current node
host time**, on the deciding basis, before allowing one more. A future-dated
new grant cannot move this cutoff forward to exclude still-unexpired grants.
The node supplies the host clock; only clockless generic projections use the
proposed issuance time as a fallback. A concurrent publication causes this check to run again
on the new basis; a cached usage counter is never the deciding count. An
exceeded cap refuses with `QuotaExceeded`; a configured quota-store failure
is unavailable rather than permission to issue. With no capacity store
configured, the existing unconfigured-cap behavior remains.

Revocation retains its ordinary actor and administrator checks while remaining
available when the sponsor is read-only, closing, deleted, or at capacity.
Successful issuance and revocation refresh the derived usage counter on a
best-effort basis after canonical commit. Failure to refresh that projection
does not hide or undo a committed result, consume a second sequence, or mint
another secret.

## Minting-key preparation

`--plane-credential-key-file` loads exactly 100 bytes:

1. A 35-byte header: ASCII `frankengit-plane-credential-key-v1` followed by LF.
2. Exactly 64 lowercase hexadecimal digits encoding a nonzero 32-byte secret
   seed, followed by LF.

No BOM, carriage return, spaces, comments, or extra newline is accepted. On
Unix the loader requires a regular, non-symlink file with one hard link and no
group/world permission bits. It checks file identity and changes during the
bounded read. Non-Unix loading fails closed. A mode-`0600` file in an existing
private directory owned by the node's service account satisfies the intended
deployment contract.

Run this once as that service account, replacing the path with the intended
location in its private directory. It refuses to overwrite an existing file,
uses operating-system randomness, and prints only the public fingerprint:

```sh
python3 - /srv/frankengit/private/plane-credential.key <<'PY'
import hashlib
import os
import secrets
import sys

seed = secrets.token_bytes(32)
while seed == bytes(32):
    seed = secrets.token_bytes(32)
payload = b"frankengit-plane-credential-key-v1\n" + seed.hex().encode("ascii") + b"\n"
assert len(payload) == 100
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
fd = os.open(sys.argv[1], flags, 0o600)
with os.fdopen(fd, "wb") as output:
    output.write(payload)
    output.flush()
    os.fsync(output.fileno())
key_id = hashlib.sha256(b"frankengit/plane-credential/key-id/v1\0" + seed).hexdigest()
print("credential_key_id=" + key_id)
PY
```

Keep this seed private to `fg`; give the plane only the printed fingerprint.
Decode its 64 hexadecimal characters into 32 raw bytes for the
`credential_key_id` body field. The commitment is exactly
`SHA256(b"frankengit/plane-credential/key-id/v1\0" || seed)`, where `\0` is one
NUL byte. The public test seed consisting of 32 bytes of `0x71` produces
`43c9e85565d1ea5c1f263a8234f3df38c2cf147a8b54c2e09b7211d5e47ea4e6`;
that seed is a test vector, not deployment entropy. The vector is pinned in
[`credential_key.rs`](../crates/fgit-node/src/plane_channel/credential_key.rs).

Add the two paths to the existing `fg serve-http` invocation:

```text
--plane-keys-file /srv/frankengit/private/plane-keys
--plane-credential-key-file /srv/frankengit/private/plane-credential.key
```

Retain the same seed across restart and unfinished retries. Sender signing-key
rotation and minting-key replacement are independent operations. Replacing the
minting seed changes the public fingerprint; a pending intent naming the old
fingerprint refuses with `credential_key_mismatch` instead of deriving a
different credential for that request. The configuration selects one minting
key, not a key ring, so replacement must account for unfinished old-key
requests. Replacing it does not revoke already committed credentials: their
canonical digests remain valid until expiry or canonical revocation.

### Stable minting for an exact retry

The candidate token is derived as follows, using raw fixed-width tenant,
repository, and canonical repository-incarnation IDs and the exact received
signed-frame digest:

```text
prefix = "fg_ses_" for a session, "fg_pat_" for a PAT, or "fgagent_" for an agent
message_sha256 = SHA256(full_signed_frame)
material = b"frankengit/plane-credential/mint/v1\0"
           || tenant_id[16] || repository_id[16]
           || canonical_repository_incarnation_id[16]
           || message_sha256[32] || ASCII(prefix)
token = prefix || lowercase_hex(HMAC_SHA256(seed, material))
canonical_digest = SHA256(ASCII(token))
```

The final prefix is seven bytes for sessions and PATs, eight bytes for agents.
It has no length prefix or terminator. The agent credential ID is the same
32-byte SHA-256 digest of the complete `fgagent_...` token; its response spelling
is 64 lowercase hexadecimal characters. The plane does not choose this ID.

The same authenticated frame and seed therefore reproduce the same candidate
after an interrupted, already-sealed attempt. A different sender, sequence,
body, signed validity window, signature, repository incarnation, or credential
kind changes the derivation context. Determinism does not grant permission to
issue: the
ordinary canonical admission path must still accept and publish the command.
Only `canonical_digest` enters the account or token event; agent credentials
use it as their canonical credential ID. The raw token is not
stored in canonical state or included in audit/Debug output.

## Successful credential response

Successful admission returns HTTP `200` with schema
`frankengit.plane-channel.v1`, `outcome: "accepted"`, and the usual fields
`key_id`, `sequence`, `intent_kind`, `message_sha256`, `staged_bytes`, `tx_id`,
and `idempotency_key`. Here `message_sha256` hashes the **full signed frame**;
it is not the intent-body digest. These operations have `staged_bytes: 0`.

Session, PAT, or agent creation adds a `credential` object after canonical commit.
The token strings below are placeholders for the returned 64 lowercase hex
digits; numbers are illustrative:

```json
{
  "kind": "account_session",
  "account_number": 7,
  "principal_id": "11111111111111111111111111111111",
  "session_id": 9,
  "issued_at": 1750000000,
  "expires_at": 1750003600,
  "token": "fg_ses_<64 lowercase hex digits>"
}
```

```json
{
  "kind": "personal_access_token",
  "account_number": 7,
  "principal_id": "11111111111111111111111111111111",
  "token_number": 13,
  "expires_at": null,
  "token": "fg_pat_<64 lowercase hex digits>"
}
```

```json
{
  "kind": "agent_credential",
  "account_number": 7,
  "principal_id": "11111111111111111111111111111111",
  "agent_principal_id": "22222222222222222222222222222222",
  "credential_id": "<64 lowercase hex digest characters>",
  "issued_at": 1750000000,
  "expires_at": 1750003600,
  "token": "fgagent_<64 lowercase hex digits>"
}
```

For agent responses, `principal_id` identifies the sponsoring account's
principal and `agent_principal_id` identifies the agent that will act. They
are deliberately distinct. Preserve the returned `credential_id` for
revocation and grant inspection.

Read the one-time secret from `credential.token` and handle it as a credential,
without logging or caching the response. The HTTP response carries
`Cache-Control: no-store`; Rust receipt Debug output redacts the token. A
revocation or other non-issuing operation omits `credential` entirely.

The session can authenticate the existing account self-management API, for
example `GET <repository-route>/api/v1/account` with
`Authorization: Bearer fg_ses_...`. A session is not a Git transport PAT. A PAT
can authenticate the existing canonical token path using a Bearer header or a
Git Basic-auth password, subject to its scopes, ref ceiling, expiry, canonical
account state, repository access, and the listener's enabled endpoints. The
signed-plane response does not set a browser cookie.

An agent token uses the existing sponsored-agent authentication path. Its
operation mask and immutable source ceiling remain in canonical state, so
the returned bearer cannot widen its own authority. The host must still
construct the sponsored `IntentRun` for requested work, recheck live
revocation and incarnation, and enforce the existing route and operation
profile. Issuance alone does not create a run or grant generic Git access.

## Publication, refusal, and retry

The sender high-water stream and the account, token, or agent-credential stream
are prepared together from one selected repository authority head. Admission publishes both through the
same RCR/CAS transition. The idempotency identity is derived from the signed
sender key ID, sequence, and **intent-body digest**, available to callers through
`derive_plane_idempotency_key(key_id, sequence, intent_body)`. The sealed
transaction additionally binds the full frame and proposed canonical event.

A refused account, token, or agent-credential transition does not advance its
stream, repository authority head, or sender high-water mark. A sender may correct the command and
use the same sequence while the signed validity window permits it. For
example, an expected-version conflict can be corrected after reading the
current account version.

Interruption before authority publication likewise leaves the sequence
available. Retrying the **exact same signed frame**, while its outer validity
window remains open, can publish the change once. For issuance, the configured
private key must also be unchanged. Re-signing a different validity window is
not an exact retry: it changes the frame digest and candidate token and can
conflict with an already sealed request. Recover the prior outcome before
forming a replacement operation.

After a successful publication, replay and reorder checks use the durable
high-water mark, including after restart. A sender that loses the response
should use ordinary transaction recovery with the returned or deterministically
derived idempotency identity to learn the existing outcome. Recovery identifies
the committed decision; it does not return a credential secret. Replaying a
committed sequence returns a refusal, creates no second credential, and never
re-discloses the first secret, even though the minter could derive its candidate.
If issuance committed but its secret response was lost, revoke that session or
token using its known identifier and create a replacement with a new identifier
and a later sender sequence. The caller cannot retrieve a lost secret from
canonical state.

For an agent credential, the request did not supply the credential ID. If its
successful response was lost, recover the committed ID from the canonical
agent registry or committed event, revoke that ID, and submit a new issuance
with a later sequence. A new signed issuance produces a new credential ID;
retrying the old committed frame cannot disclose the lost bearer.

Missing minting-key configuration returns `credential_key_unavailable` (HTTP
`503`); an unreadable or malformed configured file returns `channel_unavailable`
(`503`); a fingerprint mismatch returns `credential_key_mismatch` (`409`).
These failures do not publish a credential or consume the sequence. Capability
denial is `intent_kind_not_granted` (`403`), and canonical domain/policy refusal
is `intent_refused` (`409`). No refusal includes a secret.

Ending an individual session makes that token fail its next canonical
authentication check. Ending all sessions does the same for every active
session on that account. PAT revocation likewise takes effect on the next
canonical token authentication. Removing an SSH key changes the canonical
account state consumed by the live SSH authorizer.
Agent revocation retains the full original grant and source ceiling, prevents
new authentication, and prevents an already authenticated agent from publishing
new work when canonical admission rechecks its credential.

## Verification coverage

[`account_tests.rs`](../crates/fgit-node/src/plane_channel/account_tests.rs)
covers:

- Independent wire bytes, every supported operation and identity kind,
  truncation, extra bytes, invalid UTF-8, domain limits, and refusal of
  caller-selected session-secret digests.
- Sender intent grants before malformed account-body parsing.
- A signed account lifecycle compared with ordinary canonical account
  admission, with real persisted nodes in both SHA-1 and SHA-256 object formats.
- Duplicate identities, duplicate SSH keys, expected-version conflicts, and
  corrected commands reusing an unconsumed sequence.
- Interruption before publication, restart, transaction recovery, and durable
  replay and reorder refusal without duplicate account effects.
- Administrator, owner, and stranger policy decisions at the signed boundary,
  and refusal of an agent principal presented as an operator.

The new
[`credentials.rs`](../crates/fgit-node/src/plane_channel/credentials.rs) codec
tests cover independent wire bytes for all three credential intents, all
truncated prefixes, trailing digest data, zero identifiers and key commitments,
UTF-8 and field bounds, scope order/uniqueness/count, expiry tags, and the exact
2,048/2,049-byte boundary.

[`credential_key.rs`](../crates/fgit-node/src/plane_channel/credential_key.rs)
contains independent SHA-256/HMAC vectors, derivation-context separation,
restart stability, private-file checks, and key-mismatch checks.
[`credential_tests.rs`](../crates/fgit-node/src/plane_channel/credential_tests.rs)
exercises real persisted nodes in both Git object formats: successful session
and PAT authentication, revocation, missing/mismatched minting keys,
capabilities, owner/admin/stranger policy, forbidden owner scopes, quota and
lifecycle refusal, replay after restart, and interruption followed by an exact
retry with one canonical effect. These tests also exercise token lifecycle
checks through ordinary admission without relying on the account wrapper.

[`agent_issuance.rs`](../crates/fgit-node/src/plane_channel/agent_issuance.rs)
adds independent scoped and unscoped wire vectors, exact operation-bit
preservation, native path bytes, ordering and bounds, required source ceilings,
and refusal of caller-supplied secret data.
[`agent_issuance_tests.rs`](../crates/fgit-node/src/plane_channel/agent_issuance_tests.rs)
exercises persisted issuance in both Git object formats, real agent metadata
work, live revocation of in-flight work, sponsor/admin/incarnation refusal,
account lifecycle, replay after restart, canonical source-ceiling checks, and
capacity refusal with permitted twins. The implementation reuses the ordinary
agent-credential validator rather than creating a separate plane authority.

This native intent surface does not complete the hosted account-settings
product flow, signup/sign-in and cookies in `.27`, SSO, or the broader browser
and Git transport acceptance matrix. The existence of these tests does not
claim a particular build or deployment has passed them; verification remains
bound to the revision actually tested.
