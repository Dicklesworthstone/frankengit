# Account operations over the signed plane channel

The signed plane channel accepts account creation, attribution updates, session
creation and termination, personal access token (PAT) creation and revocation,
and SSH key changes through the node's ordinary canonical commands. A successful
operation publishes the account or token transition and the sender's sequence
high-water mark in **one repository authority publication**. A transport
acknowledgement therefore refers to the same durable decision as the change.

For credential creation, `fg` generates the secret and returns it only after
confirming canonical publication. The plane supplies neither a secret nor a
chosen secret digest. The request types `StartAccountSessionIntent` and
`CreateAccountTokenIntent` implement this boundary; the generic
`AccountPlaneIntent` codec continues to refuse `AccountAction::StartSession`.

This implements the account/session/PAT portion of `frankengit-epic-zy8q.68`.
Signed-plane agent-credential creation remains follow-up work. The existing
`revoke_agent_credential` operation retains its original body and behavior.
Hosted signup and sign-in, OAuth/email flows, and browser cookie handling in
`.27` remain separate work; issuing a canonical session does not implement
those browser flows.

## Deployment and authorization

[ADR-0018](ADR-0018-PRODUCT-PLANE-PROFILE.md) places account settings in the product
plane and keeps canonical authority in the core. Send a signed frame to
`POST <repository-route>/api/v1/plane/intent`, using the existing
`application/vnd.frankengit.plane-message.v1` media type and DSSE payload type.
The listener uses the operator's `--plane-keys-file` configuration; the signed
channel is intended for the loopback product-plane boundary. Grant each pinned
plane key only the intent kinds its sender needs.

Session and PAT creation additionally require
`--plane-credential-key-file <private-file>`. This flag requires
`--plane-keys-file`; its seed is a separate, node-owned secret, independent of
the plane's Ed25519 signing keys. Session termination, PAT revocation, and the
other non-secret operations do not load or require this minting key. See
[Minting-key preparation](#minting-key-preparation) for the exact format.

The pinned key file's final column is the comma-separated capability list.
Include `start_account_session`, `create_account_token`, and/or
`revoke_account_token` only for senders authorized to request those operations.
Each is an independent capability; granting session creation does not grant
PAT creation or revocation. A key's validity window, signature, and intent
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

Serialize sends for each `key_id`. Sequence numbers are positive and strictly
increasing for that sender. Equality with the persisted high-water mark is a
replay; a lower number is reordered. Gaps are allowed, but the channel does not
queue or reorder messages on behalf of the sender.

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

Attribution updates change the display login, not an external identity's
provider or numeric ID. Two distinct external identities can share a login.
Account creation still rejects duplicate canonical identities or principals.
SSH key uniqueness includes historical registrations: removing a key does not
make it available to a different account.

## Version 1 body encoding

The outer signed frame remains the version 1 format documented in
[`plane_channel.rs`](../crates/fgit-node/src/plane_channel.rs). This document
defines `intent_body` for the nine account/session/PAT kinds. None of these
operations consumes a staged file; including one refuses the request.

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

## Bounds and canonical validation

The transport retains the existing hard limits:

| Item | Limit |
| --- | --- |
| Unsigned canonical message | 4,096 bytes |
| Signed frame | 4,160 bytes, including the 64-byte Ed25519 signature |
| Any account/session/PAT intent body | 2,048 bytes |
| Message validity window | 1 through 300 seconds, half-open `[issued_at, expires_at)` |
| Sender key ID and intent-kind names | 64 bytes each, restricted to the channel's ASCII identifier grammar |

The channel reuses `AccountCommand::proposed_event()` and
`PrincipalTokenCommand::proposed_event()` for canonical field validation. The
sources of truth are
[`event/account.rs`](../crates/fgit-forge/src/event/account.rs) and
[`event/principal_token.rs`](../crates/fgit-forge/src/event/principal_token.rs).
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
prefix = "fg_ses_" for a session, or "fg_pat_" for a PAT
message_sha256 = SHA256(full_signed_frame)
material = b"frankengit/plane-credential/mint/v1\0"
           || tenant_id[16] || repository_id[16]
           || canonical_repository_incarnation_id[16]
           || message_sha256[32] || prefix[7]
token = prefix || lowercase_hex(HMAC_SHA256(seed, material))
canonical_digest = SHA256(ASCII(token))
```

The same authenticated frame and seed therefore reproduce the same candidate
after an interrupted, already-sealed attempt. A different sender, sequence,
body, signed validity window, signature, repository incarnation, or credential
kind changes the derivation context. Determinism does not grant permission to
issue: the
ordinary canonical admission path must still accept and publish the command.
Only `canonical_digest` enters the account or token event. The raw token is not
stored in canonical state or included in audit/Debug output.

## Successful credential response

Successful admission returns HTTP `200` with schema
`frankengit.plane-channel.v1`, `outcome: "accepted"`, and the usual fields
`key_id`, `sequence`, `intent_kind`, `message_sha256`, `staged_bytes`, `tx_id`,
and `idempotency_key`. Here `message_sha256` hashes the **full signed frame**;
it is not the intent-body digest. These operations have `staged_bytes: 0`.

Session or PAT creation adds a `credential` object after canonical commit.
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

## Publication, refusal, and retry

The sender high-water stream and the account or token stream are prepared together from
one selected repository authority head. Admission publishes both through the
same RCR/CAS transition. The idempotency identity is derived from the signed
sender key ID, sequence, and **intent-body digest**, available to callers through
`derive_plane_idempotency_key(key_id, sequence, intent_body)`. The sealed
transaction additionally binds the full frame and proposed canonical event.

A refused account or token transition does not advance its stream, repository
authority head, or sender high-water mark. A sender may correct the command and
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

This coverage does not complete agent-credential creation in `.68`, hosted
signup/sign-in and cookies in `.27`, SSO, or the broader browser and Git
transport acceptance matrix.
