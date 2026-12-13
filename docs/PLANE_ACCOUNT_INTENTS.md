# Account operations over the signed plane channel

The signed plane channel accepts account creation, attribution updates, session
termination, and SSH key changes through the same account commands used by the
node's ordinary account API. A successful operation publishes the account
transition and the sender's sequence high-water mark in **one repository
authority publication**. A transport acknowledgement therefore refers to the
same durable decision as the account change.

This is the first functional increment of `frankengit-epic-zy8q.68`. The six
operations below do not mint a secret. Session creation, PAT creation and
revocation, and agent-credential creation remain follow-up work for that bead.
The existing `revoke_agent_credential` operation retains its original body and
behavior. Do not pass a caller-selected session-secret digest through the
generic account-intent codec: `AccountAction::StartSession` is deliberately not
one of these six operations.

## Deployment and authorization

[ADR-0018](ADR-0018-PRODUCT-PLANE-PROFILE.md) places account settings in the product
plane and keeps canonical authority in the core. Send a signed frame to
`POST <repository-route>/api/v1/plane/intent`, using the existing
`application/vnd.frankengit.plane-message.v1` media type and DSSE payload type.
The listener uses the operator's `--plane-keys-file` configuration; the signed
channel is intended for the loopback product-plane boundary. Grant each pinned
plane key only the intent kinds its sender needs.

A signature establishes the sender and its allowed intent kinds. It does not
bypass account policy. The `actor` in each account body goes through the ordinary
account admission path, including current repository protection, administrator
or account-owner permission, expected-version checks, identity uniqueness,
session state, and SSH key uniqueness. A registered agent principal cannot be
presented as a privileged operator through this transport.

Serialize sends for each `key_id`. Sequence numbers are positive and strictly
increasing for that sender. Equality with the persisted high-water mark is a
replay; a lower number is reordered. Gaps are allowed, but the channel does not
queue or reorder messages on behalf of the sender.

## Supported operations

| Intent kind | Canonical account action | Expected version |
| --- | --- | --- |
| `create_account` | `AccountAction::Create` | `0`, meaning `NewStream` |
| `update_account_attribution` | `AccountAction::UpdateAttribution` | Current positive account version |
| `end_account_session` | `AccountAction::EndSession` | Current positive account version |
| `end_all_account_sessions` | `AccountAction::EndAllSessions` | Current positive account version |
| `add_account_ssh_key` | `AccountAction::AddSshKey` | Current positive account version |
| `remove_account_ssh_key` | `AccountAction::RemoveSshKey` | Current positive account version |

Attribution updates change the display login, not an external identity's
provider or numeric ID. Two distinct external identities can share a login.
Account creation still rejects duplicate canonical identities or principals.
SSH key uniqueness includes historical registrations: removing a key does not
make it available to a different account.

## Version 1 account body

The outer signed frame remains the version 1 format documented in
[`plane_channel.rs`](../crates/fgit-node/src/plane_channel.rs). This document
defines only `intent_body` for the six account kinds.

All integers are unsigned and big-endian. Fixed byte arrays are copied exactly.
A `string` is a two-byte unsigned **byte length**, followed by exactly that many
UTF-8 bytes. No NUL terminator, alignment padding, normalization, or trailing
bytes are permitted.

Every account body begins with the following 32-byte header:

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

### Bounds and canonical validation

The transport retains the existing hard limits:

| Item | Limit |
| --- | --- |
| Unsigned canonical message | 4,096 bytes |
| Signed frame | 4,160 bytes, including the 64-byte Ed25519 signature |
| Account intent body | 2,048 bytes |
| Message validity window | 1 through 300 seconds, half-open `[issued_at, expires_at)` |
| Sender key ID and intent-kind names | 64 bytes each, restricted to the channel's ASCII identifier grammar |

The channel reuses `AccountCommand::proposed_event()` and its canonical action
validation; it does not introduce a second set of account rules. The source of truth is
[`event/account.rs`](../crates/fgit-forge/src/event/account.rs).
Its existing constraints include positive account, session, and SSH-key IDs;
a nonzero created principal; validated Ed25519 public keys; and these UTF-8 byte
limits:

| Field | Maximum bytes |
| --- | --- |
| External provider | 64 |
| Login or SSH-key label | 128 |
| Email | 254 |
| Handle | 64 |
| Termination or removal reason | 256 |

The account validator also enforces each field's existing grammar, including
control-character restrictions. A two-byte wire length is not permission to
exceed the narrower domain limit. Account transitions retain the existing
128-active-SSH-key bound. Session termination operates on the same session
records and lifecycle rules as the ordinary account API; this increment does
not introduce a separate session store.

## Publication, refusal, and retry

The sender high-water stream and the account stream are prepared together from
one selected repository authority head. Admission publishes both through the
same RCR/CAS transition and returns the existing plane receipt: sender key ID,
sequence, intent kind, body digest, transaction ID, and idempotency key.
The idempotency identity is derived from the signed sender, sequence,
and body digest.

A refused account transition does not advance the account stream, repository
authority head, or sender high-water mark. A sender may correct the command and
use the same sequence while the signed validity window permits it. For
example, an expected-version conflict can be corrected after reading the
current account version.

Interruption before authority publication likewise leaves the sequence
available. Retrying the same signed frame can publish the account change once.
After a successful publication, replay and reorder checks use the durable
high-water mark, including after restart. A sender that loses the response
should use ordinary transaction recovery with the returned or deterministically
derived idempotency identity to learn the existing outcome; replaying a sealed
sequence does not create a second account event.

Ending an individual session makes that token fail its next canonical
authentication check. Ending all sessions does the same for every active
session on that account. Removing an SSH key changes the canonical account
state consumed by the live SSH authorizer.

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

These checks exercise the codec and real node authority path. They do not
complete the remaining secret-issuance work in `.68`, hosted signup, SSO, or
the broader browser and Git transport acceptance matrix.
