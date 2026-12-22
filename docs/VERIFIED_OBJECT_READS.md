# Verified object membership and absence

FrankenGit can return a canonical V2 proof that one exact native Git object ID
is present in, or absent from, the cumulative admitted object set committed by
an independently selected repository authority head. The native node API,
HTTP endpoint, MCP tool, and offline verifier share this claim.

This feature requires the
`RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2`
configuration (layout code 6). The selected authority head identifies a
repository commit record that authenticates the cumulative object-closure
Merkle root. Genesis has its explicit empty-closure witness. Layouts 0, 1, 2,
4, and 5 cannot supply this claim and refuse; a read never migrates a repository
or substitutes an unproven result. New repositories select it with
`fg init --root-layout authority-object-merkle-v2`.

## What the proof establishes

The client selects all three inputs before accepting a response:

| Input | Required value |
| --- | --- |
| `object_format` | `sha1` or `sha256` |
| `object_id` | Exact lowercase native hexadecimal ID: 40 characters for SHA-1, 64 for SHA-256 |
| `expected_head` | Independently trusted repository authority-head ID, `alg:N:<digest>` |

An all-zero ID is a valid exact query. It does not ask the server to infer a
branch tip.

A successful proof authenticates the repository and Git hash domain, the
selected authority head, the requested ID, and its membership or absence.
For absence, the canonical proof authenticates an empty set or the ordered
neighbours surrounding the requested ID.

The committed set is cumulative: objects admitted by earlier commits remain
members after refs move or are removed. Membership does not establish current
reachability from any ref, the existence of a readable storage placement,
object type, object bytes, or permission to download those bytes. Absence says
that the ID is outside this selected committed set; it does not assert that no
quarantine, cache, unreferenced placement, or other repository contains it.

Head binding is separate from freshness. A retained proof may remain valid
under its original trusted head after the repository advances. The current
HTTP/native/MCP producer refuses a stale `expected_head`; the offline verifier
can still validate a retained older proof. Clients must obtain the head through
their own trusted selection procedure. Copying the head out of the proof being
checked does not establish independent trust.

## Complete repository visibility is required

This product profile permits only complete repository proof disclosure. Both
the selected canonical hidden-ref policy and the caller's additional
`RefVisibility` must contain **zero rules**. Every nonempty rule set refuses
every object query, including nonmatching rules and unhide-only rules.

Checking only whether an object is a current hidden ref tip is insufficient:
a hidden branch's trees and blobs, removed historical tips, and the neighbours
in an absence proof belong to the same cumulative set. Accordingly, policy
refusal happens before looking up membership or comparing the requested
head, object domain, or proof layout. These refusals return one unavailable
result. They do not assert absence.

The V2 proof also carries the selected repository commit record and exact
repository configuration witness. That commit record discloses repository,
sequence, parent-record, transaction, principal-snapshot, and policy-epoch
identifiers, plus commitment roots. It does not include Git payloads, raw ref
names, forge event text, actor names, or credential secrets. Complete
repository proof-read permission covers these witnesses and any ordered
absence neighbours. Future witness fields must preserve that disclosure
contract.

### Generic scoped verified reads

The lower-level `serve_current_verified_read_in` and
`serve_snapshot_verified_read_in` APIs also accept deny-only visibility scopes.
Their object answers keep the same cumulative-admission proof claim. An
unrestricted scope can prove retained objects after refs move or disappear,
without replaying Git objects or requiring readable local placements.

When any intersected policy contains rules, those generic APIs authorize
disclosure through the complete verified native graph beneath permitted refs.
Hidden-only tips, ancestors, trees and blobs are unavailable; a shared ancestor
remains eligible through a visible ref. Unknown IDs and undisclosed admitted
IDs receive the same refusal when the visible graph is incomplete relative to
the admitted set. Every neighbour in an absence witness passes the same gate.
Graph limits, unreadable metadata and cancellation refuse rather than
manufacturing absence. These checks apply to unproven object answers too.

Historical generic object queries keep their original head, refs and admitted
set, while intersecting their original policy with the caller's current deny
scope and the current canonical deny policy. A newly hidden ref cannot be
reopened by supplying its old receipt. A newly visible ref does not expand the
old snapshot's roots. This is a server disclosure check, not an additional
portable reachability claim in the envelope.

The standalone native/HTTP/MCP profile above continues to reject every
nonempty visibility policy before query, domain, head or layout comparisons.

## HTTP

With the source service enabled and a permitted credential:

```text
GET /<repository-route>/api/v1/source/verified-object?object_format=sha256&object_id=<64-lowercase-hex>&expected_head=alg:1:<trusted-head-digest>
Authorization: Bearer <credential>
```

The query requires exactly `object_format`, `object_id`, and
`expected_head`; duplicate, unknown, malformed, or missing selectors are
rejected. Only GET with no body is supported. Git-protocol/content-type
headers and an idempotency key are not accepted for this read.

HTTP authorization uses the existing repository `read` credential and source
service opt-in, or the explicit sponsored `source-verified-read` operation.
Ordinary sponsored `source-read` and `source-history-read` do not grant proof
reads. An explicit proof-read grant does not grant ordinary source content
reads or Git transport.

A successful response is:

```text
200 OK
Content-Type: application/vnd.frankengit.verified-read-v2
Cache-Control: no-store
Vary: Authorization
Content-Length: <complete canonical frame length>
```

The body is one complete `VerifiedReadEnvelopeV2`, at most 262,144 bytes.
The server checks both this ceiling and the connection's response budget
before writing a success header. It does not truncate a proof or downgrade to
JSON, a V1 envelope, or an unproven answer.

| HTTP status | Meaning |
| --- | --- |
| 400 | Invalid selectors, object domain, or request envelope |
| 401 / 403 | Credential, operation, or source-service gate refused |
| 404 | Complete repository disclosure is unavailable; no absence claim |
| 409 | Expected head moved or selected layout cannot produce the proof |
| 413 | Complete proof or original output allowance exceeded |
| 408 | Original connection/request deadline or cancellation refused |
| 503 | Selected authority, materialization, or proof construction unavailable |

The original connection deadline remains in force through selection,
materialization, verification, and encoding. Sponsored requests retain their
authenticated agent and sponsor, operation, current revocation check, request
deadline, and output allowance. Proof production publishes no transaction and
does not extend those allowances.

## MCP

`frankengit_source_verified_object` requires the same three selectors:

```json
{
  "object_format": "sha256",
  "object_id": "<64-lowercase-hex>",
  "expected_head": "alg:1:<independently-trusted-head-digest>"
}
```

The successful result has type `source_verified_object`, profile
`mcp-verified-object-v1`, and proof format
`frankengit/verified-read-envelope/v2`. The result retains the exact requested
ID for both `present: true` and `present: false`.
Repository namespace and source head are checked against the request and
authenticated node selection before success.

The canonical proof is carried in ordered `proof_hex_chunks` of at most
8,192 decoded bytes each, with decimal-string `proof_bytes` and `chunk_bytes`
counts and a lowercase hexadecimal `proof_sha256` digest of the complete frame.
Reassemble the chunks in order and verify the resulting canonical envelope
against the original trusted inputs. The JSON membership field alone is not
a portable proof. The frame ceiling is 256 KiB and the complete MCP result
ceiling is 1 MiB; original sponsored request budgets can be lower.

A restrictive policy returns `source_unavailable`, an unsupported layout
returns `verified_object_layout_unavailable`, and proof/result bounds return
`verified_object_proof_limit`. No failure returns a successful absence
claim or a partial proof.

## Offline verification

Save the binary HTTP response, or reconstruct the binary frame from MCP
chunks, and supply the original independent selection:

```sh
frankengit verify-object \
  --input object-proof.bin \
  --trusted-head 'alg:1:<trusted-head-digest>' \
  --oid 'sha256:<64-lowercase-hex>'
```

The verifier reads a bounded canonical V2 envelope and checks its exact
authority-head identity, repository/hash domain, query ID, object-answer
kind, closure witness, and Merkle proof. It accepts neither a different query
nor a valid ref/outcome proof as an object answer. Trailing bytes, malformed
framing, unsupported layouts, altered proofs, and overlarge inputs refuse.
Verification does not open or mutate a repository and needs no server.

Success prints a `verified_object` JSON result containing `source_head`,
`repository_id`, `object_format`, `object_id`, and `exists`, with
`membership_scope: "cumulative_admitted_closure"`, `read_only: true`, `freshness_verified: false`, and
`reachability_verified: false`. The optional top-level
`--timeout-secs` bounds local verification.

Library consumers use
`fgit_verified_read::object::verify_object_against_head_while`.
Its expected head and object ID must come from the consumer's selection,
and its liveness callback must represent that original operation's budget.

## Regression coverage

The implementation includes native and real TCP fixtures for SHA-1 and
SHA-256, commit/blob descendant membership, ordered absence, genesis,
canonical round trips, tampering, stale pins, wrong domains, cancellation,
unsupported layouts, persisted reopen, and unchanged authority generation.

Sponsored HTTP fixtures exercise proof-only scope and custody, expired and
revoked credentials, disabled source service, exact output limits, and the
original connection deadline. Hidden, nonmatching, and unhide-only canonical
rules all refuse; hidden descendants, absent IDs, wrong-domain IDs, and
stale/current pins receive indistinguishable policy responses.

Related implementation:
`crates/fgit-node/src/verified_reads/object.rs`,
`crates/fgit-node/src/smart_http/server/source/verified_object.rs`,
`crates/fgit-cli/src/mcp/backend/verified_object.rs`, and
`crates/fgit-verified-read/src/object.rs`.
