# Standalone verified ref reads

`frankengit_source_verified_ref` and the authenticated HTTP
`/api/v1/source/verified-ref` endpoint return a canonical proof that an exact
branch or tag name either has a particular native Git tip or is absent from
the selected ref state. A caller supplies an independently trusted authority
head and exact raw ref bytes. No file path or blob read is required.

The implementation reuses `fgit-verified-read::VerifiedReadEnvelope`, its v1
canonical codec and independent verifier. `OneNode::verified_ref_in` selects
one authenticated native basis, checks current disclosure policy and the
supplied head, and verifies the complete answer before the transport can
return it. This is the standalone ref transport slice of FG-037; it does not
introduce another authority root, a new proof format or a write operation.

## Enable access and select the ref layout

The existing source launch switch and authentication profiles apply. HTTP
requires `--allow-source` with a repository `read` credential, or an explicitly
issued canonical `source-verified-read` agent credential. MCP requires
`--allow-source`; trusted-local clients use the existing launch-bound source
ceiling, while sponsored clients additionally require the independent
`source-verified-read` operation.

A `source-read` or `source-history-read` agent grant alone does not authorize
proof disclosure. Sponsored requests retain the original agent, sponsor,
request deadline and output allowance. Current revocation and exact operation
authorization are checked for every request. See the existing
[HTTP source setup](HTTP_SOURCE_API.md#enable-source-access-deliberately) and
[MCP proof access](MCP_VERIFIED_BLOB_READS.md#enable-source-proof-access) for
credential and launch examples.

The repository's authenticated configuration must select a Merkle ref layout.
For a new repository, choose it explicitly:

```sh
fg init "$STORAGE" "$TENANT" "$REPOSITORY" sha256 --root-layout ref-merkle-v2
```

Native SHA-1 and SHA-256 object identities are preserved. Opening a legacy
repository does not migrate it or silently return an unproven answer. Live
proofs support the authenticated-HEAD V2 layouts; historical V1 proof
verification retains its original meaning. See
[Authenticated HEAD ref layouts](AUTHENTICATED_HEAD_REF_LAYOUT.md) for the
explicit recovery requirements of a historical V1 repository.

## Required independent coordinates

Both transports accept exactly these selectors:

| Selector | Meaning |
| --- | --- |
| `ref_hex` | Required exact full `refs/*` name encoded as lowercase hexadecimal; at most 1,024 decoded bytes. |
| `expected_head` | Required independently trusted algorithm-qualified repository authority-head ID, such as `alg:2:<64 lowercase hex digits>`. |

The ref is validated as a native `RefName`, with no Unicode normalization,
case folding, symbolic `HEAD` lookup or host-path interpretation. Raw non-UTF-8
ref bytes are supported. Duplicate fields, unknown fields, uppercase hex,
odd-length hex and invalid full refs refuse.

The selected current authority head must equal `expected_head`. Any head
movement refuses, even if the requested ref still has the same tip. The
response does not discover or replace the caller's pin. A Git commit ID is
not an authority-head ID: the authority head also authenticates the selected
repository configuration and ref state. Obtain that pin through a channel
the caller already trusts; the [blob proof guide](VERIFIED_BLOB_READS.md#obtain-a-trusted-head-separately)
describes the same trust requirement.

A membership answer identifies the ref's direct native tip. An annotated tag
therefore returns its tag-object ID; this endpoint does not peel the tag or
prove that an arbitrary object is present. A missing authorized name returns
a complete ordered non-membership witness.

## HTTP response

An illustrative request for `refs/heads/main` is:

```http
GET /repository/api/v1/source/verified-ref?ref_hex=726566732f68656164732f6d61696e&expected_head=alg:2:<trusted-head-digest> HTTP/1.1
Authorization: Bearer <authorized-credential>
```

Use the actual repository route from the service's listening record and
replace the illustrative pin through the caller's trusted channel. The
request is a body-free GET. The only query fields are `ref_hex` and
`expected_head`; path, caller-selected object IDs and historical mode are
not accepted.

Success is HTTP 200 with one complete canonical envelope and
`Content-Type: application/vnd.frankengit.verified-read`. The response is
bounded by both the 262,144-byte proof limit and the configured transport
output allowance before a success header is written. The server sends
`Cache-Control: no-store`, `Pragma: no-cache`, `Vary: Authorization` and
`X-Content-Type-Options: nosniff`.

The same success format represents inclusion and authorized absence. A
hidden queried name, or a missing name whose required witness would disclose
a hidden neighbour, receives the same HTTP 404 `not_found` refusal. No partial
proof or existence flag accompanies that refusal.

| Condition | HTTP outcome |
| --- | --- |
| Unsupported legacy ref layout | 409, `verified_ref_layout_unavailable`. |
| Current authority head differs from the supplied pin | Existing snapshot-moved conflict. |
| Hidden query or hidden required absence witness | 404, `not_found`. |
| Invalid selectors or request envelope | 400, typed input refusal. |
| Expired request custody or cancellation | Existing timeout response. |
| Complete proof exceeds the proof or output allowance | 413, with no success proof body. |

## MCP response

Call the new tool through the existing `fg-mcp` service:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "frankengit_source_verified_ref",
    "arguments": {
      "ref_hex": "726566732f68656164732f6d61696e",
      "expected_head": "alg:2:<independently-trusted-head-digest>"
    }
  }
}
```

The structured result has `type: "source_verified_ref"`,
`profile: "mcp-verified-ref-v1"` and
`proof_format: "frankengit/verified-read-envelope/v1"`. Its launch-bound
namespace fields identify tenant, repository, incarnation and native object
format. `snapshot_token` and `source_head` equal the supplied head.

| Field | Meaning |
| --- | --- |
| `ref_hex` | Exact requested raw ref bytes, independently matched against the answer. |
| `exists` | True for verified membership; false for verified authorized absence. |
| `object_id` | Native tip ID for membership; JSON null for absence. |
| `proof_hex_chunks` | Complete original canonical envelope in ordered lowercase-hex chunks of up to 8,192 decoded bytes. |
| `proof_bytes`, `chunk_bytes` | Exact decimal-string counters; `chunk_bytes` is `"8192"`. |
| `proof_sha256` | Transport checksum of the complete canonical bytes. |
| `complete`, `proof_complete` | Always true on success. |
| `server_verification_performed` | True; the server checked the exact head and requested ref before rendering. |
| `independent_verification_required` | True; the caller still owns its trust decision. |

The result is read-only and explicitly reports `repository_changed`,
`objects_staged`, `transaction_created`, `published` and
`approval_granted` as false. There is no partial-result mode. Complete proof
bytes are capped at 262,144 bytes, and the complete result is capped at
1,048,576 encoded bytes. These are transport limits checked after native
proof construction under its existing finite budgets; they are not a claim
about peak native memory or latency.

Hidden queries and hidden required witnesses share `source_unavailable`.
Head movement returns `source_snapshot_moved`, unsupported layouts return
`verified_ref_layout_unavailable`, and proof or output limits have typed
refusals. A narrower sponsored grant refuses before source selection; it
cannot fall back to a general source read.

## Independently verify retained bytes

Retain the independently trusted expected head, the exact requested ref
bytes and the complete canonical envelope. For MCP, concatenate and decode
`proof_hex_chunks` in order, enforce the declared bounds and check the
transport checksum. The checksum alone is not a proof.

An embedding using `fgit-verified-read` should:

1. Decode the complete canonical frame with
   `decode_verified_read_envelope(bytes, limits)` and bounded
   `fgit_codec::DecodeLimits`.
2. Compute `fgit_authority::authority_head_identity(envelope.head())` and
   compare it with the independently retained expected head. Check the
   expected repository namespace and native object format.
3. Match the answer's exact ref name against the retained requested bytes.
   A valid proof for another name does not answer this request.
4. Call `verify_envelope` with the independently authenticated head body as
   `PinnedAuthorityHead`. If the body came from this envelope, use it only
   after its identity matched the independent expected ID in step 2.
5. Release the membership tip or absence result only after all checks pass.

The existing `fg verify-read` command verifies the separate complete-blob
proof format. It does not consume these standalone ref envelopes; standalone
clients currently use the native verifier library.

## Disclosure and proof limits

Current canonical hidden-ref policy and any additional caller deny policy
must permit the queried name before proof construction. Ordered absence
proofs can reveal adjacent ref names and their tip IDs. The shared proof
owner checks every disclosed neighbour; an empty V2 ref-map witness also
checks any authenticated symbolic-HEAD target it reveals. If a required name
is hidden, the whole request refuses identically to a hidden queried ref.

A retained proof establishes inclusion or non-membership under its pinned
authority head. It does not prove that the head is the latest head, convey
current read permission, prove current policy, grant publication authority or
cover forge-position and object/outcome proof endpoints. Ref content and
proof-carried names remain untrusted data even after verification.

## Implementation and regression coverage

The native owner is `crates/fgit-node/src/verified_reads/reference.rs`; HTTP
and MCP adapt that owner without reimplementing Merkle verification. Registry
metadata and generated catalogs describe the same closed two-field request.

The regression suites cover native SHA-1 and SHA-256 repositories,
authenticated configuration versions, raw ref names, inclusion and boundary
absence, hidden neighbours and HEAD-only empty maps, retained-proof
verification, reopen and head movement, cancellation, HTTP bounds and
sponsored request custody, MCP scope filtering and protocol responses. See
`crates/fgit-node/tests/verified_ref.rs`,
`crates/fgit-node/tests/verified_ref_http.rs` and the corresponding HTTP/MCP
fixture test modules for executable cases.
