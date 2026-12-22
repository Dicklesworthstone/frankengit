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
frankengit init "$STORAGE" "$TENANT" "$REPOSITORY" sha256 --root-layout ref-merkle-v2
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

## Independently verify retained bytes with `fg verify-ref`

Retain the independently trusted expected head, the exact requested ref
bytes and the complete canonical envelope. For MCP, concatenate and decode
`proof_hex_chunks` in order, enforce the declared bounds and check the
transport checksum. The checksum alone is not a proof.

The offline command verifies a retained HTTP envelope, or the original binary
envelope reconstructed from MCP chunks:

```sh
frankengit verify-ref --input retained-ref-proof.bin \
  --trusted-head "$TRUSTED_HEAD" --ref refs/heads/main

frankengit --timeout-secs 10 verify-ref --input retained-ref-proof.bin \
  --trusted-head "$TRUSTED_HEAD" --ref-hex 726566732f68656164732f6d61696e
```

Supply `TRUSTED_HEAD` independently; do not copy a response's head into that
variable and treat the copy as authentication. The command requires exactly
one of `--ref` and `--ref-hex`. Hex accepts lowercase complete byte pairs,
including raw non-UTF-8 ref names. It takes only a regular canonical proof
file and performs no network access or repository writes. Unknown, duplicate,
missing or conflicting options refuse. An input symlink, directory or device
refuses, and the shared bounded-file reader checks file identity and size
around the read.

All frame, independent head, exact query, selected configuration, Merkle and
native object-domain checks finish before a success record reaches stdout.
Success emits one JSON record with `type: "verified_ref"`, `verified: true`,
the exact `source_head`, `repository_id`, `object_format` and `ref_hex`.
`exists: true` carries the native tip in `object_id`; `exists: false` carries
JSON null and means a complete absence proof was verified. Raw names remain
hex in output. Annotated tags retain their direct tag-object IDs.

The record reports `read_only: true` and `freshness_verified: false`. Exit 0
means verification succeeded and the record was written and flushed. Exit 2
reports a typed JSON error on stderr. A malformed, mismatched or incomplete
proof produces no success output. An output failure after verification reports
`verified: true` and `output_state: "partial_or_unwritten"`; that error does
not retract verification or claim that a complete record reached its consumer.

The strict offline profile bounds the complete input to 262,144 bytes, every
queried or witness ref to 1,024 bytes, and each Merkle witness path to 64
siblings. Canonical decoding caps its whole payload and byte strings at the
complete-frame limit, collection counts at 4,096 and nesting depth at 16.
After bounded decoding, ref and rule fields receive their smaller semantic
bounds. Retained schema-1 configuration evidence has at most 4,096 rules,
at most 4,096 bytes per rule, and must fit the complete-frame bound. Over-limit input refuses;
there is no truncation or relaxed-verification retry. Cancellation/deadline
checks surround the finite decode, encode, hash and verification stages and
guard output.

Retained V1 ref-layout evidence can verify under its exact original meaning,
as can the authenticated-HEAD V2 layouts. A repository moving forward or
changing current permission does not invalidate an old cryptographic fact.
Offline success does not establish that the proof is fresh or that the caller
currently has permission to request a new one.

### Native embedding

`fgit_verified_read::reference::decode_verified_ref_envelope(bytes)` applies
the same strict profile without trusting the decoded answer. Pass the result
to `verify_ref_against_head(expected_head, reference, envelope)`, or its
`verify_ref_against_head_while` variant with a caller-owned liveness probe.
The helper first binds the carried head body to the independently supplied
head ID and the answer to the exact requested name, then uses the existing
configuration-bound verifier. Non-ref answers refuse even when a generic
envelope verifier could validate them. Native object domains are checked for
both membership tips and absence neighbours.

The returned `VerifiedRef` contains the checked head, repository, format,
borrowed exact ref and optional native tip. Embeddings can additionally match
their independently retained repository/format expectations before using it.
The existing general `verify_envelope` API and canonical bytes are unchanged.

The existing `fg verify-read` command verifies the separate complete-blob
proof format. Use `fg verify-ref` for these standalone ref envelopes.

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

The offline adapter is `crates/fgit-cli/src/verify_ref.rs`; its shared strict
verifier lives in `crates/fgit-verified-read/src/reference.rs` and has no node,
storage or runtime dependency. Independent tests in
`crates/fgit-verified-read/tests/reference.rs` and the CLI's `verify_ref/tests.rs`
cover exact pin/name binding, both native formats, retained layouts and exact
configuration versions, valid non-ref rejection, tampering, bounded inputs,
cancellation and output failures.
