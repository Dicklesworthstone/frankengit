# Verify admitted object membership offline

`fg verify-object` verifies one saved canonical object-membership or authorized
absence envelope against an independently obtained authority-head commitment
and an exact typed Git object ID. It uses the same Rust V2 verifier as embedded
clients and does not open repository storage or contact a server.

See [standalone verified-object reads](VERIFIED_OBJECT_READS.md) for the
authenticated HTTP and MCP producers, disclosure restrictions, and complete
proof reconstruction before offline verification.

```bash
frankengit verify-object \
  --input object-proof.bin \
  --trusted-head 'alg:1:<independently-trusted-head-digest>' \
  --oid 'sha256:<exact-64-character-lowercase-object-id>'
```

For a SHA-1 repository, use `--oid 'sha1:<40-character-lowercase-object-id>'`.
The head and object selectors must be retained independently of the proof. A
head copied from the same untrusted response does not provide an independent
trust anchor.

## What the result establishes

The selected root layout must be `authority-object-merkle-v2`
(`AuthorityBoundObjectClosureMerkleV2`). The original configuration body must
identify to the head's configuration root. For a committed repository, the
canonical RCR witness must identify to the head's latest committed record and
carry the cumulative admitted-object Merkle root. Genesis can prove only the
empty closure.

A successful JSON receipt includes:

- the exact source head and repository ID;
- `object_format` and the queried `object_id`;
- `exists`, meaning membership in `cumulative_admitted_closure`;
- `verified: true`, `read_only: true`, and the explicit
  `freshness_verified: false` / `reachability_verified: false` limits.

Admission history can retain an object after no current ref reaches it.
Membership therefore does not establish current reachability, verify the
object's bytes, or authorize a new read or write. Use the verified blob path
when the actual content bytes and a source path must be verified. A retained
historical proof remains a fact about its exact original head; it does not
establish that the head is current or that disclosure is still authorized.

An absence proof verifies the empty closure or the complete ordered interval
around the requested object. Both disclosed neighbours must belong to the
authenticated repository's native hash domain. Authorization to disclose that
absence and its neighbours belongs to the serving boundary.

## Input, cancellation, and output

The input must be a regular, non-symlink file containing one complete original
V2 canonical frame. HTTP transports supply those bytes directly; MCP clients
must hex-decode and concatenate their original proof chunks in order. JSON
metadata, a proof checksum, or an unproven lookup is not a substitute.

The verifier bounds the complete frame at 262,144 bytes, each Merkle path at
64 siblings, and legacy configuration rules at 4,096 entries of at most
4,096 bytes each, within the complete-frame budget. The same shape bounds
apply to envelopes constructed directly through the Rust API before hashing.

`fg --timeout-secs <seconds> verify-object ...` applies one deadline to input,
decoding, verification, and output. Cancellation or an invalid proof before
verification emits no success receipt. If a write or flush fails after
verification, the error distinguishes the verified fact from incomplete output.
Exit 0 means the verified JSON was written; exit 2 means a typed refusal or
output failure. Error JSON preserves `verified` and `output_state`.

## Embedded callers

`fgit_verified_read::object::decode_verified_object_envelope` decodes the
bounded original frame. Call `verify_object_against_head` or its
`_while` variant with the independent `RepositoryAuthorityHeadId` and typed
`GitOid`. Decoding alone never establishes trust. Verification returns a
`VerifiedObject` only after head, configuration, witness, query, native domain,
and Merkle checks succeed.

This adds no canonical body or root layout and does not reinterpret older
envelopes. Ref proofs retain their existing `fg verify-ref` command.

Related work: `frankengit-c7tb` and `frankengit-fg037-verified-reads-49a`.
