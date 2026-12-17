//! Standalone ref proofs; the caller owns the exact head and raw-ref pins.
use super::{
    NodeTools, Object, RepositoryAuthorityHeadId, Tool, ToolError, Value, head, head_token, hex,
    json, object, require_fields, string, text, unhex,
};
use fgit_types::RefName;
use fgit_verified_read::{
    PinnedAuthorityHead, VerifiedReadAnswer, VerifiedReadConfiguration, VerifiedReadEnvelope,
    encode_verified_read_envelope, verify_envelope,
};
use fgit_wire::visibility::RefVisibility;

pub(super) const NAME: &str = "frankengit_source_verified_ref";
const PROFILE: &str = "mcp-verified-ref-v1";
const MAX_REF_BYTES: usize = 1024;
const MAX_PROOF_BYTES: usize = 256 * 1024;
const MAX_RESULT_BYTES: usize = 1024 * 1024;
const CHUNK_BYTES: usize = 8 * 1024;

struct Query {
    reference: RefName,
    expected_head: RepositoryAuthorityHeadId,
}

pub(super) fn tool() -> Tool {
    Tool {
        name: NAME,
        description: "Read a standalone canonical ref inclusion or authorized absence proof at an independently trusted expected_head. Exact ref_hex selects a full refs/* name. Requires the source launch ceiling and, for sponsored agents, the independent source-verified-read credential scope. Hidden refs or hidden neighbours needed by an absence proof refuse identically. Maximum 262144 canonical proof bytes, delivered completely in 8192-byte hex chunks. Requires a native Merkle ref layout. Callers independently verify the original envelope against their own head and exact requested ref; no freshness or publication authority is granted.",
        schema: object([
            ("type", text("object")),
            (
                "properties",
                object([
                    (
                        "ref_hex",
                        object([
                            ("type", text("string")),
                            ("minLength", json::number(12)),
                            ("maxLength", json::number((MAX_REF_BYTES * 2) as u64)),
                            ("pattern", text("^(?:[0-9a-f]{2})+$")),
                            (
                                "description",
                                text(
                                    "Exact full refs/* name as lowercase hex, at most 1024 decoded bytes. No normalization or host-path interpretation.",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "expected_head",
                        object([
                            ("type", text("string")),
                            ("maxLength", json::number(140)),
                            (
                                "description",
                                text(
                                    "Required independently trusted algorithm-qualified authority head. A moved current head refuses; the response cannot supply its own trust pin.",
                                ),
                            ),
                        ]),
                    ),
                ]),
            ),
            (
                "required",
                Value::Array(vec![text("ref_hex"), text("expected_head")]),
            ),
            ("additionalProperties", Value::Bool(false)),
        ]),
    }
}

fn parse(args: &Object) -> Result<Query, ToolError> {
    require_fields(args, &["ref_hex", "expected_head"])?;
    let raw = unhex(
        string(args, "ref_hex")?.ok_or(ToolError::invalid("reference_required"))?,
        MAX_REF_BYTES,
    )?;
    if !raw.starts_with(b"refs/") {
        return Err(ToolError::invalid("full_reference_required"));
    }
    let reference = RefName::try_new(&raw).map_err(|_| ToolError::invalid("invalid_reference"))?;
    let expected = string(args, "expected_head")?.ok_or(ToolError::invalid("snapshot_required"))?;
    if expected.len() > 140 {
        return Err(ToolError::invalid("invalid_snapshot_token"));
    }
    let expected_head = head(args, 0)?.ok_or(ToolError::invalid("snapshot_required"))?;
    Ok(Query {
        reference,
        expected_head,
    })
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.source() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    let sponsored = backend.options.agent_token_file.is_some() || backend.agent.is_some();
    if sponsored {
        super::agent::check_operation(backend, fgit_identity::agent::SOURCE_VERIFIED_READ)?;
    }
    let query = parse(args)?;
    let request = backend.command_context();
    let live = || request.is_live();
    checkpoint(&live)?;
    let envelope = backend
        .node
        .runtime()
        .block_on(backend.node.verified_ref_in(
            &request,
            &RefVisibility::new(),
            &query.reference,
            query.expected_head,
        ));
    checkpoint(&live)?;
    let envelope = envelope.map_err(read_refusal)?;
    let result = render(backend, &query, &envelope, &live)?;
    if sponsored {
        super::agent::check_operation(backend, fgit_identity::agent::SOURCE_VERIFIED_READ)?;
    }
    Ok(result)
}

fn checkpoint(live: &dyn Fn() -> bool) -> Result<(), ToolError> {
    if live() {
        Ok(())
    } else {
        Err(ToolError::failed("verified_ref_cancelled"))
    }
}

fn render(
    backend: &NodeTools,
    query: &Query,
    envelope: &VerifiedReadEnvelope,
    live: &dyn Fn() -> bool,
) -> Result<Value, ToolError> {
    checkpoint(live)?;
    if envelope.head().repository_id != backend.options.repository {
        return Err(ToolError::failed("verified_ref_namespace_mismatch"));
    }
    // Only after the carried body matches the independent ID may it supply
    // the body used by the existing verifier. A server-selected pin is invalid.
    let source_head = fgit_authority::authority_head_identity(envelope.head())
        .map_err(|_| ToolError::failed("verified_ref_proof_refused"))?;
    if source_head != query.expected_head {
        return Err(ToolError::failed("verified_ref_proof_refused"));
    }
    verify_envelope(&PinnedAuthorityHead::new(envelope.head().clone()), envelope)
        .map_err(|_| ToolError::failed("verified_ref_proof_refused"))?;
    checkpoint(live)?;
    let format = match envelope.exact_configuration() {
        Some(VerifiedReadConfiguration::RepositoryV1(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_1(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_2(body)) => body.object_format,
        None => return Err(ToolError::failed("verified_ref_namespace_mismatch")),
    };
    if format != backend.options.format {
        return Err(ToolError::failed("verified_ref_namespace_mismatch"));
    }
    // Verifying a Merkle path alone does not bind the caller's requested name.
    let oid = match envelope.answer() {
        VerifiedReadAnswer::RefMembership { name, oid, .. } if name == &query.reference => {
            if oid.algorithm() != backend.options.format {
                return Err(ToolError::failed("verified_ref_namespace_mismatch"));
            }
            Some(*oid)
        }
        VerifiedReadAnswer::AuthorizedRefAbsence { absence, .. }
            if absence.name() == &query.reference =>
        {
            None
        }
        _ => return Err(ToolError::failed("verified_ref_proof_refused")),
    };
    let proof = encode_verified_read_envelope(envelope)
        .map_err(|_| ToolError::failed("verified_ref_proof_refused"))?;
    checkpoint(live)?;
    if proof.len() > MAX_PROOF_BYTES {
        return Err(ToolError::failed("verified_ref_proof_limit"));
    }
    // These are post-construction transport bounds, not a native memory bound.
    let mut chunks = Vec::with_capacity(proof.len().div_ceil(CHUNK_BYTES));
    for chunk in proof.chunks(CHUNK_BYTES) {
        checkpoint(live)?;
        chunks.push(text(hex(chunk)));
    }
    let digest = hex(&fgit_crypto::sha256_digest(&proof));
    checkpoint(live)?;
    let mut fields = backend.header(source_head);
    for (name, value) in [
        ("schema_version", json::number(1)),
        ("type", text("source_verified_ref")),
        ("profile", text(PROFILE)),
        ("proof_format", text("frankengit/verified-read-envelope/v1")),
        ("source_head", text(head_token(source_head))),
        ("ref_hex", text(hex(query.reference.as_bytes()))),
        ("exists", Value::Bool(oid.is_some())),
        (
            "object_id",
            oid.map_or(Value::Null, |oid| text(hex(oid.as_bytes()))),
        ),
        ("counter_encoding", text("decimal-strings-v1")),
        ("proof_bytes", text(proof.len().to_string())),
        ("chunk_bytes", text(CHUNK_BYTES.to_string())),
        ("proof_hex_chunks", Value::Array(chunks)),
        ("proof_sha256", text(digest)),
        ("complete", Value::Bool(true)),
        ("proof_complete", Value::Bool(true)),
        ("server_verification_performed", Value::Bool(true)),
        ("independent_verification_required", Value::Bool(true)),
        ("repository_changed", Value::Bool(false)),
        ("objects_staged", Value::Bool(false)),
        ("transaction_created", Value::Bool(false)),
        ("published", Value::Bool(false)),
        ("approval_granted", Value::Bool(false)),
    ] {
        fields.insert(name.to_owned(), value);
    }
    let result = Value::Object(fields);
    result
        .encode(MAX_RESULT_BYTES)
        .map_err(|_| ToolError::failed("verified_ref_result_limit"))?;
    checkpoint(live)?;
    Ok(result)
}

fn read_refusal(error: fgit_node::VerifiedRefReadRefusal) -> ToolError {
    use fgit_node::VerifiedRefReadRefusal as Refusal;
    match error {
        Refusal::InvalidReference => ToolError::invalid("invalid_verified_ref_query"),
        Refusal::Cancelled => ToolError::failed("verified_ref_cancelled"),
        Refusal::RefUnavailable => ToolError::failed("source_unavailable"),
        Refusal::SnapshotMoved => ToolError::failed("source_snapshot_moved"),
        Refusal::UnsupportedLayout => ToolError::failed("verified_ref_layout_unavailable"),
        Refusal::Proof(_) => ToolError::failed("verified_ref_proof_refused"),
        Refusal::State(_) | Refusal::Materialization(_) | Refusal::RefProof(_) => {
            ToolError::failed("verified_ref_unavailable")
        }
    }
}
