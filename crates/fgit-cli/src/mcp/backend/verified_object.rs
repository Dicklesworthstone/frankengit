//! Standalone object-closure proofs under an independently supplied head and
//! exact native Git object identity. Content and current reachability are not
//! implied by membership in the selected cumulative admitted closure.
use super::{
    NodeTools, Object, RepositoryAuthorityHeadId, Tool, ToolError, Value, head, head_token, hex,
    json, object, require_fields, string, text,
};
use fgit_types::{GitHashAlgorithm, GitOid};
use fgit_verified_read::{
    VerifiedReadConfiguration, VerifiedReadEnvelopeV2, encode_verified_read_envelope_v2,
    object::{
        MAX_VERIFIED_OBJECT_FRAME_BYTES, VerifiedObjectRefusal, verify_object_against_head_while,
    },
};
use fgit_wire::visibility::RefVisibility;

pub(super) const NAME: &str = "frankengit_source_verified_object";
const PROFILE: &str = "mcp-verified-object-v1";
const MAX_RESULT_BYTES: usize = 1024 * 1024;
const CHUNK_BYTES: usize = 8 * 1024;

#[derive(Debug)]
struct Query {
    object_id: GitOid,
    expected_head: RepositoryAuthorityHeadId,
}

pub(super) fn tool() -> Tool {
    Tool {
        name: NAME,
        description: "Read a standalone object membership or non-membership proof in the cumulative admitted closure at an independently trusted expected_head. Exact object_format and lowercase native object_id bind the answer. Requires the source launch ceiling and, for sponsored agents, the independent source-verified-read scope. Requires authority-bound-object-closure-merkle-v2 and refuses any hidden-ref policy because the cumulative closure and absence neighbors may reveal hidden object identities. Maximum 262144 canonical proof bytes, delivered completely in 8192-byte hex chunks. Callers independently verify the original envelope against their retained head and object query. No object content, current reachability, freshness or publication authority is granted.",
        schema: object([
            ("type", text("object")),
            (
                "properties",
                object([
                    (
                        "object_format",
                        object([
                            ("type", text("string")),
                            ("enum", Value::Array(vec![text("sha1"), text("sha256")])),
                            ("description", text("Required native Git object domain.")),
                        ]),
                    ),
                    (
                        "object_id",
                        object([
                            ("type", text("string")),
                            ("minLength", json::number(40)),
                            ("maxLength", json::number(64)),
                            ("pattern", text("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")),
                            (
                                "description",
                                text(
                                    "Exact lowercase native Git object ID: 40 hex digits for sha1 or 64 for sha256. No abbreviated IDs, prefixes or normalization.",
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
                Value::Array(vec![
                    text("object_format"),
                    text("object_id"),
                    text("expected_head"),
                ]),
            ),
            ("additionalProperties", Value::Bool(false)),
        ]),
    }
}

fn parse(args: &Object) -> Result<Query, ToolError> {
    require_fields(args, &["object_format", "object_id", "expected_head"])?;
    let format = match string(args, "object_format")? {
        Some("sha1") => GitHashAlgorithm::Sha1,
        Some("sha256") => GitHashAlgorithm::Sha256,
        _ => return Err(ToolError::invalid("invalid_object_format")),
    };
    let value = string(args, "object_id")?.ok_or(ToolError::invalid("object_id_required"))?;
    let expected_length = match format {
        GitHashAlgorithm::Sha1 => 40,
        GitHashAlgorithm::Sha256 => 64,
    };
    if value.len() != expected_length
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ToolError::invalid("invalid_object_id"));
    }
    let object_id =
        GitOid::from_hex(format, value).map_err(|_| ToolError::invalid("invalid_object_id"))?;
    let expected = string(args, "expected_head")?.ok_or(ToolError::invalid("snapshot_required"))?;
    if expected.len() > 140 {
        return Err(ToolError::invalid("invalid_snapshot_token"));
    }
    let expected_head = head(args, 0)?.ok_or(ToolError::invalid("snapshot_required"))?;
    Ok(Query {
        object_id,
        expected_head,
    })
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    // A broad source launch ceiling cannot supply a sponsored proof grant.
    // Check the operation before parsing caller-controlled selectors.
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
        .block_on(backend.node.verified_object_in(
            &request,
            &RefVisibility::new(),
            &query.object_id,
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
        Err(ToolError::failed("verified_object_cancelled"))
    }
}

fn proof_refusal(error: VerifiedObjectRefusal) -> ToolError {
    match error {
        VerifiedObjectRefusal::Cancelled => ToolError::failed("verified_object_cancelled"),
        VerifiedObjectRefusal::BoundExceeded(_) => ToolError::failed("verified_object_proof_limit"),
        _ => ToolError::failed("verified_object_proof_refused"),
    }
}

fn render(
    backend: &NodeTools,
    query: &Query,
    envelope: &VerifiedReadEnvelopeV2,
    live: &dyn Fn() -> bool,
) -> Result<Value, ToolError> {
    checkpoint(live)?;
    let verified =
        verify_object_against_head_while(query.expected_head, query.object_id, envelope, live)
            .map_err(proof_refusal)?;
    let incarnation = match envelope.exact_configuration() {
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2(body)) => {
            Some(body.repository_incarnation_id)
        }
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_1(body)) => {
            Some(body.repository_incarnation_id)
        }
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_2(body)) => {
            Some(body.repository_incarnation_id)
        }
        Some(VerifiedReadConfiguration::RepositoryV1(_)) | None => None,
    };
    if verified.repository_id != backend.options.repository
        || verified.object_format != backend.options.format
        || incarnation.is_some_and(|id| id != backend.node.repository_incarnation_id())
    {
        return Err(ToolError::failed("verified_object_namespace_mismatch"));
    }
    checkpoint(live)?;
    let proof = encode_verified_read_envelope_v2(envelope)
        .map_err(|_| ToolError::failed("verified_object_proof_refused"))?;
    checkpoint(live)?;
    if proof.len() > MAX_VERIFIED_OBJECT_FRAME_BYTES {
        return Err(ToolError::failed("verified_object_proof_limit"));
    }
    // Complete-frame transport bounds do not claim a peak native memory bound.
    let mut chunks = Vec::with_capacity(proof.len().div_ceil(CHUNK_BYTES));
    for chunk in proof.chunks(CHUNK_BYTES) {
        checkpoint(live)?;
        chunks.push(text(hex(chunk)));
    }
    let digest = hex(&fgit_crypto::sha256_digest(&proof));
    checkpoint(live)?;
    let mut fields = backend.header(verified.source_head);
    for (name, value) in [
        ("schema_version", json::number(1)),
        ("type", text("source_verified_object")),
        ("profile", text(PROFILE)),
        ("proof_format", text("frankengit/verified-read-envelope/v2")),
        ("source_head", text(head_token(verified.source_head))),
        ("object_id", text(verified.object_id.to_string())),
        ("present", Value::Bool(verified.present)),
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
        .map_err(|_| ToolError::failed("verified_object_result_limit"))?;
    checkpoint(live)?;
    Ok(result)
}

fn read_refusal(error: fgit_node::VerifiedObjectReadRefusal) -> ToolError {
    use fgit_node::VerifiedObjectReadRefusal as Refusal;
    match error {
        Refusal::InvalidObject => ToolError::invalid("invalid_verified_object_query"),
        Refusal::Cancelled => ToolError::failed("verified_object_cancelled"),
        Refusal::ObjectUnavailable => ToolError::failed("source_unavailable"),
        Refusal::SnapshotMoved => ToolError::failed("source_snapshot_moved"),
        Refusal::UnsupportedLayout => ToolError::failed("verified_object_layout_unavailable"),
        Refusal::BoundExceeded(_) => ToolError::failed("verified_object_proof_limit"),
        Refusal::Proof(_) => ToolError::failed("verified_object_proof_refused"),
        Refusal::State(_) | Refusal::Materialization(_) | Refusal::ObjectProof(_) => {
            ToolError::failed("verified_object_unavailable")
        }
    }
}

#[cfg(test)]
mod tests;
