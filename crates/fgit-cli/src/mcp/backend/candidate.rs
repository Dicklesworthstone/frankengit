//! Non-publishing source-candidate work for the explicitly sponsored local MCP
//! profile. Repository bytes and commit metadata never select a principal.
mod initial;
mod inspect;
mod inspect_initial;
mod prepare;
mod pull;
mod rebase;
mod replay;

use super::super::json::{self, Object, Value, object, text};
use super::super::protocol::{MAX_TOOL_RESULT, Tool, ToolError};
use super::pull_writes::{branch, oid};
use super::{NodeTools, hex, require_fields, string, unhex};
use fgit_types::{GitHashAlgorithm, GitOid, RefName};

pub(super) use prepare::preparation_error;

pub(super) const NAME: &str = "frankengit_source_candidate";
// Match the existing source publisher's closed transport envelope. Tests send
// these exact chunks through that publisher; there is no implicit upload store.
const CHUNK_BYTES: usize = 8 * 1024;
const MAX_CHUNKS: usize = 3;
const MAX_BUNDLE_BYTES: usize = CHUNK_BYTES * MAX_CHUNKS;

/// Preserve bounded read-only construction failures across the candidate
/// adapters. Publication failures deliberately do not match: they retain their
/// original outcome-recovery obligations in the mutation adapters.
fn preparation_work_refusal(
    error: &fgit_node::NodeWorkspaceRefusal,
    cancelled_code: &'static str,
) -> Option<ToolError> {
    use fgit_admission::ProjectionFailure;
    use fgit_node::NodeWorkspaceRefusal;
    use fgit_types::RefusalCode;

    let (resource, detail, cancelled) = match error {
        NodeWorkspaceRefusal::Cancelled { .. } => (false, None, true),
        NodeWorkspaceRefusal::MergePreparation(error) => (
            error.is_resource_limit(),
            error.resource_limit_detail(),
            error.is_cancelled(),
        ),
        NodeWorkspaceRefusal::RebasePreparation(error) => {
            (error.is_resource_refusal(), None, error.is_cancelled())
        }
        NodeWorkspaceRefusal::MergePack(error) => {
            (error.is_resource_limit(), None, error.is_cancelled())
        }
        NodeWorkspaceRefusal::MergeValidation(
            ProjectionFailure::Unavailable(RefusalCode::ResourceBudgetExceeded)
            | ProjectionFailure::Refuse(RefusalCode::ResourceBudgetExceeded),
        ) => (true, None, false),
        NodeWorkspaceRefusal::MergeValidation(ProjectionFailure::Unavailable(
            RefusalCode::CancellationInProgress,
        )) => (false, None, true),
        _ => return None,
    };
    if resource {
        Some(match detail {
            Some(detail) => ToolError::failed_with_detail("resource_limit", detail),
            None => ToolError::failed("resource_limit"),
        })
    } else if cancelled {
        Some(ToolError::failed(cancelled_code))
    } else {
        None
    }
}

pub(super) fn tool() -> Tool {
    Tool {
        name: NAME,
        description: "Prepare an exact patch into a bounded native Git bundle; prepare_patch optionally selects exact-tree-binary-v1 for edited binary renames exact-symlink-v1 for inert Git symlink bytes, or exact-gitlink-v1 for opaque submodule commit pointers, while omission retains regular-file behavior. prepare_initial creates zero-parent history at an absent branch, prepare_pull_merge constructs a PR candidate, prepare_queue_merge constructs a merge or squash queue-head candidate, prepare_queue_rebase replays the exact queue-head PR and returns its series for inspection and independent queue landing, inspect_pull_merge reviews an upload, and resolve_pull_merge resolves every exact conflict then inspects the result. prepare_pull_rebase replays an exact open PR suffix onto its target with explicit path-v1 and empty policy; resolve_pull_rebase reconstructs it at the original snapshot with original-commit-bound conflict choices; inspect_pull_rebase reviews every rewritten commit before independent method=rebase review and atomic PR merge. prepare_replay applies one historical cherry-pick or revert and resolve_replay resolves every conflict at the original snapshot, using explicit path-v1 profile. Replay and source rebase preparation/resolution accept optional merge_profile builtin-attributes-v1 (default), path-merge-v1 or exact-renames-v1; exact-renames-v1 follows unique equal-blob file moves, and effective selections are echoed and must be retained for resolution. prepare_rebase and resolve_rebase reconstruct the complete linear-v1 source suffix onto a distinct visible branch with original-commit-bound resolutions and explicit empty policy; inspect_rebase independently reviews the uploaded whole series and net change. Replay and rebase require source read and remain outside the sponsored-agent profile. PR operations additionally require PR read; queue preparation also requires queue read. Or inspect an uploaded single-parent candidate (inspect) or zero-parent initial bundle (inspect_initial). Read-only: no object import, checkout, shell, approval or publication. Publication requires its independent source-, rebase-, merge-, or queue-landing tool and an original retry key.",
        schema: object([
            ("type", text("object")),
            (
                "oneOf",
                Value::Array(vec![
                    prepare::schema(),
                    inspect::schema(),
                    initial::schema(),
                    inspect_initial::schema(),
                    pull::schema(),
                    pull::inspection_schema(),
                    pull::resolution_schema(),
                    pull::queue_schema(),
                    pull::rebase_schema(pull::REBASE_PREPARE),
                    pull::rebase_schema(pull::QUEUE_REBASE_PREPARE),
                    pull::rebase_schema(pull::REBASE_RESOLVE),
                    pull::rebase_schema(pull::REBASE_INSPECT),
                    replay::schema(false),
                    replay::schema(true),
                    rebase::schema(rebase::PREPARE),
                    rebase::schema(rebase::RESOLVE),
                    rebase::schema(rebase::INSPECT),
                ]),
            ),
        ]),
    }
}

/// Sponsored discovery describes the same closed operations enforced at
/// dispatch. It does not advertise the trusted-local tool's other planners.
pub(super) fn agent_tool() -> Tool {
    Tool {
        name: NAME,
        description: "Prepare a regular-file exact patch against a visible current branch (prepare_patch, exact-tree-v1), explicitly select exact-tree-binary-v1 for edited binary renames exact-symlink-v1 for inert Git symlink bytes, or exact-gitlink-v1 for opaque submodule commit pointers, or inspect an uploaded single-parent candidate (inspect). Requires the independent canonical source-candidates scope and the source launch ceiling. Work retains the original agent request, deadline and bounded transport reservation. Link targets are never followed. Read-only: no object import, checkout, shell, approval or publication. Returned publication arguments are unsigned handoff data; publication separately requires the canonical source-publish grant, its ref/path scope and the source-write launch ceiling.",
        schema: object([
            ("type", text("object")),
            (
                "oneOf",
                Value::Array(vec![prepare::agent_schema(), inspect::schema()]),
            ),
        ]),
    }
}

/// This tool multiplexes independently privileged native engines. An agent
/// grant for its name is insufficient: reject every other operation/profile
/// before looking up credentials, allocating upload bytes or reading source.
pub(super) fn agent_operation(args: &Object) -> Result<(), ToolError> {
    match required(args, "operation")? {
        "prepare_patch" => match string(args, "profile")? {
            None
            | Some(
                "exact-tree-v1" | "exact-tree-binary-v1" | "exact-symlink-v1" | "exact-gitlink-v1",
            ) => Ok(()),
            Some(_) => Err(ToolError::invalid("unsupported_patch_profile")),
        },
        "inspect" => Ok(()),
        _ => Err(ToolError::invalid("tool_not_granted")),
    }
}

fn agent_request<'a>(
    backend: &'a NodeTools,
    args: &Object,
) -> Result<Option<fgit_node::agent_credentials::SourceCandidateRequest<'a>>, ToolError> {
    if !backend.options.reads.source() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if backend.options.agent_token_file.is_none() && backend.agent.is_none() {
        return Ok(None);
    }
    agent_operation(args)?;
    super::agent::source_candidate_request(backend).map(Some)
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    // Also protect direct handler callers, before parsing or touching the node.
    if !backend.options.reads.source() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    agent_request(backend, args)?;
    let result = match required(args, "operation")? {
        "prepare_patch" => prepare::call(backend, args)?,
        "prepare_initial" => initial::call(backend, args)?,
        "inspect" => inspect::call(backend, args)?,
        "inspect_initial" => inspect_initial::call(backend, args)?,
        replay::PREPARE | replay::RESOLVE => replay::call(backend, args)?,
        rebase::PREPARE | rebase::RESOLVE | rebase::INSPECT => rebase::call(backend, args)?,
        pull::PREPARE
        | pull::INSPECT
        | pull::RESOLVE
        | pull::QUEUE_PREPARE
        | pull::QUEUE_REBASE_PREPARE
        | pull::REBASE_PREPARE
        | pull::REBASE_RESOLVE
        | pull::REBASE_INSPECT => pull::call(backend, args)?,
        _ => return Err(ToolError::invalid("unsupported_candidate_operation")),
    };
    result
        .encode(MAX_TOOL_RESULT)
        .map_err(|_| ToolError::failed("candidate_response_limit"))?;
    Ok(result)
}

fn required<'a>(args: &'a Object, name: &str) -> Result<&'a str, ToolError> {
    string(args, name)?.ok_or(ToolError::invalid("required_argument_missing"))
}
fn raw_oid(id: GitOid) -> String {
    hex(id.as_bytes())
}
fn text_schema(maximum: usize) -> Value {
    object([
        ("type", text("string")),
        ("maxLength", json::number(maximum as u64)),
    ])
}
fn hex_schema(maximum: usize) -> Value {
    object([
        ("type", text("string")),
        ("minLength", json::number(2)),
        ("maxLength", json::number((maximum * 2) as u64)),
        ("pattern", text("^(?:[0-9a-f]{2})+$")),
    ])
}
fn chunk_schema() -> Value {
    object([
        ("type", text("array")),
        ("minItems", json::number(1)),
        ("maxItems", json::number(MAX_CHUNKS as u64)),
        ("items", hex_schema(CHUNK_BYTES)),
    ])
}
fn common_properties(operation: &str) -> Object {
    let mut properties = Object::new();
    properties.insert("operation".into(), object([("const", text(operation))]));
    properties.insert("reference".into(), text_schema(4096));
    properties.insert("reference_hex".into(), hex_schema(4096));
    properties.insert("expected_base".into(), oid_schema());
    properties
}
fn oid_schema() -> Value {
    object([
        ("type", text("string")),
        ("pattern", text("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")),
        (
            "description",
            text("Exact nonzero native commit ID in the repository hash format."),
        ),
    ])
}
fn exactly_one(a: &str, b: &str) -> Value {
    object([(
        "oneOf",
        Value::Array(vec![
            object([("required", Value::Array(vec![text(a)]))]),
            object([("required", Value::Array(vec![text(b)]))]),
        ]),
    )])
}
fn input_schema(properties: Object, required: &[&str], mut constraints: Vec<Value>) -> Value {
    constraints.push(exactly_one("reference", "reference_hex"));
    object([
        ("type", text("object")),
        ("properties", Value::Object(properties)),
        (
            "required",
            Value::Array(required.iter().map(|name| text(*name)).collect()),
        ),
        ("allOf", Value::Array(constraints)),
        ("additionalProperties", Value::Bool(false)),
    ])
}

/// Validate all fragments and aggregate size before allocating the byte buffer.
fn chunks(args: &Object, name: &str) -> Result<Vec<u8>, ToolError> {
    let Some(Value::Array(parts)) = args.get(name) else {
        return Err(ToolError::invalid("candidate_chunks_required"));
    };
    if parts.is_empty() || parts.len() > MAX_CHUNKS {
        return Err(ToolError::invalid("candidate_chunk_limit"));
    }
    let mut size = 0_usize;
    for part in parts {
        let value = part
            .text()
            .ok_or(ToolError::invalid("invalid_candidate_chunk"))?;
        if value.is_empty()
            || value.len() > CHUNK_BYTES * 2
            || !value.len().is_multiple_of(2)
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ToolError::invalid("invalid_candidate_chunk"));
        }
        size = size
            .checked_add(value.len() / 2)
            .filter(|size| *size <= MAX_BUNDLE_BYTES)
            .ok_or(ToolError::invalid("candidate_byte_limit"))?;
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| ToolError::failed("allocation_refused"))?;
    for part in parts {
        bytes.extend(unhex(
            part.text()
                .ok_or(ToolError::invalid("invalid_candidate_chunk"))?,
            CHUNK_BYTES,
        )?);
    }
    Ok(bytes)
}
fn encoded_chunks(bytes: &[u8]) -> Result<Value, ToolError> {
    if bytes.is_empty() || bytes.len() > MAX_BUNDLE_BYTES {
        return Err(ToolError::failed("candidate_bundle_limit"));
    }
    Ok(Value::Array(
        bytes
            .chunks(CHUNK_BYTES)
            .map(|part| text(hex(part)))
            .collect(),
    ))
}
fn publication_arguments(
    reference: &RefName,
    base: GitOid,
    candidate: GitOid,
    bytes: &[u8],
) -> Result<Value, ToolError> {
    Ok(object([
        ("reference_hex", text(hex(reference.as_bytes()))),
        ("expected_base", text(raw_oid(base))),
        ("expected_candidate", text(raw_oid(candidate))),
        ("bundle_hex_chunks", encoded_chunks(bytes)?),
    ]))
}
fn binding(backend: &NodeTools) -> Object {
    let Value::Object(fields) = object([
        ("tenant_id", text(backend.options.tenant.to_string())),
        (
            "repository_id",
            text(backend.options.repository.to_string()),
        ),
        (
            "repository_incarnation",
            text(backend.node.repository_incarnation_id().to_string()),
        ),
        ("object_format", text(backend.options.format.as_str())),
        ("read_only", Value::Bool(true)),
        ("repository_changed", Value::Bool(false)),
        ("published", Value::Bool(false)),
        ("approval_granted", Value::Bool(false)),
    ]) else {
        unreachable!()
    };
    fields
}

#[cfg(test)]
pub(super) mod binary_test_support;
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod tests;
