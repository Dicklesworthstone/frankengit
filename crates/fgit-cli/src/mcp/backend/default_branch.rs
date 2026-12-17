//! Symbolic HEAD observation and narrowly granted trusted-local administration.
//! The native command owns policy, visibility, exact leases and durable retries;
//! neither a source-write grant nor a sponsored credential grants administration.
use super::super::json::{self, Object, Value, object, text};
use super::super::protocol::{Tool, ToolError};
use super::{
    NodeTools, head, hex, mutations as common,
    pull_writes::{branch, oid},
    require_fields,
};
use fgit_admission::default_branch::DefaultBranchCommand;
use fgit_node::{NodeRequestContext, NodeWorkspaceRefusal};
use fgit_types::{GitHashAlgorithm, GitOid, MAX_REF_NAME_LEN, RefName, RepositoryAuthorityHeadId};

pub(super) const READ: &str = "frankengit_default_branch";
pub(super) const WRITE: &str = "frankengit_default_branch_set";

pub(super) fn read_tool() -> Tool {
    let mut properties = Object::new();
    properties.insert(
        "expected_head".into(),
        object([
            ("type", text("string")),
            ("maxLength", json::number(140)),
            (
                "description",
                text("Optional exact current snapshot_token. A mismatch refuses; this does not select a historical snapshot."),
            ),
        ]),
    );
    Tool {
        name: READ,
        description: "Read the current canonical symbolic HEAD and its visible direct tip under the source-read grant. Preserves absent and unborn defaults and raw branch bytes. Hidden HEAD or target names refuse before disclosure. Optional expected_head pins the exact authority snapshot; no transaction is created.",
        schema: common::input_schema(properties, &[]),
    }
}

pub(super) fn write_tool() -> Tool {
    let mut properties = Object::new();
    for (plain, encoded) in [
        ("expected_default", "expected_default_hex"),
        ("reference", "reference_hex"),
    ] {
        properties.insert(
            plain.into(),
            object([
                ("type", text("string")),
                ("maxLength", json::number(MAX_REF_NAME_LEN as u64)),
                (
                    "description",
                    text("Exact full refs/heads/* name. Supply either UTF-8 or lowercase _hex bytes, never both."),
                ),
            ]),
        );
        properties.insert(
            encoded.into(),
            object([
                ("type", text("string")),
                ("maxLength", json::number((MAX_REF_NAME_LEN * 2) as u64)),
                ("pattern", text("^(?:[0-9a-f]{2})+$")),
            ]),
        );
    }
    properties.insert(
        "expect_no_default".into(),
        object([
            ("type", text("boolean")),
            ("const", Value::Bool(true)),
            (
                "description",
                text("Exactly true requires absent symbolic HEAD. Mutually exclusive with both expected_default encodings; an unborn HEAD still has a target and is not absent."),
            ),
        ]),
    );
    properties.insert(
        "expected_tip".into(),
        object([
            ("type", text("string")),
            ("pattern", text("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")),
            (
                "description",
                text("Exact nonzero native commit OID currently held by the target branch, in the launch-bound hash domain."),
            ),
        ]),
    );
    properties.insert("idempotency_key".into(), common::key_schema());
    let mut schema = common::input_schema(properties, &["expected_tip", "idempotency_key"]);
    if let Value::Object(fields) = &mut schema {
        fields.insert(
            "allOf".into(),
            Value::Array(
                [
                    vec![
                        "expected_default",
                        "expected_default_hex",
                        "expect_no_default",
                    ],
                    vec!["reference", "reference_hex"],
                ]
                .into_iter()
                .map(|names| {
                    object([(
                        "oneOf",
                        Value::Array(
                            names
                                .into_iter()
                                .map(|name| object([("required", Value::Array(vec![text(name)]))]))
                                .collect(),
                        ),
                    )])
                })
                .collect(),
            ),
        );
    }
    Tool {
        name: WRITE,
        description: "Select the canonical default branch through native trusted-local administration. Requires its own --allow-default-branch-writes launch grant, principal and exact incarnation. Seal the exact old target (or explicit absence), target branch, exact native tip and original durable key. Current administrator policy, hidden refs and native commit validation remain mandatory. Source writes grant no administration; sponsored and declared-agent authority is refused. Exact retries return historical decisions without asserting today's default or changing direct refs.",
        schema,
    }
}

fn parse(args: &Object, format: GitHashAlgorithm) -> Result<DefaultBranchCommand, ToolError> {
    require_fields(
        args,
        &[
            "expected_default",
            "expected_default_hex",
            "expect_no_default",
            "reference",
            "reference_hex",
            "expected_tip",
            "idempotency_key",
        ],
    )?;
    let expected_head = if let Some(absent) = args.get("expect_no_default") {
        if absent != &Value::Bool(true)
            || args.contains_key("expected_default")
            || args.contains_key("expected_default_hex")
        {
            return Err(ToolError::invalid("exact_default_expectation_required"));
        }
        None
    } else {
        Some(branch(args, "expected_default", "expected_default_hex")?)
    };
    Ok(DefaultBranchCommand {
        expected_head,
        target: branch(args, "reference", "reference_hex")?,
        expected_target_tip: oid(args, "expected_tip", format)?,
    })
}

pub(super) fn read(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    read_in(backend, args, &backend.command_context())
}

fn read_in(
    backend: &NodeTools,
    args: &Object,
    request: &NodeRequestContext,
) -> Result<Value, ToolError> {
    if !backend.options.reads.source() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if backend.options.agent_token_file.is_some() {
        super::agent::check_operation(backend, fgit_identity::agent::SOURCE_READ)?;
    }
    require_fields(args, &["expected_head"])?;
    let expected = head(args, 0)?;
    let (observed, target, tip) = backend
        .node
        .runtime()
        .block_on(
            backend
                .node
                .read_default_branch_in(request, &Default::default()),
        )
        .map_err(read_error)?;
    observation(backend, observed, target.as_ref(), tip, expected)
}

fn observation(
    backend: &NodeTools,
    observed: RepositoryAuthorityHeadId,
    target: Option<&RefName>,
    tip: Option<GitOid>,
    expected: Option<RepositoryAuthorityHeadId>,
) -> Result<Value, ToolError> {
    if expected.is_some_and(|pin| pin != observed) {
        return Err(ToolError::failed("snapshot_moved"));
    }
    if (target.is_none() && tip.is_some())
        || target.is_some_and(|name| !name.as_bytes().starts_with(b"refs/heads/"))
        || tip.is_some_and(|id| id.algorithm() != backend.options.format || id.is_zero())
    {
        return Err(ToolError::failed("invalid_default_branch_report"));
    }
    let mut result = backend.header(observed);
    result.insert("schema_version".into(), json::number(1));
    result.insert("type".into(), text("default_branch"));
    result.insert("source_head".into(), text(observed.to_string()));
    result.insert(
        "default_reference_hex".into(),
        target.map_or(Value::Null, |name| text(hex(name.as_bytes()))),
    );
    result.insert(
        "default_reference".into(),
        target
            .and_then(|name| std::str::from_utf8(name.as_bytes()).ok())
            .map_or(Value::Null, text),
    );
    result.insert(
        "tip".into(),
        tip.map_or(Value::Null, |id| text(id.to_string())),
    );
    result.insert(
        "unborn".into(),
        Value::Bool(target.is_some() && tip.is_none()),
    );
    result.insert("transaction_created".into(), Value::Bool(false));
    result.insert("published".into(), Value::Bool(false));
    Ok(Value::Object(result))
}

fn read_error(error: NodeWorkspaceRefusal) -> ToolError {
    match error {
        NodeWorkspaceRefusal::RefUnavailable => ToolError::failed("default_branch_unavailable"),
        NodeWorkspaceRefusal::Cancelled { exhaustion: None } => ToolError::failed("read_cancelled"),
        NodeWorkspaceRefusal::Cancelled {
            exhaustion: Some(_),
        } => ToolError::failed("resource_limit"),
        _ => ToolError::failed("default_branch_read_failed"),
    }
}

pub(super) fn write(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    write_in(backend, args, &backend.command_context())
}

fn write_in(
    backend: &NodeTools,
    args: &Object,
    request: &NodeRequestContext,
) -> Result<Value, ToolError> {
    // Repeat the host boundary here: direct adapter invocation cannot turn a
    // sponsored source credential into a trusted-local administrator session.
    if !backend.options.writes.default_branch()
        || backend.options.agent_token_file.is_some()
        || backend.agent.is_some()
    {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if backend.options.incarnation != Some(backend.node.repository_incarnation_id()) {
        return Err(ToolError::invalid("repository_incarnation_not_bound"));
    }
    let command = parse(args, backend.options.format)?;
    let session = common::session(backend, common::key(args)?)?;
    let principal = session
        .authenticated_session()
        .ok_or(ToolError::invalid("principal_not_bound"))?
        .principal_id();
    let (tx, terminal) = backend
        .node
        .runtime()
        .block_on(backend.node.admit_default_branch_trusted_local_in(
            request,
            &session,
            &command,
            Default::default(),
        ))
        // Cancellation, timeout or a driver error never proves noncommit.
        // The client retains its original key and the complete sealed command.
        .map_err(|_| ToolError::uncertain("default_branch_mutation_outcome_unknown"))?;
    let mut result = common::binding(backend, principal, false);
    result.extend(common::terminal(tx, &terminal));
    result.insert("type".into(), text("default_branch_publication"));
    result.insert("operation".into(), text("set-default"));
    result.insert(
        "expected_default_reference_hex".into(),
        command
            .expected_head
            .as_ref()
            .map_or(Value::Null, |name| text(hex(name.as_bytes()))),
    );
    result.insert(
        "default_reference_hex".into(),
        text(hex(command.target.as_bytes())),
    );
    result.insert(
        "expected_tip".into(),
        text(command.expected_target_tip.to_string()),
    );
    result.insert("complete".into(), Value::Bool(true));
    result.insert("historical_outcome".into(), Value::Bool(true));
    result.insert("current_default_asserted".into(), Value::Bool(false));
    result.insert("direct_refs_changed".into(), Value::Bool(false));
    result.insert("delivery_acknowledged".into(), Value::Null);
    Ok(Value::Object(result))
}

#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod tests;
