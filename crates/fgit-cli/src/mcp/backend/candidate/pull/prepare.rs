//! Native merge-commit or squash construction over one exact open-PR subject. Conflicts and
//! an already-integrated source never acquire a bundle or publishable candidate.
use super::{
    CandidateBinding, GitHashAlgorithm, GitOid, INSPECT, MergeCommitStyle, NodeTools, Object,
    PREPARE, RepositoryAuthorityHeadId, SUBJECT_FIELDS, Selection, ToolError, Value, binding,
    candidate_arguments, check_oid, check_selection, commit_fields, head_token, hex, hex_schema,
    invalid_report, json, merge_method_name, object, permitted, preparation_work_refusal,
    publication_arguments, raw_oid, require_fields, required, reviews, selection, string,
    subject_fields, subject_properties, text, text_schema,
};
#[cfg(test)]
use super::{MAX_BUNDLE_BYTES, RefName, common, oid};
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::preparation::{
    ConflictKind, MergeEntry, MergeMetadata, MergePreparation, MergeProfile, PreparationError,
    PreparationLimits, RecursiveMergeBase,
};
use fgit_node::NodeWorkspaceRefusal;

#[derive(Debug)]
pub(super) struct Input {
    pub selection: Selection,
    pub metadata: MergeMetadata,
    pub limits: PreparationLimits,
    pub profile: MergeProfile,
    pub style: MergeCommitStyle,
}

pub(super) const PREPARATION_FIELDS: &[&str] = &[
    "author",
    "committer",
    "timestamp",
    "message_hex",
    "merge_profile",
    "method",
    "max_commits",
    "max_tree_entries",
    "max_output_bytes",
    "max_conflicts",
];

pub(super) const REQUIRED_FIELDS: &[&str] = &[
    "operation",
    "number",
    "expected_version",
    "expected_source",
    "expected_target",
    "policy_epoch",
    "author",
    "committer",
    "timestamp",
    "message_hex",
];

fn bound(args: &Object, field: &str, default: usize, maximum: usize) -> Result<usize, ToolError> {
    let value = args
        .get(field)
        .map(|v| {
            v.unsigned()
                .ok_or(ToolError::invalid("invalid_preparation_limit"))
        })
        .transpose()?
        .unwrap_or(default as u64);
    let value =
        usize::try_from(value).map_err(|_| ToolError::invalid("invalid_preparation_limit"))?;
    if value == 0 || value > maximum {
        return Err(ToolError::invalid("invalid_preparation_limit"));
    }
    Ok(value)
}

fn parse(args: &Object, format: GitHashAlgorithm) -> Result<Input, ToolError> {
    let mut allowed = SUBJECT_FIELDS.to_vec();
    allowed.extend(PREPARATION_FIELDS);
    require_fields(args, &allowed)?;
    if required(args, "operation")? != PREPARE {
        return Err(ToolError::invalid("unsupported_candidate_operation"));
    }
    configuration(args, format)
}

/// Operation-specific callers first close their own field set and check grants.
/// The shared metadata and finite native work envelope have one parser.
pub(super) fn configuration(args: &Object, format: GitHashAlgorithm) -> Result<Input, ToolError> {
    let profile = match string(args, "merge_profile")?.unwrap_or("path-merge-v1") {
        "path-merge-v1" => MergeProfile::PathMergeV1,
        "exact-renames-v1" => MergeProfile::ExactRenamesV1,
        "builtin-attributes-v1" => MergeProfile::BuiltinAttributesV1,
        "recursive-path-merge-v1" => MergeProfile::RecursivePathMergeV1,
        "compact-path-merge-v1" => MergeProfile::CompactPathMergeV1,
        _ => return Err(ToolError::invalid("invalid_merge_profile")),
    };
    let style = match string(args, "method")?.unwrap_or("merge-commit") {
        "merge-commit" => MergeCommitStyle::TwoParent,
        "squash" => MergeCommitStyle::Squash,
        _ => return Err(ToolError::invalid("invalid_merge_method")),
    };
    let limits = PreparationLimits {
        max_commits: bound(args, "max_commits", 4096, 4096)?,
        max_tree_entries: bound(args, "max_tree_entries", 100_000, 100_000)?,
        max_output_bytes: bound(args, "max_output_bytes", 256 * 1024, 1024 * 1024)?,
        max_conflicts: bound(args, "max_conflicts", 64, 64)?,
        max_objects: 1024,
        ..PreparationLimits::default()
    };
    limits
        .validate()
        .map_err(|_| ToolError::invalid("invalid_preparation_limit"))?;
    Ok(Input {
        selection: selection(args, format)?,
        metadata: super::super::prepare::metadata(args)?,
        limits,
        profile,
        style,
    })
}

pub(super) fn properties(operation: &str) -> Object {
    let mut properties = subject_properties(operation);
    for name in ["author", "committer"] {
        properties.insert(name.into(), text_schema(1024));
    }
    properties.insert("timestamp".into(), super::super::super::decimal_schema());
    properties.insert("message_hex".into(), hex_schema(4096));
    properties.insert(
        "merge_profile".into(),
        object([
            ("type", text("string")),
            ("default", text("path-merge-v1")),
            (
                "enum",
                Value::Array(vec![
                    text("path-merge-v1"),
                    text("exact-renames-v1"),
                    text("builtin-attributes-v1"),
                    text("recursive-path-merge-v1"),
                    text("compact-path-merge-v1"),
                ]),
            ),
        ]),
    );
    properties.insert(
        "method".into(),
        object([
            ("type", text("string")),
            ("default", text("merge-commit")),
            (
                "enum",
                Value::Array(vec![text("merge-commit"), text("squash")]),
            ),
        ]),
    );
    for (name, default, maximum) in [
        ("max_commits", 4096, 4096),
        ("max_tree_entries", 100_000, 100_000),
        ("max_output_bytes", 262_144, 1_048_576),
        ("max_conflicts", 64, 64),
    ] {
        properties.insert(
            name.into(),
            object([
                ("type", text("integer")),
                ("minimum", json::number(1)),
                ("default", json::number(default)),
                ("maximum", json::number(maximum)),
            ]),
        );
    }
    properties
}

pub(super) fn schema() -> Value {
    let mut schema = reviews::candidate_schema(properties(PREPARE), REQUIRED_FIELDS);
    if let Value::Object(fields) = &mut schema {
        fields.insert("description".into(), text("Requires source AND PR read grants. Explicit commit metadata; no reviewer, principal, retry key or publication. Only a clean complete native result carries candidate arguments."));
    }
    schema
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    permitted(backend)?;
    let input = parse(args, backend.options.format)?;
    let request = fgit_cli::command_request_context(&backend.node);
    let prepared = backend
        .node
        .runtime()
        .block_on(backend.node.prepare_pull_request_bundle_with_options_in(
            &request,
            &input.selection.subject,
            &Default::default(),
            &input.metadata,
            input.limits,
            input.profile,
            input.style,
        ))
        .map_err(preparation_error)?;
    check_selection(&input.selection, &prepared.subject, prepared.source_head)?;
    let mut result = binding(backend);
    result.extend(subject_fields(&prepared.subject));
    result.extend([
        ("type".into(), text("pull_merge_preparation")),
        ("schema_version".into(), json::number(1)),
        ("operation".into(), text(PREPARE)),
        (
            "snapshot_token".into(),
            text(head_token(prepared.source_head)),
        ),
        (
            "merge_profile".into(),
            text(match input.profile {
                MergeProfile::PathMergeV1 => "path-merge-v1",
                MergeProfile::ExactRenamesV1 => "exact-renames-v1",
                MergeProfile::BuiltinAttributesV1 => "builtin-attributes-v1",
                MergeProfile::RecursivePathMergeV1 => "recursive-path-merge-v1",
                MergeProfile::CompactPathMergeV1 => "compact-path-merge-v1",
            }),
        ),
        ("method".into(), text(merge_method_name(input.style))),
        ("complete".into(), Value::Bool(true)),
    ]);
    result.extend(render(
        backend.options.format,
        &input,
        &prepared.outcome,
        prepared.bundle.as_deref(),
    )?);
    let inspection = inspection_arguments(&result, prepared.source_head, input.style)?;
    result.insert("inspection_arguments".into(), inspection);
    Ok(Value::Object(result))
}

pub(super) fn inspection_arguments(
    result: &Object,
    source_head: RepositoryAuthorityHeadId,
    style: MergeCommitStyle,
) -> Result<Value, ToolError> {
    match result.get("candidate_arguments") {
        Some(Value::Object(arguments)) => {
            let mut fields = arguments.clone();
            fields.insert("operation".into(), text(INSPECT));
            fields.insert("method".into(), text(merge_method_name(style)));
            fields.insert("expected_head".into(), text(head_token(source_head)));
            fields.insert(
                "expected_bundle_sha256".into(),
                result["bundle_sha256"].clone(),
            );
            let arguments = Value::Object(fields);
            arguments
                .encode(json::MAX_INPUT - 4096)
                .map_err(|_| ToolError::failed("candidate_arguments_limit"))?;
            Ok(arguments)
        }
        Some(Value::Null) => Ok(Value::Null),
        _ => Err(invalid_report()),
    }
}

fn render(
    format: GitHashAlgorithm,
    input: &Input,
    outcome: &MergePreparation,
    bundle: Option<&[u8]>,
) -> Result<Object, ToolError> {
    render_with_publication(format, input, outcome, bundle, |candidate, bytes| {
        publication_arguments(&input.selection.subject, candidate, bytes, input.style)
    })
}

pub(super) fn render_with_publication(
    format: GitHashAlgorithm,
    input: &Input,
    outcome: &MergePreparation,
    bundle: Option<&[u8]>,
    publication: impl FnOnce(CandidateBinding, &[u8]) -> Result<Value, ToolError>,
) -> Result<Object, ToolError> {
    let subject = &input.selection.subject;
    let mut result = Object::new();
    for field in [
        "candidate_arguments",
        "publication_arguments",
        "candidate_commit",
        "root_tree",
        "bundle_sha256",
        "parents",
    ] {
        result.insert(field.into(), Value::Null);
    }
    result.insert("candidate_available".into(), Value::Bool(false));
    match outcome {
        MergePreparation::Clean(plan) => {
            if plan.target != subject.target_tip
                || plan.source != subject.source_tip
                || plan.style != input.style
                || plan.objects.is_empty()
                || plan.objects.len() > input.limits.max_objects
                || plan.objects.windows(2).any(|p| p[0].id >= p[1].id)
            {
                return Err(invalid_report());
            }
            for id in [plan.base, plan.tree, plan.commit] {
                check_oid(id, format)?;
            }
            render_recursive_base(
                &mut result,
                input,
                format,
                plan.base,
                plan.recursive_base.as_ref(),
            )?;
            let candidate = CandidateBinding {
                merge_base: plan.base,
                commit: plan.commit,
            };
            let bytes = bundle.ok_or_else(invalid_report)?;
            let arguments = candidate_arguments(subject, candidate, bytes)?;
            let publication = publication(candidate, bytes)?;
            let mut total = 0usize;
            let mut commit = None;
            for object in &plan.objects {
                check_oid(object.id, format)?;
                total = total
                    .checked_add(object.body.len())
                    .filter(|n| *n <= input.limits.max_output_bytes)
                    .ok_or_else(invalid_report)?;
                if git_object_id(format, object.kind, &object.body) != object.id {
                    return Err(invalid_report());
                }
                if object.kind == GitObjectKind::Commit {
                    if object.id != plan.commit || commit.is_some() {
                        return Err(invalid_report());
                    }
                    commit = Some(object.body.as_slice());
                }
            }
            result.extend(commit_fields(commit.ok_or_else(invalid_report)?)?);
            result.extend([
                ("state".into(), text("clean")),
                ("candidate_available".into(), Value::Bool(true)),
                ("candidate_commit".into(), text(raw_oid(plan.commit))),
                ("root_tree".into(), text(raw_oid(plan.tree))),
                ("merge_base".into(), text(raw_oid(plan.base))),
                (
                    "parents".into(),
                    Value::Array(match input.style {
                        MergeCommitStyle::TwoParent => {
                            vec![text(raw_oid(plan.target)), text(raw_oid(plan.source))]
                        }
                        MergeCommitStyle::Squash => vec![text(raw_oid(plan.target))],
                    }),
                ),
                ("bundle_sha256".into(), text(hex(&sha256_digest(bytes)))),
                ("bundle_bytes".into(), text(bytes.len().to_string())),
                (
                    "generated_objects".into(),
                    text(plan.objects.len().to_string()),
                ),
                ("candidate_arguments".into(), arguments),
                ("publication_arguments".into(), publication),
                ("review_tool".into(), text(reviews::NAME)),
                (
                    "publication_tool".into(),
                    text(super::super::super::merge_writes::NAME),
                ),
            ]);
        }
        MergePreparation::Conflicted {
            base,
            recursive_base,
            conflicts,
        } => {
            check_oid(*base, format)?;
            render_recursive_base(&mut result, input, format, *base, recursive_base.as_ref())?;
            if bundle.is_some()
                || conflicts.is_empty()
                || conflicts.len() > input.limits.max_conflicts
                || conflicts.windows(2).any(|p| p[0].path > p[1].path)
            {
                return Err(invalid_report());
            }
            let mut rows = Vec::with_capacity(conflicts.len());
            for conflict in conflicts {
                if !valid_path(&conflict.path)
                    || (conflict.base.is_none()
                        && conflict.ours.is_none()
                        && conflict.theirs.is_none())
                {
                    return Err(invalid_report());
                }
                rows.push(object([
                    ("path_hex", text(hex(&conflict.path))),
                    ("root_path", Value::Bool(conflict.path.is_empty())),
                    (
                        "kind",
                        text(match conflict.kind {
                            ConflictKind::Content => "content",
                            ConflictKind::Binary => "binary",
                            ConflictKind::ModifyDelete => "modify_delete",
                            ConflictKind::TypeChange => "type_change",
                            ConflictKind::Mode => "mode",
                            ConflictKind::Opaque => "opaque",
                            ConflictKind::AttributesRequireDriver => "attributes_require_driver",
                        }),
                    ),
                    ("base", entry(conflict.base.as_ref(), format)?),
                    ("ours", entry(conflict.ours.as_ref(), format)?),
                    ("theirs", entry(conflict.theirs.as_ref(), format)?),
                ]));
            }
            result.insert("state".into(), text("conflicted"));
            result.insert("merge_base".into(), text(raw_oid(*base)));
            result.insert("conflicts".into(), Value::Array(rows));
        }
        MergePreparation::AlreadyUpToDate { target } => {
            if bundle.is_some() || *target != subject.target_tip {
                return Err(invalid_report());
            }
            result.insert("state".into(), text("already_up_to_date"));
        }
    }
    Ok(result)
}

fn render_recursive_base(
    result: &mut Object,
    input: &Input,
    format: GitHashAlgorithm,
    anchor: GitOid,
    receipt: Option<&RecursiveMergeBase>,
) -> Result<(), ToolError> {
    let Some(receipt) = receipt else {
        return if input.profile == MergeProfile::RecursivePathMergeV1 {
            Err(invalid_report())
        } else {
            Ok(())
        };
    };
    if input.profile != MergeProfile::RecursivePathMergeV1
        || receipt.bases.first() != Some(&anchor)
        || receipt.bases.len() > input.limits.max_commits
        || receipt.bases.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(invalid_report());
    }
    for id in receipt
        .bases
        .iter()
        .copied()
        .chain(std::iter::once(receipt.tree))
    {
        check_oid(id, format)?;
    }
    result.insert(
        "recursive_base".into(),
        object([
            (
                "bases",
                Value::Array(receipt.bases.iter().map(|id| text(raw_oid(*id))).collect()),
            ),
            ("tree", text(raw_oid(receipt.tree))),
        ]),
    );
    Ok(())
}

pub(super) fn valid_path(path: &[u8]) -> bool {
    path.len() <= 4096
        && !path.contains(&0)
        && (path.is_empty()
            || path
                .split(|b| *b == b'/')
                .all(|p| !p.is_empty() && p != b"." && p != b".."))
}
pub(super) fn entry(
    entry: Option<&MergeEntry>,
    format: GitHashAlgorithm,
) -> Result<Value, ToolError> {
    let Some(entry) = entry else {
        return Ok(Value::Null);
    };
    check_oid(entry.oid, format)?;
    if entry.name.is_empty()
        || !valid_path(&entry.name)
        || entry.name.contains(&b'/')
        || !matches!(
            entry.mode,
            0o040000 | 0o100644 | 0o100755 | 0o120000 | 0o160000
        )
    {
        return Err(invalid_report());
    }
    Ok(object([
        ("name_hex", text(hex(&entry.name))),
        ("oid", text(raw_oid(entry.oid))),
        ("mode", text(format!("{:06o}", entry.mode))),
    ]))
}
pub(super) fn preparation_error(error: NodeWorkspaceRefusal) -> ToolError {
    if let Some(error) = preparation_work_refusal(&error, "preparation_cancelled") {
        return error;
    }
    match error {
        NodeWorkspaceRefusal::StaleWorkspaceBase => ToolError::failed("pull_subject_moved"),
        NodeWorkspaceRefusal::RefUnavailable => ToolError::failed("reference_unavailable"),
        NodeWorkspaceRefusal::MergePreparation(PreparationError::NoCommonAncestor) => {
            ToolError::failed("no_common_ancestor")
        }
        NodeWorkspaceRefusal::MergePreparation(PreparationError::MultipleMergeBases(_)) => {
            ToolError::failed("multiple_merge_bases")
        }
        NodeWorkspaceRefusal::MergePreparation(PreparationError::RecursiveBaseConflict {
            ..
        }) => ToolError::failed("recursive_merge_base_conflict"),
        _ => ToolError::failed("pull_preparation_failed"),
    }
}

#[cfg(test)]
mod tests;
