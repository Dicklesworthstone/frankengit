//! Exact-subject PR rebase planning. The bundle belongs to the target ref;
//! approval, publication, and rewriting the original source remain separate.
mod inspection;
#[cfg(test)]
mod tests;

use super::super::super::queues;
use super::{
    AggregateVersion, CandidateBinding, GitHashAlgorithm, GitOid, NAME, NodeTools, Object,
    QUEUE_REBASE_PREPARE, REBASE_INSPECT, REBASE_PREPARE, REBASE_RESOLVE,
    RepositoryAuthorityHeadId, ReviewSubject, SUBJECT_FIELDS, Selection, ToolError, Value, binding,
    candidate_arguments, check_oid, check_selection, chunk_schema, chunks, head_token, hex,
    invalid_report, json, object, oid, oid_schema, permitted, preparation_work_refusal, prepare,
    queue, raw_oid, require_fields, required, reviews, selection, string, subject_fields,
    subject_properties, text, text_schema, unhex,
};
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::QueueNumber;
use fgit_forge::preparation::rebase::resolutions::{
    RebaseCommitResolution, RebaseResolvedStep, validate_rebase_resolutions,
};
use fgit_forge::preparation::rebase::{
    EmptyCommitPolicy, RebaseCommitter, RebasePreparation, RebaseRequest, RebaseStep,
    RebaseStepKind, RebaseStop,
};
use fgit_forge::preparation::replay::ReplayProfile;
use fgit_forge::preparation::{ConflictKind, PreparationLimits};
use fgit_node::NodeWorkspaceRefusal;
use std::collections::{BTreeMap, BTreeSet};

const MAX_COMMITS: usize = 256;
const MAX_RESULT_BYTES: usize = 1024 * 1024;
const PREPARATION_LIMITS: &[(&str, usize, usize)] = &[
    ("max_commits", MAX_COMMITS, MAX_COMMITS),
    ("max_edges", 16_384, 16_384),
    ("max_tree_entries", 100_000, 100_000),
    ("max_preparation_bytes", 256 * 1024, 1024 * 1024),
];

#[derive(Debug)]
struct Input {
    queue: Option<(QueueNumber, AggregateVersion)>,
    selection: Selection,
    request: RebaseRequest,
    committer: RebaseCommitter,
    limits: PreparationLimits,
    merge_profile: Option<ReplayProfile>,
    resolutions: Option<Vec<RebaseCommitResolution>>,
}
impl Input {
    const fn operation(&self) -> &'static str {
        if self.queue.is_some() {
            QUEUE_REBASE_PREPARE
        } else if self.resolutions.is_some() {
            REBASE_RESOLVE
        } else {
            REBASE_PREPARE
        }
    }
}

fn checkpoint(live: &mut impl FnMut() -> bool) -> Result<(), ToolError> {
    if live() {
        Ok(())
    } else {
        Err(ToolError::failed("rebase_cancelled"))
    }
}

fn bounded(value: Value, live: &mut impl FnMut() -> bool) -> Result<Value, ToolError> {
    checkpoint(live)?;
    value
        .encode(MAX_RESULT_BYTES)
        .map_err(|_| ToolError::failed("rebase_result_limit"))?;
    checkpoint(live)?;
    Ok(value)
}

fn limit(
    args: &Object,
    name: &str,
    default: usize,
    minimum: usize,
    maximum: usize,
) -> Result<usize, ToolError> {
    let value = args
        .get(name)
        .map(|value| {
            value
                .unsigned()
                .ok_or(ToolError::invalid("invalid_rebase_limit"))
        })
        .transpose()?
        .unwrap_or(default as u64);
    let value = usize::try_from(value).map_err(|_| ToolError::invalid("invalid_rebase_limit"))?;
    if !(minimum..=maximum).contains(&value) {
        return Err(ToolError::invalid("invalid_rebase_limit"));
    }
    Ok(value)
}

fn parse(args: &Object, format: GitHashAlgorithm) -> Result<Input, ToolError> {
    let operation = required(args, "operation")?;
    let resolving = match operation {
        REBASE_PREPARE | QUEUE_REBASE_PREPARE => false,
        REBASE_RESOLVE => true,
        _ => return Err(ToolError::invalid("unsupported_rebase_profile")),
    };
    let mut allowed = SUBJECT_FIELDS.to_vec();
    allowed.extend([
        "profile",
        "merge_profile",
        "upstream",
        "committer",
        "timestamp",
        "empty",
    ]);
    allowed.extend(PREPARATION_LIMITS.iter().map(|row| row.0));
    if resolving {
        allowed.push("resolutions");
    }
    if operation == QUEUE_REBASE_PREPARE {
        allowed.extend(["queue_number", "expected_queue_version"]);
    }
    require_fields(args, &allowed)?;
    if required(args, "profile")? != "path-v1" {
        return Err(ToolError::invalid("unsupported_rebase_profile"));
    }
    let merge_profile = super::super::replay::input::parse_merge_profile(args)?;
    let selection = selection(args, format)?;
    let queue = if operation == QUEUE_REBASE_PREPARE {
        selection
            .subject
            .pull_request_version
            .next()
            .map_err(|_| ToolError::invalid("pr_version_exhausted"))?;
        Some(queue::coordinates(args)?)
    } else {
        None
    };
    if resolving && selection.expected_head.is_none() {
        return Err(ToolError::invalid("resolution_snapshot_required"));
    }
    let empty = match required(args, "empty")? {
        "stop" => EmptyCommitPolicy::Stop,
        "drop" => EmptyCommitPolicy::Drop,
        "keep" => EmptyCommitPolicy::Keep,
        _ => return Err(ToolError::invalid("invalid_empty_commit_policy")),
    };
    let committer = RebaseCommitter {
        identity: required(args, "committer")?.to_owned(),
        timestamp: json::decimal(required(args, "timestamp")?)
            .map_err(|_| ToolError::invalid("invalid_timestamp"))?,
    };
    if committer.identity.len() > 1024 || committer.validate().is_err() {
        return Err(ToolError::invalid("invalid_rebase_committer"));
    }
    let bound = |name| {
        let &(_, default, maximum) = PREPARATION_LIMITS
            .iter()
            .find(|row| row.0 == name)
            .ok_or(ToolError::invalid("invalid_rebase_limit"))?;
        limit(args, name, default, 1, maximum)
    };
    let limits = PreparationLimits {
        max_commits: bound("max_commits")?,
        max_edges: bound("max_edges")?,
        max_tree_entries: bound("max_tree_entries")?,
        max_output_bytes: bound("max_preparation_bytes")?,
        max_conflicts: 64,
        max_objects: 1024,
        ..PreparationLimits::default()
    };
    limits
        .validate()
        .map_err(|_| ToolError::invalid("invalid_rebase_limit"))?;
    let request = RebaseRequest {
        source_tip: selection.subject.source_tip,
        upstream: oid(args, "upstream", format)?,
        onto: selection.subject.target_tip,
        empty,
    };
    if request.upstream == request.source_tip
        || selection.subject.source_ref == selection.subject.target_ref
    {
        return Err(ToolError::invalid("nonempty_distinct_pr_rebase_required"));
    }
    let resolutions = if resolving {
        let recipes = super::super::rebase::resolutions::parse(args, format)?;
        validate_rebase_resolutions(format, limits, &recipes)
            .map_err(|_| ToolError::invalid("invalid_rebase_resolutions"))?;
        Some(recipes)
    } else {
        None
    };
    Ok(Input {
        queue,
        selection,
        request,
        committer,
        limits,
        merge_profile,
        resolutions,
    })
}

pub(super) fn schema(operation: &str) -> Value {
    if operation == REBASE_INSPECT {
        return inspection::schema();
    }
    let mut properties = subject_properties(operation);
    properties.insert("profile".into(), object([("const", text("path-v1"))]));
    properties.insert(
        "merge_profile".into(),
        super::super::replay::input::merge_profile_schema(),
    );
    properties.insert("upstream".into(), oid_schema());
    properties.insert("committer".into(), text_schema(1024));
    properties.insert("timestamp".into(), super::super::super::decimal_schema());
    properties.insert(
        "empty".into(),
        object([
            ("type", text("string")),
            (
                "enum",
                Value::Array(vec![text("stop"), text("drop"), text("keep")]),
            ),
        ]),
    );
    for &(name, default, maximum) in PREPARATION_LIMITS {
        properties.insert(
            name.into(),
            object([
                ("type", text("integer")),
                ("minimum", json::number(1)),
                ("maximum", json::number(maximum as u64)),
                ("default", json::number(default as u64)),
            ]),
        );
    }
    let mut required = vec![
        "operation",
        "profile",
        "number",
        "expected_version",
        "expected_source",
        "expected_target",
        "policy_epoch",
        "upstream",
        "committer",
        "timestamp",
        "empty",
    ];
    if operation == QUEUE_REBASE_PREPARE {
        for name in ["queue_number", "expected_queue_version"] {
            properties.insert(name.into(), super::super::super::decimal_schema());
            required.push(name);
        }
    }
    if operation == REBASE_RESOLVE {
        properties.insert(
            "resolutions".into(),
            super::super::rebase::resolutions::schema(),
        );
        required.extend(["expected_head", "resolutions"]);
    }
    reviews::candidate_schema(properties, &required)
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    permitted(backend)?;
    if backend.options.agent_token_file.is_some() || backend.agent.is_some() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    let operation = required(args, "operation")?;
    if operation == QUEUE_REBASE_PREPARE && !backend.options.queues.read {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if operation == REBASE_INSPECT {
        return inspection::call(backend, args);
    }
    let input = parse(args, backend.options.format)?;
    let context = backend.command_context();
    checkpoint(&mut || context.is_live())?;
    let result = if let Some((number, version)) = input.queue {
        let prepared = backend
            .node
            .runtime()
            .block_on(
                backend
                    .node
                    .prepare_queue_head_rebase_bundle_with_profile_in(
                        &context,
                        number,
                        version,
                        &input.selection.subject,
                        &Default::default(),
                        input.request.upstream,
                        &input.committer,
                        input.limits,
                        input.request.empty,
                        input.merge_profile.unwrap_or(ReplayProfile::PathMergeV1),
                    ),
            )
            .map_err(|error| match error {
                NodeWorkspaceRefusal::StaleWorkspaceBase if context.is_live() => {
                    ToolError::failed("queue_subject_moved")
                }
                other => preparation_error(other, context.is_live()),
            })?;
        if prepared.number != number || prepared.expected_version != version {
            return Err(invalid_report());
        }
        Ok((
            fgit_node::PreparedPullRequestRebaseBundle {
                source_head: prepared.source_head,
                subject: prepared.subject,
                preparation: prepared.preparation,
            },
            Vec::new(),
        ))
    } else if let Some(recipes) = &input.resolutions {
        backend.node.runtime().block_on(
            backend
                .node
                .prepare_resolved_pull_request_rebase_bundle_with_profile_in(
                    &context,
                    &input.selection.subject,
                    &Default::default(),
                    input
                        .selection
                        .expected_head
                        .ok_or(ToolError::invalid("resolution_snapshot_required"))?,
                    input.request.upstream,
                    &input.committer,
                    input.limits,
                    input.request.empty,
                    recipes,
                    input.merge_profile.unwrap_or(ReplayProfile::PathMergeV1),
                ),
        )
    } else {
        backend
            .node
            .runtime()
            .block_on(
                backend
                    .node
                    .prepare_pull_request_rebase_bundle_with_profile_in(
                        &context,
                        &input.selection.subject,
                        &Default::default(),
                        input.request.upstream,
                        &input.committer,
                        input.limits,
                        input.request.empty,
                        input.merge_profile.unwrap_or(ReplayProfile::PathMergeV1),
                    ),
            )
            .map(|prepared| (prepared, Vec::new()))
    };
    let (prepared, resolved) =
        result.map_err(|error| preparation_error(error, context.is_live()))?;
    check_selection(&input.selection, &prepared.subject, prepared.source_head)?;
    if prepared.preparation.source_head != prepared.source_head {
        return Err(invalid_report());
    }
    render(backend, &input, &prepared, &resolved, &mut || {
        context.is_live()
    })
}

fn preparation_error(error: NodeWorkspaceRefusal, live: bool) -> ToolError {
    if !live {
        return ToolError::failed("rebase_cancelled");
    }
    if let Some(error) = preparation_work_refusal(&error, "rebase_cancelled") {
        return error;
    }
    if let NodeWorkspaceRefusal::RebasePreparation(error) = &error
        && (error.is_tip_moved() || error.is_snapshot_moved())
    {
        return ToolError::failed("pull_subject_moved");
    }
    prepare::preparation_error(error)
}

fn arguments(
    subject: &ReviewSubject,
    candidate: CandidateBinding,
    bytes: &[u8],
) -> Result<Value, ToolError> {
    let Value::Object(mut fields) = candidate_arguments(subject, candidate, bytes)? else {
        return Err(invalid_report());
    };
    fields.insert("method".into(), text("rebase"));
    let result = Value::Object(fields);
    result
        .encode(json::MAX_INPUT - 4096)
        .map_err(|_| ToolError::failed("candidate_arguments_limit"))?;
    Ok(result)
}

fn validate_steps(input: &Input, steps: &[RebaseStep]) -> Result<GitOid, ToolError> {
    if steps.len() > input.limits.max_commits {
        return Err(invalid_report());
    }
    let mut seen = BTreeSet::new();
    let mut rewritten = BTreeSet::new();
    let mut parent = input.request.onto;
    let mut tree = None;
    for step in steps {
        for id in [step.original, step.rewritten, step.tree] {
            check_oid(id, input.request.source_tip.algorithm())?;
        }
        if step.original == input.request.upstream || !seen.insert(step.original) {
            return Err(invalid_report());
        }
        if step.kind == RebaseStepKind::DroppedEmpty {
            if input.request.empty != EmptyCommitPolicy::Drop
                || step.rewritten != parent
                || tree.is_some_and(|value| value != step.tree)
            {
                return Err(invalid_report());
            }
        } else if step.rewritten == parent || !rewritten.insert(step.rewritten) {
            return Err(invalid_report());
        }
        parent = step.rewritten;
        tree = Some(step.tree);
    }
    Ok(parent)
}

fn render(
    backend: &NodeTools,
    input: &Input,
    prepared: &fgit_node::PreparedPullRequestRebaseBundle,
    resolved: &[RebaseResolvedStep],
    live: &mut impl FnMut() -> bool,
) -> Result<Value, ToolError> {
    checkpoint(live)?;
    let artifact = &prepared.preparation;
    let (request, steps) = match &artifact.outcome {
        RebasePreparation::Clean(plan) => (&plan.request, plan.steps.as_slice()),
        RebasePreparation::Stopped {
            request, completed, ..
        } => (request, completed.as_slice()),
    };
    if *request != input.request
        || artifact.borrowed_objects > artifact.pack_objects
        || artifact.pack_objects > input.limits.max_objects
    {
        return Err(invalid_report());
    }
    let last = validate_steps(input, steps)?;
    let resolutions = super::super::rebase::output::resolutions(
        input.resolutions.as_deref(),
        input.request.source_tip.algorithm(),
        input.limits,
        &artifact.outcome,
        resolved,
        live,
    )?;
    let mut fields = backend.header(prepared.source_head);
    fields.extend(binding(backend));
    fields.extend(subject_fields(&prepared.subject));
    if let Some(profile) = input.merge_profile {
        fields.insert("merge_profile".into(), text(profile.as_str()));
    }
    let kind = if let Some((number, version)) = input.queue {
        fields.insert("queue_number".into(), text(number.get().to_string()));
        fields.insert(
            "expected_queue_version".into(),
            text(version.get().to_string()),
        );
        "queue_rebase_preparation"
    } else {
        "pull_rebase_preparation"
    };
    fields.extend([
        ("type".into(), text(kind)),
        ("schema_version".into(), json::number(1)),
        ("operation".into(), text(input.operation())),
        ("profile".into(), text("path-v1")),
        ("method".into(), text("rebase")),
        ("upstream".into(), text(raw_oid(request.upstream))),
        (
            "snapshot_token".into(),
            text(head_token(prepared.source_head)),
        ),
        (
            "empty".into(),
            text(match request.empty {
                EmptyCommitPolicy::Stop => "stop",
                EmptyCommitPolicy::Drop => "drop",
                EmptyCommitPolicy::Keep => "keep",
            }),
        ),
        ("committer".into(), text(&input.committer.identity)),
        (
            "timestamp".into(),
            text(input.committer.timestamp.to_string()),
        ),
        ("objects_staged".into(), Value::Bool(false)),
        ("transaction_created".into(), Value::Bool(false)),
        ("publication_authorized".into(), Value::Bool(false)),
        ("inspection_performed".into(), Value::Bool(false)),
        ("original_authors_preserved".into(), Value::Bool(true)),
        ("original_messages_preserved".into(), Value::Bool(true)),
        ("original_signatures_copied".into(), Value::Bool(false)),
        ("author_identity_verified".into(), Value::Bool(false)),
        ("candidate_available".into(), Value::Bool(false)),
        ("candidate_commit".into(), Value::Null),
        ("root_tree".into(), Value::Null),
        ("bundle_sha256".into(), Value::Null),
        ("candidate_arguments".into(), Value::Null),
        ("publication_arguments".into(), Value::Null),
        ("inspection_arguments".into(), Value::Null),
        ("publication_tool".into(), Value::Null),
        ("inspection_tool".into(), Value::Null),
        ("review_tool".into(), Value::Null),
        ("step_count".into(), text(steps.len().to_string())),
        (
            "resolution_profile".into(),
            if input.resolutions.is_some() {
                text("original-commit-path-v1")
            } else {
                Value::Null
            },
        ),
        (
            "resolution_input_commits".into(),
            text(input.resolutions.as_ref().map_or(0, Vec::len).to_string()),
        ),
        (
            "resolution_consumed_commits".into(),
            text(resolved.len().to_string()),
        ),
        ("resolutions".into(), resolutions),
    ]);
    let mut mappings = Vec::with_capacity(steps.len());
    for step in steps {
        checkpoint(live)?;
        mappings.push(object([
            ("original", text(raw_oid(step.original))),
            ("rewritten", text(raw_oid(step.rewritten))),
            ("tree", text(raw_oid(step.tree))),
            (
                "kind",
                text(match step.kind {
                    RebaseStepKind::Replayed => "replayed",
                    RebaseStepKind::PreservedEmpty => "preserved_empty",
                    RebaseStepKind::DroppedEmpty => "dropped_empty",
                }),
            ),
        ]));
    }
    fields.insert("steps".into(), Value::Array(mappings));
    match &artifact.outcome {
        RebasePreparation::Clean(plan) => {
            if plan.steps.is_empty()
                || plan.commit == request.onto
                || last != plan.commit
                || plan.steps.last().is_none_or(|step| {
                    step.original != request.source_tip || step.tree != plan.tree
                })
                || plan.objects.len() > input.limits.max_objects
            {
                return Err(invalid_report());
            }
            let mut objects = BTreeMap::new();
            let mut retained = 0usize;
            for object in &plan.objects {
                checkpoint(live)?;
                retained = retained
                    .checked_add(object.body.len())
                    .filter(|value| *value <= input.limits.max_output_bytes)
                    .ok_or_else(invalid_report)?;
                if git_object_id(backend.options.format, object.kind, &object.body) != object.id
                    || objects.insert(object.id, object).is_some()
                {
                    return Err(invalid_report());
                }
            }
            let mut parent = request.onto;
            for step in &plan.steps {
                if step.kind != RebaseStepKind::DroppedEmpty {
                    let object = objects.get(&step.rewritten).ok_or_else(invalid_report)?;
                    let prefix = format!("tree {}\nparent {}\nauthor ", step.tree, parent);
                    if object.kind != GitObjectKind::Commit
                        || !object.body.starts_with(prefix.as_bytes())
                    {
                        return Err(invalid_report());
                    }
                }
                parent = step.rewritten;
            }
            let bytes = artifact.bundle.as_deref().ok_or_else(invalid_report)?;
            let digest = sha256_digest(bytes);
            let candidate = CandidateBinding {
                merge_base: request.upstream,
                commit: plan.commit,
            };
            let handoff = arguments(&prepared.subject, candidate, bytes)?;
            let (publisher, publication) = if let Some((number, version)) = input.queue {
                let incarnation = backend.node.repository_incarnation_id();
                let fields = queue::landing_fields(
                    number,
                    version,
                    &prepared.subject,
                    incarnation,
                    candidate,
                    bytes,
                )?;
                let command =
                    queues::parse_rebase_landing(&fields, backend.options.format, incarnation)
                        .map_err(|_| invalid_report())?;
                if command.number != number
                    || command.expected_version != version
                    || command.pull_request != prepared.subject.pull_request
                    || command.expected_pull_request_version
                        != prepared.subject.pull_request_version
                    || command.expected_policy_epoch != prepared.subject.policy_epoch
                    || command.merge != candidate.merge(&prepared.subject)
                {
                    return Err(invalid_report());
                }
                (queues::LAND_REBASE, queue::finish_landing(fields)?)
            } else {
                (super::super::super::merge_writes::NAME, handoff.clone())
            };
            let mut inspect = handoff.object().ok_or_else(invalid_report)?.clone();
            inspect.insert("operation".into(), text(REBASE_INSPECT));
            inspect.insert(
                "expected_head".into(),
                text(head_token(prepared.source_head)),
            );
            inspect.insert("expected_bundle_sha256".into(), text(hex(&digest)));
            let inspect = Value::Object(inspect);
            inspect
                .encode(json::MAX_INPUT - 4096)
                .map_err(|_| ToolError::failed("candidate_arguments_limit"))?;
            fields.extend([
                ("state".into(), text("clean")),
                ("complete".into(), Value::Bool(true)),
                ("candidate_available".into(), Value::Bool(true)),
                ("candidate_commit".into(), text(raw_oid(plan.commit))),
                ("root_tree".into(), text(raw_oid(plan.tree))),
                ("merge_base".into(), text(raw_oid(request.upstream))),
                ("bundle_sha256".into(), text(hex(&digest))),
                ("bundle_bytes".into(), text(bytes.len().to_string())),
                ("candidate_arguments".into(), handoff),
                ("publication_arguments".into(), publication),
                ("inspection_arguments".into(), inspect),
                ("inspection_tool".into(), text(NAME)),
                ("review_tool".into(), text(reviews::NAME)),
                ("publication_tool".into(), text(publisher)),
            ]);
        }
        RebasePreparation::Stopped {
            original, reason, ..
        } => {
            if artifact.bundle.is_some()
                || artifact.pack_objects != 0
                || artifact.borrowed_objects != 0
                || *original == request.upstream
                || steps.iter().any(|step| step.original == *original)
            {
                return Err(invalid_report());
            }
            check_oid(*original, backend.options.format)?;
            let state = match reason {
                RebaseStop::BecameEmpty => "became_empty",
                RebaseStop::Conflicted(conflicts) => {
                    if conflicts.is_empty()
                        || conflicts.len() > input.limits.max_conflicts
                        || conflicts
                            .windows(2)
                            .any(|rows| rows[0].path >= rows[1].path)
                    {
                        return Err(invalid_report());
                    }
                    let mut rows = Vec::with_capacity(conflicts.len());
                    for conflict in conflicts {
                        checkpoint(live)?;
                        if !prepare::valid_path(&conflict.path) {
                            return Err(invalid_report());
                        }
                        rows.push(object([
                            ("path_hex", text(hex(&conflict.path))),
                            (
                                "kind",
                                text(match conflict.kind {
                                    ConflictKind::Content => "content",
                                    ConflictKind::Binary => "binary",
                                    ConflictKind::ModifyDelete => "modify_delete",
                                    ConflictKind::TypeChange => "type_change",
                                    ConflictKind::Mode => "mode",
                                    ConflictKind::Opaque => "opaque",
                                    ConflictKind::AttributesRequireDriver => {
                                        "attributes_require_driver"
                                    }
                                }),
                            ),
                            (
                                "base",
                                prepare::entry(conflict.base.as_ref(), backend.options.format)?,
                            ),
                            (
                                "ours",
                                prepare::entry(conflict.ours.as_ref(), backend.options.format)?,
                            ),
                            (
                                "theirs",
                                prepare::entry(conflict.theirs.as_ref(), backend.options.format)?,
                            ),
                        ]));
                    }
                    fields.insert("conflicts".into(), Value::Array(rows));
                    "conflicted"
                }
            };
            fields.extend([
                ("state".into(), text(state)),
                ("complete".into(), Value::Bool(false)),
                ("stopped_commit".into(), text(raw_oid(*original))),
            ]);
        }
    }
    bounded(Value::Object(fields), live)
}
