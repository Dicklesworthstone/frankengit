//! Administrator dismissal is available only in the separate protection profile.
use super::super::{decimal_schema, pull_writes, review_writes};
use super::{
    Object, ProtectionTools, Tool, ToolError, Value, canonical_principal, json, mutations, object,
    require_fields, text,
};
use fgit_forge::event::review::{CandidateBinding, DismissReviewCommand, ReviewSubject};
use fgit_forge::{AggregateVersion, PullRequestNumber};
use fgit_types::{GitHashAlgorithm, PolicyEpoch};

pub(super) const NAME: &str = "frankengit_pull_review_dismiss";
const FIELDS: &[&str] = &[
    "number",
    "expected_version",
    "idempotency_key",
    "source_reference",
    "source_reference_hex",
    "target_reference",
    "target_reference_hex",
    "expected_source",
    "expected_target",
    "merge_base",
    "candidate_commit",
    "policy_epoch",
    "reviewer",
    "review_version",
    "expected_policy_epoch",
    "reason",
];

pub(super) fn tool() -> Tool {
    let mut properties = review_writes::properties();
    properties.remove("bundle_hex_chunks");
    properties.insert(
        "reviewer".into(),
        object([
            ("type", text("string")),
            ("pattern", text("^[0-9a-f]{32}$")),
        ]),
    );
    for name in [
        "number",
        "expected_version",
        "review_version",
        "policy_epoch",
        "expected_policy_epoch",
    ] {
        let mut schema = decimal_schema();
        if let Value::Object(fields) = &mut schema {
            fields.insert("pattern".into(), text("^[1-9][0-9]*$"));
        }
        properties.insert(name.into(), schema);
    }
    let mut reason =
        mutations::text_schema(fgit_forge::event::review::MAX_REVIEW_REASON_BYTES as u64);
    if let Value::Object(fields) = &mut reason {
        fields.insert("minLength".into(), json::number(1));
    }
    properties.insert("reason".into(), reason);
    let mut schema = review_writes::candidate_schema(
        properties,
        &[
            "number",
            "expected_version",
            "idempotency_key",
            "expected_source",
            "expected_target",
            "policy_epoch",
            "reviewer",
            "review_version",
            "expected_policy_epoch",
            "reason",
        ],
    );
    if let Value::Object(fields) = &mut schema {
        fields.insert(
            "dependentRequired".into(),
            object([
                ("merge_base", Value::Array(vec![text("candidate_commit")])),
                ("candidate_commit", Value::Array(vec![text("merge_base")])),
            ]),
        );
    }
    Tool {
        name: NAME,
        description: "Dismiss one exact prior review using the protection-administrator profile's explicit write grant. The authenticated launch principal must still be a canonical administrator at the named current expected_policy_epoch. reviewer is the original vote owner; policy_epoch and all PR/ref/candidate coordinates preserve that old vote. Supply both candidate fields or neither exactly as recorded. Requires a positive review_version, nonempty reason and original retry key. No bundle, impersonation, approval or ref change.",
        schema,
    }
}

fn parse(args: &Object, format: GitHashAlgorithm) -> Result<DismissReviewCommand, ToolError> {
    require_fields(args, FIELDS)?;
    mutations::key(args)?;
    let version = |name| {
        AggregateVersion::try_new(mutations::number(args, name)?)
            .ok_or(ToolError::invalid("positive_version_required"))
    };
    let epoch = |name| {
        PolicyEpoch::try_new(mutations::number(args, name)?)
            .map_err(|_| ToolError::invalid("invalid_policy_epoch"))
    };
    let subject = ReviewSubject {
        pull_request: PullRequestNumber::try_new(mutations::number(args, "number")?)
            .ok_or(ToolError::invalid("positive_pull_number_required"))?,
        pull_request_version: version("expected_version")?,
        source_ref: pull_writes::branch(args, "source_reference", "source_reference_hex")?,
        target_ref: pull_writes::branch(args, "target_reference", "target_reference_hex")?,
        source_tip: pull_writes::oid(args, "expected_source", format)?,
        target_tip: pull_writes::oid(args, "expected_target", format)?,
        policy_epoch: epoch("policy_epoch")?,
    };
    let candidate = match (
        args.contains_key("merge_base"),
        args.contains_key("candidate_commit"),
    ) {
        (false, false) => None,
        (true, true) => Some(CandidateBinding {
            merge_base: pull_writes::oid(args, "merge_base", format)?,
            commit: pull_writes::oid(args, "candidate_commit", format)?,
        }),
        _ => return Err(ToolError::invalid("complete_prior_candidate_required")),
    };
    let reason = mutations::body(args, "reason")?.ok_or(ToolError::invalid("reason_required"))?;
    if reason.trim().is_empty() {
        return Err(ToolError::invalid("reason_required"));
    }
    let command = DismissReviewCommand {
        expected_version: version("review_version")?,
        reviewer: canonical_principal(mutations::required(args, "reviewer")?)?,
        subject,
        candidate,
        policy_epoch: epoch("expected_policy_epoch")?,
        reason,
    };
    command
        .expected_version
        .next()
        .map_err(|_| ToolError::invalid("review_version_exhausted"))?;
    if let Some(candidate) = command.candidate {
        candidate
            .validate(&command.subject)
            .map_err(|_| ToolError::invalid("invalid_candidate_binding"))?;
    }
    Ok(command)
}

pub(super) fn call(tools: &ProtectionTools, args: &Object) -> Result<Value, ToolError> {
    if !tools.write {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    let backend = &tools.backend;
    let command = parse(args, backend.options.format)?;
    let session = mutations::session(backend, mutations::key(args)?)?;
    let actor = session
        .authenticated_session()
        .ok_or(ToolError::invalid("principal_not_bound"))?
        .principal_id();
    command
        .proposed_event(actor, backend.options.format)
        .map_err(|_| ToolError::invalid("invalid_review_dismissal"))?;
    let context = fgit_cli::command_request_context(&backend.node);
    let (tx, terminal) = backend
        .node
        .runtime()
        .block_on(backend.node.admit_review_dismissal_durable_in(
            &context,
            &session,
            &command,
            Default::default(),
        ))
        .map_err(|_| ToolError::uncertain("mutation_outcome_unknown"))?;
    let mut result = mutations::binding(backend, actor, false);
    result.extend(mutations::terminal(tx, &terminal));
    for name in FIELDS
        .iter()
        .copied()
        .filter(|name| *name != "idempotency_key")
    {
        if let Some(value) = args.get(name) {
            result.insert(name.into(), value.clone());
        }
    }
    result.insert("type".into(), text("review_dismissal_publication"));
    result.insert("decision".into(), text("dismiss"));
    result.insert("actor".into(), text(actor.to_string()));
    result.insert(
        "dismissal_policy_epoch".into(),
        text(command.policy_epoch.get().to_string()),
    );
    result.insert("complete".into(), Value::Bool(true));
    result.insert("refs_changed".into(), Value::Bool(false));
    result.insert("approvals_satisfy_policy".into(), Value::Null);
    result.insert("delivery_acknowledged".into(), Value::Null);
    result.insert("historical_outcome".into(), Value::Bool(true));
    Ok(Value::Object(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(format: GitHashAlgorithm) -> Object {
        let Value::Object(args) = object([
            ("number", text("7")),
            ("expected_version", text("2")),
            ("review_version", text("3")),
            ("reviewer", text("11".repeat(16))),
            ("idempotency_key", text("original-dismissal-key")),
            ("source_reference", text("refs/heads/topic")),
            ("target_reference", text("refs/heads/main")),
            ("expected_source", text("aa".repeat(format.digest_len()))),
            ("expected_target", text("bb".repeat(format.digest_len()))),
            ("policy_epoch", text("1")),
            ("expected_policy_epoch", text("4")),
            ("reason", text("Stale approval superseded")),
        ]) else {
            unreachable!()
        };
        args
    }
    #[test]
    fn dismissal_keeps_original_subject_epoch_and_optional_candidate() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let mut input = args(format);
            let command = parse(&input, format).unwrap();
            assert_eq!(command.subject.policy_epoch.get(), 1);
            assert_eq!(command.policy_epoch.get(), 4);
            assert!(command.candidate.is_none());
            input.insert("merge_base".into(), text("cc".repeat(format.digest_len())));
            assert!(parse(&input, format).is_err());
            input.insert(
                "candidate_commit".into(),
                text("dd".repeat(format.digest_len())),
            );
            assert!(parse(&input, format).unwrap().candidate.is_some());
        }
    }
    #[test]
    fn dismissal_refuses_forged_actor_missing_identity_and_new_stream() {
        let good = args(GitHashAlgorithm::Sha1);
        for field in [
            "reviewer",
            "review_version",
            "expected_policy_epoch",
            "reason",
        ] {
            let mut bad = good.clone();
            bad.remove(field);
            assert!(parse(&bad, GitHashAlgorithm::Sha1).is_err());
        }
        for field in [
            "actor",
            "principal",
            "bundle_hex_chunks",
            "decision",
            "force",
            "method",
        ] {
            let mut bad = good.clone();
            bad.insert(field.into(), text("injected"));
            assert!(parse(&bad, GitHashAlgorithm::Sha1).is_err());
        }
        for (field, value) in [
            ("review_version", "0"),
            ("reason", " "),
            ("expected_policy_epoch", "01"),
        ] {
            let mut bad = good.clone();
            bad.insert(field.into(), text(value));
            assert!(parse(&bad, GitHashAlgorithm::Sha1).is_err());
        }
        let schema = tool().schema;
        assert_eq!(
            schema.object().unwrap()["additionalProperties"],
            Value::Bool(false)
        );
        assert!(
            !schema.object().unwrap()["properties"]
                .object()
                .unwrap()
                .contains_key("principal")
        );
    }
}
