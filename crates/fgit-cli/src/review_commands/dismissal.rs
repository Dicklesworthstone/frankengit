//! Exact prior-review dismissal by an independently authenticated administrator.
use super::{
    AggregateVersion, CandidateBinding, DecisionOutcome, IdempotencyKey, LoopbackReceiveSession,
    Mode, NodeConfig, OneNode, PolicyEpoch, PrincipalId, RefName, ReviewSubject, Scope, decimal,
    describe, flags, parse_oid, quote, required, scope_fields, subject_fields,
    write_terminal_receipt,
};
use fgit_forge::event::review::DismissReviewCommand;

struct Options {
    scope: Scope,
    principal: PrincipalId,
    key: Vec<u8>,
    command: DismissReviewCommand,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let (scope, fields, _) = flags(args, Mode::Dismiss)?;
    let principal = PrincipalId::from_hex(required(&fields, "--principal")?)
        .map_err(|_| "invalid administrator principal")?;
    let key = required(&fields, "--idempotency-key")?.as_bytes().to_vec();
    IdempotencyKey::new(key.clone()).map_err(|_| "invalid bounded idempotency key")?;
    let version = |name| -> Result<AggregateVersion, String> {
        AggregateVersion::try_new(decimal(required(&fields, name)?)?)
            .ok_or_else(|| format!("{name} must be positive"))
    };
    let epoch = |name| -> Result<PolicyEpoch, String> {
        PolicyEpoch::try_new(decimal(required(&fields, name)?)?)
            .map_err(|_| format!("invalid {name}"))
    };
    let subject = ReviewSubject {
        pull_request: scope.number,
        pull_request_version: version("--expected-version")?,
        source_ref: RefName::try_new(required(&fields, "--source-ref")?.as_bytes())
            .map_err(|_| "invalid source ref")?,
        target_ref: RefName::try_new(required(&fields, "--target-ref")?.as_bytes())
            .map_err(|_| "invalid target ref")?,
        source_tip: parse_oid(required(&fields, "--source-tip")?)?,
        target_tip: parse_oid(required(&fields, "--target-tip")?)?,
        policy_epoch: epoch("--policy-epoch")?,
    };
    let candidate = match (fields.get("--merge-base"), fields.get("--candidate")) {
        (None, None) => None,
        (Some(base), Some(commit)) => Some(CandidateBinding {
            merge_base: parse_oid(base)?,
            commit: parse_oid(commit)?,
        }),
        _ => {
            return Err(
                "--merge-base and --candidate must name the exact prior pair together".into(),
            );
        }
    };
    let command = DismissReviewCommand {
        expected_version: version("--review-version")?,
        reviewer: PrincipalId::from_hex(required(&fields, "--reviewer")?)
            .map_err(|_| "invalid targeted reviewer")?,
        subject,
        candidate,
        policy_epoch: epoch("--expected-policy-epoch")?,
        reason: required(&fields, "--reason")?.to_owned(),
    };
    command
        .proposed_event(principal, command.subject.source_tip.algorithm())
        .map_err(|_| "invalid exact dismissal command")?;
    Ok(Options {
        scope,
        principal,
        key,
        command,
    })
}

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    let options = parse(args)?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(
            options.scope.storage.clone(),
            options.scope.tenant,
            options.scope.repository,
        )
        .with_object_format(options.command.subject.source_tip.algorithm()),
    )
    .map_err(|error| error.to_string())?;
    let operation = (|| -> Result<_, String> {
        node.bring_into_service_at_current_head()
            .map(|_| ())
            .map_err(|error| error.to_string())?;
        let request = fgit_cli::command_request_context(&node);
        let session = LoopbackReceiveSession::authenticated(
            options.principal,
            IdempotencyKey::new(options.key.clone()).map_err(|error| error.to_string())?,
        );
        node.runtime()
            .block_on(node.admit_review_dismissal_durable_in(
                &request,
                &session,
                &options.command,
                Default::default(),
            ))
            .map_err(|error| error.to_string())
    })();
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    let (tx, terminal) = operation.map_err(|error| format!(
        "no terminal dismissal outcome returned: {error}{}; reconcile the identical administrator, targeted reviewer, old review subject, authorization epoch and key; this is not evidence of non-commit",
        cleanup.as_ref().map_or_else(String::new, |error| format!("; node shutdown also failed: {error}"))))?;
    let (status, published, rcr, code, refusal) = match terminal.outcome {
        DecisionOutcome::Committed {
            repository_commit_id,
        } => (
            "committed",
            true,
            quote(&repository_commit_id.to_string()),
            "null".into(),
            "null".into(),
        ),
        DecisionOutcome::Refused {
            code,
            refusal_record_id,
        } => (
            "refused",
            false,
            "null".into(),
            quote(&format!("{code:?}")),
            quote(&refusal_record_id.to_string()),
        ),
    };
    let command = &options.command;
    let receipt = format!(
        concat!(
            "{{\"schema_version\":1,\"type\":\"review_dismissal_publication\",{}, {},",
            "\"principal\":{},\"reviewer\":{},\"decision\":\"dismiss\",\"reason\":{},",
            "\"expected_review_version\":{},\"dismissal_policy_epoch\":{},",
            "\"outcome\":{},\"published_to_repository\":{},\"git_refs_changed\":false,",
            "\"tx_id\":{},\"decision_sequence\":{},\"repository_commit_id\":{},",
            "\"refusal_code\":{},\"refusal_record_id\":{},\"node_closed\":{},\"cleanup_error\":{},",
            "\"delivery_acknowledged\":null}}"
        ),
        scope_fields(&options.scope),
        subject_fields(&command.subject, command.candidate),
        quote(&options.principal.to_string()),
        quote(&command.reviewer.to_string()),
        quote(&command.reason),
        command.expected_version.get(),
        command.policy_epoch.get(),
        quote(status),
        published,
        quote(&tx.to_string()),
        terminal.decision_sequence.get(),
        rcr,
        code,
        refusal,
        cleanup.is_none(),
        cleanup.as_deref().map_or_else(|| "null".into(), quote)
    );
    write_terminal_receipt(&mut std::io::stdout().lock(), &receipt, tx, &terminal).map_err(
        |error| {
            format!(
                "{error}{}",
                cleanup.as_ref().map_or_else(String::new, |cleanup| format!(
                    "; shutdown also failed: {cleanup}"
                ))
            )
        },
    )?;
    if let Some(error) = cleanup {
        return Err(format!(
            "{}; node shutdown failed: {error}",
            describe(tx, &terminal)
        ));
    }
    Ok(if published { 0 } else { 3 })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(_format: &str, width: usize) -> Vec<String> {
        [
            "/private/repo".into(),
            "11".repeat(16),
            "22".repeat(16),
            "1".into(),
            "--trusted-local".into(),
            "--principal".into(),
            "33".repeat(16),
            "--reviewer".into(),
            "44".repeat(16),
            "--idempotency-key".into(),
            "dismiss-old".into(),
            "--review-version".into(),
            "2".into(),
            "--expected-version".into(),
            "3".into(),
            "--source-ref".into(),
            "refs/heads/topic".into(),
            "--target-ref".into(),
            "refs/heads/main".into(),
            "--source-tip".into(),
            "aa".repeat(width),
            "--target-tip".into(),
            "bb".repeat(width),
            "--policy-epoch".into(),
            "1".into(),
            "--expected-policy-epoch".into(),
            "4".into(),
            "--reason".into(),
            "Superseded review".into(),
        ]
        .into()
    }
    #[test]
    fn dismissal_preserves_old_subject_and_separate_actor_and_current_epoch() {
        for (format, width) in [("sha1", 20), ("sha256", 32)] {
            let mut input = args(format, width);
            let parsed = parse(&input).unwrap();
            assert_ne!(parsed.principal, parsed.command.reviewer);
            assert_eq!(parsed.command.subject.policy_epoch.get(), 1);
            assert_eq!(parsed.command.policy_epoch.get(), 4);
            assert!(parsed.command.candidate.is_none());
            input.extend(["--merge-base".into(), "cc".repeat(width)]);
            assert!(parse(&input).is_err());
            input.extend(["--candidate".into(), "dd".repeat(width)]);
            assert!(parse(&input).unwrap().command.candidate.is_some());
        }
    }
    #[test]
    fn dismissal_refuses_missing_identity_zero_version_and_authority_overrides() {
        let good = args("sha1", 20);
        for field in [
            "--reviewer",
            "--review-version",
            "--expected-policy-epoch",
            "--reason",
        ] {
            let mut bad = good.clone();
            let at = bad.iter().position(|value| value == field).unwrap();
            bad.drain(at..at + 2);
            assert!(parse(&bad).is_err(), "missing {field}");
        }
        for (field, value) in [
            ("--review-version", "0"),
            ("--reason", " "),
            ("--expected-policy-epoch", "01"),
        ] {
            let mut bad = good.clone();
            let at = bad.iter().position(|item| item == field).unwrap();
            bad[at + 1] = value.into();
            assert!(parse(&bad).is_err());
        }
        for field in ["--bundle", "--method", "--force", "--decision"] {
            let mut bad = good.clone();
            bad.extend([field.into(), "bad".into()]);
            assert!(parse(&bad).is_err());
        }
    }
}
