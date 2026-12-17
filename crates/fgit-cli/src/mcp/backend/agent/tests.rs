//! Real persisted node, canonical grants and MCP adapters. No credential mocks.
use super::super::super::protocol::{ReadTools, Server};
use super::*;
use fgit_identity::agent::ALL_OPERATIONS;
use fgit_node::OneNode;
use fgit_types::{GitHashAlgorithm, HeadGeneration, RepositoryId};
use support::*;

mod candidates;
mod history;
mod issue_search;
mod lifecycle;
mod milestones;
mod pull_diff;
mod pull_feedback;
mod pull_labels;
mod pull_reopen;
mod pull_retarget;
mod source;
mod source_branches;
mod source_publication;
mod support;
mod verified_blob;

#[test]
fn sponsored_profile_lists_only_exact_tools_even_with_operator_flags_planted() {
    let fixture = Fixture::new(GitHashAlgorithm::Sha1);
    let mut options = fixture.options.clone();
    // Defense in depth: even bypassing launch validation cannot widen either
    // discovery or central dispatch into broad operator groups.
    options.reads = options.reads.with_source(true);
    options.reads = options.reads.with_agent_context(true);
    options.reads = options.reads.with_artifacts(true);
    options.queues.read = true;
    options.queues.write = true;
    options.queues.land = true;
    options.writes = options.writes.with_source(true);
    options.writes = options.writes.with_default_branch(true);
    options.writes = options.writes.with_notifications(true);
    options.writes = options.writes.with_reviews(true);
    options.writes = options.writes.with_merges(true);
    options.principal = Some(SPONSOR);
    let tools = super::super::tools_for_options(&options);
    assert_eq!(tools.len(), 76);
    assert_eq!(
        operation(&options, "frankengit_source_related"),
        Some(SOURCE_HISTORY_READ)
    );
    assert_eq!(
        operation(&options, super::super::default_branch::READ),
        Some(SOURCE_READ)
    );
    assert_eq!(
        operation(&options, super::super::graph_views::READ),
        Some(SOURCE_READ)
    );
    assert!(
        tools
            .iter()
            .any(|tool| tool.name == "frankengit_discussion_append_comment")
    );
    for tool in &tools {
        assert!(operation(&options, tool.name).is_some());
    }
    for name in [
        "frankengit_source_verified_blob",
        "frankengit_source_verified_object",
        "frankengit_source_verified_ref",
    ] {
        assert_eq!(operation(&options, name), Some(SOURCE_VERIFIED_READ));
        assert!(tools.iter().any(|tool| tool.name == name));
    }
    assert_eq!(
        operation(&options, "frankengit_source_publish"),
        Some(SOURCE_PUBLISH)
    );
    assert_eq!(
        operation(&options, "frankengit_branch_create"),
        Some(SOURCE_BRANCH_CREATE)
    );
    for name in ["frankengit_pull_reviews", "frankengit_pull_checks"] {
        assert_eq!(operation(&options, name), Some(PULLS_FEEDBACK_READ));
        assert!(tools.iter().any(|tool| tool.name == name));
    }
    assert_eq!(
        operation(&options, "frankengit_pull_check_evidence"),
        Some(PULLS_CHECK_EVIDENCE_READ)
    );
    assert!(
        tools
            .iter()
            .any(|tool| tool.name == "frankengit_pull_check_evidence")
    );
    assert!(
        tools
            .iter()
            .any(|tool| tool.name == "frankengit_source_publish")
    );
    assert!(
        tools
            .iter()
            .any(|tool| tool.name == "frankengit_branch_create")
    );
    assert!(NodeTools::open(options.clone()).is_err());
    let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
    backend.options = options;
    for name in [
        "frankengit_notifications",
        "frankengit_artifact_read",
        "frankengit_pull_review",
        "frankengit_branch_transaction",
        "frankengit_branch_update",
        "frankengit_branch_delete",
        "frankengit_branch_rename",
        "frankengit_protection_show",
        "frankengit_protection_set",
        "frankengit_default_branch_set",
        "shell",
        "unknown_metadata_tool",
    ] {
        assert!(!tools.iter().any(|tool| tool.name == name), "{name}");
        assert_eq!(
            backend.call(name, &Object::new()).unwrap_err().code,
            "tool_not_granted",
            "{name}"
        );
    }
    assert_eq!(
        super::super::default_branch::write(&backend, &Object::new())
            .unwrap_err()
            .code,
        "tool_not_granted"
    );
    assert!(backend.agent.as_ref().unwrap().request.is_none());
    assert!(backend.agent.as_ref().unwrap().response.is_none());
    backend.close().unwrap();
}

#[test]
fn canonical_scope_and_launch_ceiling_are_separate_for_all_nine_metadata_operations() {
    let fixture = Fixture::new(GitHashAlgorithm::Sha256);
    let operations = [
        (ISSUES_READ, "frankengit_issue_list"),
        (ISSUES_WRITE, "frankengit_issue_open"),
        (PULLS_READ, "frankengit_pull_list"),
        (PULLS_WRITE, "frankengit_pull_open"),
        (DISCUSSIONS_READ, "frankengit_discussion_list"),
        (DISCUSSIONS_WRITE, "frankengit_discussion_open"),
        (OUTCOMES_READ, "frankengit_transaction_outcome"),
        (MILESTONES_READ, "frankengit_milestone_list"),
        (MILESTONES_WRITE, "frankengit_milestone_open"),
    ];
    let administrator = NodeTools::open(fixture.options.clone()).unwrap();
    for (index, (scope, _)) in operations.iter().enumerate() {
        issue(
            &administrator.node,
            &token(index as u8 + 1),
            grant(&administrator.node, *scope),
            &format!("scope-{index}"),
        );
    }
    administrator.close().unwrap();
    for (index, (scope, allowed)) in operations.iter().enumerate() {
        // All launch ceilings are selected; only the canonical single-bit grant
        // can authorize a call. A write grant must not silently grant reads.
        let mut backend = NodeTools::open(fixture.replacement(index as u8 + 1)).unwrap();
        for (other_scope, name) in operations {
            let retry = format!("scope-{index}-operation-{other_scope}");
            let args = match other_scope {
                ISSUES_WRITE | DISCUSSIONS_WRITE | MILESTONES_WRITE => {
                    opening(index as u64 + 100, &retry)
                }
                PULLS_WRITE => pull_opening(&fixture, index as u64 + 100, &retry),
                OUTCOMES_READ => recovery(&retry),
                _ => Object::new(),
            };
            let result = backend.call(name, &args);
            if other_scope == *scope {
                let result = result.unwrap();
                if is_write(other_scope) {
                    committed(&result);
                }
            } else {
                assert_eq!(
                    result.unwrap_err().code,
                    "agent_operation_not_granted",
                    "{allowed} must not authorize {name}"
                );
            }
            assert!(backend.agent.as_ref().unwrap().request.is_none());
        }
        // Append uses the same independent canonical discussion write grant;
        // it must not disappear from the sponsored-agent operation map or be
        // authorized by read-only, issue or PR access.
        let mut append = recovery(&format!("scope-{index}-discussion-append"));
        append.insert("number".into(), text((index as u64 + 100).to_string()));
        append.insert("body".into(), text("Independent authored reply"));
        let result = backend.call("frankengit_discussion_append_comment", &append);
        if *scope == DISCUSSIONS_WRITE {
            let result = result.unwrap();
            committed(&result);
            assert_eq!(result.object().unwrap()["expected_version"], Value::Null);
        } else {
            assert_eq!(result.unwrap_err().code, "agent_operation_not_granted");
        }
        assert!(backend.agent.as_ref().unwrap().request.is_none());
        backend.close().unwrap();
    }

    // The converse also holds: a full canonical credential cannot override a
    // narrower launch ceiling, and write-only discovery contains no reads.
    let mut options = fixture.options.clone();
    options.reads = options.reads.with_issues(false);
    options.reads = options.reads.with_discussions(false);
    options.reads = options.reads.with_pulls(false);
    options.writes = options.writes.with_discussions(false);
    options.writes = options.writes.with_pulls(false);
    options.reads = options.reads.with_outcomes(false);
    let mut backend = NodeTools::open(options).unwrap();
    assert_eq!(backend.tools().len(), 18);
    assert!(
        backend
            .tools()
            .iter()
            .all(|tool| backend.is_mutation(tool.name))
    );
    for name in [
        "frankengit_issue_list",
        "frankengit_milestone_list",
        "frankengit_transaction_outcome",
        "frankengit_pull_open",
        "frankengit_discussion_open",
        "frankengit_discussion_append_comment",
    ] {
        assert_eq!(
            backend
                .call(name, &recovery("not-executed"))
                .unwrap_err()
                .code,
            "tool_not_granted"
        );
    }
    committed(
        &backend
            .call("frankengit_issue_open", &opening(200, "write-only"))
            .unwrap(),
    );
    backend.close().unwrap();
}

#[test]
fn request_commitment_binds_every_argument_and_tool_without_transport_retry_ids() {
    let args = opening(7, "original-key");
    let original = request_commitment("frankengit_issue_open", &args).unwrap();
    assert_eq!(
        request_commitment("frankengit_issue_open", &args).unwrap(),
        original
    );
    for (field, value) in [
        ("number", "8"),
        ("expected_version", "1"),
        ("title", "different"),
        ("body", "different"),
        ("idempotency_key", "another-key"),
        ("unknown_argument", "not ignored"),
    ] {
        let mut altered = args.clone();
        altered.insert(field.into(), text(value));
        assert_ne!(
            request_commitment("frankengit_issue_open", &altered).unwrap(),
            original,
            "{field}"
        );
    }
    assert_ne!(
        request_commitment("frankengit_discussion_open", &args).unwrap(),
        original
    );
    let mut huge = args;
    huge.insert("body".into(), text("x".repeat(MAX_MESSAGE_BYTES + 1)));
    assert_eq!(
        request_commitment("frankengit_issue_open", &huge)
            .unwrap_err()
            .code,
        "agent_request_limit"
    );
}

#[test]
fn repository_incarnation_expiry_and_invalid_tokens_refuse_before_metadata_disclosure() {
    let fixture = Fixture::new(GitHashAlgorithm::Sha1);
    let mut wrong = fixture.options.clone();
    wrong.incarnation = Some(wrong_incarnation());
    assert!(NodeTools::open(wrong).is_err());
    let mut wrong = fixture.options.clone();
    wrong.repository = RepositoryId::from_bytes([0xf2; 16]);
    assert!(NodeTools::open(wrong).is_err());

    // The caller may correctly pin a different repository/incarnation. The
    // original token is still not issued in that canonical credential registry.
    for (index, repository) in [
        fixture.options.repository,
        RepositoryId::from_bytes([0xf2; 16]),
    ]
    .into_iter()
    .enumerate()
    {
        let mut foreign = fixture.options.clone();
        foreign.storage = fixture.root.join(format!("foreign-{index}"));
        foreign.repository = repository;
        let (mut node, _) = OneNode::init(config(&foreign)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        foreign.incarnation = Some(node.repository_incarnation_id());
        node.shutdown().unwrap();
        let mut backend = NodeTools::open(foreign).unwrap();
        assert_eq!(
            backend
                .call("frankengit_issue_list", &Object::new())
                .unwrap_err()
                .code,
            "agent_credential_unavailable"
        );
        backend.close().unwrap();
    }

    let administrator = NodeTools::open(fixture.options.clone()).unwrap();
    let current = now();
    for (byte, issued_at, expires_at) in [
        (0xb1, current - 3, current - 1),
        (0xb2, current + 3600, current + 7200),
    ] {
        let mut invalid_time = grant(
            &administrator.node,
            ALL_OPERATIONS & !(SOURCE_PUBLISH | SOURCE_BRANCH_CREATE),
        );
        invalid_time.issued_at = issued_at;
        invalid_time.expires_at = expires_at;
        issue(
            &administrator.node,
            &token(byte),
            invalid_time,
            &format!("invalid-time-{byte}"),
        );
    }
    administrator.close().unwrap();
    for byte in [0xb1, 0xb2, 0xb3] {
        let mut backend = NodeTools::open(fixture.replacement(byte)).unwrap();
        for (name, args) in [
            ("frankengit_issue_list", Object::new()),
            ("frankengit_issue_open", opening(1, "must-not-publish")),
            (
                "frankengit_transaction_outcome",
                recovery("must-not-publish"),
            ),
        ] {
            let error = backend.call(name, &args).unwrap_err();
            assert_eq!(error.code, "agent_credential_unavailable");
            assert!(!format!("{error:?}").contains(&token(byte)));
        }
        backend.close().unwrap();
    }
}

#[test]
fn completed_request_guards_disclosure_but_never_becomes_another_calls_authority() {
    let fixture = Fixture::new(GitHashAlgorithm::Sha256);
    let mut backend = NodeTools::open(fixture.options.clone()).unwrap();
    backend
        .call("frankengit_issue_list", &Object::new())
        .unwrap();
    assert!(backend.agent.as_ref().unwrap().request.is_none());
    assert!(backend.response_checkpoint(OUTPUT_BYTES).is_ok());
    assert!(backend.response_checkpoint(OUTPUT_BYTES + 1).is_err());
    assert_eq!(
        session(&backend, key("not-a-live-request"))
            .unwrap_err()
            .code,
        "agent_request_required"
    );
    backend
        .agent
        .as_mut()
        .unwrap()
        .response
        .as_mut()
        .unwrap()
        .constrain_deadline(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
    assert!(backend.response_checkpoint(0).is_err());
    backend.begin_message();
    assert!(backend.response_checkpoint(0).is_ok());
    backend
        .call("frankengit_issue_list", &Object::new())
        .unwrap();
    assert!(backend.response_checkpoint(0).is_ok());
    backend.finish_response();
    assert!(backend.agent.as_ref().unwrap().response.is_none());
    // Changing the token file cannot retarget this already launched process.
    std::fs::write(
        fixture.options.agent_token_file.as_ref().unwrap(),
        token(0xff),
    )
    .unwrap();
    backend
        .call("frankengit_issue_list", &Object::new())
        .unwrap();
    backend.close().unwrap();
}

#[test]
fn declared_agents_cannot_select_defaults_using_local_operator_provenance() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = Fixture::new(format);
        let mut options = fixture.options.clone();
        options.agent_token_file = None;
        options.principal = Some(AGENT);
        options.reads = options.reads.with_source(true);
        options.writes = Default::default();
        options.writes = options.writes.with_default_branch(true);
        let mut backend = NodeTools::open(options).unwrap();
        for (key, revoke_first) in [
            ("declared-agent-default", false),
            ("revoked-agent-default", true),
        ] {
            if revoke_first {
                revoke(
                    &backend.node,
                    fixture.credential_id,
                    "revoke-before-default",
                );
            }
            let command = object([
                ("expected_default", text("refs/heads/main")),
                ("reference", text("refs/heads/agent/topic")),
                ("expected_tip", text(fixture.tip.to_string())),
                ("idempotency_key", text(key)),
            ]);
            let result = backend
                .call(
                    super::super::default_branch::WRITE,
                    command.object().unwrap(),
                )
                .unwrap();
            assert_eq!(result.object().unwrap()["outcome"], text("refused"));
            assert_eq!(
                result.object().unwrap()["refusal_code"],
                text("CapabilityScopeViolation")
            );
            assert!(backend.result_is_error(super::super::default_branch::WRITE, &result));
            let observed = backend
                .call(super::super::default_branch::READ, &Object::new())
                .unwrap();
            assert_eq!(
                observed.object().unwrap()["default_reference_hex"],
                text(super::super::hex(b"refs/heads/main"))
            );
        }
        backend.close().unwrap();
    }
}
