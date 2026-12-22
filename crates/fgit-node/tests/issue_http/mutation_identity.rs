//! Real issue publication under credential rotation and instance replacement.
//! Equality guards constrain authenticated identity before any seal or decision.
use super::*;

fn scoped(incarnation: &str, actor: u8, body: &str) -> String {
    format!(
        "{body}&expected_principal={}&expected_incarnation={incarnation}",
        principal(actor),
    )
}

fn identity(reply: &Reply, incarnation: &str, actor: u8) {
    assert!(
        reply
            .body
            .contains(&format!("\"principal_id\":\"{}\"", principal(actor))),
        "{}",
        reply.raw,
    );
    assert!(
        reply
            .body
            .contains(&format!("\"repository_incarnation\":\"{incarnation}\"")),
        "{}",
        reply.raw,
    );
    assert_eq!(reply.body.matches("\"repository_incarnation\":").count(), 1);
}

fn rejected(reply: &Reply, expected_status: u16, code: &str) {
    status(reply, expected_status);
    assert!(
        reply.body.contains(&format!("\"code\":\"{code}\"")),
        "{}",
        reply.raw
    );
    assert!(
        reply.body.contains("\"outcome_unknown\":false"),
        "{}",
        reply.raw
    );
    assert!(
        !reply.body.contains("\"tx_id\":"),
        "a guard failure is not a decision"
    );
    assert!(
        !reply.body.contains("\"repository_incarnation\":"),
        "{}",
        reply.raw
    );
}

fn generation(node: &OneNode) -> u64 {
    node.runtime()
        .block_on(node.materialize_admission())
        .unwrap()
        .basis()
        .generation()
        .get()
}

#[test]
fn scoped_issue_retries_keep_original_commits_and_refusals_after_rotation_and_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let configuration = config(&root, format);
        let node = start_node(configuration.clone());
        let before = generation(&node);
        let incarnation = node.repository_incarnation_id().to_string();
        let path = root.0.join("credentials");
        let header = grants(&node, &path);
        let server = Server::start(node, path.clone(), 7, true);
        let opening = scoped(
            &incarnation,
            0xc1,
            "expected_version=0&title=Imported&body=Retained",
        );
        let original = post(
            &server,
            "/api/v1/issues/1/open",
            'c',
            "scoped-open",
            &opening,
            true,
        );
        committed(&original);
        identity(&original, &incarnation, 0xc1);

        let closing = scoped(&incarnation, 0xc1, "expected_version=9");
        let refusal = post(
            &server,
            "/api/v1/issues/1/close",
            'c',
            "scoped-refusal",
            &closing,
            false,
        );
        status(&refusal, 409);
        assert!(refusal.body.contains("\"outcome\":\"refused\""));
        identity(&refusal, &incarnation, 0xc1);

        replace(
            &path,
            &(header + &row('a', 0xa1, "issues-read") + &row('f', 0xc1, "issues-write")),
        );
        status(
            &post(
                &server,
                "/api/v1/issues/1/open",
                'c',
                "scoped-open",
                &opening,
                false,
            ),
            401,
        );
        let retry = post(
            &server,
            "/api/v1/issues/1/open",
            'f',
            "scoped-open",
            &opening,
            false,
        );
        assert_eq!(retry.status, original.status);
        assert_eq!(
            retry.body, original.body,
            "rotated transport retains the original terminal"
        );
        let repeated_refusal = post(
            &server,
            "/api/v1/issues/1/close",
            'f',
            "scoped-refusal",
            &closing,
            true,
        );
        assert_eq!(repeated_refusal.status, refusal.status);
        assert_eq!(repeated_refusal.body, refusal.body);
        let comment = post(
            &server,
            "/api/v1/issues/1/comment",
            'f',
            "scoped-comment",
            &scoped(&incarnation, 0xc1, "expected_version=1&body=Continued"),
            false,
        );
        committed(&comment);
        identity(&comment, &incarnation, 0xc1);
        let current = get(&server, "/api/v1/issues/1", 'a');
        status(&current, 200);
        assert!(current.body.contains("\"version\":2"));
        assert!(current.body.contains("\"comments\":1"));
        assert_eq!(server.finish().accepted_sessions(), 7);

        let node = reopened(configuration.clone());
        assert_eq!(
            generation(&node),
            before + 3,
            "two commits and one terminal refusal"
        );
        let server = Server::start(node, path, 3, true);
        let retry = post(
            &server,
            "/api/v1/issues/1/open",
            'f',
            "scoped-open",
            &opening,
            true,
        );
        assert_eq!(retry.body, original.body);
        let retry = post(
            &server,
            "/api/v1/issues/1/close",
            'f',
            "scoped-refusal",
            &closing,
            false,
        );
        assert_eq!(retry.body, refusal.body);
        status(&get(&server, "/api/v1/issues/1", 'a'), 200);
        assert_eq!(server.finish().accepted_sessions(), 3);
        let node = reopened(configuration);
        assert_eq!(
            generation(&node),
            before + 3,
            "reopen retries cannot publish another decision"
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn identity_guard_refusals_publish_nothing_and_do_not_poison_the_original_key() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let configuration = config(&root, format);
        let node = start_node(configuration.clone());
        let before = generation(&node);
        let incarnation = node.repository_incarnation_id().to_string();
        let wrong_incarnation = if incarnation == "ee".repeat(16) {
            "dd".repeat(16)
        } else {
            "ee".repeat(16)
        };
        let path = root.0.join("credentials");
        grants(&node, &path);
        let mutations = [
            ("open", "expected_version=0&title=Guarded&body=".to_owned()),
            ("append-comment", "body=Comment".to_owned()),
            ("add-assignees", format!("assignee={}", principal(0xa1))),
            ("add-labels", "label=imported".to_owned()),
        ];
        let expected = principal(0xc1).to_string();
        let guards = format!("expected_principal={expected}&expected_incarnation={incarnation}");
        let malformed = [
            (
                format!("expected_principal={expected}"),
                "incomplete_issue_identity",
            ),
            (
                format!("expected_incarnation={incarnation}"),
                "incomplete_issue_identity",
            ),
            (
                format!("{guards}&expected_principal={expected}"),
                "duplicate_field",
            ),
            (
                format!("{guards}&expected_incarnation={incarnation}"),
                "duplicate_field",
            ),
            (
                format!("expected_principal=&expected_incarnation={incarnation}"),
                "invalid_principal_guard",
            ),
            (
                format!(
                    "expected_principal={}&expected_incarnation={incarnation}",
                    expected.to_uppercase()
                ),
                "invalid_principal_guard",
            ),
            (
                format!("expected_principal={expected}&expected_incarnation=not-an-incarnation"),
                "invalid_incarnation_guard",
            ),
            (
                format!("{guards}&principal_id={expected}"),
                "unknown_or_inapplicable_field",
            ),
        ];
        let count = mutations.len() * 2 + malformed.len() + 1;
        let server = Server::start(node, path.clone(), count, true);
        for (action, body) in &mutations {
            let key = format!("guarded-{action}");
            let route = format!("/api/v1/issues/1/{action}");
            rejected(
                &post(
                    &server,
                    &route,
                    'b',
                    &key,
                    &scoped(&incarnation, 0xc1, body),
                    false,
                ),
                409,
                "issue_identity_changed",
            );
            rejected(
                &post(
                    &server,
                    &route,
                    'c',
                    &key,
                    &scoped(&wrong_incarnation, 0xc1, body),
                    true,
                ),
                409,
                "issue_identity_changed",
            );
        }
        for (index, (suffix, code)) in malformed.iter().enumerate() {
            rejected(
                &post(
                    &server,
                    "/api/v1/issues/1/open",
                    'c',
                    &format!("invalid-{index}"),
                    &format!("expected_version=0&title=Guarded&body=&{suffix}"),
                    false,
                ),
                400,
                code,
            );
        }
        rejected(
            &post(
                &server,
                "/api/v1/issues/1/open",
                'a',
                "read-only",
                &scoped(&incarnation, 0xa1, "expected_version=0&title=Denied&body="),
                false,
            ),
            403,
            "forbidden",
        );
        assert_eq!(server.finish().accepted_sessions(), count);
        let node = reopened(configuration.clone());
        assert_eq!(
            generation(&node),
            before,
            "identity or form rejection is not a terminal refusal"
        );
        assert!(
            node.runtime()
                .block_on(node.read_issues_in(&node.request_context(), 0, 10, None))
                .unwrap()
                .issues
                .is_empty()
        );

        let server = Server::start(node, path, mutations.len() + 2, true);
        let mut original = None;
        for (action, body) in &mutations {
            let reply = post(
                &server,
                &format!("/api/v1/issues/1/{action}"),
                'c',
                &format!("guarded-{action}"),
                &scoped(&incarnation, 0xc1, body),
                false,
            );
            committed(&reply);
            identity(&reply, &incarnation, 0xc1);
            if *action == "open" {
                original = Some(reply);
            }
        }
        let retried = post(
            &server,
            "/api/v1/issues/1/open",
            'c',
            "guarded-open",
            &scoped(&incarnation, 0xc1, &mutations[0].1),
            true,
        );
        assert_eq!(retried.body, original.unwrap().body);
        let legacy = post(
            &server,
            "/api/v1/issues/2/open",
            'c',
            "legacy-open",
            "expected_version=0&title=Legacy&body=",
            false,
        );
        committed(&legacy);
        assert!(
            !legacy.body.contains("\"repository_incarnation\":"),
            "legacy response bytes retain their schema"
        );
        assert_eq!(server.finish().accepted_sessions(), mutations.len() + 2);
        let node = reopened(configuration);
        assert_eq!(generation(&node), before + 5);
        let history = node
            .runtime()
            .block_on(node.read_issue_history_in(
                &node.request_context(),
                IssueNumber::FIRST,
                0,
                10,
                None,
            ))
            .unwrap();
        let issue = history.issue.unwrap();
        assert_eq!(issue.version.get(), 4);
        assert_eq!(issue.comments, 1);
        assert_eq!(issue.assignees, [principal(0xa1)]);
        assert_eq!(issue.labels, ["imported"]);
        assert_eq!(issue.last_actor, principal(0xc1));
        node.shutdown().unwrap();
    }
}

#[test]
fn a_saved_issue_request_cannot_publish_into_a_replacement_repository_incarnation() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let original_root = Scratch::new();
        let original_node = start_node(config(&original_root, format));
        let original_incarnation = original_node.repository_incarnation_id().to_string();
        let original_credentials = original_root.0.join("credentials");
        grants(&original_node, &original_credentials);
        let server = Server::start(original_node, original_credentials, 1, true);
        let saved_body = scoped(
            &original_incarnation,
            0xc1,
            "expected_version=0&title=Imported&body=Retained",
        );
        committed(&post(
            &server,
            "/api/v1/issues/1/open",
            'c',
            "original-import",
            &saved_body,
            false,
        ));
        assert_eq!(server.finish().accepted_sessions(), 1);

        let replacement_root = Scratch::new();
        let configuration = config(&replacement_root, format);
        let replacement = start_node(configuration.clone());
        let incarnation = replacement.repository_incarnation_id().to_string();
        assert_ne!(incarnation, original_incarnation);
        let before = generation(&replacement);
        let path = replacement_root.0.join("credentials");
        grants(&replacement, &path);
        let server = Server::start(replacement, path, 2, true);
        rejected(
            &post(
                &server,
                "/api/v1/issues/1/open",
                'c',
                "original-import",
                &saved_body,
                true,
            ),
            409,
            "issue_identity_changed",
        );
        let admitted = post(
            &server,
            "/api/v1/issues/1/open",
            'c',
            "new-import",
            &scoped(
                &incarnation,
                0xc1,
                "expected_version=0&title=Replacement&body=",
            ),
            false,
        );
        committed(&admitted);
        identity(&admitted, &incarnation, 0xc1);
        assert_eq!(server.finish().accepted_sessions(), 2);
        let replacement = reopened(configuration);
        assert_eq!(generation(&replacement), before + 1);
        let history = replacement
            .runtime()
            .block_on(replacement.read_issue_history_in(
                &replacement.request_context(),
                IssueNumber::FIRST,
                0,
                10,
                None,
            ))
            .unwrap();
        assert_eq!(history.issue.unwrap().title, "Replacement");
        replacement.shutdown().unwrap();
    }
}
