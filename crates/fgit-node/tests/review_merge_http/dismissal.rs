//! Real TCP authorization, canonical dismissal, restart and exact-key recovery.
use super::*;
use fgit_types::PolicyEpoch;

#[test]
fn only_granted_canonical_admin_can_dismiss_and_retry_cannot_erase_a_new_vote() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Scratch::new();
        let config = root.config(format).with_http_protection_admin();
        let (node, mut candidate) = prepared(&root, format);
        let session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"dismissal-admin-policy".to_vec()).unwrap(),
        );
        let request = node.request_context();
        let (_, terminal) = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &request,
                &session,
                &ProtectionCommand {
                    expected_version: ExpectedVersion::NewStream,
                    expected_epoch: candidate.epoch,
                    protection: ReviewProtection {
                        administrators: vec![OWNER],
                        branches: Vec::new(),
                        ref_policy: None,
                    },
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        candidate.epoch = PolicyEpoch::try_new(2).unwrap();
        let path = root.0.join("credentials");
        let header = configure(&node, &path);
        replace(
            &path,
            &(header
                + &row('a', OWNER, "outcomes-read,pulls-read,pulls-write")
                + &row('b', REVIEWER, "outcomes-read,reviews-read,reviews-write")
                + &row('7', OWNER, "outcomes-read,protection-write")
                + &row('8', FOREIGN, "outcomes-read,protection-write")),
        );
        let command = common(&candidate)
            + &format!(
                "&reviewer={REVIEWER}&review_version=1&expected_policy_epoch=2&reason=Administrative+supersession"
            );
        let before = generation(&node);
        // The fixture's original configuration deliberately has administration
        // disabled. Even an administrator's explicit grant cannot widen it.
        let server = Server::start(node, &path, 3, true, true);
        open(&server.client, &candidate);
        accepted(&send(
            &server.client,
            "reviews/approve",
            'b',
            "review-before-dismissal",
            &review_form(&candidate, 0),
            Some(&candidate.bundle),
            false,
        ));
        status(
            &send(
                &server.client,
                "reviews/dismiss",
                '7',
                "disabled-admin-profile",
                &command,
                None,
                false,
            ),
            403,
        );
        let _ = server.finish();
        let node = reopen(&config);
        assert_eq!(
            generation(&node),
            before + 2,
            "disabled administration publishes no decision"
        );
        // Enabling administrative APIs does not implicitly enable the PR API.
        let server = Server::start(node, &path, 1, false, true);
        status(
            &send(
                &server.client,
                "reviews/dismiss",
                '7',
                "disabled-pulls-profile",
                &command,
                None,
                false,
            ),
            403,
        );
        let _ = server.finish();
        let node = reopen(&config);
        assert_eq!(generation(&node), before + 2);
        let server = Server::start(node, &path, 6, true, true);
        status(
            &send(
                &server.client,
                "reviews/dismiss",
                'b',
                "not-an-admin-grant",
                &command,
                None,
                false,
            ),
            403,
        );
        refused(&send(
            &server.client,
            "reviews/dismiss",
            '8',
            "not-a-canonical-admin",
            &command,
            None,
            false,
        ));
        let basic = String::from_utf8(mutation_bytes(
            &server.client, "reviews/dismiss", '7', "ambient-basic-refused", &command, None, false,
        )).unwrap().replacen(
            &format!("Authorization: Bearer {}", "7".repeat(64)),
            "Authorization: Basic Z2l0Ojc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc=",
            1,
        );
        status(&exchange(&server.client, basic.as_bytes(), true), 401);
        let dismissed = send(
            &server.client,
            "reviews/dismiss",
            '7',
            "original-dismissal",
            &command,
            None,
            false,
        );
        accepted(&dismissed);
        assert!(
            dismissed
                .body
                .contains("\"type\":\"review_dismissal_publication\"")
        );
        assert!(
            dismissed
                .body
                .contains(&format!("\"principal_id\":\"{OWNER}\""))
        );
        assert!(
            dismissed
                .body
                .contains(&format!("\"reviewer\":\"{REVIEWER}\""))
        );
        let page = get(&server.client, "/api/v1/pulls/1/reviews", 'b');
        status(&page, 200);
        assert!(page.body.contains("\"freshness\":\"dismissed\""));
        assert!(page.body.contains(&format!("\"actor\":\"{OWNER}\"")));
        assert_eq!(
            send(
                &server.client,
                "reviews/dismiss",
                '7',
                "original-dismissal",
                &command,
                None,
                true
            ),
            dismissed
        );
        let _ = server.finish();
        let node = reopen(&config);
        assert!(node.read_git_object(candidate.binding.commit).is_err());
        let server = Server::start(node, &path, 4, true, true);
        assert_eq!(
            send(
                &server.client,
                "reviews/dismiss",
                '7',
                "original-dismissal",
                &command,
                None,
                false
            ),
            dismissed
        );
        accepted(&send(
            &server.client,
            "reviews/approve",
            'b',
            "review-after-dismissal",
            &review_form(&candidate, 2),
            Some(&candidate.bundle),
            false,
        ));
        assert_eq!(
            send(
                &server.client,
                "reviews/dismiss",
                '7',
                "original-dismissal",
                &command,
                None,
                false
            ),
            dismissed
        );
        let page = get(&server.client, "/api/v1/pulls/1/reviews", 'b');
        status(&page, 200);
        assert!(page.body.contains("\"decision\":\"approve\""));
        assert!(page.body.contains("\"freshness\":\"current\""));
        let _ = server.finish();
    }
}
