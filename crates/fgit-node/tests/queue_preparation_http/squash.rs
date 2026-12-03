//! A real remote artifact, exact candidate review and a distinct atomic squash
//! publication. The two-parent endpoint and durable keys cannot change methods.
use super::*;

#[test]
fn remote_squash_preserves_grants_parent_shape_atomicity_and_exact_restart_recovery() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut f = QueueFixture::new(format, true, true, true);
        let before = generation(f.node());
        let refs = f
            .node()
            .runtime()
            .block_on(f.node().materialize_admission())
            .unwrap()
            .snapshot()
            .refs
            .clone();
        let expected_tree = f.expected_tree();
        let command = f.form(&large_message()) + "&method=squash";
        let server = f.start(2, true);
        let prepared = queue_prepare(&server.client, &command, false);
        let (candidate, metadata) = extract(&prepared, f.data.clone());
        assert!(candidate.bundle.len() > 24 * 1024);
        let (path, landing_command) = landing_for_method(&metadata, "squash");
        assert_eq!(candidate.binding.merge_base, f.native.base);
        assert_eq!(queue_prepare(&server.client, &command, true), prepared);
        assert_eq!(server.finish().accepted_sessions(), 2);
        f.reopen();
        assert_eq!(generation(f.node()), before);
        assert!(f.node().read_git_object(candidate.binding.commit).is_err());

        let server = f.start(12, true);
        // Incomplete bodies must never receive Continue without the independent
        // landing grant; source-read and candidate-review credentials do not add it.
        for (token, expected) in [('a', 403), ('b', 403), ('z', 401)] {
            let denied = binary_exchange(
                &server.client,
                &request(
                    &server.client,
                    "POST",
                    &path,
                    token,
                    "Content-Type: multipart/form-data; boundary=queue-http-preparation\r\nContent-Length: 4096\r\nExpect: 100-continue\r\nIdempotency-Key: denied-squash\r\n",
                    &[],
                ),
                true,
            );
            assert_eq!(denied.status, expected);
            assert!(!denied.head.contains("100 Continue"));
        }
        // Upload omission is recovery, never authority to construct or publish.
        let absent = land(
            &server.client,
            &path,
            "land-remote-squash",
            &landing_command,
            None,
            false,
        );
        assert_ne!(absent.status, 200);
        assert!(!absent.body.contains("\"outcome\":\"committed\""));
        let unreviewed = land(
            &server.client,
            &path,
            "unreviewed-remote-squash",
            &landing_command,
            Some(&candidate.bundle),
            false,
        );
        refused(&unreviewed);
        assert!(
            unreviewed
                .body
                .contains("\"refusal_code\":\"EvidenceMissing\"")
        );
        assert!(unreviewed.body.contains("\"refs_changed\":false"));
        accepted(&send(
            &server.client,
            "reviews/approve",
            'b',
            "approve-remote-squash",
            &review_form(&candidate, 0),
            Some(&candidate.bundle),
            true,
        ));

        let other_path = "/api/v1/queues/1/land-candidate";
        let wrong_method = land(
            &server.client,
            other_path,
            "wrong-method-remote-squash",
            &landing_command,
            Some(&candidate.bundle),
            false,
        );
        refused(&wrong_method);
        assert!(
            wrong_method
                .body
                .contains("\"refusal_code\":\"EvidenceInvalid\"")
        );
        assert!(
            wrong_method
                .body
                .contains("\"name\":\"land-candidate\",\"method\":\"merge-commit\"")
        );
        let changed_key = land(
            &server.client,
            &path,
            "wrong-method-remote-squash",
            &landing_command,
            Some(&candidate.bundle),
            false,
        );
        assert_ne!(changed_key.status, 200);
        assert!(!changed_key.body.contains("\"outcome\":\"committed\""));

        let published = land(
            &server.client,
            &path,
            "land-remote-squash",
            &landing_command,
            Some(&candidate.bundle),
            true,
        );
        accepted(&published);
        assert!(
            published
                .body
                .contains("\"name\":\"land-squash\",\"method\":\"squash\"")
        );
        assert!(published.body.contains("\"refs_changed\":true"));
        assert_eq!(
            land(
                &server.client,
                &path,
                "land-remote-squash",
                &landing_command,
                None,
                false
            ),
            published
        );
        // Even a known key must pass this credential's exact target ceiling.
        let other_target = replace_field(
            &landing_command,
            "target_ref_hex",
            &hex(b"refs/heads/other"),
        );
        status(
            &land(
                &server.client,
                &path,
                "land-remote-squash",
                &other_target,
                None,
                false,
            ),
            403,
        );
        let changed_method = land(
            &server.client,
            other_path,
            "land-remote-squash",
            &landing_command,
            None,
            false,
        );
        assert_ne!(changed_method.status, 200);
        assert!(!changed_method.body.contains("\"outcome\":\"committed\""));
        assert_eq!(server.finish().accepted_sessions(), 12);

        f.reopen();
        assert_eq!(
            generation(f.node()),
            before + 4,
            "two canonical refusals, exact review and one landing"
        );
        let mut expected_refs = refs;
        expected_refs.insert(f.data.target_ref.clone(), candidate.binding.commit);
        let selected = f
            .node()
            .runtime()
            .block_on(f.node().materialize_admission())
            .unwrap();
        assert_eq!(selected.snapshot().refs, expected_refs);
        let commit = f.node().read_git_object(candidate.binding.commit).unwrap();
        let text = std::str::from_utf8(commit.payload()).unwrap();
        assert!(text.starts_with(&format!(
            "tree {expected_tree}\nparent {}\n",
            f.data.target_tip
        )));
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with("parent "))
                .count(),
            1
        );
        let history = f
            .node()
            .runtime()
            .block_on(f.node().snapshot_history_in(&f.node().request_context()))
            .unwrap();
        let landed = history.last().unwrap();
        assert_eq!(landed.batch.decisions.len(), 1);
        assert_eq!(landed.batch.committed_rcrs.len(), 1);
        assert_eq!(landed.forge_events.len(), 3);
        assert!(matches!(&landed.forge_events[0].payload,
            ForgeEventPayload::MergeQueueChangedNative(change)
                if matches!(&change.action, QueueAction::BatchFormed { entries, .. } if entries == &[PullRequestNumber::FIRST])));
        assert!(matches!(&landed.forge_events[1].payload,
            ForgeEventPayload::MergeCommittedNative(merge) if merge.merge_commit == candidate.binding.commit));
        assert!(matches!(&landed.forge_events[2].payload,
            ForgeEventPayload::MergeQueueChangedNative(change)
                if matches!(&change.action, QueueAction::BatchLanded { entries, target_tip, .. }
                    if entries == &[PullRequestNumber::FIRST] && *target_tip == candidate.binding.commit)));

        let server = f.start(2, true);
        assert_eq!(
            land(
                &server.client,
                &path,
                "land-remote-squash",
                &landing_command,
                None,
                false
            ),
            published
        );
        let queue = get(&server.client, "/api/v1/queues/1", 'a');
        status(&queue, 200);
        assert!(queue.body.contains("\"version\":4"));
        assert!(queue.body.contains("\"order\":[2]"));
        assert_eq!(server.finish().accepted_sessions(), 2);
        f.reopen();
        assert_eq!(generation(f.node()), before + 4);
    }
}
