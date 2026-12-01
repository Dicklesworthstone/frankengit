//! Passive recovery observes existing ordinary decisions without bundle intake.
use super::*;

fn recover(
    node: &OneNode,
    publisher: PrincipalId,
    key: &[u8],
    reference: &RefName,
    base: GitOid,
    tip: GitOid,
) -> Result<Option<AdmissionResult>, NodeWorkspaceRefusal> {
    let request = node.request_context();
    node.runtime().block_on(
        node.recover_workspace_bundle_publication_in(
            &request, publisher, key, reference, base, tip,
        ),
    )
}

#[test]
fn committed_and_refused_updates_recover_without_artifacts_after_head_movement_and_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, base, untouched) = setup(&scratch.0, format);
        let (winner, _, winner_bundle) = candidate(format, base, untouched, &[base], "winner");
        let (loser, _, loser_bundle) = candidate(format, base, untouched, &[base], "loser");
        let committed = apply(&node, b"committed", base, winner, &winner_bundle).unwrap();
        let refused = apply(&node, b"refused", base, loser, &loser_bundle).unwrap();
        assert!(matches!(
            committed.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        assert!(matches!(
            refused.commands[0].terminal.outcome,
            DecisionOutcome::Refused { .. }
        ));
        let (successor, _, successor_bundle) =
            candidate(format, winner, untouched, &[winner], "successor");
        let advanced = apply(&node, b"successor", winner, successor, &successor_bundle).unwrap();
        assert!(matches!(
            advanced.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let after = observed(&node);
        assert_eq!(after.0, successor);
        drop((winner_bundle, loser_bundle, successor_bundle));
        fs::remove_dir_all(scratch.0.join("source")).unwrap();
        node.shutdown().unwrap();

        // Deliberately keep intake stopped. Neither original transport bytes
        // nor current source tip/policy are inputs to passive recovery.
        let reopened = OneNode::open_existing(config(&scratch.0, format)).unwrap();
        for _ in 0..2 {
            assert_eq!(
                recover(
                    &reopened,
                    principal(),
                    b"committed",
                    &reference(),
                    base,
                    winner
                )
                .unwrap(),
                Some(committed.clone())
            );
            assert_eq!(
                recover(
                    &reopened,
                    principal(),
                    b"refused",
                    &reference(),
                    base,
                    loser
                )
                .unwrap(),
                Some(refused.clone())
            );
            assert_eq!(observed(&reopened), after);
        }
        for (publisher, key, selected_ref, selected_base, selected_tip) in [
            (
                PrincipalId::from_bytes([0x84; 16]),
                b"committed".as_slice(),
                reference(),
                base,
                winner,
            ),
            (
                principal(),
                b"new-key".as_slice(),
                reference(),
                base,
                winner,
            ),
            (
                principal(),
                b"committed".as_slice(),
                RefName::try_new(b"refs/heads/main\xff").unwrap(),
                base,
                winner,
            ),
            (
                principal(),
                b"committed".as_slice(),
                reference(),
                winner,
                successor,
            ),
            (
                principal(),
                b"committed".as_slice(),
                reference(),
                base,
                loser,
            ),
        ] {
            assert!(
                recover(
                    &reopened,
                    publisher,
                    key,
                    &selected_ref,
                    selected_base,
                    selected_tip,
                )
                .unwrap()
                .is_none(),
                "different selectors cannot recover the original transaction"
            );
        }
        assert_eq!(observed(&reopened), after);
        reopened.shutdown().unwrap();
    }
}

#[test]
fn an_unissued_lookup_neither_reserves_a_key_nor_stages_candidate_objects() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, base, untouched) = setup(&scratch.0, format);
        let (unissued, unissued_tree, unissued_bundle) =
            candidate(format, base, untouched, &[base], "unissued");
        let unissued_blob = git_object_id(format, GitObjectKind::Blob, b"unissued\n");
        let before = observed(&node);
        for _ in 0..2 {
            assert!(
                recover(
                    &node,
                    principal(),
                    b"free-key",
                    &reference(),
                    base,
                    unissued
                )
                .unwrap()
                .is_none()
            );
        }
        drop(unissued_bundle);
        assert_discarded(&node, &[unissued, unissued_tree, unissued_blob]);
        assert_eq!(observed(&node), before);

        // If recovery had bound the key, this independently selected ordinary
        // request could not be admitted under that same key.
        let (permitted, _, bundle) = candidate(format, base, untouched, &[base], "permitted");
        let accepted = apply(&node, b"free-key", base, permitted, &bundle).unwrap();
        assert!(matches!(
            accepted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let after = observed(&node);
        assert_eq!(
            recover(
                &node,
                principal(),
                b"free-key",
                &reference(),
                base,
                permitted
            )
            .unwrap(),
            Some(accepted)
        );
        assert!(
            recover(
                &node,
                principal(),
                b"free-key",
                &reference(),
                base,
                unissued
            )
            .unwrap()
            .is_none()
        );
        assert_discarded(&node, &[unissued, unissued_tree, unissued_blob]);
        assert_eq!(observed(&node), after);
        node.shutdown().unwrap();
    }
}

#[test]
fn passive_recovery_keeps_native_domains_branch_scope_and_legacy_empty_key_identity() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let (node, base, untouched) = setup(&scratch.0, format);
        let (tip, _, bundle) = candidate(format, base, untouched, &[base], "empty key");
        let original = apply(&node, b"", base, tip, &bundle).unwrap();
        let after = observed(&node);
        let zero = GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap();
        let other_format = match format {
            GitHashAlgorithm::Sha1 => GitHashAlgorithm::Sha256,
            GitHashAlgorithm::Sha256 => GitHashAlgorithm::Sha1,
        };
        let foreign = git_object_id(other_format, GitObjectKind::Commit, b"foreign");
        for (selected_base, selected_tip) in [
            (zero, tip),
            (base, zero),
            (base, base),
            (foreign, tip),
            (base, foreign),
        ] {
            assert!(
                recover(
                    &node,
                    principal(),
                    b"",
                    &reference(),
                    selected_base,
                    selected_tip
                )
                .is_err()
            );
        }
        assert!(
            recover(
                &node,
                principal(),
                b"",
                &RefName::try_new(b"refs/tags/main").unwrap(),
                base,
                tip,
            )
            .is_err()
        );
        assert!(
            recover(
                &node,
                principal(),
                &vec![b'x'; fgit_authority::MAX_IDEMPOTENCY_KEY_BYTES + 1],
                &reference(),
                base,
                tip,
            )
            .is_err()
        );
        let cancelled = node.request_context();
        cancelled.cancel();
        assert!(matches!(
            node.runtime()
                .block_on(node.recover_workspace_bundle_publication_in(
                    &cancelled,
                    principal(),
                    b"",
                    &reference(),
                    base,
                    tip,
                )),
            Err(NodeWorkspaceRefusal::Cancelled { .. })
        ));
        assert_eq!(
            recover(&node, principal(), b"", &reference(), base, tip).unwrap(),
            Some(original)
        );
        assert_eq!(observed(&node), after);
        node.shutdown().unwrap();
    }
}
