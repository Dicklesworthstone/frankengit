//! Original replay custody survives prepublication refusal and lost outcomes.
use super::*;

fn pause_before_publication(
    format: GitHashAlgorithm,
) -> (Fixture, GitOid, PullRequestMergeWatchConfig, PathBuf) {
    let (mut f, second) = queued_fixture(format, false, false);
    let merge = replay(&f);
    f.node.take().unwrap().shutdown().unwrap();
    let mut node = fgit_node::OneNode::open_existing(f.config.clone()).unwrap();
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.transition_cell_state(
        CellState::VerifiedReadOnly,
        CellTransitionCause::Operator,
        head.receipt().generation(),
    )
    .unwrap();
    f.node = Some(node);
    let before = position(&f);
    let directory = match poll(&f, &merge) {
        Err(TrustedWorkflowFailure::Journal { directory, detail }) => {
            assert!(
                detail.contains("StateAdmitsNoStaging") && detail.contains("VerifiedReadOnly"),
                "{detail}"
            );
            directory
        }
        other => {
            panic!("read-only receive refusal must retain the original unstarted rebase: {other:?}")
        }
    };
    assert_eq!(position(&f), before);
    assert!(!directory.join("execution-started").exists());
    assert!(!directory.join("candidate-publication.json").exists());
    assert!(!f.root.join("executed").exists());
    assert_pr_refs(&f, second);
    (f, second, merge, directory)
}

#[test]
fn unstarted_rebase_recovers_original_bytes_key_and_native_series_after_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for committed_ci_with_lost_reply in [false, true] {
            let (mut f, second, merge, directory) = pause_before_publication(format);
            let event = fs::read(directory.join("event.json")).unwrap();
            let bundle = fs::read(directory.join("candidate.bundle")).unwrap();
            let intent = fs::read(directory.join("prestart-intent")).unwrap();
            let document = json::parse(&event).unwrap();
            let prepared = field(&document, "merge_candidate");
            let tested = GitOid::from_hex(format, text_field(prepared, "commit")).unwrap();
            let key = hex32(text_field(prepared, "publication_key"));
            f.reopen();
            let mut original_transaction = None;
            if committed_ci_with_lost_reply {
                let node = f.node();
                let admitted = node
                    .runtime()
                    .block_on(node.import_incremental_git_bundle_durable_in(
                        &node.request_context(),
                        &session(&key),
                        &bundle,
                        &[(ci_ref(), None)],
                        Default::default(),
                    ))
                    .unwrap();
                assert_eq!(admitted.commands.len(), 1);
                assert!(matches!(
                    admitted.commands[0].terminal.outcome,
                    DecisionOutcome::Committed { .. }
                ));
                original_transaction = Some(admitted.commands[0].tx_id.to_string());
                assert!(!directory.join("candidate-publication.json").exists());
                f.reopen();
            }
            let before = generation(f.node());
            let observed = poll(&f, &merge).unwrap();
            assert!(observed.contains("\"state\":\"resumed\""), "{observed}");
            assert!(observed.contains("\"succeeded\":true"), "{observed}");
            assert_eq!(
                generation(f.node()),
                before + u64::from(!committed_ci_with_lost_reply)
            );
            assert_series(&f, second, tested, 2);
            assert_eq!(fs::read(directory.join("event.json")).unwrap(), event);
            assert_eq!(
                fs::read(directory.join("candidate.bundle")).unwrap(),
                bundle
            );
            assert_eq!(fs::read(directory.join("prestart-intent")).unwrap(), intent);
            if let Some(transaction) = original_transaction {
                let receipt =
                    fs::read_to_string(directory.join("candidate-publication.json")).unwrap();
                assert_eq!(json_string(&receipt, "transaction_id"), transaction);
            }
            assert_eq!(fs::read(f.root.join("executed")).unwrap(), b"x");
            assert_eq!(publish_checks(&f, &merge), 1);
            let before = position(&f);
            let landed = automatic(&f, &merge, OWNER, |_| Ok(()));
            assert!(landed.error.is_none(), "{landed:?}");
            assert_eq!(landed.committed, 1);
            assert_atomic_landing(&f, second, 2, tested, 2, before);
            f.reopen();
            let repeat = automatic(&f, &merge, OWNER, |_| Ok(()));
            assert!(repeat.error.is_none(), "{repeat:?}");
            assert_eq!(repeat.previously_decided, 1);
            assert_eq!(fs::read(f.root.join("executed")).unwrap(), b"x");
        }
    }
}

#[test]
fn changed_replay_inputs_and_damaged_native_metadata_cannot_adopt_original_custody() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut f, second, merge, directory) = pause_before_publication(format);
        f.reopen();
        let original = merge.rebase().unwrap();
        let mut committer = original.committer.clone();
        committer.timestamp += 1;
        let changed = [
            replay_with(f.target, original.profile, original.empty_policy),
            replay_with(f.base, ReplayProfile::ExactRenamesV1, original.empty_policy),
            replay_with(f.base, original.profile, EmptyCommitPolicy::Drop),
            PullRequestMergeWatchConfig::try_new_rebase(
                ci_ref(),
                OWNER,
                f.base,
                committer,
                original.profile,
                original.empty_policy,
            )
            .unwrap(),
            config(),
        ];
        let before = position(&f);
        let event = fs::read(directory.join("event.json")).unwrap();
        for changed in changed {
            assert!(poll(&f, &changed).is_err());
            assert_eq!(position(&f), before);
            assert_eq!(fs::read(directory.join("event.json")).unwrap(), event);
            assert_eq!(event_directories(&f).len(), 1);
            assert!(!directory.join("execution-started").exists());
            assert!(!f.root.join("executed").exists());
        }
        // Change an original inspected body digest while keeping all native
        // candidate coordinates unchanged. The intent must reject this record.
        let mut changed = String::from_utf8(event).unwrap();
        let offset = changed.find("\"body_sha256\":\"").unwrap() + "\"body_sha256\":\"".len();
        changed.replace_range(
            offset..offset + 1,
            if &changed[offset..offset + 1] == "0" {
                "1"
            } else {
                "0"
            },
        );
        fs::write(directory.join("event.json"), changed).unwrap();
        f.reopen();
        assert!(poll(&f, &merge).is_err());
        assert_eq!(position(&f), before);
        assert_pr_refs(&f, second);
        assert!(!f.root.join("executed").exists());
        assert!(!directory.join("execution-started").exists());
    }
}

#[test]
fn lost_rebase_landing_outcome_recovers_without_bundle_or_current_queue_head() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (mut f, second) = queued_fixture(format, false, false);
        let merge = replay(&f);
        let tested = candidate(format, &poll(&f, &merge).unwrap());
        assert_eq!(publish_checks(&f, &merge), 1);
        let before = position(&f);
        let mut original = None;
        let lost = automatic(&f, &merge, OWNER, |row| {
            if row.contains("\"type\":\"workflow_queue_landing_decision\"") {
                original = Some(row.to_owned());
                Err("test lost original rebase landing response".into())
            } else {
                Ok(())
            }
        });
        assert_eq!(lost.committed, 1);
        assert!(
            lost.error
                .as_deref()
                .unwrap()
                .contains("lost original rebase")
        );
        let transaction = assert_atomic_landing(&f, second, 2, tested, 2, before);
        let original = original.unwrap();
        assert_eq!(json_string(&original, "transaction_id"), transaction);
        change_queue(
            &f,
            4,
            QueueCommandAction::Dequeue {
                pull_request: pull_number(1),
                reason: DequeueReason::Withdrawn,
            },
            b"withdraw-after-lost-rebase-landing",
        );
        assert!(queue(&f).entries.is_empty());
        let event = event_directories(&f).pop().unwrap();
        fs::remove_file(event.join("landing.bundle")).unwrap();
        let before = position(&f);
        f.reopen();
        let changed = automatic(&f, &config(), OWNER, |_| Ok(()));
        assert!(
            changed.error.is_some(),
            "changed method must retain prior responsibility"
        );
        let mut decisions = Vec::new();
        let recovered = automatic(&f, &merge, OWNER, |row| {
            if row.contains("\"type\":\"workflow_queue_landing_decision\"") {
                decisions.push(row.to_owned());
            }
            Ok(())
        });
        assert!(recovered.error.is_none(), "{recovered:?}");
        assert_eq!((recovered.committed, recovered.refused), (1, 0));
        assert_eq!(decisions, vec![original]);
        assert_eq!(position(&f), before);
        assert!(queue(&f).entries.is_empty());
        assert!(!event.join("landing.bundle").exists());
        assert_eq!(fs::read(f.root.join("executed")).unwrap(), b"x");
    }
}
