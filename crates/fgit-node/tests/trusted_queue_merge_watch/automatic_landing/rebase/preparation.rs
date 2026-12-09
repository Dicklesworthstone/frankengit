//! Exact queue guards, unsupported histories and explicit empty-commit behavior.
use super::*;
use fgit_node::NodeWorkspaceRefusal;
use fgit_wire::visibility::RefVisibility;

fn enqueue(f: &Fixture, second: GitOid) {
    for (number, source, tip) in [(1, source_ref(), f.source), (2, second_ref(), second)] {
        open(f, number, source.clone(), tip);
        change_queue(
            f,
            number - 1,
            QueueCommandAction::Enqueue {
                pull_request: pull_number(number),
                expected_pull_request_version: AggregateVersion::FIRST,
                source_ref: source,
                head_tip: tip,
                expected_target_tip: f.target,
                priority: if number == 2 { 10 } else { 0 },
            },
            format!("enqueue-rebase-{number}").as_bytes(),
        );
    }
}

fn import_tip(
    f: &Fixture,
    reference: RefName,
    old: GitOid,
    new: GitOid,
    prerequisites: &[GitOid],
    objects: &Objects,
    key: &[u8],
) {
    let format = old.algorithm();
    let limits = PackLimits::default();
    let plan = PackPlanner::new(
        format,
        PackWriteProfile::COMPRESSED_NO_DELTA_V1,
        limits.clone(),
    )
    .plan_selected(
        objects,
        &objects.0.keys().copied().collect::<Vec<_>>(),
        &mut || true,
    )
    .unwrap();
    let (pack, _) = PackWriter::new(limits).write(&plan, &mut || true).unwrap();
    let mut bundle = match format {
        GitHashAlgorithm::Sha1 => b"# v2 git bundle\n".to_vec(),
        GitHashAlgorithm::Sha256 => b"# v3 git bundle\n@object-format=sha256\n".to_vec(),
    };
    for prerequisite in prerequisites {
        bundle.extend_from_slice(format!("-{prerequisite} visible predecessor\n").as_bytes());
    }
    bundle.extend_from_slice(format!("{new} ").as_bytes());
    bundle.extend_from_slice(reference.as_bytes());
    bundle.extend_from_slice(b"\n\n");
    bundle.extend_from_slice(&pack);
    let node = f.node();
    let result = node
        .runtime()
        .block_on(node.import_incremental_git_bundle_durable_in(
            &node.request_context(),
            &session(key),
            &bundle,
            &[(reference, Some(old))],
            Default::default(),
        ))
        .unwrap();
    assert_eq!(result.commands.len(), 1);
    assert!(matches!(
        result.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
}

fn already_applied_target(format: GitHashAlgorithm) -> (Fixture, GitOid) {
    let mut f = Fixture::new(format, WORKFLOW);
    let second = install_ci(&mut f, false, false);
    let mut objects = Objects(BTreeMap::new());
    let left = objects.put(format, GitObjectKind::Blob, b"target\n".to_vec());
    let right = objects.put(format, GitObjectKind::Blob, b"source\n".to_vec());
    let tree = objects.put(
        format,
        GitObjectKind::Tree,
        [
            b"100644 left\0".as_slice(),
            left.as_bytes(),
            b"100644 right\0",
            right.as_bytes(),
            b"100644 workflow.yml\0",
            f.workflow.as_bytes(),
        ]
        .concat(),
    );
    let target = objects.put(
        format,
        GitObjectKind::Commit,
        commit_bytes(
            tree,
            &[f.target],
            "target already contains first incoming change",
        ),
    );
    import_tip(
        &f,
        target_ref(),
        f.target,
        target,
        &[f.target],
        &objects,
        b"rebase-empty-policy-target",
    );
    f.target = target;
    enqueue(&f, second);
    (f, second)
}

#[test]
fn native_queue_rebase_preparation_is_stage_free_deterministic_and_exact_head_bound() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (f, second) = queued_fixture(format, false, false);
        let config = replay(&f);
        let replay = config.rebase().unwrap();
        let subject = ReviewSubject {
            pull_request: pull_number(2),
            pull_request_version: AggregateVersion::FIRST,
            source_ref: second_ref(),
            target_ref: target_ref(),
            source_tip: second,
            target_tip: f.target,
            policy_epoch: PolicyEpoch::FIRST,
        };
        let node = f.node();
        let before = position(&f);
        let prepare = |expected_version, subject: &ReviewSubject| {
            node.runtime()
                .block_on(node.prepare_queue_head_rebase_bundle_in(
                    &node.request_context(),
                    QueueNumber::FIRST,
                    expected_version,
                    subject,
                    &RefVisibility::new(),
                    f.base,
                    &replay.committer,
                    Default::default(),
                    replay.empty_policy,
                ))
        };
        let prepared = prepare(version(2), &subject).unwrap();
        assert_eq!(prepared.source_head, before.0);
        assert_eq!(prepared.expected_version, version(2));
        assert_eq!(prepared.subject, subject);
        let RebasePreparation::Clean(plan) = &prepared.preparation.outcome else {
            panic!("clean replay expected")
        };
        assert_eq!(plan.steps.len(), 2);
        assert!(
            node.read_git_object(plan.commit).is_err(),
            "read-only preparation cannot stage the candidate"
        );
        let bytes = prepared.preparation.bundle.as_ref().unwrap();
        let header_end = bytes.windows(2).position(|pair| pair == b"\n\n").unwrap();
        let bundle_header = std::str::from_utf8(&bytes[..header_end]).unwrap();
        let prerequisites = bundle_header
            .lines()
            .filter(|line| line.starts_with('-'))
            .collect::<Vec<_>>();
        assert_eq!(prerequisites.len(), 1);
        assert!(prerequisites[0].starts_with(&format!("-{} ", f.target)));
        assert!(bundle_header.contains(&format!("{} refs/heads/main", plan.commit)));
        let repeated = prepare(version(2), &subject).unwrap();
        assert_eq!(repeated.preparation.outcome, prepared.preparation.outcome);
        assert_eq!(repeated.preparation.bundle, prepared.preparation.bundle);
        assert!(matches!(
            prepare(version(1), &subject),
            Err(NodeWorkspaceRefusal::StaleWorkspaceBase)
        ));
        let mut other = subject.clone();
        other.pull_request = pull_number(1);
        other.source_ref = source_ref();
        other.source_tip = f.source;
        assert!(matches!(
            prepare(version(2), &other),
            Err(NodeWorkspaceRefusal::StaleWorkspaceBase)
        ));
        let cancelled = node.request_context();
        cancelled.cancel();
        assert!(matches!(
            node.runtime()
                .block_on(node.prepare_queue_head_rebase_bundle_in(
                    &cancelled,
                    QueueNumber::FIRST,
                    version(2),
                    &subject,
                    &RefVisibility::new(),
                    f.base,
                    &replay.committer,
                    Default::default(),
                    replay.empty_policy,
                )),
            Err(NodeWorkspaceRefusal::Cancelled { .. })
        ));
        assert_eq!(position(&f), before);
        assert_pr_refs(&f, second);
        assert!(event_directories(&f).is_empty());
    }
}

#[test]
fn rebase_requires_a_queue_selector_and_current_policy_evidence_before_landing() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (f, second) = queued_fixture(format, false, false);
        let merge = replay(&f);
        let node = f.node();
        let before = position(&f);
        assert!(
            node.runtime()
                .block_on(node.poll_trusted_pull_request_merge_workflows_in(
                    &node.request_context(),
                    &second_ref(),
                    2,
                    b"ci",
                    &f.parent(),
                    &read_inputs(),
                    Default::default(),
                    None,
                    &merge,
                ))
                .is_err()
        );
        let service = || {
            WorkflowWatchConfig::try_new(
                format,
                target_ref(),
                b"ci".to_vec(),
                f.parent(),
                read_inputs(),
                Duration::from_millis(10),
            )
            .unwrap()
        };
        assert!(
            service()
                .with_pull_request(2)
                .unwrap()
                .with_merge_candidate(merge.clone())
                .is_err()
        );
        assert!(
            service()
                .with_pull_requests(10)
                .unwrap()
                .with_pull_request_merge_candidates(merge.clone())
                .is_err()
        );
        assert_eq!(position(&f), before);
        assert!(event_directories(&f).is_empty());
        let observed = poll(&f, &merge).unwrap();
        assert_eq!(publish_checks(&f, &merge), 1);
        require_candidate_check(&f, &observed);
        let before = position(&f);
        let stale = automatic(&f, &merge, OWNER, |_| Ok(()));
        assert!(stale.error.is_none(), "{stale:?}");
        assert_eq!((stale.committed, stale.refused), (0, 0));
        assert!(stale.stale + stale.waiting > 0);
        assert_eq!(position(&f), before);
        no_landing_attempts(&f);
        assert_pr_refs(&f, second);
        let observed = poll(&f, &merge).unwrap();
        assert!(observed.contains("\"succeeded\":true"), "{observed}");
        let tested = candidate(format, &observed);
        assert_eq!(publish_checks(&f, &merge), 1);
        let before = position(&f);
        let landed = automatic(&f, &merge, OWNER, |_| Ok(()));
        assert!(landed.error.is_none(), "{landed:?}");
        assert_eq!(landed.committed, 1);
        assert_atomic_landing(&f, second, 2, tested, 2, before);
        assert_eq!(fs::read(f.root.join("executed")).unwrap(), b"xx");
    }
}

#[test]
fn unsupported_history_conflicts_and_wrong_hash_never_reserve_or_publish_a_rebase_candidate() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (f, second) = queued_fixture(format, true, false);
        let before = position(&f);
        let stopped = poll(&f, &replay(&f)).unwrap();
        assert!(
            stopped.contains("\"state\":\"rebase_conflicted\""),
            "{stopped}"
        );
        assert_eq!(position(&f), before);
        assert!(event_directories(&f).is_empty());
        assert!(!f.root.join("executed").exists());
        assert_pr_refs(&f, second);

        let (f, second) = queued_fixture(format, false, false);
        let before = position(&f);
        let impossible = replay_with(
            f.target,
            ReplayProfile::PathMergeV1,
            EmptyCommitPolicy::Stop,
        );
        assert!(
            poll(&f, &impossible).is_err(),
            "upstream must belong to the original linear source history"
        );
        assert_eq!(position(&f), before);
        assert!(event_directories(&f).is_empty());
        assert!(!f.root.join("executed").exists());
        assert_pr_refs(&f, second);

        let (f, second) = queued_fixture(format, false, false);
        let wrong = match format {
            GitHashAlgorithm::Sha1 => {
                GitOid::from_hex(GitHashAlgorithm::Sha256, &"a".repeat(64)).unwrap()
            }
            GitHashAlgorithm::Sha256 => {
                GitOid::from_hex(GitHashAlgorithm::Sha1, &"a".repeat(40)).unwrap()
            }
        };
        let before = position(&f);
        assert!(
            poll(
                &f,
                &replay_with(wrong, ReplayProfile::PathMergeV1, EmptyCommitPolicy::Stop)
            )
            .is_err()
        );
        assert_eq!(position(&f), before);
        assert!(
            fs::read_dir(f.parent()).unwrap().next().is_none(),
            "wrong hash must refuse before custody"
        );
        assert_pr_refs(&f, second);

        let mut f = Fixture::new(format, WORKFLOW);
        let second = install_ci(&mut f, false, false);
        let original = commit_body(&f, second);
        let tree = GitOid::from_hex(format, header(&original, "tree ")).unwrap();
        let mut objects = Objects(BTreeMap::new());
        let merge = objects.put(
            format,
            GitObjectKind::Commit,
            commit_bytes(
                tree,
                &[second, f.target],
                "unsupported source merge topology",
            ),
        );
        import_tip(
            &f,
            second_ref(),
            second,
            merge,
            &[second, f.target],
            &objects,
            b"source-merge-before-rebase",
        );
        enqueue(&f, merge);
        let before = position(&f);
        assert!(poll(&f, &replay(&f)).is_err());
        assert_eq!(position(&f), before);
        assert!(event_directories(&f).is_empty());
        assert!(!f.root.join("executed").exists());
        assert_pr_refs(&f, merge);
    }
}

#[test]
fn explicit_empty_policy_stops_drops_or_preserves_only_the_empty_step() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for empty in [
            EmptyCommitPolicy::Stop,
            EmptyCommitPolicy::Drop,
            EmptyCommitPolicy::Keep,
        ] {
            let (f, second) = already_applied_target(format);
            let merge = replay_with(f.base, ReplayProfile::PathMergeV1, empty);
            let before = position(&f);
            let observed = poll(&f, &merge).unwrap();
            if empty == EmptyCommitPolicy::Stop {
                assert!(
                    observed.contains("\"state\":\"rebase_became_empty\""),
                    "{observed}"
                );
                assert_eq!(position(&f), before);
                assert!(event_directories(&f).is_empty());
                assert!(!f.root.join("executed").exists());
                assert_pr_refs(&f, second);
                continue;
            }
            assert!(observed.contains("\"succeeded\":true"), "{observed}");
            let tested = candidate(format, &observed);
            let body = commit_body(&f, tested);
            let rewritten_parent = parent(format, &body);
            if empty == EmptyCommitPolicy::Drop {
                assert_eq!(rewritten_parent, f.target);
                assert_eq!(
                    body.split_once("\n\n").unwrap().1,
                    commit_body(&f, second).split_once("\n\n").unwrap().1
                );
            } else {
                assert_ne!(rewritten_parent, f.target);
                let preserved = commit_body(&f, rewritten_parent);
                assert_eq!(parent(format, &preserved), f.target);
                assert_eq!(
                    header(&preserved, "tree "),
                    header(&commit_body(&f, f.target), "tree ")
                );
                assert_series(&f, second, tested, 2);
            }
            assert_eq!(publish_checks(&f, &merge), 1);
            let before = position(&f);
            let landed = automatic(&f, &merge, OWNER, |_| Ok(()));
            assert!(landed.error.is_none(), "{landed:?}");
            assert_eq!(landed.committed, 1);
            assert_atomic_landing(&f, second, 2, tested, 2, before);
            assert_eq!(fs::read(f.root.join("executed")).unwrap(), b"x");
        }
    }
}
