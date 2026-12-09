//! Exact tracking-ref pruning against local files and the embedded authority.
use super::*;

fn prune(
    node: &OneNode,
    source: &Source,
    key: &[u8],
    mappings: &[BundleRefMapping],
) -> Result<AdmissionResult, NodeSourceImportRefusal> {
    publish(
        node,
        source,
        key,
        mappings,
        LocalGitFetchUpdatePolicy::PruneMissingTrackingRefs,
    )
}

fn publish(
    node: &OneNode,
    source: &Source,
    key: &[u8],
    mappings: &[BundleRefMapping],
    policy: LocalGitFetchUpdatePolicy,
) -> Result<AdmissionResult, NodeSourceImportRefusal> {
    node.runtime()
        .block_on(node.fetch_loose_git_directory_with_policy_durable_in(
            &node.import_request_context(None),
            &source.root,
            actor(),
            key,
            mappings,
            policy,
            None,
        ))
}

#[test]
fn a_rewrite_and_tracking_deletion_share_one_leased_decision() {
    const TOPIC: &[u8] = b"refs/remotes/origin/topic";
    const MAIN: &[u8] = b"refs/remotes/origin/main";
    let combined = LocalGitFetchUpdatePolicy::AllowRewritesAndPrune;
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut source = Source::new(&scratch, format);
        source.reference(b"refs/heads/topic", source.base);
        let node = scratch.node(format);
        let mut maps = [
            mapping(b"refs/heads/topic", TOPIC, None),
            mapping(b"refs/heads/main", MAIN, None),
        ];
        committed(&fetch(&node, &source, b"seed", &maps).unwrap(), 2);
        let before = snapshot(&node);
        fs::remove_file(source.root.join("refs/heads/topic")).unwrap();
        let rewritten = source.commit(&[], "independent root");
        source.reference(b"refs/heads/main", rewritten);
        maps[0].expected_old = Some(source.base);
        maps[1].expected_old = Some(source.base);
        assert!(prune(&node, &source, b"refresh", &maps).is_err());
        assert!(
            publish(
                &node,
                &source,
                b"refresh",
                &maps,
                LocalGitFetchUpdatePolicy::AllowRewrites
            )
            .is_err()
        );
        maps[0].expected_old = Some(rewritten);
        let refused = publish(&node, &source, b"stale", &maps, combined).unwrap();
        assert!(refused.commands.iter().all(|command| matches!(
            command.terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ExpectedOldRefMismatch,
                ..
            }
        )));
        assert_eq!(snapshot(&node).snapshot().refs, before.snapshot().refs);
        maps[0].expected_old = Some(source.base);
        let accepted = publish(&node, &source, b"refresh", &maps, combined).unwrap();
        committed(&accepted, 2);
        maps.reverse();
        assert_eq!(
            publish(&node, &source, b"refresh", &maps, combined).unwrap(),
            accepted
        );
        let after = snapshot(&node);
        assert_eq!(after.snapshot().refs.get(&name(MAIN)), Some(&rewritten));
        assert!(!after.snapshot().refs.contains_key(&name(TOPIC)));
        node.shutdown().unwrap();
    }
}

#[test]
fn mapped_prune_checks_the_lease_and_publishes_companion_updates_atomically() {
    const TOPIC: &[u8] = b"refs/remotes/origin/topic";
    const MAIN: &[u8] = b"refs/remotes/origin/main";
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut source = Source::new(&scratch, format);
        source.reference(b"refs/heads/topic", source.base);
        let node = scratch.node(format);
        let seed = [
            mapping(b"refs/heads/topic", TOPIC, None),
            mapping(b"refs/heads/main", MAIN, None),
        ];
        committed(&fetch(&node, &source, b"seed", &seed).unwrap(), 2);
        let before = snapshot(&node);
        fs::remove_file(source.root.join("refs/heads/topic")).unwrap();
        let next = source.commit(&[source.base], "advance main");
        source.reference(b"refs/heads/main", next);
        let mut maps = [
            mapping(b"refs/heads/topic", TOPIC, Some(next)),
            mapping(b"refs/heads/main", MAIN, Some(source.base)),
        ];
        let refusal = prune(&node, &source, b"stale-lease", &maps).unwrap();
        assert!(refusal.commands.iter().all(|c| matches!(
            c.terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ExpectedOldRefMismatch,
                ..
            }
        )));
        assert_eq!(snapshot(&node).snapshot().refs, before.snapshot().refs);
        maps[0].expected_old = Some(source.base);
        assert!(fetch(&node, &source, b"strict", &maps).is_err());
        let published = prune(&node, &source, b"prune", &maps).unwrap();
        committed(&published, 2);
        maps.reverse();
        assert_eq!(prune(&node, &source, b"prune", &maps).unwrap(), published);
        let after = snapshot(&node);
        assert!(!after.snapshot().refs.contains_key(&name(TOPIC)));
        assert_eq!(after.snapshot().refs.get(&name(MAIN)), Some(&next));
        assert_eq!(after.snapshot().head_target, before.snapshot().head_target);
        node.shutdown().unwrap();
    }
}

#[test]
fn mapped_prune_requires_files_storage_branch_absence_tracking_destination_and_exact_old() {
    const TRACKING: &[u8] = b"refs/remotes/origin/topic";
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let source = Source::new(&scratch, format);
        let node = scratch.node(format);
        let seed = [mapping(b"refs/heads/main", TRACKING, None)];
        committed(&fetch(&node, &source, b"seed", &seed).unwrap(), 1);
        let before = snapshot(&node);
        for invalid in [
            mapping(b"refs/heads/missing", TRACKING, None),
            mapping(b"refs/tags/missing", TRACKING, Some(source.base)),
            mapping(
                b"refs/heads/missing",
                b"refs/heads/topic",
                Some(source.base),
            ),
            mapping(b"refs/heads/missing", b"refs/tags/topic", Some(source.base)),
        ] {
            assert!(matches!(prune(&node, &source, b"checked", &[invalid]),
                Err(NodeSourceImportRefusal::Staging(reason))
                    if matches!(*reason, LooseGitImportRefusal::Fetch { .. })));
        }
        let maps = [mapping(b"refs/heads/missing", TRACKING, Some(source.base))];
        let reftable = source.root.join("reftable");
        fs::create_dir(&reftable).unwrap();
        assert!(matches!(prune(&node, &source, b"checked", &maps),
            Err(NodeSourceImportRefusal::Staging(reason))
                if matches!(*reason, LooseGitImportRefusal::DirectoryControlInvalid { .. })));
        assert_eq!(snapshot(&node).basis().id(), before.basis().id());
        fs::remove_dir(&reftable).unwrap();
        committed(&prune(&node, &source, b"checked", &maps).unwrap(), 1);
        assert!(
            !snapshot(&node)
                .snapshot()
                .refs
                .contains_key(&name(TRACKING))
        );
        node.shutdown().unwrap();
    }
}
