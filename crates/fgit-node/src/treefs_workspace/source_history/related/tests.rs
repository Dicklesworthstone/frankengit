use super::*;
use fgit_forge::history::{HistoryError, HistoryLimits};
use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, GitHashAlgorithm};

fn options() -> RelatedOptions {
    RelatedOptions {
        seed_paths: vec![b"text".to_vec()],
        ..RelatedOptions::default()
    }
}

#[test]
fn related_source_is_pinned_read_only_and_reports_exact_root_witnesses() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, tip, other) = super::super::super::tests::fixture(format, false);
        let request = node.request_context();
        let reference = RefName::try_new(b"refs/heads/main").unwrap();
        let before = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .unwrap();
        let (head, report) = node
            .runtime()
            .block_on(node.read_related_source_in(
                &request,
                &reference,
                &RefVisibility::new(),
                Some(before.basis().id()),
                &options(),
            ))
            .unwrap();
        assert_eq!(head, before.basis().id());
        assert_eq!(report.tip, tip);
        assert_eq!(report.analyzed_commits, 2);
        assert_eq!(report.visited_commits, 2);
        assert!(report.history_complete);
        assert_eq!(report.total_related_files, 1);
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, b"keep");
        assert_eq!(report.files[0].shared_commits, 1);
        assert_eq!(report.files[0].mode, 0o100644);
        let (_, log) = node
            .runtime()
            .block_on(node.read_commit_history_in(
                &request,
                &reference,
                &RefVisibility::new(),
                Some(head),
                Default::default(),
            ))
            .unwrap();
        assert_eq!(report.files[0].witness_commits, vec![log.commits[1].id]);
        assert!(!report.files[0].witness_commits.contains(&other));
        assert_eq!(
            report,
            node.runtime()
                .block_on(node.read_related_source_in(
                    &request,
                    &reference,
                    &RefVisibility::new(),
                    Some(head),
                    &options(),
                ))
                .unwrap()
                .1
        );
        let (_, short) = node
            .runtime()
            .block_on(node.read_related_source_in(
                &request,
                &reference,
                &RefVisibility::new(),
                Some(head),
                &RelatedOptions {
                    max_commits: 1,
                    ..options()
                },
            ))
            .unwrap();
        assert_eq!(short.analyzed_commits, 1);
        assert_eq!(short.visited_commits, 2);
        assert!(!short.history_complete);
        assert!(short.files.is_empty());
        assert_eq!(
            node.runtime()
                .block_on(node.materialize_admission_in(&request))
                .unwrap()
                .basis(),
            before.basis()
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn hidden_and_missing_refs_are_indistinguishable_and_wrong_heads_refuse() {
    let (_scratch, node, _, _) = super::super::super::tests::fixture(GitHashAlgorithm::Sha1, false);
    let request = node.request_context();
    let reference = RefName::try_new(b"refs/heads/main").unwrap();
    let mut hidden = RefVisibility::new();
    hidden
        .push_rule(reference.as_bytes(), &fgit_wire::WireLimits::default())
        .unwrap();
    for (reference, visibility) in [
        (reference.clone(), hidden),
        (
            RefName::try_new(b"refs/heads/missing").unwrap(),
            RefVisibility::new(),
        ),
    ] {
        assert!(matches!(
            node.runtime().block_on(node.read_related_source_in(
                &request,
                &reference,
                &visibility,
                None,
                &options(),
            )),
            Err(NodeHistoryRefusal::Unavailable)
        ));
    }
    let wrong = RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(1).unwrap(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[123; 32]).unwrap(),
    );
    assert!(matches!(
        node.runtime().block_on(node.read_related_source_in(
            &request,
            &reference,
            &RefVisibility::new(),
            Some(wrong),
            &options(),
        )),
        Err(NodeHistoryRefusal::SnapshotMoved)
    ));
    node.shutdown().unwrap();
}

#[test]
fn tightened_budgets_and_cancellation_refuse_without_poisoning_later_reads() {
    let (_scratch, node, _, _) = super::super::super::tests::fixture(GitHashAlgorithm::Sha1, false);
    let request = node.request_context();
    let reference = RefName::try_new(b"refs/heads/main").unwrap();
    let tight = RelatedOptions {
        limits: HistoryLimits {
            max_commits: 1,
            ..HistoryLimits::default()
        },
        ..options()
    };
    assert!(
        matches!(node.runtime().block_on(node.read_related_source_in(
        &request, &reference, &RefVisibility::new(), None, &tight,
    )), Err(NodeHistoryRefusal::History(error)) if matches!(*error, HistoryError::Budget(_)))
    );
    request.cancel();
    assert!(
        node.runtime()
            .block_on(node.read_related_source_in(
                &request,
                &reference,
                &RefVisibility::new(),
                None,
                &options(),
            ))
            .is_err()
    );
    let fresh = node.request_context();
    assert!(
        node.runtime()
            .block_on(node.read_related_source_in(
                &fresh,
                &reference,
                &RefVisibility::new(),
                None,
                &options(),
            ))
            .is_ok()
    );
    node.shutdown().unwrap();
}
