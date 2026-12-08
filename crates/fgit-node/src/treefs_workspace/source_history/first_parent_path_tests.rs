use super::*;
use fgit_forge::history::HistoryLimits;
use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, GitHashAlgorithm};

#[test]
fn native_path_pages_charge_the_comparison_parent_and_pin_the_complete_query() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, tip, other_tip) = super::super::super::tests::fixture(format, false);
        let reference = RefName::try_new(b"refs/heads/main").unwrap();
        let request = node.request_context();
        let mut query = FirstParentPathOptions {
            path: b"text".to_vec(),
            limit: 1,
            limits: HistoryLimits {
                max_commits: 1,
                ..HistoryLimits::default()
            },
            ..FirstParentPathOptions::default()
        };
        assert!(matches!(
            node.runtime().block_on(node.read_first_parent_path_history_in(
                &request, &reference, &RefVisibility::new(), None, &query,
            )),
            Err(NodeHistoryRefusal::History(error)) if *error == HistoryError::Budget("commits")
        ));
        query.limits.max_commits = 2;
        let (head, first) = node
            .runtime()
            .block_on(node.read_first_parent_path_history_in(
                &request,
                &reference,
                &RefVisibility::new(),
                None,
                &query,
            ))
            .unwrap();
        assert_eq!(first.tip, tip);
        assert_eq!(first.commits[0].id, tip);
        assert_eq!(first.scanned_commits, 1);
        assert_eq!(first.visited_commits, 2);
        assert!(first.tree_entries > 0);
        assert!(first.cached_bytes > 0);
        assert!(!first.root_reached);
        first.validate(&query).unwrap();
        let cursor = first.continuation(head, &reference).unwrap();
        assert_eq!(cursor.path, query.path);
        query.cursor = Some(cursor.clone());
        let (same_head, tail) = node
            .runtime()
            .block_on(node.read_first_parent_path_history_in(
                &request,
                &reference,
                &RefVisibility::new(),
                None,
                &query,
            ))
            .unwrap();
        assert_eq!(same_head, head);
        assert_eq!(tail.commits[0].id, first.commits[0].parents[0]);
        assert_ne!(tail.commits[0].id, other_tip);
        assert_eq!(tail.visited_commits, 2);
        assert_eq!(tail.scanned_commits, 1);
        assert!(tail.root_reached);
        assert!(tail.continuation(head, &reference).is_none());

        query.path = b"other".to_vec();
        assert!(matches!(
            node.runtime().block_on(node.read_first_parent_path_history_in(
                &request, &reference, &RefVisibility::new(), None, &query,
            )),
            Err(NodeHistoryRefusal::History(error)) if *error == HistoryError::InvalidOptions
        ));
        query.path = cursor.path.clone();
        let other_ref = RefName::try_new(b"refs/heads/topic").unwrap();
        assert!(matches!(
            node.runtime().block_on(node.read_first_parent_path_history_in(
                &request, &other_ref, &RefVisibility::new(), None, &query,
            )),
            Err(NodeHistoryRefusal::History(error)) if *error == HistoryError::InvalidOptions
        ));
        query.cursor.as_mut().unwrap().tip = other_tip;
        assert!(matches!(
            node.runtime().block_on(node.read_first_parent_path_history_in(
                &request, &reference, &RefVisibility::new(), None, &query,
            )),
            Err(NodeHistoryRefusal::History(error)) if *error == HistoryError::InvalidOptions
        ));
        query.cursor = Some(cursor);
        let wrong_head = RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(1).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x89; 32]).unwrap(),
        );
        assert!(matches!(
            node.runtime()
                .block_on(node.read_first_parent_path_history_in(
                    &request,
                    &reference,
                    &RefVisibility::new(),
                    Some(wrong_head),
                    &query,
                )),
            Err(NodeHistoryRefusal::SnapshotMoved)
        ));
        query.cursor.as_mut().unwrap().source_head = wrong_head;
        assert!(matches!(
            node.runtime()
                .block_on(node.read_first_parent_path_history_in(
                    &request,
                    &reference,
                    &RefVisibility::new(),
                    None,
                    &query,
                )),
            Err(NodeHistoryRefusal::SnapshotMoved)
        ));
        assert_eq!(
            node.runtime()
                .block_on(node.materialize_admission_in(&request))
                .unwrap()
                .basis()
                .id(),
            head
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn absent_paths_budget_visibility_and_cancellation_are_not_partial_successes() {
    let (_scratch, node, _, _) = super::super::super::tests::fixture(GitHashAlgorithm::Sha1, false);
    let reference = RefName::try_new(b"refs/heads/main").unwrap();
    let request = node.request_context();
    let mut query = FirstParentPathOptions {
        path: b"never-present".to_vec(),
        limit: 1,
        ..FirstParentPathOptions::default()
    };
    let (_, empty) = node
        .runtime()
        .block_on(node.read_first_parent_path_history_in(
            &request,
            &reference,
            &RefVisibility::new(),
            None,
            &query,
        ))
        .unwrap();
    assert!(empty.commits.is_empty() && empty.root_reached);
    assert_eq!(empty.scanned_commits, 2);
    assert_eq!(empty.visited_commits, 2);
    query.limits.max_commits = 1;
    assert!(matches!(
        node.runtime().block_on(node.read_first_parent_path_history_in(
            &request, &reference, &RefVisibility::new(), None, &query,
        )),
        Err(NodeHistoryRefusal::History(error)) if *error == HistoryError::Budget("commits")
    ));
    query.limits = HistoryLimits::default();
    query.path = b"text".to_vec();
    query.limits.max_cached_bytes = 1;
    assert!(
        node.runtime()
            .block_on(node.read_first_parent_path_history_in(
                &request,
                &reference,
                &RefVisibility::new(),
                None,
                &query,
            ))
            .is_err()
    );
    query.limits = HistoryLimits::default();
    let mut hidden = RefVisibility::new();
    hidden
        .push_rule(reference.as_bytes(), &fgit_wire::WireLimits::default())
        .unwrap();
    assert!(matches!(
        node.runtime().block_on(
            node.read_first_parent_path_history_in(&request, &reference, &hidden, None, &query,)
        ),
        Err(NodeHistoryRefusal::Unavailable)
    ));
    let missing = RefName::try_new(b"refs/heads/missing").unwrap();
    assert!(matches!(
        node.runtime()
            .block_on(node.read_first_parent_path_history_in(
                &request,
                &missing,
                &RefVisibility::new(),
                None,
                &query,
            )),
        Err(NodeHistoryRefusal::Unavailable)
    ));
    request.cancel();
    assert!(
        node.runtime()
            .block_on(node.read_first_parent_path_history_in(
                &request,
                &reference,
                &RefVisibility::new(),
                None,
                &query,
            ))
            .is_err()
    );
    assert!(
        node.runtime()
            .block_on(node.read_first_parent_path_history_in(
                &node.request_context(),
                &reference,
                &RefVisibility::new(),
                None,
                &query,
            ))
            .is_ok()
    );
    node.shutdown().unwrap();
}
