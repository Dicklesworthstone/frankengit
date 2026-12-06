use super::*;
use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, GitHashAlgorithm};

#[test]
fn message_search_filters_before_paging_at_one_visible_snapshot_without_writes() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, target, incoming) = super::super::tests::fixture(format, false);
        let request = node.request_context();
        let reference = RefName::try_new(b"refs/heads/main").unwrap();
        let before = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .unwrap();
        let mut query = MessageLogOptions {
            message_contains: b"base".to_vec(),
            log: LogOptions {
                limit: 1,
                ..LogOptions::default()
            },
        };
        let read = |query: &MessageLogOptions, head| {
            node.runtime().block_on(node.read_message_history_in(
                &request,
                &reference,
                &RefVisibility::new(),
                head,
                query,
            ))
        };
        let (head, page) = read(&query, None).unwrap();
        assert_eq!(head, before.basis().id());
        assert_eq!(page.tip, target);
        assert_eq!(page.total_commits, 1);
        assert_ne!(page.commits[0].id, target);
        assert_ne!(page.commits[0].id, incoming);
        assert!(page.commits[0].body.ends_with(b"\n\nbase"));
        assert_eq!(page.next_after, None);
        query.log.after = 1;
        assert!(matches!(
            read(&query, None),
            Err(NodeHistoryRefusal::UnpinnedContinuation)
        ));
        assert!(read(&query, Some(head)).unwrap().1.commits.is_empty());
        query.log.after = 2;
        assert_eq!(
            read(&query, Some(head)).unwrap_err().history_error(),
            Some(&HistoryError::LineRange)
        );
        query.log.after = 0;
        for needle in [b"theirs".as_slice(), b"test@example.invalid", b"missing"] {
            query.message_contains = needle.to_vec();
            let empty = read(&query, Some(head)).unwrap().1;
            assert_eq!(
                empty.total_commits, 0,
                "other refs and author headers cannot match"
            );
            assert!(empty.commits.is_empty());
        }
        // Both "ours" and "base" contain s: offsets count matching commits.
        query.message_contains = b"s".to_vec();
        let first = read(&query, Some(head)).unwrap().1;
        assert_eq!(first.total_commits, 2);
        assert_eq!(first.next_after, Some(1));
        query.log.after = 1;
        assert_eq!(read(&query, Some(head)).unwrap().1.commits, page.commits);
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
fn message_search_preserves_hidden_missing_snapshot_and_resource_refusals() {
    let (_scratch, node, _, _) = super::super::tests::fixture(GitHashAlgorithm::Sha1, false);
    let request = node.request_context();
    let reference = RefName::try_new(b"refs/heads/main").unwrap();
    let mut query = MessageLogOptions {
        message_contains: b"absent".to_vec(),
        log: LogOptions::default(),
    };
    let mut hidden = RefVisibility::new();
    hidden
        .push_rule(reference.as_bytes(), &fgit_wire::WireLimits::default())
        .unwrap();
    for (reference, visibility) in [
        (&reference, &hidden),
        (
            &RefName::try_new(b"refs/heads/missing").unwrap(),
            &RefVisibility::new(),
        ),
    ] {
        assert!(matches!(
            node.runtime().block_on(
                node.read_message_history_in(&request, reference, visibility, None, &query)
            ),
            Err(NodeHistoryRefusal::Unavailable)
        ));
    }
    let wrong = RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(1).unwrap(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[123; 32]).unwrap(),
    );
    assert!(matches!(
        node.runtime().block_on(node.read_message_history_in(
            &request,
            &reference,
            &RefVisibility::new(),
            Some(wrong),
            &query
        )),
        Err(NodeHistoryRefusal::SnapshotMoved)
    ));
    query.log.limits.max_metadata_bytes = 1;
    let refused = node
        .runtime()
        .block_on(node.read_message_history_in(
            &request,
            &reference,
            &RefVisibility::new(),
            None,
            &query,
        ))
        .unwrap_err();
    assert!(
        matches!(refused.history_error(), Some(HistoryError::Budget(_))),
        "nonmatching bodies still consume the metadata budget"
    );
    query.log.limits = HistoryLimits::default();
    query.log.limits.max_commits = 1;
    assert!(matches!(
        node.runtime()
            .block_on(node.read_message_history_in(
                &request,
                &reference,
                &RefVisibility::new(),
                None,
                &query
            ))
            .unwrap_err()
            .history_error(),
        Some(HistoryError::Budget(_))
    ));
    node.shutdown().unwrap();
}
