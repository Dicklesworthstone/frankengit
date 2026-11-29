//! Resumed readers retain explicit suffix coverage after a service restart.
use super::*;

fn scoped_after(
    node: &OneNode,
    request: &NodeRequestContext,
    after: (u64, u32),
    issues: bool,
    pulls: bool,
) -> Result<ScopedForgeEventPage, ForgeEventReadRefusal> {
    node.runtime().block_on(node.read_scoped_forge_events_in(
        request,
        Some(after),
        2,
        None,
        issues,
        pulls,
    ))
}

#[test]
fn cold_resumed_pages_reuse_then_widen_their_verified_coverage() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let original = populated(&scratch, format, 8, CACHE_BYTES);
        let full = page(&original, None, 100, None).unwrap();
        original.shutdown().unwrap();
        let node = reopened(
            scratch
                .config(format)
                .with_event_history_index_cache_bytes(CACHE_BYTES),
        );
        let after = coordinates(full.events[4].cursor);
        assert_eq!(node.event_history_index_cache().test_counts(), (0, 0));
        let first = page(&node, Some(after), 1, Some(full.source_head)).unwrap();
        assert_eq!(first.events, full.events[5..6]);
        assert_eq!(node.event_history_index_cache().test_counts(), (1, 0));
        let narrow = node
            .event_history_index_cache()
            .lookup(&node, full.source_head)
            .unwrap();
        assert_eq!(narrow.coverage_start(), Some(after.0));
        assert!(!narrow.covers_cursor(None));

        let next_after = coordinates(first.next_after.unwrap());
        let next = page(&node, Some(next_after), 1, Some(full.source_head)).unwrap();
        assert_eq!(next.events, full.events[6..7]);
        assert_eq!(node.event_history_index_cache().test_counts(), (1, 1));

        let earlier_after = coordinates(full.events[1].cursor);
        let earlier = page(&node, Some(earlier_after), 2, None).unwrap();
        assert_eq!(earlier.events, full.events[2..4]);
        assert_eq!(node.event_history_index_cache().test_counts(), (2, 1));
        let broader = node
            .event_history_index_cache()
            .lookup(&node, full.source_head)
            .unwrap();
        assert_eq!(broader.coverage_start(), Some(earlier_after.0));
        let counts = node.event_history_index_cache().test_counts();
        node.event_history_index_cache()
            .insert(&node, Arc::clone(&narrow));
        node.event_history_index_cache()
            .insert_extended(&node, narrow);
        assert_eq!(node.event_history_index_cache().test_counts(), counts);
        assert_eq!(node.event_history_index_cache().test_extension_count(), 0);
        assert!(Arc::ptr_eq(
            &node
                .event_history_index_cache()
                .lookup(&node, full.source_head)
                .unwrap(),
            &broader,
        ));

        assert_eq!(page(&node, None, 100, None).unwrap(), full);
        assert_eq!(node.event_history_index_cache().test_counts().0, 3);
        assert_eq!(
            node.event_history_index_cache()
                .lookup(&node, full.source_head)
                .unwrap()
                .coverage_start(),
            None
        );
        let scalar_config = node
            .service_config
            .clone()
            .with_event_history_index_cache_bytes(0);
        node.shutdown().unwrap();
        let scalar = reopened(scalar_config);
        for (after, limit, expected) in [
            (Some(after), 1, first),
            (Some(next_after), 1, next),
            (Some(earlier_after), 2, earlier),
            (None, 100, full),
        ] {
            assert_eq!(page(&scalar, after, limit, None).unwrap(), expected);
        }
        assert_eq!(scalar.event_history_index_cache().test_counts(), (0, 0));
        scalar.shutdown().unwrap();
    }
}

#[test]
fn cold_invalid_and_cancelled_cursors_never_install_partial_metadata() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let original = populated(&scratch, format, 4, CACHE_BYTES);
        let full = page(&original, None, 100, None).unwrap();
        original.shutdown().unwrap();
        let node = reopened(
            scratch
                .config(format)
                .with_event_history_index_cache_bytes(CACHE_BYTES),
        );
        let after = coordinates(full.events[0].cursor);
        for bad in [
            (after.0, u32::MAX),
            (
                full.events.last().unwrap().cursor.repository_sequence + 1,
                0,
            ),
        ] {
            assert!(matches!(
                page(&node, Some(bad), 2, None),
                Err(ForgeEventReadRefusal::Admission(_))
            ));
            assert_eq!(node.event_history_index_cache().test_counts(), (0, 0));
            assert!(
                node.event_history_index_cache()
                    .lookup(&node, full.source_head)
                    .is_none()
            );
        }
        let cancelled = node.request_context();
        cancelled.cancel();
        assert!(matches!(
            node.runtime()
                .block_on(node.read_forge_events_in(&cancelled, Some(after), 2, None)),
            Err(ForgeEventReadRefusal::Cancelled),
        ));
        assert!(matches!(
            scoped_after(&node, &cancelled, after, true, false),
            Err(ForgeEventReadRefusal::Cancelled)
        ));
        let denied = node.request_context();
        assert!(matches!(
            scoped_after(&node, &denied, after, false, false),
            Err(ForgeEventReadRefusal::NoReadScope)
        ));
        assert_eq!(node.event_history_index_cache().test_counts(), (0, 0));

        let request = node.request_context();
        let permitted = scoped_after(&node, &request, after, true, false).unwrap();
        assert_eq!(permitted.events().len(), 2);
        assert_eq!(node.event_history_index_cache().test_counts(), (1, 0));
        assert_eq!(
            node.event_history_index_cache()
                .lookup(&node, full.source_head)
                .unwrap()
                .coverage_start(),
            Some(after.0)
        );
        let request = node.request_context();
        let omitted = scoped_after(&node, &request, after, false, true).unwrap();
        assert!(omitted.events().is_empty());
        assert_eq!(omitted.source_head(), permitted.source_head());
        assert_eq!(omitted.resume_after(), permitted.resume_after());
        assert_eq!(omitted.next_after(), permitted.next_after());
        let counts = node.event_history_index_cache().test_counts();
        assert_eq!(counts, (1, 1));
        assert!(matches!(
            scoped_after(&node, &denied, after, false, false),
            Err(ForgeEventReadRefusal::NoReadScope)
        ));
        assert_eq!(node.event_history_index_cache().test_counts(), counts);
        let retained_config = node.service_config.clone();
        let expected_json = permitted.to_json().unwrap();
        node.shutdown().unwrap();

        let child = reopened(retained_config);
        let request = child.request_context();
        assert_eq!(
            scoped_after(&child, &request, after, true, false)
                .unwrap()
                .to_json()
                .unwrap(),
            expected_json
        );
        assert_eq!(
            child.event_history_index_cache().test_counts(),
            (counts.0, counts.1 + 1)
        );
        child.shutdown().unwrap();
        let fresh = reopened(
            scratch
                .config(format)
                .with_event_history_index_cache_bytes(CACHE_BYTES),
        );
        assert_eq!(fresh.event_history_index_cache().test_counts(), (0, 0));
        let request = fresh.request_context();
        assert_eq!(
            scoped_after(&fresh, &request, after, true, false)
                .unwrap()
                .to_json()
                .unwrap(),
            expected_json
        );
        assert_eq!(fresh.event_history_index_cache().test_counts(), (1, 0));
        fresh.shutdown().unwrap();
    }
}

#[test]
fn newer_heads_extend_suffixes_without_making_them_complete() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let original = populated(&scratch, format, 4, CACHE_BYTES);
        let initial = page(&original, None, 100, None).unwrap();
        original.shutdown().unwrap();
        let node = reopened(
            scratch
                .config(format)
                .with_event_history_index_cache_bytes(CACHE_BYTES),
        );
        let after = coordinates(initial.events[2].cursor);
        let first = page(&node, Some(after), 100, None).unwrap();
        assert_eq!(first.events, initial.events[3..]);
        assert_eq!(node.event_history_index_cache().test_counts(), (1, 0));
        let mut appended = Vec::new();
        for version in 4..6 {
            appended.push(
                publish(
                    &node,
                    &change(
                        version,
                        IssueAction::Comment {
                            body: format!("suffix successor {version}"),
                        },
                    ),
                    &format!("suffix-successor-{version}"),
                )
                .0,
            );
        }
        assert!(matches!(
            page(&node, Some(after), 100, Some(initial.source_head)),
            Err(ForgeEventReadRefusal::SnapshotMoved)
        ));
        assert!(matches!(
            page(&node, Some((after.0, u32::MAX)), 100, None),
            Err(ForgeEventReadRefusal::Admission(_))
        ));
        assert_eq!(node.event_history_index_cache().test_counts(), (1, 0));
        assert_eq!(node.event_history_index_cache().test_extension_count(), 0);

        let advanced = page(&node, Some(after), 100, None).unwrap();
        assert_eq!(advanced.events.len(), 3);
        assert_eq!(advanced.events[0], initial.events[3]);
        assert_eq!(
            advanced.events[1..]
                .iter()
                .map(|event| event.tx_id)
                .collect::<Vec<_>>(),
            appended
        );
        assert_eq!(node.event_history_index_cache().test_counts(), (1, 0));
        assert_eq!(node.event_history_index_cache().test_extension_count(), 1);
        let suffix = node
            .event_history_index_cache()
            .lookup(&node, advanced.source_head)
            .unwrap();
        assert_eq!(suffix.coverage_start(), Some(after.0));
        assert!(!suffix.covers_cursor(None));

        let full = page(&node, None, 100, None).unwrap();
        assert_eq!(full.events.len(), 6);
        assert_eq!(full.events[3..], advanced.events);
        assert_eq!(node.event_history_index_cache().test_counts().0, 2);
        assert_eq!(node.event_history_index_cache().test_extension_count(), 1);
        assert_eq!(
            node.event_history_index_cache()
                .lookup(&node, full.source_head)
                .unwrap()
                .coverage_start(),
            None
        );
        let config = node
            .service_config
            .clone()
            .with_event_history_index_cache_bytes(0);
        node.shutdown().unwrap();
        let scalar = reopened(config);
        assert_eq!(page(&scalar, Some(after), 100, None).unwrap(), advanced);
        assert_eq!(page(&scalar, None, 100, None).unwrap(), full);
        scalar.shutdown().unwrap();
    }
}
