//! Real-node bounded repair windows and content-bound continuation selectors.
//!
//! This module is nested under the RaptorQ custody integration fixtures.

use super::*;
use fgit_node::storage_maintenance::{NodeRepairCursor, NodeRepairReport};

fn first_window(node: &OneNode, apply: bool) -> NodeRepairReport {
    let report = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                apply,
                max_targets: 1,
                max_pages: Some(1),
                ..NodeRepairOptions::default()
            },
        ))
        .unwrap();
    assert!(report.targets_loaded > 1);
    assert_eq!(report.skipped_before_cursor, 0);
    assert_eq!(report.scrub_pages.len(), 1);
    assert_eq!(report.health.checked_targets, 1);
    assert_eq!(report.remaining_targets, report.targets_loaded - 1);
    assert!(!report.inventory_complete);
    assert!(report.next_cursor.is_some());
    report
}

fn resume_options(cursor: NodeRepairCursor) -> NodeRepairOptions {
    NodeRepairOptions {
        apply: cursor.apply(),
        drop_source_symbols_for_drill: cursor.drop_source_symbols_for_drill(),
        cursor: Some(cursor),
        ..NodeRepairOptions::default()
    }
}

#[test]
fn bounded_windows_resume_after_restart_with_different_page_capacity() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, config, _objects) = seeded(format, 8, false);
        let before = snapshot_refs_and_objects(&node);
        let protected = protect(&node);
        assert!(protected.manifest_ids.len() > 3);
        let first = first_window(&node, false);
        let cursor = first.next_cursor.clone().unwrap();
        let encoded = cursor.encode();
        assert_eq!(NodeRepairCursor::parse(&encoded).unwrap(), cursor);
        assert_eq!(cursor.authority_head(), first.authority_head);
        assert_eq!(cursor.inventory_digest(), first.inventory_digest);
        assert_eq!(cursor.after(), protected.manifest_ids[0]);
        assert_eq!(cursor.skipped(), 1);
        assert!(!cursor.apply());
        assert_eq!(cursor.drop_source_symbols_for_drill(), 0);
        node.shutdown().unwrap();

        let node = reopen_node(&config);
        let mut next = Some(NodeRepairCursor::parse(&encoded).unwrap());
        let mut checked = 1_usize;
        let mut windows = 1;
        let mut previous_after = first.scrub_pages[0].resume_after;
        while let Some(cursor) = next {
            let report = node
                .runtime()
                .block_on(node.scrub_and_repair_in(
                    &node.request_context(),
                    NodeRepairOptions {
                        max_targets: 2,
                        max_pages: Some(1),
                        ..resume_options(cursor)
                    },
                ))
                .unwrap();
            assert_eq!(report.authority_head, first.authority_head);
            assert_eq!(report.inventory_digest, first.inventory_digest);
            assert_eq!(report.targets_loaded, protected.manifest_ids.len());
            assert_eq!(report.skipped_before_cursor, checked);
            assert_eq!(report.scrub_pages.len(), 1);
            let page = &report.scrub_pages[0];
            assert!(page.checked_targets > 0 && page.checked_targets <= 2);
            assert_eq!(
                report.health.checked_targets,
                u64::from(page.checked_targets)
            );
            assert_eq!(report.health.suspect_targets, 0);
            checked += page.checked_targets as usize;
            assert_eq!(report.remaining_targets, report.targets_loaded - checked);
            assert_eq!(page.remaining_targets as usize, report.remaining_targets);
            assert_eq!(page.resume_after, Some(protected.manifest_ids[checked - 1]));
            assert!(page.resume_after > previous_after);
            assert_eq!(report.inventory_complete, report.remaining_targets == 0);
            assert_eq!(report.next_cursor.is_none(), report.inventory_complete);
            previous_after = page.resume_after;
            next = report.next_cursor;
            windows += 1;
        }
        assert!(windows > 2);
        assert_eq!(checked, protected.manifest_ids.len());
        assert_eq!(previous_after, protected.manifest_ids.last().copied());
        assert!(!node.maintenance_root().join("health.log").exists());
        assert_eq!(snapshot_refs_and_objects(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn resumed_receipts_count_only_the_requested_suffix() {
    let (_scratch, node, _config, _objects) = seeded(GitHashAlgorithm::Sha256, 8, false);
    let protected = protect(&node);
    assert!(protected.manifest_ids.len() > 3);
    let prefix = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                max_targets: 1,
                max_pages: Some(2),
                ..NodeRepairOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(prefix.scrub_pages.len(), 2);
    assert_eq!(prefix.health.checked_targets, 2);
    assert_eq!(prefix.skipped_before_cursor, 0);
    assert_eq!(prefix.remaining_targets, protected.manifest_ids.len() - 2);
    assert!(!prefix.inventory_complete);

    let suffix = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            resume_options(prefix.next_cursor.unwrap()),
        ))
        .unwrap();
    assert_eq!(suffix.targets_loaded, protected.manifest_ids.len());
    assert_eq!(suffix.skipped_before_cursor, 2);
    assert_eq!(
        suffix.health.checked_targets as usize,
        protected.manifest_ids.len() - 2
    );
    assert_eq!(suffix.remaining_targets, 0);
    assert!(suffix.inventory_complete);
    assert!(suffix.next_cursor.is_none());
    assert!(suffix.health.checked_targets < suffix.targets_loaded as u64);
    node.shutdown().unwrap();
}

#[test]
fn continuation_is_bound_to_apply_mode_and_drill_settings() {
    let (_scratch, node, _config, _objects) = seeded(GitHashAlgorithm::Sha1, 5, false);
    let before = snapshot_refs_and_objects(&node);
    protect(&node);
    let first = first_window(&node, false);
    let cursor = first.next_cursor.unwrap();
    for options in [
        NodeRepairOptions {
            apply: true,
            ..resume_options(cursor.clone())
        },
        NodeRepairOptions {
            drop_source_symbols_for_drill: 1,
            ..resume_options(cursor.clone())
        },
    ] {
        let refused = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), options));
        assert!(matches!(
            refused,
            Err(StorageMaintenanceRefusal::InvalidQuery(_))
        ));
        assert!(!node.maintenance_root().join("health.log").exists());
        assert_eq!(snapshot_refs_and_objects(&node), before);
    }
    let same = node
        .runtime()
        .block_on(node.scrub_and_repair_in(&node.request_context(), resume_options(cursor)))
        .unwrap();
    assert!(same.inventory_complete);
    assert_eq!(same.skipped_before_cursor, 1);
    assert_eq!(
        same.health.checked_targets as usize,
        same.targets_loaded - 1
    );
    node.shutdown().unwrap();
}

#[test]
fn continuation_survives_identical_bundle_replacement_but_uses_fresh_stamps() {
    use std::os::unix::fs::MetadataExt;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (scratch, node, _config, _objects) = seeded(format, 5, false);
        let before = snapshot_refs_and_objects(&node);
        protect(&node);
        let first = first_window(&node, false);
        let original = bundle_bytes(&node);
        for (name, bytes) in &original {
            let path = node.maintenance_root().join("raptorq").join(name);
            let old_inode = fs::metadata(&path).unwrap().ino();
            fs::rename(&path, scratch.0.join(format!("old-{name}"))).unwrap();
            fs::write(&path, bytes).unwrap();
            assert_ne!(fs::metadata(&path).unwrap().ino(), old_inode);
        }
        let resumed = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                resume_options(
                    NodeRepairCursor::parse(&first.next_cursor.unwrap().encode()).unwrap(),
                ),
            ))
            .unwrap();
        assert_eq!(resumed.inventory_digest, first.inventory_digest);
        assert_eq!(resumed.authority_head, first.authority_head);
        assert_eq!(resumed.skipped_before_cursor, 1);
        assert_eq!(resumed.remaining_targets, 0);
        assert!(resumed.inventory_complete);
        assert_eq!(
            resumed.health.checked_targets as usize,
            resumed.targets_loaded - 1
        );
        assert_eq!(bundle_bytes(&node), original);
        assert_eq!(snapshot_refs_and_objects(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn a_new_valid_inventory_target_invalidates_old_continuations_before_work() {
    let (_scratch, node, _config, objects) = seeded(GitHashAlgorithm::Sha256, 5, false);
    let before = snapshot_refs_and_objects(&node);
    let protected = protect(&node);
    let first = first_window(&node, true);
    let cursor = first.next_cursor.unwrap();
    let health_prefix = health_lines(&node);
    let fabric = open_fabric(&node, objects[0]);
    let source = fabric.read_manifest(protected.manifest_ids[0]).unwrap();
    let placement = PlacementReceipt::new(
        PlacementBackend::LocalFilesystem,
        OpaqueHandle::new(b"new-inventory-after-cursor").unwrap(),
        OpaqueHandle::new(b"local-node-raptorq-v1").unwrap(),
        OpaqueHandle::new(b"none").unwrap(),
    );
    let added = SegmentManifest::new(
        source.namespace().to_vec(),
        source.segment_digest(),
        source.entries().to_vec(),
        vec![placement],
        &ManifestLimits::default(),
    )
    .unwrap();
    let added_id = fabric.write_manifest(&added).unwrap();
    assert!(!protected.manifest_ids.contains(&added_id));
    let directory = node.maintenance_root().join("raptorq");
    let original_wire = fs::read(directory.join(bundle_name(protected.manifest_ids[0]))).unwrap();
    let added_path = directory.join(bundle_name(added_id));
    fs::write(&added_path, original_wire).unwrap();

    let refused = node.runtime().block_on(
        node.scrub_and_repair_in(&node.request_context(), resume_options(cursor.clone())),
    );
    assert!(matches!(
        refused,
        Err(StorageMaintenanceRefusal::InvalidQuery(_))
    ));
    assert_eq!(health_lines(&node), health_prefix);
    assert_eq!(snapshot_refs_and_objects(&node), before);
    let fresh = node
        .runtime()
        .block_on(node.scrub_and_repair_in(&node.request_context(), NodeRepairOptions::default()))
        .unwrap();
    assert_eq!(fresh.authority_head, first.authority_head);
    assert_ne!(fresh.inventory_digest, first.inventory_digest);
    assert_eq!(fresh.targets_loaded, protected.manifest_ids.len() + 1);
    assert_eq!(fresh.skipped_before_cursor, 0);
    assert!(fresh.inventory_complete);

    // The token binds selected content, not transient directory timestamps.
    // Removing the added candidate restores exactly the original selection.
    fs::remove_file(added_path).unwrap();
    let restored = node
        .runtime()
        .block_on(node.scrub_and_repair_in(&node.request_context(), resume_options(cursor)))
        .unwrap();
    assert_eq!(restored.inventory_digest, first.inventory_digest);
    assert_eq!(restored.skipped_before_cursor, 1);
    assert!(restored.inventory_complete);
    node.shutdown().unwrap();
}

#[test]
fn a_new_authority_head_invalidates_the_original_cursor_even_if_bundles_match() {
    let (scratch, node, _config, _objects) = seeded(GitHashAlgorithm::Sha1, 5, false);
    let protected = protect(&node);
    let first = first_window(&node, true);
    let health_prefix = health_lines(&node);
    let original = bundle_bytes(&node);
    advance_gc_head(&node, &scratch.0, GitHashAlgorithm::Sha1, 91);
    assert_eq!(bundle_bytes(&node), original);
    let refused = node.runtime().block_on(node.scrub_and_repair_in(
        &node.request_context(),
        resume_options(first.next_cursor.unwrap()),
    ));
    let current = match refused {
        Err(StorageMaintenanceRefusal::StaleAuthorityBasis { expected, current }) => {
            assert_eq!(expected, first.authority_head);
            assert_ne!(current, expected);
            current
        }
        other => panic!("a stale cursor must not select another head: {other:?}"),
    };
    assert_eq!(health_lines(&node), health_prefix);
    let fresh = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                expected_head: Some(current),
                ..NodeRepairOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(fresh.authority_head, current);
    assert_eq!(fresh.targets_loaded, protected.manifest_ids.len());
    assert_eq!(fresh.skipped_before_cursor, 0);
    assert!(fresh.inventory_complete);
    node.shutdown().unwrap();
}

#[test]
fn forged_cursor_count_position_and_inventory_digest_are_rejected_before_work() {
    let (_scratch, node, _config, _objects) = seeded(GitHashAlgorithm::Sha256, 5, false);
    let before = snapshot_refs_and_objects(&node);
    let protected = protect(&node);
    let first = first_window(&node, true);
    let cursor = first.next_cursor.unwrap();
    let health_prefix = health_lines(&node);
    let original: Vec<String> = cursor.encode().split('/').map(str::to_owned).collect();
    assert_eq!(original.len(), 7);
    let mut wrong_count = original.clone();
    wrong_count[4] = "2".to_owned();
    let mut absent_after = original.clone();
    let absent = "f".repeat(64);
    assert!(
        protected
            .manifest_ids
            .iter()
            .all(|id| bundle_name(*id) != format!("{absent}.rq"))
    );
    absent_after[3] = format!("alg:2:{absent}");
    let mut wrong_inventory = original.clone();
    wrong_inventory[2] = "0".repeat(64);
    assert_ne!(cursor.inventory_digest(), [0; 32]);
    let mut terminal = original;
    let final_bundle = bundle_name(*protected.manifest_ids.last().unwrap());
    terminal[3] = format!("alg:2:{}", final_bundle.strip_suffix(".rq").unwrap());
    terminal[4] = protected.manifest_ids.len().to_string();
    for forged in [wrong_count, absent_after, wrong_inventory, terminal] {
        let cursor = NodeRepairCursor::parse(&forged.join("/"))
            .expect("the forgery has valid framing but invalid selected evidence");
        let refused = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), resume_options(cursor)));
        assert!(matches!(
            refused,
            Err(StorageMaintenanceRefusal::InvalidQuery(_))
        ));
        assert_eq!(health_lines(&node), health_prefix);
        assert_eq!(snapshot_refs_and_objects(&node), before);
    }
    let permitted = node
        .runtime()
        .block_on(node.scrub_and_repair_in(&node.request_context(), resume_options(cursor)))
        .unwrap();
    assert!(permitted.inventory_complete);
    assert_eq!(permitted.skipped_before_cursor, 1);
    node.shutdown().unwrap();
}

#[test]
fn zero_page_budget_refuses_even_without_any_protected_inventory() {
    let scratch = Scratch::new("raptor-zero-pages");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let refused = node.runtime().block_on(node.scrub_and_repair_in(
        &node.request_context(),
        NodeRepairOptions {
            max_pages: Some(0),
            ..NodeRepairOptions::default()
        },
    ));
    assert!(matches!(
        refused,
        Err(StorageMaintenanceRefusal::InvalidQuery(_))
    ));
    assert!(!node.maintenance_root().exists());
    let empty = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                max_pages: Some(1),
                ..NodeRepairOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(empty.targets_loaded, 0);
    assert_eq!(empty.skipped_before_cursor, 0);
    assert_eq!(empty.remaining_targets, 0);
    assert_eq!(empty.health.checked_targets, 0);
    assert!(empty.inventory_complete);
    assert!(empty.next_cursor.is_none());
    assert!(empty.scrub_pages.is_empty());
    assert!(!node.maintenance_root().exists());
    node.shutdown().unwrap();
}
