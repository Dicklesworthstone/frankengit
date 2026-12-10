//! Real-node protection, incomplete-custody refusal, and cancellation/retry.

use super::*;

#[path = "raptorq_continuation.rs"]
mod continuation;
use fgit_object_fabric::SegmentLimits;
use fgit_object_fabric::fabric::{
    ImmutableObjectFabric, ManifestLimits, PlacementBackend, PlacementReceipt, SegmentManifest,
};
use fgit_object_fabric::local::{LocalFilesystemConfig, LocalFilesystemFabric};
use fgit_resource::OpaqueHandle;
use fgit_types::SegmentManifestId;

fn seeded(
    format: GitHashAlgorithm,
    small_count: u8,
    include_large: bool,
) -> (Scratch, OneNode, NodeConfig, Vec<GitOid>) {
    let scratch = Scratch::new("raptor-custody");
    let (node, config) = open_node(&scratch.0, "node", format);
    let git_dir = scratch.0.join("git");
    init_bare_git_dir(&git_dir, format);
    let mut objects = Vec::new();
    let mut entries = Vec::new();
    for ordinal in 0..small_count {
        let bytes = vec![b'a' + ordinal; 3200];
        let oid = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", &bytes);
        objects.push(oid);
        entries.push(("100644", format!("small-{ordinal}.txt"), oid));
    }
    if include_large {
        let oid = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            &vec![0x5a; 32 * 1024],
        );
        objects.push(oid);
        entries.push(("100644", "large.bin".to_owned(), oid));
    }
    let tree = write_tree(&git_dir, format, entries);
    let commit = write_commit(&git_dir, format, tree, &[], "repair custody", 40);
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).unwrap();
    seed_node(&node, &git_dir, b"repair-custody-seed");
    (scratch, node, config, objects)
}

fn bundle_bytes(node: &OneNode) -> BTreeMap<String, Vec<u8>> {
    let directory = node.maintenance_root().join("raptorq");
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".rq"))
        .map(|entry| {
            (
                entry.file_name().into_string().unwrap(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect()
}

fn open_fabric(node: &OneNode, retained: GitOid) -> LocalFilesystemFabric {
    let object = node.read_git_object(retained).unwrap();
    LocalFilesystemFabric::open(LocalFilesystemConfig::new(
        node.storage_root().to_owned(),
        object.envelope().namespace().to_vec(),
        OpaqueHandle::new(b"custody-inventory-fixture").unwrap(),
        OpaqueHandle::new(b"none").unwrap(),
        1024 * 1024,
        SegmentLimits::default(),
    ))
    .unwrap()
}

fn bundle_name(identity: SegmentManifestId) -> String {
    let hex: String = identity
        .as_internal_object_id()
        .digest()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{hex}.rq")
}

fn protect(node: &OneNode) -> fgit_node::storage_maintenance::RaptorProtectReport {
    node.runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions::default(),
        ))
        .unwrap()
}

fn health_lines(node: &OneNode) -> String {
    let path = node.maintenance_root().join("health.log");
    match fs::read_to_string(path) {
        Ok(lines) => lines,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => panic!("read durability health evidence: {error}"),
    }
}

#[test]
fn protection_skips_oversized_bodies_under_a_smaller_read_limit_without_changing_bundles() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, config, objects) = seeded(format, 2, true);
        let original = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .unwrap();
        assert_eq!(original.objects_protected, 4);
        assert_eq!(original.objects_oversized_skipped, 1);
        let bytes = bundle_bytes(&node);
        node.shutdown().unwrap();

        // Stored blobs retain the admitted larger envelope, while buffered
        // reads now refuse this blob. Metadata must suffice to skip it.
        let bounded = config
            .with_max_object_bytes(4096)
            .with_selected_pack_blob_limit(64 * 1024);
        let node = reopen_node(&bounded);
        assert!(node.read_git_object(*objects.last().unwrap()).is_err());
        let repeated = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .expect("oversized unprotected blobs must not block eligible objects");
        assert_eq!(repeated, original);
        assert_eq!(bundle_bytes(&node), bytes);
        let repair = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    max_targets: 1,
                    ..NodeRepairOptions::default()
                },
            ))
            .unwrap();
        assert_eq!(repair.targets_loaded, original.microsegments_created);
        assert_eq!(repair.scrub_pages.len(), original.microsegments_created);
        assert_eq!(repair.health.suspect_targets, 0);
        node.shutdown().unwrap();
    }
}

#[test]
fn incomplete_repair_custody_cannot_report_clean_or_partially_repair() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, _config, objects) = seeded(format, 1, false);
        node.runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .unwrap();
        let original = bundle_bytes(&node);
        let (name, wire) = original.first_key_value().unwrap();
        let path = node.maintenance_root().join("raptorq").join(name);
        let missing = objects[0];
        let original_body = node.read_git_object(missing).unwrap().payload().to_vec();
        fs::remove_file(node.local_object_file_path(missing)).unwrap();
        let mut corrupt = wire.clone();
        *corrupt.last_mut().unwrap() ^= 0xff;
        fs::write(&path, &corrupt).unwrap();
        let apply = NodeRepairOptions {
            apply: true,
            ..NodeRepairOptions::default()
        };
        let refused = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), apply.clone()));
        assert!(matches!(refused, Err(StorageMaintenanceRefusal::Raptor(_))));
        assert!(node.read_git_object(missing).is_err());
        assert!(!node.maintenance_root().join("health.log").exists());
        fs::write(&path, wire).unwrap();

        // A valid-looking custody key without its committed manifest must not
        // disappear from the walk. No earlier target may repair before the
        // complete inventory has been authenticated.
        let foreign = format!("{}.rq", "f".repeat(64));
        assert!(
            original.keys().all(|name| name < &foreign),
            "the missing manifest must follow the repairable target in inventory order"
        );
        let foreign_path = node.maintenance_root().join("raptorq").join(foreign);
        fs::write(&foreign_path, wire).unwrap();
        let refused = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), apply.clone()));
        assert!(matches!(refused, Err(StorageMaintenanceRefusal::Fabric(_))));
        assert!(node.read_git_object(missing).is_err());
        assert!(!node.maintenance_root().join("health.log").exists());
        fs::remove_file(foreign_path).unwrap();

        let repaired = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), apply))
            .unwrap();
        assert_eq!(repaired.objects_repaired, 1);
        assert_eq!(
            node.read_git_object(missing).unwrap().payload(),
            original_body
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn cancelled_protection_retains_only_a_complete_prefix_and_retry_converges() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, _config, _objects) = seeded(format, 5, false);
        let before = snapshot_refs_and_objects(&node);
        let custody = node.maintenance_root().join("raptorq");
        let mut saw_completed_bundle = false;
        let interrupted =
            node.runtime()
                .block_on(node.protect_raptorq_microsegments_controlled_in(
                    &node.request_context(),
                    RaptorProtectOptions::default(),
                    &mut || {
                        let exists = custody.exists()
                            && fs::read_dir(&custody).unwrap().any(|entry| {
                                entry
                                    .unwrap()
                                    .file_name()
                                    .to_string_lossy()
                                    .ends_with(".rq")
                            });
                        saw_completed_bundle |= exists;
                        !exists
                    },
                ));
        assert!(matches!(
            interrupted,
            Err(StorageMaintenanceRefusal::Cancelled)
        ));
        assert!(saw_completed_bundle);
        let prefix = bundle_bytes(&node);
        assert_eq!(prefix.len(), 1);
        assert_eq!(snapshot_refs_and_objects(&node), before);
        assert!(fs::read_dir(&custody).unwrap().all(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".rq")
        }));

        let completed = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .unwrap();
        let all = bundle_bytes(&node);
        assert!(all.len() > prefix.len());
        for (name, bytes) in prefix {
            assert_eq!(all.get(&name), Some(&bytes));
        }
        assert_eq!(completed.objects_protected, 7);
        assert_eq!(completed.microsegments_created, all.len());
        let request = node.request_context();
        request.cancel();
        assert!(matches!(
            node.runtime().block_on(
                node.protect_raptorq_microsegments_in(&request, RaptorProtectOptions::default(),)
            ),
            Err(StorageMaintenanceRefusal::Cancelled)
        ));
        assert_eq!(bundle_bytes(&node), all);
        assert_eq!(snapshot_refs_and_objects(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn zero_capacity_repair_refuses_even_when_no_protection_has_been_created() {
    let scratch = Scratch::new("raptor-zero-capacity");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let invalid = node.runtime().block_on(node.scrub_and_repair_in(
        &node.request_context(),
        NodeRepairOptions {
            max_targets: 0,
            ..NodeRepairOptions::default()
        },
    ));
    assert!(matches!(
        invalid,
        Err(StorageMaintenanceRefusal::Scrub(
            fgit_repair::ScrubRefusal::ZeroTargetLimit
        ))
    ));
    let empty = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                max_targets: 1,
                ..NodeRepairOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(empty.targets_loaded, 0);
    assert!(!node.maintenance_root().exists());
    node.shutdown().unwrap();
}

#[test]
fn more_than_4096_real_manifest_bundles_use_bounded_payload_pages() {
    let (_scratch, node, _config, objects) = seeded(GitHashAlgorithm::Sha256, 1, false);
    let before = snapshot_refs_and_objects(&node);
    let protected = protect(&node);
    assert_eq!(protected.manifest_ids.len(), 1);
    let fabric = open_fabric(&node, objects[0]);
    let original = fabric.read_manifest(protected.manifest_ids[0]).unwrap();
    let directory = node.maintenance_root().join("raptorq");
    let wire = fs::read(directory.join(bundle_name(protected.manifest_ids[0]))).unwrap();

    // Exercise 4,097 actual immutable manifest identities and private bundle
    // files through the real node. The manifests describe distinct placements
    // of the same verified segment; this tests inventory/page scale, not the
    // throughput of encoding 4,097 different source segments.
    const TARGETS: usize = 4097;
    let mut identities = BTreeSet::from([protected.manifest_ids[0]]);
    for ordinal in 1..TARGETS {
        let placement = PlacementReceipt::new(
            PlacementBackend::LocalFilesystem,
            OpaqueHandle::new(format!("inventory-placement-{ordinal}").as_bytes()).unwrap(),
            OpaqueHandle::new(b"local-node-raptorq-v1").unwrap(),
            OpaqueHandle::new(b"none").unwrap(),
        );
        let manifest = SegmentManifest::new(
            original.namespace().to_vec(),
            original.segment_digest(),
            original.entries().to_vec(),
            vec![placement],
            &ManifestLimits::default(),
        )
        .unwrap();
        let identity = fabric.write_manifest(&manifest).unwrap();
        assert!(identities.insert(identity));
        fs::write(directory.join(bundle_name(identity)), &wire).unwrap();
    }

    let report = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.command_request_context(None),
            NodeRepairOptions {
                // The caller's upper bound cannot force all symbol payloads
                // to be retained at once.
                max_targets: u16::MAX,
                ..NodeRepairOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(report.inventory_entries, TARGETS);
    assert_eq!(report.targets_loaded, TARGETS);
    assert!(report.inventory_metadata_bytes > 0);
    assert!(report.inventory_metadata_bytes <= 16 * 1024 * 1024);
    assert!(report.peak_loaded_targets > 0);
    assert!(report.peak_loaded_targets <= 512);
    assert!(report.peak_loaded_targets < TARGETS);
    assert!(report.peak_loaded_bundle_bytes > 0);
    assert!(report.peak_loaded_bundle_bytes <= 8 * 1024 * 1024);
    assert!(report.peak_loaded_target_bytes > 0);
    assert!(report.peak_loaded_target_bytes <= 8 * 1024 * 1024);
    assert!(report.scrub_pages.len() > 1);
    assert_eq!(report.health.checked_targets, TARGETS as u64);
    assert_eq!(report.health.suspect_targets, 0);
    assert_eq!(report.health.remaining_targets, 0);
    assert_eq!(report.objects_repaired, 0);
    let mut observed = 0_u32;
    let mut cursor = None;
    for page in &report.scrub_pages {
        assert_eq!(page.authority_basis, report.authority_head);
        assert_eq!(page.schedule_sequence, report.generation);
        assert!(page.checked_targets > 0 && page.checked_targets <= 512);
        assert_eq!(page.skipped_targets, 0);
        observed += page.checked_targets;
        assert_eq!(page.remaining_targets, TARGETS as u32 - observed);
        assert!(cursor.is_none_or(|previous| page.resume_after > Some(previous)));
        cursor = page.resume_after;
    }
    assert_eq!(observed, TARGETS as u32);
    assert_eq!(cursor, identities.last().copied());
    assert!(!node.maintenance_root().join("health.log").exists());
    assert_eq!(snapshot_refs_and_objects(&node), before);
    node.shutdown().unwrap();
}

#[test]
fn corrupt_bundle_beyond_the_first_page_refuses_before_any_repair_or_health_write() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, _config, objects) = seeded(format, 5, false);
        let before = snapshot_refs_and_objects(&node);
        let protected = protect(&node);
        assert!(protected.manifest_ids.len() > 1);
        let fabric = open_fabric(&node, objects[0]);
        let missing = protected.manifest_ids[..protected.manifest_ids.len() - 1]
            .iter()
            .find_map(|identity| {
                fabric
                    .read_manifest(*identity)
                    .unwrap()
                    .entries()
                    .iter()
                    .find(|entry| objects.contains(&entry.object_identity()))
                    .map(|entry| entry.object_identity())
            })
            .expect("a repairable blob precedes the last protected target");
        let last = *protected.manifest_ids.last().unwrap();
        let path = node
            .maintenance_root()
            .join("raptorq")
            .join(bundle_name(last));
        let wire = fs::read(&path).unwrap();
        let mut corrupt = wire.clone();
        *corrupt.last_mut().unwrap() ^= 0xff;
        fs::write(&path, corrupt).unwrap();
        fs::remove_file(node.local_object_file_path(missing)).unwrap();
        let options = NodeRepairOptions {
            apply: true,
            max_targets: 1,
            ..NodeRepairOptions::default()
        };
        let refused = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), options.clone()));
        assert!(matches!(refused, Err(StorageMaintenanceRefusal::Raptor(_))));
        assert!(node.read_git_object(missing).is_err());
        assert!(!node.maintenance_root().join("health.log").exists());

        fs::write(path, wire).unwrap();
        let repaired = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), options))
            .unwrap();
        assert_eq!(repaired.objects_repaired, 1);
        assert_eq!(repaired.targets_loaded, protected.manifest_ids.len());
        assert_eq!(repaired.health.remaining_targets, 0);
        assert_eq!(snapshot_refs_and_objects(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn cancellation_after_a_completed_page_preserves_a_retryable_prefix() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, _config, _objects) = seeded(format, 5, false);
        let before = snapshot_refs_and_objects(&node);
        let protected = protect(&node);
        assert!(protected.manifest_ids.len() > 1);
        let options = NodeRepairOptions {
            apply: true,
            max_targets: 1,
            ..NodeRepairOptions::default()
        };
        let mut saw_page = false;
        let interrupted = node.runtime().block_on(node.scrub_and_repair_controlled_in(
            &node.request_context(),
            options.clone(),
            &mut || {
                saw_page |= health_lines(&node).contains("WalkCompleted");
                !saw_page
            },
        ));
        assert!(saw_page);
        assert!(matches!(
            interrupted,
            Err(StorageMaintenanceRefusal::Cancelled)
        ));
        let prefix = health_lines(&node);
        assert_eq!(prefix.matches("TargetChecked").count(), 1);
        assert_eq!(prefix.matches("WalkCompleted").count(), 1);
        assert!(!prefix.contains("remaining_targets: 0"));
        assert_eq!(snapshot_refs_and_objects(&node), before);

        let completed = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), options))
            .unwrap();
        assert_eq!(completed.targets_loaded, protected.manifest_ids.len());
        assert_eq!(completed.scrub_pages.len(), protected.manifest_ids.len());
        assert_eq!(
            completed.health.checked_targets as usize,
            protected.manifest_ids.len()
        );
        assert_eq!(completed.health.remaining_targets, 0);
        assert!(health_lines(&node).starts_with(&prefix));
        assert_eq!(snapshot_refs_and_objects(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn changed_unloaded_bundle_cannot_turn_a_validated_inventory_into_clean_success() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, _config, _objects) = seeded(format, 5, false);
        let before = snapshot_refs_and_objects(&node);
        let protected = protect(&node);
        assert!(protected.manifest_ids.len() > 1);
        let path = node
            .maintenance_root()
            .join("raptorq")
            .join(bundle_name(*protected.manifest_ids.last().unwrap()));
        let wire = fs::read(&path).unwrap();
        let mut corrupt = wire.clone();
        *corrupt.last_mut().unwrap() ^= 0xff;
        let options = NodeRepairOptions {
            apply: true,
            max_targets: 1,
            ..NodeRepairOptions::default()
        };
        let mut changed = false;
        let refused = node.runtime().block_on(node.scrub_and_repair_controlled_in(
            &node.request_context(),
            options.clone(),
            &mut || {
                if !changed && health_lines(&node).contains("WalkCompleted") {
                    // In-place mutation does not change the directory's
                    // entries. The pinned file stamp/body must catch it.
                    fs::write(&path, &corrupt).unwrap();
                    changed = true;
                }
                true
            },
        ));
        assert!(changed);
        assert!(matches!(
            refused,
            Err(StorageMaintenanceRefusal::Io { .. } | StorageMaintenanceRefusal::Raptor(_))
        ));
        assert!(!health_lines(&node).contains("remaining_targets: 0"));
        assert_eq!(snapshot_refs_and_objects(&node), before);

        fs::write(path, wire).unwrap();
        let completed = node
            .runtime()
            .block_on(node.scrub_and_repair_in(&node.request_context(), options))
            .unwrap();
        assert_eq!(completed.targets_loaded, protected.manifest_ids.len());
        assert_eq!(completed.health.remaining_targets, 0);
        assert_eq!(snapshot_refs_and_objects(&node), before);
        node.shutdown().unwrap();
    }
}

#[test]
fn custody_mutation_after_the_last_page_refuses_the_complete_walk_receipt() {
    let (_scratch, node, _config, _objects) = seeded(GitHashAlgorithm::Sha256, 2, false);
    let before = snapshot_refs_and_objects(&node);
    let protected = protect(&node);
    let directory = node.maintenance_root().join("raptorq");
    let options = NodeRepairOptions {
        apply: true,
        max_targets: 1,
        ..NodeRepairOptions::default()
    };
    let mut changed = false;
    let refused = node.runtime().block_on(node.scrub_and_repair_controlled_in(
        &node.request_context(),
        options.clone(),
        &mut || {
            if !changed && health_lines(&node).contains("remaining_targets: 0") {
                fs::write(directory.join("concurrent-custody-entry"), []).unwrap();
                changed = true;
            }
            true
        },
    ));
    assert!(changed);
    assert!(matches!(refused, Err(StorageMaintenanceRefusal::Io { .. })));
    assert_eq!(snapshot_refs_and_objects(&node), before);

    let completed = node
        .runtime()
        .block_on(node.scrub_and_repair_in(&node.request_context(), options))
        .unwrap();
    assert_eq!(completed.targets_loaded, protected.manifest_ids.len());
    assert_eq!(
        completed.inventory_entries,
        protected.manifest_ids.len() + 1
    );
    assert_eq!(completed.health.remaining_targets, 0);
    assert_eq!(snapshot_refs_and_objects(&node), before);
    node.shutdown().unwrap();
}

#[test]
fn already_loaded_bundle_mutation_after_the_last_page_invalidates_final_custody() {
    let (_scratch, node, _config, _objects) = seeded(GitHashAlgorithm::Sha1, 5, false);
    let before = snapshot_refs_and_objects(&node);
    let protected = protect(&node);
    assert!(protected.manifest_ids.len() > 1);
    let path = node
        .maintenance_root()
        .join("raptorq")
        .join(bundle_name(protected.manifest_ids[0]));
    let original = fs::read(&path).unwrap();
    let mut corrupt = original.clone();
    *corrupt.last_mut().unwrap() ^= 0xff;
    let options = NodeRepairOptions {
        apply: true,
        max_targets: 1,
        ..NodeRepairOptions::default()
    };
    let mut changed = false;
    let refused = node.runtime().block_on(node.scrub_and_repair_controlled_in(
        &node.request_context(),
        options.clone(),
        &mut || {
            if !changed && health_lines(&node).contains("remaining_targets: 0") {
                // This target has already been read, probed and released.
                // No future page load will revisit it. A directory-only
                // final check also misses this in-place mutation.
                fs::write(&path, &corrupt).unwrap();
                changed = true;
            }
            true
        },
    ));
    assert!(changed);
    assert!(matches!(refused, Err(StorageMaintenanceRefusal::Io { .. })));
    assert_eq!(snapshot_refs_and_objects(&node), before);

    fs::write(path, original).unwrap();
    let completed = node
        .runtime()
        .block_on(node.scrub_and_repair_in(&node.request_context(), options))
        .unwrap();
    assert_eq!(completed.targets_loaded, protected.manifest_ids.len());
    assert_eq!(completed.health.remaining_targets, 0);
    assert_eq!(snapshot_refs_and_objects(&node), before);
    node.shutdown().unwrap();
}

#[test]
fn a_healthy_walk_refuses_success_when_authority_moves_after_the_last_page() {
    let (scratch, node, _config, _objects) = seeded(GitHashAlgorithm::Sha256, 2, false);
    let before = snapshot_refs_and_objects(&node);
    let protected = protect(&node);
    let options = NodeRepairOptions {
        apply: true,
        max_targets: 1,
        ..NodeRepairOptions::default()
    };
    let mut advanced = false;
    let refused = node.runtime().block_on(node.scrub_and_repair_controlled_in(
        &node.request_context(),
        options.clone(),
        &mut || {
            if !advanced && health_lines(&node).contains("remaining_targets: 0") {
                advanced = true;
                advance_gc_head(&node, &scratch.0, GitHashAlgorithm::Sha256, 90);
            }
            true
        },
    ));
    assert!(advanced);
    let current = match refused {
        Err(StorageMaintenanceRefusal::StaleAuthorityBasis { expected, current }) => {
            assert_eq!(expected, protected.authority_head);
            assert_ne!(current, expected);
            current
        }
        other => panic!("healthy walk must refuse its moved publication basis: {other:?}"),
    };
    // Every target was healthy, so repair's per-publication authority fence
    // never ran. The complete-walk check must still reject the stale receipt.
    assert!(!health_lines(&node).contains("Suspect"));
    for (oid, bytes) in &before.1 {
        assert_eq!(node.read_git_object(*oid).unwrap().payload(), bytes);
    }

    let completed = node
        .runtime()
        .block_on(node.scrub_and_repair_in(&node.request_context(), options))
        .unwrap();
    assert_eq!(completed.authority_head, current);
    assert_eq!(completed.targets_loaded, protected.manifest_ids.len());
    assert_eq!(completed.health.suspect_targets, 0);
    assert_eq!(completed.health.remaining_targets, 0);
    assert_eq!(completed.objects_repaired, 0);
    node.shutdown().unwrap();
}
