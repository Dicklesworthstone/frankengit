//! Real-node protection, incomplete-custody refusal, and cancellation/retry.

use super::*;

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
