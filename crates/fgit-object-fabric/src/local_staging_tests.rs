use super::*;
use crate::SegmentLimits;
use crate::fabric::{
    AuthenticatedRetentionRegistry, DeletionReceipt, ImmutableObjectFabric, RetentionRootProposal,
};
use crate::local::LocalFilesystemConfig;
use fgit_resource::OpaqueHandle;
use fgit_types::{GitHashAlgorithm, GitOid};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        loop {
            let path = std::env::temp_dir().join(format!(
                "fg-stage-custody-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create test directory: {error}"),
            }
        }
    }

    fn fabric(&self) -> LocalFilesystemFabric {
        fabric_at(self.0.clone())
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fabric_at(path: PathBuf) -> LocalFilesystemFabric {
    LocalFilesystemFabric::open(LocalFilesystemConfig::new(
        path,
        b"custody".to_vec(),
        OpaqueHandle::new(b"local").unwrap(),
        OpaqueHandle::new(b"none").unwrap(),
        16 * 1024,
        SegmentLimits::default(),
    ))
    .unwrap()
}

fn orphan_name(sequence: u64) -> String {
    format!("leased-v1-00000001-00000000000000000000000000000001-{sequence:016x}.stage")
}

fn sweep(store: &LocalFilesystemFabric, apply: bool) -> StagingSweepReport {
    store
        .sweep_abandoned_staging_controlled(apply, 64, &mut || true)
        .unwrap()
}

#[test]
fn active_custody_survives_close_sync_handoff_and_independently_opened_fabrics() {
    let root = Root::new();
    let fabric = root.fabric();
    let reopened = root.fabric();
    let mut first = fabric.fresh_stage().unwrap();
    first.write_all(b"a live placement").unwrap();
    let first_path = first.path().to_owned();
    assert!(owned_stage_name(first_path.file_name().unwrap()));
    assert!(sweep(&reopened, true).active_owners);
    assert_eq!(fs::read(&first_path).unwrap(), b"a live placement");

    let mut worker = first.take_file().unwrap();
    worker.write_all(b" during sync").unwrap();
    worker.sync_all().unwrap();
    drop(worker);
    assert!(sweep(&reopened, true).active_owners);
    first.close();
    assert!(sweep(&reopened, true).active_owners);

    let second = fabric.fresh_stage().unwrap();
    assert!(Arc::ptr_eq(&first._staging_lease, &second._staging_lease));
    drop(first);
    assert!(!first_path.exists());
    assert!(sweep(&reopened, true).active_owners);
    drop(second);
    assert_eq!(sweep(&reopened, true), StagingSweepReport::default());
}

#[test]
fn live_owner_keeps_crash_residue_until_quiescence_and_dry_run_never_unlinks() {
    let root = Root::new();
    let store = root.fabric();
    let abandoned = store.staging_dir().join(orphan_name(1));
    fs::write(&abandoned, b"orphaned bytes").unwrap();
    let live = store.fresh_stage().unwrap();
    assert!(sweep(&store, true).active_owners);
    assert!(abandoned.exists());
    drop(live);

    let dry = sweep(&store, false);
    assert_eq!(dry.scanned_entries, 1);
    assert_eq!(dry.candidate_files, 1);
    assert_eq!(dry.reclaimable_bytes, 14);
    assert_eq!(dry.removed_files, 0);
    assert!(abandoned.exists());
    let applied = sweep(&root.fabric(), true);
    assert_eq!(applied.removed_files, 1);
    assert_eq!(applied.removed_bytes, 14);
    assert!(!abandoned.exists());
    assert_eq!(sweep(&store, true).candidate_files, 0);
}

#[test]
fn old_protocol_unknown_names_directories_and_symlinks_are_retained() {
    let root = Root::new();
    let store = root.fabric();
    let directory = store.staging_dir();
    for name in [
        "abandoned-crash.stage".to_owned(),
        "00000001-00000000000000000000000000000001-0000000000000001.stage".to_owned(),
        ".tmp-other".to_owned(),
        ".fg-bundle-other".to_owned(),
        ".fg-stream-other".to_owned(),
        orphan_name(2).to_uppercase(),
    ] {
        fs::write(directory.join(name), b"unknown custody").unwrap();
    }
    let nested = directory.join(orphan_name(3));
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("keep"), b"nested").unwrap();
    let external = root.0.join("outside");
    fs::write(&external, b"external").unwrap();
    symlink(&external, directory.join(orphan_name(4))).unwrap();
    symlink(&nested, directory.join(orphan_name(5))).unwrap();
    let known = directory.join(orphan_name(6));
    fs::write(&known, b"reclaim").unwrap();

    let report = sweep(&store, true);
    assert_eq!(report.unrecognized_entries, 9);
    assert_eq!(report.candidate_files, 1);
    assert_eq!(report.removed_files, 1);
    assert_eq!(report.removed_bytes, 7);
    assert_eq!(fs::read(&external).unwrap(), b"external");
    assert_eq!(fs::read(nested.join("keep")).unwrap(), b"nested");
    assert_eq!(fs::read_dir(directory).unwrap().count(), 9);
}

#[test]
fn unlinking_a_stage_with_a_published_hard_link_does_not_claim_body_bytes() {
    let root = Root::new();
    let store = root.fabric();
    let path = store.staging_dir().join(orphan_name(1));
    fs::write(&path, b"published bytes").unwrap();
    let published = root.0.join("retained-object");
    fs::hard_link(&path, &published).unwrap();
    let report = sweep(&store, true);
    assert_eq!(report.removed_files, 1);
    assert_eq!(report.reclaimable_bytes, 0);
    assert_eq!(report.removed_bytes, 0);
    assert_eq!(fs::read(published).unwrap(), b"published bytes");
}

#[test]
fn complete_inventory_bound_counts_unknown_entries_before_any_delete() {
    let root = Root::new();
    let store = root.fabric();
    let known = store.staging_dir().join(orphan_name(1));
    fs::write(&known, b"known").unwrap();
    fs::write(store.staging_dir().join("unknown"), b"keep").unwrap();
    let refused = store
        .sweep_abandoned_staging_controlled(true, 1, &mut || true)
        .unwrap_err();
    assert_eq!(
        refused.reason,
        StagingSweepFailure::EntryLimitExceeded { maximum: 1 }
    );
    assert_eq!(refused.progress.removed_files, 0);
    assert!(known.exists());
    let allowed = store
        .sweep_abandoned_staging_controlled(true, 2, &mut || true)
        .unwrap();
    assert_eq!(allowed.removed_files, 1);
    assert_eq!(allowed.unrecognized_entries, 1);
}

#[test]
fn cancellation_retains_the_exact_completed_prefix_and_releases_ownership() {
    let root = Root::new();
    let store = root.fabric();
    let directory = store.staging_dir();
    let a = directory.join(orphan_name(1));
    let b = directory.join(orphan_name(2));
    fs::write(&a, b"first").unwrap();
    fs::write(&b, b"second").unwrap();
    let refused = store
        .sweep_abandoned_staging_controlled(true, 64, &mut || false)
        .unwrap_err();
    assert_eq!(refused.reason, StagingSweepFailure::Cancelled);
    assert_eq!(refused.progress.removed_files, 0);
    let refused = store
        .sweep_abandoned_staging_controlled(true, 64, &mut || a.exists())
        .unwrap_err();
    assert_eq!(refused.reason, StagingSweepFailure::Cancelled);
    assert_eq!(refused.progress.removed_files, 1);
    assert_eq!(refused.progress.removed_bytes, 5);
    assert!(!a.exists());
    assert!(b.exists());
    let live = store.fresh_stage().unwrap();
    drop(live);
    assert_eq!(sweep(&store, true).removed_files, 1);
}

#[test]
fn replaced_leaf_after_inventory_is_refused_without_deleting_its_target() {
    let root = Root::new();
    let store = root.fabric();
    let target = root.0.join("outside");
    fs::write(&target, b"keep me").unwrap();
    let path = store.staging_dir().join(orphan_name(1));
    fs::write(&path, b"orphan").unwrap();
    let mut checkpoints = 0;
    let refused = store
        .sweep_abandoned_staging_controlled(true, 64, &mut || {
            checkpoints += 1;
            if checkpoints == 4 {
                fs::remove_file(&path).unwrap();
                symlink(&target, &path).unwrap();
            }
            true
        })
        .unwrap_err();
    assert_eq!(refused.reason, StagingSweepFailure::UnsafePath);
    assert_eq!(refused.progress.removed_files, 0);
    assert_eq!(fs::read(&target).unwrap(), b"keep me");
    assert!(
        fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn symlinked_custody_anchor_or_staging_directory_cannot_authorize_cleanup() {
    for replace_anchor in [false, true] {
        let root = Root::new();
        let store = root.fabric();
        let external = root.0.join("outside");
        if replace_anchor {
            fs::write(&external, b"foreign").unwrap();
            symlink(&external, root.0.join(ANCHOR)).unwrap();
        } else {
            fs::create_dir(&external).unwrap();
            fs::write(external.join(orphan_name(1)), b"foreign").unwrap();
            fs::remove_dir(store.staging_dir()).unwrap();
            symlink(&external, store.staging_dir()).unwrap();
        }
        let refused = store
            .sweep_abandoned_staging_controlled(true, 64, &mut || true)
            .unwrap_err();
        assert_eq!(refused.reason, StagingSweepFailure::UnsafePath);
        assert_eq!(refused.progress.removed_files, 0);
        assert!(store.fresh_stage().is_err());
        if replace_anchor {
            assert_eq!(fs::read(&external).unwrap(), b"foreign");
        } else {
            assert_eq!(fs::read(external.join(orphan_name(1))).unwrap(), b"foreign");
        }
    }
}

#[test]
fn physical_inventory_counts_all_entries_and_never_follows_object_symlinks() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Root::new();
        let store = root.fabric();
        let oid = GitOid::from_hex(format, &"01".repeat(format.digest_len())).unwrap();
        let path = store.object_file_path(oid);
        let directory = path.parent().unwrap();
        fs::create_dir_all(directory).unwrap();
        fs::write(&path, b"candidate").unwrap();
        fs::write(directory.join("unknown"), b"unknown").unwrap();
        assert_eq!(
            store.list_untrusted_physical_object_candidates(format, 1),
            Err(StoreRefusal::PhysicalInventoryLimitExceeded { maximum: 1 })
        );
        assert_eq!(
            store
                .list_untrusted_physical_object_candidates(format, 2)
                .unwrap(),
            vec![(oid, 9)]
        );
        fs::remove_file(&path).unwrap();
        let outside = root.0.join("outside");
        fs::write(&outside, b"not a candidate").unwrap();
        symlink(&outside, &path).unwrap();
        assert!(
            store
                .list_untrusted_physical_object_candidates(format, 2)
                .unwrap()
                .is_empty()
        );
        assert_eq!(fs::read(&outside).unwrap(), b"not a candidate");
    }
}

struct DeletionCheck<F: Fn()>(F);

impl<F: Fn()> AuthenticatedRetentionRegistry for DeletionCheck<F> {
    fn revalidate_root(&self, _proposal: &RetentionRootProposal) -> Result<(), StoreRefusal> {
        Ok(())
    }

    fn permits_placement_deletion(&self, _object: GitOid) -> Result<(), StoreRefusal> {
        (self.0)();
        Ok(())
    }
}

#[test]
fn object_inventory_and_deletion_refuse_symlinked_managed_parents() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for parent_depth in 0..3 {
            let root = Root::new();
            let outside = Root::new();
            let store = root.fabric();
            let oid = GitOid::from_hex(format, &"02".repeat(format.digest_len())).unwrap();
            let path = store.object_file_path(oid);
            let format_directory = path.parent().unwrap();
            let namespace_directory = format_directory.parent().unwrap();
            fs::create_dir_all(format_directory).unwrap();
            fs::write(&path, b"outside bytes must survive").unwrap();
            let managed = match parent_depth {
                0 => store.objects_dir(),
                1 => namespace_directory.to_owned(),
                _ => format_directory.to_owned(),
            };
            let relocated = outside.0.join("relocated");
            let outside_file = relocated.join(path.strip_prefix(&managed).unwrap());
            fs::rename(&managed, &relocated).unwrap();
            symlink(&relocated, &managed).unwrap();

            // Local opening historically accepts these layouts. Destructive
            // maintenance must independently reject managed parent aliases.
            let reopened = root.fabric();
            assert_eq!(
                reopened.list_untrusted_physical_object_candidates(format, 64),
                Err(StoreRefusal::StorageIo {
                    operation: StorageOperation::ReadBody,
                    kind: io::ErrorKind::InvalidInput,
                })
            );
            assert_eq!(
                reopened.delete_if_unretained(&DeletionCheck(|| {}), oid),
                Err(StoreRefusal::StorageIo {
                    operation: StorageOperation::RemoveBody,
                    kind: io::ErrorKind::InvalidInput,
                })
            );
            assert_eq!(
                fs::read(&outside_file).unwrap(),
                b"outside bytes must survive"
            );
        }
    }
}

#[test]
fn object_deletion_rechecks_managed_parents_after_authority_callback() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let root = Root::new();
        let outside = Root::new();
        let store = root.fabric();
        let oid = GitOid::from_hex(format, &"03".repeat(format.digest_len())).unwrap();
        let path = store.object_file_path(oid);
        let directory = path.parent().unwrap();
        let namespace = directory.parent().unwrap();
        fs::create_dir_all(directory).unwrap();
        fs::write(&path, b"preserve after authorization").unwrap();
        assert_eq!(
            store
                .list_untrusted_physical_object_candidates(format, 64)
                .unwrap(),
            vec![(oid, 28)]
        );
        let relocated = outside.0.join("relocated");
        let outside_file = relocated.join(path.strip_prefix(namespace).unwrap());
        let registry = DeletionCheck(|| {
            fs::rename(namespace, &relocated).unwrap();
            symlink(&relocated, namespace).unwrap();
        });
        assert_eq!(
            store.delete_if_unretained(&registry, oid),
            Err(StoreRefusal::StorageIo {
                operation: StorageOperation::RemoveBody,
                kind: io::ErrorKind::InvalidInput,
            })
        );
        assert_eq!(
            fs::read(&outside_file).unwrap(),
            b"preserve after authorization"
        );
    }
}

#[test]
fn ordinary_writes_and_staging_sweeps_preserve_the_operators_explicit_root_alias() {
    use crate::fabric::{PlacementAdmission, PutIfAbsent, VerifiedObject};
    use crate::{ObjectEnvelope, ObjectKind};
    use fgit_crypto::{GitObjectKind, git_object_id, git_payload_commitment};
    use fgit_resource::{Grade, LeakDisposition, ObligationLedger, RegionId, ResourceVector};
    use fgit_types::CANONICAL_CODEC_VERSION;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let selected = Root::new();
        let storage = Root::new();
        let alias = selected.0.join("selected-root");
        symlink(&storage.0, &alias).unwrap();
        let store = fabric_at(alias.clone());
        let physical = storage.fabric();
        let payload = b"aliased writer";
        let identity = git_object_id(format, GitObjectKind::Blob, payload);
        let commitment =
            git_payload_commitment(GitObjectKind::Blob, payload, CANONICAL_CODEC_VERSION);
        let digest: [u8; 32] = commitment.digest().as_bytes().try_into().unwrap();
        let envelope = ObjectEnvelope::new(
            b"custody".to_vec(),
            identity,
            ObjectKind::Blob,
            payload.len() as u64,
            digest,
            b"raw".to_vec(),
            digest,
            None,
            &SegmentLimits::default(),
        )
        .unwrap();
        let object = VerifiedObject::new(envelope, payload.to_vec()).unwrap();
        let amount = ResourceVector::from_grades(&[
            (Grade::Bytes, payload.len() as u64),
            (Grade::Objects, 1),
        ]);
        let ledger = ObligationLedger::root(RegionId::new(1), LeakDisposition::FailFast, amount);
        let grant = ledger.grant(amount).unwrap();
        assert!(matches!(
            store
                .put_if_absent(object.clone(), PlacementAdmission::new(&ledger, grant))
                .unwrap(),
            PutIfAbsent::Created { .. }
        ));
        assert!(ledger.close().is_quiescent());
        assert_eq!(physical.read_whole(identity).unwrap().object, object);

        let abandoned = store.staging_dir().join(orphan_name(1));
        fs::write(&abandoned, b"orphan").unwrap();
        let mut live = store.fresh_stage().unwrap();
        live.write_all(b"live stage").unwrap();
        live.close();
        assert!(sweep(&store, true).active_owners);
        assert!(sweep(&physical, true).active_owners);
        assert!(abandoned.exists());
        drop(live);
        let report = sweep(&store, true);
        assert_eq!(report.removed_files, 1);
        assert_eq!(report.removed_bytes, 6);
        assert!(!abandoned.exists());
        assert_eq!(physical.read_whole(identity).unwrap().object, object);
        assert!(alias.is_symlink());

        // Accepting the selected root alias does not accept managed child links.
        let external = Root::new();
        let foreign = external.0.join(orphan_name(2));
        fs::write(&foreign, b"foreign stage").unwrap();
        fs::remove_dir(store.staging_dir()).unwrap();
        symlink(&external.0, store.staging_dir()).unwrap();
        assert!(store.fresh_stage().is_err());
        let refused = store
            .sweep_abandoned_staging_controlled(true, 64, &mut || true)
            .unwrap_err();
        assert_eq!(refused.reason, StagingSweepFailure::UnsafePath);
        assert_eq!(refused.progress.removed_files, 0);
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign stage");
        assert!(alias.is_symlink());
    }
}

#[test]
fn object_maintenance_preserves_the_operators_explicit_root_alias() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let selected = Root::new();
        let storage = Root::new();
        let alias = selected.0.join("selected-root");
        symlink(&storage.0, &alias).unwrap();
        let store = fabric_at(alias.clone());
        let oid = GitOid::from_hex(format, &"04".repeat(format.digest_len())).unwrap();
        let path = store.object_file_path(oid);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"selected placement").unwrap();
        assert_eq!(
            store
                .list_untrusted_physical_object_candidates(format, 64)
                .unwrap(),
            vec![(oid, 18)]
        );
        assert_eq!(
            store.delete_if_unretained(&DeletionCheck(|| {}), oid),
            Ok(DeletionReceipt::Deleted)
        );
        assert!(!path.exists());
        assert!(alias.is_symlink());
    }
}

/// The real subprocess owns a normal StageFile and is killed without running
/// its destructor. No fixture timestamp/PID guess is used to prove abandonment.
#[test]
fn killed_process_releases_staging_custody_for_a_fresh_process_sweep() {
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct OwnedChild(Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let root = Root::new();
    let marker = root.0.join("ready");
    let store = root.fabric();
    let mut child = OwnedChild(
        Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("local::staging::tests::child_stage_owner")
            .arg("--nocapture")
            .env("FG_TEST_STAGE_CUSTODY_ROOT", &root.0)
            .env("FG_TEST_STAGE_CUSTODY_READY", &marker)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() && Instant::now() < deadline {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "stage owner exited early"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let ready = marker.exists();
    let report = sweep(&store, true);
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(ready, "child never acquired staging custody");
    assert!(report.active_owners);
    let path = PathBuf::from(fs::read_to_string(&marker).unwrap());
    assert_eq!(fs::read(&path).unwrap(), b"real process residue");
    let report = sweep(&root.fabric(), true);
    assert_eq!(report.removed_files, 1);
    assert_eq!(report.removed_bytes, 20);
    assert!(!path.exists());
}

#[test]
fn child_stage_owner() {
    let Some(root) = std::env::var_os("FG_TEST_STAGE_CUSTODY_ROOT") else {
        return;
    };
    let marker = PathBuf::from(std::env::var_os("FG_TEST_STAGE_CUSTODY_READY").unwrap());
    let store = fabric_at(PathBuf::from(root));
    let mut stage = store.fresh_stage().unwrap();
    stage.write_all(b"real process residue").unwrap();
    stage.sync_all().unwrap();
    stage.close();
    fs::write(marker, stage.path().to_str().unwrap()).unwrap();
    loop {
        std::thread::park();
    }
}
