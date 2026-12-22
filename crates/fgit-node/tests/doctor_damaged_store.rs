#![forbid(unsafe_code)]
//! Integration tests for bounded, strictly read-only `fg doctor` authority
//! inspection (`frankengit-doctor-damaged-store-00ziy`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::{CanonicalRefState, ref_state_root};
use fgit_codec::encode_body;
use fgit_node::{
    DOCTOR_DB_INTEGRITY_MAX_ERRORS, DOCTOR_MAX_OUTCOME_BATCHES, DOCTOR_MAX_VERIFIED_REFS,
    DoctorAuthorityDamageKind, NodeConfig, OneNode, detect_open_repair_change,
    snapshot_authority_repair_markers,
};
use fgit_types::{GitHashAlgorithm, RepositoryId, RootLayoutVersion, TenantId};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_storage(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "fgit-doctor-damaged-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create temp storage");
    root
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| entry.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let rel = path
                .strip_prefix(base)
                .expect("relative path")
                .to_path_buf();
            let meta = fs::symlink_metadata(&path).expect("metadata");
            if meta.is_dir() {
                walk(base, &path, out);
            } else {
                out.insert(rel, fs::read(&path).expect("read file bytes"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[test]
fn read_only_doctor_verifies_empty_store_without_changing_any_disk_bytes_dual_hash() {
    let tenant = TenantId::from_bytes([0x31; 16]);
    let repo = RepositoryId::from_bytes([0x32; 16]);

    for (tag, fmt) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let root = temp_storage(&format!("empty-{tag}"));
        let cfg = NodeConfig::new(root.clone(), tenant, repo).with_object_format(fmt);
        let (node, _) = OneNode::init(cfg).expect("init repo");
        node.shutdown().expect("clean shutdown");

        let before = snapshot_tree(&root);

        let ro_cfg = NodeConfig::new(root.clone(), tenant, repo);
        let ro_node = OneNode::open_existing_read_only(ro_cfg).expect("open read-only");
        let report = ro_node
            .runtime()
            .block_on(ro_node.doctor(None))
            .expect("doctor succeeds");
        ro_node.shutdown().expect("read-only shutdown");

        let after = snapshot_tree(&root);
        assert_eq!(
            before, after,
            "default read-only doctor must not mutate any file on disk ({tag})"
        );

        assert!(report.is_healthy(), "empty store must be healthy ({tag})");
        let checks = report.authority_checks();
        assert!(checks.read_only_open);
        assert!(!checks.open_repaired_database);
        assert!(!checks.pre_migration_backup_present);
        assert!(checks.db_integrity_checked);
        assert_eq!(
            checks.db_integrity_error_bound,
            DOCTOR_DB_INTEGRITY_MAX_ERRORS
        );
        assert!(checks.db_integrity_errors.is_empty());
        assert!(checks.configuration_verified);
        assert!(checks.hidden_ref_policy_verified);
        assert!(checks.ref_state_verified);
        assert_eq!(checks.refs_total, 0);
        assert_eq!(checks.refs_verified, 0);
        assert_eq!(checks.refs_bound, DOCTOR_MAX_VERIFIED_REFS);
        assert!(!checks.refs_bound_hit);
        assert_eq!(checks.outcome_batches_bound, DOCTOR_MAX_OUTCOME_BATCHES);
        assert!(checks.reached_genesis);
        assert!(checks.damages.is_empty());

        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn doctor_reports_planted_unreadable_ref_state_body_behind_readable_head_dual_hash() {
    let tenant = TenantId::from_bytes([0x41; 16]);
    let repo = RepositoryId::from_bytes([0x42; 16]);

    for (tag, fmt) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let root = temp_storage(&format!("corrupt-ref-body-{tag}"));
        let cfg = NodeConfig::new(root.clone(), tenant, repo).with_object_format(fmt);
        let (node, _) = OneNode::init(cfg).expect("init repo");
        node.shutdown().expect("clean shutdown");

        // Locate the canonical empty genesis ref-state frame stored inside
        // authority.fsqlite and flip one payload byte inside it while keeping
        // the SQLite page/B-tree structure and authority head 100% readable.
        let genesis_refs = CanonicalRefState::new_with_head_target(
            BTreeMap::new(),
            fgit_types::RefName::try_new(b"refs/heads/main").expect("valid ref"),
        )
        .expect("genesis ref state");
        let _root_digest =
            ref_state_root(RootLayoutVersion::LegacyWholeBody, &genesis_refs).expect("ref root");
        let encoded_ref_state = encode_body(&genesis_refs).expect("encode ref state");

        let db_path = root.join("authority.fsqlite");
        let mut db_bytes = fs::read(&db_path).expect("read authority.fsqlite");
        let offset = find_subslice(&db_bytes, &encoded_ref_state)
            .expect("encoded genesis ref-state body should exist in authority.fsqlite");
        // Flip the final byte of the CBOR body payload so B-tree structure and
        // head stay intact while CanonicalRefState decode / root verification fails.
        let flip_idx = offset + encoded_ref_state.len() - 1;
        db_bytes[flip_idx] ^= 0xff;
        fs::write(&db_path, &db_bytes).expect("write tampered authority.fsqlite");

        let before = snapshot_tree(&root);
        let ro_cfg = NodeConfig::new(root.clone(), tenant, repo);
        let ro_node = OneNode::open_existing_read_only(ro_cfg).expect("head remains readable");
        let report = ro_node
            .runtime()
            .block_on(ro_node.doctor(None))
            .expect("doctor returns structured damaged report");
        ro_node.shutdown().expect("shutdown");
        let after = snapshot_tree(&root);
        assert_eq!(
            before, after,
            "read-only doctor must not mutate damaged store ({tag})"
        );

        assert!(
            !report.is_healthy(),
            "damaged ref_root body behind readable head must fail doctor ({tag})"
        );
        let checks = report.authority_checks();
        assert!(!checks.ref_state_verified);
        let ref_damage = checks
            .damages
            .iter()
            .find(|damage| damage.kind == DoctorAuthorityDamageKind::RefState)
            .expect("must classify damage as RefState");
        assert_eq!(ref_damage.stable_code(), "FG_DOCTOR_REF_STATE_UNREADABLE");
        assert!(ref_damage.affects().contains("git clone"));
        assert!(ref_damage.next_step().contains("backup"));

        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn doctor_detects_unclean_wal_caveat_and_open_repair_markers() {
    let tenant = TenantId::from_bytes([0x51; 16]);
    let repo = RepositoryId::from_bytes([0x52; 16]);
    let root = temp_storage("markers");
    let cfg =
        NodeConfig::new(root.clone(), tenant, repo).with_object_format(GitHashAlgorithm::Sha1);
    let (node, _) = OneNode::init(cfg).expect("init repo");
    node.shutdown().expect("shutdown");

    // 1. Pre-existing `.pre-migration-bak` is surfaced on read-only open.
    let before = snapshot_authority_repair_markers(&root);
    let bak_path = root.join("authority.fsqlite.pre-migration-bak");
    fs::write(&bak_path, b"pre-migration-backup-image").expect("write pre-migration backup");
    let marker_path = root.join("authority.fsqlite.fsqlite-migration-state");
    fs::write(
        &marker_path,
        br#"{"last_upgrade_version":1,"last_run_at":123,"repairs_applied":["repair_orphaned_pages"]}"#,
    )
    .expect("write migration marker");

    let detected = detect_open_repair_change(&before, &root)
        .expect("must detect newly created backup and non-empty repairs_applied");
    assert!(
        detected
            .0
            .as_deref()
            .is_some_and(|p| p.ends_with(".pre-migration-bak"))
    );
    assert!(detected.1.contains("repair_orphaned_pages"));

    let ro_cfg = NodeConfig::new(root.clone(), tenant, repo);
    let ro_node = OneNode::open_existing_read_only(ro_cfg).expect("open read-only");
    let mut report = ro_node
        .runtime()
        .block_on(ro_node.doctor(None))
        .expect("doctor");
    ro_node.shutdown().expect("shutdown");
    assert!(report.is_healthy());
    assert!(report.authority_checks().pre_migration_backup_present);
    assert!(!report.authority_checks().open_repaired_database);

    report.mark_open_repaired_database(detected.0, Some(detected.1));
    assert!(report.authority_checks().open_repaired_database);
    assert!(
        report
            .authority_checks()
            .open_repair_summary
            .as_deref()
            .is_some_and(|summary| summary.contains("repair_orphaned_pages"))
    );

    let _ = fs::remove_dir_all(&root);
}
