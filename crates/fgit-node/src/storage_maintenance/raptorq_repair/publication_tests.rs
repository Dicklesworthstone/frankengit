#![forbid(unsafe_code)]

use super::*;
use crate::NodeConfig;
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

const OWNER: PrincipalId = PrincipalId::from_bytes([0x92; 16]);
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn serving(node: &mut OneNode) {
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(head.receipt().generation())
        .unwrap();
}

fn fixture(format: GitHashAlgorithm) -> (Scratch, OneNode, NodeConfig, GitOid, Vec<u8>) {
    let root = Scratch(std::env::temp_dir().join(format!(
        "fg-raptor-safety-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    )));
    let source = root.0.join("source");
    fs::create_dir_all(source.join("refs/tags")).unwrap();
    fs::write(source.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        source.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .unwrap();
    let body = b"authority-selected RaptorQ repair candidate\n".repeat(12);
    let oid = git_object_id(format, GitObjectKind::Blob, &body);
    let framed = [format!("blob {}\0", body.len()).as_bytes(), &body].concat();
    let compressed = fgit_deflate::deflate_zlib(
        &framed,
        fgit_deflate::DeflateLimits::GIT_OBJECT,
        fgit_deflate::DeflateProfile::FAST_STORED,
    )
    .unwrap();
    let hex = oid.to_string();
    fs::create_dir_all(source.join("objects").join(&hex[..2])).unwrap();
    fs::write(
        source.join("objects").join(&hex[..2]).join(&hex[2..]),
        compressed,
    )
    .unwrap();
    fs::write(source.join("refs/tags/selected"), format!("{oid}\n")).unwrap();
    let config = NodeConfig::new(
        root.0.join("node"),
        TenantId::from_bytes([0x93; 16]),
        RepositoryId::from_bytes([0x94; 16]),
    )
    .with_object_format(format)
    .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config.clone()).unwrap();
    serving(&mut node);
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            &source,
            OWNER,
            b"raptor-safety-import",
        ))
        .unwrap();
    assert_eq!(imported.commands.len(), 1);
    assert!(
        imported
            .commands
            .iter()
            .all(|item| matches!(item.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    let protected = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions::default(),
        ))
        .unwrap();
    assert_eq!(protected.objects_protected, 1);
    (root, node, config, oid, body)
}

fn candidate(node: &OneNode) -> (VerifiedMicrosegment, SegmentManifest) {
    let directory = ProtectedInventory::open(
        &node.storage_root,
        &node.maintenance_root().join("raptorq"),
        &mut || true,
    )
    .unwrap()
    .unwrap();
    let (manifest_id, name) = &directory.entries()[0];
    let manifest = node.fabric.read_manifest(*manifest_id).unwrap();
    let (protected, key_meta) =
        unwrap_protected_bundle(&directory.read_bundle(name, &mut || true).unwrap()).unwrap();
    let ring = RaptorKeyRing::load_or_init_node_managed(&node.maintenance_root(), false).unwrap();
    let security = ring
        .verifying_context(
            node.tenant_id,
            node.repository_id,
            node.repository_incarnation_id,
            key_meta.expect("FGRQSG02 key metadata present"),
        )
        .unwrap();
    let candidate = fgit_raptorq::reconstruct_microsegment(
        protected.scope(),
        protected.symbols(),
        &microsegment_limits(node),
        &security,
    )
    .unwrap();
    (candidate, manifest)
}

fn repair_source<'a>(
    node: &'a OneNode,
    request: &'a NodeRequestContext,
    selected: &'a crate::MaterializedAdmission,
    live: &'a dyn Fn() -> bool,
) -> NodeScrubSource<'a, fn()> {
    NodeScrubSource {
        node,
        request,
        inventory: None,
        manifest_mirror_root: None,
        selected: Vec::new(),
        drop_source_symbols_for_drill: 0,
        page_error: RefCell::new(None),
        peak_loaded_targets: Cell::new(0),
        peak_loaded_bundle_bytes: Cell::new(0),
        peak_loaded_target_bytes: Cell::new(0),
        schedule_sequence: selected.basis().generation().get(),
        apply: true,
        objects_repaired: Cell::new(0),
        dry_run_repairable: Cell::new(0),
        before_revalidate_hook: RefCell::new(None),
        retained: selected.selected_closure().closure().objects(),
        authority_basis: selected.basis().id(),
        live,
    }
}

#[test]
fn publication_rechecks_the_head_after_successful_preflight_then_fresh_retry_repairs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (root, node, _config, oid, body) = fixture(format);
        let request = node.request_context();
        let selected = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .unwrap();
        let (candidate, manifest) = candidate(&node);
        let source = repair_source(&node, &request, &selected, &|| true);
        let basis = selected.basis().id();
        assert_eq!(
            source.revalidate(&manifest, basis),
            AuthorityRevalidation::StillCurrent
        );

        let source_path = root.0.join("source");
        fs::remove_file(source_path.join("refs/tags/selected")).unwrap();
        fs::write(source_path.join("refs/tags/moved"), format!("{oid}\n")).unwrap();
        let result = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &source_path,
                OWNER,
                b"advance-after-preflight",
            ))
            .unwrap();
        assert_eq!(result.commands.len(), 1);
        assert!(
            result
                .commands
                .iter()
                .all(|item| matches!(item.terminal.outcome, DecisionOutcome::Committed { .. }))
        );
        fs::remove_file(node.local_object_file_path(oid)).unwrap();
        assert_eq!(
            source.publish_verified(&candidate, &manifest, basis),
            Err(RaptorRefusal::AuthorityHeadMoved)
        );
        assert!(!node.local_object_file_path(oid).exists());
        assert_eq!(source.objects_repaired.get(), 0);

        let fresh = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .unwrap();
        assert_ne!(basis, fresh.basis().id());
        let fresh_source = repair_source(&node, &request, &fresh, &|| true);
        fresh_source
            .publish_verified(&candidate, &manifest, fresh.basis().id())
            .unwrap();
        assert_eq!(node.read_git_object(oid).unwrap().payload(), body);
        assert_eq!(fresh_source.objects_repaired.get(), 1);
        node.shutdown().unwrap();
    }
}

#[test]
fn publication_observes_cancellation_and_other_publishers_then_releases_custody() {
    let (_root, node, _config, oid, body) = fixture(GitHashAlgorithm::Sha1);
    let request = node.request_context();
    let selected = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    let (candidate, manifest) = candidate(&node);
    let alive = Cell::new(true);
    let live = || alive.get();
    let source = repair_source(&node, &request, &selected, &live);
    let basis = selected.basis().id();
    assert_eq!(
        source.revalidate(&manifest, basis),
        AuthorityRevalidation::StillCurrent
    );
    fs::remove_file(node.local_object_file_path(oid)).unwrap();
    alive.set(false);
    assert_eq!(
        source.publish_verified(&candidate, &manifest, basis),
        Err(RaptorRefusal::PlacementPublicationRefused)
    );
    assert!(!node.local_object_file_path(oid).exists());
    alive.set(true);
    let publication = node.try_object_publication_lease().unwrap();
    assert_eq!(
        source.publish_verified(&candidate, &manifest, basis),
        Err(RaptorRefusal::PlacementPublicationRefused)
    );
    assert!(!node.local_object_file_path(oid).exists());
    drop(publication);
    source
        .publish_verified(&candidate, &manifest, basis)
        .unwrap();
    assert_eq!(node.read_git_object(oid).unwrap().payload(), body);
    assert_eq!(source.objects_repaired.get(), 1);
    drop(node.try_object_publication_lease().unwrap());
    node.shutdown().unwrap();
}

#[test]
fn a_cold_node_repairs_an_object_missing_before_reopen_and_dry_run_preserves_absence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_root, node, config, oid, body) = fixture(format);
        let path = node.local_object_file_path(oid);
        node.shutdown().unwrap();
        fs::remove_file(&path).unwrap();
        let mut node = OneNode::open_existing(config).unwrap();
        serving(&mut node);
        let dry = node
            .runtime()
            .block_on(
                node.scrub_and_repair_in(&node.request_context(), NodeRepairOptions::default()),
            )
            .unwrap();
        assert_eq!(dry.dry_run_repairable_targets, 1);
        assert_eq!(dry.objects_repaired, 0);
        assert!(!path.exists());
        let report = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(report.objects_repaired, 1);
        assert_eq!(node.read_git_object(oid).unwrap().payload(), body);
        node.shutdown().unwrap();
    }
}

#[test]
fn cancellation_after_decode_is_not_a_completed_repair_report() {
    let (_root, node, _config, oid, _body) = fixture(GitHashAlgorithm::Sha256);
    fs::remove_file(node.local_object_file_path(oid)).unwrap();
    let alive = Cell::new(true);
    let result = node
        .runtime()
        .block_on(node.scrub_and_repair_with_revalidation_hook_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                ..Default::default()
            },
            Some(|| alive.set(false)),
            &mut || alive.get(),
        ));
    assert!(matches!(result, Err(StorageMaintenanceRefusal::Cancelled)));
    assert!(!node.local_object_file_path(oid).exists());
    let retry = node
        .runtime()
        .block_on(node.scrub_and_repair_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                ..Default::default()
            },
        ))
        .unwrap();
    assert_eq!(retry.objects_repaired, 1);
    node.shutdown().unwrap();
}
