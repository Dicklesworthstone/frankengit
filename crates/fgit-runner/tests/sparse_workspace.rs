#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! Real host I/O and subprocess recovery; canonical Git bytes are stored on
//! disk and re-read through BaseView. Fixture RCR IDs do not claim authority
//! publication, and these tests do not claim hostile-process containment.

use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1};
use fgit_git_object::{AcceptanceProfile, ParseLimits, TreeEntry, emit_tree};
use fgit_resource::{
    Grade, LeakDisposition, ObligationLedger, RegionCloseOutcome, RegionId, ReservedObligation,
    ResourceVector, TerminalEvidence,
};
use fgit_runner::sparse_workspace::{
    HostEpoch, HostRefusal, SparseDirectoryLease, SparseWorkspace, SparseWorkspacePlan,
};
use fgit_treefs::{
    BaseView, EntryClass, ExportLimits, ExportPlanner, FileMode, IntentLog, ObjectSource,
    ObjectSourceError, PathPolicy, ReadGrant, SparseLimits, SparseManifest, TreeCapability,
    TreeEditIntent, TreePath, WorkspaceId,
};
use fgit_types::{CodecVersion, DigestAlgorithmId, DigestBytes, RepositoryCommitId, RepositoryId};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

type Oid = GitOid<Sha1>;
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let base = if Path::new("/dev/shm").is_dir() {
            PathBuf::from("/dev/shm")
        } else {
            std::env::temp_dir()
        };
        let workspace_plan = base.join(format!(
            "fgit-host-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&workspace_plan).expect("unique test root");
        fs::set_permissions(&workspace_plan, fs::Permissions::from_mode(0o700)).unwrap();
        Self(workspace_plan)
    }
    fn parent(&self) -> File {
        File::open(&self.0).unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove only owned test scratch");
    }
}
#[derive(Clone)]
struct DiskSource(PathBuf);
impl DiskSource {
    fn put(&self, kind: GitObjectKind, body: &[u8]) -> Oid {
        let oid = Oid::of_object(kind, body);
        let path = self.0.join(hex(&oid));
        match File::create_new(&path) {
            Ok(mut f) => {
                f.write_all(body).unwrap();
                f.sync_all().unwrap();
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                assert_eq!(fs::read(path).unwrap(), body);
            }
            Err(e) => panic!("object write: {e}"),
        }
        oid
    }
    fn tree(&self, entries: &[TreeEntry]) -> Oid {
        self.put(
            GitObjectKind::Tree,
            &emit_tree(
                entries,
                AcceptanceProfile::GitCompatibleImport,
                &ParseLimits::default(),
            )
            .unwrap(),
        )
    }
}
impl ObjectSource<Sha1> for DiskSource {
    fn read_object(
        &self,
        oid: &Oid,
        _: GitObjectKind,
        _: &ReadGrant,
    ) -> Result<Vec<u8>, ObjectSourceError> {
        fs::read(self.0.join(hex(oid)))
            .map_err(|_| ObjectSourceError::NotFound { oid_hex: hex(oid) })
    }
}
fn hex(oid: &Oid) -> String {
    oid.digest_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn path(workspace_plan: &[u8]) -> TreePath {
    TreePath::parse_default(workspace_plan).unwrap()
}
fn entry(mode: &[u8], name: &[u8], oid: Oid) -> TreeEntry {
    TreeEntry {
        mode: mode.to_vec(),
        name: name.to_vec(),
        object_id: oid.digest_bytes().to_vec(),
    }
}
fn capability() -> TreeCapability {
    TreeCapability::new(
        WorkspaceId::from_bytes([6; 16]),
        RepositoryId::from_bytes([9; 16]),
        vec![path(b"src"), path(b"README"), path(b"generated")],
        vec![path(b"src"), path(b"generated")],
    )
}
fn fixture(
    root: &Path,
    extra: Option<(&[u8], &[u8])>,
) -> (DiskSource, BaseView<Sha1>, Arc<SparseManifest<Sha1>>) {
    let dir = root.join("objects");
    if !dir.exists() {
        fs::create_dir(&dir).unwrap();
    }
    let source = DiskSource(dir);
    let blob = source.put(GitObjectKind::Blob, b"original\n");
    let mut leaves = vec![
        entry(b"100644", b"input", blob),
        entry(b"100755", b"tool", blob),
    ];
    if let Some((name, mode)) = extra {
        leaves.push(entry(mode, name, blob));
    }
    leaves.sort_by(|a, b| a.name.cmp(&b.name));
    let subtree = source.tree(&leaves);
    let tree = source.tree(&[
        entry(b"100644", b"README", blob),
        entry(b"40000", b"src", subtree),
    ]);
    let commit = source.put(GitObjectKind::Commit, format!("tree {}\nauthor Test <test@example.invalid> 0 +0000\ncommitter Test <test@example.invalid> 0 +0000\n\nHost fixture\n", hex(&tree)).as_bytes());
    let rcr = RepositoryCommitId::from_digest(
        DigestAlgorithmId::try_new(0x8043).unwrap(),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&[5; 32]).unwrap(),
    );
    let base = BaseView::new(
        RepositoryId::from_bytes([9; 16]),
        rcr,
        commit,
        tree,
        ParseLimits::default(),
        PathPolicy::default(),
    );
    let manifest = SparseManifest::build(
        &base,
        &source,
        &mut capability(),
        0,
        SparseLimits::default(),
    )
    .unwrap();
    (source, base, Arc::new(manifest))
}
fn plan(manifest: Arc<SparseManifest<Sha1>>) -> SparseWorkspacePlan<Sha1> {
    SparseWorkspacePlan::new(
        manifest,
        vec![
            path(b"src/input"),
            path(b"src/tool"),
            path(b"generated/output"),
        ],
        &capability(),
        0,
        SparseLimits {
            max_entries: 100,
            max_entry_bytes: 65536,
            max_payload_bytes: 131072,
        },
    )
    .unwrap()
}
fn ledger() -> ObligationLedger {
    ObligationLedger::root(
        RegionId::new(7),
        LeakDisposition::RecordAndContinue,
        ResourceVector::from_grades(&[(Grade::Bytes, 8 * 1024 * 1024), (Grade::Objects, 10000)]),
    )
}
fn reserve(
    obligations: &ObligationLedger,
    workspace_plan: &SparseWorkspacePlan<Sha1>,
) -> ReservedObligation<SparseDirectoryLease> {
    obligations
        .reserve(
            workspace_plan.reservation(),
            obligations.grant(workspace_plan.budget()).unwrap(),
        )
        .unwrap()
}
fn create(
    scratch: &Scratch,
    obligations: &ObligationLedger,
    workspace_plan: SparseWorkspacePlan<Sha1>,
    name: &[u8],
) -> SparseWorkspace<Sha1> {
    let r = reserve(obligations, &workspace_plan);
    SparseWorkspace::materialize(
        workspace_plan,
        scratch.parent(),
        path(name),
        r,
        &capability(),
        0,
        &|_| false,
    )
    .unwrap()
}
fn quiescent(obligations: ObligationLedger) {
    assert!(matches!(
        obligations.close(),
        RegionCloseOutcome::Quiescent(_)
    ));
}

#[test]
fn actual_tool_edit_import_and_disk_object_reopen_preserve_git_identity() {
    let scratch = Scratch::new();
    let (source, base, manifest) = fixture(&scratch.0, None);
    let obligations = ledger();
    let workspace_plan = plan(manifest.clone());
    let start = Instant::now();
    let mut w = create(&scratch, &obligations, workspace_plan, b"work");
    let creation = start.elapsed();
    assert_eq!(
        fs::read(w.tool_directory().join("src/input")).unwrap(),
        b"original\n"
    );
    assert_eq!(
        fs::metadata(w.tool_directory().join("src/tool"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    run_child(&scratch.0, "tool", Some(&w.tool_directory()));
    let log = w.import(&capability(), 0, &|_| false).unwrap();
    assert_eq!(log.len(), 3);
    let (overlay, evaluation) =
        log.evaluate(&|candidate| manifest.entries().iter().any(|e| e.path() == candidate));
    assert!(evaluation.errors().is_empty());
    let exported = ExportPlanner::new(ExportLimits::default(), ParseLimits::default())
        .plan(&base, &source, &mut capability(), &overlay, 0, &|| false)
        .unwrap();
    assert!(exported.verify_all());
    assert_ne!(exported.root_tree(), base.base_tree_oid());
    for object in exported.objects() {
        source.put(object.kind(), object.body());
    }
    let reopened = BaseView::new(
        base.repository_id(),
        base.base_rcr_id(),
        *base.base_commit_oid(),
        *exported.root_tree(),
        ParseLimits::default(),
        PathPolicy::default(),
    );
    let reopened_source = DiskSource(source.0);
    let mut cap = capability();
    // Include the explicitly generated output in the read capability.
    cap = TreeCapability::new(
        cap.workspace_id(),
        cap.repository_id(),
        vec![path(b"src"), path(b"README"), path(b"generated")],
        vec![path(b"src")],
    );
    let rebuilt = SparseManifest::build(
        &reopened,
        &reopened_source,
        &mut cap,
        0,
        SparseLimits::default(),
    )
    .unwrap();
    let body = |name: &[u8]| {
        rebuilt
            .entries()
            .iter()
            .find(|e| e.path().as_bytes() == name)
            .unwrap()
            .kind()
            .body()
            .unwrap()
    };
    assert_eq!(body(b"src/input"), b"changed by a real process\n");
    assert_eq!(body(b"generated/output"), b"declared output\n");
    assert!(
        !rebuilt
            .entries()
            .iter()
            .any(|e| e.path().as_bytes() == b"src/tool")
    );
    let close_start = Instant::now();
    let receipt = w.close().unwrap();
    match receipt.evidence() {
        TerminalEvidence::Acknowledged(r, _) => {
            assert_eq!(r.copied_bytes, manifest.receipt().payload_bytes() as u64);
            assert_eq!(r.shared_host_bytes, 0);
            assert!(r.removed_entries >= 6);
            eprintln!(
                "host measurement creation_us={} cleanup_us={} copied_bytes={} shared_host_bytes={} imported_bytes={}",
                creation.as_micros(),
                close_start.elapsed().as_micros(),
                r.copied_bytes,
                r.shared_host_bytes,
                r.imported_bytes
            );
        }
        _ => panic!("successful close acknowledges lease"),
    }
    assert!(!scratch.0.join("work").exists());
    quiescent(obligations);
}

#[test]
fn rebuild_and_parallel_workspaces_share_only_the_immutable_manifest() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest.clone());
    let obligations = ledger();
    let mut a = create(&scratch, &obligations, workspace_plan.clone(), b"a");
    let mut b = create(&scratch, &obligations, workspace_plan.clone(), b"b");
    assert!(Arc::strong_count(&manifest) >= 4);
    fs::write(a.tool_directory().join("src/input"), b"private").unwrap();
    assert_eq!(a.import(&capability(), 0, &|_| false).unwrap().len(), 1);
    assert!(b.import(&capability(), 0, &|_| false).unwrap().is_empty());
    let _ = a.close().unwrap();
    let _ = b.close().unwrap();
    let mut c = create(&scratch, &obligations, workspace_plan, b"a");
    assert!(c.import(&capability(), 0, &|_| false).unwrap().is_empty());
    let _ = c.close().unwrap();
    quiescent(obligations);
}

#[test]
fn repeated_imports_conserve_consumable_bytes_and_entries_through_exact_limits() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = SparseWorkspacePlan::new(
        manifest,
        vec![path(b"src/input")],
        &capability(),
        0,
        SparseLimits {
            max_entries: 6,
            max_entry_bytes: 27,
            max_payload_bytes: 27,
        },
    )
    .unwrap();
    let budget = workspace_plan.budget();
    let obligations = ledger();
    let mut w = create(&scratch, &obligations, workspace_plan, b"accounting");
    let marker_bytes = fs::metadata(w.tool_directory().join(".fgit-host-receipt"))
        .unwrap()
        .len();
    assert_eq!(budget.get(Grade::Bytes), 27 + marker_bytes + 27);
    assert_eq!(budget.get(Grade::Objects), 5 + 6);

    fs::write(w.tool_directory().join("src/input"), b"change-01").unwrap();
    // A cancelled log never leaves the adapter or consumes its admission allowance.
    assert_eq!(
        w.import(&capability(), 0, &|e| e == HostEpoch::Imported),
        Err(HostRefusal::Cancelled(HostEpoch::Imported))
    );
    for body in [b"change-01", b"change-02", b"change-03"] {
        fs::write(w.tool_directory().join("src/input"), body).unwrap();
        let log = w.import(&capability(), 0, &|_| false).unwrap();
        assert!(
            matches!(log.intents(), [fgit_treefs::TreeEditIntent::Write { content, .. }] if content == body)
        );
    }
    assert_eq!(
        w.import(&capability(), 0, &|_| false),
        Err(HostRefusal::ResourceLimit)
    );
    // Zero-byte deletions still consume objects. Repeating a deletion cannot
    // acquire an unlimited number of admitted intents from a finite lease.
    fs::remove_file(w.tool_directory().join("src/input")).unwrap();
    for _ in 0..3 {
        assert!(
            matches!(w.import(&capability(), 0, &|_| false).unwrap().intents(),
                         [fgit_treefs::TreeEditIntent::Delete { path: workspace_plan }] if workspace_plan == &path(b"src/input"))
        );
    }
    assert_eq!(
        w.import(&capability(), 0, &|_| false),
        Err(HostRefusal::ResourceLimit)
    );
    // An unchanged read is still permitted after admission credit is spent.
    fs::write(w.tool_directory().join("src/input"), b"original\n").unwrap();
    assert!(w.import(&capability(), 0, &|_| false).unwrap().is_empty());
    let settled = w.close().unwrap();
    let TerminalEvidence::Acknowledged(receipt, _) = settled.evidence() else {
        panic!("closed host receipt");
    };
    assert_eq!(receipt.copied_bytes, 27);
    assert_eq!(receipt.metadata_bytes, marker_bytes);
    assert_eq!(receipt.imported_bytes, 27);
    assert_eq!(receipt.created_entries, 5);
    assert_eq!(receipt.imported_entries, 6);
    assert_eq!(obligations.snapshot().consumed(), budget);
    assert!(obligations.snapshot().is_conserved());
    quiescent(obligations);
}

#[test]
fn generated_parent_bound_stops_before_visiting_later_outputs() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let outputs = vec![path(b"generated/a/b/c/file"), path(b"zzz-denied/file")];
    let limits = SparseLimits {
        max_entries: 7,
        max_entry_bytes: 27,
        max_payload_bytes: 27,
    };
    // The first permitted output exhausts the parent budget. Traversing a
    // later forbidden path first would show the bound was enforced too late.
    assert!(matches!(
        SparseWorkspacePlan::new(manifest.clone(), outputs.clone(), &capability(), 0, limits),
        Err(HostRefusal::ResourceLimit)
    ));
    assert!(matches!(
        SparseWorkspacePlan::new(
            manifest.clone(),
            outputs,
            &capability(),
            0,
            SparseLimits {
                max_entries: 12,
                ..limits
            }
        ),
        Err(HostRefusal::Capability(_))
    ));
    let workspace_plan = SparseWorkspacePlan::new(
        manifest,
        vec![path(b"generated/a/b/c/file")],
        &capability(),
        0,
        SparseLimits {
            max_entries: 10,
            ..limits
        },
    )
    .unwrap();
    let obligations = ledger();
    let w = create(&scratch, &obligations, workspace_plan, b"parents");
    assert!(w.tool_directory().join("generated/a/b/c").is_dir());
    let _ = w.close().unwrap();
    quiescent(obligations);
}

#[test]
fn legacy_host_marker_is_refused_without_reinterpreting_its_resource_profile() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest);
    let prior = ledger();
    let w = create(&scratch, &prior, workspace_plan.clone(), b"versioned");
    let marker_path = w.tool_directory().join(".fgit-host-receipt");
    let current = fs::read(&marker_path).unwrap();
    let domain = b"frankengit/sparse-host/linux-openat2/v2\0";
    assert!(current.starts_with(domain));
    let mut legacy = current.clone();
    legacy[domain.len() - 2] = b'1';
    fs::write(&marker_path, legacy).unwrap();
    drop(w);
    assert!(matches!(
        prior.close(),
        RegionCloseOutcome::ContainmentFailure(_)
    ));
    let obligations = ledger();
    let reopen_res = SparseWorkspace::reopen(
        workspace_plan.clone(),
        scratch.parent(),
        path(b"versioned"),
        reserve(&obligations, &workspace_plan),
        &capability(),
        0,
    );
    assert_eq!(reopen_res.err(), Some(HostRefusal::IdentityMismatch));
    assert!(scratch.0.join("versioned").exists());
    assert_eq!(obligations.snapshot().consumed(), ResourceVector::ZERO);
    // Only the test restores its own injected marker. Production must use
    // the owning broker's old receipt/adapter to reap and then rebuild v1.
    fs::write(scratch.0.join("versioned/.fgit-host-receipt"), current).unwrap();
    let w = SparseWorkspace::reopen(
        workspace_plan.clone(),
        scratch.parent(),
        path(b"versioned"),
        reserve(&obligations, &workspace_plan),
        &capability(),
        0,
    )
    .unwrap();
    let settled = w.close().unwrap();
    let TerminalEvidence::Acknowledged(receipt, _) = settled.evidence() else {
        panic!("reopened receipt");
    };
    assert_eq!(receipt.copied_bytes, 0);
    assert_eq!(receipt.metadata_bytes, 0);
    assert_eq!(receipt.created_entries, 0);
    assert_eq!(receipt.imported_bytes, 0);
    assert_eq!(receipt.imported_entries, 0);
    assert_eq!(obligations.snapshot().consumed(), ResourceVector::ZERO);
    quiescent(obligations);
}

#[test]
fn traversal_capability_mode_symlink_hardlink_and_budget_refusals_have_positive_twins() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest.clone());
    for invalid in [
        &b"../escape"[..],
        b"/absolute",
        b"a/../../b",
        b".git/config",
    ] {
        assert!(TreePath::parse_default(invalid).is_err());
    }
    let denied = TreeCapability::new(
        capability().workspace_id(),
        capability().repository_id(),
        vec![path(b"README")],
        vec![path(b"src")],
    );
    assert!(matches!(
        SparseWorkspacePlan::new(
            manifest.clone(),
            vec![],
            &denied,
            0,
            SparseLimits::default()
        ),
        Err(HostRefusal::Capability(_))
    ));
    assert!(
        SparseWorkspacePlan::new(manifest, vec![], &capability(), 0, SparseLimits::default())
            .is_ok()
    );
    let obligations = ledger();
    let mut w = create(&scratch, &obligations, workspace_plan, b"work");
    let input = w.tool_directory().join("src/input");
    let outside = scratch.0.join("outside");
    fs::write(&outside, b"never read or overwritten").unwrap();
    fs::remove_file(&input).unwrap();
    symlink(&outside, &input).unwrap();
    assert!(w.import(&capability(), 0, &|_| false).is_err());
    fs::remove_file(&input).unwrap();
    fs::hard_link(&outside, &input).unwrap();
    assert!(matches!(
        w.import(&capability(), 0, &|_| false),
        Err(HostRefusal::UnsupportedEntry(_))
    ));
    fs::remove_file(&input).unwrap();
    fs::write(&input, b"permitted").unwrap();
    fs::set_permissions(&input, fs::Permissions::from_mode(0o4755)).unwrap();
    assert!(matches!(
        w.import(&capability(), 0, &|_| false),
        Err(HostRefusal::UnsupportedEntry(_))
    ));
    fs::set_permissions(&input, fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(w.import(&capability(), 0, &|_| false).unwrap().len(), 1);
    fs::write(&input, vec![0; 65537]).unwrap();
    assert_eq!(
        w.import(&capability(), 0, &|_| false),
        Err(HostRefusal::ResourceLimit)
    );
    fs::write(&input, vec![0; 65536]).unwrap();
    assert!(w.import(&capability(), 0, &|_| false).is_ok());
    let _ = w.close().unwrap();
    assert_eq!(fs::read(outside).unwrap(), b"never read or overwritten");
    quiescent(obligations);
}

#[test]
fn byte_exact_case_and_unicode_paths_remain_distinct_on_the_real_host() {
    let scratch = Scratch::new();
    let (source, base, _) = fixture(&scratch.0, None);
    let blob = source.put(GitObjectKind::Blob, b"names");
    let names = ["A", "a", "e\u{301}", "é"];
    let subtree = source.tree(
        &names
            .iter()
            .map(|n| entry(b"100644", n.as_bytes(), blob))
            .collect::<Vec<_>>(),
    );
    let tree = source.tree(&[entry(b"40000", b"src", subtree)]);
    let base = BaseView::new(
        base.repository_id(),
        base.base_rcr_id(),
        *base.base_commit_oid(),
        tree,
        ParseLimits::default(),
        PathPolicy::default(),
    );
    let manifest = Arc::new(
        SparseManifest::build(
            &base,
            &source,
            &mut capability(),
            0,
            SparseLimits::default(),
        )
        .unwrap(),
    );
    let obligations = ledger();
    let mut w = create(&scratch, &obligations, plan(manifest), b"names");
    for n in names {
        assert_eq!(
            fs::read(w.tool_directory().join("src").join(n)).unwrap(),
            b"names"
        );
    }
    assert!(w.import(&capability(), 0, &|_| false).unwrap().is_empty());
    let _ = w.close().unwrap();
    quiescent(obligations);
}

#[test]
fn cancelled_materialization_and_import_never_return_partial_publication() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest);
    let obligations = ledger();
    for epoch in [
        HostEpoch::Reserved,
        HostEpoch::Staging,
        HostEpoch::CreatingParent(1),
        HostEpoch::Writing(2),
        HostEpoch::SyncingParent(1),
        HostEpoch::Visible,
        HostEpoch::Durable,
    ] {
        let r = reserve(&obligations, &workspace_plan);
        assert!(
            matches!(SparseWorkspace::materialize(workspace_plan.clone(),scratch.parent(),path(b"cancel"),r,&capability(),0,&|e|e==epoch),Err(HostRefusal::Cancelled(e)) if e==epoch)
        );
        assert!(!scratch.0.join("cancel").exists());
        assert!(!scratch.0.join(".fgit-staged-cancel").exists());
    }
    let mut w = create(&scratch, &obligations, workspace_plan, b"cancel");
    fs::write(w.tool_directory().join("src/input"), b"change").unwrap();
    for epoch in [
        HostEpoch::Importing(0),
        HostEpoch::Importing(2),
        HostEpoch::Imported,
    ] {
        assert_eq!(
            w.import(&capability(), 0, &|e| e == epoch),
            Err(HostRefusal::Cancelled(epoch))
        );
    }
    assert_eq!(w.import(&capability(), 0, &|_| false).unwrap().len(), 1);
    let _ = w.close().unwrap();
    quiescent(obligations);
}

#[test]
fn descriptor_relative_import_refuses_parent_symlink_replacement_and_read_only_edits() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let obligations = ledger();
    let mut w = create(&scratch, &obligations, plan(manifest), b"race");
    let root = w.tool_directory();
    let external = scratch.0.join("external");
    fs::create_dir(&external).unwrap();
    fs::write(external.join("input"), b"secret").unwrap();
    // Replace a parent precisely between manifest enumeration and its open.
    let once = std::cell::Cell::new(false);
    assert!(
        w.import(&capability(), 0, &|epoch| {
            if epoch == HostEpoch::Importing(2) && !once.replace(true) {
                fs::rename(root.join("src"), root.join("saved")).unwrap();
                symlink(&external, root.join("src")).unwrap();
            }
            false
        })
        .is_err()
    );
    assert_eq!(fs::read(external.join("input")).unwrap(), b"secret");
    fs::remove_file(root.join("src")).unwrap();
    fs::rename(root.join("saved"), root.join("src")).unwrap();
    assert!(w.import(&capability(), 0, &|_| false).unwrap().is_empty());
    fs::write(root.join("README"), b"unauthorized change").unwrap();
    assert_eq!(
        w.import(&capability(), 0, &|_| false),
        Err(HostRefusal::UndeclaredChange(path(b"README")))
    );
    let _ = w.close().unwrap();
    quiescent(obligations);
}

#[test]
fn live_lease_wrong_plan_and_dropped_workspace_are_not_successful_reopens() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest.clone());
    let obligations = ledger();
    let w = create(&scratch, &obligations, workspace_plan.clone(), b"lease");
    assert!(matches!(
        SparseWorkspace::reopen(
            workspace_plan.clone(),
            scratch.parent(),
            path(b"lease"),
            reserve(&obligations, &workspace_plan),
            &capability(),
            0
        ),
        Err(HostRefusal::LeaseBusy)
    ));
    drop(w);
    assert!(matches!(
        obligations.close(),
        RegionCloseOutcome::ContainmentFailure(_)
    ));
    let obligations = ledger();
    let wrong = SparseWorkspacePlan::new(
        manifest,
        vec![],
        &capability(),
        0,
        SparseLimits {
            max_entries: 100,
            max_entry_bytes: 65536,
            max_payload_bytes: 131072,
        },
    )
    .unwrap();
    let mismatch = SparseWorkspace::reopen(
        wrong.clone(),
        scratch.parent(),
        path(b"lease"),
        reserve(&obligations, &wrong),
        &capability(),
        0,
    );
    assert_eq!(mismatch.unwrap_err(), HostRefusal::IdentityMismatch);
    let mut recovered = SparseWorkspace::reopen(
        workspace_plan.clone(),
        scratch.parent(),
        path(b"lease"),
        reserve(&obligations, &workspace_plan),
        &capability(),
        0,
    )
    .unwrap();
    assert!(
        recovered
            .import(&capability(), 0, &|_| false)
            .unwrap()
            .is_empty()
    );
    let _ = recovered.close().unwrap();
    quiescent(obligations);
}

#[test]
fn plan_and_host_permissions_refuse_before_io_beside_admitted_inputs() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    assert!(matches!(
        SparseWorkspacePlan::new(
            manifest.clone(),
            vec![],
            &capability(),
            0,
            SparseLimits {
                max_entries: 4,
                max_entry_bytes: 9,
                max_payload_bytes: 27
            }
        ),
        Err(HostRefusal::ResourceLimit)
    ));
    assert!(
        SparseWorkspacePlan::new(
            manifest.clone(),
            vec![],
            &capability(),
            0,
            SparseLimits {
                max_entries: 5,
                max_entry_bytes: 9,
                max_payload_bytes: 27
            }
        )
        .is_ok()
    );
    let workspace_plan = plan(manifest);
    let obligations = ledger();
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        SparseWorkspace::materialize(
            workspace_plan.clone(),
            scratch.parent(),
            path(b"private"),
            reserve(&obligations, &workspace_plan),
            &capability(),
            0,
            &|_| false
        )
        .is_err()
    );
    assert!(!scratch.0.join(".fgit-staged-private").exists());
    fs::set_permissions(&scratch.0, fs::Permissions::from_mode(0o700)).unwrap();
    let mut w = create(&scratch, &obligations, workspace_plan, b"private");
    let mut revoked = capability();
    revoked.revoke();
    assert!(matches!(
        w.import(&revoked, 0, &|_| false),
        Err(HostRefusal::Capability(_))
    ));
    assert!(w.import(&capability(), 0, &|_| false).unwrap().is_empty());
    let _ = w.close().unwrap();
    quiescent(obligations);
    let symlink_root = Scratch::new();
    let (_, _, manifest) = fixture(&symlink_root.0, Some((b"link", b"120000")));
    assert!(
        matches!(SparseWorkspacePlan::new(manifest,vec![],&capability(),0,SparseLimits::default()),Err(HostRefusal::UnsupportedEntry(workspace_plan)) if workspace_plan==path(b"src/link"))
    );
}

#[test]
fn gitlink_materializes_as_an_empty_directory_beside_a_regular_file_at_the_same_path() {
    for gitlink in [false, true] {
        let scratch = Scratch::new();
        let (source, _, _) = fixture(&scratch.0, None);
        // The foreign commit is deliberately absent. An uninitialized gitlink
        // is an empty host directory without attempting to read foreign objects.
        let oid = if gitlink {
            Oid::of_object(GitObjectKind::Commit, b"foreign repository commit")
        } else {
            source.put(GitObjectKind::Blob, b"ordinary file\n")
        };
        let mode: &[u8] = if gitlink { b"160000" } else { b"100644" };
        let tree = source.tree(&[entry(mode, b"src", oid)]);
        let commit = source.put(
            GitObjectKind::Commit,
            format!("tree {}\nauthor Test <test@example.invalid> 0 +0000\ncommitter Test <test@example.invalid> 0 +0000\n\nhost profile twin\n", hex(&tree)).as_bytes(),
        );
        let rcr = RepositoryCommitId::from_digest(
            DigestAlgorithmId::try_new(0x8043).unwrap(),
            CodecVersion::new(1, 0),
            DigestBytes::try_new(&[5; 32]).unwrap(),
        );
        let base = BaseView::new(
            RepositoryId::from_bytes([9; 16]),
            rcr,
            commit,
            tree,
            ParseLimits::default(),
            PathPolicy::default(),
        );
        let manifest = SparseManifest::build(
            &base,
            &source,
            &mut capability(),
            0,
            SparseLimits::default(),
        );
        let workspace_plan = SparseWorkspacePlan::new(
            Arc::new(manifest.unwrap()),
            vec![],
            &capability(),
            0,
            SparseLimits {
                max_entries: 10,
                max_entry_bytes: 1024,
                max_payload_bytes: 2048,
            },
        )
        .unwrap();
        // A permitted gitlink pins its directory descriptor for this lease.
        // Fund this exact plan instead of the regular-file-only fixture pool.
        let budget = workspace_plan.budget();
        let descriptors = budget.get(Grade::FileDescriptors);
        assert_eq!(descriptors > 0, gitlink);
        let obligations =
            ObligationLedger::root(RegionId::new(7), LeakDisposition::RecordAndContinue, budget);
        let w = create(&scratch, &obligations, workspace_plan, b"workspace");
        assert_eq!(
            obligations
                .snapshot()
                .reserved()
                .get(Grade::FileDescriptors),
            descriptors
        );
        if gitlink {
            assert!(w.tool_directory().join("src").is_dir());
            assert_eq!(
                fs::read_dir(w.tool_directory().join("src"))
                    .unwrap()
                    .count(),
                0
            );
            w.verify_opaque_inputs(&|_| false).unwrap();
            assert!(!source.0.join(hex(&oid)).exists());
        } else {
            assert_eq!(
                fs::read(w.tool_directory().join("src")).unwrap(),
                b"ordinary file\n"
            );
        }
        let _ = w.close().unwrap();
        assert_eq!(
            obligations
                .snapshot()
                .available()
                .get(Grade::FileDescriptors),
            descriptors
        );
        quiescent(obligations);
    }
}

#[test]
fn cleanup_excess_and_root_replacement_report_containment_without_escaped_deletion() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest);
    let obligations = ledger();
    let w = create(&scratch, &obligations, workspace_plan, b"owned");
    fs::rename(scratch.0.join("owned"), scratch.0.join("displaced")).unwrap();
    fs::create_dir(scratch.0.join("owned")).unwrap();
    fs::write(scratch.0.join("owned/protected"), b"different directory").unwrap();
    assert!(matches!(w.close(), Err(HostRefusal::Containment { .. })));
    assert_eq!(
        fs::read(scratch.0.join("owned/protected")).unwrap(),
        b"different directory"
    );
    assert!(matches!(
        obligations.close(),
        RegionCloseOutcome::ContainmentFailure(_)
    ));
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let obligations = ledger();
    let w = create(&scratch, &obligations, plan(manifest), b"excess");
    for n in 0..101 {
        fs::write(w.tool_directory().join(format!("extra-{n}")), b"").unwrap();
    }
    assert!(matches!(w.close(), Err(HostRefusal::Containment { .. })));
    assert!(scratch.0.join("excess").exists());
    assert!(matches!(
        obligations.close(),
        RegionCloseOutcome::ContainmentFailure(_)
    ));
}

#[test]
fn fresh_process_crash_windows_recover_complete_or_explicitly_incomplete_roots() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest);
    for epoch in [
        "staging", "parents", "writing", "syncing", "visible", "durable",
    ] {
        run_child(&scratch.0, epoch, None);
        let obligations = ledger();
        if matches!(epoch, "staging" | "parents" | "writing" | "syncing") {
            assert!(matches!(
                SparseWorkspace::reopen(
                    workspace_plan.clone(),
                    scratch.parent(),
                    path(b"crash"),
                    reserve(&obligations, &workspace_plan),
                    &capability(),
                    0
                ),
                Err(HostRefusal::IncompleteWorkspace)
            ));
            let _ = SparseWorkspace::discard_incomplete(
                workspace_plan.clone(),
                scratch.parent(),
                path(b"crash"),
                reserve(&obligations, &workspace_plan),
            )
            .unwrap();
        } else {
            let mut w = SparseWorkspace::reopen(
                workspace_plan.clone(),
                scratch.parent(),
                path(b"crash"),
                reserve(&obligations, &workspace_plan),
                &capability(),
                0,
            )
            .unwrap();
            assert!(w.import(&capability(), 0, &|_| false).unwrap().is_empty());
            let _ = w.close().unwrap();
        }
        assert!(!scratch.0.join("crash").exists());
        assert!(!scratch.0.join(".fgit-staged-crash").exists());
        quiescent(obligations);
    }
}

/// Body of one output at one version: every eight-byte word is the version, so a
/// torn or mixed file cannot look whole.
fn versioned_body(version: u64) -> Vec<u8> {
    version.to_le_bytes().repeat(4096)
}

fn whole_version(body: &[u8]) -> u64 {
    assert_eq!(
        body.len(),
        32_768,
        "an output is replaced whole or not at all"
    );
    let version = u64::from_le_bytes(body[..8].try_into().unwrap());
    assert_eq!(
        body,
        versioned_body(version),
        "an output mixes two versions"
    );
    version
}

fn write_intent(name: &[u8], content: &[u8], mode: FileMode) -> TreeEditIntent {
    TreeEditIntent::Write {
        path: path(name),
        content: content.to_vec(),
        mode,
        entry_class: EntryClass::Content,
    }
}

/// Reopen the dead child's workspace, import twice, and close it with nothing left.
fn recover_and_import(scratch: &Scratch, workspace_plan: &SparseWorkspacePlan<Sha1>) -> IntentLog {
    let obligations = ledger();
    let mut w = SparseWorkspace::reopen(
        workspace_plan.clone(),
        scratch.parent(),
        path(b"crash"),
        reserve(&obligations, workspace_plan),
        &capability(),
        0,
    )
    .expect("the published workspace survives its writer");
    let log = w.import(&capability(), 0, &|_| false).unwrap();
    assert_eq!(
        w.import(&capability(), 0, &|_| false).unwrap(),
        log,
        "importing again after recovery yields the same edits"
    );
    let _ = w.close().unwrap();
    quiescent(obligations);
    assert!(!scratch.0.join("crash").exists());
    assert!(!scratch.0.join(".fgit-staged-crash").exists());
    log
}

#[test]
fn process_death_between_output_creation_and_import_recovers_the_exact_edits() {
    // GIT_TREE_FS section 14, "after output creation, before manifest import".
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest);
    let mut expected = IntentLog::new();
    expected.push(write_intent(
        b"generated/output",
        b"declared output\n",
        FileMode::Regular,
    ));
    expected.push(write_intent(
        b"src/input",
        b"changed by a real process\n",
        FileMode::Regular,
    ));
    expected.push(TreeEditIntent::Delete {
        path: path(b"src/tool"),
    });
    for window in [
        "output-unimported",
        "importing-first",
        "importing-third",
        "imported",
    ] {
        run_child(&scratch.0, window, None);
        assert_eq!(
            recover_and_import(&scratch, &workspace_plan),
            expected,
            "window {window}"
        );
    }
    // Near-identical twin: the same death with no output written imports no edit.
    run_child(&scratch.0, "durable", None);
    assert!(recover_and_import(&scratch, &workspace_plan).is_empty());
}

#[test]
fn process_death_inside_a_chain_of_output_renames_leaves_every_output_whole() {
    // GIT_TREE_FS section 14, "during rename chain". Each output is written to a
    // private temporary file, synced and renamed over its target.
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest);
    let versions = |log: &IntentLog| {
        let find = |name: &[u8]| {
            log.intents().iter().find_map(|intent| match intent {
                TreeEditIntent::Write {
                    path: p, content, ..
                } if p.as_bytes() == name => Some(whole_version(content)),
                _ => None,
            })
        };
        (find(b"src/input"), find(b"generated/output"))
    };

    // Exact window: the first rename landed and the second never started.
    run_child(&scratch.0, "renamed-first-only", None);
    assert_eq!(
        versions(&recover_and_import(&scratch, &workspace_plan)),
        (Some(1), None)
    );
    // Exact window: the second output's temporary file exists and is half written.
    run_child(&scratch.0, "second-half-written", None);
    assert_eq!(
        versions(&recover_and_import(&scratch, &workspace_plan)),
        (Some(1), None)
    );
    // Permitted twin: both renames landed.
    run_child(&scratch.0, "renamed-both", None);
    assert_eq!(
        versions(&recover_and_import(&scratch, &workspace_plan)),
        (Some(1), Some(1))
    );

    // Arbitrary windows: SIGKILL a child that keeps replacing both outputs.
    let ready = scratch.0.join(".rename-chain-ready");
    let (mut between, mut residue) = (0, 0);
    for round in 0_u64..24 {
        let mut child = ChildReaper(
            host_child(&scratch.0, "rename-chain", None)
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        while !ready.exists() {
            assert!(child.0.try_wait().unwrap().is_none(), "child ended early");
            assert!(start.elapsed() < Duration::from_secs(20), "child not ready");
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_micros(200 + round * 370));
        child.0.kill().unwrap();
        assert_eq!(child.0.wait().unwrap().signal(), Some(9));
        fs::remove_file(&ready).unwrap();
        residue += ["src", "generated"]
            .iter()
            .flat_map(|dir| fs::read_dir(scratch.0.join("crash").join(dir)).unwrap())
            .filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with(".fgit-cow-")
            })
            .count();
        let (first, second) = versions(&recover_and_import(&scratch, &workspace_plan));
        let first = first.expect("the child replaced both outputs before it said ready");
        let second = second.expect("the child replaced both outputs before it said ready");
        assert!(
            first == second || first == second + 1,
            "round {round}: outputs at versions {first} and {second} are not adjacent"
        );
        between += u64::from(first != second);
    }
    eprintln!("rename chain: rounds=24 killed_between_renames={between} temporary_files={residue}");
}

struct ChildReaper(std::process::Child);
impl Drop for ChildReaper {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn host_child(root: &Path, mode: &str, workspace: Option<&Path>) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--exact",
            "host_subprocess_driver",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env("FGIT_HOST_TEST_ROOT", root)
        .env("FGIT_HOST_TEST_MODE", mode)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Some(workspace) = workspace {
        command.env("FGIT_HOST_TEST_WORKSPACE", workspace);
    }
    command
}

fn run_child(root: &Path, mode: &str, workspace: Option<&Path>) {
    let mut child = ChildReaper(host_child(root, mode, workspace).spawn().unwrap());
    let start = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert_eq!(status.code(), Some(77));
            break;
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.0.kill();
            let _ = child.0.wait();
            panic!("bounded host subprocess exceeded deadline");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn crash_windows_and_live_lease_reopen_pass_200_of_200_runs_under_recorded_load() {
    let load_before = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let completed = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::with_capacity(8);
    for _ in 0..8 {
        let completed = Arc::clone(&completed);
        workers.push(std::thread::spawn(move || {
            for _ in 0..25 {
                live_lease_wrong_plan_and_dropped_workspace_are_not_successful_reopens();
                fresh_process_crash_windows_recover_complete_or_explicitly_incomplete_roots();
                let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                if done == 100 {
                    let load_mid = fs::read_to_string("/proc/loadavg").unwrap_or_default();
                    eprintln!(
                        "sparse_workspace_200_run_soak midpoint=100/200 loadavg={}",
                        load_mid.trim()
                    );
                }
            }
        }));
    }
    let mut any_failed = false;
    for worker in workers {
        if worker.join().is_err() {
            any_failed = true;
        }
    }
    assert!(!any_failed, "all 200 soak iterations must pass");
    let total = completed.load(Ordering::Relaxed);
    let load_after = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    assert_eq!(total, 200);
    assert!(!load_before.trim().is_empty());
    assert!(!load_after.trim().is_empty());
    eprintln!(
        "sparse_workspace_200_run_soak completed=200/200 loadavg_before={} loadavg_after={}",
        load_before.trim(),
        load_after.trim()
    );
}

#[test]
fn lease_contention_returns_typed_busy_refusal_after_bound_and_uncontended_twin_succeeds_immediately()
 {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest);
    let obligations = ledger();
    let w = create(&scratch, &obligations, workspace_plan.clone(), b"contended");

    let contended_start = Instant::now();
    let contended = SparseWorkspace::reopen(
        workspace_plan.clone(),
        scratch.parent(),
        path(b"contended"),
        reserve(&obligations, &workspace_plan),
        &capability(),
        0,
    );
    let contended_elapsed = contended_start.elapsed();
    assert!(matches!(contended, Err(HostRefusal::LeaseBusy)));
    assert!(
        contended_elapsed >= Duration::from_millis(80),
        "contended reopen returned before bounded grace elapsed: {contended_elapsed:?}"
    );
    assert!(
        contended_elapsed < Duration::from_secs(5),
        "contended reopen exceeded bounded timeout: {contended_elapsed:?}"
    );

    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(w);
    });
    let transient_start = Instant::now();
    let mut recovered = SparseWorkspace::reopen(
        workspace_plan.clone(),
        scratch.parent(),
        path(b"contended"),
        reserve(&obligations, &workspace_plan),
        &capability(),
        0,
    )
    .expect("transient contention within grace window should succeed without EWOULDBLOCK flake");
    let transient_elapsed = transient_start.elapsed();
    releaser.join().unwrap();
    assert!(
        transient_elapsed < Duration::from_secs(5),
        "transient contention reopen took too long: {transient_elapsed:?}"
    );
    assert!(
        recovered
            .import(&capability(), 0, &|_| false)
            .unwrap()
            .is_empty()
    );
    let _ = recovered.close().unwrap();
    assert!(matches!(
        obligations.close(),
        RegionCloseOutcome::ContainmentFailure(_)
    ));

    let uncontended_obligations = ledger();
    let uncontended_start = Instant::now();
    let uncontended = create(
        &scratch,
        &uncontended_obligations,
        workspace_plan,
        b"uncontended",
    );
    assert!(
        uncontended_start.elapsed() < Duration::from_millis(200),
        "uncontended lease acquisition should succeed without grace delay"
    );
    let _ = uncontended.close().unwrap();
    quiescent(uncontended_obligations);
}

#[test]
fn spawned_children_never_inherit_workspace_lease_lock_descriptors_under_concurrent_fork_stress() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let workspace_plan = plan(manifest);
    let obligations = ledger();
    let w = create(
        &scratch,
        &obligations,
        workspace_plan.clone(),
        b"cloexec-check",
    );
    let workspace_dir = scratch.0.join("cloexec-check");

    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--exact",
            "host_subprocess_driver",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env("FGIT_HOST_TEST_ROOT", &scratch.0)
        .env("FGIT_HOST_TEST_MODE", "verify_no_inherited_lease_fd")
        .env("FGIT_HOST_TEST_WORKSPACE", &workspace_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let mut child = ChildReaper(command.spawn().unwrap());
    let ready_marker = scratch.0.join(".child-fd-verified");
    let release_marker = scratch.0.join(".parent-release-child");
    let wait_start = Instant::now();
    while !ready_marker.exists() {
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!("child exited prematurely with {status:?}");
        }
        assert!(
            wait_start.elapsed() < Duration::from_secs(10),
            "timed out waiting for child fd verification"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // Drop the parent lease while the exec'd child process is still alive:
    // because the lock descriptor is O_CLOEXEC, the child must not hold the flock.
    drop(w);
    let reopened = SparseWorkspace::reopen(
        workspace_plan.clone(),
        scratch.parent(),
        path(b"cloexec-check"),
        reserve(&obligations, &workspace_plan),
        &capability(),
        0,
    )
    .expect("reopen must succeed while exec'd child is still alive");

    fs::write(&release_marker, b"release").unwrap();
    let exit_start = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert_eq!(status.code(), Some(77));
            break;
        }
        assert!(
            exit_start.elapsed() < Duration::from_secs(10),
            "timed out waiting for child exit"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = reopened.close().unwrap();
    assert!(matches!(
        obligations.close(),
        RegionCloseOutcome::ContainmentFailure(_)
    ));

    // Stress concurrent fork+exec while repeatedly dropping and reopening a lease.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spawner_stop = Arc::clone(&stop);
    let spawner_root = scratch.0.clone();
    let spawner = std::thread::spawn(move || {
        while !spawner_stop.load(Ordering::Relaxed) {
            run_child(&spawner_root, "noop", None);
        }
    });

    for _ in 0..25 {
        let iter_obligations = ledger();
        let active = create(
            &scratch,
            &iter_obligations,
            workspace_plan.clone(),
            b"fork-stress",
        );
        drop(active);
        let recovered = SparseWorkspace::reopen(
            workspace_plan.clone(),
            scratch.parent(),
            path(b"fork-stress"),
            reserve(&iter_obligations, &workspace_plan),
            &capability(),
            0,
        )
        .expect("reopen after drop must succeed under concurrent fork+exec stress");
        let _ = recovered.close().unwrap();
        assert!(matches!(
            iter_obligations.close(),
            RegionCloseOutcome::ContainmentFailure(_)
        ));
    }

    stop.store(true, Ordering::Relaxed);
    spawner.join().unwrap();
}

#[test]
#[ignore = "subprocess driver; the parent tests execute it with an exact mode and deadline"]
fn host_subprocess_driver() {
    let mode = std::env::var("FGIT_HOST_TEST_MODE").expect("parent supplies mode");
    if mode == "noop" {
        std::process::exit(77);
    }
    if mode == "verify_no_inherited_lease_fd" {
        let root = PathBuf::from(std::env::var_os("FGIT_HOST_TEST_ROOT").unwrap());
        let workspace = PathBuf::from(std::env::var_os("FGIT_HOST_TEST_WORKSPACE").unwrap());
        let target_meta = fs::metadata(&workspace).unwrap();
        for entry in fs::read_dir("/proc/self/fd").unwrap() {
            let Ok(entry) = entry else { continue };
            let Ok(meta) = fs::metadata(entry.path()) else {
                continue;
            };
            assert!(
                !(meta.dev() == target_meta.dev() && meta.ino() == target_meta.ino()),
                "spawned child inherited open workspace lease descriptor {:?}",
                entry.path()
            );
        }
        fs::write(root.join(".child-fd-verified"), b"verified").unwrap();
        let release_marker = root.join(".parent-release-child");
        let start = Instant::now();
        while !release_marker.exists() {
            assert!(
                start.elapsed() <= Duration::from_secs(10),
                "child timed out waiting for parent release marker"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::process::exit(77);
    }
    if mode == "tool" {
        let root = PathBuf::from(std::env::var_os("FGIT_HOST_TEST_WORKSPACE").unwrap());
        fs::write(root.join("src/input"), b"changed by a real process\n").unwrap();
        fs::write(root.join("generated/output"), b"declared output\n").unwrap();
        fs::remove_file(root.join("src/tool")).unwrap();
        std::process::exit(77);
    }
    let root = PathBuf::from(std::env::var_os("FGIT_HOST_TEST_ROOT").unwrap());
    let (_, _, manifest) = fixture(&root, None);
    let workspace_plan = plan(manifest);
    let obligations = ledger();
    let r = reserve(&obligations, &workspace_plan);
    if matches!(
        mode.as_str(),
        "output-unimported" | "importing-first" | "importing-third" | "imported"
    ) {
        let mut w = SparseWorkspace::materialize(
            workspace_plan,
            File::open(&root).unwrap(),
            path(b"crash"),
            r,
            &capability(),
            0,
            &|_| false,
        )
        .unwrap();
        fs::write(
            w.tool_directory().join("src/input"),
            b"changed by a real process\n",
        )
        .unwrap();
        fs::write(
            w.tool_directory().join("generated/output"),
            b"declared output\n",
        )
        .unwrap();
        fs::remove_file(w.tool_directory().join("src/tool")).unwrap();
        let window = match mode.as_str() {
            "output-unimported" => std::process::exit(77),
            "importing-first" => HostEpoch::Importing(0),
            "importing-third" => HostEpoch::Importing(2),
            _ => HostEpoch::Imported,
        };
        let _log = w.import(&capability(), 0, &|e| {
            if e == window {
                std::process::exit(77);
            }
            false
        });
        panic!("requested import window was not reached");
    }
    if matches!(
        mode.as_str(),
        "renamed-first-only" | "second-half-written" | "renamed-both" | "rename-chain"
    ) {
        let mut w = SparseWorkspace::materialize(
            workspace_plan,
            File::open(&root).unwrap(),
            path(b"crash"),
            r,
            &capability(),
            0,
            &|_| false,
        )
        .unwrap();
        let mut replace = |name: &[u8], version: u64| {
            w.write_file(
                &path(name),
                &versioned_body(version),
                FileMode::Regular,
                &capability(),
                0,
            )
            .unwrap();
        };
        replace(b"src/input", 1);
        if mode == "second-half-written" {
            // What a death inside the writer leaves: a synced prefix, not yet renamed.
            let partial = root.join("crash/generated/.fgit-cow-1-1");
            fs::write(partial, &versioned_body(1)[..16_384]).unwrap();
        }
        if matches!(mode.as_str(), "renamed-first-only" | "second-half-written") {
            std::process::exit(77);
        }
        replace(b"generated/output", 1);
        if mode == "renamed-both" {
            std::process::exit(77);
        }
        fs::write(root.join(".rename-chain-ready"), b"ready").unwrap();
        let start = Instant::now();
        let mut version = 2;
        while start.elapsed() < Duration::from_secs(25) {
            replace(b"src/input", version);
            replace(b"generated/output", version);
            version += 1;
        }
        panic!("the parent never killed this child");
    }
    let epoch = match mode.as_str() {
        "staging" => HostEpoch::Staging,
        "parents" => HostEpoch::CreatingParent(1),
        "writing" => HostEpoch::Writing(2),
        "syncing" => HostEpoch::SyncingParent(1),
        "visible" => HostEpoch::Visible,
        "durable" => HostEpoch::Durable,
        _ => panic!("unknown crash mode"),
    };
    let _workspace = SparseWorkspace::materialize(
        workspace_plan,
        File::open(&root).unwrap(),
        path(b"crash"),
        r,
        &capability(),
        0,
        &|e| {
            if e == epoch {
                std::process::exit(77);
            }
            false
        },
    )
    .unwrap();
    panic!("requested crash epoch was not reached");
}

#[test]
fn explicit_artifact_output_read_is_bounded_and_never_imports_or_follows_aliases() {
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let obligations = ledger();
    let workspace = create(&scratch, &obligations, plan(manifest), b"artifacts");
    let directory = workspace.tool_directory();
    fs::write(directory.join("result"), b"verified").unwrap();
    assert_eq!(
        workspace
            .read_artifact_output(&path(b"result"), 8, &|_| false)
            .unwrap()
            .unwrap()
            .0,
        b"verified",
    );
    assert!(matches!(
        workspace.read_artifact_output(&path(b"result"), 7, &|_| false),
        Err(HostRefusal::ResourceLimit)
    ));
    fs::write(directory.join("empty"), b"").unwrap();
    assert!(
        workspace
            .read_artifact_output(&path(b"empty"), 0, &|_| false)
            .unwrap()
            .unwrap()
            .0
            .is_empty()
    );
    assert!(
        workspace
            .read_artifact_output(&path(b"absent"), 8, &|_| false)
            .unwrap()
            .is_none()
    );
    assert!(
        workspace
            .read_artifact_output(&path(b".fgit-host-receipt"), 8192, &|_| false)
            .is_err()
    );
    symlink("result", directory.join("linked")).unwrap();
    assert!(
        workspace
            .read_artifact_output(&path(b"linked"), 8, &|_| false)
            .is_err()
    );
    fs::create_dir(directory.join("nested")).unwrap();
    fs::write(directory.join("nested/file"), b"safe").unwrap();
    symlink("nested", directory.join("alias")).unwrap();
    assert!(
        workspace
            .read_artifact_output(&path(b"alias/file"), 8, &|_| false)
            .is_err()
    );
    fs::hard_link(directory.join("result"), directory.join("hardlink")).unwrap();
    assert!(
        workspace
            .read_artifact_output(&path(b"hardlink"), 8, &|_| false)
            .is_err()
    );
    assert!(
        workspace
            .read_artifact_output(&path(b"result"), 8, &|_| false)
            .is_err()
    );
    let _ = workspace.close().unwrap();
    quiescent(obligations);
    assert!(!scratch.0.join("artifacts").exists());
}

#[test]
fn cancellation_during_artifact_read_releases_only_through_explicit_close() {
    use std::cell::Cell;
    let scratch = Scratch::new();
    let (_, _, manifest) = fixture(&scratch.0, None);
    let obligations = ledger();
    let workspace = create(&scratch, &obligations, plan(manifest), b"cancel-artifact");
    fs::write(workspace.tool_directory().join("large"), vec![b'x'; 32768]).unwrap();
    let checkpoints = Cell::new(0);
    let result = workspace.read_artifact_output(&path(b"large"), 32768, &|_| {
        let previous = checkpoints.get();
        checkpoints.set(previous + 1);
        previous >= 3
    });
    assert!(matches!(result, Err(HostRefusal::Cancelled(_))));
    assert!(checkpoints.get() >= 4);
    assert!(workspace.tool_directory().join("large").exists());
    let _ = workspace.close().unwrap();
    quiescent(obligations);
    assert!(!scratch.0.join("cancel-artifact").exists());
}
