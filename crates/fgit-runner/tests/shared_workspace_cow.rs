#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! Integration tests for TreeFS shared host materialization (`ReflinkOrHardlink`
//! and `RequireHardlink`), copy-on-write on first write, physical host byte
//! deduplication, and adversarial symlink / hardlink / tamper isolation.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{GitHashAlgorithm, GitObjectKind, GitOid, NativeObjectIdentity, Sha1, Sha256};
use fgit_git_object::ParseLimits;
use fgit_resource::{
    LeakDisposition, ObligationLedger, RegionCloseOutcome, RegionId, ResourceVector,
    TerminalEvidence,
};
use fgit_runner::sparse_workspace::{
    HostClosed, HostRefusal, SharedInputCache, SharedInputCacheClosed, SharedInputCachePlan,
    SharedInputPolicy, SparseWorkspace, SparseWorkspacePlan, SymlinkInputPolicy,
    measure_physical_host_footprint,
};
use fgit_treefs::{
    BaseView, EntryClass, FileMode, ObjectSource, ObjectSourceError, PathPolicy, ReadGrant,
    SparseLimits, SparseManifest, TreeCapability, TreeEditIntent, TreePath, WorkspaceId,
};
use fgit_types::{CodecVersion, DigestAlgorithmId, DigestBytes, RepositoryCommitId, RepositoryId};

const BLOB_BYTES: usize = 64 * 1024;
const LIMITS: SparseLimits = SparseLimits {
    max_entries: 64,
    max_entry_bytes: 256 * 1024,
    max_payload_bytes: 1024 * 1024,
};
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-shared-cow-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn parent(&self) -> File {
        File::open(&self.0).unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove only this test's private directory");
    }
}

struct Source(BTreeMap<Vec<u8>, (GitObjectKind, Vec<u8>)>);
impl Source {
    fn put<A: GitHashAlgorithm>(&mut self, kind: GitObjectKind, body: Vec<u8>) -> GitOid<A> {
        let oid = GitOid::<A>::of_object(kind, &body);
        self.0.insert(oid.digest_bytes().to_vec(), (kind, body));
        oid
    }
}
impl<A: GitHashAlgorithm> ObjectSource<A> for Source {
    fn read_object(
        &self,
        oid: &GitOid<A>,
        kind: GitObjectKind,
        _: &ReadGrant,
    ) -> Result<Vec<u8>, ObjectSourceError> {
        let (actual_kind, body) =
            self.0
                .get(oid.digest_bytes())
                .ok_or_else(|| ObjectSourceError::NotFound {
                    oid_hex: hex(oid.digest_bytes()),
                })?;
        if *actual_kind != kind {
            return Err(ObjectSourceError::Refused {
                reason: "fixture object kind".into(),
            });
        }
        Ok(body.clone())
    }
}

struct TreeFixture<A: GitHashAlgorithm> {
    source: Source,
    base: BaseView<A>,
    large_body: Vec<u8>,
    config_body: Vec<u8>,
}

impl<A: GitHashAlgorithm> TreeFixture<A> {
    fn new(seed: u8, with_symlink: bool) -> Self {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ u64::from(seed);
        let large_body: Vec<u8> = (0..BLOB_BYTES)
            .map(|_| {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect();
        let config_body = b"version=1\nmode=initial\n".to_vec();
        let mut source = Source(BTreeMap::new());
        let large_oid = source.put::<A>(GitObjectKind::Blob, large_body.clone());
        let config_oid = source.put::<A>(GitObjectKind::Blob, config_body.clone());

        // Nested subdir: sub/data.bin
        let mut sub_tree = Vec::new();
        sub_tree.extend_from_slice(b"100644 data.bin\0");
        sub_tree.extend_from_slice(large_oid.digest_bytes());
        let sub_oid = source.put::<A>(GitObjectKind::Tree, sub_tree);

        // Root entries in strict Git tree sort order:
        // a_readonly.bin (100644), config.txt (100644), [link.txt (120000)],
        // run.sh (100755, same bytes as a_readonly.bin), sub (040000)
        let mut root_tree = Vec::new();
        root_tree.extend_from_slice(b"100644 a_readonly.bin\0");
        root_tree.extend_from_slice(large_oid.digest_bytes());
        root_tree.extend_from_slice(b"100644 config.txt\0");
        root_tree.extend_from_slice(config_oid.digest_bytes());
        if with_symlink {
            let link_oid = source.put::<A>(GitObjectKind::Blob, b"config.txt".to_vec());
            root_tree.extend_from_slice(b"120000 link.txt\0");
            root_tree.extend_from_slice(link_oid.digest_bytes());
        }
        root_tree.extend_from_slice(b"100755 run.sh\0");
        root_tree.extend_from_slice(large_oid.digest_bytes());
        root_tree.extend_from_slice(b"40000 sub\0");
        root_tree.extend_from_slice(sub_oid.digest_bytes());

        let tree_oid = source.put::<A>(GitObjectKind::Tree, root_tree);
        let commit_body = format!(
            "tree {}\nauthor Test <test@example.invalid> 1 +0000\ncommitter Test <test@example.invalid> 1 +0000\n\nTreeFS shared host COW fixture\n",
            hex(tree_oid.digest_bytes())
        );
        let commit_oid = source.put::<A>(GitObjectKind::Commit, commit_body.into_bytes());
        let rcr = RepositoryCommitId::from_digest(
            DigestAlgorithmId::try_new(0x8001).unwrap(),
            CodecVersion::new(1, 0),
            DigestBytes::try_new(&[seed; 32]).unwrap(),
        );
        Self {
            source,
            base: BaseView::new(
                RepositoryId::from_bytes([seed; 16]),
                rcr,
                commit_oid,
                tree_oid,
                ParseLimits {
                    tree_reference_bytes: A::DIGEST_LEN,
                    ..ParseLimits::default()
                },
                PathPolicy::default(),
            ),
            large_body,
            config_body,
        }
    }

    fn plan(
        &self,
        workspace: u8,
        outputs: Vec<TreePath>,
        symlink_policy: SymlinkInputPolicy,
        with_symlink: bool,
    ) -> (SparseWorkspacePlan<A>, TreeCapability) {
        let mut reads = vec![
            path(b"a_readonly.bin"),
            path(b"config.txt"),
            path(b"run.sh"),
            path(b"sub"),
            path(b"sub/data.bin"),
        ];
        if with_symlink {
            reads.push(path(b"link.txt"));
        }
        for output in &outputs {
            if !reads.contains(output) {
                reads.push(output.clone());
            }
        }
        let mut capability = TreeCapability::new(
            WorkspaceId::from_bytes([workspace; 16]),
            self.base.repository_id(),
            reads,
            outputs.clone(),
        );
        let manifest = Arc::new(
            SparseManifest::build(&self.base, &self.source, &mut capability, 0, LIMITS).unwrap(),
        );
        let plan = SparseWorkspacePlan::new_with_symlink_policy(
            manifest,
            outputs,
            &capability,
            0,
            LIMITS,
            symlink_policy,
        )
        .unwrap();
        (plan, capability)
    }

    fn input_payload_bytes(&self) -> u64 {
        (self.large_body.len() * 3 + self.config_body.len()) as u64
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn path(bytes: &[u8]) -> TreePath {
    TreePath::parse_default(bytes).unwrap()
}
fn ledger(budget: ResourceVector) -> ObligationLedger {
    ObligationLedger::root(RegionId::new(1), LeakDisposition::RecordAndContinue, budget)
}
fn quiescent(ledger: ObligationLedger) {
    assert!(ledger.snapshot().is_conserved());
    assert!(matches!(ledger.close(), RegionCloseOutcome::Quiescent(_)));
}

fn open_cache<A: GitHashAlgorithm>(
    plan: &SparseWorkspacePlan<A>,
    scratch: &Scratch,
    policy: SharedInputPolicy,
) -> (SharedInputCache, ObligationLedger) {
    let cache_plan = SharedInputCachePlan::for_workspace(plan, policy);
    let cache_ledger = ledger(cache_plan.budget());
    let reservation = cache_ledger
        .reserve(
            cache_plan.reservation(),
            cache_ledger.grant(cache_plan.budget()).unwrap(),
        )
        .unwrap();
    let cache =
        SharedInputCache::create(cache_plan, scratch.parent(), reservation, &|| false).unwrap();
    (cache, cache_ledger)
}

fn close_cache(cache: SharedInputCache, cache_ledger: ObligationLedger) -> SharedInputCacheClosed {
    let TerminalEvidence::Acknowledged(receipt, _) = cache.close().unwrap().into_evidence() else {
        panic!("shared input cache must settle through close");
    };
    quiescent(cache_ledger);
    receipt
}

fn materialize<A: GitHashAlgorithm>(
    plan: SparseWorkspacePlan<A>,
    scratch: &Scratch,
    slot: &str,
    capability: &TreeCapability,
    cache: &mut SharedInputCache,
) -> (SparseWorkspace<A>, ObligationLedger) {
    let ws_ledger = ledger(plan.budget());
    let reservation = ws_ledger
        .reserve(plan.reservation(), ws_ledger.grant(plan.budget()).unwrap())
        .unwrap();
    let ws = SparseWorkspace::materialize_with_cache(
        plan,
        scratch.parent(),
        path(slot.as_bytes()),
        reservation,
        capability,
        0,
        &|_| false,
        cache,
    )
    .unwrap();
    (ws, ws_ledger)
}

fn close_workspace<A: GitHashAlgorithm>(
    workspace: SparseWorkspace<A>,
    ws_ledger: ObligationLedger,
) -> HostClosed {
    let TerminalEvidence::Acknowledged(receipt, _) = workspace.close().unwrap().into_evidence()
    else {
        panic!("workspace lease must settle through close");
    };
    quiescent(ws_ledger);
    receipt
}

fn run_cow_isolation<A: GitHashAlgorithm>(policy: SharedInputPolicy) {
    let scratch = Scratch::new();
    let fixture = TreeFixture::<A>::new(11, false);
    let outputs = vec![path(b"config.txt"), path(b"out.txt")];
    let (plan0, _cap0) = fixture.plan(1, outputs.clone(), SymlinkInputPolicy::Refuse, false);
    let (mut cache, cache_ledger) = open_cache(&plan0, &scratch, policy);

    let mut workspaces = Vec::new();
    let mut caps = Vec::new();
    let mut slot_names = Vec::new();
    for i in 0..8_u8 {
        let (plan, cap) = fixture.plan(i + 1, outputs.clone(), SymlinkInputPolicy::Refuse, false);
        let slot = format!("ws-{i}");
        let (ws, ws_ledger) = materialize(plan, &scratch, &slot, &cap, &mut cache);
        workspaces.push((ws, ws_ledger));
        caps.push(cap);
        slot_names.push(slot);
    }

    let cas_inodes = cache.cas_inodes();
    assert_eq!(
        cas_inodes.len(),
        3,
        "regular large blob, executable large blob, and config blob must occupy 3 distinct CAS inodes"
    );

    // Measure physical footprint across all 8 live workspaces + CAS before edits.
    let mut names: Vec<&[u8]> = slot_names.iter().map(String::as_bytes).collect();
    let cas_name = cache.cas_dir_name().unwrap().to_owned();
    names.push(cas_name.as_bytes());
    let before = measure_physical_host_footprint(&scratch.parent(), &names, 1024).unwrap();
    if cache.stats().hardlink_fallback_active {
        // 3 unique CAS inodes + 8 workspace marker files = 11 unique file inodes
        assert_eq!(before.unique_file_inodes, 11);
        assert!(
            before.unique_file_allocated_bytes < fixture.input_payload_bytes() * 2,
            "8 hardlinked workspaces must share physical file bytes: {before:?}"
        );
    }

    // Workspace 0 edits config.txt via write_file (COW) and writes a new out.txt.
    workspaces[0]
        .0
        .write_file(
            &path(b"config.txt"),
            b"version=2\nowner=ws0\n",
            FileMode::Regular,
            &caps[0],
            0,
        )
        .unwrap();
    workspaces[0]
        .0
        .write_file(
            &path(b"out.txt"),
            b"generated-by-ws0\n",
            FileMode::Executable,
            &caps[0],
            0,
        )
        .unwrap();

    // Workspace 1 detaches config.txt via copy_up_for_write, then mutates it in-place.
    let detached = workspaces[1]
        .0
        .copy_up_for_write(&path(b"config.txt"), &caps[1], 0)
        .unwrap();
    if cache.stats().hardlink_fallback_active {
        assert!(detached);
        assert!(
            !workspaces[1]
                .0
                .copy_up_for_write(&path(b"config.txt"), &caps[1], 0)
                .unwrap(),
            "second copy-up on an already private file must be a no-op"
        );
    }
    let ws1_config = scratch.0.join("ws-1").join("config.txt");
    let ws1_meta = fs::metadata(&ws1_config).unwrap();
    assert_eq!(ws1_meta.nlink(), 1);
    assert!(!cas_inodes.contains(&(ws1_meta.dev(), ws1_meta.ino())));
    fs::write(&ws1_config, b"version=2\nowner=ws1\n").unwrap();

    // Verify zero cross-workspace leakage: ws-2..ws-7 and CAS remain byte-identical!
    assert_eq!(cache.verify_cas_integrity().unwrap(), 3);
    for i in 2..8 {
        let dir = scratch.0.join(format!("ws-{i}"));
        assert_eq!(
            fs::read(dir.join("config.txt")).unwrap(),
            fixture.config_body
        );
        assert_eq!(
            fs::read(dir.join("a_readonly.bin")).unwrap(),
            fixture.large_body
        );
        assert_eq!(fs::read(dir.join("run.sh")).unwrap(), fixture.large_body);
        assert_eq!(
            fs::read(dir.join("sub/data.bin")).unwrap(),
            fixture.large_body
        );
        assert_eq!(
            fs::metadata(dir.join("run.sh")).unwrap().mode() & 0o100,
            0o100
        );
        assert_eq!(
            fs::metadata(dir.join("a_readonly.bin")).unwrap().mode() & 0o100,
            0
        );
        if cache.stats().hardlink_fallback_active {
            assert_eq!(
                fs::metadata(dir.join("a_readonly.bin")).unwrap().mode() & 0o222,
                0
            );
            assert_eq!(fs::metadata(dir.join("run.sh")).unwrap().mode() & 0o222, 0);
        }
    }

    // Import emits exact isolated edits per workspace.
    let log0 = workspaces[0].0.import(&caps[0], 0, &|_| false).unwrap();
    assert_eq!(
        log0.intents(),
        &[
            TreeEditIntent::Write {
                path: path(b"config.txt"),
                content: b"version=2\nowner=ws0\n".to_vec(),
                mode: FileMode::Regular,
                entry_class: EntryClass::Content,
            },
            TreeEditIntent::Write {
                path: path(b"out.txt"),
                content: b"generated-by-ws0\n".to_vec(),
                mode: FileMode::Executable,
                entry_class: EntryClass::Content,
            },
        ]
    );
    let log1 = workspaces[1].0.import(&caps[1], 0, &|_| false).unwrap();
    assert_eq!(
        log1.intents(),
        &[TreeEditIntent::Write {
            path: path(b"config.txt"),
            content: b"version=2\nowner=ws1\n".to_vec(),
            mode: FileMode::Regular,
            entry_class: EntryClass::Content,
        }]
    );
    let log2 = workspaces[2].0.import(&caps[2], 0, &|_| false).unwrap();
    assert!(log2.is_empty());

    // Settle all workspaces and cache cleanly; check accounting invariants.
    let expected_payload = fixture.input_payload_bytes();
    for (idx, (ws, ws_ledger)) in workspaces.into_iter().enumerate() {
        let receipt = close_workspace(ws, ws_ledger);
        assert_eq!(
            receipt.copied_bytes + receipt.shared_host_bytes,
            expected_payload,
            "workspace {idx} byte conservation must hold after copy-up"
        );
        if cache.stats().hardlink_fallback_active {
            if idx < 2 {
                assert_eq!(receipt.copy_up_operations, 1);
                assert!(receipt.copy_up_bytes > 0);
            } else {
                assert_eq!(receipt.copy_up_operations, 0);
                assert_eq!(receipt.copy_up_bytes, 0);
            }
        }
    }
    let cache_receipt = close_cache(cache, cache_ledger);
    assert!(!scratch.0.join(&cas_name).exists());
    assert_eq!(cache_receipt.stats.resident_entries, 0);
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);
}

#[test]
fn hardlink_and_cow_isolation_holds_for_sha1_and_sha256() {
    run_cow_isolation::<Sha1>(SharedInputPolicy::RequireHardlink);
    run_cow_isolation::<Sha256>(SharedInputPolicy::RequireHardlink);
    run_cow_isolation::<Sha1>(SharedInputPolicy::ReflinkOrHardlink);
    run_cow_isolation::<Sha256>(SharedInputPolicy::ReflinkOrHardlink);
}

#[test]
fn copy_up_declared_outputs_detaches_only_writable_targets() {
    let scratch = Scratch::new();
    let fixture = TreeFixture::<Sha256>::new(21, false);
    let outputs = vec![path(b"config.txt")];
    let (plan, cap) = fixture.plan(1, outputs, SymlinkInputPolicy::Refuse, false);
    let (mut cache, cache_ledger) = open_cache(&plan, &scratch, SharedInputPolicy::RequireHardlink);
    let (mut ws, ws_ledger) = materialize(plan, &scratch, "ws-0", &cap, &mut cache);

    assert_eq!(ws.shared_hardlink_count(), 4);
    let copied = ws.copy_up_declared_outputs(&cap, 0).unwrap();
    assert_eq!(copied, 1);
    assert_eq!(ws.shared_hardlink_count(), 3);
    assert_eq!(ws.copy_up_operations(), 1);
    assert_eq!(ws.copy_up_bytes(), fixture.config_body.len() as u64);

    let ws_dir = scratch.0.join("ws-0");
    assert_eq!(fs::metadata(ws_dir.join("config.txt")).unwrap().nlink(), 1);
    assert_eq!(
        fs::metadata(ws_dir.join("config.txt")).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(ws_dir.join("a_readonly.bin")).unwrap().nlink(),
        3
    );
    assert_eq!(
        fs::metadata(ws_dir.join("a_readonly.bin")).unwrap().mode() & 0o777,
        0o400
    );

    // An external tool writing to config.txt now succeeds without touching CAS.
    fs::write(ws_dir.join("config.txt"), b"tool-updated\n").unwrap();
    let log = ws.import(&cap, 0, &|_| false).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(cache.verify_cas_integrity().unwrap(), 3);

    close_workspace(ws, ws_ledger);
    close_cache(cache, cache_ledger);
}

#[test]
fn adversarial_symlink_hardlink_alias_and_tamper_attacks_refused_with_permitted_twins() {
    let scratch = Scratch::new();
    let fixture = TreeFixture::<Sha256>::new(33, false);
    let outputs = vec![path(b"config.txt"), path(b"out.txt")];
    let (base_plan, _) = fixture.plan(1, outputs.clone(), SymlinkInputPolicy::Refuse, false);
    let (mut cache, cache_ledger) =
        open_cache(&base_plan, &scratch, SharedInputPolicy::RequireHardlink);

    // 1. Undeclared write refusal vs declared write permitted twin.
    {
        let (plan, cap) = fixture.plan(1, outputs.clone(), SymlinkInputPolicy::Refuse, false);
        let (mut ws, ws_ledger) = materialize(plan, &scratch, "adv-undeclared", &cap, &mut cache);
        assert_eq!(
            ws.write_file(
                &path(b"a_readonly.bin"),
                b"forbidden",
                FileMode::Regular,
                &cap,
                0
            ),
            Err(HostRefusal::UndeclaredChange(path(b"a_readonly.bin")))
        );
        assert_eq!(
            ws.copy_up_for_write(&path(b"a_readonly.bin"), &cap, 0),
            Err(HostRefusal::UndeclaredChange(path(b"a_readonly.bin")))
        );
        // Permitted twin: writing a declared output succeeds.
        ws.write_file(&path(b"out.txt"), b"permitted", FileMode::Regular, &cap, 0)
            .unwrap();
        assert_eq!(ws.import(&cap, 0, &|_| false).unwrap().len(), 1);
        close_workspace(ws, ws_ledger);
    }

    // 2. Symlink at declared output pointing to shared input inode vs private file twin.
    {
        let (plan, cap) = fixture.plan(2, outputs.clone(), SymlinkInputPolicy::Refuse, false);
        let (mut ws, ws_ledger) = materialize(plan, &scratch, "adv-symlink", &cap, &mut cache);
        let out_host = scratch.0.join("adv-symlink").join("out.txt");
        symlink("a_readonly.bin", &out_host).unwrap();
        assert!(
            ws.write_file(&path(b"out.txt"), b"x", FileMode::Regular, &cap, 0)
                .is_err()
        );
        assert!(
            ws.read_artifact_output(&path(b"out.txt"), 1024, &|_| false)
                .is_err()
        );
        assert!(ws.import(&cap, 0, &|_| false).is_err());
        // Permitted twin: replace symlink with ordinary private file.
        fs::remove_file(&out_host).unwrap();
        fs::write(&out_host, b"ordinary").unwrap();
        assert_eq!(ws.import(&cap, 0, &|_| false).unwrap().len(), 1);
        close_workspace(ws, ws_ledger);
    }

    // 3. Hardlink alias from shared input inode to declared output vs private copy twin.
    {
        let (plan, cap) = fixture.plan(3, outputs.clone(), SymlinkInputPolicy::Refuse, false);
        let (mut ws, ws_ledger) =
            materialize(plan, &scratch, "adv-hardlink-shared", &cap, &mut cache);
        let ws_dir = scratch.0.join("adv-hardlink-shared");
        let out_host = ws_dir.join("out.txt");
        fs::hard_link(ws_dir.join("a_readonly.bin"), &out_host).unwrap();
        assert_eq!(
            ws.write_file(&path(b"out.txt"), b"overwrite", FileMode::Regular, &cap, 0),
            Err(HostRefusal::AliasedEntry(path(b"out.txt")))
        );
        assert_eq!(
            ws.read_artifact_output(&path(b"out.txt"), BLOB_BYTES, &|_| false),
            Err(HostRefusal::AliasedEntry(path(b"out.txt")))
        );
        assert_eq!(
            ws.import(&cap, 0, &|_| false),
            Err(HostRefusal::AliasedEntry(path(b"out.txt")))
        );
        // Permitted twin: remove hardlink alias and write private file.
        fs::remove_file(&out_host).unwrap();
        fs::write(&out_host, b"private-copy").unwrap();
        assert_eq!(ws.import(&cap, 0, &|_| false).unwrap().len(), 1);
        close_workspace(ws, ws_ledger);
    }

    // 4. Hardlink alias to external file outside workspace vs private file twin.
    {
        let external = scratch.0.join(".external-secret");
        fs::write(&external, b"outside-workspace").unwrap();
        let (plan, cap) = fixture.plan(4, outputs.clone(), SymlinkInputPolicy::Refuse, false);
        let (mut ws, ws_ledger) = materialize(plan, &scratch, "adv-hardlink-ext", &cap, &mut cache);
        let out_host = scratch.0.join("adv-hardlink-ext").join("out.txt");
        fs::hard_link(&external, &out_host).unwrap();
        assert_eq!(
            ws.import(&cap, 0, &|_| false),
            Err(HostRefusal::UnsupportedEntry(path(b"out.txt")))
        );
        // Permitted twin: private file.
        fs::remove_file(&out_host).unwrap();
        fs::write(&out_host, b"inside-workspace").unwrap();
        assert_eq!(ws.import(&cap, 0, &|_| false).unwrap().len(), 1);
        close_workspace(ws, ws_ledger);
        fs::remove_file(&external).unwrap();
    }

    // 5. Same-UID rogue chmod +w and in-place mutation of shared inode is detected.
    {
        let (plan_a, cap_a) = fixture.plan(5, outputs.clone(), SymlinkInputPolicy::Refuse, false);
        let (plan_b, cap_b) = fixture.plan(6, outputs, SymlinkInputPolicy::Refuse, false);
        let (ws_a, ledger_a) = materialize(plan_a, &scratch, "adv-tamper-a", &cap_a, &mut cache);
        let (mut ws_b, ledger_b) =
            materialize(plan_b, &scratch, "adv-tamper-b", &cap_b, &mut cache);
        // Permitted twin BEFORE tampering: both workspaces verify cleanly.
        ws_a.verify_opaque_inputs(&|_| false).unwrap();
        ws_b.verify_opaque_inputs(&|_| false).unwrap();

        let target = scratch.0.join("adv-tamper-a").join("a_readonly.bin");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let mut tampered = fixture.large_body.clone();
        tampered[0] ^= 0xff;
        fs::write(&target, &tampered).unwrap();
        // Even if the attacker restores 0400 mode afterwards, integrity fails closed!
        fs::set_permissions(&target, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            ws_a.verify_opaque_inputs(&|_| false),
            Err(HostRefusal::SharedInputCorrupt)
        );
        assert_eq!(
            ws_b.import(&cap_b, 0, &|_| false),
            Err(HostRefusal::SharedInputCorrupt)
        );
        assert_eq!(
            cache.verify_cas_integrity(),
            Err(HostRefusal::SharedInputCorrupt)
        );
        close_workspace(ws_a, ledger_a);
        close_workspace(ws_b, ledger_b);
    }

    close_cache(cache, cache_ledger);
}

#[test]
fn selected_file_link_copies_remain_private_under_reflink_or_hardlink() {
    let scratch = Scratch::new();
    let fixture = TreeFixture::<Sha256>::new(44, true);
    let outputs = vec![path(b"out.txt")];
    let (plan, cap) = fixture.plan(1, outputs, SymlinkInputPolicy::SelectedFileCopies, true);
    let (mut cache, cache_ledger) =
        open_cache(&plan, &scratch, SharedInputPolicy::ReflinkOrHardlink);
    let (mut ws, ws_ledger) = materialize(plan, &scratch, "ws-symlinks", &cap, &mut cache);

    let dir = scratch.0.join("ws-symlinks");
    // Projected symlink copy and its target stay private (st_nlink == 1) so
    // FileLinkCopies::verify passes, while unprotected inputs share CAS hardlinks.
    assert_eq!(fs::metadata(dir.join("link.txt")).unwrap().nlink(), 1);
    assert_eq!(fs::metadata(dir.join("config.txt")).unwrap().nlink(), 1);
    if cache.stats().hardlink_fallback_active {
        assert!(fs::metadata(dir.join("a_readonly.bin")).unwrap().nlink() >= 2);
        assert!(fs::metadata(dir.join("run.sh")).unwrap().nlink() >= 2);
    }
    ws.verify_opaque_inputs(&|_| false).unwrap();
    ws.write_file(&path(b"out.txt"), b"ok", FileMode::Regular, &cap, 0)
        .unwrap();
    assert_eq!(ws.import(&cap, 0, &|_| false).unwrap().len(), 1);

    let mut seen = BTreeSet::new();
    seen.insert(OsStr::from_bytes(b"ws-symlinks"));
    assert_eq!(seen.len(), 1);

    close_workspace(ws, ws_ledger);
    close_cache(cache, cache_ledger);
}
