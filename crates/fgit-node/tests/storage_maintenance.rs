#![forbid(unsafe_code)]
//! End-to-end integration tests for authenticated GC/retention, RaptorQ
//! microsegment protection and authority-governed scrub/repair, compaction,
//! crash/cancel convergence, and measured storage amplification
//! (frankengit-root-doctrine-x2mv.4.10).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::source_retrieval::integrity::scrub::ScrubQuery;
use fgit_node::storage_maintenance::{
    NodeCompactionOptions, NodeGcOptions, NodeRepairOptions, RaptorProtectOptions, StagingLease,
    StorageMaintenanceRefusal,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode, StoredObject};
use fgit_repair::gc::GcRefusal;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};
use fgit_wire::visibility::RefVisibility;

const OWNER: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x61; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x62; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-maint-{label}-{}-{}",
            std::process::id(),
            NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp scratch");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_node(root: &Path, name: &str, format: GitHashAlgorithm) -> (OneNode, NodeConfig) {
    let config = NodeConfig::new(root.join(name), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config.clone()).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    (node, config)
}

fn reopen_node(config: &NodeConfig) -> OneNode {
    let mut node = OneNode::open_existing(config.clone()).expect("reopen OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    node
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    header_name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{header_name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk length");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("obj dir");
    fs::write(
        git_dir.join("objects").join(&hex[..2]).join(&hex[2..]),
        encoded,
    )
    .expect("loose object");
    id
}

fn write_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    mut entries: Vec<(&'static str, String, GitOid)>,
) -> GitOid {
    entries.sort_by(|l, r| l.1.as_bytes().cmp(r.1.as_bytes()));
    let mut body = Vec::new();
    for (mode, name, oid) in entries {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &body)
}

fn write_commit(
    git_dir: &Path,
    format: GitHashAlgorithm,
    tree: GitOid,
    parents: &[GitOid],
    message: &str,
    ts: u64,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        body.push_str(&format!("parent {parent}\n"));
    }
    body.push_str(&format!(
        "author Fixture <fixture@example.invalid> {ts} +0000\n\
         committer Fixture <fixture@example.invalid> {ts} +0000\n\n{message}\n"
    ));
    write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    )
}

fn init_bare_git_dir(git_dir: &Path, format: GitHashAlgorithm) {
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        git_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("config");
}

fn seed_node(node: &OneNode, git_dir: &Path, key: &[u8]) {
    let res = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            git_dir,
            OWNER,
            key,
        ))
        .expect("import loose git directory");
    assert!(
        res.commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
}

fn snapshot_refs_and_objects(
    node: &OneNode,
) -> (BTreeMap<RefName, GitOid>, BTreeMap<GitOid, Vec<u8>>) {
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission())
        .expect("materialize");
    let refs = materialized.snapshot().refs.clone();
    let mut objects = BTreeMap::new();
    for &oid in materialized.selected_closure().closure().objects() {
        let obj = node.read_git_object(oid).expect("read admitted object");
        objects.insert(oid, obj.payload().to_vec());
    }
    (refs, objects)
}

fn place_unreferenced_orphan(
    node: &OneNode,
    object_type: fgit_git_object::ObjectType,
    body: &[u8],
) -> GitOid {
    // Place an unreferenced physical object directly into fabric (simulating a
    // CAS loser or interrupted placement whose bytes landed before refusal).
    match node
        .put_git_object(object_type, body.to_vec())
        .expect("put unreferenced orphan")
    {
        StoredObject::Created(oid) | StoredObject::AlreadyPresent(oid) => oid,
    }
}

#[test]
fn gc_frees_unreachable_bytes_and_preserves_roots_holds_grace_and_concurrent_push() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc");
        let (node, config) = open_node(&scratch.0, "node", format);

        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);
        let b_live = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"live\n");
        let t_live = write_tree(
            &git_dir,
            format,
            vec![("100644", "live.txt".to_owned(), b_live)],
        );
        let c_live = write_commit(&git_dir, format, t_live, &[], "live commit", 10);
        fs::write(git_dir.join("refs/heads/main"), format!("{c_live}\n")).expect("main ref");
        seed_node(&node, &git_dir, b"gc-seed");
        let pre_gc_snapshot = snapshot_refs_and_objects(&node);

        // Plant 3 unreferenced physical objects:
        // 1. garbage_blob: genuinely unreachable -> must be deleted on --apply
        // 2. held_blob: explicitly held by operator -> must survive
        // 3. raced_blob/tree/commit: initially unreferenced, then committed by a
        //    CONCURRENT PUSH right before GC revalidates -> MUST SURVIVE!
        let garbage_blob =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, &vec![b'G'; 4096]);
        let held_blob =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, &vec![b'H'; 2048]);

        let raced_git = scratch.0.join("raced-git");
        init_bare_git_dir(&raced_git, format);
        let b_raced = write_loose_object(
            &raced_git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"raced-concurrent-push-content\n",
        );
        let t_raced = write_tree(
            &raced_git,
            format,
            vec![("100644", "raced.txt".to_owned(), b_raced)],
        );
        let c_raced = write_commit(&raced_git, format, t_raced, &[], "raced commit", 20);
        fs::write(raced_git.join("refs/heads/raced"), format!("{c_raced}\n")).expect("raced ref");
        // Pre-place b_raced in objects/ before GC marks it as unreferenced!
        let _ = place_unreferenced_orphan(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"raced-concurrent-push-content\n",
        );

        // Plant abandoned quarantine/staging files + superseded packs + old derived index generations.
        let staging_dir = node
            .local_object_file_path(b_live)
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("staging");
        fs::create_dir_all(&staging_dir).expect("staging dir");
        let stale_stage = staging_dir.join("abandoned-crash.stage");
        fs::write(&stale_stage, vec![0xAA; 1024]).expect("stale stage");
        let stale_bundle_dir = staging_dir.join(".fg-bundle-incremental-deadbeef");
        fs::create_dir_all(&stale_bundle_dir).expect("stale bundle dir");
        fs::write(stale_bundle_dir.join("pack.tmp"), vec![0xBB; 1536]).expect("stale pack");

        let storage_root = node.storage_root().to_path_buf();
        let superseded_packs = storage_root.join("received-packs");
        fs::create_dir_all(&superseded_packs).expect("received-packs");
        fs::write(
            superseded_packs.join("old-pack-0001.pack"),
            vec![0xCC; 2048],
        )
        .expect("superseded pack");
        let old_indexes = storage_root.join("derived-index-generations");
        fs::create_dir_all(&old_indexes).expect("old indexes");
        fs::write(old_indexes.join("gen-0001.idx"), vec![0xDD; 512]).expect("old index");

        // 1. Derived-index accelerator disagreement MUST fail closed before deleting anything!
        let accel_err = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    injected_accelerator_disagreement: Some((b_live, false)),
                    ..NodeGcOptions::default()
                },
            ))
            .expect_err("accelerator disagreement must refuse entire GC page");
        assert!(matches!(
            accel_err,
            StorageMaintenanceRefusal::Gc(GcRefusal::AcceleratorDisagrees { .. })
        ));
        assert!(node.local_object_file_path(garbage_blob).exists());

        // 2. Dry-run (default apply=false) reports reclaimable bytes without deleting anything.
        let dry = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect("dry run gc");
        assert!(!dry.apply);
        assert_eq!(dry.total_freed_bytes, 0);
        assert!(dry.total_reclaimable_bytes >= 4096 + 1024 + 1536 + 2048 + 512);
        assert!(node.local_object_file_path(garbage_blob).exists());
        assert!(stale_stage.exists());

        // 3. Active grace window (grace_generations = 1) tombstones unreachable objects without deleting.
        let graced = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 1,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("grace gc");
        assert!(graced.tombstoned_in_grace >= 1);
        assert_eq!(graced.physically_deleted_objects, 0);
        assert!(node.local_object_file_path(garbage_blob).exists());

        // 4. REAL CONCURRENT PUSH RACE + HOLD TEST:
        //    Right before GC revalidates its first marked candidate, commit `raced_git`
        //    (referencing `b_raced`) into the live node (`H1 -> H2`)!
        //    GC MUST fail closed on the moved authority root rather than continuing to
        //    sweep under H1's stale mark set, and `b_raced` + `held_blob` MUST survive!
        let mut holds = BTreeSet::new();
        holds.insert(held_blob);
        let raced_err = node
            .runtime()
            .block_on(node.run_gc_with_revalidation_hook_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 0,
                    held_objects: holds.clone(),
                    ..NodeGcOptions::default()
                },
                Some(|| {
                    seed_node(&node, &raced_git, b"concurrent-push-during-gc");
                }),
                &mut || true,
            ))
            .expect_err("mid-GC concurrent push must refuse stale-epoch sweep fail-closed");
        assert!(
            matches!(
                raced_err,
                StorageMaintenanceRefusal::Gc(GcRefusal::RootRevalidation(
                    fgit_object_fabric::fabric::StoreRefusal::RetentionRevalidationFailed
                ))
            ),
            "expected RootRevalidation(RetentionRevalidationFailed), got {raced_err:?}"
        );
        assert!(
            node.read_git_object(b_raced).is_ok(),
            "object referenced by concurrent push MUST survive stale-epoch GC refusal!"
        );
        assert!(
            node.local_object_file_path(held_blob).exists(),
            "explicitly held object must survive raced GC pass"
        );

        // 5. Re-running GC at the fresh authority head H2 converges cleanly:
        //    retains `b_raced` + `held_blob` + all live objects, and physically
        //    reclaims unreachable orphans + abandoned staging + superseded caches!
        let garbage_blob_2 =
            place_unreferenced_orphan(&node, fgit_git_object::ObjectType::Blob, &vec![b'Q'; 4096]);
        let applied = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 0,
                    held_objects: holds,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("retry gc at fresh authority head succeeds");

        assert!(applied.retention_root_published);
        assert!(applied.physically_deleted_objects >= 1);
        assert!(applied.total_freed_bytes >= 4096);
        assert!(
            !node.local_object_file_path(garbage_blob).exists()
                && !node.local_object_file_path(garbage_blob_2).exists(),
            "unreachable garbage objects must be physically deleted"
        );
        assert!(
            node.local_object_file_path(held_blob).exists(),
            "explicitly held object must survive GC"
        );
        assert!(
            node.read_git_object(b_raced).is_ok(),
            "object referenced by concurrent push MUST survive GC!"
        );
        assert!(
            !stale_stage.exists() && !stale_bundle_dir.exists(),
            "abandoned staging residue must be reclaimed"
        );
        assert!(
            !superseded_packs.join("old-pack-0001.pack").exists()
                && !old_indexes.join("gen-0001.idx").exists(),
            "superseded pack and derived index generations must be reclaimed"
        );

        // Verify live objects & refs remain 100% intact after reopen and full bundle export!
        node.shutdown().expect("shutdown");
        let reopened = reopen_node(&config);
        let (_, full_bundle) = reopened
            .runtime()
            .block_on(reopened.export_full_git_bundle_in(
                &reopened.request_context(),
                &RefVisibility::new(),
                None,
            ))
            .expect("full bundle export after GC must succeed cleanly");
        assert!(!full_bundle.bytes().is_empty());
        for (oid, body) in &pre_gc_snapshot.1 {
            assert_eq!(
                reopened
                    .read_git_object(*oid)
                    .expect("live object survives")
                    .payload(),
                body.as_slice()
            );
        }
        assert!(reopened.read_git_object(b_raced).is_ok());
        reopened.shutdown().expect("shutdown reopened");
    }
}

#[test]
fn raptorq_protect_detects_planted_corruption_repairs_with_erased_symbols_and_refuses_stale_authority()
 {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("raptorq-repair");
        let (node, config) = open_node(&scratch.0, "node", format);

        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);
        let b1 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"protected-file-alpha\n".repeat(40).as_slice(),
        );
        let b2 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"protected-file-beta\n".repeat(40).as_slice(),
        );
        let tree = write_tree(
            &git_dir,
            format,
            vec![
                ("100644", "alpha.txt".to_owned(), b1),
                ("100644", "beta.txt".to_owned(), b2),
            ],
        );
        let commit = write_commit(&git_dir, format, tree, &[], "protected commit", 30);
        fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
        seed_node(&node, &git_dir, b"protect-seed");
        let original_snapshot = snapshot_refs_and_objects(&node);

        // 1. Protect eligible objects with fgit-raptorq DUR-016 / microsegment_v1.
        let protected = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .expect("raptorq protect");
        assert_eq!(protected.durable_class, "DUR-016");
        assert_eq!(protected.coding_profile, "microsegment_v1");
        assert_eq!(protected.objects_protected, 4);
        assert!(protected.microsegments_created >= 1);

        // Close and reopen node to prove persisted RaptorQ symbols survive restart!
        node.shutdown().expect("shutdown before corruption");
        let node = reopen_node(&config);

        // 2. Plant BOTH bit-flip corruption (b1) AND complete deletion (b2) on disk!
        let b1_path = node.local_object_file_path(b1);
        let mut damaged = fs::read(&b1_path).expect("read b1 file");
        let last = damaged.len() - 1;
        damaged[last] ^= 0xFF;
        fs::write(&b1_path, damaged).expect("plant bit-flip on b1");
        let b2_path = node.local_object_file_path(b2);
        fs::remove_file(&b2_path).expect("delete b2 file");

        // Verify `fg scrub`'s engine detects the planted corruption!
        let scrub_before =
            node.runtime()
                .block_on(node.scrub_selected_objects_local_in(
                    &node.request_context(),
                    ScrubQuery::default(),
                ))
                .expect("scrub detects corruption");
        assert!(
            scrub_before.findings().len() >= 2,
            "scrub must detect both bit-flipped b1 and missing b2"
        );

        // 3. Dry-run repair detects suspects & verifies quarantine decode WITHOUT touching disk.
        let dry_repair = node
            .runtime()
            .block_on(
                node.scrub_and_repair_in(&node.request_context(), NodeRepairOptions::default()),
            )
            .expect("dry-run repair");
        assert!(!dry_repair.apply);
        assert!(dry_repair.health.suspect_targets >= 1);
        assert!(dry_repair.dry_run_repairable_targets >= 1);
        assert_eq!(dry_repair.objects_repaired, 0);
        assert!(node.read_git_object(b1).is_err());
        assert!(node.read_git_object(b2).is_err());

        // 4. Stale-authority repair REFUSAL (head moves mid-repair before revalidate!).
        let stale_git = scratch.0.join("stale-move");
        init_bare_git_dir(&stale_git, format);
        let stale_repair = node
            .runtime()
            .block_on(node.scrub_and_repair_with_revalidation_hook_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    ..NodeRepairOptions::default()
                },
                Some(|| {
                    let sess = LoopbackReceiveSession::authenticated(
                        OWNER,
                        IdempotencyKey::new(b"move-head-mid-repair".to_vec()).unwrap(),
                    );
                    let _ = node
                        .runtime()
                        .block_on(node.admit_branch_updates_durable_in(
                            &node.request_context(),
                            &sess,
                            &[RefCommand {
                                name: RefName::try_new(b"refs/heads/moved").unwrap(),
                                expected_old: ExpectedOld::Absent,
                                proposed_new: ProposedNew::Update(commit),
                                force: false,
                            }],
                            Default::default(),
                        ))
                        .expect("advance authority head mid-repair");
                }),
                &mut || true,
            ))
            .expect("stale repair returns report with refused repair");
        assert!(
            stale_repair.health.repairs_refused >= 1,
            "stale-authority repair must be refused when head moved before revalidate"
        );
        assert_eq!(stale_repair.objects_repaired, 0);
        assert!(node.read_git_object(b1).is_err());

        // Also passing old head as --expected-head refuses with StaleAuthorityBasis!
        let stale_pin = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    expected_head: Some(protected.authority_head),
                    ..NodeRepairOptions::default()
                },
            ))
            .expect_err("stale expected_head must refuse");
        assert!(matches!(
            stale_pin,
            StorageMaintenanceRefusal::StaleAuthorityBasis { .. }
        ));

        // 5. Permitted twin WITH erasure drill (drop 3 source symbols so RaptorQ repair
        //    symbols MUST reconstruct the bytes!) restores both objects atomically!
        let repaired = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    drop_source_symbols_for_drill: 3,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("permitted repair restores objects");
        assert!(repaired.health.repairs_published >= 1);
        assert_eq!(repaired.objects_repaired, 2);

        // Both objects now verify cleanly & `fg scrub` reports ZERO findings!
        let scrub_after =
            node.runtime()
                .block_on(node.scrub_selected_objects_local_in(
                    &node.request_context(),
                    ScrubQuery::default(),
                ))
                .expect("scrub after repair");
        assert!(
            scrub_after.findings().is_empty(),
            "scrub must pass with zero findings after RaptorQ repair"
        );
        for (oid, expected_body) in &original_snapshot.1 {
            assert_eq!(
                node.read_git_object(*oid)
                    .expect("restored object")
                    .payload(),
                expected_body.as_slice()
            );
        }
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn compaction_cancellation_and_post_gc_restore_preserve_byte_identical_clone() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("compact-crash");
    let (node, config) = open_node(&scratch.0, "node", format);

    let git_dir = scratch.0.join("git");
    init_bare_git_dir(&git_dir, format);
    let b_small = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"small\n");
    let b_oversized = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        &vec![b'Z'; 12 * 1024],
    );
    let tree = write_tree(
        &git_dir,
        format,
        vec![
            ("100644", "oversized.bin".to_owned(), b_oversized),
            ("100644", "small.txt".to_owned(), b_small),
        ],
    );
    let commit = write_commit(&git_dir, format, tree, &[], "mixed size commit", 40);
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    seed_node(&node, &git_dir, b"compact-seed");

    let (_, bundle_before) = node
        .runtime()
        .block_on(node.export_full_git_bundle_in(
            &node.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("bundle before maintenance");

    // 1. Cancellation at GC / repair / compaction boundaries fails closed cleanly.
    let gc_cancel = node
        .runtime()
        .block_on(node.run_gc_controlled_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
            &mut || false,
        ))
        .expect_err("cancelled gc");
    assert!(matches!(gc_cancel, StorageMaintenanceRefusal::Cancelled));

    let repair_cancel = node
        .runtime()
        .block_on(node.scrub_and_repair_controlled_in(
            &node.request_context(),
            NodeRepairOptions {
                apply: true,
                ..NodeRepairOptions::default()
            },
            &mut || false,
        ))
        .expect_err("cancelled repair");
    assert!(matches!(
        repair_cancel,
        StorageMaintenanceRefusal::Cancelled
    ));

    let compact_cancel = node
        .runtime()
        .block_on(node.compact_segments_controlled_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                ..NodeCompactionOptions::default()
            },
            &mut || false,
        ))
        .expect_err("cancelled compaction");
    assert!(matches!(
        compact_cancel,
        StorageMaintenanceRefusal::Cancelled
    ));

    // 2. Dry-run and --apply compaction verify LogicalEquivalenceProof & SourceOutputTotalityMap!
    let dry_compact = node
        .runtime()
        .block_on(
            node.compact_segments_in(&node.request_context(), NodeCompactionOptions::default()),
        )
        .expect("dry compaction");
    assert!(!dry_compact.apply);
    assert!(dry_compact.logical_equivalence_verified);
    assert_eq!(dry_compact.objects_packed, 3);
    assert_eq!(dry_compact.objects_documented_oversized, 1);
    assert_eq!(dry_compact.totality_entries, 4);

    let applied_compact = node
        .runtime()
        .block_on(node.compact_segments_in(
            &node.request_context(),
            NodeCompactionOptions {
                apply: true,
                ..NodeCompactionOptions::default()
            },
        ))
        .expect("apply compaction");
    assert_eq!(applied_compact.generation_id, dry_compact.generation_id);

    // 3. Protect, plant corruption, GC orphans, run maintenance cycle, reopen, and verify
    //    exported full bundle is BYTE-FOR-BYTE IDENTICAL to pre-maintenance bundle!
    let _ = node
        .runtime()
        .block_on(node.protect_raptorq_microsegments_in(
            &node.request_context(),
            RaptorProtectOptions::default(),
        ))
        .expect("protect");
    let _orphan = place_unreferenced_orphan(
        &node,
        fgit_git_object::ObjectType::Blob,
        b"orphan-to-reclaim-before-restore",
    );
    fs::remove_file(node.local_object_file_path(b_small)).expect("delete b_small");

    let cycle = node
        .runtime()
        .block_on(node.run_maintenance_cycle_controlled_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
            NodeRepairOptions {
                apply: true,
                ..NodeRepairOptions::default()
            },
            &mut || true,
        ))
        .expect("maintenance cycle converges");
    assert_eq!(cycle.gc.physically_deleted_objects, 1);
    assert_eq!(cycle.repair.objects_repaired, 1);

    node.shutdown().expect("shutdown");
    let reopened = reopen_node(&config);
    let (_, bundle_after) = reopened
        .runtime()
        .block_on(reopened.export_full_git_bundle_in(
            &reopened.request_context(),
            &RefVisibility::new(),
            None,
        ))
        .expect("bundle after GC + repair + compaction");
    assert_eq!(
        bundle_after.bytes(),
        bundle_before.bytes(),
        "restore after GC + RaptorQ repair + compaction must yield a byte-identical bundle"
    );
    reopened.shutdown().expect("shutdown reopened");
}

#[test]
fn storage_amplification_and_repair_vs_replication_cost_measured_honestly() {
    let format = GitHashAlgorithm::Sha1;
    let scratch = Scratch::new("amplification");

    // Workload A: 30 small Git objects (~300 B each, ~9 KiB total) packed into microsegments.
    let (node_packed, _) = open_node(&scratch.0, "packed", format);
    let git_packed = scratch.0.join("git-packed");
    init_bare_git_dir(&git_packed, format);
    let mut entries = Vec::new();
    for i in 0..30_u32 {
        let content =
            format!("module_{i:02} content line for raptorq amplification study\n").repeat(6);
        let oid = write_loose_object(
            &git_packed,
            format,
            GitObjectKind::Blob,
            "blob",
            content.as_bytes(),
        );
        entries.push(("100644", format!("f_{i:02}.rs"), oid));
    }
    let tree = write_tree(&git_packed, format, entries);
    let commit = write_commit(&git_packed, format, tree, &[], "30 small files", 50);
    fs::write(git_packed.join("refs/heads/main"), format!("{commit}\n")).expect("main");
    seed_node(&node_packed, &git_packed, b"amp-packed");

    let t0 = Instant::now();
    let prot_a = node_packed
        .runtime()
        .block_on(node_packed.protect_raptorq_microsegments_in(
            &node_packed.request_context(),
            RaptorProtectOptions::default(),
        ))
        .expect("protect workload A");
    let protect_a_us = t0.elapsed().as_micros();
    assert!(
        prot_a.coding_beats_triple_replica,
        "packed microsegments ({} B symbols) must beat 3x replication ({} B)",
        prot_a.raptorq_symbol_bytes, prot_a.triple_replica_bytes
    );

    // Measure actual RaptorQ repair wall latency on 1 deleted blob.
    let victim = node_packed
        .runtime()
        .block_on(node_packed.materialize_admission())
        .unwrap()
        .selected_closure()
        .closure()
        .objects()
        .iter()
        .next()
        .copied()
        .unwrap();
    fs::remove_file(node_packed.local_object_file_path(victim)).expect("remove victim");
    let t_rep = Instant::now();
    let rep_a = node_packed
        .runtime()
        .block_on(node_packed.scrub_and_repair_in(
            &node_packed.request_context(),
            NodeRepairOptions {
                apply: true,
                drop_source_symbols_for_drill: 2,
                ..NodeRepairOptions::default()
            },
        ))
        .expect("repair workload A");
    let repair_a_us = t_rep.elapsed().as_micros();
    assert_eq!(rep_a.objects_repaired, 1);

    // Workload B (Honest Negative Case): 1 tiny 64-byte object + 1 oversized 16 KiB object.
    let (node_tiny, _) = open_node(&scratch.0, "tiny", format);
    let git_tiny = scratch.0.join("git-tiny");
    init_bare_git_dir(&git_tiny, format);
    let b_tiny = write_loose_object(&git_tiny, format, GitObjectKind::Blob, "blob", &[b'x'; 64]);
    let b_large = write_loose_object(
        &git_tiny,
        format,
        GitObjectKind::Blob,
        "blob",
        &vec![b'L'; 16 * 1024],
    );
    let t_tiny = write_tree(
        &git_tiny,
        format,
        vec![
            ("100644", "large.bin".to_owned(), b_large),
            ("100644", "tiny.bin".to_owned(), b_tiny),
        ],
    );
    let c_tiny = write_commit(&git_tiny, format, t_tiny, &[], "tiny+large", 60);
    fs::write(git_tiny.join("refs/heads/main"), format!("{c_tiny}\n")).expect("main");
    seed_node(&node_tiny, &git_tiny, b"amp-tiny");
    let prot_b = node_tiny
        .runtime()
        .block_on(node_tiny.protect_raptorq_microsegments_in(
            &node_tiny.request_context(),
            RaptorProtectOptions::default(),
        ))
        .expect("protect workload B");
    assert_eq!(prot_b.objects_oversized_skipped, 1);
    assert!(
        !prot_b.coding_beats_triple_replica,
        "tiny single-segment fixed 8x128B repair overhead honestly exceeds 3x replication"
    );

    println!(
        "maint.bench workload=packed_30x300B raw_bytes={} microseg_bytes={} raptorq_symbol_bytes={} persisted_bytes={} triple_replica_bytes={} amp_per_mille={} beats_3x={} protect_us={} repair_us={}",
        prot_a.raw_object_bytes,
        prot_a.microsegment_bytes,
        prot_a.raptorq_symbol_bytes,
        prot_a.persisted_bundle_bytes,
        prot_a.triple_replica_bytes,
        prot_a.coding_amplification_per_mille,
        prot_a.coding_beats_triple_replica,
        protect_a_us,
        repair_a_us,
    );
    println!(
        "maint.bench workload=tiny_plus_16KiB_negative raw_bytes={} microseg_bytes={} raptorq_symbol_bytes={} persisted_bytes={} triple_replica_bytes={} amp_per_mille={} beats_3x={} oversized_skipped={}",
        prot_b.raw_object_bytes,
        prot_b.microsegment_bytes,
        prot_b.raptorq_symbol_bytes,
        prot_b.persisted_bundle_bytes,
        prot_b.triple_replica_bytes,
        prot_b.coding_amplification_per_mille,
        prot_b.coding_beats_triple_replica,
        prot_b.objects_oversized_skipped,
    );

    node_packed.shutdown().expect("shutdown");
    node_tiny.shutdown().expect("shutdown");
}

#[test]
fn gc_grace_horizons_mature_across_restarts_revive_safely_and_reject_corrupt_store() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-grace-persist");
        let (node, config) = open_node(&scratch.0, "node", format);

        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);
        let b_live = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"live\n");
        let t_live = write_tree(
            &git_dir,
            format,
            vec![("100644", "live.txt".to_owned(), b_live)],
        );
        let c_live = write_commit(&git_dir, format, t_live, &[], "live commit", 10);
        fs::write(git_dir.join("refs/heads/main"), format!("{c_live}\n")).expect("main");
        seed_node(&node, &git_dir, b"grace-seed");

        let orphan_reclaim = place_unreferenced_orphan(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"orphan-reclaimed-after-grace-2\n",
        );

        let revive_git = scratch.0.join("revive-git");
        init_bare_git_dir(&revive_git, format);
        let b_revive = write_loose_object(
            &revive_git,
            format,
            GitObjectKind::Blob,
            "blob",
            b"orphan-revived-during-grace\n",
        );
        let t_revive = write_tree(
            &revive_git,
            format,
            vec![("100644", "revived.txt".to_owned(), b_revive)],
        );
        let c_revive = write_commit(&revive_git, format, t_revive, &[], "revive commit", 20);
        fs::write(
            revive_git.join("refs/heads/revived"),
            format!("{c_revive}\n"),
        )
        .expect("revived");
        let _ = place_unreferenced_orphan(
            &node,
            fgit_git_object::ObjectType::Blob,
            b"orphan-revived-during-grace\n",
        );

        // Run 1 at gen G with --grace-generations 2: both orphans tombstoned, 0 deleted.
        let run1 = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 2,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("gc run 1");
        assert_eq!(run1.tombstoned_in_grace, 2);
        assert_eq!(run1.persisted_tombstones, 2);
        assert_eq!(run1.physically_deleted_objects, 0);
        assert!(node.local_object_file_path(orphan_reclaim).exists());
        assert!(node.local_object_file_path(b_revive).exists());

        // Cold restart to prove persisted tombstone store survives reopen.
        node.shutdown().expect("shutdown 1");
        let node = reopen_node(&config);

        // Advance head G -> G+1 by committing `revive_git`, reviving `b_revive`!
        seed_node(&node, &revive_git, b"revive-during-grace");

        // Run 2 at gen G+1: `b_revive` is retained and its tombstone cleared;
        // `orphan_reclaim` is still in grace (G+1 < G+2) and MUST NOT be deleted yet.
        let run2 = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 2,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("gc run 2");
        assert_eq!(run2.generation, run1.generation + 1);
        assert_eq!(run2.tombstoned_in_grace, 1);
        assert_eq!(run2.persisted_tombstones, 1);
        assert_eq!(run2.physically_deleted_objects, 0);
        assert!(node.local_object_file_path(orphan_reclaim).exists());
        assert!(node.read_git_object(b_revive).is_ok());

        // Corrupting `tombstones.v1` MUST fail closed rather than silently dropping grace!
        let store_path = node.maintenance_root().join("tombstones.v1");
        let original_store = fs::read(&store_path).expect("read tombstones.v1");
        let mut tampered = original_store.clone();
        tampered[0] ^= 0xFF;
        fs::write(&store_path, &tampered).expect("write tampered store");
        let corrupt_err = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 2,
                    ..NodeGcOptions::default()
                },
            ))
            .expect_err("corrupt tombstones.v1 must fail closed");
        assert!(matches!(
            corrupt_err,
            StorageMaintenanceRefusal::InvalidQuery(_)
        ));
        assert!(node.local_object_file_path(orphan_reclaim).exists());
        fs::write(&store_path, &original_store).expect("restore tombstones.v1");

        // Cold restart again, then advance head G+1 -> G+2 via a branch ref update.
        node.shutdown().expect("shutdown 2");
        let node = reopen_node(&config);
        let sess = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"advance-gen-for-grace-maturation".to_vec()).unwrap(),
        );
        let _ = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &sess,
                &[RefCommand {
                    name: RefName::try_new(b"refs/heads/mature-step").unwrap(),
                    expected_old: ExpectedOld::Absent,
                    proposed_new: ProposedNew::Update(c_live),
                    force: false,
                }],
                Default::default(),
            ))
            .expect("advance to G+2");

        // Dry-run at G+2 sees matured reclaimable bytes without mutating disk.
        let dry3 = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: false,
                    grace_generations: 2,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("dry run 3");
        assert_eq!(dry3.generation, run1.generation + 2);
        assert!(dry3.reclaimable_object_bytes > 0);
        assert_eq!(dry3.physically_deleted_objects, 0);
        assert!(node.local_object_file_path(orphan_reclaim).exists());

        // Apply at G+2: persisted grace horizon matures -> orphan_reclaim deleted,
        // tombstone store pruned to 0, revived object 100% preserved!
        let run3 = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 2,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("gc run 3");
        assert_eq!(run3.physically_deleted_objects, 1);
        assert_eq!(run3.persisted_tombstones, 0);
        assert!(!node.local_object_file_path(orphan_reclaim).exists());
        assert_eq!(
            node.read_git_object(b_revive)
                .expect("revived survives")
                .payload(),
            b"orphan-revived-during-grace\n"
        );
        node.shutdown().expect("shutdown 3");
    }
}

#[test]
fn gc_staging_sweep_preserves_leased_flocked_and_aged_entries_while_reclaiming_abandoned() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-staging-lease");
        let (node, _) = open_node(&scratch.0, "node", format);

        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);
        let b_live = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"ok\n");
        let t_live = write_tree(
            &git_dir,
            format,
            vec![("100644", "ok.txt".to_owned(), b_live)],
        );
        let c_live = write_commit(&git_dir, format, t_live, &[], "seed", 10);
        fs::write(git_dir.join("refs/heads/main"), format!("{c_live}\n")).expect("main");
        seed_node(&node, &git_dir, b"lease-seed");

        let staging_dir = node.storage_root().join("staging");
        fs::create_dir_all(&staging_dir).expect("staging dir");

        // 1. Active StagingLease-protected staging directory (simulating live import).
        let leased_name = ".fg-bundle-import-deadbeef-00000000000000000000000000000001";
        let lease = StagingLease::acquire(&staging_dir, leased_name).expect("acquire lease");
        let leased_dir = staging_dir.join(leased_name);
        fs::create_dir_all(&leased_dir).expect("leased dir");
        fs::write(leased_dir.join("pack.part"), vec![0x11; 1024]).expect("leased file");

        // 2. Independently OS-flocked staging file (simulating cross-process writer).
        let flocked_path = staging_dir.join("cross-proc-active.stage");
        let flocked_file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&flocked_path)
            .expect("open flocked");
        std::io::Write::write_all(&mut &flocked_file, &[0x22; 512]).expect("write flocked");
        flocked_file.try_lock().expect("lock flocked file");

        // 3. Genuinely abandoned staging entries (unleased + unlocked stale lease).
        let abandoned_dead_pid =
            staging_dir.join("deadbeef-00000000000000000000000000000001-0000000000000001.stage");
        fs::write(&abandoned_dead_pid, vec![0x33; 768]).expect("abandoned dead pid");
        let abandoned_stale = staging_dir.join("crashed-writer.stage");
        fs::write(&abandoned_stale, vec![0x44; 512]).expect("abandoned stale");
        let stale_lease = staging_dir.join(".lease.crashed-writer.stage");
        fs::write(&stale_lease, b"").expect("stale unlocked lease");

        // Run GC --apply: MUST protect leased & flocked entries and reclaim abandoned ones!
        let report = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("gc with active staging leases");
        assert_eq!(report.protected_staging_entries, 2);
        assert_eq!(report.abandoned_staging_entries, 2);
        assert!(leased_dir.join("pack.part").exists());
        assert!(flocked_path.exists());
        assert!(!abandoned_dead_pid.exists());
        assert!(!abandoned_stale.exists());
        assert!(!stale_lease.exists());

        // Release both leases -> permitted twin: GC with staging_min_age=3600s protects
        // them by age, then staging_min_age=0s reclaims both cleanly!
        drop(lease);
        drop(flocked_file);

        let age_protected = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    staging_min_age: std::time::Duration::from_secs(3600),
                    ..NodeGcOptions::default()
                },
            ))
            .expect("gc with staging_min_age");
        assert_eq!(age_protected.protected_staging_entries, 2);
        assert_eq!(age_protected.abandoned_staging_entries, 0);
        assert!(leased_dir.exists() && flocked_path.exists());

        let reclaimed = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("gc reclaims unleased entries");
        assert_eq!(reclaimed.protected_staging_entries, 0);
        assert_eq!(reclaimed.abandoned_staging_entries, 2);
        assert!(!leased_dir.exists());
        assert!(!flocked_path.exists());
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn gc_reclaims_obsolete_raptorq_and_compaction_artifacts_while_preserving_active() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("gc-maint-artifacts");
        let (node, _) = open_node(&scratch.0, "node", format);

        let git_dir = scratch.0.join("git");
        init_bare_git_dir(&git_dir, format);
        let b_live = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"live-protected-artifact-payload\n",
        );
        let t_live = write_tree(
            &git_dir,
            format,
            vec![("100644", "live.txt".to_owned(), b_live)],
        );
        let c_live = write_commit(&git_dir, format, t_live, &[], "live", 10);
        let b_ephemeral = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"ephemeral-branch-payload-sharing-microsegment\n",
        );
        let t_ephemeral = write_tree(
            &git_dir,
            format,
            vec![("100644", "ephemeral.txt".to_owned(), b_ephemeral)],
        );
        let c_ephemeral = write_commit(&git_dir, format, t_ephemeral, &[], "ephemeral", 11);
        fs::write(git_dir.join("refs/heads/main"), format!("{c_live}\n")).expect("main");
        fs::write(
            git_dir.join("refs/heads/ephemeral"),
            format!("{c_ephemeral}\n"),
        )
        .expect("ephemeral");
        seed_node(&node, &git_dir, b"maint-artifact-seed");

        // Create LIVE RaptorQ protection covering BOTH `main` and `ephemeral`
        // objects inside the same microsegment, then delete `refs/heads/ephemeral`
        // so the `.rq` bundle holds a mix of retained (`b_live`) and unreachable
        // (`b_ephemeral`) objects. GC must keep the `.rq` bundle whenever ANY
        // covered object remains retained.
        let prot = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &node.request_context(),
                RaptorProtectOptions::default(),
            ))
            .expect("protect live closure");
        assert!(prot.microsegments_created >= 1);

        let del_sess = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"delete-ephemeral-branch-for-partial-rq".to_vec()).unwrap(),
        );
        let _ = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &del_sess,
                &[RefCommand {
                    name: RefName::try_new(b"refs/heads/ephemeral").unwrap(),
                    expected_old: ExpectedOld::Exactly(c_ephemeral),
                    proposed_new: ProposedNew::Delete,
                    force: false,
                }],
                Default::default(),
            ))
            .expect("delete ephemeral branch");

        let comp = node
            .runtime()
            .block_on(node.compact_segments_in(
                &node.request_context(),
                NodeCompactionOptions {
                    apply: true,
                    ..NodeCompactionOptions::default()
                },
            ))
            .expect("compact live closure");
        assert!(comp.output_segments >= 1);

        // Plant a symlink inside `staging/` pointing to an external directory
        // outside the node; GC must unlink only the symlink without traversing
        // into or deleting external target files.
        #[cfg(unix)]
        let (staging_symlink, external_precious_file) = {
            let ext_dir = scratch.0.join("external_precious_dir");
            fs::create_dir_all(&ext_dir).expect("ext dir");
            let ext_file = ext_dir.join("precious.txt");
            fs::write(&ext_file, b"must-never-be-deleted-via-symlink\n").expect("ext file");
            let staging_dir = scratch.0.join("node").join("staging");
            fs::create_dir_all(&staging_dir).expect("staging dir");
            let link = staging_dir.join(".fg-bundle-external-link");
            std::os::unix::fs::symlink(&ext_dir, &link).expect("create staging symlink");
            (link, ext_file)
        };

        // Plant obsolete maintenance debris:
        // 1. Orphaned `.rq` file with no valid retained manifest.
        let rq_dir = node.maintenance_root().join("raptorq");
        let stale_rq = rq_dir.join(format!("{}.rq", "ab".repeat(32)));
        fs::write(&stale_rq, vec![0x55; 1024]).expect("stale rq");
        // 2. Superseded `.gen.json` (old input_head) + unreferenced `.microseg`.
        let comp_dir = node.maintenance_root().join("compaction");
        let stale_gen = comp_dir.join(format!("{}.gen.json", "cd".repeat(32)));
        fs::write(
            &stale_gen,
            "{\"schema\":\"frankengit.compaction_generation.v1\",\"generation_id\":\"old\",\"input_head\":\"stale-old-head\",\"manifest_digests\":[]}\n",
        )
        .expect("stale gen");
        let stale_seg = comp_dir.join(format!("{}.microseg", "ef".repeat(32)));
        fs::write(&stale_seg, vec![0x66; 2048]).expect("stale seg");

        // Dry-run reports all 3 stale artifacts without removing anything.
        let dry = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect("dry gc");
        assert!(dry.superseded_cache_entries >= 3);
        assert!(stale_rq.exists() && stale_gen.exists() && stale_seg.exists());

        // Apply removes the 3 stale artifacts and unreachable ephemeral objects
        // while preserving the mixed live `.rq` bundle, live compaction, and
        // external symlink target!
        let applied = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("apply gc");
        assert!(applied.superseded_cache_entries >= 3);
        assert!(applied.freed_cache_bytes >= 1024 + 2048);
        assert!(!stale_rq.exists());
        assert!(!stale_gen.exists());
        assert!(!stale_seg.exists());
        #[cfg(unix)]
        {
            assert!(
                fs::symlink_metadata(&staging_symlink).is_err(),
                "stray staging symlink itself should be unlinked"
            );
            assert!(
                external_precious_file.exists(),
                "GC must NEVER follow staging symlinks into external directories"
            );
        }

        // Prove the mixed LIVE `.rq` bundle survived GC by deleting `b_live` and repairing it!
        fs::remove_file(node.local_object_file_path(b_live)).expect("delete b_live");
        let repaired = node
            .runtime()
            .block_on(node.scrub_and_repair_in(
                &node.request_context(),
                NodeRepairOptions {
                    apply: true,
                    ..NodeRepairOptions::default()
                },
            ))
            .expect("repair using preserved live .rq");
        assert_eq!(repaired.objects_repaired, 1);
        assert_eq!(
            node.read_git_object(b_live)
                .expect("b_live restored")
                .payload(),
            b"live-protected-artifact-payload\n"
        );
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn gc_runs_natively_async_without_nested_block_on_alongside_concurrent_reads() {
    let scratch = Scratch::new("gc-native-async");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha256);

    let git_dir = scratch.0.join("git");
    init_bare_git_dir(&git_dir, GitHashAlgorithm::Sha256);
    let b1 = write_loose_object(
        &git_dir,
        GitHashAlgorithm::Sha256,
        GitObjectKind::Blob,
        "blob",
        b"async-gc-blob\n",
    );
    let t1 = write_tree(
        &git_dir,
        GitHashAlgorithm::Sha256,
        vec![("100644", "a.txt".to_owned(), b1)],
    );
    let c1 = write_commit(
        &git_dir,
        GitHashAlgorithm::Sha256,
        t1,
        &[],
        "async seed",
        10,
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{c1}\n")).expect("main");
    seed_node(&node, &git_dir, b"async-seed");

    let orphan = place_unreferenced_orphan(
        &node,
        fgit_git_object::ObjectType::Blob,
        b"async-orphan-to-reclaim\n",
    );

    // Run GC directly inside an async block on the Asupersync runtime (zero nested block_on)
    // followed immediately by an async materialize_admission_in on the same runtime invocation.
    let (gc_report, post_count) = node.runtime().block_on(async {
        let req = node.request_context();
        let report = node
            .run_gc_in(
                &req,
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            )
            .await
            .expect("native async gc succeeds");
        let mat = node
            .materialize_admission_in(&req)
            .await
            .expect("concurrent/subsequent async read succeeds");
        (report, mat.selected_closure().closure().objects().len())
    });
    assert_eq!(gc_report.physically_deleted_objects, 1);
    assert!(!node.local_object_file_path(orphan).exists());
    assert_eq!(post_count, 3);
    node.shutdown().expect("shutdown");
}

#[test]
fn gc_staging_lease_and_tombstone_hardening_reject_symlinks_and_preserve_live_acquire_race() {
    let scratch = Scratch::new("gc-lease-hardening");
    let (node, _) = open_node(&scratch.0, "node", GitHashAlgorithm::Sha1);
    let staging_dir = scratch.0.join("staging-hardening");
    fs::create_dir_all(&staging_dir).expect("create staging dir");

    // 1. Rapid concurrent acquire/drop across threads exercises the Unix
    //    unlink-before-unlock (dev, ino) verification loop: every acquired
    //    lease MUST still exist as a regular on-disk file while held, and two
    //    writers must never hold the same lease simultaneously.
    let shared_dir = std::sync::Arc::new(staging_dir.clone());
    let active_holders = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let dir = std::sync::Arc::clone(&shared_dir);
        let holders = std::sync::Arc::clone(&active_holders);
        handles.push(std::thread::spawn(move || {
            let mut acquired = 0usize;
            for _ in 0..40 {
                match StagingLease::acquire(&dir, ".tmp-race-entry") {
                    Ok(lease) => {
                        let prev = holders.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        assert_eq!(prev, 0, "two writers held the same StagingLease concurrently");
                        let lease_file = dir.join(".lease..tmp-race-entry");
                        assert!(
                            fs::symlink_metadata(&lease_file)
                                .is_ok_and(|m| m.file_type().is_file()),
                            "acquired StagingLease must correspond to a live regular on-disk lease file"
                        );
                        std::thread::yield_now();
                        holders.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        drop(lease);
                        acquired += 1;
                    }
                    Err(StorageMaintenanceRefusal::InvalidQuery(_)) => {
                        std::thread::yield_now();
                    }
                    Err(other) => panic!("unexpected staging lease error: {other}"),
                }
            }
            acquired
        }));
    }
    let total_acquired: usize = handles.into_iter().map(|h| h.join().expect("thread")).sum();
    assert!(
        total_acquired >= 4,
        "expected multiple successful lease acquisitions"
    );

    // 2. Unix symlink hardening: StagingLease::acquire refuses a pre-planted
    //    symlink at `.lease.<entry>`, and GC refuses a symlinked `tombstones.v1`
    //    without touching the external target.
    #[cfg(unix)]
    {
        let external = scratch.0.join("external-sentinel.txt");
        fs::write(&external, b"do-not-touch").expect("write external sentinel");
        let planted_lease = staging_dir.join(".lease..tmp-linked");
        std::os::unix::fs::symlink(&external, &planted_lease).expect("symlink lease");
        let err = StagingLease::acquire(&staging_dir, ".tmp-linked")
            .expect_err("symlinked lease path must be refused");
        assert!(matches!(err, StorageMaintenanceRefusal::InvalidQuery(_)));
        assert_eq!(fs::read(&external).expect("read sentinel"), b"do-not-touch");
        fs::remove_file(&planted_lease).expect("remove symlink lease");
        // Permitted twin: regular path acquires cleanly.
        let valid_lease =
            StagingLease::acquire(&staging_dir, ".tmp-linked").expect("regular lease succeeds");
        drop(valid_lease);

        // Directory at `.lease.<entry>` fails closed with InvalidQuery too.
        let dir_lease = staging_dir.join(".lease..tmp-dir-entry");
        fs::create_dir(&dir_lease).expect("create dir at lease path");
        let dir_err = StagingLease::acquire(&staging_dir, ".tmp-dir-entry")
            .expect_err("directory at lease path must be refused");
        assert!(matches!(
            dir_err,
            StorageMaintenanceRefusal::InvalidQuery(_)
        ));
        fs::remove_dir(&dir_lease).expect("remove dir lease");
        let valid_dir_twin = StagingLease::acquire(&staging_dir, ".tmp-dir-entry")
            .expect("permitted twin acquires after removing directory");
        drop(valid_dir_twin);

        let tombstones_dir = node.maintenance_root();
        fs::create_dir_all(&tombstones_dir).expect("create maintenance dir");
        let tombstones_link = tombstones_dir.join("tombstones.v1");
        std::os::unix::fs::symlink(&external, &tombstones_link).expect("symlink tombstones");
        let gc_err = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect_err("symlinked tombstones.v1 must fail closed");
        assert!(matches!(gc_err, StorageMaintenanceRefusal::InvalidQuery(_)));
        fs::remove_file(&tombstones_link).expect("remove symlink tombstones");
        // Permitted twin: absent/regular tombstones succeeds cleanly.
        node.runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect("permitted twin without symlink tombstones succeeds");

        // 3. Derived compaction metadata reads are bounded and refuse symlinks:
        //    an oversized (>1 MiB) superseded `.gen.json` and a symlinked
        //    `active.gen.json` neither OOM nor read the external target.
        let comp_dir = tombstones_dir.join("compaction");
        fs::create_dir_all(&comp_dir).expect("create compaction dir");
        let external_active = scratch.0.join("external-active.json");
        fs::write(&external_active, r#"{"generation_id":"gen-external"}"#)
            .expect("write external active pointer");
        let active_link = comp_dir.join("active.gen.json");
        std::os::unix::fs::symlink(&external_active, &active_link)
            .expect("symlink active.gen.json");
        let external_ref_gen = comp_dir.join("external-ref.gen.json");
        fs::write(&external_ref_gen, r#"{"generation_id":"gen-external"}"#)
            .expect("write gen matching external symlink target");
        let oversized_gen = comp_dir.join("oversized.gen.json");
        let oversized_payload = vec![b' '; (1024 * 1024) + 128];
        fs::write(&oversized_gen, &oversized_payload).expect("write oversized gen.json");
        let report = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("GC handles oversized and symlinked derived metadata safely");
        assert!(
            report.superseded_cache_entries >= 2,
            "oversized and unpinned-through-symlink .gen.json files should be reclaimed cleanly"
        );
        assert!(!oversized_gen.exists());
        assert!(
            !external_ref_gen.exists(),
            "symlinked active.gen.json must not be followed to pin generations"
        );
        assert_eq!(
            fs::read(&external_active).expect("read external active"),
            br#"{"generation_id":"gen-external"}"#
        );
        assert_eq!(fs::read(&external).expect("read sentinel"), b"do-not-touch");
        let _ = fs::remove_file(&active_link);
    }

    node.shutdown().expect("shutdown");
}
