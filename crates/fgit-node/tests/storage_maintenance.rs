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
    NodeCompactionOptions, NodeGcOptions, NodeRepairOptions, RaptorProtectOptions,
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
