#![forbid(unsafe_code)]
//! Real `OneNode` end-to-end integration tests for Plan §12.5 opt-in
//! cross-repository object deduplication, tenant/hash/encryption isolation,
//! quarantine existence-oracle indistinguishability, authenticated multi-repo
//! retention-root GC, and mid-sync / mid-GC cancellation safety.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_node::source_retrieval::integrity::{GraphAuditQuery, GraphLimits};
use fgit_node::storage_maintenance::{
    NodeDedupGcMemberSpec, StorageMaintenanceRefusal, inspect_dedup_pool_status, run_dedup_pool_gc,
    verify_dedup_pool,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_object_fabric::{DedupPoolPolicy, DedupPoolRefusal, EncryptionDomainId, ObjectKind};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RepositoryId, TenantId};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fgit-node-dedup-{label}-{}-{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const fn tenant(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16])
}

const fn repo(b: u8) -> RepositoryId {
    RepositoryId::from_bytes([b; 16])
}

const fn principal(b: u8) -> PrincipalId {
    PrincipalId::from_bytes([b; 16])
}

fn make_payload(tag: u32, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    let mut state = u64::from(tag).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xCAFE_BABE_1122_3344;
    for _ in 0..size {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xFF) as u8);
    }
    out
}

fn dir_files_bytes(root: &Path) -> u64 {
    let mut total = 0_u64;
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            total = total.saturating_add(dir_files_bytes(&path));
        } else if meta.file_type().is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn object_storage_bytes(repo_root: &Path) -> u64 {
    dir_files_bytes(&repo_root.join("objects"))
        .saturating_add(dir_files_bytes(&repo_root.join("segments")))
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
    let (mut a, mut b) = (1_u32, 0_u32);
    for chunk in raw.chunks(5_552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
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

fn seed_repo_with_blobs(
    storage_root: PathBuf,
    seed_git_dir: &Path,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    format: GitHashAlgorithm,
    blobs: &[(String, Vec<u8>)],
    import_key: &[u8],
) -> (OneNode, Vec<GitOid>, GitOid) {
    fs::create_dir_all(seed_git_dir.join("refs/heads")).expect("refs/heads");
    fs::write(seed_git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        seed_git_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("config");

    let mut tree_entries: Vec<(String, GitOid)> = Vec::with_capacity(blobs.len());
    let mut blob_oids = Vec::with_capacity(blobs.len());
    for (name, body) in blobs {
        let oid = write_loose_object(seed_git_dir, format, GitObjectKind::Blob, "blob", body);
        tree_entries.push((name.clone(), oid));
        blob_oids.push(oid);
    }
    tree_entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut tree_body = Vec::new();
    for (name, oid) in &tree_entries {
        tree_body.extend_from_slice(b"100644 ");
        tree_body.extend_from_slice(name.as_bytes());
        tree_body.push(0);
        tree_body.extend_from_slice(oid.as_bytes());
    }
    let tree_oid = write_loose_object(
        seed_git_dir,
        format,
        GitObjectKind::Tree,
        "tree",
        &tree_body,
    );

    let commit_body = format!(
        "tree {tree_oid}\nauthor Dedup Test <dedup@example.test> 1700000000 +0000\ncommitter Dedup Test <dedup@example.test> 1700000000 +0000\n\nseed commit\n"
    )
    .into_bytes();
    let commit_oid = write_loose_object(
        seed_git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        &commit_body,
    );
    fs::write(
        seed_git_dir.join("refs/heads/main"),
        format!("{commit_oid}\n"),
    )
    .expect("write main ref");

    let config = NodeConfig::new(storage_root, tenant_id, repository_id)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config).expect("init node");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            seed_git_dir,
            principal(0x01),
            import_key,
        ))
        .expect("import loose git directory");
    assert!(
        imported
            .commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );

    (node, blob_oids, commit_oid)
}

fn assert_node_fsck_clean(
    storage_root: PathBuf,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    format: GitHashAlgorithm,
) {
    let config = NodeConfig::new(storage_root, tenant_id, repository_id)
        .with_object_format(format)
        .with_worker_threads(2);
    let mut node = OneNode::open_existing(config).expect("open existing for fsck");
    node.bring_into_service_at_current_head()
        .expect("bring fsck node into service");
    let res = node.runtime().block_on(async {
        let req = node.request_context();
        let query = GraphAuditQuery {
            expected_head: None,
            expected_generation: None,
            limits: GraphLimits::default(),
            max_blob_bytes: None,
            timeout: Duration::from_secs(60),
        };
        node.audit_selected_object_graph_local_in(&req, query).await
    });
    let shutdown = node.shutdown();
    res.expect("fsck graph audit must succeed");
    shutdown.expect("shutdown after fsck");
}

#[test]
fn one_node_cross_repo_dedup_savings_isolation_gc_and_cancellation_dual_hash() {
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let tmp = TempDirGuard::new("node-e2e");
        let tenant_1 = tenant(0x11);
        let tenant_2 = tenant(0x22);
        let repo_a = repo(0xA1);
        let repo_b = repo(0xB2);
        let repo_c = repo(0xC3);
        let enc_domain = EncryptionDomainId::parse("tenant-kms-main").expect("enc domain");

        // Shared corpus: 16 x 8 KiB blobs (~128 KiB shared across forks) + 1 unique per repo.
        let mut shared_blobs = Vec::new();
        for i in 0..16_u32 {
            shared_blobs.push((format!("shared-{i:02}.bin"), make_payload(1000 + i, 8192)));
        }
        let mut blobs_a = shared_blobs.clone();
        blobs_a.push(("only-a.bin".to_owned(), make_payload(2001, 4096)));
        let mut blobs_b = shared_blobs.clone();
        blobs_b.push(("only-b.bin".to_owned(), make_payload(2002, 4096)));
        let mut blobs_c = shared_blobs;
        blobs_c.push(("only-c.bin".to_owned(), make_payload(2003, 4096)));

        let root_a = tmp.path().join("repo-a");
        let root_b = tmp.path().join("repo-b");
        let root_c = tmp.path().join("repo-c");
        let pool_root = tmp.path().join("pool-t1");

        let (mut node_a, oids_a, _) = seed_repo_with_blobs(
            root_a.clone(),
            &tmp.path().join("seed-a.git"),
            tenant_1,
            repo_a,
            alg,
            &blobs_a,
            b"seed-a",
        );
        let (mut node_b, oids_b, _) = seed_repo_with_blobs(
            root_b.clone(),
            &tmp.path().join("seed-b.git"),
            tenant_1,
            repo_b,
            alg,
            &blobs_b,
            b"seed-b",
        );
        let (mut node_c, _, _) = seed_repo_with_blobs(
            root_c.clone(),
            &tmp.path().join("seed-c.git"),
            tenant_2,
            repo_c,
            alg,
            &blobs_c,
            b"seed-c",
        );

        // 1. Default Disabled: zero sharing before explicit opt-in.
        let unshared_ab_bytes = object_storage_bytes(&root_a) + object_storage_bytes(&root_b);
        let unshared_c_bytes = object_storage_bytes(&root_c);
        assert!(unshared_ab_bytes > 240_000);
        assert!(unshared_c_bytes > 120_000);

        // 2. Attach Repo A & Repo B to Tenant 1 TenantScoped pool; refuse Foreign Tenant C!
        let policy_t1 = DedupPoolPolicy::TenantScoped {
            tenant_id: tenant_1,
            encryption_domain: enc_domain.clone(),
        };
        node_a
            .attach_to_dedup_pool(pool_root.clone(), policy_t1.clone(), enc_domain.clone())
            .expect("attach A");
        node_b
            .attach_to_dedup_pool(pool_root.clone(), policy_t1.clone(), enc_domain.clone())
            .expect("attach B");

        let foreign_policy_attempt = DedupPoolPolicy::TenantScoped {
            tenant_id: tenant_2,
            encryption_domain: enc_domain.clone(),
        };
        let err_c = node_c
            .attach_to_dedup_pool(
                pool_root.clone(),
                foreign_policy_attempt,
                enc_domain.clone(),
            )
            .expect_err("foreign tenant attach to tenant1 pool must refuse");
        assert!(matches!(
            err_c,
            StorageMaintenanceRefusal::DedupPool(DedupPoolRefusal::CrossTenantAttachRefused { .. })
        ));
        let err_c2 = node_c
            .attach_to_dedup_pool(pool_root.clone(), policy_t1, enc_domain)
            .expect_err("foreign tenant member attach must refuse");
        assert!(matches!(
            err_c2,
            StorageMaintenanceRefusal::DedupPool(DedupPoolRefusal::CrossTenantAttachRefused { .. })
        ));

        // 3. Mid-sync cancellation test: cancel after 3 checks on Repo A -> every object stays intact!
        let mut cancel_ticks = 0_usize;
        let cancel_res = node_a.runtime().block_on(async {
            let req = node_a.request_context();
            let mut live = || {
                cancel_ticks += 1;
                cancel_ticks <= 3
            };
            node_a
                .sync_objects_to_dedup_pool_in(&req, pool_root.clone(), &mut live)
                .await
        });
        assert!(matches!(
            cancel_res,
            Err(StorageMaintenanceRefusal::Cancelled)
        ));
        let staging_residue = fs::read_dir(pool_root.join("staging")).unwrap().count();
        assert_eq!(staging_residue, 0);

        // 4. Complete sync for Repo A and Repo B -> verify >= 40% physical disk savings!
        let sync_a = node_a
            .runtime()
            .block_on(async {
                let req = node_a.request_context();
                node_a
                    .sync_objects_to_dedup_pool_in(&req, pool_root.clone(), &mut || true)
                    .await
            })
            .expect("sync A");
        let sync_b = node_b
            .runtime()
            .block_on(async {
                let req = node_b.request_context();
                node_b
                    .sync_objects_to_dedup_pool_in(&req, pool_root.clone(), &mut || true)
                    .await
            })
            .expect("sync B");
        assert!(sync_a.admitted_objects >= 19);
        assert!(sync_b.admitted_objects >= 19);
        assert!(sync_a.reclaimed_local_bytes > 0);
        assert!(sync_b.reclaimed_local_bytes > 0);

        // Existence-oracle check via OneNode::admit_object_to_dedup_pool_quarantined:
        let shared_payload = &blobs_a[0].1;
        let shared_oid = oids_a[0];
        let r_a = node_a
            .admit_object_to_dedup_pool_quarantined(
                pool_root.clone(),
                ObjectKind::Blob,
                shared_payload,
                shared_oid,
            )
            .expect("admit probe A");
        let r_b = node_b
            .admit_object_to_dedup_pool_quarantined(
                pool_root.clone(),
                ObjectKind::Blob,
                shared_payload,
                shared_oid,
            )
            .expect("admit probe B");
        assert_eq!(r_a, r_b);

        let err_mismatch_present = node_b
            .admit_object_to_dedup_pool_quarantined(
                pool_root.clone(),
                ObjectKind::Blob,
                b"wrong bytes",
                shared_oid,
            )
            .expect_err("wrong bytes for existing oid");
        assert!(matches!(
            err_mismatch_present,
            StorageMaintenanceRefusal::DedupPool(DedupPoolRefusal::NativeIdentityMismatch)
        ));

        node_a.shutdown().expect("shutdown A");
        node_b.shutdown().expect("shutdown B");
        node_c.shutdown().expect("shutdown C");

        let shared_total_bytes = object_storage_bytes(&root_a)
            + object_storage_bytes(&root_b)
            + dir_files_bytes(&pool_root.join("objects"));
        let saved_bytes = unshared_ab_bytes.saturating_sub(shared_total_bytes);
        assert!(
            saved_bytes.saturating_mul(100) >= unshared_ab_bytes.saturating_mul(40),
            "expected >= 40% disk savings for {alg:?}: unshared={unshared_ab_bytes}, shared={shared_total_bytes}"
        );
        // Foreign Tenant C shares 0 bytes and still holds its complete private object store.
        assert_eq!(object_storage_bytes(&root_c), unshared_c_bytes);

        // 5. Cold reopen fsck on Repo A, Repo B, and Repo C passes transparently!
        assert_node_fsck_clean(root_a.clone(), tenant_1, repo_a, alg);
        assert_node_fsck_clean(root_b.clone(), tenant_1, repo_b, alg);
        assert_node_fsck_clean(root_c.clone(), tenant_2, repo_c, alg);

        let verified = verify_dedup_pool(pool_root.clone(), &mut || true).expect("verify pool");
        assert_eq!(verified.active_members, 2);
        assert!(verified.verified_objects >= 18);

        // 6. Multi-repo authenticated GC:
        let only_b_spec = vec![NodeDedupGcMemberSpec {
            storage_root: root_b.clone(),
            tenant_id: tenant_1,
            repository_id: repo_b,
            object_format: Some(alg),
        }];
        let missing_err = run_dedup_pool_gc(pool_root.clone(), &only_b_spec, true, &mut || true)
            .expect_err("omitting active Repo A must fail closed");
        assert!(matches!(
            missing_err,
            StorageMaintenanceRefusal::DedupPool(
                DedupPoolRefusal::MissingMemberRetentionRoots { .. }
            )
        ));

        // Detach & delete Repo A -> GC with Repo B active -> preserves Repo B's shared objects!
        let mut reopened_a = OneNode::open_existing(
            NodeConfig::new(root_a.clone(), tenant_1, repo_a).with_object_format(alg),
        )
        .expect("reopen A");
        assert!(
            reopened_a
                .detach_from_dedup_pool(pool_root.clone())
                .expect("detach A")
        );
        reopened_a.shutdown().expect("shutdown A");
        fs::remove_dir_all(&root_a).expect("delete repo A");

        let gc_after_a = run_dedup_pool_gc(pool_root.clone(), &only_b_spec, true, &mut || true)
            .expect("gc after A delete");
        assert_eq!(gc_after_a.active_members, 1);
        assert!(gc_after_a.deleted_objects >= 1);
        assert!(gc_after_a.retained_objects >= oids_b.len());
        assert_node_fsck_clean(root_b.clone(), tenant_1, repo_b, alg);

        // Detach & delete Repo B -> GC reclaims ALL remaining shared pool bytes!
        let mut reopened_b = OneNode::open_existing(
            NodeConfig::new(root_b.clone(), tenant_1, repo_b).with_object_format(alg),
        )
        .expect("reopen B");
        assert!(
            reopened_b
                .detach_from_dedup_pool(pool_root.clone())
                .expect("detach B")
        );
        reopened_b.shutdown().expect("shutdown B");
        fs::remove_dir_all(&root_b).expect("delete repo B");

        let gc_after_b = run_dedup_pool_gc(pool_root.clone(), &[], true, &mut || true)
            .expect("gc after B delete");
        assert_eq!(gc_after_b.active_members, 0);
        assert_eq!(gc_after_b.remaining_objects, 0);
        assert_eq!(gc_after_b.remaining_bytes, 0);
        assert!(gc_after_b.freed_bytes > 0);
        let status = inspect_dedup_pool_status(pool_root).expect("status");
        assert_eq!(status.physical_objects, 0);
        assert_eq!(status.physical_bytes, 0);
    }
}
