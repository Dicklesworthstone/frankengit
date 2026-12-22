#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{GitObjectFormat, GitObjectKind, screened_git_object_id, sha256_digest};
use fgit_object_fabric::dedup_pool::{
    AuthenticatedMemberRetentionRoot, CrossRepoDedupPool, DedupPoolPolicy, DedupPoolRefusal,
    EncryptionDomainId, PoolId, PoolMemberKey, PoolMemberRecord, derive_pool_namespace,
};
use fgit_object_fabric::fabric::{
    ImmutableObjectFabric, PlacementAdmission, StoreRefusal, VerifiedObject,
};
use fgit_object_fabric::local::{LocalFilesystemConfig, LocalFilesystemFabric};
use fgit_object_fabric::{
    CryptoDigest, DigestAlgorithm, ObjectEnvelope, ObjectKind, SegmentLimits,
};
use fgit_resource::{
    Grade, LeakDisposition, ObligationLedger, OpaqueHandle, RegionId, ResourceVector,
};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("fgit-dedup-test-{label}-{pid}-{seq}"));
        fs::create_dir_all(&dir).expect("create temp test dir");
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

const fn tenant(byte: u8) -> TenantId {
    TenantId::from_bytes([byte; 16])
}

const fn repo(byte: u8) -> RepositoryId {
    RepositoryId::from_bytes([byte; 16])
}

const fn incarnation(byte: u8) -> RepositoryIncarnationId {
    RepositoryIncarnationId::from_bytes([byte; 16])
}

fn dummy_authority_head(seed: u8) -> RepositoryAuthorityHeadId {
    let raw = sha256_digest(&[seed; 32]);
    let alg = DigestAlgorithmId::try_new(2).expect("sha256 alg id");
    let bytes = DigestBytes::try_new(&raw).expect("32-byte digest");
    RepositoryAuthorityHeadId::from_digest(alg, CANONICAL_CODEC_VERSION, bytes)
}

fn compute_blob_oid(format: GitHashAlgorithm, payload: &[u8]) -> GitOid {
    let crypto_fmt = match format {
        GitHashAlgorithm::Sha1 => GitObjectFormat::Sha1,
        GitHashAlgorithm::Sha256 => GitObjectFormat::Sha256,
    };
    screened_git_object_id(crypto_fmt, GitObjectKind::Blob, payload).expect("screened oid")
}

fn make_verified_blob(
    namespace: &[u8],
    format: GitHashAlgorithm,
    payload: Vec<u8>,
) -> VerifiedObject {
    let oid = compute_blob_oid(format, &payload);
    let commitment = CryptoDigest
        .payload_commitment(ObjectKind::Blob, &payload)
        .expect("commitment");
    let envelope = ObjectEnvelope::new(
        namespace.to_vec(),
        oid,
        ObjectKind::Blob,
        payload.len() as u64,
        commitment,
        b"git-native-v1".to_vec(),
        commitment,
        None,
        &SegmentLimits::default(),
    )
    .expect("envelope");
    VerifiedObject::new(envelope, payload).expect("verified object")
}

fn place_loose(fabric: &LocalFilesystemFabric, object: VerifiedObject) {
    let len = (object.payload().len() as u64).max(1);
    let resources = ResourceVector::from_grades(&[(Grade::Bytes, len), (Grade::Objects, 1)]);
    let ledger = ObligationLedger::root(
        RegionId::new(1),
        LeakDisposition::RecordAndContinue,
        resources,
    );
    let grant = ledger.grant(resources).expect("grant");
    fabric
        .put_if_absent(object, PlacementAdmission::new(&ledger, grant))
        .expect("put_if_absent");
    assert!(ledger.close().is_quiescent());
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

fn open_repo_fabric(
    root: PathBuf,
    namespace: Vec<u8>,
    pool: Option<Arc<fgit_object_fabric::AttachedDedupPool>>,
) -> LocalFilesystemFabric {
    let fd = OpaqueHandle::new(b"test-fd").expect("handle");
    let enc = OpaqueHandle::new(b"test-enc").expect("handle");
    LocalFilesystemFabric::open(
        LocalFilesystemConfig::new(
            root,
            namespace,
            fd,
            enc,
            32 * 1024 * 1024,
            SegmentLimits::default(),
        )
        .with_dedup_pool(pool),
    )
    .expect("open fabric")
}

fn make_payload(tag: u32, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    let mut state = u64::from(tag).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678;
    for _ in 0..size {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xFF) as u8);
    }
    out
}

#[test]
fn default_disabled_policy_refuses_pool_creation_and_shares_zero_bytes() {
    let tmp = TempDirGuard::new("disabled");
    assert_eq!(DedupPoolPolicy::default(), DedupPoolPolicy::Disabled);

    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        assert_eq!(
            derive_pool_namespace(&DedupPoolPolicy::Disabled, alg),
            Err(DedupPoolRefusal::DisabledByDefault)
        );
        let err = CrossRepoDedupPool::create_or_open(
            tmp.path().join("disabled-pool"),
            DedupPoolPolicy::Disabled,
            alg,
            32 * 1024 * 1024,
            SegmentLimits::default(),
        )
        .expect_err("Disabled policy must refuse pool creation");
        assert_eq!(err, DedupPoolRefusal::DisabledByDefault);
    }

    // Two repositories with default config (dedup_pool = None) store separate copies.
    let repo_a_root = tmp.path().join("repo-a");
    let repo_b_root = tmp.path().join("repo-b");
    let fabric_a = open_repo_fabric(repo_a_root.clone(), b"ns-a".to_vec(), None);
    let fabric_b = open_repo_fabric(repo_b_root.clone(), b"ns-b".to_vec(), None);
    assert!(fabric_a.attached_dedup_pool().is_none());
    assert!(fabric_b.attached_dedup_pool().is_none());

    let payload = make_payload(42, 8192);
    let obj_a = make_verified_blob(b"ns-a", GitHashAlgorithm::Sha1, payload.clone());
    let obj_b = make_verified_blob(b"ns-b", GitHashAlgorithm::Sha1, payload);
    let oid = obj_a.identity();
    place_loose(&fabric_a, obj_a);
    place_loose(&fabric_b, obj_b);

    let bytes_a = dir_files_bytes(&repo_a_root.join("objects"));
    let bytes_b = dir_files_bytes(&repo_b_root.join("objects"));
    assert!(bytes_a >= 8192);
    assert_eq!(bytes_a, bytes_b);
    // Deleting local copy without attached pool refuses DeletionRetained.
    assert_eq!(
        fabric_a.delete_migrated_loose_object(oid),
        Err(StoreRefusal::DeletionRetained)
    );
}

#[test]
fn tenant_scoped_dedup_saves_over_40_percent_disk_and_isolates_foreign_tenants_dual_hash() {
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let tmp = TempDirGuard::new("tenant-scoped");
        let enc_domain = EncryptionDomainId::parse("tenant-kms-v1").expect("enc domain");
        let tenant_1 = tenant(0x11);
        let tenant_2 = tenant(0x22);

        let policy_t1 = DedupPoolPolicy::TenantScoped {
            tenant_id: tenant_1,
            encryption_domain: enc_domain.clone(),
        };
        let pool_root = tmp.path().join("pool-t1");
        let mut pool = CrossRepoDedupPool::create_or_open(
            pool_root.clone(),
            policy_t1.clone(),
            alg,
            32 * 1024 * 1024,
            SegmentLimits::default(),
        )
        .expect("create tenant1 pool");

        let member_a = PoolMemberKey {
            tenant_id: tenant_1,
            repository_id: repo(0xA1),
            repository_incarnation_id: incarnation(0x01),
        };
        let member_b = PoolMemberKey {
            tenant_id: tenant_1,
            repository_id: repo(0xB2),
            repository_incarnation_id: incarnation(0x02),
        };
        let member_foreign = PoolMemberKey {
            tenant_id: tenant_2,
            repository_id: repo(0xC3),
            repository_incarnation_id: incarnation(0x03),
        };

        let binding_a = pool
            .attach_member(PoolMemberRecord {
                key: member_a,
                object_format: alg,
                encryption_domain: enc_domain.clone(),
            })
            .expect("attach A");
        let binding_b = pool
            .attach_member(PoolMemberRecord {
                key: member_b,
                object_format: alg,
                encryption_domain: enc_domain.clone(),
            })
            .expect("attach B");

        // Cross-tenant attach MUST fail closed!
        let cross_err = pool
            .attach_member(PoolMemberRecord {
                key: member_foreign,
                object_format: alg,
                encryption_domain: enc_domain.clone(),
            })
            .expect_err("foreign tenant attach must refuse");
        assert_eq!(
            cross_err,
            DedupPoolRefusal::CrossTenantAttachRefused {
                pool_policy_kind: "tenant_scoped",
                member_tenant: tenant_2,
            }
        );

        let attached_a = Arc::new(
            fgit_object_fabric::AttachedDedupPool::open_from_binding(&binding_a)
                .expect("attached A"),
        );
        let attached_b = Arc::new(
            fgit_object_fabric::AttachedDedupPool::open_from_binding(&binding_b)
                .expect("attached B"),
        );

        let repo_a_root = tmp.path().join("repo-a");
        let repo_b_root = tmp.path().join("repo-b");
        let fabric_a =
            open_repo_fabric(repo_a_root.clone(), b"repo-a-ns".to_vec(), Some(attached_a));
        let fabric_b =
            open_repo_fabric(repo_b_root.clone(), b"repo-b-ns".to_vec(), Some(attached_b));

        // Seed 24 identical 8 KiB blobs into both Repo A and Repo B locally first.
        let mut oids = Vec::new();
        for idx in 0..24_u32 {
            let payload = make_payload(100 + idx, 8192);
            let obj_a = make_verified_blob(b"repo-a-ns", alg, payload.clone());
            let obj_b = make_verified_blob(b"repo-b-ns", alg, payload.clone());
            let oid = obj_a.identity();
            place_loose(&fabric_a, obj_a);
            place_loose(&fabric_b, obj_b);
            oids.push((oid, payload));
        }

        let unshared_bytes = dir_files_bytes(&repo_a_root.join("objects"))
            + dir_files_bytes(&repo_b_root.join("objects"));

        // Migrate both repos to the shared tenant pool and remove redundant local loose copies.
        for (oid, payload) in &oids {
            let r_a = pool
                .admit_object_quarantined(
                    &member_a,
                    ObjectKind::Blob,
                    payload,
                    *oid,
                    32 * 1024 * 1024,
                )
                .expect("admit A");
            let r_b = pool
                .admit_object_quarantined(
                    &member_b,
                    ObjectKind::Blob,
                    payload,
                    *oid,
                    32 * 1024 * 1024,
                )
                .expect("admit B");
            assert_eq!(r_a, r_b, "admission receipts must be indistinguishable");
            let reclaimed_a = fabric_a
                .delete_migrated_loose_object(*oid)
                .expect("delete local A");
            let reclaimed_b = fabric_b
                .delete_migrated_loose_object(*oid)
                .expect("delete local B");
            assert!(reclaimed_a > 0);
            assert!(reclaimed_b > 0);
        }

        let after_repo_bytes = dir_files_bytes(&repo_a_root.join("objects"))
            + dir_files_bytes(&repo_b_root.join("objects"));
        let pool_obj_bytes = dir_files_bytes(&pool_root.join("objects"));
        let shared_total_bytes = after_repo_bytes + pool_obj_bytes;
        assert_eq!(after_repo_bytes, 0);
        // Savings = (unshared - shared) / unshared >= 40% (in integer math: saved * 100 >= unshared * 40).
        let saved_bytes = unshared_bytes.saturating_sub(shared_total_bytes);
        assert!(
            saved_bytes.saturating_mul(100) >= unshared_bytes.saturating_mul(40),
            "expected >= 40% disk savings for {alg:?}, unshared={unshared_bytes}, shared={shared_total_bytes}"
        );

        // Both Repo A and Repo B transparently read & stream every blob from the shared pool!
        for (oid, payload) in &oids {
            let read_a = fabric_a
                .read_whole_bounded(*oid, 1024 * 1024)
                .expect("read A from pool");
            assert_eq!(read_a.object.payload(), payload.as_slice());
            assert_eq!(read_a.object.envelope().namespace(), b"repo-a-ns");

            let read_b = fabric_b
                .read_whole_bounded(*oid, 1024 * 1024)
                .expect("read B from pool");
            assert_eq!(read_b.object.payload(), payload.as_slice());
            assert_eq!(read_b.object.envelope().namespace(), b"repo-b-ns");

            let hdr = fabric_b
                .read_header_bounded(*oid, 1024 * 1024)
                .expect("header B from pool");
            assert_eq!(hdr.kind, ObjectKind::Blob);
            assert_eq!(hdr.payload_length, payload.len() as u64);

            let mut stream = fabric_a
                .open_blob_stream_bounded(*oid, 1024 * 1024)
                .expect("stream A from pool");
            let mut collected = Vec::new();
            let mut buf = [0_u8; 4096];
            loop {
                let n = stream.read_tentative(&mut buf).expect("stream read");
                if n == 0 {
                    break;
                }
                collected.extend_from_slice(&buf[..n]);
            }
            assert!(stream.is_verified());
            assert_eq!(collected, *payload);
        }

        // Foreign tenant pool has a completely disjoint namespace and shares 0 bytes.
        let policy_t2 = DedupPoolPolicy::TenantScoped {
            tenant_id: tenant_2,
            encryption_domain: enc_domain,
        };
        assert_ne!(
            derive_pool_namespace(&policy_t1, alg).unwrap(),
            derive_pool_namespace(&policy_t2, alg).unwrap()
        );
    }
}

#[test]
fn fail_closed_refusals_hash_mismatch_encryption_mismatch_and_corruption() {
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let other_alg = match alg {
            GitHashAlgorithm::Sha1 => GitHashAlgorithm::Sha256,
            GitHashAlgorithm::Sha256 => GitHashAlgorithm::Sha1,
        };
        let tmp = TempDirGuard::new("refusals");
        let enc_a = EncryptionDomainId::parse("enc-domain-alpha").expect("enc a");
        let enc_b = EncryptionDomainId::parse("enc-domain-beta").expect("enc b");
        let pool_id = PoolId::parse("fork-network-1").expect("pool id");

        let mut allowed = BTreeSet::new();
        allowed.insert(tenant(0x01));
        allowed.insert(tenant(0x02));
        let policy = DedupPoolPolicy::ExplicitSharedPool {
            pool_id,
            allowed_tenants: allowed,
            encryption_domain: enc_a.clone(),
        };

        let mut pool = CrossRepoDedupPool::create_or_open(
            tmp.path().join("explicit-pool"),
            policy,
            alg,
            32 * 1024 * 1024,
            SegmentLimits::default(),
        )
        .expect("create explicit pool");

        let m1 = PoolMemberKey {
            tenant_id: tenant(0x01),
            repository_id: repo(0x10),
            repository_incarnation_id: incarnation(0x10),
        };
        let binding = pool
            .attach_member(PoolMemberRecord {
                key: m1,
                object_format: alg,
                encryption_domain: enc_a.clone(),
            })
            .expect("attach allowed tenant 1");

        // Unlisted tenant refused fail-closed.
        let err_tenant = pool
            .attach_member(PoolMemberRecord {
                key: PoolMemberKey {
                    tenant_id: tenant(0x99),
                    repository_id: repo(0x99),
                    repository_incarnation_id: incarnation(0x99),
                },
                object_format: alg,
                encryption_domain: enc_a.clone(),
            })
            .expect_err("unlisted tenant refused");
        assert!(matches!(
            err_tenant,
            DedupPoolRefusal::CrossTenantAttachRefused { .. }
        ));

        // Mixed hash algorithm refused fail-closed.
        let err_alg = pool
            .attach_member(PoolMemberRecord {
                key: PoolMemberKey {
                    tenant_id: tenant(0x02),
                    repository_id: repo(0x20),
                    repository_incarnation_id: incarnation(0x20),
                },
                object_format: other_alg,
                encryption_domain: enc_a.clone(),
            })
            .expect_err("hash mismatch refused");
        assert_eq!(
            err_alg,
            DedupPoolRefusal::HashDomainMismatch {
                expected: alg,
                observed: other_alg,
            }
        );

        // Encryption domain mismatch refused fail-closed.
        let err_enc = pool
            .attach_member(PoolMemberRecord {
                key: PoolMemberKey {
                    tenant_id: tenant(0x02),
                    repository_id: repo(0x21),
                    repository_incarnation_id: incarnation(0x21),
                },
                object_format: alg,
                encryption_domain: enc_b.clone(),
            })
            .expect_err("enc mismatch refused");
        assert_eq!(
            err_enc,
            DedupPoolRefusal::EncryptionDomainMismatch {
                expected: enc_a,
                observed: enc_b,
            }
        );

        // Corrupt a stored pool object and assert fail-closed on verify, admit, read, and stream!
        let payload = make_payload(777, 4096);
        let oid = compute_blob_oid(alg, &payload);
        pool.admit_object_quarantined(&m1, ObjectKind::Blob, &payload, oid, 32 * 1024 * 1024)
            .expect("admit valid");
        let obj_path = pool.object_path(oid);
        let mut raw = fs::read(&obj_path).expect("read pool file");
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&obj_path, &raw).expect("corrupt pool file");

        assert!(matches!(
            pool.verify_object_in_pool(oid, None),
            Err(DedupPoolRefusal::CorruptPoolObject { .. })
        ));
        assert!(matches!(
            pool.verify_all_objects(&mut || true),
            Err(DedupPoolRefusal::CorruptPoolObject { .. })
        ));
        assert!(matches!(
            pool.admit_object_quarantined(&m1, ObjectKind::Blob, &payload, oid, 32 * 1024 * 1024),
            Err(DedupPoolRefusal::CorruptPoolObject { .. })
        ));

        let attached = Arc::new(
            fgit_object_fabric::AttachedDedupPool::open_from_binding(&binding).expect("attached"),
        );
        let fabric = open_repo_fabric(
            tmp.path().join("repo-1"),
            b"repo-1-ns".to_vec(),
            Some(attached),
        );
        let read_err = fabric
            .read_whole_bounded(oid, 1024 * 1024)
            .expect_err("corrupt pool object must fail closed on read");
        assert!(matches!(
            read_err,
            StoreRefusal::NativeObjectIdentityMismatch | StoreRefusal::PayloadCommitmentMismatch
        ));
    }
}

#[test]
fn quarantine_existence_oracle_indistinguishable_between_present_and_absent() {
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let tmp = TempDirGuard::new("oracle");
        let enc = EncryptionDomainId::parse("enc-oracle").expect("enc");
        let t1 = tenant(0x31);
        let mut pool = CrossRepoDedupPool::create_or_open(
            tmp.path().join("pool"),
            DedupPoolPolicy::TenantScoped {
                tenant_id: t1,
                encryption_domain: enc.clone(),
            },
            alg,
            32 * 1024 * 1024,
            SegmentLimits::default(),
        )
        .expect("pool");
        let m_a = PoolMemberKey {
            tenant_id: t1,
            repository_id: repo(0x01),
            repository_incarnation_id: incarnation(0x01),
        };
        let m_b = PoolMemberKey {
            tenant_id: t1,
            repository_id: repo(0x02),
            repository_incarnation_id: incarnation(0x02),
        };
        pool.attach_member(PoolMemberRecord {
            key: m_a,
            object_format: alg,
            encryption_domain: enc.clone(),
        })
        .expect("attach A");
        pool.attach_member(PoolMemberRecord {
            key: m_b,
            object_format: alg,
            encryption_domain: enc,
        })
        .expect("attach B");

        let secret_payload = make_payload(9001, 4096);
        let secret_oid = compute_blob_oid(alg, &secret_payload);
        let absent_payload = make_payload(9002, 4096);
        let absent_oid = compute_blob_oid(alg, &absent_payload);
        let wrong_payload = make_payload(9003, 4096);

        // Repo A stores secret_oid.
        let r_a = pool
            .admit_object_quarantined(&m_a, ObjectKind::Blob, &secret_payload, secret_oid, 16_384)
            .expect("A admit");

        // Probe 1: Repo B sends wrong payload claiming secret_oid (exists!) vs absent_oid (absent!)
        // Both MUST fail with identical NativeIdentityMismatch before any pool lookup!
        let err_present = pool
            .admit_object_quarantined(&m_b, ObjectKind::Blob, &wrong_payload, secret_oid, 16_384)
            .expect_err("wrong payload for existing oid");
        let err_absent = pool
            .admit_object_quarantined(&m_b, ObjectKind::Blob, &wrong_payload, absent_oid, 16_384)
            .expect_err("wrong payload for absent oid");
        assert_eq!(err_present, DedupPoolRefusal::NativeIdentityMismatch);
        assert_eq!(err_absent, DedupPoolRefusal::NativeIdentityMismatch);

        // Probe 2: Oversized payload claiming existing vs absent OID fails identically.
        let err_big_present = pool
            .admit_object_quarantined(&m_b, ObjectKind::Blob, &secret_payload, secret_oid, 1024)
            .expect_err("oversized existing");
        let err_big_absent = pool
            .admit_object_quarantined(&m_b, ObjectKind::Blob, &absent_payload, absent_oid, 1024)
            .expect_err("oversized absent");
        assert_eq!(err_big_present, err_big_absent);

        // Probe 3: Valid admission of already-present object yields identical receipt fields as first writer.
        let r_b = pool
            .admit_object_quarantined(&m_b, ObjectKind::Blob, &secret_payload, secret_oid, 16_384)
            .expect("B admit");
        assert_eq!(r_a, r_b);
    }
}

#[test]
fn multi_repo_retention_gc_ordering_and_mid_gc_cancellation() {
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let tmp = TempDirGuard::new("gc");
        let enc = EncryptionDomainId::parse("enc-gc").expect("enc");
        let t1 = tenant(0x55);
        let pool_root = tmp.path().join("pool");
        let mut pool = CrossRepoDedupPool::create_or_open(
            pool_root.clone(),
            DedupPoolPolicy::TenantScoped {
                tenant_id: t1,
                encryption_domain: enc.clone(),
            },
            alg,
            32 * 1024 * 1024,
            SegmentLimits::default(),
        )
        .expect("pool");
        let m_a = PoolMemberKey {
            tenant_id: t1,
            repository_id: repo(0xA1),
            repository_incarnation_id: incarnation(0x01),
        };
        let m_b = PoolMemberKey {
            tenant_id: t1,
            repository_id: repo(0xB2),
            repository_incarnation_id: incarnation(0x02),
        };
        pool.attach_member(PoolMemberRecord {
            key: m_a,
            object_format: alg,
            encryption_domain: enc.clone(),
        })
        .expect("attach A");
        pool.attach_member(PoolMemberRecord {
            key: m_b,
            object_format: alg,
            encryption_domain: enc,
        })
        .expect("attach B");

        let mut shared_oids = BTreeSet::new();
        for i in 0..6_u32 {
            let p = make_payload(10 + i, 2048);
            let oid = compute_blob_oid(alg, &p);
            pool.admit_object_quarantined(&m_a, ObjectKind::Blob, &p, oid, 32 * 1024 * 1024)
                .unwrap();
            pool.admit_object_quarantined(&m_b, ObjectKind::Blob, &p, oid, 32 * 1024 * 1024)
                .unwrap();
            shared_oids.insert(oid);
        }
        let mut a_only_oids = BTreeSet::new();
        for i in 0..4_u32 {
            let p = make_payload(500 + i, 2048);
            let oid = compute_blob_oid(alg, &p);
            pool.admit_object_quarantined(&m_a, ObjectKind::Blob, &p, oid, 32 * 1024 * 1024)
                .unwrap();
            a_only_oids.insert(oid);
        }

        // 1. Missing active member root MUST fail closed without deleting anything!
        let mut partial_roots = BTreeMap::new();
        partial_roots.insert(
            m_b,
            AuthenticatedMemberRetentionRoot {
                member: m_b,
                object_format: alg,
                authority_head: dummy_authority_head(2),
                generation: 2,
                retained_objects: shared_oids.clone(),
            },
        );
        assert_eq!(
            pool.gc_from_authenticated_roots(&partial_roots, true, &mut || true),
            Err(DedupPoolRefusal::MissingMemberRetentionRoots { member: m_a })
        );
        assert_eq!(pool.accounting_snapshot().unwrap().physical_objects, 10);

        // 2. Detach Repo A -> mid-GC cancellation after 1 check leaves ALL live shared objects intact + 0 scratch files!
        assert!(pool.detach_member(&m_a).unwrap());
        let mut checks = 0_usize;
        let cancel_err = pool
            .gc_from_authenticated_roots(&partial_roots, true, &mut || {
                checks += 1;
                checks <= 3
            })
            .expect_err("cancelled mid-GC");
        assert_eq!(cancel_err, DedupPoolRefusal::Cancelled);
        for oid in &shared_oids {
            pool.verify_object_in_pool(*oid, None)
                .expect("shared object intact after mid-GC cancel");
        }
        let staging_leftover = fs::read_dir(pool_root.join("staging")).unwrap().count();
        assert_eq!(staging_leftover, 0, "zero leaked staging files on cancel");

        // 3. Complete GC with Repo B active -> deletes ONLY Repo A's exclusive objects, preserves all 6 shared!
        let report_1 = pool
            .gc_from_authenticated_roots(&partial_roots, true, &mut || true)
            .expect("gc after repo A detach");
        assert_eq!(report_1.active_members, 1);
        assert_eq!(report_1.retained_objects, 6);
        assert_eq!(report_1.remaining_objects, 6);
        assert!(report_1.remaining_bytes > 0);
        for oid in &shared_oids {
            pool.verify_object_in_pool(*oid, None)
                .expect("shared object preserved for Repo B");
        }
        for oid in &a_only_oids {
            assert!(pool.verify_object_in_pool(*oid, None).is_err());
        }

        // 4. Detach Repo B -> GC reclaims ALL remaining shared pool bytes deterministically!
        assert!(pool.detach_member(&m_b).unwrap());
        let empty_roots = BTreeMap::new();
        let report_2 = pool
            .gc_from_authenticated_roots(&empty_roots, true, &mut || true)
            .expect("gc after repo B detach");
        assert_eq!(report_2.active_members, 0);
        assert_eq!(report_2.deleted_objects, 6);
        assert_eq!(report_2.remaining_objects, 0);
        assert_eq!(report_2.remaining_bytes, 0);
        assert!(report_2.freed_bytes > 0);
        assert_eq!(pool.accounting_snapshot().unwrap().physical_objects, 0);
    }
}
