#![forbid(unsafe_code)]
//! Opt-in tenant-scoped and explicit-shared-pool cross-repository object
//! deduplication (Plan §12.5, §13.7, §19.3; `AGENTS.md` §5.5;
//! `SECURITY_THREAT_MODEL.md`).
//!
//! # Security and Isolation Invariants
//!
//! 1. **Disabled by default:** [`DedupPoolPolicy::Disabled`] is the default.
//!    Repositories never share object storage unless explicitly attached to a
//!    compatible pool.
//! 2. **Strict domain partitioning:** Physical pool namespaces are derived via
//!    domain-separated SHA-256 over `(policy, tenant_or_pool_id,
//!    encryption_domain, hash_algorithm)`. Separate tenants under
//!    `TenantScoped`, separate encryption domains, and separate `SHA-1` vs
//!    `SHA-256` hash domains NEVER share physical pool directories.
//! 3. **Zero cross-tenant existence oracle:** [`CrossRepoDedupPool::admit_object_quarantined`]
//!    unconditionally performs full quarantine validation (size limits, kind
//!    check, collision-hardened `sha1dc` for `SHA-1` or native `SHA-256`
//!    verification, and strong payload commitment computation) BEFORE touching
//!    pool object storage, and returns an identical [`QuarantinedAdmissionReceipt`]
//!    whether or not another member already placed the object.
//! 4. **Authenticated multi-repo retention-root GC:** [`CrossRepoDedupPool::gc_from_authenticated_roots`]
//!    requires live authenticated `RepositoryAuthorityHead` object closures
//!    from EVERY registered active member in the pool; any missing member root
//!    fails closed before a single object is deleted.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fgit_crypto::{
    DigestHasher, GitObjectFormat, GitObjectKind, Sha256Hasher, screened_git_object_id,
    sha256_digest,
};
use fgit_types::{
    GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RepositoryId, RepositoryIncarnationId,
    TenantId,
};

use crate::fabric::{StoreRefusal, VerifiedObject};
use crate::local::{BackingFileStamp, StoredObjectHeader, bounded_read, hex, sync_directory};
use crate::{Commitment, CryptoDigest, DigestAlgorithm, ObjectEnvelope, ObjectKind, SegmentLimits};

const POOL_META_MAGIC: &[u8; 4] = b"FGDP";
const BINDING_MAGIC: &[u8; 4] = b"FGDB";
const RETENTION_MAGIC: &[u8; 4] = b"FGDR";
const OBJECT_MAGIC: &[u8; 4] = b"FGOB";
const FORMAT_VERSION: u16 = 1;
const POOL_NAMESPACE_DOMAIN: &[u8] = b"frankengit/dedup-pool-namespace/v1\0";
const POOL_RETENTION_DOMAIN: &[u8] = b"frankengit/dedup-pool-retention-root/v1\0";
const POOL_CODEC_NAMESPACE: &[u8] = b"git-native-v1";
const MAX_SLUG_BYTES: usize = 64;
const MAX_META_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ALLOWED_TENANTS: usize = 4_096;
const MAX_MEMBERS: usize = 65_536;
const MAX_POOL_SCAN_OBJECTS: usize = 1_000_000;

/// Filename of the repository-side canonical dedup pool binding record inside a
/// repository `<storage_root>`. Absence means [`DedupPoolPolicy::Disabled`].
pub const REPOSITORY_BINDING_FILENAME: &str = "dedup_pool_binding.fgdp";

static POOL_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validated canonical identifier for an explicit shared deduplication pool.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolId(String);

impl PoolId {
    /// Validates and wraps a canonical pool slug (`[a-z0-9][a-z0-9._-]{0,63}`).
    pub fn parse(raw: &str) -> Result<Self, DedupPoolRefusal> {
        validate_slug(raw, "pool_id")?;
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PoolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated canonical identifier for an encryption domain aligned with a dedup
/// pool (Plan §12.5, §13.7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncryptionDomainId(String);

impl EncryptionDomainId {
    /// Validates and wraps an encryption domain slug (`[a-z0-9][a-z0-9._-]{0,63}`).
    pub fn parse(raw: &str) -> Result<Self, DedupPoolRefusal> {
        validate_slug(raw, "encryption_domain")?;
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EncryptionDomainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_slug(raw: &str, field: &'static str) -> Result<(), DedupPoolRefusal> {
    if raw.is_empty() || raw.len() > MAX_SLUG_BYTES || raw.contains("..") {
        return Err(DedupPoolRefusal::InvalidIdentifier { field });
    }
    let bytes = raw.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(DedupPoolRefusal::InvalidIdentifier { field });
    }
    if !bytes
        .iter()
        .all(|b| matches!(*b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(DedupPoolRefusal::InvalidIdentifier { field });
    }
    Ok(())
}

/// Opt-in cross-repository deduplication policy (Plan §12.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DedupPoolPolicy {
    /// Default policy: zero cross-repository or cross-tenant object sharing.
    #[default]
    Disabled,
    /// Deduplicate objects strictly across repositories owned by `tenant_id`
    /// within the same `encryption_domain` and `GitHashAlgorithm`.
    TenantScoped {
        tenant_id: TenantId,
        encryption_domain: EncryptionDomainId,
    },
    /// Deduplicate objects across an explicit operator-configured shared pool
    /// (e.g., fork network) whose membership is restricted to `allowed_tenants`,
    /// `encryption_domain`, and one `GitHashAlgorithm`.
    ExplicitSharedPool {
        pool_id: PoolId,
        allowed_tenants: BTreeSet<TenantId>,
        encryption_domain: EncryptionDomainId,
    },
}

impl DedupPoolPolicy {
    /// Returns the human-readable policy kind label.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::TenantScoped { .. } => "tenant_scoped",
            Self::ExplicitSharedPool { .. } => "explicit_shared_pool",
        }
    }

    /// Returns the encryption domain aligned with this pool, or `None` when disabled.
    #[must_use]
    pub const fn encryption_domain(&self) -> Option<&EncryptionDomainId> {
        match self {
            Self::Disabled => None,
            Self::TenantScoped {
                encryption_domain, ..
            }
            | Self::ExplicitSharedPool {
                encryption_domain, ..
            } => Some(encryption_domain),
        }
    }

    /// Checks whether `tenant_id` is authorized to join a pool governed by this policy.
    pub fn check_tenant_allowed(&self, tenant_id: TenantId) -> Result<(), DedupPoolRefusal> {
        match self {
            Self::Disabled => Err(DedupPoolRefusal::DisabledByDefault),
            Self::TenantScoped {
                tenant_id: expected,
                ..
            } => {
                if tenant_id == *expected {
                    Ok(())
                } else {
                    Err(DedupPoolRefusal::CrossTenantAttachRefused {
                        pool_policy_kind: self.kind_name(),
                        member_tenant: tenant_id,
                    })
                }
            }
            Self::ExplicitSharedPool {
                allowed_tenants, ..
            } => {
                if allowed_tenants.is_empty() {
                    return Err(DedupPoolRefusal::EmptyAllowedTenants);
                }
                if allowed_tenants.contains(&tenant_id) {
                    Ok(())
                } else {
                    Err(DedupPoolRefusal::CrossTenantAttachRefused {
                        pool_policy_kind: self.kind_name(),
                        member_tenant: tenant_id,
                    })
                }
            }
        }
    }
}

/// Canonical repository incarnation membership key inside a dedup pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolMemberKey {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub repository_incarnation_id: RepositoryIncarnationId,
}

/// Registered member descriptor stored inside canonical `pool.meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolMemberRecord {
    pub key: PoolMemberKey,
    pub object_format: GitHashAlgorithm,
    pub encryption_domain: EncryptionDomainId,
}

/// Canonical repository-side binding persisted at `<repo_storage_root>/dedup_pool_binding.fgdp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupPoolBinding {
    pub pool_root: PathBuf,
    pub policy: DedupPoolPolicy,
    pub pool_namespace: Vec<u8>,
    pub hash_algorithm: GitHashAlgorithm,
    pub encryption_domain: EncryptionDomainId,
    pub member: PoolMemberKey,
}

impl DedupPoolBinding {
    /// Verifies this binding matches the authenticated repository identity and format.
    pub fn verify_against_repository(
        &self,
        tenant_id: TenantId,
        repository_id: RepositoryId,
        repository_incarnation_id: RepositoryIncarnationId,
        object_format: GitHashAlgorithm,
    ) -> Result<(), DedupPoolRefusal> {
        if self.member.tenant_id != tenant_id
            || self.member.repository_id != repository_id
            || self.member.repository_incarnation_id != repository_incarnation_id
        {
            return Err(DedupPoolRefusal::MemberIdentityMismatch);
        }
        if self.hash_algorithm != object_format {
            return Err(DedupPoolRefusal::HashDomainMismatch {
                expected: self.hash_algorithm,
                observed: object_format,
            });
        }
        self.policy.check_tenant_allowed(tenant_id)?;
        let expected_domain = self
            .policy
            .encryption_domain()
            .ok_or(DedupPoolRefusal::DisabledByDefault)?;
        if *expected_domain != self.encryption_domain {
            return Err(DedupPoolRefusal::EncryptionDomainMismatch {
                expected: expected_domain.clone(),
                observed: self.encryption_domain.clone(),
            });
        }
        let derived_ns = derive_pool_namespace(&self.policy, self.hash_algorithm)?;
        if self.pool_namespace != derived_ns {
            return Err(DedupPoolRefusal::PoolNamespaceMismatch);
        }
        Ok(())
    }

    /// Canonical filesystem path of the binding record under `storage_root`.
    #[must_use]
    pub fn binding_path(storage_root: &Path) -> PathBuf {
        storage_root.join(REPOSITORY_BINDING_FILENAME)
    }

    /// Atomically persists this binding inside `storage_root`.
    pub fn write_atomic(&self, storage_root: &Path) -> Result<(), DedupPoolRefusal> {
        let encoded = self.encode()?;
        // Durably record `dedup-pool-v1` BEFORE making `dedup_pool_binding.fgdp`
        // visible (`frankengit-rollback-after-bulk-push-015yy`).
        crate::local::record_storage_features_atomic(
            storage_root,
            &[crate::local::KnownStorageFeature::DedupPoolV1],
        )
        .map_err(map_store_meta_err)?;
        let path = Self::binding_path(storage_root);
        let stage_dir = storage_root.join("staging");
        create_dir_synced(&stage_dir)?;
        write_atomic_file(&stage_dir, &path, &encoded)
    }

    /// Loads and verifies an existing binding inside `storage_root`, returning
    /// `Ok(None)` when absent (`DedupPoolPolicy::Disabled`).
    pub fn load_if_present(storage_root: &Path) -> Result<Option<Self>, DedupPoolRefusal> {
        let path = Self::binding_path(storage_root);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(DedupPoolRefusal::CorruptPoolMetadata(
                        "dedup_pool_binding.fgdp is not a regular file",
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(DedupPoolRefusal::Io {
                    operation: "stat_binding",
                    kind: err.kind(),
                });
            }
        }
        let bytes = bounded_read::read(&path, MAX_META_BYTES).map_err(map_store_meta_err)?;
        Self::decode(&bytes).map(Some)
    }

    /// Removes the repository binding file if present and syncs `storage_root`.
    pub fn remove_if_present(storage_root: &Path) -> Result<bool, DedupPoolRefusal> {
        let path = Self::binding_path(storage_root);
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_directory(storage_root).map_err(|_| DedupPoolRefusal::Io {
                    operation: "sync_storage_root_after_detach",
                    kind: std::io::ErrorKind::Other,
                })?;
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(DedupPoolRefusal::Io {
                operation: "remove_binding",
                kind: err.kind(),
            }),
        }
    }

    fn encode(&self) -> Result<Vec<u8>, DedupPoolRefusal> {
        let pool_root_str = self
            .pool_root
            .to_str()
            .ok_or(DedupPoolRefusal::InvalidIdentifier { field: "pool_root" })?;
        let mut out = Vec::new();
        out.extend_from_slice(BINDING_MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        write_prefixed_bytes(&mut out, pool_root_str.as_bytes())?;
        encode_policy(&mut out, &self.policy)?;
        write_prefixed_bytes(&mut out, &self.pool_namespace)?;
        out.extend_from_slice(&self.hash_algorithm.code_point().to_be_bytes());
        write_prefixed_bytes(&mut out, self.encryption_domain.as_str().as_bytes())?;
        encode_member_key(&mut out, &self.member);
        let checksum = sha256_digest(&out);
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, DedupPoolRefusal> {
        let body = verify_trailing_checksum(bytes, BINDING_MAGIC)?;
        let mut cursor = BinaryCursor::new(body);
        let pool_root_bytes = cursor.read_prefixed_bytes(4096)?;
        let pool_root_str = std::str::from_utf8(pool_root_bytes)
            .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("non-utf8 pool_root"))?;
        let policy = decode_policy(&mut cursor)?;
        let pool_namespace = cursor.read_prefixed_bytes(256)?.to_vec();
        let hash_algorithm = decode_hash_algorithm(&mut cursor)?;
        let enc_bytes = cursor.read_prefixed_bytes(MAX_SLUG_BYTES)?;
        let enc_str = std::str::from_utf8(enc_bytes)
            .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("non-utf8 encryption_domain"))?;
        let encryption_domain = EncryptionDomainId::parse(enc_str)?;
        let member = decode_member_key(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(DedupPoolRefusal::CorruptPoolMetadata(
                "trailing bytes in binding",
            ));
        }
        Ok(Self {
            pool_root: PathBuf::from(pool_root_str),
            policy,
            pool_namespace,
            hash_algorithm,
            encryption_domain,
            member,
        })
    }
}

/// Typed fail-closed refusals for cross-repository deduplication pools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DedupPoolRefusal {
    DisabledByDefault,
    InvalidIdentifier {
        field: &'static str,
    },
    EmptyAllowedTenants,
    CrossTenantAttachRefused {
        pool_policy_kind: &'static str,
        member_tenant: TenantId,
    },
    HashDomainMismatch {
        expected: GitHashAlgorithm,
        observed: GitHashAlgorithm,
    },
    EncryptionDomainMismatch {
        expected: EncryptionDomainId,
        observed: EncryptionDomainId,
    },
    PoolNamespaceMismatch,
    MemberNotRegistered {
        member: PoolMemberKey,
    },
    MemberIdentityMismatch,
    MissingMemberRetentionRoots {
        member: PoolMemberKey,
    },
    PayloadTooLarge {
        offered: u64,
        maximum: u64,
    },
    UnsupportedObjectKind,
    CollisionAttackDetected,
    NativeIdentityMismatch,
    CorruptPoolMetadata(&'static str),
    CorruptPoolObject {
        identity: GitOid,
        reason: &'static str,
    },
    PoolScanLimitExceeded {
        maximum: usize,
    },
    ConcurrentMembershipChanged,
    Cancelled,
    Io {
        operation: &'static str,
        kind: std::io::ErrorKind,
    },
}

impl fmt::Display for DedupPoolRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisabledByDefault => {
                f.write_str("cross-repository deduplication is disabled by default")
            }
            Self::InvalidIdentifier { field } => {
                write!(f, "invalid dedup pool identifier: {field}")
            }
            Self::EmptyAllowedTenants => {
                f.write_str("explicit shared pool must allow at least one tenant")
            }
            Self::CrossTenantAttachRefused {
                pool_policy_kind,
                member_tenant,
            } => write!(
                f,
                "cross-tenant attach refused by {pool_policy_kind} policy for tenant {member_tenant}"
            ),
            Self::HashDomainMismatch { expected, observed } => write!(
                f,
                "dedup pool hash domain mismatch: expected {expected:?}, observed {observed:?}"
            ),
            Self::EncryptionDomainMismatch { expected, observed } => write!(
                f,
                "dedup pool encryption domain mismatch: expected {expected}, observed {observed}"
            ),
            Self::PoolNamespaceMismatch => {
                f.write_str("dedup pool namespace does not match canonical policy derivation")
            }
            Self::MemberNotRegistered { member } => write!(
                f,
                "repository {}/{} (incarnation {}) is not registered in dedup pool",
                member.tenant_id, member.repository_id, member.repository_incarnation_id
            ),
            Self::MemberIdentityMismatch => {
                f.write_str("repository binding identity does not match opened repository")
            }
            Self::MissingMemberRetentionRoots { member } => write!(
                f,
                "missing authenticated retention roots for active pool member {}/{} (incarnation {})",
                member.tenant_id, member.repository_id, member.repository_incarnation_id
            ),
            Self::PayloadTooLarge { offered, maximum } => write!(
                f,
                "quarantined object payload ({offered} bytes) exceeds limit ({maximum} bytes)"
            ),
            Self::UnsupportedObjectKind => {
                f.write_str("internal object kind is unsupported in Git dedup pool")
            }
            Self::CollisionAttackDetected => {
                f.write_str("SHA-1 collision attack detected during dedup quarantine validation")
            }
            Self::NativeIdentityMismatch => {
                f.write_str("object payload does not match declared Git OID")
            }
            Self::CorruptPoolMetadata(reason) => {
                write!(f, "corrupt dedup pool metadata: {reason}")
            }
            Self::CorruptPoolObject { identity, reason } => {
                write!(f, "corrupt dedup pool object {identity}: {reason}")
            }
            Self::PoolScanLimitExceeded { maximum } => {
                write!(f, "dedup pool physical inventory exceeds limit {maximum}")
            }
            Self::ConcurrentMembershipChanged => {
                f.write_str("dedup pool membership changed concurrently during GC; retry")
            }
            Self::Cancelled => f.write_str("dedup pool operation cancelled cleanly"),
            Self::Io { operation, kind } => {
                write!(f, "dedup pool I/O failed during {operation}: {kind}")
            }
        }
    }
}

impl Error for DedupPoolRefusal {}

/// Indistinguishable receipt emitted by [`CrossRepoDedupPool::admit_object_quarantined`].
///
/// Deliberately omits any `already_present` or `deduplicated` bit so callers
/// across repositories cannot use admission responses as an existence oracle
/// (`SECURITY_THREAT_MODEL.md`, Plan §12.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedAdmissionReceipt {
    pub identity: GitOid,
    pub kind: ObjectKind,
    pub payload_length: u64,
    pub payload_commitment: Commitment,
}

/// Authenticated retention roots supplied for one active pool member from its
/// live `RepositoryAuthorityHead` (`AGENTS.md` §5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedMemberRetentionRoot {
    pub member: PoolMemberKey,
    pub object_format: GitHashAlgorithm,
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation: u64,
    pub retained_objects: BTreeSet<GitOid>,
}

/// Deterministic report returned by [`CrossRepoDedupPool::gc_from_authenticated_roots`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupPoolGcReport {
    pub apply: bool,
    pub active_members: usize,
    pub retained_objects: usize,
    pub unreferenced_objects: usize,
    pub deleted_objects: usize,
    pub reclaimable_bytes: u64,
    pub freed_bytes: u64,
    pub remaining_objects: usize,
    pub remaining_bytes: u64,
    pub swept_staging_files: usize,
    pub retention_root_digest: Commitment,
}

/// Deterministic report returned by [`CrossRepoDedupPool::verify_all_objects`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupPoolVerifyReport {
    pub hash_algorithm: GitHashAlgorithm,
    pub active_members: usize,
    pub verified_objects: usize,
    pub verified_bytes: u64,
}

/// Trusted-local operator accounting snapshot of a dedup pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupPoolAccountingSnapshot {
    pub policy: DedupPoolPolicy,
    pub hash_algorithm: GitHashAlgorithm,
    pub encryption_domain: EncryptionDomainId,
    pub pool_namespace_hex: String,
    pub active_members: Vec<PoolMemberKey>,
    pub physical_objects: usize,
    pub physical_bytes: u64,
}

/// Derives the canonical domain-separated 32-byte pool namespace bound to
/// `(policy, tenant_or_pool_id, encryption_domain, hash_algorithm)`.
pub fn derive_pool_namespace(
    policy: &DedupPoolPolicy,
    hash_algorithm: GitHashAlgorithm,
) -> Result<Vec<u8>, DedupPoolRefusal> {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, POOL_NAMESPACE_DOMAIN);
    match policy {
        DedupPoolPolicy::Disabled => return Err(DedupPoolRefusal::DisabledByDefault),
        DedupPoolPolicy::TenantScoped {
            tenant_id,
            encryption_domain,
        } => {
            DigestHasher::update(&mut hasher, &[1]);
            DigestHasher::update(&mut hasher, tenant_id.as_bytes());
            DigestHasher::update(
                &mut hasher,
                &(encryption_domain.as_str().len() as u16).to_be_bytes(),
            );
            DigestHasher::update(&mut hasher, encryption_domain.as_str().as_bytes());
        }
        DedupPoolPolicy::ExplicitSharedPool {
            pool_id,
            allowed_tenants,
            encryption_domain,
        } => {
            if allowed_tenants.is_empty() {
                return Err(DedupPoolRefusal::EmptyAllowedTenants);
            }
            DigestHasher::update(&mut hasher, &[2]);
            DigestHasher::update(&mut hasher, &(pool_id.as_str().len() as u16).to_be_bytes());
            DigestHasher::update(&mut hasher, pool_id.as_str().as_bytes());
            DigestHasher::update(
                &mut hasher,
                &(encryption_domain.as_str().len() as u16).to_be_bytes(),
            );
            DigestHasher::update(&mut hasher, encryption_domain.as_str().as_bytes());
            // Note: allowed_tenants is enforced at attach/open time and stored
            // canonically in pool.meta; pool_id + encryption_domain + hash_algorithm
            // uniquely partitions the physical pool namespace.
        }
    }
    DigestHasher::update(&mut hasher, &hash_algorithm.code_point().to_be_bytes());
    Ok(DigestHasher::finish(hasher).to_vec())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PoolMetadata {
    policy: DedupPoolPolicy,
    hash_algorithm: GitHashAlgorithm,
    encryption_domain: EncryptionDomainId,
    pool_namespace: Vec<u8>,
    members: BTreeMap<PoolMemberKey, PoolMemberRecord>,
}

impl PoolMetadata {
    fn encode(&self) -> Result<Vec<u8>, DedupPoolRefusal> {
        let mut out = Vec::new();
        out.extend_from_slice(POOL_META_MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        encode_policy(&mut out, &self.policy)?;
        out.extend_from_slice(&self.hash_algorithm.code_point().to_be_bytes());
        write_prefixed_bytes(&mut out, self.encryption_domain.as_str().as_bytes())?;
        write_prefixed_bytes(&mut out, &self.pool_namespace)?;
        let member_count = u32::try_from(self.members.len())
            .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("member count overflow"))?;
        out.extend_from_slice(&member_count.to_be_bytes());
        for record in self.members.values() {
            encode_member_key(&mut out, &record.key);
            out.extend_from_slice(&record.object_format.code_point().to_be_bytes());
            write_prefixed_bytes(&mut out, record.encryption_domain.as_str().as_bytes())?;
        }
        let checksum = sha256_digest(&out);
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, DedupPoolRefusal> {
        let body = verify_trailing_checksum(bytes, POOL_META_MAGIC)?;
        let mut cursor = BinaryCursor::new(body);
        let policy = decode_policy(&mut cursor)?;
        let hash_algorithm = decode_hash_algorithm(&mut cursor)?;
        let enc_bytes = cursor.read_prefixed_bytes(MAX_SLUG_BYTES)?;
        let enc_str = std::str::from_utf8(enc_bytes)
            .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("non-utf8 encryption_domain"))?;
        let encryption_domain = EncryptionDomainId::parse(enc_str)?;
        let pool_namespace = cursor.read_prefixed_bytes(256)?.to_vec();
        let derived = derive_pool_namespace(&policy, hash_algorithm)?;
        if pool_namespace != derived {
            return Err(DedupPoolRefusal::PoolNamespaceMismatch);
        }
        let expected_domain = policy
            .encryption_domain()
            .ok_or(DedupPoolRefusal::DisabledByDefault)?;
        if *expected_domain != encryption_domain {
            return Err(DedupPoolRefusal::EncryptionDomainMismatch {
                expected: expected_domain.clone(),
                observed: encryption_domain,
            });
        }
        let count = usize::try_from(cursor.read_u32()?)
            .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("member count overflow"))?;
        if count > MAX_MEMBERS {
            return Err(DedupPoolRefusal::CorruptPoolMetadata("too many members"));
        }
        let mut members = BTreeMap::new();
        for _ in 0..count {
            let key = decode_member_key(&mut cursor)?;
            let object_format = decode_hash_algorithm(&mut cursor)?;
            let m_enc_bytes = cursor.read_prefixed_bytes(MAX_SLUG_BYTES)?;
            let m_enc_str = std::str::from_utf8(m_enc_bytes).map_err(|_| {
                DedupPoolRefusal::CorruptPoolMetadata("non-utf8 member encryption_domain")
            })?;
            let m_enc = EncryptionDomainId::parse(m_enc_str)?;
            if object_format != hash_algorithm
                || m_enc != encryption_domain
                || policy.check_tenant_allowed(key.tenant_id).is_err()
            {
                return Err(DedupPoolRefusal::CorruptPoolMetadata(
                    "member record violates pool policy invariants",
                ));
            }
            if members
                .insert(
                    key,
                    PoolMemberRecord {
                        key,
                        object_format,
                        encryption_domain: m_enc,
                    },
                )
                .is_some()
            {
                return Err(DedupPoolRefusal::CorruptPoolMetadata("duplicate member"));
            }
        }
        if !cursor.is_empty() {
            return Err(DedupPoolRefusal::CorruptPoolMetadata(
                "trailing bytes in pool.meta",
            ));
        }
        Ok(Self {
            policy,
            hash_algorithm,
            encryption_domain,
            pool_namespace,
            members,
        })
    }
}

/// Read-only verified pool backing attached to one repository's
/// [`LocalFilesystemFabric`](crate::local::LocalFilesystemFabric).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedDedupPool {
    pool_root: PathBuf,
    policy: DedupPoolPolicy,
    pool_namespace: Vec<u8>,
    hash_algorithm: GitHashAlgorithm,
    encryption_domain: EncryptionDomainId,
    member: PoolMemberKey,
}

impl AttachedDedupPool {
    /// Opens and verifies a read-only handle from a repository's canonical
    /// [`DedupPoolBinding`] against the pool's live `pool.meta` on disk.
    pub fn open_from_binding(binding: &DedupPoolBinding) -> Result<Self, DedupPoolRefusal> {
        let meta = load_pool_meta(&binding.pool_root)?;
        if meta.hash_algorithm != binding.hash_algorithm {
            return Err(DedupPoolRefusal::HashDomainMismatch {
                expected: meta.hash_algorithm,
                observed: binding.hash_algorithm,
            });
        }
        if meta.encryption_domain != binding.encryption_domain {
            return Err(DedupPoolRefusal::EncryptionDomainMismatch {
                expected: meta.encryption_domain,
                observed: binding.encryption_domain.clone(),
            });
        }
        if meta.policy != binding.policy || meta.pool_namespace != binding.pool_namespace {
            return Err(DedupPoolRefusal::PoolNamespaceMismatch);
        }
        if !meta.members.contains_key(&binding.member) {
            return Err(DedupPoolRefusal::MemberNotRegistered {
                member: binding.member,
            });
        }
        Ok(Self {
            pool_root: binding.pool_root.clone(),
            policy: meta.policy,
            pool_namespace: meta.pool_namespace,
            hash_algorithm: meta.hash_algorithm,
            encryption_domain: meta.encryption_domain,
            member: binding.member,
        })
    }

    #[must_use]
    pub fn pool_root(&self) -> &Path {
        &self.pool_root
    }

    #[must_use]
    pub fn pool_namespace(&self) -> &[u8] {
        &self.pool_namespace
    }

    #[must_use]
    pub const fn hash_algorithm(&self) -> GitHashAlgorithm {
        self.hash_algorithm
    }

    #[must_use]
    pub const fn policy(&self) -> &DedupPoolPolicy {
        &self.policy
    }

    #[must_use]
    pub const fn encryption_domain(&self) -> &EncryptionDomainId {
        &self.encryption_domain
    }

    #[must_use]
    pub const fn member(&self) -> PoolMemberKey {
        self.member
    }

    #[must_use]
    pub fn object_path(&self, identity: GitOid) -> PathBuf {
        pool_object_path(&self.pool_root, &self.pool_namespace, identity)
    }

    #[must_use]
    pub(crate) fn backing_file_stamp(&self, identity: GitOid) -> Option<BackingFileStamp> {
        if identity.algorithm() != self.hash_algorithm {
            return None;
        }
        BackingFileStamp::from_path(self.object_path(identity))
    }

    pub(crate) fn load_object_within(
        &self,
        identity: GitOid,
        maximum_payload: Option<u64>,
        target_namespace: &[u8],
        max_stored_object_bytes: u64,
        envelope_limits: &SegmentLimits,
    ) -> Result<VerifiedObject, StoreRefusal> {
        if identity.algorithm() != self.hash_algorithm {
            return Err(StoreRefusal::NativeObjectIdentityMismatch);
        }
        let path = self.object_path(identity);
        let bytes = match maximum_payload {
            Some(maximum) => bounded_read::read_object(
                &path,
                max_stored_object_bytes,
                envelope_limits.max_envelope_bytes,
                maximum,
            )?,
            None => bounded_read::read(&path, max_stored_object_bytes)?,
        };
        let (pool_envelope, payload) = decode_and_verify_fgob(
            &bytes,
            &self.pool_namespace,
            identity,
            maximum_payload,
            envelope_limits,
        )?;
        // Verify full native Git identity + strong payload commitment on pool bytes.
        let verified_pool = VerifiedObject::new(pool_envelope, payload)?;
        if verified_pool.identity() != identity {
            return Err(StoreRefusal::StoredObjectReconstructionMismatch {
                requested: identity,
                reconstructed: verified_pool.identity(),
            });
        }
        let env = verified_pool.envelope();
        let repo_envelope = ObjectEnvelope::new(
            target_namespace.to_vec(),
            env.object_identity(),
            env.object_kind(),
            env.declared_length(),
            env.payload_commitment(),
            env.codec_namespace().to_vec(),
            env.logical_content_identity(),
            env.manifest_reference(),
            envelope_limits,
        )?;
        VerifiedObject::new(repo_envelope, verified_pool.payload().to_vec())
    }

    pub(crate) fn read_header_bounded(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
        max_stored_object_bytes: u64,
        envelope_limits: &SegmentLimits,
    ) -> Result<StoredObjectHeader, StoreRefusal> {
        if identity.algorithm() != self.hash_algorithm {
            return Err(StoreRefusal::NativeObjectIdentityMismatch);
        }
        let (bytes, stored) = bounded_read::read_envelope(
            &self.object_path(identity),
            max_stored_object_bytes,
            envelope_limits.max_envelope_bytes,
        )?;
        let envelope = ObjectEnvelope::decode(&bytes, envelope_limits)?;
        if envelope.namespace() != self.pool_namespace.as_slice() {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        if envelope.object_identity() != identity {
            return Err(StoreRefusal::StoredObjectReconstructionMismatch {
                requested: identity,
                reconstructed: envelope.object_identity(),
            });
        }
        if envelope.declared_length() != stored {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        if stored > maximum_payload_bytes {
            return Err(StoreRefusal::StreamingBudgetExceeded {
                offered: stored,
                maximum: maximum_payload_bytes,
            });
        }
        Ok(StoredObjectHeader {
            kind: envelope.object_kind(),
            payload_length: stored,
        })
    }

    pub(crate) fn open_native_stream_parts(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
        expected_kind: Option<ObjectKind>,
        target_namespace: &[u8],
        max_stored_object_bytes: u64,
        envelope_limits: &SegmentLimits,
    ) -> Result<(File, ObjectEnvelope, u64), StoreRefusal> {
        if identity.algorithm() != self.hash_algorithm {
            return Err(StoreRefusal::NativeObjectIdentityMismatch);
        }
        let (file, bytes, stored) = bounded_read::open_envelope(
            &self.object_path(identity),
            max_stored_object_bytes,
            envelope_limits.max_envelope_bytes,
        )?;
        let envelope = ObjectEnvelope::decode(&bytes, envelope_limits)?;
        if envelope.namespace() != self.pool_namespace.as_slice() {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        if envelope.object_identity() != identity {
            return Err(StoreRefusal::StoredObjectReconstructionMismatch {
                requested: identity,
                reconstructed: envelope.object_identity(),
            });
        }
        if expected_kind.is_some_and(|kind| envelope.object_kind() != kind) {
            return Err(StoreRefusal::NativeObjectIdentityMismatch);
        }
        if envelope.declared_length() != stored {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        if stored > maximum_payload_bytes {
            return Err(StoreRefusal::StreamingBudgetExceeded {
                offered: stored,
                maximum: maximum_payload_bytes,
            });
        }
        let repo_envelope = ObjectEnvelope::new(
            target_namespace.to_vec(),
            envelope.object_identity(),
            envelope.object_kind(),
            envelope.declared_length(),
            envelope.payload_commitment(),
            envelope.codec_namespace().to_vec(),
            envelope.logical_content_identity(),
            envelope.manifest_reference(),
            envelope_limits,
        )?;
        Ok((file, repo_envelope, stored))
    }
}

/// Canonical cross-repository deduplication pool storage engine.
#[derive(Debug, Clone)]
pub struct CrossRepoDedupPool {
    root: PathBuf,
    meta: PoolMetadata,
    max_stored_object_bytes: u64,
    envelope_limits: SegmentLimits,
}

impl CrossRepoDedupPool {
    /// Creates a new deduplication pool or opens an existing one, strictly
    /// enforcing policy, tenant, encryption-domain, and hash-domain alignment.
    pub fn create_or_open(
        root: PathBuf,
        policy: DedupPoolPolicy,
        hash_algorithm: GitHashAlgorithm,
        max_stored_object_bytes: u64,
        envelope_limits: SegmentLimits,
    ) -> Result<Self, DedupPoolRefusal> {
        let encryption_domain = policy
            .encryption_domain()
            .ok_or(DedupPoolRefusal::DisabledByDefault)?
            .clone();
        if let DedupPoolPolicy::ExplicitSharedPool {
            allowed_tenants, ..
        } = &policy
            && allowed_tenants.is_empty()
        {
            return Err(DedupPoolRefusal::EmptyAllowedTenants);
        }
        let pool_namespace = derive_pool_namespace(&policy, hash_algorithm)?;
        let meta_path = pool_meta_path(&root);
        if fs::symlink_metadata(&meta_path).is_ok() {
            let existing = load_pool_meta(&root)?;
            if existing.hash_algorithm != hash_algorithm {
                return Err(DedupPoolRefusal::HashDomainMismatch {
                    expected: existing.hash_algorithm,
                    observed: hash_algorithm,
                });
            }
            if existing.encryption_domain != encryption_domain {
                return Err(DedupPoolRefusal::EncryptionDomainMismatch {
                    expected: existing.encryption_domain,
                    observed: encryption_domain,
                });
            }
            if existing.policy != policy {
                if let (
                    DedupPoolPolicy::TenantScoped { .. },
                    DedupPoolPolicy::TenantScoped {
                        tenant_id: incoming,
                        ..
                    },
                ) = (&existing.policy, &policy)
                {
                    return Err(DedupPoolRefusal::CrossTenantAttachRefused {
                        pool_policy_kind: existing.policy.kind_name(),
                        member_tenant: *incoming,
                    });
                }
                return Err(DedupPoolRefusal::PoolNamespaceMismatch);
            }
            return Ok(Self {
                root,
                meta: existing,
                max_stored_object_bytes,
                envelope_limits,
            });
        }

        for dir in [
            root.clone(),
            root.join("staging"),
            root.join("objects"),
            root.join("retention"),
        ] {
            create_dir_synced(&dir)?;
        }
        let meta = PoolMetadata {
            policy,
            hash_algorithm,
            encryption_domain,
            pool_namespace,
            members: BTreeMap::new(),
        };
        let encoded = meta.encode()?;
        write_atomic_file(&root.join("staging"), &meta_path, &encoded)?;
        Ok(Self {
            root,
            meta,
            max_stored_object_bytes,
            envelope_limits,
        })
    }

    /// Opens an already initialized pool strictly verifying its canonical metadata.
    pub fn open_existing(
        root: PathBuf,
        max_stored_object_bytes: u64,
        envelope_limits: SegmentLimits,
    ) -> Result<Self, DedupPoolRefusal> {
        let meta = load_pool_meta(&root)?;
        Ok(Self {
            root,
            meta,
            max_stored_object_bytes,
            envelope_limits,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub const fn policy(&self) -> &DedupPoolPolicy {
        &self.meta.policy
    }

    #[must_use]
    pub const fn hash_algorithm(&self) -> GitHashAlgorithm {
        self.meta.hash_algorithm
    }

    #[must_use]
    pub const fn encryption_domain(&self) -> &EncryptionDomainId {
        &self.meta.encryption_domain
    }

    #[must_use]
    pub fn pool_namespace(&self) -> &[u8] {
        &self.meta.pool_namespace
    }

    #[must_use]
    pub fn object_path(&self, identity: GitOid) -> PathBuf {
        pool_object_path(&self.root, &self.meta.pool_namespace, identity)
    }

    /// Attaches one repository incarnation to this pool, refusing cross-tenant,
    /// hash-domain, or encryption-domain mismatches fail-closed.
    pub fn attach_member(
        &mut self,
        member: PoolMemberRecord,
    ) -> Result<DedupPoolBinding, DedupPoolRefusal> {
        if member.object_format != self.meta.hash_algorithm {
            return Err(DedupPoolRefusal::HashDomainMismatch {
                expected: self.meta.hash_algorithm,
                observed: member.object_format,
            });
        }
        if member.encryption_domain != self.meta.encryption_domain {
            return Err(DedupPoolRefusal::EncryptionDomainMismatch {
                expected: self.meta.encryption_domain.clone(),
                observed: member.encryption_domain,
            });
        }
        self.meta
            .policy
            .check_tenant_allowed(member.key.tenant_id)?;

        // Reload fresh metadata before mutating so concurrent attachments are preserved.
        let mut fresh = load_pool_meta(&self.root)?;
        if fresh.policy != self.meta.policy
            || fresh.hash_algorithm != self.meta.hash_algorithm
            || fresh.encryption_domain != self.meta.encryption_domain
        {
            return Err(DedupPoolRefusal::PoolNamespaceMismatch);
        }
        fresh.members.insert(member.key, member.clone());
        let encoded = fresh.encode()?;
        create_dir_synced(&self.root.join("staging"))?;
        write_atomic_file(
            &self.root.join("staging"),
            &pool_meta_path(&self.root),
            &encoded,
        )?;
        self.meta = fresh;
        Ok(DedupPoolBinding {
            pool_root: self.root.clone(),
            policy: self.meta.policy.clone(),
            pool_namespace: self.meta.pool_namespace.clone(),
            hash_algorithm: self.meta.hash_algorithm,
            encryption_domain: self.meta.encryption_domain.clone(),
            member: member.key,
        })
    }

    /// Detaches one repository incarnation from this pool's active membership.
    pub fn detach_member(&mut self, member: &PoolMemberKey) -> Result<bool, DedupPoolRefusal> {
        let mut fresh = load_pool_meta(&self.root)?;
        let existed = fresh.members.remove(member).is_some();
        if existed {
            let encoded = fresh.encode()?;
            create_dir_synced(&self.root.join("staging"))?;
            write_atomic_file(
                &self.root.join("staging"),
                &pool_meta_path(&self.root),
                &encoded,
            )?;
        }
        self.meta = fresh;
        Ok(existed)
    }

    /// Returns a read-only [`AttachedDedupPool`] handle for an active member.
    pub fn attached_handle(
        &self,
        member: PoolMemberKey,
    ) -> Result<AttachedDedupPool, DedupPoolRefusal> {
        if !self.meta.members.contains_key(&member) {
            return Err(DedupPoolRefusal::MemberNotRegistered { member });
        }
        Ok(AttachedDedupPool {
            pool_root: self.root.clone(),
            policy: self.meta.policy.clone(),
            pool_namespace: self.meta.pool_namespace.clone(),
            hash_algorithm: self.meta.hash_algorithm,
            encryption_domain: self.meta.encryption_domain.clone(),
            member,
        })
    }

    /// Side-channel-free quarantined object admission (`SECURITY_THREAT_MODEL.md`).
    ///
    /// ALWAYS runs complete quarantine validation (limits, kind, collision-hardened
    /// `sha1dc` for `SHA-1` or native `SHA-256`, and strong payload commitment)
    /// BEFORE consulting or touching pool object storage, and emits an
    /// indistinguishable [`QuarantinedAdmissionReceipt`] regardless of whether
    /// another member already stored the object.
    pub fn admit_object_quarantined(
        &self,
        member: &PoolMemberKey,
        kind: ObjectKind,
        payload: &[u8],
        declared_oid: GitOid,
        max_object_bytes: u64,
    ) -> Result<QuarantinedAdmissionReceipt, DedupPoolRefusal> {
        if matches!(self.meta.policy, DedupPoolPolicy::Disabled) {
            return Err(DedupPoolRefusal::DisabledByDefault);
        }
        if !self.meta.members.contains_key(member) {
            return Err(DedupPoolRefusal::MemberNotRegistered { member: *member });
        }
        if declared_oid.algorithm() != self.meta.hash_algorithm {
            return Err(DedupPoolRefusal::HashDomainMismatch {
                expected: self.meta.hash_algorithm,
                observed: declared_oid.algorithm(),
            });
        }
        let payload_length =
            u64::try_from(payload.len()).map_err(|_| DedupPoolRefusal::PayloadTooLarge {
                offered: u64::MAX,
                maximum: max_object_bytes,
            })?;
        let effective_limit = max_object_bytes.min(self.max_stored_object_bytes);
        if payload_length > effective_limit {
            return Err(DedupPoolRefusal::PayloadTooLarge {
                offered: payload_length,
                maximum: effective_limit,
            });
        }
        let crypto_kind = to_crypto_object_kind(kind)?;
        let crypto_format = to_crypto_format(self.meta.hash_algorithm);

        // STEP 1 (UNCONDITIONAL QUARANTINE): Full native hash + sha1dc collision
        // screening BEFORE touching any pool object directory!
        let computed = screened_git_object_id(crypto_format, crypto_kind, payload)
            .map_err(|_| DedupPoolRefusal::CollisionAttackDetected)?;
        if computed != declared_oid {
            return Err(DedupPoolRefusal::NativeIdentityMismatch);
        }

        // STEP 2: Strong payload commitment + pool-scoped ObjectEnvelope encoding.
        let payload_commitment = CryptoDigest
            .payload_commitment(kind, payload)
            .map_err(|_| DedupPoolRefusal::UnsupportedObjectKind)?;
        let envelope = ObjectEnvelope::new(
            self.meta.pool_namespace.clone(),
            declared_oid,
            kind,
            payload_length,
            payload_commitment,
            POOL_CODEC_NAMESPACE.to_vec(),
            payload_commitment,
            None,
            &self.envelope_limits,
        )
        .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("envelope construction failed"))?;
        let encoded_envelope = envelope
            .encode()
            .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("envelope encode failed"))?;
        let env_len = u32::try_from(encoded_envelope.len())
            .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("envelope length overflow"))?;
        let total_len = 8_u64
            .saturating_add(u64::from(env_len))
            .saturating_add(payload_length);
        if total_len > self.max_stored_object_bytes {
            return Err(DedupPoolRefusal::PayloadTooLarge {
                offered: total_len,
                maximum: self.max_stored_object_bytes,
            });
        }

        // STEP 3: Write & fsync staged FGOB unconditionally before atomic hard-link
        // into the pool directory so first-writer and subsequent-writer paths
        // perform symmetric quarantine/staging work and return identical receipts.
        let final_path = self.object_path(declared_oid);
        let parent = final_path
            .parent()
            .ok_or(DedupPoolRefusal::CorruptPoolMetadata(
                "missing object parent",
            ))?;
        create_dir_synced(parent)?;
        let stage_dir = self.root.join("staging");
        create_dir_synced(&stage_dir)?;
        let mut stage = PoolStageFile::create(&stage_dir, "obj")?;
        stage.write_all(OBJECT_MAGIC)?;
        stage.write_all(&env_len.to_be_bytes())?;
        stage.write_all(&encoded_envelope)?;
        stage.write_all(payload)?;
        stage.sync_and_close()?;

        match fs::hard_link(stage.path(), &final_path) {
            Ok(()) => {
                sync_directory(parent).map_err(|_| DedupPoolRefusal::Io {
                    operation: "sync_pool_object_dir",
                    kind: std::io::ErrorKind::Other,
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                // Fail closed if existing pool object bytes are corrupt or mismatched.
                self.verify_object_in_pool(declared_oid, Some((kind, payload_commitment)))?;
                sync_directory(parent).map_err(|_| DedupPoolRefusal::Io {
                    operation: "sync_pool_object_dir",
                    kind: std::io::ErrorKind::Other,
                })?;
            }
            Err(err) => {
                return Err(DedupPoolRefusal::Io {
                    operation: "publish_pool_object",
                    kind: err.kind(),
                });
            }
        }
        // Dropping `stage` deterministically unlinks the temporary staging file.
        drop(stage);

        Ok(QuarantinedAdmissionReceipt {
            identity: declared_oid,
            kind,
            payload_length,
            payload_commitment,
        })
    }

    /// Reads and cryptographically verifies one object stored in this pool.
    pub fn verify_object_in_pool(
        &self,
        identity: GitOid,
        expected: Option<(ObjectKind, Commitment)>,
    ) -> Result<(ObjectKind, u64, Commitment), DedupPoolRefusal> {
        if identity.algorithm() != self.meta.hash_algorithm {
            return Err(DedupPoolRefusal::HashDomainMismatch {
                expected: self.meta.hash_algorithm,
                observed: identity.algorithm(),
            });
        }
        let path = self.object_path(identity);
        let bytes = bounded_read::read(&path, self.max_stored_object_bytes).map_err(|err| {
            DedupPoolRefusal::CorruptPoolObject {
                identity,
                reason: match err {
                    StoreRefusal::ObjectAbsent => "pool object missing",
                    StoreRefusal::StoredObjectTooLarge { .. } => "pool object exceeds limit",
                    _ => "pool object unreadable",
                },
            }
        })?;
        let (envelope, payload) = decode_and_verify_fgob(
            &bytes,
            &self.meta.pool_namespace,
            identity,
            None,
            &self.envelope_limits,
        )
        .map_err(|_| DedupPoolRefusal::CorruptPoolObject {
            identity,
            reason: "malformed pool FGOB envelope or namespace mismatch",
        })?;
        let kind = envelope.object_kind();
        let crypto_kind =
            to_crypto_object_kind(kind).map_err(|_| DedupPoolRefusal::CorruptPoolObject {
                identity,
                reason: "invalid object kind",
            })?;
        let computed = screened_git_object_id(
            to_crypto_format(self.meta.hash_algorithm),
            crypto_kind,
            &payload,
        )
        .map_err(|_| DedupPoolRefusal::CorruptPoolObject {
            identity,
            reason: "SHA-1 collision detected in pool object",
        })?;
        if computed != identity {
            return Err(DedupPoolRefusal::CorruptPoolObject {
                identity,
                reason: "native Git OID checksum mismatch",
            });
        }
        let commitment = CryptoDigest
            .payload_commitment(kind, &payload)
            .map_err(|_| DedupPoolRefusal::CorruptPoolObject {
                identity,
                reason: "payload commitment failed",
            })?;
        if commitment != envelope.payload_commitment() {
            return Err(DedupPoolRefusal::CorruptPoolObject {
                identity,
                reason: "strong payload commitment mismatch",
            });
        }
        if let Some((exp_kind, exp_commitment)) = expected
            && (kind != exp_kind || commitment != exp_commitment)
        {
            return Err(DedupPoolRefusal::CorruptPoolObject {
                identity,
                reason: "existing pool object diverges from admitted commitment",
            });
        }
        Ok((kind, envelope.declared_length(), commitment))
    }

    /// Reads and cryptographically verifies every physical object in this pool.
    pub fn verify_all_objects(
        &self,
        live: &mut impl FnMut() -> bool,
    ) -> Result<DedupPoolVerifyReport, DedupPoolRefusal> {
        let fresh = load_pool_meta(&self.root)?;
        let entries = self.list_physical_objects()?;
        let mut verified_objects = 0_usize;
        let mut verified_bytes = 0_u64;
        for (oid, file_len) in entries {
            if !live() {
                return Err(DedupPoolRefusal::Cancelled);
            }
            let _ = self.verify_object_in_pool(oid, None)?;
            verified_objects = verified_objects.saturating_add(1);
            verified_bytes = verified_bytes.saturating_add(file_len);
        }
        Ok(DedupPoolVerifyReport {
            hash_algorithm: fresh.hash_algorithm,
            active_members: fresh.members.len(),
            verified_objects,
            verified_bytes,
        })
    }

    /// Trusted-local operator accounting snapshot of physical objects and bytes.
    pub fn accounting_snapshot(&self) -> Result<DedupPoolAccountingSnapshot, DedupPoolRefusal> {
        let fresh = load_pool_meta(&self.root)?;
        let entries = self.list_physical_objects()?;
        let physical_bytes = entries
            .iter()
            .fold(0_u64, |acc, (_, len)| acc.saturating_add(*len));
        Ok(DedupPoolAccountingSnapshot {
            policy: fresh.policy,
            hash_algorithm: fresh.hash_algorithm,
            encryption_domain: fresh.encryption_domain,
            pool_namespace_hex: hex(&fresh.pool_namespace),
            active_members: fresh.members.keys().copied().collect(),
            physical_objects: entries.len(),
            physical_bytes,
        })
    }

    /// Authenticated multi-repository retention-root garbage collection
    /// (`AGENTS.md` §5.5, Plan §12.5, §19.3).
    ///
    /// - Fails closed if ANY active registered member in `pool.meta` is absent
    ///   from `member_roots`.
    /// - Computes liveness strictly as the union of authenticated
    ///   `RepositoryAuthorityHead` closures across all active members.
    /// - Persists an authenticated retention-root commitment before deleting
    ///   unreferenced objects when `apply == true`.
    /// - Checks cancellation (`live()`) and membership stability before every
    ///   physical unlink so interrupted GC leaves every live object intact with
    ///   zero leaked locks or scratch files.
    pub fn gc_from_authenticated_roots(
        &mut self,
        member_roots: &BTreeMap<PoolMemberKey, AuthenticatedMemberRetentionRoot>,
        apply: bool,
        live: &mut impl FnMut() -> bool,
    ) -> Result<DedupPoolGcReport, DedupPoolRefusal> {
        if !live() {
            return Err(DedupPoolRefusal::Cancelled);
        }
        let fresh = load_pool_meta(&self.root)?;
        if fresh.hash_algorithm != self.meta.hash_algorithm
            || fresh.pool_namespace != self.meta.pool_namespace
        {
            return Err(DedupPoolRefusal::PoolNamespaceMismatch);
        }
        let expected_members: BTreeSet<PoolMemberKey> = fresh.members.keys().copied().collect();

        // Fail closed unless EVERY registered active member supplied its live
        // authenticated retention root.
        let mut retained_union: BTreeSet<GitOid> = BTreeSet::new();
        let mut ordered_root_summaries: Vec<(PoolMemberKey, RepositoryAuthorityHeadId, u64)> =
            Vec::with_capacity(expected_members.len());
        for member in &expected_members {
            let Some(root) = member_roots.get(member) else {
                return Err(DedupPoolRefusal::MissingMemberRetentionRoots { member: *member });
            };
            if root.member != *member {
                return Err(DedupPoolRefusal::MemberIdentityMismatch);
            }
            if root.object_format != fresh.hash_algorithm {
                return Err(DedupPoolRefusal::HashDomainMismatch {
                    expected: fresh.hash_algorithm,
                    observed: root.object_format,
                });
            }
            for &oid in &root.retained_objects {
                if oid.algorithm() != fresh.hash_algorithm {
                    return Err(DedupPoolRefusal::HashDomainMismatch {
                        expected: fresh.hash_algorithm,
                        observed: oid.algorithm(),
                    });
                }
                retained_union.insert(oid);
            }
            ordered_root_summaries.push((*member, root.authority_head, root.generation));
        }

        let retention_root_digest = compute_pool_retention_digest(
            &fresh.pool_namespace,
            fresh.hash_algorithm,
            &ordered_root_summaries,
            &retained_union,
        );

        let entries = self.list_physical_objects()?;
        let mut retained_objects = 0_usize;
        let mut unreferenced_objects = 0_usize;
        let mut reclaimable_bytes = 0_u64;
        let mut unreferenced_list: Vec<(GitOid, u64)> = Vec::new();
        let mut remaining_bytes = 0_u64;
        for (oid, len) in &entries {
            if retained_union.contains(oid) {
                retained_objects = retained_objects.saturating_add(1);
                remaining_bytes = remaining_bytes.saturating_add(*len);
            } else {
                unreferenced_objects = unreferenced_objects.saturating_add(1);
                reclaimable_bytes = reclaimable_bytes.saturating_add(*len);
                unreferenced_list.push((*oid, *len));
            }
        }

        let mut deleted_objects = 0_usize;
        let mut freed_bytes = 0_u64;

        let swept_staging_files = if apply {
            if !live() {
                return Err(DedupPoolRefusal::Cancelled);
            }
            let retention_body = encode_retention_record(
                &fresh.pool_namespace,
                fresh.hash_algorithm,
                &ordered_root_summaries,
                retained_union.len() as u64,
                retention_root_digest,
            )?;
            create_dir_synced(&self.root.join("retention"))?;
            create_dir_synced(&self.root.join("staging"))?;
            write_atomic_file(
                &self.root.join("staging"),
                &self.root.join("retention").join("latest.fgdr"),
                &retention_body,
            )?;

            let obj_dir = self.object_dir();
            for (oid, len) in &unreferenced_list {
                if !live() {
                    return Err(DedupPoolRefusal::Cancelled);
                }
                // Revalidate membership before every physical unlink so a newly
                // attached repository can never lose objects to an in-flight sweep.
                let current_meta = load_pool_meta(&self.root)?;
                let current_members: BTreeSet<PoolMemberKey> =
                    current_meta.members.keys().copied().collect();
                if !current_members.is_subset(&expected_members) {
                    return Err(DedupPoolRefusal::ConcurrentMembershipChanged);
                }
                let path = self.object_path(*oid);
                match fs::remove_file(&path) {
                    Ok(()) => {
                        deleted_objects = deleted_objects.saturating_add(1);
                        freed_bytes = freed_bytes.saturating_add(*len);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(DedupPoolRefusal::Io {
                            operation: "unlink_unreferenced_pool_object",
                            kind: err.kind(),
                        });
                    }
                }
            }
            if deleted_objects > 0 && fs::symlink_metadata(&obj_dir).is_ok() {
                sync_directory(&obj_dir).map_err(|_| DedupPoolRefusal::Io {
                    operation: "sync_pool_objects_dir_after_gc",
                    kind: std::io::ErrorKind::Other,
                })?;
            }
            sweep_abandoned_pool_staging(&self.root.join("staging"), live)?
        } else {
            remaining_bytes = entries
                .iter()
                .fold(0_u64, |acc, (_, len)| acc.saturating_add(*len));
            0_usize
        };

        self.meta = fresh;
        let remaining_objects = if apply {
            retained_objects
        } else {
            entries.len()
        };
        Ok(DedupPoolGcReport {
            apply,
            active_members: self.meta.members.len(),
            retained_objects,
            unreferenced_objects,
            deleted_objects,
            reclaimable_bytes,
            freed_bytes,
            remaining_objects,
            remaining_bytes,
            swept_staging_files,
            retention_root_digest,
        })
    }

    fn object_dir(&self) -> PathBuf {
        self.root
            .join("objects")
            .join(hex(&self.meta.pool_namespace))
            .join(hex(&self.meta.hash_algorithm.code_point().to_be_bytes()))
    }

    fn list_physical_objects(&self) -> Result<Vec<(GitOid, u64)>, DedupPoolRefusal> {
        let dir = self.object_dir();
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(DedupPoolRefusal::Io {
                    operation: "stat_pool_objects_dir",
                    kind: err.kind(),
                });
            }
        };
        if !meta.file_type().is_dir() {
            return Err(DedupPoolRefusal::CorruptPoolMetadata(
                "pool objects path is not a directory",
            ));
        }
        let entries = fs::read_dir(&dir).map_err(|err| DedupPoolRefusal::Io {
            operation: "read_pool_objects_dir",
            kind: err.kind(),
        })?;
        let mut out = Vec::new();
        for (idx, entry) in entries.enumerate() {
            if idx >= MAX_POOL_SCAN_OBJECTS {
                return Err(DedupPoolRefusal::PoolScanLimitExceeded {
                    maximum: MAX_POOL_SCAN_OBJECTS,
                });
            }
            let entry = entry.map_err(|err| DedupPoolRefusal::Io {
                operation: "read_pool_object_entry",
                kind: err.kind(),
            })?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(oid) = GitOid::from_hex(self.meta.hash_algorithm, &name) else {
                continue;
            };
            let child_meta =
                fs::symlink_metadata(entry.path()).map_err(|err| DedupPoolRefusal::Io {
                    operation: "stat_pool_object_entry",
                    kind: err.kind(),
                })?;
            if child_meta.file_type().is_file() {
                out.push((oid, child_meta.len()));
            }
        }
        out.sort_by_key(|(oid, _)| *oid);
        Ok(out)
    }
}

fn pool_meta_path(root: &Path) -> PathBuf {
    root.join("pool.meta")
}

fn pool_object_path(root: &Path, pool_namespace: &[u8], identity: GitOid) -> PathBuf {
    root.join("objects")
        .join(hex(pool_namespace))
        .join(hex(&identity.algorithm().code_point().to_be_bytes()))
        .join(hex(identity.as_bytes()))
}

fn load_pool_meta(root: &Path) -> Result<PoolMetadata, DedupPoolRefusal> {
    let path = pool_meta_path(root);
    let bytes = bounded_read::read(&path, MAX_META_BYTES).map_err(map_store_meta_err)?;
    PoolMetadata::decode(&bytes)
}

fn map_store_meta_err(err: StoreRefusal) -> DedupPoolRefusal {
    match err {
        StoreRefusal::ObjectAbsent => DedupPoolRefusal::CorruptPoolMetadata("pool metadata absent"),
        StoreRefusal::StorageIo { kind, .. } => DedupPoolRefusal::Io {
            operation: "read_pool_metadata",
            kind,
        },
        _ => DedupPoolRefusal::CorruptPoolMetadata("pool metadata unreadable"),
    }
}

fn decode_and_verify_fgob(
    bytes: &[u8],
    expected_namespace: &[u8],
    expected_identity: GitOid,
    maximum_payload: Option<u64>,
    envelope_limits: &SegmentLimits,
) -> Result<(ObjectEnvelope, Vec<u8>), StoreRefusal> {
    if bytes.len() < 8 || bytes.get(..4) != Some(OBJECT_MAGIC.as_slice()) {
        return Err(StoreRefusal::MalformedStoredObject);
    }
    let envelope_len = u32::from_be_bytes(
        bytes[4..8]
            .try_into()
            .map_err(|_| StoreRefusal::MalformedStoredObject)?,
    );
    let envelope_len = usize::try_from(envelope_len).map_err(|_| StoreRefusal::LengthOverflow)?;
    let payload_start = 8_usize
        .checked_add(envelope_len)
        .ok_or(StoreRefusal::LengthOverflow)?;
    if payload_start > bytes.len() {
        return Err(StoreRefusal::MalformedStoredObject);
    }
    let envelope = ObjectEnvelope::decode(&bytes[8..payload_start], envelope_limits)?;
    if envelope.namespace() != expected_namespace {
        return Err(StoreRefusal::NamespaceMismatch);
    }
    if envelope.object_identity() != expected_identity {
        return Err(StoreRefusal::StoredObjectReconstructionMismatch {
            requested: expected_identity,
            reconstructed: envelope.object_identity(),
        });
    }
    let payload_len =
        u64::try_from(bytes.len() - payload_start).map_err(|_| StoreRefusal::LengthOverflow)?;
    if envelope.declared_length() != payload_len {
        return Err(StoreRefusal::MalformedStoredObject);
    }
    if let Some(maximum) = maximum_payload
        && payload_len > maximum
    {
        return Err(StoreRefusal::StreamingBudgetExceeded {
            offered: payload_len,
            maximum,
        });
    }
    Ok((envelope, bytes[payload_start..].to_vec()))
}

const fn to_crypto_object_kind(kind: ObjectKind) -> Result<GitObjectKind, DedupPoolRefusal> {
    match kind {
        ObjectKind::Commit => Ok(GitObjectKind::Commit),
        ObjectKind::Tree => Ok(GitObjectKind::Tree),
        ObjectKind::Blob => Ok(GitObjectKind::Blob),
        ObjectKind::Tag => Ok(GitObjectKind::Tag),
        ObjectKind::Internal => Err(DedupPoolRefusal::UnsupportedObjectKind),
    }
}

const fn to_crypto_format(alg: GitHashAlgorithm) -> GitObjectFormat {
    match alg {
        GitHashAlgorithm::Sha1 => GitObjectFormat::Sha1,
        GitHashAlgorithm::Sha256 => GitObjectFormat::Sha256,
    }
}

struct PoolStageFile {
    path: PathBuf,
    file: Option<File>,
}

impl PoolStageFile {
    fn create(stage_dir: &Path, tag: &str) -> Result<Self, DedupPoolRefusal> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let pid = std::process::id();
        for _ in 0..128 {
            let seq = POOL_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!("dedup-{tag}-{pid:08x}-{nanos:032x}-{seq:016x}.tmp");
            let path = stage_dir.join(name);
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        file: Some(file),
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(DedupPoolRefusal::Io {
                        operation: "create_stage_file",
                        kind: err.kind(),
                    });
                }
            }
        }
        Err(DedupPoolRefusal::Io {
            operation: "create_stage_file",
            kind: std::io::ErrorKind::AlreadyExists,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), DedupPoolRefusal> {
        let Some(file) = self.file.as_mut() else {
            return Err(DedupPoolRefusal::Io {
                operation: "write_stage_file",
                kind: std::io::ErrorKind::BrokenPipe,
            });
        };
        file.write_all(bytes).map_err(|err| DedupPoolRefusal::Io {
            operation: "write_stage_file",
            kind: err.kind(),
        })
    }

    fn sync_and_close(&mut self) -> Result<(), DedupPoolRefusal> {
        if let Some(file) = self.file.take() {
            file.sync_all().map_err(|err| DedupPoolRefusal::Io {
                operation: "sync_stage_file",
                kind: err.kind(),
            })?;
        }
        Ok(())
    }
}

impl Drop for PoolStageFile {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

fn create_dir_synced(dir: &Path) -> Result<(), DedupPoolRefusal> {
    fs::create_dir_all(dir).map_err(|err| DedupPoolRefusal::Io {
        operation: "create_directory",
        kind: err.kind(),
    })?;
    sync_directory(dir).map_err(|_| DedupPoolRefusal::Io {
        operation: "sync_directory",
        kind: std::io::ErrorKind::Other,
    })
}

fn write_atomic_file(stage_dir: &Path, dest: &Path, bytes: &[u8]) -> Result<(), DedupPoolRefusal> {
    if let Some(parent) = dest.parent() {
        create_dir_synced(parent)?;
    }
    let mut stage = PoolStageFile::create(stage_dir, "meta")?;
    stage.write_all(bytes)?;
    stage.sync_and_close()?;
    fs::rename(stage.path(), dest).map_err(|err| DedupPoolRefusal::Io {
        operation: "rename_atomic_file",
        kind: err.kind(),
    })?;
    if let Some(parent) = dest.parent() {
        sync_directory(parent).map_err(|_| DedupPoolRefusal::Io {
            operation: "sync_parent_after_rename",
            kind: std::io::ErrorKind::Other,
        })?;
    }
    Ok(())
}

fn sweep_abandoned_pool_staging(
    stage_dir: &Path,
    live: &mut impl FnMut() -> bool,
) -> Result<usize, DedupPoolRefusal> {
    let entries = match fs::read_dir(stage_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(DedupPoolRefusal::Io {
                operation: "read_staging_dir",
                kind: err.kind(),
            });
        }
    };
    let mut removed = 0_usize;
    for entry in entries {
        if !live() {
            return Err(DedupPoolRefusal::Cancelled);
        }
        let entry = entry.map_err(|err| DedupPoolRefusal::Io {
            operation: "read_staging_entry",
            kind: err.kind(),
        })?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !name.starts_with("dedup-")
            || !Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path()).map_err(|err| DedupPoolRefusal::Io {
            operation: "stat_staging_entry",
            kind: err.kind(),
        })?;
        if meta.file_type().is_file() {
            match fs::remove_file(entry.path()) {
                Ok(()) => removed = removed.saturating_add(1),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(DedupPoolRefusal::Io {
                        operation: "remove_staging_entry",
                        kind: err.kind(),
                    });
                }
            }
        }
    }
    Ok(removed)
}

fn compute_pool_retention_digest(
    pool_namespace: &[u8],
    hash_algorithm: GitHashAlgorithm,
    members: &[(PoolMemberKey, RepositoryAuthorityHeadId, u64)],
    retained_objects: &BTreeSet<GitOid>,
) -> Commitment {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, POOL_RETENTION_DOMAIN);
    DigestHasher::update(&mut hasher, &(pool_namespace.len() as u16).to_be_bytes());
    DigestHasher::update(&mut hasher, pool_namespace);
    DigestHasher::update(&mut hasher, &hash_algorithm.code_point().to_be_bytes());
    DigestHasher::update(&mut hasher, &(members.len() as u32).to_be_bytes());
    for (member, head, generation) in members {
        DigestHasher::update(&mut hasher, member.tenant_id.as_bytes());
        DigestHasher::update(&mut hasher, member.repository_id.as_bytes());
        DigestHasher::update(&mut hasher, member.repository_incarnation_id.as_bytes());
        DigestHasher::update(
            &mut hasher,
            head.as_internal_object_id().digest().as_bytes(),
        );
        DigestHasher::update(&mut hasher, &generation.to_be_bytes());
    }
    DigestHasher::update(&mut hasher, &(retained_objects.len() as u64).to_be_bytes());
    for oid in retained_objects {
        DigestHasher::update(&mut hasher, oid.as_bytes());
    }
    DigestHasher::finish(hasher)
}

fn encode_retention_record(
    pool_namespace: &[u8],
    hash_algorithm: GitHashAlgorithm,
    members: &[(PoolMemberKey, RepositoryAuthorityHeadId, u64)],
    retained_count: u64,
    root_digest: Commitment,
) -> Result<Vec<u8>, DedupPoolRefusal> {
    let mut out = Vec::new();
    out.extend_from_slice(RETENTION_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    write_prefixed_bytes(&mut out, pool_namespace)?;
    out.extend_from_slice(&hash_algorithm.code_point().to_be_bytes());
    let count = u32::try_from(members.len())
        .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("member count overflow"))?;
    out.extend_from_slice(&count.to_be_bytes());
    for (member, head, generation) in members {
        encode_member_key(&mut out, member);
        out.extend_from_slice(head.as_internal_object_id().digest().as_bytes());
        out.extend_from_slice(&generation.to_be_bytes());
    }
    out.extend_from_slice(&retained_count.to_be_bytes());
    out.extend_from_slice(&root_digest);
    let checksum = sha256_digest(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

fn write_prefixed_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), DedupPoolRefusal> {
    let len = u16::try_from(bytes.len())
        .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("prefixed field exceeds u16"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn encode_policy(out: &mut Vec<u8>, policy: &DedupPoolPolicy) -> Result<(), DedupPoolRefusal> {
    match policy {
        DedupPoolPolicy::Disabled => {
            out.push(0);
            Ok(())
        }
        DedupPoolPolicy::TenantScoped {
            tenant_id,
            encryption_domain,
        } => {
            out.push(1);
            out.extend_from_slice(tenant_id.as_bytes());
            write_prefixed_bytes(out, encryption_domain.as_str().as_bytes())
        }
        DedupPoolPolicy::ExplicitSharedPool {
            pool_id,
            allowed_tenants,
            encryption_domain,
        } => {
            if allowed_tenants.is_empty() {
                return Err(DedupPoolRefusal::EmptyAllowedTenants);
            }
            out.push(2);
            write_prefixed_bytes(out, pool_id.as_str().as_bytes())?;
            write_prefixed_bytes(out, encryption_domain.as_str().as_bytes())?;
            let count = u32::try_from(allowed_tenants.len())
                .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("allowed_tenants overflow"))?;
            out.extend_from_slice(&count.to_be_bytes());
            for tenant in allowed_tenants {
                out.extend_from_slice(tenant.as_bytes());
            }
            Ok(())
        }
    }
}

fn decode_policy(cursor: &mut BinaryCursor<'_>) -> Result<DedupPoolPolicy, DedupPoolRefusal> {
    match cursor.read_u8()? {
        0 => Ok(DedupPoolPolicy::Disabled),
        1 => {
            let tenant_id = TenantId::from_bytes(cursor.read_16()?);
            let enc = std::str::from_utf8(cursor.read_prefixed_bytes(MAX_SLUG_BYTES)?)
                .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("non-utf8 encryption_domain"))?;
            Ok(DedupPoolPolicy::TenantScoped {
                tenant_id,
                encryption_domain: EncryptionDomainId::parse(enc)?,
            })
        }
        2 => {
            let pool_str = std::str::from_utf8(cursor.read_prefixed_bytes(MAX_SLUG_BYTES)?)
                .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("non-utf8 pool_id"))?;
            let pool_id = PoolId::parse(pool_str)?;
            let enc = std::str::from_utf8(cursor.read_prefixed_bytes(MAX_SLUG_BYTES)?)
                .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("non-utf8 encryption_domain"))?;
            let encryption_domain = EncryptionDomainId::parse(enc)?;
            let count = usize::try_from(cursor.read_u32()?)
                .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("allowed_tenants overflow"))?;
            if count == 0 || count > MAX_ALLOWED_TENANTS {
                return Err(DedupPoolRefusal::CorruptPoolMetadata(
                    "invalid allowed_tenants count",
                ));
            }
            let mut allowed_tenants = BTreeSet::new();
            for _ in 0..count {
                let tenant = TenantId::from_bytes(cursor.read_16()?);
                if !allowed_tenants.insert(tenant) {
                    return Err(DedupPoolRefusal::CorruptPoolMetadata(
                        "duplicate allowed tenant",
                    ));
                }
            }
            Ok(DedupPoolPolicy::ExplicitSharedPool {
                pool_id,
                allowed_tenants,
                encryption_domain,
            })
        }
        _ => Err(DedupPoolRefusal::CorruptPoolMetadata("unknown policy tag")),
    }
}

fn decode_hash_algorithm(
    cursor: &mut BinaryCursor<'_>,
) -> Result<GitHashAlgorithm, DedupPoolRefusal> {
    let code = cursor.read_u16()?;
    GitHashAlgorithm::from_code_point(code)
        .map_err(|_| DedupPoolRefusal::CorruptPoolMetadata("unknown git hash algorithm"))
}

fn encode_member_key(out: &mut Vec<u8>, member: &PoolMemberKey) {
    out.extend_from_slice(member.tenant_id.as_bytes());
    out.extend_from_slice(member.repository_id.as_bytes());
    out.extend_from_slice(member.repository_incarnation_id.as_bytes());
}

fn decode_member_key(cursor: &mut BinaryCursor<'_>) -> Result<PoolMemberKey, DedupPoolRefusal> {
    Ok(PoolMemberKey {
        tenant_id: TenantId::from_bytes(cursor.read_16()?),
        repository_id: RepositoryId::from_bytes(cursor.read_16()?),
        repository_incarnation_id: RepositoryIncarnationId::from_bytes(cursor.read_16()?),
    })
}

fn verify_trailing_checksum<'a>(
    bytes: &'a [u8],
    expected_magic: &[u8; 4],
) -> Result<&'a [u8], DedupPoolRefusal> {
    if bytes.len() < 4 + 2 + 32 {
        return Err(DedupPoolRefusal::CorruptPoolMetadata("metadata truncated"));
    }
    let (signed, trailer) = bytes.split_at(bytes.len() - 32);
    if sha256_digest(signed).as_slice() != trailer {
        return Err(DedupPoolRefusal::CorruptPoolMetadata(
            "metadata checksum mismatch",
        ));
    }
    if signed.get(..4) != Some(expected_magic.as_slice()) {
        return Err(DedupPoolRefusal::CorruptPoolMetadata("invalid magic"));
    }
    let version = u16::from_be_bytes([signed[4], signed[5]]);
    if version != FORMAT_VERSION {
        return Err(DedupPoolRefusal::CorruptPoolMetadata("unsupported version"));
    }
    Ok(&signed[6..])
}

struct BinaryCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> BinaryCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DedupPoolRefusal> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(DedupPoolRefusal::CorruptPoolMetadata("cursor overflow"))?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(DedupPoolRefusal::CorruptPoolMetadata("truncated field"))?;
        self.offset = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, DedupPoolRefusal> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, DedupPoolRefusal> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, DedupPoolRefusal> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_16(&mut self) -> Result<[u8; 16], DedupPoolRefusal> {
        let s = self.take(16)?;
        let mut out = [0_u8; 16];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn read_prefixed_bytes(&mut self, max_len: usize) -> Result<&'a [u8], DedupPoolRefusal> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(DedupPoolRefusal::CorruptPoolMetadata(
                "prefixed field exceeds bound",
            ));
        }
        self.take(len)
    }
}
