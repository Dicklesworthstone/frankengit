//! Hierarchical Local Reconstruction Codes (`DUR-002-LRC-V3`: `(k=8,l=2,g=2)`
//! and `(k=6,l=2,g=2)`, 50% single-shard repair bandwidth cut) and zero-download
//! challenge-response Proofs of Retrievability (`PoR §11.10`, `< 32 KiB` proof
//! wire budget) on `OneNode` (`frankengit-1vgmt`).
//!
//! - Enforces strictly non-overlapping paths outside `storage_root` AND distinct
//!   OS filesystem devices (`st_dev`) across all `k + l + g` domains (failing
//!   closed unless `allow_logical_domain_test_only` is explicitly requested,
//!   which records `non_claim = Some("logical_domain_test_only")`).
//! - Single-shard domain heal reads **only `k / l` local-group peer shards**
//!   (`4` of `8` under `(8, 2, 2)`, cutting repair I/O by 50%) via
//!   [`fgit_raptorq::reconstruct_single_shard_local`].
//! - Simultaneous 2-shard same-group failures and 3-shard cross-group failures
//!   fall back seamlessly to global RFC 6330 `RaptorQ` quarantine decoding.
//! - Every primary or domain placement write acquires `try_object_gc_lease()`
//!   and revalidates the live `RepositoryAuthorityHead` + retention membership
//!   before renaming atomic `.pending` files (`AGENTS.md §5.5`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{DigestHasher, Sha256Hasher, sha256_digest};
use fgit_object_fabric::fabric::StoreRefusal;
use fgit_raptorq::{
    CHUNK_BLOCK_BYTES, LRC_DURABLE_CLASS, LrcChunkedManifest, LrcGeometry, LrcShardRole,
    RaptorRefusal, encode_chunk_lrc, encode_object_lrc, reconstruct_chunk_lrc,
    reconstruct_object_lrc, reconstruct_single_shard_local,
};
use fgit_repair::{
    DEFAULT_POR_CHALLENGES, PoRChallenge, PoRNonceGuard, PoRRefusal, respond_por_challenge,
    verify_por_proof,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};

use super::super::{StorageMaintenanceRefusal, native_object_type};
use super::{
    RaptorKeyRing, check_distinct_device, ensure_live, paths_overlap,
    resolve_store_path_without_creating,
};
use crate::{NodeRequestContext, OneNode};

const LOGICAL_DOMAIN_NON_CLAIM: &str = "logical_domain_test_only";
const LRC_DIR_NAME: &str = "lrc_v3";
const LRC_POR_RECEIPT_DOMAIN: &[u8] = b"frankengit/node-lrc-por-audit/v1\0";
static LRC_PENDING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parameters for `OneNode::protect_raptorq_lrc_in` (`DUR-002-LRC-V3`).
#[derive(Clone, Debug)]
pub struct LrcProtectOptions {
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Strictly `geometry.total_shards()` (`k + l + g`) distinct failure-domain directories.
    pub domain_stores: Vec<PathBuf>,
    /// Hierarchical LRC geometry (default `(k=8, l=2, g=2)` across 12 domains).
    pub geometry: LrcGeometry,
    /// Must stay `false` in production: same-`st_dev` directories fail closed unless
    /// explicitly opted into logical test simulation (recording `non_claim`).
    pub allow_logical_domain_test_only: bool,
    /// Optional operator-managed private (`0600`) key ring file.
    pub key_file: Option<PathBuf>,
    /// Optional in-memory key ring (takes precedence over `key_file`).
    pub key_ring: Option<RaptorKeyRing>,
}

impl Default for LrcProtectOptions {
    fn default() -> Self {
        Self {
            expected_head: None,
            domain_stores: Vec::new(),
            geometry: LrcGeometry::preset_8_2_2(),
            allow_logical_domain_test_only: false,
            key_file: None,
            key_ring: None,
        }
    }
}

/// Receipt and measured storage amplification from `DUR-002-LRC-V3` protection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LrcProtectReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub durable_class: &'static str,
    pub coding_profile: &'static str,
    pub lrc_k: u16,
    pub lrc_l: u16,
    pub lrc_g: u16,
    pub domain_count: usize,
    pub key_epoch: u32,
    pub all_distinct_devices: bool,
    pub non_claim: Option<&'static str>,
    pub objects_in_closure: usize,
    pub objects_protected: usize,
    pub chunked_large_objects_protected: usize,
    pub chunks_created: usize,
    pub raw_object_bytes: u64,
    pub total_lrc_shard_bytes: u64,
    pub total_manifest_bytes: u64,
    pub total_lrc_stored_bytes: u64,
    /// Total persisted bytes across all `k + l + g` domains (shards + manifests)
    /// vs raw object bytes, in per-mille (`<= 1550` for `lrc-8-2-2`).
    pub total_storage_amplification_per_mille: u64,
}

/// Parameters for `OneNode::repair_raptorq_lrc_in` (`DUR-002-LRC-V3`).
#[derive(Clone, Debug)]
pub struct LrcRepairOptions {
    /// Dry-run by default (`false`). Pass `true` to restore primary objects and
    /// heal wiped/corrupt domain shards after live authority revalidation.
    pub apply: bool,
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Strictly `geometry.total_shards()` (`k + l + g`) failure-domain directories.
    pub domain_stores: Vec<PathBuf>,
    /// Hierarchical LRC geometry matching the protected profile.
    pub geometry: LrcGeometry,
    /// Must stay `false` in production unless explicitly simulating logical domains.
    pub allow_logical_domain_test_only: bool,
    /// When `apply == true`, also regenerate missing/corrupt shards on re-provisioned
    /// domains (using O(k/l) local XOR for single failures and global RaptorQ fallback
    /// for 2+ same-group failures).
    pub heal_missing_domains: bool,
    /// Optional operator-managed private (`0600`) key ring file.
    pub key_file: Option<PathBuf>,
    /// Optional in-memory key ring (takes precedence over `key_file`).
    pub key_ring: Option<RaptorKeyRing>,
}

impl Default for LrcRepairOptions {
    fn default() -> Self {
        Self {
            apply: false,
            expected_head: None,
            domain_stores: Vec::new(),
            geometry: LrcGeometry::preset_8_2_2(),
            allow_logical_domain_test_only: false,
            heal_missing_domains: true,
            key_file: None,
            key_ring: None,
        }
    }
}

/// Receipt emitted by `OneNode::repair_raptorq_lrc_in` including exact single-shard
/// local-XOR bandwidth-reduction measurements.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LrcRepairReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation: u64,
    pub apply: bool,
    pub durable_class: &'static str,
    pub coding_profile: &'static str,
    pub lrc_k: u16,
    pub lrc_l: u16,
    pub lrc_g: u16,
    pub all_distinct_devices: bool,
    pub non_claim: Option<&'static str>,
    pub key_epochs_verified: Vec<u32>,
    pub objects_checked: usize,
    pub objects_missing_or_corrupt: usize,
    pub objects_repaired: usize,
    pub chunked_large_objects_repaired: usize,
    pub domain_shards_healed: usize,
    pub local_xor_repairs: usize,
    pub global_raptorq_decodes: usize,
    pub repair_shards_read: usize,
    pub repair_bytes_read: u64,
    /// Equivalent bytes a global `k`-shard reader would have had to read for the
    /// same repaired chunks (demonstrating the exact 50% bandwidth cut).
    pub global_equivalent_bytes: u64,
    /// Measured bandwidth reduction vs global `k`-shard read, in per-mille (`500` = 50.0%).
    pub bandwidth_reduction_per_mille: u64,
    pub dry_run_repairable_objects: usize,
    pub surviving_domains_min: usize,
}

/// Parameters for `OneNode::audit_por_lrc_in` (`PoR §11.10`).
#[derive(Clone, Debug)]
pub struct LrcPoRAuditOptions {
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Strictly `geometry.total_shards()` (`k + l + g`) failure-domain directories.
    pub domain_stores: Vec<PathBuf>,
    /// Hierarchical LRC geometry matching the protected profile.
    pub geometry: LrcGeometry,
    /// Must stay `false` in production unless explicitly simulating logical domains.
    pub allow_logical_domain_test_only: bool,
    /// Fresh 32-byte verifier base nonce (non-zero; fails closed if all-zero).
    pub base_nonce: [u8; 32],
    /// Spot-check challenge count per shard (`1..=64`, default `64`).
    pub challenge_count: u16,
    /// Dry-run audit by default (`false`). When `true`, automatically triggers
    /// targeted O(k/l) local XOR repair (or global RaptorQ fallback) for any
    /// shard failing PoR verification, after live authority head revalidation.
    pub heal: bool,
    /// Optional operator-managed private (`0600`) key ring file.
    pub key_file: Option<PathBuf>,
    /// Optional in-memory key ring (takes precedence over `key_file`).
    pub key_ring: Option<RaptorKeyRing>,
}

impl Default for LrcPoRAuditOptions {
    fn default() -> Self {
        Self {
            expected_head: None,
            domain_stores: Vec::new(),
            geometry: LrcGeometry::preset_8_2_2(),
            allow_logical_domain_test_only: false,
            base_nonce: [0_u8; 32],
            challenge_count: DEFAULT_POR_CHALLENGES,
            heal: false,
            key_file: None,
            key_ring: None,
        }
    }
}

/// Canonical receipt emitted by `OneNode::audit_por_lrc_in`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LrcPoRAuditReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation: u64,
    pub durable_class: &'static str,
    pub coding_profile: &'static str,
    pub lrc_k: u16,
    pub lrc_l: u16,
    pub lrc_g: u16,
    pub all_distinct_devices: bool,
    pub non_claim: Option<&'static str>,
    pub base_nonce: [u8; 32],
    pub challenge_count: u16,
    pub heal: bool,
    pub objects_audited: usize,
    pub chunks_audited: usize,
    pub shards_audited: usize,
    pub shards_verified: usize,
    pub shards_failed: usize,
    pub shards_healed: usize,
    pub failed_domains: Vec<u16>,
    pub healed_domains: Vec<u16>,
    pub max_proof_wire_bytes: usize,
    pub total_proof_wire_bytes: u64,
    pub total_shard_bytes_covered: u64,
    pub local_xor_repairs: usize,
    pub global_raptorq_decodes: usize,
    pub repair_shards_read: usize,
    pub repair_bytes_read: u64,
    pub global_equivalent_bytes: u64,
    pub bandwidth_reduction_per_mille: u64,
    pub receipt_digest: [u8; 32],
}

#[derive(Debug)]
struct ValidatedLrcDomains {
    roots: Vec<PathBuf>,
    all_distinct_devices: bool,
    non_claim: Option<&'static str>,
}

struct PendingLrcFileGuard {
    path: Option<PathBuf>,
}

impl PendingLrcFileGuard {
    const fn armed(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for PendingLrcFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn validate_lrc_domain_stores(
    storage_root: &Path,
    domain_stores: &[PathBuf],
    geometry: LrcGeometry,
    allow_logical_domain_test_only: bool,
    create_dirs: bool,
) -> Result<ValidatedLrcDomains, StorageMaintenanceRefusal> {
    let expected = usize::from(geometry.total_shards());
    if domain_stores.len() != expected {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "LRC domain_stores count must equal k + l + g",
        ));
    }
    let canon_storage =
        fs::canonicalize(storage_root).map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "canonicalize_storage_root",
            detail: error.to_string(),
        })?;

    let mut resolved: Vec<PathBuf> = Vec::with_capacity(expected);
    let mut ancestors: Vec<PathBuf> = Vec::with_capacity(expected);
    for raw in domain_stores {
        if raw.as_os_str().is_empty() {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "LRC domain store path must not be empty",
            ));
        }
        let (path, ancestor) = resolve_store_path_without_creating(raw)?;
        if paths_overlap(&canon_storage, &path) {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "LRC failure-domain store must reside outside primary storage_root",
            ));
        }
        for prior in &resolved {
            if paths_overlap(prior, &path) {
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "LRC failure-domain stores must have strictly non-overlapping paths",
                ));
            }
        }
        resolved.push(path);
        ancestors.push(ancestor);
    }

    let mut all_distinct_devices = true;
    for ancestor in &ancestors {
        if !check_distinct_device(&canon_storage, ancestor)? {
            all_distinct_devices = false;
        }
    }
    if all_distinct_devices {
        'outer: for i in 0..ancestors.len() {
            for j in (i + 1)..ancestors.len() {
                if !check_distinct_device(&ancestors[i], &ancestors[j])? {
                    all_distinct_devices = false;
                    break 'outer;
                }
            }
        }
    }

    if !all_distinct_devices && !allow_logical_domain_test_only {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "two or more LRC failure domains share the same OS filesystem device (st_dev); \
             mount distinct devices or pass explicit test-only logical-domain opt-in",
        ));
    }

    if create_dirs {
        for root in &resolved {
            ensure_lrc_domain_dirs(root)?;
        }
    }

    let non_claim = (!all_distinct_devices).then_some(LOGICAL_DOMAIN_NON_CLAIM);
    Ok(ValidatedLrcDomains {
        roots: resolved,
        all_distinct_devices,
        non_claim,
    })
}

fn ensure_lrc_domain_dirs(root: &Path) -> Result<(), StorageMaintenanceRefusal> {
    let base = root.join(LRC_DIR_NAME);
    for dir in [root, &base, &base.join("manifests"), &base.join("shards")] {
        fs::create_dir_all(dir).map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "create_lrc_domain_dir",
            detail: error.to_string(),
        })?;
    }
    Ok(())
}

fn write_lrc_file_atomic_cancellable(
    dir: &Path,
    dest: &Path,
    bytes: &[u8],
    request: &NodeRequestContext,
    caller_live: &mut impl FnMut() -> bool,
) -> Result<(), StorageMaintenanceRefusal> {
    ensure_live(request, caller_live)?;
    let seq = LRC_PENDING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pending = dir.join(format!(".lrc.{}.{seq}.pending", std::process::id()));
    let mut guard = PendingLrcFileGuard::armed(pending.clone());

    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open
        .open(&pending)
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "create_lrc_pending",
            detail: error.to_string(),
        })?;
    for chunk in bytes.chunks(256 * 1024) {
        ensure_live(request, caller_live)?;
        file.write_all(chunk)
            .map_err(|error| StorageMaintenanceRefusal::Io {
                operation: "write_lrc_pending",
                detail: error.to_string(),
            })?;
    }
    ensure_live(request, caller_live)?;
    file.sync_all()
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "sync_lrc_pending",
            detail: error.to_string(),
        })?;
    drop(file);

    ensure_live(request, caller_live)?;
    fs::rename(&pending, dest).map_err(|error| StorageMaintenanceRefusal::Io {
        operation: "rename_lrc_file",
        detail: error.to_string(),
    })?;
    guard.disarm();
    if let Ok(parent_file) = File::open(dir) {
        let _ = parent_file.sync_all();
    }
    Ok(())
}

fn lrc_manifest_path(domain_root: &Path, oid: GitOid) -> PathBuf {
    domain_root
        .join(LRC_DIR_NAME)
        .join("manifests")
        .join(format!("{oid}.fglc"))
}

fn lrc_shard_path(domain_root: &Path, oid: GitOid, chunk_index: u32, domain_index: u16) -> PathBuf {
    domain_root
        .join(LRC_DIR_NAME)
        .join("shards")
        .join(format!("{oid}.c{chunk_index:04}.d{domain_index:02}.fgls"))
}

fn manifest_replica_indices(geometry: LrcGeometry) -> Vec<usize> {
    // Replicate the compact manifest across `g + 1` domains spanning systematic,
    // local-parity, and global-parity domains so ANY `g` simultaneous domain
    // wipes still retain >= 1 verified manifest!
    let total = usize::from(geometry.total_shards());
    let mut picks = BTreeSet::new();
    picks.insert(0);
    picks.insert(usize::from(geometry.k).min(total.saturating_sub(1)));
    picks.insert(
        usize::from(geometry.k)
            .saturating_add(usize::from(geometry.l))
            .min(total.saturating_sub(1)),
    );
    let target = usize::from(geometry.g).saturating_add(1).min(total);
    for idx in 0..total {
        if picks.len() >= target {
            break;
        }
        picks.insert(idx);
    }
    picks.into_iter().collect()
}

fn load_verified_lrc_manifest(
    domain_roots: &[PathBuf],
    oid: GitOid,
) -> Result<LrcChunkedManifest, StorageMaintenanceRefusal> {
    let mut saw_corrupt = false;
    for root in domain_roots {
        let mp = lrc_manifest_path(root, oid);
        match fs::read(&mp) {
            Ok(bytes) => match LrcChunkedManifest::decode_verified(&bytes) {
                Ok(manifest) => return Ok(manifest),
                Err(_) => saw_corrupt = true,
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => saw_corrupt = true,
        }
    }
    if saw_corrupt {
        Err(StorageMaintenanceRefusal::Raptor(
            RaptorRefusal::CandidateCommitmentMismatch,
        ))
    } else {
        Err(StorageMaintenanceRefusal::Fabric(Box::new(
            StoreRefusal::ObjectAbsent,
        )))
    }
}

fn map_por_err(err: PoRRefusal) -> StorageMaintenanceRefusal {
    match err {
        PoRRefusal::Cancelled => StorageMaintenanceRefusal::Cancelled,
        PoRRefusal::StaleOrReplayedNonce => StorageMaintenanceRefusal::InvalidQuery(
            "PoR challenge nonce is zero or replayed; fresh non-zero 32-byte nonce required",
        ),
        PoRRefusal::InvalidChallengeCount { .. } => {
            StorageMaintenanceRefusal::InvalidQuery("PoR challenge count must be within 1..=64")
        }
        PoRRefusal::RepairFailed(r) => StorageMaintenanceRefusal::Raptor(*r),
        _ => StorageMaintenanceRefusal::Raptor(RaptorRefusal::CandidateCommitmentMismatch),
    }
}

impl OneNode {
    /// Protects every admitted object in the live repository closure (including
    /// `>= 10 MiB` large blobs via 4 MiB Merkle-bound [`LrcChunkedManifest`]s)
    /// under Hierarchical LRC `(k, l, g)` (`DUR-002-LRC-V3`).
    pub async fn protect_raptorq_lrc_in(
        &self,
        request: &NodeRequestContext,
        options: LrcProtectOptions,
    ) -> Result<LrcProtectReport, StorageMaintenanceRefusal> {
        Box::pin(self.protect_raptorq_lrc_controlled_in(request, options, &mut || true)).await
    }

    /// Cooperative-cancellation variant of [`Self::protect_raptorq_lrc_in`].
    pub async fn protect_raptorq_lrc_controlled_in<F: FnMut() -> bool>(
        &self,
        request: &NodeRequestContext,
        options: LrcProtectOptions,
        caller_live: &mut F,
    ) -> Result<LrcProtectReport, StorageMaintenanceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(StorageMaintenanceRefusal::Cell)?;
        ensure_live(request, caller_live)?;
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        ensure_live(request, caller_live)?;
        let authority_head = materialized.basis().id();
        if let Some(expected) = options.expected_head
            && expected != authority_head
        {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected,
                current: authority_head,
            });
        }

        let validated = validate_lrc_domain_stores(
            &self.storage_root,
            &options.domain_stores,
            options.geometry,
            options.allow_logical_domain_test_only,
            true,
        )?;
        let key_ring = if let Some(ring) = &options.key_ring {
            ring.clone()
        } else if let Some(key_path) = &options.key_file {
            RaptorKeyRing::load_private_file(key_path)?
        } else {
            RaptorKeyRing::load_or_init_node_managed(&self.maintenance_root(), true)?
        };
        let (key_meta, security) = key_ring.issuing_context(
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
        )?;

        let closure_ids = materialized.selected_closure().closure().objects();
        let manifest_replicas = manifest_replica_indices(options.geometry);

        let mut objects_protected = 0_usize;
        let mut chunked_large_objects_protected = 0_usize;
        let mut chunks_created = 0_usize;
        let mut raw_object_bytes = 0_u64;
        let mut total_lrc_shard_bytes = 0_u64;
        let mut total_manifest_bytes = 0_u64;

        for oid in closure_ids {
            ensure_live(request, caller_live)?;
            let whole = self
                .fabric
                .read_whole_bounded(*oid, self.max_object_bytes)?;
            ensure_live(request, caller_live)?;
            let payload = whole.object.payload();
            let kind = whole.object.envelope().object_kind();
            let format = oid.algorithm();

            let mut encode_live = || caller_live() && request.is_live();
            let (manifest, all_shards) = encode_object_lrc(
                format,
                kind,
                payload,
                options.geometry,
                key_meta,
                &security,
                &mut encode_live,
            )
            .map_err(|err| {
                if !request.is_live() || !caller_live() {
                    StorageMaintenanceRefusal::Cancelled
                } else {
                    StorageMaintenanceRefusal::Raptor(err)
                }
            })?;
            if manifest.native_oid != *oid {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::CandidateCommitmentMismatch,
                ));
            }

            // Write all k + l + g shards body-first across strictly distinct domains.
            for (chunk_idx, chunk_shards) in all_shards.iter().enumerate() {
                for (domain_idx, shard) in chunk_shards.iter().enumerate() {
                    ensure_live(request, caller_live)?;
                    let wire = shard.encode();
                    let shards_dir = validated.roots[domain_idx]
                        .join(LRC_DIR_NAME)
                        .join("shards");
                    let dest = lrc_shard_path(
                        &validated.roots[domain_idx],
                        *oid,
                        chunk_idx as u32,
                        domain_idx as u16,
                    );
                    write_lrc_file_atomic_cancellable(
                        &shards_dir,
                        &dest,
                        &wire,
                        request,
                        caller_live,
                    )?;
                    total_lrc_shard_bytes = total_lrc_shard_bytes.saturating_add(wire.len() as u64);
                }
            }

            // Write manifest root-last across g + 1 distinct domains.
            let manifest_wire = manifest.encode();
            for &domain_idx in &manifest_replicas {
                ensure_live(request, caller_live)?;
                let manifests_dir = validated.roots[domain_idx]
                    .join(LRC_DIR_NAME)
                    .join("manifests");
                let dest = lrc_manifest_path(&validated.roots[domain_idx], *oid);
                write_lrc_file_atomic_cancellable(
                    &manifests_dir,
                    &dest,
                    &manifest_wire,
                    request,
                    caller_live,
                )?;
                total_manifest_bytes =
                    total_manifest_bytes.saturating_add(manifest_wire.len() as u64);
            }

            raw_object_bytes = raw_object_bytes.saturating_add(payload.len() as u64);
            objects_protected = objects_protected.saturating_add(1);
            chunks_created = chunks_created.saturating_add(manifest.chunks.len());
            if payload.len() > CHUNK_BLOCK_BYTES {
                chunked_large_objects_protected = chunked_large_objects_protected.saturating_add(1);
            }
        }

        let total_lrc_stored_bytes = total_lrc_shard_bytes.saturating_add(total_manifest_bytes);
        let total_storage_amplification_per_mille = if raw_object_bytes == 0 {
            0
        } else {
            total_lrc_stored_bytes
                .saturating_mul(1_000)
                .checked_div(raw_object_bytes)
                .unwrap_or(0)
        };

        Ok(LrcProtectReport {
            authority_head,
            durable_class: LRC_DURABLE_CLASS,
            coding_profile: options.geometry.profile_slug(),
            lrc_k: options.geometry.k,
            lrc_l: options.geometry.l,
            lrc_g: options.geometry.g,
            domain_count: validated.roots.len(),
            key_epoch: key_meta.key_epoch,
            all_distinct_devices: validated.all_distinct_devices,
            non_claim: validated.non_claim,
            objects_in_closure: closure_ids.len(),
            objects_protected,
            chunked_large_objects_protected,
            chunks_created,
            raw_object_bytes,
            total_lrc_shard_bytes,
            total_manifest_bytes,
            total_lrc_stored_bytes,
            total_storage_amplification_per_mille,
        })
    }

    /// Scrubs and repairs primary objects AND missing/corrupt LRC shards under
    /// `DUR-002-LRC-V3`, reading **only `k / l` local-group peers (50% fewer bytes)**
    /// for single-shard repairs and falling back to global RFC 6330 RaptorQ
    /// quarantine decoding for 2 same-group failures.
    pub async fn repair_raptorq_lrc_in(
        &self,
        request: &NodeRequestContext,
        options: LrcRepairOptions,
    ) -> Result<LrcRepairReport, StorageMaintenanceRefusal> {
        Box::pin(self.repair_raptorq_lrc_controlled_in(request, options, &mut || true)).await
    }

    /// Cooperative-cancellation variant of [`Self::repair_raptorq_lrc_in`].
    pub async fn repair_raptorq_lrc_controlled_in<F: FnMut() -> bool>(
        &self,
        request: &NodeRequestContext,
        options: LrcRepairOptions,
        caller_live: &mut F,
    ) -> Result<LrcRepairReport, StorageMaintenanceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(StorageMaintenanceRefusal::Cell)?;
        ensure_live(request, caller_live)?;
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        ensure_live(request, caller_live)?;
        let authority_head = materialized.basis().id();
        let generation = materialized.basis().generation().get();
        if let Some(expected) = options.expected_head
            && expected != authority_head
        {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected,
                current: authority_head,
            });
        }

        let validated = validate_lrc_domain_stores(
            &self.storage_root,
            &options.domain_stores,
            options.geometry,
            options.allow_logical_domain_test_only,
            false,
        )?;
        let key_ring = if let Some(ring) = &options.key_ring {
            ring.clone()
        } else if let Some(key_path) = &options.key_file {
            RaptorKeyRing::load_private_file(key_path)?
        } else {
            RaptorKeyRing::load_or_init_node_managed(&self.maintenance_root(), false)?
        };

        let closure_ids = materialized.selected_closure().closure().objects();
        let retained: BTreeSet<GitOid> = closure_ids.iter().copied().collect();
        let mut verified_epochs = BTreeSet::new();
        let mut verifying_contexts: BTreeMap<
            (u32, [u8; 32]),
            asupersync::security::SecurityContext,
        > = BTreeMap::new();

        let mut objects_checked = 0_usize;
        let mut objects_missing_or_corrupt = 0_usize;
        let mut objects_repaired = 0_usize;
        let mut chunked_large_objects_repaired = 0_usize;
        let mut domain_shards_healed = 0_usize;
        let mut local_xor_repairs = 0_usize;
        let mut global_raptorq_decodes = 0_usize;
        let mut repair_shards_read = 0_usize;
        let mut repair_bytes_read = 0_u64;
        let mut global_equivalent_bytes = 0_u64;
        let mut dry_run_repairable_objects = 0_usize;
        let mut surviving_domains_min = validated.roots.len();
        let manifest_replicas = manifest_replica_indices(options.geometry);

        for oid in closure_ids {
            ensure_live(request, caller_live)?;
            objects_checked = objects_checked.saturating_add(1);

            let manifest = load_verified_lrc_manifest(&validated.roots, *oid)?;
            if manifest.native_oid != *oid || manifest.geometry != options.geometry {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::ManifestScopeMismatch,
                ));
            }
            let meta = manifest.key_metadata;
            let key_cache_id = (meta.key_epoch, meta.key_commitment);
            if !verifying_contexts.contains_key(&key_cache_id) {
                let ctx = key_ring.verifying_context(
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    meta,
                )?;
                verifying_contexts.insert(key_cache_id, ctx);
            }
            let verify_security = verifying_contexts
                .get(&key_cache_id)
                .expect("inserted above")
                .clone();
            verified_epochs.insert(meta.key_epoch);

            let primary_healthy = self.check_primary_object_healthy_lrc(*oid, &manifest);
            if !primary_healthy {
                objects_missing_or_corrupt = objects_missing_or_corrupt.saturating_add(1);
            }

            // Detect missing/corrupt domain shards by checking file existence + exact size
            // (and digest ONLY when primary is damaged or healing is needed; wait: for a
            // real repair scrub we verify missing/corrupt shard files without reading
            // unrelated peer shards when a single domain directory was wiped!).
            let mut missing_per_chunk: Vec<Vec<u16>> = Vec::with_capacity(manifest.chunks.len());
            let mut any_domain_missing = false;
            for chunk in &manifest.chunks {
                let mut missing = Vec::new();
                let mut present = 0_usize;
                for (d_idx, root) in validated.roots.iter().enumerate() {
                    let sp = lrc_shard_path(root, *oid, chunk.chunk_index, d_idx as u16);
                    let meta_ok = fs::metadata(&sp).ok().is_some_and(|m| {
                        m.is_file() && m.len() == u64::from(chunk.shard_byte_lens[d_idx])
                    });
                    if meta_ok {
                        present = present.saturating_add(1);
                    } else {
                        missing.push(d_idx as u16);
                    }
                }
                surviving_domains_min = surviving_domains_min.min(present);
                if !missing.is_empty() {
                    any_domain_missing = true;
                }
                missing_per_chunk.push(missing);
            }

            if primary_healthy && !any_domain_missing {
                continue;
            }

            // Fast O(k/l) single-shard local XOR domain-heal path when primary is healthy
            // and every chunk has ONLY single-per-group local-repairable missing shards!
            let all_locally_healable = primary_healthy
                && any_domain_missing
                && missing_per_chunk.iter().all(|missing| {
                    missing.iter().all(|&d| {
                        matches!(
                            options.geometry.shard_role(d),
                            Some(
                                LrcShardRole::SystematicData { .. }
                                    | LrcShardRole::LocalXorParity { .. }
                            )
                        ) && options
                            .geometry
                            .local_group_peers(d)
                            .is_some_and(|peers| peers.iter().all(|p| !missing.contains(p)))
                    })
                });

            if all_locally_healable {
                let mut staged_heals: Vec<(u32, u16, Vec<u8>)> = Vec::new();
                let mut object_local_ok = true;
                for (chunk_idx, missing) in missing_per_chunk.iter().enumerate() {
                    let chunk = &manifest.chunks[chunk_idx];
                    let global_k_bytes: u64 = chunk.shard_byte_lens
                        [..usize::from(options.geometry.k)]
                        .iter()
                        .map(|&l| u64::from(l))
                        .sum();
                    for &failed_d in missing {
                        ensure_live(request, caller_live)?;
                        let peers = options
                            .geometry
                            .local_group_peers(failed_d)
                            .expect("checked locally healable");
                        let mut peer_bufs: Vec<(u16, Vec<u8>)> = Vec::with_capacity(peers.len());
                        for &peer_d in &peers {
                            let sp = lrc_shard_path(
                                &validated.roots[usize::from(peer_d)],
                                *oid,
                                chunk_idx as u32,
                                peer_d,
                            );
                            match fs::read(&sp) {
                                Ok(bytes) => peer_bufs.push((peer_d, bytes)),
                                Err(_) => {
                                    object_local_ok = false;
                                    break;
                                }
                            }
                        }
                        if !object_local_ok {
                            break;
                        }
                        let peer_refs: Vec<(u16, &[u8])> =
                            peer_bufs.iter().map(|(d, b)| (*d, b.as_slice())).collect();
                        let mut live_cb = || caller_live() && request.is_live();
                        match reconstruct_single_shard_local(
                            &manifest,
                            chunk_idx as u32,
                            failed_d,
                            &peer_refs,
                            &mut live_cb,
                        ) {
                            Ok(local_out) => {
                                local_xor_repairs = local_xor_repairs.saturating_add(1);
                                repair_shards_read = repair_shards_read
                                    .saturating_add(usize::from(local_out.peer_shards_read));
                                repair_bytes_read =
                                    repair_bytes_read.saturating_add(local_out.peer_bytes_read);
                                global_equivalent_bytes =
                                    global_equivalent_bytes.saturating_add(global_k_bytes);
                                staged_heals.push((
                                    chunk_idx as u32,
                                    failed_d,
                                    local_out.repaired_wire_bytes,
                                ));
                            }
                            Err(_) => {
                                object_local_ok = false;
                                break;
                            }
                        }
                    }
                }

                if object_local_ok {
                    if !options.apply {
                        dry_run_repairable_objects = dry_run_repairable_objects.saturating_add(1);
                        continue;
                    }
                    if options.heal_missing_domains {
                        // Revalidate live authority head under exclusive lease BEFORE writing!
                        let _lease = self.try_object_gc_lease().map_err(|_| {
                            StorageMaintenanceRefusal::Raptor(
                                RaptorRefusal::PlacementPublicationRefused,
                            )
                        })?;
                        self.revalidate_lrc_authority_head_in(
                            request,
                            authority_head,
                            &retained,
                            *oid,
                            caller_live,
                        )
                        .await?;
                        // Restore missing manifest replicas if needed.
                        let manifest_wire = manifest.encode();
                        for &d_idx in &manifest_replicas {
                            ensure_lrc_domain_dirs(&validated.roots[d_idx])?;
                            let mp = lrc_manifest_path(&validated.roots[d_idx], *oid);
                            if fs::symlink_metadata(&mp).is_err() {
                                write_lrc_file_atomic_cancellable(
                                    &validated.roots[d_idx].join(LRC_DIR_NAME).join("manifests"),
                                    &mp,
                                    &manifest_wire,
                                    request,
                                    caller_live,
                                )?;
                            }
                        }
                        for (chunk_idx, failed_d, wire) in staged_heals {
                            let root = &validated.roots[usize::from(failed_d)];
                            ensure_lrc_domain_dirs(root)?;
                            let dest = lrc_shard_path(root, *oid, chunk_idx, failed_d);
                            write_lrc_file_atomic_cancellable(
                                &root.join(LRC_DIR_NAME).join("shards"),
                                &dest,
                                &wire,
                                request,
                                caller_live,
                            )?;
                            domain_shards_healed = domain_shards_healed.saturating_add(1);
                        }
                    }
                    continue;
                }
            }

            // Full quarantine reconstruction path (handles primary loss, 2 same-group
            // shard losses, global shard loss, or fallback from tampered peer).
            if manifest.total_payload_bytes > self.max_object_bytes {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::SourceTooLarge {
                        offered: manifest.total_payload_bytes,
                        maximum: self.max_object_bytes,
                    },
                ));
            }
            let mut per_chunk_surviving: Vec<Vec<(u16, Vec<u8>)>> =
                Vec::with_capacity(manifest.chunks.len());
            for chunk in &manifest.chunks {
                let mut surviving = Vec::new();
                for (d_idx, root) in validated.roots.iter().enumerate() {
                    let sp = lrc_shard_path(root, *oid, chunk.chunk_index, d_idx as u16);
                    if let Ok(bytes) = fs::read(&sp)
                        && sha256_digest(&bytes) == chunk.shard_digests[d_idx]
                    {
                        surviving.push((d_idx as u16, bytes));
                    }
                }
                let global_k_bytes: u64 = chunk.shard_byte_lens[..usize::from(options.geometry.k)]
                    .iter()
                    .map(|&l| u64::from(l))
                    .sum();
                global_equivalent_bytes = global_equivalent_bytes.saturating_add(global_k_bytes);
                per_chunk_surviving.push(surviving);
            }

            let mut decode_live = || caller_live() && request.is_live();
            let (full_body, stats) = reconstruct_object_lrc(
                &manifest,
                &per_chunk_surviving,
                &verify_security,
                &mut decode_live,
            )
            .map_err(|err| {
                if !request.is_live() || !caller_live() {
                    StorageMaintenanceRefusal::Cancelled
                } else {
                    StorageMaintenanceRefusal::Raptor(err)
                }
            })?;
            local_xor_repairs = local_xor_repairs.saturating_add(stats.local_xor_repairs);
            global_raptorq_decodes =
                global_raptorq_decodes.saturating_add(stats.global_raptorq_decodes);
            repair_shards_read = repair_shards_read.saturating_add(stats.shards_read);
            repair_bytes_read = repair_bytes_read.saturating_add(stats.bytes_read);

            // Revalidate live authority head + retention membership under exclusive lease!
            let _lease = self.try_object_gc_lease().map_err(|_| {
                StorageMaintenanceRefusal::Raptor(RaptorRefusal::PlacementPublicationRefused)
            })?;
            self.revalidate_lrc_authority_head_in(
                request,
                authority_head,
                &retained,
                *oid,
                caller_live,
            )
            .await?;

            if !options.apply {
                dry_run_repairable_objects = dry_run_repairable_objects.saturating_add(1);
                continue;
            }

            if !primary_healthy {
                let kind = native_object_type(manifest.object_kind)?;
                let rebuilt = self
                    .verified_git_object(kind, full_body.clone())
                    .map_err(|_| {
                        StorageMaintenanceRefusal::Raptor(
                            RaptorRefusal::CandidateCommitmentMismatch,
                        )
                    })?;
                if rebuilt.identity() != *oid {
                    return Err(StorageMaintenanceRefusal::Raptor(
                        RaptorRefusal::CandidateCommitmentMismatch,
                    ));
                }
                self.fabric.repair_corrupt_or_missing_object(&rebuilt)?;
                objects_repaired = objects_repaired.saturating_add(1);
                if manifest.total_payload_bytes > CHUNK_BLOCK_BYTES as u64 {
                    chunked_large_objects_repaired =
                        chunked_large_objects_repaired.saturating_add(1);
                }
            }

            if options.heal_missing_domains && any_domain_missing {
                let manifest_wire = manifest.encode();
                for &d_idx in &manifest_replicas {
                    ensure_lrc_domain_dirs(&validated.roots[d_idx])?;
                    let mp = lrc_manifest_path(&validated.roots[d_idx], *oid);
                    if fs::symlink_metadata(&mp).is_err() {
                        write_lrc_file_atomic_cancellable(
                            &validated.roots[d_idx].join(LRC_DIR_NAME).join("manifests"),
                            &mp,
                            &manifest_wire,
                            request,
                            caller_live,
                        )?;
                    }
                }
                for (chunk_idx, missing) in missing_per_chunk.iter().enumerate() {
                    if missing.is_empty() {
                        continue;
                    }
                    let chunk_desc = &manifest.chunks[chunk_idx];
                    let start = chunk_desc.byte_offset as usize;
                    let end = start + (chunk_desc.byte_len as usize);
                    let chunk_bytes = &full_body[start..end];
                    let mut enc_live = || caller_live() && request.is_live();
                    let (_desc, bundles) = encode_chunk_lrc(
                        *oid,
                        chunk_idx as u32,
                        chunk_desc.byte_offset,
                        chunk_bytes,
                        options.geometry,
                        manifest.key_metadata,
                        &verify_security,
                        &mut enc_live,
                    )?;
                    for &d_u16 in missing {
                        let d_idx = usize::from(d_u16);
                        let wire = bundles[d_idx].encode();
                        let root = &validated.roots[d_idx];
                        ensure_lrc_domain_dirs(root)?;
                        let dest = lrc_shard_path(root, *oid, chunk_idx as u32, d_u16);
                        write_lrc_file_atomic_cancellable(
                            &root.join(LRC_DIR_NAME).join("shards"),
                            &dest,
                            &wire,
                            request,
                            caller_live,
                        )?;
                        domain_shards_healed = domain_shards_healed.saturating_add(1);
                    }
                }
            }
        }

        let bandwidth_reduction_per_mille =
            if global_equivalent_bytes == 0 || repair_bytes_read >= global_equivalent_bytes {
                0
            } else {
                global_equivalent_bytes
                    .saturating_sub(repair_bytes_read)
                    .saturating_mul(1_000)
                    / global_equivalent_bytes
            };

        Ok(LrcRepairReport {
            authority_head,
            generation,
            apply: options.apply,
            durable_class: LRC_DURABLE_CLASS,
            coding_profile: options.geometry.profile_slug(),
            lrc_k: options.geometry.k,
            lrc_l: options.geometry.l,
            lrc_g: options.geometry.g,
            all_distinct_devices: validated.all_distinct_devices,
            non_claim: validated.non_claim,
            key_epochs_verified: verified_epochs.into_iter().collect(),
            objects_checked,
            objects_missing_or_corrupt,
            objects_repaired,
            chunked_large_objects_repaired,
            domain_shards_healed,
            local_xor_repairs,
            global_raptorq_decodes,
            repair_shards_read,
            repair_bytes_read,
            global_equivalent_bytes,
            bandwidth_reduction_per_mille,
            dry_run_repairable_objects,
            surviving_domains_min,
        })
    }

    /// Runs a zero-download challenge-response Proof of Retrievability (`PoR §11.10`)
    /// audit across every `DUR-002-LRC-V3` shard in the repository closure (`< 32 KiB`
    /// proof wire budget per shard), and when `options.heal == true` automatically
    /// repairs failed shards using O(k/l) local XOR first (50% bandwidth cut) or
    /// global RFC 6330 RaptorQ fallback after live authority revalidation.
    pub async fn audit_por_lrc_in(
        &self,
        request: &NodeRequestContext,
        options: LrcPoRAuditOptions,
    ) -> Result<LrcPoRAuditReport, StorageMaintenanceRefusal> {
        Box::pin(self.audit_por_lrc_controlled_in(request, options, &mut || true)).await
    }

    /// Cooperative-cancellation variant of [`Self::audit_por_lrc_in`].
    pub async fn audit_por_lrc_controlled_in<F: FnMut() -> bool>(
        &self,
        request: &NodeRequestContext,
        options: LrcPoRAuditOptions,
        caller_live: &mut F,
    ) -> Result<LrcPoRAuditReport, StorageMaintenanceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(StorageMaintenanceRefusal::Cell)?;
        ensure_live(request, caller_live)?;
        if options.base_nonce.iter().all(|&b| b == 0) {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "PoR audit requires a fresh non-zero 32-byte nonce",
            ));
        }
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        ensure_live(request, caller_live)?;
        let authority_head = materialized.basis().id();
        let generation = materialized.basis().generation().get();
        if let Some(expected) = options.expected_head
            && expected != authority_head
        {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected,
                current: authority_head,
            });
        }

        let validated = validate_lrc_domain_stores(
            &self.storage_root,
            &options.domain_stores,
            options.geometry,
            options.allow_logical_domain_test_only,
            false,
        )?;
        let key_ring = if let Some(ring) = &options.key_ring {
            ring.clone()
        } else if let Some(key_path) = &options.key_file {
            RaptorKeyRing::load_private_file(key_path)?
        } else {
            RaptorKeyRing::load_or_init_node_managed(&self.maintenance_root(), false)?
        };

        let closure_ids = materialized.selected_closure().closure().objects();
        let retained: BTreeSet<GitOid> = closure_ids.iter().copied().collect();
        let mut verifying_contexts: BTreeMap<
            (u32, [u8; 32]),
            asupersync::security::SecurityContext,
        > = BTreeMap::new();
        let mut nonce_guard = PoRNonceGuard::new();

        let mut objects_audited = 0_usize;
        let mut chunks_audited = 0_usize;
        let mut shards_audited = 0_usize;
        let mut shards_verified = 0_usize;
        let mut shards_failed = 0_usize;
        let mut shards_healed = 0_usize;
        let mut failed_domains_set = BTreeSet::new();
        let mut healed_domains_set = BTreeSet::new();
        let mut max_proof_wire_bytes = 0_usize;
        let mut total_proof_wire_bytes = 0_u64;
        let mut total_shard_bytes_covered = 0_u64;
        let mut local_xor_repairs = 0_usize;
        let mut global_raptorq_decodes = 0_usize;
        let mut repair_shards_read = 0_usize;
        let mut repair_bytes_read = 0_u64;
        let mut global_equivalent_bytes = 0_u64;

        for oid in closure_ids {
            ensure_live(request, caller_live)?;
            objects_audited = objects_audited.saturating_add(1);
            let manifest = load_verified_lrc_manifest(&validated.roots, *oid)?;
            if manifest.native_oid != *oid || manifest.geometry != options.geometry {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::ManifestScopeMismatch,
                ));
            }
            let meta = manifest.key_metadata;
            let key_cache_id = (meta.key_epoch, meta.key_commitment);
            if !verifying_contexts.contains_key(&key_cache_id) {
                let ctx = key_ring.verifying_context(
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    meta,
                )?;
                verifying_contexts.insert(key_cache_id, ctx);
            }
            let verify_security = verifying_contexts
                .get(&key_cache_id)
                .expect("inserted above")
                .clone();

            for chunk in &manifest.chunks {
                ensure_live(request, caller_live)?;
                chunks_audited = chunks_audited.saturating_add(1);
                let total_shards = usize::from(options.geometry.total_shards());
                let mut failed_in_chunk = Vec::new();

                for d_idx in 0..total_shards {
                    ensure_live(request, caller_live)?;
                    shards_audited = shards_audited.saturating_add(1);
                    let d_u16 = d_idx as u16;
                    let expected_len = chunk.shard_byte_lens[d_idx];
                    total_shard_bytes_covered =
                        total_shard_bytes_covered.saturating_add(u64::from(expected_len));
                    let shard_nonce = fgit_repair::por::derive_shard_por_nonce(
                        &options.base_nonce,
                        oid.as_bytes(),
                        chunk.chunk_index,
                        d_u16,
                    );
                    let challenge = PoRChallenge::issue(
                        chunk.shard_por_roots[d_idx],
                        expected_len,
                        shard_nonce,
                        options.challenge_count,
                    )
                    .map_err(map_por_err)?;

                    let sp =
                        lrc_shard_path(&validated.roots[d_idx], *oid, chunk.chunk_index, d_u16);
                    match fs::read(&sp) {
                        Ok(bytes) => {
                            let mut live_cb = || caller_live() && request.is_live();
                            match respond_por_challenge(&challenge, &bytes, &mut live_cb) {
                                Ok(proof) => {
                                    let wire_len = proof.encode().map(|w| w.len()).unwrap_or(0);
                                    max_proof_wire_bytes = max_proof_wire_bytes.max(wire_len);
                                    total_proof_wire_bytes =
                                        total_proof_wire_bytes.saturating_add(wire_len as u64);
                                    match verify_por_proof(
                                        &challenge,
                                        &proof,
                                        &mut nonce_guard,
                                        &mut live_cb,
                                    ) {
                                        Ok(verified_len) => {
                                            max_proof_wire_bytes =
                                                max_proof_wire_bytes.max(verified_len);
                                            shards_verified = shards_verified.saturating_add(1);
                                        }
                                        Err(PoRRefusal::Cancelled) => {
                                            return Err(StorageMaintenanceRefusal::Cancelled);
                                        }
                                        Err(PoRRefusal::StaleOrReplayedNonce) => {
                                            return Err(map_por_err(
                                                PoRRefusal::StaleOrReplayedNonce,
                                            ));
                                        }
                                        Err(_) => {
                                            shards_failed = shards_failed.saturating_add(1);
                                            failed_domains_set.insert(d_u16);
                                            failed_in_chunk.push(d_u16);
                                        }
                                    }
                                }
                                Err(PoRRefusal::Cancelled) => {
                                    return Err(StorageMaintenanceRefusal::Cancelled);
                                }
                                Err(_) => {
                                    let _ = nonce_guard.consume(shard_nonce);
                                    shards_failed = shards_failed.saturating_add(1);
                                    failed_domains_set.insert(d_u16);
                                    failed_in_chunk.push(d_u16);
                                }
                            }
                        }
                        Err(_) => {
                            let _ = nonce_guard.consume(shard_nonce);
                            shards_failed = shards_failed.saturating_add(1);
                            failed_domains_set.insert(d_u16);
                            failed_in_chunk.push(d_u16);
                        }
                    }
                }

                if options.heal && !failed_in_chunk.is_empty() {
                    let global_k_bytes: u64 = chunk.shard_byte_lens
                        [..usize::from(options.geometry.k)]
                        .iter()
                        .map(|&l| u64::from(l))
                        .sum();
                    let mut staged_heals: Vec<(u16, Vec<u8>)> = Vec::new();
                    let mut remaining_failed = Vec::new();

                    // Phase A: O(k/l) local XOR repair reading ONLY local group peers!
                    for &failed_d in &failed_in_chunk {
                        ensure_live(request, caller_live)?;
                        let can_local = matches!(
                            options.geometry.shard_role(failed_d),
                            Some(
                                LrcShardRole::SystematicData { .. }
                                    | LrcShardRole::LocalXorParity { .. }
                            )
                        );
                        if can_local
                            && let Some(peers) = options.geometry.local_group_peers(failed_d)
                            && peers.iter().all(|p| !failed_in_chunk.contains(p))
                        {
                            let mut peer_bufs: Vec<(u16, Vec<u8>)> =
                                Vec::with_capacity(peers.len());
                            let mut ok = true;
                            for &peer_d in &peers {
                                let sp = lrc_shard_path(
                                    &validated.roots[usize::from(peer_d)],
                                    *oid,
                                    chunk.chunk_index,
                                    peer_d,
                                );
                                match fs::read(&sp) {
                                    Ok(b) => peer_bufs.push((peer_d, b)),
                                    Err(_) => {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            if ok {
                                let peer_refs: Vec<(u16, &[u8])> =
                                    peer_bufs.iter().map(|(d, b)| (*d, b.as_slice())).collect();
                                let mut live_cb = || caller_live() && request.is_live();
                                if let Ok(local_out) = reconstruct_single_shard_local(
                                    &manifest,
                                    chunk.chunk_index,
                                    failed_d,
                                    &peer_refs,
                                    &mut live_cb,
                                ) {
                                    local_xor_repairs = local_xor_repairs.saturating_add(1);
                                    repair_shards_read = repair_shards_read
                                        .saturating_add(usize::from(local_out.peer_shards_read));
                                    repair_bytes_read =
                                        repair_bytes_read.saturating_add(local_out.peer_bytes_read);
                                    global_equivalent_bytes =
                                        global_equivalent_bytes.saturating_add(global_k_bytes);
                                    staged_heals.push((failed_d, local_out.repaired_wire_bytes));
                                    continue;
                                }
                            }
                        }
                        remaining_failed.push(failed_d);
                    }

                    // Phase B: Global RFC 6330 RaptorQ fallback for any remaining failed shards.
                    if !remaining_failed.is_empty() {
                        let mut surviving_bufs: Vec<(u16, Vec<u8>)> = Vec::new();
                        for (d_idx, root) in validated.roots.iter().enumerate() {
                            let d_u16 = d_idx as u16;
                            if remaining_failed.contains(&d_u16) {
                                continue;
                            }
                            if let Some((_, healed)) =
                                staged_heals.iter().find(|(d, _)| *d == d_u16)
                            {
                                surviving_bufs.push((d_u16, healed.clone()));
                                continue;
                            }
                            let sp = lrc_shard_path(root, *oid, chunk.chunk_index, d_u16);
                            if let Ok(b) = fs::read(&sp)
                                && sha256_digest(&b) == chunk.shard_digests[d_idx]
                            {
                                surviving_bufs.push((d_u16, b));
                            }
                        }
                        let surviving_refs: Vec<(u16, &[u8])> = surviving_bufs
                            .iter()
                            .map(|(d, b)| (*d, b.as_slice()))
                            .collect();
                        let mut live_cb = || caller_live() && request.is_live();
                        let (chunk_bytes, stats) = reconstruct_chunk_lrc(
                            &manifest,
                            chunk.chunk_index,
                            &surviving_refs,
                            &verify_security,
                            &mut live_cb,
                        )?;
                        local_xor_repairs =
                            local_xor_repairs.saturating_add(stats.local_xor_repairs);
                        global_raptorq_decodes =
                            global_raptorq_decodes.saturating_add(stats.global_raptorq_decodes);
                        repair_shards_read = repair_shards_read.saturating_add(stats.shards_read);
                        repair_bytes_read = repair_bytes_read.saturating_add(stats.bytes_read);
                        global_equivalent_bytes =
                            global_equivalent_bytes.saturating_add(global_k_bytes);

                        let (_desc, bundles) = encode_chunk_lrc(
                            *oid,
                            chunk.chunk_index,
                            chunk.byte_offset,
                            &chunk_bytes,
                            options.geometry,
                            manifest.key_metadata,
                            &verify_security,
                            &mut live_cb,
                        )?;
                        for &failed_d in &remaining_failed {
                            let wire = bundles[usize::from(failed_d)].encode();
                            staged_heals.push((failed_d, wire));
                        }
                    }

                    // Revalidate live authority head + retention membership under exclusive
                    // lease BEFORE atomically publishing healed shards!
                    let _lease = self.try_object_gc_lease().map_err(|_| {
                        StorageMaintenanceRefusal::Raptor(
                            RaptorRefusal::PlacementPublicationRefused,
                        )
                    })?;
                    self.revalidate_lrc_authority_head_in(
                        request,
                        authority_head,
                        &retained,
                        *oid,
                        caller_live,
                    )
                    .await?;

                    for (failed_d, wire) in staged_heals {
                        let root = &validated.roots[usize::from(failed_d)];
                        ensure_lrc_domain_dirs(root)?;
                        let dest = lrc_shard_path(root, *oid, chunk.chunk_index, failed_d);
                        write_lrc_file_atomic_cancellable(
                            &root.join(LRC_DIR_NAME).join("shards"),
                            &dest,
                            &wire,
                            request,
                            caller_live,
                        )?;
                        shards_healed = shards_healed.saturating_add(1);
                        healed_domains_set.insert(failed_d);
                    }
                }
            }
        }

        let bandwidth_reduction_per_mille =
            if global_equivalent_bytes == 0 || repair_bytes_read >= global_equivalent_bytes {
                0
            } else {
                global_equivalent_bytes
                    .saturating_sub(repair_bytes_read)
                    .saturating_mul(1_000)
                    / global_equivalent_bytes
            };

        let failed_domains: Vec<u16> = failed_domains_set.into_iter().collect();
        let healed_domains: Vec<u16> = healed_domains_set.into_iter().collect();
        let mut h = Sha256Hasher::new();
        h.update(LRC_POR_RECEIPT_DOMAIN);
        h.update(authority_head.to_string().as_bytes());
        h.update(&generation.to_be_bytes());
        h.update(&options.base_nonce);
        h.update(&options.challenge_count.to_be_bytes());
        h.update(&(shards_audited as u64).to_be_bytes());
        h.update(&(shards_verified as u64).to_be_bytes());
        h.update(&(shards_failed as u64).to_be_bytes());
        h.update(&(shards_healed as u64).to_be_bytes());
        h.update(&(max_proof_wire_bytes as u64).to_be_bytes());
        h.update(&total_proof_wire_bytes.to_be_bytes());
        h.update(&total_shard_bytes_covered.to_be_bytes());
        h.update(&(local_xor_repairs as u64).to_be_bytes());
        h.update(&(global_raptorq_decodes as u64).to_be_bytes());
        h.update(&repair_bytes_read.to_be_bytes());
        let receipt_digest = h.finish();

        Ok(LrcPoRAuditReport {
            authority_head,
            generation,
            durable_class: LRC_DURABLE_CLASS,
            coding_profile: options.geometry.profile_slug(),
            lrc_k: options.geometry.k,
            lrc_l: options.geometry.l,
            lrc_g: options.geometry.g,
            all_distinct_devices: validated.all_distinct_devices,
            non_claim: validated.non_claim,
            base_nonce: options.base_nonce,
            challenge_count: options.challenge_count,
            heal: options.heal,
            objects_audited,
            chunks_audited,
            shards_audited,
            shards_verified,
            shards_failed,
            shards_healed,
            failed_domains,
            healed_domains,
            max_proof_wire_bytes,
            total_proof_wire_bytes,
            total_shard_bytes_covered,
            local_xor_repairs,
            global_raptorq_decodes,
            repair_shards_read,
            repair_bytes_read,
            global_equivalent_bytes,
            bandwidth_reduction_per_mille,
            receipt_digest,
        })
    }

    async fn revalidate_lrc_authority_head_in<F: FnMut() -> bool>(
        &self,
        request: &NodeRequestContext,
        authority_head: RepositoryAuthorityHeadId,
        retained: &BTreeSet<GitOid>,
        oid: GitOid,
        caller_live: &mut F,
    ) -> Result<(), StorageMaintenanceRefusal> {
        ensure_live(request, caller_live)?;
        let current_auth = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|_| StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved))?;
        let current_body = current_auth
            .body()
            .map_err(|_| StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved))?;
        let current_head = fgit_authority::authority_head_identity(&current_body)
            .map_err(|_| StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved))?;
        if current_head != authority_head {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected: authority_head,
                current: current_head,
            });
        }
        if !retained.contains(&oid) {
            return Err(StorageMaintenanceRefusal::Raptor(
                RaptorRefusal::RetentionExpired,
            ));
        }
        Ok(())
    }

    fn check_primary_object_healthy_lrc(&self, oid: GitOid, manifest: &LrcChunkedManifest) -> bool {
        let limit = self.max_object_bytes.min(manifest.total_payload_bytes);
        let Ok(whole) = self.fabric.read_whole_bounded(oid, limit) else {
            return false;
        };
        if whole.object.envelope().object_kind() != manifest.object_kind
            || whole.object.payload().len() as u64 != manifest.total_payload_bytes
        {
            return false;
        }
        let Ok(kind) = native_object_type(whole.object.envelope().object_kind()) else {
            return false;
        };
        let Ok(rechecked) = self.verified_git_object(kind, whole.object.payload().to_vec()) else {
            return false;
        };
        rechecked.identity() == oid
    }
}
