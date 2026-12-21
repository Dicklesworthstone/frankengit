//! Hierarchical Local Reconstruction Codes (`DUR-002-LRC-V3`) and local
//! challenge-response audits on `OneNode` (`frankengit-1vgmt`). The responder
//! reads a whole shard to produce a proof of at most 32 KiB.
//!
//! - Enforces strictly non-overlapping paths outside `storage_root` AND distinct
//!   OS filesystem devices (`st_dev`) across all `k + l + g` domains (failing
//!   closed unless `allow_logical_domain_test_only` is explicitly requested,
//!   which records `non_claim = Some("logical_domain_test_only")`).
//! - Single data or XOR parity loss reads **only `k / l` local-group peer shards**
//!   (`4` of `8` under `(8, 2, 2)`, cutting repair I/O by 50%) via
//!   [`fgit_raptorq::reconstruct_single_shard_local`].
//! - With a verified primary, regenerate global parity directly and confine
//!   same-group decoding to the damaged chunk. Primary loss still requires
//!   whole-object recovery. All restored bytes must match their commitments.
//! - Repair acquires `try_object_gc_lease()`
//!   and revalidates the live `RepositoryAuthorityHead` + retention membership
//!   before renaming atomic `.pending` files (`AGENTS.md §5.5`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{DigestHasher, Sha256Hasher, sha256_digest};
use fgit_object_fabric::fabric::{StoreRefusal, VerifiedObject};
use fgit_raptorq::{
    CHUNK_BLOCK_BYTES, LRC_DURABLE_CLASS, LrcChunkDescriptor, LrcChunkedManifest, LrcGeometry,
    LrcReconstructionStats, LrcShardRole, MAX_LRC_MANIFEST_BYTES, MAX_LRC_SHARD_BYTES,
    RaptorRefusal, StreamingObjectVerifier, encode_chunk_lrc, encode_object_lrc,
    reconstruct_chunk_lrc, reconstruct_object_lrc, reconstruct_single_shard_local,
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
    /// vs raw object bytes, in per-mille. Small objects have higher overhead.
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
    /// domains. Single data and local parity losses can use local XOR.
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

/// Receipt emitted by `OneNode::repair_raptorq_lrc_in`. Shard I/O excludes
/// the primary object scan, metadata and manifest reads.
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
    /// Wire bytes of the first `k` data shards, once per reconstructed chunk.
    pub global_equivalent_bytes: u64,
    /// Reduction in peer bytes vs a global `k`-shard read, in per-mille.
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

impl LrcPoRAuditOptions {
    /// Generate a verifier nonce using the same fallible OS source as the repair key ring.
    pub fn fresh_nonce() -> Result<[u8; 32], StorageMaintenanceRefusal> {
        let nonce = super::keyring::os_random_32()?;
        if nonce == [0; 32] {
            return Err(map_por_err(PoRRefusal::StaleOrReplayedNonce));
        }
        Ok(nonce)
    }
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

struct PendingLrcFile {
    path: PathBuf,
    dest: PathBuf,
    published: bool,
}

impl PendingLrcFile {
    fn publish(mut self) -> Result<(), StorageMaintenanceRefusal> {
        fs::rename(&self.path, &self.dest).map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "rename_lrc_file",
            detail: error.to_string(),
        })?;
        self.published = true;
        #[cfg(unix)]
        if let Some(dir) = self.dest.parent() {
            File::open(dir)
                .and_then(|parent| parent.sync_all())
                .map_err(|error| StorageMaintenanceRefusal::Io {
                    operation: "sync_lrc_directory",
                    detail: error.to_string(),
                })?;
        }
        Ok(())
    }
}

impl Drop for PendingLrcFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.path);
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
    LrcGeometry::new(geometry.k, geometry.l, geometry.g)?;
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

fn stage_lrc_file(
    dest: PathBuf,
    bytes: &[u8],
    request: &NodeRequestContext,
    caller_live: &mut impl FnMut() -> bool,
) -> Result<PendingLrcFile, StorageMaintenanceRefusal> {
    ensure_live(request, caller_live)?;
    let dir = dest
        .parent()
        .ok_or(StorageMaintenanceRefusal::InvalidQuery(
            "LRC destination needs a parent directory",
        ))?;
    let seq = LRC_PENDING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pending = dir.join(format!(".lrc.{}.{seq}.pending", std::process::id()));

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
    // Only a successful exclusive create gives us a file to clean up.
    let guard = PendingLrcFile {
        path: pending,
        dest,
        published: false,
    };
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
    Ok(guard)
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

fn read_lrc_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // A file can grow between the size check and the read.
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn read_lrc_shard(
    path: &Path,
    expected: usize,
) -> Result<Option<Vec<u8>>, StorageMaintenanceRefusal> {
    match read_lrc_file(path, expected) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(StorageMaintenanceRefusal::Io {
            operation: "read_lrc_shard",
            detail: err.to_string(),
        }),
    }
}

fn load_verified_lrc_manifest(
    domain_roots: &[PathBuf],
    oid: GitOid,
) -> Result<LrcChunkedManifest, StorageMaintenanceRefusal> {
    let mut saw_corrupt = false;
    for root in domain_roots {
        let mp = lrc_manifest_path(root, oid);
        match read_lrc_file(&mp, MAX_LRC_MANIFEST_BYTES) {
            Ok(bytes) => match LrcChunkedManifest::decode_verified(&bytes) {
                Ok(manifest)
                    if manifest.chunks.iter().all(|chunk| {
                        chunk.systematic_shard_payload_bytes as usize <= MAX_LRC_SHARD_BYTES
                            && chunk
                                .shard_byte_lens
                                .iter()
                                .all(|&len| (1..=MAX_LRC_SHARD_BYTES).contains(&(len as usize)))
                    }) =>
                {
                    return Ok(manifest);
                }
                _ => saw_corrupt = true,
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

/// One repair attempt owns the read set through local and global decoding.
/// A peer rejected during XOR belongs in the write set even if its file
/// length matched the manifest. Never reopen it as a fresh global input.
struct LrcChunkRepair<'a> {
    chunk: &'a LrcChunkDescriptor,
    missing: Vec<u16>,
    survivors: Vec<(u16, Vec<u8>)>,
    staged: Vec<(u16, Vec<u8>)>,
    reads: usize,
    bytes: u64,
}

impl<'a> LrcChunkRepair<'a> {
    fn new(chunk: &'a LrcChunkDescriptor, missing: Vec<u16>) -> Self {
        Self {
            chunk,
            missing,
            survivors: Vec::new(),
            staged: Vec::new(),
            reads: 0,
            bytes: 0,
        }
    }

    fn global_bytes(&self, k: u16) -> u64 {
        self.chunk.shard_byte_lens[..usize::from(k)]
            .iter()
            .map(|&n| u64::from(n))
            .sum()
    }

    fn only_global_parity_missing(&self, geometry: LrcGeometry) -> bool {
        !self.missing.is_empty()
            && self.missing.iter().all(|&domain| {
                matches!(
                    geometry.shard_role(domain),
                    Some(LrcShardRole::GlobalRaptorQParity { .. })
                )
            })
    }

    fn payload_in<'b>(&self, body: &'b [u8]) -> Result<&'b [u8], StorageMaintenanceRefusal> {
        let start = usize::try_from(self.chunk.byte_offset)
            .map_err(|_| RaptorRefusal::CandidateLengthMismatch)?;
        let end = start
            .checked_add(self.chunk.byte_len as usize)
            .ok_or(RaptorRefusal::CandidateLengthMismatch)?;
        body.get(start..end)
            .ok_or_else(|| RaptorRefusal::CandidateLengthMismatch.into())
    }

    fn gather(
        &mut self,
        roots: &[PathBuf],
        oid: GitOid,
        domain: u16,
        live: &mut dyn FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        if self.missing.contains(&domain) || self.survivors.iter().any(|(d, _)| *d == domain) {
            return Ok(());
        }
        let index = usize::from(domain);
        let path = lrc_shard_path(&roots[index], oid, self.chunk.chunk_index, domain);
        let expected = self.chunk.shard_byte_lens[index] as usize;
        if let Some(bytes) = read_lrc_shard(&path, expected)? {
            self.reads += 1;
            self.bytes += bytes.len() as u64;
            if bytes.len() == expected && sha256_digest(&bytes) == self.chunk.shard_digests[index] {
                self.survivors.push((domain, bytes));
                return Ok(());
            }
        }
        self.missing.push(domain);
        Ok(())
    }

    fn try_local(
        &mut self,
        roots: &[PathBuf],
        manifest: &LrcChunkedManifest,
        live: &mut dyn FnMut() -> bool,
    ) -> Result<bool, StorageMaintenanceRefusal> {
        for i in 0..self.missing.len() {
            let domain = self.missing[i];
            let Some(peers) = manifest.geometry.local_group_peers(domain) else {
                return Ok(false);
            };
            if peers.iter().any(|d| self.missing.contains(d)) {
                return Ok(false);
            }
            for &peer in &peers {
                self.gather(roots, manifest.native_oid, peer, live)?;
                if self.missing.contains(&peer) {
                    return Ok(false);
                }
            }
            let inputs: Vec<_> = self
                .survivors
                .iter()
                .filter(|(d, _)| peers.contains(d))
                .map(|(d, wire)| (*d, wire.as_slice()))
                .collect();
            let output = lrc_codec(live, |live| {
                reconstruct_single_shard_local(
                    manifest,
                    self.chunk.chunk_index,
                    domain,
                    &inputs,
                    live,
                )
            })?;
            self.staged.push((domain, output.repaired_wire_bytes));
        }
        Ok(true)
    }

    fn gather_all(
        &mut self,
        roots: &[PathBuf],
        oid: GitOid,
        live: &mut dyn FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        self.staged.clear();
        for domain in 0..roots.len() {
            self.gather(roots, oid, domain as u16, live)?;
        }
        // Keep decoder input and publication order independent of which
        // local group we tried first.
        self.survivors.sort_unstable_by_key(|(domain, _)| *domain);
        self.missing.sort_unstable();
        Ok(())
    }

    fn decode_chunk(
        &self,
        manifest: &LrcChunkedManifest,
        security: &asupersync::security::SecurityContext,
        live: &mut dyn FnMut() -> bool,
    ) -> Result<(Vec<u8>, LrcReconstructionStats), StorageMaintenanceRefusal> {
        let inputs: Vec<_> = self
            .survivors
            .iter()
            .map(|(domain, bytes)| (*domain, bytes.as_slice()))
            .collect();
        lrc_codec(live, |live| {
            reconstruct_chunk_lrc(manifest, self.chunk.chunk_index, &inputs, security, live)
        })
    }

    fn stage_reencoded(
        &mut self,
        manifest: &LrcChunkedManifest,
        payload: &[u8],
        security: &asupersync::security::SecurityContext,
        live: &mut dyn FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        let (descriptor, bundles) = lrc_codec(live, |live| {
            encode_chunk_lrc(
                manifest.native_oid,
                self.chunk.chunk_index,
                self.chunk.byte_offset,
                payload,
                manifest.geometry,
                manifest.key_metadata,
                security,
                live,
            )
        })?;
        // This binds every output length, digest and audit root, including
        // parity that was never needed to reconstruct the source payload.
        if descriptor != *self.chunk {
            return Err(RaptorRefusal::CandidateCommitmentMismatch.into());
        }
        for &domain in &self.missing {
            self.staged
                .push((domain, bundles[usize::from(domain)].encode()));
        }
        Ok(())
    }
}

// The codec uses DecodeFailed for cancellation. Preserve the first negative
// poll even if the caller's next poll would return true.
fn lrc_codec<T>(
    live: &mut dyn FnMut() -> bool,
    run: impl FnOnce(&mut dyn FnMut() -> bool) -> Result<T, RaptorRefusal>,
) -> Result<T, StorageMaintenanceRefusal> {
    let mut cancelled = false;
    let result = run(&mut || {
        cancelled |= !live();
        !cancelled
    });
    if cancelled {
        Err(StorageMaintenanceRefusal::Cancelled)
    } else {
        result.map_err(StorageMaintenanceRefusal::Raptor)
    }
}

/// Only a missing, wrong-sized or commitment-mismatched shard is healable.
/// A verifier resource failure must never authorize replacement.
fn audit_lrc_shard(
    path: &Path,
    challenge: &PoRChallenge,
    guard: &mut PoRNonceGuard,
    live: &mut dyn FnMut() -> bool,
) -> Result<(bool, usize), StorageMaintenanceRefusal> {
    guard.check_fresh(&challenge.nonce).map_err(map_por_err)?;
    let expected = challenge.shard_byte_len as usize;
    let Some(bytes) = read_lrc_shard(path, expected)?.filter(|b| b.len() == expected) else {
        guard.consume(challenge.nonce).map_err(map_por_err)?;
        return Ok((false, 0));
    };
    let proof = respond_por_challenge(challenge, &bytes, live).map_err(map_por_err)?;
    match verify_por_proof(challenge, &proof, guard, live) {
        Ok(wire_len) => Ok((true, wire_len)),
        Err(PoRRefusal::OuterMerkleRootMismatch { .. }) => {
            Ok((false, proof.encode().map_err(map_por_err)?.len()))
        }
        Err(err) => Err(map_por_err(err)),
    }
}

fn map_por_err(err: PoRRefusal) -> StorageMaintenanceRefusal {
    match err {
        PoRRefusal::Cancelled => StorageMaintenanceRefusal::Cancelled,
        PoRRefusal::NonceGuardCapacityExceeded { .. } => StorageMaintenanceRefusal::InvalidQuery(
            "PoR audit exceeds the per-run nonce tracking limit",
        ),
        PoRRefusal::ProofWireBudgetExceeded { .. } => {
            StorageMaintenanceRefusal::InvalidQuery("PoR proof exceeds its wire budget")
        }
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
                    let dest = lrc_shard_path(
                        &validated.roots[domain_idx],
                        *oid,
                        chunk_idx as u32,
                        domain_idx as u16,
                    );
                    stage_lrc_file(dest, &wire, request, caller_live)?.publish()?;
                    total_lrc_shard_bytes = total_lrc_shard_bytes.saturating_add(wire.len() as u64);
                }
            }

            // Write manifest root-last across g + 1 distinct domains.
            let manifest_wire = manifest.encode();
            for &domain_idx in &manifest_replicas {
                ensure_live(request, caller_live)?;
                let dest = lrc_manifest_path(&validated.roots[domain_idx], *oid);
                stage_lrc_file(dest, &manifest_wire, request, caller_live)?.publish()?;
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

    /// Checks primaries and shard metadata. With a healthy primary, a single
    /// data or local parity erasure needs only `k / l` peers. Global parity
    /// alone can be rebuilt from the primary. Two losses in one group use
    /// global reconstruction for the affected chunk. Use
    /// [`Self::audit_por_lrc_in`] to check shards outside the repair read set.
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

            let primary =
                self.verified_lrc_primary(&manifest, &mut || caller_live() && request.is_live())?;
            let primary_healthy = primary.is_some();
            if !primary_healthy {
                objects_missing_or_corrupt = objects_missing_or_corrupt.saturating_add(1);
            }

            // The cheap scan detects erasures and size changes. A peer may
            // still fail its digest check when we actually read its bytes.
            let mut repairs = Vec::with_capacity(manifest.chunks.len());
            let mut visible_losses = BTreeSet::new();
            for chunk in &manifest.chunks {
                ensure_live(request, caller_live)?;
                let mut missing = Vec::new();
                for (index, root) in validated.roots.iter().enumerate() {
                    let path = lrc_shard_path(root, *oid, chunk.chunk_index, index as u16);
                    match fs::symlink_metadata(path) {
                        Ok(meta)
                            if meta.is_file()
                                && meta.len() == u64::from(chunk.shard_byte_lens[index]) =>
                        {
                            continue;
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(err) => {
                            return Err(StorageMaintenanceRefusal::Io {
                                operation: "stat_lrc_shard",
                                detail: err.to_string(),
                            });
                        }
                    }
                    visible_losses.insert((chunk.chunk_index, index as u16));
                    missing.push(index as u16);
                }
                repairs.push(LrcChunkRepair::new(chunk, missing));
            }
            // A retry can find every shard present after interruption
            // between the last shard rename and a manifest replica rename.
            let mut absent_replicas = Vec::new();
            if options.heal_missing_domains {
                for &index in &manifest_replicas {
                    let path = lrc_manifest_path(&validated.roots[index], *oid);
                    match fs::symlink_metadata(&path) {
                        Ok(_) => {}
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            absent_replicas.push(index)
                        }
                        Err(err) => {
                            return Err(StorageMaintenanceRefusal::Io {
                                operation: "stat_lrc_manifest",
                                detail: err.to_string(),
                            });
                        }
                    }
                }
            }
            if primary_healthy
                && absent_replicas.is_empty()
                && repairs.iter().all(|r| r.missing.is_empty())
            {
                continue;
            }
            if manifest.total_payload_bytes > self.max_object_bytes {
                return Err(RaptorRefusal::SourceTooLarge {
                    offered: manifest.total_payload_bytes,
                    maximum: self.max_object_bytes,
                }
                .into());
            }

            let mut live = || caller_live() && request.is_live();
            let mut primary_replacement = None;
            if let Some(primary) = primary {
                // A healthy primary already proves the complete object. Work
                // on affected chunks only, retaining just their replacements.
                for repair in &mut repairs {
                    if repair.missing.is_empty() {
                        continue;
                    }
                    let source = repair.payload_in(primary.payload())?;
                    if repair.only_global_parity_missing(manifest.geometry) {
                        // No XOR group covers these domains. Regenerate the
                        // exact descriptor even during preview before counting
                        // the erasure as repairable.
                        repair.stage_reencoded(&manifest, source, &verify_security, &mut live)?;
                    } else if repair.try_local(&validated.roots, &manifest, &mut live)? {
                        local_xor_repairs = local_xor_repairs.saturating_add(repair.staged.len());
                    } else {
                        repair.gather_all(&validated.roots, *oid, &mut live)?;
                        let (payload, stats) =
                            repair.decode_chunk(&manifest, &verify_security, &mut live)?;
                        if payload != source {
                            return Err(RaptorRefusal::CandidateCommitmentMismatch.into());
                        }
                        local_xor_repairs =
                            local_xor_repairs.saturating_add(stats.local_xor_repairs);
                        global_raptorq_decodes =
                            global_raptorq_decodes.saturating_add(stats.global_raptorq_decodes);
                        if options.heal_missing_domains {
                            repair.stage_reencoded(
                                &manifest,
                                &payload,
                                &verify_security,
                                &mut live,
                            )?;
                        }
                    }
                    repair.survivors.clear();
                }
            } else {
                let mut inputs = Vec::with_capacity(repairs.len());
                for repair in &mut repairs {
                    repair.gather_all(&validated.roots, *oid, &mut live)?;
                    inputs.push(std::mem::take(&mut repair.survivors));
                }
                let (body, stats) = lrc_codec(&mut live, |live| {
                    reconstruct_object_lrc(&manifest, &inputs, &verify_security, live)
                })?;
                drop(inputs);
                local_xor_repairs = local_xor_repairs.saturating_add(stats.local_xor_repairs);
                global_raptorq_decodes =
                    global_raptorq_decodes.saturating_add(stats.global_raptorq_decodes);
                if options.heal_missing_domains {
                    for repair in &mut repairs {
                        if !repair.missing.is_empty() {
                            let chunk_bytes = repair.payload_in(&body)?;
                            repair.stage_reencoded(
                                &manifest,
                                chunk_bytes,
                                &verify_security,
                                &mut live,
                            )?;
                        }
                    }
                }
                let kind = native_object_type(manifest.object_kind)?;
                let rebuilt = self
                    .verified_git_object(kind, body)
                    .map_err(|_| RaptorRefusal::CandidateCommitmentMismatch)?;
                if rebuilt.identity() != *oid {
                    return Err(RaptorRefusal::CandidateCommitmentMismatch.into());
                }
                primary_replacement = Some(rebuilt);
            }

            for repair in &repairs {
                surviving_domains_min =
                    surviving_domains_min.min(validated.roots.len() - repair.missing.len());
                repair_shards_read = repair_shards_read.saturating_add(repair.reads);
                repair_bytes_read = repair_bytes_read.saturating_add(repair.bytes);
                if !primary_healthy || !repair.missing.is_empty() {
                    global_equivalent_bytes = global_equivalent_bytes
                        .saturating_add(repair.global_bytes(options.geometry.k));
                }
            }
            if !options.apply {
                dry_run_repairable_objects = dry_run_repairable_objects.saturating_add(1);
                continue;
            }
            if primary_replacement.is_none() && !options.heal_missing_domains {
                continue;
            }

            // Stage the entire object before the last authority and cancellation
            // checks. An aborted stage drops every unpublished file.
            let mut pending_shards = Vec::new();
            if options.heal_missing_domains {
                for repair in repairs {
                    let chunk = repair.chunk.chunk_index;
                    for (domain, wire) in repair.staged {
                        let root = &validated.roots[usize::from(domain)];
                        ensure_lrc_domain_dirs(root)?;
                        let dest = lrc_shard_path(root, *oid, chunk, domain);
                        let pending = stage_lrc_file(dest, &wire, request, caller_live)?;
                        pending_shards.push((visible_losses.contains(&(chunk, domain)), pending));
                    }
                }
            }
            // A failed rename can leave a prefix visible across devices. Fix
            // same-size damage before removing the trigger for a retry, even
            // when the trigger is in an earlier chunk or the primary itself.
            pending_shards.sort_by_key(|(visible, _)| *visible);
            let mut pending_manifests = Vec::new();
            if !absent_replicas.is_empty() {
                let manifest_wire = manifest.encode();
                for index in absent_replicas {
                    let root = &validated.roots[index];
                    ensure_lrc_domain_dirs(root)?;
                    let path = lrc_manifest_path(root, *oid);
                    pending_manifests.push(stage_lrc_file(
                        path,
                        &manifest_wire,
                        request,
                        caller_live,
                    )?);
                }
            }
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
            ensure_live(request, caller_live)?;
            // Drain the verified batch once publication begins.
            for (_, pending) in pending_shards {
                pending.publish()?;
                domain_shards_healed = domain_shards_healed.saturating_add(1);
            }
            if let Some(rebuilt) = primary_replacement {
                self.fabric.repair_corrupt_or_missing_object(&rebuilt)?;
                objects_repaired = objects_repaired.saturating_add(1);
                if manifest.total_payload_bytes > CHUNK_BLOCK_BYTES as u64 {
                    chunked_large_objects_repaired =
                        chunked_large_objects_repaired.saturating_add(1);
                }
            }
            for pending in pending_manifests {
                if !pending
                    .dest
                    .try_exists()
                    .map_err(|error| StorageMaintenanceRefusal::Io {
                        operation: "stat_lrc_manifest",
                        detail: error.to_string(),
                    })?
                {
                    pending.publish()?;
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

    /// Runs the responder and verifier locally for the selected closure. The
    /// responder reads each whole shard. The 32 KiB bound applies to the
    /// encoded proof per shard. Healing revalidates authority before writing.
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
                    let (verified, wire_len) =
                        audit_lrc_shard(&sp, &challenge, &mut nonce_guard, &mut || {
                            caller_live() && request.is_live()
                        })?;
                    max_proof_wire_bytes = max_proof_wire_bytes.max(wire_len);
                    total_proof_wire_bytes = total_proof_wire_bytes.saturating_add(wire_len as u64);
                    if verified {
                        shards_verified += 1;
                    } else {
                        shards_failed += 1;
                        failed_domains_set.insert(d_u16);
                        failed_in_chunk.push(d_u16);
                    }
                }

                if options.heal && !failed_in_chunk.is_empty() {
                    let mut live = || caller_live() && request.is_live();
                    let mut repair = LrcChunkRepair::new(chunk, failed_in_chunk.clone());
                    if repair.try_local(&validated.roots, &manifest, &mut live)? {
                        local_xor_repairs = local_xor_repairs.saturating_add(repair.staged.len());
                    } else {
                        repair.gather_all(&validated.roots, *oid, &mut live)?;
                        // A peer may change between proof and repair. Its
                        // failed full read supersedes the earlier observation.
                        for &domain in &repair.missing {
                            if !failed_in_chunk.contains(&domain) {
                                shards_verified -= 1;
                                shards_failed += 1;
                                failed_domains_set.insert(domain);
                            }
                        }
                        let (payload, stats) =
                            repair.decode_chunk(&manifest, &verify_security, &mut live)?;
                        local_xor_repairs =
                            local_xor_repairs.saturating_add(stats.local_xor_repairs);
                        global_raptorq_decodes =
                            global_raptorq_decodes.saturating_add(stats.global_raptorq_decodes);
                        repair.stage_reencoded(&manifest, &payload, &verify_security, &mut live)?;
                    }
                    repair_shards_read = repair_shards_read.saturating_add(repair.reads);
                    repair_bytes_read = repair_bytes_read.saturating_add(repair.bytes);
                    global_equivalent_bytes = global_equivalent_bytes
                        .saturating_add(repair.global_bytes(options.geometry.k));

                    let mut pending_shards = Vec::with_capacity(repair.staged.len());
                    for (failed_d, wire) in repair.staged {
                        let root = &validated.roots[usize::from(failed_d)];
                        ensure_lrc_domain_dirs(root)?;
                        let dest = lrc_shard_path(root, *oid, chunk.chunk_index, failed_d);
                        pending_shards
                            .push((failed_d, stage_lrc_file(dest, &wire, request, caller_live)?));
                    }
                    // Audit healing publishes one verified chunk at a time.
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

                    ensure_live(request, caller_live)?;
                    for (failed_d, pending) in pending_shards {
                        pending.publish()?;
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

    fn verified_lrc_primary(
        &self,
        manifest: &LrcChunkedManifest,
        live: &mut dyn FnMut() -> bool,
    ) -> Result<Option<VerifiedObject>, StorageMaintenanceRefusal> {
        native_object_type(manifest.object_kind)?;
        let oid = manifest.native_oid;
        let limit = self.max_object_bytes.min(manifest.total_payload_bytes);
        let Ok(whole) = self.fabric.read_whole_bounded(oid, limit) else {
            return Ok(None);
        };
        if whole.object.envelope().object_kind() != manifest.object_kind
            || whole.object.payload().len() as u64 != manifest.total_payload_bytes
        {
            return Ok(None);
        }
        // Recompute the native name and the exact LRC payload commitment in
        // one pass over the bounded read. Manifest decoding has already
        // checked contiguous offsets, total length and the chunk Merkle root.
        let mut verifier = StreamingObjectVerifier::new(
            manifest.object_format,
            manifest.object_kind,
            manifest.total_payload_bytes,
        );
        let mut remaining = whole.object.payload();
        let mut chunks_match = true;
        for chunk in &manifest.chunks {
            let (payload, tail) = remaining
                .split_at_checked(chunk.byte_len as usize)
                .ok_or(RaptorRefusal::CandidateLengthMismatch)?;
            let mut digest = Sha256Hasher::new();
            for part in payload.chunks(64 * 1024) {
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                verifier.update(part);
                digest.update(part);
            }
            chunks_match &= digest.finish() == chunk.chunk_sha256;
            remaining = tail;
        }
        let (native, commitment) = verifier.finish()?;
        if native != oid {
            return Ok(None);
        }
        // An intact Git object disagreeing with its protection manifest
        // cannot be used to regenerate shards or overwritten as a bad primary.
        if !chunks_match || commitment != manifest.payload_commitment {
            return Err(RaptorRefusal::CandidateCommitmentMismatch.into());
        }
        Ok(Some(whole.object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_repair::por::MAX_TRACKED_POR_NONCES;

    #[test]
    fn a_missing_shard_consumes_a_nonce_but_replay_and_capacity_are_refusals() {
        let mut guard = PoRNonceGuard::new();
        let absent = Path::new("");
        let challenge = PoRChallenge::issue([1; 32], 256, [2; 32], 1).expect("challenge");
        assert_eq!(
            audit_lrc_shard(absent, &challenge, &mut guard, &mut || true).expect("absence"),
            (false, 0),
        );
        assert!(matches!(
            audit_lrc_shard(absent, &challenge, &mut guard, &mut || true),
            Err(StorageMaintenanceRefusal::InvalidQuery(_))
        ));
        for index in 1..MAX_TRACKED_POR_NONCES {
            let mut nonce = [0_u8; 32];
            nonce[..8].copy_from_slice(&(index as u64).to_be_bytes());
            guard.consume(nonce).expect("available slot");
        }
        let fresh = PoRChallenge::issue([1; 32], 256, [3; 32], 1).expect("challenge");
        assert!(matches!(
            audit_lrc_shard(absent, &fresh, &mut guard, &mut || true),
            Err(StorageMaintenanceRefusal::InvalidQuery(
                "PoR audit exceeds the per-run nonce tracking limit"
            ))
        ));
    }
}
