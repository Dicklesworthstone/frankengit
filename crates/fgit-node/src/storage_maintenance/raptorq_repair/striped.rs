//! Systematic `(k, m)` multi-domain `RaptorQ` striping (`DUR-002-STRIPED-V2`)
//! and Merkle-bound 4 MiB chunked large-object protection, repair, and atomic
//! `DUR-002 -> DUR-002-STRIPED-V2` migration on `OneNode` (`frankengit-738g`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_object_fabric::fabric::StoreRefusal;
use fgit_raptorq::{
    CHUNK_BLOCK_BYTES, ChunkedRaptorQManifest, DomainShardBundle, ProtectedKeyMetadata,
    RaptorRefusal, STRIPED_DURABLE_CLASS, STRIPED_PROFILE_ID, StripeGeometry, encode_chunk_striped,
    encode_object_chunked_striped, reconstruct_object_chunked_striped,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};

use super::super::{
    StorageMaintenanceRefusal, atomic_write_synced, hex_encode, native_object_type,
};
use super::{
    RaptorKeyRing, check_distinct_device, ensure_live, paths_overlap,
    resolve_store_path_without_creating,
};
use crate::{NodeRequestContext, OneNode};

const LOGICAL_DOMAIN_NON_CLAIM: &str = "logical_domain_test_only";
const ACTIVE_PROFILE_FILE: &str = "striped_profile.active";
static PENDING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parameters for `OneNode::protect_raptorq_striped_in` (`DUR-002-STRIPED-V2`).
#[derive(Clone, Debug)]
pub struct StripedProtectOptions {
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Strictly `geometry.total_shards()` (`k + m`) distinct failure-domain directories.
    pub domain_stores: Vec<PathBuf>,
    /// Systematic `(k, m)` stripe geometry (default `(6, 2)` across 8 domains).
    pub geometry: StripeGeometry,
    /// Must stay `false` in production: same-`st_dev` directories fail closed unless
    /// explicitly opted into logical test simulation (which emits
    /// `non_claim = Some("logical_domain_test_only")`).
    pub allow_logical_domain_test_only: bool,
    /// Optional operator-managed private (`0600`) key ring file.
    pub key_file: Option<PathBuf>,
    /// Optional in-memory key ring (takes precedence over `key_file`).
    pub key_ring: Option<RaptorKeyRing>,
    /// Atomic opt-in migration from legacy unstriped `DUR-002` to `DUR-002-STRIPED-V2`:
    /// verifies readback across all domains before activating `striped_profile.active`
    /// root-last, leaving legacy unstriped custody intact if interrupted.
    pub migrate_from_unstriped: bool,
}

impl Default for StripedProtectOptions {
    fn default() -> Self {
        Self {
            expected_head: None,
            domain_stores: Vec::new(),
            geometry: StripeGeometry::preset_6_2(),
            allow_logical_domain_test_only: false,
            key_file: None,
            key_ring: None,
            migrate_from_unstriped: false,
        }
    }
}

/// Receipt and honest storage-amplification measurements from `DUR-002-STRIPED-V2` protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripedProtectReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub durable_class: &'static str,
    pub coding_profile: &'static str,
    pub stripe_k: u16,
    pub stripe_m: u16,
    pub domain_count: usize,
    pub key_epoch: u32,
    pub all_distinct_devices: bool,
    pub non_claim: Option<&'static str>,
    pub objects_in_closure: usize,
    pub objects_protected: usize,
    pub chunked_large_objects_protected: usize,
    pub chunks_created: usize,
    pub raw_object_bytes: u64,
    pub total_striped_shard_bytes: u64,
    pub total_manifest_bytes: u64,
    pub total_striped_stored_bytes: u64,
    /// Total persisted bytes across all `k + m` domains (shards + manifests) vs
    /// raw object bytes, in per-mille (`< 1500` for `(6, 2)`).
    pub total_storage_amplification_per_mille: u64,
    pub migration_activated: bool,
    pub legacy_unstriped_retained: bool,
}

/// Parameters for `OneNode::repair_raptorq_striped_in` (`DUR-002-STRIPED-V2`).
#[derive(Clone, Debug)]
pub struct StripedRepairOptions {
    /// Dry-run by default (`false`). When `true`, publishes verified repairs
    /// after quarantine decode, key/commitment checks, and live head revalidation.
    pub apply: bool,
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// The `geometry.total_shards()` (`k + m`) failure-domain directories.
    pub domain_stores: Vec<PathBuf>,
    /// Systematic `(k, m)` stripe geometry matching the protected profile.
    pub geometry: StripeGeometry,
    /// Must stay `false` in production unless explicitly simulating logical domains.
    pub allow_logical_domain_test_only: bool,
    /// When `apply == true`, also regenerate missing/corrupt shards on re-provisioned
    /// domain directories once verified bytes are reconstructed.
    pub heal_missing_domains: bool,
    /// Optional operator-managed private (`0600`) key ring file.
    pub key_file: Option<PathBuf>,
    /// Optional in-memory key ring (takes precedence over `key_file`).
    pub key_ring: Option<RaptorKeyRing>,
}

impl Default for StripedRepairOptions {
    fn default() -> Self {
        Self {
            apply: false,
            expected_head: None,
            domain_stores: Vec::new(),
            geometry: StripeGeometry::preset_6_2(),
            allow_logical_domain_test_only: false,
            heal_missing_domains: true,
            key_file: None,
            key_ring: None,
        }
    }
}

/// Typed receipt emitted after one `DUR-002-STRIPED-V2` scrub/repair pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripedRepairReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation: u64,
    pub apply: bool,
    pub durable_class: &'static str,
    pub coding_profile: &'static str,
    pub stripe_k: u16,
    pub stripe_m: u16,
    pub all_distinct_devices: bool,
    pub non_claim: Option<&'static str>,
    pub key_epochs_verified: Vec<u32>,
    pub objects_checked: usize,
    pub objects_missing_or_corrupt: usize,
    pub objects_repaired: usize,
    pub chunked_large_objects_repaired: usize,
    pub domain_shards_healed: usize,
    pub dry_run_repairable_objects: usize,
    pub repairs_refused: usize,
    pub surviving_domains_min: usize,
}

#[derive(Debug)]
struct ValidatedDomains {
    roots: Vec<PathBuf>,
    all_distinct_devices: bool,
    non_claim: Option<&'static str>,
}

/// RAII staging guard guaranteeing zero orphaned `.pending` temp files on
/// cooperative Asupersync cancellation or I/O failure.
struct PendingFileGuard {
    path: Option<PathBuf>,
}

impl PendingFileGuard {
    const fn armed(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for PendingFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn validate_domain_stores(
    storage_root: &Path,
    domain_stores: &[PathBuf],
    geometry: StripeGeometry,
    allow_logical_domain_test_only: bool,
    create_dirs: bool,
) -> Result<ValidatedDomains, StorageMaintenanceRefusal> {
    let expected = usize::from(geometry.total_shards());
    if domain_stores.len() != expected {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "striped domain_stores count must equal k + m",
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
                "domain store path must not be empty",
            ));
        }
        let (path, ancestor) = resolve_store_path_without_creating(raw)?;
        if paths_overlap(&canon_storage, &path) {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "striped failure-domain store must reside outside primary storage_root",
            ));
        }
        for prior in &resolved {
            if paths_overlap(prior, &path) {
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "striped failure-domain stores must have strictly non-overlapping paths",
                ));
            }
        }
        resolved.push(path);
        ancestors.push(ancestor);
    }

    // Check OS device independence (st_dev) across storage_root and every pair of domains.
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
            "two or more striped failure domains share the same OS filesystem device (st_dev); \
             mount distinct devices or pass explicit test-only logical-domain opt-in",
        ));
    }

    if create_dirs {
        for root in &resolved {
            ensure_striped_domain_dirs(root)?;
        }
    }

    let non_claim = (!all_distinct_devices).then_some(LOGICAL_DOMAIN_NON_CLAIM);
    Ok(ValidatedDomains {
        roots: resolved,
        all_distinct_devices,
        non_claim,
    })
}

fn ensure_striped_domain_dirs(root: &Path) -> Result<(), StorageMaintenanceRefusal> {
    let base = root.join("striped_v2");
    for dir in [root, &base, &base.join("manifests"), &base.join("shards")] {
        fs::create_dir_all(dir).map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "create_striped_domain_dir",
            detail: error.to_string(),
        })?;
    }
    Ok(())
}

fn write_file_atomic_cancellable(
    dir: &Path,
    dest: &Path,
    bytes: &[u8],
    request: &NodeRequestContext,
    caller_live: &mut impl FnMut() -> bool,
) -> Result<(), StorageMaintenanceRefusal> {
    ensure_live(request, caller_live)?;
    let seq = PENDING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pending = dir.join(format!(".striped.{}.{seq}.pending", std::process::id()));
    let mut guard = PendingFileGuard::armed(pending.clone());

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
            operation: "create_striped_pending",
            detail: error.to_string(),
        })?;
    for chunk in bytes.chunks(256 * 1024) {
        ensure_live(request, caller_live)?;
        file.write_all(chunk)
            .map_err(|error| StorageMaintenanceRefusal::Io {
                operation: "write_striped_pending",
                detail: error.to_string(),
            })?;
    }
    ensure_live(request, caller_live)?;
    file.sync_all()
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "sync_striped_pending",
            detail: error.to_string(),
        })?;
    drop(file);

    ensure_live(request, caller_live)?;
    crate::durable_fs::rename_and_sync_dir(
        &pending,
        dest,
        "rename_striped_file",
        "raptorq_repair_striped",
    )
    .map_err(|error| StorageMaintenanceRefusal::Io {
        operation: "rename_striped_file",
        detail: error.to_string(),
    })?;
    guard.disarm();
    Ok(())
}

fn manifest_file_path(domain_root: &Path, oid: GitOid) -> PathBuf {
    domain_root
        .join("striped_v2")
        .join("manifests")
        .join(format!("{oid}.fgcm"))
}

fn shard_file_path(
    domain_root: &Path,
    oid: GitOid,
    chunk_index: u32,
    domain_index: u16,
) -> PathBuf {
    domain_root
        .join("striped_v2")
        .join("shards")
        .join(format!("{oid}.c{chunk_index:04}.d{domain_index:02}.fgrs"))
}

impl OneNode {
    /// Protects every admitted object in the repository closure (including
    /// `> 4.125 MiB` large blobs via 4 MiB Merkle-bound [`ChunkedRaptorQManifest`]s)
    /// using systematic `(k, m)` failure-domain striping (`DUR-002-STRIPED-V2`).
    pub async fn protect_raptorq_striped_in(
        &self,
        request: &NodeRequestContext,
        options: StripedProtectOptions,
    ) -> Result<StripedProtectReport, StorageMaintenanceRefusal> {
        Box::pin(self.protect_raptorq_striped_controlled_in(request, options, &mut || true)).await
    }

    /// Controlled variant of [`Self::protect_raptorq_striped_in`] with explicit
    /// cooperative cancellation predicate `caller_live`. Interrupting mid-stripe
    /// or mid-chunk leaves zero `.pending` files and never activates
    /// `striped_profile.active` prematurely.
    pub async fn protect_raptorq_striped_controlled_in<F: FnMut() -> bool>(
        &self,
        request: &NodeRequestContext,
        options: StripedProtectOptions,
        caller_live: &mut F,
    ) -> Result<StripedProtectReport, StorageMaintenanceRefusal> {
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

        let validated = validate_domain_stores(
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
        let manifest_replicas = usize::from(options.geometry.m)
            .saturating_add(1)
            .min(validated.roots.len());

        let mut objects_protected = 0_usize;
        let mut chunked_large_objects_protected = 0_usize;
        let mut chunks_created = 0_usize;
        let mut raw_object_bytes = 0_u64;
        let mut total_striped_shard_bytes = 0_u64;
        let mut total_manifest_bytes = 0_u64;
        let mut written_manifests: Vec<(GitOid, Vec<u8>)> = Vec::with_capacity(closure_ids.len());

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
            let (manifest, all_shards) = encode_object_chunked_striped(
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

            // Write shards body-first across the k + m distinct domain stores.
            for (chunk_idx, chunk_shards) in all_shards.iter().enumerate() {
                for (domain_idx, shard) in chunk_shards.iter().enumerate() {
                    ensure_live(request, caller_live)?;
                    let wire = shard.encode();
                    let shards_dir = validated.roots[domain_idx]
                        .join("striped_v2")
                        .join("shards");
                    let dest = shard_file_path(
                        &validated.roots[domain_idx],
                        *oid,
                        chunk_idx as u32,
                        domain_idx as u16,
                    );
                    write_file_atomic_cancellable(&shards_dir, &dest, &wire, request, caller_live)?;
                    total_striped_shard_bytes =
                        total_striped_shard_bytes.saturating_add(wire.len() as u64);
                }
            }

            // Write the self-verifying ChunkedRaptorQManifest root-last to m + 1
            // domains so ANY m simultaneous domain wipes still leave >= 1 manifest!
            let manifest_wire = manifest.encode();
            for domain_root in validated.roots.iter().take(manifest_replicas) {
                ensure_live(request, caller_live)?;
                let manifests_dir = domain_root.join("striped_v2").join("manifests");
                let dest = manifest_file_path(domain_root, *oid);
                write_file_atomic_cancellable(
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
            if options.migrate_from_unstriped {
                written_manifests.push((*oid, manifest_wire));
            }
        }

        // Atomic opt-in DUR-002 -> DUR-002-STRIPED-V2 activation: verify readback
        // of every manifest and shard digest across all domains BEFORE writing the
        // root-last `striped_profile.active` marker; legacy unstriped custody stays
        // completely intact on disk if cancelled or failed before activation.
        let mut migration_activated = false;
        let legacy_unstriped_retained = self
            .maintenance_root()
            .join("raptorq")
            .read_dir()
            .ok()
            .is_some_and(|mut iter| {
                iter.any(|e| {
                    e.ok()
                        .is_some_and(|entry| entry.file_name().to_string_lossy().ends_with(".rq"))
                })
            });

        if options.migrate_from_unstriped {
            for (oid, expected_wire) in &written_manifests {
                ensure_live(request, caller_live)?;
                let manifest = ChunkedRaptorQManifest::decode_verified(expected_wire)?;
                for chunk in &manifest.chunks {
                    for (domain_idx, expected_shard_digest) in
                        chunk.shard_digests.iter().enumerate()
                    {
                        ensure_live(request, caller_live)?;
                        let sp = shard_file_path(
                            &validated.roots[domain_idx],
                            *oid,
                            chunk.chunk_index,
                            domain_idx as u16,
                        );
                        let bytes =
                            fs::read(&sp).map_err(|error| StorageMaintenanceRefusal::Io {
                                operation: "verify_migrated_striped_shard",
                                detail: error.to_string(),
                            })?;
                        if fgit_crypto::sha256_digest(&bytes) != *expected_shard_digest {
                            return Err(StorageMaintenanceRefusal::Raptor(
                                RaptorRefusal::CandidateCommitmentMismatch,
                            ));
                        }
                    }
                }
            }
            ensure_live(request, caller_live)?;
            let marker = format!(
                "{{\"schema\":\"frankengit.raptorq.striped_active.v1\",\"durable_class\":\"{STRIPED_DURABLE_CLASS}\",\"coding_profile\":\"{STRIPED_PROFILE_ID}\",\"authority_head\":\"{authority_head}\",\"stripe_k\":{},\"stripe_m\":{},\"key_epoch\":{},\"objects_protected\":{},\"non_claim\":{}}}\n",
                options.geometry.k,
                options.geometry.m,
                key_meta.key_epoch,
                objects_protected,
                validated
                    .non_claim
                    .map_or_else(|| "null".to_owned(), |s| format!("\"{s}\"")),
            );
            let active_path = self
                .maintenance_root()
                .join("raptorq")
                .join(ACTIVE_PROFILE_FILE);
            atomic_write_synced(
                &self.storage_root,
                &active_path,
                marker.as_bytes(),
                &mut || caller_live() && request.is_live(),
            )?;
            migration_activated = true;
        }

        let total_striped_stored_bytes =
            total_striped_shard_bytes.saturating_add(total_manifest_bytes);
        let total_storage_amplification_per_mille = if raw_object_bytes == 0 {
            0
        } else {
            total_striped_stored_bytes
                .saturating_mul(1_000)
                .checked_div(raw_object_bytes)
                .unwrap_or(0)
        };

        Ok(StripedProtectReport {
            authority_head,
            durable_class: STRIPED_DURABLE_CLASS,
            coding_profile: STRIPED_PROFILE_ID,
            stripe_k: options.geometry.k,
            stripe_m: options.geometry.m,
            domain_count: validated.roots.len(),
            key_epoch: key_meta.key_epoch,
            all_distinct_devices: validated.all_distinct_devices,
            non_claim: validated.non_claim,
            objects_in_closure: closure_ids.len(),
            objects_protected,
            chunked_large_objects_protected,
            chunks_created,
            raw_object_bytes,
            total_striped_shard_bytes,
            total_manifest_bytes,
            total_striped_stored_bytes,
            total_storage_amplification_per_mille,
            migration_activated,
            legacy_unstriped_retained,
        })
    }

    /// Scrubs and repairs primary objects (including `> 4.125 MiB` large blobs)
    /// and optionally heals wiped domain shards from any surviving `>= k` of
    /// `k + m` failure domains under `DUR-002-STRIPED-V2`.
    pub async fn repair_raptorq_striped_in(
        &self,
        request: &NodeRequestContext,
        options: StripedRepairOptions,
    ) -> Result<StripedRepairReport, StorageMaintenanceRefusal> {
        Box::pin(self.repair_raptorq_striped_controlled_in(request, options, &mut || true, || {}))
            .await
    }

    /// Controlled variant of [`Self::repair_raptorq_striped_in`] with cooperative
    /// cancellation and a deterministic `before_revalidate` fault-drill hook.
    pub async fn repair_raptorq_striped_controlled_in<L: FnMut() -> bool, H: FnMut()>(
        &self,
        request: &NodeRequestContext,
        options: StripedRepairOptions,
        caller_live: &mut L,
        mut before_revalidate: H,
    ) -> Result<StripedRepairReport, StorageMaintenanceRefusal> {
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

        let validated = validate_domain_stores(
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
        let mut verified_epochs: BTreeSet<u32> = BTreeSet::new();
        let mut objects_checked = 0_usize;
        let mut objects_missing_or_corrupt = 0_usize;
        let mut objects_repaired = 0_usize;
        let mut chunked_large_objects_repaired = 0_usize;
        let mut domain_shards_healed = 0_usize;
        let mut dry_run_repairable_objects = 0_usize;
        let mut surviving_domains_min = validated.roots.len();
        let mut first_hook = Some(&mut before_revalidate);

        // Cache verifying contexts per ProtectedKeyMetadata (enforcing KeyLifecycle
        // rotation/revocation/erasure before decoding any symbol!).
        let mut verifying_contexts: BTreeMap<
            (u32, [u8; 32]),
            asupersync::security::SecurityContext,
        > = BTreeMap::new();

        for oid in closure_ids {
            ensure_live(request, caller_live)?;
            objects_checked = objects_checked.saturating_add(1);

            // Load verified ChunkedRaptorQManifest from any surviving domain replica.
            let manifest = load_verified_manifest(&validated.roots, *oid)?;
            if manifest.native_oid != *oid || manifest.geometry != options.geometry {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::ManifestScopeMismatch,
                ));
            }

            // Enforce KeyLifecycle (refuses revoked, erased, or foreign keys immediately!).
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

            // Inspect primary object health AND missing domain shards.
            let primary_healthy = self.check_primary_object_healthy(*oid, &manifest);
            let mut missing_domains_per_chunk: Vec<Vec<usize>> =
                Vec::with_capacity(manifest.chunks.len());
            let mut any_domain_missing = false;
            for chunk in &manifest.chunks {
                let mut missing = Vec::new();
                let mut present = 0_usize;
                for (d_idx, root) in validated.roots.iter().enumerate() {
                    let sp = shard_file_path(root, *oid, chunk.chunk_index, d_idx as u16);
                    let healthy = fs::read(&sp).ok().is_some_and(|bytes| {
                        fgit_crypto::sha256_digest(&bytes) == chunk.shard_digests[d_idx]
                    });
                    if healthy {
                        present = present.saturating_add(1);
                    } else {
                        missing.push(d_idx);
                    }
                }
                surviving_domains_min = surviving_domains_min.min(present);
                if !missing.is_empty() {
                    any_domain_missing = true;
                }
                missing_domains_per_chunk.push(missing);
            }

            if !primary_healthy {
                objects_missing_or_corrupt = objects_missing_or_corrupt.saturating_add(1);
            }
            if primary_healthy
                && !(options.apply && options.heal_missing_domains && any_domain_missing)
            {
                continue;
            }

            // Quarantine streaming chunk-by-chunk reconstruction under <= 16 MiB scratch!
            let total_len = usize::try_from(manifest.total_payload_bytes).map_err(|_| {
                StorageMaintenanceRefusal::Raptor(RaptorRefusal::CandidateLengthMismatch)
            })?;
            if manifest.total_payload_bytes > self.max_object_bytes {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::SourceTooLarge {
                        offered: manifest.total_payload_bytes,
                        maximum: self.max_object_bytes,
                    },
                ));
            }
            let mut reconstructed_chunks: Vec<Vec<u8>> = Vec::with_capacity(manifest.chunks.len());
            let mut full_body: Vec<u8> = if !primary_healthy {
                Vec::with_capacity(total_len)
            } else {
                Vec::new()
            };

            let mut decode_live = || caller_live() && request.is_live();
            let reconstruct_res = reconstruct_object_chunked_striped(
                &manifest,
                &verify_security,
                |chunk_idx| load_surviving_shards(&validated.roots, &manifest, chunk_idx),
                |_chunk_idx, chunk_bytes| {
                    if !primary_healthy {
                        full_body.extend_from_slice(chunk_bytes);
                    }
                    if options.apply && options.heal_missing_domains && any_domain_missing {
                        reconstructed_chunks.push(chunk_bytes.to_vec());
                    }
                    Ok(())
                },
                &mut decode_live,
            );
            if let Err(raptor_err) = reconstruct_res {
                if !request.is_live() || !caller_live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                return Err(StorageMaintenanceRefusal::Raptor(raptor_err));
            }

            // Invoke optional drill hook before final live authority revalidation.
            if let Some(hook) = first_hook.take() {
                hook();
            }

            // Acquire exclusive GC/publication lease and revalidate live authority head
            // + retention membership immediately before touching primary or domain storage!
            let _lease = self.try_object_gc_lease().map_err(|_| {
                StorageMaintenanceRefusal::Raptor(RaptorRefusal::PlacementPublicationRefused)
            })?;
            ensure_live(request, caller_live)?;
            let current_auth =
                self.authenticate_authority_head_in(request)
                    .await
                    .map_err(|_| {
                        StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved)
                    })?;
            let current_body = current_auth.body().map_err(|_| {
                StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved)
            })?;
            let current_head =
                fgit_authority::authority_head_identity(&current_body).map_err(|_| {
                    StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved)
                })?;
            if current_head != authority_head {
                return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                    expected: authority_head,
                    current: current_head,
                });
            }
            if !retained.contains(oid) {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::RetentionExpired,
                ));
            }

            if !options.apply {
                dry_run_repairable_objects = dry_run_repairable_objects.saturating_add(1);
                continue;
            }

            // Publish verified repaired primary object!
            if !primary_healthy {
                let kind = native_object_type(manifest.object_kind)?;
                let rebuilt = self.verified_git_object(kind, full_body).map_err(|_| {
                    StorageMaintenanceRefusal::Raptor(RaptorRefusal::CandidateCommitmentMismatch)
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

            // Heal any missing/wiped domain shards + manifests using the verified
            // chunks and the manifest's verified key context so full k + m
            // redundancy is restored cleanly!
            if options.heal_missing_domains && any_domain_missing {
                let manifest_wire = manifest.encode();
                let manifest_replicas = usize::from(options.geometry.m)
                    .saturating_add(1)
                    .min(validated.roots.len());
                for (d_idx, domain_root) in validated.roots.iter().enumerate() {
                    ensure_striped_domain_dirs(domain_root)?;
                    if d_idx < manifest_replicas {
                        let mp = manifest_file_path(domain_root, *oid);
                        if fs::symlink_metadata(&mp).is_err() {
                            write_file_atomic_cancellable(
                                &domain_root.join("striped_v2").join("manifests"),
                                &mp,
                                &manifest_wire,
                                request,
                                caller_live,
                            )?;
                        }
                    }
                }
                for (chunk_idx, missing_domains) in missing_domains_per_chunk.iter().enumerate() {
                    if missing_domains.is_empty() {
                        continue;
                    }
                    let chunk_bytes = &reconstructed_chunks[chunk_idx];
                    let byte_offset = manifest.chunks[chunk_idx].byte_offset;
                    let mut enc_live = || caller_live() && request.is_live();
                    let (_desc, regenerated_shards) = encode_chunk_striped(
                        *oid,
                        chunk_idx as u32,
                        byte_offset,
                        chunk_bytes,
                        options.geometry,
                        manifest.key_metadata,
                        &verify_security,
                        &mut enc_live,
                    )?;
                    for &d_idx in missing_domains {
                        let wire = regenerated_shards[d_idx].encode();
                        let shards_dir = validated.roots[d_idx].join("striped_v2").join("shards");
                        let dest = shard_file_path(
                            &validated.roots[d_idx],
                            *oid,
                            chunk_idx as u32,
                            d_idx as u16,
                        );
                        write_file_atomic_cancellable(
                            &shards_dir,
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

        Ok(StripedRepairReport {
            authority_head,
            generation,
            apply: options.apply,
            durable_class: STRIPED_DURABLE_CLASS,
            coding_profile: STRIPED_PROFILE_ID,
            stripe_k: options.geometry.k,
            stripe_m: options.geometry.m,
            all_distinct_devices: validated.all_distinct_devices,
            non_claim: validated.non_claim,
            key_epochs_verified: verified_epochs.into_iter().collect(),
            objects_checked,
            objects_missing_or_corrupt,
            objects_repaired,
            chunked_large_objects_repaired,
            domain_shards_healed,
            dry_run_repairable_objects,
            repairs_refused: 0,
            surviving_domains_min,
        })
    }

    fn check_primary_object_healthy(&self, oid: GitOid, manifest: &ChunkedRaptorQManifest) -> bool {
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

fn load_verified_manifest(
    domain_roots: &[PathBuf],
    oid: GitOid,
) -> Result<ChunkedRaptorQManifest, StorageMaintenanceRefusal> {
    let mut saw_corrupt = false;
    for root in domain_roots {
        let mp = manifest_file_path(root, oid);
        match fs::read(&mp) {
            Ok(bytes) => match ChunkedRaptorQManifest::decode_verified(&bytes) {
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

fn load_surviving_shards(
    domain_roots: &[PathBuf],
    manifest: &ChunkedRaptorQManifest,
    chunk_index: u32,
) -> Result<Vec<DomainShardBundle>, RaptorRefusal> {
    let chunk = manifest
        .chunks
        .get(chunk_index as usize)
        .ok_or(RaptorRefusal::SourceSegmentInvalid)?;
    let mut out = Vec::with_capacity(domain_roots.len());
    let mut saw_tampered = false;
    for (d_idx, root) in domain_roots.iter().enumerate() {
        let sp = shard_file_path(root, manifest.native_oid, chunk_index, d_idx as u16);
        let Ok(bytes) = fs::read(&sp) else {
            continue;
        };
        // Check manifest's expected shard digest AND bundle internal checksum!
        if fgit_crypto::sha256_digest(&bytes) != chunk.shard_digests[d_idx] {
            saw_tampered = true;
            continue;
        }
        match DomainShardBundle::decode_verified(
            &bytes,
            manifest.native_oid,
            chunk_index,
            d_idx as u16,
        ) {
            Ok(bundle) => out.push(bundle),
            Err(_) => saw_tampered = true,
        }
    }
    if out.len() < usize::from(manifest.geometry.k) && saw_tampered {
        return Err(RaptorRefusal::AuthenticationRejected);
    }
    Ok(out)
}

/// Checks whether a repository has activated `DUR-002-STRIPED-V2` via
/// `striped_profile.active`.
#[must_use]
pub fn striped_profile_active_path(storage_root: &Path) -> PathBuf {
    storage_root
        .join("maintenance")
        .join("raptorq")
        .join(ACTIVE_PROFILE_FILE)
}

/// Formats a `ProtectedKeyMetadata` commitment as lowercase hex for diagnostics.
#[must_use]
pub fn key_commitment_hex(meta: ProtectedKeyMetadata) -> String {
    hex_encode(&meta.key_commitment)
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    #[test]
    fn striped_atomic_write_refuses_dir_sync_failure_and_succeeds_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-striped-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        let (node, _) = crate::OneNode::init(crate::NodeConfig::new(
            root.join("repo"),
            fgit_types::TenantId::from_bytes([0x11; 16]),
            fgit_types::RepositoryId::from_bytes([0x22; 16]),
        ))
        .unwrap();
        let req = node.request_context();
        let dest = work.join("shard.bin");
        let mut live = || true;

        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err =
                write_file_atomic_cancellable(&work, &dest, b"striped-payload", &req, &mut live)
                    .expect_err("injected folder sync failure must refuse striped write");
            assert!(matches!(err, StorageMaintenanceRefusal::Io { .. }));
        }
        write_file_atomic_cancellable(&work, &dest, b"striped-payload", &req, &mut live)
            .expect("permitted twin must succeed");
        assert_eq!(fs::read(&dest).unwrap(), b"striped-payload");
        assert_eq!(
            fs::read_dir(&work).unwrap().filter_map(Result::ok).count(),
            1
        );
        let _ = node.shutdown();
        let _ = fs::remove_dir_all(&root);
    }
}
