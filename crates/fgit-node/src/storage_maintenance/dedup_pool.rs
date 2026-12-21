#![forbid(unsafe_code)]
//! `OneNode` integration for opt-in cross-repository object deduplication
//! (Plan §12.5, §13.7, §19.3; `AGENTS.md` §5.5).
//!
//! Connects [`CrossRepoDedupPool`] and [`AttachedDedupPool`] directly onto
//! `OneNode`'s authenticated `RepositoryAuthorityHead`, `LocalFilesystemFabric`,
//! publication fence, and multi-repository retention-root GC.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use fgit_object_fabric::dedup_pool::{
    AuthenticatedMemberRetentionRoot, CrossRepoDedupPool, DedupPoolAccountingSnapshot,
    DedupPoolBinding, DedupPoolGcReport, DedupPoolPolicy, DedupPoolRefusal, DedupPoolVerifyReport,
    EncryptionDomainId, PoolMemberKey, PoolMemberRecord, QuarantinedAdmissionReceipt,
};
use fgit_object_fabric::{ObjectKind, SegmentLimits};
use fgit_types::{
    GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RepositoryId, TenantId,
};

use super::StorageMaintenanceRefusal;
use crate::{NodeConfig, NodeRequestContext, OneNode};

const MAX_MIGRATION_LOOSE_SCAN: usize = 1_000_000;
const MAX_MIGRATION_BATCH_SEGMENTS: usize = 65_536;

/// Receipt emitted after attaching one `OneNode` repository to a dedup pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDedupAttachReport {
    pub pool_root: PathBuf,
    pub policy_kind: &'static str,
    pub hash_algorithm: GitHashAlgorithm,
    pub encryption_domain: EncryptionDomainId,
    pub member: PoolMemberKey,
    pub pool_namespace_hex: String,
}

/// Receipt emitted after migrating one `OneNode` repository's authenticated
/// closure into its attached dedup pool and reclaiming redundant local copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDedupSyncReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation: u64,
    pub hash_algorithm: GitHashAlgorithm,
    pub admitted_objects: usize,
    pub removed_loose_objects: usize,
    pub removed_batch_segments: usize,
    pub reclaimed_local_bytes: u64,
    pub pool_physical_objects: usize,
    pub pool_physical_bytes: u64,
}

/// Specification of one live member repository supplied to multi-repo pool GC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDedupGcMemberSpec {
    pub storage_root: PathBuf,
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub object_format: Option<GitHashAlgorithm>,
}

impl OneNode {
    /// Returns this repository's canonical dedup-pool member key.
    #[must_use]
    pub const fn pool_member_key(&self) -> PoolMemberKey {
        PoolMemberKey {
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            repository_incarnation_id: self.repository_incarnation_id,
        }
    }

    /// Opts this repository into a cross-repository dedup pool (creating the
    /// pool if absent), persists `<storage_root>/dedup_pool_binding.fgdp`, and
    /// immediately attaches the verified pool to this node's object fabric.
    pub fn attach_to_dedup_pool(
        &mut self,
        pool_root: PathBuf,
        policy: DedupPoolPolicy,
        encryption_domain: EncryptionDomainId,
    ) -> Result<NodeDedupAttachReport, StorageMaintenanceRefusal> {
        let mut pool = CrossRepoDedupPool::create_or_open(
            pool_root.clone(),
            policy,
            self.object_format,
            self.service_config.fabric_stored_object_limit(),
            self.segment_limits.clone(),
        )?;
        let member = self.pool_member_key();
        let binding = pool.attach_member(PoolMemberRecord {
            key: member,
            object_format: self.object_format,
            encryption_domain: encryption_domain.clone(),
        })?;
        binding.write_atomic(&self.storage_root)?;
        self.refresh_dedup_pool_binding()
            .map_err(|err| StorageMaintenanceRefusal::Node(Box::new(err)))?;
        let snapshot = pool.accounting_snapshot()?;
        Ok(NodeDedupAttachReport {
            pool_root,
            policy_kind: pool.policy().kind_name(),
            hash_algorithm: pool.hash_algorithm(),
            encryption_domain,
            member,
            pool_namespace_hex: snapshot.pool_namespace_hex,
        })
    }

    /// Detaches this repository from its dedup pool and removes
    /// `<storage_root>/dedup_pool_binding.fgdp`.
    pub fn detach_from_dedup_pool(
        &mut self,
        pool_root: PathBuf,
    ) -> Result<bool, StorageMaintenanceRefusal> {
        let mut pool = CrossRepoDedupPool::open_existing(
            pool_root,
            self.service_config.fabric_stored_object_limit(),
            self.segment_limits.clone(),
        )?;
        let member = self.pool_member_key();
        let existed = pool.detach_member(&member)?;
        let _ = DedupPoolBinding::remove_if_present(&self.storage_root)?;
        self.refresh_dedup_pool_binding()
            .map_err(|err| StorageMaintenanceRefusal::Node(Box::new(err)))?;
        Ok(existed)
    }

    /// Collects this repository's live authenticated retention root from its
    /// current `RepositoryAuthorityHead` (`AGENTS.md` §5.5).
    pub async fn collect_authenticated_dedup_retention_root_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<AuthenticatedMemberRetentionRoot, StorageMaintenanceRefusal> {
        if !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| StorageMaintenanceRefusal::Authority(Box::new(err)))?;
        Ok(AuthenticatedMemberRetentionRoot {
            member: self.pool_member_key(),
            object_format: self.object_format,
            authority_head: materialized.basis().id(),
            generation: materialized.basis().generation().get(),
            retained_objects: materialized.selected_closure().closure().objects().clone(),
        })
    }

    /// Executes a side-channel-free quarantined admission probe for this member
    /// against its attached pool.
    pub fn admit_object_to_dedup_pool_quarantined(
        &self,
        pool_root: PathBuf,
        kind: ObjectKind,
        payload: &[u8],
        declared_oid: GitOid,
    ) -> Result<QuarantinedAdmissionReceipt, StorageMaintenanceRefusal> {
        let pool = CrossRepoDedupPool::open_existing(
            pool_root,
            self.service_config.fabric_stored_object_limit(),
            self.segment_limits.clone(),
        )?;
        pool.admit_object_quarantined(
            &self.pool_member_key(),
            kind,
            payload,
            declared_oid,
            self.max_object_bytes,
        )
        .map_err(StorageMaintenanceRefusal::from)
    }

    /// Migrates all objects in this repository's authenticated closure into the
    /// attached dedup pool via quarantined admission, verifies durability in the
    /// pool, revalidates the live authority head under the publication fence,
    /// and removes redundant local loose objects and fully-migrated batch
    /// segments.
    ///
    /// Cancellation (`live()` returning `false`) at any point leaves every live
    /// object durably readable (locally, in the pool, or both) with zero leaked
    /// locks or scratch files.
    pub async fn sync_objects_to_dedup_pool_in(
        &self,
        request: &NodeRequestContext,
        pool_root: PathBuf,
        live: &mut impl FnMut() -> bool,
    ) -> Result<NodeDedupSyncReport, StorageMaintenanceRefusal> {
        if !live() || !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let Some(attached) = self.fabric.attached_dedup_pool() else {
            return Err(StorageMaintenanceRefusal::DedupPool(
                DedupPoolRefusal::DisabledByDefault,
            ));
        };
        if attached.pool_root() != pool_root.as_path() {
            return Err(StorageMaintenanceRefusal::DedupPool(
                DedupPoolRefusal::PoolNamespaceMismatch,
            ));
        }

        let pool = CrossRepoDedupPool::open_existing(
            pool_root,
            self.service_config.fabric_stored_object_limit(),
            self.segment_limits.clone(),
        )?;
        let member = self.pool_member_key();
        let initial = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| StorageMaintenanceRefusal::Authority(Box::new(err)))?;
        let expected_head = initial.basis().id();
        let generation = initial.basis().generation().get();
        let closure_oids: BTreeSet<GitOid> =
            initial.selected_closure().closure().objects().clone();

        // Phase 1: Durably admit & verify every object in the authenticated
        // closure BEFORE deleting any repository-local placement.
        let mut admitted_objects = 0_usize;
        let mut verified_in_pool: BTreeSet<GitOid> = BTreeSet::new();
        for &oid in &closure_oids {
            if !live() || !request.is_live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let whole = self.fabric.read_whole_bounded(oid, self.max_object_bytes)?;
            let kind = whole.object.envelope().object_kind();
            let receipt = pool.admit_object_quarantined(
                &member,
                kind,
                whole.object.payload(),
                oid,
                self.max_object_bytes,
            )?;
            let _ = pool.verify_object_in_pool(oid, Some((kind, receipt.payload_commitment)))?;
            verified_in_pool.insert(oid);
            admitted_objects = admitted_objects.saturating_add(1);
        }

        if !live() || !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }

        // Phase 2: Acquire publication fence and revalidate authority head
        // before removing redundant per-repo local placements.
        let lease = self.try_object_gc_lease().map_err(|err| match err {
            crate::object_publication::ObjectPublicationFenceRefusal::Busy => {
                StorageMaintenanceRefusal::InvalidQuery("object publication fence is busy")
            }
            crate::object_publication::ObjectPublicationFenceRefusal::Io(io_err) => {
                StorageMaintenanceRefusal::Io {
                    operation: "acquire_dedup_sync_fence",
                    detail: io_err.to_string(),
                }
            }
        })?;
        let revalidated = self
            .materialize_admission_in(request)
            .await
            .map_err(|err| StorageMaintenanceRefusal::Authority(Box::new(err)))?;
        if revalidated.basis().id() != expected_head {
            drop(lease);
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected: expected_head,
                current: revalidated.basis().id(),
            });
        }

        let mut removed_loose_objects = 0_usize;
        let mut removed_batch_segments = 0_usize;
        let mut reclaimed_local_bytes = 0_u64;

        let loose_candidates = self
            .fabric
            .list_untrusted_physical_object_candidates(self.object_format, MAX_MIGRATION_LOOSE_SCAN)?;
        for (oid, _) in loose_candidates {
            if !live() || !request.is_live() {
                drop(lease);
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if !verified_in_pool.contains(&oid) {
                continue;
            }
            let freed = self.fabric.delete_migrated_loose_object(oid)?;
            if freed > 0 {
                removed_loose_objects = removed_loose_objects.saturating_add(1);
                reclaimed_local_bytes = reclaimed_local_bytes.saturating_add(freed);
            }
        }

        let batch_segments = self
            .fabric
            .list_batch_segment_candidates(MAX_MIGRATION_BATCH_SEGMENTS)?;
        for (_name, seg_path, _seg_len, seg_oids) in batch_segments {
            if !live() || !request.is_live() {
                drop(lease);
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if seg_oids.is_empty()
                || !seg_oids.iter().all(|oid| verified_in_pool.contains(oid))
            {
                continue;
            }
            let freed = self
                .fabric
                .delete_migrated_batch_segment(&seg_path, &seg_oids)?;
            if freed > 0 {
                removed_batch_segments = removed_batch_segments.saturating_add(1);
                reclaimed_local_bytes = reclaimed_local_bytes.saturating_add(freed);
            }
        }
        drop(lease);

        let snapshot = pool.accounting_snapshot()?;
        Ok(NodeDedupSyncReport {
            authority_head: expected_head,
            generation,
            hash_algorithm: self.object_format,
            admitted_objects,
            removed_loose_objects,
            removed_batch_segments,
            reclaimed_local_bytes,
            pool_physical_objects: snapshot.physical_objects,
            pool_physical_bytes: snapshot.physical_bytes,
        })
    }
}

/// Runs authenticated multi-repository retention-root GC across `pool_root`
/// using live `RepositoryAuthorityHead` closures from `members`.
///
/// Fails closed with [`DedupPoolRefusal::MissingMemberRetentionRoots`] if any
/// registered active member in `pool.meta` is absent from `members`.
pub fn run_dedup_pool_gc(
    pool_root: PathBuf,
    members: &[NodeDedupGcMemberSpec],
    apply: bool,
    live: &mut impl FnMut() -> bool,
) -> Result<DedupPoolGcReport, StorageMaintenanceRefusal> {
    if !live() {
        return Err(StorageMaintenanceRefusal::Cancelled);
    }
    let mut pool = CrossRepoDedupPool::open_existing(
        pool_root,
        crate::DEFAULT_MAX_OBJECT_BYTES.saturating_mul(2),
        SegmentLimits::default(),
    )?;
    let mut roots: BTreeMap<PoolMemberKey, AuthenticatedMemberRetentionRoot> = BTreeMap::new();
    for spec in members {
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let mut config = NodeConfig::new(
            spec.storage_root.clone(),
            spec.tenant_id,
            spec.repository_id,
        );
        if let Some(format) = spec.object_format {
            config = config.with_object_format(format);
        }
        let mut node = OneNode::open_existing(config)
            .map_err(|err| StorageMaintenanceRefusal::Node(Box::new(err)))?;
        if let Err(err) = node.bring_into_service_at_current_head() {
            let _ = node.shutdown();
            return Err(StorageMaintenanceRefusal::Io {
                operation: "bring_gc_member_into_service",
                detail: err.to_string(),
            });
        }
        let root_res = node.runtime().block_on(async {
            let req = node.request_context();
            node.collect_authenticated_dedup_retention_root_in(&req).await
        });
        let shutdown_res = node.shutdown();
        let root = root_res?;
        shutdown_res.map_err(|err| StorageMaintenanceRefusal::Node(Box::new(err)))?;
        roots.insert(root.member, root);
    }
    pool.gc_from_authenticated_roots(&roots, apply, live)
        .map_err(StorageMaintenanceRefusal::from)
}

/// Returns a trusted-local accounting snapshot for `pool_root`.
pub fn inspect_dedup_pool_status(
    pool_root: PathBuf,
) -> Result<DedupPoolAccountingSnapshot, StorageMaintenanceRefusal> {
    let pool = CrossRepoDedupPool::open_existing(
        pool_root,
        crate::DEFAULT_MAX_OBJECT_BYTES.saturating_mul(2),
        SegmentLimits::default(),
    )?;
    pool.accounting_snapshot()
        .map_err(StorageMaintenanceRefusal::from)
}

/// Cryptographically verifies every physical object stored in `pool_root`.
pub fn verify_dedup_pool(
    pool_root: PathBuf,
    live: &mut impl FnMut() -> bool,
) -> Result<DedupPoolVerifyReport, StorageMaintenanceRefusal> {
    let pool = CrossRepoDedupPool::open_existing(
        pool_root,
        crate::DEFAULT_MAX_OBJECT_BYTES.saturating_mul(2),
        SegmentLimits::default(),
    )?;
    pool.verify_all_objects(live)
        .map_err(StorageMaintenanceRefusal::from)
}
