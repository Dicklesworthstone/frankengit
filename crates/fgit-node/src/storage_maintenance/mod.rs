//! Authenticated storage maintenance for `OneNode`: GC/retention, RaptorQ
//! microsegment protection and scrub/repair, and equivalence-checked compaction.
//!
//! Wires `fgit-repair` (`GcWorker`, `ScrubWorker`, `DurabilityHealthLedger`),
//! `fgit-raptorq` (`microsegment_v1` `DUR-016` protect/reconstruct/repair), and
//! `fgit-compaction` (`CompactionRecord`, `StagedCompaction`,
//! `LogicalEquivalenceProof`, `SourceOutputTotalityMap`) directly onto `OneNode`'s
//! real `LocalFilesystemFabric` and authenticated `RepositoryAuthorityHead`.
//!
//! Derived maintenance files under `<storage_root>/maintenance/` are NEVER
//! authority: every GC deletion and every repair placement revalidates the live
//! `RepositoryAuthorityHead` immediately before touching fabric placements.

pub mod compaction;
pub mod dedup_pool;
pub mod derived_index_store;
pub mod gc;
mod local_io;
pub mod raptorq_repair;

use std::path::{Path, PathBuf};

use fgit_compaction::{CompactionPublicationRefusal, CompactionRefusal};
use fgit_crypto::sha256_digest;
use fgit_object_fabric::fabric::StoreRefusal;
use fgit_object_fabric::{FabricError, ObjectKind, SegmentLimits};
use fgit_raptorq::{MAX_SEGMENT_SOURCE_BYTES, RaptorRefusal, RaptorSegmentTier};
use fgit_repair::ScrubRefusal;
use fgit_repair::gc::GcRefusal;
use fgit_types::hash::{Digest, DigestAlgorithmId, DigestBytes};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};

use crate::{AdmissionMaterializationRefusal, NodeRefusal, OneNode};

pub use compaction::{
    COMPACTION_TIER1_MAX_PAYLOAD_BYTES, COMPACTION_TIER2_MAX_PAYLOAD_BYTES, CompactionCrashPoint,
    CompactionPublicationStatus, NodeCompactionOptions, NodeCompactionReport,
    compaction_toolchain_identity,
};
pub use dedup_pool::{
    NodeDedupAttachReport, NodeDedupGcMemberSpec, NodeDedupSyncReport, inspect_dedup_pool_status,
    run_dedup_pool_gc, verify_dedup_pool,
};
pub use derived_index_store::{
    ActiveIndexPins, DerivedIndexStore, IndexGenerationPin, is_derived_index_payload_key,
};
pub use gc::{NodeGcOptions, NodeGcReport};
pub use raptorq_repair::{
    FailureDomainIsolation, LrcPoRAuditOptions, LrcPoRAuditReport, LrcProtectOptions,
    LrcProtectReport, LrcRepairOptions, LrcRepairReport, MAX_NODE_REPAIR_CURSOR_BYTES,
    MAX_NODE_REPAIR_PAGES, MAX_STRIPED_OBJECT_BYTES, NodeRepairCursor, NodeRepairCursorRefusal,
    NodeRepairOptions, NodeRepairReport, RaptorKeyRing, RaptorProtectOptions, RaptorProtectReport,
    RaptorSegmentProfileMode, StripedProtectOptions, StripedProtectReport, StripedRepairOptions,
    StripedRepairReport, UnprotectedObject, UnrepairedObject, striped_profile_active_path,
};

/// Typed refusal across GC, RaptorQ protection, scrub/repair, and compaction.
#[derive(Debug)]
pub enum StorageMaintenanceRefusal {
    InvalidQuery(&'static str),
    Cell(fgit_types::cell::CellRefusal),
    Authority(Box<AdmissionMaterializationRefusal>),
    StaleAuthorityBasis {
        expected: RepositoryAuthorityHeadId,
        current: RepositoryAuthorityHeadId,
    },
    Fabric(Box<StoreRefusal>),
    DedupPool(fgit_object_fabric::DedupPoolRefusal),
    Segment(FabricError),
    Gc(GcRefusal),
    StagingGc(fgit_object_fabric::local::StagingSweepRefusal),
    Scrub(ScrubRefusal),
    Raptor(RaptorRefusal),
    KeyLifecycle(fgit_crypto::KeyLifecycleError),
    Compaction(CompactionRefusal),
    CompactionPublication(CompactionPublicationRefusal),
    JointBudget(fgit_resource::JointBudgetRefusal),
    Node(Box<NodeRefusal>),
    Io {
        operation: &'static str,
        detail: String,
    },
    Cancelled,
}

impl std::fmt::Display for StorageMaintenanceRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidQuery(reason) => write!(f, "invalid maintenance query: {reason}"),
            Self::Cell(err) => write!(f, "node cell refusal: {err:?}"),
            Self::Authority(err) => write!(f, "authority refusal: {err}"),
            Self::StaleAuthorityBasis { expected, current } => write!(
                f,
                "stale authority basis: expected {expected}, current {current}"
            ),
            Self::Fabric(err) => write!(f, "object fabric refusal: {err}"),
            Self::DedupPool(err) => write!(f, "dedup pool refusal: {err}"),
            Self::Segment(err) => write!(f, "microsegment error: {err:?}"),
            Self::Gc(err) => write!(f, "GC refusal: {err}"),
            Self::StagingGc(err) => write!(f, "staging reclamation refusal: {err:?}"),
            Self::Scrub(err) => write!(f, "scrub refusal: {err}"),
            Self::Raptor(err) => write!(f, "RaptorQ refusal: {err}"),
            Self::KeyLifecycle(err) => write!(f, "RaptorQ key lifecycle refusal: {err}"),
            Self::Compaction(err) => write!(f, "compaction refusal: {err}"),
            Self::CompactionPublication(err) => {
                write!(f, "compaction publication refusal: {err}")
            }
            Self::JointBudget(err) => write!(f, "joint budget refusal: {err}"),
            Self::Node(err) => write!(f, "node refusal: {err}"),
            Self::Io { operation, detail } => {
                write!(f, "maintenance I/O failed during {operation}: {detail}")
            }
            Self::Cancelled => write!(f, "storage maintenance cancelled cleanly"),
        }
    }
}

impl std::error::Error for StorageMaintenanceRefusal {}

impl From<StoreRefusal> for StorageMaintenanceRefusal {
    fn from(value: StoreRefusal) -> Self {
        Self::Fabric(Box::new(value))
    }
}

impl From<fgit_object_fabric::DedupPoolRefusal> for StorageMaintenanceRefusal {
    fn from(value: fgit_object_fabric::DedupPoolRefusal) -> Self {
        Self::DedupPool(value)
    }
}

impl From<FabricError> for StorageMaintenanceRefusal {
    fn from(value: FabricError) -> Self {
        Self::Segment(value)
    }
}

impl From<GcRefusal> for StorageMaintenanceRefusal {
    fn from(value: GcRefusal) -> Self {
        Self::Gc(value)
    }
}

impl From<ScrubRefusal> for StorageMaintenanceRefusal {
    fn from(value: ScrubRefusal) -> Self {
        Self::Scrub(value)
    }
}

impl From<RaptorRefusal> for StorageMaintenanceRefusal {
    fn from(value: RaptorRefusal) -> Self {
        Self::Raptor(value)
    }
}

impl From<fgit_crypto::KeyLifecycleError> for StorageMaintenanceRefusal {
    fn from(value: fgit_crypto::KeyLifecycleError) -> Self {
        Self::KeyLifecycle(value)
    }
}

impl From<NodeRepairCursorRefusal> for StorageMaintenanceRefusal {
    fn from(value: NodeRepairCursorRefusal) -> Self {
        Self::InvalidQuery(value.reason())
    }
}

impl From<CompactionRefusal> for StorageMaintenanceRefusal {
    fn from(value: CompactionRefusal) -> Self {
        Self::Compaction(value)
    }
}

impl From<CompactionPublicationRefusal> for StorageMaintenanceRefusal {
    fn from(value: CompactionPublicationRefusal) -> Self {
        Self::CompactionPublication(value)
    }
}

impl From<fgit_resource::JointBudgetRefusal> for StorageMaintenanceRefusal {
    fn from(value: fgit_resource::JointBudgetRefusal) -> Self {
        Self::JointBudget(value)
    }
}

/// Combined receipt emitted by one bounded background maintenance cycle.
#[derive(Clone, Debug)]
pub struct MaintenanceCycleReport {
    pub gc: NodeGcReport,
    pub repair: NodeRepairReport,
}

impl OneNode {
    /// Runs one bounded background maintenance cycle (GC + scrub/repair) under
    /// runtime-owned cancellation (`request.authority()` + `caller_live`).
    pub async fn run_maintenance_cycle_controlled_in(
        &self,
        request: &crate::NodeRequestContext,
        gc_options: NodeGcOptions,
        repair_options: NodeRepairOptions,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<MaintenanceCycleReport, StorageMaintenanceRefusal> {
        if !caller_live() || !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let gc = self
            .run_gc_controlled_in(request, gc_options, caller_live)
            .await?;
        if !caller_live() || !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let repair = self
            .scrub_and_repair_controlled_in(request, repair_options, caller_live)
            .await?;
        Ok(MaintenanceCycleReport { gc, repair })
    }

    /// Returns the canonical filesystem path of one object file in this node's
    /// local object fabric (used for diagnostics and integrity drills; grants no authority).
    #[must_use]
    pub fn local_object_file_path(&self, identity: GitOid) -> PathBuf {
        self.fabric.object_file_path(identity)
    }

    /// Returns the derived maintenance custody root (`<storage_root>/maintenance`).
    #[must_use]
    pub fn maintenance_root(&self) -> PathBuf {
        self.storage_root.join("maintenance")
    }

    /// Returns this node's namespace-scoped root-last compaction state root
    /// (`<storage_root>/compacted/<namespace_hex>`).
    #[must_use]
    pub fn compacted_state_dir(&self) -> PathBuf {
        self.fabric.compacted_dir()
    }
}

pub(crate) fn microsegment_limits(node: &OneNode) -> SegmentLimits {
    segment_limits_for_tier(node, RaptorSegmentTier::MicrosegmentV1)
}

pub(crate) fn segment_limits_for_tier(node: &OneNode, tier: RaptorSegmentTier) -> SegmentLimits {
    let mut limits = node.segment_limits.clone();
    let max_bytes = tier.max_source_bytes();
    limits.max_segment_bytes = max_bytes;
    limits.max_record_bytes = max_bytes;
    limits
}

pub(crate) fn repair_segment_limits(node: &OneNode) -> SegmentLimits {
    let mut limits = node.segment_limits.clone();
    limits.max_segment_bytes = MAX_SEGMENT_SOURCE_BYTES;
    limits.max_record_bytes = MAX_SEGMENT_SOURCE_BYTES;
    limits
}

pub(crate) fn sha256_type_digest(bytes: &[u8]) -> Digest {
    let raw = sha256_digest(bytes);
    let alg = DigestAlgorithmId::try_new(2).expect("SHA-256 code point 2 is valid");
    Digest::new(alg, DigestBytes::try_new(&raw).expect("32-byte digest"))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) fn atomic_write_synced(
    root: &Path,
    path: &Path,
    bytes: &[u8],
    live: &mut impl FnMut() -> bool,
) -> Result<(), StorageMaintenanceRefusal> {
    let mut cancelled = false;
    let result = local_io::atomic_write_synced(root, path, bytes, &mut || {
        let running = live();
        cancelled |= !running;
        running
    });
    result.map_err(|error| {
        if cancelled && error.kind() == std::io::ErrorKind::Interrupted {
            StorageMaintenanceRefusal::Cancelled
        } else {
            StorageMaintenanceRefusal::Io {
                operation: "publish_maintenance_body",
                detail: error.to_string(),
            }
        }
    })
}

pub(crate) use local_io::SyncedAppendLog;

pub(crate) fn append_line_synced(
    root: &Path,
    path: &Path,
    line: &str,
) -> Result<(), StorageMaintenanceRefusal> {
    local_io::append_line_synced(root, path, line).map_err(|e| StorageMaintenanceRefusal::Io {
        operation: "sync_append_log",
        detail: e.to_string(),
    })
}

pub(crate) const fn native_object_type(
    kind: ObjectKind,
) -> Result<fgit_git_object::ObjectType, StorageMaintenanceRefusal> {
    match kind {
        ObjectKind::Commit => Ok(fgit_git_object::ObjectType::Commit),
        ObjectKind::Tree => Ok(fgit_git_object::ObjectType::Tree),
        ObjectKind::Blob => Ok(fgit_git_object::ObjectType::Blob),
        ObjectKind::Tag => Ok(fgit_git_object::ObjectType::Tag),
        ObjectKind::Internal => Err(StorageMaintenanceRefusal::InvalidQuery(
            "internal object kind cannot map to native Git object",
        )),
    }
}
