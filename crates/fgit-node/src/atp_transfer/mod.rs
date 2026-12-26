//! ATP-Git transfer over real `OneNode` storage, visibility, Asupersync TCP
//! networking, real multi-endpoint path racing, live `fgit-statistics`
//! CUSUM/e-process telemetry, compact IBLT/thin-delta segments, durable effect
//! brokerage, and basis-bound atomic admission (`frankengit-root-doctrine-x2mv.4.88`).
//!
//! `fgit-atp-git` stays pure SANS-I/O; this module binds its deterministic
//! inventory, planning, trust-scoped cache, path-racing, actor-obligation, and
//! quarantine reconstruction state machines onto `OneNode`'s authenticated
//! visible object closure, bounded `fgit-deflate`/`fgit-pack` compact wire
//! framing, live `fgit-statistics` section 33 fallback gate, durable
//! node-custody effect broker, private `ReceiveStaging`, and basis-bound
//! canonical admission (`SourceImportOrigin::AtpGitTransfer`).
//!
//! Standard Git transfer remains the semantic reference. ATP-Git is opt-in,
//! bounded, replayable, and never changes native Git object identity or
//! canonical authorization.

pub mod broker;
pub mod multipath;
pub mod network;
pub mod reconcile;
pub mod telemetry;
pub mod wire;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use asupersync::sync::Notify;
use fgit_admission::{
    AdmissionContext, AdmissionLimits, AdmissionResult, CommandOutcome, PermittedObjectClosure,
    SessionMapping, SourceImportOrigin, SourceImportReceipt, SourceRefUpdate, ValidatedClosure,
    admit_basis_bound_source_import_async, permitted_object_closure_root,
    validate_source_import_at_basis,
};
use fgit_atp_git::cache::{
    CacheAccessContext, CacheAuditRequirement, CacheEpoch, CacheKeyDomain, CacheLookup,
    CachePieceCandidate, CacheReaders, CacheRefusal, CacheWriteReceipt, PlaintextShareability,
    ShareableCacheScope, TransferCacheGrant, TransferCacheLimits, TrustScopedTransferCache,
};
use fgit_atp_git::secure_channel::{AtpTransportSecurityPolicy, NoiseError};
use fgit_atp_git::symbol_auth::SymbolPollutionRejected;
use fgit_atp_git::{
    AtpGitProfile, AtpRefusal, AuthenticatedPeerCapabilities, BloomHaveSummary,
    ControllerFallbackReceipt, ExactRepairRequest, HaveSummary, PathAdmission, PathAttributes,
    PathCandidate, PathId, PathProbeObservation, PathRaceLimits, PathRaceReceipt, PathRacer,
    PathTransport, PeerCapabilities, PeerCapabilityVerifier, PeerIdentity, PeerPenaltyPolicy,
    PlanReceipt, PlanSelector, QuarantineSink, ReconstructionOutcome, ReconstructionPipeline,
    ReconstructionReceipt, TransferAbortReason, TransferActor, TransferActorLimits,
    TransferActorReceipt, TransferCancellationReceipt, TransferCancellationSource,
    TransferCapability, TransferEffectIntent, TransferEffectKey, TransferEffectKind,
    TransferEffectReceipt, TransferLimits, TransferManifest, TransferObjectEntry, TransferPayload,
    TransferPlanKind, VerifiedObjectLookup, controller_evidence_fallback,
};
use fgit_authority::{
    ExpectedOld, OutcomeLookup, ProposedNew, RECEIVE_ADMISSION_SCHEMA, RefCommand, SealAttempt,
    SemanticRequest,
};
use fgit_crypto::sha256_digest;
use fgit_git_object::ObjectType;
use fgit_object_fabric::ObjectKind;
use fgit_object_fabric::fabric::VerifiedObject;
use fgit_statistics::{FallbackTrigger, PolicyGate, PolicySelection};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{
    GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, PrincipalId, RefName,
    RepositoryAuthorityHeadId, RepositoryId, TenantId,
};
use fgit_wire::visibility::RefVisibility;

use crate::receive_staging::ReceiveStaging;
use crate::{
    LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRefusal, NodeRequestContext, OneNode,
    VerifiedFabricPackSource, selected_pack_ids,
};
use broker::{PersistedAtpImportReceipt, PersistentTransferEffectBroker};
use multipath::{
    AtpLiveRaceReport, AtpRemoteEndpoint, race_network_endpoints_cancelable_in,
    rebuild_persisted_path_race,
};
use network::{
    AtpNetError, AtpNetExportRequest, AtpNetRepairRequest, atp_rpc_export, atp_rpc_export_fountain,
    atp_rpc_pack_fallback, atp_rpc_repair, fetch_git_smart_http_pack_in,
};
use reconcile::{
    CompactSegmentInventory, CompactSegmentStats, IbltSummary, MAX_BASIS_TIPS,
    compute_closure_digest, decode_compact_delta_segment, encode_compact_delta_segment,
};
use telemetry::{
    AtpTelemetryEvaluator, AtpTelemetryReceipt, AtpTelemetrySample, wire_overhead_ppm,
};
use wire::{
    AtpWireError, WireCompactInventory, WireCompactTransferPackage, WireDecodedInventory,
    WireDecodedPackage, WireInventoryEnvelope, WireManifestEntry, WirePayloadRecord,
    WireRepairPackage, WireTransferPackage, compress_wire_payload, decode_any_inventory,
    decode_any_transfer_package, decode_repair_package, decode_wire_payload,
    encode_compact_inventory, encode_compact_transfer_package, encode_inventory,
    encode_repair_package, encode_transfer_package, manifest_digest, manifest_from_wire,
};

const MAX_ATP_OBJECTS: u32 = 65_536;
const MAX_ATP_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ATP_RECONSTRUCTION_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ATP_BLOOM_BYTES: usize = 64 * 1024;
const DEFAULT_ATP_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_COMMON_BASE_OBJECTS: usize = 256;
const MAX_COMMON_BASE_BYTES: usize = 8 * 1024 * 1024;

/// Default conservative transfer limits aligned with `OneNode` bundle bounds.
#[must_use]
pub fn default_atp_transfer_limits() -> TransferLimits {
    TransferLimits::new(
        MAX_ATP_OBJECTS,
        MAX_ATP_PAYLOAD_BYTES,
        MAX_ATP_RECONSTRUCTION_BYTES,
        MAX_ATP_BLOOM_BYTES,
    )
    .expect("constant ATP transfer limits are strictly positive")
}

/// Process-local trust-scoped transfer cache owned by one `OneNode`.
///
/// Holds only non-durable, repository-scoped payload reuse and deterministic
/// peer penalty state. Canonical truth always remains in the authority head and
/// immutable object fabric.
#[derive(Debug)]
pub(crate) struct NodeAtpTransferCache {
    inner: Mutex<TrustScopedTransferCache>,
}

impl Default for NodeAtpTransferCache {
    fn default() -> Self {
        let limits = TransferCacheLimits::new(64, 128, 1024, 128, 32, 16 * 1024 * 1024, 256)
            .expect("constant cache limits are strictly positive");
        let penalty = PeerPenaltyPolicy::new(2, 1).expect("constant penalty policy is valid");
        Self {
            inner: Mutex::new(TrustScopedTransferCache::new(limits, penalty)),
        }
    }
}

/// Inventory encoding mode requested by a receiver before ATP-Git export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtpInventoryMode {
    /// Emit exact sorted visible object IDs (`FGATPI01`).
    ExactObjects,
    /// Emit a bounded Bloom filter of the receiver's visible object IDs (`FGATPI01`).
    ProbabilisticBloom { bit_count: u32 },
    /// Emit a compact basis-tip + closure-digest + optional IBLT inventory (`FGATPI02`).
    CompactSegment { iblt_cells: Option<usize> },
}

/// Adaptive controller configuration evaluated through `fgit-statistics`.
///
/// The controller may choose between the adaptive candidate (compact delta
/// segment / dedupe + bounded zlib compression) and the pinned deterministic
/// fallback (full-closure uncompressed transfer). It never alters object
/// identity, closure membership, or authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpAdaptiveInput {
    /// Explicit section 33 disqualifying conditions observed by the caller.
    pub gate: PolicyGate,
    /// Optional integer telemetry samples (parts-per-million overhead or error)
    /// checked by `fgit-statistics`' two-sided integer CUSUM detector against a
    /// fixed target before admitting the adaptive candidate.
    pub regime_samples_ppm: Vec<i64>,
    /// Allow `fgit-deflate` payload compression when the adaptive candidate wins.
    pub enable_compression: bool,
}

impl Default for AtpAdaptiveInput {
    fn default() -> Self {
        Self {
            gate: PolicyGate::all_clear(),
            regime_samples_ppm: Vec::new(),
            enable_compression: true,
        }
    }
}

/// Parameters for `OneNode::export_atp_transfer_controlled_in`.
#[derive(Clone, Debug)]
pub struct AtpExportQuery {
    /// Visible refs to export. When empty, exports every currently visible ref.
    pub references: Vec<RefName>,
    /// Optional wire-encoded receiver inventory envelope (`FGATPI01` or `FGATPI02`).
    pub receiver_inventory: Option<Vec<u8>>,
    /// Optional pinned source authority head comparison.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Optional section 33 statistical controller input.
    pub adaptive: AtpAdaptiveInput,
    /// Prefer compact v2 (`FGATPP02`) thin-delta + single-stream DEFLATE encoding.
    pub prefer_compact_v2: bool,
    /// Live integer telemetry samples (overhead ppm + fault indicator) fed into
    /// both `fgit-statistics` `Cusum` and anytime-valid `EProcess`.
    pub telemetry_samples: Vec<AtpTelemetrySample>,
    /// Transfer bounds.
    pub limits: TransferLimits,
    /// Bounded request timeout.
    pub timeout: Duration,
}

impl Default for AtpExportQuery {
    fn default() -> Self {
        Self {
            references: Vec::new(),
            receiver_inventory: None,
            expected_head: None,
            adaptive: AtpAdaptiveInput::default(),
            prefer_compact_v2: false,
            telemetry_samples: Vec::new(),
            limits: default_atp_transfer_limits(),
            timeout: DEFAULT_ATP_TIMEOUT,
        }
    }
}

/// Parameters for `OneNode::import_atp_transfer_controlled_in`.
#[derive(Clone, Debug)]
pub struct AtpImportQuery {
    /// Optional exact repair response packages returned by `export_atp_repair_in`.
    pub repair_packages: Vec<Vec<u8>>,
    /// Transfer bounds.
    pub limits: TransferLimits,
    /// Bounded request timeout.
    pub timeout: Duration,
    /// Logical cache epoch used for trust-scoped cache grants and peer penalties.
    pub cache_epoch: u64,
    /// Optional live multi-endpoint race report captured by `fetch_atp_remote_in`.
    pub live_race: Option<AtpLiveRaceReport>,
    /// Optional live telemetry receipt captured by `fetch_atp_remote_in`.
    pub live_telemetry: Option<AtpTelemetryReceipt>,
}

impl Default for AtpImportQuery {
    fn default() -> Self {
        Self {
            repair_packages: Vec::new(),
            limits: default_atp_transfer_limits(),
            timeout: DEFAULT_ATP_TIMEOUT,
            cache_epoch: 1,
            live_race: None,
            live_telemetry: None,
        }
    }
}

/// Parameters for live networked multi-endpoint `OneNode::fetch_atp_remote_in`.
#[derive(Clone, Debug)]
pub struct AtpRemoteFetchQuery {
    /// Candidate remote endpoints raced concurrently over Asupersync TCP streams.
    pub endpoints: Vec<AtpRemoteEndpoint>,
    /// Optional subset of refs to request. Empty means all visible refs on the winner.
    pub references: Vec<RefName>,
    /// Receiver inventory encoding sent to the winning endpoint.
    pub inventory_mode: AtpInventoryMode,
    /// Prefer compact v2 (`FGATPP02`) delta segment unless fallback fires.
    pub prefer_compact_v2: bool,
    /// Prefer Ed25519-signed SHA-256 Merkle-authenticated RFC 6330 fountain
    /// transport (`REQ_EXPORT_FOUNTAIN`, `FGATPF01`) before decoding.
    pub prefer_merkle_fountain: bool,
    /// Allow DEFLATE compression unless fallback fires.
    pub allow_compression: bool,
    /// Optional pure-Rust Git Smart HTTP v2 fallback base URL (`http://ip:port/...`)
    /// invoked ONLY if every ATP-Git path fails or is demoted.
    pub git_http_fallback_url: Option<String>,
    /// Optional bearer token sent as `Authorization: Bearer ...` on Smart HTTP fallback.
    pub git_http_fallback_token: Option<String>,
    /// Initial section 33 policy gate flags.
    pub adaptive_gate: PolicyGate,
    /// Additional live telemetry samples (e.g. external network fault sensors)
    /// merged with real measured probe and chunk telemetry.
    pub extra_telemetry_samples: Vec<AtpTelemetrySample>,
    /// Per-endpoint probe timeout during concurrent multipath racing.
    pub probe_timeout: Duration,
    /// Overall transfer & import timeout.
    pub transfer_timeout: Duration,
    /// Transfer protocol limits.
    pub limits: TransferLimits,
    /// Logical cache/regime epoch.
    pub cache_epoch: u64,
    /// Canonical ref admission limits.
    pub admission_limits: AdmissionLimits,
    /// Optional explicit ref expectations; when `None`, derived from current receiver refs.
    pub expectations_override: Option<Vec<(RefName, Option<GitOid>)>>,
}

impl AtpRemoteFetchQuery {
    #[must_use]
    pub fn new(endpoints: Vec<AtpRemoteEndpoint>) -> Self {
        Self {
            endpoints,
            references: Vec::new(),
            inventory_mode: AtpInventoryMode::CompactSegment { iblt_cells: None },
            prefer_compact_v2: true,
            prefer_merkle_fountain: true,
            allow_compression: true,
            git_http_fallback_url: None,
            git_http_fallback_token: None,
            adaptive_gate: PolicyGate::all_clear(),
            extra_telemetry_samples: Vec::new(),
            probe_timeout: Duration::from_secs(10),
            transfer_timeout: Duration::from_secs(60),
            limits: default_atp_transfer_limits(),
            cache_epoch: 1,
            admission_limits: AdmissionLimits::default(),
            expectations_override: None,
        }
    }
}

/// Complete receipt from a live networked `OneNode::fetch_atp_remote_in`.
#[derive(Clone, Debug)]
pub struct AtpRemoteFetchOutcome {
    pub admission: AdmissionResult,
    pub receipt: AtpImportReceipt,
    pub race_report: AtpLiveRaceReport,
    pub telemetry: AtpTelemetryReceipt,
    pub security_policy: AtpTransportSecurityPolicy,
    pub merkle_fountain_used: bool,
    pub polluted_symbols_rejected: Vec<SymbolPollutionRejected>,
    pub demoted_paths: Vec<PathId>,
    pub used_pack_fallback: bool,
    pub git_http_fallback_used: bool,
    pub repair_rounds: u32,
    pub recovered_abandoned_effects: usize,
    pub inventory_wire_bytes: usize,
    pub package_wire_bytes: usize,
    pub total_wire_bytes: usize,
}

/// Output of `OneNode::atp_have_summary_in`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpInventoryOutput {
    pub authority_head: RepositoryAuthorityHeadId,
    pub visible_object_count: usize,
    pub mode: AtpInventoryMode,
    pub wire_bytes: Vec<u8>,
}

/// Deterministic export receipt returned alongside ATP-Git package bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpExportReceipt {
    pub source_head: RepositoryAuthorityHeadId,
    pub reference_count: usize,
    pub manifest_object_count: usize,
    pub payload_count: usize,
    pub compressed_payload_count: usize,
    pub total_logical_bytes: u64,
    pub wire_bytes_len: usize,
    pub manifest_digest: [u8; 32],
    pub plan: PlanReceipt,
    pub path_race: PathRaceReceipt,
    pub actor: TransferActorReceipt,
    pub controller_selection: PolicySelection,
    pub controller_fallback: Option<ControllerFallbackReceipt>,
    pub cache_hits: usize,
    pub compact_v2: bool,
    pub compact_stats: Option<CompactSegmentStats>,
    pub telemetry: AtpTelemetryReceipt,
}

/// Output of `OneNode::export_atp_transfer_controlled_in`.
#[derive(Clone, Debug)]
pub struct AtpExportOutput {
    pub package_bytes: Vec<u8>,
    pub receipt: AtpExportReceipt,
}

/// Output of `OneNode::export_atp_repair_in`.
#[derive(Clone, Debug)]
pub struct AtpRepairOutput {
    pub source_head: RepositoryAuthorityHeadId,
    pub payload_count: usize,
    pub wire_bytes: Vec<u8>,
}

/// Deterministic receipt emitted after complete ATP-Git reconstruction and admission,
/// or loaded verbatim from `PersistentTransferEffectBroker` on idempotent replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpImportReceipt {
    pub source_head: RepositoryAuthorityHeadId,
    pub manifest_digest: [u8; 32],
    pub reference_count: usize,
    pub staged_oids: Vec<GitOid>,
    pub reused_oids: Vec<GitOid>,
    pub closure_oids: Vec<GitOid>,
    pub plan_kind: String,
    pub reconstruction: Option<ReconstructionReceipt>,
    pub plan: Option<PlanReceipt>,
    pub path_race: PathRaceReceipt,
    pub winning_rtt_micros: u64,
    pub loser_drain_micros: u64,
    pub losers_quiescent: bool,
    pub actor_settled_effects: usize,
    pub actor: TransferActorReceipt,
    pub controller_fallback: Option<FallbackTrigger>,
    pub cache_hits: usize,
    pub cache_writes: usize,
    pub wire_bytes_len: usize,
    pub telemetry: Option<AtpTelemetryReceipt>,
    pub telemetry_evidence_digest: Option<[u8; 32]>,
    pub replayed_from_persisted_receipt: bool,
    pub persisted_receipt: Option<PersistedAtpImportReceipt>,
}

impl AtpImportReceipt {
    #[must_use]
    pub fn staged(&self) -> &[GitOid] {
        &self.staged_oids
    }

    #[must_use]
    pub fn reused_verified(&self) -> &[GitOid] {
        &self.reused_oids
    }

    #[must_use]
    pub fn closure(&self) -> &[GitOid] {
        &self.closure_oids
    }

    #[must_use]
    pub fn plan_kind_label(&self) -> &str {
        &self.plan_kind
    }

    #[must_use]
    pub const fn settled_effects(&self) -> usize {
        self.actor_settled_effects
    }
}

/// Outcome of an ATP-Git import attempt.
#[derive(Clone, Debug)]
pub enum AtpImportOutcome {
    /// Complete closure verified, staged privately, and committed atomically.
    Committed {
        admission: AdmissionResult,
        receipt: AtpImportReceipt,
    },
    /// Probabilistic or stale inventory omitted objects; zero objects staged.
    RepairRequired {
        request: ExactRepairRequest,
        actor: TransferActorReceipt,
    },
}

/// Typed refusal for all ATP-Git node operations.
#[derive(Debug)]
pub enum AtpTransferRefusal {
    InvalidQuery(&'static str),
    Wire(AtpWireError),
    Network(AtpNetError),
    Broker(String),
    Atp(AtpRefusal),
    Cache(CacheRefusal),
    PoisonedPayloadQuarantined {
        peer: PeerIdentity,
        penalty: u32,
    },
    Cell(fgit_types::cell::CellRefusal),
    Authority(Box<crate::AdmissionMaterializationRefusal>),
    ObjectFormatMismatch,
    RefUnavailable,
    SnapshotMoved,
    IncompleteObjectGraph {
        missing: GitOid,
    },
    Receive(Box<NodeReceiveTransportRefusal>),
    Node(Box<NodeRefusal>),
    BundleGraph(Box<crate::NodePackMaterializationRefusal>),
    Metadata(Box<crate::LooseGitImportRefusal>),
    Cancelled {
        actor: Option<TransferActorReceipt>,
        cancellation: Option<TransferCancellationReceipt>,
    },
}

impl std::fmt::Display for AtpTransferRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidQuery(reason) => write!(f, "invalid ATP transfer query: {reason}"),
            Self::Wire(error) => write!(f, "ATP wire error: {error}"),
            Self::Network(error) => write!(f, "ATP network error: {error}"),
            Self::Broker(error) => write!(f, "ATP durable effect broker error: {error}"),
            Self::Atp(error) => write!(f, "ATP protocol refusal: {error}"),
            Self::Cache(error) => write!(f, "ATP trust-scoped cache refusal: {error:?}"),
            Self::PoisonedPayloadQuarantined { peer, penalty } => write!(
                f,
                "ATP poisoned payload quarantined for peer {peer:?} (penalty={penalty})"
            ),
            Self::Cell(error) => write!(f, "node cell refusal: {error:?}"),
            Self::Authority(error) => write!(f, "authority refusal: {error}"),
            Self::ObjectFormatMismatch => write!(f, "ATP object format mismatch"),
            Self::RefUnavailable => write!(f, "requested reference or object unavailable"),
            Self::SnapshotMoved => write!(f, "authority snapshot moved"),
            Self::IncompleteObjectGraph { missing } => {
                write!(
                    f,
                    "reconstructed ATP closure has dangling reference {missing}"
                )
            }
            Self::Receive(error) => write!(f, "receive/admission refusal: {error}"),
            Self::Node(error) => write!(f, "node refusal: {error}"),
            Self::BundleGraph(error) => write!(f, "closure graph refusal: {error}"),
            Self::Metadata(error) => write!(f, "import metadata preflight refusal: {error}"),
            Self::Cancelled { .. } => write!(f, "ATP transfer cancelled and drained cleanly"),
        }
    }
}

impl std::error::Error for AtpTransferRefusal {}

impl AtpTransferRefusal {
    /// Other transactions were published during every check of this import.
    /// Nothing was decided: the same command with the same key can be sent
    /// again.
    #[must_use]
    pub fn is_overtaken(&self) -> bool {
        matches!(
            self,
            Self::Receive(refusal)
                if matches!(
                    &**refusal,
                    NodeReceiveTransportRefusal::Admission(error)
                        if matches!(
                            **error,
                            fgit_admission::AdmissionError::ValidationBasisMoved
                        )
                )
        )
    }
}

impl From<AtpWireError> for AtpTransferRefusal {
    fn from(error: AtpWireError) -> Self {
        Self::Wire(error)
    }
}

impl From<AtpNetError> for AtpTransferRefusal {
    fn from(error: AtpNetError) -> Self {
        Self::Network(error)
    }
}

impl From<AtpRefusal> for AtpTransferRefusal {
    fn from(error: AtpRefusal) -> Self {
        Self::Atp(error)
    }
}

impl From<CacheRefusal> for AtpTransferRefusal {
    fn from(error: CacheRefusal) -> Self {
        Self::Cache(error)
    }
}

struct NodePeerCapabilityVerifier {
    expected_repository: RepositoryId,
}

impl PeerCapabilityVerifier for NodePeerCapabilityVerifier {
    fn verify(&self, offered: &PeerCapabilities) -> Result<(), AtpRefusal> {
        if offered.repository() != self.expected_repository {
            return Err(AtpRefusal::PeerCapabilityRejected);
        }
        Ok(())
    }
}

struct NodeVerifiedObjectLookup<'a, 'b> {
    node: &'a OneNode,
    source: &'a VerifiedFabricPackSource<'b>,
    visible: &'a BTreeSet<GitOid>,
}

impl VerifiedObjectLookup for NodeVerifiedObjectLookup<'_, '_> {
    fn read_verified(&self, identity: GitOid) -> Result<Option<VerifiedObject>, AtpRefusal> {
        if !self.visible.contains(&identity) {
            return Ok(None);
        }
        let Ok((object_type, body)) = self.source.read_object(&identity) else {
            return Ok(None);
        };
        let verified = self
            .node
            .verified_stored_git_object(object_type, body)
            .map_err(|_| AtpRefusal::ExistingObjectMismatch { identity })?;
        if verified.identity() != identity {
            return Err(AtpRefusal::ExistingObjectMismatch { identity });
        }
        Ok(Some(verified))
    }
}

struct NodeAtpQuarantineSink<'a> {
    node: &'a OneNode,
    staged: Vec<VerifiedObject>,
}

impl QuarantineSink for NodeAtpQuarantineSink<'_> {
    fn stage_verified(&mut self, object: VerifiedObject) -> Result<(), AtpRefusal> {
        let native_type = native_object_type(object.envelope().object_kind())?;
        let rebuilt = self
            .node
            .verified_git_object(native_type, object.payload().to_vec())
            .map_err(|_| AtpRefusal::NativeObjectIdentityMismatch {
                identity: object.identity(),
            })?;
        if rebuilt.identity() != object.identity() {
            return Err(AtpRefusal::NativeObjectIdentityMismatch {
                identity: object.identity(),
            });
        }
        if rebuilt.envelope().payload_commitment() != object.envelope().payload_commitment() {
            return Err(AtpRefusal::PayloadCommitmentMismatch {
                identity: object.identity(),
            });
        }
        self.staged.push(rebuilt);
        Ok(())
    }
}

impl OneNode {
    /// Directory holding this node's durable non-authoritative ATP effect broker
    /// and authentic original import receipt store.
    #[must_use]
    pub fn atp_broker_dir(&self) -> PathBuf {
        self.storage_root.join("atp_broker")
    }

    /// Opens this node's durable ATP effect broker (`<storage-root>/atp_broker/`).
    pub fn open_atp_broker(&self) -> Result<PersistentTransferEffectBroker, AtpTransferRefusal> {
        PersistentTransferEffectBroker::open(self.atp_broker_dir())
            .map_err(AtpTransferRefusal::Broker)
    }

    /// Recovers any abandoned uncommitted `Reserved` ATP transfer effects left on
    /// disk after a process crash, marking them `Aborted(Cancelled)` atomically.
    pub fn recover_atp_broker(&self) -> Result<usize, AtpTransferRefusal> {
        let mut broker = self.open_atp_broker()?;
        broker
            .recover_abandoned_reservations()
            .map_err(AtpTransferRefusal::Broker)
    }

    /// Builds a deterministic peer identity for this node's repository custody.
    #[must_use]
    pub fn atp_peer_identity(&self) -> PeerIdentity {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"fgit.atp.peer.v1\0");
        preimage.extend_from_slice(self.tenant_id.as_bytes());
        preimage.extend_from_slice(self.repository_id.as_bytes());
        preimage.extend_from_slice(self.repository_incarnation_id.as_bytes());
        PeerIdentity::from_bytes(sha256_digest(&preimage))
    }

    /// Returns the number of suspect pieces quarantined by this node's trust-scoped
    /// ATP transfer cache.
    #[must_use]
    pub fn atp_cache_quarantined_count(&self) -> usize {
        self.atp_transfer_cache
            .inner
            .lock()
            .map(|cache| cache.quarantined_count())
            .unwrap_or(0)
    }

    /// Returns the current deterministic penalty recorded for `peer` at `epoch`.
    pub fn atp_cache_peer_penalty(
        &self,
        peer: PeerIdentity,
        epoch: u64,
    ) -> Result<u32, CacheRefusal> {
        let cache = self
            .atp_transfer_cache
            .inner
            .lock()
            .map_err(|_| CacheRefusal::InvalidCacheLimits)?;
        cache.peer_penalty_at(peer, CacheEpoch::new(epoch))
    }

    /// Directly verifies cross-scope isolation on this node's trust-scoped cache.
    pub fn atp_cache_probe_shareable(
        &self,
        tenant: TenantId,
        repository: RepositoryId,
        principal: PrincipalId,
        epoch: u64,
        content_identity: [u8; 32],
    ) -> Result<CacheLookup, CacheRefusal> {
        let grant = repository_cache_grant(self.tenant_id, self.repository_id, principal, epoch)?;
        let context =
            CacheAccessContext::new(principal, tenant, repository, None, CacheEpoch::new(epoch));
        let cache = self
            .atp_transfer_cache
            .inner
            .lock()
            .map_err(|_| CacheRefusal::InvalidCacheLimits)?;
        cache.read_shareable(&grant, context, content_identity)
    }

    /// Emits a bounded, SHA-256-checksummed ATP-Git inventory envelope (`FGATPI01`
    /// or compact `FGATPI02`) over the receiver's authenticated currently visible
    /// object closure.
    pub async fn atp_have_summary_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        mode: AtpInventoryMode,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<AtpInventoryOutput, AtpTransferRefusal> {
        admits_read(self.cell_state(), ReadMode::Current).map_err(AtpTransferRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| AtpTransferRefusal::Authority(Box::new(e)))?;
        if expected_head.is_some_and(|head| head != selected.basis().id()) {
            return Err(AtpTransferRefusal::SnapshotMoved);
        }
        let limits = default_atp_transfer_limits();
        let pack_limits = self.effective_atp_pack_limits();
        let exhaustion = Cell::new(None);
        let source = self.atp_fabric_source(request, &pack_limits, &exhaustion);
        let mut visible_tips: Vec<GitOid> = selected
            .snapshot()
            .refs
            .iter()
            .filter(|(name, _)| {
                !visibility.hides(name.as_bytes())
                    && !selected.snapshot().hidden_refs.hides(name.as_bytes())
            })
            .map(|(_, id)| *id)
            .collect();
        visible_tips.sort();
        visible_tips.dedup();

        let visible = crate::upload_visibility::bundle_visible_closure(
            &source,
            selected.selected_closure().closure(),
            visible_tips.iter().copied(),
            &pack_limits,
        )
        .map_err(|e| AtpTransferRefusal::BundleGraph(Box::new(e)))?;

        let mut visible_ids: Vec<GitOid> = visible.objects().iter().copied().collect();
        visible_ids.sort();
        let visible_object_count = visible_ids.len();

        let wire_bytes = match mode {
            AtpInventoryMode::ExactObjects => {
                let have = HaveSummary::exact_objects(visible_ids, limits)?;
                let envelope = WireInventoryEnvelope {
                    repository_id: self.repository_id,
                    object_format: self.object_format,
                    receiver_peer: self.atp_peer_identity(),
                    authority_head: selected.basis().id(),
                    have,
                };
                encode_inventory(&envelope)?
            }
            AtpInventoryMode::ProbabilisticBloom { bit_count } => {
                let mut bloom = BloomHaveSummary::empty(bit_count, limits)?;
                for oid in visible_ids {
                    bloom.insert(oid)?;
                }
                let envelope = WireInventoryEnvelope {
                    repository_id: self.repository_id,
                    object_format: self.object_format,
                    receiver_peer: self.atp_peer_identity(),
                    authority_head: selected.basis().id(),
                    have: HaveSummary::Probabilistic(bloom),
                };
                encode_inventory(&envelope)?
            }
            AtpInventoryMode::CompactSegment { iblt_cells } => {
                let closure_digest = compute_closure_digest(self.object_format, &visible_ids);
                let mut basis_tips = visible_tips;
                if basis_tips.len() > MAX_BASIS_TIPS {
                    basis_tips.truncate(MAX_BASIS_TIPS);
                }
                let iblt = match iblt_cells {
                    None => None,
                    Some(cells) => {
                        let mut table = IbltSummary::empty(self.object_format, cells)?;
                        for oid in &visible_ids {
                            table.insert(*oid)?;
                        }
                        Some(table)
                    }
                };
                let envelope = WireCompactInventory {
                    repository_id: self.repository_id,
                    object_format: self.object_format,
                    receiver_peer: self.atp_peer_identity(),
                    authority_head: selected.basis().id(),
                    inventory: CompactSegmentInventory {
                        basis_tips,
                        closure_digest,
                        visible_object_count: u32::try_from(visible_object_count)
                            .unwrap_or(u32::MAX),
                        iblt,
                    },
                };
                encode_compact_inventory(&envelope)?
            }
        };

        Ok(AtpInventoryOutput {
            authority_head: selected.basis().id(),
            visible_object_count,
            mode,
            wire_bytes,
        })
    }

    /// Exports an ATP-Git transfer package (`FGATPP01` or compact `FGATPP02`) from
    /// this node's authenticated visible closure with deterministic planning,
    /// live `fgit-statistics` CUSUM/e-process fallback gating, durable effect
    /// brokerage, trust-scoped caching, and bounded delta/zlib compression.
    pub async fn export_atp_transfer_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        query: AtpExportQuery,
    ) -> Result<AtpExportOutput, AtpTransferRefusal> {
        self.export_atp_transfer_controlled_in(request, visibility, query, &mut || true)
            .await
    }

    /// Controlled ATP-Git export with sticky cancellation checkpoints and
    /// `TransferActor` request -> drain -> finalize cleanup backed by
    /// `PersistentTransferEffectBroker`.
    pub async fn export_atp_transfer_controlled_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        query: AtpExportQuery,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<AtpExportOutput, AtpTransferRefusal> {
        if query.timeout.is_zero() || query.timeout > Duration::from_secs(3600) {
            return Err(AtpTransferRefusal::InvalidQuery(
                "timeout must be in (0,3600 seconds]",
            ));
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(AtpTransferRefusal::Cell)?;
        let started = Instant::now();
        let mut live = || caller_live() && started.elapsed() < query.timeout && request.is_live();

        let mut actor = TransferActor::new(TransferActorLimits::new(16, 256)?);
        let mut broker = self.open_atp_broker()?;
        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }

        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| AtpTransferRefusal::Authority(Box::new(e)))?;
        if query
            .expected_head
            .is_some_and(|head| head != selected.basis().id())
        {
            return Err(AtpTransferRefusal::SnapshotMoved);
        }

        let advertised_refs = select_visible_refs(&selected, visibility, &query.references)?;
        if advertised_refs.is_empty() {
            return Err(AtpTransferRefusal::RefUnavailable);
        }

        let source_peer = self.atp_peer_identity();
        let decoded_inventory = match &query.receiver_inventory {
            Some(inv_bytes) => {
                let decoded = decode_any_inventory(inv_bytes, query.limits)?;
                let inv_format = match &decoded {
                    WireDecodedInventory::V1(env) => env.object_format,
                    WireDecodedInventory::V2(env) => env.object_format,
                };
                if inv_format != self.object_format {
                    return Err(AtpTransferRefusal::ObjectFormatMismatch);
                }
                Some(decoded)
            }
            None => None,
        };
        let receiver_peer = match &decoded_inventory {
            Some(WireDecodedInventory::V1(env)) => env.receiver_peer,
            Some(WireDecodedInventory::V2(env)) => env.receiver_peer,
            None => PeerIdentity::from_bytes(sha256_digest(b"fgit.atp.anonymous_receiver.v1")),
        };

        // Evaluate live `fgit-statistics` CUSUM + e-process + PolicyGate BEFORE
        // admitting adaptive compact delta/compression transfer.
        let mut evaluator = AtpTelemetryEvaluator::new(1, query.adaptive.gate);
        let mut seq_counter = 0u64;
        for &ppm in &query.adaptive.regime_samples_ppm {
            seq_counter = seq_counter.saturating_add(1);
            evaluator.observe(AtpTelemetrySample {
                sequence: seq_counter,
                overhead_ppm: ppm,
                fault_observed: false,
            });
        }
        for &sample in &query.telemetry_samples {
            seq_counter = seq_counter.saturating_add(1);
            evaluator.observe(AtpTelemetrySample {
                sequence: sample.sequence.max(seq_counter),
                overhead_ppm: sample.overhead_ppm,
                fault_observed: sample.fault_observed,
            });
        }
        let pre_telemetry = evaluator.finalize();
        let controller_selection = pre_telemetry.selection;
        let controller_fallback =
            controller_evidence_fallback(self.repository_id, controller_selection);
        let allow_compression =
            controller_selection.admits_candidate() && query.adaptive.enable_compression;
        let use_compact_v2 = controller_fallback.is_none()
            && (query.prefer_compact_v2
                || matches!(decoded_inventory, Some(WireDecodedInventory::V2(_))));

        let verifier = NodePeerCapabilityVerifier {
            expected_repository: self.repository_id,
        };
        let source_caps = AuthenticatedPeerCapabilities::verify(
            PeerCapabilities::new(
                source_peer,
                self.repository_id,
                [AtpGitProfile::ConservativeInterimV1],
                true,
            ),
            &verifier,
        )?;
        let receiver_caps = AuthenticatedPeerCapabilities::verify(
            PeerCapabilities::new(
                receiver_peer,
                self.repository_id,
                [AtpGitProfile::ConservativeInterimV1],
                true,
            ),
            &verifier,
        )?;

        let input_root_bytes: [u8; 32] = *selected
            .basis()
            .id()
            .as_internal_object_id()
            .digest()
            .as_bytes()
            .try_into()
            .unwrap_or(&[0_u8; 32]);
        let input_root = fgit_atp_git::TransferInputRoot::from_bytes(input_root_bytes);

        // Single-path local receipt with real elapsed measurement (never a fake
        // synthetic 2-path race when running offline/single-node export).
        actor.begin_race()?;
        let path_race = record_single_local_path(
            &mut actor,
            &mut broker,
            source_peer,
            input_root_bytes,
            controller_fallback.is_some(),
            u64::try_from(started.elapsed().as_micros())
                .unwrap_or(1)
                .max(1),
        )?;
        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }

        let pack_limits = self.effective_atp_pack_limits();
        let exhaustion = Cell::new(None);
        let source = self.atp_fabric_source(request, &pack_limits, &exhaustion);
        let roots: Vec<GitOid> = advertised_refs.iter().map(|(_, oid)| *oid).collect();
        let mut unique_roots = roots;
        unique_roots.sort();
        unique_roots.dedup();

        let mut ids = selected_pack_ids(
            &source,
            selected.selected_closure().closure(),
            Some(&unique_roots),
            &[],
            &pack_limits,
        )
        .map_err(|e| AtpTransferRefusal::BundleGraph(Box::new(e)))?;
        ids.sort();
        ids.dedup();

        actor.begin_swarm()?;
        let encode_key = effect_key(b"export-encode", &selected.basis().id());
        actor.reserve_effect(
            &mut broker,
            TransferEffectIntent::new(
                encode_key,
                TransferEffectKind::DecodeBudget,
                TransferCapability::Repository(self.repository_id),
                input_root,
                u64::try_from(ids.len()).unwrap_or(u64::MAX),
                b"atp-export-manifest".to_vec(),
            ),
        )?;

        if use_compact_v2 {
            // Compact v2 path: basis-tip + optional 1-RTT IBLT reconciliation +
            // thin-delta / in-segment-delta + single-stream DEFLATE (`FGATPP02`).
            let step_res: Result<_, StepOutcomeError> = (|| {
                let (known_common, valid_tips) = resolve_known_common_for_compact(
                    self.object_format,
                    &source,
                    selected.selected_closure().closure(),
                    &ids,
                    decoded_inventory.as_ref(),
                    &pack_limits,
                )?;

                let mut missing_objects: Vec<(GitOid, ObjectType, Vec<u8>)> = Vec::new();
                let mut missing_oids_sorted: Vec<GitOid> = Vec::new();
                let mut total_logical_bytes = 0u64;
                let mut cache_hits = 0usize;
                let cache_principal = PrincipalId::from_bytes(*self.repository_id.as_bytes());
                let cache_grant =
                    repository_cache_grant(self.tenant_id, self.repository_id, cache_principal, 1)?;
                let cache_context = CacheAccessContext::new(
                    cache_principal,
                    self.tenant_id,
                    self.repository_id,
                    None,
                    CacheEpoch::new(1),
                );

                for &oid in &ids {
                    if !live() {
                        return Err(StepOutcomeError::Cancelled);
                    }
                    if known_common.contains(&oid) {
                        continue;
                    }
                    let (kind, body) = source
                        .read_object(&oid)
                        .map_err(|_| AtpTransferRefusal::RefUnavailable)?;
                    total_logical_bytes = total_logical_bytes
                        .checked_add(u64::try_from(body.len()).unwrap_or(u64::MAX))
                        .ok_or(AtpTransferRefusal::InvalidQuery("logical byte overflow"))?;
                    let pid = TransferPayload::new(body.clone())
                        .map_err(AtpTransferRefusal::Atp)?
                        .identity();
                    if let Ok(mut cache) = self.atp_transfer_cache.inner.lock() {
                        match cache.read_shareable(&cache_grant, cache_context, pid) {
                            Ok(CacheLookup::Hit { .. }) => {
                                cache_hits = cache_hits.saturating_add(1);
                            }
                            Ok(CacheLookup::Miss) => {
                                let _ = cache.store_shareable(
                                    &cache_grant,
                                    cache_context,
                                    source_peer,
                                    CachePieceCandidate::new(pid, body.clone()),
                                );
                            }
                            Err(_) => {}
                        }
                    }
                    missing_oids_sorted.push(oid);
                    missing_objects.push((oid, kind, body));
                }
                missing_oids_sorted.sort();

                // Gather prioritized common receiver bases (tip commit -> root tree ->
                // direct children first) for thin-delta compression!
                let common_bases = if allow_compression && !missing_objects.is_empty() {
                    collect_prioritized_common_bases(&source, &valid_tips, &known_common, &mut live)
                } else {
                    Vec::new()
                };

                let (segment_bytes, segment_compressed, compact_stats) =
                    encode_compact_delta_segment(
                        self.object_format,
                        &missing_objects,
                        &common_bases,
                        allow_compression,
                        &pack_limits,
                        &mut live,
                    )?;

                let m_digest = compact_package_digest(
                    self.repository_id,
                    self.object_format,
                    &advertised_refs,
                    &missing_oids_sorted,
                    ids.len() as u32,
                );
                Ok((
                    missing_objects,
                    total_logical_bytes,
                    cache_hits,
                    segment_bytes,
                    segment_compressed,
                    compact_stats,
                    m_digest,
                ))
            })();
            let (
                missing_objects,
                total_logical_bytes,
                cache_hits,
                segment_bytes,
                segment_compressed,
                compact_stats,
                m_digest,
            ) = match step_res {
                Ok(v) => v,
                Err(err) => {
                    return Err(settle_step_error(&mut actor, &mut broker, encode_key, err));
                }
            };
            let encode_receipt = TransferEffectReceipt::from_bytes(m_digest);
            actor.commit_effect(&mut broker, encode_key, encode_receipt)?;
            actor.acknowledge_effect(&mut broker, encode_key, encode_receipt)?;

            let compact_pkg = WireCompactTransferPackage {
                repository_id: self.repository_id,
                object_format: self.object_format,
                source_peer,
                source_head: selected.basis().id(),
                controller_fallback: controller_fallback.map(|r| r.trigger()),
                total_closure_objects: u32::try_from(ids.len()).unwrap_or(u32::MAX),
                advertised_refs: advertised_refs.clone(),
                segment_compressed,
                segment_uncompressed_len: u32::try_from(compact_stats.uncompressed_segment_bytes)
                    .map_err(|_| {
                    AtpTransferRefusal::InvalidQuery("segment len overflow")
                })?,
                segment_bytes,
            };
            let package_bytes = encode_compact_transfer_package(&compact_pkg)?;

            // Build deterministic PlanReceipt reflecting the exact missing/common split.
            let plan_entries: Vec<TransferObjectEntry> = missing_objects
                .iter()
                .map(|(oid, kind, body)| {
                    TransferObjectEntry::from_payload(*oid, fabric_object_kind(*kind), body, None)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut sorted_entries = plan_entries;
            sorted_entries.sort_by_key(TransferObjectEntry::identity);
            let entry_ids: BTreeSet<GitOid> = sorted_entries
                .iter()
                .map(TransferObjectEntry::identity)
                .collect();
            let plan_roots: Vec<GitOid> = unique_roots
                .iter()
                .copied()
                .filter(|r| entry_ids.contains(r))
                .collect();
            let plan_manifest = TransferManifest::new(
                self.repository_id,
                self.object_format,
                plan_roots,
                sorted_entries,
                query.limits,
            )?;
            let plan_have = HaveSummary::exact_objects(Vec::new(), query.limits)?;
            let plan = PlanSelector::new(query.limits).select(
                &plan_manifest,
                &source_caps,
                &receiver_caps,
                &plan_have,
            );

            // Feed real measured wire overhead into live telemetry evaluator.
            seq_counter = seq_counter.saturating_add(1);
            evaluator.observe(AtpTelemetrySample {
                sequence: seq_counter,
                overhead_ppm: wire_overhead_ppm(package_bytes.len() as u64, total_logical_bytes),
                fault_observed: false,
            });
            let telemetry_receipt = evaluator.finalize();

            actor.begin_finalization()?;
            let actor_receipt = actor.close()?;
            let receipt = AtpExportReceipt {
                source_head: selected.basis().id(),
                reference_count: advertised_refs.len(),
                manifest_object_count: ids.len(),
                payload_count: missing_objects.len(),
                compressed_payload_count: if segment_compressed {
                    missing_objects.len()
                } else {
                    0
                },
                total_logical_bytes,
                wire_bytes_len: package_bytes.len(),
                manifest_digest: m_digest,
                plan: plan.receipt().clone(),
                path_race,
                actor: actor_receipt,
                controller_selection,
                controller_fallback,
                cache_hits,
                compact_v2: true,
                compact_stats: Some(compact_stats),
                telemetry: telemetry_receipt,
            };
            return Ok(AtpExportOutput {
                package_bytes,
                receipt,
            });
        }

        // Standard v1 (`FGATPP01`) export path (backward-compatible & deterministic
        // full-closure uncompressed fallback lane).
        let v1_step: Result<_, StepOutcomeError> = (|| {
            let have_from_wire = match decoded_inventory {
                Some(WireDecodedInventory::V1(env)) => Some(env.have),
                _ => None,
            };
            let mut entries = Vec::with_capacity(ids.len());
            let mut payloads_by_content: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
            let mut total_logical_bytes = 0_u64;
            for oid in &ids {
                if !live() {
                    return Err(StepOutcomeError::Cancelled);
                }
                let (kind, body) = source
                    .read_object(oid)
                    .map_err(|_| AtpTransferRefusal::RefUnavailable)?;
                total_logical_bytes = total_logical_bytes
                    .checked_add(u64::try_from(body.len()).unwrap_or(u64::MAX))
                    .ok_or(AtpTransferRefusal::InvalidQuery("logical byte overflow"))?;
                let entry =
                    TransferObjectEntry::from_payload(*oid, fabric_object_kind(kind), &body, None)?;
                payloads_by_content
                    .entry(entry.payload_identity())
                    .or_insert(body);
                entries.push(entry);
            }
            entries.sort_by_key(TransferObjectEntry::identity);
            let manifest = TransferManifest::new(
                self.repository_id,
                self.object_format,
                unique_roots.clone(),
                entries,
                query.limits,
            )?;
            let m_digest = manifest_digest(&manifest);

            let effective_have = if controller_fallback.is_some() {
                HaveSummary::exact_objects(Vec::new(), query.limits)?
            } else {
                match have_from_wire {
                    Some(have) => have,
                    None => HaveSummary::exact_objects(Vec::new(), query.limits)?,
                }
            };

            let plan = PlanSelector::new(query.limits).select(
                &manifest,
                &source_caps,
                &receiver_caps,
                &effective_have,
            );

            let cache_principal = PrincipalId::from_bytes(*self.repository_id.as_bytes());
            let cache_grant =
                repository_cache_grant(self.tenant_id, self.repository_id, cache_principal, 1)?;
            let cache_context = CacheAccessContext::new(
                cache_principal,
                self.tenant_id,
                self.repository_id,
                None,
                CacheEpoch::new(1),
            );

            let mut wire_payloads = Vec::with_capacity(plan.payloads().len());
            let mut compressed_payload_count = 0_usize;
            let mut cache_hits = 0_usize;
            for planned in plan.payloads() {
                if !live() {
                    return Err(StepOutcomeError::Cancelled);
                }
                let pid = planned.payload_identity();
                let raw = payloads_by_content
                    .get(&pid)
                    .ok_or(AtpTransferRefusal::RefUnavailable)?;
                if let Ok(mut cache) = self.atp_transfer_cache.inner.lock() {
                    match cache.read_shareable(&cache_grant, cache_context, pid) {
                        Ok(CacheLookup::Hit { .. }) => {
                            cache_hits = cache_hits.saturating_add(1);
                        }
                        Ok(CacheLookup::Miss) => {
                            let _ = cache.store_shareable(
                                &cache_grant,
                                cache_context,
                                source_peer,
                                CachePieceCandidate::new(pid, raw.clone()),
                            );
                        }
                        Err(_) => {}
                    }
                }
                let record = compress_wire_payload(pid, raw, allow_compression)?;
                if record.compressed {
                    compressed_payload_count = compressed_payload_count.saturating_add(1);
                }
                wire_payloads.push(record);
            }
            Ok((
                total_logical_bytes,
                manifest,
                m_digest,
                plan,
                wire_payloads,
                compressed_payload_count,
                cache_hits,
            ))
        })();
        let (
            total_logical_bytes,
            manifest,
            m_digest,
            plan,
            wire_payloads,
            compressed_payload_count,
            cache_hits,
        ) = match v1_step {
            Ok(v) => v,
            Err(err) => return Err(settle_step_error(&mut actor, &mut broker, encode_key, err)),
        };

        let encode_receipt = TransferEffectReceipt::from_bytes(m_digest);
        actor.commit_effect(&mut broker, encode_key, encode_receipt)?;
        actor.acknowledge_effect(&mut broker, encode_key, encode_receipt)?;

        let manifest_entries: Vec<WireManifestEntry> = manifest
            .objects()
            .iter()
            .map(|entry| WireManifestEntry {
                identity: entry.identity(),
                object_kind: entry.object_kind(),
                logical_size: entry.logical_size(),
                payload_identity: entry.payload_identity(),
                payload_commitment: entry.payload_commitment(),
            })
            .collect();

        let package = WireTransferPackage {
            repository_id: self.repository_id,
            object_format: self.object_format,
            source_peer,
            receiver_peer,
            source_head: selected.basis().id(),
            controller_fallback: controller_fallback.map(|receipt| receipt.trigger()),
            advertised_refs,
            requested_roots: unique_roots,
            manifest_entries,
            payloads: wire_payloads,
        };
        let package_bytes = encode_transfer_package(&package)?;

        seq_counter = seq_counter.saturating_add(1);
        evaluator.observe(AtpTelemetrySample {
            sequence: seq_counter,
            overhead_ppm: wire_overhead_ppm(package_bytes.len() as u64, total_logical_bytes),
            fault_observed: false,
        });
        let telemetry_receipt = evaluator.finalize();

        actor.begin_finalization()?;
        let actor_receipt = actor.close()?;
        let receipt = AtpExportReceipt {
            source_head: selected.basis().id(),
            reference_count: package.advertised_refs.len(),
            manifest_object_count: manifest.objects().len(),
            payload_count: package.payloads.len(),
            compressed_payload_count,
            total_logical_bytes,
            wire_bytes_len: package_bytes.len(),
            manifest_digest: m_digest,
            plan: plan.receipt().clone(),
            path_race,
            actor: actor_receipt,
            controller_selection,
            controller_fallback,
            cache_hits,
            compact_v2: false,
            compact_stats: None,
            telemetry: telemetry_receipt,
        };
        Ok(AtpExportOutput {
            package_bytes,
            receipt,
        })
    }

    /// Exports an exact ATP-Git repair package containing only the payloads for
    /// `missing_oids` that belong to this node's authenticated visible closure.
    pub async fn export_atp_repair_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        missing_oids: &[GitOid],
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<AtpRepairOutput, AtpTransferRefusal> {
        admits_read(self.cell_state(), ReadMode::Current).map_err(AtpTransferRefusal::Cell)?;
        if missing_oids.is_empty() || missing_oids.len() > MAX_ATP_OBJECTS as usize {
            return Err(AtpTransferRefusal::InvalidQuery(
                "repair request must name 1..=65536 object IDs",
            ));
        }
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| AtpTransferRefusal::Authority(Box::new(e)))?;
        if expected_head.is_some_and(|head| head != selected.basis().id()) {
            return Err(AtpTransferRefusal::SnapshotMoved);
        }
        let pack_limits = self.effective_atp_pack_limits();
        let exhaustion = Cell::new(None);
        let source = self.atp_fabric_source(request, &pack_limits, &exhaustion);
        let visible = crate::upload_visibility::bundle_visible_closure(
            &source,
            selected.selected_closure().closure(),
            selected
                .snapshot()
                .refs
                .iter()
                .filter(|(name, _)| {
                    !visibility.hides(name.as_bytes())
                        && !selected.snapshot().hidden_refs.hides(name.as_bytes())
                })
                .map(|(_, id)| *id),
            &pack_limits,
        )
        .map_err(|e| AtpTransferRefusal::BundleGraph(Box::new(e)))?;

        let mut unique_payloads: BTreeMap<[u8; 32], WirePayloadRecord> = BTreeMap::new();
        for &oid in missing_oids {
            if oid.algorithm() != self.object_format {
                return Err(AtpTransferRefusal::ObjectFormatMismatch);
            }
            if !visible.objects().contains(&oid) {
                return Err(AtpTransferRefusal::RefUnavailable);
            }
            let (kind, body) = source
                .read_object(&oid)
                .map_err(|_| AtpTransferRefusal::RefUnavailable)?;
            let entry =
                TransferObjectEntry::from_payload(oid, fabric_object_kind(kind), &body, None)?;
            let pid = entry.payload_identity();
            if let std::collections::btree_map::Entry::Vacant(vacant) = unique_payloads.entry(pid) {
                let record = compress_wire_payload(pid, &body, true)?;
                vacant.insert(record);
            }
        }
        let payloads: Vec<WirePayloadRecord> = unique_payloads.into_values().collect();
        let payload_count = payloads.len();
        let package = WireRepairPackage {
            repository_id: self.repository_id,
            object_format: self.object_format,
            source_peer: self.atp_peer_identity(),
            source_head: selected.basis().id(),
            payloads,
        };
        let wire_bytes = encode_repair_package(&package)?;
        Ok(AtpRepairOutput {
            source_head: selected.basis().id(),
            payload_count,
            wire_bytes,
        })
    }

    /// Executes a complete live networked multi-endpoint ATP-Git fetch over
    /// Asupersync TCP streams:
    /// 1. Recovers any abandoned broker reservations from prior crashes;
    /// 2. Races admitted remote endpoints concurrently with real Asupersync
    ///    cancellation and drain of losing tasks/sockets to quiescence;
    /// 3. Feeds live probe, overhead, and fault telemetry into `fgit-statistics`
    ///    `Cusum` + anytime-valid `EProcess` + `PolicyGate`, automatically
    ///    switching to the deterministic non-adaptive `PackFallback` RPC when
    ///    regime drift or a policy gate alarms;
    /// 4. Sends a compact `FGATPI02` (basis-tip + optional IBLT) or `FGATPI01`
    ///    inventory, downloads the package (plus exact repair if needed), verifies
    ///    every native SHA-1/SHA-256 `GitOid` and full graph connectivity in
    ///    quarantine, stages privately, admits atomically, and persists the
    ///    authentic original receipt in `PersistentTransferEffectBroker`.
    pub async fn fetch_atp_remote_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        query: AtpRemoteFetchQuery,
    ) -> Result<AtpRemoteFetchOutcome, AtpTransferRefusal> {
        let cancel_flag = AtomicBool::new(false);
        let cancel_notify = Notify::new();
        self.fetch_atp_remote_controlled_in(request, session, query, &cancel_flag, &cancel_notify)
            .await
    }

    /// Live networked multi-endpoint ATP-Git fetch with explicit cooperative
    /// cancellation (`cancel_flag` + `cancel_notify`), `Noise_IK` AEAD transport,
    /// per-symbol Ed25519+Merkle anti-pollution failover, and optional pure-Rust
    /// Git Smart HTTP v2 fallback when every ATP path fails or is demoted.
    pub async fn fetch_atp_remote_controlled_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        query: AtpRemoteFetchQuery,
        cancel_flag: &AtomicBool,
        cancel_notify: &Notify,
    ) -> Result<AtpRemoteFetchOutcome, AtpTransferRefusal> {
        if query.transfer_timeout.is_zero() || query.transfer_timeout > Duration::from_secs(3600) {
            return Err(AtpTransferRefusal::InvalidQuery(
                "transfer timeout must be in (0,3600 seconds]",
            ));
        }
        if query.endpoints.is_empty() {
            return Err(AtpTransferRefusal::InvalidQuery(
                "at least one remote ATP endpoint is required",
            ));
        }
        // Fail closed immediately if any permitted endpoint attempts plaintext
        // over a non-loopback address, before opening sockets or running fallback.
        for ep in &query.endpoints {
            if ep.admission.is_permitted() {
                ep.security_policy
                    .validate_endpoint_ip(ep.addr.ip())
                    .map_err(|err| AtpTransferRefusal::Network(AtpNetError::Noise(err)))?;
            }
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(AtpTransferRefusal::Cell)?;

        if cancel_flag.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AtpTransferRefusal::Cancelled {
                actor: None,
                cancellation: None,
            });
        }

        let mut broker = self.open_atp_broker()?;
        let recovered_abandoned_effects = broker
            .recover_abandoned_reservations()
            .map_err(AtpTransferRefusal::Broker)?;

        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| AtpTransferRefusal::Authority(Box::new(e)))?;
        let input_root_bytes: [u8; 32] = *materialized
            .basis()
            .id()
            .as_internal_object_id()
            .digest()
            .as_bytes()
            .try_into()
            .unwrap_or(&[0_u8; 32]);

        let mut race_actor = TransferActor::new(TransferActorLimits::new(32, 256)?);
        race_actor.begin_race()?;
        let race_report = race_network_endpoints_cancelable_in(
            &self.runtime.handle(),
            &query.endpoints,
            self.repository_id,
            self.object_format,
            query.cache_epoch,
            query.probe_timeout,
            input_root_bytes,
            Some((cancel_flag, cancel_notify)),
            &mut race_actor,
            &mut broker,
        )
        .await?;
        race_actor.begin_finalization()?;
        let _ = race_actor.close()?;

        if cancel_flag.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AtpTransferRefusal::Cancelled {
                actor: None,
                cancellation: None,
            });
        }

        let mut evaluator = AtpTelemetryEvaluator::new(query.cache_epoch, query.adaptive_gate);
        let mut seq = 0u64;
        for sample in &race_report.telemetry_samples {
            seq = seq.saturating_add(1);
            evaluator.observe(AtpTelemetrySample {
                sequence: seq,
                overhead_ppm: sample.overhead_ppm,
                fault_observed: sample.fault_observed,
            });
        }
        for sample in &query.extra_telemetry_samples {
            seq = seq.saturating_add(1);
            evaluator.observe(AtpTelemetrySample {
                sequence: seq,
                overhead_ppm: sample.overhead_ppm,
                fault_observed: sample.fault_observed,
            });
        }

        let mut polluted_symbols_rejected: Vec<SymbolPollutionRejected> = Vec::new();
        let mut demoted_paths: Vec<PathId> = Vec::new();

        // Build ordered failover list: race winner first, then remaining admitted
        // endpoints sorted deterministically by (policy_rank, path_id).
        let mut candidates: Vec<AtpRemoteEndpoint> = Vec::new();
        let mut seen_path_ids: BTreeSet<u32> = BTreeSet::new();
        if let Some(winner) = race_report.winner_endpoint.clone() {
            seen_path_ids.insert(winner.path_id.get());
            candidates.push(winner);
        }
        let mut backups: Vec<AtpRemoteEndpoint> = query
            .endpoints
            .iter()
            .filter(|ep| ep.admission.is_permitted() && seen_path_ids.insert(ep.path_id.get()))
            .cloned()
            .collect();
        backups.sort_by_key(|ep| (ep.policy_rank, ep.path_id.get()));
        candidates.extend(backups);

        if race_report.winner_endpoint.is_none() {
            if let Some(AtpNetError::Noise(err @ NoiseError::NonLoopbackPlaintextRefused { .. })) =
                race_report.first_error.clone()
            {
                return Err(AtpTransferRefusal::Network(AtpNetError::Noise(err)));
            }
            for ep in &candidates {
                demoted_paths.push(ep.path_id);
            }
            if let Some(ref http_url) = query.git_http_fallback_url {
                seq = seq.saturating_add(1);
                evaluator.observe(AtpTelemetrySample {
                    sequence: seq,
                    overhead_ppm: 1_000_000,
                    fault_observed: true,
                });
                let fallback_telemetry = evaluator.finalize();
                return self
                    .complete_git_smart_http_fallback_in(SmartHttpFallbackInput {
                        request,
                        session,
                        materialized: &materialized,
                        http_url,
                        bearer_token: query.git_http_fallback_token.as_deref(),
                        query: &query,
                        race_report,
                        telemetry: fallback_telemetry,
                        polluted_symbols_rejected,
                        demoted_paths,
                        recovered_abandoned_effects,
                        cancel_flag,
                        cancel_notify,
                    })
                    .await;
            }
            return Err(AtpTransferRefusal::Network(
                race_report
                    .first_error
                    .unwrap_or_else(|| AtpNetError::ServerRefused("no usable ATP path".into())),
            ));
        }

        // Build receiver's inventory over currently visible objects.
        let inventory_output = self
            .atp_have_summary_in(
                request,
                &RefVisibility::default(),
                query.inventory_mode,
                None,
            )
            .await?;
        let inventory_wire_bytes = inventory_output.wire_bytes.len();

        let pre_verdict = evaluator.finalize();
        let mut used_pack_fallback = false;
        let mut merkle_fountain_used = false;
        let mut network_bytes_total = race_report.bytes_exchanged;
        let mut selected_ep: Option<AtpRemoteEndpoint> = None;
        let mut downloaded_package: Option<Vec<u8>> = None;
        let mut last_error: Option<AtpNetError> = None;

        for (cand_idx, cand_ep) in candidates.iter().enumerate() {
            if cancel_flag.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(AtpTransferRefusal::Cancelled {
                    actor: None,
                    cancellation: None,
                });
            }
            let security = cand_ep.security_config(self.repository_id, self.object_format);
            let peer_id = race_report
                .winner_probe
                .as_ref()
                .filter(|_| {
                    race_report
                        .winner_endpoint
                        .as_ref()
                        .is_some_and(|w| w.path_id == cand_ep.path_id)
                })
                .map_or_else(|| self.atp_peer_identity(), |p| p.peer_identity);
            let has_more_candidates = cand_idx + 1 < candidates.len();

            if let PolicySelection::Fallback(trigger) = pre_verdict.selection {
                let fb_req = AtpNetExportRequest {
                    references: query.references.clone(),
                    expected_head: None,
                    prefer_compact_v2: false,
                    allow_compression: false,
                    fallback_trigger: Some(trigger),
                    receiver_inventory: None,
                };
                match atp_rpc_pack_fallback(
                    cand_ep.addr,
                    &cand_ep.bearer_token,
                    &security,
                    &fb_req,
                    query.transfer_timeout,
                    cancel_flag,
                    cancel_notify,
                )
                .await
                {
                    Ok((bytes, metrics)) => {
                        used_pack_fallback = true;
                        network_bytes_total = network_bytes_total
                            .saturating_add(metrics.bytes_sent)
                            .saturating_add(metrics.bytes_received);
                        selected_ep = Some(cand_ep.clone());
                        downloaded_package = Some(bytes);
                        break;
                    }
                    Err(AtpNetError::Cancelled) => {
                        return Err(AtpTransferRefusal::Cancelled {
                            actor: None,
                            cancellation: None,
                        });
                    }
                    Err(err) => {
                        demoted_paths.push(cand_ep.path_id);
                        last_error = Some(err);
                        continue;
                    }
                }
            }

            let export_req = AtpNetExportRequest {
                references: query.references.clone(),
                expected_head: None,
                prefer_compact_v2: query.prefer_compact_v2,
                allow_compression: query.allow_compression,
                fallback_trigger: None,
                receiver_inventory: Some(inventory_output.wire_bytes.clone()),
            };

            if query.prefer_merkle_fountain {
                match atp_rpc_export_fountain(
                    cand_ep.addr,
                    &cand_ep.bearer_token,
                    &security,
                    peer_id,
                    cand_ep.path_id,
                    &export_req,
                    query.transfer_timeout,
                    cancel_flag,
                    cancel_notify,
                )
                .await
                {
                    Ok((bytes, metrics, rejected)) => {
                        network_bytes_total = network_bytes_total
                            .saturating_add(metrics.bytes_sent)
                            .saturating_add(metrics.bytes_received);
                        if !rejected.is_empty() {
                            polluted_symbols_rejected.extend(rejected);
                            if !demoted_paths.contains(&cand_ep.path_id) {
                                demoted_paths.push(cand_ep.path_id);
                            }
                            seq = seq.saturating_add(1);
                            evaluator.observe(AtpTelemetrySample {
                                sequence: seq,
                                overhead_ppm: 900_000,
                                fault_observed: true,
                            });
                        } else {
                            seq = seq.saturating_add(1);
                            evaluator.observe(AtpTelemetrySample {
                                sequence: seq,
                                overhead_ppm: 500_000,
                                fault_observed: false,
                            });
                        }
                        merkle_fountain_used = true;
                        selected_ep = Some(cand_ep.clone());
                        downloaded_package = Some(bytes);
                        break;
                    }
                    Err(AtpNetError::Cancelled) => {
                        return Err(AtpTransferRefusal::Cancelled {
                            actor: None,
                            cancellation: None,
                        });
                    }
                    Err(AtpNetError::SymbolPollution(events)) => {
                        polluted_symbols_rejected.extend(events.clone());
                        if !demoted_paths.contains(&cand_ep.path_id) {
                            demoted_paths.push(cand_ep.path_id);
                        }
                        seq = seq.saturating_add(1);
                        evaluator.observe(AtpTelemetrySample {
                            sequence: seq,
                            overhead_ppm: 1_000_000,
                            fault_observed: true,
                        });
                        last_error = Some(AtpNetError::SymbolPollution(events));
                        continue;
                    }
                    Err(
                        err @ (AtpNetError::Unauthorized
                        | AtpNetError::Noise(_)
                        | AtpNetError::SymbolAuth(_)),
                    ) => {
                        if !demoted_paths.contains(&cand_ep.path_id) {
                            demoted_paths.push(cand_ep.path_id);
                        }
                        seq = seq.saturating_add(1);
                        evaluator.observe(AtpTelemetrySample {
                            sequence: seq,
                            overhead_ppm: 1_000_000,
                            fault_observed: true,
                        });
                        last_error = Some(err);
                        continue;
                    }
                    Err(err) => {
                        seq = seq.saturating_add(1);
                        evaluator.observe(AtpTelemetrySample {
                            sequence: seq,
                            overhead_ppm: 980_000,
                            fault_observed: true,
                        });
                        if has_more_candidates {
                            if !demoted_paths.contains(&cand_ep.path_id) {
                                demoted_paths.push(cand_ep.path_id);
                            }
                            last_error = Some(err);
                            continue;
                        }
                        let fb_trigger = match evaluator.finalize().selection {
                            PolicySelection::Fallback(t) => t,
                            PolicySelection::Candidate => FallbackTrigger::RegimeAlarm,
                        };
                        let fb_req = AtpNetExportRequest {
                            references: query.references.clone(),
                            expected_head: None,
                            prefer_compact_v2: false,
                            allow_compression: false,
                            fallback_trigger: Some(fb_trigger),
                            receiver_inventory: None,
                        };
                        match atp_rpc_pack_fallback(
                            cand_ep.addr,
                            &cand_ep.bearer_token,
                            &security,
                            &fb_req,
                            query.transfer_timeout,
                            cancel_flag,
                            cancel_notify,
                        )
                        .await
                        {
                            Ok((bytes, metrics)) => {
                                used_pack_fallback = true;
                                network_bytes_total = network_bytes_total
                                    .saturating_add(metrics.bytes_sent)
                                    .saturating_add(metrics.bytes_received);
                                selected_ep = Some(cand_ep.clone());
                                downloaded_package = Some(bytes);
                                break;
                            }
                            Err(_) => {
                                if !demoted_paths.contains(&cand_ep.path_id) {
                                    demoted_paths.push(cand_ep.path_id);
                                }
                                last_error = Some(err);
                                continue;
                            }
                        }
                    }
                }
            } else {
                match atp_rpc_export(
                    cand_ep.addr,
                    &cand_ep.bearer_token,
                    &security,
                    &export_req,
                    query.transfer_timeout,
                    cancel_flag,
                    cancel_notify,
                )
                .await
                {
                    Ok((bytes, metrics)) => {
                        network_bytes_total = network_bytes_total
                            .saturating_add(metrics.bytes_sent)
                            .saturating_add(metrics.bytes_received);
                        seq = seq.saturating_add(1);
                        evaluator.observe(AtpTelemetrySample {
                            sequence: seq,
                            overhead_ppm: 500_000,
                            fault_observed: false,
                        });
                        selected_ep = Some(cand_ep.clone());
                        downloaded_package = Some(bytes);
                        break;
                    }
                    Err(AtpNetError::Cancelled) => {
                        return Err(AtpTransferRefusal::Cancelled {
                            actor: None,
                            cancellation: None,
                        });
                    }
                    Err(err @ (AtpNetError::Unauthorized | AtpNetError::Noise(_))) => {
                        if !demoted_paths.contains(&cand_ep.path_id) {
                            demoted_paths.push(cand_ep.path_id);
                        }
                        seq = seq.saturating_add(1);
                        evaluator.observe(AtpTelemetrySample {
                            sequence: seq,
                            overhead_ppm: 1_000_000,
                            fault_observed: true,
                        });
                        last_error = Some(err);
                        continue;
                    }
                    Err(err) => {
                        seq = seq.saturating_add(1);
                        evaluator.observe(AtpTelemetrySample {
                            sequence: seq,
                            overhead_ppm: 980_000,
                            fault_observed: true,
                        });
                        if has_more_candidates {
                            if !demoted_paths.contains(&cand_ep.path_id) {
                                demoted_paths.push(cand_ep.path_id);
                            }
                            last_error = Some(err);
                            continue;
                        }
                        let fb_trigger = match evaluator.finalize().selection {
                            PolicySelection::Fallback(t) => t,
                            PolicySelection::Candidate => FallbackTrigger::RegimeAlarm,
                        };
                        let fb_req = AtpNetExportRequest {
                            references: query.references.clone(),
                            expected_head: None,
                            prefer_compact_v2: false,
                            allow_compression: false,
                            fallback_trigger: Some(fb_trigger),
                            receiver_inventory: None,
                        };
                        match atp_rpc_pack_fallback(
                            cand_ep.addr,
                            &cand_ep.bearer_token,
                            &security,
                            &fb_req,
                            query.transfer_timeout,
                            cancel_flag,
                            cancel_notify,
                        )
                        .await
                        {
                            Ok((bytes, metrics)) => {
                                used_pack_fallback = true;
                                network_bytes_total = network_bytes_total
                                    .saturating_add(metrics.bytes_sent)
                                    .saturating_add(metrics.bytes_received);
                                selected_ep = Some(cand_ep.clone());
                                downloaded_package = Some(bytes);
                                break;
                            }
                            Err(_) => {
                                if !demoted_paths.contains(&cand_ep.path_id) {
                                    demoted_paths.push(cand_ep.path_id);
                                }
                                last_error = Some(err);
                                continue;
                            }
                        }
                    }
                }
            }
        }

        let (active_ep, package_bytes) = match (selected_ep, downloaded_package) {
            (Some(ep), Some(pkg)) => (ep, pkg),
            _ => {
                if let Some(ref http_url) = query.git_http_fallback_url {
                    let fallback_telemetry = evaluator.finalize();
                    return self
                        .complete_git_smart_http_fallback_in(SmartHttpFallbackInput {
                            request,
                            session,
                            materialized: &materialized,
                            http_url,
                            bearer_token: query.git_http_fallback_token.as_deref(),
                            query: &query,
                            race_report,
                            telemetry: fallback_telemetry,
                            polluted_symbols_rejected,
                            demoted_paths,
                            recovered_abandoned_effects,
                            cancel_flag,
                            cancel_notify,
                        })
                        .await;
                }
                let final_err = match last_error {
                    Some(err) if demoted_paths.len() <= 1 => err,
                    Some(err) => AtpNetError::AllAtpPathsFailed {
                        demoted_paths: demoted_paths.len(),
                        polluted_symbols: u64::try_from(polluted_symbols_rejected.len())
                            .unwrap_or(u64::MAX),
                        last_error: err.to_string(),
                    },
                    None => AtpNetError::AllAtpPathsFailed {
                        demoted_paths: demoted_paths.len(),
                        polluted_symbols: u64::try_from(polluted_symbols_rejected.len())
                            .unwrap_or(u64::MAX),
                        last_error: "all ATP paths failed".to_owned(),
                    },
                };
                return Err(AtpTransferRefusal::Network(final_err));
            }
        };

        let final_telemetry = evaluator.finalize();
        let active_security_policy = active_ep.security_policy;
        let package_wire_bytes = package_bytes.len();
        let decoded_peek = decode_any_transfer_package(&package_bytes, query.limits)?;
        let advertised_refs = match &decoded_peek {
            WireDecodedPackage::V1(p) => &p.advertised_refs,
            WireDecodedPackage::V2(p) => &p.advertised_refs,
        };
        let expectations = match query.expectations_override {
            Some(explicit) => explicit,
            None => advertised_refs
                .iter()
                .map(|(name, _)| {
                    (
                        name.clone(),
                        materialized.snapshot().refs.get(name).copied(),
                    )
                })
                .collect(),
        };

        let mut import_query = AtpImportQuery {
            repair_packages: Vec::new(),
            limits: query.limits,
            timeout: query.transfer_timeout,
            cache_epoch: query.cache_epoch,
            live_race: Some(race_report.clone()),
            live_telemetry: Some(final_telemetry.clone()),
        };

        let mut repair_rounds = 0u32;
        let first_attempt = self
            .import_atp_transfer_controlled_in(
                request,
                session,
                &package_bytes,
                &expectations,
                import_query.clone(),
                query.admission_limits,
                &mut || !cancel_flag.load(std::sync::atomic::Ordering::SeqCst),
            )
            .await;

        let missing_for_repair: Option<Vec<GitOid>> = match first_attempt {
            Ok(AtpImportOutcome::Committed { admission, receipt }) => {
                return Ok(AtpRemoteFetchOutcome {
                    admission,
                    receipt,
                    race_report,
                    telemetry: final_telemetry,
                    security_policy: active_security_policy,
                    merkle_fountain_used,
                    polluted_symbols_rejected,
                    demoted_paths,
                    used_pack_fallback,
                    git_http_fallback_used: false,
                    repair_rounds,
                    recovered_abandoned_effects,
                    inventory_wire_bytes,
                    package_wire_bytes,
                    total_wire_bytes: usize::try_from(network_bytes_total)
                        .unwrap_or(inventory_wire_bytes.saturating_add(package_wire_bytes)),
                });
            }
            Ok(AtpImportOutcome::RepairRequired {
                request: repair_req,
                ..
            }) => Some(repair_req.missing().to_vec()),
            Err(AtpTransferRefusal::Wire(AtpWireError::MissingThinBase(base_oid))) => {
                Some(vec![base_oid])
            }
            Err(AtpTransferRefusal::IncompleteObjectGraph { missing }) => Some(vec![missing]),
            Err(err) => return Err(err),
        };

        let missing_oids = missing_for_repair.unwrap_or_default();
        repair_rounds = 1;
        let net_repair = AtpNetRepairRequest {
            missing_oids,
            expected_head: None,
        };
        // Prefer a clean (non-demoted) endpoint for exact repair if available.
        let repair_ep = candidates
            .iter()
            .find(|ep| !demoted_paths.contains(&ep.path_id))
            .unwrap_or(&active_ep);
        let repair_security = repair_ep.security_config(self.repository_id, self.object_format);
        let (repair_bytes, metrics) = atp_rpc_repair(
            repair_ep.addr,
            &repair_ep.bearer_token,
            &repair_security,
            &net_repair,
            query.transfer_timeout,
            cancel_flag,
            cancel_notify,
        )
        .await?;
        network_bytes_total = network_bytes_total
            .saturating_add(metrics.bytes_sent)
            .saturating_add(metrics.bytes_received);
        import_query.repair_packages.push(repair_bytes);
        let (admission, receipt) = match self
            .import_atp_transfer_controlled_in(
                request,
                session,
                &package_bytes,
                &expectations,
                import_query,
                query.admission_limits,
                &mut || !cancel_flag.load(std::sync::atomic::Ordering::SeqCst),
            )
            .await?
        {
            AtpImportOutcome::Committed { admission, receipt } => (admission, receipt),
            AtpImportOutcome::RepairRequired { .. } => {
                return Err(AtpTransferRefusal::InvalidQuery(
                    "ATP closure remained incomplete after exact repair round",
                ));
            }
        };

        Ok(AtpRemoteFetchOutcome {
            admission,
            receipt,
            race_report,
            telemetry: final_telemetry,
            security_policy: active_security_policy,
            merkle_fountain_used,
            polluted_symbols_rejected,
            demoted_paths,
            used_pack_fallback,
            git_http_fallback_used: false,
            repair_rounds,
            recovered_abandoned_effects,
            inventory_wire_bytes,
            package_wire_bytes,
            total_wire_bytes: usize::try_from(network_bytes_total)
                .unwrap_or(inventory_wire_bytes.saturating_add(package_wire_bytes)),
        })
    }

    async fn complete_git_smart_http_fallback_in(
        &self,
        input: SmartHttpFallbackInput<'_>,
    ) -> Result<AtpRemoteFetchOutcome, AtpTransferRefusal> {
        let SmartHttpFallbackInput {
            request,
            session,
            materialized,
            http_url,
            bearer_token,
            query,
            race_report,
            telemetry,
            polluted_symbols_rejected,
            demoted_paths,
            recovered_abandoned_effects,
            cancel_flag,
            cancel_notify,
        } = input;
        let (advertised_refs, pack_bytes) = fetch_git_smart_http_pack_in(
            http_url,
            bearer_token,
            self.object_format,
            &query.references,
            query.transfer_timeout,
            cancel_flag,
            cancel_notify,
        )
        .await?;

        let expectations = match &query.expectations_override {
            Some(explicit) => explicit.clone(),
            None => advertised_refs
                .iter()
                .map(|(name, _)| {
                    (
                        name.clone(),
                        materialized.snapshot().refs.get(name).copied(),
                    )
                })
                .collect(),
        };
        let commands = build_exact_ref_commands(
            &advertised_refs,
            &expectations,
            self.object_format,
            &query.admission_limits,
        )?;
        let absent = match self.object_format {
            GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::ZERO),
            GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::ZERO),
        };
        let format_name = match self.object_format {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        let wire_limits = fgit_wire::WireLimits::default();
        let cap_text = format!("report-status delete-refs ofs-delta object-format={format_name}");
        let server_caps = fgit_wire::Capabilities::parse_v1(cap_text.as_bytes(), &wire_limits)
            .map_err(|_| AtpTransferRefusal::InvalidQuery("smart http fallback caps"))?;
        let wire_format = match self.object_format {
            GitHashAlgorithm::Sha1 => fgit_wire::GitObjectFormat::Sha1,
            GitHashAlgorithm::Sha256 => fgit_wire::GitObjectFormat::Sha256,
        };
        let receive_limits = fgit_wire::receive::ReceiveLimits {
            wire: wire_limits,
            ..self.git_daemon_receive_limits.clone()
        };
        let receive_ctx = fgit_wire::receive::ReceiveContext::new(
            wire_format,
            server_caps,
            receive_limits,
            fgit_wire::receive::SignedPushProfile::Refuse,
        )
        .map_err(|e| AtpTransferRefusal::Receive(Box::new(e.into())))?;

        let mut receive_input = Vec::new();
        for (idx, cmd) in commands.iter().enumerate() {
            let old = match cmd.expected_old {
                ExpectedOld::Absent => absent,
                ExpectedOld::Exactly(id) => id,
                ExpectedOld::Unspecified => absent,
            };
            let ProposedNew::Update(new) = cmd.proposed_new else {
                return Err(AtpTransferRefusal::InvalidQuery("fallback update required"));
            };
            let line = if idx == 0 {
                format!(
                    "{old} {new} {}\0report-status object-format={format_name}\n",
                    String::from_utf8_lossy(cmd.name.as_bytes())
                )
            } else {
                format!(
                    "{old} {new} {}\n",
                    String::from_utf8_lossy(cmd.name.as_bytes())
                )
            };
            let pkt_len = line.len().saturating_add(4);
            let hdr = format!("{pkt_len:04x}");
            receive_input.extend_from_slice(hdr.as_bytes());
            receive_input.extend_from_slice(line.as_bytes());
        }
        receive_input.extend_from_slice(b"0000");
        receive_input.extend_from_slice(&pack_bytes);

        let parse_limits = fgit_git_object::ParseLimits {
            tree_reference_bytes: self.object_format.digest_len(),
            ..fgit_git_object::ParseLimits::default()
        };
        let mut live_cb = || !cancel_flag.load(std::sync::atomic::Ordering::SeqCst);
        let admission = self
            .receive_loopback_pack_durable_in(
                request,
                session,
                materialized,
                receive_ctx,
                &receive_input,
                parse_limits,
                query.admission_limits,
                &mut live_cb,
            )
            .await
            .map_err(|e| AtpTransferRefusal::Receive(Box::new(e)))?;

        let mut actor = TransferActor::new(TransferActorLimits::new(32, 256)?);
        actor.begin_finalization()?;
        let actor_receipt = actor.close()?;
        let pack_digest = sha256_digest(&pack_bytes);
        let wire_len = pack_bytes.len();
        let security_policy = query
            .endpoints
            .first()
            .map_or(AtpTransportSecurityPolicy::Encrypted, |e| e.security_policy);

        let receipt = AtpImportReceipt {
            source_head: materialized.basis().id(),
            manifest_digest: pack_digest,
            reference_count: commands.len(),
            staged_oids: Vec::new(),
            reused_oids: Vec::new(),
            closure_oids: advertised_refs.iter().map(|(_, oid)| *oid).collect(),
            plan_kind: "git_smart_http_fallback".to_owned(),
            reconstruction: None,
            plan: None,
            path_race: race_report.receipt.clone(),
            winning_rtt_micros: race_report.winning_rtt_micros,
            loser_drain_micros: race_report.loser_drain_micros,
            losers_quiescent: race_report.losers_quiescent,
            actor_settled_effects: actor_receipt.settled_effects(),
            actor: actor_receipt,
            controller_fallback: Some(FallbackTrigger::RegimeAlarm),
            cache_hits: 0,
            cache_writes: 0,
            wire_bytes_len: wire_len,
            telemetry: Some(telemetry.clone()),
            telemetry_evidence_digest: Some(telemetry.evidence_digest),
            replayed_from_persisted_receipt: false,
            persisted_receipt: None,
        };

        Ok(AtpRemoteFetchOutcome {
            admission,
            receipt,
            race_report,
            telemetry,
            security_policy,
            merkle_fountain_used: false,
            polluted_symbols_rejected,
            demoted_paths,
            used_pack_fallback: true,
            git_http_fallback_used: true,
            repair_rounds: 0,
            recovered_abandoned_effects,
            inventory_wire_bytes: 0,
            package_wire_bytes: wire_len,
            total_wire_bytes: wire_len,
        })
    }

    /// Imports an ATP-Git transfer package (`FGATPP01` or compact `FGATPP02`, plus
    /// optional repair packages) into this node through quarantine reconstruction,
    /// full Git graph verification, private staging, durable receipt persistence,
    /// and atomic basis-bound admission.
    pub async fn import_atp_transfer_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        package_bytes: &[u8],
        expectations: &[(RefName, Option<GitOid>)],
        query: AtpImportQuery,
        limits: AdmissionLimits,
    ) -> Result<AtpImportOutcome, AtpTransferRefusal> {
        self.import_atp_transfer_controlled_in(
            request,
            session,
            package_bytes,
            expectations,
            query,
            limits,
            &mut || true,
        )
        .await
    }

    /// Controlled ATP-Git import with sticky cancellation checkpoints and authentic
    /// persisted-receipt replay across restarts.
    pub async fn import_atp_transfer_controlled_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        package_bytes: &[u8],
        expectations: &[(RefName, Option<GitOid>)],
        query: AtpImportQuery,
        limits: AdmissionLimits,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<AtpImportOutcome, AtpTransferRefusal> {
        if query.timeout.is_zero() || query.timeout > Duration::from_secs(3600) {
            return Err(AtpTransferRefusal::InvalidQuery(
                "timeout must be in (0,3600 seconds]",
            ));
        }
        let started = Instant::now();
        let mut live = || caller_live() && started.elapsed() < query.timeout && request.is_live();

        let mut actor = TransferActor::new(TransferActorLimits::new(32, 256)?);
        let mut broker = self.open_atp_broker()?;
        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }

        let authenticated = session.authenticated_session().ok_or_else(|| {
            AtpTransferRefusal::Receive(Box::new(NodeReceiveTransportRefusal::Unauthenticated))
        })?;

        let decoded_pkg = decode_any_transfer_package(package_bytes, query.limits)?;
        let (pkg_format, pkg_source_peer, pkg_source_head, pkg_fallback, advertised_refs) =
            match &decoded_pkg {
                WireDecodedPackage::V1(p) => (
                    p.object_format,
                    p.source_peer,
                    p.source_head,
                    p.controller_fallback,
                    p.advertised_refs.clone(),
                ),
                WireDecodedPackage::V2(p) => (
                    p.object_format,
                    p.source_peer,
                    p.source_head,
                    p.controller_fallback,
                    p.advertised_refs.clone(),
                ),
            };
        if pkg_format != self.object_format {
            return Err(AtpTransferRefusal::ObjectFormatMismatch);
        }
        if advertised_refs.is_empty() {
            return Err(AtpTransferRefusal::InvalidQuery(
                "ATP package advertises no references",
            ));
        }

        let commands =
            build_exact_ref_commands(&advertised_refs, expectations, self.object_format, &limits)?;

        // Check canonical idempotent terminal outcome FIRST so a replay after
        // committed publication returns the exact terminal decision and loads the
        // authentic persisted original receipt from `PersistentTransferEffectBroker`.
        let semantic = SemanticRequest::build(
            RECEIVE_ADMISSION_SCHEMA,
            self.object_format,
            true,
            commands.clone(),
            vec![],
            vec![],
        )
        .map_err(|_| AtpTransferRefusal::InvalidQuery("reference command set"))?;
        let attempt = SealAttempt {
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            authenticated_principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            request: semantic,
        };
        let admission_err = |error: fgit_admission::AdmissionError| {
            AtpTransferRefusal::Receive(Box::new(NodeReceiveTransportRefusal::Admission(Box::new(
                error,
            ))))
        };
        let (tx_id, _) = attempt
            .derive()
            .map_err(|error| admission_err(error.into()))?;
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|error| admission_err(error.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|error| admission_err(error.into()))?;
            actor.begin_finalization()?;
            let actor_receipt = actor.close()?;
            let persisted = broker
                .load_import_receipt(&tx_id)
                .map_err(AtpTransferRefusal::Broker)?;

            let receipt = if let Some(saved) = persisted {
                let restored_race = rebuild_persisted_path_race(
                    &saved.started_paths,
                    &saved.policy_rejected_paths,
                    saved.winning_path,
                    saved.winning_rtt_micros,
                    pkg_source_peer,
                    query.cache_epoch,
                )?;
                AtpImportReceipt {
                    source_head: saved.source_head,
                    manifest_digest: saved.manifest_digest,
                    reference_count: saved.reference_count,
                    staged_oids: saved.staged_oids.clone(),
                    reused_oids: saved.reused_oids.clone(),
                    closure_oids: saved.closure_oids.clone(),
                    plan_kind: saved.plan_kind.clone(),
                    reconstruction: None,
                    plan: None,
                    path_race: restored_race,
                    winning_rtt_micros: saved.winning_rtt_micros,
                    loser_drain_micros: saved.loser_drain_micros,
                    losers_quiescent: true,
                    actor_settled_effects: saved.actor_settled_effects,
                    actor: actor_receipt,
                    controller_fallback: saved.controller_fallback,
                    cache_hits: saved.cache_hits,
                    cache_writes: saved.cache_writes,
                    wire_bytes_len: saved.wire_bytes_len,
                    telemetry: query.live_telemetry,
                    telemetry_evidence_digest: saved.telemetry_evidence_digest,
                    replayed_from_persisted_receipt: true,
                    persisted_receipt: Some(saved),
                }
            } else {
                // Canonical authority decided tx_id without an on-disk broker receipt
                // (e.g. upgraded legacy store); return honest minimal metadata with
                // replayed_from_persisted_receipt = false (never fabricating NoopLookup).
                let fallback_race = rebuild_persisted_path_race(
                    &[1],
                    &[],
                    Some(1),
                    u64::try_from(started.elapsed().as_micros())
                        .unwrap_or(1)
                        .max(1),
                    pkg_source_peer,
                    query.cache_epoch,
                )?;
                AtpImportReceipt {
                    source_head: pkg_source_head,
                    manifest_digest: [0_u8; 32],
                    reference_count: commands.len(),
                    staged_oids: Vec::new(),
                    reused_oids: Vec::new(),
                    closure_oids: Vec::new(),
                    plan_kind: "canonical_replay_without_broker_receipt".to_owned(),
                    reconstruction: None,
                    plan: None,
                    path_race: fallback_race,
                    winning_rtt_micros: 0,
                    loser_drain_micros: 0,
                    losers_quiescent: true,
                    actor_settled_effects: actor_receipt.settled_effects(),
                    actor: actor_receipt,
                    controller_fallback: pkg_fallback,
                    cache_hits: 0,
                    cache_writes: 0,
                    wire_bytes_len: package_bytes.len(),
                    telemetry: query.live_telemetry,
                    telemetry_evidence_digest: None,
                    replayed_from_persisted_receipt: false,
                    persisted_receipt: None,
                }
            };

            return Ok(AtpImportOutcome::Committed {
                admission: AdmissionResult {
                    session: SessionMapping {
                        atomic: true,
                        tx_ids: vec![tx_id],
                    },
                    commands: vec![CommandOutcome { tx_id, terminal }; commands.len()],
                },
                receipt,
            });
        }

        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }
        self.receive_publication_admitted()
            .map_err(|e| AtpTransferRefusal::Receive(Box::new(e)))?;
        self.push_quota
            .evaluate(&authenticated.principal_id())
            .map_err(|e| AtpTransferRefusal::Receive(Box::new(e)))?;
        let mut capacity_guard = self
            .reserve_capacity_before_quarantine_in(
                request,
                authenticated,
                u64::try_from(package_bytes.len()).unwrap_or(u64::MAX),
            )
            .await
            .map_err(|e| AtpTransferRefusal::Receive(Box::new(e)))?;

        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| AtpTransferRefusal::Authority(Box::new(e)))?;
        let destinations_visible = |selected: &crate::MaterializedAdmission| {
            let hidden = &selected.snapshot().hidden_refs;
            if commands
                .iter()
                .any(|command| hidden.hides(command.name.as_bytes()))
            {
                return Err(AtpTransferRefusal::RefUnavailable);
            }
            Ok(())
        };
        destinations_visible(&materialized)?;

        let input_root_bytes: [u8; 32] = *materialized
            .basis()
            .id()
            .as_internal_object_id()
            .digest()
            .as_bytes()
            .try_into()
            .unwrap_or(&[0_u8; 32]);
        let input_root = fgit_atp_git::TransferInputRoot::from_bytes(input_root_bytes);

        actor.begin_race()?;
        let (path_race, winning_rtt_micros, loser_drain_micros, losers_quiescent) =
            if let Some(ref live_race) = query.live_race {
                (
                    live_race.receipt.clone(),
                    live_race.winning_rtt_micros,
                    live_race.loser_drain_micros,
                    live_race.losers_quiescent,
                )
            } else {
                let elapsed_us = u64::try_from(started.elapsed().as_micros())
                    .unwrap_or(1)
                    .max(1);
                let single = record_single_local_path(
                    &mut actor,
                    &mut broker,
                    pkg_source_peer,
                    input_root_bytes,
                    pkg_fallback.is_some(),
                    elapsed_us,
                )?;
                (single, elapsed_us, 0, true)
            };
        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }

        // Compute receiver's authenticated visible object closure at this basis.
        let pack_limits = self.effective_atp_pack_limits();
        let exhaustion = Cell::new(None);
        let source = self.atp_fabric_source(request, &pack_limits, &exhaustion);
        let visible_at = |selected: &crate::MaterializedAdmission| {
            let visible = crate::upload_visibility::bundle_visible_closure(
                &source,
                selected.selected_closure().closure(),
                selected
                    .snapshot()
                    .refs
                    .iter()
                    .filter(|(name, _)| !selected.snapshot().hidden_refs.hides(name.as_bytes()))
                    .map(|(_, id)| *id),
                &pack_limits,
            )
            .map_err(|e| AtpTransferRefusal::BundleGraph(Box::new(e)))?;
            let root = permitted_object_closure_root(&visible)
                .map_err(|_| AtpTransferRefusal::InvalidQuery("receiver visible closure root"))?;
            Ok::<_, AtpTransferRefusal>((visible, root))
        };
        let (visible, reused_closure_root) = visible_at(&materialized)?;

        let cache_grant = repository_cache_grant(
            self.tenant_id,
            self.repository_id,
            authenticated.principal_id(),
            query.cache_epoch,
        )?;
        let cache_context = CacheAccessContext::new(
            authenticated.principal_id(),
            self.tenant_id,
            self.repository_id,
            None,
            CacheEpoch::new(query.cache_epoch),
        );

        let mut cache_hits = 0usize;
        let mut cache_writes = 0usize;
        let mut total_wire_bytes = package_bytes.len();
        let m_digest: [u8; 32];
        let mut staged_verified_objects: Vec<VerifiedObject> = Vec::new();
        let staged_oids: Vec<GitOid>;
        let reused_oids: Vec<GitOid>;
        let closure_oids: Vec<GitOid>;
        let plan_kind_str: String;
        let plan_receipt_opt: Option<PlanReceipt>;
        let recon_receipt_opt: Option<ReconstructionReceipt>;

        match decoded_pkg {
            WireDecodedPackage::V2(compact_pkg) => {
                actor.begin_swarm()?;
                let decode_key = effect_key(b"import-decode-v2", &materialized.basis().id());
                actor.reserve_effect(
                    &mut broker,
                    TransferEffectIntent::new(
                        decode_key,
                        TransferEffectKind::DecodeBudget,
                        TransferCapability::Peer(compact_pkg.source_peer),
                        input_root,
                        u64::from(compact_pkg.total_closure_objects),
                        b"atp-import-decode-v2".to_vec(),
                    ),
                )?;

                // Decode any exact repair records into a lookup map for missing thin bases,
                // guaranteeing `decode_key` is aborted on ANY error before commit.
                let v2_decode_step: Result<_, StepOutcomeError> = (|| {
                    let mut repair_payloads_by_oid: BTreeMap<GitOid, (ObjectType, Vec<u8>)> =
                        BTreeMap::new();
                    for repair_bytes in &query.repair_packages {
                        total_wire_bytes = total_wire_bytes.saturating_add(repair_bytes.len());
                        let repair = decode_repair_package(repair_bytes, query.limits)?;
                        if repair.object_format != self.object_format {
                            return Err(AtpTransferRefusal::ObjectFormatMismatch.into());
                        }
                        for record in repair.payloads {
                            let raw =
                                decode_wire_payload(&record, query.limits.max_payload_bytes())?;
                            for kind in [
                                ObjectType::Commit,
                                ObjectType::Tree,
                                ObjectType::Blob,
                                ObjectType::Tag,
                            ] {
                                let oid = fgit_crypto::screened_git_object_id(
                                    self.object_format,
                                    match kind {
                                        ObjectType::Commit => fgit_crypto::GitObjectKind::Commit,
                                        ObjectType::Tree => fgit_crypto::GitObjectKind::Tree,
                                        ObjectType::Blob => fgit_crypto::GitObjectKind::Blob,
                                        ObjectType::Tag => fgit_crypto::GitObjectKind::Tag,
                                    },
                                    &raw,
                                )
                                .map_err(|_| {
                                    AtpTransferRefusal::InvalidQuery(
                                        "SHA-1 collision detected in ATP repair payload",
                                    )
                                })?;
                                repair_payloads_by_oid.insert(oid, (kind, raw.clone()));
                            }
                        }
                    }

                    let decoded_objects = decode_compact_delta_segment(
                        self.object_format,
                        compact_pkg.segment_compressed,
                        usize::try_from(compact_pkg.segment_uncompressed_len)
                            .map_err(|_| AtpTransferRefusal::InvalidQuery("segment len"))?,
                        &compact_pkg.segment_bytes,
                        &pack_limits,
                        |base_oid| {
                            if visible.objects().contains(&base_oid) {
                                source.read_object(&base_oid).ok()
                            } else {
                                repair_payloads_by_oid.get(&base_oid).cloned()
                            }
                        },
                        &mut live,
                    )?;

                    // Verify every reconstructed object via TrustScopedTransferCache +
                    // native SHA-1/SHA-256 GitOid & ObjectEnvelope verification.
                    let mut reconstructed_by_oid: BTreeMap<GitOid, (ObjectType, VerifiedObject)> =
                        BTreeMap::new();
                    let mut reconstructed_oids_sorted = Vec::with_capacity(decoded_objects.len());
                    for (oid, obj_type, body) in decoded_objects {
                        if !live() {
                            return Err(StepOutcomeError::Cancelled);
                        }
                        let pid = TransferPayload::new(body.clone())
                            .map_err(AtpTransferRefusal::Atp)?
                            .identity();
                        {
                            let mut cache = self.atp_transfer_cache.inner.lock().map_err(|_| {
                                AtpTransferRefusal::InvalidQuery("cache lock poisoned")
                            })?;
                            match cache.read_shareable(&cache_grant, cache_context, pid)? {
                                CacheLookup::Hit { payload, .. }
                                    if payload.bytes() == body.as_slice() =>
                                {
                                    cache_hits = cache_hits.saturating_add(1);
                                }
                                CacheLookup::Hit { .. } | CacheLookup::Miss => {
                                    match cache.store_shareable(
                                        &cache_grant,
                                        cache_context,
                                        compact_pkg.source_peer,
                                        CachePieceCandidate::new(pid, body.clone()),
                                    ) {
                                        Ok(CacheWriteReceipt::Stored { .. }) => {
                                            cache_writes = cache_writes.saturating_add(1);
                                        }
                                        Ok(CacheWriteReceipt::Quarantined { penalty, .. }) => {
                                            return Err(
                                                AtpTransferRefusal::PoisonedPayloadQuarantined {
                                                    peer: compact_pkg.source_peer,
                                                    penalty,
                                                }
                                                .into(),
                                            );
                                        }
                                        Err(CacheRefusal::CandidateTooLarge { .. }) => {}
                                        Err(other) => {
                                            return Err(AtpTransferRefusal::Cache(other).into());
                                        }
                                    }
                                }
                            }
                        }
                        let verified = self.verified_git_object(obj_type, body).map_err(|_| {
                            AtpTransferRefusal::Atp(AtpRefusal::NativeObjectIdentityMismatch {
                                identity: oid,
                            })
                        })?;
                        if verified.identity() != oid {
                            return Err(AtpTransferRefusal::Atp(
                                AtpRefusal::NativeObjectIdentityMismatch { identity: oid },
                            )
                            .into());
                        }
                        reconstructed_oids_sorted.push(oid);
                        reconstructed_by_oid.insert(oid, (obj_type, verified));
                    }
                    reconstructed_oids_sorted.sort();

                    let digest = compact_package_digest(
                        compact_pkg.repository_id,
                        compact_pkg.object_format,
                        &compact_pkg.advertised_refs,
                        &reconstructed_oids_sorted,
                        compact_pkg.total_closure_objects,
                    );
                    Ok((repair_payloads_by_oid, reconstructed_by_oid, digest))
                })();
                let (mut repair_payloads_by_oid, mut reconstructed_by_oid, computed_digest) =
                    match v2_decode_step {
                        Ok(v) => v,
                        Err(err) => {
                            return Err(settle_step_error(
                                &mut actor,
                                &mut broker,
                                decode_key,
                                err,
                            ));
                        }
                    };
                m_digest = computed_digest;
                let decode_receipt = TransferEffectReceipt::from_bytes(m_digest);
                actor.commit_effect(&mut broker, decode_key, decode_receipt)?;
                actor.acknowledge_effect(&mut broker, decode_key, decode_receipt)?;

                // Walk complete native Git object graph starting from advertised_refs.
                // Every reachable object must exist in `reconstructed_by_oid` or
                // receiver's authenticated `visible.objects()`.
                let mut visited: BTreeSet<GitOid> = BTreeSet::new();
                let mut queue: VecDeque<GitOid> = VecDeque::new();
                for (_, target) in &compact_pkg.advertised_refs {
                    if visited.insert(*target) {
                        queue.push_back(*target);
                    }
                }
                let mut reused_set = BTreeSet::new();
                let mut staged_set = BTreeSet::new();
                while let Some(oid) = queue.pop_front() {
                    if !live() {
                        return Err(cancel_actor(&mut actor, &mut broker));
                    }
                    let (kind, body_vec): (ObjectType, Vec<u8>) =
                        if let Some((kind, verified)) = reconstructed_by_oid.get(&oid) {
                            if visible.objects().contains(&oid) {
                                reused_set.insert(oid);
                            } else {
                                staged_set.insert(oid);
                            }
                            (*kind, verified.payload().to_vec())
                        } else if visible.objects().contains(&oid) {
                            reused_set.insert(oid);
                            // Already in receiver's authenticated visible closure;
                            // every ancestor of a visible object is already verified
                            // and present in receiver's closure, so we do NOT need to
                            // re-walk the entire historical graph!
                            continue;
                        } else if let Some((kind, raw)) = repair_payloads_by_oid.remove(&oid) {
                            let verified =
                                self.verified_git_object(kind, raw.clone()).map_err(|_| {
                                    AtpTransferRefusal::Atp(
                                        AtpRefusal::NativeObjectIdentityMismatch { identity: oid },
                                    )
                                })?;
                            if verified.identity() != oid {
                                return Err(AtpTransferRefusal::Atp(
                                    AtpRefusal::NativeObjectIdentityMismatch { identity: oid },
                                ));
                            }
                            staged_set.insert(oid);
                            reconstructed_by_oid.insert(oid, (kind, verified));
                            (kind, raw)
                        } else {
                            return Err(AtpTransferRefusal::IncompleteObjectGraph { missing: oid });
                        };
                    let referenced =
                        source.references_from_body(kind, &body_vec).map_err(|_| {
                            AtpTransferRefusal::InvalidQuery("corrupt Git object structure")
                        })?;
                    for child in referenced {
                        if visited.insert(child) {
                            queue.push_back(child);
                        }
                    }
                }
                // Refuse any unreferenced stray objects smuggled in segment_bytes.
                for oid in reconstructed_by_oid.keys() {
                    if !visited.contains(oid) {
                        return Err(AtpTransferRefusal::InvalidQuery(
                            "unreferenced object in compact ATP segment",
                        ));
                    }
                }

                for oid in &staged_set {
                    if let Some((_, verified)) = reconstructed_by_oid.remove(oid) {
                        staged_verified_objects.push(verified);
                    }
                }
                staged_oids = staged_set.into_iter().collect();
                reused_oids = reused_set.into_iter().collect();
                closure_oids = visited.into_iter().collect();
                plan_kind_str = if staged_oids.is_empty() {
                    "already_in_sync".to_owned()
                } else {
                    "compact_delta_segment".to_owned()
                };
                plan_receipt_opt = None;
                recon_receipt_opt = None;
            }
            WireDecodedPackage::V1(package) => {
                let manifest = manifest_from_wire(&package, query.limits)?;
                m_digest = manifest_digest(&manifest);

                let mut all_wire_records: BTreeMap<[u8; 32], WirePayloadRecord> = BTreeMap::new();
                for record in &package.payloads {
                    if all_wire_records
                        .insert(record.payload_identity, record.clone())
                        .is_some()
                    {
                        return Err(AtpTransferRefusal::Atp(AtpRefusal::DuplicatePayload));
                    }
                }
                for repair_bytes in &query.repair_packages {
                    if !live() {
                        return Err(cancel_actor(&mut actor, &mut broker));
                    }
                    total_wire_bytes = total_wire_bytes.saturating_add(repair_bytes.len());
                    let repair = decode_repair_package(repair_bytes, query.limits)?;
                    if repair.object_format != self.object_format {
                        return Err(AtpTransferRefusal::ObjectFormatMismatch);
                    }
                    for record in repair.payloads {
                        all_wire_records
                            .entry(record.payload_identity)
                            .or_insert(record);
                    }
                }

                let verifier = NodePeerCapabilityVerifier {
                    expected_repository: package.repository_id,
                };
                let source_caps = AuthenticatedPeerCapabilities::verify(
                    PeerCapabilities::new(
                        package.source_peer,
                        package.repository_id,
                        [AtpGitProfile::ConservativeInterimV1],
                        true,
                    ),
                    &verifier,
                )?;
                let receiver_caps = AuthenticatedPeerCapabilities::verify(
                    PeerCapabilities::new(
                        self.atp_peer_identity(),
                        package.repository_id,
                        [AtpGitProfile::ConservativeInterimV1],
                        true,
                    ),
                    &verifier,
                )?;
                let receiver_have = HaveSummary::exact_objects(
                    visible.objects().iter().copied().collect(),
                    query.limits,
                )?;
                let plan = PlanSelector::new(query.limits).select(
                    &manifest,
                    &source_caps,
                    &receiver_caps,
                    &receiver_have,
                );

                actor.begin_swarm()?;
                let decode_key = effect_key(b"import-decode", &materialized.basis().id());
                actor.reserve_effect(
                    &mut broker,
                    TransferEffectIntent::new(
                        decode_key,
                        TransferEffectKind::DecodeBudget,
                        TransferCapability::Peer(package.source_peer),
                        input_root,
                        u64::try_from(all_wire_records.len()).unwrap_or(u64::MAX),
                        b"atp-import-decode".to_vec(),
                    ),
                )?;

                let v1_decode_step: Result<Vec<TransferPayload>, StepOutcomeError> = (|| {
                    let mut transfer_payloads = Vec::with_capacity(all_wire_records.len());
                    for (claimed_identity, record) in &all_wire_records {
                        if !live() {
                            return Err(StepOutcomeError::Cancelled);
                        }
                        let raw = decode_wire_payload(record, query.limits.max_payload_bytes())?;
                        {
                            let mut cache = self.atp_transfer_cache.inner.lock().map_err(|_| {
                                AtpTransferRefusal::InvalidQuery("cache lock poisoned")
                            })?;
                            match cache.read_shareable(
                                &cache_grant,
                                cache_context,
                                *claimed_identity,
                            )? {
                                CacheLookup::Hit { payload, .. }
                                    if payload.bytes() == raw.as_slice() =>
                                {
                                    cache_hits = cache_hits.saturating_add(1);
                                }
                                CacheLookup::Hit { .. } | CacheLookup::Miss => {
                                    match cache.store_shareable(
                                        &cache_grant,
                                        cache_context,
                                        package.source_peer,
                                        CachePieceCandidate::new(*claimed_identity, raw.clone()),
                                    ) {
                                        Ok(CacheWriteReceipt::Stored { .. }) => {
                                            cache_writes = cache_writes.saturating_add(1);
                                        }
                                        Ok(CacheWriteReceipt::Quarantined { penalty, .. }) => {
                                            return Err(
                                                AtpTransferRefusal::PoisonedPayloadQuarantined {
                                                    peer: package.source_peer,
                                                    penalty,
                                                }
                                                .into(),
                                            );
                                        }
                                        Err(CacheRefusal::CandidateTooLarge { .. }) => {}
                                        Err(other) => {
                                            return Err(AtpTransferRefusal::Cache(other).into());
                                        }
                                    }
                                }
                            }
                        }
                        transfer_payloads.push(TransferPayload::new(raw)?);
                    }
                    Ok(transfer_payloads)
                })(
                );
                let transfer_payloads = match v1_decode_step {
                    Ok(v) => v,
                    Err(err) => {
                        return Err(settle_step_error(&mut actor, &mut broker, decode_key, err));
                    }
                };

                let decode_receipt = TransferEffectReceipt::from_bytes(m_digest);
                actor.commit_effect(&mut broker, decode_key, decode_receipt)?;
                actor.acknowledge_effect(&mut broker, decode_key, decode_receipt)?;

                if !live() {
                    return Err(cancel_actor(&mut actor, &mut broker));
                }

                let pipeline = ReconstructionPipeline::new(
                    self.namespace.clone(),
                    self.segment_limits.clone(),
                    query.limits,
                )?;
                let lookup = NodeVerifiedObjectLookup {
                    node: self,
                    source: &source,
                    visible: visible.objects(),
                };
                let mut quarantine_sink = NodeAtpQuarantineSink {
                    node: self,
                    staged: Vec::new(),
                };

                let outcome = pipeline.reconstruct(
                    &manifest,
                    &plan,
                    transfer_payloads,
                    &lookup,
                    &mut quarantine_sink,
                )?;
                let recon_receipt = match outcome {
                    ReconstructionOutcome::Repair(repair_request) => {
                        actor.begin_finalization()?;
                        let actor_receipt = actor.close()?;
                        return Ok(AtpImportOutcome::RepairRequired {
                            request: repair_request,
                            actor: actor_receipt,
                        });
                    }
                    ReconstructionOutcome::Complete(receipt) => receipt,
                };

                if !live() {
                    return Err(cancel_actor(&mut actor, &mut broker));
                }

                let full_closure_set: BTreeSet<GitOid> =
                    recon_receipt.closure().iter().copied().collect();
                for (_, target) in &package.advertised_refs {
                    if !full_closure_set.contains(target) {
                        return Err(AtpTransferRefusal::IncompleteObjectGraph { missing: *target });
                    }
                }
                let staged_by_id: BTreeMap<GitOid, &VerifiedObject> = quarantine_sink
                    .staged
                    .iter()
                    .map(|object| (object.identity(), object))
                    .collect();
                for &oid in recon_receipt.closure() {
                    if !live() {
                        return Err(cancel_actor(&mut actor, &mut broker));
                    }
                    let (kind, body) = if let Some(staged_obj) = staged_by_id.get(&oid) {
                        let kind = native_object_type(staged_obj.envelope().object_kind())?;
                        (kind, staged_obj.payload().to_vec())
                    } else {
                        source.read_object(&oid).map_err(|_| {
                            AtpTransferRefusal::IncompleteObjectGraph { missing: oid }
                        })?
                    };
                    let referenced = source.references_from_body(kind, &body).map_err(|_| {
                        AtpTransferRefusal::InvalidQuery("corrupt Git object structure")
                    })?;
                    for child in referenced {
                        if !full_closure_set.contains(&child) && !visible.objects().contains(&child)
                        {
                            return Err(AtpTransferRefusal::IncompleteObjectGraph {
                                missing: child,
                            });
                        }
                    }
                }

                staged_oids = recon_receipt.staged().to_vec();
                reused_oids = recon_receipt.reused_verified().to_vec();
                closure_oids = recon_receipt.closure().to_vec();
                plan_kind_str = plan_kind_to_str(plan.receipt().plan_kind()).to_owned();
                staged_verified_objects = quarantine_sink.staged;
                plan_receipt_opt = Some(plan.receipt().clone());
                recon_receipt_opt = Some(recon_receipt);
            }
        }

        // Preflight canonical metadata budget before staging.
        let mut ref_map = BTreeMap::new();
        for (name, target) in &advertised_refs {
            ref_map.insert(name.clone(), *target);
        }
        let mut combined_closure: BTreeSet<GitOid> = closure_oids.iter().copied().collect();
        for &reused in &reused_oids {
            combined_closure.insert(reused);
        }
        crate::loose_import::preflight_import_metadata(
            self.object_format,
            combined_closure.len(),
            &fgit_admission::CanonicalRefState::new(ref_map),
            self.authority.limits().body_bytes,
            &mut live,
        )
        .map_err(|e| AtpTransferRefusal::Metadata(Box::new(e)))?;

        // Reserve ManifestCompletion obligation before private staging + atomic admission.
        let stage_key = effect_key(b"import-stage-admit", &materialized.basis().id());
        actor.reserve_effect(
            &mut broker,
            TransferEffectIntent::new(
                stage_key,
                TransferEffectKind::ManifestCompletion,
                TransferCapability::Repository(self.repository_id),
                input_root,
                u64::try_from(staged_verified_objects.len()).unwrap_or(u64::MAX),
                b"atp-stage-and-admit".to_vec(),
            ),
        )?;

        let stage_admit_step: Result<(AdmissionResult, u64), StepOutcomeError> = async {
            if !live() {
                return Err(StepOutcomeError::Cancelled);
            }

            // Stage newly reconstructed objects privately into ReceiveStaging in
            // bounded batches of <= 1024 objects.
            let staging = ReceiveStaging::default();
            staged_verified_objects.sort_by_key(VerifiedObject::identity);
            for chunk in staged_verified_objects.chunks(1024) {
                if !live() {
                    drop(staging);
                    return Err(StepOutcomeError::Cancelled);
                }
                staging
                    .stage(self, chunk, &mut live)
                    .map_err(|e| AtpTransferRefusal::Node(Box::new(e)))?;
            }

            let staged_delta_bytes = staging.staged_physical_bytes();
            if let Some(guard) = capacity_guard.as_mut() {
                guard
                    .refine_after_quarantine(staged_delta_bytes)
                    .map_err(Self::map_capacity_error)
                    .map_err(|e| AtpTransferRefusal::Receive(Box::new(e)))?;
            }

            if !live() {
                drop(staging);
                return Err(StepOutcomeError::Cancelled);
            }

            let closure = PermittedObjectClosure::new(combined_closure);
            let object_closure_root = permitted_object_closure_root(&closure)
                .map_err(|_| AtpTransferRefusal::InvalidQuery("canonical object closure"))?;
            let absent = match self.object_format {
                GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::ZERO),
                GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::ZERO),
            };
            let updates = commands
                .iter()
                .map(|command| {
                    let ProposedNew::Update(new) = command.proposed_new else {
                        return Err(AtpTransferRefusal::InvalidQuery("ATP update required"));
                    };
                    let old = match command.expected_old {
                        ExpectedOld::Absent => absent,
                        ExpectedOld::Exactly(old) => old,
                        ExpectedOld::Unspecified => {
                            return Err(AtpTransferRefusal::InvalidQuery("exact lease required"));
                        }
                    };
                    Ok(SourceRefUpdate {
                        old,
                        new,
                        ref_name: command.name.as_bytes().to_vec(),
                    })
                })
                .collect::<Result<Vec<_>, AtpTransferRefusal>>()?;

            let object_count = u32::try_from(closure.objects().len())
                .map_err(|_| AtpTransferRefusal::InvalidQuery("object count overflow"))?;
            let reused_objects = u32::try_from(reused_oids.len())
                .map_err(|_| AtpTransferRefusal::InvalidQuery("reused count overflow"))?;
            let staged_objects = u32::try_from(staged_oids.len())
                .map_err(|_| AtpTransferRefusal::InvalidQuery("staged count overflow"))?;

            let context = AdmissionContext {
                head_key: self.head_key.clone(),
                tenant_id: self.tenant_id,
                repository_id: self.repository_id,
                principal_id: authenticated.principal_id(),
                idempotency_key: authenticated.client_idempotency_key().clone(),
                object_format: self.object_format,
            };
            let projection = self
                .durable_admission_projection_publishing(&context, Some(&staging))
                .map_err(admission_err)?
                .with_authentication(authenticated.authentication());

            // Section 5.2 of the normative contract: an import that lost the
            // race for the head is checked again at the newer one, and never
            // refused for having lost (frankengit-dbez4).
            let mut basis = materialized.basis().clone();
            let mut reused_closure_root = reused_closure_root;
            let mut rounds = 1..limits.max_cas_replans;
            let admission = loop {
                let source_receipt = SourceImportReceipt {
                    object_format: self.object_format,
                    object_count,
                    delete_only: false,
                    origin: SourceImportOrigin::AtpGitTransfer {
                        manifest_digest: m_digest,
                        reused_objects,
                        staged_objects,
                        reused_closure_root,
                    },
                };
                let validated = validate_source_import_at_basis(
                    &updates,
                    &source_receipt,
                    ValidatedClosure {
                        object_closure_root,
                        objects: closure.objects().clone(),
                    },
                    &basis,
                )
                .map_err(|_| AtpTransferRefusal::InvalidQuery("basis-bound ATP closure"))?
                .returning_a_moved_basis();
                if !live() {
                    return Err(StepOutcomeError::Cancelled);
                }
                #[cfg(test)]
                crate::tests::rival_publication::publish_next(self).await;
                let overtaken = match Box::pin(admit_basis_bound_source_import_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    &validated,
                    limits,
                    &projection,
                ))
                .await
                .map_err(admission_err)
                {
                    Err(error) if error.is_overtaken() => error,
                    settled => break settled?,
                };
                if rounds.next().is_none() {
                    return Err(overtaken.into());
                }
                // Without the newer head the last answer stands: nothing was
                // decided, and sending the same package again is safe.
                let Ok(newer) = self.materialize_admission_in(request).await else {
                    return Err(overtaken.into());
                };
                destinations_visible(&newer)?;
                // The import may borrow what the receiver showed at the first
                // head. If some of that is no longer visible, only a new
                // reconstruction can say whether it was needed.
                let (still_visible, root) = visible_at(&newer)?;
                if !visible.objects().is_subset(still_visible.objects()) {
                    return Err(overtaken.into());
                }
                basis = newer.basis().clone();
                reused_closure_root = root;
            };
            Ok((admission, staged_delta_bytes))
        }
        .await;
        let (admission, staged_delta_bytes) = match stage_admit_step {
            Ok(v) => v,
            Err(err) => return Err(settle_step_error(&mut actor, &mut broker, stage_key, err)),
        };
        self.settle_object_and_forge_capacity_guard_in(
            request,
            capacity_guard,
            Self::first_committed_rcr_id(&admission),
            staged_delta_bytes,
            0,
        )
        .await;

        let commit_receipt = TransferEffectReceipt::from_bytes(m_digest);
        actor.commit_effect(&mut broker, stage_key, commit_receipt)?;
        actor.acknowledge_effect(&mut broker, stage_key, commit_receipt)?;
        actor.begin_finalization()?;
        let actor_receipt = actor.close()?;

        let telemetry_evidence_digest = query.live_telemetry.as_ref().map(|t| t.evidence_digest);
        let persisted = PersistedAtpImportReceipt {
            tx_id,
            object_format: self.object_format,
            source_head: pkg_source_head,
            manifest_digest: m_digest,
            reference_count: commands.len(),
            staged_oids: staged_oids.clone(),
            reused_oids: reused_oids.clone(),
            closure_oids: closure_oids.clone(),
            plan_kind: plan_kind_str.clone(),
            started_paths: path_race.started().iter().map(|p| p.get()).collect(),
            policy_rejected_paths: path_race
                .policy_rejected()
                .iter()
                .map(|p| p.get())
                .collect(),
            winning_path: path_race.winner().map(PathId::get),
            drained_loser_paths: path_race.drained_losers().iter().map(|p| p.get()).collect(),
            winning_rtt_micros,
            loser_drain_micros,
            actor_settled_effects: actor_receipt.settled_effects(),
            controller_fallback: pkg_fallback,
            cache_hits,
            cache_writes,
            wire_bytes_len: total_wire_bytes,
            telemetry_evidence_digest,
        };
        broker
            .record_import_receipt(&persisted)
            .map_err(AtpTransferRefusal::Broker)?;

        Ok(AtpImportOutcome::Committed {
            admission,
            receipt: AtpImportReceipt {
                source_head: pkg_source_head,
                manifest_digest: m_digest,
                reference_count: commands.len(),
                staged_oids,
                reused_oids,
                closure_oids,
                plan_kind: plan_kind_str,
                reconstruction: recon_receipt_opt,
                plan: plan_receipt_opt,
                path_race,
                winning_rtt_micros,
                loser_drain_micros,
                losers_quiescent,
                actor_settled_effects: actor_receipt.settled_effects(),
                actor: actor_receipt,
                controller_fallback: pkg_fallback,
                cache_hits,
                cache_writes,
                wire_bytes_len: total_wire_bytes,
                telemetry: query.live_telemetry,
                telemetry_evidence_digest,
                replayed_from_persisted_receipt: false,
                persisted_receipt: Some(persisted),
            },
        })
    }

    fn effective_atp_pack_limits(&self) -> fgit_pack::PackLimits {
        let mut pack_limits = self.selected_pack_limits.clone();
        pack_limits.max_object_bytes = pack_limits
            .max_object_bytes
            .min(usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX));
        pack_limits
    }

    fn atp_fabric_source<'a>(
        &'a self,
        request: &'a NodeRequestContext,
        pack_limits: &fgit_pack::PackLimits,
        exhaustion: &'a Cell<Option<crate::Exhaustion>>,
    ) -> VerifiedFabricPackSource<'a> {
        VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes: pack_limits.max_object_bytes,
            database_context: request.authority(),
            database_exhaustion: exhaustion,
            session_is_live: None,
        }
    }
}

/// Computes the exact set of sender objects known to exist on the receiver for
/// compact v2 (`FGATPP02`) export using basis-tip ancestor subtraction + optional
/// 1-RTT IBLT peeling.
fn resolve_known_common_for_compact(
    format: GitHashAlgorithm,
    source: &VerifiedFabricPackSource<'_>,
    closure: &PermittedObjectClosure,
    sender_ids: &[GitOid],
    decoded_inventory: Option<&WireDecodedInventory>,
    pack_limits: &fgit_pack::PackLimits,
) -> Result<(BTreeSet<GitOid>, Vec<GitOid>), AtpTransferRefusal> {
    let mut known_common = BTreeSet::new();
    let mut valid_tips = Vec::new();
    let Some(decoded) = decoded_inventory else {
        return Ok((known_common, valid_tips));
    };

    match decoded {
        WireDecodedInventory::V2(compact_inv) => {
            let sender_digest = compute_closure_digest(format, sender_ids);
            if sender_digest == compact_inv.inventory.closure_digest
                && sender_ids.len() as u32 == compact_inv.inventory.visible_object_count
            {
                for &oid in sender_ids {
                    known_common.insert(oid);
                }
                return Ok((known_common, compact_inv.inventory.basis_tips.clone()));
            }

            // 1. Exact ancestor subtraction for every receiver basis tip present in sender closure.
            for &tip in &compact_inv.inventory.basis_tips {
                if closure.objects().contains(&tip) {
                    valid_tips.push(tip);
                }
            }
            if !valid_tips.is_empty() {
                let common_ancestors =
                    selected_pack_ids(source, closure, Some(&valid_tips), &[], pack_limits)
                        .map_err(|e| AtpTransferRefusal::BundleGraph(Box::new(e)))?;
                for oid in common_ancestors {
                    known_common.insert(oid);
                }
            }

            // 2. Optional 1-RTT IBLT symmetric-difference peeling for non-ancestor
            // shared objects (cherry-picks, divergent branches). Falls back safely
            // to basis-tip subtraction alone if the table overflows.
            if let Some(ref recv_iblt) = compact_inv.inventory.iblt {
                let mut sender_iblt = IbltSummary::empty(format, recv_iblt.cell_count())?;
                for &oid in sender_ids {
                    sender_iblt.insert(oid)?;
                }
                let peel = sender_iblt.subtract_and_peel(recv_iblt)?;
                if peel.complete {
                    for &oid in sender_ids {
                        if !peel.only_left.contains(&oid) {
                            known_common.insert(oid);
                        }
                    }
                }
            }
        }
        WireDecodedInventory::V1(v1) => match &v1.have {
            HaveSummary::ExactObjects(oids) => {
                let have_set: BTreeSet<GitOid> = oids.iter().copied().collect();
                for &oid in sender_ids {
                    if have_set.contains(&oid) {
                        known_common.insert(oid);
                    }
                }
            }
            HaveSummary::Probabilistic(bloom) => {
                for &oid in sender_ids {
                    if bloom.may_contain(oid) {
                        known_common.insert(oid);
                    }
                }
            }
            HaveSummary::ExactSegments(_) => {}
        },
    }
    Ok((known_common, valid_tips))
}

/// Gathers prioritized known-common objects from the receiver's `valid_tips`
/// (tip commit, root tree, and direct subtrees/blobs first) for thin-delta search.
fn collect_prioritized_common_bases(
    source: &VerifiedFabricPackSource<'_>,
    valid_tips: &[GitOid],
    known_common: &BTreeSet<GitOid>,
    live: &mut impl FnMut() -> bool,
) -> Vec<(GitOid, ObjectType, Vec<u8>)> {
    let mut bases = Vec::new();
    let mut seen = BTreeSet::new();
    let mut total_bytes = 0usize;
    let mut frontier: VecDeque<GitOid> = VecDeque::new();

    for &tip in valid_tips {
        if known_common.contains(&tip) && seen.insert(tip) {
            frontier.push_back(tip);
        }
    }
    while let Some(oid) = frontier.pop_front() {
        if !live() || bases.len() >= MAX_COMMON_BASE_OBJECTS || total_bytes >= MAX_COMMON_BASE_BYTES
        {
            break;
        }
        let Ok((kind, body)) = source.read_object(&oid) else {
            continue;
        };
        if total_bytes.saturating_add(body.len()) > MAX_COMMON_BASE_BYTES {
            continue;
        }
        // Enqueue direct children of commits/trees (skipping deep historical parent chains
        // after the first few commits so tip files fill the thin-base pool first!).
        if matches!(kind, ObjectType::Commit | ObjectType::Tree)
            && bases.len() < MAX_COMMON_BASE_OBJECTS / 2
            && let Ok(refs) = source.references_from_body(kind, &body)
        {
            for child in refs {
                if known_common.contains(&child) && seen.insert(child) {
                    frontier.push_back(child);
                }
            }
        }
        total_bytes = total_bytes.saturating_add(body.len());
        bases.push((oid, kind, body));
    }

    // Top up with remaining known-common objects if tip traversal was small.
    if bases.len() < 32 {
        for &oid in known_common {
            if !live()
                || bases.len() >= MAX_COMMON_BASE_OBJECTS
                || total_bytes >= MAX_COMMON_BASE_BYTES
            {
                break;
            }
            if !seen.insert(oid) {
                continue;
            }
            if let Ok((kind, body)) = source.read_object(&oid)
                && total_bytes.saturating_add(body.len()) <= MAX_COMMON_BASE_BYTES
            {
                total_bytes = total_bytes.saturating_add(body.len());
                bases.push((oid, kind, body));
            }
        }
    }
    bases
}

fn compact_package_digest(
    repository_id: RepositoryId,
    format: GitHashAlgorithm,
    advertised_refs: &[(RefName, GitOid)],
    sorted_missing_oids: &[GitOid],
    total_closure_objects: u32,
) -> [u8; 32] {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"fgit.atp.compact.manifest.v2\0");
    preimage.extend_from_slice(repository_id.as_bytes());
    preimage.push(match format {
        GitHashAlgorithm::Sha1 => 1,
        GitHashAlgorithm::Sha256 => 2,
    });
    preimage.extend_from_slice(&total_closure_objects.to_be_bytes());
    preimage.extend_from_slice(&(advertised_refs.len() as u64).to_be_bytes());
    for (name, tip) in advertised_refs {
        preimage.extend_from_slice(&(name.as_bytes().len() as u32).to_be_bytes());
        preimage.extend_from_slice(name.as_bytes());
        preimage.extend_from_slice(tip.as_bytes());
    }
    preimage.extend_from_slice(&(sorted_missing_oids.len() as u64).to_be_bytes());
    for oid in sorted_missing_oids {
        preimage.extend_from_slice(oid.as_bytes());
    }
    sha256_digest(&preimage)
}

fn record_single_local_path(
    actor: &mut TransferActor,
    broker: &mut PersistentTransferEffectBroker,
    peer: PeerIdentity,
    input_root_bytes: [u8; 32],
    fallback_path: bool,
    measured_micros: u64,
) -> Result<PathRaceReceipt, AtpRefusal> {
    let path_id = if fallback_path {
        PathId::new(2)
    } else {
        PathId::new(1)
    };
    let transport = if fallback_path {
        PathTransport::GitPackFallback
    } else {
        PathTransport::LocalObjectStore
    };
    let candidate = PathCandidate::new(
        path_id,
        peer,
        transport,
        PathAdmission::Permitted,
        PathAttributes {
            policy_rank: 1,
            estimated_rtt_micros: measured_micros.max(1),
            estimated_goodput_bytes_per_second: 1_000_000,
            estimated_cost_microunits: 1,
            regime_epoch: 1,
        },
    );
    let receipt = PathRacer::new(PathRaceLimits::new(1, 1)?).race(
        vec![candidate],
        &[PathProbeObservation {
            path: path_id,
            arrival_turn: 1,
            usable: true,
        }],
    )?;
    let input_root = fgit_atp_git::TransferInputRoot::from_bytes(input_root_bytes);
    let key = multipath::live_path_effect_key(path_id, input_root_bytes);
    actor.reserve_effect(
        broker,
        TransferEffectIntent::new(
            key,
            TransferEffectKind::PathAttempt,
            TransferCapability::Path(path_id),
            input_root,
            0,
            path_id.get().to_be_bytes().to_vec(),
        ),
    )?;
    let commit_receipt =
        TransferEffectReceipt::from_bytes(sha256_digest(&path_id.get().to_be_bytes()));
    actor.commit_effect(broker, key, commit_receipt)?;
    actor.acknowledge_effect(broker, key, commit_receipt)?;
    Ok(receipt)
}

struct SmartHttpFallbackInput<'a> {
    request: &'a NodeRequestContext,
    session: &'a LoopbackReceiveSession,
    materialized: &'a crate::MaterializedAdmission,
    http_url: &'a str,
    bearer_token: Option<&'a str>,
    query: &'a AtpRemoteFetchQuery,
    race_report: AtpLiveRaceReport,
    telemetry: AtpTelemetryReceipt,
    polluted_symbols_rejected: Vec<SymbolPollutionRejected>,
    demoted_paths: Vec<PathId>,
    recovered_abandoned_effects: usize,
    cancel_flag: &'a AtomicBool,
    cancel_notify: &'a Notify,
}

enum StepOutcomeError {
    Cancelled,
    Refusal(AtpTransferRefusal),
}

impl From<AtpTransferRefusal> for StepOutcomeError {
    fn from(err: AtpTransferRefusal) -> Self {
        Self::Refusal(err)
    }
}

impl From<AtpRefusal> for StepOutcomeError {
    fn from(err: AtpRefusal) -> Self {
        Self::Refusal(AtpTransferRefusal::Atp(err))
    }
}

impl From<CacheRefusal> for StepOutcomeError {
    fn from(err: CacheRefusal) -> Self {
        Self::Refusal(AtpTransferRefusal::Cache(err))
    }
}

impl From<AtpWireError> for StepOutcomeError {
    fn from(err: AtpWireError) -> Self {
        Self::Refusal(AtpTransferRefusal::Wire(err))
    }
}

fn settle_step_error(
    actor: &mut TransferActor,
    broker: &mut PersistentTransferEffectBroker,
    key: TransferEffectKey,
    err: StepOutcomeError,
) -> AtpTransferRefusal {
    match err {
        StepOutcomeError::Cancelled => cancel_actor(actor, broker),
        StepOutcomeError::Refusal(refusal) => {
            let _ = actor.abort_effect(broker, key, TransferAbortReason::AdapterRefused);
            let _ = actor.begin_finalization();
            let _ = actor.close();
            refusal
        }
    }
}

fn cancel_actor(
    actor: &mut TransferActor,
    broker: &mut PersistentTransferEffectBroker,
) -> AtpTransferRefusal {
    let cancellation = actor
        .cancel(broker, TransferCancellationSource::RuntimeRequested)
        .ok();
    let actor_receipt = actor.close().ok();
    AtpTransferRefusal::Cancelled {
        actor: actor_receipt,
        cancellation,
    }
}

fn select_visible_refs(
    selected: &crate::MaterializedAdmission,
    visibility: &RefVisibility,
    requested: &[RefName],
) -> Result<Vec<(RefName, GitOid)>, AtpTransferRefusal> {
    let mut advertised = Vec::new();
    if requested.is_empty() {
        for (name, tip) in &selected.snapshot().refs {
            if visibility.hides(name.as_bytes())
                || selected.snapshot().hidden_refs.hides(name.as_bytes())
            {
                continue;
            }
            if advertised.len() == wire::MAX_ATP_REFS {
                return Err(AtpTransferRefusal::InvalidQuery("too many visible refs"));
            }
            advertised.push((name.clone(), *tip));
        }
    } else {
        let mut unique = BTreeSet::new();
        for name in requested {
            if !unique.insert(name.clone()) {
                return Err(AtpTransferRefusal::InvalidQuery("duplicate requested ref"));
            }
            if visibility.hides(name.as_bytes())
                || selected.snapshot().hidden_refs.hides(name.as_bytes())
            {
                return Err(AtpTransferRefusal::RefUnavailable);
            }
            let tip = selected
                .snapshot()
                .refs
                .get(name)
                .ok_or(AtpTransferRefusal::RefUnavailable)?;
            advertised.push((name.clone(), *tip));
        }
    }
    advertised.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(advertised)
}

fn build_exact_ref_commands(
    advertised_refs: &[(RefName, GitOid)],
    expectations: &[(RefName, Option<GitOid>)],
    format: GitHashAlgorithm,
    limits: &AdmissionLimits,
) -> Result<Vec<RefCommand>, AtpTransferRefusal> {
    if expectations.len() != advertised_refs.len()
        || expectations.len() > limits.command_limit(true)
    {
        return Err(AtpTransferRefusal::InvalidQuery(
            "one exact expectation per advertised reference is required",
        ));
    }
    let mut expected = BTreeMap::new();
    for (name, old) in expectations {
        if old.is_some_and(|id| id.is_zero() || id.algorithm() != format)
            || expected.insert(name.clone(), *old).is_some()
        {
            return Err(AtpTransferRefusal::InvalidQuery(
                "invalid or duplicate expected reference",
            ));
        }
    }
    let mut commands = Vec::with_capacity(advertised_refs.len());
    for (name, target) in advertised_refs {
        let old = expected.get(name).ok_or(AtpTransferRefusal::InvalidQuery(
            "expectations differ from advertised reference set",
        ))?;
        commands.push(RefCommand {
            name: name.clone(),
            expected_old: old.map_or(ExpectedOld::Absent, ExpectedOld::Exactly),
            proposed_new: ProposedNew::Update(*target),
            force: false,
        });
    }
    Ok(commands)
}

fn repository_cache_grant(
    tenant: TenantId,
    repository: RepositoryId,
    principal: PrincipalId,
    epoch: u64,
) -> Result<TransferCacheGrant, CacheRefusal> {
    let mut domain_preimage = Vec::new();
    domain_preimage.extend_from_slice(b"fgit.atp.cache.repo.v1\0");
    domain_preimage.extend_from_slice(tenant.as_bytes());
    domain_preimage.extend_from_slice(repository.as_bytes());
    TransferCacheGrant::new(
        ShareableCacheScope::RepositoryPrivate { tenant, repository },
        CacheReaders::explicit(principal, [principal]),
        PlaintextShareability::Shareable,
        CacheKeyDomain::from_bytes(sha256_digest(&domain_preimage)),
        CacheEpoch::new(epoch.saturating_add(64)),
        CacheAuditRequirement::Required,
    )
}

fn effect_key(label: &[u8], head: &RepositoryAuthorityHeadId) -> TransferEffectKey {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"fgit.atp.effect.v1\0");
    preimage.extend_from_slice(label);
    preimage.extend_from_slice(head.as_internal_object_id().digest().as_bytes());
    TransferEffectKey::from_bytes(sha256_digest(&preimage))
}

const fn plan_kind_to_str(kind: TransferPlanKind) -> &'static str {
    match kind {
        TransferPlanKind::AlreadyInSync => "already_in_sync",
        TransferPlanKind::ObjectDelta => "object_delta",
        TransferPlanKind::UniqueContentDelta => "unique_content_delta",
        TransferPlanKind::FullClosureFallback(_) => "full_closure_fallback",
    }
}

const fn fabric_object_kind(object_type: ObjectType) -> ObjectKind {
    match object_type {
        ObjectType::Commit => ObjectKind::Commit,
        ObjectType::Tree => ObjectKind::Tree,
        ObjectType::Blob => ObjectKind::Blob,
        ObjectType::Tag => ObjectKind::Tag,
    }
}

const fn native_object_type(kind: ObjectKind) -> Result<ObjectType, AtpRefusal> {
    match kind {
        ObjectKind::Commit => Ok(ObjectType::Commit),
        ObjectKind::Tree => Ok(ObjectType::Tree),
        ObjectKind::Blob => Ok(ObjectType::Blob),
        ObjectKind::Tag => Ok(ObjectType::Tag),
        ObjectKind::Internal => Err(AtpRefusal::InternalObjectKindUnsupported),
    }
}
