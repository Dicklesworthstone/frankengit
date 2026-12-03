//! ATP-Git transfer over real `OneNode` storage, visibility, and atomic admission.
//!
//! `fgit-atp-git` stays pure SANS-I/O; this module binds its deterministic
//! inventory, planning, trust-scoped cache, path-racing, actor-obligation, and
//! quarantine reconstruction state machines onto `OneNode`'s authenticated
//! visible object closure, bounded `fgit-deflate` wire framing, `fgit-statistics`
//! section 33 fallback gate, private `ReceiveStaging`, and basis-bound canonical
//! admission (`SourceImportOrigin::AtpGitTransfer`).
//!
//! Standard Git transfer remains the semantic reference. ATP-Git is opt-in,
//! bounded, replayable, and never changes native Git object identity or
//! canonical authorization.

pub mod wire;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
use fgit_atp_git::{
    AtpGitProfile, AtpRefusal, AuthenticatedPeerCapabilities, BloomHaveSummary,
    ControllerFallbackReceipt, ExactRepairRequest, HaveSummary, PathAdmission, PathAttributes,
    PathCandidate, PathId, PathProbeObservation, PathRaceLimits, PathRaceReceipt, PathRacer,
    PathTransport, PeerCapabilities, PeerCapabilityVerifier, PeerIdentity, PeerPenaltyPolicy,
    PlanReceipt, PlanSelector, QuarantineSink, ReconstructionOutcome, ReconstructionPipeline,
    ReconstructionReceipt, TransferAbortReason, TransferActor, TransferActorLimits,
    TransferActorReceipt, TransferCancellationReceipt, TransferCancellationSource,
    TransferCapability, TransferEffectBroker, TransferEffectIntent, TransferEffectKey,
    TransferEffectKind, TransferEffectReceipt, TransferLimits, TransferManifest,
    TransferObjectEntry, TransferPayload, TransferPlan, VerifiedObjectLookup,
    controller_evidence_fallback,
};
use fgit_authority::{
    ExpectedOld, OutcomeLookup, ProposedNew, RECEIVE_ADMISSION_SCHEMA, RefCommand, SealAttempt,
    SemanticRequest,
};
use fgit_crypto::sha256_digest;
use fgit_git_object::ObjectType;
use fgit_object_fabric::ObjectKind;
use fgit_object_fabric::fabric::VerifiedObject;
use fgit_statistics::{Cusum, CusumConfig, FallbackTrigger, PolicyGate, PolicySelection};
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
use wire::{
    AtpWireError, WireInventoryEnvelope, WireManifestEntry, WirePayloadRecord, WireRepairPackage,
    WireTransferPackage, compress_wire_payload, decode_inventory, decode_repair_package,
    decode_transfer_package, decode_wire_payload, encode_inventory, encode_repair_package,
    encode_transfer_package, manifest_digest, manifest_from_wire,
};

const MAX_ATP_OBJECTS: u32 = 65_536;
const MAX_ATP_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ATP_RECONSTRUCTION_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ATP_BLOOM_BYTES: usize = 64 * 1024;
const DEFAULT_ATP_TIMEOUT: Duration = Duration::from_secs(300);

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
    /// Emit exact sorted visible object IDs.
    ExactObjects,
    /// Emit a bounded Bloom filter of the receiver's visible object IDs.
    ProbabilisticBloom { bit_count: u32 },
}

/// Adaptive controller configuration evaluated through `fgit-statistics`.
///
/// The controller may choose between the adaptive conservative candidate
/// (delta/dedupe + bounded zlib compression) and the pinned deterministic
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
    /// Optional wire-encoded receiver inventory envelope (`AtpInventoryEnvelope`).
    pub receiver_inventory: Option<Vec<u8>>,
    /// Optional pinned source authority head comparison.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Optional section 33 statistical controller input.
    pub adaptive: AtpAdaptiveInput,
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
}

impl Default for AtpImportQuery {
    fn default() -> Self {
        Self {
            repair_packages: Vec::new(),
            limits: default_atp_transfer_limits(),
            timeout: DEFAULT_ATP_TIMEOUT,
            cache_epoch: 1,
        }
    }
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

/// Deterministic receipt emitted after complete ATP-Git reconstruction and admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpImportReceipt {
    pub source_head: RepositoryAuthorityHeadId,
    pub manifest_digest: [u8; 32],
    pub reference_count: usize,
    pub reconstruction: ReconstructionReceipt,
    pub plan: PlanReceipt,
    pub path_race: PathRaceReceipt,
    pub actor: TransferActorReceipt,
    pub controller_fallback: Option<FallbackTrigger>,
    pub cache_hits: usize,
    pub cache_writes: usize,
    pub wire_bytes_len: usize,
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

impl From<AtpWireError> for AtpTransferRefusal {
    fn from(error: AtpWireError) -> Self {
        Self::Wire(error)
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

/// Deterministic in-process broker binding `TransferActor` effects to receipts.
#[derive(Default)]
struct NodeTransferEffectBroker {
    reserved: BTreeSet<TransferEffectKey>,
    committed: BTreeMap<TransferEffectKey, TransferEffectReceipt>,
    acknowledged: BTreeMap<TransferEffectKey, TransferEffectReceipt>,
    aborted: BTreeMap<TransferEffectKey, TransferAbortReason>,
}

impl TransferEffectBroker for NodeTransferEffectBroker {
    fn reserve(&mut self, intent: &TransferEffectIntent) -> Result<(), AtpRefusal> {
        self.reserved.insert(intent.key());
        Ok(())
    }

    fn commit(
        &mut self,
        key: TransferEffectKey,
        receipt: TransferEffectReceipt,
    ) -> Result<(), AtpRefusal> {
        self.reserved.remove(&key);
        self.committed.insert(key, receipt);
        Ok(())
    }

    fn abort(
        &mut self,
        key: TransferEffectKey,
        reason: TransferAbortReason,
    ) -> Result<(), AtpRefusal> {
        self.reserved.remove(&key);
        self.aborted.insert(key, reason);
        Ok(())
    }

    fn acknowledge(
        &mut self,
        key: TransferEffectKey,
        receipt: TransferEffectReceipt,
    ) -> Result<(), AtpRefusal> {
        self.acknowledged.insert(key, receipt);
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
            .verified_git_object(object_type, body)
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

    /// Emits a bounded, SHA-256-checksummed ATP-Git inventory envelope over the
    /// receiver's authenticated currently visible object closure.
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

        let visible_ids: Vec<GitOid> = visible.objects().iter().copied().collect();
        let visible_object_count = visible_ids.len();
        let have = match mode {
            AtpInventoryMode::ExactObjects => HaveSummary::exact_objects(visible_ids, limits)?,
            AtpInventoryMode::ProbabilisticBloom { bit_count } => {
                let mut bloom = BloomHaveSummary::empty(bit_count, limits)?;
                for oid in visible_ids {
                    bloom.insert(oid)?;
                }
                HaveSummary::Probabilistic(bloom)
            }
        };
        let envelope = WireInventoryEnvelope {
            repository_id: self.repository_id,
            object_format: self.object_format,
            receiver_peer: self.atp_peer_identity(),
            authority_head: selected.basis().id(),
            have,
        };
        let wire_bytes = encode_inventory(&envelope)?;
        Ok(AtpInventoryOutput {
            authority_head: selected.basis().id(),
            visible_object_count,
            mode,
            wire_bytes,
        })
    }

    /// Exports an ATP-Git transfer package from this node's authenticated
    /// visible closure with deterministic planning, `fgit-statistics` fallback
    /// gating, trust-scoped caching, and bounded compression.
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
    /// `TransferActor` request -> drain -> finalize cleanup.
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
        let mut broker = NodeTransferEffectBroker::default();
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
        let (receiver_peer, have_from_wire) = match &query.receiver_inventory {
            Some(inv_bytes) => {
                let decoded = decode_inventory(inv_bytes, query.limits)?;
                if decoded.object_format != self.object_format {
                    return Err(AtpTransferRefusal::ObjectFormatMismatch);
                }
                (decoded.receiver_peer, Some(decoded.have))
            }
            None => (
                PeerIdentity::from_bytes(sha256_digest(b"fgit.atp.anonymous_receiver.v1")),
                None,
            ),
        };

        // Evaluate section 33 statistical controller gate BEFORE selecting adaptive plan.
        let controller_selection = evaluate_adaptive_gate(&query.adaptive)?;
        let controller_fallback =
            controller_evidence_fallback(self.repository_id, controller_selection);
        let allow_compression =
            controller_selection.admits_candidate() && query.adaptive.enable_compression;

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

        let input_root = fgit_atp_git::TransferInputRoot::from_bytes(
            *selected
                .basis()
                .id()
                .as_internal_object_id()
                .digest()
                .as_bytes()
                .try_into()
                .unwrap_or(&[0_u8; 32]),
        );

        // Path race between conservative ATP direct path and Git pack fallback.
        actor.begin_race()?;
        let path_race = run_node_path_race(
            &mut actor,
            &mut broker,
            source_peer,
            input_root,
            controller_fallback.is_some(),
        )?;
        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }

        let pack_limits = self.effective_atp_pack_limits();
        let exhaustion = Cell::new(None);
        let source = self.atp_fabric_source(request, &pack_limits, &exhaustion);
        let roots: Vec<GitOid> = advertised_refs.iter().map(|(_, oid)| *oid).collect();
        let mut unique_roots = roots.clone();
        unique_roots.sort();
        unique_roots.dedup();

        let ids = selected_pack_ids(
            &source,
            selected.selected_closure().closure(),
            Some(&unique_roots),
            &[],
            &pack_limits,
        )
        .map_err(|e| AtpTransferRefusal::BundleGraph(Box::new(e)))?;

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

        let mut entries = Vec::with_capacity(ids.len());
        let mut payloads_by_content: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        let mut total_logical_bytes = 0_u64;
        for oid in &ids {
            if !live() {
                return Err(cancel_actor(&mut actor, &mut broker));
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

        // When section 33 fallback fires, ignore receiver have-summary hints and
        // emit full closure deterministically without relying on adaptive optimization.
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
                return Err(cancel_actor(&mut actor, &mut broker));
            }
            let pid = planned.payload_identity();
            let raw = payloads_by_content
                .get(&pid)
                .ok_or(AtpTransferRefusal::RefUnavailable)?;
            // Exercise repository-private trust-scoped cache on export too.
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
            if !unique_payloads.contains_key(&pid) {
                let record = compress_wire_payload(pid, &body, true)?;
                unique_payloads.insert(pid, record);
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

    /// Imports an ATP-Git transfer package (plus optional repair packages) into
    /// this node through quarantine reconstruction, full Git graph verification,
    /// private staging, and atomic basis-bound admission.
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

    /// Controlled ATP-Git import with sticky cancellation checkpoints.
    ///
    /// Mid-transfer cancellation drains all uncommitted `TransferActor`
    /// obligations, drops private `ReceiveStaging` so zero partially admitted
    /// objects become visible, and leaves the destination ready for a resumed
    /// transfer.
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
        let mut broker = NodeTransferEffectBroker::default();
        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }

        let authenticated = session.authenticated_session().ok_or_else(|| {
            AtpTransferRefusal::Receive(Box::new(NodeReceiveTransportRefusal::Unauthenticated))
        })?;

        let package = decode_transfer_package(package_bytes, query.limits)?;
        if package.object_format != self.object_format {
            return Err(AtpTransferRefusal::ObjectFormatMismatch);
        }
        if package.advertised_refs.is_empty() {
            return Err(AtpTransferRefusal::InvalidQuery(
                "ATP package advertises no references",
            ));
        }

        let commands = build_exact_ref_commands(
            &package.advertised_refs,
            expectations,
            self.object_format,
            &limits,
        )?;

        // Check exact idempotent terminal outcome FIRST so a replay after
        // committed publication returns the exact terminal decision.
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
            let manifest = manifest_from_wire(&package, query.limits)?;
            let m_digest = manifest_digest(&manifest);
            actor.begin_finalization()?;
            let actor_receipt = actor.close()?;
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
            let empty_have = HaveSummary::exact_objects(Vec::new(), query.limits)?;
            let plan = PlanSelector::new(query.limits).select(
                &manifest,
                &source_caps,
                &receiver_caps,
                &empty_have,
            );
            let dummy_race = PathRacer::new(PathRaceLimits::new(2, 1)?).race(
                vec![PathCandidate::new(
                    PathId::new(1),
                    package.source_peer,
                    PathTransport::LocalObjectStore,
                    PathAdmission::Permitted,
                    PathAttributes {
                        policy_rank: 1,
                        estimated_rtt_micros: 100,
                        estimated_goodput_bytes_per_second: 1_000_000_000,
                        estimated_cost_microunits: 1,
                        regime_epoch: query.cache_epoch,
                    },
                )],
                &[PathProbeObservation {
                    path: PathId::new(1),
                    arrival_turn: 1,
                    usable: true,
                }],
            )?;
            // Re-run reconstruction into a no-op receipt summary for replay metadata.
            let recon_receipt = replay_receipt(&manifest, &plan)?;
            return Ok(AtpImportOutcome::Committed {
                admission: AdmissionResult {
                    session: SessionMapping {
                        atomic: true,
                        tx_ids: vec![tx_id],
                    },
                    commands: vec![CommandOutcome { tx_id, terminal }; commands.len()],
                },
                receipt: AtpImportReceipt {
                    source_head: package.source_head,
                    manifest_digest: m_digest,
                    reference_count: commands.len(),
                    reconstruction: recon_receipt,
                    plan: plan.receipt().clone(),
                    path_race: dummy_race,
                    actor: actor_receipt,
                    controller_fallback: package.controller_fallback,
                    cache_hits: 0,
                    cache_writes: 0,
                    wire_bytes_len: package_bytes.len(),
                },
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

        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| AtpTransferRefusal::Authority(Box::new(e)))?;
        if commands.iter().any(|command| {
            materialized
                .snapshot()
                .hidden_refs
                .hides(command.name.as_bytes())
        }) {
            return Err(AtpTransferRefusal::RefUnavailable);
        }

        let input_root = fgit_atp_git::TransferInputRoot::from_bytes(
            *materialized
                .basis()
                .id()
                .as_internal_object_id()
                .digest()
                .as_bytes()
                .try_into()
                .unwrap_or(&[0_u8; 32]),
        );

        actor.begin_race()?;
        let path_race = run_node_path_race(
            &mut actor,
            &mut broker,
            package.source_peer,
            input_root,
            package.controller_fallback.is_some(),
        )?;
        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }

        let manifest = manifest_from_wire(&package, query.limits)?;
        let m_digest = manifest_digest(&manifest);

        // Decode optional exact repair packages and combine unique payloads.
        let mut all_wire_records: BTreeMap<[u8; 32], WirePayloadRecord> = BTreeMap::new();
        let mut total_wire_bytes = package_bytes.len();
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

        // Compute receiver's authenticated visible object closure at this basis.
        let pack_limits = self.effective_atp_pack_limits();
        let exhaustion = Cell::new(None);
        let source = self.atp_fabric_source(request, &pack_limits, &exhaustion);
        let visible = crate::upload_visibility::bundle_visible_closure(
            &source,
            materialized.selected_closure().closure(),
            materialized
                .snapshot()
                .refs
                .iter()
                .filter(|(name, _)| !materialized.snapshot().hidden_refs.hides(name.as_bytes()))
                .map(|(_, id)| *id),
            &pack_limits,
        )
        .map_err(|e| AtpTransferRefusal::BundleGraph(Box::new(e)))?;
        let reused_closure_root = permitted_object_closure_root(&visible)
            .map_err(|_| AtpTransferRefusal::InvalidQuery("receiver visible closure root"))?;

        // Build deterministic plan against the receiver's actual authenticated
        // visibility so PlanReceipt matches the manifest closure.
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
        let receiver_have =
            HaveSummary::exact_objects(visible.objects().iter().copied().collect(), query.limits)?;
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

        let mut transfer_payloads = Vec::with_capacity(all_wire_records.len());
        let mut cache_hits = 0_usize;
        let mut cache_writes = 0_usize;
        for (claimed_identity, record) in &all_wire_records {
            if !live() {
                return Err(cancel_actor(&mut actor, &mut broker));
            }
            let raw = decode_wire_payload(record, query.limits.max_payload_bytes())?;
            // Validate every candidate through the repository-private
            // TrustScopedTransferCache so poisoned payloads are quarantined and
            // penalize the offering peer deterministically.
            {
                let mut cache = self
                    .atp_transfer_cache
                    .inner
                    .lock()
                    .map_err(|_| AtpTransferRefusal::InvalidQuery("cache lock poisoned"))?;
                match cache.read_shareable(&cache_grant, cache_context, *claimed_identity)? {
                    CacheLookup::Hit { payload, .. } if payload.bytes() == raw.as_slice() => {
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
                                return Err(AtpTransferRefusal::PoisonedPayloadQuarantined {
                                    peer: package.source_peer,
                                    penalty,
                                });
                            }
                            Err(CacheRefusal::CandidateTooLarge { .. }) => {
                                // Oversized cache entries still undergo full
                                // ReconstructionPipeline verification below.
                            }
                            Err(other) => return Err(AtpTransferRefusal::Cache(other)),
                        }
                    }
                }
            }
            transfer_payloads.push(TransferPayload::new(raw)?);
        }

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
                // Zero objects staged or linked when exact repair is needed.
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

        // Verify complete native Git object graph connectivity across every
        // object in the reconstructed closure (staged + reused visible) so a
        // malicious manifest cannot omit a parent commit, tree, or blob!
        let full_closure_set: BTreeSet<GitOid> = recon_receipt.closure().iter().copied().collect();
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
                source
                    .read_object(&oid)
                    .map_err(|_| AtpTransferRefusal::IncompleteObjectGraph { missing: oid })?
            };
            let referenced = source
                .references_from_body(kind, &body)
                .map_err(|_| AtpTransferRefusal::InvalidQuery("corrupt Git object structure"))?;
            for child in referenced {
                if !full_closure_set.contains(&child) && !visible.objects().contains(&child) {
                    return Err(AtpTransferRefusal::IncompleteObjectGraph { missing: child });
                }
            }
        }

        // Preflight canonical metadata budget before staging.
        let mut ref_map = BTreeMap::new();
        for (name, target) in &package.advertised_refs {
            ref_map.insert(name.clone(), *target);
        }
        let mut combined_closure = full_closure_set.clone();
        for &reused in recon_receipt.reused_verified() {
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
                u64::try_from(quarantine_sink.staged.len()).unwrap_or(u64::MAX),
                b"atp-stage-and-admit".to_vec(),
            ),
        )?;

        if !live() {
            return Err(cancel_actor(&mut actor, &mut broker));
        }

        // Stage newly reconstructed objects privately into ReceiveStaging in
        // bounded batches of <= 1024 objects (matching ReceiveStaging::stage).
        // If cancelled or refused before head CAS, dropping `staging` removes
        // every private file so ZERO objects become visible.
        let staging = ReceiveStaging::default();
        quarantine_sink.staged.sort_by_key(VerifiedObject::identity);
        for chunk in quarantine_sink.staged.chunks(1024) {
            if !live() {
                drop(staging);
                return Err(cancel_actor(&mut actor, &mut broker));
            }
            staging
                .stage(self, chunk, &mut live)
                .map_err(|e| AtpTransferRefusal::Node(Box::new(e)))?;
        }

        if !live() {
            drop(staging);
            return Err(cancel_actor(&mut actor, &mut broker));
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

        let receipt = SourceImportReceipt {
            object_format: self.object_format,
            object_count: u32::try_from(closure.objects().len())
                .map_err(|_| AtpTransferRefusal::InvalidQuery("object count overflow"))?,
            delete_only: false,
            origin: SourceImportOrigin::AtpGitTransfer {
                manifest_digest: m_digest,
                reused_objects: u32::try_from(recon_receipt.reused_verified().len())
                    .map_err(|_| AtpTransferRefusal::InvalidQuery("reused count overflow"))?,
                staged_objects: u32::try_from(recon_receipt.staged().len())
                    .map_err(|_| AtpTransferRefusal::InvalidQuery("staged count overflow"))?,
                reused_closure_root,
            },
        };
        let validated = validate_source_import_at_basis(
            &updates,
            &receipt,
            ValidatedClosure {
                object_closure_root,
                objects: closure.objects().clone(),
            },
            materialized.basis(),
        )
        .map_err(|_| AtpTransferRefusal::InvalidQuery("basis-bound ATP closure"))?;

        if !live() {
            drop(staging);
            return Err(cancel_actor(&mut actor, &mut broker));
        }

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

        let admission = Box::pin(admit_basis_bound_source_import_async(
            &self.authority,
            request.authority(),
            &context,
            &validated,
            limits,
            &projection,
        ))
        .await
        .map_err(admission_err)?;

        let commit_receipt = TransferEffectReceipt::from_bytes(m_digest);
        actor.commit_effect(&mut broker, stage_key, commit_receipt)?;
        actor.acknowledge_effect(&mut broker, stage_key, commit_receipt)?;
        actor.begin_finalization()?;
        let actor_receipt = actor.close()?;

        Ok(AtpImportOutcome::Committed {
            admission,
            receipt: AtpImportReceipt {
                source_head: package.source_head,
                manifest_digest: m_digest,
                reference_count: commands.len(),
                reconstruction: recon_receipt,
                plan: plan.receipt().clone(),
                path_race,
                actor: actor_receipt,
                controller_fallback: package.controller_fallback,
                cache_hits,
                cache_writes,
                wire_bytes_len: total_wire_bytes,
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

fn evaluate_adaptive_gate(input: &AtpAdaptiveInput) -> Result<PolicySelection, AtpTransferRefusal> {
    let mut gate = input.gate;
    if !input.regime_samples_ppm.is_empty() {
        let config = CusumConfig {
            target: 500_000,
            slack: 50_000,
            threshold: 300_000,
            max_deviation: 1_000_000,
            max_observations: 1024,
        };
        let mut cusum = Cusum::new(config)
            .map_err(|_| AtpTransferRefusal::InvalidQuery("invalid CUSUM configuration"))?;
        for &sample in input.regime_samples_ppm.iter().take(1024) {
            if cusum.observe(sample).is_some() {
                gate.set(FallbackTrigger::RegimeAlarm);
                break;
            }
            if cusum.saturated() {
                gate.set(FallbackTrigger::NumericBoundViolation);
                break;
            }
        }
    }
    Ok(gate.select())
}

fn run_node_path_race(
    actor: &mut TransferActor,
    broker: &mut NodeTransferEffectBroker,
    peer: PeerIdentity,
    input_root: fgit_atp_git::TransferInputRoot,
    force_fallback_path: bool,
) -> Result<PathRaceReceipt, AtpRefusal> {
    let direct_path = PathId::new(1);
    let fallback_path = PathId::new(2);
    let candidates = vec![
        PathCandidate::new(
            direct_path,
            peer,
            PathTransport::LocalObjectStore,
            if force_fallback_path {
                PathAdmission::TrustScopeDenied
            } else {
                PathAdmission::Permitted
            },
            PathAttributes {
                policy_rank: 1,
                estimated_rtt_micros: 100,
                estimated_goodput_bytes_per_second: 1_000_000_000,
                estimated_cost_microunits: 1,
                regime_epoch: 1,
            },
        ),
        PathCandidate::new(
            fallback_path,
            peer,
            PathTransport::GitPackFallback,
            PathAdmission::Permitted,
            PathAttributes {
                policy_rank: 2,
                estimated_rtt_micros: 250,
                estimated_goodput_bytes_per_second: 500_000_000,
                estimated_cost_microunits: 2,
                regime_epoch: 1,
            },
        ),
    ];
    let observations = if force_fallback_path {
        vec![PathProbeObservation {
            path: fallback_path,
            arrival_turn: 1,
            usable: true,
        }]
    } else {
        vec![
            PathProbeObservation {
                path: direct_path,
                arrival_turn: 1,
                usable: true,
            },
            PathProbeObservation {
                path: fallback_path,
                arrival_turn: 2,
                usable: true,
            },
        ]
    };

    let receipt = PathRacer::new(PathRaceLimits::new(4, 2)?).race(candidates, &observations)?;

    // Reserve every started path, drain losers before committing the winner.
    for &path in receipt.started() {
        let key = path_effect_key(path);
        actor.reserve_effect(
            broker,
            TransferEffectIntent::new(
                key,
                TransferEffectKind::PathAttempt,
                TransferCapability::Path(path),
                input_root,
                0,
                path.get().to_be_bytes().to_vec(),
            ),
        )?;
    }
    for &loser in receipt.drained_losers() {
        actor.abort_effect(
            broker,
            path_effect_key(loser),
            TransferAbortReason::RaceLoser,
        )?;
    }
    if let Some(winner) = receipt.winner() {
        let key = path_effect_key(winner);
        let winner_receipt =
            TransferEffectReceipt::from_bytes(sha256_digest(&winner.get().to_be_bytes()));
        actor.commit_effect(broker, key, winner_receipt)?;
        actor.acknowledge_effect(broker, key, winner_receipt)?;
    }
    Ok(receipt)
}

fn cancel_actor(
    actor: &mut TransferActor,
    broker: &mut NodeTransferEffectBroker,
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

fn replay_receipt(
    manifest: &TransferManifest,
    plan: &TransferPlan,
) -> Result<ReconstructionReceipt, AtpTransferRefusal> {
    struct NoopLookup;
    impl VerifiedObjectLookup for NoopLookup {
        fn read_verified(&self, _identity: GitOid) -> Result<Option<VerifiedObject>, AtpRefusal> {
            Ok(None)
        }
    }
    struct NoopSink;
    impl QuarantineSink for NoopSink {
        fn stage_verified(&mut self, _object: VerifiedObject) -> Result<(), AtpRefusal> {
            Ok(())
        }
    }
    let empty_manifest = TransferManifest::new(
        manifest.repository(),
        manifest.object_format(),
        Vec::new(),
        Vec::new(),
        default_atp_transfer_limits(),
    )?;
    let verifier = NodePeerCapabilityVerifier {
        expected_repository: manifest.repository(),
    };
    let peer = PeerIdentity::from_bytes([0_u8; 32]);
    let caps = AuthenticatedPeerCapabilities::verify(
        PeerCapabilities::new(
            peer,
            manifest.repository(),
            [AtpGitProfile::ConservativeInterimV1],
            true,
        ),
        &verifier,
    )?;
    let empty_have = HaveSummary::exact_objects(Vec::new(), default_atp_transfer_limits())?;
    let empty_plan = PlanSelector::new(default_atp_transfer_limits()).select(
        &empty_manifest,
        &caps,
        &caps,
        &empty_have,
    );
    let _ = plan;
    let pipeline = ReconstructionPipeline::new(
        b"atp/replay".to_vec(),
        fgit_object_fabric::SegmentLimits::default(),
        default_atp_transfer_limits(),
    )?;
    match pipeline.reconstruct(&empty_manifest, &empty_plan, [], &NoopLookup, &mut NoopSink)? {
        ReconstructionOutcome::Complete(receipt) => Ok(receipt),
        ReconstructionOutcome::Repair(_) => Err(AtpTransferRefusal::InvalidQuery("replay receipt")),
    }
}

fn effect_key(label: &[u8], head: &RepositoryAuthorityHeadId) -> TransferEffectKey {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"fgit.atp.effect.v1\0");
    preimage.extend_from_slice(label);
    preimage.extend_from_slice(head.as_internal_object_id().digest().as_bytes());
    TransferEffectKey::from_bytes(sha256_digest(&preimage))
}

fn path_effect_key(path: PathId) -> TransferEffectKey {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"fgit.atp.path.v1\0");
    preimage.extend_from_slice(&path.get().to_be_bytes());
    TransferEffectKey::from_bytes(sha256_digest(&preimage))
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
