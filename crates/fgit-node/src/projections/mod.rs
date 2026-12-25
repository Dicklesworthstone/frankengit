//! Unified Watermarked Z-Set IVM projection & Git tree-diff maintenance bridge
//! for [`OneNode`] (`frankengit-fqxs`).
//!
//! Connects:
//! 1. **Incremental Canonical Forge-Event Z-Set Projections** (`Issues`,
//!    `PullRequests`, `Reviews`, `Notifications`, `Graph007Coordination`) stored
//!    in `<storage_root>/projections/ivm_forge.fsqlite` via
//!    [`fgit_projection::ivm::IvmProjectionStore`]. Reads ONLY newly committed
//!    `RepositoryDecisionBatch` entries since the persisted projection watermark
//!    (stopping the authenticated `capsule_history` chain walk at the watermark
//!    head — zero full-authority replay on steady-state advances, and automatic
//!    fail-closed `full_rebuild_fallback` on force-push/non-ancestor jumps,
//!    underflow, schema drift, corruption, or A11 expected-loss preference!).
//! 2. **Git Tree-Diff Incremental Index Maintenance** (`O(|changed subtrees|)`)
//!    over `OneNode`'s verified `ObjectFabric` for both SHA-1 and SHA-256 trees,
//!    skipping every unchanged subtree in O(1) while preserving raw non-UTF-8
//!    paths, symlinks (`120000`, never dereferenced), gitlinks (`160000`), and
//!    binary / >32 MiB oversized blob parity.
//! 3. **Read-Only Doctor Reconciliation** (`fg doctor --check-projections`)
//!    verifying exact SHA-256 digest agreement between the persisted incremental
//!    SQLite projection and a fresh canonical recompute without mutating state.
//!
//! # Authority Boundary (`AGENTS.md` §5.1, §8)
//! Projections remain strictly derived read accelerators. Mutations ALWAYS
//! verify canonical `RepositoryAuthorityHead`, and authorization filtering
//! ALWAYS executes before returning projected rows.

pub(crate) mod file;
pub mod forge_read_model;

use file::{FileError, Location, ProjectionLease};

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fgit_authority::{AsyncAuthorityStore, HeadRead};
use fgit_chronicle::PublicationBasis;
use fgit_crypto::sha256_digest;
use fgit_evidence::galaxy_brain::GalaxyBrainCard;
use fgit_forge::event::issue::IssueAction;
use fgit_forge::event::notification::NotificationAction;
use fgit_forge::event::pull_request::PullRequestAction;
use fgit_forge::event::review::ReviewDecision;
use fgit_forge::{
    AggregateId, ForgeEvent, ForgeEventBatch as CanonicalForgeEventBatch, ForgeEventPayload,
    HistoricalBatch,
};
use fgit_git_object::{AcceptanceProfile, ParseLimits, parse_commit, parse_tree};
use fgit_object_fabric::ObjectKind;
use fgit_projection::identity::ProjectionPosition;
pub use fgit_projection::ivm::ForgeViewDomain;
use fgit_projection::ivm::{
    BlobClassification, DEFAULT_MAX_DELTA_TUPLES, ForgeDeltaApplyReport, ForgeDeltaBatch,
    ForgeRowKey, ForgeRowValue, FullRebuildTarget, IvmError, IvmExecutionMode, IvmModeDecision,
    IvmModeDecisionInput, IvmProjectionStore, IvmTelemetryReceipt, ProjectedForgeRow, RawTreeEntry,
    ReconciliationReport, TreeDeltaOutcome, TreeDiffPolicy, TreeEntryMode, TreeReader, ZSetDelta,
    ZSetState, classify_blob_bytes, decide_ivm_mode, diff_git_trees,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{
    GitHashAlgorithm, GitOid, PrincipalId, RefusalCode, RepositoryAuthorityHeadId, RepositoryId,
    TenantId,
};

use crate::{
    ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX, AdmissionForgeEventEvidence,
    AdmissionMaterializationRefusal, NodeConfig, NodeRequestContext, OneNode,
    RepositoryResolutionInput, authority_head_id, capsule_history, read_evidence_body_in,
};

/// Relative filename under `<storage_root>/projections/` for the unified
/// watermarked Z-Set forge read model.
pub const IVM_FORGE_PROJECTION_FILENAME: &str = "ivm_forge.fsqlite";

/// Maximum batches scanned in a single incremental forge-event sync before
/// failing closed to clean canonical rebuild.
pub const MAX_INCREMENTAL_FORGE_BATCHES: usize = 2048;

/// Per-phase wall-clock breakdown (microseconds) of one local lexical index
/// refresh (`frankengit-2fbv`), separating prior-index load, changed-file
/// selection/read, segment encoding, and durable publication/sync so slow
/// refreshes immediately show whether time went to encoding or host disk sync.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LexicalRefreshPhaseTimings {
    pub load_prior_index_us: u64,
    pub select_changed_files_us: u64,
    pub encode_segments_us: u64,
    pub publish_sync_us: u64,
}

impl From<FileError> for IvmError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::Cancelled => Self::Cancelled,
            FileError::Busy => Self::Source("projection file is busy".to_owned()),
            FileError::Invalid => Self::Source("invalid projection file or sidecar".to_owned()),
        }
    }
}

enum HistoryWindow {
    Incremental(Option<RepositoryAuthorityHeadId>),
    Complete,
}

fn stored_head(text: &str) -> Option<RepositoryAuthorityHeadId> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    let id = fgit_types::InternalObjectId::new(
        fgit_crypto::internal_algorithm_id(fgit_crypto::IdentityDomain::RepositoryAuthorityHead),
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        fgit_types::CANONICAL_CODEC_VERSION,
        fgit_types::DigestBytes::try_new(&bytes).ok()?,
    );
    RepositoryAuthorityHeadId::from_internal_object_id(id).ok()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn head_hex(head: RepositoryAuthorityHeadId) -> String {
    hex_lower(head.as_internal_object_id().digest().as_bytes())
}

fn synthetic_git_sha_for_head(format: GitHashAlgorithm, head_digest_hex: &str) -> String {
    match format {
        GitHashAlgorithm::Sha1 => {
            if head_digest_hex.len() >= 40 {
                head_digest_hex[..40].to_owned()
            } else {
                "0".repeat(40)
            }
        }
        GitHashAlgorithm::Sha256 => {
            if head_digest_hex.len() >= 64 {
                head_digest_hex[..64].to_owned()
            } else {
                "0".repeat(64)
            }
        }
    }
}

fn payload_commitment(tag: &str, version: u64, summary: &str, principal: &str) -> String {
    let mut buf = Vec::with_capacity(tag.len() + summary.len() + principal.len() + 32);
    buf.extend_from_slice(b"frankengit-ivm-forge-row-v1\0");
    buf.extend_from_slice(tag.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(principal.as_bytes());
    buf.push(0);
    buf.extend_from_slice(summary.as_bytes());
    hex_lower(&sha256_digest(&buf))
}

/// Pure, deterministic projection of ONE canonical [`ForgeEvent`] into its
/// target `(ForgeRowKey, ForgeRowValue)` rows across Issues, Pull Requests,
/// Reviews, Notifications, and `GRAPH-007` Coordination.
///
/// Shared verbatim by BOTH incremental delta sync and canonical full rebuild,
/// guaranteeing exact algebraic isomorphism by construction.
#[must_use]
pub fn project_canonical_forge_event(event: &ForgeEvent) -> Vec<(ForgeRowKey, ForgeRowValue)> {
    let version = event.version.get();
    let mut rows = Vec::new();
    match (&event.aggregate, &event.payload) {
        (AggregateId::Issue(num), ForgeEventPayload::IssueChangedNative(ev)) => {
            let state_tag = match &ev.action {
                IssueAction::Open { .. } | IssueAction::Reopen => "open",
                IssueAction::Close => "closed",
                IssueAction::Lock => "locked",
                IssueAction::Unlock => "unlocked",
                IssueAction::Edit(_) => "edited",
                IssueAction::Comment { .. } | IssueAction::CommentAnchored { .. } => "commented",
                IssueAction::Assign { .. } => "assigned",
                IssueAction::Unassign { .. } => "unassigned",
                IssueAction::SetMilestone { .. } => "milestone_set",
                IssueAction::ClearMilestone => "milestone_cleared",
                IssueAction::AddLabels { .. } => "labeled",
                IssueAction::AddCrossReference { .. } => "cross_referenced",
                IssueAction::RemoveCrossReference { .. } => "cross_reference_removed",
            };
            let actor_hex = hex_lower(ev.actor.as_bytes());
            let entity_id = format!("issue:{}", num.get());
            let summary = format!("issue={} state={} v={version}", num.get(), state_tag);
            let digest = payload_commitment(state_tag, version, &summary, &actor_hex);
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::Issues,
                    entity_id: entity_id.clone(),
                    scope_key: "*".to_owned(),
                },
                ForgeRowValue {
                    payload_digest: digest.clone(),
                    state_tag: state_tag.to_owned(),
                    version,
                    visibility_principal: String::new(),
                    summary: summary.clone(),
                },
            ));
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::Notifications,
                    entity_id,
                    scope_key: actor_hex.clone(),
                },
                ForgeRowValue {
                    payload_digest: digest,
                    state_tag: "activity".to_owned(),
                    version,
                    visibility_principal: actor_hex,
                    summary,
                },
            ));
        }
        (AggregateId::PullRequest(num), ForgeEventPayload::PullRequestChangedNative(ev)) => {
            let state_tag = match ev.action {
                PullRequestAction::Open | PullRequestAction::Reopen => "open",
                PullRequestAction::Update => "updated",
                PullRequestAction::Close => "closed",
                PullRequestAction::Retarget => "retargeted",
            };
            let actor_hex = hex_lower(ev.actor.as_bytes());
            let entity_id = format!("pr:{}", num.get());
            let summary = format!("pr={} state={} v={version}", num.get(), state_tag);
            let digest = payload_commitment(state_tag, version, &summary, &actor_hex);
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::PullRequests,
                    entity_id: entity_id.clone(),
                    scope_key: "*".to_owned(),
                },
                ForgeRowValue {
                    payload_digest: digest.clone(),
                    state_tag: state_tag.to_owned(),
                    version,
                    visibility_principal: String::new(),
                    summary: summary.clone(),
                },
            ));
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::Notifications,
                    entity_id,
                    scope_key: actor_hex.clone(),
                },
                ForgeRowValue {
                    payload_digest: digest,
                    state_tag: "activity".to_owned(),
                    version,
                    visibility_principal: actor_hex,
                    summary,
                },
            ));
        }
        (AggregateId::PullRequest(num), ForgeEventPayload::MergeCommittedNative(_)) => {
            let entity_id = format!("pr:{}", num.get());
            let summary = format!("pr={} state=merged v={version}", num.get());
            let digest = payload_commitment("merged", version, &summary, "");
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::PullRequests,
                    entity_id,
                    scope_key: "*".to_owned(),
                },
                ForgeRowValue {
                    payload_digest: digest,
                    state_tag: "merged".to_owned(),
                    version,
                    visibility_principal: String::new(),
                    summary,
                },
            ));
        }
        (
            AggregateId::PullRequestReview {
                pull_request,
                reviewer,
            },
            ForgeEventPayload::PullRequestReviewedNative(ev),
        ) => {
            let state_tag = match ev.decision {
                ReviewDecision::Approve => "approved",
                ReviewDecision::RequestChanges => "changes_requested",
                ReviewDecision::Withdraw => "withdrawn",
                ReviewDecision::Dismiss { .. } => "dismissed",
            };
            let reviewer_hex = hex_lower(reviewer.as_bytes());
            let entity_id = format!("pr:{}:rev:{}", pull_request.get(), reviewer_hex);
            let summary = format!(
                "pr={} reviewer={} decision={state_tag} v={version}",
                pull_request.get(),
                reviewer_hex
            );
            let digest = payload_commitment(state_tag, version, &summary, &reviewer_hex);
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::Reviews,
                    entity_id,
                    scope_key: reviewer_hex.clone(),
                },
                ForgeRowValue {
                    payload_digest: digest,
                    state_tag: state_tag.to_owned(),
                    version,
                    visibility_principal: String::new(),
                    summary,
                },
            ));
        }
        (
            AggregateId::NotificationPreference { principal, issue },
            ForgeEventPayload::NotificationPreferenceChangedNative(ev),
        ) => {
            let principal_hex = hex_lower(principal.as_bytes());
            let state_tag = match ev.action {
                NotificationAction::SetMode(mode) => format!("mode:{mode:?}"),
                NotificationAction::SetReadThrough(Some(v)) => format!("read_through:{}", v.get()),
                NotificationAction::SetReadThrough(None) => "read_through:cleared".to_owned(),
            };
            let entity_id = format!("issue:{}", issue.get());
            let summary = format!("pref issue={} {state_tag} v={version}", issue.get());
            let digest = payload_commitment(&state_tag, version, &summary, &principal_hex);
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::Notifications,
                    entity_id,
                    scope_key: principal_hex.clone(),
                },
                ForgeRowValue {
                    payload_digest: digest,
                    state_tag,
                    version,
                    visibility_principal: principal_hex,
                    summary,
                },
            ));
        }
        (
            AggregateId::PullRequestNotificationPreference {
                principal,
                pull_request,
            },
            ForgeEventPayload::NotificationPreferenceChangedNative(ev),
        ) => {
            let principal_hex = hex_lower(principal.as_bytes());
            let state_tag = match ev.action {
                NotificationAction::SetMode(mode) => format!("mode:{mode:?}"),
                NotificationAction::SetReadThrough(Some(v)) => format!("read_through:{}", v.get()),
                NotificationAction::SetReadThrough(None) => "read_through:cleared".to_owned(),
            };
            let entity_id = format!("pr:{}", pull_request.get());
            let summary = format!("pref pr={} {state_tag} v={version}", pull_request.get());
            let digest = payload_commitment(&state_tag, version, &summary, &principal_hex);
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::Notifications,
                    entity_id,
                    scope_key: principal_hex.clone(),
                },
                ForgeRowValue {
                    payload_digest: digest,
                    state_tag,
                    version,
                    visibility_principal: principal_hex,
                    summary,
                },
            ));
        }
        (
            AggregateId::AgentCredential(cred_id),
            ForgeEventPayload::AgentCredentialChangedNative(ev),
        ) => {
            let agent_hex = hex_lower(ev.action.grant().agent.as_bytes());
            let state_tag = if ev.action.is_revocation() {
                "revoked"
            } else {
                "active"
            };
            let entity_id = format!("cred:{}", hex_lower(cred_id.as_bytes()));
            let summary =
                format!("cred={entity_id} agent={agent_hex} state={state_tag} v={version}");
            let digest = payload_commitment(state_tag, version, &summary, &agent_hex);
            rows.push((
                ForgeRowKey {
                    domain: ForgeViewDomain::Graph007Coordination,
                    entity_id,
                    scope_key: agent_hex.clone(),
                },
                ForgeRowValue {
                    payload_digest: digest,
                    state_tag: state_tag.to_owned(),
                    version,
                    visibility_principal: agent_hex,
                    summary,
                },
            ));
        }
        _ => {}
    }
    rows
}

/// Folds a slice of canonical [`HistoricalBatch`] records into a complete
/// canonical [`ZSetState`] (retracting prior versions per `(domain, entity_id, scope_key)`).
///
/// # Errors
/// Returns [`IvmError`] only on arithmetic overflow.
pub fn build_canonical_forge_zset(
    history: &[HistoricalBatch],
) -> Result<ZSetState<ForgeRowKey, ForgeRowValue>, IvmError> {
    let mut latest_by_key: BTreeMap<ForgeRowKey, ForgeRowValue> = BTreeMap::new();
    for batch in history {
        for event in &batch.forge_events {
            for (key, value) in project_canonical_forge_event(event) {
                latest_by_key.insert(key, value);
            }
        }
    }
    let mut state = ZSetState::new();
    for (key, value) in latest_by_key {
        state.insert_multiplicity(key, value, 1)?;
    }
    Ok(state)
}

/// Incremental history suffix stopping at a known predecessor authority head.
#[derive(Clone, Debug)]
pub struct IncrementalHistorySlice {
    pub current_head_id: RepositoryAuthorityHeadId,
    pub current_head_generation: u64,
    pub reached_stop_head: bool,
    pub batches: Vec<HistoricalBatch>,
}

/// Result of one [`OneNode::sync_forge_projections_in`] execution.
#[derive(Clone, Debug)]
pub struct ForgeProjectionSyncOutcome {
    pub report: ForgeDeltaApplyReport,
    pub decision: IvmModeDecision,
    pub telemetry: IvmTelemetryReceipt,
    /// Exact number of newly committed canonical batches scanned (proves zero
    /// full-authority replay on incremental advances).
    pub incremental_batches_scanned: u64,
}

/// Read-only reconciliation outcome for `fg doctor --check-projections`.
#[derive(Clone, Debug)]
pub struct ProjectionDoctorReport {
    pub storage_path: PathBuf,
    pub initialized: bool,
    pub reconciliation: Option<ReconciliationReport>,
    pub canonical_head: String,
    pub canonical_head_generation: u64,
    pub card: GalaxyBrainCard,
}

/// Result of one Git tree-diff IVM evaluation on [`OneNode`].
#[derive(Clone, Debug)]
pub struct TreeIvmRefreshOutcome {
    pub delta_outcome: TreeDeltaOutcome,
    pub decision: IvmModeDecision,
    pub telemetry: IvmTelemetryReceipt,
}

/// Pure-Rust [`TreeReader`] directly backed by [`OneNode`]'s verified
/// `ObjectFabric` for both SHA-1 and SHA-256 Git objects.
pub struct NodeFabricTreeReader<'a> {
    node: &'a OneNode,
    parse_limits: ParseLimits,
}

impl<'a> NodeFabricTreeReader<'a> {
    /// Creates a new verified object-fabric tree reader for `node`.
    #[must_use]
    pub fn new(node: &'a OneNode) -> Self {
        let mut parse_limits = ParseLimits::default();
        parse_limits.tree_reference_bytes = match node.object_format {
            GitHashAlgorithm::Sha1 => 20,
            GitHashAlgorithm::Sha256 => 32,
        };
        Self { node, parse_limits }
    }

    fn decode_oid(&self, raw: &[u8]) -> Result<GitOid, IvmError> {
        let hex = hex_lower(raw);
        GitOid::from_hex(self.node.object_format, &hex)
            .map_err(|e| IvmError::Source(format!("invalid tree entry oid: {e}")))
    }
}

impl TreeReader for NodeFabricTreeReader<'_> {
    fn read_tree(&self, tree_oid: GitOid) -> Result<Vec<RawTreeEntry>, IvmError> {
        let verified = self
            .node
            .read_git_object(tree_oid)
            .map_err(|e| IvmError::Source(format!("read tree {tree_oid}: {e}")))?;
        if verified.envelope().object_kind() != ObjectKind::Tree {
            return Err(IvmError::Source(format!(
                "object {tree_oid} is not a Git tree"
            )));
        }
        let parsed = parse_tree(
            verified.payload(),
            AcceptanceProfile::GitCompatibleImport,
            &self.parse_limits,
        )
        .map_err(|e| IvmError::Source(format!("parse tree {tree_oid}: {e}")))?;
        let mut out = Vec::with_capacity(parsed.len());
        for entry in parsed {
            out.push(RawTreeEntry {
                name: entry.name,
                mode: TreeEntryMode::from_octal_bytes(&entry.mode),
                oid: self.decode_oid(&entry.object_id)?,
            });
        }
        Ok(out)
    }

    fn classify_blob(
        &self,
        blob_oid: GitOid,
        policy: &TreeDiffPolicy,
    ) -> Result<BlobClassification, IvmError> {
        match self.node.read_git_object(blob_oid) {
            Ok(verified) => {
                if verified.envelope().object_kind() != ObjectKind::Blob {
                    return Err(IvmError::Source(format!(
                        "object {blob_oid} is not a Git blob"
                    )));
                }
                Ok(classify_blob_bytes(
                    verified.payload(),
                    policy.max_file_bytes,
                    policy.skip_binary,
                ))
            }
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("too large") || msg.contains("exceeds") || msg.contains("limit") {
                    Ok(BlobClassification::Oversized {
                        byte_len: policy.max_file_bytes.saturating_add(1),
                    })
                } else {
                    Err(IvmError::Source(format!("read blob {blob_oid}: {msg}")))
                }
            }
        }
    }
}

impl OneNode {
    /// Canonical filesystem path of this node's derived Z-set forge SQLite DB.
    #[must_use]
    pub fn ivm_forge_projection_path(&self) -> PathBuf {
        self.fabric
            .root()
            .join("projections")
            .join(IVM_FORGE_PROJECTION_FILENAME)
    }

    /// Walks the authenticated `capsule_history` predecessor chain backward and
    /// stops IMMEDIATELY upon reaching `stop_at_head` — reading `O(|new batches|)`
    /// rather than replaying full repository authority history!
    ///
    /// # Errors
    /// Returns [`AdmissionMaterializationRefusal`] if canonical authority or
    /// evidence frames are unavailable or corrupted.
    pub async fn snapshot_history_since_in(
        &self,
        request: &NodeRequestContext,
        stop_at_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<IncrementalHistorySlice, AdmissionMaterializationRefusal> {
        let basis = self.projection_basis_in(request).await?;
        let (slice, _) = self
            .projection_history_in(request, &basis, HistoryWindow::Incremental(stop_at_head))
            .await?;
        Ok(slice)
    }

    async fn projection_basis_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<PublicationBasis, AdmissionMaterializationRefusal> {
        let HeadRead::Present(receipt) =
            AsyncAuthorityStore::read_head(&self.authority, request.authority(), &self.head_key)
                .await
                .map_err(AdmissionMaterializationRefusal::Authority)?
        else {
            return Err(AdmissionMaterializationRefusal::DecisionHistoryUnbound);
        };
        let authenticated = AsyncAuthorityStore::authenticate_head_receipt(
            &self.authority,
            request.authority(),
            &receipt,
        )
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?;
        let body = authenticated
            .body()
            .map_err(AdmissionMaterializationRefusal::HeadBody)?;
        Ok(PublicationBasis::new(authority_head_id(&body)?, body))
    }

    // Both delta selection and fallback walk the same immutable head.
    // Complete walks retain the authority replay bound in predecessor_in.
    async fn projection_history_in(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        window: HistoryWindow,
    ) -> Result<(IncrementalHistorySlice, Option<u64>), AdmissionMaterializationRefusal> {
        let mut successor = basis.body().clone();
        let current_head_id = basis.id();
        let current_head_generation = successor.generation.get();
        let mut successor_id = current_head_id;
        let mut walked = 0_usize;
        let mut batches = Vec::new();
        let mut stop_generation = None;
        let is_cancelled = || request.authority().checkpoint().is_err();

        loop {
            if let HistoryWindow::Incremental(stop_at_head) = &window {
                if *stop_at_head == Some(successor_id) {
                    // Validate metadata against the actual ancestor even
                    // when all intervening edges were checkpoints.
                    stop_generation = Some(successor.generation.get());
                    break;
                }
                if batches.len() >= MAX_INCREMENTAL_FORGE_BATCHES {
                    break;
                }
            }
            let (basis, batch) = match capsule_history::predecessor_in(
                &self.authority,
                request.authority(),
                &successor,
                &mut walked,
                &is_cancelled,
            )
            .await?
            {
                capsule_history::HistoryStep::Genesis => break,
                capsule_history::HistoryStep::Checkpoint { predecessor, .. } => {
                    successor_id = predecessor.id();
                    successor = predecessor.body().clone();
                    continue;
                }
                capsule_history::HistoryStep::Decision { predecessor, batch } => {
                    (predecessor, batch)
                }
            };
            let batch_id = successor
                .decision_tail_id
                .ok_or(AdmissionMaterializationRefusal::DecisionHistoryUnbound)?;
            let predecessor_id = basis.id();
            let predecessor = basis.body();
            let mut forge_events = Vec::new();
            for record in &batch.committed_rcrs {
                fgit_admission::merge::native::history::verify_record_evidence(
                    &self.authority,
                    request.authority(),
                    self.repository_id,
                    record,
                    &is_cancelled,
                )
                .await
                .map_err(|error| AdmissionMaterializationRefusal::Delivery(Box::new(error)))?;
                match read_evidence_body_in::<_, CanonicalForgeEventBatch, _>(
                    &self.authority,
                    request.authority(),
                    self.repository_id,
                    ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
                    record.forge_event_batch_root,
                    &is_cancelled,
                )
                .await
                {
                    Ok(events) => forge_events.extend(events.events),
                    Err(AdmissionMaterializationRefusal::CanonicalFrame(_)) => {
                        let evidence = read_evidence_body_in::<_, AdmissionForgeEventEvidence, _>(
                            &self.authority,
                            request.authority(),
                            self.repository_id,
                            ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
                            record.forge_event_batch_root,
                            &is_cancelled,
                        )
                        .await?;
                        if !evidence
                            .is_empty()
                            .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?
                        {
                            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                                RefusalCode::EvidenceInvalid,
                            ));
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            batches.push(HistoricalBatch {
                batch_id,
                resulting_head_id: successor_id,
                resulting_head_generation: successor.generation,
                batch,
                forge_events,
                ref_updates: Vec::new(),
            });
            successor = predecessor.clone();
            successor_id = predecessor_id;
        }
        batches.reverse();
        Ok((
            IncrementalHistorySlice {
                current_head_id,
                current_head_generation,
                reached_stop_head: stop_generation.is_some(),
                batches,
            },
            stop_generation,
        ))
    }

    /// Synchronizes `<storage_root>/projections/ivm_forge.fsqlite` incrementally
    /// from ONLY newly committed canonical forge decision batches since the
    /// stored watermark, governed by the compiled A11 `IVM_MAINTENANCE_MATRIX`
    /// and failing closed to a clean canonical rebuild on any non-ancestor jump,
    /// corruption, underflow, schema mismatch, or budget exceedance.
    ///
    /// # Errors
    /// Returns [`IvmError`] on authority unavailability, cancellation, or SQLite failure.
    pub async fn sync_forge_projections_in(
        &self,
        request: &NodeRequestContext,
        max_delta_tuples: usize,
    ) -> Result<ForgeProjectionSyncOutcome, IvmError> {
        let started = Instant::now();
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(|e| IvmError::Source(format!("cell read refused: {e}")))?;

        let cx = request
            .authority()
            .attached_native_cx()
            .ok_or_else(|| IvmError::Source("missing attached asupersync native Cx".to_owned()))?;
        let lease = ProjectionLease::acquire(
            &self.ivm_forge_projection_path(),
            Location::Forge,
            request,
            &cx,
        )
        .await?;
        let damaged = lease.prepare_write(request, &cx, false)?;
        let mut store = IvmProjectionStore::open_file(lease.path(), "fresh")?;
        let result = self
            .sync_open_projection_in(request, max_delta_tuples, &cx, &mut store, damaged, started)
            .await;
        // Close on every path, including schema, history, delta and card failures.
        store.close(&cx).await?;
        if !request.is_live() {
            return Err(IvmError::Cancelled);
        }
        result
    }

    async fn sync_open_projection_in(
        &self,
        request: &NodeRequestContext,
        max_delta_tuples: usize,
        native_cx: &asupersync::Cx,
        store: &mut IvmProjectionStore,
        mut corrupt_store_recovered: bool,
        started: Instant,
    ) -> Result<ForgeProjectionSyncOutcome, IvmError> {
        store.install_schema(native_cx).await?;
        let incarnation_str = hex_lower(self.repository_incarnation_id.as_bytes());
        let existing_wm = match store.load_watermark(native_cx).await {
            Ok(wm) => wm,
            Err(IvmError::CorruptStore(_)) => {
                corrupt_store_recovered = true;
                None
            }
            Err(error) => return Err(error),
        };
        let prev_head_id = existing_wm
            .as_ref()
            .and_then(|wm| stored_head(&wm.authority_head));
        let basis = self
            .projection_basis_in(request)
            .await
            .map_err(|err| IvmError::Source(format!("projection basis: {err}")))?;
        let (slice, stop_generation) = self
            .projection_history_in(request, &basis, HistoryWindow::Incremental(prev_head_id))
            .await
            .map_err(|err| IvmError::Source(format!("projection history: {err}")))?;

        let current_head_hex = head_hex(slice.current_head_id);
        let git_sha = synthetic_git_sha_for_head(self.object_format, &current_head_hex);
        let watermark_before = existing_wm
            .as_ref()
            .and_then(|w| w.last_position)
            .map_or(0, ProjectionPosition::get);
        let total_existing_rows = store.total_row_count(native_cx).await?;
        let stored_digest_matches_wm = match &existing_wm {
            None => true,
            Some(w) => match store.stored_reconciliation_digest(native_cx).await {
                Ok(digest) => digest == w.reconciliation_digest,
                Err(IvmError::CorruptStore(_)) => false,
                Err(error) => return Err(error),
            },
        };
        let (watermark_intact, is_strict_ancestor) = match &existing_wm {
            None => (!corrupt_store_recovered && total_existing_rows == 0, true),
            Some(w) => (
                !corrupt_store_recovered
                    && prev_head_id.is_some()
                    && stop_generation
                        .is_none_or(|generation| w.authority_head_generation == generation)
                    && stored_digest_matches_wm
                    && w.schema_generation == fgit_projection::ivm::IVM_SCHEMA_GENERATION
                    && w.source_incarnation == incarnation_str,
                slice.reached_stop_head,
            ),
        };

        // If already caught up at the exact canonical head with an intact watermark,
        // emit an exact zero-work incremental_delta receipt without touching storage!
        if existing_wm.is_some()
            && watermark_intact
            && prev_head_id == Some(slice.current_head_id)
            && slice.batches.is_empty()
        {
            let decision = decide_ivm_mode(&IvmModeDecisionInput {
                changed_items: 0,
                total_items: total_existing_rows.max(1),
                delta_tuples: 0,
                max_delta_tuples: max_delta_tuples as u64,
                is_strict_ancestor: true,
                watermark_intact: true,
                retraction_underflow_detected: false,
                calibration_samples: 64,
                min_calibration_samples: 16,
                object_format: self.object_format.as_str().to_owned(),
                git_sha,
                claim_id: "CLAIM-IVM-FORGE-001".to_owned(),
                evidence_id: format!("ev-forge-noop-{}", slice.current_head_generation),
                trace_id: format!("trace-forge-noop-{}", slice.current_head_generation),
            })?;
            let rec_digest = existing_wm
                .as_ref()
                .map_or_else(String::new, |w| w.reconciliation_digest.clone());
            let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            let telemetry = IvmTelemetryReceipt {
                ivm_mode: IvmExecutionMode::IncrementalDelta,
                changed_files: 0,
                subtrees_visited: 0,
                subtrees_skipped_unchanged: 0,
                skipped_oversized: 0,
                skipped_binary: 0,
                skipped_symlinks: 0,
                skipped_gitlinks: 0,
                delta_tuples_applied: 0,
                watermark_before,
                watermark_after: watermark_before,
                fallback_reason: None,
                elapsed_us,
                reconciliation_digest: rec_digest.clone(),
                galaxy_brain_card_sha256: decision.card.card_sha256.clone(),
                galaxy_brain_card_json: decision.card.to_canonical_json(),
            };
            return Ok(ForgeProjectionSyncOutcome {
                report: ForgeDeltaApplyReport {
                    applied: false,
                    idempotent_replay: true,
                    tuples_applied: 0,
                    watermark_before,
                    watermark_after: watermark_before,
                    reconciliation_digest: rec_digest,
                },
                decision,
                telemetry,
                incremental_batches_scanned: 0,
            });
        }

        let new_events_count: u64 = slice
            .batches
            .iter()
            .map(|b| b.forge_events.len() as u64)
            .sum();
        let decision = decide_ivm_mode(&IvmModeDecisionInput {
            changed_items: new_events_count,
            total_items: if existing_wm.is_some() {
                total_existing_rows.max(1)
            } else {
                0
            },
            delta_tuples: new_events_count.saturating_mul(2),
            max_delta_tuples: max_delta_tuples as u64,
            is_strict_ancestor,
            watermark_intact,
            retraction_underflow_detected: false,
            calibration_samples: 64,
            min_calibration_samples: 16,
            object_format: self.object_format.as_str().to_owned(),
            git_sha: git_sha.clone(),
            claim_id: "CLAIM-IVM-FORGE-001".to_owned(),
            evidence_id: format!("ev-forge-sync-{}", slice.current_head_generation),
            trace_id: format!("trace-forge-sync-{}", slice.current_head_generation),
        })?;

        let incremental_batches_scanned = slice.batches.len() as u64;
        let mut final_decision = decision;
        let mut apply_result: Option<ForgeDeltaApplyReport> = None;

        if final_decision.mode == IvmExecutionMode::IncrementalDelta {
            // Apply ONLY the newly committed batches incrementally (ZERO full-authority replay!).
            let mut next_seq = watermark_before;
            let mut last_report = ForgeDeltaApplyReport {
                applied: false,
                idempotent_replay: false,
                tuples_applied: 0,
                watermark_before,
                watermark_after: watermark_before,
                reconciliation_digest: existing_wm
                    .as_ref()
                    .map_or_else(String::new, |w| w.reconciliation_digest.clone()),
            };
            let mut total_tuples = 0u64;
            let mut incremental_failed_underflow = false;
            let mut incremental_failed_other = false;

            for batch in &slice.batches {
                next_seq = next_seq.saturating_add(1);
                let mut delta = ZSetDelta::new();
                // Track in-batch replacements so multiple updates to the same key inside
                // one batch compose cleanly against the persisted pre-batch SQLite value.
                let mut in_batch_latest: BTreeMap<ForgeRowKey, ForgeRowValue> = BTreeMap::new();
                for event in &batch.forge_events {
                    for (key, new_val) in project_canonical_forge_event(event) {
                        if let Some(prev_in_batch) =
                            in_batch_latest.insert(key.clone(), new_val.clone())
                        {
                            delta.retract(key.clone(), prev_in_batch)?;
                        } else {
                            let stored_rows =
                                store.lookup_active_rows_for_key(native_cx, &key).await?;
                            for (old_val, old_weight) in stored_rows {
                                let neg = i64::try_from(old_weight)
                                    .ok()
                                    .and_then(i64::checked_neg)
                                    .ok_or(IvmError::WeightOverflow {
                                        context: "node_retract_stored",
                                    })?;
                                delta.add_weight(key.clone(), old_val, neg)?;
                            }
                        }
                        delta.insert(key, new_val)?;
                    }
                }
                let batch_head_hex = head_hex(batch.resulting_head_id);
                let forge_batch = ForgeDeltaBatch {
                    seq: ProjectionPosition::new(next_seq),
                    source_incarnation: incarnation_str.clone(),
                    authority_head: batch_head_hex,
                    authority_head_generation: batch.resulting_head_generation.get(),
                    delta,
                };
                match store.apply_forge_delta_batch(native_cx, &forge_batch).await {
                    Ok(rep) => {
                        total_tuples = total_tuples.saturating_add(rep.tuples_applied);
                        last_report = rep;
                    }
                    Err(IvmError::RetractionUnderflow { .. }) => {
                        incremental_failed_underflow = true;
                        break;
                    }
                    Err(
                        IvmError::DigestConflict { .. }
                        | IvmError::Watermark(_)
                        | IvmError::SchemaGenerationMismatch { .. }
                        | IvmError::CorruptStore(_),
                    ) => {
                        incremental_failed_other = true;
                        break;
                    }
                    Err(fatal) => return Err(fatal),
                }
            }

            if !incremental_failed_underflow && !incremental_failed_other {
                // A checkpoint at the tip contributes no decision batch.
                // Bind the image to the selected head only after its last
                // actual decision is installed, including on a retry.
                let last_head = slice
                    .batches
                    .last()
                    .map(|b| b.resulting_head_id)
                    .or(prev_head_id);
                if last_head != Some(slice.current_head_id) {
                    let prior = store.load_watermark(native_cx).await?.ok_or_else(|| {
                        IvmError::CorruptStore("missing checkpoint predecessor".into())
                    })?;
                    if stored_head(&prior.authority_head) != last_head
                        || prior.source_incarnation != incarnation_str
                        || prior.last_position.map_or(0, ProjectionPosition::get) != next_seq
                        || prior.reconciliation_digest != last_report.reconciliation_digest
                    {
                        return Err(IvmError::CorruptStore(
                            "wrong checkpoint predecessor".into(),
                        ));
                    }
                    store
                        .advance_checkpoint(
                            native_cx,
                            &prior,
                            &current_head_hex,
                            slice.current_head_generation,
                        )
                        .await?;
                    last_report.applied = true;
                    last_report.idempotent_replay = false;
                }
                last_report.watermark_before = watermark_before;
                last_report.tuples_applied = total_tuples;
                apply_result = Some(last_report);
            } else {
                // Fail-closed fallback: recompute A11 decision with corruption/underflow signal!
                final_decision = decide_ivm_mode(&IvmModeDecisionInput {
                    changed_items: new_events_count,
                    total_items: total_existing_rows.max(1),
                    delta_tuples: new_events_count.saturating_mul(2),
                    max_delta_tuples: max_delta_tuples as u64,
                    is_strict_ancestor,
                    watermark_intact: !incremental_failed_other,
                    retraction_underflow_detected: incremental_failed_underflow,
                    calibration_samples: 64,
                    min_calibration_samples: 16,
                    object_format: self.object_format.as_str().to_owned(),
                    git_sha,
                    claim_id: "CLAIM-IVM-FORGE-001".to_owned(),
                    evidence_id: format!("ev-forge-fallback-{}", slice.current_head_generation),
                    trace_id: format!("trace-forge-fallback-{}", slice.current_head_generation),
                })?;
            }
        }

        let report = match apply_result {
            Some(rep) => rep,
            None => {
                // Clean full rebuild from canonical authority history.
                let (full, _) = self
                    .projection_history_in(request, &basis, HistoryWindow::Complete)
                    .await
                    .map_err(|err| IvmError::Source(format!("full projection history: {err}")))?;
                let canonical = build_canonical_forge_zset(&full.batches)?;
                let target_pos = ProjectionPosition::new(full.batches.len() as u64);
                let rebuild_target = FullRebuildTarget {
                    source_incarnation: &incarnation_str,
                    authority_head: &current_head_hex,
                    authority_head_generation: slice.current_head_generation,
                    target_position: target_pos,
                    mode: final_decision.mode,
                };
                store
                    .full_rebuild_from_canonical(native_cx, &rebuild_target, &canonical)
                    .await?
            }
        };

        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let telemetry = IvmTelemetryReceipt {
            ivm_mode: final_decision.mode,
            changed_files: new_events_count,
            subtrees_visited: 0,
            subtrees_skipped_unchanged: 0,
            skipped_oversized: 0,
            skipped_binary: 0,
            skipped_symlinks: 0,
            skipped_gitlinks: 0,
            delta_tuples_applied: report.tuples_applied,
            watermark_before: report.watermark_before,
            watermark_after: report.watermark_after,
            fallback_reason: final_decision.fallback_reason,
            elapsed_us,
            reconciliation_digest: report.reconciliation_digest.clone(),
            galaxy_brain_card_sha256: final_decision.card.card_sha256.clone(),
            galaxy_brain_card_json: final_decision.card.to_canonical_json(),
        };

        Ok(ForgeProjectionSyncOutcome {
            report,
            decision: final_decision,
            telemetry,
            incremental_batches_scanned,
        })
    }

    /// Queries one projected forge domain AFTER canonical read authorization
    /// and strict principal-scoped row filtering (`AGENTS.md` §5.1, §8).
    ///
    /// # Errors
    /// Returns [`IvmError`] on read/head refusal or SQLite error.
    pub async fn query_forge_projection_in(
        &self,
        request: &NodeRequestContext,
        domain: ForgeViewDomain,
        caller: Option<PrincipalId>,
        limit: usize,
    ) -> Result<Vec<ProjectedForgeRow>, IvmError> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(|e| IvmError::Source(format!("cell read refused: {e}")))?;
        let authenticated = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|e| IvmError::Source(format!("authority head: {e}")))?;
        let body = authenticated
            .body()
            .map_err(|e| IvmError::Source(format!("head body: {e}")))?;
        let current_head =
            authority_head_id(&body).map_err(|e| IvmError::Source(format!("head id: {e}")))?;
        let expected_head_hex = head_hex(current_head);

        let proj_path = self.ivm_forge_projection_path();
        if !proj_path.exists() {
            return Ok(Vec::new());
        }
        let native_cx_owned = request
            .authority()
            .attached_native_cx()
            .ok_or_else(|| IvmError::Source("missing attached asupersync native Cx".to_owned()))?;
        let native_cx = &native_cx_owned;
        let lease =
            ProjectionLease::acquire(&proj_path, Location::Forge, request, native_cx).await?;
        lease.require_existing()?;
        let store = IvmProjectionStore::open_file(lease.path(), expected_head_hex.clone())?;
        let caller_hex = caller.map(|p| hex_lower(p.as_bytes()));
        let res = async {
            // The store checks schema and head. Only the node also knows
            // which repository incarnation and generation it authenticated.
            // Hold the same lease across this check, the row scan and close.
            if let Some(wm) = store.load_watermark(native_cx).await?
                && wm.authority_head == expected_head_hex
                && (wm.authority_head_generation != body.generation.get()
                    || wm.source_incarnation
                        != hex_lower(self.repository_incarnation_id.as_bytes()))
            {
                return Err(IvmError::CorruptStore(
                    "projection source disagrees with authenticated head".to_owned(),
                ));
            }
            store
                .query_domain_authorized(native_cx, &expected_head_hex, domain, limit, |_k, v| {
                    if v.visibility_principal.is_empty() {
                        return true;
                    }
                    match &caller_hex {
                        None => true, // Trusted-local admin boundary.
                        Some(c) => &v.visibility_principal == c,
                    }
                })
                .await
        }
        .await;
        store.close(native_cx).await?;
        if !request.is_live() {
            return Err(IvmError::Cancelled);
        }
        res
    }

    /// Read-only reconciliation verifier for `fg doctor --check-projections`.
    /// Never creates, modifies, or auto-repairs the projection SQLite file.
    ///
    /// # Errors
    /// Returns [`IvmError`] only on canonical authority read failure or cancellation.
    pub async fn verify_forge_projections_reconciliation_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<ProjectionDoctorReport, IvmError> {
        let authenticated = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|e| IvmError::Source(format!("authority head: {e}")))?;
        let body = authenticated
            .body()
            .map_err(|e| IvmError::Source(format!("head body: {e}")))?;
        let current_head =
            authority_head_id(&body).map_err(|e| IvmError::Source(format!("head id: {e}")))?;
        let current_head_hex = head_hex(current_head);
        let current_gen = body.generation.get();
        let basis = PublicationBasis::new(current_head, body);
        let git_sha = synthetic_git_sha_for_head(self.object_format, &current_head_hex);

        let proj_path = self.ivm_forge_projection_path();
        if !proj_path.exists() {
            let decision = decide_ivm_mode(&IvmModeDecisionInput {
                changed_items: 0,
                total_items: 0,
                delta_tuples: 0,
                max_delta_tuples: DEFAULT_MAX_DELTA_TUPLES as u64,
                is_strict_ancestor: true,
                watermark_intact: false,
                retraction_underflow_detected: false,
                calibration_samples: 64,
                min_calibration_samples: 16,
                object_format: self.object_format.as_str().to_owned(),
                git_sha,
                claim_id: "CLAIM-IVM-DOCTOR-001".to_owned(),
                evidence_id: format!("ev-doctor-proj-uninit-{current_gen}"),
                trace_id: format!("trace-doctor-proj-uninit-{current_gen}"),
            })?;
            return Ok(ProjectionDoctorReport {
                storage_path: proj_path,
                initialized: false,
                reconciliation: None,
                canonical_head: current_head_hex,
                canonical_head_generation: current_gen,
                card: decision.card,
            });
        }

        let (full, _) = self
            .projection_history_in(request, &basis, HistoryWindow::Complete)
            .await
            .map_err(|e| IvmError::Source(format!("canonical history: {e}")))?;
        let canonical = build_canonical_forge_zset(&full.batches)?;

        let native_cx_owned = request
            .authority()
            .attached_native_cx()
            .ok_or_else(|| IvmError::Source("missing attached asupersync native Cx".to_owned()))?;
        let native_cx = &native_cx_owned;
        let lease =
            ProjectionLease::acquire(&proj_path, Location::Forge, request, native_cx).await?;
        lease.require_existing()?;
        let store = IvmProjectionStore::open_file(lease.path(), current_head_hex.clone())?;
        let reconciliation = async {
            let watermark = store.load_watermark(native_cx).await?;
            let mut report = store
                .reconcile_against_canonical(native_cx, &canonical)
                .await?;
            // Equal rows alone cannot attest to a checkpoint or a ref-only advance.
            report.matched &= report.authority_head == current_head_hex
                && report.schema_generation == fgit_projection::ivm::IVM_SCHEMA_GENERATION
                && report.watermark_position == full.batches.len() as u64
                && watermark.is_some_and(|wm| {
                    wm.authority_head_generation == current_gen
                        && wm.source_incarnation
                            == hex_lower(self.repository_incarnation_id.as_bytes())
                });
            Ok::<_, IvmError>(report)
        }
        .await;
        store.close(native_cx).await?;
        if !request.is_live() {
            return Err(IvmError::Cancelled);
        }
        let reconciliation = reconciliation?;

        let decision = decide_ivm_mode(&IvmModeDecisionInput {
            changed_items: 0,
            total_items: canonical.len().max(1) as u64,
            delta_tuples: 0,
            max_delta_tuples: DEFAULT_MAX_DELTA_TUPLES as u64,
            is_strict_ancestor: reconciliation.authority_head == current_head_hex,
            watermark_intact: reconciliation.matched,
            retraction_underflow_detected: false,
            calibration_samples: 64,
            min_calibration_samples: 16,
            object_format: self.object_format.as_str().to_owned(),
            git_sha,
            claim_id: "CLAIM-IVM-DOCTOR-001".to_owned(),
            evidence_id: format!("ev-doctor-proj-{current_gen}"),
            trace_id: format!("trace-doctor-proj-{current_gen}"),
        })?;

        Ok(ProjectionDoctorReport {
            storage_path: proj_path,
            initialized: true,
            reconciliation: Some(reconciliation),
            canonical_head: current_head_hex,
            canonical_head_generation: current_gen,
            card: decision.card,
        })
    }

    /// Resolves a Git commit OID to its root tree OID via the verified object fabric.
    ///
    /// # Errors
    /// Returns [`IvmError::Source`] if the commit object is missing or malformed.
    pub fn resolve_commit_tree_oid(&self, commit_oid: GitOid) -> Result<GitOid, IvmError> {
        let verified = self
            .read_git_object(commit_oid)
            .map_err(|e| IvmError::Source(format!("read commit {commit_oid}: {e}")))?;
        if verified.envelope().object_kind() != ObjectKind::Commit {
            return Err(IvmError::Source(format!(
                "object {commit_oid} is not a Git commit"
            )));
        }
        let mut limits = ParseLimits::default();
        limits.tree_reference_bytes = match self.object_format {
            GitHashAlgorithm::Sha1 => 20,
            GitHashAlgorithm::Sha256 => 32,
        };
        let parsed = parse_commit(
            verified.payload(),
            AcceptanceProfile::GitCompatibleImport,
            &limits,
        )
        .map_err(|e| IvmError::Source(format!("parse commit {commit_oid}: {e}")))?;
        let raw_tree = parsed
            .tree_reference()
            .ok_or_else(|| IvmError::Source(format!("commit {commit_oid} missing tree header")))?;
        let hex = std::str::from_utf8(raw_tree)
            .map_err(|e| IvmError::Source(format!("non-utf8 commit tree hex: {e}")))?;
        GitOid::from_hex(self.object_format, hex)
            .map_err(|e| IvmError::Source(format!("invalid commit tree oid: {e}")))
    }

    /// Evaluates the exact `O(|changed subtrees|)` Git tree-diff Z-Set delta
    /// and compiled A11 `IVM_MAINTENANCE_MATRIX` decision between two commits
    /// on this node's verified `ObjectFabric` (supporting both SHA-1 & SHA-256).
    ///
    /// # Errors
    /// Returns [`IvmError`] on cancellation, hash mismatch, or missing objects.
    pub fn diff_commits_ivm(
        &self,
        request: &NodeRequestContext,
        prev_commit: Option<GitOid>,
        next_commit: GitOid,
        total_prev_files: u64,
        is_strict_ancestor: bool,
        policy: &TreeDiffPolicy,
    ) -> Result<TreeIvmRefreshOutcome, IvmError> {
        let started = Instant::now();
        let prev_tree = match prev_commit {
            Some(c) => Some(self.resolve_commit_tree_oid(c)?),
            None => None,
        };
        let next_tree = self.resolve_commit_tree_oid(next_commit)?;
        let reader = NodeFabricTreeReader::new(self);
        let mut is_cancelled = || request.authority().checkpoint().is_err();
        let mut budget_exceeded = false;
        let delta_outcome =
            match diff_git_trees(prev_tree, next_tree, &reader, policy, &mut is_cancelled) {
                Ok(out) => out,
                Err(IvmError::BudgetExceeded { .. }) => {
                    budget_exceeded = true;
                    TreeDeltaOutcome {
                        delta: ZSetDelta::new(),
                        changed_files: policy.max_delta_tuples as u64 + 1,
                        subtrees_visited: 0,
                        subtrees_skipped_unchanged: 0,
                        skipped_oversized: 0,
                        skipped_binary: 0,
                        skipped_symlinks: 0,
                        skipped_gitlinks: 0,
                        omissions: Vec::new(),
                    }
                }
                Err(other) => return Err(other),
            };

        let decision = decide_ivm_mode(&IvmModeDecisionInput {
            changed_items: delta_outcome.changed_files,
            total_items: total_prev_files,
            delta_tuples: if budget_exceeded {
                policy.max_delta_tuples as u64 + 1
            } else {
                delta_outcome.delta.len() as u64
            },
            max_delta_tuples: policy.max_delta_tuples as u64,
            is_strict_ancestor,
            watermark_intact: prev_commit.is_some(),
            retraction_underflow_detected: false,
            calibration_samples: 64,
            min_calibration_samples: 16,
            object_format: self.object_format.as_str().to_owned(),
            git_sha: next_commit.to_string(),
            claim_id: "CLAIM-IVM-TREE-001".to_owned(),
            evidence_id: format!("ev-tree-{}", &next_commit.to_string()[..12]),
            trace_id: format!("trace-tree-{}", &next_commit.to_string()[..12]),
        })?;

        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let telemetry = IvmTelemetryReceipt {
            ivm_mode: decision.mode,
            changed_files: delta_outcome.changed_files,
            subtrees_visited: delta_outcome.subtrees_visited,
            subtrees_skipped_unchanged: delta_outcome.subtrees_skipped_unchanged,
            skipped_oversized: delta_outcome.skipped_oversized,
            skipped_binary: delta_outcome.skipped_binary,
            skipped_symlinks: delta_outcome.skipped_symlinks,
            skipped_gitlinks: delta_outcome.skipped_gitlinks,
            delta_tuples_applied: delta_outcome.delta.len() as u64,
            watermark_before: u64::from(prev_commit.is_some()),
            watermark_after: 1,
            fallback_reason: decision.fallback_reason,
            elapsed_us,
            reconciliation_digest: hex_lower(
                delta_outcome.delta.canonical_digest().bytes().as_bytes(),
            ),
            galaxy_brain_card_sha256: decision.card.card_sha256.clone(),
            galaxy_brain_card_json: decision.card.to_canonical_json(),
        };

        Ok(TreeIvmRefreshOutcome {
            delta_outcome,
            decision,
            telemetry,
        })
    }
}

/// Strictly read-only repository projection reconciliation helper invoked by
/// `fg doctor --check-projections`.
///
/// # Errors
/// Returns a typed error message if the repository cannot be opened or read.
pub fn check_repository_projections_at_storage(
    storage_root: &Path,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    resolution_input: Option<RepositoryResolutionInput>,
) -> Result<ProjectionDoctorReport, String> {
    let mut config = NodeConfig::new(storage_root.to_path_buf(), tenant_id, repository_id);
    if let Some(res) = resolution_input {
        config = config.with_resolution_input(res);
    }
    let node = OneNode::open_existing(config).map_err(|e| format!("open repository: {e}"))?;
    let request = node.request_context();
    let result = node
        .runtime()
        .block_on(node.verify_forge_projections_reconciliation_in(&request))
        .map_err(|e| e.to_string());
    let _ = node.shutdown();
    result
}
