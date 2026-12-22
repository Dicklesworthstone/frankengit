//! Position-addressed snapshot projection over immutable repository history.
//! Current disclosure policy governs historical reads. Native merge receipts
//! remain native identities; legacy digest-valued events are never cast to OIDs.
//! The PR table here is a legacy-digest compatibility view. Native lifecycle
//! streams have a separate typed frontier view; they are not fabricated into
//! rows whose required tip fields are internal Digests.

use crate::aggregate::{AggregateId, AggregateVersion, PullRequestNumber};
use crate::event::{ForgeEvent, ForgeEventBatch, ForgeEventPayload, NativeMerge};
use core::fmt;
use fgit_authority::AuthorityFailure;
use fgit_chronicle::{ChronicleRefusal, RepositoryCapsuleBody};
use fgit_codec::schema::{RepositoryAuthorityHeadBody, RepositoryDecisionBatchBody};
use fgit_codec::{CodecRefusal, CryptoBodyIdentity, body_id};
use fgit_types::{
    DecisionSequence, Digest, GitOid, HeadGeneration, PolicyEpoch, RepositoryAuthorityHeadId,
    RepositoryCapsuleId, RepositoryCommitId, RepositoryDecisionBatchId, RepositoryId,
    RepositorySequence,
};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MAX_REPLAY_BATCHES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum PositionTarget {
    Decision(DecisionSequence),
    Commit(RepositoryCommitId),
    Sequence(RepositorySequence),
    Head(RepositoryAuthorityHeadId),
    Capsule(RepositoryCapsuleId),
    Latest,
}
impl fmt::Display for PositionTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decision(seq) => write!(f, "decision:{seq}"),
            Self::Commit(id) => write!(f, "commit:{id}"),
            Self::Sequence(seq) => write!(f, "sequence:{seq}"),
            Self::Head(id) => write!(f, "head:{id}"),
            Self::Capsule(id) => write!(f, "capsule:{id}"),
            Self::Latest => f.write_str("latest"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PullRequestState {
    Open,
    /// Historical internal-digest event representation.
    Merged {
        merge_commit: Digest,
        target_tip_after: Digest,
    },
    Closed {
        withdrawn: bool,
    },
    /// A native merge carries its complete typed coordinates. The legacy
    /// snapshot tip fields are not rewritten with an invented digest encoding.
    MergedNative {
        merge: NativeMerge,
    },
}
impl fmt::Display for PullRequestState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => f.write_str("open"),
            Self::Merged { merge_commit, .. } => write!(f, "merged (commit: {merge_commit})"),
            Self::MergedNative { merge } => write!(f, "merged (commit: {})", merge.merge_commit),
            Self::Closed { withdrawn: true } => f.write_str("closed (withdrawn)"),
            Self::Closed { withdrawn: false } => f.write_str("closed (rejected)"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PullRequestSnapshot {
    pub number: PullRequestNumber,
    pub source_ref: Vec<u8>,
    pub target_ref: Vec<u8>,
    /// Historical digest-valued source tip. Native merge coordinates are in
    /// `PullRequestState::MergedNative`, not converted into this legacy field.
    pub source_tip: Digest,
    /// Historical digest-valued target position; see `state` for native merges.
    pub target_tip: Digest,
    pub state: PullRequestState,
    pub version: AggregateVersion,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckReceiptSnapshot {
    pub name: String,
    pub status: String,
    pub commit: Digest,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeSnapshot {
    pub target_position: PositionTarget,
    pub repository_id: RepositoryId,
    pub effective_decision_sequence: Option<DecisionSequence>,
    pub effective_head_id: RepositoryAuthorityHeadId,
    pub effective_head_generation: HeadGeneration,
    pub effective_committed_rcr_id: Option<RepositoryCommitId>,
    pub ref_root: Digest,
    pub forge_position_root: Digest,
    /// Retention commitment at this position. Only current authority can
    /// decide retention or authorize collection.
    pub retention_root: Digest,
    pub historical_policy_epoch: PolicyEpoch,
    pub refs: BTreeMap<Vec<u8>, GitOid>,
    /// Legacy-digest PR projection only; not a count of native PR streams.
    pub pull_requests: BTreeMap<PullRequestNumber, PullRequestSnapshot>,
    pub check_receipts: Vec<CheckReceiptSnapshot>,
    pub replayed_batches_count: usize,
    pub used_capsule_id: Option<RepositoryCapsuleId>,
}
impl ForgeSnapshot {
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "Forge Snapshot at {}\n  Repository: {}\n  Head: {} (gen {})\n  Decision Sequence: {}\n  Policy Epoch: {}\n  Retention Root: {}\n  Refs: {}\n  Pull Requests: {} (legacy projection only)\n  Replay Batches: {} (capsule: {})",
            self.target_position,
            self.repository_id,
            self.effective_head_id,
            self.effective_head_generation.get(),
            self.effective_decision_sequence
                .map_or("none".to_string(), |s| s.get().to_string()),
            self.historical_policy_epoch.get(),
            self.retention_root,
            self.refs.len(),
            self.pull_requests.len(),
            self.replayed_batches_count,
            self.used_capsule_id
                .map_or("genesis".to_string(), |c| c.to_string()),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotDisclosurePolicy {
    PermitAll,
    Restricted {
        allowed_refs: Option<BTreeSet<Vec<u8>>>,
        revoked_refs: BTreeSet<Vec<u8>>,
        allowed_prs: Option<BTreeSet<PullRequestNumber>>,
        revoked_prs: BTreeSet<PullRequestNumber>,
        repository_access_revoked: bool,
    },
}
impl SnapshotDisclosurePolicy {
    #[must_use]
    pub const fn permit_all() -> Self {
        Self::PermitAll
    }
    #[must_use]
    pub const fn with_revoked_refs(revoked_refs: BTreeSet<Vec<u8>>) -> Self {
        Self::Restricted {
            allowed_refs: None,
            revoked_refs,
            allowed_prs: None,
            revoked_prs: BTreeSet::new(),
            repository_access_revoked: false,
        }
    }
    #[must_use]
    pub const fn revoked_actor() -> Self {
        Self::Restricted {
            allowed_refs: None,
            revoked_refs: BTreeSet::new(),
            allowed_prs: None,
            revoked_prs: BTreeSet::new(),
            repository_access_revoked: true,
        }
    }
    pub fn filter_snapshot(
        &self,
        mut snapshot: ForgeSnapshot,
    ) -> Result<ForgeSnapshot, SnapshotRefusal> {
        match self {
            Self::PermitAll => Ok(snapshot),
            Self::Restricted {
                allowed_refs,
                revoked_refs,
                allowed_prs,
                revoked_prs,
                repository_access_revoked,
            } => {
                if *repository_access_revoked {
                    return Err(SnapshotRefusal::AccessDenied {
                        reason: "current repository access is revoked; historical state cannot be disclosed",
                    });
                }
                // The compatibility PR projection must obey the same current
                // source and target visibility as native historical PR reads.
                let visible = |name: &[u8]| {
                    !revoked_refs.contains(name)
                        && allowed_refs
                            .as_ref()
                            .is_none_or(|allowed| allowed.contains(name))
                };
                snapshot.refs.retain(|name, _| visible(name));
                snapshot.pull_requests.retain(|num, pr| {
                    !revoked_prs.contains(num)
                        && visible(&pr.source_ref)
                        && visible(&pr.target_ref)
                        && allowed_prs
                            .as_ref()
                            .is_none_or(|allowed| allowed.contains(num))
                });
                Ok(snapshot)
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefChange {
    Created(GitOid),
    Modified { before: GitOid, after: GitOid },
    Deleted(GitOid),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PullRequestChange {
    Opened(PullRequestSnapshot),
    HeadAdvanced {
        before: Digest,
        after: Digest,
    },
    Merged {
        merge_commit: Digest,
        target_tip_after: Digest,
    },
    Closed {
        withdrawn: bool,
    },
    MergedNative {
        merge: NativeMerge,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeSnapshotDiff {
    pub older_position: PositionTarget,
    pub newer_position: PositionTarget,
    pub ref_changes: BTreeMap<Vec<u8>, RefChange>,
    pub pr_changes: BTreeMap<PullRequestNumber, PullRequestChange>,
    pub policy_epoch_change: Option<(PolicyEpoch, PolicyEpoch)>,
    pub decision_sequence_delta: (Option<DecisionSequence>, Option<DecisionSequence>),
}
impl ForgeSnapshotDiff {
    #[must_use]
    pub fn diff(older: &ForgeSnapshot, newer: &ForgeSnapshot) -> Self {
        let mut ref_changes = BTreeMap::new();
        for (name, newer_oid) in &newer.refs {
            match older.refs.get(name) {
                None => {
                    ref_changes.insert(name.clone(), RefChange::Created(*newer_oid));
                }
                Some(older_oid) if older_oid != newer_oid => {
                    ref_changes.insert(
                        name.clone(),
                        RefChange::Modified {
                            before: *older_oid,
                            after: *newer_oid,
                        },
                    );
                }
                Some(_) => {}
            }
        }
        for (name, older_oid) in &older.refs {
            if !newer.refs.contains_key(name) {
                ref_changes.insert(name.clone(), RefChange::Deleted(*older_oid));
            }
        }
        let mut pr_changes = BTreeMap::new();
        for (num, newer_pr) in &newer.pull_requests {
            match older.pull_requests.get(num) {
                None => {
                    pr_changes.insert(*num, PullRequestChange::Opened(newer_pr.clone()));
                }
                Some(older_pr) => {
                    if older_pr.state != newer_pr.state {
                        match &newer_pr.state {
                            PullRequestState::Merged {
                                merge_commit,
                                target_tip_after,
                            } => {
                                pr_changes.insert(
                                    *num,
                                    PullRequestChange::Merged {
                                        merge_commit: *merge_commit,
                                        target_tip_after: *target_tip_after,
                                    },
                                );
                            }
                            PullRequestState::MergedNative { merge } => {
                                pr_changes.insert(
                                    *num,
                                    PullRequestChange::MergedNative {
                                        merge: merge.clone(),
                                    },
                                );
                            }
                            PullRequestState::Closed { withdrawn } => {
                                pr_changes.insert(
                                    *num,
                                    PullRequestChange::Closed {
                                        withdrawn: *withdrawn,
                                    },
                                );
                            }
                            PullRequestState::Open => {}
                        }
                    } else if older_pr.source_tip != newer_pr.source_tip {
                        pr_changes.insert(
                            *num,
                            PullRequestChange::HeadAdvanced {
                                before: older_pr.source_tip,
                                after: newer_pr.source_tip,
                            },
                        );
                    }
                }
            }
        }
        let policy_epoch_change = (older.historical_policy_epoch != newer.historical_policy_epoch)
            .then_some((older.historical_policy_epoch, newer.historical_policy_epoch));
        Self {
            older_position: older.target_position,
            newer_position: newer.target_position,
            ref_changes,
            pr_changes,
            policy_epoch_change,
            decision_sequence_delta: (
                older.effective_decision_sequence,
                newer.effective_decision_sequence,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotLimits {
    pub max_replay_batches: usize,
}
impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_replay_batches: DEFAULT_MAX_REPLAY_BATCHES,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotRefusal {
    TargetNotFound {
        target: PositionTarget,
    },
    TargetAheadOfAuthority {
        target: DecisionSequence,
        head_sequence: Option<DecisionSequence>,
    },
    ReplayBoundExceeded {
        limit: usize,
        attempted: usize,
    },
    AccessDenied {
        reason: &'static str,
    },
    ConsistencyMismatch {
        detail: String,
    },
    Authority(AuthorityFailure),
    Codec(CodecRefusal),
    Chronicle(ChronicleRefusal),
}
impl fmt::Display for SnapshotRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetNotFound { target } => write!(
                f,
                "target position {target} not found in repository history"
            ),
            Self::TargetAheadOfAuthority {
                target,
                head_sequence,
            } => write!(
                f,
                "target decision sequence {target} is ahead of authority head sequence {}",
                head_sequence.map_or("none".to_string(), |s| s.to_string())
            ),
            Self::ReplayBoundExceeded { limit, attempted } => write!(
                f,
                "replay bound exceeded: attempted {attempted} > limit {limit}"
            ),
            Self::AccessDenied { reason } => {
                write!(f, "snapshot access denied under current policy: {reason}")
            }
            Self::ConsistencyMismatch { detail } => {
                write!(f, "snapshot continuous consistency check failed: {detail}")
            }
            Self::Authority(failure) => write!(f, "authority store failure: {failure}"),
            Self::Codec(refusal) => write!(f, "codec refusal: {refusal}"),
            Self::Chronicle(refusal) => write!(f, "chronicle refusal: {refusal}"),
        }
    }
}
impl std::error::Error for SnapshotRefusal {}
impl From<AuthorityFailure> for SnapshotRefusal {
    fn from(value: AuthorityFailure) -> Self {
        Self::Authority(value)
    }
}
impl From<CodecRefusal> for SnapshotRefusal {
    fn from(value: CodecRefusal) -> Self {
        Self::Codec(value)
    }
}
impl From<ChronicleRefusal> for SnapshotRefusal {
    fn from(value: ChronicleRefusal) -> Self {
        Self::Chronicle(value)
    }
}

/// Apply the legacy PR compatibility view without converting native OIDs to
/// Digests. Native lifecycle events remain available in HistoricalBatch and
/// the separate native frontier API, never invented as legacy opened rows.
pub fn apply_forge_event_to_prs(
    prs: &mut BTreeMap<PullRequestNumber, PullRequestSnapshot>,
    event: &ForgeEvent,
) {
    if let AggregateId::PullRequest(num) = event.aggregate {
        match &event.payload {
            ForgeEventPayload::PullRequestOpened {
                source_ref,
                target_ref,
                source_tip,
                target_tip,
            } => {
                prs.insert(
                    num,
                    PullRequestSnapshot {
                        number: num,
                        source_ref: source_ref.clone(),
                        target_ref: target_ref.clone(),
                        source_tip: *source_tip,
                        target_tip: *target_tip,
                        state: PullRequestState::Open,
                        version: event.version,
                    },
                );
            }
            ForgeEventPayload::PullRequestHeadAdvanced { source_tip } => {
                if let Some(pr) = prs.get_mut(&num) {
                    pr.source_tip = *source_tip;
                    pr.version = event.version;
                }
            }
            ForgeEventPayload::MergeCommitted {
                merge_commit,
                target_tip_after,
                ..
            } => {
                if let Some(pr) = prs.get_mut(&num) {
                    pr.state = PullRequestState::Merged {
                        merge_commit: *merge_commit,
                        target_tip_after: *target_tip_after,
                    };
                    pr.target_tip = *target_tip_after;
                    pr.version = event.version;
                }
            }
            ForgeEventPayload::MergeCommittedNative(merge) => {
                if let Some(pr) = prs.get_mut(&num) {
                    pr.state = PullRequestState::MergedNative {
                        merge: merge.clone(),
                    };
                    pr.version = event.version;
                }
            }
            ForgeEventPayload::PullRequestClosed { withdrawn } => {
                if let Some(pr) = prs.get_mut(&num) {
                    pr.state = PullRequestState::Closed {
                        withdrawn: *withdrawn,
                    };
                    pr.version = event.version;
                }
            }
            ForgeEventPayload::PullRequestChangedNative(_) => {
                // A mixed history cannot leave a misleading legacy row behind.
                prs.remove(&num);
            }
            ForgeEventPayload::AgentCredentialChangedNative(_)
            | ForgeEventPayload::PlaneChannelSequenceAdvancedNative(_)
            | ForgeEventPayload::ReviewProtectionChanged(_)
            | ForgeEventPayload::IssueChangedNative(_)
            | ForgeEventPayload::MilestoneChangedNative(_)
            | ForgeEventPayload::ReleaseChangedNative(_)
            | ForgeEventPayload::AttachmentChangedNative(_)
            | ForgeEventPayload::PrincipalTokenChangedNative(_)
            | ForgeEventPayload::DeployKeyChangedNative(_)
            | ForgeEventPayload::OrganisationChangedNative(_)
            | ForgeEventPayload::TeamChangedNative(_)
            | ForgeEventPayload::AccountChangedNative(_)
            | ForgeEventPayload::RepositoryOwnershipChangedNative(_)
            | ForgeEventPayload::RepositoryAccessChangedNative(_)
            | ForgeEventPayload::ExternalSubjectLinkChangedNative(_)
            | ForgeEventPayload::PrincipalLifecycleChangedNative(_)
            | ForgeEventPayload::EvidenceExchangePolicyChangedNative(_)
            | ForgeEventPayload::ForeignEvidenceImportedNative(_)
            | ForgeEventPayload::VerifierKeyChangedNative(_)
            | ForgeEventPayload::AutonomousMergePolicyChangedNative(_)
            | ForgeEventPayload::DiscussionChangedNative(_)
            | ForgeEventPayload::NotificationPreferenceChangedNative(_)
            | ForgeEventPayload::PullRequestReviewedNative(_)
            | ForgeEventPayload::MergeQueueChangedNative(_)
            | ForgeEventPayload::PullRequestCommentedNative(_)
            | ForgeEventPayload::PullRequestLabelsChangedNative(_)
            | ForgeEventPayload::PullRequestLabelsAddedNative(_)
            | ForgeEventPayload::WorkflowCheckObservedNative(_)
            | ForgeEventPayload::CandidateWorkflowCheckObservedNative(_) => {
                // Reviews and queues belong to their own aggregate and do not fabricate
                // or mutate a row in the legacy PR compatibility view.
            }
        }
    }
}
pub fn apply_forge_event_batch_to_prs(
    prs: &mut BTreeMap<PullRequestNumber, PullRequestSnapshot>,
    batch: &ForgeEventBatch,
) {
    for event in &batch.events {
        apply_forge_event_to_prs(prs, event);
    }
}

pub fn verify_continuous_consistency(
    snapshot: &ForgeSnapshot,
    live_head_id: RepositoryAuthorityHeadId,
    live_head: &RepositoryAuthorityHeadBody,
    live_refs: &BTreeMap<Vec<u8>, GitOid>,
    live_prs: &BTreeMap<PullRequestNumber, PullRequestSnapshot>,
) -> Result<(), SnapshotRefusal> {
    if snapshot.effective_head_id != live_head_id {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: format!(
                "head id mismatch: snapshot={}, live={}",
                snapshot.effective_head_id, live_head_id
            ),
        });
    }
    if snapshot.effective_head_generation != live_head.generation {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: format!(
                "generation mismatch: snapshot={}, live={}",
                snapshot.effective_head_generation, live_head.generation
            ),
        });
    }
    verify_selected_state(snapshot, live_head)?;
    if snapshot.refs != *live_refs {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: format!(
                "refs table mismatch: snapshot has {} refs, live has {} refs",
                snapshot.refs.len(),
                live_refs.len()
            ),
        });
    }
    if snapshot.pull_requests != *live_prs {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: format!(
                "pull requests mismatch: snapshot has {} prs, live has {} prs",
                snapshot.pull_requests.len(),
                live_prs.len()
            ),
        });
    }
    Ok(())
}

fn verify_selected_state(
    snapshot: &ForgeSnapshot,
    live_head: &RepositoryAuthorityHeadBody,
) -> Result<(), SnapshotRefusal> {
    if snapshot.repository_id != live_head.repository_id
        || snapshot.effective_decision_sequence != live_head.latest_decision_sequence
        || snapshot.effective_committed_rcr_id != live_head.latest_committed_rcr_id
    {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: "replayed repository, decision or last commit disagrees with selected head"
                .into(),
        });
    }
    if snapshot.ref_root != live_head.ref_root {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: format!(
                "ref_root mismatch: snapshot={}, live={}",
                snapshot.ref_root, live_head.ref_root
            ),
        });
    }
    if snapshot.forge_position_root != live_head.forge_position_root {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: format!(
                "forge_position_root mismatch: snapshot={}, live={}",
                snapshot.forge_position_root, live_head.forge_position_root
            ),
        });
    }
    if snapshot.retention_root != live_head.retention_root {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: format!(
                "retention_root mismatch: snapshot={}, live={}",
                snapshot.retention_root, live_head.retention_root
            ),
        });
    }
    if snapshot.historical_policy_epoch != live_head.policy_epoch {
        return Err(SnapshotRefusal::ConsistencyMismatch {
            detail: format!(
                "policy_epoch mismatch: snapshot={}, live={}",
                snapshot.historical_policy_epoch.get(),
                live_head.policy_epoch.get()
            ),
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MovementDirection {
    Forward,
    Backward,
    Identical,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateCapsule {
    pub capsule_id: RepositoryCapsuleId,
    pub capsule: RepositoryCapsuleBody,
    pub refs: BTreeMap<Vec<u8>, GitOid>,
    pub pull_requests: BTreeMap<PullRequestNumber, PullRequestSnapshot>,
}

impl CandidateCapsule {
    fn snapshot(&self, target_position: PositionTarget) -> ForgeSnapshot {
        let body = &self.capsule;
        ForgeSnapshot {
            target_position,
            repository_id: body.repository_id,
            effective_decision_sequence: body.latest_decision_sequence,
            effective_head_id: body.head_id,
            effective_head_generation: body.head_generation,
            effective_committed_rcr_id: body.latest_committed_rcr_id,
            ref_root: body.ref_root,
            forge_position_root: body.forge_position_root,
            retention_root: body.retention_root,
            historical_policy_epoch: body.policy_epoch,
            refs: self.refs.clone(),
            pull_requests: self.pull_requests.clone(),
            check_receipts: Vec::new(),
            replayed_batches_count: 0,
            used_capsule_id: Some(self.capsule_id),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoricalBatch {
    pub batch_id: RepositoryDecisionBatchId,
    pub resulting_head_id: RepositoryAuthorityHeadId,
    pub resulting_head_generation: HeadGeneration,
    pub batch: RepositoryDecisionBatchBody,
    pub forge_events: Vec<ForgeEvent>,
    pub ref_updates: Vec<(Vec<u8>, Option<GitOid>)>,
}

/// Materialize an exact complete-batch position from caller-authenticated
/// candidates and batches. An explicit capsule names that exact candidate,
/// including at genesis. Other selectors may seek to a preceding checkpoint.
/// Positions inside a batch and missing endpoints are unsupported.
pub fn project_snapshot_from_history(
    target: PositionTarget,
    live_head_id: RepositoryAuthorityHeadId,
    live_head: &RepositoryAuthorityHeadBody,
    capsules: &[CandidateCapsule],
    batches: &[HistoricalBatch],
    genesis_refs: &BTreeMap<Vec<u8>, GitOid>,
    limits: &SnapshotLimits,
) -> Result<ForgeSnapshot, SnapshotRefusal> {
    let live_seq = live_head.latest_decision_sequence;
    let target_seq: Option<DecisionSequence> = match target {
        PositionTarget::Latest => live_seq,
        PositionTarget::Decision(seq) => Some(seq),
        PositionTarget::Head(head_id) => {
            if head_id == live_head_id {
                live_seq
            } else {
                Some(
                    batches
                        .iter()
                        .find(|b| b.resulting_head_id == head_id)
                        .map(|b| {
                            b.batch
                                .decisions
                                .last()
                                .map(|d| d.decision_sequence)
                                .unwrap_or(b.batch.first_decision_sequence)
                        })
                        .ok_or(SnapshotRefusal::TargetNotFound { target })?,
                )
            }
        }
        PositionTarget::Commit(commit_id) => {
            let mut found_seq = None;
            for b in batches {
                for rcr in &b.batch.committed_rcrs {
                    let rcr_id = body_id(&CryptoBodyIdentity, rcr).and_then(|identity| {
                        RepositoryCommitId::from_internal_object_id(identity)
                            .map_err(CodecRefusal::from)
                    })?;
                    if rcr_id == commit_id
                        && let Some(d) = b.batch.decisions.iter().find(|d| d.tx_id == rcr.tx_id)
                    {
                        found_seq = Some(d.decision_sequence);
                        break;
                    }
                }
                if found_seq.is_some() {
                    break;
                }
            }
            Some(found_seq.ok_or(SnapshotRefusal::TargetNotFound { target })?)
        }
        PositionTarget::Sequence(req_seq) => {
            let mut found_seq = None;
            for b in batches {
                for record in &b.batch.committed_rcrs {
                    if record.repository_sequence == req_seq
                        && let Some(decision) =
                            b.batch.decisions.iter().find(|d| d.tx_id == record.tx_id)
                    {
                        found_seq = Some(decision.decision_sequence);
                        break;
                    }
                }
                if found_seq.is_some() {
                    break;
                }
            }
            Some(found_seq.ok_or(SnapshotRefusal::TargetNotFound { target })?)
        }
        PositionTarget::Capsule(id) => {
            let mut matches = capsules.iter().filter(|cap| cap.capsule_id == id);
            let cap = matches
                .next()
                .ok_or(SnapshotRefusal::TargetNotFound { target })?;
            if cap.capsule.repository_id != live_head.repository_id
                || cap.capsule.latest_decision_sequence > live_seq
                || matches.any(|other| other != cap)
            {
                return Err(SnapshotRefusal::ConsistencyMismatch {
                    detail: "capsule does not uniquely identify a snapshot in this history".into(),
                });
            }
            return Ok(cap.snapshot(target));
        }
    };
    if let Some(seq) = target_seq
        && target_seq > live_seq
    {
        return Err(SnapshotRefusal::TargetAheadOfAuthority {
            target: seq,
            head_sequence: live_seq,
        });
    }
    let nearest = capsules
        .iter()
        .filter(|cap| {
            let body = &cap.capsule;
            body.repository_id == live_head.repository_id
                && body.latest_decision_sequence.is_some()
                && body.latest_decision_sequence <= target_seq
                && (body.latest_decision_sequence != target_seq
                    || !matches!(target, PositionTarget::Head(id) if body.head_id != id))
        })
        .max_by_key(|cap| {
            (
                cap.capsule.latest_decision_sequence,
                cap.capsule.head_generation,
                cap.capsule_id,
            )
        });
    let mut snapshot = match nearest {
        Some(cap) => cap.snapshot(target),
        None => ForgeSnapshot {
            target_position: target,
            repository_id: live_head.repository_id,
            effective_decision_sequence: None,
            effective_head_id: live_head_id,
            effective_head_generation: live_head.generation,
            effective_committed_rcr_id: None,
            ref_root: live_head.ref_root,
            forge_position_root: live_head.forge_position_root,
            retention_root: live_head.retention_root,
            historical_policy_epoch: live_head.policy_epoch,
            refs: genesis_refs.clone(),
            pull_requests: BTreeMap::new(),
            check_receipts: Vec::new(),
            replayed_batches_count: 0,
            used_capsule_id: None,
        },
    };
    let Some(target_limit) = target_seq else {
        verify_selected_state(&snapshot, live_head)?;
        return Ok(snapshot);
    };
    let start_seq = snapshot.effective_decision_sequence;
    let mut batches_to_replay = Vec::new();
    for batch in batches {
        let first_seq = batch.batch.first_decision_sequence;
        let last_seq = batch
            .batch
            .decisions
            .last()
            .map(|d| d.decision_sequence)
            .unwrap_or(first_seq);
        if let Some(start) = start_seq
            && last_seq <= start
        {
            continue;
        }
        if first_seq <= target_limit {
            if last_seq > target_limit {
                return Err(SnapshotRefusal::TargetNotFound { target });
            }
            if batches_to_replay.len() == limits.max_replay_batches {
                return Err(SnapshotRefusal::ReplayBoundExceeded {
                    limit: limits.max_replay_batches,
                    attempted: batches_to_replay.len() + 1,
                });
            }
            batches_to_replay.push(batch);
        }
    }
    batches_to_replay.sort_by_key(|b| b.batch.first_decision_sequence);
    snapshot.replayed_batches_count = batches_to_replay.len();
    for batch in &batches_to_replay {
        // Every terminal decision occupies a position, including refusals.
        // Check the join to the preceding batch (or capsule) as well as the
        // inventory within this batch before applying any of its effects.
        if batch.batch.repository_id != live_head.repository_id
            || batch.batch.decisions.first().map(|d| d.decision_sequence)
                != Some(batch.batch.first_decision_sequence)
        {
            return Err(SnapshotRefusal::ConsistencyMismatch {
                detail: "snapshot batch has the wrong repository or first decision".into(),
            });
        }
        for decision in &batch.batch.decisions {
            let expected = snapshot
                .effective_decision_sequence
                .map_or(Some(DecisionSequence::FIRST), |previous| {
                    previous.next().ok()
                });
            if expected != Some(decision.decision_sequence) {
                return Err(SnapshotRefusal::ConsistencyMismatch {
                    detail: "snapshot history contains a decision gap or overlap".into(),
                });
            }
            snapshot.effective_decision_sequence = Some(decision.decision_sequence);
            if let fgit_types::vocabulary::DecisionOutcome::Committed {
                repository_commit_id,
            } = decision.outcome
            {
                snapshot.effective_committed_rcr_id = Some(repository_commit_id);
            }
        }
        snapshot.effective_head_id = batch.resulting_head_id;
        snapshot.effective_head_generation = batch.resulting_head_generation;
        snapshot.ref_root = batch.batch.resulting_ref_root;
        snapshot.forge_position_root = batch.batch.resulting_forge_position_root;
        snapshot.retention_root = batch.batch.resulting_retention_root;
        snapshot.historical_policy_epoch = batch.batch.resulting_policy_epoch;
        for (name, tip_opt) in &batch.ref_updates {
            match tip_opt {
                Some(tip) => {
                    snapshot.refs.insert(name.clone(), *tip);
                }
                None => {
                    snapshot.refs.remove(name);
                }
            }
        }
        for event in &batch.forge_events {
            apply_forge_event_to_prs(&mut snapshot.pull_requests, event);
        }
    }
    if snapshot.effective_decision_sequence != Some(target_limit) {
        return Err(SnapshotRefusal::TargetNotFound { target });
    }
    if target == PositionTarget::Latest
        || target == PositionTarget::Head(live_head_id)
        || matches!(target, PositionTarget::Decision(seq) if Some(seq) == live_seq)
    {
        verify_selected_state(&snapshot, live_head)?;
        // A checkpoint activation has no decision batch of its own. Only
        // bind its identity after verifying the entire replayed state.
        if snapshot.effective_head_id != live_head_id {
            if live_head.last_checkpoint_id.is_none()
                || snapshot.effective_head_generation >= live_head.generation
            {
                return Err(SnapshotRefusal::ConsistencyMismatch {
                    detail: "replayed head does not match the selected publication".into(),
                });
            }
            snapshot.effective_head_id = live_head_id;
            snapshot.effective_head_generation = live_head.generation;
        } else if snapshot.effective_head_generation != live_head.generation {
            return Err(SnapshotRefusal::ConsistencyMismatch {
                detail: "replayed head generation does not match the selected publication".into(),
            });
        }
    } else if matches!(target, PositionTarget::Head(id) if id != snapshot.effective_head_id) {
        return Err(SnapshotRefusal::TargetNotFound { target });
    }
    Ok(snapshot)
}
