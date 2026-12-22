//! Authority-selected required-review protection. The forge frontier commits
//! the complete policy and ownership, while the head epoch invalidates old votes.
//! Immutable placement alone never activates a policy.
use super::{
    NativeMergeIntent, NativeMergeProjection, PreparationFailure, metadata, storage, unavailable,
};
use crate::evidence::AdmissionAuthentication;
use crate::merge::NativeMergeBasis;
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, PermittedObjectClosure,
    ProjectionFailure, ValidatedClosure,
};
use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection, validate_transition};
use fgit_forge::{AggregateId, AggregateVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload};
use fgit_types::{
    AsciiSlug, Digest, GitOid, PolicyEpoch, PrincipalId, RefName, RefusalCode,
    RepositoryAuthorityHeadId,
};
use std::collections::{BTreeMap, BTreeSet};

mod agent_branch;
mod agent_source;
pub mod approval_survival;
mod candidate_checks;
pub use agent_branch::direct_branch_creation_decision_evidence_at;
pub use agent_source::direct_source_decision_evidence_at;
mod checks;
mod hidden_refs;
pub mod path_reviews;
mod queue_gate;

pub use hidden_refs::{
    HiddenRefPolicyCommand, HiddenRefPolicyState, admit_hidden_ref_policy_async,
    hidden_ref_policy_proposal, read_hidden_ref_policy_state_at,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectionState {
    pub source_head: RepositoryAuthorityHeadId,
    pub policy_epoch: PolicyEpoch,
    /// None means no policy has ever been installed, not a missing body.
    pub event: Option<ForgeEvent>,
}
impl ProtectionState {
    #[must_use]
    pub fn version(&self) -> Option<AggregateVersion> {
        self.event.as_ref().map(|event| event.version)
    }
    #[must_use]
    pub fn protection(&self) -> Option<&ReviewProtection> {
        self.event.as_ref().and_then(|event| match &event.payload {
            ForgeEventPayload::ReviewProtectionChanged(change) => Some(&change.protection),
            _ => None,
        })
    }

    /// Deterministic digest identifying the review-protection state at this
    /// policy epoch (independent of unrelated PR/ref head advances).
    pub fn policy_digest(&self) -> Result<Digest, AdmissionError> {
        let mut bytes = Vec::with_capacity(96);
        bytes.extend_from_slice(b"frankengit/review-protection-policy-digest/v1\0");
        bytes.extend_from_slice(&self.policy_epoch.get().to_be_bytes());
        match &self.event {
            None => bytes.push(0),
            Some(event) => {
                bytes.push(1);
                let root = storage::root(&ForgeEventBatch::of_one(event.clone()))?;
                bytes.extend_from_slice(&root.algorithm().code_point().to_be_bytes());
                bytes.extend_from_slice(root.bytes().as_bytes());
            }
        }
        let commitment = fgit_crypto::git_payload_commitment(
            fgit_crypto::GitObjectKind::Blob,
            &bytes,
            fgit_types::CANONICAL_CODEC_VERSION,
        );
        Ok(Digest::new(
            fgit_crypto::IdentityDomain::GitPayloadCommitment
                .algorithm()
                .id(),
            *commitment.digest(),
        ))
    }
}

/// Canonical review requirement derived from [`ProtectionState`] for one target
/// branch (`frankengit-solo-maintainer-merge-wupkt`).
///
/// This is a pure deterministic summary of the single canonical branch-protection
/// policy enforced by [`enforce_merge_with_witnesses_and_tree_at`] — never a
/// second policy engine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DerivedBranchReviewRequirement {
    /// No branch review or path-review rule applies to `target_ref` at this
    /// policy digest. Other non-review rules (checks, merge methods, queue
    /// requirements), if present, are still enforced at admission.
    NoReviewRequired {
        policy_epoch: PolicyEpoch,
        policy_digest: Digest,
    },
    /// Branch protection requires one or more independent approvals or
    /// path-specific review approvals on `target_ref`.
    ReviewRequired {
        policy_epoch: PolicyEpoch,
        policy_digest: Digest,
        required_approvals: u16,
        reviewers: Vec<PrincipalId>,
        path_review_rules: usize,
        require_authenticated_reviewers: bool,
    },
}

impl DerivedBranchReviewRequirement {
    #[must_use]
    pub const fn policy_epoch(&self) -> PolicyEpoch {
        match self {
            Self::NoReviewRequired { policy_epoch, .. }
            | Self::ReviewRequired { policy_epoch, .. } => *policy_epoch,
        }
    }

    #[must_use]
    pub const fn policy_digest(&self) -> Digest {
        match self {
            Self::NoReviewRequired { policy_digest, .. }
            | Self::ReviewRequired { policy_digest, .. } => *policy_digest,
        }
    }

    #[must_use]
    pub const fn review_required(&self) -> bool {
        matches!(self, Self::ReviewRequired { .. })
    }

    /// Canonical receipt & seal phrase recording the derived branch policy.
    /// For unprotected branches, matches the exact contract:
    /// `"no review required by policy <digest>"`.
    #[must_use]
    pub fn policy_note(&self) -> String {
        match self {
            Self::NoReviewRequired { policy_digest, .. } => {
                format!("no review required by policy {policy_digest}")
            }
            Self::ReviewRequired {
                policy_digest,
                required_approvals,
                reviewers,
                path_review_rules,
                ..
            } => {
                if *required_approvals > 0 && *path_review_rules > 0 {
                    format!(
                        "review required by policy {policy_digest}: {required_approvals} of {} named reviewer(s) plus {path_review_rules} path rule(s)",
                        reviewers.len()
                    )
                } else if *required_approvals > 0 {
                    format!(
                        "review required by policy {policy_digest}: {required_approvals} of {} named reviewer(s)",
                        reviewers.len()
                    )
                } else {
                    format!(
                        "review required by policy {policy_digest}: {path_review_rules} path rule(s)"
                    )
                }
            }
        }
    }
}

/// Derive the canonical review requirement for `target_ref` from one
/// authenticated [`ProtectionState`].
pub fn derive_branch_review_requirement(
    state: &ProtectionState,
    target_ref: &RefName,
) -> Result<DerivedBranchReviewRequirement, AdmissionError> {
    let policy_digest = state.policy_digest()?;
    if let Some(rule) = state.protection().and_then(|p| p.branch(target_ref))
        && (rule.required_approvals > 0
            || !rule.reviewers.is_empty()
            || !rule.path_reviews.is_empty())
    {
        return Ok(DerivedBranchReviewRequirement::ReviewRequired {
            policy_epoch: state.policy_epoch,
            policy_digest,
            required_approvals: rule.required_approvals,
            reviewers: rule.reviewers.clone(),
            path_review_rules: rule.path_reviews.len(),
            require_authenticated_reviewers: rule.require_authenticated_reviewers,
        });
    }
    Ok(DerivedBranchReviewRequirement::NoReviewRequired {
        policy_epoch: state.policy_epoch,
        policy_digest,
    })
}

/// Read the canonical [`ProtectionState`] that was in effect at `target_epoch`
/// by returning `read_at` directly when `basis.body().policy_epoch == target_epoch`
/// or walking backward through authenticated history when `target_epoch` is
/// earlier. Returns `Ok(None)` if `target_epoch` is in the future or beyond
/// the bounded history walk.
pub async fn read_at_policy_epoch<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    target_epoch: PolicyEpoch,
    cancelled: &C,
) -> Result<Option<ProtectionState>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled)?;
    if target_epoch > basis.body().policy_epoch {
        return Ok(None);
    }
    if target_epoch == basis.body().policy_epoch {
        return read_at(store, cx, basis, cancelled).await.map(Some);
    }
    const MAX_POLICY_EPOCH_HISTORY_STEPS: usize = 4096;
    let mut current = basis.body().clone();
    let mut walked = 0usize;
    while current.policy_epoch > target_epoch {
        live(cancelled)?;
        let predecessor = match fgit_chronicle::read_history_step_async(
            store,
            cx,
            &current,
            &mut walked,
            MAX_POLICY_EPOCH_HISTORY_STEPS,
            cancelled,
        )
        .await
        {
            Ok(fgit_chronicle::HistoryStep::Genesis) => return Ok(None),
            Ok(
                fgit_chronicle::HistoryStep::Checkpoint { predecessor, .. }
                | fgit_chronicle::HistoryStep::Decision { predecessor, .. },
            ) => predecessor,
            Err(fgit_chronicle::HistoryStepRefusal::BoundExceeded { .. }) => {
                return Ok(None);
            }
            Err(err) => return Err(storage::history_step_refusal(err)),
        };
        if predecessor.body().policy_epoch == target_epoch {
            return read_at(store, cx, &predecessor, cancelled).await.map(Some);
        }
        current = predecessor.body().clone();
    }
    Ok(None)
}
fn live(cancelled: &(impl Fn() -> bool + Sync)) -> Result<(), AdmissionError> {
    if cancelled() {
        Err(unavailable(RefusalCode::CancellationInProgress))
    } else {
        Ok(())
    }
}
pub(super) fn infrastructure(error: AdmissionError) -> ProjectionFailure {
    error.into_projection_unavailable(RefusalCode::AuthorityReceiptInvalid)
}

/// The initial sponsored credential profile permits only its explicit forge
/// metadata operations. A single-factor policy result cannot expand it into
/// code publication, a review, or a merge, even without installed protection.
pub(crate) async fn require_non_agent_publication_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    principal: Option<PrincipalId>,
    authentication: Option<AdmissionAuthentication>,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if authentication.is_some_and(|method| method.agent_provenance().is_some()) {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::CapabilityScopeViolation,
        ));
    }
    if let Some(principal) = principal {
        // A different transport, an absent method, or revoking a credential
        // cannot turn a canonically declared agent into a human/service actor.
        // This exact-basis check repeats after every lost publication CAS.
        let declarations = super::agent_credentials::read_all_at(store, cx, basis, cancelled)
            .await
            .map_err(infrastructure)?;
        if declarations
            .iter()
            .any(|state| state.grant.agent == principal)
        {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::CapabilityScopeViolation,
            ));
        }
    }
    Ok(())
}

async fn require_non_agent_publication_from_positions_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    positions: &fgit_codec::CanonicalForgePositionState,
    principal: Option<PrincipalId>,
    authentication: Option<AdmissionAuthentication>,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if authentication.is_some_and(|method| method.agent_provenance().is_some()) {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::CapabilityScopeViolation,
        ));
    }
    if let Some(principal) = principal {
        let declarations = super::agent_credentials::read_all_from_positions_at(
            store, cx, basis, positions, cancelled,
        )
        .await
        .map_err(infrastructure)?;
        if declarations
            .iter()
            .any(|state| state.grant.agent == principal)
        {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::CapabilityScopeViolation,
            ));
        }
    }
    Ok(())
}

/// Read from the exact authenticated forge root, never a local policy file or
/// an optional caller projection. Missing/corrupt selected bodies fail closed.
pub async fn read_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<ProtectionState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled)?;
    let positions = storage::load_forge_positions_in(store, cx, basis, cancelled).await?;
    read_from_positions_at(store, cx, basis, &positions, cancelled).await
}

async fn read_from_positions_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    positions: &fgit_codec::CanonicalForgePositionState,
    cancelled: &C,
) -> Result<ProtectionState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled)?;
    let entry = positions.entry(storage::aggregate_label(AggregateId::ReviewProtection)?);
    let event = if let Some(entry) = entry {
        let batch = storage::read_events(
            store,
            cx,
            basis.body().repository_id,
            entry.event_batch_root(),
        )
        .await?;
        live(cancelled)?;
        let event = batch
            .events
            .into_iter()
            .rev()
            .find(|event| event.aggregate == AggregateId::ReviewProtection)
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        let ForgeEventPayload::ReviewProtectionChanged(change) = &event.payload else {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        };
        change
            .validate()
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        if event.version.get() != entry.successor_position()
            || change.resulting_epoch().map_err(unavailable)? > basis.body().policy_epoch
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        Some(event)
    } else {
        None
    };
    live(cancelled)?;
    Ok(ProtectionState {
        source_head: basis.id(),
        policy_epoch: basis.body().policy_epoch,
        event,
    })
}

pub fn proposal(
    context: &AdmissionContext,
    command: &ProtectionCommand,
) -> Result<(ForgeEvent, SealAttempt), AdmissionError> {
    let event = command
        .proposed_event(context.principal_id)
        .map_err(unavailable)?;
    let root = storage::root(&ForgeEventBatch::of_one(event.clone()))?;
    let request = SemanticRequest::build(
        fgit_authority::RECEIVE_ADMISSION_SCHEMA,
        context.object_format,
        true,
        Vec::new(),
        Vec::new(),
        vec![ScopedEntry::new(
            AsciiSlug::from_static("forge"),
            AsciiSlug::from_static("review-protection.event-batch-root.v1"),
            root.bytes().as_bytes(),
        )?],
    )?;
    Ok((
        event,
        SealAttempt {
            tenant_id: context.tenant_id,
            repository_id: context.repository_id,
            authenticated_principal_id: context.principal_id,
            idempotency_key: context.idempotency_key.clone(),
            request,
        },
    ))
}
pub async fn admit_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &ProtectionCommand,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    let (event, attempt) = proposal(context, command)?;
    metadata::admit_metadata_async(
        store,
        cx,
        context,
        event,
        attempt,
        limits,
        projection,
        &Validation,
    )
    .await
}
struct Validation;
impl<S, P> metadata::MetadataValidation<S, P> for Validation
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    fn precheck(&self, _: &AdmissionSnapshot) -> Result<(), ProjectionFailure> {
        Ok(())
    }
    async fn validate(
        &self,
        store: &S,
        cx: &S::Context,
        basis: &PublicationBasis,
        _: &AuthenticatedHead,
        _: &AdmissionSnapshot,
        _: &NativeMergeBasis,
        event: &ForgeEvent,
        projection: &P,
    ) -> Result<ValidatedClosure, PreparationFailure> {
        let current = read_at(store, cx, basis, &|| {
            projection.merge_checkpoint(cx).is_err()
        })
        .await?;
        validate_transition(current.event.as_ref(), event, basis.body().policy_epoch)
            .map_err(ProjectionFailure::Refuse)?;
        projection
            .merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        let objects = PermittedObjectClosure::default();
        Ok(ValidatedClosure {
            object_closure_root: crate::permitted_object_closure_root(&objects)
                .map_err(ProjectionFailure::Unavailable)?,
            objects: BTreeSet::new(),
        })
    }
}

/// Required on the embedded node's ordinary ref-only commit materializer.
/// Receive, source import, workspace publication, branch changes and rebase all
/// use that materializer; a client cannot opt out by choosing another CLI verb.
/// Identity/no-op effects do not change a protected branch and remain permitted.
/// `refs` must be materialized from this authenticated publication basis, plus
/// only the successful prior decisions in the same bounded decision batch.
pub async fn enforce_direct_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    fold: &fgit_txn::TransactionFoldReport,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    enforce_direct_selected_at(
        store, cx, basis, refs, fold, None, None, None, false, None, cancelled,
    )
    .await
    .map(|_| ())
}

async fn resolve_actor_teams_if_needed<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    snapshot: &fgit_policy::PolicySnapshot,
    principal: Option<PrincipalId>,
    cancelled: &C,
) -> Result<Option<BTreeSet<fgit_policy::LabelName>>, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if fgit_policy::reference_profile::classify(snapshot)
        != Ok(fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceTeamMembershipV1)
    {
        return Ok(None);
    }
    let principal = principal.ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))?;
    let teams =
        super::teams::policy_labels_for_principal_at(store, cx, basis, principal, cancelled)
            .await
            .map_err(infrastructure)?;
    Ok(Some(teams))
}

/// Basis-bound agent-declaration, review-protection, team, and foreign-evidence
/// policy resolution reused across commands within one unpublished microbatch
/// attempt sharing an exact authenticated [`PublicationBasis`].
#[derive(Clone, Debug)]
pub struct ResolvedDirectBasis {
    basis_id: RepositoryAuthorityHeadId,
    repository_id: fgit_types::RepositoryId,
    forge_position_root: fgit_types::Digest,
    outbox_root: fgit_types::Digest,
    policy_epoch: PolicyEpoch,
    principal: Option<PrincipalId>,
    authentication: Option<AdmissionAuthentication>,
    source_authorized: bool,
    forge: fgit_codec::CanonicalForgePositionState,
    selected: ProtectionState,
    actor_teams: Option<BTreeSet<fgit_policy::LabelName>>,
    foreign_policy:
        Option<Option<fgit_forge::event::evidence_exchange::EvidenceExchangePolicySnapshot>>,
}

impl ResolvedDirectBasis {
    /// Whether this resolution matches the exact basis, actor, and auth mode.
    #[must_use]
    pub fn matches(
        &self,
        basis: &PublicationBasis,
        principal: Option<PrincipalId>,
        authentication: Option<AdmissionAuthentication>,
        source_authorized: bool,
    ) -> bool {
        self.basis_id == basis.id()
            && self.repository_id == basis.body().repository_id
            && self.forge_position_root == basis.body().forge_position_root
            && self.outbox_root == basis.body().outbox_root
            && self.policy_epoch == basis.body().policy_epoch
            && self.principal == principal
            && self.authentication == authentication
            && self.source_authorized == source_authorized
    }
}

/// Resolve all basis-only checks (non-agent publication, review protection,
/// and actor team labels) once for an authenticated [`PublicationBasis`].
pub async fn resolve_direct_basis_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    principal: Option<PrincipalId>,
    authentication: Option<AdmissionAuthentication>,
    source_authorized: bool,
    cancelled: &C,
) -> Result<ResolvedDirectBasis, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled).map_err(infrastructure)?;
    if !source_authorized
        && authentication.is_some_and(|method| method.agent_provenance().is_some())
    {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::CapabilityScopeViolation,
        ));
    }
    let forge = storage::load_forge_positions_in(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    if !source_authorized {
        require_non_agent_publication_from_positions_at(
            store,
            cx,
            basis,
            &forge,
            principal,
            authentication,
            cancelled,
        )
        .await?;
    }
    let selected = read_from_positions_at(store, cx, basis, &forge, cancelled)
        .await
        .map_err(infrastructure)?;
    let mut actor_teams = None;
    if let Some(policy) = selected.protection()
        && let Some(snapshot) = &policy.ref_policy
    {
        actor_teams =
            resolve_actor_teams_if_needed(store, cx, basis, snapshot, principal, cancelled).await?;
    }
    live(cancelled).map_err(infrastructure)?;
    Ok(ResolvedDirectBasis {
        basis_id: basis.id(),
        repository_id: basis.body().repository_id,
        forge_position_root: basis.body().forge_position_root,
        outbox_root: basis.body().outbox_root,
        policy_epoch: basis.body().policy_epoch,
        principal,
        authentication,
        source_authorized,
        forge,
        selected,
        actor_teams,
        foreign_policy: None,
    })
}

async fn enforce_direct_with_resolved_basis_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    resolved: &mut ResolvedDirectBasis,
    refs: &BTreeMap<RefName, GitOid>,
    fold: &fgit_txn::TransactionFoldReport,
    principal: Option<PrincipalId>,
    authentication: Option<AdmissionAuthentication>,
    evaluated_at: Option<fgit_policy::PolicyInstant>,
    source_authorized: bool,
    commit_trees: Option<&BTreeMap<GitOid, GitOid>>,
    cancelled: &C,
) -> Result<Option<(ProtectionState, Option<BTreeSet<fgit_policy::LabelName>>)>, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled).map_err(infrastructure)?;
    if !resolved.matches(basis, principal, authentication, source_authorized) {
        return Err(ProjectionFailure::Unavailable(
            RefusalCode::AuthorityReceiptStale,
        ));
    }
    let fgit_reference::effect::FoldOutcome::Folded(effects) = &fold.outcome else {
        return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
    };
    if effects.refs.is_empty() {
        return Ok(None);
    }
    if let Some(policy) = resolved.selected.protection() {
        enforce_installed_snapshot_with_authentication_at_and_teams(
            policy,
            refs,
            &effects.refs,
            principal,
            authentication,
            evaluated_at,
            resolved.actor_teams.as_ref(),
        )?;
        queue_gate::enforce(policy, basis, refs, &effects.refs, principal, None)?;
        let has_protected = effects.refs.keys().any(|name| {
            policy
                .branch(name)
                .is_some_and(|rule| !rule.reviewers.is_empty() || !rule.path_reviews.is_empty())
        });
        if has_protected {
            // Evaluated through fg043 PolicySnapshot via evaluate_protection
            let mut source = crate::policy_bridge::InMemoryPolicySnapshots::new();
            let compiled = compile_direct_branches(
                policy
                    .branches
                    .iter()
                    .filter(|branch| {
                        !branch.reviewers.is_empty() || !branch.path_reviews.is_empty()
                    })
                    .map(|branch| &branch.name),
            )?;
            let id = source.pin(compiled);
            let now = match evaluated_at {
                Some(instant) => instant,
                None => crate::evidence::current_policy_instant().map_err(|_| {
                    ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied)
                })?,
            };
            let verdict = crate::policy_bridge::evaluate_effects_protection(
                &source,
                &id,
                &crate::policy_bridge::SubjectCodeMap::default(),
                principal.unwrap_or_else(|| PrincipalId::from_bytes([0; 16])),
                crate::policy_bridge::default_principal_snapshot_id(),
                &std::collections::BTreeMap::new(),
                &effects.refs,
                now,
            )
            .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
            if let Some(code) = verdict.refusal {
                return Err(ProjectionFailure::Refuse(code));
            }
        }
        for (name, effect) in &effects.refs {
            if let Some(rule) = policy.branch(name) {
                if !rule.required_candidate_checks.is_empty()
                    || !rule.allowed_merge_methods.is_all()
                {
                    return Err(ProjectionFailure::Refuse(
                        RefusalCode::ProtectedRefTransitionDenied,
                    ));
                }
                let fgit_reference::effect::RefEffect::Set(candidate) = effect else {
                    return Err(ProjectionFailure::Refuse(
                        RefusalCode::ProtectedRefTransitionDenied,
                    ));
                };
                // A fanout cannot use a checked source and simultaneously
                // delete it or repoint it to an unchecked commit.
                for check in &rule.required_checks {
                    if effects.refs.get(&check.source_ref).is_some_and(|effect| {
                        !matches!(effect, fgit_reference::effect::RefEffect::Set(oid) if oid == candidate)
                    }) {
                        return Err(ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied));
                    }
                }
                checks::verify_at(
                    store,
                    cx,
                    basis,
                    refs,
                    *candidate,
                    &rule.required_checks,
                    cancelled,
                )
                .await?;
            }
        }
    }
    if resolved.foreign_policy.is_none() {
        let _ = super::delivery::read_outbox_state_in(store, cx, basis, cancelled)
            .await
            .map_err(infrastructure)?;
        let policy = super::evidence_exchange::read_policy_from_forge_in(
            store,
            cx,
            basis,
            &resolved.forge,
            cancelled,
        )
        .await
        .map_err(infrastructure)?;
        resolved.foreign_policy = Some(policy);
    }
    let policy_snapshot = resolved.foreign_policy.as_ref().and_then(Option::as_ref);
    let evaluated_at_unix = match evaluated_at {
        Some(instant) => instant.seconds(),
        None => super::evidence_exchange::current_authority_unix_seconds(),
    };
    super::evidence_exchange::verify_direct_refs_with_policy_at(
        store,
        cx,
        basis,
        &resolved.forge,
        policy_snapshot,
        &effects.refs,
        commit_trees,
        evaluated_at_unix,
        cancelled,
    )
    .await?;
    live(cancelled).map_err(infrastructure)?;
    Ok(Some((
        resolved.selected.clone(),
        resolved.actor_teams.clone(),
    )))
}

async fn enforce_direct_selected_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    fold: &fgit_txn::TransactionFoldReport,
    principal: Option<PrincipalId>,
    authentication: Option<AdmissionAuthentication>,
    evaluated_at: Option<fgit_policy::PolicyInstant>,
    source_authorized: bool,
    commit_trees: Option<&BTreeMap<GitOid, GitOid>>,
    cancelled: &C,
) -> Result<Option<(ProtectionState, Option<BTreeSet<fgit_policy::LabelName>>)>, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled).map_err(infrastructure)?;
    if !source_authorized
        && authentication.is_some_and(|method| method.agent_provenance().is_some())
    {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::CapabilityScopeViolation,
        ));
    }
    let forge = storage::load_forge_positions_in(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    if !source_authorized {
        require_non_agent_publication_from_positions_at(
            store,
            cx,
            basis,
            &forge,
            principal,
            authentication,
            cancelled,
        )
        .await?;
    }
    let fgit_reference::effect::FoldOutcome::Folded(effects) = &fold.outcome else {
        return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
    };
    if effects.refs.is_empty() {
        return Ok(None);
    }
    let selected = read_from_positions_at(store, cx, basis, &forge, cancelled)
        .await
        .map_err(infrastructure)?;
    let mut actor_teams = None;
    if let Some(policy) = selected.protection()
        && let Some(snapshot) = &policy.ref_policy
    {
        actor_teams =
            resolve_actor_teams_if_needed(store, cx, basis, snapshot, principal, cancelled).await?;
    }
    let mut resolved = ResolvedDirectBasis {
        basis_id: basis.id(),
        repository_id: basis.body().repository_id,
        forge_position_root: basis.body().forge_position_root,
        outbox_root: basis.body().outbox_root,
        policy_epoch: basis.body().policy_epoch,
        principal,
        authentication,
        source_authorized,
        forge,
        selected,
        actor_teams,
        foreign_policy: None,
    };
    enforce_direct_with_resolved_basis_at(
        store,
        cx,
        basis,
        &mut resolved,
        refs,
        fold,
        principal,
        authentication,
        evaluated_at,
        source_authorized,
        commit_trees,
        cancelled,
    )
    .await
}

/// The same authority-selected decision gate reusing a basis-bound
/// [`ResolvedDirectBasis`] and optional precomputed `known_ref_basis_root`
/// within one unpublished microbatch attempt.
pub async fn direct_decision_evidence_with_resolved_basis_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    resolved: &mut ResolvedDirectBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    known_ref_basis_root: Option<fgit_types::Digest>,
    request: &fgit_reference::intent::TransactionRequest,
    fold: &fgit_txn::TransactionFoldReport,
    authentication: Option<AdmissionAuthentication>,
    cancelled: &C,
) -> Result<crate::evidence::DecisionEvidenceBodies, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    direct_decision_evidence_with_resolved_basis_and_trees_at(
        store,
        cx,
        context,
        basis,
        resolved,
        current,
        layout,
        known_ref_basis_root,
        request,
        fold,
        authentication,
        None,
        cancelled,
    )
    .await
}

/// Variant of [`direct_decision_evidence_with_resolved_basis_at`] supplying
/// node-verified commit-to-tree OIDs for candidate foreign-evidence rules.
pub async fn direct_decision_evidence_with_resolved_basis_and_trees_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    resolved: &mut ResolvedDirectBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    known_ref_basis_root: Option<fgit_types::Digest>,
    request: &fgit_reference::intent::TransactionRequest,
    fold: &fgit_txn::TransactionFoldReport,
    authentication: Option<AdmissionAuthentication>,
    commit_trees: Option<&BTreeMap<GitOid, GitOid>>,
    cancelled: &C,
) -> Result<crate::evidence::DecisionEvidenceBodies, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if context.repository_id != basis.body().repository_id
        || request.repository != context.repository_id
        || request.tenant != context.tenant_id
        || request.principal != context.principal_id
    {
        return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
    }
    let attempt_instant =
        crate::evidence::current_policy_instant().map_err(ProjectionFailure::Unavailable)?;
    let selected = enforce_direct_with_resolved_basis_at(
        store,
        cx,
        basis,
        resolved,
        current.refs(),
        fold,
        Some(context.principal_id),
        authentication,
        Some(attempt_instant),
        false,
        commit_trees,
        cancelled,
    )
    .await?;
    let mut evidence = match authentication {
        Some(authentication) => {
            crate::evidence::DecisionEvidenceBodies::derive_with_authentication(
                context,
                basis,
                request,
                fold,
                authentication,
            )
        }
        None => crate::evidence::DecisionEvidenceBodies::derive(context, basis, request, fold),
    }
    .map_err(ProjectionFailure::Unavailable)?;
    if let Some((selected, actor_teams)) = selected {
        let branches = review_branches(&selected);
        match selected.protection().and_then(|p| p.ref_policy.as_ref()) {
            Some(snapshot) => evidence.record_activated_policy_at_with_teams(
                context,
                basis,
                current,
                layout,
                fold,
                branches,
                snapshot.clone(),
                crate::evidence::RefPolicyPublication::Direct,
                Some(attempt_instant),
                actor_teams,
            ),
            None => evidence.record_ref_policies_with_basis_root(
                context,
                basis,
                current,
                layout,
                known_ref_basis_root,
                fold,
                branches,
            ),
        }
        .map_err(ProjectionFailure::Refuse)?;
    }
    live(cancelled).map_err(infrastructure)?;
    Ok(evidence)
}

/// The production ref materializer's final gate. It retains the snapshots that
/// actually decided this attempt, after resolving protection at the exact
/// authenticated basis and checking every required status check. The caller's
/// current refs include only driver-accepted earlier microbatch decisions.
pub async fn direct_decision_evidence_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    request: &fgit_reference::intent::TransactionRequest,
    fold: &fgit_txn::TransactionFoldReport,
    cancelled: &C,
) -> Result<crate::evidence::DecisionEvidenceBodies, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    direct_decision_evidence_selected_at(
        store, cx, context, basis, current, layout, request, fold, None, false, cancelled,
    )
    .await
}

/// The same authority-selected decision gate with host-verified authentication.
/// The fact is retained in the principal receipt and supplied to policy before
/// evaluation; it never changes the sealed request or transaction identity.
pub async fn direct_decision_evidence_with_authentication_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    request: &fgit_reference::intent::TransactionRequest,
    fold: &fgit_txn::TransactionFoldReport,
    authentication: AdmissionAuthentication,
    cancelled: &C,
) -> Result<crate::evidence::DecisionEvidenceBodies, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    direct_decision_evidence_selected_at(
        store,
        cx,
        context,
        basis,
        current,
        layout,
        request,
        fold,
        Some(authentication),
        false,
        cancelled,
    )
    .await
}

/// The same authority-selected decision gate with host-verified authentication
/// and node-verified commit-to-tree OIDs for candidate foreign-evidence rules.
pub async fn direct_decision_evidence_with_trees_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    request: &fgit_reference::intent::TransactionRequest,
    fold: &fgit_txn::TransactionFoldReport,
    authentication: Option<AdmissionAuthentication>,
    commit_trees: Option<&BTreeMap<GitOid, GitOid>>,
    cancelled: &C,
) -> Result<crate::evidence::DecisionEvidenceBodies, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    direct_decision_evidence_selected_with_trees_at(
        store,
        cx,
        context,
        basis,
        current,
        layout,
        request,
        fold,
        authentication,
        false,
        commit_trees,
        cancelled,
    )
    .await
}

async fn direct_decision_evidence_selected_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    request: &fgit_reference::intent::TransactionRequest,
    fold: &fgit_txn::TransactionFoldReport,
    authentication: Option<AdmissionAuthentication>,
    source_authorized: bool,
    cancelled: &C,
) -> Result<crate::evidence::DecisionEvidenceBodies, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    direct_decision_evidence_selected_with_trees_at(
        store,
        cx,
        context,
        basis,
        current,
        layout,
        request,
        fold,
        authentication,
        source_authorized,
        None,
        cancelled,
    )
    .await
}

async fn direct_decision_evidence_selected_with_trees_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    request: &fgit_reference::intent::TransactionRequest,
    fold: &fgit_txn::TransactionFoldReport,
    authentication: Option<AdmissionAuthentication>,
    source_authorized: bool,
    commit_trees: Option<&BTreeMap<GitOid, GitOid>>,
    cancelled: &C,
) -> Result<crate::evidence::DecisionEvidenceBodies, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if context.repository_id != basis.body().repository_id
        || request.repository != context.repository_id
        || request.tenant != context.tenant_id
        || request.principal != context.principal_id
    {
        return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
    }
    let attempt_instant =
        crate::evidence::current_policy_instant().map_err(ProjectionFailure::Unavailable)?;
    let selected = enforce_direct_selected_at(
        store,
        cx,
        basis,
        current.refs(),
        fold,
        Some(context.principal_id),
        authentication,
        Some(attempt_instant),
        source_authorized,
        commit_trees,
        cancelled,
    )
    .await?;
    let mut evidence = match authentication {
        Some(authentication) => {
            crate::evidence::DecisionEvidenceBodies::derive_with_authentication(
                context,
                basis,
                request,
                fold,
                authentication,
            )
        }
        None => crate::evidence::DecisionEvidenceBodies::derive(context, basis, request, fold),
    }
    .map_err(ProjectionFailure::Unavailable)?;
    if let Some((selected, actor_teams)) = selected {
        let branches = review_branches(&selected);
        match selected.protection().and_then(|p| p.ref_policy.as_ref()) {
            Some(snapshot) => evidence.record_activated_policy_at_with_teams(
                context,
                basis,
                current,
                layout,
                fold,
                branches,
                snapshot.clone(),
                crate::evidence::RefPolicyPublication::Direct,
                Some(attempt_instant),
                actor_teams,
            ),
            None => evidence.record_ref_policies(context, basis, current, layout, fold, branches),
        }
        .map_err(ProjectionFailure::Refuse)?;
    }
    live(cancelled).map_err(infrastructure)?;
    Ok(evidence)
}

/// Verify a historical record against its selected policy, without running
/// today's required-check acceptance or recompiling historical source text.
pub async fn verify_direct_decision_evidence_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    record: &crate::evidence::EvaluatedPolicyDecisionEvidence,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let selected = read_at(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    // A historical 1.1 record may not substitute for a receipt from an epoch
    // with an activated DSL snapshot.
    if selected
        .protection()
        .is_some_and(|p| p.ref_policy.is_some())
    {
        return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
    }
    record
        .verify_provenance(basis, current, layout, &review_branches(&selected))
        .map_err(ProjectionFailure::Unavailable)?;
    live(cancelled).map_err(infrastructure)
}

/// Validate the evidence version and exact policy selected by its original
/// authenticated publication basis. No current policy reinterprets history.
pub async fn verify_policy_decision_record_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    current: &crate::CanonicalRefState,
    layout: fgit_types::RootLayoutVersion,
    record: &crate::evidence::PolicyDecisionRecord,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    match record {
        crate::evidence::PolicyDecisionRecord::Legacy(_) => {
            return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
        }
        crate::evidence::PolicyDecisionRecord::Evaluated(record) => {
            return verify_direct_decision_evidence_at(
                store, cx, basis, current, layout, record, cancelled,
            )
            .await;
        }
        crate::evidence::PolicyDecisionRecord::Activated(record) => {
            let selected = read_at(store, cx, basis, cancelled)
                .await
                .map_err(infrastructure)?;
            let snapshot = selected
                .protection()
                .and_then(|p| p.ref_policy.as_ref())
                .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?;
            record
                .verify_provenance(
                    basis,
                    current,
                    layout,
                    &review_branches(&selected),
                    snapshot,
                )
                .map_err(ProjectionFailure::Unavailable)?;
        }
        crate::evidence::PolicyDecisionRecord::ActorActivated(record) => {
            let selected = read_at(store, cx, basis, cancelled)
                .await
                .map_err(infrastructure)?;
            let snapshot = selected
                .protection()
                .and_then(|p| p.ref_policy.as_ref())
                .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?;
            record
                .verify_provenance(
                    basis,
                    current,
                    layout,
                    &review_branches(&selected),
                    snapshot,
                )
                .map_err(ProjectionFailure::Unavailable)?;
        }
        crate::evidence::PolicyDecisionRecord::AuthenticationActivated(record) => {
            let selected = read_at(store, cx, basis, cancelled)
                .await
                .map_err(infrastructure)?;
            let snapshot = selected
                .protection()
                .and_then(|p| p.ref_policy.as_ref())
                .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?;
            record
                .verify_provenance(
                    basis,
                    current,
                    layout,
                    &review_branches(&selected),
                    snapshot,
                )
                .map_err(ProjectionFailure::Unavailable)?;
        }
        crate::evidence::PolicyDecisionRecord::AgentAuthenticationActivated(record) => {
            let selected = read_at(store, cx, basis, cancelled)
                .await
                .map_err(infrastructure)?;
            let snapshot = selected
                .protection()
                .and_then(|p| p.ref_policy.as_ref())
                .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?;
            record
                .verify_provenance(
                    basis,
                    current,
                    layout,
                    &review_branches(&selected),
                    snapshot,
                )
                .map_err(ProjectionFailure::Unavailable)?;
        }
        crate::evidence::PolicyDecisionRecord::PrincipalKindActivated(record) => {
            let selected = read_at(store, cx, basis, cancelled)
                .await
                .map_err(infrastructure)?;
            let snapshot = selected
                .protection()
                .and_then(|p| p.ref_policy.as_ref())
                .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?;
            record
                .verify_provenance(
                    basis,
                    current,
                    layout,
                    &review_branches(&selected),
                    snapshot,
                )
                .map_err(ProjectionFailure::Unavailable)?;
        }
        crate::evidence::PolicyDecisionRecord::TimedAuthenticationActivated(record) => {
            let selected = read_at(store, cx, basis, cancelled)
                .await
                .map_err(infrastructure)?;
            let snapshot = selected
                .protection()
                .and_then(|p| p.ref_policy.as_ref())
                .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?;
            record
                .verify_provenance(
                    basis,
                    current,
                    layout,
                    &review_branches(&selected),
                    snapshot,
                )
                .map_err(ProjectionFailure::Unavailable)?;
        }
        crate::evidence::PolicyDecisionRecord::TeamAuthenticationActivated(record) => {
            let selected = read_at(store, cx, basis, cancelled)
                .await
                .map_err(infrastructure)?;
            let snapshot = selected
                .protection()
                .and_then(|p| p.ref_policy.as_ref())
                .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?;
            let expected_teams = super::teams::policy_labels_for_principal_at(
                store,
                cx,
                basis,
                record.references().principal(),
                cancelled,
            )
            .await
            .map_err(infrastructure)?;
            record
                .verify_provenance(
                    basis,
                    current,
                    layout,
                    &review_branches(&selected),
                    snapshot,
                    &expected_teams,
                )
                .map_err(ProjectionFailure::Unavailable)?;
        }
    }
    live(cancelled).map_err(infrastructure)
}

/// Historical 1.0 evidence remains valid only where no activated DSL selected
/// an additional ref decision. Metadata-only records do not call this gate.
pub async fn verify_legacy_ref_policy_absence_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let selected = read_at(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    if selected
        .protection()
        .is_some_and(|p| p.ref_policy.is_some())
    {
        return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
    }
    live(cancelled).map_err(infrastructure)
}

/// Bind the installed DSL decision into a completely folded native/legacy
/// merge before any immutable evidence or RCR is staged. Metadata operations
/// have no ref effects and are deliberately outside the DSL ref-policy scope.
pub async fn attach_prepared_policy_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    resolved: &NativeMergeBasis,
    prepared: &mut crate::merge::PreparedNativeMerge,
    publication: crate::evidence::RefPolicyPublication,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    attach_prepared_policy_selected_at(
        store,
        cx,
        context,
        basis,
        resolved,
        prepared,
        publication,
        None,
        None,
        cancelled,
    )
    .await
}

/// Attach a current policy decision and an authenticated principal receipt to a
/// completely folded merge before staging any body or attempting publication.
pub async fn attach_prepared_policy_with_authentication_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    resolved: &NativeMergeBasis,
    prepared: &mut crate::merge::PreparedNativeMerge,
    publication: crate::evidence::RefPolicyPublication,
    authentication: AdmissionAuthentication,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    attach_prepared_policy_selected_at(
        store,
        cx,
        context,
        basis,
        resolved,
        prepared,
        publication,
        Some(authentication),
        None,
        cancelled,
    )
    .await
}

pub(super) async fn attach_prepared_policy_selected_at<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    basis: &PublicationBasis,
    resolved: &NativeMergeBasis,
    prepared: &mut crate::merge::PreparedNativeMerge,
    publication: crate::evidence::RefPolicyPublication,
    authentication: Option<AdmissionAuthentication>,
    landing: Option<&super::queue::ValidatedQueueLanding>,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    require_non_agent_publication_at(
        store,
        cx,
        basis,
        Some(context.principal_id),
        authentication,
        cancelled,
    )
    .await?;
    if let Some(landing) = landing {
        if publication != crate::evidence::RefPolicyPublication::NativeMerge {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
        }
        landing
            .verify_prepared(context, basis, prepared)
            .map_err(ProjectionFailure::Refuse)?;
    }
    let attempt_instant =
        crate::evidence::current_policy_instant().map_err(ProjectionFailure::Unavailable)?;
    let (selected, mut actor_teams) =
        if publication == crate::evidence::RefPolicyPublication::Direct {
            enforce_direct_selected_at(
                store,
                cx,
                basis,
                resolved.refs.refs(),
                &prepared.fold,
                Some(context.principal_id),
                authentication,
                Some(attempt_instant),
                false,
                None,
                cancelled,
            )
            .await?
            .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?
        } else {
            if !matches!(
                prepared.event.events.as_slice(),
                [ForgeEvent {
                    payload: ForgeEventPayload::MergeCommittedNative(_),
                    ..
                }]
            ) {
                super::queue::validate_publication_shape(&prepared.event)
                    .map_err(ProjectionFailure::Unavailable)?;
            }
            let selected = read_at(store, cx, basis, cancelled)
                .await
                .map_err(infrastructure)?;
            (selected, None)
        };
    if let Some(policy) = selected.protection() {
        let effects = prepared
            .fold
            .effects()
            .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid))?;
        queue_gate::enforce(
            policy,
            basis,
            resolved.refs.refs(),
            &effects.refs,
            Some(context.principal_id),
            landing,
        )?;
    }
    if let Some(authentication) = authentication {
        prepared.evidence = crate::evidence::DecisionEvidenceBodies::derive_with_authentication(
            context,
            basis,
            &prepared.request,
            &prepared.fold,
            authentication,
        )
        .map_err(ProjectionFailure::Unavailable)?;
        prepared.materialization.record.principal_snapshot_id = prepared
            .evidence
            .principal_snapshot()
            .id()
            .map_err(ProjectionFailure::Unavailable)?;
        prepared.materialization.record.policy_decision_root = prepared
            .evidence
            .policy_decision()
            .root()
            .map_err(ProjectionFailure::Unavailable)?;
    }
    if let Some(snapshot) = selected.protection().and_then(|p| p.ref_policy.as_ref()) {
        if actor_teams.is_none() {
            actor_teams = resolve_actor_teams_if_needed(
                store,
                cx,
                basis,
                snapshot,
                Some(context.principal_id),
                cancelled,
            )
            .await?;
        }
        prepared
            .evidence
            .record_activated_policy_at_with_teams(
                context,
                basis,
                &resolved.refs,
                resolved.root_layout,
                &prepared.fold,
                review_branches(&selected),
                snapshot.clone(),
                publication,
                Some(attempt_instant),
                actor_teams,
            )
            .map_err(ProjectionFailure::Refuse)?;
        prepared.materialization.record.policy_decision_root = prepared
            .evidence
            .policy_decision()
            .root()
            .map_err(ProjectionFailure::Unavailable)?;
    }
    live(cancelled).map_err(infrastructure)
}

#[cfg(test)]
fn enforce_installed_snapshot(
    policy: &ReviewProtection,
    refs: &BTreeMap<RefName, GitOid>,
    effects: &BTreeMap<RefName, fgit_reference::effect::RefEffect>,
    principal: Option<PrincipalId>,
) -> Result<(), ProjectionFailure> {
    enforce_installed_snapshot_with_authentication(policy, refs, effects, principal, None)
}

#[cfg(test)]
fn enforce_installed_snapshot_with_authentication(
    policy: &ReviewProtection,
    refs: &BTreeMap<RefName, GitOid>,
    effects: &BTreeMap<RefName, fgit_reference::effect::RefEffect>,
    principal: Option<PrincipalId>,
    authentication: Option<AdmissionAuthentication>,
) -> Result<(), ProjectionFailure> {
    enforce_installed_snapshot_with_authentication_at_and_teams(
        policy,
        refs,
        effects,
        principal,
        authentication,
        None,
        None,
    )
}

fn enforce_installed_snapshot_with_authentication_at_and_teams(
    policy: &ReviewProtection,
    refs: &BTreeMap<RefName, GitOid>,
    effects: &BTreeMap<RefName, fgit_reference::effect::RefEffect>,
    principal: Option<PrincipalId>,
    authentication: Option<AdmissionAuthentication>,
    evaluated_at: Option<fgit_policy::PolicyInstant>,
    actor_teams: Option<&BTreeSet<fgit_policy::LabelName>>,
) -> Result<(), ProjectionFailure> {
    let Some(snapshot) = &policy.ref_policy else {
        return Ok(());
    };
    let profile = fgit_policy::reference_profile::classify(snapshot)
        .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
    let principal = match profile {
        fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceFactsV1 => {
            // Frozen ref-only predicates cannot inspect this compatibility fact.
            principal.unwrap_or_else(|| PrincipalId::from_bytes([0; 16]))
        }
        fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceActorIdV1
        | fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceAuthenticationV1
        | fgit_policy::reference_profile::ReferencePolicyProfile::ReferencePrincipalKindV1
        | fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceTimeWindowV1
        | fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceTeamMembershipV1 => {
            principal.ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))?
        }
    };
    fgit_policy::reference_profile::validate_evaluation_for(profile, snapshot, effects.keys())
        .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ResourceBudgetExceeded))?;
    let updates = crate::policy_bridge::ref_updates_from_effects(refs, effects)
        .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
    if profile == fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceTeamMembershipV1
    {
        let authentication =
            authentication.ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))?;
        if authentication.agent_provenance().is_some() {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
        }
        let teams = actor_teams.ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))?;
        let input = fgit_policy::reference_profile::TeamAuthenticatedReferenceInput::try_new(
            principal,
            authentication.authentication_strength(),
            teams.clone(),
            updates,
        )
        .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
        let verdict = fgit_policy::reference_profile::evaluate_team_authenticated(snapshot, &input)
            .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
        return if verdict.decision() == fgit_policy::Decision::Allow {
            Ok(())
        } else {
            Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ))
        };
    }
    if profile == fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceTimeWindowV1 {
        let authentication =
            authentication.ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))?;
        if authentication.agent_provenance().is_some() {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
        }
        let evaluated_at = match evaluated_at {
            Some(instant) => instant,
            None => {
                crate::evidence::current_policy_instant().map_err(ProjectionFailure::Unavailable)?
            }
        };
        let input = fgit_policy::reference_profile::TimedAuthenticatedReferenceInput::try_new(
            principal,
            authentication.authentication_strength(),
            updates,
            evaluated_at,
        )
        .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
        let verdict =
            fgit_policy::reference_profile::evaluate_timed_authenticated(snapshot, &input)
                .map_err(|_| {
                    ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied)
                })?;
        return if verdict.decision() == fgit_policy::Decision::Allow {
            Ok(())
        } else {
            Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ))
        };
    }
    if profile == fgit_policy::reference_profile::ReferencePolicyProfile::ReferencePrincipalKindV1 {
        let Some(AdmissionAuthentication::AgentCredential(agent)) = authentication else {
            // An authenticated transport or asserted principal ID supplies no
            // kind. Refuse before evaluating even negated/unreachable clauses.
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing));
        };
        agent.validate().map_err(ProjectionFailure::Refuse)?;
        if agent.agent() != principal {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
        }
        let input =
            fgit_policy::reference_profile::AgentReferenceInput::try_new(principal, updates)
                .map_err(|_| {
                    ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied)
                })?;
        let verdict = fgit_policy::reference_profile::evaluate_agent(snapshot, &input)
            .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
        return if verdict.decision() == fgit_policy::Decision::Allow {
            Ok(())
        } else {
            Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ))
        };
    }
    if profile == fgit_policy::reference_profile::ReferencePolicyProfile::ReferenceAuthenticationV1
    {
        let authentication =
            authentication.ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))?;
        let input = fgit_policy::reference_profile::AuthenticatedReferenceInput::try_new(
            principal,
            authentication.authentication_strength(),
            updates,
        )
        .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
        let verdict = fgit_policy::reference_profile::evaluate_authenticated(snapshot, &input)
            .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
        return if verdict.decision() == fgit_policy::Decision::Allow {
            Ok(())
        } else {
            Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ))
        };
    }
    let input = crate::policy_bridge::build_input_root(
        principal,
        crate::policy_bridge::default_principal_snapshot_id(),
        updates,
        fgit_policy::PolicyInstant::from_seconds(0),
    )
    .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
    // This profile can observe only the supplied principal identifier. It
    // cannot inspect compatibility kind/strength/memberships/snapshot/instant.
    let verdict = fgit_policy::evaluate(snapshot, &input)
        .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))?;
    if verdict.decision() != fgit_policy::Decision::Allow {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::ProtectedRefTransitionDenied,
        ));
    }
    Ok(())
}

fn review_branches(selected: &ProtectionState) -> Vec<RefName> {
    selected.protection().map_or_else(Vec::new, |policy| {
        policy
            .branches
            .iter()
            .filter(|rule| !rule.reviewers.is_empty() || !rule.path_reviews.is_empty())
            .map(|rule| rule.name.clone())
            .collect()
    })
}
/// Preserve every authority-selected branch when lowering into the text policy
/// profile. RefName is byte-oriented: filtering or replacing invalid UTF-8 can
/// turn an installed deny rule into the compiler's default allow. A profile
/// that cannot represent a protected name must refuse, never erase that name.
fn compile_direct_branches<'a>(
    branches: impl IntoIterator<Item = &'a fgit_types::RefName>,
) -> Result<fgit_policy::PolicySnapshot, ProjectionFailure> {
    let names = branches
        .into_iter()
        .map(|name| {
            std::str::from_utf8(name.as_bytes())
                .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))
        })
        .collect::<Result<Vec<_>, _>>()?;
    crate::policy_bridge::compile_protected_branch_rules(names)
        .map_err(|_| ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied))
}

/// Required on every production native merge validation attempt. Reuse the
/// exact-candidate gate, including opener/submitter independence and withdrawals.
/// The request seal remains unchanged: this is current repository policy, not a
/// caller-selected additional requirement or a new retry identity. `refs` must
/// be materialized from this same authenticated publication basis.
pub async fn enforce_merge_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    enforce_merge_selected_at(
        store, cx, basis, refs, intent, submitter, None, None, None, None, None, cancelled,
    )
    .await
}

/// Enforce the native merge gate with authentication established by its host.
/// Reviews and required checks remain independent requirements.
pub async fn enforce_merge_with_authentication_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    authentication: AdmissionAuthentication,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    enforce_merge_selected_at(
        store,
        cx,
        basis,
        refs,
        intent,
        submitter,
        Some(authentication),
        None,
        None,
        None,
        None,
        cancelled,
    )
    .await
}

/// Enforce every native merge requirement for the exact queue attempt already
/// authenticated by admission. The opaque context cannot be created from a
/// caller-selected policy profile or a well-formed event batch alone.
pub async fn enforce_queued_merge_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    authentication: Option<AdmissionAuthentication>,
    landing: &super::queue::ValidatedQueueLanding,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    enforce_merge_selected_at(
        store,
        cx,
        basis,
        refs,
        intent,
        submitter,
        authentication,
        Some(landing),
        None,
        None,
        None,
        cancelled,
    )
    .await
}

/// Whether the exact authority-selected target needs an authenticated source
/// delta. This is an optimization hint, not evidence that can waive the final
/// gate: enforcement reads the same canonical policy again on every attempt.
pub async fn path_reviews_required_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    target: &RefName,
    cancelled: &C,
) -> Result<bool, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let selected = read_at(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    Ok(selected
        .protection()
        .and_then(|policy| policy.branch(target))
        .is_some_and(|rule| !rule.path_reviews.is_empty()))
}

/// The native object owner supplies the complete independently verified
/// target-to-candidate delta. All installed branch, path, workflow and queue
/// requirements remain additive. No caller-provided path list can construct
/// this witness, and the legacy entry points refuse path-bearing rules.
pub async fn enforce_merge_with_paths_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    authentication: Option<AdmissionAuthentication>,
    landing: Option<&super::queue::ValidatedQueueLanding>,
    paths: &path_reviews::VerifiedMergePaths,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    enforce_merge_selected_at(
        store,
        cx,
        basis,
        refs,
        intent,
        submitter,
        authentication,
        landing,
        Some(paths),
        None,
        None,
        cancelled,
    )
    .await
}

/// Enforce all native merge gates with optional verified path-review and
/// unchanged-diff approval-survival witnesses constructed by the object owner.
pub async fn enforce_merge_with_witnesses_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    authentication: Option<AdmissionAuthentication>,
    landing: Option<&super::queue::ValidatedQueueLanding>,
    paths: Option<&path_reviews::VerifiedMergePaths>,
    surviving_approvals: Option<&approval_survival::VerifiedApprovalDiffs>,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    enforce_merge_selected_at(
        store,
        cx,
        basis,
        refs,
        intent,
        submitter,
        authentication,
        landing,
        paths,
        surviving_approvals,
        None,
        cancelled,
    )
    .await
}

/// Enforce all native merge gates with optional verified witnesses and the
/// independently verified candidate commit tree OID (for candidate
/// foreign-evidence rules including explicit `allow_same_tree` matching).
pub async fn enforce_merge_with_witnesses_and_tree_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    authentication: Option<AdmissionAuthentication>,
    landing: Option<&super::queue::ValidatedQueueLanding>,
    paths: Option<&path_reviews::VerifiedMergePaths>,
    surviving_approvals: Option<&approval_survival::VerifiedApprovalDiffs>,
    candidate_tree: Option<GitOid>,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    enforce_merge_selected_at(
        store,
        cx,
        basis,
        refs,
        intent,
        submitter,
        authentication,
        landing,
        paths,
        surviving_approvals,
        candidate_tree,
        cancelled,
    )
    .await
}

const fn allows_merge_method(
    methods: fgit_forge::event::protection::AllowedMergeMethods,
    method: super::NativeMergeMethod,
) -> bool {
    match method {
        super::NativeMergeMethod::MergeCommit => methods.allows_merge_commit(),
        super::NativeMergeMethod::Squash => methods.allows_squash(),
        super::NativeMergeMethod::Rebase => methods.allows_rebase(),
        super::NativeMergeMethod::FastForwardOnly => methods.allows_fast_forward_only(),
    }
}

async fn enforce_merge_selected_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    refs: &BTreeMap<RefName, GitOid>,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    authentication: Option<AdmissionAuthentication>,
    landing: Option<&super::queue::ValidatedQueueLanding>,
    paths: Option<&path_reviews::VerifiedMergePaths>,
    surviving_approvals: Option<&approval_survival::VerifiedApprovalDiffs>,
    candidate_tree: Option<GitOid>,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if let Some(landing) = landing {
        landing
            .verify_intent(basis, intent, submitter)
            .map_err(ProjectionFailure::Refuse)?;
    }
    let selected = read_at(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    let merge = intent.merge().map_err(infrastructure)?;
    if let Some(policy) = selected.protection() {
        let actor_teams = match &policy.ref_policy {
            Some(snapshot) => {
                resolve_actor_teams_if_needed(
                    store,
                    cx,
                    basis,
                    snapshot,
                    Some(submitter),
                    cancelled,
                )
                .await?
            }
            None => None,
        };
        enforce_installed_snapshot_with_authentication_at_and_teams(
            policy,
            refs,
            &BTreeMap::from([(
                merge.target_ref.clone(),
                fgit_reference::effect::RefEffect::Set(merge.merge_commit),
            )]),
            Some(submitter),
            authentication,
            None,
            actor_teams.as_ref(),
        )?;
        queue_gate::enforce(
            policy,
            basis,
            refs,
            &BTreeMap::from([(
                merge.target_ref.clone(),
                fgit_reference::effect::RefEffect::Set(merge.merge_commit),
            )]),
            Some(submitter),
            landing,
        )?;
    }
    if let Some(rule) = selected
        .protection()
        .and_then(|p| p.branch(&merge.target_ref))
    {
        if !allows_merge_method(rule.allowed_merge_methods, intent.method()) {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ));
        }
        let review_options = super::pull_request::reviews::gate::ReviewGateOptions {
            approval_survival: rule.approval_survival,
            require_authenticated_reviewers: rule.require_authenticated_reviewers,
        };
        path_reviews::verify_at(
            store,
            cx,
            basis,
            intent,
            submitter,
            selected.policy_epoch,
            &rule.path_reviews,
            paths,
            review_options,
            surviving_approvals,
            cancelled,
        )
        .await?;
        if !rule.reviewers.is_empty() {
            super::pull_request::reviews::gate::verify_quorum_with_policy_at(
                store,
                cx,
                basis,
                intent,
                submitter,
                selected.policy_epoch,
                &rule.reviewers,
                rule.required_approvals,
                review_options,
                surviving_approvals,
                cancelled,
            )
            .await?;
        }
        candidate_checks::verify_at(
            store,
            cx,
            basis,
            refs,
            intent,
            &rule.required_checks,
            &rule.required_candidate_checks,
            cancelled,
        )
        .await?;
    }
    let evaluated_at_unix = super::evidence_exchange::current_authority_unix_seconds();
    super::evidence_exchange::verify_branch_foreign_evidence_at(
        store,
        cx,
        basis,
        &merge.target_ref,
        merge.merge_commit,
        candidate_tree,
        evaluated_at_unix,
        cancelled,
    )
    .await?;
    live(cancelled).map_err(infrastructure)
}

/// Verify the one policy-epoch transition this embedded profile can publish.
/// The RCR records the policy used to authorize it (the predecessor epoch),
/// while its successor head records the newly installed policy epoch. This
/// exception is accepted only for the exact authenticated singleton event and
/// an independently checked administrator/version transition; arbitrary epoch
/// mismatches remain corruption, not an instruction to reset policy.
pub async fn verify_epoch_advance_at<S, C>(
    store: &S,
    cx: &S::Context,
    predecessor: &PublicationBasis,
    successor: &fgit_codec::schema::RepositoryAuthorityHeadBody,
    batch: &fgit_codec::schema::RepositoryDecisionBatchBody,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled)?;
    let [record] = batch.committed_rcrs.as_slice() else {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    };
    if batch.decisions.len() != 1
        || record.policy_epoch != predecessor.body().policy_epoch
        || successor.policy_epoch
            != predecessor
                .body()
                .policy_epoch
                .next()
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
        || record.resulting_ref_root != predecessor.body().ref_root
        || successor.retention_root != predecessor.body().retention_root
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let selected = storage::read_events(
        store,
        cx,
        successor.repository_id,
        record.forge_event_batch_root,
    )
    .await?;
    let previous = read_at(store, cx, predecessor, cancelled).await?;
    let successor_id = fgit_codec::body_id(&fgit_codec::CryptoBodyIdentity, successor)
        .and_then(|id| RepositoryAuthorityHeadId::from_internal_object_id(id).map_err(Into::into))
        .map_err(|_| unavailable(RefusalCode::AuthorityReceiptInvalid))?;
    if selected.events.is_empty() {
        return verify_hidden_ref_policy_advance_at(
            store,
            cx,
            predecessor,
            successor,
            successor_id,
            batch,
            record,
            &previous,
            cancelled,
        )
        .await;
    }
    let [event] = selected.events.as_slice() else {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    };
    validate_transition(
        previous.event.as_ref(),
        event,
        predecessor.body().policy_epoch,
    )
    .map_err(unavailable)?;
    fgit_authority::verify_capability_revocation_epoch_transition_async(
        store,
        cx,
        predecessor.body(),
        successor,
        record.forge_event_batch_root,
    )
    .await?;
    let current = read_at(
        store,
        cx,
        &PublicationBasis::new(successor_id, successor.clone()),
        cancelled,
    )
    .await?;
    if current.event.as_ref() != Some(event) {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    live(cancelled)
}

const OBJECT_CLOSURE_NAMESPACE: &[u8] = b"frankengit/admission/object-closure/v1/";

async fn verify_hidden_ref_policy_advance_at<S, C>(
    store: &S,
    cx: &S::Context,
    predecessor: &PublicationBasis,
    successor: &fgit_codec::schema::RepositoryAuthorityHeadBody,
    successor_id: RepositoryAuthorityHeadId,
    batch: &fgit_codec::schema::RepositoryDecisionBatchBody,
    record: &fgit_codec::schema::RepositoryCommitRecord,
    previous: &ProtectionState,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if successor.forge_position_root != predecessor.body().forge_position_root
        || record.resulting_forge_position_root != predecessor.body().forge_position_root
        || successor.ref_root != predecessor.body().ref_root
        || successor.outbox_root != predecessor.body().outbox_root
        || batch.compaction_generation_link.is_some()
        || successor.configuration_root == predecessor.body().configuration_root
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let before = fgit_authority::read_repository_incarnation_configuration_async(
        store,
        cx,
        &predecessor.body().configuration_root,
    )
    .await?;
    // A policy change admits no new objects. Legacy layouts record an empty
    // per-decision closure, while layout 6 carries the predecessor's exact
    // cumulative commitment, including when the repository is empty.
    let (_, expected_closure_root) =
        storage::read_carried_object_closure(store, cx, predecessor, before.root_layout, cancelled)
            .await?;
    if record.object_closure_root != expected_closure_root {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let after = fgit_authority::read_repository_incarnation_configuration_async(
        store,
        cx,
        &successor.configuration_root,
    )
    .await?;
    if after.root_layout != before.root_layout
        || after.object_format != before.object_format
        || after.repository_incarnation_id != before.repository_incarnation_id
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let hidden_policy_changed = after.policy_root != before.policy_root;
    if let Some(policy_root) = after.policy_root {
        let policy_body =
            fgit_authority::read_hidden_ref_policy_async(store, cx, &policy_root).await?;
        let mut visibility = fgit_wire::visibility::RefVisibility::new();
        for rule in &policy_body.rules {
            visibility
                .push_rule(rule, &fgit_wire::WireLimits::default())
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        }
    }
    match (
        before.capability_revocation_root,
        after.capability_revocation_root,
    ) {
        (None, None) => {
            if !hidden_policy_changed {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
        }
        (Some(before_gen_root), Some(after_gen_root)) => {
            let before_gen = fgit_authority::read_capability_revocation_generation_by_id_async(
                store,
                cx,
                fgit_authority::capability_revocation_generation_id_from_root(&before_gen_root),
            )
            .await
            .map_err(AdmissionError::from)?;
            let after_gen = fgit_authority::read_capability_revocation_generation_by_id_async(
                store,
                cx,
                fgit_authority::capability_revocation_generation_id_from_root(&after_gen_root),
            )
            .await
            .map_err(AdmissionError::from)?;
            let before_ids = before_gen.body().revoked_capability_ids();
            let after_ids = after_gen.body().revoked_capability_ids();
            let revocation_set_valid = if hidden_policy_changed {
                after_ids == before_ids
            } else {
                // Pure capability-revocation epoch advance: strictly monotonic
                // (never drops an earlier revocation) and adds at least one new
                // revoked capability ID.
                after_ids.len() > before_ids.len()
                    && after_ids.windows(2).all(|pair| pair[0] < pair[1])
                    && before_ids
                        .iter()
                        .all(|id| after_ids.binary_search(id).is_ok())
            };
            if after_gen.body().tenant_id() != before_gen.body().tenant_id()
                || after_gen.body().repository_id() != predecessor.body().repository_id
                || after_gen.body().repository_incarnation_id() != before.repository_incarnation_id
                || after_gen.body().policy_epoch() != successor.policy_epoch
                || after_gen.body().predecessor_generation_id() != Some(before_gen.generation_id())
                || !revocation_set_valid
                || after_gen.body().evidence_root() != record.forge_event_batch_root
            {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
        }
        _ => return Err(unavailable(RefusalCode::EvidenceInvalid)),
    }
    let current = read_at(
        store,
        cx,
        &PublicationBasis::new(successor_id, successor.clone()),
        cancelled,
    )
    .await?;
    if current.event != previous.event {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    live(cancelled)
}

/// Stage and atomically publish a canonical hidden-ref policy transition as an
/// authenticated 1-decision policy-epoch advance, preserving all source, forge,
/// retention, outbox, and capability-revocation roots.
pub async fn publish_hidden_ref_policy_async<S>(
    store: &S,
    cx: &S::Context,
    head_key: &fgit_authority::HeadKey,
    tenant_id: fgit_types::TenantId,
    policy: Option<&fgit_codec::HiddenRefPolicyBody>,
    tx_id: fgit_types::TxId,
) -> Result<RepositoryAuthorityHeadId, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
{
    if let Some(policy_body) = policy {
        let mut visibility = fgit_wire::visibility::RefVisibility::new();
        for rule in &policy_body.rules {
            visibility
                .push_rule(rule, &fgit_wire::WireLimits::default())
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        }
    }
    let fgit_authority::HeadRead::Present(receipt) = store.read_head(cx, head_key).await? else {
        return Err(unavailable(RefusalCode::AuthorityReceiptInvalid));
    };
    let authenticated = store.authenticate_head_receipt(cx, &receipt).await?;
    let prior = authenticated
        .body()
        .map_err(|_| unavailable(RefusalCode::AuthorityReceiptInvalid))?;
    let prior_id = fgit_authority::authority_head_identity(&prior)?;
    let basis = PublicationBasis::new(prior_id, prior.clone());
    // Branch protection and hidden-ref policies coexist because
    // `resulting_forge_position_root` is preserved unchanged; production
    // callers use `admit_hidden_ref_policy_async` for sealed principal/epoch
    // enforcement.
    let existing_evidence =
        fgit_authority::read_repository_incarnation_configuration_evidence_async(
            store,
            cx,
            &prior.configuration_root,
        )
        .await?;
    let existing = existing_evidence.normalized();
    let policy_root = match policy {
        Some(policy_body) => {
            Some(fgit_authority::stage_hidden_ref_policy_async(store, cx, policy_body).await?)
        }
        None => None,
    };
    if policy_root == existing.policy_root {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let (carried_closure, object_closure_root) =
        storage::read_carried_object_closure(store, cx, &basis, existing.root_layout, &|| false)
            .await?;
    let closure_frame = fgit_codec::encode_body(&carried_closure)
        .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
    match store
        .put_if_absent(
            cx,
            &storage::body_key(
                OBJECT_CLOSURE_NAMESPACE,
                prior.repository_id,
                object_closure_root,
            )?,
            &closure_frame,
        )
        .await?
    {
        fgit_authority::PutOutcome::Created | fgit_authority::PutOutcome::IdenticalRetry => {}
        fgit_authority::PutOutcome::Conflict => {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    let empty_event_root = storage::stage_body(
        store,
        cx,
        prior.repository_id,
        storage::EVENT_NAMESPACE,
        &ForgeEventBatch { events: Vec::new() },
    )
    .await?;
    let empty_outbox = crate::evidence::OutboxEffectBatch::empty()
        .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
    let empty_outbox_root = storage::stage_body(
        store,
        cx,
        prior.repository_id,
        super::history::OUTBOX_EFFECT_NAMESPACE,
        &empty_outbox,
    )
    .await?;
    let next_epoch = prior
        .policy_epoch
        .next()
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    let configuration_root = if let Some(before_gen_root) = existing.capability_revocation_root {
        let before_gen = fgit_authority::read_capability_revocation_generation_by_id_async(
            store,
            cx,
            fgit_authority::capability_revocation_generation_id_from_root(&before_gen_root),
        )
        .await
        .map_err(AdmissionError::from)?;
        let carried_gen = fgit_authority::CapabilityRevocationGenerationBody::try_new(
            tenant_id,
            prior.repository_id,
            existing.repository_incarnation_id,
            next_epoch,
            Some(before_gen.generation_id()),
            before_gen.body().revoked_capability_ids().to_vec(),
            empty_event_root,
        )
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        let staged_gen =
            fgit_authority::stage_capability_revocation_generation_async(store, cx, &carried_gen)
                .await
                .map_err(AdmissionError::from)?;
        fgit_authority::stage_revocation_aware_repository_incarnation_configuration_async(
            store,
            cx,
            &fgit_codec::RepositoryIncarnationConfigurationBodyV2_2 {
                root_layout: existing.root_layout,
                object_format: existing.object_format,
                repository_incarnation_id: existing.repository_incarnation_id,
                policy_root,
                capability_revocation_root: Some(staged_gen.generation_root()),
            },
        )
        .await?
    } else if matches!(
        existing_evidence,
        fgit_authority::RepositoryIncarnationConfigurationEvidence::V2_2(_)
    ) {
        fgit_authority::stage_revocation_aware_repository_incarnation_configuration_async(
            store,
            cx,
            &fgit_codec::RepositoryIncarnationConfigurationBodyV2_2 {
                root_layout: existing.root_layout,
                object_format: existing.object_format,
                repository_incarnation_id: existing.repository_incarnation_id,
                policy_root,
                capability_revocation_root: None,
            },
        )
        .await?
    } else {
        fgit_authority::stage_latest_repository_incarnation_configuration_async(
            store,
            cx,
            &fgit_codec::RepositoryIncarnationConfigurationBodyV2_1 {
                root_layout: existing.root_layout,
                object_format: existing.object_format,
                repository_incarnation_id: existing.repository_incarnation_id,
                policy_root,
            },
        )
        .await?
    };
    let cumulative = fgit_authority::collect_cumulative_outcomes_at_authenticated_head_async(
        store,
        cx,
        &authenticated,
    )
    .await?;
    let mut plan = fgit_chronicle::PublicationPlan::open(basis.clone())?;
    plan.commit(fgit_codec::RepositoryCommitRecord {
        repository_id: prior.repository_id,
        repository_sequence: basis
            .open_repository_sequence()
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?,
        parent_rcr_id: prior.latest_committed_rcr_id,
        tx_id,
        principal_snapshot_id: fgit_types::PrincipalSnapshotId::from_digest(
            configuration_root.algorithm(),
            fgit_types::CANONICAL_CODEC_VERSION,
            *configuration_root.bytes(),
        ),
        canonical_request_digest: configuration_root,
        ref_delta_root: empty_event_root,
        resulting_ref_root: prior.ref_root,
        object_closure_root,
        forge_event_batch_root: empty_event_root,
        resulting_forge_position_root: prior.forge_position_root,
        policy_epoch: prior.policy_epoch,
        policy_decision_root: configuration_root,
        invariant_evidence_root: empty_event_root,
        outbox_effect_root: empty_outbox_root,
        retention_delta_root: empty_event_root,
    });
    let roots = fgit_chronicle::ResultingRoots {
        policy_epoch: next_epoch,
        ..fgit_chronicle::ResultingRoots::carried_forward(&basis)
    };
    let publication = plan.seal(
        &fgit_codec::CryptoBodyIdentity,
        roots,
        &cumulative,
        receipt.token(),
    )?;
    let mut head = publication.head().clone();
    head.configuration_root = configuration_root;
    let outcome = fgit_authority::publish_decisions_with_cumulative_async(
        store,
        cx,
        head_key,
        receipt.token(),
        publication.batch(),
        &head,
        tenant_id,
        &cumulative,
    )
    .await?;
    match outcome {
        fgit_authority::PublicationOutcome::Published(_) => {
            Ok(fgit_authority::authority_head_identity(&head)?)
        }
        fgit_authority::PublicationOutcome::PredecessorMismatch => {
            Err(unavailable(RefusalCode::AuthorityReceiptStale))
        }
        fgit_authority::PublicationOutcome::AlreadyDecided { .. } => {
            Err(unavailable(RefusalCode::EvidenceInvalid))
        }
    }
}

#[cfg(test)]
#[path = "protection/revocation_interruption_tests.rs"]
mod revocation_interruption_tests;

#[cfg(test)]
mod direct_policy_tests {
    use super::*;
    use fgit_authority::{ExpectedOld, ProposedNew, RefCommand};
    use fgit_types::{GitOid, GitOidSha1, RefName};
    use std::collections::BTreeMap;

    fn agent_authentication(
        principal: PrincipalId,
        sponsor_kind: fgit_forge::event::agent_credential::SponsorKind,
    ) -> AdmissionAuthentication {
        AdmissionAuthentication::AgentCredential(
            crate::evidence::AgentAuthentication::try_new(
                principal,
                PrincipalId::from_bytes([0x44; 16]),
                sponsor_kind,
                fgit_forge::event::agent_credential::AgentCredentialId::try_new([0x55; 32])
                    .unwrap(),
                fgit_codec::harness::digest_of(7),
                [0x66; 32],
                100,
                200,
            )
            .unwrap(),
        )
    }

    #[test]
    fn installed_principal_kind_policy_uses_agent_witness_and_never_sponsor_kind() {
        use fgit_forge::event::agent_credential::SponsorKind;
        let principal = PrincipalId::from_bytes([0x33; 16]);
        for oid in [
            GitOid::Sha1(GitOidSha1::from_bytes([1; 20])),
            GitOid::Sha256(fgit_types::GitOidSha256::from_bytes([1; 32])),
        ] {
            let effects = BTreeMap::from([(
                RefName::try_new(b"refs/heads/agent-\xff").unwrap(),
                fgit_reference::effect::RefEffect::Set(oid),
            )]);
            for (predicate, allowed) in [
                (
                    "actor.kind == agent and actor.authentication == single_factor",
                    true,
                ),
                ("actor.kind in {human, agent}", true),
                ("not actor.kind == human", true),
                ("actor.kind == human", false),
                ("actor.kind == service", false),
                (
                    "actor.kind == agent and actor.authentication >= multi_factor",
                    false,
                ),
            ] {
                let policy = ReviewProtection {
                    administrators: vec![principal],
                    branches: Vec::new(),
                    ref_policy: Some(fgit_forge::event::protection::compile_ref_policy(&format!(
                        "policy p {{ rule r {{ when {predicate} then allow }} default deny \"credential requirement\" }}"
                    )).unwrap()),
                };
                for kind in [SponsorKind::Human, SponsorKind::Service] {
                    let result = enforce_installed_snapshot_with_authentication(
                        &policy,
                        &BTreeMap::new(),
                        &effects,
                        Some(principal),
                        Some(agent_authentication(principal, kind)),
                    );
                    if allowed {
                        result.unwrap();
                    } else {
                        assert!(
                            matches!(
                                result,
                                Err(ProjectionFailure::Refuse(
                                    RefusalCode::ProtectedRefTransitionDenied
                                ))
                            ),
                            "{predicate}"
                        );
                    }
                }
                assert!(matches!(
                    enforce_installed_snapshot_with_authentication(
                        &policy,
                        &BTreeMap::new(),
                        &effects,
                        Some(principal),
                        Some(agent_authentication(
                            PrincipalId::from_bytes([0x77; 16]),
                            SponsorKind::Human
                        )),
                    ),
                    Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid)),
                ));
            }
        }
    }

    #[test]
    fn unknown_principal_kind_is_missing_even_when_negated_unreachable_or_without_subjects() {
        let principal = PrincipalId::from_bytes([0x33; 16]);
        let effects = BTreeMap::from([(
            RefName::try_new(b"refs/heads/main").unwrap(),
            fgit_reference::effect::RefEffect::Set(GitOid::Sha1(GitOidSha1::from_bytes([1; 20]))),
        )]);
        for predicate in [
            "actor.kind == agent",
            "not actor.kind == human",
            "actor.id == \"unreachable\" and actor.kind == agent",
        ] {
            let policy = ReviewProtection {
                administrators: vec![principal],
                branches: Vec::new(),
                ref_policy: Some(
                    fgit_forge::event::protection::compile_ref_policy(&format!(
                        "policy p {{ rule r {{ when {predicate} then allow }} default allow }}"
                    ))
                    .unwrap(),
                ),
            };
            for effects in [&effects, &BTreeMap::new()] {
                for authentication in [
                    None,
                    Some(AdmissionAuthentication::OperatorAssertion),
                    Some(AdmissionAuthentication::HttpToken),
                    Some(AdmissionAuthentication::SshDeployKey),
                ] {
                    assert!(matches!(
                        enforce_installed_snapshot_with_authentication(
                            &policy,
                            &BTreeMap::new(),
                            effects,
                            Some(principal),
                            authentication,
                        ),
                        Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing)),
                    ));
                }
                assert!(matches!(
                    enforce_installed_snapshot_with_authentication(
                        &policy,
                        &BTreeMap::new(),
                        effects,
                        None,
                        Some(agent_authentication(
                            principal,
                            fgit_forge::event::agent_credential::SponsorKind::Human
                        )),
                    ),
                    Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing)),
                ));
            }
        }
    }

    #[test]
    fn installed_authentication_policy_requires_verified_facts_with_permitted_twins() {
        let principal = PrincipalId::from_bytes([0x33; 16]);
        let mut policy = ReviewProtection {
            administrators: vec![principal],
            branches: Vec::new(),
            ref_policy: Some(fgit_forge::event::protection::compile_ref_policy(
                "policy credential { rule writers { when actor.id == \"33333333333333333333333333333333\" and actor.authentication >= single_factor then allow } default deny \"credential required\" }"
            ).unwrap()),
        };
        let effects = BTreeMap::from([(
            RefName::try_new(b"refs/heads/main").unwrap(),
            fgit_reference::effect::RefEffect::Set(GitOid::Sha1(GitOidSha1::from_bytes([1; 20]))),
        )]);
        let refs = BTreeMap::new();
        assert!(matches!(
            enforce_installed_snapshot(&policy, &refs, &effects, Some(principal)),
            Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing)),
        ));
        assert!(matches!(
            enforce_installed_snapshot_with_authentication(
                &policy,
                &refs,
                &effects,
                Some(principal),
                Some(AdmissionAuthentication::OperatorAssertion),
            ),
            Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied
            )),
        ));
        for authentication in [
            AdmissionAuthentication::HttpToken,
            AdmissionAuthentication::SshDeployKey,
        ] {
            enforce_installed_snapshot_with_authentication(
                &policy,
                &refs,
                &effects,
                Some(principal),
                Some(authentication),
            )
            .unwrap();
            assert!(matches!(
                enforce_installed_snapshot_with_authentication(
                    &policy,
                    &refs,
                    &effects,
                    None,
                    Some(authentication)
                ),
                Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing)),
            ));
            assert!(matches!(
                enforce_installed_snapshot_with_authentication(
                    &policy,
                    &refs,
                    &effects,
                    Some(PrincipalId::from_bytes([0x99; 16])),
                    Some(authentication)
                ),
                Err(ProjectionFailure::Refuse(
                    RefusalCode::ProtectedRefTransitionDenied
                )),
            ));
        }
        for strength in ["multi_factor", "hardware_backed"] {
            policy.ref_policy = Some(fgit_forge::event::protection::compile_ref_policy(&format!(
                "policy stronger {{ rule credential {{ when actor.authentication >= {strength} then allow }} default deny \"stronger credential required\" }}"
            )).unwrap());
            for authentication in [
                AdmissionAuthentication::HttpToken,
                AdmissionAuthentication::SshDeployKey,
            ] {
                assert!(matches!(
                    enforce_installed_snapshot_with_authentication(
                        &policy,
                        &refs,
                        &effects,
                        Some(principal),
                        Some(authentication)
                    ),
                    Err(ProjectionFailure::Refuse(
                        RefusalCode::ProtectedRefTransitionDenied
                    )),
                ));
            }
        }
    }

    #[test]
    fn absent_authentication_cannot_satisfy_a_negated_predicate() {
        let principal = PrincipalId::from_bytes([0x33; 16]);
        let policy = ReviewProtection {
            administrators: vec![principal],
            branches: Vec::new(),
            ref_policy: Some(fgit_forge::event::protection::compile_ref_policy(
                "policy explicit { rule weak { when not actor.authentication >= single_factor then allow } default deny \"explicit weak identity required\" }"
            ).unwrap()),
        };
        let effects = BTreeMap::from([(
            RefName::try_new(b"refs/heads/main").unwrap(),
            fgit_reference::effect::RefEffect::Set(GitOid::Sha1(GitOidSha1::from_bytes([1; 20]))),
        )]);
        assert!(matches!(
            enforce_installed_snapshot(&policy, &BTreeMap::new(), &effects, Some(principal)),
            Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing)),
        ));
        enforce_installed_snapshot_with_authentication(
            &policy,
            &BTreeMap::new(),
            &effects,
            Some(principal),
            Some(AdmissionAuthentication::OperatorAssertion),
        )
        .unwrap();
    }

    #[test]
    fn installed_actor_policy_requires_actual_principal_and_has_permit_twin() {
        let principal = PrincipalId::from_bytes([0x33; 16]);
        let policy = ReviewProtection {
            administrators: vec![principal],
            branches: Vec::new(),
            ref_policy: Some(fgit_forge::event::protection::compile_ref_policy(
                "policy releases { rule publishers { when actor.id == \"33333333333333333333333333333333\" then allow } default deny \"publisher required\" }"
            ).unwrap()),
        };
        let target = RefName::try_new(b"refs/tags/release").unwrap();
        let effects = BTreeMap::from([(
            target,
            fgit_reference::effect::RefEffect::Set(GitOid::Sha1(GitOidSha1::from_bytes([1; 20]))),
        )]);
        let refs = BTreeMap::new();
        enforce_installed_snapshot(&policy, &refs, &effects, Some(principal)).unwrap();
        assert!(matches!(
            enforce_installed_snapshot(
                &policy,
                &refs,
                &effects,
                Some(PrincipalId::from_bytes([0x99; 16]))
            ),
            Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied
            ))
        ));
        assert!(matches!(
            enforce_installed_snapshot(&policy, &refs, &effects, None),
            Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))
        ));

        // In particular, a compatibility path without identity cannot satisfy
        // an administrator's rule allowing the all-zero principal identifier.
        let mut zero = policy;
        zero.ref_policy = Some(fgit_forge::event::protection::compile_ref_policy(
            "policy zero { rule selected { when actor.id == \"00000000000000000000000000000000\" then allow } default deny \"selected principal\" }"
        ).unwrap());
        assert!(matches!(
            enforce_installed_snapshot(&zero, &refs, &effects, None),
            Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))
        ));
        enforce_installed_snapshot(
            &zero,
            &refs,
            &effects,
            Some(PrincipalId::from_bytes([0; 16])),
        )
        .unwrap();
    }

    #[test]
    fn non_utf8_protection_cannot_disappear_into_default_allow() {
        let raw = RefName::try_new(b"refs/heads/non-utf8-\xff").unwrap();
        let ordinary = RefName::try_new(b"refs/heads/main").unwrap();
        for names in [vec![&raw], vec![&ordinary, &raw], vec![&raw, &ordinary]] {
            assert!(matches!(
                compile_direct_branches(names),
                Err(ProjectionFailure::Refuse(
                    RefusalCode::ProtectedRefTransitionDenied
                ))
            ));
        }
    }

    #[test]
    fn representable_protection_retains_identity_and_exact_denials() {
        let names = [
            RefName::try_new(b"refs/heads/main").unwrap(),
            RefName::try_new(b"refs/heads/release\"or\"true").unwrap(),
        ];
        let compiled = compile_direct_branches(&names).unwrap();
        let expected = crate::policy_bridge::compile_protected_branch_rules([
            "refs/heads/main",
            "refs/heads/release\"or\"true",
        ])
        .unwrap();
        assert_eq!(compiled.id(), expected.id());
        let mut source = crate::policy_bridge::InMemoryPolicySnapshots::new();
        let id = source.pin(compiled);
        let old = GitOid::Sha1(GitOidSha1::from_bytes([1; 20]));
        let new = GitOid::Sha1(GitOidSha1::from_bytes([2; 20]));
        for (name, protected) in [
            (names[0].clone(), true),
            (names[1].clone(), true),
            (RefName::try_new(b"refs/heads/topic").unwrap(), false),
        ] {
            for proposed_new in [ProposedNew::Update(new), ProposedNew::Delete] {
                let commands = [RefCommand {
                    name: name.clone(),
                    expected_old: ExpectedOld::Exactly(old),
                    proposed_new,
                    force: false,
                }];
                let verdict = crate::policy_bridge::evaluate_receive_pack_protection(
                    &source,
                    &id,
                    &crate::policy_bridge::SubjectCodeMap::default(),
                    PrincipalId::from_bytes([7; 16]),
                    crate::policy_bridge::default_principal_snapshot_id(),
                    &BTreeMap::from([(name.clone(), old)]),
                    &commands,
                    fgit_policy::PolicyInstant::from_seconds(0),
                )
                .unwrap();
                assert_eq!(
                    verdict.refusal,
                    protected.then_some(RefusalCode::ProtectedRefTransitionDenied)
                );
            }
        }
    }

    #[test]
    fn derived_branch_review_requirement_covers_no_rule_one_several_and_named_people() {
        use fgit_forge::event::protection::{
            AllowedMergeMethods, PathReviewRule, PathReviewScope, ProtectedBranch,
        };
        use fgit_types::RepositoryAuthorityHeadId;

        let head = RepositoryAuthorityHeadId::from_digest(
            fgit_types::DigestAlgorithmId::try_new(1).unwrap(),
            fgit_types::CANONICAL_CODEC_VERSION,
            fgit_types::DigestBytes::try_new(&[0x11; 32]).unwrap(),
        );
        let main = RefName::try_new(b"refs/heads/main").unwrap();
        let other = RefName::try_new(b"refs/heads/topic").unwrap();
        let admin = PrincipalId::from_bytes([1; 16]);
        let r1 = PrincipalId::from_bytes([2; 16]);
        let r2 = PrincipalId::from_bytes([3; 16]);
        let r3 = PrincipalId::from_bytes([4; 16]);

        // 1. No rule installed at all.
        let empty = ProtectionState {
            source_head: head,
            policy_epoch: PolicyEpoch::FIRST,
            event: None,
        };
        let derived_none = derive_branch_review_requirement(&empty, &main).unwrap();
        assert!(!derived_none.review_required());
        let expected_digest = empty.policy_digest().unwrap();
        assert_eq!(derived_none.policy_digest(), expected_digest);
        assert_eq!(
            derived_none.policy_note(),
            format!("no review required by policy {expected_digest}")
        );

        let make_state = |epoch: u64, branch: ProtectedBranch| {
            let cmd = ProtectionCommand {
                expected_version: fgit_forge::ExpectedVersion::NewStream,
                expected_epoch: PolicyEpoch::FIRST,
                protection: ReviewProtection {
                    administrators: vec![admin],
                    branches: vec![branch],
                    ref_policy: None,
                },
            };
            ProtectionState {
                source_head: head,
                policy_epoch: PolicyEpoch::try_new(epoch).unwrap(),
                event: Some(cmd.proposed_event(admin).unwrap()),
            }
        };

        // 2. One approval from a pool (and unprotected sibling branch -> no review required).
        let one_approval = make_state(
            2,
            ProtectedBranch {
                name: main.clone(),
                reviewers: vec![r1, r2],
                required_approvals: 1,
                required_checks: Vec::new(),
                required_candidate_checks: Vec::new(),
                require_merge_queue: false,
                path_reviews: Vec::new(),
                allowed_merge_methods: AllowedMergeMethods::ALL,
                approval_survival: Default::default(),
                require_authenticated_reviewers: false,
            },
        );
        let derived_one = derive_branch_review_requirement(&one_approval, &main).unwrap();
        assert!(derived_one.review_required());
        assert_eq!(
            derived_one,
            DerivedBranchReviewRequirement::ReviewRequired {
                policy_epoch: PolicyEpoch::try_new(2).unwrap(),
                policy_digest: one_approval.policy_digest().unwrap(),
                required_approvals: 1,
                reviewers: vec![r1, r2],
                path_review_rules: 0,
                require_authenticated_reviewers: false,
            }
        );
        let derived_sibling = derive_branch_review_requirement(&one_approval, &other).unwrap();
        assert!(!derived_sibling.review_required());
        assert_eq!(
            derived_sibling.policy_note(),
            format!(
                "no review required by policy {}",
                one_approval.policy_digest().unwrap()
            )
        );
        assert_ne!(
            one_approval.policy_digest().unwrap(),
            empty.policy_digest().unwrap()
        );

        // 3. Several approvals (2 of 3).
        let several = make_state(
            3,
            ProtectedBranch {
                name: main.clone(),
                reviewers: vec![r1, r2, r3],
                required_approvals: 2,
                required_checks: Vec::new(),
                required_candidate_checks: Vec::new(),
                require_merge_queue: false,
                path_reviews: Vec::new(),
                allowed_merge_methods: AllowedMergeMethods::ALL,
                approval_survival: Default::default(),
                require_authenticated_reviewers: true,
            },
        );
        let derived_several = derive_branch_review_requirement(&several, &main).unwrap();
        assert_eq!(
            derived_several,
            DerivedBranchReviewRequirement::ReviewRequired {
                policy_epoch: PolicyEpoch::try_new(3).unwrap(),
                policy_digest: several.policy_digest().unwrap(),
                required_approvals: 2,
                reviewers: vec![r1, r2, r3],
                path_review_rules: 0,
                require_authenticated_reviewers: true,
            }
        );

        // 4. Rule that names specific people (unanimous named reviewers + path review rule).
        let named = make_state(
            4,
            ProtectedBranch {
                name: main.clone(),
                reviewers: vec![r1, r3],
                required_approvals: 2,
                required_checks: Vec::new(),
                required_candidate_checks: Vec::new(),
                require_merge_queue: false,
                path_reviews: vec![PathReviewRule {
                    path: b"SECURITY.md".to_vec(),
                    scope: PathReviewScope::Exact,
                    reviewers: vec![r2],
                    required_approvals: 1,
                }],
                allowed_merge_methods: AllowedMergeMethods::ALL,
                approval_survival: Default::default(),
                require_authenticated_reviewers: false,
            },
        );
        let derived_named = derive_branch_review_requirement(&named, &main).unwrap();
        assert_eq!(
            derived_named,
            DerivedBranchReviewRequirement::ReviewRequired {
                policy_epoch: PolicyEpoch::try_new(4).unwrap(),
                policy_digest: named.policy_digest().unwrap(),
                required_approvals: 2,
                reviewers: vec![r1, r3],
                path_review_rules: 1,
                require_authenticated_reviewers: false,
            }
        );
        assert!(
            derived_named
                .policy_note()
                .contains("2 of 2 named reviewer(s) plus 1 path rule(s)")
        );
    }
}
