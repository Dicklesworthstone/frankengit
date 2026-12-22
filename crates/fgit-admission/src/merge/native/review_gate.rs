//! Exact named-reviewer preconditions inside the native publication loop.
//! Requirements are immutable request semantics, not an approval boolean supplied
//! by the CLI. Repository-wide protected-ref policy remains a separate owner.
use super::super::super::{
    NativeMergeIntent, NativeMergeProjection, admit_merge_attempt_async, storage, unavailable,
};
use crate::merge::NativeMergeBasis;
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, AsyncAdmissionProjection,
    CommitMaterialization, ProjectionFailure, RefusalMaterialization, ValidatedClosure,
};
use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_forge::event::protection::ApprovalSurvivalRule;
use fgit_forge::event::review::{
    CandidateBinding, NativeReviewEvent, ReviewAuthentication, ReviewDecision, ReviewSubject,
};
use fgit_forge::{AggregateId, ExpectedVersion, ForgeEventPayload};
use fgit_reference::intent::TransactionRequest;
use fgit_types::{AsciiSlug, Digest, PolicyEpoch, PrincipalId, RefusalCode, TxId};
use std::collections::BTreeSet;
use std::future::Future;

pub const MAX_REQUIRED_REVIEWERS: usize = 32;

/// Branch-policy options governing which approvals satisfy the review gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewGateOptions {
    pub approval_survival: ApprovalSurvivalRule,
    pub require_authenticated_reviewers: bool,
}

impl ReviewGateOptions {
    #[must_use]
    pub const fn exact_candidate(require_authenticated_reviewers: bool) -> Self {
        Self {
            approval_survival: ApprovalSurvivalRule::ExactCandidate,
            require_authenticated_reviewers,
        }
    }
}

const MAX_POLICY_REVIEW_NOTE_BYTES: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
struct PolicyReviewBasis {
    policy_digest: Digest,
    policy_note: String,
}

/// Review preconditions sealed into a native merge transaction.
///
/// Two canonical forms exist:
/// 1. Explicit caller-selected reviewers (`ReviewRequirements::new`): every
///    named reviewer must currently approve the exact candidate, IN ADDITION to
///    canonical branch protection. Preserves historical
///    `merge.required-candidate-reviewers.v1` seal bytes bit-for-bit so old
///    sealed requests replay to their original outcome.
/// 2. Policy-governed merge (`ReviewRequirements::policy_governed`): empty
///    caller reviewer list, governed solely by canonical branch protection at
///    every attempted basis and CAS retry, recording the derived policy digest
///    and note (e.g. `"no review required by policy <digest>"`) inside the
///    sealed request (`merge.policy-governed-review.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewRequirements {
    policy_epoch: PolicyEpoch,
    reviewers: Vec<PrincipalId>,
    policy_basis: Option<PolicyReviewBasis>,
}
impl ReviewRequirements {
    pub fn new(
        policy_epoch: PolicyEpoch,
        mut reviewers: Vec<PrincipalId>,
    ) -> Result<Self, AdmissionError> {
        if reviewers.is_empty() || reviewers.len() > MAX_REQUIRED_REVIEWERS {
            return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
        }
        reviewers.sort();
        if reviewers.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        Ok(Self {
            policy_epoch,
            reviewers,
            policy_basis: None,
        })
    }

    /// Construct a policy-governed review requirement with no extra caller
    /// reviewers. Canonical branch protection at the attempted publication
    /// basis (and every CAS retry) decides mandatory review, while the sealed
    /// request binds `policy_epoch`, `policy_digest`, and `policy_note`.
    pub fn policy_governed(
        policy_epoch: PolicyEpoch,
        policy_digest: Digest,
        policy_note: String,
    ) -> Result<Self, AdmissionError> {
        if policy_note.is_empty()
            || policy_note.len() > MAX_POLICY_REVIEW_NOTE_BYTES
            || policy_note.chars().any(char::is_control)
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        Ok(Self {
            policy_epoch,
            reviewers: Vec::new(),
            policy_basis: Some(PolicyReviewBasis {
                policy_digest,
                policy_note,
            }),
        })
    }

    #[must_use]
    pub fn reviewers(&self) -> &[PrincipalId] {
        &self.reviewers
    }
    #[must_use]
    pub const fn policy_epoch(&self) -> PolicyEpoch {
        self.policy_epoch
    }
    #[must_use]
    pub const fn is_policy_governed(&self) -> bool {
        self.policy_basis.is_some()
    }
    #[must_use]
    pub fn policy_review_note(&self) -> Option<&str> {
        self.policy_basis.as_ref().map(|b| b.policy_note.as_str())
    }
    #[must_use]
    pub fn policy_digest(&self) -> Option<Digest> {
        self.policy_basis.as_ref().map(|b| b.policy_digest)
    }
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(12 + self.reviewers.len() * 16);
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&self.policy_epoch.get().to_be_bytes());
        bytes.extend_from_slice(&(self.reviewers.len() as u16).to_be_bytes());
        for reviewer in &self.reviewers {
            bytes.extend_from_slice(reviewer.as_bytes());
        }
        bytes
    }
    fn policy_governed_bytes(&self, basis: &PolicyReviewBasis) -> Vec<u8> {
        let digest_bytes = basis.policy_digest.bytes().as_bytes();
        let note_bytes = basis.policy_note.as_bytes();
        let mut bytes = Vec::with_capacity(16 + digest_bytes.len() + note_bytes.len());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&self.policy_epoch.get().to_be_bytes());
        bytes.extend_from_slice(&basis.policy_digest.algorithm().code_point().to_be_bytes());
        bytes.extend_from_slice(&(digest_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(digest_bytes);
        bytes.extend_from_slice(&(note_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(note_bytes);
        bytes
    }
}

/// Preserve the original merge/workspace request and add one required canonical
/// entry. Omitting/changing reviewers is a DIFFERENT seal, never a retry.
pub fn reviewed_seal_attempt(
    context: &AdmissionContext,
    intent: &NativeMergeIntent,
    required: &ReviewRequirements,
) -> Result<SealAttempt, AdmissionError> {
    if !matches!(intent.expected_version(), ExpectedVersion::Exactly(_))
        || required.reviewers.contains(&context.principal_id)
    {
        return Err(unavailable(RefusalCode::ProtectedRefTransitionDenied));
    }
    let mut attempt = intent.seal_attempt(context)?;
    let request = &attempt.request;
    let mut entries = request.scoped_entries().to_vec();
    let entry = match &required.policy_basis {
        None => ScopedEntry::new(
            AsciiSlug::from_static("forge"),
            AsciiSlug::from_static("merge.required-candidate-reviewers.v1"),
            required.bytes(),
        )?,
        Some(basis) => ScopedEntry::new(
            AsciiSlug::from_static("forge"),
            AsciiSlug::from_static("merge.policy-governed-review.v1"),
            required.policy_governed_bytes(basis),
        )?,
    };
    entries.push(entry);
    attempt.request = SemanticRequest::build(
        request.request_schema(),
        request.object_format(),
        request.atomic(),
        request.ref_commands().to_vec(),
        request.push_options().to_vec(),
        entries,
    )?;
    Ok(attempt)
}

/// Same native commit driver, with review validation repeated at EVERY attempted
/// basis. A concurrent withdrawal/PR update wins the same CAS, so a losing merge
/// must revalidate. Historical terminal recovery precedes current requirements.
pub async fn admit_reviewed_merge_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    intent: &NativeMergeIntent,
    required: &ReviewRequirements,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + Sync + ?Sized,
{
    limits.validate()?;
    let attempt = reviewed_seal_attempt(context, intent, required)?;
    let guarded = GuardedProjection {
        inner: projection,
        context,
        required,
    };
    admit_merge_attempt_async(
        store, cx, context, intent, &attempt, None, limits, &guarded, None,
    )
    .await
}

struct GuardedProjection<'a, P: ?Sized> {
    inner: &'a P,
    context: &'a AdmissionContext,
    required: &'a ReviewRequirements,
}
impl<S, P> AsyncAdmissionProjection<S> for GuardedProjection<'_, P>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + Sync + ?Sized,
{
    fn snapshot_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<AdmissionSnapshot, ProjectionFailure>> + Send + 'a {
        self.inner.snapshot_async(store, cx, basis, authenticated)
    }
    fn materialize_commit_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        request: &'a TransactionRequest,
        fold: &'a fgit_txn::TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a {
        self.inner
            .materialize_commit_async(store, cx, basis, request, fold, closure)
    }
    fn materialize_refusal_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> impl Future<Output = Result<RefusalMaterialization, ProjectionFailure>> + Send + 'a {
        self.inner
            .materialize_refusal_async(store, cx, basis, tx_id, code)
    }
    fn validation_authority(
        &self,
        basis: &PublicationBasis,
    ) -> Option<crate::ReceiveValidationAuthority> {
        self.inner.validation_authority(basis)
    }
    fn expected_commit_closure_root(
        &self,
        basis: &PublicationBasis,
        closure: &ValidatedClosure,
    ) -> Result<fgit_types::Digest, RefusalCode> {
        self.inner.expected_commit_closure_root(basis, closure)
    }
}
impl<S, P> NativeMergeProjection<S> for GuardedProjection<'_, P>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + Sync + ?Sized,
{
    fn admission_authentication(&self) -> Option<crate::evidence::AdmissionAuthentication> {
        self.inner.admission_authentication()
    }

    fn merge_checkpoint(&self, cx: &S::Context) -> Result<(), RefusalCode> {
        self.inner.merge_checkpoint(cx)
    }
    fn merge_publication_checkpoint(&self, cx: &S::Context) -> Result<(), RefusalCode> {
        self.inner.merge_publication_checkpoint(cx)
    }
    fn publish_merge_objects(&self, cx: &S::Context) -> Result<(), RefusalCode> {
        self.inner.publish_merge_objects(cx)
    }
    fn workspace_snapshot_digest(&self) -> Result<[u8; 32], ProjectionFailure> {
        self.inner.workspace_snapshot_digest()
    }
    fn resolve_merge_basis_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<NativeMergeBasis, ProjectionFailure>> + Send + 'a {
        self.inner
            .resolve_merge_basis_async(store, cx, basis, authenticated)
    }
    async fn validate_merge_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> Result<ValidatedClosure, ProjectionFailure> {
        let closure = self
            .inner
            .validate_merge_async(store, cx, basis, authenticated, intent)
            .await?;
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        verify_at(
            store,
            cx,
            basis,
            intent,
            self.context.principal_id,
            self.required,
            &|| self.merge_checkpoint(cx).is_err(),
        )
        .await?;
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        Ok(closure)
    }
    async fn validate_squash_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> Result<ValidatedClosure, ProjectionFailure> {
        // Only an inner projection that explicitly supports squash can admit
        // this method. The same native candidate commitment fixes its parent
        // shape, and every current named approval must bind that exact commit.
        let closure = self
            .inner
            .validate_squash_async(store, cx, basis, authenticated, intent)
            .await?;
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        verify_at(
            store,
            cx,
            basis,
            intent,
            self.context.principal_id,
            self.required,
            &|| self.merge_checkpoint(cx).is_err(),
        )
        .await?;
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        Ok(closure)
    }
    async fn validate_rebase_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> Result<ValidatedClosure, ProjectionFailure> {
        let closure = self
            .inner
            .validate_rebase_async(store, cx, basis, authenticated, intent)
            .await?;
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        verify_at(
            store,
            cx,
            basis,
            intent,
            self.context.principal_id,
            self.required,
            &|| self.merge_checkpoint(cx).is_err(),
        )
        .await?;
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        Ok(closure)
    }
}

fn infrastructure(error: AdmissionError) -> ProjectionFailure {
    error.into_projection_unavailable(RefusalCode::AuthorityReceiptInvalid)
}
pub(crate) async fn verify_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    required: &ReviewRequirements,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    verify_required_at(
        store,
        cx,
        basis,
        intent,
        submitter,
        required,
        required.reviewers.len() as u16,
        ReviewGateOptions::exact_candidate(false),
        None,
        cancelled,
    )
    .await
}

/// Enforce the threshold selected by the current canonical branch policy.
/// Caller-selected ReviewRequirements keep their historical unanimous seal.
#[cfg(test)]
pub(crate) async fn verify_quorum_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    policy_epoch: PolicyEpoch,
    reviewers: &[PrincipalId],
    required_approvals: u16,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    verify_quorum_with_policy_at(
        store,
        cx,
        basis,
        intent,
        submitter,
        policy_epoch,
        reviewers,
        required_approvals,
        ReviewGateOptions::exact_candidate(false),
        None,
        cancelled,
    )
    .await
}

/// Enforce the threshold, approval-survival rule, and reviewer-authentication
/// requirement selected by the current canonical branch policy. Under
/// `ExactCandidate`, `surviving_approvals` is ignored and only exact
/// current-candidate approvals satisfy the gate.
pub(crate) async fn verify_quorum_with_policy_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    policy_epoch: PolicyEpoch,
    reviewers: &[PrincipalId],
    required_approvals: u16,
    options: ReviewGateOptions,
    surviving_approvals: Option<
        &super::super::super::protection::approval_survival::VerifiedApprovalDiffs,
    >,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if required_approvals == 0 || usize::from(required_approvals) > reviewers.len() {
        return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
    }
    let required =
        ReviewRequirements::new(policy_epoch, reviewers.to_vec()).map_err(infrastructure)?;
    verify_required_at(
        store,
        cx,
        basis,
        intent,
        submitter,
        &required,
        required_approvals,
        options,
        surviving_approvals,
        cancelled,
    )
    .await
}

async fn verify_required_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    intent: &NativeMergeIntent,
    submitter: PrincipalId,
    required: &ReviewRequirements,
    required_approvals: u16,
    options: ReviewGateOptions,
    surviving_approvals: Option<
        &super::super::super::protection::approval_survival::VerifiedApprovalDiffs,
    >,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let ExpectedVersion::Exactly(version) = intent.expected_version() else {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::ProtectedRefTransitionDenied,
        ));
    };
    if basis.body().policy_epoch != required.policy_epoch {
        return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale));
    }
    let AggregateId::PullRequest(number) = intent.event().aggregate else {
        return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
    };
    let merge = intent.merge().map_err(infrastructure)?;
    if let Some(witness) = surviving_approvals
        && (witness.merge() != merge || witness.method() != intent.method())
    {
        return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale));
    }
    let surviving_witness = match options.approval_survival {
        ApprovalSurvivalRule::ExactCandidate => None,
        ApprovalSurvivalRule::UnchangedDiff => surviving_approvals,
    };
    let subject = ReviewSubject {
        pull_request: number,
        pull_request_version: version,
        source_ref: merge.source_ref.clone(),
        target_ref: merge.target_ref.clone(),
        source_tip: merge.source_tip,
        target_tip: merge.target_tip_before,
        policy_epoch: required.policy_epoch,
    };
    let candidate = CandidateBinding {
        merge_base: merge.base_tip,
        commit: merge.merge_commit,
    };
    let mut page = super::super::read_page_at(
        store,
        cx,
        basis,
        number.get() - 1,
        1,
        &|source, target| source == &subject.source_ref && target == &subject.target_ref,
        cancelled,
    )
    .await
    .map_err(infrastructure)?;
    let pr = page
        .pull_requests
        .pop()
        .filter(|pr| pr.number == number)
        .ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing))?;
    let ForgeEventPayload::PullRequestChangedNative(change) = &pr.event.payload else {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::ProtectedRefTransitionDenied,
        ));
    };
    if change.action == fgit_forge::event::pull_request::PullRequestAction::Close
        || pr.event.version != version
        || !change.data.matches_merge(merge)
    {
        return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale));
    }
    let opener = pr
        .opened_by
        .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceMissing))?;
    if required.reviewers.is_empty() {
        // Policy-governed merges carry no extra caller-selected reviewers;
        // canonical branch protection has already been enforced at `basis` by
        // the inner projection (`enforce_merge_with_witnesses_and_tree_at`).
        if required_approvals == 0 && required.is_policy_governed() {
            return Ok(());
        }
        return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
    }
    // A review can predate the principal's first agent declaration. Checking
    // only at review submission would let that old vote authorize a later
    // merge under the newly declared identity. Re-read the retained registry
    // at this exact merge basis, including revoked grants; neither revocation
    // nor another transport turns a declared agent into an eligible reviewer.
    // Branch, path and caller-selected quorums all share this consumer gate.
    let agents: BTreeSet<_> =
        super::super::super::agent_credentials::read_all_at(store, cx, basis, cancelled)
            .await
            .map_err(infrastructure)?
            .into_iter()
            .map(|state| state.grant.agent)
            .collect();
    let eligible = |reviewer: &PrincipalId| {
        *reviewer != opener && *reviewer != submitter && !agents.contains(reviewer)
    };
    let unanimous = usize::from(required_approvals) == required.reviewers.len();
    if unanimous
        && required
            .reviewers
            .iter()
            .any(|reviewer| !eligible(reviewer))
    {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::ProtectedRefTransitionDenied,
        ));
    }
    if required
        .reviewers
        .iter()
        .filter(|reviewer| eligible(reviewer))
        .count()
        < usize::from(required_approvals)
    {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::ProtectedRefTransitionDenied,
        ));
    }
    // The exact authenticated frontier selects each named review. Replaying
    // every unrelated delivery cannot strengthen this candidate precondition;
    // review_frontier validates the selected batch's complete position range.
    let positions = storage::load_forge_positions_in(store, cx, basis, cancelled)
        .await
        .map_err(infrastructure)?;
    super::super::checkpoint(cancelled).map_err(infrastructure)?;
    let mut approvals = 0_u16;
    for reviewer in &required.reviewers {
        super::super::checkpoint(cancelled).map_err(infrastructure)?;
        if !eligible(reviewer) {
            continue;
        }
        let event = super::review_frontier(
            store,
            cx,
            &positions,
            AggregateId::PullRequestReview {
                pull_request: number,
                reviewer: *reviewer,
            },
        )
        .await
        .map_err(infrastructure)?;
        super::super::checkpoint(cancelled).map_err(infrastructure)?;
        let Some(event) = event else {
            if unanimous {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceMissing));
            }
            continue;
        };
        let ForgeEventPayload::PullRequestReviewedNative(review) = event.payload else {
            return Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid));
        };
        if unanimous {
            verify_vote_with_survival(
                &review,
                *reviewer,
                &subject,
                candidate,
                surviving_witness,
                options.require_authenticated_reviewers,
            )
            .map_err(ProjectionFailure::Refuse)?;
        } else if quorum_vote_with_survival(
            &review,
            *reviewer,
            &subject,
            candidate,
            surviving_witness,
            options.require_authenticated_reviewers,
        )
        .map_err(ProjectionFailure::Unavailable)?
        {
            approvals += 1;
        }
        // Authenticate every eligible frontier, even after enough approvals.
        // Corrupt accepted evidence must not become an ignorable absent vote.
    }
    if !unanimous && approvals < required_approvals {
        return Err(ProjectionFailure::Refuse(
            RefusalCode::ProtectedRefTransitionDenied,
        ));
    }
    Ok(())
}

fn review_meets_auth_requirement(
    review: &NativeReviewEvent,
    require_authenticated_reviewers: bool,
) -> bool {
    !require_authenticated_reviewers
        || review
            .authentication
            .is_some_and(ReviewAuthentication::is_non_operator_authenticated)
}

fn matches_surviving_approval(
    review: &NativeReviewEvent,
    reviewer: PrincipalId,
    subject: &ReviewSubject,
    surviving: Option<&super::super::super::protection::approval_survival::VerifiedApprovalDiffs>,
) -> bool {
    let Some(witness) = surviving else {
        return false;
    };
    let Some(prev_candidate) = review.candidate else {
        return false;
    };
    review.decision == ReviewDecision::Approve
        && review.subject.pull_request == subject.pull_request
        && review.subject.source_ref == subject.source_ref
        && review.subject.target_ref == subject.target_ref
        && review.subject.policy_epoch == subject.policy_epoch
        && review.subject.pull_request_version < subject.pull_request_version
        && witness.permits(reviewer, &review.subject, prev_candidate)
}

fn quorum_vote_with_survival(
    review: &NativeReviewEvent,
    reviewer: PrincipalId,
    subject: &ReviewSubject,
    candidate: CandidateBinding,
    surviving: Option<&super::super::super::protection::approval_survival::VerifiedApprovalDiffs>,
    require_authenticated_reviewers: bool,
) -> Result<bool, RefusalCode> {
    review
        .validate()
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    if review.reviewer != reviewer {
        return Err(RefusalCode::EvidenceInvalid);
    }
    if !review_meets_auth_requirement(review, require_authenticated_reviewers) {
        return Ok(false);
    }
    Ok((&review.subject == subject
        && review.candidate == Some(candidate)
        && review.decision == ReviewDecision::Approve)
        || matches_surviving_approval(review, reviewer, subject, surviving))
}

fn verify_vote_with_survival(
    review: &NativeReviewEvent,
    reviewer: PrincipalId,
    subject: &ReviewSubject,
    candidate: CandidateBinding,
    surviving: Option<&super::super::super::protection::approval_survival::VerifiedApprovalDiffs>,
    require_authenticated_reviewers: bool,
) -> Result<(), RefusalCode> {
    review
        .validate()
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    if review.reviewer != reviewer {
        return Err(RefusalCode::EvidenceStale);
    }
    if &review.subject == subject && review.candidate == Some(candidate) {
        if review.decision != ReviewDecision::Approve {
            return Err(RefusalCode::ProtectedRefTransitionDenied);
        }
        return if review_meets_auth_requirement(review, require_authenticated_reviewers) {
            Ok(())
        } else {
            Err(RefusalCode::ProtectedRefTransitionDenied)
        };
    }
    if matches_surviving_approval(review, reviewer, subject, surviving) {
        return if review_meets_auth_requirement(review, require_authenticated_reviewers) {
            Ok(())
        } else {
            Err(RefusalCode::ProtectedRefTransitionDenied)
        };
    }
    Err(RefusalCode::EvidenceStale)
}

#[cfg(test)]
fn verify_vote(
    review: &NativeReviewEvent,
    reviewer: PrincipalId,
    subject: &ReviewSubject,
    candidate: CandidateBinding,
) -> Result<(), RefusalCode> {
    verify_vote_with_survival(review, reviewer, subject, candidate, None, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_forge::{AggregateVersion, PullRequestNumber};
    use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryId, TenantId};
    fn fixture() -> (
        AdmissionContext,
        NativeMergeIntent,
        ReviewRequirements,
        NativeReviewEvent,
    ) {
        let oid =
            |digit: &str| GitOid::from_hex(GitHashAlgorithm::Sha1, &digit.repeat(40)).unwrap();
        let reviewer = PrincipalId::from_bytes([9; 16]);
        let context = AdmissionContext {
            head_key: fgit_authority::HeadKey::new(b"head".to_vec()).unwrap(),
            tenant_id: TenantId::from_bytes([1; 16]),
            repository_id: RepositoryId::from_bytes([2; 16]),
            principal_id: PrincipalId::from_bytes([3; 16]),
            idempotency_key: fgit_authority::IdempotencyKey::new(b"key".to_vec()).unwrap(),
            object_format: GitHashAlgorithm::Sha1,
        };
        let subject = ReviewSubject {
            pull_request: PullRequestNumber::FIRST,
            pull_request_version: AggregateVersion::FIRST,
            source_ref: RefName::try_new(b"refs/heads/topic").unwrap(),
            target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
            source_tip: oid("a"),
            target_tip: oid("b"),
            policy_epoch: PolicyEpoch::FIRST,
        };
        let binding = CandidateBinding {
            merge_base: oid("c"),
            commit: oid("d"),
        };
        let intent = NativeMergeIntent::new(
            subject.pull_request,
            ExpectedVersion::Exactly(subject.pull_request_version),
            binding.merge(&subject),
        )
        .unwrap();
        let review = NativeReviewEvent {
            reviewer,
            subject,
            decision: ReviewDecision::Approve,
            candidate: Some(binding),
            reason: String::new(),
            authentication: None,
        };
        (
            context,
            intent,
            ReviewRequirements::new(PolicyEpoch::FIRST, vec![reviewer]).unwrap(),
            review,
        )
    }
    #[test]
    fn gate_requirements_are_sealed_order_independent_and_cannot_be_dropped_on_retry() {
        let (context, intent, required, _) = fixture();
        let guarded = reviewed_seal_attempt(&context, &intent, &required).unwrap();
        assert_ne!(
            guarded.derive().unwrap().0,
            intent.seal_attempt(&context).unwrap().derive().unwrap().0
        );
        let other = PrincipalId::from_bytes([8; 16]);
        let a = ReviewRequirements::new(PolicyEpoch::FIRST, vec![other, required.reviewers[0]])
            .unwrap();
        let b = ReviewRequirements::new(PolicyEpoch::FIRST, vec![required.reviewers[0], other])
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(
            reviewed_seal_attempt(&context, &intent, &a).unwrap(),
            reviewed_seal_attempt(&context, &intent, &b).unwrap()
        );
        assert_ne!(
            guarded.derive().unwrap().0,
            reviewed_seal_attempt(&context, &intent, &a)
                .unwrap()
                .derive()
                .unwrap()
                .0
        );
        assert!(ReviewRequirements::new(PolicyEpoch::FIRST, vec![]).is_err());
        assert!(ReviewRequirements::new(PolicyEpoch::FIRST, vec![other, other]).is_err());
        assert!(
            reviewed_seal_attempt(
                &context,
                &intent,
                &ReviewRequirements::new(PolicyEpoch::FIRST, vec![context.principal_id]).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn policy_governed_seal_records_policy_note_and_differs_from_explicit_reviewer_seals() {
        let (context, intent, explicit, _) = fixture();
        let digest = Digest::new(
            fgit_types::DigestAlgorithmId::try_new(1).unwrap(),
            fgit_types::DigestBytes::try_new(&[0xab; 32]).unwrap(),
        );
        let note = format!("no review required by policy {digest}");
        let governed =
            ReviewRequirements::policy_governed(PolicyEpoch::FIRST, digest, note.clone()).unwrap();
        assert!(governed.is_policy_governed());
        assert!(governed.reviewers().is_empty());
        assert_eq!(governed.policy_review_note(), Some(note.as_str()));
        assert_eq!(governed.policy_digest(), Some(digest));

        let governed_seal = reviewed_seal_attempt(&context, &intent, &governed).unwrap();
        let explicit_seal = reviewed_seal_attempt(&context, &intent, &explicit).unwrap();
        // Omitting reviewers is a distinct canonical seal, never an alias of an
        // explicit-reviewer request, and old explicit seals remain unchanged.
        assert_ne!(
            governed_seal.derive().unwrap().0,
            explicit_seal.derive().unwrap().0
        );
        assert_ne!(
            governed_seal.derive().unwrap().0,
            intent.seal_attempt(&context).unwrap().derive().unwrap().0
        );
        // The sealed request body carries the verbatim policy note string.
        let entry = governed_seal
            .request
            .scoped_entries()
            .iter()
            .find(|e| e.key.as_str() == "merge.policy-governed-review.v1")
            .expect("policy-governed scoped entry");
        assert!(
            entry
                .value
                .windows(note.len())
                .any(|w| w == note.as_bytes()),
            "sealed request must carry verbatim policy note"
        );
        // Control characters or empty notes are rejected.
        assert!(
            ReviewRequirements::policy_governed(PolicyEpoch::FIRST, digest, String::new()).is_err()
        );
        assert!(
            ReviewRequirements::policy_governed(PolicyEpoch::FIRST, digest, "bad\nline".into())
                .is_err()
        );
    }
    #[test]
    fn only_exact_current_candidate_approvals_satisfy_the_gate() {
        let (_, _, _, valid) = fixture();
        let candidate = valid.candidate.unwrap();
        verify_vote(&valid, valid.reviewer, &valid.subject, candidate).unwrap();
        for field in 0..7 {
            let mut wrong = valid.clone();
            match field {
                0 => wrong.candidate = None,
                1 => {
                    wrong.candidate.as_mut().unwrap().commit =
                        GitOid::from_hex(GitHashAlgorithm::Sha1, &"e".repeat(40)).unwrap();
                }
                2 => {
                    wrong.subject.pull_request_version =
                        wrong.subject.pull_request_version.next().unwrap();
                }
                3 => wrong.subject.policy_epoch = PolicyEpoch::try_new(2).unwrap(),
                4 => {
                    wrong.decision = ReviewDecision::Withdraw;
                    wrong.reason = "withdrawn".into();
                }
                5 => {
                    wrong.decision = ReviewDecision::RequestChanges;
                    wrong.reason = "blocked".into();
                }
                _ => wrong.reviewer = PrincipalId::from_bytes([8; 16]),
            }
            assert!(
                verify_vote(&wrong, valid.reviewer, &valid.subject, candidate).is_err(),
                "field {field}"
            );
        }
    }

    #[test]
    fn authenticated_reviewer_requirement_refuses_operator_asserted_and_admits_authenticated_votes()
    {
        let (_, _, _, base) = fixture();
        let candidate = base.candidate.unwrap();
        for rejected in [
            None,
            Some(ReviewAuthentication::OperatorAssertion),
            Some(ReviewAuthentication::AgentCredential),
        ] {
            let mut review = base.clone();
            review.authentication = rejected;
            assert_eq!(
                verify_vote_with_survival(
                    &review,
                    review.reviewer,
                    &review.subject,
                    candidate,
                    None,
                    true,
                ),
                Err(RefusalCode::ProtectedRefTransitionDenied),
                "auth={rejected:?} should be refused in unanimous mode"
            );
            assert_eq!(
                quorum_vote_with_survival(
                    &review,
                    review.reviewer,
                    &review.subject,
                    candidate,
                    None,
                    true,
                ),
                Ok(false),
                "auth={rejected:?} should not count in quorum mode"
            );
        }
        for admitted in [
            ReviewAuthentication::HttpToken,
            ReviewAuthentication::SshDeployKey,
            ReviewAuthentication::HttpMultiFactor,
        ] {
            let mut review = base.clone();
            review.authentication = Some(admitted);
            verify_vote_with_survival(
                &review,
                review.reviewer,
                &review.subject,
                candidate,
                None,
                true,
            )
            .unwrap();
            assert_eq!(
                quorum_vote_with_survival(
                    &review,
                    review.reviewer,
                    &review.subject,
                    candidate,
                    None,
                    true,
                ),
                Ok(true),
            );
        }
    }
}
