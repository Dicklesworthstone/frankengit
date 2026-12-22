//! Local authenticated review and review-gated publication composition.
//! The bundle is inspected in memory; voting never imports candidate objects.
use super::super::issues::snapshots;
use super::super::native_merge::NodeNativeMergeProjection;
use super::super::publication::receive_error;
use super::super::{NodeWorkspaceRefusal, workspace_request_live};
use crate::receive_staging::ReceiveStaging;
use crate::{
    LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode,
    VerifiedFabricPackSource, async_projection_unavailable,
};
use fgit_admission::evidence::AdmissionAuthentication;
use fgit_admission::merge::NativeMergeBasis;
use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_admission::merge::native::protection::{
    self, DerivedBranchReviewRequirement, ProtectionState,
};
use fgit_admission::merge::native::pull_request::reviews::gate::{self, ReviewRequirements};
use fgit_admission::merge::native::pull_request::reviews::{self, ReviewPage, ReviewProjection};
use fgit_admission::merge::native::{NativeMergeIntent, NativeMergeMethod, NativeMergeProjection};
use fgit_admission::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, AsyncAdmissionProjection,
    CommitMaterialization, ProjectionFailure, RefusalMaterialization, ValidatedClosure,
};
use fgit_authority::{AuthenticatedHead, IdempotencyKey, OutcomeLookup, TerminalOutcome};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_chronicle::PublicationBasis;
use fgit_forge::event::NativeMerge;
use fgit_forge::event::review::{
    CandidateBinding, CandidateReviewCommand, ReviewCommand, ReviewDecision,
};
use fgit_forge::review::{ComparisonMode, ReviewOptions};
use fgit_forge::{ExpectedVersion, PullRequestNumber};
use fgit_git_object::{AcceptanceProfile, ObjectType, ParsedObject, parse_object_body};
use fgit_reference::intent::TransactionRequest;
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{
    GitOid, PolicyEpoch, PrincipalId, RefName, RefusalCode, RepositoryAuthorityHeadId, TxId,
};
use fgit_wire::visibility::RefVisibility;
use fsqlite_types::cx::Cx;
use std::cell::Cell;
use std::future::Future;

/// Terminal outcome of a reviewed or policy-governed native merge bundle
/// publication, carrying the canonical derived branch-policy summary when
/// caller-selected reviewers were omitted (`frankengit-solo-maintainer-merge-wupkt`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewedMergePublication {
    pub tx_id: TxId,
    pub terminal: TerminalOutcome,
    pub derived_policy: Option<DerivedBranchReviewRequirement>,
}

enum ReviewPosition {
    Cursor(Option<RepositoryAuthorityHeadId>),
    Historical(RepositoryAuthorityHeadId),
}

impl OneNode {
    /// Publish a review only after exact-subject and actual-candidate validation.
    /// The session owns reviewer identity. Withdrawal needs no bundle and can
    /// retract its exact old vote after branches/policy/PR state have changed.
    pub async fn admit_candidate_review_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &CandidateReviewCommand,
        bundle: Option<&[u8]>,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        self.admit_candidate_review_with_rebase_profile_in(
            request, session, command, bundle, limits, false,
        )
        .await
    }

    /// Record the same exact-candidate vote only after inspecting a complete
    /// PR rebase series, including every intermediate commit and its diff.
    /// This does not rewrite review-event bytes or grant publication authority.
    pub async fn admit_rebase_candidate_review_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &CandidateReviewCommand,
        bundle: Option<&[u8]>,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        self.admit_candidate_review_with_rebase_profile_in(
            request, session, command, bundle, limits, true,
        )
        .await
    }

    async fn admit_candidate_review_with_rebase_profile_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &CandidateReviewCommand,
        bundle: Option<&[u8]>,
        limits: AdmissionLimits,
        rebase: bool,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let map_error = |error| NodeReceiveTransportRefusal::Admission(Box::new(error));
        let (proposed_event, attempt) =
            reviews::candidate_proposal(&context, command).map_err(map_error)?;
        let tx_id = attempt
            .derive()
            .map_err(|_| {
                map_error(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid,
                ))
            })?
            .0;
        // A historical result survives stopped service, exhausted quota and
        // missing local bundle files. Confirm the same seal/key before return.
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|error| map_error(error.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|error| map_error(error.into()))?;
            return Ok((tx_id, terminal));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        let exact_forge_bytes = Self::proposed_forge_event_bytes(proposed_event);
        let capacity_guard = self
            .reserve_exact_capacity_write_in(request, authenticated, exact_forge_bytes)
            .await?;
        let owner = ReviewOwner {
            inner: NodeNativeMergeProjection {
                node: self,
                inner: self
                    .durable_admission_projection(&context)
                    .map_err(map_error)?
                    .with_authentication(authenticated.authentication()),
                object_limits: MergeObjectLimits::default(),
                workspace: None,
                workspace_capability: None,
                workspace_clock_floor: 0,
                staging: None,
            },
            request,
            bundle,
            rebase,
        };
        let terminal = Box::pin(reviews::admit_candidate_review_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &owner,
        ))
        .await
        .map_err(map_error)?;
        self.settle_forge_capacity_guard_in(request, capacity_guard, &terminal, exact_forge_bytes)
            .await;
        Ok((tx_id, terminal))
    }

    /// Reviewer decisions at one authenticated current or retained head.
    /// Continuations require its exact identity. Ordinary later publications
    /// do not replace votes or PR metadata in a pinned display page. Freshness
    /// is evaluated using the SAME historical ref root as that page, while
    /// CURRENT hidden-ref policy and caller visibility still gate disclosure.
    ///
    /// The bounded ancestor walk refuses policy/configuration, checkpoint and
    /// compaction boundaries. A retained approval is only historical display
    /// evidence: merge admission still evaluates current votes and policy.
    /// No approval count or merge permission is derived from partial pages.
    pub async fn read_reviews_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        number: PullRequestNumber,
        after: Option<PrincipalId>,
        limit: u16,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Option<ReviewPage>, ReviewReadRefusal> {
        self.read_reviews_selected_in(
            request,
            visibility,
            number,
            after,
            limit,
            ReviewPosition::Cursor(expected_head),
        )
        .await
    }

    /// Display the latest decision per reviewer at an explicitly selected
    /// historical head, including across checkpoint and policy changes.
    /// The caller must authorize historical reads under current policy. This
    /// is separate from cursor continuation and never grants merge permission.
    pub async fn read_reviews_at_historical_head_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        number: PullRequestNumber,
        after: Option<PrincipalId>,
        limit: u16,
        historical_head: RepositoryAuthorityHeadId,
    ) -> Result<Option<ReviewPage>, ReviewReadRefusal> {
        self.read_reviews_selected_in(
            request,
            visibility,
            number,
            after,
            limit,
            ReviewPosition::Historical(historical_head),
        )
        .await
    }

    async fn read_reviews_selected_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        number: PullRequestNumber,
        after: Option<PrincipalId>,
        limit: u16,
        position: ReviewPosition,
    ) -> Result<Option<ReviewPage>, ReviewReadRefusal> {
        if limit == 0 || limit > 100 {
            return Err(ReviewReadRefusal::InvalidLimit);
        }
        if after.is_some() && matches!(position, ReviewPosition::Cursor(None)) {
            return Err(ReviewReadRefusal::UnpinnedContinuation);
        }
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(|error| ReviewReadRefusal::Read(error.to_string()))?;
        let current = self
            .event_read_basis_in(request, None)
            .await
            .map_err(|error| ReviewReadRefusal::Read(error.to_string()))?;
        let selected = match position {
            ReviewPosition::Cursor(expected_head) => {
                snapshots::select(
                    &self.authority,
                    request.authority(),
                    &current.basis,
                    expected_head,
                    &|| !workspace_request_live(request),
                )
                .await
            }
            ReviewPosition::Historical(head) => {
                self.select_historical_basis_from_current_in(request, &current.basis, head)
                    .await
            }
        }
        .map_err(|error| match error {
            snapshots::SnapshotReadRefusal::Unavailable => ReviewReadRefusal::SnapshotMoved,
            snapshots::SnapshotReadRefusal::Admission(error) => ReviewReadRefusal::Admission(error),
        })?;
        let ref_state = crate::read_historical_ref_state_in(
            &self.authority,
            request.authority(),
            self.repository_id,
            selected.body(),
        )
        .await
        .map_err(|error| ReviewReadRefusal::Read(error.to_string()))?;
        if !workspace_request_live(request) {
            return Err(ReviewReadRefusal::Admission(Box::new(
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::CancellationInProgress),
            )));
        }
        let refs = ref_state.refs();
        let visible = |source: &fgit_types::RefName, target: &fgit_types::RefName| {
            [source, target].iter().all(|name| {
                !visibility.hides(name.as_bytes()) && !current.hidden_refs.hides(name.as_bytes())
            })
        };
        reviews::read_page_at(
            &self.authority,
            request.authority(),
            &selected,
            number,
            refs,
            after,
            limit,
            &visible,
            &|| !workspace_request_live(request),
        )
        .await
        .map_err(|error| ReviewReadRefusal::Admission(Box::new(error)))
    }

    /// Explicit review-gated publication. Requirements are sealed with the exact
    /// candidate, and checked by the SAME native CAS driver on every replan.
    /// This API does not replace repository-wide ref-protection administration.
    pub async fn apply_reviewed_merge_bundle_durable_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
        key_bytes: &[u8],
        number: PullRequestNumber,
        version: ExpectedVersion,
        merge: &NativeMerge,
        input: &[u8],
        policy_epoch: PolicyEpoch,
        required_reviewers: &[PrincipalId],
    ) -> Result<(TxId, TerminalOutcome), NodeWorkspaceRefusal> {
        self.apply_reviewed_merge_bundle_with_method_durable_in(
            request,
            principal,
            key_bytes,
            number,
            version,
            merge,
            input,
            policy_epoch,
            required_reviewers,
            NativeMergeMethod::MergeCommit,
        )
        .await
    }

    /// Read the canonical branch-review requirement for `target_ref` at one
    /// exact authenticated repository snapshot (`GET /api/v1/pulls/{number}`).
    pub(crate) async fn read_branch_review_policy_at_in(
        &self,
        request: &NodeRequestContext,
        head: RepositoryAuthorityHeadId,
        target_ref: &RefName,
    ) -> Result<DerivedBranchReviewRequirement, ReviewReadRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(|error| ReviewReadRefusal::Read(error.to_string()))?;
        let current = self
            .event_read_basis_in(request, None)
            .await
            .map_err(|error| ReviewReadRefusal::Read(error.to_string()))?;
        let selected = snapshots::select(
            &self.authority,
            request.authority(),
            &current.basis,
            Some(head),
            &|| !workspace_request_live(request),
        )
        .await
        .map_err(|error| match error {
            snapshots::SnapshotReadRefusal::Unavailable => ReviewReadRefusal::SnapshotMoved,
            snapshots::SnapshotReadRefusal::Admission(error) => ReviewReadRefusal::Admission(error),
        })?;
        let prot = protection::read_at(&self.authority, request.authority(), &selected, &|| {
            !workspace_request_live(request)
        })
        .await
        .map_err(|error| ReviewReadRefusal::Admission(Box::new(error)))?;
        protection::derive_branch_review_requirement(&prot, target_ref)
            .map_err(|error| ReviewReadRefusal::Admission(Box::new(error)))
    }

    /// Publish an explicitly selected merge-commit, squash, or rebase candidate
    /// governed by canonical branch protection plus any optional extra caller
    /// reviewers (`frankengit-solo-maintainer-merge-wupkt`).
    pub async fn apply_reviewed_merge_bundle_with_policy_durable_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
        key_bytes: &[u8],
        number: PullRequestNumber,
        version: ExpectedVersion,
        merge: &NativeMerge,
        input: &[u8],
        policy_epoch: PolicyEpoch,
        required_reviewers: &[PrincipalId],
        method: NativeMergeMethod,
    ) -> Result<ReviewedMergePublication, NodeWorkspaceRefusal> {
        self.apply_reviewed_merge_bundle_with_policy_and_authentication_in(
            request,
            principal,
            key_bytes,
            number,
            version,
            merge,
            input,
            policy_epoch,
            required_reviewers,
            method,
            AdmissionAuthentication::OperatorAssertion,
        )
        .await
    }

    /// Publish an explicitly selected merge-commit or squash only after the
    /// exact candidate's required reviews pass at the publication basis.
    pub async fn apply_reviewed_merge_bundle_with_method_durable_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
        key_bytes: &[u8],
        number: PullRequestNumber,
        version: ExpectedVersion,
        merge: &NativeMerge,
        input: &[u8],
        policy_epoch: PolicyEpoch,
        required_reviewers: &[PrincipalId],
        method: NativeMergeMethod,
    ) -> Result<(TxId, TerminalOutcome), NodeWorkspaceRefusal> {
        let published = self
            .apply_reviewed_merge_bundle_with_policy_and_authentication_in(
                request,
                principal,
                key_bytes,
                number,
                version,
                merge,
                input,
                policy_epoch,
                required_reviewers,
                method,
                AdmissionAuthentication::OperatorAssertion,
            )
            .await?;
        Ok((published.tx_id, published.terminal))
    }

    /// Policy-governed and explicit-reviewer native merge publication with full
    /// transport authentication provenance.
    ///
    /// - When `required_reviewers` is non-empty, preserves the exact legacy
    ///   `merge.required-candidate-reviewers.v1` seal so old sealed requests
    ///   replay to their original outcome, while canonical branch protection
    ///   still applies at every attempted basis.
    /// - When `required_reviewers` is empty, derives the canonical branch
    ///   review policy at `policy_epoch` (replaying backward if a later rule
    ///   was added after the original decision so lost-reply retries recover
    ///   the identical seal/outcome) and seals the exact policy digest & note
    ///   (`"no review required by policy <digest>"` for unprotected branches).
    pub(crate) async fn apply_reviewed_merge_bundle_with_policy_and_authentication_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
        key_bytes: &[u8],
        number: PullRequestNumber,
        version: ExpectedVersion,
        merge: &NativeMerge,
        input: &[u8],
        policy_epoch: PolicyEpoch,
        required_reviewers: &[PrincipalId],
        method: NativeMergeMethod,
        authentication: AdmissionAuthentication,
    ) -> Result<ReviewedMergePublication, NodeWorkspaceRefusal> {
        let map_error =
            |error| receive_error(NodeReceiveTransportRefusal::Admission(Box::new(error)));
        if required_reviewers.len() > gate::MAX_REQUIRED_REVIEWERS {
            return Err(NodeWorkspaceRefusal::InvalidWorkspaceCandidate(
                "too many required reviewers",
            ));
        }
        let (required, derived_policy) = if !required_reviewers.is_empty() {
            (
                ReviewRequirements::new(policy_epoch, required_reviewers.to_vec())
                    .map_err(map_error)?,
                None,
            )
        } else {
            let current = self
                .event_read_basis_in(request, None)
                .await
                .map_err(|error| {
                    let code = match error {
                        super::super::events::ForgeEventReadRefusal::Cancelled => {
                            RefusalCode::CancellationInProgress
                        }
                        super::super::events::ForgeEventReadRefusal::Authority(inner) => {
                            match async_projection_unavailable(*inner) {
                                ProjectionFailure::Unavailable(code)
                                | ProjectionFailure::Refuse(code) => code,
                            }
                        }
                        super::super::events::ForgeEventReadRefusal::Admission(inner) => {
                            return map_error(*inner);
                        }
                        _ => RefusalCode::AuthorityReceiptInvalid,
                    };
                    map_error(AdmissionError::AsyncProjectionUnavailable(code))
                })?;
            let prot_state = protection::read_at_policy_epoch(
                &self.authority,
                request.authority(),
                &current.basis,
                policy_epoch,
                &|| !workspace_request_live(request),
            )
            .await
            .map_err(map_error)?;
            let derived = match prot_state {
                Some(state) => {
                    protection::derive_branch_review_requirement(&state, &merge.target_ref)
                        .map_err(map_error)?
                }
                None => {
                    // Requested `policy_epoch` is in the future or beyond retained
                    // history; bind a deterministic empty-state digest for that
                    // epoch so admission cleanly refuses with `EvidenceStale`.
                    let fallback = ProtectionState {
                        source_head: current.basis.id(),
                        policy_epoch,
                        event: None,
                    };
                    protection::derive_branch_review_requirement(&fallback, &merge.target_ref)
                        .map_err(map_error)?
                }
            };
            let req = ReviewRequirements::policy_governed(
                policy_epoch,
                derived.policy_digest(),
                derived.policy_note(),
            )
            .map_err(map_error)?;
            (req, Some(derived))
        };
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: principal,
            idempotency_key: IdempotencyKey::new(key_bytes.to_vec()).map_err(|_| {
                NodeWorkspaceRefusal::InvalidWorkspaceCandidate("invalid bounded idempotency key")
            })?,
            object_format: self.object_format,
        };
        let intent = super::super::native_merge::bundle_merge_intent(
            number,
            version,
            merge.clone(),
            method,
        )?;
        let attempt =
            gate::reviewed_seal_attempt(&context, &intent, &required).map_err(map_error)?;
        let tx_id = attempt
            .derive()
            .map_err(|_| {
                NodeWorkspaceRefusal::InvalidWorkspaceCandidate("reviewed merge seal refused")
            })?
            .0;
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|error| map_error(error.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|error| map_error(error.into()))?;
            return Ok(ReviewedMergePublication {
                tx_id,
                terminal,
                derived_policy,
            });
        }
        self.receive_publication_admitted().map_err(receive_error)?;
        self.push_quota
            .evaluate(&principal)
            .map_err(receive_error)?;
        let exact_forge_bytes = Self::proposed_forge_event_bytes(intent.event().clone());
        let mut capacity_guard = self
            .reserve_capacity_before_quarantine_for_principal_in(
                request,
                principal,
                &authentication,
                u64::try_from(input.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(exact_forge_bytes),
            )
            .await
            .map_err(receive_error)?;
        let staging = ReceiveStaging::default();
        let (quarantine, _) = self
            .quarantine_reviewed_bundle_in(
                request,
                &merge.target_ref,
                merge.target_tip_before,
                merge.merge_commit,
                input,
                std::slice::from_ref(&merge.source_ref),
                Some(&staging),
            )
            .await?;
        // Stage native bytes through production quarantine; NEVER admit its
        // ref-only request instead of the review-gated coupled transaction.
        drop(quarantine);
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        let staged_delta_bytes = staging.staged_physical_bytes();
        if let Some(guard) = capacity_guard.as_mut() {
            guard
                .refine_after_quarantine(staged_delta_bytes.saturating_add(exact_forge_bytes))
                .map_err(Self::map_capacity_error)
                .map_err(receive_error)?;
        }
        let projection = NodeNativeMergeProjection {
            node: self,
            inner: self
                .durable_admission_projection(&context)
                .map_err(map_error)?
                .with_authentication(authentication),
            object_limits: MergeObjectLimits::default(),
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
            staging: Some(&staging),
        };
        let terminal = Box::pin(gate::admit_reviewed_merge_async(
            &self.authority,
            request.authority(),
            &context,
            &intent,
            &required,
            AdmissionLimits::default(),
            &projection,
        ))
        .await
        .map_err(map_error)?;
        let committed_id = match terminal.outcome {
            fgit_types::DecisionOutcome::Committed {
                repository_commit_id,
            } => Some(repository_commit_id),
            fgit_types::DecisionOutcome::Refused { .. } => None,
        };
        self.settle_object_and_forge_capacity_guard_in(
            request,
            capacity_guard,
            committed_id,
            staged_delta_bytes,
            exact_forge_bytes,
        )
        .await;
        Ok(ReviewedMergePublication {
            tx_id,
            terminal,
            derived_policy,
        })
    }
}

#[derive(Debug)]
pub enum ReviewReadRefusal {
    InvalidLimit,
    UnpinnedContinuation,
    SnapshotMoved,
    Read(String),
    Admission(Box<AdmissionError>),
}
impl std::fmt::Display for ReviewReadRefusal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "review read refused: {self:?}")
    }
}
impl std::error::Error for ReviewReadRefusal {}

struct ReviewOwner<'a> {
    inner: NodeNativeMergeProjection<'a>,
    request: &'a NodeRequestContext,
    bundle: Option<&'a [u8]>,
    rebase: bool,
}
impl AsyncAdmissionProjection<FsqliteAuthorityStore> for ReviewOwner<'_> {
    fn collect_cumulative_outcomes_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        head_key: &'a fgit_authority::HeadKey,
        head: &'a AuthenticatedHead,
    ) -> impl Future<
        Output = Result<fgit_authority::CumulativeOutcomes, fgit_authority::OutcomeFailure>,
    > + Send
    + 'a {
        self.inner
            .collect_cumulative_outcomes_async(store, cx, head_key, head)
    }

    fn snapshot_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        head: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<AdmissionSnapshot, ProjectionFailure>> + Send + 'a {
        self.inner.snapshot_async(store, cx, basis, head)
    }
    fn materialize_commit_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        request: &'a TransactionRequest,
        fold: &'a fgit_txn::TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a {
        self.inner
            .materialize_commit_async(store, cx, basis, request, fold, closure)
    }
    fn expected_commit_closure_root(
        &self,
        basis: &PublicationBasis,
        closure: &ValidatedClosure,
    ) -> Result<fgit_types::Digest, fgit_types::RefusalCode> {
        self.inner.expected_commit_closure_root(basis, closure)
    }
    fn materialize_refusal_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        tx: TxId,
        code: RefusalCode,
    ) -> impl Future<Output = Result<RefusalMaterialization, ProjectionFailure>> + Send + 'a {
        self.inner
            .materialize_refusal_async(store, cx, basis, tx, code)
    }
}
impl NativeMergeProjection<FsqliteAuthorityStore> for ReviewOwner<'_> {
    fn admission_authentication(
        &self,
    ) -> Option<fgit_admission::evidence::AdmissionAuthentication> {
        self.inner.admission_authentication()
    }

    fn validate_squash_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        head: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        self.inner
            .validate_squash_async(store, cx, basis, head, intent)
    }

    fn merge_checkpoint(&self, cx: &Cx) -> Result<(), RefusalCode> {
        self.inner.merge_checkpoint(cx)
    }
    fn merge_publication_checkpoint(&self, cx: &Cx) -> Result<(), RefusalCode> {
        self.inner.merge_publication_checkpoint(cx)
    }
    fn publish_merge_objects(&self, cx: &Cx) -> Result<(), RefusalCode> {
        self.inner.publish_merge_objects(cx)
    }
    fn resolve_merge_basis_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        head: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<NativeMergeBasis, ProjectionFailure>> + Send + 'a {
        self.inner.resolve_merge_basis_async(store, cx, basis, head)
    }
    fn validate_merge_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        head: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        self.inner
            .validate_merge_async(store, cx, basis, head, intent)
    }
}
impl ReviewProjection<FsqliteAuthorityStore> for ReviewOwner<'_> {
    async fn validate_review_async<'a>(
        &'a self,
        store: &'a FsqliteAuthorityStore,
        cx: &'a Cx,
        basis: &'a PublicationBasis,
        head: &'a AuthenticatedHead,
        command: &'a ReviewCommand,
        candidate: Option<CandidateBinding>,
    ) -> Result<ValidatedClosure, ProjectionFailure> {
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        let selected = self
            .inner
            .inner
            .materializer
            .materialize_exact_in(
                store,
                cx,
                self.inner.node.repository_id,
                basis,
                head,
                &|| self.merge_checkpoint(cx).is_err(),
            )
            .await
            .map_err(async_projection_unavailable)?;
        let closure = selected.selected_closure().closure();
        for tip in [command.subject.source_tip, command.subject.target_tip] {
            if !closure.objects().contains(&tip) {
                return Err(ProjectionFailure::Refuse(
                    RefusalCode::ObjectClosureIncomplete,
                ));
            }
        }
        // No database-bound source or Cell borrow spans the inspection await.
        if command.decision != ReviewDecision::Withdraw {
            {
                let exhaustion = Cell::new(None);
                let source = VerifiedFabricPackSource {
                    fabric: &self.inner.node.fabric,
                    object_format: self.inner.node.object_format,
                    maximum_object_bytes: self.inner.object_limits.max_object_bytes.min(
                        usize::try_from(self.inner.node.max_object_bytes).unwrap_or(usize::MAX),
                    ),
                    database_context: cx,
                    database_exhaustion: &exhaustion,
                    session_is_live: None,
                };
                for tip in [command.subject.source_tip, command.subject.target_tip] {
                    let value = source.read_object(&tip);
                    self.merge_checkpoint(cx)
                        .map_err(ProjectionFailure::Unavailable)?;
                    if exhaustion.get().is_some() {
                        return Err(ProjectionFailure::Unavailable(
                            RefusalCode::ResourceBudgetExceeded,
                        ));
                    }
                    let (kind, bytes) = value.map_err(ProjectionFailure::from_object_read)?;
                    if kind != ObjectType::Commit {
                        return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
                    }
                    let ParsedObject::Commit(commit) = parse_object_body(
                        kind,
                        &bytes,
                        AcceptanceProfile::GitCompatibleImport,
                        &source.parse_limits(),
                    )
                    .map_err(|_| ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid))?
                    else {
                        return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid));
                    };
                    let tree = commit
                        .tree_reference()
                        .and_then(|value| std::str::from_utf8(value).ok())
                        .and_then(|value| {
                            GitOid::from_hex(
                                self.inner.node.object_format,
                                &value.to_ascii_lowercase(),
                            )
                            .ok()
                        })
                        .ok_or(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid))?;
                    if !closure.objects().contains(&tree) {
                        return Err(ProjectionFailure::Refuse(
                            RefusalCode::ObjectClosureIncomplete,
                        ));
                    }
                }
            }
            if let Some(binding) = candidate {
                let input = self
                    .bundle
                    .ok_or(ProjectionFailure::Unavailable(RefusalCode::EvidenceMissing))?;
                let options = ReviewOptions {
                    mode: ComparisonMode::Direct,
                    ..ReviewOptions::default()
                };
                let result = if self.rebase {
                    let merge = binding.merge(&command.subject);
                    self.inner
                        .node
                        .inspect_pull_request_rebase_bundle_in(
                            self.request,
                            &command.subject,
                            merge.base_tip,
                            merge.merge_commit,
                            input,
                            &RefVisibility::new(),
                            Some(basis.id()),
                            &options,
                        )
                        .await
                        .map(|_| ())
                } else {
                    self.inner
                        .node
                        .inspect_merge_bundle_in(
                            self.request,
                            &binding.merge(&command.subject),
                            input,
                            &RefVisibility::new(),
                            Some(basis.id()),
                            &options,
                        )
                        .await
                        .map(|_| ())
                };
                self.merge_checkpoint(cx)
                    .map_err(ProjectionFailure::Unavailable)?;
                use super::super::publication::BundleInspectionRefusal as E;
                result.map_err(|error| match error {
                    E::Validation(failure) => failure,
                    E::SnapshotMoved | E::ParentMoved => {
                        ProjectionFailure::Unavailable(RefusalCode::AuthorityReceiptStale)
                    }
                    E::InvalidCandidate(_) | E::Pack(_) | E::Envelope(_) => {
                        ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid)
                    }
                    E::BudgetExceeded => {
                        ProjectionFailure::Unavailable(RefusalCode::ResourceBudgetExceeded)
                    }
                    _ => ProjectionFailure::Unavailable(RefusalCode::EvidenceInvalid),
                })?;
            }
        }
        self.merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        crate::named_object_closure(
            closure,
            &[command.subject.source_tip, command.subject.target_tip],
        )
    }
}

#[cfg(test)]
#[path = "review_tests.rs"]
mod tests;
