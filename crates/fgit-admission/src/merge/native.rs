//! Durable native merge admission. Source refs, forge frontier and delivery
//! obligation are one evaluated transaction and one authority-head replacement.

use std::future::Future;

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ExpectedOld, OutcomeLookup, ProposedNew, RefCommand,
    ScopedEntry, SealAttempt, SemanticRequest, TerminalOutcome,
};
use fgit_chronicle::{PublicationBasis, PublicationPlan};
use fgit_codec::CryptoBodyIdentity;
use fgit_forge::aggregate::{AggregateVersion, ExpectedVersion, PullRequestNumber};
use fgit_forge::event::{ForgeEvent, ForgeEventBatch, ForgeEventPayload, NativeMerge};
use fgit_types::{AsciiSlug, GitOid, RefName, RefusalCode, TxId};

use super::{
    NativeMergeBasis, PreparedNativeMerge, SealedMerge,
    prepare::prepare_event,
    staging::{stage_prepared, validate_prepared},
};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AsyncAdmissionProjection, CommitEvidence,
    ProjectionFailure, ValidatedClosure,
};
use storage::root;

pub mod accounts;
pub mod agent_credentials;
pub mod attachments;
pub mod autonomous_merge_policy;
mod blocking;
pub use blocking::{
    SyncNativeMergeProjection, admit_native_merge, admit_sealed_native_merge,
    admit_workspace_sealed_native_merge,
};
pub mod delivery;
pub mod deploy_keys;
pub mod discussions;
pub mod dispatch;
mod event_history;
pub use event_history::VerifiedAggregateHistory;
pub mod evidence_exchange;
pub mod external_subject_link;
pub mod feed;
pub mod history;
pub mod issues;
mod metadata;
#[cfg(test)]
mod metadata_read_tests;
pub mod milestones;
pub mod notifications;
pub mod objects;
pub mod organisations;
pub mod plane_channel;
mod policy_configuration;
pub mod policy_preparation;
pub mod prepare;
pub mod principal_lifecycle;
pub mod principal_tokens;
pub mod progress;
pub mod protection;
pub mod pull_request;
pub mod queue;
pub mod releases;
pub mod repository_access;
pub mod repository_ownership;
pub mod settlement;
pub(crate) mod storage;
pub mod teams;
pub mod verifier_keys;
pub mod workflow_checks;
pub use storage::{
    legacy_genesis_root, load_forge_positions, load_forge_positions_for_layout_in,
    load_forge_positions_in,
};
mod workspace;
pub use workspace::{admit_workspace_sealed_native_merge_async, workspace_seal_attempt_for};

/// Publication semantics are sealed, never inferred from a failed merge attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeMergeMethod {
    /// Independently reviewed commit with target and source as ordered parents.
    MergeCommit,
    /// Move to the already admitted source tip only after proving target ancestry.
    FastForwardOnly,
    /// Independently reviewed commit whose sole parent is target-before, with
    /// the source and common base verified separately from the candidate closure.
    Squash,
    /// Independently reviewed, nonempty single-parent series ending at the
    /// original target. Source and target remain exact publication leases.
    Rebase,
}

/// A reviewed native merge. A new stream records a merge receipt, not invented
/// PR opening or approval events. The caller's expected version is immutable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeMergeIntent {
    expected_version: ExpectedVersion,
    event: ForgeEvent,
    workspace_snapshot_digest: Option<[u8; 32]>,
    method: NativeMergeMethod,
}

impl NativeMergeIntent {
    pub fn new(
        pull_request: PullRequestNumber,
        expected_version: ExpectedVersion,
        merge: NativeMerge,
    ) -> Result<Self, AdmissionError> {
        merge
            .validate()
            .map_err(|_| incoherent("native merge coordinates"))?;
        let version = match expected_version {
            ExpectedVersion::NewStream => AggregateVersion::FIRST,
            ExpectedVersion::Exactly(version) => version
                .next()
                .map_err(|_| incoherent("exhausted aggregate version"))?,
        };
        Ok(Self {
            expected_version,
            event: ForgeEvent {
                aggregate: fgit_forge::aggregate::AggregateId::PullRequest(pull_request),
                version,
                payload: ForgeEventPayload::MergeCommittedNative(merge),
            },
            workspace_snapshot_digest: None,
            method: NativeMergeMethod::MergeCommit,
        })
    }

    /// Request an exact-version fast-forward of an EXISTING pull request.
    /// These are observed branch coordinates, not a caller-supplied ancestry
    /// proof. The resulting commit is the source tip and the only possible
    /// merge base is target-before; admission verifies both from native bytes.
    /// No new object, metadata refresh, force update, or fallback merge exists.
    pub fn fast_forward_only(
        pull_request: PullRequestNumber,
        expected_version: AggregateVersion,
        source_ref: RefName,
        source_tip: GitOid,
        target_ref: RefName,
        target_tip_before: GitOid,
    ) -> Result<Self, AdmissionError> {
        let mut intent = Self::new(
            pull_request,
            ExpectedVersion::Exactly(expected_version),
            NativeMerge {
                source_ref,
                source_tip,
                base_tip: target_tip_before,
                target_ref,
                target_tip_before,
                merge_commit: source_tip,
            },
        )?;
        intent.method = NativeMergeMethod::FastForwardOnly;
        Ok(intent)
    }

    /// Squash an EXISTING pull request into one explicitly reviewed candidate.
    /// The candidate's sole parent must be target-before, and admission verifies
    /// both source histories and their supplied common base from native bytes.
    /// This is a distinct sealed method, never a fallback after merge failure.
    pub fn squash(
        pull_request: PullRequestNumber,
        expected_version: AggregateVersion,
        merge: NativeMerge,
    ) -> Result<Self, AdmissionError> {
        if merge.source_tip == merge.target_tip_before {
            return Err(incoherent("native squash source equals target"));
        }
        let mut intent = Self::new(
            pull_request,
            ExpectedVersion::Exactly(expected_version),
            merge,
        )?;
        intent.method = NativeMergeMethod::Squash;
        Ok(intent)
    }

    /// Land an independently reviewed linear series for an EXISTING PR. Native
    /// validation proves the entire candidate chain reaches target-before and
    /// verifies the original source/base ancestry. This is not an assertion
    /// that arbitrary supplied commits reproduce a particular replay algorithm.
    /// The final candidate identity commits to every intermediate commit.
    pub fn rebase(
        pull_request: PullRequestNumber,
        expected_version: AggregateVersion,
        merge: NativeMerge,
    ) -> Result<Self, AdmissionError> {
        if merge.source_tip == merge.target_tip_before
            || merge.merge_commit == merge.target_tip_before
            || merge.source_tip == merge.base_tip
        {
            return Err(incoherent(
                "native rebase requires a nonempty candidate series",
            ));
        }
        let mut intent = Self::new(
            pull_request,
            ExpectedVersion::Exactly(expected_version),
            merge,
        )?;
        intent.method = NativeMergeMethod::Rebase;
        Ok(intent)
    }

    #[must_use]
    pub const fn method(&self) -> NativeMergeMethod {
        self.method
    }

    /// Require the exact immutable workspace snapshot as an additional semantic
    /// precondition. Admission must observe it through the projection's owner.
    /// Requests built without this call retain their original canonical bytes.
    #[must_use]
    pub const fn with_workspace_snapshot(mut self, digest: [u8; 32]) -> Self {
        self.workspace_snapshot_digest = Some(digest);
        self
    }

    #[must_use]
    pub const fn workspace_snapshot_digest(&self) -> Option<[u8; 32]> {
        self.workspace_snapshot_digest
    }

    #[must_use]
    pub const fn expected_version(&self) -> ExpectedVersion {
        self.expected_version
    }

    #[must_use]
    pub const fn event(&self) -> &ForgeEvent {
        &self.event
    }

    pub const fn merge(&self) -> Result<&NativeMerge, AdmissionError> {
        match &self.event.payload {
            ForgeEventPayload::MergeCommittedNative(merge) => Ok(merge),
            _ => Err(incoherent("native event kind")),
        }
    }

    /// The unchanged semantic seal binds every reviewed coordinate. Delivery
    /// IDs are derived from the winning basis, never from mutable retry state.
    /// Earlier terminal outcomes remain earlier outcomes, without retroactive
    /// enqueueing when this implementation is upgraded.
    pub fn seal_attempt(&self, context: &AdmissionContext) -> Result<SealAttempt, AdmissionError> {
        let merge = self.merge()?;
        if merge.merge_commit.algorithm() != context.object_format {
            return Err(AdmissionError::ObjectFormatMismatch);
        }
        let event_root = root(&ForgeEventBatch::of_one(self.event.clone()))?;
        let mut scoped = vec![ScopedEntry::new(
            AsciiSlug::from_static("forge"),
            AsciiSlug::from_static("merge.event-batch-root"),
            event_root.bytes().as_bytes(),
        )?];
        let method = match self.method {
            NativeMergeMethod::MergeCommit => None,
            NativeMergeMethod::FastForwardOnly => Some(b"fast-forward-only/v1".as_slice()),
            NativeMergeMethod::Squash => Some(b"squash/v1".as_slice()),
            NativeMergeMethod::Rebase => Some(b"rebase/v1".as_slice()),
        };
        if let Some(method) = method {
            // Old two-parent seals remain byte-identical. Even the same event
            // coordinates under the legacy method cannot alias this request.
            scoped.push(ScopedEntry::new(
                AsciiSlug::from_static("forge"),
                AsciiSlug::from_static("merge.method"),
                method,
            )?);
        }
        let request = SemanticRequest::build(
            fgit_authority::RECEIVE_ADMISSION_SCHEMA,
            context.object_format,
            true,
            vec![RefCommand {
                name: merge.target_ref.clone(),
                expected_old: ExpectedOld::Exactly(merge.target_tip_before),
                proposed_new: ProposedNew::Update(merge.merge_commit),
                force: false,
            }],
            Vec::new(),
            scoped,
        )?;
        let attempt = SealAttempt {
            tenant_id: context.tenant_id,
            repository_id: context.repository_id,
            authenticated_principal_id: context.principal_id,
            idempotency_key: context.idempotency_key.clone(),
            request,
        };
        match self.workspace_snapshot_digest {
            Some(digest) => workspace::bind_snapshot(attempt, digest),
            None => Ok(attempt),
        }
    }
}

/// Additional capabilities required of a real native-merge projection.
/// Resolution must verify bodies against this exact authenticated head and
/// repository configuration, including any explicit legacy genesis sentinels.
/// It must not substitute an empty frontier for a missing advanced root.
pub trait NativeMergeProjection<S>: AsyncAdmissionProjection<S>
where
    S: AsyncAuthorityStore + ?Sized,
{
    /// Authentication established by this request's host. Missing historical
    /// evidence stays missing; terminal retries retain their recorded receipt.
    fn admission_authentication(&self) -> Option<crate::evidence::AdmissionAuthentication> {
        None
    }

    /// Trusted host clock used only for a live agent credential. A projection
    /// without this capability cannot publish on behalf of an agent.
    fn agent_credential_now(&self) -> Option<u64> {
        None
    }

    /// Apply an optional host capacity profile to a canonical count selected
    /// from the exact deciding basis before issuing one more sponsored grant.
    /// Called again after a lost head CAS; the count is never taken from a
    /// mutable usage projection. Hosts without this profile retain existing
    /// behavior. Revocation does not call this hook.
    fn check_agent_credential_capacity(
        &self,
        _sponsor: fgit_types::PrincipalId,
        _active_count: u64,
    ) -> Result<(), ProjectionFailure> {
        Ok(())
    }

    /// Checks the caller's cancellation and work budget between storage steps.
    fn merge_checkpoint(&self, _cx: &S::Context) -> Result<(), RefusalCode> {
        Ok(())
    }

    /// Default for projections (including the immediate synchronous bridge)
    /// that do not cache a native basis. The same authority reader resolves
    /// delivery bodies; ref state must reproduce the exact selected root.
    fn resolve_merge_basis_async<'a>(
        &'a self,
        authority: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<NativeMergeBasis, ProjectionFailure>> + Send + 'a {
        resolve_default_basis(self, authority, cx, basis, authenticated)
    }

    /// Recheck effect-time liveness immediately before publication. Terminal
    /// outcome recovery uses only merge_checkpoint, so expiry cannot hide an
    /// already decided transaction.
    fn merge_publication_checkpoint(&self, cx: &S::Context) -> Result<(), RefusalCode> {
        self.merge_checkpoint(cx)
    }
    /// Make this request's verified candidate objects durable before staging
    /// the committed record that names them. The driver calls this only after
    /// complete preparation and effect-time liveness succeed, never on refusal
    /// or terminal replay. A failure preserves an undecided request.
    ///
    /// Implementations must tolerate a later head-CAS retry. Object placement
    /// alone does not authorize repository state. Projections whose objects
    /// are already durable need no additional action.
    fn publish_merge_objects(&self, _cx: &S::Context) -> Result<(), RefusalCode> {
        Ok(())
    }

    /// Observe the actual snapshot held by the workspace owner through the
    /// complete publication attempt. A caller-supplied digest is not an owner.
    /// The driver compares this observation with the sealed precondition.
    /// Unbound requests do not call this hook.
    fn workspace_snapshot_digest(&self) -> Result<[u8; 32], ProjectionFailure> {
        Err(ProjectionFailure::Unavailable(RefusalCode::EvidenceMissing))
    }

    /// Explicit object-owner opt-in for selecting an existing default branch.
    /// The driver has already checked repository-administrator authority and
    /// exact HEAD/tip preconditions at this basis. The owner must independently
    /// read the selected admitted native object and validate it as a Commit
    /// through the original request context. No new object is admitted here.
    fn validate_default_branch_target_async<'a>(
        &'a self,
        _authority: &'a S,
        _cx: &'a S::Context,
        _basis: &'a PublicationBasis,
        _authenticated: &'a AuthenticatedHead,
        _target: &'a RefName,
        _expected_tip: GitOid,
    ) -> impl Future<Output = Result<(), ProjectionFailure>> + Send + 'a {
        std::future::ready(Err(ProjectionFailure::Refuse(
            RefusalCode::PublicationPolicyRefused,
        )))
    }

    /// Explicit object-owner opt-in for exact-source conversation comments.
    /// Admission has matched the immutable PR metadata; the owner must verify
    /// native identities, path membership, comparison base, profile and line
    /// spans at this same authenticated basis on every CAS preparation.
    fn validate_comment_anchor_async<'a>(
        &'a self,
        _authority: &'a S,
        _cx: &'a S::Context,
        _basis: &'a PublicationBasis,
        _authenticated: &'a AuthenticatedHead,
        _anchor: &'a fgit_forge::event::pull_request_comment::SourceCommentAnchor,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        std::future::ready(Err(ProjectionFailure::Refuse(
            RefusalCode::PublicationPolicyRefused,
        )))
    }

    /// Re-read native objects and validate ordered parents, common ancestry
    /// and every object the candidate adds above the authority-selected
    /// closure on every CAS attempt. Staging is not object authority.
    fn validate_merge_async<'a>(
        &'a self,
        authority: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a;

    /// Validate a merge whose exact canonical queue selection was independently
    /// authenticated by the driver at this basis. Object owners that enforce
    /// installed queue requirements may pass this opaque proof to the native
    /// protection gate. The default retains the existing method-specific object
    /// checks and grants no queue-policy exemption on its own.
    fn validate_queued_merge_async<'a>(
        &'a self,
        authority: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
        _landing: &'a queue::ValidatedQueueLanding,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        async move {
            match intent.method() {
                NativeMergeMethod::MergeCommit => {
                    self.validate_merge_async(authority, cx, basis, authenticated, intent)
                        .await
                }
                NativeMergeMethod::FastForwardOnly => {
                    self.validate_fast_forward_async(authority, cx, basis, authenticated, intent)
                        .await
                }
                NativeMergeMethod::Squash | NativeMergeMethod::Rebase => Err(
                    ProjectionFailure::Refuse(RefusalCode::PublicationPolicyRefused),
                ),
            }
        }
    }

    /// Explicit opt-in for the no-new-commit method. Existing projections fail
    /// closed rather than accidentally treating a fast-forward as an already
    /// validated two-parent merge. Implementations must verify parent ancestry,
    /// that the source tip and everything it reaches is already admitted, and
    /// the same current merge policy.
    fn validate_fast_forward_async<'a>(
        &'a self,
        _authority: &'a S,
        _cx: &'a S::Context,
        _basis: &'a PublicationBasis,
        _authenticated: &'a AuthenticatedHead,
        _intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        std::future::ready(Err(ProjectionFailure::Refuse(
            RefusalCode::PublicationPolicyRefused,
        )))
    }

    /// Explicit opt-in for a one-parent squash candidate. Implementations must
    /// independently validate its sole target parent, both source histories and
    /// their common base under one bounded walk, plus current source selection
    /// and merge policy. Supporting two-parent validation does not grant this
    /// capability; an adapter that omits this hook remains fail-closed.
    fn validate_squash_async<'a>(
        &'a self,
        _authority: &'a S,
        _cx: &'a S::Context,
        _basis: &'a PublicationBasis,
        _authenticated: &'a AuthenticatedHead,
        _intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        std::future::ready(Err(ProjectionFailure::Refuse(
            RefusalCode::PublicationPolicyRefused,
        )))
    }

    /// Explicit object-owner opt-in for a reviewed rebase series. Validate all
    /// intermediate commits and their object edges under one bounded request,
    /// the original source/base ancestry, and current exact-candidate policy.
    /// Other merge capabilities do not grant this capability implicitly.
    fn validate_rebase_async<'a>(
        &'a self,
        _authority: &'a S,
        _cx: &'a S::Context,
        _basis: &'a PublicationBasis,
        _authenticated: &'a AuthenticatedHead,
        _intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        std::future::ready(Err(ProjectionFailure::Refuse(
            RefusalCode::PublicationPolicyRefused,
        )))
    }
}

async fn resolve_default_basis<S, P>(
    projection: &P,
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    authenticated: &AuthenticatedHead,
) -> Result<NativeMergeBasis, ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    projection
        .merge_checkpoint(cx)
        .map_err(ProjectionFailure::Unavailable)?;
    if authenticated
        .body()
        .map_err(|_| ProjectionFailure::Unavailable(RefusalCode::AuthorityReceiptInvalid))?
        != *basis.body()
    {
        return Err(ProjectionFailure::Unavailable(
            RefusalCode::AuthorityReceiptStale,
        ));
    }
    let snapshot = projection
        .snapshot_async(store, cx, basis, authenticated)
        .await?;
    let root_layout = fgit_authority::root_layout_for_verification_async(
        store,
        cx,
        &basis.body().configuration_root,
    )
    .await
    .map_err(|error| {
        AdmissionError::from(error).into_projection_unavailable(RefusalCode::EvidenceInvalid)
    })?;
    let refs = match snapshot.head_target {
        Some(target) => crate::CanonicalRefState::new_with_head_target(snapshot.refs, target)
            .map_err(ProjectionFailure::Unavailable)?,
        None => crate::CanonicalRefState::new(snapshot.refs),
    };
    if crate::ref_state_root(root_layout, &refs).map_err(ProjectionFailure::Unavailable)?
        != basis.body().ref_root
    {
        return Err(ProjectionFailure::Unavailable(
            RefusalCode::AuthorityReceiptStale,
        ));
    }
    let state = delivery::read_in(store, cx, basis, &|| {
        projection.merge_checkpoint(cx).is_err()
    })
    .await
    .map_err(|error| error.into_projection_unavailable(RefusalCode::EvidenceInvalid))?;
    let (selected_closure, _) =
        storage::read_carried_object_closure(store, cx, basis, root_layout, &|| {
            projection.merge_checkpoint(cx).is_err()
        })
        .await
        .map_err(|error| error.into_projection_unavailable(RefusalCode::EvidenceInvalid))?;
    projection
        .merge_checkpoint(cx)
        .map_err(ProjectionFailure::Unavailable)?;
    Ok(NativeMergeBasis {
        refs,
        selected_closure,
        root_layout,
        forge: state.forge,
        outbox: state.outbox,
    })
}

/// Resolves the cumulative `PermittedObjectClosure` and its committed root
/// carried forward by `basis` under `root_layout` for custom
/// [`NativeMergeProjection`] implementations.
pub async fn read_carried_object_closure_in<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    root_layout: fgit_types::layout::RootLayoutVersion,
) -> Result<(crate::PermittedObjectClosure, fgit_types::Digest), AdmissionError> {
    storage::read_carried_object_closure(store, cx, basis, root_layout, &|| false).await
}

/// Evaluate and stage the complete Ref + Forge + Outbox fold before one CAS.
/// The ordinary ref-only publisher is neither called nor weakened. Terminal
/// recovery precedes staleness checks; all pre-CAS dependency failures leave
/// the sealed request undecided, never a fabricated permanent refusal.
pub async fn admit_native_merge_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    intent: &NativeMergeIntent,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    limits.validate()?;
    let attempt = intent.seal_attempt(context)?;
    admit_merge_attempt_async(
        store, cx, context, intent, &attempt, None, limits, projection, None,
    )
    .await
}

/// Admit a native event submitted through the original sealed-package API.
///
/// The original package seal binds the ref intent and workspace epoch as well
/// as the event. Rebuilding it with `NativeMergeIntent::seal_attempt` would
/// change its transaction identity and split recovery into two operations.
/// Only the event is adapted; the exact original `SealAttempt` reaches the
/// shared driver. The supplied closure and all six evidence identities are
/// checked preconditions, never replacements for independently validated
/// objects or the complete fold's derived evidence. An extra claimed closure
/// object is refused even when it is absent from the package's new-object list.
///
/// The supplied workspace observation remains a caller-owned precondition,
/// as in the original API. Basis-dependent checks run only after recovery of
/// an already-decided transaction. Missing native objects leave an undecided
/// seal retryable; closure or evidence mismatches become canonical refusals.
pub async fn admit_sealed_native_merge_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    sealed: &SealedMerge<'_>,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    limits.validate()?;
    let maximum_objects = objects::MergeObjectLimits::default().max_objects;
    if sealed.package.objects.len() > maximum_objects
        || sealed.closure.objects.len() > maximum_objects
    {
        return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
    }
    let ForgeEventPayload::MergeCommittedNative(merge) = &sealed.package.event.payload else {
        return Err(incoherent("native event kind"));
    };
    let fgit_forge::AggregateId::PullRequest(number) = sealed.package.event.aggregate else {
        return Err(incoherent("event aggregate"));
    };
    if merge.merge_commit.algorithm() != context.object_format {
        return Err(AdmissionError::ObjectFormatMismatch);
    }
    // Preserve every original scoped entry, including the ref-intent root and
    // workspace epoch. Constructing NativeMergeIntent's seal here would give
    // the already sealed logical request a different transaction identity.
    let attempt = super::seal_attempt_for(context, sealed)?;
    let predecessor = sealed.package.event.version.get() - 1;
    let expected = match AggregateVersion::try_new(predecessor) {
        Some(version) => ExpectedVersion::Exactly(version),
        None => ExpectedVersion::NewStream,
    };
    let intent = NativeMergeIntent::new(number, expected, merge.clone())?;
    if intent.event() != &sealed.package.event {
        return Err(incoherent("native event adaptation"));
    }
    admit_merge_attempt_async(
        store,
        cx,
        context,
        &intent,
        &attempt,
        Some(sealed),
        limits,
        projection,
        None,
    )
    .await
}

/// Shared publication driver. A sealed-package adapter supplies the original
/// attempt, not a second native-style seal; both entrypoints execute the same
/// full fold, immutable writes and exact-predecessor CAS. Additional package
/// preconditions travel together so neither closure nor evidence is dropped.
async fn admit_merge_attempt_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    intent: &NativeMergeIntent,
    attempt: &SealAttempt,
    sealed: Option<&SealedMerge<'_>>,
    limits: AdmissionLimits,
    projection: &P,
    landing: Option<queue::Landing<'_>>,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    let landing_events = landing
        .map(|command| {
            let (events, expected) = command.proposal(context)?;
            if expected != *attempt || sealed.is_some() || command.intent()? != *intent {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
            Ok(events)
        })
        .transpose()?;
    let admission = fgit_authority::seal_request_async(store, cx, attempt).await?;
    let tx_id = admission.tx_id();
    for _ in 0..limits.max_cas_replans {
        projection.merge_checkpoint(cx).map_err(unavailable)?;
        let (basis, receipt, authenticated) =
            crate::read_basis_async(store, cx, &context.head_key).await?;
        let cumulative = match projection
            .collect_cumulative_outcomes_async(store, cx, &context.head_key, &authenticated)
            .await
        {
            Ok(cumulative) => cumulative,
            Err(error) => {
                if crate::collect_terminal_retryable(&error)
                    && let fgit_authority::OutcomeLookup::Decided(terminal) =
                        fgit_authority::resolve_outcome_async(
                            store,
                            cx,
                            &context.head_key,
                            context.tenant_id,
                            context.repository_id,
                            tx_id,
                        )
                        .await?
                {
                    return Ok(terminal);
                }
                return Err(error.into());
            }
        };
        if cumulative.observed() != receipt.token() {
            continue;
        }
        match fgit_authority::resolve_outcome_with_cumulative_async(
            store,
            cx,
            &context.head_key,
            receipt.token(),
            context.tenant_id,
            context.repository_id,
            tx_id,
            &cumulative,
        )
        .await?
        {
            Some(OutcomeLookup::Decided(terminal)) => return Ok(terminal),
            Some(OutcomeLookup::Undecided) => {}
            None => continue,
        }

        let preparation = prepare_merge_attempt_at(
            store,
            cx,
            context,
            intent,
            attempt,
            sealed,
            tx_id,
            &basis,
            &authenticated,
            projection,
            landing,
            landing_events.as_ref(),
        )
        .await;

        let prepared = match preparation {
            Ok(prepared) => prepared,
            Err(PreparationFailure::Admission(error)) => return Err(*error),
            Err(PreparationFailure::Projection(ProjectionFailure::Unavailable(code))) => {
                return Err(unavailable(code));
            }
            Err(PreparationFailure::Projection(ProjectionFailure::Refuse(code))) => {
                if let Some(terminal) = crate::publish_refusal_async(
                    store,
                    cx,
                    context,
                    &basis,
                    receipt.token(),
                    admission.seal_id(),
                    tx_id,
                    code,
                    projection,
                    &cumulative,
                )
                .await?
                {
                    return Ok(terminal);
                }
                continue;
            }
        };
        // The record is constructed from the complete fold, never repaired by
        // substituting roots into a record whose evidence described fewer effects.
        // Check every prepared body/record link before releasing private object
        // custody. stage_prepared independently keeps its own defensive check.
        validate_prepared(&prepared)?;
        projection
            .merge_publication_checkpoint(cx)
            .map_err(unavailable)?;
        projection.publish_merge_objects(cx).map_err(unavailable)?;
        stage_prepared(store, cx, &prepared).await?;
        projection.merge_checkpoint(cx).map_err(unavailable)?;
        projection
            .merge_publication_checkpoint(cx)
            .map_err(unavailable)?;
        let mut plan = PublicationPlan::open(basis.clone())?;
        plan.commit(prepared.materialization.record);
        let publication = plan.seal(
            &CryptoBodyIdentity,
            prepared.materialization.roots,
            &cumulative,
            receipt.token(),
        )?;
        projection.merge_checkpoint(cx).map_err(unavailable)?;
        if let Some(terminal) = crate::outcome_after_publish_async(
            store,
            cx,
            context,
            receipt.token(),
            &publication,
            &cumulative,
        )
        .await?
        {
            return Ok(terminal);
        }
    }
    // A continuously moving witness must not hide an already durable terminal.
    if let fgit_authority::OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
        store,
        cx,
        &context.head_key,
        context.tenant_id,
        context.repository_id,
        tx_id,
    )
    .await?
    {
        return Ok(terminal);
    }
    Err(AdmissionError::CasReplanLimitExceeded {
        limit: limits.max_cas_replans,
    })
}

/// Prepare the entire protected native merge at one authenticated predecessor.
/// Inspection and publication share this exact fold; this function neither
/// seals a request nor stages bodies, publishes objects or moves authority.
async fn prepare_merge_attempt_at<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    intent: &NativeMergeIntent,
    attempt: &SealAttempt,
    sealed: Option<&SealedMerge<'_>>,
    tx_id: TxId,
    basis: &PublicationBasis,
    authenticated: &AuthenticatedHead,
    projection: &P,
    landing: Option<queue::Landing<'_>>,
    landing_events: Option<&ForgeEventBatch>,
) -> Result<PreparedNativeMerge, PreparationFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    projection
        .merge_checkpoint(cx)
        .map_err(ProjectionFailure::Unavailable)?;
    let merge = intent.merge()?;
    protection::require_non_agent_publication_at(
        store,
        cx,
        basis,
        Some(context.principal_id),
        projection.admission_authentication(),
        &|| projection.merge_checkpoint(cx).is_err(),
    )
    .await?;
    if let Some(expected) = intent.workspace_snapshot_digest() {
        let observed = projection.workspace_snapshot_digest()?;
        if observed != expected {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
        }
    }
    let snapshot = projection
        .snapshot_async(store, cx, basis, authenticated)
        .await?;
    if snapshot.hidden_refs.hides(merge.source_ref.as_bytes())
        || snapshot.hidden_refs.hides(merge.target_ref.as_bytes())
    {
        return Err(ProjectionFailure::Refuse(RefusalCode::HiddenRefUnauthorized).into());
    }
    if landing.is_none()
        && (snapshot.refs.get(&merge.source_ref) != Some(&merge.source_tip)
            || snapshot.refs.get(&merge.target_ref) != Some(&merge.target_tip_before))
    {
        return Err(ProjectionFailure::Refuse(RefusalCode::TargetRefMoved).into());
    }
    // Preserve source -> target -> workspace refusal precedence. Publication
    // resolves historical terminal outcomes before entering this preparation.
    if sealed.is_some_and(|package| package.workspace_epoch_now != package.attempt.workspace_epoch)
    {
        return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
    }
    let resolved = projection
        .resolve_merge_basis_async(store, cx, basis, authenticated)
        .await?;
    if resolved.refs.refs() != &snapshot.refs
        || resolved.refs.head_target() != snapshot.head_target.as_ref()
    {
        return Err(ProjectionFailure::Unavailable(RefusalCode::AuthorityReceiptStale).into());
    }
    let positions = load_forge_positions(store, cx, basis).await?;
    if positions != resolved.forge {
        return Err(ProjectionFailure::Unavailable(RefusalCode::AuthorityReceiptStale).into());
    }
    let validated_landing = match (landing, landing_events) {
        (Some(command), Some(events)) => Some(
            queue::validate_landing_at(
                store, cx, context, basis, &snapshot, &resolved, command, events, intent, attempt,
                projection,
            )
            .await?,
        ),
        (None, None) => None,
        _ => return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into()),
    };
    if let Some(code) = storage::aggregate_refusal(store, cx, &positions, intent).await? {
        return Err(ProjectionFailure::Refuse(code).into());
    }
    let closure = if let Some(landing) = &validated_landing {
        projection
            .validate_queued_merge_async(store, cx, basis, authenticated, intent, landing)
            .await?
    } else {
        match intent.method() {
            NativeMergeMethod::MergeCommit => {
                projection
                    .validate_merge_async(store, cx, basis, authenticated, intent)
                    .await?
            }
            NativeMergeMethod::FastForwardOnly => {
                projection
                    .validate_fast_forward_async(store, cx, basis, authenticated, intent)
                    .await?
            }
            NativeMergeMethod::Squash => {
                projection
                    .validate_squash_async(store, cx, basis, authenticated, intent)
                    .await?
            }
            NativeMergeMethod::Rebase => {
                projection
                    .validate_rebase_async(store, cx, basis, authenticated, intent)
                    .await?
            }
        }
    };
    // A self-consistent caller-supplied set is not native-object
    // evidence. Require the exact independently verified closure and
    // retain explicit containment of every package-declared object.
    if sealed.is_some_and(|package| {
        package.closure != &closure
            || package
                .package
                .objects
                .iter()
                .any(|object| !closure.objects.contains(object))
    }) {
        return Err(ProjectionFailure::Refuse(RefusalCode::ObjectClosureIncomplete).into());
    }
    let mut prepared = match (landing, landing_events) {
        (Some(command), Some(events)) => {
            command.prepare(context, events, &closure, tx_id, attempt, basis, &resolved)
        }
        (None, None) => prepare_event(
            context,
            &intent.event,
            &closure,
            tx_id,
            attempt,
            basis,
            &resolved,
        ),
        _ => Err(RefusalCode::EvidenceInvalid),
    }
    .map_err(ProjectionFailure::Refuse)?;
    protection::attach_prepared_policy_selected_at(
        store,
        cx,
        context,
        basis,
        &resolved,
        &mut prepared,
        crate::evidence::RefPolicyPublication::NativeMerge,
        projection.admission_authentication(),
        validated_landing.as_ref(),
        &|| projection.merge_checkpoint(cx).is_err(),
    )
    .await?;
    if let Some(package) = sealed {
        let record = &prepared.materialization.record;
        let expected = CommitEvidence {
            principal_snapshot_id: record.principal_snapshot_id,
            forge_event_batch_root: record.forge_event_batch_root,
            policy_decision_root: record.policy_decision_root,
            invariant_evidence_root: record.invariant_evidence_root,
            outbox_effect_root: record.outbox_effect_root,
            retention_delta_root: record.retention_delta_root,
        };
        if package.evidence != expected {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        }
    }
    Ok(prepared)
}

enum PreparationFailure {
    Projection(ProjectionFailure),
    Admission(Box<AdmissionError>),
}
impl From<ProjectionFailure> for PreparationFailure {
    fn from(value: ProjectionFailure) -> Self {
        Self::Projection(value)
    }
}
impl From<AdmissionError> for PreparationFailure {
    fn from(value: AdmissionError) -> Self {
        Self::Admission(Box::new(value))
    }
}
const fn unavailable(code: RefusalCode) -> AdmissionError {
    AdmissionError::AsyncProjectionUnavailable(code)
}
const fn incoherent(field: &'static str) -> AdmissionError {
    AdmissionError::MergeIncoherent { field }
}
