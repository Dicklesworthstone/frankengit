//! Canonical publication of immutable workflow observations, never green checks.
//!
//! The existing metadata admission loop owns seals, terminal recovery, immutable
//! staging and the only authority-head CAS. A configured projection verifies the
//! actual source and evidence; this module never trusts a journal as authority.
use std::future::Future;

pub mod candidate;
mod read;
pub use read::{
    PullRequestCheckEvidence, PullRequestChecksPage, WorkflowCheckSummary,
    read_pull_request_evidence_at, read_pull_request_page_at,
};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_forge::event::workflow_check::candidate::NativeCandidateWorkflowCheck;
use fgit_forge::event::workflow_check::{
    NativeWorkflowCheck, WorkflowCheckId, WorkflowCheckRecord,
};
use fgit_forge::{AggregateId, AggregateVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload};
use fgit_types::{AsciiSlug, RefusalCode};

use super::super::NativeMergeBasis;
use super::{NativeMergeProjection, PreparationFailure, delivery, metadata, storage, unavailable};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, ProjectionFailure,
    ValidatedClosure,
};

/// Source eligibility for one sealed workflow observation. The historical
/// profile still requires a currently visible branch and an independently
/// verified parent path from its current tip to the executed commit. It never
/// makes an ancestor's check eligible for a different merge candidate.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WorkflowCheckSourcePolicy {
    #[default]
    CurrentTip,
    ReachableBranchAncestor,
}

/// The trusted boundary authenticates source objects and interprets the retained
/// execution evidence. It may not turn an ActionRequired observation into a
/// successful check. Unavailable evidence leaves the sealed request retryable.
pub trait WorkflowCheckProjection<S: AsyncAuthorityStore + ?Sized>:
    NativeMergeProjection<S>
{
    fn validate_workflow_check_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        record: &'a WorkflowCheckRecord,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a;

    /// Older projection implementations retain their exact-tip behavior and
    /// fail closed for a profile whose ancestry proof they do not implement.
    fn validate_workflow_check_with_source_policy_async<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        record: &'a WorkflowCheckRecord,
        source_policy: WorkflowCheckSourcePolicy,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        async move {
            match source_policy {
                WorkflowCheckSourcePolicy::CurrentTip => {
                    self.validate_workflow_check_async(store, cx, basis, authenticated, record)
                        .await
                }
                WorkflowCheckSourcePolicy::ReachableBranchAncestor => {
                    Err(ProjectionFailure::Refuse(RefusalCode::SchemaUnsupported))
                }
            }
        }
    }
}

/// Exact logical submission. Both event content and inline evidence enter the
/// seal. Retry identities do not depend on the mutable current authority head.
pub fn proposal(
    context: &AdmissionContext,
    record: &WorkflowCheckRecord,
) -> Result<(ForgeEvent, SealAttempt), AdmissionError> {
    proposal_with_source_policy(context, record, WorkflowCheckSourcePolicy::CurrentTip)
}

/// Preserve the existing exact-tip request bytes. The additive ancestry
/// profile binds its distinct validation semantics into the original seal;
/// changing profiles under an existing idempotency key is a different request.
pub fn proposal_with_source_policy(
    context: &AdmissionContext,
    record: &WorkflowCheckRecord,
    source_policy: WorkflowCheckSourcePolicy,
) -> Result<(ForgeEvent, SealAttempt), AdmissionError> {
    let event = record
        .proposed_event(context.principal_id, context.object_format)
        .map_err(unavailable)?;
    let root = storage::root(&ForgeEventBatch::of_one(event.clone()))?;
    let mut entries = vec![ScopedEntry::new(
        AsciiSlug::from_static("forge"),
        AsciiSlug::from_static("workflow-check.event-batch-root.v1"),
        root.bytes().as_bytes(),
    )?];
    if source_policy == WorkflowCheckSourcePolicy::ReachableBranchAncestor {
        entries.push(ScopedEntry::new(
            AsciiSlug::from_static("forge"),
            AsciiSlug::from_static("workflow-check.source-policy.v1"),
            b"reachable-branch-ancestor",
        )?);
    }
    let request = SemanticRequest::build(
        fgit_authority::RECEIVE_ADMISSION_SCHEMA,
        context.object_format,
        true,
        Vec::new(),
        Vec::new(),
        entries,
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

/// The pure preparer reconstructs each complete supported request instead of
/// accepting a policy marker detached from the submitted actor/event/evidence.
pub(crate) fn verify_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<WorkflowCheckSourcePolicy, RefusalCode> {
    let ForgeEventPayload::WorkflowCheckObservedNative(change) = &event.payload else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    for policy in [
        WorkflowCheckSourcePolicy::CurrentTip,
        WorkflowCheckSourcePolicy::ReachableBranchAncestor,
    ] {
        let (expected, sealed) = proposal_with_source_policy(context, &change.record, policy)
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
        if expected == *event && sealed == *attempt {
            return Ok(policy);
        }
    }
    Err(RefusalCode::EvidenceInvalid)
}

/// Record the authenticated publisher's exact observation plus its delivery
/// obligation atomically. No ref command is admitted. Exact terminal retries
/// resolve before source/aggregate freshness checks, including after ref movement.
pub async fn admit_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    record: &WorkflowCheckRecord,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: WorkflowCheckProjection<S> + ?Sized,
{
    admit_with_source_policy_async(
        store,
        cx,
        context,
        record,
        WorkflowCheckSourcePolicy::CurrentTip,
        limits,
        projection,
    )
    .await
}

/// Admit a check under its explicitly sealed source policy. The projection
/// must prove ancestry against the same authenticated basis on every replan;
/// merely finding the source object elsewhere in the repository is insufficient.
pub async fn admit_with_source_policy_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    record: &WorkflowCheckRecord,
    source_policy: WorkflowCheckSourcePolicy,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: WorkflowCheckProjection<S> + ?Sized,
{
    limits.validate()?;
    let (event, attempt) = proposal_with_source_policy(context, record, source_policy)?;
    metadata::admit_metadata_async(
        store,
        cx,
        context,
        event,
        attempt,
        limits,
        projection,
        &Validation(record, source_policy),
    )
    .await
}

struct Validation<'a>(&'a WorkflowCheckRecord, WorkflowCheckSourcePolicy);
impl<S, P> metadata::MetadataValidation<S, P> for Validation<'_>
where
    S: AsyncAuthorityStore + ?Sized,
    P: WorkflowCheckProjection<S> + ?Sized,
{
    fn precheck(&self, snapshot: &AdmissionSnapshot) -> Result<(), ProjectionFailure> {
        if snapshot.hidden_refs.hides(self.0.source_ref.as_bytes()) {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::HiddenRefUnauthorized,
            ));
        }
        Ok(())
    }
    async fn validate<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        snapshot: &'a AdmissionSnapshot,
        resolved: &'a NativeMergeBasis,
        event: &'a ForgeEvent,
        projection: &'a P,
    ) -> Result<ValidatedClosure, PreparationFailure> {
        let tip = snapshot.refs.get(&self.0.source_ref);
        if tip.is_none()
            || (self.1 == WorkflowCheckSourcePolicy::CurrentTip
                && tip != Some(&self.0.source_commit))
        {
            return Err(ProjectionFailure::Refuse(RefusalCode::TargetRefMoved).into());
        }
        // An observation stream is immutable. The canonical outcome lookup in
        // the shared driver, not a second event append, implements exact retries.
        let label = storage::aggregate_label(event.aggregate)?;
        if resolved.forge.entry(label).is_some() {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
        }
        projection
            .merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        Ok(projection
            .validate_workflow_check_with_source_policy_async(
                store,
                cx,
                basis,
                authenticated,
                self.0,
                self.1,
            )
            .await?)
    }
}

/// Read one immutable observation through an authenticated selected forge root.
/// This proves what was recorded, not execution truth or permission to merge.
/// The serving boundary must apply current source-ref visibility before disclosure.
///
/// Only the selected forge frontier and observation batch are read. Unrelated
/// outbox bodies and delivery acknowledgements are not prerequisites for reading
/// workflow evidence; they remain mandatory on the delivery/settlement path.
pub async fn read_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    id: WorkflowCheckId,
    cancelled: &C,
) -> Result<Option<NativeWorkflowCheck>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    Ok(
        match read_observation_at(store, cx, basis, id, cancelled).await? {
            Some(Observation::Branch(change)) => Some(change),
            Some(Observation::Candidate(_)) | None => None,
        },
    )
}

enum Observation {
    Branch(NativeWorkflowCheck),
    Candidate(NativeCandidateWorkflowCheck),
}

fn observation(event: ForgeEvent, id: WorkflowCheckId) -> Result<Observation, AdmissionError> {
    if event.aggregate != AggregateId::WorkflowCheck(id) || event.version != AggregateVersion::FIRST
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    match event.payload {
        ForgeEventPayload::WorkflowCheckObservedNative(change) if change.id() == id => {
            Ok(Observation::Branch(change))
        }
        ForgeEventPayload::CandidateWorkflowCheckObservedNative(change) if change.id() == id => {
            Ok(Observation::Candidate(change))
        }
        _ => Err(unavailable(RefusalCode::EvidenceInvalid)),
    }
}

async fn read_observation_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    id: WorkflowCheckId,
    cancelled: &C,
) -> Result<Option<Observation>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if cancelled() {
        return Err(unavailable(RefusalCode::CancellationInProgress));
    }
    let positions = storage::load_forge_positions_in(store, cx, basis, cancelled).await?;
    if cancelled() {
        return Err(unavailable(RefusalCode::CancellationInProgress));
    }
    let aggregate = AggregateId::WorkflowCheck(id);
    let label = storage::aggregate_label(aggregate)?;
    let Some(frontier) = positions.entry(label) else {
        return Ok(None);
    };
    if frontier.successor_position() != 1 {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let batch = storage::read_events(
        store,
        cx,
        basis.body().repository_id,
        frontier.event_batch_root(),
    )
    .await?;
    if cancelled() {
        return Err(unavailable(RefusalCode::CancellationInProgress));
    }
    // Removing full outbox replay must not remove validation of the selected
    // stream's predecessor, event count, aggregate identity and event versions.
    delivery::validate_position_batch(frontier, &batch)?;
    let mut matches = batch
        .events
        .into_iter()
        .filter(|event| event.aggregate == aggregate);
    let event = matches
        .next()
        .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
    if matches.next().is_some() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(Some(observation(event, id)?))
}

#[cfg(test)]
mod read_isolation;
#[cfg(test)]
mod tests;
