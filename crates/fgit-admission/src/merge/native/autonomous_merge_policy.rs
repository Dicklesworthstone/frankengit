//! Canonical repository-controlled autonomous merge policy admission and
//! newest-wins canonical workflow check reader
//! (`frankengit-agent-verifier-trust-root-iwv2p`, `frankengit-ckw6`).
//!
//! Enforces the same three administrator rules as `RequiredWorkflowCheck`:
//! 1. An administrator configures the canonical branch policy and trusted
//!    workflow check publishers (`AggregateId::AutonomousMergePolicy`).
//! 2. Check observations must bind the exact candidate commit OID.
//! 3. Publication order resolves repeated runs: the newest canonical
//!    observation from the administrator-named publisher and job decides.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::{HistoryStep, HistoryStepRefusal, PublicationBasis, read_history_step_async};
use fgit_codec::CanonicalForgePositionState;
use fgit_forge::event::autonomous_merge_policy::{
    AutonomousCheckPublisherRule, AutonomousMergePolicyCommand, AutonomousMergePolicySnapshot,
    apply_event,
};
use fgit_forge::event::workflow_check::WorkflowCheckConclusion;
use fgit_forge::{
    AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
};
use fgit_policy::{CandidateCheckObservation, StatusCheckConclusion};
use fgit_types::{AsciiSlug, GitOid, RefusalCode};

use super::super::NativeMergeBasis;
use super::{NativeMergeProjection, PreparationFailure, delivery, metadata, storage, unavailable};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, PermittedObjectClosure,
    ProjectionFailure, ValidatedClosure,
};

const MAX_HISTORY_STEPS: usize = 4_096;
const MAX_SCAN_EVENTS: usize = 65_536;
const MAX_SCAN_BYTES: usize = 128 * 1024 * 1024;

/// Build the deterministic canonical `SealAttempt` for an autonomous-merge
/// policy update command.
pub fn proposal(
    context: &AdmissionContext,
    command: &AutonomousMergePolicyCommand,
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
            AsciiSlug::from_static("autonomous-merge-policy.event-batch-root.v1"),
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

/// Independently verify the sealed autonomous-merge policy request at preparation time.
pub(in crate::merge) fn verify_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (
        AggregateId::AutonomousMergePolicy,
        ForgeEventPayload::AutonomousMergePolicyChangedNative(ev),
    ) = (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    let expected_version = if event.version == AggregateVersion::FIRST {
        ExpectedVersion::NewStream
    } else {
        ExpectedVersion::Exactly(
            AggregateVersion::try_new(event.version.get() - 1)
                .ok_or(RefusalCode::EvidenceInvalid)?,
        )
    };
    let command = AutonomousMergePolicyCommand {
        expected_version,
        policy: ev.policy.clone(),
    };
    let (expected_event, expected_attempt) =
        proposal(context, &command).map_err(|_| RefusalCode::EvidenceInvalid)?;
    if expected_event != *event || expected_attempt != *attempt {
        return Err(RefusalCode::EvidenceInvalid);
    }
    Ok(())
}

/// Admit one canonical `AutonomousMergePolicyCommand` via `RepositoryAuthorityHead` CAS.
pub async fn admit_autonomous_merge_policy_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &AutonomousMergePolicyCommand,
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
        &AutonomousMergePolicyValidation,
    )
    .await
}

struct AutonomousMergePolicyValidation;

impl<S, P> metadata::MetadataValidation<S, P> for AutonomousMergePolicyValidation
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
        resolved: &NativeMergeBasis,
        event: &ForgeEvent,
        projection: &P,
    ) -> Result<ValidatedClosure, PreparationFailure> {
        let (
            AggregateId::AutonomousMergePolicy,
            ForgeEventPayload::AutonomousMergePolicyChangedNative(ev),
        ) = (event.aggregate, &event.payload)
        else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        };
        let cancelled = || projection.merge_checkpoint(cx).is_err();
        if let Some(protection) = super::protection::read_at(store, cx, basis, &cancelled)
            .await?
            .protection()
            && !protection.administrators.contains(&ev.actor)
        {
            return Err(
                ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
            );
        }
        let previous = read_from_forge(store, cx, basis, &resolved.forge, &cancelled).await?;
        apply_event(previous.as_ref(), event).map_err(ProjectionFailure::Refuse)?;
        projection
            .merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        let closure = PermittedObjectClosure::default();
        Ok(ValidatedClosure {
            object_closure_root: crate::permitted_object_closure_root(&closure)
                .map_err(ProjectionFailure::Unavailable)?,
            objects: BTreeSet::new(),
        })
    }
}

/// Read the latest canonical `AutonomousMergePolicySnapshot` at one authenticated basis.
pub async fn read_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Option<AutonomousMergePolicySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    read_from_forge(store, cx, basis, &state.forge, cancelled).await
}

async fn read_from_forge<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    cancelled: &C,
) -> Result<Option<AutonomousMergePolicySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let label = storage::aggregate_label(AggregateId::AutonomousMergePolicy)?;
    let Some(frontier) = forge.entries().iter().find(|entry| entry.stream() == label) else {
        return Ok(None);
    };
    let batch = storage::read_events(
        store,
        cx,
        basis.body().repository_id,
        frontier.event_batch_root(),
    )
    .await?;
    delivery::validate_position_batch(frontier, &batch)?;
    let event = batch
        .events
        .iter()
        .rev()
        .find(|ev| ev.aggregate == AggregateId::AutonomousMergePolicy)
        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
    let ForgeEventPayload::AutonomousMergePolicyChangedNative(ev) = &event.payload else {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    };
    if event.version.get() != frontier.successor_position() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(Some(AutonomousMergePolicySnapshot {
        version: event.version,
        updated_by: ev.actor,
        policy: ev.policy.clone(),
    }))
}

fn map_conclusion(conclusion: WorkflowCheckConclusion) -> StatusCheckConclusion {
    match conclusion {
        WorkflowCheckConclusion::Success => StatusCheckConclusion::Success,
        WorkflowCheckConclusion::Failure => StatusCheckConclusion::Failure,
        WorkflowCheckConclusion::Cancelled => StatusCheckConclusion::Cancelled,
        WorkflowCheckConclusion::TimedOut => StatusCheckConclusion::TimedOut,
        WorkflowCheckConclusion::ActionRequired => StatusCheckConclusion::ActionRequired,
    }
}

/// Walks authenticated canonical history newest-first to collect the newest
/// canonical workflow check observation for `candidate_commit` matching each
/// administrator-selected [`AutonomousCheckPublisherRule`].
///
/// Mirrors `protection/checks.rs` (`RequiredWorkflowCheck`):
/// - Only observations authored by `rule.publisher` for exact `candidate_commit`
///   and `rule.job` (plus optional `rule.graph_root`) count.
/// - Publication order decides: the FIRST matching observation encountered
///   walking backward from `basis` is the newest and wins (an older green
///   never masks a newer failure).
pub async fn read_latest_checks_for_commit_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    candidate_commit: GitOid,
    rules: &[AutonomousCheckPublisherRule],
    cancelled: &C,
) -> Result<BTreeMap<AsciiSlug, CandidateCheckObservation>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    if rules.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut resolved: BTreeMap<AsciiSlug, CandidateCheckObservation> = BTreeMap::new();
    let mut pending: Vec<&AutonomousCheckPublisherRule> = rules.iter().collect();

    let mut successor = basis.body().clone();
    let mut walked = 0usize;
    let mut scanned_events = 0usize;
    let mut scanned_bytes = 0usize;
    let repository = basis.body().repository_id;

    while !pending.is_empty() {
        checkpoint(cancelled)?;
        let (predecessor, batch) = match read_history_step_async(
            store,
            cx,
            &successor,
            &mut walked,
            MAX_HISTORY_STEPS,
            cancelled,
        )
        .await
        {
            Ok(HistoryStep::Genesis) => break,
            Ok(HistoryStep::Checkpoint { predecessor, .. }) => {
                successor = predecessor.body().clone();
                continue;
            }
            Ok(HistoryStep::Decision { predecessor, batch }) => (predecessor, batch),
            Err(HistoryStepRefusal::BoundExceeded { .. }) => {
                return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
            }
            Err(err) => return Err(storage::history_step_refusal(err)),
        };
        for record in batch.committed_rcrs.iter().rev() {
            checkpoint(cancelled)?;
            let (batch_events, batch_bytes) = storage::read_events_with_size(
                store,
                cx,
                repository,
                record.forge_event_batch_root,
            )
            .await?;
            scanned_bytes = scanned_bytes
                .checked_add(batch_bytes)
                .filter(|n| *n <= MAX_SCAN_BYTES)
                .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            scanned_events = scanned_events
                .checked_add(batch_events.events.len())
                .filter(|n| *n <= MAX_SCAN_EVENTS)
                .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            for event in batch_events.events.iter().rev() {
                let (actor, observed_commit, graph_root, job, conclusion) = match &event.payload {
                    ForgeEventPayload::WorkflowCheckObservedNative(obs) => (
                        obs.actor,
                        obs.record.source_commit,
                        obs.record.graph_root,
                        obs.record.job.as_str(),
                        obs.record.conclusion,
                    ),
                    ForgeEventPayload::CandidateWorkflowCheckObservedNative(obs) => (
                        obs.actor,
                        obs.record.candidate.commit,
                        obs.record.check.graph_root,
                        obs.record.check.job.as_str(),
                        obs.record.check.conclusion,
                    ),
                    _ => continue,
                };
                if observed_commit != candidate_commit {
                    continue;
                }
                let mut i = 0;
                while i < pending.len() {
                    let rule = pending[i];
                    let graph_ok = rule.graph_root.is_none_or(|g| g == graph_root);
                    if rule.publisher == actor && rule.job == job && graph_ok {
                        resolved.insert(
                            rule.check_slug.clone(),
                            CandidateCheckObservation {
                                commit: observed_commit,
                                conclusion: map_conclusion(conclusion),
                            },
                        );
                        pending.remove(i);
                    } else {
                        i += 1;
                    }
                }
                if pending.is_empty() {
                    return Ok(resolved);
                }
            }
        }
        successor = predecessor.body().clone();
    }
    Ok(resolved)
}

fn checkpoint<C: Fn() -> bool>(cancelled: &C) -> Result<(), AdmissionError> {
    if cancelled() {
        Err(unavailable(RefusalCode::CancellationInProgress))
    } else {
        Ok(())
    }
}
