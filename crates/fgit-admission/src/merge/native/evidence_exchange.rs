//! Canonical foreign-evidence import policy, verified foreign-evidence
//! admission, and protected-branch tightening enforcement
//! (`frankengit-root-doctrine-x2mv.4.68`, plan §34.8).

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalForgePositionState, DecodeLimits};
use fgit_evidence::{EvidenceArtifact, ReplayCompleteness};
use fgit_exchange::{
    ArtifactAvailability, ArtifactResolver, EquivocationDecision, EquivocationDetector,
    ForeignEvidenceUse, ImportedEvidence,
};
use fgit_forge::event::evidence_exchange::{
    BranchForeignEvidenceRequirement, EvidenceExchangePolicy, EvidenceExchangePolicyCommand,
    EvidenceExchangePolicySnapshot, ForeignEvidenceId, NativeForeignEvidenceEvent,
    apply_policy_event,
};
use fgit_forge::event::workflow_check::{NativeWorkflowCheck, WorkflowCheckId};
use fgit_forge::{
    AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
};
use fgit_reference::effect::RefEffect;
use fgit_types::{AsciiSlug, EvidenceRecordId, GitOid, RefName, RefusalCode};

use super::super::NativeMergeBasis;
use super::{NativeMergeProjection, PreparationFailure, delivery, metadata, storage, unavailable};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, PermittedObjectClosure,
    ProjectionFailure, ValidatedClosure,
};

const MAX_FOREIGN_EVIDENCE_RECORDS: usize = 4096;

/// Resolver used ONLY when re-verifying already-imported canonical bundles at
/// protected-branch admission time or while seeding `EquivocationDetector` from
/// historical imports. Re-verification monotonically caps the effective replay
/// grade by the `recomputed_replay_completeness` recorded at import time, so a
/// previously missing artifact can never be upgraded.
struct StoredReplayArtifactResolver;

impl ArtifactResolver for StoredReplayArtifactResolver {
    fn resolve(&self, _: &EvidenceArtifact) -> ArtifactAvailability {
        ArtifactAvailability::Verified
    }
}

/// Build the deterministic canonical `SealAttempt` for one foreign-evidence policy change.
pub fn policy_proposal(
    context: &AdmissionContext,
    command: &EvidenceExchangePolicyCommand,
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
            AsciiSlug::from_static("evidence-exchange-policy.event-batch-root.v1"),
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

/// Independently verify the sealed foreign-evidence policy request at preparation time.
pub(in crate::merge) fn verify_policy_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (
        AggregateId::EvidenceExchangePolicy,
        ForgeEventPayload::EvidenceExchangePolicyChangedNative(ev),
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
    let command = EvidenceExchangePolicyCommand {
        expected_version,
        policy: ev.policy.clone(),
    };
    let (expected_event, expected_attempt) =
        policy_proposal(context, &command).map_err(|_| RefusalCode::EvidenceInvalid)?;
    if expected_event != *event || expected_attempt != *attempt {
        return Err(RefusalCode::EvidenceInvalid);
    }
    Ok(())
}

/// Admit one canonical `EvidenceExchangePolicyCommand` via `RepositoryAuthorityHead` CAS.
pub async fn admit_evidence_exchange_policy_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &EvidenceExchangePolicyCommand,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    let (event, attempt) = policy_proposal(context, command)?;
    metadata::admit_metadata_async(
        store,
        cx,
        context,
        event,
        attempt,
        limits,
        projection,
        &PolicyValidation,
    )
    .await
}

struct PolicyValidation;

impl<S, P> metadata::MetadataValidation<S, P> for PolicyValidation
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
            AggregateId::EvidenceExchangePolicy,
            ForgeEventPayload::EvidenceExchangePolicyChangedNative(ev),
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
        let previous =
            read_policy_from_forge(store, cx, basis, &resolved.forge, &cancelled).await?;
        apply_policy_event(previous.as_ref(), event).map_err(ProjectionFailure::Refuse)?;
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

/// Build the deterministic canonical `SealAttempt` for importing one verified foreign record.
pub fn foreign_evidence_proposal(
    context: &AdmissionContext,
    record: &NativeForeignEvidenceEvent,
) -> Result<(ForgeEvent, SealAttempt), AdmissionError> {
    if record.actor != context.principal_id {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let event = record.proposed_event().map_err(unavailable)?;
    let root = storage::root(&ForgeEventBatch::of_one(event.clone()))?;
    let request = SemanticRequest::build(
        fgit_authority::RECEIVE_ADMISSION_SCHEMA,
        context.object_format,
        true,
        Vec::new(),
        Vec::new(),
        vec![ScopedEntry::new(
            AsciiSlug::from_static("forge"),
            AsciiSlug::from_static("foreign-evidence.event-batch-root.v1"),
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

/// Independently verify the sealed foreign-evidence import request at preparation time.
pub(in crate::merge) fn verify_foreign_evidence_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (AggregateId::ForeignEvidence(_), ForgeEventPayload::ForeignEvidenceImportedNative(record)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    let (expected_event, expected_attempt) =
        foreign_evidence_proposal(context, record).map_err(|_| RefusalCode::EvidenceInvalid)?;
    if expected_event != *event || expected_attempt != *attempt {
        return Err(RefusalCode::EvidenceInvalid);
    }
    Ok(())
}

/// Admit one verified foreign evidence record through `RepositoryAuthorityHead` CAS,
/// re-verifying the `fgit-exchange` bundle cryptographically against the current
/// canonical `EvidenceExchangePolicy`, the caller's `ArtifactResolver`, and an
/// `EquivocationDetector` populated from canonical history at `basis`.
pub async fn admit_foreign_evidence_async<S, P, R>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    record: &NativeForeignEvidenceEvent,
    resolver: &R,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
    R: ArtifactResolver + Sync,
{
    let (event, attempt) = foreign_evidence_proposal(context, record)?;
    let validation = ForeignEvidenceValidation { resolver };
    metadata::admit_metadata_async(
        store,
        cx,
        context,
        event,
        attempt,
        limits,
        projection,
        &validation,
    )
    .await
}

struct ForeignEvidenceValidation<'a, R> {
    resolver: &'a R,
}

impl<S, P, R> metadata::MetadataValidation<S, P> for ForeignEvidenceValidation<'_, R>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
    R: ArtifactResolver + Sync,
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
            AggregateId::ForeignEvidence(aggregate_id),
            ForgeEventPayload::ForeignEvidenceImportedNative(ev),
        ) = (event.aggregate, &event.payload)
        else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        };
        let cancelled = || projection.merge_checkpoint(cx).is_err();

        let Some(policy_snapshot) =
            read_policy_from_forge(store, cx, basis, &resolved.forge, &cancelled).await?
        else {
            return Err(
                ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
            );
        };
        let import_policy = policy_snapshot
            .policy
            .to_import_policy()
            .map_err(|_| ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid))?;

        let existing =
            list_imported_from_forge(store, cx, basis, &resolved.forge, &cancelled).await?;
        if existing.contains_key(&aggregate_id) {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
        }

        // Seed the bounded equivocation detector from already-committed foreign
        // evidence records so conflicting successors across separate imports fail closed.
        let mut detector = EquivocationDetector::new();
        for prior in existing.values() {
            let prior_bundle = prior.bundle();
            if let Ok(decisions) = prior_bundle.import_with_equivocation_detector(
                &import_policy,
                &StoredReplayArtifactResolver,
                DecodeLimits::DEFAULT,
                &mut detector,
            ) {
                let _ = decisions;
            }
        }

        let bundle = ev.bundle();
        let decisions = bundle
            .import_with_equivocation_detector(
                &import_policy,
                self.resolver,
                DecodeLimits::DEFAULT,
                &mut detector,
            )
            .map_err(|_| ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid))?;

        let mut matched: Option<ImportedEvidence> = None;
        for decision in decisions {
            match decision {
                EquivocationDecision::Accepted(imported) => {
                    if imported.record().id() == ev.evidence_id {
                        matched = Some(imported);
                    }
                }
                EquivocationDecision::Duplicate(imported) => {
                    if imported.record().id() == ev.evidence_id {
                        return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
                    }
                }
                EquivocationDecision::Conflict(_) => {
                    return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
                }
            }
        }
        let Some(imported) = matched else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        };
        let body = imported.record().body();
        if imported.origin().trust_domain() != &ev.trust_domain
            || imported.origin().signer() != &ev.origin_signer
            || body.claim_id().as_str() != ev.claim_id
            || body.claim_scope().as_str() != ev.claim_scope
            || body.claim_rank() != ev.claim_rank
            || body.evidence_rank() != ev.evidence_rank
            || imported.replay_completeness() != ev.recomputed_replay_completeness
            || body.context().supersedes() != ev.supersedes
        {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        }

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

/// Read the repository's current canonical `EvidenceExchangePolicySnapshot` at `basis`.
pub async fn read_policy_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Option<EvidenceExchangePolicySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    read_policy_from_forge(store, cx, basis, &state.forge, cancelled).await
}

/// List every canonically imported foreign evidence record at `basis`, deterministically
/// ordered by `ForeignEvidenceId`.
pub async fn list_imported_evidence_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Vec<NativeForeignEvidenceEvent>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    let records = list_imported_from_forge(store, cx, basis, &state.forge, cancelled).await?;
    Ok(records.into_values().collect())
}

/// Find a canonical branch workflow check observation at `basis` matching
/// `(source_ref, source_commit, job)`.
pub async fn find_branch_workflow_check_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    source_ref: &RefName,
    source_commit: GitOid,
    job: &str,
    cancelled: &C,
) -> Result<Option<NativeWorkflowCheck>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    let mut matched = None;
    for entry in state.forge.entries() {
        checkpoint(cancelled)?;
        let label = entry.stream();
        let Some(check_id) = WorkflowCheckId::from_label(label.as_str()) else {
            continue;
        };
        if let Some(obs) =
            super::workflow_checks::read_at(store, cx, basis, check_id, cancelled).await?
            && obs.record.source_ref == *source_ref
            && obs.record.source_commit == source_commit
            && obs.record.job == job
        {
            matched = Some(obs);
        }
    }
    Ok(matched)
}

pub(super) async fn read_policy_from_forge_in<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &fgit_codec::CanonicalForgePositionState,
    cancelled: &C,
) -> Result<Option<EvidenceExchangePolicySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    read_policy_from_forge(store, cx, basis, forge, cancelled).await
}

pub(super) async fn verify_direct_refs_with_policy_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &fgit_codec::CanonicalForgePositionState,
    policy_snapshot: Option<&EvidenceExchangePolicySnapshot>,
    effects: &BTreeMap<RefName, RefEffect>,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if effects.is_empty() {
        return Ok(());
    }
    let Some(policy_snapshot) = policy_snapshot else {
        return Ok(());
    };
    let mut required_for_tx: Vec<&BranchForeignEvidenceRequirement> = Vec::new();
    for (name, effect) in effects {
        let reqs = policy_snapshot.policy.requirements_for_branch(name);
        if reqs.is_empty() {
            continue;
        }
        // Deleting a branch that carries foreign-evidence tightening rules is refused.
        if !matches!(effect, RefEffect::Set(_)) {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ));
        }
        required_for_tx.extend(reqs);
    }
    if required_for_tx.is_empty() {
        return Ok(());
    }
    verify_requirements_from_forge(
        store,
        cx,
        basis,
        forge,
        &policy_snapshot.policy,
        &required_for_tx,
        cancelled,
    )
    .await
}

/// Enforce all configured foreign-evidence tightening requirements for one target
/// branch (used by PR merge and merge-queue landing admission).
pub(super) async fn verify_branch_foreign_evidence_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    branch: &RefName,
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let state = delivery::read_roots_in(store, cx, basis, cancelled)
        .await
        .map_err(super::protection::infrastructure)?;
    let Some(policy_snapshot) = read_policy_from_forge(store, cx, basis, &state.forge, cancelled)
        .await
        .map_err(super::protection::infrastructure)?
    else {
        return Ok(());
    };
    let reqs = policy_snapshot.policy.requirements_for_branch(branch);
    if reqs.is_empty() {
        return Ok(());
    }
    verify_requirements_from_forge(
        store,
        cx,
        basis,
        &state.forge,
        &policy_snapshot.policy,
        &reqs,
        cancelled,
    )
    .await
}

/// Evaluate which foreign-evidence branch tightening requirements are satisfied
/// by the current canonical imported records under `policy`.
///
/// Re-verifies every imported bundle cryptographically against `policy` (so
/// revoking a foreign origin key epoch immediately invalidates old imports),
/// runs `EquivocationDetector` across all imported records, and requires BOTH
/// `ImportedEvidence::local_use(&import_policy, req.to_foreign_tightening_requirement()) == MaySatisfy`
/// AND monotonic preservation of `recomputed_replay_completeness`.
#[must_use]
pub fn evaluate_satisfied_requirements(
    policy: &EvidenceExchangePolicy,
    imported_records: &[NativeForeignEvidenceEvent],
) -> BTreeSet<usize> {
    let Ok(import_policy) = policy.to_import_policy() else {
        return BTreeSet::new();
    };
    let mut detector = EquivocationDetector::new();
    let mut verified: Vec<(ImportedEvidence, ReplayCompleteness)> = Vec::new();
    let mut conflicted_slots: BTreeSet<(String, String, EvidenceRecordId)> = BTreeSet::new();

    for ev in imported_records {
        let bundle = ev.bundle();
        let Ok(decisions) = bundle.import_with_equivocation_detector(
            &import_policy,
            &StoredReplayArtifactResolver,
            DecodeLimits::DEFAULT,
            &mut detector,
        ) else {
            continue;
        };
        for decision in decisions {
            match decision {
                EquivocationDecision::Accepted(imported)
                | EquivocationDecision::Duplicate(imported) => {
                    if imported.record().id() == ev.evidence_id {
                        verified.push((imported, ev.recomputed_replay_completeness));
                    }
                }
                EquivocationDecision::Conflict(conflict) => {
                    conflicted_slots.insert((
                        conflict.origin().trust_domain().as_str().to_owned(),
                        conflict.origin().signer().as_str().to_owned(),
                        conflict.superseded(),
                    ));
                }
            }
        }
    }

    let mut satisfied = BTreeSet::new();
    for (idx, req) in policy.branch_requirements.iter().enumerate() {
        let foreign_req = req.to_foreign_tightening_requirement();
        let ok = verified.iter().any(|(imported, stored_replay)| {
            if let Some(superseded) = imported.record().body().context().supersedes()
                && conflicted_slots.contains(&(
                    imported.origin().trust_domain().as_str().to_owned(),
                    imported.origin().signer().as_str().to_owned(),
                    superseded,
                ))
            {
                return false;
            }
            let body = imported.record().body();
            imported.origin().trust_domain() == &req.trust_domain
                && imported.origin().signer() == &req.origin_signer
                && body.claim_id().as_str() == req.claim_id
                && body.claim_scope().as_str() == req.claim_scope
                && imported.local_use(&import_policy, foreign_req) == ForeignEvidenceUse::MaySatisfy
                && replay_at_least(*stored_replay, req.min_replay_completeness)
                && policy.permitted_replay_grades.contains(stored_replay)
        });
        if ok {
            satisfied.insert(idx);
        }
    }
    satisfied
}

async fn verify_requirements_from_forge<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    policy: &EvidenceExchangePolicy,
    requirements: &[&BranchForeignEvidenceRequirement],
    cancelled: &C,
) -> Result<(), ProjectionFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let imported_map = list_imported_from_forge(store, cx, basis, forge, cancelled)
        .await
        .map_err(super::protection::infrastructure)?;
    let imported_vec: Vec<NativeForeignEvidenceEvent> = imported_map.into_values().collect();
    let satisfied = evaluate_satisfied_requirements(policy, &imported_vec);
    for req in requirements {
        let Some(index) = policy
            .branch_requirements
            .iter()
            .position(|candidate| candidate == *req)
        else {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ));
        };
        if !satisfied.contains(&index) {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ));
        }
    }
    Ok(())
}

async fn read_policy_from_forge<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    cancelled: &C,
) -> Result<Option<EvidenceExchangePolicySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let expected_label = storage::aggregate_label(AggregateId::EvidenceExchangePolicy)?;
    let Some(frontier) = forge
        .entries()
        .iter()
        .find(|entry| entry.stream() == expected_label)
    else {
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
    let selected = batch
        .events
        .iter()
        .rev()
        .find(|event| event.aggregate == AggregateId::EvidenceExchangePolicy)
        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
    let ForgeEventPayload::EvidenceExchangePolicyChangedNative(ev) = &selected.payload else {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    };
    if selected.version.get() != frontier.successor_position() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    ev.policy
        .validate()
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    Ok(Some(EvidenceExchangePolicySnapshot {
        version: selected.version,
        updated_by: ev.actor,
        policy: ev.policy.clone(),
    }))
}

async fn list_imported_from_forge<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    cancelled: &C,
) -> Result<BTreeMap<ForeignEvidenceId, NativeForeignEvidenceEvent>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let repository = basis.body().repository_id;
    let mut records = BTreeMap::new();
    for entry in forge.entries() {
        checkpoint(cancelled)?;
        let label = entry.stream();
        if !label.as_str().starts_with("fev/") {
            continue;
        }
        let id = ForeignEvidenceId::from_label(label.as_str())
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if storage::aggregate_label(AggregateId::ForeignEvidence(id))? != label {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        if entry.successor_position() != 1 {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        if records.len() >= MAX_FOREIGN_EVIDENCE_RECORDS {
            return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
        }
        let batch = storage::read_events(store, cx, repository, entry.event_batch_root()).await?;
        delivery::validate_position_batch(entry, &batch)?;
        let selected = batch
            .events
            .iter()
            .rev()
            .find(|event| event.aggregate == AggregateId::ForeignEvidence(id))
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        let ForgeEventPayload::ForeignEvidenceImportedNative(ev) = &selected.payload else {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        };
        if selected.version != AggregateVersion::FIRST || ev.aggregate_id() != id {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        ev.validate()
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        records.insert(id, ev.clone());
    }
    Ok(records)
}

const fn replay_at_least(actual: ReplayCompleteness, required: ReplayCompleteness) -> bool {
    replay_strength(actual) >= replay_strength(required)
}

const fn replay_strength(grade: ReplayCompleteness) -> u8 {
    match grade {
        ReplayCompleteness::Replayable => 3,
        ReplayCompleteness::Structural => 2,
        ReplayCompleteness::VerifiableIfSupplied => 1,
        ReplayCompleteness::AuditOnly => 0,
    }
}

fn checkpoint<C>(cancelled: &C) -> Result<(), AdmissionError>
where
    C: Fn() -> bool + Sync,
{
    if cancelled() {
        Err(unavailable(RefusalCode::CancellationInProgress))
    } else {
        Ok(())
    }
}
