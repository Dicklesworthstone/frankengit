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
use fgit_evidence::{EvidenceArtifact, EvidenceSubject, ReplayCompleteness};
use fgit_exchange::{
    ArtifactAvailability, ArtifactResolver, EquivocationDecision, EquivocationDetector,
    ForeignEvidenceUse, ImportedEvidence,
};
use fgit_forge::event::evidence_exchange::{
    BranchForeignEvidenceRequirement, EvidenceExchangePolicy, EvidenceExchangePolicyCommand,
    EvidenceExchangePolicySnapshot, ForeignEvidenceId, ForeignEvidenceRuleKind,
    NativeForeignEvidenceEvent, apply_policy_event,
};
use fgit_forge::event::workflow_check::{NativeWorkflowCheck, WorkflowCheckId};
use fgit_forge::{
    AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
};
use fgit_reference::effect::RefEffect;
use fgit_types::{
    AsciiSlug, EvidenceRecordId, GitHashAlgorithm, GitOid, RefName, RefusalCode,
    RepositoryIncarnationId,
};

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
            || body.subject() != ev.subject
        {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        }
        if ev.subject.is_some() && ev.imported_at_unix == 0 {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        }
        let max_rank = policy_snapshot
            .policy
            .max_rank_for(&ev.trust_domain, &ev.origin_signer);
        if ev.supersedes.is_none() && !max_rank.justifies(body.claim_rank()) {
            return Err(
                ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
            );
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

/// Read the complete canonical `EvidenceExchangePolicy` revision history
/// (`version 1..=frontier`) with each revision's authenticated author
/// (`frankengit-evidence-bound-to-commit-8d3np` AC 6).
pub async fn read_policy_history_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Vec<EvidenceExchangePolicySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    let expected_label = storage::aggregate_label(AggregateId::EvidenceExchangePolicy)?;
    let Some(frontier) = state.forge.entry(expected_label).cloned() else {
        return Ok(Vec::new());
    };
    let selected = BTreeMap::from([(AggregateId::EvidenceExchangePolicy, frontier)]);
    let mut by_version = BTreeMap::<AggregateVersion, EvidenceExchangePolicySnapshot>::new();
    let mut visitor = |event: &ForgeEvent, _bytes: usize| -> Result<(), AdmissionError> {
        let ForgeEventPayload::EvidenceExchangePolicyChangedNative(ev) = &event.payload else {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        };
        ev.policy
            .validate()
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        by_version.insert(
            event.version,
            EvidenceExchangePolicySnapshot {
                version: event.version,
                updated_by: ev.actor,
                policy: ev.policy.clone(),
            },
        );
        Ok(())
    };
    super::event_history::visit_selected_at(
        store,
        cx,
        basis,
        &state.forge,
        &state.outbox,
        &selected,
        super::event_history::HistoryReadLimits::DEFAULT,
        &mut visitor,
        cancelled,
    )
    .await?;
    Ok(by_version.into_values().collect())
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

/// Exact candidate commit being published at admission time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidateEvaluationTarget {
    pub repository_incarnation: RepositoryIncarnationId,
    pub object_format: GitHashAlgorithm,
    pub commit_id: GitOid,
    pub tree_id: Option<GitOid>,
}

/// Authority-owned evaluation context for foreign-evidence rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignEvidenceEvaluationContext {
    /// Exact candidate commit being published (required to satisfy any
    /// [`ForeignEvidenceRuleKind::Candidate`] rule).
    pub candidate: Option<CandidateEvaluationTarget>,
    /// Authority wall-clock UNIX timestamp in seconds.
    pub now_unix: u64,
}

/// Machine-readable reason why an imported foreign evidence record cannot
/// currently satisfy branch foreign-evidence rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordIneligibilityReason {
    /// Legacy v1.0 record without a typed [`EvidenceSubject`].
    MissingTypedSubject,
    /// Record failed re-verification under current trust policy (e.g., revoked/untrusted origin).
    BundleVerificationFailed,
    /// Origin equivocated on the same `supersedes` predecessor.
    EquivocationConflict,
    /// A newer cryptographically valid record from the same origin supersedes this record.
    Superseded,
    /// Record's claimed rank exceeds the administrator-configured signer ceiling.
    ExceedsSignerMaxRank,
    /// Record's recomputed replay completeness is not permitted by local policy.
    ReplayGradeNotPermitted,
    /// Record exceeded the policy's authority-clock maximum age.
    Expired,
}

impl RecordIneligibilityReason {
    /// Stable machine-readable token emitted by `fg evidence list`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingTypedSubject => "missing_typed_subject",
            Self::BundleVerificationFailed => "bundle_verification_failed",
            Self::EquivocationConflict => "equivocation_conflict",
            Self::Superseded => "superseded",
            Self::ExceedsSignerMaxRank => "exceeds_signer_max_rank",
            Self::ReplayGradeNotPermitted => "replay_grade_not_permitted",
            Self::Expired => "expired",
        }
    }
}

/// Current authority wall-clock time in UNIX seconds (fails closed to `0` if unavailable).
#[must_use]
pub fn current_authority_unix_seconds() -> u64 {
    crate::evidence::current_policy_instant().map_or(0, fgit_policy::PolicyInstant::seconds)
}

const fn within_age_bound(imported_at_unix: u64, now_unix: u64, max_age_secs: u64) -> bool {
    if imported_at_unix == 0 || now_unix < imported_at_unix {
        return false;
    }
    now_unix - imported_at_unix <= max_age_secs
}

struct VerifiedRecordEntry<'a> {
    imported: ImportedEvidence,
    stored_replay: ReplayCompleteness,
    event: &'a NativeForeignEvidenceEvent,
}

struct ReverifiedPool<'a> {
    verified: Vec<VerifiedRecordEntry<'a>>,
    conflicted_slots: BTreeSet<(String, String, EvidenceRecordId)>,
    superseded_records: BTreeSet<(String, String, EvidenceRecordId)>,
}

fn reverify_imported_pool<'a>(
    policy: &EvidenceExchangePolicy,
    imported_records: &'a [NativeForeignEvidenceEvent],
) -> Option<(fgit_exchange::ImportPolicy, ReverifiedPool<'a>)> {
    let import_policy = policy.to_import_policy().ok()?;
    let mut detector = EquivocationDetector::new();
    let mut verified: Vec<VerifiedRecordEntry<'a>> = Vec::new();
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
                    if imported.record().id() == ev.evidence_id
                        && imported.record().body().subject() == ev.subject
                    {
                        verified.push(VerifiedRecordEntry {
                            imported,
                            stored_replay: ev.recomputed_replay_completeness,
                            event: ev,
                        });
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

    // Deliverable 5 & AC 10: ANY cryptographically verified superseding record
    // from the same trusted origin invalidates its predecessor in every
    // evaluation — even when the superseding record is weaker (lower claim rank
    // or lower replay grade) or conflicts with another successor.
    let mut superseded_records: BTreeSet<(String, String, EvidenceRecordId)> = BTreeSet::new();
    for entry in &verified {
        if let Some(superseded) = entry.imported.record().body().context().supersedes() {
            superseded_records.insert((
                entry.imported.origin().trust_domain().as_str().to_owned(),
                entry.imported.origin().signer().as_str().to_owned(),
                superseded,
            ));
        }
    }
    for slot in &conflicted_slots {
        superseded_records.insert(slot.clone());
    }

    Some((
        import_policy,
        ReverifiedPool {
            verified,
            conflicted_slots,
            superseded_records,
        },
    ))
}

fn subject_matches_rule(
    subject: EvidenceSubject,
    kind: ForeignEvidenceRuleKind,
    candidate: Option<CandidateEvaluationTarget>,
) -> bool {
    match kind {
        ForeignEvidenceRuleKind::Candidate { allow_same_tree } => {
            let Some(target) = candidate else {
                return false;
            };
            if subject.repository_incarnation() != target.repository_incarnation
                || subject.object_format() != target.object_format
            {
                return false;
            }
            if subject.commit_id() == target.commit_id {
                return true;
            }
            allow_same_tree && target.tree_id.is_some() && subject.tree_id() == target.tree_id
        }
        ForeignEvidenceRuleKind::Dependency {
            repository_incarnation,
            object_format,
            commit_id,
        } => {
            subject.repository_incarnation() == repository_incarnation
                && subject.object_format() == object_format
                && subject.commit_id() == commit_id
        }
    }
}

/// Inspect per-record general eligibility against `policy` at `now_unix`
/// (used by `fg evidence list` to explain why legacy/superseded/expired/capped
/// records cannot satisfy rules).
#[must_use]
pub fn inspect_record_eligibility(
    policy: Option<&EvidenceExchangePolicy>,
    imported_records: &[NativeForeignEvidenceEvent],
    now_unix: u64,
) -> BTreeMap<EvidenceRecordId, Result<(), RecordIneligibilityReason>> {
    let mut out = BTreeMap::new();
    let Some(policy) = policy else {
        for ev in imported_records {
            let status = if ev.subject.is_none() {
                Err(RecordIneligibilityReason::MissingTypedSubject)
            } else {
                Ok(())
            };
            out.insert(ev.evidence_id, status);
        }
        return out;
    };
    let Some((_, pool)) = reverify_imported_pool(policy, imported_records) else {
        for ev in imported_records {
            out.insert(
                ev.evidence_id,
                Err(RecordIneligibilityReason::BundleVerificationFailed),
            );
        }
        return out;
    };
    let mut verified_by_id = BTreeMap::new();
    for entry in &pool.verified {
        verified_by_id.insert(entry.event.evidence_id, entry);
    }

    for ev in imported_records {
        if ev.subject.is_none() {
            out.insert(
                ev.evidence_id,
                Err(RecordIneligibilityReason::MissingTypedSubject),
            );
            continue;
        }
        let Some(entry) = verified_by_id.get(&ev.evidence_id) else {
            out.insert(
                ev.evidence_id,
                Err(RecordIneligibilityReason::BundleVerificationFailed),
            );
            continue;
        };
        let origin_td = entry.imported.origin().trust_domain().as_str().to_owned();
        let origin_signer = entry.imported.origin().signer().as_str().to_owned();
        let body = entry.imported.record().body();
        if let Some(superseded) = body.context().supersedes()
            && pool.conflicted_slots.contains(&(
                origin_td.clone(),
                origin_signer.clone(),
                superseded,
            ))
        {
            out.insert(
                ev.evidence_id,
                Err(RecordIneligibilityReason::EquivocationConflict),
            );
            continue;
        }
        if pool.superseded_records.contains(&(
            origin_td,
            origin_signer,
            entry.imported.record().id(),
        )) {
            out.insert(ev.evidence_id, Err(RecordIneligibilityReason::Superseded));
            continue;
        }
        let signer_max = policy.max_rank_for(
            entry.imported.origin().trust_domain(),
            entry.imported.origin().signer(),
        );
        if !signer_max.justifies(body.claim_rank()) {
            out.insert(
                ev.evidence_id,
                Err(RecordIneligibilityReason::ExceedsSignerMaxRank),
            );
            continue;
        }
        if !policy
            .permitted_replay_grades
            .contains(&entry.stored_replay)
        {
            out.insert(
                ev.evidence_id,
                Err(RecordIneligibilityReason::ReplayGradeNotPermitted),
            );
            continue;
        }
        if let Some(max_age) = policy.max_age_secs
            && !within_age_bound(ev.imported_at_unix, now_unix, max_age)
        {
            out.insert(ev.evidence_id, Err(RecordIneligibilityReason::Expired));
            continue;
        }
        out.insert(ev.evidence_id, Ok(()));
    }
    out
}

pub(super) async fn verify_direct_refs_with_policy_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &fgit_codec::CanonicalForgePositionState,
    policy_snapshot: Option<&EvidenceExchangePolicySnapshot>,
    effects: &BTreeMap<RefName, RefEffect>,
    commit_trees: Option<&BTreeMap<GitOid, GitOid>>,
    evaluated_at_unix: u64,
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
    let mut branch_checks: Vec<(GitOid, Vec<&BranchForeignEvidenceRequirement>)> = Vec::new();
    for (name, effect) in effects {
        let reqs = policy_snapshot.policy.requirements_for_branch(name);
        if reqs.is_empty() {
            continue;
        }
        // Deleting a branch that carries foreign-evidence tightening rules is refused.
        let RefEffect::Set(commit_id) = effect else {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::ProtectedRefTransitionDenied,
            ));
        };
        branch_checks.push((*commit_id, reqs));
    }
    if branch_checks.is_empty() {
        return Ok(());
    }
    let config = fgit_authority::read_repository_incarnation_configuration_async(
        store,
        cx,
        &basis.body().configuration_root,
    )
    .await
    .map_err(|err| super::protection::infrastructure(AdmissionError::from(err)))?;
    let imported_map = list_imported_from_forge(store, cx, basis, forge, cancelled)
        .await
        .map_err(super::protection::infrastructure)?;
    let imported_vec: Vec<NativeForeignEvidenceEvent> = imported_map.into_values().collect();
    for (commit_id, reqs) in branch_checks {
        let tree_id = commit_trees.and_then(|trees| trees.get(&commit_id).copied());
        let eval_ctx = ForeignEvidenceEvaluationContext {
            candidate: Some(CandidateEvaluationTarget {
                repository_incarnation: config.repository_incarnation_id,
                object_format: config.object_format,
                commit_id,
                tree_id,
            }),
            now_unix: evaluated_at_unix,
        };
        let satisfied =
            evaluate_satisfied_requirements_in(&policy_snapshot.policy, &imported_vec, eval_ctx);
        for req in reqs {
            let Some(index) = policy_snapshot
                .policy
                .branch_requirements
                .iter()
                .position(|candidate| candidate == req)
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
    }
    Ok(())
}

/// Enforce all configured foreign-evidence tightening requirements for one target
/// branch and exact merge candidate (used by PR merge and merge-queue landing
/// admission, re-evaluated at every attempted basis).
pub(super) async fn verify_branch_foreign_evidence_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    branch: &RefName,
    candidate_commit: GitOid,
    candidate_tree: Option<GitOid>,
    evaluated_at_unix: u64,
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
    let config = fgit_authority::read_repository_incarnation_configuration_async(
        store,
        cx,
        &basis.body().configuration_root,
    )
    .await
    .map_err(|err| super::protection::infrastructure(AdmissionError::from(err)))?;
    let eval_ctx = ForeignEvidenceEvaluationContext {
        candidate: Some(CandidateEvaluationTarget {
            repository_incarnation: config.repository_incarnation_id,
            object_format: config.object_format,
            commit_id: candidate_commit,
            tree_id: candidate_tree,
        }),
        now_unix: evaluated_at_unix,
    };
    verify_requirements_from_forge(
        store,
        cx,
        basis,
        &state.forge,
        &policy_snapshot.policy,
        &reqs,
        eval_ctx,
        cancelled,
    )
    .await
}

/// Evaluate which foreign-evidence branch tightening requirements are satisfied
/// by the current canonical imported records under `policy` and `context`.
///
/// Re-verifies every imported bundle cryptographically against `policy` (so
/// revoking a foreign origin key epoch immediately invalidates old imports),
/// applies supersession (so a weaker superseding record invalidates its
/// predecessor), enforces per-signer claim-rank ceilings, authority-clock age
/// limits, typed subject binding (`Candidate` vs `Dependency`), and rejects
/// legacy v1.0 records that lack a typed [`EvidenceSubject`].
#[must_use]
pub fn evaluate_satisfied_requirements_in(
    policy: &EvidenceExchangePolicy,
    imported_records: &[NativeForeignEvidenceEvent],
    context: ForeignEvidenceEvaluationContext,
) -> BTreeSet<usize> {
    let Some((import_policy, pool)) = reverify_imported_pool(policy, imported_records) else {
        return BTreeSet::new();
    };

    let mut satisfied = BTreeSet::new();
    for (idx, req) in policy.branch_requirements.iter().enumerate() {
        let foreign_req = req.to_foreign_tightening_requirement();
        let signer_max = policy.max_rank_for(&req.trust_domain, &req.origin_signer);
        let effective_max_age = policy.effective_max_age_secs(req);
        let ok = pool.verified.iter().any(|entry| {
            let body = entry.imported.record().body();
            let Some(subject) = body.subject() else {
                return false;
            };
            let origin_td = entry.imported.origin().trust_domain().as_str().to_owned();
            let origin_signer = entry.imported.origin().signer().as_str().to_owned();
            if let Some(superseded) = body.context().supersedes()
                && pool.conflicted_slots.contains(&(
                    origin_td.clone(),
                    origin_signer.clone(),
                    superseded,
                ))
            {
                return false;
            }
            if pool.superseded_records.contains(&(
                origin_td,
                origin_signer,
                entry.imported.record().id(),
            )) {
                return false;
            }
            if let Some(max_age) = effective_max_age
                && !within_age_bound(entry.event.imported_at_unix, context.now_unix, max_age)
            {
                return false;
            }
            entry.imported.origin().trust_domain() == &req.trust_domain
                && entry.imported.origin().signer() == &req.origin_signer
                && body.claim_id().as_str() == req.claim_id
                && body.claim_scope().as_str() == req.claim_scope
                && signer_max.justifies(body.claim_rank())
                && entry.imported.local_use(&import_policy, foreign_req)
                    == ForeignEvidenceUse::MaySatisfy
                && replay_at_least(entry.stored_replay, req.min_replay_completeness)
                && policy
                    .permitted_replay_grades
                    .contains(&entry.stored_replay)
                && subject_matches_rule(subject, req.kind, context.candidate)
        });
        if ok {
            satisfied.insert(idx);
        }
    }
    satisfied
}

/// Evaluate non-candidate (dependency) requirements against the current
/// authority clock. Candidate rules require an explicit
/// [`CandidateEvaluationTarget`] via [`evaluate_satisfied_requirements_in`] and
/// are never satisfied without one.
#[must_use]
pub fn evaluate_satisfied_requirements(
    policy: &EvidenceExchangePolicy,
    imported_records: &[NativeForeignEvidenceEvent],
) -> BTreeSet<usize> {
    evaluate_satisfied_requirements_in(
        policy,
        imported_records,
        ForeignEvidenceEvaluationContext {
            candidate: None,
            now_unix: current_authority_unix_seconds(),
        },
    )
}

async fn verify_requirements_from_forge<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    policy: &EvidenceExchangePolicy,
    requirements: &[&BranchForeignEvidenceRequirement],
    context: ForeignEvidenceEvaluationContext,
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
    let satisfied = evaluate_satisfied_requirements_in(policy, &imported_vec, context);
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

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_claim::ClaimRank;
    use fgit_crypto::{
        Digest, DigestAlgorithm, DigestBytes, Identity, KeyEpoch, KeyLifecycle, KeyScope,
        RootSecret, SecretKey, sha256_digest,
    };
    use fgit_evidence::{EvidenceContext, EvidenceRecord, EvidenceRecordBody, EvidenceText};
    use fgit_exchange::{
        EvidenceExchangeBundle, OriginDescriptor, OriginSigner, OriginSigningKey, TrustDomain,
    };
    use fgit_forge::event::evidence_exchange::SignerMaxRank;
    use fgit_types::{GitOidSha1, PrincipalId};

    fn make_origin(
        seed: u8,
        domain: &str,
        signer: &str,
    ) -> (SecretKey<Identity>, OriginDescriptor) {
        let root = RootSecret::from_bytes([seed; 32]);
        let key = SecretKey::<Identity>::derive(
            &root,
            KeyEpoch::FIRST,
            KeyScope::tenant(b"admission-evex-test"),
        );
        let desc = OriginDescriptor::new(
            TrustDomain::parse(domain).unwrap(),
            OriginSigner::parse(signer).unwrap(),
            vec![OriginSigningKey::new(
                key.id().epoch(),
                KeyLifecycle::Active,
                *key.id().commitment(),
                key.verifying_key(),
            )],
        )
        .unwrap();
        (key, desc)
    }

    struct TestRecordSpec<'a> {
        claim_id: &'a str,
        claim_scope: &'a str,
        claim_rank: ClaimRank,
        replay: ReplayCompleteness,
        source_input: &'a str,
        exact_window: &'a str,
        supersedes: Option<EvidenceRecordId>,
        subject: Option<EvidenceSubject>,
        imported_at_unix: u64,
    }

    fn make_event(
        key: &SecretKey<Identity>,
        origin: &OriginDescriptor,
        spec: TestRecordSpec<'_>,
    ) -> (EvidenceRecordId, NativeForeignEvidenceEvent) {
        let artifact = EvidenceArtifact::new(
            EvidenceText::parse("artifact_location", "artifact:test.bin").unwrap(),
            Digest::new(
                DigestAlgorithm::Sha256.id(),
                DigestBytes::try_new(&sha256_digest(b"artifact-bytes")).unwrap(),
            ),
        );
        let context = EvidenceContext::new(
            vec![EvidenceText::parse("source_input", spec.source_input).unwrap()],
            EvidenceText::parse("implementation", "ext-ci@1").unwrap(),
            EvidenceText::parse("toolchain", "rust-test").unwrap(),
            EvidenceText::parse("selection_strata", "unit").unwrap(),
            EvidenceText::parse("exact_window", spec.exact_window).unwrap(),
            EvidenceText::parse("policy_regime", "strict").unwrap(),
            vec![EvidenceText::parse("assumption", "bounded").unwrap()],
            EvidenceText::parse("verifier_class", "external-ci").unwrap(),
            vec![artifact],
            EvidenceText::parse("deterministic_fallback", "fail-closed").unwrap(),
            spec.replay,
            spec.supersedes,
        )
        .unwrap();
        let body = match spec.subject {
            Some(subj) => EvidenceRecordBody::new_with_subject(
                EvidenceText::parse("claim_id", spec.claim_id).unwrap(),
                EvidenceText::parse("claim_scope", spec.claim_scope).unwrap(),
                spec.claim_rank,
                spec.claim_rank,
                context,
                subj,
            )
            .unwrap(),
            None => EvidenceRecordBody::new(
                EvidenceText::parse("claim_id", spec.claim_id).unwrap(),
                EvidenceText::parse("claim_scope", spec.claim_scope).unwrap(),
                spec.claim_rank,
                spec.claim_rank,
                context,
            )
            .unwrap(),
        };
        let record = EvidenceRecord::new(body).unwrap();
        let bundle =
            EvidenceExchangeBundle::export(origin.clone(), vec![record.clone()], key).unwrap();
        let ev = NativeForeignEvidenceEvent {
            actor: PrincipalId::from_bytes([0x11; 16]),
            evidence_id: record.id(),
            trust_domain: origin.trust_domain().clone(),
            origin_signer: origin.signer().clone(),
            claim_id: spec.claim_id.to_owned(),
            claim_scope: spec.claim_scope.to_owned(),
            claim_rank: spec.claim_rank,
            evidence_rank: spec.claim_rank,
            recomputed_replay_completeness: spec.replay,
            supersedes: spec.supersedes,
            bundle_frame: bundle.frame().to_vec(),
            signature: *bundle.signature(),
            verified_artifact_count: 1,
            verified_bytes: bundle.frame().len() as u64,
            subject: spec.subject,
            imported_at_unix: spec.imported_at_unix,
        };
        (record.id(), ev)
    }

    #[test]
    fn candidate_dependency_expiry_signer_cap_legacy_and_weaker_supersession() {
        let (key, origin) = make_origin(0x41, "ci.example", "runner");
        let inc_a = RepositoryIncarnationId::from_bytes([0x10; 16]);
        let inc_b = RepositoryIncarnationId::from_bytes([0x20; 16]);
        let commit_old = GitOid::Sha1(GitOidSha1::from_bytes([0x01; 20]));
        let commit_new = GitOid::Sha1(GitOidSha1::from_bytes([0x02; 20]));
        let commit_squash = GitOid::Sha1(GitOidSha1::from_bytes([0x03; 20]));
        let tree_new = GitOid::Sha1(GitOidSha1::from_bytes([0xaa; 20]));
        let tree_other = GitOid::Sha1(GitOidSha1::from_bytes([0xbb; 20]));

        let base_req = |kind: ForeignEvidenceRuleKind| BranchForeignEvidenceRequirement {
            branch: RefName::try_new(b"refs/heads/main").unwrap(),
            trust_domain: origin.trust_domain().clone(),
            origin_signer: origin.signer().clone(),
            claim_id: "ci/tests".into(),
            claim_scope: "branch/main".into(),
            min_claim_rank: ClaimRank::Statistical,
            min_replay_completeness: ReplayCompleteness::Replayable,
            kind,
            max_age_secs: Some(60),
        };
        let make_policy =
            |kind: ForeignEvidenceRuleKind, max_rank: ClaimRank| EvidenceExchangePolicy {
                trusted_origins: vec![origin.clone()],
                permitted_replay_grades: vec![ReplayCompleteness::Replayable],
                branch_requirements: vec![base_req(kind)],
                signer_max_ranks: vec![SignerMaxRank {
                    trust_domain: origin.trust_domain().clone(),
                    origin_signer: origin.signer().clone(),
                    max_claim_rank: max_rank,
                }],
                max_age_secs: None,
            };

        let target_new = CandidateEvaluationTarget {
            repository_incarnation: inc_a,
            object_format: GitHashAlgorithm::Sha1,
            commit_id: commit_new,
            tree_id: Some(tree_new),
        };
        let ctx_ok = ForeignEvidenceEvaluationContext {
            candidate: Some(target_new),
            now_unix: 1030,
        };

        // 1. Legacy v1 record without typed subject NEVER satisfies and reports MissingTypedSubject.
        let src_new = format!("git:{commit_new}");
        let (legacy_id, legacy_ev) = make_event(
            &key,
            &origin,
            TestRecordSpec {
                claim_id: "ci/tests",
                claim_scope: "branch/main",
                claim_rank: ClaimRank::Statistical,
                replay: ReplayCompleteness::Replayable,
                source_input: &src_new,
                exact_window: "ts:1000",
                supersedes: None,
                subject: None,
                imported_at_unix: 1000,
            },
        );
        let strict_policy = make_policy(
            ForeignEvidenceRuleKind::Candidate {
                allow_same_tree: false,
            },
            ClaimRank::Statistical,
        );
        assert!(
            evaluate_satisfied_requirements_in(&strict_policy, &[legacy_ev.clone()], ctx_ok)
                .is_empty()
        );
        assert_eq!(
            inspect_record_eligibility(Some(&strict_policy), &[legacy_ev], 1030).get(&legacy_id),
            Some(&Err(RecordIneligibilityReason::MissingTypedSubject))
        );

        // 2. Old parent commit and wrong repository incarnation both refuse; exact commit succeeds.
        let (_, old_commit_ev) = make_event(
            &key,
            &origin,
            TestRecordSpec {
                claim_id: "ci/tests",
                claim_scope: "branch/main",
                claim_rank: ClaimRank::Statistical,
                replay: ReplayCompleteness::Replayable,
                source_input: "src:old",
                exact_window: "w:1",
                supersedes: None,
                subject: Some(
                    EvidenceSubject::new(
                        inc_a,
                        GitHashAlgorithm::Sha1,
                        commit_old,
                        Some(tree_other),
                    )
                    .unwrap(),
                ),
                imported_at_unix: 1000,
            },
        );
        let (_, wrong_repo_ev) = make_event(
            &key,
            &origin,
            TestRecordSpec {
                claim_id: "ci/tests",
                claim_scope: "branch/main",
                claim_rank: ClaimRank::Statistical,
                replay: ReplayCompleteness::Replayable,
                source_input: "src:wrong-repo",
                exact_window: "w:1",
                supersedes: None,
                subject: Some(
                    EvidenceSubject::new(inc_b, GitHashAlgorithm::Sha1, commit_new, Some(tree_new))
                        .unwrap(),
                ),
                imported_at_unix: 1000,
            },
        );
        let (good_id, good_ev) = make_event(
            &key,
            &origin,
            TestRecordSpec {
                claim_id: "ci/tests",
                claim_scope: "branch/main",
                claim_rank: ClaimRank::Statistical,
                replay: ReplayCompleteness::Replayable,
                source_input: "src:good",
                exact_window: "w:1",
                supersedes: None,
                subject: Some(
                    EvidenceSubject::new(inc_a, GitHashAlgorithm::Sha1, commit_new, Some(tree_new))
                        .unwrap(),
                ),
                imported_at_unix: 1000,
            },
        );
        assert!(
            evaluate_satisfied_requirements_in(&strict_policy, &[old_commit_ev], ctx_ok).is_empty()
        );
        assert!(
            evaluate_satisfied_requirements_in(&strict_policy, &[wrong_repo_ev.clone()], ctx_ok)
                .is_empty()
        );
        assert_eq!(
            evaluate_satisfied_requirements_in(&strict_policy, &[good_ev.clone()], ctx_ok).len(),
            1
        );

        // 3. Authority-clock age expiry: 1060 ok, 1061 expired.
        let ctx_expired = ForeignEvidenceEvaluationContext {
            candidate: Some(target_new),
            now_unix: 1061,
        };
        assert_eq!(
            evaluate_satisfied_requirements_in(
                &strict_policy,
                &[good_ev.clone()],
                ForeignEvidenceEvaluationContext {
                    candidate: Some(target_new),
                    now_unix: 1060,
                }
            )
            .len(),
            1
        );
        assert!(
            evaluate_satisfied_requirements_in(&strict_policy, &[good_ev.clone()], ctx_expired)
                .is_empty()
        );

        // 4. Signer max rank ceiling: claiming Proof when signer cap is Statistical refuses.
        let (_, over_cap_ev) = make_event(
            &key,
            &origin,
            TestRecordSpec {
                claim_id: "ci/tests",
                claim_scope: "branch/main",
                claim_rank: ClaimRank::Proof,
                replay: ReplayCompleteness::Replayable,
                source_input: "src:over-cap",
                exact_window: "w:1",
                supersedes: None,
                subject: Some(
                    EvidenceSubject::new(inc_a, GitHashAlgorithm::Sha1, commit_new, Some(tree_new))
                        .unwrap(),
                ),
                imported_at_unix: 1000,
            },
        );
        assert!(
            evaluate_satisfied_requirements_in(&strict_policy, &[over_cap_ev], ctx_ok).is_empty()
        );

        // 5. Same-tree squash rule accepts commit_squash with tree_new; strict candidate refuses.
        let squash_ctx = ForeignEvidenceEvaluationContext {
            candidate: Some(CandidateEvaluationTarget {
                repository_incarnation: inc_a,
                object_format: GitHashAlgorithm::Sha1,
                commit_id: commit_squash,
                tree_id: Some(tree_new),
            }),
            now_unix: 1030,
        };
        let same_tree_policy = make_policy(
            ForeignEvidenceRuleKind::Candidate {
                allow_same_tree: true,
            },
            ClaimRank::Statistical,
        );
        assert!(
            evaluate_satisfied_requirements_in(&strict_policy, &[good_ev.clone()], squash_ctx)
                .is_empty()
        );
        assert_eq!(
            evaluate_satisfied_requirements_in(&same_tree_policy, &[good_ev.clone()], squash_ctx)
                .len(),
            1
        );

        // 6. Dependency rule matches upstream incarnation/commit, and that record refuses Candidate rule.
        let dep_policy = make_policy(
            ForeignEvidenceRuleKind::Dependency {
                repository_incarnation: inc_b,
                object_format: GitHashAlgorithm::Sha1,
                commit_id: commit_new,
            },
            ClaimRank::Statistical,
        );
        assert_eq!(
            evaluate_satisfied_requirements_in(&dep_policy, &[wrong_repo_ev.clone()], ctx_ok).len(),
            1
        );
        assert!(
            evaluate_satisfied_requirements_in(&strict_policy, &[wrong_repo_ev], ctx_ok).is_empty()
        );

        // 7. AC 10: Weaker superseding record invalidates the stronger predecessor!
        let (_, weaker_superseder) = make_event(
            &key,
            &origin,
            TestRecordSpec {
                claim_id: "ci/tests",
                claim_scope: "branch/main",
                claim_rank: ClaimRank::Benchmark,
                replay: ReplayCompleteness::AuditOnly,
                source_input: "src:retracted",
                exact_window: "w:2",
                supersedes: Some(good_id),
                subject: Some(
                    EvidenceSubject::new(inc_a, GitHashAlgorithm::Sha1, commit_new, Some(tree_new))
                        .unwrap(),
                ),
                imported_at_unix: 1010,
            },
        );
        assert!(
            evaluate_satisfied_requirements_in(
                &strict_policy,
                &[good_ev.clone(), weaker_superseder.clone()],
                ctx_ok
            )
            .is_empty(),
            "weaker superseding record must make the rule unsatisfied"
        );
        assert_eq!(
            inspect_record_eligibility(Some(&strict_policy), &[good_ev, weaker_superseder], 1030)
                .get(&good_id),
            Some(&Err(RecordIneligibilityReason::Superseded))
        );
    }

    #[test]
    fn property_varying_exporter_supplied_fields_never_makes_decision_more_permissive() {
        // AC 5: Under a fixed policy and candidate, varying ONLY exporter-supplied
        // fields (free-text source_inputs, exact_window timestamps, self-asserted
        // claim_rank, replay_completeness, or wrong subject) NEVER flips an
        // unsatisfied decision into satisfied.
        let (key, origin) = make_origin(0x99, "ext.example", "ci-bot");
        let inc_target = RepositoryIncarnationId::from_bytes([0xaa; 16]);
        let inc_other = RepositoryIncarnationId::from_bytes([0xbb; 16]);
        let commit_target = GitOid::Sha1(GitOidSha1::from_bytes([0x11; 20]));
        let commit_parent = GitOid::Sha1(GitOidSha1::from_bytes([0x22; 20]));
        let tree_target = GitOid::Sha1(GitOidSha1::from_bytes([0x33; 20]));
        let tree_other = GitOid::Sha1(GitOidSha1::from_bytes([0x44; 20]));

        let policy = EvidenceExchangePolicy {
            trusted_origins: vec![origin.clone()],
            permitted_replay_grades: vec![ReplayCompleteness::Replayable],
            branch_requirements: vec![BranchForeignEvidenceRequirement {
                branch: RefName::try_new(b"refs/heads/main").unwrap(),
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                claim_id: "ci/tests".into(),
                claim_scope: "branch/main".into(),
                min_claim_rank: ClaimRank::BoundedModel,
                min_replay_completeness: ReplayCompleteness::Replayable,
                kind: ForeignEvidenceRuleKind::Candidate {
                    allow_same_tree: false,
                },
                max_age_secs: Some(30),
            }],
            signer_max_ranks: vec![SignerMaxRank {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                max_claim_rank: ClaimRank::Statistical,
            }],
            max_age_secs: Some(30),
        };
        let eval_ctx = ForeignEvidenceEvaluationContext {
            candidate: Some(CandidateEvaluationTarget {
                repository_incarnation: inc_target,
                object_format: GitHashAlgorithm::Sha1,
                commit_id: commit_target,
                tree_id: Some(tree_target),
            }),
            now_unix: 2000,
        };

        let ranks = [
            ClaimRank::Benchmark,
            ClaimRank::Slo,
            ClaimRank::Statistical,
            ClaimRank::BoundedModel,
            ClaimRank::Proof,
            ClaimRank::Invariant,
        ];
        let replays = [
            ReplayCompleteness::AuditOnly,
            ReplayCompleteness::VerifiableIfSupplied,
            ReplayCompleteness::Structural,
            ReplayCompleteness::Replayable,
        ];
        let source_texts = [
            format!("git:{commit_target}"),
            format!("commit:{commit_target}"),
            format!("tree:{tree_target}"),
        ];
        let windows = ["now:2000", "expires:9999999999", "head-gen:999"];
        let subjects = [
            None,
            Some(
                EvidenceSubject::new(
                    inc_target,
                    GitHashAlgorithm::Sha1,
                    commit_parent,
                    Some(tree_target),
                )
                .unwrap(),
            ),
            Some(
                EvidenceSubject::new(
                    inc_other,
                    GitHashAlgorithm::Sha1,
                    commit_target,
                    Some(tree_target),
                )
                .unwrap(),
            ),
            Some(
                EvidenceSubject::new(
                    inc_target,
                    GitHashAlgorithm::Sha1,
                    commit_target,
                    Some(tree_other),
                )
                .unwrap(),
            ),
        ];

        for &rank in &ranks {
            for &replay in &replays {
                for src in &source_texts {
                    for win in &windows {
                        for &subj in &subjects {
                            let (_, ev) = make_event(
                                &key,
                                &origin,
                                TestRecordSpec {
                                    claim_id: "ci/tests",
                                    claim_scope: "branch/main",
                                    claim_rank: rank,
                                    replay,
                                    source_input: src,
                                    exact_window: win,
                                    supersedes: None,
                                    subject: subj,
                                    imported_at_unix: 1995,
                                },
                            );
                            assert!(
                                evaluate_satisfied_requirements_in(&policy, &[ev], eval_ctx)
                                    .is_empty(),
                                "exporter-supplied variation ({rank:?}, {replay:?}, {src}, {win}, {subj:?}) must never escalate permission"
                            );
                        }
                    }
                }
            }
        }

        // Even when signer cap equals rule min, expired authority clock cannot be
        // bypassed by exporter-supplied exact_window or higher claim_rank.
        let expired_policy = EvidenceExchangePolicy {
            signer_max_ranks: vec![SignerMaxRank {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                max_claim_rank: ClaimRank::BoundedModel,
            }],
            ..policy
        };
        let valid_subject = Some(
            EvidenceSubject::new(
                inc_target,
                GitHashAlgorithm::Sha1,
                commit_target,
                Some(tree_target),
            )
            .unwrap(),
        );
        let src_target = format!("git:{commit_target}");
        for &rank in &ranks {
            for win in &windows {
                let (_, ev) = make_event(
                    &key,
                    &origin,
                    TestRecordSpec {
                        claim_id: "ci/tests",
                        claim_scope: "branch/main",
                        claim_rank: rank,
                        replay: ReplayCompleteness::Replayable,
                        source_input: &src_target,
                        exact_window: win,
                        supersedes: None,
                        subject: valid_subject,
                        imported_at_unix: 1900, // age = 100s > max_age_secs = 30s
                    },
                );
                assert!(
                    evaluate_satisfied_requirements_in(&expired_policy, &[ev], eval_ctx).is_empty(),
                    "exporter text/rank must never bypass authority-clock expiry"
                );
            }
        }
    }
}
