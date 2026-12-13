//! Canonical 1:1 external-subject link admission and reads
//! (`frankengit-epic-zy8q.69`).
//!
//! Enforces strict 1:1 uniqueness across `(issuer, subject) <-> PrincipalId` at
//! conditional `RepositoryAuthorityHead` replacement:
//! - a second subject claiming an already-linked principal is refused;
//! - an `(issuer, subject)` already actively linked to another principal is refused;
//! - explicit `Unlink` frees both the principal and the `(issuer, subject)` pair.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalForgePositionState, CanonicalOutboxState};
use fgit_forge::event::external_subject_link::{
    ExternalSubjectLinkAction, ExternalSubjectLinkCommand, ExternalSubjectLinkSnapshot, apply_event,
};
use fgit_forge::{
    AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
};
use fgit_types::{AsciiSlug, PrincipalId, RefusalCode};

use super::super::NativeMergeBasis;
use super::{NativeMergeProjection, PreparationFailure, delivery, metadata, storage, unavailable};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, PermittedObjectClosure,
    ProjectionFailure, ValidatedClosure,
};

const MAX_EVENTS: usize = 65_536;
const MAX_SCAN_EVENTS: usize = 65_536;
const MAX_SCAN_BYTES: usize = 128 * 1024 * 1024;
const MAX_BYTES: usize = 32 * 1024 * 1024;

/// Build the deterministic canonical `SealAttempt` for an external-subject link command.
pub fn proposal(
    context: &AdmissionContext,
    command: &ExternalSubjectLinkCommand,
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
            AsciiSlug::from_static("external-subject-link.event-batch-root.v1"),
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

/// Independently verify the sealed external-subject link request at preparation time.
pub(in crate::merge) fn verify_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (
        AggregateId::ExternalSubjectLink(principal),
        ForgeEventPayload::ExternalSubjectLinkChangedNative(ev),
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
    let command = ExternalSubjectLinkCommand {
        principal,
        expected_version,
        action: ev.action.clone(),
    };
    let (expected_event, expected_attempt) =
        proposal(context, &command).map_err(|_| RefusalCode::EvidenceInvalid)?;
    if expected_event != *event || expected_attempt != *attempt {
        return Err(RefusalCode::EvidenceInvalid);
    }
    Ok(())
}

/// Admit one canonical external-subject link/unlink command through conditional
/// replacement of `RepositoryAuthorityHead`.
pub async fn admit_external_subject_link_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &ExternalSubjectLinkCommand,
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
        &ExternalSubjectLinkValidation,
    )
    .await
}

struct ExternalSubjectLinkValidation;

impl<S, P> metadata::MetadataValidation<S, P> for ExternalSubjectLinkValidation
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
            AggregateId::ExternalSubjectLink(principal),
            ForgeEventPayload::ExternalSubjectLinkChangedNative(ev),
        ) = (event.aggregate, &event.payload)
        else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        };
        let cancelled = || projection.merge_checkpoint(cx).is_err();

        if let Some(policy) = super::protection::read_at(store, cx, basis, &cancelled)
            .await?
            .protection()
            && !policy.administrators.contains(&ev.actor)
        {
            return Err(
                ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
            );
        }

        let all = read_all_from_roots(
            store,
            cx,
            basis,
            &resolved.forge,
            &resolved.outbox,
            &cancelled,
        )
        .await?;
        let previous = all.iter().find(|snap| snap.principal == principal);

        if let ExternalSubjectLinkAction::Link { issuer, subject } = &ev.action {
            // Enforce global 1:1 uniqueness on active (issuer, subject) across
            // all principals at the exact same publication basis.
            if all.iter().any(|snap| {
                snap.active
                    .as_ref()
                    .is_some_and(|binding| binding.issuer == *issuer && binding.subject == *subject)
            }) {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
            }
        }

        apply_event(previous, event).map_err(ProjectionFailure::Refuse)?;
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

/// Read one principal's canonical external-subject link snapshot at `basis`.
pub async fn read_snapshot_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    principal: PrincipalId,
    cancelled: &C,
) -> Result<Option<ExternalSubjectLinkSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    let frontiers = link_frontiers(&state.forge, cancelled)?;
    if !frontiers.contains_key(&principal) {
        return Ok(None);
    }
    let mut wanted = BTreeSet::new();
    wanted.insert(principal);
    let mut replayed = replay_selected(
        store,
        cx,
        basis,
        &state.forge,
        &state.outbox,
        &wanted,
        cancelled,
    )
    .await?;
    Ok(replayed.remove(&principal).map(|t| t.snapshot))
}

/// Read all canonical external-subject links ordered by `PrincipalId`.
pub async fn read_all_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Vec<ExternalSubjectLinkSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    read_all_from_roots(store, cx, basis, &state.forge, &state.outbox, cancelled).await
}

/// Resolve an active external `(issuer, subject)` pair to its linked canonical
/// principal snapshot at `basis`.
pub async fn lookup_by_issuer_subject_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    issuer: &str,
    subject: &str,
    cancelled: &C,
) -> Result<Option<ExternalSubjectLinkSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let all = read_all_at(store, cx, basis, cancelled).await?;
    Ok(all.into_iter().find(|snap| {
        snap.active
            .as_ref()
            .is_some_and(|b| b.issuer == issuer && b.subject == subject)
    }))
}

pub(super) async fn read_all_from_roots<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    cancelled: &C,
) -> Result<Vec<ExternalSubjectLinkSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let frontiers = link_frontiers(forge, cancelled)?;
    if frontiers.is_empty() {
        return Ok(Vec::new());
    }
    let wanted: BTreeSet<PrincipalId> = frontiers.keys().copied().collect();
    let replayed = replay_selected(store, cx, basis, forge, outbox, &wanted, cancelled).await?;
    Ok(replayed.into_values().map(|t| t.snapshot).collect())
}

struct Timeline {
    snapshot: ExternalSubjectLinkSnapshot,
    latest_event: ForgeEvent,
}

async fn replay_selected<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    wanted: &BTreeSet<PrincipalId>,
    cancelled: &C,
) -> Result<BTreeMap<PrincipalId, Timeline>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = basis.body().repository_id;
    let frontiers = link_frontiers(forge, cancelled)?;
    let selected = frontiers
        .iter()
        .filter(|(p, _)| wanted.contains(*p))
        .map(|(p, position)| (AggregateId::ExternalSubjectLink(*p), *position))
        .collect();
    let mut events = BTreeMap::<(PrincipalId, AggregateVersion), ForgeEvent>::new();
    let mut retained_bytes = 0usize;
    super::event_history::visit_selected_at(
        store,
        cx,
        basis,
        forge,
        outbox,
        &selected,
        super::event_history::HistoryReadLimits {
            events: MAX_SCAN_EVENTS,
            scan_bytes: MAX_SCAN_BYTES,
        },
        &mut |event: &ForgeEvent, size: usize| {
            let AggregateId::ExternalSubjectLink(principal) = event.aggregate else {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            };
            if events.len() >= MAX_EVENTS {
                return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
            }
            retained_bytes = retained_bytes
                .checked_add(size)
                .filter(|total| *total <= MAX_BYTES)
                .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            events.insert((principal, event.version), event.clone());
            Ok(())
        },
        cancelled,
    )
    .await?;

    let mut timelines = BTreeMap::<PrincipalId, Timeline>::new();
    for ((principal, _), event) in events {
        checkpoint(cancelled)?;
        let state = apply_event(timelines.get(&principal).map(|t| &t.snapshot), &event)
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        timelines.insert(
            principal,
            Timeline {
                snapshot: state,
                latest_event: event,
            },
        );
    }

    for (principal, frontier) in frontiers {
        checkpoint(cancelled)?;
        if !wanted.contains(&principal) {
            continue;
        }
        let timeline = timelines
            .get(&principal)
            .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
        if timeline.snapshot.version.get() != frontier.successor_position() {
            return Err(unavailable(RefusalCode::EvidenceMissing));
        }
        let batch =
            storage::read_events(store, cx, repository, frontier.event_batch_root()).await?;
        delivery::validate_position_batch(&frontier, &batch)?;
        let selected = batch
            .events
            .iter()
            .rev()
            .find(|event| event.aggregate == AggregateId::ExternalSubjectLink(principal));
        if selected != Some(&timeline.latest_event) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    checkpoint(cancelled)?;
    Ok(timelines)
}

fn link_frontiers<C>(
    forge: &CanonicalForgePositionState,
    cancelled: &C,
) -> Result<BTreeMap<PrincipalId, fgit_codec::ForgePositionStateEntry>, AdmissionError>
where
    C: Fn() -> bool + Sync,
{
    let mut frontiers = BTreeMap::new();
    for entry in forge.entries() {
        checkpoint(cancelled)?;
        let label = entry.stream();
        let Some(hex) = label.as_str().strip_prefix("ext-subject/") else {
            continue;
        };
        let principal =
            PrincipalId::from_hex(hex).map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        if storage::aggregate_label(AggregateId::ExternalSubjectLink(principal))? != label {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        frontiers.insert(principal, *entry);
    }
    Ok(frontiers)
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
