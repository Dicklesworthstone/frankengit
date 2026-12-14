//! Canonical principal lifecycle (deprovisioning receipt and membership-only
//! reactivation) admission and reads (`frankengit-epic-zy8q.69`).

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalForgePositionState, CanonicalOutboxState};
use fgit_forge::event::principal_lifecycle::{
    PrincipalLifecycleCommand, PrincipalLifecycleSnapshot, PrincipalLifecycleStatus, apply_event,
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

/// Build the deterministic canonical `SealAttempt` for one principal-lifecycle command.
pub fn proposal(
    context: &AdmissionContext,
    command: &PrincipalLifecycleCommand,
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
            AsciiSlug::from_static("principal-lifecycle.event-batch-root.v1"),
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

/// Independently verify the sealed principal-lifecycle request at preparation time.
pub(in crate::merge) fn verify_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (
        AggregateId::PrincipalLifecycle(principal),
        ForgeEventPayload::PrincipalLifecycleChangedNative(ev),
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
    let command = PrincipalLifecycleCommand {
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

/// Admit one canonical principal-lifecycle command through conditional
/// replacement of `RepositoryAuthorityHead`.
pub async fn admit_principal_lifecycle_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &PrincipalLifecycleCommand,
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
        &PrincipalLifecycleValidation,
    )
    .await
}

struct PrincipalLifecycleValidation;

impl<S, P> metadata::MetadataValidation<S, P> for PrincipalLifecycleValidation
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
            AggregateId::PrincipalLifecycle(principal),
            ForgeEventPayload::PrincipalLifecycleChangedNative(ev),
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

        let previous = read_snapshot_from_roots(
            store,
            cx,
            basis,
            &resolved.forge,
            &resolved.outbox,
            principal,
            &cancelled,
        )
        .await?;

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

/// Read one principal's canonical lifecycle snapshot at `basis`.
pub async fn read_snapshot_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    principal: PrincipalId,
    cancelled: &C,
) -> Result<Option<PrincipalLifecycleSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    read_snapshot_from_roots(
        store,
        cx,
        basis,
        &state.forge,
        &state.outbox,
        principal,
        cancelled,
    )
    .await
}

/// Credential creation and rotation must observe lifecycle state at the same
/// candidate authority head that will publish the credential. The metadata
/// driver reruns this check after every failed compare-and-exchange. A principal
/// with no lifecycle stream is active; only canonical reactivation clears a
/// deprovisioned state. Revocation deliberately does not call this guard.
pub(super) async fn validate_credential_issuance<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    resolved: &NativeMergeBasis,
    principals: &[PrincipalId],
    cancelled: &C,
) -> Result<(), PreparationFailure>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    for (index, principal) in principals.iter().enumerate() {
        checkpoint(cancelled)?;
        if principals[..index].contains(principal) {
            continue;
        }
        if read_snapshot_from_roots(
            store,
            cx,
            basis,
            &resolved.forge,
            &resolved.outbox,
            *principal,
            cancelled,
        )
        .await?
        .is_some_and(|snapshot| snapshot.status == PrincipalLifecycleStatus::Deprovisioned)
        {
            return Err(
                ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
            );
        }
    }
    Ok(())
}

pub(super) async fn read_snapshot_from_roots<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    principal: PrincipalId,
    cancelled: &C,
) -> Result<Option<PrincipalLifecycleSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let frontiers = lifecycle_frontiers(forge, cancelled)?;
    if !frontiers.contains_key(&principal) {
        return Ok(None);
    }
    let mut wanted = BTreeSet::new();
    wanted.insert(principal);
    let mut replayed = replay_selected(store, cx, basis, forge, outbox, &wanted, cancelled).await?;
    Ok(replayed.remove(&principal).map(|t| t.snapshot))
}

struct Timeline {
    snapshot: PrincipalLifecycleSnapshot,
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
    let frontiers = lifecycle_frontiers(forge, cancelled)?;
    let selected = frontiers
        .iter()
        .filter(|(p, _)| wanted.contains(*p))
        .map(|(p, position)| (AggregateId::PrincipalLifecycle(*p), *position))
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
            let AggregateId::PrincipalLifecycle(principal) = event.aggregate else {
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
            .find(|event| event.aggregate == AggregateId::PrincipalLifecycle(principal));
        if selected != Some(&timeline.latest_event) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    checkpoint(cancelled)?;
    Ok(timelines)
}

fn lifecycle_frontiers<C>(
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
        let Some(hex) = label.as_str().strip_prefix("principal-lifecycle/") else {
            continue;
        };
        let principal =
            PrincipalId::from_hex(hex).map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        if storage::aggregate_label(AggregateId::PrincipalLifecycle(principal))? != label {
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
