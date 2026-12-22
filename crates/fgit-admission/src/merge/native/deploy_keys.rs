//! Canonical SSH Ed25519 deploy-key admission and authenticated snapshot reads
//! (`frankengit-root-doctrine-x2mv.4.13`).
//!
//! Each active deploy key binds one unique 32-byte Ed25519 public key to one
//! principal and explicit read/write scopes. Duplicate public keys fail closed
//! so SSH authorization never resolves ambiguously.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalForgePositionState, CanonicalOutboxState};
use fgit_forge::event::deploy_key::{
    DeployKeyAction, DeployKeyCommand, DeployKeySnapshot, apply_event,
};
use fgit_forge::{
    AggregateId, AggregateVersion, DeployKeyNumber, ExpectedVersion, ForgeEvent, ForgeEventBatch,
    ForgeEventPayload,
};
use fgit_types::{AsciiSlug, RefusalCode};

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

/// Build the deterministic canonical `SealAttempt` for a deploy-key command.
pub fn proposal(
    context: &AdmissionContext,
    command: &DeployKeyCommand,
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
            AsciiSlug::from_static("deploy-key.event-batch-root.v1"),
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

/// Independently verify the sealed deploy-key request at preparation time.
pub(in crate::merge) fn verify_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (AggregateId::DeployKey(number), ForgeEventPayload::DeployKeyChangedNative(ev)) =
        (event.aggregate, &event.payload)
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
    let command = DeployKeyCommand {
        number,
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

/// Admit one canonical deploy-key command through conditional replacement of
/// `RepositoryAuthorityHead`.
pub async fn admit_deploy_key_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &DeployKeyCommand,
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
        &DeployKeyValidation,
    )
    .await
}

pub(super) struct DeployKeyValidation;

impl<S, P> metadata::MetadataValidation<S, P> for DeployKeyValidation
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
        let (AggregateId::DeployKey(number), ForgeEventPayload::DeployKeyChangedNative(ev)) =
            (event.aggregate, &event.payload)
        else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        };
        let cancelled = || projection.merge_checkpoint(cx).is_err();
        let all = read_all_from_roots(
            store,
            cx,
            basis,
            &resolved.forge,
            &resolved.outbox,
            &cancelled,
        )
        .await?;
        let previous = all.iter().find(|snap| snap.number == number);
        if let Some(policy) = super::protection::read_at(store, cx, basis, &cancelled)
            .await?
            .protection()
        {
            let authorized = match (&ev.action, previous) {
                (DeployKeyAction::Create { .. }, _) => policy.administrators.contains(&ev.actor),
                (DeployKeyAction::Rotate { .. } | DeployKeyAction::Revoke { .. }, prev) => {
                    policy.administrators.contains(&ev.actor)
                        || prev.is_some_and(|snap| snap.principal == ev.actor)
                }
            };
            if !authorized {
                return Err(
                    ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
                );
            }
        }
        let credential_principal = match &ev.action {
            DeployKeyAction::Create { principal, .. } => Some(*principal),
            DeployKeyAction::Rotate { .. } => previous.map(|key| key.principal),
            DeployKeyAction::Revoke { .. } => None,
        };
        if let Some(principal) = credential_principal {
            super::principal_lifecycle::validate_credential_issuance(
                store,
                cx,
                basis,
                resolved,
                &[principal, ev.actor],
                &cancelled,
            )
            .await?;
        }

        let proposed_key = match &ev.action {
            DeployKeyAction::Create { public_key, .. } => Some(*public_key),
            DeployKeyAction::Rotate { new_public_key } => Some(*new_public_key),
            DeployKeyAction::Revoke { .. } => None,
        };
        if let Some(key) = proposed_key
            && all
                .iter()
                .any(|snap| snap.is_active() && snap.public_key == key)
        {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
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

/// Read one materialized deploy-key snapshot at an authenticated `PublicationBasis`.
pub async fn read_snapshot_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    number: DeployKeyNumber,
    cancelled: &C,
) -> Result<Option<DeployKeySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    let frontiers = deploy_key_frontiers(&state.forge, cancelled)?;
    if !frontiers.contains_key(&number) {
        return Ok(None);
    }
    let mut wanted = BTreeSet::new();
    wanted.insert(number);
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
    Ok(replayed.remove(&number).map(|t| t.snapshot))
}

/// Read all deploy-key snapshots (active and revoked, ordered by `DeployKeyNumber`)
/// at one authenticated `PublicationBasis`.
pub async fn read_all_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Vec<DeployKeySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    read_all_from_roots(store, cx, basis, &state.forge, &state.outbox, cancelled).await
}

async fn read_all_from_roots<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    cancelled: &C,
) -> Result<Vec<DeployKeySnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let frontiers = deploy_key_frontiers(forge, cancelled)?;
    if frontiers.is_empty() {
        return Ok(Vec::new());
    }
    let wanted: BTreeSet<DeployKeyNumber> = frontiers.keys().copied().collect();
    let replayed = replay_selected(store, cx, basis, forge, outbox, &wanted, cancelled).await?;
    Ok(replayed.into_values().map(|t| t.snapshot).collect())
}

struct Timeline {
    snapshot: DeployKeySnapshot,
    latest_event: ForgeEvent,
}

async fn replay_selected<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    wanted: &BTreeSet<DeployKeyNumber>,
    cancelled: &C,
) -> Result<BTreeMap<DeployKeyNumber, Timeline>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = basis.body().repository_id;
    let frontiers = deploy_key_frontiers(forge, cancelled)?;
    let selected = frontiers
        .iter()
        .filter(|(number, _)| wanted.contains(*number))
        .map(|(number, position)| (AggregateId::DeployKey(*number), *position))
        .collect();
    let mut events = BTreeMap::<(DeployKeyNumber, AggregateVersion), ForgeEvent>::new();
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
            let AggregateId::DeployKey(number) = event.aggregate else {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            };
            if events.len() >= MAX_EVENTS {
                return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
            }
            retained_bytes = retained_bytes
                .checked_add(size)
                .filter(|total| *total <= MAX_BYTES)
                .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            events.insert((number, event.version), event.clone());
            Ok(())
        },
        cancelled,
    )
    .await?;

    let mut timelines = BTreeMap::<DeployKeyNumber, Timeline>::new();
    for ((number, _), event) in events {
        checkpoint(cancelled)?;
        let state = apply_event(timelines.get(&number).map(|t| &t.snapshot), &event)
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        timelines.insert(
            number,
            Timeline {
                snapshot: state,
                latest_event: event,
            },
        );
    }

    for (number, frontier) in frontiers {
        checkpoint(cancelled)?;
        if !wanted.contains(&number) {
            continue;
        }
        let timeline = timelines
            .get(&number)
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
            .find(|event| event.aggregate == AggregateId::DeployKey(number));
        if selected != Some(&timeline.latest_event) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    checkpoint(cancelled)?;
    Ok(timelines)
}

fn deploy_key_frontiers<C: Fn() -> bool + Sync>(
    forge: &CanonicalForgePositionState,
    cancelled: &C,
) -> Result<BTreeMap<DeployKeyNumber, fgit_codec::ForgePositionStateEntry>, AdmissionError> {
    let mut frontiers = BTreeMap::new();
    for entry in forge.entries() {
        checkpoint(cancelled)?;
        let label = entry.stream();
        let Some(text) = label.as_str().strip_prefix("deploy-key/") else {
            continue;
        };
        let number = text
            .parse::<u64>()
            .ok()
            .and_then(DeployKeyNumber::try_new)
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if storage::aggregate_label(AggregateId::DeployKey(number))? != label {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        frontiers.insert(number, *entry);
    }
    Ok(frontiers)
}

fn checkpoint<C: Fn() -> bool>(cancelled: &C) -> Result<(), AdmissionError> {
    if cancelled() {
        Err(unavailable(RefusalCode::CancellationInProgress))
    } else {
        Ok(())
    }
}
