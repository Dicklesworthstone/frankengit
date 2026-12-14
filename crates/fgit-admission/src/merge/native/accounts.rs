//! Canonical account admission and authenticated snapshot reads
//! (`frankengit-epic-zy8q.26`).
//!
//! Each account maps 1:1 to a canonical `PrincipalId` and owns its primary
//! identity key, short-lived revocable sessions (SHA-256 digests only), and
//! Ed25519 SSH public keys. Uniqueness of `PrincipalId`, primary identity key,
//! session digests, and SSH public keys is enforced across all accounts at
//! admission time under the single `RepositoryAuthorityHead` CAS loop.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalForgePositionState, CanonicalOutboxState};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountSnapshot, apply_event};
use fgit_forge::{
    AccountNumber, AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch,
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

/// Build the deterministic canonical `SealAttempt` for an account command.
pub fn proposal(
    context: &AdmissionContext,
    command: &AccountCommand,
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
            AsciiSlug::from_static("account.event-batch-root.v1"),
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

/// Independently verify the sealed account request at preparation time.
pub(in crate::merge) fn verify_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (AggregateId::Account(number), ForgeEventPayload::AccountChangedNative(ev)) =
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
    let command = AccountCommand {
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

/// Admit one canonical account command through conditional replacement of
/// `RepositoryAuthorityHead`.
pub async fn admit_account_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &AccountCommand,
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
        &AccountValidation,
    )
    .await
}

pub(super) struct AccountValidation;

impl<S, P> metadata::MetadataValidation<S, P> for AccountValidation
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
        let (AggregateId::Account(number), ForgeEventPayload::AccountChangedNative(ev)) =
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
                (
                    AccountAction::Create { .. }
                    | AccountAction::UpdateAttribution { .. }
                    | AccountAction::SetReadOnly { .. }
                    | AccountAction::RestoreActive { .. }
                    | AccountAction::CommitDeletion { .. },
                    _,
                ) => policy.administrators.contains(&ev.actor),
                (
                    AccountAction::StartSession { .. }
                    | AccountAction::EndSession { .. }
                    | AccountAction::EndAllSessions { .. }
                    | AccountAction::AddSshKey { .. }
                    | AccountAction::RemoveSshKey { .. }
                    | AccountAction::RequestClose { .. }
                    | AccountAction::CancelClose { .. },
                    prev,
                ) => {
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
            AccountAction::Create { principal, .. } => Some(*principal),
            AccountAction::StartSession { .. } | AccountAction::AddSshKey { .. } => {
                previous.map(|account| account.principal)
            }
            _ => None,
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

        // Enforce cross-account uniqueness invariants before applying the single-stream transition.
        match &ev.action {
            AccountAction::Create {
                principal,
                identity,
                ..
            } => {
                let unique_key = identity.uniqueness_key();
                if all.iter().any(|snap| {
                    snap.principal == *principal || snap.identity.uniqueness_key() == unique_key
                }) {
                    return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
                }
            }
            AccountAction::StartSession { token_sha256, .. } => {
                if all.iter().any(|snap| {
                    snap.sessions
                        .values()
                        .any(|session| session.token_sha256 == *token_sha256)
                }) {
                    return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
                }
            }
            AccountAction::AddSshKey { public_key, .. } => {
                // Reject duplicate SSH keys across ALL accounts (active or previously removed)
                // so keys never resolve ambiguously and removed keys are never silently revived.
                if all.iter().any(|snap| {
                    snap.ssh_keys
                        .values()
                        .any(|record| record.public_key == *public_key)
                }) {
                    return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
                }
            }
            AccountAction::UpdateAttribution { .. }
            | AccountAction::EndSession { .. }
            | AccountAction::EndAllSessions { .. }
            | AccountAction::RemoveSshKey { .. }
            | AccountAction::SetReadOnly { .. }
            | AccountAction::RestoreActive { .. }
            | AccountAction::RequestClose { .. }
            | AccountAction::CancelClose { .. }
            | AccountAction::CommitDeletion { .. } => {}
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

/// Read one materialized account snapshot at an authenticated `PublicationBasis`.
pub async fn read_snapshot_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    number: AccountNumber,
    cancelled: &C,
) -> Result<Option<AccountSnapshot>, AdmissionError>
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
        number,
        cancelled,
    )
    .await
}

pub(super) async fn read_snapshot_from_roots<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    number: AccountNumber,
    cancelled: &C,
) -> Result<Option<AccountSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let frontiers = account_frontiers(forge, cancelled)?;
    if !frontiers.contains_key(&number) {
        return Ok(None);
    }
    let mut wanted = BTreeSet::new();
    wanted.insert(number);
    let mut replayed = replay_selected(store, cx, basis, forge, outbox, &wanted, cancelled).await?;
    Ok(replayed.remove(&number).map(|t| t.snapshot))
}

/// Read all canonical account snapshots (ordered by `AccountNumber`) at one
/// authenticated `PublicationBasis`.
pub async fn read_all_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Vec<AccountSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    read_all_from_roots(store, cx, basis, &state.forge, &state.outbox, cancelled).await
}

pub(super) async fn read_all_from_roots<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    cancelled: &C,
) -> Result<Vec<AccountSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let frontiers = account_frontiers(forge, cancelled)?;
    if frontiers.is_empty() {
        return Ok(Vec::new());
    }
    let wanted: BTreeSet<AccountNumber> = frontiers.keys().copied().collect();
    let replayed = replay_selected(store, cx, basis, forge, outbox, &wanted, cancelled).await?;
    Ok(replayed.into_values().map(|t| t.snapshot).collect())
}

struct Timeline {
    snapshot: AccountSnapshot,
    latest_event: ForgeEvent,
}

async fn replay_selected<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    wanted: &BTreeSet<AccountNumber>,
    cancelled: &C,
) -> Result<BTreeMap<AccountNumber, Timeline>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = basis.body().repository_id;
    let frontiers = account_frontiers(forge, cancelled)?;
    let selected = frontiers
        .iter()
        .filter(|(number, _)| wanted.contains(*number))
        .map(|(number, position)| (AggregateId::Account(*number), *position))
        .collect();
    let mut events = BTreeMap::<(AccountNumber, AggregateVersion), ForgeEvent>::new();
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
            let AggregateId::Account(number) = event.aggregate else {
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

    let mut timelines = BTreeMap::<AccountNumber, Timeline>::new();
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
            .find(|event| event.aggregate == AggregateId::Account(number));
        if selected != Some(&timeline.latest_event) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    checkpoint(cancelled)?;
    Ok(timelines)
}

fn account_frontiers<C: Fn() -> bool + Sync>(
    forge: &CanonicalForgePositionState,
    cancelled: &C,
) -> Result<BTreeMap<AccountNumber, fgit_codec::ForgePositionStateEntry>, AdmissionError> {
    let mut frontiers = BTreeMap::new();
    for entry in forge.entries() {
        checkpoint(cancelled)?;
        let label = entry.stream();
        let Some(text) = label.as_str().strip_prefix("account/") else {
            continue;
        };
        let number = text
            .parse::<u64>()
            .ok()
            .and_then(AccountNumber::try_new)
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if storage::aggregate_label(AggregateId::Account(number))? != label {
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
