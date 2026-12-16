//! Canonical team admission, authenticated historical reads, and policy-label
//! resolution (`frankengit-root-doctrine-x2mv.4.13`).

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalForgePositionState, CanonicalOutboxState};
use fgit_forge::event::team::{TeamAction, TeamCommand, TeamSnapshot, apply_event};
use fgit_forge::{
    AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
    TeamNumber,
};
use fgit_policy::LabelName;
use fgit_types::{AsciiSlug, PrincipalId, RefusalCode};

use super::super::NativeMergeBasis;
use super::{
    NativeMergeProjection, PreparationFailure, delivery, metadata, organisations, storage,
    unavailable,
};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, PermittedObjectClosure,
    ProjectionFailure, ValidatedClosure,
};

const MAX_EVENTS: usize = 65_536;
const MAX_SCAN_EVENTS: usize = 65_536;
const MAX_SCAN_BYTES: usize = 128 * 1024 * 1024;
const MAX_BYTES: usize = 32 * 1024 * 1024;

/// Build the deterministic canonical `SealAttempt` for a team command.
pub fn proposal(
    context: &AdmissionContext,
    command: &TeamCommand,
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
            AsciiSlug::from_static("team.event-batch-root.v1"),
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

/// Independently verify the sealed team request at preparation time.
pub(in crate::merge) fn verify_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (AggregateId::Team(number), ForgeEventPayload::TeamChangedNative(ev)) =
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
    let command = TeamCommand {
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

/// Admit one canonical team command through conditional replacement of
/// `RepositoryAuthorityHead`.
pub async fn admit_team_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &TeamCommand,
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
        &TeamValidation,
    )
    .await
}

struct TeamValidation;

impl<S, P> metadata::MetadataValidation<S, P> for TeamValidation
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
        let (AggregateId::Team(number), ForgeEventPayload::TeamChangedNative(ev)) =
            (event.aggregate, &event.payload)
        else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        };
        let cancelled = || projection.merge_checkpoint(cx).is_err();
        let orgs = organisations::read_all_from_roots(
            store,
            cx,
            basis,
            &resolved.forge,
            &resolved.outbox,
            &cancelled,
        )
        .await?;
        let all_teams = read_all_from_roots(
            store,
            cx,
            basis,
            &resolved.forge,
            &resolved.outbox,
            &cancelled,
        )
        .await?;
        let previous = all_teams.iter().find(|snap| snap.number == number);

        let org_number = match (&ev.action, previous) {
            (
                TeamAction::Create {
                    organisation, slug, ..
                },
                None,
            ) => {
                if all_teams
                    .iter()
                    .any(|snap| snap.organisation == *organisation && snap.slug == *slug)
                {
                    return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
                }
                *organisation
            }
            (_, Some(prev)) => prev.organisation,
            _ => return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into()),
        };

        let Some(org) = orgs.iter().find(|o| o.number == org_number) else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
        };
        if !org.can_manage_teams(ev.actor) {
            return Err(
                ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
            );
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

/// Read one team snapshot at an authenticated `PublicationBasis`.
pub async fn read_snapshot_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    number: TeamNumber,
    cancelled: &C,
) -> Result<Option<TeamSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    let frontiers = team_frontiers(&state.forge, cancelled)?;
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

/// Read all team snapshots (ordered by `TeamNumber`) at one authenticated `PublicationBasis`.
pub async fn read_all_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Vec<TeamSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    read_all_from_roots(store, cx, basis, &state.forge, &state.outbox, cancelled).await
}

/// Resolve all canonical `<org_slug>/<team_slug>` policy labels held by `principal`
/// at one authenticated `PublicationBasis`.
pub async fn policy_labels_for_principal_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    principal: PrincipalId,
    cancelled: &C,
) -> Result<BTreeSet<LabelName>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    let teams =
        read_all_from_roots(store, cx, basis, &state.forge, &state.outbox, cancelled).await?;
    if teams.is_empty() {
        return Ok(BTreeSet::new());
    }
    let orgs = organisations::read_all_from_roots(
        store,
        cx,
        basis,
        &state.forge,
        &state.outbox,
        cancelled,
    )
    .await?;
    let org_slugs: BTreeMap<_, _> = orgs.iter().map(|o| (o.number, o.slug.as_str())).collect();
    let mut labels = BTreeSet::new();
    for team in &teams {
        if !team.members.contains(&principal) {
            continue;
        }
        let Some(&org_slug) = org_slugs.get(&team.organisation) else {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        };
        let raw = team.policy_label(org_slug);
        let label = LabelName::try_new(raw.as_bytes())
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        labels.insert(label);
    }
    Ok(labels)
}

async fn read_all_from_roots<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    cancelled: &C,
) -> Result<Vec<TeamSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let frontiers = team_frontiers(forge, cancelled)?;
    if frontiers.is_empty() {
        return Ok(Vec::new());
    }
    let wanted: BTreeSet<TeamNumber> = frontiers.keys().copied().collect();
    let replayed = replay_selected(store, cx, basis, forge, outbox, &wanted, cancelled).await?;
    Ok(replayed.into_values().map(|t| t.snapshot).collect())
}

struct Timeline {
    snapshot: TeamSnapshot,
    latest_event: ForgeEvent,
}

async fn replay_selected<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    wanted: &BTreeSet<TeamNumber>,
    cancelled: &C,
) -> Result<BTreeMap<TeamNumber, Timeline>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = basis.body().repository_id;
    let frontiers = team_frontiers(forge, cancelled)?;
    let selected = frontiers
        .iter()
        .filter(|(number, _)| wanted.contains(*number))
        .map(|(number, position)| (AggregateId::Team(*number), *position))
        .collect();
    let mut events = BTreeMap::<(TeamNumber, AggregateVersion), ForgeEvent>::new();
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
            let AggregateId::Team(number) = event.aggregate else {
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

    let mut timelines = BTreeMap::<TeamNumber, Timeline>::new();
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
            .find(|event| event.aggregate == AggregateId::Team(number));
        if selected != Some(&timeline.latest_event) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    checkpoint(cancelled)?;
    Ok(timelines)
}

fn team_frontiers<C: Fn() -> bool + Sync>(
    forge: &CanonicalForgePositionState,
    cancelled: &C,
) -> Result<BTreeMap<TeamNumber, fgit_codec::ForgePositionStateEntry>, AdmissionError> {
    let mut frontiers = BTreeMap::new();
    for entry in forge.entries() {
        checkpoint(cancelled)?;
        let label = entry.stream();
        let Some(text) = label.as_str().strip_prefix("team/") else {
            continue;
        };
        let number = text
            .parse::<u64>()
            .ok()
            .and_then(TeamNumber::try_new)
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if storage::aggregate_label(AggregateId::Team(number))? != label {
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
