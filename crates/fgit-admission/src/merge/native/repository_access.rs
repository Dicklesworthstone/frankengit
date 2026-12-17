//! Canonical repository visibility and owner-granted collaborator access
//! admission and reads (`frankengit-epic-zy8q.28`).
//!
//! Each repository has at most one canonical access stream
//! (`AggregateId::RepositoryAccess(RepositoryId)` -> `repo-access/<32hex>`),
//! separate from the immutable single-write ownership stream
//! (`AggregateId::RepositoryOwnership(RepositoryId)` -> `repo-owner/<32hex>`).
//! Admission requires canonical ownership to exist and strictly verifies that
//! the acting principal is the canonical repository owner. Collaborator grants
//! also verify that the target account exists in canonical account state and
//! matches the named principal.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{CanonicalForgePositionState, CanonicalOutboxState};
use fgit_forge::event::account::{AccountIdentityKey, AccountKind, AccountSnapshot};
use fgit_forge::event::organisation::{OrganisationRole, OrganisationSnapshot};
use fgit_forge::event::repository_access::{
    RepositoryAccessAction, RepositoryAccessCommand, RepositoryAccessSnapshot, apply_event,
};
use fgit_forge::{
    AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
};
use fgit_types::{AsciiSlug, RefusalCode, RepositoryId};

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

/// Build the deterministic canonical `SealAttempt` for a repository-access command.
pub fn proposal(
    context: &AdmissionContext,
    command: &RepositoryAccessCommand,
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
            AsciiSlug::from_static("repository-access.event-batch-root.v1"),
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

/// Independently verify the sealed repository-access request at preparation time.
pub(in crate::merge) fn verify_event_seal(
    context: &AdmissionContext,
    event: &ForgeEvent,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    let (
        AggregateId::RepositoryAccess(repository_id),
        ForgeEventPayload::RepositoryAccessChangedNative(ev),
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
    let command = RepositoryAccessCommand {
        repository_id,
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

/// Admit one canonical repository-access command (visibility change or
/// collaborator grant/revocation) through conditional replacement of
/// `RepositoryAuthorityHead`.
pub async fn admit_repository_access_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &RepositoryAccessCommand,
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
        &RepositoryAccessValidation,
    )
    .await
}

struct RepositoryAccessValidation;

impl<S, P> metadata::MetadataValidation<S, P> for RepositoryAccessValidation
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
            AggregateId::RepositoryAccess(repository_id),
            ForgeEventPayload::RepositoryAccessChangedNative(ev),
        ) = (event.aggregate, &event.payload)
        else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        };
        let cancelled = || projection.merge_checkpoint(cx).is_err();

        // Repository ownership must exist at the exact same publication basis.
        // Only the canonical repository owner — or an active `Owner` member of
        // the owning `AccountKind::Organisation` when uniquely resolved — may
        // change visibility or grant/revoke collaborators, and both owning and
        // acting accounts (when present) must permit writes. For
        // `RevokeCollaborator`, a trusted-local operator (`OperatorAssertion`,
        // bounded by canonical protection administrators when installed, used
        // by `deprovision_principal_in`) may also revoke a collaborator grant.
        let Some(ownership) = super::repository_ownership::read_snapshot_at(
            store,
            cx,
            basis,
            repository_id,
            &cancelled,
        )
        .await?
        else {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        };
        let operator_revoke_permitted =
            matches!(
                (&ev.action, projection.admission_authentication()),
                (
                    RepositoryAccessAction::RevokeCollaborator { .. },
                    Some(crate::evidence::AdmissionAuthentication::OperatorAssertion),
                )
            ) && super::protection::read_at(store, cx, basis, &cancelled)
                .await?
                .protection()
                .is_none_or(|policy| policy.administrators.contains(&ev.actor));
        if !operator_revoke_permitted {
            let all_accounts = super::accounts::read_all_from_roots(
                store,
                cx,
                basis,
                &resolved.forge,
                &resolved.outbox,
                &cancelled,
            )
            .await?;
            let owner_account = all_accounts
                .iter()
                .find(|acc| acc.number == ownership.owner_account);
            if owner_account.is_some_and(|acc| !acc.lifecycle.permits_writes())
                || all_accounts
                    .iter()
                    .any(|acc| acc.principal == ev.actor && !acc.lifecycle.permits_writes())
            {
                return Err(
                    ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
                );
            }
            if ev.actor != ownership.owner_principal {
                let org_owner_permitted = if let Some(owner_acc) = owner_account
                    && owner_acc.kind == AccountKind::Organisation
                {
                    let all_organisations = super::organisations::read_all_from_roots(
                        store,
                        cx,
                        basis,
                        &resolved.forge,
                        &resolved.outbox,
                        &cancelled,
                    )
                    .await?;
                    resolve_owner_organisation_unique(owner_acc, &all_organisations).is_some_and(
                        |org| org.members.get(&ev.actor) == Some(&OrganisationRole::Owner),
                    )
                } else {
                    false
                };
                if !org_owner_permitted {
                    return Err(ProjectionFailure::Refuse(
                        RefusalCode::ProtectedRefTransitionDenied,
                    )
                    .into());
                }
            }
        }

        let previous = read_snapshot_from_roots(
            store,
            cx,
            basis,
            &resolved.forge,
            &resolved.outbox,
            repository_id,
            &cancelled,
        )
        .await?;

        if let RepositoryAccessAction::GrantCollaborator {
            account, principal, ..
        } = &ev.action
        {
            if *account == ownership.owner_account || *principal == ownership.owner_principal {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
            }
            let Some(account_snap) = super::accounts::read_snapshot_from_roots(
                store,
                cx,
                basis,
                &resolved.forge,
                &resolved.outbox,
                *account,
                &cancelled,
            )
            .await?
            else {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
            };
            if account_snap.principal != *principal {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
            }
        }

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

/// Read one repository's canonical access snapshot at an authenticated
/// `PublicationBasis`.
pub async fn read_snapshot_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    repository_id: RepositoryId,
    cancelled: &C,
) -> Result<Option<RepositoryAccessSnapshot>, AdmissionError>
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
        repository_id,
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
    repository_id: RepositoryId,
    cancelled: &C,
) -> Result<Option<RepositoryAccessSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let frontiers = access_frontiers(forge, cancelled)?;
    if !frontiers.contains_key(&repository_id) {
        return Ok(None);
    }
    let mut wanted = BTreeSet::new();
    wanted.insert(repository_id);
    let mut replayed = replay_selected(store, cx, basis, forge, outbox, &wanted, cancelled).await?;
    Ok(replayed.remove(&repository_id).map(|t| t.snapshot))
}

/// Read all canonical repository access records (ordered by `RepositoryId`)
/// at one authenticated `PublicationBasis`.
pub async fn read_all_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<Vec<RepositoryAccessSnapshot>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let state = delivery::read_roots_in(store, cx, basis, cancelled).await?;
    let frontiers = access_frontiers(&state.forge, cancelled)?;
    if frontiers.is_empty() {
        return Ok(Vec::new());
    }
    let wanted: BTreeSet<RepositoryId> = frontiers.keys().copied().collect();
    let replayed = replay_selected(
        store,
        cx,
        basis,
        &state.forge,
        &state.outbox,
        &wanted,
        cancelled,
    )
    .await?;
    Ok(replayed.into_values().map(|t| t.snapshot).collect())
}

struct Timeline {
    snapshot: RepositoryAccessSnapshot,
    latest_event: ForgeEvent,
}

async fn replay_selected<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    wanted: &BTreeSet<RepositoryId>,
    cancelled: &C,
) -> Result<BTreeMap<RepositoryId, Timeline>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = basis.body().repository_id;
    let frontiers = access_frontiers(forge, cancelled)?;
    let selected = frontiers
        .iter()
        .filter(|(repo_id, _)| wanted.contains(*repo_id))
        .map(|(repo_id, position)| (AggregateId::RepositoryAccess(*repo_id), *position))
        .collect();
    let mut events = BTreeMap::<(RepositoryId, AggregateVersion), ForgeEvent>::new();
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
            let AggregateId::RepositoryAccess(repo_id) = event.aggregate else {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            };
            if events.len() >= MAX_EVENTS {
                return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
            }
            retained_bytes = retained_bytes
                .checked_add(size)
                .filter(|total| *total <= MAX_BYTES)
                .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            events.insert((repo_id, event.version), event.clone());
            Ok(())
        },
        cancelled,
    )
    .await?;

    let mut timelines = BTreeMap::<RepositoryId, Timeline>::new();
    for ((repo_id, _), event) in events {
        checkpoint(cancelled)?;
        let state = apply_event(timelines.get(&repo_id).map(|t| &t.snapshot), &event)
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        timelines.insert(
            repo_id,
            Timeline {
                snapshot: state,
                latest_event: event,
            },
        );
    }

    for (repo_id, frontier) in frontiers {
        checkpoint(cancelled)?;
        if !wanted.contains(&repo_id) {
            continue;
        }
        let timeline = timelines
            .get(&repo_id)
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
            .find(|event| event.aggregate == AggregateId::RepositoryAccess(repo_id));
        if selected != Some(&timeline.latest_event) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    checkpoint(cancelled)?;
    Ok(timelines)
}

fn access_frontiers<C: Fn() -> bool + Sync>(
    forge: &CanonicalForgePositionState,
    cancelled: &C,
) -> Result<BTreeMap<RepositoryId, fgit_codec::ForgePositionStateEntry>, AdmissionError> {
    let mut frontiers = BTreeMap::new();
    for entry in forge.entries() {
        checkpoint(cancelled)?;
        let label = entry.stream();
        let Some(hex) = label.as_str().strip_prefix("repo-access/") else {
            continue;
        };
        let repo_id =
            RepositoryId::from_hex(hex).map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        if storage::aggregate_label(AggregateId::RepositoryAccess(repo_id))? != label {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        frontiers.insert(repo_id, *entry);
    }
    Ok(frontiers)
}

fn resolve_owner_organisation_unique<'a>(
    owner_account: &AccountSnapshot,
    all_organisations: &'a [OrganisationSnapshot],
) -> Option<&'a OrganisationSnapshot> {
    if owner_account.kind != AccountKind::Organisation {
        return None;
    }
    if let AccountIdentityKey::OperatorHandle { handle } = &owner_account.identity {
        let slug_matches: Vec<&OrganisationSnapshot> = all_organisations
            .iter()
            .filter(|org| org.slug == *handle)
            .collect();
        match slug_matches.as_slice() {
            [org] => return Some(org),
            [] => {}
            _ => return None,
        }
    }
    let principal_matches: Vec<&OrganisationSnapshot> = all_organisations
        .iter()
        .filter(|org| org.members.get(&owner_account.principal) == Some(&OrganisationRole::Owner))
        .collect();
    match principal_matches.as_slice() {
        [org] => Some(org),
        _ => None,
    }
}

fn checkpoint<C: Fn() -> bool>(cancelled: &C) -> Result<(), AdmissionError> {
    if cancelled() {
        Err(unavailable(RefusalCode::CancellationInProgress))
    } else {
        Ok(())
    }
}
