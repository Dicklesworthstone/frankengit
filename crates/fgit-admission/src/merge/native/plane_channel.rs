//! Atomic canonical admission for signed web-plane channel intents
//! (`frankengit-epic-zy8q.25`).
//!
//! Each accepted message advances its sender key's canonical high-water
//! sequence stream (`AggregateId::PlaneChannelKey`) and applies its typed
//! intent in ONE `ForgeEventBatch`, ONE `RepositoryCommitRecord`, and ONE
//! conditional replacement of `RepositoryAuthorityHead`. Refused messages
//! (replayed, reordered, invalid intent) return before publication and leave
//! both the authority head and the high-water sequence unchanged.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{
    AsyncAuthorityStore, IdempotencyKey, OutcomeLookup, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::{PublicationBasis, PublicationPlan};
use fgit_codec::CryptoBodyIdentity;
use fgit_crypto::sha256_digest;
use fgit_forge::event::agent_credential::{AgentCredentialCommand, AgentCredentialId};
use fgit_forge::event::plane_channel::{NativePlaneChannelEvent, PlaneKeyId};
use fgit_forge::{AggregateId, AggregateVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload};
use fgit_reference::intent::{ForgeEntityId, ForgeEventKind};
use fgit_types::{AsciiSlug, RefusalCode, TxId};

use super::super::prepare::{CoupledForgeEvents, prepare_coupled_events};
use super::{
    NativeMergeProjection, agent_credentials, protection, stage_prepared, storage, unavailable,
};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, PermittedObjectClosure, ValidatedClosure,
};

/// Typed refusal from canonical plane-channel admission.
#[derive(Debug)]
pub enum PlaneAdmissionRefusal {
    /// Sequence equals the key's committed canonical high-water mark.
    Replayed { sequence: u64, high_water: u64 },
    /// Sequence is strictly below the key's committed canonical high-water mark.
    Reordered { sequence: u64, high_water: u64 },
    /// The underlying canonical intent was refused on the deciding basis.
    IntentRefused(RefusalCode),
    /// Injected test/transport interruption between verification and publication.
    InterruptedBeforePublication,
    /// Underlying authority/storage admission failure.
    Admission(Box<AdmissionError>),
}

impl From<AdmissionError> for PlaneAdmissionRefusal {
    fn from(error: AdmissionError) -> Self {
        Self::Admission(Box::new(error))
    }
}

/// Derive the canonical admission `IdempotencyKey` from `(key_id, sequence, body_digest)`
/// so every accepted plane message's terminal outcome is recoverable through the
/// ordinary `fg` outcome path with zero second effect.
pub fn plane_channel_idempotency_key(
    key_id: &str,
    sequence: u64,
    body_digest: &[u8; 32],
) -> Result<IdempotencyKey, AdmissionError> {
    let key_len = u32::try_from(key_id.len())
        .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
    let mut preimage = Vec::with_capacity(32 + 4 + key_id.len() + 8 + 32);
    preimage.extend_from_slice(b"frankengit-plane-idempotency-v1\0");
    preimage.extend_from_slice(&key_len.to_be_bytes());
    preimage.extend_from_slice(key_id.as_bytes());
    preimage.extend_from_slice(&sequence.to_be_bytes());
    preimage.extend_from_slice(body_digest);
    let digest = sha256_digest(&preimage);
    let mut key = String::with_capacity(9 + 64);
    key.push_str("plane-v1-");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(key, "{byte:02x}");
    }
    IdempotencyKey::new(key.into_bytes()).map_err(|_| unavailable(RefusalCode::EvidenceInvalid))
}

/// Validate that a multi-event forge batch is a legal coupled plane-channel batch:
/// `[PlaneChannelSequenceAdvancedNative, <supported intent event>]` with distinct aggregates.
#[must_use]
pub(in crate::merge) fn is_valid_coupled_plane_batch(batch: &ForgeEventBatch) -> bool {
    let [first, second] = batch.events.as_slice() else {
        return false;
    };
    let first_ok = matches!(
        (first.aggregate, &first.payload),
        (
            AggregateId::PlaneChannelKey(_),
            ForgeEventPayload::PlaneChannelSequenceAdvancedNative(_)
        )
    );
    let second_ok = matches!(
        (second.aggregate, &second.payload),
        (
            AggregateId::AgentCredential(_),
            ForgeEventPayload::AgentCredentialChangedNative(change)
        ) if change.action.is_revocation()
    );
    first_ok && second_ok && first.aggregate != second.aggregate
}

/// Read the canonical committed high-water `(aggregate_version, sequence)` for
/// `key_id` at one authenticated `PublicationBasis`. Returns `Ok(None)` if this
/// key has never published a message to the repository.
pub async fn read_high_water_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    key_id: &str,
    cancelled: &C,
) -> Result<Option<(AggregateVersion, u64)>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if cancelled() {
        return Err(unavailable(RefusalCode::CancellationInProgress));
    }
    let Some(plane_key_id) = PlaneKeyId::from_key_id(key_id) else {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    };
    let aggregate = AggregateId::PlaneChannelKey(plane_key_id);
    let stream = storage::aggregate_label(aggregate)?;
    let positions = storage::load_forge_positions(store, cx, basis).await?;
    let Some(entry) = positions.entry(stream) else {
        return Ok(None);
    };
    if cancelled() {
        return Err(unavailable(RefusalCode::CancellationInProgress));
    }
    let batch = storage::read_events(
        store,
        cx,
        basis.body().repository_id,
        entry.event_batch_root(),
    )
    .await?;
    let event = batch
        .events
        .iter()
        .rev()
        .find(|ev| ev.aggregate == aggregate)
        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
    if event.version.get() != entry.successor_position() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let ForgeEventPayload::PlaneChannelSequenceAdvancedNative(record) = &event.payload else {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    };
    if record.key_id != key_id || record.sequence == 0 {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(Some((event.version, record.sequence)))
}

/// Build the deterministic `SealAttempt` binding a plane channel message digest
/// and its canonical `AgentCredentialCommand` revocation intent.
pub fn revoke_proposal(
    context: &AdmissionContext,
    record: &NativePlaneChannelEvent,
    command: &AgentCredentialCommand,
) -> Result<(ForgeEvent, SealAttempt), AdmissionError> {
    record
        .validate()
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if !command.action.is_revocation() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let intent_event = command
        .proposed_event(context.principal_id)
        .map_err(unavailable)?;
    let intent_root = storage::root(&ForgeEventBatch::of_one(intent_event.clone()))?;
    let request = SemanticRequest::build(
        fgit_authority::RECEIVE_ADMISSION_SCHEMA,
        context.object_format,
        true,
        Vec::new(),
        Vec::new(),
        vec![
            ScopedEntry::new(
                AsciiSlug::from_static("forge"),
                AsciiSlug::from_static("plane-channel.message-sha256.v1"),
                &record.message_sha256,
            )?,
            ScopedEntry::new(
                AsciiSlug::from_static("forge"),
                AsciiSlug::from_static("plane-channel.intent-root.v1"),
                intent_root.bytes().as_bytes(),
            )?,
        ],
    )?;
    Ok((
        intent_event,
        SealAttempt {
            tenant_id: context.tenant_id,
            repository_id: context.repository_id,
            authenticated_principal_id: context.principal_id,
            idempotency_key: context.idempotency_key.clone(),
            request,
        },
    ))
}

/// Atomically advance `key_id`'s canonical high-water sequence and publish a
/// sponsored agent-credential revocation in one `RepositoryAuthorityHead` RCR.
///
/// Refused messages (replayed, reordered, invalid intent) return before any
/// seal or head mutation, leaving both authority head and high-water unchanged.
pub async fn admit_plane_revoke_agent_credential_async<S, P, F>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    record: &NativePlaneChannelEvent,
    command: &AgentCredentialCommand,
    limits: AdmissionLimits,
    projection: &P,
    before_publish: &F,
) -> Result<(TxId, TerminalOutcome), PlaneAdmissionRefusal>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
    F: Fn() -> Result<(), ()> + Sync,
{
    limits.validate()?;
    projection.merge_checkpoint(cx).map_err(unavailable)?;
    let Some(plane_key_id) = PlaneKeyId::from_key_id(&record.key_id) else {
        return Err(PlaneAdmissionRefusal::IntentRefused(
            RefusalCode::EvidenceInvalid,
        ));
    };
    let (intent_event, attempt) = revoke_proposal(context, record, command)?;
    let (tx_id, _) = attempt.derive().map_err(AdmissionError::from)?;
    if !matches!(
        projection.admission_authentication(),
        Some(crate::evidence::AdmissionAuthentication::OperatorAssertion)
    ) {
        return Err(PlaneAdmissionRefusal::IntentRefused(
            RefusalCode::ProtectedRefTransitionDenied,
        ));
    }

    for _ in 0..limits.max_cas_replans {
        projection.merge_checkpoint(cx).map_err(unavailable)?;
        let (basis, receipt, authenticated) =
            crate::read_basis_async(store, cx, &context.head_key).await?;
        let cumulative = match projection
            .collect_cumulative_outcomes_async(store, cx, &context.head_key, &authenticated)
            .await
        {
            Ok(cumulative) => cumulative,
            Err(error) => return Err(AdmissionError::from(error).into()),
        };
        if cumulative.observed() != receipt.token() {
            continue;
        }
        let cancelled = || projection.merge_checkpoint(cx).is_err();

        // 1. Check canonical per-key high-water mark on the deciding basis BEFORE
        //    any seal or mutation. A replayed or reordered sequence never writes.
        let current_hw = read_high_water_at(store, cx, &basis, &record.key_id, &cancelled).await?;
        let next_plane_version = match current_hw {
            Some((ver, hw)) => {
                if record.sequence == hw {
                    return Err(PlaneAdmissionRefusal::Replayed {
                        sequence: record.sequence,
                        high_water: hw,
                    });
                }
                if record.sequence < hw {
                    return Err(PlaneAdmissionRefusal::Reordered {
                        sequence: record.sequence,
                        high_water: hw,
                    });
                }
                ver.next()
                    .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?
            }
            None => AggregateVersion::FIRST,
        };

        // 2. Validate the revocation intent on the EXACT same deciding basis
        //    matching `agent_credentials::Validation::validate`.
        let config = fgit_authority::read_repository_incarnation_configuration_async(
            store,
            cx,
            &basis.body().configuration_root,
        )
        .await
        .map_err(AdmissionError::from)?;
        let grant = command.action.grant();
        if grant.tenant != context.tenant_id
            || grant.repository != basis.body().repository_id
            || grant.incarnation != config.repository_incarnation_id
        {
            return Err(PlaneAdmissionRefusal::IntentRefused(
                RefusalCode::ProtectedRefTransitionDenied,
            ));
        }
        let policy = protection::read_at(store, cx, &basis, &cancelled).await?;
        if policy
            .protection()
            .is_some_and(|p| !p.administrators.contains(&context.principal_id))
        {
            return Err(PlaneAdmissionRefusal::IntentRefused(
                RefusalCode::ProtectedRefTransitionDenied,
            ));
        }
        let states = agent_credentials::read_all_at(store, cx, &basis, &cancelled).await?;
        let current_cred = states.iter().find(|s| s.id == command.id);
        if current_cred.is_none_or(|state| {
            state.revoked
                || state.grant != *grant
                || state.source_scope.as_ref() != command.action.source_scope()
                || state.version != AggregateVersion::FIRST
                || command.expected_version != fgit_forge::ExpectedVersion::Exactly(state.version)
        }) {
            return Err(PlaneAdmissionRefusal::IntentRefused(
                RefusalCode::EvidenceStale,
            ));
        }

        let snapshot = projection
            .snapshot_async(store, cx, &basis, &authenticated)
            .await
            .map_err(|e| match e {
                crate::ProjectionFailure::Unavailable(code)
                | crate::ProjectionFailure::Refuse(code) => unavailable(code),
            })?;
        let resolved = projection
            .resolve_merge_basis_async(store, cx, &basis, &authenticated)
            .await
            .map_err(|e| match e {
                crate::ProjectionFailure::Unavailable(code)
                | crate::ProjectionFailure::Refuse(code) => unavailable(code),
            })?;
        if resolved.refs.refs() != &snapshot.refs
            || resolved.refs.head_target() != snapshot.head_target.as_ref()
            || storage::load_forge_positions(store, cx, &basis).await? != resolved.forge
        {
            continue;
        }

        // 3. Seal the verified transaction (idempotent across pre-commit crashes)
        //    and prepare the coupled 2-event batch `[plane_seq, revoke_cred]`.
        let _sealed = fgit_authority::seal_request_async(store, cx, &attempt)
            .await
            .map_err(AdmissionError::from)?;
        match fgit_authority::resolve_outcome_with_cumulative_async(
            store,
            cx,
            &context.head_key,
            receipt.token(),
            context.tenant_id,
            context.repository_id,
            tx_id,
            &cumulative,
        )
        .await
        .map_err(AdmissionError::from)?
        {
            Some(OutcomeLookup::Decided(TerminalOutcome {
                outcome: fgit_types::DecisionOutcome::Refused { code, .. },
                ..
            })) => {
                return Err(PlaneAdmissionRefusal::IntentRefused(code));
            }
            Some(OutcomeLookup::Decided(_)) => {
                // Already committed at an earlier head; loop back so the high-water
                // check refuses cleanly if somehow raced.
                continue;
            }
            Some(OutcomeLookup::Undecided) => {}
            None => continue,
        }

        let plane_event = ForgeEvent {
            aggregate: AggregateId::PlaneChannelKey(plane_key_id),
            version: next_plane_version,
            payload: ForgeEventPayload::PlaneChannelSequenceAdvancedNative(record.clone()),
        };
        let plane_label = storage::aggregate_label(plane_event.aggregate)?;
        let cred_label = storage::aggregate_label(AggregateId::AgentCredential(
            AgentCredentialId::try_new(*command.id.as_bytes())
                .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?,
        ))?;
        let empty_closure = PermittedObjectClosure::default();
        let validated_closure = ValidatedClosure {
            object_closure_root: crate::permitted_object_closure_root(&empty_closure)
                .map_err(unavailable)?,
            objects: BTreeSet::new(),
        };
        let mut prepared = prepare_coupled_events(
            context,
            CoupledForgeEvents {
                events: ForgeEventBatch {
                    events: vec![plane_event, intent_event.clone()],
                },
                kinds: vec![
                    ForgeEventKind::PlaneChannelSequenceAdvanced {
                        channel: ForgeEntityId::new(plane_label),
                    },
                    ForgeEventKind::AgentCredentialChanged {
                        credential: ForgeEntityId::new(cred_label),
                    },
                ],
                refs: BTreeMap::new(),
            },
            &validated_closure,
            tx_id,
            &attempt,
            &basis,
            &resolved,
        )
        .map_err(PlaneAdmissionRefusal::IntentRefused)?;

        if let Some(authentication) = projection.admission_authentication() {
            prepared.evidence =
                crate::evidence::DecisionEvidenceBodies::derive_with_authentication(
                    context,
                    &basis,
                    &prepared.request,
                    &prepared.fold,
                    authentication,
                )
                .map_err(unavailable)?;
            prepared.materialization.record.principal_snapshot_id = prepared
                .evidence
                .principal_snapshot()
                .id()
                .map_err(unavailable)?;
            prepared.materialization.record.policy_decision_root = prepared
                .evidence
                .policy_decision()
                .root()
                .map_err(unavailable)?;
        }

        // 4. Stage immutable bodies, check failpoint hook, then publish atomically!
        stage_prepared(store, cx, &prepared).await?;
        projection
            .merge_publication_checkpoint(cx)
            .map_err(unavailable)?;
        if before_publish().is_err() {
            return Err(PlaneAdmissionRefusal::InterruptedBeforePublication);
        }

        let mut plan = PublicationPlan::open(basis.clone()).map_err(AdmissionError::from)?;
        plan.commit(prepared.materialization.record);
        let publication = plan
            .seal(
                &CryptoBodyIdentity,
                prepared.materialization.roots,
                &cumulative,
                receipt.token(),
            )
            .map_err(AdmissionError::from)?;
        projection
            .merge_publication_checkpoint(cx)
            .map_err(unavailable)?;
        if let Some(outcome) = crate::outcome_after_publish_async(
            store,
            cx,
            context,
            receipt.token(),
            &publication,
            &cumulative,
        )
        .await?
        {
            return Ok((tx_id, outcome));
        }
    }

    Err(AdmissionError::CasReplanLimitExceeded {
        limit: limits.max_cas_replans,
    }
    .into())
}
