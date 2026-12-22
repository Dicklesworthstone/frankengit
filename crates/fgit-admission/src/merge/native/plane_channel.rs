//! Atomic canonical admission for signed web-plane channel intents
//! (frankengit-epic-zy8q.25).
//!
//! Each accepted message advances its sender key's canonical high-water
//! sequence stream and applies its typed intent in ONE ForgeEventBatch,
//! ONE RepositoryCommitRecord, and ONE conditional replacement of
//! RepositoryAuthorityHead. Refused messages return before publication and
//! leave both the authority head and the high-water sequence unchanged.

use std::collections::BTreeMap;

use fgit_authority::{
    AsyncAuthorityStore, IdempotencyKey, OutcomeLookup, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::{PublicationBasis, PublicationPlan, PublicationVerdict};
use fgit_codec::CryptoBodyIdentity;
use fgit_crypto::sha256_digest;
use fgit_forge::event::account::{AccountAction, AccountCommand};
use fgit_forge::event::agent_credential::AgentCredentialCommand;
use fgit_forge::event::plane_channel::{NativePlaneChannelEvent, PlaneKeyId};
use fgit_forge::event::principal_token::{PrincipalTokenAction, PrincipalTokenCommand};
use fgit_forge::{
    AggregateId, AggregateVersion, ExpectedVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
};
use fgit_reference::intent::{ForgeEntityId, ForgeEventKind};
use fgit_types::{AsciiSlug, RefusalCode, TxId};

use super::super::prepare::{CoupledForgeEvents, prepare_coupled_events};
use super::metadata::MetadataValidation;
use super::{
    NativeMergeProjection, PreparationFailure, accounts, agent_credentials, principal_tokens,
    stage_prepared, storage, unavailable,
};
use crate::{AdmissionContext, AdmissionError, AdmissionLimits, ProjectionFailure};

/// Closed set of ordinary canonical commands that can accompany a plane
/// sequence advance. These commands use the same domain validators as their
/// trusted-local counterparts; the channel adds no independent account rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlaneCommand {
    Account(AccountCommand),
    PrincipalToken(PrincipalTokenCommand),
    AgentCredential(AgentCredentialCommand),
}

impl PlaneCommand {
    /// Exact signed intent spelling for this action. Token rotation has no
    /// admitted plane intent and remains unavailable through this channel.
    #[must_use]
    pub const fn intent_kind(&self) -> Option<&'static str> {
        match self {
            Self::Account(command) => match command.action {
                AccountAction::Create { .. } => Some("create_account"),
                AccountAction::UpdateAttribution { .. } => Some("update_account_attribution"),
                AccountAction::StartSession { .. } => Some("start_account_session"),
                AccountAction::EndSession { .. } => Some("end_account_session"),
                AccountAction::EndAllSessions { .. } => Some("end_all_account_sessions"),
                AccountAction::AddSshKey { .. } => Some("add_account_ssh_key"),
                AccountAction::RemoveSshKey { .. } => Some("remove_account_ssh_key"),
                AccountAction::SetReadOnly { .. }
                | AccountAction::RestoreActive { .. }
                | AccountAction::RequestClose { .. }
                | AccountAction::CancelClose { .. }
                | AccountAction::CommitDeletion { .. } => None,
            },
            Self::PrincipalToken(command) => match command.action {
                PrincipalTokenAction::Create { .. } => Some("create_account_token"),
                PrincipalTokenAction::Revoke { .. } => Some("revoke_account_token"),
                PrincipalTokenAction::Rotate { .. } => None,
            },
            Self::AgentCredential(command) => Some(if command.action.is_issue() {
                "create_agent_credential"
            } else {
                "revoke_agent_credential"
            }),
        }
    }

    fn proposed_event(&self, actor: fgit_types::PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        match self {
            Self::Account(command) => command.proposed_event(actor),
            Self::PrincipalToken(command) => command.proposed_event(actor),
            Self::AgentCredential(command) => command.proposed_event(actor),
        }
    }

    fn from_event(event: &ForgeEvent) -> Option<(Self, fgit_types::PrincipalId)> {
        let expected_version = if event.version == AggregateVersion::FIRST {
            ExpectedVersion::NewStream
        } else {
            ExpectedVersion::Exactly(AggregateVersion::try_new(event.version.get() - 1)?)
        };
        match (event.aggregate, &event.payload) {
            (AggregateId::Account(number), ForgeEventPayload::AccountChangedNative(change)) => {
                Some((
                    Self::Account(AccountCommand {
                        number,
                        expected_version,
                        action: change.action.clone(),
                    }),
                    change.actor,
                ))
            }
            (
                AggregateId::PrincipalToken(number),
                ForgeEventPayload::PrincipalTokenChangedNative(change),
            ) => Some((
                Self::PrincipalToken(PrincipalTokenCommand {
                    number,
                    expected_version,
                    action: change.action.clone(),
                }),
                change.actor,
            )),
            (
                AggregateId::AgentCredential(id),
                ForgeEventPayload::AgentCredentialChangedNative(change),
            ) => Some((
                Self::AgentCredential(AgentCredentialCommand {
                    id,
                    expected_version,
                    action: change.action.clone(),
                }),
                change.actor,
            )),
            _ => None,
        }
    }

    fn reference_kind(&self, event: &ForgeEvent) -> Result<ForgeEventKind, AdmissionError> {
        let entity = ForgeEntityId::new(storage::aggregate_label(event.aggregate)?);
        Ok(match self {
            Self::Account(_) => ForgeEventKind::AccountChanged { account: entity },
            Self::PrincipalToken(_) => ForgeEventKind::PrincipalTokenChanged { token: entity },
            Self::AgentCredential(_) => {
                ForgeEventKind::AgentCredentialChanged { credential: entity }
            }
        })
    }
}

/// Typed refusal from canonical plane-channel admission.
#[derive(Debug)]
pub enum PlaneAdmissionRefusal {
    /// Sequence equals the key's committed canonical high-water mark.
    Replayed { sequence: u64, high_water: u64 },
    /// Sequence is strictly below the key's committed canonical high-water mark.
    Reordered { sequence: u64, high_water: u64 },
    /// The underlying canonical intent was refused on the deciding basis.
    IntentRefused(RefusalCode),
    /// An actual terminal decision for the exact derived sealed request.
    /// Preflight validation refusals must never use this variant.
    TerminalIntentRefused {
        tx_id: TxId,
        outcome: TerminalOutcome,
    },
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

/// Derive the canonical admission IdempotencyKey from (key_id, sequence, body_digest)
/// so every accepted plane message's terminal outcome is recoverable through the
/// ordinary fg outcome path with zero second effect.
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
/// [PlaneChannelSequenceAdvancedNative, supported intent event] with distinct aggregates.
#[must_use]
pub(in crate::merge) fn is_valid_coupled_plane_batch(batch: &ForgeEventBatch) -> bool {
    let [first, second] = batch.events.as_slice() else {
        return false;
    };
    let (
        AggregateId::PlaneChannelKey(key_id),
        ForgeEventPayload::PlaneChannelSequenceAdvancedNative(record),
    ) = (first.aggregate, &first.payload)
    else {
        return false;
    };
    let Some((command, actor)) = PlaneCommand::from_event(second) else {
        return false;
    };
    record.validate().is_ok()
        && PlaneKeyId::from_key_id(&record.key_id) == Some(key_id)
        && command.intent_kind() == Some(record.intent_kind.as_str())
        && command.proposed_event(actor).as_ref() == Ok(second)
        && first.aggregate != second.aggregate
}

/// Independently bind the two proposed effects to the original signed message
/// commitment and command seal before the common fold can prepare them.
pub(in crate::merge) fn verify_coupled_plane_seal(
    context: &AdmissionContext,
    batch: &ForgeEventBatch,
    attempt: &SealAttempt,
) -> Result<(), RefusalCode> {
    if !is_valid_coupled_plane_batch(batch) || !attempt.request.ref_commands().is_empty() {
        return Err(RefusalCode::EvidenceInvalid);
    }
    let [first, second] = batch.events.as_slice() else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    let ForgeEventPayload::PlaneChannelSequenceAdvancedNative(record) = &first.payload else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    let (command, actor) = PlaneCommand::from_event(second).ok_or(RefusalCode::EvidenceInvalid)?;
    if actor != context.principal_id {
        return Err(RefusalCode::EvidenceInvalid);
    }
    let (expected_event, expected_attempt) =
        proposal(context, record, &command).map_err(|_| RefusalCode::EvidenceInvalid)?;
    if expected_event != *second || expected_attempt != *attempt {
        return Err(RefusalCode::EvidenceInvalid);
    }
    Ok(())
}

/// Read the canonical committed high-water (aggregate_version, sequence) for
/// key_id at one authenticated PublicationBasis. Returns Ok(None) if this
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
    Ok(read_latest_message_at(store, cx, basis, key_id, cancelled)
        .await?
        .map(|(version, record)| (version, record.sequence)))
}

/// Read the last accepted signed frame at this exact authenticated basis.
/// The record contains no assertion body, token digest, or credential secret.
pub async fn read_latest_message_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    key_id: &str,
    cancelled: &C,
) -> Result<Option<(AggregateVersion, NativePlaneChannelEvent)>, AdmissionError>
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
    let positions = storage::load_forge_positions_in(store, cx, basis, cancelled).await?;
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
    Ok(Some((event.version, record.clone())))
}

/// Prove that a scoped recovered seal committed this exact plane message in
/// the history of `basis`. A matching ordinary idempotency-key string alone
/// never proves plane provenance. No newer head or accelerator can supply the
/// answer, and missing historical evidence is an error, not a false abort.
pub async fn read_committed_message_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    seal: &fgit_codec::TransactionSealBody,
    key_id: &str,
    sequence: u64,
    message_sha256: &[u8; 32],
    cancelled: &C,
) -> Result<bool, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if seal.repository_id != basis.body().repository_id {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let mut successor = basis.body().clone();
    let mut walked = 0;
    loop {
        let step = fgit_chronicle::read_history_step_async(
            store,
            cx,
            &successor,
            &mut walked,
            fgit_authority::MAX_REPLAY_BATCHES,
            cancelled,
        )
        .await
        .map_err(|_| {
            unavailable(if cancelled() {
                RefusalCode::CancellationInProgress
            } else {
                RefusalCode::EvidenceInvalid
            })
        })?;
        match step {
            fgit_chronicle::HistoryStep::Genesis => return Ok(false),
            fgit_chronicle::HistoryStep::Checkpoint { predecessor, .. } => {
                successor = predecessor.body().clone();
            }
            fgit_chronicle::HistoryStep::Decision { predecessor, batch } => {
                if let Some(record) = batch
                    .committed_rcrs
                    .iter()
                    .find(|rcr| rcr.tx_id == seal.tx_id)
                {
                    if record.canonical_request_digest != seal.canonical_request_digest {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                    let events = storage::read_events(
                        store,
                        cx,
                        seal.repository_id,
                        record.forge_event_batch_root,
                    )
                    .await?;
                    if cancelled() {
                        return Err(unavailable(RefusalCode::CancellationInProgress));
                    }
                    return Ok(events.events.iter().any(|event| {
                        matches!(&event.payload,
                            ForgeEventPayload::PlaneChannelSequenceAdvancedNative(message)
                            if message.key_id == key_id && message.sequence == sequence
                                && message.message_sha256 == *message_sha256)
                    }));
                }
                successor = predecessor.body().clone();
            }
        }
    }
}

/// Build the deterministic SealAttempt binding a plane channel message digest
/// and its ordinary canonical command. The recorded intent kind must describe
/// the exact command action, even for callers below the wire decoder.
pub fn proposal(
    context: &AdmissionContext,
    record: &NativePlaneChannelEvent,
    command: &PlaneCommand,
) -> Result<(ForgeEvent, SealAttempt), AdmissionError> {
    record
        .validate()
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if command.intent_kind() != Some(record.intent_kind.as_str()) {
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
                record.message_sha256,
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

/// Legacy revocation entrypoint. Preserve the original command and seal bytes
/// while sharing the same command validation and publication machinery.
pub fn revoke_proposal(
    context: &AdmissionContext,
    record: &NativePlaneChannelEvent,
    command: &AgentCredentialCommand,
) -> Result<(ForgeEvent, SealAttempt), AdmissionError> {
    if !command.action.is_revocation() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    proposal(
        context,
        record,
        &PlaneCommand::AgentCredential(command.clone()),
    )
}

/// Atomically advance key_id's canonical high-water sequence and publish an
/// ordinary account or credential command in one RepositoryAuthorityHead RCR.
///
/// Refused messages (replayed, reordered, invalid intent) return before any
/// seal or head mutation, leaving both authority head and high-water unchanged.
pub async fn admit_plane_command_async<S, P, F>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    record: &NativePlaneChannelEvent,
    command: &PlaneCommand,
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
    let (intent_event, attempt) = proposal(context, record, command)?;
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

        // 2. Reuse the ordinary metadata authentication and domain validators
        //    on this exact deciding basis. A sponsored agent's principal cannot
        //    masquerade as an operator by sending an assertion.
        agent_credentials::validate_metadata_at(
            store,
            cx,
            context,
            &basis,
            &intent_event,
            projection,
        )
        .await
        .map_err(map_preparation_refusal)?;
        let validated_closure = match command {
            PlaneCommand::Account(_) => {
                let validation = accounts::AccountValidation;
                <accounts::AccountValidation as MetadataValidation<S, P>>::precheck(
                    &validation,
                    &snapshot,
                )
                .map_err(map_projection_refusal)?;
                validation
                    .validate(
                        store,
                        cx,
                        &basis,
                        &authenticated,
                        &snapshot,
                        &resolved,
                        &intent_event,
                        projection,
                    )
                    .await
            }
            PlaneCommand::PrincipalToken(_) => {
                let validation = principal_tokens::PrincipalTokenValidation;
                <principal_tokens::PrincipalTokenValidation as MetadataValidation<S, P>>::precheck(
                    &validation,
                    &snapshot,
                )
                .map_err(map_projection_refusal)?;
                validation
                    .validate(
                        store,
                        cx,
                        &basis,
                        &authenticated,
                        &snapshot,
                        &resolved,
                        &intent_event,
                        projection,
                    )
                    .await
            }
            PlaneCommand::AgentCredential(_) => {
                let validation = agent_credentials::Validation {
                    tenant: context.tenant_id,
                };
                <agent_credentials::Validation as MetadataValidation<S, P>>::precheck(
                    &validation,
                    &snapshot,
                )
                .map_err(map_projection_refusal)?;
                validation
                    .validate(
                        store,
                        cx,
                        &basis,
                        &authenticated,
                        &snapshot,
                        &resolved,
                        &intent_event,
                        projection,
                    )
                    .await
            }
        }
        .map_err(map_preparation_refusal)?;

        // 3. Seal the verified transaction (idempotent across pre-commit crashes)
        //    and prepare the coupled 2-event batch [plane_seq, command].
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
            Some(OutcomeLookup::Decided(
                outcome @ TerminalOutcome {
                    outcome: fgit_types::DecisionOutcome::Refused { .. },
                    ..
                },
            )) => {
                return Err(PlaneAdmissionRefusal::TerminalIntentRefused { tx_id, outcome });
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
                    command.reference_kind(&intent_event)?,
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
        if prepared.materialization.roots.ref_root != basis.body().ref_root
            || prepared.refs != resolved.refs
            || !prepared
                .fold
                .effects()
                .is_some_and(|effects| effects.refs.is_empty())
        {
            return Err(unavailable(RefusalCode::InternalInvariantBreach).into());
        }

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

        // 4. Stage immutable bodies, check failpoint hook, then publish atomically.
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
        // The ordinary admission helper deliberately recovers a terminal
        // result even when another attempt published it. Credential issuance
        // cannot erase that distinction: only the attempt that wins this CAS
        // may return its one-time secret. Two identical requests can both pass
        // the high-water check before either publishes.
        match fgit_chronicle::publish_with_cumulative_async(
            store,
            cx,
            &context.head_key,
            receipt.token(),
            &publication,
            context.tenant_id,
            &cumulative,
        )
        .await
        .map_err(AdmissionError::from)?
        {
            PublicationVerdict::Published(_) => {
                if let OutcomeLookup::Decided(outcome) = fgit_authority::resolve_outcome_async(
                    store,
                    cx,
                    &context.head_key,
                    context.tenant_id,
                    context.repository_id,
                    tx_id,
                )
                .await
                .map_err(AdmissionError::from)?
                {
                    return Ok((tx_id, outcome));
                }
            }
            PublicationVerdict::Lost(_) | PublicationVerdict::AlreadyDecided { .. } => {
                // A concurrent winner may have committed this exact request.
                // Re-read its canonical high-water before any further attempt;
                // an already committed sequence yields replay/reorder rather
                // than another credential. An unrelated winner still permits
                // replanning this same sealed request against the new head.
                // Ordinary read-only transaction recovery remains available.
            }
        }
    }

    Err(AdmissionError::CasReplanLimitExceeded {
        limit: limits.max_cas_replans,
    }
    .into())
}

/// Compatibility wrapper for the channel's original revocation operation.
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
    if !command.action.is_revocation() {
        return Err(PlaneAdmissionRefusal::IntentRefused(
            RefusalCode::EvidenceInvalid,
        ));
    }
    admit_plane_command_async(
        store,
        cx,
        context,
        record,
        &PlaneCommand::AgentCredential(command.clone()),
        limits,
        projection,
        before_publish,
    )
    .await
}

fn map_projection_refusal(error: ProjectionFailure) -> PlaneAdmissionRefusal {
    match error {
        ProjectionFailure::Refuse(code) => PlaneAdmissionRefusal::IntentRefused(code),
        ProjectionFailure::Unavailable(code) => unavailable(code).into(),
    }
}

fn map_preparation_refusal(error: PreparationFailure) -> PlaneAdmissionRefusal {
    match error {
        PreparationFailure::Projection(error) => map_projection_refusal(error),
        PreparationFailure::Admission(error) => PlaneAdmissionRefusal::Admission(error),
    }
}

#[cfg(test)]
mod tests;
