//! Sealed, principal-attributed, epoch-checked admission and authenticated
//! reads for canonical hidden-ref policies (`frankengit-hidden-refs-no-command-3g7ns`).
//!
//! Hidden-ref policies live in `RepositoryIncarnationConfiguration.policy_root`
//! and coexist with `ReviewProtection` in BOTH installation orders:
//! - Installing hidden refs BEFORE branch protection keeps hidden refs intact
//!   when `ReviewProtection` later advances `policy_epoch` via
//!   `seal_policy_configuration_async`.
//! - Installing hidden refs AFTER branch protection requires an administrator
//!   named in the current `ReviewProtection` and preserves
//!   `forge_position_root` untouched.
//! - Every transition goes through ordinary `seal_request_async` + CAS
//!   publication with a real `PrincipalSnapshotRecord`, real
//!   `canonical_request_digest`, idempotency replay/conflict enforcement, and
//!   exact `expected_epoch` concurrency control.

use fgit_authority::{
    AsyncAuthorityStore, OutcomeLookup, PutOutcome, ScopedEntry, SealAttempt, SemanticRequest,
    TerminalOutcome,
};
use fgit_chronicle::{HistoryStep, HistoryStepRefusal, PublicationBasis, read_history_step_async};
use fgit_codec::{DecodeLimits, HiddenRefPolicyBody, encode_body};
use fgit_forge::ForgeEventBatch;
use fgit_types::{
    AsciiSlug, Digest, PolicyEpoch, PrincipalId, RefusalCode, RepositoryAuthorityHeadId,
};
use fgit_wire::WireLimits;
use fgit_wire::visibility::RefVisibility;

use super::{
    NativeMergeProjection, OBJECT_CLOSURE_NAMESPACE, live, read_at,
    require_non_agent_publication_at, storage, unavailable,
};
use crate::evidence::{PolicyDecisionEvidence, PrincipalSnapshotRecord, evidence_root};
use crate::{AdmissionContext, AdmissionError, AdmissionLimits, ProjectionFailure};

const PRINCIPAL_SNAPSHOT_NAMESPACE: &[u8] = b"frankengit/admission/principal-snapshot/v1/";
const POLICY_DECISION_NAMESPACE: &[u8] = b"frankengit/admission/policy-decision/v1/";
const MAX_HISTORY_STEPS: usize = 4096;

/// Exact-epoch canonical command installing or clearing a repository's
/// hidden-ref visibility policy (`fg hidden-refs set`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HiddenRefPolicyCommand {
    pub expected_epoch: PolicyEpoch,
    /// `None` clears the policy (`--clear`); `Some(body)` installs the exact
    /// ordered hide/unhide rule list (`RefVisibility::push_rule` grammar).
    pub policy: Option<HiddenRefPolicyBody>,
}

impl HiddenRefPolicyCommand {
    /// Validates rule syntax, ordering bounds, and non-empty rule set when
    /// `policy` is `Some`.
    pub fn validate(&self) -> Result<(), RefusalCode> {
        if let Some(body) = &self.policy {
            if body.rules.is_empty() {
                return Err(RefusalCode::EvidenceInvalid);
            }
            let limits = WireLimits::default();
            let mut visibility = RefVisibility::new();
            for rule in &body.rules {
                visibility
                    .push_rule(rule, &limits)
                    .map_err(|_| RefusalCode::EvidenceInvalid)?;
            }
            encode_body(body).map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        }
        Ok(())
    }

    fn canonical_seal_payload(&self) -> Result<Vec<u8>, RefusalCode> {
        self.validate()?;
        let mut payload = Vec::new();
        payload.extend_from_slice(&self.expected_epoch.get().to_be_bytes());
        match &self.policy {
            None => payload.push(0),
            Some(body) => {
                payload.push(1);
                let frame = encode_body(body).map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
                payload.extend_from_slice(&frame);
            }
        }
        Ok(payload)
    }
}

/// Authenticated snapshot of a repository's current hidden-ref policy, epoch,
/// and the principal who installed or cleared it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HiddenRefPolicyState {
    pub source_head: RepositoryAuthorityHeadId,
    pub policy_epoch: PolicyEpoch,
    pub policy_root: Option<Digest>,
    pub rules: Vec<Vec<u8>>,
    /// Principal who authored the most recent hidden-ref policy transition, or
    /// `None` if never configured or created by a legacy test helper without a
    /// stored `PrincipalSnapshotRecord`.
    pub updated_by: Option<PrincipalId>,
}

/// Derive the deterministic canonical [`SealAttempt`] for a hidden-ref policy
/// command. Same key + same epoch/rules recovers the original decision; same
/// key + different epoch/rules fails closed on `seal_request_async`.
pub fn hidden_ref_policy_proposal(
    context: &AdmissionContext,
    command: &HiddenRefPolicyCommand,
) -> Result<SealAttempt, AdmissionError> {
    if context.principal_id.as_bytes() == &[0; 16] {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let payload = command.canonical_seal_payload().map_err(unavailable)?;
    let request = SemanticRequest::build(
        fgit_authority::RECEIVE_ADMISSION_SCHEMA,
        context.object_format,
        true,
        Vec::new(),
        Vec::new(),
        vec![ScopedEntry::new(
            AsciiSlug::from_static("forge"),
            AsciiSlug::from_static("hidden-ref-policy.v1"),
            payload,
        )?],
    )?;
    Ok(SealAttempt {
        tenant_id: context.tenant_id,
        repository_id: context.repository_id,
        authenticated_principal_id: context.principal_id,
        idempotency_key: context.idempotency_key.clone(),
        request,
    })
}

/// Admit a sealed, principal-attributed, epoch-checked hidden-ref policy
/// update (`set` or `--clear`) through conditional replacement of
/// `RepositoryAuthorityHead`.
///
/// Coexists with `ReviewProtection` in BOTH installation orders:
/// - When branch protection is already installed, ONLY a current administrator
///   listed in `ReviewProtection.administrators` is authorized, and
///   `forge_position_root` is preserved untouched.
/// - When branch protection is absent, any non-agent authenticated operator
///   may install or clear the policy.
/// - Replaying the same idempotency key with identical inputs recovers the
///   first terminal outcome; reusing the key with different rules or epoch
///   fails closed.
pub async fn admit_hidden_ref_policy_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &HiddenRefPolicyCommand,
    limits: AdmissionLimits,
    projection: &P,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    limits.validate()?;
    command.validate().map_err(unavailable)?;
    let attempt = hidden_ref_policy_proposal(context, command)?;
    let (_, seal_body) = attempt.derive()?;
    projection.merge_checkpoint(cx).map_err(unavailable)?;

    let admission = fgit_authority::seal_request_async(store, cx, &attempt).await?;
    let tx_id = admission.tx_id();

    for _ in 0..limits.max_cas_replans {
        projection.merge_checkpoint(cx).map_err(unavailable)?;
        let (basis, receipt, authenticated) =
            crate::read_basis_async(store, cx, &context.head_key).await?;
        let cumulative = match projection
            .collect_cumulative_outcomes_async(store, cx, &context.head_key, &authenticated)
            .await
        {
            Ok(cumulative) => cumulative,
            Err(error) => {
                if crate::collect_terminal_retryable(&error)
                    && let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
                        store,
                        cx,
                        &context.head_key,
                        context.tenant_id,
                        context.repository_id,
                        tx_id,
                    )
                    .await?
                {
                    return Ok(terminal);
                }
                return Err(error.into());
            }
        };
        if cumulative.observed() != receipt.token() {
            continue;
        }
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
        .await?
        {
            Some(OutcomeLookup::Decided(outcome)) => return Ok(outcome),
            Some(OutcomeLookup::Undecided) => {}
            None => continue,
        }

        let cancelled = || projection.merge_checkpoint(cx).is_err();
        let prior = basis.body();

        let refusal_code: Option<RefusalCode> = 'validate: {
            if let Err(failure) = require_non_agent_publication_at(
                store,
                cx,
                &basis,
                Some(context.principal_id),
                projection.admission_authentication(),
                &cancelled,
            )
            .await
            {
                match failure {
                    ProjectionFailure::Refuse(code) => break 'validate Some(code),
                    ProjectionFailure::Unavailable(code) => return Err(unavailable(code)),
                }
            }
            if prior.policy_epoch != command.expected_epoch {
                break 'validate Some(RefusalCode::EvidenceStale);
            }
            let prot_state = read_at(store, cx, &basis, &cancelled).await?;
            if let Some(prot) = prot_state.protection()
                && !prot.administrators.contains(&context.principal_id)
            {
                break 'validate Some(RefusalCode::ProtectedRefTransitionDenied);
            }
            None
        };

        if let Some(code) = refusal_code {
            projection
                .merge_publication_checkpoint(cx)
                .map_err(unavailable)?;
            if let Some(outcome) = crate::publish_refusal_async(
                store,
                cx,
                context,
                &basis,
                receipt.token(),
                admission.seal_id(),
                tx_id,
                code,
                projection,
                &cumulative,
            )
            .await?
            {
                return Ok(outcome);
            }
            continue;
        }

        let existing_evidence =
            fgit_authority::read_repository_incarnation_configuration_evidence_async(
                store,
                cx,
                &prior.configuration_root,
            )
            .await?;
        let existing = existing_evidence.normalized();
        let policy_root = match &command.policy {
            Some(policy_body) => {
                Some(fgit_authority::stage_hidden_ref_policy_async(store, cx, policy_body).await?)
            }
            None => None,
        };
        if policy_root == existing.policy_root {
            // Replay-verified policy-epoch advance requires an actual change to
            // `configuration.policy_root`. Publish a canonical refusal so no
            // spurious no-op epoch advance is admitted.
            projection
                .merge_publication_checkpoint(cx)
                .map_err(unavailable)?;
            if let Some(outcome) = crate::publish_refusal_async(
                store,
                cx,
                context,
                &basis,
                receipt.token(),
                admission.seal_id(),
                tx_id,
                RefusalCode::EvidenceStale,
                projection,
                &cumulative,
            )
            .await?
            {
                return Ok(outcome);
            }
            continue;
        }

        let (carried_closure, object_closure_root) = storage::read_carried_object_closure(
            store,
            cx,
            &basis,
            existing.root_layout,
            &cancelled,
        )
        .await?;
        let closure_frame = fgit_codec::encode_body(&carried_closure)
            .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
        stage_immutable_bytes(
            store,
            cx,
            &storage::body_key(
                OBJECT_CLOSURE_NAMESPACE,
                prior.repository_id,
                object_closure_root,
            )?,
            &closure_frame,
        )
        .await?;

        let empty_event_root = storage::stage_body(
            store,
            cx,
            prior.repository_id,
            storage::EVENT_NAMESPACE,
            &ForgeEventBatch { events: Vec::new() },
        )
        .await?;
        let empty_outbox = crate::evidence::OutboxEffectBatch::empty()
            .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
        let empty_outbox_root = storage::stage_body(
            store,
            cx,
            prior.repository_id,
            super::super::history::OUTBOX_EFFECT_NAMESPACE,
            &empty_outbox,
        )
        .await?;

        let next_epoch = prior
            .policy_epoch
            .next()
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        let configuration_root = if let Some(before_gen_root) = existing.capability_revocation_root
        {
            let before_gen = fgit_authority::read_capability_revocation_generation_by_id_async(
                store,
                cx,
                fgit_authority::capability_revocation_generation_id_from_root(&before_gen_root),
            )
            .await
            .map_err(AdmissionError::from)?;
            let carried_gen = fgit_authority::CapabilityRevocationGenerationBody::try_new(
                context.tenant_id,
                prior.repository_id,
                existing.repository_incarnation_id,
                next_epoch,
                Some(before_gen.generation_id()),
                before_gen.body().revoked_capability_ids().to_vec(),
                empty_event_root,
            )
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
            let staged_gen = fgit_authority::stage_capability_revocation_generation_async(
                store,
                cx,
                &carried_gen,
            )
            .await
            .map_err(AdmissionError::from)?;
            fgit_authority::stage_revocation_aware_repository_incarnation_configuration_async(
                store,
                cx,
                &fgit_codec::RepositoryIncarnationConfigurationBodyV2_2 {
                    root_layout: existing.root_layout,
                    object_format: existing.object_format,
                    repository_incarnation_id: existing.repository_incarnation_id,
                    policy_root,
                    capability_revocation_root: Some(staged_gen.generation_root()),
                },
            )
            .await?
        } else if matches!(
            existing_evidence,
            fgit_authority::RepositoryIncarnationConfigurationEvidence::V2_2(_)
        ) {
            fgit_authority::stage_revocation_aware_repository_incarnation_configuration_async(
                store,
                cx,
                &fgit_codec::RepositoryIncarnationConfigurationBodyV2_2 {
                    root_layout: existing.root_layout,
                    object_format: existing.object_format,
                    repository_incarnation_id: existing.repository_incarnation_id,
                    policy_root,
                    capability_revocation_root: None,
                },
            )
            .await?
        } else {
            fgit_authority::stage_latest_repository_incarnation_configuration_async(
                store,
                cx,
                &fgit_codec::RepositoryIncarnationConfigurationBodyV2_1 {
                    root_layout: existing.root_layout,
                    object_format: existing.object_format,
                    repository_incarnation_id: existing.repository_incarnation_id,
                    policy_root,
                },
            )
            .await?
        };

        // Stage real PrincipalSnapshotRecord & PolicyDecisionEvidence so
        // `fg hidden-refs show` and transaction recovery name the exact actor.
        let principal_record = PrincipalSnapshotRecord::from_context(
            context,
            &basis,
            projection.admission_authentication(),
        );
        let principal_snapshot_id = principal_record.id().map_err(unavailable)?;
        let principal_bytes = principal_record
            .encode()
            .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
        let principal_digest = Digest::new(
            principal_snapshot_id.as_internal_object_id().algorithm(),
            *principal_snapshot_id.as_internal_object_id().digest(),
        );
        stage_immutable_bytes(
            store,
            cx,
            &storage::body_key(
                PRINCIPAL_SNAPSHOT_NAMESPACE,
                prior.repository_id,
                principal_digest,
            )?,
            &principal_bytes,
        )
        .await?;

        let policy_decision = PolicyDecisionEvidence::new(
            tx_id,
            seal_body.canonical_request_digest,
            principal_snapshot_id,
            prior.policy_epoch,
        );
        let policy_decision_root = evidence_root(&policy_decision).map_err(unavailable)?;
        let policy_decision_bytes = encode_body(&policy_decision)
            .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
        stage_immutable_bytes(
            store,
            cx,
            &storage::body_key(
                POLICY_DECISION_NAMESPACE,
                prior.repository_id,
                policy_decision_root,
            )?,
            &policy_decision_bytes,
        )
        .await?;

        projection
            .merge_publication_checkpoint(cx)
            .map_err(unavailable)?;

        let mut plan = fgit_chronicle::PublicationPlan::open(basis.clone())?;
        plan.commit(fgit_codec::RepositoryCommitRecord {
            repository_id: prior.repository_id,
            repository_sequence: basis
                .open_repository_sequence()
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?,
            parent_rcr_id: prior.latest_committed_rcr_id,
            tx_id,
            principal_snapshot_id,
            canonical_request_digest: seal_body.canonical_request_digest,
            ref_delta_root: empty_event_root,
            resulting_ref_root: prior.ref_root,
            object_closure_root,
            forge_event_batch_root: empty_event_root,
            resulting_forge_position_root: prior.forge_position_root,
            policy_epoch: prior.policy_epoch,
            policy_decision_root,
            invariant_evidence_root: empty_event_root,
            outbox_effect_root: empty_outbox_root,
            retention_delta_root: empty_event_root,
        });
        let roots = fgit_chronicle::ResultingRoots {
            policy_epoch: next_epoch,
            ..fgit_chronicle::ResultingRoots::carried_forward(&basis)
        };
        let publication = plan.seal(
            &fgit_codec::CryptoBodyIdentity,
            roots,
            &cumulative,
            receipt.token(),
        )?;
        let mut head = publication.head().clone();
        head.configuration_root = configuration_root;

        match fgit_authority::publish_decisions_with_cumulative_async(
            store,
            cx,
            &context.head_key,
            receipt.token(),
            publication.batch(),
            &head,
            context.tenant_id,
            &cumulative,
        )
        .await?
        {
            fgit_authority::PublicationOutcome::Published(_)
            | fgit_authority::PublicationOutcome::PredecessorMismatch => {
                if let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
                    store,
                    cx,
                    &context.head_key,
                    context.tenant_id,
                    context.repository_id,
                    tx_id,
                )
                .await?
                {
                    return Ok(terminal);
                }
            }
            fgit_authority::PublicationOutcome::AlreadyDecided { .. } => {
                if let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
                    store,
                    cx,
                    &context.head_key,
                    context.tenant_id,
                    context.repository_id,
                    tx_id,
                )
                .await?
                {
                    return Ok(terminal);
                }
            }
        }
    }

    if let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
        store,
        cx,
        &context.head_key,
        context.tenant_id,
        context.repository_id,
        tx_id,
    )
    .await?
    {
        return Ok(terminal);
    }
    Err(AdmissionError::CasReplanLimitExceeded {
        limit: limits.max_cas_replans,
    })
}

/// Read the repository's current hidden-ref policy rules, policy epoch, and the
/// principal who authored the most recent hidden-ref policy transition.
///
/// A stored policy body that cannot be read or validated fails closed.
pub async fn read_hidden_ref_policy_state_at<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<HiddenRefPolicyState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    live(cancelled)?;
    let config = fgit_authority::read_repository_incarnation_configuration_async(
        store,
        cx,
        &basis.body().configuration_root,
    )
    .await?;
    let rules = match config.policy_root {
        Some(policy_root) => {
            let body =
                fgit_authority::read_hidden_ref_policy_async(store, cx, &policy_root).await?;
            let limits = WireLimits::default();
            let mut visibility = RefVisibility::new();
            for rule in &body.rules {
                visibility
                    .push_rule(rule, &limits)
                    .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
            }
            body.rules
        }
        None => Vec::new(),
    };

    let mut updated_by = None;
    if basis.body().policy_epoch > PolicyEpoch::FIRST {
        let mut successor = basis.body().clone();
        let mut walked = 0usize;
        let repository = basis.body().repository_id;
        while successor.policy_epoch > PolicyEpoch::FIRST {
            live(cancelled)?;
            let (predecessor, batch) = match read_history_step_async(
                store,
                cx,
                &successor,
                &mut walked,
                MAX_HISTORY_STEPS,
                cancelled,
            )
            .await
            {
                Ok(HistoryStep::Genesis) => break,
                Ok(HistoryStep::Checkpoint { predecessor, .. }) => {
                    successor = predecessor.body().clone();
                    continue;
                }
                Ok(HistoryStep::Decision { predecessor, batch }) => (predecessor, batch),
                Err(HistoryStepRefusal::BoundExceeded { .. }) => {
                    return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
                }
                Err(err) => return Err(storage::history_step_refusal(err)),
            };
            if successor.configuration_root != predecessor.body().configuration_root {
                let after_cfg = fgit_authority::read_repository_incarnation_configuration_async(
                    store,
                    cx,
                    &successor.configuration_root,
                )
                .await?;
                let before_cfg = fgit_authority::read_repository_incarnation_configuration_async(
                    store,
                    cx,
                    &predecessor.body().configuration_root,
                )
                .await?;
                if after_cfg.policy_root != before_cfg.policy_root {
                    if let Some(record) = batch.committed_rcrs.last() {
                        let id = record.principal_snapshot_id.as_internal_object_id();
                        let digest = Digest::new(id.algorithm(), *id.digest());
                        if let Some(frame) = storage::read_frame(
                            store,
                            cx,
                            repository,
                            PRINCIPAL_SNAPSHOT_NAMESPACE,
                            digest,
                        )
                        .await?
                            && let Ok(snapshot) =
                                PrincipalSnapshotRecord::decode(&frame, DecodeLimits::DEFAULT)
                            && snapshot.id().ok() == Some(record.principal_snapshot_id)
                        {
                            updated_by = Some(snapshot.principal_id());
                        }
                    }
                    break;
                }
            }
            successor = predecessor.body().clone();
        }
    }

    Ok(HiddenRefPolicyState {
        source_head: basis.id(),
        policy_epoch: basis.body().policy_epoch,
        policy_root: config.policy_root,
        rules,
        updated_by,
    })
}

async fn stage_immutable_bytes<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    key: &fgit_authority::ImmutableKey,
    bytes: &[u8],
) -> Result<(), AdmissionError> {
    match store.put_if_absent(cx, key, bytes).await? {
        PutOutcome::Created | PutOutcome::IdenticalRetry => Ok(()),
        PutOutcome::Conflict => Err(unavailable(RefusalCode::EvidenceInvalid)),
    }
}
