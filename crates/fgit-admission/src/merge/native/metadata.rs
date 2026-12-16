//! Shared metadata-only canonical publication. PR and issue commands use this
//! exact seal/recovery/prepare/CAS loop; domain validators cannot move Git refs.
use super::super::NativeMergeBasis;
use super::{
    NativeMergeProjection, PreparationFailure, prepare_event, stage_prepared, storage, unavailable,
};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, ProjectionFailure,
    ValidatedClosure,
};
use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, OutcomeLookup, SealAttempt, TerminalOutcome,
};
use fgit_chronicle::{PublicationBasis, PublicationPlan};
use fgit_codec::CryptoBodyIdentity;
use fgit_forge::ForgeEvent;
use fgit_forge::event::admission::{ForgeCommandProfile, ForgeReplanPolicy, classify_event};
use fgit_types::RefusalCode;
use std::future::Future;

pub(super) trait MetadataValidation<S, P>: Sync
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    fn precheck(&self, snapshot: &AdmissionSnapshot) -> Result<(), ProjectionFailure>;
    fn command_profile(&self) -> ForgeCommandProfile {
        ForgeCommandProfile::ExactVersion
    }
    /// Plan only from the authenticated basis already resolved by this owner.
    /// Exact commands retain their submitted event; an explicit append profile
    /// may derive a new position while preserving its independently checked seal.
    fn plan_event(
        &self,
        _context: &AdmissionContext,
        submitted: &ForgeEvent,
        _resolved: &NativeMergeBasis,
    ) -> Result<ForgeEvent, ProjectionFailure> {
        Ok(submitted.clone())
    }
    /// Some additions need the selected full-state frontier as well as its
    /// position. Reads remain pinned to the already authenticated forge root.
    fn plan_event_async<'a>(
        &'a self,
        _store: &'a S,
        _cx: &'a S::Context,
        context: &'a AdmissionContext,
        submitted: &'a ForgeEvent,
        resolved: &'a NativeMergeBasis,
    ) -> impl Future<Output = Result<ForgeEvent, PreparationFailure>> + Send + 'a
    where
        P: 'a,
    {
        async move {
            self.plan_event(context, submitted, resolved)
                .map_err(Into::into)
        }
    }
    fn validate<'a>(
        &'a self,
        store: &'a S,
        cx: &'a S::Context,
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        snapshot: &'a AdmissionSnapshot,
        resolved: &'a NativeMergeBasis,
        event: &'a ForgeEvent,
        projection: &'a P,
    ) -> impl Future<Output = Result<ValidatedClosure, PreparationFailure>> + Send + 'a;
}

pub(super) async fn admit_metadata_async<S, P, V>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    event: ForgeEvent,
    attempt: SealAttempt,
    limits: AdmissionLimits,
    projection: &P,
    validation: &V,
) -> Result<TerminalOutcome, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
    V: MetadataValidation<S, P> + ?Sized,
{
    limits.validate()?;
    if !attempt.request.ref_commands().is_empty() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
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
                    && let fgit_authority::OutcomeLookup::Decided(terminal) =
                        fgit_authority::resolve_outcome_async(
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
        let prepared: Result<_, PreparationFailure> = async {
            let snapshot = projection
                .snapshot_async(store, cx, &basis, &authenticated)
                .await?;
            validation.precheck(&snapshot)?;
            let resolved = projection
                .resolve_merge_basis_async(store, cx, &basis, &authenticated)
                .await?;
            if resolved.refs.refs() != &snapshot.refs
                || resolved.refs.head_target() != snapshot.head_target.as_ref()
                || storage::load_forge_positions(store, cx, &basis).await? != resolved.forge
            {
                return Err(
                    ProjectionFailure::Unavailable(RefusalCode::AuthorityReceiptStale).into(),
                );
            }
            projection
                .merge_checkpoint(cx)
                .map_err(ProjectionFailure::Unavailable)?;
            let rule = classify_event(&event, validation.command_profile());
            let planned = validation
                .plan_event_async(store, cx, context, &event, &resolved)
                .await?;
            if planned != event && rule.replan != ForgeReplanPolicy::RevalidateAppend {
                return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
            }
            let event = planned;
            super::agent_credentials::validate_metadata_at(
                store, cx, context, &basis, &event, projection,
            )
            .await?;
            let closure = validation
                .validate(
                    store,
                    cx,
                    &basis,
                    &authenticated,
                    &snapshot,
                    &resolved,
                    &event,
                    projection,
                )
                .await?;
            let mut prepared = prepare_event(
                context, &event, &closure, tx_id, &attempt, &basis, &resolved,
            )
            .map_err(ProjectionFailure::Refuse)?;
            if prepared.materialization.roots.ref_root != basis.body().ref_root
                || prepared.refs != resolved.refs
                || !prepared
                    .fold
                    .effects()
                    .is_some_and(|effects| effects.refs.is_empty())
            {
                return Err(
                    ProjectionFailure::Unavailable(RefusalCode::InternalInvariantBreach).into(),
                );
            }
            if let Some(authentication) = projection.admission_authentication() {
                // Metadata uses the same principal receipt as ref publication,
                // while retaining its own validation and policy semantics. The
                // exact request and full fold already bind the original seal.
                prepared.evidence =
                    crate::evidence::DecisionEvidenceBodies::derive_with_authentication(
                        context,
                        &basis,
                        &prepared.request,
                        &prepared.fold,
                        authentication,
                    )
                    .map_err(ProjectionFailure::Unavailable)?;
                prepared.materialization.record.principal_snapshot_id = prepared
                    .evidence
                    .principal_snapshot()
                    .id()
                    .map_err(ProjectionFailure::Unavailable)?;
                prepared.materialization.record.policy_decision_root = prepared
                    .evidence
                    .policy_decision()
                    .root()
                    .map_err(ProjectionFailure::Unavailable)?;
            }
            Ok(prepared)
        }
        .await;
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(PreparationFailure::Admission(error)) => return Err(*error),
            Err(PreparationFailure::Projection(ProjectionFailure::Unavailable(code))) => {
                return Err(unavailable(code));
            }
            Err(PreparationFailure::Projection(ProjectionFailure::Refuse(code))) => {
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
        };
        stage_prepared(store, cx, &prepared).await?;
        projection
            .merge_publication_checkpoint(cx)
            .map_err(unavailable)?;
        let mut plan = PublicationPlan::open(basis.clone())?;
        let event_root = prepared.materialization.record.forge_event_batch_root;
        plan.commit(prepared.materialization.record);
        let publication = if matches!(
            prepared.event.events.as_slice(),
            [ForgeEvent {
                payload: fgit_forge::ForgeEventPayload::ReviewProtectionChanged(_),
                ..
            }]
        ) {
            super::policy_configuration::seal_policy_configuration_async(
                store,
                cx,
                context.tenant_id,
                &authenticated,
                plan,
                &prepared.materialization.roots,
                event_root,
                &cumulative,
                receipt.token(),
            )
            .await
            .map_err(|failure| match failure {
                super::policy_configuration::PolicyConfigurationFailure::Revocation(failure) => {
                    failure.into()
                }
                super::policy_configuration::PolicyConfigurationFailure::Chronicle(failure) => {
                    AdmissionError::Chronicle(failure)
                }
            })?
        } else {
            plan.seal(
                &CryptoBodyIdentity,
                prepared.materialization.roots,
                &cumulative,
                receipt.token(),
            )?
        };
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
            return Ok(outcome);
        }
    }
    // A continuously moving witness must not hide an already durable terminal.
    if let fgit_authority::OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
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
