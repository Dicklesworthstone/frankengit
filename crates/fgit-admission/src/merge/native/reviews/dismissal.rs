//! Administrator retraction of an exact canonical reviewer decision. The
//! historical subject remains immutable; authorization comes from CURRENT
//! repository protection at every selected publication basis.

use crate::merge::NativeMergeBasis;
use crate::merge::native::{
    NativeMergeProjection, PreparationFailure, metadata, protection, unavailable,
};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AdmissionSnapshot, PermittedObjectClosure,
    ProjectionFailure, ValidatedClosure,
};
use fgit_authority::{AsyncAuthorityStore, AuthenticatedHead, SealAttempt, TerminalOutcome};
use fgit_chronicle::PublicationBasis;
use fgit_forge::ForgeEvent;
use fgit_forge::event::review::{DismissReviewCommand, validate_review_transition};
use fgit_types::{PrincipalId, RefusalCode};
use std::collections::BTreeSet;

/// Seal the administrator, exact old reviewer stream and current policy epoch.
/// No current head or retry counter changes the logical operation identity.
pub fn proposal(
    context: &AdmissionContext,
    command: &DismissReviewCommand,
) -> Result<(ForgeEvent, SealAttempt), AdmissionError> {
    super::seal_event(
        context,
        command
            .proposed_event(context.principal_id, context.object_format)
            .map_err(unavailable)?,
    )
}

pub async fn admit_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &DismissReviewCommand,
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
        &Validation {
            command,
            actor: context.principal_id,
        },
    )
    .await
}

struct Validation<'a> {
    command: &'a DismissReviewCommand,
    actor: PrincipalId,
}

impl<S, P> metadata::MetadataValidation<S, P> for Validation<'_>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
{
    fn precheck(&self, snapshot: &AdmissionSnapshot) -> Result<(), ProjectionFailure> {
        let subject = &self.command.subject;
        if snapshot.hidden_refs.hides(subject.source_ref.as_bytes())
            || snapshot.hidden_refs.hides(subject.target_ref.as_bytes())
        {
            return Err(ProjectionFailure::Refuse(
                RefusalCode::HiddenRefUnauthorized,
            ));
        }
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
        // The shared metadata driver already rejects sponsored or canonically
        // declared agents at this same basis. Transport write scope alone is
        // insufficient: an installed canonical administrator set is required.
        let current = protection::read_at(store, cx, basis, &|| {
            projection.merge_checkpoint(cx).is_err()
        })
        .await?;
        if current.policy_epoch != self.command.policy_epoch {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceStale).into());
        }
        if current
            .protection()
            .is_none_or(|policy| !policy.administrators.contains(&self.actor))
        {
            return Err(
                ProjectionFailure::Refuse(RefusalCode::ProtectedRefTransitionDenied).into(),
            );
        }
        let expected = self
            .command
            .proposed_event(self.actor, self.command.subject.source_tip.algorithm())
            .map_err(ProjectionFailure::Refuse)?;
        if expected != *event {
            return Err(ProjectionFailure::Refuse(RefusalCode::EvidenceInvalid).into());
        }
        let previous = super::review_frontier(store, cx, &resolved.forge, event.aggregate).await?;
        validate_review_transition(previous.as_ref(), event).map_err(ProjectionFailure::Refuse)?;
        projection
            .merge_checkpoint(cx)
            .map_err(ProjectionFailure::Unavailable)?;
        // Retraction does not consume or publish Git objects. An exact stale
        // vote can be dismissed after its old branch or candidate is gone.
        let objects = PermittedObjectClosure::default();
        Ok(ValidatedClosure {
            object_closure_root: crate::permitted_object_closure_root(&objects)
                .map_err(ProjectionFailure::Unavailable)?,
            objects: BTreeSet::new(),
        })
    }
}
