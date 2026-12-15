//! Canonical administrator dismissal of another principal's exact review.

use super::native_merge::NodeNativeMergeProjection;
use crate::{LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode};
use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_admission::merge::native::pull_request::reviews::dismissal;
use fgit_admission::{AdmissionContext, AdmissionLimits};
use fgit_authority::{OutcomeLookup, TerminalOutcome};
use fgit_forge::event::review::DismissReviewCommand;
use fgit_types::TxId;

impl OneNode {
    /// Retract an exact reviewer decision without impersonating that reviewer.
    /// Fresh operations require an installed CURRENT protection policy naming
    /// the authenticated principal as an administrator. Its authorization is
    /// rechecked after every lost publication CAS. The historical subject may
    /// be stale or closed; no candidate bundle or Git object is consumed.
    pub async fn admit_review_dismissal_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &DismissReviewCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let map_error = |error| NodeReceiveTransportRefusal::Admission(Box::new(error));
        let (proposed_event, attempt) =
            dismissal::proposal(&context, command).map_err(map_error)?;
        let tx_id = attempt.derive().map_err(|error| map_error(error.into()))?.0;
        // Preserve the original terminal outcome even after service shutdown,
        // administrator rotation, PR movement or a later reviewer decision.
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|error| map_error(error.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|error| map_error(error.into()))?;
            return Ok((tx_id, terminal));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&context.principal_id)?;
        let exact_forge_bytes = Self::proposed_forge_event_bytes(proposed_event);
        let capacity_guard = self
            .reserve_exact_capacity_write_in(request, authenticated, exact_forge_bytes)
            .await?;
        let projection = NodeNativeMergeProjection {
            node: self,
            inner: self
                .durable_admission_projection(&context)
                .map_err(map_error)?
                .with_authentication(authenticated.authentication()),
            object_limits: MergeObjectLimits::default(),
            staging: None,
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        };
        let terminal = Box::pin(dismissal::admit_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(map_error)?;
        self.settle_forge_capacity_guard_in(request, capacity_guard, &terminal, exact_forge_bytes)
            .await;
        Ok((tx_id, terminal))
    }
}
