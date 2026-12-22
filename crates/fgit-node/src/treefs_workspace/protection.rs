//! Trusted-local administration of mandatory repository review protection.
//! All live publication routes enforce the selected policy without an opt-in.
use super::native_merge::NodeNativeMergeProjection;
use crate::{LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode};
use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_admission::merge::native::protection::{
    self, HiddenRefPolicyCommand, HiddenRefPolicyState, ProtectionState,
};
use fgit_admission::{AdmissionContext, AdmissionLimits};
use fgit_authority::{OutcomeLookup, TerminalOutcome};
use fgit_forge::event::protection::ProtectionCommand;
use fgit_types::{RefusalCode, TxId};

impl OneNode {
    /// First installation requires an authorized repository operator. Later
    /// replacement/disable/ownership rotation is checked against CURRENT policy
    /// administrators at each exact CAS basis. This local API does not establish
    /// remote identity or confer repository-admin rights from a supplied ID.
    pub async fn admit_review_protection_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &ProtectionCommand,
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
        let (proposed_event, attempt) = protection::proposal(&context, command)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;
        if let OutcomeLookup::Decided(outcome) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            return Ok((tx, outcome));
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
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
                .with_authentication(authenticated.authentication()),
            object_limits: MergeObjectLimits::default(),
            staging: None,
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        };
        let terminal = Box::pin(protection::admit_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        self.settle_forge_capacity_guard_in(request, capacity_guard, &terminal, exact_forge_bytes)
            .await;
        Ok((tx, terminal))
    }
    /// Read one complete policy at one authenticated current repository head.
    /// An absent selected body is an error, not disabled protection.
    pub async fn read_review_protection_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<ProtectionState, NodeReceiveTransportRefusal> {
        checkpoint(request)?;
        fgit_types::cell::admits_read(self.cell_state(), fgit_types::cell::ReadMode::Current)
            .map_err(NodeReceiveTransportRefusal::CellState)?;
        let selected = self.materialize_admission_in(request).await.map_err(|e| {
            NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                    match crate::async_projection_unavailable(e) {
                        fgit_admission::ProjectionFailure::Unavailable(code)
                        | fgit_admission::ProjectionFailure::Refuse(code) => code,
                    },
                ),
            ))
        })?;
        let value = protection::read_at(
            &self.authority,
            request.authority(),
            selected.basis(),
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        checkpoint(request)?;
        Ok(value)
    }

    /// Admit a sealed, principal-attributed, epoch-checked hidden-ref policy
    /// update (`fg hidden-refs set`). Coexists with branch protection in both
    /// installation orders and invalidates cached upload visibility immediately
    /// so running servers apply the new policy on the next session without restart.
    pub async fn admit_hidden_ref_policy_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &HiddenRefPolicyCommand,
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
        let attempt = protection::hidden_ref_policy_proposal(&context, command)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;
        if let OutcomeLookup::Decided(outcome) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            return Ok((tx, outcome));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&context.principal_id)?;
        let projection = NodeNativeMergeProjection {
            node: self,
            inner: self
                .durable_admission_projection(&context)
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
                .with_authentication(authenticated.authentication()),
            object_limits: MergeObjectLimits::default(),
            staging: None,
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        };
        let terminal = Box::pin(protection::admit_hidden_ref_policy_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        if matches!(
            terminal.outcome,
            fgit_types::DecisionOutcome::Committed { .. }
        ) {
            self.notify_upload_visibility_head_changed();
        }
        Ok((tx, terminal))
    }

    /// Read the current authenticated hidden-ref policy rules, policy epoch,
    /// and the principal who authored the most recent hidden-ref policy change.
    pub async fn read_hidden_ref_policy_state_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<HiddenRefPolicyState, NodeReceiveTransportRefusal> {
        checkpoint(request)?;
        fgit_types::cell::admits_read(self.cell_state(), fgit_types::cell::ReadMode::Current)
            .map_err(NodeReceiveTransportRefusal::CellState)?;
        let selected = self.materialize_admission_in(request).await.map_err(|e| {
            NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                    match crate::async_projection_unavailable(e) {
                        fgit_admission::ProjectionFailure::Unavailable(code)
                        | fgit_admission::ProjectionFailure::Refuse(code) => code,
                    },
                ),
            ))
        })?;
        let value = protection::read_hidden_ref_policy_state_at(
            &self.authority,
            request.authority(),
            selected.basis(),
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        checkpoint(request)?;
        Ok(value)
    }
}

fn checkpoint(request: &NodeRequestContext) -> Result<(), NodeReceiveTransportRefusal> {
    let code = match crate::checkpoint_pack_context(request.authority()) {
        crate::PackContextCheckpoint::Live => return Ok(()),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: Some(_),
        } => RefusalCode::ResourceBudgetExceeded,
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: None,
        } => RefusalCode::CancellationInProgress,
    };
    Err(NodeReceiveTransportRefusal::Admission(Box::new(
        fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
    )))
}
