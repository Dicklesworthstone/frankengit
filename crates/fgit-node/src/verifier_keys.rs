#![forbid(unsafe_code)]

//! Node-level canonical agent verifier-key and autonomous-merge-policy
//! admission and authenticated reads (`frankengit-agent-verifier-trust-root-iwv2p`).
//!
//! All state is stored in canonical `RepositoryAuthorityHead` event streams
//! (`AggregateId::VerifierKey`, `AggregateId::AutonomousMergePolicy`) — never
//! in caller flags, environment variables, or local hint files.

use fgit_admission::merge::native::{autonomous_merge_policy, verifier_keys};
use fgit_admission::{AdmissionContext, AdmissionLimits};
use fgit_authority::{OutcomeLookup, TerminalOutcome};
use fgit_forge::event::autonomous_merge_policy::{
    AutonomousMergePolicyCommand, AutonomousMergePolicySnapshot,
};
use fgit_forge::event::verifier_key::{VerifierKeyCommand, VerifierKeySnapshot};
use fgit_types::{RefusalCode, RepositoryAuthorityHeadId, TxId};

use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use crate::{LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode};

fn checkpoint(request: &NodeRequestContext) -> Result<(), NodeReceiveTransportRefusal> {
    if request.is_live() {
        Ok(())
    } else {
        Err(NodeReceiveTransportRefusal::Admission(Box::new(
            fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                RefusalCode::CancellationInProgress,
            ),
        )))
    }
}

impl OneNode {
    /// Admit a canonical agent verifier-key lifecycle transition (`Enroll` or
    /// `Revoke`) through conditional replacement of `RepositoryAuthorityHead`.
    pub async fn admit_verifier_key_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &VerifierKeyCommand,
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
        let (_, attempt) = verifier_keys::proposal(&context, command)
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
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let terminal = Box::pin(verifier_keys::admit_verifier_key_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((tx, terminal))
    }

    /// Read all canonical agent verifier keys at the current authenticated head.
    pub async fn read_verifier_keys_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<VerifierKeySnapshot>, NodeReceiveTransportRefusal> {
        self.read_verifier_keys_at_head_in(request, None).await
    }

    /// Read all canonical agent verifier keys at a specific historical or current head.
    pub async fn read_verifier_keys_at_head_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Vec<VerifierKeySnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, expected_head).await?;
        verifier_keys::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Admit a canonical autonomous merge policy update through conditional
    /// replacement of `RepositoryAuthorityHead`.
    pub async fn admit_autonomous_merge_policy_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &AutonomousMergePolicyCommand,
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
        let (_, attempt) = autonomous_merge_policy::proposal(&context, command)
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
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let terminal = Box::pin(
            autonomous_merge_policy::admit_autonomous_merge_policy_async(
                &self.authority,
                request.authority(),
                &context,
                command,
                limits,
                &projection,
            ),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((tx, terminal))
    }

    /// Read the canonical autonomous merge policy snapshot at the current head.
    pub async fn read_autonomous_merge_policy_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Option<AutonomousMergePolicySnapshot>, NodeReceiveTransportRefusal> {
        self.read_autonomous_merge_policy_at_head_in(request, None)
            .await
    }

    /// Read the canonical autonomous merge policy snapshot at a specific head.
    pub async fn read_autonomous_merge_policy_at_head_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Option<AutonomousMergePolicySnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, expected_head).await?;
        autonomous_merge_policy::read_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }
}
