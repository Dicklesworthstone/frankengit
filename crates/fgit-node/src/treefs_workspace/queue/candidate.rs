//! Authenticated two-parent, squash and rebase queue-head publication. Candidate objects
//! remain privately quarantined until native admission prepares the complete
//! target/PR/queue transition against one exact authority predecessor.

use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_admission::merge::native::queue::{
    CandidateLandingReadiness, QueueCandidateLandingCommand, QueueRebaseLandingCommand,
    QueueSquashLandingCommand, admit_candidate_landing_async, admit_rebase_landing_async,
    admit_squash_landing_async, candidate_landing_proposal, inspect_candidate_landing_async,
    inspect_rebase_landing_async, inspect_squash_landing_async, rebase_landing_proposal,
    squash_landing_proposal,
};
use fgit_admission::{AdmissionContext, AdmissionError, AdmissionLimits};
use fgit_authority::{OutcomeLookup, TerminalOutcome};
use fgit_forge::event::NativeMerge;
use fgit_types::{RefusalCode, TxId};

use crate::receive_staging::ReceiveStaging;
use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use crate::treefs_workspace::publication::receive_error;
use crate::treefs_workspace::workspace_request_live;
use crate::{
    LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, NodeWorkspaceRefusal,
    OneNode,
};

/// Closed publication dispatch keeps method selection separate from the shared
/// quarantine, authentication, exact-retry and atomic admission lifecycle.
#[derive(Clone, Copy)]
enum QueueCandidatePublication<'a> {
    TwoParent(&'a QueueCandidateLandingCommand),
    Squash(&'a QueueSquashLandingCommand),
    Rebase(&'a QueueRebaseLandingCommand),
}

impl<'a> QueueCandidatePublication<'a> {
    const fn merge(self) -> &'a NativeMerge {
        match self {
            Self::TwoParent(command) => &command.merge,
            Self::Squash(command) => &command.merge,
            Self::Rebase(command) => &command.merge,
        }
    }
}

impl OneNode {
    /// Observe whether this exact stored candidate can pass ordinary protected
    /// queue landing preparation at the current authenticated authority head.
    /// The same native admission fold checks identity, visibility, queue/PR/ref
    /// guards, objects, independent reviews and exact workflow checks.
    ///
    /// This read-only path does not quarantine objects, consume a mutation
    /// quota, seal the key or publish a refusal. In particular, a missing review
    /// or check can become ready under the same unsubmitted landing key. The
    /// candidate must already be stored, as after the watcher's CI publication.
    /// Readiness is neither a service-availability guarantee nor a publication
    /// permission: actual landing revalidates everything and decides once.
    /// Recover an already submitted transaction through its original outcome.
    pub async fn inspect_queue_head_candidate_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &QueueCandidateLandingCommand,
    ) -> Result<CandidateLandingReadiness, NodeWorkspaceRefusal> {
        self.inspect_queue_candidate_in(
            request,
            session,
            QueueCandidatePublication::TwoParent(command),
        )
        .await
    }

    /// Observe an explicitly selected squash through native landing preparation
    /// without sealing its request key. Missing reviews or checks remain a
    /// read-only observation; actual publication revalidates the same method.
    pub async fn inspect_queue_head_squash_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &QueueSquashLandingCommand,
    ) -> Result<CandidateLandingReadiness, NodeWorkspaceRefusal> {
        self.inspect_queue_candidate_in(
            request,
            session,
            QueueCandidatePublication::Squash(command),
        )
        .await
    }

    /// Observe an explicitly selected complete rebase series using the same
    /// native queue, object, review and check validation as actual publication.
    /// This read never seals a key or converts an observation into permission.
    pub async fn inspect_queue_head_rebase_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &QueueRebaseLandingCommand,
    ) -> Result<CandidateLandingReadiness, NodeWorkspaceRefusal> {
        self.inspect_queue_candidate_in(
            request,
            session,
            QueueCandidatePublication::Rebase(command),
        )
        .await
    }

    async fn inspect_queue_candidate_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: QueueCandidatePublication<'_>,
    ) -> Result<CandidateLandingReadiness, NodeWorkspaceRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or_else(|| receive_error(NodeReceiveTransportRefusal::Unauthenticated))?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let map_admission =
            |error| receive_error(NodeReceiveTransportRefusal::Admission(Box::new(error)));
        let projection = NodeNativeMergeProjection {
            node: self,
            inner: self
                .durable_admission_projection(&context)
                .map_err(map_admission)?
                .with_authentication(authenticated.authentication()),
            object_limits: MergeObjectLimits {
                max_reused_blob_bytes: self.reused_merge_blob_limit(),
                ..MergeObjectLimits::default()
            },
            staging: None,
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        };
        match command {
            QueueCandidatePublication::TwoParent(command) => {
                Box::pin(inspect_candidate_landing_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    command,
                    &projection,
                ))
                .await
            }
            QueueCandidatePublication::Squash(command) => {
                Box::pin(inspect_squash_landing_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    command,
                    &projection,
                ))
                .await
            }
            QueueCandidatePublication::Rebase(command) => {
                Box::pin(inspect_rebase_landing_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    command,
                    &projection,
                ))
                .await
            }
        }
        .map_err(map_admission)
    }

    /// Land the exact first queued PR using an explicitly supplied two-parent
    /// candidate bundle. The native validator independently verifies ordered
    /// parents, common ancestry, closure and the current review/check policy.
    /// Only one authority CAS publishes the target move, PR merge and two queue
    /// events. The authenticated session, including its authentication method,
    /// is retained through policy evaluation; no actor comes from the command.
    ///
    /// An exact decided retry resolves before intake, quota, object quarantine
    /// or current policy checks. In particular, recovery does not require the
    /// original bundle bytes to remain available. Undecided malformed input
    /// never publishes the received ref-only proof or changes queue state.
    pub async fn land_queue_head_bundle_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &QueueCandidateLandingCommand,
        input: &[u8],
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeWorkspaceRefusal> {
        self.receive_queue_candidate_bundle_in(
            request,
            session,
            QueueCandidatePublication::TwoParent(command),
            input,
            limits,
        )
        .await
    }

    /// Land one explicitly reviewed squash for the exact canonical queue head.
    /// Native admission requires a sole target-before parent and independently
    /// validates both original branch histories, queue/PR/policy observations,
    /// reviews and checks before one target/PR/queue authority publication.
    /// Decided retries recover before intake without requiring the bundle.
    pub async fn receive_queue_squash_bundle_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &QueueSquashLandingCommand,
        input: &[u8],
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeWorkspaceRefusal> {
        self.receive_queue_candidate_bundle_in(
            request,
            session,
            QueueCandidatePublication::Squash(command),
            input,
            limits,
        )
        .await
    }

    /// Land the exact queue head with a fully inspected linear rebase bundle.
    /// Every original and rewritten commit remains subject to native bounded
    /// validation, current authentication, reviews and required workflow checks.
    /// One authority decision moves only the target and publishes the existing
    /// PR merge and queue completion events; the source branch is unchanged.
    ///
    /// Decided retries recover before quota or bundle intake. An identical
    /// retry may omit the bundle bytes after its original terminal is durable.
    pub async fn receive_queue_rebase_bundle_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &QueueRebaseLandingCommand,
        input: &[u8],
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeWorkspaceRefusal> {
        self.receive_queue_candidate_bundle_in(
            request,
            session,
            QueueCandidatePublication::Rebase(command),
            input,
            limits,
        )
        .await
    }

    async fn receive_queue_candidate_bundle_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: QueueCandidatePublication<'_>,
        input: &[u8],
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeWorkspaceRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or_else(|| receive_error(NodeReceiveTransportRefusal::Unauthenticated))?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let map_admission =
            |error| receive_error(NodeReceiveTransportRefusal::Admission(Box::new(error)));
        let (proposed_batch, attempt) = match command {
            QueueCandidatePublication::TwoParent(command) => {
                candidate_landing_proposal(&context, command)
            }
            QueueCandidatePublication::Squash(command) => {
                squash_landing_proposal(&context, command)
            }
            QueueCandidatePublication::Rebase(command) => {
                rebase_landing_proposal(&context, command)
            }
        }
        .map_err(map_admission)?;
        let tx_id = attempt
            .derive()
            .map_err(|_| {
                map_admission(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid,
                ))
            })?
            .0;
        if let OutcomeLookup::Decided(terminal) = self
            .resolve_outcome_checkpointed_in(request, tx_id)
            .await
            .map_err(|error| map_admission(error.into()))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|error| map_admission(error.into()))?;
            return Ok((tx_id, terminal));
        }
        self.receive_publication_admitted().map_err(receive_error)?;
        self.push_quota
            .evaluate(&authenticated.principal_id())
            .map_err(receive_error)?;
        let exact_forge_bytes = Self::proposed_forge_batch_bytes(&proposed_batch);
        let mut capacity_guard = self
            .reserve_capacity_before_quarantine_in(
                request,
                authenticated,
                u64::try_from(input.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(exact_forge_bytes),
            )
            .await
            .map_err(receive_error)?;
        let staging = ReceiveStaging::default();
        let merge = command.merge();
        let (quarantined, _) = self
            .quarantine_reviewed_bundle_in(
                request,
                &merge.target_ref,
                merge.target_tip_before,
                merge.merge_commit,
                input,
                std::slice::from_ref(&merge.source_ref),
                Some(&staging),
            )
            .await?;
        // This proof is deliberately not admitted: it represents only a ref
        // command. The queue admission driver revalidates all coupled effects
        // against its own current authenticated predecessor using this staging.
        drop(quarantined);
        if !workspace_request_live(request) {
            return Err(NodeWorkspaceRefusal::Cancelled { exhaustion: None });
        }
        let staged_delta_bytes = staging.staged_physical_bytes();
        if let Some(guard) = capacity_guard.as_mut() {
            guard
                .refine_after_quarantine(staged_delta_bytes.saturating_add(exact_forge_bytes))
                .map_err(Self::map_capacity_error)
                .map_err(receive_error)?;
        }
        let projection = NodeNativeMergeProjection {
            node: self,
            inner: self
                .durable_admission_projection(&context)
                .map_err(map_admission)?
                .with_authentication(authenticated.authentication()),
            object_limits: MergeObjectLimits {
                max_reused_blob_bytes: self.reused_merge_blob_limit(),
                ..MergeObjectLimits::default()
            },
            staging: Some(&staging),
            workspace: None,
            workspace_capability: None,
            workspace_clock_floor: 0,
        };
        let terminal = match command {
            QueueCandidatePublication::TwoParent(command) => {
                Box::pin(admit_candidate_landing_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    command,
                    limits,
                    &projection,
                ))
                .await
            }
            QueueCandidatePublication::Squash(command) => {
                Box::pin(admit_squash_landing_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    command,
                    limits,
                    &projection,
                ))
                .await
            }
            QueueCandidatePublication::Rebase(command) => {
                Box::pin(admit_rebase_landing_async(
                    &self.authority,
                    request.authority(),
                    &context,
                    command,
                    limits,
                    &projection,
                ))
                .await
            }
        }
        .map_err(map_admission)?;
        let committed_id = match terminal.outcome {
            fgit_types::DecisionOutcome::Committed {
                repository_commit_id,
            } => Some(repository_commit_id),
            fgit_types::DecisionOutcome::Refused { .. } => None,
        };
        self.settle_object_and_forge_capacity_guard_in(
            request,
            capacity_guard,
            committed_id,
            staged_delta_bytes,
            exact_forge_bytes,
        )
        .await;
        Ok((tx_id, terminal))
    }
}
