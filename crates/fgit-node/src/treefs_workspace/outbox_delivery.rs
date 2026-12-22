//! Local authenticated composition for bounded canonical forge delivery.

mod receipt;
mod selection;
pub use receipt::RetiredForgeDeliveryReceipt;

use fgit_admission::merge::native::dispatch::{
    CanonicalDispatchProgress, DispatchResult, DispatchTransport, dispatch_outbox_async,
};
use fgit_admission::merge::native::settlement::{
    CompactionCrashBoundary, CompactionReport, OutboxDestination, compact_settled_outbox_async,
    compaction::settle_and_compact_projection_outbox_at_async, deliver_outbox_async,
};
use fgit_admission::{AdmissionContext, AdmissionLimits};
use fgit_codec::CanonicalOutboxEffectState;
use fgit_resource::ReconcilePolicy;
use fgit_runtime::BudgetClass;
use fgit_types::{AsciiSlug, RefusalCode, RepositoryAuthorityHeadId};
use fsqlite_types::cx::Cx;

use crate::webhook::{ProjectionCompactionRefusal, WebhookStore};
use crate::{
    LoopbackReceiveSession, NodeReceiveTransportRefusal, NodeRequestContext, OneNode,
    PackContextCheckpoint, checkpoint_pack_context,
};

impl OneNode {
    /// Mints the operator's finite background-controller context for one outbox
    /// reconciliation invocation. A worker may publish several transactions
    /// and await a destination; it is not one database command. The same
    /// context stays attached throughout the invocation, including drain.
    /// This does not spawn work or renew an existing request's budget.
    #[must_use]
    pub fn outbox_delivery_context(&self) -> NodeRequestContext {
        let authority = Cx::new();
        authority.set_native_cx(self.runtime.request_cx(BudgetClass::BackgroundController));
        NodeRequestContext { authority }
    }

    /// Drives one retained forge delivery with an explicitly configured adapter.
    /// Repository text cannot select this capability or its endpoint. The local
    /// authenticated service owns the request context and finite retry policy.
    /// No worker is spawned; this request awaits transport drain and settlement.
    /// A background worker uses [`Self::outbox_delivery_context`]. Callers may
    /// instead supply a shorter request context; exhaustion keeps any published
    /// progress available for a later independently budgeted invocation.
    pub async fn deliver_forge_outbox_in<D: OutboxDestination<Cx>>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        key: AsciiSlug,
        destination: &mut D,
        policy: ReconcilePolicy,
        limits: AdmissionLimits,
    ) -> Result<CanonicalOutboxEffectState, NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        self.receive_publication_admitted()?;
        let checkpoint = || match checkpoint_pack_context(request.authority()) {
            PackContextCheckpoint::Live => Ok(()),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(_),
            } => Err(RefusalCode::ResourceBudgetExceeded),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None,
            } => Err(RefusalCode::CancellationInProgress),
        };
        checkpoint().map_err(|code| {
            NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
            ))
        })?;
        let cost = crate::joint_budget::outbox_drain_cost(1, &self.joint_budget_profile());
        let joint_permit = self
            .acquire_joint_budget_permit_in(request, fgit_resource::ServiceClass::Outbox, cost)
            .await
            .map_err(NodeReceiveTransportRefusal::JointBudget)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let projection = match self.durable_admission_projection(&context) {
            Ok(projection) => projection,
            Err(error) => {
                joint_permit.fail(fgit_resource::ResourceVector::ZERO);
                return Err(NodeReceiveTransportRefusal::Admission(Box::new(error)));
            }
        };
        let deliver_checkpoint = || {
            joint_permit.maybe_renew();
            checkpoint()
        };
        let result = Box::pin(deliver_outbox_async(
            &self.authority,
            request.authority(),
            &context,
            key,
            &projection,
            destination,
            policy,
            limits,
            &deliver_checkpoint,
        ))
        .await
        .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)));
        match &result {
            Ok(_) => joint_permit.complete_full(),
            Err(_) if !request.is_live() => {
                joint_permit.cancel(fgit_resource::ResourceVector::ZERO);
            }
            Err(_) => joint_permit.fail(fgit_resource::ResourceVector::ZERO),
        }
        result
    }
    /// Run an explicitly owned, immutable set of Weak routes. Canonical markers
    /// precede transport I/O; every observed outcome and terminal removal uses
    /// the same authority-head publication as the original obligation.
    pub async fn dispatch_forge_outbox_in<T, N>(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        key: AsciiSlug,
        transport: &mut T,
        send_allowance: u32,
        limits: AdmissionLimits,
        now: &N,
    ) -> Result<DispatchResult, NodeReceiveTransportRefusal>
    where
        T: DispatchTransport<Cx>,
        N: Fn() -> Result<u64, RefusalCode>,
    {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        self.receive_publication_admitted()?;
        let checkpoint = || match checkpoint_pack_context(request.authority()) {
            PackContextCheckpoint::Live => Ok(()),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(_),
            } => Err(RefusalCode::ResourceBudgetExceeded),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None,
            } => Err(RefusalCode::CancellationInProgress),
        };
        checkpoint().map_err(|code| {
            NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
            ))
        })?;
        let cost = crate::joint_budget::outbox_drain_cost(
            usize::try_from(send_allowance.max(1)).unwrap_or(1),
            &self.joint_budget_profile(),
        );
        let joint_permit = self
            .acquire_joint_budget_permit_in(request, fgit_resource::ServiceClass::Outbox, cost)
            .await
            .map_err(NodeReceiveTransportRefusal::JointBudget)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let projection = match self.durable_admission_projection(&context) {
            Ok(projection) => projection,
            Err(e) => {
                joint_permit.fail(fgit_resource::ResourceVector::ZERO);
                return Err(NodeReceiveTransportRefusal::Admission(Box::new(e)));
            }
        };
        let dispatch_checkpoint = || {
            joint_permit.maybe_renew();
            checkpoint()
        };
        let result = Box::pin(dispatch_outbox_async(
            &self.authority,
            request.authority(),
            &context,
            key,
            &projection,
            transport,
            send_allowance,
            limits,
            &dispatch_checkpoint,
            now,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)));
        match &result {
            Ok(_) => joint_permit.complete_full(),
            Err(_) if !request.is_live() => {
                joint_permit.cancel(fgit_resource::ResourceVector::ZERO);
            }
            Err(_) => joint_permit.fail(fgit_resource::ResourceVector::ZERO),
        }
        result
    }

    /// Read canonical route ownership before selecting a local dispatcher plan.
    /// A journal observation cannot stand in for a missing canonical marker.
    pub async fn read_forge_dispatch_in(
        &self,
        request: &NodeRequestContext,
        key: AsciiSlug,
        expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
    ) -> Result<
        Option<fgit_admission::merge::native::dispatch::CanonicalDispatchProgress>,
        selection::ForgeDeliveryReadRefusal,
    > {
        use selection::{ForgeDeliveryReadRefusal as R, checkpoint};
        checkpoint(request)?;
        fgit_types::cell::admits_read(self.cell_state(), fgit_types::cell::ReadMode::Current)
            .map_err(R::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| R::Authority(Box::new(e)))?;
        if expected_head.is_some_and(|h| h != selected.basis().id()) {
            return Err(R::SnapshotMoved);
        }
        let state = Box::pin(fgit_admission::merge::native::delivery::read_in(
            &self.authority,
            request.authority(),
            selected.basis(),
            &|| checkpoint(request).is_err(),
        ))
        .await
        .map_err(|e| R::Admission(Box::new(e)))?;
        let entry = state.outbox.entry(key).ok_or(R::MissingDelivery)?;
        let progress = Box::pin(
            fgit_admission::merge::native::dispatch::read_dispatch_progress(
                &self.authority,
                request.authority(),
                selected.basis(),
                entry,
                &|| checkpoint(request).is_err(),
            ),
        )
        .await
        .map_err(|e| R::Admission(Box::new(e)))?;
        checkpoint(request)?;
        Ok(progress)
    }
    /// Authenticate a failed/escalated source for an explicit new replay intent.
    /// Local dead-letter diagnostics alone never supply canonical provenance.
    pub async fn read_forge_replay_source_in(
        &self,
        request: &NodeRequestContext,
        key: AsciiSlug,
        destination: AsciiSlug,
        expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
    ) -> Result<
        (
            fgit_types::RepositoryAuthorityHeadId,
            CanonicalOutboxEffectState,
            fgit_forge::ForgeEventBatch,
        ),
        selection::ForgeDeliveryReadRefusal,
    > {
        use selection::{ForgeDeliveryReadRefusal as R, checkpoint};
        checkpoint(request)?;
        fgit_types::cell::admits_read(self.cell_state(), fgit_types::cell::ReadMode::Current)
            .map_err(R::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| R::Authority(Box::new(e)))?;
        if expected_head.is_some_and(|h| h != selected.basis().id()) {
            return Err(R::SnapshotMoved);
        }
        let source = Box::pin(
            fgit_admission::merge::native::dispatch::replay::read_source(
                &self.authority,
                request.authority(),
                selected.basis(),
                key,
                destination,
                &|| checkpoint(request).is_err(),
            ),
        )
        .await
        .map_err(|e| R::Admission(Box::new(e)))?;
        checkpoint(request)?;
        let events = crate::read_evidence_body_in(
            &self.authority,
            request.authority(),
            self.repository_id,
            crate::ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
            source.payload_root(),
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| R::Authority(Box::new(e)))?;
        checkpoint(request)?;
        Ok((selected.basis().id(), source, events))
    }

    /// Seal and publish a new one-send replay responsibility. This creates no
    /// forge event and never reopens or edits the source delivery's outcome.
    pub async fn enqueue_forge_replay_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        intent: &fgit_admission::merge::native::dispatch::replay::ReplayIntent,
        limits: AdmissionLimits,
    ) -> Result<AsciiSlug, NodeReceiveTransportRefusal> {
        self.enqueue_forge_replay_at_head_in(request, session, intent, None, limits)
            .await
    }

    /// Enqueue only while the exact selected head remains current, or recover
    /// the already published identical replay. The guard applies inside every
    /// authority CAS plan, never to recovery of an existing responsibility.
    pub async fn enqueue_forge_replay_at_head_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        intent: &fgit_admission::merge::native::dispatch::replay::ReplayIntent,
        expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
        limits: AdmissionLimits,
    ) -> Result<AsciiSlug, NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        self.receive_publication_admitted()?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let projection = self
            .durable_admission_projection(&context)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let checkpoint = || match checkpoint_pack_context(request.authority()) {
            PackContextCheckpoint::Live => Ok(()),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(_),
            } => Err(RefusalCode::ResourceBudgetExceeded),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None,
            } => Err(RefusalCode::CancellationInProgress),
        };
        Box::pin(
            fgit_admission::merge::native::dispatch::replay::enqueue_replay_at_head_async(
                &self.authority,
                request.authority(),
                &context,
                intent,
                expected_head,
                &projection,
                limits,
                &checkpoint,
            ),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }
    /// Read the original canonical route plan for explicit replay eligibility,
    /// including retired sources, without constructing a transport capability.
    pub async fn read_forge_dispatch_plan_in(
        &self,
        request: &NodeRequestContext,
        key: AsciiSlug,
        destination: AsciiSlug,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Option<CanonicalDispatchProgress>, selection::ForgeDeliveryReadRefusal> {
        self.read_forge_dispatch_plan_snapshot_in(request, key, destination, expected_head)
            .await
            .map(|(_, plan)| plan)
    }

    /// Return the exact head that authenticated this active or retired plan.
    /// A missing plan proves neither delivery nor permission to send.
    pub async fn read_forge_dispatch_plan_snapshot_in(
        &self,
        request: &NodeRequestContext,
        key: AsciiSlug,
        destination: AsciiSlug,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<
        (RepositoryAuthorityHeadId, Option<CanonicalDispatchProgress>),
        selection::ForgeDeliveryReadRefusal,
    > {
        use selection::{ForgeDeliveryReadRefusal as R, checkpoint};
        checkpoint(request)?;
        fgit_types::cell::admits_read(self.cell_state(), fgit_types::cell::ReadMode::Current)
            .map_err(R::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| R::Authority(Box::new(e)))?;
        if expected_head.is_some_and(|h| h != selected.basis().id()) {
            return Err(R::SnapshotMoved);
        }
        let plan = Box::pin(fgit_admission::merge::native::dispatch::read_dispatch_plan(
            &self.authority,
            request.authority(),
            selected.basis(),
            key,
            destination,
            &|| checkpoint(request).is_err(),
        ))
        .await
        .map_err(|e| R::Admission(Box::new(e)))?;
        checkpoint(request)?;
        Ok((selected.basis().id(), plan))
    }

    /// Compacts already-terminal (`Acknowledged` or `TerminallyFailed`) active
    /// outbox entries into an immutable `CanonicalOutboxSettledChunk` committed
    /// by a schema-v2 MMR compaction checkpoint under one exact-predecessor
    /// authority-head CAS.
    pub async fn compact_settled_outbox_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        limits: AdmissionLimits,
        max_entries: usize,
        crash_boundary: CompactionCrashBoundary,
    ) -> Result<Option<CompactionReport>, NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        self.receive_publication_admitted()?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        self.compact_terminal_entries_in(request, &context, limits, max_entries, crash_boundary)
            .await
    }

    async fn compact_terminal_entries_in(
        &self,
        request: &NodeRequestContext,
        context: &AdmissionContext,
        limits: AdmissionLimits,
        max_entries: usize,
        crash_boundary: CompactionCrashBoundary,
    ) -> Result<Option<CompactionReport>, NodeReceiveTransportRefusal> {
        let checkpoint = || match checkpoint_pack_context(request.authority()) {
            PackContextCheckpoint::Live => Ok(()),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(_),
            } => Err(RefusalCode::ResourceBudgetExceeded),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None,
            } => Err(RefusalCode::CancellationInProgress),
        };
        checkpoint().map_err(|code| {
            NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
            ))
        })?;
        let projection = self
            .durable_admission_projection(context)
            .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)))?;
        let report = Box::pin(compact_settled_outbox_async(
            &self.authority,
            request.authority(),
            context,
            &projection,
            limits,
            max_entries,
            crash_boundary,
            &checkpoint,
        ))
        .await
        .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)))?;
        if report.is_some() && self.forge_read_model_path().exists() {
            let _ = self.sync_forge_read_model_in(request).await;
        }
        Ok(report)
    }

    /// Synchronizes the persistent watermarked `fgit-projection` forge read
    /// model to the current authenticated head, settles built-in
    /// `"forge-projection"` outbox obligations with the verified reconciliation
    /// receipt, and compacts them into a schema-v2 MMR compaction checkpoint.
    ///
    /// External webhook destinations and unresolved escalations are untouched.
    pub async fn settle_and_compact_projection_outbox_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        limits: AdmissionLimits,
        max_entries: usize,
        crash_boundary: CompactionCrashBoundary,
    ) -> Result<Option<CompactionReport>, NodeReceiveTransportRefusal> {
        self.settle_and_compact_projection_outbox_checked_in(
            request,
            session,
            limits,
            max_entries,
            crash_boundary,
        )
        .await
        .map_err(|error| {
            let code = match error {
                ProjectionCompactionRefusal::Node(error) => return error,
                ProjectionCompactionRefusal::RegistryUnavailable => RefusalCode::EvidenceInvalid,
                ProjectionCompactionRefusal::Outstanding { .. } => {
                    RefusalCode::ObligationsOutstanding
                }
            };
            NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
            ))
        })
    }

    /// As above, with a bounded diagnostic for trusted-local operators.
    /// A projection receipt cannot stand in for webhook delivery.
    pub async fn settle_and_compact_projection_outbox_checked_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        limits: AdmissionLimits,
        max_entries: usize,
        crash_boundary: CompactionCrashBoundary,
    ) -> Result<Option<CompactionReport>, ProjectionCompactionRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        self.push_quota.evaluate(&authenticated.principal_id())?;
        self.receive_publication_admitted()?;
        let checkpoint = || match checkpoint_pack_context(request.authority()) {
            PackContextCheckpoint::Live => Ok(()),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: Some(_),
            } => Err(RefusalCode::ResourceBudgetExceeded),
            PackContextCheckpoint::Stopped {
                budget_exhaustion: None,
            } => Err(RefusalCode::CancellationInProgress),
        };
        checkpoint().map_err(|code| {
            NodeReceiveTransportRefusal::Admission(Box::new(
                fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
            ))
        })?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let root = self.storage_root().join("webhooks");
        let (_registration_guard, active) = WebhookStore::fence_projection_compaction(&root)
            .map_err(|_| ProjectionCompactionRefusal::RegistryUnavailable)?;
        if let Some(webhook_id) = active {
            // Count retained projection entries only for diagnostics. A
            // concurrent publish could add one even after an empty snapshot,
            // so this branch must NEVER grant projection settlement.
            let snapshot = self
                .read_forge_outbox_snapshot_in(request, fgit_codec::MAX_OUTBOX_STATE_ENTRIES, None)
                .await
                .map_err(|error| {
                    use selection::ForgeDeliveryReadRefusal as R;
                    let code = match error {
                        R::Cancelled => RefusalCode::CancellationInProgress,
                        R::BudgetExceeded => RefusalCode::ResourceBudgetExceeded,
                        R::Admission(e) => return NodeReceiveTransportRefusal::Admission(e),
                        R::Cell(e) => return NodeReceiveTransportRefusal::CellState(e),
                        _ => RefusalCode::EvidenceInvalid,
                    };
                    NodeReceiveTransportRefusal::Admission(Box::new(
                        fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
                    ))
                })?;
            let retained = snapshot
                .entries
                .iter()
                .filter(|entry| {
                    entry.effect_class().as_str() == "forge-event"
                        && entry.destination().as_str() == "forge-projection"
                })
                .count();
            if retained > 0 {
                return Err(ProjectionCompactionRefusal::Outstanding {
                    webhook_id,
                    retained,
                });
            }
            return self
                .compact_terminal_entries_in(request, &context, limits, max_entries, crash_boundary)
                .await
                .map_err(Into::into);
        }
        let sync = self
            .sync_forge_read_model_in(request)
            .await
            .map_err(|err| {
                let code = match err {
                    fgit_projection::forge_read_model::ForgeReadModelError::Cancelled => {
                        RefusalCode::CancellationInProgress
                    }
                    fgit_projection::forge_read_model::ForgeReadModelError::ForgeRefusal(code) => {
                        code
                    }
                    _ => RefusalCode::EvidenceInvalid,
                };
                NodeReceiveTransportRefusal::Admission(Box::new(
                    fgit_admission::AdmissionError::AsyncProjectionUnavailable(code),
                ))
            })?;
        let head_hex = fgit_crypto::lowercase_hex(
            sync.watermark
                .authority_head
                .as_internal_object_id()
                .digest()
                .as_bytes(),
        );
        let evidence = format!(
            "fgit-projection/forge-read-model/v1:head={head_hex}:gen={}:sha256={}",
            sync.watermark.authority_generation.get(),
            sync.reconciliation_sha256
        );
        let projection = self
            .durable_admission_projection(&context)
            .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)))?;
        let report = Box::pin(settle_and_compact_projection_outbox_at_async(
            &self.authority,
            request.authority(),
            &context,
            &projection,
            limits,
            sync.watermark.authority_head,
            evidence.as_bytes(),
            max_entries,
            crash_boundary,
            &checkpoint,
        ))
        .await
        .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)))?;
        if report.is_some() {
            let _ = self.sync_forge_read_model_in(request).await;
        }
        Ok(report)
    }
}
