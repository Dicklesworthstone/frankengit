use super::codec::{self, Entry, EntryKind, Row};
use super::{
    NativeTaskClaimRequest, NativeTaskPosition, NativeTaskRefusal, NativeTaskStore,
    adapter_identity, digest,
};
use crate::{
    ActiveTaskClaim, AgentChangePlan, AgentChangePlanSpec, AgentControlPulse,
    AgentSituationReceipt, AuthorityBoundTaskClaimApplication,
    AuthorityBoundTaskProjectionSnapshot, EvidenceClass, IntentRun, LogicalTime, PlanApproval,
    PlanCheckpoint, PlanCheckpointId, PlanCheckpointPurpose, PlanEvidenceRequirement,
    PlanRequirementId, PlanStopConditionSet, PlanSurface, PlanSurfaceKind, RejectedShortcutSet,
    SituationComponent, SituationComponentKind, SituationOmissionReason,
    TaskClaimPersistenceOutcome, TaskClaimReceipt, TaskPhase, TaskProjectionAssignment,
    TaskProjectionMutationEnvelope, TaskProjectionStoreExecution, TaskReleaseDisposition,
    WorkConflict, WorkEligibilityInputs, WorkFrontier, WorkItem, WorkRankingInputs,
    execute_task_projection_store, persist_task_claim,
};
use fgit_crypto::sha256_digest;

/// Persistence and activation are reported separately: expiration, interruption,
/// or failed refresh after a confirmed write never means that no lease exists.
pub struct NativeTaskClaimOutcome {
    pub persistence: TaskClaimPersistenceOutcome,
    pub activation: Option<ActiveTaskClaim>,
    pub activation_refusal: Option<NativeTaskRefusal>,
    pub position: NativeTaskPosition,
}
/// Cleanup persistence only. It does not certify cancellation of an active
/// controller, settlement of effects, or release of operating-system resources.
pub struct NativeTaskReleaseOutcome {
    pub envelope: TaskProjectionMutationEnvelope,
    pub persistence: TaskProjectionStoreExecution,
    pub position: NativeTaskPosition,
}
pub(super) struct Control {
    pub pulse: AgentControlPulse,
    pub plan: AgentChangePlan,
    pub application: AuthorityBoundTaskClaimApplication,
}

pub(super) fn build(
    request: &NativeTaskClaimRequest,
    run: &IntentRun,
) -> Result<Control, NativeTaskRefusal> {
    if run
        .commitment()
        .map_err(|_| NativeTaskRefusal::Binding)?
        .as_bytes()
        != &request.expected_run()
        || run.run_id() != request.checkpoint.run_id()
    {
        return Err(NativeTaskRefusal::Binding);
    }
    let authority = run
        .authority_read_receipt()
        .ok_or(NativeTaskRefusal::Binding)?;
    if authority.repository_id() != request.repository {
        return Err(NativeTaskRefusal::Binding);
    }
    let task = task_id(request);
    let before = AuthorityBoundTaskProjectionSnapshot::observed(
        authority,
        task,
        request.previous_generation,
        request.previous_phase,
        request.previous_assignment,
        request.claimed_at,
    )
    .map_err(|_| NativeTaskRefusal::Control("predecessor"))?;
    let observed = situation(run, request.previous_generation, request.claimed_at)?;
    let item = WorkItem::new(
        task,
        request.previous_generation,
        request.previous_phase,
        WorkRankingInputs::new(0, 1, 1),
        WorkEligibilityInputs::new(
            0,
            request.previous_assignment.run_id(),
            None,
            true,
            WorkConflict::Clear,
        ),
    );
    let frontier = WorkFrontier::build_action_scoped(&observed, vec![item])
        .map_err(|_| NativeTaskRefusal::Control("frontier"))?;
    let pulse = AgentControlPulse::build(&observed, &frontier, Some(run))
        .map_err(|_| NativeTaskRefusal::Control("pulse"))?;
    let surfaces: Vec<_> = request
        .definition
        .paths()
        .iter()
        .map(|path| PlanSurface::new(PlanSurfaceKind::RepositoryPath, digest(path.as_bytes())))
        .collect();
    let purpose = match request.previous_phase {
        TaskPhase::Open => PlanCheckpointPurpose::ImplementSlice,
        TaskPhase::InProgress
            if matches!(
                request.previous_assignment,
                TaskProjectionAssignment::Assigned { .. }
            ) =>
        {
            PlanCheckpointPurpose::ImplementSlice
        }
        TaskPhase::Rework => PlanCheckpointPurpose::RepairSlice,
        _ => return Err(NativeTaskRefusal::Control("task phase")),
    };
    // The exact operator-granted scope, budgets and approval enter the plan.
    // Task text supplies objectives/obligations, never already-executed evidence.
    let spec = AgentChangePlanSpec::new(
        digest(request.definition.acceptance().as_bytes()),
        run.allowed_operation_classes(),
        run.resource_budget(),
        PlanStopConditionSet::MANDATORY,
        RejectedShortcutSet::BASELINE,
        PlanApproval::Granted {
            approval_root: request.approval,
        },
    )
    .with_surfaces(surfaces.clone(), surfaces)
    .with_checkpoints(vec![PlanCheckpoint::new(
        PlanCheckpointId::from_bytes(request.definition.identity()),
        purpose,
        digest(request.definition.objective().as_bytes()),
        digest(request.definition.acceptance().as_bytes()),
    )])
    .with_evidence_plan(
        request
            .definition
            .checks()
            .iter()
            .map(|check| {
                PlanEvidenceRequirement::new(
                    PlanRequirementId::from_bytes(sha256_digest(check.as_bytes())),
                    EvidenceClass::Executed,
                    digest(check.as_bytes()),
                    false,
                )
            })
            .collect(),
    );
    // Reconstruct only with the original authenticated run. Retained source
    // packets change the plan/claim identity; legacy empty-context plans keep
    // their original identity through recovery and release.
    let contexts = request.context_packets(run)?;
    let plan = AgentChangePlan::build(&pulse, run, &contexts, spec)
        .map_err(|_| NativeTaskRefusal::Control("plan"))?;
    let evidence = digest(&request.origin);
    let application = before
        .claim(
            &pulse,
            &plan,
            run,
            request.claimed_at,
            request.expires_at,
            adapter_identity(),
            evidence,
        )
        .map_err(|_| NativeTaskRefusal::Control("claim"))?;
    Ok(Control {
        pulse,
        plan,
        application,
    })
}
fn task_id(request: &NativeTaskClaimRequest) -> crate::WorkTaskId {
    let mut bytes = b"frankengit.native-task-id/v1\0".to_vec();
    bytes.extend_from_slice(request.repository.as_bytes());
    bytes.extend_from_slice(request.definition.name().as_bytes());
    crate::WorkTaskId::from_bytes(sha256_digest(&bytes))
}
pub(super) fn situation(
    run: &IntentRun,
    generation: [u8; 32],
    at: LogicalTime,
) -> Result<AgentSituationReceipt, NativeTaskRefusal> {
    let authority = run
        .authority_read_receipt()
        .ok_or(NativeTaskRefusal::Binding)?;
    let components = std::array::from_fn(|index| {
        let kind = SituationComponentKind::ALL[index];
        if kind == SituationComponentKind::TaskProjection {
            SituationComponent::observed(kind, authority.authority_head_id(), generation)
        } else {
            let mut omitted = b"native-single-task-journal-v1/not-configured/".to_vec();
            omitted.extend_from_slice(kind.to_string().as_bytes());
            SituationComponent::omitted(
                kind,
                SituationOmissionReason::NotConfigured,
                sha256_digest(&omitted),
            )
        }
    });
    AgentSituationReceipt::build(authority.clone(), Some(run), None, at, components)
        .map_err(|_| NativeTaskRefusal::Control("situation"))
}

impl NativeTaskStore<'_> {
    pub(super) fn checked_control(
        &mut self,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
    ) -> Result<Control, NativeTaskRefusal> {
        self.reload()?;
        if request.origin != self.origin
            || request.repository != self.header.repository
            || request.sponsor != self.header.sponsor
            || request.definition != self.header.definition
            || run.authority_read_receipt() != Some(&self.authority)
            || sha256_digest(&request.encode()?) != request.request_id()
        {
            return Err(NativeTaskRefusal::Binding);
        }
        self.verify_prefix(request.before_position)?;
        let control = build(request, run)?;
        let envelope = TaskProjectionMutationEnvelope::from_claim(&control.application)
            .map_err(|_| NativeTaskRefusal::Control("claim envelope"))?;
        let (_, position) = codec::frame(
            request.before_position,
            &Entry::from_envelope(&envelope)?.encode()?,
        )?;
        if envelope.envelope_id().as_bytes() != &request.envelope
            || position != request.claimed_position
        {
            return Err(NativeTaskRefusal::Binding);
        }
        Ok(control)
    }
    pub(super) fn verify_prefix(
        &self,
        expected: NativeTaskPosition,
    ) -> Result<(), NativeTaskRefusal> {
        let header = self.header.encode()?;
        let mut position = NativeTaskPosition {
            entries: 0,
            bytes: header.len() as u64,
            digest: self.origin,
        };
        if position == expected {
            return Ok(());
        }
        for entry in &self.entries {
            (self.clock)()?;
            position = codec::frame(position, &entry.encode()?)?.1;
            if position == expected {
                return Ok(());
            }
        }
        Err(NativeTaskRefusal::Anchor)
    }
    pub fn persist_claim(
        &mut self,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
    ) -> Result<NativeTaskClaimOutcome, NativeTaskRefusal> {
        let control = self.checked_control(request, run)?;
        let current = self.row();
        let now = (self.clock)()?;
        if current == Row::from_snapshot(control.application.before_snapshot())?
            && (!run.is_open_at(now) || now >= request.expires_at)
        {
            return Err(NativeTaskRefusal::Expired);
        }
        let persistence = persist_task_claim(
            self,
            control.application,
            &control.pulse,
            &control.plan,
            run,
        )
        .map_err(|_| {
            self.last_error
                .clone()
                .unwrap_or(NativeTaskRefusal::Control("claim persistence"))
        })?;
        let mut result = NativeTaskClaimOutcome {
            persistence,
            activation: None,
            activation_refusal: None,
            position: self.position,
        };
        if let TaskClaimPersistenceOutcome::Persisted(persisted) = &result.persistence {
            let activation = (|| {
                let current = self.observation()?;
                if current.snapshot_id() != persisted.snapshot().snapshot_id() {
                    return Err(NativeTaskRefusal::Generation);
                }
                let fresh = situation(run, current.generation(), current.observed_at())?;
                persisted
                    .claim_receipt()
                    .activate(&fresh, run)
                    .map_err(|_| NativeTaskRefusal::Expired)
            })();
            match activation {
                Ok(active) => result.activation = Some(active),
                Err(error) => result.activation_refusal = Some(error),
            }
        }
        result.position = self.position;
        Ok(result)
    }

    pub fn release_claim(
        &mut self,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
        disposition: TaskReleaseDisposition,
    ) -> Result<NativeTaskReleaseOutcome, NativeTaskRefusal> {
        let control = self.checked_control(request, run)?;
        self.verify_prefix(request.claimed_position)?;
        let claimed = Row::from_snapshot(control.application.snapshot())?;
        let index = usize::try_from(
            request
                .claimed_position
                .entries
                .checked_sub(1)
                .ok_or(NativeTaskRefusal::Binding)?,
        )
        .map_err(|_| NativeTaskRefusal::Limit)?;
        let original = self.entries.get(index).ok_or(NativeTaskRefusal::Anchor)?;
        if original.kind != EntryKind::Standard
            || original.envelope != request.envelope
            || original.after != claimed
        {
            return Err(NativeTaskRefusal::Binding);
        }
        let claim = TaskClaimReceipt::admit(
            &control.pulse,
            &control.plan,
            run,
            control.application.projection().clone(),
        )
        .map_err(|_| NativeTaskRefusal::Control("original claim"))?;
        let now = (self.clock)()?;
        let row = self.row();
        let previous_release = self.entries.last().filter(|entry| {
            entry.kind == EntryKind::Standard
                && entry.before == claimed
                && entry.after.lease.is_none()
        });
        let resolved_at = if row == claimed {
            now
        } else if let Some(entry) = previous_release {
            entry.at
        } else {
            return Err(NativeTaskRefusal::Generation);
        };
        let before = claimed.snapshot(&self.authority, self.header.task_id(), resolved_at)?;
        let (after, transition) = before
            .release_confirmed_claim(
                &claim,
                run,
                disposition,
                resolved_at,
                adapter_identity(),
                digest(&request.request_id()),
            )
            .map_err(|_| NativeTaskRefusal::Control("confirmed claim cleanup"))?;
        let envelope = TaskProjectionMutationEnvelope::from_parts(before, after, &transition)
            .map_err(|_| NativeTaskRefusal::Control("release envelope"))?;
        if let Some(entry) = previous_release {
            if entry.envelope != *envelope.envelope_id().as_bytes() {
                return Err(NativeTaskRefusal::Generation);
            }
        }
        let persistence = execute_task_projection_store(self, &envelope).map_err(|_| {
            self.last_error
                .clone()
                .unwrap_or(NativeTaskRefusal::Control("release persistence"))
        })?;
        Ok(NativeTaskReleaseOutcome {
            envelope,
            persistence,
            position: self.position,
        })
    }
}
