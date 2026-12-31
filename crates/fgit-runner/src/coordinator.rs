#![forbid(unsafe_code)]
//! Workflow execution coordinator, runner obligations, and check publication.
//!
//! The coordinator schedules admitted workflow graphs and emits check proposals;
//! a proposal is not a canonical forge publication. The containment substrate
//! remains responsible for actual process isolation. In-memory recovery is not
//! a durable restart journal or evidence that a crashed process was reaped.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};

use fgit_crypto::{Digest, DigestAlgorithm, DigestBytes, sha256_digest};
use fgit_resource::kinds::{NetworkPolicy, WorkspaceAbortReason};
use fgit_resource::{ObligationLedger, OpaqueHandle, QuiescenceReceipt};
use fgit_schema::workflow::{Condition, OutputValues, WorkflowGraph, WorkflowRefusal};
use fgit_types::{GitOid, RepositoryId, TenantId};

use crate::workflow::conditions::{extend_matrix_results, job_condition};
use crate::workflow::{JobOutcome, MAX_JOBS, MAX_STEPS, StepObservation, WorkflowError};
use crate::{
    BuildCommand, BuildInputCapsule, CheckOutcome, CheckReceipt, Commitment, ContainmentSubstrate,
    EnvironmentBinding, JobRequest, ResourceCeilings, RunnerControlPlane, RunnerPolicy,
    RunnerRefusal, RunnerText, SandboxProfile, SecretBroker, SourceObject, TrustDomain,
};

const WORKFLOW_RUN_DOMAIN: &[u8] = b"frankengit/workflow-run/v1\0";
const ATTEMPT_DOMAIN: &[u8] = b"frankengit/workflow-attempt/v1\0";
const JOB_ATTEMPT_DOMAIN: &[u8] = b"frankengit/workflow-job-attempt/v1\0";
const STEP_ATTEMPT_DOMAIN: &[u8] = b"frankengit/workflow-step-attempt/v1\0";
const CHECK_FACT_DOMAIN: &[u8] = b"frankengit/check-fact/v1\0";

/// Explicit bounded execution profile of `WorkflowCoordinator::execute_job`.
pub const COMMAND_ONLY_PROFILE: &str = "coordinator-command-only-v1";

/// Canonical identity of a single workflow execution run.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WorkflowRunId(Commitment);
impl WorkflowRunId {
    #[must_use]
    pub fn derive(
        tenant: &TenantId,
        repo: &RepositoryId,
        source_head: Commitment,
        source_commit: &GitOid,
        graph_id: Commitment,
        trigger: &str,
        sequence: u64,
    ) -> Self {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(WORKFLOW_RUN_DOMAIN);
        bytes.extend_from_slice(tenant.as_bytes());
        bytes.extend_from_slice(repo.as_bytes());
        bytes.extend_from_slice(source_head.digest().bytes().as_bytes());
        bytes.extend_from_slice(source_commit.as_bytes());
        bytes.extend_from_slice(graph_id.digest().bytes().as_bytes());
        bytes.extend_from_slice(trigger.as_bytes());
        bytes.extend_from_slice(&sequence.to_be_bytes());
        Self(commitment(&bytes))
    }
    #[must_use]
    pub const fn commitment(&self) -> Commitment {
        self.0
    }
}
impl fmt::Display for WorkflowRunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "run:{}", self.0)
    }
}

fn commitment(bytes: &[u8]) -> Commitment {
    let digest = sha256_digest(bytes);
    let body = DigestBytes::try_new(&digest).expect("SHA-256 is exactly 32 bytes");
    Commitment(Digest::new(DigestAlgorithm::Sha256.id(), body))
}

/// Canonical identity of one run attempt.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AttemptId(Commitment);
impl AttemptId {
    #[must_use]
    pub fn derive(run_id: WorkflowRunId, attempt_number: u32) -> Self {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(ATTEMPT_DOMAIN);
        bytes.extend_from_slice(run_id.0.digest().bytes().as_bytes());
        bytes.extend_from_slice(&attempt_number.to_be_bytes());
        Self(commitment(&bytes))
    }
    #[must_use]
    pub const fn commitment(&self) -> Commitment {
        self.0
    }
}
impl fmt::Display for AttemptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "attempt:{}", self.0)
    }
}

/// Canonical identity of one job attempt within a run attempt.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct JobAttemptId(Commitment);
impl JobAttemptId {
    #[must_use]
    pub fn derive(attempt_id: AttemptId, job_id: &str, job_attempt: u32) -> Self {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(JOB_ATTEMPT_DOMAIN);
        bytes.extend_from_slice(attempt_id.0.digest().bytes().as_bytes());
        bytes.extend_from_slice(job_id.as_bytes());
        bytes.extend_from_slice(&job_attempt.to_be_bytes());
        Self(commitment(&bytes))
    }
    #[must_use]
    pub const fn commitment(&self) -> Commitment {
        self.0
    }
}

/// Canonical identity of one step execution attempt.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StepAttemptId(Commitment);
impl StepAttemptId {
    #[must_use]
    pub fn derive(job_attempt: JobAttemptId, step_index: usize) -> Self {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(STEP_ATTEMPT_DOMAIN);
        bytes.extend_from_slice(job_attempt.0.digest().bytes().as_bytes());
        bytes.extend_from_slice(&(step_index as u64).to_be_bytes());
        Self(commitment(&bytes))
    }
    #[must_use]
    pub const fn commitment(&self) -> Commitment {
        self.0
    }
}

/// Idempotency key ensuring duplicate trigger events do not execute twice.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IdempotencyKey(String);
impl IdempotencyKey {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }
    #[must_use]
    pub fn of(
        trigger_name: &str,
        source_commit: &GitOid,
        workflow_path: &str,
        sequence: u64,
    ) -> Self {
        Self(format!(
            "{trigger_name}:{source_commit}:{workflow_path}:{sequence}"
        ))
    }
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DrainReason {
    Cancelled(CancellationReason),
    TimedOut {
        elapsed: Duration,
        limit: Duration,
    },
    Preempted {
        concurrency_group: String,
        preempting_run: WorkflowRunId,
    },
    WorkerFailure(String),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CancellationReason {
    UserRequested,
    ConcurrencyPreempted {
        group: String,
        newer_run: WorkflowRunId,
    },
    StaleSource {
        expected_head: Commitment,
        observed_head: Commitment,
    },
    PolicyRevocation {
        detail: String,
    },
    ParentCancelled,
    CrashRecovery,
}
impl fmt::Display for CancellationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserRequested => write!(f, "user requested cancellation"),
            Self::ConcurrencyPreempted { group, newer_run } => write!(
                f,
                "preempted in concurrency group '{group}' by newer run {newer_run}"
            ),
            Self::StaleSource {
                expected_head,
                observed_head,
            } => write!(
                f,
                "source became stale: expected {expected_head}, observed {observed_head}"
            ),
            Self::PolicyRevocation { detail } => write!(f, "policy revoked: {detail}"),
            Self::ParentCancelled => write!(f, "parent run was cancelled"),
            Self::CrashRecovery => write!(f, "reaped during coordinator crash recovery"),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RunStatus {
    Queued,
    Running,
    Draining { reason: DrainReason },
    Terminal(RunOutcome),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RunOutcome {
    Succeeded,
    Failed {
        failed_jobs: Vec<String>,
    },
    Cancelled {
        reason: CancellationReason,
    },
    TimedOut {
        elapsed: Duration,
        limit: Duration,
    },
    ContainmentFailure {
        detail: String,
    },
    Invalidated {
        reason: String,
    },
    /// One or more job check results could not be published to the obligation
    /// ledger; the run is never reported as passed and the unpublished checks
    /// can be retried once capacity is restored (`frankengit-relied-on-errors-dropped-petfr`).
    CheckPublicationFailed {
        failed_jobs: Vec<String>,
        reason: String,
    },
}
impl RunOutcome {
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Succeeded)
    }
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed { .. } => "failed",
            Self::Cancelled { .. } => "cancelled",
            Self::TimedOut { .. } => "timed_out",
            Self::ContainmentFailure { .. } => "containment_failure",
            Self::Invalidated { .. } => "invalidated",
            Self::CheckPublicationFailed { .. } => "result_not_recorded",
        }
    }
}

/// A check publication fact that could not be recorded in the obligation ledger
/// and remains pending retry with an explicit refusal reason.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnpublishedCheckFact {
    pub fact: CheckRunFact,
    pub authority_head: Commitment,
    pub reason: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JobStatus {
    Queued,
    Running,
    Draining { reason: DrainReason },
    Terminal(JobOutcome),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConcurrencyGroup {
    pub name: String,
    pub cancel_in_progress: bool,
}
impl ConcurrencyGroup {
    pub fn new(name: impl Into<String>, cancel_in_progress: bool) -> Self {
        Self {
            name: name.into(),
            cancel_in_progress,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TriggerContext {
    pub trigger_name: String,
    pub is_fork: bool,
    pub trust_domain: TrustDomain,
    pub actor: String,
    pub concurrency_group: Option<ConcurrencyGroup>,
}
impl TriggerContext {
    pub fn trusted_push(actor: impl Into<String>) -> Self {
        Self {
            trigger_name: "push".to_owned(),
            is_fork: false,
            trust_domain: TrustDomain::new(
                RunnerText::parse("trust", "canonical-main").expect("valid domain"),
            ),
            actor: actor.into(),
            concurrency_group: None,
        }
    }
    pub fn fork_pull_request(pr_number: u64, actor: impl Into<String>) -> Self {
        Self {
            trigger_name: "pull_request".to_owned(),
            is_fork: true,
            trust_domain: TrustDomain::new(
                RunnerText::parse("trust", &format!("fork-pr-{pr_number}")).expect("valid domain"),
            ),
            actor: actor.into(),
            concurrency_group: None,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoordinatorLimits {
    pub max_concurrent_jobs: usize,
    pub max_queued_runs: usize,
    pub step_timeout: Duration,
    pub run_timeout: Duration,
    pub drain_timeout: Duration,
    pub max_retries_per_job: u32,
}
impl Default for CoordinatorLimits {
    fn default() -> Self {
        Self {
            max_concurrent_jobs: 16,
            max_queued_runs: 128,
            step_timeout: Duration::from_secs(300),
            run_timeout: Duration::from_secs(3600),
            drain_timeout: Duration::from_secs(30),
            max_retries_per_job: 2,
        }
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObligationSummary {
    pub runner_slots_reserved: usize,
    pub runner_slots_committed: usize,
    pub runner_slots_aborted: usize,
    pub runner_slots_acknowledged: usize,
    pub secret_leases_issued: usize,
    pub secret_leases_revoked: usize,
    pub check_publications_emitted: usize,
    pub check_publications_settled: usize,
    /// Job-scoped executor responsibilities, distinct from runner-slot receipts.
    pub workflow_scopes_opened: usize,
    pub workflow_scopes_closed: usize,
}
impl ObligationSummary {
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.runner_slots_committed
            .checked_add(self.runner_slots_aborted)
            == Some(self.runner_slots_reserved)
            && self.runner_slots_committed == self.runner_slots_acknowledged
            && self.secret_leases_issued == self.secret_leases_revoked
            && self.check_publications_emitted == self.check_publications_settled
            && self.workflow_scopes_opened == self.workflow_scopes_closed
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoordinatorRefusal {
    DuplicateIdempotencyKey(IdempotencyKey),
    QueueCapacityExceeded {
        limit: usize,
    },
    RunNotFound(WorkflowRunId),
    JobNotFound(String),
    InvalidStateTransition {
        from: String,
        to: String,
    },
    StaleAuthorityHead {
        expected: Commitment,
        actual: Commitment,
    },
    PolicyRevoked(String),
    ObligationLeak(String),
    WorkflowRefusal(WorkflowError),
    RunnerRefusal(RunnerRefusal),
    ContainmentFailure(String),
    UnsupportedExecution {
        job_id: String,
        reason: &'static str,
    },
}
impl fmt::Display for CoordinatorRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateIdempotencyKey(k) => {
                write!(f, "duplicate idempotency key: {}", k.as_str())
            }
            Self::QueueCapacityExceeded { limit } => {
                write!(f, "queue capacity exceeded (limit: {limit})")
            }
            Self::RunNotFound(id) => write!(f, "workflow run not found: {id}"),
            Self::JobNotFound(id) => write!(f, "job not found: {id}"),
            Self::InvalidStateTransition { from, to } => {
                write!(f, "invalid state transition from {from} to {to}")
            }
            Self::StaleAuthorityHead { expected, actual } => write!(
                f,
                "stale authority head: expected {expected}, actual: {actual}"
            ),
            Self::PolicyRevoked(detail) => write!(f, "policy revoked: {detail}"),
            Self::ObligationLeak(detail) => write!(f, "obligation leak: {detail}"),
            Self::WorkflowRefusal(e) => write!(f, "workflow refusal: {e}"),
            Self::RunnerRefusal(e) => write!(f, "runner refusal: {e:?}"),
            Self::ContainmentFailure(detail) => write!(f, "containment failure: {detail}"),
            Self::UnsupportedExecution { job_id, reason } => {
                write!(f, "unsupported execution for job {job_id}: {reason}")
            }
        }
    }
}
impl std::error::Error for CoordinatorRefusal {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckRunFact {
    pub run_id: WorkflowRunId,
    pub job_id: String,
    pub status: CheckRunStatus,
    pub conclusion: Option<CheckRunConclusion>,
    pub receipt_commitment: Option<Commitment>,
    pub timestamp_millis: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckRunStatus {
    Queued,
    InProgress,
    Completed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckRunConclusion {
    Success,
    Failure,
    Neutral,
    Cancelled,
    TimedOut,
    ActionRequired,
}
impl CheckRunFact {
    #[must_use]
    pub fn canonical_commitment(&self) -> Commitment {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CHECK_FACT_DOMAIN);
        bytes.extend_from_slice(self.run_id.0.digest().bytes().as_bytes());
        bytes.extend_from_slice(self.job_id.as_bytes());
        bytes.push(match self.status {
            CheckRunStatus::Queued => 1,
            CheckRunStatus::InProgress => 2,
            CheckRunStatus::Completed => 3,
        });
        bytes.push(match self.conclusion {
            None => 0,
            Some(CheckRunConclusion::Success) => 1,
            Some(CheckRunConclusion::Failure) => 2,
            Some(CheckRunConclusion::Neutral) => 3,
            Some(CheckRunConclusion::Cancelled) => 4,
            Some(CheckRunConclusion::TimedOut) => 5,
            Some(CheckRunConclusion::ActionRequired) => 6,
        });
        if let Some(receipt) = self.receipt_commitment {
            bytes.extend_from_slice(receipt.digest().bytes().as_bytes());
        }
        bytes.extend_from_slice(&self.timestamp_millis.to_be_bytes());
        commitment(&bytes)
    }
}

pub struct ActiveRun {
    pub id: WorkflowRunId,
    pub attempt_id: AttemptId,
    pub attempt_number: u32,
    pub idempotency_key: IdempotencyKey,
    pub tenant: TenantId,
    pub repository: RepositoryId,
    pub authority_head: Commitment,
    pub source_commit: GitOid,
    pub graph: WorkflowGraph,
    pub graph_id: Commitment,
    pub trigger_ctx: TriggerContext,
    pub status: RunStatus,
    pub created_at: Instant,
    pub started_at: Option<Instant>,
    pub job_statuses: BTreeMap<String, JobStatus>,
    pub job_attempts: BTreeMap<String, u32>,
    pub job_receipts: BTreeMap<String, CheckReceipt>,
    pub job_outputs: BTreeMap<String, Vec<StepObservation>>,
    /// Literal exports retained only after a trusted job has fully settled.
    /// The scheduler and native executor evaluate dependency predicates over
    /// the same data, never over a still-live workspace or provisional capture.
    pub job_output_values: BTreeMap<String, OutputValues>,
    /// Check publication facts whose obligation-ledger admission failed and
    /// await explicit retry (`frankengit-relied-on-errors-dropped-petfr`).
    pub unpublished_check_facts: Vec<UnpublishedCheckFact>,
    pub concurrency_group: Option<String>,
    pub execution_profile: CoordinatorExecutionProfile,
}
pub struct WorkflowCoordinator {
    limits: CoordinatorLimits,
    ceilings: ResourceCeilings,
    control_plane: RunnerControlPlane,
    secret_broker: SecretBroker,
    active_runs: BTreeMap<WorkflowRunId, ActiveRun>,
    idempotency_map: BTreeMap<(TenantId, RepositoryId, IdempotencyKey), WorkflowRunId>,
    concurrency_groups: BTreeMap<(TenantId, RepositoryId, String), VecDeque<WorkflowRunId>>,
    outbox_facts: Vec<CheckRunFact>,
    ledger: obligations::CoordinatorObligationLedger,
    obligations: ObligationSummary,
}

impl WorkflowCoordinator {
    pub fn new(
        limits: CoordinatorLimits,
        ceilings: ResourceCeilings,
        runner_slots: u16,
    ) -> Result<Self, CoordinatorRefusal> {
        if limits.max_concurrent_jobs == 0
            || limits.max_queued_runs == 0
            || limits.step_timeout.is_zero()
            || limits.run_timeout.is_zero()
            || limits.drain_timeout.is_zero()
            || limits.step_timeout > limits.run_timeout
        {
            return Err(CoordinatorRefusal::WorkflowRefusal(
                WorkflowError::InvalidLimits,
            ));
        }
        let control_plane = RunnerControlPlane::new(ceilings, runner_slots)
            .map_err(CoordinatorRefusal::RunnerRefusal)?;
        Ok(Self {
            limits,
            ceilings,
            control_plane,
            secret_broker: SecretBroker::default(),
            active_runs: BTreeMap::new(),
            idempotency_map: BTreeMap::new(),
            concurrency_groups: BTreeMap::new(),
            outbox_facts: Vec::new(),
            ledger: obligations::CoordinatorObligationLedger::new(),
            obligations: ObligationSummary::default(),
        })
    }
    #[must_use]
    pub const fn obligations(&self) -> &ObligationSummary {
        &self.obligations
    }

    /// Inspects the region-backed typed obligation ledger owning every runner
    /// slot, workspace scope, outbox proposal, and secret lease.
    #[must_use]
    pub const fn obligation_ledger(&self) -> &ObligationLedger {
        self.ledger.ledger()
    }

    /// Explicitly closes this coordinator's obligation region, proving
    /// quiescence or surfacing a typed containment failure naming any
    /// unsettled or leaked obligations.
    pub fn close_region(self) -> Result<QuiescenceReceipt, CoordinatorRefusal> {
        self.ledger.close_region()
    }

    pub(super) fn sync_obligations(&mut self) {
        self.obligations = self.ledger.summary().clone();
    }

    pub(super) fn has_open_workspace_scopes(&self) -> bool {
        self.ledger.has_open_workspace_scopes()
    }

    pub(super) fn open_workspace_scope(
        &mut self,
        base_tree: GitOid,
        tag: Commitment,
    ) -> Result<(), CoordinatorRefusal> {
        self.ledger.open_workspace_scope(base_tree, tag)?;
        self.sync_obligations();
        Ok(())
    }

    pub(super) fn commit_workspace_scope(
        &mut self,
        tag: Commitment,
    ) -> Result<(), CoordinatorRefusal> {
        self.ledger.commit_workspace_scope(tag)?;
        self.sync_obligations();
        Ok(())
    }

    pub(super) fn abort_workspace_scope(
        &mut self,
        reason: WorkspaceAbortReason,
    ) -> Result<(), CoordinatorRefusal> {
        self.ledger.abort_workspace_scope(reason)?;
        self.sync_obligations();
        Ok(())
    }

    pub(super) fn emit_check_fact(
        &mut self,
        fact: CheckRunFact,
        authority_head: Commitment,
    ) -> Result<(), CoordinatorRefusal> {
        self.ledger.emit_check_publication(&fact, authority_head)?;
        self.outbox_facts.push(fact);
        self.sync_obligations();
        Ok(())
    }

    /// Emits a check fact and, on ledger/publication refusal, retains it in
    /// `run.unpublished_check_facts` with an explicit `"result not recorded"`
    /// reason rather than silently dropping the error.
    pub(super) fn emit_check_fact_or_record_failure(
        &mut self,
        run_id: WorkflowRunId,
        fact: CheckRunFact,
        authority_head: Commitment,
    ) -> bool {
        match self.emit_check_fact(fact.clone(), authority_head) {
            Ok(()) => true,
            Err(error) => {
                let reason = format!(
                    "result not recorded: check publication for job {} refused ({error})",
                    fact.job_id
                );
                eprintln!(
                    "durability_error: op=emit_check_fact class=workflow_check_publication job={} error={error} retry_safe=true",
                    fact.job_id
                );
                if let Some(run) = self.active_runs.get_mut(&run_id) {
                    let already_tracked = run.unpublished_check_facts.iter().any(|existing| {
                        existing.fact.job_id == fact.job_id
                            && existing.fact.status == fact.status
                            && existing.fact.conclusion == fact.conclusion
                    });
                    if !already_tracked {
                        run.unpublished_check_facts.push(UnpublishedCheckFact {
                            fact,
                            authority_head,
                            reason,
                        });
                    }
                }
                false
            }
        }
    }

    /// Retries every unpublished check publication for `run_id`.
    ///
    /// Each successfully published check is removed from
    /// `unpublished_check_facts` so retries publish **exactly one** check per
    /// unpublished fact. Once all pending facts are published, a run that ended
    /// in [`RunOutcome::CheckPublicationFailed`] is finalized with its true
    /// underlying job outcome.
    pub fn retry_unpublished_check_facts(
        &mut self,
        run_id: WorkflowRunId,
    ) -> Result<usize, CoordinatorRefusal> {
        let pending = {
            let run = self
                .active_runs
                .get_mut(&run_id)
                .ok_or(CoordinatorRefusal::RunNotFound(run_id))?;
            std::mem::take(&mut run.unpublished_check_facts)
        };
        let mut published = 0usize;
        let mut remaining = Vec::new();
        let mut first_error: Option<CoordinatorRefusal> = None;
        for mut item in pending {
            match self.emit_check_fact(item.fact.clone(), item.authority_head) {
                Ok(()) => {
                    published = published.saturating_add(1);
                }
                Err(error) => {
                    item.reason = format!(
                        "result not recorded: check publication for job {} refused ({error})",
                        item.fact.job_id
                    );
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    remaining.push(item);
                }
            }
        }
        if let Some(run) = self.active_runs.get_mut(&run_id) {
            run.unpublished_check_facts = remaining;
            if run.unpublished_check_facts.is_empty()
                && matches!(
                    run.status,
                    RunStatus::Terminal(RunOutcome::CheckPublicationFailed { .. })
                )
            {
                run.status = RunStatus::Running;
            }
        }
        self.check_and_finalize_run(run_id);
        if let Some(err) = first_error {
            Err(err)
        } else {
            Ok(published)
        }
    }

    /// Returns check facts for `run_id` whose publication to the obligation
    /// ledger failed and remain unrecorded.
    #[must_use]
    pub fn unpublished_check_facts(&self, run_id: WorkflowRunId) -> &[UnpublishedCheckFact] {
        self.active_runs
            .get(&run_id)
            .map_or(&[], |run| run.unpublished_check_facts.as_slice())
    }

    /// Returns the total count of unrecorded check facts across all active runs.
    #[must_use]
    pub fn unpublished_check_fact_count(&self) -> usize {
        self.active_runs
            .values()
            .map(|run| run.unpublished_check_facts.len())
            .sum()
    }

    pub(super) fn unpublished_check_fact_run_ids(&self) -> Vec<WorkflowRunId> {
        self.active_runs
            .iter()
            .filter_map(|(id, run)| (!run.unpublished_check_facts.is_empty()).then_some(*id))
            .collect()
    }

    pub(super) fn format_unpublished_check_fact_jobs(
        &self,
        run_id: Option<WorkflowRunId>,
    ) -> String {
        let mut jobs: Vec<&str> = match run_id {
            Some(id) => self
                .unpublished_check_facts(id)
                .iter()
                .map(|item| item.fact.job_id.as_str())
                .collect(),
            None => self
                .active_runs
                .values()
                .flat_map(|run| run.unpublished_check_facts.iter())
                .map(|item| item.fact.job_id.as_str())
                .collect(),
        };
        jobs.sort_unstable();
        jobs.dedup();
        jobs.join(", ")
    }

    pub fn enqueue_run(
        &mut self,
        tenant: TenantId,
        repository: RepositoryId,
        authority_head: Commitment,
        source_commit: GitOid,
        graph: WorkflowGraph,
        trigger_ctx: TriggerContext,
        sequence: u64,
        logical_now_millis: u64,
    ) -> Result<WorkflowRunId, CoordinatorRefusal> {
        // WorkflowGraph has public fields. Validate before identity allocation,
        // preemption, or any check proposal; callers cannot bypass the compiler.
        validate_graph(&graph)?;
        self.enqueue_preflighted_run(
            tenant,
            repository,
            authority_head,
            source_commit,
            graph,
            trigger_ctx,
            sequence,
            logical_now_millis,
            CoordinatorExecutionProfile::CommandOnly,
        )
    }

    // Called only after a complete command-only graph preflight or compilation
    // of an immutable trusted WorkflowPlan. Profile selection is never inferred
    // from repository text or silently widened by an execution adapter.
    fn enqueue_preflighted_run(
        &mut self,
        tenant: TenantId,
        repository: RepositoryId,
        authority_head: Commitment,
        source_commit: GitOid,
        graph: WorkflowGraph,
        trigger_ctx: TriggerContext,
        sequence: u64,
        logical_now_millis: u64,
        execution_profile: CoordinatorExecutionProfile,
    ) -> Result<WorkflowRunId, CoordinatorRefusal> {
        let idempotency_key = IdempotencyKey::of(
            &trigger_ctx.trigger_name,
            &source_commit,
            &graph.name,
            sequence,
        );
        if self
            .idempotency_map
            .contains_key(&(tenant, repository, idempotency_key.clone()))
        {
            return Err(CoordinatorRefusal::DuplicateIdempotencyKey(idempotency_key));
        }
        if self.active_runs.len() >= self.limits.max_queued_runs {
            return Err(CoordinatorRefusal::QueueCapacityExceeded {
                limit: self.limits.max_queued_runs,
            });
        }
        let graph_id = Commitment::of_bytes(graph.canonical_bytes().as_bytes());
        let run_id = WorkflowRunId::derive(
            &tenant,
            &repository,
            authority_head,
            &source_commit,
            graph_id,
            &trigger_ctx.trigger_name,
            sequence,
        );
        if !self.ledger.can_emit_check_publications(graph.jobs.len()) {
            return Err(CoordinatorRefusal::ObligationLeak(
                "insufficient outbox permit capacity to enqueue workflow run".to_owned(),
            ));
        }
        let attempt_id = AttemptId::derive(run_id, 1);
        self.enqueue_concurrency_group(tenant, repository, run_id, &trigger_ctx);
        let concurrency_group = trigger_ctx
            .concurrency_group
            .as_ref()
            .map(|group| group.name.clone());
        let mut job_statuses = BTreeMap::new();
        let mut job_attempts = BTreeMap::new();
        for job in &graph.jobs {
            job_statuses.insert(job.id.clone(), JobStatus::Queued);
            job_attempts.insert(job.id.clone(), 0);
            self.emit_check_fact(
                CheckRunFact {
                    run_id,
                    job_id: job.id.clone(),
                    status: CheckRunStatus::Queued,
                    conclusion: None,
                    receipt_commitment: None,
                    timestamp_millis: logical_now_millis,
                },
                authority_head,
            )?;
        }
        self.active_runs.insert(
            run_id,
            ActiveRun {
                id: run_id,
                attempt_id,
                attempt_number: 1,
                idempotency_key: idempotency_key.clone(),
                tenant,
                repository,
                authority_head,
                source_commit,
                graph,
                graph_id,
                trigger_ctx,
                status: RunStatus::Queued,
                created_at: Instant::now(),
                started_at: None,
                job_statuses,
                job_attempts,
                job_receipts: BTreeMap::new(),
                job_outputs: BTreeMap::new(),
                job_output_values: BTreeMap::new(),
                unpublished_check_facts: Vec::new(),
                concurrency_group,
                execution_profile,
            },
        );
        self.idempotency_map
            .insert((tenant, repository, idempotency_key), run_id);
        if execution_profile == CoordinatorExecutionProfile::CommandOnly {
            self.settle_skipped_jobs(run_id, logical_now_millis);
            self.check_and_finalize_run(run_id);
        }
        Ok(run_id)
    }

    /// Ready jobs in lexical order, bounded by the remaining coordinator slots.
    /// This is advisory; execute_job independently enforces the same predicate.
    pub fn eligible_jobs(&self, run_id: WorkflowRunId) -> Result<Vec<String>, CoordinatorRefusal> {
        let run = self
            .active_runs
            .get(&run_id)
            .ok_or(CoordinatorRefusal::RunNotFound(run_id))?;
        if !matches!(run.status, RunStatus::Queued | RunStatus::Running) {
            return Ok(Vec::new());
        }
        if !self.has_concurrency_turn(run) {
            return Ok(Vec::new());
        }
        // A retained/unwound trusted scope cannot silently release this
        // coordinator for further work, even after a terminal error is recorded.
        if self.has_open_workspace_scopes() {
            return Ok(Vec::new());
        }
        let in_flight = self
            .active_runs
            .values()
            .flat_map(|r| r.job_statuses.values())
            .filter(|status| matches!(status, JobStatus::Running | JobStatus::Draining { .. }))
            .count();
        let capacity = self.limits.max_concurrent_jobs.saturating_sub(in_flight);
        let completed = completed_jobs(run);
        let mut eligible = run
            .graph
            .jobs
            .iter()
            .filter(|job| {
                matches!(run.job_statuses.get(&job.id), Some(JobStatus::Queued))
                    && matches!(
                        job_condition(
                            &job.condition,
                            &job.needs,
                            &completed,
                            &run.job_output_values,
                        ),
                        Ok(true)
                    )
            })
            .map(|job| job.id.clone())
            .collect::<Vec<_>>();
        eligible.sort_unstable();
        eligible.truncate(capacity);
        Ok(eligible)
    }

    fn require_ready_job(
        &self,
        run_id: WorkflowRunId,
        job_id: &str,
    ) -> Result<(), CoordinatorRefusal> {
        let run = self
            .active_runs
            .get(&run_id)
            .ok_or(CoordinatorRefusal::RunNotFound(run_id))?;
        if run.execution_profile != CoordinatorExecutionProfile::CommandOnly {
            return Err(CoordinatorRefusal::UnsupportedExecution {
                job_id: job_id.to_owned(),
                reason: "use execute_trusted_workflow for the admitted job-scoped profile",
            });
        }
        self.require_eligible_job(run_id, job_id)
    }

    fn require_eligible_job(
        &self,
        run_id: WorkflowRunId,
        job_id: &str,
    ) -> Result<(), CoordinatorRefusal> {
        let run = self
            .active_runs
            .get(&run_id)
            .ok_or(CoordinatorRefusal::RunNotFound(run_id))?;
        let status = run
            .job_statuses
            .get(job_id)
            .ok_or_else(|| CoordinatorRefusal::JobNotFound(job_id.to_owned()))?;
        if !self.eligible_jobs(run_id)?.iter().any(|id| id == job_id) {
            return Err(CoordinatorRefusal::InvalidStateTransition {
                from: format!(
                    "run {:?}, job {job_id} {status:?}; dependencies, condition or capacity not ready",
                    run.status
                ),
                to: "Running".to_owned(),
            });
        }
        Ok(())
    }

    /// Close condition-false jobs after every dependency has settled. The graph
    /// is preflighted in topological order, so one pass propagates an arbitrarily
    /// long skip chain without recursion, spinning, or starting a runner.
    fn settle_skipped_jobs(&mut self, run_id: WorkflowRunId, logical_now: u64) {
        let mut skipped_facts = Vec::new();
        let authority_head = {
            let Some(run) = self.active_runs.get_mut(&run_id) else {
                return;
            };
            if !matches!(run.status, RunStatus::Queued | RunStatus::Running) {
                return;
            }
            for job in &run.graph.jobs {
                if !matches!(run.job_statuses.get(&job.id), Some(JobStatus::Queued)) {
                    continue;
                }
                let completed = completed_jobs(run);
                if job
                    .needs
                    .iter()
                    .all(|need| completed.contains_key(need.as_str()))
                    && matches!(
                        job_condition(
                            &job.condition,
                            &job.needs,
                            &completed,
                            &run.job_output_values,
                        ),
                        Ok(false)
                    )
                {
                    run.job_statuses
                        .insert(job.id.clone(), JobStatus::Terminal(JobOutcome::Skipped));
                    skipped_facts.push(CheckRunFact {
                        run_id,
                        job_id: job.id.clone(),
                        status: CheckRunStatus::Completed,
                        conclusion: Some(CheckRunConclusion::Neutral),
                        receipt_commitment: None,
                        timestamp_millis: logical_now,
                    });
                }
            }
            run.authority_head
        };
        for fact in skipped_facts {
            self.emit_check_fact_or_record_failure(run_id, fact, authority_head);
        }
    }

    fn record_terminal_job(
        &mut self,
        run_id: WorkflowRunId,
        job_id: &str,
        outcome: JobOutcome,
        receipt: Option<CheckReceipt>,
        logical_now: u64,
    ) {
        let Some(run) = self.active_runs.get_mut(&run_id) else {
            return;
        };
        if matches!(run.job_statuses.get(job_id), Some(JobStatus::Terminal(_))) {
            return;
        }
        let conclusion = match outcome {
            JobOutcome::Succeeded => CheckRunConclusion::Success,
            JobOutcome::Failed | JobOutcome::OutputLimit | JobOutcome::Refused => {
                CheckRunConclusion::Failure
            }
            JobOutcome::Cancelled => CheckRunConclusion::Cancelled,
            JobOutcome::TimedOut => CheckRunConclusion::TimedOut,
            JobOutcome::Skipped => CheckRunConclusion::Neutral,
        };
        // Bind the terminal evidence (outcome, logs, artifacts, resources),
        // not merely the input capsule, which is identical on success/failure.
        let receipt_commitment = receipt
            .as_ref()
            .map(|r| Commitment::of_bytes(r.evidence().frame()));
        let authority_head = run.authority_head;
        run.job_statuses
            .insert(job_id.to_owned(), JobStatus::Terminal(outcome));
        if let Some(receipt) = receipt {
            run.job_receipts.insert(job_id.to_owned(), receipt);
        }
        self.emit_check_fact_or_record_failure(
            run_id,
            CheckRunFact {
                run_id,
                job_id: job_id.to_owned(),
                status: CheckRunStatus::Completed,
                conclusion: Some(conclusion),
                receipt_commitment,
                timestamp_millis: logical_now,
            },
            authority_head,
        );
        self.settle_skipped_jobs(run_id, logical_now);
        self.check_and_finalize_run(run_id);
    }

    fn check_and_finalize_run(&mut self, run_id: WorkflowRunId) {
        if let Some(run) = self.active_runs.get_mut(&run_id) {
            // Terminal and draining runs cannot be resurrected by a late result.
            if !matches!(run.status, RunStatus::Queued | RunStatus::Running) {
                return;
            }
            if run
                .graph
                .jobs
                .iter()
                .all(|j| matches!(run.job_statuses.get(&j.id), Some(JobStatus::Terminal(_))))
            {
                if !run.unpublished_check_facts.is_empty() {
                    let mut failed_jobs: Vec<String> = run
                        .unpublished_check_facts
                        .iter()
                        .map(|item| item.fact.job_id.clone())
                        .collect();
                    failed_jobs.sort();
                    failed_jobs.dedup();
                    let reason = run
                        .unpublished_check_facts
                        .iter()
                        .map(|item| item.reason.as_str())
                        .collect::<Vec<_>>()
                        .join("; ");
                    run.status = RunStatus::Terminal(RunOutcome::CheckPublicationFailed {
                        failed_jobs,
                        reason,
                    });
                    return;
                }
                let failed_jobs = run
                    .job_statuses
                    .iter()
                    .filter_map(|(id, status)| {
                        if matches!(
                            status,
                            JobStatus::Terminal(
                                JobOutcome::Failed
                                    | JobOutcome::TimedOut
                                    | JobOutcome::OutputLimit
                                    | JobOutcome::Refused
                            )
                        ) {
                            Some(id.clone())
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>();
                let outcome = if !failed_jobs.is_empty() {
                    RunOutcome::Failed { failed_jobs }
                } else if run
                    .job_statuses
                    .values()
                    .any(|s| matches!(s, JobStatus::Terminal(JobOutcome::Cancelled)))
                {
                    RunOutcome::Cancelled {
                        reason: CancellationReason::UserRequested,
                    }
                } else {
                    RunOutcome::Succeeded
                };
                run.status = RunStatus::Terminal(outcome);
            }
        }
    }

    pub fn cancel_run(
        &mut self,
        run_id: WorkflowRunId,
        reason: CancellationReason,
    ) -> Result<(), CoordinatorRefusal> {
        let run = self
            .active_runs
            .get_mut(&run_id)
            .ok_or(CoordinatorRefusal::RunNotFound(run_id))?;
        match &run.status {
            RunStatus::Terminal(_) | RunStatus::Draining { .. } => return Ok(()),
            RunStatus::Queued => {
                run.status = RunStatus::Terminal(RunOutcome::Cancelled { reason });
                for status in run.job_statuses.values_mut() {
                    if matches!(status, JobStatus::Queued) {
                        *status = JobStatus::Terminal(JobOutcome::Cancelled);
                    }
                }
            }
            RunStatus::Running => {
                run.status = RunStatus::Draining {
                    reason: DrainReason::Cancelled(reason),
                };
                for status in run.job_statuses.values_mut() {
                    if matches!(status, JobStatus::Queued) {
                        *status = JobStatus::Terminal(JobOutcome::Cancelled);
                    } else if matches!(status, JobStatus::Running) {
                        *status = JobStatus::Draining {
                            reason: DrainReason::Cancelled(CancellationReason::ParentCancelled),
                        };
                    }
                }
            }
        }
        Ok(())
    }
    pub fn drain_and_finalize(
        &mut self,
        run_id: WorkflowRunId,
    ) -> Result<RunOutcome, CoordinatorRefusal> {
        let run = self
            .active_runs
            .get_mut(&run_id)
            .ok_or(CoordinatorRefusal::RunNotFound(run_id))?;
        let outcome = match &run.status {
            RunStatus::Terminal(outcome) => outcome.clone(),
            RunStatus::Draining { reason } => {
                let term = match reason {
                    DrainReason::Cancelled(c) => RunOutcome::Cancelled { reason: c.clone() },
                    DrainReason::TimedOut { elapsed, limit } => RunOutcome::TimedOut {
                        elapsed: *elapsed,
                        limit: *limit,
                    },
                    DrainReason::Preempted {
                        concurrency_group,
                        preempting_run,
                    } => RunOutcome::Cancelled {
                        reason: CancellationReason::ConcurrencyPreempted {
                            group: concurrency_group.clone(),
                            newer_run: *preempting_run,
                        },
                    },
                    DrainReason::WorkerFailure(detail) => RunOutcome::ContainmentFailure {
                        detail: detail.clone(),
                    },
                };
                run.status = RunStatus::Terminal(term.clone());
                for status in run.job_statuses.values_mut() {
                    if !matches!(status, JobStatus::Terminal(_)) {
                        *status = JobStatus::Terminal(JobOutcome::Cancelled);
                    }
                }
                term
            }
            RunStatus::Queued | RunStatus::Running => {
                return Err(CoordinatorRefusal::InvalidStateTransition {
                    from: format!("{:?}", run.status),
                    to: "Finalized".to_owned(),
                });
            }
        };
        Ok(outcome)
    }
    #[cfg(test)]
    pub(crate) fn test_exhaust_egress_budget(&mut self) -> fgit_resource::BudgetGrant {
        let available = self
            .ledger
            .ledger()
            .snapshot()
            .available()
            .get(fgit_resource::Grade::EgressBytes);
        self.ledger
            .ledger()
            .grant(fgit_resource::ResourceVector::single(
                fgit_resource::Grade::EgressBytes,
                available,
            ))
            .expect("exhaust all remaining egress budget")
    }

    pub fn verify_quiescence(&self) -> Result<(), CoordinatorRefusal> {
        self.ledger.verify_quiescence()
    }
    /// Compatibility entry point for a single repository. A multi-repository
    /// coordinator has no unique authority head: use the scoped method instead.
    /// An ambiguous invocation makes no state change and reports no recoveries.
    pub fn recover_from_crash(&mut self, current_authority_head: Commitment) -> Vec<WorkflowRunId> {
        let scopes = self
            .active_runs
            .values()
            .filter(|run| !matches!(run.status, RunStatus::Terminal(_)))
            .map(|run| (run.tenant, run.repository))
            .collect::<BTreeSet<_>>();
        if scopes.len() != 1 {
            return Vec::new();
        }
        let (tenant, repository) = *scopes.iter().next().expect("one repository scope");
        self.recover_repository_from_crash(tenant, repository, current_authority_head)
    }

    /// Lookup within the exact tenant/repository namespace. No key from another
    /// namespace can select a run or cause a duplicate-trigger refusal.
    #[must_use]
    pub fn lookup_in_repository(
        &self,
        tenant: TenantId,
        repository: RepositoryId,
        key: &IdempotencyKey,
    ) -> Option<&ActiveRun> {
        self.idempotency_map
            .get(&(tenant, repository, key.clone()))
            .and_then(|id| self.active_runs.get(id))
    }

    /// Compatibility lookup for callers with one repository. Ambiguous keys
    /// fail closed instead of selecting whichever tenant happens to sort first.
    #[must_use]
    pub fn lookup_by_idempotency(&self, key: &IdempotencyKey) -> Option<&ActiveRun> {
        let mut matches = self
            .idempotency_map
            .iter()
            .filter(|((_, _, candidate), _)| candidate == key);
        let (_, id) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        self.active_runs.get(id)
    }
    /// Legacy in-memory ownership transfer. The caller becomes responsible for
    /// every returned fact; this is NOT durable or canonical acknowledgement.
    /// Services requiring restart-safe custody must use `deliver_check_facts`.
    pub fn drain_check_facts(&mut self) -> Vec<CheckRunFact> {
        let facts = std::mem::take(&mut self.outbox_facts);
        if !facts.is_empty() {
            let receipt = OpaqueHandle::new(b"legacy-in-memory-drain")
                .expect("static drain receipt handle fits MAX_IDENTITY_LEN");
            let _ = self.ledger.settle_check_publications(facts.len(), receipt);
            self.sync_obligations();
        }
        facts
    }
}

fn validate_graph(graph: &WorkflowGraph) -> Result<(), CoordinatorRefusal> {
    if graph.has_unbound_dispatch_inputs() {
        return Err(CoordinatorRefusal::WorkflowRefusal(
            WorkflowError::UnboundDispatchInputs,
        ));
    }
    if graph.jobs.is_empty() || graph.jobs.len() > MAX_JOBS {
        return Err(CoordinatorRefusal::WorkflowRefusal(
            WorkflowError::ExecutionLimit,
        ));
    }
    let mut seen = BTreeSet::new();
    let mut steps = 0usize;
    for job in &graph.jobs {
        if job.id.is_empty()
            || seen.contains(job.id.as_str())
            || job.needs.iter().any(|need| !seen.contains(need.as_str()))
            || job.needs.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(CoordinatorRefusal::WorkflowRefusal(WorkflowError::Schema(
                WorkflowRefusal::Malformed {
                    expected: "unique jobs in topological order with sorted unique dependencies",
                    span: job.span,
                },
            )));
        }
        steps = steps
            .checked_add(job.steps.len())
            .ok_or(CoordinatorRefusal::WorkflowRefusal(
                WorkflowError::ExecutionLimit,
            ))?;
        if job.steps.is_empty() || steps > MAX_STEPS {
            return Err(CoordinatorRefusal::WorkflowRefusal(
                WorkflowError::ExecutionLimit,
            ));
        }
        execution::lower_command(job)?;
        seen.insert(job.id.as_str());
    }
    Ok(())
}
fn completed_jobs(run: &ActiveRun) -> BTreeMap<&str, JobOutcome> {
    let mut completed = run
        .job_statuses
        .iter()
        .filter_map(|(id, status)| match status {
            JobStatus::Terminal(outcome) => Some((id.as_str(), *outcome)),
            _ => None,
        })
        .collect();
    extend_matrix_results(&run.graph.jobs, &mut completed);
    completed
}
#[cfg(test)]
mod scheduling_tests;

mod obligations;

mod scope;

mod execution;

mod scoped_workflow;
pub use scoped_workflow::{
    CoordinatorExecutionProfile, PreparedTrustedWorkflow, TrustedWorkflowReceipt,
};

/// Bounded, acknowledgement-driven custody of workflow check proposals.
pub mod delivery;
