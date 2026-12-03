//! Durable, typed responsibility for one local native workspace candidate attempt.
//!
//! The shared WorkspaceAttempt class owns one bounded in-process candidate
//! attempt and its retained outcome. Commit means the attempt has
//! started and its conservative resource charge is spent, not that a candidate,
//! check result, or repository publication exists. Acknowledgement records a
//! retained local outcome, which may explicitly be failure with no candidate.
//!
//! The host must persist the exact request before opening the fresh journal,
//! keep one issuing owner per original run, and never reopen an issuing broker
//! on retry. It must retain the actual bundle/receipt bytes durably before
//! calling finish or fail. Recovery verifies retained observations and can
//! acknowledge an independently pinned outcome; it cannot construct a
//! reservation or a started token.
//!
//! This candidate-only operation requires canonical read, TreeFS, and immutable
//! candidate creation. It does not prepare a ProposedTransaction, execute code,
//! submit evidence, publish refs, or bypass any high-value revocation gate.

use core::fmt;
use std::{cell::RefCell, rc::Rc};

use fgit_crypto::{DigestHasher, GitHashAlgorithm, Sha256};
use fgit_resource::{
    CommittedObligation, Grade, GradeDisposition, LifecycleError, LifecycleEvent, ObligationClass,
    ObligationState, ReserveError, ReservedObligation, ResourceVector, SettledObligation,
    SettlementSummary,
    kinds::{
        WorkspaceAttempt, WorkspaceAttemptAborted, WorkspaceAttemptObserved,
        WorkspaceAttemptOutcome, WorkspaceAttemptRequest, WorkspaceAttemptStarted,
    },
};
use fgit_types::GitOid;

/// Typed pre-start and post-start reasons shared with the resource owner.
pub use fgit_resource::kinds::{
    WorkspaceAttemptAbortReason as WorkspaceAbortReason,
    WorkspaceAttemptFailureReason as WorkspaceFailureReason,
};

use super::{
    BrokerRefusal, EffectBroker, EffectClass, EffectId, EffectJournal, EffectJournalRefusal,
    EffectRecord, EffectRequest, EffectTerminalOutcome,
};
use crate::{
    Capability, IntentRun, IntentRunCommitment, LogicalTime, OperationClass,
    run_identity::IntentRunIdentityRefusal,
};

mod recovery;
pub use recovery::{
    PreparedWorkspaceAcknowledgement, RecoveredWorkspaceAcknowledgement,
    WorkspaceAcknowledgementSink, WorkspaceRecoveryPersistenceRefused, WorkspaceRecoveryRefusal,
    prepare_recovered_workspace_acknowledgement,
};

/// The three permissions needed for the candidate-only native evaluator.
pub const WORKSPACE_EFFECT_OPERATIONS: [OperationClass; 3] = [
    OperationClass::ReadCanonicalObject,
    OperationClass::TreeFsWorkspace,
    OperationClass::CreateCandidateObject,
];

/// Maximum retained outcome receipt, independently of the candidate bundle.
pub const MAX_WORKSPACE_EFFECT_RECEIPT_BYTES: usize = 64 * 1024;

const INPUT_DOMAIN: &[u8] = b"frankengit.agent.workspace-effect-input/v1\0";
const OUTCOME_DOMAIN: &[u8] = b"frankengit.agent.workspace-effect-outcome/v1\0";
const BUNDLE_DOMAIN: &[u8] = b"frankengit.agent.workspace-effect-bundle/v1\0";
const RECEIPT_DOMAIN: &[u8] = b"frankengit.agent.workspace-effect-receipt/v1\0";

/// An independently authorized native candidate request.
///
/// The host input commitment must cover every patch byte, exact read/write
/// grant, ref, expected base, metadata, limit, task claim, and original request
/// pin. Task text supplies none of those permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspaceEffectRequest {
    effect_id: EffectId,
    parent_effect_id: Option<EffectId>,
    base_commit: GitOid,
    canonical_input_commitment: [u8; 32],
    cost: ResourceVector,
}

impl WorkspaceEffectRequest {
    /// Binds the original request and declared conservative attempt charge.
    #[must_use]
    pub const fn new(
        effect_id: EffectId,
        parent_effect_id: Option<EffectId>,
        base_commit: GitOid,
        canonical_input_commitment: [u8; 32],
        cost: ResourceVector,
    ) -> Self {
        Self {
            effect_id,
            parent_effect_id,
            base_commit,
            canonical_input_commitment,
            cost,
        }
    }

    /// Stable original effect identity.
    #[must_use]
    pub const fn effect_id(&self) -> EffectId {
        self.effect_id
    }

    /// Exact immutable source commit.
    #[must_use]
    pub const fn base_commit(&self) -> GitOid {
        self.base_commit
    }

    /// Original host input commitment, before this profile's binding.
    #[must_use]
    pub const fn canonical_input_commitment(&self) -> &[u8; 32] {
        &self.canonical_input_commitment
    }

    /// Full conservative attempt charge, fixed before work begins.
    #[must_use]
    pub const fn cost(&self) -> ResourceVector {
        self.cost
    }

    /// Domain-separated complete request commitment written to the journal.
    #[must_use]
    pub fn input_commitment(&self) -> [u8; 32] {
        let mut hash = hasher(INPUT_DOMAIN);
        hash.update(&self.effect_id.value().to_be_bytes());
        hash.update(&[u8::from(self.parent_effect_id.is_some())]);
        if let Some(parent) = self.parent_effect_id {
            hash.update(&parent.value().to_be_bytes());
        }
        hash_oid(&mut hash, self.base_commit);
        hash.update(&self.canonical_input_commitment);
        for grade in Grade::ALL {
            hash.update(&self.cost.get(grade).to_be_bytes());
        }
        hash.finish()
    }

    /// Exact low-risk broker request. This never requests publication preparation.
    #[must_use]
    pub fn effect_request(&self) -> EffectRequest {
        EffectRequest {
            effect_id: self.effect_id,
            parent_effect_id: self.parent_effect_id,
            operation: OperationClass::CreateCandidateObject,
            cost: self.cost,
            input_commitment: self.input_commitment(),
        }
    }
}

/// Retained candidate bytes and exact native identities.
///
/// Construction hashes the supplied bytes. It does not perform I/O or certify
/// a host durability barrier, Git closure verification, checks, or publication.
/// Only the native host that verified and durably retained these exact bytes
/// should use this value to settle a live attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspaceEffectOutput {
    candidate_commit: GitOid,
    root_tree: GitOid,
    bundle_commitment: [u8; 32],
    bundle_bytes: u64,
    receipt_commitment: [u8; 32],
    receipt_bytes: u64,
}

impl WorkspaceEffectOutput {
    /// Commits to the actual retained bundle and host receipt.
    pub fn from_retained_bytes(
        candidate_commit: GitOid,
        root_tree: GitOid,
        bundle: &[u8],
        receipt: &[u8],
    ) -> Result<Self, WorkspaceEffectRefusal> {
        if candidate_commit.is_zero()
            || root_tree.is_zero()
            || candidate_commit.algorithm() != root_tree.algorithm()
            || bundle.is_empty()
        {
            return Err(WorkspaceEffectRefusal::OutputBinding);
        }
        let (receipt_commitment, receipt_bytes) = receipt_identity(receipt)?;
        Ok(Self {
            candidate_commit,
            root_tree,
            bundle_commitment: hash_bytes(BUNDLE_DOMAIN, bundle),
            bundle_bytes: u64::try_from(bundle.len())
                .map_err(|_| WorkspaceEffectRefusal::ArtifactLimit)?,
            receipt_commitment,
            receipt_bytes,
        })
    }

    /// Candidate commit, which is not a canonical ref publication.
    #[must_use]
    pub const fn candidate_commit(&self) -> GitOid {
        self.candidate_commit
    }

    /// Root tree verified by the native candidate owner.
    #[must_use]
    pub const fn root_tree(&self) -> GitOid {
        self.root_tree
    }

    /// Domain-separated digest of every retained bundle byte.
    #[must_use]
    pub const fn bundle_commitment(&self) -> &[u8; 32] {
        &self.bundle_commitment
    }

    /// Exact retained bundle length.
    #[must_use]
    pub const fn bundle_bytes(&self) -> u64 {
        self.bundle_bytes
    }

    /// Domain-separated digest of the exact retained host receipt.
    #[must_use]
    pub const fn receipt_commitment(&self) -> &[u8; 32] {
        &self.receipt_commitment
    }

    /// Exact retained receipt length.
    #[must_use]
    pub const fn receipt_bytes(&self) -> u64 {
        self.receipt_bytes
    }
}

/// A retained failure receipt. It never contains a candidate identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspaceEffectFailure {
    reason: WorkspaceFailureReason,
    receipt_commitment: [u8; 32],
    receipt_bytes: u64,
}

impl WorkspaceEffectFailure {
    /// Hashes the host's durably retained definite failure receipt.
    pub fn from_retained_bytes(
        reason: WorkspaceFailureReason,
        receipt: &[u8],
    ) -> Result<Self, WorkspaceEffectRefusal> {
        let (receipt_commitment, receipt_bytes) = receipt_identity(receipt)?;
        Ok(Self {
            reason,
            receipt_commitment,
            receipt_bytes,
        })
    }

    /// Why this completed attempt produced no usable candidate.
    #[must_use]
    pub const fn reason(&self) -> WorkspaceFailureReason {
        self.reason
    }

    /// Digest of the retained failure receipt, not a candidate artifact.
    #[must_use]
    pub const fn receipt_commitment(&self) -> &[u8; 32] {
        &self.receipt_commitment
    }

    /// Length of that retained receipt.
    #[must_use]
    pub const fn receipt_bytes(&self) -> u64 {
        self.receipt_bytes
    }
}

/// The actual locally observed outcome. ACK alone never implies Candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceEffectOutcome {
    /// An actual native candidate and its bytes were retained.
    Candidate(WorkspaceEffectOutput),
    /// The attempt completed unsuccessfully; there is no acknowledged candidate.
    Failed(WorkspaceEffectFailure),
}

impl WorkspaceEffectOutcome {
    /// Candidate output, absent for a failed attempt.
    #[must_use]
    pub const fn candidate(&self) -> Option<&WorkspaceEffectOutput> {
        match self {
            Self::Candidate(output) => Some(output),
            Self::Failed(_) => None,
        }
    }

    fn validate(&self, request: &WorkspaceEffectRequest) -> Result<(), WorkspaceEffectRefusal> {
        let bytes = match self {
            Self::Candidate(output) => {
                if output.candidate_commit == request.base_commit
                    || output.candidate_commit.algorithm() != request.base_commit.algorithm()
                {
                    return Err(WorkspaceEffectRefusal::OutputBinding);
                }
                output.bundle_bytes.checked_add(output.receipt_bytes)
            }
            Self::Failed(failure) => Some(failure.receipt_bytes),
        }
        .ok_or(WorkspaceEffectRefusal::ArtifactLimit)?;
        if bytes > request.cost.get(Grade::Bytes) {
            return Err(WorkspaceEffectRefusal::ArtifactLimit);
        }
        Ok(())
    }

    fn commitment(&self, run: IntentRunCommitment, request: &WorkspaceEffectRequest) -> [u8; 32] {
        let mut hash = hasher(OUTCOME_DOMAIN);
        hash.update(run.as_bytes());
        hash.update(&request.input_commitment());
        match self {
            Self::Candidate(output) => {
                hash.update(&[1]);
                hash_oid(&mut hash, output.candidate_commit);
                hash_oid(&mut hash, output.root_tree);
                hash.update(&output.bundle_bytes.to_be_bytes());
                hash.update(&output.bundle_commitment);
                hash.update(&output.receipt_bytes.to_be_bytes());
                hash.update(&output.receipt_commitment);
            }
            Self::Failed(failure) => {
                hash.update(&[
                    2,
                    match failure.reason {
                        WorkspaceFailureReason::Cancelled => 1,
                        WorkspaceFailureReason::Refused => 2,
                        WorkspaceFailureReason::ResourceLimit => 3,
                        WorkspaceFailureReason::Persistence => 4,
                    },
                ]);
                hash.update(&failure.receipt_bytes.to_be_bytes());
                hash.update(&failure.receipt_commitment);
            }
        }
        hash.finish()
    }
}

/// Passive verification of a retained outcome. This value confers no work,
/// reservation, publication, or resource authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceEffectObservation {
    effect_id: EffectId,
    run_commitment: IntentRunCommitment,
    input_commitment: [u8; 32],
    charged: ResourceVector,
    outcome: WorkspaceEffectOutcome,
    commitment: [u8; 32],
}

impl WorkspaceEffectObservation {
    /// Original effect identity.
    #[must_use]
    pub const fn effect_id(&self) -> EffectId {
        self.effect_id
    }
    /// Complete original run identity.
    #[must_use]
    pub const fn run_commitment(&self) -> IntentRunCommitment {
        self.run_commitment
    }
    /// Exact request commitment.
    #[must_use]
    pub const fn input_commitment(&self) -> &[u8; 32] {
        &self.input_commitment
    }
    /// Conservative charge retained for success and failure alike.
    #[must_use]
    pub const fn charged(&self) -> ResourceVector {
        self.charged
    }
    /// Actual outcome; a failed attempt has no candidate.
    #[must_use]
    pub const fn outcome(&self) -> &WorkspaceEffectOutcome {
        &self.outcome
    }
    /// The sole output commitment on this profile's journal ACK event.
    #[must_use]
    pub const fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }
}

/// Verifies actual retained bytes against an already recovered journal record.
///
/// The caller must authenticate the original run and independently anchor the
/// complete journal before treating the record as complete custody. This pure
/// comparison does not authenticate a caller-supplied record and never reopens
/// an issuing broker. Construct the outcome by hashing the actual retained
/// artifact/receipt bytes with the constructors above.
pub fn verify_retained_workspace_outcome(
    run: &IntentRun,
    request: &WorkspaceEffectRequest,
    outcome: WorkspaceEffectOutcome,
    record: &EffectRecord,
) -> Result<WorkspaceEffectObservation, WorkspaceEffectRefusal> {
    let expected = verify_bound_workspace_record(run, request, outcome, record)?;
    if record.obligation_state != ObligationState::Acknowledged
        || record.terminal_outcome != Some(EffectTerminalOutcome::Acknowledged)
        || record.output_commitments.as_slice() != core::slice::from_ref(&expected.commitment)
    {
        return Err(WorkspaceEffectRefusal::OutputBinding);
    }
    Ok(expected)
}

// Shared immutable request, authority and charge checks. The caller must still
// verify the lifecycle state and its exact terminal outcome separately.
fn verify_bound_workspace_record(
    run: &IntentRun,
    request: &WorkspaceEffectRequest,
    outcome: WorkspaceEffectOutcome,
    record: &EffectRecord,
) -> Result<WorkspaceEffectObservation, WorkspaceEffectRefusal> {
    if run.authority_read_receipt().is_none() {
        return Err(WorkspaceEffectRefusal::AuthenticatedRunRequired);
    }
    validate_request(request)?;
    let run_commitment = run
        .commitment()
        .map_err(WorkspaceEffectRefusal::RunIdentity)?;
    outcome.validate(request)?;
    let expected = observation(run_commitment, request, outcome);
    if record.effect_id != request.effect_id
        || record.parent_effect_id != request.parent_effect_id
        || record.run_id != run.run_id()
        || record.run_commitment != run_commitment
        || record.source_authority_receipt.as_ref() != run.authority_read_receipt()
        || record.operation != OperationClass::CreateCandidateObject
        || record.effect_class != EffectClass::ImmutableCandidateCreation
        || record.input_commitment != request.input_commitment()
        || record.budget_reserved != request.cost
        || record.budget_consumed != request.cost
        || record.external_idempotency_key.is_some()
        || record.obligation_class != Some(ObligationClass::WorkspaceAttempt)
        || record.accepted_at < run.base_authority().verified_at
        || !run.is_open_at(record.accepted_at)
        || !run.resource_budget().dominates(&request.cost)
        || !WORKSPACE_EFFECT_OPERATIONS
            .iter()
            .all(|operation| run.allowed_operation_classes().contains(*operation))
        || record.reconciliation_evidence.is_some()
    {
        return Err(WorkspaceEffectRefusal::OutputBinding);
    }
    Ok(expected)
}

/// Definite refusal before a new workspace operation can proceed.
#[derive(Debug)]
pub enum WorkspaceEffectRefusal {
    /// Candidate work requires the original authenticated run.
    AuthenticatedRunRequired,
    /// Responsibility must be durable before work can start.
    DurableJournalRequired,
    /// The base must be a real native object identity.
    BaseObject,
    /// A required candidate-only operation is absent from the original run.
    OperationOutsideRun(OperationClass),
    /// A required operation is absent from the independent host capability.
    OperationOutsideCapability(OperationClass),
    /// A required operation has moved behind a high-value revocation gate.
    RevocationEvidenceRequired(OperationClass),
    /// Bytes and CPU must both be bounded by nonzero reservations.
    EmptyCost,
    /// Early charging cannot release reusable capacity before work finishes.
    ReturnableCost(Grade),
    /// A retained receipt or artifact exceeds its bound.
    ArtifactLimit,
    /// The candidate, request, record, or retained outcome does not match.
    OutputBinding,
    /// Start time preceded acceptance.
    TimeMovedBackwards,
    /// A complete original run identity could not be established.
    RunIdentity(IntentRunIdentityRefusal),
    /// Ordinary broker authorization or resource reservation failed.
    Broker(Box<BrokerRefusal>),
    /// Responsibility persistence failed or is ambiguous.
    Journal(EffectJournalRefusal),
    /// The shared typed resource reservation failed.
    Resource(ReserveError),
    /// The shared conservative charge could not be settled.
    Settlement(LifecycleError),
}

impl fmt::Display for WorkspaceEffectRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "native workspace effect refused: {self:?}")
    }
}
impl core::error::Error for WorkspaceEffectRefusal {}

/// Unstarted workspace custody. Only successful start permits native evaluation.
#[must_use = "abort or start the workspace reservation; dropping it is a resource leak"]
#[derive(Debug)]
pub struct ReservedWorkspaceEffect {
    request: WorkspaceEffectRequest,
    run_commitment: IntentRunCommitment,
    accepted_at: LogicalTime,
    run_expiry: LogicalTime,
    capability: Capability,
    obligation: ReservedObligation<WorkspaceAttempt>,
    journal: Rc<RefCell<EffectJournal>>,
}

/// A durably started, conservatively charged attempt.
#[must_use = "retain an actual terminal outcome or report the unresolved started debt"]
#[derive(Debug)]
pub struct StartedWorkspaceEffect {
    request: WorkspaceEffectRequest,
    run_commitment: IntentRunCommitment,
    obligation: CommittedObligation<WorkspaceAttempt>,
    journal: Rc<RefCell<EffectJournal>>,
}

/// Charged responsibility whose start append became ambiguous.
///
/// There is deliberately no conversion to StartedWorkspaceEffect: the host
/// must not run the evaluator after start returned an error. Recovery may only
/// inspect the original bytes and discharge independently proved local custody.
#[must_use = "an ambiguous charged start must remain visible as cleanup debt"]
#[derive(Debug)]
pub struct WorkspaceEffectDebt {
    effect: StartedWorkspaceEffect,
}

impl WorkspaceEffectDebt {
    /// Effect whose start may already be durable.
    #[must_use]
    pub const fn effect_id(&self) -> EffectId {
        self.effect.request.effect_id
    }
    /// The charge cannot be refunded by the failed start response.
    #[must_use]
    pub const fn charged(&self) -> ResourceVector {
        self.effect.request.cost
    }
}

/// Start refusal preserves whether conservative charging already happened.
#[derive(Debug)]
pub enum WorkspaceStartRefused {
    /// No evaluator may start; the reservation remains abortable.
    Before {
        /// Original unused reservation.
        reservation: Box<ReservedWorkspaceEffect>,
        /// Definite pre-start refusal.
        reason: WorkspaceEffectRefusal,
    },
    /// Resources were charged; the journal append failed or became ambiguous.
    After {
        /// Cleanup debt, never an evaluator-start token.
        debt: Box<WorkspaceEffectDebt>,
        /// Persistence failure.
        reason: EffectJournalRefusal,
    },
}

impl fmt::Display for WorkspaceStartRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Before { reason, .. } => {
                write!(f, "workspace start refused before work: {reason}")
            }
            Self::After { reason, .. } => {
                write!(f, "workspace start requires reconciliation: {reason}")
            }
        }
    }
}
impl core::error::Error for WorkspaceStartRefused {}

/// An unused reservation's definite local resource settlement.
#[derive(Debug)]
pub struct WorkspaceAbortReceipt {
    effect_id: EffectId,
    settled: SettledObligation<WorkspaceAttempt>,
}

impl WorkspaceAbortReceipt {
    /// The original unused effect.
    #[must_use]
    pub const fn effect_id(&self) -> EffectId {
        self.effect_id
    }
    /// Shared resource state, with no consumable charge.
    #[must_use]
    pub const fn settlement(&self) -> SettlementSummary {
        self.settled.summary()
    }
}

/// The live typed settlement and its retained outcome.
#[derive(Debug)]
pub struct WorkspaceEffectReceipt {
    observation: WorkspaceEffectObservation,
    settled: SettledObligation<WorkspaceAttempt>,
}

impl WorkspaceEffectReceipt {
    /// Original effect identity.
    #[must_use]
    pub const fn effect_id(&self) -> EffectId {
        self.observation.effect_id
    }
    /// Exact original request commitment.
    #[must_use]
    pub const fn input_commitment(&self) -> &[u8; 32] {
        &self.observation.input_commitment
    }
    /// Full conservative charge, including on failed attempts.
    #[must_use]
    pub const fn charged(&self) -> ResourceVector {
        self.observation.charged
    }
    /// Actual retained candidate or explicit failure.
    #[must_use]
    pub const fn outcome(&self) -> &WorkspaceEffectOutcome {
        &self.observation.outcome
    }
    /// Sole journal ACK output commitment.
    #[must_use]
    pub const fn commitment(&self) -> &[u8; 32] {
        &self.observation.commitment
    }
    /// Shared resource settlement, separate from candidate success.
    #[must_use]
    pub const fn settlement(&self) -> SettlementSummary {
        self.settled.summary()
    }
}

/// A failed completion never discards the charged owner or actual settled fact.
#[derive(Debug)]
pub enum WorkspaceCompletionRefused {
    /// Local responsibility has not settled; the host retains any actual artifacts.
    Before {
        /// Charged original attempt, for cleanup only.
        effect: Box<StartedWorkspaceEffect>,
        /// Validation or journal refusal.
        reason: WorkspaceEffectRefusal,
    },
    /// Actual local settlement succeeded but its journal ACK is ambiguous.
    After {
        /// The actual outcome and conserved charge, not an invented no-effect error.
        receipt: Box<WorkspaceEffectReceipt>,
        /// Persistence failure.
        reason: EffectJournalRefusal,
    },
}

impl fmt::Display for WorkspaceCompletionRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Before { reason, .. } => write!(f, "workspace completion refused: {reason}"),
            Self::After { reason, .. } => write!(
                f,
                "workspace outcome retained; journal needs reconciliation: {reason}"
            ),
        }
    }
}
impl core::error::Error for WorkspaceCompletionRefused {}

impl EffectBroker {
    /// Reserves one candidate-only native workspace attempt in a durable journal.
    ///
    /// Capability inputs remain independent trusted-host grants. This call
    /// never authorizes arbitrary process execution or publication preparation.
    pub fn reserve_workspace_effect(
        &mut self,
        capability: &Capability,
        now: LogicalTime,
        request: WorkspaceEffectRequest,
    ) -> Result<ReservedWorkspaceEffect, WorkspaceEffectRefusal> {
        {
            let journal = self.journal.borrow();
            journal
                .ensure_writable()
                .map_err(WorkspaceEffectRefusal::Journal)?;
            if journal.sink.is_none() {
                return Err(WorkspaceEffectRefusal::DurableJournalRequired);
            }
        }
        if self.run.authority_read_receipt().is_none() {
            return Err(WorkspaceEffectRefusal::AuthenticatedRunRequired);
        }
        if now < self.run.base_authority().verified_at {
            return Err(WorkspaceEffectRefusal::TimeMovedBackwards);
        }
        validate_request(&request)?;
        for operation in WORKSPACE_EFFECT_OPERATIONS {
            if !self.run.allowed_operation_classes().contains(operation) {
                return Err(WorkspaceEffectRefusal::OperationOutsideRun(operation));
            }
            if !capability.operations().contains(operation) {
                return Err(WorkspaceEffectRefusal::OperationOutsideCapability(
                    operation,
                ));
            }
        }
        let grant = self
            .request(capability, now, &request.effect_request())
            .map_err(|reason| WorkspaceEffectRefusal::Broker(Box::new(reason)))?;
        let run_commitment = grant.record.run_commitment;
        let bind = self.journal.borrow_mut().bind(
            request.effect_id,
            ObligationClass::WorkspaceAttempt,
            None,
        );
        if let Err(reason) = bind {
            let _cleanup = self.abort(grant);
            return Err(WorkspaceEffectRefusal::Journal(reason));
        }
        let (_record, budget, journal) = grant.into_parts();
        let obligation = match self.ledger.reserve::<WorkspaceAttempt>(
            WorkspaceAttemptRequest {
                input_commitment: request.input_commitment(),
            },
            budget,
        ) {
            Ok(obligation) => obligation,
            Err(reason) => {
                let _cleanup = journal.borrow_mut().lifecycle(
                    request.effect_id,
                    LifecycleEvent::Abort,
                    ResourceVector::ZERO,
                    Vec::new(),
                    None,
                    Some(EffectTerminalOutcome::Aborted),
                );
                return Err(WorkspaceEffectRefusal::Resource(reason));
            }
        };
        Ok(ReservedWorkspaceEffect {
            request,
            run_commitment,
            accepted_at: now,
            run_expiry: self.run.expiry(),
            capability: capability.clone(),
            obligation,
            journal,
        })
    }
}

impl ReservedWorkspaceEffect {
    /// Exact original request. This accessor does not authorize execution.
    #[must_use]
    pub const fn request(&self) -> &WorkspaceEffectRequest {
        &self.request
    }

    /// Abandons before native evaluation. The host's create-only run slot
    /// remains occupied; this does not authorize reopening a fresh broker.
    pub fn abort(
        self,
        reason: WorkspaceAbortReason,
    ) -> Result<WorkspaceAbortReceipt, EffectJournalRefusal> {
        let settled = self
            .obligation
            .abort_unused(WorkspaceAttemptAborted { reason });
        self.journal.borrow_mut().lifecycle(
            self.request.effect_id,
            LifecycleEvent::Abort,
            ResourceVector::ZERO,
            Vec::new(),
            None,
            Some(EffectTerminalOutcome::Aborted),
        )?;
        Ok(WorkspaceAbortReceipt {
            effect_id: self.request.effect_id,
            settled,
        })
    }

    /// Charges the complete conservative budget and persists Commit before
    /// returning the only token that permits the native evaluator to run.
    pub fn start(self, now: LogicalTime) -> Result<StartedWorkspaceEffect, WorkspaceStartRefused> {
        let before = if now < self.accepted_at {
            Some(WorkspaceEffectRefusal::TimeMovedBackwards)
        } else if now >= self.run_expiry {
            Some(WorkspaceEffectRefusal::Broker(Box::new(
                BrokerRefusal::RunExpired {
                    now,
                    expiry: self.run_expiry,
                },
            )))
        } else if !self.capability.is_valid_at(now) {
            Some(WorkspaceEffectRefusal::Broker(Box::new(
                BrokerRefusal::CapabilityNotValid {
                    now,
                    not_before: self.capability.not_before(),
                    expires_at: self.capability.expires_at(),
                },
            )))
        } else {
            self.journal
                .borrow()
                .ensure_writable()
                .err()
                .map(WorkspaceEffectRefusal::Journal)
        };
        if let Some(reason) = before {
            return Err(WorkspaceStartRefused::Before {
                reservation: Box::new(self),
                reason,
            });
        }
        let Self {
            request,
            run_commitment,
            accepted_at,
            run_expiry,
            capability,
            obligation,
            journal,
        } = self;
        let obligation = match obligation.commit(
            WorkspaceAttemptStarted {
                input_commitment: request.input_commitment(),
            },
            &request.cost,
        ) {
            Ok(obligation) => obligation,
            Err(error) => {
                let reason = WorkspaceEffectRefusal::Settlement(error.error());
                return Err(WorkspaceStartRefused::Before {
                    reservation: Box::new(Self {
                        request,
                        run_commitment,
                        accepted_at,
                        run_expiry,
                        capability,
                        obligation: error.into_obligation(),
                        journal,
                    }),
                    reason,
                });
            }
        };
        let committed = journal.borrow_mut().lifecycle(
            request.effect_id,
            LifecycleEvent::Commit,
            request.cost,
            Vec::new(),
            None,
            None,
        );
        let effect = StartedWorkspaceEffect {
            request,
            run_commitment,
            obligation,
            journal,
        };
        match committed {
            Ok(()) => Ok(effect),
            Err(reason) => Err(WorkspaceStartRefused::After {
                debt: Box::new(WorkspaceEffectDebt { effect }),
                reason,
            }),
        }
    }
}

impl StartedWorkspaceEffect {
    /// Exact original request whose charge is already consumed.
    #[must_use]
    pub const fn request(&self) -> &WorkspaceEffectRequest {
        &self.request
    }

    /// Settles only after the verified candidate bundle and exact host receipt
    /// have crossed the host's durability barriers.
    pub fn finish(
        self,
        output: WorkspaceEffectOutput,
    ) -> Result<WorkspaceEffectReceipt, WorkspaceCompletionRefused> {
        self.complete(WorkspaceEffectOutcome::Candidate(output))
    }

    /// Settles a definite failed attempt after retaining its failure receipt.
    /// Cancellation after start never refunds the original conservative charge.
    /// Missing/ambiguous persistence must remain debt instead of using this path.
    pub fn fail(
        self,
        reason: WorkspaceFailureReason,
        retained_failure_receipt: &[u8],
    ) -> Result<WorkspaceEffectReceipt, WorkspaceCompletionRefused> {
        let failure =
            match WorkspaceEffectFailure::from_retained_bytes(reason, retained_failure_receipt) {
                Ok(failure) => failure,
                Err(reason) => {
                    return Err(WorkspaceCompletionRefused::Before {
                        effect: Box::new(self),
                        reason,
                    });
                }
            };
        self.complete(WorkspaceEffectOutcome::Failed(failure))
    }

    fn complete(
        self,
        outcome: WorkspaceEffectOutcome,
    ) -> Result<WorkspaceEffectReceipt, WorkspaceCompletionRefused> {
        let before =
            if self.obligation.receipt().input_commitment != self.request.input_commitment() {
                Err(WorkspaceEffectRefusal::OutputBinding)
            } else {
                outcome.validate(&self.request)
            }
            .and_then(|()| {
                self.journal
                    .borrow()
                    .ensure_writable()
                    .map_err(WorkspaceEffectRefusal::Journal)
            });
        if let Err(reason) = before {
            return Err(WorkspaceCompletionRefused::Before {
                effect: Box::new(self),
                reason,
            });
        }
        let observation = observation(self.run_commitment, &self.request, outcome);
        let commitment = observation.commitment;
        let actual_outcome = match outcome {
            WorkspaceEffectOutcome::Candidate(output) => WorkspaceAttemptOutcome::Candidate {
                candidate_commit: output.candidate_commit,
                root_tree: output.root_tree,
            },
            WorkspaceEffectOutcome::Failed(failure) => WorkspaceAttemptOutcome::Failed {
                reason: failure.reason,
            },
        };
        let settled = self.obligation.acknowledge(WorkspaceAttemptObserved {
            outcome: actual_outcome,
            outcome_commitment: commitment,
        });
        let recorded = self.journal.borrow_mut().lifecycle(
            self.request.effect_id,
            LifecycleEvent::Acknowledge,
            ResourceVector::ZERO,
            vec![commitment],
            None,
            Some(EffectTerminalOutcome::Acknowledged),
        );
        let receipt = WorkspaceEffectReceipt {
            observation,
            settled,
        };
        match recorded {
            Ok(()) => Ok(receipt),
            Err(reason) => Err(WorkspaceCompletionRefused::After {
                receipt: Box::new(receipt),
                reason,
            }),
        }
    }
}

fn validate_request(request: &WorkspaceEffectRequest) -> Result<(), WorkspaceEffectRefusal> {
    if request.base_commit.is_zero() {
        return Err(WorkspaceEffectRefusal::BaseObject);
    }
    if request.cost.get(Grade::Bytes) == 0 || request.cost.get(Grade::CpuMicros) == 0 {
        return Err(WorkspaceEffectRefusal::EmptyCost);
    }
    if let Some(grade) = Grade::ALL.into_iter().find(|grade| {
        grade.disposition() == GradeDisposition::Returnable && request.cost.get(*grade) != 0
    }) {
        return Err(WorkspaceEffectRefusal::ReturnableCost(grade));
    }
    Ok(())
}

fn observation(
    run_commitment: IntentRunCommitment,
    request: &WorkspaceEffectRequest,
    outcome: WorkspaceEffectOutcome,
) -> WorkspaceEffectObservation {
    WorkspaceEffectObservation {
        effect_id: request.effect_id,
        run_commitment,
        input_commitment: request.input_commitment(),
        charged: request.cost,
        outcome,
        commitment: outcome.commitment(run_commitment, request),
    }
}

type Sha256Hasher = <Sha256 as GitHashAlgorithm>::Hasher;
fn hasher(domain: &[u8]) -> Sha256Hasher {
    let mut hash = Sha256Hasher::new();
    hash.update(domain);
    hash
}
fn hash_bytes(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = hasher(domain);
    hash.update(bytes);
    hash.finish()
}
fn hash_oid(hash: &mut Sha256Hasher, oid: GitOid) {
    // Native identity width uniquely names the SHA-1/SHA-256 domain.
    hash.update(&[u8::try_from(oid.as_bytes().len()).unwrap_or(u8::MAX)]);
    hash.update(oid.as_bytes());
}
fn receipt_identity(receipt: &[u8]) -> Result<([u8; 32], u64), WorkspaceEffectRefusal> {
    if receipt.is_empty() || receipt.len() > MAX_WORKSPACE_EFFECT_RECEIPT_BYTES {
        return Err(WorkspaceEffectRefusal::ArtifactLimit);
    }
    Ok((hash_bytes(RECEIPT_DOMAIN, receipt), receipt.len() as u64))
}

#[cfg(test)]
mod tests;
