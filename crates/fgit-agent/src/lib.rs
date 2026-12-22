#![forbid(unsafe_code)]
//! Agent intent runs, attenuated capabilities, task coordination, and effects.
//!
//! This crate implements the authority-bounded Agent Protocol and Agent Control
//! Plane slices owned by `fgit-agent`. Its central rule is that authority only
//! narrows: text, projections, plans, task assignments, evidence, and learning
//! records cannot widen an Intent Run or publish repository state.
//!
//! [`protocol`] binds every run and context packet to a complete authenticated
//! authority read. [`authority_identity`] identifies the exact read event and
//! [`run_identity`] commits the complete machine-enforced run. [`situation`],
//! [`frontier`], [`pulse`], and [`plan`] form the observe/orient/plan tower.
//! [`run_checkpoint`] transports original runs across restart but restores them
//! only after the selected authority store reauthenticates the original receipt
//! and the complete run matches an independently retained commitment.
//!
//! Task coordination has two deliberately separate vocabularies. [`task_projection`]
//! remains the multi-row backend-neutral snapshot/mutation protocol used by the
//! earlier adapter surface. [`task_collection`] discovers its current generation
//! and complete rows before an Agent Situation exists, while
//! [`task_projection_read`] re-reads one generation already named by a situation.
//! [`task_collection_bridge`] converts collected unassigned rows into exact claim
//! bases, reconstructs claimed rows only from collection-bound durable lease
//! history, and binds restart activation to the original claim receipt.
//! The crate-private `task_projection_adapter` module is the pure single-task
//! semantic transition kernel for claim, release, and transfer; downstream
//! callers reach it only through [`task_coordination`], which attaches exact
//! repository and authenticated-read provenance plus monotone freshness.
//! [`task_persistence`] freezes complete exact-predecessor mutation envelopes and
//! reconciles authenticated backend rereads. [`task_store`] defines the one-call
//! read/CAS/flush/reread orchestration a concrete Beads or scheduler backend
//! must implement, preserving every post-effect uncertainty as reconciliation
//! debt. [`task_persistence_gate`] validates claim control before I/O and exposes
//! claim or cancellation projections only after the exact durable successor is
//! confirmed. [`task_recovery`] atomically binds restart recovery to the complete
//! run and carries that evidence through conservative persisted release.
//! [`cross_head_task_transfer`] keeps a historical source lease separate from a
//! proven-descendant receiver-basis compare-and-replace target, retains both
//! complete runs and the accepted authority ancestry, and requires the receiver
//! to acquire a fresh ordinary persisted claim before work resumes. None of
//! those values is repository authority.
//!
//! [`claim`] and [`action_packet`] bind an admitted task claim to concrete,
//! bounded work without performing effects. [`claim_continuity`] permits only
//! time-only continuation. [`broker`] owns typed effect reservations and the
//! replayable journal. The crate-private `effect_authorization` module
//! authenticates bounded capability ancestry and exact-position revocation
//! receipts. [`authority_revocation`] resolves exact-head receipts from the
//! canonical generation selected by repository configuration.
//! [`descendant_revocation`] authenticates the run's historical receipt against
//! the same store, proves the current head is an exact bounded descendant, and
//! binds that path to current policy and effect authorization.
//! [`current_effect_dispatch`] owns the same complete run as the checked broker
//! and retains that current-head authorization through request acceptance,
//! outbox reservation, dispatch, reconciliation, escalation, and terminal
//! settlement without exposing a raw-obligation escape hatch.
//! [`effect_dispatch`] provides the storage-neutral exact-position checked
//! lifecycle and likewise keeps request and dispatch proofs attached through
//! reconciliation. Abort and reconciliation remain available after revocation
//! because they reduce outstanding responsibility.
//! [`reconcile`], the crate-private handoff/cancellation engines and their public
//! facades preserve responsibility through handoff or conservative stop.
//! [`handoff_acceptance`] accepts either the same authenticated head or an exact
//! bounded descendant proof while binding the receiver's complete run identity.
//! [`handoff_ancestry`] provides the sync/async host driver that authenticates
//! the current authority slot and immediately consumes that proof, preventing a
//! proof from one slot or store being paired with a receiver from another.
//! [`outcome_learning`] records validated retrieval-only learning and grants no
//! authority.
//!
//! Concrete product-host adoption, action execution, ECC assembly, canonical
//! publication orchestration, durable codecs for the remaining agent control objects, and
//! robot/API surfaces remain outside the current boundary.

pub mod action_packet;
pub mod authority_identity;
pub mod authority_revocation;
pub mod beads;
pub mod broker;
mod cancellation;
pub mod capability;
pub mod claim;
pub mod claim_continuity;
pub mod classes;
pub mod cross_head_task_transfer;
pub mod current_effect_dispatch;
pub mod delegation;
pub mod descendant_revocation;
pub mod ecc;
pub mod ecc_attestation;
mod effect_authorization;
pub mod effect_dispatch;
pub mod effect_journal;
pub mod frontier;
mod frontier_policy;
mod handoff;
pub mod handoff_acceptance;
pub mod handoff_ancestry;
mod handoff_control;
pub mod intent;
mod learning;
pub mod native_tasks;
pub mod outcome_learning;
pub mod plan;
pub mod protocol;
pub mod publication;
pub mod pulse;
pub mod reconcile;
/// Durable, revocation-checked ordinary ref transaction submissions.
pub mod ref_publication;
pub mod refresh;
mod run_cancellation;
pub mod run_checkpoint;
pub mod run_identity;
pub mod situation;
pub mod task_adapter;
pub mod task_collection;
pub mod task_collection_bridge;
pub mod task_coordination;
pub mod task_mutation;
pub mod task_persistence;
pub mod task_persistence_gate;
pub mod task_projection;
mod task_projection_adapter;
pub mod task_projection_read;
pub mod task_recovery;
pub mod task_store;

pub use action_packet::{
    ActionPacketRefusal, ActionPrecondition, ActionPreconditionSet, ActionStep, ActionStepId,
    AgentActionPacket, AgentActionPacketId, AgentActionPacketSpec, MAX_ACTION_CONTEXT_PACKETS,
    MAX_ACTION_PEER_CHANGES, MAX_ACTION_STEPS,
};
pub use authority_identity::{AuthorityReadIdentityRefusal, AuthorityReadReceiptId};
pub use authority_revocation::{
    AUTHORITY_CAPABILITY_REVOCATION_READER_PROFILE, AuthorityCapabilityRevocationReadRefusal,
    read_authority_capability_revocations, read_authority_capability_revocations_async,
};
pub use broker::workspace_effect;
pub use broker::{
    AgentInstanceId, BrokerRefusal, DeferredOutboxEffect, EffectBroker, EffectClass, EffectGrant,
    EffectId, EffectJournalEntry, EffectJournalEvent, EffectJournalRefusal, EffectJournalReplay,
    EffectRecord, EffectRequest, EffectTerminalOutcome, EscalatedOutboxEffect,
    ExternalEffectOutcome, OutboxCommitRefused, OutboxReservationRefused, ReconciliationEvidence,
    ReconciliationRefused, ReservedOutboxEffect,
};
pub use cancellation::{
    CancellationContainmentEvidence, CancellationDebtTransfer, MAX_CANCELLATION_EVIDENCE_ENTRIES,
    RunCancellationRefusal, RunCancellationState, TaskClaimCancellationOutcome,
    TaskClaimCancellationProjection,
};
pub use capability::{
    AsymmetricCapabilityAuthorizationRequest, AsymmetricCapabilityRefusal, AttenuationRefused,
    AttenuationRequest, Capability, CapabilityGrantPolicyMode, CapabilityId, ChainRefused,
    IssueRefused, LogicalTime, SealRefused, SealedCapability, capability_id_to_revocation_id,
    delegation_chain_capability_ids, effective_scope_class_set, revocation_id_to_capability_id,
    verify_asymmetric_agent_capability, verify_chain,
};
pub use claim::{
    ActiveTaskClaim, ActiveTaskClaimId, MAX_CLAIM_SURFACES, TaskClaimProjection, TaskClaimReceipt,
    TaskClaimReceiptId, TaskClaimRefusal,
};
pub use claim_continuity::{
    ActionPacketContinuationRefusal, ActiveClaimContinuityReceipt, ActiveClaimContinuityReceiptId,
    ActiveClaimContinuityRefusal, AgentActionPacketContinuation, AgentActionPacketContinuationId,
};
pub use classes::{CLASS_COUNT, ClassSet, OperationClass, UnknownClassBits};
pub use cross_head_task_transfer::{
    CrossHeadTaskTransferActivationReceipt, CrossHeadTaskTransferActivationReceiptId,
    CrossHeadTaskTransferActivationRefusal, CrossHeadTaskTransferDecision,
    CrossHeadTaskTransferEnvelope, CrossHeadTaskTransferEnvelopeId, CrossHeadTaskTransferExecution,
    CrossHeadTaskTransferExecutionRefusal, CrossHeadTaskTransferPersistedState,
    CrossHeadTaskTransferPersistenceOutcome, CrossHeadTaskTransferReceipt,
    CrossHeadTaskTransferReceiptId, CrossHeadTaskTransferReconciliationCause,
    CrossHeadTaskTransferRefusal, CrossHeadTaskTransferStore, PersistedCrossHeadTaskTransfer,
    execute_cross_head_task_transfer_store, persist_cross_head_task_transfer,
};
pub use current_effect_dispatch::{
    CurrentAuthorityEscalatedOutboxEffect, CurrentAuthorityEscalationResolutionRefused,
    CurrentAuthorityExternalEffectOutcome, CurrentAuthorityOutboxDispatchRefused,
    CurrentAuthorityOutboxReservationRefused, CurrentAuthorityReconciliationRefused,
    CurrentAuthorityRevocationAuthorizedDeferredOutboxEffect,
    CurrentAuthorityRevocationAuthorizedEffectGrant,
    CurrentAuthorityRevocationAuthorizedOutboxEffect,
    CurrentAuthorityRevocationCheckedEffectBroker, CurrentAuthorityRevocationCheckedEffectRefusal,
    CurrentAuthoritySettledOutboxEffect,
};
pub use delegation::{
    Caveat, DelegatedCapability, DelegationLimits, DisclosurePolicy, MAX_CONTEXT_DUPLICATION_BYTES,
    MAX_DELEGATION_DEPTH, MAX_DELEGATION_FAN_OUT, MAX_SUBINTENT_CAPABILITIES,
    MAX_SUBINTENT_CAVEATS, MAX_SUBINTENT_IDENTITIES, MAX_SUBINTENT_INPUT_COMMITMENTS, Selector,
    SubIntent, SubIntentFanOutTracker, SubIntentId, SubIntentParams, SubIntentRefusal,
    verify_sub_intent_ancestry,
};
pub use descendant_revocation::{
    CurrentAuthorityCapabilityEffectAuthorization, CurrentAuthorityCapabilityEffectAuthorizationId,
    CurrentAuthorityCapabilityRevocationReadRefusal, CurrentAuthorityCapabilityRevocationReceipt,
    CurrentAuthorityCapabilityRevocationReceiptId,
    DESCENDANT_AUTHORITY_CAPABILITY_REVOCATION_READER_PROFILE,
    read_current_authority_capability_revocations,
    read_current_authority_capability_revocations_async,
};
pub use ecc::{
    EccPolicy, EccRefusal, EvidenceCarryingChange, EvidenceClass, EvidenceRecordRef,
    IndependenceClassification, IndependenceDimension, PartyFacts, RequirementDisposition,
    VerifierAttestation, classify_independence,
};
pub use ecc_attestation::{
    EnrolledVerifierTrustRecord, MAX_ATTESTATION_CHECK_RECEIPTS, MAX_VERIFIER_ATTESTATION_BYTES,
    VERIFIER_ATTESTATION_DOMAIN, VERIFIER_ATTESTATION_DOMAIN_V2,
    VERIFIER_ATTESTATION_SCHEMA_VERSION, VERIFIER_ATTESTATION_SCHEMA_VERSION_V1,
    VerifierAttestationEnvelope, VerifierAttestationExpectation, VerifierAttestationPayload,
    VerifierAttestationRefusal, derive_verifier_key_id,
};
pub use effect_authorization::{
    AuthorizedOutboxReservationRefused, CapabilityEffectAuthorization,
    CapabilityEffectAuthorizationId, CapabilityEffectAuthorizationRefusal,
    CapabilityRevocationReadAdapterRefusal, CapabilityRevocationReadObservation,
    CapabilityRevocationReadRefusal, CapabilityRevocationReadRequest,
    CapabilityRevocationReadRequestId, CapabilityRevocationReader, CapabilityRevocationReceipt,
    CapabilityRevocationReceiptId, MAX_CAPABILITY_REVOCATIONS, MAX_EFFECT_AUTHORIZATIONS,
    MAX_EFFECT_CAPABILITY_CHAIN, RevocationAuthorizedEffectGrant, RevocationCheckedEffectRefusal,
    VerifiedCapabilityChain, VerifiedCapabilityChainId, VerifiedCapabilityChainRefusal,
    read_capability_revocations, requires_effect_time_revocation,
};
pub use effect_dispatch::{
    AuthorizedOutboxDispatchRefused, RevocationAuthorizedDeferredOutboxEffect,
    RevocationAuthorizedEscalatedOutboxEffect, RevocationAuthorizedEscalationResolutionRefused,
    RevocationAuthorizedExternalEffectOutcome, RevocationAuthorizedOutboxEffect,
    RevocationAuthorizedReconciliationRefused, RevocationAuthorizedSettledOutboxEffect,
    RevocationCheckedEffectBroker,
};
pub use frontier::{
    ExcludedWorkItem, FrontierExclusionReason, FrontierRefusal, MAX_WORK_ITEMS, TaskPhase,
    WorkAction, WorkCandidate, WorkConflict, WorkEligibilityInputs, WorkFrontier, WorkFrontierId,
    WorkItem, WorkRankingInputs, WorkRankingWitness, WorkTaskId,
};
pub use handoff::{
    AgentHandoffCapsuleSpec, HandoffCapabilityAttenuation, HandoffRefusal,
    HandoffWorkspaceSnapshot, MAX_HANDOFF_ENTRIES, MAX_HANDOFF_EVIDENCE_RECORDS,
    MAX_HANDOFF_VERIFIER_ATTESTATIONS,
};
pub use handoff_acceptance::{
    AgentHandoffAcceptance, AgentHandoffAcceptanceId, HandoffAcceptanceRefusal,
    HandoffAuthorityRelation, HandoffEffectResponsibility, HandoffTargetResolution,
};
pub use handoff_ancestry::{
    CurrentAuthorityHandoffRefusal, accept_handoff_at_current_authority,
    accept_handoff_at_current_authority_async,
};
pub use handoff_control::{AgentHandoffCapsule, AgentHandoffCapsuleId, HandoffConstructionRefusal};
pub use intent::{AuthorityBasisRef, IntentRun, RunId, RunRefused};
pub use learning::{
    ConfirmedOwnership, FailedHypothesis, LearningPhase, LearningRequirementOutcome,
    LearningResourceObservation, LearningTerminalOutcome, MAX_LEARNING_ENTRIES,
    MAX_LEARNING_EVIDENCE, OutcomeLearningRecordId, OutcomeLearningRefusal, ReusablePattern,
};
pub use outcome_learning::{OutcomeLearningRecord, OutcomeLearningRecordSpec};
pub use plan::{
    AgentChangePlan, AgentChangePlanId, AgentChangePlanSpec, MAX_PLAN_CHECKPOINTS,
    MAX_PLAN_ENTRIES, PlanApproval, PlanCheckpoint, PlanCheckpointId, PlanCheckpointPurpose,
    PlanEvidenceRequirement, PlanRefusal, PlanRequirementId, PlanStopCondition,
    PlanStopConditionSet, PlanSurface, PlanSurfaceKind, RejectedShortcut, RejectedShortcutSet,
};
pub use protocol::{
    AgentRefTransaction, AuthorityReadReceipt, ContextControl, ContextPacket, ContextPacketId,
    ContextSource, MAX_CONTEXT_SOURCE_BYTES, MAX_CONTEXT_SOURCES, MAX_CONTEXT_TOTAL_BYTES,
    ProtocolRefusal, RetrievalChannel, WorkspaceBinding,
};
pub use publication::{
    AgentPublicationBinding, AgentPublicationEvidence, AgentPublicationRefusal,
    AgentPublicationSubject, MAX_PUBLICATION_BYTES, MAX_PUBLICATION_EVIDENCE_RECORDS,
    MAX_PUBLICATION_EVIDENCE_REFERENCES, MAX_PUBLICATION_METADATA_BYTES, MAX_PUBLICATION_OBJECTS,
};
pub use pulse::{
    AgentControlPulse, AgentControlPulseId, PulseExclusionCounts, PulseRefusal, PulseSelection,
    PulseState,
};
pub use reconcile::{
    EffectResolutionAction, MAX_EFFECT_OUTPUT_COMMITMENTS, MAX_EFFECT_RECONCILIATION_TRANSITIONS,
    MAX_RECONCILIATION_EFFECTS, ReconciledEffect, RunReconciliationCounts,
    RunReconciliationReadiness, RunReconciliationRefusal, RunReconciliationReport,
    RunReconciliationReportId,
};
pub use refresh::{RefreshReceipt, RefreshRelation, RefreshSide};
pub use run_cancellation::{
    RunCancellationCompletion, RunCancellationCompletionId, RunCancellationCompletionRefusal,
    RunCancellationId, RunCancellationIntent, RunCancellationRequestRefusal,
};
pub use run_checkpoint::{
    MAX_RUN_CHECKPOINT_BYTES, MAX_RUN_CHECKPOINT_HEAD_BYTES, RunCheckpoint, RunCheckpointRefusal,
};
pub use run_identity::{
    IntentRunBinding, IntentRunCommitment, IntentRunIdentityRefusal, IntentRunRetry,
};
pub use situation::{
    AgentSituationReceipt, SITUATION_COMPONENT_COUNT, SituationAuthorityChange, SituationComponent,
    SituationComponentChange, SituationComponentKind, SituationComponentTransition, SituationDelta,
    SituationId, SituationOmissionReason, SituationRefusal, SituationWorkspace,
};
pub use task_adapter::{
    ClaimIntegrationRefusal, ClaimTaskOutcome, ClaimedTask, ReleaseTaskOutcome, ReleasedTask,
    TaskCoordinatorRefusal, claim_selected_task, release_active_task, task_projection_generation,
};
pub use task_collection::{
    TaskProjectionCollectionAdapterRefusal, TaskProjectionCollectionExecutionRefusal,
    TaskProjectionCollectionObservation, TaskProjectionCollectionReceipt,
    TaskProjectionCollectionReceiptId, TaskProjectionCollectionRefusal,
    TaskProjectionCollectionRequest, TaskProjectionCollectionRequestId, TaskProjectionCollector,
    collect_task_projection,
};
pub use task_collection_bridge::{
    RecoveredActiveTaskClaim, RecoveredActiveTaskClaimId, TaskClaimRecoveryRefusal,
    TaskCollectionBridgeRefusal, TaskLeaseHistoryObservation, TaskLeaseReconstructionReceipt,
    TaskLeaseReconstructionReceiptId, activate_reconstructed_task_claim, collected_unclaimed_task,
    reconstruct_collected_task_lease,
};
pub use task_coordination::{
    AuthorityBoundTaskClaimApplication, AuthorityBoundTaskProjectionSnapshot,
    AuthorityBoundTaskProjectionSnapshotId, AuthorityBoundTaskProjectionTransition,
    AuthorityBoundTaskProjectionTransitionId, AuthorityBoundTaskResolutionApplication,
    TaskCoordinationRefusal,
};
pub use task_mutation::{TaskMutationAttempt, TaskMutationAttemptRefusal, apply_task_mutation};
pub use task_persistence::{
    TaskProjectionMutationEnvelope, TaskProjectionMutationEnvelopeId, TaskProjectionPersistedState,
    TaskProjectionPersistenceDecision, TaskProjectionPersistenceReceipt,
    TaskProjectionPersistenceReceiptId, TaskProjectionPersistenceRefusal,
};
pub use task_persistence_gate::{
    PersistedTaskClaim, PersistedTaskResolution, TaskClaimPersistenceOutcome,
    TaskPersistenceGateRefusal, TaskResolutionPersistenceOutcome, persist_task_claim,
    persist_task_resolution,
};
pub use task_projection::{
    MAX_TASK_PROJECTION_ROWS, MAX_TASK_ROW_SURFACES, TaskAdapterRefusal, TaskAdapterRejection,
    TaskMutationObservation, TaskMutationOperation, TaskMutationReceipt, TaskMutationReceiptId,
    TaskMutationRefusal, TaskMutationReplay, TaskMutationRequest, TaskMutationRequestId,
    TaskProjectionAdapter, TaskProjectionGeneration, TaskProjectionRefusal, TaskProjectionRow,
    TaskProjectionSnapshot, TaskProjectionSnapshotId,
};
pub use task_projection_adapter::{
    TaskProjectionAdapterRefusal, TaskProjectionAssignment, TaskProjectionLease,
    TaskProjectionTransitionKind, TaskReleaseDisposition,
};
pub use task_projection_read::{
    TaskProjectionReadAdapterRefusal, TaskProjectionReadExecutionRefusal,
    TaskProjectionReadObservation, TaskProjectionReadReceipt, TaskProjectionReadReceiptId,
    TaskProjectionReadRefusal, TaskProjectionReadRequest, TaskProjectionReadRequestId,
    TaskProjectionReader, read_task_projection,
};
pub use task_recovery::{
    PersistedRecoveredTaskRelease, PersistedRecoveredTaskReleaseId,
    RecoveredTaskReleasePersistenceOutcome, RunBoundRecoveredTaskClaim,
    RunBoundRecoveredTaskClaimId, TaskRecoveryBindingRefusal, TaskRecoveryPersistenceRefusal,
    persist_recovered_task_release, recover_task_claim_for_cleanup,
};
pub use task_store::{
    TaskProjectionStore, TaskProjectionStoreExecution, TaskProjectionStoreExecutionRefusal,
    TaskProjectionStoreFlushDisposition, TaskProjectionStoreFlushOutcome,
    TaskProjectionStoreFlushRefusal, TaskProjectionStoreKey, TaskProjectionStoreReadRefusal,
    TaskProjectionStoreReconciliationCause, TaskProjectionStoreStage,
    TaskProjectionStoreWriteDisposition, TaskProjectionStoreWriteOutcome,
    TaskProjectionStoreWriteRefusal, execute_task_projection_store,
};
