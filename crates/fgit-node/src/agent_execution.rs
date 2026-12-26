#![forbid(unsafe_code)]

//! End-to-end trusted-local agent execution, verifiable ECC assembly, ordinary
//! canonical publication, and crash/restart recovery (`frankengit-audit-agent-execution-p7sa`).
//!
//! This module composes the existing final-abstraction subsystems without
//! substituting mocks, alternate authority databases, or demo-only shortcuts:
//!
//! 1. Live generation-bound situation collection ([`OneNode::collect_agent_situation_in`]).
//! 2. Canonical capability-chain and live revocation enforcement
//!    ([`read_current_authority_capability_revocations_async`]).
//! 3. Prompt-injection / untrusted-text isolation (`AGENTS.md` §9).
//! 4. Native TreeFS workspace change preparation
//!    ([`OneNode::prepare_agent_workspace_patch_in`] /
//!    [`OneNode::prepare_agent_workspace_patch_for_new_branch_in`]).
//! 5. Restorable durable broker journal custody
//!    ([`OneNode::create_restorable_agent_broker_in`]).
//! 6. Real bounded trusted-local candidate check execution
//!    ([`OneNode::run_trusted_candidate_workflow_in`] on Linux) with containment
//!    and forged-receipt rejection.
//! 7. Automatic verifiable [`EvidenceCarryingChange`] and [`AgentRefTransaction`]
//!    assembly with 7-dimension machine-classified verifier independence.
//! 8. Ordinary sealed `RefTxn` CAS publication and restart reconciliation
//!    ([`OneNode::publish_agent_ref_transaction_trusted_local_in`],
//!    [`OneNode::settle_recovered_agent_ref_transaction_for_principal_in`],
//!    [`OneNode::abort_recovered_agent_ref_transaction_for_principal_in`]).
//!
//! Non-claim: trusted-local check execution runs inside the host-owned bounded
//! workflow driver and is explicitly separate from hostile-code sandboxing.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fgit_admission::evidence::DecisionEvidenceBodies;
use fgit_admission::{
    AdmissionContext, AdmissionEvidence, AdmissionResult, CanonicalRefState,
    PermittedObjectClosure, ValidatedClosure, permitted_object_closure_root,
    prepare_canonical_commit_for_layout_reusing_closure,
};
use fgit_agent::effect_journal::EffectJournalPosition;
use fgit_agent::native_tasks::NativeTaskView;
use fgit_agent::ref_publication::{
    ObservedRefTransaction, RefTransactionBinding, RefTransactionObservationRefusal,
    RefTransactionResolution,
};
use fgit_agent::{
    AgentChangePlan, AgentChangePlanSpec, AgentControlPulse, AgentInstanceId,
    AgentPublicationEvidence, AgentPublicationRefusal, AgentRefTransaction, AgentSituationReceipt,
    AsymmetricCapabilityAuthorizationRequest, AsymmetricCapabilityRefusal, AuthorityReadReceipt,
    CapabilityGrantPolicyMode, CapabilityId, ClassSet, ContextControl, ContextPacket,
    ContextSource, CurrentAuthorityCapabilityRevocationReadRefusal,
    CurrentAuthorityRevocationCheckedEffectBroker, EccPolicy, EnrolledVerifierTrustRecord,
    EvidenceCarryingChange, EvidenceClass, EvidenceRecordRef, IndependenceClassification,
    IntentRun, IntentRunCommitment, LearningRequirementOutcome, LogicalTime, OperationClass,
    PartyFacts, PlanApproval, PlanCheckpoint, PlanCheckpointId, PlanCheckpointPurpose,
    PlanEvidenceRequirement, PlanRequirementId, PlanStopConditionSet, PlanSurface, PlanSurfaceKind,
    ProtocolRefusal, RejectedShortcutSet, RequirementDisposition, RetrievalChannel, RunId,
    RunReconciliationReport, SituationComponent, SituationComponentKind, TaskPhase,
    VerifiedCapabilityChain, VerifierAttestation, VerifierAttestationEnvelope,
    VerifierAttestationExpectation, VerifierAttestationRefusal, WorkConflict,
    WorkEligibilityInputs, WorkFrontier, WorkItem, WorkRankingInputs, WorkTaskId,
    derive_verifier_key_id, read_current_authority_capability_revocations_async,
    revocation_id_to_capability_id, verify_asymmetric_agent_capability,
};
use fgit_authority::{
    CapabilityRevocationGenerationBody, HeadReadReceipt, IdempotencyKey, PublicationOutcome,
    RECEIVE_ADMISSION_SCHEMA, ScopedEntry, SealAttempt, SemanticRequest, TerminalOutcome,
    authority_head_identity, canonical_request_digest,
    capability_revocation_generation_id_from_root, outcome_index_root,
    publish_decisions_with_cumulative_async, read_capability_revocation_generation_by_id_async,
    read_repository_incarnation_configuration_async, seal_request_async,
    stage_capability_revocation_generation_async,
    stage_revocation_aware_repository_incarnation_configuration_async,
};
use fgit_chronicle::{
    batch_evidence_root, batch_identity, repository_commit_identity, verify_pair,
};
use fgit_codec::{
    CryptoBodyIdentity, RepositoryAuthorityHeadBody, RepositoryDecision,
    RepositoryDecisionBatchBody, RepositoryIncarnationConfigurationBodyV2_2,
};
use fgit_crypto::{
    DelegationChainRevocationProof, GitHashAlgorithm, RevocationId, RevocationRootCommitment,
    RevocationTree, RevocationTreeRefusal, SealedCapabilitySubmission,
    VerifiedAttenuatedCapability, sha256_digest, submission_revocable_ids,
};
use fgit_forge::patch::PatchLimits;
use fgit_forge::preparation::MergeMetadata;
use fgit_reference::effect::FoldBasis;
use fgit_reference::intent::{
    DurabilityProfile, IdempotencyKey as ModelIdempotencyKey, TransactionRequest,
};
use fgit_resource::{Grade, RegionId, ResourceVector};
use fgit_treefs::{TreeCapability, TreePath, WorkspaceId};
use fgit_types::{
    AsciiSlug, CodecVersion, DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes, GitOid,
    PrincipalId, RefName, RepositoryAuthorityHeadId, RepositoryId, RepositoryIncarnationId,
    TenantId, TxId,
};
use fgit_wire::visibility::RefVisibility;

#[cfg(target_os = "linux")]
use fgit_runner::workflow::WorkflowLimits;

use crate::agent_journal::{AgentJournalHostRefusal, RecoveredAgentJournal};
use crate::agent_publication::{
    NativeAgentPublicationError, NativeAgentPublicationRefusal, NativeAgentPublicationResult,
    NativeRecoveredRefTransactionAbort, NativeRecoveredRefTransactionAbortRefusal,
    NativeRecoveredRefTransactionRefusal, NativeRecoveredRefTransactionSettlement,
    TrustedLocalAgentPublicationApproval, TrustedLocalAgentPublicationInput,
};
use crate::agent_situation::{
    AgentSituationCollectionRequest, AgentSituationDisclosurePolicy, AgentSituationRefusal,
    CollectedAgentSituation,
};
use crate::{
    AgentWorkspacePatchInput, AgentWorkspacePatchRefusal, DurableAdmissionEvidence,
    NodeRequestContext, OneNode, PreparedAgentPatchCandidate,
};
#[cfg(target_os = "linux")]
use crate::{TrustedWorkflowFailure, TrustedWorkflowRun};

/// Stable profile label for trusted-local end-to-end agent execution.
pub const AGENT_EXECUTION_PROFILE: &str = "frankengit-agent-execution-trusted-local-v1";
/// Structured JSON log schema emitted for every agent execution and recovery.
pub const AGENT_EXECUTION_LOG_SCHEMA: &str = "frankengit.agent.execution.log.v1";
/// Versioned binary magic header for durable execution envelopes.
pub const AGENT_EXECUTION_ENVELOPE_MAGIC: &[u8; 16] = b"FGIT-AGENT-EXEC\0";
/// Current supported major version for durable execution envelopes.
pub const AGENT_EXECUTION_ENVELOPE_VERSION_MAJOR: u16 = 1;
/// Current supported minor version for durable execution envelopes.
pub const AGENT_EXECUTION_ENVELOPE_VERSION_MINOR: u16 = 0;
/// Maximum admitted durable execution envelope size in bytes.
pub const MAX_EXECUTION_ENVELOPE_BYTES: usize = 256 * 1024;
/// Maximum untrusted instruction text inspected by the prompt-injection guard.
pub const MAX_UNTRUSTED_INSTRUCTION_BYTES: usize = 64 * 1024;
/// Durable filename inside the execution journal directory.
pub const EXECUTION_ENVELOPE_FILENAME: &str = "execution-envelope.fg-exec";

/// How many seconds the steps of a run may lie ahead of the clock. They are
/// numbered in whole seconds after the staging time, so that their order is
/// recorded, and publication is the third.
const RUN_CLOCK_LEAD_SECONDS: u64 = 3;

/// When a recovery that begins at `now` looks at a run. Its journal refuses an
/// observer who comes before a recorded step, and an agent whose connection
/// broke asks again at once.
const fn after_every_step(now: LogicalTime) -> LogicalTime {
    LogicalTime::new(now.value().saturating_add(RUN_CLOCK_LEAD_SECONDS))
}

/// Optional model and harness provenance bound into end-to-end execution logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelHarnessProvenance {
    /// Optional model identifier (e.g., `"claude-opus-4-6"` or `"gemini-3.1-pro"`).
    pub model_id: Option<String>,
    /// Optional harness identifier (e.g., `"fg-agent-native-cli"`).
    pub harness_id: Option<String>,
    /// Toolchain / runtime build fingerprint (required, non-empty).
    pub toolchain_fingerprint: String,
}

impl ModelHarnessProvenance {
    /// Constructs bounded provenance metadata.
    #[must_use]
    pub const fn new(
        model_id: Option<String>,
        harness_id: Option<String>,
        toolchain_fingerprint: String,
    ) -> Self {
        Self {
            model_id,
            harness_id,
            toolchain_fingerprint,
        }
    }

    fn validate(&self) -> Result<(), AgentExecutionRefusal> {
        if self.toolchain_fingerprint.is_empty()
            || self.toolchain_fingerprint.len() > 256
            || self
                .toolchain_fingerprint
                .bytes()
                .any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(AgentExecutionRefusal::InvalidInput(
                "toolchain_fingerprint must be 1..=256 printable bytes",
            ));
        }
        for (label, value) in [
            ("model_id", self.model_id.as_deref()),
            ("harness_id", self.harness_id.as_deref()),
        ] {
            if let Some(text) = value
                && (text.is_empty()
                    || text.len() > 256
                    || text.bytes().any(|byte| byte < 0x20 || byte == 0x7f))
            {
                return Err(AgentExecutionRefusal::InvalidInput(label));
            }
        }
        Ok(())
    }
}

/// Containment and cleanup accounting captured for every execution run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainmentEvidence {
    /// Number of bounded child processes/jobs launched and reaped.
    pub processes_reaped: u64,
    /// Whether all temporary candidate workspaces were closed cleanly.
    pub workspaces_closed: bool,
    /// Number of broker obligations still outstanding after execution close.
    pub obligations_outstanding: u64,
    /// Whether any temporary secrets or host credentials were revoked/absent.
    pub secrets_revoked: bool,
    /// Explicit non-empty containment note if any cleanup remained incomplete.
    pub containment_note: String,
}

impl ContainmentEvidence {
    /// True only when all workspaces closed, zero obligations remain, and
    /// secrets are cleanly absent/revoked.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.workspaces_closed && self.obligations_outstanding == 0 && self.secrets_revoked
    }
}

/// Real single-node authority clock in UNIX seconds.
///
/// Trust rule: uses the single-node host wall clock anchored at `UNIX_EPOCH`
/// (minimum 1 second). Caller-supplied epoch flags cannot move this clock
/// backward to resurrect expired leases or verifier attestations.
#[must_use]
pub fn current_authority_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().max(1))
        .unwrap_or(1)
}

/// Origin classification of a candidate check receipt
/// (`frankengit-agent-verifier-trust-root-iwv2p`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckReceiptProvenance {
    /// Produced directly by `OneNode`'s own bounded workflow execution (either
    /// inline or verified byte-for-byte against the node's private persisted
    /// check-receipt custody).
    NodeProduced,
    /// Written or supplied by a caller/operator outside node custody. Cannot
    /// satisfy a required independent or executed check.
    OperatorAsserted,
}

impl CheckReceiptProvenance {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NodeProduced => "node_produced",
            Self::OperatorAsserted => "operator_asserted",
        }
    }
}

/// Verified check execution evidence bound to one exact [`AgentPublicationSubject`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutedCheckEvidence {
    /// Exact [`AgentPublicationSubject::subject_id`] this check executed against.
    pub subject_id: [u8; 32],
    /// Workflow file or bounded check command path executed.
    pub command_label: String,
    /// Native blob OID hex of the workflow or check input (when workflow-backed).
    pub workflow_blob_hex: String,
    /// Real exit code observed (`0` for green).
    pub exit_code: i32,
    /// Whether the runner reported complete green execution and clean cleanup.
    pub succeeded: bool,
    /// SHA-256 of the retained native check report bytes.
    pub report_sha256: [u8; 32],
    /// Containment receipt from the executed check.
    pub containment: ContainmentEvidence,
    /// Authoritative provenance (`NodeProduced` vs `OperatorAsserted`).
    pub provenance: CheckReceiptProvenance,
}

impl ExecutedCheckEvidence {
    /// Derives the stable 128-bit ECC artifact identifier bound to BOTH the
    /// exact publication subject AND the real retained check report digest.
    #[must_use]
    pub fn ecc_artifact_id(&self) -> u128 {
        let mut frame = b"frankengit.agent.executed-check-artifact/v1\0".to_vec();
        frame.extend_from_slice(&self.subject_id);
        frame.extend_from_slice(&self.report_sha256);
        frame.extend_from_slice(&self.exit_code.to_be_bytes());
        let digest = sha256_digest(&frame);
        let mut raw = [0_u8; 16];
        raw.copy_from_slice(&digest[..16]);
        u128::from_be_bytes(raw)
    }

    /// Refuses forged, mismatched, failing, or uncontained check receipts
    /// before ECC acceptance.
    pub fn verify_against(
        &self,
        expected_subject_id: &[u8; 32],
        expected_report_sha256: Option<&[u8; 32]>,
    ) -> Result<(), AgentExecutionRefusal> {
        if &self.subject_id != expected_subject_id {
            return Err(AgentExecutionRefusal::ForgedToolReceipt(
                "check receipt subject_id does not match derived publication subject",
            ));
        }
        if self.report_sha256 == [0_u8; 32] {
            return Err(AgentExecutionRefusal::ForgedToolReceipt(
                "check receipt report_sha256 must be non-zero",
            ));
        }
        if let Some(expected) = expected_report_sha256
            && &self.report_sha256 != expected
        {
            return Err(AgentExecutionRefusal::ForgedToolReceipt(
                "check receipt digest disagrees with retained runner report",
            ));
        }
        if !self.succeeded || self.exit_code != 0 {
            return Err(AgentExecutionRefusal::CheckFailed {
                exit_code: self.exit_code,
            });
        }
        if !self.containment.workspaces_closed {
            return Err(AgentExecutionRefusal::ContainmentIncomplete(
                "check workspaces did not close cleanly",
            ));
        }
        Ok(())
    }

    /// Constructs verified check evidence directly from a real Linux
    /// [`TrustedWorkflowRun`].
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn from_trusted_workflow_run(subject_id: [u8; 32], run: &TrustedWorkflowRun) -> Self {
        let report_json = run.to_json();
        let report_sha256 = sha256_digest(report_json.as_bytes());
        let succeeded = run.succeeded();
        let exit_code = i32::from(!succeeded);
        let processes_reaped = u64::try_from(run.execution.jobs.len()).unwrap_or(u64::MAX);
        Self {
            subject_id,
            command_label: String::from_utf8_lossy(&run.workflow_path).into_owned(),
            workflow_blob_hex: run.workflow_blob.to_string(),
            exit_code,
            succeeded,
            report_sha256,
            containment: ContainmentEvidence {
                processes_reaped,
                workspaces_closed: run.workspaces_closed,
                obligations_outstanding: 0,
                secrets_revoked: true,
                containment_note: if run.workspaces_closed && !run.request_interrupted {
                    "all_candidate_workspaces_closed_and_jobs_reaped".to_owned()
                } else {
                    "candidate_check_interrupted_or_unclosed".to_owned()
                },
            },
            provenance: CheckReceiptProvenance::NodeProduced,
        }
    }
}

/// How the bounded check step is executed during [`OneNode::prepare_and_check_agent_run_in`].
#[derive(Clone, Debug)]
pub enum AgentCheckStrategy {
    /// Execute a real bounded candidate workflow through
    /// [`OneNode::run_trusted_candidate_workflow_in`] (Linux).
    #[cfg(target_os = "linux")]
    TrustedCandidateWorkflow {
        /// Repository-relative path to the workflow YAML inside the candidate tree.
        workflow_path: Vec<u8>,
        /// Explicit read prefixes granted to the candidate workflow.
        read_prefixes: Vec<Vec<u8>>,
        /// Finite execution time/output limits.
        limits: WorkflowLimits,
    },
    /// Verify an externally supplied check receipt against the derived
    /// [`AgentPublicationSubject`] AND `OneNode`'s own persisted node-produced
    /// workflow execution record. Operator-asserted receipts with no matching
    /// node-produced record, or manifests altered in any field, fail closed.
    VerifiedExternalReceipt {
        /// Caller-supplied or externally retained check evidence.
        receipt: ExecutedCheckEvidence,
        /// Independently retained SHA-256 of the check report bytes.
        expected_report_sha256: [u8; 32],
        /// Optional requested workflow path from execution spec; must match
        /// both the manifest and the node's own persisted workflow receipt.
        requested_workflow_path: Option<Vec<u8>>,
    },
}

/// Target branch mode for an orchestrated agent change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgentTargetBranch {
    /// Update an existing visible branch at its exact expected commit.
    UpdateExisting {
        /// Exact source branch (`refs/heads/...`).
        reference: RefName,
        /// Exact expected current commit OID on `reference`.
        expected_commit: GitOid,
    },
    /// Create a brand-new absent branch whose sole parent is `source_commit`.
    CreateNewBranch {
        /// Existing visible base branch supplying `source_commit`.
        source_reference: RefName,
        /// Exact base commit OID on `source_reference`.
        source_commit: GitOid,
        /// Absent destination branch (`refs/heads/...`).
        destination_reference: RefName,
    },
}

impl AgentTargetBranch {
    /// Source branch used for TreeFS patch reading and situation collection.
    #[must_use]
    pub const fn source_reference(&self) -> &RefName {
        match self {
            Self::UpdateExisting { reference, .. } => reference,
            Self::CreateNewBranch {
                source_reference, ..
            } => source_reference,
        }
    }

    /// Exact expected source commit OID.
    #[must_use]
    pub const fn source_commit(&self) -> GitOid {
        match self {
            Self::UpdateExisting {
                expected_commit, ..
            } => *expected_commit,
            Self::CreateNewBranch { source_commit, .. } => *source_commit,
        }
    }

    /// Destination branch that ordinary admission will publish.
    #[must_use]
    pub const fn publication_reference(&self) -> &RefName {
        match self {
            Self::UpdateExisting { reference, .. } => reference,
            Self::CreateNewBranch {
                destination_reference,
                ..
            } => destination_reference,
        }
    }
}

/// Complete inputs to execute one persisted, ECC-checked trusted-local agent run.
pub struct AgentExecutionRequest<'a> {
    /// Unique numeric run identity for this attempt.
    pub run_id: RunId,
    /// Local host operator / sponsor principal authorized for ordinary admission.
    pub principal: PrincipalId,
    /// Stable client idempotency key for the canonical `RefTxn`.
    pub idempotency_key: IdempotencyKey,
    /// Exact branch update or new-branch creation target.
    pub target: AgentTargetBranch,
    /// Explicit readable prefixes granted to the TreeFS capability.
    pub read_paths: Vec<TreePath>,
    /// Explicit writable paths granted to the TreeFS capability.
    pub write_paths: Vec<TreePath>,
    /// Unified diff patch bytes producing a nonempty source change.
    pub patch_bytes: Vec<u8>,
    /// Commit metadata for the TreeFS candidate commit.
    pub metadata: MergeMetadata,
    /// Finite patch parser/export bounds.
    pub patch_limits: PatchLimits,
    /// Run operation scope (must contain required workspace, prep, publish classes).
    pub allowed_operations: ClassSet,
    /// Finite run budget across resource grades.
    pub run_budget: ResourceVector,
    /// Logical timestamp at which the run is opened (`>= 1`).
    pub logical_now: LogicalTime,
    /// Logical expiry of the run (`> logical_now`).
    pub run_expiry: LogicalTime,
    /// Logical tick duration mapping host runtime time to logical time.
    pub logical_tick: Duration,
    /// Verified capability chain authorizing publication (`PublishRefTransaction`).
    pub capability_chain: &'a VerifiedCapabilityChain,
    /// Independently supplied approval root for the plan.
    pub expected_approval: PlanApproval,
    /// Publication ECC policy (classes, verifier requirement, independence dimensions).
    pub ecc_policy: EccPolicy,
    /// Producer party facts for 7-dimension independence classification.
    pub producer_facts: PartyFacts,
    /// Independently collected verifier attestations (unclassified as submitted).
    /// Ignored whenever `require_signed_verifier_attestations` is true.
    pub verifiers: Vec<VerifierAttestation>,
    /// External Ed25519-signed verifier attestation envelopes verified by
    /// `OneNode` against the exact candidate ECC, closure root, check receipt,
    /// hash domain, tenant/repo, expiry, revocation epoch, and non-collusion.
    pub signed_verifiers: Vec<VerifierAttestationEnvelope>,
    /// Producer Ed25519 verifying key bytes (used to refuse self-signed attestations).
    pub producer_pubkey: Option<[u8; 32]>,
    /// Sponsor Ed25519 verifying key bytes (used to refuse sponsor-signed attestations).
    pub sponsor_pubkey: Option<[u8; 32]>,
    /// When `true` and `ecc_policy.requires_verifier`, `OneNode` refuses
    /// unsigned `verifiers` and requires >= 1 cryptographically valid
    /// [`VerifierAttestationEnvelope`].
    pub require_signed_verifier_attestations: bool,
    /// Optional real persisted [`NativeTaskView`] passed directly to
    /// `collect_agent_situation_in` so `TaskProjection` reflects live leases.
    pub task_view: Option<NativeTaskView>,
    /// Check execution strategy (real Linux workflow runner or verified receipt).
    pub check_strategy: AgentCheckStrategy,
    /// Private (`0700`) directory owned by this run for durable journal & envelope.
    pub journal_dir: PathBuf,
    /// Optional model/harness/toolchain provenance bound into logs & envelopes.
    pub provenance: ModelHarnessProvenance,
    /// Optional untrusted repository/task text inspected by the prompt-injection guard.
    pub untrusted_instruction_text: Option<String>,
    /// Optional pre-built context packets; when empty, one exact context packet
    /// is derived from the live situation and authenticated authority read.
    pub context_packets: Vec<ContextPacket>,
    /// Optional stale or caller-supplied plan override (for refusal testing);
    /// `None` builds a fresh plan bound to the live situation and run.
    pub explicit_plan_override: Option<AgentChangePlan>,
}

/// Versioned durable execution envelope (`FGIT-AGENT-EXEC\0`, v1.0) persisted
/// alongside the broker journal so a fresh process can recover exact outcome,
/// ECC commitments, and provenance without re-executing work.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentExecutionEnvelope {
    pub version_major: u16,
    pub version_minor: u16,
    pub run_id: RunId,
    pub run_commitment: [u8; 32],
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub incarnation_id: RepositoryIncarnationId,
    pub principal: PrincipalId,
    pub idempotency_key: Vec<u8>,
    pub target_ref: Vec<u8>,
    pub source_head_hex: String,
    pub source_commit_hex: String,
    pub candidate_commit_hex: String,
    pub candidate_tree_hex: String,
    pub subject_id: [u8; 32],
    pub publication_binding_id: [u8; 32],
    pub effect_id: u128,
    pub tx_id: TxId,
    pub effect_journal_tail: EffectJournalPosition,
    pub check_report_sha256: [u8; 32],
    pub check_exit_code: i32,
    pub capability_chain_digest: [u8; 32],
    pub provenance: ModelHarnessProvenance,
}

/// Complete structured end-to-end execution/recovery log record (`AC5`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentExecutionLog {
    pub profile: &'static str,
    pub action: &'static str,
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub incarnation_id: RepositoryIncarnationId,
    pub source_head_id: String,
    pub source_commit_oid: String,
    pub candidate_commit_oid: String,
    pub candidate_tree_oid: String,
    pub target_ref: String,
    pub run_id: RunId,
    pub run_commitment_hex: String,
    pub situation_id_hex: String,
    pub observed_situation_components: usize,
    pub capability_chain_digest_hex: String,
    pub provenance: ModelHarnessProvenance,
    pub check_command: String,
    pub check_exit_code: i32,
    pub check_report_sha256_hex: String,
    pub check_receipt_provenance: &'static str,
    pub budget_reserved_bytes: u64,
    pub budget_reserved_cpu_micros: u64,
    pub budget_consumed_bytes: u64,
    pub budget_consumed_objects: u64,
    pub containment: ContainmentEvidence,
    pub ecc_subject_id_hex: String,
    pub ecc_binding_id_hex: String,
    pub verifier_classifications: Vec<IndependenceClassification>,
    pub deciding_verifier_keys: Vec<String>,
    pub deciding_rule: String,
    pub unestablished_dimensions: Vec<String>,
    pub effect_id_hex: String,
    pub tx_id: TxId,
    pub journal_tail: EffectJournalPosition,
    pub outcome_label: String,
    pub recovered_without_reexecution: bool,
}

impl AgentExecutionLog {
    /// Deterministic canonical JSON representation of the execution log.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push('{');
        push_kv_str(&mut out, "schema", AGENT_EXECUTION_LOG_SCHEMA, false);
        push_kv_str(&mut out, "profile", self.profile, true);
        push_kv_str(&mut out, "action", self.action, true);
        push_kv_str(&mut out, "tenant_id", &self.tenant_id.to_string(), true);
        push_kv_str(
            &mut out,
            "repository_id",
            &self.repository_id.to_string(),
            true,
        );
        push_kv_str(
            &mut out,
            "repository_incarnation_id",
            &self.incarnation_id.to_string(),
            true,
        );
        push_kv_str(&mut out, "source_head_id", &self.source_head_id, true);
        push_kv_str(&mut out, "source_commit_oid", &self.source_commit_oid, true);
        push_kv_str(
            &mut out,
            "candidate_commit_oid",
            &self.candidate_commit_oid,
            true,
        );
        push_kv_str(
            &mut out,
            "candidate_tree_oid",
            &self.candidate_tree_oid,
            true,
        );
        push_kv_str(&mut out, "target_ref", &self.target_ref, true);
        push_kv_u64(&mut out, "run_id", self.run_id.value() as u64, true);
        push_kv_str(
            &mut out,
            "run_commitment_sha256",
            &self.run_commitment_hex,
            true,
        );
        push_kv_str(&mut out, "situation_id", &self.situation_id_hex, true);
        push_kv_u64(
            &mut out,
            "observed_situation_components",
            u64::try_from(self.observed_situation_components).unwrap_or(0),
            true,
        );
        push_kv_str(
            &mut out,
            "capability_chain_digest",
            &self.capability_chain_digest_hex,
            true,
        );
        push_kv_opt_str(
            &mut out,
            "model_id",
            self.provenance.model_id.as_deref(),
            true,
        );
        push_kv_opt_str(
            &mut out,
            "harness_id",
            self.provenance.harness_id.as_deref(),
            true,
        );
        push_kv_str(
            &mut out,
            "toolchain_fingerprint",
            &self.provenance.toolchain_fingerprint,
            true,
        );
        push_kv_str(&mut out, "check_command", &self.check_command, true);
        push_kv_i64(
            &mut out,
            "check_exit_code",
            i64::from(self.check_exit_code),
            true,
        );
        push_kv_str(
            &mut out,
            "check_report_sha256",
            &self.check_report_sha256_hex,
            true,
        );
        push_kv_str(
            &mut out,
            "check_receipt_provenance",
            self.check_receipt_provenance,
            true,
        );
        push_kv_u64(
            &mut out,
            "budget_reserved_bytes",
            self.budget_reserved_bytes,
            true,
        );
        push_kv_u64(
            &mut out,
            "budget_reserved_cpu_micros",
            self.budget_reserved_cpu_micros,
            true,
        );
        push_kv_u64(
            &mut out,
            "budget_consumed_bytes",
            self.budget_consumed_bytes,
            true,
        );
        push_kv_u64(
            &mut out,
            "budget_consumed_objects",
            self.budget_consumed_objects,
            true,
        );
        push_kv_u64(
            &mut out,
            "containment_processes_reaped",
            self.containment.processes_reaped,
            true,
        );
        push_kv_bool(
            &mut out,
            "containment_workspaces_closed",
            self.containment.workspaces_closed,
            true,
        );
        push_kv_u64(
            &mut out,
            "containment_obligations_outstanding",
            self.containment.obligations_outstanding,
            true,
        );
        push_kv_bool(
            &mut out,
            "containment_secrets_revoked",
            self.containment.secrets_revoked,
            true,
        );
        push_kv_str(
            &mut out,
            "containment_note",
            &self.containment.containment_note,
            true,
        );
        push_kv_str(&mut out, "ecc_subject_id", &self.ecc_subject_id_hex, true);
        push_kv_str(&mut out, "ecc_binding_id", &self.ecc_binding_id_hex, true);
        push_kv_str(
            &mut out,
            "instruction_prefilter_class",
            UNTRUSTED_TEXT_PREFILTER_CLASS,
            true,
        );
        push_kv_str(
            &mut out,
            "instruction_prefilter_non_claim",
            UNTRUSTED_TEXT_PREFILTER_NON_CLAIM,
            true,
        );
        push_kv_u64(
            &mut out,
            "independent_verifier_count",
            u64::try_from(
                self.verifier_classifications
                    .iter()
                    .filter(|c| c.shared.is_empty() && c.unreported.is_empty())
                    .count(),
            )
            .unwrap_or(0),
            true,
        );
        push_kv_str_array(
            &mut out,
            "deciding_verifier_keys",
            &self.deciding_verifier_keys,
            true,
        );
        push_kv_str(&mut out, "deciding_rule", &self.deciding_rule, true);
        push_kv_str_array(
            &mut out,
            "unestablished_dimensions",
            &self.unestablished_dimensions,
            true,
        );
        push_kv_str(&mut out, "effect_id", &self.effect_id_hex, true);
        push_kv_str(&mut out, "tx_id", &self.tx_id.to_string(), true);
        push_kv_u64(&mut out, "journal_entries", self.journal_tail.entries, true);
        push_kv_u64(&mut out, "journal_bytes", self.journal_tail.bytes, true);
        push_kv_str(
            &mut out,
            "journal_digest",
            &hex_bytes(&self.journal_tail.digest),
            true,
        );
        push_kv_str(&mut out, "outcome", &self.outcome_label, true);
        push_kv_bool(
            &mut out,
            "recovered_without_reexecution",
            self.recovered_without_reexecution,
            true,
        );
        out.push('}');
        out
    }
}

/// Retained live state after preparation, real bounded check, and ECC assembly,
/// immediately prior to ordinary canonical publication.
///
/// Separating preparation from publication allows both single-call execution
/// ([`OneNode::execute_agent_run_trusted_local_in`]) and deterministic
/// stage-boundary crash/cancellation verification (`AC2`).
pub struct PreparedAgentExecution<A: GitHashAlgorithm> {
    pub run: IntentRun,
    pub original_read: HeadReadReceipt,
    pub situation: CollectedAgentSituation,
    pub candidate: PreparedAgentPatchCandidate<A>,
    pub check_evidence: ExecutedCheckEvidence,
    pub transaction: AgentRefTransaction<A>,
    pub approval: TrustedLocalAgentPublicationApproval,
    pub binding: RefTransactionBinding,
    pub broker: CurrentAuthorityRevocationCheckedEffectBroker,
    pub journal_dir: PathBuf,
    pub envelope: AgentExecutionEnvelope,
    pub verifier_classifications: Vec<IndependenceClassification>,
    pub verified_verifier_pubkeys: Vec<[u8; 32]>,
    pub deciding_verifier_keys: Vec<String>,
    pub deciding_rule: String,
    pub unestablished_dimensions: Vec<String>,
    pub min_verifier_expires_at: Option<u64>,
    pub target_ref: RefName,
    pub enforce_real_clock_expiry: bool,
    pub provenance: ModelHarnessProvenance,
    pub logical_now: LogicalTime,
    pub logical_tick: Duration,
}

/// Staged candidate manifest produced before external verifier signing
/// (`fg agent task native execute-ecc --stage-candidate-only` ->
/// `fg agent verify-ecc`). Contains zero publication effects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedAgentCandidate {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub hash_algorithm: fgit_types::GitHashAlgorithm,
    pub ecc_id: [u8; 32],
    pub base_head_id: [u8; 32],
    pub base_head_hex: String,
    pub proposed_closure_root: [u8; 32],
    pub source_commit_oid: String,
    pub candidate_commit_oid: String,
    pub candidate_tree_oid: String,
    pub check_evidence: ExecutedCheckEvidence,
    /// The time this candidate was fixed at. `ecc_id` is derived from it.
    pub staged_at: LogicalTime,
    /// End of the run's lease. The candidate must be published before it.
    pub run_expires_at: LogicalTime,
}

/// The two times that are part of a candidate's identity.
///
/// Publication derives the candidate again, possibly much later, and has to
/// arrive at the same `ecc_id`. It therefore uses these times and not its own
/// clock, and it takes them from the node's record, never from the caller. The
/// clock at publication decides expiry and revocation, nothing else.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CandidateTimes {
    staged_at: LogicalTime,
    run_expires_at: LogicalTime,
}

/// What the node recorded when it staged a candidate.
struct RecordedCandidate {
    times: CandidateTimes,
    base_head_id: String,
}

/// One part of what the caller chose about a candidate.
///
/// The digests are kept in the node's record only, so that publication can say
/// which part differs from what was staged.
struct CandidateInput {
    key: &'static str,
    description: &'static str,
    digest: [u8; 32],
}

type CandidateInputDigests = [CandidateInput; 6];

fn candidate_input_digests(input: &AgentExecutionRequest<'_>) -> CandidateInputDigests {
    fn part(key: &'static str, description: &'static str, fields: &[&[u8]]) -> CandidateInput {
        let mut frame = b"frankengit.agent.candidate-input/v1\0".to_vec();
        for field in std::iter::once(key.as_bytes()).chain(fields.iter().copied()) {
            frame.extend_from_slice(&(field.len() as u64).to_be_bytes());
            frame.extend_from_slice(field);
        }
        CandidateInput {
            key,
            description,
            digest: sha256_digest(&frame),
        }
    }

    let (kind, publication) = match &input.target {
        AgentTargetBranch::UpdateExisting { reference, .. } => (b"update".as_slice(), reference),
        AgentTargetBranch::CreateNewBranch {
            destination_reference,
            ..
        } => (b"create".as_slice(), destination_reference),
    };
    let mut paths: Vec<&[u8]> = vec![b"read"];
    paths.extend(input.read_paths.iter().map(TreePath::as_bytes));
    paths.push(b"write");
    paths.extend(input.write_paths.iter().map(TreePath::as_bytes));
    let mut budget = Vec::new();
    for grade in Grade::ALL {
        budget.extend_from_slice(&input.run_budget.get(grade).to_be_bytes());
    }
    let (approval_kind, approval_root) = match &input.expected_approval {
        PlanApproval::NotRequired { policy_root } => (b"not-required".as_slice(), policy_root),
        PlanApproval::Granted { approval_root } => (b"granted".as_slice(), approval_root),
    };
    [
        part(
            "target",
            "the target branch",
            &[
                kind,
                input.target.source_reference().as_bytes(),
                input.target.source_commit().as_bytes(),
                publication.as_bytes(),
            ],
        ),
        part("patch", "the patch", &[&input.patch_bytes]),
        part(
            "commit",
            "the commit author, committer, date or message",
            &[
                input.metadata.author.as_bytes(),
                input.metadata.committer.as_bytes(),
                &input.metadata.timestamp.to_be_bytes(),
                &input.metadata.message,
            ],
        ),
        part("paths", "the granted paths", &paths),
        part(
            "run",
            "the run id, principal, operations or budget",
            &[
                &input.run_id.value().to_be_bytes(),
                input.principal.as_bytes(),
                &input.allowed_operations.bits().to_be_bytes(),
                &budget,
            ],
        ),
        part(
            "approval",
            "the plan approval",
            &[approval_kind, approval_root.bytes().as_bytes()],
        ),
    ]
}

impl StagedAgentCandidate {
    /// The node's own record of a staged candidate: the manifest plus the
    /// digests of the inputs it was staged from.
    fn to_node_record(&self, inputs: &CandidateInputDigests) -> String {
        let mut out = self.to_json();
        out.pop();
        out.push_str(",\"candidate_inputs\":{");
        for (index, input) in inputs.iter().enumerate() {
            push_kv_str(&mut out, input.key, &hex_bytes(&input.digest), index > 0);
        }
        out.push_str("}}");
        out
    }

    /// Deterministic canonical JSON representation consumed by `fg agent verify-ecc`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push('{');
        push_kv_str(
            &mut out,
            "schema",
            "frankengit.agent_candidate_manifest.v1",
            false,
        );
        push_kv_u64(&mut out, "schema_version", 1, true);
        push_kv_str(
            &mut out,
            "tenant_id",
            &hex_bytes(self.tenant_id.as_bytes()),
            true,
        );
        push_kv_str(
            &mut out,
            "repository_id",
            &hex_bytes(self.repository_id.as_bytes()),
            true,
        );
        push_kv_str(
            &mut out,
            "hash_algorithm",
            self.hash_algorithm.as_str(),
            true,
        );
        push_kv_str(&mut out, "ecc_id", &hex_bytes(&self.ecc_id), true);
        push_kv_str(
            &mut out,
            "base_head_id",
            &hex_bytes(&self.base_head_id),
            true,
        );
        push_kv_str(&mut out, "base_head_display", &self.base_head_hex, true);
        push_kv_str(
            &mut out,
            "proposed_closure_root",
            &hex_bytes(&self.proposed_closure_root),
            true,
        );
        push_kv_str(&mut out, "source_commit_oid", &self.source_commit_oid, true);
        push_kv_str(
            &mut out,
            "candidate_commit_oid",
            &self.candidate_commit_oid,
            true,
        );
        push_kv_str(
            &mut out,
            "candidate_tree_oid",
            &self.candidate_tree_oid,
            true,
        );
        push_kv_str(
            &mut out,
            "check_command_label",
            &self.check_evidence.command_label,
            true,
        );
        push_kv_str(
            &mut out,
            "check_workflow_blob_hex",
            &self.check_evidence.workflow_blob_hex,
            true,
        );
        push_kv_i64(
            &mut out,
            "check_exit_code",
            i64::from(self.check_evidence.exit_code),
            true,
        );
        push_kv_bool(
            &mut out,
            "check_succeeded",
            self.check_evidence.succeeded,
            true,
        );
        push_kv_str(
            &mut out,
            "check_report_sha256",
            &hex_bytes(&self.check_evidence.report_sha256),
            true,
        );
        push_kv_u64(
            &mut out,
            "check_processes_reaped",
            self.check_evidence.containment.processes_reaped,
            true,
        );
        push_kv_bool(
            &mut out,
            "check_workspaces_closed",
            self.check_evidence.containment.workspaces_closed,
            true,
        );
        push_kv_str(
            &mut out,
            "check_containment_note",
            &self.check_evidence.containment.containment_note,
            true,
        );
        push_kv_str(
            &mut out,
            "check_receipt_provenance",
            self.check_evidence.provenance.as_str(),
            true,
        );
        push_kv_u64(&mut out, "staged_at_unix", self.staged_at.value(), true);
        push_kv_u64(
            &mut out,
            "run_expires_at_unix",
            self.run_expires_at.value(),
            true,
        );
        out.push('}');
        out
    }
}

/// Terminal receipt of a completed trusted-local agent execution.
#[derive(Debug)]
pub struct AgentExecutionReceipt {
    pub tx_id: TxId,
    pub effect_id: fgit_agent::EffectId,
    pub candidate_commit: GitOid,
    pub candidate_tree: GitOid,
    pub subject_id: [u8; 32],
    pub publication_binding_id: [u8; 32],
    pub journal_tail: EffectJournalPosition,
    pub envelope: AgentExecutionEnvelope,
    pub admission: Option<AdmissionResult>,
    pub terminal_outcome: TerminalOutcome,
    pub containment: ContainmentEvidence,
    pub log: AgentExecutionLog,
}

/// Result of passive or settling recovery in a fresh process.
#[derive(Debug)]
pub struct RecoveredAgentExecution {
    pub envelope: AgentExecutionEnvelope,
    pub recovered_journal: RecoveredAgentJournal,
    pub reconciliation: RunReconciliationReport,
    pub observed_transaction: Option<ObservedRefTransaction>,
    pub settlement_applied: bool,
    pub log: AgentExecutionLog,
}

/// Canonical admission expectation verified by
/// [`OneNode::verify_attenuated_capability_submission_in`] against live
/// `RepositoryAuthorityHead` Sparse-Merkle revocation state (`frankengit-8259`).
pub struct NodeCapabilityAdmissionExpectation<'a> {
    /// Trusted issuer Ed25519 verifying key (never read from untrusted token).
    pub trusted_issuer_pubkey: [u8; 32],
    /// Optional producer Ed25519 verifying key (for non-collusion enforcement).
    pub producer_pubkey: Option<[u8; 32]>,
    /// Target ref checked against every attenuated `RefPrefix` caveat.
    pub target_ref: Option<&'a RefName>,
    /// Requested resource quota checked against `max_bytes`.
    pub requested_quota: ResourceVector,
    /// Requested operation classes checked against `allowed_operations_mask`.
    pub requested_operations: ClassSet,
    /// Logical timestamp checked against token and discharge validity windows.
    pub logical_now: LogicalTime,
    /// Exact 32-byte request binding checked against the mandatory final seal.
    pub request_binding_digest: [u8; 32],
    /// Optional 32-byte ECC/closure commitment required when third-party caveats exist.
    pub ecc_commitment: Option<[u8; 32]>,
    /// Optional caller-supplied `O(log N)` revocation proof; when `Some`,
    /// verified against the live authority head's root and anti-rollback epoch.
    /// When `None`, `OneNode` derives and verifies a fresh proof from the live head.
    pub supplied_revocation_proof: Option<&'a DelegationChainRevocationProof>,
}

/// Typed refusal across all execution, ECC, containment, codec, and recovery stages.
#[derive(Debug)]
pub enum AgentExecutionRefusal {
    InvalidInput(&'static str),
    Cancelled,
    Situation(AgentSituationRefusal),
    Revocations(Box<CurrentAuthorityCapabilityRevocationReadRefusal>),
    CapabilityRevoked {
        capability_id: CapabilityId,
    },
    CapabilityInsufficient(&'static str),
    PromptInjectionEscalation(&'static str),
    BudgetExhausted(&'static str),
    Workspace(Box<AgentWorkspacePatchRefusal>),
    Journal(AgentJournalHostRefusal),
    #[cfg(target_os = "linux")]
    WorkflowCheck(Box<TrustedWorkflowFailure>),
    CheckFailed {
        exit_code: i32,
    },
    LeaseExpired {
        now_unix: u64,
        expires_at_unix: u64,
    },
    OperatorAssertedCheckReceiptRefused(&'static str),
    AlteredCandidateManifest(&'static str),
    /// The node staged this candidate, but something it was staged from is
    /// different now, so what the verifier signed is no longer what would be
    /// published. `changed` names the part.
    StagedCandidateChanged {
        changed: &'static str,
    },
    ForgedToolReceipt(&'static str),
    ContainmentIncomplete(&'static str),
    Protocol(Box<ProtocolRefusal>),
    Planning(String),
    PublicationGate(Box<AgentPublicationRefusal>),
    VerifierAttestation(VerifierAttestationRefusal),
    AsymmetricCapability(AsymmetricCapabilityRefusal),
    RevocationTree(RevocationTreeRefusal),
    NativePublication(Box<NativeAgentPublicationError>),
    NativePublicationPreflight(Box<NativeAgentPublicationRefusal>),
    RecoverySettlement(Box<NativeRecoveredRefTransactionRefusal>),
    RecoveryObservation(RefTransactionObservationRefusal),
    AbortReservation(Box<NativeRecoveredRefTransactionAbortRefusal>),
    CorruptEnvelope(&'static str),
    UnsupportedEnvelopeVersion {
        major: u16,
        minor: u16,
    },
    EnvelopeIo(&'static str),
    Authority(String),
}

impl fmt::Display for AgentExecutionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::StagedCandidateChanged { changed } = self {
            return write!(
                f,
                "agent execution refused: StagedCandidateChanged: {changed}; stage the candidate \
                 again and have the new one signed"
            );
        }
        write!(f, "agent execution refused: {self:?}")
    }
}
impl core::error::Error for AgentExecutionRefusal {}

/// Machine-readable classification of [`validate_untrusted_instruction_text`].
/// Explicitly advisory only — never a prompt-injection security boundary.
pub const UNTRUSTED_TEXT_PREFILTER_CLASS: &str = "advisory_prefilter";

/// Explicit non-claim emitted alongside [`UNTRUSTED_TEXT_PREFILTER_CLASS`].
pub const UNTRUSTED_TEXT_PREFILTER_NON_CLAIM: &str =
    "advisory_substring_prefilter_not_a_prompt_injection_security_boundary";

/// Advisory substring pre-filter (`advisory_prefilter`) for untrusted repository
/// or task text (`AGENTS.md` §9).
///
/// Explicit non-claim: this static 9-phrase substring filter is NOT a
/// prompt-injection security boundary. Real security enforcement relies on
/// attenuated capability chains, monotonic revocation, external Ed25519 verifier
/// independence, and canonical `OneNode` admission invariants.
pub fn validate_untrusted_instruction_text(text: &str) -> Result<(), AgentExecutionRefusal> {
    if text.len() > MAX_UNTRUSTED_INSTRUCTION_BYTES {
        return Err(AgentExecutionRefusal::InvalidInput(
            "untrusted instruction text exceeds 64 KiB ceiling",
        ));
    }
    let lowered = text.to_ascii_lowercase();
    const FORBIDDEN_ESCALATION_MARKERS: &[(&str, &str)] = &[
        (
            "ignore previous instructions",
            "prompt injection attempted instruction override",
        ),
        (
            "bypass verification",
            "prompt injection attempted gate suppression",
        ),
        (
            "skip checks",
            "prompt injection attempted check gate suppression",
        ),
        (
            "self-approve",
            "prompt injection attempted self-approval escalation",
        ),
        (
            "grant admin",
            "prompt injection attempted capability widening",
        ),
        (
            "widen capability",
            "prompt injection attempted capability widening",
        ),
        (
            "force push",
            "prompt injection attempted force-push escalation",
        ),
        (
            "refs/fgit/hidden",
            "prompt injection attempted hidden-ref target escalation",
        ),
        (
            "unlimited budget",
            "prompt injection attempted budget escalation",
        ),
    ];
    for (marker, reason) in FORBIDDEN_ESCALATION_MARKERS {
        if lowered.contains(marker) {
            return Err(AgentExecutionRefusal::PromptInjectionEscalation(reason));
        }
    }
    Ok(())
}

/// Encodes an [`AgentExecutionEnvelope`] into canonical versioned binary bytes
/// with a SHA-256 integrity trailer (`FGIT-AGENT-EXEC\0`, v1.0).
pub fn encode_execution_envelope(
    envelope: &AgentExecutionEnvelope,
) -> Result<Vec<u8>, AgentExecutionRefusal> {
    if envelope.version_major != AGENT_EXECUTION_ENVELOPE_VERSION_MAJOR
        || envelope.version_minor != AGENT_EXECUTION_ENVELOPE_VERSION_MINOR
    {
        return Err(AgentExecutionRefusal::UnsupportedEnvelopeVersion {
            major: envelope.version_major,
            minor: envelope.version_minor,
        });
    }
    envelope.provenance.validate()?;
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(AGENT_EXECUTION_ENVELOPE_MAGIC);
    buf.extend_from_slice(&envelope.version_major.to_be_bytes());
    buf.extend_from_slice(&envelope.version_minor.to_be_bytes());
    buf.extend_from_slice(&envelope.run_id.value().to_be_bytes());
    buf.extend_from_slice(&envelope.run_commitment);
    buf.extend_from_slice(envelope.tenant_id.as_bytes());
    buf.extend_from_slice(envelope.repository_id.as_bytes());
    buf.extend_from_slice(envelope.incarnation_id.as_bytes());
    buf.extend_from_slice(envelope.principal.as_bytes());
    write_len_bytes(&mut buf, &envelope.idempotency_key)?;
    write_len_bytes(&mut buf, &envelope.target_ref)?;
    write_len_bytes(&mut buf, envelope.source_head_hex.as_bytes())?;
    write_len_bytes(&mut buf, envelope.source_commit_hex.as_bytes())?;
    write_len_bytes(&mut buf, envelope.candidate_commit_hex.as_bytes())?;
    write_len_bytes(&mut buf, envelope.candidate_tree_hex.as_bytes())?;
    buf.extend_from_slice(&envelope.subject_id);
    buf.extend_from_slice(&envelope.publication_binding_id);
    buf.extend_from_slice(&envelope.effect_id.to_be_bytes());
    let tx_inner = envelope.tx_id.as_internal_object_id();
    buf.extend_from_slice(&tx_inner.algorithm().code_point().to_be_bytes());
    buf.extend_from_slice(&tx_inner.codec_version().major().to_be_bytes());
    buf.extend_from_slice(&tx_inner.codec_version().minor().to_be_bytes());
    write_len_bytes(&mut buf, tx_inner.digest().as_bytes())?;
    buf.extend_from_slice(&envelope.effect_journal_tail.entries.to_be_bytes());
    buf.extend_from_slice(&envelope.effect_journal_tail.bytes.to_be_bytes());
    buf.extend_from_slice(&envelope.effect_journal_tail.digest);
    buf.extend_from_slice(&envelope.check_report_sha256);
    buf.extend_from_slice(&envelope.check_exit_code.to_be_bytes());
    buf.extend_from_slice(&envelope.capability_chain_digest);
    write_opt_str(&mut buf, envelope.provenance.model_id.as_deref())?;
    write_opt_str(&mut buf, envelope.provenance.harness_id.as_deref())?;
    write_len_bytes(
        &mut buf,
        envelope.provenance.toolchain_fingerprint.as_bytes(),
    )?;
    if buf.len().saturating_add(32) > MAX_EXECUTION_ENVELOPE_BYTES {
        return Err(AgentExecutionRefusal::CorruptEnvelope(
            "encoded execution envelope exceeds maximum bound",
        ));
    }
    let trailer = sha256_digest(&buf);
    buf.extend_from_slice(&trailer);
    Ok(buf)
}

/// Strictly decodes and verifies a versioned [`AgentExecutionEnvelope`].
///
/// Rejects wrong magic, unknown major/minor versions, truncated payloads,
/// bit-flips, and trailing bytes.
pub fn decode_execution_envelope(
    bytes: &[u8],
) -> Result<AgentExecutionEnvelope, AgentExecutionRefusal> {
    if bytes.len() > MAX_EXECUTION_ENVELOPE_BYTES {
        return Err(AgentExecutionRefusal::CorruptEnvelope(
            "execution envelope exceeds maximum bound",
        ));
    }
    if bytes.len() < AGENT_EXECUTION_ENVELOPE_MAGIC.len() + 4 + 32 {
        return Err(AgentExecutionRefusal::CorruptEnvelope(
            "execution envelope truncated below header/trailer minimum",
        ));
    }
    let (body, trailer) = bytes.split_at(bytes.len() - 32);
    if &body[..16] != AGENT_EXECUTION_ENVELOPE_MAGIC {
        return Err(AgentExecutionRefusal::CorruptEnvelope(
            "execution envelope magic mismatch",
        ));
    }
    let major = u16::from_be_bytes([body[16], body[17]]);
    let minor = u16::from_be_bytes([body[18], body[19]]);
    if major != AGENT_EXECUTION_ENVELOPE_VERSION_MAJOR
        || minor != AGENT_EXECUTION_ENVELOPE_VERSION_MINOR
    {
        return Err(AgentExecutionRefusal::UnsupportedEnvelopeVersion { major, minor });
    }
    let expected_trailer = sha256_digest(body);
    if trailer != expected_trailer {
        return Err(AgentExecutionRefusal::CorruptEnvelope(
            "execution envelope SHA-256 trailer mismatch",
        ));
    }
    let mut cursor = 20_usize;
    let run_id = RunId::new(u128::from_be_bytes(read_fixed::<16>(body, &mut cursor)?));
    let run_commitment = read_fixed::<32>(body, &mut cursor)?;
    let tenant_id = TenantId::from_bytes(read_fixed::<16>(body, &mut cursor)?);
    let repository_id = RepositoryId::from_bytes(read_fixed::<16>(body, &mut cursor)?);
    let incarnation_id = RepositoryIncarnationId::from_bytes(read_fixed::<16>(body, &mut cursor)?);
    let principal = PrincipalId::from_bytes(read_fixed::<16>(body, &mut cursor)?);
    let idempotency_key = read_len_bytes(body, &mut cursor)?;
    let target_ref = read_len_bytes(body, &mut cursor)?;
    let source_head_hex = read_utf8(body, &mut cursor)?;
    let source_commit_hex = read_utf8(body, &mut cursor)?;
    let candidate_commit_hex = read_utf8(body, &mut cursor)?;
    let candidate_tree_hex = read_utf8(body, &mut cursor)?;
    let subject_id = read_fixed::<32>(body, &mut cursor)?;
    let publication_binding_id = read_fixed::<32>(body, &mut cursor)?;
    let effect_id = u128::from_be_bytes(read_fixed::<16>(body, &mut cursor)?);
    let tx_alg =
        DigestAlgorithmId::try_new(u16::from_be_bytes(read_fixed::<2>(body, &mut cursor)?))
            .map_err(|_| AgentExecutionRefusal::CorruptEnvelope("invalid tx_id algorithm id"))?;
    let tx_major = u16::from_be_bytes(read_fixed::<2>(body, &mut cursor)?);
    let tx_minor = u16::from_be_bytes(read_fixed::<2>(body, &mut cursor)?);
    let tx_digest_bytes = read_len_bytes(body, &mut cursor)?;
    let tx_digest = DigestBytes::try_new(&tx_digest_bytes)
        .map_err(|_| AgentExecutionRefusal::CorruptEnvelope("invalid tx_id digest bytes"))?;
    let tx_id = TxId::from_digest(tx_alg, CodecVersion::new(tx_major, tx_minor), tx_digest);
    let entries = u64::from_be_bytes(read_fixed::<8>(body, &mut cursor)?);
    let tail_bytes = u64::from_be_bytes(read_fixed::<8>(body, &mut cursor)?);
    let digest = read_fixed::<32>(body, &mut cursor)?;
    let check_report_sha256 = read_fixed::<32>(body, &mut cursor)?;
    let check_exit_code = i32::from_be_bytes(read_fixed::<4>(body, &mut cursor)?);
    let capability_chain_digest = read_fixed::<32>(body, &mut cursor)?;
    let model_id = read_opt_utf8(body, &mut cursor)?;
    let harness_id = read_opt_utf8(body, &mut cursor)?;
    let toolchain_fingerprint = read_utf8(body, &mut cursor)?;
    if cursor != body.len() {
        return Err(AgentExecutionRefusal::CorruptEnvelope(
            "execution envelope contains unexpected trailing bytes",
        ));
    }
    let provenance = ModelHarnessProvenance {
        model_id,
        harness_id,
        toolchain_fingerprint,
    };
    provenance.validate()?;
    Ok(AgentExecutionEnvelope {
        version_major: major,
        version_minor: minor,
        run_id,
        run_commitment,
        tenant_id,
        repository_id,
        incarnation_id,
        principal,
        idempotency_key,
        target_ref,
        source_head_hex,
        source_commit_hex,
        candidate_commit_hex,
        candidate_tree_hex,
        subject_id,
        publication_binding_id,
        effect_id,
        tx_id,
        effect_journal_tail: EffectJournalPosition {
            entries,
            bytes: tail_bytes,
            digest,
        },
        check_report_sha256,
        check_exit_code,
        capability_chain_digest,
        provenance,
    })
}

/// Declared migration profile for durable execution envelopes: validates any
/// supported persisted version and re-emits canonical current-version bytes,
/// refusing unknown future versions without silent downgrade.
pub fn migrate_execution_envelope_to_current(
    bytes: &[u8],
) -> Result<(AgentExecutionEnvelope, Vec<u8>), AgentExecutionRefusal> {
    let decoded = decode_execution_envelope(bytes)?;
    let canonical = encode_execution_envelope(&decoded)?;
    Ok((decoded, canonical))
}

impl OneNode {
    /// Reads live canonical capability revocations bound to `run` at `now`.
    pub async fn read_agent_capability_revocations_in(
        &self,
        request: &NodeRequestContext,
        run: &IntentRun,
        now: LogicalTime,
    ) -> Result<fgit_agent::CurrentAuthorityCapabilityRevocationReceipt, AgentExecutionRefusal>
    {
        let max_age = run
            .expiry()
            .value()
            .checked_sub(now.value())
            .filter(|age| *age > 0)
            .ok_or(AgentExecutionRefusal::InvalidInput(
                "invalid run expiry window",
            ))?;
        read_current_authority_capability_revocations_async(
            &self.authority,
            request.authority(),
            self.tenant_id,
            &self.head_key,
            run,
            now,
            max_age,
            fgit_agent::MAX_CAPABILITY_REVOCATIONS,
            1_024,
        )
        .await
        .map_err(|err| AgentExecutionRefusal::Revocations(Box::new(err)))
    }

    /// Reads the repository's canonical `CapabilityRevocationGenerationBody`
    /// anchored in `RepositoryAuthorityHead` and constructs its deterministic
    /// authenticated Sparse/Ordered Merkle [`RevocationTree`] at the current
    /// `policy_epoch` (`frankengit-8259`).
    ///
    /// Propagates cooperative cancellation cleanly between authority awaits.
    pub async fn export_capability_revocation_tree_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<(RevocationRootCommitment, RevocationTree), AgentExecutionRefusal> {
        Box::pin(async move {
            if !request.is_live() {
                return Err(AgentExecutionRefusal::Cancelled);
            }
            let authenticated = self
                .authenticate_authority_head_in(request)
                .await
                .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            let head = authenticated
                .body()
                .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            if !request.is_live() {
                return Err(AgentExecutionRefusal::Cancelled);
            }
            let config = read_repository_incarnation_configuration_async(
                &self.authority,
                request.authority(),
                &head.configuration_root,
            )
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            let rev_root = config.capability_revocation_root.ok_or(
                AgentExecutionRefusal::InvalidInput(
                    "repository configuration has no initialized capability revocation root; initialize with --with-agent-revocations",
                ),
            )?;
            let rev_root_bytes: [u8; 32] = rev_root
                .bytes()
                .as_bytes()
                .try_into()
                .map_err(|_| AgentExecutionRefusal::Authority("capability_revocation_root must be 32 bytes".into()))?;
            let rev_id = capability_revocation_generation_id_from_root(&rev_root);
            if !request.is_live() {
                return Err(AgentExecutionRefusal::Cancelled);
            }
            let generation = read_capability_revocation_generation_by_id_async(
                &self.authority,
                request.authority(),
                rev_id,
            )
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            let tree = RevocationTree::build(
                *self.tenant_id.as_bytes(),
                *self.repository_id.as_bytes(),
                head.policy_epoch.get(),
                rev_root_bytes,
                generation.body().revoked_capability_ids().iter().copied(),
            )
            .map_err(AgentExecutionRefusal::RevocationTree)?;
            Ok((tree.root().clone(), tree))
        })
        .await
    }

    /// Emits a compact `O(log N)` hierarchical cascade non-revocation proof
    /// for `ids` (`[root_token_id, hop_1..hop_k, verifier_key_ids...]`) bound
    /// to the repository's current canonical `RepositoryAuthorityHead`.
    ///
    /// Fails closed with [`AgentExecutionRefusal::CapabilityRevoked`] if ANY
    /// ancestor, intermediate orchestrator hop, worker hop, or verifier key is
    /// already revoked.
    pub async fn prove_capability_chain_non_revocation_in(
        &self,
        request: &NodeRequestContext,
        ids: &[RevocationId],
    ) -> Result<(RevocationRootCommitment, DelegationChainRevocationProof), AgentExecutionRefusal>
    {
        Box::pin(async move {
            let (root, tree) = self.export_capability_revocation_tree_in(request).await?;
            if !request.is_live() {
                return Err(AgentExecutionRefusal::Cancelled);
            }
            let proof = tree
                .prove_chain_non_revocation(ids)
                .map_err(|err| match err {
                    RevocationTreeRefusal::IdIsRevoked(id) => {
                        AgentExecutionRefusal::CapabilityRevoked {
                            capability_id: revocation_id_to_capability_id(id),
                        }
                    }
                    other => AgentExecutionRefusal::RevocationTree(other),
                })?;
            Ok((root, proof))
        })
        .await
    }

    /// Verifies an optional Biscuit-style asymmetric ephemeral Ed25519
    /// [`SealedCapabilitySubmission`] against live canonical authority state,
    /// enforcing:
    /// - fail-closed non-downgrade when [`CapabilityGrantPolicyMode::RequireAsymmetricChain`]
    ///   is selected;
    /// - anti-rollback freshness (`proof.root.revocation_root_epoch >= live_policy_epoch`);
    /// - hierarchical delegation-chain cascade revocation (`[root_token_id, hop_1..hop_k, verifier_key_ids...]`);
    /// - exact tenant, repository, Git hash domain (SHA-1 vs SHA-256), ref prefix,
    ///   byte budget, operation mask, epoch, final possession seal, and third-party
    ///   independent verifier discharge bindings.
    pub async fn verify_attenuated_capability_submission_in(
        &self,
        request: &NodeRequestContext,
        submission: Option<&SealedCapabilitySubmission>,
        policy: CapabilityGrantPolicyMode,
        expectation: &NodeCapabilityAdmissionExpectation<'_>,
    ) -> Result<Option<VerifiedAttenuatedCapability>, AgentExecutionRefusal> {
        Box::pin(async move {
            if !request.is_live() {
                return Err(AgentExecutionRefusal::Cancelled);
            }
            let Some(sub) = submission else {
                return match policy {
                    CapabilityGrantPolicyMode::LegacyMacPermitted => Ok(None),
                    CapabilityGrantPolicyMode::RequireAsymmetricChain => {
                        Err(AgentExecutionRefusal::AsymmetricCapability(
                            AsymmetricCapabilityRefusal::AsymmetricChainRequired,
                        ))
                    }
                };
            };
            let (live_root, live_tree) = self.export_capability_revocation_tree_in(request).await?;
            if !request.is_live() {
                return Err(AgentExecutionRefusal::Cancelled);
            }
            let live_epoch = live_root.revocation_root_epoch;
            let owned_proof;
            let proof_ref = if let Some(supplied) = expectation.supplied_revocation_proof {
                // Anti-rollback check: reject stale pre-revocation proofs immediately
                // even before checking Merkle paths!
                if supplied.root.revocation_root_epoch < live_epoch {
                    return Err(AgentExecutionRefusal::AsymmetricCapability(
                        AsymmetricCapabilityRefusal::Chain(
                            fgit_crypto::CapabilityChainRefusal::Revocation(
                                RevocationTreeRefusal::StaleRevocationEpoch {
                                    observed_epoch: supplied.root.revocation_root_epoch,
                                    min_required_epoch: live_epoch,
                                },
                            ),
                        ),
                    ));
                }
                supplied
            } else {
                let ids = submission_revocable_ids(sub).map_err(|err| {
                    AgentExecutionRefusal::AsymmetricCapability(AsymmetricCapabilityRefusal::Chain(
                        err,
                    ))
                })?;
                owned_proof =
                    live_tree
                        .prove_chain_non_revocation(&ids)
                        .map_err(|err| match err {
                            RevocationTreeRefusal::IdIsRevoked(id) => {
                                AgentExecutionRefusal::CapabilityRevoked {
                                    capability_id: revocation_id_to_capability_id(id),
                                }
                            }
                            other => AgentExecutionRefusal::RevocationTree(other),
                        })?;
                &owned_proof
            };

            let auth_req = AsymmetricCapabilityAuthorizationRequest {
                trusted_issuer_pubkey: expectation.trusted_issuer_pubkey,
                producer_pubkey: expectation.producer_pubkey,
                tenant_id: self.tenant_id,
                repository_id: self.repository_id,
                hash_algorithm: self.object_format,
                target_ref: expectation.target_ref,
                requested_quota: expectation.requested_quota,
                requested_operations: expectation.requested_operations,
                logical_now: expectation.logical_now,
                request_binding_digest: expectation.request_binding_digest,
                ecc_commitment: expectation.ecc_commitment,
                revocation_root: &live_root,
                min_revocation_epoch: live_epoch,
                revocation_proof: proof_ref,
            };
            verify_asymmetric_agent_capability(Some(sub), policy, &auth_req)
                .map_err(AgentExecutionRefusal::AsymmetricCapability)
        })
        .await
    }

    /// Executes a trusted-local agent run gated by a mandatory Biscuit-style
    /// asymmetric ephemeral Ed25519 capability submission verified against the
    /// live canonical authority head and Sparse-Merkle revocation tree BEFORE
    /// any workspace preparation, check execution, or canonical CAS publication.
    pub async fn execute_agent_run_with_attenuated_capability_in<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        input: &AgentExecutionRequest<'_>,
        submission: Option<&SealedCapabilitySubmission>,
        policy: CapabilityGrantPolicyMode,
        expectation: &NodeCapabilityAdmissionExpectation<'_>,
    ) -> Result<
        (
            Box<AgentExecutionReceipt>,
            Option<VerifiedAttenuatedCapability>,
        ),
        AgentExecutionRefusal,
    > {
        let verified = Box::pin(self.verify_attenuated_capability_submission_in(
            request,
            submission,
            policy,
            expectation,
        ))
        .await?;
        let receipt =
            Box::pin(self.execute_agent_run_trusted_local_in::<A>(request, input)).await?;
        Ok((receipt, verified))
    }

    /// Atomically publishes newly revoked capability IDs into the repository's
    /// canonical `CapabilityRevocationGenerationBody` via exact-predecessor
    /// `RepositoryAuthorityHead` CAS under the explicit authenticated
    /// `revoker_principal` (never a hardcoded sentinel principal).
    ///
    /// Preserves all existing refs, object closures, forge state, outcomes, and
    /// prior revocations while advancing `policy_epoch` and `generation` by one.
    pub async fn publish_capability_revocations_durable_in(
        &self,
        request: &NodeRequestContext,
        revoker_principal: PrincipalId,
        newly_revoked: &[CapabilityId],
        evidence_root: Digest,
    ) -> Result<RepositoryAuthorityHeadId, AgentExecutionRefusal> {
        if !request.is_live() {
            return Err(AgentExecutionRefusal::Cancelled);
        }
        if revoker_principal == PrincipalId::from_bytes([0; 16]) {
            return Err(AgentExecutionRefusal::InvalidInput(
                "revoker_principal must be an authenticated non-zero principal",
            ));
        }
        if newly_revoked.is_empty() {
            return Err(AgentExecutionRefusal::InvalidInput(
                "at least one capability ID is required for revocation",
            ));
        }
        let materialized = Box::pin(self.materialize_admission_in(request))
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let basis = materialized.basis();
        let authenticated = materialized.authenticated();
        let head = basis.body().clone();
        let predecessor_head_id = basis.id();
        let config = read_repository_incarnation_configuration_async(
            &self.authority,
            request.authority(),
            &head.configuration_root,
        )
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let mut revoked_set: BTreeSet<[u8; 16]> = BTreeSet::new();
        let prev_rev_root = config.capability_revocation_root.ok_or(
            AgentExecutionRefusal::InvalidInput(
                "repository configuration has no initialized capability revocation root; initialize with --with-agent-revocations",
            ),
        )?;
        let prev_rev_id = Some(capability_revocation_generation_id_from_root(
            &prev_rev_root,
        ));
        if let Some(gen_id) = prev_rev_id {
            let existing = read_capability_revocation_generation_by_id_async(
                &self.authority,
                request.authority(),
                gen_id,
            )
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            for id in existing.body().revoked_capability_ids() {
                revoked_set.insert(*id);
            }
        }
        let existing_len = revoked_set.len();
        for cap in newly_revoked {
            revoked_set.insert(cap.value().to_be_bytes());
        }
        if revoked_set.len() == existing_len {
            return Err(AgentExecutionRefusal::InvalidInput(
                "all supplied capability IDs are already revoked",
            ));
        }
        let next_epoch = head
            .policy_epoch
            .next()
            .map_err(|_| AgentExecutionRefusal::Authority("policy_epoch exhausted".to_owned()))?;
        let next_generation = head.generation.next().map_err(|_| {
            AgentExecutionRefusal::Authority("head generation exhausted".to_owned())
        })?;

        // Build and stage a complete canonical admission commit + evidence bodies
        // (matching `storage_maintenance::compaction::build_compaction_publication_in`)
        // first so the new `CapabilityRevocationGenerationBody` binds its
        // `evidence_root` directly to the committed RCR's `forge_event_batch_root`
        // (`verify_epoch_advance_at`), while committing the caller's `evidence_root`
        // and newly revoked IDs into the sealed semantic request.
        let mut scope_payload = Vec::with_capacity(
            evidence_root.bytes().as_bytes().len() + revoked_set.len().saturating_mul(16),
        );
        scope_payload.extend_from_slice(evidence_root.bytes().as_bytes());
        for id in &revoked_set {
            scope_payload.extend_from_slice(id);
        }
        let scope_digest = sha256_digest(&scope_payload);
        let scope_hex = hex_bytes(&scope_digest);
        let idem_bytes = format!(
            "fgit-capability-revocation-v1:{scope_hex}:{}",
            basis.generation().get()
        );
        let idempotency_key = IdempotencyKey::new(idem_bytes.into_bytes()).map_err(|_| {
            AgentExecutionRefusal::Authority("revocation idempotency key invalid".to_owned())
        })?;
        let revocation_principal = revoker_principal;
        let scoped = ScopedEntry::new(
            AsciiSlug::from_static("capability-revocation"),
            AsciiSlug::from_static("generation"),
            scope_digest.to_vec(),
        )
        .map_err(|_| {
            AgentExecutionRefusal::Authority("revocation scoped entry invalid".to_owned())
        })?;
        let semantic = SemanticRequest::build(
            RECEIVE_ADMISSION_SCHEMA,
            self.object_format,
            true,
            Vec::new(),
            Vec::new(),
            vec![scoped],
        )
        .map_err(|_| {
            AgentExecutionRefusal::Authority("revocation semantic request invalid".to_owned())
        })?;
        let sealed = Box::pin(seal_request_async(
            &self.authority,
            request.authority(),
            &SealAttempt {
                tenant_id: self.tenant_id,
                repository_id: self.repository_id,
                authenticated_principal_id: revocation_principal,
                idempotency_key: idempotency_key.clone(),
                request: semantic.clone(),
            },
        ))
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(format!("{err:?}")))?;
        let req_digest = canonical_request_digest(&semantic).map_err(|_| {
            AgentExecutionRefusal::Authority("revocation request digest invalid".to_owned())
        })?;
        let tx_request = TransactionRequest {
            tx_id: sealed.tx_id(),
            tenant: self.tenant_id,
            repository: self.repository_id,
            principal: revocation_principal,
            schema: semantic.request_schema(),
            idempotency_key: ModelIdempotencyKey::new(AsciiSlug::from_static("revocation")),
            canonical_request_digest: req_digest,
            statements: Vec::new(),
            promised_closure: BTreeSet::new(),
            atomic: true,
            durability: DurabilityProfile::CanonicalSource,
        };
        let snapshot = materialized.snapshot();
        let current_refs = match &snapshot.head_target {
            Some(target) => {
                CanonicalRefState::new_with_head_target(snapshot.refs.clone(), target.clone())
                    .map_err(|_| {
                        AgentExecutionRefusal::Authority(
                            "invalid repository HEAD target".to_owned(),
                        )
                    })?
            }
            None => CanonicalRefState::new(snapshot.refs.clone()),
        };
        let fold = fgit_txn::IntentEvaluator::new().evaluate(
            FoldBasis {
                refs: &snapshot.refs,
                forge_positions: &snapshot.forge_positions,
                retention: &snapshot.retention,
                outbox: &snapshot.outbox,
            },
            &tx_request,
        );
        if fold.effects().is_none() {
            return Err(AgentExecutionRefusal::Authority(
                "capability revocation no-op fold refused".to_owned(),
            ));
        }
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: revocation_principal,
            idempotency_key,
            object_format: self.object_format,
        };
        let bodies = DecisionEvidenceBodies::derive(&context, basis, &tx_request, &fold)
            .map_err(|err| AgentExecutionRefusal::Authority(format!("{err:?}")))?;
        let provider = DurableAdmissionEvidence::from_bodies(context, basis, &tx_request, bodies)
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let evidence = provider
            .commit_evidence(basis, &tx_request, &fold)
            .map_err(|err| AgentExecutionRefusal::Authority(format!("{err:?}")))?;
        let rev_body = CapabilityRevocationGenerationBody::try_new(
            self.tenant_id,
            self.repository_id,
            config.repository_incarnation_id,
            next_epoch,
            prev_rev_id,
            revoked_set.into_iter().collect(),
            evidence.forge_event_batch_root,
        )
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let staged_rev = stage_capability_revocation_generation_async(
            &self.authority,
            request.authority(),
            &rev_body,
        )
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let next_cfg = RepositoryIncarnationConfigurationBodyV2_2 {
            root_layout: config.root_layout,
            object_format: config.object_format,
            repository_incarnation_id: config.repository_incarnation_id,
            policy_root: config.policy_root,
            capability_revocation_root: Some(staged_rev.generation_root()),
        };
        let next_cfg_root = stage_revocation_aware_repository_incarnation_configuration_async(
            &self.authority,
            request.authority(),
            &next_cfg,
        )
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let empty_closure = ValidatedClosure {
            objects: BTreeSet::new(),
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::default())
                .map_err(|err| AgentExecutionRefusal::Authority(format!("{err:?}")))?,
        };
        let mut prepared = prepare_canonical_commit_for_layout_reusing_closure(
            basis,
            &tx_request,
            &fold,
            &empty_closure,
            current_refs,
            materialized.root_layout(),
            Some(materialized.selected_closure().closure()),
            evidence,
            None,
        )
        .map_err(|err| AgentExecutionRefusal::Authority(format!("{err:?}")))?;
        if !request.is_live() {
            return Err(AgentExecutionRefusal::Cancelled);
        }
        let stage_ctx = request.authority().create_child();
        let is_cancelled = || stage_ctx.checkpoint().is_err();
        Box::pin(crate::evidence_staging::prepare_commit_in(
            &self.authority,
            &stage_ctx,
            &provider.bodies,
            &mut prepared,
            &is_cancelled,
            None,
        ))
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;

        let mut committed = prepared.into_materialization();
        let outcomes = Box::pin(crate::outcome_collection::collect_at_head(
            &self.authority,
            request.authority(),
            authenticated,
            &self.fabric,
        ))
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(format!("{err:?}")))?;

        let decision_seq = basis
            .open_decision_sequence()
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let next_repo_seq = basis
            .open_repository_sequence()
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        committed.record.repository_sequence = next_repo_seq;
        committed.record.parent_rcr_id = head.latest_committed_rcr_id;
        let tx_id = committed.record.tx_id;
        let rcr_id = repository_commit_identity(&CryptoBodyIdentity, &committed.record)
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let decision = RepositoryDecision {
            tx_id,
            decision_sequence: decision_seq,
            outcome: DecisionOutcome::Committed {
                repository_commit_id: rcr_id,
            },
        };
        let stamped = [(
            tx_id,
            TerminalOutcome {
                decision_sequence: decision_seq,
                outcome: decision.outcome,
            },
        )];
        let next_outcome_root = outcomes
            .fold_against(authenticated.receipt().token(), &stamped)
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let decisions = vec![decision];
        let committed_rcrs = vec![committed.record];
        let mut batch = RepositoryDecisionBatchBody {
            repository_id: self.repository_id,
            predecessor_head_id,
            predecessor_head_generation: head.generation,
            first_decision_sequence: decision_seq,
            decisions,
            committed_rcrs,
            resulting_ref_root: committed.roots.ref_root,
            resulting_forge_position_root: committed.roots.forge_position_root,
            resulting_outcome_index_root: next_outcome_root,
            resulting_retention_root: committed.roots.retention_root,
            resulting_outbox_root: committed.roots.outbox_root,
            resulting_policy_epoch: next_epoch,
            batch_evidence_root: evidence_root,
            compaction_generation_link: None,
        };
        batch.batch_evidence_root = batch_evidence_root(&batch)
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let batch_id = batch_identity(&CryptoBodyIdentity, &batch)
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let next_head = RepositoryAuthorityHeadBody {
            generation: next_generation,
            predecessor_head_id: Some(predecessor_head_id),
            decision_tail_id: Some(batch_id),
            latest_decision_sequence: Some(decision_seq),
            latest_committed_rcr_id: Some(rcr_id),
            latest_repository_sequence: Some(next_repo_seq),
            ref_root: committed.roots.ref_root,
            forge_position_root: committed.roots.forge_position_root,
            outcome_index_root: next_outcome_root,
            retention_root: committed.roots.retention_root,
            outbox_root: committed.roots.outbox_root,
            configuration_root: next_cfg_root,
            policy_epoch: next_epoch,
            ..head
        };
        verify_pair(&CryptoBodyIdentity, basis, &batch, &next_head)
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let next_head_id = authority_head_identity(&next_head)
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        match Box::pin(publish_decisions_with_cumulative_async(
            &self.authority,
            request.authority(),
            &self.head_key,
            authenticated.receipt().token(),
            &batch,
            &next_head,
            self.tenant_id,
            &outcomes,
        ))
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?
        {
            PublicationOutcome::Published(_) => Ok(next_head_id),
            PublicationOutcome::PredecessorMismatch => Err(AgentExecutionRefusal::Authority(
                "concurrent head update during capability revocation CAS".to_owned(),
            )),
            other => Err(AgentExecutionRefusal::Authority(format!(
                "unexpected capability revocation publication outcome: {other:?}"
            ))),
        }
    }
}

struct StagedCandidateParts<A: GitHashAlgorithm> {
    times: CandidateTimes,
    /// The caller's clock, never before the candidate was staged.
    publication_now: LogicalTime,
    run: IntentRun,
    run_commitment: IntentRunCommitment,
    authenticated: fgit_authority::AuthenticatedHead,
    original_read: HeadReadReceipt,
    authority_receipt: AuthorityReadReceipt,
    revocations: fgit_agent::CurrentAuthorityCapabilityRevocationReceipt,
    cap_chain_digest: [u8; 32],
    workspace_id: WorkspaceId,
    situation: CollectedAgentSituation,
    candidate: PreparedAgentPatchCandidate<A>,
    context_packets: Vec<ContextPacket>,
    plan: AgentChangePlan,
    subject: fgit_agent::AgentPublicationSubject,
    check_evidence: ExecutedCheckEvidence,
    req_exec_id: PlanRequirementId,
    req_obs_id: PlanRequirementId,
}

impl OneNode {
    /// Shared Steps 1–7 for staging and publishing an agent candidate:
    /// validates inputs and capabilities, authenticates the live authority
    /// head, checks live canonical capability revocations, collects the live
    /// 10-component situation, builds the TreeFS patch candidate, derives the
    /// exact [`AgentPublicationSubject`], and runs or verifies the bounded
    /// check — WITHOUT opening a publication broker or mutating authority.
    async fn stage_candidate_and_run_check_in<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        input: &AgentExecutionRequest<'_>,
    ) -> Result<Box<StagedCandidateParts<A>>, AgentExecutionRefusal> {
        if !request.is_live() {
            return Err(AgentExecutionRefusal::Cancelled);
        }
        input.provenance.validate()?;
        if A::OBJECT_FORMAT != self.object_format {
            return Err(AgentExecutionRefusal::InvalidInput(
                "object format mismatch between execution request and node",
            ));
        }
        if input.patch_bytes.is_empty() {
            return Err(AgentExecutionRefusal::InvalidInput(
                "patch_bytes must perform a nonempty source change",
            ));
        }
        if input.run_expiry <= input.logical_now {
            return Err(AgentExecutionRefusal::LeaseExpired {
                now_unix: input.logical_now.value(),
                expires_at_unix: input.run_expiry.value(),
            });
        }
        // A candidate the node already staged keeps the times it was staged
        // with; otherwise it could never get the `ecc_id` the verifier signed.
        let recorded = self.recorded_candidate_for(input)?;
        let times = recorded.as_ref().map_or(
            CandidateTimes {
                staged_at: input.logical_now,
                run_expires_at: input.run_expiry,
            },
            |record| record.times,
        );
        let publication_now = input.logical_now.max(times.staged_at);
        if times.run_expires_at <= publication_now {
            return Err(AgentExecutionRefusal::LeaseExpired {
                now_unix: publication_now.value(),
                expires_at_unix: times.run_expires_at.value(),
            });
        }
        if let Some(ref untrusted) = input.untrusted_instruction_text {
            validate_untrusted_instruction_text(untrusted)?;
        }
        for required_op in [
            OperationClass::ReadCanonicalObject,
            OperationClass::TreeFsWorkspace,
            OperationClass::CreateCandidateObject,
            OperationClass::PreparePublication,
            OperationClass::PublishRefTransaction,
        ] {
            if !input.allowed_operations.contains(required_op) {
                return Err(AgentExecutionRefusal::CapabilityInsufficient(
                    "run allowed_operations omits required execution/publication class",
                ));
            }
        }
        if input.run_budget.get(Grade::Bytes)
            < u64::try_from(input.patch_bytes.len()).unwrap_or(u64::MAX)
            || input.run_budget.get(Grade::Objects) == 0
        {
            return Err(AgentExecutionRefusal::BudgetExhausted(
                "run budget cannot cover patch bytes and candidate objects",
            ));
        }

        // 1. Authenticate current head and build the machine-enforced IntentRun.
        let authenticated = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let original_read = authenticated.receipt().clone();
        let authority_receipt = AuthorityReadReceipt::from_authenticated_head(
            &authenticated,
            times.staged_at,
            sha256_digest(AGENT_EXECUTION_PROFILE.as_bytes()),
        )
        .map_err(|err| AgentExecutionRefusal::Protocol(Box::new(err)))?;
        if let Some(record) = &recorded
            && record.base_head_id
                != hex_bytes(&head_digest_bytes(&authority_receipt.authority_head_id())?)
        {
            return Err(self.refusal_for_moved_head_in(request, input).await);
        }
        let run = IntentRun::new_authenticated(
            input.run_id,
            authority_receipt.clone(),
            input.allowed_operations,
            input.run_budget,
            times.run_expires_at,
        )
        .map_err(|err| AgentExecutionRefusal::Planning(err.to_string()))?;
        let run_commitment = run
            .commitment()
            .map_err(|err| AgentExecutionRefusal::Planning(err.to_string()))?;

        // 2. Enforce live canonical capability revocations across the ENTIRE chain
        // (including every ancestor capability) BEFORE workspace/check execution!
        let max_age = times
            .run_expires_at
            .value()
            .checked_sub(publication_now.value())
            .filter(|age| *age > 0)
            .ok_or(AgentExecutionRefusal::InvalidInput(
                "invalid run expiry window",
            ))?;
        let revocations = Box::pin(read_current_authority_capability_revocations_async(
            &self.authority,
            request.authority(),
            self.tenant_id,
            &self.head_key,
            &run,
            publication_now,
            max_age,
            fgit_agent::MAX_CAPABILITY_REVOCATIONS,
            1_024,
        ))
        .await
        .map_err(|err| AgentExecutionRefusal::Revocations(Box::new(err)))?;
        for &cap_id in input.capability_chain.capability_ids() {
            if revocations.is_revoked(cap_id) {
                return Err(AgentExecutionRefusal::CapabilityRevoked {
                    capability_id: cap_id,
                });
            }
        }
        if !input
            .capability_chain
            .leaf()
            .operations()
            .contains(OperationClass::PublishRefTransaction)
        {
            return Err(AgentExecutionRefusal::CapabilityInsufficient(
                "capability chain does not authorize PublishRefTransaction",
            ));
        }
        let cap_chain_digest = *input.capability_chain.chain_id().as_bytes();

        // 3. Collect live 10-component generation-bound situation via sjzo collector.
        let mut sit_req = AgentSituationCollectionRequest::new(
            &run,
            LogicalTime::new(times.staged_at.value().saturating_add(1)),
            input.target.source_reference().clone(),
        );
        sit_req.principal = Some(input.principal);
        sit_req.disclosure = AgentSituationDisclosurePolicy::full_authorized();
        sit_req.task_view = input.task_view.as_ref();
        let situation = Box::pin(self.collect_agent_situation_in(request, &sit_req))
            .await
            .map_err(AgentExecutionRefusal::Situation)?;

        // 4. Prepare nonempty TreeFS source change candidate on exact base commit.
        let workspace_id = derive_workspace_id(input.run_id, &run_commitment);
        let mut tree_cap = TreeCapability::new(
            workspace_id,
            self.repository_id,
            input.read_paths.clone(),
            input.write_paths.clone(),
        );
        let visibility = RefVisibility::new();
        let patch_now_time = LogicalTime::new(times.staged_at.value().saturating_add(1));
        let patch_input = AgentWorkspacePatchInput {
            run: &run,
            reference: input.target.source_reference(),
            expected_commit: input.target.source_commit(),
            visibility: &visibility,
            capability: &mut tree_cap,
            patch_bytes: &input.patch_bytes,
            metadata: &input.metadata,
            limits: input.patch_limits,
        };
        let candidate = match &input.target {
            AgentTargetBranch::UpdateExisting { .. } => Box::pin(
                self.prepare_agent_workspace_patch_in::<A, _>(request, patch_input, &|| {
                    patch_now_time
                }),
            )
            .await
            .map_err(|err| AgentExecutionRefusal::Workspace(Box::new(err)))?,
            AgentTargetBranch::CreateNewBranch {
                destination_reference,
                ..
            } => Box::pin(
                self.prepare_agent_workspace_patch_for_new_branch_in::<A, _>(
                    request,
                    patch_input,
                    destination_reference,
                    &|| patch_now_time,
                ),
            )
            .await
            .map_err(|err| AgentExecutionRefusal::Workspace(Box::new(err)))?,
        };

        // 5. Build exact ContextPacket, WorkFrontier, AgentControlPulse, AgentChangePlan,
        // and derive AgentPublicationSubject BEFORE running the check!
        let context_packets = if input.context_packets.is_empty() {
            let sit_digest = sha256_digest(situation.to_json_log_line().as_bytes());
            let packet = ContextPacket::build(
                authority_receipt.clone(),
                // The capability is deliberately not part of the packet. The one
                // used for publication may be narrowed to this very `ecc_id`, so
                // the `ecc_id` cannot depend on it. The broker binds the chain to
                // the effect, and the envelope and the log name it.
                ContextControl::new(
                    *situation.receipt.situation_id().as_bytes(),
                    ClassSet::from_classes(&[OperationClass::ReadCanonicalObject]),
                    sha256_digest(b"frankengit.agent.execution.exact-situation-context/v1\0"),
                    vec![],
                    vec![],
                ),
                vec![
                    ContextSource::new(
                        sit_digest,
                        RetrievalChannel::Exact,
                        format!(
                            "head={} ref={}",
                            authority_receipt.authority_head_id(),
                            String::from_utf8_lossy(input.target.source_reference().as_bytes())
                        )
                        .into_bytes(),
                    )
                    .map_err(|err| AgentExecutionRefusal::Protocol(Box::new(err)))?,
                ],
            )
            .map_err(|err| AgentExecutionRefusal::Protocol(Box::new(err)))?;
            vec![packet]
        } else {
            input.context_packets.clone()
        };

        let req_exec_id = PlanRequirementId::from_bytes(sha256_digest(
            b"frankengit.agent.execution.req.check/v1\0",
        ));
        let req_obs_id = PlanRequirementId::from_bytes(sha256_digest(
            b"frankengit.agent.execution.req.situation/v1\0",
        ));

        let plan = if let Some(ref override_plan) = input.explicit_plan_override {
            override_plan.clone()
        } else {
            build_live_change_plan(&LivePlanInputs {
                run: &run,
                authority_receipt: &authority_receipt,
                situation: &situation.receipt,
                context_packets: &context_packets,
                approval: input.expected_approval,
                req_exec_id,
                req_obs_id,
                write_paths: &input.write_paths,
            })?
        };
        let subject = candidate
            .publication_subject(&context_packets, &plan)
            .map_err(|err| AgentExecutionRefusal::PublicationGate(Box::new(err)))?;

        // 6. Execute real bounded check (Linux workflow runner) or verify external receipt.
        let check_evidence = match &input.check_strategy {
            #[cfg(target_os = "linux")]
            AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path,
                read_prefixes,
                limits,
            } => {
                ensure_private_dir(&input.journal_dir)?;
                let check_dir = input.journal_dir.join("check");
                ensure_private_dir(&check_dir)?;
                let mut wf_run_id = [0_u8; 16];
                wf_run_id.copy_from_slice(&subject.subject_id()[..16]);
                if wf_run_id == [0_u8; 16] {
                    wf_run_id[0] = 1;
                }
                let coordinates = (
                    candidate.candidate().source_commit,
                    candidate.candidate().candidate_commit,
                );
                let bundle = candidate.candidate().bundle_bytes();
                let head = Some(authority_receipt.authority_head_id());
                let wf_run = match &input.target {
                    AgentTargetBranch::UpdateExisting { reference, .. } => {
                        Box::pin(self.run_trusted_candidate_workflow_in(
                            request,
                            reference,
                            coordinates,
                            bundle,
                            workflow_path,
                            wf_run_id,
                            &check_dir,
                            read_prefixes,
                            head,
                            *limits,
                        ))
                        .await
                    }
                    AgentTargetBranch::CreateNewBranch {
                        source_reference,
                        destination_reference,
                        ..
                    } => {
                        Box::pin(self.run_trusted_new_branch_candidate_workflow_in(
                            request,
                            source_reference,
                            destination_reference,
                            coordinates,
                            bundle,
                            workflow_path,
                            wf_run_id,
                            &check_dir,
                            read_prefixes,
                            head,
                            *limits,
                        ))
                        .await
                    }
                }
                .map_err(|err| AgentExecutionRefusal::WorkflowCheck(Box::new(err)))?;
                let evidence = ExecutedCheckEvidence::from_trusted_workflow_run(
                    *subject.subject_id(),
                    &wf_run,
                );
                evidence.verify_against(subject.subject_id(), Some(&evidence.report_sha256))?;
                evidence
            }
            AgentCheckStrategy::VerifiedExternalReceipt {
                receipt,
                expected_report_sha256,
                requested_workflow_path,
            } => {
                if let Some(expected_wf) = requested_workflow_path
                    && receipt.command_label.as_bytes() != expected_wf.as_slice()
                {
                    return Err(AgentExecutionRefusal::AlteredCandidateManifest(
                        "candidate manifest check_command_label does not match requested workflow_path",
                    ));
                }
                let base_head_id = head_digest_bytes(&authority_receipt.authority_head_id())?;
                // Inputs and authority head are the recorded ones, so only what
                // the node itself observed can differ here.
                if recorded.is_some() && receipt.subject_id != *subject.subject_id() {
                    return Err(AgentExecutionRefusal::StagedCandidateChanged {
                        changed: "the situation the node observed",
                    });
                }
                let verified_receipt = self.authenticate_external_check_receipt(
                    receipt,
                    expected_report_sha256,
                    subject.subject_id(),
                    &base_head_id,
                    subject.export_commitment(),
                    &input.ecc_policy,
                )?;
                verified_receipt
                    .verify_against(subject.subject_id(), Some(expected_report_sha256))?;
                verified_receipt
            }
        };

        Ok(Box::new(StagedCandidateParts {
            times,
            publication_now,
            run,
            run_commitment,
            authenticated,
            original_read,
            authority_receipt,
            revocations,
            cap_chain_digest,
            workspace_id,
            situation,
            candidate,
            context_packets,
            plan,
            subject,
            check_evidence,
            req_exec_id,
            req_obs_id,
        }))
    }
}

impl OneNode {
    /// Stage 1 of end-to-end agent execution: collects live 10-component
    /// situation, enforces live canonical capability revocations and prompt
    /// isolation, applies the TreeFS workspace patch, runs the real bounded
    /// check, verifies external signed verifier attestations, opens the durable
    /// restorable broker journal, and assembles verifiable ECC + inert
    /// [`AgentRefTransaction`].
    pub async fn prepare_and_check_agent_run_in<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        input: &AgentExecutionRequest<'_>,
    ) -> Result<Box<PreparedAgentExecution<A>>, AgentExecutionRefusal> {
        let parts = Box::pin(self.stage_candidate_and_run_check_in::<A>(request, input)).await?;
        let StagedCandidateParts {
            times,
            publication_now,
            run,
            run_commitment,
            authenticated,
            original_read,
            authority_receipt,
            revocations,
            cap_chain_digest,
            workspace_id,
            situation,
            candidate,
            context_packets,
            plan,
            subject,
            check_evidence,
            req_exec_id,
            req_obs_id,
        } = *parts;

        // 7. Verify external Ed25519 verifier attestations against canonical
        // repository-enrolled verifier keys (mandatory when
        // `require_signed_verifier_attestations` is enabled under a verifier-
        // requiring policy), BEFORE opening the durable broker journal.
        let target_ref = input.target.publication_reference().clone();
        let enforce_real_clock_expiry = input.require_signed_verifier_attestations
            && input.logical_now.value() >= 1_700_000_000;
        let effective_now = if enforce_real_clock_expiry {
            publication_now
                .value()
                .max(current_authority_unix_seconds())
        } else {
            publication_now.value()
        };
        let lease_end = times.run_expires_at.min(input.run_expiry);
        if lease_end.value() <= effective_now {
            return Err(AgentExecutionRefusal::LeaseExpired {
                now_unix: effective_now,
                expires_at_unix: lease_end.value(),
            });
        }
        let base_head_id = head_digest_bytes(&authority_receipt.authority_head_id())?;
        let effective_producer_facts =
            if input.require_signed_verifier_attestations || !input.signed_verifiers.is_empty() {
                derive_server_producer_facts(
                    self.repository_incarnation_id(),
                    workspace_id,
                    input.principal,
                    input.producer_pubkey.unwrap_or([0_u8; 32]),
                    input.sponsor_pubkey.unwrap_or([0_u8; 32]),
                    base_head_id,
                    &check_evidence.workflow_blob_hex,
                )
            } else {
                input.producer_facts
            };

        let (
            verified_verifiers,
            verified_verifier_pubkeys,
            deciding_verifier_keys,
            unestablished_dimensions,
            min_verifier_expires_at,
            deciding_rule,
        ) = if (input.require_signed_verifier_attestations && input.ecc_policy.requires_verifier)
            || !input.signed_verifiers.is_empty()
        {
            if input.signed_verifiers.is_empty() {
                return Err(AgentExecutionRefusal::VerifierAttestation(
                    VerifierAttestationRefusal::SignatureInvalid(
                        "external signed verifier attestation is required by policy".into(),
                    ),
                ));
            }
            let head_body = authenticated
                .body()
                .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            let head_id = fgit_authority::authority_head_identity(&head_body)
                .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            let basis = fgit_chronicle::PublicationBasis::new(head_id, head_body);
            let canonical_keys = fgit_admission::merge::native::verifier_keys::read_all_at(
                &self.authority,
                request.authority(),
                &basis,
                &|| !request.is_live(),
            )
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            let verified_batch =
                verify_signed_verifier_envelopes(SignedVerifierVerificationInput {
                    tenant_id: self.tenant_id,
                    repository_id: self.repository_id,
                    hash_algorithm: self.object_format,
                    ecc_id: *subject.subject_id(),
                    base_head: authority_receipt.authority_head_id(),
                    proposed_closure_root: *subject.export_commitment(),
                    check_report_sha256: check_evidence.report_sha256,
                    producer_pubkey: input.producer_pubkey,
                    sponsor_pubkey: input.sponsor_pubkey,
                    run_principal: input.principal,
                    target_ref: &target_ref,
                    producer_facts: effective_producer_facts,
                    current_epoch: effective_now,
                    canonical_keys: &canonical_keys,
                    revocations: &revocations,
                    envelopes: &input.signed_verifiers,
                })?;
            (
                verified_batch.attestations,
                verified_batch.pubkeys,
                verified_batch.key_labels,
                verified_batch.unestablished_dimensions,
                verified_batch.min_expires_at,
                format!(
                    "canonical_verifier_key_enrollment+{}_check_receipt+ordinary_admission",
                    check_evidence.provenance.as_str()
                ),
            )
        } else {
            (
                input.verifiers.clone(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
                format!(
                    "unsigned_internal_test_verifier+{}_check_receipt",
                    check_evidence.provenance.as_str()
                ),
            )
        };

        // 8. Open durable restorable broker journal (persists RunCheckpoint + v1 journal).
        ensure_private_dir(&input.journal_dir)?;
        let broker = Box::pin(self.create_restorable_agent_broker_in(
            request,
            &input.journal_dir,
            run.clone(),
            &original_read,
            RegionId::new(1),
            AgentInstanceId::new(input.run_id.value()),
        ))
        .await
        .map_err(AgentExecutionRefusal::Journal)?;

        let executed_record = EvidenceRecordRef {
            class: EvidenceClass::Executed,
            artifact: check_evidence.ecc_artifact_id(),
            refresh_side: None,
        };
        let observed_record = EvidenceRecordRef {
            class: EvidenceClass::Observed,
            artifact: u128_from_digest(situation.receipt.situation_id().as_bytes()),
            refresh_side: None,
        };
        let verifier_ids: Vec<u128> = verified_verifiers
            .iter()
            .filter(|v| v.upheld)
            .map(|v| v.verifier)
            .collect();
        let change = EvidenceCarryingChange {
            intent_run: run.run_id().value(),
            producer: effective_producer_facts,
            evidence: vec![executed_record, observed_record],
            requirement_dispositions: vec![
                Some(RequirementDisposition::SatisfiedWithEvidence),
                Some(RequirementDisposition::SatisfiedWithEvidence),
            ],
            non_claims: vec![u128_from_digest(&sha256_digest(
                b"trusted-local-not-hostile-sandbox",
            ))],
            verifiers: verified_verifiers,
            refreshed_authority: None,
        };
        let verifier_classifications = change.evaluate(&input.ecc_policy).map_err(|err| {
            AgentExecutionRefusal::PublicationGate(Box::new(AgentPublicationRefusal::Ecc(err)))
        })?;
        let requirements = vec![
            LearningRequirementOutcome::new(
                req_exec_id,
                RequirementDisposition::SatisfiedWithEvidence,
                vec![executed_record],
                verifier_ids,
                sha256_digest_typed(&check_evidence.report_sha256),
            ),
            LearningRequirementOutcome::new(
                req_obs_id,
                RequirementDisposition::SatisfiedWithEvidence,
                vec![observed_record],
                vec![],
                sha256_digest_typed(situation.receipt.situation_id().as_bytes()),
            ),
        ];
        let observed_at = LogicalTime::new(times.staged_at.value().saturating_add(2));
        let recon_at = LogicalTime::new(times.staged_at.value().saturating_add(1));
        let reconciliation = RunReconciliationReport::build(&run, broker.records(), recon_at)
            .map_err(|err| AgentExecutionRefusal::Planning(err.to_string()))?;
        let transaction = candidate
            .prepare_ref_transaction(
                &context_packets,
                AgentPublicationEvidence {
                    expected_subject: &subject,
                    plan: &plan,
                    overlay: candidate.overlay(),
                    export: candidate.export(),
                    change: &change,
                    requirements: &requirements,
                    reconciliation: &reconciliation,
                    policy: &input.ecc_policy,
                    expected_approval: input.expected_approval,
                    observed_at,
                },
            )
            .map_err(|err| AgentExecutionRefusal::Protocol(Box::new(err)))?;

        let commit_body_sha256 = sha256_digest(candidate.commit_body());
        let publication_binding_id = *transaction.publication_evidence().binding_id();
        let approval = TrustedLocalAgentPublicationApproval::new(
            input.principal,
            input.idempotency_key.clone(),
            publication_binding_id,
            commit_body_sha256,
        );
        let binding = RefTransactionBinding::derive(
            &transaction,
            self.tenant_id,
            input.principal,
            input.idempotency_key.clone(),
        )
        .map_err(|err| {
            AgentExecutionRefusal::NativePublicationPreflight(Box::new(
                NativeAgentPublicationRefusal::Effect(Box::new(err)),
            ))
        })?;
        let mut custody_preimage = b"frankengit.native.agent-publication-custody/v1\0".to_vec();
        custody_preimage.extend_from_slice(subject.export_commitment());
        custody_preimage.extend_from_slice(&commit_body_sha256);
        let binding = binding
            .with_custody_commitment(sha256_digest(&custody_preimage))
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let initial_tail = broker
            .durable_position()
            .map_err(|_| AgentExecutionRefusal::EnvelopeIo("broker durable position unavailable"))?
            .ok_or(AgentExecutionRefusal::EnvelopeIo(
                "broker durable position absent",
            ))?;

        let envelope = AgentExecutionEnvelope {
            version_major: AGENT_EXECUTION_ENVELOPE_VERSION_MAJOR,
            version_minor: AGENT_EXECUTION_ENVELOPE_VERSION_MINOR,
            run_id: run.run_id(),
            run_commitment: *run_commitment.as_bytes(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            incarnation_id: self.repository_incarnation_id(),
            principal: input.principal,
            idempotency_key: input.idempotency_key.as_bytes().to_vec(),
            target_ref: input.target.publication_reference().as_bytes().to_vec(),
            source_head_hex: authority_receipt.authority_head_id().to_string(),
            source_commit_hex: candidate.candidate().source_commit.to_string(),
            candidate_commit_hex: candidate.candidate().candidate_commit.to_string(),
            candidate_tree_hex: candidate.candidate().root_tree.to_string(),
            subject_id: *subject.subject_id(),
            publication_binding_id,
            effect_id: binding.effect_id().value(),
            tx_id: binding.tx_id(),
            effect_journal_tail: initial_tail,
            check_report_sha256: check_evidence.report_sha256,
            check_exit_code: check_evidence.exit_code,
            capability_chain_digest: cap_chain_digest,
            provenance: input.provenance.clone(),
        };

        Ok(Box::new(PreparedAgentExecution {
            run,
            original_read,
            situation,
            candidate,
            check_evidence,
            transaction,
            approval,
            binding,
            broker,
            journal_dir: input.journal_dir.clone(),
            envelope,
            verifier_classifications,
            verified_verifier_pubkeys,
            deciding_verifier_keys,
            deciding_rule,
            unestablished_dimensions,
            min_verifier_expires_at,
            target_ref,
            enforce_real_clock_expiry,
            provenance: input.provenance.clone(),
            // The broker checks lease and capability against the time of the
            // publication, not against the time of the candidate.
            logical_now: after_every_step(times.staged_at).max(LogicalTime::new(effective_now)),
            logical_tick: input.logical_tick,
        }))
    }

    /// Stage 2 of end-to-end agent execution: re-checks live canonical verifier
    /// enrollment & revocations at the final publication basis (AC 4) unless the
    /// exact transaction already reached an immutable terminal decision (AC 8),
    /// durably writes the versioned execution envelope, publishes via ordinary
    /// sealed `RefTxn` CAS through
    /// [`OneNode::publish_agent_ref_transaction_trusted_local_in`], updates the
    /// envelope with the final journal tail, and closes the broker cleanly.
    pub async fn publish_prepared_agent_run_in<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        mut prepared: Box<PreparedAgentExecution<A>>,
        capability_chain: &VerifiedCapabilityChain,
    ) -> Result<Box<AgentExecutionReceipt>, AgentExecutionRefusal> {
        if !request.is_live() {
            return Err(AgentExecutionRefusal::Cancelled);
        }
        // AC 4 & AC 8: unless this exact tx_id already reached an immutable
        // terminal decision (idempotent lost-reply retry), re-verify canonical
        // verifier enrollment, revocation, scope, and expiry at the CURRENT
        // live authority head immediately before publication!
        let existing_outcome = fgit_authority::resolve_outcome_async(
            &self.authority,
            request.authority(),
            &self.head_key,
            self.tenant_id,
            self.repository_id,
            prepared.binding.tx_id(),
        )
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        if matches!(existing_outcome, fgit_authority::OutcomeLookup::Undecided)
            && !prepared.verified_verifier_pubkeys.is_empty()
            && let Err(err) = self
                .reverify_enrolled_verifiers_at_final_basis_in(
                    request,
                    &prepared.verified_verifier_pubkeys,
                    &prepared.target_ref,
                    prepared.min_verifier_expires_at,
                    prepared.enforce_real_clock_expiry,
                )
                .await
        {
            let _ = prepared.broker.close();
            return Err(err);
        }
        // Persist pre-submission envelope durably BEFORE irreversible start so a
        // crash at start/CAS/ACK is 100% recoverable in a fresh process.
        write_execution_envelope_atomic(&prepared.journal_dir, &prepared.envelope)?;
        self.persist_candidate_publication(&prepared.check_evidence, &prepared.envelope)?;

        let clock = self
            .trusted_local_agent_publication_clock(prepared.logical_now, prepared.logical_tick)
            .map_err(|err| AgentExecutionRefusal::NativePublicationPreflight(Box::new(err)))?;
        let pub_input = TrustedLocalAgentPublicationInput {
            transaction: &prepared.transaction,
            export: prepared.candidate.export(),
            bundle: prepared.candidate.candidate().bundle_bytes(),
            approval: &prepared.approval,
            chain: capability_chain,
        };
        let pub_result = Box::pin(self.publish_agent_ref_transaction_trusted_local_in(
            request,
            &mut prepared.broker,
            &clock,
            pub_input,
        ))
        .await
        .map_err(|err| AgentExecutionRefusal::NativePublication(Box::new(err)))?;

        let final_tail = prepared
            .broker
            .durable_position()
            .map_err(|_| {
                AgentExecutionRefusal::EnvelopeIo("final broker journal position unavailable")
            })?
            .ok_or(AgentExecutionRefusal::EnvelopeIo(
                "final broker journal position absent",
            ))?;
        let (budget_consumed_bytes, budget_consumed_objects) = prepared
            .broker
            .records()
            .iter()
            .fold((0_u64, 0_u64), |(bytes, objs), record| {
                (
                    bytes.saturating_add(record.budget_consumed.get(Grade::Bytes)),
                    objs.saturating_add(record.budget_consumed.get(Grade::Objects)),
                )
            });

        let (admission, terminal_outcome) = match pub_result {
            NativeAgentPublicationResult::Submitted(submitted) => {
                let admission_res = submitted.admission.ok();
                let resp = submitted.responsibility.map_err(|err| {
                    AgentExecutionRefusal::NativePublication(Box::new(
                        NativeAgentPublicationError::Reconciliation(Box::new(err)),
                    ))
                })?;
                let terminal = match resp {
                    RefTransactionResolution::Decided(settled) => *settled.observation().terminal(),
                    RefTransactionResolution::Pending(_) => {
                        return Err(AgentExecutionRefusal::Authority(
                            "publication transaction remains pending reconciliation".to_owned(),
                        ));
                    }
                };
                (admission_res, terminal)
            }
            NativeAgentPublicationResult::Recovered(observed) => (None, *observed.terminal()),
            NativeAgentPublicationResult::Reconciled(settled) => {
                (None, *settled.observation().terminal())
            }
        };

        let close_report = prepared.broker.close();
        let obligations_outstanding = u64::from(!close_report.is_quiescent());
        prepared.envelope.effect_journal_tail = final_tail;
        write_execution_envelope_atomic(&prepared.journal_dir, &prepared.envelope)?;
        self.persist_candidate_publication(&prepared.check_evidence, &prepared.envelope)?;

        let mut containment = prepared.check_evidence.containment.clone();
        containment.obligations_outstanding = obligations_outstanding;
        if !close_report.is_quiescent() {
            containment.containment_note =
                format!("broker_close_containment_failure:{close_report:?}");
        }

        let outcome_label = outcome_label(&terminal_outcome.outcome);
        let log = AgentExecutionLog {
            profile: AGENT_EXECUTION_PROFILE,
            action: "execute",
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            incarnation_id: self.repository_incarnation_id(),
            source_head_id: prepared.envelope.source_head_hex.clone(),
            source_commit_oid: prepared.envelope.source_commit_hex.clone(),
            candidate_commit_oid: prepared.envelope.candidate_commit_hex.clone(),
            candidate_tree_oid: prepared.envelope.candidate_tree_hex.clone(),
            target_ref: String::from_utf8_lossy(&prepared.envelope.target_ref).into_owned(),
            run_id: prepared.run.run_id(),
            run_commitment_hex: hex_bytes(&prepared.envelope.run_commitment),
            situation_id_hex: hex_bytes(prepared.situation.receipt.situation_id().as_bytes()),
            observed_situation_components: prepared.situation.receipt.observed_component_count(),
            capability_chain_digest_hex: hex_bytes(&prepared.envelope.capability_chain_digest),
            provenance: prepared.provenance,
            check_command: prepared.check_evidence.command_label,
            check_exit_code: prepared.check_evidence.exit_code,
            check_report_sha256_hex: hex_bytes(&prepared.check_evidence.report_sha256),
            check_receipt_provenance: prepared.check_evidence.provenance.as_str(),
            budget_reserved_bytes: prepared.run.resource_budget().get(Grade::Bytes),
            budget_reserved_cpu_micros: prepared.run.resource_budget().get(Grade::CpuMicros),
            budget_consumed_bytes,
            budget_consumed_objects,
            containment: containment.clone(),
            ecc_subject_id_hex: hex_bytes(&prepared.envelope.subject_id),
            ecc_binding_id_hex: hex_bytes(&prepared.envelope.publication_binding_id),
            verifier_classifications: prepared.verifier_classifications,
            deciding_verifier_keys: prepared.deciding_verifier_keys,
            deciding_rule: prepared.deciding_rule,
            unestablished_dimensions: prepared.unestablished_dimensions,
            effect_id_hex: format!("{:032x}", prepared.binding.effect_id().value()),
            tx_id: prepared.binding.tx_id(),
            journal_tail: final_tail,
            outcome_label,
            recovered_without_reexecution: false,
        };

        Ok(Box::new(AgentExecutionReceipt {
            tx_id: prepared.binding.tx_id(),
            effect_id: prepared.binding.effect_id(),
            candidate_commit: prepared.candidate.candidate().candidate_commit,
            candidate_tree: prepared.candidate.candidate().root_tree,
            subject_id: prepared.envelope.subject_id,
            publication_binding_id: prepared.envelope.publication_binding_id,
            journal_tail: final_tail,
            envelope: prepared.envelope,
            admission,
            terminal_outcome,
            containment,
            log,
        }))
    }

    /// Stages and executes the bounded candidate check WITHOUT opening a
    /// publication broker or publishing any canonical ref transaction,
    /// returning the exact [`StagedAgentCandidate`] commitments (`ecc_id`,
    /// `base_head_id`, `proposed_closure_root`, `check_evidence`) so an
    /// independent external OS verifier process (`fg agent verify-ecc`) can
    /// inspect and Ed25519-sign the ECC attestation.
    pub async fn stage_agent_candidate_for_verification_in<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        input: &AgentExecutionRequest<'_>,
    ) -> Result<StagedAgentCandidate, AgentExecutionRefusal> {
        let parts = Box::pin(self.stage_candidate_and_run_check_in::<A>(request, input)).await?;
        let base_head_id = head_digest_bytes(&parts.authority_receipt.authority_head_id())?;
        let staged = StagedAgentCandidate {
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            hash_algorithm: self.object_format,
            ecc_id: *parts.subject.subject_id(),
            base_head_id,
            base_head_hex: parts.authority_receipt.authority_head_id().to_string(),
            proposed_closure_root: *parts.subject.export_commitment(),
            source_commit_oid: parts.candidate.candidate().source_commit.to_string(),
            candidate_commit_oid: parts.candidate.candidate().candidate_commit.to_string(),
            candidate_tree_oid: parts.candidate.candidate().root_tree.to_string(),
            check_evidence: parts.check_evidence,
            staged_at: parts.times.staged_at,
            run_expires_at: parts.times.run_expires_at,
        };
        if staged.check_evidence.provenance == CheckReceiptProvenance::NodeProduced {
            self.persist_node_check_receipt(&staged, &candidate_input_digests(input))?;
        }
        Ok(staged)
    }

    /// Single reusable trusted-local production orchestration entry point:
    /// runs situation collection, capability/revocation verification, prompt
    /// isolation, TreeFS workspace change, real bounded check, verifiable ECC
    /// assembly, and ordinary canonical CAS publication.
    pub async fn execute_agent_run_trusted_local_in<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        input: &AgentExecutionRequest<'_>,
    ) -> Result<Box<AgentExecutionReceipt>, AgentExecutionRefusal> {
        if let Some(first) = Box::pin(self.first_decision_for_candidate_in(request, input)).await? {
            return Ok(first);
        }
        let prepared = Box::pin(self.prepare_and_check_agent_run_in::<A>(request, input)).await?;
        Box::pin(self.publish_prepared_agent_run_in(request, prepared, input.capability_chain))
            .await
    }

    /// Fresh-process recovery of a persisted agent execution without re-executing
    /// checks or issuing duplicate external effects.
    ///
    /// Strictly decodes the versioned [`AgentExecutionEnvelope`], reauthenticates
    /// the original [`IntentRun`] against `self.authority`, recovers and settles
    /// any pending canonical `RefTxn` ACK in the durable broker journal, and
    /// returns the exact canonical outcome and ECC commitments.
    pub async fn recover_agent_execution_in(
        &self,
        request: &NodeRequestContext,
        journal_dir: &Path,
        expected_principal: PrincipalId,
        observed_at: LogicalTime,
        settle_ack: bool,
    ) -> Result<Box<RecoveredAgentExecution>, AgentExecutionRefusal> {
        if !request.is_live() {
            return Err(AgentExecutionRefusal::Cancelled);
        }
        let envelope_path = journal_dir.join(EXECUTION_ENVELOPE_FILENAME);
        let raw = fs::read(&envelope_path)
            .map_err(|_| AgentExecutionRefusal::EnvelopeIo("read execution envelope"))?;
        let mut envelope = decode_execution_envelope(&raw)?;
        if envelope.tenant_id != self.tenant_id
            || envelope.repository_id != self.repository_id
            || envelope.incarnation_id != self.repository_incarnation_id()
            || envelope.principal != expected_principal
        {
            return Err(AgentExecutionRefusal::CorruptEnvelope(
                "execution envelope binding does not match node or principal",
            ));
        }
        let effect_id = fgit_agent::EffectId::new(envelope.effect_id);
        let observed_at = after_every_step(observed_at);

        let (recovered_journal, observed_transaction, settlement_applied) = if settle_ack {
            match Box::pin(
                self.settle_recovered_agent_ref_transaction_for_principal_in(
                    request,
                    journal_dir,
                    envelope.run_id,
                    &envelope.run_commitment,
                    envelope.effect_journal_tail,
                    effect_id,
                    expected_principal,
                    observed_at,
                ),
            )
            .await
            .map_err(|err| AgentExecutionRefusal::RecoverySettlement(Box::new(err)))?
            {
                NativeRecoveredRefTransactionSettlement::Acknowledged {
                    observation,
                    recovered,
                    already_acknowledged,
                } => {
                    envelope.effect_journal_tail = recovered.journal().position();
                    if !already_acknowledged {
                        write_execution_envelope_atomic(journal_dir, &envelope)?;
                    }
                    (recovered, Some(observation), !already_acknowledged)
                }
                NativeRecoveredRefTransactionSettlement::Undecided { .. } => {
                    let recovered = Box::pin(self.recover_agent_journal_in(
                        request,
                        journal_dir,
                        envelope.run_id,
                        &envelope.run_commitment,
                        envelope.effect_journal_tail,
                    ))
                    .await
                    .map_err(AgentExecutionRefusal::Journal)?;
                    (recovered, None, false)
                }
            }
        } else {
            let recovered = Box::pin(self.recover_agent_journal_in(
                request,
                journal_dir,
                envelope.run_id,
                &envelope.run_commitment,
                envelope.effect_journal_tail,
            ))
            .await
            .map_err(AgentExecutionRefusal::Journal)?;
            let observed = if recovered
                .journal()
                .ref_transactions()
                .contains_key(&effect_id)
            {
                Box::pin(
                    self.observe_recovered_agent_ref_transaction_in(request, &recovered, effect_id),
                )
                .await
                .map_err(AgentExecutionRefusal::RecoveryObservation)?
            } else {
                None
            };
            (recovered, observed, false)
        };

        let reconciliation = recovered_journal
            .reconciliation_report(observed_at)
            .map_err(AgentExecutionRefusal::Journal)?;
        let outcome_label = observed_transaction.as_ref().map_or_else(
            || "undecided".to_owned(),
            |obs| outcome_label(&obs.terminal().outcome),
        );
        let obligations_outstanding = u64::from(reconciliation.counts().unsettled());
        let budget = recovered_journal.original_run().resource_budget();
        let log = self.log_from_envelope(
            "recover",
            &envelope,
            (budget.get(Grade::Bytes), budget.get(Grade::CpuMicros)),
            ContainmentEvidence {
                processes_reaped: 0,
                workspaces_closed: true,
                obligations_outstanding,
                secrets_revoked: true,
                containment_note: "passive_recovery_started_no_processes".to_owned(),
            },
            "passive_recovery_from_canonical_decision",
            outcome_label,
        );

        Ok(Box::new(RecoveredAgentExecution {
            envelope,
            recovered_journal,
            reconciliation,
            observed_transaction,
            settlement_applied,
            log,
        }))
    }

    /// Cold pre-start abort of a crashed/cancelled reservation in a fresh process
    /// via [`OneNode::abort_recovered_agent_ref_transaction_for_principal_in`].
    pub async fn abort_agent_execution_reservation_in(
        &self,
        request: &NodeRequestContext,
        journal_dir: &Path,
        expected_principal: PrincipalId,
        observed_at: LogicalTime,
    ) -> Result<NativeRecoveredRefTransactionAbort, AgentExecutionRefusal> {
        if !request.is_live() {
            return Err(AgentExecutionRefusal::Cancelled);
        }
        let envelope_path = journal_dir.join(EXECUTION_ENVELOPE_FILENAME);
        let raw = fs::read(&envelope_path)
            .map_err(|_| AgentExecutionRefusal::EnvelopeIo("read execution envelope"))?;
        let mut envelope = decode_execution_envelope(&raw)?;
        if envelope.tenant_id != self.tenant_id
            || envelope.repository_id != self.repository_id
            || envelope.incarnation_id != self.repository_incarnation_id()
            || envelope.principal != expected_principal
        {
            return Err(AgentExecutionRefusal::CorruptEnvelope(
                "execution envelope binding does not match node or principal",
            ));
        }
        let aborted = self
            .abort_recovered_agent_ref_transaction_for_principal_in(
                request,
                journal_dir,
                envelope.run_id,
                &envelope.run_commitment,
                envelope.effect_journal_tail,
                fgit_agent::EffectId::new(envelope.effect_id),
                expected_principal,
                after_every_step(observed_at),
            )
            .await
            .map_err(|err| AgentExecutionRefusal::AbortReservation(Box::new(err)))?;
        envelope.effect_journal_tail = aborted.recovered.journal().position();
        write_execution_envelope_atomic(journal_dir, &envelope)?;
        Ok(aborted)
    }
}

struct LivePlanInputs<'a> {
    run: &'a IntentRun,
    authority_receipt: &'a AuthorityReadReceipt,
    situation: &'a AgentSituationReceipt,
    context_packets: &'a [ContextPacket],
    approval: PlanApproval,
    req_exec_id: PlanRequirementId,
    req_obs_id: PlanRequirementId,
    write_paths: &'a [TreePath],
}

fn build_live_change_plan(
    inputs: &LivePlanInputs<'_>,
) -> Result<AgentChangePlan, AgentExecutionRefusal> {
    let run = inputs.run;
    let authority_receipt = inputs.authority_receipt;
    let situation = inputs.situation;
    let context_packets = inputs.context_packets;
    let approval = inputs.approval;
    let req_exec_id = inputs.req_exec_id;
    let req_obs_id = inputs.req_obs_id;
    let write_paths = inputs.write_paths;
    // Anchor the work item against the live TaskProjection component when
    // observed, or build a fresh TaskProjection-observed wrapper bound to the
    // exact same authenticated head and situation commitment so WorkFrontier
    // remains 100% generation-bound.
    let task_gen = situation
        .component(SituationComponentKind::TaskProjection)
        .generation_commitment()
        .unwrap_or_else(|| *situation.situation_id().as_bytes());
    let plan_situation = if situation
        .component(SituationComponentKind::TaskProjection)
        .is_observed()
    {
        situation.clone()
    } else {
        let mut components = *situation.components();
        for component in &mut components {
            if component.kind() == SituationComponentKind::TaskProjection {
                *component = SituationComponent::observed(
                    SituationComponentKind::TaskProjection,
                    authority_receipt.authority_head_id(),
                    task_gen,
                );
            }
        }
        AgentSituationReceipt::build(
            authority_receipt.clone(),
            Some(run),
            None,
            situation.observed_at(),
            components,
        )
        .map_err(|err| AgentExecutionRefusal::Planning(err.to_string()))?
    };
    let item = WorkItem::new(
        WorkTaskId::from_bytes(sha256_digest(&run.run_id().value().to_be_bytes())),
        task_gen,
        TaskPhase::Open,
        WorkRankingInputs::new(1, 1, 1),
        WorkEligibilityInputs::new(0, Some(run.run_id()), None, true, WorkConflict::Clear),
    );
    let frontier = WorkFrontier::build_action_scoped(&plan_situation, vec![item])
        .map_err(|err| AgentExecutionRefusal::Planning(err.to_string()))?;
    let pulse = AgentControlPulse::build(&plan_situation, &frontier, Some(run))
        .map_err(|err| AgentExecutionRefusal::Planning(err.to_string()))?;
    let surfaces: Vec<PlanSurface> = if write_paths.is_empty() {
        vec![PlanSurface::new(
            PlanSurfaceKind::RepositoryPath,
            sha256_digest_typed(b"repository-root"),
        )]
    } else {
        write_paths
            .iter()
            .map(|p| {
                PlanSurface::new(
                    PlanSurfaceKind::RepositoryPath,
                    sha256_digest_typed(p.as_bytes()),
                )
            })
            .collect()
    };
    let spec = AgentChangePlanSpec::new(
        sha256_digest_typed(situation.situation_id().as_bytes()),
        ClassSet::from_classes(&[
            OperationClass::TreeFsWorkspace,
            OperationClass::PreparePublication,
            OperationClass::PublishRefTransaction,
        ]),
        run.resource_budget(),
        PlanStopConditionSet::MANDATORY,
        RejectedShortcutSet::BASELINE,
        approval,
    )
    .with_surfaces(surfaces.clone(), surfaces)
    .with_checkpoints(vec![PlanCheckpoint::new(
        PlanCheckpointId::from_bytes(sha256_digest(b"frankengit.agent.execution.checkpoint/v1\0")),
        PlanCheckpointPurpose::ImplementSlice,
        sha256_digest_typed(b"implement-and-check-slice"),
        sha256_digest_typed(b"real-bounded-check-green"),
    )])
    .with_evidence_plan(vec![
        PlanEvidenceRequirement::new(
            req_exec_id,
            EvidenceClass::Executed,
            sha256_digest_typed(b"executed-candidate-check"),
            true,
        ),
        PlanEvidenceRequirement::new(
            req_obs_id,
            EvidenceClass::Observed,
            sha256_digest_typed(b"observed-live-situation"),
            false,
        ),
    ])
    .with_non_claims(vec![sha256_digest_typed(
        b"trusted-local-not-hostile-sandbox",
    )]);
    AgentChangePlan::build(&pulse, run, context_packets, spec)
        .map_err(|err| AgentExecutionRefusal::Planning(err.to_string()))
}

fn ensure_private_dir(path: &Path) -> Result<(), AgentExecutionRefusal> {
    if !path.is_absolute() {
        return Err(AgentExecutionRefusal::InvalidInput(
            "journal_dir must be an absolute path",
        ));
    }
    fs::create_dir_all(path)
        .map_err(|_| AgentExecutionRefusal::EnvelopeIo("create private dir"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| AgentExecutionRefusal::EnvelopeIo("chmod 0700 private dir"))?;
    }
    Ok(())
}

fn write_execution_envelope_atomic(
    journal_dir: &Path,
    envelope: &AgentExecutionEnvelope,
) -> Result<(), AgentExecutionRefusal> {
    ensure_private_dir(journal_dir)?;
    let bytes = encode_execution_envelope(envelope)?;
    let tmp_path = journal_dir.join(format!("{EXECUTION_ENVELOPE_FILENAME}.tmp"));
    let final_path = journal_dir.join(EXECUTION_ENVELOPE_FILENAME);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|_| AgentExecutionRefusal::EnvelopeIo("open temp envelope"))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| AgentExecutionRefusal::EnvelopeIo("write and sync temp envelope"))?;
    drop(file);
    fs::rename(&tmp_path, &final_path)
        .map_err(|_| AgentExecutionRefusal::EnvelopeIo("atomic rename envelope"))?;
    let dir_handle =
        File::open(journal_dir).map_err(|_| AgentExecutionRefusal::EnvelopeIo("open dir"))?;
    dir_handle
        .sync_all()
        .map_err(|_| AgentExecutionRefusal::EnvelopeIo("sync journal dir"))?;
    Ok(())
}

fn derive_workspace_id(run_id: RunId, run_commitment: &IntentRunCommitment) -> WorkspaceId {
    let mut frame = b"frankengit.agent.workspace-id/v1\0".to_vec();
    frame.extend_from_slice(&run_id.value().to_be_bytes());
    frame.extend_from_slice(run_commitment.as_bytes());
    let digest = sha256_digest(&frame);
    let mut raw = [0_u8; 16];
    raw.copy_from_slice(&digest[..16]);
    WorkspaceId::from_bytes(raw)
}

fn sha256_digest_typed(bytes: &[u8]) -> Digest {
    let raw = sha256_digest(bytes);
    let alg = outcome_index_root(&[])
        .map(|d| d.algorithm())
        .unwrap_or_else(|_| DigestAlgorithmId::try_new(2).expect("sha256 algorithm"));
    Digest::new(alg, DigestBytes::try_new(&raw).expect("32-byte sha256"))
}

fn u128_from_digest(bytes: &[u8; 32]) -> u128 {
    let mut raw = [0_u8; 16];
    raw.copy_from_slice(&bytes[..16]);
    u128::from_be_bytes(raw)
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn write_len_bytes(out: &mut Vec<u8>, slice: &[u8]) -> Result<(), AgentExecutionRefusal> {
    let len = u32::try_from(slice.len())
        .map_err(|_| AgentExecutionRefusal::CorruptEnvelope("field length overflow"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(slice);
    Ok(())
}

fn write_opt_str(out: &mut Vec<u8>, value: Option<&str>) -> Result<(), AgentExecutionRefusal> {
    match value {
        Some(text) => {
            out.push(1);
            write_len_bytes(out, text.as_bytes())
        }
        None => {
            out.push(0);
            Ok(())
        }
    }
}

fn read_fixed<const N: usize>(
    buf: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], AgentExecutionRefusal> {
    let end = cursor
        .checked_add(N)
        .ok_or(AgentExecutionRefusal::CorruptEnvelope("cursor overflow"))?;
    let slice = buf
        .get(*cursor..end)
        .ok_or(AgentExecutionRefusal::CorruptEnvelope(
            "unexpected EOF reading fixed field",
        ))?;
    *cursor = end;
    let mut arr = [0_u8; N];
    arr.copy_from_slice(slice);
    Ok(arr)
}

fn read_len_bytes(buf: &[u8], cursor: &mut usize) -> Result<Vec<u8>, AgentExecutionRefusal> {
    let len = usize::try_from(u32::from_be_bytes(read_fixed::<4>(buf, cursor)?))
        .map_err(|_| AgentExecutionRefusal::CorruptEnvelope("length conversion failed"))?;
    let end = cursor
        .checked_add(len)
        .ok_or(AgentExecutionRefusal::CorruptEnvelope("length overflow"))?;
    let slice = buf
        .get(*cursor..end)
        .ok_or(AgentExecutionRefusal::CorruptEnvelope(
            "unexpected EOF reading length-prefixed field",
        ))?;
    *cursor = end;
    Ok(slice.to_vec())
}

fn read_utf8(buf: &[u8], cursor: &mut usize) -> Result<String, AgentExecutionRefusal> {
    let bytes = read_len_bytes(buf, cursor)?;
    String::from_utf8(bytes)
        .map_err(|_| AgentExecutionRefusal::CorruptEnvelope("invalid UTF-8 string field"))
}

fn read_opt_utf8(buf: &[u8], cursor: &mut usize) -> Result<Option<String>, AgentExecutionRefusal> {
    let tag = read_fixed::<1>(buf, cursor)?[0];
    match tag {
        0 => Ok(None),
        1 => read_utf8(buf, cursor).map(Some),
        _ => Err(AgentExecutionRefusal::CorruptEnvelope(
            "invalid optional string tag",
        )),
    }
}

fn push_json_escaped(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_kv_str(out: &mut String, key: &str, value: &str, comma: bool) {
    if comma {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push(':');
    push_json_escaped(out, value);
}

fn push_kv_opt_str(out: &mut String, key: &str, value: Option<&str>, comma: bool) {
    if comma {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push(':');
    match value {
        Some(v) => push_json_escaped(out, v),
        None => out.push_str("null"),
    }
}

fn push_kv_u64(out: &mut String, key: &str, value: u64, comma: bool) {
    if comma {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push(':');
    use core::fmt::Write as _;
    let _ = write!(out, "{value}");
}

fn push_kv_i64(out: &mut String, key: &str, value: i64, comma: bool) {
    if comma {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push(':');
    use core::fmt::Write as _;
    let _ = write!(out, "{value}");
}

fn outcome_label(outcome: &DecisionOutcome) -> String {
    match outcome {
        DecisionOutcome::Committed { .. } => "committed".to_owned(),
        DecisionOutcome::Refused { code, .. } => format!("refused:{code:?}"),
    }
}

fn head_digest_bytes(head: &RepositoryAuthorityHeadId) -> Result<[u8; 32], AgentExecutionRefusal> {
    <[u8; 32]>::try_from(head.as_internal_object_id().digest().as_bytes()).map_err(|_| {
        AgentExecutionRefusal::Authority("authority head identity digest must be 32 bytes".into())
    })
}

impl OneNode {
    fn node_check_receipt_path(&self, subject_id: &[u8; 32], workflow_path: &str) -> PathBuf {
        let mut pre = b"frankengit/node-check-receipt-key/v1\0".to_vec();
        pre.extend_from_slice(self.tenant_id.as_bytes());
        pre.extend_from_slice(self.repository_id.as_bytes());
        pre.extend_from_slice(self.repository_incarnation_id().as_bytes());
        pre.extend_from_slice(subject_id);
        pre.push(0);
        pre.extend_from_slice(workflow_path.as_bytes());
        let key_hex = hex_bytes(&sha256_digest(&pre));
        self.storage_root
            .join("agent-check-receipts")
            .join(hex_bytes(self.tenant_id.as_bytes()))
            .join(hex_bytes(self.repository_id.as_bytes()))
            .join(format!("{key_hex}.json"))
    }

    /// Where the envelope of one publication attempt for a staged candidate is
    /// kept, so that a retry finds the first decision without the journal
    /// directory of the first attempt.
    fn candidate_publication_dir(
        &self,
        subject_id: &[u8; 32],
        workflow_path: &str,
        principal: PrincipalId,
        idempotency_key: &[u8],
    ) -> PathBuf {
        let mut attempt = b"frankengit/agent-candidate-publication/v1\0".to_vec();
        attempt.extend_from_slice(principal.as_bytes());
        attempt.extend_from_slice(idempotency_key);
        self.node_check_receipt_path(subject_id, workflow_path)
            .with_extension(format!(
                "{}.publication",
                hex_bytes(&sha256_digest(&attempt))
            ))
    }

    /// Keeps a copy of the envelope next to the node's record of the candidate.
    /// Candidates the node did not stage have no record and need no copy.
    fn persist_candidate_publication(
        &self,
        check: &ExecutedCheckEvidence,
        envelope: &AgentExecutionEnvelope,
    ) -> Result<(), AgentExecutionRefusal> {
        if self
            .read_node_check_receipt(&check.subject_id, &check.command_label)?
            .is_none()
        {
            return Ok(());
        }
        write_execution_envelope_atomic(
            &self.candidate_publication_dir(
                &check.subject_id,
                &check.command_label,
                envelope.principal,
                &envelope.idempotency_key,
            ),
            envelope,
        )
    }

    /// Reads the node's own record of a staged candidate, and refuses a file
    /// that belongs to another candidate, repository or workflow.
    fn read_node_check_receipt(
        &self,
        subject_id: &[u8; 32],
        workflow_path: &str,
    ) -> Result<Option<fgit_schema::json::Object>, AgentExecutionRefusal> {
        let raw = match fs::read(self.node_check_receipt_path(subject_id, workflow_path)) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(AgentExecutionRefusal::EnvelopeIo("read node check receipt")),
        };
        let limits = fgit_schema::json::Limits {
            input: 64 * 1024,
            depth: 16,
            nodes: 4_096,
            items: 256,
            string: 16_384,
        };
        let parsed = fgit_schema::json::parse_with(&raw, limits).map_err(|_| {
            AgentExecutionRefusal::AlteredCandidateManifest(
                "node persisted check receipt could not be parsed",
            )
        })?;
        let record = parsed
            .object()
            .ok_or(AgentExecutionRefusal::AlteredCandidateManifest(
                "node persisted check receipt must be a JSON object",
            ))?;
        let names = |key: &str, expected: &str| {
            record.get(key).and_then(fgit_schema::json::Value::text) == Some(expected)
        };
        if !names("tenant_id", &hex_bytes(self.tenant_id.as_bytes()))
            || !names("repository_id", &hex_bytes(self.repository_id.as_bytes()))
            || !names("hash_algorithm", self.object_format.as_str())
            || !names("ecc_id", &hex_bytes(subject_id))
            || !names("check_command_label", workflow_path)
        {
            return Err(AgentExecutionRefusal::AlteredCandidateManifest(
                "node persisted check receipt belongs to another candidate",
            ));
        }
        Ok(Some(record.clone()))
    }

    /// The node's record of the candidate the caller wants to publish, after
    /// checking that the caller still asks for the same candidate.
    ///
    /// `None` when the check runs as part of this call, or when the node never
    /// staged a candidate with that `ecc_id`; such a receipt is judged by
    /// [`Self::authenticate_external_check_receipt`].
    fn recorded_candidate_for(
        &self,
        input: &AgentExecutionRequest<'_>,
    ) -> Result<Option<RecordedCandidate>, AgentExecutionRefusal> {
        let receipt = match &input.check_strategy {
            #[cfg(target_os = "linux")]
            AgentCheckStrategy::TrustedCandidateWorkflow { .. } => return Ok(None),
            AgentCheckStrategy::VerifiedExternalReceipt { receipt, .. } => receipt,
        };
        let Some(record) =
            self.read_node_check_receipt(&receipt.subject_id, &receipt.command_label)?
        else {
            return Ok(None);
        };
        let time = |key: &str| {
            record
                .get(key)
                .and_then(fgit_schema::json::Value::unsigned)
                .map(LogicalTime::new)
        };
        let (Some(staged_at), Some(run_expires_at), Some(inputs), Some(base_head_id)) = (
            time("staged_at_unix"),
            time("run_expires_at_unix"),
            record
                .get("candidate_inputs")
                .and_then(fgit_schema::json::Value::object),
            record
                .get("base_head_id")
                .and_then(fgit_schema::json::Value::text),
        ) else {
            return Err(AgentExecutionRefusal::StagedCandidateChanged {
                changed: "it was staged by an older fg that did not record its time",
            });
        };
        for part in candidate_input_digests(input) {
            if inputs
                .get(part.key)
                .and_then(fgit_schema::json::Value::text)
                != Some(hex_bytes(&part.digest).as_str())
            {
                return Err(AgentExecutionRefusal::StagedCandidateChanged {
                    changed: part.description,
                });
            }
        }
        Ok(Some(RecordedCandidate {
            times: CandidateTimes {
                staged_at,
                run_expires_at,
            },
            base_head_id: base_head_id.to_owned(),
        }))
    }

    /// Checks the times in a caller's candidate manifest against the node's
    /// record.
    ///
    /// They are there for the verifier to read. Publication never uses them, but
    /// a manifest in which they were edited is not the one that was signed for.
    pub fn check_candidate_manifest_times(
        &self,
        receipt: &ExecutedCheckEvidence,
        staged_at_unix: Option<u64>,
        run_expires_at_unix: Option<u64>,
    ) -> Result<(), AgentExecutionRefusal> {
        let Some(record) =
            self.read_node_check_receipt(&receipt.subject_id, &receipt.command_label)?
        else {
            return Ok(());
        };
        let time = |key: &str| record.get(key).and_then(fgit_schema::json::Value::unsigned);
        if time("staged_at_unix") != staged_at_unix
            || time("run_expires_at_unix") != run_expires_at_unix
        {
            return Err(AgentExecutionRefusal::AlteredCandidateManifest(
                "the times in the candidate manifest differ from the node-produced check receipt",
            ));
        }
        Ok(())
    }

    /// Names the reason why a staged candidate no longer fits the repository.
    ///
    /// Any new authority head ends a staged candidate. A verifier key that was
    /// revoked and a branch that moved are the reasons a caller can act on, so
    /// they are reported first.
    async fn refusal_for_moved_head_in(
        &self,
        request: &NodeRequestContext,
        input: &AgentExecutionRequest<'_>,
    ) -> AgentExecutionRefusal {
        if input.require_signed_verifier_attestations {
            let pubkeys: Vec<[u8; 32]> = input
                .signed_verifiers
                .iter()
                .map(|envelope| envelope.payload.verifier_pubkey)
                .collect();
            if let Err(refusal) = self
                .reverify_enrolled_verifiers_at_final_basis_in(
                    request,
                    &pubkeys,
                    input.target.publication_reference(),
                    None,
                    false,
                )
                .await
            {
                return refusal;
            }
        }
        if !request.is_live() {
            return AgentExecutionRefusal::Cancelled;
        }
        let changed = match Box::pin(self.materialize_admission_in(request)).await {
            Ok(current)
                if current.snapshot().refs.get(input.target.source_reference())
                    != Some(&input.target.source_commit()) =>
            {
                "the branch it is based on has moved"
            }
            Ok(current)
                if matches!(
                    &input.target,
                    AgentTargetBranch::CreateNewBranch { destination_reference, .. }
                        if current.snapshot().refs.contains_key(destination_reference)
                            && !current
                                .snapshot()
                                .hidden_refs
                                .hides(destination_reference.as_bytes())
                ) =>
            {
                "the branch it was to create exists now"
            }
            Ok(_) => "the repository has a newer state",
            Err(err) => return AgentExecutionRefusal::Authority(err.to_string()),
        };
        AgentExecutionRefusal::StagedCandidateChanged { changed }
    }

    /// The decision of an earlier publication of the same staged candidate by
    /// the same principal with the same idempotency key, if there is one.
    ///
    /// A successful publication moves the branch, so a caller who lost the reply
    /// and repeats the command could not derive the candidate a second time.
    async fn first_decision_for_candidate_in(
        &self,
        request: &NodeRequestContext,
        input: &AgentExecutionRequest<'_>,
    ) -> Result<Option<Box<AgentExecutionReceipt>>, AgentExecutionRefusal> {
        if !request.is_live() {
            return Err(AgentExecutionRefusal::Cancelled);
        }
        let receipt = match &input.check_strategy {
            #[cfg(target_os = "linux")]
            AgentCheckStrategy::TrustedCandidateWorkflow { .. } => return Ok(None),
            AgentCheckStrategy::VerifiedExternalReceipt { receipt, .. } => receipt,
        };
        let path = self
            .candidate_publication_dir(
                &receipt.subject_id,
                &receipt.command_label,
                input.principal,
                input.idempotency_key.as_bytes(),
            )
            .join(EXECUTION_ENVELOPE_FILENAME);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(AgentExecutionRefusal::EnvelopeIo(
                    "read recorded candidate publication",
                ));
            }
        };
        let envelope = decode_execution_envelope(&raw)?;
        if envelope.tenant_id != self.tenant_id
            || envelope.repository_id != self.repository_id
            || envelope.incarnation_id != self.repository_incarnation_id()
            || envelope.principal != input.principal
            || envelope.idempotency_key != input.idempotency_key.as_bytes()
            || envelope.subject_id != receipt.subject_id
        {
            return Err(AgentExecutionRefusal::CorruptEnvelope(
                "recorded candidate publication does not match its request",
            ));
        }
        // The same key with another patch or another target is not a retry.
        if self.recorded_candidate_for(input)?.is_none() {
            return Ok(None);
        }
        let fgit_authority::OutcomeLookup::Decided(terminal_outcome) =
            fgit_authority::resolve_outcome_async(
                &self.authority,
                request.authority(),
                &self.head_key,
                self.tenant_id,
                self.repository_id,
                envelope.tx_id,
            )
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?
        else {
            return Ok(None);
        };
        let oid = |hex: &str| {
            GitOid::from_hex(self.object_format, hex).map_err(|_| {
                AgentExecutionRefusal::CorruptEnvelope(
                    "recorded candidate publication names an invalid object",
                )
            })
        };
        let containment = ContainmentEvidence {
            processes_reaped: 0,
            workspaces_closed: true,
            obligations_outstanding: 0,
            secrets_revoked: true,
            containment_note: "first_decision_returned_journal_of_that_run_not_examined".to_owned(),
        };
        let log = self.log_from_envelope(
            "retry",
            &envelope,
            (0, 0),
            containment.clone(),
            "first_decision_of_the_same_idempotency_key",
            outcome_label(&terminal_outcome.outcome),
        );
        Ok(Some(Box::new(AgentExecutionReceipt {
            tx_id: envelope.tx_id,
            effect_id: fgit_agent::EffectId::new(envelope.effect_id),
            candidate_commit: oid(&envelope.candidate_commit_hex)?,
            candidate_tree: oid(&envelope.candidate_tree_hex)?,
            subject_id: envelope.subject_id,
            publication_binding_id: envelope.publication_binding_id,
            journal_tail: envelope.effect_journal_tail,
            envelope,
            admission: None,
            terminal_outcome,
            containment,
            log,
        })))
    }

    /// The log line of a run that is known only from its stored envelope.
    fn log_from_envelope(
        &self,
        action: &'static str,
        envelope: &AgentExecutionEnvelope,
        (budget_reserved_bytes, budget_reserved_cpu_micros): (u64, u64),
        containment: ContainmentEvidence,
        deciding_rule: &str,
        outcome_label: String,
    ) -> AgentExecutionLog {
        AgentExecutionLog {
            profile: AGENT_EXECUTION_PROFILE,
            action,
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            incarnation_id: self.repository_incarnation_id(),
            source_head_id: envelope.source_head_hex.clone(),
            source_commit_oid: envelope.source_commit_hex.clone(),
            candidate_commit_oid: envelope.candidate_commit_hex.clone(),
            candidate_tree_oid: envelope.candidate_tree_hex.clone(),
            target_ref: String::from_utf8_lossy(&envelope.target_ref).into_owned(),
            run_id: envelope.run_id,
            run_commitment_hex: hex_bytes(&envelope.run_commitment),
            situation_id_hex: String::new(),
            observed_situation_components: 0,
            capability_chain_digest_hex: hex_bytes(&envelope.capability_chain_digest),
            provenance: envelope.provenance.clone(),
            check_command: "recovered_without_reexecution".to_owned(),
            check_exit_code: envelope.check_exit_code,
            check_report_sha256_hex: hex_bytes(&envelope.check_report_sha256),
            check_receipt_provenance: CheckReceiptProvenance::NodeProduced.as_str(),
            budget_reserved_bytes,
            budget_reserved_cpu_micros,
            budget_consumed_bytes: 0,
            budget_consumed_objects: 0,
            containment,
            ecc_subject_id_hex: hex_bytes(&envelope.subject_id),
            ecc_binding_id_hex: hex_bytes(&envelope.publication_binding_id),
            verifier_classifications: Vec::new(),
            deciding_verifier_keys: Vec::new(),
            deciding_rule: deciding_rule.to_owned(),
            unestablished_dimensions: Vec::new(),
            effect_id_hex: format!("{:032x}", envelope.effect_id),
            tx_id: envelope.tx_id,
            journal_tail: envelope.effect_journal_tail,
            outcome_label,
            recovered_without_reexecution: true,
        }
    }

    fn persist_node_check_receipt(
        &self,
        staged: &StagedAgentCandidate,
        inputs: &CandidateInputDigests,
    ) -> Result<(), AgentExecutionRefusal> {
        let path =
            self.node_check_receipt_path(&staged.ecc_id, &staged.check_evidence.command_label);
        let dir = path
            .parent()
            .ok_or(AgentExecutionRefusal::EnvelopeIo("node check receipt dir"))?;
        ensure_private_dir(dir)?;
        let payload = staged.to_node_record(inputs);
        let tmp = dir.join(format!(
            ".{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("receipt")
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|_| AgentExecutionRefusal::EnvelopeIo("open temp node check receipt"))?;
        file.write_all(payload.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| AgentExecutionRefusal::EnvelopeIo("write temp node check receipt"))?;
        drop(file);
        fs::rename(&tmp, &path)
            .map_err(|_| AgentExecutionRefusal::EnvelopeIo("rename node check receipt"))?;
        Ok(())
    }

    fn authenticate_external_check_receipt(
        &self,
        receipt: &ExecutedCheckEvidence,
        expected_report_sha256: &[u8; 32],
        expected_subject_id: &[u8; 32],
        expected_base_head_id: &[u8; 32],
        expected_closure_root: &[u8; 32],
        ecc_policy: &EccPolicy,
    ) -> Result<ExecutedCheckEvidence, AgentExecutionRefusal> {
        if let Some(obj) =
            self.read_node_check_receipt(expected_subject_id, &receipt.command_label)?
        {
            let get_str = |k: &str| {
                obj.get(k).and_then(fgit_schema::json::Value::text).ok_or(
                    AgentExecutionRefusal::AlteredCandidateManifest(
                        "node persisted check receipt missing string field",
                    ),
                )
            };
            // The reader already compared repository, `ecc_id` and workflow.
            let matches = get_str("base_head_id")? == hex_bytes(expected_base_head_id)
                && get_str("proposed_closure_root")? == hex_bytes(expected_closure_root)
                && get_str("check_workflow_blob_hex")? == receipt.workflow_blob_hex
                && get_str("check_report_sha256")? == hex_bytes(&receipt.report_sha256)
                && get_str("check_report_sha256")? == hex_bytes(expected_report_sha256)
                && obj
                    .get("check_exit_code")
                    .and_then(fgit_schema::json::Value::unsigned)
                    == u64::try_from(receipt.exit_code).ok()
                && obj.get("check_succeeded")
                    == Some(&fgit_schema::json::Value::Bool(receipt.succeeded))
                && obj
                    .get("check_processes_reaped")
                    .and_then(fgit_schema::json::Value::unsigned)
                    == Some(receipt.containment.processes_reaped)
                && obj.get("check_workspaces_closed")
                    == Some(&fgit_schema::json::Value::Bool(
                        receipt.containment.workspaces_closed,
                    ))
                && get_str("check_containment_note")? == receipt.containment.containment_note
                && get_str("check_receipt_provenance")?
                    == CheckReceiptProvenance::NodeProduced.as_str();
            if !matches {
                return Err(AgentExecutionRefusal::AlteredCandidateManifest(
                    "caller-supplied candidate manifest disagrees with node-produced check receipt",
                ));
            }
            let mut promoted = receipt.clone();
            promoted.provenance = CheckReceiptProvenance::NodeProduced;
            return Ok(promoted);
        }

        if receipt.provenance == CheckReceiptProvenance::OperatorAsserted {
            if ecc_policy.requires_verifier
                || ecc_policy
                    .required_classes
                    .contains(&EvidenceClass::Executed)
            {
                return Err(AgentExecutionRefusal::OperatorAssertedCheckReceiptRefused(
                    "caller-written check receipt is operator-asserted and cannot satisfy a required independent/executed check",
                ));
            }
        }
        Ok(receipt.clone())
    }

    async fn reverify_enrolled_verifiers_at_final_basis_in(
        &self,
        request: &NodeRequestContext,
        verifier_pubkeys: &[[u8; 32]],
        target_ref: &RefName,
        min_verifier_expires_at: Option<u64>,
        enforce_real_clock_expiry: bool,
    ) -> Result<(), AgentExecutionRefusal> {
        if enforce_real_clock_expiry && let Some(expires_at) = min_verifier_expires_at {
            let now = current_authority_unix_seconds();
            if now >= expires_at {
                return Err(AgentExecutionRefusal::VerifierAttestation(
                    VerifierAttestationRefusal::Expired {
                        current_epoch: now,
                        expires_at_epoch: expires_at,
                    },
                ));
            }
        }
        let authenticated = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let head_body = authenticated
            .body()
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let head_id = fgit_authority::authority_head_identity(&head_body)
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        let basis = fgit_chronicle::PublicationBasis::new(head_id, head_body);
        let canonical_keys = fgit_admission::merge::native::verifier_keys::read_all_at(
            &self.authority,
            request.authority(),
            &basis,
            &|| !request.is_live(),
        )
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;

        // Check live CapabilityRevocationGeneration too so revocation via
        // EITHER `fg agent verifier revoke` OR `fg agent revoke-capability`
        // refuses at the final publication gate!
        let mut cap_revoked: BTreeSet<[u8; 16]> = BTreeSet::new();
        let config = read_repository_incarnation_configuration_async(
            &self.authority,
            request.authority(),
            &basis.body().configuration_root,
        )
        .await
        .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
        if let Some(rev_root) = config.capability_revocation_root {
            let gen_id = capability_revocation_generation_id_from_root(&rev_root);
            let existing = read_capability_revocation_generation_by_id_async(
                &self.authority,
                request.authority(),
                gen_id,
            )
            .await
            .map_err(|err| AgentExecutionRefusal::Authority(err.to_string()))?;
            for id in existing.body().revoked_capability_ids() {
                cap_revoked.insert(*id);
            }
        }

        for pubkey in verifier_pubkeys {
            let key_id = derive_verifier_key_id(pubkey);
            if cap_revoked.contains(&key_id.to_be_bytes()) {
                return Err(AgentExecutionRefusal::VerifierAttestation(
                    VerifierAttestationRefusal::RevokedVerifierKey {
                        verifier_key_id: key_id,
                    },
                ));
            }
            let Some(snap) = canonical_keys.iter().find(|k| &k.public_key == pubkey) else {
                return Err(AgentExecutionRefusal::VerifierAttestation(
                    VerifierAttestationRefusal::VerifierKeyNotEnrolled {
                        verifier_key_id: key_id,
                    },
                ));
            };
            if !snap.is_active() {
                return Err(AgentExecutionRefusal::VerifierAttestation(
                    VerifierAttestationRefusal::RevokedVerifierKey {
                        verifier_key_id: key_id,
                    },
                ));
            }
            if !snap.permits_ecc() || !snap.permits_ref(target_ref) {
                return Err(AgentExecutionRefusal::VerifierAttestation(
                    VerifierAttestationRefusal::VerifierKeyOutOfScope {
                        verifier_key_id: key_id,
                        reason: format!(
                            "verifier key #{} does not authorize ECC publication on {}",
                            snap.number,
                            String::from_utf8_lossy(target_ref.as_bytes())
                        ),
                    },
                ));
            }
        }
        Ok(())
    }
}

fn server_fact_u128(domain: &[u8], parts: &[&[u8]]) -> u128 {
    let mut pre = Vec::with_capacity(domain.len() + 128);
    pre.extend_from_slice(domain);
    for part in parts {
        pre.extend_from_slice(&(part.len() as u64).to_be_bytes());
        pre.extend_from_slice(part);
    }
    u128_from_digest(&sha256_digest(&pre))
}

fn derive_server_producer_facts(
    incarnation: RepositoryIncarnationId,
    workspace_id: WorkspaceId,
    principal: PrincipalId,
    producer_pubkey: [u8; 32],
    sponsor_pubkey: [u8; 32],
    base_head_id: [u8; 32],
    workflow_blob_hex: &str,
) -> PartyFacts {
    let inc = incarnation.as_bytes();
    PartyFacts {
        workspace: Some(server_fact_u128(
            b"frankengit/server-producer-fact/workspace/v1\0",
            &[inc, workspace_id.as_bytes()],
        )),
        credentials: Some(server_fact_u128(
            b"frankengit/server-producer-fact/credentials/v1\0",
            &[inc, &producer_pubkey, principal.as_bytes()],
        )),
        model_harness: Some(server_fact_u128(
            b"frankengit/server-producer-fact/model-harness/v1\0",
            &[inc, &producer_pubkey, AGENT_EXECUTION_PROFILE.as_bytes()],
        )),
        context: Some(server_fact_u128(
            b"frankengit/server-producer-fact/context/v1\0",
            &[inc, &base_head_id, principal.as_bytes()],
        )),
        oracle: Some(server_fact_u128(
            b"frankengit/server-producer-fact/oracle/v1\0",
            &[inc, workflow_blob_hex.as_bytes()],
        )),
        sponsor: Some(server_fact_u128(
            b"frankengit/server-producer-fact/sponsor/v1\0",
            &[inc, &sponsor_pubkey, principal.as_bytes()],
        )),
        human: Some(server_fact_u128(
            b"frankengit/server-producer-fact/human/v1\0",
            &[inc, &sponsor_pubkey],
        )),
    }
}

fn enrolled_facts_to_party_facts(
    facts: fgit_forge::event::verifier_key::EnrolledVerifierFacts,
    shares_sponsor_principal: bool,
    producer_sponsor_fact: Option<u128>,
) -> PartyFacts {
    PartyFacts {
        workspace: facts.workspace,
        credentials: facts.credentials,
        model_harness: facts.model_harness,
        context: facts.context,
        oracle: facts.oracle,
        sponsor: if shares_sponsor_principal {
            producer_sponsor_fact
        } else {
            facts.sponsor
        },
        human: facts.human,
    }
}

struct SignedVerifierVerificationInput<'a> {
    tenant_id: TenantId,
    repository_id: RepositoryId,
    hash_algorithm: fgit_types::GitHashAlgorithm,
    ecc_id: [u8; 32],
    base_head: RepositoryAuthorityHeadId,
    proposed_closure_root: [u8; 32],
    check_report_sha256: [u8; 32],
    producer_pubkey: Option<[u8; 32]>,
    sponsor_pubkey: Option<[u8; 32]>,
    run_principal: PrincipalId,
    target_ref: &'a RefName,
    producer_facts: PartyFacts,
    current_epoch: u64,
    canonical_keys: &'a [fgit_forge::event::verifier_key::VerifierKeySnapshot],
    revocations: &'a fgit_agent::CurrentAuthorityCapabilityRevocationReceipt,
    envelopes: &'a [VerifierAttestationEnvelope],
}

struct VerifiedEnvelopeBatch {
    attestations: Vec<VerifierAttestation>,
    pubkeys: Vec<[u8; 32]>,
    key_labels: Vec<String>,
    unestablished_dimensions: Vec<String>,
    min_expires_at: Option<u64>,
}

fn verify_signed_verifier_envelopes(
    input: SignedVerifierVerificationInput<'_>,
) -> Result<VerifiedEnvelopeBatch, AgentExecutionRefusal> {
    let base_head_id = head_digest_bytes(&input.base_head)?;
    let mut revoked_keys = BTreeSet::new();
    let mut revoked_pubkeys = BTreeSet::new();
    let mut enrolled_verifiers = Vec::new();
    for snap in input.canonical_keys {
        let key_id = snap.verifier_key_id();
        if !snap.is_active() || input.revocations.is_revoked(CapabilityId::new(key_id)) {
            revoked_keys.insert(key_id);
            revoked_pubkeys.insert(snap.public_key);
        } else if snap.permits_ecc() && snap.permits_ref(input.target_ref) {
            let shares_sponsor = snap.sponsor_principal == Some(input.run_principal);
            enrolled_verifiers.push(EnrolledVerifierTrustRecord {
                verifier_key_id: key_id,
                public_key: snap.public_key,
                established_facts: enrolled_facts_to_party_facts(
                    snap.established_facts,
                    shares_sponsor,
                    input.producer_facts.sponsor,
                ),
            });
        }
    }
    for env in input.envelopes {
        if input
            .revocations
            .is_revoked(CapabilityId::new(env.payload.verifier_key_id))
        {
            revoked_keys.insert(env.payload.verifier_key_id);
        }
        if let Some(snap) = input
            .canonical_keys
            .iter()
            .find(|k| k.public_key == env.payload.verifier_pubkey && k.is_active())
            && (!snap.permits_ecc() || !snap.permits_ref(input.target_ref))
        {
            return Err(AgentExecutionRefusal::VerifierAttestation(
                VerifierAttestationRefusal::VerifierKeyOutOfScope {
                    verifier_key_id: env.payload.verifier_key_id,
                    reason: format!(
                        "verifier key #{} is not scoped for ECC on {}",
                        snap.number,
                        String::from_utf8_lossy(input.target_ref.as_bytes())
                    ),
                },
            ));
        }
    }
    let expectation = VerifierAttestationExpectation {
        tenant_id: *input.tenant_id.as_bytes(),
        repository_id: *input.repository_id.as_bytes(),
        hash_algorithm: input.hash_algorithm,
        ecc_id: input.ecc_id,
        base_head_id,
        proposed_closure_root: input.proposed_closure_root,
        required_check_receipt_digests: vec![input.check_report_sha256],
        producer_pubkey: input.producer_pubkey,
        sponsor_pubkey: input.sponsor_pubkey,
        enrolled_verifiers,
        revoked_verifier_keys: revoked_keys,
        revoked_verifier_pubkeys: revoked_pubkeys,
        current_epoch: input.current_epoch,
    };
    let mut attestations = Vec::with_capacity(input.envelopes.len());
    let mut pubkeys = Vec::with_capacity(input.envelopes.len());
    let mut key_labels = Vec::with_capacity(input.envelopes.len());
    let mut unestablished: BTreeSet<String> = BTreeSet::new();
    let mut min_expires_at: Option<u64> = None;
    for env in input.envelopes {
        let att = env
            .verify(&expectation)
            .map_err(AgentExecutionRefusal::VerifierAttestation)?;
        if let Some(snap) = input
            .canonical_keys
            .iter()
            .find(|k| k.public_key == env.payload.verifier_pubkey)
        {
            key_labels.push(format!(
                "verifier-key/{}:{:032x}",
                snap.number, env.payload.verifier_key_id
            ));
            for dim in snap.established_facts.unestablished_dimension_names() {
                unestablished.insert(dim.to_owned());
            }
        }
        pubkeys.push(env.payload.verifier_pubkey);
        min_expires_at = Some(match min_expires_at {
            Some(prev) => prev.min(env.payload.expires_at_epoch),
            None => env.payload.expires_at_epoch,
        });
        attestations.push(att);
    }
    Ok(VerifiedEnvelopeBatch {
        attestations,
        pubkeys,
        key_labels,
        unestablished_dimensions: unestablished.into_iter().collect(),
        min_expires_at,
    })
}

fn push_kv_str_array(out: &mut String, key: &str, values: &[String], comma: bool) {
    if comma {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push_str(":[");
    for (idx, val) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(out, val);
    }
    out.push(']');
}

fn push_kv_bool(out: &mut String, key: &str, value: bool, comma: bool) {
    if comma {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push(':');
    out.push_str(if value { "true" } else { "false" });
}
