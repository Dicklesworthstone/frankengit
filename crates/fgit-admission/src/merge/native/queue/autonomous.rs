//! Atomic queue-backed autonomous merge admission (Plan §25.9, `frankengit-ckw6`).
//!
//! Combines:
//! 1. Exact lost-response idempotent recovery (`tx_id` lookup before mutation);
//! 2. Explicit Asupersync cancellation checks (`request -> drain -> finalize`,
//!    zero leaked obligations);
//! 3. Live authority-head revalidation of target tip, policy epoch, sponsor &
//!    agent revocation state, native tree-diff paths/lines, exact-candidate CI
//!    checks, and 7-dimension verifier independence via
//!    [`fgit_policy::evaluate_autonomous_merge`];
//! 4. Single-RCR atomic landing through [`super::admit_landing_async`] (ref
//!    move + PR merge + queue batch formation/completion in ONE
//!    `RepositoryCommitRecord`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::{AsyncAuthorityStore, OutcomeLookup, TerminalOutcome};
use fgit_policy::{
    AutonomousMergeCandidateFacts, AutonomousMergeDecisionReceipt, AutonomousMergePolicy,
    AutonomousMergeRefusal, AutonomousPrincipalCredentials, AutonomousVerifierDimension,
    CandidateCheckObservation, evaluate_autonomous_merge,
};
use fgit_types::{AsciiSlug, GitOid, PolicyEpoch, PrincipalId};

use super::super::NativeMergeProjection;
use super::{QueueLandingCommand, admit_landing_async, landing_proposal};
use crate::{AdmissionContext, AdmissionError, AdmissionLimits};

/// Live canonical authority & native-diff facts observed at the exact landing
/// basis right before CAS publication. Never populated from PR prose.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutonomousLiveBasis {
    pub observed_target_tip: GitOid,
    pub observed_policy_epoch: PolicyEpoch,
    pub sponsor_revoked: bool,
    pub agent_revoked: bool,
    pub capability_epoch_valid: bool,
    /// Native tree-to-tree changed file paths computed from canonical Git objects.
    pub changed_paths: Vec<Vec<u8>>,
    /// Native diff line count (added + deleted) computed from canonical Git objects.
    pub changed_lines: u32,
}

/// Cryptographically bound ECC, verifier-independence, and exact-candidate CI
/// check inputs supplied with an autonomous queue landing request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutonomousLandingEvidence {
    pub sponsor_principal: PrincipalId,
    pub agent_principal: PrincipalId,
    pub ecc_commitment_digest: [u8; 32],
    pub ecc_commitments_intact: bool,
    pub ecc_subject_commit: GitOid,
    pub ecc_base_head: GitOid,
    pub verifier_independent_dimensions: BTreeSet<AutonomousVerifierDimension>,
    pub exact_candidate_checks: BTreeMap<AsciiSlug, CandidateCheckObservation>,
    pub autonomy_budget_used: u64,
    pub unresolved_security_findings: u64,
    pub rollback_rcr_attribution_ready: bool,
    /// Advisory-only model confidence score (`0..=1_000_000` ppm); structurally
    /// non-authoritative (`AGENTS.md` §8).
    pub advisory_model_score_ppm: Option<u32>,
    /// Explicitly fails closed if a caller attempts a model-score bypass.
    pub attempted_model_score_override: bool,
}

/// Complete request for policy-gated autonomous merge landing of one exact
/// merge-queue head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutonomousQueueLandingCommand {
    pub queue: QueueLandingCommand,
    pub policy: AutonomousMergePolicy,
    pub evidence: AutonomousLandingEvidence,
}

impl AutonomousQueueLandingCommand {
    /// Builds [`AutonomousMergeCandidateFacts`] against a live authority basis.
    #[must_use]
    pub fn build_facts(&self, live: &AutonomousLiveBasis) -> AutonomousMergeCandidateFacts {
        AutonomousMergeCandidateFacts {
            target_branch: self.queue.target_ref.clone(),
            expected_target_tip: self.queue.expected_target_tip,
            observed_target_tip: live.observed_target_tip,
            candidate_commit: self.queue.head_tip,
            expected_policy_epoch: self.queue.expected_policy_epoch,
            observed_policy_epoch: live.observed_policy_epoch,
            changed_paths: live.changed_paths.clone(),
            changed_lines: live.changed_lines,
            autonomy_budget_used: self.evidence.autonomy_budget_used,
            sponsor_principal: self.evidence.sponsor_principal,
            agent_principal: self.evidence.agent_principal,
            credentials: AutonomousPrincipalCredentials {
                sponsor_revoked: live.sponsor_revoked,
                agent_revoked: live.agent_revoked,
                capability_epoch_valid: live.capability_epoch_valid,
            },
            ecc_commitment_digest: self.evidence.ecc_commitment_digest,
            ecc_commitments_intact: self.evidence.ecc_commitments_intact,
            ecc_subject_commit: self.evidence.ecc_subject_commit,
            ecc_base_head: self.evidence.ecc_base_head,
            verifier_independent_dimensions: self.evidence.verifier_independent_dimensions.clone(),
            exact_candidate_checks: self.evidence.exact_candidate_checks.clone(),
            unresolved_security_findings: self.evidence.unresolved_security_findings,
            rollback_rcr_attribution_ready: self.evidence.rollback_rcr_attribution_ready,
            advisory_model_score_ppm: self.evidence.advisory_model_score_ppm,
            attempted_model_score_override: self.evidence.attempted_model_score_override,
        }
    }
}

/// Successful terminal decision + cryptographic policy decision receipt for an
/// autonomous merge queue landing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutonomousQueueLandingOutcome {
    pub terminal: TerminalOutcome,
    pub receipt: AutonomousMergeDecisionReceipt,
    /// `true` when an identical lost-response retry recovered the previously
    /// decided terminal outcome without re-executing or double-landing.
    pub recovered_existing: bool,
}

/// Fail-closed error returned when autonomous queue landing cannot proceed.
#[derive(Debug)]
pub enum AutonomousQueueLandingError {
    /// Policy evaluation refused admission before any authority mutation.
    PolicyRefused(AutonomousMergeRefusal),
    /// Request was cancelled cleanly via Asupersync cancellation boundary with
    /// zero leaked obligations or partial publication.
    Cancelled,
    /// Underlying canonical authority or merge-queue admission failure.
    Admission(AdmissionError),
}

impl fmt::Display for AutonomousQueueLandingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyRefused(err) => fmt::Display::fmt(err, f),
            Self::Cancelled => f.write_str("autonomous queue landing cancelled cleanly"),
            Self::Admission(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for AutonomousQueueLandingError {}

impl From<AutonomousMergeRefusal> for AutonomousQueueLandingError {
    fn from(value: AutonomousMergeRefusal) -> Self {
        Self::PolicyRefused(value)
    }
}

impl From<AdmissionError> for AutonomousQueueLandingError {
    fn from(value: AdmissionError) -> Self {
        Self::Admission(value)
    }
}

/// Admits a policy-gated autonomous merge queue landing atomically in ONE
/// `RepositoryCommitRecord` (`BatchFormed` + `MergeCommittedNative` +
/// `BatchLanded` + exact non-force ref move).
///
/// Revalidates every policy precondition against `live_basis` at the exact
/// authority-head CAS basis, recovers identical lost-response retries cleanly
/// without double-landing, and aborts cleanly on cancellation with zero leaked
/// obligations.
pub async fn admit_autonomous_landing_async<S, P, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    command: &AutonomousQueueLandingCommand,
    limits: AdmissionLimits,
    projection: &P,
    live_basis: &AutonomousLiveBasis,
    cancelled: &C,
) -> Result<AutonomousQueueLandingOutcome, AutonomousQueueLandingError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: NativeMergeProjection<S> + ?Sized,
    C: Fn() -> bool + Sync,
{
    if cancelled() {
        return Err(AutonomousQueueLandingError::Cancelled);
    }
    limits.validate()?;

    // 1. Derive the exact sealed transaction identity and check whether this
    //    exact idempotency key already reached an immutable terminal decision
    //    (lost-response retry recovery without double-landing).
    let (_, attempt) = landing_proposal(context, &command.queue)?;
    let (tx_id, _) = attempt.derive().map_err(|_| {
        AdmissionError::AsyncProjectionUnavailable(fgit_types::RefusalCode::EvidenceInvalid)
    })?;
    if let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
        store,
        cx,
        &context.head_key,
        context.tenant_id,
        context.repository_id,
        tx_id,
    )
    .await
    .map_err(AdmissionError::from)?
    {
        // Validate the command's sealed basis against its own policy so a
        // tampered retry cannot obtain a forged receipt on an old tx_id, while
        // an honest retry after target movement still recovers its immutable
        // terminal RCR cleanly.
        let sealed_basis = AutonomousLiveBasis {
            observed_target_tip: command.queue.expected_target_tip,
            observed_policy_epoch: command.queue.expected_policy_epoch,
            sponsor_revoked: false,
            agent_revoked: false,
            capability_epoch_valid: true,
            changed_paths: live_basis.changed_paths.clone(),
            changed_lines: live_basis.changed_lines,
        };
        let sealed_facts = command.build_facts(&sealed_basis);
        let receipt = evaluate_autonomous_merge(&command.policy, &sealed_facts)?;
        return Ok(AutonomousQueueLandingOutcome {
            terminal,
            receipt,
            recovered_existing: true,
        });
    }

    if cancelled() {
        return Err(AutonomousQueueLandingError::Cancelled);
    }

    // 2. Revalidate ALL preconditions at the exact live authority basis BEFORE
    //    submitting any mutation to the authority store.
    let live_facts = command.build_facts(live_basis);
    let receipt = evaluate_autonomous_merge(&command.policy, &live_facts)?;

    if cancelled() {
        return Err(AutonomousQueueLandingError::Cancelled);
    }

    // 3. Publish ref move + PR merge + queue batch completion in ONE atomic RCR.
    let terminal =
        admit_landing_async(store, cx, context, &command.queue, limits, projection).await?;

    Ok(AutonomousQueueLandingOutcome {
        terminal,
        receipt,
        recovered_existing: false,
    })
}
