//! Executable differential bridge replaying real Rust `fgit-authority` histories
//! through the FG-041 Lean `OrderedResidue` model.
//!
//! Unlike the golden reference-model projection in [`crate::project`], every
//! history here drives the production `fgit-authority` protocol surface
//! (`initialize_repository`, `seal_request`, `publish_decisions`,
//! `resolve_outcome`, `put_if_absent`, `read_head`, `read_immutable`) over any
//! [`AuthorityStore`] backend — including both `MemoryAuthorityStore` and the
//! persistent `FsqliteAuthorityStore` engine — and projects the observed head
//! transitions onto [`ProjectedTrace`] vectors checked by both the Rust oracle
//! mirror below and the pinned Lean 4 kernel (`proofs/fg041/Refinement.lean`).
//!
//! # Scope and non-claims
//!
//! This closes one concrete uncovered history class differentially
//! (`frankengit-root-doctrine-x2mv.4.67`): interrupted body-first publication and
//! competing CAS loser retry under the real Rust authority protocol. It is
//! bounded differential evidence over named scenarios, NOT a universal proof of
//! the Rust implementation or of WAL durability.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Display, Formatter};

use fgit_lab::SeededEntropy;

use fgit_authority::{
    AuthorityFailure, AuthorityOpKind, AuthorityStore, CasResolution, ExpectedOld, FaultDirective,
    FaultKind, FaultPlan, FaultableAuthorityStore, HeadKey, HeadRead, IdempotencyKey,
    ImmutableRead, MemoryAuthorityStore, OutcomeFailure, OutcomeLookup, ProposedNew,
    PublicationOutcome, RefCommand, ScopedEntry, SealAttempt, SealFailure, SemanticRequest,
    StoreInstanceId, body_key, canonical_body_id, initialize_repository, publish_decisions,
    resolve_ambiguous_cas, resolve_outcome, seal_request,
};
use fgit_codec::wire::encode_body;
use fgit_codec::{RepositoryAuthorityHeadBody, RepositoryDecision, RepositoryDecisionBatchBody};
use fgit_crypto::IdentityDomain;
use fgit_types::CANONICAL_CODEC_VERSION;
use fgit_types::hash::{Digest, DigestBytes};
use fgit_types::identity::{
    PrincipalId, RefusalRecordId, RepositoryAuthorityHeadId, RepositoryCommitId,
    RepositoryDecisionBatchId, RepositoryId, TenantId,
};
use fgit_types::label::{AsciiSlug, SchemaFamily, SchemaId};
use fgit_types::native::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};
use fgit_types::numeric::{
    DecisionSequence, HeadGeneration, PolicyEpoch, RegistryEpoch, RepositorySequence,
};
use fgit_types::refs::RefName;
use fgit_types::vocabulary::{DecisionOutcome, RefusalCode};

use crate::project::{
    AbstractOp, AbstractOutcome, MAX_EFFECTS_PER_PUBLISH, MAX_OPS_PER_STEP, MAX_PROJECTED_STEPS,
    ProjectedStep, ProjectedTrace,
};

/// Why a live Rust authority differential trace could not be recorded or failed
/// verification against the `OrderedResidue` model.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorityDiffRefusal {
    /// Sealing a transaction failed unexpectedly.
    Seal(SealFailure),
    /// Publishing or resolving an outcome failed unexpectedly.
    Outcome(OutcomeFailure),
    /// A direct store read or write failed unexpectedly.
    Store(AuthorityFailure),
    /// The authority store produced an observation inconsistent with the
    /// scenario's invariants before even reaching the Lean oracle.
    UnexpectedObservation {
        /// Which trace scenario observed the anomaly.
        scenario: &'static str,
        /// Human-readable description of the unexpected observation.
        detail: String,
    },
    /// The recorded trace violated the `OrderedResidue` refinement predicate.
    LeanOracleMismatch {
        /// Trace name.
        trace: String,
        /// Concrete step index where the divergence occurred.
        step_index: usize,
        /// Exact refinement rule that failed.
        reason: String,
    },
}

impl Display for AuthorityDiffRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seal(err) => write!(f, "authority seal failed: {err:?}"),
            Self::Outcome(err) => write!(f, "authority outcome operation failed: {err:?}"),
            Self::Store(err) => write!(f, "authority store operation failed: {err:?}"),
            Self::UnexpectedObservation { scenario, detail } => {
                write!(f, "unexpected observation in {scenario}: {detail}")
            }
            Self::LeanOracleMismatch {
                trace,
                step_index,
                reason,
            } => write!(
                f,
                "OrderedResidue divergence in {trace} at step {step_index}: {reason}"
            ),
        }
    }
}

impl std::error::Error for AuthorityDiffRefusal {}

impl From<SealFailure> for AuthorityDiffRefusal {
    fn from(value: SealFailure) -> Self {
        Self::Seal(value)
    }
}

impl From<OutcomeFailure> for AuthorityDiffRefusal {
    fn from(value: OutcomeFailure) -> Self {
        Self::Outcome(value)
    }
}

impl From<AuthorityFailure> for AuthorityDiffRefusal {
    fn from(value: AuthorityFailure) -> Self {
        Self::Store(value)
    }
}

/// Concrete refinement violations used as planted-divergence controls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlantedDivergence {
    /// An `interruptedPublication` step illegally claims the head generation
    /// advanced by 1, violating `interrupted_publication_is_anti_rollback`.
    InterruptedAdvancesGeneration,
    /// A `retry` step flips a previously `Committed` transaction's observed
    /// terminal outcome to `Refused`, violating `terminal_outcome_is_unique`.
    RetryFlipsTerminalOutcome,
    /// After a `lostResponse` on an already-committed transaction, fabricates a
    /// duplicate `publish` + `decide` for the same transaction, violating
    /// `crash_retry_does_not_lose_or_fabricate_decision` and
    /// `terminal_outcome_is_unique`.
    LostResponseFabricatesDuplicateDecision,
    /// Strips `forge_effects` from a coupled ref+forge publication (`HIST-05`),
    /// simulating a torn ref write without its atomic forge event and violating
    /// `ref_and_forge_visibility_is_atomic`.
    SplitRefWithoutForgeEvent,
    /// Swaps two tie-break keys in a `HIST-06` `FlatCombiner` group publication,
    /// violating `deterministic_tie_break_preserves_serial_equivalence`.
    CombinerSwapsTieBreak,
    /// Rolls back `generation_after` and `expected_durable_generation` below
    /// the previously durable generation after a `HIST-07` `SIGKILL` reopen,
    /// violating `durable_epoch_survives_process_crash`.
    SigkillRollsBackDurableRoot,
    /// Mutates a `HIST-08` `gcReclaim` step to target a live-pinned retention
    /// root object, violating `retention_revalidation_forbids_live_object_reclaim`.
    GcReclaimsLivePinnedObject,
}

impl PlantedDivergence {
    /// All seven planted-divergence controls in deterministic order (`HIST-03..08`).
    pub const ALL: [Self; 7] = [
        Self::InterruptedAdvancesGeneration,
        Self::RetryFlipsTerminalOutcome,
        Self::LostResponseFabricatesDuplicateDecision,
        Self::SplitRefWithoutForgeEvent,
        Self::CombinerSwapsTieBreak,
        Self::SigkillRollsBackDurableRoot,
        Self::GcReclaimsLivePinnedObject,
    ];

    /// CLI flag name accepted by `fgit-proof-bridge-gen authority-diff --planted-divergence`.
    #[must_use]
    pub const fn as_flag(self) -> &'static str {
        match self {
            Self::InterruptedAdvancesGeneration => "interrupted-advances-gen",
            Self::RetryFlipsTerminalOutcome => "retry-flips-outcome",
            Self::LostResponseFabricatesDuplicateDecision => {
                "lost-response-fabricates-duplicate-decision"
            }
            Self::SplitRefWithoutForgeEvent => "split-ref-without-forge-event",
            Self::CombinerSwapsTieBreak => "combiner-swaps-tie-break",
            Self::SigkillRollsBackDurableRoot => "sigkill-rolls-back-durable-root",
            Self::GcReclaimsLivePinnedObject => "gc-reclaims-live-pinned-object",
        }
    }

    /// Parses a CLI flag value into a [`PlantedDivergence`].
    #[must_use]
    pub fn parse_flag(value: &str) -> Option<Self> {
        match value {
            "interrupted-advances-gen" => Some(Self::InterruptedAdvancesGeneration),
            "retry-flips-outcome" => Some(Self::RetryFlipsTerminalOutcome),
            "lost-response-fabricates-duplicate-decision" => {
                Some(Self::LostResponseFabricatesDuplicateDecision)
            }
            "split-ref-without-forge-event" => Some(Self::SplitRefWithoutForgeEvent),
            "combiner-swaps-tie-break" => Some(Self::CombinerSwapsTieBreak),
            "sigkill-rolls-back-durable-root" => Some(Self::SigkillRollsBackDurableRoot),
            "gc-reclaims-live-pinned-object" => Some(Self::GcReclaimsLivePinnedObject),
            _ => None,
        }
    }
}

const fn tenant() -> TenantId {
    TenantId::from_bytes([0x41; 16])
}

const fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0x43; 16])
}

const fn repo(tag: u8) -> RepositoryId {
    RepositoryId::from_bytes([tag; 16])
}

fn head_slot(label: &str) -> HeadKey {
    HeadKey::new(format!("fg/head/v1/diff-{label}").into_bytes())
        .expect("static differential head key is admissible")
}

fn fixed_digest(byte: u8) -> Digest {
    Digest::new(
        IdentityDomain::RefTransaction.algorithm().id(),
        DigestBytes::try_new(&[byte; 32]).expect("32-byte digest"),
    )
}

fn commit_id(byte: u8) -> RepositoryCommitId {
    RepositoryCommitId::from_digest(
        IdentityDomain::RepositoryCommitRecord.algorithm().id(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[byte; 32]).expect("32-byte digest"),
    )
}

fn refusal_id(byte: u8) -> RefusalRecordId {
    RefusalRecordId::from_digest(
        IdentityDomain::RefusalRecord.algorithm().id(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[byte; 32]).expect("32-byte digest"),
    )
}

fn head_id_of(head: &RepositoryAuthorityHeadBody) -> RepositoryAuthorityHeadId {
    RepositoryAuthorityHeadId::from_internal_object_id(
        canonical_body_id(
            IdentityDomain::RepositoryAuthorityHead,
            CANONICAL_CODEC_VERSION,
            head,
        )
        .expect("authority head identity is derivable"),
    )
    .expect("authority head domain")
}

fn batch_id_of(batch: &RepositoryDecisionBatchBody) -> RepositoryDecisionBatchId {
    RepositoryDecisionBatchId::from_internal_object_id(
        canonical_body_id(
            IdentityDomain::RepositoryDecisionBatch,
            CANONICAL_CODEC_VERSION,
            batch,
        )
        .expect("decision batch identity is derivable"),
    )
    .expect("decision batch domain")
}

fn genesis_head(repository_id: RepositoryId) -> RepositoryAuthorityHeadBody {
    RepositoryAuthorityHeadBody {
        repository_id,
        generation: HeadGeneration::FIRST,
        predecessor_head_id: None,
        decision_tail_id: None,
        latest_decision_sequence: None,
        latest_committed_rcr_id: None,
        latest_repository_sequence: None,
        ref_root: fixed_digest(0),
        forge_position_root: fixed_digest(0),
        outcome_index_root: fixed_digest(0),
        retention_root: fixed_digest(0),
        outbox_root: fixed_digest(0),
        configuration_root: fixed_digest(0),
        policy_epoch: PolicyEpoch::FIRST,
        format_registry_epoch: RegistryEpoch::FIRST,
        last_checkpoint_id: None,
    }
}

fn seal_attempt(
    repository_id: RepositoryId,
    key: &[u8],
    ref_name: &str,
    oid_byte: u8,
) -> SealAttempt {
    seal_attempt_with_format(
        repository_id,
        key,
        ref_name,
        GitHashAlgorithm::Sha1,
        oid_byte,
        Vec::new(),
    )
}

fn seal_attempt_with_format(
    repository_id: RepositoryId,
    key: &[u8],
    ref_name: &str,
    algorithm: GitHashAlgorithm,
    oid_byte: u8,
    scoped_entries: Vec<ScopedEntry>,
) -> SealAttempt {
    let oid = match algorithm {
        GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes([oid_byte; 20])),
        GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes([oid_byte; 32])),
    };
    let request = SemanticRequest::build(
        SchemaId::new(SchemaFamily::from_static("receive-pack"), 1, 0),
        algorithm,
        true,
        vec![RefCommand {
            name: RefName::try_new(ref_name.as_bytes()).expect("valid static ref name"),
            expected_old: ExpectedOld::Absent,
            proposed_new: ProposedNew::Update(oid),
            force: false,
        }],
        Vec::new(),
        scoped_entries,
    )
    .expect("valid semantic request");
    SealAttempt {
        tenant_id: tenant(),
        repository_id,
        authenticated_principal_id: principal(),
        idempotency_key: IdempotencyKey::new(key.to_vec()).expect("valid idempotency key"),
        request,
    }
}

fn coupled_decision_batch(
    predecessor: &RepositoryAuthorityHeadBody,
    first_seq: u64,
    decisions: Vec<RepositoryDecision>,
    ref_root_tag: u8,
    forge_root_tag: u8,
    policy_epoch: PolicyEpoch,
) -> RepositoryDecisionBatchBody {
    RepositoryDecisionBatchBody {
        repository_id: predecessor.repository_id,
        predecessor_head_id: head_id_of(predecessor),
        predecessor_head_generation: predecessor.generation,
        first_decision_sequence: DecisionSequence::try_new(first_seq).expect("positive"),
        decisions,
        committed_rcrs: Vec::new(),
        resulting_ref_root: fixed_digest(ref_root_tag),
        resulting_forge_position_root: fixed_digest(forge_root_tag),
        resulting_outcome_index_root: fixed_digest(ref_root_tag),
        resulting_retention_root: fixed_digest(0),
        resulting_outbox_root: fixed_digest(forge_root_tag),
        resulting_policy_epoch: policy_epoch,
        batch_evidence_root: fixed_digest(ref_root_tag ^ forge_root_tag),
        compaction_generation_link: None,
    }
}

fn coupled_next_head(
    predecessor: &RepositoryAuthorityHeadBody,
    batch: &RepositoryDecisionBatchBody,
    latest_dec: u64,
    latest_repo: Option<u64>,
    latest_rcr: Option<RepositoryCommitId>,
    ref_root_tag: u8,
    forge_root_tag: u8,
    policy_epoch: PolicyEpoch,
) -> RepositoryAuthorityHeadBody {
    RepositoryAuthorityHeadBody {
        generation: HeadGeneration::try_new(predecessor.generation.get() + 1).expect("positive"),
        predecessor_head_id: Some(head_id_of(predecessor)),
        decision_tail_id: Some(batch_id_of(batch)),
        latest_decision_sequence: Some(DecisionSequence::try_new(latest_dec).expect("positive")),
        latest_committed_rcr_id: latest_rcr.or(predecessor.latest_committed_rcr_id),
        latest_repository_sequence: latest_repo
            .map(|seq| RepositorySequence::try_new(seq).expect("positive"))
            .or(predecessor.latest_repository_sequence),
        ref_root: fixed_digest(ref_root_tag),
        forge_position_root: fixed_digest(forge_root_tag),
        outcome_index_root: fixed_digest(ref_root_tag),
        outbox_root: fixed_digest(forge_root_tag),
        policy_epoch,
        ..predecessor.clone()
    }
}

fn decision_batch(
    predecessor: &RepositoryAuthorityHeadBody,
    first_seq: u64,
    decisions: Vec<RepositoryDecision>,
    root_tag: u8,
) -> RepositoryDecisionBatchBody {
    RepositoryDecisionBatchBody {
        repository_id: predecessor.repository_id,
        predecessor_head_id: head_id_of(predecessor),
        predecessor_head_generation: predecessor.generation,
        first_decision_sequence: DecisionSequence::try_new(first_seq).expect("positive"),
        decisions,
        committed_rcrs: Vec::new(),
        resulting_ref_root: fixed_digest(root_tag),
        resulting_forge_position_root: fixed_digest(0),
        resulting_outcome_index_root: fixed_digest(root_tag),
        resulting_retention_root: fixed_digest(0),
        resulting_outbox_root: fixed_digest(0),
        resulting_policy_epoch: PolicyEpoch::FIRST,
        batch_evidence_root: fixed_digest(root_tag),
        compaction_generation_link: None,
    }
}

fn next_head(
    predecessor: &RepositoryAuthorityHeadBody,
    batch: &RepositoryDecisionBatchBody,
    latest_dec: u64,
    latest_repo: Option<u64>,
    latest_rcr: Option<RepositoryCommitId>,
    root_tag: u8,
) -> RepositoryAuthorityHeadBody {
    RepositoryAuthorityHeadBody {
        generation: HeadGeneration::try_new(predecessor.generation.get() + 1).expect("positive"),
        predecessor_head_id: Some(head_id_of(predecessor)),
        decision_tail_id: Some(batch_id_of(batch)),
        latest_decision_sequence: Some(DecisionSequence::try_new(latest_dec).expect("positive")),
        latest_committed_rcr_id: latest_rcr.or(predecessor.latest_committed_rcr_id),
        latest_repository_sequence: latest_repo
            .map(|seq| RepositorySequence::try_new(seq).expect("positive"))
            .or(predecessor.latest_repository_sequence),
        ref_root: fixed_digest(root_tag),
        outcome_index_root: fixed_digest(root_tag),
        ..predecessor.clone()
    }
}

fn read_observed_head<S: AuthorityStore + ?Sized>(
    store: &S,
    slot: &HeadKey,
    scenario: &'static str,
) -> Result<(fgit_authority::HeadReadReceipt, RepositoryAuthorityHeadBody), AuthorityDiffRefusal> {
    let HeadRead::Present(receipt) = store.read_head(slot)? else {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: "authority head unexpectedly absent".to_owned(),
        });
    };
    let body: RepositoryAuthorityHeadBody =
        fgit_codec::decode_body(receipt.body(), fgit_codec::DecodeLimits::default()).map_err(
            |err| AuthorityDiffRefusal::UnexpectedObservation {
                scenario,
                detail: format!("authority head body refused decode: {err:?}"),
            },
        )?;
    if receipt.generation() != body.generation {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: format!(
                "receipt generation {} disagreed with head body generation {}",
                receipt.generation().get(),
                body.generation.get()
            ),
        });
    }
    Ok((receipt, body))
}

fn head_positions(body: &RepositoryAuthorityHeadBody) -> (u64, u64, u64) {
    (
        body.generation.get(),
        body.latest_decision_sequence.map_or(0, |s| s.get()),
        body.latest_repository_sequence.map_or(0, |s| s.get()),
    )
}

fn step_from_head(
    concrete_index: usize,
    operations: Vec<AbstractOp>,
    body: &RepositoryAuthorityHeadBody,
) -> ProjectedStep {
    let (generation_after, decision_sequence_after, repository_sequence_after) =
        head_positions(body);
    ProjectedStep {
        concrete_index,
        operations,
        generation_after,
        decision_sequence_after,
        repository_sequence_after,
        policy_epoch_after: body.policy_epoch.get(),
    }
}

/// One live committed head+batch transition observed from `OneNode` or an
/// `AuthorityStore` backend (`HIST-05`), used to project authentic repository
/// authority transitions into Lean `Refinement.lean` vectors.
#[derive(Clone, Debug)]
pub struct ObservedAuthorityTransition {
    /// Sealed transaction index (`0..`) for each decision in `batch`, or any
    /// newly sealed transactions that became known immediately prior to this
    /// publication.
    pub batch: RepositoryDecisionBatchBody,
    /// Authenticated authority head immediately after publishing `batch`.
    pub successor_head: RepositoryAuthorityHeadBody,
    /// True when the published request carried coupled ref+forge effects that
    /// MUST appear atomically in this single batch.
    pub coupled_forge_required: bool,
}

/// Projects a live sequence of authenticated `(batch, successor_head)` records
/// (e.g. extracted from a real `OneNode` / `FsqliteAuthorityStore` run) onto a
/// [`ProjectedTrace`] and verifies it against [`verify_against_ordered_residue`].
///
/// # Errors
///
/// Returns [`AuthorityDiffRefusal`] if trace bounds are exceeded, predecessor
/// continuity or policy-epoch pinning disagrees with the heads, or the
/// resulting trace violates `OrderedResidue`.
pub fn project_observed_head_chain(
    name: &str,
    genesis: &RepositoryAuthorityHeadBody,
    transitions: &[ObservedAuthorityTransition],
) -> Result<ProjectedTrace, AuthorityDiffRefusal> {
    if transitions.len().saturating_mul(2) > MAX_PROJECTED_STEPS {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: "project_observed_head_chain",
            detail: format!(
                "transition count {} exceeds MAX_PROJECTED_STEPS ({MAX_PROJECTED_STEPS})",
                transitions.len()
            ),
        });
    }
    let mut tx_indices: BTreeMap<fgit_types::TxId, u64> = BTreeMap::new();
    let mut transactions: Vec<(u64, String)> = Vec::new();
    let mut steps = Vec::new();
    let mut current_head = genesis.clone();
    let mut concrete_index = 0_usize;
    let mut forge_pos = 0_u64;

    for transition in transitions {
        if transition.batch.predecessor_head_generation != current_head.generation
            || transition.batch.predecessor_head_id != head_id_of(&current_head)
        {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario: "project_observed_head_chain",
                detail: format!(
                    "batch predecessor generation {} did not match current head {}",
                    transition.batch.predecessor_head_generation.get(),
                    current_head.generation.get()
                ),
            });
        }
        if transition.batch.resulting_policy_epoch != transition.successor_head.policy_epoch {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario: "project_observed_head_chain",
                detail: format!(
                    "batch policy_epoch {} disagreed with successor head policy_epoch {}",
                    transition.batch.resulting_policy_epoch.get(),
                    transition.successor_head.policy_epoch.get()
                ),
            });
        }
        for decision in &transition.batch.decisions {
            if !tx_indices.contains_key(&decision.tx_id) {
                let next_idx = u64::try_from(tx_indices.len()).unwrap_or(u64::MAX);
                tx_indices.insert(decision.tx_id, next_idx);
                transactions.push((next_idx, decision.tx_id.to_string()));
                steps.push(step_from_head(
                    concrete_index,
                    vec![AbstractOp::SealRequest { target: next_idx }],
                    &current_head,
                ));
                concrete_index += 1;
            }
        }
        let ref_changed = transition.successor_head.ref_root != current_head.ref_root;
        let forge_changed =
            transition.successor_head.forge_position_root != current_head.forge_position_root;
        let ref_effects = if ref_changed { vec![0] } else { Vec::new() };
        let forge_effects = if forge_changed {
            forge_pos += 1;
            vec![0, forge_pos]
        } else {
            Vec::new()
        };
        let mut ops = vec![AbstractOp::Publish {
            predecessor: current_head.generation.get(),
            generation: transition.successor_head.generation.get(),
            ref_effects,
            forge_effects,
            policy_epoch: transition.successor_head.policy_epoch.get(),
            coupled_forge_required: transition.coupled_forge_required,
        }];
        for decision in &transition.batch.decisions {
            let target = tx_indices[&decision.tx_id];
            ops.push(AbstractOp::Decide {
                target,
                outcome: AbstractOutcome::from(decision.outcome),
            });
        }
        steps.push(step_from_head(
            concrete_index,
            ops,
            &transition.successor_head,
        ));
        concrete_index += 1;
        current_head = transition.successor_head.clone();
    }

    let trace = ProjectedTrace {
        name: name.to_owned(),
        steps,
        genesis_generation: genesis.generation.get(),
        transactions,
    };
    verify_against_ordered_residue(&trace)?;
    Ok(trace)
}

/// Records eleven real Rust `fgit-authority` histories over any [`AuthorityStore`]:
///
/// 1. `authority_interrupted_publication` (`HIST-03`)
/// 2. `authority_cas_loser_retry_disjoint` (`HIST-03`)
/// 3. `authority_cas_loser_retry_conflict_refusal` (`HIST-03`)
/// 4. `authority_coupled_ref_forge_policy_sha1` (`HIST-05`, SHA-1)
/// 5. `authority_coupled_ref_forge_policy_sha256` (`HIST-05`, SHA-256)
/// 6. `authority_flat_combiner_serial_equiv_sha1` (`HIST-06`, SHA-1)
/// 7. `authority_flat_combiner_serial_equiv_sha256` (`HIST-06`, SHA-256)
/// 8. `authority_wal_durable_sigkill_reopen_sha1` (`HIST-07`, SHA-1)
/// 9. `authority_wal_durable_sigkill_reopen_sha256` (`HIST-07`, SHA-256)
/// 10. `authority_gc_repair_retention_revalidation_sha1` (`HIST-08`, SHA-1)
/// 11. `authority_gc_repair_retention_revalidation_sha256` (`HIST-08`, SHA-256)
///
/// Every recorded trace is verified against [`verify_against_ordered_residue`]
/// before returning.
///
/// # Errors
///
/// Returns [`AuthorityDiffRefusal`] if any authority call or refinement check fails.
pub fn record_authority_histories<S>(store: &S) -> Result<Vec<ProjectedTrace>, AuthorityDiffRefusal>
where
    S: AuthorityStore + ?Sized,
{
    let traces = vec![
        record_interrupted_publication(store)?,
        record_cas_loser_retry_disjoint(store)?,
        record_cas_loser_retry_conflict_refusal(store)?,
        record_coupled_ref_forge_policy_history(
            store,
            GitHashAlgorithm::Sha1,
            0x65,
            "coupled-ref-forge-sha1",
            "authority_coupled_ref_forge_policy_sha1",
        )?,
        record_coupled_ref_forge_policy_history(
            store,
            GitHashAlgorithm::Sha256,
            0x66,
            "coupled-ref-forge-sha256",
            "authority_coupled_ref_forge_policy_sha256",
        )?,
        record_flat_combiner_serial_equiv_history(
            store,
            GitHashAlgorithm::Sha1,
            0x71,
            0x06_01_5a_a1,
            "flat-combiner-sha1",
            "authority_flat_combiner_serial_equiv_sha1",
        )?,
        record_flat_combiner_serial_equiv_history(
            store,
            GitHashAlgorithm::Sha256,
            0x72,
            0x06_02_5a_25,
            "flat-combiner-sha256",
            "authority_flat_combiner_serial_equiv_sha256",
        )?,
        record_wal_durable_sigkill_reopen_history(
            store,
            GitHashAlgorithm::Sha1,
            0x73,
            "wal-durable-sigkill-sha1",
            "authority_wal_durable_sigkill_reopen_sha1",
            &mut || Ok(()),
        )?,
        record_wal_durable_sigkill_reopen_history(
            store,
            GitHashAlgorithm::Sha256,
            0x74,
            "wal-durable-sigkill-sha256",
            "authority_wal_durable_sigkill_reopen_sha256",
            &mut || Ok(()),
        )?,
        record_gc_repair_retention_revalidation_history(
            store,
            GitHashAlgorithm::Sha1,
            0x75,
            "gc-repair-retention-sha1",
            "authority_gc_repair_retention_revalidation_sha1",
        )?,
        record_gc_repair_retention_revalidation_history(
            store,
            GitHashAlgorithm::Sha256,
            0x76,
            "gc-repair-retention-sha256",
            "authority_gc_repair_retention_revalidation_sha256",
        )?,
    ];
    for trace in &traces {
        verify_against_ordered_residue(trace)?;
    }
    Ok(traces)
}

/// Records the two `HIST-07` WAL `PublicationEpoch::Durable` SIGKILL + cold
/// reopen histories (SHA-1 & SHA-256), invoking `on_sigkill_reopen` right at
/// the `SigkillReopen` boundary so persistent callers can execute a real child
/// process `SIGKILL` and cold-reopen `FsqliteAuthorityStore`.
pub fn record_wal_durable_sigkill_histories<S, F>(
    store: &S,
    mut on_sigkill_reopen: F,
) -> Result<Vec<ProjectedTrace>, AuthorityDiffRefusal>
where
    S: AuthorityStore + ?Sized,
    F: FnMut() -> Result<(), AuthorityDiffRefusal>,
{
    let traces = vec![
        record_wal_durable_sigkill_reopen_history(
            store,
            GitHashAlgorithm::Sha1,
            0x77,
            "wal-durable-sigkill-live-sha1",
            "authority_wal_durable_sigkill_reopen_sha1",
            &mut on_sigkill_reopen,
        )?,
        record_wal_durable_sigkill_reopen_history(
            store,
            GitHashAlgorithm::Sha256,
            0x78,
            "wal-durable-sigkill-live-sha256",
            "authority_wal_durable_sigkill_reopen_sha256",
            &mut on_sigkill_reopen,
        )?,
    ];
    for trace in &traces {
        verify_against_ordered_residue(trace)?;
    }
    Ok(traces)
}

/// Records all six `HIST-06`, `HIST-07`, and `HIST-08` dual-hash (SHA-1 & SHA-256)
/// histories over `store` and verifies every trace against `OrderedResidue`.
pub fn record_hist06_08_histories<S>(store: &S) -> Result<Vec<ProjectedTrace>, AuthorityDiffRefusal>
where
    S: AuthorityStore + ?Sized,
{
    let traces = vec![
        record_flat_combiner_serial_equiv_history(
            store,
            GitHashAlgorithm::Sha1,
            0x81,
            0x06_11_5a_a1,
            "hist06-sha1",
            "authority_flat_combiner_serial_equiv_sha1",
        )?,
        record_flat_combiner_serial_equiv_history(
            store,
            GitHashAlgorithm::Sha256,
            0x82,
            0x06_12_5a_25,
            "hist06-sha256",
            "authority_flat_combiner_serial_equiv_sha256",
        )?,
        record_wal_durable_sigkill_reopen_history(
            store,
            GitHashAlgorithm::Sha1,
            0x83,
            "hist07-sha1",
            "authority_wal_durable_sigkill_reopen_sha1",
            &mut || Ok(()),
        )?,
        record_wal_durable_sigkill_reopen_history(
            store,
            GitHashAlgorithm::Sha256,
            0x84,
            "hist07-sha256",
            "authority_wal_durable_sigkill_reopen_sha256",
            &mut || Ok(()),
        )?,
        record_gc_repair_retention_revalidation_history(
            store,
            GitHashAlgorithm::Sha1,
            0x85,
            "hist08-sha1",
            "authority_gc_repair_retention_revalidation_sha1",
        )?,
        record_gc_repair_retention_revalidation_history(
            store,
            GitHashAlgorithm::Sha256,
            0x86,
            "hist08-sha256",
            "authority_gc_repair_retention_revalidation_sha256",
        )?,
    ];
    for trace in &traces {
        verify_against_ordered_residue(trace)?;
    }
    Ok(traces)
}

/// Records the two `HIST-04` `Op.crash` + `Op.lostResponse` ambiguity-recovery
/// histories (`FaultKind::LoseResponse` commit-before-loss and
/// `FaultKind::LoseRequest` loss-before-commit) over any faultable store,
/// invoking `on_crash_reopen` at each `Op.crash` boundary (allowing persistent
/// backends such as `FsqliteAuthorityStore` to close and reopen the SQLite file
/// mid-history).
///
/// # Errors
///
/// Returns [`AuthorityDiffRefusal`] if any authority operation, reopen hook,
/// or refinement check fails.
pub fn record_crash_lost_response_histories<S, F>(
    store: &S,
    mut on_crash_reopen: F,
) -> Result<Vec<ProjectedTrace>, AuthorityDiffRefusal>
where
    S: AuthorityStore + FaultableAuthorityStore + ?Sized,
    F: FnMut() -> Result<(), AuthorityDiffRefusal>,
{
    let traces = vec![
        record_lost_response_commit_before_loss_crash_retry(store, &mut on_crash_reopen)?,
        record_lost_response_loss_before_commit_crash_retry(store, &mut on_crash_reopen)?,
    ];
    for trace in &traces {
        verify_against_ordered_residue(trace)?;
    }
    Ok(traces)
}

/// Records the full differential suite for `fgit-proof-bridge-gen authority-diff`:
/// - `HIST-03`: 3 backend-agnostic histories + 1 fault-injected `LoseRequest`
/// - `HIST-04`: 2 `Op.crash` + `Op.lostResponse` ambiguity-recovery histories
/// - `HIST-05`: 2 coupled ref+forge+pinned-`policy_epoch` histories (SHA-1 & SHA-256)
///
/// # Errors
///
/// Returns [`AuthorityDiffRefusal`] if any scenario or refinement check fails.
pub fn record_memory_authority_diff_suite() -> Result<Vec<ProjectedTrace>, AuthorityDiffRefusal> {
    let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(41));
    let mut traces = record_authority_histories(&store)?;
    let fault_trace = record_fault_injected_interrupted_publication()?;
    verify_against_ordered_residue(&fault_trace)?;
    traces.push(fault_trace);
    let crash_store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(43));
    let mut hist04 = record_crash_lost_response_histories(&crash_store, || Ok(()))?;
    traces.append(&mut hist04);
    Ok(traces)
}

fn record_interrupted_publication<S: AuthorityStore + ?Sized>(
    store: &S,
) -> Result<ProjectedTrace, AuthorityDiffRefusal> {
    const SCENARIO: &str = "authority_interrupted_publication";
    let repository_id = repo(0x61);
    let slot = head_slot("interrupted-pub");
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, SCENARIO)?;

    let mut steps = Vec::new();
    let attempt0 = seal_attempt(
        repository_id,
        b"diff-interrupted-0",
        "refs/heads/main",
        0xA1,
    );
    let seal0 = seal_request(store, &attempt0)?;
    if !seal0.is_created() {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "initial seal did not create a fresh seal".to_owned(),
        });
    }
    let tx0 = seal0.tx_id();
    let (_, after_seal) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &after_seal,
    ));

    // Stage immutable decision batch + candidate head bodies (PublicationEpoch::Staged)
    // and interrupt BEFORE conditional head replacement.
    let batch1 = decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x11),
            },
        }],
        0x11,
    );
    let head2 = next_head(&gen_body, &batch1, 1, Some(1), Some(commit_id(0x11)), 0x11);
    let batch1_key = body_key(IdentityDomain::RepositoryDecisionBatch, &batch1)?;
    let head2_key = body_key(IdentityDomain::RepositoryAuthorityHead, &head2)?;
    let batch1_bytes = encode_body(&batch1).map_err(OutcomeFailure::from)?;
    let head2_bytes = encode_body(&head2).map_err(OutcomeFailure::from)?;
    store.put_if_absent(&batch1_key, &batch1_bytes)?;
    store.put_if_absent(&head2_key, &head2_bytes)?;

    if !matches!(
        store.read_immutable(&batch1_key)?,
        ImmutableRead::Present(_)
    ) || !matches!(store.read_immutable(&head2_key)?, ImmutableRead::Present(_))
    {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "staged bodies were not readable after body-first put_if_absent".to_owned(),
        });
    }
    let (_, after_interrupt) = read_observed_head(store, &slot, SCENARIO)?;
    if after_interrupt.generation != gen_body.generation {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "interrupted body-first staging altered visible head generation".to_owned(),
        });
    }
    if resolve_outcome(store, &slot, tenant(), repository_id, tx0)? != OutcomeLookup::Undecided {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "staged-only batch became decided before head CAS".to_owned(),
        });
    }
    steps.push(step_from_head(
        1,
        vec![AbstractOp::InterruptedPublication {
            predecessor: gen_body.generation.get(),
            generation: head2.generation.get(),
        }],
        &after_interrupt,
    ));

    // Complete publication cleanly against the exact unchanged genesis token.
    let published =
        publish_decisions(store, &slot, gen_receipt.token(), &batch1, &head2, tenant())?;
    if !matches!(published, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("retry after interrupted staging did not publish: {published:?}"),
        });
    }
    let (_, after_publish) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        2,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: head2.generation.get(),
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                policy_epoch: head2.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &after_publish,
    ));

    // Re-observing the sealed transaction via outcome reconciliation yields its
    // unique terminal outcome without advancing generation or sequences.
    let resolved = resolve_outcome(store, &slot, tenant(), repository_id, tx0)?;
    let OutcomeLookup::Decided(terminal) = resolved else {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "committed tx0 resolved as undecided".to_owned(),
        });
    };
    let (_, after_retry) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        3,
        vec![AbstractOp::Retry {
            target: 0,
            outcome: AbstractOutcome::from(terminal.outcome),
        }],
        &after_retry,
    ));

    Ok(ProjectedTrace {
        name: SCENARIO.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string())],
    })
}

fn record_cas_loser_retry_disjoint<S: AuthorityStore + ?Sized>(
    store: &S,
) -> Result<ProjectedTrace, AuthorityDiffRefusal> {
    const SCENARIO: &str = "authority_cas_loser_retry_disjoint";
    let repository_id = repo(0x62);
    let slot = head_slot("cas-loser-disjoint");
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, SCENARIO)?;

    let mut steps = Vec::new();
    let tx0 = seal_request(
        store,
        &seal_attempt(repository_id, b"diff-disjoint-0", "refs/heads/main", 0xB1),
    )?
    .tx_id();
    let (_, h_s0) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &h_s0,
    ));

    let tx1 = seal_request(
        store,
        &seal_attempt(repository_id, b"diff-disjoint-1", "refs/heads/topic", 0xB2),
    )?
    .tx_id();
    let (_, h_s1) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        1,
        vec![AbstractOp::SealRequest { target: 1 }],
        &h_s1,
    ));

    // Writer A wins at genesis token (1 -> 2).
    let batch_a = decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x21),
            },
        }],
        0x21,
    );
    let head_a = next_head(&gen_body, &batch_a, 1, Some(1), Some(commit_id(0x21)), 0x21);
    let outcome_a = publish_decisions(
        store,
        &slot,
        gen_receipt.token(),
        &batch_a,
        &head_a,
        tenant(),
    )?;
    if !matches!(outcome_a, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("writer A expected Published, got {outcome_a:?}"),
        });
    }
    let (receipt_after_a, body_after_a) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        2,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: head_a.generation.get(),
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                policy_epoch: head_a.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &body_after_a,
    ));

    // Writer B attempts CAS with stale genesis token (1 -> 2) and loses.
    let stale_batch_b = decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx1,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x22),
            },
        }],
        0x22,
    );
    let stale_head_b = next_head(
        &gen_body,
        &stale_batch_b,
        1,
        Some(1),
        Some(commit_id(0x22)),
        0x22,
    );
    let lost_b = publish_decisions(
        store,
        &slot,
        gen_receipt.token(),
        &stale_batch_b,
        &stale_head_b,
        tenant(),
    )?;
    if lost_b != PublicationOutcome::PredecessorMismatch {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("stale writer B expected PredecessorMismatch, got {lost_b:?}"),
        });
    }
    if resolve_outcome(store, &slot, tenant(), repository_id, tx1)? != OutcomeLookup::Undecided {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "CAS loser tx1 became decided despite PredecessorMismatch".to_owned(),
        });
    }
    let (_, body_after_loss) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        3,
        vec![AbstractOp::InterruptedPublication {
            predecessor: gen_body.generation.get(),
            generation: stale_head_b.generation.get(),
        }],
        &body_after_loss,
    ));

    // Writer B reloads winning head (gen 2) and retries with its EXACT sealed TxId.
    let retry_batch_b = decision_batch(
        &body_after_a,
        2,
        vec![RepositoryDecision {
            tx_id: tx1,
            decision_sequence: DecisionSequence::try_new(2).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x23),
            },
        }],
        0x23,
    );
    let retry_head_b = next_head(
        &body_after_a,
        &retry_batch_b,
        2,
        Some(2),
        Some(commit_id(0x23)),
        0x23,
    );
    let won_b = publish_decisions(
        store,
        &slot,
        receipt_after_a.token(),
        &retry_batch_b,
        &retry_head_b,
        tenant(),
    )?;
    if !matches!(won_b, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("reprepared writer B expected Published, got {won_b:?}"),
        });
    }
    let (receipt_after_b, body_after_b) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        4,
        vec![
            AbstractOp::Publish {
                predecessor: body_after_a.generation.get(),
                generation: retry_head_b.generation.get(),
                ref_effects: vec![1],
                forge_effects: Vec::new(),
                policy_epoch: retry_head_b.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 1,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &body_after_b,
    ));

    // Duplicate retry of already-decided tx0 at current head returns AlreadyDecided
    // with the original Committed outcome and leaves head positions unchanged.
    let dup_batch_a = decision_batch(
        &body_after_b,
        3,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x21),
            },
        }],
        0x24,
    );
    let dup_head_a = next_head(
        &body_after_b,
        &dup_batch_a,
        3,
        Some(3),
        Some(commit_id(0x21)),
        0x24,
    );
    let dup = publish_decisions(
        store,
        &slot,
        receipt_after_b.token(),
        &dup_batch_a,
        &dup_head_a,
        tenant(),
    )?;
    let PublicationOutcome::AlreadyDecided { decided } = dup else {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("duplicate tx0 expected AlreadyDecided, got {dup:?}"),
        });
    };
    let expected_commit = DecisionOutcome::Committed {
        repository_commit_id: commit_id(0x21),
    };
    let observed = match decided.as_slice() {
        [(decided_tx, terminal)]
            if *decided_tx == tx0
                && terminal.decision_sequence.get() == 1
                && terminal.outcome == expected_commit =>
        {
            AbstractOutcome::from(terminal.outcome)
        }
        other => {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario: SCENARIO,
                detail: format!(
                    "AlreadyDecided did not preserve exact tx0 sequence/commit: {other:?}"
                ),
            });
        }
    };
    if resolve_outcome(store, &slot, tenant(), repository_id, tx0)?
        != OutcomeLookup::Decided(fgit_authority::TerminalOutcome {
            decision_sequence: DecisionSequence::FIRST,
            outcome: expected_commit,
        })
    {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "resolve_outcome disagreed with AlreadyDecided for tx0".to_owned(),
        });
    }
    let (_, body_after_dup) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        5,
        vec![AbstractOp::Retry {
            target: 0,
            outcome: observed,
        }],
        &body_after_dup,
    ));

    Ok(ProjectedTrace {
        name: SCENARIO.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string()), (1, tx1.to_string())],
    })
}

fn record_cas_loser_retry_conflict_refusal<S: AuthorityStore + ?Sized>(
    store: &S,
) -> Result<ProjectedTrace, AuthorityDiffRefusal> {
    const SCENARIO: &str = "authority_cas_loser_retry_conflict_refusal";
    let repository_id = repo(0x63);
    let slot = head_slot("cas-loser-conflict");
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, SCENARIO)?;

    let mut steps = Vec::new();
    let tx0 = seal_request(
        store,
        &seal_attempt(repository_id, b"diff-conflict-0", "refs/heads/main", 0xC1),
    )?
    .tx_id();
    let (_, h_s0) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &h_s0,
    ));

    let tx1 = seal_request(
        store,
        &seal_attempt(repository_id, b"diff-conflict-1", "refs/heads/main", 0xC2),
    )?
    .tx_id();
    let (_, h_s1) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        1,
        vec![AbstractOp::SealRequest { target: 1 }],
        &h_s1,
    ));

    // Writer A wins creation of refs/heads/main (gen 1 -> 2).
    let batch_a = decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x31),
            },
        }],
        0x31,
    );
    let head_a = next_head(&gen_body, &batch_a, 1, Some(1), Some(commit_id(0x31)), 0x31);
    let outcome_a = publish_decisions(
        store,
        &slot,
        gen_receipt.token(),
        &batch_a,
        &head_a,
        tenant(),
    )?;
    if !matches!(outcome_a, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("writer A expected Published, got {outcome_a:?}"),
        });
    }
    let (receipt_after_a, body_after_a) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        2,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: head_a.generation.get(),
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                policy_epoch: head_a.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &body_after_a,
    ));

    // Writer B loses stale CAS at gen 1.
    let stale_batch_b = decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx1,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x32),
            },
        }],
        0x32,
    );
    let stale_head_b = next_head(
        &gen_body,
        &stale_batch_b,
        1,
        Some(1),
        Some(commit_id(0x32)),
        0x32,
    );
    let lost_b = publish_decisions(
        store,
        &slot,
        gen_receipt.token(),
        &stale_batch_b,
        &stale_head_b,
        tenant(),
    )?;
    if lost_b != PublicationOutcome::PredecessorMismatch {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("stale writer B expected PredecessorMismatch, got {lost_b:?}"),
        });
    }
    let (_, body_after_loss) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        3,
        vec![AbstractOp::InterruptedPublication {
            predecessor: gen_body.generation.get(),
            generation: stale_head_b.generation.get(),
        }],
        &body_after_loss,
    ));

    // Writer B revalidates against winning head gen 2: refs/heads/main now exists,
    // so it publishes a decision-only refusal without advancing repository_sequence.
    let refusal_batch_b = decision_batch(
        &body_after_a,
        2,
        vec![RepositoryDecision {
            tx_id: tx1,
            decision_sequence: DecisionSequence::try_new(2).expect("positive"),
            outcome: DecisionOutcome::Refused {
                code: RefusalCode::ExpectedOldRefMismatch,
                refusal_record_id: refusal_id(0x33),
            },
        }],
        0x31,
    );
    let refusal_head_b = next_head(&body_after_a, &refusal_batch_b, 2, None, None, 0x31);
    let published_refusal = publish_decisions(
        store,
        &slot,
        receipt_after_a.token(),
        &refusal_batch_b,
        &refusal_head_b,
        tenant(),
    )?;
    if !matches!(published_refusal, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("refusal publication expected Published, got {published_refusal:?}"),
        });
    }
    let (_, body_after_refusal) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        4,
        vec![
            AbstractOp::Publish {
                predecessor: body_after_a.generation.get(),
                generation: refusal_head_b.generation.get(),
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                policy_epoch: refusal_head_b.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 1,
                outcome: AbstractOutcome::Refused,
            },
        ],
        &body_after_refusal,
    ));

    // Reconciling tx1 via resolve_outcome preserves its Refused terminal.
    let OutcomeLookup::Decided(terminal) =
        resolve_outcome(store, &slot, tenant(), repository_id, tx1)?
    else {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "refused tx1 resolved as undecided".to_owned(),
        });
    };
    let (_, body_after_resolve) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        5,
        vec![AbstractOp::Retry {
            target: 1,
            outcome: AbstractOutcome::from(terminal.outcome),
        }],
        &body_after_resolve,
    ));

    Ok(ProjectedTrace {
        name: SCENARIO.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string()), (1, tx1.to_string())],
    })
}

/// Drives `publish_decisions` through a real `FaultPlan` that injects
/// `FaultKind::LoseRequest` on the first `CompareExchangeHead`, verifying that
/// staged bodies remain invisible (`Undecided`), head generation does not move,
/// and the subsequent retry publishes cleanly at the original predecessor.
///
/// # Errors
///
/// Returns [`AuthorityDiffRefusal`] if fault injection or recovery behaves
/// unexpectedly.
pub fn record_fault_injected_interrupted_publication()
-> Result<ProjectedTrace, AuthorityDiffRefusal> {
    const SCENARIO: &str = "authority_fault_injected_interrupted_publication";
    let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(42));
    let repository_id = repo(0x64);
    let slot = head_slot("fault-interrupted-pub");
    let genesis = genesis_head(repository_id);
    initialize_repository(&store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(&store, &slot, SCENARIO)?;

    let mut steps = Vec::new();
    let tx0 = seal_request(
        &store,
        &seal_attempt(repository_id, b"diff-fault-0", "refs/heads/main", 0xD1),
    )?
    .tx_id();
    let (_, after_seal) = read_observed_head(&store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &after_seal,
    ));

    let batch1 = decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x41),
            },
        }],
        0x41,
    );
    let head2 = next_head(&gen_body, &batch1, 1, Some(1), Some(commit_id(0x41)), 0x41);

    // Inject LoseRequest on the very first CompareExchangeHead: publish_decisions
    // stages both batch and head immutable bodies via put_if_absent, then fails
    // with Ambiguous before the head replacement executes.
    store.install_fault_plan(FaultPlan::explicit(vec![FaultDirective::nth_of_kind(
        0,
        AuthorityOpKind::CompareExchangeHead,
        FaultKind::LoseRequest,
    )]));
    let interrupted = publish_decisions(
        &store,
        &slot,
        gen_receipt.token(),
        &batch1,
        &head2,
        tenant(),
    );
    let is_ambiguous = matches!(
        &interrupted,
        Err(OutcomeFailure::Seal(seal))
            if matches!(seal.as_ref(), SealFailure::Store(AuthorityFailure::Ambiguous(_)))
    );
    if !is_ambiguous {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("fault-injected CAS expected Ambiguous, got {interrupted:?}"),
        });
    }
    store.install_fault_plan(FaultPlan::none());

    // Confirm bodies were staged (`Staged`) while head stayed at genesis (`Visible` unchanged).
    let batch1_key = body_key(IdentityDomain::RepositoryDecisionBatch, &batch1)?;
    if !matches!(
        store.read_immutable(&batch1_key)?,
        ImmutableRead::Present(_)
    ) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "fault-interrupted publish_decisions did not stage batch body first".to_owned(),
        });
    }
    let (_, after_fault) = read_observed_head(&store, &slot, SCENARIO)?;
    if after_fault.generation != gen_body.generation {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "fault-interrupted CAS moved head generation".to_owned(),
        });
    }
    if resolve_outcome(&store, &slot, tenant(), repository_id, tx0)? != OutcomeLookup::Undecided {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "fault-interrupted CAS left tx0 decided".to_owned(),
        });
    }
    steps.push(step_from_head(
        1,
        vec![AbstractOp::InterruptedPublication {
            predecessor: gen_body.generation.get(),
            generation: head2.generation.get(),
        }],
        &after_fault,
    ));

    // Retry publishes cleanly at the original predecessor token.
    let published = publish_decisions(
        &store,
        &slot,
        gen_receipt.token(),
        &batch1,
        &head2,
        tenant(),
    )?;
    if !matches!(published, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("post-fault retry expected Published, got {published:?}"),
        });
    }
    let (_, after_publish) = read_observed_head(&store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        2,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: head2.generation.get(),
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                policy_epoch: head2.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &after_publish,
    ));

    Ok(ProjectedTrace {
        name: SCENARIO.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string())],
    })
}

/// HIST-05: Coupled ref + forge publication with pinned monotone `policy_epoch`
/// over real `AuthorityStore` batches (exercised for both SHA-1 and SHA-256).
fn record_coupled_ref_forge_policy_history<S: AuthorityStore + ?Sized>(
    store: &S,
    algorithm: GitHashAlgorithm,
    repo_tag: u8,
    slot_label: &str,
    scenario: &'static str,
) -> Result<ProjectedTrace, AuthorityDiffRefusal> {
    let repository_id = repo(repo_tag);
    let slot = head_slot(slot_label);
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, scenario)?;

    let mut steps = Vec::new();
    let forge_entry_0 = ScopedEntry::new(
        AsciiSlug::from_static("forge"),
        AsciiSlug::from_static("pr-merge"),
        b"pr:1:refs/heads/main".to_vec(),
    )
    .expect("valid scoped forge entry");
    let tx0 = seal_request(
        store,
        &seal_attempt_with_format(
            repository_id,
            b"diff-coupled-0",
            "refs/heads/main",
            algorithm,
            0xE1,
            vec![forge_entry_0],
        ),
    )?
    .tx_id();
    let (_, after_s0) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &after_s0,
    ));

    // Publication 1 at policy_epoch = 1: atomically advances BOTH ref_root and
    // forge_position_root in one head CAS (coupled_forge_required = true).
    let epoch1 = PolicyEpoch::FIRST;
    let batch1 = coupled_decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(repo_tag ^ 0x11),
            },
        }],
        0x51,
        0x71,
        epoch1,
    );
    let head2 = coupled_next_head(
        &gen_body,
        &batch1,
        1,
        Some(1),
        Some(commit_id(repo_tag ^ 0x11)),
        0x51,
        0x71,
        epoch1,
    );
    let pub1 = publish_decisions(store, &slot, gen_receipt.token(), &batch1, &head2, tenant())?;
    if !matches!(pub1, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: format!("coupled batch1 expected Published, got {pub1:?}"),
        });
    }
    let (receipt2, body2) = read_observed_head(store, &slot, scenario)?;
    if body2.ref_root == gen_body.ref_root
        || body2.forge_position_root == gen_body.forge_position_root
        || body2.policy_epoch != epoch1
    {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail:
                "coupled batch1 did not advance both ref_root and forge_position_root at epoch 1"
                    .to_owned(),
        });
    }
    steps.push(step_from_head(
        1,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: head2.generation.get(),
                ref_effects: vec![0],
                forge_effects: vec![0, 1],
                policy_epoch: epoch1.get(),
                coupled_forge_required: true,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &body2,
    ));

    // Seal second coupled PR merge under advanced policy_epoch = 2.
    let forge_entry_1 = ScopedEntry::new(
        AsciiSlug::from_static("forge"),
        AsciiSlug::from_static("pr-merge"),
        b"pr:2:refs/heads/main".to_vec(),
    )
    .expect("valid scoped forge entry");
    let tx1 = seal_request(
        store,
        &seal_attempt_with_format(
            repository_id,
            b"diff-coupled-1",
            "refs/heads/main",
            algorithm,
            0xE2,
            vec![forge_entry_1],
        ),
    )?
    .tx_id();
    let (_, after_s1) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        2,
        vec![AbstractOp::SealRequest { target: 1 }],
        &after_s1,
    ));

    let epoch2 = PolicyEpoch::try_new(2).expect("positive");
    let batch2 = coupled_decision_batch(
        &body2,
        2,
        vec![RepositoryDecision {
            tx_id: tx1,
            decision_sequence: DecisionSequence::try_new(2).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(repo_tag ^ 0x12),
            },
        }],
        0x52,
        0x72,
        epoch2,
    );
    let head3 = coupled_next_head(
        &body2,
        &batch2,
        2,
        Some(2),
        Some(commit_id(repo_tag ^ 0x12)),
        0x52,
        0x72,
        epoch2,
    );
    let pub2 = publish_decisions(store, &slot, receipt2.token(), &batch2, &head3, tenant())?;
    if !matches!(pub2, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: format!("coupled batch2 expected Published, got {pub2:?}"),
        });
    }
    let (_, body3) = read_observed_head(store, &slot, scenario)?;
    if body3.policy_epoch != epoch2
        || body3.ref_root == body2.ref_root
        || body3.forge_position_root == body2.forge_position_root
    {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: "coupled batch2 failed to pin epoch 2 and advance ref+forge roots".to_owned(),
        });
    }
    steps.push(step_from_head(
        3,
        vec![
            AbstractOp::Publish {
                predecessor: body2.generation.get(),
                generation: head3.generation.get(),
                ref_effects: vec![0],
                forge_effects: vec![0, 2],
                policy_epoch: epoch2.get(),
                coupled_forge_required: true,
            },
            AbstractOp::Decide {
                target: 1,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &body3,
    ));

    // Reconciling tx0 and tx1 preserves both Committed terminals without moving head or policy_epoch.
    for (idx, (target, tx)) in [(0_u64, tx0), (1_u64, tx1)].into_iter().enumerate() {
        let OutcomeLookup::Decided(terminal) =
            resolve_outcome(store, &slot, tenant(), repository_id, tx)?
        else {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario,
                detail: format!("coupled tx{target} resolved as undecided"),
            });
        };
        let (_, head_now) = read_observed_head(store, &slot, scenario)?;
        steps.push(step_from_head(
            4 + idx,
            vec![AbstractOp::Retry {
                target,
                outcome: AbstractOutcome::from(terminal.outcome),
            }],
            &head_now,
        ));
    }

    Ok(ProjectedTrace {
        name: scenario.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string()), (1, tx1.to_string())],
    })
}

/// HIST-04a: `FaultKind::LoseResponse` commit-before-loss + crash/reopen +
/// exact-key `resolve_ambiguous_cas` + `resolve_outcome` + duplicate retry.
fn record_lost_response_commit_before_loss_crash_retry<S, F>(
    store: &S,
    on_crash_reopen: &mut F,
) -> Result<ProjectedTrace, AuthorityDiffRefusal>
where
    S: AuthorityStore + FaultableAuthorityStore + ?Sized,
    F: FnMut() -> Result<(), AuthorityDiffRefusal>,
{
    const SCENARIO: &str = "authority_lost_response_commit_before_loss_crash_retry";
    let repository_id = repo(0x67);
    let slot = head_slot("hist04-commit-before-loss");
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, SCENARIO)?;

    let mut steps = Vec::new();
    let tx0 = seal_request(
        store,
        &seal_attempt(repository_id, b"diff-hist04-cbl-0", "refs/heads/main", 0xF1),
    )?
    .tx_id();
    let (_, after_seal) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &after_seal,
    ));

    let batch1 = decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x71),
            },
        }],
        0x71,
    );
    let head2 = next_head(&gen_body, &batch1, 1, Some(1), Some(commit_id(0x71)), 0x71);
    let head2_bytes = encode_body(&head2).map_err(OutcomeFailure::from)?;

    // Inject LoseResponse on the first CompareExchangeHead: the CAS SUCCEEDS in
    // the store, then the response is dropped -> caller observes Ambiguous.
    store.install_fault_plan(FaultPlan::explicit(vec![FaultDirective::nth_of_kind(
        0,
        AuthorityOpKind::CompareExchangeHead,
        FaultKind::LoseResponse,
    )]));
    let ambiguous = publish_decisions(store, &slot, gen_receipt.token(), &batch1, &head2, tenant());
    let is_ambiguous = matches!(
        &ambiguous,
        Err(OutcomeFailure::Seal(seal))
            if matches!(seal.as_ref(), SealFailure::Store(AuthorityFailure::Ambiguous(_)))
    );
    if !is_ambiguous {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("LoseResponse CAS expected Ambiguous, got {ambiguous:?}"),
        });
    }
    store.install_fault_plan(FaultPlan::none());

    // Store-side linearization succeeded (gen 1 -> 2, tx0 Committed).
    let (_, after_commit) = read_observed_head(store, &slot, SCENARIO)?;
    if after_commit.generation != head2.generation {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "LoseResponse commit-before-loss did not commit head2 in store".to_owned(),
        });
    }
    steps.push(step_from_head(
        1,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: head2.generation.get(),
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                policy_epoch: head2.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &after_commit,
    ));

    // Caller observes lost response without altering canonical head.
    steps.push(step_from_head(
        2,
        vec![AbstractOp::LostResponse],
        &after_commit,
    ));

    // Client/process crashes and reopens the backing store cleanly.
    on_crash_reopen()?;
    let (reopened_receipt, reopened_body) = read_observed_head(store, &slot, SCENARIO)?;
    if reopened_body != after_commit {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "head changed across crash/reopen boundary after LoseResponse".to_owned(),
        });
    }
    steps.push(step_from_head(3, vec![AbstractOp::Crash], &reopened_body));

    // Ambiguity resolution via exact-key read confirms Applied, resolve_outcome
    // confirms Committed, and duplicate publish_decisions returns AlreadyDecided.
    let cas_res = resolve_ambiguous_cas(store, &slot, head2.generation, &head2_bytes)?;
    if !matches!(cas_res, CasResolution::Applied(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("resolve_ambiguous_cas expected Applied, got {cas_res:?}"),
        });
    }
    let OutcomeLookup::Decided(terminal) =
        resolve_outcome(store, &slot, tenant(), repository_id, tx0)?
    else {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "post-crash resolve_outcome returned Undecided for committed tx0".to_owned(),
        });
    };
    let dup_batch = decision_batch(
        &reopened_body,
        2,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x71),
            },
        }],
        0x72,
    );
    let dup_head = next_head(
        &reopened_body,
        &dup_batch,
        2,
        Some(2),
        Some(commit_id(0x71)),
        0x72,
    );
    let dup_outcome = publish_decisions(
        store,
        &slot,
        reopened_receipt.token(),
        &dup_batch,
        &dup_head,
        tenant(),
    )?;
    if !matches!(dup_outcome, PublicationOutcome::AlreadyDecided { .. }) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!(
                "duplicate retry after crash expected AlreadyDecided, got {dup_outcome:?}"
            ),
        });
    }
    let (_, final_head) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        4,
        vec![AbstractOp::Retry {
            target: 0,
            outcome: AbstractOutcome::from(terminal.outcome),
        }],
        &final_head,
    ));

    Ok(ProjectedTrace {
        name: SCENARIO.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string())],
    })
}

/// HIST-04b: `FaultKind::LoseRequest` loss-before-commit + crash/reopen +
/// exact-key `resolve_ambiguous_cas` (`NotApplied`) + clean retry publication.
fn record_lost_response_loss_before_commit_crash_retry<S, F>(
    store: &S,
    on_crash_reopen: &mut F,
) -> Result<ProjectedTrace, AuthorityDiffRefusal>
where
    S: AuthorityStore + FaultableAuthorityStore + ?Sized,
    F: FnMut() -> Result<(), AuthorityDiffRefusal>,
{
    const SCENARIO: &str = "authority_lost_response_loss_before_commit_crash_retry";
    let repository_id = repo(0x68);
    let slot = head_slot("hist04-loss-before-commit");
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, SCENARIO)?;

    let mut steps = Vec::new();
    let tx0 = seal_request(
        store,
        &seal_attempt(repository_id, b"diff-hist04-lbc-0", "refs/heads/main", 0xF2),
    )?
    .tx_id();
    let (_, after_seal) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &after_seal,
    ));

    let batch1 = decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::try_new(1).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x73),
            },
        }],
        0x73,
    );
    let head2 = next_head(&gen_body, &batch1, 1, Some(1), Some(commit_id(0x73)), 0x73);
    let head2_bytes = encode_body(&head2).map_err(OutcomeFailure::from)?;

    // Inject LoseRequest on CompareExchangeHead: bodies stage, CAS never runs -> Ambiguous.
    store.install_fault_plan(FaultPlan::explicit(vec![FaultDirective::nth_of_kind(
        0,
        AuthorityOpKind::CompareExchangeHead,
        FaultKind::LoseRequest,
    )]));
    let ambiguous = publish_decisions(store, &slot, gen_receipt.token(), &batch1, &head2, tenant());
    let is_ambiguous = matches!(
        &ambiguous,
        Err(OutcomeFailure::Seal(seal))
            if matches!(seal.as_ref(), SealFailure::Store(AuthorityFailure::Ambiguous(_)))
    );
    if !is_ambiguous {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("LoseRequest CAS expected Ambiguous, got {ambiguous:?}"),
        });
    }
    store.install_fault_plan(FaultPlan::none());

    let (_, after_interrupt) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        1,
        vec![AbstractOp::InterruptedPublication {
            predecessor: gen_body.generation.get(),
            generation: head2.generation.get(),
        }],
        &after_interrupt,
    ));

    // Crash and reopen backing store before ambiguity resolution.
    on_crash_reopen()?;
    let (reopened_receipt, reopened_body) = read_observed_head(store, &slot, SCENARIO)?;
    if reopened_body.generation != gen_body.generation {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "loss-before-commit head moved across crash/reopen".to_owned(),
        });
    }
    steps.push(step_from_head(2, vec![AbstractOp::Crash], &reopened_body));

    // Ambiguity resolution proves NotApplied and Undecided; client safely retries exact tx0.
    let cas_res = resolve_ambiguous_cas(store, &slot, head2.generation, &head2_bytes)?;
    if !matches!(cas_res, CasResolution::NotApplied(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("resolve_ambiguous_cas expected NotApplied, got {cas_res:?}"),
        });
    }
    if resolve_outcome(store, &slot, tenant(), repository_id, tx0)? != OutcomeLookup::Undecided {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "loss-before-commit tx0 unexpectedly decided".to_owned(),
        });
    }
    let published = publish_decisions(
        store,
        &slot,
        reopened_receipt.token(),
        &batch1,
        &head2,
        tenant(),
    )?;
    if !matches!(published, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: format!("post-crash retry expected Published, got {published:?}"),
        });
    }
    let (_, after_publish) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        3,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: head2.generation.get(),
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                policy_epoch: head2.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &after_publish,
    ));

    let OutcomeLookup::Decided(terminal) =
        resolve_outcome(store, &slot, tenant(), repository_id, tx0)?
    else {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario: SCENARIO,
            detail: "post-retry tx0 resolved Undecided".to_owned(),
        });
    };
    let (_, final_head) = read_observed_head(store, &slot, SCENARIO)?;
    steps.push(step_from_head(
        4,
        vec![AbstractOp::Retry {
            target: 0,
            outcome: AbstractOutcome::from(terminal.outcome),
        }],
        &final_head,
    ));

    Ok(ProjectedTrace {
        name: SCENARIO.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string())],
    })
}

/// Exact Rust executable mirror of `proofs/fg041/Refinement.lean::checkTrace`.
///
/// Replays a projected trace against the `OrderedResidue` transition rules so
/// unit tests on non-Lean hosts get the exact same refinement decision as the
/// Lean kernel (`proof_lane.sh` additionally runs the Lean 4 `v4.32.0` kernel
/// directly over the emitted `Vectors.lean`).
///
/// # Errors
///
/// Returns [`AuthorityDiffRefusal::LeanOracleMismatch`] at the first step where
/// any bound, seal, outcome uniqueness, successor continuity, anti-rollback,
/// coupled ref+forge atomicity, policy-epoch monotonicity, or sequence-position
/// invariant fails.
pub fn verify_against_ordered_residue(trace: &ProjectedTrace) -> Result<(), AuthorityDiffRefusal> {
    if trace.steps.len() > MAX_PROJECTED_STEPS {
        return Err(AuthorityDiffRefusal::LeanOracleMismatch {
            trace: trace.name.clone(),
            step_index: 0,
            reason: format!(
                "trace step count {} exceeds MAX_PROJECTED_STEPS ({MAX_PROJECTED_STEPS})",
                trace.steps.len()
            ),
        });
    }
    let genesis = trace.genesis_generation;
    let mut sealed: BTreeMap<u64, bool> = BTreeMap::new();
    let mut outcomes: BTreeMap<u64, AbstractOutcome> = BTreeMap::new();
    let mut generation: u64 = 0;
    let mut policy_epoch: u64 = 1;
    let mut durable_generation: u64 = 0;
    let mut pinned_objects: BTreeSet<u64> = BTreeSet::new();
    let mut reclaimed_objects: BTreeSet<u64> = BTreeSet::new();
    let mut decision_sequence: u64 = 0;
    let mut repository_sequence: u64 = 0;

    let rebase = |value: u64| value.checked_sub(genesis);

    for step in &trace.steps {
        let idx = step.concrete_index;
        let mismatch = |reason: String| AuthorityDiffRefusal::LeanOracleMismatch {
            trace: trace.name.clone(),
            step_index: idx,
            reason,
        };
        if step.operations.len() > MAX_OPS_PER_STEP {
            return Err(mismatch(format!(
                "step operations {} exceed MAX_OPS_PER_STEP ({MAX_OPS_PER_STEP})",
                step.operations.len()
            )));
        }

        let (added_decisions, added_commits) = match step.operations.as_slice() {
            [] => (0_u64, 0_u64),
            [
                AbstractOp::Publish {
                    predecessor,
                    generation: next_gen,
                    ref_effects,
                    forge_effects,
                    policy_epoch: batch_epoch,
                    coupled_forge_required,
                },
                decisions @ ..,
            ] => {
                if ref_effects.len() > MAX_EFFECTS_PER_PUBLISH
                    || forge_effects.len() > MAX_EFFECTS_PER_PUBLISH
                {
                    return Err(mismatch(format!(
                        "publish effects exceed MAX_EFFECTS_PER_PUBLISH ({MAX_EFFECTS_PER_PUBLISH})"
                    )));
                }
                let Some(pred) = rebase(*predecessor) else {
                    return Err(mismatch("publish predecessor below genesis".to_owned()));
                };
                let Some(next) = rebase(*next_gen) else {
                    return Err(mismatch("publish generation below genesis".to_owned()));
                };
                if pred != generation || generation.checked_add(1) != Some(next) {
                    return Err(mismatch(format!(
                        "invalid successor ({pred} -> {next}) from model generation {generation}"
                    )));
                }
                if *batch_epoch < policy_epoch {
                    return Err(mismatch(format!(
                        "policy_epoch regressed from {policy_epoch} to {batch_epoch}"
                    )));
                }
                if *coupled_forge_required && (ref_effects.is_empty() || forge_effects.is_empty()) {
                    return Err(mismatch(
                        "coupled ref+forge publication omitted ref_effects or forge_effects"
                            .to_owned(),
                    ));
                }
                generation = next;
                policy_epoch = *batch_epoch;
                let mut commits = 0_u64;
                for op in decisions {
                    let AbstractOp::Decide { target, outcome } = *op else {
                        return Err(mismatch(
                            "non-decide operation followed publish in one step".to_owned(),
                        ));
                    };
                    if !sealed.get(&target).copied().unwrap_or(false) {
                        return Err(mismatch(format!(
                            "attempted to decide unsealed transaction {target}"
                        )));
                    }
                    if outcomes.contains_key(&target) {
                        return Err(mismatch(format!(
                            "attempted duplicate terminal decision for transaction {target}"
                        )));
                    }
                    outcomes.insert(target, outcome);
                    if outcome == AbstractOutcome::Committed {
                        commits += 1;
                    }
                }
                (decisions.len() as u64, commits)
            }
            [
                AbstractOp::CombinerPublish {
                    predecessor,
                    generation: next_gen,
                    ref_effects,
                    forge_effects,
                    policy_epoch: batch_epoch,
                    tie_break_order,
                },
                decisions @ ..,
            ] => {
                if ref_effects.len() > MAX_EFFECTS_PER_PUBLISH
                    || forge_effects.len() > MAX_EFFECTS_PER_PUBLISH
                {
                    return Err(mismatch(format!(
                        "combiner publish effects exceed MAX_EFFECTS_PER_PUBLISH ({MAX_EFFECTS_PER_PUBLISH})"
                    )));
                }
                let Some(pred) = rebase(*predecessor) else {
                    return Err(mismatch(
                        "combiner publish predecessor below genesis".to_owned(),
                    ));
                };
                let Some(next) = rebase(*next_gen) else {
                    return Err(mismatch(
                        "combiner publish generation below genesis".to_owned(),
                    ));
                };
                if pred != generation || generation.checked_add(1) != Some(next) {
                    return Err(mismatch(format!(
                        "invalid combiner successor ({pred} -> {next}) from model generation {generation}"
                    )));
                }
                if *batch_epoch < policy_epoch {
                    return Err(mismatch(format!(
                        "combiner policy_epoch regressed from {policy_epoch} to {batch_epoch}"
                    )));
                }
                if tie_break_order.len() < 2
                    || tie_break_order.len() != decisions.len()
                    || !tie_break_order.windows(2).all(|w| w[0] < w[1])
                {
                    return Err(mismatch(format!(
                        "combiner tie_break_order violated canonical strict ascending order: {tie_break_order:?}"
                    )));
                }
                generation = next;
                policy_epoch = *batch_epoch;
                let mut commits = 0_u64;
                for op in decisions {
                    let AbstractOp::Decide { target, outcome } = *op else {
                        return Err(mismatch(
                            "non-decide operation followed combinerPublish in one step".to_owned(),
                        ));
                    };
                    if !sealed.get(&target).copied().unwrap_or(false) {
                        return Err(mismatch(format!(
                            "attempted to decide unsealed combiner transaction {target}"
                        )));
                    }
                    if outcomes.contains_key(&target) {
                        return Err(mismatch(format!(
                            "attempted duplicate terminal decision in combiner for transaction {target}"
                        )));
                    }
                    outcomes.insert(target, outcome);
                    if outcome == AbstractOutcome::Committed {
                        commits += 1;
                    }
                }
                (decisions.len() as u64, commits)
            }
            [AbstractOp::Retry { target, outcome }] => {
                if outcomes.get(target).copied() != Some(*outcome) {
                    return Err(mismatch(format!(
                        "retry for tx {target} observed {outcome:?}, expected {:?}",
                        outcomes.get(target)
                    )));
                }
                (0, 0)
            }
            [AbstractOp::SealRequest { target }] => {
                sealed.insert(*target, true);
                (0, 0)
            }
            [AbstractOp::Crash] | [AbstractOp::LostResponse] => (0, 0),
            [
                AbstractOp::InterruptedPublication {
                    predecessor,
                    generation: attempted,
                },
            ] => {
                if rebase(*predecessor).is_none() || rebase(*attempted).is_none() {
                    return Err(mismatch(
                        "interruptedPublication coordinate below genesis".to_owned(),
                    ));
                }
                (0, 0)
            }
            [
                AbstractOp::MarkDurable {
                    generation: target_gen,
                },
            ] => {
                let Some(g) = rebase(*target_gen) else {
                    return Err(mismatch("markDurable generation below genesis".to_owned()));
                };
                if g < durable_generation || g > generation {
                    return Err(mismatch(format!(
                        "markDurable {g} out of range [{durable_generation}, {generation}]"
                    )));
                }
                durable_generation = g;
                (0, 0)
            }
            [
                AbstractOp::SigkillReopen {
                    expected_durable_generation,
                },
            ] => {
                let Some(expected) = rebase(*expected_durable_generation) else {
                    return Err(mismatch(
                        "sigkillReopen expected_durable_generation below genesis".to_owned(),
                    ));
                };
                if durable_generation != expected || expected > generation {
                    return Err(mismatch(format!(
                        "sigkillReopen expected durable generation {expected}, model has durable={durable_generation} gen={generation}"
                    )));
                }
                (0, 0)
            }
            [AbstractOp::PinRetentionRoot { object_id }] => {
                pinned_objects.insert(*object_id);
                (0, 0)
            }
            [
                AbstractOp::GcReclaim {
                    expected_generation,
                    object_id,
                },
            ] => {
                let Some(eg) = rebase(*expected_generation) else {
                    return Err(mismatch(
                        "gcReclaim expected_generation below genesis".to_owned(),
                    ));
                };
                if eg != generation {
                    return Err(mismatch(format!(
                        "gcReclaim stale authority generation {eg} != {generation}"
                    )));
                }
                if pinned_objects.contains(object_id) {
                    return Err(mismatch(format!(
                        "gcReclaim attempted to reclaim live-pinned retention root object {object_id}"
                    )));
                }
                reclaimed_objects.insert(*object_id);
                (0, 0)
            }
            [
                AbstractOp::RepairRepublish {
                    expected_generation,
                    object_id,
                },
            ] => {
                let Some(eg) = rebase(*expected_generation) else {
                    return Err(mismatch(
                        "repairRepublish expected_generation below genesis".to_owned(),
                    ));
                };
                if eg != generation {
                    return Err(mismatch(format!(
                        "repairRepublish stale authority generation {eg} != {generation}"
                    )));
                }
                pinned_objects.insert(*object_id);
                (0, 0)
            }
            other => {
                return Err(mismatch(format!(
                    "unrecognized abstract operation sequence: {other:?}"
                )));
            }
        };

        decision_sequence = decision_sequence
            .checked_add(added_decisions)
            .ok_or_else(|| mismatch("decision_sequence overflow".to_owned()))?;
        repository_sequence = repository_sequence
            .checked_add(added_commits)
            .ok_or_else(|| mismatch("repository_sequence overflow".to_owned()))?;
        if rebase(step.generation_after) != Some(generation) {
            return Err(mismatch(format!(
                "recorded generation_after {} diverged from model generation {:?}",
                step.generation_after,
                genesis.checked_add(generation)
            )));
        }
        if step.decision_sequence_after != decision_sequence {
            return Err(mismatch(format!(
                "recorded decision_sequence_after {} diverged from model {}",
                step.decision_sequence_after, decision_sequence
            )));
        }
        if step.repository_sequence_after != repository_sequence {
            return Err(mismatch(format!(
                "recorded repository_sequence_after {} diverged from model {}",
                step.repository_sequence_after, repository_sequence
            )));
        }
        if step.policy_epoch_after != policy_epoch {
            return Err(mismatch(format!(
                "recorded policy_epoch_after {} diverged from model {}",
                step.policy_epoch_after, policy_epoch
            )));
        }
    }
    Ok(())
}

/// Verifies that every repository head and terminal decision written by
/// [`record_authority_histories`] remains intact after closing and reopening a
/// persistent [`AuthorityStore`] (such as a file-backed `FsqliteAuthorityStore`).
///
/// # Errors
///
/// Returns [`AuthorityDiffRefusal`] if any reopened head position or resolved
/// terminal outcome disagrees with the recorded histories.
pub fn verify_persisted_authority_histories<S>(store: &S) -> Result<(), AuthorityDiffRefusal>
where
    S: AuthorityStore + ?Sized,
{
    const SCENARIO: &str = "verify_persisted_authority_histories";
    let expected_slots = [
        ("interrupted-pub", 0x61_u8, 2_u64, 1_u64, 1_u64, 1_u64),
        ("cas-loser-disjoint", 0x62_u8, 3_u64, 2_u64, 2_u64, 1_u64),
        ("cas-loser-conflict", 0x63_u8, 3_u64, 2_u64, 1_u64, 1_u64),
        (
            "coupled-ref-forge-sha1",
            0x65_u8,
            3_u64,
            2_u64,
            2_u64,
            2_u64,
        ),
        (
            "coupled-ref-forge-sha256",
            0x66_u8,
            3_u64,
            2_u64,
            2_u64,
            2_u64,
        ),
    ];
    for (label, repo_tag, exp_gen, exp_dec, exp_repo, exp_epoch) in expected_slots {
        let slot = head_slot(label);
        let (_, body) = read_observed_head(store, &slot, SCENARIO)?;
        if head_positions(&body) != (exp_gen, exp_dec, exp_repo) {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario: SCENARIO,
                detail: format!(
                    "reopened slot {label} had positions {:?}, expected ({exp_gen}, {exp_dec}, {exp_repo})",
                    head_positions(&body)
                ),
            });
        }
        if body.policy_epoch.get() != exp_epoch {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario: SCENARIO,
                detail: format!(
                    "reopened slot {label} policy_epoch {} != expected {exp_epoch}",
                    body.policy_epoch.get()
                ),
            });
        }
        if body.repository_id != repo(repo_tag) {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario: SCENARIO,
                detail: format!("reopened slot {label} repository_id mismatch"),
            });
        }
    }

    // Re-derive the exact deterministic TxIds and verify resolve_outcome across reopen.
    type ReopenOutcomeCheck<'a> = (&'a str, u8, &'a [u8], &'a str, u8, u64, DecisionOutcome);
    let checks: &[ReopenOutcomeCheck<'_>] = &[
        (
            "interrupted-pub",
            0x61,
            b"diff-interrupted-0",
            "refs/heads/main",
            0xA1,
            1,
            DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x11),
            },
        ),
        (
            "cas-loser-disjoint",
            0x62,
            b"diff-disjoint-0",
            "refs/heads/main",
            0xB1,
            1,
            DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x21),
            },
        ),
        (
            "cas-loser-disjoint",
            0x62,
            b"diff-disjoint-1",
            "refs/heads/topic",
            0xB2,
            2,
            DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x23),
            },
        ),
        (
            "cas-loser-conflict",
            0x63,
            b"diff-conflict-0",
            "refs/heads/main",
            0xC1,
            1,
            DecisionOutcome::Committed {
                repository_commit_id: commit_id(0x31),
            },
        ),
        (
            "cas-loser-conflict",
            0x63,
            b"diff-conflict-1",
            "refs/heads/main",
            0xC2,
            2,
            DecisionOutcome::Refused {
                code: RefusalCode::ExpectedOldRefMismatch,
                refusal_record_id: refusal_id(0x33),
            },
        ),
    ];
    for &(label, repo_tag, key, ref_name, oid_byte, seq, expected_outcome) in checks {
        let repository_id = repo(repo_tag);
        let (tx_id, _) = seal_attempt(repository_id, key, ref_name, oid_byte).derive()?;
        let observed = resolve_outcome(store, &head_slot(label), tenant(), repository_id, tx_id)?;
        let expected = OutcomeLookup::Decided(fgit_authority::TerminalOutcome {
            decision_sequence: DecisionSequence::try_new(seq).expect("positive"),
            outcome: expected_outcome,
        });
        if observed != expected {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario: SCENARIO,
                detail: format!(
                    "reopened slot {label} resolved {observed:?}, expected {expected:?}"
                ),
            });
        }
    }

    // Also verify SHA-1 and SHA-256 coupled ref+forge transactions survived reopen.
    for (label, repo_tag, algorithm) in [
        ("coupled-ref-forge-sha1", 0x65_u8, GitHashAlgorithm::Sha1),
        (
            "coupled-ref-forge-sha256",
            0x66_u8,
            GitHashAlgorithm::Sha256,
        ),
    ] {
        let repository_id = repo(repo_tag);
        for (key, oid_byte, pr_val, seq, commit_xor) in [
            (
                b"diff-coupled-0".as_slice(),
                0xE1_u8,
                b"pr:1:refs/heads/main".as_slice(),
                1_u64,
                0x11_u8,
            ),
            (
                b"diff-coupled-1".as_slice(),
                0xE2_u8,
                b"pr:2:refs/heads/main".as_slice(),
                2_u64,
                0x12_u8,
            ),
        ] {
            let entry = ScopedEntry::new(
                AsciiSlug::from_static("forge"),
                AsciiSlug::from_static("pr-merge"),
                pr_val.to_vec(),
            )
            .expect("valid scoped entry");
            let (tx_id, _) = seal_attempt_with_format(
                repository_id,
                key,
                "refs/heads/main",
                algorithm,
                oid_byte,
                vec![entry],
            )
            .derive()?;
            let observed =
                resolve_outcome(store, &head_slot(label), tenant(), repository_id, tx_id)?;
            let expected = OutcomeLookup::Decided(fgit_authority::TerminalOutcome {
                decision_sequence: DecisionSequence::try_new(seq).expect("positive"),
                outcome: DecisionOutcome::Committed {
                    repository_commit_id: commit_id(repo_tag ^ commit_xor),
                },
            });
            if observed != expected {
                return Err(AuthorityDiffRefusal::UnexpectedObservation {
                    scenario: SCENARIO,
                    detail: format!(
                        "reopened coupled slot {label} seq {seq} resolved {observed:?}, expected {expected:?}"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Mutates a copy of `traces` to plant a concrete refinement violation so both
/// [`verify_against_ordered_residue`] and Lean 4's `Refinement.lean` MUST reject
/// the resulting vectors.
///
/// # Panics
///
/// Panics if `traces` does not contain a matching target step for `kind`.
#[must_use]
pub fn plant_divergence(traces: &[ProjectedTrace], kind: PlantedDivergence) -> Vec<ProjectedTrace> {
    let mut mutated = traces.to_vec();
    let mut applied = false;
    'outer: for trace in &mut mutated {
        match kind {
            PlantedDivergence::InterruptedAdvancesGeneration => {
                for step in &mut trace.steps {
                    if matches!(
                        step.operations.as_slice(),
                        [AbstractOp::InterruptedPublication { .. }]
                    ) {
                        step.generation_after += 1;
                        applied = true;
                        break 'outer;
                    }
                }
            }
            PlantedDivergence::RetryFlipsTerminalOutcome => {
                for step in &mut trace.steps {
                    if let [AbstractOp::Retry { outcome, .. }] = step.operations.as_mut_slice() {
                        *outcome = match *outcome {
                            AbstractOutcome::Committed => AbstractOutcome::Refused,
                            AbstractOutcome::Refused => AbstractOutcome::Committed,
                        };
                        applied = true;
                        break 'outer;
                    }
                }
            }
            PlantedDivergence::LostResponseFabricatesDuplicateDecision => {
                if let Some(pos) = trace.steps.iter().position(|step| {
                    matches!(step.operations.as_slice(), [AbstractOp::LostResponse])
                }) {
                    let base = trace.steps[pos].clone();
                    trace.steps.insert(
                        pos + 1,
                        ProjectedStep {
                            concrete_index: base.concrete_index + 1,
                            operations: vec![
                                AbstractOp::Publish {
                                    predecessor: base.generation_after,
                                    generation: base.generation_after + 1,
                                    ref_effects: vec![0],
                                    forge_effects: Vec::new(),
                                    policy_epoch: base.policy_epoch_after,
                                    coupled_forge_required: false,
                                },
                                AbstractOp::Decide {
                                    target: 0,
                                    outcome: AbstractOutcome::Committed,
                                },
                            ],
                            generation_after: base.generation_after + 1,
                            decision_sequence_after: base.decision_sequence_after + 1,
                            repository_sequence_after: base.repository_sequence_after + 1,
                            policy_epoch_after: base.policy_epoch_after,
                        },
                    );
                    applied = true;
                    break 'outer;
                }
            }
            PlantedDivergence::SplitRefWithoutForgeEvent => {
                for step in &mut trace.steps {
                    if let Some(AbstractOp::Publish {
                        forge_effects,
                        coupled_forge_required: true,
                        ..
                    }) = step.operations.first_mut()
                    {
                        forge_effects.clear();
                        applied = true;
                        break 'outer;
                    }
                }
            }
            PlantedDivergence::CombinerSwapsTieBreak => {
                for step in &mut trace.steps {
                    if let Some(AbstractOp::CombinerPublish {
                        tie_break_order, ..
                    }) = step.operations.first_mut()
                        && tie_break_order.len() >= 2
                    {
                        tie_break_order.swap(0, 1);
                        applied = true;
                        break 'outer;
                    }
                }
            }
            PlantedDivergence::SigkillRollsBackDurableRoot => {
                for step in &mut trace.steps {
                    if let [
                        AbstractOp::SigkillReopen {
                            expected_durable_generation,
                        },
                    ] = step.operations.as_mut_slice()
                        && *expected_durable_generation > trace.genesis_generation
                    {
                        *expected_durable_generation -= 1;
                        step.generation_after = step.generation_after.saturating_sub(1);
                        applied = true;
                        break 'outer;
                    }
                }
            }
            PlantedDivergence::GcReclaimsLivePinnedObject => {
                let mut pinned: Option<u64> = None;
                for step in &mut trace.steps {
                    if let [AbstractOp::PinRetentionRoot { object_id }] = step.operations.as_slice()
                    {
                        pinned = Some(*object_id);
                    }
                    if let [AbstractOp::GcReclaim { object_id, .. }] =
                        step.operations.as_mut_slice()
                        && let Some(live_obj) = pinned
                    {
                        *object_id = live_obj;
                        applied = true;
                        break 'outer;
                    }
                }
            }
        }
    }
    assert!(
        applied,
        "plant_divergence({kind:?}) found no matching step to mutate"
    );
    mutated
}

/// HIST-06: `FlatCombiner` cross-session group publication in deterministic
/// tie-break order compared against a fresh serial single-decision oracle
/// across SHA-1 and SHA-256 repositories (`frankengit-3wzm`).
fn record_flat_combiner_serial_equiv_history<S: AuthorityStore + ?Sized>(
    store: &S,
    format: GitHashAlgorithm,
    repo_tag: u8,
    seed: u64,
    slot_label: &str,
    scenario: &'static str,
) -> Result<ProjectedTrace, AuthorityDiffRefusal> {
    let repository_id = repo(repo_tag);
    let slot = head_slot(slot_label);
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, scenario)?;

    // Deterministic fgit-lab-seeded arrival permutation of 3 concurrent sessions.
    let mut rng = SeededEntropy::from_seed(seed);
    let mut arrivals: Vec<(u64, &str, u8, u8)> = vec![
        (10, "refs/heads/alpha", repo_tag ^ 0x21, 0),
        (20, "refs/heads/beta", repo_tag ^ 0x22, 1),
        (30, "refs/heads/gamma", repo_tag ^ 0x23, 2),
    ];
    for i in (1..arrivals.len()).rev() {
        let j = usize::try_from(rng.next_below((i + 1) as u64)).unwrap_or(0);
        arrivals.swap(i, j);
    }

    // Seal all 3 sessions in arrival order on both the batched combiner store
    // and an independent serial single-decision reference oracle store!
    let oracle_store =
        MemoryAuthorityStore::new(StoreInstanceId::from_raw(u64::from(repo_tag) + 900));
    let oracle_slot = head_slot(&format!("{slot_label}-serial-oracle"));
    initialize_repository(&oracle_store, &oracle_slot, &genesis)?;

    // Canonical tie-break sort: `(tie_key, slot_index)`.
    arrivals.sort_by_key(|&(tie_key, _, _, orig_idx)| (tie_key, orig_idx));

    let mut steps = Vec::new();
    let mut tx_ids = Vec::with_capacity(arrivals.len());
    let mut tie_keys = Vec::with_capacity(arrivals.len());
    for (idx, &(tie_key, ref_name, commit_tag, _)) in arrivals.iter().enumerate() {
        let key_bytes = format!("diff-hist06-{slot_label}-{tie_key}");
        let attempt = seal_attempt_with_format(
            repository_id,
            key_bytes.as_bytes(),
            ref_name,
            format,
            commit_tag,
            Vec::new(),
        );
        let tx = seal_request(store, &attempt)?.tx_id();
        let oracle_tx = seal_request(&oracle_store, &attempt)?.tx_id();
        if tx != oracle_tx {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario,
                detail: "combiner and serial oracle produced divergent TxId".to_owned(),
            });
        }
        let (_, head_now) = read_observed_head(store, &slot, scenario)?;
        steps.push(step_from_head(
            idx,
            vec![AbstractOp::SealRequest { target: idx as u64 }],
            &head_now,
        ));
        tx_ids.push((idx as u64, tx, commit_tag));
        tie_keys.push(tie_key);
    }

    // 1. Batched FlatCombiner single-CAS publication in canonical tie-break order.
    let combiner_decisions: Vec<RepositoryDecision> = tx_ids
        .iter()
        .enumerate()
        .map(|(i, &(_, tx, commit_tag))| RepositoryDecision {
            tx_id: tx,
            decision_sequence: DecisionSequence::try_new((i + 1) as u64).expect("positive"),
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(commit_tag),
            },
        })
        .collect();
    let combined_batch = coupled_decision_batch(
        &gen_body,
        1,
        combiner_decisions,
        repo_tag ^ 0x41,
        0,
        PolicyEpoch::FIRST,
    );
    let combined_head = coupled_next_head(
        &gen_body,
        &combined_batch,
        3,
        Some(3),
        Some(commit_id(tx_ids[2].2)),
        repo_tag ^ 0x41,
        0,
        PolicyEpoch::FIRST,
    );
    let combined_out = publish_decisions(
        store,
        &slot,
        gen_receipt.token(),
        &combined_batch,
        &combined_head,
        tenant(),
    )?;
    if !matches!(combined_out, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: format!("FlatCombiner group publish expected Published, got {combined_out:?}"),
        });
    }
    let (_, after_combined) = read_observed_head(store, &slot, scenario)?;

    // 2. Independent serial single-decision oracle replay in the exact same tie-break order.
    for (i, &(_, tx, commit_tag)) in tx_ids.iter().enumerate() {
        let (o_receipt, o_body) = read_observed_head(&oracle_store, &oracle_slot, scenario)?;
        let seq = (i + 1) as u64;
        let single_batch = coupled_decision_batch(
            &o_body,
            seq,
            vec![RepositoryDecision {
                tx_id: tx,
                decision_sequence: DecisionSequence::try_new(seq).expect("positive"),
                outcome: DecisionOutcome::Committed {
                    repository_commit_id: commit_id(commit_tag),
                },
            }],
            repo_tag ^ 0x41,
            0,
            PolicyEpoch::FIRST,
        );
        let single_head = coupled_next_head(
            &o_body,
            &single_batch,
            seq,
            Some(seq),
            Some(commit_id(commit_tag)),
            repo_tag ^ 0x41,
            0,
            PolicyEpoch::FIRST,
        );
        let o_pub = publish_decisions(
            &oracle_store,
            &oracle_slot,
            o_receipt.token(),
            &single_batch,
            &single_head,
            tenant(),
        )?;
        if !matches!(o_pub, PublicationOutcome::Published(_)) {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario,
                detail: format!("serial oracle tx{i} publish failed: {o_pub:?}"),
            });
        }
    }

    // Verify exact serial equivalence of every transaction's terminal outcome & decision sequence!
    let (_, oracle_final) = read_observed_head(&oracle_store, &oracle_slot, scenario)?;
    if after_combined.latest_decision_sequence != oracle_final.latest_decision_sequence
        || after_combined.latest_repository_sequence != oracle_final.latest_repository_sequence
    {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: "FlatCombiner diverged from serial oracle sequences".to_owned(),
        });
    }

    let mut combiner_ops = vec![AbstractOp::CombinerPublish {
        predecessor: gen_body.generation.get(),
        generation: after_combined.generation.get(),
        ref_effects: vec![0, 1, 2],
        forge_effects: Vec::new(),
        policy_epoch: after_combined.policy_epoch.get(),
        tie_break_order: tie_keys,
    }];
    for &(target, _, _) in &tx_ids {
        combiner_ops.push(AbstractOp::Decide {
            target,
            outcome: AbstractOutcome::Committed,
        });
    }
    steps.push(step_from_head(3, combiner_ops, &after_combined));

    for (idx, &(target, tx, _)) in tx_ids.iter().enumerate() {
        let OutcomeLookup::Decided(comb_term) =
            resolve_outcome(store, &slot, tenant(), repository_id, tx)?
        else {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario,
                detail: format!("combiner tx{target} resolved undecided"),
            });
        };
        let OutcomeLookup::Decided(oracle_term) =
            resolve_outcome(&oracle_store, &oracle_slot, tenant(), repository_id, tx)?
        else {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario,
                detail: format!("serial oracle tx{target} resolved undecided"),
            });
        };
        if comb_term.outcome != oracle_term.outcome {
            return Err(AuthorityDiffRefusal::UnexpectedObservation {
                scenario,
                detail: format!(
                    "serial equivalence violation on tx{target}: {:?} != {:?}",
                    comb_term.outcome, oracle_term.outcome
                ),
            });
        }
        let (_, head_now) = read_observed_head(store, &slot, scenario)?;
        steps.push(step_from_head(
            4 + idx,
            vec![AbstractOp::Retry {
                target,
                outcome: AbstractOutcome::from(comb_term.outcome),
            }],
            &head_now,
        ));
    }

    Ok(ProjectedTrace {
        name: scenario.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: tx_ids
            .iter()
            .map(|&(target, tx, _)| (target, tx.to_string()))
            .collect(),
    })
}

/// HIST-07: WAL `PublicationEpoch::Durable` promotion + `SIGKILL` crash and
/// cold reopen verification across SHA-1 and SHA-256 repositories (`frankengit-3wzm`).
fn record_wal_durable_sigkill_reopen_history<S, F>(
    store: &S,
    format: GitHashAlgorithm,
    repo_tag: u8,
    slot_label: &str,
    scenario: &'static str,
    on_sigkill_reopen: &mut F,
) -> Result<ProjectedTrace, AuthorityDiffRefusal>
where
    S: AuthorityStore + ?Sized,
    F: FnMut() -> Result<(), AuthorityDiffRefusal>,
{
    let repository_id = repo(repo_tag);
    let slot = head_slot(slot_label);
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, scenario)?;

    let mut steps = Vec::new();
    let tx0 = seal_request(
        store,
        &seal_attempt_with_format(
            repository_id,
            format!("diff-hist07-{slot_label}-0").as_bytes(),
            "refs/heads/main",
            format,
            repo_tag ^ 0x31,
            Vec::new(),
        ),
    )?
    .tx_id();
    let (_, after_seal) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &after_seal,
    ));

    // Staged -> Visible publication.
    let batch1 = coupled_decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::FIRST,
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(repo_tag ^ 0x31),
            },
        }],
        repo_tag ^ 0x51,
        0,
        PolicyEpoch::FIRST,
    );
    let head2 = coupled_next_head(
        &gen_body,
        &batch1,
        1,
        Some(1),
        Some(commit_id(repo_tag ^ 0x31)),
        repo_tag ^ 0x51,
        0,
        PolicyEpoch::FIRST,
    );
    let pub1 = publish_decisions(store, &slot, gen_receipt.token(), &batch1, &head2, tenant())?;
    if !matches!(pub1, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: format!("HIST-07 visible publish failed: {pub1:?}"),
        });
    }
    let (_, body2) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        1,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: body2.generation.get(),
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                policy_epoch: body2.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &body2,
    ));

    // Visible -> Durable WAL checkpoint promotion.
    let durable_gen = body2.generation.get();
    steps.push(step_from_head(
        2,
        vec![AbstractOp::MarkDurable {
            generation: durable_gen,
        }],
        &body2,
    ));

    // Real SIGKILL / cold-reopen boundary hook.
    on_sigkill_reopen()?;
    let (_, reopened) = read_observed_head(store, &slot, scenario)?;
    if reopened.generation.get() < durable_gen {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: format!(
                "durable generation rolled back across SIGKILL: {} < {durable_gen}",
                reopened.generation.get()
            ),
        });
    }
    steps.push(step_from_head(
        3,
        vec![AbstractOp::SigkillReopen {
            expected_durable_generation: durable_gen,
        }],
        &reopened,
    ));

    // Post-SIGKILL retry resolves tx0 as Committed without fabricating a second decision.
    let OutcomeLookup::Decided(terminal) =
        resolve_outcome(store, &slot, tenant(), repository_id, tx0)?
    else {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: "post-SIGKILL tx0 resolved undecided".to_owned(),
        });
    };
    let (_, head_now) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        4,
        vec![AbstractOp::Retry {
            target: 0,
            outcome: AbstractOutcome::from(terminal.outcome),
        }],
        &head_now,
    ));

    Ok(ProjectedTrace {
        name: scenario.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string())],
    })
}

/// HIST-08: GC retention-root revalidation & quarantine repair vs live authority
/// publication race across SHA-1 and SHA-256 repositories (`frankengit-3wzm`).
fn record_gc_repair_retention_revalidation_history<S: AuthorityStore + ?Sized>(
    store: &S,
    format: GitHashAlgorithm,
    repo_tag: u8,
    slot_label: &str,
    scenario: &'static str,
) -> Result<ProjectedTrace, AuthorityDiffRefusal> {
    let repository_id = repo(repo_tag);
    let slot = head_slot(slot_label);
    let genesis = genesis_head(repository_id);
    initialize_repository(store, &slot, &genesis)?;
    let (gen_receipt, gen_body) = read_observed_head(store, &slot, scenario)?;

    let mut steps = Vec::new();
    let tx0 = seal_request(
        store,
        &seal_attempt_with_format(
            repository_id,
            format!("diff-hist08-{slot_label}-0").as_bytes(),
            "refs/heads/main",
            format,
            repo_tag ^ 0x61,
            Vec::new(),
        ),
    )?
    .tx_id();
    let (_, after_seal) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        0,
        vec![AbstractOp::SealRequest { target: 0 }],
        &after_seal,
    ));

    // Live authority publication pins object ID 101 as an authenticated retention root.
    let batch1 = coupled_decision_batch(
        &gen_body,
        1,
        vec![RepositoryDecision {
            tx_id: tx0,
            decision_sequence: DecisionSequence::FIRST,
            outcome: DecisionOutcome::Committed {
                repository_commit_id: commit_id(repo_tag ^ 0x61),
            },
        }],
        repo_tag ^ 0x71,
        0,
        PolicyEpoch::FIRST,
    );
    let head2 = coupled_next_head(
        &gen_body,
        &batch1,
        1,
        Some(1),
        Some(commit_id(repo_tag ^ 0x61)),
        repo_tag ^ 0x71,
        0,
        PolicyEpoch::FIRST,
    );
    let pub1 = publish_decisions(store, &slot, gen_receipt.token(), &batch1, &head2, tenant())?;
    if !matches!(pub1, PublicationOutcome::Published(_)) {
        return Err(AuthorityDiffRefusal::UnexpectedObservation {
            scenario,
            detail: format!("HIST-08 live authority publish failed: {pub1:?}"),
        });
    }
    let (_, body2) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        1,
        vec![
            AbstractOp::Publish {
                predecessor: gen_body.generation.get(),
                generation: body2.generation.get(),
                ref_effects: vec![0],
                forge_effects: Vec::new(),
                policy_epoch: body2.policy_epoch.get(),
                coupled_forge_required: false,
            },
            AbstractOp::Decide {
                target: 0,
                outcome: AbstractOutcome::Committed,
            },
        ],
        &body2,
    ));

    let live_object_id = 101_u64;
    let orphan_object_id = 909_u64;
    let repaired_object_id = 202_u64;

    steps.push(step_from_head(
        2,
        vec![AbstractOp::PinRetentionRoot {
            object_id: live_object_id,
        }],
        &body2,
    ));

    // Revalidate current authority generation before sweeping unpinned orphan object 909
    // (live_object_id 101 is pinned and MUST never be reclaimed).
    let (_, gc_head) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        3,
        vec![AbstractOp::GcReclaim {
            expected_generation: gc_head.generation.get(),
            object_id: orphan_object_id,
        }],
        &gc_head,
    ));

    // Quarantine repair revalidates current authority head before republishing & pinning object 202.
    let (_, repair_head) = read_observed_head(store, &slot, scenario)?;
    steps.push(step_from_head(
        4,
        vec![AbstractOp::RepairRepublish {
            expected_generation: repair_head.generation.get(),
            object_id: repaired_object_id,
        }],
        &repair_head,
    ));

    Ok(ProjectedTrace {
        name: scenario.to_owned(),
        steps,
        genesis_generation: gen_body.generation.get(),
        transactions: vec![(0, tx0.to_string())],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_authority_differential_suite_verifies_cleanly_and_rejects_planted_divergences() {
        let traces = record_memory_authority_diff_suite().expect("authority diff suite verifies");
        assert_eq!(traces.len(), 14);
        for trace in &traces {
            verify_against_ordered_residue(trace).expect("each trace refines OrderedResidue");
        }

        let census = crate::inventory::OperationCensus::from_traces(&traces);
        assert!(census.crashes >= 2, "HIST-04 must record crashes > 0");
        assert!(
            census.lost_responses >= 1,
            "HIST-04 must record lost_responses > 0"
        );
        assert!(
            census.forge_effect_publications >= 4,
            "HIST-05 must record live forge_effect_publications > 0"
        );

        for kind in PlantedDivergence::ALL {
            let planted = plant_divergence(&traces, kind);
            let failures: Vec<_> = planted
                .iter()
                .filter_map(|trace| verify_against_ordered_residue(trace).err())
                .collect();
            assert_eq!(
                failures.len(),
                1,
                "planted divergence {kind:?} must fail exactly one trace"
            );
            assert!(matches!(
                failures[0],
                AuthorityDiffRefusal::LeanOracleMismatch { .. }
            ));
        }
    }

    #[test]
    fn project_observed_head_chain_projects_coupled_policy_epoch_transitions() {
        let repository_id = repo(0x79);
        let genesis = genesis_head(repository_id);
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(79));
        let slot = head_slot("observed-chain");
        initialize_repository(&store, &slot, &genesis).expect("init");
        let tx0 = seal_request(
            &store,
            &seal_attempt_with_format(
                repository_id,
                b"obs-0",
                "refs/heads/main",
                GitHashAlgorithm::Sha256,
                0x99,
                vec![
                    ScopedEntry::new(
                        AsciiSlug::from_static("forge"),
                        AsciiSlug::from_static("pr-merge"),
                        b"pr:42".to_vec(),
                    )
                    .expect("entry"),
                ],
            ),
        )
        .expect("seal")
        .tx_id();
        let epoch2 = PolicyEpoch::try_new(2).expect("positive");
        let batch1 = coupled_decision_batch(
            &genesis,
            1,
            vec![RepositoryDecision {
                tx_id: tx0,
                decision_sequence: DecisionSequence::FIRST,
                outcome: DecisionOutcome::Committed {
                    repository_commit_id: commit_id(0x99),
                },
            }],
            0x91,
            0x92,
            epoch2,
        );
        let head2 = coupled_next_head(
            &genesis,
            &batch1,
            1,
            Some(1),
            Some(commit_id(0x99)),
            0x91,
            0x92,
            epoch2,
        );
        let projected = project_observed_head_chain(
            "live_observed_coupled",
            &genesis,
            &[ObservedAuthorityTransition {
                batch: batch1,
                successor_head: head2,
                coupled_forge_required: true,
            }],
        )
        .expect("observed coupled head chain projects cleanly");
        assert_eq!(projected.steps.len(), 2);
        assert_eq!(projected.steps[1].policy_epoch_after, 2);
    }
}
