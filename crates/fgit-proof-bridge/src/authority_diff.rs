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

use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};

use fgit_authority::{
    AuthorityFailure, AuthorityOpKind, AuthorityStore, ExpectedOld, FaultDirective, FaultKind,
    FaultPlan, FaultableAuthorityStore, HeadKey, HeadRead, IdempotencyKey, ImmutableRead,
    MemoryAuthorityStore, OutcomeFailure, OutcomeLookup, ProposedNew, PublicationOutcome,
    RefCommand, SealAttempt, SealFailure, SemanticRequest, StoreInstanceId, body_key,
    canonical_body_id, initialize_repository, publish_decisions, resolve_outcome, seal_request,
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
use fgit_types::label::{SchemaFamily, SchemaId};
use fgit_types::native::{GitHashAlgorithm, GitOid, GitOidSha1};
use fgit_types::numeric::{
    DecisionSequence, HeadGeneration, PolicyEpoch, RegistryEpoch, RepositorySequence,
};
use fgit_types::refs::RefName;
use fgit_types::vocabulary::{DecisionOutcome, RefusalCode};

use crate::project::{AbstractOp, AbstractOutcome, ProjectedStep, ProjectedTrace};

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
}

impl PlantedDivergence {
    /// CLI flag name accepted by `fgit-proof-bridge-gen authority-diff --planted-divergence`.
    #[must_use]
    pub const fn as_flag(self) -> &'static str {
        match self {
            Self::InterruptedAdvancesGeneration => "interrupted-advances-gen",
            Self::RetryFlipsTerminalOutcome => "retry-flips-outcome",
        }
    }

    /// Parses a CLI flag value into a [`PlantedDivergence`].
    #[must_use]
    pub fn parse_flag(value: &str) -> Option<Self> {
        match value {
            "interrupted-advances-gen" => Some(Self::InterruptedAdvancesGeneration),
            "retry-flips-outcome" => Some(Self::RetryFlipsTerminalOutcome),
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
    let request = SemanticRequest::build(
        SchemaId::new(SchemaFamily::from_static("receive-pack"), 1, 0),
        GitHashAlgorithm::Sha1,
        true,
        vec![RefCommand {
            name: RefName::try_new(ref_name.as_bytes()).expect("valid static ref name"),
            expected_old: ExpectedOld::Absent,
            proposed_new: ProposedNew::Update(GitOid::Sha1(GitOidSha1::from_bytes([oid_byte; 20]))),
            force: false,
        }],
        Vec::new(),
        Vec::new(),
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
    }
}

/// Records three real Rust `fgit-authority` histories over any [`AuthorityStore`]:
///
/// 1. `authority_interrupted_publication`: body-first staging (`Staged`) interrupted
///    before head CAS (`InterruptedPublication`), proving anti-rollback and
///    undecided state before completing publication and idempotent observation.
/// 2. `authority_cas_loser_retry_disjoint`: two sealed writers race on one genesis
///    token; loser gets `PredecessorMismatch` (`InterruptedPublication`), reloads
///    the winning head, republishes its exact sealed `TxId` cleanly, and winner's
///    duplicate retry observes `AlreadyDecided` (`Retry`).
/// 3. `authority_cas_loser_retry_conflict_refusal`: same competing-CAS race on a
///    shared ref; loser revalidates on the winning head and publishes a
///    decision-only refusal (`ExpectedOldRefMismatch`) without moving
///    `repository_sequence`, then a retry preserves `Refused`.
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
    ];
    for trace in &traces {
        verify_against_ordered_residue(trace)?;
    }
    Ok(traces)
}

/// Records the full differential suite for `fgit-proof-bridge-gen authority-diff`:
/// the three backend-agnostic `AuthorityStore` histories PLUS a fourth history
/// driving `FaultableAuthorityStore` with an injected `CompareExchangeHead`
/// `LoseRequest` fault during `publish_decisions`.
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
/// any seal, outcome uniqueness, successor continuity, anti-rollback, or
/// sequence-position invariant fails.
pub fn verify_against_ordered_residue(trace: &ProjectedTrace) -> Result<(), AuthorityDiffRefusal> {
    let genesis = trace.genesis_generation;
    let mut sealed: BTreeMap<u64, bool> = BTreeMap::new();
    let mut outcomes: BTreeMap<u64, AbstractOutcome> = BTreeMap::new();
    let mut generation: u64 = 0;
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

        let (added_decisions, added_commits) = match step.operations.as_slice() {
            [] => (0_u64, 0_u64),
            [
                AbstractOp::Publish {
                    predecessor,
                    generation: next_gen,
                    ..
                },
                decisions @ ..,
            ] => {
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
                generation = next;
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
        ("interrupted-pub", 0x61_u8, 2_u64, 1_u64, 1_u64),
        ("cas-loser-disjoint", 0x62_u8, 3_u64, 2_u64, 2_u64),
        ("cas-loser-conflict", 0x63_u8, 3_u64, 2_u64, 1_u64),
    ];
    for (label, repo_tag, exp_gen, exp_dec, exp_repo) in expected_slots {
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
        for step in &mut trace.steps {
            match kind {
                PlantedDivergence::InterruptedAdvancesGeneration => {
                    if matches!(
                        step.operations.as_slice(),
                        [AbstractOp::InterruptedPublication { .. }]
                    ) {
                        step.generation_after += 1;
                        applied = true;
                        break 'outer;
                    }
                }
                PlantedDivergence::RetryFlipsTerminalOutcome => {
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
        }
    }
    assert!(
        applied,
        "plant_divergence({kind:?}) found no matching step to mutate"
    );
    mutated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_authority_differential_suite_verifies_cleanly_and_rejects_planted_divergences() {
        let traces = record_memory_authority_diff_suite().expect("authority diff suite verifies");
        assert_eq!(traces.len(), 4);
        for trace in &traces {
            verify_against_ordered_residue(trace).expect("each trace refines OrderedResidue");
        }

        for kind in [
            PlantedDivergence::InterruptedAdvancesGeneration,
            PlantedDivergence::RetryFlipsTerminalOutcome,
        ] {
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
}
