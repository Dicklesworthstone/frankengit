//! Bounded, wire-ordered publication of independent receive transactions.
//!
//! A session keeps one seal and terminal decision per command. Only the
//! physical publication is combined: every chunk is evaluated from one real
//! authenticated head, with earlier accepted ref effects visible to later
//! commands, and published by one chronicle plan and exact-predecessor CAS.
//! The working ref state is private derived preparation, never an authority
//! head and never visible to readers before that CAS succeeds.

use std::collections::BTreeSet;

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, AuthorityStore, AuthorityVersionToken,
    CumulativeOutcomes, HeadRead, HeadReadReceipt, ImmutableRead, OutcomeLookup, PutOutcome,
    TerminalOutcome, body_key_for_id, indexed_outcomes, indexed_outcomes_async,
    read_authority_head_body, read_authority_head_body_async, read_decision_batch_body,
    read_decision_batch_body_async, reconcile_outcome, seal_requests,
};
use fgit_chronicle::{
    LostCandidate, PublicationBasis, PublicationPlan, PublicationVerdict, ResultingRoots,
    VerifiedPublication, collect_cumulative_outcomes_from_authenticated_capsule_checkpoint,
    publish_with_cumulative, verify_checkpoint_successor, verify_pair,
};
use fgit_codec::{CryptoBodyIdentity, RefusalRecordBody, RepositoryDecisionBatchBody, encode_body};
use fgit_txn::combiner::BatchBounds;
use fgit_types::{DecisionOutcome, Digest, GitOid, RefusalCode, TxId};

use super::{
    AdmissionContext, AdmissionError, AdmissionEvidence, AdmissionInput, AdmissionLimits,
    AdmissionProjection, AdmissionSnapshot, AsyncAdmissionProjection, CanonicalAdmissionProjection,
    CanonicalAdmissionStore, CanonicalRefState, CommitMaterialization, LoweredRequest,
    PlannedPublication, PreparedCommit, ProjectionFailure, SessionPlan, TransactionFoldReport,
    TransactionRequest, ValidatedClosure, ValidationBasis, basis_from_authenticated,
    canonical_ref_state_root, complete_async_commit_materialization,
    complete_commit_materialization, model_request_with_promised_closure,
    permitted_object_closure_root, prepare_canonical_commit, prepare_publication_fold,
    prepare_refusal_record, prepare_refusal_record_async, read_basis, read_basis_async,
    refusal_body_bytes, refusal_record_id, seal_attempt, validate_commit_materialization,
};

/// Maximum logical transactions sharing one receive publication.
pub const MAX_BATCH_DECISIONS: usize = 64;
/// Maximum canonical decision-batch bytes staged for one receive publication.
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;

/// One invocation's immutable input and reusable owned request closure.
///
/// Only one command is materialized at a time. Its complete request owns this
/// set until staging finishes or the command is refused, then returns the set
/// for the next command. The original validation remains immutably borrowed
/// across chunk boundaries and CAS replans, so reuse cannot change its members.
pub(super) struct SessionRequestClosure<'input> {
    source: &'input ValidatedClosure,
    objects: Option<BTreeSet<GitOid>>,
    #[cfg(test)]
    pub(super) copies: usize,
}

impl<'input> SessionRequestClosure<'input> {
    pub(super) const fn new(source: &'input ValidatedClosure) -> Self {
        Self {
            source,
            objects: None,
            #[cfg(test)]
            copies: 0,
        }
    }

    pub(super) fn prepare<'request>(
        &'request mut self,
        context: &AdmissionContext,
        lowered: &LoweredRequest,
        tx_id: TxId,
        snapshot: &AdmissionSnapshot,
    ) -> Result<BatchPreparation<'request>, AdmissionError> {
        let objects = self.objects.take().unwrap_or_else(|| {
            #[cfg(test)]
            {
                self.copies += 1;
            }
            self.source.objects.clone()
        });
        let request =
            model_request_with_promised_closure(context, &lowered.semantic, tx_id, objects)?;
        match prepare_publication_fold(
            context,
            &lowered.semantic,
            &request,
            snapshot,
            lowered.pre_fold_refusal,
        ) {
            Ok(fold) => Ok(BatchPreparation::Commit(PreparedBatchCommit {
                prepared: Box::new(PreparedCommit { request, fold }),
                reusable: &mut self.objects,
            })),
            Err(code) => {
                self.objects = Some(request.promised_closure);
                Ok(BatchPreparation::Refuse(code))
            }
        }
    }
}

pub(super) enum BatchPreparation<'request> {
    Refuse(RefusalCode),
    Commit(PreparedBatchCommit<'request>),
}

/// Return ownership even when staging refuses, errors, or its future is dropped.
/// The materializer receives an immutable borrow of the complete request.
pub(super) struct PreparedBatchCommit<'request> {
    prepared: Box<PreparedCommit>,
    reusable: &'request mut Option<BTreeSet<GitOid>>,
}

impl std::ops::Deref for PreparedBatchCommit<'_> {
    type Target = PreparedCommit;

    fn deref(&self) -> &Self::Target {
        &self.prepared
    }
}

impl Drop for PreparedBatchCommit<'_> {
    fn drop(&mut self) {
        *self.reusable = Some(std::mem::take(&mut self.prepared.request.promised_closure));
    }
}

/// Private staging lifecycle for one unpublished ref chunk and one CAS attempt.
/// Preparations may retain bounded immutable frames. A semantic refusal applies
/// only to its own command. A failed storage flush stops publication of the
/// attempt and must never be turned into a sibling's terminal refusal.
pub trait RefBatchStaging: Send {
    /// Prepare one committing fold in wire order. Its returned roots may enter
    /// the private overlay; they are publishable only after the final flush.
    fn prepare<'a>(
        &'a mut self,
        state: BatchRefPreparation<'a>,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a;

    /// Settle every pending immutable placement before the next refusal's
    /// evidence, or before attempting the one authority-head publication.
    fn flush(&mut self) -> impl Future<Output = Result<(), RefusalCode>> + Send;

    /// Finalize staging right before sealing and publishing this chunk's one
    /// authority head. Implementations that defer the chunk's final ref-state
    /// frame until publication stage and flush it here using the chunk's final
    /// driver-owned ref state when present.
    fn finish<'a>(
        &'a mut self,
        _final_state: Option<&'a BatchRefState>,
    ) -> impl Future<Output = Result<(), RefusalCode>> + Send + 'a {
        self.flush()
    }
}

pub(super) struct ImmediateRefBatch<'a, S: AsyncAuthorityStore + ?Sized, P: ?Sized> {
    pub(super) projection: &'a P,
    pub(super) store: &'a S,
    pub(super) cx: &'a S::Context,
}

impl<S, P> RefBatchStaging for ImmediateRefBatch<'_, S, P>
where
    S: AsyncAuthorityStore + ?Sized,
    P: AsyncAdmissionProjection<S> + ?Sized,
{
    async fn prepare<'a>(
        &'a mut self,
        state: BatchRefPreparation<'a>,
        request: &'a TransactionRequest,
        fold: &'a TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> Result<CommitMaterialization, ProjectionFailure> {
        self.projection
            .materialize_batch_commit_async(self.store, self.cx, &state, request, fold, closure)
            .await
    }

    fn flush(&mut self) -> impl Future<Output = Result<(), RefusalCode>> + Send {
        std::future::ready(Ok(()))
    }
}

/// Ref state derived from an authenticated basis and accepted earlier folds.
///
/// Construction and advancement are private to the admission driver. A
/// materializer can inspect the original basis and current ref state but
/// cannot mint a successor authenticated head or promote staging to authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchRefState {
    basis: PublicationBasis,
    refs: CanonicalRefState,
    preparation_open: bool,
}

impl BatchRefState {
    /// The one authenticated head against which the whole chunk is prepared.
    #[must_use]
    pub const fn basis(&self) -> &PublicationBasis {
        &self.basis
    }

    /// That basis's refs plus accepted earlier ref effects in this chunk.
    #[must_use]
    pub const fn refs(&self) -> &CanonicalRefState {
        &self.refs
    }
}

/// Exclusive preparation access without permission to replace or advance the
/// driver's state. Its shared view supports ordinary materializers; the only
/// mutable operation lends an opaque, automatically restored successor.
pub struct BatchRefPreparation<'a> {
    state: &'a mut BatchRefState,
}

impl std::ops::Deref for BatchRefPreparation<'_> {
    type Target = BatchRefState;

    fn deref(&self) -> &Self::Target {
        self.state
    }
}

impl<'a> BatchRefPreparation<'a> {
    /// Prepare an exact successor using only the touched refs as undo state.
    ///
    /// The preparation exclusively borrows this private map and restores it
    /// when consumed or dropped, including on semantic or storage failure.
    /// Only the admission driver advances accepted effects after independently
    /// validating the returned materialization. Immutable staging and authority
    /// publication retain their ordinary completion and cancellation contracts.
    pub fn prepare_canonical_commit(
        self,
        request: &TransactionRequest,
        fold: &TransactionFoldReport,
        closure: &ValidatedClosure,
        root_layout: fgit_types::layout::RootLayoutVersion,
        inherited_closure: Option<&super::PermittedObjectClosure>,
        evidence: super::CommitEvidence,
        reusable: Option<super::PreparedCanonicalClosure>,
    ) -> Result<super::PreparedCanonicalCommit<'a>, RefusalCode> {
        super::prepare_canonical_commit_from_ref_state(
            &self.state.basis,
            request,
            fold,
            closure,
            super::ref_staging::RefStateInput::Borrowed(
                &mut self.state.refs,
                Some(&mut self.state.preparation_open),
            ),
            root_layout,
            inherited_closure,
            evidence,
            reusable,
        )
    }
}

/// Shared synchronous canonical staging for an ordinary transaction or a
/// derived in-batch ref state. The public projection remains the capability
/// boundary; neither path accepts caller-computed successor roots.
pub(super) fn materialize_canonical<Store, Evidence>(
    projection: &CanonicalAdmissionProjection<Store, Evidence>,
    basis: &PublicationBasis,
    current: CanonicalRefState,
    request: &TransactionRequest,
    fold: &TransactionFoldReport,
    closure: &ValidatedClosure,
) -> Result<CommitMaterialization, ProjectionFailure>
where
    Store: CanonicalAdmissionStore,
    Evidence: AdmissionEvidence,
{
    let evidence = projection
        .evidence
        .commit_evidence(basis, request, fold)
        .map_err(ProjectionFailure::Refuse)?;
    let prepared = prepare_canonical_commit(
        basis,
        request,
        fold,
        closure,
        current,
        fgit_types::layout::RootLayoutVersion::LegacyWholeBody,
        evidence,
    )
    .map_err(ProjectionFailure::Refuse)?;
    let ref_root =
        canonical_ref_state_root(prepared.next_ref_state()).map_err(ProjectionFailure::Refuse)?;
    projection
        .store
        .stage_ref_state(ref_root, prepared.next_ref_state().clone())
        .map_err(ProjectionFailure::Unavailable)?;
    let closure_root = permitted_object_closure_root(prepared.object_closure())
        .map_err(ProjectionFailure::Refuse)?;
    projection
        .store
        .stage_permitted_object_closure(closure_root, prepared.object_closure().clone())
        .map_err(ProjectionFailure::Unavailable)?;
    Ok(prepared.into_materialization())
}

/// The pure state machine shared by the blocking and asynchronous drivers.
struct BatchAttempt {
    basis: PublicationBasis,
    state: Option<BatchRefState>,
    snapshot: Option<AdmissionSnapshot>,
    snapshot_refusal: Option<RefusalCode>,
    expected_closure_root: Digest,
    publication: PublicationPlan,
    roots: ResultingRoots,
}

impl BatchAttempt {
    fn new(
        basis: PublicationBasis,
        snapshot: Result<AdmissionSnapshot, RefusalCode>,
        expected_closure_root: Digest,
    ) -> Result<Self, AdmissionError> {
        let (snapshot, state, snapshot_refusal) = match snapshot {
            Ok(snapshot) => {
                let refs = match &snapshot.head_target {
                    Some(target) => CanonicalRefState::new_with_head_target(
                        snapshot.refs.clone(),
                        target.clone(),
                    ),
                    None => Ok(CanonicalRefState::new(snapshot.refs.clone())),
                }
                .map_err(AdmissionError::AsyncProjectionUnavailable)?;
                let state = BatchRefState {
                    basis: basis.clone(),
                    refs,
                    preparation_open: false,
                };
                (Some(snapshot), Some(state), None)
            }
            Err(code) => (None, None, Some(code)),
        };
        Ok(Self {
            roots: ResultingRoots::carried_forward(&basis),
            publication: PublicationPlan::open(basis.clone())?,
            basis,
            state,
            snapshot,
            snapshot_refusal,
            expected_closure_root,
        })
    }

    fn prepare<'request>(
        &self,
        context: &AdmissionContext,
        request: &LoweredRequest,
        tx_id: TxId,
        closure: &'request mut SessionRequestClosure<'_>,
    ) -> Result<BatchPreparation<'request>, AdmissionError> {
        if let Some(code) = self.snapshot_refusal {
            return Ok(BatchPreparation::Refuse(code));
        }
        let snapshot = self
            .snapshot
            .as_ref()
            .ok_or(AdmissionError::MaterializationMismatch(
                "microbatch snapshot",
            ))?;
        closure.prepare(context, request, tx_id, snapshot)
    }

    fn state(&self) -> Result<&BatchRefState, AdmissionError> {
        self.state
            .as_ref()
            .ok_or(AdmissionError::MaterializationMismatch(
                "microbatch ref state",
            ))
    }

    fn preparation_state(&mut self) -> Result<BatchRefPreparation<'_>, AdmissionError> {
        let state = self
            .state
            .as_mut()
            .ok_or(AdmissionError::MaterializationMismatch(
                "microbatch ref state",
            ))?;
        Ok(BatchRefPreparation { state })
    }

    fn require_restored_ref_state(&self) -> Result<(), AdmissionError> {
        if self.state()?.preparation_open {
            return Err(AdmissionError::MaterializationMismatch(
                "microbatch unrestored ref state",
            ));
        }
        Ok(())
    }

    fn commit(
        mut self,
        context: &AdmissionContext,
        lowered: &LoweredRequest,
        prepared: &PreparedCommit,
        materialization: CommitMaterialization,
    ) -> Result<Self, AdmissionError> {
        validate_commit_materialization(
            context,
            &self.basis,
            prepared.request.tx_id,
            &lowered.semantic,
            self.expected_closure_root,
            &materialization,
        )?;
        let effects = prepared
            .fold
            .effects()
            .ok_or(AdmissionError::MaterializationMismatch(
                "microbatch committed fold",
            ))?;
        if !effects.forge.is_empty() || !effects.retention.is_empty() || !effects.outbox.is_empty()
        {
            return Err(AdmissionError::MaterializationMismatch(
                "microbatch non-ref effects",
            ));
        }
        // Consume the private attempt while advancing its owned ref map. Any
        // failure discards the attempt, never a partially advanced state. The
        // materializer's independently checked successor remains unchanged.
        let mut state = self
            .state
            .take()
            .ok_or(AdmissionError::MaterializationMismatch(
                "microbatch ref state",
            ))?;
        state.refs = state.refs.into_applied(&effects.refs).map_err(|_| {
            AdmissionError::MaterializationMismatch("microbatch successor ref state")
        })?;
        self.state = Some(state);

        // The fold snapshot already equals the prior in-batch ref state.
        // Apply only this accepted command's net effects; copying the entire
        // repository here makes independent single-ref commands quadratic.
        let snapshot = self
            .snapshot
            .as_mut()
            .ok_or(AdmissionError::MaterializationMismatch(
                "microbatch snapshot",
            ))?;
        for (name, effect) in &effects.refs {
            match effect {
                fgit_reference::effect::RefEffect::Set(oid) => {
                    snapshot.refs.insert(name.clone(), *oid);
                }
                fgit_reference::effect::RefEffect::Delete => {
                    snapshot.refs.remove(name);
                }
            }
        }
        self.roots = materialization.roots;
        self.publication.commit(materialization.record);
        Ok(self)
    }

    /// Refusal records carry their final ordinal before hashing or staging.
    fn stamp_refusal(
        &self,
        mut refusal: RefusalRecordBody,
    ) -> Result<RefusalRecordBody, AdmissionError> {
        let mut sequence = self.basis.open_decision_sequence()?;
        for _ in 0..self.publication.len() {
            sequence = sequence.next().map_err(|_| {
                AdmissionError::Chronicle(fgit_chronicle::ChronicleRefusal::SequenceExhausted {
                    counter: "decision sequence",
                })
            })?;
        }
        refusal.decision_sequence = sequence;
        Ok(refusal)
    }

    fn refuse(&mut self, refusal: &RefusalRecordBody) -> Result<(), AdmissionError> {
        self.publication
            .refuse(refusal.tx_id, refusal.code, refusal_record_id(refusal)?);
        Ok(())
    }

    fn seal(
        self,
        cumulative: &CumulativeOutcomes,
        expected: AuthorityVersionToken,
    ) -> Result<VerifiedPublication, AdmissionError> {
        let publication =
            self.publication
                .seal(&CryptoBodyIdentity, self.roots, cumulative, expected)?;
        let observed = encode_body(publication.batch())
            .map_err(AdmissionError::HeadCodec)?
            .len();
        if observed > MAX_BATCH_BYTES {
            return Err(AdmissionError::MicrobatchBytesExceeded {
                limit: MAX_BATCH_BYTES,
                observed,
            });
        }
        Ok(publication)
    }
}

fn bounds() -> Result<BatchBounds, AdmissionError> {
    BatchBounds::try_new(MAX_BATCH_DECISIONS as u32, MAX_BATCH_BYTES as u64, 0)
        .map_err(|_| AdmissionError::InvalidLimit)
}

/// Reconcile the derived accelerator with one authenticated cumulative read.
/// This avoids a full historical replay for every new command while retaining
/// the same conflict check as the single-transaction outcome resolver.
fn known_outcome(
    cumulative: &CumulativeOutcomes,
    tx_id: TxId,
    indexed: OutcomeLookup,
) -> Result<Option<TerminalOutcome>, AdmissionError> {
    let replayed = cumulative
        .decision_for(tx_id)
        .map_or(OutcomeLookup::Undecided, OutcomeLookup::Decided);
    Ok(match reconcile_outcome(indexed, replayed)? {
        OutcomeLookup::Decided(terminal) => Some(terminal),
        OutcomeLookup::Undecided => None,
    })
}

fn remember(
    known: &mut [Option<TerminalOutcome>],
    completed: &mut Vec<TerminalOutcome>,
    index: usize,
    terminal: TerminalOutcome,
) {
    known[index] = Some(terminal);
    while let Some(Some(next)) = known.get(completed.len()) {
        completed.push(*next);
    }
}

/// A validation witness may advance only over an exact publication consisting
/// entirely of this session's already authenticated outcomes. In particular,
/// one matching command inside somebody else's batch is not enough.
fn owns_batch(
    batch: &RepositoryDecisionBatchBody,
    plan: &SessionPlan,
    known: &[Option<TerminalOutcome>],
    closure_root: Digest,
) -> bool {
    !batch.decisions.is_empty()
        && batch.compaction_generation_link.is_none()
        && batch.decisions.iter().all(|decision| {
            plan.tx_ids.iter().zip(known).any(|(tx_id, terminal)| {
                *tx_id == decision.tx_id
                    && *terminal
                        == Some(TerminalOutcome {
                            decision_sequence: decision.decision_sequence,
                            outcome: decision.outcome,
                        })
            })
        })
        && batch.committed_rcrs.iter().all(|record| {
            record.object_closure_root == closure_root
                && batch.decisions.iter().any(|decision| {
                    decision.tx_id == record.tx_id
                        && matches!(decision.outcome, DecisionOutcome::Committed { .. })
                })
        })
}

fn continuation_preserves_authority(
    previous: &PublicationBasis,
    observed: &PublicationBasis,
) -> bool {
    let previous = previous.body();
    let observed = observed.body();
    observed.configuration_root == previous.configuration_root
        && observed.policy_epoch == previous.policy_epoch
        && observed.format_registry_epoch == previous.format_registry_epoch
        && observed.last_checkpoint_id == previous.last_checkpoint_id
        && observed.retention_root == previous.retention_root
        && observed.forge_position_root == previous.forge_position_root
        && observed.outbox_root == previous.outbox_root
}

fn advance_validation<S: AuthorityStore + ?Sized>(
    store: &S,
    validation: &mut Option<ValidationBasis>,
    observed: &PublicationBasis,
    plan: &SessionPlan,
    known: &[Option<TerminalOutcome>],
    closure_root: Digest,
) -> Result<(), AdmissionError> {
    let Some(permitted) = validation.as_mut() else {
        return Ok(());
    };
    if observed.id() == permitted.head {
        return Ok(());
    }
    let mut cursor = observed.clone();
    // At least one previously resolved command must own every traversed head.
    // This is a session-sized verification bound, never an arbitrary history walk.
    for _ in 0..plan.lowered.len() {
        let Some(predecessor) = cursor.body().predecessor_head_id else {
            return Ok(());
        };
        let previous =
            PublicationBasis::new(predecessor, read_authority_head_body(store, predecessor)?);
        if !continuation_preserves_authority(&previous, &cursor) {
            return Ok(());
        }
        let tail =
            cursor
                .body()
                .decision_tail_id
                .ok_or(AdmissionError::MaterializationMismatch(
                    "receive continuation decision tail",
                ))?;
        let batch = read_decision_batch_body(store, tail)?;
        verify_pair(&CryptoBodyIdentity, &previous, &batch, cursor.body())?;
        if !owns_batch(&batch, plan, known, closure_root) {
            return Ok(());
        }
        if previous.id() == permitted.head {
            permitted.head = observed.id();
            return Ok(());
        }
        cursor = previous;
    }
    Ok(())
}

async fn advance_validation_async<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    validation: &mut Option<ValidationBasis>,
    observed: &PublicationBasis,
    plan: &SessionPlan,
    known: &[Option<TerminalOutcome>],
    closure_root: Digest,
) -> Result<(), AdmissionError> {
    let Some(permitted) = validation.as_mut() else {
        return Ok(());
    };
    if observed.id() == permitted.head {
        return Ok(());
    }
    let mut cursor = observed.clone();
    let mut crossed_owned_batch = false;
    // Charge checkpoints against the same bounded walk as decision batches.
    for _ in 0..plan.lowered.len() {
        let Some(predecessor) = cursor.body().predecessor_head_id else {
            return Ok(());
        };
        let previous = PublicationBasis::new(
            predecessor,
            read_authority_head_body_async(store, cx, predecessor).await?,
        );
        if cursor.body().decision_tail_id == previous.body().decision_tail_id {
            // An unchanged tail is only a hint. Require the original capsule
            // and the exact checkpoint-only successor. An exact-head grant
            // cannot cross even this transition.
            if permitted.authority.is_none() {
                return Ok(());
            }
            let invalid = AdmissionError::AsyncProjectionUnavailable(RefusalCode::EvidenceInvalid);
            let Some(id) = cursor.body().last_checkpoint_id else {
                return Err(invalid);
            };
            let key = body_key_for_id(id.as_internal_object_id())?;
            let ImmutableRead::Present(bytes) = store.read_immutable(cx, &key).await? else {
                return Err(AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::EvidenceMissing,
                ));
            };
            verify_checkpoint_successor(&previous, cursor.body(), &bytes).map_err(|_| invalid)?;
        } else {
            if !continuation_preserves_authority(&previous, &cursor) {
                return Ok(());
            }
            let tail =
                cursor
                    .body()
                    .decision_tail_id
                    .ok_or(AdmissionError::MaterializationMismatch(
                        "receive continuation decision tail",
                    ))?;
            let batch = read_decision_batch_body_async(store, cx, tail).await?;
            verify_pair(&CryptoBodyIdentity, &previous, &batch, cursor.body())?;
            if !owns_batch(&batch, plan, known, closure_root) {
                return Ok(());
            }
            crossed_owned_batch = true;
        }
        if previous.id() == permitted.head {
            // A checkpoint alone still takes the normal snapshot comparison.
            // Only our own decisions explain changes to the visible ref roots.
            if crossed_owned_batch {
                permitted.head = observed.id();
            }
            return Ok(());
        }
        cursor = previous;
    }
    Ok(())
}

fn same_head(read: HeadRead, expected: AuthorityVersionToken) -> Result<bool, AdmissionError> {
    match read {
        HeadRead::Present(receipt) => Ok(receipt.token() == expected),
        HeadRead::Absent => Err(AdmissionError::HeadAbsent),
    }
}

enum PublicationResolution {
    /// The CAS selected this exact batch; authenticate its returned receipt.
    Published(HeadReadReceipt),
    /// These outcomes were resolved from the canonical stream by chronicle.
    Recovered(Vec<(TxId, TerminalOutcome)>),
}

fn publication_resolution(verdict: PublicationVerdict) -> PublicationResolution {
    match verdict {
        PublicationVerdict::Published(receipt) => PublicationResolution::Published(receipt.head),
        PublicationVerdict::AlreadyDecided { decided }
        | PublicationVerdict::Lost(LostCandidate::Superseded { decided }) => {
            PublicationResolution::Recovered(decided)
        }
        PublicationVerdict::Lost(LostCandidate::Replannable) => {
            PublicationResolution::Recovered(Vec::new())
        }
    }
}

/// Resolve all of a successful chunk's terminals from its authenticated CAS
/// receipt and the exact batch that receipt selects. Later head movement
/// cannot invalidate these terminal outcomes. Staged bodies alone never enter
/// this path, and every result is still reconciled with the derived index.
fn published_decisions(
    publication: &VerifiedPublication,
    authenticated: &AuthenticatedHead,
) -> Result<Vec<(TxId, TerminalOutcome)>, AdmissionError> {
    let selected = basis_from_authenticated(authenticated)?;
    if selected.body() != publication.head() {
        return Err(AdmissionError::MaterializationMismatch(
            "published microbatch receipt",
        ));
    }
    verify_pair(
        &CryptoBodyIdentity,
        publication.basis(),
        publication.batch(),
        selected.body(),
    )?;
    Ok(publication
        .batch()
        .decisions
        .iter()
        .map(|decision| {
            (
                decision.tx_id,
                TerminalOutcome {
                    decision_sequence: decision.decision_sequence,
                    outcome: decision.outcome,
                },
            )
        })
        .collect())
}

fn reconcile_terminal(
    indexed: OutcomeLookup,
    terminal: TerminalOutcome,
) -> Result<TerminalOutcome, AdmissionError> {
    match reconcile_outcome(indexed, OutcomeLookup::Decided(terminal))? {
        OutcomeLookup::Decided(outcome) => Ok(outcome),
        OutcomeLookup::Undecided => Err(AdmissionError::PublishedOutcomeMissing),
    }
}

fn terminal_index(
    plan: &SessionPlan,
    start: usize,
    end: usize,
    tx_id: TxId,
) -> Result<usize, AdmissionError> {
    plan.tx_ids[start..end]
        .iter()
        .position(|candidate| *candidate == tx_id)
        .map(|offset| start + offset)
        .ok_or(AdmissionError::MaterializationMismatch(
            "microbatch terminal identity",
        ))
}

const fn require_staged_refusal(outcome: PutOutcome) -> Result<(), AdmissionError> {
    match outcome {
        PutOutcome::Created | PutOutcome::IdenticalRetry => Ok(()),
        PutOutcome::Conflict => Err(AdmissionError::MaterializationMismatch(
            "immutable microbatch refusal",
        )),
    }
}

pub(super) fn admit_non_atomic<S, P>(
    store: &S,
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
    plan: &SessionPlan,
    limits: AdmissionLimits,
    projection: &P,
    completed: &mut Vec<TerminalOutcome>,
) -> Result<(), AdmissionError>
where
    S: AuthorityStore + ?Sized,
    P: AdmissionProjection + ?Sized,
{
    let chunk_size = bounds()?.max_decisions() as usize;
    let mut known = vec![None; plan.lowered.len()];
    let mut validation = input.validation_basis;
    let mut request_closure = SessionRequestClosure::new(input.closure);
    // One invocation may publish many chunks. Retain its authenticated history
    // only while the exact store token matches, or after authority verifies our
    // own winning successor. A foreign head always requires a fresh collection.
    let mut cumulative_cache: Option<CumulativeOutcomes> = None;
    let mut seals = Vec::with_capacity(plan.lowered.len());
    for lowered in plan
        .lowered
        .chunks(fgit_authority::MAX_IMMUTABLE_BATCH_ITEMS)
    {
        let attempts = lowered
            .iter()
            .map(|lowered| seal_attempt(context, lowered))
            .collect::<Vec<_>>();
        seals.extend(
            seal_requests(store, &attempts)?
                .iter()
                .map(fgit_authority::SealAdmission::seal_id),
        );
    }

    for start in (0..plan.lowered.len()).step_by(chunk_size) {
        let end = (start + chunk_size).min(plan.lowered.len());
        let chunk_scopes: Vec<fgit_witness::footprint::Scope> = plan.lowered[start..end]
            .iter()
            .flat_map(|item| item.semantic.ref_commands().iter())
            .map(|cmd| fgit_witness::footprint::Scope::ExactRef(cmd.name.as_bytes().to_vec()))
            .collect();
        let chunk_fp = if chunk_scopes.is_empty() {
            fgit_witness::footprint::Footprint::from_scopes([
                fgit_witness::footprint::Scope::Generation,
            ])
        } else {
            fgit_witness::footprint::Footprint::from_scopes(chunk_scopes)
        };
        let mut witness_coord = super::witness_cas::CasWitnessCoordinator::new(
            chunk_fp,
            fgit_witness::retry::PriorityClass::Foreground,
            context.repository_id.as_bytes(),
        );
        let mut prev_basis_obs: Option<fgit_witness::ladder::Observations> = None;
        for replan in 0..limits.max_cas_replans {
            let (basis, receipt, authenticated) = read_basis(store, &context.head_key)?;
            let current_obs = fgit_witness::ladder::Observations::from_pairs([(
                fgit_witness::footprint::Scope::Generation,
                basis
                    .id()
                    .as_internal_object_id()
                    .digest()
                    .as_bytes()
                    .to_vec(),
            )]);
            if replan != 0 {
                let before = prev_basis_obs.as_ref().unwrap_or(&current_obs);
                let concurrent_fp = fgit_witness::footprint::Footprint::from_scopes([
                    fgit_witness::footprint::Scope::Generation,
                ]);
                let chunk = &plan.lowered[start..end];
                let _ = witness_coord.on_cas_loss(
                    u32::try_from(replan).unwrap_or(u32::MAX),
                    &chunk,
                    before,
                    &current_obs,
                    &concurrent_fp,
                );
            }
            prev_basis_obs = Some(current_obs);
            let cumulative = match cumulative_cache
                .take()
                .filter(|outcomes| outcomes.observed() == receipt.token())
            {
                Some(outcomes) => outcomes,
                None => collect_cumulative_outcomes_from_authenticated_capsule_checkpoint(
                    store,
                    &CryptoBodyIdentity,
                    &context.head_key,
                    &authenticated,
                )?,
            };
            if cumulative.observed() != receipt.token() {
                continue;
            }
            let probe_indices: Vec<usize> = (start..end)
                .filter(|&index| known[index].is_none())
                .collect();
            let probe_tx_ids: Vec<TxId> = probe_indices
                .iter()
                .map(|&index| plan.tx_ids[index])
                .collect();
            let probe_lookups = indexed_outcomes(
                store,
                context.tenant_id,
                context.repository_id,
                &probe_tx_ids,
            )?;
            let probes: Vec<(usize, OutcomeLookup)> =
                probe_indices.into_iter().zip(probe_lookups).collect();
            // An accelerator can legitimately get ahead while this snapshot
            // is read. Replan before interpreting that race as corruption.
            if !same_head(store.read_head(&context.head_key)?, receipt.token())? {
                continue;
            }
            for (index, indexed) in probes {
                if let Some(terminal) = known_outcome(&cumulative, plan.tx_ids[index], indexed)? {
                    remember(&mut known, completed, index, terminal);
                }
            }
            if known[start..end].iter().all(Option::is_some) {
                cumulative_cache = Some(cumulative);
                break;
            }
            advance_validation(
                store,
                &mut validation,
                &basis,
                plan,
                &known,
                input.closure.object_closure_root,
            )?;
            let snapshot = if let Some(stale) =
                validation.filter(|validation| validation.head != basis.id())
            {
                Err(stale.moved_batch()?)
            } else {
                projection.snapshot(&basis, &authenticated)
            };
            let mut attempt =
                BatchAttempt::new(basis.clone(), snapshot, input.closure.object_closure_root)?;
            for index in start..end {
                if known[index].is_some() {
                    continue;
                }
                let lowered = &plan.lowered[index];
                let tx_id = plan.tx_ids[index];
                let code = match attempt.prepare(context, lowered, tx_id, &mut request_closure)? {
                    BatchPreparation::Refuse(code) => code,
                    BatchPreparation::Commit(prepared) => {
                        match complete_commit_materialization(
                            projection.materialize_batch_commit(
                                attempt.state()?,
                                &prepared.request,
                                &prepared.fold,
                                input.closure,
                            ),
                            tx_id,
                        )? {
                            PlannedPublication::Commit(materialization) => {
                                attempt = attempt.commit(
                                    context,
                                    lowered,
                                    &prepared,
                                    *materialization,
                                )?;
                                continue;
                            }
                            PlannedPublication::Refuse(code) => code,
                        }
                    }
                };
                let refusal = attempt.stamp_refusal(prepare_refusal_record(
                    projection,
                    &basis,
                    seals[index],
                    tx_id,
                    code,
                )?)?;
                let (key, bytes) = refusal_body_bytes(&refusal)?;
                require_staged_refusal(store.put_if_absent(&key, &bytes)?)?;
                attempt.refuse(&refusal)?;
            }
            let publication = attempt.seal(&cumulative, receipt.token())?;
            let (resolved, published) = match publication_resolution(publish_with_cumulative(
                store,
                &context.head_key,
                receipt.token(),
                &publication,
                context.tenant_id,
                &cumulative,
            )?) {
                PublicationResolution::Published(published) => {
                    let resolved = published_decisions(
                        &publication,
                        &store.authenticate_head_receipt(&published)?,
                    )?;
                    (resolved, Some(published))
                }
                // The cached prefix cannot be rebound to a competing writer's
                // head from terminal hints, even when every child is decided.
                PublicationResolution::Recovered(decided) => (decided, None),
            };
            let resolved_tx_ids: Vec<TxId> = resolved.iter().map(|(tx_id, _)| *tx_id).collect();
            let resolved_lookups = indexed_outcomes(
                store,
                context.tenant_id,
                context.repository_id,
                &resolved_tx_ids,
            )?;
            for ((tx_id, terminal), indexed) in resolved.into_iter().zip(resolved_lookups) {
                let index = terminal_index(plan, start, end, tx_id)?;
                let terminal = reconcile_terminal(indexed, terminal)?;
                remember(&mut known, completed, index, terminal);
            }
            // Carrying a prefix is optional work for the next chunk. Preserve
            // every authenticated terminal first, including if reauthentication
            // is cancelled or detects an integrity failure. No final chunk
            // needs an extension, so completion cannot fail on unused caching.
            if end < plan.lowered.len()
                && let Some(published) = published
            {
                cumulative_cache = Some(cumulative.extend_after_publication(
                    store,
                    &receipt,
                    &published,
                    publication.batch(),
                )?);
            }
            if known[start..end].iter().all(Option::is_some) {
                break;
            }
        }
        if known[start..end].iter().any(Option::is_none) {
            return Err(AdmissionError::CasReplanLimitExceeded {
                limit: limits.max_cas_replans,
            });
        }
    }
    Ok(())
}

/// The coordinator retains `completed` if an operation is interrupted. Only
/// the contiguous, authoritatively resolved prefix is exposed to its caller.
pub(super) async fn admit_non_atomic_async<S, P>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    input: &AdmissionInput<'_>,
    plan: &SessionPlan,
    limits: AdmissionLimits,
    projection: &P,
    completed: &mut Vec<TerminalOutcome>,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: AsyncAdmissionProjection<S> + ?Sized,
{
    let chunk_size = bounds()?.max_decisions() as usize;
    let mut known = vec![None; plan.lowered.len()];
    let mut validation = input.validation_basis;
    let mut request_closure = SessionRequestClosure::new(input.closure);
    let mut owned_closure_root = input.closure.object_closure_root;
    let mut cumulative_cache: Option<CumulativeOutcomes> = None;
    let mut seals = Vec::with_capacity(plan.lowered.len());
    for lowered in plan
        .lowered
        .chunks(fgit_authority::MAX_IMMUTABLE_BATCH_ITEMS)
    {
        let attempts = lowered
            .iter()
            .map(|lowered| seal_attempt(context, lowered))
            .collect::<Vec<_>>();
        seals.extend(
            fgit_authority::seal_requests_staged_for_head_publication_async(
                store,
                cx,
                &attempts,
                "microbatch receive child seals staged before SyncedFull head publication",
            )
            .await?
            .iter()
            .map(fgit_authority::SealAdmission::seal_id),
        );
    }

    for start in (0..plan.lowered.len()).step_by(chunk_size) {
        let end = (start + chunk_size).min(plan.lowered.len());
        let chunk_scopes: Vec<fgit_witness::footprint::Scope> = plan.lowered[start..end]
            .iter()
            .flat_map(|item| item.semantic.ref_commands().iter())
            .map(|cmd| fgit_witness::footprint::Scope::ExactRef(cmd.name.as_bytes().to_vec()))
            .collect();
        let chunk_fp = if chunk_scopes.is_empty() {
            fgit_witness::footprint::Footprint::from_scopes([
                fgit_witness::footprint::Scope::Generation,
            ])
        } else {
            fgit_witness::footprint::Footprint::from_scopes(chunk_scopes)
        };
        let mut witness_coord = super::witness_cas::CasWitnessCoordinator::new(
            chunk_fp,
            fgit_witness::retry::PriorityClass::Foreground,
            context.repository_id.as_bytes(),
        );
        let mut prev_basis_obs: Option<fgit_witness::ladder::Observations> = None;
        for replan in 0..limits.max_cas_replans {
            let (basis, receipt, authenticated) =
                read_basis_async(store, cx, &context.head_key).await?;
            let current_obs = fgit_witness::ladder::Observations::from_pairs([(
                fgit_witness::footprint::Scope::Generation,
                basis
                    .id()
                    .as_internal_object_id()
                    .digest()
                    .as_bytes()
                    .to_vec(),
            )]);
            if replan != 0 {
                let before = prev_basis_obs.as_ref().unwrap_or(&current_obs);
                let concurrent_fp = fgit_witness::footprint::Footprint::from_scopes([
                    fgit_witness::footprint::Scope::Generation,
                ]);
                let chunk = &plan.lowered[start..end];
                let _ = witness_coord.on_cas_loss(
                    u32::try_from(replan).unwrap_or(u32::MAX),
                    &chunk,
                    before,
                    &current_obs,
                    &concurrent_fp,
                );
            }
            prev_basis_obs = Some(current_obs);
            let cumulative = match cumulative_cache
                .take()
                .filter(|outcomes| outcomes.observed() == receipt.token())
            {
                Some(outcomes) => outcomes,
                None => {
                    projection
                        .collect_cumulative_outcomes_async(
                            store,
                            cx,
                            &context.head_key,
                            &authenticated,
                        )
                        .await?
                }
            };
            if cumulative.observed() != receipt.token() {
                continue;
            }
            let probe_indices: Vec<usize> = (start..end)
                .filter(|&index| known[index].is_none())
                .collect();
            let probe_tx_ids: Vec<TxId> = probe_indices
                .iter()
                .map(|&index| plan.tx_ids[index])
                .collect();
            let probe_lookups = indexed_outcomes_async(
                store,
                cx,
                context.tenant_id,
                context.repository_id,
                &probe_tx_ids,
            )
            .await?;
            let probes: Vec<(usize, OutcomeLookup)> =
                probe_indices.into_iter().zip(probe_lookups).collect();
            if !same_head(
                store.read_head(cx, &context.head_key).await?,
                receipt.token(),
            )? {
                continue;
            }
            for (index, indexed) in probes {
                if let Some(terminal) = known_outcome(&cumulative, plan.tx_ids[index], indexed)? {
                    remember(&mut known, completed, index, terminal);
                }
            }
            if known[start..end].iter().all(Option::is_some) {
                cumulative_cache = Some(cumulative);
                break;
            }
            advance_validation_async(
                store,
                cx,
                &mut validation,
                &basis,
                plan,
                &known,
                owned_closure_root,
            )
            .await?;
            let stale = validation.filter(|validation| validation.head != basis.id());
            let snapshot =
                if let Some(stale) = stale.filter(|validation| validation.authority.is_none()) {
                    Err(stale.moved_batch()?)
                } else {
                    match projection
                        .snapshot_async(store, cx, &basis, &authenticated)
                        .await
                    {
                        Ok(snapshot) => {
                            match stale.filter(|validation| {
                                validation.authority != projection.validation_authority(&basis)
                            }) {
                                Some(stale) => Err(stale.moved_batch()?),
                                None => Ok(snapshot),
                            }
                        }
                        Err(ProjectionFailure::Refuse(code)) => Err(code),
                        Err(ProjectionFailure::Unavailable(code)) => {
                            return Err(AdmissionError::AsyncProjectionUnavailable(code));
                        }
                    }
                };
            // A successfully checked equivalent basis is itself a permitted
            // witness. Retain it before our own chunk changes visible refs or
            // closure; the next chunk must not need to cross the earlier
            // foreign edge again. A snapshot refusal never grants this step.
            let expected_closure_root = if snapshot.is_ok() {
                let expected = projection
                    .expected_commit_closure_root(&basis, input.closure)
                    .map_err(AdmissionError::AsyncProjectionUnavailable)?;
                owned_closure_root = expected;
                if let Some(validation) = &mut validation {
                    validation.head = basis.id();
                }
                expected
            } else {
                input.closure.object_closure_root
            };
            let mut attempt = BatchAttempt::new(basis.clone(), snapshot, expected_closure_root)?;
            let mut staging = projection.begin_ref_batch(store, cx);
            for index in start..end {
                if known[index].is_some() {
                    continue;
                }
                let lowered = &plan.lowered[index];
                let tx_id = plan.tx_ids[index];
                let code = match attempt.prepare(context, lowered, tx_id, &mut request_closure)? {
                    BatchPreparation::Refuse(code) => code,
                    BatchPreparation::Commit(prepared) => {
                        let materialization = staging
                            .prepare(
                                attempt.preparation_state()?,
                                &prepared.request,
                                &prepared.fold,
                                input.closure,
                            )
                            .await;
                        // Even a deliberately forgotten guard must not let
                        // tentative refs reach a sibling, refusal flush or CAS.
                        attempt.require_restored_ref_state()?;
                        match complete_async_commit_materialization(materialization)? {
                            PlannedPublication::Commit(materialization) => {
                                attempt = attempt.commit(
                                    context,
                                    lowered,
                                    &prepared,
                                    *materialization,
                                )?;
                                continue;
                            }
                            PlannedPublication::Refuse(code) => code,
                        }
                    }
                };
                staging
                    .flush()
                    .await
                    .map_err(AdmissionError::AsyncProjectionUnavailable)?;
                let refusal = attempt.stamp_refusal(
                    prepare_refusal_record_async(
                        projection,
                        store,
                        cx,
                        &basis,
                        seals[index],
                        tx_id,
                        code,
                    )
                    .await?,
                )?;
                let (key, bytes) = refusal_body_bytes(&refusal)?;
                require_staged_refusal(
                    store
                        .put_if_absent_staged_for_head_publication(
                            cx,
                            &key,
                            &bytes,
                            "microbatch refusal record staged before SyncedFull head publication",
                        )
                        .await?,
                )?;
                attempt.refuse(&refusal)?;
            }
            staging
                .finish(attempt.state().ok())
                .await
                .map_err(AdmissionError::AsyncProjectionUnavailable)?;
            drop(staging);
            let publication = attempt.seal(&cumulative, receipt.token())?;
            let (resolved, published) = match publication_resolution(
                fgit_chronicle::publish_with_cumulative_async(
                    store,
                    cx,
                    &context.head_key,
                    receipt.token(),
                    &publication,
                    context.tenant_id,
                    &cumulative,
                )
                .await?,
            ) {
                PublicationResolution::Published(published) => {
                    let resolved = published_decisions(
                        &publication,
                        &store.authenticate_head_receipt(cx, &published).await?,
                    )?;
                    (resolved, Some(published))
                }
                PublicationResolution::Recovered(decided) => (decided, None),
            };
            let resolved_tx_ids: Vec<TxId> = resolved.iter().map(|(tx_id, _)| *tx_id).collect();
            let resolved_lookups = indexed_outcomes_async(
                store,
                cx,
                context.tenant_id,
                context.repository_id,
                &resolved_tx_ids,
            )
            .await?;
            for ((tx_id, terminal), indexed) in resolved.into_iter().zip(resolved_lookups) {
                let index = terminal_index(plan, start, end, tx_id)?;
                let terminal = reconcile_terminal(indexed, terminal)?;
                remember(&mut known, completed, index, terminal);
            }
            if end < plan.lowered.len()
                && let Some(published) = published
            {
                cumulative_cache = Some(
                    cumulative
                        .extend_after_publication_async(
                            store,
                            cx,
                            &receipt,
                            &published,
                            publication.batch(),
                        )
                        .await?,
                );
            }
            if known[start..end].iter().all(Option::is_some) {
                break;
            }
        }
        if known[start..end].iter().any(Option::is_none) {
            return Err(AdmissionError::CasReplanLimitExceeded {
                limit: limits.max_cas_replans,
            });
        }
    }
    Ok(())
}
