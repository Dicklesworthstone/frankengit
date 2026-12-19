//! Canonical reconciliation history selected by an authenticated authority head.
//!
//! Progress comes from committed RCRs in repository sequence order. Immutable
//! object presence, a lexical root ordering, and process-local pending rows do
//! not establish which attempt is current.

use fgit_authority::AsyncAuthorityStore;
use fgit_chronicle::{HistoryStep, PublicationBasis, read_history_step_async};
use fgit_codec::{
    CanonicalBody, CanonicalOutboxDeliveryReceipt, CanonicalOutboxEffectState,
    CanonicalOutboxSettledChunk, CanonicalOutboxState, CanonicalOutboxStateEntry, DecodeLimits,
    OutboxDeliveryDisposition, RepositoryAuthorityHeadBody, RepositoryCommitRecord, decode_body,
};
use fgit_resource::{ObligationState, ReconcileState};
use fgit_types::{AsciiSlug, Digest, RefusalCode, RepositoryId};

use super::progress::{CanonicalOutboxProgress, MAX_OUTBOX_PROGRESS_TRANSITIONS};
use super::{delivery, storage, unavailable};
use crate::AdmissionError;

mod retirement;
pub use retirement::retired_effect;
pub(super) use retirement::retired_effect_in_class;

/// Existing admission evidence namespace. Progress and lifecycle records use
/// typed bodies here and under the invariant namespace with the same root.
pub const OUTBOX_EFFECT_NAMESPACE: &[u8] = b"frankengit/admission/outbox-effect-batch/v1/";
const MAX_HISTORY_BATCHES: usize = 4096;
const MAX_HISTORY_RECORDS: usize = 65_536;

/// The positively identified evidence schema of one committed outbox partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboxRecordEvidence {
    /// The existing transaction-fold outbox evidence schema. Its own consumer
    /// remains responsible for checking the complete transaction fold.
    Ordinary,
    /// A legal reconciliation observation or dispatch-responsibility marker.
    Progress(CanonicalOutboxProgress),
    /// A transition of the shared resource obligation lifecycle.
    Effect(CanonicalOutboxEffectState),
    /// Explicitly owned route-set progress using the shared Weak reconciler.
    Dispatch(super::dispatch::CanonicalDispatchProgress),
    /// Canonical settled-outbox MMR compaction chunk committing retired entries.
    Compaction(CanonicalOutboxSettledChunk),
}

/// Find the latest progress for `key` through the exact authenticated decision
/// chain. Every earlier progress predecessor must occur canonically in order,
/// ending at the canonical deferred lifecycle record that authorized it.
/// Missing or corrupt history is refused instead of interpreted as no attempt.
pub async fn latest_progress<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    key: AsciiSlug,
    cancelled: &C,
) -> Result<Option<CanonicalOutboxProgress>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    read_progress(store, cx, basis, key, None, cancelled).await
}

/// Resolve one selected obligation's progress without auditing decisions before
/// its creation. The supplied entry must exactly match the authenticated head's
/// outbox map. The verified suffix must contain its creating transaction, with
/// the exact predecessor RCR and payload, and that creation batch must select
/// the same immutable delivery binding, absent from the preceding outbox map.
/// Staged objects alone cannot provide the boundary. The complete boundary
/// microbatch is still checked.
///
/// Genesis-seeded obligations retain the full genesis verification path. The
/// 4,096-head-edge / 65,536-record budgets apply to the examined suffix;
/// checkpoint activations consume head edges without adding records. A genuinely
/// old unresolved obligation can still exhaust them. Use [`latest_progress`]
/// when the requested operation is a complete history audit.
pub async fn latest_progress_for_entry<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    entry: &CanonicalOutboxStateEntry,
    cancelled: &C,
) -> Result<Option<CanonicalOutboxProgress>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    if fgit_authority::authority_head_identity(basis.body())
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
        != basis.id()
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let selected =
        read_selected_entry(store, cx, basis.body(), entry.delivery_key(), cancelled).await?;
    if selected != *entry {
        return Err(unavailable(RefusalCode::EvidenceStale));
    }
    // This proves the stable key and the immutable lifecycle predecessor chain,
    // including any terminal receipt, before they can shorten a history read.
    delivery::read_effect_in(store, cx, basis.body().repository_id, entry, cancelled).await?;
    read_progress(
        store,
        cx,
        basis,
        entry.delivery_key(),
        Some(entry),
        cancelled,
    )
    .await
}

async fn read_progress<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    key: AsciiSlug,
    boundary: Option<&CanonicalOutboxStateEntry>,
    cancelled: &C,
) -> Result<Option<CanonicalOutboxProgress>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = basis.body().repository_id;
    let mut successor = basis.body().clone();
    let mut chain = ReverseProgress::new(key);
    let mut batches = 0_usize;
    let mut records = 0_usize;
    loop {
        let (predecessor, batch) = match read_history_step_async(
            store,
            cx,
            &successor,
            &mut batches,
            MAX_HISTORY_BATCHES,
            cancelled,
        )
        .await
        .map_err(storage::history_step_refusal)?
        {
            HistoryStep::Genesis => break,
            HistoryStep::Checkpoint { predecessor, .. } => {
                successor = predecessor.body().clone();
                continue;
            }
            HistoryStep::Decision { predecessor, batch } => (predecessor, batch),
        };
        records = records
            .checked_add(batch.committed_rcrs.len())
            .filter(|count| *count <= MAX_HISTORY_RECORDS)
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        // The verified decision step proves repository sequence order,
        // including batches with several commits interleaved with refusals.
        let mut creation_found = false;
        for record in batch.committed_rcrs.iter().rev() {
            let evidence = verify_record_evidence(store, cx, repository, record, cancelled).await?;
            if let Some(entry) = boundary
                && record.tx_id == entry.tx_id()
            {
                if creation_found || record.parent_rcr_id != entry.predecessor_rcr_id() {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                if entry.effect_class() == super::dispatch::replay::REPLAY_CLASS {
                    // Keep the replay-only state machine out of the ordinary
                    // history reader's inline async frame. Its provenance
                    // checks still run in full when this branch is selected.
                    Box::pin(super::dispatch::replay::validate_creation(
                        store,
                        cx,
                        &predecessor,
                        record,
                        entry,
                        &evidence,
                        cancelled,
                    ))
                    .await?;
                } else if record.forge_event_batch_root != entry.payload_root()
                    || evidence != OutboxRecordEvidence::Ordinary
                {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                creation_found = true;
                chain.created()?;
                // Creation has its own validated ordinary/replay partition.
                // It is not a post-creation lifecycle observation.
                continue;
            }
            match evidence {
                OutboxRecordEvidence::Ordinary => {}
                OutboxRecordEvidence::Compaction(chunk) => {
                    if chunk.entry(key).is_some() {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                }
                OutboxRecordEvidence::Progress(progress) => chain.progress(progress)?,
                OutboxRecordEvidence::Dispatch(progress) => {
                    if progress.delivery_key() == key {
                        return Err(unavailable(RefusalCode::PublicationPolicyRefused));
                    }
                }
                OutboxRecordEvidence::Effect(effect) => {
                    if effect.delivery_key() == key
                        && let Some(receipt) =
                            read_effect_receipt(store, cx, &effect, cancelled).await?
                    {
                        chain.terminal(&effect, receipt)?;
                    }
                    chain.effect(&effect)?;
                }
            }
        }
        if creation_found {
            let entry = boundary.ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
            verify_creation_binding(store, cx, &successor, entry, cancelled).await?;
            verify_before_creation(store, cx, &predecessor, entry.delivery_key(), cancelled)
                .await?;
            checkpoint(cancelled)?;
            return chain.finish();
        }
        successor = predecessor.body().clone();
    }
    if successor.repository_id != repository
        || successor.generation != fgit_types::HeadGeneration::FIRST
        || successor.predecessor_head_id.is_some()
        || successor.latest_committed_rcr_id.is_some()
        || successor.latest_decision_sequence.is_some()
        || successor.latest_repository_sequence.is_some()
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    if let Some(entry) = boundary {
        // Some historical/model genesis heads select an initial obligation.
        // This is distinct from failing to find a non-genesis creation RCR.
        if entry.predecessor_rcr_id().is_some() {
            return Err(unavailable(RefusalCode::EvidenceMissing));
        }
        verify_creation_binding(store, cx, &successor, entry, cancelled).await?;
        let seeded = read_selected_entry(store, cx, &successor, key, cancelled).await?;
        if seeded.predecessor_effect_state_root().is_some()
            || seeded.effect_state_root()
                != storage::root(&CanonicalOutboxEffectState::committed(
                    repository,
                    key,
                    entry.tx_id(),
                    entry.payload_root(),
                ))?
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    checkpoint(cancelled)?;
    chain.finish()
}

pub(super) async fn read_outbox_body<S, C>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    root: Digest,
    cancelled: &C,
) -> Result<CanonicalOutboxState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let frame = storage::read_frame(store, cx, repository, delivery::OUTBOX_NAMESPACE, root)
        .await?
        .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
    let outbox = CanonicalOutboxState::decode_v1_or_v2(&frame, DecodeLimits::DEFAULT)
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    let actual_root = outbox
        .root()
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if outbox.repository_id() != repository || actual_root != root {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    checkpoint(cancelled)?;
    Ok(outbox)
}

pub(super) async fn read_selected_entry<S, C>(
    store: &S,
    cx: &S::Context,
    head: &RepositoryAuthorityHeadBody,
    key: AsciiSlug,
    cancelled: &C,
) -> Result<CanonicalOutboxStateEntry, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let outbox =
        read_outbox_body(store, cx, head.repository_id, head.outbox_root, cancelled).await?;
    outbox
        .entry(key)
        .copied()
        .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))
}

async fn verify_creation_binding<S, C>(
    store: &S,
    cx: &S::Context,
    head: &RepositoryAuthorityHeadBody,
    entry: &CanonicalOutboxStateEntry,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let created = read_selected_entry(store, cx, head, entry.delivery_key(), cancelled).await?;
    if created.effect_class() != entry.effect_class()
        || created.destination() != entry.destination()
        || created.payload_root() != entry.payload_root()
        || created.tx_id() != entry.tx_id()
        || created.predecessor_rcr_id() != entry.predecessor_rcr_id()
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    // A microbatch can contain later lifecycle transitions as well as creation;
    // checking the chain permits those while still requiring the exact initial
    // committed body. Every record in that microbatch was checked above.
    delivery::read_effect_in(store, cx, head.repository_id, &created, cancelled).await?;
    let events = storage::read_events(store, cx, head.repository_id, entry.payload_root()).await?;
    if events.events.is_empty() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    checkpoint(cancelled)
}

async fn verify_before_creation<S, C>(
    store: &S,
    cx: &S::Context,
    predecessor: &PublicationBasis,
    key: AsciiSlug,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = predecessor.body().repository_id;
    let root = predecessor.body().outbox_root;
    let frame =
        storage::read_frame(store, cx, repository, delivery::OUTBOX_NAMESPACE, root).await?;
    let Some(frame) = frame else {
        // A historical missing genesis sentinel is not itself an absence
        // witness. Keep the existing authenticated unchanged-root bootstrap;
        // this compatibility case can require a complete prefix replay.
        return delivery::verify_legacy_empty_outbox(store, cx, predecessor, cancelled).await;
    };
    let outbox = CanonicalOutboxState::decode_v1_or_v2(&frame, DecodeLimits::DEFAULT)
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    let actual_root = outbox
        .root()
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if outbox.repository_id() != repository || actual_root != root {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    if outbox.entry(key).is_some() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    checkpoint(cancelled)
}

/// Verify the evidence body selected by an already authenticated RCR. Typed
/// progress/lifecycle witnesses must exist under both RCR evidence aliases;
/// lifecycle witnesses must also exist in the canonical effect namespace.
/// This validates persisted commitments, not a transport's trustworthiness or
/// the effect's membership in a particular outbox map.
pub async fn verify_record_evidence<S, C>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    record: &RepositoryCommitRecord,
    cancelled: &C,
) -> Result<OutboxRecordEvidence, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let frame = required_frame(
        store,
        cx,
        repository,
        OUTBOX_EFFECT_NAMESPACE,
        record.outbox_effect_root,
        cancelled,
    )
    .await?;
    let evidence = decode_record_effect(repository, record, &frame)?;
    if evidence == OutboxRecordEvidence::Ordinary {
        return Ok(evidence);
    }
    let invariant_frame = required_frame(
        store,
        cx,
        repository,
        storage::INVARIANT_NAMESPACE,
        record.invariant_evidence_root,
        cancelled,
    )
    .await?;
    if frame != invariant_frame {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    match &evidence {
        OutboxRecordEvidence::Ordinary => {}
        OutboxRecordEvidence::Dispatch(progress) => {
            super::dispatch::verify_progress(store, cx, progress, cancelled).await?;
        }
        OutboxRecordEvidence::Progress(progress) => {
            let origin: CanonicalOutboxEffectState = read_body(
                store,
                cx,
                repository,
                delivery::EFFECT_NAMESPACE,
                progress.origin_effect_root(),
                cancelled,
            )
            .await?;
            validate_progress_origin(progress, &origin)?;
            if let Some(root) = progress.predecessor_progress_root() {
                let previous: CanonicalOutboxProgress = read_body(
                    store,
                    cx,
                    repository,
                    OUTBOX_EFFECT_NAMESPACE,
                    root,
                    cancelled,
                )
                .await?;
                progress
                    .verify_successor_of(&previous)
                    .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
            }
        }
        OutboxRecordEvidence::Effect(effect) => {
            let effect_frame = required_frame(
                store,
                cx,
                repository,
                delivery::EFFECT_NAMESPACE,
                record.outbox_effect_root,
                cancelled,
            )
            .await?;
            if effect_frame != frame {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
            verify_effect_predecessor(store, cx, effect, cancelled).await?;
            read_effect_receipt(store, cx, effect, cancelled).await?;
        }
        OutboxRecordEvidence::Compaction(_) => {
            let chunk_frame = required_frame(
                store,
                cx,
                repository,
                delivery::OUTBOX_SETTLED_CHUNK_NAMESPACE,
                record.outbox_effect_root,
                cancelled,
            )
            .await?;
            if chunk_frame != frame {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
        }
    }
    checkpoint(cancelled)?;
    Ok(evidence)
}

fn decode_record_effect(
    repository: RepositoryId,
    record: &RepositoryCommitRecord,
    frame: &[u8],
) -> Result<OutboxRecordEvidence, AdmissionError> {
    if record.repository_id != repository {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    if let Ok(progress) =
        decode_body::<super::dispatch::CanonicalDispatchProgress>(frame, DecodeLimits::DEFAULT)
    {
        if progress.repository_id() != repository
            || storage::root(&progress)? != record.outbox_effect_root
            || record.invariant_evidence_root != record.outbox_effect_root
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        return Ok(OutboxRecordEvidence::Dispatch(progress));
    }
    if let Ok(progress) = decode_body::<CanonicalOutboxProgress>(frame, DecodeLimits::DEFAULT) {
        if progress.repository_id() != repository
            || storage::root(&progress)? != record.outbox_effect_root
            || record.invariant_evidence_root != record.outbox_effect_root
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        return Ok(OutboxRecordEvidence::Progress(progress));
    }
    if let Ok(effect) = decode_body::<CanonicalOutboxEffectState>(frame, DecodeLimits::DEFAULT) {
        if effect.repository_id() != repository
            || storage::root(&effect)? != record.outbox_effect_root
            || record.invariant_evidence_root != record.outbox_effect_root
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        return Ok(OutboxRecordEvidence::Effect(effect));
    }
    if let Ok(chunk) = decode_body::<CanonicalOutboxSettledChunk>(frame, DecodeLimits::DEFAULT) {
        if chunk.repository_id() != repository
            || storage::root(&chunk)? != record.outbox_effect_root
            || record.invariant_evidence_root != record.outbox_effect_root
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        return Ok(OutboxRecordEvidence::Compaction(chunk));
    }
    let ordinary = decode_body::<crate::evidence::OutboxEffectBatch>(frame, DecodeLimits::DEFAULT)
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if storage::root(&ordinary)? != record.outbox_effect_root {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(OutboxRecordEvidence::Ordinary)
}

async fn verify_effect_predecessor<S, C>(
    store: &S,
    cx: &S::Context,
    effect: &CanonicalOutboxEffectState,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let Some(root) = effect.predecessor_root() else {
        return Ok(());
    };
    let previous: CanonicalOutboxEffectState = read_body(
        store,
        cx,
        effect.repository_id(),
        delivery::EFFECT_NAMESPACE,
        root,
        cancelled,
    )
    .await?;
    let event = effect
        .event()
        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
    if previous
        .transition(event, effect.evidence_root())
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
        != *effect
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(())
}

pub(super) async fn read_effect_receipt<S, C>(
    store: &S,
    cx: &S::Context,
    effect: &CanonicalOutboxEffectState,
    cancelled: &C,
) -> Result<Option<CanonicalOutboxDeliveryReceipt>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let disposition = match effect.state() {
        ObligationState::Acknowledged => Some(OutboxDeliveryDisposition::Acknowledged),
        ObligationState::TerminallyFailed => Some(OutboxDeliveryDisposition::TerminallyRefused),
        ObligationState::Escalated => Some(OutboxDeliveryDisposition::Indeterminate),
        ObligationState::Committed
        | ObligationState::DeferredExternally
        | ObligationState::Leaked => None,
        ObligationState::Reserved | ObligationState::Aborted => {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    };
    let Some(disposition) = disposition else {
        return if effect.evidence_root().is_none() {
            Ok(None)
        } else {
            Err(unavailable(RefusalCode::EvidenceInvalid))
        };
    };
    let receipt: CanonicalOutboxDeliveryReceipt = read_body(
        store,
        cx,
        effect.repository_id(),
        delivery::RECEIPT_NAMESPACE,
        effect
            .evidence_root()
            .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?,
        cancelled,
    )
    .await?;
    if receipt.repository_id() != effect.repository_id()
        || receipt.delivery_key() != effect.delivery_key()
        || receipt.payload_root() != effect.payload_root()
        || Some(receipt.predecessor_effect_state_root()) != effect.predecessor_root()
        || receipt.disposition() != disposition
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(Some(receipt))
}

fn validate_progress_origin(
    progress: &CanonicalOutboxProgress,
    effect: &CanonicalOutboxEffectState,
) -> Result<(), AdmissionError> {
    if progress.repository_id() != effect.repository_id()
        || progress.delivery_key() != effect.delivery_key()
        || progress.payload_root() != effect.payload_root()
        || progress.origin_effect_root() != storage::root(effect)?
        || effect.state() != ObligationState::DeferredExternally
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(())
}

/// Constant-space verifier fed by canonical repository order, newest first.
struct ReverseProgress {
    key: AsciiSlug,
    latest: Option<CanonicalOutboxProgress>,
    oldest: Option<CanonicalOutboxProgress>,
    count: u32,
    passed_origin: bool,
    terminal: Option<(CanonicalOutboxEffectState, CanonicalOutboxDeliveryReceipt)>,
    passed_creation: bool,
}

impl ReverseProgress {
    const fn new(key: AsciiSlug) -> Self {
        Self {
            key,
            latest: None,
            oldest: None,
            count: 0,
            passed_origin: false,
            terminal: None,
            passed_creation: false,
        }
    }

    fn progress(&mut self, progress: CanonicalOutboxProgress) -> Result<(), AdmissionError> {
        if progress.delivery_key() != self.key {
            return Ok(());
        }
        if self.passed_origin || self.passed_creation {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        // The initial body has ordinal zero and does not consume a transition.
        if self.count > MAX_OUTBOX_PROGRESS_TRANSITIONS {
            return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
        }
        if let Some(successor) = &self.oldest {
            successor
                .verify_successor_of(&progress)
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        } else {
            if let Some((effect, receipt)) = &self.terminal {
                validate_terminal_progress(&progress, effect, receipt)?;
            }
            self.latest = Some(progress.clone());
        }
        self.count += 1;
        self.oldest = Some(progress);
        Ok(())
    }

    fn terminal(
        &mut self,
        effect: &CanonicalOutboxEffectState,
        receipt: CanonicalOutboxDeliveryReceipt,
    ) -> Result<(), AdmissionError> {
        if effect.delivery_key() != self.key {
            return Ok(());
        }
        // Progress after a terminal lifecycle result cannot reopen its budget.
        if self.latest.is_some() || self.passed_origin || self.passed_creation {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        if self.terminal.is_none() {
            self.terminal = Some((effect.clone(), receipt));
        }
        Ok(())
    }

    fn effect(&mut self, effect: &CanonicalOutboxEffectState) -> Result<(), AdmissionError> {
        if effect.delivery_key() != self.key {
            return Ok(());
        }
        if self.passed_creation {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        if effect.state() != ObligationState::DeferredExternally {
            return Ok(());
        }
        if self.passed_origin {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        if let Some(oldest) = &self.oldest {
            if oldest.predecessor_progress_root().is_some() || oldest.ordinal() != 0 {
                return Err(unavailable(RefusalCode::EvidenceMissing));
            }
            validate_progress_origin(oldest, effect)?;
        }
        self.passed_origin = true;
        Ok(())
    }

    const fn created(&mut self) -> Result<(), AdmissionError> {
        if self.passed_creation || (self.latest.is_some() && !self.passed_origin) {
            return Err(unavailable(RefusalCode::EvidenceMissing));
        }
        self.passed_creation = true;
        Ok(())
    }

    fn finish(self) -> Result<Option<CanonicalOutboxProgress>, AdmissionError> {
        if self.latest.is_some() && !self.passed_origin {
            return Err(unavailable(RefusalCode::EvidenceMissing));
        }
        Ok(self.latest)
    }
}

pub(super) fn validate_terminal_progress(
    progress: &CanonicalOutboxProgress,
    effect: &CanonicalOutboxEffectState,
    receipt: &CanonicalOutboxDeliveryReceipt,
) -> Result<(), AdmissionError> {
    let expected = match progress.state() {
        ReconcileState::Delivered { .. } => OutboxDeliveryDisposition::Acknowledged,
        ReconcileState::Undeliverable { .. } => OutboxDeliveryDisposition::TerminallyRefused,
        ReconcileState::Indeterminate { .. } => OutboxDeliveryDisposition::Indeterminate,
        ReconcileState::Pending { .. } | ReconcileState::Probing { .. } => {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    };
    if progress.repository_id() != effect.repository_id()
        || progress.delivery_key() != effect.delivery_key()
        || progress.payload_root() != effect.payload_root()
        || Some(progress.origin_effect_root()) != effect.predecessor_root()
        || progress.destination() != receipt.destination()
        || progress.evidence() != receipt.evidence()
        || receipt.disposition() != expected
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(())
}

async fn required_frame<S, C>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    namespace: &[u8],
    root: Digest,
    cancelled: &C,
) -> Result<Vec<u8>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let frame = storage::read_frame(store, cx, repository, namespace, root)
        .await?
        .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
    checkpoint(cancelled)?;
    Ok(frame)
}

pub(super) async fn read_body<S, B, C>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    namespace: &[u8],
    root: Digest,
    cancelled: &C,
) -> Result<B, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    B: CanonicalBody,
    C: Fn() -> bool + Sync,
{
    let frame = required_frame(store, cx, repository, namespace, root, cancelled).await?;
    let body = decode_body::<B>(&frame, DecodeLimits::DEFAULT)
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if storage::root(&body)? != root {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(body)
}

pub(super) fn checkpoint(cancelled: &(impl Fn() -> bool + Sync)) -> Result<(), AdmissionError> {
    if cancelled() {
        Err(unavailable(RefusalCode::CancellationInProgress))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
