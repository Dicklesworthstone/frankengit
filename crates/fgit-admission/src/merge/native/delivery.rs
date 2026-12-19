//! Canonical delivery bodies in the admission authority's immutable store.
//!
//! The node and native admission share this reader. A body can be staged long
//! before it is canonical; only an authenticated publication basis selects its
//! forge/outbox roots. Settlement never creates a second pending table.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::AsyncAuthorityStore;
use fgit_chronicle::{HistoryStep, PublicationBasis, read_history_step_async};
use fgit_codec::{
    CanonicalBody, CanonicalForgePositionState, CanonicalOutboxDeliveryReceipt,
    CanonicalOutboxEffectState, CanonicalOutboxState, CanonicalOutboxStateEntry, DecodeLimits,
    ForgePositionStateEntry, OutboxDeliveryDisposition, OutboxDeliveryIdentityInput, decode_body,
    derive_outbox_delivery_key,
};
use fgit_forge::ForgeEventBatch;
use fgit_reference::intent::{ForgeStreamId, ForgeStreamPosition, OutboxDeliveryKey};
use fgit_resource::ObligationState;
use fgit_types::{Digest, RefusalCode, RepositoryId};

use super::{storage, unavailable};
use crate::AdmissionError;

pub const OUTBOX_NAMESPACE: &[u8] = b"frankengit/admission/outbox-state/v1/";
pub const EFFECT_NAMESPACE: &[u8] = b"frankengit/admission/outbox-effect-state/v1/";
pub const RECEIPT_NAMESPACE: &[u8] = b"frankengit/admission/outbox-delivery-receipt/v1/";
const MAX_LEGACY_BATCHES: usize = 4096;

/// Complete canonical maps selected by one repository authority basis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryState {
    pub forge: CanonicalForgePositionState,
    pub outbox: CanonicalOutboxState,
}

impl DeliveryState {
    /// Reference evaluator's forge positions at the same immutable basis.
    #[must_use]
    pub fn forge_positions(&self) -> BTreeMap<ForgeStreamId, ForgeStreamPosition> {
        self.forge
            .entries()
            .iter()
            .map(|entry| {
                (
                    ForgeStreamId::new(entry.stream()),
                    ForgeStreamPosition::new(entry.successor_position()),
                )
            })
            .collect()
    }

    /// Reference evaluator's stable delivery parameter bindings.
    #[must_use]
    pub fn outbox_bindings(&self) -> BTreeMap<OutboxDeliveryKey, Digest> {
        self.outbox
            .entries()
            .iter()
            .map(|entry| {
                (
                    OutboxDeliveryKey::new(entry.delivery_key()),
                    entry.payload_root(),
                )
            })
            .collect()
    }
}

/// Stage the canonical empty forge and outbox maps for a new repository.
///
/// Returns their content-derived roots only after both immutable bodies have
/// been accepted by the authority store. This performs no head publication or
/// migration: an existing repository continues to select its original roots.
/// A cancelled or refused attempt can leave reusable immutable frames, but
/// returns no pair for a caller to install in a genesis head.
pub async fn stage_empty_in<S, C>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    cancelled: &C,
) -> Result<(Digest, Digest), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    stage_empty_for_layout_in(
        store,
        cx,
        repository,
        fgit_types::layout::RootLayoutVersion::LegacyWholeBody,
        cancelled,
    )
    .await
}

/// Stage the canonical empty forge and outbox maps for a new repository under
/// an explicitly selected [`fgit_types::layout::RootLayoutVersion`].
pub async fn stage_empty_for_layout_in<S, C>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    root_layout: fgit_types::layout::RootLayoutVersion,
    cancelled: &C,
) -> Result<(Digest, Digest), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let forge = CanonicalForgePositionState::try_new(repository, Vec::new())
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    let outbox = CanonicalOutboxState::try_new(repository, Vec::new())
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    let forge_root =
        storage::stage_forge_positions_for_layout(store, cx, repository, root_layout, &forge)
            .await?;
    checkpoint(cancelled)?;
    let outbox_root = storage::stage_body(store, cx, repository, OUTBOX_NAMESPACE, &outbox).await?;
    checkpoint(cancelled)?;
    Ok((forge_root, outbox_root))
}

/// Resolve authority-selected state and all retained event/effect dependencies.
/// Legacy forge frontiers use the existing authenticated-history bootstrap;
/// missing outbox bodies are empty only for an unchanged exact legacy root.
pub async fn read_in<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<DeliveryState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let state = read_roots_in(store, cx, basis, cancelled).await?;
    let repository = basis.body().repository_id;
    // The canonical maps already bound these indexes. Retain only root/stream
    // references and counters, never every decoded event batch. A bulk batch
    // can advance many frontiers and have many outbox destinations: neither
    // multiplicity may multiply its immutable reads or event validation work.
    let mut frontiers = BTreeMap::<Digest, Vec<&ForgePositionStateEntry>>::new();
    for position in state.forge.entries() {
        checkpoint(cancelled)?;
        frontiers
            .entry(position.event_batch_root())
            .or_default()
            .push(position);
    }
    let mut payload_roots = BTreeSet::new();
    for entry in state.outbox.entries() {
        checkpoint(cancelled)?;
        payload_roots.insert(entry.payload_root());
    }
    let mut rejected_frontiers = BTreeSet::new();
    let mut payload_checks = BTreeMap::new();
    for position in state.forge.entries() {
        checkpoint(cancelled)?;
        let root = position.event_batch_root();
        if let Some(positions) = frontiers.remove(&root) {
            let events = storage::read_events(store, cx, repository, root).await?;
            checkpoint(cancelled)?;
            let mut ranges = positions
                .into_iter()
                .map(|position| (position.stream(), (position, 0_u32)))
                .collect();
            rejected_frontiers.extend(validate_position_ranges(&mut ranges, &events, cancelled)?);
            if payload_roots.contains(&root) {
                // Keep only a validation result. Report a malformed outbox
                // payload after its own effect check, in the original order.
                let valid = match validate_payload_positions_in(&state.forge, &events, cancelled) {
                    Ok(()) => true,
                    Err(AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::EvidenceInvalid,
                    )) => false,
                    Err(error) => return Err(error),
                };
                payload_checks.insert(root, valid);
            }
        }
        // Later frontiers sharing a batch were checked in the first pass, but
        // their errors must not overtake an intervening missing/corrupt body.
        if rejected_frontiers.contains(&position.stream()) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    for entry in state.outbox.entries() {
        read_effect_in(store, cx, repository, entry, cancelled).await?;
        checkpoint(cancelled)?;
        match payload_checks.get(&entry.payload_root()) {
            Some(true) => (),
            Some(false) => return Err(unavailable(RefusalCode::EvidenceInvalid)),
            None => {
                let payload =
                    storage::read_events(store, cx, repository, entry.payload_root()).await?;
                checkpoint(cancelled)?;
                validate_payload_positions_in(&state.forge, &payload, cancelled)?;
                payload_checks.insert(entry.payload_root(), true);
            }
        }
    }
    checkpoint(cancelled)?;
    Ok(state)
}

/// Authenticate the two maps selected by one head without resolving delivery
/// effects or unrelated frontier events. Read models must verify the event
/// commitments and position ranges they consume. This is not a delivery or
/// publication preflight: those callers retain the complete `read_in` check.
pub(super) async fn read_outbox_state_in<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<CanonicalOutboxState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = basis.body().repository_id;
    let outbox = match storage::read_frame(
        store,
        cx,
        repository,
        OUTBOX_NAMESPACE,
        basis.body().outbox_root,
    )
    .await?
    {
        Some(frame) => {
            let outbox: CanonicalOutboxState = decode_body(&frame, DecodeLimits::DEFAULT)
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
            if outbox.repository_id() != repository
                || storage::root(&outbox)? != basis.body().outbox_root
            {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
            outbox
        }
        None => {
            verify_legacy_empty_outbox(store, cx, basis, cancelled).await?;
            CanonicalOutboxState::try_new(repository, Vec::new())
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
        }
    };
    checkpoint(cancelled)?;
    Ok(outbox)
}

pub(super) async fn read_roots_in<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<DeliveryState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    Box::pin(async move {
        checkpoint(cancelled)?;
        let forge = storage::load_forge_positions_in(store, cx, basis, cancelled).await?;
        let outbox = read_outbox_state_in(store, cx, basis, cancelled).await?;
        Ok(DeliveryState { forge, outbox })
    })
    .await
}

pub(super) async fn verify_legacy_empty_outbox<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let repository = basis.body().repository_id;
    let selected_root = basis.body().outbox_root;
    if selected_root != storage::legacy_genesis_root(repository, b"outbox") {
        return Err(unavailable(RefusalCode::EvidenceMissing));
    }
    let mut successor = basis.body().clone();
    let mut walked = 0;
    loop {
        let predecessor = match read_history_step_async(
            store,
            cx,
            &successor,
            &mut walked,
            MAX_LEGACY_BATCHES,
            cancelled,
        )
        .await
        .map_err(storage::history_step_refusal)?
        {
            HistoryStep::Genesis => break,
            HistoryStep::Checkpoint { predecessor, .. }
            | HistoryStep::Decision { predecessor, .. } => predecessor,
        };
        if predecessor.body().outbox_root != selected_root || successor.outbox_root != selected_root
        {
            return Err(unavailable(RefusalCode::EvidenceMissing));
        }
        successor = predecessor.body().clone();
    }
    if successor.repository_id != repository
        || successor.predecessor_head_id.is_some()
        || successor.latest_committed_rcr_id.is_some()
        || successor.latest_decision_sequence.is_some()
        || successor.latest_repository_sequence.is_some()
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    checkpoint(cancelled)
}

/// Resolve the immutable effect chain and prove every local predecessor claim.
/// A codec-valid body alone cannot prove that its predecessor actually exists.
pub async fn read_effect_in<S, C>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    entry: &CanonicalOutboxStateEntry,
    cancelled: &C,
) -> Result<CanonicalOutboxEffectState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    validate_delivery_key(repository, entry)?;
    let latest: CanonicalOutboxEffectState = read_body(
        store,
        cx,
        repository,
        EFFECT_NAMESPACE,
        entry.effect_state_root(),
        cancelled,
    )
    .await?;
    validate_effect_binding(repository, entry, &latest)?;
    if latest.predecessor_root() != entry.predecessor_effect_state_root() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let mut current = latest.clone();
    loop {
        verify_effect_receipt(store, cx, entry, &current, cancelled).await?;
        let Some(root) = current.predecessor_root() else {
            break;
        };
        // The codec caps the ordinal at three. Exact descent prevents cycles.
        let previous: CanonicalOutboxEffectState =
            read_body(store, cx, repository, EFFECT_NAMESPACE, root, cancelled).await?;
        validate_effect_binding(repository, entry, &previous)?;
        if previous.transition_ordinal().checked_add(1) != Some(current.transition_ordinal())
            || Some(previous.state()) != current.predecessor_state()
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        let event = current
            .event()
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if previous
            .transition(event, current.evidence_root())
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
            != current
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        current = previous;
    }
    if current.transition_ordinal() != 0 {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    checkpoint(cancelled)?;
    Ok(latest)
}

async fn verify_effect_receipt<S, C>(
    store: &S,
    cx: &S::Context,
    entry: &CanonicalOutboxStateEntry,
    effect: &CanonicalOutboxEffectState,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let expected = match effect.state() {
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
    let Some(disposition) = expected else {
        return if effect.evidence_root().is_none() {
            Ok(())
        } else {
            Err(unavailable(RefusalCode::EvidenceInvalid))
        };
    };
    let root = effect
        .evidence_root()
        .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
    let receipt: CanonicalOutboxDeliveryReceipt = read_body(
        store,
        cx,
        effect.repository_id(),
        RECEIPT_NAMESPACE,
        root,
        cancelled,
    )
    .await?;
    if receipt.repository_id() != effect.repository_id()
        || receipt.delivery_key() != effect.delivery_key()
        || receipt.destination() != entry.destination()
        || receipt.payload_root() != effect.payload_root()
        || Some(receipt.predecessor_effect_state_root()) != effect.predecessor_root()
        || receipt.disposition() != disposition
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(())
}

/// Stage a merge's event, initial effect and complete successor maps. The caller
/// owns the subsequent authority publication; this operation changes no head.
pub async fn stage_in<S, C>(
    store: &S,
    cx: &S::Context,
    state: &DeliveryState,
    events: &ForgeEventBatch,
    effect: &CanonicalOutboxEffectState,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    stage_for_layout_in(
        store,
        cx,
        fgit_types::layout::RootLayoutVersion::LegacyWholeBody,
        state,
        events,
        effect,
        cancelled,
    )
    .await
}

/// Stage a merge's event, initial effect, and complete successor maps keyed by
/// the authenticated [`fgit_types::layout::RootLayoutVersion`] for `forge_position_root`.
pub async fn stage_for_layout_in<S, C>(
    store: &S,
    cx: &S::Context,
    root_layout: fgit_types::layout::RootLayoutVersion,
    state: &DeliveryState,
    events: &ForgeEventBatch,
    effect: &CanonicalOutboxEffectState,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = state.forge.repository_id();
    if state.outbox.repository_id() != repository {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let entry = state
        .outbox
        .entry(effect.delivery_key())
        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
    validate_delivery_key(repository, entry)?;
    validate_effect_binding(repository, entry, effect)?;
    if effect.transition_ordinal() != 0
        || entry.predecessor_effect_state_root().is_some()
        || entry.effect_state_root() != storage::root(effect)?
        || entry.payload_root() != storage::root(events)?
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    validate_payload_positions(&state.forge, events)?;
    for event in &events.events {
        let position = state
            .forge
            .entry(storage::aggregate_label(event.aggregate)?)
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if position.event_batch_root() != entry.payload_root() {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        validate_position_batch(position, events)?;
    }
    stage_body(
        store,
        cx,
        repository,
        storage::EVENT_NAMESPACE,
        events,
        cancelled,
    )
    .await?;
    stage_body(store, cx, repository, EFFECT_NAMESPACE, effect, cancelled).await?;
    checkpoint(cancelled)?;
    storage::stage_forge_positions_for_layout(store, cx, repository, root_layout, &state.forge)
        .await?;
    checkpoint(cancelled)?;
    stage_body(
        store,
        cx,
        repository,
        OUTBOX_NAMESPACE,
        &state.outbox,
        cancelled,
    )
    .await
}

/// Stage a legal effect successor and its index after resolving the predecessor.
/// The destination's evidence body must be staged by its owning consumer first.
pub async fn stage_effect_and_outbox_in<S, C>(
    store: &S,
    cx: &S::Context,
    outbox: &CanonicalOutboxState,
    effect: &CanonicalOutboxEffectState,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    let repository = outbox.repository_id();
    let entry = outbox
        .entry(effect.delivery_key())
        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
    validate_delivery_key(repository, entry)?;
    validate_effect_binding(repository, entry, effect)?;
    if effect.transition_ordinal() == 0
        || entry.predecessor_effect_state_root() != effect.predecessor_root()
        || entry.effect_state_root() != storage::root(effect)?
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let previous_root = effect
        .predecessor_root()
        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
    let previous: CanonicalOutboxEffectState = read_body(
        store,
        cx,
        repository,
        EFFECT_NAMESPACE,
        previous_root,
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
    verify_effect_receipt(store, cx, entry, effect, cancelled).await?;
    stage_body(store, cx, repository, EFFECT_NAMESPACE, effect, cancelled).await?;
    stage_body(store, cx, repository, OUTBOX_NAMESPACE, outbox, cancelled).await
}

async fn read_body<S, B, C>(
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
    checkpoint(cancelled)?;
    let frame = storage::read_frame(store, cx, repository, namespace, root)
        .await?
        .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
    let body = decode_body::<B>(&frame, DecodeLimits::DEFAULT)
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if storage::root(&body)? != root {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    checkpoint(cancelled)?;
    Ok(body)
}

async fn stage_body<S, B, C>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    namespace: &[u8],
    body: &B,
    cancelled: &C,
) -> Result<(), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    B: CanonicalBody + Sync,
    C: Fn() -> bool + Sync,
{
    checkpoint(cancelled)?;
    storage::stage_body(store, cx, repository, namespace, body).await?;
    checkpoint(cancelled)
}

pub(super) fn validate_payload_positions(
    forge: &CanonicalForgePositionState,
    payload: &ForgeEventBatch,
) -> Result<(), AdmissionError> {
    validate_payload_positions_in(forge, payload, &|| false)
}

fn validate_payload_positions_in(
    forge: &CanonicalForgePositionState,
    payload: &ForgeEventBatch,
    cancelled: &(impl Fn() -> bool + Sync),
) -> Result<(), AdmissionError> {
    if payload.events.is_empty() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    for event in &payload.events {
        checkpoint(cancelled)?;
        let position = forge
            .entry(storage::aggregate_label(event.aggregate)?)
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if position.successor_position() < event.version.get() {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    checkpoint(cancelled)
}

/// Validate all frontiers selected from this one immutable batch in one pass.
/// Per-stream counters follow original event order even when streams interleave;
/// a final matching version alone cannot hide a gap or an extra predecessor.
/// Return rejected stream identities so the caller reports them in original
/// canonical frontier order, after any earlier missing or corrupt dependencies.
pub(super) fn validate_position_ranges(
    ranges: &mut BTreeMap<fgit_types::AsciiSlug, (&ForgePositionStateEntry, u32)>,
    batch: &ForgeEventBatch,
    cancelled: &(impl Fn() -> bool + Sync),
) -> Result<BTreeSet<fgit_types::AsciiSlug>, AdmissionError> {
    let mut rejected = BTreeSet::new();
    for event in &batch.events {
        checkpoint(cancelled)?;
        let stream = storage::aggregate_label(event.aggregate)?;
        let Some((position, count)) = ranges.get_mut(&stream) else {
            continue;
        };
        let Some(next) = count.checked_add(1) else {
            rejected.insert(stream);
            continue;
        };
        *count = next;
        if next > position.event_count()
            || position.predecessor_position().checked_add(u64::from(next))
                != Some(event.version.get())
        {
            rejected.insert(stream);
        }
    }
    for (position, count) in ranges.values() {
        checkpoint(cancelled)?;
        if *count != position.event_count() {
            rejected.insert(position.stream());
        }
    }
    checkpoint(cancelled)?;
    Ok(rejected)
}

pub(super) fn validate_position_batch(
    position: &ForgePositionStateEntry,
    batch: &ForgeEventBatch,
) -> Result<(), AdmissionError> {
    // A legacy event batch may contain several aggregates. The frontier's
    // count is for this stream, preserving each stream's original wire order.
    let mut count = 0_u32;
    for event in &batch.events {
        if storage::aggregate_label(event.aggregate)? != position.stream() {
            continue;
        }
        count = count
            .checked_add(1)
            .filter(|count| *count <= position.event_count())
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        let expected = position
            .predecessor_position()
            .checked_add(u64::from(count))
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if event.version.get() != expected {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    if count != position.event_count() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(())
}

fn validate_delivery_key(
    repository: RepositoryId,
    entry: &CanonicalOutboxStateEntry,
) -> Result<(), AdmissionError> {
    let expected = derive_outbox_delivery_key(OutboxDeliveryIdentityInput::new(
        repository,
        entry.effect_class(),
        entry.destination(),
        entry.payload_root(),
        entry.tx_id(),
        entry.predecessor_rcr_id(),
    ))
    .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if expected != entry.delivery_key() {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(())
}

fn validate_effect_binding(
    repository: RepositoryId,
    entry: &CanonicalOutboxStateEntry,
    effect: &CanonicalOutboxEffectState,
) -> Result<(), AdmissionError> {
    if effect.repository_id() != repository
        || effect.delivery_key() != entry.delivery_key()
        || effect.tx_id() != entry.tx_id()
        || effect.payload_root() != entry.payload_root()
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok(())
}

fn checkpoint(cancelled: &(impl Fn() -> bool + Sync)) -> Result<(), AdmissionError> {
    if cancelled() {
        Err(unavailable(RefusalCode::CancellationInProgress))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod scaling_tests;
#[cfg(test)]
mod tests;
