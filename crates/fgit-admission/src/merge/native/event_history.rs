//! Complete aggregate history independent of active delivery responsibility.
//!
//! The authenticated frontier and active outbox are useful event sources, but
//! terminal delivery may remove any outbox entry. Missing versions come from
//! the same selected head's verified predecessor chain, including payloads
//! retained by historical checkpoints. A visitor retains only the payloads its
//! read model needs; this collector keeps bounded identities.

use std::collections::{BTreeMap, BTreeSet};

use fgit_authority::AsyncAuthorityStore;
use fgit_chronicle::{HistoryStep, PublicationBasis, read_history_step_async};
use fgit_codec::{CanonicalForgePositionState, CanonicalOutboxState, ForgePositionStateEntry};
use fgit_forge::{AggregateId, AggregateVersion, ForgeEvent, ForgeEventBatch};
use fgit_types::{AsciiSlug, Digest, HeadGeneration, RefusalCode, RepositoryId};

use super::{delivery, storage, unavailable};
use crate::AdmissionError;

mod index;
mod retained;
pub use index::VerifiedAggregateHistory;

const MAX_HISTORY_STEPS: usize = 4096;
const MAX_HISTORY_DECISIONS: usize = 65_536;

/// Callers may narrow, but cannot increase, the established replay profile.
#[derive(Clone, Copy, Debug)]
pub(super) struct HistoryReadLimits {
    pub events: usize,
    pub scan_bytes: usize,
}

impl HistoryReadLimits {
    pub const DEFAULT: Self = Self {
        events: 65_536,
        scan_bytes: 128 * 1024 * 1024,
    };

    const fn validate(self) -> Result<(), AdmissionError> {
        if self.events == 0
            || self.events > Self::DEFAULT.events
            || self.scan_bytes == 0
            || self.scan_bytes > Self::DEFAULT.scan_bytes
        {
            return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HistoryReadSummary {
    pub scanned_events: usize,
    pub scanned_bytes: usize,
}

/// Visit each selected `(aggregate, version)` once, with its encoded byte size.
///
/// The caller supplies maps already authenticated by `delivery::read_roots_in`
/// and exact entries from that forge map. A successful return proves complete
/// versions `1..=frontier` and the exact frontier batch for every selected
/// aggregate. Root identity, duplicate consistency, scanning and predecessor
/// bounds are checked here. The visitor owns its existing retained-byte bound.
///
/// Arrival order is unspecified: reducers that need causal order must retain
/// version-keyed events and fold after this operation succeeds. Visitors must
/// not publish or disclose intermediate results; a later dependency may refuse.
/// Complete active histories never require unrelated older authority history.
pub(super) async fn visit_selected_at<S, C, F>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    selected: &BTreeMap<AggregateId, ForgePositionStateEntry>,
    limits: HistoryReadLimits,
    visitor: &mut F,
    cancelled: &C,
) -> Result<HistoryReadSummary, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
    F: FnMut(&ForgeEvent, usize) -> Result<(), AdmissionError> + Send,
{
    visit_selected_indexed_at(
        store, cx, basis, forge, outbox, selected, limits, None, 0, visitor, cancelled,
    )
    .await
    .map(|(summary, _)| summary)
}

/// Reuse verified selected-history coordinates at the same or a descendant head.
///
/// A cold read performs the complete ordinary replay once. Optional coordinates
/// are collected during that replay, and are returned only after all active
/// payloads and any required predecessor history have passed verification.
/// Retention exhaustion disables the optional result, not the canonical read.
/// A same-head read rereads every selected payload and retains the caller's
/// index, returning `None` in the second tuple position. A bounded, verified
/// descendant may extend those coordinates, returning a replacement only after
/// complete replay succeeds. This never authorizes access.
pub(super) async fn visit_selected_indexed_at<S, C, F>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    forge: &CanonicalForgePositionState,
    outbox: &CanonicalOutboxState,
    selected: &BTreeMap<AggregateId, ForgePositionStateEntry>,
    limits: HistoryReadLimits,
    prior: Option<&VerifiedAggregateHistory>,
    max_retained_bytes: usize,
    visitor: &mut F,
    cancelled: &C,
) -> Result<(HistoryReadSummary, Option<VerifiedAggregateHistory>), AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
    F: FnMut(&ForgeEvent, usize) -> Result<(), AdmissionError> + Send,
{
    limits.validate()?;
    checkpoint(cancelled)?;
    let repository = basis.body().repository_id;
    if fgit_authority::authority_head_identity(basis.body())
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
        != basis.id()
        || forge.repository_id() != repository
        || outbox.repository_id() != repository
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let mut frontier_roots = BTreeMap::<Digest, Vec<&ForgePositionStateEntry>>::new();
    for (aggregate, position) in selected {
        checkpoint(cancelled)?;
        let label = storage::aggregate_label(*aggregate)?;
        if position.stream() != label || forge.entry(label) != Some(position) {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        frontier_roots
            .entry(position.event_batch_root())
            .or_default()
            .push(position);
    }
    let reusable = prior.filter(|index| {
        max_retained_bytes != 0
            && index.retained_bytes() <= max_retained_bytes
            && index.covers(store, basis, selected)
    });
    let retained = if reusable.is_none() {
        index::Builder::new(
            store,
            basis,
            selected,
            limits.events,
            max_retained_bytes,
            cancelled,
        )?
    } else {
        None
    };
    let mut replay = ReplayEvents::new(forge, selected, limits, visitor, retained);
    if selected.is_empty() {
        return Ok((replay.summary(), None));
    }
    // A shared frontier batch is read and charged once, then every selected
    // range is authenticated before its version becomes a completeness bound.
    for (root, positions) in frontier_roots {
        let batch = replay
            .read_root(store, cx, repository, root, false, cancelled)
            .await?
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        let mut ranges = positions
            .into_iter()
            .map(|position| (position.stream(), (position, 0_u32)))
            .collect();
        if !delivery::validate_position_ranges(&mut ranges, &batch, cancelled)?.is_empty() {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
    }
    let expected_events = selected.values().try_fold(0usize, |total, frontier| {
        let version = usize::try_from(frontier.successor_position())
            .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        charge(total, version, limits.events)
    })?;
    if let Some(index) = reusable {
        index
            .visit_prefix(
                store,
                cx,
                repository,
                &mut replay,
                expected_events,
                cancelled,
            )
            .await?;
        if replay.events.len() != expected_events {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        checkpoint(cancelled)?;
        return Ok((replay.summary(), None));
    }
    // A failed optional probe shares the canonical replay's work budgets.
    // Eligibility alone never permits skipping any active payload.
    let (mut steps, mut decisions, mut history_bytes) = (0usize, 0usize, 0usize);
    let extension = if let Some(index) = prior
        .filter(|index| max_retained_bytes != 0 && index.retained_bytes() <= max_retained_bytes)
    {
        let remaining = HistoryReadLimits {
            events: limits.events,
            scan_bytes: limits.scan_bytes - replay.scanned_bytes,
        };
        index
            .catch_up(
                store,
                cx,
                basis,
                forge,
                selected,
                remaining,
                &mut steps,
                &mut decisions,
                &mut history_bytes,
                cancelled,
            )
            .await?
            .map(|extension| (index, extension))
    } else {
        None
    };
    replay.charge_scan_bytes(history_bytes)?;
    if let Some((index, extension)) = extension {
        for root in extension.event_roots {
            replay
                .read_root(store, cx, repository, root, true, cancelled)
                .await?;
        }
        for entry in outbox.entries() {
            checkpoint(cancelled)?;
            if !extension.previous_payloads.contains(&entry.payload_root()) {
                replay
                    .read_root(
                        store,
                        cx,
                        repository,
                        entry.payload_root(),
                        false,
                        cancelled,
                    )
                    .await?;
            }
        }
        index
            .visit_prefix(
                store,
                cx,
                repository,
                &mut replay,
                extension.prefix_events,
                cancelled,
            )
            .await?;
        if replay.events.len() != expected_events {
            return Err(unavailable(RefusalCode::EvidenceMissing));
        }
        checkpoint(cancelled)?;
        let summary = replay.summary();
        let retained = replay
            .retained
            .map(|builder| builder.finish(expected_events, cancelled))
            .transpose()?;
        return Ok((summary, retained));
    }
    for entry in outbox.entries() {
        replay
            .read_root(
                store,
                cx,
                repository,
                entry.payload_root(),
                false,
                cancelled,
            )
            .await?;
    }

    // If compacted settled-outbox chunks exist, recover missing selected
    // aggregate payloads directly from the authenticated MMR chunk chain in
    // `O(chunks + |selected_events|)` without walking >4,096 decision batches.
    if replay.events.len() != expected_events
        && let Some(cp) = outbox.settled_checkpoint()
    {
        let selected_streams: BTreeSet<AsciiSlug> = selected
            .values()
            .map(ForgePositionStateEntry::stream)
            .collect();
        replay
            .visit_compacted_settled_chunks(store, cx, repository, cp, &selected_streams, cancelled)
            .await?;
    }

    // Every retained identity is unique, nonzero and no newer than its own
    // frontier. Equality therefore proves contiguous coverage without walking
    // attacker-selected integer ranges. Outbox absence never proves retention.
    let mut successor = basis.body().clone();
    // A checkpoint can retain payloads that a newer head has retired. Equal
    // map roots have already supplied all their payloads; repeated checkpoints
    // must not multiply their immutable I/O or scanning work.
    let mut checkpoint_roots =
        BTreeSet::from([(basis.body().forge_position_root, basis.body().outbox_root)]);
    while replay.events.len() != expected_events {
        checkpoint(cancelled)?;
        match read_history_step_async(
            store,
            cx,
            &successor,
            &mut steps,
            MAX_HISTORY_STEPS,
            cancelled,
        )
        .await
        .map_err(storage::history_step_refusal)?
        {
            HistoryStep::Genesis => {
                // Preserve supported seeded state only at the actual genesis
                // reached through this authenticated predecessor chain.
                if successor.repository_id != repository
                    || successor.generation != HeadGeneration::FIRST
                    || successor.predecessor_head_id.is_some()
                    || successor.decision_tail_id.is_some()
                    || successor.latest_committed_rcr_id.is_some()
                    || successor.latest_repository_sequence.is_some()
                    || successor.latest_decision_sequence.is_some()
                {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                let genesis = PublicationBasis::new(
                    fgit_authority::authority_head_identity(&successor)
                        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?,
                    successor,
                );
                let initial = delivery::read_roots_in(store, cx, &genesis, cancelled).await?;
                let mut initial_roots = BTreeMap::<Digest, Vec<&ForgePositionStateEntry>>::new();
                for aggregate in selected.keys() {
                    checkpoint(cancelled)?;
                    if let Some(position) =
                        initial.forge.entry(storage::aggregate_label(*aggregate)?)
                        && !replay.batches.contains(&position.event_batch_root())
                    {
                        initial_roots
                            .entry(position.event_batch_root())
                            .or_default()
                            .push(position);
                    }
                }
                for (root, positions) in initial_roots {
                    let batch = replay
                        .read_root(store, cx, repository, root, false, cancelled)
                        .await?
                        .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
                    let mut ranges = positions
                        .into_iter()
                        .map(|position| (position.stream(), (position, 0_u32)))
                        .collect();
                    if !delivery::validate_position_ranges(&mut ranges, &batch, cancelled)?
                        .is_empty()
                    {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                }
                for entry in initial.outbox.entries() {
                    replay
                        .read_root(
                            store,
                            cx,
                            repository,
                            entry.payload_root(),
                            false,
                            cancelled,
                        )
                        .await?;
                }
                if replay.events.len() != expected_events {
                    return Err(unavailable(RefusalCode::EvidenceMissing));
                }
                break;
            }
            HistoryStep::Checkpoint { predecessor, .. } => {
                if checkpoint_roots.insert((
                    predecessor.body().forge_position_root,
                    predecessor.body().outbox_root,
                )) {
                    replay
                        .visit_checkpoint_sources(store, cx, &predecessor, cancelled)
                        .await?;
                }
                successor = predecessor.body().clone();
            }
            HistoryStep::Decision { predecessor, batch } => {
                // Refusals and unrelated commits consume the same history
                // budget. Ref-only/settlement RCRs may name verified empty
                // event batches, which are never valid outbox payloads.
                decisions = charge(decisions, batch.decisions.len(), MAX_HISTORY_DECISIONS)?;
                replay.charge_scan_bytes(
                    fgit_codec::encode_body(&batch)
                        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
                        .len(),
                )?;
                for record in batch.committed_rcrs.iter().rev() {
                    checkpoint(cancelled)?;
                    if record.repository_id != repository {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                    replay
                        .read_root(
                            store,
                            cx,
                            repository,
                            record.forge_event_batch_root,
                            true,
                            cancelled,
                        )
                        .await?;
                }
                successor = predecessor.body().clone();
            }
        }
    }
    checkpoint(cancelled)?;
    let summary = replay.summary();
    let retained = replay
        .retained
        .map(|builder| builder.finish(expected_events, cancelled))
        .transpose()?;
    Ok((summary, retained))
}

struct ReplayEvents<'a, F> {
    forge: &'a CanonicalForgePositionState,
    selected: &'a BTreeMap<AggregateId, ForgePositionStateEntry>,
    limits: HistoryReadLimits,
    visitor: &'a mut F,
    events: BTreeMap<(AggregateId, AggregateVersion), Digest>,
    batches: BTreeSet<Digest>,
    empty_batches: BTreeSet<Digest>,
    scanned_events: usize,
    scanned_bytes: usize,
    retained: Option<index::Builder>,
}

impl<'a, F: FnMut(&ForgeEvent, usize) -> Result<(), AdmissionError> + Send> ReplayEvents<'a, F> {
    const fn new(
        forge: &'a CanonicalForgePositionState,
        selected: &'a BTreeMap<AggregateId, ForgePositionStateEntry>,
        limits: HistoryReadLimits,
        visitor: &'a mut F,
        retained: Option<index::Builder>,
    ) -> Self {
        Self {
            forge,
            selected,
            limits,
            visitor,
            events: BTreeMap::new(),
            batches: BTreeSet::new(),
            empty_batches: BTreeSet::new(),
            scanned_events: 0,
            scanned_bytes: 0,
            retained,
        }
    }

    const fn summary(&self) -> HistoryReadSummary {
        HistoryReadSummary {
            scanned_events: self.scanned_events,
            scanned_bytes: self.scanned_bytes,
        }
    }

    async fn visit_compacted_settled_chunks<S, C>(
        &mut self,
        store: &S,
        cx: &S::Context,
        repository: RepositoryId,
        cp: &fgit_codec::CanonicalOutboxCompactionCheckpoint,
        selected_streams: &BTreeSet<AsciiSlug>,
        cancelled: &C,
    ) -> Result<(), AdmissionError>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        let mut expected_root = cp.latest_chunk_root();
        let mut expected_ordinal = cp.chunk_count();
        let mut expected_settled = cp.settled_count();
        let mut expected_peaks = cp.mmr_peaks().to_vec();
        let mut expected_mmr_root = Some(cp.mmr_root());
        let mut walked = 0_usize;

        loop {
            checkpoint(cancelled)?;
            walked = walked
                .checked_add(1)
                .filter(|count| *count <= delivery::MAX_COMPACTION_CHUNKS)
                .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            let chunk =
                delivery::read_settled_chunk_in(store, cx, repository, expected_root, cancelled)
                    .await?;
            if chunk.chunk_ordinal() != expected_ordinal
                || chunk.resulting_settled_count() != expected_settled
                || chunk.resulting_mmr_peaks() != expected_peaks.as_slice()
                || expected_mmr_root.is_some_and(|root| chunk.resulting_mmr_root() != root)
            {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
            for entry in chunk.entries() {
                checkpoint(cancelled)?;
                if entry.effect_class() != AsciiSlug::from_static("forge-event") {
                    continue;
                }
                let relevant = entry.streams().is_empty()
                    || selected_streams
                        .iter()
                        .any(|stream| entry.contains_stream(*stream));
                if relevant {
                    self.read_root(
                        store,
                        cx,
                        repository,
                        entry.payload_root(),
                        false,
                        cancelled,
                    )
                    .await?;
                }
            }
            match chunk.predecessor_chunk_root() {
                Some(prev_root) => {
                    if expected_ordinal <= 1 {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                    expected_root = prev_root;
                    expected_ordinal -= 1;
                    expected_settled = chunk.predecessor_settled_count();
                    expected_peaks = chunk.predecessor_mmr_peaks().to_vec();
                    expected_mmr_root = None;
                }
                None => {
                    if expected_ordinal != 1 || chunk.predecessor_settled_count() != 0 {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                    break;
                }
            }
        }
        Ok(())
    }

    fn charge_scan_bytes(&mut self, bytes: usize) -> Result<(), AdmissionError> {
        self.scanned_bytes = charge(self.scanned_bytes, bytes, self.limits.scan_bytes)?;
        Ok(())
    }

    async fn read_root<S, C>(
        &mut self,
        store: &S,
        cx: &S::Context,
        repository: RepositoryId,
        root: Digest,
        allow_empty: bool,
        cancelled: &C,
    ) -> Result<Option<ForgeEventBatch>, AdmissionError>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        checkpoint(cancelled)?;
        if !self.batches.insert(root) {
            if !allow_empty && self.empty_batches.contains(&root) {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
            return Ok(None);
        }
        let (batch, size) = storage::read_events_with_size(store, cx, repository, root).await?;
        checkpoint(cancelled)?;
        self.charge_scan_bytes(size)?;
        self.scanned_events = charge(self.scanned_events, batch.events.len(), self.limits.events)?;
        if !allow_empty || !batch.events.is_empty() {
            delivery::validate_payload_positions(self.forge, &batch)?;
        }
        if batch.events.is_empty() {
            self.empty_batches.insert(root);
        }
        for event in &batch.events {
            checkpoint(cancelled)?;
            if !self.selected.contains_key(&event.aggregate) {
                continue;
            }
            let key = (event.aggregate, event.version);
            let digest = storage::root(event)?;
            if let Some(previous) = self.events.get(&key) {
                if *previous != digest {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                continue;
            }
            let size = fgit_codec::encode_body(event)
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
                .len();
            (self.visitor)(event, size)?;
            self.events.insert(key, digest);
            if let Some(retained) = &mut self.retained {
                retained.push(event, root, digest)?;
            }
        }
        Ok(Some(batch))
    }
}

const fn charge(total: usize, amount: usize, maximum: usize) -> Result<usize, AdmissionError> {
    match total.checked_add(amount) {
        Some(value) if value <= maximum => Ok(value),
        _ => Err(unavailable(RefusalCode::ResourceBudgetExceeded)),
    }
}

fn checkpoint(cancelled: &impl Fn() -> bool) -> Result<(), AdmissionError> {
    if cancelled() {
        Err(unavailable(RefusalCode::CancellationInProgress))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
