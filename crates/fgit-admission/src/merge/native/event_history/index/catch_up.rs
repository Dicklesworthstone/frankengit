//! Verified incremental reuse of selected issue/PR history coordinates.
//! Only newly selected payloads avoid the old active-outbox scan; every event
//! that the page uses is still read and checked against its original digest.

use super::{
    AdmissionError, AggregateId, AsyncAuthorityStore, BTreeMap, Digest, ForgePositionStateEntry,
    PublicationBasis, RefusalCode, VerifiedAggregateHistory, checkpoint, unavailable,
};
use crate::merge::native::{delivery, storage};
use fgit_chronicle::{HistoryStep, read_history_step_async};
use std::collections::BTreeSet;

const MAX_CATCH_UP_EDGES: u64 = 64;

pub(in crate::merge::native::event_history) struct CatchUp {
    pub previous_payloads: BTreeSet<Digest>,
    pub event_roots: Vec<Digest>,
    pub prefix_events: usize,
}

impl VerifiedAggregateHistory {
    /// Eligibility for a bounded probe only; generation never proves ancestry.
    #[must_use]
    pub fn can_catch_up_at(&self, basis: &PublicationBasis) -> bool {
        self.repository == basis.body().repository_id
            && basis
                .body()
                .generation
                .get()
                .checked_sub(self.source_generation.get())
                .is_some_and(|distance| (1..=MAX_CATCH_UP_EDGES).contains(&distance))
    }

    pub(in crate::merge::native::event_history) async fn catch_up<S, C>(
        &self,
        store: &S,
        cx: &S::Context,
        basis: &PublicationBasis,
        forge: &fgit_codec::CanonicalForgePositionState,
        selected: &BTreeMap<AggregateId, ForgePositionStateEntry>,
        limits: super::super::HistoryReadLimits,
        walked: &mut usize,
        decisions: &mut usize,
        history_bytes: &mut usize,
        cancelled: &C,
    ) -> Result<Option<CatchUp>, AdmissionError>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        checkpoint(cancelled)?;
        if self.store_instance != store.instance_id() || !self.can_catch_up_at(basis) {
            return Ok(None);
        }
        let mut successor = basis.body().clone();
        let mut event_roots = Vec::new();
        let source = loop {
            checkpoint(cancelled)?;
            let step = read_history_step_async(
                store,
                cx,
                &successor,
                walked,
                MAX_CATCH_UP_EDGES as usize,
                cancelled,
            )
            .await
            .map_err(storage::history_step_refusal)?;
            let predecessor = match step {
                HistoryStep::Genesis => {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                HistoryStep::Checkpoint { predecessor, .. } => predecessor,
                HistoryStep::Decision { predecessor, batch } => {
                    *decisions = super::super::charge(
                        *decisions,
                        batch.decisions.len(),
                        super::super::MAX_HISTORY_DECISIONS,
                    )?;
                    *history_bytes = super::super::charge(
                        *history_bytes,
                        fgit_codec::encode_body(&batch)
                            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
                            .len(),
                        limits.scan_bytes,
                    )?;
                    event_roots
                        .try_reserve(batch.committed_rcrs.len())
                        .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
                    for record in &batch.committed_rcrs {
                        checkpoint(cancelled)?;
                        if record.repository_id != self.repository {
                            return Err(unavailable(RefusalCode::EvidenceInvalid));
                        }
                        event_roots.push(record.forge_event_batch_root);
                    }
                    predecessor
                }
            };
            if predecessor.body().generation <= self.source_generation {
                if predecessor.id() != self.source_head {
                    // A valid sibling lineage is a miss, never a usable prefix.
                    return Ok(None);
                }
                if predecessor.body().generation != self.source_generation {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                break predecessor;
            }
            successor = predecessor.body().clone();
        };
        checkpoint(cancelled)?;
        let previous = delivery::read_roots_in(store, cx, &source, cancelled).await?;
        checkpoint(cancelled)?;
        // The cold verifier checked every event in each old active payload,
        // including unselected streams, against the old forge map. Reusing
        // that result is valid only when the new map preserves all those
        // upper bounds. Otherwise ordinary replay must recheck the payloads.
        for position in previous.forge.entries() {
            checkpoint(cancelled)?;
            if !forge.entry(position.stream()).is_some_and(|current| {
                current.successor_position() >= position.successor_position()
            }) {
                return Ok(None);
            }
        }
        let mut old_selected = BTreeMap::new();
        let mut prefix_events = 0;
        for (aggregate, current) in selected {
            checkpoint(cancelled)?;
            if let Some(position) = previous.forge.entry(storage::aggregate_label(*aggregate)?) {
                if current.successor_position() < position.successor_position() {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                let count = usize::try_from(position.successor_position())
                    .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
                prefix_events = super::super::charge(prefix_events, count, limits.events)?;
                old_selected.insert(*aggregate, *position);
            }
        }
        if !self.covers(store, &source, &old_selected) {
            // Existing streams absent from the old selection require full replay.
            return Ok(None);
        }
        let mut previous_payloads = BTreeSet::new();
        for entry in previous.outbox.entries() {
            checkpoint(cancelled)?;
            previous_payloads.insert(entry.payload_root());
        }
        checkpoint(cancelled)?;
        Ok(Some(CatchUp {
            previous_payloads,
            event_roots,
            prefix_events,
        }))
    }
}
