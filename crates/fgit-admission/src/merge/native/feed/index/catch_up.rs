//! Reuse a verified prefix after several publications between client polls.
//! Generation distance only bounds the search; exact authenticated ancestry
//! establishes whether this prefix belongs to the newly selected head.

use super::{
    AdmissionError, AsyncAuthorityStore, PublicationBasis, Record, RefusalCode, VerifiedEventIndex,
    checkpoint, history, retained_bytes, storage, unavailable,
};
use fgit_chronicle::{HistoryStep, read_history_step_async};

/// Optional acceleration may verify at most this many unobserved head edges.
/// Longer gaps use ordinary replay with its existing request/work limits.
const MAX_CATCH_UP_EDGES: u64 = 64;

impl VerifiedEventIndex {
    /// Cheap eligibility check for a host's optional catch-up attempt. This is
    /// neither an ancestry proof nor authorization to disclose any event.
    #[must_use]
    pub fn can_catch_up_at(&self, basis: &PublicationBasis) -> bool {
        basis
            .body()
            .generation
            .get()
            .checked_sub(self.source_generation.get())
            .is_some_and(|distance| (1..=MAX_CATCH_UP_EDGES).contains(&distance))
    }

    /// Verify a bounded suffix and reuse this index only if its exact source
    /// head is the suffix's ancestor. Unlike `extend_at`, this permits several
    /// publications between reads, including refusals and checkpoints.
    ///
    /// Same/older heads, gaps over 64 edges, and an independently verified fork
    /// return `Ok(None)`. Missing/corrupt required evidence is an error, never a
    /// cache hit. Every new edge and sequence is checked by the ordinary history
    /// verifier. Verified-coverage, retained-byte, and cancellation limits still
    /// apply, and all errors leave the original index unchanged. A suffix keeps
    /// its original coverage floor; extension never establishes older history.
    ///
    /// Storage work is O(new edges), plus at most two canonical empty bodies;
    /// full descriptor blocks are shared, with only a bounded tail and
    /// logarithmic root table copied. Event payloads and current disclosure
    /// policy must still be verified by each page reader.
    pub async fn catch_up_at<S, C>(
        &self,
        store: &S,
        cx: &S::Context,
        basis: &PublicationBasis,
        max_retained_bytes: usize,
        cancelled: &C,
    ) -> Result<Option<Self>, AdmissionError>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        self.catch_up_with_limits(
            store,
            cx,
            basis,
            max_retained_bytes,
            history::Limits::DEFAULT,
            cancelled,
        )
        .await
    }

    pub(in crate::merge::native::feed) async fn catch_up_with_limits<S, C>(
        &self,
        store: &S,
        cx: &S::Context,
        basis: &PublicationBasis,
        max_retained_bytes: usize,
        limits: history::Limits,
        cancelled: &C,
    ) -> Result<Option<Self>, AdmissionError>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        limits.validate()?;
        checkpoint(cancelled)?;
        self.check_binding(store, basis)?;
        if basis.body().generation <= self.source_generation {
            return Ok(None);
        }
        // Charge the original verification receipt and every new edge/record.
        // Sparse retained descriptors omit empty commits and earlier records in
        // the cursor's boundary batch, so their length cannot supply this bound.
        // A generation/sequence difference is only a preflight, never ancestry.
        let additional_edges =
            usize::try_from(basis.body().generation.get() - self.source_generation.get())
                .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        let examined_batches = self
            .examined_batches
            .checked_add(additional_edges)
            .filter(|count| *count <= limits.batches)
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        let total_records = basis
            .body()
            .latest_repository_sequence
            .map_or(0, |sequence| sequence.get());
        let Some(additional_records) = total_records.checked_sub(self.repository_sequence) else {
            return Ok(None);
        };
        let additional_records = usize::try_from(additional_records)
            .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        let examined_records = self
            .examined_records
            .checked_add(additional_records)
            .filter(|count| *count <= limits.records)
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        if retained_bytes(self.records.len())? > max_retained_bytes {
            return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
        }
        if !self.can_catch_up_at(basis) {
            return Ok(None);
        }
        let mut successor = basis.body().clone();
        let mut walked = 0;
        let mut reverse = Vec::new();
        loop {
            checkpoint(cancelled)?;
            let step = read_history_step_async(
                store,
                cx,
                &successor,
                &mut walked,
                MAX_CATCH_UP_EDGES as usize,
                cancelled,
            )
            .await
            .map_err(storage::history_step_refusal)?;
            let (predecessor, committed) = match step {
                HistoryStep::Genesis => return Err(unavailable(RefusalCode::EvidenceInvalid)),
                HistoryStep::Checkpoint { predecessor, .. } => (predecessor, Vec::new()),
                HistoryStep::Decision { predecessor, batch } => (predecessor, batch.committed_rcrs),
            };
            let previous_records = predecessor
                .body()
                .latest_repository_sequence
                .map_or(0, |sequence| sequence.get());
            let successor_records = successor
                .latest_repository_sequence
                .map_or(0, |sequence| sequence.get());
            if predecessor.body().repository_id != self.repository
                || previous_records.checked_add(committed.len() as u64) != Some(successor_records)
            {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
            self.examined_records
                .checked_add(reverse.len())
                .and_then(|count| count.checked_add(committed.len()))
                .filter(|count| *count <= limits.records)
                .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            reverse
                .try_reserve(committed.len())
                .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))?;
            for record in committed.into_iter().rev() {
                checkpoint(cancelled)?;
                if record.repository_id != self.repository {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                reverse.push(Record {
                    sequence: record.repository_sequence.get(),
                    tx_id: record.tx_id,
                    policy_epoch: record.policy_epoch,
                    principal_snapshot_id: record.principal_snapshot_id,
                    event_root: record.forge_event_batch_root,
                });
            }
            if predecessor.body().generation <= self.source_generation {
                checkpoint(cancelled)?;
                if predecessor.id() != self.source_head {
                    return Ok(None);
                }
                if predecessor.body().generation != self.source_generation
                    || previous_records != self.repository_sequence
                    || walked != additional_edges
                    || reverse.len() != additional_records
                    || self.repository_sequence.checked_add(reverse.len() as u64)
                        != Some(total_records)
                {
                    return Err(unavailable(RefusalCode::EvidenceInvalid));
                }
                break;
            }
            successor = predecessor.body().clone();
        }
        reverse.reverse();
        Self::retain_at(
            store,
            cx,
            basis,
            Some(&self.records),
            history::VerifiedRecords {
                rows: reverse,
                examined_batches,
                examined_records,
            },
            self.coverage_start,
            max_retained_bytes,
            cancelled,
        )
        .await
        .map(Some)
    }
}
