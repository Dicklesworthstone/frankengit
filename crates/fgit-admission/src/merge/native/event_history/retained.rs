//! Historical payloads retained by an exact, verified checkpoint predecessor.
//!
//! These maps are additional event sources, not an aggregate-prefix proof.
//! Completeness still requires every selected version and conflicting selected
//! identities still refuse. A missing optional historical map leaves ordinary
//! predecessor replay in charge; it never means that the old map was empty.

use super::{
    AdmissionError, AsyncAuthorityStore, BTreeMap, CanonicalForgePositionState,
    CanonicalOutboxState, Digest, ForgeEvent, ForgePositionStateEntry, PublicationBasis,
    RefusalCode, ReplayEvents, RepositoryId, checkpoint, delivery, storage, unavailable,
};
use fgit_codec::{DecodeLimits, decode_body};

impl<F: FnMut(&ForgeEvent, usize) -> Result<(), AdmissionError> + Send> ReplayEvents<'_, F> {
    /// Called only after Chronicle verifies the checkpoint's exact edge in the
    /// selected head's predecessor chain. Merely finding a capsule or matching
    /// a generation does not authorize these roots.
    pub(super) async fn visit_checkpoint_sources<S, C>(
        &mut self,
        store: &S,
        cx: &S::Context,
        predecessor: &PublicationBasis,
        cancelled: &C,
    ) -> Result<(), AdmissionError>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        checkpoint(cancelled)?;
        let repository = predecessor.body().repository_id;
        if repository != self.forge.repository_id() {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        // Do not bootstrap missing legacy maps here. That would restart a
        // separate genesis walk outside this reader's shared history budget.
        let forge_layout = storage::resolve_forge_position_layout(store, cx, predecessor).await?;
        let Some(forge) = self
            .read_retained_forge_map(
                store,
                cx,
                repository,
                forge_layout,
                predecessor.body().forge_position_root,
                cancelled,
            )
            .await?
        else {
            return Ok(());
        };
        let Some(outbox) = self
            .read_retained_outbox_map(
                store,
                cx,
                repository,
                predecessor.body().outbox_root,
                cancelled,
            )
            .await?
        else {
            return Ok(());
        };
        if forge.repository_id() != repository || outbox.repository_id() != repository {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }

        let mut frontiers = BTreeMap::<Digest, Vec<&ForgePositionStateEntry>>::new();
        for (aggregate, current) in self.selected {
            checkpoint(cancelled)?;
            let Some(position) = forge.entry(storage::aggregate_label(*aggregate)?) else {
                // This aggregate may have been created after the checkpoint.
                continue;
            };
            if position.successor_position() > current.successor_position()
                || (position.successor_position() == current.successor_position()
                    && position != current)
            {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
            // Previously visited payloads already have authenticated sources.
            // Do not reread one merely because an older map also names it;
            // only newly consumed frontiers need their range validated here.
            if !self.batches.contains(&position.event_batch_root()) {
                frontiers
                    .entry(position.event_batch_root())
                    .or_default()
                    .push(position);
            }
        }
        for (root, positions) in frontiers {
            let batch = self
                .read_root(store, cx, repository, root, false, cancelled)
                .await?
                .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
            delivery::validate_payload_positions(&forge, &batch)?;
            let mut ranges = positions
                .into_iter()
                .map(|position| (position.stream(), (position, 0_u32)))
                .collect();
            if !delivery::validate_position_ranges(&mut ranges, &batch, cancelled)?.is_empty() {
                return Err(unavailable(RefusalCode::EvidenceInvalid));
            }
        }
        // Scan the whole retained outbox even when a frontier completed the
        // selected stream: a conflicting duplicate must not be hidden by the
        // order in which this checkpoint supplies its authenticated sources.
        for entry in outbox.entries() {
            if let Some(batch) = self
                .read_root(
                    store,
                    cx,
                    repository,
                    entry.payload_root(),
                    false,
                    cancelled,
                )
                .await?
            {
                delivery::validate_payload_positions(&forge, &batch)?;
            }
        }
        checkpoint(cancelled)
    }

    async fn read_retained_outbox_map<S, C>(
        &mut self,
        store: &S,
        cx: &S::Context,
        repository: RepositoryId,
        root: Digest,
        cancelled: &C,
    ) -> Result<Option<CanonicalOutboxState>, AdmissionError>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        checkpoint(cancelled)?;
        let frame =
            storage::read_frame(store, cx, repository, delivery::OUTBOX_NAMESPACE, root).await?;
        checkpoint(cancelled)?;
        let Some(frame) = frame else {
            return Ok(None);
        };
        self.charge_scan_bytes(frame.len())?;
        let body = CanonicalOutboxState::decode_v1_or_v2(&frame, DecodeLimits::DEFAULT)
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        let actual_root = body
            .root()
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        if actual_root != root {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        checkpoint(cancelled)?;
        Ok(Some(body))
    }

    async fn read_retained_forge_map<S, C>(
        &mut self,
        store: &S,
        cx: &S::Context,
        repository: RepositoryId,
        layout: fgit_types::layout::RootLayoutVersion,
        root: Digest,
        cancelled: &C,
    ) -> Result<Option<CanonicalForgePositionState>, AdmissionError>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        checkpoint(cancelled)?;
        let frame =
            storage::read_frame(store, cx, repository, storage::POSITION_NAMESPACE, root).await?;
        checkpoint(cancelled)?;
        let Some(frame) = frame else {
            return Ok(None);
        };
        self.charge_scan_bytes(frame.len())?;
        let body = decode_body::<CanonicalForgePositionState>(&frame, DecodeLimits::DEFAULT)
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        if crate::forge_position_root(layout, &body).map_err(unavailable)? != root {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        checkpoint(cancelled)?;
        Ok(Some(body))
    }
}
