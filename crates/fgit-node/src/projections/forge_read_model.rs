//! Persistent watermark-bound SQLite forge read-model bridge for [`OneNode`]
//! (`frankengit-root-doctrine-x2mv.4.7`).
//!
//! Stores canonical projected `IssueSnapshot` and `PullRequestView` rows inside
//! `<storage_root>/projections/forge_read_model.fsqlite` via
//! [`fgit_projection::forge_read_model::ForgeReadModelStore`], pinned to one
//! exact `(repository_id, authority_head, generation, forge_position_root,
//! outbox_root)` watermark:
//! - Exact watermark hit -> indexed page query. PR filters can scan multiple
//!   bounded chunks. Only explicit synchronization exports the complete state.
//! - Monotonic descendant -> `O(delta)` incremental catch-up over ONLY newly
//!   committed decision batches since the persisted watermark.
//! - Cold DB, lag > `MAX_INCREMENTAL_SYNC_STEPS`, schema drift, corruption, or
//!   non-ancestor jump -> deterministic full rebuild from canonical compacted
//!   MMR chunks + active outbox + decision history in `O(live_aggregates)` RAM.
//! - Historical pinned reads behind the watermark -> never regress the
//!   watermark; deterministically fall back to canonical authority replay.
//! - Caller authorization & ref-visibility filters ALWAYS run BEFORE disclosure.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::file::{FileError, Location, ProjectionLease};
use fgit_admission::merge::native::delivery;
use fgit_admission::merge::native::issues::IssuePage;
use fgit_admission::merge::native::pull_request::{PullRequestPage, PullRequestView};
use fgit_chronicle::{HistoryStep, PublicationBasis, read_history_step_async};
use fgit_codec::{CanonicalOutboxCompactionCheckpoint, DecodeLimits, decode_body};
use fgit_forge::{AggregateId, AggregateVersion, ForgeEvent, ForgeEventBatch};
use fgit_projection::forge_read_model::{
    FORGE_READ_MODEL_SCHEMA_GENERATION, ForgeReadModelError, ForgeReadModelState,
    ForgeReadModelStore, ForgeReadModelWatermark, ProjectedPullRequestRow,
};
use fgit_types::{Digest, RefName, RefusalCode, RepositoryAuthorityHeadId, RepositoryId};

use crate::{
    ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX, NodeRequestContext, OneNode, read_evidence_body_in,
};

/// Relative filename under `<storage_root>/projections/` for the persistent
/// issue/PR read model.
pub const FORGE_READ_MODEL_FILENAME: &str = "forge_read_model.fsqlite";

/// Maximum decision-batch edges traversed incrementally before failing closed
/// to a clean canonical full rebuild.
pub const MAX_INCREMENTAL_SYNC_STEPS: usize = 2048;

/// Maximum decision-batch edges walked during an uncompacted full rebuild.
const MAX_FULL_REBUILD_HISTORY_STEPS: usize = 65_536;

/// Generation threshold above which cold list reads automatically initialize
/// the persistent SQLite read model without requiring an explicit sync first.
const AUTO_INIT_GENERATION_THRESHOLD: u64 = 64;

impl From<FileError> for ForgeReadModelError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::Cancelled => Self::Cancelled,
            FileError::Busy => Self::Storage(fgit_projection::ProjectionError::Interrupted(
                "forge_read_model_file_busy",
            )),
            FileError::Invalid => Self::CorruptStore("invalid projection file or sidecar".into()),
        }
    }
}

/// Mode chosen during one persistent forge read-model synchronization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgeReadModelSyncMode {
    /// Persisted watermark already matched the exact selected basis (0 reads).
    UpToDate,
    /// Advanced incrementally over only newly committed delta batches.
    Incremental,
    /// Rebuilt cleanly from compacted chunks + active outbox + decision history.
    FullRebuild,
}

/// Receipt returned by [`OneNode::sync_forge_read_model_at_in`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgeReadModelSyncReport {
    pub mode: ForgeReadModelSyncMode,
    pub watermark: ForgeReadModelWatermark,
    pub batches_applied: usize,
    pub events_applied_in_sync: usize,
    pub reconciliation_sha256: String,
}

// Page reads need the selected watermark but never consume a reconciliation
// digest. Keep the expensive full export outside all three maintenance paths.
struct SyncProgress {
    mode: ForgeReadModelSyncMode,
    watermark: ForgeReadModelWatermark,
    batches_applied: usize,
    events_applied_in_sync: usize,
}

fn matches_basis(
    wm: ForgeReadModelWatermark,
    repo: RepositoryId,
    selected: &PublicationBasis,
) -> bool {
    let body = selected.body();
    wm.repository_id == repo
        && wm.authority_head == selected.id()
        && wm.authority_generation == body.generation
        && wm.forge_position_root == body.forge_position_root
        && wm.outbox_root == body.outbox_root
        && wm.schema_generation == FORGE_READ_MODEL_SCHEMA_GENERATION
}

impl OneNode {
    /// Canonical disk path of `<storage_root>/projections/forge_read_model.fsqlite`.
    #[must_use]
    pub fn forge_read_model_path(&self) -> PathBuf {
        self.service_config
            .storage_root
            .join("projections")
            .join(FORGE_READ_MODEL_FILENAME)
    }

    /// Synchronizes `<storage_root>/projections/forge_read_model.fsqlite` to
    /// the current authenticated authority head.
    pub async fn sync_forge_read_model_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<ForgeReadModelSyncReport, ForgeReadModelError> {
        if !request.is_live() {
            return Err(ForgeReadModelError::Cancelled);
        }
        let authenticated = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?;
        let body = authenticated
            .body()
            .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?;
        let head_id = crate::authority_head_id(&body)
            .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?;
        let basis = PublicationBasis::new(head_id, body);
        self.sync_forge_read_model_at_in(request, &basis).await
    }

    /// Synchronizes `<storage_root>/projections/forge_read_model.fsqlite` to
    /// one exact caller-authenticated [`PublicationBasis`].
    /// Returns [`ForgeReadModelError::WatermarkMismatch`] if a newer snapshot
    /// is already installed and the selected basis is no longer current.
    pub async fn sync_forge_read_model_at_in(
        &self,
        request: &NodeRequestContext,
        selected: &PublicationBasis,
    ) -> Result<ForgeReadModelSyncReport, ForgeReadModelError> {
        if !request.is_live() {
            return Err(ForgeReadModelError::Cancelled);
        }
        let native_cx = self.native_projection_cx(request);
        let lease = ProjectionLease::acquire(
            &self.forge_read_model_path(),
            Location::Forge,
            request,
            &native_cx,
        )
        .await?;
        lease.prepare_write(request, &native_cx, false)?;
        let mut store = ForgeReadModelStore::open(&native_cx, lease.path()).await?;
        let sync_result = async {
            let progress = self
                .sync_open_store_to_basis(&store, &native_cx, request, selected)
                .await?;
            store.pin_reads_to(progress.watermark);
            Ok(ForgeReadModelSyncReport {
                mode: progress.mode,
                watermark: progress.watermark,
                batches_applied: progress.batches_applied,
                events_applied_in_sync: progress.events_applied_in_sync,
                reconciliation_sha256: store.reconciliation_sha256_hex(&native_cx).await?,
            })
        }
        .await;
        let close_result = store.close(&native_cx).await;
        if !request.is_live() {
            return Err(ForgeReadModelError::Cancelled);
        }
        close_result?;
        sync_result
    }

    /// Serves one issue page from the watermark-bound SQLite read model when
    /// applicable, returning `Ok(None)` when the caller should fall back
    /// deterministically to canonical authority replay (e.g., tiny uninitialized
    /// repo or historical `expected_head` behind the persisted watermark).
    pub(crate) async fn try_read_issues_from_read_model_in(
        &self,
        request: &NodeRequestContext,
        current_head: RepositoryAuthorityHeadId,
        selected: &PublicationBasis,
        after: u64,
        limit: u16,
    ) -> Result<Option<IssuePage>, RefusalCode> {
        self.try_read_page_in(request, current_head, selected, async |store, cx| {
            let page = store
                .read_issues_page(cx, selected.id(), after, limit)
                .await?;
            Ok(IssuePage {
                source_head: page.source_head,
                issues: page.issues,
                next_after: page.next_after,
            })
        })
        .await
    }

    /// Serves one visibility- and label-filtered PR page from the watermark-bound
    /// SQLite read model when applicable, always executing `visible` BEFORE any
    /// row is admitted or counted toward `limit`.
    pub(crate) async fn try_read_pull_requests_from_read_model_in<V>(
        &self,
        request: &NodeRequestContext,
        current_head: RepositoryAuthorityHeadId,
        selected: &PublicationBasis,
        after: u64,
        limit: u16,
        labels: &[String],
        visible: &V,
    ) -> Result<Option<PullRequestPage>, RefusalCode>
    where
        V: Fn(&RefName, &RefName) -> bool + Sync,
    {
        self.try_read_page_in(request, current_head, selected, async |store, cx| {
            let page = store
                .read_pull_requests_page(cx, selected.id(), after, limit, labels, visible)
                .await?;
            Ok(PullRequestPage {
                source_head: page.source_head,
                pull_requests: page
                    .pull_requests
                    .into_iter()
                    .map(into_pull_request_view)
                    .collect(),
                next_after: page.next_after,
            })
        })
        .await
    }

    async fn try_read_page_in<T>(
        &self,
        request: &NodeRequestContext,
        current_head: RepositoryAuthorityHeadId,
        selected: &PublicationBasis,
        read: impl AsyncFnOnce(&ForgeReadModelStore, &asupersync::Cx) -> Result<T, ForgeReadModelError>,
    ) -> Result<Option<T>, RefusalCode> {
        if !request.is_live() {
            return Err(RefusalCode::CancellationInProgress);
        }
        let db_path = self.forge_read_model_path();
        let is_current = selected.id() == current_head;
        if !db_path.exists()
            && (!is_current || !self.should_auto_init_read_model(request, selected).await?)
        {
            return Ok(None);
        }
        let native_cx = self.native_projection_cx(request);
        let open = async {
            let lease =
                ProjectionLease::acquire(&db_path, Location::Forge, request, &native_cx).await?;
            if is_current {
                lease.prepare_write(request, &native_cx, false)?;
            } else {
                // A historical pin cannot repair or create the current image.
                lease.require_existing()?;
            }
            let store = ForgeReadModelStore::open(&native_cx, lease.path()).await?;
            Ok::<_, ForgeReadModelError>((lease, store))
        }
        .await;
        let (_lease, mut store) = match open {
            Ok(pair) => pair,
            Err(ForgeReadModelError::Cancelled) => {
                return Err(RefusalCode::CancellationInProgress);
            }
            Err(_) => return Ok(None),
        };
        let page = async {
            let wm = if is_current {
                self.sync_open_store_to_basis(&store, &native_cx, request, selected)
                    .await?
                    .watermark
            } else {
                // A historical pin must never move the shared watermark backward.
                store
                    .load_watermark(&native_cx)
                    .await?
                    .filter(|wm| matches_basis(*wm, self.repository_id, selected))
                    .ok_or(ForgeReadModelError::WatermarkMismatch)?
            };
            store.pin_reads_to(wm);
            read(&store, &native_cx).await
        }
        .await;
        let closed = store.close(&native_cx).await;
        if !request.is_live() {
            return Err(RefusalCode::CancellationInProgress);
        }
        match (page, closed) {
            (Err(ForgeReadModelError::Cancelled), _) | (_, Err(ForgeReadModelError::Cancelled)) => {
                Err(RefusalCode::CancellationInProgress)
            }
            (Err(ForgeReadModelError::ForgeRefusal(RefusalCode::ResourceBudgetExceeded)), _) => {
                Err(RefusalCode::ResourceBudgetExceeded)
            }
            (Ok(page), Ok(())) => Ok(Some(page)),
            // Never return an unfinalized page. Replay the same canonical basis.
            _ => Ok(None),
        }
    }

    async fn should_auto_init_read_model(
        &self,
        request: &NodeRequestContext,
        selected: &PublicationBasis,
    ) -> Result<bool, RefusalCode> {
        if !request.is_live() {
            return Err(RefusalCode::CancellationInProgress);
        }
        if selected.body().generation.get() > AUTO_INIT_GENERATION_THRESHOLD {
            return Ok(true);
        }
        let cancelled = || !request.is_live();
        let roots =
            delivery::read_roots_in(&self.authority, request.authority(), selected, &cancelled)
                .await;
        if cancelled() {
            return Err(RefusalCode::CancellationInProgress);
        }
        Ok(roots.is_ok_and(|roots| roots.outbox.settled_checkpoint().is_some()))
    }

    async fn sync_open_store_to_basis(
        &self,
        store: &ForgeReadModelStore,
        native_cx: &asupersync::Cx,
        request: &NodeRequestContext,
        selected: &PublicationBasis,
    ) -> Result<SyncProgress, ForgeReadModelError> {
        if !request.is_live() {
            return Err(ForgeReadModelError::Cancelled);
        }
        let body = selected.body();
        let existing_wm = match store.load_watermark(native_cx).await {
            Ok(wm) => wm,
            Err(
                ForgeReadModelError::CorruptStore(_)
                | ForgeReadModelError::SchemaGenerationMismatch { .. },
            ) => None,
            Err(error) => return Err(error),
        };

        // Fast Path 0: Exact watermark match -> 0 authority reads.
        if let Some(wm) = existing_wm
            && matches_basis(wm, self.repository_id, selected)
        {
            return Ok(SyncProgress {
                mode: ForgeReadModelSyncMode::UpToDate,
                watermark: wm,
                batches_applied: 0,
                events_applied_in_sync: 0,
            });
        }

        // A head selected before waiting for the lease can become historical
        // while another request advances this file. Recheck authority only
        // on apparent regression. A damaged high marker cannot veto repair.
        if existing_wm.is_some_and(|wm| {
            wm.repository_id == self.repository_id && wm.authority_generation > body.generation
        }) {
            let current = self
                .projection_basis_in(request)
                .await
                .map_err(|error| ForgeReadModelError::CorruptStore(error.to_string()))?;
            if current.id() != selected.id() {
                return Err(ForgeReadModelError::WatermarkMismatch);
            }
        }

        // Fast Path 1: Monotonic incremental delta catch-up (`O(delta)`).
        if let Some(wm) = existing_wm
            && wm.repository_id == self.repository_id
            && wm.authority_generation < body.generation
            && wm.schema_generation == FORGE_READ_MODEL_SCHEMA_GENERATION
            && let Some((delta_batches, delta_events)) = self
                .collect_incremental_delta_events(request, selected, wm)
                .await?
        {
            let next_wm = ForgeReadModelWatermark {
                repository_id: self.repository_id,
                authority_head: selected.id(),
                authority_generation: body.generation,
                forge_position_root: body.forge_position_root,
                outbox_root: body.outbox_root,
                schema_generation: FORGE_READ_MODEL_SCHEMA_GENERATION,
                events_applied: wm
                    .events_applied
                    .checked_add(delta_events.len() as u64)
                    .ok_or_else(|| {
                        ForgeReadModelError::CorruptStore("event count overflow".into())
                    })?,
            };
            match store
                .apply_incremental_events(native_cx, wm.authority_head, &next_wm, &delta_events)
                .await
            {
                Ok(()) => {
                    return Ok(SyncProgress {
                        mode: ForgeReadModelSyncMode::Incremental,
                        watermark: next_wm,
                        batches_applied: delta_batches,
                        events_applied_in_sync: delta_events.len(),
                    });
                }
                // A storage error can include a failed commit or rollback.
                // Never launch another write on that connection.
                Err(error @ (ForgeReadModelError::Cancelled | ForgeReadModelError::Storage(_))) => {
                    return Err(error);
                }
                Err(_) => {}
            }
        }

        // Path 2: Deterministic full rebuild from canonical state + compacted chunks.
        let (rebuilt_state, total_events) = self
            .rebuild_canonical_forge_read_model_state(request, selected)
            .await?;
        let next_wm = ForgeReadModelWatermark {
            repository_id: self.repository_id,
            authority_head: selected.id(),
            authority_generation: body.generation,
            forge_position_root: body.forge_position_root,
            outbox_root: body.outbox_root,
            schema_generation: FORGE_READ_MODEL_SCHEMA_GENERATION,
            events_applied: total_events,
        };
        store
            .rebuild_from_state(native_cx, &next_wm, &rebuilt_state)
            .await?;
        Ok(SyncProgress {
            mode: ForgeReadModelSyncMode::FullRebuild,
            watermark: next_wm,
            batches_applied: 0,
            events_applied_in_sync: usize::try_from(total_events).unwrap_or(usize::MAX),
        })
    }

    async fn collect_incremental_delta_events(
        &self,
        request: &NodeRequestContext,
        selected: &PublicationBasis,
        target: ForgeReadModelWatermark,
    ) -> Result<Option<(usize, Vec<ForgeEvent>)>, ForgeReadModelError> {
        let cancelled = || !request.is_live();
        let mut successor = selected.body().clone();
        let mut walked = 0_usize;
        let mut batch_roots_rev: Vec<Digest> = Vec::new();
        let mut decision_batches = 0_usize;

        loop {
            if cancelled() {
                return Err(ForgeReadModelError::Cancelled);
            }
            let step = match read_history_step_async(
                &self.authority,
                request.authority(),
                &successor,
                &mut walked,
                MAX_INCREMENTAL_SYNC_STEPS,
                &cancelled,
            )
            .await
            {
                Ok(step) => step,
                Err(fgit_chronicle::HistoryStepRefusal::Cancelled) => {
                    return Err(ForgeReadModelError::Cancelled);
                }
                Err(_) => return Ok(None),
            };
            let predecessor = match step {
                HistoryStep::Genesis => return Ok(None),
                HistoryStep::Checkpoint { predecessor, .. } => predecessor,
                HistoryStep::Decision { predecessor, batch } => {
                    decision_batches += 1;
                    for record in batch.committed_rcrs.iter().rev() {
                        batch_roots_rev.push(record.forge_event_batch_root);
                    }
                    predecessor
                }
            };
            if predecessor.body().generation <= target.authority_generation {
                if !matches_basis(target, self.repository_id, &predecessor) {
                    return Ok(None);
                }
                break;
            }
            successor = predecessor.body().clone();
        }

        let mut events = Vec::new();
        let mut verified_empty: Option<Digest> = None;
        for root in batch_roots_rev.into_iter().rev() {
            if cancelled() {
                return Err(ForgeReadModelError::Cancelled);
            }
            if verified_empty == Some(root) {
                continue;
            }
            let batch = self.read_canonical_event_batch(request, root).await?;
            if batch.events.is_empty() {
                verified_empty = Some(root);
                continue;
            }
            // The count is part of the canonical projection image. Count
            // exactly the streams selected by parse_read_model_aggregate on
            // rebuild, even when a batch also contains reviews or other events.
            events.extend(batch.events.into_iter().filter(|event| {
                matches!(
                    event.aggregate,
                    AggregateId::Issue(_)
                        | AggregateId::PullRequest(_)
                        | AggregateId::PullRequestLabels(_)
                )
            }));
        }
        Ok(Some((decision_batches, events)))
    }

    async fn rebuild_canonical_forge_read_model_state(
        &self,
        request: &NodeRequestContext,
        selected: &PublicationBasis,
    ) -> Result<(ForgeReadModelState, u64), ForgeReadModelError> {
        let cancelled = || !request.is_live();
        let roots =
            delivery::read_roots_in(&self.authority, request.authority(), selected, &cancelled)
                .await
                .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?;

        // Track every issue, PR, and PR-label stream frontier declared by
        // `CanonicalForgePositionState` so we verify exact contiguous coverage
        // `1..=frontier` without silently dropping missing history.
        let mut frontiers: BTreeMap<AggregateId, u64> = BTreeMap::new();
        let mut candidate_batch_roots: BTreeSet<Digest> = BTreeSet::new();
        let mut ordered_roots: Vec<Digest> = Vec::new();

        for entry in roots.forge.entries() {
            if cancelled() {
                return Err(ForgeReadModelError::Cancelled);
            }
            if let Some(agg) = parse_read_model_aggregate(entry.stream().as_str()) {
                frontiers.insert(agg, entry.successor_position());
                if candidate_batch_roots.insert(entry.event_batch_root()) {
                    ordered_roots.push(entry.event_batch_root());
                }
            }
        }

        if frontiers.is_empty() {
            return Ok((ForgeReadModelState::new(), 0));
        }

        // 1. Collect all payload roots from active outbox entries.
        for entry in roots.outbox.entries() {
            if cancelled() {
                return Err(ForgeReadModelError::Cancelled);
            }
            if candidate_batch_roots.insert(entry.payload_root()) {
                ordered_roots.push(entry.payload_root());
            }
        }

        // 2. Collect all payload roots from the authenticated compacted MMR
        //    chunk chain (`O(chunks)` — covers 50,000+ events without hitting
        //    the 4,096 decision-batch cap!).
        if let Some(cp) = roots.outbox.settled_checkpoint() {
            let chunk_roots = self
                .collect_compacted_chunk_payload_roots(request, cp, &frontiers)
                .await?;
            for root in chunk_roots {
                if candidate_batch_roots.insert(root) {
                    ordered_roots.push(root);
                }
            }
        }

        let mut per_aggregate: BTreeMap<AggregateId, BTreeMap<AggregateVersion, ForgeEvent>> =
            BTreeMap::new();
        let mut scanned_roots: BTreeSet<Digest> = BTreeSet::new();
        let unique_roots: Vec<Digest> = ordered_roots
            .into_iter()
            .filter(|root| scanned_roots.insert(*root))
            .collect();

        for chunk in unique_roots.chunks(fgit_authority::MAX_IMMUTABLE_BATCH_ITEMS) {
            if cancelled() {
                return Err(ForgeReadModelError::Cancelled);
            }
            let batches = self.read_canonical_event_batches(request, chunk).await?;
            for batch in batches {
                collect_relevant_events(&batch, &frontiers, &mut per_aggregate)?;
            }
        }

        // 3. If any tracked aggregate is still missing older versions (e.g., an
        //    uncompacted repo with single-entry retirements), walk canonical
        //    decision history until complete.
        if !all_frontiers_complete(&frontiers, &per_aggregate) {
            let mut successor = selected.body().clone();
            let mut walked = 0_usize;
            while !all_frontiers_complete(&frontiers, &per_aggregate) {
                if cancelled() {
                    return Err(ForgeReadModelError::Cancelled);
                }
                match read_history_step_async(
                    &self.authority,
                    request.authority(),
                    &successor,
                    &mut walked,
                    MAX_FULL_REBUILD_HISTORY_STEPS,
                    &cancelled,
                )
                .await
                {
                    Ok(HistoryStep::Genesis) => break,
                    Ok(HistoryStep::Checkpoint { predecessor, .. }) => {
                        successor = predecessor.body().clone();
                    }
                    Ok(HistoryStep::Decision { predecessor, batch }) => {
                        for record in batch.committed_rcrs.iter().rev() {
                            if cancelled() {
                                return Err(ForgeReadModelError::Cancelled);
                            }
                            if scanned_roots.insert(record.forge_event_batch_root) {
                                let ev_batch = self
                                    .read_canonical_event_batch(
                                        request,
                                        record.forge_event_batch_root,
                                    )
                                    .await?;
                                collect_relevant_events(&ev_batch, &frontiers, &mut per_aggregate)?;
                            }
                        }
                        successor = predecessor.body().clone();
                    }
                    Err(fgit_chronicle::HistoryStepRefusal::Cancelled) => {
                        return Err(ForgeReadModelError::Cancelled);
                    }
                    Err(err) => {
                        return Err(ForgeReadModelError::CorruptStore(format!(
                            "history walk failed during read-model rebuild: {err:?}"
                        )));
                    }
                }
            }
        }

        if !all_frontiers_complete(&frontiers, &per_aggregate) {
            return Err(ForgeReadModelError::ForgeRefusal(
                RefusalCode::EvidenceMissing,
            ));
        }

        // Fold every aggregate in exact closed order:
        // Issues first (by IssueNumber ASC), PullRequests next (by PullRequestNumber ASC),
        // then PullRequestLabels (by PullRequestNumber ASC), each in contiguous
        // AggregateVersion 1..=frontier ASC.
        let mut state = ForgeReadModelState::new();
        let mut total_events = 0_u64;
        for (agg, expected_max) in &frontiers {
            if cancelled() {
                return Err(ForgeReadModelError::Cancelled);
            }
            let Some(version_map) = per_aggregate.get(agg) else {
                return Err(ForgeReadModelError::ForgeRefusal(
                    RefusalCode::EvidenceMissing,
                ));
            };
            if version_map.len() as u64 != *expected_max {
                return Err(ForgeReadModelError::ForgeRefusal(
                    RefusalCode::EvidenceMissing,
                ));
            }
            for event in version_map.values() {
                state
                    .apply_event(event)
                    .map_err(ForgeReadModelError::ForgeRefusal)?;
                total_events = total_events.saturating_add(1);
            }
        }
        Ok((state, total_events))
    }

    async fn collect_compacted_chunk_payload_roots(
        &self,
        request: &NodeRequestContext,
        cp: &CanonicalOutboxCompactionCheckpoint,
        frontiers: &BTreeMap<AggregateId, u64>,
    ) -> Result<Vec<Digest>, ForgeReadModelError> {
        let cancelled = || !request.is_live();
        let mut expected_root = cp.latest_chunk_root();
        let mut expected_ordinal = cp.chunk_count();
        let mut expected_settled = cp.settled_count();
        let mut expected_peaks = cp.mmr_peaks().to_vec();
        let mut expected_mmr_root = Some(cp.mmr_root());
        let mut walked = 0_usize;
        let mut roots = Vec::new();
        let wanted_streams: BTreeSet<String> = frontiers.keys().map(ToString::to_string).collect();

        loop {
            if cancelled() {
                return Err(ForgeReadModelError::Cancelled);
            }
            walked += 1;
            if walked > delivery::MAX_COMPACTION_CHUNKS {
                return Err(ForgeReadModelError::ForgeRefusal(
                    RefusalCode::ResourceBudgetExceeded,
                ));
            }
            let chunk = delivery::read_settled_chunk_in(
                &self.authority,
                request.authority(),
                self.repository_id,
                expected_root,
                &cancelled,
            )
            .await
            .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?;
            if chunk.chunk_ordinal() != expected_ordinal
                || chunk.resulting_settled_count() != expected_settled
                || chunk.resulting_mmr_peaks() != expected_peaks.as_slice()
                || expected_mmr_root.is_some_and(|root| chunk.resulting_mmr_root() != root)
            {
                return Err(ForgeReadModelError::ForgeRefusal(
                    RefusalCode::EvidenceInvalid,
                ));
            }
            for entry in chunk.entries() {
                if entry.effect_class().as_str() != "forge-event" {
                    continue;
                }
                let relevant = entry.streams().is_empty()
                    || entry
                        .streams()
                        .iter()
                        .any(|s| wanted_streams.contains(s.as_str()));
                if relevant {
                    roots.push(entry.payload_root());
                }
            }
            match chunk.predecessor_chunk_root() {
                Some(prev_root) => {
                    if expected_ordinal <= 1 {
                        return Err(ForgeReadModelError::ForgeRefusal(
                            RefusalCode::EvidenceInvalid,
                        ));
                    }
                    expected_root = prev_root;
                    expected_ordinal -= 1;
                    expected_settled = chunk.predecessor_settled_count();
                    expected_peaks = chunk.predecessor_mmr_peaks().to_vec();
                    expected_mmr_root = None;
                }
                None => {
                    if expected_ordinal != 1 || chunk.predecessor_settled_count() != 0 {
                        return Err(ForgeReadModelError::ForgeRefusal(
                            RefusalCode::EvidenceInvalid,
                        ));
                    }
                    break;
                }
            }
        }
        Ok(roots)
    }

    async fn read_canonical_event_batches(
        &self,
        request: &NodeRequestContext,
        roots: &[Digest],
    ) -> Result<Vec<ForgeEventBatch>, ForgeReadModelError> {
        let mut keys = Vec::with_capacity(roots.len());
        for &root in roots {
            keys.push(
                crate::admission_immutable_key(
                    ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
                    self.repository_id,
                    root,
                )
                .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?,
            );
        }
        let reads = fgit_authority::AsyncAuthorityStore::read_immutable_batch(
            &self.authority,
            request.authority(),
            &keys,
        )
        .await
        .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?;
        let mut batches = Vec::with_capacity(roots.len());
        for (read, &root) in reads.into_iter().zip(roots.iter()) {
            let fgit_authority::ImmutableRead::Present(frame) = read else {
                return Err(ForgeReadModelError::ForgeRefusal(
                    RefusalCode::EvidenceMissing,
                ));
            };
            let id = fgit_codec::body_id_of_frame(
                &fgit_codec::CryptoBodyIdentity,
                &frame,
                DecodeLimits::DEFAULT,
            )
            .map_err(|_| ForgeReadModelError::ForgeRefusal(RefusalCode::EvidenceInvalid))?;
            if Digest::new(id.algorithm(), *id.digest()) != root {
                return Err(ForgeReadModelError::ForgeRefusal(
                    RefusalCode::EvidenceInvalid,
                ));
            }
            if let Ok(batch) = decode_body::<ForgeEventBatch>(&frame, DecodeLimits::DEFAULT) {
                batches.push(batch);
            } else if decode_body::<crate::AdmissionForgeEventEvidence>(
                &frame,
                DecodeLimits::DEFAULT,
            )
            .is_ok()
            {
                batches.push(ForgeEventBatch { events: Vec::new() });
            } else {
                return Err(ForgeReadModelError::ForgeRefusal(
                    RefusalCode::EvidenceInvalid,
                ));
            }
        }
        Ok(batches)
    }

    async fn read_canonical_event_batch(
        &self,
        request: &NodeRequestContext,
        root: Digest,
    ) -> Result<ForgeEventBatch, ForgeReadModelError> {
        let cancelled = || !request.is_live();
        if let Ok(batch) = read_evidence_body_in::<_, ForgeEventBatch, _>(
            &self.authority,
            request.authority(),
            self.repository_id,
            ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
            root,
            &cancelled,
        )
        .await
        {
            return Ok(batch);
        }
        // Fallback for historical/empty event-batch frames decoded directly.
        let key = crate::admission_immutable_key(
            ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
            self.repository_id,
            root,
        )
        .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?;
        let fgit_authority::ImmutableRead::Present(frame) =
            fgit_authority::AsyncAuthorityStore::read_immutable(
                &self.authority,
                request.authority(),
                &key,
            )
            .await
            .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?
        else {
            return Err(ForgeReadModelError::ForgeRefusal(
                RefusalCode::EvidenceMissing,
            ));
        };
        if let Ok(batch) = decode_body::<ForgeEventBatch>(&frame, DecodeLimits::DEFAULT) {
            return Ok(batch);
        }
        if decode_body::<crate::AdmissionForgeEventEvidence>(&frame, DecodeLimits::DEFAULT).is_ok()
        {
            return Ok(ForgeEventBatch { events: Vec::new() });
        }
        Err(ForgeReadModelError::ForgeRefusal(
            RefusalCode::EvidenceInvalid,
        ))
    }

    fn native_projection_cx(&self, request: &NodeRequestContext) -> asupersync::Cx {
        request.authority().attached_native_cx().unwrap_or_else(|| {
            self.runtime
                .request_cx(fgit_runtime::BudgetClass::BackgroundController)
        })
    }

    /// Expose repository id helper for projection receipts.
    #[must_use]
    pub fn forge_read_model_repository_id(&self) -> RepositoryId {
        self.repository_id
    }
}

fn parse_read_model_aggregate(stream: &str) -> Option<AggregateId> {
    if let Some(rest) = stream.strip_prefix("issue/") {
        let num = rest.parse::<u64>().ok()?;
        let issue = fgit_forge::IssueNumber::try_new(num)?;
        return Some(AggregateId::Issue(issue));
    }
    if let Some(rest) = stream.strip_prefix("pull-request/") {
        let num = rest.parse::<u64>().ok()?;
        let pr = fgit_forge::PullRequestNumber::try_new(num)?;
        return Some(AggregateId::PullRequest(pr));
    }
    if let Some(rest) = stream.strip_prefix("pull-request-labels/") {
        let num = rest.parse::<u64>().ok()?;
        let pr = fgit_forge::PullRequestNumber::try_new(num)?;
        return Some(AggregateId::PullRequestLabels(pr));
    }
    None
}

fn collect_relevant_events(
    batch: &ForgeEventBatch,
    frontiers: &BTreeMap<AggregateId, u64>,
    per_aggregate: &mut BTreeMap<AggregateId, BTreeMap<AggregateVersion, ForgeEvent>>,
) -> Result<(), ForgeReadModelError> {
    for event in &batch.events {
        let Some(&max_ver) = frontiers.get(&event.aggregate) else {
            continue;
        };
        if event.version.get() > max_ver {
            return Err(ForgeReadModelError::ForgeRefusal(
                RefusalCode::EvidenceInvalid,
            ));
        }
        let slot = per_aggregate.entry(event.aggregate).or_default();
        if let Some(existing) = slot.get(&event.version) {
            if existing != event {
                return Err(ForgeReadModelError::ForgeRefusal(
                    RefusalCode::EvidenceInvalid,
                ));
            }
            continue;
        }
        slot.insert(event.version, event.clone());
    }
    Ok(())
}

fn all_frontiers_complete(
    frontiers: &BTreeMap<AggregateId, u64>,
    per_aggregate: &BTreeMap<AggregateId, BTreeMap<AggregateVersion, ForgeEvent>>,
) -> bool {
    frontiers.iter().all(|(agg, expected)| {
        per_aggregate
            .get(agg)
            .is_some_and(|map| (map.len() as u64) == *expected)
    })
}

fn into_pull_request_view(row: ProjectedPullRequestRow) -> PullRequestView {
    PullRequestView {
        number: row.number,
        event: row.event,
        data: row.data,
        opened_by: row.opened_by,
        last_metadata_actor: row.last_metadata_actor,
        labels: row.labels,
        labels_version: row.labels_version,
        labels_actor: row.labels_actor,
    }
}
