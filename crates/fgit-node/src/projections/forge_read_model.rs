//! Persistent watermark-bound SQLite forge read-model bridge for [`OneNode`]
//! (`frankengit-root-doctrine-x2mv.4.7`).
//!
//! Stores canonical projected `IssueSnapshot` and `PullRequestView` rows inside
//! `<storage_root>/projections/forge_read_model.fsqlite` via
//! [`fgit_projection::forge_read_model::ForgeReadModelStore`], pinned to one
//! exact `(repository_id, authority_head, generation, forge_position_root,
//! outbox_root)` watermark:
//! - Exact watermark hit -> `O(limit)` indexed SQLite query, 0 authority reads.
//! - Monotonic descendant -> `O(delta)` incremental catch-up over ONLY newly
//!   committed decision batches since the persisted watermark.
//! - Cold DB, lag > `MAX_INCREMENTAL_SYNC_STEPS`, schema drift, corruption, or
//!   non-ancestor jump -> deterministic full rebuild from canonical compacted
//!   MMR chunks + active outbox + decision history in `O(live_aggregates)` RAM.
//! - Historical pinned reads behind the watermark -> never regress the
//!   watermark; deterministically fall back to canonical authority replay.
//! - Caller authorization & ref-visibility filters ALWAYS run BEFORE disclosure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use asupersync::sync::{LockError, Mutex as AsyncMutex, OwnedMutexGuard};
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

struct ReadModelGatePath(Arc<Path>);
type ReadModelFileGate = AsyncMutex<ReadModelGatePath>;

static FORGE_RM_GATES: Mutex<BTreeMap<Arc<Path>, Weak<ReadModelFileGate>>> =
    Mutex::new(BTreeMap::new());

impl Drop for ReadModelGatePath {
    fn drop(&mut self) {
        let mut gates = FORGE_RM_GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if gates
            .get(&self.0)
            .is_some_and(|gate| gate.strong_count() == 0)
        {
            gates.remove(&self.0);
        }
    }
}

fn gate_for(path: &Path) -> Arc<ReadModelFileGate> {
    let mut gates = FORGE_RM_GATES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(gate) = gates.get(path).and_then(Weak::upgrade) {
        return gate;
    }
    let key = Arc::<Path>::from(path);
    let gate = Arc::new(AsyncMutex::new(ReadModelGatePath(Arc::clone(&key))));
    gates.insert(key, Arc::downgrade(&gate));
    gate
}

async fn lock_file(
    path: &Path,
    request: &NodeRequestContext,
    native_cx: &asupersync::Cx,
) -> Result<OwnedMutexGuard<ReadModelGatePath>, ForgeReadModelError> {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let lock = OwnedMutexGuard::lock(gate_for(path), native_cx);
    let mut lock = std::pin::pin!(lock);
    let mut cancel = std::pin::pin!(request.authority().wait_for_local_cancel_request());
    poll_fn(|task| {
        if cancel.as_mut().poll(task).is_ready() {
            return Poll::Ready(Err(LockError::Cancelled));
        }
        lock.as_mut().poll(task)
    })
    .await
    .map_err(|_| ForgeReadModelError::Cancelled)
}

/// Removes the disposable derived read-model database and any FrankenSQLite
/// sidecars (`-wal`, `-wal-fec`, `-shm`, `-journal`) in the same directory so a
/// fresh DB can be created cleanly after a wipe or torn crash.
fn remove_projection_bundle(db_path: &Path) {
    let Some(parent) = db_path.parent() else {
        return;
    };
    let Some(base) = db_path.file_name().and_then(|name| name.to_str()) else {
        return;
    };
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with(base)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Opens the disposable read-model DB, clearing orphaned FrankenSQLite sidecars
/// or a torn/corrupt derived file before retrying once so canonical rebuild
/// always recovers. Cancellation propagates immediately without touching disk.
async fn open_or_reset_projection_store(
    native_cx: &asupersync::Cx,
    db_path: &Path,
) -> Result<ForgeReadModelStore, ForgeReadModelError> {
    if !db_path.exists() {
        remove_projection_bundle(db_path);
    }
    match ForgeReadModelStore::open(native_cx, db_path).await {
        Ok(store) => Ok(store),
        Err(ForgeReadModelError::Cancelled) => Err(ForgeReadModelError::Cancelled),
        Err(ForgeReadModelError::Storage(_) | ForgeReadModelError::CorruptStore(_)) => {
            remove_projection_bundle(db_path);
            ForgeReadModelStore::open(native_cx, db_path).await
        }
        Err(err) => Err(err),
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
    pub async fn sync_forge_read_model_at_in(
        &self,
        request: &NodeRequestContext,
        selected: &PublicationBasis,
    ) -> Result<ForgeReadModelSyncReport, ForgeReadModelError> {
        if !request.is_live() {
            return Err(ForgeReadModelError::Cancelled);
        }
        let native_cx = self.native_projection_cx(request);
        let db_path = self.forge_read_model_path();
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| ForgeReadModelError::CorruptStore(err.to_string()))?;
        }
        let _guard = lock_file(&db_path, request, &native_cx).await?;
        let store = open_or_reset_projection_store(&native_cx, &db_path).await?;
        let sync_result = self
            .sync_open_store_to_basis(&store, &native_cx, request, selected)
            .await;
        let close_result = store.close(&native_cx).await;
        match (sync_result, close_result) {
            (Ok(report), Ok(())) => Ok(report),
            (Err(err), _) => Err(err),
            (Ok(_), Err(close_err)) => Err(close_err),
        }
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
        if !request.is_live() {
            return Err(RefusalCode::CancellationInProgress);
        }
        let db_path = self.forge_read_model_path();
        let exists = db_path.exists();
        let is_current = selected.id() == current_head;
        if !exists {
            if !is_current || !self.should_auto_init_read_model(request, selected).await? {
                return Ok(None);
            }
            if let Some(parent) = db_path.parent()
                && fs::create_dir_all(parent).is_err()
            {
                return Ok(None);
            }
        }
        let native_cx = self.native_projection_cx(request);
        let _guard = match lock_file(&db_path, request, &native_cx).await {
            Ok(guard) => guard,
            Err(ForgeReadModelError::Cancelled) => {
                return Err(RefusalCode::CancellationInProgress);
            }
            Err(_) => return Ok(None),
        };
        let store = match open_or_reset_projection_store(&native_cx, &db_path).await {
            Ok(store) => store,
            Err(ForgeReadModelError::Cancelled) => {
                return Err(RefusalCode::CancellationInProgress);
            }
            Err(_) => return Ok(None),
        };
        let page_result = async {
            if !is_current {
                // Never regress the persisted watermark for a historical pin:
                // serve directly only on an exact watermark hit.
                let Ok(Some(wm)) = store.load_watermark(&native_cx).await else {
                    return Ok(None);
                };
                if wm.repository_id != self.repository_id || wm.authority_head != selected.id() {
                    return Ok(None);
                }
            } else {
                match self
                    .sync_open_store_to_basis(&store, &native_cx, request, selected)
                    .await
                {
                    Ok(_) => {}
                    Err(ForgeReadModelError::Cancelled) => {
                        return Err(RefusalCode::CancellationInProgress);
                    }
                    Err(_) => return Ok(None),
                }
            }
            match store
                .read_issues_page(&native_cx, selected.id(), after, limit)
                .await
            {
                Ok(page) => Ok(Some(IssuePage {
                    source_head: page.source_head,
                    issues: page.issues,
                    next_after: page.next_after,
                })),
                Err(ForgeReadModelError::Cancelled) => Err(RefusalCode::CancellationInProgress),
                Err(_) => Ok(None),
            }
        }
        .await;
        let _ = store.close(&native_cx).await;
        page_result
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
        if !request.is_live() {
            return Err(RefusalCode::CancellationInProgress);
        }
        let db_path = self.forge_read_model_path();
        let exists = db_path.exists();
        let is_current = selected.id() == current_head;
        if !exists {
            if !is_current || !self.should_auto_init_read_model(request, selected).await? {
                return Ok(None);
            }
            if let Some(parent) = db_path.parent()
                && fs::create_dir_all(parent).is_err()
            {
                return Ok(None);
            }
        }
        let native_cx = self.native_projection_cx(request);
        let _guard = match lock_file(&db_path, request, &native_cx).await {
            Ok(guard) => guard,
            Err(ForgeReadModelError::Cancelled) => {
                return Err(RefusalCode::CancellationInProgress);
            }
            Err(_) => return Ok(None),
        };
        let store = match open_or_reset_projection_store(&native_cx, &db_path).await {
            Ok(store) => store,
            Err(ForgeReadModelError::Cancelled) => {
                return Err(RefusalCode::CancellationInProgress);
            }
            Err(_) => return Ok(None),
        };
        let page_result = async {
            if !is_current {
                let Ok(Some(wm)) = store.load_watermark(&native_cx).await else {
                    return Ok(None);
                };
                if wm.repository_id != self.repository_id || wm.authority_head != selected.id() {
                    return Ok(None);
                }
            } else {
                match self
                    .sync_open_store_to_basis(&store, &native_cx, request, selected)
                    .await
                {
                    Ok(_) => {}
                    Err(ForgeReadModelError::Cancelled) => {
                        return Err(RefusalCode::CancellationInProgress);
                    }
                    Err(_) => return Ok(None),
                }
            }
            match store
                .read_pull_requests_page(&native_cx, selected.id(), after, limit, labels, visible)
                .await
            {
                Ok(page) => Ok(Some(PullRequestPage {
                    source_head: page.source_head,
                    pull_requests: page
                        .pull_requests
                        .into_iter()
                        .map(into_pull_request_view)
                        .collect(),
                    next_after: page.next_after,
                })),
                Err(ForgeReadModelError::Cancelled) => Err(RefusalCode::CancellationInProgress),
                Err(_) => Ok(None),
            }
        }
        .await;
        let _ = store.close(&native_cx).await;
        page_result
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
        if let Ok(roots) =
            delivery::read_roots_in(&self.authority, request.authority(), selected, &cancelled)
                .await
            && roots.outbox.settled_checkpoint().is_some()
        {
            return Ok(true);
        }
        Ok(false)
    }

    async fn sync_open_store_to_basis(
        &self,
        store: &ForgeReadModelStore,
        native_cx: &asupersync::Cx,
        request: &NodeRequestContext,
        selected: &PublicationBasis,
    ) -> Result<ForgeReadModelSyncReport, ForgeReadModelError> {
        if !request.is_live() {
            return Err(ForgeReadModelError::Cancelled);
        }
        let body = selected.body();
        let existing_wm = match store.load_watermark(native_cx).await {
            Ok(wm) => wm,
            Err(ForgeReadModelError::Cancelled) => return Err(ForgeReadModelError::Cancelled),
            Err(_) => None,
        };

        // Fast Path 0: Exact watermark match -> 0 authority reads.
        if let Some(wm) = existing_wm
            && wm.repository_id == self.repository_id
            && wm.authority_head == selected.id()
            && wm.authority_generation == body.generation
            && wm.forge_position_root == body.forge_position_root
            && wm.outbox_root == body.outbox_root
            && wm.schema_generation == FORGE_READ_MODEL_SCHEMA_GENERATION
        {
            let sha = store.reconciliation_sha256_hex(native_cx).await?;
            return Ok(ForgeReadModelSyncReport {
                mode: ForgeReadModelSyncMode::UpToDate,
                watermark: wm,
                batches_applied: 0,
                events_applied_in_sync: 0,
                reconciliation_sha256: sha,
            });
        }

        // Fast Path 1: Monotonic incremental delta catch-up (`O(delta)`).
        if let Some(wm) = existing_wm
            && wm.repository_id == self.repository_id
            && wm.authority_generation < body.generation
            && wm.schema_generation == FORGE_READ_MODEL_SCHEMA_GENERATION
            && let Some((delta_batches, delta_events)) = self
                .collect_incremental_delta_events(
                    request,
                    selected,
                    wm.authority_head,
                    wm.authority_generation,
                )
                .await?
        {
            let next_wm = ForgeReadModelWatermark {
                repository_id: self.repository_id,
                authority_head: selected.id(),
                authority_generation: body.generation,
                forge_position_root: body.forge_position_root,
                outbox_root: body.outbox_root,
                schema_generation: FORGE_READ_MODEL_SCHEMA_GENERATION,
                events_applied: wm.events_applied.saturating_add(delta_events.len() as u64),
            };
            if store
                .apply_incremental_events(native_cx, wm.authority_head, &next_wm, &delta_events)
                .await
                .is_ok()
            {
                let sha = store.reconciliation_sha256_hex(native_cx).await?;
                return Ok(ForgeReadModelSyncReport {
                    mode: ForgeReadModelSyncMode::Incremental,
                    watermark: next_wm,
                    batches_applied: delta_batches,
                    events_applied_in_sync: delta_events.len(),
                    reconciliation_sha256: sha,
                });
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
        let sha = store.reconciliation_sha256_hex(native_cx).await?;
        Ok(ForgeReadModelSyncReport {
            mode: ForgeReadModelSyncMode::FullRebuild,
            watermark: next_wm,
            batches_applied: 0,
            events_applied_in_sync: usize::try_from(total_events).unwrap_or(usize::MAX),
            reconciliation_sha256: sha,
        })
    }

    async fn collect_incremental_delta_events(
        &self,
        request: &NodeRequestContext,
        selected: &PublicationBasis,
        target_head: RepositoryAuthorityHeadId,
        target_generation: fgit_types::HeadGeneration,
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
            if predecessor.body().generation <= target_generation {
                if predecessor.id() != target_head {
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
            events.extend(batch.events);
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
