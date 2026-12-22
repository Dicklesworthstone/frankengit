//! Canonical settled-outbox MMR compaction and schema v1 -> v2 migration.
//!
//! Active outbox entries remain bounded by `MAX_OUTBOX_STATE_ENTRIES` while
//! settled terminal deliveries (`Acknowledged` or `TerminallyFailed`, never
//! `Escalated` / `Indeterminate`) fold into immutable
//! [`CanonicalOutboxSettledChunk`] bodies linked by an append-only MMR inside
//! `CanonicalOutboxStateV2` (`outbox-state` v2.0).
//!
//! Every compaction publishes through ONE exact-predecessor authority-head CAS
//! (`PublicationPlan`). Crash or cancellation at any staging boundary leaves
//! canonical authority unchanged and safely converges on retry; crash after
//! CAS converges via ordinary terminal outcome recovery.

use std::collections::BTreeSet;

use fgit_authority::{
    AsyncAuthorityStore, OutcomeLookup, ScopedEntry, SealAttempt, SemanticRequest,
};
use fgit_chronicle::PublicationPlan;
use fgit_codec::{
    CanonicalOutboxDeliveryReceipt, CanonicalOutboxEffectState, CanonicalOutboxSettledChunk,
    CanonicalOutboxSettledEntry, CanonicalOutboxState, CanonicalOutboxStateEntry,
    CryptoBodyIdentity, MAX_OUTBOX_DELIVERY_RECEIPT_EVIDENCE_BYTES,
    MAX_OUTBOX_SETTLED_CHUNK_ENTRIES, MAX_OUTBOX_SETTLED_ENTRY_STREAMS, OutboxDeliveryDisposition,
    SettledOutboxEntryInput,
};
use fgit_resource::{LifecycleEvent, ObligationState};
use fgit_types::{AsciiSlug, Digest, RefusalCode, RepositoryAuthorityHeadId};

use super::super::{delivery, history, storage, unavailable};
use super::{
    RECEIPT_NAMESPACE, codec_error, projection_error, publication, stage_runtime_evidence,
};
use crate::{
    AdmissionContext, AdmissionError, AdmissionLimits, AsyncAdmissionProjection, LoweredRequest,
    PermittedObjectClosure, PublicationPreparation, ValidatedClosure,
};

/// Explicit boundary points for fault-injection and crash-recovery tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompactionCrashBoundary {
    /// Normal completion without injected faults.
    #[default]
    None,
    /// Abort before staging the `CanonicalOutboxSettledChunk` body.
    BeforeSettledChunkStage,
    /// Abort after staging the chunk body, before staging v2 `CanonicalOutboxState`.
    AfterSettledChunkStageBeforeOutboxV2Stage,
    /// Abort after staging both chunk and v2 outbox, before authority-head CAS.
    AfterOutboxV2StageBeforeAuthorityCas,
    /// Abort after authority-head CAS wins, simulating a lost client reply.
    AfterAuthorityCasBeforeReply,
}

/// Typed receipt returned by one committed outbox compaction transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactionReport {
    /// Number of settled entries moved into the MMR chunk.
    pub compacted_entries: usize,
    /// Number of active entries remaining in the v2 outbox suffix.
    pub remaining_active_entries: usize,
    /// One-based chunk ordinal published by this compaction.
    pub chunk_ordinal: u64,
    /// Cumulative settled entry count committed in the MMR checkpoint.
    pub settled_count: u64,
    /// Content-addressed root of the published [`CanonicalOutboxSettledChunk`].
    pub chunk_root: Digest,
    /// Resulting bagged MMR root committed in `CanonicalOutboxStateV2`.
    pub mmr_root: Digest,
    /// True when this transition migrated the repository from outbox v1 to v2.
    pub migrated_from_v1: bool,
    /// Resulting canonical v2 `outbox_root` committed on the authority head.
    pub outbox_root: Digest,
}

struct PreparedCompaction {
    chunk: CanonicalOutboxSettledChunk,
    next_outbox: CanonicalOutboxState,
    compacted_entries: usize,
    migrated_from_v1: bool,
    extra_effects: Vec<CanonicalOutboxEffectState>,
    extra_receipts: Vec<CanonicalOutboxDeliveryReceipt>,
}

/// Compacts already-terminal (`Acknowledged` or `TerminallyFailed`) active
/// outbox entries into one immutable [`CanonicalOutboxSettledChunk`] and
/// publishes the resulting schema-v2 [`CanonicalOutboxState`] under one
/// exact-predecessor authority-head CAS.
///
/// Unsettled (`Committed`, `DeferredExternally`) and unresolved (`Escalated`,
/// `Leaked`) entries are NEVER compacted and remain active in the v2 suffix.
/// Returns `Ok(None)` when no eligible terminal entries are present.
pub async fn compact_settled_outbox_async<S, P, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    projection: &P,
    limits: AdmissionLimits,
    max_entries: usize,
    crash_boundary: CompactionCrashBoundary,
    checkpoint: &C,
) -> Result<Option<CompactionReport>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: AsyncAdmissionProjection<S> + ?Sized,
    C: Fn() -> Result<(), RefusalCode> + Sync,
{
    run_compaction_async(
        store,
        cx,
        projection,
        CompactionRunConfig {
            context,
            limits,
            mode: CompactionMode::AlreadyTerminalOnly,
            max_entries,
            crash_boundary,
        },
        checkpoint,
    )
    .await
}

/// Settles and compacts built-in `"forge-projection"` outbox obligations whose
/// canonical event payloads have been durably absorbed into the watermarked
/// read model, recording real `Committed -> DeferredExternally -> Acknowledged`
/// lifecycle transitions and `CanonicalOutboxDeliveryReceipt` bodies carrying
/// `projection_receipt_evidence` before folding them into the MMR checkpoint.
///
/// An existing deferral belongs to the delivery protocol that published it.
/// Even a matching destination and a current projection watermark cannot
/// settle that obligation. Unresolved `Escalated`/`Leaked` entries also stay active.
///
/// The caller must ensure coverage of the initial authority read. A caller
/// that synchronized a separate read model first must supply its exact head
/// to [`settle_and_compact_projection_outbox_at_async`] instead.
pub async fn settle_and_compact_projection_outbox_async<S, P, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    projection: &P,
    limits: AdmissionLimits,
    projection_receipt_evidence: &[u8],
    max_entries: usize,
    crash_boundary: CompactionCrashBoundary,
    checkpoint: &C,
) -> Result<Option<CompactionReport>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: AsyncAdmissionProjection<S> + ?Sized,
    C: Fn() -> Result<(), RefusalCode> + Sync,
{
    run_compaction_async(
        store,
        cx,
        projection,
        CompactionRunConfig {
            context,
            limits,
            mode: CompactionMode::SettleForgeProjection {
                head: None,
                evidence: projection_receipt_evidence,
            },
            max_entries,
            crash_boundary,
        },
        checkpoint,
    )
    .await
}

/// Applies a projection receipt only at the authority head it covers.
/// On `AuthorityReceiptStale`, synchronize and obtain fresh evidence before retrying.
pub async fn settle_and_compact_projection_outbox_at_async<S, P, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    projection: &P,
    limits: AdmissionLimits,
    projection_head: RepositoryAuthorityHeadId,
    projection_receipt_evidence: &[u8],
    max_entries: usize,
    crash_boundary: CompactionCrashBoundary,
    checkpoint: &C,
) -> Result<Option<CompactionReport>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: AsyncAdmissionProjection<S> + ?Sized,
    C: Fn() -> Result<(), RefusalCode> + Sync,
{
    run_compaction_async(
        store,
        cx,
        projection,
        CompactionRunConfig {
            context,
            limits,
            mode: CompactionMode::SettleForgeProjection {
                head: Some(projection_head),
                evidence: projection_receipt_evidence,
            },
            max_entries,
            crash_boundary,
        },
        checkpoint,
    )
    .await
}

enum CompactionMode<'a> {
    AlreadyTerminalOnly,
    SettleForgeProjection {
        head: Option<RepositoryAuthorityHeadId>,
        evidence: &'a [u8],
    },
}

struct CompactionRunConfig<'a> {
    context: &'a AdmissionContext,
    limits: AdmissionLimits,
    mode: CompactionMode<'a>,
    max_entries: usize,
    crash_boundary: CompactionCrashBoundary,
}

async fn run_compaction_async<S, P, C>(
    store: &S,
    cx: &S::Context,
    projection: &P,
    config: CompactionRunConfig<'_>,
    checkpoint: &C,
) -> Result<Option<CompactionReport>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    P: AsyncAdmissionProjection<S> + ?Sized,
    C: Fn() -> Result<(), RefusalCode> + Sync,
{
    let CompactionRunConfig {
        context,
        limits,
        mut mode,
        max_entries,
        crash_boundary,
    } = config;
    if let CompactionMode::SettleForgeProjection { evidence, .. } = &mode
        && (evidence.is_empty() || evidence.len() > MAX_OUTBOX_DELIVERY_RECEIPT_EVIDENCE_BYTES)
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    limits.validate()?;
    if max_entries == 0 {
        return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
    }
    let cap = max_entries.min(MAX_OUTBOX_SETTLED_CHUNK_ENTRIES);

    for _ in 0..limits.max_cas_replans {
        checkpoint().map_err(unavailable)?;
        let (basis, head_receipt, authenticated) =
            crate::read_basis_async(store, cx, &context.head_key).await?;
        // Check inside the CAS loop. A new head may introduce an event
        // that the projection never saw, even on a retry of the same call.
        if let CompactionMode::SettleForgeProjection { head, .. } = &mut mode
            && *head.get_or_insert(basis.id()) != basis.id()
        {
            return Err(unavailable(RefusalCode::AuthorityReceiptStale));
        }
        let state = delivery::read_in(store, cx, &basis, &|| checkpoint().is_err()).await?;
        let Some(prepared_compaction) =
            prepare_compaction(store, cx, context, &state.outbox, &mode, cap, checkpoint).await?
        else {
            return Ok(None);
        };
        let chunk_root = storage::root(&prepared_compaction.chunk)?;
        let semantic = SemanticRequest::build(
            fgit_authority::RECEIVE_ADMISSION_SCHEMA,
            context.object_format,
            true,
            Vec::new(),
            Vec::new(),
            vec![ScopedEntry::new(
                AsciiSlug::from_static("outbox"),
                AsciiSlug::from_static("compact-settled-v2"),
                chunk_root.bytes().as_bytes(),
            )?],
        )?;
        let mut compact_context = context.clone();
        compact_context.idempotency_key = fgit_authority::IdempotencyKey::new(
            format!(
                "outbox/compact/{}",
                fgit_crypto::lowercase_hex(chunk_root.bytes().as_bytes())
            )
            .into_bytes(),
        )?;
        let attempt = SealAttempt {
            tenant_id: context.tenant_id,
            repository_id: context.repository_id,
            authenticated_principal_id: context.principal_id,
            idempotency_key: compact_context.idempotency_key.clone(),
            request: semantic.clone(),
        };
        let admission = fgit_authority::seal_request_async(store, cx, &attempt).await?;
        let lowered = LoweredRequest {
            semantic,
            idempotency_key: compact_context.idempotency_key.clone(),
            pre_fold_refusal: None,
        };
        let empty = PermittedObjectClosure::default();
        let closure = ValidatedClosure {
            objects: empty.objects().clone(),
            object_closure_root: crate::permitted_object_closure_root(&empty)
                .map_err(unavailable)?,
        };
        let cumulative = match projection
            .collect_cumulative_outcomes_async(store, cx, &context.head_key, &authenticated)
            .await
        {
            Ok(cumulative) => cumulative,
            Err(error) => {
                if crate::collect_terminal_retryable(&error)
                    && let OutcomeLookup::Decided(terminal) = fgit_authority::resolve_outcome_async(
                        store,
                        cx,
                        &context.head_key,
                        context.tenant_id,
                        context.repository_id,
                        admission.tx_id(),
                    )
                    .await?
                {
                    publication::recovered(terminal)?;
                    continue;
                }
                return Err(error.into());
            }
        };
        if cumulative.observed() != head_receipt.token() {
            continue;
        }
        match fgit_authority::resolve_outcome_with_cumulative_async(
            store,
            cx,
            &context.head_key,
            head_receipt.token(),
            context.tenant_id,
            context.repository_id,
            admission.tx_id(),
            &cumulative,
        )
        .await?
        {
            Some(OutcomeLookup::Decided(terminal)) => {
                publication::recovered(terminal)?;
                continue;
            }
            Some(OutcomeLookup::Undecided) => {}
            None => continue,
        }
        let snapshot = projection
            .snapshot_async(store, cx, &basis, &authenticated)
            .await
            .map_err(projection_error)?;
        let prepared = match crate::prepare_publication_from_snapshot(
            &compact_context,
            &lowered,
            &closure,
            admission.tx_id(),
            &snapshot,
        )? {
            PublicationPreparation::Commit(prepared) => prepared,
            PublicationPreparation::Refuse(code) => return Err(unavailable(code)),
        };
        drop(snapshot);
        let expected_closure_root = projection
            .expected_commit_closure_root(&basis, &closure)
            .map_err(AdmissionError::AsyncProjectionUnavailable)?;
        let mut materialization = projection
            .materialize_commit_async(
                store,
                cx,
                &basis,
                &prepared.request,
                &prepared.fold,
                &closure,
            )
            .await
            .map_err(projection_error)?;
        crate::validate_commit_materialization(
            &compact_context,
            &basis,
            admission.tx_id(),
            &attempt.request,
            expected_closure_root,
            &materialization,
        )?;
        if materialization.roots.ref_root != basis.body().ref_root
            || materialization.roots.forge_position_root != basis.body().forge_position_root
            || materialization.roots.retention_root != basis.body().retention_root
            || materialization.roots.outbox_root != basis.body().outbox_root
            || materialization.roots.policy_epoch != basis.body().policy_epoch
            || materialization.roots.compaction_generation_link.is_some()
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }

        // Stage newly settled projection receipts & lifecycle transitions in
        // bounded immutable batches respecting MAX_IMMUTABLE_BATCH_ITEMS/BYTES.
        if !prepared_compaction.extra_receipts.is_empty()
            || !prepared_compaction.extra_effects.is_empty()
        {
            let mut batch_frames: Vec<(fgit_authority::ImmutableKey, Vec<u8>)> = Vec::with_capacity(
                prepared_compaction.extra_receipts.len() + prepared_compaction.extra_effects.len(),
            );
            for receipt in &prepared_compaction.extra_receipts {
                checkpoint().map_err(unavailable)?;
                let r_root = storage::root(receipt)?;
                let key = storage::body_key(RECEIPT_NAMESPACE, context.repository_id, r_root)?;
                let frame = fgit_codec::encode_body(receipt)
                    .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
                batch_frames.push((key, frame));
            }
            for effect in &prepared_compaction.extra_effects {
                checkpoint().map_err(unavailable)?;
                let e_root = storage::root(effect)?;
                let key =
                    storage::body_key(delivery::EFFECT_NAMESPACE, context.repository_id, e_root)?;
                let frame = fgit_codec::encode_body(effect)
                    .map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
                batch_frames.push((key, frame));
            }
            let mut cursor = 0_usize;
            while cursor < batch_frames.len() {
                checkpoint().map_err(unavailable)?;
                let first_item_bytes =
                    batch_frames[cursor].0.as_bytes().len() + batch_frames[cursor].1.len();
                if first_item_bytes > fgit_authority::MAX_IMMUTABLE_BATCH_BYTES {
                    let outcome = store
                        .put_if_absent(cx, &batch_frames[cursor].0, &batch_frames[cursor].1)
                        .await
                        .map_err(AdmissionError::Authority)?;
                    if matches!(outcome, fgit_authority::PutOutcome::Conflict) {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                    cursor += 1;
                    continue;
                }
                let mut end = cursor;
                let mut bytes = 0_usize;
                while end < batch_frames.len()
                    && (end - cursor) < fgit_authority::MAX_IMMUTABLE_BATCH_ITEMS
                {
                    let item_bytes =
                        batch_frames[end].0.as_bytes().len() + batch_frames[end].1.len();
                    if end > cursor
                        && bytes + item_bytes > fgit_authority::MAX_IMMUTABLE_BATCH_BYTES
                    {
                        break;
                    }
                    bytes += item_bytes;
                    end += 1;
                }
                let outcomes = store
                    .put_if_absent_batch(cx, &batch_frames[cursor..end])
                    .await
                    .map_err(|err| match err {
                        fgit_authority::ImmutableBatchFailure::Interrupted { source, .. } => {
                            AdmissionError::Authority(source)
                        }
                        fgit_authority::ImmutableBatchFailure::Bounds(_) => {
                            unavailable(RefusalCode::ResourceBudgetExceeded)
                        }
                    })?;
                for outcome in outcomes {
                    if matches!(outcome, fgit_authority::PutOutcome::Conflict) {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                }
                cursor = end;
            }
        }

        if crash_boundary == CompactionCrashBoundary::BeforeSettledChunkStage {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        storage::stage_body(
            store,
            cx,
            context.repository_id,
            delivery::OUTBOX_SETTLED_CHUNK_NAMESPACE,
            &prepared_compaction.chunk,
        )
        .await?;
        stage_runtime_evidence(store, cx, context, &prepared_compaction.chunk, checkpoint).await?;

        if crash_boundary == CompactionCrashBoundary::AfterSettledChunkStageBeforeOutboxV2Stage {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        let next_outbox_root =
            delivery::stage_outbox_state_in(store, cx, &prepared_compaction.next_outbox, &|| {
                checkpoint().is_err()
            })
            .await?;

        if crash_boundary == CompactionCrashBoundary::AfterOutboxV2StageBeforeAuthorityCas {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        materialization.roots.outbox_root = next_outbox_root;
        materialization.record.invariant_evidence_root = chunk_root;
        materialization.record.outbox_effect_root = chunk_root;
        let mut plan = PublicationPlan::open(basis)?;
        plan.commit(materialization.record);
        let publication = plan.seal(
            &CryptoBodyIdentity,
            materialization.roots,
            &cumulative,
            head_receipt.token(),
        )?;
        checkpoint().map_err(unavailable)?;
        if let Some(owned) = publication::publish_owned(
            store,
            cx,
            &compact_context,
            head_receipt.token(),
            &publication,
            admission.tx_id(),
            &cumulative,
        )
        .await?
        {
            if crash_boundary == CompactionCrashBoundary::AfterAuthorityCasBeforeReply {
                return Err(unavailable(RefusalCode::CancellationInProgress));
            }
            if owned {
                return Ok(Some(CompactionReport {
                    compacted_entries: prepared_compaction.compacted_entries,
                    remaining_active_entries: prepared_compaction.next_outbox.entries().len(),
                    chunk_ordinal: prepared_compaction.chunk.chunk_ordinal(),
                    settled_count: prepared_compaction.chunk.resulting_settled_count(),
                    chunk_root,
                    mmr_root: prepared_compaction.chunk.resulting_mmr_root(),
                    migrated_from_v1: prepared_compaction.migrated_from_v1,
                    outbox_root: next_outbox_root,
                }));
            }
        }
    }
    Err(AdmissionError::CasReplanLimitExceeded {
        limit: limits.max_cas_replans,
    })
}

async fn prepare_compaction<S, C>(
    store: &S,
    cx: &S::Context,
    context: &AdmissionContext,
    outbox: &CanonicalOutboxState,
    mode: &CompactionMode<'_>,
    cap: usize,
    checkpoint: &C,
) -> Result<Option<PreparedCompaction>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> Result<(), RefusalCode> + Sync,
{
    let repository = context.repository_id;
    let forge_event_class = AsciiSlug::from_static("forge-event");
    let forge_projection_dest = AsciiSlug::from_static("forge-projection");
    let (migrated_from_v1, chunk_ordinal, pred_settled, pred_peaks, pred_chunk_root) =
        match outbox.settled_checkpoint() {
            Some(cp) => (
                false,
                cp.chunk_count()
                    .checked_add(1)
                    .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?,
                cp.settled_count(),
                cp.mmr_peaks().to_vec(),
                Some(cp.latest_chunk_root()),
            ),
            None => (true, 1, 0, Vec::new(), None),
        };

    let mut settled_entries = Vec::new();
    let mut remaining_entries = Vec::new();
    let mut extra_effects = Vec::new();
    let mut extra_receipts = Vec::new();

    for entry in outbox.entries() {
        checkpoint().map_err(unavailable)?;
        if settled_entries.len() >= cap {
            remaining_entries.push(*entry);
            continue;
        }
        let effect =
            delivery::read_effect_in(store, cx, repository, entry, &|| checkpoint().is_err())
                .await?;
        let leaf_index = pred_settled
            .checked_add(u64::try_from(settled_entries.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        match (mode, effect.state()) {
            (_, ObligationState::Acknowledged | ObligationState::TerminallyFailed) => {
                let receipt =
                    history::read_effect_receipt(store, cx, &effect, &|| checkpoint().is_err())
                        .await?
                        .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
                let receipt_root = storage::root(&receipt)?;
                let terminal_root = storage::root(&effect)?;
                let streams =
                    extract_entry_streams(store, cx, repository, entry, checkpoint).await?;
                settled_entries.push(
                    CanonicalOutboxSettledEntry::try_new(SettledOutboxEntryInput {
                        delivery_key: entry.delivery_key(),
                        effect_class: entry.effect_class(),
                        destination: entry.destination(),
                        payload_root: entry.payload_root(),
                        tx_id: entry.tx_id(),
                        predecessor_rcr_id: entry.predecessor_rcr_id(),
                        terminal_effect_state_root: terminal_root,
                        delivery_receipt_root: receipt_root,
                        disposition: receipt.disposition(),
                        mmr_leaf_index: leaf_index,
                        streams,
                    })
                    .map_err(codec_error)?,
                );
            }
            (
                CompactionMode::SettleForgeProjection { evidence, .. },
                ObligationState::Committed,
            ) if entry.effect_class() == forge_event_class
                && entry.destination() == forge_projection_dest =>
            {
                let deferred = effect
                    .transition(LifecycleEvent::Defer, None)
                    .map_err(codec_error)?;
                extra_effects.push(deferred.clone());
                let deferred_root = storage::root(&deferred)?;
                let receipt = CanonicalOutboxDeliveryReceipt::try_new(
                    repository,
                    entry.delivery_key(),
                    entry.destination(),
                    entry.payload_root(),
                    deferred_root,
                    OutboxDeliveryDisposition::Acknowledged,
                    (*evidence).to_vec(),
                )
                .map_err(codec_error)?;
                let receipt_root = storage::root(&receipt)?;
                let acknowledged = deferred
                    .transition(LifecycleEvent::Acknowledge, Some(receipt_root))
                    .map_err(codec_error)?;
                let terminal_root = storage::root(&acknowledged)?;
                extra_receipts.push(receipt);
                extra_effects.push(acknowledged);
                let streams =
                    extract_entry_streams(store, cx, repository, entry, checkpoint).await?;
                settled_entries.push(
                    CanonicalOutboxSettledEntry::try_new(SettledOutboxEntryInput {
                        delivery_key: entry.delivery_key(),
                        effect_class: entry.effect_class(),
                        destination: entry.destination(),
                        payload_root: entry.payload_root(),
                        tx_id: entry.tx_id(),
                        predecessor_rcr_id: entry.predecessor_rcr_id(),
                        terminal_effect_state_root: terminal_root,
                        delivery_receipt_root: receipt_root,
                        disposition: OutboxDeliveryDisposition::Acknowledged,
                        mmr_leaf_index: leaf_index,
                        streams,
                    })
                    .map_err(codec_error)?,
                );
            }
            _ => {
                remaining_entries.push(*entry);
            }
        }
    }

    if settled_entries.is_empty() {
        return Ok(None);
    }
    let compacted_entries = settled_entries.len();
    let chunk = CanonicalOutboxSettledChunk::try_new(
        repository,
        chunk_ordinal,
        pred_settled,
        pred_peaks,
        pred_chunk_root,
        settled_entries,
    )
    .map_err(codec_error)?;
    let cp = chunk.checkpoint().map_err(codec_error)?;
    let next_outbox =
        CanonicalOutboxState::try_new_v2(repository, remaining_entries, cp).map_err(codec_error)?;
    Ok(Some(PreparedCompaction {
        chunk,
        next_outbox,
        compacted_entries,
        migrated_from_v1,
        extra_effects,
        extra_receipts,
    }))
}

pub(super) async fn extract_entry_streams<S, C>(
    store: &S,
    cx: &S::Context,
    repository: fgit_types::RepositoryId,
    entry: &CanonicalOutboxStateEntry,
    checkpoint: &C,
) -> Result<Vec<AsciiSlug>, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> Result<(), RefusalCode> + Sync,
{
    checkpoint().map_err(unavailable)?;
    if entry.effect_class() != AsciiSlug::from_static("forge-event") {
        return Ok(Vec::new());
    }
    let batch = storage::read_events(store, cx, repository, entry.payload_root()).await?;
    let mut set = BTreeSet::new();
    for event in &batch.events {
        set.insert(storage::aggregate_label(event.aggregate)?);
        if set.len() > MAX_OUTBOX_SETTLED_ENTRY_STREAMS {
            // Fall back to empty stream filter when a single bulk batch touches
            // >64 distinct aggregates; readers scan such entries conservatively.
            return Ok(Vec::new());
        }
    }
    Ok(set.into_iter().collect())
}
