//! Authority-selected forge frontiers and their immutable body placement.
//! Legacy carry-forward roots may be bootstrapped only through verified history;
//! loss of an advanced frontier is not permission to rebuild an empty stream.

use std::collections::BTreeMap;

use fgit_authority::{AsyncAuthorityStore, ImmutableKey, ImmutableRead, PutOutcome};
use fgit_chronicle::{HistoryStep, HistoryStepRefusal, PublicationBasis, read_history_step_async};
use fgit_codec::canonical_state::{
    CanonicalForgePositionState, ForgePositionStateEntry, MAX_FORGE_POSITION_STATE_ENTRIES,
};
use fgit_codec::{CanonicalBody, DecodeLimits, decode_body, encode_body};
use fgit_forge::aggregate::{AggregateHead, AggregateId, AggregateVersion};
use fgit_forge::event::pull_request::PullRequestAction;
use fgit_forge::event::{ForgeEventBatch, ForgeEventPayload};
use fgit_types::{AsciiSlug, Digest, RefusalCode, RepositoryId};

use super::{NativeMergeIntent, unavailable};
use crate::AdmissionError;

pub(super) const EVENT_NAMESPACE: &[u8] = b"frankengit/admission/forge-event-batch/v1/";
pub(super) const POSITION_NAMESPACE: &[u8] = b"frankengit/admission/forge-position-state/v1/";
pub(super) const INVARIANT_NAMESPACE: &[u8] = b"frankengit/admission/invariant-evidence/v1/";
pub const OBJECT_CLOSURE_NAMESPACE: &[u8] = b"frankengit/admission/object-closure/v1/";
const MAX_BOOTSTRAP_BATCHES: usize = 4096;
const MAX_EVENTS: usize = 65_536;
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const EVENT_LIMITS: DecodeLimits = DecodeLimits {
    elements: MAX_EVENTS as u64,
    ..DecodeLimits::DEFAULT
};
const POSITION_LIMITS: DecodeLimits = DecodeLimits {
    elements: MAX_FORGE_POSITION_STATE_ENTRIES as u64,
    ..DecodeLimits::DEFAULT
};
const CLOSURE_LIMITS: DecodeLimits = DecodeLimits {
    elements: 1_048_576,
    frame_bytes: MAX_FRAME_BYTES as u64,
    ..DecodeLimits::DEFAULT
};

#[cfg(test)]
pub(super) mod checkpoint_test_support;

pub(super) async fn aggregate_refusal<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    positions: &CanonicalForgePositionState,
    intent: &NativeMergeIntent,
) -> Result<Option<RefusalCode>, AdmissionError> {
    let stream = aggregate_label(intent.event().aggregate)?;
    let previous = positions.entry(stream);
    let head = match previous {
        Some(entry) => AggregateHead::at(
            intent.event().aggregate,
            AggregateVersion::try_new(entry.successor_position())
                .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?,
        ),
        None => AggregateHead::empty(intent.event().aggregate),
    };
    if head.admit(intent.expected_version()).ok() != Some(intent.event().version) {
        return Ok(Some(RefusalCode::EvidenceStale));
    }
    if let Some(entry) = previous {
        let batch = read_events(
            store,
            cx,
            positions.repository_id(),
            entry.event_batch_root(),
        )
        .await?;
        let event = batch
            .events
            .iter()
            .rev()
            .find(|event| event.aggregate == intent.event().aggregate)
            .ok_or_else(|| unavailable(RefusalCode::EvidenceInvalid))?;
        if event.version.get() != entry.successor_position() {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        match &event.payload {
            ForgeEventPayload::MergeCommitted { .. }
            | ForgeEventPayload::MergeCommittedNative(_)
            | ForgeEventPayload::PullRequestClosed { .. } => {
                return Ok(Some(RefusalCode::ProtectedRefTransitionDenied));
            }
            ForgeEventPayload::PullRequestChangedNative(change) => {
                let merge = intent.merge()?;
                // The authority-selected full state owns the PR's branch
                // identities and reviewed tips. Matching live refs alone
                // cannot authorize a closed or differently bound PR stream.
                if change.action == PullRequestAction::Close
                    || change.data.source_ref != merge.source_ref
                    || change.data.target_ref != merge.target_ref
                {
                    return Ok(Some(RefusalCode::ProtectedRefTransitionDenied));
                }
                if !change.data.matches_merge(merge) {
                    return Ok(Some(RefusalCode::EvidenceStale));
                }
            }
            _ => {}
        }
        if let ForgeEventPayload::PullRequestChangedNative(change) = &event.payload {
            if change.action == fgit_forge::event::pull_request::PullRequestAction::Close {
                return Ok(Some(RefusalCode::ProtectedRefTransitionDenied));
            }
            // A PR number cannot authorize a different branch pair or newer
            // tips. Refresh the compared coordinates through an explicit update.
            if !change.data.matches_merge(intent.merge()?) {
                return Ok(Some(RefusalCode::EvidenceStale));
            }
        }
    }
    Ok(None)
}

/// Resolve the authenticated [`RootLayoutVersion`] governing `basis`'s
/// `forge_position_root` from `basis.body().configuration_root`.
///
/// When the authority store holds the configuration body selected by `basis`,
/// its exact authenticated layout is returned without crossing layout domains.
/// When no configuration body is present (synthetic unit-test heads), only the
/// legacy whole-body layout is assumed.
pub async fn resolve_forge_position_layout<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
) -> Result<fgit_types::layout::RootLayoutVersion, AdmissionError> {
    let config_root = &basis.body().configuration_root;
    match fgit_authority::root_layout_for_verification_async(store, cx, config_root).await {
        Ok(layout) => Ok(layout),
        Err(fgit_authority::OutcomeFailure::Seal(err)) => match *err {
            fgit_authority::SealFailure::Store(store_err) => {
                Err(AdmissionError::Authority(store_err))
            }
            _ => Err(unavailable(RefusalCode::EvidenceInvalid)),
        },
        Err(_) => Err(unavailable(RefusalCode::EvidenceInvalid)),
    }
}

/// Load the exact selected frontier. A legacy root that was carried unchanged
/// since genesis can be bootstrapped from the complete authenticated event
/// history; this is not allowed after any forge-root advancement or under
/// `AuthorityBoundForgePositionMerkleV2`. The returned bootstrap state is
/// derived until a native merge actually publishes its root. Caller
/// authorization must precede disclosure of this repository-level view.
pub async fn load_forge_positions<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
) -> Result<CanonicalForgePositionState, AdmissionError> {
    load_forge_positions_in(store, cx, basis, &|| false).await
}

/// Load the exact selected frontier, honoring cancellation between the
/// authenticated configuration lookup, the selected frontier map read, and
/// any legacy history bootstrap reads.
pub async fn load_forge_positions_in<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    cancelled: &C,
) -> Result<CanonicalForgePositionState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    Box::pin(async move {
        if cancelled() {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        let root_layout = resolve_forge_position_layout(store, cx, basis).await?;
        if cancelled() {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        load_forge_positions_for_layout_in(store, cx, basis, root_layout, cancelled).await
    })
    .await
}

/// Load the exact selected forge-position frontier under an explicitly
/// authenticated [`RootLayoutVersion`], honoring cancellation at every
/// storage read boundary.
pub async fn load_forge_positions_for_layout_in<S, C>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    root_layout: fgit_types::layout::RootLayoutVersion,
    cancelled: &C,
) -> Result<CanonicalForgePositionState, AdmissionError>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    if cancelled() {
        return Err(unavailable(RefusalCode::CancellationInProgress));
    }
    let repository = basis.body().repository_id;
    let selected_root = basis.body().forge_position_root;
    if let Some(frame) =
        read_frame(store, cx, repository, POSITION_NAMESPACE, selected_root).await?
    {
        if cancelled() {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        let state = decode_body::<CanonicalForgePositionState>(&frame, POSITION_LIMITS)
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
        if state.repository_id() != repository
            || crate::forge_position_root(root_layout, &state).map_err(unavailable)?
                != selected_root
        {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        return Ok(state);
    }
    if cancelled() {
        return Err(unavailable(RefusalCode::CancellationInProgress));
    }
    if root_layout.commits_authority_forge_position_merkle() {
        return Err(unavailable(RefusalCode::EvidenceMissing));
    }
    let mut successor = basis.body().clone();
    let mut roots = Vec::new();
    let mut walked = 0;
    loop {
        if cancelled() {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        let (predecessor, batch) = match read_history_step_async(
            store,
            cx,
            &successor,
            &mut walked,
            MAX_BOOTSTRAP_BATCHES,
            cancelled,
        )
        .await
        .map_err(history_step_refusal)?
        {
            HistoryStep::Genesis => break,
            HistoryStep::Checkpoint { predecessor, .. } => {
                // A verified checkpoint carries the exact same roots and
                // contributes no events. It still consumes one history step.
                successor = predecessor.body().clone();
                continue;
            }
            HistoryStep::Decision { predecessor, batch } => (predecessor, batch),
        };
        if predecessor.body().forge_position_root != selected_root
            || successor.forge_position_root != selected_root
        {
            return Err(unavailable(RefusalCode::EvidenceMissing));
        }
        for record in batch.committed_rcrs.iter().rev() {
            if record.resulting_forge_position_root != selected_root {
                return Err(unavailable(RefusalCode::EvidenceMissing));
            }
            if roots.len() >= MAX_EVENTS {
                return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
            }
            roots.push(record.forge_event_batch_root);
        }
        successor = predecessor.body().clone();
    }
    if selected_root != legacy_genesis_root(repository, b"forge-position")
        || successor.predecessor_head_id.is_some()
        || successor.latest_committed_rcr_id.is_some()
        || successor.latest_decision_sequence.is_some()
        || successor.repository_id != repository
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    let mut state = CanonicalForgePositionState::try_new(repository, Vec::new())
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    let mut events_seen = 0_usize;
    let mut verified_empty_root: Option<Digest> = None;
    for event_root in roots.into_iter().rev() {
        if cancelled() {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        // Content-addressed empty event batches recur on every ref-only RCR in
        // a legacy genesis history. Verify the immutable body once per call;
        // identical later roots add zero events and cannot alter `state`.
        if verified_empty_root == Some(event_root) {
            continue;
        }
        let events = read_events(store, cx, repository, event_root).await?;
        if cancelled() {
            return Err(unavailable(RefusalCode::CancellationInProgress));
        }
        if events.events.is_empty() {
            verified_empty_root = Some(event_root);
            continue;
        }
        events_seen = events_seen
            .checked_add(events.events.len())
            .filter(|count| *count <= MAX_EVENTS)
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        state = advance_positions(&state, &events, event_root)?;
    }
    Ok(state)
}

/// Preserve native store refusals while keeping history structure, resource,
/// and cancellation failures in the admission reader's existing vocabulary.
pub(super) fn history_step_refusal(error: HistoryStepRefusal) -> AdmissionError {
    match error {
        HistoryStepRefusal::Cancelled => unavailable(RefusalCode::CancellationInProgress),
        HistoryStepRefusal::BoundExceeded { .. } => {
            unavailable(RefusalCode::ResourceBudgetExceeded)
        }
        HistoryStepRefusal::Authority(error) => AdmissionError::Authority(error),
        HistoryStepRefusal::Body(error) => AdmissionError::Outcome(error),
        HistoryStepRefusal::CapsuleAbsent(_) => unavailable(RefusalCode::EvidenceMissing),
        HistoryStepRefusal::UnboundHead
        | HistoryStepRefusal::Checkpoint(_)
        | HistoryStepRefusal::Decision(_) => unavailable(RefusalCode::EvidenceInvalid),
    }
}

pub(super) fn advance_positions(
    previous: &CanonicalForgePositionState,
    batch: &ForgeEventBatch,
    event_root: Digest,
) -> Result<CanonicalForgePositionState, AdmissionError> {
    let mut entries: BTreeMap<_, _> = previous
        .entries()
        .iter()
        .map(|entry| (entry.stream(), *entry))
        .collect();
    let mut ranges = BTreeMap::<AsciiSlug, (u64, u32)>::new();
    let mut streams = entries.len();
    for event in &batch.events {
        let stream = aggregate_label(event.aggregate)?;
        if !entries.contains_key(&stream) && !ranges.contains_key(&stream) {
            if streams >= MAX_FORGE_POSITION_STATE_ENTRIES {
                return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
            }
            streams += 1;
        }
        let initial = entries
            .get(&stream)
            .map_or(0, ForgePositionStateEntry::successor_position);
        let range = ranges.entry(stream).or_insert((initial, 0));
        let next_count = range
            .1
            .checked_add(1)
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        let expected = range
            .0
            .checked_add(u64::from(next_count))
            .ok_or_else(|| unavailable(RefusalCode::ResourceBudgetExceeded))?;
        if event.version.get() != expected {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        range.1 = next_count;
    }
    for (stream, (before, count)) in ranges {
        entries.insert(
            stream,
            ForgePositionStateEntry::try_new(stream, before, count, event_root)
                .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?,
        );
    }
    CanonicalForgePositionState::try_new(previous.repository_id(), entries.into_values().collect())
        .map_err(|_| unavailable(RefusalCode::ResourceBudgetExceeded))
}

pub(super) fn aggregate_label(aggregate: AggregateId) -> Result<AsciiSlug, AdmissionError> {
    AsciiSlug::try_new("forge_stream", aggregate.to_string().as_bytes())
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))
}

pub(super) async fn read_events<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    event_root: Digest,
) -> Result<ForgeEventBatch, AdmissionError> {
    Ok(read_events_with_size(store, cx, repository, event_root)
        .await?
        .0)
}

/// The verified batch and exact frame length, for readers with a cumulative
/// byte budget in addition to the shared per-frame bound.
pub(super) async fn read_events_with_size<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    event_root: Digest,
) -> Result<(ForgeEventBatch, usize), AdmissionError> {
    let frame = read_frame(store, cx, repository, EVENT_NAMESPACE, event_root)
        .await?
        .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
    if let Ok(batch) = decode_body::<ForgeEventBatch>(&frame, EVENT_LIMITS) {
        if root(&batch)? != event_root {
            return Err(unavailable(RefusalCode::EvidenceInvalid));
        }
        return Ok((batch, frame.len()));
    }
    // Ref-only commits use a different, empty evidence schema. It must decode,
    // verify its exact commitment, AND be empty. Corruption is not emptiness.
    let empty = decode_body::<crate::evidence::ForgeEventBatch>(&frame, EVENT_LIMITS)
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    if root(&empty)? != event_root
        || !empty
            .is_empty()
            .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?
    {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok((ForgeEventBatch { events: Vec::new() }, frame.len()))
}

pub(super) fn body_key(
    namespace: &[u8],
    repository: RepositoryId,
    digest: Digest,
) -> Result<ImmutableKey, AdmissionError> {
    let mut key = Vec::with_capacity(namespace.len() + 18 + digest.bytes().len());
    key.extend_from_slice(namespace);
    key.extend_from_slice(repository.as_bytes());
    key.extend_from_slice(&digest.algorithm().code_point().to_be_bytes());
    key.extend_from_slice(digest.bytes().as_bytes());
    ImmutableKey::new(key).map_err(|_| unavailable(RefusalCode::EvidenceInvalid))
}

#[cfg(test)]
pub(super) fn configuration_key(root: Digest) -> ImmutableKey {
    fgit_authority::body_key_for_id(&fgit_types::InternalObjectId::new(
        root.algorithm(),
        fgit_crypto::IdentityDomain::RepositoryConfiguration.domain_tag(),
        fgit_types::CANONICAL_CODEC_VERSION,
        *root.bytes(),
    ))
    .unwrap()
}

pub(super) async fn read_frame<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    namespace: &[u8],
    digest: Digest,
) -> Result<Option<Vec<u8>>, AdmissionError> {
    match store
        .read_immutable(cx, &body_key(namespace, repository, digest)?)
        .await?
    {
        ImmutableRead::Absent => Ok(None),
        ImmutableRead::Present(frame) => {
            if frame.len() > MAX_FRAME_BYTES {
                return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
            }
            Ok(Some(frame))
        }
    }
}

pub(super) async fn stage_body<S: AsyncAuthorityStore + ?Sized, B: CanonicalBody + Sync>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    namespace: &[u8],
    body: &B,
) -> Result<Digest, AdmissionError> {
    let digest = root(body)?;
    stage_body_at(store, cx, repository, namespace, digest, body).await?;
    Ok(digest)
}

pub(super) async fn stage_body_at<S: AsyncAuthorityStore + ?Sized, B: CanonicalBody + Sync>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    namespace: &[u8],
    digest: Digest,
    body: &B,
) -> Result<(), AdmissionError> {
    let frame = encode_body(body).map_err(|_| unavailable(RefusalCode::CanonicalFramingInvalid))?;
    if frame.len() > MAX_FRAME_BYTES {
        return Err(unavailable(RefusalCode::ResourceBudgetExceeded));
    }
    match store
        .put_if_absent(cx, &body_key(namespace, repository, digest)?, &frame)
        .await?
    {
        PutOutcome::Created | PutOutcome::IdenticalRetry => Ok(()),
        PutOutcome::Conflict => Err(unavailable(RefusalCode::EvidenceInvalid)),
    }
}

pub(super) async fn stage_forge_positions_for_layout<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    repository: RepositoryId,
    root_layout: fgit_types::layout::RootLayoutVersion,
    state: &CanonicalForgePositionState,
) -> Result<Digest, AdmissionError> {
    let digest = crate::forge_position_root(root_layout, state).map_err(unavailable)?;
    stage_body_at(store, cx, repository, POSITION_NAMESPACE, digest, state).await?;
    Ok(digest)
}

pub(super) fn root<B: CanonicalBody>(body: &B) -> Result<Digest, AdmissionError> {
    crate::evidence::evidence_root(body).map_err(unavailable)
}

/// Resolves the cumulative `PermittedObjectClosure` and its committed root
/// carried forward by `basis` under `root_layout`.
///
/// Under earlier layouts (`0, 1, 2, 4, 5`), returns the empty closure and its
/// whole-body digest without extra history reads. Under
/// `AuthorityBoundObjectClosureMerkleV2` (`6`), returns the empty Merkle
/// commitment at genesis (`latest_committed_rcr_id == None`) or verifies and
/// reads the latest committed RCR's cumulative closure frame.
pub async fn read_carried_object_closure<S: AsyncAuthorityStore + ?Sized>(
    store: &S,
    cx: &S::Context,
    basis: &PublicationBasis,
    root_layout: fgit_types::layout::RootLayoutVersion,
    is_cancelled: &(impl Fn() -> bool + Sync),
) -> Result<(crate::PermittedObjectClosure, Digest), AdmissionError> {
    if !root_layout.commits_authority_object_closure_merkle() {
        let empty = crate::PermittedObjectClosure::default();
        let digest = crate::permitted_object_closure_root(&empty).map_err(unavailable)?;
        return Ok((empty, digest));
    }
    let Some(latest_rcr_id) = basis.body().latest_committed_rcr_id else {
        let empty = crate::PermittedObjectClosure::default();
        let digest = crate::object_closure_root(root_layout, &empty).map_err(unavailable)?;
        return Ok((empty, digest));
    };
    let mut successor = basis.body().clone();
    let mut walked = 0;
    let selected_closure_root = loop {
        match read_history_step_async(
            store,
            cx,
            &successor,
            &mut walked,
            MAX_BOOTSTRAP_BATCHES,
            is_cancelled,
        )
        .await
        .map_err(history_step_refusal)?
        {
            HistoryStep::Genesis => return Err(unavailable(RefusalCode::EvidenceInvalid)),
            HistoryStep::Checkpoint { predecessor, .. } => {
                successor = predecessor.body().clone();
            }
            HistoryStep::Decision { predecessor, batch } => {
                if let Some(record) = batch.committed_rcrs.last() {
                    let record_id = fgit_chronicle::repository_commit_identity(
                        &fgit_codec::CryptoBodyIdentity,
                        record,
                    )
                    .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
                    if record_id != latest_rcr_id {
                        return Err(unavailable(RefusalCode::EvidenceInvalid));
                    }
                    break record.object_closure_root;
                }
                successor = predecessor.body().clone();
            }
        }
    };
    let frame = read_frame(
        store,
        cx,
        basis.body().repository_id,
        OBJECT_CLOSURE_NAMESPACE,
        selected_closure_root,
    )
    .await?
    .ok_or_else(|| unavailable(RefusalCode::EvidenceMissing))?;
    let closure = decode_body::<crate::PermittedObjectClosure>(&frame, CLOSURE_LIMITS)
        .map_err(|_| unavailable(RefusalCode::EvidenceInvalid))?;
    let recomputed = crate::object_closure_root(root_layout, &closure).map_err(unavailable)?;
    if recomputed != selected_closure_root {
        return Err(unavailable(RefusalCode::EvidenceInvalid));
    }
    Ok((closure, selected_closure_root))
}

/// The historical empty-node sentinel, preserved byte-for-byte for old heads.
#[must_use]
pub fn legacy_genesis_root(repository_id: RepositoryId, label: &[u8]) -> Digest {
    let mut bytes = Vec::with_capacity(label.len() + repository_id.as_bytes().len());
    bytes.extend_from_slice(label);
    bytes.extend_from_slice(repository_id.as_bytes());
    let commitment = fgit_crypto::git_payload_commitment(
        fgit_crypto::GitObjectKind::Blob,
        &bytes,
        fgit_types::CANONICAL_CODEC_VERSION,
    );
    Digest::new(
        fgit_crypto::IdentityDomain::GitPayloadCommitment
            .algorithm()
            .id(),
        *commitment.digest(),
    )
}
