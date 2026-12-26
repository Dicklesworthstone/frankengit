//! A receive's verified objects, staged and synced but placed only when
//! admission prepares a commit (frankengit-tz5z).
//!
//! A refused push used to leave its whole pack in the object store: the
//! quarantine validator linked every verified object before admission
//! decided, and nothing reclaims an unreferenced object
//! (frankengit-root-doctrine-x2mv.4.10). A receive now owns one
//! [`ReceiveStaging`]. Validation, and a pre-stage while the receive waits for
//! the writer, writes and syncs each verified object into `staging/` through
//! synced batches, which hold only paths and reservations. Admission
//! publishes them (links the names, syncs their directories) once, when it
//! stages the receive's first commit and before any head CAS, so a committed
//! head never names an object that is not durable. A receive rejected before
//! commit preparation drops its holder and abandons every batch: the staged files
//! are removed and nothing reaches the object store. Every refusal pays the
//! same staging and skips only the link, so a hidden-ref refusal and a
//! stale-info refusal stay indistinguishable in latency as well as in bytes.
//!
//! Every raw receive entry (git://, SSH, smart HTTP, the loopback and native
//! session APIs), durable local directory imports, bundle import/fetch and
//! reviewed workspace, rebase, merge and squash paths own one. Candidate validators can read
//! verified private custody without linking objects. Directory imports preserve
//! their overlapped batch syncing and transfer payload-free custody here before
//! ordinary admission. Native merge admission releases custody only after its
//! complete policy, review and record-linkage preparation succeeds.
//! Residue that remains: a commit planned, published
//! and then lost at the head CAS to another process, whose replan refuses,
//! leaves its objects linked and unreferenced, as every refusal did before;
//! in a non-atomic session the first commit publishes the objects of its
//! refused siblings too. A failure or cancellation after placement starts can
//! also leave linked objects. Authenticated reclamation remains separate.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use fgit_object_fabric::fabric::{
    PlacementAdmission, StorageOperation, StoreRefusal, VerifiedObject,
};
use fgit_object_fabric::local::{LocalFilesystemFabric, SyncedBatch, SyncedBlob, SyncedSegment};
use fgit_pack::{CanonicalObjectSource, CanonicalPackObject, PackWriteError};
use fgit_resource::{Grade, LeakDisposition, ObligationLedger, RegionId, ResourceVector};
use fgit_types::{GitOid, RefusalCode};

use crate::received_pack::PendingReceivedPack;
use crate::{NodeRefusal, OneNode, VerifiedFabricPackSource};

/// Bulk import and receive use the same lower bound to avoid tiny segments.
pub const SEGMENT_BATCH_MIN_OBJECTS: usize = 64;

/// One receive's staged, synced and unpublished verified objects.
#[derive(Default)]
pub struct ReceiveStaging {
    state: Mutex<State>,
    /// Set by [`Self::rereading`]: the largest payload a batch may hold.
    reread_within: Option<u64>,
}

#[derive(Default)]
struct State {
    batches: Vec<(ObligationLedger, SyncedBatch)>,
    segments: Vec<(ObligationLedger, SyncedSegment)>,
    blobs: Vec<(ObligationLedger, SyncedBlob)>,
    // Exact owned identity -> batch index: private graph reads never scan all batches.
    staged: BTreeMap<GitOid, Custody>,
    /// Prepared representation custody is ineligible for serving until every
    /// staged object passes publication's final identity-collision recheck.
    received_packs: Vec<PendingReceivedPack>,
    /// What a paused publication still has to link. The three lists above are
    /// empty from its first step on, so no read or late stage can use them.
    unpublished: Option<Unpublished>,
    published: bool,
    /// A failed publication may have linked some batches and abandoned the
    /// rest, so no later caller may treat this receive's objects as placed.
    failed: Option<Failure>,
}

impl State {
    /// Publication has started or failed: nothing may join this receive.
    const fn is_sealed(&self) -> bool {
        self.published || self.unpublished.is_some() || self.failed.is_some()
    }
}

/// The staged objects a publication has not linked yet, in link order.
struct Unpublished {
    batches: std::vec::IntoIter<(ObligationLedger, SyncedBatch)>,
    segments: std::vec::IntoIter<(ObligationLedger, SyncedSegment)>,
    blobs: std::vec::IntoIter<(ObligationLedger, SyncedBlob)>,
}

impl Unpublished {
    fn abandon(self) {
        self.batches.for_each(settle_abandoned);
        self.segments.for_each(settle_abandoned_segment);
        self.blobs.for_each(settle_abandoned_blob);
    }
}

#[derive(Clone, Copy)]
enum Custody {
    Batch(usize),
    Segment(usize),
    Blob(usize),
}

#[derive(Clone)]
enum Failure {
    Store(StoreRefusal),
    Containment,
}

impl Failure {
    fn refusal(&self) -> NodeRefusal {
        match self {
            Self::Store(refusal) => NodeRefusal::Fabric(Box::new(refusal.clone())),
            Self::Containment => NodeRefusal::ResourceContainment,
        }
    }
}

impl std::fmt::Debug for ReceiveStaging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.lock();
        f.debug_struct("ReceiveStaging")
            .field("batches", &state.batches.len())
            .field("segments", &state.segments.len())
            .field("streamed_blobs", &state.blobs.len())
            .field("staged", &state.staged.len())
            .field("received_packs_pending", &state.received_packs.len())
            .field("paused", &state.unpublished.is_some())
            .field("published", &state.published)
            .field("failed", &state.failed.is_some())
            .finish()
    }
}

impl ReceiveStaging {
    /// An owner that reads every synced batch and segment back, and checks it
    /// against its original commitments, before it links it. Streamed blobs
    /// always get this check; a file-backed import groups its small blobs and
    /// must not lose it for them (frankengit-uin3l).
    pub(crate) fn rereading(maximum_payload_bytes: u64) -> Self {
        Self {
            state: Mutex::default(),
            reread_within: Some(maximum_payload_bytes),
        }
    }

    fn reread(
        &self,
        fabric: &LocalFilesystemFabric,
        batch: &SyncedBatch,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StoreRefusal> {
        let Some(maximum) = self.reread_within else {
            return Ok(());
        };
        for identity in batch.identities() {
            if !live() {
                return Err(StoreRefusal::RuntimeCheckpointRejected);
            }
            batch.read_object_bounded(fabric, *identity, maximum)?;
        }
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| {
            let mut state = poisoned.into_inner();
            // Publication may have drained every batch before an unwind
            // abandoned the remaining custody. An empty list is not evidence
            // that those objects became durable. Contain this owner permanently.
            state.failed = Some(Failure::Containment);
            state.received_packs.clear();
            state
        })
    }

    /// Whether this receive has already staged `id` (a waiting pre-stage did).
    pub(crate) fn contains(&self, id: GitOid) -> bool {
        self.lock().staged.contains_key(&id)
    }

    /// Exact physical bytes on disk of all newly staged batches, segments, and
    /// streamed blobs currently held unpublished by this receive
    /// (`frankengit-epic-zy8q.38`).
    pub(crate) fn staged_physical_bytes(&self) -> u64 {
        let state = self.lock();
        let mut total = 0_u64;
        for (_, batch) in &state.batches {
            total = total.saturating_add(batch.staged_physical_bytes());
        }
        for (_, segment) in &state.segments {
            total = total.saturating_add(segment.staged_physical_bytes());
        }
        for (_, blob) in &state.blobs {
            total = total.saturating_add(blob.staged_physical_bytes());
        }
        total
    }

    /// Read only custody owned by this request. Missing/corrupt owned data is
    /// an error, never permission to try an unrelated permanent representation.
    /// Holding the mutex prevents publication/drop from consuming a stage file
    /// while its bounded read and original-commitment verification are in flight.
    pub(crate) fn read_object_bounded(
        &self,
        fabric: &LocalFilesystemFabric,
        identity: GitOid,
        maximum_payload_bytes: u64,
    ) -> Result<Option<VerifiedObject>, NodeRefusal> {
        let state = self.lock();
        if let Some(failure) = &state.failed {
            return Err(failure.refusal());
        }
        let Some(custody) = state.staged.get(&identity) else {
            return Ok(None);
        };
        if state.published {
            // A head-CAS retry may revalidate after this holder linked all its
            // objects. Its private files are gone; ordinary immutable reads
            // still verify the exact identity, namespace and payload bounds.
            return fabric
                .read_whole_bounded(identity, maximum_payload_bytes)
                .map(|read| Some(read.object))
                .map_err(NodeRefusal::from);
        }
        let object = match *custody {
            Custody::Batch(index) => state
                .batches
                .get(index)
                .ok_or(NodeRefusal::ResourceContainment)?
                .1
                .read_object_bounded(fabric, identity, maximum_payload_bytes),
            Custody::Segment(index) => state
                .segments
                .get(index)
                .ok_or(NodeRefusal::ResourceContainment)?
                .1
                .read_object_bounded(fabric, identity, maximum_payload_bytes),
            Custody::Blob(index) => state
                .blobs
                .get(index)
                .ok_or(NodeRefusal::ResourceContainment)?
                .1
                .read_object_bounded(fabric, identity, maximum_payload_bytes),
        };
        object
            .map_err(NodeRefusal::from)?
            .map(Some)
            .ok_or(NodeRefusal::ResourceContainment)
    }

    /// Keep a verified representation under the same publication responsibility
    /// as its objects. An imported closure may span several independently
    /// verified packs. Speculative validation may offer one representation
    /// twice; retain it once without duplicating cache reservations.
    pub(crate) fn retain_received_pack(
        &self,
        pending: PendingReceivedPack,
    ) -> Result<(), RefusalCode> {
        let mut state = self.lock();
        if state.unpublished.is_some() || state.failed.is_some() {
            return Err(RefusalCode::InternalInvariantBreach);
        }
        if state.published {
            // An earlier check of this push placed its objects and settled its
            // representations before another process took the head
            // (frankengit-2i710). Nothing is left to keep.
            return Ok(());
        }
        if !state
            .received_packs
            .iter()
            .any(|held| held.same_representation(&pending))
            && state.received_packs.try_reserve(1).is_ok()
        {
            // The cache's original reservations already bound their combined
            // bytes and representation count. Allocation failure is a miss.
            state.received_packs.push(pending);
        }
        Ok(())
    }

    /// Stages and syncs identity-sorted `objects` (at most one synced batch)
    /// for this receive without linking them.
    pub(crate) fn stage(
        &self,
        node: &OneNode,
        objects: &[VerifiedObject],
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), NodeRefusal> {
        if objects.is_empty() {
            return Ok(());
        }
        let staged = node.stage_synced_git_objects(objects, live)?;
        self.retain_synced(staged)
    }

    /// Retains an already-synced private batch and its reservation owner.
    /// Import can overlap the next batch's preparation with this batch's
    /// syncing, then transfer only paths and reservations into admission.
    pub(crate) fn retain_synced(
        &self,
        staged: (ObligationLedger, SyncedBatch),
    ) -> Result<(), NodeRefusal> {
        let mut state = self.lock();
        if state.is_sealed() {
            // Validation finishes before admission publishes, so this is
            // unreachable; refuse rather than leave objects unpublished.
            drop(state);
            settle_abandoned(staged);
            return Err(NodeRefusal::ResourceContainment);
        }
        let index = state.batches.len();
        for identity in staged.1.identities() {
            state
                .staged
                .entry(*identity)
                .or_insert(Custody::Batch(index));
        }
        state.batches.push(staged);
        Ok(())
    }

    /// Keep the segment private under the same retry, resource and publication
    /// owner as a loose batch. An error never retries through loose placement.
    pub(crate) fn stage_segment(
        &self,
        node: &OneNode,
        objects: &[VerifiedObject],
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), NodeRefusal> {
        let staged = stage_verified(objects, live, |admission, live| {
            node.fabric
                .stage_synced_segment_if_absent(objects, admission, live)
        })?;
        self.retain_synced_segment(staged)
    }

    /// Retains one already-synced private batch segment (up to `4,096`
    /// objects synced in a single `.seg` file) and its reservation owner
    /// (`frankengit-pc9g`).
    fn retain_synced_segment(
        &self,
        staged: (ObligationLedger, SyncedSegment),
    ) -> Result<(), NodeRefusal> {
        let mut state = self.lock();
        if state.is_sealed() {
            drop(state);
            settle_abandoned_segment(staged);
            return Err(NodeRefusal::ResourceContainment);
        }
        let index = state.segments.len();
        for identity in staged.1.identities() {
            state
                .staged
                .entry(*identity)
                .or_insert(Custody::Segment(index));
        }
        state.segments.push(staged);
        Ok(())
    }

    /// Retain a fully authenticated, synced streamed blob without linking its
    /// permanent name. The owner keeps the original commitments for publication.
    pub(crate) fn retain_synced_blob(
        &self,
        staged: (ObligationLedger, SyncedBlob),
    ) -> Result<(), NodeRefusal> {
        let mut state = self.lock();
        if state.is_sealed() {
            drop(state);
            settle_abandoned_blob(staged);
            return Err(NodeRefusal::ResourceContainment);
        }
        let index = state.blobs.len();
        state
            .staged
            .entry(staged.1.identity())
            .or_insert(Custody::Blob(index));
        state.blobs.push(staged);
        Ok(())
    }

    /// Publishes every staged object, once: links each name and syncs each
    /// object directory. Later calls succeed without work. After a failure
    /// every call fails, because some batches may be linked and others gone.
    pub(crate) fn publish(
        &self,
        fabric: &LocalFilesystemFabric,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), NodeRefusal> {
        while !self.publish_until(fabric, live, &mut || false)? {}
        Ok(())
    }

    /// [`Self::publish`] in steps: after each linked batch, segment or blob and
    /// before each optional pack record it asks `pause`, and gives control back
    /// with `false` when that says so. The next call goes on where this one
    /// ended. A paused publication refuses every read and every new object; one
    /// that is never resumed abandons the rest, like any other interruption
    /// after placement began (frankengit-uin3l).
    pub(crate) fn publish_until(
        &self,
        fabric: &LocalFilesystemFabric,
        live: &mut impl FnMut() -> bool,
        pause: &mut impl FnMut() -> bool,
    ) -> Result<bool, NodeRefusal> {
        let mut state = self.lock();
        if let Some(failure) = &state.failed {
            return Err(failure.refusal());
        }
        if !state.published {
            // Owned here, not in the state: an unwind abandons all of it, and
            // the poisoned lock then contains this receive.
            let mut rest = state.unpublished.take().unwrap_or_else(|| Unpublished {
                batches: std::mem::take(&mut state.batches).into_iter(),
                segments: std::mem::take(&mut state.segments).into_iter(),
                blobs: std::mem::take(&mut state.blobs).into_iter(),
            });
            while let Some((ledger, outcome)) = self.link_next(&mut rest, fabric, live) {
                let failure = if ledger.close().is_quiescent() {
                    outcome.err().map(Failure::Store)
                } else {
                    Some(Failure::Containment)
                };
                if let Some(failure) = failure {
                    rest.abandon();
                    let refusal = failure.refusal();
                    state.failed = Some(failure);
                    state.received_packs.clear();
                    return Err(refusal);
                }
                if pause() {
                    state.unpublished = Some(rest);
                    return Ok(false);
                }
            }
            state.published = true;
        }
        let mut packs = std::mem::take(&mut state.received_packs).into_iter();
        while let Some(pending) = packs.next() {
            // Only now has every raw entry passed final immutable placement's
            // collision check. The optional disk record grants no authority.
            pending.commit_with_deadline(live).map_err(|_| {
                NodeRefusal::Fabric(Box::new(StoreRefusal::RuntimeCheckpointRejected))
            })?;
            if packs.len() > 0 && pause() {
                state.received_packs = packs.collect();
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Link the next staged item, batches first, then segments, then blobs.
    fn link_next(
        &self,
        rest: &mut Unpublished,
        fabric: &LocalFilesystemFabric,
        live: &mut impl FnMut() -> bool,
    ) -> Option<(ObligationLedger, Result<(), StoreRefusal>)> {
        if let Some((ledger, batch)) = rest.batches.next() {
            let outcome = match self.reread(fabric, &batch, live) {
                Ok(()) => fabric.publish_synced_batch(batch, live),
                Err(refusal) => {
                    let _abandoned = batch.abandon();
                    Err(refusal)
                }
            };
            return Some((ledger, outcome.map(drop)));
        }
        if let Some((ledger, segment)) = rest.segments.next() {
            let reread = if self.reread_within.is_some() {
                segment.reread(fabric)
            } else {
                Ok(())
            };
            let outcome = match reread {
                Ok(()) => fabric.publish_synced_segment(segment, live),
                Err(refusal) => {
                    let _abandoned = segment.abandon();
                    Err(refusal)
                }
            };
            return Some((ledger, outcome.map(drop)));
        }
        let (ledger, blob) = rest.blobs.next()?;
        Some((ledger, fabric.publish_synced_blob(blob, live).map(drop)))
    }
}

impl Drop for ReceiveStaging {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        for staged in state.batches.drain(..) {
            settle_abandoned(staged);
        }
        for staged in state.segments.drain(..) {
            settle_abandoned_segment(staged);
        }
        for staged in state.blobs.drain(..) {
            settle_abandoned_blob(staged);
        }
        if let Some(rest) = state.unpublished.take() {
            rest.abandon();
        }
    }
}

/// Abandons one batch: removes its staged files and settles its reservations.
fn settle_abandoned((ledger, batch): (ObligationLedger, SyncedBatch)) {
    let _abandoned = batch.abandon();
    let _closed = ledger.close();
}

fn settle_abandoned_segment((ledger, segment): (ObligationLedger, SyncedSegment)) {
    let _abandoned = segment.abandon();
    let _closed = ledger.close();
}

fn settle_abandoned_blob((ledger, blob): (ObligationLedger, SyncedBlob)) {
    let _abandoned = blob.abandon();
    let _closed = ledger.close();
}

const STAGING_CUSTODY_INITIAL_BACKOFF: Duration = Duration::from_millis(1);
const STAGING_CUSTODY_MAX_BACKOFF: Duration = Duration::from_millis(25);
const STAGING_CUSTODY_MAX_WAIT: Duration = Duration::from_secs(5);

pub const fn is_staging_custody_busy(error: &StoreRefusal) -> bool {
    matches!(
        error,
        StoreRefusal::StorageIo {
            operation: StorageOperation::WriteStage,
            kind: std::io::ErrorKind::WouldBlock,
        }
    )
}

/// Retries a staging attempt while GC's bounded abandoned-staging sweep holds
/// the exclusive `staging-owner-v1.lock` custody anchor (`frankengit-i4ot`).
///
/// Only `StorageIo { WriteStage, WouldBlock }` is retried (which occurs before
/// any stage file is created or any stream byte is read). Non-busy I/O, unsafe
/// path, quota, and containment errors fail closed immediately. Waiting stops
/// promptly on caller cancellation/deadline expiry (`!live()` ->
/// `RuntimeCheckpointRejected`) or at the bounded `STAGING_CUSTODY_MAX_WAIT`
/// ceiling (returning the original `WouldBlock` refusal).
pub fn retry_while_staging_busy<T, F>(
    live: &mut F,
    attempt: impl FnMut(&mut F) -> Result<T, NodeRefusal>,
) -> Result<T, NodeRefusal>
where
    F: FnMut() -> bool,
{
    retry_while_staging_busy_within(live, STAGING_CUSTODY_MAX_WAIT, attempt)
}

pub fn retry_while_staging_busy_within<T, F>(
    live: &mut F,
    max_wait: Duration,
    mut attempt: impl FnMut(&mut F) -> Result<T, NodeRefusal>,
) -> Result<T, NodeRefusal>
where
    F: FnMut() -> bool,
{
    let started = Instant::now();
    let mut backoff = STAGING_CUSTODY_INITIAL_BACKOFF;
    loop {
        match attempt(live) {
            Ok(value) => return Ok(value),
            Err(NodeRefusal::Fabric(error)) if is_staging_custody_busy(&error) => {
                if !live() {
                    return Err(NodeRefusal::from(StoreRefusal::RuntimeCheckpointRejected));
                }
                let Some(remaining) = max_wait.checked_sub(started.elapsed()) else {
                    return Err(NodeRefusal::Fabric(error));
                };
                if remaining.is_zero() {
                    return Err(NodeRefusal::Fabric(error));
                }
                std::thread::sleep(backoff.min(remaining));
                if !live() {
                    return Err(NodeRefusal::from(StoreRefusal::RuntimeCheckpointRejected));
                }
                backoff = backoff.saturating_mul(2).min(STAGING_CUSTODY_MAX_BACKOFF);
            }
            Err(other) => return Err(other),
        }
    }
}

impl OneNode {
    /// Retain a streamed blob and its reservation in synced private custody.
    /// Requires a [`fgit_crypto::ScreenedGitOid`] so no streamed blob import
    /// path can bypass SHA-1 collision screening. The ordinary admission
    /// projection owns the later publication decision.
    pub(crate) fn stage_synced_git_blob(
        &self,
        identity: fgit_crypto::ScreenedGitOid,
        length: u64,
        commitment: [u8; 32],
        maximum_payload_bytes: u64,
        reader: &mut dyn std::io::Read,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(ObligationLedger, SyncedBlob), NodeRefusal> {
        let identity = identity.into_oid();
        if identity.algorithm() != self.object_format {
            return Err(NodeRefusal::ObjectFormatMismatch {
                stored: self.object_format,
                supplied: identity.algorithm(),
            });
        }
        let envelope = fgit_object_fabric::ObjectEnvelope::new(
            self.namespace.clone(),
            identity,
            fgit_object_fabric::ObjectKind::Blob,
            length,
            commitment,
            crate::OBJECT_CODEC_NAMESPACE.to_vec(),
            commitment,
            None,
            &self.segment_limits,
        )
        .map_err(|error| NodeRefusal::from(StoreRefusal::Fabric(error)))?;
        let resources = crate::placement_resources(length);
        // `stage_synced_blob_stream_if_absent` acquires `staging-owner-v1.lock`
        // before creating any stage file or reading a byte from `reader`, so a
        // retry on `WriteStage`/`WouldBlock` is lossless and idempotent.
        retry_while_staging_busy(live, |live| {
            let ledger = ObligationLedger::root(
                RegionId::new(1),
                LeakDisposition::RecordAndContinue,
                resources,
            );
            let grant = match ledger.grant(resources) {
                Ok(grant) => grant,
                Err(error) => {
                    return if ledger.close().is_quiescent() {
                        Err(NodeRefusal::from(error))
                    } else {
                        Err(NodeRefusal::ResourceContainment)
                    };
                }
            };
            match self.fabric.stage_synced_blob_stream_if_absent(
                envelope.clone(),
                reader,
                maximum_payload_bytes,
                PlacementAdmission::new(&ledger, grant),
                live,
            ) {
                Ok(blob) => Ok((ledger, blob)),
                Err(error) => {
                    if ledger.close().is_quiescent() {
                        Err(NodeRefusal::from(error))
                    } else {
                        Err(NodeRefusal::ResourceContainment)
                    }
                }
            }
        })
    }

    /// [`Self::put_verified_git_objects`] without linking: the identity-sorted
    /// objects are written and synced into `staging/` as one synced batch,
    /// returned with the ledger holding its reservations (frankengit-tz5z).
    /// A single object may exceed the batch payload bound.
    pub(crate) fn stage_synced_git_objects(
        &self,
        objects: &[VerifiedObject],
        live: &mut impl FnMut() -> bool,
    ) -> Result<(ObligationLedger, SyncedBatch), NodeRefusal> {
        stage_verified(objects, live, |admission, live| {
            self.fabric
                .stage_synced_batch_if_absent(objects, admission, live)
        })
    }
}

fn stage_verified<T, F: FnMut() -> bool>(
    objects: &[VerifiedObject],
    live: &mut F,
    mut stage: impl FnMut(PlacementAdmission<'_>, &mut F) -> Result<T, StoreRefusal>,
) -> Result<(ObligationLedger, T), NodeRefusal> {
    let mut bytes = 0_u64;
    for object in objects {
        let length =
            u64::try_from(object.payload().len()).map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
        bytes = bytes
            .checked_add(length.max(1))
            .ok_or(NodeRefusal::ObjectLengthOverflow)?;
    }
    let count = u64::try_from(objects.len()).map_err(|_| NodeRefusal::ObjectLengthOverflow)?;
    let resources = ResourceVector::from_grades(&[(Grade::Bytes, bytes), (Grade::Objects, count)]);
    retry_while_staging_busy(live, |live| {
        let ledger = ObligationLedger::root(
            RegionId::new(1),
            LeakDisposition::RecordAndContinue,
            resources,
        );
        let grant = match ledger.grant(resources) {
            Ok(grant) => grant,
            Err(error) => {
                return if ledger.close().is_quiescent() {
                    Err(NodeRefusal::from(error))
                } else {
                    Err(NodeRefusal::ResourceContainment)
                };
            }
        };
        match stage(PlacementAdmission::new(&ledger, grant), live) {
            Ok(batch) => Ok((ledger, batch)),
            Err(error) => {
                // As for a single placement: a leaked region outranks the
                // fabric's own refusal.
                if !ledger.close().is_quiescent() {
                    return Err(NodeRefusal::ResourceContainment);
                }
                Err(NodeRefusal::from(error))
            }
        }
    })
}

/// A candidate validator's source, never an upload or disclosure source.
/// New objects are read from this request's synced custody; dependencies not
/// owned by it use the existing verified fabric path.
pub struct StagedCandidatePackSource<'source, 'staging> {
    source: VerifiedFabricPackSource<'source>,
    staging: &'staging ReceiveStaging,
}

impl<'source> VerifiedFabricPackSource<'source> {
    pub(crate) const fn with_staging<'staging>(
        self,
        staging: &'staging ReceiveStaging,
    ) -> StagedCandidatePackSource<'source, 'staging> {
        StagedCandidatePackSource {
            source: self,
            staging,
        }
    }
}

impl StagedCandidatePackSource<'_, '_> {
    pub(crate) fn read_object(
        &self,
        id: &GitOid,
    ) -> Result<(fgit_git_object::ObjectType, Vec<u8>), PackWriteError> {
        self.source.read_object_using(None, |maximum| {
            match self
                .staging
                .read_object_bounded(self.source.fabric, *id, maximum)
            {
                Ok(Some(object)) => Ok(object),
                Ok(None) => self
                    .source
                    .fabric
                    .read_whole_bounded(*id, maximum)
                    .map(|read| read.object)
                    .map_err(|error| self.source.object_read_refusal(*id, error)),
                Err(NodeRefusal::Fabric(error)) => {
                    Err(self.source.object_read_refusal(*id, *error))
                }
                Err(_) => Err(PackWriteError::TemporaryReadRefused),
            }
        })
    }
}

impl CanonicalObjectSource for StagedCandidatePackSource<'_, '_> {
    fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
        let (kind, body) = self.read_object(id)?;
        Ok(CanonicalPackObject::new(*id, kind, body, Vec::new(), 0, 0))
    }
}
