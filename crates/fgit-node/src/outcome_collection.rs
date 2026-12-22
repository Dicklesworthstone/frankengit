//! Native cumulative-outcome collection with bounded, cancellable fabric reads.
//!
//! Retained chunks are immutable evidence selected by the authority capsule.
//! The chronicle verifier owns fallback and exact-position/root checks; this
//! adapter only supplies the namespace capability and the request lifetime.

use std::sync::RwLock;

use fgit_authority::{
    AmbiguityReason, AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, CumulativeOutcomes,
    HeadKey, HeadRead, ImmutableRead, OutcomeFailure, OutcomeLookup, body_key_for_id,
    resolve_outcome_async, resolve_outcome_with_cumulative_async,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_codec::{CryptoBodyIdentity, DecodeLimits, RepositoryDecisionBatchBody, decode_body};
use fgit_object_fabric::fabric::{
    AuthenticatedRetentionRegistry, DeletionReceipt, FabricCapabilities, ImmutableObjectFabric,
    ObjectRange, PlacementAdmission, PublicationState, PutIfAbsent, RetentionRootProposal,
    SegmentManifest, StoreRefusal, VerifiedObject, VerifiedRangeRead, WholeObjectRead,
};
use fgit_object_fabric::local::LocalFilesystemFabric;
use fgit_types::{GitOid, SegmentManifestId, TxId};

use crate::{
    FsqliteCx, NodeRequestContext, OneNode, PackContextCheckpoint, checkpoint_pack_context,
};

pub const MAX_OUTCOME_HEAD_RETRIES: usize = 16;

#[derive(Clone, Debug)]
struct CachedCumulativeOutcomes {
    authenticated: AuthenticatedHead,
    outcomes: CumulativeOutcomes,
}

/// Disposable exact-head cache of a verified [`CumulativeOutcomes`] set.
///
/// Mirrors [`crate::closure_selection::AdmissionClosureCache`]: never an
/// authority source, never shared across stores or head slots, and never
/// trusted without matching the authenticated store instance, head key,
/// exact version token, and canonical outcome root.
///
/// When the authenticated head advances by one verified decision batch from
/// the cached predecessor, [`collect_cached`] extends the retained
/// [`CumulativeOutcomes`] incrementally via
/// [`CumulativeOutcomes::extend_after_publication_async`] instead of rereading
/// the checkpoint archive and replaying the full tail. Any gap, checkpoint
/// edge, store mismatch, or non-cancellation verification failure falls back
/// cleanly to [`collect`].
#[derive(Debug, Default)]
pub struct OutcomeCollectionCache {
    slot: RwLock<Option<CachedCumulativeOutcomes>>,
}

impl OutcomeCollectionCache {
    /// Creates an empty exact-head outcome cache.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slot: RwLock::new(None),
        }
    }

    fn snapshot(&self) -> Option<CachedCumulativeOutcomes> {
        self.slot.read().ok().and_then(|guard| guard.clone())
    }

    fn install(&self, authenticated: AuthenticatedHead, outcomes: CumulativeOutcomes) {
        let Ok(mut guard) = self.slot.write() else {
            return;
        };
        if let Some(previous) = guard.as_ref()
            && previous.authenticated.verified_against() == authenticated.verified_against()
            && previous.authenticated.receipt().key() == authenticated.receipt().key()
            && let (Ok(prev_body), Ok(next_body)) =
                (previous.authenticated.body(), authenticated.body())
            && (prev_body.generation > next_body.generation
                || (prev_body.generation == next_body.generation
                    && previous.authenticated.receipt().token() == authenticated.receipt().token()))
        {
            return;
        }
        *guard = Some(CachedCumulativeOutcomes {
            authenticated,
            outcomes,
        });
    }
}

impl OneNode {
    /// Resolve terminal history using the selected retained outcome checkpoint.
    ///
    /// The accelerator is reconciled only after the authority layer confirms
    /// the collected set's exact head token and outcome root. A moving head
    /// gets a fresh collection within the original request; an absent head or
    /// persistent contention uses the bounded authoritative replay fallback.
    pub(crate) async fn resolve_outcome_checkpointed_in(
        &self,
        request: &NodeRequestContext,
        transaction_id: TxId,
    ) -> Result<OutcomeLookup, OutcomeFailure> {
        Box::pin(async move {
            let cx = request.authority();
            live(cx)?;
            for _ in 0..MAX_OUTCOME_HEAD_RETRIES {
                live(cx)?;
                let HeadRead::Present(receipt) =
                    AsyncAuthorityStore::read_head(&self.authority, cx, &self.head_key).await?
                else {
                    break;
                };
                let authenticated =
                    AsyncAuthorityStore::authenticate_head_receipt(&self.authority, cx, &receipt)
                        .await?;
                let expected = authenticated.receipt().token();
                let cumulative =
                    match if let Some(cache) = self.admission_materializer.outcome_cache() {
                        collect_cached(
                            cache,
                            &self.authority,
                            cx,
                            &self.head_key,
                            &authenticated,
                            Some(&self.outcome_checkpoint_fabric),
                        )
                        .await
                    } else {
                        collect(
                            &self.authority,
                            cx,
                            &self.head_key,
                            &authenticated,
                            Some(&self.outcome_checkpoint_fabric),
                        )
                        .await
                    } {
                        Ok(cumulative) => cumulative,
                        Err(
                            error @ (OutcomeFailure::ReplayBoundExceeded { .. }
                            | OutcomeFailure::StreamBodyMissing { .. }),
                        ) => {
                            // A recent terminal decision can remain reachable even
                            // when older history cannot establish a complete set.
                            // Recover only that terminal fact; a shorter replay must
                            // never turn incomplete evidence into proof of absence.
                            return match self.replay_outcome_in(request, transaction_id).await? {
                                decided @ OutcomeLookup::Decided(_) => Ok(decided),
                                OutcomeLookup::Undecided => Err(error),
                            };
                        }
                        Err(error) => return Err(error),
                    };
                // The capsule supplies a hint, while collection selects its own
                // current head. Replan if publication moved that selection.
                if cumulative.observed() != expected {
                    continue;
                }
                let outcome = resolve_outcome_with_cumulative_async(
                    &self.authority,
                    cx,
                    &self.head_key,
                    expected,
                    self.tenant_id,
                    self.repository_id,
                    transaction_id,
                    &cumulative,
                )
                .await?;
                live(cx)?;
                if let Some(outcome) = outcome {
                    return Ok(outcome);
                }
            }
            self.replay_outcome_in(request, transaction_id).await
        })
        .await
    }

    /// Preserve the ordinary replay's conflict and cancellation behavior while
    /// retaining the caller's original request lifetime for every fallback.
    async fn replay_outcome_in(
        &self,
        request: &NodeRequestContext,
        transaction_id: TxId,
    ) -> Result<OutcomeLookup, OutcomeFailure> {
        let cx = request.authority();
        live(cx)?;
        let outcome = resolve_outcome_async(
            &self.authority,
            cx,
            &self.head_key,
            self.tenant_id,
            self.repository_id,
            transaction_id,
        )
        .await?;
        live(cx)?;
        Ok(outcome)
    }
}

/// Collects cumulative outcomes at `authenticated`, reusing `cache` on exact
/// head hits or advancing by one verified decision batch via
/// [`CumulativeOutcomes::extend_after_publication_async`] before falling back
/// to authoritative [`collect`].
pub async fn collect_cached<Authority>(
    cache: &OutcomeCollectionCache,
    authority: &Authority,
    cx: &FsqliteCx,
    head_key: &HeadKey,
    authenticated: &AuthenticatedHead,
    fabric: Option<&LocalFilesystemFabric>,
) -> Result<CumulativeOutcomes, OutcomeFailure>
where
    Authority: AsyncAuthorityStore<Context = FsqliteCx> + ?Sized,
{
    live(cx)?;
    if let Some(cached) = cache.snapshot()
        && cached.authenticated.verified_against() == authenticated.verified_against()
        && cached.authenticated.receipt().key() == head_key
        && authenticated.receipt().key() == head_key
    {
        if cached.authenticated.receipt().token() == authenticated.receipt().token()
            && cached.authenticated.receipt().body() == authenticated.receipt().body()
            && cached.outcomes.observed() == authenticated.receipt().token()
        {
            return Ok(cached.outcomes);
        }
        if let (Ok(prev_body), Ok(next_body)) = (cached.authenticated.body(), authenticated.body())
            && next_body.generation.get().checked_sub(1) == Some(prev_body.generation.get())
            && next_body.last_checkpoint_id == prev_body.last_checkpoint_id
            && let Some(batch_id) = next_body.decision_tail_id
            && next_body.decision_tail_id != prev_body.decision_tail_id
            && let Ok(batch_key) = body_key_for_id(batch_id.as_internal_object_id())
        {
            let read = authority.read_immutable(cx, &batch_key).await;
            live(cx)?;
            if let Ok(ImmutableRead::Present(frame)) = read
                && let Ok(batch) =
                    decode_body::<RepositoryDecisionBatchBody>(&frame, DecodeLimits::DEFAULT)
            {
                match cached
                    .outcomes
                    .extend_after_publication_async(
                        authority,
                        cx,
                        cached.authenticated.receipt(),
                        authenticated.receipt(),
                        &batch,
                    )
                    .await
                {
                    Ok(extended) => {
                        live(cx)?;
                        cache.install(authenticated.clone(), extended.clone());
                        return Ok(extended);
                    }
                    Err(error)
                        if error
                            == OutcomeFailure::from(AuthorityFailure::Ambiguous(
                                AmbiguityReason::Cancelled,
                            )) =>
                    {
                        return Err(error);
                    }
                    Err(_) => {}
                }
            }
        }
    }
    let fresh = collect(authority, cx, head_key, authenticated, fabric).await?;
    live(cx)?;
    cache.install(authenticated.clone(), fresh.clone());
    Ok(fresh)
}

pub async fn collect<Authority>(
    authority: &Authority,
    cx: &FsqliteCx,
    head_key: &HeadKey,
    authenticated: &AuthenticatedHead,
    fabric: Option<&LocalFilesystemFabric>,
) -> Result<CumulativeOutcomes, OutcomeFailure>
where
    Authority: AsyncAuthorityStore<Context = FsqliteCx> + ?Sized,
{
    live(cx)?;
    let result = match fabric {
        Some(fabric) => {
            let guarded = RequestFabric { fabric, cx };
            fgit_chronicle::collect_cumulative_outcomes_from_authenticated_capsule_checkpoint_with_fabric_async(
                authority,
                cx,
                &guarded,
                &CryptoBodyIdentity,
                head_key,
                authenticated,
            )
            .await
        }
        None => {
            fgit_chronicle::collect_cumulative_outcomes_from_authenticated_capsule_checkpoint_async(
                authority,
                cx,
                &CryptoBodyIdentity,
                head_key,
                authenticated,
            )
            .await
        }
    };
    // A cancelled chunk read is unavailable evidence, never permission to
    // acknowledge a partial result or reset the request for the genesis path.
    live(cx)?;
    result
}

/// Collect a proof's leaf set without replacing its materialized snapshot.
///
/// The retained archive and every optional-evidence fallback share the request
/// lifetime and the same authentic head receipt. No mutable head key is accepted.
pub async fn collect_at_head(
    authority: &FsqliteAuthorityStore,
    cx: &FsqliteCx,
    authenticated: &AuthenticatedHead,
    fabric: &LocalFilesystemFabric,
) -> Result<CumulativeOutcomes, OutcomeFailure> {
    live(cx)?;
    let guarded = RequestFabric { fabric, cx };
    let result =
        fgit_chronicle::collect_cumulative_outcomes_at_authenticated_head_with_fabric_async(
            authority,
            cx,
            &guarded,
            &CryptoBodyIdentity,
            authenticated,
        )
        .await;
    live(cx)?;
    result
}

pub fn live(cx: &FsqliteCx) -> Result<(), OutcomeFailure> {
    match checkpoint_pack_context(cx) {
        PackContextCheckpoint::Live => Ok(()),
        PackContextCheckpoint::Stopped { .. } => {
            Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled).into())
        }
    }
}

/// The file backend is synchronous but bounded. Every archive manifest and
/// chunk operation checks the same runtime-owned context before and after I/O;
/// no detached worker or new request budget is introduced.
pub struct RequestFabric<'a> {
    fabric: &'a LocalFilesystemFabric,
    cx: &'a FsqliteCx,
}

impl<'a> RequestFabric<'a> {
    pub(super) const fn new(fabric: &'a LocalFilesystemFabric, cx: &'a FsqliteCx) -> Self {
        Self { fabric, cx }
    }

    fn within<T>(
        &self,
        operation: impl FnOnce() -> Result<T, StoreRefusal>,
    ) -> Result<T, StoreRefusal> {
        live(self.cx).map_err(|_| StoreRefusal::RuntimeCheckpointRejected)?;
        let result = operation();
        live(self.cx).map_err(|_| StoreRefusal::RuntimeCheckpointRejected)?;
        result
    }
}

impl ImmutableObjectFabric for RequestFabric<'_> {
    fn capabilities(&self) -> FabricCapabilities {
        self.fabric.capabilities()
    }

    fn put_if_absent(
        &self,
        object: VerifiedObject,
        admission: PlacementAdmission<'_>,
    ) -> Result<PutIfAbsent, StoreRefusal> {
        self.within(|| self.fabric.put_if_absent(object, admission))
    }

    fn read_whole(&self, identity: GitOid) -> Result<WholeObjectRead, StoreRefusal> {
        self.within(|| self.fabric.read_whole(identity))
    }

    fn read_range_verified(
        &self,
        identity: GitOid,
        range: ObjectRange,
    ) -> Result<VerifiedRangeRead, StoreRefusal> {
        self.within(|| self.fabric.read_range_verified(identity, range))
    }

    fn write_manifest(
        &self,
        manifest: &SegmentManifest,
    ) -> Result<SegmentManifestId, StoreRefusal> {
        self.within(|| self.fabric.write_manifest(manifest))
    }

    fn read_manifest(&self, identity: SegmentManifestId) -> Result<SegmentManifest, StoreRefusal> {
        self.within(|| self.fabric.read_manifest(identity))
    }

    fn publish_retention_root<R: AuthenticatedRetentionRegistry>(
        &self,
        registry: &R,
        proposal: &RetentionRootProposal,
    ) -> Result<PublicationState, StoreRefusal> {
        self.within(|| self.fabric.publish_retention_root(registry, proposal))
    }

    fn delete_if_unretained<R: AuthenticatedRetentionRegistry>(
        &self,
        registry: &R,
        identity: GitOid,
    ) -> Result<DeletionReceipt, StoreRefusal> {
        self.within(|| self.fabric.delete_if_unretained(registry, identity))
    }
}
