//! Bound physical evidence writes without changing their keys, bytes or authority.
//! An unpublished receive chunk may pack frames from consecutive RCRs. Large evidence
//! retains the single-body admission envelope: grouping never creates a new
//! size refusal. An interrupted group may have staged a prefix, and no group
//! result publishes repository state or proves that a failed call did nothing.

use std::collections::HashMap;

use super::{
    ADMISSION_CLOSURE_KEY_PREFIX, ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
    ADMISSION_INVARIANT_EVIDENCE_KEY_PREFIX, ADMISSION_OUTBOX_EFFECT_BATCH_KEY_PREFIX,
    ADMISSION_POLICY_DECISION_KEY_PREFIX, ADMISSION_PRINCIPAL_SNAPSHOT_KEY_PREFIX,
    ADMISSION_REF_DELTA_KEY_PREFIX, ADMISSION_REF_STATE_KEY_PREFIX,
    ADMISSION_RETENTION_DELTA_KEY_PREFIX, AdmissionMaterializationRefusal, AsyncAuthorityStore,
    CanonicalBody, CanonicalRefDelta, CanonicalRefState, CryptoDigestAlgorithm, CryptoSha256,
    DecisionEvidenceBodies, Digest, DigestHasher, ImmutableKey, PutOutcome, RefusalCode,
    RepositoryId, RootLayoutVersion, admission_immutable_key, encode_body,
    ensure_materializer_catch_up_live, evidence_root, ref_state_root,
};
use fgit_admission::PreparedCanonicalCommit;
use fgit_admission::merge::native::protection::ResolvedDirectBasis;
use fgit_authority::{MAX_IMMUTABLE_BATCH_BYTES, MAX_IMMUTABLE_BATCH_ITEMS};

const PRE_HEAD_EVIDENCE_STAGING_REASON: &str = "pre-head RCR evidence/ref-state/closure bodies covered by immediately following SyncedFull head publication";

async fn stage_immutable_frame_for_head_publication<Authority>(
    authority: &Authority,
    cx: &Authority::Context,
    key: &ImmutableKey,
    frame: &[u8],
) -> Result<(), AdmissionMaterializationRefusal>
where
    Authority: AsyncAuthorityStore + ?Sized,
{
    match authority
        .put_if_absent_staged_for_head_publication(cx, key, frame, PRE_HEAD_EVIDENCE_STAGING_REASON)
        .await
        .map_err(AdmissionMaterializationRefusal::Authority)?
    {
        PutOutcome::Created | PutOutcome::IdenticalRetry => Ok(()),
        PutOutcome::Conflict => Err(AdmissionMaterializationRefusal::ImmutableConflict),
    }
}

pub(super) struct RefBatchState {
    pub(super) pending: PendingRefEvidence,
    /// Exact `(key, sha256(frame))` pairs already accepted by this store during
    /// this single unpublished CAS attempt. Cleared on any flush error and
    /// dropped at the end of the attempt so retries and replans never inherit
    /// placement across attempts.
    pub(super) accepted_attempt_frames: HashMap<ImmutableKey, [u8; 32]>,
    pub(super) resolved_basis: Option<ResolvedDirectBasis>,
    pub(super) working_refs: Option<(CanonicalRefState, Digest)>,
    pub(super) deferred_final_ref_state: Option<(RepositoryId, RootLayoutVersion, Digest)>,
    pub(super) verified_closure_for_attempt:
        Option<(fgit_types::RepositoryAuthorityHeadId, Digest)>,
}

impl Default for RefBatchState {
    fn default() -> Self {
        Self {
            pending: PendingRefEvidence::default(),
            accepted_attempt_frames: HashMap::new(),
            resolved_basis: None,
            working_refs: None,
            deferred_final_ref_state: None,
            verified_closure_for_attempt: None,
        }
    }
}

/// Ordinary preparation owns its resolved map. The receive driver can instead
/// lend its private map while an opaque successor is hashed and staged.
pub(super) enum RefCommitState<'a> {
    Owned(super::CanonicalRefState),
    Batch(fgit_admission::microbatch::BatchRefPreparation<'a>),
}

impl<'a> RefCommitState<'a> {
    pub(super) fn current(&self) -> &super::CanonicalRefState {
        match self {
            Self::Owned(state) => state,
            Self::Batch(state) => state.refs(),
        }
    }

    pub(super) fn prepare(
        self,
        basis: &super::PublicationBasis,
        request: &super::TransactionRequest,
        fold: &super::TransactionFoldReport,
        closure: &super::ValidatedClosure,
        root_layout: super::RootLayoutVersion,
        inherited_closure: Option<&super::PermittedObjectClosure>,
        evidence: fgit_admission::CommitEvidence,
        reusable: Option<fgit_admission::PreparedCanonicalClosure>,
    ) -> Result<PreparedCanonicalCommit<'a>, RefusalCode> {
        match self {
            Self::Owned(current) => super::prepare_canonical_commit_for_layout_reusing_closure(
                basis,
                request,
                fold,
                closure,
                current,
                root_layout,
                inherited_closure,
                evidence,
                reusable,
            ),
            Self::Batch(state) => {
                if state.basis() != basis {
                    return Err(RefusalCode::AuthorityReceiptStale);
                }
                state.prepare_canonical_commit(
                    request,
                    fold,
                    closure,
                    root_layout,
                    inherited_closure,
                    evidence,
                    reusable,
                )
            }
        }
    }
}

pub struct RefBatch<'a, 'm> {
    projection: &'a super::DurableAsyncAdmissionProjection<'m>,
    store: &'a super::FsqliteAuthorityStore,
    cx: &'a super::FsqliteCx,
    state: RefBatchState,
}

impl<'a, 'm> RefBatch<'a, 'm> {
    pub(super) fn new(
        projection: &'a super::DurableAsyncAdmissionProjection<'m>,
        store: &'a super::FsqliteAuthorityStore,
        cx: &'a super::FsqliteCx,
    ) -> Self {
        Self {
            projection,
            store,
            cx,
            state: RefBatchState::default(),
        }
    }
}

fn frame_sha256(frame: &[u8]) -> [u8; 32] {
    let mut hasher = <CryptoSha256 as CryptoDigestAlgorithm>::Hasher::new();
    hasher.update(frame);
    hasher.finish()
}

impl fgit_admission::microbatch::RefBatchStaging for RefBatch<'_, '_> {
    async fn prepare<'a>(
        &'a mut self,
        state: fgit_admission::microbatch::BatchRefPreparation<'a>,
        request: &'a super::TransactionRequest,
        fold: &'a super::TransactionFoldReport,
        closure: &'a super::ValidatedClosure,
    ) -> Result<super::CommitMaterialization, super::AsyncProjectionFailure> {
        // Source publication carries a separate request-owned proof. Keep its
        // original per-command publication and cancellation boundaries.
        if self.projection.source_publication.is_some() {
            return self
                .projection
                .prepare_ref_batch_commit(self.store, self.cx, state, request, fold, closure, None)
                .await;
        }
        self.projection
            .prepare_ref_batch_commit_deferred(
                self.store,
                self.cx,
                state,
                request,
                fold,
                closure,
                &mut self.state,
            )
            .await
    }

    async fn flush(&mut self) -> Result<(), RefusalCode> {
        if self.state.pending.entries.is_empty() {
            return Ok(());
        }
        let stage = self.cx.create_child();
        let is_cancelled = || stage.checkpoint().is_err();
        let result = self
            .state
            .pending
            .flush_tracking(
                self.store,
                &stage,
                &is_cancelled,
                Some(&mut self.state.accepted_attempt_frames),
            )
            .await;
        if result.is_err() {
            self.state.accepted_attempt_frames.clear();
        }
        result.map_err(|error| match super::async_projection_unavailable(error) {
            super::AsyncProjectionFailure::Unavailable(code)
            | super::AsyncProjectionFailure::Refuse(code) => code,
        })
    }

    async fn finish<'a>(
        &'a mut self,
        final_state: Option<&'a fgit_admission::microbatch::BatchRefState>,
    ) -> Result<(), RefusalCode> {
        let stage = self.cx.create_child();
        let is_cancelled = || stage.checkpoint().is_err();
        let result: Result<(), AdmissionMaterializationRefusal> = async {
            if let Some((repository, layout, expected_root)) =
                self.state.deferred_final_ref_state.take()
            {
                ensure_materializer_catch_up_live(&is_cancelled)?;
                let frame = match self.state.working_refs.as_ref() {
                    Some((working, root)) if *root == expected_root => encode_body(working)
                        .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?,
                    _ => {
                        let fallback = final_state
                            .ok_or(AdmissionMaterializationRefusal::CanonicalRoot(
                                RefusalCode::EvidenceMissing,
                            ))?
                            .refs();
                        let actual_root = ref_state_root(layout, fallback)
                            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
                        if actual_root != expected_root {
                            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                                RefusalCode::InternalInvariantBreach,
                            ));
                        }
                        encode_body(fallback)
                            .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?
                    }
                };
                let mut batch = EvidenceBatch {
                    store: self.store,
                    cx: &stage,
                    cancelled: &is_cancelled,
                    pending: std::mem::take(&mut self.state.pending),
                    accepted: Some(&mut self.state.accepted_attempt_frames),
                };
                batch
                    .push(
                        repository,
                        ADMISSION_REF_STATE_KEY_PREFIX,
                        expected_root,
                        frame,
                    )
                    .await?;
                batch.flush().await?;
                return Ok(());
            }
            if !self.state.pending.entries.is_empty() {
                self.state
                    .pending
                    .flush_tracking(
                        self.store,
                        &stage,
                        &is_cancelled,
                        Some(&mut self.state.accepted_attempt_frames),
                    )
                    .await?;
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            self.state.accepted_attempt_frames.clear();
        }
        result.map_err(|error| match super::async_projection_unavailable(error) {
            super::AsyncProjectionFailure::Unavailable(code)
            | super::AsyncProjectionFailure::Refuse(code) => code,
        })
    }
}

pub async fn stage_decision_in<S, C>(
    store: &S,
    cx: &S::Context,
    bodies: &DecisionEvidenceBodies,
    cancelled: &C,
) -> Result<(), AdmissionMaterializationRefusal>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let mut batch = EvidenceBatch::new(store, cx, cancelled);
    batch.decision(bodies).await?;
    batch.flush().await
}

/// Stage one already validated ref commit's exact evidence and successor bodies.
/// The opaque preparation owns the root/body binding; callers cannot replace it
/// with a digest or an arbitrary frame. These are still independent immutable
/// puts, never a publication or a proof that a failed operation staged nothing.
/// Native object promotion and every semantic check precede this call; an RCR
/// and its authority head may be published only after it completes.
#[cfg(test)]
pub async fn stage_commit_in<S, C>(
    store: &S,
    cx: &S::Context,
    bodies: &DecisionEvidenceBodies,
    prepared: &mut PreparedCanonicalCommit<'_>,
    cancelled: &C,
) -> Result<(), AdmissionMaterializationRefusal>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    prepare_commit_in(store, cx, bodies, prepared, cancelled, None).await
}

/// Hold only the immutable bytes of the current CAS attempt. Storage errors
/// discard the private attempt. Even a successful flush never decides a ref.
#[derive(Default)]
pub struct PendingRefEvidence {
    entries: Vec<(ImmutableKey, Vec<u8>)>,
    bytes: usize,
}

impl PendingRefEvidence {
    /// Only coalesce writes that will share the same store result. In
    /// particular, the same key with different bytes must still conflict.
    /// Scan at most 64 entries, newest first for consecutive ref commands.
    /// Flush takes the entries, so neither a retry nor a replan can inherit
    /// a successful placement from a previous group.
    fn contains(&self, key: &ImmutableKey, frame: &[u8]) -> bool {
        self.entries
            .iter()
            .rev()
            .any(|(pending, bytes)| pending == key && bytes == frame)
    }

    #[cfg(test)]
    pub(super) async fn flush<S, C>(
        &mut self,
        store: &S,
        cx: &S::Context,
        cancelled: &C,
    ) -> Result<(), AdmissionMaterializationRefusal>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        self.flush_tracking(store, cx, cancelled, None).await
    }

    pub(super) async fn flush_tracking<S, C>(
        &mut self,
        store: &S,
        cx: &S::Context,
        cancelled: &C,
        accepted: Option<&mut HashMap<ImmutableKey, [u8; 32]>>,
    ) -> Result<(), AdmissionMaterializationRefusal>
    where
        S: AsyncAuthorityStore + ?Sized,
        C: Fn() -> bool + Sync,
    {
        let mut batch = EvidenceBatch {
            store,
            cx,
            cancelled,
            pending: std::mem::take(self),
            accepted,
        };
        batch.flush().await
    }
}

pub async fn prepare_commit_in<S, C>(
    store: &S,
    cx: &S::Context,
    bodies: &DecisionEvidenceBodies,
    prepared: &mut PreparedCanonicalCommit<'_>,
    cancelled: &C,
    mut pending: Option<&mut PendingRefEvidence>,
) -> Result<(), AdmissionMaterializationRefusal>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let repository = bodies.principal_snapshot().repository_id();
    let mut batch = EvidenceBatch {
        store,
        cx,
        cancelled,
        pending: pending
            .as_deref_mut()
            .map(std::mem::take)
            .unwrap_or_default(),
        accepted: None,
    };
    batch.decision(bodies).await?;
    batch.check()?;
    let frame = prepared
        .ref_state_frame()
        .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
    batch
        .push(
            repository,
            ADMISSION_REF_STATE_KEY_PREFIX,
            prepared.ref_root(),
            frame,
        )
        .await?;
    batch.check()?;
    let closure_root = prepared.object_closure_root();
    let closure_frame = prepared
        .object_closure_frame()
        .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
    batch
        .append_borrowed(
            repository,
            ADMISSION_CLOSURE_KEY_PREFIX,
            closure_root,
            closure_frame,
        )
        .await?;
    if let Some(pending) = pending {
        *pending = batch.pending;
        Ok(())
    } else {
        batch.flush().await
    }
}

/// Stage one microbatch RCR's decision evidence, compact canonical ref delta,
/// and object closure, deferring full ref-state snapshot encoding until the
/// chunk's single terminal authority head is finalized in [`RefBatch::finish`].
pub(super) async fn prepare_batch_commit_in<S, C>(
    store: &S,
    cx: &S::Context,
    bodies: &DecisionEvidenceBodies,
    ref_delta: &CanonicalRefDelta,
    ref_delta_root: Digest,
    prepared: &mut PreparedCanonicalCommit<'_>,
    cancelled: &C,
    batch_state: &mut RefBatchState,
) -> Result<(), AdmissionMaterializationRefusal>
where
    S: AsyncAuthorityStore + ?Sized,
    C: Fn() -> bool + Sync,
{
    let repository = bodies.principal_snapshot().repository_id();
    let mut batch = EvidenceBatch {
        store,
        cx,
        cancelled,
        pending: std::mem::take(&mut batch_state.pending),
        accepted: Some(&mut batch_state.accepted_attempt_frames),
    };
    let result: Result<(), AdmissionMaterializationRefusal> = async {
        batch.decision(bodies).await?;
        batch.check()?;
        let delta_frame =
            encode_body(ref_delta).map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
        batch
            .push(
                repository,
                ADMISSION_REF_DELTA_KEY_PREFIX,
                ref_delta_root,
                delta_frame,
            )
            .await?;
        batch.check()?;
        let closure_root = prepared.object_closure_root();
        let closure_frame = prepared
            .object_closure_frame()
            .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
        batch
            .append_borrowed(
                repository,
                ADMISSION_CLOSURE_KEY_PREFIX,
                closure_root,
                closure_frame,
            )
            .await?;
        Ok(())
    }
    .await;
    batch_state.pending = batch.pending;
    if result.is_err() {
        batch_state.accepted_attempt_frames.clear();
    }
    result
}

pub struct EvidenceBatch<'a, S: AsyncAuthorityStore + ?Sized, C: Fn() -> bool + Sync> {
    store: &'a S,
    cx: &'a S::Context,
    cancelled: &'a C,
    pending: PendingRefEvidence,
    accepted: Option<&'a mut HashMap<ImmutableKey, [u8; 32]>>,
}

impl<'a, S: AsyncAuthorityStore + ?Sized, C: Fn() -> bool + Sync> EvidenceBatch<'a, S, C> {
    pub(super) fn new(store: &'a S, cx: &'a S::Context, cancelled: &'a C) -> Self {
        Self {
            store,
            cx,
            cancelled,
            pending: PendingRefEvidence::default(),
            accepted: None,
        }
    }

    fn already_accepted(&self, key: &ImmutableKey, frame: &[u8]) -> bool {
        self.accepted
            .as_deref()
            .and_then(|accepted| accepted.get(key))
            .is_some_and(|digest| *digest == frame_sha256(frame))
    }

    fn record_accepted(&mut self, key: ImmutableKey, frame: &[u8]) {
        if let Some(accepted) = self.accepted.as_deref_mut() {
            accepted.insert(key, frame_sha256(frame));
        }
    }

    async fn decision(
        &mut self,
        bodies: &DecisionEvidenceBodies,
    ) -> Result<(), AdmissionMaterializationRefusal> {
        let repository = bodies.principal_snapshot().repository_id();
        self.check()?;
        let principal = bodies
            .principal_snapshot()
            .id()
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        let identity = principal.as_internal_object_id();
        let root = Digest::new(identity.algorithm(), *identity.digest());
        let frame = bodies
            .principal_snapshot()
            .encode()
            .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
        self.push(
            repository,
            ADMISSION_PRINCIPAL_SNAPSHOT_KEY_PREFIX,
            root,
            frame,
        )
        .await?;
        self.check()?;
        let root = bodies
            .policy_decision()
            .root()
            .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        let frame = bodies
            .policy_decision()
            .encode()
            .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
        self.push(
            repository,
            ADMISSION_POLICY_DECISION_KEY_PREFIX,
            root,
            frame,
        )
        .await?;
        self.body(
            repository,
            ADMISSION_INVARIANT_EVIDENCE_KEY_PREFIX,
            bodies.invariant_evidence(),
        )
        .await?;
        self.body(
            repository,
            ADMISSION_FORGE_EVENT_BATCH_KEY_PREFIX,
            bodies.forge_event_batch(),
        )
        .await?;
        self.body(
            repository,
            ADMISSION_OUTBOX_EFFECT_BATCH_KEY_PREFIX,
            bodies.outbox_effect_batch(),
        )
        .await?;
        self.body(
            repository,
            ADMISSION_RETENTION_DELTA_KEY_PREFIX,
            bodies.retention_delta(),
        )
        .await?;
        Ok(())
    }

    fn check(&self) -> Result<(), AdmissionMaterializationRefusal> {
        ensure_materializer_catch_up_live(self.cancelled)
    }

    async fn body<B: CanonicalBody + Sync>(
        &mut self,
        repository: RepositoryId,
        namespace: &[u8],
        body: &B,
    ) -> Result<(), AdmissionMaterializationRefusal> {
        self.check()?;
        let root = evidence_root(body).map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
        let frame = encode_body(body).map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
        self.push(repository, namespace, root, frame).await
    }

    pub(super) async fn push(
        &mut self,
        repository: RepositoryId,
        namespace: &[u8],
        root: Digest,
        frame: Vec<u8>,
    ) -> Result<(), AdmissionMaterializationRefusal> {
        self.check()?;
        let key = admission_immutable_key(namespace, repository, root)
            .map_err(AdmissionMaterializationRefusal::Key)?;
        if self.pending.contains(&key, &frame) || self.already_accepted(&key, &frame) {
            return self.check();
        }
        let bytes = key.as_bytes().len().saturating_add(frame.len());
        if self.pending.entries.len() == MAX_IMMUTABLE_BATCH_ITEMS
            || bytes > MAX_IMMUTABLE_BATCH_BYTES.saturating_sub(self.pending.bytes)
        {
            self.flush().await?;
        }
        // The batch allowance is smaller than the existing per-body envelope.
        // Preserve the latter, including its backend-specific typed refusal.
        if bytes > MAX_IMMUTABLE_BATCH_BYTES || frame.len() > self.store.limits().body_bytes {
            self.check()?;
            stage_immutable_frame_for_head_publication(self.store, self.cx, &key, &frame).await?;
            self.record_accepted(key, &frame);
            return self.check();
        }
        self.pending.bytes += bytes;
        self.pending.entries.push((key, frame));
        Ok(())
    }

    /// Complete the pending group with an already encoded final body. Copy it
    /// only when it fits that group, whose total bytes remain at most 1 MiB.
    /// A larger or standalone closure keeps its borrowed, reusable encoding
    /// and the original single-body admission envelope instead.
    #[cfg(test)]
    pub(super) async fn finish_borrowed(
        &mut self,
        repository: RepositoryId,
        namespace: &[u8],
        root: Digest,
        frame: &[u8],
    ) -> Result<(), AdmissionMaterializationRefusal> {
        self.append_borrowed(repository, namespace, root, frame)
            .await?;
        self.flush().await
    }

    async fn append_borrowed(
        &mut self,
        repository: RepositoryId,
        namespace: &[u8],
        root: Digest,
        frame: &[u8],
    ) -> Result<(), AdmissionMaterializationRefusal> {
        self.check()?;
        let key = admission_immutable_key(namespace, repository, root)
            .map_err(AdmissionMaterializationRefusal::Key)?;
        // Compare the borrowed closure before charging a second copy or
        // dispatching a full group. Each RCR still binds its own exact root.
        if self.pending.contains(&key, frame) || self.already_accepted(&key, frame) {
            return self.check();
        }
        let bytes = key.as_bytes().len().saturating_add(frame.len());
        if self.pending.entries.is_empty()
            || self.pending.entries.len() == MAX_IMMUTABLE_BATCH_ITEMS
            || bytes > MAX_IMMUTABLE_BATCH_BYTES.saturating_sub(self.pending.bytes)
            || frame.len() > self.store.limits().body_bytes
        {
            self.flush().await?;
            self.check()?;
            stage_immutable_frame_for_head_publication(self.store, self.cx, &key, frame).await?;
            self.record_accepted(key, frame);
            return self.check();
        }
        self.pending.bytes += bytes;
        self.pending.entries.push((key, frame.to_vec()));
        self.check()
    }

    pub(super) async fn flush(&mut self) -> Result<(), AdmissionMaterializationRefusal> {
        self.check()?;
        if self.pending.entries.is_empty() {
            return Ok(());
        }
        let entries = std::mem::take(&mut self.pending.entries);
        self.pending.bytes = 0;
        let outcomes = self
            .store
            .put_if_absent_batch_staged_for_head_publication(
                self.cx,
                &entries,
                PRE_HEAD_EVIDENCE_STAGING_REASON,
            )
            .await
            .map_err(AdmissionMaterializationRefusal::ImmutableBatch)?;
        if outcomes.len() != entries.len() {
            return Err(AdmissionMaterializationRefusal::CanonicalRoot(
                RefusalCode::InternalInvariantBreach,
            ));
        }
        if outcomes.contains(&PutOutcome::Conflict) {
            return Err(AdmissionMaterializationRefusal::ImmutableConflict);
        }
        if let Some(accepted) = self.accepted.as_deref_mut() {
            for (key, frame) in entries {
                accepted.insert(key, frame_sha256(&frame));
            }
        }
        self.check()
    }
}
