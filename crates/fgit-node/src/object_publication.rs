//! Native object custody across authority publication and physical GC.
//!
//! The cumulative admitted closure protects every previously published object.
//! Objects newly offered by a receive/import/merge remain vulnerable until the
//! authority CAS. A projection therefore owns a shared filesystem lease for
//! its entire admission attempt, and verifies newly introduced durable objects
//! under that lease. Physical GC takes the exclusive side before its final
//! authority read and retains it through unlink. Neither a validation proof
//! obtained before the lease nor an earlier successful placement substitutes
//! for this publication-time custody.
//!
//! Dropping an admission future does not prove its queued COMMIT stopped.
//! Custody therefore transfers to one node-owned quarantine slot whenever
//! the authority worker may still mutate. A subsequent completed authority
//! operation supplies the existing worker recovery barrier before that slot
//! can be retired. Explicit shutdown retains the node if close cannot prove
//! worker quiescence.

mod fence;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::ops::Bound;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use asupersync::runtime::yield_now;
#[cfg(test)]
use fgit_admission::AdmissionError;
use fgit_admission::{AsyncProjectionFailure, PermittedObjectClosure};
use fgit_authority::{AsyncAuthorityStore, AuthenticatedHead, ImmutableRead};
use fgit_chronicle::VerifiedPublication;
use fgit_object_fabric::fabric::{StorageOperation, StoreRefusal};
use fgit_types::{GitOid, RefusalCode};

use crate::{
    ADMISSION_CLOSURE_KEY_PREFIX, AdmissionMaterializationRefusal, DurableAsyncAdmissionProjection,
    NodeRefusal, NodeRequestContext, OneNode, admission_immutable_key, decode_body,
    publication_refusal,
};

pub use fence::{ObjectPublicationFenceRefusal, ObjectPublicationLease};

/// Longest run of placement work between two polls of its owner. Linking and
/// rechecking objects is synchronous and takes about half a millisecond for
/// each object, while a caller's stop signal, a peer's reset and every other
/// request of the same server are only looked at between polls. Unit tests give
/// control back after every single step, so each of them covers the pauses.
const PLACEMENT_SLICE: Duration = if cfg!(test) {
    Duration::ZERO
} else {
    Duration::from_millis(50)
};

fn slice_over() -> impl FnMut() -> bool {
    let begun = Instant::now();
    move || begun.elapsed() >= PLACEMENT_SLICE
}

impl DurableAsyncAdmissionProjection<'_> {
    /// Link the receive's staged objects, if this projection owns any.
    pub(crate) async fn publish_staged_in(
        &self,
        is_cancelled: &impl Fn() -> bool,
    ) -> Result<(), AsyncProjectionFailure> {
        let Some(publication) = self.publication else {
            return Ok(());
        };
        while !publication
            .staging
            .publish_until(
                publication.fabric,
                &mut || !is_cancelled(),
                &mut slice_over(),
            )
            .map_err(|error| AsyncProjectionFailure::Unavailable(publication_refusal(error)))?
        {
            yield_now().await;
        }
        Ok(())
    }

    /// [`PublicationCustody::verify_additions`] under this projection's lease,
    /// which it keeps across every pause.
    pub(crate) async fn recheck_additions_in(
        &self,
        offered: &BTreeSet<GitOid>,
        inherited: Option<&PermittedObjectClosure>,
        is_cancelled: &impl Fn() -> bool,
    ) -> Result<(), AsyncProjectionFailure> {
        let mut after = None;
        loop {
            {
                let custody = self.object_publication.lock().map_err(|_| {
                    AsyncProjectionFailure::Unavailable(RefusalCode::InternalInvariantBreach)
                })?;
                let Some(custody) = custody.as_ref() else {
                    return Ok(());
                };
                after = custody
                    .verify_additions_until(
                        offered,
                        inherited,
                        after,
                        &mut || !is_cancelled(),
                        &mut slice_over(),
                    )
                    .map_err(|error| {
                        AsyncProjectionFailure::Unavailable(publication_refusal(error.into()))
                    })?;
            }
            if after.is_none() {
                return Ok(());
            }
            yield_now().await;
        }
    }
}

/// One projection's lease and the exact node-owned physical storage it protects.
#[derive(Debug)]
pub struct PublicationCustody<'node> {
    node: &'node OneNode,
    lease: Option<ObjectPublicationLease>,
    // This is safe to reuse only while this exact lease still excludes GC.
    // One non-atomic receive may prepare many commands over the same objects.
    verified_additions: Mutex<BTreeSet<GitOid>>,
}

impl Drop for PublicationCustody<'_> {
    fn drop(&mut self) {
        let Some(lease) = self.lease.take() else {
            return;
        };
        // No user code executes under this lock. Recovering a poisoned lock
        // preserves custody rather than unlocking an ambiguous transaction.
        let mut pending = self
            .node
            .pending_object_publication
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.node.authority.may_have_unfinalized_operation() {
            // A single shared file lease excludes GC for every ambiguous
            // operation on this node. Further drops do not grow this slot.
            if pending.is_none() {
                *pending = Some(lease);
            }
        } else {
            // Any future operation must acquire its own shared custody before
            // it can enter the authority gate, so this observation cannot
            // expose a new unprotected publication.
            pending.take();
        }
    }
}

/// Authority shutdown could not prove worker quiescence. The complete node,
/// including any publication quarantine lease, stays owned for explicit retry.
/// Discarding this owner is not a successful shutdown.
pub struct AuthorityShutdownBlocked {
    node: OneNode,
    cause: NodeRefusal,
}

impl AuthorityShutdownBlocked {
    pub(crate) const fn new(node: OneNode, cause: NodeRefusal) -> Self {
        Self { node, cause }
    }

    /// The failure observed while awaiting the authority worker's close.
    #[must_use]
    pub const fn cause(&self) -> &NodeRefusal {
        &self.cause
    }

    /// Recover the owner and retry shutdown with a fresh bounded context.
    #[must_use]
    pub fn into_parts(self) -> (OneNode, NodeRefusal) {
        (self.node, self.cause)
    }
}

impl std::fmt::Debug for AuthorityShutdownBlocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthorityShutdownBlocked")
            .field("cause", &self.cause)
            .finish_non_exhaustive()
    }
}

impl PublicationCustody<'_> {
    /// Recheck only additions to authenticated cumulative membership. Existing
    /// admitted objects remain retained by every native GC generation. A new
    /// object may have been deleted between quarantine validation and acquiring
    /// this lease; such an absence leaves the request undecided and retryable.
    pub(crate) fn verify_additions(
        &self,
        offered: &BTreeSet<GitOid>,
        inherited: Option<&PermittedObjectClosure>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StoreRefusal> {
        self.verify_additions_until(offered, inherited, None, live, &mut || false)
            .map(drop)
    }

    /// [`Self::verify_additions`] in steps. After each object it had to read it
    /// asks `pause`; if that says so, it returns the last object it finished,
    /// from which the next call goes on. `None`: every object is checked.
    pub(crate) fn verify_additions_until(
        &self,
        offered: &BTreeSet<GitOid>,
        inherited: Option<&PermittedObjectClosure>,
        after: Option<GitOid>,
        live: &mut impl FnMut() -> bool,
        pause: &mut impl FnMut() -> bool,
    ) -> Result<Option<GitOid>, StoreRefusal> {
        let mut verified = self
            .verified_additions
            .lock()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        let maximum_payload_bytes = self.node.service_config.fabric_stored_object_limit();
        let rest = (
            after.map_or(Bound::Unbounded, Bound::Excluded),
            Bound::Unbounded,
        );
        for &identity in offered.range(rest) {
            if !live() {
                return Err(StoreRefusal::RuntimeCheckpointRejected);
            }
            if identity.algorithm() != self.node.object_format {
                return Err(StoreRefusal::NativeObjectIdentityMismatch);
            }
            if inherited.is_some_and(|retained| retained.objects().contains(&identity))
                || verified.contains(&identity)
            {
                continue;
            }
            // Constant-memory verification covers large streamed blobs as well as
            // buffered objects. Every 64 KiB read checks the existing request budget.
            self.node.fabric.verify_object_integrity_bounded(
                identity,
                maximum_payload_bytes,
                live,
            )?;
            verified.insert(identity);
            if pause() {
                return Ok(Some(identity));
            }
        }
        if !live() {
            return Err(StoreRefusal::RuntimeCheckpointRejected);
        }
        Ok(None)
    }
}

impl ObjectPublicationFenceRefusal {
    pub(crate) fn into_node_refusal(self) -> NodeRefusal {
        let kind = match self {
            Self::Busy => std::io::ErrorKind::WouldBlock,
            Self::Io(error) => error.kind(),
        };
        NodeRefusal::from(StoreRefusal::StorageIo {
            operation: StorageOperation::PublishImmutableBody,
            kind,
        })
    }
}

impl OneNode {
    pub(crate) fn try_object_gc_lease(
        &self,
    ) -> Result<ObjectPublicationLease, ObjectPublicationFenceRefusal> {
        self.retire_finalized_object_publication();
        ObjectPublicationLease::deletion(self.fabric.root())
    }

    /// Releasing abandoned custody is legal only after the existing authority
    /// operation gate proves that its worker recovery/COMMIT has finalized.
    /// A busy gate conservatively defers release. New publications establish
    /// their own shared lease before starting any authority operation.
    pub(crate) fn retire_finalized_object_publication(&self) {
        let mut pending = self
            .pending_object_publication
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.authority.may_have_unfinalized_operation() {
            pending.take();
        }
    }

    #[cfg(test)]
    pub(crate) fn object_publication_custody(
        &self,
    ) -> Result<PublicationCustody<'_>, AdmissionError> {
        self.try_object_publication_custody().map_err(|_| {
            AdmissionError::AsyncProjectionUnavailable(RefusalCode::DurabilityProfileUnavailable)
        })
    }

    pub(crate) fn try_object_publication_custody(
        &self,
    ) -> Result<PublicationCustody<'_>, ObjectPublicationFenceRefusal> {
        let lease = self.try_object_publication_lease()?;
        self.retire_finalized_object_publication();
        Ok(PublicationCustody {
            node: self,
            lease: Some(lease),
            verified_additions: Mutex::new(BTreeSet::new()),
        })
    }

    /// Acquire shared publication custody, waiting cooperatively on the node's
    /// Asupersync runtime while a concurrent physical GC sweep holds the
    /// exclusive deletion lease (frankengit-i4ot). Bounded strictly by the
    /// request's own cancellation/deadline context and optional extra
    /// checkpoint; non-busy I/O failures fail closed immediately without
    /// waiting.
    pub(crate) async fn wait_object_publication_custody_in(
        &self,
        cx: &crate::FsqliteCx,
        extra_checkpoint: impl Fn() -> Result<(), RefusalCode>,
    ) -> Result<PublicationCustody<'_>, RefusalCode> {
        const INITIAL_BACKOFF: Duration = Duration::from_millis(1);
        const MAX_BACKOFF: Duration = Duration::from_millis(25);
        // Hard upper bound for callers without an attached request deadline so
        // no caller can wait indefinitely behind an external maintenance lock.
        const FALLBACK_MAX_WAIT: Duration = Duration::from_secs(10);
        let started_at = self.runtime.now();
        let mut backoff = INITIAL_BACKOFF;
        loop {
            match crate::checkpoint_pack_context(cx) {
                crate::PackContextCheckpoint::Live => {}
                crate::PackContextCheckpoint::Stopped {
                    budget_exhaustion: Some(fgit_runtime::Exhaustion::Deadline) | None,
                } => return Err(RefusalCode::CancellationInProgress),
                crate::PackContextCheckpoint::Stopped {
                    budget_exhaustion: Some(_),
                } => return Err(RefusalCode::ResourceBudgetExceeded),
            }
            extra_checkpoint()?;
            match self.try_object_publication_custody() {
                Ok(custody) => return Ok(custody),
                Err(ObjectPublicationFenceRefusal::Io(_)) => {
                    return Err(RefusalCode::DurabilityProfileUnavailable);
                }
                Err(ObjectPublicationFenceRefusal::Busy) => {}
            }
            let now = self.runtime.now();
            let step = if let Some(deadline) = cx
                .attached_native_cx()
                .and_then(|native| native.budget().deadline)
            {
                if now >= deadline {
                    return Err(RefusalCode::CancellationInProgress);
                }
                let remaining = Duration::from_nanos(deadline.duration_since(now));
                backoff.min(remaining)
            } else {
                let elapsed = Duration::from_nanos(now.duration_since(started_at));
                let Some(remaining) = FALLBACK_MAX_WAIT.checked_sub(elapsed) else {
                    return Err(RefusalCode::DurabilityProfileUnavailable);
                };
                if remaining.is_zero() {
                    return Err(RefusalCode::DurabilityProfileUnavailable);
                }
                backoff.min(remaining)
            };
            if step.is_zero() {
                return Err(RefusalCode::CancellationInProgress);
            }
            asupersync::time::sleep(now, step).await;
            backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
        }
    }

    pub(crate) fn try_object_publication_lease(
        &self,
    ) -> Result<ObjectPublicationLease, ObjectPublicationFenceRefusal> {
        ObjectPublicationLease::publication(self.fabric.root())
    }

    /// The public lower-level verified-publication entrypoint cannot bypass
    /// physical custody merely because its decision bytes have been sealed.
    /// Inspect each exact closure frame under the same lease held through CAS.
    pub(crate) async fn verify_publication_objects_in(
        &self,
        request: &NodeRequestContext,
        publication: &VerifiedPublication,
        authenticated: &AuthenticatedHead,
        custody: &PublicationCustody<'_>,
    ) -> Result<(), NodeRefusal> {
        if publication.batch().committed_rcrs.is_empty() {
            return Ok(());
        }
        let materialized = self
            .admission_materializer
            .materialize_exact_in(
                &self.authority,
                request.authority(),
                self.repository_id,
                publication.basis(),
                authenticated,
                &|| !request.is_live(),
            )
            .await?;
        let inherited = materialized.selected_closure().closure();
        for record in &publication.batch().committed_rcrs {
            if !request.is_live() {
                return Err(StoreRefusal::RuntimeCheckpointRejected.into());
            }
            let key = admission_immutable_key(
                ADMISSION_CLOSURE_KEY_PREFIX,
                self.repository_id,
                record.object_closure_root,
            )
            .map_err(AdmissionMaterializationRefusal::Key)?;
            let read =
                AsyncAuthorityStore::read_immutable(&self.authority, request.authority(), &key)
                    .await
                    .map_err(AdmissionMaterializationRefusal::Authority)?;
            let ImmutableRead::Present(frame) = read else {
                return Err(AdmissionMaterializationRefusal::ImmutableAbsent(
                    record.object_closure_root,
                )
                .into());
            };
            let closure =
                decode_body::<PermittedObjectClosure>(&frame, fgit_codec::DecodeLimits::DEFAULT)
                    .map_err(AdmissionMaterializationRefusal::CanonicalFrame)?;
            let observed =
                fgit_admission::object_closure_root(materialized.root_layout(), &closure)
                    .map_err(AdmissionMaterializationRefusal::CanonicalRoot)?;
            if observed != record.object_closure_root {
                return Err(NodeRefusal::PublicationBasisUnbound);
            }
            custody.verify_additions(closure.objects(), Some(inherited), &mut || {
                request.is_live()
            })?;
        }
        Ok(())
    }
}
