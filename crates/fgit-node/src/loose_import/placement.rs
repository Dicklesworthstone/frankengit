//! Import placement through bounded, fully settled object batches.
//!
//! One batch at a time is in flight: staged, with its files syncing in the
//! background and no name linked. It is settled before the next batch stages
//! and before placement returns, so reading, hashing and sealing the next
//! batch overlaps that sync (frankengit-ai60). Durable imports retain synced
//! batches without linking them until ordinary admission prepares a commit;
//! the standalone staging API keeps its established placement behavior.
use super::{ImportControl, LooseGitImportRefusal, OneNode};
use crate::receive_staging::ReceiveStaging;
use crate::{NodeRefusal, OBJECT_CODEC_NAMESPACE};
use fgit_crypto::IdentifiedGitObject;
use fgit_object_fabric::fabric::{PlacementAdmission, VerifiedObject};
use fgit_object_fabric::local::{
    BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES, BATCH_SEGMENT_MAX_PAYLOAD_BYTES,
    BATCH_SEGMENT_MAX_RECORDS, StagedBatch,
};
use fgit_resource::{Grade, LeakDisposition, ObligationLedger, RegionId, ResourceVector};
use fgit_types::GitOid;

const CHUNK_OBJECTS: usize = 256;
const CHUNK_BYTES: usize = 8 * 1024 * 1024;
/// Minimum total object count at which bulk local imports switch from loose
/// per-object files to durable immutable batch segments (analogous to upstream
/// Git's `transfer.unpackLimit`; avoids tiny-segment fragmentation on small
/// imports while eliminating thousands of per-object `fsync`s on bulk imports).
pub(super) const SEGMENT_BATCH_MIN_OBJECTS: usize = 64;
pub(super) const SEGMENT_ESTIMATED_OVERHEAD_PER_OBJECT: usize = 512;
pub(super) const SEGMENT_TARGET_ENCODED_BYTES: usize = 14 * 1024 * 1024;

pub(super) struct Placements<'a> {
    node: &'a OneNode,
    objects: Vec<VerifiedObject>,
    bytes: usize,
    in_flight: Option<InFlight>,
    deferred: Option<&'a ReceiveStaging>,
    segment_batches: bool,
}

/// A staged batch and the ledger holding its reservations.
struct InFlight {
    batch: StagedBatch,
    ledger: ObligationLedger,
}

impl<'a> Placements<'a> {
    pub(super) const fn new(node: &'a OneNode) -> Self {
        Self {
            node,
            objects: Vec::new(),
            bytes: 0,
            in_flight: None,
            deferred: None,
            segment_batches: false,
        }
    }

    pub(super) const fn with_deferred(mut self, staging: Option<&'a ReceiveStaging>) -> Self {
        self.deferred = staging;
        self
    }

    pub(super) const fn with_segment_batches(mut self, enabled: bool) -> Self {
        self.segment_batches = enabled;
        self
    }

    pub(super) fn prepare(
        &mut self,
        length: usize,
        control: &ImportControl<'_>,
    ) -> Result<(), LooseGitImportRefusal> {
        control.checkpoint()?;
        if self.segment_batches {
            if self.objects.is_empty() {
                return Ok(());
            }
            let max_raw = BATCH_SEGMENT_MAX_PAYLOAD_BYTES as usize;
            let next_raw = self.bytes.saturating_add(length);
            let next_est = self
                .objects
                .len()
                .saturating_add(1)
                .saturating_mul(SEGMENT_ESTIMATED_OVERHEAD_PER_OBJECT)
                .saturating_add(next_raw);
            if self.objects.len() == BATCH_SEGMENT_MAX_RECORDS
                || next_raw > max_raw
                || next_est > SEGMENT_TARGET_ENCODED_BYTES
            {
                self.flush(control)?;
            }
            return Ok(());
        }
        if self.objects.len() == CHUNK_OBJECTS || length > CHUNK_BYTES.saturating_sub(self.bytes) {
            self.flush(control)?;
        }
        Ok(())
    }
}
fn node_error(error: NodeRefusal) -> LooseGitImportRefusal {
    LooseGitImportRefusal::Node(Box::new(error))
}

impl Placements<'_> {
    #[cfg(test)]
    pub(super) fn push(
        &mut self,
        expected: GitOid,
        object: IdentifiedGitObject,
        control: &ImportControl<'_>,
    ) -> Result<(), LooseGitImportRefusal> {
        self.push_observing(expected, object, control, None)
    }

    /// Observe the exact strong payload proof of the selected import body.
    /// Optional representations must agree with it even when another source
    /// provides the same native ID. This observer has no placement authority.
    pub(super) fn push_observing(
        &mut self,
        expected: GitOid,
        object: IdentifiedGitObject,
        control: &ImportControl<'_>,
        mut observe: Option<&mut dyn FnMut(GitOid, [u8; 32])>,
    ) -> Result<(), LooseGitImportRefusal> {
        self.prepare(object.body().len(), control)?;
        let single_object_limit = if self.segment_batches {
            BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES
        } else {
            CHUNK_BYTES
        };
        if object.body().len() > single_object_limit {
            if let Some(staging) = self.deferred {
                // Large objects must use the same private custody as ordinary
                // chunks; the direct placement fast path would leak them on
                // a later admission refusal. Drain the earlier sync first.
                self.settle(control)?;
                let verified = self.verify(expected, object)?;
                if let Some(observe) = &mut observe {
                    observe(expected, verified.envelope().payload_commitment());
                }
                let result = staging.stage(self.node, &[verified], &mut || control.is_live());
                return control.after(result, node_error);
            }
            let kind = object.kind();
            if let Some(observe) = &mut observe
                && let Some(commitment) = super::captured_payload_commitment(kind, object.body())
            {
                observe(expected, commitment);
            }
            let stored = self
                .node
                .put_git_object(kind, object.into_body())
                .map_err(node_error)?;
            if stored.identity() != expected {
                return Err(LooseGitImportRefusal::ObjectIdentityMismatch {
                    expected,
                    observed: stored.identity(),
                });
            }
            return control.checkpoint();
        }
        let verified = self.verify(expected, object)?;
        if let Some(observe) = &mut observe {
            observe(expected, verified.envelope().payload_commitment());
        }
        self.bytes += verified.payload().len();
        self.objects.push(verified);
        Ok(())
    }

    fn verify(
        &self,
        expected: GitOid,
        object: IdentifiedGitObject,
    ) -> Result<VerifiedObject, LooseGitImportRefusal> {
        let offered = object.body().len() as u64;
        if offered > self.node.max_object_bytes {
            return Err(node_error(NodeRefusal::ObjectTooLarge {
                offered,
                maximum: self.node.max_object_bytes,
            }));
        }
        // The custody read computed this identity from these exact bytes.
        if object.identity() != expected {
            return Err(LooseGitImportRefusal::ObjectIdentityMismatch {
                expected,
                observed: object.identity(),
            });
        }
        // Byte-identical to the established single-object envelope. Tests pin
        // all envelope fields as well as native identities and stored payloads.
        VerifiedObject::seal(
            self.node.namespace.clone(),
            object,
            OBJECT_CODEC_NAMESPACE.to_vec(),
            &self.node.segment_limits,
        )
        .map_err(|e| node_error(NodeRefusal::from(e)))
    }

    /// Settles the batch in flight, then stages the pending objects as the
    /// next batch in flight. Nothing staged here is durable until
    /// [`Self::finish`].
    pub(super) fn flush(
        &mut self,
        control: &ImportControl<'_>,
    ) -> Result<(), LooseGitImportRefusal> {
        control.checkpoint()?;
        self.settle(control)?;
        if self.objects.is_empty() {
            return Ok(());
        }
        let reserved_bytes = self
            .objects
            .iter()
            .map(|o| (o.payload().len() as u64).max(1))
            .sum();
        let resources = ResourceVector::from_grades(&[
            (Grade::Bytes, reserved_bytes),
            (Grade::Objects, self.objects.len() as u64),
        ]);
        let pending_objects = std::mem::take(&mut self.objects);
        self.bytes = 0;
        if self.segment_batches {
            let mut is_live = || control.is_live();
            if let Some(staging) = self.deferred {
                let staged =
                    crate::receive_staging::retry_while_staging_busy(&mut is_live, |live| {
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
                        match self.node.fabric.stage_synced_segment_if_absent(
                            &pending_objects,
                            PlacementAdmission::new(&ledger, grant),
                            live,
                        ) {
                            Ok(segment) => Ok((ledger, segment)),
                            Err(error) => {
                                if !ledger.close().is_quiescent() {
                                    return Err(NodeRefusal::ResourceContainment);
                                }
                                Err(NodeRefusal::from(error))
                            }
                        }
                    });
                return match staged {
                    Ok(pair) => control.after(staging.retain_synced_segment(pair), node_error),
                    Err(error) => control.after(Err(error), node_error),
                };
            }
            let result = crate::receive_staging::retry_while_staging_busy(&mut is_live, |live| {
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
                let outcome = self.node.fabric.put_segment_batch_if_absent(
                    &pending_objects,
                    PlacementAdmission::new(&ledger, grant),
                    live,
                );
                if !ledger.close().is_quiescent() {
                    return Err(NodeRefusal::ResourceContainment);
                }
                outcome.map(|_| ()).map_err(NodeRefusal::from)
            });
            return control.after(result, node_error);
        }
        let ledger = ObligationLedger::root(
            RegionId::new(1),
            LeakDisposition::RecordAndContinue,
            resources,
        );
        let grant = match ledger.grant(resources) {
            Ok(grant) => grant,
            Err(error) => {
                let closed = ledger.close();
                if !closed.is_quiescent() {
                    return Err(node_error(NodeRefusal::ResourceContainment));
                }
                return Err(node_error(NodeRefusal::from(error)));
            }
        };
        let staged = self.node.fabric.stage_batch_if_absent(
            pending_objects,
            PlacementAdmission::new(&ledger, grant),
            &mut || control.is_live(),
        );
        match staged {
            Ok(batch) => {
                self.in_flight = Some(InFlight { batch, ledger });
                Ok(())
            }
            Err(error) => {
                if !ledger.close().is_quiescent() {
                    return Err(node_error(NodeRefusal::ResourceContainment));
                }
                control.after(Err(error), |e| node_error(NodeRefusal::from(e)))
            }
        }
    }

    /// Settles every pending batch. Standalone staging places durable immutable
    /// names; deferred staging retains synced private custody for admission.
    pub(super) fn finish(
        &mut self,
        control: &ImportControl<'_>,
    ) -> Result<(), LooseGitImportRefusal> {
        self.flush(control)?;
        self.settle(control)
    }

    /// Settles a batch left in flight by `refusal`: waits for its syncs and
    /// aborts its reservations, linking nothing. A leaked reservation, then a
    /// refused abort, outranks `refusal`, as in a single batch placement.
    pub(super) fn abandon(&mut self, refusal: LooseGitImportRefusal) -> LooseGitImportRefusal {
        let Some(InFlight { batch, ledger }) = self.in_flight.take() else {
            return refusal;
        };
        let aborted = batch.abandon();
        if !ledger.close().is_quiescent() {
            return node_error(NodeRefusal::ResourceContainment);
        }
        aborted.map_or_else(|error| node_error(NodeRefusal::from(error)), |()| refusal)
    }

    /// Waits for the batch in flight to sync, then either transfers private
    /// custody to admission or links names for the standalone staging API.
    fn settle(&mut self, control: &ImportControl<'_>) -> Result<(), LooseGitImportRefusal> {
        let Some(InFlight { batch, ledger }) = self.in_flight.take() else {
            return Ok(());
        };
        if let Some(staging) = self.deferred {
            return match batch.synchronize(&mut || control.is_live()) {
                Ok(batch) => control.after(staging.retain_synced((ledger, batch)), node_error),
                Err(error) => {
                    if !ledger.close().is_quiescent() {
                        return Err(node_error(NodeRefusal::ResourceContainment));
                    }
                    control.after(Err(error), |error| node_error(NodeRefusal::from(error)))
                }
            };
        }
        let result = self
            .node
            .fabric
            .publish_staged_batch(batch, &mut || control.is_live());
        if !ledger.close().is_quiescent() {
            return Err(node_error(NodeRefusal::ResourceContainment));
        }
        control.after(result, |e| node_error(NodeRefusal::from(e)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
