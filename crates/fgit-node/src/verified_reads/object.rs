//! Standalone proofs of cumulative admitted object membership.
//!
//! The current proof carries a complete commit-record commitment and ordered
//! absence neighbours. It is available only to callers authorized for the
//! complete repository, with no canonical or caller-supplied hide rules.

use super::{DisclosureScope, VerifiedReadServingRefusal};
use crate::{
    AdmissionMaterializationRefusal, NodeRequestContext, OneNode, PackContextCheckpoint,
    checkpoint_pack_context,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};
use fgit_verified_read::{
    ReadResponse, VerifiedReadCapability, VerifiedReadEnvelopeV2, VerifiedReadRefusal,
    object::{VerifiedObjectRefusal, verify_object_against_head_while},
};
use fgit_wire::visibility::RefVisibility;

/// A refusal before a standalone object proof can be disclosed.
#[derive(Debug)]
pub enum VerifiedObjectReadRefusal {
    InvalidObject,
    State(CellRefusal),
    Cancelled,
    ObjectUnavailable,
    SnapshotMoved,
    UnsupportedLayout,
    BoundExceeded(&'static str),
    Materialization(Box<AdmissionMaterializationRefusal>),
    ObjectProof(Box<VerifiedReadServingRefusal>),
    Proof(Box<VerifiedReadRefusal>),
}

impl std::fmt::Display for VerifiedObjectReadRefusal {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "verified object read refused: {self:?}")
    }
}

impl std::error::Error for VerifiedObjectReadRefusal {}

fn checkpoint(request: &NodeRequestContext) -> Result<(), VerifiedObjectReadRefusal> {
    if matches!(
        checkpoint_pack_context(request.authority()),
        PackContextCheckpoint::Stopped { .. }
    ) {
        Err(VerifiedObjectReadRefusal::Cancelled)
    } else {
        Ok(())
    }
}

fn proof_refusal(error: VerifiedReadServingRefusal) -> VerifiedObjectReadRefusal {
    match error {
        VerifiedReadServingRefusal::VerifiedRead(error)
            if *error == VerifiedReadRefusal::ObjectNotFoundOrUnauthorized =>
        {
            VerifiedObjectReadRefusal::ObjectUnavailable
        }
        other => VerifiedObjectReadRefusal::ObjectProof(Box::new(other)),
    }
}

impl OneNode {
    /// Prove whether one exact native Git object ID belongs to the cumulative
    /// admitted object set at an independently selected current authority head.
    ///
    /// The caller authenticates complete repository proof-read permission.
    /// Both its deny-only policy and the selected canonical hidden-ref policy
    /// must have no rules. Merely checking current ref tips would expose
    /// hidden-only descendants, deleted historical tips, or ordered neighbours
    /// in this cumulative set. Every nonempty policy refuses every object with
    /// the same unavailable result before lookup, head comparison or layout
    /// reporting, even if its rules currently hide no existing reference.
    ///
    /// The proof includes the selected commit record's transaction and
    /// principal-snapshot IDs and commitment roots. It establishes cumulative
    /// admission only: it does not establish reachability from a visible ref,
    /// readability of a placement, object type, contents or current freshness.
    /// Unsupported layouts refuse without staging, migration or fallback.
    pub async fn verified_object_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        oid: &GitOid,
        expected_head: RepositoryAuthorityHeadId,
    ) -> Result<VerifiedReadEnvelopeV2, VerifiedObjectReadRefusal> {
        checkpoint(request)?;
        if !visibility.is_empty() {
            return Err(VerifiedObjectReadRefusal::ObjectUnavailable);
        }
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(VerifiedObjectReadRefusal::State)?;
        let selected = self.materialize_admission_in(request).await;
        checkpoint(request)?;
        let materialized = selected
            .map_err(|error| VerifiedObjectReadRefusal::Materialization(Box::new(error)))?;
        if !materialized.snapshot().hidden_refs.is_empty() {
            return Err(VerifiedObjectReadRefusal::ObjectUnavailable);
        }
        if oid.algorithm() != self.object_format {
            return Err(VerifiedObjectReadRefusal::InvalidObject);
        }
        if materialized.basis().id() != expected_head {
            return Err(VerifiedObjectReadRefusal::SnapshotMoved);
        }
        if !materialized
            .root_layout()
            .commits_authority_object_closure_merkle()
        {
            return Err(VerifiedObjectReadRefusal::UnsupportedLayout);
        }
        let scope = DisclosureScope {
            snapshot: &materialized.snapshot().hidden_refs,
            current: visibility,
            snapshot_refs: &materialized.snapshot().refs,
        };
        checkpoint(request)?;
        let proof = self
            .serve_object_verified_read_in(
                request,
                &materialized,
                &scope,
                VerifiedReadCapability::EnvelopeV2,
                *oid,
            )
            .await;
        checkpoint(request)?;
        let ReadResponse::VerifiedV2(envelope) = proof.map_err(proof_refusal)? else {
            return Err(VerifiedObjectReadRefusal::UnsupportedLayout);
        };
        // Verification uses the caller's original pin and query. The helper
        // also enforces the shared complete-frame bound and checks
        // cancellation between bounded verification steps.
        verify_object_against_head_while(expected_head, *oid, &envelope, &|| {
            checkpoint(request).is_ok()
        })
        .map_err(|error| match error {
            VerifiedObjectRefusal::Cancelled => VerifiedObjectReadRefusal::Cancelled,
            VerifiedObjectRefusal::BoundExceeded(reason) => {
                VerifiedObjectReadRefusal::BoundExceeded(reason)
            }
            VerifiedObjectRefusal::Proof(error) => VerifiedObjectReadRefusal::Proof(error),
            _ => VerifiedObjectReadRefusal::Proof(Box::new(VerifiedReadRefusal::ProofRejected)),
        })?;
        checkpoint(request)?;
        Ok(*envelope)
    }
}
