//! Standalone proofs of cumulative admitted object membership.
//!
//! The current proof carries a complete commit-record commitment and ordered
//! absence neighbours. It is available only to callers authorized for the
//! complete repository, with no canonical or caller-supplied hide rules.

use super::{DisclosureScope, VerifiedReadServingRefusal};
use crate::upload_visibility::{BundleVisibleGraph, bundle_visible_graph_bounded};
use crate::{
    AdmissionMaterializationRefusal, MaterializedAdmission, NodeRequestContext, OneNode,
    PackContextCheckpoint, VerifiedFabricPackSource, checkpoint_pack_context,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};
use fgit_verified_read::{
    ObjectDisclosurePolicy, ReadResponse, RefDisclosurePolicy, VerifiedReadCapability,
    VerifiedReadEnvelopeV2, VerifiedReadRefusal,
    object::{VerifiedObjectRefusal, verify_object_against_head_while},
};
use fgit_wire::visibility::RefVisibility;
use std::cell::Cell;
use std::collections::BTreeSet;

/// An unknown query and a hidden admitted object must be indistinguishable.
/// A partial view therefore permits positive answers only for reachable OIDs.
/// Absence can be disclosed when the complete admitted set is visible; its
/// ordered neighbours still pass the same policy individually.
pub(super) struct ObjectDisclosureScope<'a> {
    visible: &'a BTreeSet<GitOid>,
    complete: bool,
}

impl<'a> ObjectDisclosureScope<'a> {
    pub(super) fn new(visible: &'a BTreeSet<GitOid>, admitted: &BTreeSet<GitOid>) -> Self {
        Self {
            visible,
            complete: visible == admitted,
        }
    }
}

impl ObjectDisclosurePolicy for ObjectDisclosureScope<'_> {
    fn permits_object_disclosure(&self, oid: &GitOid) -> bool {
        self.complete || self.visible.contains(oid)
    }
}

/// Reuse the production native graph owner, including its required edge kinds,
/// gitlink exclusion, object-byte/entry/edge limits and request cancellation.
/// The cumulative admitted set constrains every edge; storage is never searched
/// merely because a caller knows an otherwise undisclosed object identifier.
pub(super) fn visible_graph(
    node: &OneNode,
    request: &NodeRequestContext,
    materialized: &MaterializedAdmission,
    scope: &DisclosureScope<'_>,
) -> Result<BundleVisibleGraph, VerifiedReadServingRefusal> {
    let live = || request.is_live();
    let exhaustion = Cell::new(None);
    let source = VerifiedFabricPackSource {
        fabric: &node.fabric,
        object_format: node.object_format,
        maximum_object_bytes: node
            .selected_pack_limits
            .max_object_bytes
            .min(usize::try_from(node.max_object_bytes).unwrap_or(usize::MAX)),
        database_context: request.authority(),
        database_exhaustion: &exhaustion,
        session_is_live: Some(&live),
    };
    let roots = materialized
        .snapshot()
        .refs
        .iter()
        .filter(|(name, _)| scope.permits_ref_disclosure(name))
        .map(|(_, oid)| *oid);
    let graph = bundle_visible_graph_bounded(
        &source,
        materialized.selected_closure().closure(),
        roots,
        &node.selected_pack_limits,
        usize::MAX,
    )
    .map_err(|error| VerifiedReadServingRefusal::ObjectDisclosure(Box::new(error)))?;
    checkpoint_disclosure(request)?;
    Ok(graph)
}

/// Generic current and snapshot object responses retain the original request
/// through graph traversal and proof construction, including unrestricted reads.
pub(super) fn checkpoint_disclosure(
    request: &NodeRequestContext,
) -> Result<(), VerifiedReadServingRefusal> {
    if request.is_live() {
        Ok(())
    } else {
        Err(VerifiedReadServingRefusal::ObjectDisclosure(Box::new(
            crate::NodePackMaterializationRefusal::Pack(Box::new(
                fgit_pack::PackError::DeadlineExceeded.into(),
            )),
        )))
    }
}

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
            current_canonical: None,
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
