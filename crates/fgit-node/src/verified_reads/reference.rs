//! Exact ref inclusion or authorized absence under an independently supplied
//! head. The existing canonical proof owner checks every disclosed neighbour.
use super::{DisclosureScope, VerifiedReadServingRefusal};
use crate::{
    AdmissionMaterializationRefusal, NodeRequestContext, OneNode, PackContextCheckpoint,
    checkpoint_pack_context,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{RefName, RepositoryAuthorityHeadId};
use fgit_verified_read::{
    PinnedAuthorityHead, ReadResponse, RefDisclosurePolicy, VerifiedReadAnswer,
    VerifiedReadCapability, VerifiedReadEnvelope, VerifiedReadRefusal, verify_envelope,
};
use fgit_wire::visibility::RefVisibility;

/// A refusal before a standalone ref proof can be disclosed.
#[derive(Debug)]
pub enum VerifiedRefReadRefusal {
    InvalidReference,
    State(CellRefusal),
    Cancelled,
    RefUnavailable,
    SnapshotMoved,
    UnsupportedLayout,
    Materialization(Box<AdmissionMaterializationRefusal>),
    RefProof(Box<VerifiedReadServingRefusal>),
    Proof(Box<VerifiedReadRefusal>),
}
impl std::fmt::Display for VerifiedRefReadRefusal {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "verified ref read refused: {self:?}")
    }
}
impl std::error::Error for VerifiedRefReadRefusal {}

fn checkpoint(request: &NodeRequestContext) -> Result<(), VerifiedRefReadRefusal> {
    if matches!(
        checkpoint_pack_context(request.authority()),
        PackContextCheckpoint::Stopped { .. }
    ) {
        Err(VerifiedRefReadRefusal::Cancelled)
    } else {
        Ok(())
    }
}

fn proof_refusal(error: VerifiedReadServingRefusal) -> VerifiedRefReadRefusal {
    match error {
        VerifiedReadServingRefusal::VerifiedRead(error)
            if *error == VerifiedReadRefusal::RefNotFoundOrUnauthorized =>
        {
            // A hidden query and a hidden bracketing witness share this refusal.
            VerifiedRefReadRefusal::RefUnavailable
        }
        other => VerifiedRefReadRefusal::RefProof(Box::new(other)),
    }
}

impl OneNode {
    /// Read one exact full refs/* name as a canonical inclusion or absence
    /// proof. The caller authenticates repository proof-read permission and
    /// supplies its own trusted head; the response never chooses that pin.
    ///
    /// One materialization supplies the head, current hide policy, configuration
    /// and proof. A missing visible ref succeeds only with a complete ordered
    /// absence witness. Hidden queried refs and hidden neighbours needed by an
    /// absence proof refuse identically, without disclosing a partial proof.
    /// Legacy root layouts refuse; this method never stages or migrates data.
    pub async fn verified_ref_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        reference: &RefName,
        expected_head: RepositoryAuthorityHeadId,
    ) -> Result<VerifiedReadEnvelope, VerifiedRefReadRefusal> {
        checkpoint(request)?;
        if !reference.as_bytes().starts_with(b"refs/") || reference.as_bytes().len() > 1024 {
            return Err(VerifiedRefReadRefusal::InvalidReference);
        }
        if visibility.hides(reference.as_bytes()) {
            return Err(VerifiedRefReadRefusal::RefUnavailable);
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(VerifiedRefReadRefusal::State)?;
        let selected = self.materialize_admission_in(request).await;
        checkpoint(request)?;
        let materialized =
            selected.map_err(|error| VerifiedRefReadRefusal::Materialization(Box::new(error)))?;
        let scope = DisclosureScope {
            snapshot: &materialized.snapshot().hidden_refs,
            current: visibility,
            snapshot_refs: &materialized.snapshot().refs,
        };
        if !scope.permits_ref_disclosure(reference) {
            return Err(VerifiedRefReadRefusal::RefUnavailable);
        }
        if materialized.basis().id() != expected_head {
            return Err(VerifiedRefReadRefusal::SnapshotMoved);
        }
        if !materialized
            .root_layout()
            .admits_ref_state_membership_proof()
        {
            return Err(VerifiedRefReadRefusal::UnsupportedLayout);
        }
        let proof = self
            .serve_ref_verified_read_in(
                request,
                &materialized,
                &scope,
                VerifiedReadCapability::EnvelopeV1,
                reference.clone(),
            )
            .await;
        checkpoint(request)?;
        let ReadResponse::Verified(envelope) = proof.map_err(proof_refusal)? else {
            return Err(VerifiedRefReadRefusal::UnsupportedLayout);
        };
        let matching = match envelope.answer() {
            VerifiedReadAnswer::RefMembership { name, oid, .. } => {
                name == reference && oid.algorithm() == self.object_format
            }
            VerifiedReadAnswer::AuthorizedRefAbsence { absence, .. } => absence.name() == reference,
            _ => false,
        };
        if !matching {
            return Err(VerifiedRefReadRefusal::Proof(Box::new(
                VerifiedReadRefusal::ProofRejected,
            )));
        }
        // This server-side check cannot replace independent client verification.
        // Its pin comes from the exact authenticated selection, already compared
        // with the caller's expected head, never from an unrelated later read.
        verify_envelope(
            &PinnedAuthorityHead::new(materialized.basis().body().clone()),
            &envelope,
        )
        .map_err(|error| VerifiedRefReadRefusal::Proof(Box::new(error)))?;
        checkpoint(request)?;
        Ok(*envelope)
    }
}
