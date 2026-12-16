//! Standalone proofs of canonical forge-position membership and authorized
//! ordered absence directly pinned to `RepositoryAuthorityHeadBody::forge_position_root`.
//!
//! Because ordered absence reveals neighbouring stream labels in the canonical
//! forge-position map, forge-position proofs are served only to callers
//! authorized for the complete repository with no canonical or caller-supplied
//! hide rules.

use super::{
    DisclosureScope, VerifiedReadServingRefusal, ensure_forge_position_proof_layout, object,
};
use crate::{
    AdmissionMaterializationRefusal, MaterializedAdmission, NodeRequestContext, OneNode,
    PackContextCheckpoint, checkpoint_pack_context,
};
use fgit_crypto::{
    ForgePositionLeafV2, ForgePositionNonMembershipProofV2, forge_position_membership_proof_v2,
    forge_position_non_membership_proof_v2,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{AsciiSlug, RepositoryAuthorityHeadId};
use fgit_verified_read::{
    ForgePositionDisclosurePolicy, ReadResponse, UnprovenReadAnswer, VERIFIED_READ_ENVELOPE_V1,
    VerifiedReadAnswerV2, VerifiedReadCapability, VerifiedReadEnvelopeV2, VerifiedReadRefusal,
    VerifiedReadResponseMode, authorize_forge_position_absence,
    authorize_forge_position_absence_witness,
    forge_position::{VerifiedForgePositionRefusal, verify_forge_position_against_head_while},
    negotiate_response_mode,
};
use fgit_wire::visibility::RefVisibility;

/// Disclosure gate for canonical forge-position streams.
///
/// Only callers with an unrestricted repository scope (no snapshot, caller, or
/// current-canonical hidden-ref rules) may inspect forge-position proofs or
/// ordered absence neighbours. Any restricted scope refuses every stream with
/// the uniform unavailable refusal before inspecting the forge-position map.
struct ForgePositionDisclosureScope {
    unrestricted: bool,
}

impl ForgePositionDisclosureScope {
    fn from_scope(scope: &DisclosureScope<'_>) -> Self {
        Self {
            unrestricted: scope.is_unrestricted(),
        }
    }
}

impl ForgePositionDisclosurePolicy for ForgePositionDisclosureScope {
    fn permits_forge_position_disclosure(&self, _stream: &AsciiSlug) -> bool {
        self.unrestricted
    }
}

/// Every stream label an ordered forge-position absence proof would put on the wire.
///
/// Exhaustive without a wildcard so any future proof variant must explicitly
/// register its disclosed neighbours beside authorization.
fn disclosed_absence_neighbours(proof: &ForgePositionNonMembershipProofV2) -> Vec<AsciiSlug> {
    match proof {
        ForgePositionNonMembershipProofV2::EmptyState => Vec::new(),
        ForgePositionNonMembershipProofV2::BeforeFirst { first } => vec![first.entry().stream()],
        ForgePositionNonMembershipProofV2::AfterLast { last } => vec![last.entry().stream()],
        ForgePositionNonMembershipProofV2::Between {
            predecessor,
            successor,
        } => vec![predecessor.entry().stream(), successor.entry().stream()],
    }
}

fn authorize_disclosed_neighbours<P>(
    policy: &P,
    proof: &ForgePositionNonMembershipProofV2,
) -> Result<(), VerifiedReadServingRefusal>
where
    P: ForgePositionDisclosurePolicy + ?Sized,
{
    for neighbour in disclosed_absence_neighbours(proof) {
        if !policy.permits_forge_position_disclosure(&neighbour) {
            return Err(VerifiedReadServingRefusal::VerifiedRead(Box::new(
                VerifiedReadRefusal::ForgePositionNotFoundOrUnauthorized,
            )));
        }
    }
    authorize_forge_position_absence_witness(policy, proof)
        .map_err(|refusal| VerifiedReadServingRefusal::VerifiedRead(Box::new(refusal)))
}

/// A refusal before a standalone forge-position proof can be disclosed.
#[derive(Debug)]
pub enum VerifiedForgePositionReadRefusal {
    InvalidStream,
    State(CellRefusal),
    Cancelled,
    ForgePositionUnavailable,
    SnapshotMoved,
    UnsupportedLayout,
    BoundExceeded(&'static str),
    Materialization(Box<AdmissionMaterializationRefusal>),
    ForgePositionProof(Box<VerifiedReadServingRefusal>),
    Proof(Box<VerifiedReadRefusal>),
}

impl std::fmt::Display for VerifiedForgePositionReadRefusal {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "verified forge position read refused: {self:?}")
    }
}

impl std::error::Error for VerifiedForgePositionReadRefusal {}

fn checkpoint(request: &NodeRequestContext) -> Result<(), VerifiedForgePositionReadRefusal> {
    if matches!(
        checkpoint_pack_context(request.authority()),
        PackContextCheckpoint::Stopped { .. }
    ) {
        Err(VerifiedForgePositionReadRefusal::Cancelled)
    } else {
        Ok(())
    }
}

fn proof_refusal(error: VerifiedReadServingRefusal) -> VerifiedForgePositionReadRefusal {
    match error {
        VerifiedReadServingRefusal::VerifiedRead(error)
            if *error == VerifiedReadRefusal::ForgePositionNotFoundOrUnauthorized =>
        {
            VerifiedForgePositionReadRefusal::ForgePositionUnavailable
        }
        VerifiedReadServingRefusal::ForgePositionLayoutUnavailable { .. } => {
            VerifiedForgePositionReadRefusal::UnsupportedLayout
        }
        VerifiedReadServingRefusal::ObjectDisclosure(_) => {
            VerifiedForgePositionReadRefusal::Cancelled
        }
        VerifiedReadServingRefusal::Materialization(ref refusal)
            if matches!(
                refusal.as_ref(),
                AdmissionMaterializationRefusal::Delivery(err)
                    if matches!(
                        err.as_ref(),
                        fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                            fgit_types::RefusalCode::CancellationInProgress
                        )
                    )
            ) =>
        {
            VerifiedForgePositionReadRefusal::Cancelled
        }
        other => VerifiedForgePositionReadRefusal::ForgePositionProof(Box::new(other)),
    }
}

impl OneNode {
    pub(super) async fn serve_forge_position_verified_read_in(
        &self,
        request: &NodeRequestContext,
        materialized: &MaterializedAdmission,
        scope: &DisclosureScope<'_>,
        capability: VerifiedReadCapability,
        stream: AsciiSlug,
    ) -> Result<ReadResponse, VerifiedReadServingRefusal> {
        object::checkpoint_disclosure(request)?;
        let disclosed = ForgePositionDisclosureScope::from_scope(scope);
        // Disclosure authorization precedes inspecting or loading forge-position
        // state so a hidden-ref caller cannot distinguish present streams, absent
        // streams, or layout capabilities.
        if !disclosed.permits_forge_position_disclosure(&stream) {
            return Err(VerifiedReadServingRefusal::VerifiedRead(Box::new(
                VerifiedReadRefusal::ForgePositionNotFoundOrUnauthorized,
            )));
        }

        let head = materialized.basis().body().clone();
        let mode = negotiate_response_mode(capability);
        let is_cancelled = || !request.is_live();

        // Fail closed on V1 capability and unsupported V2 layouts BEFORE
        // loading forge positions so legacy repositories never run a bounded
        // history bootstrap walk only to refuse the proof layout.
        let (configuration, state) = match mode {
            VerifiedReadResponseMode::EnvelopeV1 => {
                return Err(VerifiedReadServingRefusal::VerifiedRead(Box::new(
                    VerifiedReadRefusal::UnsupportedEnvelopeVersion {
                        observed: VERIFIED_READ_ENVELOPE_V1,
                    },
                )));
            }
            VerifiedReadResponseMode::EnvelopeV2 => {
                let configuration = self
                    .verified_read_configuration_in(request, &head.configuration_root)
                    .await?;
                ensure_forge_position_proof_layout(&configuration)?;
                object::checkpoint_disclosure(request)?;
                let state = fgit_admission::merge::native::load_forge_positions_for_layout_in(
                    &self.authority,
                    request.authority(),
                    materialized.basis(),
                    configuration.root_layout(),
                    &is_cancelled,
                )
                .await
                .map_err(|error| {
                    VerifiedReadServingRefusal::Materialization(Box::new(
                        AdmissionMaterializationRefusal::Delivery(Box::new(error)),
                    ))
                })?;
                (Some(configuration), state)
            }
            VerifiedReadResponseMode::Unproven => {
                let state = fgit_admission::merge::native::load_forge_positions_in(
                    &self.authority,
                    request.authority(),
                    materialized.basis(),
                    &is_cancelled,
                )
                .await
                .map_err(|error| {
                    VerifiedReadServingRefusal::Materialization(Box::new(
                        AdmissionMaterializationRefusal::Delivery(Box::new(error)),
                    ))
                })?;
                (None, state)
            }
        };
        object::checkpoint_disclosure(request)?;

        let leaves = state
            .entries()
            .iter()
            .map(|entry| {
                ForgePositionLeafV2::try_new(
                    entry.stream(),
                    entry.predecessor_position(),
                    entry.event_count(),
                    entry.event_batch_root(),
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|refusal| {
                VerifiedReadServingRefusal::VerifiedRead(Box::new(
                    VerifiedReadRefusal::ForgePositionLayout(Box::new(refusal)),
                ))
            })?;
        let found = leaves
            .iter()
            .copied()
            .find(|candidate| candidate.stream() == stream);

        let response = match (found, configuration) {
            (Some(entry), None) => Ok(ReadResponse::Unproven(Box::new(
                UnprovenReadAnswer::ForgePosition {
                    stream,
                    entry: Some(entry),
                },
            ))),
            (Some(entry), Some(configuration)) => {
                let (bound_entry, proof) = forge_position_membership_proof_v2(&leaves, &stream)
                    .map_err(|refusal| {
                        VerifiedReadServingRefusal::VerifiedRead(Box::new(
                            VerifiedReadRefusal::ForgePositionLayout(Box::new(refusal)),
                        ))
                    })?;
                if bound_entry != entry {
                    return Err(VerifiedReadServingRefusal::VerifiedRead(Box::new(
                        VerifiedReadRefusal::ProofRejected,
                    )));
                }
                Ok(ReadResponse::VerifiedV2(Box::new(
                    VerifiedReadEnvelopeV2::new_with_exact_configuration(
                        head,
                        Some(configuration),
                        VerifiedReadAnswerV2::ForgePositionMembership {
                            entry: bound_entry,
                            proof: Box::new(proof),
                        },
                    ),
                )))
            }
            (None, configuration) => {
                let absence = authorize_forge_position_absence(&disclosed, stream, |requested| {
                    state.entry(*requested).is_some()
                })
                .map_err(|refusal| VerifiedReadServingRefusal::VerifiedRead(Box::new(refusal)))?;
                match configuration {
                    None => Ok(ReadResponse::Unproven(Box::new(
                        UnprovenReadAnswer::ForgePosition {
                            stream: *absence.stream(),
                            entry: None,
                        },
                    ))),
                    Some(configuration) => {
                        let proof =
                            forge_position_non_membership_proof_v2(&leaves, absence.stream())
                                .map_err(|refusal| {
                                    VerifiedReadServingRefusal::VerifiedRead(Box::new(
                                        VerifiedReadRefusal::ForgePositionLayout(Box::new(refusal)),
                                    ))
                                })?;
                        authorize_disclosed_neighbours(&disclosed, &proof)?;
                        Ok(ReadResponse::VerifiedV2(Box::new(
                            VerifiedReadEnvelopeV2::new_with_exact_configuration(
                                head,
                                Some(configuration),
                                VerifiedReadAnswerV2::AuthorizedForgePositionAbsence {
                                    absence,
                                    proof: Box::new(proof),
                                },
                            ),
                        )))
                    }
                }
            }
        };
        object::checkpoint_disclosure(request)?;
        response
    }

    /// Prove whether one canonical forge stream belongs to the authority-bound
    /// forge-position map at an independently selected current authority head.
    ///
    /// Both the caller's deny-only policy and the repository's selected
    /// canonical hidden-ref policy must have no rules. Every nonempty policy
    /// refuses every stream with [`VerifiedForgePositionReadRefusal::ForgePositionUnavailable`]
    /// before head comparison, layout inspection, or forge-position lookup.
    ///
    /// Unsupported layouts refuse without staging, migration, or fallback.
    pub async fn verified_forge_position_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        stream: AsciiSlug,
        expected_head: RepositoryAuthorityHeadId,
    ) -> Result<VerifiedReadEnvelopeV2, VerifiedForgePositionReadRefusal> {
        checkpoint(request)?;
        if !visibility.is_empty() {
            return Err(VerifiedForgePositionReadRefusal::ForgePositionUnavailable);
        }
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(VerifiedForgePositionReadRefusal::State)?;
        let selected = self.materialize_admission_in(request).await;
        checkpoint(request)?;
        let materialized = selected
            .map_err(|error| VerifiedForgePositionReadRefusal::Materialization(Box::new(error)))?;
        if !materialized.snapshot().hidden_refs.is_empty() {
            return Err(VerifiedForgePositionReadRefusal::ForgePositionUnavailable);
        }
        if materialized.basis().id() != expected_head {
            return Err(VerifiedForgePositionReadRefusal::SnapshotMoved);
        }
        if !materialized
            .root_layout()
            .commits_authority_forge_position_merkle()
        {
            return Err(VerifiedForgePositionReadRefusal::UnsupportedLayout);
        }
        let scope = DisclosureScope {
            snapshot: &materialized.snapshot().hidden_refs,
            current: visibility,
            current_canonical: None,
        };
        checkpoint(request)?;
        let proof = self
            .serve_forge_position_verified_read_in(
                request,
                &materialized,
                &scope,
                VerifiedReadCapability::EnvelopeV2,
                stream,
            )
            .await;
        checkpoint(request)?;
        let ReadResponse::VerifiedV2(envelope) = proof.map_err(proof_refusal)? else {
            return Err(VerifiedForgePositionReadRefusal::UnsupportedLayout);
        };
        verify_forge_position_against_head_while(expected_head, stream, &envelope, &|| {
            checkpoint(request).is_ok()
        })
        .map_err(|error| match error {
            VerifiedForgePositionRefusal::Cancelled => VerifiedForgePositionReadRefusal::Cancelled,
            VerifiedForgePositionRefusal::BoundExceeded(reason) => {
                VerifiedForgePositionReadRefusal::BoundExceeded(reason)
            }
            VerifiedForgePositionRefusal::Proof(error) => {
                VerifiedForgePositionReadRefusal::Proof(error)
            }
            _ => VerifiedForgePositionReadRefusal::Proof(Box::new(
                VerifiedReadRefusal::ProofRejected,
            )),
        })?;
        checkpoint(request)?;
        Ok(*envelope)
    }
}
