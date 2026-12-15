//! Bounded forge-position verification against an independently trusted head
//! and an exact canonical forge stream label. The relay cannot choose either pin.
//!
//! Success establishes membership (exact predecessor position, event count,
//! successor position, and event-batch root) or authorized ordered absence
//! directly under `RepositoryAuthorityHeadBody::forge_position_root` for
//! [`fgit_types::RootLayoutVersion::AuthorityBoundForgePositionMerkleV2`] (`3`).
//! It does not establish freshness, event payload availability, disclosure
//! permission, or publication authority.

use fgit_authority::authority_head_identity;
use fgit_codec::DecodeLimits;
use fgit_crypto::{
    ForgePositionLeafV2, ForgePositionNeighbourV2, ForgePositionNonMembershipProofV2, MerkleProof,
};
use fgit_types::{AsciiSlug, RepositoryAuthorityHeadId, RepositoryId};

use crate::{
    PinnedAuthorityHead, VerifiedReadAnswerV2, VerifiedReadConfiguration, VerifiedReadEnvelopeV2,
    VerifiedReadRefusal, decode_verified_read_envelope_v2, encode_verified_read_envelope_v2,
    verify_envelope_v2,
};

/// Complete canonical-frame ceiling shared by the standalone transports.
pub const MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES: usize = 256 * 1024;
const MAX_RULE_BYTES: usize = 4096;
const MAX_RULES: usize = 4096;
const MAX_PROOF_DEPTH: usize = 64;

/// A supplied response did not establish the caller's exact requested forge position.
#[derive(Debug)]
pub enum VerifiedForgePositionRefusal {
    HeadMismatch,
    StreamMismatch,
    ForgePositionAnswerRequired,
    BoundExceeded(&'static str),
    Cancelled,
    Proof(Box<VerifiedReadRefusal>),
}

impl std::fmt::Display for VerifiedForgePositionRefusal {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "verified forge position refused: {self:?}")
    }
}

impl std::error::Error for VerifiedForgePositionRefusal {}

/// Coordinates released only after the complete proof and caller pins verify.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedForgePosition {
    pub source_head: RepositoryAuthorityHeadId,
    pub repository_id: RepositoryId,
    pub stream: AsciiSlug,
    pub entry: Option<ForgePositionLeafV2>,
}

fn checkpoint(live: &dyn Fn() -> bool) -> Result<(), VerifiedForgePositionRefusal> {
    if live() {
        Ok(())
    } else {
        Err(VerifiedForgePositionRefusal::Cancelled)
    }
}

fn proof_bound(proof: &MerkleProof) -> Result<(), VerifiedForgePositionRefusal> {
    if proof.siblings().len() > MAX_PROOF_DEPTH {
        Err(VerifiedForgePositionRefusal::BoundExceeded(
            "forge-position proof depth",
        ))
    } else {
        Ok(())
    }
}

fn neighbour_bound(
    neighbour: &ForgePositionNeighbourV2,
) -> Result<(), VerifiedForgePositionRefusal> {
    proof_bound(neighbour.proof())
}

fn shape(
    envelope: &VerifiedReadEnvelopeV2,
    live: &dyn Fn() -> bool,
) -> Result<(), VerifiedForgePositionRefusal> {
    checkpoint(live)?;
    match envelope.answer() {
        VerifiedReadAnswerV2::ForgePositionMembership { proof, .. } => proof_bound(proof)?,
        VerifiedReadAnswerV2::AuthorizedForgePositionAbsence { proof, .. } => {
            match proof.as_ref() {
                ForgePositionNonMembershipProofV2::EmptyState => {}
                ForgePositionNonMembershipProofV2::BeforeFirst { first } => neighbour_bound(first)?,
                ForgePositionNonMembershipProofV2::Between {
                    predecessor,
                    successor,
                } => {
                    neighbour_bound(predecessor)?;
                    neighbour_bound(successor)?;
                }
                ForgePositionNonMembershipProofV2::AfterLast { last } => neighbour_bound(last)?,
            }
        }
        _ => return Err(VerifiedForgePositionRefusal::ForgePositionAnswerRequired),
    }
    if let Some(VerifiedReadConfiguration::RepositoryV1(configuration)) =
        envelope.exact_configuration()
    {
        if configuration.hidden_ref_rules.len() > MAX_RULES {
            return Err(VerifiedForgePositionRefusal::BoundExceeded(
                "configuration rules",
            ));
        }
        let mut bytes = 0usize;
        for rule in &configuration.hidden_ref_rules {
            checkpoint(live)?;
            if rule.len() > MAX_RULE_BYTES {
                return Err(VerifiedForgePositionRefusal::BoundExceeded(
                    "configuration rule bytes",
                ));
            }
            bytes = bytes.checked_add(rule.len() + 8).ok_or(
                VerifiedForgePositionRefusal::BoundExceeded("configuration bytes"),
            )?;
            if bytes > MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES {
                return Err(VerifiedForgePositionRefusal::BoundExceeded(
                    "configuration bytes",
                ));
            }
        }
    }
    checkpoint(live)
}

/// Fully consumes the original V2 canonical frame under fixed allocation bounds.
pub fn decode_verified_forge_position_envelope(
    bytes: &[u8],
) -> Result<VerifiedReadEnvelopeV2, VerifiedForgePositionRefusal> {
    if bytes.len() > MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES {
        return Err(VerifiedForgePositionRefusal::BoundExceeded("frame bytes"));
    }
    let envelope = decode_verified_read_envelope_v2(
        bytes,
        DecodeLimits {
            frame_bytes: MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES as u64,
            byte_string_bytes: MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES as u64,
            elements: MAX_RULES as u64,
            depth: 16,
        },
    )
    .map_err(|error| VerifiedForgePositionRefusal::Proof(Box::new(error)))?;
    shape(&envelope, &|| true)?;
    Ok(envelope)
}

/// Verifies the exact caller-selected head and forge stream, the selected
/// configuration, and the complete V2 forge-position Merkle proof.
pub fn verify_forge_position_against_head(
    expected: RepositoryAuthorityHeadId,
    stream: AsciiSlug,
    envelope: &VerifiedReadEnvelopeV2,
) -> Result<VerifiedForgePosition, VerifiedForgePositionRefusal> {
    verify_forge_position_against_head_while(expected, stream, envelope, &|| true)
}

/// Cancellation-aware twin of [`verify_forge_position_against_head`].
pub fn verify_forge_position_against_head_while(
    expected: RepositoryAuthorityHeadId,
    stream: AsciiSlug,
    envelope: &VerifiedReadEnvelopeV2,
    live: &dyn Fn() -> bool,
) -> Result<VerifiedForgePosition, VerifiedForgePositionRefusal> {
    checkpoint(live)?;
    shape(envelope, live)?;
    let wire = encode_verified_read_envelope_v2(envelope)
        .map_err(|error| VerifiedForgePositionRefusal::Proof(Box::new(error)))?;
    checkpoint(live)?;
    if wire.len() > MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES {
        return Err(VerifiedForgePositionRefusal::BoundExceeded("frame bytes"));
    }
    if authority_head_identity(envelope.head())
        .map_err(|_| VerifiedForgePositionRefusal::HeadMismatch)?
        != expected
    {
        return Err(VerifiedForgePositionRefusal::HeadMismatch);
    }
    checkpoint(live)?;
    let (claimed_stream, entry) = match envelope.answer() {
        VerifiedReadAnswerV2::ForgePositionMembership { entry, .. } => {
            (entry.stream(), Some(*entry))
        }
        VerifiedReadAnswerV2::AuthorizedForgePositionAbsence { absence, .. } => {
            (*absence.stream(), None)
        }
        _ => return Err(VerifiedForgePositionRefusal::ForgePositionAnswerRequired),
    };
    if claimed_stream != stream {
        return Err(VerifiedForgePositionRefusal::StreamMismatch);
    }
    verify_envelope_v2(&PinnedAuthorityHead::new(envelope.head().clone()), envelope)
        .map_err(|error| VerifiedForgePositionRefusal::Proof(Box::new(error)))?;
    checkpoint(live)?;
    Ok(VerifiedForgePosition {
        source_head: expected,
        repository_id: envelope.head().repository_id,
        stream,
        entry,
    })
}
