//! Bounded standalone ref verification against independently supplied head and
//! query coordinates. Decoding alone never establishes either coordinate.

use fgit_authority::authority_head_identity;
use fgit_codec::DecodeLimits;
use fgit_crypto::{MerkleProof, RefStateNeighbour, RefStateNonMembershipProof};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId};

use crate::{
    PinnedAuthorityHead, VerifiedReadAnswer, VerifiedReadConfiguration, VerifiedReadEnvelope,
    VerifiedReadRefusal, decode_verified_read_envelope, encode_verified_read_envelope,
    verify_envelope,
};

/// Same complete-frame ceiling as the standalone HTTP and MCP transports.
pub const MAX_VERIFIED_REF_FRAME_BYTES: usize = 256 * 1024;
const MAX_REF_BYTES: usize = 1024;
const MAX_RULE_BYTES: usize = 4096;
const MAX_RULES: usize = 4096;
const MAX_PROOF_DEPTH: usize = 64;

/// A supplied proof did not establish the caller's exact requested answer.
#[derive(Debug)]
pub enum VerifiedRefRefusal {
    InvalidReference,
    HeadMismatch,
    RefMismatch,
    RefAnswerRequired,
    ObjectFormatMismatch,
    BoundExceeded(&'static str),
    Cancelled,
    Proof(Box<VerifiedReadRefusal>),
}

impl std::fmt::Display for VerifiedRefRefusal {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "verified ref refused: {self:?}")
    }
}
impl std::error::Error for VerifiedRefRefusal {}

/// Coordinates and tip/absence released only after complete verification.
/// This establishes a fact under the pinned head, not freshness or permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedRef<'a> {
    pub source_head: RepositoryAuthorityHeadId,
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub reference: &'a RefName,
    pub object_id: Option<GitOid>,
}

fn checkpoint(live: &dyn Fn() -> bool) -> Result<(), VerifiedRefRefusal> {
    if live() {
        Ok(())
    } else {
        Err(VerifiedRefRefusal::Cancelled)
    }
}

fn reference_bound(reference: &RefName) -> Result<(), VerifiedRefRefusal> {
    if !reference.as_bytes().starts_with(b"refs/") || reference.as_bytes().len() > MAX_REF_BYTES {
        Err(VerifiedRefRefusal::InvalidReference)
    } else {
        Ok(())
    }
}

fn proof_bound(proof: &MerkleProof) -> Result<(), VerifiedRefRefusal> {
    if proof.siblings().len() > MAX_PROOF_DEPTH {
        Err(VerifiedRefRefusal::BoundExceeded("ref proof depth"))
    } else {
        Ok(())
    }
}

fn neighbour_bound(neighbour: &RefStateNeighbour) -> Result<(), VerifiedRefRefusal> {
    reference_bound(neighbour.name())?;
    proof_bound(neighbour.proof())
}

fn shape(
    envelope: &VerifiedReadEnvelope,
    live: &dyn Fn() -> bool,
) -> Result<(), VerifiedRefRefusal> {
    checkpoint(live)?;
    match envelope.answer() {
        VerifiedReadAnswer::RefMembership { name, proof, .. } => {
            reference_bound(name)?;
            proof_bound(proof)?;
        }
        VerifiedReadAnswer::AuthorizedRefAbsence { absence, proof } => {
            reference_bound(absence.name())?;
            match proof.as_ref() {
                RefStateNonMembershipProof::EmptyState => {}
                RefStateNonMembershipProof::HeadOnly { head_target } => {
                    if let Some(target) = head_target {
                        reference_bound(target)?;
                    }
                }
                RefStateNonMembershipProof::BeforeFirst { first } => neighbour_bound(first)?,
                RefStateNonMembershipProof::Between {
                    predecessor,
                    successor,
                } => {
                    neighbour_bound(predecessor)?;
                    neighbour_bound(successor)?;
                }
                RefStateNonMembershipProof::AfterLast { last } => neighbour_bound(last)?,
            }
        }
        _ => return Err(VerifiedRefRefusal::RefAnswerRequired),
    }
    // This is the sole variable-size configuration carrier. Bound it before
    // canonical identity hashing, including for envelopes constructed in memory.
    if let Some(VerifiedReadConfiguration::RepositoryV1(configuration)) =
        envelope.exact_configuration()
    {
        if configuration.hidden_ref_rules.len() > MAX_RULES {
            return Err(VerifiedRefRefusal::BoundExceeded("configuration rules"));
        }
        let mut bytes = 0usize;
        for rule in &configuration.hidden_ref_rules {
            checkpoint(live)?;
            if rule.len() > MAX_RULE_BYTES {
                return Err(VerifiedRefRefusal::BoundExceeded(
                    "configuration rule bytes",
                ));
            }
            bytes = bytes
                .checked_add(rule.len() + 8)
                .ok_or(VerifiedRefRefusal::BoundExceeded("configuration bytes"))?;
            if bytes > MAX_VERIFIED_REF_FRAME_BYTES {
                return Err(VerifiedRefRefusal::BoundExceeded("configuration bytes"));
            }
        }
    }
    checkpoint(live)
}

/// Fully consumes the original canonical frame under fixed allocation limits.
/// A decoded envelope still requires independent head and query verification.
pub fn decode_verified_ref_envelope(
    bytes: &[u8],
) -> Result<VerifiedReadEnvelope, VerifiedRefRefusal> {
    if bytes.len() > MAX_VERIFIED_REF_FRAME_BYTES {
        return Err(VerifiedRefRefusal::BoundExceeded("frame bytes"));
    }
    let envelope = decode_verified_read_envelope(
        bytes,
        DecodeLimits {
            frame_bytes: MAX_VERIFIED_REF_FRAME_BYTES as u64,
            // The canonical frame's whole payload is itself a byte string.
            // Bound that payload by the frame ceiling; shape() separately
            // enforces the smaller ref and legacy-rule limits after decoding.
            byte_string_bytes: MAX_VERIFIED_REF_FRAME_BYTES as u64,
            elements: MAX_RULES as u64,
            depth: 16,
        },
    )
    .map_err(|error| VerifiedRefRefusal::Proof(Box::new(error)))?;
    shape(&envelope, &|| true)?;
    Ok(envelope)
}

/// Verifies the full head commitment, exact raw ref name, selected configuration
/// and native object domain before returning membership or authorized absence.
pub fn verify_ref_against_head<'a>(
    expected: RepositoryAuthorityHeadId,
    reference: &RefName,
    envelope: &'a VerifiedReadEnvelope,
) -> Result<VerifiedRef<'a>, VerifiedRefRefusal> {
    verify_ref_against_head_while(expected, reference, envelope, &|| true)
}

/// The caller's liveness probe brackets each finite encode/hash/verification
/// step and each legacy configuration rule. No result escapes after cancellation.
pub fn verify_ref_against_head_while<'a>(
    expected: RepositoryAuthorityHeadId,
    reference: &RefName,
    envelope: &'a VerifiedReadEnvelope,
    live: &dyn Fn() -> bool,
) -> Result<VerifiedRef<'a>, VerifiedRefRefusal> {
    checkpoint(live)?;
    reference_bound(reference)?;
    shape(envelope, live)?;
    // Shape bounds above make this finite even for a manually constructed
    // envelope; enforce the same exact frame ceiling as the bounded decoder.
    let wire = encode_verified_read_envelope(envelope)
        .map_err(|error| VerifiedRefRefusal::Proof(Box::new(error)))?;
    checkpoint(live)?;
    if wire.len() > MAX_VERIFIED_REF_FRAME_BYTES {
        return Err(VerifiedRefRefusal::BoundExceeded("frame bytes"));
    }
    if authority_head_identity(envelope.head()).map_err(|_| VerifiedRefRefusal::HeadMismatch)?
        != expected
    {
        return Err(VerifiedRefRefusal::HeadMismatch);
    }
    checkpoint(live)?;
    let (name, oid) = match envelope.answer() {
        VerifiedReadAnswer::RefMembership { name, oid, .. } => (name, Some(*oid)),
        VerifiedReadAnswer::AuthorizedRefAbsence { absence, .. } => (absence.name(), None),
        _ => return Err(VerifiedRefRefusal::RefAnswerRequired),
    };
    if name != reference {
        return Err(VerifiedRefRefusal::RefMismatch);
    }
    // Only the body whose identity matched the caller's independent pin can
    // supply the existing verifier's head body. The relay never chooses a pin.
    verify_envelope(&PinnedAuthorityHead::new(envelope.head().clone()), envelope)
        .map_err(|error| VerifiedRefRefusal::Proof(Box::new(error)))?;
    checkpoint(live)?;
    let format = match envelope.exact_configuration() {
        Some(VerifiedReadConfiguration::RepositoryV1(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_1(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_2(body)) => body.object_format,
        None => return Err(VerifiedRefRefusal::ObjectFormatMismatch),
    };
    if oid.is_some_and(|oid| oid.algorithm() != format) {
        return Err(VerifiedRefRefusal::ObjectFormatMismatch);
    }
    if let VerifiedReadAnswer::AuthorizedRefAbsence { proof, .. } = envelope.answer() {
        let valid = match proof.as_ref() {
            RefStateNonMembershipProof::EmptyState
            | RefStateNonMembershipProof::HeadOnly { .. } => true,
            RefStateNonMembershipProof::BeforeFirst { first } => first.oid().algorithm() == format,
            RefStateNonMembershipProof::Between {
                predecessor,
                successor,
            } => predecessor.oid().algorithm() == format && successor.oid().algorithm() == format,
            RefStateNonMembershipProof::AfterLast { last } => last.oid().algorithm() == format,
        };
        if !valid {
            return Err(VerifiedRefRefusal::ObjectFormatMismatch);
        }
    }
    checkpoint(live)?;
    Ok(VerifiedRef {
        source_head: expected,
        repository_id: envelope.head().repository_id,
        object_format: format,
        reference: name,
        object_id: oid,
    })
}
