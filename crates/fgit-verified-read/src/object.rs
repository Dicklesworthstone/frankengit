//! Bounded object-closure verification against an independently trusted head
//! and an exact typed native object ID. The relay cannot choose either pin.
//!
//! Success establishes membership or absence in the authority-committed
//! cumulative admitted closure. It does not establish current reachability,
//! object bytes, freshness, disclosure permission, or publication authority.

use fgit_authority::authority_head_identity;
use fgit_codec::DecodeLimits;
use fgit_crypto::{MerkleProof, ObjectClosureNeighbour, ObjectClosureNonMembershipProof};
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RepositoryId};

use crate::{
    PinnedAuthorityHead, VerifiedReadAnswerV2, VerifiedReadConfiguration, VerifiedReadEnvelopeV2,
    VerifiedReadRefusal, decode_verified_read_envelope_v2, encode_verified_read_envelope_v2,
    verify_envelope_v2,
};

/// Complete canonical-frame ceiling shared by the standalone transports.
pub const MAX_VERIFIED_OBJECT_FRAME_BYTES: usize = 256 * 1024;
const MAX_RULE_BYTES: usize = 4096;
const MAX_RULES: usize = 4096;
const MAX_PROOF_DEPTH: usize = 64;

/// A supplied response did not establish the caller's exact requested fact.
#[derive(Debug)]
pub enum VerifiedObjectRefusal {
    HeadMismatch,
    ObjectMismatch,
    ObjectAnswerRequired,
    ObjectFormatMismatch,
    BoundExceeded(&'static str),
    Cancelled,
    Proof(Box<VerifiedReadRefusal>),
}

impl std::fmt::Display for VerifiedObjectRefusal {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "verified object refused: {self:?}")
    }
}
impl std::error::Error for VerifiedObjectRefusal {}

/// Coordinates released only after the complete proof and caller pins verify.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedObject {
    pub source_head: RepositoryAuthorityHeadId,
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub object_id: GitOid,
    pub present: bool,
}

fn checkpoint(live: &dyn Fn() -> bool) -> Result<(), VerifiedObjectRefusal> {
    if live() {
        Ok(())
    } else {
        Err(VerifiedObjectRefusal::Cancelled)
    }
}

fn proof_bound(proof: &MerkleProof) -> Result<(), VerifiedObjectRefusal> {
    if proof.siblings().len() > MAX_PROOF_DEPTH {
        Err(VerifiedObjectRefusal::BoundExceeded("object proof depth"))
    } else {
        Ok(())
    }
}

fn neighbour_bound(neighbour: &ObjectClosureNeighbour) -> Result<(), VerifiedObjectRefusal> {
    proof_bound(neighbour.proof())
}

fn shape(
    envelope: &VerifiedReadEnvelopeV2,
    live: &dyn Fn() -> bool,
) -> Result<(), VerifiedObjectRefusal> {
    checkpoint(live)?;
    match envelope.answer() {
        VerifiedReadAnswerV2::ObjectMembership { proof, .. } => proof_bound(proof)?,
        VerifiedReadAnswerV2::AuthorizedObjectAbsence { proof, .. } => match proof.as_ref() {
            ObjectClosureNonMembershipProof::EmptyClosure => {}
            ObjectClosureNonMembershipProof::BeforeFirst { first } => neighbour_bound(first)?,
            ObjectClosureNonMembershipProof::Between {
                predecessor,
                successor,
            } => {
                neighbour_bound(predecessor)?;
                neighbour_bound(successor)?;
            }
            ObjectClosureNonMembershipProof::AfterLast { last } => neighbour_bound(last)?,
        },
        _ => return Err(VerifiedObjectRefusal::ObjectAnswerRequired),
    }
    // RCR/head witnesses have fixed-size fields. Legacy configuration rules are
    // the only other variable-size carrier; bound them before encoding/hashing
    // even when a caller constructs the envelope directly in memory.
    if let Some(VerifiedReadConfiguration::RepositoryV1(configuration)) =
        envelope.exact_configuration()
    {
        if configuration.hidden_ref_rules.len() > MAX_RULES {
            return Err(VerifiedObjectRefusal::BoundExceeded("configuration rules"));
        }
        let mut bytes = 0usize;
        for rule in &configuration.hidden_ref_rules {
            checkpoint(live)?;
            if rule.len() > MAX_RULE_BYTES {
                return Err(VerifiedObjectRefusal::BoundExceeded(
                    "configuration rule bytes",
                ));
            }
            bytes = bytes
                .checked_add(rule.len() + 8)
                .ok_or(VerifiedObjectRefusal::BoundExceeded("configuration bytes"))?;
            if bytes > MAX_VERIFIED_OBJECT_FRAME_BYTES {
                return Err(VerifiedObjectRefusal::BoundExceeded("configuration bytes"));
            }
        }
    }
    checkpoint(live)
}

/// Fully consumes the original V2 canonical frame under fixed allocation
/// bounds. A decoded envelope still requires independent head/query validation.
pub fn decode_verified_object_envelope(
    bytes: &[u8],
) -> Result<VerifiedReadEnvelopeV2, VerifiedObjectRefusal> {
    if bytes.len() > MAX_VERIFIED_OBJECT_FRAME_BYTES {
        return Err(VerifiedObjectRefusal::BoundExceeded("frame bytes"));
    }
    let envelope = decode_verified_read_envelope_v2(
        bytes,
        DecodeLimits {
            frame_bytes: MAX_VERIFIED_OBJECT_FRAME_BYTES as u64,
            byte_string_bytes: MAX_VERIFIED_OBJECT_FRAME_BYTES as u64,
            elements: MAX_RULES as u64,
            depth: 16,
        },
    )
    .map_err(|error| VerifiedObjectRefusal::Proof(Box::new(error)))?;
    shape(&envelope, &|| true)?;
    Ok(envelope)
}

/// Verifies the exact caller-selected head and typed object ID, the selected
/// configuration, the committed RCR witness, and the complete Merkle proof.
pub fn verify_object_against_head(
    expected: RepositoryAuthorityHeadId,
    object_id: GitOid,
    envelope: &VerifiedReadEnvelopeV2,
) -> Result<VerifiedObject, VerifiedObjectRefusal> {
    verify_object_against_head_while(expected, object_id, envelope, &|| true)
}

/// The liveness probe brackets every finite encode/hash/proof step and every
/// legacy rule. No successful result escapes after cancellation.
pub fn verify_object_against_head_while(
    expected: RepositoryAuthorityHeadId,
    object_id: GitOid,
    envelope: &VerifiedReadEnvelopeV2,
    live: &dyn Fn() -> bool,
) -> Result<VerifiedObject, VerifiedObjectRefusal> {
    checkpoint(live)?;
    shape(envelope, live)?;
    let wire = encode_verified_read_envelope_v2(envelope)
        .map_err(|error| VerifiedObjectRefusal::Proof(Box::new(error)))?;
    checkpoint(live)?;
    if wire.len() > MAX_VERIFIED_OBJECT_FRAME_BYTES {
        return Err(VerifiedObjectRefusal::BoundExceeded("frame bytes"));
    }
    if authority_head_identity(envelope.head()).map_err(|_| VerifiedObjectRefusal::HeadMismatch)?
        != expected
    {
        return Err(VerifiedObjectRefusal::HeadMismatch);
    }
    checkpoint(live)?;
    let (claimed, present) = match envelope.answer() {
        VerifiedReadAnswerV2::ObjectMembership { oid, .. } => (*oid, true),
        VerifiedReadAnswerV2::AuthorizedObjectAbsence { absence, .. } => (*absence.oid(), false),
        _ => return Err(VerifiedObjectRefusal::ObjectAnswerRequired),
    };
    if claimed != object_id {
        return Err(VerifiedObjectRefusal::ObjectMismatch);
    }
    // Only the head whose complete identity matched the independent pin can
    // supply the existing verifier's trusted body.
    verify_envelope_v2(&PinnedAuthorityHead::new(envelope.head().clone()), envelope)
        .map_err(|error| VerifiedObjectRefusal::Proof(Box::new(error)))?;
    checkpoint(live)?;
    let format = match envelope.exact_configuration() {
        Some(VerifiedReadConfiguration::RepositoryV1(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_1(body)) => body.object_format,
        Some(VerifiedReadConfiguration::RepositoryIncarnationV2_2(body)) => body.object_format,
        None => return Err(VerifiedObjectRefusal::ObjectFormatMismatch),
    };
    if object_id.algorithm() != format {
        return Err(VerifiedObjectRefusal::ObjectFormatMismatch);
    }
    if let VerifiedReadAnswerV2::AuthorizedObjectAbsence { proof, .. } = envelope.answer() {
        let valid = match proof.as_ref() {
            ObjectClosureNonMembershipProof::EmptyClosure => true,
            ObjectClosureNonMembershipProof::BeforeFirst { first } => {
                first.oid().algorithm() == format
            }
            ObjectClosureNonMembershipProof::Between {
                predecessor,
                successor,
            } => predecessor.oid().algorithm() == format && successor.oid().algorithm() == format,
            ObjectClosureNonMembershipProof::AfterLast { last } => last.oid().algorithm() == format,
        };
        if !valid {
            return Err(VerifiedObjectRefusal::ObjectFormatMismatch);
        }
    }
    checkpoint(live)?;
    Ok(VerifiedObject {
        source_head: expected,
        repository_id: envelope.head().repository_id,
        object_format: format,
        object_id,
        present,
    })
}
