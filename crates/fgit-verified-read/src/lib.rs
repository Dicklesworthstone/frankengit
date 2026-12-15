#![forbid(unsafe_code)]

//! Versioned verified-read envelopes and a client-side proof verifier.
//!
//! A serving cell is allowed to supply this envelope, but it is not allowed to
//! choose the authority root it verifies against. The client provides one
//! pinned [`RepositoryAuthorityHeadBody`] and this crate refuses an envelope
//! that names any other head before inspecting its answer.
//!
//! The verifier intentionally depends only on the canonical body/types and
//! the landed Merkle verifier cores. It has no authority-store, node, network,
//! or server dependency. That keeps the client trust boundary reviewable: a
//! valid answer establishes membership under the *pinned* head, not that a
//! server selected the head honestly or that it is current.
//!
//! # Forge-position layout (code point 3)
//!
//! Ref layouts admit ordered non-membership proofs only after the disclosure
//! boundary has authorized the lookup and every name revealed by its witness.
//! The independent Merkle verifier's sorted-tree precondition is discharged
//! by an authenticated ref root built through the selected canonical layout;
//! an arbitrary opaque root is not enough. Historical V1 roots keep their
//! direct-ref-only meaning. V2 roots also commit the optional symbolic HEAD
//! target, and an empty direct-ref map's witness discloses that target.
//!
//! Under [`RootLayoutVersion::AuthorityBoundForgePositionMerkleV2`] (wire code
//! point `3`), `forge_position_root` commits a cardinality-wrapped
//! `forge-position-merkle` v2.0 Merkle tree over canonical forge-position
//! entries (`stream`, `predecessor_position`, `event_count`, `event_batch_root`),
//! admitting both membership and authorization-gated ordered non-membership
//! proofs directly pinned to `RepositoryAuthorityHeadBody::forge_position_root`.
//! Earlier layouts (`0, 1, 2, 4, 5, 6`) retain whole-body `forge_position_root`
//! semantics and refuse forge-position proof requests with a typed refusal.

use core::fmt;

pub mod blob;
pub mod forge_position;
pub mod freshness;
pub mod object;
pub mod reference;

use fgit_authority::{OutcomeFailure, TerminalOutcome, verify_outcome_index_membership};
use fgit_codec::{
    CODEC_MAJOR, CODEC_MINOR, CanonicalBody, CodecRefusal, CryptoBodyIdentity, DecodeLimits,
    Decoder, Encoder, RepositoryAuthorityHeadBody, RepositoryCommitRecord,
    RepositoryConfigurationBody, RepositoryDecision, RepositoryIncarnationConfigurationBody,
    RepositoryIncarnationConfigurationBodyV2_1, RepositoryIncarnationConfigurationBodyV2_2,
    body_id, decode_body, encode_body,
};
use fgit_crypto::{
    ForgePositionLeafV2, ForgePositionNeighbourV2, ForgePositionNonMembershipProofV2,
    ForgePositionRefusal, MerkleProof, MerkleRefusal, ObjectClosureNeighbour,
    ObjectClosureNonMembershipProof, RefStateNeighbour, RefStateNonMembershipProof,
    object_closure_merkle_root, verify_forge_position_membership_v2_under,
    verify_forge_position_non_membership_v2_under, verify_object_closure_membership_under,
    verify_object_closure_non_membership_under, verify_ref_state_membership_under,
    verify_ref_state_non_membership_under,
};
use fgit_types::hash::Digest;
use fgit_types::identity::{RepositoryCommitId, TxId};
use fgit_types::label::AsciiSlug;
use fgit_types::layout::RootLayoutVersion;
use fgit_types::native::GitOid;
use fgit_types::refs::RefName;
use fgit_types::{DomainTag, SchemaFamily};

/// Re-exported freshness floor and verdict types.
pub use freshness::{FreshnessRefusal, FreshnessVerdict, HeadChainFloor};

pub const VERIFIED_READ_ENVELOPE_V1: u16 = 1;
pub const VERIFIED_READ_ENVELOPE_V2: u16 = 2;
pub const VERIFIED_READ_QUERY_V1: u16 = 1;

/// A canonical, independently frameable Merkle membership proof.
///
/// `MerkleProof` is owned by `fgit-crypto` while [`CanonicalBody`] is owned by
/// `fgit-codec`; Rust's coherence rules deliberately prevent this crate from
/// implementing the foreign trait for the foreign proof type.  This body is
/// the explicit protocol boundary instead: it owns no new proof semantics and
/// converts losslessly to the native verifier input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerkleProofBody {
    proof: MerkleProof,
}

impl MerkleProofBody {
    /// Wraps a native proof for canonical transport encoding.
    #[must_use]
    pub const fn new(proof: MerkleProof) -> Self {
        Self { proof }
    }

    /// Borrows the native proof consumed by the verifier.
    #[must_use]
    pub const fn proof(&self) -> &MerkleProof {
        &self.proof
    }

    /// Returns the native proof after transport decoding.
    #[must_use]
    pub fn into_proof(self) -> MerkleProof {
        self.proof
    }
}

/// A canonical, independently frameable ordered ref-state absence proof.
///
/// Like [`MerkleProofBody`], this is a wire owner rather than a second proof
/// implementation.  Its decoded value is exactly the
/// [`RefStateNonMembershipProof`] consumed by the shared Merkle verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefStateNonMembershipProofBody {
    proof: RefStateNonMembershipProof,
}

impl RefStateNonMembershipProofBody {
    /// Wraps a native absence proof for canonical transport encoding.
    #[must_use]
    pub const fn new(proof: RefStateNonMembershipProof) -> Self {
        Self { proof }
    }

    /// Borrows the native proof consumed by the verifier.
    #[must_use]
    pub const fn proof(&self) -> &RefStateNonMembershipProof {
        &self.proof
    }

    /// Returns the native proof after transport decoding.
    #[must_use]
    pub fn into_proof(self) -> RefStateNonMembershipProof {
        self.proof
    }
}

/// A canonical, independently frameable ordered object-closure absence proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectClosureNonMembershipProofBody {
    proof: ObjectClosureNonMembershipProof,
}

impl ObjectClosureNonMembershipProofBody {
    /// Wraps a native absence proof for canonical transport encoding.
    #[must_use]
    pub const fn new(proof: ObjectClosureNonMembershipProof) -> Self {
        Self { proof }
    }

    /// Borrows the native proof consumed by the verifier.
    #[must_use]
    pub const fn proof(&self) -> &ObjectClosureNonMembershipProof {
        &self.proof
    }

    /// Returns the native proof after transport decoding.
    #[must_use]
    pub fn into_proof(self) -> ObjectClosureNonMembershipProof {
        self.proof
    }
}

/// A canonical, independently frameable ordered V2 forge-position absence proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgePositionNonMembershipProofV2Body {
    proof: ForgePositionNonMembershipProofV2,
}

impl ForgePositionNonMembershipProofV2Body {
    /// Wraps a native absence proof for canonical transport encoding.
    #[must_use]
    pub const fn new(proof: ForgePositionNonMembershipProofV2) -> Self {
        Self { proof }
    }

    /// Borrows the native proof consumed by the verifier.
    #[must_use]
    pub const fn proof(&self) -> &ForgePositionNonMembershipProofV2 {
        &self.proof
    }

    /// Returns the native proof after transport decoding.
    #[must_use]
    pub fn into_proof(self) -> ForgePositionNonMembershipProofV2 {
        self.proof
    }
}

impl CanonicalBody for MerkleProofBody {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/verified-read-merkle-proof/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("verified-read-merkle-proof");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        write_merkle_proof_payload(out, &self.proof)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        read_merkle_proof_payload(input).map(Self::new)
    }
}

impl CanonicalBody for RefStateNonMembershipProofBody {
    const DOMAIN: DomainTag =
        DomainTag::from_static("frankengit/verified-read-ref-non-membership-proof/v1");
    const SCHEMA_FAMILY: SchemaFamily =
        SchemaFamily::from_static("verified-read-ref-non-membership-proof");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        write_non_membership_proof_payload(out, &self.proof)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        read_non_membership_proof_payload(input).map(Self::new)
    }
}

impl CanonicalBody for ObjectClosureNonMembershipProofBody {
    const DOMAIN: DomainTag =
        DomainTag::from_static("frankengit/verified-read-object-non-membership-proof/v1");
    const SCHEMA_FAMILY: SchemaFamily =
        SchemaFamily::from_static("verified-read-object-non-membership-proof");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        write_object_non_membership_proof_payload(out, &self.proof)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        read_object_non_membership_proof_payload(input).map(Self::new)
    }
}

impl CanonicalBody for ForgePositionNonMembershipProofV2Body {
    const DOMAIN: DomainTag =
        DomainTag::from_static("frankengit/verified-read-forge-position-non-membership-proof/v2");
    const SCHEMA_FAMILY: SchemaFamily =
        SchemaFamily::from_static("verified-read-forge-position-non-membership-proof");
    const SCHEMA_MAJOR: u16 = 2;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        write_forge_position_non_membership_proof_v2_payload(out, &self.proof)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        read_forge_position_non_membership_proof_v2_payload(input).map(Self::new)
    }
}

/// Cross-checks a decoded canonical body's wire header, payload boundary, and
/// canonical round-trip byte equivalence with the independent
/// `fgit_codec_verify` frame parser.
pub(crate) fn verify_canonical_frame<B: CanonicalBody>(
    bytes: &[u8],
    limits: DecodeLimits,
    body: &B,
) -> Result<(), CodecRefusal> {
    let max_frame = usize::try_from(limits.frame_bytes).unwrap_or(usize::MAX);
    let mismatch = || CodecRefusal::TrailingBytes {
        offset: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        remaining: 0,
    };
    let frame = fgit_codec_verify::parse_frame_bounded(bytes, max_frame).map_err(|_| mismatch())?;
    if frame.codec_major != CODEC_MAJOR
        || frame.codec_minor != CODEC_MINOR
        || frame.domain != B::DOMAIN.as_str()
        || frame.family != B::SCHEMA_FAMILY.as_str()
        || frame.schema_major != B::SCHEMA_MAJOR
        || frame.schema_minor != B::SCHEMA_MINOR
    {
        return Err(mismatch());
    }
    let canonical = encode_body(body)?;
    if canonical != bytes {
        return Err(mismatch());
    }
    let rechecked =
        fgit_codec_verify::parse_frame_bounded(&canonical, max_frame).map_err(|_| mismatch())?;
    if rechecked != frame {
        return Err(mismatch());
    }
    Ok(())
}

/// Decodes a canonical frame through `fgit_codec` and cross-checks its wire
/// header, payload boundary, and canonical round-trip byte equivalence with
/// the independent `fgit_codec_verify` frame parser.
pub(crate) fn decode_verified_canonical_frame<B: CanonicalBody>(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<B, CodecRefusal> {
    let body = decode_body::<B>(bytes, limits)?;
    verify_canonical_frame(bytes, limits, &body)?;
    Ok(body)
}

/// Encodes a native Merkle proof as its canonical transport frame.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] when the proof cannot be
/// represented by the canonical codec on this platform.
pub fn encode_merkle_proof(proof: &MerkleProof) -> Result<Vec<u8>, VerifiedReadRefusal> {
    encode_body(&MerkleProofBody::new(proof.clone()))
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Decodes a canonical Merkle-proof transport frame into the native verifier input.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] for a malformed, non-canonical,
/// or wrong-body frame.
pub fn decode_merkle_proof(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<MerkleProof, VerifiedReadRefusal> {
    decode_verified_canonical_frame::<MerkleProofBody>(bytes, limits)
        .map(MerkleProofBody::into_proof)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Encodes an ordered ref-state absence proof as its canonical transport frame.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] when the proof cannot be
/// represented by the canonical codec on this platform.
pub fn encode_ref_state_non_membership_proof(
    proof: &RefStateNonMembershipProof,
) -> Result<Vec<u8>, VerifiedReadRefusal> {
    encode_body(&RefStateNonMembershipProofBody::new(proof.clone()))
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Decodes an ordered ref-state absence proof into the native verifier input.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] for a malformed, non-canonical,
/// or wrong-body frame.
pub fn decode_ref_state_non_membership_proof(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<RefStateNonMembershipProof, VerifiedReadRefusal> {
    decode_verified_canonical_frame::<RefStateNonMembershipProofBody>(bytes, limits)
        .map(RefStateNonMembershipProofBody::into_proof)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Encodes an ordered object-closure absence proof as its canonical transport frame.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] when the proof cannot be
/// represented by the canonical codec on this platform.
pub fn encode_object_closure_non_membership_proof(
    proof: &ObjectClosureNonMembershipProof,
) -> Result<Vec<u8>, VerifiedReadRefusal> {
    encode_body(&ObjectClosureNonMembershipProofBody::new(proof.clone()))
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Decodes an ordered object-closure absence proof into the native verifier input.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] for a malformed, non-canonical,
/// or wrong-body frame.
pub fn decode_object_closure_non_membership_proof(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<ObjectClosureNonMembershipProof, VerifiedReadRefusal> {
    decode_verified_canonical_frame::<ObjectClosureNonMembershipProofBody>(bytes, limits)
        .map(ObjectClosureNonMembershipProofBody::into_proof)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Encodes an ordered V2 forge-position absence proof as its canonical transport frame.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] when the proof cannot be
/// represented by the canonical codec on this platform.
pub fn encode_forge_position_non_membership_proof_v2(
    proof: &ForgePositionNonMembershipProofV2,
) -> Result<Vec<u8>, VerifiedReadRefusal> {
    encode_body(&ForgePositionNonMembershipProofV2Body::new(proof.clone()))
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Decodes an ordered V2 forge-position absence proof into the native verifier input.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] for a malformed, non-canonical,
/// or wrong-body frame.
pub fn decode_forge_position_non_membership_proof_v2(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<ForgePositionNonMembershipProofV2, VerifiedReadRefusal> {
    decode_verified_canonical_frame::<ForgePositionNonMembershipProofV2Body>(bytes, limits)
        .map(ForgePositionNonMembershipProofV2Body::into_proof)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// A client's offered verified-read capability.
///
/// A client that does not offer [`Self::EnvelopeV1`] receives an ordinary
/// answer. That preserves compatibility for consumers which do not need a
/// proof and prevents a server from assuming that every caller can interpret
/// a proof response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifiedReadCapability {
    /// The client accepts only an ordinary, unproven response.
    Unproven,
    /// The client accepts the version-one verified-read envelope (ref and outcome proofs).
    EnvelopeV1,
    /// The client accepts the version-two verified-read envelope, which adds
    /// authority-bound object-membership and ordered-absence proofs.
    EnvelopeV2,
}

/// The response representation selected from a client capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifiedReadResponseMode {
    /// Return the regular response body without a proof envelope.
    Unproven,
    /// Return a [`VerifiedReadEnvelope`] using version one.
    EnvelopeV1,
    /// Return a [`VerifiedReadEnvelopeV2`] using version two.
    EnvelopeV2,
}

/// Selects the response representation for one offered capability.
#[must_use]
pub const fn negotiate_response_mode(
    capability: VerifiedReadCapability,
) -> VerifiedReadResponseMode {
    match capability {
        VerifiedReadCapability::Unproven => VerifiedReadResponseMode::Unproven,
        VerifiedReadCapability::EnvelopeV1 => VerifiedReadResponseMode::EnvelopeV1,
        VerifiedReadCapability::EnvelopeV2 => VerifiedReadResponseMode::EnvelopeV2,
    }
}

/// A head whose authenticity and desired snapshot semantics the client has
/// already established independently of the serving cell.
///
/// The client pins ONLY the authenticated `RepositoryAuthorityHeadBody`; no
/// external side digest or out-of-band object-closure root is ever accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedAuthorityHead {
    body: RepositoryAuthorityHeadBody,
}

impl PinnedAuthorityHead {
    /// Pins the exact authority-head body against which subsequent responses
    /// are checked.
    #[must_use]
    pub const fn new(body: RepositoryAuthorityHeadBody) -> Self {
        Self { body }
    }

    /// The exact pinned head body.
    #[must_use]
    pub const fn body(&self) -> &RepositoryAuthorityHeadBody {
        &self.body
    }
}

/// A regular read answer for a client that did not negotiate proofs.
///
/// This type deliberately carries no statement about inclusion. It remains a
/// valid response mode, but the client retains the ordinary serving-cell trust
/// model for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnprovenReadAnswer {
    /// A ref answer, including an authorization-gated absence when `oid` is
    /// `None`.
    Ref { name: RefName, oid: Option<GitOid> },
    /// A terminal-decision answer, or an ordinary undecided answer.
    Outcome {
        /// Transaction queried by the client.
        tx_id: TxId,
        /// Terminal outcome, when one was found.
        outcome: Option<Box<TerminalOutcome>>,
    },
    /// An object answer.
    Object {
        /// Object identity queried by the client.
        oid: GitOid,
        /// Whether the object is present in the closure.
        present: bool,
    },
    /// A forge-position answer, including an authorization-gated absence when
    /// `entry` is `None`.
    ForgePosition {
        /// Stream label queried by the client.
        stream: AsciiSlug,
        /// Canonical frontier entry when present.
        entry: Option<ForgePositionLeafV2>,
    },
}

/// The response representations a server may return after capability
/// negotiation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadResponse {
    /// An ordinary response selected for a client without proof support.
    Unproven(Box<UnprovenReadAnswer>),
    /// A response carrying a version-one proof envelope.
    Verified(Box<VerifiedReadEnvelope>),
    /// A response carrying a version-two proof envelope.
    VerifiedV2(Box<VerifiedReadEnvelopeV2>),
}

/// Canonical query target carried on the verified-read query wire frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedReadQueryTarget {
    /// Request membership or authorized absence for one ref name.
    Ref(RefName),
    /// Request outcome-index membership for one sealed transaction identity.
    Outcome(TxId),
    /// Request authority-bound object-closure membership or authorized absence.
    Object(GitOid),
    /// Request authority-bound forge-position membership or authorized absence.
    ForgePosition(AsciiSlug),
}

/// Canonical wire frame for one verified-read query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedReadQueryEnvelope {
    version: u16,
    capability: VerifiedReadCapability,
    target: VerifiedReadQueryTarget,
}

impl VerifiedReadQueryEnvelope {
    /// Constructs a version-one canonical verified-read query frame.
    #[must_use]
    pub const fn new(capability: VerifiedReadCapability, target: VerifiedReadQueryTarget) -> Self {
        Self {
            version: VERIFIED_READ_QUERY_V1,
            capability,
            target,
        }
    }

    /// Constructs from a transport-decoded version, capability, and target.
    pub fn from_versioned_parts(
        version: u16,
        capability: VerifiedReadCapability,
        target: VerifiedReadQueryTarget,
    ) -> Result<Self, VerifiedReadRefusal> {
        if version != VERIFIED_READ_QUERY_V1 {
            return Err(VerifiedReadRefusal::UnsupportedEnvelopeVersion { observed: version });
        }
        Ok(Self {
            version,
            capability,
            target,
        })
    }

    /// Accepted query wire version.
    #[must_use]
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Client-advertised verified-read response capability tier.
    #[must_use]
    pub const fn capability(&self) -> VerifiedReadCapability {
        self.capability
    }

    /// Queried target.
    #[must_use]
    pub const fn target(&self) -> &VerifiedReadQueryTarget {
        &self.target
    }
}

impl CanonicalBody for VerifiedReadQueryEnvelope {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/verified-read-query/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("verified-read-query");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        if self.version != VERIFIED_READ_QUERY_V1 {
            return Err(CodecRefusal::VariantUnknown {
                field: "VerifiedReadQueryEnvelope.version",
                observed: u32::from(self.version),
                offset: out.len().try_into().unwrap_or(u64::MAX),
            });
        }
        out.write_scalar(self.version);
        match self.capability {
            VerifiedReadCapability::Unproven => out.write_raw_byte(0),
            VerifiedReadCapability::EnvelopeV1 => out.write_raw_byte(1),
            VerifiedReadCapability::EnvelopeV2 => out.write_raw_byte(2),
        }
        match &self.target {
            VerifiedReadQueryTarget::Ref(name) => {
                out.write_raw_byte(1);
                out.write_ref_name(name)
            }
            VerifiedReadQueryTarget::Outcome(tx_id) => {
                out.write_raw_byte(2);
                out.write_internal_object_id(tx_id.as_internal_object_id())
            }
            VerifiedReadQueryTarget::Object(oid) => {
                out.write_raw_byte(3);
                out.write_git_oid(oid);
                Ok(())
            }
            VerifiedReadQueryTarget::ForgePosition(stream) => {
                out.write_raw_byte(4);
                out.write_bytes("forge_stream", stream.as_bytes())
            }
        }
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let version = input.read_scalar::<u16>("verified_read_query.version")?;
        let capability_offset = input.offset();
        let capability = match input.read_raw_byte("verified_read_query.capability.variant")? {
            0 => VerifiedReadCapability::Unproven,
            1 => VerifiedReadCapability::EnvelopeV1,
            2 => VerifiedReadCapability::EnvelopeV2,
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "VerifiedReadCapability",
                    observed: u32::from(observed),
                    offset: capability_offset,
                });
            }
        };
        let offset = input.offset();
        let target = match input.read_raw_byte("verified_read_query.target.variant")? {
            1 => VerifiedReadQueryTarget::Ref(input.read_ref_name()?),
            2 => {
                let tx_id = TxId::from_internal_object_id(input.read_internal_object_id()?)
                    .map_err(CodecRefusal::from)?;
                VerifiedReadQueryTarget::Outcome(tx_id)
            }
            3 => VerifiedReadQueryTarget::Object(input.read_git_oid()?),
            4 => {
                let raw = input.read_bytes("forge_stream")?;
                let stream = AsciiSlug::try_new("forge_stream", raw).map_err(CodecRefusal::from)?;
                VerifiedReadQueryTarget::ForgePosition(stream)
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "VerifiedReadQueryTarget",
                    observed: u32::from(observed),
                    offset,
                });
            }
        };
        Ok(Self {
            version,
            capability,
            target,
        })
    }
}

/// Encodes one canonical verified-read query frame.
pub fn encode_verified_read_query(
    query: &VerifiedReadQueryEnvelope,
) -> Result<Vec<u8>, VerifiedReadRefusal> {
    encode_body(query).map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Decodes and independently verifies one canonical verified-read query frame.
pub fn decode_verified_read_query(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<VerifiedReadQueryEnvelope, VerifiedReadRefusal> {
    let query = decode_body::<VerifiedReadQueryEnvelope>(bytes, limits)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))?;
    if query.version != VERIFIED_READ_QUERY_V1 {
        return Err(VerifiedReadRefusal::UnsupportedEnvelopeVersion {
            observed: query.version,
        });
    }
    verify_canonical_frame(bytes, limits, &query)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))?;
    Ok(query)
}

/// An authorization policy at the read-serving boundary.
///
/// This trait does not grant access by itself. The serving layer supplies its
/// authenticated policy snapshot; this crate makes the order load-bearing by
/// calling it before the lookup closure that could disclose a ref's existence.
pub trait RefDisclosurePolicy {
    /// Whether `name` is within the caller's authorized disclosure scope.
    fn permits_ref_disclosure(&self, name: &RefName) -> bool;
}

/// An authorization policy for object disclosure at the read-serving boundary.
pub trait ObjectDisclosurePolicy {
    /// Whether `oid` is within the caller's authorized disclosure scope.
    fn permits_object_disclosure(&self, oid: &GitOid) -> bool;
}

/// An authorization policy for forge-position stream disclosure at the read-serving boundary.
pub trait ForgePositionDisclosurePolicy {
    /// Whether `stream` is within the caller's authorized disclosure scope.
    fn permits_forge_position_disclosure(&self, stream: &AsciiSlug) -> bool;
}

/// An absence that was looked up only after authorization allowed disclosure.
///
/// It is intentionally not a Merkle non-membership proof. The wrapper keeps a
/// caller from constructing an absence answer without passing the
/// authorization-first constructor below.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedRefAbsence {
    name: RefName,
}

impl AuthorizedRefAbsence {
    /// The name whose authorized lookup found no ref.
    #[must_use]
    pub const fn name(&self) -> &RefName {
        &self.name
    }
}

/// An object absence that was looked up only after authorization allowed disclosure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedObjectAbsence {
    oid: GitOid,
}

impl AuthorizedObjectAbsence {
    /// The object identity whose absence was authorized for disclosure.
    #[must_use]
    pub const fn oid(&self) -> &GitOid {
        &self.oid
    }
}

/// A forge-position stream absence looked up only after authorization allowed disclosure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedForgePositionAbsence {
    stream: AsciiSlug,
}

impl AuthorizedForgePositionAbsence {
    /// The stream label whose absence was authorized for disclosure.
    #[must_use]
    pub const fn stream(&self) -> &AsciiSlug {
        &self.stream
    }
}

/// Applies authorization before looking up a possible ref absence.
///
/// A denied caller receives exactly [`VerifiedReadRefusal::RefNotFoundOrUnauthorized`]
/// regardless of whether `lookup` would have found a ref. In particular, the
/// closure is not called in that branch, so a hidden ref cannot be probed by
/// observing lookup-specific behavior.
///
/// # Errors
///
/// [`VerifiedReadRefusal::RefNotFoundOrUnauthorized`] when disclosure is not
/// authorized, and [`VerifiedReadRefusal::RefPresent`] when the authorized
/// lookup found the requested ref.
pub fn authorize_ref_absence<P, L>(
    policy: &P,
    name: RefName,
    lookup: L,
) -> Result<AuthorizedRefAbsence, VerifiedReadRefusal>
where
    P: RefDisclosurePolicy + ?Sized,
    L: FnOnce(&RefName) -> bool,
{
    if !policy.permits_ref_disclosure(&name) {
        return Err(VerifiedReadRefusal::RefNotFoundOrUnauthorized);
    }
    if lookup(&name) {
        return Err(VerifiedReadRefusal::RefPresent);
    }
    Ok(AuthorizedRefAbsence { name })
}

/// Authorizes every additional name revealed by an ordered ref absence proof.
///
/// The serving boundary must call this after [`authorize_ref_absence`] and
/// proof construction, before returning the witness. A permitted query can
/// still have a hidden neighbouring ref. An empty V2 direct-ref map instead
/// reveals whether HEAD has a symbolic target, including the exact unborn
/// branch name when present; both HEAD and that target require disclosure.
/// Hash siblings in a populated tree reveal no additional names.
///
/// This check grants no membership, root selection, or freshness claim.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::RefNotFoundOrUnauthorized`] when any name
/// disclosed by the witness is outside the caller's authorized scope.
pub fn authorize_ref_absence_witness<P>(
    policy: &P,
    proof: &RefStateNonMembershipProof,
) -> Result<(), VerifiedReadRefusal>
where
    P: RefDisclosurePolicy + ?Sized,
{
    let permitted = match proof {
        RefStateNonMembershipProof::EmptyState => true,
        RefStateNonMembershipProof::BeforeFirst { first } => {
            policy.permits_ref_disclosure(first.name())
        }
        RefStateNonMembershipProof::Between {
            predecessor,
            successor,
        } => {
            policy.permits_ref_disclosure(predecessor.name())
                && policy.permits_ref_disclosure(successor.name())
        }
        RefStateNonMembershipProof::AfterLast { last } => {
            policy.permits_ref_disclosure(last.name())
        }
        RefStateNonMembershipProof::HeadOnly { head_target } => {
            let head = RefName::try_new_one_level(b"HEAD")
                .map_err(|_| VerifiedReadRefusal::RefNotFoundOrUnauthorized)?;
            policy.permits_ref_disclosure(&head)
                && head_target
                    .as_ref()
                    .is_none_or(|target| policy.permits_ref_disclosure(target))
        }
    };
    if permitted {
        Ok(())
    } else {
        Err(VerifiedReadRefusal::RefNotFoundOrUnauthorized)
    }
}

/// Applies authorization before looking up a possible object absence.
///
/// A denied caller receives exactly [`VerifiedReadRefusal::ObjectNotFoundOrUnauthorized`]
/// regardless of whether `lookup` would have found an object. The closure is not called
/// in that branch, preventing existence probing.
///
/// # Errors
///
/// [`VerifiedReadRefusal::ObjectNotFoundOrUnauthorized`] when disclosure is not
/// authorized, and [`VerifiedReadRefusal::ObjectPresent`] when the authorized
/// lookup found the requested object.
pub fn authorize_object_absence<P, L>(
    policy: &P,
    oid: GitOid,
    lookup: L,
) -> Result<AuthorizedObjectAbsence, VerifiedReadRefusal>
where
    P: ObjectDisclosurePolicy + ?Sized,
    L: FnOnce(&GitOid) -> bool,
{
    if !policy.permits_object_disclosure(&oid) {
        return Err(VerifiedReadRefusal::ObjectNotFoundOrUnauthorized);
    }
    if lookup(&oid) {
        return Err(VerifiedReadRefusal::ObjectPresent);
    }
    Ok(AuthorizedObjectAbsence { oid })
}

/// Authorizes every additional object identity revealed by an ordered object
/// absence proof.
///
/// The serving boundary must call this after [`authorize_object_absence`] and
/// proof construction, before returning the witness: a permitted query can
/// still have a hidden neighbouring object OID.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::ObjectNotFoundOrUnauthorized`] when any
/// neighbour object identity disclosed by the witness is outside the caller's
/// authorized scope.
pub fn authorize_object_absence_witness<P>(
    policy: &P,
    proof: &ObjectClosureNonMembershipProof,
) -> Result<(), VerifiedReadRefusal>
where
    P: ObjectDisclosurePolicy + ?Sized,
{
    let permitted = match proof {
        ObjectClosureNonMembershipProof::EmptyClosure => true,
        ObjectClosureNonMembershipProof::BeforeFirst { first } => {
            policy.permits_object_disclosure(first.oid())
        }
        ObjectClosureNonMembershipProof::Between {
            predecessor,
            successor,
        } => {
            policy.permits_object_disclosure(predecessor.oid())
                && policy.permits_object_disclosure(successor.oid())
        }
        ObjectClosureNonMembershipProof::AfterLast { last } => {
            policy.permits_object_disclosure(last.oid())
        }
    };
    if permitted {
        Ok(())
    } else {
        Err(VerifiedReadRefusal::ObjectNotFoundOrUnauthorized)
    }
}

/// Applies authorization before looking up a possible forge-position stream absence.
///
/// A denied caller receives [`VerifiedReadRefusal::ForgePositionNotFoundOrUnauthorized`]
/// without invoking `lookup`, preventing existence probing across authorization boundaries.
///
/// # Errors
///
/// [`VerifiedReadRefusal::ForgePositionNotFoundOrUnauthorized`] when disclosure is
/// unauthorized, and [`VerifiedReadRefusal::ForgePositionPresent`] when the
/// authorized lookup found the stream.
pub fn authorize_forge_position_absence<P, L>(
    policy: &P,
    stream: AsciiSlug,
    lookup: L,
) -> Result<AuthorizedForgePositionAbsence, VerifiedReadRefusal>
where
    P: ForgePositionDisclosurePolicy + ?Sized,
    L: FnOnce(&AsciiSlug) -> bool,
{
    if !policy.permits_forge_position_disclosure(&stream) {
        return Err(VerifiedReadRefusal::ForgePositionNotFoundOrUnauthorized);
    }
    if lookup(&stream) {
        return Err(VerifiedReadRefusal::ForgePositionPresent);
    }
    Ok(AuthorizedForgePositionAbsence { stream })
}

/// Authorizes every additional stream identity revealed by an ordered V2
/// forge-position absence proof before returning it to the caller.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::ForgePositionNotFoundOrUnauthorized`] when
/// any bracketing neighbour stream is outside the caller's authorized scope.
pub fn authorize_forge_position_absence_witness<P>(
    policy: &P,
    proof: &ForgePositionNonMembershipProofV2,
) -> Result<(), VerifiedReadRefusal>
where
    P: ForgePositionDisclosurePolicy + ?Sized,
{
    let permitted = match proof {
        ForgePositionNonMembershipProofV2::EmptyState => true,
        ForgePositionNonMembershipProofV2::BeforeFirst { first } => {
            policy.permits_forge_position_disclosure(&first.entry().stream())
        }
        ForgePositionNonMembershipProofV2::Between {
            predecessor,
            successor,
        } => {
            policy.permits_forge_position_disclosure(&predecessor.entry().stream())
                && policy.permits_forge_position_disclosure(&successor.entry().stream())
        }
        ForgePositionNonMembershipProofV2::AfterLast { last } => {
            policy.permits_forge_position_disclosure(&last.entry().stream())
        }
    };
    if permitted {
        Ok(())
    } else {
        Err(VerifiedReadRefusal::ForgePositionNotFoundOrUnauthorized)
    }
}

/// One answer that a version-one envelope can carry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedReadAnswer {
    /// A ref and the membership path under the pinned head's `ref_root`.
    RefMembership {
        /// Ref name claimed by the serving cell.
        name: RefName,
        /// Native object identity claimed for `name`.
        oid: GitOid,
        /// Merkle path generated from the canonical ref-state layout.
        proof: Box<MerkleProof>,
    },
    /// A terminal outcome and the membership path under the pinned head's
    /// `outcome_index_root`.
    OutcomeMembership {
        /// Transaction identity claimed by the serving cell.
        tx_id: TxId,
        /// Terminal outcome claimed for `tx_id`.
        outcome: Box<TerminalOutcome>,
        /// Merkle path generated from the canonical outcome-index layout.
        proof: Box<MerkleProof>,
    },
    /// An authorization-gated absence and its ordered V1 Merkle witness.
    ///
    /// The absence wrapper can only be obtained through
    /// [`authorize_ref_absence`], which runs the disclosure policy before the
    /// lookup. The proof still has to verify under the exact pinned ref root.
    AuthorizedRefAbsence {
        /// The name whose absence was authorized for disclosure.
        absence: AuthorizedRefAbsence,
        /// Ordered neighbour evidence for that absence.
        proof: Box<RefStateNonMembershipProof>,
    },
}

/// Authority-bound witness tying an object-closure Merkle root directly to the
/// client's pinned `RepositoryAuthorityHeadBody`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObjectClosureWitness {
    /// Repository genesis (`latest_committed_rcr_id == None` and
    /// `latest_repository_sequence == None`), committing to the empty Merkle
    /// object closure without a committed `RepositoryCommitRecord`.
    GenesisEmpty,
    /// The committed `RepositoryCommitRecord` whose canonical identity equals
    /// `pinned.body().latest_committed_rcr_id` and carries the cumulative
    /// Merkle `object_closure_root`.
    SelectedCommitRecord(Box<RepositoryCommitRecord>),
}

/// One answer that a version-two envelope can carry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedReadAnswerV2 {
    /// A ref and the membership path under the pinned head's `ref_root`.
    RefMembership {
        /// Ref name claimed by the serving cell.
        name: RefName,
        /// Native object identity claimed for `name`.
        oid: GitOid,
        /// Merkle path generated from the canonical ref-state layout.
        proof: Box<MerkleProof>,
    },
    /// A terminal outcome and the membership path under the pinned head's
    /// `outcome_index_root`.
    OutcomeMembership {
        /// Transaction identity claimed by the serving cell.
        tx_id: TxId,
        /// Terminal outcome claimed for `tx_id`.
        outcome: Box<TerminalOutcome>,
        /// Merkle path generated from the canonical outcome-index layout.
        proof: Box<MerkleProof>,
    },
    /// An authorization-gated ref absence and its ordered Merkle witness.
    AuthorizedRefAbsence {
        /// The name whose absence was authorized for disclosure.
        absence: AuthorizedRefAbsence,
        /// Ordered neighbour evidence for that absence.
        proof: Box<RefStateNonMembershipProof>,
    },
    /// An object identity, its authority-bound commit witness, and its
    /// membership path under the cumulative object-closure Merkle root.
    ObjectMembership {
        /// Object identity claimed by the serving cell.
        oid: GitOid,
        /// Authority-bound witness deriving `object_closure_root` from `pinned`.
        witness: ObjectClosureWitness,
        /// Merkle path generated from the canonical object-closure layout.
        proof: Box<MerkleProof>,
    },
    /// An authorization-gated object absence, its authority-bound commit
    /// witness, and its ordered Merkle non-membership proof.
    AuthorizedObjectAbsence {
        /// The object identity whose absence was authorized for disclosure.
        absence: AuthorizedObjectAbsence,
        /// Authority-bound witness deriving `object_closure_root` from `pinned`.
        witness: ObjectClosureWitness,
        /// Ordered neighbour evidence for that absence.
        proof: Box<ObjectClosureNonMembershipProof>,
    },
    /// A forge-position frontier entry and its membership path pinned directly
    /// to `pinned.body().forge_position_root` under layout code point `3`.
    ForgePositionMembership {
        /// Canonical forge-position frontier entry claimed by the serving cell.
        entry: ForgePositionLeafV2,
        /// Merkle path under `forge-position-merkle` v2.0.
        proof: Box<MerkleProof>,
    },
    /// An authorization-gated forge-position stream absence and its ordered V2
    /// Merkle non-membership proof pinned directly to `forge_position_root`.
    AuthorizedForgePositionAbsence {
        /// The stream label whose absence was authorized for disclosure.
        absence: AuthorizedForgePositionAbsence,
        /// Ordered neighbour evidence for that absence.
        proof: Box<ForgePositionNonMembershipProofV2>,
    },
}

/// The exact repository-configuration body selected by an authority head.
///
/// Envelope V1 describes the proof-envelope grammar, not the configuration
/// schema.  Repository incarnation support selected schema-major 2 while
/// retaining the same authority-head `configuration_root` slot; erasing that
/// distinction and recreating a schema-major 1 body would change the canonical
/// identity.  A verifier therefore keeps the selected body typed and computes
/// its identity from its own canonical schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedReadConfiguration {
    /// The original repository-configuration schema.
    RepositoryV1(RepositoryConfigurationBody),
    /// The byte-stable incarnation-bound repository-configuration schema 2.0.
    ///
    /// This variant preserves its exact canonical body so verification can
    /// recompute the head-selected `configuration_root`.
    RepositoryIncarnationV2(RepositoryIncarnationConfigurationBody),
    /// The policy-root-aware incarnation-bound repository-configuration schema 2.1.
    ///
    /// A 2.1 body with no policy root has the same normalized policy facts as
    /// a 2.0 body, but a different canonical identity.  Keeping the exact
    /// minor here prevents either body from impersonating the other.
    RepositoryIncarnationV2_1(RepositoryIncarnationConfigurationBodyV2_1),
    /// Revocation-aware schema 2.2, including the exact optional generation root.
    ///
    /// Neither an absent revocation root nor a matching normalized projection
    /// permits downgrading this body to 2.1. Its schema is part of its identity.
    RepositoryIncarnationV2_2(RepositoryIncarnationConfigurationBodyV2_2),
}

impl VerifiedReadConfiguration {
    /// The root-layout interpretation committed by this exact configuration.
    #[must_use]
    pub const fn root_layout(&self) -> RootLayoutVersion {
        match self {
            Self::RepositoryV1(configuration) => configuration.root_layout,
            Self::RepositoryIncarnationV2(configuration) => configuration.root_layout,
            Self::RepositoryIncarnationV2_1(configuration) => configuration.root_layout,
            Self::RepositoryIncarnationV2_2(configuration) => configuration.root_layout,
        }
    }
}

/// A versioned proof response tied to the head body the server claims to have
/// used.
///
/// The client still supplies [`PinnedAuthorityHead`] to [`verify_envelope`].
/// Carrying a head in the response helps transports frame one self-contained
/// record, but does not give a serving cell authority to select it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedReadEnvelope {
    version: u16,
    head: RepositoryAuthorityHeadBody,
    configuration: Option<VerifiedReadConfiguration>,
    answer: VerifiedReadAnswer,
}

impl VerifiedReadEnvelope {
    /// Constructs a version-one envelope.
    #[must_use]
    pub fn new(
        head: RepositoryAuthorityHeadBody,
        configuration: Option<RepositoryConfigurationBody>,
        answer: VerifiedReadAnswer,
    ) -> Self {
        let configuration = configuration.map(VerifiedReadConfiguration::RepositoryV1);
        Self::new_with_exact_configuration(head, configuration, answer)
    }

    /// Constructs a version-one envelope carrying the exact selected
    /// configuration schema.
    ///
    /// This is the serving-side constructor for repositories whose authority
    /// head selects an incarnation-bound configuration.  It deliberately takes
    /// the body rather than a root supplied by the serving cell: verification
    /// re-identifies this canonical body and requires that identity to equal
    /// the pinned head's `configuration_root`.
    #[must_use]
    pub const fn new_with_exact_configuration(
        head: RepositoryAuthorityHeadBody,
        configuration: Option<VerifiedReadConfiguration>,
        answer: VerifiedReadAnswer,
    ) -> Self {
        Self {
            version: VERIFIED_READ_ENVELOPE_V1,
            head,
            configuration,
            answer,
        }
    }

    /// Validates and constructs an envelope from a transport-decoded version.
    ///
    /// # Errors
    ///
    /// [`VerifiedReadRefusal::UnsupportedEnvelopeVersion`] when `version` is
    /// unknown to this verifier.
    pub fn from_versioned_parts(
        version: u16,
        head: RepositoryAuthorityHeadBody,
        configuration: Option<RepositoryConfigurationBody>,
        answer: VerifiedReadAnswer,
    ) -> Result<Self, VerifiedReadRefusal> {
        let configuration = configuration.map(VerifiedReadConfiguration::RepositoryV1);
        Self::from_versioned_parts_with_exact_configuration(version, head, configuration, answer)
    }

    /// Validates and constructs an envelope carrying the exact selected
    /// configuration schema from a transport-decoded version.
    ///
    /// # Errors
    ///
    /// [`VerifiedReadRefusal::UnsupportedEnvelopeVersion`] when `version` is
    /// unknown to this verifier.
    pub fn from_versioned_parts_with_exact_configuration(
        version: u16,
        head: RepositoryAuthorityHeadBody,
        configuration: Option<VerifiedReadConfiguration>,
        answer: VerifiedReadAnswer,
    ) -> Result<Self, VerifiedReadRefusal> {
        if version != VERIFIED_READ_ENVELOPE_V1 {
            return Err(VerifiedReadRefusal::UnsupportedEnvelopeVersion { observed: version });
        }
        Ok(Self {
            version,
            head,
            configuration,
            answer,
        })
    }

    /// The accepted envelope version.
    #[must_use]
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// The head body carried by the serving cell.
    #[must_use]
    pub const fn head(&self) -> &RepositoryAuthorityHeadBody {
        &self.head
    }

    /// The configuration body used to establish a non-legacy root layout.
    #[must_use]
    pub const fn configuration(&self) -> Option<&RepositoryConfigurationBody> {
        match self.configuration.as_ref() {
            Some(VerifiedReadConfiguration::RepositoryV1(configuration)) => Some(configuration),
            Some(
                VerifiedReadConfiguration::RepositoryIncarnationV2(_)
                | VerifiedReadConfiguration::RepositoryIncarnationV2_1(_)
                | VerifiedReadConfiguration::RepositoryIncarnationV2_2(_),
            )
            | None => None,
        }
    }

    /// The exact configuration body whose identity the verifier binds to the
    /// pinned head when a ref proof needs a non-legacy layout.
    #[must_use]
    pub const fn exact_configuration(&self) -> Option<&VerifiedReadConfiguration> {
        self.configuration.as_ref()
    }

    /// The claimed answer and proof path.
    #[must_use]
    pub const fn answer(&self) -> &VerifiedReadAnswer {
        &self.answer
    }
}

impl CanonicalBody for VerifiedReadEnvelope {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/verified-read-envelope/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("verified-read-envelope");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        if self.version != VERIFIED_READ_ENVELOPE_V1 {
            return Err(CodecRefusal::VariantUnknown {
                field: "VerifiedReadEnvelope.version",
                observed: u32::from(self.version),
                offset: out.len().try_into().unwrap_or(u64::MAX),
            });
        }
        out.write_scalar(self.version);
        self.head.write_payload(out)?;
        write_configuration(out, self.configuration.as_ref())?;
        write_answer(out, &self.answer)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let version = input.read_scalar::<u16>("verified_read_envelope.version")?;
        let head = RepositoryAuthorityHeadBody::read_payload(input)?;
        let configuration = read_configuration(input)?;
        let answer = read_answer(input)?;
        Ok(Self {
            version,
            head,
            configuration,
            answer,
        })
    }
}

/// Encodes one version-one verified-read envelope for an untrusted relay.
///
/// The returned bytes are self-describing canonical codec bytes.  They do not
/// grant the relay authority: a client still verifies the decoded envelope
/// against its independently pinned head with [`verify_envelope`].
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] if a field cannot be represented
/// by the canonical codec.
pub fn encode_verified_read_envelope(
    envelope: &VerifiedReadEnvelope,
) -> Result<Vec<u8>, VerifiedReadRefusal> {
    encode_body(envelope).map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Decodes one relayed envelope without trusting the relay's chosen head.
///
/// Decoding checks canonical framing and field syntax.  It does not establish
/// membership or currentness; callers must pass the result to
/// [`verify_envelope`] with their independently authenticated
/// [`PinnedAuthorityHead`].
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::UnsupportedEnvelopeVersion`] for a wire
/// version this verifier does not understand, and
/// [`VerifiedReadRefusal::WireDecode`] for hostile or malformed codec bytes.
pub fn decode_verified_read_envelope(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<VerifiedReadEnvelope, VerifiedReadRefusal> {
    let envelope = decode_body::<VerifiedReadEnvelope>(bytes, limits)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))?;
    if envelope.version != VERIFIED_READ_ENVELOPE_V1 {
        return Err(VerifiedReadRefusal::UnsupportedEnvelopeVersion {
            observed: envelope.version,
        });
    }
    verify_canonical_frame(bytes, limits, &envelope)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))?;
    Ok(envelope)
}

/// A version-two proof response capable of carrying authority-bound object
/// membership and authorized object absence answers alongside ref and outcome
/// proofs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedReadEnvelopeV2 {
    version: u16,
    head: RepositoryAuthorityHeadBody,
    configuration: Option<VerifiedReadConfiguration>,
    answer: VerifiedReadAnswerV2,
}

impl VerifiedReadEnvelopeV2 {
    /// Constructs a version-two envelope.
    #[must_use]
    pub fn new(
        head: RepositoryAuthorityHeadBody,
        configuration: Option<RepositoryConfigurationBody>,
        answer: VerifiedReadAnswerV2,
    ) -> Self {
        let configuration = configuration.map(VerifiedReadConfiguration::RepositoryV1);
        Self::new_with_exact_configuration(head, configuration, answer)
    }

    /// Constructs a version-two envelope carrying the exact selected
    /// configuration schema.
    #[must_use]
    pub const fn new_with_exact_configuration(
        head: RepositoryAuthorityHeadBody,
        configuration: Option<VerifiedReadConfiguration>,
        answer: VerifiedReadAnswerV2,
    ) -> Self {
        Self {
            version: VERIFIED_READ_ENVELOPE_V2,
            head,
            configuration,
            answer,
        }
    }

    /// Validates and constructs an envelope from a transport-decoded version.
    ///
    /// # Errors
    ///
    /// [`VerifiedReadRefusal::UnsupportedEnvelopeVersion`] when `version` is
    /// not [`VERIFIED_READ_ENVELOPE_V2`].
    pub fn from_versioned_parts(
        version: u16,
        head: RepositoryAuthorityHeadBody,
        configuration: Option<RepositoryConfigurationBody>,
        answer: VerifiedReadAnswerV2,
    ) -> Result<Self, VerifiedReadRefusal> {
        let configuration = configuration.map(VerifiedReadConfiguration::RepositoryV1);
        Self::from_versioned_parts_with_exact_configuration(version, head, configuration, answer)
    }

    /// Validates and constructs an envelope carrying the exact selected
    /// configuration schema from a transport-decoded version.
    ///
    /// # Errors
    ///
    /// [`VerifiedReadRefusal::UnsupportedEnvelopeVersion`] when `version` is
    /// not [`VERIFIED_READ_ENVELOPE_V2`].
    pub fn from_versioned_parts_with_exact_configuration(
        version: u16,
        head: RepositoryAuthorityHeadBody,
        configuration: Option<VerifiedReadConfiguration>,
        answer: VerifiedReadAnswerV2,
    ) -> Result<Self, VerifiedReadRefusal> {
        if version != VERIFIED_READ_ENVELOPE_V2 {
            return Err(VerifiedReadRefusal::UnsupportedEnvelopeVersion { observed: version });
        }
        Ok(Self {
            version,
            head,
            configuration,
            answer,
        })
    }

    /// The accepted envelope version.
    #[must_use]
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// The head body carried by the serving cell.
    #[must_use]
    pub const fn head(&self) -> &RepositoryAuthorityHeadBody {
        &self.head
    }

    /// The configuration body used to establish a non-legacy root layout.
    #[must_use]
    pub const fn configuration(&self) -> Option<&RepositoryConfigurationBody> {
        match self.configuration.as_ref() {
            Some(VerifiedReadConfiguration::RepositoryV1(configuration)) => Some(configuration),
            Some(
                VerifiedReadConfiguration::RepositoryIncarnationV2(_)
                | VerifiedReadConfiguration::RepositoryIncarnationV2_1(_)
                | VerifiedReadConfiguration::RepositoryIncarnationV2_2(_),
            )
            | None => None,
        }
    }

    /// The exact configuration body whose identity the verifier binds to the
    /// pinned head when a proof needs a non-legacy layout.
    #[must_use]
    pub const fn exact_configuration(&self) -> Option<&VerifiedReadConfiguration> {
        self.configuration.as_ref()
    }

    /// The claimed answer and proof path.
    #[must_use]
    pub const fn answer(&self) -> &VerifiedReadAnswerV2 {
        &self.answer
    }
}

impl CanonicalBody for VerifiedReadEnvelopeV2 {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/verified-read-envelope/v2");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("verified-read-envelope-v2");
    const SCHEMA_MAJOR: u16 = 2;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        if self.version != VERIFIED_READ_ENVELOPE_V2 {
            return Err(CodecRefusal::VariantUnknown {
                field: "VerifiedReadEnvelopeV2.version",
                observed: u32::from(self.version),
                offset: out.len().try_into().unwrap_or(u64::MAX),
            });
        }
        out.write_scalar(self.version);
        self.head.write_payload(out)?;
        write_configuration(out, self.configuration.as_ref())?;
        write_answer_v2(out, &self.answer)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let version = input.read_scalar::<u16>("verified_read_envelope_v2.version")?;
        let head = RepositoryAuthorityHeadBody::read_payload(input)?;
        let configuration = read_configuration(input)?;
        let answer = read_answer_v2(input)?;
        Ok(Self {
            version,
            head,
            configuration,
            answer,
        })
    }
}

/// Encodes one version-two verified-read envelope for an untrusted relay.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::WireDecode`] if a field cannot be represented
/// by the canonical codec.
pub fn encode_verified_read_envelope_v2(
    envelope: &VerifiedReadEnvelopeV2,
) -> Result<Vec<u8>, VerifiedReadRefusal> {
    encode_body(envelope).map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))
}

/// Decodes one version-two relayed envelope without trusting the relay's chosen
/// head.
///
/// # Errors
///
/// Returns [`VerifiedReadRefusal::UnsupportedEnvelopeVersion`] for a wire
/// version other than [`VERIFIED_READ_ENVELOPE_V2`], and
/// [`VerifiedReadRefusal::WireDecode`] for hostile or malformed codec bytes.
pub fn decode_verified_read_envelope_v2(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<VerifiedReadEnvelopeV2, VerifiedReadRefusal> {
    let envelope = decode_body::<VerifiedReadEnvelopeV2>(bytes, limits)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))?;
    if envelope.version != VERIFIED_READ_ENVELOPE_V2 {
        return Err(VerifiedReadRefusal::UnsupportedEnvelopeVersion {
            observed: envelope.version,
        });
    }
    verify_canonical_frame(bytes, limits, &envelope)
        .map_err(|refusal| VerifiedReadRefusal::WireDecode(Box::new(refusal)))?;
    Ok(envelope)
}

fn write_merkle_proof_payload(out: &mut Encoder, proof: &MerkleProof) -> Result<(), CodecRefusal> {
    out.write_scalar(usize_to_u64("merkle_proof.index", proof.index())?);
    out.write_scalar(usize_to_u64("merkle_proof.leaf_count", proof.leaf_count())?);
    out.write_sequence("merkle_proof.siblings", proof.siblings(), |out, sibling| {
        out.write_digest_bytes(sibling)
    })
}

/// Decodes one Merkle proof, refusing a leaf position the proof's own declared
/// tree cannot contain.
///
/// # Why the bound is checked here, on the wire values
///
/// `MerkleProof::new` says outright that its index, leaf count and siblings are
/// *claims* and that nothing about them is trusted, so hostile values reach it
/// by design. The fold downstream already refuses them, and the object-absence
/// verifier uses checked arithmetic on the decoded index. This check does not
/// replace either; it stops a proof that can never verify from being
/// constructed at all, which is where a bound belongs when the value is
/// attacker-supplied and the constraint is knowable from the bytes themselves.
///
/// It runs on the raw `u64` pair, deliberately, **before** either value is
/// narrowed to `usize`. That ordering is the point rather than a detail: on a
/// 64-bit target `u64::MAX` narrows successfully and flows on, while on a
/// 32-bit target the same bytes would be refused by the narrowing with a
/// different field and a different limit. Refusal behaviour is compatibility
/// semantics, so the same hostile bytes must produce the same typed refusal on
/// every target, and only a check above the narrowing gives that.
///
/// # The rule
///
/// A membership path names one leaf of a tree with `leaf_count` leaves, so
/// `index < leaf_count` is the whole constraint. An empty tree falls out of it
/// with no separate case: no index satisfies `index < 0`, which is correct —
/// there is no leaf to prove, and every proof carried on this wire is a
/// membership path, including the neighbour paths inside an absence proof. The
/// arms that name no object at all, `EmptyState` and `EmptyClosure`, carry no
/// `MerkleProof` and never reach here.
fn read_merkle_proof_payload(input: &mut Decoder<'_>) -> Result<MerkleProof, CodecRefusal> {
    let declared_index = input.read_scalar::<u64>("merkle_proof.index")?;
    let declared_leaf_count = input.read_scalar::<u64>("merkle_proof.leaf_count")?;
    if declared_index >= declared_leaf_count {
        return Err(CodecRefusal::ValueUnrepresentable {
            field: "merkle_proof.index",
            observed: declared_index,
            // The largest position the declared tree admits. Saturating rather
            // than wrapping so an empty tree reports a limit of zero while
            // still refusing index zero: the bound is `index < leaf_count`, and
            // a tree with no leaves admits nothing at all.
            limit: declared_leaf_count.saturating_sub(1),
        });
    }
    let index = u64_to_usize("merkle_proof.index", declared_index)?;
    let leaf_count = u64_to_usize("merkle_proof.leaf_count", declared_leaf_count)?;
    let siblings = input.read_sequence("merkle_proof.siblings", Decoder::read_digest_bytes)?;
    Ok(MerkleProof::new(index, leaf_count, siblings))
}

fn write_ref_state_neighbour(
    out: &mut Encoder,
    neighbour: &RefStateNeighbour,
) -> Result<(), CodecRefusal> {
    out.write_ref_name(neighbour.name())?;
    out.write_git_oid(neighbour.oid());
    write_merkle_proof_payload(out, neighbour.proof())
}

fn read_ref_state_neighbour(input: &mut Decoder<'_>) -> Result<RefStateNeighbour, CodecRefusal> {
    let name = input.read_ref_name()?;
    let oid = input.read_git_oid()?;
    let proof = read_merkle_proof_payload(input)?;
    Ok(RefStateNeighbour::new(name, oid, proof))
}

fn write_non_membership_proof_payload(
    out: &mut Encoder,
    proof: &RefStateNonMembershipProof,
) -> Result<(), CodecRefusal> {
    match proof {
        RefStateNonMembershipProof::EmptyState => out.write_raw_byte(0),
        RefStateNonMembershipProof::BeforeFirst { first } => {
            out.write_raw_byte(1);
            write_ref_state_neighbour(out, first)?;
        }
        RefStateNonMembershipProof::Between {
            predecessor,
            successor,
        } => {
            out.write_raw_byte(2);
            write_ref_state_neighbour(out, predecessor)?;
            write_ref_state_neighbour(out, successor)?;
        }
        RefStateNonMembershipProof::AfterLast { last } => {
            out.write_raw_byte(3);
            write_ref_state_neighbour(out, last)?;
        }
        RefStateNonMembershipProof::HeadOnly { head_target } => {
            out.write_raw_byte(4);
            out.write_option(head_target.as_ref(), Encoder::write_ref_name)?;
        }
    }
    Ok(())
}

fn read_non_membership_proof_payload(
    input: &mut Decoder<'_>,
) -> Result<RefStateNonMembershipProof, CodecRefusal> {
    let offset = input.offset();
    match input.read_raw_byte("ref_state_non_membership_proof.variant")? {
        0 => Ok(RefStateNonMembershipProof::EmptyState),
        1 => Ok(RefStateNonMembershipProof::BeforeFirst {
            first: Box::new(read_ref_state_neighbour(input)?),
        }),
        2 => Ok(RefStateNonMembershipProof::Between {
            predecessor: Box::new(read_ref_state_neighbour(input)?),
            successor: Box::new(read_ref_state_neighbour(input)?),
        }),
        3 => Ok(RefStateNonMembershipProof::AfterLast {
            last: Box::new(read_ref_state_neighbour(input)?),
        }),
        4 => Ok(RefStateNonMembershipProof::HeadOnly {
            head_target: input.read_option(
                "ref_state_non_membership_proof.head_target",
                Decoder::read_ref_name,
            )?,
        }),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "RefStateNonMembershipProof",
            observed: u32::from(observed),
            offset,
        }),
    }
}

fn write_object_closure_neighbour(
    out: &mut Encoder,
    neighbour: &ObjectClosureNeighbour,
) -> Result<(), CodecRefusal> {
    out.write_git_oid(neighbour.oid());
    write_merkle_proof_payload(out, neighbour.proof())
}

fn read_object_closure_neighbour(
    input: &mut Decoder<'_>,
) -> Result<ObjectClosureNeighbour, CodecRefusal> {
    let oid = input.read_git_oid()?;
    let proof = read_merkle_proof_payload(input)?;
    Ok(ObjectClosureNeighbour::new(oid, proof))
}

fn write_object_non_membership_proof_payload(
    out: &mut Encoder,
    proof: &ObjectClosureNonMembershipProof,
) -> Result<(), CodecRefusal> {
    match proof {
        ObjectClosureNonMembershipProof::EmptyClosure => out.write_raw_byte(0),
        ObjectClosureNonMembershipProof::BeforeFirst { first } => {
            out.write_raw_byte(1);
            write_object_closure_neighbour(out, first)?;
        }
        ObjectClosureNonMembershipProof::Between {
            predecessor,
            successor,
        } => {
            out.write_raw_byte(2);
            write_object_closure_neighbour(out, predecessor)?;
            write_object_closure_neighbour(out, successor)?;
        }
        ObjectClosureNonMembershipProof::AfterLast { last } => {
            out.write_raw_byte(3);
            write_object_closure_neighbour(out, last)?;
        }
    }
    Ok(())
}

fn read_object_non_membership_proof_payload(
    input: &mut Decoder<'_>,
) -> Result<ObjectClosureNonMembershipProof, CodecRefusal> {
    let offset = input.offset();
    match input.read_raw_byte("object_closure_non_membership_proof.variant")? {
        0 => Ok(ObjectClosureNonMembershipProof::EmptyClosure),
        1 => Ok(ObjectClosureNonMembershipProof::BeforeFirst {
            first: Box::new(read_object_closure_neighbour(input)?),
        }),
        2 => Ok(ObjectClosureNonMembershipProof::Between {
            predecessor: Box::new(read_object_closure_neighbour(input)?),
            successor: Box::new(read_object_closure_neighbour(input)?),
        }),
        3 => Ok(ObjectClosureNonMembershipProof::AfterLast {
            last: Box::new(read_object_closure_neighbour(input)?),
        }),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "ObjectClosureNonMembershipProof",
            observed: u32::from(observed),
            offset,
        }),
    }
}

fn write_forge_position_leaf_v2(
    out: &mut Encoder,
    entry: &ForgePositionLeafV2,
) -> Result<(), CodecRefusal> {
    out.write_bytes("forge_stream", entry.stream().as_bytes())?;
    out.write_scalar(entry.predecessor_position());
    out.write_scalar(entry.event_count());
    out.write_digest(&entry.event_batch_root())
}

fn read_forge_position_leaf_v2(
    input: &mut Decoder<'_>,
) -> Result<ForgePositionLeafV2, CodecRefusal> {
    let raw_stream = input.read_bytes("forge_stream")?;
    let stream = AsciiSlug::try_new("forge_stream", raw_stream).map_err(CodecRefusal::from)?;
    let predecessor_position = input.read_scalar::<u64>("forge_position.predecessor_position")?;
    let event_count = input.read_scalar::<u32>("forge_position.event_count")?;
    let event_batch_root = input.read_digest()?;
    ForgePositionLeafV2::try_new(stream, predecessor_position, event_count, event_batch_root)
        .map_err(|_| CodecRefusal::ValueUnrepresentable {
            field: "forge_position.event_count",
            observed: u64::from(event_count),
            limit: u64::MAX,
        })
}

fn write_forge_position_neighbour_v2(
    out: &mut Encoder,
    neighbour: &ForgePositionNeighbourV2,
) -> Result<(), CodecRefusal> {
    write_forge_position_leaf_v2(out, neighbour.entry())?;
    write_merkle_proof_payload(out, neighbour.proof())
}

fn read_forge_position_neighbour_v2(
    input: &mut Decoder<'_>,
) -> Result<ForgePositionNeighbourV2, CodecRefusal> {
    let entry = read_forge_position_leaf_v2(input)?;
    let proof = read_merkle_proof_payload(input)?;
    Ok(ForgePositionNeighbourV2::new(entry, proof))
}

fn write_forge_position_non_membership_proof_v2_payload(
    out: &mut Encoder,
    proof: &ForgePositionNonMembershipProofV2,
) -> Result<(), CodecRefusal> {
    match proof {
        ForgePositionNonMembershipProofV2::EmptyState => out.write_raw_byte(0),
        ForgePositionNonMembershipProofV2::BeforeFirst { first } => {
            out.write_raw_byte(1);
            write_forge_position_neighbour_v2(out, first)?;
        }
        ForgePositionNonMembershipProofV2::Between {
            predecessor,
            successor,
        } => {
            out.write_raw_byte(2);
            write_forge_position_neighbour_v2(out, predecessor)?;
            write_forge_position_neighbour_v2(out, successor)?;
        }
        ForgePositionNonMembershipProofV2::AfterLast { last } => {
            out.write_raw_byte(3);
            write_forge_position_neighbour_v2(out, last)?;
        }
    }
    Ok(())
}

fn read_forge_position_non_membership_proof_v2_payload(
    input: &mut Decoder<'_>,
) -> Result<ForgePositionNonMembershipProofV2, CodecRefusal> {
    let offset = input.offset();
    match input.read_raw_byte("forge_position_non_membership_proof_v2.variant")? {
        0 => Ok(ForgePositionNonMembershipProofV2::EmptyState),
        1 => Ok(ForgePositionNonMembershipProofV2::BeforeFirst {
            first: Box::new(read_forge_position_neighbour_v2(input)?),
        }),
        2 => Ok(ForgePositionNonMembershipProofV2::Between {
            predecessor: Box::new(read_forge_position_neighbour_v2(input)?),
            successor: Box::new(read_forge_position_neighbour_v2(input)?),
        }),
        3 => Ok(ForgePositionNonMembershipProofV2::AfterLast {
            last: Box::new(read_forge_position_neighbour_v2(input)?),
        }),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "ForgePositionNonMembershipProofV2",
            observed: u32::from(observed),
            offset,
        }),
    }
}

fn write_configuration(
    out: &mut Encoder,
    configuration: Option<&VerifiedReadConfiguration>,
) -> Result<(), CodecRefusal> {
    out.write_option(configuration, |out, configuration| match configuration {
        VerifiedReadConfiguration::RepositoryV1(configuration) => {
            out.write_raw_byte(1);
            configuration.write_payload(out)
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2(configuration) => {
            out.write_raw_byte(2);
            configuration.write_payload(out)
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2_1(configuration) => {
            out.write_raw_byte(3);
            configuration.write_payload(out)
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2_2(configuration) => {
            out.write_raw_byte(4);
            configuration.write_payload(out)
        }
    })
}

fn read_configuration(
    input: &mut Decoder<'_>,
) -> Result<Option<VerifiedReadConfiguration>, CodecRefusal> {
    input.read_option("verified_read_envelope.configuration", |input| {
        let offset = input.offset();
        match input.read_raw_byte("verified_read_envelope.configuration.variant")? {
            1 => RepositoryConfigurationBody::read_payload(input)
                .map(VerifiedReadConfiguration::RepositoryV1),
            2 => RepositoryIncarnationConfigurationBody::read_payload(input)
                .map(VerifiedReadConfiguration::RepositoryIncarnationV2),
            3 => RepositoryIncarnationConfigurationBodyV2_1::read_payload(input)
                .map(VerifiedReadConfiguration::RepositoryIncarnationV2_1),
            4 => RepositoryIncarnationConfigurationBodyV2_2::read_payload(input)
                .map(VerifiedReadConfiguration::RepositoryIncarnationV2_2),
            observed => Err(CodecRefusal::VariantUnknown {
                field: "VerifiedReadConfiguration",
                observed: u32::from(observed),
                offset,
            }),
        }
    })
}

fn write_answer(out: &mut Encoder, answer: &VerifiedReadAnswer) -> Result<(), CodecRefusal> {
    match answer {
        VerifiedReadAnswer::RefMembership { name, oid, proof } => {
            out.write_raw_byte(1);
            out.write_ref_name(name)?;
            out.write_git_oid(oid);
            write_merkle_proof_payload(out, proof)
        }
        VerifiedReadAnswer::OutcomeMembership {
            tx_id,
            outcome,
            proof,
        } => {
            out.write_raw_byte(2);
            RepositoryDecision::write_canonical(
                out,
                &RepositoryDecision {
                    tx_id: *tx_id,
                    decision_sequence: outcome.decision_sequence,
                    outcome: outcome.outcome,
                },
            )?;
            write_merkle_proof_payload(out, proof)
        }
        VerifiedReadAnswer::AuthorizedRefAbsence { absence, proof } => {
            out.write_raw_byte(3);
            out.write_ref_name(absence.name())?;
            write_non_membership_proof_payload(out, proof)
        }
    }
}

fn read_answer(input: &mut Decoder<'_>) -> Result<VerifiedReadAnswer, CodecRefusal> {
    let offset = input.offset();
    match input.read_raw_byte("verified_read_envelope.answer.variant")? {
        1 => Ok(VerifiedReadAnswer::RefMembership {
            name: input.read_ref_name()?,
            oid: input.read_git_oid()?,
            proof: Box::new(read_merkle_proof_payload(input)?),
        }),
        2 => {
            let decision = RepositoryDecision::read_canonical(input)?;
            Ok(VerifiedReadAnswer::OutcomeMembership {
                tx_id: decision.tx_id,
                outcome: Box::new(TerminalOutcome {
                    decision_sequence: decision.decision_sequence,
                    outcome: decision.outcome,
                }),
                proof: Box::new(read_merkle_proof_payload(input)?),
            })
        }
        3 => Ok(VerifiedReadAnswer::AuthorizedRefAbsence {
            absence: AuthorizedRefAbsence {
                name: input.read_ref_name()?,
            },
            proof: Box::new(read_non_membership_proof_payload(input)?),
        }),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "VerifiedReadAnswer",
            observed: u32::from(observed),
            offset,
        }),
    }
}

fn write_object_closure_witness(
    out: &mut Encoder,
    witness: &ObjectClosureWitness,
) -> Result<(), CodecRefusal> {
    match witness {
        ObjectClosureWitness::GenesisEmpty => {
            out.write_raw_byte(0);
            Ok(())
        }
        ObjectClosureWitness::SelectedCommitRecord(record) => {
            out.write_raw_byte(1);
            record.write_payload(out)
        }
    }
}

fn read_object_closure_witness(
    input: &mut Decoder<'_>,
) -> Result<ObjectClosureWitness, CodecRefusal> {
    let offset = input.offset();
    match input.read_raw_byte("object_closure_witness.variant")? {
        0 => Ok(ObjectClosureWitness::GenesisEmpty),
        1 => RepositoryCommitRecord::read_payload(input)
            .map(Box::new)
            .map(ObjectClosureWitness::SelectedCommitRecord),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "ObjectClosureWitness",
            observed: u32::from(observed),
            offset,
        }),
    }
}

fn write_answer_v2(out: &mut Encoder, answer: &VerifiedReadAnswerV2) -> Result<(), CodecRefusal> {
    match answer {
        VerifiedReadAnswerV2::RefMembership { name, oid, proof } => {
            out.write_raw_byte(1);
            out.write_ref_name(name)?;
            out.write_git_oid(oid);
            write_merkle_proof_payload(out, proof)
        }
        VerifiedReadAnswerV2::OutcomeMembership {
            tx_id,
            outcome,
            proof,
        } => {
            out.write_raw_byte(2);
            RepositoryDecision::write_canonical(
                out,
                &RepositoryDecision {
                    tx_id: *tx_id,
                    decision_sequence: outcome.decision_sequence,
                    outcome: outcome.outcome,
                },
            )?;
            write_merkle_proof_payload(out, proof)
        }
        VerifiedReadAnswerV2::AuthorizedRefAbsence { absence, proof } => {
            out.write_raw_byte(3);
            out.write_ref_name(absence.name())?;
            write_non_membership_proof_payload(out, proof)
        }
        VerifiedReadAnswerV2::ObjectMembership {
            oid,
            witness,
            proof,
        } => {
            out.write_raw_byte(4);
            out.write_git_oid(oid);
            write_object_closure_witness(out, witness)?;
            write_merkle_proof_payload(out, proof)
        }
        VerifiedReadAnswerV2::AuthorizedObjectAbsence {
            absence,
            witness,
            proof,
        } => {
            out.write_raw_byte(5);
            out.write_git_oid(absence.oid());
            write_object_closure_witness(out, witness)?;
            write_object_non_membership_proof_payload(out, proof)
        }
        VerifiedReadAnswerV2::ForgePositionMembership { entry, proof } => {
            out.write_raw_byte(6);
            write_forge_position_leaf_v2(out, entry)?;
            write_merkle_proof_payload(out, proof)
        }
        VerifiedReadAnswerV2::AuthorizedForgePositionAbsence { absence, proof } => {
            out.write_raw_byte(7);
            out.write_bytes("forge_stream", absence.stream().as_bytes())?;
            write_forge_position_non_membership_proof_v2_payload(out, proof)
        }
    }
}

fn read_answer_v2(input: &mut Decoder<'_>) -> Result<VerifiedReadAnswerV2, CodecRefusal> {
    let offset = input.offset();
    match input.read_raw_byte("verified_read_envelope_v2.answer.variant")? {
        1 => Ok(VerifiedReadAnswerV2::RefMembership {
            name: input.read_ref_name()?,
            oid: input.read_git_oid()?,
            proof: Box::new(read_merkle_proof_payload(input)?),
        }),
        2 => {
            let decision = RepositoryDecision::read_canonical(input)?;
            Ok(VerifiedReadAnswerV2::OutcomeMembership {
                tx_id: decision.tx_id,
                outcome: Box::new(TerminalOutcome {
                    decision_sequence: decision.decision_sequence,
                    outcome: decision.outcome,
                }),
                proof: Box::new(read_merkle_proof_payload(input)?),
            })
        }
        3 => Ok(VerifiedReadAnswerV2::AuthorizedRefAbsence {
            absence: AuthorizedRefAbsence {
                name: input.read_ref_name()?,
            },
            proof: Box::new(read_non_membership_proof_payload(input)?),
        }),
        4 => Ok(VerifiedReadAnswerV2::ObjectMembership {
            oid: input.read_git_oid()?,
            witness: read_object_closure_witness(input)?,
            proof: Box::new(read_merkle_proof_payload(input)?),
        }),
        5 => Ok(VerifiedReadAnswerV2::AuthorizedObjectAbsence {
            absence: AuthorizedObjectAbsence {
                oid: input.read_git_oid()?,
            },
            witness: read_object_closure_witness(input)?,
            proof: Box::new(read_object_non_membership_proof_payload(input)?),
        }),
        6 => Ok(VerifiedReadAnswerV2::ForgePositionMembership {
            entry: read_forge_position_leaf_v2(input)?,
            proof: Box::new(read_merkle_proof_payload(input)?),
        }),
        7 => {
            let raw = input.read_bytes("forge_stream")?;
            let stream = AsciiSlug::try_new("forge_stream", raw).map_err(CodecRefusal::from)?;
            Ok(VerifiedReadAnswerV2::AuthorizedForgePositionAbsence {
                absence: AuthorizedForgePositionAbsence { stream },
                proof: Box::new(read_forge_position_non_membership_proof_v2_payload(input)?),
            })
        }
        observed => Err(CodecRefusal::VariantUnknown {
            field: "VerifiedReadAnswerV2",
            observed: u32::from(observed),
            offset,
        }),
    }
}

fn usize_to_u64(field: &'static str, value: usize) -> Result<u64, CodecRefusal> {
    u64::try_from(value).map_err(|_| CodecRefusal::ValueUnrepresentable {
        field,
        observed: u64::MAX,
        limit: u64::MAX,
    })
}

fn u64_to_usize(field: &'static str, value: u64) -> Result<usize, CodecRefusal> {
    usize::try_from(value).map_err(|_| CodecRefusal::ValueUnrepresentable {
        field,
        observed: value,
        limit: u64::try_from(usize::MAX).unwrap_or(u64::MAX),
    })
}

/// Successful membership verification under one exact pinned root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifiedMembership {
    /// A ref membership proof verified against the pinned head's `ref_root`.
    Ref,
    /// An authorization-gated ref non-membership proof verified against the
    /// pinned head's `ref_root`.
    RefAbsence,
    /// An outcome membership proof verified against the pinned head's
    /// `outcome_index_root`.
    Outcome,
    /// An object membership proof verified against the authority-bound object
    /// closure root selected by the pinned head.
    Object,
    /// An authorization-gated object non-membership proof verified against the
    /// authority-bound object closure root selected by the pinned head.
    ObjectAbsence,
    /// A forge-position membership proof verified against the pinned head's
    /// `forge_position_root` under layout code point `3`.
    ForgePosition,
    /// An authorization-gated forge-position non-membership proof verified
    /// against the pinned head's `forge_position_root` under layout code point `3`.
    ForgePositionAbsence,
}

/// A failure to form, gate, or verify a verified-read answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedReadRefusal {
    /// The response named an envelope version this verifier does not support.
    UnsupportedEnvelopeVersion {
        /// Version observed in transport data.
        observed: u16,
    },
    /// The serving cell's carried head differs from the client's pin.
    PinnedHeadMismatch,
    /// The configuration body could not be canonically identified.
    ConfigurationIdentityUnavailable,
    /// The configuration body does not identify to the pinned head's
    /// `configuration_root`.
    ConfigurationRootMismatch,
    /// The carried commit-record witness could not be canonically identified.
    CommitRecordIdentityUnavailable,
    /// The carried object-closure witness does not match the pinned authority head.
    ObjectWitnessHeadMismatch,
    /// The canonical wire body was truncated, non-canonical, or otherwise
    /// refused before a proof could be considered.
    WireDecode(Box<CodecRefusal>),
    /// The selected layout does not admit a ref-state membership proof.
    RefLayout(Box<MerkleRefusal>),
    /// The selected layout does not admit an authority-bound object-closure
    /// membership proof.
    ObjectLayout(Box<MerkleRefusal>),
    /// The selected layout does not admit an authority-bound forge-position
    /// Merkle proof.
    ForgePositionLayout(Box<ForgePositionRefusal>),
    /// The Merkle path did not verify against the pinned root.
    ProofRejected,
    /// Canonical outcome encoding or its verifier refused the answer.
    Outcome(Box<OutcomeFailure>),
    /// Disclosure was denied before consulting the requested ref's existence.
    ///
    /// This same public refusal intentionally covers a hidden ref and an
    /// absent ref from a caller without disclosure authority.
    RefNotFoundOrUnauthorized,
    /// The caller was allowed to disclose the name, but the lookup found it.
    RefPresent,
    /// Disclosure was denied before consulting the requested object's existence.
    ObjectNotFoundOrUnauthorized,
    /// The caller was allowed to disclose the object, but the lookup found it.
    ObjectPresent,
    /// Disclosure was denied before consulting the requested forge stream's existence.
    ForgePositionNotFoundOrUnauthorized,
    /// The caller was allowed to disclose the forge stream, but the lookup found it.
    ForgePositionPresent,
    /// The selected layout does not publish a canonical forge-position Merkle root.
    ForgePositionProofUnavailable,
}

impl fmt::Display for VerifiedReadRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedEnvelopeVersion { observed } => {
                write!(formatter, "unsupported verified-read envelope version {observed}")
            }
            Self::PinnedHeadMismatch => {
                formatter.write_str("the response head does not equal the client-pinned head")
            }
            Self::ConfigurationIdentityUnavailable => {
                formatter.write_str("the carried configuration body has no canonical identity")
            }
            Self::ConfigurationRootMismatch => formatter.write_str(
                "the carried configuration body does not match the pinned head configuration root",
            ),
            Self::CommitRecordIdentityUnavailable => {
                formatter.write_str("the carried commit-record witness has no canonical identity")
            }
            Self::ObjectWitnessHeadMismatch => formatter.write_str(
                "the carried object-closure witness does not match the pinned authority head",
            ),
            Self::WireDecode(refusal) => write!(formatter, "verified-read wire decode refused: {refusal}"),
            Self::RefLayout(refusal) => write!(formatter, "ref proof layout refused: {refusal}"),
            Self::ObjectLayout(refusal) => write!(formatter, "object proof layout refused: {refusal}"),
            Self::ForgePositionLayout(refusal) => {
                write!(formatter, "forge-position proof layout refused: {refusal}")
            }
            Self::ProofRejected => {
                formatter.write_str("the claimed Merkle path does not verify against the pinned root")
            }
            Self::Outcome(refusal) => write!(formatter, "outcome proof refused: {refusal}"),
            Self::RefNotFoundOrUnauthorized => formatter.write_str("ref not found"),
            Self::RefPresent => formatter.write_str("ref is present after authorized lookup"),
            Self::ObjectNotFoundOrUnauthorized => formatter.write_str("object not found"),
            Self::ObjectPresent => formatter.write_str("object is present after authorized lookup"),
            Self::ForgePositionNotFoundOrUnauthorized => {
                formatter.write_str("forge position not found")
            }
            Self::ForgePositionPresent => {
                formatter.write_str("forge position is present after authorized lookup")
            }
            Self::ForgePositionProofUnavailable => formatter.write_str(
                "forge-position proof generation requires RootLayoutVersion::AuthorityBoundForgePositionMerkleV2 (code 3)",
            ),
        }
    }
}

impl std::error::Error for VerifiedReadRefusal {}

/// Verifies one version-one claimed membership answer against an exact
/// client-pinned head.
///
/// The result establishes only membership in the selected root of `pinned`.
/// The caller must authenticate and choose that pin through the authority-head
/// chain before calling this function. It must not infer currentness from a
/// successful Merkle path.
///
/// # Errors
///
/// A typed refusal names a version, pin, configuration, layout, encoding, or
/// proof failure. An authorized ref absence verifies only through the ordered
/// non-membership shape; no missing-proof fallback is accepted as a verified
/// negative answer.
pub fn verify_envelope(
    pinned: &PinnedAuthorityHead,
    envelope: &VerifiedReadEnvelope,
) -> Result<VerifiedMembership, VerifiedReadRefusal> {
    if envelope.version != VERIFIED_READ_ENVELOPE_V1 {
        return Err(VerifiedReadRefusal::UnsupportedEnvelopeVersion {
            observed: envelope.version,
        });
    }
    if envelope.head != pinned.body {
        return Err(VerifiedReadRefusal::PinnedHeadMismatch);
    }

    match &envelope.answer {
        VerifiedReadAnswer::RefMembership { name, oid, proof } => {
            let layout = selected_ref_layout(pinned.body(), envelope.exact_configuration())?;
            let verified =
                verify_ref_state_membership_under(layout, &pinned.body.ref_root, name, oid, proof)
                    .map_err(|refusal| VerifiedReadRefusal::RefLayout(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::Ref)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
        VerifiedReadAnswer::OutcomeMembership {
            tx_id,
            outcome,
            proof,
        } => {
            let verified = verify_outcome_index_membership(
                &pinned.body.outcome_index_root,
                *tx_id,
                outcome.as_ref(),
                proof.as_ref(),
            )
            .map_err(|refusal| VerifiedReadRefusal::Outcome(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::Outcome)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
        VerifiedReadAnswer::AuthorizedRefAbsence { absence, proof } => {
            let layout = selected_ref_layout(pinned.body(), envelope.exact_configuration())?;
            let verified = verify_ref_state_non_membership_under(
                layout,
                &pinned.body.ref_root,
                absence.name(),
                proof.as_ref(),
            )
            .map_err(|refusal| VerifiedReadRefusal::RefLayout(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::RefAbsence)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
    }
}

/// Verifies one version-two claimed membership or authorized-absence answer
/// against an exact client-pinned head.
///
/// Object membership and authorized object absence answers derive their
/// Merkle `object_closure_root` strictly from `pinned.body()`: either the
/// canonical empty Merkle closure at genesis (`GenesisEmpty` when
/// `latest_committed_rcr_id` and `latest_repository_sequence` are both `None`),
/// or the canonical `RepositoryCommitRecord` whose `body_id` equals
/// `pinned.body().latest_committed_rcr_id` under
/// `RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2`. Neither the
/// serving cell nor any caller-supplied out-of-band digest can select the root.
///
/// # Errors
///
/// Returns a typed [`VerifiedReadRefusal`] on version mismatch, head mismatch,
/// configuration-root mismatch, non-authority-bound object layout, commit
/// witness mismatch, or Merkle proof rejection.
pub fn verify_envelope_v2(
    pinned: &PinnedAuthorityHead,
    envelope: &VerifiedReadEnvelopeV2,
) -> Result<VerifiedMembership, VerifiedReadRefusal> {
    if envelope.version != VERIFIED_READ_ENVELOPE_V2 {
        return Err(VerifiedReadRefusal::UnsupportedEnvelopeVersion {
            observed: envelope.version,
        });
    }
    if envelope.head != pinned.body {
        return Err(VerifiedReadRefusal::PinnedHeadMismatch);
    }

    match &envelope.answer {
        VerifiedReadAnswerV2::RefMembership { name, oid, proof } => {
            let layout = selected_ref_layout(pinned.body(), envelope.exact_configuration())?;
            let verified =
                verify_ref_state_membership_under(layout, &pinned.body.ref_root, name, oid, proof)
                    .map_err(|refusal| VerifiedReadRefusal::RefLayout(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::Ref)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
        VerifiedReadAnswerV2::OutcomeMembership {
            tx_id,
            outcome,
            proof,
        } => {
            let verified = verify_outcome_index_membership(
                &pinned.body.outcome_index_root,
                *tx_id,
                outcome.as_ref(),
                proof.as_ref(),
            )
            .map_err(|refusal| VerifiedReadRefusal::Outcome(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::Outcome)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
        VerifiedReadAnswerV2::AuthorizedRefAbsence { absence, proof } => {
            let layout = selected_ref_layout(pinned.body(), envelope.exact_configuration())?;
            let verified = verify_ref_state_non_membership_under(
                layout,
                &pinned.body.ref_root,
                absence.name(),
                proof.as_ref(),
            )
            .map_err(|refusal| VerifiedReadRefusal::RefLayout(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::RefAbsence)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
        VerifiedReadAnswerV2::ObjectMembership {
            oid,
            witness,
            proof,
        } => {
            let (layout, closure_root) = verified_object_closure_root(
                pinned.body(),
                envelope.exact_configuration(),
                witness,
            )?;
            let verified =
                verify_object_closure_membership_under(layout, &closure_root, oid, proof)
                    .map_err(|refusal| VerifiedReadRefusal::ObjectLayout(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::Object)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
        VerifiedReadAnswerV2::AuthorizedObjectAbsence {
            absence,
            witness,
            proof,
        } => {
            let (layout, closure_root) = verified_object_closure_root(
                pinned.body(),
                envelope.exact_configuration(),
                witness,
            )?;
            let verified = verify_object_closure_non_membership_under(
                layout,
                &closure_root,
                absence.oid(),
                proof.as_ref(),
            )
            .map_err(|refusal| VerifiedReadRefusal::ObjectLayout(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::ObjectAbsence)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
        VerifiedReadAnswerV2::ForgePositionMembership { entry, proof } => {
            let layout = selected_ref_layout(pinned.body(), envelope.exact_configuration())?;
            let verified = verify_forge_position_membership_v2_under(
                layout,
                &pinned.body.forge_position_root,
                entry,
                proof,
            )
            .map_err(|refusal| VerifiedReadRefusal::ForgePositionLayout(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::ForgePosition)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
        VerifiedReadAnswerV2::AuthorizedForgePositionAbsence { absence, proof } => {
            let layout = selected_ref_layout(pinned.body(), envelope.exact_configuration())?;
            let verified = verify_forge_position_non_membership_v2_under(
                layout,
                &pinned.body.forge_position_root,
                absence.stream(),
                proof.as_ref(),
            )
            .map_err(|refusal| VerifiedReadRefusal::ForgePositionLayout(Box::new(refusal)))?;
            if verified {
                Ok(VerifiedMembership::ForgePositionAbsence)
            } else {
                Err(VerifiedReadRefusal::ProofRejected)
            }
        }
    }
}

fn verified_object_closure_root(
    pinned: &RepositoryAuthorityHeadBody,
    configuration: Option<&VerifiedReadConfiguration>,
    witness: &ObjectClosureWitness,
) -> Result<(RootLayoutVersion, Digest), VerifiedReadRefusal> {
    let layout = selected_ref_layout(pinned, configuration)?;
    if !layout.commits_authority_object_closure_merkle() {
        return Err(VerifiedReadRefusal::ObjectLayout(Box::new(
            MerkleRefusal::LayoutAdmitsNoProof { version: layout },
        )));
    }
    match witness {
        ObjectClosureWitness::GenesisEmpty => {
            if pinned.latest_committed_rcr_id.is_some()
                || pinned.latest_repository_sequence.is_some()
            {
                return Err(VerifiedReadRefusal::ObjectWitnessHeadMismatch);
            }
            let root = object_closure_merkle_root(&[])
                .map_err(|refusal| VerifiedReadRefusal::ObjectLayout(Box::new(refusal)))?;
            Ok((layout, root))
        }
        ObjectClosureWitness::SelectedCommitRecord(record) => {
            let object = body_id(&CryptoBodyIdentity, record.as_ref())
                .map_err(|_| VerifiedReadRefusal::CommitRecordIdentityUnavailable)?;
            let record_id = RepositoryCommitId::from_internal_object_id(object)
                .map_err(|_| VerifiedReadRefusal::CommitRecordIdentityUnavailable)?;
            if pinned.latest_committed_rcr_id != Some(record_id)
                || record.repository_id != pinned.repository_id
                || pinned.latest_repository_sequence != Some(record.repository_sequence)
                || record.resulting_ref_root != pinned.ref_root
                || record.policy_epoch > pinned.policy_epoch
            {
                return Err(VerifiedReadRefusal::ObjectWitnessHeadMismatch);
            }
            Ok((layout, record.object_closure_root))
        }
    }
}

/// Refuses forge-position proof generation until a canonical forge Merkle
/// layout and its verifier are published.
///
/// # Errors
///
/// Always [`VerifiedReadRefusal::ForgePositionProofUnavailable`]. This is a
/// typed protocol boundary, not a failed membership answer.
pub const fn refuse_forge_position_proof() -> Result<(), VerifiedReadRefusal> {
    Err(VerifiedReadRefusal::ForgePositionProofUnavailable)
}

fn selected_ref_layout(
    pinned: &RepositoryAuthorityHeadBody,
    configuration: Option<&VerifiedReadConfiguration>,
) -> Result<RootLayoutVersion, VerifiedReadRefusal> {
    let Some(configuration) = configuration else {
        return Ok(RootLayoutVersion::LegacyWholeBody);
    };
    let identity = match configuration {
        VerifiedReadConfiguration::RepositoryV1(configuration) => {
            body_id(&CryptoBodyIdentity, configuration)
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2(configuration) => {
            body_id(&CryptoBodyIdentity, configuration)
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2_1(configuration) => {
            body_id(&CryptoBodyIdentity, configuration)
        }
        VerifiedReadConfiguration::RepositoryIncarnationV2_2(configuration) => {
            body_id(&CryptoBodyIdentity, configuration)
        }
    }
    .map_err(|_| VerifiedReadRefusal::ConfigurationIdentityUnavailable)?;
    if identity.algorithm() != pinned.configuration_root.algorithm()
        || identity.digest() != pinned.configuration_root.bytes()
    {
        return Err(VerifiedReadRefusal::ConfigurationRootMismatch);
    }
    Ok(configuration.root_layout())
}

#[cfg(test)]
mod codec_verify_tests {
    use super::*;

    #[test]
    fn production_decoders_cross_check_frames_with_independent_codec_verifier() {
        let proof = MerkleProof::new(0, 1, Vec::new());
        let proof_bytes = encode_merkle_proof(&proof).expect("encode merkle proof");
        let parsed = fgit_codec_verify::parse_frame(&proof_bytes).expect("independent parse");
        assert_eq!(parsed.domain, MerkleProofBody::DOMAIN.as_str());
        assert_eq!(parsed.family, MerkleProofBody::SCHEMA_FAMILY.as_str());
        assert_eq!(
            decode_merkle_proof(&proof_bytes, DecodeLimits::default()).expect("decode proof"),
            proof
        );

        let mut trailing = proof_bytes.clone();
        trailing.push(0xff);
        assert!(matches!(
            decode_merkle_proof(&trailing, DecodeLimits::default()),
            Err(VerifiedReadRefusal::WireDecode(_))
        ));

        let mut bad_magic = proof_bytes;
        bad_magic[0] ^= 0x01;
        assert!(matches!(
            decode_merkle_proof(&bad_magic, DecodeLimits::default()),
            Err(VerifiedReadRefusal::WireDecode(_))
        ));

        let ref_absence = RefStateNonMembershipProof::EmptyState;
        let ref_bytes =
            encode_ref_state_non_membership_proof(&ref_absence).expect("encode ref absence");
        assert_eq!(
            decode_ref_state_non_membership_proof(&ref_bytes, DecodeLimits::default())
                .expect("decode ref absence"),
            ref_absence
        );

        let obj_absence = ObjectClosureNonMembershipProof::EmptyClosure;
        let obj_bytes =
            encode_object_closure_non_membership_proof(&obj_absence).expect("encode obj absence");
        assert_eq!(
            decode_object_closure_non_membership_proof(&obj_bytes, DecodeLimits::default())
                .expect("decode obj absence"),
            obj_absence
        );

        let query = VerifiedReadQueryEnvelope::new(
            VerifiedReadCapability::EnvelopeV2,
            VerifiedReadQueryTarget::Object(GitOid::Sha1(fgit_types::GitOidSha1::from_bytes(
                [0x44; 20],
            ))),
        );
        let query_bytes = encode_verified_read_query(&query).expect("encode query");
        let parsed_query =
            fgit_codec_verify::parse_frame(&query_bytes).expect("independent parse query");
        assert_eq!(
            parsed_query.domain,
            VerifiedReadQueryEnvelope::DOMAIN.as_str()
        );
        assert_eq!(
            parsed_query.family,
            VerifiedReadQueryEnvelope::SCHEMA_FAMILY.as_str()
        );
        assert_eq!(
            decode_verified_read_query(&query_bytes, DecodeLimits::default())
                .expect("decode query"),
            query
        );
    }
}
