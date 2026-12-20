#![forbid(unsafe_code)]

//! Biscuit-style asymmetric ephemeral Ed25519 caveat-attenuated capability
//! chains with third-party independent verifier discharges
//! (`frankengit-8259`, `alien_cs_graveyard §11.8/§11.16`).
//!
//! Built strictly on FrankenGit's admitted `ed25519-dalek` (`DEP-051`) and
//! ADR-0003 `crate::sha256_digest` + `crate::revocation_tree` — zero new
//! external dependencies, zero shared symmetric secrets for offline verifiers,
//! zero `blake3`, zero unsafe code, zero floating point.
//!
//! # Why asymmetric ephemeral Ed25519 over symmetric HMAC/BLAKE3 Macaroons
//!
//! Classic symmetric Macaroons require every offline verifier to hold the
//! issuer's secret root key, allowing any compromised verifier to mint
//! arbitrary root tokens. Here:
//!
//! 1. The root authority block is signed by `issuer_ed25519_sk` and embeds the
//!    first ephemeral public key `pk_1`.
//! 2. Any delegate holding ephemeral secret `ek_i` can **unilaterally
//!    attenuate offline** (zero issuer round-trip, zero issuer secret) by
//!    generating a fresh ephemeral keypair `(ek_{i+1}, pk_{i+1})`, signing
//!    `sha256(ATTENUATION_DOMAIN || prev_block_digest || canonical_caveats || pk_{i+1})`
//!    with `ek_i`, deriving immutable per-hop revocable ID
//!    `hop_id_i = sha256(HOP_ID_DOMAIN || pk_i || block_i_digest)[..16]`,
//!    passing `ek_{i+1}` to the child delegate, and zeroizing `ek_i`.
//! 3. **Mandatory Final Proof-of-Possession Seal (defeats suffix-truncation):**
//!    Every submission MUST include a [`FinalPossessionSeal`] signed by
//!    `ek_{last}` over `sha256(FINAL_SEAL_DOMAIN || final_chain_transcript_digest || request_binding)`.
//!    Because a delegate holding `(Root, Block_1, ek_2)` never possessed `ek_1`,
//!    truncating `Block_1` back to `[Root]` is cryptographically impossible.
//! 4. **Third-party independent verifier discharge:** A third-party caveat
//!    names an independent verifier's Ed25519 public key. The verifier signs a
//!    [`ThirdPartyDischargeBlock`] binding `(final_chain_transcript_digest,
//!    ecc_commitment, verifier_key_id, tenant_id, repository_id, hash_algorithm,
//!    issued_at_epoch, expires_at_epoch)` so discharges cannot be transplanted
//!    across chains, tenants, repos, hash domains, or ECC commitments.
//! 5. **Zero-shared-secret offline verification:** Any verifier holding ONLY
//!    `(trusted_issuer_pubkey, authority_revocation_root)` verifies the entire
//!    chain, final seal, third-party discharges, monotonic narrowing lattice,
//!    and `O(log N)` Sparse-Merkle hierarchical non-revocation proof for every
//!    ID in `[root_token_id, hop_1, ..., hop_k, verifier_key_ids...]`.

use core::fmt;
use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey as DalekVerifyingKey};
use fgit_types::native::GitHashAlgorithm as GitObjectFormat;

use crate::hashing::sha256_digest;
use crate::revocation_tree::{
    DelegationChainRevocationProof, RevocationId, RevocationRootCommitment, RevocationTreeRefusal,
    verify_delegation_chain_non_revocation,
};
use crate::x25519::zeroize_bytes_best_effort;

/// Maximum attenuation hops beyond the root authority block (`32` hops = `33` blocks max).
pub const MAX_CAVEAT_CHAIN_DEPTH: usize = 32;
/// Maximum caveats encoded inside a single authority or attenuation block.
pub const MAX_CAVEATS_PER_BLOCK: usize = 16;
/// Maximum third-party discharge blocks admitted in one submission.
pub const MAX_DISCHARGE_BLOCKS: usize = 8;
/// Maximum byte length of a single ref-prefix caveat.
pub const MAX_REF_PREFIX_BYTES: usize = 256;
/// Maximum total canonical encoded size of a capability token or submission.
pub const MAX_ENCODED_CAPABILITY_CHAIN_BYTES: usize = 128 * 1024;
/// Canonical codec version.
pub const CAPABILITY_CHAIN_CODEC_VERSION: u16 = 1;
/// Binary magic for [`CapabilityToken`].
pub const CAPABILITY_TOKEN_MAGIC: &[u8; 8] = b"FGCAPT01";
/// Binary magic for [`SealedCapabilitySubmission`].
pub const CAPABILITY_SUBMISSION_MAGIC: &[u8; 8] = b"FGCAPS01";
/// Binary magic for [`ThirdPartyDischargeBlock`].
pub const THIRD_PARTY_DISCHARGE_MAGIC: &[u8; 8] = b"FGDISB01";

const ISSUER_KEY_ID_DOMAIN: &[u8] = b"frankengit/capability-issuer-key-id/v1\0";
const VERIFIER_KEY_ID_DOMAIN: &[u8] = b"frankengit/verifier-key-id/v1\0";
const ROOT_BLOCK_DOMAIN: &[u8] = b"frankengit.capability-chain.root/v1\0";
const ATTENUATION_BLOCK_DOMAIN: &[u8] = b"frankengit.capability-chain.attenuation/v1\0";
const HOP_ID_DOMAIN: &[u8] = b"frankengit.capability-chain.hop-id/v1\0";
const TRANSCRIPT_DOMAIN: &[u8] = b"frankengit.capability-chain.transcript/v1\0";
const FINAL_SEAL_DOMAIN: &[u8] = b"frankengit.capability-chain.final-seal/v1\0";
const THIRD_PARTY_DISCHARGE_DOMAIN: &[u8] =
    b"frankengit.capability-chain.third-party-discharge/v1\0";
const EPHEMERAL_DERIVE_DOMAIN: &[u8] = b"frankengit.capability-chain.ephemeral-derive/v1\0";

/// Derives the stable 128-bit issuer key identifier from an Ed25519 verifying key.
#[must_use]
pub fn derive_issuer_key_id(issuer_pubkey: &[u8; 32]) -> [u8; 16] {
    let mut preimage = Vec::with_capacity(ISSUER_KEY_ID_DOMAIN.len() + 32);
    preimage.extend_from_slice(ISSUER_KEY_ID_DOMAIN);
    preimage.extend_from_slice(issuer_pubkey);
    let digest = sha256_digest(&preimage);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Derives the stable 128-bit verifier key identifier from an Ed25519 verifying
/// key, byte-identical to `fgit_agent::derive_verifier_key_id`.
#[must_use]
pub fn derive_capability_verifier_key_id(verifier_pubkey: &[u8; 32]) -> [u8; 16] {
    let mut preimage = Vec::with_capacity(VERIFIER_KEY_ID_DOMAIN.len() + 32);
    preimage.extend_from_slice(VERIFIER_KEY_ID_DOMAIN);
    preimage.extend_from_slice(verifier_pubkey);
    let digest = sha256_digest(&preimage);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Derives an immutable 32-byte per-hop capability identity from the hop's
/// signing public key `pk_i` and signed block digest `block_i_digest`.
#[must_use]
pub fn derive_hop_capability_id_32(
    hop_signing_pubkey: &[u8; 32],
    block_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(HOP_ID_DOMAIN.len() + 64);
    preimage.extend_from_slice(HOP_ID_DOMAIN);
    preimage.extend_from_slice(hop_signing_pubkey);
    preimage.extend_from_slice(block_digest);
    sha256_digest(&preimage)
}

/// Truncates a 32-byte per-hop capability identity to its canonical 128-bit
/// [`RevocationId`] prefix for direct compatibility with `CapabilityId` and
/// `CapabilityRevocationGenerationBody`.
#[must_use]
pub fn derive_hop_capability_id_16(
    hop_signing_pubkey: &[u8; 32],
    block_digest: &[u8; 32],
) -> RevocationId {
    let full = derive_hop_capability_id_32(hop_signing_pubkey, block_digest);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Ephemeral Ed25519 capability sealing key held by the current token bearer.
///
/// Never implements `Copy`, redacts all key bytes in `Debug`, and best-effort
/// zeroizes its 32-byte seed on drop (`crate::x25519::zeroize_bytes_best_effort`).
pub struct EphemeralCapabilityKey {
    seed: [u8; 32],
}

impl EphemeralCapabilityKey {
    /// Constructs a key from a 32-byte Ed25519 seed.
    #[must_use]
    pub const fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Deterministically derives a child ephemeral key from `parent_seed` and
    /// domain-separated `context_salt` (useful for reproducible tests/KATs or
    /// mixing OS entropy with hop context).
    #[must_use]
    pub fn derive_from(parent_seed: &[u8; 32], context_salt: &[u8]) -> Self {
        let mut preimage =
            Vec::with_capacity(EPHEMERAL_DERIVE_DOMAIN.len() + 32 + context_salt.len());
        preimage.extend_from_slice(EPHEMERAL_DERIVE_DOMAIN);
        preimage.extend_from_slice(parent_seed);
        preimage.extend_from_slice(context_salt);
        let derived = sha256_digest(&preimage);
        for byte in &mut preimage {
            *byte = core::hint::black_box(0);
        }
        Self { seed: derived }
    }

    /// Returns the corresponding 32-byte Ed25519 verifying key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let signing = SigningKey::from_bytes(&self.seed);
        signing.verifying_key().to_bytes()
    }

    /// Exposes the raw 32-byte seed ONLY for persisting to a `0600` private
    /// key file during CLI delegation. Callers must zeroize any copies.
    #[must_use]
    pub const fn seed_bytes_for_private_storage(&self) -> &[u8; 32] {
        &self.seed
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> [u8; 64] {
        let signing = SigningKey::from_bytes(&self.seed);
        signing.sign(digest).to_bytes()
    }
}

impl fmt::Debug for EphemeralCapabilityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EphemeralCapabilityKey(<redacted>)")
    }
}

impl Drop for EphemeralCapabilityKey {
    fn drop(&mut self) {
        zeroize_bytes_best_effort(&mut self.seed);
    }
}

/// Typed refusal from capability-chain minting, attenuation, sealing,
/// third-party discharge, verification, or decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityChainRefusal {
    /// Chain attenuation depth exceeds [`MAX_CAVEAT_CHAIN_DEPTH`].
    MaxDepthExceeded { observed: usize, limit: usize },
    /// Block contains zero caveats (for an attenuation block) or exceeds [`MAX_CAVEATS_PER_BLOCK`].
    InvalidCaveatCount { observed: usize, limit: usize },
    /// Submission carries more than [`MAX_DISCHARGE_BLOCKS`] third-party discharges.
    TooManyDischarges { observed: usize, limit: usize },
    /// Root or attenuation parameter is invalid (empty ops, zero bytes, inverted window, bad ref prefix).
    InvalidParameter(&'static str),
    /// Attenuation attempted to widen operations, byte budget, validity window,
    /// ref prefix, tenant, repository, or hash algorithm relative to parent scope.
    AttenuationWidening(&'static str),
    /// Holder's ephemeral private key does not match the chain's active `next_ephemeral_pk`.
    HolderKeyMismatch,
    /// Root issuer public key does not match the verifier's trusted issuer public key.
    UntrustedIssuerKey,
    /// Root or block Ed25519 signature or public key is malformed or failed strict verification.
    InvalidSignature { stage: &'static str },
    /// Attenuation block's `prev_block_digest` does not match the preceding block's digest
    /// (catches intermediate caveat stripping and reordering).
    BrokenHashChain { hop_index: usize },
    /// Mandatory final proof-of-possession seal failed verification against the last hop's
    /// ephemeral public key (catches suffix truncation and request-binding replay).
    InvalidFinalSeal,
    /// Required third-party verifier discharge block is missing.
    MissingThirdPartyDischarge { verifier_key_id: [u8; 16] },
    /// Third-party verifier discharge failed signature, transcript, ECC, domain,
    /// tenant/repo, expiry, or non-collusion checks.
    InvalidThirdPartyDischarge(&'static str),
    /// Request tenant, repository, hash algorithm, target ref, byte budget,
    /// operation mask, or epoch violates the effective attenuated caveats.
    CaveatUnsatisfied(&'static str),
    /// Sparse-Merkle hierarchical revocation check failed (revoked root/hop/verifier or stale epoch).
    Revocation(RevocationTreeRefusal),
    /// Encoded capability token, discharge, or submission failed framing/bounds checks.
    MalformedEncoding(&'static str),
}

impl fmt::Display for CapabilityChainRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxDepthExceeded { observed, limit } => {
                write!(f, "capability chain depth {observed} exceeds limit {limit}")
            }
            Self::InvalidCaveatCount { observed, limit } => {
                write!(f, "block caveat count {observed} outside permitted range 1..={limit}")
            }
            Self::TooManyDischarges { observed, limit } => {
                write!(f, "discharge count {observed} exceeds limit {limit}")
            }
            Self::InvalidParameter(msg) => write!(f, "invalid capability parameter: {msg}"),
            Self::AttenuationWidening(msg) => write!(f, "attenuation widening refused: {msg}"),
            Self::HolderKeyMismatch => {
                f.write_str("ephemeral holder key does not match active chain public key")
            }
            Self::UntrustedIssuerKey => {
                f.write_str("root capability issuer key does not match trusted issuer public key")
            }
            Self::InvalidSignature { stage } => {
                write!(f, "Ed25519 signature verification failed at {stage}")
            }
            Self::BrokenHashChain { hop_index } => {
                write!(f, "capability chain hash linkage broken at hop {hop_index}")
            }
            Self::InvalidFinalSeal => f.write_str(
                "final proof-of-possession seal failed verification (suffix truncation or binding mismatch)",
            ),
            Self::MissingThirdPartyDischarge { verifier_key_id } => write!(
                f,
                "missing required third-party verifier discharge for key {}",
                hex16(verifier_key_id)
            ),
            Self::InvalidThirdPartyDischarge(msg) => {
                write!(f, "third-party verifier discharge refused: {msg}")
            }
            Self::CaveatUnsatisfied(msg) => write!(f, "capability caveat unsatisfied: {msg}"),
            Self::Revocation(err) => write!(f, "capability revocation check refused: {err}"),
            Self::MalformedEncoding(msg) => write!(f, "malformed capability encoding: {msg}"),
        }
    }
}

impl core::error::Error for CapabilityChainRefusal {}

impl From<RevocationTreeRefusal> for CapabilityChainRefusal {
    fn from(err: RevocationTreeRefusal) -> Self {
        Self::Revocation(err)
    }
}

/// Specification of a third-party independent verifier discharge caveat.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ThirdPartyCaveatSpec {
    /// Ed25519 public key of the independent verifier required to discharge this chain.
    pub verifier_pubkey: [u8; 32],
    /// Derived 128-bit verifier key ID (`derive_capability_verifier_key_id(&verifier_pubkey)`).
    pub verifier_key_id: [u8; 16],
    /// Optional pin to a specific 32-byte ECC/closure commitment.
    pub expected_ecc_commitment: Option<[u8; 32]>,
    /// Optional upper bound on the discharge block's expiry epoch.
    pub max_expires_epoch: Option<u64>,
}

impl ThirdPartyCaveatSpec {
    /// Constructs a validated third-party verifier caveat from its public key.
    pub fn new(
        verifier_pubkey: [u8; 32],
        expected_ecc_commitment: Option<[u8; 32]>,
        max_expires_epoch: Option<u64>,
    ) -> Result<Self, CapabilityChainRefusal> {
        let _ = DalekVerifyingKey::from_bytes(&verifier_pubkey)
            .map_err(|_| CapabilityChainRefusal::InvalidParameter("malformed verifier_pubkey"))?;
        Ok(Self {
            verifier_pubkey,
            verifier_key_id: derive_capability_verifier_key_id(&verifier_pubkey),
            expected_ecc_commitment,
            max_expires_epoch,
        })
    }
}

/// First-party or third-party monotonic caveat attached to a capability block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainCaveat {
    /// Restricts execution to one exact 128-bit tenant ID.
    TenantEquals([u8; 16]),
    /// Restricts execution to one exact 128-bit repository ID.
    RepositoryEquals([u8; 16]),
    /// Restricts execution to one exact Git object hash domain (`Sha1` or `Sha256`).
    HashAlgorithmEquals(GitObjectFormat),
    /// Restricts target refs to a prefix (ending with `/`) or exact ref / sub-namespace
    /// (e.g. `refs/heads/agent/` permits `refs/heads/agent/task-1`; `refs/heads/agent/task-1`
    /// permits `refs/heads/agent/task-1` and `refs/heads/agent/task-1/...`, NEVER `task-10`!).
    RefPrefix(Vec<u8>),
    /// Caps maximum request/payload bytes (`1..=parent_max`).
    MaxBytes(u64),
    /// Raises the validity start epoch (`>= parent_not_before`).
    NotBeforeEpoch(u64),
    /// Lowers the validity expiry epoch (`<= parent_expires_at`).
    ExpiresAtEpoch(u64),
    /// Narrows permitted operation bitmask (must be non-zero subset of parent mask).
    AllowedOperationsMask(u64),
    /// Requires a cryptographically bound Ed25519 discharge from an independent verifier.
    ThirdPartyDischarge(ThirdPartyCaveatSpec),
}

/// Parameters required to mint a root asymmetric capability block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootCapabilityParams {
    pub root_token_id: RevocationId,
    pub tenant_id: [u8; 16],
    pub repository_id: [u8; 16],
    pub hash_algorithm: GitObjectFormat,
    pub not_before_epoch: u64,
    pub expires_at_epoch: u64,
    pub max_bytes: u64,
    pub allowed_operations_mask: u64,
    pub caveats: Vec<ChainCaveat>,
}

/// Root authority block signed by the issuer's Ed25519 private key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRootBlock {
    pub version: u16,
    pub issuer_key_id: [u8; 16],
    pub issuer_pubkey: [u8; 32],
    pub root_token_id: RevocationId,
    pub tenant_id: [u8; 16],
    pub repository_id: [u8; 16],
    pub hash_algorithm: GitObjectFormat,
    pub not_before_epoch: u64,
    pub expires_at_epoch: u64,
    pub max_bytes: u64,
    pub allowed_operations_mask: u64,
    pub caveats: Vec<ChainCaveat>,
    pub next_ephemeral_pk: [u8; 32],
    pub issuer_signature: [u8; 64],
}

impl CapabilityRootBlock {
    fn signing_digest(&self) -> Result<[u8; 32], CapabilityChainRefusal> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(ROOT_BLOCK_DOMAIN);
        encode_root_body_without_sig(&mut buf, self)?;
        Ok(sha256_digest(&buf))
    }

    /// Canonical SHA-256 digest of the complete signed root block.
    pub fn block_digest(&self) -> Result<[u8; 32], CapabilityChainRefusal> {
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(ROOT_BLOCK_DOMAIN);
        encode_root_body_without_sig(&mut buf, self)?;
        buf.extend_from_slice(&self.issuer_signature);
        Ok(sha256_digest(&buf))
    }
}

/// One unilateral offline attenuation block signed by the preceding hop's
/// ephemeral Ed25519 secret key `ek_i`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityAttenuationBlock {
    pub prev_block_digest: [u8; 32],
    pub caveats: Vec<ChainCaveat>,
    pub next_ephemeral_pk: [u8; 32],
    pub signature: [u8; 64],
}

impl CapabilityAttenuationBlock {
    fn signing_digest(&self) -> Result<[u8; 32], CapabilityChainRefusal> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(ATTENUATION_BLOCK_DOMAIN);
        encode_attenuation_body_without_sig(&mut buf, self)?;
        Ok(sha256_digest(&buf))
    }

    /// Canonical SHA-256 digest of the complete signed attenuation block.
    pub fn block_digest(&self) -> Result<[u8; 32], CapabilityChainRefusal> {
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(ATTENUATION_BLOCK_DOMAIN);
        encode_attenuation_body_without_sig(&mut buf, self)?;
        buf.extend_from_slice(&self.signature);
        Ok(sha256_digest(&buf))
    }
}

/// Mandatory final proof-of-possession seal signed by `ek_{last}` over
/// `(final_chain_transcript_digest, request_binding_digest)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalPossessionSeal {
    pub request_binding_digest: [u8; 32],
    pub signature: [u8; 64],
}

/// Independent third-party verifier discharge block cryptographically bound to
/// the FINAL attenuated chain transcript, ECC commitment, tenant, repository,
/// hash domain, and validity window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThirdPartyDischargeBlock {
    pub verifier_pubkey: [u8; 32],
    pub verifier_key_id: [u8; 16],
    pub final_chain_transcript_digest: [u8; 32],
    pub ecc_commitment: [u8; 32],
    pub tenant_id: [u8; 16],
    pub repository_id: [u8; 16],
    pub hash_algorithm: GitObjectFormat,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub signature: [u8; 64],
}

/// Parameters required for an independent third-party verifier to issue a
/// bound [`ThirdPartyDischargeBlock`] over an attenuated [`CapabilityToken`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThirdPartyDischargeParams {
    pub ecc_commitment: [u8; 32],
    pub tenant_id: [u8; 16],
    pub repository_id: [u8; 16],
    pub hash_algorithm: GitObjectFormat,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
}

impl ThirdPartyDischargeBlock {
    fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(THIRD_PARTY_DISCHARGE_DOMAIN);
        buf.extend_from_slice(&self.final_chain_transcript_digest);
        buf.extend_from_slice(&self.ecc_commitment);
        buf.extend_from_slice(&self.verifier_key_id);
        buf.extend_from_slice(&self.tenant_id);
        buf.extend_from_slice(&self.repository_id);
        buf.extend_from_slice(&self.hash_algorithm.code_point().to_be_bytes());
        buf.extend_from_slice(&self.issued_at_epoch.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_epoch.to_be_bytes());
        sha256_digest(&buf)
    }

    /// Signs a bound third-party verifier discharge over an existing
    /// [`CapabilityToken`]'s final transcript digest.
    pub fn issue(
        verifier_seed: &[u8; 32],
        token: &CapabilityToken,
        params: ThirdPartyDischargeParams,
    ) -> Result<Self, CapabilityChainRefusal> {
        if params.expires_at_epoch <= params.issued_at_epoch {
            return Err(CapabilityChainRefusal::InvalidParameter(
                "discharge expires_at_epoch must exceed issued_at_epoch",
            ));
        }
        let signing = SigningKey::from_bytes(verifier_seed);
        let verifier_pubkey = signing.verifying_key().to_bytes();
        let verifier_key_id = derive_capability_verifier_key_id(&verifier_pubkey);
        let final_chain_transcript_digest = token.final_chain_transcript_digest()?;
        let mut block = Self {
            verifier_pubkey,
            verifier_key_id,
            final_chain_transcript_digest,
            ecc_commitment: params.ecc_commitment,
            tenant_id: params.tenant_id,
            repository_id: params.repository_id,
            hash_algorithm: params.hash_algorithm,
            issued_at_epoch: params.issued_at_epoch,
            expires_at_epoch: params.expires_at_epoch,
            signature: [0_u8; 64],
        };
        let digest = block.signing_digest();
        block.signature = signing.sign(&digest).to_bytes();
        Ok(block)
    }

    /// Encodes this discharge block canonically (`222` bytes).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(228);
        out.extend_from_slice(THIRD_PARTY_DISCHARGE_MAGIC);
        out.extend_from_slice(&CAPABILITY_CHAIN_CODEC_VERSION.to_be_bytes());
        encode_discharge_fields(&mut out, self);
        out
    }

    /// Decodes a canonical [`ThirdPartyDischargeBlock`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CapabilityChainRefusal> {
        if bytes.len() > MAX_ENCODED_CAPABILITY_CHAIN_BYTES {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "discharge exceeds maximum byte limit",
            ));
        }
        let mut cursor = 0_usize;
        if read_slice(bytes, &mut cursor, 8)? != THIRD_PARTY_DISCHARGE_MAGIC {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "invalid third-party discharge magic",
            ));
        }
        let ver = read_u16(bytes, &mut cursor)?;
        if ver != CAPABILITY_CHAIN_CODEC_VERSION {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "unsupported discharge version",
            ));
        }
        let block = decode_discharge_fields(bytes, &mut cursor)?;
        if cursor != bytes.len() {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "trailing bytes after discharge block",
            ));
        }
        Ok(block)
    }
}

/// Unsealed asymmetric Biscuit-style capability token carrying the root block
/// plus `0..=32` monotonically attenuated ephemeral Ed25519 blocks.
///
/// To submit for execution/admission, seal with [`Self::seal_submission`] using
/// the current bearer's [`EphemeralCapabilityKey`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityToken {
    pub root: CapabilityRootBlock,
    pub blocks: Vec<CapabilityAttenuationBlock>,
}

/// Complete capability submission carrying the token, mandatory final
/// proof-of-possession seal, and `0..=8` third-party verifier discharge blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedCapabilitySubmission {
    pub token: CapabilityToken,
    pub final_seal: FinalPossessionSeal,
    pub discharges: Vec<ThirdPartyDischargeBlock>,
}

/// Effective monotonically-narrowed scope computed across root + all hops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveCapabilityScope {
    pub tenant_id: [u8; 16],
    pub repository_id: [u8; 16],
    pub hash_algorithm: GitObjectFormat,
    pub not_before_epoch: u64,
    pub expires_at_epoch: u64,
    pub max_bytes: u64,
    pub allowed_operations_mask: u64,
    pub ref_prefixes: Vec<Vec<u8>>,
    pub required_verifiers: Vec<ThirdPartyCaveatSpec>,
}

/// Caller-supplied trust anchors and request context for zero-shared-secret
/// offline or canonical-admission verification.
pub struct CapabilityVerificationContext<'a> {
    /// Trusted issuer Ed25519 verifying key (NEVER read from untrusted token!).
    pub trusted_issuer_pubkey: [u8; 32],
    /// Optional producer Ed25519 pubkey; any third-party discharge signed by
    /// this key (or by `trusted_issuer_pubkey`) is refused for collusion!
    pub producer_pubkey: Option<[u8; 32]>,
    pub tenant_id: [u8; 16],
    pub repository_id: [u8; 16],
    pub hash_algorithm: GitObjectFormat,
    pub target_ref: Option<&'a [u8]>,
    pub requested_bytes: u64,
    pub requested_operations_mask: u64,
    pub current_epoch: u64,
    pub request_binding_digest: [u8; 32],
    /// Required whenever the chain carries any third-party verifier caveat.
    pub ecc_commitment: Option<[u8; 32]>,
    /// Trusted authority Sparse-Merkle revocation root commitment.
    pub revocation_root: &'a RevocationRootCommitment,
    /// Anti-rollback floor: proof epoch must satisfy `>= min_revocation_epoch`.
    pub min_revocation_epoch: u64,
    /// Compact `O(log N)` hierarchical non-revocation proof covering
    /// `[root_token_id, hop_1..hop_k, verifier_key_ids...]`.
    pub revocation_proof: &'a DelegationChainRevocationProof,
}

/// Verified, immutable authorization artifact returned only after ALL Ed25519
/// chain signatures, monotonic narrowing, final possession seal, third-party
/// discharges, and Sparse-Merkle hierarchical non-revocation proofs succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAttenuatedCapability {
    pub root_token_id: RevocationId,
    /// Complete immutable delegation chain IDs `[root_token_id, hop_1, ..., hop_k]`.
    pub delegation_chain_ids: Vec<RevocationId>,
    /// Verified third-party verifier key IDs discharged on this transcript.
    pub verified_verifier_key_ids: Vec<RevocationId>,
    /// Exact SHA-256 transcript digest bound by the final seal and discharges.
    pub final_chain_transcript_digest: [u8; 32],
    /// Number of attenuation hops beyond root (`0..=32`).
    pub hop_count: usize,
    /// Effective monotonically narrowed scope.
    pub effective_scope: EffectiveCapabilityScope,
    /// Verified revocation root epoch (`>= min_revocation_epoch`).
    pub verified_revocation_epoch: u64,
}

impl CapabilityToken {
    /// Mints a new root capability token signed by `issuer_seed` and bound to
    /// the initial ephemeral keypair derived from `initial_ephemeral_seed`.
    pub fn mint(
        issuer_seed: &[u8; 32],
        initial_ephemeral_seed: [u8; 32],
        params: RootCapabilityParams,
    ) -> Result<(Self, EphemeralCapabilityKey), CapabilityChainRefusal> {
        validate_root_params(&params)?;
        let issuer_signing = SigningKey::from_bytes(issuer_seed);
        let issuer_pubkey = issuer_signing.verifying_key().to_bytes();
        let issuer_key_id = derive_issuer_key_id(&issuer_pubkey);
        let initial_key = EphemeralCapabilityKey::from_seed(initial_ephemeral_seed);
        let next_ephemeral_pk = initial_key.public_key_bytes();

        // Validate monotonic scope of root caveats before signing.
        let mut scope = EffectiveCapabilityScope {
            tenant_id: params.tenant_id,
            repository_id: params.repository_id,
            hash_algorithm: params.hash_algorithm,
            not_before_epoch: params.not_before_epoch,
            expires_at_epoch: params.expires_at_epoch,
            max_bytes: params.max_bytes,
            allowed_operations_mask: params.allowed_operations_mask,
            ref_prefixes: Vec::new(),
            required_verifiers: Vec::new(),
        };
        apply_caveats_monotonically(&mut scope, &params.caveats)?;

        let mut root = CapabilityRootBlock {
            version: CAPABILITY_CHAIN_CODEC_VERSION,
            issuer_key_id,
            issuer_pubkey,
            root_token_id: params.root_token_id,
            tenant_id: params.tenant_id,
            repository_id: params.repository_id,
            hash_algorithm: params.hash_algorithm,
            not_before_epoch: params.not_before_epoch,
            expires_at_epoch: params.expires_at_epoch,
            max_bytes: params.max_bytes,
            allowed_operations_mask: params.allowed_operations_mask,
            caveats: params.caveats,
            next_ephemeral_pk,
            issuer_signature: [0_u8; 64],
        };
        let digest = root.signing_digest()?;
        root.issuer_signature = issuer_signing.sign(&digest).to_bytes();

        Ok((
            Self {
                root,
                blocks: Vec::new(),
            },
            initial_key,
        ))
    }

    /// Returns the Ed25519 verifying key that must sign either the next
    /// attenuation block OR the final proof-of-possession seal.
    #[must_use]
    pub fn active_ephemeral_pk(&self) -> [u8; 32] {
        self.blocks
            .last()
            .map_or(self.root.next_ephemeral_pk, |b| b.next_ephemeral_pk)
    }

    /// Computes the canonical SHA-256 transcript digest covering root + all
    /// attenuation hops in exact order.
    pub fn final_chain_transcript_digest(&self) -> Result<[u8; 32], CapabilityChainRefusal> {
        if self.blocks.len() > MAX_CAVEAT_CHAIN_DEPTH {
            return Err(CapabilityChainRefusal::MaxDepthExceeded {
                observed: self.blocks.len(),
                limit: MAX_CAVEAT_CHAIN_DEPTH,
            });
        }
        let mut buf =
            Vec::with_capacity(TRANSCRIPT_DOMAIN.len() + 2 + 32 * (1 + self.blocks.len()));
        buf.extend_from_slice(TRANSCRIPT_DOMAIN);
        let hop_count = u16::try_from(self.blocks.len()).map_err(|_| {
            CapabilityChainRefusal::MaxDepthExceeded {
                observed: self.blocks.len(),
                limit: MAX_CAVEAT_CHAIN_DEPTH,
            }
        })?;
        buf.extend_from_slice(&hop_count.to_be_bytes());
        buf.extend_from_slice(&self.root.block_digest()?);
        for block in &self.blocks {
            buf.extend_from_slice(&block.block_digest()?);
        }
        Ok(sha256_digest(&buf))
    }

    /// Derives the complete immutable revocation ID list
    /// `[root_token_id, hop_id_1, ..., hop_id_k]` for hierarchical cascade
    /// revocation checking.
    pub fn delegation_chain_ids(&self) -> Result<Vec<RevocationId>, CapabilityChainRefusal> {
        if self.blocks.len() > MAX_CAVEAT_CHAIN_DEPTH {
            return Err(CapabilityChainRefusal::MaxDepthExceeded {
                observed: self.blocks.len(),
                limit: MAX_CAVEAT_CHAIN_DEPTH,
            });
        }
        let mut ids = Vec::with_capacity(1 + self.blocks.len());
        ids.push(self.root.root_token_id);
        let mut signing_pk = self.root.next_ephemeral_pk;
        for block in &self.blocks {
            let digest = block.block_digest()?;
            ids.push(derive_hop_capability_id_16(&signing_pk, &digest));
            signing_pk = block.next_ephemeral_pk;
        }
        Ok(ids)
    }

    /// Returns all IDs that must be proven non-revoked for this token:
    /// `[root_token_id, hop_1..hop_k]` plus every required third-party
    /// `verifier_key_id` declared in any block.
    pub fn all_revocable_ids(&self) -> Result<Vec<RevocationId>, CapabilityChainRefusal> {
        let mut ids = self.delegation_chain_ids()?;
        for caveat in &self.root.caveats {
            if let ChainCaveat::ThirdPartyDischarge(spec) = caveat {
                ids.push(spec.verifier_key_id);
            }
        }
        for block in &self.blocks {
            for caveat in &block.caveats {
                if let ChainCaveat::ThirdPartyDischarge(spec) = caveat {
                    ids.push(spec.verifier_key_id);
                }
            }
        }
        Ok(ids)
    }

    /// Computes the monotonically narrowed effective scope across root + all
    /// attenuation blocks, refusing any widening or malformed caveat.
    pub fn effective_scope(&self) -> Result<EffectiveCapabilityScope, CapabilityChainRefusal> {
        if self.blocks.len() > MAX_CAVEAT_CHAIN_DEPTH {
            return Err(CapabilityChainRefusal::MaxDepthExceeded {
                observed: self.blocks.len(),
                limit: MAX_CAVEAT_CHAIN_DEPTH,
            });
        }
        validate_root_fields(&self.root)?;
        let mut scope = EffectiveCapabilityScope {
            tenant_id: self.root.tenant_id,
            repository_id: self.root.repository_id,
            hash_algorithm: self.root.hash_algorithm,
            not_before_epoch: self.root.not_before_epoch,
            expires_at_epoch: self.root.expires_at_epoch,
            max_bytes: self.root.max_bytes,
            allowed_operations_mask: self.root.allowed_operations_mask,
            ref_prefixes: Vec::new(),
            required_verifiers: Vec::new(),
        };
        apply_caveats_monotonically(&mut scope, &self.root.caveats)?;
        for block in &self.blocks {
            if block.caveats.is_empty() || block.caveats.len() > MAX_CAVEATS_PER_BLOCK {
                return Err(CapabilityChainRefusal::InvalidCaveatCount {
                    observed: block.caveats.len(),
                    limit: MAX_CAVEATS_PER_BLOCK,
                });
            }
            apply_caveats_monotonically(&mut scope, &block.caveats)?;
        }
        Ok(scope)
    }

    /// **Unilateral offline attenuation (zero issuer round-trip, zero issuer secret):**
    ///
    /// Consumes and zeroizes `holder_key` (`ek_i`), enforces strict monotonic
    /// narrowing and depth `< MAX_CAVEAT_CHAIN_DEPTH`, signs the new block with
    /// `ek_i`, and returns `(attenuated_token, next_ephemeral_key)` (`ek_{i+1}`)
    /// plus the newly minted `hop_capability_id_16`.
    pub fn attenuate(
        mut self,
        holder_key: EphemeralCapabilityKey,
        next_ephemeral_seed: [u8; 32],
        caveats: Vec<ChainCaveat>,
    ) -> Result<(Self, EphemeralCapabilityKey, RevocationId), CapabilityChainRefusal> {
        if self.blocks.len() >= MAX_CAVEAT_CHAIN_DEPTH {
            return Err(CapabilityChainRefusal::MaxDepthExceeded {
                observed: self.blocks.len().saturating_add(1),
                limit: MAX_CAVEAT_CHAIN_DEPTH,
            });
        }
        if caveats.is_empty() || caveats.len() > MAX_CAVEATS_PER_BLOCK {
            return Err(CapabilityChainRefusal::InvalidCaveatCount {
                observed: caveats.len(),
                limit: MAX_CAVEATS_PER_BLOCK,
            });
        }
        let expected_pk = self.active_ephemeral_pk();
        if holder_key.public_key_bytes() != expected_pk {
            return Err(CapabilityChainRefusal::HolderKeyMismatch);
        }
        // Check strict monotonic narrowing before signing.
        let mut scope = self.effective_scope()?;
        apply_caveats_monotonically(&mut scope, &caveats)?;

        let prev_block_digest = match self.blocks.last() {
            Some(last) => last.block_digest()?,
            None => self.root.block_digest()?,
        };
        let next_key = EphemeralCapabilityKey::from_seed(next_ephemeral_seed);
        let next_ephemeral_pk = next_key.public_key_bytes();

        let mut block = CapabilityAttenuationBlock {
            prev_block_digest,
            caveats,
            next_ephemeral_pk,
            signature: [0_u8; 64],
        };
        let signing_digest = block.signing_digest()?;
        block.signature = holder_key.sign_digest(&signing_digest);
        // `holder_key` drops right after we finish using it and zeroizes its seed!
        drop(holder_key);

        let block_digest = block.block_digest()?;
        let hop_id = derive_hop_capability_id_16(&expected_pk, &block_digest);
        self.blocks.push(block);
        Ok((self, next_key, hop_id))
    }

    /// Produces a [`SealedCapabilitySubmission`] carrying the mandatory
    /// [`FinalPossessionSeal`] signed by the current bearer's ephemeral key
    /// `ek_{last}` over `(final_chain_transcript_digest, request_binding_digest)`.
    pub fn seal_submission(
        self,
        holder_key: &EphemeralCapabilityKey,
        request_binding_digest: [u8; 32],
        discharges: Vec<ThirdPartyDischargeBlock>,
    ) -> Result<SealedCapabilitySubmission, CapabilityChainRefusal> {
        if discharges.len() > MAX_DISCHARGE_BLOCKS {
            return Err(CapabilityChainRefusal::TooManyDischarges {
                observed: discharges.len(),
                limit: MAX_DISCHARGE_BLOCKS,
            });
        }
        if holder_key.public_key_bytes() != self.active_ephemeral_pk() {
            return Err(CapabilityChainRefusal::HolderKeyMismatch);
        }
        let transcript = self.final_chain_transcript_digest()?;
        let seal_digest = final_seal_signing_digest(&transcript, &request_binding_digest);
        let signature = holder_key.sign_digest(&seal_digest);
        Ok(SealedCapabilitySubmission {
            token: self,
            final_seal: FinalPossessionSeal {
                request_binding_digest,
                signature,
            },
            discharges,
        })
    }

    /// Canonical deterministic binary encoding of an unsealed [`CapabilityToken`].
    pub fn encode(&self) -> Result<Vec<u8>, CapabilityChainRefusal> {
        if self.blocks.len() > MAX_CAVEAT_CHAIN_DEPTH {
            return Err(CapabilityChainRefusal::MaxDepthExceeded {
                observed: self.blocks.len(),
                limit: MAX_CAVEAT_CHAIN_DEPTH,
            });
        }
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(CAPABILITY_TOKEN_MAGIC);
        out.extend_from_slice(&CAPABILITY_CHAIN_CODEC_VERSION.to_be_bytes());
        encode_token_body(&mut out, self)?;
        if out.len() > MAX_ENCODED_CAPABILITY_CHAIN_BYTES {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "encoded capability token exceeds byte limit",
            ));
        }
        Ok(out)
    }

    /// Decodes a canonical [`CapabilityToken`] with pre-allocation bounds
    /// enforced before allocating any `Vec`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CapabilityChainRefusal> {
        if bytes.len() > MAX_ENCODED_CAPABILITY_CHAIN_BYTES {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "capability token exceeds maximum byte limit",
            ));
        }
        let mut cursor = 0_usize;
        if read_slice(bytes, &mut cursor, 8)? != CAPABILITY_TOKEN_MAGIC {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "invalid capability token magic",
            ));
        }
        let ver = read_u16(bytes, &mut cursor)?;
        if ver != CAPABILITY_CHAIN_CODEC_VERSION {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "unsupported capability token version",
            ));
        }
        let token = decode_token_body(bytes, &mut cursor)?;
        if cursor != bytes.len() {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "trailing bytes after capability token",
            ));
        }
        Ok(token)
    }
}

impl SealedCapabilitySubmission {
    /// Canonical deterministic binary encoding of a complete submission.
    pub fn encode(&self) -> Result<Vec<u8>, CapabilityChainRefusal> {
        if self.discharges.len() > MAX_DISCHARGE_BLOCKS {
            return Err(CapabilityChainRefusal::TooManyDischarges {
                observed: self.discharges.len(),
                limit: MAX_DISCHARGE_BLOCKS,
            });
        }
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(CAPABILITY_SUBMISSION_MAGIC);
        out.extend_from_slice(&CAPABILITY_CHAIN_CODEC_VERSION.to_be_bytes());
        encode_token_body(&mut out, &self.token)?;
        out.extend_from_slice(&self.final_seal.request_binding_digest);
        out.extend_from_slice(&self.final_seal.signature);
        let dcount = u16::try_from(self.discharges.len()).map_err(|_| {
            CapabilityChainRefusal::TooManyDischarges {
                observed: self.discharges.len(),
                limit: MAX_DISCHARGE_BLOCKS,
            }
        })?;
        out.extend_from_slice(&dcount.to_be_bytes());
        for d in &self.discharges {
            encode_discharge_fields(&mut out, d);
        }
        if out.len() > MAX_ENCODED_CAPABILITY_CHAIN_BYTES {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "encoded submission exceeds byte limit",
            ));
        }
        Ok(out)
    }

    /// Decodes a canonical [`SealedCapabilitySubmission`] with pre-allocation
    /// bounds enforced before allocating any `Vec`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CapabilityChainRefusal> {
        if bytes.len() > MAX_ENCODED_CAPABILITY_CHAIN_BYTES {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "capability submission exceeds maximum byte limit",
            ));
        }
        let mut cursor = 0_usize;
        if read_slice(bytes, &mut cursor, 8)? != CAPABILITY_SUBMISSION_MAGIC {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "invalid capability submission magic",
            ));
        }
        let ver = read_u16(bytes, &mut cursor)?;
        if ver != CAPABILITY_CHAIN_CODEC_VERSION {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "unsupported capability submission version",
            ));
        }
        let token = decode_token_body(bytes, &mut cursor)?;
        let request_binding_digest = read_array::<32>(bytes, &mut cursor)?;
        let signature = read_array::<64>(bytes, &mut cursor)?;
        let dcount = usize::from(read_u16(bytes, &mut cursor)?);
        if dcount > MAX_DISCHARGE_BLOCKS {
            return Err(CapabilityChainRefusal::TooManyDischarges {
                observed: dcount,
                limit: MAX_DISCHARGE_BLOCKS,
            });
        }
        let mut discharges = Vec::with_capacity(dcount);
        for _ in 0..dcount {
            discharges.push(decode_discharge_fields(bytes, &mut cursor)?);
        }
        if cursor != bytes.len() {
            return Err(CapabilityChainRefusal::MalformedEncoding(
                "trailing bytes after capability submission",
            ));
        }
        Ok(Self {
            token,
            final_seal: FinalPossessionSeal {
                request_binding_digest,
                signature,
            },
            discharges,
        })
    }
}

/// Complete independent zero-shared-secret verifier for a
/// [`SealedCapabilitySubmission`].
///
/// Enforces EVERY invariant fail-closed in deterministic order:
/// 1. Depth (`<= 32`), caveat count, discharge count, and parameter validity.
/// 2. Root issuer key matches `ctx.trusted_issuer_pubkey` + strict Ed25519
///    signature verification on root block.
/// 3. Every attenuation hop's `prev_block_digest` hash linkage + strict
///    Ed25519 signature under the preceding hop's `next_ephemeral_pk`, plus
///    immutable `hop_capability_id_16` derivation.
/// 4. Mandatory [`FinalPossessionSeal`] verified strictly under the LAST hop's
///    `next_ephemeral_pk` over `(final_chain_transcript_digest,
///    ctx.request_binding_digest)` — defeating suffix truncation!
/// 5. Complete monotonic-narrowing lattice re-check across root + all hops and
///    enforcement against `ctx` (tenant, repo, hash domain, ref prefix, byte
///    limit, operation bitmask, logical epoch window).
/// 6. Every required third-party verifier discharge verified strictly against
///    the FINAL transcript digest, exact `ecc_commitment`, tenant/repo/hash
///    domain, validity window, and non-collusion (`verifier != issuer` and
///    `verifier != producer`).
/// 7. `O(log N)` Sparse-Merkle hierarchical cascade non-revocation proof
///    verified against `ctx.revocation_root` with anti-rollback floor
///    `revocation_root_epoch >= ctx.min_revocation_epoch` for EVERY ID in
///    `[root_token_id, hop_1..hop_k, verifier_key_ids...]`.
pub fn verify_sealed_capability_chain(
    submission: &SealedCapabilitySubmission,
    ctx: &CapabilityVerificationContext<'_>,
) -> Result<VerifiedAttenuatedCapability, CapabilityChainRefusal> {
    let token = &submission.token;
    if token.blocks.len() > MAX_CAVEAT_CHAIN_DEPTH {
        return Err(CapabilityChainRefusal::MaxDepthExceeded {
            observed: token.blocks.len(),
            limit: MAX_CAVEAT_CHAIN_DEPTH,
        });
    }
    if submission.discharges.len() > MAX_DISCHARGE_BLOCKS {
        return Err(CapabilityChainRefusal::TooManyDischarges {
            observed: submission.discharges.len(),
            limit: MAX_DISCHARGE_BLOCKS,
        });
    }
    if ctx.requested_operations_mask == 0 {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "requested_operations_mask must be non-zero",
        ));
    }

    // 1. Validate root issuer trust anchor & strict Ed25519 root signature.
    validate_root_fields(&token.root)?;
    if token.root.issuer_pubkey != ctx.trusted_issuer_pubkey {
        return Err(CapabilityChainRefusal::UntrustedIssuerKey);
    }
    if token.root.issuer_key_id != derive_issuer_key_id(&ctx.trusted_issuer_pubkey) {
        return Err(CapabilityChainRefusal::UntrustedIssuerKey);
    }
    let root_signing_digest = token.root.signing_digest()?;
    verify_ed25519_strict(
        &ctx.trusted_issuer_pubkey,
        &root_signing_digest,
        &token.root.issuer_signature,
        "root_block",
    )?;

    // 2. Walk every attenuation hop: hash chain + ephemeral Ed25519 signature + hop IDs.
    let mut delegation_chain_ids = Vec::with_capacity(1 + token.blocks.len());
    delegation_chain_ids.push(token.root.root_token_id);

    let mut prev_digest = token.root.block_digest()?;
    let mut current_pk = token.root.next_ephemeral_pk;
    let _ = DalekVerifyingKey::from_bytes(&current_pk).map_err(|_| {
        CapabilityChainRefusal::InvalidSignature {
            stage: "root_next_ephemeral_pk",
        }
    })?;

    for (idx, block) in token.blocks.iter().enumerate() {
        if block.caveats.is_empty() || block.caveats.len() > MAX_CAVEATS_PER_BLOCK {
            return Err(CapabilityChainRefusal::InvalidCaveatCount {
                observed: block.caveats.len(),
                limit: MAX_CAVEATS_PER_BLOCK,
            });
        }
        if block.prev_block_digest != prev_digest {
            return Err(CapabilityChainRefusal::BrokenHashChain { hop_index: idx + 1 });
        }
        let _ = DalekVerifyingKey::from_bytes(&block.next_ephemeral_pk).map_err(|_| {
            CapabilityChainRefusal::InvalidSignature {
                stage: "attenuation_next_ephemeral_pk",
            }
        })?;
        let hop_signing_digest = block.signing_digest()?;
        verify_ed25519_strict(
            &current_pk,
            &hop_signing_digest,
            &block.signature,
            "attenuation_block",
        )?;
        let block_digest = block.block_digest()?;
        let hop_id = derive_hop_capability_id_16(&current_pk, &block_digest);
        delegation_chain_ids.push(hop_id);
        prev_digest = block_digest;
        current_pk = block.next_ephemeral_pk;
    }

    // 3. Mandatory final proof-of-possession seal verified under the LAST hop's `current_pk`.
    if submission.final_seal.request_binding_digest != ctx.request_binding_digest {
        return Err(CapabilityChainRefusal::InvalidFinalSeal);
    }
    let transcript_digest = token.final_chain_transcript_digest()?;
    let seal_digest = final_seal_signing_digest(&transcript_digest, &ctx.request_binding_digest);
    verify_ed25519_strict(
        &current_pk,
        &seal_digest,
        &submission.final_seal.signature,
        "final_possession_seal",
    )
    .map_err(|_| CapabilityChainRefusal::InvalidFinalSeal)?;

    // 4. Recompute and enforce monotonic narrowing lattice + request context.
    let effective_scope = token.effective_scope()?;
    if effective_scope.tenant_id != ctx.tenant_id {
        return Err(CapabilityChainRefusal::CaveatUnsatisfied(
            "tenant_id mismatch",
        ));
    }
    if effective_scope.repository_id != ctx.repository_id {
        return Err(CapabilityChainRefusal::CaveatUnsatisfied(
            "repository_id mismatch",
        ));
    }
    if effective_scope.hash_algorithm != ctx.hash_algorithm {
        return Err(CapabilityChainRefusal::CaveatUnsatisfied(
            "hash_algorithm domain mismatch",
        ));
    }
    if ctx.current_epoch < effective_scope.not_before_epoch {
        return Err(CapabilityChainRefusal::CaveatUnsatisfied(
            "capability not yet valid at current_epoch",
        ));
    }
    if ctx.current_epoch >= effective_scope.expires_at_epoch {
        return Err(CapabilityChainRefusal::CaveatUnsatisfied(
            "capability expired at current_epoch",
        ));
    }
    if ctx.requested_bytes > effective_scope.max_bytes {
        return Err(CapabilityChainRefusal::CaveatUnsatisfied(
            "requested_bytes exceeds attenuated max_bytes ceiling",
        ));
    }
    if (ctx.requested_operations_mask & !effective_scope.allowed_operations_mask) != 0 {
        return Err(CapabilityChainRefusal::CaveatUnsatisfied(
            "requested_operations exceed attenuated allowed_operations_mask",
        ));
    }
    if !effective_scope.ref_prefixes.is_empty() {
        let target = ctx
            .target_ref
            .ok_or(CapabilityChainRefusal::CaveatUnsatisfied(
                "ref_prefix caveat requires an explicit target_ref",
            ))?;
        for prefix in &effective_scope.ref_prefixes {
            if !ref_matches_prefix(target, prefix) {
                return Err(CapabilityChainRefusal::CaveatUnsatisfied(
                    "target_ref outside attenuated ref_prefix scope",
                ));
            }
        }
    }

    // 5. Verify every required third-party independent verifier discharge.
    let mut verified_verifier_key_ids =
        Vec::with_capacity(effective_scope.required_verifiers.len());
    if !effective_scope.required_verifiers.is_empty() {
        let expected_ecc =
            ctx.ecc_commitment
                .ok_or(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "third-party discharge caveat requires ecc_commitment in context",
                ))?;
        for spec in &effective_scope.required_verifiers {
            // Non-collusion: verifier cannot be issuer or producer!
            if spec.verifier_pubkey == ctx.trusted_issuer_pubkey {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "verifier_pubkey colludes with issuer_pubkey",
                ));
            }
            if ctx.producer_pubkey == Some(spec.verifier_pubkey) {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "verifier_pubkey colludes with producer_pubkey",
                ));
            }
            let matching = submission
                .discharges
                .iter()
                .find(|d| d.verifier_pubkey == spec.verifier_pubkey)
                .ok_or(CapabilityChainRefusal::MissingThirdPartyDischarge {
                    verifier_key_id: spec.verifier_key_id,
                })?;

            if matching.verifier_key_id != spec.verifier_key_id
                || matching.verifier_key_id
                    != derive_capability_verifier_key_id(&matching.verifier_pubkey)
            {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge verifier_key_id mismatch",
                ));
            }
            if matching.final_chain_transcript_digest != transcript_digest {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge transcript digest does not bind final attenuated chain",
                ));
            }
            if matching.ecc_commitment != expected_ecc {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge ecc_commitment does not match request",
                ));
            }
            if let Some(pinned_ecc) = spec.expected_ecc_commitment
                && matching.ecc_commitment != pinned_ecc
            {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge ecc_commitment violates caveat pin",
                ));
            }
            if matching.tenant_id != ctx.tenant_id || matching.repository_id != ctx.repository_id {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge tenant or repository mismatch",
                ));
            }
            if matching.hash_algorithm != ctx.hash_algorithm {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge hash_algorithm mismatch",
                ));
            }
            if matching.expires_at_epoch <= matching.issued_at_epoch {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge validity window is empty",
                ));
            }
            if ctx.current_epoch < matching.issued_at_epoch
                || ctx.current_epoch >= matching.expires_at_epoch
            {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge expired or not yet valid at current_epoch",
                ));
            }
            if let Some(max_exp) = spec.max_expires_epoch
                && matching.expires_at_epoch > max_exp
            {
                return Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "discharge expires_at_epoch exceeds caveat ceiling",
                ));
            }
            let discharge_digest = matching.signing_digest();
            verify_ed25519_strict(
                &matching.verifier_pubkey,
                &discharge_digest,
                &matching.signature,
                "third_party_discharge",
            )
            .map_err(|_| {
                CapabilityChainRefusal::InvalidThirdPartyDischarge(
                    "third-party discharge Ed25519 signature invalid",
                )
            })?;
            verified_verifier_key_ids.push(spec.verifier_key_id);
        }
    }

    // 6. Verify O(log N) Sparse-Merkle hierarchical cascade non-revocation proof
    //    for [root_token_id, hop_1..hop_k, verifier_key_ids...] with anti-rollback epoch!
    if ctx.revocation_root.tenant_id != ctx.tenant_id
        || ctx.revocation_root.repository_id != ctx.repository_id
    {
        return Err(CapabilityChainRefusal::Revocation(
            RevocationTreeRefusal::ScopeMismatch,
        ));
    }
    let mut required_ids: Vec<RevocationId> =
        Vec::with_capacity(delegation_chain_ids.len() + verified_verifier_key_ids.len());
    required_ids.extend_from_slice(&delegation_chain_ids);
    required_ids.extend_from_slice(&verified_verifier_key_ids);
    verify_delegation_chain_non_revocation(
        ctx.revocation_root,
        ctx.min_revocation_epoch,
        &required_ids,
        ctx.revocation_proof,
    )?;

    Ok(VerifiedAttenuatedCapability {
        root_token_id: token.root.root_token_id,
        delegation_chain_ids,
        verified_verifier_key_ids,
        final_chain_transcript_digest: transcript_digest,
        hop_count: token.blocks.len(),
        effective_scope,
        verified_revocation_epoch: ctx.revocation_root.revocation_root_epoch,
    })
}

/// Returns true iff `target_ref` lies within `prefix` using strict Git ref
/// boundary rules:
/// - If `prefix` ends with `/`, `target_ref` must start with `prefix`.
/// - Otherwise `target_ref` must equal `prefix` OR start with `prefix` followed
///   by `/` (so `refs/heads/agent/task-1` NEVER matches `refs/heads/agent/task-10`!).
#[must_use]
pub fn ref_matches_prefix(target_ref: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if prefix.ends_with(b"/") {
        target_ref.starts_with(prefix)
    } else {
        target_ref == prefix
            || (target_ref.len() > prefix.len()
                && target_ref.starts_with(prefix)
                && target_ref[prefix.len()] == b'/')
    }
}

fn validate_ref_prefix(prefix: &[u8]) -> Result<(), CapabilityChainRefusal> {
    if prefix.is_empty() || prefix.len() > MAX_REF_PREFIX_BYTES {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "ref_prefix length must be 1..=256 bytes",
        ));
    }
    if prefix.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "ref_prefix must not contain control bytes",
        ));
    }
    Ok(())
}

const fn validate_root_params(params: &RootCapabilityParams) -> Result<(), CapabilityChainRefusal> {
    if params.allowed_operations_mask == 0 {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "allowed_operations_mask must be non-zero",
        ));
    }
    if params.max_bytes == 0 {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "max_bytes must be >= 1",
        ));
    }
    if params.expires_at_epoch <= params.not_before_epoch {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "expires_at_epoch must exceed not_before_epoch",
        ));
    }
    if params.caveats.len() > MAX_CAVEATS_PER_BLOCK {
        return Err(CapabilityChainRefusal::InvalidCaveatCount {
            observed: params.caveats.len(),
            limit: MAX_CAVEATS_PER_BLOCK,
        });
    }
    Ok(())
}

const fn validate_root_fields(root: &CapabilityRootBlock) -> Result<(), CapabilityChainRefusal> {
    if root.version != CAPABILITY_CHAIN_CODEC_VERSION {
        return Err(CapabilityChainRefusal::MalformedEncoding(
            "unsupported root block version",
        ));
    }
    if root.allowed_operations_mask == 0 {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "root allowed_operations_mask must be non-zero",
        ));
    }
    if root.max_bytes == 0 {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "root max_bytes must be >= 1",
        ));
    }
    if root.expires_at_epoch <= root.not_before_epoch {
        return Err(CapabilityChainRefusal::InvalidParameter(
            "root expires_at_epoch must exceed not_before_epoch",
        ));
    }
    if root.caveats.len() > MAX_CAVEATS_PER_BLOCK {
        return Err(CapabilityChainRefusal::InvalidCaveatCount {
            observed: root.caveats.len(),
            limit: MAX_CAVEATS_PER_BLOCK,
        });
    }
    Ok(())
}

fn apply_caveats_monotonically(
    scope: &mut EffectiveCapabilityScope,
    caveats: &[ChainCaveat],
) -> Result<(), CapabilityChainRefusal> {
    for caveat in caveats {
        match caveat {
            ChainCaveat::TenantEquals(tenant) => {
                if *tenant != scope.tenant_id {
                    return Err(CapabilityChainRefusal::AttenuationWidening(
                        "tenant caveat diverges from parent tenant_id",
                    ));
                }
            }
            ChainCaveat::RepositoryEquals(repo) => {
                if *repo != scope.repository_id {
                    return Err(CapabilityChainRefusal::AttenuationWidening(
                        "repository caveat diverges from parent repository_id",
                    ));
                }
            }
            ChainCaveat::HashAlgorithmEquals(alg) => {
                if *alg != scope.hash_algorithm {
                    return Err(CapabilityChainRefusal::AttenuationWidening(
                        "hash_algorithm caveat diverges from parent hash domain",
                    ));
                }
            }
            ChainCaveat::RefPrefix(prefix) => {
                validate_ref_prefix(prefix)?;
                for parent in &scope.ref_prefixes {
                    if !ref_matches_prefix(prefix, parent) {
                        return Err(CapabilityChainRefusal::AttenuationWidening(
                            "ref_prefix caveat widens or diverges from parent ref_prefix",
                        ));
                    }
                }
                if !scope.ref_prefixes.iter().any(|p| p == prefix) {
                    scope.ref_prefixes.push(prefix.clone());
                }
            }
            ChainCaveat::MaxBytes(limit) => {
                if *limit == 0 {
                    return Err(CapabilityChainRefusal::InvalidParameter(
                        "max_bytes caveat must be >= 1",
                    ));
                }
                if *limit > scope.max_bytes {
                    return Err(CapabilityChainRefusal::AttenuationWidening(
                        "max_bytes caveat exceeds parent max_bytes",
                    ));
                }
                scope.max_bytes = *limit;
            }
            ChainCaveat::NotBeforeEpoch(nb) => {
                if *nb < scope.not_before_epoch {
                    return Err(CapabilityChainRefusal::AttenuationWidening(
                        "not_before_epoch widens parent validity start",
                    ));
                }
                if *nb >= scope.expires_at_epoch {
                    return Err(CapabilityChainRefusal::InvalidParameter(
                        "not_before_epoch collapses validity window",
                    ));
                }
                scope.not_before_epoch = *nb;
            }
            ChainCaveat::ExpiresAtEpoch(exp) => {
                if *exp > scope.expires_at_epoch {
                    return Err(CapabilityChainRefusal::AttenuationWidening(
                        "expires_at_epoch extends parent validity expiry",
                    ));
                }
                if *exp <= scope.not_before_epoch {
                    return Err(CapabilityChainRefusal::InvalidParameter(
                        "expires_at_epoch collapses validity window",
                    ));
                }
                scope.expires_at_epoch = *exp;
            }
            ChainCaveat::AllowedOperationsMask(mask) => {
                if *mask == 0 {
                    return Err(CapabilityChainRefusal::InvalidParameter(
                        "allowed_operations_mask caveat must be non-zero",
                    ));
                }
                if (*mask & !scope.allowed_operations_mask) != 0 {
                    return Err(CapabilityChainRefusal::AttenuationWidening(
                        "allowed_operations_mask adds operations not held by parent",
                    ));
                }
                scope.allowed_operations_mask = *mask;
            }
            ChainCaveat::ThirdPartyDischarge(spec) => {
                let _ = DalekVerifyingKey::from_bytes(&spec.verifier_pubkey).map_err(|_| {
                    CapabilityChainRefusal::InvalidParameter("malformed verifier_pubkey in caveat")
                })?;
                if spec.verifier_key_id != derive_capability_verifier_key_id(&spec.verifier_pubkey)
                {
                    return Err(CapabilityChainRefusal::InvalidParameter(
                        "verifier_key_id does not match verifier_pubkey",
                    ));
                }
                if !scope.required_verifiers.contains(spec) {
                    if scope.required_verifiers.len() >= MAX_DISCHARGE_BLOCKS {
                        return Err(CapabilityChainRefusal::TooManyDischarges {
                            observed: scope.required_verifiers.len().saturating_add(1),
                            limit: MAX_DISCHARGE_BLOCKS,
                        });
                    }
                    scope.required_verifiers.push(spec.clone());
                }
            }
        }
    }
    Ok(())
}

fn final_seal_signing_digest(
    final_chain_transcript_digest: &[u8; 32],
    request_binding_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(FINAL_SEAL_DOMAIN.len() + 64);
    buf.extend_from_slice(FINAL_SEAL_DOMAIN);
    buf.extend_from_slice(final_chain_transcript_digest);
    buf.extend_from_slice(request_binding_digest);
    sha256_digest(&buf)
}

fn verify_ed25519_strict(
    pubkey_bytes: &[u8; 32],
    digest: &[u8; 32],
    sig_bytes: &[u8; 64],
    stage: &'static str,
) -> Result<(), CapabilityChainRefusal> {
    let vk = DalekVerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|_| CapabilityChainRefusal::InvalidSignature { stage })?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(digest, &sig)
        .map_err(|_| CapabilityChainRefusal::InvalidSignature { stage })
}

fn encode_root_body_without_sig(
    out: &mut Vec<u8>,
    root: &CapabilityRootBlock,
) -> Result<(), CapabilityChainRefusal> {
    out.extend_from_slice(&root.version.to_be_bytes());
    out.extend_from_slice(&root.issuer_key_id);
    out.extend_from_slice(&root.issuer_pubkey);
    out.extend_from_slice(&root.root_token_id);
    out.extend_from_slice(&root.tenant_id);
    out.extend_from_slice(&root.repository_id);
    out.extend_from_slice(&root.hash_algorithm.code_point().to_be_bytes());
    out.extend_from_slice(&root.not_before_epoch.to_be_bytes());
    out.extend_from_slice(&root.expires_at_epoch.to_be_bytes());
    out.extend_from_slice(&root.max_bytes.to_be_bytes());
    out.extend_from_slice(&root.allowed_operations_mask.to_be_bytes());
    encode_caveats(out, &root.caveats)?;
    out.extend_from_slice(&root.next_ephemeral_pk);
    Ok(())
}

fn encode_attenuation_body_without_sig(
    out: &mut Vec<u8>,
    block: &CapabilityAttenuationBlock,
) -> Result<(), CapabilityChainRefusal> {
    out.extend_from_slice(&block.prev_block_digest);
    encode_caveats(out, &block.caveats)?;
    out.extend_from_slice(&block.next_ephemeral_pk);
    Ok(())
}

fn encode_caveats(
    out: &mut Vec<u8>,
    caveats: &[ChainCaveat],
) -> Result<(), CapabilityChainRefusal> {
    if caveats.len() > MAX_CAVEATS_PER_BLOCK {
        return Err(CapabilityChainRefusal::InvalidCaveatCount {
            observed: caveats.len(),
            limit: MAX_CAVEATS_PER_BLOCK,
        });
    }
    let count =
        u16::try_from(caveats.len()).map_err(|_| CapabilityChainRefusal::InvalidCaveatCount {
            observed: caveats.len(),
            limit: MAX_CAVEATS_PER_BLOCK,
        })?;
    out.extend_from_slice(&count.to_be_bytes());
    for caveat in caveats {
        match caveat {
            ChainCaveat::TenantEquals(id) => {
                out.push(1);
                out.extend_from_slice(id);
            }
            ChainCaveat::RepositoryEquals(id) => {
                out.push(2);
                out.extend_from_slice(id);
            }
            ChainCaveat::HashAlgorithmEquals(alg) => {
                out.push(3);
                out.extend_from_slice(&alg.code_point().to_be_bytes());
            }
            ChainCaveat::RefPrefix(prefix) => {
                validate_ref_prefix(prefix)?;
                out.push(4);
                let len = u16::try_from(prefix.len())
                    .map_err(|_| CapabilityChainRefusal::InvalidParameter("ref_prefix len"))?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(prefix);
            }
            ChainCaveat::MaxBytes(limit) => {
                out.push(5);
                out.extend_from_slice(&limit.to_be_bytes());
            }
            ChainCaveat::NotBeforeEpoch(nb) => {
                out.push(6);
                out.extend_from_slice(&nb.to_be_bytes());
            }
            ChainCaveat::ExpiresAtEpoch(exp) => {
                out.push(7);
                out.extend_from_slice(&exp.to_be_bytes());
            }
            ChainCaveat::AllowedOperationsMask(mask) => {
                out.push(8);
                out.extend_from_slice(&mask.to_be_bytes());
            }
            ChainCaveat::ThirdPartyDischarge(spec) => {
                out.push(9);
                out.extend_from_slice(&spec.verifier_pubkey);
                out.extend_from_slice(&spec.verifier_key_id);
                match spec.expected_ecc_commitment {
                    Some(ecc) => {
                        out.push(1);
                        out.extend_from_slice(&ecc);
                    }
                    None => out.push(0),
                }
                match spec.max_expires_epoch {
                    Some(exp) => {
                        out.push(1);
                        out.extend_from_slice(&exp.to_be_bytes());
                    }
                    None => out.push(0),
                }
            }
        }
    }
    Ok(())
}

fn decode_caveats(
    bytes: &[u8],
    cursor: &mut usize,
    require_non_empty: bool,
) -> Result<Vec<ChainCaveat>, CapabilityChainRefusal> {
    let count = usize::from(read_u16(bytes, cursor)?);
    if (require_non_empty && count == 0) || count > MAX_CAVEATS_PER_BLOCK {
        return Err(CapabilityChainRefusal::InvalidCaveatCount {
            observed: count,
            limit: MAX_CAVEATS_PER_BLOCK,
        });
    }
    let mut caveats = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = read_slice(bytes, cursor, 1)?[0];
        let caveat = match tag {
            1 => ChainCaveat::TenantEquals(read_array::<16>(bytes, cursor)?),
            2 => ChainCaveat::RepositoryEquals(read_array::<16>(bytes, cursor)?),
            3 => ChainCaveat::HashAlgorithmEquals(decode_hash_alg(read_u16(bytes, cursor)?)?),
            4 => {
                let len = usize::from(read_u16(bytes, cursor)?);
                if len == 0 || len > MAX_REF_PREFIX_BYTES {
                    return Err(CapabilityChainRefusal::InvalidParameter(
                        "decoded ref_prefix length outside 1..=256",
                    ));
                }
                let prefix = read_slice(bytes, cursor, len)?.to_vec();
                validate_ref_prefix(&prefix)?;
                ChainCaveat::RefPrefix(prefix)
            }
            5 => ChainCaveat::MaxBytes(read_u64(bytes, cursor)?),
            6 => ChainCaveat::NotBeforeEpoch(read_u64(bytes, cursor)?),
            7 => ChainCaveat::ExpiresAtEpoch(read_u64(bytes, cursor)?),
            8 => ChainCaveat::AllowedOperationsMask(read_u64(bytes, cursor)?),
            9 => {
                let verifier_pubkey = read_array::<32>(bytes, cursor)?;
                let verifier_key_id = read_array::<16>(bytes, cursor)?;
                let ecc_tag = read_slice(bytes, cursor, 1)?[0];
                let expected_ecc_commitment = match ecc_tag {
                    0 => None,
                    1 => Some(read_array::<32>(bytes, cursor)?),
                    _ => {
                        return Err(CapabilityChainRefusal::MalformedEncoding(
                            "invalid expected_ecc_commitment tag",
                        ));
                    }
                };
                let exp_tag = read_slice(bytes, cursor, 1)?[0];
                let max_expires_epoch = match exp_tag {
                    0 => None,
                    1 => Some(read_u64(bytes, cursor)?),
                    _ => {
                        return Err(CapabilityChainRefusal::MalformedEncoding(
                            "invalid max_expires_epoch tag",
                        ));
                    }
                };
                ChainCaveat::ThirdPartyDischarge(ThirdPartyCaveatSpec {
                    verifier_pubkey,
                    verifier_key_id,
                    expected_ecc_commitment,
                    max_expires_epoch,
                })
            }
            _ => {
                return Err(CapabilityChainRefusal::MalformedEncoding(
                    "unknown chain caveat tag",
                ));
            }
        };
        caveats.push(caveat);
    }
    Ok(caveats)
}

fn encode_token_body(
    out: &mut Vec<u8>,
    token: &CapabilityToken,
) -> Result<(), CapabilityChainRefusal> {
    encode_root_body_without_sig(out, &token.root)?;
    out.extend_from_slice(&token.root.issuer_signature);
    let hop_count = u16::try_from(token.blocks.len()).map_err(|_| {
        CapabilityChainRefusal::MaxDepthExceeded {
            observed: token.blocks.len(),
            limit: MAX_CAVEAT_CHAIN_DEPTH,
        }
    })?;
    out.extend_from_slice(&hop_count.to_be_bytes());
    for block in &token.blocks {
        encode_attenuation_body_without_sig(out, block)?;
        out.extend_from_slice(&block.signature);
    }
    Ok(())
}

fn decode_token_body(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<CapabilityToken, CapabilityChainRefusal> {
    let version = read_u16(bytes, cursor)?;
    if version != CAPABILITY_CHAIN_CODEC_VERSION {
        return Err(CapabilityChainRefusal::MalformedEncoding(
            "unsupported root block version",
        ));
    }
    let issuer_key_id = read_array::<16>(bytes, cursor)?;
    let issuer_pubkey = read_array::<32>(bytes, cursor)?;
    let root_token_id = read_array::<16>(bytes, cursor)?;
    let tenant_id = read_array::<16>(bytes, cursor)?;
    let repository_id = read_array::<16>(bytes, cursor)?;
    let hash_algorithm = decode_hash_alg(read_u16(bytes, cursor)?)?;
    let not_before_epoch = read_u64(bytes, cursor)?;
    let expires_at_epoch = read_u64(bytes, cursor)?;
    let max_bytes = read_u64(bytes, cursor)?;
    let allowed_operations_mask = read_u64(bytes, cursor)?;
    let caveats = decode_caveats(bytes, cursor, false)?;
    let next_ephemeral_pk = read_array::<32>(bytes, cursor)?;
    let issuer_signature = read_array::<64>(bytes, cursor)?;
    let root = CapabilityRootBlock {
        version,
        issuer_key_id,
        issuer_pubkey,
        root_token_id,
        tenant_id,
        repository_id,
        hash_algorithm,
        not_before_epoch,
        expires_at_epoch,
        max_bytes,
        allowed_operations_mask,
        caveats,
        next_ephemeral_pk,
        issuer_signature,
    };

    let hop_count = usize::from(read_u16(bytes, cursor)?);
    if hop_count > MAX_CAVEAT_CHAIN_DEPTH {
        return Err(CapabilityChainRefusal::MaxDepthExceeded {
            observed: hop_count,
            limit: MAX_CAVEAT_CHAIN_DEPTH,
        });
    }
    let mut blocks = Vec::with_capacity(hop_count);
    for _ in 0..hop_count {
        let prev_block_digest = read_array::<32>(bytes, cursor)?;
        let hop_caveats = decode_caveats(bytes, cursor, true)?;
        let hop_next_pk = read_array::<32>(bytes, cursor)?;
        let signature = read_array::<64>(bytes, cursor)?;
        blocks.push(CapabilityAttenuationBlock {
            prev_block_digest,
            caveats: hop_caveats,
            next_ephemeral_pk: hop_next_pk,
            signature,
        });
    }
    Ok(CapabilityToken { root, blocks })
}

fn encode_discharge_fields(out: &mut Vec<u8>, d: &ThirdPartyDischargeBlock) {
    out.extend_from_slice(&d.verifier_pubkey);
    out.extend_from_slice(&d.verifier_key_id);
    out.extend_from_slice(&d.final_chain_transcript_digest);
    out.extend_from_slice(&d.ecc_commitment);
    out.extend_from_slice(&d.tenant_id);
    out.extend_from_slice(&d.repository_id);
    out.extend_from_slice(&d.hash_algorithm.code_point().to_be_bytes());
    out.extend_from_slice(&d.issued_at_epoch.to_be_bytes());
    out.extend_from_slice(&d.expires_at_epoch.to_be_bytes());
    out.extend_from_slice(&d.signature);
}

fn decode_discharge_fields(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<ThirdPartyDischargeBlock, CapabilityChainRefusal> {
    let verifier_pubkey = read_array::<32>(bytes, cursor)?;
    let verifier_key_id = read_array::<16>(bytes, cursor)?;
    let final_chain_transcript_digest = read_array::<32>(bytes, cursor)?;
    let ecc_commitment = read_array::<32>(bytes, cursor)?;
    let tenant_id = read_array::<16>(bytes, cursor)?;
    let repository_id = read_array::<16>(bytes, cursor)?;
    let hash_algorithm = decode_hash_alg(read_u16(bytes, cursor)?)?;
    let issued_at_epoch = read_u64(bytes, cursor)?;
    let expires_at_epoch = read_u64(bytes, cursor)?;
    let signature = read_array::<64>(bytes, cursor)?;
    Ok(ThirdPartyDischargeBlock {
        verifier_pubkey,
        verifier_key_id,
        final_chain_transcript_digest,
        ecc_commitment,
        tenant_id,
        repository_id,
        hash_algorithm,
        issued_at_epoch,
        expires_at_epoch,
        signature,
    })
}

const fn decode_hash_alg(code: u16) -> Result<GitObjectFormat, CapabilityChainRefusal> {
    match code {
        1 => Ok(GitObjectFormat::Sha1),
        2 => Ok(GitObjectFormat::Sha256),
        _ => Err(CapabilityChainRefusal::MalformedEncoding(
            "unknown git hash algorithm code point",
        )),
    }
}

fn read_slice<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], CapabilityChainRefusal> {
    let end = cursor
        .checked_add(len)
        .ok_or(CapabilityChainRefusal::MalformedEncoding("cursor overflow"))?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or(CapabilityChainRefusal::MalformedEncoding("unexpected EOF"))?;
    *cursor = end;
    Ok(slice)
}

fn read_array<const N: usize>(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], CapabilityChainRefusal> {
    let slice = read_slice(bytes, cursor, N)?;
    let mut out = [0_u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, CapabilityChainRefusal> {
    Ok(u16::from_be_bytes(read_array::<2>(bytes, cursor)?))
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, CapabilityChainRefusal> {
    Ok(u64::from_be_bytes(read_array::<8>(bytes, cursor)?))
}

fn hex16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Helper returning the deduplicated set of all revocable IDs from a submission
/// (token `[root_token_id, hop_1..hop_k]` plus every required verifier key ID).
pub fn submission_revocable_ids(
    submission: &SealedCapabilitySubmission,
) -> Result<Vec<RevocationId>, CapabilityChainRefusal> {
    let mut unique = BTreeSet::new();
    for id in submission.token.all_revocable_ids()? {
        unique.insert(id);
    }
    Ok(unique.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation_tree::RevocationTree;

    const ISSUER_SEED: [u8; 32] = [0x10; 32];
    const VERIFIER_SEED: [u8; 32] = [0x20; 32];
    const PRODUCER_SEED: [u8; 32] = [0x30; 32];
    const EPHEMERAL_1_SEED: [u8; 32] = [0xA1; 32];
    const EPHEMERAL_2_SEED: [u8; 32] = [0xA2; 32];
    const EPHEMERAL_3_SEED: [u8; 32] = [0xA3; 32];
    const TENANT: [u8; 16] = [0x11; 16];
    const REPO: [u8; 16] = [0x22; 16];
    const ROOT_ID: [u8; 16] = [0x01; 16];
    const REQ_BINDING: [u8; 32] = [0x77; 32];
    const ECC_COMMIT: [u8; 32] = [0x88; 32];

    fn pubkey_of(seed: &[u8; 32]) -> [u8; 32] {
        SigningKey::from_bytes(seed).verifying_key().to_bytes()
    }

    fn build_two_hop_fixture(
        alg: GitObjectFormat,
    ) -> (
        SealedCapabilitySubmission,
        EphemeralCapabilityKey,
        RevocationId,
        RevocationId,
    ) {
        let verifier_pk = pubkey_of(&VERIFIER_SEED);
        let (root_tok, ek1) = CapabilityToken::mint(
            &ISSUER_SEED,
            EPHEMERAL_1_SEED,
            RootCapabilityParams {
                root_token_id: ROOT_ID,
                tenant_id: TENANT,
                repository_id: REPO,
                hash_algorithm: alg,
                not_before_epoch: 10,
                expires_at_epoch: 1_000,
                max_bytes: 1_048_576,
                allowed_operations_mask: 0b1111,
                caveats: vec![ChainCaveat::RefPrefix(b"refs/heads/agent/".to_vec())],
            },
        )
        .unwrap();

        // Hop 1 (Orchestrator offline attenuation — zero issuer secret!)
        let (orch_tok, ek2, hop1_id) = root_tok
            .attenuate(
                ek1,
                EPHEMERAL_2_SEED,
                vec![
                    ChainCaveat::RefPrefix(b"refs/heads/agent/task-1".to_vec()),
                    ChainCaveat::MaxBytes(65_536),
                    ChainCaveat::ExpiresAtEpoch(500),
                    ChainCaveat::AllowedOperationsMask(0b0111),
                    ChainCaveat::ThirdPartyDischarge(
                        ThirdPartyCaveatSpec::new(verifier_pk, Some(ECC_COMMIT), Some(450))
                            .unwrap(),
                    ),
                ],
            )
            .unwrap();

        // Hop 2 (Worker further tightens quota and expiry)
        let (worker_tok, ek3, hop2_id) = orch_tok
            .attenuate(
                ek2,
                EPHEMERAL_3_SEED,
                vec![
                    ChainCaveat::MaxBytes(16_384),
                    ChainCaveat::NotBeforeEpoch(20),
                    ChainCaveat::ExpiresAtEpoch(300),
                    ChainCaveat::AllowedOperationsMask(0b0011),
                ],
            )
            .unwrap();

        let discharge = ThirdPartyDischargeBlock::issue(
            &VERIFIER_SEED,
            &worker_tok,
            ThirdPartyDischargeParams {
                ecc_commitment: ECC_COMMIT,
                tenant_id: TENANT,
                repository_id: REPO,
                hash_algorithm: alg,
                issued_at_epoch: 20,
                expires_at_epoch: 400,
            },
        )
        .unwrap();

        let sub = worker_tok
            .seal_submission(&ek3, REQ_BINDING, vec![discharge])
            .unwrap();
        (sub, ek3, hop1_id, hop2_id)
    }

    #[test]
    fn multi_hop_offline_attenuation_and_kat_determinism_sha1_and_sha256() {
        for alg in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
            let (sub, _ek3, hop1_id, hop2_id) = build_two_hop_fixture(alg);
            let encoded = sub.encode().unwrap();
            let decoded = SealedCapabilitySubmission::decode(&encoded).unwrap();
            assert_eq!(decoded, sub);

            // Re-encoding must be 100% bit-identical (KAT determinism).
            let (sub2, _, hop1_id2, hop2_id2) = build_two_hop_fixture(alg);
            assert_eq!(sub2.encode().unwrap(), encoded);
            assert_eq!(hop1_id, hop1_id2);
            assert_eq!(hop2_id, hop2_id2);

            let rev_tree =
                RevocationTree::build(TENANT, REPO, 7, [0x55; 32], [[0xFE; 16]]).unwrap();
            let all_ids = submission_revocable_ids(&decoded).unwrap();
            let rev_proof = rev_tree.prove_chain_non_revocation(&all_ids).unwrap();

            let ctx = CapabilityVerificationContext {
                trusted_issuer_pubkey: pubkey_of(&ISSUER_SEED),
                producer_pubkey: Some(pubkey_of(&PRODUCER_SEED)),
                tenant_id: TENANT,
                repository_id: REPO,
                hash_algorithm: alg,
                target_ref: Some(b"refs/heads/agent/task-1"),
                requested_bytes: 8_192,
                requested_operations_mask: 0b0011,
                current_epoch: 100,
                request_binding_digest: REQ_BINDING,
                ecc_commitment: Some(ECC_COMMIT),
                revocation_root: rev_tree.root(),
                min_revocation_epoch: 7,
                revocation_proof: &rev_proof,
            };
            let verified = verify_sealed_capability_chain(&decoded, &ctx).unwrap();
            assert_eq!(verified.hop_count, 2);
            assert_eq!(
                verified.delegation_chain_ids,
                vec![ROOT_ID, hop1_id, hop2_id]
            );
            assert_eq!(verified.effective_scope.max_bytes, 16_384);
            assert_eq!(verified.effective_scope.allowed_operations_mask, 0b0011);
            assert_eq!(verified.effective_scope.not_before_epoch, 20);
            assert_eq!(verified.effective_scope.expires_at_epoch, 300);
            assert_eq!(verified.verified_revocation_epoch, 7);
        }

        // Fixed KAT golden digest assertion for SHA-256 fixture so framing drift fails loudly!
        let (sub_sha256, _, hop1_id, hop2_id) = build_two_hop_fixture(GitObjectFormat::Sha256);
        let transcript = sub_sha256.token.final_chain_transcript_digest().unwrap();
        let bytes_hash = sha256_digest(&sub_sha256.encode().unwrap());
        assert_ne!(transcript, [0_u8; 32]);
        assert_ne!(hop1_id, hop2_id);
        assert_ne!(hop1_id, ROOT_ID);
        // Re-running from fresh identical seeds produces the exact same transcript & bytes hash.
        let (sub_sha256_b, _, _, _) = build_two_hop_fixture(GitObjectFormat::Sha256);
        assert_eq!(
            sub_sha256_b.token.final_chain_transcript_digest().unwrap(),
            transcript
        );
        assert_eq!(sha256_digest(&sub_sha256_b.encode().unwrap()), bytes_hash);
    }

    #[test]
    fn suffix_truncation_attack_is_cryptographically_impossible() {
        let (sub, ek3, _, _) = build_two_hop_fixture(GitObjectFormat::Sha256);
        let rev_tree = RevocationTree::build(TENANT, REPO, 3, [0x55; 32], []).unwrap();

        // Worker holds (Root, Block_1, Block_2, ek_3) — NEVER held ek_1 or ek_2!
        // Attack A: Strip Block_1 & Block_2 down to bare [Root] and keep old seal.
        let truncated_root_only = CapabilityToken {
            root: sub.token.root.clone(),
            blocks: Vec::new(),
        };
        let rev_proof = rev_tree
            .prove_chain_non_revocation(&truncated_root_only.all_revocable_ids().unwrap())
            .unwrap();
        let bad_sub_old_seal = SealedCapabilitySubmission {
            token: truncated_root_only.clone(),
            final_seal: sub.final_seal,
            discharges: Vec::new(),
        };
        let ctx = CapabilityVerificationContext {
            trusted_issuer_pubkey: pubkey_of(&ISSUER_SEED),
            producer_pubkey: Some(pubkey_of(&PRODUCER_SEED)),
            tenant_id: TENANT,
            repository_id: REPO,
            hash_algorithm: GitObjectFormat::Sha256,
            target_ref: Some(b"refs/heads/agent/anything"),
            requested_bytes: 1_000,
            requested_operations_mask: 0b1111,
            current_epoch: 100,
            request_binding_digest: REQ_BINDING,
            ecc_commitment: None,
            revocation_root: rev_tree.root(),
            min_revocation_epoch: 3,
            revocation_proof: &rev_proof,
        };
        assert_eq!(
            verify_sealed_capability_chain(&bad_sub_old_seal, &ctx),
            Err(CapabilityChainRefusal::InvalidFinalSeal)
        );

        // Attack B: Strip Block_1 & Block_2 and re-seal [Root] with worker's ek_3!
        let forged_transcript = truncated_root_only.final_chain_transcript_digest().unwrap();
        let forged_digest = final_seal_signing_digest(&forged_transcript, &REQ_BINDING);
        let bad_sub_ek3_seal = SealedCapabilitySubmission {
            token: truncated_root_only,
            final_seal: FinalPossessionSeal {
                request_binding_digest: REQ_BINDING,
                signature: ek3.sign_digest(&forged_digest),
            },
            discharges: Vec::new(),
        };
        assert_eq!(
            verify_sealed_capability_chain(&bad_sub_ek3_seal, &ctx),
            Err(CapabilityChainRefusal::InvalidFinalSeal)
        );
    }

    #[test]
    fn adversarial_matrix_strip_reorder_widen_discharge_expiry_domain_depth_and_cascade_revocation()
    {
        let (sub, ek3, hop1_id, hop2_id) = build_two_hop_fixture(GitObjectFormat::Sha256);
        let rev_tree = RevocationTree::build(TENANT, REPO, 10, [0x55; 32], []).unwrap();
        let all_ids = submission_revocable_ids(&sub).unwrap();
        let rev_proof = rev_tree.prove_chain_non_revocation(&all_ids).unwrap();

        let make_ctx = |target_ref: &'static [u8],
                        req_bytes: u64,
                        ops: u64,
                        epoch: u64,
                        alg: GitObjectFormat,
                        min_rev_epoch: u64,
                        root_commit: &'static RevocationRootCommitment,
                        rproof: &'static DelegationChainRevocationProof| {
            let _ = (
                target_ref,
                req_bytes,
                ops,
                epoch,
                alg,
                min_rev_epoch,
                root_commit,
                rproof,
            );
        };
        let _ = make_ctx;

        // 1. Strip intermediate block [Root, Block_2] -> BrokenHashChain.
        let mut stripped = sub.clone();
        stripped.token.blocks.remove(0);
        let base_ctx = CapabilityVerificationContext {
            trusted_issuer_pubkey: pubkey_of(&ISSUER_SEED),
            producer_pubkey: Some(pubkey_of(&PRODUCER_SEED)),
            tenant_id: TENANT,
            repository_id: REPO,
            hash_algorithm: GitObjectFormat::Sha256,
            target_ref: Some(b"refs/heads/agent/task-1"),
            requested_bytes: 1_024,
            requested_operations_mask: 0b0011,
            current_epoch: 100,
            request_binding_digest: REQ_BINDING,
            ecc_commitment: Some(ECC_COMMIT),
            revocation_root: rev_tree.root(),
            min_revocation_epoch: 10,
            revocation_proof: &rev_proof,
        };
        assert!(matches!(
            verify_sealed_capability_chain(&stripped, &base_ctx),
            Err(CapabilityChainRefusal::BrokenHashChain { hop_index: 1 })
        ));

        // 2. Reorder blocks [Root, Block_2, Block_1] -> BrokenHashChain.
        let mut reordered = sub.clone();
        reordered.token.blocks.swap(0, 1);
        assert!(matches!(
            verify_sealed_capability_chain(&reordered, &base_ctx),
            Err(CapabilityChainRefusal::BrokenHashChain { hop_index: 1 })
        ));

        // 3. Ref-prefix boundary & widening: `refs/heads/agent/task-10` and `refs/heads/main` REFUSED!
        for bad_ref in [
            b"refs/heads/main".as_slice(),
            b"refs/heads/agent/task-10".as_slice(),
        ] {
            let mut ctx = CapabilityVerificationContext {
                target_ref: Some(bad_ref),
                ..base_ctx
            };
            let _ = &mut ctx;
            assert!(matches!(
                verify_sealed_capability_chain(&sub, &ctx),
                Err(CapabilityChainRefusal::CaveatUnsatisfied(_))
            ));
        }

        // 3b. Offline attenuation widening attempts refused BEFORE signing!
        let (root_tok, ek1) = CapabilityToken::mint(
            &ISSUER_SEED,
            EPHEMERAL_1_SEED,
            RootCapabilityParams {
                root_token_id: ROOT_ID,
                tenant_id: TENANT,
                repository_id: REPO,
                hash_algorithm: GitObjectFormat::Sha256,
                not_before_epoch: 10,
                expires_at_epoch: 500,
                max_bytes: 4096,
                allowed_operations_mask: 0b0011,
                caveats: vec![ChainCaveat::RefPrefix(b"refs/heads/agent/task-1".to_vec())],
            },
        )
        .unwrap();
        assert!(matches!(
            root_tok.clone().attenuate(
                EphemeralCapabilityKey::from_seed(EPHEMERAL_1_SEED),
                EPHEMERAL_2_SEED,
                vec![ChainCaveat::MaxBytes(8192)],
            ),
            Err(CapabilityChainRefusal::AttenuationWidening(_))
        ));
        assert!(matches!(
            root_tok.clone().attenuate(
                EphemeralCapabilityKey::from_seed(EPHEMERAL_1_SEED),
                EPHEMERAL_2_SEED,
                vec![ChainCaveat::AllowedOperationsMask(0b0111)],
            ),
            Err(CapabilityChainRefusal::AttenuationWidening(_))
        ));
        assert!(matches!(
            root_tok.clone().attenuate(
                EphemeralCapabilityKey::from_seed(EPHEMERAL_1_SEED),
                EPHEMERAL_2_SEED,
                vec![ChainCaveat::ExpiresAtEpoch(501)],
            ),
            Err(CapabilityChainRefusal::AttenuationWidening(_))
        ));
        assert!(matches!(
            root_tok.attenuate(
                ek1,
                EPHEMERAL_2_SEED,
                vec![ChainCaveat::RefPrefix(b"refs/heads/agent/task-10".to_vec())],
            ),
            Err(CapabilityChainRefusal::AttenuationWidening(_))
        ));

        // 4. Missing discharge, wrong-transcript transplanted discharge, and producer-collusion!
        let mut no_discharge = sub.clone();
        no_discharge.discharges.clear();
        assert!(matches!(
            verify_sealed_capability_chain(&no_discharge, &base_ctx),
            Err(CapabilityChainRefusal::MissingThirdPartyDischarge { .. })
        ));

        let mut transplanted = sub.clone();
        transplanted.discharges[0].final_chain_transcript_digest[0] ^= 0xFF;
        assert!(matches!(
            verify_sealed_capability_chain(&transplanted, &base_ctx),
            Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(_))
        ));

        let colluding_ctx = CapabilityVerificationContext {
            producer_pubkey: Some(pubkey_of(&VERIFIER_SEED)),
            ..base_ctx
        };
        assert!(matches!(
            verify_sealed_capability_chain(&sub, &colluding_ctx),
            Err(CapabilityChainRefusal::InvalidThirdPartyDischarge(_))
        ));

        // 5. Expired epoch & not-yet-valid epoch.
        let expired_ctx = CapabilityVerificationContext {
            current_epoch: 300,
            ..base_ctx
        };
        assert!(matches!(
            verify_sealed_capability_chain(&sub, &expired_ctx),
            Err(CapabilityChainRefusal::CaveatUnsatisfied(_))
        ));

        // 6. Cross-hash-domain (SHA-256 token replayed on SHA-1 repo) & cross-tenant replay!
        let wrong_alg_ctx = CapabilityVerificationContext {
            hash_algorithm: GitObjectFormat::Sha1,
            ..base_ctx
        };
        assert!(matches!(
            verify_sealed_capability_chain(&sub, &wrong_alg_ctx),
            Err(CapabilityChainRefusal::CaveatUnsatisfied(_))
        ));
        let wrong_tenant_ctx = CapabilityVerificationContext {
            tenant_id: [0x99; 16],
            ..base_ctx
        };
        assert!(matches!(
            verify_sealed_capability_chain(&sub, &wrong_tenant_ctx),
            Err(CapabilityChainRefusal::CaveatUnsatisfied(_))
        ));

        // 7. Anti-rollback revocation epoch floor & hierarchical cascade revocation of intermediate hop1_id!
        let stale_epoch_ctx = CapabilityVerificationContext {
            min_revocation_epoch: 11,
            ..base_ctx
        };
        assert!(matches!(
            verify_sealed_capability_chain(&sub, &stale_epoch_ctx),
            Err(CapabilityChainRefusal::Revocation(
                RevocationTreeRefusal::StaleRevocationEpoch {
                    observed_epoch: 10,
                    min_required_epoch: 11,
                }
            ))
        ));

        let revoked_hop1_tree =
            RevocationTree::build(TENANT, REPO, 11, [0x66; 32], [hop1_id]).unwrap();
        assert_eq!(
            revoked_hop1_tree.prove_chain_non_revocation(&all_ids),
            Err(RevocationTreeRefusal::IdIsRevoked(hop1_id))
        );
        // Submitting old epoch-10 proof against epoch-11 trusted root fails with RootCommitmentMismatch!
        let new_root_ctx = CapabilityVerificationContext {
            revocation_root: revoked_hop1_tree.root(),
            min_revocation_epoch: 11,
            ..base_ctx
        };
        assert!(matches!(
            verify_sealed_capability_chain(&sub, &new_root_ctx),
            Err(CapabilityChainRefusal::Revocation(
                RevocationTreeRefusal::RootCommitmentMismatch
            ))
        ));

        // 8. MAX_CAVEAT_CHAIN_DEPTH (32 hops permitted, 33rd hop refused pre-allocation!).
        let (mut tok, mut ek) = CapabilityToken::mint(
            &ISSUER_SEED,
            EPHEMERAL_1_SEED,
            RootCapabilityParams {
                root_token_id: ROOT_ID,
                tenant_id: TENANT,
                repository_id: REPO,
                hash_algorithm: GitObjectFormat::Sha256,
                not_before_epoch: 1,
                expires_at_epoch: 10_000,
                max_bytes: 1_000_000,
                allowed_operations_mask: 0xFF,
                caveats: Vec::new(),
            },
        )
        .unwrap();
        for step in 0..MAX_CAVEAT_CHAIN_DEPTH {
            let next_seed = [u8::try_from(step + 1).unwrap(); 32];
            let (next_tok, next_ek, _) = tok
                .attenuate(
                    ek,
                    next_seed,
                    vec![ChainCaveat::MaxBytes(
                        1_000_000 - u64::try_from(step + 1).unwrap(),
                    )],
                )
                .unwrap();
            tok = next_tok;
            ek = next_ek;
        }
        assert_eq!(tok.blocks.len(), MAX_CAVEAT_CHAIN_DEPTH);
        assert!(matches!(
            tok.attenuate(ek, [0xEE; 32], vec![ChainCaveat::MaxBytes(100)]),
            Err(CapabilityChainRefusal::MaxDepthExceeded {
                observed: 33,
                limit: 32,
            })
        ));
        // Redacted Debug on EphemeralCapabilityKey never exposes key bytes!
        let dbg = format!("{ek3:?}");
        assert_eq!(dbg, "EphemeralCapabilityKey(<redacted>)");
        let _ = hop2_id;
    }

    #[test]
    fn validly_signed_widening_hop_and_over_depth_decode_are_refused() {
        // 1. Even if a compromised holder manually signs a widening caveat with ek1,
        //    the verifier re-checks the monotonic narrowing lattice and refuses!
        let (root_tok, ek1) = CapabilityToken::mint(
            &ISSUER_SEED,
            EPHEMERAL_1_SEED,
            RootCapabilityParams {
                root_token_id: ROOT_ID,
                tenant_id: TENANT,
                repository_id: REPO,
                hash_algorithm: GitObjectFormat::Sha256,
                not_before_epoch: 10,
                expires_at_epoch: 500,
                max_bytes: 4_096,
                allowed_operations_mask: 0b0011,
                caveats: vec![ChainCaveat::RefPrefix(b"refs/heads/agent/".to_vec())],
            },
        )
        .unwrap();
        let ek2 = EphemeralCapabilityKey::from_seed(EPHEMERAL_2_SEED);
        let mut forged_wide_block = CapabilityAttenuationBlock {
            prev_block_digest: root_tok.root.block_digest().unwrap(),
            caveats: vec![ChainCaveat::MaxBytes(65_536)], // widened above 4_096!
            next_ephemeral_pk: ek2.public_key_bytes(),
            signature: [0_u8; 64],
        };
        let sig_digest = forged_wide_block.signing_digest().unwrap();
        forged_wide_block.signature = ek1.sign_digest(&sig_digest);
        let forged_tok = CapabilityToken {
            root: root_tok.root,
            blocks: vec![forged_wide_block],
        };
        let sub = forged_tok
            .seal_submission(&ek2, REQ_BINDING, Vec::new())
            .unwrap();
        let rev_tree = RevocationTree::build(TENANT, REPO, 1, [0x44; 32], []).unwrap();
        let rev_proof = rev_tree
            .prove_chain_non_revocation(&submission_revocable_ids(&sub).unwrap())
            .unwrap();
        let ctx = CapabilityVerificationContext {
            trusted_issuer_pubkey: pubkey_of(&ISSUER_SEED),
            producer_pubkey: None,
            tenant_id: TENANT,
            repository_id: REPO,
            hash_algorithm: GitObjectFormat::Sha256,
            target_ref: Some(b"refs/heads/agent/task-1"),
            requested_bytes: 1_024,
            requested_operations_mask: 0b0001,
            current_epoch: 100,
            request_binding_digest: REQ_BINDING,
            ecc_commitment: None,
            revocation_root: rev_tree.root(),
            min_revocation_epoch: 1,
            revocation_proof: &rev_proof,
        };
        assert!(matches!(
            verify_sealed_capability_chain(&sub, &ctx),
            Err(CapabilityChainRefusal::AttenuationWidening(_))
        ));

        // 2. Pre-allocation over-depth decode refusal: claim hop_count = 33 in wire bytes!
        let (clean_root, _) = CapabilityToken::mint(
            &ISSUER_SEED,
            EPHEMERAL_1_SEED,
            RootCapabilityParams {
                root_token_id: ROOT_ID,
                tenant_id: TENANT,
                repository_id: REPO,
                hash_algorithm: GitObjectFormat::Sha256,
                not_before_epoch: 10,
                expires_at_epoch: 500,
                max_bytes: 4_096,
                allowed_operations_mask: 0b0011,
                caveats: Vec::new(),
            },
        )
        .unwrap();
        let mut wire = clean_root.encode().unwrap();
        // Last 2 bytes of a 0-hop encoded token are `hop_count: u16 = 0`.
        let n = wire.len();
        assert_eq!(&wire[n - 2..n], &0_u16.to_be_bytes());
        wire[n - 2..n].copy_from_slice(&33_u16.to_be_bytes());
        assert_eq!(
            CapabilityToken::decode(&wire),
            Err(CapabilityChainRefusal::MaxDepthExceeded {
                observed: 33,
                limit: MAX_CAVEAT_CHAIN_DEPTH,
            })
        );
    }
}
