//! Cryptographically signed, domain-separated external Ed25519 verifier
//! attestation envelopes for Evidence-Carrying Changes (`frankengit-harden-agent-ecc-verifier-graph007-ig0k`).
//!
//! # Security properties enforced
//!
//! 1. **Domain separation (`frankengit/verifier-attestation/v1`)** over DSSE v1
//!    PAE using `fgit_crypto::DsseEd25519SigningKey` and `verify_dsse_ed25519`
//!    (pure Rust, `#![forbid(unsafe_code)]`, zero new external crates).
//! 2. **Complete context binding**: binds `tenant_id`, `repository_id`,
//!    `hash_algorithm` (SHA-1 vs SHA-256), `ecc_id` (subject ID), `base_head_id`,
//!    `proposed_closure_root`, `check_receipt_digests`, `verifier_pubkey`,
//!    `verifier_key_id`, 7-dimension `verifier_party_facts`, `issued_at_epoch`,
//!    `expires_at_epoch`, and `upheld`.
//! 3. **Non-self-attestation & key lifecycle**: explicitly refuses self-signed
//!    producer keys, sponsor-signed keys, expired/not-yet-valid epochs, revoked
//!    verifier keys, cross-tenant/cross-repository/cross-hash-domain replays,
//!    wrong `ecc_id` / `base_head_id` / `proposed_closure_root` / check receipts,
//!    and `upheld: false`.
//! 4. **Pre-allocation ceiling**: refuses any serialized attestation larger than
//!    `MAX_VERIFIER_ATTESTATION_BYTES` (64 KiB) BEFORE parsing or allocating.
//! 5. **No self-declared independence**: carries `verifier_party_facts` only;
//!    independence is always machine-classified by [`crate::ecc::classify_independence`].

use core::fmt;
use std::collections::BTreeSet;

use fgit_crypto::{
    DsseEd25519SigningKey, SIGNATURE_BYTES, VerifyingKey, sha256_digest, verify_dsse_ed25519,
};
use fgit_schema::json::{self, Value, number, object, text};
use fgit_types::GitHashAlgorithm;

use crate::ecc::{IndependenceDimension, PartyFacts, VerifierAttestation};

/// Legacy v1 DSSE domain-separation payload type (kept readable for forensic
/// inspection, ALWAYS treated as unverified by admission gates).
pub const VERIFIER_ATTESTATION_DOMAIN: &str = "frankengit/verifier-attestation/v1";

/// Current v2 DSSE v1 domain-separation payload type for external ECC verifier
/// attestations verified against canonical repository verifier-key enrollment.
pub const VERIFIER_ATTESTATION_DOMAIN_V2: &str = "frankengit/verifier-attestation/v2";

/// Legacy schema version for attestations written before canonical trust-root
/// enforcement (readable, always counts as unverified).
pub const VERIFIER_ATTESTATION_SCHEMA_VERSION_V1: u16 = 1;

/// Current schema version for [`VerifierAttestationEnvelope`].
pub const VERIFIER_ATTESTATION_SCHEMA_VERSION: u16 = 2;

/// Hard pre-allocation byte ceiling for serialized verifier attestation JSON.
pub const MAX_VERIFIER_ATTESTATION_BYTES: usize = 64 * 1024;

/// Maximum check receipt digests admitted in one verifier attestation payload.
pub const MAX_ATTESTATION_CHECK_RECEIPTS: usize = 64;

const VERIFIER_KEY_ID_DOMAIN: &[u8] = b"frankengit/verifier-key-id/v1\0";
const CANONICAL_PAYLOAD_MAGIC_V1: &[u8] = b"FGIT-ECC-VERIFIER-ATTESTATION-V1\0";
const CANONICAL_PAYLOAD_MAGIC_V2: &[u8] = b"FGIT-ECC-VERIFIER-ATTESTATION-V2\0";

const JSON_LIMITS: json::Limits = json::Limits {
    input: MAX_VERIFIER_ATTESTATION_BYTES,
    depth: 12,
    nodes: 1_024,
    items: 128,
    string: 4_096,
};

/// Derives the deterministic 128-bit verifier key identifier from a raw 32-byte
/// Ed25519 verifying key. Compatible with [`crate::CapabilityId::new`] so
/// monotonic capability revocation can revoke a verifier key directly.
#[must_use]
pub fn derive_verifier_key_id(verifier_pubkey: &[u8; 32]) -> u128 {
    let mut preimage = Vec::with_capacity(VERIFIER_KEY_ID_DOMAIN.len() + 32);
    preimage.extend_from_slice(VERIFIER_KEY_ID_DOMAIN);
    preimage.extend_from_slice(verifier_pubkey);
    let digest = sha256_digest(&preimage);
    let mut id_bytes = [0_u8; 16];
    id_bytes.copy_from_slice(&digest[..16]);
    u128::from_be_bytes(id_bytes)
}

/// Canonical payload signed by an independent external Ed25519 verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierAttestationPayload {
    pub schema_version: u16,
    pub tenant_id: [u8; 16],
    pub repository_id: [u8; 16],
    pub hash_algorithm: GitHashAlgorithm,
    pub ecc_id: [u8; 32],
    pub base_head_id: [u8; 32],
    pub proposed_closure_root: [u8; 32],
    pub check_receipt_digests: Vec<[u8; 32]>,
    pub verifier_pubkey: [u8; 32],
    pub verifier_key_id: u128,
    pub verifier_party_facts: PartyFacts,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub upheld: bool,
}

impl VerifierAttestationPayload {
    /// DSSE domain tag corresponding to this payload's schema version.
    #[must_use]
    pub const fn domain_str(&self) -> Option<&'static str> {
        match self.schema_version {
            VERIFIER_ATTESTATION_SCHEMA_VERSION_V1 => Some(VERIFIER_ATTESTATION_DOMAIN),
            VERIFIER_ATTESTATION_SCHEMA_VERSION => Some(VERIFIER_ATTESTATION_DOMAIN_V2),
            _ => None,
        }
    }

    /// Produces the deterministic binary preimage signed under this payload's
    /// schema-versioned DSSE domain.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, VerifierAttestationRefusal> {
        let magic = match self.schema_version {
            VERIFIER_ATTESTATION_SCHEMA_VERSION_V1 => CANONICAL_PAYLOAD_MAGIC_V1,
            VERIFIER_ATTESTATION_SCHEMA_VERSION => CANONICAL_PAYLOAD_MAGIC_V2,
            observed => {
                return Err(VerifierAttestationRefusal::UnsupportedSchemaVersion { observed });
            }
        };
        if self.expires_at_epoch <= self.issued_at_epoch {
            return Err(VerifierAttestationRefusal::InvalidExpiryWindow {
                issued_at_epoch: self.issued_at_epoch,
                expires_at_epoch: self.expires_at_epoch,
            });
        }
        if self.check_receipt_digests.len() > MAX_ATTESTATION_CHECK_RECEIPTS {
            return Err(VerifierAttestationRefusal::TooManyCheckReceipts {
                observed: self.check_receipt_digests.len(),
                maximum: MAX_ATTESTATION_CHECK_RECEIPTS,
            });
        }
        let expected_key_id = derive_verifier_key_id(&self.verifier_pubkey);
        if self.verifier_key_id != expected_key_id {
            return Err(VerifierAttestationRefusal::VerifierKeyIdMismatch);
        }
        let mut sorted_receipts = self.check_receipt_digests.clone();
        sorted_receipts.sort_unstable();
        sorted_receipts.dedup();

        let mut out =
            Vec::with_capacity(magic.len() + 256 + sorted_receipts.len().saturating_mul(32));
        out.extend_from_slice(magic);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(&self.tenant_id);
        out.extend_from_slice(&self.repository_id);
        let alg_tag: u8 = match self.hash_algorithm {
            GitHashAlgorithm::Sha1 => 1,
            GitHashAlgorithm::Sha256 => 2,
        };
        out.push(alg_tag);
        out.extend_from_slice(&self.ecc_id);
        out.extend_from_slice(&self.base_head_id);
        out.extend_from_slice(&self.proposed_closure_root);
        let receipt_len = u32::try_from(sorted_receipts.len()).map_err(|_| {
            VerifierAttestationRefusal::TooManyCheckReceipts {
                observed: sorted_receipts.len(),
                maximum: MAX_ATTESTATION_CHECK_RECEIPTS,
            }
        })?;
        out.extend_from_slice(&receipt_len.to_be_bytes());
        for digest in &sorted_receipts {
            out.extend_from_slice(digest);
        }
        out.extend_from_slice(&self.verifier_pubkey);
        out.extend_from_slice(&self.verifier_key_id.to_be_bytes());
        for dim in IndependenceDimension::ALL {
            match self.verifier_party_facts.on(*dim) {
                Some(id) => {
                    out.push(1);
                    out.extend_from_slice(&id.to_be_bytes());
                }
                None => out.push(0),
            }
        }
        out.extend_from_slice(&self.issued_at_epoch.to_be_bytes());
        out.extend_from_slice(&self.expires_at_epoch.to_be_bytes());
        out.push(u8::from(self.upheld));
        Ok(out)
    }
}

/// Complete domain-separated Ed25519-signed external verifier attestation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierAttestationEnvelope {
    pub payload: VerifierAttestationPayload,
    pub signature: [u8; SIGNATURE_BYTES],
}

/// Canonical repository-enrolled verifier key and its administrator-established
/// independence facts (`frankengit-agent-verifier-trust-root-iwv2p`).
///
/// Any `None` dimension in `established_facts` is `"not_established"` and
/// counts as NOT independent — caller-supplied attestation flags never override
/// or widen this record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrolledVerifierTrustRecord {
    pub verifier_key_id: u128,
    pub public_key: [u8; 32],
    pub established_facts: PartyFacts,
}

/// Canonical context that an external verifier attestation MUST match during
/// `OneNode` admission verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierAttestationExpectation {
    pub tenant_id: [u8; 16],
    pub repository_id: [u8; 16],
    pub hash_algorithm: GitHashAlgorithm,
    pub ecc_id: [u8; 32],
    pub base_head_id: [u8; 32],
    pub proposed_closure_root: [u8; 32],
    pub required_check_receipt_digests: Vec<[u8; 32]>,
    /// Required producer Ed25519 verifying key (`None` or all-zero fails closed).
    pub producer_pubkey: Option<[u8; 32]>,
    /// Required sponsor Ed25519 verifying key (`None` or all-zero fails closed).
    pub sponsor_pubkey: Option<[u8; 32]>,
    /// Active, in-scope canonical verifier keys enrolled in repository state.
    /// Empty means NO key is trusted (fail-closed).
    pub enrolled_verifiers: Vec<EnrolledVerifierTrustRecord>,
    pub revoked_verifier_keys: BTreeSet<u128>,
    pub revoked_verifier_pubkeys: BTreeSet<[u8; 32]>,
    pub current_epoch: u64,
}

/// Typed fail-closed refusal for external verifier attestation signing, parsing,
/// and canonical verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifierAttestationRefusal {
    OversizedEnvelope {
        observed: usize,
        maximum: usize,
    },
    MalformedJson(String),
    UnsupportedSchemaVersion {
        observed: u16,
    },
    /// Pre-trust-root schema v1 attestation stays readable for audit but NEVER
    /// satisfies verification gates.
    LegacyAttestationUnverified {
        schema_version: u16,
    },
    InvalidExpiryWindow {
        issued_at_epoch: u64,
        expires_at_epoch: u64,
    },
    TooManyCheckReceipts {
        observed: usize,
        maximum: usize,
    },
    VerifierPubkeyMismatch,
    VerifierKeyIdMismatch,
    SignatureInvalid(String),
    MissingProducerPubkey,
    MissingSponsorPubkey,
    VerifierKeyNotEnrolled {
        verifier_key_id: u128,
    },
    VerifierKeyOutOfScope {
        verifier_key_id: u128,
        reason: String,
    },
    CrossTenantReplay,
    CrossRepositoryReplay,
    CrossHashDomainReplay {
        expected: GitHashAlgorithm,
        observed: GitHashAlgorithm,
    },
    EccIdMismatch,
    BaseHeadMismatch,
    ClosureRootMismatch,
    CheckReceiptMismatch,
    SelfSignedByProducer,
    SignedBySponsor,
    RevokedVerifierKey {
        verifier_key_id: u128,
    },
    NotYetValid {
        current_epoch: u64,
        issued_at_epoch: u64,
    },
    Expired {
        current_epoch: u64,
        expires_at_epoch: u64,
    },
    VerdictNotUpheld,
}

impl fmt::Display for VerifierAttestationRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OversizedEnvelope { observed, maximum } => write!(
                formatter,
                "verifier attestation envelope is {observed} bytes; maximum is {maximum}"
            ),
            Self::MalformedJson(detail) => {
                write!(formatter, "malformed verifier attestation JSON: {detail}")
            }
            Self::UnsupportedSchemaVersion { observed } => write!(
                formatter,
                "unsupported verifier attestation schema version {observed}"
            ),
            Self::LegacyAttestationUnverified { schema_version } => write!(
                formatter,
                "legacy verifier attestation schema v{schema_version} is readable for audit only and counts as unverified"
            ),
            Self::InvalidExpiryWindow {
                issued_at_epoch,
                expires_at_epoch,
            } => write!(
                formatter,
                "verifier attestation expiry {expires_at_epoch} must exceed issued_at {issued_at_epoch}"
            ),
            Self::TooManyCheckReceipts { observed, maximum } => write!(
                formatter,
                "verifier attestation carries {observed} check receipts; maximum is {maximum}"
            ),
            Self::VerifierPubkeyMismatch => formatter.write_str(
                "verifier signing key public bytes do not match payload verifier_pubkey",
            ),
            Self::VerifierKeyIdMismatch => formatter.write_str(
                "verifier_key_id does not match canonical derivation from verifier_pubkey",
            ),
            Self::SignatureInvalid(detail) => {
                write!(
                    formatter,
                    "verifier Ed25519 signature verification failed: {detail}"
                )
            }
            Self::MissingProducerPubkey => formatter.write_str(
                "producer_pubkey is required for verifier attestation verification (non-collusion cannot be checked without it)",
            ),
            Self::MissingSponsorPubkey => formatter.write_str(
                "sponsor_pubkey is required for verifier attestation verification (non-collusion cannot be checked without it)",
            ),
            Self::VerifierKeyNotEnrolled { verifier_key_id } => write!(
                formatter,
                "verifier key {verifier_key_id:032x} is not enrolled in canonical repository state"
            ),
            Self::VerifierKeyOutOfScope {
                verifier_key_id,
                reason,
            } => write!(
                formatter,
                "enrolled verifier key {verifier_key_id:032x} is out of scope: {reason}"
            ),
            Self::CrossTenantReplay => {
                formatter.write_str("verifier attestation tenant_id does not match target tenant")
            }
            Self::CrossRepositoryReplay => formatter
                .write_str("verifier attestation repository_id does not match target repository"),
            Self::CrossHashDomainReplay { expected, observed } => write!(
                formatter,
                "verifier attestation hash_algorithm {} does not match repository {}",
                observed.as_str(),
                expected.as_str()
            ),
            Self::EccIdMismatch => {
                formatter.write_str("verifier attestation ecc_id does not match candidate ECC")
            }
            Self::BaseHeadMismatch => formatter.write_str(
                "verifier attestation base_head_id does not match authenticated authority head",
            ),
            Self::ClosureRootMismatch => formatter.write_str(
                "verifier attestation proposed_closure_root does not match candidate closure",
            ),
            Self::CheckReceiptMismatch => formatter
                .write_str("verifier attestation does not cover required check receipt digests"),
            Self::SelfSignedByProducer => formatter
                .write_str("verifier attestation was self-signed by the producer key (forbidden)"),
            Self::SignedBySponsor => formatter
                .write_str("verifier attestation was signed by the sponsor key (forbidden)"),
            Self::RevokedVerifierKey { verifier_key_id } => write!(
                formatter,
                "verifier key {verifier_key_id:032x} is revoked in canonical authority"
            ),
            Self::NotYetValid {
                current_epoch,
                issued_at_epoch,
            } => write!(
                formatter,
                "verifier attestation is not yet valid at epoch {current_epoch} (issued_at={issued_at_epoch})"
            ),
            Self::Expired {
                current_epoch,
                expires_at_epoch,
            } => write!(
                formatter,
                "verifier attestation expired at epoch {expires_at_epoch} (current={current_epoch})"
            ),
            Self::VerdictNotUpheld => {
                formatter.write_str("verifier attestation recorded verdict upheld=false")
            }
        }
    }
}

impl std::error::Error for VerifierAttestationRefusal {}

impl VerifierAttestationEnvelope {
    /// True when this attestation uses a legacy schema version written prior
    /// to canonical trust-root enforcement. Legacy envelopes stay readable for
    /// inspection and audit, and ALWAYS count as unverified.
    #[must_use]
    pub const fn is_legacy_unverified(&self) -> bool {
        self.payload.schema_version < VERIFIER_ATTESTATION_SCHEMA_VERSION
    }

    /// Signs `payload` under its schema-versioned DSSE domain using `signing_key`.
    pub fn sign(
        mut payload: VerifierAttestationPayload,
        signing_key: &DsseEd25519SigningKey,
    ) -> Result<Self, VerifierAttestationRefusal> {
        let derived_pub = *signing_key.verifying_key().as_bytes();
        if payload.verifier_pubkey != derived_pub {
            return Err(VerifierAttestationRefusal::VerifierPubkeyMismatch);
        }
        payload.verifier_key_id = derive_verifier_key_id(&derived_pub);
        payload.check_receipt_digests.sort_unstable();
        payload.check_receipt_digests.dedup();
        let domain =
            payload
                .domain_str()
                .ok_or(VerifierAttestationRefusal::UnsupportedSchemaVersion {
                    observed: payload.schema_version,
                })?;
        let canonical = payload.canonical_bytes()?;
        let signature = signing_key
            .sign(domain, &canonical)
            .map_err(|err| VerifierAttestationRefusal::SignatureInvalid(err.to_string()))?;
        Ok(Self { payload, signature })
    }

    /// Verifies the cryptographic signature of a legacy v1 attestation strictly
    /// for offline inspection/forensics. Never returns a trusted
    /// [`VerifierAttestation`] and never grants admission credit.
    pub fn verify_legacy_v1_signature_for_audit(&self) -> Result<(), VerifierAttestationRefusal> {
        if self.payload.schema_version != VERIFIER_ATTESTATION_SCHEMA_VERSION_V1 {
            return Err(VerifierAttestationRefusal::UnsupportedSchemaVersion {
                observed: self.payload.schema_version,
            });
        }
        let canonical = self.payload.canonical_bytes()?;
        let vk = VerifyingKey::from_bytes(self.payload.verifier_pubkey);
        verify_dsse_ed25519(
            &vk,
            VERIFIER_ATTESTATION_DOMAIN,
            &canonical,
            &self.signature,
        )
        .map_err(|err| VerifierAttestationRefusal::SignatureInvalid(err.to_string()))
    }

    /// Verifies the Ed25519 signature, domain separation, canonical key
    /// enrollment, required producer/sponsor non-collusion, expiry, revocation,
    /// and exact target/closure/check bindings, returning a verified
    /// [`VerifierAttestation`] whose 7-dimension independence facts come
    /// EXCLUSIVELY from the canonical enrollment record (`established_facts`),
    /// never from caller-supplied attestation flags.
    pub fn verify(
        &self,
        expected: &VerifierAttestationExpectation,
    ) -> Result<VerifierAttestation, VerifierAttestationRefusal> {
        if self.payload.schema_version == VERIFIER_ATTESTATION_SCHEMA_VERSION_V1 {
            return Err(VerifierAttestationRefusal::LegacyAttestationUnverified {
                schema_version: VERIFIER_ATTESTATION_SCHEMA_VERSION_V1,
            });
        }
        if self.payload.schema_version != VERIFIER_ATTESTATION_SCHEMA_VERSION {
            return Err(VerifierAttestationRefusal::UnsupportedSchemaVersion {
                observed: self.payload.schema_version,
            });
        }
        let canonical = self.payload.canonical_bytes()?;
        let vk = VerifyingKey::from_bytes(self.payload.verifier_pubkey);
        verify_dsse_ed25519(
            &vk,
            VERIFIER_ATTESTATION_DOMAIN_V2,
            &canonical,
            &self.signature,
        )
        .map_err(|err| VerifierAttestationRefusal::SignatureInvalid(err.to_string()))?;

        let Some(producer_pk) = expected.producer_pubkey.filter(|k| *k != [0_u8; 32]) else {
            return Err(VerifierAttestationRefusal::MissingProducerPubkey);
        };
        let Some(sponsor_pk) = expected.sponsor_pubkey.filter(|k| *k != [0_u8; 32]) else {
            return Err(VerifierAttestationRefusal::MissingSponsorPubkey);
        };

        if producer_pk == self.payload.verifier_pubkey {
            return Err(VerifierAttestationRefusal::SelfSignedByProducer);
        }
        if sponsor_pk == self.payload.verifier_pubkey {
            return Err(VerifierAttestationRefusal::SignedBySponsor);
        }
        if expected
            .revoked_verifier_keys
            .contains(&self.payload.verifier_key_id)
            || expected
                .revoked_verifier_pubkeys
                .contains(&self.payload.verifier_pubkey)
        {
            return Err(VerifierAttestationRefusal::RevokedVerifierKey {
                verifier_key_id: self.payload.verifier_key_id,
            });
        }
        let enrolled = expected
            .enrolled_verifiers
            .iter()
            .find(|rec| {
                rec.public_key == self.payload.verifier_pubkey
                    && rec.verifier_key_id == self.payload.verifier_key_id
            })
            .ok_or(VerifierAttestationRefusal::VerifierKeyNotEnrolled {
                verifier_key_id: self.payload.verifier_key_id,
            })?;
        if self.payload.tenant_id != expected.tenant_id {
            return Err(VerifierAttestationRefusal::CrossTenantReplay);
        }
        if self.payload.repository_id != expected.repository_id {
            return Err(VerifierAttestationRefusal::CrossRepositoryReplay);
        }
        if self.payload.hash_algorithm != expected.hash_algorithm {
            return Err(VerifierAttestationRefusal::CrossHashDomainReplay {
                expected: expected.hash_algorithm,
                observed: self.payload.hash_algorithm,
            });
        }
        if self.payload.ecc_id != expected.ecc_id {
            return Err(VerifierAttestationRefusal::EccIdMismatch);
        }
        if self.payload.base_head_id != expected.base_head_id {
            return Err(VerifierAttestationRefusal::BaseHeadMismatch);
        }
        if self.payload.proposed_closure_root != expected.proposed_closure_root {
            return Err(VerifierAttestationRefusal::ClosureRootMismatch);
        }
        for required_digest in &expected.required_check_receipt_digests {
            if !self.payload.check_receipt_digests.contains(required_digest) {
                return Err(VerifierAttestationRefusal::CheckReceiptMismatch);
            }
        }
        if expected.current_epoch < self.payload.issued_at_epoch {
            return Err(VerifierAttestationRefusal::NotYetValid {
                current_epoch: expected.current_epoch,
                issued_at_epoch: self.payload.issued_at_epoch,
            });
        }
        if expected.current_epoch >= self.payload.expires_at_epoch {
            return Err(VerifierAttestationRefusal::Expired {
                current_epoch: expected.current_epoch,
                expires_at_epoch: self.payload.expires_at_epoch,
            });
        }
        if !self.payload.upheld {
            return Err(VerifierAttestationRefusal::VerdictNotUpheld);
        }

        // Independence facts come EXCLUSIVELY from canonical enrollment; any
        // caller-supplied verifier_party_facts inside the envelope are ignored
        // so callers cannot fabricate independence.
        Ok(VerifierAttestation {
            verifier: self.payload.verifier_key_id,
            facts: enrolled.established_facts,
            upheld: true,
        })
    }

    /// Computes a deterministic SHA-256 commitment over the signed canonical
    /// payload bytes and 64-byte Ed25519 signature.
    pub fn attestation_sha256(&self) -> Result<[u8; 32], VerifierAttestationRefusal> {
        let mut bytes = self.payload.canonical_bytes()?;
        bytes.extend_from_slice(&self.signature);
        Ok(sha256_digest(&bytes))
    }

    /// Serializes this envelope to deterministic canonical JSON.
    pub fn to_json(&self) -> Result<String, VerifierAttestationRefusal> {
        let _ = self.payload.canonical_bytes()?;
        let check_values: Vec<Value> = self
            .payload
            .check_receipt_digests
            .iter()
            .map(|d| text(encode_hex(d)))
            .collect();
        let facts = &self.payload.verifier_party_facts;
        let facts_val = object([
            ("workspace", opt_u128_value(facts.workspace)),
            ("credentials", opt_u128_value(facts.credentials)),
            ("model_harness", opt_u128_value(facts.model_harness)),
            ("context", opt_u128_value(facts.context)),
            ("oracle", opt_u128_value(facts.oracle)),
            ("sponsor", opt_u128_value(facts.sponsor)),
            ("human", opt_u128_value(facts.human)),
        ]);
        let domain = self.payload.domain_str().ok_or(
            VerifierAttestationRefusal::UnsupportedSchemaVersion {
                observed: self.payload.schema_version,
            },
        )?;
        let doc = object([
            ("domain", text(domain)),
            (
                "schema_version",
                number(u64::from(self.payload.schema_version)),
            ),
            ("tenant_id", text(encode_hex(&self.payload.tenant_id))),
            (
                "repository_id",
                text(encode_hex(&self.payload.repository_id)),
            ),
            ("hash_algorithm", text(self.payload.hash_algorithm.as_str())),
            ("ecc_id", text(encode_hex(&self.payload.ecc_id))),
            ("base_head_id", text(encode_hex(&self.payload.base_head_id))),
            (
                "proposed_closure_root",
                text(encode_hex(&self.payload.proposed_closure_root)),
            ),
            ("check_receipt_digests", Value::Array(check_values)),
            (
                "verifier_pubkey",
                text(encode_hex(&self.payload.verifier_pubkey)),
            ),
            (
                "verifier_key_id",
                text(format!("{:032x}", self.payload.verifier_key_id)),
            ),
            ("verifier_party_facts", facts_val),
            ("issued_at_epoch", number(self.payload.issued_at_epoch)),
            ("expires_at_epoch", number(self.payload.expires_at_epoch)),
            ("upheld", Value::Bool(self.payload.upheld)),
            ("signature", text(encode_hex(&self.signature))),
        ]);
        let rendered = doc.encode(MAX_VERIFIER_ATTESTATION_BYTES).map_err(|_| {
            VerifierAttestationRefusal::OversizedEnvelope {
                observed: MAX_VERIFIER_ATTESTATION_BYTES + 1,
                maximum: MAX_VERIFIER_ATTESTATION_BYTES,
            }
        })?;
        Ok(rendered)
    }

    /// Parses an untrusted serialized attestation enforcing
    /// [`MAX_VERIFIER_ATTESTATION_BYTES`] BEFORE allocating or parsing JSON.
    pub fn from_json_bounded(raw: &[u8]) -> Result<Self, VerifierAttestationRefusal> {
        if raw.len() > MAX_VERIFIER_ATTESTATION_BYTES {
            return Err(VerifierAttestationRefusal::OversizedEnvelope {
                observed: raw.len(),
                maximum: MAX_VERIFIER_ATTESTATION_BYTES,
            });
        }
        let parsed = json::parse_with(raw, JSON_LIMITS)
            .map_err(|err| VerifierAttestationRefusal::MalformedJson(err.to_string()))?;
        let root = parsed.object().ok_or_else(|| {
            VerifierAttestationRefusal::MalformedJson(
                "top-level value must be a JSON object".into(),
            )
        })?;
        let domain = req_str(root, "domain")?;
        let schema_u64 = req_u64(root, "schema_version")?;
        let schema_version = u16::try_from(schema_u64).map_err(|_| {
            VerifierAttestationRefusal::UnsupportedSchemaVersion { observed: u16::MAX }
        })?;
        match (domain, schema_version) {
            (VERIFIER_ATTESTATION_DOMAIN, VERIFIER_ATTESTATION_SCHEMA_VERSION_V1)
            | (VERIFIER_ATTESTATION_DOMAIN_V2, VERIFIER_ATTESTATION_SCHEMA_VERSION) => {}
            (_, VERIFIER_ATTESTATION_SCHEMA_VERSION_V1 | VERIFIER_ATTESTATION_SCHEMA_VERSION) => {
                return Err(VerifierAttestationRefusal::MalformedJson(format!(
                    "domain {domain:?} does not match schema_version {schema_version}"
                )));
            }
            _ => {
                return Err(VerifierAttestationRefusal::UnsupportedSchemaVersion {
                    observed: schema_version,
                });
            }
        }
        let tenant_id = parse_hex_16(req_str(root, "tenant_id")?, "tenant_id")?;
        let repository_id = parse_hex_16(req_str(root, "repository_id")?, "repository_id")?;
        let hash_algorithm = match req_str(root, "hash_algorithm")? {
            "sha1" => GitHashAlgorithm::Sha1,
            "sha256" => GitHashAlgorithm::Sha256,
            other => {
                return Err(VerifierAttestationRefusal::MalformedJson(format!(
                    "unknown hash_algorithm {other:?}"
                )));
            }
        };
        let ecc_id = parse_hex_32(req_str(root, "ecc_id")?, "ecc_id")?;
        let base_head_id = parse_hex_32(req_str(root, "base_head_id")?, "base_head_id")?;
        let proposed_closure_root = parse_hex_32(
            req_str(root, "proposed_closure_root")?,
            "proposed_closure_root",
        )?;

        let Some(Value::Array(receipt_items)) = root.get("check_receipt_digests") else {
            return Err(VerifierAttestationRefusal::MalformedJson(
                "missing array field 'check_receipt_digests'".into(),
            ));
        };
        if receipt_items.len() > MAX_ATTESTATION_CHECK_RECEIPTS {
            return Err(VerifierAttestationRefusal::TooManyCheckReceipts {
                observed: receipt_items.len(),
                maximum: MAX_ATTESTATION_CHECK_RECEIPTS,
            });
        }
        let mut check_receipt_digests = Vec::with_capacity(receipt_items.len());
        for item in receipt_items {
            let s = item.text().ok_or_else(|| {
                VerifierAttestationRefusal::MalformedJson(
                    "check_receipt_digests items must be hex strings".into(),
                )
            })?;
            check_receipt_digests.push(parse_hex_32(s, "check_receipt_digests")?);
        }

        let verifier_pubkey = parse_hex_32(req_str(root, "verifier_pubkey")?, "verifier_pubkey")?;
        let key_id_bytes = parse_hex_16(req_str(root, "verifier_key_id")?, "verifier_key_id")?;
        let verifier_key_id = u128::from_be_bytes(key_id_bytes);

        let facts_obj = root
            .get("verifier_party_facts")
            .and_then(Value::object)
            .ok_or_else(|| {
                VerifierAttestationRefusal::MalformedJson(
                    "missing object field 'verifier_party_facts'".into(),
                )
            })?;
        let verifier_party_facts = PartyFacts {
            workspace: opt_hex_u128(facts_obj, "workspace")?,
            credentials: opt_hex_u128(facts_obj, "credentials")?,
            model_harness: opt_hex_u128(facts_obj, "model_harness")?,
            context: opt_hex_u128(facts_obj, "context")?,
            oracle: opt_hex_u128(facts_obj, "oracle")?,
            sponsor: opt_hex_u128(facts_obj, "sponsor")?,
            human: opt_hex_u128(facts_obj, "human")?,
        };

        let issued_at_epoch = req_u64(root, "issued_at_epoch")?;
        let expires_at_epoch = req_u64(root, "expires_at_epoch")?;
        let Some(Value::Bool(upheld)) = root.get("upheld") else {
            return Err(VerifierAttestationRefusal::MalformedJson(
                "missing boolean field 'upheld'".into(),
            ));
        };
        let signature = parse_hex_64(req_str(root, "signature")?, "signature")?;

        let payload = VerifierAttestationPayload {
            schema_version,
            tenant_id,
            repository_id,
            hash_algorithm,
            ecc_id,
            base_head_id,
            proposed_closure_root,
            check_receipt_digests,
            verifier_pubkey,
            verifier_key_id,
            verifier_party_facts,
            issued_at_epoch,
            expires_at_epoch,
            upheld: *upheld,
        };
        let _ = payload.canonical_bytes()?;
        Ok(Self { payload, signature })
    }
}

fn opt_u128_value(val: Option<u128>) -> Value {
    match val {
        Some(v) => text(format!("{v:032x}")),
        None => Value::Null,
    }
}

fn req_str<'a>(obj: &'a json::Object, key: &str) -> Result<&'a str, VerifierAttestationRefusal> {
    obj.get(key)
        .and_then(Value::text)
        .ok_or_else(|| VerifierAttestationRefusal::MalformedJson(format!("missing string '{key}'")))
}

fn req_u64(obj: &json::Object, key: &str) -> Result<u64, VerifierAttestationRefusal> {
    obj.get(key).and_then(Value::unsigned).ok_or_else(|| {
        VerifierAttestationRefusal::MalformedJson(format!("missing integer '{key}'"))
    })
}

fn opt_hex_u128(obj: &json::Object, key: &str) -> Result<Option<u128>, VerifierAttestationRefusal> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => Ok(Some(u128::from_be_bytes(parse_hex_16(raw, key)?))),
        Some(_) => Err(VerifierAttestationRefusal::MalformedJson(format!(
            "party fact '{key}' must be 32-hex string or null"
        ))),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

fn decode_hex_exact(
    raw: &str,
    expected_bytes: usize,
    field: &str,
) -> Result<Vec<u8>, VerifierAttestationRefusal> {
    if raw.len() != expected_bytes * 2 {
        return Err(VerifierAttestationRefusal::MalformedJson(format!(
            "field '{field}' must be {} hex chars (got {})",
            expected_bytes * 2,
            raw.len()
        )));
    }
    let mut out = Vec::with_capacity(expected_bytes);
    for pair in raw.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or_else(|| {
            VerifierAttestationRefusal::MalformedJson(format!("invalid hex in '{field}'"))
        })?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| {
            VerifierAttestationRefusal::MalformedJson(format!("invalid hex in '{field}'"))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn parse_hex_16(raw: &str, field: &str) -> Result<[u8; 16], VerifierAttestationRefusal> {
    let v = decode_hex_exact(raw, 16, field)?;
    <[u8; 16]>::try_from(v.as_slice()).map_err(|_| {
        VerifierAttestationRefusal::MalformedJson(format!("invalid 16-byte '{field}'"))
    })
}

fn parse_hex_32(raw: &str, field: &str) -> Result<[u8; 32], VerifierAttestationRefusal> {
    let v = decode_hex_exact(raw, 32, field)?;
    <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
        VerifierAttestationRefusal::MalformedJson(format!("invalid 32-byte '{field}'"))
    })
}

fn parse_hex_64(raw: &str, field: &str) -> Result<[u8; 64], VerifierAttestationRefusal> {
    let v = decode_hex_exact(raw, 64, field)?;
    <[u8; 64]>::try_from(v.as_slice()).map_err(|_| {
        VerifierAttestationRefusal::MalformedJson(format!("invalid 64-byte '{field}'"))
    })
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecc::{
        EccPolicy, EvidenceCarryingChange, EvidenceClass, EvidenceRecordRef,
        RequirementDisposition, classify_independence,
    };

    fn party(base: u128) -> PartyFacts {
        PartyFacts {
            workspace: Some(base),
            credentials: Some(base + 1),
            model_harness: Some(base + 2),
            context: Some(base + 3),
            oracle: Some(base + 4),
            sponsor: Some(base + 5),
            human: Some(base + 6),
        }
    }

    fn sample_fixture(
        alg: GitHashAlgorithm,
    ) -> (
        DsseEd25519SigningKey,
        DsseEd25519SigningKey,
        DsseEd25519SigningKey,
        VerifierAttestationPayload,
        VerifierAttestationExpectation,
    ) {
        let producer_key = DsseEd25519SigningKey::from_seed([0x11; 32]);
        let sponsor_key = DsseEd25519SigningKey::from_seed([0x22; 32]);
        let verifier_key = DsseEd25519SigningKey::from_seed([0x33; 32]);
        let verif_pub = *verifier_key.verifying_key().as_bytes();
        let payload = VerifierAttestationPayload {
            schema_version: VERIFIER_ATTESTATION_SCHEMA_VERSION,
            tenant_id: [0xaa; 16],
            repository_id: [0xbb; 16],
            hash_algorithm: alg,
            ecc_id: [0xcc; 32],
            base_head_id: [0xdd; 32],
            proposed_closure_root: [0xee; 32],
            check_receipt_digests: vec![[0x77; 32]],
            verifier_pubkey: verif_pub,
            verifier_key_id: derive_verifier_key_id(&verif_pub),
            verifier_party_facts: party(2_000),
            issued_at_epoch: 10,
            expires_at_epoch: 100,
            upheld: true,
        };
        let expectation = VerifierAttestationExpectation {
            tenant_id: [0xaa; 16],
            repository_id: [0xbb; 16],
            hash_algorithm: alg,
            ecc_id: [0xcc; 32],
            base_head_id: [0xdd; 32],
            proposed_closure_root: [0xee; 32],
            required_check_receipt_digests: vec![[0x77; 32]],
            producer_pubkey: Some(*producer_key.verifying_key().as_bytes()),
            sponsor_pubkey: Some(*sponsor_key.verifying_key().as_bytes()),
            enrolled_verifiers: vec![EnrolledVerifierTrustRecord {
                verifier_key_id: derive_verifier_key_id(&verif_pub),
                public_key: verif_pub,
                established_facts: party(2_000),
            }],
            revoked_verifier_keys: BTreeSet::new(),
            revoked_verifier_pubkeys: BTreeSet::new(),
            current_epoch: 50,
        };
        (
            producer_key,
            sponsor_key,
            verifier_key,
            payload,
            expectation,
        )
    }

    #[test]
    fn permitted_twin_signs_roundtrips_json_and_verifies_in_sha1_and_sha256() {
        for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let (_prod, _spon, verif_key, payload, expectation) = sample_fixture(alg);
            let env = VerifierAttestationEnvelope::sign(payload, &verif_key).expect("sign");
            let json_str = env.to_json().expect("json");
            let decoded = VerifierAttestationEnvelope::from_json_bounded(json_str.as_bytes())
                .expect("decode");
            assert_eq!(decoded, env);

            let att = decoded.verify(&expectation).expect("verify permitted twin");
            let class = classify_independence(&party(1_000), &att);
            assert!(class.is_fully_independent());

            let change = EvidenceCarryingChange {
                intent_run: 42,
                producer: party(1_000),
                evidence: vec![EvidenceRecordRef {
                    class: EvidenceClass::Executed,
                    artifact: 7,
                    refresh_side: None,
                }],
                requirement_dispositions: vec![Some(RequirementDisposition::SatisfiedWithEvidence)],
                non_claims: vec![],
                verifiers: vec![att],
                refreshed_authority: None,
            };
            let policy = EccPolicy {
                required_classes: vec![EvidenceClass::Executed],
                required_independence: IndependenceDimension::ALL.to_vec(),
                requires_verifier: true,
                ..EccPolicy::default()
            };
            assert!(change.evaluate(&policy).is_ok());
        }
    }

    #[test]
    fn refuses_all_adversarial_replays_tampering_expiry_revocation_and_collusion() {
        let (prod_key, spon_key, verif_key, payload, expectation) =
            sample_fixture(GitHashAlgorithm::Sha256);

        // 1. Pre-allocation 64 KiB ceiling enforced BEFORE parse.
        let oversized = vec![b' '; MAX_VERIFIER_ATTESTATION_BYTES + 1];
        assert!(matches!(
            VerifierAttestationEnvelope::from_json_bounded(&oversized),
            Err(VerifierAttestationRefusal::OversizedEnvelope { .. })
        ));

        // 2. Self-signed by producer key.
        let mut prod_payload = payload.clone();
        prod_payload.verifier_pubkey = *prod_key.verifying_key().as_bytes();
        prod_payload.verifier_key_id = derive_verifier_key_id(&prod_payload.verifier_pubkey);
        let prod_env = VerifierAttestationEnvelope::sign(prod_payload, &prod_key).expect("sign");
        assert_eq!(
            prod_env.verify(&expectation),
            Err(VerifierAttestationRefusal::SelfSignedByProducer)
        );

        // 3. Signed by sponsor key.
        let mut spon_payload = payload.clone();
        spon_payload.verifier_pubkey = *spon_key.verifying_key().as_bytes();
        spon_payload.verifier_key_id = derive_verifier_key_id(&spon_payload.verifier_pubkey);
        let spon_env = VerifierAttestationEnvelope::sign(spon_payload, &spon_key).expect("sign");
        assert_eq!(
            spon_env.verify(&expectation),
            Err(VerifierAttestationRefusal::SignedBySponsor)
        );

        // Valid baseline envelope for replay/mutation controls.
        let valid_env =
            VerifierAttestationEnvelope::sign(payload.clone(), &verif_key).expect("sign");
        assert!(valid_env.verify(&expectation).is_ok());

        // 4. Tampered ecc_id invalidates signature.
        let mut tampered_ecc = valid_env.clone();
        tampered_ecc.payload.ecc_id[0] ^= 0xff;
        assert!(matches!(
            tampered_ecc.verify(&expectation),
            Err(VerifierAttestationRefusal::SignatureInvalid(_))
        ));

        // 5. Re-signed wrong ecc_id refused by expectation check.
        let mut wrong_ecc_payload = payload.clone();
        wrong_ecc_payload.ecc_id[0] ^= 0x01;
        let wrong_ecc_env =
            VerifierAttestationEnvelope::sign(wrong_ecc_payload, &verif_key).expect("sign");
        assert_eq!(
            wrong_ecc_env.verify(&expectation),
            Err(VerifierAttestationRefusal::EccIdMismatch)
        );

        // 6. Wrong closure root refused.
        let mut wrong_closure = payload.clone();
        wrong_closure.proposed_closure_root[0] ^= 0x01;
        let wrong_closure_env =
            VerifierAttestationEnvelope::sign(wrong_closure, &verif_key).expect("sign");
        assert_eq!(
            wrong_closure_env.verify(&expectation),
            Err(VerifierAttestationRefusal::ClosureRootMismatch)
        );

        // 7. Wrong base head refused.
        let mut wrong_head = payload.clone();
        wrong_head.base_head_id[0] ^= 0x01;
        let wrong_head_env =
            VerifierAttestationEnvelope::sign(wrong_head, &verif_key).expect("sign");
        assert_eq!(
            wrong_head_env.verify(&expectation),
            Err(VerifierAttestationRefusal::BaseHeadMismatch)
        );

        // 8. Missing required check receipt digest refused.
        let mut wrong_receipt = payload.clone();
        wrong_receipt.check_receipt_digests = vec![[0x88; 32]];
        let wrong_receipt_env =
            VerifierAttestationEnvelope::sign(wrong_receipt, &verif_key).expect("sign");
        assert_eq!(
            wrong_receipt_env.verify(&expectation),
            Err(VerifierAttestationRefusal::CheckReceiptMismatch)
        );

        // 9. Cross-tenant replay refused.
        let mut exp_tenant = expectation.clone();
        exp_tenant.tenant_id[0] ^= 0x01;
        assert_eq!(
            valid_env.verify(&exp_tenant),
            Err(VerifierAttestationRefusal::CrossTenantReplay)
        );

        // 10. Cross-repository replay refused.
        let mut exp_repo = expectation.clone();
        exp_repo.repository_id[0] ^= 0x01;
        assert_eq!(
            valid_env.verify(&exp_repo),
            Err(VerifierAttestationRefusal::CrossRepositoryReplay)
        );

        // 11. Cross-hash-domain (SHA-256 attestation replayed on SHA-1 repo) refused.
        let mut exp_sha1 = expectation.clone();
        exp_sha1.hash_algorithm = GitHashAlgorithm::Sha1;
        assert_eq!(
            valid_env.verify(&exp_sha1),
            Err(VerifierAttestationRefusal::CrossHashDomainReplay {
                expected: GitHashAlgorithm::Sha1,
                observed: GitHashAlgorithm::Sha256,
            })
        );

        // 12. Expired refused.
        let mut exp_expired = expectation.clone();
        exp_expired.current_epoch = 100;
        assert_eq!(
            valid_env.verify(&exp_expired),
            Err(VerifierAttestationRefusal::Expired {
                current_epoch: 100,
                expires_at_epoch: 100,
            })
        );

        // 13. Not yet valid refused.
        let mut exp_early = expectation.clone();
        exp_early.current_epoch = 9;
        assert_eq!(
            valid_env.verify(&exp_early),
            Err(VerifierAttestationRefusal::NotYetValid {
                current_epoch: 9,
                issued_at_epoch: 10,
            })
        );

        // 14. Revoked verifier key refused.
        let mut exp_revoked = expectation.clone();
        exp_revoked
            .revoked_verifier_keys
            .insert(valid_env.payload.verifier_key_id);
        assert_eq!(
            valid_env.verify(&exp_revoked),
            Err(VerifierAttestationRefusal::RevokedVerifierKey {
                verifier_key_id: valid_env.payload.verifier_key_id,
            })
        );

        // 15. Verdict upheld=false refused.
        let mut not_upheld = payload.clone();
        not_upheld.upheld = false;
        let not_upheld_env =
            VerifierAttestationEnvelope::sign(not_upheld, &verif_key).expect("sign");
        assert_eq!(
            not_upheld_env.verify(&expectation),
            Err(VerifierAttestationRefusal::VerdictNotUpheld)
        );

        // 16. Unenrolled verifier key refused.
        let mut exp_unenrolled = expectation.clone();
        exp_unenrolled.enrolled_verifiers.clear();
        assert_eq!(
            valid_env.verify(&exp_unenrolled),
            Err(VerifierAttestationRefusal::VerifierKeyNotEnrolled {
                verifier_key_id: valid_env.payload.verifier_key_id,
            })
        );

        // 17. Missing producer or sponsor pubkey fails closed.
        let mut exp_no_prod = expectation.clone();
        exp_no_prod.producer_pubkey = None;
        assert_eq!(
            valid_env.verify(&exp_no_prod),
            Err(VerifierAttestationRefusal::MissingProducerPubkey)
        );
        let mut exp_no_sponsor = expectation.clone();
        exp_no_sponsor.sponsor_pubkey = None;
        assert_eq!(
            valid_env.verify(&exp_no_sponsor),
            Err(VerifierAttestationRefusal::MissingSponsorPubkey)
        );

        // 18. Caller-supplied verifier_party_facts NEVER widen enrolled facts.
        let mut exp_unestablished = expectation.clone();
        exp_unestablished.enrolled_verifiers[0].established_facts = PartyFacts::all_unreported();
        let verified_unestablished = valid_env
            .verify(&exp_unestablished)
            .expect("signature + enrollment valid");
        let class = classify_independence(&party(1_000), &verified_unestablished);
        assert_eq!(class.unreported, IndependenceDimension::ALL);
        assert!(!class.is_fully_independent());

        // 19. Legacy v1 attestation stays readable and inspectable, ALWAYS counts as unverified.
        let mut v1_payload = payload;
        v1_payload.schema_version = VERIFIER_ATTESTATION_SCHEMA_VERSION_V1;
        let v1_env = VerifierAttestationEnvelope::sign(v1_payload, &verif_key).expect("sign v1");
        let v1_json = v1_env.to_json().expect("v1 json");
        let v1_decoded = VerifierAttestationEnvelope::from_json_bounded(v1_json.as_bytes())
            .expect("v1 readable");
        assert!(v1_decoded.is_legacy_unverified());
        assert!(v1_decoded.verify_legacy_v1_signature_for_audit().is_ok());
        assert_eq!(
            v1_decoded.verify(&expectation),
            Err(VerifierAttestationRefusal::LegacyAttestationUnverified { schema_version: 1 })
        );
    }
}
