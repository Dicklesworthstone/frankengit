#![forbid(unsafe_code)]

//! Authenticated Sparse/Ordered Merkle Capability-Revocation Transparency Map
//! (`frankengit-8259`, `alien_cs_graveyard §11.16`).
//!
//! Built strictly on FrankenGit's single canonical Merkle core
//! (`crate::merkle`, `IdentityDomain::{MerkleLeaf, MerkleNode}`, ADR-0003
//! SHA-256 — zero second hash domain, zero external dependencies).
//!
//! # Security properties
//!
//! - **Exact cardinality & anti-rollback epoch binding:** The root envelope
//!   commits `(discriminator = 2, revocation_root_epoch: u64, leaf_count: u64,
//!   merkle_apex: [u8; 32])`. An odd-promotion subtree can never spoof a
//!   smaller tree, and a stale pre-revocation proof fails closed whenever
//!   `root.revocation_root_epoch < min_required_epoch`.
//! - **Compact `O(log N)` inclusion and non-inclusion proofs:** Sorted
//!   128-bit revocable IDs (`[u8; 16]`, directly compatible with
//!   `CapabilityId`, `CapabilityRevocationGenerationBody`, per-hop
//!   `hop_capability_id_16`, and `derive_verifier_key_id`) support both
//!   membership proofs (proving revocation) and ordered-neighbour absence
//!   proofs (`EmptySet`, `BeforeFirst`, `Between`, `AfterLast`) with overflow-
//!   safe `checked_add` verification on all untrusted decoded indices.
//! - **Hierarchical delegation-chain cascade verification:**
//!   [`DelegationChainRevocationProof`] proves non-revocation of every ID in
//!   `[root_token_id, hop_1, ..., hop_k, verifier_key_ids...]` against one
//!   authenticated [`RevocationRootCommitment`]. Revoking ANY ancestor
//!   (sponsor, intermediate orchestrator, or third-party verifier) immediately
//!   invalidates every descendant token without enumerating leaves.

use core::cmp::Ordering;
use core::fmt;
use std::collections::BTreeSet;

use crate::body_identity::internal_digest_over_parts;
use crate::merkle::{
    MerkleProof, MerkleRefusal, empty_merkle_root, merkle_leaf, merkle_proof, merkle_root,
    merkle_root_from_proof,
};
use crate::registry::IdentityDomain;
use fgit_types::hash::{Digest, DigestBytes};
use fgit_types::label::{SchemaFamily, SchemaId};

/// Maximum revoked capability entries admitted in one canonical revocation tree.
pub const MAX_REVOCATION_TREE_LEAVES: usize = 65_536;
/// Maximum Merkle proof sibling depth (`ceil(log2(65_536)) = 16`, headroom `32`).
pub const MAX_REVOCATION_PROOF_DEPTH: usize = 32;
/// Maximum capability/verifier IDs checked in one hierarchical cascade proof.
pub const MAX_REVOCATION_PROOF_BATCH: usize = 64;
/// Maximum canonical encoded bytes for a single delegation-chain revocation proof.
pub const MAX_ENCODED_REVOCATION_PROOF_BYTES: usize = 128 * 1024;
/// Binary magic for [`DelegationChainRevocationProof`].
pub const REVOCATION_PROOF_MAGIC: &[u8; 8] = b"FGREVP01";
/// Binary magic for [`RevocationRootCommitment`].
pub const REVOCATION_ROOT_MAGIC: &[u8; 8] = b"FGREVR01";
/// Current codec version for revocation roots and proofs.
pub const REVOCATION_CODEC_VERSION: u16 = 1;

/// Domain-separated schema ID for the capability revocation Merkle tree.
#[must_use]
pub const fn capability_revocation_schema() -> SchemaId {
    SchemaId::new(
        SchemaFamily::from_static("capability-revocation-merkle"),
        1,
        0,
    )
}

/// Canonical 128-bit revocable identity stored in the revocation tree.
///
/// Directly matches `CapabilityId::value().to_be_bytes()`,
/// `CapabilityRevocationGenerationBody::revoked_capability_ids()`,
/// per-hop `hop_capability_id_16`, and `derive_verifier_key_id`.
pub type RevocationId = [u8; 16];

/// Typed refusal from capability-revocation tree construction, proving,
/// verification, or decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationTreeRefusal {
    /// Revocation set exceeds [`MAX_REVOCATION_TREE_LEAVES`].
    TooManyLeaves { observed: usize, limit: usize },
    /// Batch proof request is empty or exceeds [`MAX_REVOCATION_PROOF_BATCH`].
    InvalidBatchSize { observed: usize, limit: usize },
    /// Queried ID is already present (revoked), so no non-membership proof exists.
    IdIsRevoked(RevocationId),
    /// Queried ID is absent (not revoked), so no membership proof exists.
    IdNotRevoked(RevocationId),
    /// Proof was built for a revocation epoch strictly older than the required floor.
    StaleRevocationEpoch {
        observed_epoch: u64,
        min_required_epoch: u64,
    },
    /// Proof root commitment disagrees with the caller's trusted authority root.
    RootCommitmentMismatch,
    /// Proof tenant/repository binding disagrees with the caller's expectation.
    ScopeMismatch,
    /// Proof omitted one or more required ancestor/hop/verifier IDs.
    MissingRequiredId(RevocationId),
    /// Proof contains duplicate target IDs.
    DuplicateProofId(RevocationId),
    /// Cryptographic Merkle proof failed verification under the committed root.
    InvalidMerkleProof,
    /// Underlying canonical Merkle primitive refusal.
    Merkle(MerkleRefusal),
    /// Encoded root or proof violated framing, magic, version, or size ceilings.
    MalformedEncoding(&'static str),
}

impl fmt::Display for RevocationTreeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyLeaves { observed, limit } => {
                write!(
                    f,
                    "revocation tree leaf count {observed} exceeds limit {limit}"
                )
            }
            Self::InvalidBatchSize { observed, limit } => {
                write!(
                    f,
                    "revocation proof batch size {observed} outside 1..={limit}"
                )
            }
            Self::IdIsRevoked(id) => write!(f, "capability/verifier id {} is revoked", hex16(id)),
            Self::IdNotRevoked(id) => {
                write!(f, "capability/verifier id {} is not revoked", hex16(id))
            }
            Self::StaleRevocationEpoch {
                observed_epoch,
                min_required_epoch,
            } => write!(
                f,
                "revocation proof epoch {observed_epoch} is older than required floor {min_required_epoch}"
            ),
            Self::RootCommitmentMismatch => {
                f.write_str("revocation proof root does not match trusted authority root")
            }
            Self::ScopeMismatch => {
                f.write_str("revocation root tenant or repository does not match context")
            }
            Self::MissingRequiredId(id) => write!(
                f,
                "delegation-chain revocation proof omitted required id {}",
                hex16(id)
            ),
            Self::DuplicateProofId(id) => {
                write!(
                    f,
                    "delegation-chain revocation proof duplicated id {}",
                    hex16(id)
                )
            }
            Self::InvalidMerkleProof => f.write_str("revocation Merkle proof verification failed"),
            Self::Merkle(err) => write!(f, "revocation Merkle refusal: {err}"),
            Self::MalformedEncoding(msg) => write!(f, "malformed revocation encoding: {msg}"),
        }
    }
}

impl core::error::Error for RevocationTreeRefusal {}

impl From<MerkleRefusal> for RevocationTreeRefusal {
    fn from(err: MerkleRefusal) -> Self {
        Self::Merkle(err)
    }
}

/// Computes the domain-separated Merkle leaf digest for one revoked ID.
#[must_use]
pub fn revocation_leaf(id: &RevocationId) -> DigestBytes {
    merkle_leaf(capability_revocation_schema(), &[&[1], id])
}

/// Binds `(revocation_root_epoch, leaf_count, merkle_apex)` into one
/// authoritative root envelope, eliminating odd-promotion count spoofing and
/// cross-epoch replay.
#[must_use]
pub fn revocation_root_envelope(
    revocation_root_epoch: u64,
    leaf_count: u64,
    apex: &DigestBytes,
) -> DigestBytes {
    internal_digest_over_parts(
        IdentityDomain::MerkleNode,
        capability_revocation_schema(),
        &[
            &[2],
            &revocation_root_epoch.to_be_bytes(),
            &leaf_count.to_be_bytes(),
            apex.as_bytes(),
        ],
    )
}

/// Authenticated root commitment exported from `RepositoryAuthorityHead` for
/// online or zero-secret offline revocation verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationRootCommitment {
    /// Tenant scope bound by the authority head.
    pub tenant_id: [u8; 16],
    /// Repository scope bound by the authority head.
    pub repository_id: [u8; 16],
    /// Canonical `policy_epoch` of the `CapabilityRevocationGenerationBody`.
    pub revocation_root_epoch: u64,
    /// Exact count of unique revoked IDs committed by `merkle_root`.
    pub leaf_count: u64,
    /// Canonical `capability_revocation_root` digest from repository config
    /// (zeroed only in synthetic offline-unit fixtures without a head config).
    pub authority_generation_root: [u8; 32],
    /// Domain-separated Merkle root envelope over the sorted revoked IDs.
    pub merkle_root: Digest,
}

/// Exact encoded length in bytes of [`RevocationRootCommitment`].
pub const REVOCATION_ROOT_ENCODED_LEN: usize = 124;

impl RevocationRootCommitment {
    /// Canonical fixed-width binary encoding (`124` bytes).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REVOCATION_ROOT_ENCODED_LEN);
        out.extend_from_slice(REVOCATION_ROOT_MAGIC);
        out.extend_from_slice(&REVOCATION_CODEC_VERSION.to_be_bytes());
        out.extend_from_slice(&self.tenant_id);
        out.extend_from_slice(&self.repository_id);
        out.extend_from_slice(&self.revocation_root_epoch.to_be_bytes());
        out.extend_from_slice(&self.leaf_count.to_be_bytes());
        out.extend_from_slice(&self.authority_generation_root);
        out.extend_from_slice(&self.merkle_root.algorithm().code_point().to_be_bytes());
        out.extend_from_slice(self.merkle_root.bytes().as_bytes());
        debug_assert_eq!(out.len(), REVOCATION_ROOT_ENCODED_LEN);
        out
    }

    /// Decodes a canonical binary [`RevocationRootCommitment`] fail-closed.
    pub fn decode(bytes: &[u8]) -> Result<Self, RevocationTreeRefusal> {
        if bytes.len() != REVOCATION_ROOT_ENCODED_LEN {
            return Err(RevocationTreeRefusal::MalformedEncoding(
                "invalid revocation root commitment length",
            ));
        }
        if &bytes[0..8] != REVOCATION_ROOT_MAGIC {
            return Err(RevocationTreeRefusal::MalformedEncoding(
                "invalid revocation root magic",
            ));
        }
        let version = u16::from_be_bytes([bytes[8], bytes[9]]);
        if version != REVOCATION_CODEC_VERSION {
            return Err(RevocationTreeRefusal::MalformedEncoding(
                "unsupported revocation root version",
            ));
        }
        let mut tenant_id = [0_u8; 16];
        tenant_id.copy_from_slice(&bytes[10..26]);
        let mut repository_id = [0_u8; 16];
        repository_id.copy_from_slice(&bytes[26..42]);
        let revocation_root_epoch = u64::from_be_bytes(
            bytes[42..50]
                .try_into()
                .map_err(|_| RevocationTreeRefusal::MalformedEncoding("epoch slice"))?,
        );
        let leaf_count = u64::from_be_bytes(
            bytes[50..58]
                .try_into()
                .map_err(|_| RevocationTreeRefusal::MalformedEncoding("leaf_count slice"))?,
        );
        let mut authority_generation_root = [0_u8; 32];
        authority_generation_root.copy_from_slice(&bytes[58..90]);
        let alg_code = u16::from_be_bytes([bytes[90], bytes[91]]);
        let expected_alg = IdentityDomain::MerkleNode.algorithm().id();
        if alg_code != expected_alg.code_point() {
            return Err(RevocationTreeRefusal::MalformedEncoding(
                "revocation root algorithm must be SHA-256",
            ));
        }
        let digest_bytes = DigestBytes::try_new(&bytes[92..124])
            .map_err(|_| RevocationTreeRefusal::MalformedEncoding("digest slice"))?;
        Ok(Self {
            tenant_id,
            repository_id,
            revocation_root_epoch,
            leaf_count,
            authority_generation_root,
            merkle_root: Digest::new(expected_alg, digest_bytes),
        })
    }
}

/// One existing revoked leaf and its Merkle sibling path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationNeighbour {
    id: RevocationId,
    proof: MerkleProof,
}

impl RevocationNeighbour {
    /// Rebuilds a neighbour from untrusted decoded parts.
    #[must_use]
    pub const fn new(id: RevocationId, proof: MerkleProof) -> Self {
        Self { id, proof }
    }

    /// The revoked ID at this neighbour position.
    #[must_use]
    pub const fn id(&self) -> &RevocationId {
        &self.id
    }

    /// The Merkle membership path for this neighbour.
    #[must_use]
    pub const fn proof(&self) -> &MerkleProof {
        &self.proof
    }
}

/// Compact `O(log N)` proof that one `RevocationId` is **absent** (not revoked)
/// under a [`RevocationRootCommitment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationNonMembershipProof {
    /// The revocation tree contains zero revoked IDs.
    EmptySet,
    /// The queried ID sorts strictly before index `0`.
    BeforeFirst { first: Box<RevocationNeighbour> },
    /// The queried ID sorts strictly between adjacent indices `i` and `i + 1`.
    Between {
        predecessor: Box<RevocationNeighbour>,
        successor: Box<RevocationNeighbour>,
    },
    /// The queried ID sorts strictly after index `leaf_count - 1`.
    AfterLast { last: Box<RevocationNeighbour> },
}

/// Compact `O(log N)` proof that one `RevocationId` **is revoked** under a
/// [`RevocationRootCommitment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationMembershipProof {
    pub id: RevocationId,
    pub proof: MerkleProof,
}

/// Entry pairing one checked capability/verifier ID with its absence proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationCheckEntry {
    pub id: RevocationId,
    pub absence_proof: RevocationNonMembershipProof,
}

/// Compact hierarchical non-revocation proof for a full delegation chain
/// `[root_token_id, hop_1, ..., hop_k, verifier_key_ids...]` anchored to one
/// canonical [`RevocationRootCommitment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationChainRevocationProof {
    pub root: RevocationRootCommitment,
    pub entries: Vec<RevocationCheckEntry>,
}

/// In-memory authenticated Sparse/Ordered Merkle revocation map constructed
/// deterministically from a repository's canonical revoked ID set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationTree {
    root: RevocationRootCommitment,
    ordered_ids: Vec<RevocationId>,
    leaves: Vec<DigestBytes>,
}

impl RevocationTree {
    /// Builds an authenticated revocation tree from an unordered or duplicate
    /// iterator of revoked IDs (deduplicated into strict lexicographical order).
    pub fn build(
        tenant_id: [u8; 16],
        repository_id: [u8; 16],
        revocation_root_epoch: u64,
        authority_generation_root: [u8; 32],
        revoked_ids: impl IntoIterator<Item = RevocationId>,
    ) -> Result<Self, RevocationTreeRefusal> {
        let mut unique = BTreeSet::new();
        for id in revoked_ids {
            unique.insert(id);
            if unique.len() > MAX_REVOCATION_TREE_LEAVES {
                return Err(RevocationTreeRefusal::TooManyLeaves {
                    observed: unique.len(),
                    limit: MAX_REVOCATION_TREE_LEAVES,
                });
            }
        }
        let ordered_ids: Vec<RevocationId> = unique.into_iter().collect();
        let leaves: Vec<DigestBytes> = ordered_ids.iter().map(revocation_leaf).collect();
        let apex = merkle_root(capability_revocation_schema(), &leaves);
        let leaf_count = u64::try_from(ordered_ids.len()).unwrap_or(u64::MAX);
        let envelope = revocation_root_envelope(revocation_root_epoch, leaf_count, &apex);
        let root = RevocationRootCommitment {
            tenant_id,
            repository_id,
            revocation_root_epoch,
            leaf_count,
            authority_generation_root,
            merkle_root: Digest::new(IdentityDomain::MerkleNode.algorithm().id(), envelope),
        };
        Ok(Self {
            root,
            ordered_ids,
            leaves,
        })
    }

    /// Returns the authenticated root commitment.
    #[must_use]
    pub const fn root(&self) -> &RevocationRootCommitment {
        &self.root
    }

    /// Returns true if `id` is revoked in this tree.
    #[must_use]
    pub fn is_revoked(&self, id: &RevocationId) -> bool {
        self.ordered_ids.binary_search(id).is_ok()
    }

    /// Returns the exact count of revoked IDs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.ordered_ids.len()
    }

    /// Returns true if zero IDs are revoked.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ordered_ids.is_empty()
    }

    /// Produces a compact `O(log N)` membership proof that `id` IS revoked.
    pub fn prove_membership(
        &self,
        id: RevocationId,
    ) -> Result<RevocationMembershipProof, RevocationTreeRefusal> {
        let index = self
            .ordered_ids
            .binary_search(&id)
            .map_err(|_| RevocationTreeRefusal::IdNotRevoked(id))?;
        let proof = merkle_proof(capability_revocation_schema(), &self.leaves, index)?;
        Ok(RevocationMembershipProof { id, proof })
    }

    /// Produces a compact `O(log N)` non-membership proof that `id` is NOT revoked.
    pub fn prove_non_membership(
        &self,
        id: RevocationId,
    ) -> Result<RevocationNonMembershipProof, RevocationTreeRefusal> {
        if self.ordered_ids.is_empty() {
            return Ok(RevocationNonMembershipProof::EmptySet);
        }
        let insertion = match self.ordered_ids.binary_search(&id) {
            Ok(_) => return Err(RevocationTreeRefusal::IdIsRevoked(id)),
            Err(pos) => pos,
        };
        let neighbour = |index: usize| -> Result<Box<RevocationNeighbour>, RevocationTreeRefusal> {
            let proof = merkle_proof(capability_revocation_schema(), &self.leaves, index)?;
            Ok(Box::new(RevocationNeighbour::new(
                self.ordered_ids[index],
                proof,
            )))
        };
        if insertion == 0 {
            return Ok(RevocationNonMembershipProof::BeforeFirst {
                first: neighbour(0)?,
            });
        }
        if insertion == self.ordered_ids.len() {
            return Ok(RevocationNonMembershipProof::AfterLast {
                last: neighbour(self.ordered_ids.len() - 1)?,
            });
        }
        Ok(RevocationNonMembershipProof::Between {
            predecessor: neighbour(insertion - 1)?,
            successor: neighbour(insertion)?,
        })
    }

    /// Produces a compact hierarchical non-revocation proof covering every ID
    /// in `ids` (deduplicated in canonical order). Fails closed immediately
    /// with [`RevocationTreeRefusal::IdIsRevoked`] if ANY ancestor, hop, or
    /// verifier key is revoked!
    pub fn prove_chain_non_revocation(
        &self,
        ids: &[RevocationId],
    ) -> Result<DelegationChainRevocationProof, RevocationTreeRefusal> {
        if ids.is_empty() || ids.len() > MAX_REVOCATION_PROOF_BATCH {
            return Err(RevocationTreeRefusal::InvalidBatchSize {
                observed: ids.len(),
                limit: MAX_REVOCATION_PROOF_BATCH,
            });
        }
        let mut unique = BTreeSet::new();
        for &id in ids {
            unique.insert(id);
        }
        let mut entries = Vec::with_capacity(unique.len());
        for id in unique {
            let absence_proof = self.prove_non_membership(id)?;
            entries.push(RevocationCheckEntry { id, absence_proof });
        }
        Ok(DelegationChainRevocationProof {
            root: self.root.clone(),
            entries,
        })
    }
}

/// Independently verifies that `proof` proves `proof.id` IS revoked under `root`.
#[must_use]
pub fn verify_revocation_membership(
    root: &RevocationRootCommitment,
    proof: &RevocationMembershipProof,
) -> bool {
    if root.merkle_root.algorithm() != IdentityDomain::MerkleNode.algorithm().id() {
        return false;
    }
    if proof.proof.siblings().len() > MAX_REVOCATION_PROOF_DEPTH {
        return false;
    }
    if u64::try_from(proof.proof.leaf_count()).ok() != Some(root.leaf_count) {
        return false;
    }
    let leaf = revocation_leaf(&proof.id);
    merkle_root_from_proof(capability_revocation_schema(), &leaf, &proof.proof).is_some_and(
        |apex| {
            revocation_root_envelope(root.revocation_root_epoch, root.leaf_count, &apex)
                == *root.merkle_root.bytes()
        },
    )
}

/// Independently verifies that `proof` proves `id` is NOT revoked under `root`.
#[must_use]
pub fn verify_revocation_non_membership(
    root: &RevocationRootCommitment,
    id: &RevocationId,
    proof: &RevocationNonMembershipProof,
) -> bool {
    if root.merkle_root.algorithm() != IdentityDomain::MerkleNode.algorithm().id() {
        return false;
    }
    let holds = |neighbour: &RevocationNeighbour| {
        verify_revocation_membership(
            root,
            &RevocationMembershipProof {
                id: neighbour.id,
                proof: neighbour.proof.clone(),
            },
        )
    };
    match proof {
        RevocationNonMembershipProof::EmptySet => {
            if root.leaf_count != 0 {
                return false;
            }
            let empty_apex = empty_merkle_root(capability_revocation_schema());
            revocation_root_envelope(root.revocation_root_epoch, 0, &empty_apex)
                == *root.merkle_root.bytes()
        }
        RevocationNonMembershipProof::BeforeFirst { first } => {
            first.proof.index() == 0 && id.cmp(&first.id) == Ordering::Less && holds(first)
        }
        RevocationNonMembershipProof::AfterLast { last } => {
            last.proof.index().checked_add(1) == Some(last.proof.leaf_count())
                && last.id.cmp(id) == Ordering::Less
                && holds(last)
        }
        RevocationNonMembershipProof::Between {
            predecessor,
            successor,
        } => {
            predecessor.proof.leaf_count() == successor.proof.leaf_count()
                && predecessor.proof.index().checked_add(1) == Some(successor.proof.index())
                && predecessor.id.cmp(id) == Ordering::Less
                && id.cmp(&successor.id) == Ordering::Less
                && holds(predecessor)
                && holds(successor)
        }
    }
}

/// Verifies a full hierarchical delegation-chain non-revocation proof offline
/// against a trusted authority [`RevocationRootCommitment`] and anti-rollback
/// floor `min_required_epoch`.
pub fn verify_delegation_chain_non_revocation(
    trusted_root: &RevocationRootCommitment,
    min_required_epoch: u64,
    required_ids: &[RevocationId],
    proof: &DelegationChainRevocationProof,
) -> Result<(), RevocationTreeRefusal> {
    if required_ids.is_empty() || required_ids.len() > MAX_REVOCATION_PROOF_BATCH {
        return Err(RevocationTreeRefusal::InvalidBatchSize {
            observed: required_ids.len(),
            limit: MAX_REVOCATION_PROOF_BATCH,
        });
    }
    if proof.root != *trusted_root {
        return Err(RevocationTreeRefusal::RootCommitmentMismatch);
    }
    if proof.root.revocation_root_epoch < min_required_epoch {
        return Err(RevocationTreeRefusal::StaleRevocationEpoch {
            observed_epoch: proof.root.revocation_root_epoch,
            min_required_epoch,
        });
    }
    if proof.entries.is_empty() || proof.entries.len() > MAX_REVOCATION_PROOF_BATCH {
        return Err(RevocationTreeRefusal::InvalidBatchSize {
            observed: proof.entries.len(),
            limit: MAX_REVOCATION_PROOF_BATCH,
        });
    }
    let mut verified_ids = BTreeSet::new();
    for entry in &proof.entries {
        if !verified_ids.insert(entry.id) {
            return Err(RevocationTreeRefusal::DuplicateProofId(entry.id));
        }
        if !verify_revocation_non_membership(trusted_root, &entry.id, &entry.absence_proof) {
            return Err(RevocationTreeRefusal::InvalidMerkleProof);
        }
    }
    for &req in required_ids {
        if !verified_ids.contains(&req) {
            return Err(RevocationTreeRefusal::MissingRequiredId(req));
        }
    }
    Ok(())
}

impl DelegationChainRevocationProof {
    /// Deterministic canonical binary encoding bounded by
    /// [`MAX_ENCODED_REVOCATION_PROOF_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, RevocationTreeRefusal> {
        if self.entries.is_empty() || self.entries.len() > MAX_REVOCATION_PROOF_BATCH {
            return Err(RevocationTreeRefusal::InvalidBatchSize {
                observed: self.entries.len(),
                limit: MAX_REVOCATION_PROOF_BATCH,
            });
        }
        let mut out = Vec::with_capacity(256 + self.entries.len().saturating_mul(256));
        out.extend_from_slice(REVOCATION_PROOF_MAGIC);
        out.extend_from_slice(&REVOCATION_CODEC_VERSION.to_be_bytes());
        out.extend_from_slice(&self.root.encode());
        let count = u16::try_from(self.entries.len())
            .map_err(|_| RevocationTreeRefusal::MalformedEncoding("entry count overflow"))?;
        out.extend_from_slice(&count.to_be_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.id);
            match &entry.absence_proof {
                RevocationNonMembershipProof::EmptySet => out.push(0),
                RevocationNonMembershipProof::BeforeFirst { first } => {
                    out.push(1);
                    encode_neighbour(&mut out, first)?;
                }
                RevocationNonMembershipProof::Between {
                    predecessor,
                    successor,
                } => {
                    out.push(2);
                    encode_neighbour(&mut out, predecessor)?;
                    encode_neighbour(&mut out, successor)?;
                }
                RevocationNonMembershipProof::AfterLast { last } => {
                    out.push(3);
                    encode_neighbour(&mut out, last)?;
                }
            }
            if out.len() > MAX_ENCODED_REVOCATION_PROOF_BYTES {
                return Err(RevocationTreeRefusal::MalformedEncoding(
                    "encoded revocation proof exceeds byte limit",
                ));
            }
        }
        Ok(out)
    }

    /// Decodes a canonical binary [`DelegationChainRevocationProof`] with
    /// pre-allocation bounds enforced fail-closed.
    pub fn decode(bytes: &[u8]) -> Result<Self, RevocationTreeRefusal> {
        if bytes.len() > MAX_ENCODED_REVOCATION_PROOF_BYTES {
            return Err(RevocationTreeRefusal::MalformedEncoding(
                "revocation proof exceeds maximum byte limit",
            ));
        }
        let mut cursor = 0_usize;
        let magic = read_slice(bytes, &mut cursor, 8)?;
        if magic != REVOCATION_PROOF_MAGIC {
            return Err(RevocationTreeRefusal::MalformedEncoding(
                "invalid revocation proof magic",
            ));
        }
        let ver_bytes = read_slice(bytes, &mut cursor, 2)?;
        let version = u16::from_be_bytes([ver_bytes[0], ver_bytes[1]]);
        if version != REVOCATION_CODEC_VERSION {
            return Err(RevocationTreeRefusal::MalformedEncoding(
                "unsupported revocation proof version",
            ));
        }
        let root_slice = read_slice(bytes, &mut cursor, 124)?;
        let root = RevocationRootCommitment::decode(root_slice)?;
        let count_slice = read_slice(bytes, &mut cursor, 2)?;
        let count = usize::from(u16::from_be_bytes([count_slice[0], count_slice[1]]));
        if count == 0 || count > MAX_REVOCATION_PROOF_BATCH {
            return Err(RevocationTreeRefusal::InvalidBatchSize {
                observed: count,
                limit: MAX_REVOCATION_PROOF_BATCH,
            });
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let id_slice = read_slice(bytes, &mut cursor, 16)?;
            let mut id = [0_u8; 16];
            id.copy_from_slice(id_slice);
            let tag = read_slice(bytes, &mut cursor, 1)?[0];
            let absence_proof = match tag {
                0 => RevocationNonMembershipProof::EmptySet,
                1 => RevocationNonMembershipProof::BeforeFirst {
                    first: Box::new(decode_neighbour(bytes, &mut cursor)?),
                },
                2 => RevocationNonMembershipProof::Between {
                    predecessor: Box::new(decode_neighbour(bytes, &mut cursor)?),
                    successor: Box::new(decode_neighbour(bytes, &mut cursor)?),
                },
                3 => RevocationNonMembershipProof::AfterLast {
                    last: Box::new(decode_neighbour(bytes, &mut cursor)?),
                },
                _ => {
                    return Err(RevocationTreeRefusal::MalformedEncoding(
                        "unknown non-membership proof tag",
                    ));
                }
            };
            entries.push(RevocationCheckEntry { id, absence_proof });
        }
        if cursor != bytes.len() {
            return Err(RevocationTreeRefusal::MalformedEncoding(
                "trailing bytes after revocation proof",
            ));
        }
        Ok(Self { root, entries })
    }
}

fn encode_neighbour(
    out: &mut Vec<u8>,
    neighbour: &RevocationNeighbour,
) -> Result<(), RevocationTreeRefusal> {
    out.extend_from_slice(&neighbour.id);
    let idx = u64::try_from(neighbour.proof.index())
        .map_err(|_| RevocationTreeRefusal::MalformedEncoding("index overflow"))?;
    let leaf_count = u64::try_from(neighbour.proof.leaf_count())
        .map_err(|_| RevocationTreeRefusal::MalformedEncoding("leaf_count overflow"))?;
    let siblings = neighbour.proof.siblings();
    if siblings.len() > MAX_REVOCATION_PROOF_DEPTH {
        return Err(RevocationTreeRefusal::MalformedEncoding(
            "merkle sibling depth exceeds limit",
        ));
    }
    let sib_len = u16::try_from(siblings.len())
        .map_err(|_| RevocationTreeRefusal::MalformedEncoding("sibling count overflow"))?;
    out.extend_from_slice(&idx.to_be_bytes());
    out.extend_from_slice(&leaf_count.to_be_bytes());
    out.extend_from_slice(&sib_len.to_be_bytes());
    for sib in siblings {
        out.extend_from_slice(sib.as_bytes());
    }
    Ok(())
}

fn decode_neighbour(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<RevocationNeighbour, RevocationTreeRefusal> {
    let id_slice = read_slice(bytes, cursor, 16)?;
    let mut id = [0_u8; 16];
    id.copy_from_slice(id_slice);
    let idx = usize::try_from(u64::from_be_bytes(
        read_slice(bytes, cursor, 8)?
            .try_into()
            .map_err(|_| RevocationTreeRefusal::MalformedEncoding("idx"))?,
    ))
    .map_err(|_| RevocationTreeRefusal::MalformedEncoding("idx usize"))?;
    let leaf_count = usize::try_from(u64::from_be_bytes(
        read_slice(bytes, cursor, 8)?
            .try_into()
            .map_err(|_| RevocationTreeRefusal::MalformedEncoding("leaf_count"))?,
    ))
    .map_err(|_| RevocationTreeRefusal::MalformedEncoding("leaf_count usize"))?;
    if leaf_count > MAX_REVOCATION_TREE_LEAVES {
        return Err(RevocationTreeRefusal::TooManyLeaves {
            observed: leaf_count,
            limit: MAX_REVOCATION_TREE_LEAVES,
        });
    }
    let sib_len_slice = read_slice(bytes, cursor, 2)?;
    let sib_len = usize::from(u16::from_be_bytes([sib_len_slice[0], sib_len_slice[1]]));
    if sib_len > MAX_REVOCATION_PROOF_DEPTH {
        return Err(RevocationTreeRefusal::MalformedEncoding(
            "sibling depth exceeds bound",
        ));
    }
    let mut siblings = Vec::with_capacity(sib_len);
    for _ in 0..sib_len {
        let raw = read_slice(bytes, cursor, 32)?;
        let digest = DigestBytes::try_new(raw)
            .map_err(|_| RevocationTreeRefusal::MalformedEncoding("sibling digest"))?;
        siblings.push(digest);
    }
    Ok(RevocationNeighbour::new(
        id,
        MerkleProof::new(idx, leaf_count, siblings),
    ))
}

fn read_slice<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], RevocationTreeRefusal> {
    let end = cursor
        .checked_add(len)
        .ok_or(RevocationTreeRefusal::MalformedEncoding("cursor overflow"))?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or(RevocationTreeRefusal::MalformedEncoding("unexpected EOF"))?;
    *cursor = end;
    Ok(slice)
}

fn hex16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> RevocationId {
        n.to_be_bytes()
    }

    #[test]
    fn empty_tree_proves_absence_and_rejects_stale_epoch_and_wrong_root() {
        let tree = RevocationTree::build([0x11; 16], [0x22; 16], 5, [0xAA; 32], []).unwrap();
        assert!(tree.is_empty());
        let proof = tree.prove_chain_non_revocation(&[id(1), id(2)]).unwrap();
        verify_delegation_chain_non_revocation(tree.root(), 5, &[id(1), id(2)], &proof).unwrap();

        // Anti-rollback: requiring epoch 6 refuses epoch 5 proof!
        assert_eq!(
            verify_delegation_chain_non_revocation(tree.root(), 6, &[id(1), id(2)], &proof),
            Err(RevocationTreeRefusal::StaleRevocationEpoch {
                observed_epoch: 5,
                min_required_epoch: 6,
            })
        );

        // Codec round-trip preserves exact bytes and verification.
        let encoded = proof.encode().unwrap();
        let decoded = DelegationChainRevocationProof::decode(&encoded).unwrap();
        assert_eq!(decoded, proof);
        verify_delegation_chain_non_revocation(tree.root(), 5, &[id(1), id(2)], &decoded).unwrap();
    }

    #[test]
    fn populated_tree_proves_before_first_between_after_last_and_refuses_revoked_ancestor() {
        let revoked = [id(100), id(20), id(50), id(200), id(20)];
        let tree = RevocationTree::build([0x11; 16], [0x22; 16], 9, [0xBB; 32], revoked).unwrap();
        assert_eq!(tree.len(), 4);

        // Inclusion proof for every revoked ID.
        for target in [id(20), id(50), id(100), id(200)] {
            let inc = tree.prove_membership(target).unwrap();
            assert!(verify_revocation_membership(tree.root(), &inc));
            assert_eq!(
                tree.prove_non_membership(target),
                Err(RevocationTreeRefusal::IdIsRevoked(target))
            );
        }

        // Absence proofs cover all three boundary shapes: BeforeFirst (10), Between (75), AfterLast (999).
        let before = tree.prove_non_membership(id(10)).unwrap();
        assert!(matches!(
            before,
            RevocationNonMembershipProof::BeforeFirst { .. }
        ));
        assert!(verify_revocation_non_membership(
            tree.root(),
            &id(10),
            &before
        ));

        let between = tree.prove_non_membership(id(75)).unwrap();
        assert!(matches!(
            between,
            RevocationNonMembershipProof::Between { .. }
        ));
        assert!(verify_revocation_non_membership(
            tree.root(),
            &id(75),
            &between
        ));

        let after = tree.prove_non_membership(id(999)).unwrap();
        assert!(matches!(
            after,
            RevocationNonMembershipProof::AfterLast { .. }
        ));
        assert!(verify_revocation_non_membership(
            tree.root(),
            &id(999),
            &after
        ));

        // Cascade check over [root=10, hop1=75, hop2=999] passes.
        let chain_proof = tree
            .prove_chain_non_revocation(&[id(10), id(75), id(999)])
            .unwrap();
        verify_delegation_chain_non_revocation(
            tree.root(),
            9,
            &[id(10), id(75), id(999)],
            &chain_proof,
        )
        .unwrap();

        // Revoking intermediate orchestrator hop (id(50)) immediately blocks proof generation
        // AND any forged proof omitting id(50) fails verification with MissingRequiredId!
        assert_eq!(
            tree.prove_chain_non_revocation(&[id(10), id(50), id(999)]),
            Err(RevocationTreeRefusal::IdIsRevoked(id(50)))
        );
        assert_eq!(
            verify_delegation_chain_non_revocation(
                tree.root(),
                9,
                &[id(10), id(50), id(999)],
                &chain_proof
            ),
            Err(RevocationTreeRefusal::MissingRequiredId(id(50)))
        );

        // Odd-promotion / leaf-count spoofing refusal: claiming leaf_count=3 fails!
        let mut spoofed_root = tree.root().clone();
        spoofed_root.leaf_count = 3;
        assert!(!verify_revocation_non_membership(
            &spoofed_root,
            &id(10),
            &before
        ));

        // Encoded proof round-trip & bit-flip tampering refusal.
        let encoded = chain_proof.encode().unwrap();
        let decoded = DelegationChainRevocationProof::decode(&encoded).unwrap();
        verify_delegation_chain_non_revocation(
            tree.root(),
            9,
            &[id(10), id(75), id(999)],
            &decoded,
        )
        .unwrap();
        let mut tampered = encoded;
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        if let Ok(bad) = DelegationChainRevocationProof::decode(&tampered) {
            assert!(
                verify_delegation_chain_non_revocation(
                    tree.root(),
                    9,
                    &[id(10), id(75), id(999)],
                    &bad
                )
                .is_err()
            );
        }
    }
}
