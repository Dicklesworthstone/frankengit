//! Authenticated forge-position Merkle layout.
//!
//! A forge position is a map entry from one canonical stream label to the
//! exact logical position that stream has reached. The layout mirrors the
//! ref-state tree deliberately: entries are sorted by their semantic key,
//! duplicate keys are refused, leaves are domain-separated from interior
//! nodes, and proofs bind the key, position, index, and total tree shape.
//!
//! This module owns only the deterministic commitment and independent proof
//! verifier. Selecting the resulting root as current authority remains the
//! repository-head transition's responsibility.

use core::cmp::Ordering;

use fgit_types::hash::{Digest, DigestBytes};
use fgit_types::label::{AsciiSlug, SchemaFamily, SchemaId};
use fgit_types::layout::RootLayoutVersion;

use crate::body_identity::internal_digest_over_parts;
use crate::merkle::{
    MerkleProof, MerkleRefusal, empty_merkle_root, merkle_leaf, merkle_proof, merkle_root,
    merkle_root_from_proof, verify_merkle_proof,
};
use crate::registry::IdentityDomain;

/// Why a forge-position commitment or proof could not be produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForgePositionRefusal {
    /// Two entries name the same forge stream.
    DuplicateStream,
    /// The requested stream is absent from the offered state.
    StreamNotPresent,
    /// The requested stream is present, so a non-membership proof cannot be formed.
    StreamIsPresent,
    /// A forge-position entry has zero events or overflows the position range.
    InvalidEntryRange,
    /// The selected authority root layout does not admit forge-position Merkle proofs.
    LayoutAdmitsNoProof {
        /// Selected layout version that refused the proof.
        version: RootLayoutVersion,
    },
    /// The shared Merkle construction refused the requested operation.
    Merkle(MerkleRefusal),
}

impl core::fmt::Display for ForgePositionRefusal {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DuplicateStream => {
                formatter.write_str("two forge-position entries name the same stream")
            }
            Self::StreamNotPresent => {
                formatter.write_str("the requested forge stream is absent from the offered state")
            }
            Self::StreamIsPresent => {
                formatter.write_str("the requested forge stream is present in the offered state")
            }
            Self::InvalidEntryRange => formatter.write_str(
                "a forge-position entry must have a nonzero event count without position overflow",
            ),
            Self::LayoutAdmitsNoProof { version } => write!(
                formatter,
                "root layout {version:?} (code {}) does not admit forge-position Merkle proofs",
                version.code_point()
            ),
            Self::Merkle(source) => write!(
                formatter,
                "forge-position Merkle operation refused: {source}"
            ),
        }
    }
}

impl core::error::Error for ForgePositionRefusal {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Merkle(source) => Some(source),
            Self::DuplicateStream
            | Self::StreamNotPresent
            | Self::StreamIsPresent
            | Self::InvalidEntryRange
            | Self::LayoutAdmitsNoProof { .. } => None,
        }
    }
}

impl From<MerkleRefusal> for ForgePositionRefusal {
    fn from(value: MerkleRefusal) -> Self {
        Self::Merkle(value)
    }
}

/// The schema every forge-position Merkle digest is bound to.
#[must_use]
pub const fn forge_position_schema() -> SchemaId {
    SchemaId::new(SchemaFamily::from_static("forge-position-merkle"), 1, 0)
}

/// The closed ordering rule for forge stream keys.
///
/// A non-membership proof may be added later, so the ordering is published now
/// rather than left as an incidental derived-ordering detail. Builder and
/// verifier extensions must compare these exact canonical bytes.
#[must_use]
pub fn forge_stream_order(left: &AsciiSlug, right: &AsciiSlug) -> Ordering {
    left.as_bytes().cmp(right.as_bytes())
}

/// One forge-position leaf over a length-delimited stream key and position.
///
/// The length prefix is load-bearing. The shared hash helper commits only to
/// the total concatenated body length, so a variable-length key must carry its
/// own boundary before the fixed-width position that follows it.
#[must_use]
pub fn forge_position_leaf(stream: &AsciiSlug, position: u64) -> DigestBytes {
    let stream_bytes = stream.as_bytes();
    let stream_length = u32::try_from(stream_bytes.len())
        .expect("an AsciiSlug is bounded well below u32")
        .to_be_bytes();
    let position = position.to_be_bytes();
    merkle_leaf(
        forge_position_schema(),
        &[&stream_length, stream_bytes, &position],
    )
}

fn sorted_forge_position_entries(
    entries: &[(AsciiSlug, u64)],
) -> Result<Vec<&(AsciiSlug, u64)>, ForgePositionRefusal> {
    let mut ordered: Vec<&(AsciiSlug, u64)> = entries.iter().collect();
    ordered.sort_by(|left, right| forge_stream_order(&left.0, &right.0));
    if ordered
        .windows(2)
        .any(|pair| forge_stream_order(&pair[0].0, &pair[1].0) == Ordering::Equal)
    {
        return Err(ForgePositionRefusal::DuplicateStream);
    }
    Ok(ordered)
}

/// Computes the authenticated root for a forge-position map.
///
/// # Errors
///
/// [`ForgePositionRefusal::DuplicateStream`] when the offered entries are not
/// a map.
pub fn forge_position_merkle_root(
    entries: &[(AsciiSlug, u64)],
) -> Result<Digest, ForgePositionRefusal> {
    let leaves = sorted_forge_position_entries(entries)?
        .into_iter()
        .map(|(stream, position)| forge_position_leaf(stream, *position))
        .collect::<Vec<_>>();
    Ok(Digest::new(
        IdentityDomain::MerkleNode.algorithm().id(),
        merkle_root(forge_position_schema(), &leaves),
    ))
}

/// Builds a membership proof for one forge stream and returns its bound
/// position.
///
/// # Errors
///
/// [`ForgePositionRefusal::DuplicateStream`] when the offered entries are not
/// a map, [`ForgePositionRefusal::StreamNotPresent`] when `stream` is absent,
/// and [`ForgePositionRefusal::Merkle`] when the shared proof builder refuses.
pub fn forge_position_membership_proof(
    entries: &[(AsciiSlug, u64)],
    stream: &AsciiSlug,
) -> Result<(u64, MerkleProof), ForgePositionRefusal> {
    let ordered = sorted_forge_position_entries(entries)?;
    let index = ordered
        .iter()
        .position(|(candidate, _)| forge_stream_order(candidate, stream) == Ordering::Equal)
        .ok_or(ForgePositionRefusal::StreamNotPresent)?;
    let position = ordered[index].1;
    let leaves = ordered
        .into_iter()
        .map(|(candidate, candidate_position)| forge_position_leaf(candidate, *candidate_position))
        .collect::<Vec<_>>();
    Ok((
        position,
        merkle_proof(forge_position_schema(), &leaves, index)?,
    ))
}

/// Verifies that `root` commits to `stream` holding `position`.
///
/// This proves membership in the supplied root. It does not prove that the
/// root is current; callers must obtain it from an authenticated authority
/// head under the matching layout version.
#[must_use]
pub fn verify_forge_position_membership(
    root: &Digest,
    stream: &AsciiSlug,
    position: u64,
    proof: &MerkleProof,
) -> bool {
    if root.algorithm() != IdentityDomain::MerkleNode.algorithm().id() {
        return false;
    }
    verify_merkle_proof(
        forge_position_schema(),
        root.bytes(),
        &forge_position_leaf(stream, position),
        proof,
    )
}

/// The version-two schema committing full canonical forge-position entries and
/// exact tree cardinality (`RootLayoutVersion::AuthorityBoundForgePositionMerkleV2`,
/// wire code point `3`).
#[must_use]
pub const fn forge_position_schema_v2() -> SchemaId {
    SchemaId::new(SchemaFamily::from_static("forge-position-merkle"), 2, 0)
}

/// One full canonical forge-position leaf committed by `forge_position_root`
/// under [`RootLayoutVersion::AuthorityBoundForgePositionMerkleV2`].
///
/// Commits all four semantic fields of a canonical `ForgePositionStateEntry`
/// (`stream`, `predecessor_position`, `event_count`, `event_batch_root`) so
/// the Merkle root binds every byte of the canonical forge-position map
/// without losing `event_batch_root` or range integrity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForgePositionLeafV2 {
    stream: AsciiSlug,
    predecessor_position: u64,
    event_count: u32,
    event_batch_root: Digest,
}

impl ForgePositionLeafV2 {
    /// Builds a validated V2 forge-position leaf.
    ///
    /// # Errors
    ///
    /// Returns [`ForgePositionRefusal::InvalidEntryRange`] when `event_count == 0`
    /// or `predecessor_position + event_count` overflows `u64`.
    pub const fn try_new(
        stream: AsciiSlug,
        predecessor_position: u64,
        event_count: u32,
        event_batch_root: Digest,
    ) -> Result<Self, ForgePositionRefusal> {
        if event_count == 0
            || predecessor_position
                .checked_add(event_count as u64)
                .is_none()
        {
            return Err(ForgePositionRefusal::InvalidEntryRange);
        }
        Ok(Self {
            stream,
            predecessor_position,
            event_count,
            event_batch_root,
        })
    }

    /// Canonical stream label.
    #[must_use]
    pub const fn stream(&self) -> AsciiSlug {
        self.stream
    }

    /// Position immediately before the retained event batch.
    #[must_use]
    pub const fn predecessor_position(&self) -> u64 {
        self.predecessor_position
    }

    /// Number of ordered events in the retained batch (always `>= 1`).
    #[must_use]
    pub const fn event_count(&self) -> u32 {
        self.event_count
    }

    /// Logical position after applying the retained batch.
    #[must_use]
    pub const fn successor_position(&self) -> u64 {
        self.predecessor_position + self.event_count as u64
    }

    /// Immutable event-batch commitment for this frontier.
    #[must_use]
    pub const fn event_batch_root(&self) -> Digest {
        self.event_batch_root
    }
}

/// One proven neighbour entry in an ordered V2 forge-position non-membership proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgePositionNeighbourV2 {
    entry: ForgePositionLeafV2,
    proof: MerkleProof,
}

impl ForgePositionNeighbourV2 {
    /// Wraps a decoded or constructed neighbour entry and its Merkle path.
    #[must_use]
    pub const fn new(entry: ForgePositionLeafV2, proof: MerkleProof) -> Self {
        Self { entry, proof }
    }

    /// The neighbour's canonical forge-position entry.
    #[must_use]
    pub const fn entry(&self) -> &ForgePositionLeafV2 {
        &self.entry
    }

    /// The neighbour's Merkle membership path under `forge_position_root`.
    #[must_use]
    pub const fn proof(&self) -> &MerkleProof {
        &self.proof
    }
}

/// Ordered non-membership witness for a forge stream under `forge-position-merkle` v2.0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForgePositionNonMembershipProofV2 {
    /// The canonical forge-position map has zero streams.
    EmptyState,
    /// The queried stream sorts strictly before the first committed stream (index 0).
    BeforeFirst {
        /// Proven first leaf in the tree.
        first: Box<ForgePositionNeighbourV2>,
    },
    /// The queried stream falls strictly between two adjacent committed streams.
    Between {
        /// Proven leaf immediately preceding the gap.
        predecessor: Box<ForgePositionNeighbourV2>,
        /// Proven leaf immediately following the gap.
        successor: Box<ForgePositionNeighbourV2>,
    },
    /// The queried stream sorts strictly after the last committed stream.
    AfterLast {
        /// Proven final leaf in the tree.
        last: Box<ForgePositionNeighbourV2>,
    },
}

/// One version-two forge-position leaf over length-delimited stream bytes,
/// predecessor position, event count, and typed event-batch digest.
#[must_use]
pub fn forge_position_leaf_v2(entry: &ForgePositionLeafV2) -> DigestBytes {
    let stream_bytes = entry.stream.as_bytes();
    let stream_length = u32::try_from(stream_bytes.len())
        .expect("an AsciiSlug is bounded well below u32")
        .to_be_bytes();
    let predecessor = entry.predecessor_position.to_be_bytes();
    let event_count = entry.event_count.to_be_bytes();
    let batch_algorithm = entry
        .event_batch_root
        .algorithm()
        .code_point()
        .to_be_bytes();
    merkle_leaf(
        forge_position_schema_v2(),
        &[
            &stream_length,
            stream_bytes,
            &predecessor,
            &event_count,
            &batch_algorithm,
            entry.event_batch_root.bytes().as_bytes(),
        ],
    )
}

/// Wraps the raw Merkle apex together with the exact leaf cardinality under
/// `forge-position-merkle` v2.0 so unpaired odd-node promotion cannot forge a
/// smaller tree shape or false ordered-absence boundary.
fn forge_position_root_envelope_v2(apex: &DigestBytes, leaf_count: usize) -> DigestBytes {
    let count = u64::try_from(leaf_count)
        .expect("a slice length always fits in u64 on supported targets")
        .to_be_bytes();
    internal_digest_over_parts(
        IdentityDomain::MerkleNode,
        forge_position_schema_v2(),
        &[&[2], &count, apex.as_bytes()],
    )
}

fn sorted_forge_position_entries_v2(
    entries: &[ForgePositionLeafV2],
) -> Result<Vec<&ForgePositionLeafV2>, ForgePositionRefusal> {
    let mut ordered: Vec<&ForgePositionLeafV2> = entries.iter().collect();
    for entry in &ordered {
        if entry.event_count == 0
            || entry
                .predecessor_position
                .checked_add(u64::from(entry.event_count))
                .is_none()
        {
            return Err(ForgePositionRefusal::InvalidEntryRange);
        }
    }
    ordered.sort_by(|left, right| forge_stream_order(&left.stream, &right.stream));
    if ordered
        .windows(2)
        .any(|pair| forge_stream_order(&pair[0].stream, &pair[1].stream) == Ordering::Equal)
    {
        return Err(ForgePositionRefusal::DuplicateStream);
    }
    Ok(ordered)
}

/// Computes the cardinality-bound V2 Merkle root over canonical forge-position
/// entries (`RootLayoutVersion::AuthorityBoundForgePositionMerkleV2`).
///
/// # Errors
///
/// Refuses duplicate stream labels or invalid entry ranges.
pub fn forge_position_merkle_root_v2(
    entries: &[ForgePositionLeafV2],
) -> Result<Digest, ForgePositionRefusal> {
    let ordered = sorted_forge_position_entries_v2(entries)?;
    let leaves: Vec<DigestBytes> = ordered
        .iter()
        .map(|entry| forge_position_leaf_v2(entry))
        .collect();
    let raw_apex = if leaves.is_empty() {
        empty_merkle_root(forge_position_schema_v2())
    } else {
        merkle_root(forge_position_schema_v2(), &leaves)
    };
    Ok(Digest::new(
        IdentityDomain::MerkleNode.algorithm().id(),
        forge_position_root_envelope_v2(&raw_apex, leaves.len()),
    ))
}

/// Builds a V2 membership proof for one forge stream and returns its bound
/// full [`ForgePositionLeafV2`].
///
/// # Errors
///
/// Refuses duplicate streams, invalid entry ranges, absent streams, or
/// underlying Merkle construction refusals.
pub fn forge_position_membership_proof_v2(
    entries: &[ForgePositionLeafV2],
    stream: &AsciiSlug,
) -> Result<(ForgePositionLeafV2, MerkleProof), ForgePositionRefusal> {
    let ordered = sorted_forge_position_entries_v2(entries)?;
    let index = ordered
        .iter()
        .position(|candidate| forge_stream_order(&candidate.stream, stream) == Ordering::Equal)
        .ok_or(ForgePositionRefusal::StreamNotPresent)?;
    let entry = *ordered[index];
    let leaves: Vec<DigestBytes> = ordered.into_iter().map(forge_position_leaf_v2).collect();
    Ok((
        entry,
        merkle_proof(forge_position_schema_v2(), &leaves, index)?,
    ))
}

/// Builds an ordered V2 non-membership proof for an absent forge stream.
///
/// # Errors
///
/// Refuses duplicate streams, invalid entry ranges, present streams
/// ([`ForgePositionRefusal::StreamIsPresent`]), or Merkle construction refusals.
pub fn forge_position_non_membership_proof_v2(
    entries: &[ForgePositionLeafV2],
    stream: &AsciiSlug,
) -> Result<ForgePositionNonMembershipProofV2, ForgePositionRefusal> {
    let ordered = sorted_forge_position_entries_v2(entries)?;
    if ordered.is_empty() {
        return Ok(ForgePositionNonMembershipProofV2::EmptyState);
    }
    let insertion = ordered.partition_point(|candidate| {
        forge_stream_order(&candidate.stream, stream) == Ordering::Less
    });
    if ordered
        .get(insertion)
        .is_some_and(|candidate| forge_stream_order(&candidate.stream, stream) == Ordering::Equal)
    {
        return Err(ForgePositionRefusal::StreamIsPresent);
    }
    let leaves: Vec<DigestBytes> = ordered
        .iter()
        .map(|candidate| forge_position_leaf_v2(candidate))
        .collect();
    let neighbour = |index: usize| -> Result<Box<ForgePositionNeighbourV2>, ForgePositionRefusal> {
        let entry = *ordered[index];
        Ok(Box::new(ForgePositionNeighbourV2::new(
            entry,
            merkle_proof(forge_position_schema_v2(), &leaves, index)?,
        )))
    };
    if insertion == 0 {
        return Ok(ForgePositionNonMembershipProofV2::BeforeFirst {
            first: neighbour(0)?,
        });
    }
    if insertion == ordered.len() {
        return Ok(ForgePositionNonMembershipProofV2::AfterLast {
            last: neighbour(ordered.len() - 1)?,
        });
    }
    Ok(ForgePositionNonMembershipProofV2::Between {
        predecessor: neighbour(insertion - 1)?,
        successor: neighbour(insertion)?,
    })
}

/// Independently verifies that `root` commits to `entry` under
/// `forge-position-merkle` v2.0 with exact cardinality binding.
#[must_use]
pub fn verify_forge_position_membership_v2(
    root: &Digest,
    entry: &ForgePositionLeafV2,
    proof: &MerkleProof,
) -> bool {
    if root.algorithm() != IdentityDomain::MerkleNode.algorithm().id()
        || proof.leaf_count() == 0
        || entry.event_count == 0
        || entry
            .predecessor_position
            .checked_add(u64::from(entry.event_count))
            .is_none()
    {
        return false;
    }
    let leaf = forge_position_leaf_v2(entry);
    merkle_root_from_proof(forge_position_schema_v2(), &leaf, proof).is_some_and(|apex| {
        forge_position_root_envelope_v2(&apex, proof.leaf_count()) == *root.bytes()
    })
}

/// Verifies a V2 forge-position membership proof under an explicitly named
/// [`RootLayoutVersion`].
///
/// # Errors
///
/// Returns [`ForgePositionRefusal::LayoutAdmitsNoProof`] when `version` does
/// not commit authority-bound forge-position Merkle roots.
pub fn verify_forge_position_membership_v2_under(
    version: RootLayoutVersion,
    root: &Digest,
    entry: &ForgePositionLeafV2,
    proof: &MerkleProof,
) -> Result<bool, ForgePositionRefusal> {
    if !version.commits_authority_forge_position_merkle() {
        return Err(ForgePositionRefusal::LayoutAdmitsNoProof { version });
    }
    Ok(verify_forge_position_membership_v2(root, entry, proof))
}

/// Independently verifies that `root` commits to a V2 forge-position tree
/// **without** `stream`.
#[must_use]
pub fn verify_forge_position_non_membership_v2(
    root: &Digest,
    stream: &AsciiSlug,
    proof: &ForgePositionNonMembershipProofV2,
) -> bool {
    if root.algorithm() != IdentityDomain::MerkleNode.algorithm().id() {
        return false;
    }
    let holds = |neighbour: &ForgePositionNeighbourV2| {
        verify_forge_position_membership_v2(root, &neighbour.entry, &neighbour.proof)
    };
    match proof {
        ForgePositionNonMembershipProofV2::EmptyState => {
            forge_position_root_envelope_v2(&empty_merkle_root(forge_position_schema_v2()), 0)
                == *root.bytes()
        }
        ForgePositionNonMembershipProofV2::BeforeFirst { first } => {
            first.proof.index() == 0
                && forge_stream_order(stream, &first.entry.stream) == Ordering::Less
                && holds(first)
        }
        ForgePositionNonMembershipProofV2::AfterLast { last } => {
            last.proof.index().checked_add(1) == Some(last.proof.leaf_count())
                && forge_stream_order(&last.entry.stream, stream) == Ordering::Less
                && holds(last)
        }
        ForgePositionNonMembershipProofV2::Between {
            predecessor,
            successor,
        } => {
            predecessor.proof.leaf_count() == successor.proof.leaf_count()
                && predecessor.proof.index().checked_add(1) == Some(successor.proof.index())
                && forge_stream_order(&predecessor.entry.stream, stream) == Ordering::Less
                && forge_stream_order(stream, &successor.entry.stream) == Ordering::Less
                && holds(predecessor)
                && holds(successor)
        }
    }
}

/// Verifies a V2 forge-position non-membership proof under an explicitly named
/// [`RootLayoutVersion`].
///
/// # Errors
///
/// Returns [`ForgePositionRefusal::LayoutAdmitsNoProof`] when `version` does
/// not commit authority-bound forge-position Merkle roots.
pub fn verify_forge_position_non_membership_v2_under(
    version: RootLayoutVersion,
    root: &Digest,
    stream: &AsciiSlug,
    proof: &ForgePositionNonMembershipProofV2,
) -> Result<bool, ForgePositionRefusal> {
    if !version.commits_authority_forge_position_merkle() {
        return Err(ForgePositionRefusal::LayoutAdmitsNoProof { version });
    }
    Ok(verify_forge_position_non_membership_v2(root, stream, proof))
}
