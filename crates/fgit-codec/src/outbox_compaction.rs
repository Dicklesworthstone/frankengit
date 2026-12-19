//! Canonical settled-outbox compaction chunks and MMR checkpoints (schema v2).
//!
//! Active outbox slots remain bounded in `CanonicalOutboxState`. Once an
//! obligation reaches a terminal delivery disposition (`Acknowledged` or
//! `TerminallyRefused`, never `Indeterminate`), compaction folds its immutable
//! evidence into an append-only Merkle Mountain Range (MMR) chunk and commits
//! the resulting `O(log n)` peaks inside `CanonicalOutboxStateV2` (`outbox-state`
//! v2.0).
//!
//! Every chunk binds its exact predecessor MMR peaks and predecessor chunk
//! root, enabling:
//! - bounded `O(log n)` canonical outbox state size independent of history;
//! - `O(log n)` MMR inclusion proofs for historical settled deliveries;
//! - exact delivery-key lookup across compacted history without walking
//!   unbounded decision-batch chains;
//! - exact per-stream filtering for cold historical event recovery.

use core::cmp::Ordering;

use fgit_crypto::sha256_digest;
use fgit_types::{
    AsciiSlug, Digest, DigestAlgorithmId, DigestBytes, DomainTag, RepositoryCommitId, RepositoryId,
    SchemaFamily, TxId,
};

use crate::{
    CanonicalBody, CodecRefusal, CryptoBodyIdentity, Decoder, Encoder, OutboxDeliveryDisposition,
    body_id,
};

/// Maximum settled entries folded into one canonical compaction chunk.
pub const MAX_OUTBOX_SETTLED_CHUNK_ENTRIES: usize = 16_384;
/// Maximum MMR peaks (`u64::BITS`) carried by any checkpoint or chunk.
pub const MAX_OUTBOX_MMR_PEAKS: usize = 64;
/// Maximum canonical forge streams indexed on one settled entry.
pub const MAX_OUTBOX_SETTLED_ENTRY_STREAMS: usize = 64;

const STATE_DOMAIN: DomainTag = DomainTag::from_static("frankengit/generation/v1");
const MMR_LEAF_DOMAIN: &[u8] = b"frankengit/outbox-settled-mmr/leaf/v1\0";
const MMR_NODE_DOMAIN: &[u8] = b"frankengit/outbox-settled-mmr/node/v1\0";
const MMR_ROOT_DOMAIN: &[u8] = b"frankengit/outbox-settled-mmr/root/v1\0";

fn sha256_canonical_digest(bytes: &[u8]) -> Digest {
    let raw = sha256_digest(bytes);
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("registered SHA-256 code point"),
        DigestBytes::try_new(&raw).expect("fixed 32-byte SHA-256 digest"),
    )
}

pub(crate) fn compare_slug(left: AsciiSlug, right: AsciiSlug) -> Ordering {
    left.len()
        .cmp(&right.len())
        .then_with(|| left.as_bytes().cmp(right.as_bytes()))
}

fn validate_terminal_disposition(
    disposition: OutboxDeliveryDisposition,
    offset: u64,
) -> Result<(), CodecRefusal> {
    match disposition {
        OutboxDeliveryDisposition::Acknowledged | OutboxDeliveryDisposition::TerminallyRefused => {
            Ok(())
        }
        OutboxDeliveryDisposition::Indeterminate => Err(CodecRefusal::VariantUnknown {
            field: "settled_disposition",
            observed: 2,
            offset,
        }),
    }
}

const fn terminal_disposition_tag(disposition: OutboxDeliveryDisposition) -> u16 {
    match disposition {
        OutboxDeliveryDisposition::Acknowledged => 0,
        OutboxDeliveryDisposition::TerminallyRefused => 1,
        OutboxDeliveryDisposition::Indeterminate => 2,
    }
}

fn read_terminal_disposition(
    input: &mut Decoder<'_>,
) -> Result<OutboxDeliveryDisposition, CodecRefusal> {
    let offset = input.offset();
    match input.read_scalar::<u16>("settled_disposition")? {
        0 => Ok(OutboxDeliveryDisposition::Acknowledged),
        1 => Ok(OutboxDeliveryDisposition::TerminallyRefused),
        observed => Err(CodecRefusal::VariantUnknown {
            field: "settled_disposition",
            observed: u32::from(observed),
            offset,
        }),
    }
}

fn write_digest_raw(out: &mut Vec<u8>, digest: &Digest) {
    out.extend_from_slice(&digest.algorithm().code_point().to_be_bytes());
    let bytes = digest.bytes().as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Typed inputs for constructing one [`CanonicalOutboxSettledEntry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledOutboxEntryInput {
    /// Stable delivery / idempotency key.
    pub delivery_key: AsciiSlug,
    /// Stable effect class.
    pub effect_class: AsciiSlug,
    /// Stable destination identity.
    pub destination: AsciiSlug,
    /// Immutable payload (`ForgeEventBatch`) commitment.
    pub payload_root: Digest,
    /// Original sealed transaction identity.
    pub tx_id: TxId,
    /// Previously committed RCR at the original transition basis.
    pub predecessor_rcr_id: Option<RepositoryCommitId>,
    /// Immutable terminal `CanonicalOutboxEffectState` commitment.
    pub terminal_effect_state_root: Digest,
    /// Immutable `CanonicalOutboxDeliveryReceipt` commitment.
    pub delivery_receipt_root: Digest,
    /// Terminal delivery disposition (`Acknowledged` or `TerminallyRefused`).
    pub disposition: OutboxDeliveryDisposition,
    /// Zero-based leaf position inside the append-only settled outbox MMR.
    pub mmr_leaf_index: u64,
    /// Forge streams present in `payload_root` (sorted & deduplicated on construction).
    pub streams: Vec<AsciiSlug>,
}

/// One settled, terminal outbox delivery committed into the canonical MMR.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CanonicalOutboxSettledEntry {
    delivery_key: AsciiSlug,
    effect_class: AsciiSlug,
    destination: AsciiSlug,
    payload_root: Digest,
    tx_id: TxId,
    predecessor_rcr_id: Option<RepositoryCommitId>,
    terminal_effect_state_root: Digest,
    delivery_receipt_root: Digest,
    disposition: OutboxDeliveryDisposition,
    mmr_leaf_index: u64,
    streams: Vec<AsciiSlug>,
}

impl CanonicalOutboxSettledEntry {
    /// Creates one validated settled outbox entry.
    ///
    /// `input.streams` is sorted and deduplicated in canonical slug order.
    ///
    /// # Errors
    ///
    /// Refuses non-terminal (`Indeterminate`) disposition or oversized stream lists.
    pub fn try_new(mut input: SettledOutboxEntryInput) -> Result<Self, CodecRefusal> {
        validate_terminal_disposition(input.disposition, 0)?;
        input.streams.sort_unstable_by(|a, b| compare_slug(*a, *b));
        input.streams.dedup();
        if input.streams.len() > MAX_OUTBOX_SETTLED_ENTRY_STREAMS {
            return Err(CodecRefusal::CountBoundExceeded {
                field: "settled_entry_streams",
                observed: u64::try_from(input.streams.len()).unwrap_or(u64::MAX),
                limit: u64::try_from(MAX_OUTBOX_SETTLED_ENTRY_STREAMS).unwrap_or(u64::MAX),
            });
        }
        Ok(Self {
            delivery_key: input.delivery_key,
            effect_class: input.effect_class,
            destination: input.destination,
            payload_root: input.payload_root,
            tx_id: input.tx_id,
            predecessor_rcr_id: input.predecessor_rcr_id,
            terminal_effect_state_root: input.terminal_effect_state_root,
            delivery_receipt_root: input.delivery_receipt_root,
            disposition: input.disposition,
            mmr_leaf_index: input.mmr_leaf_index,
            streams: input.streams,
        })
    }

    /// Stable delivery / idempotency key.
    #[must_use]
    pub const fn delivery_key(&self) -> AsciiSlug {
        self.delivery_key
    }

    /// Stable effect class.
    #[must_use]
    pub const fn effect_class(&self) -> AsciiSlug {
        self.effect_class
    }

    /// Stable destination identity.
    #[must_use]
    pub const fn destination(&self) -> AsciiSlug {
        self.destination
    }

    /// Immutable payload (`ForgeEventBatch`) commitment.
    #[must_use]
    pub const fn payload_root(&self) -> Digest {
        self.payload_root
    }

    /// Original sealed transaction identity.
    #[must_use]
    pub const fn tx_id(&self) -> TxId {
        self.tx_id
    }

    /// Previously committed RCR at the original transition basis.
    #[must_use]
    pub const fn predecessor_rcr_id(&self) -> Option<RepositoryCommitId> {
        self.predecessor_rcr_id
    }

    /// Immutable terminal `CanonicalOutboxEffectState` commitment.
    #[must_use]
    pub const fn terminal_effect_state_root(&self) -> Digest {
        self.terminal_effect_state_root
    }

    /// Immutable `CanonicalOutboxDeliveryReceipt` commitment.
    #[must_use]
    pub const fn delivery_receipt_root(&self) -> Digest {
        self.delivery_receipt_root
    }

    /// Terminal delivery disposition (`Acknowledged` or `TerminallyRefused`).
    #[must_use]
    pub const fn disposition(&self) -> OutboxDeliveryDisposition {
        self.disposition
    }

    /// Zero-based leaf position inside the append-only settled outbox MMR.
    #[must_use]
    pub const fn mmr_leaf_index(&self) -> u64 {
        self.mmr_leaf_index
    }

    /// Canonical sorted unique forge streams present in `payload_root`.
    #[must_use]
    pub fn streams(&self) -> &[AsciiSlug] {
        &self.streams
    }

    /// Whether `stream` is listed in this entry's canonical stream set.
    #[must_use]
    pub fn contains_stream(&self, stream: AsciiSlug) -> bool {
        self.streams
            .binary_search_by(|candidate| compare_slug(*candidate, stream))
            .is_ok()
    }
}

/// Inclusion proof binding one [`CanonicalOutboxSettledEntry`] to a
/// [`CanonicalOutboxCompactionCheckpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxSettledMmrProof {
    leaf_index: u64,
    peak_index: u8,
    siblings: Vec<Digest>,
}

impl OutboxSettledMmrProof {
    /// Creates a bounded MMR inclusion proof.
    ///
    /// # Errors
    ///
    /// Refuses proofs deeper than `MAX_OUTBOX_MMR_PEAKS`.
    pub fn try_new(
        leaf_index: u64,
        peak_index: u8,
        siblings: Vec<Digest>,
    ) -> Result<Self, CodecRefusal> {
        if usize::from(peak_index) >= MAX_OUTBOX_MMR_PEAKS || siblings.len() > MAX_OUTBOX_MMR_PEAKS
        {
            return Err(CodecRefusal::CountBoundExceeded {
                field: "mmr_proof_siblings",
                observed: u64::try_from(siblings.len()).unwrap_or(u64::MAX),
                limit: u64::try_from(MAX_OUTBOX_MMR_PEAKS).unwrap_or(u64::MAX),
            });
        }
        Ok(Self {
            leaf_index,
            peak_index,
            siblings,
        })
    }

    /// Zero-based MMR leaf position.
    #[must_use]
    pub const fn leaf_index(&self) -> u64 {
        self.leaf_index
    }

    /// Zero-based peak slot in `checkpoint.mmr_peaks()` owning this leaf.
    #[must_use]
    pub const fn peak_index(&self) -> u8 {
        self.peak_index
    }

    /// Sibling hashes ordered from height `0` (leaf sibling) upward.
    #[must_use]
    pub fn siblings(&self) -> &[Digest] {
        &self.siblings
    }
}

/// Computes the domain-separated SHA-256 MMR leaf digest for one settled entry.
pub fn outbox_settled_mmr_leaf_digest(
    repository_id: RepositoryId,
    entry: &CanonicalOutboxSettledEntry,
) -> Result<Digest, CodecRefusal> {
    validate_terminal_disposition(entry.disposition, 0)?;
    let mut enc = Encoder::new();
    enc.write_opaque_id(repository_id.as_bytes());
    enc.write_bytes("outbox_delivery_key", entry.delivery_key.as_bytes())?;
    enc.write_bytes("outbox_effect_class", entry.effect_class.as_bytes())?;
    enc.write_bytes("outbox_destination", entry.destination.as_bytes())?;
    enc.write_digest(&entry.payload_root)?;
    enc.write_internal_object_id(entry.tx_id.as_internal_object_id())?;
    enc.write_option(entry.predecessor_rcr_id.as_ref(), |out, rcr_id| {
        out.write_internal_object_id(rcr_id.as_internal_object_id())
    })?;
    enc.write_digest(&entry.terminal_effect_state_root)?;
    enc.write_digest(&entry.delivery_receipt_root)?;
    enc.write_scalar(terminal_disposition_tag(entry.disposition));
    enc.write_scalar(entry.mmr_leaf_index);
    enc.write_scalar(u32::try_from(entry.streams.len()).map_err(|_| {
        CodecRefusal::CountBoundExceeded {
            field: "settled_entry_streams",
            observed: u64::try_from(entry.streams.len()).unwrap_or(u64::MAX),
            limit: u64::from(u32::MAX),
        }
    })?);
    for stream in &entry.streams {
        enc.write_bytes("forge_stream", stream.as_bytes())?;
    }
    let payload = enc.into_bytes();
    let mut preimage = Vec::with_capacity(MMR_LEAF_DOMAIN.len() + payload.len());
    preimage.extend_from_slice(MMR_LEAF_DOMAIN);
    preimage.extend_from_slice(&payload);
    Ok(sha256_canonical_digest(&preimage))
}

/// Computes the domain-separated SHA-256 internal MMR node digest at `height`.
#[must_use]
pub fn outbox_settled_mmr_node_digest(height: u8, left: Digest, right: Digest) -> Digest {
    let mut preimage = Vec::with_capacity(MMR_NODE_DOMAIN.len() + 1 + 80);
    preimage.extend_from_slice(MMR_NODE_DOMAIN);
    preimage.push(height);
    write_digest_raw(&mut preimage, &left);
    write_digest_raw(&mut preimage, &right);
    sha256_canonical_digest(&preimage)
}

/// Computes the domain-separated bagged MMR root over `(settled_count, peaks)`.
#[must_use]
pub fn outbox_settled_mmr_bag_peaks(settled_count: u64, peaks: &[Digest]) -> Digest {
    let mut preimage = Vec::with_capacity(MMR_ROOT_DOMAIN.len() + 12 + peaks.len() * 40);
    preimage.extend_from_slice(MMR_ROOT_DOMAIN);
    preimage.extend_from_slice(&settled_count.to_be_bytes());
    let len = u32::try_from(peaks.len()).unwrap_or(u32::MAX);
    preimage.extend_from_slice(&len.to_be_bytes());
    for peak in peaks {
        write_digest_raw(&mut preimage, peak);
    }
    sha256_canonical_digest(&preimage)
}

/// Appends one leaf digest onto an existing `(settled_count, peaks)` frontier.
///
/// Peaks are ordered from highest subtree height to lowest, matching the `1`
/// bits of `settled_count` from MSB to LSB.
///
/// # Errors
///
/// Refuses invalid peak counts or `u64::MAX` overflow.
pub fn mmr_append_peaks(
    settled_count: u64,
    peaks: &[Digest],
    leaf_digest: Digest,
) -> Result<(u64, Vec<Digest>), CodecRefusal> {
    validate_peak_count(settled_count, peaks.len())?;
    let next_count = settled_count
        .checked_add(1)
        .ok_or(CodecRefusal::ValueUnrepresentable {
            field: "settled_count",
            observed: settled_count,
            limit: u64::MAX - 1,
        })?;
    let mut next_peaks = peaks.to_vec();
    let mut carry = leaf_digest;
    let mut height: u8 = 0;
    let mut bit_cursor = settled_count;
    while (bit_cursor & 1) == 1 {
        let left = next_peaks.pop().ok_or(CodecRefusal::ValueUnrepresentable {
            field: "mmr_peaks",
            observed: 0,
            limit: u64::from(settled_count.count_ones()),
        })?;
        carry = outbox_settled_mmr_node_digest(height, left, carry);
        height = height
            .checked_add(1)
            .ok_or(CodecRefusal::ValueUnrepresentable {
                field: "mmr_height",
                observed: u64::from(height),
                limit: u64::from(u8::MAX),
            })?;
        bit_cursor >>= 1;
    }
    next_peaks.push(carry);
    Ok((next_count, next_peaks))
}

fn validate_peak_count(settled_count: u64, peak_len: usize) -> Result<(), CodecRefusal> {
    let expected = usize::try_from(settled_count.count_ones()).unwrap_or(usize::MAX);
    if peak_len > MAX_OUTBOX_MMR_PEAKS {
        return Err(CodecRefusal::CountBoundExceeded {
            field: "mmr_peaks",
            observed: u64::try_from(peak_len).unwrap_or(u64::MAX),
            limit: u64::try_from(MAX_OUTBOX_MMR_PEAKS).unwrap_or(u64::MAX),
        });
    }
    if peak_len != expected {
        return Err(CodecRefusal::ValueUnrepresentable {
            field: "mmr_peaks",
            observed: u64::try_from(peak_len).unwrap_or(u64::MAX),
            limit: u64::try_from(expected).unwrap_or(u64::MAX),
        });
    }
    Ok(())
}

/// Locate the owning `(peak_index, peak_height, peak_leaf_start)` for `leaf_index`.
fn locate_peak_for_leaf(settled_count: u64, leaf_index: u64) -> Option<(usize, u8, u64)> {
    if leaf_index >= settled_count {
        return None;
    }
    let mut offset = 0_u64;
    let mut peak_index = 0_usize;
    for bit in (0_u32..64).rev() {
        if ((settled_count >> bit) & 1) == 0 {
            continue;
        }
        let span = 1_u64 << bit;
        let end = offset.checked_add(span)?;
        if leaf_index < end {
            return Some((peak_index, bit as u8, offset));
        }
        offset = end;
        peak_index += 1;
    }
    None
}

/// Verifies an $O(\log n)$ MMR inclusion proof against a compaction checkpoint.
pub fn verify_outbox_settled_mmr_proof(
    repository_id: RepositoryId,
    entry: &CanonicalOutboxSettledEntry,
    proof: &OutboxSettledMmrProof,
    checkpoint: &CanonicalOutboxCompactionCheckpoint,
) -> Result<bool, CodecRefusal> {
    if proof.leaf_index != entry.mmr_leaf_index {
        return Ok(false);
    }
    let expected_bag =
        outbox_settled_mmr_bag_peaks(checkpoint.settled_count(), checkpoint.mmr_peaks());
    if expected_bag != checkpoint.mmr_root() {
        return Ok(false);
    }
    let Some((peak_index, height, peak_start)) =
        locate_peak_for_leaf(checkpoint.settled_count(), entry.mmr_leaf_index)
    else {
        return Ok(false);
    };
    if usize::from(proof.peak_index) != peak_index
        || proof.siblings.len() != usize::from(height)
        || peak_index >= checkpoint.mmr_peaks().len()
    {
        return Ok(false);
    }
    let local = entry.mmr_leaf_index - peak_start;
    let mut current = outbox_settled_mmr_leaf_digest(repository_id, entry)?;
    for (level, sibling) in proof.siblings.iter().enumerate() {
        let level_u8 = u8::try_from(level).map_err(|_| CodecRefusal::CountBoundExceeded {
            field: "mmr_proof_siblings",
            observed: u64::try_from(level).unwrap_or(u64::MAX),
            limit: u64::from(u8::MAX),
        })?;
        current = if ((local >> level) & 1) == 0 {
            outbox_settled_mmr_node_digest(level_u8, current, *sibling)
        } else {
            outbox_settled_mmr_node_digest(level_u8, *sibling, current)
        };
    }
    Ok(current == checkpoint.mmr_peaks()[peak_index])
}

/// Compact `O(log n)` MMR checkpoint committed inside `CanonicalOutboxStateV2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalOutboxCompactionCheckpoint {
    settled_count: u64,
    mmr_peaks: Vec<Digest>,
    mmr_root: Digest,
    latest_chunk_root: Digest,
    chunk_count: u64,
    predecessor_chunk_root: Option<Digest>,
}

impl CanonicalOutboxCompactionCheckpoint {
    /// Constructs and validates one canonical compaction checkpoint.
    ///
    /// # Errors
    ///
    /// Refuses zero counts, invalid peak counts, mismatched `mmr_root`, or
    /// inconsistent `chunk_count` / `predecessor_chunk_root` linkage.
    pub fn try_new(
        settled_count: u64,
        mmr_peaks: Vec<Digest>,
        mmr_root: Digest,
        latest_chunk_root: Digest,
        chunk_count: u64,
        predecessor_chunk_root: Option<Digest>,
    ) -> Result<Self, CodecRefusal> {
        if settled_count == 0 {
            return Err(CodecRefusal::VariantUnknown {
                field: "settled_count",
                observed: 0,
                offset: 0,
            });
        }
        if chunk_count == 0 {
            return Err(CodecRefusal::VariantUnknown {
                field: "chunk_count",
                observed: 0,
                offset: 0,
            });
        }
        if (chunk_count == 1) != predecessor_chunk_root.is_none() {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "predecessor_chunk_root",
                observed: chunk_count,
                limit: 1,
            });
        }
        validate_peak_count(settled_count, mmr_peaks.len())?;
        let expected_root = outbox_settled_mmr_bag_peaks(settled_count, &mmr_peaks);
        if mmr_root != expected_root {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "mmr_root",
                observed: settled_count,
                limit: settled_count,
            });
        }
        Ok(Self {
            settled_count,
            mmr_peaks,
            mmr_root,
            latest_chunk_root,
            chunk_count,
            predecessor_chunk_root,
        })
    }

    /// Total settled outbox deliveries folded into the MMR.
    #[must_use]
    pub const fn settled_count(&self) -> u64 {
        self.settled_count
    }

    /// Current MMR peaks ordered from highest subtree height to lowest.
    #[must_use]
    pub fn mmr_peaks(&self) -> &[Digest] {
        &self.mmr_peaks
    }

    /// Domain-separated bagged MMR root over `(settled_count, mmr_peaks)`.
    #[must_use]
    pub const fn mmr_root(&self) -> Digest {
        self.mmr_root
    }

    /// Content-addressed root of the most recently compacted chunk.
    #[must_use]
    pub const fn latest_chunk_root(&self) -> Digest {
        self.latest_chunk_root
    }

    /// Total number of compacted chunks (`>= 1`).
    #[must_use]
    pub const fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    /// Root of the previous chunk (`None` iff `chunk_count == 1`).
    #[must_use]
    pub const fn predecessor_chunk_root(&self) -> Option<Digest> {
        self.predecessor_chunk_root
    }

    pub(crate) fn write_into(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_scalar(self.settled_count);
        write_peak_vec(out, "mmr_peaks", &self.mmr_peaks)?;
        out.write_digest(&self.mmr_root)?;
        out.write_digest(&self.latest_chunk_root)?;
        out.write_scalar(self.chunk_count);
        out.write_option(self.predecessor_chunk_root.as_ref(), Encoder::write_digest)
    }

    pub(crate) fn read_from(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let settled_count = input.read_scalar::<u64>("settled_count")?;
        let mmr_peaks = read_peak_vec(input, "mmr_peaks")?;
        let mmr_root = input.read_digest()?;
        let latest_chunk_root = input.read_digest()?;
        let chunk_count = input.read_scalar::<u64>("chunk_count")?;
        let predecessor_chunk_root =
            input.read_option("predecessor_chunk_root", Decoder::read_digest)?;
        Self::try_new(
            settled_count,
            mmr_peaks,
            mmr_root,
            latest_chunk_root,
            chunk_count,
            predecessor_chunk_root,
        )
    }
}

/// Immutable chunk of settled outbox deliveries folded into the canonical MMR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalOutboxSettledChunk {
    repository_id: RepositoryId,
    chunk_ordinal: u64,
    predecessor_settled_count: u64,
    predecessor_mmr_peaks: Vec<Digest>,
    predecessor_chunk_root: Option<Digest>,
    entries: Vec<CanonicalOutboxSettledEntry>,
    resulting_mmr_peaks: Vec<Digest>,
    resulting_mmr_root: Digest,
}

impl CanonicalOutboxSettledChunk {
    /// Builds and cryptographically folds one settled compaction chunk.
    ///
    /// Entries are sorted canonically by `delivery_key`; MMR folding applies
    /// them in exact ascending `mmr_leaf_index` order covering
    /// `predecessor_settled_count .. predecessor_settled_count + entries.len()`.
    ///
    /// # Errors
    ///
    /// Refuses empty/oversized chunks, duplicate delivery keys, non-contiguous
    /// MMR leaf indexes, or invalid predecessor linkage.
    pub fn try_new(
        repository_id: RepositoryId,
        chunk_ordinal: u64,
        predecessor_settled_count: u64,
        predecessor_mmr_peaks: Vec<Digest>,
        predecessor_chunk_root: Option<Digest>,
        mut entries: Vec<CanonicalOutboxSettledEntry>,
    ) -> Result<Self, CodecRefusal> {
        if chunk_ordinal == 0 {
            return Err(CodecRefusal::VariantUnknown {
                field: "chunk_ordinal",
                observed: 0,
                offset: 0,
            });
        }
        if (chunk_ordinal == 1) != predecessor_chunk_root.is_none() {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "predecessor_chunk_root",
                observed: chunk_ordinal,
                limit: 1,
            });
        }
        if (chunk_ordinal == 1) != (predecessor_settled_count == 0) {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "predecessor_settled_count",
                observed: predecessor_settled_count,
                limit: 0,
            });
        }
        validate_peak_count(predecessor_settled_count, predecessor_mmr_peaks.len())?;
        if entries.is_empty() {
            return Err(CodecRefusal::VariantUnknown {
                field: "settled_chunk_entries",
                observed: 0,
                offset: 0,
            });
        }
        if entries.len() > MAX_OUTBOX_SETTLED_CHUNK_ENTRIES {
            return Err(CodecRefusal::CountBoundExceeded {
                field: "settled_chunk_entries",
                observed: u64::try_from(entries.len()).unwrap_or(u64::MAX),
                limit: u64::try_from(MAX_OUTBOX_SETTLED_CHUNK_ENTRIES).unwrap_or(u64::MAX),
            });
        }
        entries.sort_unstable_by(|a, b| compare_slug(a.delivery_key, b.delivery_key));
        for (index, pair) in entries.windows(2).enumerate() {
            if pair[0].delivery_key == pair[1].delivery_key {
                return Err(CodecRefusal::CollectionDuplicate {
                    field: "settled_chunk_entries",
                    index: u64::try_from(index + 1).unwrap_or(u64::MAX),
                    offset: 0,
                });
            }
        }
        let (resulting_count, resulting_mmr_peaks, resulting_mmr_root) = fold_chunk_mmr(
            repository_id,
            predecessor_settled_count,
            &predecessor_mmr_peaks,
            &entries,
        )?;
        debug_assert_eq!(
            resulting_count,
            predecessor_settled_count + u64::try_from(entries.len()).unwrap_or(0)
        );
        Ok(Self {
            repository_id,
            chunk_ordinal,
            predecessor_settled_count,
            predecessor_mmr_peaks,
            predecessor_chunk_root,
            entries,
            resulting_mmr_peaks,
            resulting_mmr_root,
        })
    }

    /// Repository namespace.
    #[must_use]
    pub const fn repository_id(&self) -> RepositoryId {
        self.repository_id
    }

    /// One-based sequential chunk ordinal.
    #[must_use]
    pub const fn chunk_ordinal(&self) -> u64 {
        self.chunk_ordinal
    }

    /// Settled count before this chunk.
    #[must_use]
    pub const fn predecessor_settled_count(&self) -> u64 {
        self.predecessor_settled_count
    }

    /// Settled count after this chunk.
    #[must_use]
    pub fn resulting_settled_count(&self) -> u64 {
        self.predecessor_settled_count + u64::try_from(self.entries.len()).unwrap_or(0)
    }

    /// MMR peaks before this chunk.
    #[must_use]
    pub fn predecessor_mmr_peaks(&self) -> &[Digest] {
        &self.predecessor_mmr_peaks
    }

    /// Previous chunk root (`None` iff `chunk_ordinal == 1`).
    #[must_use]
    pub const fn predecessor_chunk_root(&self) -> Option<Digest> {
        self.predecessor_chunk_root
    }

    /// Settled entries in canonical `delivery_key` order.
    #[must_use]
    pub fn entries(&self) -> &[CanonicalOutboxSettledEntry] {
        &self.entries
    }

    /// Looks up one settled entry by delivery key in `O(log n)`.
    #[must_use]
    pub fn entry(&self, delivery_key: AsciiSlug) -> Option<&CanonicalOutboxSettledEntry> {
        self.entries
            .binary_search_by(|entry| compare_slug(entry.delivery_key, delivery_key))
            .ok()
            .map(|index| &self.entries[index])
    }

    /// Resulting MMR peaks after folding this chunk.
    #[must_use]
    pub fn resulting_mmr_peaks(&self) -> &[Digest] {
        &self.resulting_mmr_peaks
    }

    /// Resulting bagged MMR root after folding this chunk.
    #[must_use]
    pub const fn resulting_mmr_root(&self) -> Digest {
        self.resulting_mmr_root
    }

    /// Deterministic authenticated body root.
    ///
    /// # Errors
    ///
    /// Refuses canonical encoding or identity derivation failure.
    pub fn root(&self) -> Result<Digest, CodecRefusal> {
        let identity = body_id(&CryptoBodyIdentity, self)?;
        Ok(Digest::new(identity.algorithm(), *identity.digest()))
    }

    /// Derives the exact compaction checkpoint pointing at this chunk.
    ///
    /// # Errors
    ///
    /// Refuses root computation or checkpoint validation failure.
    pub fn checkpoint(&self) -> Result<CanonicalOutboxCompactionCheckpoint, CodecRefusal> {
        CanonicalOutboxCompactionCheckpoint::try_new(
            self.resulting_settled_count(),
            self.resulting_mmr_peaks.clone(),
            self.resulting_mmr_root,
            self.root()?,
            self.chunk_ordinal,
            self.predecessor_chunk_root,
        )
    }

    /// Generates an $O(\log n)$ MMR inclusion proof for `delivery_key` against
    /// this chunk's resulting checkpoint.
    ///
    /// # Errors
    ///
    /// Refuses hashing or proof-depth failure.
    pub fn proof_for(
        &self,
        delivery_key: AsciiSlug,
    ) -> Result<Option<OutboxSettledMmrProof>, CodecRefusal> {
        let Some(target) = self.entry(delivery_key) else {
            return Ok(None);
        };
        let target_leaf = target.mmr_leaf_index;
        let resulting_count = self.resulting_settled_count();
        let Some((peak_index, height, peak_start)) =
            locate_peak_for_leaf(resulting_count, target_leaf)
        else {
            return Ok(None);
        };
        let mut by_leaf: Vec<&CanonicalOutboxSettledEntry> = self.entries.iter().collect();
        by_leaf.sort_unstable_by_key(|entry| entry.mmr_leaf_index);
        let mut siblings = Vec::with_capacity(usize::from(height));
        let mut peaks: Vec<(u8, u64, Digest)> = Vec::with_capacity(MAX_OUTBOX_MMR_PEAKS);
        let mut pred_offset = 0_u64;
        let mut pred_peak_iter = self.predecessor_mmr_peaks.iter();
        for bit in (0_u32..64).rev() {
            if ((self.predecessor_settled_count >> bit) & 1) == 0 {
                continue;
            }
            let digest = *pred_peak_iter
                .next()
                .ok_or(CodecRefusal::ValueUnrepresentable {
                    field: "predecessor_mmr_peaks",
                    observed: 0,
                    limit: 1,
                })?;
            peaks.push((bit as u8, pred_offset, digest));
            pred_offset = pred_offset.checked_add(1_u64 << bit).ok_or(
                CodecRefusal::ValueUnrepresentable {
                    field: "predecessor_settled_count",
                    observed: pred_offset,
                    limit: u64::MAX,
                },
            )?;
        }

        // Re-execute the binary-carry MMR fold while recording every sibling
        // paired with the subtree covering `target_leaf`.
        let mut count = self.predecessor_settled_count;
        for entry in by_leaf {
            let leaf_idx = entry.mmr_leaf_index;
            let mut carry_digest = outbox_settled_mmr_leaf_digest(self.repository_id, entry)?;
            let mut carry_start = leaf_idx;
            let mut carry_height: u8 = 0;
            let mut bit_cursor = count;
            while (bit_cursor & 1) == 1 {
                let (left_h, left_start, left_digest) =
                    peaks.pop().ok_or(CodecRefusal::ValueUnrepresentable {
                        field: "mmr_peaks",
                        observed: 0,
                        limit: 1,
                    })?;
                debug_assert_eq!(left_h, carry_height);
                let span = 1_u64 << carry_height;
                let left_contains_target =
                    target_leaf >= left_start && target_leaf < left_start + span;
                let right_contains_target =
                    target_leaf >= carry_start && target_leaf < carry_start + span;
                if left_contains_target {
                    siblings.push(carry_digest);
                } else if right_contains_target {
                    siblings.push(left_digest);
                }
                carry_digest =
                    outbox_settled_mmr_node_digest(carry_height, left_digest, carry_digest);
                carry_start = left_start;
                carry_height =
                    carry_height
                        .checked_add(1)
                        .ok_or(CodecRefusal::ValueUnrepresentable {
                            field: "mmr_height",
                            observed: u64::from(carry_height),
                            limit: u64::from(u8::MAX),
                        })?;
                bit_cursor >>= 1;
            }
            peaks.push((carry_height, carry_start, carry_digest));
            count = count
                .checked_add(1)
                .ok_or(CodecRefusal::ValueUnrepresentable {
                    field: "settled_count",
                    observed: count,
                    limit: u64::MAX - 1,
                })?;
        }
        debug_assert_eq!(peaks[peak_index].1, peak_start);
        let peak_index_u8 =
            u8::try_from(peak_index).map_err(|_| CodecRefusal::CountBoundExceeded {
                field: "mmr_peaks",
                observed: u64::try_from(peak_index).unwrap_or(u64::MAX),
                limit: u64::from(u8::MAX),
            })?;
        Ok(Some(OutboxSettledMmrProof::try_new(
            target_leaf,
            peak_index_u8,
            siblings,
        )?))
    }
}

fn fold_chunk_mmr(
    repository_id: RepositoryId,
    predecessor_settled_count: u64,
    predecessor_mmr_peaks: &[Digest],
    entries: &[CanonicalOutboxSettledEntry],
) -> Result<(u64, Vec<Digest>, Digest), CodecRefusal> {
    let mut by_leaf: Vec<&CanonicalOutboxSettledEntry> = entries.iter().collect();
    by_leaf.sort_unstable_by_key(|entry| entry.mmr_leaf_index);
    let mut count = predecessor_settled_count;
    let mut peaks = predecessor_mmr_peaks.to_vec();
    for entry in by_leaf {
        if entry.mmr_leaf_index != count {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "mmr_leaf_index",
                observed: entry.mmr_leaf_index,
                limit: count,
            });
        }
        let leaf = outbox_settled_mmr_leaf_digest(repository_id, entry)?;
        let (next_count, next_peaks) = mmr_append_peaks(count, &peaks, leaf)?;
        count = next_count;
        peaks = next_peaks;
    }
    let root = outbox_settled_mmr_bag_peaks(count, &peaks);
    Ok((count, peaks, root))
}

impl CanonicalBody for CanonicalOutboxSettledChunk {
    const DOMAIN: DomainTag = STATE_DOMAIN;
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("outbox-settled-chunk");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_opaque_id(self.repository_id.as_bytes());
        out.write_scalar(self.chunk_ordinal);
        out.write_scalar(self.predecessor_settled_count);
        write_peak_vec(out, "predecessor_mmr_peaks", &self.predecessor_mmr_peaks)?;
        out.write_option(self.predecessor_chunk_root.as_ref(), Encoder::write_digest)?;
        let values: Vec<(AsciiSlug, &CanonicalOutboxSettledEntry)> = self
            .entries
            .iter()
            .map(|entry| (entry.delivery_key, entry))
            .collect();
        out.write_canonical_map(
            "settled_chunk_entries",
            &values,
            |out, delivery_key| out.write_bytes("outbox_delivery_key", delivery_key.as_bytes()),
            |out, entry| {
                validate_terminal_disposition(entry.disposition, 0)?;
                out.write_bytes("outbox_effect_class", entry.effect_class.as_bytes())?;
                out.write_bytes("outbox_destination", entry.destination.as_bytes())?;
                out.write_digest(&entry.payload_root)?;
                out.write_internal_object_id(entry.tx_id.as_internal_object_id())?;
                out.write_option(entry.predecessor_rcr_id.as_ref(), |out, rcr_id| {
                    out.write_internal_object_id(rcr_id.as_internal_object_id())
                })?;
                out.write_digest(&entry.terminal_effect_state_root)?;
                out.write_digest(&entry.delivery_receipt_root)?;
                out.write_scalar(terminal_disposition_tag(entry.disposition));
                out.write_scalar(entry.mmr_leaf_index);
                if entry.streams.len() > MAX_OUTBOX_SETTLED_ENTRY_STREAMS {
                    return Err(CodecRefusal::CountBoundExceeded {
                        field: "settled_entry_streams",
                        observed: u64::try_from(entry.streams.len()).unwrap_or(u64::MAX),
                        limit: u64::try_from(MAX_OUTBOX_SETTLED_ENTRY_STREAMS).unwrap_or(u64::MAX),
                    });
                }
                let stream_count = u32::try_from(entry.streams.len()).unwrap_or(u32::MAX);
                out.write_scalar(stream_count);
                for stream in &entry.streams {
                    out.write_bytes("forge_stream", stream.as_bytes())?;
                }
                Ok(())
            },
        )?;
        write_peak_vec(out, "resulting_mmr_peaks", &self.resulting_mmr_peaks)?;
        out.write_digest(&self.resulting_mmr_root)
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let repository_id = RepositoryId::from_bytes(input.read_opaque_id("repository_id")?);
        let chunk_ordinal = input.read_scalar::<u64>("chunk_ordinal")?;
        let predecessor_settled_count = input.read_scalar::<u64>("predecessor_settled_count")?;
        let predecessor_mmr_peaks = read_peak_vec(input, "predecessor_mmr_peaks")?;
        let predecessor_chunk_root =
            input.read_option("predecessor_chunk_root", Decoder::read_digest)?;
        let raw_entries = read_settled_entry_map(input)?;
        let declared_peaks = read_peak_vec(input, "resulting_mmr_peaks")?;
        let declared_root = input.read_digest()?;
        let chunk = Self::try_new(
            repository_id,
            chunk_ordinal,
            predecessor_settled_count,
            predecessor_mmr_peaks,
            predecessor_chunk_root,
            raw_entries,
        )?;
        if chunk.resulting_mmr_peaks != declared_peaks || chunk.resulting_mmr_root != declared_root
        {
            return Err(CodecRefusal::ValueUnrepresentable {
                field: "resulting_mmr_root",
                observed: chunk.resulting_settled_count(),
                limit: chunk.resulting_settled_count(),
            });
        }
        Ok(chunk)
    }
}

fn write_peak_vec(
    out: &mut Encoder,
    field: &'static str,
    peaks: &[Digest],
) -> Result<(), CodecRefusal> {
    if peaks.len() > MAX_OUTBOX_MMR_PEAKS {
        return Err(CodecRefusal::CountBoundExceeded {
            field,
            observed: u64::try_from(peaks.len()).unwrap_or(u64::MAX),
            limit: u64::try_from(MAX_OUTBOX_MMR_PEAKS).unwrap_or(u64::MAX),
        });
    }
    let count = u32::try_from(peaks.len()).unwrap_or(u32::MAX);
    out.write_scalar(count);
    for peak in peaks {
        out.write_digest(peak)?;
    }
    Ok(())
}

fn read_peak_vec(
    input: &mut Decoder<'_>,
    field: &'static str,
) -> Result<Vec<Digest>, CodecRefusal> {
    let declared = u64::from(input.read_scalar::<u32>(field)?);
    let permanent = u64::try_from(MAX_OUTBOX_MMR_PEAKS).unwrap_or(u64::MAX);
    let limit = input.limits().elements.min(permanent);
    if declared > limit {
        return Err(CodecRefusal::CountBoundExceeded {
            field,
            observed: declared,
            limit,
        });
    }
    let count = usize::try_from(declared).map_err(|_| CodecRefusal::CountBoundExceeded {
        field,
        observed: declared,
        limit,
    })?;
    let mut peaks = Vec::with_capacity(count);
    for _ in 0..count {
        peaks.push(input.read_digest()?);
    }
    Ok(peaks)
}

fn read_settled_entry_map(
    input: &mut Decoder<'_>,
) -> Result<Vec<CanonicalOutboxSettledEntry>, CodecRefusal> {
    let collection_offset = input.offset();
    let declared = u64::from(input.read_scalar::<u32>("settled_chunk_entries")?);
    let permanent = u64::try_from(MAX_OUTBOX_SETTLED_CHUNK_ENTRIES).unwrap_or(u64::MAX);
    let limit = input.limits().elements.min(permanent);
    if declared > limit {
        return Err(CodecRefusal::CountBoundExceeded {
            field: "settled_chunk_entries",
            observed: declared,
            limit,
        });
    }
    let available = u64::try_from(input.remaining()).unwrap_or(u64::MAX);
    if declared > available {
        return Err(CodecRefusal::CountBoundExceeded {
            field: "settled_chunk_entries",
            observed: declared,
            limit: available,
        });
    }
    let count = usize::try_from(declared).map_err(|_| CodecRefusal::CountBoundExceeded {
        field: "settled_chunk_entries",
        observed: declared,
        limit,
    })?;
    let mut entries = Vec::with_capacity(count);
    let mut previous_key: Option<AsciiSlug> = None;
    for index in 0..count {
        let delivery_key = AsciiSlug::try_new(
            "outbox_delivery_key",
            input.read_bytes("outbox_delivery_key")?,
        )
        .map_err(CodecRefusal::from)?;
        if let Some(prev) = previous_key {
            let idx = u64::try_from(index).unwrap_or(u64::MAX);
            match compare_slug(prev, delivery_key) {
                Ordering::Equal => {
                    return Err(CodecRefusal::CollectionDuplicate {
                        field: "settled_chunk_entries",
                        index: idx,
                        offset: collection_offset,
                    });
                }
                Ordering::Greater => {
                    return Err(CodecRefusal::CollectionUnordered {
                        field: "settled_chunk_entries",
                        index: idx,
                        offset: collection_offset,
                    });
                }
                Ordering::Less => {}
            }
        }
        previous_key = Some(delivery_key);
        let effect_class = AsciiSlug::try_new(
            "outbox_effect_class",
            input.read_bytes("outbox_effect_class")?,
        )
        .map_err(CodecRefusal::from)?;
        let destination = AsciiSlug::try_new(
            "outbox_destination",
            input.read_bytes("outbox_destination")?,
        )
        .map_err(CodecRefusal::from)?;
        let payload_root = input.read_digest()?;
        let tx_id = TxId::from_internal_object_id(input.read_internal_object_id()?)
            .map_err(CodecRefusal::from)?;
        let predecessor_rcr_id = input.read_option("predecessor_rcr_id", |input| {
            RepositoryCommitId::from_internal_object_id(input.read_internal_object_id()?)
                .map_err(CodecRefusal::from)
        })?;
        let terminal_effect_state_root = input.read_digest()?;
        let delivery_receipt_root = input.read_digest()?;
        let disposition = read_terminal_disposition(input)?;
        let mmr_leaf_index = input.read_scalar::<u64>("mmr_leaf_index")?;
        let streams_offset = input.offset();
        let stream_declared = u64::from(input.read_scalar::<u32>("settled_entry_streams")?);
        let stream_limit = u64::try_from(MAX_OUTBOX_SETTLED_ENTRY_STREAMS).unwrap_or(u64::MAX);
        if stream_declared > stream_limit {
            return Err(CodecRefusal::CountBoundExceeded {
                field: "settled_entry_streams",
                observed: stream_declared,
                limit: stream_limit,
            });
        }
        let stream_count =
            usize::try_from(stream_declared).map_err(|_| CodecRefusal::CountBoundExceeded {
                field: "settled_entry_streams",
                observed: stream_declared,
                limit: stream_limit,
            })?;
        let mut streams = Vec::with_capacity(stream_count);
        let mut previous_stream: Option<AsciiSlug> = None;
        for s_index in 0..stream_count {
            let stream = AsciiSlug::try_new("forge_stream", input.read_bytes("forge_stream")?)
                .map_err(CodecRefusal::from)?;
            if let Some(prev_s) = previous_stream {
                let s_idx = u64::try_from(s_index).unwrap_or(u64::MAX);
                match compare_slug(prev_s, stream) {
                    Ordering::Equal => {
                        return Err(CodecRefusal::CollectionDuplicate {
                            field: "settled_entry_streams",
                            index: s_idx,
                            offset: streams_offset,
                        });
                    }
                    Ordering::Greater => {
                        return Err(CodecRefusal::CollectionUnordered {
                            field: "settled_entry_streams",
                            index: s_idx,
                            offset: streams_offset,
                        });
                    }
                    Ordering::Less => {}
                }
            }
            previous_stream = Some(stream);
            streams.push(stream);
        }
        entries.push(CanonicalOutboxSettledEntry {
            delivery_key,
            effect_class,
            destination,
            payload_root,
            tx_id,
            predecessor_rcr_id,
            terminal_effect_state_root,
            delivery_receipt_root,
            disposition,
            mmr_leaf_index,
            streams,
        });
    }
    Ok(entries)
}
