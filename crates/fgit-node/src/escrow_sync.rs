//! `L4` Durable Escrow Quota Crash-Recovery & Multi-Cell Merkle-Interval WAN
//! Sync Driver (`frankengit-k1hfq`).
//!
//! Composes:
//! * Pure-`L0` [`fgit_resource::quota::escrow`] (disjoint per-cell bounded
//!   counters with two-phase reserve/commit/abort lease transfers and
//!   mathematical `Σ local_used_i <= global_quota` conservation under WAN
//!   partition);
//! * `L2` [`fgit_authority::merkle_interval`] (`O(d log(N/d))` shift-independent
//!   Merkle-Interval anti-entropy over raw non-UTF-8 Git refs across SHA-1 &
//!   SHA-256 with strict anti-rollback);
//! * Durable [`FsqliteAuthorityStore`] persistence for cell escrow checkpoints
//!   so a `SIGKILL`/crash can NEVER reset `local_used_i` to `0`;
//! * `A11` [`GalaxyBrainCard`] (`posterior_core` / `escrow_ledger`) and
//!   canonical `frankengit.e2e.v1` NDJSON telemetry receipts.

use core::fmt;
use std::collections::BTreeMap;

use fgit_authority::merkle_interval::{
    AntiEntropyRefusal, MerkleIntervalTree, MerkleSyncMetrics, ReconciliationConfig,
    ReconciliationReport, apply_reconciliation, reconcile_merkle_intervals,
};
use fgit_authority::{
    AsyncAuthorityStore, AuthorityFailure, AuthorityVersionToken, CasOutcome, HeadInit, HeadKey,
    HeadRead, ImmutableKey, ImmutableRead, PutOutcome,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_crypto::sha256_digest;
use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, CardScalar, GalaxyBrainCard, GalaxyBrainCardSpec,
    GalaxyBrainRefusal,
};
use fgit_resource::quota::escrow::{
    AuthorityEscrowLedger, AuthorityEscrowSnapshot, CellId, EscrowMode, EscrowPolicy,
    EscrowRefusal, LeaseState, LocalCellEscrow, LocalDebitReceipt, MAX_ESCROW_CELLS,
    MAX_PENDING_TRANSFERS, PendingLeaseTransfer, ReservedLeaseTransfer, TransferSource,
};
use fgit_types::{GitHashAlgorithm, HeadGeneration, TenantId};
use fsqlite_types::cx::Cx as FsqliteCx;

/// Legacy magic header for v1 durable cell-escrow records (without `last_applied_transfer_id`).
const ESCROW_RECORD_MAGIC_V1: &[u8; 8] = b"FGESC001";

/// Magic header for canonical fixed-width v2 durable cell-escrow records.
const ESCROW_RECORD_MAGIC_V2: &[u8; 8] = b"FGESC002";

/// Fixed byte length of a v1 durable cell-escrow record (93 bytes).
const ESCROW_RECORD_LEN_V1: usize = 93;

/// Fixed byte length of a v2 durable cell-escrow record:
/// 8 (magic) + 16 (tenant) + 4 (cell_id) + 8 (granted) + 8 (local_used)
/// + 8 (commit_seq) + 8 (head_gen) + 1 (mode) + 8 (last_applied_transfer_id)
/// + 32 (sha256) = 101 bytes.
const ESCROW_RECORD_LEN: usize = 101;

/// Magic header for canonical durable authority-escrow ledger records.
const AUTHORITY_ESCROW_MAGIC: &[u8; 8] = b"FGAUT001";

/// Fixed header bytes before variable grant/pending lists in an authority record.
const AUTHORITY_HEADER_LEN: usize = 83;
const AUTHORITY_GRANT_ENTRY_LEN: usize = 12;
const AUTHORITY_PENDING_ENTRY_LEN: usize = 25;
const SHA256_LEN: usize = 32;

/// Typed fail-closed error for durable escrow persistence and WAN sync.
#[derive(Debug)]
pub enum EscrowSyncError {
    /// Underlying `L0` escrow conservation / exhaustion refusal.
    Escrow(EscrowRefusal),
    /// Underlying `L2` Merkle-Interval anti-entropy / anti-rollback refusal.
    AntiEntropy(AntiEntropyRefusal),
    /// Underlying durable `FsqliteAuthorityStore` error or ambiguity.
    Authority(AuthorityFailure),
    /// Persisted durable record was corrupted, truncated, mismatched, or
    /// missing while a non-zero cell escrow head existed (fails closed; NEVER
    /// resets `local_used_i` to `0`!).
    CorruptDurableState { reason: &'static str },
    /// Concurrent writer moved the durable cell-escrow head before CAS.
    ConcurrentHeadConflict,
    /// In-memory cell handle experienced an uncertain durable write and cannot
    /// be trusted as evidence or serve new mutations until refreshed from disk.
    AmbiguousCellState,
    /// Caller attempted to reopen an existing durable authority escrow ledger
    /// with a policy that disagrees with the persisted ledger's policy.
    PolicyMismatch {
        requested: EscrowPolicy,
        persisted: EscrowPolicy,
    },
    /// Invalid `A11` Galaxy-Brain card construction.
    GalaxyBrain(GalaxyBrainRefusal),
}

impl fmt::Display for EscrowSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Escrow(err) => write!(f, "escrow refusal: {err}"),
            Self::AntiEntropy(err) => write!(f, "merkle-interval refusal: {err}"),
            Self::Authority(err) => write!(f, "durable authority failure: {err:?}"),
            Self::CorruptDurableState { reason } => {
                write!(f, "corrupt durable escrow state (fail closed): {reason}")
            }
            Self::ConcurrentHeadConflict => f.write_str("concurrent cell-escrow head CAS conflict"),
            Self::AmbiguousCellState => f.write_str(
                "cell escrow handle has ambiguous state after an uncertain write; refresh_from_durable required",
            ),
            Self::PolicyMismatch {
                requested,
                persisted,
            } => write!(
                f,
                "durable authority escrow policy mismatch (requested {requested:?}, persisted {persisted:?})"
            ),
            Self::GalaxyBrain(err) => write!(f, "galaxy-brain card refusal: {err}"),
        }
    }
}

impl std::error::Error for EscrowSyncError {}

impl From<EscrowRefusal> for EscrowSyncError {
    fn from(value: EscrowRefusal) -> Self {
        Self::Escrow(value)
    }
}

impl From<AntiEntropyRefusal> for EscrowSyncError {
    fn from(value: AntiEntropyRefusal) -> Self {
        Self::AntiEntropy(value)
    }
}

impl From<AuthorityFailure> for EscrowSyncError {
    fn from(value: AuthorityFailure) -> Self {
        Self::Authority(value)
    }
}

impl From<GalaxyBrainRefusal> for EscrowSyncError {
    fn from(value: GalaxyBrainRefusal) -> Self {
        Self::GalaxyBrain(value)
    }
}

/// Canonical persisted snapshot of one cell's committed escrow ledger state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableEscrowCheckpoint {
    pub tenant: TenantId,
    pub cell_id: CellId,
    pub granted_budget: u64,
    pub local_used: u64,
    pub commit_seq: u64,
    pub head_generation: HeadGeneration,
    pub mode: EscrowMode,
    pub last_applied_transfer_id: u64,
}

impl DurableEscrowCheckpoint {
    /// Encodes the checkpoint into a deterministic 101-byte canonical `FGESC002`
    /// frame with a trailing SHA-256 commitment.
    #[must_use]
    pub fn encode(&self) -> [u8; ESCROW_RECORD_LEN] {
        let mut out = [0u8; ESCROW_RECORD_LEN];
        out[0..8].copy_from_slice(ESCROW_RECORD_MAGIC_V2);
        out[8..24].copy_from_slice(self.tenant.as_bytes());
        out[24..28].copy_from_slice(&self.cell_id.to_be_bytes());
        out[28..36].copy_from_slice(&self.granted_budget.to_be_bytes());
        out[36..44].copy_from_slice(&self.local_used.to_be_bytes());
        out[44..52].copy_from_slice(&self.commit_seq.to_be_bytes());
        out[52..60].copy_from_slice(&self.head_generation.get().to_be_bytes());
        out[60] = match self.mode {
            EscrowMode::EscrowEnabled => 1,
            EscrowMode::DirectAuthorityFallback => 2,
        };
        out[61..69].copy_from_slice(&self.last_applied_transfer_id.to_be_bytes());
        let digest = sha256_digest(&out[..69]);
        out[69..101].copy_from_slice(&digest);
        out
    }

    /// Decodes and authenticates a durable cell-escrow frame (`FGESC002` 101 B
    /// or backward-compatible `FGESC001` 93 B).
    ///
    /// # Errors
    ///
    /// Fails closed with [`EscrowSyncError::CorruptDurableState`] on length,
    /// magic, mode, generation, conservation (`local_used > granted_budget`),
    /// or SHA-256 digest mismatch.
    pub fn decode(bytes: &[u8]) -> Result<Self, EscrowSyncError> {
        let (is_v2, body_len) = if bytes.len() == ESCROW_RECORD_LEN
            && &bytes[0..8] == ESCROW_RECORD_MAGIC_V2
        {
            (true, 69usize)
        } else if bytes.len() == ESCROW_RECORD_LEN_V1 && &bytes[0..8] == ESCROW_RECORD_MAGIC_V1 {
            (false, 61usize)
        } else {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "unexpected durable escrow record magic or byte length",
            });
        };
        let expected = sha256_digest(&bytes[..body_len]);
        if bytes[body_len..body_len + SHA256_LEN] != expected {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "durable escrow SHA-256 commitment mismatch",
            });
        }
        let tenant = TenantId::from_bytes(bytes[8..24].try_into().expect("16-byte tenant"));
        let cell_id = u32::from_be_bytes(bytes[24..28].try_into().expect("4-byte cell_id"));
        let granted_budget =
            u64::from_be_bytes(bytes[28..36].try_into().expect("8-byte granted_budget"));
        let local_used = u64::from_be_bytes(bytes[36..44].try_into().expect("8-byte local_used"));
        let commit_seq = u64::from_be_bytes(bytes[44..52].try_into().expect("8-byte commit_seq"));
        let gen_raw = u64::from_be_bytes(bytes[52..60].try_into().expect("8-byte head_gen"));
        let head_generation =
            HeadGeneration::try_new(gen_raw).map_err(|_| EscrowSyncError::CorruptDurableState {
                reason: "zero head_generation in durable escrow record",
            })?;
        let mode = match bytes[60] {
            1 => EscrowMode::EscrowEnabled,
            2 => EscrowMode::DirectAuthorityFallback,
            _ => {
                return Err(EscrowSyncError::CorruptDurableState {
                    reason: "unknown escrow mode byte in durable record",
                });
            }
        };
        let last_applied_transfer_id = if is_v2 {
            u64::from_be_bytes(bytes[61..69].try_into().expect("8-byte transfer_id"))
        } else {
            0
        };
        if local_used > granted_budget {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "persisted local_used exceeds granted_budget",
            });
        }
        Ok(Self {
            tenant,
            cell_id,
            granted_budget,
            local_used,
            commit_seq,
            head_generation,
            mode,
            last_applied_transfer_id,
        })
    }
}

/// Canonical durable snapshot of a tenant's [`AuthorityEscrowLedger`]
/// (`grants`, `pending_transfers`, `next_transfer_id`, `unallocated`, `direct_usage`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableAuthorityEscrowCheckpoint {
    pub snapshot: AuthorityEscrowSnapshot,
    pub head_generation: HeadGeneration,
}

impl DurableAuthorityEscrowCheckpoint {
    /// Encodes the authority ledger deterministically with a trailing SHA-256 commitment.
    ///
    /// # Errors
    ///
    /// Fails closed if `cell_grants` or `pending_transfers` exceeds configured bounds.
    pub fn encode(&self) -> Result<Vec<u8>, EscrowSyncError> {
        let s = &self.snapshot;
        if s.cell_grants.len() > MAX_ESCROW_CELLS {
            return Err(EscrowRefusal::CapacityLimitExceeded {
                limit: MAX_ESCROW_CELLS,
            }
            .into());
        }
        if s.pending_transfers.len() > MAX_PENDING_TRANSFERS {
            return Err(EscrowRefusal::CapacityLimitExceeded {
                limit: MAX_PENDING_TRANSFERS,
            }
            .into());
        }
        let grant_count = u32::try_from(s.cell_grants.len()).expect("bounded grant count");
        let pending_count =
            u32::try_from(s.pending_transfers.len()).expect("bounded pending count");
        let body_len = AUTHORITY_HEADER_LEN
            + s.cell_grants.len() * AUTHORITY_GRANT_ENTRY_LEN
            + s.pending_transfers.len() * AUTHORITY_PENDING_ENTRY_LEN;
        let mut out = Vec::with_capacity(body_len + SHA256_LEN);
        out.extend_from_slice(AUTHORITY_ESCROW_MAGIC);
        out.extend_from_slice(s.tenant.as_bytes());
        out.push(match s.policy.mode {
            EscrowMode::EscrowEnabled => 1,
            EscrowMode::DirectAuthorityFallback => 2,
        });
        out.extend_from_slice(&s.policy.soft_watermark_bps.to_be_bytes());
        out.extend_from_slice(&s.policy.global_quota.to_be_bytes());
        out.extend_from_slice(&s.policy.refill_chunk.to_be_bytes());
        out.extend_from_slice(&s.unallocated.to_be_bytes());
        out.extend_from_slice(&s.direct_usage.to_be_bytes());
        out.extend_from_slice(&s.next_transfer_id.to_be_bytes());
        out.extend_from_slice(&self.head_generation.get().to_be_bytes());
        out.extend_from_slice(&grant_count.to_be_bytes());
        out.extend_from_slice(&pending_count.to_be_bytes());
        debug_assert_eq!(out.len(), AUTHORITY_HEADER_LEN);
        for (&cell_id, &grant) in &s.cell_grants {
            out.extend_from_slice(&cell_id.to_be_bytes());
            out.extend_from_slice(&grant.to_be_bytes());
        }
        for (&transfer_id, pending) in &s.pending_transfers {
            out.extend_from_slice(&transfer_id.to_be_bytes());
            match pending.source {
                TransferSource::UnallocatedPool => {
                    out.push(0);
                    out.extend_from_slice(&0u32.to_be_bytes());
                }
                TransferSource::PeerCell(donor) => {
                    out.push(1);
                    out.extend_from_slice(&donor.to_be_bytes());
                }
            }
            out.extend_from_slice(&pending.destination.to_be_bytes());
            out.extend_from_slice(&pending.amount.to_be_bytes());
        }
        debug_assert_eq!(out.len(), body_len);
        let digest = sha256_digest(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    /// Decodes, authenticates, and conservation-checks a durable authority escrow record.
    ///
    /// # Errors
    ///
    /// Fails closed on magic, bounds, canonical ordering, digest mismatch, or
    /// quota conservation violation.
    pub fn decode(bytes: &[u8]) -> Result<Self, EscrowSyncError> {
        if bytes.len() < AUTHORITY_HEADER_LEN + SHA256_LEN {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "authority escrow record shorter than canonical header + digest",
            });
        }
        if &bytes[0..8] != AUTHORITY_ESCROW_MAGIC {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "invalid durable authority escrow magic header",
            });
        }
        let body_len = bytes.len() - SHA256_LEN;
        let expected = sha256_digest(&bytes[..body_len]);
        if bytes[body_len..] != expected {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "durable authority escrow SHA-256 commitment mismatch",
            });
        }
        let tenant = TenantId::from_bytes(bytes[8..24].try_into().expect("16-byte tenant"));
        let mode = match bytes[24] {
            1 => EscrowMode::EscrowEnabled,
            2 => EscrowMode::DirectAuthorityFallback,
            _ => {
                return Err(EscrowSyncError::CorruptDurableState {
                    reason: "unknown escrow mode byte in authority record",
                });
            }
        };
        let soft_watermark_bps =
            u16::from_be_bytes(bytes[25..27].try_into().expect("2-byte watermark"));
        let global_quota = u64::from_be_bytes(bytes[27..35].try_into().expect("8-byte quota"));
        let refill_chunk = u64::from_be_bytes(bytes[35..43].try_into().expect("8-byte refill"));
        let unallocated = u64::from_be_bytes(bytes[43..51].try_into().expect("8-byte unalloc"));
        let direct_usage = u64::from_be_bytes(bytes[51..59].try_into().expect("8-byte direct"));
        let next_transfer_id = u64::from_be_bytes(bytes[59..67].try_into().expect("8-byte next"));
        let gen_raw = u64::from_be_bytes(bytes[67..75].try_into().expect("8-byte gen"));
        let head_generation =
            HeadGeneration::try_new(gen_raw).map_err(|_| EscrowSyncError::CorruptDurableState {
                reason: "zero head_generation in authority escrow record",
            })?;
        let grant_count =
            u32::from_be_bytes(bytes[75..79].try_into().expect("4-byte grant_count")) as usize;
        let pending_count =
            u32::from_be_bytes(bytes[79..83].try_into().expect("4-byte pending_count")) as usize;
        if grant_count > MAX_ESCROW_CELLS || pending_count > MAX_PENDING_TRANSFERS {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "authority escrow record entry count exceeds capacity bound",
            });
        }
        let expected_body_len = AUTHORITY_HEADER_LEN
            + grant_count * AUTHORITY_GRANT_ENTRY_LEN
            + pending_count * AUTHORITY_PENDING_ENTRY_LEN;
        if body_len != expected_body_len {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "authority escrow record length disagrees with entry counts",
            });
        }

        let mut cursor = AUTHORITY_HEADER_LEN;
        let mut cell_grants = BTreeMap::new();
        let mut prev_cell: Option<CellId> = None;
        for _ in 0..grant_count {
            let cell_id =
                u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().expect("4-byte cell"));
            let grant = u64::from_be_bytes(
                bytes[cursor + 4..cursor + 12]
                    .try_into()
                    .expect("8-byte grant"),
            );
            cursor += AUTHORITY_GRANT_ENTRY_LEN;
            if prev_cell.is_some_and(|p| cell_id <= p) {
                return Err(EscrowSyncError::CorruptDurableState {
                    reason: "authority escrow cell_grants not strictly sorted",
                });
            }
            prev_cell = Some(cell_id);
            cell_grants.insert(cell_id, grant);
        }

        let mut pending_transfers = BTreeMap::new();
        let mut prev_tid: Option<u64> = None;
        for _ in 0..pending_count {
            let transfer_id = u64::from_be_bytes(
                bytes[cursor..cursor + 8]
                    .try_into()
                    .expect("8-byte transfer_id"),
            );
            let source_tag = bytes[cursor + 8];
            let source_cell = u32::from_be_bytes(
                bytes[cursor + 9..cursor + 13]
                    .try_into()
                    .expect("4-byte source_cell"),
            );
            let destination = u32::from_be_bytes(
                bytes[cursor + 13..cursor + 17]
                    .try_into()
                    .expect("4-byte destination"),
            );
            let amount = u64::from_be_bytes(
                bytes[cursor + 17..cursor + 25]
                    .try_into()
                    .expect("8-byte amount"),
            );
            cursor += AUTHORITY_PENDING_ENTRY_LEN;
            if prev_tid.is_some_and(|p| transfer_id <= p) {
                return Err(EscrowSyncError::CorruptDurableState {
                    reason: "authority escrow pending_transfers not strictly sorted",
                });
            }
            prev_tid = Some(transfer_id);
            let source = match source_tag {
                0 if source_cell == 0 => TransferSource::UnallocatedPool,
                1 => TransferSource::PeerCell(source_cell),
                _ => {
                    return Err(EscrowSyncError::CorruptDurableState {
                        reason: "invalid pending transfer source tag in authority record",
                    });
                }
            };
            pending_transfers.insert(
                transfer_id,
                PendingLeaseTransfer {
                    transfer_id,
                    source,
                    destination,
                    amount,
                },
            );
        }

        let snapshot = AuthorityEscrowSnapshot {
            tenant,
            policy: EscrowPolicy {
                mode,
                global_quota,
                soft_watermark_bps,
                refill_chunk,
            },
            unallocated,
            cell_grants,
            pending_transfers,
            direct_usage,
            next_transfer_id,
            generation: head_generation,
        };
        // Validate conservation and bounds before returning.
        let _ = AuthorityEscrowLedger::from_snapshot(snapshot.clone())?;
        Ok(Self {
            snapshot,
            head_generation,
        })
    }
}

fn authority_escrow_head_key(tenant: TenantId) -> Result<HeadKey, EscrowSyncError> {
    let mut raw = Vec::with_capacity(48);
    raw.extend_from_slice(b"escrow/authority-head/v1/");
    raw.extend_from_slice(tenant.as_bytes());
    HeadKey::new(raw).map_err(|_| EscrowSyncError::CorruptDurableState {
        reason: "failed to construct canonical authority escrow head key",
    })
}

fn authority_escrow_body_key(
    tenant: TenantId,
    digest: &[u8; 32],
) -> Result<ImmutableKey, EscrowSyncError> {
    let mut raw = Vec::with_capacity(80);
    raw.extend_from_slice(b"escrow/authority-body/v1/");
    raw.extend_from_slice(tenant.as_bytes());
    raw.push(b'/');
    raw.extend_from_slice(digest);
    ImmutableKey::new(raw).map_err(|_| EscrowSyncError::CorruptDurableState {
        reason: "failed to construct canonical authority escrow immutable key",
    })
}

fn escrow_head_key(tenant: TenantId, cell_id: CellId) -> Result<HeadKey, EscrowSyncError> {
    let mut raw = Vec::with_capacity(48);
    raw.extend_from_slice(b"escrow/cell-head/v1/");
    raw.extend_from_slice(tenant.as_bytes());
    raw.push(b'/');
    raw.extend_from_slice(&cell_id.to_be_bytes());
    HeadKey::new(raw).map_err(|_| EscrowSyncError::CorruptDurableState {
        reason: "failed to construct canonical escrow head key",
    })
}

fn escrow_body_key(
    tenant: TenantId,
    cell_id: CellId,
    digest: &[u8; 32],
) -> Result<ImmutableKey, EscrowSyncError> {
    let mut raw = Vec::with_capacity(80);
    raw.extend_from_slice(b"escrow/cell-body/v1/");
    raw.extend_from_slice(tenant.as_bytes());
    raw.push(b'/');
    raw.extend_from_slice(&cell_id.to_be_bytes());
    raw.push(b'/');
    raw.extend_from_slice(digest);
    ImmutableKey::new(raw).map_err(|_| EscrowSyncError::CorruptDurableState {
        reason: "failed to construct canonical escrow immutable key",
    })
}

/// Durable `FsqliteAuthorityStore`-backed wrapper around [`LocalCellEscrow`]
/// enforcing crash-recovery conservation across `SIGKILL`/restart.
#[derive(Debug)]
pub struct DurableEscrowCell {
    local: LocalCellEscrow,
    soft_watermark_bps: u16,
    head_key: HeadKey,
    head_token: Option<AuthorityVersionToken>,
    head_generation: Option<HeadGeneration>,
    state_ambiguous: bool,
}

impl DurableEscrowCell {
    /// Reads and authenticates a cell's durable checkpoint directly from
    /// `store`, verifying head digest, canonical record commitment, tenant/cell
    /// identity, and head generation (`frankengit-k1hfq`).
    async fn read_durable_checkpoint(
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        tenant: TenantId,
        cell_id: CellId,
    ) -> Result<Option<(DurableEscrowCheckpoint, AuthorityVersionToken)>, EscrowSyncError> {
        let head_key = escrow_head_key(tenant, cell_id)?;
        match AsyncAuthorityStore::read_head(store, cx, &head_key).await? {
            HeadRead::Present(head) => {
                let body_digest: [u8; 32] =
                    head.body()
                        .try_into()
                        .map_err(|_| EscrowSyncError::CorruptDurableState {
                            reason: "durable escrow head body is not a 32-byte digest pointer",
                        })?;
                let body_key = escrow_body_key(tenant, cell_id, &body_digest)?;
                let raw_record = match AsyncAuthorityStore::read_immutable(store, cx, &body_key)
                    .await?
                {
                    ImmutableRead::Present(bytes) => bytes,
                    ImmutableRead::Absent => {
                        return Err(EscrowSyncError::CorruptDurableState {
                            reason: "durable escrow immutable record missing for authenticated head",
                        });
                    }
                };
                if sha256_digest(&raw_record) != body_digest {
                    return Err(EscrowSyncError::CorruptDurableState {
                        reason: "durable escrow immutable record digest disagrees with head pointer",
                    });
                }
                let checkpoint = DurableEscrowCheckpoint::decode(&raw_record)?;
                if checkpoint.tenant != tenant || checkpoint.cell_id != cell_id {
                    return Err(EscrowSyncError::CorruptDurableState {
                        reason: "durable escrow record tenant/cell identity mismatch",
                    });
                }
                if checkpoint.head_generation != head.generation() {
                    return Err(EscrowSyncError::CorruptDurableState {
                        reason: "durable escrow record generation disagrees with authority head",
                    });
                }
                Ok(Some((checkpoint, head.token())))
            }
            HeadRead::Absent => Ok(None),
        }
    }

    /// Opens or recovers a cell's escrow state strictly from durable
    /// [`FsqliteAuthorityStore`] BEFORE enabling `O(1)` local debits.
    ///
    /// * If an existing durable head is present, authenticates its immutable
    ///   body, verifies its SHA-256 digest and tenant/cell binding, and replays
    ///   committed `(granted_budget, local_used, commit_seq)` into
    ///   [`LocalCellEscrow::hydrate_from_durable`].
    /// * If no durable head exists yet (brand-new cell), initializes it with
    ///   `granted_budget = 0, local_used = 0` and persists the genesis
    ///   checkpoint durably before allowing operations.
    /// * If the durable head or body is corrupted or missing, **fails closed**
    ///   with [`EscrowSyncError::CorruptDurableState`] (NEVER resets
    ///   `local_used` to `0`!).
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on durable store failure, corruption, or
    /// invalid configuration.
    pub async fn open_and_recover(
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        tenant: TenantId,
        cell_id: CellId,
        mode: EscrowMode,
        soft_watermark_bps: u16,
    ) -> Result<Self, EscrowSyncError> {
        let head_key = escrow_head_key(tenant, cell_id)?;
        let mut local = LocalCellEscrow::new_unhydrated(tenant, cell_id, mode, soft_watermark_bps)?;
        match Self::read_durable_checkpoint(store, cx, tenant, cell_id).await? {
            Some((checkpoint, head_token)) => {
                local.set_mode(mode);
                local.hydrate_from_durable_with_transfer(
                    checkpoint.granted_budget,
                    checkpoint.local_used,
                    checkpoint.commit_seq,
                    checkpoint.last_applied_transfer_id,
                )?;
                Ok(Self {
                    local,
                    soft_watermark_bps,
                    head_key,
                    head_token: Some(head_token),
                    head_generation: Some(checkpoint.head_generation),
                    state_ambiguous: false,
                })
            }
            None => {
                local.hydrate_from_durable(0, 0, 0)?;
                let mut cell = Self {
                    local,
                    soft_watermark_bps,
                    head_key,
                    head_token: None,
                    head_generation: None,
                    state_ambiguous: false,
                };
                cell.persist_checkpoint(store, cx).await?;
                Ok(cell)
            }
        }
    }

    /// Re-reads and authenticates this cell's durable state from `store`,
    /// replacing any stale or ambiguous in-memory view (`frankengit-k1hfq`).
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on store failure, missing head, or corruption.
    pub async fn refresh_from_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
    ) -> Result<(), EscrowSyncError> {
        let tenant = self.local.tenant();
        let cell_id = self.local.cell_id();
        let mode = self.local.mode();
        let soft_watermark_bps = self.soft_watermark_bps;
        let Some((checkpoint, head_token)) =
            Self::read_durable_checkpoint(store, cx, tenant, cell_id).await?
        else {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "durable escrow head disappeared during refresh",
            });
        };
        let mut fresh = LocalCellEscrow::new_unhydrated(tenant, cell_id, mode, soft_watermark_bps)?;
        fresh.set_mode(checkpoint.mode);
        fresh.hydrate_from_durable_with_transfer(
            checkpoint.granted_budget,
            checkpoint.local_used,
            checkpoint.commit_seq,
            checkpoint.last_applied_transfer_id,
        )?;
        self.local = fresh;
        self.head_token = Some(head_token);
        self.head_generation = Some(checkpoint.head_generation);
        self.state_ambiguous = false;
        Ok(())
    }

    /// Returns `true` when the last write attempt on this handle had an
    /// uncertain outcome (e.g. `Ambiguous` or `ConcurrentHeadConflict`) so its
    /// cached in-memory state must not be used until refreshed from disk.
    #[must_use]
    pub const fn is_state_ambiguous(&self) -> bool {
        self.state_ambiguous
    }

    #[must_use]
    pub const fn local(&self) -> &LocalCellEscrow {
        &self.local
    }

    #[must_use]
    pub const fn head_generation(&self) -> Option<HeadGeneration> {
        self.head_generation
    }

    /// Switches escrow mode (`escrow_enabled = false` -> deterministic
    /// direct-authority fallback) and persists the transition durably.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on persistence or CAS conflict.
    pub async fn set_mode_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        mode: EscrowMode,
    ) -> Result<(), EscrowSyncError> {
        if self.state_ambiguous {
            return Err(EscrowSyncError::AmbiguousCellState);
        }
        let prev = self.local.clone();
        self.local.set_mode(mode);
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.local = prev;
            if !error_proves_no_effect(&err) {
                self.state_ambiguous = true;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Executes an `O(1)` local escrow debit AND commits the updated
    /// `(granted_budget, local_used, commit_seq)` durably into
    /// [`FsqliteAuthorityStore`] before returning [`LocalDebitReceipt`].
    ///
    /// If durable persistence fails or races on CAS, rolls back in-memory
    /// state cleanly so memory never diverges from durable storage.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on quota exhaustion, disabled fallback mode,
    /// crash-hydration violation, or durable commit failure.
    pub async fn debit_local_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        cost: u64,
    ) -> Result<LocalDebitReceipt, EscrowSyncError> {
        if self.state_ambiguous {
            return Err(EscrowSyncError::AmbiguousCellState);
        }
        let prev = self.local.clone();
        let receipt = self.local.try_debit_local(cost)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.local = prev;
            if !error_proves_no_effect(&err) {
                self.state_ambiguous = true;
            }
            return Err(err);
        }
        Ok(receipt)
    }

    /// Commits a reserved authority lease transfer into this cell's durable
    /// escrow grant idempotently.
    ///
    /// Re-applying an already-applied `transfer_id` (e.g. after a lost reply or
    /// cell restart) is a safe no-op returning `Ok(())` without double-counting
    /// `amount` (`frankengit-k1hfq`). If a concurrent CAS conflict occurs (for
    /// example because a previous attempt's write landed on disk while its reply
    /// was lost), re-reads durable storage before returning so an already-landed
    /// grant resolves idempotently to `Ok(())` rather than looking unapplied.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on invalid transfer id (`0`), overflow, or
    /// durable commit failure.
    pub async fn apply_grant_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        transfer_id: u64,
        amount: u64,
    ) -> Result<(), EscrowSyncError> {
        if transfer_id == 0 {
            return Err(EscrowRefusal::InvalidTransferId { transfer_id }.into());
        }
        if self.state_ambiguous {
            self.refresh_from_durable(store, cx).await?;
        }
        if self.local.has_applied_transfer(transfer_id) {
            self.local.clear_transfer_in_flight(transfer_id);
            return Ok(());
        }
        let prev = self.local.clone();
        self.local.apply_committed_grant(transfer_id, amount)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.local = prev;
            if matches!(err, EscrowSyncError::ConcurrentHeadConflict) {
                self.refresh_from_durable(store, cx).await?;
                if self.local.has_applied_transfer(transfer_id) {
                    self.local.clear_transfer_in_flight(transfer_id);
                    return Ok(());
                }
                return Err(EscrowSyncError::ConcurrentHeadConflict);
            }
            if !error_proves_no_effect(&err) {
                self.state_ambiguous = true;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Atomically surrenders unused surplus escrow durably BEFORE authority
    /// transfers that slice to a peer cell (preventing donor overspend even
    /// across a donor crash!).
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on insufficient surplus or durable commit
    /// failure.
    pub async fn surrender_surplus_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        amount: u64,
    ) -> Result<u64, EscrowSyncError> {
        if self.state_ambiguous {
            return Err(EscrowSyncError::AmbiguousCellState);
        }
        let prev = self.local.clone();
        let new_grant = self.local.surrender_surplus(amount)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.local = prev;
            if !error_proves_no_effect(&err) {
                self.state_ambiguous = true;
            }
            return Err(err);
        }
        Ok(new_grant)
    }

    async fn persist_checkpoint(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
    ) -> Result<(), EscrowSyncError> {
        let next_gen = match self.head_generation {
            None => HeadGeneration::FIRST,
            Some(g) => g.next().map_err(|_| EscrowSyncError::CorruptDurableState {
                reason: "head_generation exhausted",
            })?,
        };
        let checkpoint = DurableEscrowCheckpoint {
            tenant: self.local.tenant(),
            cell_id: self.local.cell_id(),
            granted_budget: self.local.granted_budget(),
            local_used: self.local.local_used(),
            commit_seq: self.local.commit_seq(),
            head_generation: next_gen,
            mode: self.local.mode(),
            last_applied_transfer_id: self.local.last_applied_transfer_id(),
        };
        let encoded = checkpoint.encode();
        let digest = sha256_digest(&encoded);
        let body_key = escrow_body_key(checkpoint.tenant, checkpoint.cell_id, &digest)?;
        match AsyncAuthorityStore::put_if_absent(store, cx, &body_key, &encoded).await? {
            PutOutcome::Created | PutOutcome::IdenticalRetry => {}
            PutOutcome::Conflict => {
                return Err(EscrowSyncError::CorruptDurableState {
                    reason: "immutable escrow body key collision",
                });
            }
        }

        match self.head_token {
            None => {
                match AsyncAuthorityStore::initialize_head(
                    store,
                    cx,
                    &self.head_key,
                    next_gen,
                    &digest,
                )
                .await?
                {
                    HeadInit::Created(head) | HeadInit::IdenticalRetry(head) => {
                        self.head_token = Some(head.token());
                        self.head_generation = Some(head.generation());
                        Ok(())
                    }
                    HeadInit::Conflict => Err(EscrowSyncError::ConcurrentHeadConflict),
                }
            }
            Some(expected) => {
                match AsyncAuthorityStore::compare_exchange_head(
                    store,
                    cx,
                    &self.head_key,
                    expected,
                    next_gen,
                    &digest,
                )
                .await?
                {
                    CasOutcome::Committed(head) => {
                        self.head_token = Some(head.token());
                        self.head_generation = Some(head.generation());
                        Ok(())
                    }
                    CasOutcome::PredecessorMismatch => Err(EscrowSyncError::ConcurrentHeadConflict),
                }
            }
        }
    }
}

/// Complete outcome of one multi-cell WAN anti-entropy & escrow sync cycle.
#[derive(Clone, Debug)]
pub struct MultiCellSyncOutcome {
    pub report: ReconciliationReport,
    pub converged_local: MerkleIntervalTree,
    pub escrow_remaining: u64,
    pub lease_state: LeaseState,
    pub obligations_outstanding: usize,
    pub galaxy_brain_card: GalaxyBrainCard,
}

impl MultiCellSyncOutcome {
    /// Emits a canonical `frankengit.e2e.v1` NDJSON receipt line with all
    /// `frankengit-k1hfq` required telemetry fields (`merkle_rounds`,
    /// `merkle_bytes`, `divergent_keys`, `escrow_remaining`, `lease_state`,
    /// `orphans`, `obligations_outstanding`).
    #[must_use]
    pub fn to_e2e_ndjson_line(&self, git_sha: &str) -> String {
        let m: &MerkleSyncMetrics = &self.report.metrics;
        format!(
            "{{\"schema\":\"frankengit.e2e.v1\",\"schema_version\":1,\
             \"kind\":\"merkle_escrow_sync\",\"bead\":\"frankengit-k1hfq\",\
             \"git_sha\":\"{git_sha}\",\"hash_algorithm\":\"{}\",\
             \"keyspace_kind\":\"{}\",\"local_generation\":{},\"remote_generation\":{},\
             \"merkle_rounds\":{},\"merkle_bytes\":{},\"full_manifest_baseline_bytes\":{},\
             \"subtrees_pruned\":{},\"divergent_keys\":{},\"escrow_remaining\":{},\
             \"lease_state\":\"{}\",\"galaxy_brain_card_id\":\"{}\",\
             \"orphans\":[],\"obligations_outstanding\":{}}}",
            self.report.hash_algorithm.as_str(),
            self.report.kind.as_str(),
            self.report.local_generation.get(),
            self.report.remote_generation.get(),
            m.merkle_rounds,
            m.merkle_bytes,
            m.full_manifest_baseline_bytes,
            m.subtrees_pruned,
            m.divergent_keys,
            self.escrow_remaining,
            self.lease_state.as_str(),
            self.galaxy_brain_card.id,
            self.obligations_outstanding,
        )
    }
}

/// Builds a validated `A11` [`GalaxyBrainCard`] (`CardKind::PosteriorCore` /
/// `escrow_ledger`) explaining a multi-cell Merkle-Interval & Escrow decision
/// in exact integer arithmetic (zero floating point).
///
/// # Errors
///
/// Returns [`EscrowSyncError::GalaxyBrain`] if linkage metadata fails validation.
pub fn build_escrow_sync_galaxy_brain_card(
    metrics: &MerkleSyncMetrics,
    hash_algorithm: GitHashAlgorithm,
    cell: &LocalCellEscrow,
    ledger: &AuthorityEscrowLedger,
    git_sha: &str,
    trace_id: &str,
) -> Result<GalaxyBrainCard, EscrowSyncError> {
    let mut values: BTreeMap<String, CardScalar> = BTreeMap::new();
    values.insert(
        "merkle_rounds".to_owned(),
        CardScalar::Unsigned(u128::from(metrics.merkle_rounds)),
    );
    values.insert(
        "merkle_bytes".to_owned(),
        CardScalar::Unsigned(metrics.merkle_bytes as u128),
    );
    values.insert(
        "full_manifest_baseline_bytes".to_owned(),
        CardScalar::Unsigned(metrics.full_manifest_baseline_bytes as u128),
    );
    values.insert(
        "divergent_keys".to_owned(),
        CardScalar::Unsigned(metrics.divergent_keys as u128),
    );
    values.insert(
        "subtrees_pruned".to_owned(),
        CardScalar::Unsigned(u128::from(metrics.subtrees_pruned)),
    );
    values.insert(
        "escrow_cell_id".to_owned(),
        CardScalar::Unsigned(u128::from(cell.cell_id())),
    );
    values.insert(
        "escrow_granted".to_owned(),
        CardScalar::Unsigned(u128::from(cell.granted_budget())),
    );
    values.insert(
        "escrow_local_used".to_owned(),
        CardScalar::Unsigned(u128::from(cell.local_used())),
    );
    values.insert(
        "escrow_remaining".to_owned(),
        CardScalar::Unsigned(u128::from(cell.remaining())),
    );
    values.insert(
        "escrow_global_quota".to_owned(),
        CardScalar::Unsigned(u128::from(ledger.global_quota())),
    );
    values.insert(
        "escrow_unallocated".to_owned(),
        CardScalar::Unsigned(u128::from(ledger.unallocated())),
    );
    values.insert(
        "escrow_conserved".to_owned(),
        CardScalar::Bool(ledger.is_conserved()),
    );
    values.insert(
        "lease_state".to_owned(),
        CardScalar::Text(cell.lease_state().as_str().to_owned()),
    );
    values.insert(
        "obligations_outstanding".to_owned(),
        CardScalar::Unsigned(ledger.outstanding_transfers() as u128),
    );

    let links = ArtifactGraphLinks::try_new(
        "CLM-ESCROW-ANTI-ENTROPY-001",
        format!("ev-escrow-cell-{}", cell.cell_id()),
        "POL-ESCROW-CONSERVATION-V1",
        trace_id,
        git_sha,
        hash_algorithm.as_str(),
    )?;

    let spec = GalaxyBrainCardSpec {
        card_kind: CardKind::PosteriorCore,
        title: "Merkle-Interval Anti-Entropy & Escrow Conservation Ledger".to_owned(),
        equation: "Σ_i E_i + unallocated ≤ Q_global ∧ bytes_sync = O(d · log(N/d))".to_owned(),
        substituted: format!(
            "used_i={} ≤ E_i={} (rem={}), unalloc={}, Q_global={}, rounds={}, bytes={} vs baseline={}",
            cell.local_used(),
            cell.granted_budget(),
            cell.remaining(),
            ledger.unallocated(),
            ledger.global_quota(),
            metrics.merkle_rounds,
            metrics.merkle_bytes,
            metrics.full_manifest_baseline_bytes,
        ),
        values,
        intuition: "Disjoint per-cell escrow bounds guarantee zero global oversubscription even under full WAN partition, while shift-independent Merkle-Cartesian intervals isolate d divergent keys without exchanging full manifests.".to_owned(),
        assumptions: vec![
            "Durable FsqliteAuthorityStore replays local_used_i before local debits re-enable".to_owned(),
            "Anti-rollback refuses any remote interval with head_generation < local_generation".to_owned(),
            "Two-phase reserve/commit/abort transfers conserve Σ E_i + unallocated == global_quota".to_owned(),
        ],
        counterfactual: "If escrow_remaining reaches 0 under partition, local debits fail closed with QuotaEscrowExhausted; if escrow_enabled=false, cell switches deterministically to direct synchronous authority checks.".to_owned(),
        evidence_links: links,
    };

    Ok(GalaxyBrainCard::build(spec)?)
}

/// Executes one bounded multi-cell Merkle-Interval WAN sync step and packages
/// the converged keyspace, conservation status, `A11` Galaxy-Brain card, and
/// `frankengit.e2e.v1` telemetry.
///
/// # Errors
///
/// Returns [`EscrowSyncError`] on anti-rollback refusal, hash/kind mismatch,
/// round/byte cap exhaustion, cancellation, or card build failure.
pub fn drive_multi_cell_merkle_sync(
    local_tree: &MerkleIntervalTree,
    remote_tree: &MerkleIntervalTree,
    config: ReconciliationConfig,
    cell: &LocalCellEscrow,
    ledger: &AuthorityEscrowLedger,
    git_sha: &str,
    trace_id: &str,
    live: &mut impl FnMut() -> bool,
) -> Result<MultiCellSyncOutcome, EscrowSyncError> {
    let report = reconcile_merkle_intervals(local_tree, remote_tree, config, live)?;
    let converged_local = apply_reconciliation(local_tree, &report)?;
    let galaxy_brain_card = build_escrow_sync_galaxy_brain_card(
        &report.metrics,
        report.hash_algorithm,
        cell,
        ledger,
        git_sha,
        trace_id,
    )?;
    Ok(MultiCellSyncOutcome {
        report,
        converged_local,
        escrow_remaining: cell.remaining(),
        lease_state: cell.lease_state(),
        obligations_outstanding: ledger.outstanding_transfers(),
        galaxy_brain_card,
    })
}

/// Outcome of settling a persisted pending transfer against the destination cell
/// after an authority restart or ambiguous cell response (`frankengit-k1hfq`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingTransferSettlement {
    /// Destination cell had already durably applied the transfer, so authority
    /// committed it into `cell_grants`.
    Committed { new_cell_grant: u64 },
    /// Destination cell had NOT applied the transfer, so authority safely
    /// aborted it and returned the reserved units to the source.
    Aborted,
}

/// Returns `true` ONLY when `err` proves the cell definitely applied NO effect
/// (`AGENTS.md §5.2`). Ambiguous authority failures, CAS head conflicts
/// (which can be caused by a prior lost-reply attempt having already landed),
/// unreadable/corrupt durable state, and ambiguous cell handles ALL return
/// `false` so the reservation stays pending until durable cell state is
/// explicitly inspected!
#[must_use]
pub const fn error_proves_no_effect(err: &EscrowSyncError) -> bool {
    match err {
        EscrowSyncError::Authority(failure) => failure.proves_no_effect(),
        EscrowSyncError::Escrow(_) | EscrowSyncError::PolicyMismatch { .. } => true,
        EscrowSyncError::ConcurrentHeadConflict
        | EscrowSyncError::CorruptDurableState { .. }
        | EscrowSyncError::AmbiguousCellState
        | EscrowSyncError::AntiEntropy(_)
        | EscrowSyncError::GalaxyBrain(_) => false,
    }
}

/// Durable `FsqliteAuthorityStore`-backed wrapper around [`AuthorityEscrowLedger`]
/// persisting grants, pending transfers, and `next_transfer_id` BEFORE any grant
/// can reach a cell (`frankengit-k1hfq`).
#[derive(Debug)]
pub struct DurableAuthorityEscrowLedger {
    ledger: AuthorityEscrowLedger,
    head_key: HeadKey,
    head_token: Option<AuthorityVersionToken>,
    head_generation: Option<HeadGeneration>,
}

impl DurableAuthorityEscrowLedger {
    /// Opens or recovers the tenant's durable authority escrow ledger from
    /// [`FsqliteAuthorityStore`].
    ///
    /// * If an existing durable head is present, authenticates its immutable
    ///   body, verifies its SHA-256 digest, generation, tenant binding, and
    ///   exact quota conservation.
    /// * If absent, initializes a genesis ledger with `default_policy` and
    ///   persists it durably before returning.
    /// * If corrupt or missing body, fails closed with
    ///   [`EscrowSyncError::CorruptDurableState`].
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on store failure, corruption, or invalid policy.
    pub async fn open_and_recover(
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        tenant: TenantId,
        default_policy: EscrowPolicy,
    ) -> Result<Self, EscrowSyncError> {
        let head_key = authority_escrow_head_key(tenant)?;
        match AsyncAuthorityStore::read_head(store, cx, &head_key).await? {
            HeadRead::Present(head) => {
                let body_digest: [u8; 32] =
                    head.body()
                        .try_into()
                        .map_err(|_| EscrowSyncError::CorruptDurableState {
                            reason: "durable authority escrow head body is not a 32-byte digest",
                        })?;
                let body_key = authority_escrow_body_key(tenant, &body_digest)?;
                let raw_record = match AsyncAuthorityStore::read_immutable(store, cx, &body_key)
                    .await?
                {
                    ImmutableRead::Present(bytes) => bytes,
                    ImmutableRead::Absent => {
                        return Err(EscrowSyncError::CorruptDurableState {
                            reason: "durable authority escrow body missing for authenticated head",
                        });
                    }
                };
                if sha256_digest(&raw_record) != body_digest {
                    return Err(EscrowSyncError::CorruptDurableState {
                        reason: "durable authority escrow body digest disagrees with head pointer",
                    });
                }
                let checkpoint = DurableAuthorityEscrowCheckpoint::decode(&raw_record)?;
                if checkpoint.snapshot.tenant != tenant {
                    return Err(EscrowSyncError::CorruptDurableState {
                        reason: "durable authority escrow tenant mismatch",
                    });
                }
                if checkpoint.head_generation != head.generation() {
                    return Err(EscrowSyncError::CorruptDurableState {
                        reason: "durable authority escrow generation disagrees with head",
                    });
                }
                let ledger = AuthorityEscrowLedger::from_snapshot(checkpoint.snapshot)?;
                if ledger.policy() != default_policy {
                    return Err(EscrowSyncError::PolicyMismatch {
                        requested: default_policy,
                        persisted: ledger.policy(),
                    });
                }
                Ok(Self {
                    ledger,
                    head_key,
                    head_token: Some(head.token()),
                    head_generation: Some(head.generation()),
                })
            }
            HeadRead::Absent => {
                let ledger =
                    AuthorityEscrowLedger::new(tenant, default_policy, HeadGeneration::FIRST)?;
                let mut durable = Self {
                    ledger,
                    head_key,
                    head_token: None,
                    head_generation: None,
                };
                durable.persist_checkpoint(store, cx).await?;
                Ok(durable)
            }
        }
    }

    #[must_use]
    pub const fn ledger(&self) -> &AuthorityEscrowLedger {
        &self.ledger
    }

    #[must_use]
    pub const fn head_generation(&self) -> Option<HeadGeneration> {
        self.head_generation
    }

    /// Durably reserves `amount` from `unallocated` for `destination` BEFORE
    /// any grant can be transmitted to the cell.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on insufficient quota, pending obligation on
    /// `destination`, or persistence failure (rolling back memory on failure).
    pub async fn reserve_from_unallocated_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        destination: CellId,
        amount: u64,
    ) -> Result<ReservedLeaseTransfer, EscrowSyncError> {
        let prev = self.ledger.clone();
        let reservation = self.ledger.reserve_from_unallocated(destination, amount)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.ledger = prev;
            return Err(err);
        }
        Ok(reservation)
    }

    /// Durably reserves `amount` reclaimed from `source_cell` for `destination`
    /// BEFORE any grant reaches `destination`.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on invalid transfer, conservation error, or
    /// persistence failure.
    pub async fn reserve_from_peer_cell_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        source_cell: CellId,
        destination: CellId,
        amount: u64,
        source_surrendered_new_grant: u64,
    ) -> Result<ReservedLeaseTransfer, EscrowSyncError> {
        let prev = self.ledger.clone();
        let reservation = self.ledger.reserve_from_peer_cell(
            source_cell,
            destination,
            amount,
            source_surrendered_new_grant,
        )?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.ledger = prev;
            return Err(err);
        }
        Ok(reservation)
    }

    /// Durably commits a reserved transfer into `cell_grants`.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on unknown transfer or persistence failure.
    pub async fn commit_transfer_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        reservation: ReservedLeaseTransfer,
    ) -> Result<u64, EscrowSyncError> {
        let prev = self.ledger.clone();
        let new_grant = self.ledger.commit_transfer(reservation)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.ledger = prev;
            return Err(err);
        }
        Ok(new_grant)
    }

    /// Durably aborts a reserved transfer, returning its units to source.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on unknown transfer or persistence failure.
    pub async fn abort_transfer_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        reservation: ReservedLeaseTransfer,
    ) -> Result<(), EscrowSyncError> {
        let prev = self.ledger.clone();
        self.ledger.abort_transfer(reservation)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.ledger = prev;
            return Err(err);
        }
        Ok(())
    }

    /// Durably records a synchronous direct-authority quota debit.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on quota exhaustion or persistence failure.
    pub async fn debit_direct_synchronous_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        cell_id: CellId,
        cost: u64,
    ) -> Result<u64, EscrowSyncError> {
        let prev = self.ledger.clone();
        let rem = self.ledger.debit_direct_synchronous(cell_id, cost)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.ledger = prev;
            return Err(err);
        }
        Ok(rem)
    }

    /// Settles a persisted pending transfer after an authority restart or
    /// ambiguous cell reply by inspecting the cell's **durable** state on disk:
    /// * when `cell`'s durable head resides in `store` (shared store), reads
    ///   and authenticates the durable head + body directly from `store` so a
    ///   stale in-memory `cell` handle can NEVER cause a false abort;
    /// * when `cell` resides in a separate store (absent in `store`), refuses
    ///   if `cell.is_state_ambiguous()` and otherwise checks `cell.local()`.
    ///   Prefer [`Self::settle_pending_transfer_against_cell_store`] whenever
    ///   authority and cell use distinct [`FsqliteAuthorityStore`] instances.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] if `transfer_id` is not pending for `cell`,
    /// if `cell` has ambiguous unrefreshed state, or if durable persistence fails.
    pub async fn settle_pending_transfer_against_cell(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        transfer_id: u64,
        cell: &DurableEscrowCell,
    ) -> Result<PendingTransferSettlement, EscrowSyncError> {
        let Some(reservation) = self.ledger.reservation_for_pending(transfer_id) else {
            return Err(EscrowRefusal::InvalidTransferId { transfer_id }.into());
        };
        if reservation.destination != cell.local().cell_id() {
            return Err(EscrowRefusal::InvalidTransferId { transfer_id }.into());
        }
        let applied = match DurableEscrowCell::read_durable_checkpoint(
            store,
            cx,
            cell.local().tenant(),
            cell.local().cell_id(),
        )
        .await?
        {
            Some((checkpoint, _)) => {
                transfer_id > 0 && transfer_id <= checkpoint.last_applied_transfer_id
            }
            None => {
                if cell.is_state_ambiguous() {
                    return Err(EscrowSyncError::AmbiguousCellState);
                }
                cell.local().has_applied_transfer(transfer_id)
            }
        };
        if applied {
            let new_cell_grant = self.commit_transfer_durable(store, cx, reservation).await?;
            Ok(PendingTransferSettlement::Committed { new_cell_grant })
        } else {
            self.abort_transfer_durable(store, cx, reservation).await?;
            Ok(PendingTransferSettlement::Aborted)
        }
    }

    /// Settles a persisted pending transfer by directly reading and
    /// authenticating `cell_id`'s durable checkpoint from `cell_store`,
    /// completely independent of any caller-held in-memory cell handle
    /// (`frankengit-k1hfq`).
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] if `transfer_id` is not pending for
    /// `cell_id`, or if reading `cell_store` or updating `auth_store` fails.
    pub async fn settle_pending_transfer_against_cell_store(
        &mut self,
        auth_store: &FsqliteAuthorityStore,
        auth_cx: &FsqliteCx,
        transfer_id: u64,
        cell_store: &FsqliteAuthorityStore,
        cell_cx: &FsqliteCx,
        cell_id: CellId,
    ) -> Result<PendingTransferSettlement, EscrowSyncError> {
        let Some(reservation) = self.ledger.reservation_for_pending(transfer_id) else {
            return Err(EscrowRefusal::InvalidTransferId { transfer_id }.into());
        };
        if reservation.destination != cell_id {
            return Err(EscrowRefusal::InvalidTransferId { transfer_id }.into());
        }
        let applied = match DurableEscrowCell::read_durable_checkpoint(
            cell_store,
            cell_cx,
            self.ledger.tenant(),
            cell_id,
        )
        .await?
        {
            Some((checkpoint, _)) => {
                transfer_id > 0 && transfer_id <= checkpoint.last_applied_transfer_id
            }
            None => false,
        };
        if applied {
            let new_cell_grant = self
                .commit_transfer_durable(auth_store, auth_cx, reservation)
                .await?;
            Ok(PendingTransferSettlement::Committed { new_cell_grant })
        } else {
            self.abort_transfer_durable(auth_store, auth_cx, reservation)
                .await?;
            Ok(PendingTransferSettlement::Aborted)
        }
    }

    async fn persist_checkpoint(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
    ) -> Result<(), EscrowSyncError> {
        let next_gen = match self.head_generation {
            None => HeadGeneration::FIRST,
            Some(g) => g.next().map_err(|_| EscrowSyncError::CorruptDurableState {
                reason: "authority escrow head_generation exhausted",
            })?,
        };
        let mut snapshot = self.ledger.snapshot();
        snapshot.generation = next_gen;
        let checkpoint = DurableAuthorityEscrowCheckpoint {
            snapshot,
            head_generation: next_gen,
        };
        let encoded = checkpoint.encode()?;
        let digest = sha256_digest(&encoded);
        let body_key = authority_escrow_body_key(self.ledger.tenant(), &digest)?;
        match AsyncAuthorityStore::put_if_absent(store, cx, &body_key, &encoded).await? {
            PutOutcome::Created | PutOutcome::IdenticalRetry => {}
            PutOutcome::Conflict => {
                return Err(EscrowSyncError::CorruptDurableState {
                    reason: "immutable authority escrow body key collision",
                });
            }
        }
        match self.head_token {
            None => {
                match AsyncAuthorityStore::initialize_head(
                    store,
                    cx,
                    &self.head_key,
                    next_gen,
                    &digest,
                )
                .await?
                {
                    HeadInit::Created(head) | HeadInit::IdenticalRetry(head) => {
                        self.head_token = Some(head.token());
                        self.head_generation = Some(head.generation());
                        Ok(())
                    }
                    HeadInit::Conflict => Err(EscrowSyncError::ConcurrentHeadConflict),
                }
            }
            Some(expected) => {
                match AsyncAuthorityStore::compare_exchange_head(
                    store,
                    cx,
                    &self.head_key,
                    expected,
                    next_gen,
                    &digest,
                )
                .await?
                {
                    CasOutcome::Committed(head) => {
                        self.head_token = Some(head.token());
                        self.head_generation = Some(head.generation());
                        Ok(())
                    }
                    CasOutcome::PredecessorMismatch => Err(EscrowSyncError::ConcurrentHeadConflict),
                }
            }
        }
    }
}

/// Applies the observed outcome of a cell grant attempt to `authority`:
/// * `Ok(())` -> durably commits `reservation`;
/// * `Err(err)` with `error_proves_no_effect(&err)` -> durably aborts
///   `reservation` and returns `Err(err)`;
/// * `Err(err)` with ambiguous outcome (e.g. [`AuthorityFailure::Ambiguous`]) ->
///   leaves `reservation` durably pending (`AGENTS.md §5.2`) and returns `Err(err)`.
///
/// # Errors
///
/// Returns the grant failure or any persistence failure during settlement.
pub async fn settle_grant_attempt_on_durable_authority(
    authority: &mut DurableAuthorityEscrowLedger,
    auth_store: &FsqliteAuthorityStore,
    auth_cx: &FsqliteCx,
    reservation: ReservedLeaseTransfer,
    cell_outcome: Result<(), EscrowSyncError>,
) -> Result<ReservedLeaseTransfer, EscrowSyncError> {
    match cell_outcome {
        Ok(()) => {
            authority
                .commit_transfer_durable(auth_store, auth_cx, reservation)
                .await?;
            Ok(reservation)
        }
        Err(err) => {
            if error_proves_no_effect(&err) {
                let _ = authority
                    .abort_transfer_durable(auth_store, auth_cx, reservation)
                    .await;
            }
            Err(err)
        }
    }
}

/// Executes a complete, crash-safe two-phase durable escrow replenishment from
/// a [`DurableAuthorityEscrowLedger`] into `cell`:
/// 1. Durably persists the reservation on `authority` BEFORE `cell` sees it;
/// 2. Applies the grant idempotently to `cell`;
/// 3. Commits durably on `Ok`, aborts durably ONLY on definite no-effect
///    refusal, and leaves the reservation pending on ambiguous outcomes
///    (`AGENTS.md §5.2`, `frankengit-k1hfq`).
///
/// # Errors
///
/// Returns [`EscrowSyncError`] on insufficient reserve, cancellation, or
/// durable store failure.
pub async fn replenish_cell_from_durable_authority(
    authority: &mut DurableAuthorityEscrowLedger,
    auth_store: &FsqliteAuthorityStore,
    auth_cx: &FsqliteCx,
    cell: &mut DurableEscrowCell,
    cell_store: &FsqliteAuthorityStore,
    cell_cx: &FsqliteCx,
    amount: u64,
    allow_commit: bool,
) -> Result<ReservedLeaseTransfer, EscrowSyncError> {
    let cell_id = cell.local().cell_id();
    let reservation = authority
        .reserve_from_unallocated_durable(auth_store, auth_cx, cell_id, amount)
        .await?;
    if !allow_commit {
        authority
            .abort_transfer_durable(auth_store, auth_cx, reservation)
            .await?;
        return Err(EscrowSyncError::AntiEntropy(AntiEntropyRefusal::Cancelled));
    }
    let outcome = cell
        .apply_grant_durable(
            cell_store,
            cell_cx,
            reservation.transfer_id,
            reservation.amount,
        )
        .await;
    settle_grant_attempt_on_durable_authority(authority, auth_store, auth_cx, reservation, outcome)
        .await
}

/// Executes a complete two-phase durable escrow replenishment from an in-memory
/// [`AuthorityEscrowLedger`] into `cell`, aborting ONLY on definite no-effect
/// refusal and keeping the reservation pending on ambiguous outcomes
/// (`AGENTS.md §5.2`). For crash-safe authority restarts, prefer
/// [`replenish_cell_from_durable_authority`] with [`DurableAuthorityEscrowLedger`].
///
/// # Errors
///
/// Returns [`EscrowSyncError`] on insufficient reserve, cancellation, or
/// durable store failure.
pub async fn replenish_cell_from_authority_durable(
    ledger: &mut AuthorityEscrowLedger,
    cell: &mut DurableEscrowCell,
    store: &FsqliteAuthorityStore,
    cx: &FsqliteCx,
    amount: u64,
    allow_commit: bool,
) -> Result<ReservedLeaseTransfer, EscrowSyncError> {
    let cell_id = cell.local().cell_id();
    let reservation = ledger.reserve_from_unallocated(cell_id, amount)?;
    if !allow_commit {
        ledger.abort_transfer(reservation)?;
        return Err(EscrowSyncError::AntiEntropy(AntiEntropyRefusal::Cancelled));
    }
    if let Err(err) = cell
        .apply_grant_durable(store, cx, reservation.transfer_id, reservation.amount)
        .await
    {
        if error_proves_no_effect(&err) {
            let _ = ledger.abort_transfer(reservation);
        }
        return Err(err);
    }
    ledger.commit_transfer(reservation)?;
    Ok(reservation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clustered_authority::NodeAuthorityContext;
    use fgit_authority::merkle_interval::{IntervalEntry, KeyspaceKind};
    use fgit_authority::{AuthorityLimits, StoreInstanceId};
    use fgit_resource::quota::escrow::{EscrowPolicy, verify_cluster_conservation};
    use fgit_runtime::{BudgetClass, RuntimeProfile};
    use fgit_types::hash::DigestBytes;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TENANT: TenantId = TenantId::from_bytes([0xC3; 16]);
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "fg-escrow-sync-{label}-{}-{}",
                std::process::id(),
                NEXT_TMP.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("create scratch dir");
            Self(p)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn digest_for(i: u64, v: u64) -> DigestBytes {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&i.to_be_bytes());
        buf[8..].copy_from_slice(&v.to_be_bytes());
        DigestBytes::try_new(&sha256_digest(&buf)).expect("sha256 digest")
    }

    #[test]
    fn durable_fsqlite_crash_recovery_preserves_local_used_and_prevents_oversubscription() {
        let scratch = ScratchDir::new("crash-recovery");
        let db_path = scratch.0.join("cell1_authority.db");
        let rt = RuntimeProfile::verification()
            .build()
            .expect("boot runtime");
        let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
        let cx = auth_cx.fsqlite();

        let mut ledger = AuthorityEscrowLedger::new(
            TENANT,
            EscrowPolicy {
                mode: EscrowMode::EscrowEnabled,
                global_quota: 500,
                soft_watermark_bps: 2_000,
                refill_chunk: 100,
            },
            HeadGeneration::FIRST,
        )
        .unwrap();

        // Phase 1: Boot cell 1, grant 300 from authority, spend 220 durably, then simulate abrupt crash!
        rt.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                cx,
                db_path.to_string_lossy().into_owned(),
                StoreInstanceId::from_raw(101),
                AuthorityLimits::default(),
            )
            .await
            .expect("open fsqlite store 1");

            let mut cell = DurableEscrowCell::open_and_recover(
                &store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .expect("init cell 1");

            // Cancelled replenishment aborts cleanly with 0 leaked quota!
            let cancelled = replenish_cell_from_authority_durable(
                &mut ledger,
                &mut cell,
                &store,
                cx,
                300,
                false,
            )
            .await;
            assert!(cancelled.is_err());
            assert_eq!(ledger.unallocated(), 500);
            ledger.verify_quiescence().unwrap();

            // Committed replenishment grants 300 durably.
            let grant_transfer = replenish_cell_from_authority_durable(
                &mut ledger,
                &mut cell,
                &store,
                cx,
                300,
                true,
            )
            .await
            .expect("commit durable grant");
            assert_eq!(grant_transfer.amount, 300);
            assert_eq!(ledger.unallocated(), 200);
            assert_eq!(cell.local().granted_budget(), 300);

            // Spend 220 across two durable debits -> remaining = 80.
            let d1 = cell.debit_local_durable(&store, cx, 120).await.unwrap();
            assert_eq!(d1.escrow_remaining, 180);
            let d2 = cell.debit_local_durable(&store, cx, 100).await.unwrap();
            assert_eq!(d2.escrow_remaining, 80);
            assert_eq!(cell.local().local_used(), 220);

            store.close(cx).await.expect("close store 1");
        });

        // Phase 2: Reopen fresh FsqliteAuthorityStore (simulating restart after SIGKILL!).
        // Durable hydration MUST restore local_used == 220 (NEVER reset to 0!), so
        // attempting to spend 81 MUST fail closed with QuotaEscrowExhausted!
        rt.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                cx,
                db_path.to_string_lossy().into_owned(),
                StoreInstanceId::from_raw(102),
                AuthorityLimits::default(),
            )
            .await
            .expect("reopen fsqlite store 2");

            let mut recovered = DurableEscrowCell::open_and_recover(
                &store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .expect("recover cell 1 from durable fsqlite");

            assert_eq!(recovered.local().granted_budget(), 300);
            assert_eq!(recovered.local().local_used(), 220);
            assert_eq!(recovered.local().remaining(), 80);

            assert!(matches!(
                recovered.debit_local_durable(&store, cx, 81).await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::QuotaEscrowExhausted {
                        cell_id: 1,
                        requested: 81,
                        remaining: 80,
                    }
                ))
            ));
            // Exact boundary debit of 80 succeeds and reaches Exhausted.
            let final_debit = recovered.debit_local_durable(&store, cx, 80).await.unwrap();
            assert_eq!(final_debit.escrow_remaining, 0);
            assert_eq!(final_debit.lease_state, LeaseState::Exhausted);
            assert!(verify_cluster_conservation(&ledger, &[recovered.local()]));

            // Deterministic fallback: switching to DirectAuthorityFallback refuses local debit cleanly.
            recovered
                .set_mode_durable(&store, cx, EscrowMode::DirectAuthorityFallback)
                .await
                .unwrap();
            assert!(matches!(
                recovered.debit_local_durable(&store, cx, 1).await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::DirectAuthorityRequired { cell_id: 1 }
                ))
            ));

            store.close(cx).await.expect("close store 2");
        });
    }

    #[test]
    fn multi_cell_merkle_sync_emits_galaxy_brain_card_and_e2e_ndjson_in_sha1_and_sha256() {
        let mut ledger = AuthorityEscrowLedger::new(
            TENANT,
            EscrowPolicy {
                mode: EscrowMode::EscrowEnabled,
                global_quota: 10_000,
                soft_watermark_bps: 2_000,
                refill_chunk: 1_000,
            },
            HeadGeneration::FIRST,
        )
        .unwrap();
        let r = ledger.reserve_from_unallocated(1, 4_000).unwrap();
        let grant = ledger.commit_transfer(r).unwrap();
        let mut cell =
            LocalCellEscrow::new_unhydrated(TENANT, 1, EscrowMode::EscrowEnabled, 2_000).unwrap();
        cell.hydrate_from_durable(grant, 500, 3).unwrap();

        for (algo, git_sha) in [
            (
                GitHashAlgorithm::Sha1,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            (
                GitHashAlgorithm::Sha256,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
        ] {
            let base: Vec<IntervalEntry> = (0..2_000)
                .map(|i| {
                    IntervalEntry::new(
                        format!("refs/heads/r-{i:05}").into_bytes(),
                        digest_for(i as u64, 1),
                    )
                    .unwrap()
                })
                .collect();
            let mut mutated = base.clone();
            mutated[42].value_digest = digest_for(42, 99);
            mutated[1337].value_digest = digest_for(1337, 99);
            mutated.push(
                IntervalEntry::new(
                    b"refs/heads/non-utf8-\xff\xfe".to_vec(),
                    digest_for(9999, 1),
                )
                .unwrap(),
            );

            let local = MerkleIntervalTree::build(
                algo,
                KeyspaceKind::Refs,
                HeadGeneration::try_new(5).unwrap(),
                base,
            )
            .unwrap();
            let remote = MerkleIntervalTree::build(
                algo,
                KeyspaceKind::Refs,
                HeadGeneration::try_new(6).unwrap(),
                mutated,
            )
            .unwrap();

            let outcome = drive_multi_cell_merkle_sync(
                &local,
                &remote,
                ReconciliationConfig::default(),
                &cell,
                &ledger,
                git_sha,
                "trace-k1hfq-sync-1",
                &mut || true,
            )
            .expect("multi-cell sync succeeds");

            assert_eq!(outcome.report.differences.len(), 3);
            assert_eq!(outcome.converged_local.root_digest(), remote.root_digest());
            assert_eq!(outcome.escrow_remaining, 3_500);
            assert_eq!(outcome.lease_state, LeaseState::Healthy);
            assert_eq!(outcome.obligations_outstanding, 0);
            outcome
                .galaxy_brain_card
                .verify_digest()
                .expect("galaxy-brain card commitment verifies");

            let ndjson = outcome.to_e2e_ndjson_line(git_sha);
            assert!(ndjson.contains("\"schema\":\"frankengit.e2e.v1\""));
            assert!(ndjson.contains("\"merkle_rounds\":"));
            assert!(ndjson.contains("\"merkle_bytes\":"));
            assert!(ndjson.contains("\"divergent_keys\":3"));
            assert!(ndjson.contains("\"escrow_remaining\":3500"));
            assert!(ndjson.contains("\"lease_state\":\"healthy\""));
            assert!(ndjson.contains("\"obligations_outstanding\":0"));
        }
    }

    #[test]
    fn durable_authority_restart_and_mid_commit_crash_conserve_global_quota_across_two_cells() {
        let scratch = ScratchDir::new("authority-restart");
        let auth_db = scratch
            .0
            .join("authority.db")
            .to_string_lossy()
            .into_owned();
        let cells_db = scratch.0.join("cells.db").to_string_lossy().into_owned();
        let rt = RuntimeProfile::verification().build().expect("runtime");
        let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
        let cx = auth_cx.fsqlite();
        let policy = EscrowPolicy {
            mode: EscrowMode::EscrowEnabled,
            global_quota: 500,
            soft_watermark_bps: 2_000,
            refill_chunk: 100,
        };

        // Part 1: Normal authority restart between cell 1 and cell 2 MUST NOT double-spend 800/500.
        rt.block_on(async {
            let mut a_store = FsqliteAuthorityStore::open(
                cx,
                auth_db.clone(),
                StoreInstanceId::from_raw(801),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut c_store = FsqliteAuthorityStore::open(
                cx,
                cells_db.clone(),
                StoreInstanceId::from_raw(802),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut authority =
                DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                    .await
                    .unwrap();
            let mut cell1 = DurableEscrowCell::open_and_recover(
                &c_store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            let _ = replenish_cell_from_durable_authority(
                &mut authority,
                &a_store,
                cx,
                &mut cell1,
                &c_store,
                cx,
                400,
                true,
            )
            .await
            .unwrap();
            let d1 = cell1.debit_local_durable(&c_store, cx, 400).await.unwrap();
            assert_eq!(d1.local_used, 400);
            a_store.close(cx).await.unwrap();
            c_store.close(cx).await.unwrap();

            // Authority restarts from disk.
            let mut a_store = FsqliteAuthorityStore::open(
                cx,
                auth_db.clone(),
                StoreInstanceId::from_raw(803),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut c_store = FsqliteAuthorityStore::open(
                cx,
                cells_db.clone(),
                StoreInstanceId::from_raw(804),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut authority =
                DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                    .await
                    .unwrap();
            assert_eq!(authority.ledger().unallocated(), 100);
            assert_eq!(authority.ledger().grant_for_cell(1), 400);

            let mut cell2 = DurableEscrowCell::open_and_recover(
                &c_store,
                cx,
                TENANT,
                2,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            // Refused case: cell 2 asking for 400 after authority restart MUST fail closed!
            assert!(matches!(
                replenish_cell_from_durable_authority(
                    &mut authority,
                    &a_store,
                    cx,
                    &mut cell2,
                    &c_store,
                    cx,
                    400,
                    true,
                )
                .await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::InsufficientEscrowForTransfer {
                        requested: 400,
                        available: 100,
                    }
                ))
            ));
            // Paired permitted twin: cell 2 asking for the remaining 100 succeeds; total used == 500.
            let _ = replenish_cell_from_durable_authority(
                &mut authority,
                &a_store,
                cx,
                &mut cell2,
                &c_store,
                cx,
                100,
                true,
            )
            .await
            .unwrap();
            let d2 = cell2.debit_local_durable(&c_store, cx, 100).await.unwrap();
            assert_eq!(d2.local_used, 100);
            assert_eq!(authority.ledger().unallocated(), 0);
            let cell1_check = DurableEscrowCell::open_and_recover(
                &c_store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            assert!(verify_cluster_conservation(
                authority.ledger(),
                &[cell1_check.local(), cell2.local()]
            ));
            a_store.close(cx).await.unwrap();
            c_store.close(cx).await.unwrap();
        });

        // Part 2: Kill authority BETWEEN "cell has the grant" and "ledger has committed".
        let auth_db2 = scratch
            .0
            .join("authority2.db")
            .to_string_lossy()
            .into_owned();
        let cells_db2 = scratch.0.join("cells2.db").to_string_lossy().into_owned();
        rt.block_on(async {
            let mut a_store = FsqliteAuthorityStore::open(
                cx,
                auth_db2.clone(),
                StoreInstanceId::from_raw(811),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut c_store = FsqliteAuthorityStore::open(
                cx,
                cells_db2.clone(),
                StoreInstanceId::from_raw(812),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut authority =
                DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                    .await
                    .unwrap();
            let mut cell1 = DurableEscrowCell::open_and_recover(
                &c_store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            // Step 1: Durably reserve on authority BEFORE cell receives grant.
            let res = authority
                .reserve_from_unallocated_durable(&a_store, cx, 1, 400)
                .await
                .unwrap();
            // Step 2: Cell durably applies grant (and spends 400).
            cell1
                .apply_grant_durable(&c_store, cx, res.transfer_id, res.amount)
                .await
                .unwrap();
            cell1.debit_local_durable(&c_store, cx, 400).await.unwrap();
            // Step 3: Authority dies BEFORE commit_transfer_durable!
            drop(authority);
            a_store.close(cx).await.unwrap();
            c_store.close(cx).await.unwrap();

            // Authority restarts: pending transfer is durable, unallocated is STILL 100.
            let mut a_store = FsqliteAuthorityStore::open(
                cx,
                auth_db2,
                StoreInstanceId::from_raw(813),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut c_store = FsqliteAuthorityStore::open(
                cx,
                cells_db2,
                StoreInstanceId::from_raw(814),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut authority =
                DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                    .await
                    .unwrap();
            assert_eq!(authority.ledger().unallocated(), 100);
            assert_eq!(authority.ledger().outstanding_transfers(), 1);
            assert!(authority.ledger().verify_quiescence().is_err());

            let cell1_rec = DurableEscrowCell::open_and_recover(
                &c_store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            let settled = authority
                .settle_pending_transfer_against_cell(&a_store, cx, res.transfer_id, &cell1_rec)
                .await
                .unwrap();
            assert_eq!(
                settled,
                PendingTransferSettlement::Committed {
                    new_cell_grant: 400
                }
            );
            authority.ledger().verify_quiescence().unwrap();
            assert_eq!(authority.ledger().unallocated(), 100);
            assert_eq!(authority.ledger().grant_for_cell(1), 400);

            // Cell 2 asking for 400 still refuses; asking for 100 succeeds.
            let mut cell2 = DurableEscrowCell::open_and_recover(
                &c_store,
                cx,
                TENANT,
                2,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            assert!(matches!(
                replenish_cell_from_durable_authority(
                    &mut authority,
                    &a_store,
                    cx,
                    &mut cell2,
                    &c_store,
                    cx,
                    400,
                    true,
                )
                .await,
                Err(EscrowSyncError::Escrow(
                    EscrowRefusal::InsufficientEscrowForTransfer {
                        requested: 400,
                        available: 100,
                    }
                ))
            ));
            let _ = replenish_cell_from_durable_authority(
                &mut authority,
                &a_store,
                cx,
                &mut cell2,
                &c_store,
                cx,
                100,
                true,
            )
            .await
            .unwrap();
            assert_eq!(cell2.local().granted_budget(), 100);
            a_store.close(cx).await.unwrap();
            c_store.close(cx).await.unwrap();
        });
    }

    #[test]
    fn duplicate_grant_replay_before_and_after_cell_restart_counts_once() {
        let scratch = ScratchDir::new("dup-grant");
        let db_path = scratch.0.join("cell.db").to_string_lossy().into_owned();
        let rt = RuntimeProfile::verification().build().expect("runtime");
        let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
        let cx = auth_cx.fsqlite();

        rt.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                cx,
                db_path.clone(),
                StoreInstanceId::from_raw(821),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut cell = DurableEscrowCell::open_and_recover(
                &store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            cell.apply_grant_durable(&store, cx, 7, 100).await.unwrap();
            cell.apply_grant_durable(&store, cx, 7, 100).await.unwrap();
            assert_eq!(cell.local().granted_budget(), 100);
            assert_eq!(cell.local().last_applied_transfer_id(), 7);
            store.close(cx).await.unwrap();

            // Restart cell and replay transfer 7 again -> STILL 100!
            let mut store = FsqliteAuthorityStore::open(
                cx,
                db_path,
                StoreInstanceId::from_raw(822),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut recovered = DurableEscrowCell::open_and_recover(
                &store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            assert_eq!(recovered.local().last_applied_transfer_id(), 7);
            recovered
                .apply_grant_durable(&store, cx, 7, 100)
                .await
                .unwrap();
            assert_eq!(recovered.local().granted_budget(), 100);
            // Paired permitted twin: transfer 8 credits 50 -> 150.
            recovered
                .apply_grant_durable(&store, cx, 8, 50)
                .await
                .unwrap();
            assert_eq!(recovered.local().granted_budget(), 150);
            store.close(cx).await.unwrap();
        });
    }

    #[test]
    fn ambiguous_cell_grant_keeps_reservation_pending_while_definite_refusal_aborts() {
        use fgit_authority::{AmbiguityReason, AuthorityRefusal};

        let scratch = ScratchDir::new("ambiguous-grant");
        let auth_db = scratch.0.join("auth.db").to_string_lossy().into_owned();
        let cell_db = scratch.0.join("cell.db").to_string_lossy().into_owned();
        let rt = RuntimeProfile::verification().build().expect("runtime");
        let auth_cx = NodeAuthorityContext::from_runtime(&rt, BudgetClass::Database);
        let cx = auth_cx.fsqlite();
        let policy = EscrowPolicy {
            mode: EscrowMode::EscrowEnabled,
            global_quota: 500,
            soft_watermark_bps: 2_000,
            refill_chunk: 100,
        };

        rt.block_on(async {
            let mut a_store = FsqliteAuthorityStore::open(
                cx,
                auth_db,
                StoreInstanceId::from_raw(831),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut c_store = FsqliteAuthorityStore::open(
                cx,
                cell_db,
                StoreInstanceId::from_raw(832),
                AuthorityLimits::default(),
            )
            .await
            .unwrap();
            let mut authority =
                DurableAuthorityEscrowLedger::open_and_recover(&a_store, cx, TENANT, policy)
                    .await
                    .unwrap();
            let mut cell1 = DurableEscrowCell::open_and_recover(
                &c_store,
                cx,
                TENANT,
                1,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();

            // 1. Ambiguous error MUST NOT refund reservation to unallocated!
            let res_amb = authority
                .reserve_from_unallocated_durable(&a_store, cx, 1, 400)
                .await
                .unwrap();
            // Simulate grant reaching cell1 disk before reply timed out.
            cell1
                .apply_grant_durable(&c_store, cx, res_amb.transfer_id, res_amb.amount)
                .await
                .unwrap();
            let amb_err = settle_grant_attempt_on_durable_authority(
                &mut authority,
                &a_store,
                cx,
                res_amb,
                Err(EscrowSyncError::Authority(AuthorityFailure::Ambiguous(
                    AmbiguityReason::Timeout,
                ))),
            )
            .await;
            assert!(matches!(
                amb_err,
                Err(EscrowSyncError::Authority(AuthorityFailure::Ambiguous(
                    AmbiguityReason::Timeout
                )))
            ));
            assert_eq!(authority.ledger().unallocated(), 100);
            assert_eq!(authority.ledger().outstanding_transfers(), 1);
            // Settle against cell1 -> commits 400 instead of double-allocating!
            let settled = authority
                .settle_pending_transfer_against_cell(&a_store, cx, res_amb.transfer_id, &cell1)
                .await
                .unwrap();
            assert_eq!(
                settled,
                PendingTransferSettlement::Committed {
                    new_cell_grant: 400
                }
            );
            assert_eq!(authority.ledger().unallocated(), 100);

            // 2. Ambiguous error where cell2 did NOT apply grant -> settles as Aborted.
            let cell2 = DurableEscrowCell::open_and_recover(
                &c_store,
                cx,
                TENANT,
                2,
                EscrowMode::EscrowEnabled,
                2_000,
            )
            .await
            .unwrap();
            let res_amb2 = authority
                .reserve_from_unallocated_durable(&a_store, cx, 2, 100)
                .await
                .unwrap();
            let _ = settle_grant_attempt_on_durable_authority(
                &mut authority,
                &a_store,
                cx,
                res_amb2,
                Err(EscrowSyncError::Authority(AuthorityFailure::Ambiguous(
                    AmbiguityReason::Timeout,
                ))),
            )
            .await;
            assert_eq!(authority.ledger().unallocated(), 0);
            assert_eq!(authority.ledger().outstanding_transfers(), 1);
            let settled2 = authority
                .settle_pending_transfer_against_cell(&a_store, cx, res_amb2.transfer_id, &cell2)
                .await
                .unwrap();
            assert_eq!(settled2, PendingTransferSettlement::Aborted);
            assert_eq!(authority.ledger().unallocated(), 100);

            // 3. Paired twin: definite Refused proves no effect and aborts immediately.
            let res_ref = authority
                .reserve_from_unallocated_durable(&a_store, cx, 2, 100)
                .await
                .unwrap();
            assert_eq!(authority.ledger().unallocated(), 0);
            let ref_err = settle_grant_attempt_on_durable_authority(
                &mut authority,
                &a_store,
                cx,
                res_ref,
                Err(EscrowSyncError::Authority(AuthorityFailure::Refused(
                    AuthorityRefusal::Unavailable,
                ))),
            )
            .await;
            assert!(matches!(
                ref_err,
                Err(EscrowSyncError::Authority(AuthorityFailure::Refused(
                    AuthorityRefusal::Unavailable
                )))
            ));
            assert_eq!(authority.ledger().unallocated(), 100);
            assert_eq!(authority.ledger().outstanding_transfers(), 0);
            authority.ledger().verify_quiescence().unwrap();
            a_store.close(cx).await.unwrap();
            c_store.close(cx).await.unwrap();
        });
    }
}
