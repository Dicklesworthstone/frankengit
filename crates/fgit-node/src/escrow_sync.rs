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
    AuthorityEscrowLedger, CellId, EscrowMode, EscrowRefusal, LeaseState, LocalCellEscrow,
    LocalDebitReceipt, ReservedLeaseTransfer,
};
use fgit_types::{GitHashAlgorithm, HeadGeneration, TenantId};
use fsqlite_types::cx::Cx as FsqliteCx;

/// Magic header for canonical fixed-width durable cell-escrow records.
const ESCROW_RECORD_MAGIC: &[u8; 8] = b"FGESC001";

/// Fixed byte length of one canonical durable cell-escrow record:
/// 8 (magic) + 16 (tenant) + 4 (cell_id) + 8 (granted) + 8 (local_used)
/// + 8 (commit_seq) + 8 (head_gen) + 1 (mode) + 32 (sha256) = 93 bytes.
const ESCROW_RECORD_LEN: usize = 93;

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
}

impl DurableEscrowCheckpoint {
    /// Encodes the checkpoint into a deterministic 93-byte canonical frame with
    /// a trailing SHA-256 commitment.
    #[must_use]
    pub fn encode(&self) -> [u8; ESCROW_RECORD_LEN] {
        let mut out = [0u8; ESCROW_RECORD_LEN];
        out[0..8].copy_from_slice(ESCROW_RECORD_MAGIC);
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
        let digest = sha256_digest(&out[..61]);
        out[61..93].copy_from_slice(&digest);
        out
    }

    /// Decodes and authenticates a 93-byte durable cell-escrow frame.
    ///
    /// # Errors
    ///
    /// Fails closed with [`EscrowSyncError::CorruptDurableState`] on length,
    /// magic, mode, generation, conservation (`local_used > granted_budget`),
    /// or SHA-256 digest mismatch.
    pub fn decode(bytes: &[u8]) -> Result<Self, EscrowSyncError> {
        if bytes.len() != ESCROW_RECORD_LEN {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "unexpected durable escrow record byte length",
            });
        }
        if &bytes[0..8] != ESCROW_RECORD_MAGIC {
            return Err(EscrowSyncError::CorruptDurableState {
                reason: "invalid durable escrow magic header",
            });
        }
        let expected = sha256_digest(&bytes[..61]);
        if bytes[61..93] != expected {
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
        })
    }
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
    head_key: HeadKey,
    head_token: Option<AuthorityVersionToken>,
    head_generation: Option<HeadGeneration>,
}

impl DurableEscrowCell {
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
                local.set_mode(mode);
                local.hydrate_from_durable(
                    checkpoint.granted_budget,
                    checkpoint.local_used,
                    checkpoint.commit_seq,
                )?;
                Ok(Self {
                    local,
                    head_key,
                    head_token: Some(head.token()),
                    head_generation: Some(head.generation()),
                })
            }
            HeadRead::Absent => {
                local.hydrate_from_durable(0, 0, 0)?;
                let mut cell = Self {
                    local,
                    head_key,
                    head_token: None,
                    head_generation: None,
                };
                cell.persist_checkpoint(store, cx).await?;
                Ok(cell)
            }
        }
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
        let prev = self.local.clone();
        self.local.set_mode(mode);
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.local = prev;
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
        let prev = self.local.clone();
        let receipt = self.local.try_debit_local(cost)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.local = prev;
            return Err(err);
        }
        Ok(receipt)
    }

    /// Commits a reserved authority lease transfer into this cell's durable
    /// escrow grant.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowSyncError`] on overflow or durable commit failure.
    pub async fn apply_grant_durable(
        &mut self,
        store: &FsqliteAuthorityStore,
        cx: &FsqliteCx,
        transfer_id: u64,
        amount: u64,
    ) -> Result<(), EscrowSyncError> {
        let prev = self.local.clone();
        self.local.apply_committed_grant(transfer_id, amount)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.local = prev;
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
        let prev = self.local.clone();
        let new_grant = self.local.surrender_surplus(amount)?;
        if let Err(err) = self.persist_checkpoint(store, cx).await {
            self.local = prev;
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

/// Executes a complete two-phase durable escrow replenishment from authority's
/// `unallocated` reserve into `cell`, aborting cleanly on cancellation or
/// persistence failure with zero leaked quota!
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
        let _ = ledger.abort_transfer(reservation);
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
}
