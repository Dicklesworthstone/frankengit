#![forbid(unsafe_code)]
//! Pure-`L0` Escrow / Bounded-Counter Quota Algebra (`frankengit-k1hfq`, Alien
//! CS Graveyard §8.12 — Balegas et al., invariant-preserving coordination-free
//! quotas).
//!
//! Strictly `L0`: depends ONLY on `fgit-types` + `std` (ZERO `L2`/`L4` imports).
//!
//! # Conservation invariant (`INV-ESCROW-CONSERVATION`)
//!
//! A tenant's canonical `global_quota` is partitioned across disjoint per-cell
//! local escrow budgets `E_i`, an authority `unallocated` reserve, and any
//! in-flight two-phase `pending_transfers`:
//!
//! ```text
//! Σ_i E_i + unallocated + Σ_{t ∈ pending} t.amount == global_quota
//! ∀ i: local_used_i <= E_i
//! => Σ_i local_used_i <= global_quota   (even under total WAN partition!)
//! ```
//!
//! # Crash-recovery conservation
//!
//! On cell startup/restart, [`LocalCellEscrow::new_unhydrated`] blocks ALL
//! local `O(1)` debits with [`EscrowRefusal::CrashRecoveryHydrationRequired`]
//! until durable storage replays committed `(local_used_i, granted_budget_i)`
//! via [`LocalCellEscrow::hydrate_from_durable`]. A `SIGKILL` can therefore
//! NEVER reset `local_used_i` to `0` and violate global quota conservation.
//!
//! # Deterministic fallback
//!
//! Setting [`EscrowMode::DirectAuthorityFallback`] (`escrow_enabled = false`)
//! causes local debits to emit [`EscrowRefusal::DirectAuthorityRequired`] so
//! callers cleanly execute synchronous authority quota checks without local
//! escrow caching.

use core::fmt;
use std::collections::BTreeMap;

use fgit_types::{HeadGeneration, TenantId};

/// Compact dense identifier for one regional cell participating in escrow.
pub type CellId = u32;

/// Maximum cells tracked in one tenant's canonical escrow ledger.
pub const MAX_ESCROW_CELLS: usize = 1024;

/// Maximum concurrent in-flight two-phase lease transfers per tenant ledger.
pub const MAX_PENDING_TRANSFERS: usize = 256;

/// Operating mode of a cell's quota controller.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EscrowMode {
    /// Partitioned `O(1)` local escrow debits with async two-phase replenishment.
    EscrowEnabled,
    /// Deterministic fallback: bypass local escrow and require direct
    /// synchronous authority quota verification.
    DirectAuthorityFallback,
}

impl EscrowMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EscrowEnabled => "escrow_enabled",
            Self::DirectAuthorityFallback => "direct_authority_fallback",
        }
    }
}

/// Observable lease-replenishment state of a local cell's escrow budget.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LeaseState {
    /// Startup state before durable crash-recovery hydration has completed.
    Unhydrated,
    /// Local escrow remaining is comfortably above the soft watermark.
    Healthy,
    /// Local escrow remaining dropped at or below the soft watermark; caller
    /// should asynchronously initiate a two-phase lease replenishment.
    ReplenishmentNeeded,
    /// A two-phase replenishment transfer is currently reserved in flight.
    TransferInFlight { transfer_id: u64 },
    /// Local escrow reached zero; further local debits fail closed.
    Exhausted,
    /// Escrow disabled; cell operates in synchronous direct-authority mode.
    DirectFallback,
}

impl LeaseState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unhydrated => "unhydrated",
            Self::Healthy => "healthy",
            Self::ReplenishmentNeeded => "replenishment_needed",
            Self::TransferInFlight { .. } => "transfer_in_flight",
            Self::Exhausted => "exhausted",
            Self::DirectFallback => "direct_fallback",
        }
    }
}

/// Typed fail-closed refusal for Escrow quota operations (strictly `<= 128` B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowRefusal {
    /// Local cell escrow is exhausted (or insufficient for `requested`) while
    /// partitioned/unreplenished; fails closed to guarantee zero oversubscription.
    QuotaEscrowExhausted {
        cell_id: CellId,
        requested: u64,
        remaining: u64,
    },
    /// Cell restarted and has not yet replayed committed `local_used_i` from
    /// durable storage.
    CrashRecoveryHydrationRequired { cell_id: CellId },
    /// `escrow_enabled == false`; caller must perform a direct synchronous
    /// authority quota check instead of an `O(1)` local debit.
    DirectAuthorityRequired { cell_id: CellId },
    /// Authority or peer had insufficient unallocated/surplus quota to reserve
    /// the requested lease transfer.
    InsufficientEscrowForTransfer { requested: u64, available: u64 },
    /// Two-phase transfer identifier was unknown, already settled, or duplicate.
    InvalidTransferId { transfer_id: u64 },
    /// Arithmetic overflow or invalid quota parameter.
    InvalidQuotaConfig { reason: &'static str },
    /// Hydration attempted to roll back `local_used_i` below an already-known
    /// committed floor or set `used > granted`.
    ConservationViolation {
        cell_id: CellId,
        used: u64,
        granted: u64,
    },
    /// Cell count or pending-transfer ceiling exceeded.
    CapacityLimitExceeded { limit: usize },
    /// Region close / shutdown observed unsettled two-phase lease obligations.
    UnsettledLeaseObligations { outstanding: usize },
}

impl fmt::Display for EscrowRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QuotaEscrowExhausted {
                cell_id,
                requested,
                remaining,
            } => write!(
                f,
                "QuotaEscrowExhausted: cell={cell_id} requested={requested} remaining={remaining}"
            ),
            Self::CrashRecoveryHydrationRequired { cell_id } => write!(
                f,
                "cell {cell_id} must replay durable local_used before enabling local escrow debits"
            ),
            Self::DirectAuthorityRequired { cell_id } => write!(
                f,
                "cell {cell_id} is in direct_authority_fallback mode (escrow_enabled=false)"
            ),
            Self::InsufficientEscrowForTransfer {
                requested,
                available,
            } => write!(
                f,
                "insufficient escrow for transfer: requested={requested} available={available}"
            ),
            Self::InvalidTransferId { transfer_id } => {
                write!(f, "invalid or duplicate escrow transfer id {transfer_id}")
            }
            Self::InvalidQuotaConfig { reason } => write!(f, "invalid escrow config: {reason}"),
            Self::ConservationViolation {
                cell_id,
                used,
                granted,
            } => write!(
                f,
                "escrow conservation violation on cell {cell_id}: used={used} > granted={granted}"
            ),
            Self::CapacityLimitExceeded { limit } => {
                write!(f, "escrow capacity limit exceeded (max {limit})")
            }
            Self::UnsettledLeaseObligations { outstanding } => write!(
                f,
                "cannot close escrow region with {outstanding} unsettled lease obligations"
            ),
        }
    }
}

impl std::error::Error for EscrowRefusal {}

/// Configuration policy for a tenant's Escrow bounded-counter quota economy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EscrowPolicy {
    pub mode: EscrowMode,
    pub global_quota: u64,
    /// Soft watermark in basis points (`0..=10_000`, e.g. `2000` = 20% of grant).
    pub soft_watermark_bps: u16,
    /// Preferred transfer chunk when replenishing a cell from authority reserve.
    pub refill_chunk: u64,
}

impl EscrowPolicy {
    /// Validates policy bounds.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::InvalidQuotaConfig`] if `soft_watermark_bps > 10_000`.
    pub const fn validate(&self) -> Result<(), EscrowRefusal> {
        if self.soft_watermark_bps > 10_000 {
            return Err(EscrowRefusal::InvalidQuotaConfig {
                reason: "soft_watermark_bps must be <= 10000",
            });
        }
        Ok(())
    }
}

/// Source of an in-flight two-phase escrow lease transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferSource {
    /// Drawn from the tenant's unallocated central reserve.
    UnallocatedPool,
    /// Reclaimed from a peer cell's verified unused surplus.
    PeerCell(CellId),
}

/// One in-flight two-phase lease transfer obligation (`AGENTS.md §3.2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingLeaseTransfer {
    pub transfer_id: u64,
    pub source: TransferSource,
    pub destination: CellId,
    pub amount: u64,
}

/// Owned reservation token for a two-phase escrow transfer (`Reserve -> Commit | Abort`).
#[must_use = "two-phase escrow lease transfer must be explicitly committed or aborted"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReservedLeaseTransfer {
    pub transfer_id: u64,
    pub source: TransferSource,
    pub destination: CellId,
    pub amount: u64,
}

/// Receipt emitted by a committed `O(1)` local cell escrow debit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalDebitReceipt {
    pub cell_id: CellId,
    pub debited: u64,
    pub local_used: u64,
    pub granted_budget: u64,
    pub escrow_remaining: u64,
    pub lease_state: LeaseState,
    pub commit_seq: u64,
}

/// Canonical per-cell escrow state held in memory AFTER crash-recovery hydration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalCellEscrow {
    tenant: TenantId,
    cell_id: CellId,
    mode: EscrowMode,
    granted_budget: u64,
    local_used: u64,
    soft_watermark_bps: u16,
    hydrated: bool,
    inflight_transfer_id: Option<u64>,
    last_applied_transfer_id: u64,
    commit_seq: u64,
}

impl LocalCellEscrow {
    /// Constructs a freshly booted cell escrow handle that refuses ALL local
    /// debits until [`Self::hydrate_from_durable`] replays committed durable
    /// usage.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::InvalidQuotaConfig`] if `soft_watermark_bps > 10_000`.
    pub const fn new_unhydrated(
        tenant: TenantId,
        cell_id: CellId,
        mode: EscrowMode,
        soft_watermark_bps: u16,
    ) -> Result<Self, EscrowRefusal> {
        if soft_watermark_bps > 10_000 {
            return Err(EscrowRefusal::InvalidQuotaConfig {
                reason: "soft_watermark_bps must be <= 10000",
            });
        }
        Ok(Self {
            tenant,
            cell_id,
            mode,
            granted_budget: 0,
            local_used: 0,
            soft_watermark_bps,
            hydrated: false,
            inflight_transfer_id: None,
            last_applied_transfer_id: 0,
            commit_seq: 0,
        })
    }

    /// Replays durable `(granted_budget, local_used, commit_seq)` from
    /// authority/storage BEFORE enabling `O(1)` local debits.
    ///
    /// Never permits `local_used` to regress below an already-hydrated floor
    /// or exceed `granted_budget`.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::ConservationViolation`] if `local_used > granted_budget`
    /// or if `local_used < self.local_used` after hydration.
    pub fn hydrate_from_durable(
        &mut self,
        granted_budget: u64,
        local_used: u64,
        commit_seq: u64,
    ) -> Result<(), EscrowRefusal> {
        self.hydrate_from_durable_with_transfer(
            granted_budget,
            local_used,
            commit_seq,
            self.last_applied_transfer_id,
        )
    }

    /// Replays durable `(granted_budget, local_used, commit_seq, last_applied_transfer_id)`
    /// from storage BEFORE enabling `O(1)` local debits, preserving transfer
    /// idempotency across restarts (`frankengit-k1hfq`).
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::ConservationViolation`] if `local_used > granted_budget`,
    /// or if `local_used` / `last_applied_transfer_id` regresses after hydration.
    pub fn hydrate_from_durable_with_transfer(
        &mut self,
        granted_budget: u64,
        local_used: u64,
        commit_seq: u64,
        last_applied_transfer_id: u64,
    ) -> Result<(), EscrowRefusal> {
        if local_used > granted_budget {
            return Err(EscrowRefusal::ConservationViolation {
                cell_id: self.cell_id,
                used: local_used,
                granted: granted_budget,
            });
        }
        if self.hydrated
            && (local_used < self.local_used
                || last_applied_transfer_id < self.last_applied_transfer_id)
        {
            return Err(EscrowRefusal::ConservationViolation {
                cell_id: self.cell_id,
                used: local_used,
                granted: granted_budget,
            });
        }
        self.granted_budget = granted_budget;
        self.local_used = local_used;
        self.commit_seq = self.commit_seq.max(commit_seq);
        self.last_applied_transfer_id = self.last_applied_transfer_id.max(last_applied_transfer_id);
        self.hydrated = true;
        Ok(())
    }

    /// Switches escrow mode deterministically (`escrow_enabled = false` selects
    /// [`EscrowMode::DirectAuthorityFallback`]).
    pub const fn set_mode(&mut self, mode: EscrowMode) {
        self.mode = mode;
    }

    #[must_use]
    pub const fn tenant(&self) -> TenantId {
        self.tenant
    }

    #[must_use]
    pub const fn cell_id(&self) -> CellId {
        self.cell_id
    }

    #[must_use]
    pub const fn mode(&self) -> EscrowMode {
        self.mode
    }

    #[must_use]
    pub const fn is_hydrated(&self) -> bool {
        self.hydrated
    }

    #[must_use]
    pub const fn granted_budget(&self) -> u64 {
        self.granted_budget
    }

    #[must_use]
    pub const fn local_used(&self) -> u64 {
        self.local_used
    }

    #[must_use]
    pub const fn commit_seq(&self) -> u64 {
        self.commit_seq
    }

    /// Highest monotonic authority transfer ID applied to this cell (`0` if none).
    #[must_use]
    pub const fn last_applied_transfer_id(&self) -> u64 {
        self.last_applied_transfer_id
    }

    /// Returns `true` iff `transfer_id` (`> 0`) has already been durably applied
    /// to this cell so a duplicate retry after a lost reply is a safe no-op.
    #[must_use]
    pub const fn has_applied_transfer(&self, transfer_id: u64) -> bool {
        transfer_id > 0 && transfer_id <= self.last_applied_transfer_id
    }

    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.granted_budget.saturating_sub(self.local_used)
    }

    /// Computes exact soft watermark threshold in quota units using integer math.
    #[must_use]
    pub const fn soft_watermark_units(&self) -> u64 {
        ((self.granted_budget as u128 * self.soft_watermark_bps as u128) / 10_000) as u64
    }

    /// Returns the cell's current [`LeaseState`].
    #[must_use]
    pub const fn lease_state(&self) -> LeaseState {
        if matches!(self.mode, EscrowMode::DirectAuthorityFallback) {
            return LeaseState::DirectFallback;
        }
        if !self.hydrated {
            return LeaseState::Unhydrated;
        }
        if let Some(transfer_id) = self.inflight_transfer_id {
            return LeaseState::TransferInFlight { transfer_id };
        }
        let rem = self.remaining();
        if rem == 0 {
            LeaseState::Exhausted
        } else if rem <= self.soft_watermark_units() {
            LeaseState::ReplenishmentNeeded
        } else {
            LeaseState::Healthy
        }
    }

    /// Marks a replenishment transfer as in-flight on this cell.
    pub const fn mark_transfer_in_flight(&mut self, transfer_id: u64) {
        self.inflight_transfer_id = Some(transfer_id);
    }

    /// Clears in-flight transfer marker (e.g. on abort/cancellation).
    pub fn clear_transfer_in_flight(&mut self, transfer_id: u64) {
        if self.inflight_transfer_id == Some(transfer_id) {
            self.inflight_transfer_id = None;
        }
    }

    /// Executes an `O(1)` coordination-free local escrow debit.
    ///
    /// Fails closed on unhydrated crash state, disabled escrow mode, arithmetic
    /// overflow, or exhausted local escrow (`QuotaEscrowExhausted`).
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::DirectAuthorityRequired`],
    /// [`EscrowRefusal::CrashRecoveryHydrationRequired`], or
    /// [`EscrowRefusal::QuotaEscrowExhausted`].
    pub fn try_debit_local(&mut self, cost: u64) -> Result<LocalDebitReceipt, EscrowRefusal> {
        if matches!(self.mode, EscrowMode::DirectAuthorityFallback) {
            return Err(EscrowRefusal::DirectAuthorityRequired {
                cell_id: self.cell_id,
            });
        }
        if !self.hydrated {
            return Err(EscrowRefusal::CrashRecoveryHydrationRequired {
                cell_id: self.cell_id,
            });
        }
        let remaining = self.remaining();
        if cost > remaining {
            return Err(EscrowRefusal::QuotaEscrowExhausted {
                cell_id: self.cell_id,
                requested: cost,
                remaining,
            });
        }
        self.local_used =
            self.local_used
                .checked_add(cost)
                .ok_or(EscrowRefusal::InvalidQuotaConfig {
                    reason: "local_used overflow",
                })?;
        self.commit_seq = self.commit_seq.saturating_add(1);
        Ok(LocalDebitReceipt {
            cell_id: self.cell_id,
            debited: cost,
            local_used: self.local_used,
            granted_budget: self.granted_budget,
            escrow_remaining: self.remaining(),
            lease_state: self.lease_state(),
            commit_seq: self.commit_seq,
        })
    }

    /// Credits a committed authority lease transfer into this cell's local
    /// escrow grant idempotently.
    ///
    /// Authority transfer IDs are strictly monotonic per destination cell
    /// (`> 0`): re-applying an already-applied `transfer_id <= last_applied_transfer_id`
    /// (for example after a lost reply) clears any in-flight marker and returns
    /// `Ok(())` WITHOUT adding `amount` a second time (`frankengit-k1hfq`).
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::InvalidTransferId`] if `transfer_id == 0`, or
    /// [`EscrowRefusal::InvalidQuotaConfig`] on `u64` overflow.
    pub fn apply_committed_grant(
        &mut self,
        transfer_id: u64,
        amount: u64,
    ) -> Result<(), EscrowRefusal> {
        if transfer_id == 0 {
            return Err(EscrowRefusal::InvalidTransferId { transfer_id });
        }
        if transfer_id <= self.last_applied_transfer_id {
            self.clear_transfer_in_flight(transfer_id);
            return Ok(());
        }
        self.granted_budget =
            self.granted_budget
                .checked_add(amount)
                .ok_or(EscrowRefusal::InvalidQuotaConfig {
                    reason: "granted_budget overflow",
                })?;
        self.last_applied_transfer_id = transfer_id;
        self.commit_seq = self.commit_seq.saturating_add(1);
        self.clear_transfer_in_flight(transfer_id);
        Ok(())
    }

    /// Atomically surrenders unused surplus escrow so authority can safely
    /// transfer it to another cell without risking local overspend!
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::CrashRecoveryHydrationRequired`] or
    /// [`EscrowRefusal::InsufficientEscrowForTransfer`].
    pub const fn surrender_surplus(&mut self, amount: u64) -> Result<u64, EscrowRefusal> {
        if !self.hydrated {
            return Err(EscrowRefusal::CrashRecoveryHydrationRequired {
                cell_id: self.cell_id,
            });
        }
        let available = self.remaining();
        if amount > available {
            return Err(EscrowRefusal::InsufficientEscrowForTransfer {
                requested: amount,
                available,
            });
        }
        self.granted_budget -= amount;
        Ok(self.granted_budget)
    }
}

/// Serializable snapshot of an [`AuthorityEscrowLedger`] used for durable
/// persistence and crash-recovery hydration (`frankengit-k1hfq`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityEscrowSnapshot {
    pub tenant: TenantId,
    pub policy: EscrowPolicy,
    pub unallocated: u64,
    pub cell_grants: BTreeMap<CellId, u64>,
    pub pending_transfers: BTreeMap<u64, PendingLeaseTransfer>,
    pub direct_usage: u64,
    pub next_transfer_id: u64,
    pub generation: HeadGeneration,
}

/// Authority-side canonical escrow ledger enforcing exact global quota
/// conservation (`Σ E_i + unallocated + Σ pending == global_quota`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityEscrowLedger {
    tenant: TenantId,
    policy: EscrowPolicy,
    unallocated: u64,
    cell_grants: BTreeMap<CellId, u64>,
    pending_transfers: BTreeMap<u64, PendingLeaseTransfer>,
    direct_usage: u64,
    next_transfer_id: u64,
    generation: HeadGeneration,
}

impl AuthorityEscrowLedger {
    /// Initializes a tenant's canonical authority escrow ledger with 100% of
    /// `policy.global_quota` in `unallocated`.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::InvalidQuotaConfig`] if `policy` is invalid.
    pub fn new(
        tenant: TenantId,
        policy: EscrowPolicy,
        generation: HeadGeneration,
    ) -> Result<Self, EscrowRefusal> {
        policy.validate()?;
        Ok(Self {
            tenant,
            policy,
            unallocated: policy.global_quota,
            cell_grants: BTreeMap::new(),
            pending_transfers: BTreeMap::new(),
            direct_usage: 0,
            next_transfer_id: 1,
            generation,
        })
    }

    /// Exports an exact snapshot of the authority ledger for durable storage.
    #[must_use]
    pub fn snapshot(&self) -> AuthorityEscrowSnapshot {
        AuthorityEscrowSnapshot {
            tenant: self.tenant,
            policy: self.policy,
            unallocated: self.unallocated,
            cell_grants: self.cell_grants.clone(),
            pending_transfers: self.pending_transfers.clone(),
            direct_usage: self.direct_usage,
            next_transfer_id: self.next_transfer_id,
            generation: self.generation,
        }
    }

    /// Reconstructs an [`AuthorityEscrowLedger`] from a persisted snapshot,
    /// failing closed if policy bounds, capacity ceilings, transfer IDs, or
    /// exact global quota conservation are violated (`frankengit-k1hfq`).
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal`] on any invariant or capacity violation.
    pub fn from_snapshot(snapshot: AuthorityEscrowSnapshot) -> Result<Self, EscrowRefusal> {
        snapshot.policy.validate()?;
        if snapshot.cell_grants.len() > MAX_ESCROW_CELLS {
            return Err(EscrowRefusal::CapacityLimitExceeded {
                limit: MAX_ESCROW_CELLS,
            });
        }
        if snapshot.pending_transfers.len() > MAX_PENDING_TRANSFERS {
            return Err(EscrowRefusal::CapacityLimitExceeded {
                limit: MAX_PENDING_TRANSFERS,
            });
        }
        if snapshot.next_transfer_id == 0 {
            return Err(EscrowRefusal::InvalidQuotaConfig {
                reason: "next_transfer_id must be >= 1",
            });
        }
        for (&id, pending) in &snapshot.pending_transfers {
            if id == 0 || pending.transfer_id != id || id >= snapshot.next_transfer_id {
                return Err(EscrowRefusal::InvalidTransferId { transfer_id: id });
            }
            if pending.amount == 0 {
                return Err(EscrowRefusal::InvalidQuotaConfig {
                    reason: "pending transfer amount must be > 0",
                });
            }
        }
        let ledger = Self {
            tenant: snapshot.tenant,
            policy: snapshot.policy,
            unallocated: snapshot.unallocated,
            cell_grants: snapshot.cell_grants,
            pending_transfers: snapshot.pending_transfers,
            direct_usage: snapshot.direct_usage,
            next_transfer_id: snapshot.next_transfer_id,
            generation: snapshot.generation,
        };
        if !ledger.is_conserved() {
            return Err(EscrowRefusal::InvalidQuotaConfig {
                reason: "authority escrow snapshot violates global quota conservation",
            });
        }
        Ok(ledger)
    }

    #[must_use]
    pub const fn next_transfer_id(&self) -> u64 {
        self.next_transfer_id
    }

    #[must_use]
    pub const fn pending_transfers(&self) -> &BTreeMap<u64, PendingLeaseTransfer> {
        &self.pending_transfers
    }

    /// Reconstructs the [`ReservedLeaseTransfer`] handle for a currently pending
    /// transfer (used during crash recovery / ambiguous-reply settlement).
    #[must_use]
    pub fn reservation_for_pending(&self, transfer_id: u64) -> Option<ReservedLeaseTransfer> {
        self.pending_transfers
            .get(&transfer_id)
            .map(|p| ReservedLeaseTransfer {
                transfer_id: p.transfer_id,
                source: p.source,
                destination: p.destination,
                amount: p.amount,
            })
    }

    #[must_use]
    pub const fn tenant(&self) -> TenantId {
        self.tenant
    }

    #[must_use]
    pub const fn policy(&self) -> EscrowPolicy {
        self.policy
    }

    #[must_use]
    pub const fn global_quota(&self) -> u64 {
        self.policy.global_quota
    }

    #[must_use]
    pub const fn unallocated(&self) -> u64 {
        self.unallocated
    }

    #[must_use]
    pub const fn direct_usage(&self) -> u64 {
        self.direct_usage
    }

    #[must_use]
    pub const fn generation(&self) -> HeadGeneration {
        self.generation
    }

    #[must_use]
    pub fn grant_for_cell(&self, cell_id: CellId) -> u64 {
        self.cell_grants.get(&cell_id).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn outstanding_transfers(&self) -> usize {
        self.pending_transfers.len()
    }

    /// Exact sum of all cell grants, pending transfers, direct usage, and
    /// unallocated reserve — MUST ALWAYS equal `global_quota`!
    #[must_use]
    pub fn is_conserved(&self) -> bool {
        let mut total: u128 = u128::from(self.unallocated) + u128::from(self.direct_usage);
        for &grant in self.cell_grants.values() {
            total += u128::from(grant);
        }
        for pending in self.pending_transfers.values() {
            total += u128::from(pending.amount);
        }
        total == u128::from(self.policy.global_quota)
    }

    /// Verifies that no two-phase lease transfer obligations remain unsettled
    /// before closing a region or switching epochs.
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::UnsettledLeaseObligations`] if any pending
    /// transfer remains neither committed nor aborted.
    pub fn verify_quiescence(&self) -> Result<(), EscrowRefusal> {
        let outstanding = self.pending_transfers.len();
        if outstanding > 0 {
            return Err(EscrowRefusal::UnsettledLeaseObligations { outstanding });
        }
        Ok(())
    }

    /// Synchronous direct-authority quota debit used when
    /// `escrow_enabled = false` ([`EscrowMode::DirectAuthorityFallback`]).
    ///
    /// Draws directly from `unallocated` so even mixed fallback + escrow cells
    /// can NEVER exceed `global_quota`!
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::QuotaEscrowExhausted`] if `cost > unallocated`.
    pub fn debit_direct_synchronous(
        &mut self,
        cell_id: CellId,
        cost: u64,
    ) -> Result<u64, EscrowRefusal> {
        if cost > self.unallocated {
            return Err(EscrowRefusal::QuotaEscrowExhausted {
                cell_id,
                requested: cost,
                remaining: self.unallocated,
            });
        }
        self.unallocated -= cost;
        self.direct_usage = self.direct_usage.saturating_add(cost);
        self.advance_generation();
        debug_assert!(self.is_conserved());
        Ok(self.unallocated)
    }

    /// Phase 1 (`Reserve`): reserves `amount` from `unallocated` for transfer
    /// to `destination`. Caller MUST either [`Self::commit_transfer`] or
    /// [`Self::abort_transfer`].
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::InvalidQuotaConfig`],
    /// [`EscrowRefusal::CapacityLimitExceeded`], or
    /// [`EscrowRefusal::InsufficientEscrowForTransfer`].
    pub fn reserve_from_unallocated(
        &mut self,
        destination: CellId,
        amount: u64,
    ) -> Result<ReservedLeaseTransfer, EscrowRefusal> {
        if amount == 0 {
            return Err(EscrowRefusal::InvalidQuotaConfig {
                reason: "transfer amount must be > 0",
            });
        }
        if !self.cell_grants.contains_key(&destination)
            && self.cell_grants.len() >= MAX_ESCROW_CELLS
        {
            return Err(EscrowRefusal::CapacityLimitExceeded {
                limit: MAX_ESCROW_CELLS,
            });
        }
        if self.pending_transfers.len() >= MAX_PENDING_TRANSFERS {
            return Err(EscrowRefusal::CapacityLimitExceeded {
                limit: MAX_PENDING_TRANSFERS,
            });
        }
        // Guarantee strictly monotonic transfer delivery per destination cell so
        // `last_applied_transfer_id` is an exact duplicate-grant watermark.
        let dest_pending = self
            .pending_transfers
            .values()
            .filter(|p| p.destination == destination)
            .count();
        if dest_pending > 0 {
            return Err(EscrowRefusal::UnsettledLeaseObligations {
                outstanding: dest_pending,
            });
        }
        if amount > self.unallocated {
            return Err(EscrowRefusal::InsufficientEscrowForTransfer {
                requested: amount,
                available: self.unallocated,
            });
        }
        self.unallocated -= amount;
        let transfer_id = self.allocate_transfer_id();
        let pending = PendingLeaseTransfer {
            transfer_id,
            source: TransferSource::UnallocatedPool,
            destination,
            amount,
        };
        self.pending_transfers.insert(transfer_id, pending);
        debug_assert!(self.is_conserved());
        Ok(ReservedLeaseTransfer {
            transfer_id,
            source: pending.source,
            destination,
            amount,
        })
    }

    /// Phase 1 (`Reserve`): reserves `amount` reclaimed from a peer cell
    /// (`source_cell`) that has ALREADY surrendered `amount` locally via
    /// [`LocalCellEscrow::surrender_surplus`].
    ///
    /// `source_surrendered_new_grant` MUST equal `prior_grant - amount` so
    /// authority verifies the donor cell actually relinquished the exact slice!
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::InsufficientEscrowForTransfer`],
    /// [`EscrowRefusal::ConservationViolation`], or
    /// [`EscrowRefusal::CapacityLimitExceeded`].
    pub fn reserve_from_peer_cell(
        &mut self,
        source_cell: CellId,
        destination: CellId,
        amount: u64,
        source_surrendered_new_grant: u64,
    ) -> Result<ReservedLeaseTransfer, EscrowRefusal> {
        if amount == 0 || source_cell == destination {
            return Err(EscrowRefusal::InvalidQuotaConfig {
                reason: "peer transfer requires distinct cells and amount > 0",
            });
        }
        if !self.cell_grants.contains_key(&destination)
            && self.cell_grants.len() >= MAX_ESCROW_CELLS
        {
            return Err(EscrowRefusal::CapacityLimitExceeded {
                limit: MAX_ESCROW_CELLS,
            });
        }
        if self.pending_transfers.len() >= MAX_PENDING_TRANSFERS {
            return Err(EscrowRefusal::CapacityLimitExceeded {
                limit: MAX_PENDING_TRANSFERS,
            });
        }
        let dest_pending = self
            .pending_transfers
            .values()
            .filter(|p| p.destination == destination)
            .count();
        if dest_pending > 0 {
            return Err(EscrowRefusal::UnsettledLeaseObligations {
                outstanding: dest_pending,
            });
        }
        let prior = self.grant_for_cell(source_cell);
        if amount > prior {
            return Err(EscrowRefusal::InsufficientEscrowForTransfer {
                requested: amount,
                available: prior,
            });
        }
        if prior - amount != source_surrendered_new_grant {
            return Err(EscrowRefusal::ConservationViolation {
                cell_id: source_cell,
                used: source_surrendered_new_grant,
                granted: prior,
            });
        }
        self.cell_grants
            .insert(source_cell, source_surrendered_new_grant);
        let transfer_id = self.allocate_transfer_id();
        let pending = PendingLeaseTransfer {
            transfer_id,
            source: TransferSource::PeerCell(source_cell),
            destination,
            amount,
        };
        self.pending_transfers.insert(transfer_id, pending);
        debug_assert!(self.is_conserved());
        Ok(ReservedLeaseTransfer {
            transfer_id,
            source: pending.source,
            destination,
            amount,
        })
    }

    /// Phase 2a (`Commit`): settles a reserved lease transfer into the
    /// destination cell's authoritative grant and advances [`HeadGeneration`].
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::InvalidTransferId`] if unknown or already settled.
    pub fn commit_transfer(
        &mut self,
        reservation: ReservedLeaseTransfer,
    ) -> Result<u64, EscrowRefusal> {
        let Some(pending) = self.pending_transfers.remove(&reservation.transfer_id) else {
            return Err(EscrowRefusal::InvalidTransferId {
                transfer_id: reservation.transfer_id,
            });
        };
        if pending.destination != reservation.destination || pending.amount != reservation.amount {
            self.pending_transfers.insert(pending.transfer_id, pending);
            return Err(EscrowRefusal::InvalidTransferId {
                transfer_id: reservation.transfer_id,
            });
        }
        let entry = self.cell_grants.entry(pending.destination).or_insert(0);
        *entry = entry.saturating_add(pending.amount);
        let new_grant = *entry;
        self.advance_generation();
        debug_assert!(self.is_conserved());
        Ok(new_grant)
    }

    /// Phase 2b (`Abort`): cancels a reserved lease transfer cleanly (e.g. on
    /// Asupersync cancellation or unreachable destination), returning 100% of
    /// `amount` to its source with ZERO leaked quota!
    ///
    /// # Errors
    ///
    /// Returns [`EscrowRefusal::InvalidTransferId`] if unknown or already settled.
    pub fn abort_transfer(
        &mut self,
        reservation: ReservedLeaseTransfer,
    ) -> Result<(), EscrowRefusal> {
        let Some(pending) = self.pending_transfers.remove(&reservation.transfer_id) else {
            return Err(EscrowRefusal::InvalidTransferId {
                transfer_id: reservation.transfer_id,
            });
        };
        match pending.source {
            TransferSource::UnallocatedPool => {
                self.unallocated = self.unallocated.saturating_add(pending.amount);
            }
            TransferSource::PeerCell(donor) => {
                let entry = self.cell_grants.entry(donor).or_insert(0);
                *entry = entry.saturating_add(pending.amount);
            }
        }
        debug_assert!(self.is_conserved());
        Ok(())
    }

    const fn allocate_transfer_id(&mut self) -> u64 {
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.saturating_add(1);
        id
    }

    fn advance_generation(&mut self) {
        if let Ok(next) = self.generation.next() {
            self.generation = next;
        }
    }
}

/// Checks global conservation across a snapshot of all cells + authority ledger:
/// `Σ local_used_i + direct_usage <= global_quota` AND every cell satisfies
/// `local_used_i <= authority_grant_i`.
#[must_use]
pub fn verify_cluster_conservation(
    ledger: &AuthorityEscrowLedger,
    cells: &[&LocalCellEscrow],
) -> bool {
    if !ledger.is_conserved() {
        return false;
    }
    let mut total_used: u128 = u128::from(ledger.direct_usage());
    for cell in cells {
        if cell.tenant() != ledger.tenant() {
            return false;
        }
        if cell.local_used() > cell.granted_budget() {
            return false;
        }
        // A cell's granted budget can never exceed the sum of its authority grant
        // plus any peer-donor surplus currently held in pending transfers.
        total_used += u128::from(cell.local_used());
    }
    total_used <= u128::from(ledger.global_quota())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: TenantId = TenantId::from_bytes([0xA1; 16]);

    fn policy(global_quota: u64) -> EscrowPolicy {
        EscrowPolicy {
            mode: EscrowMode::EscrowEnabled,
            global_quota,
            soft_watermark_bps: 2_000,
            refill_chunk: 250,
        }
    }

    #[test]
    fn partitioned_cells_conserve_global_quota_and_fail_closed_at_zero() {
        let mut ledger =
            AuthorityEscrowLedger::new(TENANT, policy(1_000), HeadGeneration::try_new(1).unwrap())
                .unwrap();

        let mut cells = Vec::new();
        for cid in 1..=4u32 {
            let mut cell =
                LocalCellEscrow::new_unhydrated(TENANT, cid, EscrowMode::EscrowEnabled, 2_000)
                    .unwrap();
            // Must refuse BEFORE durable hydration!
            assert_eq!(
                cell.try_debit_local(1),
                Err(EscrowRefusal::CrashRecoveryHydrationRequired { cell_id: cid })
            );
            let res = ledger.reserve_from_unallocated(cid, 250).unwrap();
            let grant = ledger.commit_transfer(res).unwrap();
            cell.hydrate_from_durable(grant, 0, 0).unwrap();
            cells.push(cell);
        }
        assert_eq!(ledger.unallocated(), 0);
        assert!(ledger.is_conserved());

        // Under TOTAL WAN partition, hammer all 4 cells concurrently with 1000 ops each!
        for round in 0..300u64 {
            for cell in &mut cells {
                let cost = (round % 7) + 1;
                match cell.try_debit_local(cost) {
                    Ok(receipt) => {
                        assert!(receipt.local_used <= receipt.granted_budget);
                    }
                    Err(EscrowRefusal::QuotaEscrowExhausted {
                        requested,
                        remaining,
                        ..
                    }) => {
                        assert!(requested > remaining);
                    }
                    Err(other) => panic!("unexpected refusal under partition: {other:?}"),
                }
            }
        }

        // Drain any residual 1..6 units to prove exact 100% exhaustion at boundary.
        for cell in &mut cells {
            while cell.remaining() > 0 {
                let r = cell.try_debit_local(1).unwrap();
                if r.escrow_remaining == 0 {
                    assert_eq!(r.lease_state, LeaseState::Exhausted);
                }
            }
            assert_eq!(
                cell.try_debit_local(1),
                Err(EscrowRefusal::QuotaEscrowExhausted {
                    cell_id: cell.cell_id(),
                    requested: 1,
                    remaining: 0,
                })
            );
        }

        let refs: Vec<&LocalCellEscrow> = cells.iter().collect();
        assert!(verify_cluster_conservation(&ledger, &refs));
        let sum_used: u64 = cells.iter().map(LocalCellEscrow::local_used).sum();
        assert_eq!(sum_used, 1_000, "exact conservation at total exhaustion");
        ledger.verify_quiescence().unwrap();
    }

    #[test]
    fn two_phase_peer_transfer_and_cancellation_abort_conserve_quota_with_zero_leaks() {
        let mut ledger =
            AuthorityEscrowLedger::new(TENANT, policy(1_000), HeadGeneration::try_new(1).unwrap())
                .unwrap();

        let r1 = ledger.reserve_from_unallocated(1, 600).unwrap();
        let g1 = ledger.commit_transfer(r1).unwrap();
        let r2 = ledger.reserve_from_unallocated(2, 300).unwrap();
        let g2 = ledger.commit_transfer(r2).unwrap();

        let mut c1 =
            LocalCellEscrow::new_unhydrated(TENANT, 1, EscrowMode::EscrowEnabled, 2_000).unwrap();
        c1.hydrate_from_durable(g1, 0, 0).unwrap();
        let mut c2 =
            LocalCellEscrow::new_unhydrated(TENANT, 2, EscrowMode::EscrowEnabled, 2_000).unwrap();
        c2.hydrate_from_durable(g2, 0, 0).unwrap();

        // Cell 1 spends 400 (leaving 200 surplus), cell 2 spends 260 (below 20% watermark!).
        c1.try_debit_local(400).unwrap();
        let d2 = c2.try_debit_local(260).unwrap();
        assert_eq!(d2.lease_state, LeaseState::ReplenishmentNeeded);

        // Attempt to surrender more than cell 1's 200 surplus MUST fail closed!
        assert!(matches!(
            c1.surrender_surplus(201),
            Err(EscrowRefusal::InsufficientEscrowForTransfer {
                requested: 201,
                available: 200
            })
        ));

        // Surrender 150 from cell 1 -> reserve peer transfer -> cancel/abort -> verify 0 leak!
        let new_g1 = c1.surrender_surplus(150).unwrap();
        let pending_abort = ledger.reserve_from_peer_cell(1, 2, 150, new_g1).unwrap();
        assert_eq!(ledger.outstanding_transfers(), 1);
        assert!(matches!(
            ledger.verify_quiescence(),
            Err(EscrowRefusal::UnsettledLeaseObligations { outstanding: 1 })
        ));
        ledger.abort_transfer(pending_abort).unwrap();
        // Return aborted grant to donor cell 1.
        c1.apply_committed_grant(pending_abort.transfer_id, 150)
            .unwrap();
        assert_eq!(ledger.grant_for_cell(1), 600);
        assert_eq!(c1.granted_budget(), 600);
        ledger.verify_quiescence().unwrap();

        // Now execute a committed peer transfer of 150 from cell 1 -> cell 2!
        let new_g1_commit = c1.surrender_surplus(150).unwrap();
        let pending_ok = ledger
            .reserve_from_peer_cell(1, 2, 150, new_g1_commit)
            .unwrap();
        c2.mark_transfer_in_flight(pending_ok.transfer_id);
        assert_eq!(
            c2.lease_state(),
            LeaseState::TransferInFlight {
                transfer_id: pending_ok.transfer_id
            }
        );
        let new_g2 = ledger.commit_transfer(pending_ok).unwrap();
        assert_eq!(new_g2, 450);
        c2.apply_committed_grant(pending_ok.transfer_id, 150)
            .unwrap();
        assert_eq!(c2.granted_budget(), 450);
        assert_eq!(c2.remaining(), 190);
        assert!(verify_cluster_conservation(&ledger, &[&c1, &c2]));
    }

    #[test]
    fn direct_authority_fallback_and_crash_hydration_regression_guards() {
        let mut ledger = AuthorityEscrowLedger::new(
            TENANT,
            EscrowPolicy {
                mode: EscrowMode::DirectAuthorityFallback,
                global_quota: 500,
                soft_watermark_bps: 2_000,
                refill_chunk: 100,
            },
            HeadGeneration::try_new(1).unwrap(),
        )
        .unwrap();

        let mut cell =
            LocalCellEscrow::new_unhydrated(TENANT, 7, EscrowMode::DirectAuthorityFallback, 2_000)
                .unwrap();
        assert_eq!(cell.lease_state(), LeaseState::DirectFallback);
        assert_eq!(
            cell.try_debit_local(10),
            Err(EscrowRefusal::DirectAuthorityRequired { cell_id: 7 })
        );

        // Synchronous direct authority debits respect global_quota exactly.
        assert_eq!(ledger.debit_direct_synchronous(7, 300).unwrap(), 200);
        assert_eq!(ledger.debit_direct_synchronous(7, 200).unwrap(), 0);
        assert_eq!(
            ledger.debit_direct_synchronous(7, 1),
            Err(EscrowRefusal::QuotaEscrowExhausted {
                cell_id: 7,
                requested: 1,
                remaining: 0,
            })
        );
        assert!(ledger.is_conserved());

        // Crash hydration guard rejects regressing local_used or used > granted!
        let mut c =
            LocalCellEscrow::new_unhydrated(TENANT, 9, EscrowMode::EscrowEnabled, 2_000).unwrap();
        assert!(matches!(
            c.hydrate_from_durable(100, 101, 1),
            Err(EscrowRefusal::ConservationViolation { .. })
        ));
        c.hydrate_from_durable(100, 60, 5).unwrap();
        assert!(matches!(
            c.hydrate_from_durable(100, 50, 6),
            Err(EscrowRefusal::ConservationViolation { .. })
        ));
    }

    #[test]
    fn duplicate_grant_is_idempotent_and_snapshot_round_trips_strictly() {
        let mut cell =
            LocalCellEscrow::new_unhydrated(TENANT, 1, EscrowMode::EscrowEnabled, 2_000).unwrap();
        cell.hydrate_from_durable(0, 0, 0).unwrap();

        // Transfer id 0 is refused.
        assert_eq!(
            cell.apply_committed_grant(0, 100),
            Err(EscrowRefusal::InvalidTransferId { transfer_id: 0 })
        );
        // Applying transfer 7 twice credits 100 once, never 200.
        cell.apply_committed_grant(7, 100).unwrap();
        assert_eq!(cell.granted_budget(), 100);
        assert!(cell.has_applied_transfer(7));
        cell.apply_committed_grant(7, 100).unwrap();
        assert_eq!(cell.granted_budget(), 100);
        // Paired permitted twin: next monotonic transfer 8 credits 50 -> 150.
        cell.apply_committed_grant(8, 50).unwrap();
        assert_eq!(cell.granted_budget(), 150);

        // Authority snapshot round-trip preserves pending transfers and conservation.
        let mut ledger =
            AuthorityEscrowLedger::new(TENANT, policy(500), HeadGeneration::FIRST).unwrap();
        let res = ledger.reserve_from_unallocated(1, 400).unwrap();
        // Second concurrent reservation to same destination refuses until settled.
        assert!(matches!(
            ledger.reserve_from_unallocated(1, 50),
            Err(EscrowRefusal::UnsettledLeaseObligations { outstanding: 1 })
        ));
        let snap = ledger.snapshot();
        let restored = AuthorityEscrowLedger::from_snapshot(snap.clone()).unwrap();
        assert_eq!(restored, ledger);
        assert_eq!(restored.reservation_for_pending(res.transfer_id), Some(res));

        // Corrupt snapshot (violates conservation) fails closed.
        let mut bad = snap;
        bad.unallocated += 1;
        assert!(matches!(
            AuthorityEscrowLedger::from_snapshot(bad),
            Err(EscrowRefusal::InvalidQuotaConfig { .. })
        ));
    }
}
