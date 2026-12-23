//! Per-account capacity caps enforced at admission with cross-process
//! two-phase reservations, warning hysteresis, exact store accounting,
//! and operator-only daily usage records (`frankengit-epic-zy8q.38`).
//!
//! See `docs/CAPACITY_QUOTAS_AND_STORED_BYTES.md` for the normative stored-byte
//! definition and protocol.
//!
//! # Guarantees
//! - Pure Rust (`#![forbid(unsafe_code)]`), zero floating-point arithmetic
//!   (warning thresholds use exact `u128` cross-multiplication).
//! - Cross-process serialization via `flock(2)` on `<state_dir>/capacity-ledger.lock`
//!   plus atomic `0o600` temp + `sync_all` + `rename` + parent dir `sync_all`,
//!   so concurrent pushes to two repositories of the same account on two
//!   different `fg serve-http` listeners can never overshoot a cap.
//! - Dead-process reservations are reaped safely using Linux PID + PID-namespace
//!   liveness verification (falling back to conservative TTL when `/proc` is
//!   unavailable or foreign).
//! - Daily per-account records live strictly in operator-only `0o600` files under
//!   `<state_dir>/daily-usage/YYYY-MM-DD.ndjson` and are never exposed on `/metrics`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Display, Formatter, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use fgit_types::{PrincipalId, RepositoryId};

const LEDGER_MAGIC: &str = "frankengit-capacity-ledger-v1";
const LEDGER_FILE: &str = "capacity-ledger.v1";
const LEDGER_LOCK_FILE: &str = "capacity-ledger.v1.lock";
const DAILY_USAGE_DIR: &str = "daily-usage";
const MAX_LEDGER_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WARNING_HISTORY_PER_ACCOUNT: usize = 64;
const MAX_WRITE_TIMESTAMPS_PER_ACCOUNT: usize = 16_384;
const DEFAULT_WRITE_WINDOW_SECS: u64 = 60;
const RESERVATION_TTL_SECS: u64 = 300;
const MAX_STORAGE_WALK_FILES: usize = 512_000;

static RESERVATION_SEQ: AtomicU64 = AtomicU64::new(1);
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

struct ProcessStateDirCoord {
    mutex: Mutex<()>,
    pending_releases: Mutex<BTreeSet<String>>,
}

fn process_coord_map() -> &'static Mutex<BTreeMap<PathBuf, Arc<ProcessStateDirCoord>>> {
    static MAP: OnceLock<Mutex<BTreeMap<PathBuf, Arc<ProcessStateDirCoord>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn process_coord_for(dir: &Path) -> Arc<ProcessStateDirCoord> {
    let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut map = process_coord_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Arc::clone(map.entry(key).or_insert_with(|| {
        Arc::new(ProcessStateDirCoord {
            mutex: Mutex::new(()),
            pending_releases: Mutex::new(BTreeSet::new()),
        })
    }))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Operator configuration attaching a node / listener to a private
/// capacity-quota state directory (`--capacity-state-dir`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapacityQuotaConfig {
    /// Operator-owned private directory (`0700`) storing the cross-process
    /// capacity ledger and `daily-usage/YYYY-MM-DD.ndjson`.
    pub state_dir: PathBuf,
    /// Optional fallback account principal when a repository has no canonical
    /// `RepositoryOwnership` record (e.g., standalone single-repo listener).
    pub fallback_account: Option<PrincipalId>,
}

impl CapacityQuotaConfig {
    #[must_use]
    pub const fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            fallback_account: None,
        }
    }

    #[must_use]
    pub const fn with_fallback_account(mut self, account: PrincipalId) -> Self {
        self.fallback_account = Some(account);
        self
    }
}

/// Closed enumeration of the four capacity cap kinds.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CapacityCapKind {
    AccountStoredBytes,
    RepositorySize,
    WriteCeiling,
    ActiveAgentCredentials,
}

impl CapacityCapKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountStoredBytes => "account_stored_bytes",
            Self::RepositorySize => "repository_size",
            Self::WriteCeiling => "write_ceiling",
            Self::ActiveAgentCredentials => "active_agent_credentials",
        }
    }

    #[must_use]
    pub const fn refusal_cause(self) -> &'static str {
        match self {
            Self::AccountStoredBytes => "account_stored_bytes_exceeded",
            Self::RepositorySize => "repository_size_cap_exceeded",
            Self::WriteCeiling => "account_write_ceiling_exceeded",
            Self::ActiveAgentCredentials => "agent_credential_cap_exceeded",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "account_stored_bytes" => Some(Self::AccountStoredBytes),
            "repository_size" => Some(Self::RepositorySize),
            "write_ceiling" => Some(Self::WriteCeiling),
            "active_agent_credentials" => Some(Self::ActiveAgentCredentials),
            _ => None,
        }
    }
}

impl Display for CapacityCapKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed refusal emitted whenever a write or credential creation would cross a
/// hard capacity cap (`frankengit-epic-zy8q.38`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapacityCapRefusal {
    pub cap_kind: CapacityCapKind,
    pub account: PrincipalId,
    pub repository: Option<RepositoryId>,
    pub cap_value: u64,
    pub current_usage: u64,
    pub reserved_bytes: u64,
    pub request_size: u64,
}

impl CapacityCapRefusal {
    #[must_use]
    pub const fn refusal_cause(&self) -> &'static str {
        self.cap_kind.refusal_cause()
    }

    #[must_use]
    pub const fn stored_usage(&self) -> u64 {
        self.current_usage.saturating_sub(self.reserved_bytes)
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let repo_json = match self.repository {
            Some(id) => format!("\"{id}\""),
            None => "null".to_owned(),
        };
        format!(
            "{{\"type\":\"capacity_cap_refusal\",\"schema_version\":1,\"cap_kind\":\"{}\",\"refusal_cause\":\"{}\",\"account_id\":\"{}\",\"repository\":{repo_json},\"cap_value\":{},\"current_usage\":{},\"stored_usage\":{},\"reserved_bytes\":{},\"request_size\":{}}}",
            self.cap_kind.as_str(),
            self.refusal_cause(),
            self.account,
            self.cap_value,
            self.current_usage,
            self.stored_usage(),
            self.reserved_bytes,
            self.request_size,
        )
    }
}

impl Display for CapacityCapRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.reserved_bytes > 0 {
            write!(
                f,
                "capacity cap exceeded ({}: {}): stored_usage={} + reserved_bytes={} (current_usage={}) + request_size={} > cap={}",
                self.cap_kind.as_str(),
                self.refusal_cause(),
                self.stored_usage(),
                self.reserved_bytes,
                self.current_usage,
                self.request_size,
                self.cap_value,
            )
        } else {
            write!(
                f,
                "capacity cap exceeded ({}: {}): current_usage={} + request_size={} > cap={}",
                self.cap_kind.as_str(),
                self.refusal_cause(),
                self.current_usage,
                self.request_size,
                self.cap_value,
            )
        }
    }
}

impl std::error::Error for CapacityCapRefusal {}

/// Operator-configured hard caps for one account (`None` means uncapped on that
/// dimension).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AccountCapacityCaps {
    /// Total stored bytes allowed across all repositories owned by the account.
    pub account_stored_bytes_cap: Option<u64>,
    /// Maximum stored bytes allowed for any single repository owned by the account.
    pub repo_stored_bytes_cap: Option<u64>,
    /// Maximum accepted writes per sliding window across the account and all
    /// sponsored agent credentials.
    pub writes_per_window_cap: Option<u64>,
    /// Sliding window duration in seconds for `writes_per_window_cap` (default 60).
    pub write_window_secs: u64,
    /// Maximum active (non-revoked, non-expired) sponsored agent credentials.
    pub active_agent_credentials_cap: Option<u64>,
}

impl AccountCapacityCaps {
    #[must_use]
    pub const fn effective_write_window_secs(self) -> u64 {
        if self.write_window_secs == 0 {
            DEFAULT_WRITE_WINDOW_SECS
        } else {
            self.write_window_secs
        }
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"account_stored_bytes_cap\":{},\"repo_stored_bytes_cap\":{},\"writes_per_window_cap\":{},\"write_window_secs\":{},\"active_agent_credentials_cap\":{}}}",
            fmt_json_opt_u64(self.account_stored_bytes_cap),
            fmt_json_opt_u64(self.repo_stored_bytes_cap),
            fmt_json_opt_u64(self.writes_per_window_cap),
            self.effective_write_window_secs(),
            fmt_json_opt_u64(self.active_agent_credentials_cap),
        )
    }
}

/// Exact breakdown of counted stored bytes for one repository.
///
/// Explicitly excludes derived indexes, staging, received-pack cache,
/// authority WAL/SHM/locks, credential files, and operator telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StoredBytesBreakdown {
    pub objects_bytes: u64,
    pub forge_records_bytes: u64,
    pub release_attachments_bytes: u64,
    pub lfs_payloads_bytes: u64,
}

impl StoredBytesBreakdown {
    #[must_use]
    pub const fn total(self) -> u64 {
        self.objects_bytes
            .saturating_add(self.forge_records_bytes)
            .saturating_add(self.release_attachments_bytes)
            .saturating_add(self.lfs_payloads_bytes)
    }

    pub const fn add_assign(&mut self, delta: Self) {
        self.objects_bytes = self.objects_bytes.saturating_add(delta.objects_bytes);
        self.forge_records_bytes = self
            .forge_records_bytes
            .saturating_add(delta.forge_records_bytes);
        self.release_attachments_bytes = self
            .release_attachments_bytes
            .saturating_add(delta.release_attachments_bytes);
        self.lfs_payloads_bytes = self
            .lfs_payloads_bytes
            .saturating_add(delta.lfs_payloads_bytes);
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"total_bytes\":{},\"objects_bytes\":{},\"forge_records_bytes\":{},\"release_attachments_bytes\":{},\"lfs_payloads_bytes\":{}}}",
            self.total(),
            self.objects_bytes,
            self.forge_records_bytes,
            self.release_attachments_bytes,
            self.lfs_payloads_bytes,
        )
    }
}

/// Warning threshold level (`80%` or `100%`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CapWarningThreshold {
    Percent80,
    Percent100,
}

impl CapWarningThreshold {
    #[must_use]
    pub const fn percent(self) -> u8 {
        match self {
            Self::Percent80 => 80,
            Self::Percent100 => 100,
        }
    }

    #[must_use]
    pub const fn from_percent(v: u8) -> Option<Self> {
        match v {
            80 => Some(Self::Percent80),
            100 => Some(Self::Percent100),
            _ => None,
        }
    }
}

/// Exact integer hysteresis state for one cap dimension's 80% and 100% warnings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapWarningState {
    pub warn_80_armed: bool,
    pub warn_100_armed: bool,
}

impl Default for CapWarningState {
    fn default() -> Self {
        Self {
            warn_80_armed: true,
            warn_100_armed: true,
        }
    }
}

impl CapWarningState {
    /// Evaluate current `usage` against `cap` using exact `u128` integer
    /// arithmetic (zero floats).
    ///
    /// Fires each threshold strictly once per upward crossing and re-arms a
    /// threshold only after `usage` drops strictly below it.
    pub fn evaluate(&mut self, usage: u64, cap: u64) -> Vec<CapWarningThreshold> {
        let mut fired = Vec::new();
        if cap == 0 {
            return fired;
        }
        let u = u128::from(usage);
        let c = u128::from(cap);
        let at_80 = u.saturating_mul(100) >= c.saturating_mul(80);
        let at_100 = usage >= cap;

        if at_80 {
            if self.warn_80_armed {
                self.warn_80_armed = false;
                fired.push(CapWarningThreshold::Percent80);
            }
        } else {
            self.warn_80_armed = true;
        }

        if at_100 {
            if self.warn_100_armed {
                self.warn_100_armed = false;
                fired.push(CapWarningThreshold::Percent100);
            }
        } else {
            self.warn_100_armed = true;
        }

        fired
    }
}

/// One emitted capacity warning recorded in operator state and surfaced on the
/// usage API/page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapWarningEvent {
    pub recorded_at: u64,
    pub cap_kind: CapacityCapKind,
    pub repository: Option<RepositoryId>,
    pub threshold: CapWarningThreshold,
    pub usage: u64,
    pub cap_value: u64,
}

impl CapWarningEvent {
    #[must_use]
    pub fn to_json(&self) -> String {
        let repo_json = match self.repository {
            Some(id) => format!("\"{id}\""),
            None => "null".to_owned(),
        };
        format!(
            "{{\"recorded_at\":{},\"cap_kind\":\"{}\",\"repository\":{repo_json},\"threshold_percent\":{},\"usage\":{},\"cap_value\":{}}}",
            self.recorded_at,
            self.cap_kind.as_str(),
            self.threshold.percent(),
            self.usage,
            self.cap_value,
        )
    }
}

/// Daily operator-only usage record persisted to `<state_dir>/daily-usage/YYYY-MM-DD.ndjson`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DailyUsageRecord {
    pub date: String,
    pub recorded_at: u64,
    pub account: PrincipalId,
    pub breakdown: StoredBytesBreakdown,
    pub accepted_writes_day: u64,
    pub active_agent_credentials: u64,
}

impl DailyUsageRecord {
    #[must_use]
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"date\":\"{}\",\"recorded_at\":{},\"account_id\":\"{}\",\"stored_bytes\":{},\"objects_bytes\":{},\"forge_records_bytes\":{},\"release_attachments_bytes\":{},\"lfs_payloads_bytes\":{},\"accepted_writes_day\":{},\"active_agent_credentials\":{}}}",
            self.date,
            self.recorded_at,
            self.account,
            self.breakdown.total(),
            self.breakdown.objects_bytes,
            self.breakdown.forge_records_bytes,
            self.breakdown.release_attachments_bytes,
            self.breakdown.lfs_payloads_bytes,
            self.accepted_writes_day,
            self.active_agent_credentials,
        )
    }
}

/// Per-repository usage view returned by the HTTP usage API and CLI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryUsageView {
    pub repository_id: RepositoryId,
    pub breakdown: StoredBytesBreakdown,
    pub reserved_bytes: u64,
    pub repo_stored_bytes_cap: Option<u64>,
    pub utilization_percent: Option<u64>,
}

impl RepositoryUsageView {
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"repository_id\":\"{}\",\"stored_bytes\":{},\"breakdown\":{},\"reserved_bytes\":{},\"repo_stored_bytes_cap\":{},\"utilization_percent\":{}}}",
            self.repository_id,
            self.breakdown.total(),
            self.breakdown.to_json(),
            self.reserved_bytes,
            fmt_json_opt_u64(self.repo_stored_bytes_cap),
            fmt_json_opt_u64(self.utilization_percent),
        )
    }
}

/// Complete account usage view returned by `GET /api/v1/account/usage`,
/// `GET /ui/usage`, and `fg quota show`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountUsageView {
    pub account: PrincipalId,
    pub caps: AccountCapacityCaps,
    pub total_breakdown: StoredBytesBreakdown,
    pub active_reserved_bytes: u64,
    pub active_reservation_count: usize,
    pub writes_in_window: u64,
    pub accepted_writes_today: u64,
    pub active_agent_credentials: u64,
    pub repositories: Vec<RepositoryUsageView>,
    pub warnings: Vec<CapWarningEvent>,
}

impl AccountUsageView {
    #[must_use]
    pub fn utilization_percent(&self) -> Option<u64> {
        self.caps.account_stored_bytes_cap.and_then(|cap| {
            if cap == 0 {
                None
            } else {
                let pct = u128::from(self.total_breakdown.total())
                    .saturating_mul(100)
                    .checked_div(u128::from(cap))
                    .unwrap_or(0);
                u64::try_from(pct).ok()
            }
        })
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let mut repos_json = String::from("[");
        for (idx, repo) in self.repositories.iter().enumerate() {
            if idx > 0 {
                repos_json.push(',');
            }
            repos_json.push_str(&repo.to_json());
        }
        repos_json.push(']');
        let mut warns_json = String::from("[");
        for (idx, warn) in self.warnings.iter().enumerate() {
            if idx > 0 {
                warns_json.push(',');
            }
            warns_json.push_str(&warn.to_json());
        }
        warns_json.push(']');
        format!(
            "{{\"type\":\"account_usage\",\"schema_version\":1,\"account_id\":\"{}\",\"caps\":{},\"stored_bytes\":{},\"breakdown\":{},\"utilization_percent\":{},\"active_reserved_bytes\":{},\"active_reservation_count\":{},\"writes_in_window\":{},\"accepted_writes_today\":{},\"active_agent_credentials\":{},\"repositories\":{repos_json},\"warnings\":{warns_json}}}",
            self.account,
            self.caps.to_json(),
            self.total_breakdown.total(),
            self.total_breakdown.to_json(),
            fmt_json_opt_u64(self.utilization_percent()),
            self.active_reserved_bytes,
            self.active_reservation_count,
            self.writes_in_window,
            self.accepted_writes_today,
            self.active_agent_credentials,
        )
    }
}

/// Exact reconcile report comparing ledger counters against a live store walk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapacityReconcileReport {
    pub account: PrincipalId,
    pub repository_id: RepositoryId,
    pub ledger_breakdown: StoredBytesBreakdown,
    pub store_breakdown: StoredBytesBreakdown,
    pub drift_bytes: i128,
    pub applied: bool,
    pub ledger_rebuilt: bool,
    pub quarantined_ledger: Option<String>,
}

impl CapacityReconcileReport {
    #[must_use]
    pub const fn is_zero_drift(&self) -> bool {
        self.drift_bytes == 0
            && self.ledger_breakdown.objects_bytes == self.store_breakdown.objects_bytes
            && self.ledger_breakdown.forge_records_bytes == self.store_breakdown.forge_records_bytes
            && self.ledger_breakdown.release_attachments_bytes
                == self.store_breakdown.release_attachments_bytes
            && self.ledger_breakdown.lfs_payloads_bytes == self.store_breakdown.lfs_payloads_bytes
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let quarantined_json = match &self.quarantined_ledger {
            Some(name) => format!("\"{name}\""),
            None => "null".to_owned(),
        };
        format!(
            "{{\"type\":\"capacity_reconcile\",\"schema_version\":1,\"account_id\":\"{}\",\"repository_id\":\"{}\",\"ledger_bytes\":{},\"store_bytes\":{},\"drift_bytes\":{},\"zero_drift\":{},\"applied\":{},\"ledger_rebuilt\":{},\"quarantined_ledger\":{quarantined_json},\"ledger_breakdown\":{},\"store_breakdown\":{}}}",
            self.account,
            self.repository_id,
            self.ledger_breakdown.total(),
            self.store_breakdown.total(),
            self.drift_bytes,
            self.is_zero_drift(),
            self.applied,
            self.ledger_rebuilt,
            self.ledger_breakdown.to_json(),
            self.store_breakdown.to_json(),
        )
    }
}

/// Typed outcome of an operator ledger repair (`fg quota repair-ledger`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapacityLedgerRepairReport {
    pub repaired: bool,
    pub reason: Option<String>,
    pub quarantined_ledger: Option<String>,
}

impl CapacityLedgerRepairReport {
    #[must_use]
    pub fn to_json(&self) -> String {
        let reason_json = match &self.reason {
            Some(r) => crate::plane_channel::json_quote(r),
            None => "null".to_owned(),
        };
        let quarantined_json = match &self.quarantined_ledger {
            Some(name) => crate::plane_channel::json_quote(name),
            None => "null".to_owned(),
        };
        format!(
            "{{\"type\":\"capacity_ledger_repair\",\"schema_version\":1,\"repaired\":{},\"reason\":{reason_json},\"quarantined_ledger\":{quarantined_json}}}",
            self.repaired,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ActiveReservation {
    reservation_id: String,
    pid: u32,
    pid_start_ticks: u64,
    pid_ns_inode: u64,
    started_at_secs: u64,
    account: PrincipalId,
    write_account: PrincipalId,
    repository: RepositoryId,
    reserved_bytes: u64,
    refined: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ActiveAgentCredentialReservation {
    reservation_id: String,
    pid: u32,
    pid_start_ticks: u64,
    pid_ns_inode: u64,
    started_at_secs: u64,
    account: PrincipalId,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct AccountLedgerState {
    caps: AccountCapacityCaps,
    repositories: BTreeMap<RepositoryId, StoredBytesBreakdown>,
    write_timestamps_ms: Vec<u64>,
    daily_writes_date: String,
    daily_writes_count: u64,
    active_agent_credentials: u64,
    warning_states: BTreeMap<(CapacityCapKind, Option<RepositoryId>), CapWarningState>,
    warnings: Vec<CapWarningEvent>,
}

impl AccountLedgerState {
    fn is_trivially_empty(&self) -> bool {
        self.caps.account_stored_bytes_cap.is_none()
            && self.caps.repo_stored_bytes_cap.is_none()
            && self.caps.writes_per_window_cap.is_none()
            && self.caps.active_agent_credentials_cap.is_none()
            && self.repositories.values().all(|b| b.total() == 0)
            && self.write_timestamps_ms.is_empty()
            && self.daily_writes_count == 0
            && self.active_agent_credentials == 0
    }

    fn total_breakdown(&self) -> StoredBytesBreakdown {
        let mut total = StoredBytesBreakdown::default();
        for b in self.repositories.values() {
            total.add_assign(*b);
        }
        total
    }

    fn prune_writes(&mut self, now_ms: u64) {
        let window_ms = self.caps.effective_write_window_secs().saturating_mul(1000);
        let cutoff = now_ms.saturating_sub(window_ms);
        self.write_timestamps_ms.retain(|&ts| ts > cutoff);
        if self.write_timestamps_ms.len() > MAX_WRITE_TIMESTAMPS_PER_ACCOUNT {
            let drain = self.write_timestamps_ms.len() - MAX_WRITE_TIMESTAMPS_PER_ACCOUNT;
            self.write_timestamps_ms.drain(0..drain);
        }
    }

    fn record_warning(
        &mut self,
        now_secs: u64,
        cap_kind: CapacityCapKind,
        repository: Option<RepositoryId>,
        usage: u64,
        cap_value: u64,
    ) {
        let state = self
            .warning_states
            .entry((cap_kind, repository))
            .or_default();
        for threshold in state.evaluate(usage, cap_value) {
            self.warnings.push(CapWarningEvent {
                recorded_at: now_secs,
                cap_kind,
                repository,
                threshold,
                usage,
                cap_value,
            });
            if self.warnings.len() > MAX_WARNING_HISTORY_PER_ACCOUNT {
                let excess = self.warnings.len() - MAX_WARNING_HISTORY_PER_ACCOUNT;
                self.warnings.drain(0..excess);
            }
        }
    }

    fn evaluate_all_warnings(
        &mut self,
        now_secs: u64,
        now_ms: u64,
        touched_repo: Option<RepositoryId>,
    ) {
        self.prune_writes(now_ms);
        if let Some(cap) = self.caps.account_stored_bytes_cap {
            let used = self.total_breakdown().total();
            self.record_warning(
                now_secs,
                CapacityCapKind::AccountStoredBytes,
                None,
                used,
                cap,
            );
        }
        if let Some(cap) = self.caps.repo_stored_bytes_cap
            && let Some(repo) = touched_repo
        {
            let used = self
                .repositories
                .get(&repo)
                .copied()
                .unwrap_or_default()
                .total();
            self.record_warning(
                now_secs,
                CapacityCapKind::RepositorySize,
                Some(repo),
                used,
                cap,
            );
        }
        if let Some(cap) = self.caps.writes_per_window_cap {
            let used = u64::try_from(self.write_timestamps_ms.len()).unwrap_or(u64::MAX);
            self.record_warning(now_secs, CapacityCapKind::WriteCeiling, None, used, cap);
        }
        if let Some(cap) = self.caps.active_agent_credentials_cap {
            let used = self.active_agent_credentials;
            self.record_warning(
                now_secs,
                CapacityCapKind::ActiveAgentCredentials,
                None,
                used,
                cap,
            );
        }
    }
    fn evaluate_all_repo_warnings(&mut self, now_secs: u64) {
        if let Some(cap) = self.caps.repo_stored_bytes_cap {
            let repos: Vec<(RepositoryId, u64)> = self
                .repositories
                .iter()
                .map(|(&repo, breakdown)| (repo, breakdown.total()))
                .collect();
            for (repo, used) in repos {
                self.record_warning(
                    now_secs,
                    CapacityCapKind::RepositorySize,
                    Some(repo),
                    used,
                    cap,
                );
            }
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct LedgerDocument {
    accounts: BTreeMap<PrincipalId, AccountLedgerState>,
    reservations: BTreeMap<String, ActiveReservation>,
    agent_credential_reservations: BTreeMap<String, ActiveAgentCredentialReservation>,
}

impl LedgerDocument {
    fn reap_dead_reservations(&mut self, now_secs: u64) {
        let local_ns = current_pid_ns_inode();
        self.reservations.retain(|_, res| {
            match check_process_liveness(res.pid, res.pid_start_ticks, res.pid_ns_inode, local_ns) {
                ProcessLiveness::Alive => true,
                ProcessLiveness::Dead => false,
                ProcessLiveness::Unknown => {
                    now_secs.saturating_sub(res.started_at_secs) < RESERVATION_TTL_SECS
                }
            }
        });
        self.agent_credential_reservations.retain(|_, res| {
            match check_process_liveness(res.pid, res.pid_start_ticks, res.pid_ns_inode, local_ns) {
                ProcessLiveness::Alive => true,
                ProcessLiveness::Dead => false,
                ProcessLiveness::Unknown => {
                    now_secs.saturating_sub(res.started_at_secs) < RESERVATION_TTL_SECS
                }
            }
        });
    }

    fn in_flight_agent_credentials_for_account(
        &self,
        account: PrincipalId,
        exclude_id: Option<&str>,
    ) -> u64 {
        let mut total = 0_u64;
        for (id, res) in &self.agent_credential_reservations {
            if res.account == account && exclude_id != Some(id.as_str()) {
                total = total.saturating_add(1);
            }
        }
        total
    }

    fn reserved_bytes_for_account(&self, account: PrincipalId, exclude_id: Option<&str>) -> u64 {
        let mut total = 0_u64;
        for (id, res) in &self.reservations {
            if res.account == account && exclude_id != Some(id.as_str()) {
                total = total.saturating_add(res.reserved_bytes);
            }
        }
        total
    }

    fn reserved_bytes_for_repo(
        &self,
        account: PrincipalId,
        repo: RepositoryId,
        exclude_id: Option<&str>,
    ) -> u64 {
        let mut total = 0_u64;
        for (id, res) in &self.reservations {
            if res.account == account && res.repository == repo && exclude_id != Some(id.as_str()) {
                total = total.saturating_add(res.reserved_bytes);
            }
        }
        total
    }

    fn in_flight_writes_for_account(
        &self,
        write_account: PrincipalId,
        exclude_id: Option<&str>,
    ) -> u64 {
        let mut total = 0_u64;
        for (id, res) in &self.reservations {
            if res.write_account == write_account && exclude_id != Some(id.as_str()) {
                total = total.saturating_add(1);
            }
        }
        total
    }

    fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str(LEDGER_MAGIC);
        out.push('\n');
        for (account, st) in &self.accounts {
            let _ = writeln!(
                out,
                "ACCT {account} {} {} {} {} {} {} {} {}",
                fmt_opt_u64(st.caps.account_stored_bytes_cap),
                fmt_opt_u64(st.caps.repo_stored_bytes_cap),
                fmt_opt_u64(st.caps.writes_per_window_cap),
                st.caps.effective_write_window_secs(),
                fmt_opt_u64(st.caps.active_agent_credentials_cap),
                if st.daily_writes_date.is_empty() {
                    "-"
                } else {
                    st.daily_writes_date.as_str()
                },
                st.daily_writes_count,
                st.active_agent_credentials,
            );
            for (repo, b) in &st.repositories {
                let _ = writeln!(
                    out,
                    "REPO {account} {repo} {} {} {} {}",
                    b.objects_bytes,
                    b.forge_records_bytes,
                    b.release_attachments_bytes,
                    b.lfs_payloads_bytes,
                );
            }
            if !st.write_timestamps_ms.is_empty() {
                let _ = write!(out, "WRITES {account}");
                for ts in &st.write_timestamps_ms {
                    let _ = write!(out, " {ts}");
                }
                out.push('\n');
            }
            for ((kind, repo), ws) in &st.warning_states {
                let repo_tok = match repo {
                    Some(r) => r.to_string(),
                    None => "-".to_owned(),
                };
                let _ = writeln!(
                    out,
                    "WSTATE {account} {} {repo_tok} {} {}",
                    kind.as_str(),
                    u8::from(ws.warn_80_armed),
                    u8::from(ws.warn_100_armed),
                );
            }
            for ev in &st.warnings {
                let repo_tok = match ev.repository {
                    Some(r) => r.to_string(),
                    None => "-".to_owned(),
                };
                let _ = writeln!(
                    out,
                    "WARN {account} {} {} {repo_tok} {} {} {}",
                    ev.recorded_at,
                    ev.cap_kind.as_str(),
                    ev.threshold.percent(),
                    ev.usage,
                    ev.cap_value,
                );
            }
        }
        for res in self.reservations.values() {
            let _ = writeln!(
                out,
                "RES {} {} {} {} {} {} {} {} {} {}",
                res.reservation_id,
                res.pid,
                res.pid_start_ticks,
                res.pid_ns_inode,
                res.started_at_secs,
                res.account,
                res.write_account,
                res.repository,
                res.reserved_bytes,
                u8::from(res.refined),
            );
        }
        for res in self.agent_credential_reservations.values() {
            let _ = writeln!(
                out,
                "AGRES {} {} {} {} {} {}",
                res.reservation_id,
                res.pid,
                res.pid_start_ticks,
                res.pid_ns_inode,
                res.started_at_secs,
                res.account,
            );
        }
        out
    }

    fn serialize_bounded(
        &mut self,
        now_secs: u64,
        now_ms: u64,
        max_bytes: u64,
    ) -> io::Result<String> {
        let text = self.serialize();
        if (text.len() as u64) <= max_bytes {
            return Ok(text);
        }
        // Pass 1: reap dead reservations and prune expired write timestamps across all accounts.
        self.reap_dead_reservations(now_secs);
        for st in self.accounts.values_mut() {
            st.prune_writes(now_ms);
        }
        let text = self.serialize();
        if (text.len() as u64) <= max_bytes {
            return Ok(text);
        }
        // Pass 2: trim warning event history while preserving hysteresis `warning_states`.
        for cap in [8_usize, 1, 0] {
            for st in self.accounts.values_mut() {
                if st.warnings.len() > cap {
                    let drain = st.warnings.len() - cap;
                    st.warnings.drain(0..drain);
                }
            }
            let text = self.serialize();
            if (text.len() as u64) <= max_bytes {
                return Ok(text);
            }
        }
        // Pass 3: drop empty uncapped default account records with zero usage/activity.
        self.accounts.retain(|_, st| !st.is_trivially_empty());
        let text = self.serialize();
        if (text.len() as u64) <= max_bytes {
            return Ok(text);
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "capacity ledger size {} exceeds maximum {} bytes after compaction; shard --capacity-state-dir or rebuild with `fg quota reconcile --apply` / `fg quota repair-ledger`",
                text.len(),
                max_bytes,
            ),
        ))
    }

    fn parse(text: &str) -> io::Result<Self> {
        let mut lines = text.lines();
        let Some(first) = lines.next() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty capacity ledger",
            ));
        };
        if first.trim() != LEDGER_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unrecognized capacity ledger header",
            ));
        }
        let mut doc = Self::default();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            match cols.as_slice() {
                [
                    "ACCT",
                    acct_s,
                    s_cap,
                    r_cap,
                    w_cap,
                    w_win,
                    a_cap,
                    d_date,
                    d_cnt,
                    a_cnt,
                ] => {
                    let account = parse_principal(acct_s)?;
                    let entry = doc.accounts.entry(account).or_default();
                    entry.caps = AccountCapacityCaps {
                        account_stored_bytes_cap: parse_opt_u64(s_cap)?,
                        repo_stored_bytes_cap: parse_opt_u64(r_cap)?,
                        writes_per_window_cap: parse_opt_u64(w_cap)?,
                        write_window_secs: parse_u64(w_win)?,
                        active_agent_credentials_cap: parse_opt_u64(a_cap)?,
                    };
                    entry.daily_writes_date = if *d_date == "-" {
                        String::new()
                    } else {
                        (*d_date).to_owned()
                    };
                    entry.daily_writes_count = parse_u64(d_cnt)?;
                    entry.active_agent_credentials = parse_u64(a_cnt)?;
                }
                ["REPO", acct_s, repo_s, obj, forge, rel, lfs] => {
                    let account = parse_principal(acct_s)?;
                    let repo = parse_repo(repo_s)?;
                    let entry = doc.accounts.entry(account).or_default();
                    entry.repositories.insert(
                        repo,
                        StoredBytesBreakdown {
                            objects_bytes: parse_u64(obj)?,
                            forge_records_bytes: parse_u64(forge)?,
                            release_attachments_bytes: parse_u64(rel)?,
                            lfs_payloads_bytes: parse_u64(lfs)?,
                        },
                    );
                }
                ["WRITES", acct_s, rest @ ..] => {
                    let account = parse_principal(acct_s)?;
                    let entry = doc.accounts.entry(account).or_default();
                    for tok in rest {
                        entry.write_timestamps_ms.push(parse_u64(tok)?);
                    }
                }
                ["WSTATE", acct_s, kind_s, repo_s, w80, w100] => {
                    let account = parse_principal(acct_s)?;
                    let kind = CapacityCapKind::parse(kind_s).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid cap kind")
                    })?;
                    let repo = parse_opt_repo(repo_s)?;
                    let entry = doc.accounts.entry(account).or_default();
                    entry.warning_states.insert(
                        (kind, repo),
                        CapWarningState {
                            warn_80_armed: parse_u64(w80)? != 0,
                            warn_100_armed: parse_u64(w100)? != 0,
                        },
                    );
                }
                ["WARN", acct_s, ts, kind_s, repo_s, pct, usage, cap] => {
                    let account = parse_principal(acct_s)?;
                    let kind = CapacityCapKind::parse(kind_s).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid warn cap kind")
                    })?;
                    let repo = parse_opt_repo(repo_s)?;
                    let pct_u8 = u8::try_from(parse_u64(pct)?).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid warn percent")
                    })?;
                    let threshold = CapWarningThreshold::from_percent(pct_u8).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid warn threshold")
                    })?;
                    let entry = doc.accounts.entry(account).or_default();
                    entry.warnings.push(CapWarningEvent {
                        recorded_at: parse_u64(ts)?,
                        cap_kind: kind,
                        repository: repo,
                        threshold,
                        usage: parse_u64(usage)?,
                        cap_value: parse_u64(cap)?,
                    });
                }
                [
                    "RES",
                    id,
                    pid,
                    ticks,
                    ns,
                    started,
                    acct_s,
                    write_acct_s,
                    repo_s,
                    bytes,
                    refined,
                ] => {
                    let res = ActiveReservation {
                        reservation_id: (*id).to_owned(),
                        pid: u32::try_from(parse_u64(pid)?).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "invalid reservation pid")
                        })?,
                        pid_start_ticks: parse_u64(ticks)?,
                        pid_ns_inode: parse_u64(ns)?,
                        started_at_secs: parse_u64(started)?,
                        account: parse_principal(acct_s)?,
                        write_account: parse_principal(write_acct_s)?,
                        repository: parse_repo(repo_s)?,
                        reserved_bytes: parse_u64(bytes)?,
                        refined: parse_u64(refined)? != 0,
                    };
                    doc.reservations.insert(res.reservation_id.clone(), res);
                }
                [
                    "RES",
                    id,
                    pid,
                    ticks,
                    ns,
                    started,
                    acct_s,
                    repo_s,
                    bytes,
                    refined,
                ] => {
                    let account = parse_principal(acct_s)?;
                    let res = ActiveReservation {
                        reservation_id: (*id).to_owned(),
                        pid: u32::try_from(parse_u64(pid)?).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "invalid reservation pid")
                        })?,
                        pid_start_ticks: parse_u64(ticks)?,
                        pid_ns_inode: parse_u64(ns)?,
                        started_at_secs: parse_u64(started)?,
                        account,
                        write_account: account,
                        repository: parse_repo(repo_s)?,
                        reserved_bytes: parse_u64(bytes)?,
                        refined: parse_u64(refined)? != 0,
                    };
                    doc.reservations.insert(res.reservation_id.clone(), res);
                }
                ["AGRES", id, pid, ticks, ns, started, acct_s] => {
                    let res = ActiveAgentCredentialReservation {
                        reservation_id: (*id).to_owned(),
                        pid: u32::try_from(parse_u64(pid)?).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid agent reservation pid",
                            )
                        })?,
                        pid_start_ticks: parse_u64(ticks)?,
                        pid_ns_inode: parse_u64(ns)?,
                        started_at_secs: parse_u64(started)?,
                        account: parse_principal(acct_s)?,
                    };
                    doc.agent_credential_reservations
                        .insert(res.reservation_id.clone(), res);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unrecognized capacity ledger line: {trimmed}"),
                    ));
                }
            }
        }
        Ok(doc)
    }
}

/// Cross-process lock-coordinated store for per-account capacity caps,
/// two-phase admission reservations, warning hysteresis, and daily usage logs.
#[derive(Clone, Debug)]
pub struct CapacityQuotaStore {
    state_dir: PathBuf,
}

/// RAII two-phase admission reservation guard.
///
/// Releases its reserved bytes automatically on [`Drop`] unless
/// [`Self::commit`] succeeded.
#[derive(Debug)]
pub struct CapacityReservationGuard {
    store: CapacityQuotaStore,
    reservation_id: String,
    account: PrincipalId,
    write_account: PrincipalId,
    repository: RepositoryId,
    reserved_bytes: u64,
    active: bool,
}

impl CapacityReservationGuard {
    #[must_use]
    pub fn reservation_id(&self) -> &str {
        &self.reservation_id
    }

    #[must_use]
    pub const fn account(&self) -> PrincipalId {
        self.account
    }

    #[must_use]
    pub const fn write_account(&self) -> PrincipalId {
        self.write_account
    }

    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Phase 2: after quarantine validation computes the exact new stored-byte
    /// delta, refine this reservation to `exact_delta_bytes`.
    ///
    /// If `exact_delta_bytes` would exceed either the account stored-byte cap or
    /// the per-repository size cap (accounting for all other in-flight
    /// reservations), this immediately releases the reservation and returns a
    /// typed [`CapacityCapRefusal`].
    pub fn refine_after_quarantine(
        &mut self,
        exact_delta_bytes: u64,
    ) -> Result<(), CapacityQuotaError> {
        if !self.active {
            return Ok(());
        }
        let account = self.account;
        let repo = self.repository;
        let res_id = self.reservation_id.clone();
        let outcome = self.store.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            doc.reap_dead_reservations(now_secs);
            let st = doc.accounts.get(&account).cloned().unwrap_or_default();
            let acct_used = st.total_breakdown().total();
            let other_acct_res = doc.reserved_bytes_for_account(account, Some(&res_id));
            let acct_effective = acct_used.saturating_add(other_acct_res);
            if let Some(acct_cap) = st.caps.account_stored_bytes_cap
                && acct_effective.saturating_add(exact_delta_bytes) > acct_cap
            {
                doc.reservations.remove(&res_id);
                return Ok(Err(CapacityCapRefusal {
                    cap_kind: CapacityCapKind::AccountStoredBytes,
                    account,
                    repository: Some(repo),
                    cap_value: acct_cap,
                    current_usage: acct_effective,
                    reserved_bytes: other_acct_res,
                    request_size: exact_delta_bytes,
                }));
            }
            let repo_used = st
                .repositories
                .get(&repo)
                .copied()
                .unwrap_or_default()
                .total();
            let other_repo_res = doc.reserved_bytes_for_repo(account, repo, Some(&res_id));
            let repo_effective = repo_used.saturating_add(other_repo_res);
            if let Some(repo_cap) = st.caps.repo_stored_bytes_cap
                && repo_effective.saturating_add(exact_delta_bytes) > repo_cap
            {
                doc.reservations.remove(&res_id);
                return Ok(Err(CapacityCapRefusal {
                    cap_kind: CapacityCapKind::RepositorySize,
                    account,
                    repository: Some(repo),
                    cap_value: repo_cap,
                    current_usage: repo_effective,
                    reserved_bytes: other_repo_res,
                    request_size: exact_delta_bytes,
                }));
            }
            if let Some(res) = doc.reservations.get_mut(&res_id) {
                res.reserved_bytes = exact_delta_bytes;
                res.refined = true;
            } else {
                // If an operator ledger repair or TTL reap cleared our phase-1
                // row mid-quarantine, re-insert the refined reservation so
                // concurrent admissions cannot overshoot the hard cap.
                doc.reservations.insert(
                    res_id.clone(),
                    ActiveReservation {
                        reservation_id: res_id.clone(),
                        pid: std::process::id(),
                        pid_start_ticks: current_pid_start_ticks(),
                        pid_ns_inode: current_pid_ns_inode(),
                        started_at_secs: now_secs,
                        account,
                        write_account: self.write_account,
                        repository: repo,
                        reserved_bytes: exact_delta_bytes,
                        refined: true,
                    },
                );
            }
            Ok(Ok(()))
        })?;
        match outcome {
            Ok(()) => {
                self.reserved_bytes = exact_delta_bytes;
                Ok(())
            }
            Err(refusal) => {
                self.active = false;
                self.reserved_bytes = 0;
                Err(CapacityQuotaError::Refused(Box::new(refusal)))
            }
        }
    }

    /// Phase 3: commit the exact published byte delta and record one accepted
    /// write in the sponsor account's sliding window and daily operator log.
    pub fn commit(mut self, delta: StoredBytesBreakdown) -> Result<(), CapacityQuotaError> {
        if !self.active {
            return Ok(());
        }
        let account = self.account;
        let write_account = self.write_account;
        let repo = self.repository;
        let res_id = self.reservation_id.clone();
        let daily_records = self.store.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            let today = utc_date_string(now_secs);
            doc.reap_dead_reservations(now_secs);
            doc.reservations.remove(&res_id);
            let mut records = Vec::with_capacity(2);
            if account == write_account {
                let st = doc.accounts.entry(account).or_default();
                let repo_entry = st.repositories.entry(repo).or_default();
                repo_entry.add_assign(delta);
                st.prune_writes(now_ms);
                st.write_timestamps_ms.push(now_ms);
                if st.daily_writes_date != today {
                    st.daily_writes_date.clone_from(&today);
                    st.daily_writes_count = 0;
                }
                st.daily_writes_count = st.daily_writes_count.saturating_add(1);
                st.evaluate_all_warnings(now_secs, now_ms, Some(repo));
                records.push(DailyUsageRecord {
                    date: today,
                    recorded_at: now_secs,
                    account,
                    breakdown: st.total_breakdown(),
                    accepted_writes_day: st.daily_writes_count,
                    active_agent_credentials: st.active_agent_credentials,
                });
            } else {
                {
                    let st = doc.accounts.entry(account).or_default();
                    let repo_entry = st.repositories.entry(repo).or_default();
                    repo_entry.add_assign(delta);
                    st.evaluate_all_warnings(now_secs, now_ms, Some(repo));
                    records.push(DailyUsageRecord {
                        date: today.clone(),
                        recorded_at: now_secs,
                        account,
                        breakdown: st.total_breakdown(),
                        accepted_writes_day: if st.daily_writes_date == today {
                            st.daily_writes_count
                        } else {
                            0
                        },
                        active_agent_credentials: st.active_agent_credentials,
                    });
                }
                {
                    let wst = doc.accounts.entry(write_account).or_default();
                    wst.prune_writes(now_ms);
                    wst.write_timestamps_ms.push(now_ms);
                    if wst.daily_writes_date != today {
                        wst.daily_writes_date.clone_from(&today);
                        wst.daily_writes_count = 0;
                    }
                    wst.daily_writes_count = wst.daily_writes_count.saturating_add(1);
                    wst.evaluate_all_warnings(now_secs, now_ms, None);
                    records.push(DailyUsageRecord {
                        date: today,
                        recorded_at: now_secs,
                        account: write_account,
                        breakdown: wst.total_breakdown(),
                        accepted_writes_day: wst.daily_writes_count,
                        active_agent_credentials: wst.active_agent_credentials,
                    });
                }
            }
            Ok(records)
        })?;
        self.active = false;
        self.reserved_bytes = 0;
        for record in &daily_records {
            let _ = self.store.write_daily_record(record);
        }
        Ok(())
    }

    /// Explicitly release this reservation without committing (also invoked
    /// automatically on [`Drop`]).
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        self.reserved_bytes = 0;
        let res_id = self.reservation_id.clone();
        if self
            .store
            .with_locked_ledger(|doc| {
                doc.reservations.remove(&res_id);
                Ok(())
            })
            .is_err()
        {
            self.store.record_pending_release(res_id);
        }
    }
}

impl Drop for CapacityReservationGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// RAII cross-process reservation guard for a single in-flight sponsored agent
/// credential issuance (`active_agent_credentials_cap`).
///
/// Prevents concurrent credential issuances from overshooting the account cap,
/// and releases the reserved slot automatically on [`Drop`] if admission fails
/// or is cancelled.
#[derive(Debug)]
pub struct AgentCredentialReservationGuard {
    store: CapacityQuotaStore,
    reservation_id: String,
    account: PrincipalId,
    active: bool,
}

impl AgentCredentialReservationGuard {
    #[must_use]
    pub fn reservation_id(&self) -> &str {
        &self.reservation_id
    }

    #[must_use]
    pub const fn account(&self) -> PrincipalId {
        self.account
    }

    /// Settle the reservation after canonical credential issuance succeeds,
    /// recording the updated live active credential count and evaluating
    /// warning hysteresis.
    pub fn commit(mut self, active_count: u64) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        let account = self.account;
        let res_id = self.reservation_id.clone();
        let daily = self.store.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            let today = utc_date_string(now_secs);
            doc.reap_dead_reservations(now_secs);
            doc.agent_credential_reservations.remove(&res_id);
            let st = doc.accounts.entry(account).or_default();
            st.active_agent_credentials = active_count;
            st.evaluate_all_warnings(now_secs, now_ms, None);
            Ok(DailyUsageRecord {
                date: today.clone(),
                recorded_at: now_secs,
                account,
                breakdown: st.total_breakdown(),
                accepted_writes_day: if st.daily_writes_date == today {
                    st.daily_writes_count
                } else {
                    0
                },
                active_agent_credentials: st.active_agent_credentials,
            })
        })?;
        self.active = false;
        let _ = self.store.write_daily_record(&daily);
        Ok(())
    }

    /// Explicitly release this reservation without committing (also invoked
    /// automatically on [`Drop`]).
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let res_id = self.reservation_id.clone();
        if self
            .store
            .with_locked_ledger(|doc| {
                doc.agent_credential_reservations.remove(&res_id);
                Ok(())
            })
            .is_err()
        {
            self.store.record_pending_release(res_id);
        }
    }
}

impl Drop for AgentCredentialReservationGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Errors returned by [`CapacityQuotaStore`].
#[derive(Debug)]
pub enum CapacityQuotaError {
    Refused(Box<CapacityCapRefusal>),
    Io(io::Error),
}

impl Display for CapacityQuotaError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "{r}"),
            Self::Io(err) => write!(f, "capacity quota storage error: {err}"),
        }
    }
}

impl std::error::Error for CapacityQuotaError {}

impl From<io::Error> for CapacityQuotaError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl CapacityQuotaStore {
    /// Open or initialize the private operator capacity state directory (`0700`).
    pub fn open(state_dir: PathBuf) -> io::Result<Self> {
        ensure_private_dir(&state_dir)?;
        ensure_private_dir(&state_dir.join(DAILY_USAGE_DIR))?;
        let canonical = fs::canonicalize(&state_dir).unwrap_or(state_dir);
        Ok(Self {
            state_dir: canonical,
        })
    }

    fn record_pending_release(&self, reservation_id: String) {
        let coord = process_coord_for(&self.state_dir);
        let mut pending = coord
            .pending_releases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending.insert(reservation_id);
    }

    fn snapshot_pending_releases(coord: &ProcessStateDirCoord) -> Vec<String> {
        let pending = coord
            .pending_releases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending.iter().cloned().collect()
    }

    fn clear_pending_releases(coord: &ProcessStateDirCoord, drained: &[String]) {
        if drained.is_empty() {
            return;
        }
        let mut pending = coord
            .pending_releases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for id in drained {
            pending.remove(id);
        }
    }

    fn apply_pending_releases(doc: &mut LedgerDocument, pending: &[String]) {
        if pending.is_empty() {
            return;
        }
        let my_pid = std::process::id();
        let my_ticks = current_pid_start_ticks();
        let my_ns = current_pid_ns_inode();
        for id in pending {
            if doc.reservations.get(id).is_some_and(|r| {
                r.pid == my_pid && r.pid_start_ticks == my_ticks && r.pid_ns_inode == my_ns
            }) {
                doc.reservations.remove(id);
            }
            if doc.agent_credential_reservations.get(id).is_some_and(|r| {
                r.pid == my_pid && r.pid_start_ticks == my_ticks && r.pid_ns_inode == my_ns
            }) {
                doc.agent_credential_reservations.remove(id);
            }
        }
    }

    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Configure (or update) hard capacity caps for `account`.
    pub fn set_account_caps(
        &self,
        account: PrincipalId,
        caps: AccountCapacityCaps,
    ) -> io::Result<AccountUsageView> {
        self.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            doc.reap_dead_reservations(now_secs);
            let st = doc.accounts.entry(account).or_default();
            st.caps = caps;
            st.evaluate_all_warnings(now_secs, now_ms, None);
            st.evaluate_all_repo_warnings(now_secs);
            Ok(build_account_usage_view(doc, account, now_secs, now_ms))
        })
    }

    /// Phase 1: reserve capacity BEFORE pack quarantine placement.
    ///
    /// - Enforces `writes_per_window_cap` immediately (including in-flight
    ///   reservations for `account`) before retaining any bytes.
    /// - Reserves `receive_envelope_bytes` capped at the remaining account and
    ///   repository headroom (`min(envelope, acct_rem, repo_rem)`).
    pub fn reserve_before_quarantine(
        &self,
        account: PrincipalId,
        repository: RepositoryId,
        receive_envelope_bytes: u64,
    ) -> Result<CapacityReservationGuard, CapacityQuotaError> {
        self.reserve_before_quarantine_for(account, account, repository, receive_envelope_bytes)
    }

    /// Phase 1 reservation with distinct `storage_account` (repository owner)
    /// and `write_account` (actor or sponsoring account for an agent
    /// credential).
    pub fn reserve_before_quarantine_for(
        &self,
        storage_account: PrincipalId,
        write_account: PrincipalId,
        repository: RepositoryId,
        receive_envelope_bytes: u64,
    ) -> Result<CapacityReservationGuard, CapacityQuotaError> {
        let result = self.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            doc.reap_dead_reservations(now_secs);
            let in_flight_writes = doc.in_flight_writes_for_account(write_account, None);
            {
                let wst = doc.accounts.entry(write_account).or_default();
                wst.prune_writes(now_ms);
                if let Some(write_cap) = wst.caps.writes_per_window_cap {
                    let current_writes = u64::try_from(wst.write_timestamps_ms.len())
                        .unwrap_or(u64::MAX)
                        .saturating_add(in_flight_writes);
                    if current_writes.saturating_add(1) > write_cap {
                        return Ok(Err(CapacityCapRefusal {
                            cap_kind: CapacityCapKind::WriteCeiling,
                            account: write_account,
                            repository: Some(repository),
                            cap_value: write_cap,
                            current_usage: current_writes,
                            reserved_bytes: 0,
                            request_size: 1,
                        }));
                    }
                }
            }
            let st = doc.accounts.entry(storage_account).or_default();
            let acct_used = st.total_breakdown().total();
            let acct_cap = st.caps.account_stored_bytes_cap;
            let repo_used = st
                .repositories
                .get(&repository)
                .copied()
                .unwrap_or_default()
                .total();
            let repo_cap = st.caps.repo_stored_bytes_cap;

            let acct_reserved = doc.reserved_bytes_for_account(storage_account, None);
            let repo_reserved = doc.reserved_bytes_for_repo(storage_account, repository, None);

            let mut phase1_bytes = receive_envelope_bytes;
            if let Some(cap) = acct_cap {
                let rem = cap.saturating_sub(acct_used.saturating_add(acct_reserved));
                phase1_bytes = phase1_bytes.min(rem);
            }
            if let Some(cap) = repo_cap {
                let rem = cap.saturating_sub(repo_used.saturating_add(repo_reserved));
                phase1_bytes = phase1_bytes.min(rem);
            }
            if acct_cap.is_none() && repo_cap.is_none() {
                phase1_bytes = 0;
            }

            let seq = RESERVATION_SEQ.fetch_add(1, Ordering::Relaxed);
            let reservation_id = format!("capres-{}-{seq}", std::process::id());
            doc.reservations.insert(
                reservation_id.clone(),
                ActiveReservation {
                    reservation_id: reservation_id.clone(),
                    pid: std::process::id(),
                    pid_start_ticks: current_pid_start_ticks(),
                    pid_ns_inode: current_pid_ns_inode(),
                    started_at_secs: now_secs,
                    account: storage_account,
                    write_account,
                    repository,
                    reserved_bytes: phase1_bytes,
                    refined: false,
                },
            );
            Ok(Ok((reservation_id, phase1_bytes)))
        })?;
        match result {
            Ok((reservation_id, reserved_bytes)) => Ok(CapacityReservationGuard {
                store: self.clone(),
                reservation_id,
                account: storage_account,
                write_account,
                repository,
                reserved_bytes,
                active: true,
            }),
            Err(refusal) => Err(CapacityQuotaError::Refused(Box::new(refusal))),
        }
    }

    /// Reserve an exact known delta BEFORE canonical authority commit for a
    /// forge/release/attachment/LFS write. Dropping the returned guard without
    /// [`CapacityReservationGuard::commit`] releases both bytes and in-flight
    /// write count with zero ghost consumption.
    pub fn reserve_exact_write_for(
        &self,
        storage_account: PrincipalId,
        write_account: PrincipalId,
        repository: RepositoryId,
        exact_delta_bytes: u64,
    ) -> Result<CapacityReservationGuard, CapacityQuotaError> {
        let mut guard = self.reserve_before_quarantine_for(
            storage_account,
            write_account,
            repository,
            exact_delta_bytes,
        )?;
        guard.refine_after_quarantine(exact_delta_bytes)?;
        Ok(guard)
    }

    /// Update a repository's tracked `release_attachments_bytes` directly after
    /// a canonical deletion so reclaimed custody bytes immediately free quota
    /// and allow warning hysteresis to re-arm.
    pub fn set_repository_release_attachments_bytes(
        &self,
        account: PrincipalId,
        repository: RepositoryId,
        new_release_attachments_bytes: u64,
    ) -> io::Result<()> {
        let daily = self.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            let today = utc_date_string(now_secs);
            doc.reap_dead_reservations(now_secs);
            let st = doc.accounts.entry(account).or_default();
            st.repositories
                .entry(repository)
                .or_default()
                .release_attachments_bytes = new_release_attachments_bytes;
            st.evaluate_all_warnings(now_secs, now_ms, Some(repository));
            Ok(DailyUsageRecord {
                date: today.clone(),
                recorded_at: now_secs,
                account,
                breakdown: st.total_breakdown(),
                accepted_writes_day: if st.daily_writes_date == today {
                    st.daily_writes_count
                } else {
                    0
                },
                active_agent_credentials: st.active_agent_credentials,
            })
        })?;
        let _ = self.write_daily_record(&daily);
        Ok(())
    }

    /// List every account present in the capacity ledger in deterministic order.
    pub fn list_accounts(&self) -> io::Result<Vec<PrincipalId>> {
        self.with_locked_ledger(|doc| Ok(doc.accounts.keys().copied().collect()))
    }

    /// Enforce caps for a single forge or asset/LFS write with a known exact
    /// byte delta (`delta`), committing the delta + 1 accepted write atomically
    /// only when all caps permit.
    pub fn admit_exact_write(
        &self,
        account: PrincipalId,
        repository: RepositoryId,
        delta: StoredBytesBreakdown,
    ) -> Result<AccountUsageView, CapacityQuotaError> {
        let delta_total = delta.total();
        let outcome = self.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            let today = utc_date_string(now_secs);
            doc.reap_dead_reservations(now_secs);
            let in_flight_writes = doc.in_flight_writes_for_account(account, None);
            let st = doc.accounts.entry(account).or_default();
            st.prune_writes(now_ms);
            if let Some(write_cap) = st.caps.writes_per_window_cap {
                let current_writes = u64::try_from(st.write_timestamps_ms.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(in_flight_writes);
                if current_writes.saturating_add(1) > write_cap {
                    return Ok(Err(CapacityCapRefusal {
                        cap_kind: CapacityCapKind::WriteCeiling,
                        account,
                        repository: Some(repository),
                        cap_value: write_cap,
                        current_usage: current_writes,
                        reserved_bytes: 0,
                        request_size: 1,
                    }));
                }
            }
            let acct_used = st.total_breakdown().total();
            let acct_cap = st.caps.account_stored_bytes_cap;
            let repo_used = st
                .repositories
                .get(&repository)
                .copied()
                .unwrap_or_default()
                .total();
            let repo_cap = st.caps.repo_stored_bytes_cap;

            let acct_reserved = doc.reserved_bytes_for_account(account, None);
            let repo_reserved = doc.reserved_bytes_for_repo(account, repository, None);
            let acct_effective = acct_used.saturating_add(acct_reserved);
            if let Some(cap) = acct_cap
                && acct_effective.saturating_add(delta_total) > cap
            {
                return Ok(Err(CapacityCapRefusal {
                    cap_kind: CapacityCapKind::AccountStoredBytes,
                    account,
                    repository: Some(repository),
                    cap_value: cap,
                    current_usage: acct_effective,
                    reserved_bytes: acct_reserved,
                    request_size: delta_total,
                }));
            }
            let repo_effective = repo_used.saturating_add(repo_reserved);
            if let Some(cap) = repo_cap
                && repo_effective.saturating_add(delta_total) > cap
            {
                return Ok(Err(CapacityCapRefusal {
                    cap_kind: CapacityCapKind::RepositorySize,
                    account,
                    repository: Some(repository),
                    cap_value: cap,
                    current_usage: repo_effective,
                    reserved_bytes: repo_reserved,
                    request_size: delta_total,
                }));
            }

            let st = doc.accounts.entry(account).or_default();
            st.repositories
                .entry(repository)
                .or_default()
                .add_assign(delta);
            st.write_timestamps_ms.push(now_ms);
            if st.daily_writes_date != today {
                st.daily_writes_date.clone_from(&today);
                st.daily_writes_count = 0;
            }
            st.daily_writes_count = st.daily_writes_count.saturating_add(1);
            st.evaluate_all_warnings(now_secs, now_ms, Some(repository));
            let daily = DailyUsageRecord {
                date: today,
                recorded_at: now_secs,
                account,
                breakdown: st.total_breakdown(),
                accepted_writes_day: st.daily_writes_count,
                active_agent_credentials: st.active_agent_credentials,
            };
            let view = build_account_usage_view(doc, account, now_secs, now_ms);
            Ok(Ok((view, daily)))
        })?;
        match outcome {
            Ok((view, daily)) => {
                let _ = self.write_daily_record(&daily);
                Ok(view)
            }
            Err(refusal) => Err(CapacityQuotaError::Refused(Box::new(refusal))),
        }
    }

    /// Check `active_agent_credentials_cap` BEFORE issuing a new sponsored
    /// agent credential for `account`, given the live canonical count of
    /// active (non-revoked, non-expired) agent credentials.
    pub fn check_agent_credential_cap(
        &self,
        account: PrincipalId,
        current_active_count: u64,
    ) -> Result<(), CapacityQuotaError> {
        self.check_agent_credential_cap_excluding(account, current_active_count, None)
    }

    pub fn check_agent_credential_cap_excluding(
        &self,
        account: PrincipalId,
        current_active_count: u64,
        exclude_reservation_id: Option<&str>,
    ) -> Result<(), CapacityQuotaError> {
        let outcome = self.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            doc.reap_dead_reservations(now_secs);
            let in_flight =
                doc.in_flight_agent_credentials_for_account(account, exclude_reservation_id);
            let effective = current_active_count.saturating_add(in_flight);
            let st = doc.accounts.entry(account).or_default();
            st.active_agent_credentials = current_active_count;
            if let Some(cap) = st.caps.active_agent_credentials_cap
                && effective.saturating_add(1) > cap
            {
                return Ok(Err(CapacityCapRefusal {
                    cap_kind: CapacityCapKind::ActiveAgentCredentials,
                    account,
                    repository: None,
                    cap_value: cap,
                    current_usage: effective,
                    reserved_bytes: 0,
                    request_size: 1,
                }));
            }
            st.evaluate_all_warnings(now_secs, now_ms, None);
            Ok(Ok(()))
        })?;
        match outcome {
            Ok(()) => Ok(()),
            Err(refusal) => Err(CapacityQuotaError::Refused(Box::new(refusal))),
        }
    }

    /// Reserve one in-flight sponsored agent-credential slot under the
    /// cross-process ledger lock BEFORE canonical admission so concurrent
    /// credential issuances cannot overshoot `active_agent_credentials_cap`.
    pub fn reserve_agent_credential_slot(
        &self,
        account: PrincipalId,
        current_active_count: u64,
    ) -> Result<AgentCredentialReservationGuard, CapacityQuotaError> {
        let outcome = self.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            doc.reap_dead_reservations(now_secs);
            let in_flight = doc.in_flight_agent_credentials_for_account(account, None);
            let effective = current_active_count.saturating_add(in_flight);
            let st = doc.accounts.entry(account).or_default();
            st.active_agent_credentials = current_active_count;
            if let Some(cap) = st.caps.active_agent_credentials_cap
                && effective.saturating_add(1) > cap
            {
                return Ok(Err(CapacityCapRefusal {
                    cap_kind: CapacityCapKind::ActiveAgentCredentials,
                    account,
                    repository: None,
                    cap_value: cap,
                    current_usage: effective,
                    reserved_bytes: 0,
                    request_size: 1,
                }));
            }
            st.evaluate_all_warnings(now_secs, now_ms, None);
            let seq = RESERVATION_SEQ.fetch_add(1, Ordering::Relaxed);
            let reservation_id = format!("agres-{}-{seq}", std::process::id());
            doc.agent_credential_reservations.insert(
                reservation_id.clone(),
                ActiveAgentCredentialReservation {
                    reservation_id: reservation_id.clone(),
                    pid: std::process::id(),
                    pid_start_ticks: current_pid_start_ticks(),
                    pid_ns_inode: current_pid_ns_inode(),
                    started_at_secs: now_secs,
                    account,
                },
            );
            Ok(Ok(reservation_id))
        })?;
        match outcome {
            Ok(reservation_id) => Ok(AgentCredentialReservationGuard {
                store: self.clone(),
                reservation_id,
                account,
                active: true,
            }),
            Err(refusal) => Err(CapacityQuotaError::Refused(Box::new(refusal))),
        }
    }

    /// Update the tracked active agent-credential count after a successful
    /// issuance or revocation so warning hysteresis and usage views reflect it.
    pub fn record_active_agent_credentials(
        &self,
        account: PrincipalId,
        active_count: u64,
    ) -> io::Result<()> {
        let daily = self.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            let today = utc_date_string(now_secs);
            let st = doc.accounts.entry(account).or_default();
            st.active_agent_credentials = active_count;
            st.evaluate_all_warnings(now_secs, now_ms, None);
            Ok(DailyUsageRecord {
                date: today.clone(),
                recorded_at: now_secs,
                account,
                breakdown: st.total_breakdown(),
                accepted_writes_day: if st.daily_writes_date == today {
                    st.daily_writes_count
                } else {
                    0
                },
                active_agent_credentials: st.active_agent_credentials,
            })
        })?;
        let _ = self.write_daily_record(&daily);
        Ok(())
    }

    /// Read the exact usage view for `account` (reaping any dead-PID
    /// reservations first).
    pub fn read_account_usage(&self, account: PrincipalId) -> io::Result<AccountUsageView> {
        self.with_locked_ledger(|doc| {
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            doc.reap_dead_reservations(now_secs);
            Ok(build_account_usage_view(doc, account, now_secs, now_ms))
        })
    }

    /// Compare the ledger's recorded bytes for `(account, repository_id)`
    /// against `measured` from a live store walk. When `apply` is true, sets
    /// the ledger entry to `measured`, re-evaluates warnings (which may re-arm
    /// after GC/deletion!), and updates the daily operator usage record.
    ///
    /// When the existing ledger file on disk is corrupt or exceeds
    /// [`MAX_LEDGER_BYTES`] (`io::ErrorKind::InvalidData`):
    /// - `apply == false` fails closed with an operator recovery hint;
    /// - `apply == true` quarantines the unreadable ledger file beside the
    ///   state directory (`capacity-ledger.v1.corrupt-*`), rebuilds a clean
    ///   ledger populated with `measured`, and reports `ledger_rebuilt = true`.
    pub fn reconcile_repository(
        &self,
        account: PrincipalId,
        repository_id: RepositoryId,
        measured: StoredBytesBreakdown,
        apply: bool,
    ) -> io::Result<CapacityReconcileReport> {
        let coord = process_coord_for(&self.state_dir);
        let (report, daily_opt) = {
            let _proc_guard = coord
                .mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _file_lock = acquire_exclusive_lock(&self.state_dir.join(LEDGER_LOCK_FILE))?;
            let ledger_path = self.state_dir.join(LEDGER_FILE);
            let now_secs = now_unix_secs();
            let now_ms = now_unix_ms();
            let today = utc_date_string(now_secs);
            let pending = Self::snapshot_pending_releases(&coord);

            let (mut doc, ledger_rebuilt, quarantined_ledger) = match read_bounded_regular_file(
                &ledger_path,
            )
            .and_then(|text| LedgerDocument::parse(&text))
            {
                Ok(mut doc) => {
                    Self::apply_pending_releases(&mut doc, &pending);
                    (doc, false, None)
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    (LedgerDocument::default(), false, None)
                }
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                    if !apply {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "capacity ledger is unreadable ({err}); re-run `fg quota reconcile ... --apply` or `fg quota repair-ledger --state-dir {}` to quarantine and rebuild",
                                self.state_dir.display(),
                            ),
                        ));
                    }
                    let qname = self.quarantine_unreadable_ledger(&ledger_path, now_secs)?;
                    (LedgerDocument::default(), true, Some(qname))
                }
                Err(err) => return Err(err),
            };

            doc.reap_dead_reservations(now_secs);
            let st = doc.accounts.entry(account).or_default();
            let ledger_breakdown = st
                .repositories
                .get(&repository_id)
                .copied()
                .unwrap_or_default();
            let drift_bytes = i128::from(measured.total()) - i128::from(ledger_breakdown.total());
            let daily_opt = if apply {
                st.repositories.insert(repository_id, measured);
                st.evaluate_all_warnings(now_secs, now_ms, Some(repository_id));
                Some(DailyUsageRecord {
                    date: today.clone(),
                    recorded_at: now_secs,
                    account,
                    breakdown: st.total_breakdown(),
                    accepted_writes_day: if st.daily_writes_date == today {
                        st.daily_writes_count
                    } else {
                        0
                    },
                    active_agent_credentials: st.active_agent_credentials,
                })
            } else {
                None
            };
            let serialized = doc.serialize_bounded(now_secs, now_ms, MAX_LEDGER_BYTES)?;
            write_private_atomic(&ledger_path, serialized.as_bytes())?;
            Self::clear_pending_releases(&coord, &pending);
            (
                CapacityReconcileReport {
                    account,
                    repository_id,
                    ledger_breakdown,
                    store_breakdown: measured,
                    drift_bytes,
                    applied: apply,
                    ledger_rebuilt,
                    quarantined_ledger,
                },
                daily_opt,
            )
        };
        if let Some(daily) = daily_opt {
            let _ = self.write_daily_record(&daily);
        }
        Ok(report)
    }

    /// Quarantine an undecodable or oversized (`> MAX_LEDGER_BYTES`) capacity
    /// ledger file and replace it with a clean empty ledger.
    ///
    /// Idempotent: if the ledger is missing or parses cleanly within bounds,
    /// returns `repaired = false` without modifying disk state.
    pub fn repair_unreadable_ledger(&self) -> io::Result<CapacityLedgerRepairReport> {
        let coord = process_coord_for(&self.state_dir);
        let _proc_guard = coord
            .mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _file_lock = acquire_exclusive_lock(&self.state_dir.join(LEDGER_LOCK_FILE))?;
        let ledger_path = self.state_dir.join(LEDGER_FILE);
        match read_bounded_regular_file(&ledger_path).and_then(|text| LedgerDocument::parse(&text))
        {
            Ok(_) => Ok(CapacityLedgerRepairReport {
                repaired: false,
                reason: None,
                quarantined_ledger: None,
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(CapacityLedgerRepairReport {
                repaired: false,
                reason: None,
                quarantined_ledger: None,
            }),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                let now_secs = now_unix_secs();
                let qname = self.quarantine_unreadable_ledger(&ledger_path, now_secs)?;
                let fresh = LedgerDocument::default().serialize();
                write_private_atomic(&ledger_path, fresh.as_bytes())?;
                let pending = Self::snapshot_pending_releases(&coord);
                Self::clear_pending_releases(&coord, &pending);
                Ok(CapacityLedgerRepairReport {
                    repaired: true,
                    reason: Some(err.to_string()),
                    quarantined_ledger: Some(qname),
                })
            }
            Err(err) => Err(err),
        }
    }

    fn quarantine_unreadable_ledger(
        &self,
        ledger_path: &Path,
        now_secs: u64,
    ) -> io::Result<String> {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "{LEDGER_FILE}.corrupt-{now_secs}-{}-{seq}",
            std::process::id()
        );
        let target = self.state_dir.join(&name);
        crate::durable_fs::rename_and_sync_dir(
            ledger_path,
            &target,
            "quarantine_unreadable_ledger",
            "capacity_quota_ledger",
        )?;
        Ok(name)
    }

    /// Return the path to the daily operator usage NDJSON file for `date`
    /// (`YYYY-MM-DD`, or today UTC when `None`).
    #[must_use]
    pub fn daily_usage_file_path(&self, date: Option<&str>) -> PathBuf {
        let day = match date {
            Some(d) => d.to_owned(),
            None => utc_date_string(now_unix_secs()),
        };
        self.state_dir
            .join(DAILY_USAGE_DIR)
            .join(format!("{day}.ndjson"))
    }

    /// Read all daily usage records recorded for `date` (`YYYY-MM-DD`, or today UTC).
    pub fn read_daily_records_raw(&self, date: Option<&str>) -> io::Result<String> {
        if let Some(day) = date
            && !is_valid_iso_date(day)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "daily usage date must be YYYY-MM-DD",
            ));
        }
        let path = self.daily_usage_file_path(date);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(text),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(err),
        }
    }

    fn write_daily_record(&self, record: &DailyUsageRecord) -> io::Result<()> {
        let path = self.daily_usage_file_path(Some(&record.date));
        let coord = process_coord_for(&self.state_dir);
        let _proc_guard = coord
            .mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _file_lock = acquire_exclusive_lock(&self.state_dir.join(LEDGER_LOCK_FILE))?;
        let existing = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
            Err(err) => return Err(err),
        };
        let acct_marker = format!("\"account_id\":\"{}\"", record.account);
        let mut out = String::with_capacity(existing.len() + 256);
        let mut replaced = false;
        for line in existing.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if line.contains(&acct_marker) {
                out.push_str(&record.to_json_line());
                out.push('\n');
                replaced = true;
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        if !replaced {
            out.push_str(&record.to_json_line());
            out.push('\n');
        }
        write_private_atomic(&path, out.as_bytes())
    }

    fn with_locked_ledger<T>(
        &self,
        f: impl FnOnce(&mut LedgerDocument) -> io::Result<T>,
    ) -> io::Result<T> {
        let coord = process_coord_for(&self.state_dir);
        let _proc_guard = coord
            .mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _file_lock = acquire_exclusive_lock(&self.state_dir.join(LEDGER_LOCK_FILE))?;
        let ledger_path = self.state_dir.join(LEDGER_FILE);
        let mut doc = match read_bounded_regular_file(&ledger_path) {
            Ok(text) => LedgerDocument::parse(&text)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => LedgerDocument::default(),
            Err(err) => return Err(err),
        };
        let pending = Self::snapshot_pending_releases(&coord);
        Self::apply_pending_releases(&mut doc, &pending);
        let result = f(&mut doc)?;
        let serialized = doc.serialize_bounded(now_unix_secs(), now_unix_ms(), MAX_LEDGER_BYTES)?;
        write_private_atomic(&ledger_path, serialized.as_bytes())?;
        Self::clear_pending_releases(&coord, &pending);
        Ok(result)
    }
}

fn build_account_usage_view(
    doc: &LedgerDocument,
    account: PrincipalId,
    now_secs: u64,
    now_ms: u64,
) -> AccountUsageView {
    let mut st = doc.accounts.get(&account).cloned().unwrap_or_default();
    st.prune_writes(now_ms);
    let today = utc_date_string(now_secs);
    let accepted_writes_today = if st.daily_writes_date == today {
        st.daily_writes_count
    } else {
        0
    };
    let mut repo_ids: BTreeSet<RepositoryId> = st.repositories.keys().copied().collect();
    for res in doc.reservations.values() {
        if res.account == account {
            repo_ids.insert(res.repository);
        }
    }
    let mut repositories = Vec::with_capacity(repo_ids.len());
    for repo_id in repo_ids {
        let breakdown = st.repositories.get(&repo_id).copied().unwrap_or_default();
        let reserved_bytes = doc.reserved_bytes_for_repo(account, repo_id, None);
        let utilization_percent = st.caps.repo_stored_bytes_cap.and_then(|cap| {
            if cap == 0 {
                None
            } else {
                let pct = u128::from(breakdown.total())
                    .saturating_mul(100)
                    .checked_div(u128::from(cap))
                    .unwrap_or(0);
                u64::try_from(pct).ok()
            }
        });
        repositories.push(RepositoryUsageView {
            repository_id: repo_id,
            breakdown,
            reserved_bytes,
            repo_stored_bytes_cap: st.caps.repo_stored_bytes_cap,
            utilization_percent,
        });
    }
    let active_reserved_bytes = doc.reserved_bytes_for_account(account, None);
    let active_reservation_count = doc
        .reservations
        .values()
        .filter(|r| r.account == account)
        .count();
    AccountUsageView {
        account,
        caps: st.caps,
        total_breakdown: st.total_breakdown(),
        active_reserved_bytes,
        active_reservation_count,
        writes_in_window: u64::try_from(st.write_timestamps_ms.len()).unwrap_or(u64::MAX),
        accepted_writes_today,
        active_agent_credentials: st.active_agent_credentials,
        repositories,
        warnings: st.warnings,
    }
}

/// Measure exact physical bytes of committed Git objects under `storage_root`
/// (`objects/`, `segments/`, and `compacted/`), explicitly excluding
/// `staging/`, `derived-index-generations/`, `received-packs/`, `retention/`,
/// `manifests/`, and `authority.fsqlite*`.
pub fn measure_storage_root_objects_bytes(storage_root: &Path) -> io::Result<u64> {
    let mut total = 0_u64;
    let mut files_seen = 0_usize;
    for subdir in ["objects", "segments", "compacted"] {
        let dir = storage_root.join(subdir);
        total = total.saturating_add(walk_regular_files_bytes(&dir, false, &mut files_seen)?);
    }
    Ok(total)
}

/// Measure exact physical bytes of committed LFS payloads under `lfs_root`,
/// excluding ephemeral `.tmp` staging files.
pub fn measure_lfs_root_bytes(lfs_root: &Path) -> io::Result<u64> {
    let mut files_seen = 0_usize;
    walk_regular_files_bytes(lfs_root, true, &mut files_seen)
}

fn walk_regular_files_bytes(
    root: &Path,
    skip_tmp: bool,
    files_seen: &mut usize,
) -> io::Result<u64> {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };
    if !meta.file_type().is_dir() {
        return Ok(0);
    }
    let mut stack = vec![root.to_path_buf()];
    let mut total = 0_u64;
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let child_meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            if child_meta.file_type().is_symlink() {
                continue;
            }
            if child_meta.file_type().is_dir() {
                if skip_tmp
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.'))
                {
                    continue;
                }
                stack.push(path);
            } else if child_meta.file_type().is_file() {
                if skip_tmp
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.as_bytes().ends_with(b".tmp") || n.starts_with('.'))
                {
                    continue;
                }
                *files_seen = files_seen.saturating_add(1);
                if *files_seen > MAX_STORAGE_WALK_FILES {
                    return Err(io::Error::other(
                        "storage byte walk exceeded maximum file bound",
                    ));
                }
                total = total.saturating_add(child_meta.len());
            }
        }
    }
    Ok(total)
}

/// Convert Unix epoch seconds to UTC `YYYY-MM-DD` using Howard Hinnant's exact
/// civil-from-days integer algorithm (zero floating-point or external crates).
#[must_use]
pub fn utc_date_string(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "-".to_owned(),
    }
}

fn fmt_json_opt_u64(v: Option<u64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_owned(),
    }
}

fn parse_u64(s: &str) -> io::Result<u64> {
    s.parse::<u64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("invalid u64: {s}")))
}

fn parse_opt_u64(s: &str) -> io::Result<Option<u64>> {
    if s == "-" {
        Ok(None)
    } else {
        parse_u64(s).map(Some)
    }
}

fn parse_principal(s: &str) -> io::Result<PrincipalId> {
    PrincipalId::from_hex(s).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid principal: {s}"),
        )
    })
}

fn parse_repo(s: &str) -> io::Result<RepositoryId> {
    RepositoryId::from_hex(s)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("invalid repo: {s}")))
}

fn parse_opt_repo(s: &str) -> io::Result<Option<RepositoryId>> {
    if s == "-" {
        Ok(None)
    } else {
        parse_repo(s).map(Some)
    }
}

#[cfg(unix)]
fn ensure_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if path.exists() {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "capacity state path must be a regular directory",
            ));
        }
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(unix)]
fn create_private_temp(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_temp(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn read_bounded_regular_file(path: &Path) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "capacity ledger must be a regular file",
        ));
    }
    if meta.len() > MAX_LEDGER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "capacity ledger exceeds bounded size ({} > {} bytes); run `fg quota reconcile ... --apply` or `fg quota repair-ledger` to quarantine and rebuild",
                meta.len(),
                MAX_LEDGER_BYTES,
            ),
        ));
    }
    let file = File::open(path)?;
    let mut text = String::new();
    file.take(MAX_LEDGER_BYTES + 1).read_to_string(&mut text)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_LEDGER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "capacity ledger exceeds bounded size ({} > {} bytes); run `fg quota reconcile ... --apply` or `fg quota repair-ledger` to quarantine and rebuild",
                text.len(),
                MAX_LEDGER_BYTES,
            ),
        ));
    }
    Ok(text)
}

fn is_valid_iso_date(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let month = (bytes[5] - b'0') * 10 + (bytes[6] - b'0');
    let day = (bytes[8] - b'0') * 10 + (bytes[9] - b'0');
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "atomic write path lacks parent",
        )
    })?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid target filename"))?;
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{name}.cap.{}.{seq}.tmp", std::process::id()));
    let mut tmp = create_private_temp(&tmp_path)?;
    if let Err(err) = tmp.write_all(bytes).and_then(|()| tmp.sync_all()) {
        drop(tmp);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(tmp);
    crate::durable_fs::rename_and_sync_dir(
        &tmp_path,
        path,
        "write_capacity_quota_file",
        "capacity_quota_state",
    )?;
    Ok(())
}

struct ExclusiveFileLock {
    _file: File,
}

#[cfg(unix)]
fn acquire_exclusive_lock(path: &Path) -> io::Result<ExclusiveFileLock> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    Ok(ExclusiveFileLock { _file: file })
}

#[cfg(not(unix))]
fn acquire_exclusive_lock(path: &Path) -> io::Result<ExclusiveFileLock> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    Ok(ExclusiveFileLock { _file: file })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessLiveness {
    Alive,
    Dead,
    Unknown,
}

#[cfg(target_os = "linux")]
fn read_proc_stat(pid: u32) -> io::Result<Option<(char, u64)>> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let rparen = match text.rfind(')') {
        Some(idx) => idx,
        None => return Ok(None),
    };
    let tail = match text.get(rparen + 2..) {
        Some(t) => t,
        None => return Ok(None),
    };
    let mut fields = tail.split_whitespace();
    let state = match fields.next().and_then(|s| s.chars().next()) {
        Some(c) => c,
        None => return Ok(None),
    };
    let start_ticks = match fields.nth(18).and_then(|s| s.parse::<u64>().ok()) {
        Some(t) => t,
        None => return Ok(None),
    };
    Ok(Some((state, start_ticks)))
}

#[cfg(target_os = "linux")]
fn current_pid_start_ticks() -> u64 {
    read_proc_stat(std::process::id())
        .ok()
        .flatten()
        .map_or(0, |(_, t)| t)
}

#[cfg(not(target_os = "linux"))]
fn current_pid_start_ticks() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn current_pid_ns_inode() -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self/ns/pid").map_or(0, |m| m.ino())
}

#[cfg(not(target_os = "linux"))]
fn current_pid_ns_inode() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn check_process_liveness(
    pid: u32,
    expected_start_ticks: u64,
    holder_ns_inode: u64,
    local_ns_inode: u64,
) -> ProcessLiveness {
    if pid == 0 {
        return ProcessLiveness::Dead;
    }
    if holder_ns_inode == 0 || local_ns_inode == 0 || holder_ns_inode != local_ns_inode {
        return ProcessLiveness::Unknown;
    }
    match read_proc_stat(pid) {
        Ok(Some((state, start_ticks))) => {
            if matches!(state, 'Z' | 'X' | 'x') {
                return ProcessLiveness::Dead;
            }
            if expected_start_ticks != 0 && start_ticks != expected_start_ticks {
                return ProcessLiveness::Dead;
            }
            ProcessLiveness::Alive
        }
        Ok(None) => ProcessLiveness::Unknown,
        Err(err) if err.kind() == io::ErrorKind::NotFound => ProcessLiveness::Dead,
        Err(_) => ProcessLiveness::Unknown,
    }
}

#[cfg(not(target_os = "linux"))]
fn check_process_liveness(
    _pid: u32,
    _expected_start_ticks: u64,
    _holder_ns_inode: u64,
    _local_ns_inode: u64,
) -> ProcessLiveness {
    ProcessLiveness::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ScratchDir {
        path: PathBuf,
    }

    impl ScratchDir {
        fn new(tag: &str) -> Self {
            let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fgit-cap-quota-unit-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    const ACCT: PrincipalId = PrincipalId::from_bytes([0xA1; 16]);
    const REPO_1: RepositoryId = RepositoryId::from_bytes([0x11; 16]);
    const REPO_2: RepositoryId = RepositoryId::from_bytes([0x22; 16]);

    #[test]
    fn account_stored_bytes_cap_admits_below_and_exact_and_refuses_one_byte_over() {
        let dir = ScratchDir::new("acct-bytes");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    account_stored_bytes_cap: Some(1_000),
                    ..Default::default()
                },
            )
            .unwrap();

        // Below limit (600 <= 1000) -> admitted.
        let mut g1 = store
            .reserve_before_quarantine(ACCT, REPO_1, 10_000)
            .unwrap();
        g1.refine_after_quarantine(600).unwrap();
        g1.commit(StoredBytesBreakdown {
            objects_bytes: 600,
            ..Default::default()
        })
        .unwrap();

        // Exactly on limit across Repo 2 (600 + 400 == 1000) -> admitted!
        let mut g2 = store
            .reserve_before_quarantine(ACCT, REPO_2, 10_000)
            .unwrap();
        g2.refine_after_quarantine(400).unwrap();
        g2.commit(StoredBytesBreakdown {
            objects_bytes: 400,
            ..Default::default()
        })
        .unwrap();

        // 1 byte over limit (1000 + 1 > 1000) -> refused with exact fields!
        let mut g3 = store
            .reserve_before_quarantine(ACCT, REPO_2, 10_000)
            .unwrap();
        let err = g3.refine_after_quarantine(1).unwrap_err();
        let CapacityQuotaError::Refused(refusal) = err else {
            panic!("expected typed refusal, got {err:?}");
        };
        assert_eq!(refusal.cap_kind, CapacityCapKind::AccountStoredBytes);
        assert_eq!(refusal.refusal_cause(), "account_stored_bytes_exceeded");
        assert_eq!(refusal.cap_value, 1_000);
        assert_eq!(refusal.current_usage, 1_000);
        assert_eq!(refusal.request_size, 1);

        // 0-byte ref delete still admitted even when at 100%!
        let mut g4 = store
            .reserve_before_quarantine(ACCT, REPO_2, 10_000)
            .unwrap();
        g4.refine_after_quarantine(0).unwrap();
        g4.commit(StoredBytesBreakdown::default()).unwrap();

        let view = store.read_account_usage(ACCT).unwrap();
        assert_eq!(view.total_breakdown.total(), 1_000);
        assert_eq!(view.active_reserved_bytes, 0);
    }

    #[test]
    fn repository_size_cap_admits_exact_and_refuses_one_byte_over_while_sibling_repo_admitted() {
        let dir = ScratchDir::new("repo-size");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    account_stored_bytes_cap: Some(5_000),
                    repo_stored_bytes_cap: Some(500),
                    ..Default::default()
                },
            )
            .unwrap();

        // Exact repo limit (500 == 500) -> admitted.
        let mut g1 = store
            .reserve_before_quarantine(ACCT, REPO_1, 4_096)
            .unwrap();
        g1.refine_after_quarantine(500).unwrap();
        g1.commit(StoredBytesBreakdown {
            objects_bytes: 500,
            ..Default::default()
        })
        .unwrap();

        // +1 byte on REPO_1 -> refused with RepositorySize!
        let mut g2 = store
            .reserve_before_quarantine(ACCT, REPO_1, 4_096)
            .unwrap();
        let err = g2.refine_after_quarantine(1).unwrap_err();
        let CapacityQuotaError::Refused(refusal) = err else {
            panic!("expected RepositorySize refusal");
        };
        assert_eq!(refusal.cap_kind, CapacityCapKind::RepositorySize);
        assert_eq!(refusal.refusal_cause(), "repository_size_cap_exceeded");
        assert_eq!(refusal.cap_value, 500);
        assert_eq!(refusal.current_usage, 500);
        assert_eq!(refusal.request_size, 1);

        // Paired twin: REPO_2 under same account still admits 500 bytes!
        let mut g3 = store
            .reserve_before_quarantine(ACCT, REPO_2, 4_096)
            .unwrap();
        g3.refine_after_quarantine(500).unwrap();
        g3.commit(StoredBytesBreakdown {
            objects_bytes: 500,
            ..Default::default()
        })
        .unwrap();
    }

    #[test]
    fn write_ceiling_cap_admits_exact_count_and_refuses_next_write() {
        let dir = ScratchDir::new("write-ceil");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    writes_per_window_cap: Some(3),
                    write_window_secs: 60,
                    ..Default::default()
                },
            )
            .unwrap();

        for _ in 0..3 {
            store
                .admit_exact_write(
                    ACCT,
                    REPO_1,
                    StoredBytesBreakdown {
                        forge_records_bytes: 64,
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        // 4th write within window -> refused!
        let err = store
            .reserve_before_quarantine(ACCT, REPO_1, 1024)
            .unwrap_err();
        let CapacityQuotaError::Refused(refusal) = err else {
            panic!("expected WriteCeiling refusal");
        };
        assert_eq!(refusal.cap_kind, CapacityCapKind::WriteCeiling);
        assert_eq!(refusal.refusal_cause(), "account_write_ceiling_exceeded");
        assert_eq!(refusal.cap_value, 3);
        assert_eq!(refusal.current_usage, 3);
        assert_eq!(refusal.request_size, 1);
    }

    #[test]
    fn concurrent_in_flight_reservations_cannot_overshoot_write_ceiling() {
        let dir = ScratchDir::new("write-ceil-inflight");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    writes_per_window_cap: Some(1),
                    write_window_secs: 60,
                    ..Default::default()
                },
            )
            .unwrap();
        let g1 = store.reserve_before_quarantine(ACCT, REPO_1, 1024).unwrap();
        // Second concurrent write sees in-flight reservation and is refused!
        let err = store
            .reserve_before_quarantine(ACCT, REPO_2, 1024)
            .unwrap_err();
        assert!(matches!(
            err,
            CapacityQuotaError::Refused(ref r) if r.cap_kind == CapacityCapKind::WriteCeiling
        ));
        // Releasing g1 re-opens the single write slot.
        drop(g1);
        let g2 = store
            .reserve_exact_write_for(ACCT, ACCT, REPO_2, 64)
            .unwrap();
        g2.commit(StoredBytesBreakdown {
            forge_records_bytes: 64,
            ..Default::default()
        })
        .unwrap();
    }

    #[test]
    fn active_agent_credentials_cap_admits_exact_and_refuses_next() {
        let dir = ScratchDir::new("agent-cap");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    active_agent_credentials_cap: Some(2),
                    ..Default::default()
                },
            )
            .unwrap();

        // 0 -> 1 admitted, 1 -> 2 admitted (exact cap!), 2 -> 3 refused!
        store.check_agent_credential_cap(ACCT, 0).unwrap();
        store.check_agent_credential_cap(ACCT, 1).unwrap();
        let err = store.check_agent_credential_cap(ACCT, 2).unwrap_err();
        let CapacityQuotaError::Refused(refusal) = err else {
            panic!("expected ActiveAgentCredentials refusal");
        };
        assert_eq!(refusal.cap_kind, CapacityCapKind::ActiveAgentCredentials);
        assert_eq!(refusal.refusal_cause(), "agent_credential_cap_exceeded");
        assert_eq!(refusal.cap_value, 2);
        assert_eq!(refusal.current_usage, 2);
        assert_eq!(refusal.request_size, 1);
    }

    #[test]
    fn warning_hysteresis_fires_once_per_upward_crossing_and_rearms_only_below() {
        let mut ws = CapWarningState::default();
        let cap = 1_000_u64;

        // 799 (79.9%) -> nothing.
        assert!(ws.evaluate(799, cap).is_empty());
        // 800 (80.0%) -> Percent80 fires ONCE.
        assert_eq!(ws.evaluate(800, cap), vec![CapWarningThreshold::Percent80]);
        // 850, 999 -> already disarmed, does NOT refire!
        assert!(ws.evaluate(850, cap).is_empty());
        assert!(ws.evaluate(999, cap).is_empty());
        // 1000 (100%) -> Percent100 fires ONCE.
        assert_eq!(
            ws.evaluate(1_000, cap),
            vec![CapWarningThreshold::Percent100]
        );
        // 1000 again -> does NOT refire!
        assert!(ws.evaluate(1_000, cap).is_empty());
        // Drop to 900 -> re-arms ONLY Percent100 (still >= 80%).
        assert!(ws.evaluate(900, cap).is_empty());
        // Recross 1000 -> fires Percent100 ONLY (NOT Percent80!).
        assert_eq!(
            ws.evaluate(1_000, cap),
            vec![CapWarningThreshold::Percent100]
        );
        // Drop to 500 (< 80%) -> re-arms BOTH.
        assert!(ws.evaluate(500, cap).is_empty());
        // Jump straight to 1000 -> fires BOTH Percent80 and Percent100 once!
        assert_eq!(
            ws.evaluate(1_000, cap),
            vec![
                CapWarningThreshold::Percent80,
                CapWarningThreshold::Percent100
            ]
        );
        assert!(ws.evaluate(1_000, cap).is_empty());
    }

    #[test]
    fn two_phase_reservation_prevents_concurrent_overshoot_and_drop_releases_cleanly() {
        let dir = ScratchDir::new("reservations");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    account_stored_bytes_cap: Some(1_000),
                    ..Default::default()
                },
            )
            .unwrap();

        // Push 1 reserves min(128 MiB, 1000) = 1000.
        let mut g1 = store
            .reserve_before_quarantine(ACCT, REPO_1, 128 * 1024 * 1024)
            .unwrap();
        assert_eq!(g1.reserved_bytes(), 1_000);

        // Concurrent Push 2 arrives while Push 1 is in quarantine: remaining headroom is 0 -> reserves 0.
        let mut g2 = store
            .reserve_before_quarantine(ACCT, REPO_2, 128 * 1024 * 1024)
            .unwrap();
        assert_eq!(g2.reserved_bytes(), 0);

        // Push 1 validates 700 bytes -> shrinks reservation from 1000 to 700 (freeing 300).
        g1.refine_after_quarantine(700).unwrap();
        assert_eq!(g1.reserved_bytes(), 700);

        // Push 2 validates 400 bytes -> 700 + 400 = 1100 > 1000 -> REFUSED!
        let err = g2.refine_after_quarantine(400).unwrap_err();
        assert!(matches!(err, CapacityQuotaError::Refused(_)));

        // Push 3 cancels/drops -> releases its reservation cleanly!
        let g3 = store.reserve_before_quarantine(ACCT, REPO_2, 300).unwrap();
        assert_eq!(g3.reserved_bytes(), 300);
        drop(g3);

        // Push 1 commits 700 -> total committed 700, active reservations 0!
        g1.commit(StoredBytesBreakdown {
            objects_bytes: 700,
            ..Default::default()
        })
        .unwrap();
        let view = store.read_account_usage(ACCT).unwrap();
        assert_eq!(view.total_breakdown.total(), 700);
        assert_eq!(view.active_reserved_bytes, 0);
        assert_eq!(view.active_reservation_count, 0);

        // Daily operator record was written cleanly.
        let raw_daily = store.read_daily_records_raw(None).unwrap();
        assert!(raw_daily.contains("\"stored_bytes\":700"));
        assert!(raw_daily.contains("\"accepted_writes_day\":1"));
    }

    #[test]
    fn utc_date_conversion_matches_known_dates() {
        assert_eq!(utc_date_string(0), "1970-01-01");
        assert_eq!(utc_date_string(1_767_225_600), "2026-01-01");
        assert_eq!(utc_date_string(1_797_157_200), "2026-12-13");
    }

    #[test]
    fn failed_release_while_ledger_unwritable_retries_on_next_access_across_store_instances() {
        let dir = ScratchDir::new("failed-release-retry");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    account_stored_bytes_cap: Some(1_000),
                    ..Default::default()
                },
            )
            .unwrap();

        // Reserve full 1,000-byte headroom, then make lock path a directory
        // (EISDIR — root-proof, works even under CAP_DAC_OVERRIDE).
        let g1 = store
            .reserve_before_quarantine(ACCT, REPO_1, 10_000)
            .unwrap();
        assert_eq!(g1.reserved_bytes(), 1_000);

        let lock_path = store.state_dir().join(LEDGER_LOCK_FILE);
        let _ = fs::remove_file(&lock_path);
        fs::create_dir(&lock_path).unwrap();

        // Drop g1 while ledger lock fails with EISDIR; pending release is retained.
        drop(g1);

        // Restore writability by removing the obstructing directory.
        fs::remove_dir(&lock_path).unwrap();

        // Open a BRAND NEW store handle (mirroring per-request open in fg serve-http)
        // and go straight into the next push WITHOUT calling read_account_usage first.
        let fresh_store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        let mut g2 = fresh_store
            .reserve_before_quarantine(ACCT, REPO_1, 10_000)
            .unwrap();
        assert_eq!(
            g2.reserved_bytes(),
            1_000,
            "pending release must drain before next reserve so account is never locked out"
        );
        g2.refine_after_quarantine(1).unwrap();
        g2.commit(StoredBytesBreakdown {
            objects_bytes: 1,
            ..Default::default()
        })
        .unwrap();

        let view = fresh_store.read_account_usage(ACCT).unwrap();
        assert_eq!(view.total_breakdown.total(), 1);
        assert_eq!(view.active_reserved_bytes, 0);
        assert_eq!(view.active_reservation_count, 0);

        // Second check: drop while unwritable, then recover via read_account_usage.
        let g3 = fresh_store
            .reserve_before_quarantine(ACCT, REPO_1, 10_000)
            .unwrap();
        assert_eq!(g3.reserved_bytes(), 999);
        let _ = fs::remove_file(&lock_path);
        fs::create_dir(&lock_path).unwrap();
        drop(g3);
        fs::remove_dir(&lock_path).unwrap();

        let view2 = CapacityQuotaStore::open(dir.path.clone())
            .unwrap()
            .read_account_usage(ACCT)
            .unwrap();
        assert_eq!(view2.total_breakdown.total(), 1);
        assert_eq!(view2.active_reserved_bytes, 0);
        assert_eq!(view2.active_reservation_count, 0);
    }

    #[test]
    fn serialize_bounded_compacts_warnings_and_expired_writes_and_refuses_irreducible_oversize() {
        let mut doc = LedgerDocument::default();
        let st = doc.accounts.entry(ACCT).or_default();
        st.caps = AccountCapacityCaps {
            account_stored_bytes_cap: Some(1_000),
            writes_per_window_cap: Some(100),
            write_window_secs: 60,
            ..Default::default()
        };
        st.repositories.insert(
            REPO_1,
            StoredBytesBreakdown {
                objects_bytes: 850,
                ..Default::default()
            },
        );
        // Add 500 expired write timestamps and 64 warning history rows plus armed/disarmed hysteresis.
        for i in 0..500_u64 {
            st.write_timestamps_ms.push(1_000 + i);
        }
        st.warning_states.insert(
            (CapacityCapKind::AccountStoredBytes, None),
            CapWarningState {
                warn_80_armed: false,
                warn_100_armed: true,
            },
        );
        for i in 0..64_u64 {
            st.warnings.push(CapWarningEvent {
                recorded_at: 100 + i,
                cap_kind: CapacityCapKind::AccountStoredBytes,
                repository: None,
                threshold: CapWarningThreshold::Percent80,
                usage: 850,
                cap_value: 1_000,
            });
        }
        // Also add 20 trivially empty uncapped accounts (~1.1 KiB) so the 1 KiB
        // budget exercises Pass 1 (expired writes), Pass 2 (warning history),
        // AND Pass 3 (dropping trivially empty default accounts).
        let empty_acct = PrincipalId::from_bytes([0xE0; 16]);
        for tag in 0xE0_u8..0xF4_u8 {
            doc.accounts
                .entry(PrincipalId::from_bytes([tag; 16]))
                .or_default();
        }

        let uncompacted_len = doc.serialize().len() as u64;
        assert!(uncompacted_len > 4_000);

        // Compact against a tight 1,024-byte budget: expired writes + warning history +
        // empty account are shed, while caps, stored bytes, and hysteresis flags survive!
        let compacted = doc
            .serialize_bounded(10_000, 10_000_000, 1_024)
            .expect("compaction should fit within 1024 bytes");
        assert!(compacted.len() <= 1_024);
        let parsed = LedgerDocument::parse(&compacted).unwrap();
        let acct_after = parsed.accounts.get(&ACCT).unwrap();
        assert_eq!(acct_after.caps.account_stored_bytes_cap, Some(1_000));
        assert_eq!(acct_after.total_breakdown().total(), 850);
        assert_eq!(
            acct_after
                .warning_states
                .get(&(CapacityCapKind::AccountStoredBytes, None)),
            Some(&CapWarningState {
                warn_80_armed: false,
                warn_100_armed: true,
            })
        );
        assert!(!parsed.accounts.contains_key(&empty_acct));

        // When irreducible content still exceeds the bound, serialize_bounded refuses
        // BEFORE writing an unreadable file.
        let err = doc
            .serialize_bounded(10_000, 10_000_000, 64)
            .expect_err("irreducible ledger over bound must refuse");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds maximum 64 bytes"));
    }

    #[test]
    fn reconcile_apply_and_repair_recover_corrupt_and_oversized_ledger_while_normal_ops_fail_closed()
     {
        let dir = ScratchDir::new("corrupt-oversized-recovery");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        let ledger_path = store.state_dir().join(LEDGER_FILE);

        // Case A: corrupt ledger file -> normal reserve, read, and dry-run reconcile fail closed.
        let corrupt_bytes = b"not-a-valid-capacity-ledger\ngarbage\n";
        fs::write(&ledger_path, corrupt_bytes).unwrap();

        assert!(store.read_account_usage(ACCT).is_err());
        assert!(matches!(
            store.reserve_before_quarantine(ACCT, REPO_1, 1024),
            Err(CapacityQuotaError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        let dry_err = store
            .reconcile_repository(
                ACCT,
                REPO_1,
                StoredBytesBreakdown {
                    objects_bytes: 333,
                    ..Default::default()
                },
                false,
            )
            .unwrap_err();
        assert_eq!(dry_err.kind(), io::ErrorKind::InvalidData);
        assert!(dry_err.to_string().contains("fg quota reconcile"));

        // reconcile(..., apply=true) quarantines corrupt file and rebuilds with measured bytes!
        let rec = store
            .reconcile_repository(
                ACCT,
                REPO_1,
                StoredBytesBreakdown {
                    objects_bytes: 333,
                    ..Default::default()
                },
                true,
            )
            .unwrap();
        assert!(rec.ledger_rebuilt);
        assert!(rec.applied);
        let qname = rec
            .quarantined_ledger
            .as_deref()
            .expect("quarantined filename");
        assert_eq!(
            fs::read(store.state_dir().join(qname)).unwrap(),
            corrupt_bytes
        );
        let view = store.read_account_usage(ACCT).unwrap();
        assert_eq!(view.total_breakdown.total(), 333);

        // Case B: oversized ledger (> MAX_LEDGER_BYTES) -> normal ops fail closed,
        // repair_unreadable_ledger quarantines & rebuilds, and second call is idempotent.
        let oversized = vec![b'X'; usize::try_from(MAX_LEDGER_BYTES + 128).unwrap()];
        fs::write(&ledger_path, &oversized).unwrap();
        assert!(matches!(
            store.reserve_before_quarantine(ACCT, REPO_1, 1024),
            Err(CapacityQuotaError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));

        let rep = store.repair_unreadable_ledger().unwrap();
        assert!(rep.repaired);
        let qname2 = rep
            .quarantined_ledger
            .as_deref()
            .expect("quarantined oversized filename");
        assert_eq!(
            fs::metadata(store.state_dir().join(qname2)).unwrap().len(),
            MAX_LEDGER_BYTES + 128
        );

        // Second repair on a valid ledger is an idempotent no-op.
        let rep2 = store.repair_unreadable_ledger().unwrap();
        assert!(!rep2.repaired);
        assert!(rep2.quarantined_ledger.is_none());

        // Normal admissions work immediately after repair.
        let g = store.reserve_before_quarantine(ACCT, REPO_1, 512).unwrap();
        drop(g);
    }

    #[test]
    fn refusal_separates_stored_usage_and_reserved_bytes_when_in_flight_reservation_blocks_write() {
        let dir = ScratchDir::new("refusal-reserved-clarity");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    account_stored_bytes_cap: Some(1_000),
                    ..Default::default()
                },
            )
            .unwrap();

        let _g1 = store
            .reserve_before_quarantine(ACCT, REPO_1, 10_000)
            .unwrap();
        let mut g2 = store
            .reserve_before_quarantine(ACCT, REPO_2, 10_000)
            .unwrap();
        let err = g2.refine_after_quarantine(1).unwrap_err();
        let CapacityQuotaError::Refused(refusal) = err else {
            panic!("expected refusal, got {err:?}");
        };
        assert_eq!(refusal.current_usage, 1_000);
        assert_eq!(refusal.stored_usage(), 0);
        assert_eq!(refusal.reserved_bytes, 1_000);
        let rendered = refusal.to_string();
        assert!(rendered.contains("stored_usage=0"), "{rendered}");
        assert!(rendered.contains("reserved_bytes=1000"), "{rendered}");
        let json = refusal.to_json();
        assert!(json.contains("\"stored_usage\":0"), "{json}");
        assert!(json.contains("\"reserved_bytes\":1000"), "{json}");
    }

    #[test]
    fn agent_credential_reservation_prevents_concurrent_cap_overshoot_and_releases_on_drop() {
        let dir = ScratchDir::new("agent-cred-res");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    active_agent_credentials_cap: Some(2),
                    ..Default::default()
                },
            )
            .unwrap();

        let guard1 = store
            .reserve_agent_credential_slot(ACCT, 1)
            .expect("first concurrent issuance slot reserved");

        // Second concurrent issuance must see 1 live + 1 in-flight == cap(2) and refuse!
        let err = store
            .reserve_agent_credential_slot(ACCT, 1)
            .expect_err("second concurrent issuance must be refused");
        let CapacityQuotaError::Refused(refusal) = err else {
            panic!("expected typed refusal, got {err:?}");
        };
        assert_eq!(refusal.cap_kind, CapacityCapKind::ActiveAgentCredentials);
        assert_eq!(refusal.current_usage, 2);
        assert_eq!(refusal.cap_value, 2);

        // `check_agent_credential_cap` must also account for the in-flight reservation.
        assert!(matches!(
            store.check_agent_credential_cap(ACCT, 1),
            Err(CapacityQuotaError::Refused(ref r)) if r.cap_kind == CapacityCapKind::ActiveAgentCredentials
        ));

        // Dropping guard1 without commit immediately releases the reserved slot.
        drop(guard1);

        let guard2 = store
            .reserve_agent_credential_slot(ACCT, 1)
            .expect("slot released after drop");
        guard2.commit(2).expect("commit updated active count");
        let view = store.read_account_usage(ACCT).unwrap();
        assert_eq!(view.active_agent_credentials, 2);
    }

    #[test]
    fn refine_after_quarantine_reinserts_missing_reservation_after_ledger_reset() {
        let dir = ScratchDir::new("refine-reinsert");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    account_stored_bytes_cap: Some(1_000),
                    ..Default::default()
                },
            )
            .unwrap();

        let mut g1 = store
            .reserve_before_quarantine(ACCT, REPO_1, 10_000)
            .unwrap();

        // Simulate a ledger reset that wiped active RES rows while keeping caps.
        let ledger_path = store.state_dir().join(LEDGER_FILE);
        let original = fs::read_to_string(&ledger_path).unwrap();
        let stripped: String = original
            .lines()
            .filter(|line| !line.starts_with("RES "))
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&ledger_path, stripped).unwrap();

        g1.refine_after_quarantine(600)
            .expect("refine succeeds and re-inserts refined reservation");

        // Concurrent push for 500 bytes MUST see the re-inserted 600-byte reservation!
        let mut g2 = store
            .reserve_before_quarantine(ACCT, REPO_2, 10_000)
            .unwrap();
        let err = g2.refine_after_quarantine(500).unwrap_err();
        let CapacityQuotaError::Refused(refusal) = err else {
            panic!("expected AccountStoredBytes refusal, got {err:?}");
        };
        assert_eq!(refusal.cap_kind, CapacityCapKind::AccountStoredBytes);
        assert_eq!(refusal.reserved_bytes, 600);
        assert_eq!(refusal.current_usage, 600);
        drop(g1);
    }

    #[test]
    fn set_account_caps_re_evaluates_repository_size_warnings_for_existing_repos() {
        let dir = ScratchDir::new("caps-repo-warn");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        store
            .admit_exact_write(
                ACCT,
                REPO_1,
                StoredBytesBreakdown {
                    objects_bytes: 900,
                    ..Default::default()
                },
            )
            .unwrap();

        let v1 = store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    repo_stored_bytes_cap: Some(1_000),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(
            v1.warnings.iter().any(|w| {
                w.cap_kind == CapacityCapKind::RepositorySize
                    && w.repository == Some(REPO_1)
                    && w.threshold == CapWarningThreshold::Percent80
            }),
            "lowering repo cap must emit RepositorySize 80% warning: {:?}",
            v1.warnings
        );

        // Raise cap above 80% threshold -> re-arms 80% warning.
        store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    repo_stored_bytes_cap: Some(2_000),
                    ..Default::default()
                },
            )
            .unwrap();

        // Lower cap below usage -> fires both 80% and 100% warnings.
        let v3 = store
            .set_account_caps(
                ACCT,
                AccountCapacityCaps {
                    repo_stored_bytes_cap: Some(800),
                    ..Default::default()
                },
            )
            .unwrap();
        let repo_80_count = v3
            .warnings
            .iter()
            .filter(|w| {
                w.cap_kind == CapacityCapKind::RepositorySize
                    && w.repository == Some(REPO_1)
                    && w.threshold == CapWarningThreshold::Percent80
            })
            .count();
        let repo_100_count = v3
            .warnings
            .iter()
            .filter(|w| {
                w.cap_kind == CapacityCapKind::RepositorySize
                    && w.repository == Some(REPO_1)
                    && w.threshold == CapWarningThreshold::Percent100
            })
            .count();
        assert_eq!(repo_80_count, 2);
        assert_eq!(repo_100_count, 1);
    }

    #[test]
    fn daily_records_rollover_resets_stale_writes_and_rejects_path_traversal_date() {
        let dir = ScratchDir::new("daily-rollover");
        let store = CapacityQuotaStore::open(dir.path.clone()).unwrap();
        let ledger_path = store.state_dir().join(LEDGER_FILE);
        // Seed ledger with a stale prior-day write count of 42.
        fs::write(
            &ledger_path,
            format!("{LEDGER_MAGIC}\nACCT {ACCT} - - - 60 - 2020-01-01 42 1\n"),
        )
        .unwrap();

        store
            .reconcile_repository(
                ACCT,
                REPO_1,
                StoredBytesBreakdown {
                    objects_bytes: 128,
                    ..Default::default()
                },
                true,
            )
            .unwrap();
        let raw_after_reconcile = store.read_daily_records_raw(None).unwrap();
        assert!(
            raw_after_reconcile.contains("\"accepted_writes_day\":0"),
            "reconcile must not copy stale prior-day writes into today's record: {raw_after_reconcile}"
        );

        store.record_active_agent_credentials(ACCT, 2).unwrap();
        let raw_after_agent = store.read_daily_records_raw(None).unwrap();
        assert!(
            raw_after_agent.contains("\"accepted_writes_day\":0"),
            "agent credential update must not copy stale prior-day writes into today's record: {raw_after_agent}"
        );

        // Reject path-traversal and malformed dates.
        for bad in [
            "../capacity-ledger.v1",
            "2026/01/01",
            "2026-13-01",
            "2026-01-00",
            "bad",
        ] {
            let err = store
                .read_daily_records_raw(Some(bad))
                .expect_err("malformed date must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "date={bad}");
        }
    }

    #[test]
    fn capacity_quota_writes_and_quarantine_refuse_dir_sync_failure() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-capquota-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let write_dir = root.join("writes");
        fs::create_dir_all(&write_dir).unwrap();
        let dest = write_dir.join("state.v1");
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            assert!(write_private_atomic(&dest, b"cap\n").is_err());
        }
        write_private_atomic(&dest, b"cap\n").expect("permitted twin must succeed");
        assert_eq!(fs::read(&dest).unwrap(), b"cap\n");
        assert_eq!(
            fs::read_dir(&write_dir)
                .unwrap()
                .filter_map(Result::ok)
                .count(),
            1
        );

        let qdir = root.join("quarantine");
        let store = CapacityQuotaStore::open(qdir.clone()).unwrap();
        fs::write(qdir.join(LEDGER_FILE), b"corrupt-unparseable").unwrap();
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            assert!(
                store.repair_unreadable_ledger().is_err(),
                "quarantine dir sync failure must propagate"
            );
        }
        // After quarantine rename succeeded before dir sync failed, ledger file was moved;
        // write a fresh corrupt ledger to verify the permitted twin succeeds end-to-end.
        fs::write(qdir.join(LEDGER_FILE), b"corrupt-unparseable-2").unwrap();
        let rep = store
            .repair_unreadable_ledger()
            .expect("permitted twin must repair cleanly");
        assert!(rep.repaired);
        let _ = fs::remove_dir_all(&root);
    }
}
