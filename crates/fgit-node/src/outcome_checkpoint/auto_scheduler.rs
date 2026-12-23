//! Automatic background `DecisionHistoryWithAdmissionClosureV1` outcome-checkpoint
//! scheduler (`frankengit-sv9k`).
//!
//! Tracks uncheckpointed decision depth `d = latest_decision_sequence - last_checkpoint_sequence`
//! against `MAX_REPLAY_BATCHES = 65_536`, publishes verified checkpoints under
//! `fgit-resource` conserved joint foreground/maintenance budgets, caches
//! deterministic per-head refusals keyed on `(head_generation, refusal_class)` so
//! an unchanged failing head never spins CPU or fsyncs in a tight loop, and drains
//! to quiescence with zero leaked obligations on Asupersync cancellation/shutdown.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_authority::{AsyncAuthorityStore, ImmutableRead, MAX_REPLAY_BATCHES, body_key_for_id};
use fgit_chronicle::{
    MAX_CHECKPOINT_PREDECESSORS, RepositoryCapsuleBody, capsule_identity,
    load_verified_outcome_index_checkpoint_async,
};
use fgit_codec::{CryptoBodyIdentity, DecodeLimits, decode_body};

use super::{OutcomeCheckpointLimits, OutcomeCheckpointReceipt, OutcomeCheckpointRefusal};
use crate::{NodeConfig, NodeRefusal, NodeRequestContext, OneNode};

/// Hard decision-replay bound enforced by `fgit-authority` (`65_536`).
pub const MAX_REPLAY_BATCHES_LIMIT: u64 = MAX_REPLAY_BATCHES as u64;
/// Default soft watermark triggering automatic background outcome checkpointing.
pub const DEFAULT_AUTO_CHECKPOINT_SOFT_THRESHOLD: u64 = 8_192;
/// Default priority-escalation watermark (still strictly below `65_536`).
pub const DEFAULT_AUTO_CHECKPOINT_PRIORITY_THRESHOLD: u64 = 32_768;
/// Default background scheduler polling cadence in milliseconds.
pub const DEFAULT_AUTO_CHECKPOINT_POLL_MS: u64 = 250;
/// Default initial exponential backoff for joint-budget pressure in milliseconds.
pub const DEFAULT_AUTO_CHECKPOINT_INITIAL_BACKOFF_MS: u64 = 1_000;
/// Default maximum exponential backoff ceiling in milliseconds.
pub const DEFAULT_AUTO_CHECKPOINT_MAX_BACKOFF_MS: u64 = 60_000;

const TELEMETRY_FILE_NAME: &str = "auto-outcome-checkpoint.v1";
const TELEMETRY_MAGIC: &str = "frankengit-auto-outcome-checkpoint-v1";
const MAX_TELEMETRY_BYTES: u64 = 8_192;
static TELEMETRY_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for automatic background `DecisionHistoryWithAdmissionClosureV1`
/// outcome checkpoint scheduling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoOutcomeCheckpointConfig {
    /// Whether the automatic background scheduler is active.
    pub enabled: bool,
    /// Soft decision-depth watermark (`1..65_536`, default `8_192`).
    pub soft_threshold_decisions: u64,
    /// Priority-escalation decision-depth watermark (`soft..65_536`, default `32_768`).
    pub priority_threshold_decisions: u64,
    /// Idle poll interval in milliseconds (`10..=60_000`, default `250`).
    pub poll_interval_ms: u64,
    /// Initial exponential backoff on joint-budget pressure (`10..=60_000`, default `1_000`).
    pub initial_backoff_ms: u64,
    /// Maximum exponential backoff ceiling (`initial..=3_600_000`, default `60_000`).
    pub max_backoff_ms: u64,
    /// Bounded retained-archive limits enforced on every automatic checkpoint run.
    pub limits: OutcomeCheckpointLimits,
}

impl Default for AutoOutcomeCheckpointConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            soft_threshold_decisions: DEFAULT_AUTO_CHECKPOINT_SOFT_THRESHOLD,
            priority_threshold_decisions: DEFAULT_AUTO_CHECKPOINT_PRIORITY_THRESHOLD,
            poll_interval_ms: DEFAULT_AUTO_CHECKPOINT_POLL_MS,
            initial_backoff_ms: DEFAULT_AUTO_CHECKPOINT_INITIAL_BACKOFF_MS,
            max_backoff_ms: DEFAULT_AUTO_CHECKPOINT_MAX_BACKOFF_MS,
            limits: OutcomeCheckpointLimits::default(),
        }
    }
}

impl AutoOutcomeCheckpointConfig {
    /// Validates every threshold and timing bound fail-closed before starting background work.
    pub fn validate(&self) -> Result<(), OutcomeCheckpointRefusal> {
        if self.soft_threshold_decisions == 0
            || self.soft_threshold_decisions >= MAX_REPLAY_BATCHES_LIMIT
        {
            return Err(OutcomeCheckpointRefusal::InvalidLimits);
        }
        if self.priority_threshold_decisions < self.soft_threshold_decisions
            || self.priority_threshold_decisions >= MAX_REPLAY_BATCHES_LIMIT
        {
            return Err(OutcomeCheckpointRefusal::InvalidLimits);
        }
        if !(10..=60_000).contains(&self.poll_interval_ms) {
            return Err(OutcomeCheckpointRefusal::InvalidLimits);
        }
        if !(10..=60_000).contains(&self.initial_backoff_ms)
            || self.max_backoff_ms < self.initial_backoff_ms
            || self.max_backoff_ms > 3_600_000
        {
            return Err(OutcomeCheckpointRefusal::InvalidLimits);
        }
        if self.limits.expected_head.is_some()
            || self.limits.max_decisions == 0
            || self.limits.max_decisions > MAX_REPLAY_BATCHES
            || self.limits.max_archive_bytes == 0
            || self.limits.max_archive_bytes > 16 * 1024 * 1024
        {
            return Err(OutcomeCheckpointRefusal::InvalidLimits);
        }
        Ok(())
    }
}

/// Closed stable classification for automatic checkpoint refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AutoCheckpointRefusalClass {
    /// Foreground push raced head CAS or publication custody; yield cleanly and replan.
    TransientHeadContention,
    /// Shared `fgit-resource` joint budget preserved foreground floor; retry after backoff.
    JointBudgetPressure,
    /// Newest acknowledged checkpoint/capsule evidence is missing or corrupt; fail closed.
    CorruptNewestCheckpoint,
    /// Configured retained-decision or archive-byte limit exceeded on this head.
    LimitExceeded,
    /// Deterministic authority, selection, or resource containment refusal on this head.
    AuthorityOrSelectionFault,
    /// Cooperative shutdown or request cancellation.
    Cancelled,
}

impl AutoCheckpointRefusalClass {
    /// Stable lowercase identifier persisted in telemetry and emitted in `fg doctor --json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TransientHeadContention => "transient_head_contention",
            Self::JointBudgetPressure => "joint_budget_pressure",
            Self::CorruptNewestCheckpoint => "corrupt_newest_checkpoint",
            Self::LimitExceeded => "limit_exceeded",
            Self::AuthorityOrSelectionFault => "authority_or_selection_fault",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parses a persisted refusal-class token.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "transient_head_contention" => Some(Self::TransientHeadContention),
            "joint_budget_pressure" => Some(Self::JointBudgetPressure),
            "corrupt_newest_checkpoint" => Some(Self::CorruptNewestCheckpoint),
            "limit_exceeded" => Some(Self::LimitExceeded),
            "authority_or_selection_fault" => Some(Self::AuthorityOrSelectionFault),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    /// Whether this refusal class is deterministic for an unchanged authority head
    /// generation and must pause with zero further attempts until head advances
    /// or an operator clears the fault.
    #[must_use]
    pub const fn is_deterministic_per_head(self) -> bool {
        matches!(
            self,
            Self::CorruptNewestCheckpoint | Self::LimitExceeded | Self::AuthorityOrSelectionFault
        )
    }
}

/// Classifies an [`OutcomeCheckpointRefusal`] into the scheduler's closed
/// anti-spin-loop policy table.
#[must_use]
pub fn classify_checkpoint_refusal(
    refusal: &OutcomeCheckpointRefusal,
) -> AutoCheckpointRefusalClass {
    match refusal {
        OutcomeCheckpointRefusal::Stopped => AutoCheckpointRefusalClass::Cancelled,
        OutcomeCheckpointRefusal::HeadMoved
        | OutcomeCheckpointRefusal::PublicationCustodyUnavailable(_) => {
            AutoCheckpointRefusalClass::TransientHeadContention
        }
        OutcomeCheckpointRefusal::Activation(err) => {
            let msg = format!("{err:?}");
            if msg.contains("PredecessorMismatch") || msg.contains("HeadMoved") {
                AutoCheckpointRefusalClass::TransientHeadContention
            } else {
                AutoCheckpointRefusalClass::AuthorityOrSelectionFault
            }
        }
        OutcomeCheckpointRefusal::JointBudget(_) => AutoCheckpointRefusalClass::JointBudgetPressure,
        OutcomeCheckpointRefusal::CapsuleUnavailable
        | OutcomeCheckpointRefusal::CapsuleChain
        | OutcomeCheckpointRefusal::Checkpoint(_)
        | OutcomeCheckpointRefusal::CapsuleVerification(_)
        | OutcomeCheckpointRefusal::Fabric(_)
        | OutcomeCheckpointRefusal::Capsule(_) => {
            AutoCheckpointRefusalClass::CorruptNewestCheckpoint
        }
        OutcomeCheckpointRefusal::LimitExceeded(_) | OutcomeCheckpointRefusal::InvalidLimits => {
            AutoCheckpointRefusalClass::LimitExceeded
        }
        OutcomeCheckpointRefusal::Authority(_)
        | OutcomeCheckpointRefusal::Outcomes(_)
        | OutcomeCheckpointRefusal::Selection(_)
        | OutcomeCheckpointRefusal::CapsuleIdentity(_)
        | OutcomeCheckpointRefusal::ObjectGraph(_)
        | OutcomeCheckpointRefusal::GitObject { .. }
        | OutcomeCheckpointRefusal::GitBlobStream { .. }
        | OutcomeCheckpointRefusal::GitObjectKindChanged(_)
        | OutcomeCheckpointRefusal::Resource(_)
        | OutcomeCheckpointRefusal::Containment
        | OutcomeCheckpointRefusal::PublishedReceiptInvalid(_) => {
            AutoCheckpointRefusalClass::AuthorityOrSelectionFault
        }
    }
}

/// Point-in-time read-only health snapshot of automatic outcome checkpointing
/// surfaced in `DoctorReport` and `fg doctor --json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeCheckpointHealthSnapshot {
    /// Current authority head generation.
    pub head_generation: u64,
    /// Latest terminal decision sequence observed at canonical authority head (`0` at genesis).
    pub latest_decision_sequence: u64,
    /// Latest terminal decision sequence covered by the newest verified checkpoint (`0` if none).
    pub last_checkpoint_sequence: u64,
    /// Authority head generation of the newest checkpoint capsule, if any.
    pub last_checkpoint_generation: Option<u64>,
    /// Uncheckpointed decision depth `latest_decision_sequence - last_checkpoint_sequence`.
    pub uncheckpointed_depth: u64,
    /// Remaining decision headroom before `MAX_REPLAY_BATCHES = 65_536`.
    pub remaining_headroom_before_65536: u64,
    /// True if `head.last_checkpoint_id` names missing or corrupt checkpoint evidence.
    pub newest_checkpoint_corrupt_or_missing: bool,
    /// Elapsed whole seconds since uncheckpointed debt was first observed (`0` if clean).
    pub debt_age_secs: u64,
    /// Authority head generation currently cached in refusal backoff, if any.
    pub backoff_head_generation: Option<u64>,
    /// Closed refusal class currently cached in backoff, if any.
    pub backoff_refusal_class: Option<AutoCheckpointRefusalClass>,
    /// Attempts executed on `backoff_head_generation` (`<= 1` for deterministic refusals).
    pub backoff_attempts_on_head: u64,
    /// Next retry delay in milliseconds (`0` when paused on unchanged head or healthy).
    pub backoff_next_retry_ms: u64,
    /// Total automatic outcome checkpoints published by the background scheduler.
    pub auto_checkpoints_published: u64,
    /// Last authority head generation published by the automatic scheduler.
    pub last_published_head_generation: Option<u64>,
    /// Total transient CAS/custody conflicts cleanly yielded to foreground writes.
    pub cas_conflicts_yielded: u64,
}

impl OutcomeCheckpointHealthSnapshot {
    /// Whether uncheckpointed depth has reached the default priority escalation watermark.
    #[must_use]
    pub const fn priority_escalated(&self) -> bool {
        self.uncheckpointed_depth >= DEFAULT_AUTO_CHECKPOINT_PRIORITY_THRESHOLD
    }
}

/// Persisted lightweight telemetry sidecar written ONLY on state transitions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PersistedTelemetry {
    debt_first_observed_unix_secs: Option<u64>,
    backoff_head_generation: Option<u64>,
    backoff_refusal_class: Option<AutoCheckpointRefusalClass>,
    backoff_attempts_on_head: u64,
    backoff_next_retry_ms: u64,
    auto_checkpoints_published: u64,
    last_published_head_generation: Option<u64>,
    cas_conflicts_yielded: u64,
}

impl PersistedTelemetry {
    fn encode(&self) -> String {
        fn opt_u64(v: Option<u64>) -> String {
            v.map_or_else(|| "none".to_owned(), |n| n.to_string())
        }
        format!(
            "{TELEMETRY_MAGIC}\n\
             debt_first_observed_unix_secs={}\n\
             backoff_head_generation={}\n\
             backoff_refusal_class={}\n\
             backoff_attempts_on_head={}\n\
             backoff_next_retry_ms={}\n\
             auto_checkpoints_published={}\n\
             last_published_head_generation={}\n\
             cas_conflicts_yielded={}\n",
            opt_u64(self.debt_first_observed_unix_secs),
            opt_u64(self.backoff_head_generation),
            self.backoff_refusal_class
                .map_or("none", AutoCheckpointRefusalClass::as_str),
            self.backoff_attempts_on_head,
            self.backoff_next_retry_ms,
            self.auto_checkpoints_published,
            opt_u64(self.last_published_head_generation),
            self.cas_conflicts_yielded,
        )
    }

    fn decode(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()?.trim() != TELEMETRY_MAGIC {
            return None;
        }
        let mut out = Self::default();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (k, v) = trimmed.split_once('=')?;
            let parse_opt_u64 = |raw: &str| -> Option<Option<u64>> {
                if raw == "none" {
                    Some(None)
                } else {
                    raw.parse::<u64>().ok().map(Some)
                }
            };
            match k {
                "debt_first_observed_unix_secs" => {
                    out.debt_first_observed_unix_secs = parse_opt_u64(v)?;
                }
                "backoff_head_generation" => {
                    out.backoff_head_generation = parse_opt_u64(v)?;
                }
                "backoff_refusal_class" => {
                    out.backoff_refusal_class = if v == "none" {
                        None
                    } else {
                        Some(AutoCheckpointRefusalClass::parse(v)?)
                    };
                }
                "backoff_attempts_on_head" => {
                    out.backoff_attempts_on_head = v.parse().ok()?;
                }
                "backoff_next_retry_ms" => {
                    out.backoff_next_retry_ms = v.parse().ok()?;
                }
                "auto_checkpoints_published" => {
                    out.auto_checkpoints_published = v.parse().ok()?;
                }
                "last_published_head_generation" => {
                    out.last_published_head_generation = parse_opt_u64(v)?;
                }
                "cas_conflicts_yielded" => {
                    out.cas_conflicts_yielded = v.parse().ok()?;
                }
                _ => return None,
            }
        }
        Some(out)
    }
}

fn telemetry_path(storage_root: &Path) -> PathBuf {
    storage_root.join("maintenance").join(TELEMETRY_FILE_NAME)
}

fn read_telemetry_file(storage_root: &Path) -> PersistedTelemetry {
    let path = telemetry_path(storage_root);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return PersistedTelemetry::default();
    };
    if !meta.file_type().is_file() || meta.len() > MAX_TELEMETRY_BYTES {
        return PersistedTelemetry::default();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|text| PersistedTelemetry::decode(&text))
        .unwrap_or_default()
}

fn write_telemetry_file_atomic(
    storage_root: &Path,
    telemetry: &PersistedTelemetry,
) -> io::Result<()> {
    let dir = storage_root.join("maintenance");
    fs::create_dir_all(&dir)?;
    let dest = dir.join(TELEMETRY_FILE_NAME);
    if let Ok(meta) = fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "auto-outcome-checkpoint telemetry path must not be a symlink",
        ));
    }
    let seq = TELEMETRY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{TELEMETRY_FILE_NAME}.{}.{seq}.pending",
        std::process::id()
    ));
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open.open(&tmp)?;
    let encoded = telemetry.encode();
    if let Err(err) = file
        .write_all(encoded.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    crate::durable_fs::rename_and_sync_dir(
        &tmp,
        &dest,
        "persist_outcome_checkpoint_telemetry",
        "outcome_checkpoint_scheduler",
    )?;
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Mutable state owned by one automatic outcome-checkpoint scheduler instance.
///
/// Tracks cached `(head_generation, refusal_class)` pause state, exponential
/// joint-budget backoff deadlines, and exact attempt/write counts for
/// deterministic verification of anti-spin-loop invariants.
#[derive(Clone, Debug, Default)]
pub struct AutoOutcomeCheckpointState {
    telemetry: PersistedTelemetry,
    last_persisted: Option<PersistedTelemetry>,
    last_persist_error: Option<String>,
    budget_backoff_until_ms: u64,
    checkpoint_attempts_total: u64,
    telemetry_writes_total: u64,
}

impl AutoOutcomeCheckpointState {
    /// Loads existing sidecar telemetry (if any) when resuming a node after restart.
    #[must_use]
    pub fn load_for_storage(storage_root: &Path) -> Self {
        let telemetry = read_telemetry_file(storage_root);
        let has_existing = telemetry_path(storage_root).is_file();
        Self {
            last_persisted: has_existing.then(|| telemetry.clone()),
            last_persist_error: None,
            telemetry,
            budget_backoff_until_ms: 0,
            checkpoint_attempts_total: 0,
            telemetry_writes_total: 0,
        }
    }

    /// Explicitly clears any cached deterministic per-head refusal or budget
    /// backoff (for example after an operator repairs missing checkpoint custody).
    pub fn clear_fault_backoff(&mut self) {
        self.telemetry.backoff_head_generation = None;
        self.telemetry.backoff_refusal_class = None;
        self.telemetry.backoff_attempts_on_head = 0;
        self.telemetry.backoff_next_retry_ms = 0;
        self.budget_backoff_until_ms = 0;
    }

    /// Total calls issued to `OneNode::checkpoint_outcomes_in` by this scheduler.
    #[must_use]
    pub const fn checkpoint_attempts_total(&self) -> u64 {
        self.checkpoint_attempts_total
    }

    /// Total atomic disk writes performed to the telemetry sidecar (proves zero fsync storms).
    #[must_use]
    pub const fn telemetry_writes_total(&self) -> u64 {
        self.telemetry_writes_total
    }

    /// Total automatic checkpoints published by this scheduler.
    #[must_use]
    pub const fn auto_checkpoints_published(&self) -> u64 {
        self.telemetry.auto_checkpoints_published
    }

    /// Total transient CAS/custody conflicts yielded to foreground writers.
    #[must_use]
    pub const fn cas_conflicts_yielded(&self) -> u64 {
        self.telemetry.cas_conflicts_yielded
    }

    /// Current cached deterministic/budget backoff generation, if any.
    #[must_use]
    pub const fn backoff_head_generation(&self) -> Option<u64> {
        self.telemetry.backoff_head_generation
    }

    /// Current cached refusal class, if any.
    #[must_use]
    pub const fn backoff_refusal_class(&self) -> Option<AutoCheckpointRefusalClass> {
        self.telemetry.backoff_refusal_class
    }

    /// Attempts executed on the currently backed-off head generation.
    #[must_use]
    pub const fn backoff_attempts_on_head(&self) -> u64 {
        self.telemetry.backoff_attempts_on_head
    }

    /// Last durability error observed when persisting scheduler telemetry, if any.
    #[must_use]
    pub fn last_persist_error(&self) -> Option<&str> {
        self.last_persist_error.as_deref()
    }

    fn persist_if_changed(&mut self, storage_root: &Path) {
        if self.last_persisted.as_ref() == Some(&self.telemetry) {
            return;
        }
        match write_telemetry_file_atomic(storage_root, &self.telemetry) {
            Ok(()) => {
                self.last_persisted = Some(self.telemetry.clone());
                self.last_persist_error = None;
                self.telemetry_writes_total = self.telemetry_writes_total.saturating_add(1);
            }
            Err(err) => {
                self.last_persist_error = Some(err.to_string());
            }
        }
    }
}

/// Terminal observation from one deterministic scheduler tick.
#[derive(Clone, Debug)]
pub enum AutoCheckpointTickOutcome {
    /// Disabled by configuration.
    Disabled,
    /// Uncheckpointed depth is strictly below `soft_threshold_decisions`.
    BelowThreshold {
        head_generation: u64,
        uncheckpointed_depth: u64,
        threshold: u64,
    },
    /// Cached deterministic refusal matched the unchanged `head_generation`;
    /// ZERO checkpoint attempts and ZERO fsyncs were performed.
    PausedOnUnchangedHead {
        head_generation: u64,
        refusal_class: AutoCheckpointRefusalClass,
        attempts_on_head: u64,
    },
    /// Waiting for an exponential joint-budget backoff deadline to elapse.
    WaitingBudgetBackoff {
        head_generation: u64,
        remaining_ms: u64,
    },
    /// Published a new `DecisionHistoryWithAdmissionClosureV1` checkpoint root-last.
    Published(OutcomeCheckpointReceipt),
    /// Head was already checkpointed at its current decision sequence (`published = false`).
    AlreadyCurrent(OutcomeCheckpointReceipt),
    /// Foreground push won head CAS or held publication custody; yielded cleanly.
    YieldedToForegroundContention { head_generation: u64 },
    /// Joint foreground/maintenance budget refused to preserve foreground floor; backed off.
    BackedOffJointBudget {
        head_generation: u64,
        backoff_ms: u64,
        attempts_on_head: u64,
    },
    /// Deterministic refusal observed for the first time on `head_generation`;
    /// cached so subsequent ticks on this head pause with zero spin.
    PausedDeterministicRefusal {
        head_generation: u64,
        refusal_class: AutoCheckpointRefusalClass,
    },
    /// Cooperative cancellation or stop requested.
    Stopped,
}

#[derive(Clone, Copy, Debug)]
struct AuthorityCheckpointPosition {
    head_generation: u64,
    latest_decision_sequence: u64,
    last_checkpoint_sequence: u64,
    last_checkpoint_generation: Option<u64>,
    newest_checkpoint_corrupt_or_missing: bool,
}

impl AuthorityCheckpointPosition {
    const fn uncheckpointed_depth(self) -> u64 {
        self.latest_decision_sequence
            .saturating_sub(self.last_checkpoint_sequence)
    }

    const fn remaining_headroom(self) -> u64 {
        MAX_REPLAY_BATCHES_LIMIT.saturating_sub(self.uncheckpointed_depth())
    }
}

fn compute_exponential_backoff_ms(initial_ms: u64, max_ms: u64, attempt: u64) -> u64 {
    let shift = u32::try_from(attempt.saturating_sub(1).min(20)).unwrap_or(20);
    initial_ms
        .saturating_mul(1_u64.checked_shl(shift).unwrap_or(u64::MAX))
        .min(max_ms)
}

impl OneNode {
    /// Lightweight, strictly read-only inspection of the canonical authority head
    /// and newest checkpoint capsule position. When `verify_retained_leaves` is
    /// `true` (used by `fg doctor`), also verifies that the newest checkpoint's
    /// retained leaf archive is present and intact without silently rolling back.
    async fn inspect_authority_checkpoint_position_in(
        &self,
        request: &NodeRequestContext,
        verify_retained_leaves: bool,
    ) -> Result<AuthorityCheckpointPosition, NodeRefusal> {
        let authenticated = self.authenticate_authority_head_in(request).await?;
        let head_body = authenticated
            .body()
            .map_err(fgit_authority::OutcomeFailure::from)?;
        let head_generation = authenticated.receipt().generation().get();
        let latest_decision_sequence = head_body
            .latest_decision_sequence
            .map_or(0, |seq| seq.get());

        let mut last_checkpoint_sequence = 0_u64;
        let mut last_checkpoint_generation = None;
        let mut newest_checkpoint_corrupt_or_missing = false;

        let mut cursor = head_body.last_checkpoint_id;
        let mut seen = BTreeSet::new();
        let mut previous_generation = authenticated.receipt().generation();
        while let Some(capsule_id) = cursor {
            if seen.len() >= MAX_CHECKPOINT_PREDECESSORS || !seen.insert(capsule_id) {
                newest_checkpoint_corrupt_or_missing = true;
                break;
            }
            let Ok(key) = body_key_for_id(capsule_id.as_internal_object_id()) else {
                newest_checkpoint_corrupt_or_missing = true;
                break;
            };
            let read = match AsyncAuthorityStore::read_immutable(
                &self.authority,
                request.authority(),
                &key,
            )
            .await
            {
                Ok(read) => read,
                Err(_) => {
                    newest_checkpoint_corrupt_or_missing = true;
                    break;
                }
            };
            let ImmutableRead::Present(bytes) = read else {
                newest_checkpoint_corrupt_or_missing = true;
                break;
            };
            let Ok(capsule) = decode_body::<RepositoryCapsuleBody>(&bytes, DecodeLimits::DEFAULT)
            else {
                newest_checkpoint_corrupt_or_missing = true;
                break;
            };
            let id_matches = capsule_identity(&CryptoBodyIdentity, &capsule)
                .ok()
                .is_some_and(|computed| computed == capsule_id);
            if !id_matches
                || capsule.repository_id != self.repository_id
                || capsule.head_generation >= previous_generation
            {
                newest_checkpoint_corrupt_or_missing = true;
                break;
            }
            if let Some(root) = capsule.outcome_index_checkpoint_root {
                if verify_retained_leaves {
                    let guarded = crate::outcome_collection::RequestFabric::new(
                        &self.outcome_checkpoint_fabric,
                        request.authority(),
                    );
                    match load_verified_outcome_index_checkpoint_async(
                        &self.authority,
                        request.authority(),
                        &CryptoBodyIdentity,
                        &guarded,
                        root,
                    )
                    .await
                    {
                        Ok((body, _leaves)) if body.repository_id == self.repository_id => {
                            last_checkpoint_sequence =
                                body.latest_decision_sequence.map_or(0, |s| s.get());
                            last_checkpoint_generation = Some(capsule.head_generation.get());
                        }
                        Ok(_) | Err(_) => {
                            newest_checkpoint_corrupt_or_missing = true;
                        }
                    }
                } else {
                    last_checkpoint_sequence =
                        capsule.latest_decision_sequence.map_or(0, |s| s.get());
                    last_checkpoint_generation = Some(capsule.head_generation.get());
                }
                break;
            }
            previous_generation = capsule.head_generation;
            cursor = capsule.predecessor_capsule_id;
        }

        Ok(AuthorityCheckpointPosition {
            head_generation,
            latest_decision_sequence,
            last_checkpoint_sequence,
            last_checkpoint_generation,
            newest_checkpoint_corrupt_or_missing,
        })
    }

    /// Read-only inspection of outcome-checkpoint depth, headroom before `65_536`,
    /// newest-checkpoint integrity, debt age, and per-head backoff telemetry for
    /// `OneNode::doctor_in` and `fg doctor --json`.
    pub async fn inspect_outcome_checkpoint_health_in(
        &self,
        request: &NodeRequestContext,
    ) -> OutcomeCheckpointHealthSnapshot {
        let telemetry = read_telemetry_file(&self.storage_root);
        let now_secs = now_unix_secs();
        match Box::pin(self.inspect_authority_checkpoint_position_in(request, true)).await {
            Ok(pos) => {
                let uncheckpointed_depth = pos.uncheckpointed_depth();
                let debt_age_secs = if uncheckpointed_depth > 0 {
                    telemetry
                        .debt_first_observed_unix_secs
                        .map_or(0, |first| now_secs.saturating_sub(first))
                } else {
                    0
                };
                OutcomeCheckpointHealthSnapshot {
                    head_generation: pos.head_generation,
                    latest_decision_sequence: pos.latest_decision_sequence,
                    last_checkpoint_sequence: pos.last_checkpoint_sequence,
                    last_checkpoint_generation: pos.last_checkpoint_generation,
                    uncheckpointed_depth,
                    remaining_headroom_before_65536: pos.remaining_headroom(),
                    newest_checkpoint_corrupt_or_missing: pos.newest_checkpoint_corrupt_or_missing,
                    debt_age_secs,
                    backoff_head_generation: telemetry.backoff_head_generation,
                    backoff_refusal_class: telemetry.backoff_refusal_class,
                    backoff_attempts_on_head: telemetry.backoff_attempts_on_head,
                    backoff_next_retry_ms: telemetry.backoff_next_retry_ms,
                    auto_checkpoints_published: telemetry.auto_checkpoints_published,
                    last_published_head_generation: telemetry.last_published_head_generation,
                    cas_conflicts_yielded: telemetry.cas_conflicts_yielded,
                }
            }
            Err(_) => OutcomeCheckpointHealthSnapshot {
                head_generation: 0,
                latest_decision_sequence: 0,
                last_checkpoint_sequence: 0,
                last_checkpoint_generation: None,
                uncheckpointed_depth: 0,
                remaining_headroom_before_65536: MAX_REPLAY_BATCHES_LIMIT,
                newest_checkpoint_corrupt_or_missing: true,
                debt_age_secs: 0,
                backoff_head_generation: telemetry.backoff_head_generation,
                backoff_refusal_class: telemetry.backoff_refusal_class,
                backoff_attempts_on_head: telemetry.backoff_attempts_on_head,
                backoff_next_retry_ms: telemetry.backoff_next_retry_ms,
                auto_checkpoints_published: telemetry.auto_checkpoints_published,
                last_published_head_generation: telemetry.last_published_head_generation,
                cas_conflicts_yielded: telemetry.cas_conflicts_yielded,
            },
        }
    }

    /// Executes one bounded, cancellation-aware tick of the automatic outcome-checkpoint
    /// state machine.
    ///
    /// Guarantees:
    /// - Zero checkpoint writes when `uncheckpointed_depth < soft_threshold_decisions`.
    /// - At most ONE checkpoint attempt per unchanged `head_generation` under any
    ///   deterministic refusal (zero CPU spin, zero repeated fsyncs).
    /// - Automatic resume as soon as `head_generation` advances or backoff is cleared.
    /// - Never rolls back a missing/corrupt newest checkpoint.
    pub async fn auto_outcome_checkpoint_step_in(
        &self,
        request: &NodeRequestContext,
        state: &mut AutoOutcomeCheckpointState,
        config: AutoOutcomeCheckpointConfig,
    ) -> Result<AutoCheckpointTickOutcome, NodeRefusal> {
        Box::pin(async move {
            if !config.enabled {
                return Ok(AutoCheckpointTickOutcome::Disabled);
            }
            if !request.is_live() {
                return Ok(AutoCheckpointTickOutcome::Stopped);
            }
            if config.validate().is_err() {
                let pos = self
                    .inspect_authority_checkpoint_position_in(request, false)
                    .await?;
                if state.telemetry.backoff_head_generation == Some(pos.head_generation)
                    && state.telemetry.backoff_refusal_class
                        == Some(AutoCheckpointRefusalClass::LimitExceeded)
                {
                    return Ok(AutoCheckpointTickOutcome::PausedOnUnchangedHead {
                        head_generation: pos.head_generation,
                        refusal_class: AutoCheckpointRefusalClass::LimitExceeded,
                        attempts_on_head: state.telemetry.backoff_attempts_on_head,
                    });
                }
                state.telemetry.backoff_head_generation = Some(pos.head_generation);
                state.telemetry.backoff_refusal_class =
                    Some(AutoCheckpointRefusalClass::LimitExceeded);
                state.telemetry.backoff_attempts_on_head = 1;
                state.telemetry.backoff_next_retry_ms = 0;
                state.persist_if_changed(&self.storage_root);
                return Ok(AutoCheckpointTickOutcome::PausedDeterministicRefusal {
                    head_generation: pos.head_generation,
                    refusal_class: AutoCheckpointRefusalClass::LimitExceeded,
                });
            }

            let pos = self
                .inspect_authority_checkpoint_position_in(request, false)
                .await?;
            let uncheckpointed_depth = pos.uncheckpointed_depth();
            let now_secs = now_unix_secs();

            // Track debt age cleanly without fsyncing on idle zero-debt polls.
            if uncheckpointed_depth == 0 {
                if state.telemetry.debt_first_observed_unix_secs.is_some() {
                    state.telemetry.debt_first_observed_unix_secs = None;
                    state.persist_if_changed(&self.storage_root);
                }
            } else if state.telemetry.debt_first_observed_unix_secs.is_none() {
                state.telemetry.debt_first_observed_unix_secs = Some(now_secs);
            }

            // If authority head advanced past a previously cached refusal head,
            // clear stale backoff automatically so the new generation is evaluated.
            if let Some(prev_gen) = state.telemetry.backoff_head_generation
                && pos.head_generation != prev_gen
            {
                state.clear_fault_backoff();
            }

            // If the newest checkpoint capsule itself failed header/chain verification,
            // treat this deterministically without rolling back, even if uncheckpointed
            // depth appears small.
            if !pos.newest_checkpoint_corrupt_or_missing
                && uncheckpointed_depth < config.soft_threshold_decisions
            {
                return Ok(AutoCheckpointTickOutcome::BelowThreshold {
                    head_generation: pos.head_generation,
                    uncheckpointed_depth,
                    threshold: config.soft_threshold_decisions,
                });
            }

            // Anti-spin gate 1: deterministic per-head refusal pause (<= 1 attempt per head!).
            if state.telemetry.backoff_head_generation == Some(pos.head_generation)
                && let Some(refusal_class) = state.telemetry.backoff_refusal_class
                && refusal_class.is_deterministic_per_head()
            {
                return Ok(AutoCheckpointTickOutcome::PausedOnUnchangedHead {
                    head_generation: pos.head_generation,
                    refusal_class,
                    attempts_on_head: state.telemetry.backoff_attempts_on_head,
                });
            }

            // Anti-spin gate 2: exponential backoff window for joint-budget pressure.
            let now_ms = now_unix_ms();
            if state.budget_backoff_until_ms > now_ms {
                return Ok(AutoCheckpointTickOutcome::WaitingBudgetBackoff {
                    head_generation: pos.head_generation,
                    remaining_ms: state.budget_backoff_until_ms.saturating_sub(now_ms),
                });
            }

            if !request.is_live() {
                return Ok(AutoCheckpointTickOutcome::Stopped);
            }

            // Run the canonical DecisionHistoryWithAdmissionClosureV1 checkpoint path,
            // which acquires ServiceClass::Checkpoint from the shared joint-budget ledger,
            // verifies every retained leaf, and activates root-last via exact-predecessor CAS.
            state.checkpoint_attempts_total = state.checkpoint_attempts_total.saturating_add(1);
            match self.checkpoint_outcomes_in(request, config.limits).await {
                Ok(receipt) => {
                    state.clear_fault_backoff();
                    state.telemetry.debt_first_observed_unix_secs = None;
                    if receipt.published {
                        state.telemetry.auto_checkpoints_published =
                            state.telemetry.auto_checkpoints_published.saturating_add(1);
                        state.telemetry.last_published_head_generation =
                            Some(receipt.generation.get());
                        state.persist_if_changed(&self.storage_root);
                        Ok(AutoCheckpointTickOutcome::Published(receipt))
                    } else {
                        state.persist_if_changed(&self.storage_root);
                        Ok(AutoCheckpointTickOutcome::AlreadyCurrent(receipt))
                    }
                }
                Err(refusal) => {
                    let class = classify_checkpoint_refusal(&refusal);
                    match class {
                        AutoCheckpointRefusalClass::Cancelled => {
                            Ok(AutoCheckpointTickOutcome::Stopped)
                        }
                        AutoCheckpointRefusalClass::TransientHeadContention => {
                            state.telemetry.cas_conflicts_yielded =
                                state.telemetry.cas_conflicts_yielded.saturating_add(1);
                            state.persist_if_changed(&self.storage_root);
                            Ok(AutoCheckpointTickOutcome::YieldedToForegroundContention {
                                head_generation: pos.head_generation,
                            })
                        }
                        AutoCheckpointRefusalClass::JointBudgetPressure => {
                            let same_head = state.telemetry.backoff_head_generation
                                == Some(pos.head_generation)
                                && state.telemetry.backoff_refusal_class == Some(class);
                            let attempts = if same_head {
                                state.telemetry.backoff_attempts_on_head.saturating_add(1)
                            } else {
                                1
                            };
                            let mut backoff_ms = compute_exponential_backoff_ms(
                                config.initial_backoff_ms,
                                config.max_backoff_ms,
                                attempts,
                            );
                            if uncheckpointed_depth >= config.priority_threshold_decisions {
                                // Priority escalation caps retry delay more tightly while
                                // still honoring conserved foreground-floor joint budgets.
                                backoff_ms =
                                    backoff_ms.min(config.initial_backoff_ms.saturating_mul(4));
                            }
                            state.telemetry.backoff_head_generation = Some(pos.head_generation);
                            state.telemetry.backoff_refusal_class = Some(class);
                            state.telemetry.backoff_attempts_on_head = attempts;
                            state.telemetry.backoff_next_retry_ms = backoff_ms;
                            state.budget_backoff_until_ms =
                                now_unix_ms().saturating_add(backoff_ms);
                            state.persist_if_changed(&self.storage_root);
                            Ok(AutoCheckpointTickOutcome::BackedOffJointBudget {
                                head_generation: pos.head_generation,
                                backoff_ms,
                                attempts_on_head: attempts,
                            })
                        }
                        deterministic => {
                            state.telemetry.backoff_head_generation = Some(pos.head_generation);
                            state.telemetry.backoff_refusal_class = Some(deterministic);
                            state.telemetry.backoff_attempts_on_head = 1;
                            state.telemetry.backoff_next_retry_ms = 0;
                            state.budget_backoff_until_ms = 0;
                            state.persist_if_changed(&self.storage_root);
                            Ok(AutoCheckpointTickOutcome::PausedDeterministicRefusal {
                                head_generation: pos.head_generation,
                                refusal_class: deterministic,
                            })
                        }
                    }
                }
            }
        })
        .await
    }
}

/// Terminal summary receipt returned when [`AutoOutcomeCheckpointService::finish`]
/// completes clean drain and quiescence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoOutcomeCheckpointReceipt {
    pub ticks_executed: u64,
    pub checkpoint_attempts_total: u64,
    pub auto_checkpoints_published: u64,
    pub cas_conflicts_yielded: u64,
    pub telemetry_writes_total: u64,
    pub last_backoff_head_generation: Option<u64>,
    pub last_backoff_refusal_class: Option<AutoCheckpointRefusalClass>,
    pub last_backoff_attempts_on_head: u64,
}

#[derive(Default)]
struct WakeState {
    stop_requested: bool,
    clear_fault_requested: bool,
    active_request: Option<Arc<NodeRequestContext>>,
}

/// Asupersync region-owned background automatic outcome-checkpoint worker.
///
/// Runs inside `node.runtime().submit_blocking(...)` against an incarnation-pinned
/// child handle sharing the repository's `FrankenSQLite` authority store and
/// conserved cross-process `joint-budget.v1` ledger. Calling [`Self::finish`]
/// executes `request -> drain -> finalize` cancellation and joins to quiescence
/// before parent `OneNode::shutdown()`.
#[must_use = "call finish() to stop, drain, and join the automatic outcome-checkpoint worker"]
pub struct AutoOutcomeCheckpointService {
    stop_flag: Arc<AtomicBool>,
    wake: Arc<(Mutex<WakeState>, Condvar)>,
    join: Option<Box<dyn FnOnce()>>,
    outcome: Receiver<Result<AutoOutcomeCheckpointReceipt, String>>,
}

impl AutoOutcomeCheckpointService {
    /// Starts the background automatic outcome-checkpoint scheduler inside
    /// `node`'s owned Asupersync runtime blocking pool.
    pub fn start(node: &OneNode, config: AutoOutcomeCheckpointConfig) -> io::Result<Self> {
        config.validate().map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid auto outcome checkpoint configuration: {err}"),
            )
        })?;
        if node.cell_state() != crate::CellState::Serving {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bring the node into service before starting auto outcome checkpointing",
            ));
        }
        // Build a lightweight incarnation-pinned child NodeConfig sharing the
        // exact same authority store and cross-process joint-budget ledger.
        let child_config: NodeConfig = node
            .service_config
            .clone()
            .with_expected_repository_incarnation(node.repository_incarnation_id())
            .with_worker_threads(1);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(WakeState::default()), Condvar::new()));
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let (outcome_tx, outcome_rx) =
            mpsc::sync_channel::<Result<AutoOutcomeCheckpointReceipt, String>>(1);

        let worker_stop = Arc::clone(&stop_flag);
        let worker_wake = Arc::clone(&wake);

        let task = node
            .runtime()
            .submit_blocking(move || {
                let result =
                    run_worker_loop(child_config, config, worker_stop, worker_wake, ready_tx);
                let _ = outcome_tx.send(result);
            })
            .map_err(|err| {
                io::Error::other(format!("schedule auto outcome checkpoint worker: {err}"))
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                stop_flag,
                wake,
                join: Some(Box::new(move || {
                    task.wait();
                })),
                outcome: outcome_rx,
            }),
            Ok(Err(detail)) => {
                task.wait();
                Err(io::Error::other(format!(
                    "start auto outcome checkpoint worker: {detail}"
                )))
            }
            Err(_) => {
                task.wait();
                Err(io::Error::other(
                    "auto outcome checkpoint worker exited before readiness",
                ))
            }
        }
    }

    /// Explicitly clears any cached deterministic per-head fault backoff and
    /// wakes the worker immediately.
    pub fn clear_fault_and_nudge(&self) {
        let (lock, cv) = &*self.wake;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear_fault_requested = true;
        cv.notify_all();
    }

    /// Requests cooperative cancellation (`request -> drain -> finalize`) of any
    /// in-flight checkpoint attempt and wakes the worker immediately.
    pub fn request_stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        let (lock, cv) = &*self.wake;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.stop_requested = true;
        if let Some(active) = guard.active_request.as_ref() {
            active.cancel();
        }
        cv.notify_all();
    }

    /// Stops, drains to quiescence, joins the Asupersync blocking task, and returns
    /// the observed [`AutoOutcomeCheckpointReceipt`].
    pub fn finish(mut self) -> io::Result<AutoOutcomeCheckpointReceipt> {
        self.request_stop();
        if let Some(join) = self.join.take() {
            join();
        }
        self.outcome
            .recv()
            .map_err(|_| {
                io::Error::other("auto outcome checkpoint worker stopped without a receipt")
            })?
            .map_err(|err| io::Error::other(format!("auto outcome checkpoint drain: {err}")))
    }
}

impl Drop for AutoOutcomeCheckpointService {
    fn drop(&mut self) {
        self.request_stop();
        if let Some(join) = self.join.take() {
            join();
        }
    }
}

fn run_worker_loop(
    child_config: NodeConfig,
    config: AutoOutcomeCheckpointConfig,
    stop_flag: Arc<AtomicBool>,
    wake: Arc<(Mutex<WakeState>, Condvar)>,
    ready_tx: mpsc::SyncSender<Result<(), String>>,
) -> Result<AutoOutcomeCheckpointReceipt, String> {
    let mut node = match OneNode::open_existing(child_config) {
        Ok(node) => node,
        Err(err) => {
            let msg = format!("open child node: {err}");
            let _ = ready_tx.send(Err(msg.clone()));
            return Err(msg);
        }
    };
    let head = match node.runtime().block_on(node.authenticate_authority_head()) {
        Ok(head) => head,
        Err(err) => {
            let msg = format!("authenticate child authority head: {err}");
            let _ = node.shutdown();
            let _ = ready_tx.send(Err(msg.clone()));
            return Err(msg);
        }
    };
    if let Err(err) = node.bring_into_service(head.receipt().generation()) {
        let msg = format!("bring child node into service: {err}");
        let _ = node.shutdown();
        let _ = ready_tx.send(Err(msg.clone()));
        return Err(msg);
    }

    let _ = ready_tx.send(Ok(()));

    let mut state = AutoOutcomeCheckpointState::load_for_storage(&node.storage_root);
    let mut ticks_executed = 0_u64;
    let poll_duration = Duration::from_millis(config.poll_interval_ms);

    while !stop_flag.load(Ordering::Acquire) {
        {
            let (lock, _) = &*wake;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.stop_requested {
                break;
            }
            if guard.clear_fault_requested {
                guard.clear_fault_requested = false;
                state.clear_fault_backoff();
            }
        }

        let request = Arc::new(node.request_context());
        {
            let (lock, _) = &*wake;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.stop_requested {
                request.cancel();
                break;
            }
            guard.active_request = Some(Arc::clone(&request));
        }

        let tick_result = node
            .runtime()
            .block_on(node.auto_outcome_checkpoint_step_in(&request, &mut state, config));

        {
            let (lock, _) = &*wake;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.active_request = None;
        }

        ticks_executed = ticks_executed.saturating_add(1);
        let sleep_for = match tick_result {
            Ok(AutoCheckpointTickOutcome::Stopped) => break,
            Ok(AutoCheckpointTickOutcome::WaitingBudgetBackoff { remaining_ms, .. }) => {
                Duration::from_millis(remaining_ms.min(config.poll_interval_ms).max(10))
            }
            Ok(AutoCheckpointTickOutcome::BackedOffJointBudget { backoff_ms, .. }) => {
                Duration::from_millis(backoff_ms.min(config.poll_interval_ms).max(10))
            }
            Ok(_) | Err(_) => poll_duration,
        };

        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let (lock, cv) = &*wake;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.stop_requested {
            break;
        }
        if guard.clear_fault_requested {
            continue;
        }
        let _ = cv.wait_timeout(guard, sleep_for);
    }

    let receipt = AutoOutcomeCheckpointReceipt {
        ticks_executed,
        checkpoint_attempts_total: state.checkpoint_attempts_total(),
        auto_checkpoints_published: state.auto_checkpoints_published(),
        cas_conflicts_yielded: state.cas_conflicts_yielded(),
        telemetry_writes_total: state.telemetry_writes_total(),
        last_backoff_head_generation: state.backoff_head_generation(),
        last_backoff_refusal_class: state.backoff_refusal_class(),
        last_backoff_attempts_on_head: state.backoff_attempts_on_head(),
    };

    node.shutdown()
        .map_err(|err| format!("shutdown auto outcome checkpoint child node: {err}"))?;
    Ok(receipt)
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    #[test]
    fn outcome_checkpoint_telemetry_refuses_dir_sync_failure_and_succeeds_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-ckpt-sched-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let mut state = AutoOutcomeCheckpointState::load_for_storage(&root);
        state.telemetry.auto_checkpoints_published = 1;

        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            assert!(write_telemetry_file_atomic(&root, &state.telemetry).is_err());
        }
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            state.persist_if_changed(&root);
            assert!(
                state.last_persist_error().is_some(),
                "failed folder sync must record error without counting as persisted"
            );
            assert_eq!(state.telemetry_writes_total(), 0);
        }
        state.persist_if_changed(&root);
        assert!(state.last_persist_error().is_none());
        assert_eq!(state.telemetry_writes_total(), 1);
        let reloaded = AutoOutcomeCheckpointState::load_for_storage(&root);
        assert_eq!(reloaded.auto_checkpoints_published(), 1);
        let _ = fs::remove_dir_all(&root);
    }
}
