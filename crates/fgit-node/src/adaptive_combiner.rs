//! Node-shared Mondrian CRC + Ramdas E-Process + integer CUSUM + `fgit-witness`
//! adaptive microbatch admission coordinator (`frankengit-x3lm`, `A6`).
//!
//! Inherited across all service children opened from one [`crate::NodeConfig`]
//! (mirroring [`crate::joint_budget::SharedLyapunovGovernance`]) so concurrent
//! HTTP/SSH/local receives share ONE conserved queue-depth counter, ONE
//! Mondrian conformal calibration state, and ONE `fgit-witness` saturation
//! monitor, with an explicit instant `StaticRollback` toggle.
//!
//! Persisted `<storage_root>/maintenance/adaptive-combiner.json` is strictly
//! derived observability telemetry (never authority truth).

use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use fgit_txn::adaptive_window::{
    AdaptiveCombinerController, AdaptiveCombinerMode, AdaptiveDecisionReceipt,
    AdaptiveWindowConfig, CombinerRegime, CombinerStratumKey, CommitObservation,
    OverloadShedReceipt,
};
use fgit_txn::combiner::BatchBounds;
use fgit_types::GitHashAlgorithm;

/// Operator-selectable CLI / config mode for the adaptive microbatch controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CombinerWindowMode {
    /// Active Mondrian CRC + Ramdas e-process + CUSUM + compiled loss matrix.
    Adaptive,
    /// Explicit instant rollback to static fixed microbatch bounds (`B=1, w=0`).
    Static,
}

impl CombinerWindowMode {
    /// Parses `--combiner-window-mode adaptive|static` fail-closed.
    ///
    /// # Errors
    ///
    /// Returns a concise usage error on any unrecognized token.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw.trim() {
            "adaptive" => Ok(Self::Adaptive),
            "static" => Ok(Self::Static),
            _ => Err("--combiner-window-mode must be `adaptive` or `static`"),
        }
    }

    /// Stable lowercase token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adaptive => "adaptive",
            Self::Static => "static",
        }
    }

    /// Converts into [`AdaptiveCombinerMode`] with conservative static bounds.
    #[must_use]
    pub fn into_adaptive_mode(self, byte_ceiling: u64) -> AdaptiveCombinerMode {
        match self {
            Self::Adaptive => AdaptiveCombinerMode::Adaptive,
            Self::Static => {
                let bounds = BatchBounds::try_new(1, byte_ceiling.max(1), 0)
                    .unwrap_or_else(|_| unreachable!("1 and byte_ceiling >= 1 are non-zero"));
                AdaptiveCombinerMode::StaticRollback { bounds }
            }
        }
    }
}

/// Shared node-owned adaptive combiner coordinator inherited by service children.
#[derive(Debug)]
pub struct SharedAdaptiveCombiner {
    controller: Mutex<AdaptiveCombinerController>,
    in_flight: AtomicU32,
    last_arrival: Mutex<Option<Instant>>,
    telemetry_seq: AtomicU64,
}

/// RAII queue-depth guard guaranteeing atomic decrement even on Asupersync cancellation.
#[derive(Debug)]
pub struct CombinerQueueGuard<'a> {
    owner: &'a SharedAdaptiveCombiner,
    entered_depth: u32,
}

impl CombinerQueueGuard<'_> {
    /// Observed in-flight queue depth at the instant this writer entered.
    #[must_use]
    pub const fn entered_depth(&self) -> u32 {
        self.entered_depth
    }
}

impl Drop for CombinerQueueGuard<'_> {
    fn drop(&mut self) {
        self.owner.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SharedAdaptiveCombiner {
    /// Constructs a shared coordinator from `mode` and optional validated
    /// environment overrides (`FGIT_COMBINER_WINDOW_MODE`,
    /// `FGIT_COMBINER_HARD_QUEUE_CEILING`, `FGIT_COMBINER_SLO_P99_US`).
    #[must_use]
    pub fn new(mode: CombinerWindowMode, hash_algorithm: GitHashAlgorithm) -> Self {
        let mut cfg = AdaptiveWindowConfig::default_for(hash_algorithm);
        let effective_mode = std::env::var("FGIT_COMBINER_WINDOW_MODE")
            .ok()
            .and_then(|v| CombinerWindowMode::parse(&v).ok())
            .unwrap_or(mode);
        cfg.mode = effective_mode.into_adaptive_mode(cfg.byte_ceiling);

        if let Ok(raw) = std::env::var("FGIT_COMBINER_HARD_QUEUE_CEILING") {
            if let Ok(parsed) = raw.trim().parse::<u32>() {
                if parsed >= 1 {
                    cfg.hard_queue_ceiling = parsed;
                }
            }
        }
        if let Ok(raw) = std::env::var("FGIT_COMBINER_SLO_P99_US") {
            if let Ok(parsed) = raw.trim().parse::<u64>() {
                if parsed >= 1_000 {
                    cfg.slo_p99_us = parsed;
                }
            }
        }

        let controller = AdaptiveCombinerController::new(cfg).unwrap_or_else(|_| {
            AdaptiveCombinerController::new(AdaptiveWindowConfig::default_for(hash_algorithm))
                .unwrap_or_else(|_| unreachable!("default adaptive combiner config is valid"))
        });

        Self {
            controller: Mutex::new(controller),
            in_flight: AtomicU32::new(0),
            last_arrival: Mutex::new(None),
            telemetry_seq: AtomicU64::new(0),
        }
    }

    /// Constructs a shared coordinator from an explicit validated [`AdaptiveWindowConfig`].
    #[must_use]
    pub fn from_controller(controller: AdaptiveCombinerController) -> Self {
        Self {
            controller: Mutex::new(controller),
            in_flight: AtomicU32::new(0),
            last_arrival: Mutex::new(None),
            telemetry_seq: AtomicU64::new(0),
        }
    }

    /// Evaluates `fgit-witness` overload admission BEFORE authority publication.
    ///
    /// On success, returns a RAII [`CombinerQueueGuard`] that decrements queue
    /// depth on drop (including early error or Asupersync cancellation).
    ///
    /// # Errors
    ///
    /// Returns [`OverloadShedReceipt`] when hard queue ceiling or saturation
    /// backpressure refuses excess load fail-closed.
    pub fn try_enter(&self) -> Result<CombinerQueueGuard<'_>, OverloadShedReceipt> {
        let prev = self.in_flight.fetch_add(1, Ordering::AcqRel);
        let depth = prev.saturating_add(1);
        let check = {
            let mut ctrl = self
                .controller
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ctrl.check_admission(depth)
        };
        match check {
            Ok(()) => Ok(CombinerQueueGuard {
                owner: self,
                entered_depth: depth,
            }),
            Err(receipt) => {
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
                Err(receipt)
            }
        }
    }

    /// Records one completed write admission using wall-clock interarrival timing,
    /// updates Mondrian CRC + Ramdas e-process + CUSUM + `fgit-witness`, and
    /// atomically updates derived observability telemetry at
    /// `<storage_root>/maintenance/adaptive-combiner.json`.
    pub fn record_commit(
        &self,
        storage_root: &Path,
        hash_algorithm: GitHashAlgorithm,
        payload_bytes: u64,
        batch_size: u32,
        queue_depth: u32,
        observed_commit_us: u64,
        git_sha: String,
    ) -> Option<AdaptiveDecisionReceipt> {
        let now = Instant::now();
        let interarrival_us = {
            let mut last = self
                .last_arrival
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let delta = last
                .map(|prev| {
                    u64::try_from(now.saturating_duration_since(prev).as_micros())
                        .unwrap_or(u64::MAX)
                        .max(1)
                })
                .unwrap_or_else(|| observed_commit_us.saturating_mul(2).max(20_000));
            *last = Some(now);
            delta
        };
        self.record_commit_with_interarrival(
            storage_root,
            hash_algorithm,
            payload_bytes,
            batch_size,
            queue_depth,
            observed_commit_us,
            interarrival_us,
            git_sha,
        )
    }

    /// Deterministic replay / explicit-interarrival variant of [`Self::record_commit`].
    pub fn record_commit_with_interarrival(
        &self,
        storage_root: &Path,
        hash_algorithm: GitHashAlgorithm,
        payload_bytes: u64,
        batch_size: u32,
        queue_depth: u32,
        observed_commit_us: u64,
        interarrival_us: u64,
        git_sha: String,
    ) -> Option<AdaptiveDecisionReceipt> {
        let seq = self.telemetry_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let obs = CommitObservation {
            stratum: CombinerStratumKey::classify(hash_algorithm, payload_bytes, batch_size),
            observed_commit_us: observed_commit_us.max(1),
            interarrival_us: interarrival_us.max(1),
            batch_size: batch_size.max(1),
            queue_depth: queue_depth.max(1),
            payload_bytes,
            git_sha,
            trace_id: format!("node-receive-{seq}"),
        };

        let (receipt, snapshot) = {
            let mut ctrl = self
                .controller
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = ctrl.observe_and_select(&obs).ok();
            let snap = ctrl.snapshot_json();
            (rec, snap)
        };
        persist_derived_telemetry(storage_root, seq, &snapshot);
        receipt
    }

    /// Atomically persists the current telemetry snapshot (useful after shedding).
    pub fn flush_telemetry(&self, storage_root: &Path) {
        let seq = self.telemetry_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let snap = self.snapshot_json();
        persist_derived_telemetry(storage_root, seq, &snap);
    }

    /// Instant rollback / mode toggle without restarting the node.
    pub fn set_mode(&self, mode: CombinerWindowMode) {
        let mut ctrl = self
            .controller
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let byte_ceiling = ctrl.config().byte_ceiling;
        ctrl.set_mode(mode.into_adaptive_mode(byte_ceiling));
    }

    /// Current active [`CombinerRegime`].
    #[must_use]
    pub fn regime(&self) -> CombinerRegime {
        self.controller
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .regime()
    }

    /// Current active [`BatchBounds`].
    #[must_use]
    pub fn active_batch_bounds(&self) -> BatchBounds {
        self.controller
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .select_batch_bounds()
    }

    /// Total shed admissions counted on this node.
    #[must_use]
    pub fn shed_count(&self) -> u64 {
        self.controller
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shed_count()
    }

    /// Deterministic JSON telemetry snapshot (derived observability only).
    #[must_use]
    pub fn snapshot_json(&self) -> String {
        self.controller
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot_json()
    }
}

fn persist_derived_telemetry(storage_root: &Path, seq: u64, json_body: &str) {
    let maint_dir = storage_root.join("maintenance");
    if fs::create_dir_all(&maint_dir).is_err() {
        return;
    }
    let tmp = maint_dir.join(format!(
        "adaptive-combiner.json.tmp.{}.{}",
        std::process::id(),
        seq
    ));
    let dst = maint_dir.join("adaptive-combiner.json");
    if fs::write(&tmp, format!("{json_body}\n")).is_ok() {
        let _ = fs::rename(&tmp, &dst);
        let _ = fs::remove_file(&tmp);
    }
}
