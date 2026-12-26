//! Keeps one index profile maintained beside a service that must not depend on it.
//!
//! An index is derived state: a repository can be cloned, fetched and pushed to
//! without it. A run of the controller still ends at the first failure that it
//! cannot attribute to one attempt, above all when a progress file cannot be
//! written. This module starts the next run after a growing pause. Queries keep
//! their own currentness checks, so an index that falls behind never looks current.
use super::service::{
    MaintenanceConfig, MaintenanceControl, MaintenanceError, MaintenanceReceipt, run_once,
};
use super::{
    Duration, IndexKind, NodeConfig, Path, STOP_POLL_TICK, io, say, state,
    transient_backoff_duration,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Restarts begin one interval apart and double up to this pause, so that an
/// index catches up soon after its disk has space again.
const MAX_RESTART_PAUSE: Duration = Duration::from_secs(60);

/// What a service can say about one maintained profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MaintenanceState {
    /// The controller makes its passes. This does not say that the index is current.
    Running = 0,
    /// The last run failed. Another one follows by itself.
    Interrupted = 1,
    /// Maintenance ended on request: with its service, or through its stop file.
    Stopped = 2,
    /// The native node of the last run did not confirm its shutdown. Only a new
    /// process can take the progress over.
    Failed = 3,
}

/// Observations shared between a supervised profile and its service.
#[derive(Clone, Debug)]
pub struct MaintenanceStatus {
    kind: IndexKind,
    shared: Arc<Observed>,
}
#[derive(Debug, Default)]
struct Observed {
    state: AtomicU8,
    interruptions: AtomicU64,
}
impl MaintenanceStatus {
    #[must_use]
    pub fn new(kind: IndexKind) -> Self {
        Self {
            kind,
            shared: Arc::default(),
        }
    }

    #[must_use]
    pub const fn kind(&self) -> IndexKind {
        self.kind
    }

    #[must_use]
    pub fn state(&self) -> MaintenanceState {
        match self.shared.state.load(Ordering::Acquire) {
            0 => MaintenanceState::Running,
            1 => MaintenanceState::Interrupted,
            2 => MaintenanceState::Stopped,
            _ => MaintenanceState::Failed,
        }
    }

    /// Runs that ended with a failure since the service started.
    #[must_use]
    pub fn interruptions(&self) -> u64 {
        self.shared.interruptions.load(Ordering::Relaxed)
    }

    /// What a client may learn beside a refusal of this index. It names neither
    /// a path nor a cause; those go to the operator's log.
    #[must_use]
    pub fn notice(&self) -> Option<&'static str> {
        match self.state() {
            MaintenanceState::Running => None,
            MaintenanceState::Interrupted => {
                Some("maintenance of this index is interrupted; the server tries again by itself")
            }
            MaintenanceState::Stopped | MaintenanceState::Failed => {
                Some("maintenance of this index has ended; the operator must start it again")
            }
        }
    }

    fn set(&self, state: MaintenanceState) {
        self.shared.state.store(state as u8, Ordering::Release);
    }

    fn interrupted(&self) {
        self.shared.interruptions.fetch_add(1, Ordering::Relaxed);
        self.set(MaintenanceState::Interrupted);
    }
}

/// The notice of the profile that a stale or missing index refusal is about.
#[must_use]
pub fn maintenance_notice(statuses: &[MaintenanceStatus], code: &str) -> Option<&'static str> {
    let kind = match code {
        "source_index_stale" | "source_index_uninitialized" => IndexKind::Lexical,
        "symbol_index_stale" | "symbol_index_uninitialized" => IndexKind::Symbols,
        _ => return None,
    };
    let mut matching = statuses.iter().filter(|status| status.kind() == kind);
    matching.find_map(MaintenanceStatus::notice)
}

/// Run one profile on the caller's owned blocking lane until cooperative stop.
///
/// `on_ready` is called once unless startup is refused: after the first run owns
/// its progress, or after storage trouble has prevented that. A wrong option,
/// missing or foreign progress, a directory that is not private and a live
/// second owner are refused before readiness, because waiting repairs none of
/// them. After readiness no failure ends the service.
///
/// An error after readiness means that native work was not confirmed as drained.
pub fn supervise_service(
    node_config: NodeConfig,
    config: MaintenanceConfig,
    control: MaintenanceControl,
    status: MaintenanceStatus,
    on_ready: impl FnOnce() -> io::Result<()>,
) -> Result<MaintenanceReceipt, MaintenanceError> {
    let name = config.kind().name();
    let checkpoint = config.directory().join(state::CHECKPOINT);
    // `init` creates progress once and refuses progress that was there before.
    // A checkpoint that appears later comes from this service and is resumed.
    // Progress that was open before is never initialized again.
    let absent_at_start = is_absent(&checkpoint);
    let mut opened = false;
    let mut on_ready = Some(on_ready);
    let mut announced = false;
    let mut receipt = MaintenanceReceipt::default();
    let mut failures = 0_u32;
    let mut reported = None;
    loop {
        let created_since = absent_at_start && !is_absent(&checkpoint);
        let run = catch_unwind(AssertUnwindSafe(|| {
            run_once(
                node_config.clone(),
                config
                    .clone()
                    .with_initialize(config.initialize() && !opened && !created_since),
                &control,
                || {
                    opened = true;
                    if let Some(ready) = on_ready.take() {
                        ready()?;
                        announced = true;
                    }
                    Ok(())
                },
                || {
                    // A complete pass has saved its progress or had none to save,
                    // so nothing is in its way. Taking ownership shows less.
                    if failures > 0 {
                        failures = 0;
                        reported = None;
                        status.set(MaintenanceState::Running);
                        say(format_args!("Index maintenance ({name}) is running again."));
                    }
                },
                &mut receipt,
            )
        }));
        let error = match run {
            Ok(Ok(())) => return Ok(stopped(&control, &status, receipt)),
            Ok(Err(error)) => error,
            Err(_) => MaintenanceError::Shutdown {
                error: "the controller panicked".to_owned(),
                preceding: None,
            },
        };
        if matches!(error, MaintenanceError::Shutdown { .. }) {
            status.set(MaintenanceState::Failed);
            if announced {
                say(format_args!(
                    "Index maintenance ({name}) ended: {error}. The service goes on. Restart it to maintain this index again."
                ));
            }
            return Err(error);
        }
        if !announced && (on_ready.is_none() || !error.may_pass()) {
            return Err(error);
        }
        if control.is_stop_requested() {
            // The node has drained and the saved progress is intact, so the
            // next start resumes it. Nothing is left for the service to do.
            status.set(MaintenanceState::Stopped);
            say(format_args!(
                "Index maintenance ({name}) stopped with an error: {error}. Its saved progress is kept."
            ));
            return Ok(receipt);
        }
        failures = failures.saturating_add(1);
        status.interrupted();
        let text = error.to_string();
        if reported.as_ref() != Some(&text) {
            say(format_args!(
                "Index maintenance ({name}) was interrupted: {text}. The service goes on. The index stays as last published, and maintenance is tried again."
            ));
            reported = Some(text);
        }
        if let Some(ready) = on_ready.take() {
            ready().map_err(MaintenanceError::Ready)?;
            announced = true;
        }
        let wait = transient_backoff_duration(config.interval(), failures - 1, MAX_RESTART_PAUSE);
        if stopped_during(wait, config.directory(), &control) {
            return Ok(stopped(&control, &status, receipt));
        }
    }
}

fn stopped(
    control: &MaintenanceControl,
    status: &MaintenanceStatus,
    receipt: MaintenanceReceipt,
) -> MaintenanceReceipt {
    status.set(MaintenanceState::Stopped);
    if !control.is_stop_requested() {
        say(format_args!(
            "Index maintenance ({}) was stopped through its stop file. The service goes on without it.",
            status.kind().name()
        ));
    }
    receipt
}

fn is_absent(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

/// No node is open between two runs, so this pause belongs to the blocking lane.
fn stopped_during(mut remaining: Duration, directory: &Path, control: &MaintenanceControl) -> bool {
    let stop = directory.join("stop");
    loop {
        if control.is_stop_requested() || std::fs::symlink_metadata(&stop).is_ok() {
            return true;
        }
        if remaining.is_zero() {
            return false;
        }
        let step = remaining.min(STOP_POLL_TICK);
        std::thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
}

#[cfg(all(test, unix))]
#[path = "supervision_tests.rs"]
mod tests;
