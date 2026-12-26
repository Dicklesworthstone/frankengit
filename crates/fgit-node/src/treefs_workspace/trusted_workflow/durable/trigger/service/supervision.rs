//! Keeps the workflow service running beside a server that must not depend on it.
//!
//! A repository can be cloned, fetched and pushed to while no workflow runs. A
//! run of the service still ends at the first failure that it cannot attribute
//! to one job, above all at an event whose result is unknown. This module
//! starts the next run after a growing pause. Every run checks the stored
//! events again before it starts a script, so waiting never repeats a job.
use super::{
    WorkflowWatchConfig, WorkflowWatchControl, WorkflowWatchError, WorkflowWatchReceipt, run_once,
};
use crate::NodeConfig;
use crate::index_maintenance::transient_backoff_duration;
use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

/// Restarts begin one interval apart and double up to this pause, so that the
/// service goes on soon after an operator has settled an event.
const MAX_RESTART_PAUSE: Duration = Duration::from_secs(60);

/// What a server can say about its workflow service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WorkflowServiceState {
    /// The service looks for new events. This says nothing about their results.
    Running = 0,
    /// The last run failed. Another one follows by itself.
    Interrupted = 1,
    /// The service ended on request.
    Stopped = 2,
    /// The native node of the last run did not confirm its shutdown. Only a new
    /// process can take the stored events over.
    Failed = 3,
}

/// Observations shared between the service and its server.
#[derive(Clone, Debug, Default)]
pub struct WorkflowServiceStatus(Arc<Observed>);
#[derive(Debug, Default)]
struct Observed {
    state: AtomicU8,
    interruptions: AtomicU64,
}
impl WorkflowServiceStatus {
    #[must_use]
    pub fn state(&self) -> WorkflowServiceState {
        match self.0.state.load(Ordering::Acquire) {
            0 => WorkflowServiceState::Running,
            1 => WorkflowServiceState::Interrupted,
            2 => WorkflowServiceState::Stopped,
            _ => WorkflowServiceState::Failed,
        }
    }

    /// Runs that ended with a failure since the server started.
    #[must_use]
    pub fn interruptions(&self) -> u64 {
        self.0.interruptions.load(Ordering::Relaxed)
    }

    fn set(&self, state: WorkflowServiceState) {
        self.0.state.store(state as u8, Ordering::Release);
    }
}

/// Run the service on the caller's owned blocking lane until cooperative stop.
///
/// `on_ready` is called once unless startup is refused: after the stored events
/// were checked, or after something that can pass has prevented that. Wrong
/// options, a folder that is not private, another publisher than the stored one
/// and a second service on the same scope are refused before readiness, because
/// waiting repairs none of them. After readiness no failure ends the service.
///
/// An error after readiness means that native work was not confirmed as drained.
pub fn supervise_service(
    node_config: NodeConfig,
    config: WorkflowWatchConfig,
    control: WorkflowWatchControl,
    status: WorkflowServiceStatus,
    on_ready: impl FnOnce() -> io::Result<()>,
) -> Result<WorkflowWatchReceipt, WorkflowWatchError> {
    let mut total = WorkflowWatchReceipt {
        source_policy: config.check_source_policy(),
        ..Default::default()
    };
    let mut on_ready = Some(on_ready);
    let mut announced = false;
    let mut failures = 0_u32;
    let mut reported = None;
    loop {
        let mut complete = false;
        let run = catch_unwind(AssertUnwindSafe(|| {
            run_once(
                node_config.clone(),
                config.clone(),
                control.clone(),
                || {
                    if let Some(ready) = on_ready.take() {
                        ready()?;
                        announced = true;
                    }
                    Ok(())
                },
                || {
                    complete = true;
                    // Only a complete poll shows that nothing is in the way.
                    // Taking the stored events over shows less.
                    if failures > 0 {
                        failures = 0;
                        reported = None;
                        status.set(WorkflowServiceState::Running);
                        say(format_args!("The workflow service is running again."));
                    }
                },
            )
        }));
        let error = match run {
            Ok(Ok(receipt)) => {
                total.follow(&receipt, complete);
                status.set(WorkflowServiceState::Stopped);
                return Ok(total);
            }
            Ok(Err(error)) => error,
            Err(_) => WorkflowWatchError::Shutdown {
                error: "the workflow service panicked".to_owned(),
                preceding: None,
            },
        };
        let mut blocked = matches!(error.cause(), WorkflowWatchError::Unresolved(_));
        if let Some(receipt) = error.receipt() {
            blocked |= receipt.requires_reconciliation();
            total.follow(receipt, complete);
        }
        total.or_requires_reconciliation(blocked);
        let failed = matches!(error.cause(), WorkflowWatchError::Shutdown { .. });
        if failed {
            status.set(WorkflowServiceState::Failed);
            if announced {
                say(format_args!(
                    "The workflow service ended: {error}. Git requests are still served. Restart the server to run workflows again."
                ));
            }
        }
        if failed || (!announced && (on_ready.is_none() || !error.may_pass())) {
            return Err(with_receipt(error, total));
        }
        if control.is_stopped() {
            // The node has drained and the stored events are intact, so the
            // next start goes on from them.
            status.set(WorkflowServiceState::Stopped);
            if !error.stopped_before_readiness() {
                say(format_args!(
                    "The workflow service stopped with an error: {error}. Its stored events are kept."
                ));
            }
            return Ok(total);
        }
        failures = failures.saturating_add(1);
        status.0.interruptions.fetch_add(1, Ordering::Relaxed);
        status.set(WorkflowServiceState::Interrupted);
        let text = error.to_string();
        if reported.as_ref() != Some(&text) {
            let advice = if blocked {
                " `fg workflow events list` shows the event that has no result, and `fg workflow events settle` settles it."
            } else {
                ""
            };
            say(format_args!(
                "The workflow service was interrupted: {text}. Git requests are still served. No workflow starts until this has passed, and the service tries again by itself.{advice}"
            ));
            reported = Some(text);
        }
        if let Some(ready) = on_ready.take() {
            if let Err(error) = ready() {
                return Err(with_receipt(WorkflowWatchError::Ready(error), total));
            }
            announced = true;
        }
        let wait = transient_backoff_duration(config.interval, failures - 1, MAX_RESTART_PAUSE);
        if stopped_during(wait, &control) {
            status.set(WorkflowServiceState::Stopped);
            return Ok(total);
        }
    }
}

/// The counts of the whole service, not only of its last run.
fn with_receipt(error: WorkflowWatchError, receipt: WorkflowWatchReceipt) -> WorkflowWatchError {
    match error {
        WorkflowWatchError::WithReceipt { error, .. } => {
            WorkflowWatchError::WithReceipt { error, receipt }
        }
        // Refused before anything was opened, so there is nothing to report.
        error @ WorkflowWatchError::Configuration(_) => error,
        error => WorkflowWatchError::WithReceipt {
            error: Box::new(error),
            receipt,
        },
    }
}

fn say(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{message}");
}

/// No node is open between two runs, so this pause belongs to the blocking lane.
fn stopped_during(mut remaining: Duration, control: &WorkflowWatchControl) -> bool {
    loop {
        if control.is_stopped() {
            return true;
        }
        if remaining.is_zero() {
            return false;
        }
        let step = remaining.min(super::STOP_POLL);
        std::thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
}

#[cfg(test)]
mod tests;
