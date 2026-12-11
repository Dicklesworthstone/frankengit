//! Listener-owned background warm-up for [`super::VisibleProjectionCache`].
//!
//! After a serving listener (`fg serve-http`, `fg serve`, or `fg serve-ssh`)
//! reports readiness, [`ProjectionWarmupController`] submits a bounded one-shot
//! task to the listener's own Asupersync runtime to materialize each enabled
//! repository's current head and publish its visible-graph projection under the
//! exact same budgets, ceilings, and refusal rules as a client upload-pack
//! session (frankengit-bwhf).
//!
//! Subsequent published head changes trigger a seeded re-walk using the cached
//! per-object facts. Drain cancels any active warm-up promptly and joins it
//! before repository lanes close; a refused or cancelled warm-up publishes
//! nothing and never blocks or fails readiness.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use fgit_runtime::NodeRuntime;
use fgit_types::{HeadGeneration, RepositoryId};
use fgit_wire::WireLimits;

use super::WarmupOutcome;
use crate::node_lanes::NodeLanes;
use crate::{GitDaemonSessionDeadline, NodeConfig, NodeRequestContext, OneNode};

const EXTERNAL_HEAD_PROBE_INTERVAL: Duration = Duration::from_millis(200);
const DRAIN_CHECKPOINT_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone)]
pub(crate) struct WarmupTarget {
    pub(crate) config: NodeConfig,
    pub(crate) lanes: Option<Arc<NodeLanes>>,
    pub(crate) wire_limits: WireLimits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WarmupTrigger {
    Startup,
    HeadChange,
}

impl WarmupTrigger {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::HeadChange => "head_change",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    fn probe(path: &Path) -> Option<Self> {
        let metadata = fs::metadata(path).ok()?;
        Some(Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AuthorityFileStamp {
    db: Option<FileStamp>,
    wal: Option<FileStamp>,
}

impl AuthorityFileStamp {
    fn probe(storage_root: &Path) -> Self {
        let db_path = storage_root.join(crate::AUTHORITY_DATABASE_FILE);
        let wal_path = storage_root.join(format!("{}-wal", crate::AUTHORITY_DATABASE_FILE));
        Self {
            db: FileStamp::probe(&db_path),
            wal: FileStamp::probe(&wal_path),
        }
    }
}

struct TrackedTarget {
    target: WarmupTarget,
    last_seen_epoch: u64,
    last_fs_stamp: AuthorityFileStamp,
    last_attempted_generation: Arc<Mutex<Option<HeadGeneration>>>,
    needs_startup: bool,
}

impl TrackedTarget {
    fn new(target: WarmupTarget) -> Self {
        let last_seen_epoch = target.config.upload_visibility_cache().head_change_epoch();
        let last_fs_stamp = AuthorityFileStamp::probe(&target.config.storage_root);
        Self {
            target,
            last_seen_epoch,
            last_fs_stamp,
            last_attempted_generation: Arc::new(Mutex::new(None)),
            needs_startup: true,
        }
    }

    fn same_identity(&self, other: &WarmupTarget) -> bool {
        self.target.config.storage_root == other.config.storage_root
            && self.target.config.repository_id == other.config.repository_id
            && Arc::ptr_eq(
                self.target.config.upload_visibility_cache(),
                other.config.upload_visibility_cache(),
            )
    }
}

struct ActiveWarmup {
    finished: Arc<AtomicBool>,
    join: Option<Box<dyn FnOnce()>>,
}

struct FinishSignal {
    finished: Arc<AtomicBool>,
}

impl Drop for FinishSignal {
    fn drop(&mut self) {
        self.finished.store(true, Ordering::Release);
    }
}

struct WorkItem {
    target: WarmupTarget,
    trigger: WarmupTrigger,
    last_attempted_generation: Arc<Mutex<Option<HeadGeneration>>>,
    external_probe_only: bool,
}

/// Listener-owned controller that schedules bounded, cancellable warm-up passes
/// on the listener's own Asupersync runtime.
pub(crate) struct ProjectionWarmupController {
    targets: Vec<TrackedTarget>,
    cancel: Arc<AtomicBool>,
    active_task: Option<ActiveWarmup>,
    last_external_probe: Instant,
    startup_activated: bool,
    enabled: bool,
}

impl ProjectionWarmupController {
    pub(crate) fn new(targets: Vec<WarmupTarget>) -> Self {
        let tracked: Vec<TrackedTarget> = targets
            .into_iter()
            .filter(|target| target.config.upload_visibility_warmup())
            .map(TrackedTarget::new)
            .collect();
        let enabled = !tracked.is_empty();
        Self {
            targets: tracked,
            cancel: Arc::new(AtomicBool::new(false)),
            active_task: None,
            last_external_probe: Instant::now(),
            startup_activated: false,
            enabled,
        }
    }

    /// Launch the initial startup warm-up pass. Call strictly AFTER listener
    /// readiness has been reported; scheduling failures are logged and never
    /// fail readiness.
    pub(crate) fn activate(&mut self, runtime: &NodeRuntime) {
        if !self.enabled || self.cancel.load(Ordering::Acquire) {
            return;
        }
        self.startup_activated = true;
        self.poll(runtime);
    }

    /// Replace tracked routes after a live HTTP catalog reload, preserving
    /// generation tracking for unchanged routes and warming newly added routes.
    pub(crate) fn update_targets(&mut self, targets: Vec<WarmupTarget>, runtime: &NodeRuntime) {
        let previous = std::mem::take(&mut self.targets);
        let mut next = Vec::new();
        for target in targets {
            if !target.config.upload_visibility_warmup() {
                continue;
            }
            if let Some(existing) = previous.iter().find(|item| item.same_identity(&target)) {
                next.push(TrackedTarget {
                    target,
                    last_seen_epoch: existing.last_seen_epoch,
                    last_fs_stamp: existing.last_fs_stamp,
                    last_attempted_generation: Arc::clone(&existing.last_attempted_generation),
                    needs_startup: existing.needs_startup,
                });
            } else {
                next.push(TrackedTarget::new(target));
            }
        }
        self.targets = next;
        self.enabled = !self.targets.is_empty();
        if self.startup_activated {
            self.poll(runtime);
        }
    }

    /// Reap completed warm-up tasks and launch one bounded pass when startup,
    /// catalog reload, or a head change requires warming.
    pub(crate) fn poll(&mut self, runtime: &NodeRuntime) {
        if !self.enabled && self.active_task.is_none() {
            return;
        }
        if let Some(active) = &self.active_task {
            if active.finished.load(Ordering::Acquire) {
                if let Some(mut done) = self.active_task.take()
                    && let Some(join) = done.join.take()
                {
                    join();
                }
            } else {
                return;
            }
        }
        if !self.enabled || !self.startup_activated || self.cancel.load(Ordering::Acquire) {
            return;
        }

        let probe_fs = self.last_external_probe.elapsed() >= EXTERNAL_HEAD_PROBE_INTERVAL;
        if probe_fs {
            self.last_external_probe = Instant::now();
        }

        let mut work = Vec::new();
        for tracked in &mut self.targets {
            let current_epoch = tracked
                .target
                .config
                .upload_visibility_cache()
                .head_change_epoch();
            let epoch_changed = current_epoch != tracked.last_seen_epoch;
            let fs_changed = if probe_fs && !tracked.needs_startup && !epoch_changed {
                let current_stamp = AuthorityFileStamp::probe(&tracked.target.config.storage_root);
                if current_stamp != tracked.last_fs_stamp {
                    tracked.last_fs_stamp = current_stamp;
                    true
                } else {
                    false
                }
            } else {
                false
            };

            if tracked.needs_startup {
                tracked.needs_startup = false;
                tracked.last_seen_epoch = current_epoch;
                tracked.last_fs_stamp =
                    AuthorityFileStamp::probe(&tracked.target.config.storage_root);
                work.push(WorkItem {
                    target: tracked.target.clone(),
                    trigger: WarmupTrigger::Startup,
                    last_attempted_generation: Arc::clone(&tracked.last_attempted_generation),
                    external_probe_only: false,
                });
            } else if epoch_changed || fs_changed {
                tracked.last_seen_epoch = current_epoch;
                if epoch_changed {
                    tracked.last_fs_stamp =
                        AuthorityFileStamp::probe(&tracked.target.config.storage_root);
                }
                work.push(WorkItem {
                    target: tracked.target.clone(),
                    trigger: WarmupTrigger::HeadChange,
                    last_attempted_generation: Arc::clone(&tracked.last_attempted_generation),
                    external_probe_only: !epoch_changed && fs_changed,
                });
            }
        }

        if work.is_empty() {
            return;
        }

        let cancel = Arc::clone(&self.cancel);
        let finished = Arc::new(AtomicBool::new(false));
        let signal = FinishSignal {
            finished: Arc::clone(&finished),
        };
        let fallback_items: Vec<(RepositoryId, WarmupTrigger)> = work
            .iter()
            .map(|item| (item.target.config.repository_id, item.trigger))
            .collect();
        match runtime.submit_blocking(move || {
            let _signal = signal;
            for item in work {
                if cancel.load(Ordering::Acquire) {
                    emit_warmup_event(
                        item.target.config.repository_id,
                        item.trigger,
                        "cancelled",
                        None,
                        None,
                        0,
                        Some("listener_draining"),
                    );
                    break;
                }
                run_warmup_item(&item, &cancel);
            }
        }) {
            Ok(task) => {
                self.active_task = Some(ActiveWarmup {
                    finished,
                    join: Some(Box::new(move || {
                        task.wait();
                    })),
                });
            }
            Err(error) => {
                let cause = error.to_string();
                for (repository_id, trigger) in fallback_items {
                    emit_warmup_event(
                        repository_id,
                        trigger,
                        "refused",
                        None,
                        None,
                        0,
                        Some(&cause),
                    );
                }
            }
        }
    }

    /// Signal any active warm-up task to cancel promptly at its next checkpoint
    /// and wake single-flight waiters.
    pub(crate) fn request_stop(&self) {
        self.cancel.store(true, Ordering::Release);
        for tracked in &self.targets {
            tracked
                .target
                .config
                .upload_visibility_cache()
                .wake_waiters();
        }
    }

    /// Cancel and join any active warm-up task before repository lanes close.
    pub(crate) fn finish(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.request_stop();
        if let Some(mut active) = self.active_task.take()
            && let Some(join) = active.join.take()
        {
            join();
        }
    }
}

impl Drop for ProjectionWarmupController {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn run_warmup_item(item: &WorkItem, cancel: &AtomicBool) {
    let started = Instant::now();
    let repository_id = item.target.config.repository_id;
    let leased = match &item.target.lanes {
        Some(lanes) => match lanes.lease() {
            Some(node) => Ok((node, true)),
            None => Err("node_unavailable".to_owned()),
        },
        None => open_standalone_node(item.target.config.clone()).map(|node| (node, false)),
    };
    let (node, from_lanes) = match leased {
        Ok(pair) => pair,
        Err(cause) => {
            if !item.external_probe_only {
                let state = if cancel.load(Ordering::Acquire) {
                    "cancelled"
                } else {
                    "refused"
                };
                emit_warmup_event(
                    repository_id,
                    item.trigger,
                    state,
                    None,
                    None,
                    elapsed_ms(started),
                    Some(&cause),
                );
            }
            return;
        }
    };

    warm_with_node(&node, item, cancel, started);

    if from_lanes
        && !cancel.load(Ordering::Acquire)
        && let Some(lanes) = &item.target.lanes
    {
        let _ = lanes.restore(node);
    } else {
        let _ = node.shutdown();
    }
}

fn open_standalone_node(config: NodeConfig) -> Result<OneNode, String> {
    let mut node = OneNode::open_existing(config).map_err(|error| error.to_string())?;
    if let Err(error) = node.bring_into_service_at_current_head() {
        let _ = node.shutdown();
        return Err(error.to_string());
    }
    Ok(node)
}

fn warm_with_node(node: &OneNode, item: &WorkItem, cancel: &AtomicBool, started: Instant) {
    let repository_id = node.repository_id();
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        node.git_daemon_session_work_scaling,
    );
    let request = node.upload_request_context(&deadline);

    // Avoid re-running a walk (or re-logging an already refused head) when an
    // external filesystem mtime/WAL event occurred without advancing the head.
    let authenticated = drive_warmup_future(
        node,
        &request,
        node.authenticate_authority_head_in(&request),
        cancel,
        &deadline,
    );
    let head = match authenticated {
        Ok(head) => head,
        Err(error) => {
            if !item.external_probe_only {
                let (state, cause) = if cancel.load(Ordering::Acquire) {
                    ("cancelled", "listener_draining".to_owned())
                } else {
                    ("refused", error.to_string())
                };
                emit_warmup_event(
                    repository_id,
                    item.trigger,
                    state,
                    None,
                    None,
                    elapsed_ms(started),
                    Some(&cause),
                );
            }
            return;
        }
    };
    let current_generation = head.receipt().generation();
    {
        let last = item
            .last_attempted_generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *last == Some(current_generation) && item.trigger == WarmupTrigger::HeadChange {
            return;
        }
    }
    if cancel.load(Ordering::Acquire) {
        emit_warmup_event(
            repository_id,
            item.trigger,
            "cancelled",
            Some(current_generation),
            None,
            elapsed_ms(started),
            Some("listener_draining"),
        );
        return;
    }

    let admission_live = || !cancel.load(Ordering::Acquire) && !deadline.expired();
    let materialized = drive_warmup_future(
        node,
        &request,
        node.materialize_admission_while_in(&request, &admission_live),
        cancel,
        &deadline,
    );
    let materialized = match materialized {
        Ok(materialized) => materialized,
        Err(error) => {
            let (state, cause) = if cancel.load(Ordering::Acquire) {
                ("cancelled", "listener_draining".to_owned())
            } else {
                ("refused", error.to_string())
            };
            if state == "refused" {
                *item
                    .last_attempted_generation
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(current_generation);
            }
            emit_warmup_event(
                repository_id,
                item.trigger,
                state,
                Some(current_generation),
                None,
                elapsed_ms(started),
                Some(&cause),
            );
            return;
        }
    };
    let basis_generation = materialized.basis().generation();
    let peer_alive = || !cancel.load(Ordering::Acquire);
    match node.warm_visible_upload_pack_while(
        &request,
        &materialized,
        &item.target.wire_limits,
        &deadline,
        &peer_alive,
    ) {
        Ok(WarmupOutcome::Warmed {
            objects,
            generation,
        }) => {
            *item
                .last_attempted_generation
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(generation);
            emit_warmup_event(
                repository_id,
                item.trigger,
                "warmed",
                Some(generation),
                Some(objects),
                elapsed_ms(started),
                None,
            );
        }
        Ok(WarmupOutcome::Reused {
            objects,
            generation,
        }) => {
            *item
                .last_attempted_generation
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(generation);
            emit_warmup_event(
                repository_id,
                item.trigger,
                "reused",
                Some(generation),
                Some(objects),
                elapsed_ms(started),
                None,
            );
        }
        Err(refusal) => {
            let (state, cause) = if cancel.load(Ordering::Acquire) {
                ("cancelled", "listener_draining".to_owned())
            } else {
                *item
                    .last_attempted_generation
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(basis_generation);
                ("refused", refusal.to_string())
            };
            emit_warmup_event(
                repository_id,
                item.trigger,
                state,
                Some(basis_generation),
                None,
                elapsed_ms(started),
                Some(&cause),
            );
        }
    }
}

fn drive_warmup_future<F: std::future::Future>(
    node: &OneNode,
    request: &NodeRequestContext,
    future: F,
    cancel: &AtomicBool,
    deadline: &GitDaemonSessionDeadline,
) -> F::Output {
    node.runtime()
        .block_on(crate::request_drain::drain_with_checkpoints(
            node,
            future,
            || DRAIN_CHECKPOINT_INTERVAL,
            || {
                if cancel.load(Ordering::Acquire) || deadline.expired() {
                    request.cancel();
                }
            },
        ))
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn emit_warmup_event(
    repository_id: RepositoryId,
    trigger: WarmupTrigger,
    state: &str,
    generation: Option<HeadGeneration>,
    objects: Option<usize>,
    elapsed_ms: u64,
    cause: Option<&str>,
) {
    let mut line = format!(
        "{{\"type\":\"visible_projection_warmup\",\"schema_version\":1,\"repository_id\":\"{repository_id}\",\"trigger\":\"{}\",\"state\":\"{state}\"",
        trigger.as_str(),
    );
    if let Some(generation) = generation {
        let _ = write!(line, ",\"generation\":{}", generation.get());
    }
    if let Some(objects) = objects {
        let _ = write!(line, ",\"objects\":{objects}");
    }
    let _ = write!(line, ",\"elapsed_ms\":{elapsed_ms}");
    if let Some(cause) = cause {
        let _ = write!(line, ",\"cause\":{}", json_quote(cause));
    }
    line.push('}');
    eprintln!("{line}");
}

fn json_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
