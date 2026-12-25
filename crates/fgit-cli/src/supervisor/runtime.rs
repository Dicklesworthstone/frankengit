//! Asupersync-driven hosted placement supervisor runtime (`frankengit-epic-zy8q.44`).
//!
//! Owns every spawned `fg serve-http` child listener, applies Linux `prlimit64`
//! limits, writes catalogs/dispatch tables atomically, performs zero-downtime
//! live catalog reloads (`--reload-file` + `SIGHUP`) OR isolated per-listener
//! restarts, detects and restarts crashed children (`SIGKILL`), and drains +
//! reaps every child cleanly on cancellation (`--stop-file` / `SIGTERM` / `SIGINT`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use fgit_node::smart_http::server::{CatalogResidencyPolicy, HttpRepositoryServices};

use super::files::{
    ActiveListenerDispatch, ensure_private_dir, render_catalog, render_dispatch_table_json,
    write_private_file_atomic,
};
use super::limits::{
    apply_child_rlimits, is_process_alive, read_process_rss_bytes, send_sighup, send_sigkill,
    send_sigterm,
};
use super::placement::{
    ListenerPlan, MAX_SPEC_BYTES, OsResourceLimits, PlacementPlan, SupervisorSpec,
};
use super::{SupervisorLogRecord, emit_supervisor_log};
use crate::service_stop::{ReloadControl, ReloadFile, StopControl, StopFile};

/// Strategy for updating an existing listener when its repository set changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateMode {
    /// Atomically rewrite the catalog and trigger `--reload-file` + `SIGHUP` without restart.
    Reload,
    /// Drain the target listener via `--stop-file` and start a fresh replacement listener.
    Restart,
}

impl UpdateMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "reload" => Ok(Self::Reload),
            "restart" => Ok(Self::Restart),
            _ => Err(format!(
                "unknown update mode {raw:?}; expected reload or restart"
            )),
        }
    }
}

/// Configuration for `SupervisorRuntime`.
#[derive(Clone, Debug)]
pub struct SupervisorConfig {
    /// Path to the `fg` binary used to spawn `serve-http` children.
    pub fg_bin: PathBuf,
    /// Path to the active placement spec file (`frankengit-hosted-placement-v1`).
    pub spec_path: PathBuf,
    /// Private (`0700`) state directory holding per-listener catalogs, stop files, and reload files.
    pub state_dir: PathBuf,
    /// Path where the atomic JSON dispatch table (`frankengit.hosted-dispatch.v1`) is published.
    pub dispatch_file: PathBuf,
    /// Initially-absent stop file that cancels and drains the supervisor cleanly.
    pub stop_file: PathBuf,
    /// Optional initially-absent reconcile trigger file (creating or replacing it re-reads `spec_path`).
    pub reconcile_file: Option<PathBuf>,
    /// Route update mode (`reload` vs `restart`).
    pub update_mode: UpdateMode,
    /// Default OS resource limits applied to every child unless overridden by the account.
    pub default_limits: OsResourceLimits,
    /// Control-loop polling cadence.
    pub poll_interval: Duration,
    /// Maximum wait for a listener to emit `smart_http_listening`.
    pub startup_timeout: Duration,
    /// Maximum wait for a listener to emit `smart_http_drained` and exit cleanly.
    pub drain_timeout: Duration,
    /// Maximum wait for a listener to emit `catalog_reloaded` after a live reload trigger.
    pub reload_timeout: Duration,
    /// Optional per-request session timeout forwarded to `fg serve-http`.
    pub session_timeout_secs: Option<u64>,
    /// Optional bounded per-repository residency policy forwarded to every
    /// managed `fg serve-http` child (`--route-idle-timeout-secs`,
    /// `--max-resident-routes`, `--max-concurrent-opens`; `frankengit-t82l`).
    pub residency: Option<CatalogResidencyPolicy>,
}

/// Renders the exact `fg serve-http` CLI flags for an optional residency policy.
#[must_use]
pub fn residency_cli_args(policy: CatalogResidencyPolicy) -> [String; 6] {
    [
        "--route-idle-timeout-secs".to_owned(),
        policy.route_idle_timeout.as_secs().max(1).to_string(),
        "--max-resident-routes".to_owned(),
        policy.max_resident_routes.to_string(),
        "--max-concurrent-opens".to_owned(),
        policy.max_concurrent_opens.to_string(),
    ]
}

/// Parsed `smart_http_drained` summary from a cleanly drained listener child.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrainSummary {
    pub accepted: u64,
    pub completed: u64,
    pub refused: u64,
    pub drain_ms: u64,
}

/// Summary of one reconciliation pass.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReconcileReport {
    pub started: usize,
    pub reloaded: usize,
    pub restarted: usize,
    pub stopped: usize,
    pub unchanged: usize,
}

/// Summary emitted when the supervisor exits cleanly after draining all children.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SupervisorRunSummary {
    pub generation: u64,
    pub total_restarts: u64,
    pub total_reloads: u64,
    pub total_crash_recoveries: u64,
    pub listeners_reaped: usize,
    pub live_children_after_shutdown: usize,
}

struct ManagedListener {
    plan: ListenerPlan,
    child: Child,
    pid: u32,
    bind_address: SocketAddr,
    catalog_path: PathBuf,
    stop_path: PathBuf,
    reload_path: PathBuf,
    reload_seq: u64,
    generation: u64,
    stdout_rx: Receiver<String>,
    stderr_rx: Receiver<String>,
    stdout_thread: Option<thread::JoinHandle<()>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
}

impl ManagedListener {
    fn primary_account(&self) -> &str {
        self.plan.accounts.first().map_or("", String::as_str)
    }

    fn dispatch_entry(&self) -> ActiveListenerDispatch {
        ActiveListenerDispatch {
            listener_id: self.plan.listener_id.clone(),
            isolation: self.plan.isolation.as_str(),
            bind_address: self.bind_address,
            pid: self.pid,
            generation: self.generation,
            accounts: self.plan.accounts.clone(),
            routes: self.plan.routes.iter().map(|r| r.route.clone()).collect(),
            catalog_path: self.catalog_path.clone(),
        }
    }

    fn drain_pipes(&self) {
        while self.stdout_rx.try_recv().is_ok() {}
        while self.stderr_rx.try_recv().is_ok() {}
    }

    fn join_io_threads(&mut self) {
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Validate a trigger file path (`--stop-file` or `--reconcile-file`) BEFORE spawning
/// any child listener so a misconfigured or pre-existing trigger never spawns and leaks work.
fn prevalidate_trigger_path(path: &std::path::Path, label: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{label} {} has no parent directory", path.display()))?;
    if !parent.as_os_str().is_empty() {
        let meta = fs::symlink_metadata(parent).map_err(|e| {
            format!(
                "{label} parent directory {} is unreadable: {e}",
                parent.display()
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "{label} parent {} must be a real non-symlink directory",
                parent.display()
            ));
        }
    }
    if fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "{label} {} already exists before supervisor startup",
            path.display()
        ));
    }
    Ok(())
}

/// Live hosted-placement supervisor owning every spawned `fg serve-http` process.
///
/// The `Drop` implementation guarantees fail-closed child containment: if the
/// supervisor is dropped without calling `shutdown()`, every child receives a
/// stop trigger / `SIGKILL` and is reaped with `wait()`.
pub struct SupervisorRuntime {
    config: SupervisorConfig,
    current_spec: SupervisorSpec,
    current_plan: PlacementPlan,
    listeners: BTreeMap<String, ManagedListener>,
    generation: u64,
    total_restarts: u64,
    total_reloads: u64,
    total_crash_recoveries: u64,
    shut_down: bool,
}

impl SupervisorRuntime {
    /// Validate the initial placement spec, prepare private state directories,
    /// spawn all planned `fg serve-http` listeners, apply OS limits, wait for
    /// readiness, and atomically publish the dispatch table.
    pub fn start(config: SupervisorConfig) -> Result<Self, String> {
        prevalidate_trigger_path(&config.stop_file, "--stop-file")?;
        if let Some(reconcile_file) = &config.reconcile_file {
            prevalidate_trigger_path(reconcile_file, "--reconcile-file")?;
        }
        ensure_private_dir(&config.state_dir)
            .map_err(|e| format!("cannot prepare supervisor state dir: {e}"))?;
        if let Some(parent) = config.dispatch_file.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot prepare dispatch parent dir: {e}"))?;
        }
        let spec_text = read_bounded_spec_file(&config.spec_path)?;
        let spec = SupervisorSpec::parse_text(&spec_text).map_err(|e| {
            emit_supervisor_log(&SupervisorLogRecord::refused(
                "",
                "",
                0,
                0,
                "spec_parse",
                e.cause(),
            ));
            e.to_string()
        })?;
        let plan = spec.plan(config.default_limits).map_err(|e| {
            emit_supervisor_log(&SupervisorLogRecord::refused(
                "",
                "",
                0,
                0,
                "plan_build",
                e.cause(),
            ));
            e.to_string()
        })?;

        let mut runtime = Self {
            config,
            current_spec: spec,
            current_plan: plan.clone(),
            listeners: BTreeMap::new(),
            generation: 1,
            total_restarts: 0,
            total_reloads: 0,
            total_crash_recoveries: 0,
            shut_down: false,
        };

        for (listener_id, listener_plan) in &plan.listeners {
            let managed = runtime.spawn_listener(listener_plan, runtime.generation)?;
            runtime.listeners.insert(listener_id.clone(), managed);
        }
        runtime.publish_dispatch()?;
        Ok(runtime)
    }

    /// Run the Asupersync supervisor event loop until cancellation (`--stop-file`,
    /// `SIGTERM`, or `SIGINT`), checking child health and reconciling spec updates.
    pub fn run_until_stopped(mut self) -> Result<SupervisorRunSummary, String> {
        let stop_file = StopFile::arm(&self.config.stop_file)
            .map_err(|e| format!("cannot arm supervisor stop file: {e}"))?;
        let stop_control = StopControl::new(&stop_file);
        let reload_file = self
            .config
            .reconcile_file
            .as_deref()
            .map(ReloadFile::arm)
            .transpose()
            .map_err(|e| format!("cannot arm supervisor reconcile file: {e}"))?;
        let reload_control = ReloadControl::new(reload_file.as_ref());

        // Emit readiness JSON on stdout matching `fg serve-http` conventions.
        {
            let mut stdout = io::stdout().lock();
            let _ = writeln!(
                stdout,
                "{{\"type\":\"supervisor_ready\",\"schema_version\":1,\"listeners\":{},\"routes\":{},\"generation\":{},\"dispatch_file\":{}}}",
                self.listeners.len(),
                self.current_plan.route_listener.len(),
                self.generation,
                crate::publication_support::quote(&self.config.dispatch_file.display().to_string()),
            );
            let _ = stdout.flush();
        }

        let asupersync_rt = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .map_err(|e| format!("cannot initialize Asupersync runtime: {e}"))?;

        let loop_result: Result<(), String> = asupersync_rt.block_on(async {
            loop {
                if stop_control
                    .should_stop()
                    .map_err(|e| format!("supervisor stop control error: {e}"))?
                {
                    break;
                }
                self.check_and_recover_crashed_listeners()?;
                if reload_control
                    .take_reload_request()
                    .map_err(|e| format!("supervisor reconcile control error: {e}"))?
                    && let Err(err) = self.reconcile_from_disk()
                {
                    emit_supervisor_log(&SupervisorLogRecord::refused(
                        "",
                        "",
                        0,
                        self.current_plan.route_listener.len(),
                        "reconcile_refused",
                        "reconcile_failed",
                    ));
                    eprintln!("fg supervise: reconcile refused (live listeners preserved): {err}");
                }
                let now = asupersync_rt
                    .request_cx_with_budget(asupersync::Budget::new().with_poll_quota(1))
                    .now();
                asupersync::time::sleep(now, self.config.poll_interval).await;
            }
            Ok(())
        });

        let summary = self.shutdown();
        loop_result?;
        {
            let mut stdout = io::stdout().lock();
            let _ = writeln!(
                stdout,
                "{{\"type\":\"supervisor_drained\",\"schema_version\":1,\"generation\":{},\"listeners_reaped\":{},\"total_reloads\":{},\"total_restarts\":{},\"total_crash_recoveries\":{},\"live_children\":{}}}",
                summary.generation,
                summary.listeners_reaped,
                summary.total_reloads,
                summary.total_restarts,
                summary.total_crash_recoveries,
                summary.live_children_after_shutdown,
            );
            let _ = stdout.flush();
        }
        Ok(summary)
    }

    /// Inspect live listener addresses and PIDs (primarily for tests & diagnostics).
    #[must_use]
    pub fn active_listeners(&self) -> BTreeMap<String, ActiveListenerDispatch> {
        self.listeners
            .iter()
            .map(|(k, v)| (k.clone(), v.dispatch_entry()))
            .collect()
    }

    /// Detect any child that exited unexpectedly (`SIGKILL` / crash) and respawn it immediately.
    /// Also drains steady-state pipe lines so long-lived listeners never leak channel memory.
    pub fn check_and_recover_crashed_listeners(&mut self) -> Result<usize, String> {
        let mut crashed = Vec::new();
        for (id, managed) in &mut self.listeners {
            managed.drain_pipes();
            match managed.child.try_wait() {
                Ok(Some(status)) => {
                    crashed.push((
                        id.clone(),
                        status.code(),
                        managed.pid,
                        managed.bind_address.port(),
                    ));
                }
                Ok(None) => {}
                Err(err) => {
                    return Err(format!("wait check failed for listener {id}: {err}"));
                }
            }
        }
        if crashed.is_empty() {
            return Ok(0);
        }
        for (id, exit_code, old_pid, old_port) in &crashed {
            let Some(mut dead) = self.listeners.remove(id) else {
                continue;
            };
            dead.join_io_threads();
            let mut rec = SupervisorLogRecord::info(
                dead.primary_account(),
                id,
                *old_port,
                dead.plan.routes.len(),
                "listener_died",
            );
            rec.outcome = "crashed";
            rec.refusal_cause = Some(if exit_code.is_some() {
                "unexpected_exit"
            } else {
                "killed_by_signal"
            });
            emit_supervisor_log(&rec);
            let _ = old_pid;

            // Preserve the exact listener plan and bind cleanly on respawn.
            self.generation = self.generation.saturating_add(1);
            let mut respawn_plan = dead.plan.clone();
            // If the listener had an explicit port, reuse it; if ephemeral (0), let OS pick a fresh port.
            respawn_plan.requested_port = dead.plan.requested_port;
            let replacement = self.spawn_listener(&respawn_plan, self.generation)?;
            let mut up = SupervisorLogRecord::info(
                replacement.primary_account(),
                id,
                replacement.bind_address.port(),
                replacement.plan.routes.len(),
                "listener_restarted",
            );
            up.rss_bytes = read_process_rss_bytes(replacement.pid);
            emit_supervisor_log(&up);
            self.listeners.insert(id.clone(), replacement);
            self.total_crash_recoveries = self.total_crash_recoveries.saturating_add(1);
        }
        self.publish_dispatch()?;
        Ok(crashed.len())
    }

    /// Re-read `config.spec_path` and reconcile changes against running listeners.
    pub fn reconcile_from_disk(&mut self) -> Result<ReconcileReport, String> {
        let text = read_bounded_spec_file(&self.config.spec_path)?;
        let next_spec = SupervisorSpec::parse_text(&text).map_err(|e| {
            emit_supervisor_log(&SupervisorLogRecord::refused(
                "",
                "",
                0,
                0,
                "reconcile_parse",
                e.cause(),
            ));
            e.to_string()
        })?;
        self.reconcile_spec(next_spec)
    }

    /// Apply a new `SupervisorSpec`, enforcing immutable names and updating ONLY
    /// affected listeners (unchanged listeners are never restarted or reloaded).
    pub fn reconcile_spec(&mut self, next_spec: SupervisorSpec) -> Result<ReconcileReport, String> {
        self.current_spec
            .validate_transition(&next_spec)
            .map_err(|e| {
                emit_supervisor_log(&SupervisorLogRecord::refused(
                    "",
                    "",
                    0,
                    0,
                    "reconcile_transition",
                    e.cause(),
                ));
                e.to_string()
            })?;
        let next_plan = next_spec.plan(self.config.default_limits).map_err(|e| {
            emit_supervisor_log(&SupervisorLogRecord::refused(
                "",
                "",
                0,
                0,
                "reconcile_plan",
                e.cause(),
            ));
            e.to_string()
        })?;

        let mut report = ReconcileReport::default();
        self.generation = self.generation.saturating_add(1);
        let next_gen = self.generation;
        let mut mutated = false;

        let apply_result: Result<(), String> = (|| {
            // 1. Drain and remove listeners no longer in `next_plan`.
            let to_remove: Vec<String> = self
                .listeners
                .keys()
                .filter(|id| !next_plan.listeners.contains_key(*id))
                .cloned()
                .collect();
            for id in to_remove {
                if let Some(managed) = self.listeners.remove(&id) {
                    let _ = self.drain_and_reap(managed);
                    report.stopped += 1;
                    mutated = true;
                }
            }

            // 2. Update modified listeners or spawn newly added ones.
            for (id, desired) in &next_plan.listeners {
                if let Some(existing) = self.listeners.get(id) {
                    if existing.plan == *desired {
                        report.unchanged += 1;
                        continue;
                    }
                    let can_live_reload = self.config.update_mode == UpdateMode::Reload
                        && existing.plan.max_in_flight == desired.max_in_flight
                        && existing.plan.requested_port == desired.requested_port
                        && existing.plan.limits == desired.limits
                        && existing.plan.listener_services == desired.listener_services;
                    if can_live_reload {
                        let managed = self.listeners.get_mut(id).expect("checked present");
                        Self::live_reload_listener(
                            managed,
                            desired,
                            next_gen,
                            self.config.reload_timeout,
                        )?;
                        self.total_reloads = self.total_reloads.saturating_add(1);
                        report.reloaded += 1;
                        mutated = true;
                    } else if desired.requested_port == 0 {
                        // Zero-downtime blue-green cutover for ephemeral ports:
                        // spawn replacement FIRST (old listener remains serving on error),
                        // cut over dispatch, THEN drain & reap the old listener.
                        let replacement = self.spawn_listener(desired, next_gen)?;
                        let old = self
                            .listeners
                            .insert(id.clone(), replacement)
                            .expect("checked present");
                        mutated = true;
                        self.publish_dispatch()?;
                        let _ = self.drain_and_reap(old);
                        self.total_restarts = self.total_restarts.saturating_add(1);
                        report.restarted += 1;
                    } else {
                        // Pinned port must be released before rebinding; attempt rollback
                        // respawn of the previous plan if replacement startup fails.
                        let old = self.listeners.remove(id).expect("checked present");
                        let old_plan = old.plan.clone();
                        let _ = self.drain_and_reap(old);
                        mutated = true;
                        match self.spawn_listener(desired, next_gen) {
                            Ok(replacement) => {
                                self.listeners.insert(id.clone(), replacement);
                                self.total_restarts = self.total_restarts.saturating_add(1);
                                report.restarted += 1;
                            }
                            Err(err) => {
                                if let Ok(restored) =
                                    self.spawn_listener(&old_plan, next_gen.saturating_add(1))
                                {
                                    self.listeners.insert(id.clone(), restored);
                                }
                                return Err(err);
                            }
                        }
                    }
                } else {
                    let managed = self.spawn_listener(desired, next_gen)?;
                    self.listeners.insert(id.clone(), managed);
                    report.started += 1;
                    mutated = true;
                }
            }
            Ok(())
        })();

        if let Err(err) = apply_result {
            if mutated {
                // Keep dispatch.json synchronized with whichever listeners are actually live.
                let _ = self.publish_dispatch();
            }
            return Err(err);
        }

        self.current_spec = next_spec;
        self.current_plan = next_plan;
        self.publish_dispatch()?;
        Ok(report)
    }

    /// Gracefully drain and reap every managed listener child (idempotent).
    pub fn shutdown(&mut self) -> SupervisorRunSummary {
        if self.shut_down {
            return SupervisorRunSummary {
                generation: self.generation,
                total_restarts: self.total_restarts,
                total_reloads: self.total_reloads,
                total_crash_recoveries: self.total_crash_recoveries,
                listeners_reaped: 0,
                live_children_after_shutdown: 0,
            };
        }
        self.shut_down = true;
        let drained = std::mem::take(&mut self.listeners);
        let total = drained.len();

        // Trigger all stop files first so every listener drains in parallel under
        // one shared shutdown deadline and accurate per-listener `drain_ms`.
        let stop_started = Instant::now();
        let children: Vec<ManagedListener> = drained.into_values().collect();
        for child in &children {
            let _ = write_private_file_atomic(&child.stop_path, b"stop\n");
        }
        let mut pids = Vec::with_capacity(children.len());
        for managed in children {
            pids.push(managed.pid);
            let _ = self.wait_drain_and_reap(managed, stop_started);
        }
        let still_alive = pids
            .into_iter()
            .filter(|&pid| is_process_alive(pid))
            .count();
        SupervisorRunSummary {
            generation: self.generation,
            total_restarts: self.total_restarts,
            total_reloads: self.total_reloads,
            total_crash_recoveries: self.total_crash_recoveries,
            listeners_reaped: total,
            live_children_after_shutdown: still_alive,
        }
    }

    fn listener_paths(
        &self,
        listener_id: &str,
        generation: u64,
    ) -> Result<(PathBuf, PathBuf, PathBuf), String> {
        let dir = self.config.state_dir.join("listeners").join(listener_id);
        ensure_private_dir(&dir)
            .map_err(|e| format!("cannot prepare listener dir {}: {e}", dir.display()))?;
        // Unique per generation so a blue-green replacement never overwrites the
        // live listener's catalog, stop trigger, or reload trigger.
        let catalog_path = dir.join(format!("gen-{generation}.catalog"));
        let stop_path = dir.join(format!("gen-{generation}.stop"));
        let reload_path = dir.join(format!("gen-{generation}.reload"));
        Ok((catalog_path, stop_path, reload_path))
    }

    fn spawn_listener(
        &self,
        plan: &ListenerPlan,
        generation: u64,
    ) -> Result<ManagedListener, String> {
        let (catalog_path, stop_path, reload_path) =
            self.listener_paths(&plan.listener_id, generation)?;
        let catalog_text = render_catalog(plan).map_err(|e| e.to_string())?;
        write_private_file_atomic(&catalog_path, catalog_text.as_bytes())
            .map_err(|e| format!("cannot write catalog {}: {e}", catalog_path.display()))?;

        // Clean any unexpected pre-existing stop/reload trigger for this fresh generation.
        let _ = fs::remove_file(&stop_path);
        let _ = fs::remove_file(&reload_path);

        let bind_arg = format!("127.0.0.1:{}", plan.requested_port);
        let mut cmd = Command::new(&self.config.fg_bin);
        cmd.arg("serve-http")
            .arg(&bind_arg)
            .arg("--trusted-local")
            .arg("--repositories-file")
            .arg(&catalog_path)
            .arg("--max-in-flight")
            .arg(plan.max_in_flight.to_string())
            .arg("--continuous")
            .arg("--stop-file")
            .arg(&stop_path)
            .arg("--reload-file")
            .arg(&reload_path);
        push_service_flags(&mut cmd, plan.listener_services);
        if let Some(secs) = self.config.session_timeout_secs {
            cmd.arg("--session-timeout-secs").arg(secs.to_string());
        }
        if let Some(residency) = self.config.residency {
            cmd.args(residency_cli_args(residency));
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "cannot spawn fg serve-http ({}) for {}: {e}",
                self.config.fg_bin.display(),
                plan.listener_id
            )
        })?;
        let pid = child.id();

        let _applied_limits = match apply_child_rlimits(pid, plan.limits) {
            Ok(applied) => applied,
            Err(err) => {
                let _ = send_sigkill(pid);
                let _ = child.wait();
                return Err(format!(
                    "cannot apply OS rlimits to listener {} (pid {pid}): {err}",
                    plan.listener_id
                ));
            }
        };

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("listener {} missing stdout pipe", plan.listener_id))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| format!("listener {} missing stderr pipe", plan.listener_id))?;
        let (stdout_tx, stdout_rx) = mpsc::channel();
        let (stderr_tx, stderr_rx) = mpsc::channel();
        let stdout_thread = Some(thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if stdout_tx.send(line).is_err() {
                    break;
                }
            }
        }));
        let stderr_thread = Some(thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                if stderr_tx.send(line).is_err() {
                    break;
                }
            }
        }));

        // Wait for `smart_http_listening` on stdout.
        let deadline = Instant::now() + self.config.startup_timeout;
        let mut bound_addr: Option<SocketAddr> = None;
        while Instant::now() < deadline {
            if let Ok(line) = stdout_rx.recv_timeout(Duration::from_millis(25)) {
                if let Some(addr) = parse_listening_address(&line) {
                    bound_addr = Some(addr);
                    break;
                }
            } else if let Ok(Some(status)) = child.try_wait() {
                // Join reader threads FIRST (child exited -> pipe write ends closed) so
                // every final stderr diagnostic line is guaranteed flushed into stderr_rx.
                if let Some(h) = stdout_thread {
                    let _ = h.join();
                }
                if let Some(h) = stderr_thread {
                    let _ = h.join();
                }
                let mut err_lines = Vec::new();
                while let Ok(line) = stderr_rx.try_recv() {
                    err_lines.push(line);
                }
                return Err(format!(
                    "listener {} exited early ({status}) before readiness: {}",
                    plan.listener_id,
                    err_lines.join(" | ")
                ));
            }
        }

        let Some(bind_address) = bound_addr else {
            let _ = send_sigkill(pid);
            let _ = child.wait();
            if let Some(h) = stdout_thread {
                let _ = h.join();
            }
            if let Some(h) = stderr_thread {
                let _ = h.join();
            }
            return Err(format!(
                "listener {} timed out waiting for smart_http_listening",
                plan.listener_id
            ));
        };

        let mut log = SupervisorLogRecord::info(
            plan.accounts.first().map_or("", String::as_str),
            &plan.listener_id,
            bind_address.port(),
            plan.routes.len(),
            "listener_started",
        );
        log.rss_bytes = read_process_rss_bytes(pid);
        emit_supervisor_log(&log);

        Ok(ManagedListener {
            plan: plan.clone(),
            child,
            pid,
            bind_address,
            catalog_path,
            stop_path,
            reload_path,
            reload_seq: 0,
            generation,
            stdout_rx,
            stderr_rx,
            stdout_thread,
            stderr_thread,
        })
    }

    fn live_reload_listener(
        managed: &mut ManagedListener,
        desired: &ListenerPlan,
        generation: u64,
        timeout: Duration,
    ) -> Result<(), String> {
        let previous_catalog = render_catalog(&managed.plan).map_err(|e| e.to_string())?;
        let catalog_text = render_catalog(desired).map_err(|e| e.to_string())?;
        write_private_file_atomic(&managed.catalog_path, catalog_text.as_bytes()).map_err(|e| {
            format!(
                "cannot update catalog {}: {e}",
                managed.catalog_path.display()
            )
        })?;

        // Drain any stale stderr messages before triggering reload.
        while managed.stderr_rx.try_recv().is_ok() {}

        managed.reload_seq = managed.reload_seq.saturating_add(1);
        let trigger_body = format!("reload-{generation}-{}\n", managed.reload_seq);
        if let Err(e) = write_private_file_atomic(&managed.reload_path, trigger_body.as_bytes()) {
            return Err(restore_previous_catalog(
                &managed.catalog_path,
                &previous_catalog,
                format!(
                    "cannot write reload trigger {}: {e}",
                    managed.reload_path.display()
                ),
            ));
        }
        let _ = send_sighup(managed.pid);

        let started = Instant::now();
        let deadline = started + timeout;
        while Instant::now() < deadline {
            if let Ok(line) = managed.stderr_rx.recv_timeout(Duration::from_millis(25)) {
                if line.contains("\"type\":\"catalog_reloaded\"") {
                    managed.plan = desired.clone();
                    managed.generation = generation;
                    let mut rec = SupervisorLogRecord::info(
                        managed.primary_account(),
                        &managed.plan.listener_id,
                        managed.bind_address.port(),
                        managed.plan.routes.len(),
                        "listener_reloaded",
                    );
                    rec.rss_bytes = read_process_rss_bytes(managed.pid);
                    rec.drain_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    emit_supervisor_log(&rec);
                    return Ok(());
                }
                if line.contains("\"type\":\"catalog_reload_refused\"") {
                    // Restore previous valid catalog on disk so on-disk state matches live listener.
                    return Err(restore_previous_catalog(
                        &managed.catalog_path,
                        &previous_catalog,
                        format!(
                            "listener {} refused live catalog reload: {line}",
                            managed.plan.listener_id
                        ),
                    ));
                }
            }
        }
        Err(restore_previous_catalog(
            &managed.catalog_path,
            &previous_catalog,
            format!(
                "listener {} timed out waiting for catalog_reloaded",
                managed.plan.listener_id
            ),
        ))
    }

    fn drain_and_reap(&self, managed: ManagedListener) -> DrainSummary {
        let started = Instant::now();
        let _ = write_private_file_atomic(&managed.stop_path, b"stop\n");
        self.wait_drain_and_reap(managed, started)
    }

    fn wait_drain_and_reap(&self, mut managed: ManagedListener, started: Instant) -> DrainSummary {
        let mut summary = DrainSummary::default();
        let deadline = started + self.config.drain_timeout;
        let mut exited = false;
        while Instant::now() < deadline {
            while let Ok(line) = managed.stdout_rx.try_recv() {
                if let Some((accepted, completed, refused)) = parse_drained_line(&line) {
                    summary.accepted = accepted;
                    summary.completed = completed;
                    summary.refused = refused;
                }
            }
            if let Ok(Some(_)) = managed.child.try_wait() {
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        if !exited {
            let _ = send_sigterm(managed.pid);
            let term_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < term_deadline {
                if let Ok(Some(_)) = managed.child.try_wait() {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        if !exited {
            let _ = send_sigkill(managed.pid);
            let _ = managed.child.wait();
        }
        // Join reader threads FIRST (child has exited, closing its pipe write ends)
        // so final `smart_http_drained` stdout lines are never missed in a drain race.
        managed.join_io_threads();
        while let Ok(line) = managed.stdout_rx.try_recv() {
            if let Some((accepted, completed, refused)) = parse_drained_line(&line) {
                summary.accepted = accepted;
                summary.completed = completed;
                summary.refused = refused;
            }
        }
        while managed.stderr_rx.try_recv().is_ok() {}
        summary.drain_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let mut rec = SupervisorLogRecord::info(
            managed.primary_account(),
            &managed.plan.listener_id,
            managed.bind_address.port(),
            managed.plan.routes.len(),
            "listener_drained",
        );
        rec.drain_ms = summary.drain_ms;
        rec.failed_requests = summary.refused;
        emit_supervisor_log(&rec);
        summary
    }

    fn publish_dispatch(&self) -> Result<(), String> {
        let entries = self.active_listeners();
        let json = render_dispatch_table_json(self.generation, &entries);
        write_private_file_atomic(&self.config.dispatch_file, json.as_bytes()).map_err(|e| {
            format!(
                "cannot publish dispatch table {}: {e}",
                self.config.dispatch_file.display()
            )
        })
    }
}

impl Drop for SupervisorRuntime {
    fn drop(&mut self) {
        if !self.shut_down {
            let _ = self.shutdown();
        }
    }
}

fn push_service_flags(cmd: &mut Command, services: HttpRepositoryServices) {
    if services.receive() {
        cmd.arg("--allow-receive");
    }
    if services.issues() {
        cmd.arg("--allow-issues");
    }
    if services.outcomes() {
        cmd.arg("--allow-outcomes");
    }
    if services.pulls() {
        cmd.arg("--allow-pulls");
    }
    if services.source() {
        cmd.arg("--allow-source");
    }
}

pub fn parse_listening_address(line: &str) -> Option<SocketAddr> {
    if !line.contains("\"type\":\"smart_http_listening\"") {
        return None;
    }
    let marker = "\"address\":\"";
    let start = line.find(marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    rest[..end].parse::<SocketAddr>().ok()
}

pub fn parse_drained_line(line: &str) -> Option<(u64, u64, u64)> {
    if !line.contains("\"type\":\"smart_http_drained\"") {
        return None;
    }
    let accepted = extract_json_u64(line, "\"accepted\":")?;
    let completed = extract_json_u64(line, "\"completed_transports\":")?;
    let refused = extract_json_u64(line, "\"refused_transports\":")?;
    Some((accepted, completed, refused))
}

fn extract_json_u64(line: &str, key: &str) -> Option<u64> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok()
}

pub(super) fn read_bounded_spec_file(path: &Path) -> Result<String, String> {
    let bytes =
        fgit_node::bounded_file::read_regular_bytes(path, MAX_SPEC_BYTES, "supervisor spec")
            .map_err(|e| format!("cannot read spec {}: {e}", path.display()))?;
    String::from_utf8(bytes)
        .map_err(|e| format!("cannot decode spec {} as UTF-8: {e}", path.display()))
}

/// Restores the previously active repository table after a failed, refused, or
/// timed-out live reload. If restoration itself fails, returns a combined error
/// naming both faults and the exact path of the refused table remaining on disk
/// (`frankengit-relied-on-errors-dropped-petfr`, AC 8).
pub(super) fn restore_previous_catalog(
    catalog_path: &Path,
    previous_catalog: &str,
    primary_error: String,
) -> String {
    match write_private_file_atomic(catalog_path, previous_catalog.as_bytes()) {
        Ok(()) => primary_error,
        Err(restore_err) => {
            eprintln!(
                "durability_error: op=restore_previous_catalog class=supervisor_repository_table error={restore_err} retry_safe=true"
            );
            format!(
                "{primary_error}; failed to restore previous repository table ({restore_err}): refused table remains on disk at {}",
                catalog_path.display()
            )
        }
    }
}

#[cfg(test)]
mod restore_catalog_tests {
    use super::*;

    #[test]
    fn refused_reload_reports_restore_fault_and_on_disk_path_when_readonly_and_restores_when_writable()
     {
        let dir = std::env::temp_dir().join(format!(
            "fg-sup-restore-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let catalog = dir.join("repositories.catalog");
        let previous = "# frankengit-http-repositories-v1\n/old.git\n";
        let refused = "# frankengit-http-repositories-v1\n/refused.git\n";
        write_private_file_atomic(&catalog, refused.as_bytes()).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let refuses = |catalog: &std::path::Path| {
                let combined = restore_previous_catalog(
                    catalog,
                    previous,
                    "listener alpha refused live catalog reload: invalid route".to_owned(),
                );
                assert!(
                    combined.contains("listener alpha refused live catalog reload"),
                    "must preserve primary reload refusal: {combined}"
                );
                assert!(
                    combined.contains("failed to restore previous repository table"),
                    "must report restore failure: {combined}"
                );
                assert!(
                    combined.contains(&catalog.display().to_string()),
                    "must name the path of the refused table left on disk: {combined}"
                );
                assert_eq!(fs::read_to_string(catalog).unwrap(), refused);
            };
            // A table that is a symbolic link is never replaced, not even by root.
            let link = dir.join("linked.catalog");
            symlink(&catalog, &link).unwrap();
            refuses(&link);
            // A read-only folder stops everyone except root.
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            if fs::File::create(dir.join("probe")).is_err() {
                refuses(&catalog);
            }
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Permitted twin: with a writable folder, the old table is restored byte-for-byte.
        let primary = "listener alpha refused live catalog reload: invalid route".to_owned();
        let err = restore_previous_catalog(&catalog, previous, primary.clone());
        assert_eq!(err, primary);
        assert_eq!(fs::read_to_string(&catalog).unwrap(), previous);
        let _ = fs::remove_dir_all(&dir);
    }
}
