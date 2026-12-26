//! Non-disclosing Prometheus text (`0.0.4`) metrics, off-path background
//! storage/disk/receipt sampling, and `/metrics` HTTP serving
//! (`frankengit-epic-zy8q.66`).
//!
//! Privacy invariant: every metric label value comes from a closed Rust
//! enumeration (except the single compile-time `build_sha` on
//! `frankengit_build_info`). No label carries a route, repository or tenant
//! name/ID, account, principal, token, or path.
//!
//! Performance invariant: storage-root walks, `rustix::fs::statvfs` volume
//! probes, and import/backup receipt scans execute exclusively on a dedicated
//! background thread and publish via lock-free atomics, so request threads
//! never block on filesystem sampling.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fgit_schema::json as bounded_json;
use fgit_wire::smart_http::{BodyFraming, HttpLimits, HttpVersion, head};

use super::discovery;
use super::routing::Profiles;
use super::{Profile, Status, issues};
use crate::index_maintenance::{MaintenanceState, MaintenanceStatus, maintenance_notice};
use crate::source_retrieval::backup::installation_receipt::{
    BackupCompleteness, DEFAULT_MAX_UNPROVEN_SECS, RestoreDrillStatus,
    classify_repository_restore_drills, parse_installation_backup_receipt, sanitize_route_label,
};
#[cfg(target_os = "linux")]
use crate::workflow_watch::{WorkflowServiceState, WorkflowServiceStatus};
use crate::{
    DeadlineTcpStream, GitDaemonSessionDeadline, GitDaemonSessionTimeout,
    GitDaemonSessionWorkScaling, HttpMetricsConfig, WRITER_WAIT_BUCKET_LABELS,
    WRITER_WAIT_BUCKET_MICROS, WriterWaitHistogram,
};

#[cfg(test)]
mod tests;

pub(super) const METRICS_PATH: &str = "/metrics";
const MAX_STORAGE_WALK_ENTRIES: usize = 65_536;
const MAX_IMPORT_RECEIPT_FILES: usize = 4_096;
const MAX_RECEIPT_BYTES: usize = 256 * 1024;
const MAX_METRICS_HEAD_BYTES: usize = 16 * 1024;

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(value) => value,
    None => concat!("fgit-node/", env!("CARGO_PKG_VERSION")),
};

const SECURITY_HEADERS: &str = concat!(
    "Cache-Control: no-store\r\n",
    "Vary: Authorization\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Referrer-Policy: no-referrer\r\n",
);

/// Coarse HTTP service class label (closed enumeration).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub(super) enum ServiceClass {
    GitUpload = 0,
    GitReceive = 1,
    NativeApi = 2,
    Discovery = 3,
    Browser = 4,
    Lfs = 5,
    Outcomes = 6,
    Artifacts = 7,
    Metrics = 8,
    Unknown = 9,
}

impl ServiceClass {
    pub(super) const ALL: [Self; 10] = [
        Self::GitUpload,
        Self::GitReceive,
        Self::NativeApi,
        Self::Discovery,
        Self::Browser,
        Self::Lfs,
        Self::Outcomes,
        Self::Artifacts,
        Self::Metrics,
        Self::Unknown,
    ];

    #[must_use]
    pub(super) const fn as_label(self) -> &'static str {
        match self {
            Self::GitUpload => "git_upload",
            Self::GitReceive => "git_receive",
            Self::NativeApi => "native_api",
            Self::Discovery => "discovery",
            Self::Browser => "browser",
            Self::Lfs => "lfs",
            Self::Outcomes => "outcomes",
            Self::Artifacts => "artifacts",
            Self::Metrics => "metrics",
            Self::Unknown => "unknown",
        }
    }
}

/// Coarse HTTP request outcome label (closed enumeration).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub(super) enum RequestOutcome {
    Ok = 0,
    Refused = 1,
}

impl RequestOutcome {
    pub(super) const ALL: [Self; 2] = [Self::Ok, Self::Refused];

    #[must_use]
    pub(super) const fn as_label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
        }
    }
}

/// Typed HTTP refusal cause label mapped exhaustively from [`Status`]
/// (closed enumeration).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub(super) enum RefusalCause {
    BadRequest = 0,
    Unauthorized = 1,
    Forbidden = 2,
    NotFound = 3,
    Conflict = 4,
    Precondition = 5,
    TooLarge = 6,
    HeaderTooLarge = 7,
    MediaType = 8,
    RangeNotSatisfiable = 9,
    MethodNotAllowed = 10,
    ExpectationFailed = 11,
    Timeout = 12,
    RateLimited = 13,
    Unavailable = 14,
    CrossSite = 15,
    ProxyRefused = 16,
}

impl RefusalCause {
    pub(super) const ALL: [Self; 17] = [
        Self::BadRequest,
        Self::Unauthorized,
        Self::Forbidden,
        Self::NotFound,
        Self::Conflict,
        Self::Precondition,
        Self::TooLarge,
        Self::HeaderTooLarge,
        Self::MediaType,
        Self::RangeNotSatisfiable,
        Self::MethodNotAllowed,
        Self::ExpectationFailed,
        Self::Timeout,
        Self::RateLimited,
        Self::Unavailable,
        Self::CrossSite,
        Self::ProxyRefused,
    ];

    #[must_use]
    pub(super) const fn from_status(status: Status) -> Option<Self> {
        match status {
            Status::Success | Status::NoContent | Status::PartialContent => None,
            Status::BadRequest => Some(Self::BadRequest),
            Status::Unauthorized | Status::UnauthorizedMalformedToken => Some(Self::Unauthorized),
            Status::Forbidden => Some(Self::Forbidden),
            Status::NotFound => Some(Self::NotFound),
            Status::Conflict => Some(Self::Conflict),
            Status::Precondition => Some(Self::Precondition),
            Status::TooLarge => Some(Self::TooLarge),
            Status::HeaderTooLarge => Some(Self::HeaderTooLarge),
            Status::MediaType => Some(Self::MediaType),
            Status::RangeNotSatisfiable => Some(Self::RangeNotSatisfiable),
            Status::Method => Some(Self::MethodNotAllowed),
            Status::Expectation => Some(Self::ExpectationFailed),
            Status::Timeout => Some(Self::Timeout),
            Status::RateLimited => Some(Self::RateLimited),
            Status::Unavailable => Some(Self::Unavailable),
            Status::CrossSite => Some(Self::CrossSite),
            Status::ProxyAuthRefused => Some(Self::ProxyRefused),
        }
    }

    #[must_use]
    pub(super) const fn as_label(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Precondition => "precondition",
            Self::TooLarge => "too_large",
            Self::HeaderTooLarge => "header_too_large",
            Self::MediaType => "media_type",
            Self::RangeNotSatisfiable => "range_not_satisfiable",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::ExpectationFailed => "expectation_failed",
            Self::Timeout => "timeout",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
            Self::CrossSite => "cross_site",
            Self::ProxyRefused => "proxy_refused",
        }
    }
}

/// Coarse storage-root component label (closed enumeration).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StorageComponent {
    Authority,
    Objects,
    Indexes,
    Other,
}

impl StorageComponent {
    #[cfg(test)]
    pub(super) const ALL: [Self; 4] = [Self::Authority, Self::Objects, Self::Indexes, Self::Other];

    #[must_use]
    pub(super) const fn as_label(self) -> &'static str {
        match self {
            Self::Authority => "authority",
            Self::Objects => "objects",
            Self::Indexes => "indexes",
            Self::Other => "other",
        }
    }
}

/// Coarse import receipt outcome label (closed enumeration).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ImportOutcome {
    Ok,
    Failed,
}

impl ImportOutcome {
    #[cfg(test)]
    pub(super) const ALL: [Self; 2] = [Self::Ok, Self::Failed];

    #[must_use]
    pub(super) const fn as_label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
        }
    }
}

/// First-party Prometheus text format (`0.0.4`) encoder without floating point
/// or external crates.
#[derive(Default)]
pub(super) struct PrometheusEncoder {
    out: String,
}

impl PrometheusEncoder {
    #[must_use]
    pub(super) fn new() -> Self {
        Self {
            out: String::with_capacity(4096),
        }
    }

    pub(super) fn help(&mut self, name: &str, text: &str) {
        self.out.push_str("# HELP ");
        self.out.push_str(name);
        self.out.push(' ');
        push_escaped_help(&mut self.out, text);
        self.out.push('\n');
    }

    pub(super) fn metric_type(&mut self, name: &str, kind: &str) {
        self.out.push_str("# TYPE ");
        self.out.push_str(name);
        self.out.push(' ');
        self.out.push_str(kind);
        self.out.push('\n');
    }

    pub(super) fn sample_u64(&mut self, name: &str, labels: &[(&str, &str)], value: u64) {
        self.push_metric_prefix(name, labels);
        self.out.push_str(&value.to_string());
        self.out.push('\n');
    }

    /// Encodes an integer microsecond total as exact fixed-point decimal seconds
    /// (`secs.mmmmmm`) using integer division and remainder only.
    pub(super) fn sample_micros_as_seconds(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        micros: u64,
    ) {
        self.push_metric_prefix(name, labels);
        let secs = micros / 1_000_000;
        let frac = micros % 1_000_000;
        let _ = std::fmt::Write::write_fmt(&mut self.out, format_args!("{secs}.{frac:06}\n"));
    }

    fn push_metric_prefix(&mut self, name: &str, labels: &[(&str, &str)]) {
        self.out.push_str(name);
        if !labels.is_empty() {
            self.out.push('{');
            for (index, (key, value)) in labels.iter().enumerate() {
                if index != 0 {
                    self.out.push(',');
                }
                self.out.push_str(key);
                self.out.push_str("=\"");
                push_escaped_label_value(&mut self.out, value);
                self.out.push('"');
            }
            self.out.push('}');
        }
        self.out.push(' ');
    }

    #[must_use]
    pub(super) fn finish(self) -> String {
        self.out
    }
}

fn push_escaped_help(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
}

fn push_escaped_label_value(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
}

/// Snapshot of repository-specific restore-drill alerts populated off-path
/// from `latest-receipt.json`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct BackupDrillProblemRoutes {
    pub(super) failed_routes: Vec<String>,
    pub(super) unproven_routes: Vec<String>,
}

/// Lock-free atomic snapshot populated off-path by [`MetricsSampler`].
struct SampledAtomics {
    authority_bytes: AtomicU64,
    objects_bytes: AtomicU64,
    indexes_bytes: AtomicU64,
    other_bytes: AtomicU64,
    volume_free_bytes: AtomicU64,
    volume_total_bytes: AtomicU64,
    imports_ok: AtomicU64,
    imports_failed: AtomicU64,
    backup_latest_age_secs: AtomicU64,
    backup_present: AtomicU64,
    backup_complete: AtomicU64,
    backup_completeness_state: AtomicU64,
    backup_complete_present: AtomicU64,
    backup_latest_complete_age_secs: AtomicU64,
    backup_restore_drill_status: AtomicU64,
    backup_restore_drill_failed_repos: AtomicU64,
    backup_restore_drill_unproven_repos: AtomicU64,
    backup_drill_routes: RwLock<BackupDrillProblemRoutes>,
    samples_total: AtomicU64,
    sample_errors_total: AtomicU64,
}

impl Default for SampledAtomics {
    fn default() -> Self {
        Self {
            authority_bytes: AtomicU64::new(0),
            objects_bytes: AtomicU64::new(0),
            indexes_bytes: AtomicU64::new(0),
            other_bytes: AtomicU64::new(0),
            volume_free_bytes: AtomicU64::new(0),
            volume_total_bytes: AtomicU64::new(0),
            imports_ok: AtomicU64::new(0),
            imports_failed: AtomicU64::new(0),
            backup_latest_age_secs: AtomicU64::new(0),
            backup_present: AtomicU64::new(0),
            backup_complete: AtomicU64::new(0),
            backup_completeness_state: AtomicU64::new(completeness_code(
                BackupCompleteness::Missing,
            )),
            backup_complete_present: AtomicU64::new(0),
            backup_latest_complete_age_secs: AtomicU64::new(0),
            backup_restore_drill_status: AtomicU64::new(drill_status_code(
                RestoreDrillStatus::Unknown,
            )),
            backup_restore_drill_failed_repos: AtomicU64::new(0),
            backup_restore_drill_unproven_repos: AtomicU64::new(0),
            backup_drill_routes: RwLock::new(BackupDrillProblemRoutes::default()),
            samples_total: AtomicU64::new(0),
            sample_errors_total: AtomicU64::new(0),
        }
    }
}

const fn completeness_code(state: BackupCompleteness) -> u64 {
    match state {
        BackupCompleteness::Complete => 0,
        BackupCompleteness::Incomplete => 1,
        BackupCompleteness::Unknown => 2,
        BackupCompleteness::Missing => 3,
    }
}

const fn drill_status_code(status: RestoreDrillStatus) -> u64 {
    match status {
        RestoreDrillStatus::Passed => 0,
        RestoreDrillStatus::Failed => 1,
        RestoreDrillStatus::SkippedScratchSpace => 2,
        RestoreDrillStatus::Unknown => 3,
    }
}

/// Lock-free listener-wide metrics registry shared across all routes of one
/// `fg serve-http` process.
pub(super) struct MetricsRegistry {
    started_at: Instant,
    requests: [AtomicU64; ServiceClass::ALL.len() * RequestOutcome::ALL.len()],
    refusals: [AtomicU64; RefusalCause::ALL.len()],
    in_flight: AtomicUsize,
    writer_wait: Arc<WriterWaitHistogram>,
    pushes_accepted: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    head_timeouts: AtomicU64,
    pre_request_refusals: AtomicU64,
    transient_accept_errors: AtomicU64,
    auth_rate_limited: AtomicU64,
    index_maintenance: OnceLock<Vec<MaintenanceStatus>>,
    #[cfg(target_os = "linux")]
    workflow_service: OnceLock<WorkflowServiceStatus>,
    sampled: SampledAtomics,
}

impl MetricsRegistry {
    #[must_use]
    pub(super) fn new() -> Self {
        Self {
            started_at: Instant::now(),
            requests: std::array::from_fn(|_| AtomicU64::new(0)),
            refusals: std::array::from_fn(|_| AtomicU64::new(0)),
            in_flight: AtomicUsize::new(0),
            writer_wait: Arc::new(WriterWaitHistogram::new()),
            pushes_accepted: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            head_timeouts: AtomicU64::new(0),
            pre_request_refusals: AtomicU64::new(0),
            transient_accept_errors: AtomicU64::new(0),
            auth_rate_limited: AtomicU64::new(0),
            index_maintenance: OnceLock::new(),
            #[cfg(target_os = "linux")]
            workflow_service: OnceLock::new(),
            sampled: SampledAtomics::default(),
        }
    }

    #[must_use]
    pub(super) fn writer_wait_histogram(&self) -> Arc<WriterWaitHistogram> {
        Arc::clone(&self.writer_wait)
    }

    pub(super) fn begin_request(self: &Arc<Self>) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        InFlightGuard {
            registry: Arc::clone(self),
        }
    }

    pub(super) fn record_request(&self, class: ServiceClass, outcome: RequestOutcome) {
        let index = (class as usize) * 2 + (outcome as usize);
        if let Some(slot) = self.requests.get(index) {
            slot.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn record_refusal(&self, status: Status) {
        if let Some(cause) = RefusalCause::from_status(status) {
            self.record_refusal_cause(cause);
        }
    }

    pub(super) fn record_refusal_cause(&self, cause: RefusalCause) {
        if let Some(slot) = self.refusals.get(cause as usize) {
            slot.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn record_push_accepted(&self) {
        self.pushes_accepted.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn add_bytes_in(&self, count: u64) {
        self.bytes_in.fetch_add(count, Ordering::Relaxed);
    }

    pub(super) fn add_bytes_out(&self, count: u64) {
        self.bytes_out.fetch_add(count, Ordering::Relaxed);
    }

    pub(super) fn record_head_timeouts(&self, count: u64) {
        if count != 0 {
            self.head_timeouts.fetch_add(count, Ordering::Relaxed);
        }
    }

    pub(super) fn record_pre_request_refusals(&self, count: u64) {
        if count != 0 {
            self.pre_request_refusals
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    pub(super) fn record_transient_accept_error(&self) {
        self.transient_accept_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_auth_rate_limited(&self) {
        self.auth_rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    /// Called once, after the configured controllers have started.
    pub(super) fn observe_index_maintenance(&self, statuses: Vec<MaintenanceStatus>) {
        let _ = self.index_maintenance.set(statuses);
    }

    /// Why a refused index does not catch up, if its maintenance is the reason.
    pub(super) fn index_maintenance_notice(&self, code: &str) -> Option<&'static str> {
        maintenance_notice(self.index_maintenance.get()?, code)
    }

    /// Called once, after the configured workflow service has started.
    #[cfg(target_os = "linux")]
    pub(super) fn observe_workflow_service(&self, status: WorkflowServiceStatus) {
        let _ = self.workflow_service.set(status);
    }

    pub(super) fn apply_sample(&self, sample: &StorageSample) {
        self.sampled
            .authority_bytes
            .store(sample.authority_bytes, Ordering::Relaxed);
        self.sampled
            .objects_bytes
            .store(sample.objects_bytes, Ordering::Relaxed);
        self.sampled
            .indexes_bytes
            .store(sample.indexes_bytes, Ordering::Relaxed);
        self.sampled
            .other_bytes
            .store(sample.other_bytes, Ordering::Relaxed);
        self.sampled
            .volume_free_bytes
            .store(sample.volume_free_bytes, Ordering::Relaxed);
        self.sampled
            .volume_total_bytes
            .store(sample.volume_total_bytes, Ordering::Relaxed);
        self.sampled
            .imports_ok
            .store(sample.imports_ok, Ordering::Relaxed);
        self.sampled
            .imports_failed
            .store(sample.imports_failed, Ordering::Relaxed);
        self.sampled
            .backup_latest_age_secs
            .store(sample.backup_latest_age_secs, Ordering::Relaxed);
        self.sampled
            .backup_present
            .store(u64::from(sample.backup_present), Ordering::Relaxed);
        self.sampled
            .backup_complete
            .store(u64::from(sample.backup_complete), Ordering::Relaxed);
        self.sampled.backup_completeness_state.store(
            completeness_code(sample.backup_completeness),
            Ordering::Relaxed,
        );
        self.sampled
            .backup_complete_present
            .store(u64::from(sample.backup_complete_present), Ordering::Relaxed);
        self.sampled
            .backup_latest_complete_age_secs
            .store(sample.backup_latest_complete_age_secs, Ordering::Relaxed);
        self.sampled.backup_restore_drill_status.store(
            drill_status_code(sample.backup_restore_drill_status),
            Ordering::Relaxed,
        );
        self.sampled
            .backup_restore_drill_failed_repos
            .store(sample.backup_restore_drill_failed_repos, Ordering::Relaxed);
        self.sampled.backup_restore_drill_unproven_repos.store(
            sample.backup_restore_drill_unproven_repos,
            Ordering::Relaxed,
        );
        if let Ok(mut guard) = self.sampled.backup_drill_routes.write() {
            guard.failed_routes.clone_from(&sample.backup_failed_routes);
            guard
                .unproven_routes
                .clone_from(&sample.backup_unproven_routes);
        }
        self.sampled.samples_total.fetch_add(1, Ordering::Relaxed);
        if sample.had_error {
            self.sampled
                .sample_errors_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Renders all listener metrics in Prometheus text exposition format (`0.0.4`).
    #[cfg(test)]
    #[must_use]
    pub(super) fn render_prometheus(&self, pack_hits: u64, pack_misses: u64) -> String {
        self.render_prometheus_with_joint_budget(pack_hits, pack_misses, None, None)
    }

    /// Renders all listener metrics plus live cross-process joint budget
    /// diagnostics (`frankengit-6cyf`, Plan A4/O2) in Prometheus text format (`0.0.4`).
    ///
    /// `authorized_routes`: `None` on the dedicated loopback operator listener
    /// (all failed/unproven restore-drill repository routes visible), or
    /// `Some(routes)` on the main listener (restricted strictly to routes the
    /// authenticated caller can already read).
    #[must_use]
    pub(super) fn render_prometheus_with_joint_budget(
        &self,
        pack_hits: u64,
        pack_misses: u64,
        joint_budget: Option<&AggregateJointBudgetMetrics>,
        authorized_routes: Option<&BTreeSet<String>>,
    ) -> String {
        let mut enc = PrometheusEncoder::new();

        enc.help(
            "frankengit_http_requests_total",
            "Completed HTTP requests by coarse service class and outcome.",
        );
        enc.metric_type("frankengit_http_requests_total", "counter");
        for class in ServiceClass::ALL {
            for outcome in RequestOutcome::ALL {
                let value = self.requests[(class as usize) * 2 + (outcome as usize)]
                    .load(Ordering::Relaxed);
                enc.sample_u64(
                    "frankengit_http_requests_total",
                    &[
                        ("service_class", class.as_label()),
                        ("outcome", outcome.as_label()),
                    ],
                    value,
                );
            }
        }

        enc.help(
            "frankengit_http_refusals_total",
            "Typed HTTP refusals by closed refusal cause.",
        );
        enc.metric_type("frankengit_http_refusals_total", "counter");
        for cause in RefusalCause::ALL {
            let value = self.refusals[cause as usize].load(Ordering::Relaxed);
            enc.sample_u64(
                "frankengit_http_refusals_total",
                &[("cause", cause.as_label())],
                value,
            );
        }

        enc.help(
            "frankengit_http_in_flight_requests",
            "Current in-flight HTTP requests on the main listener.",
        );
        enc.metric_type("frankengit_http_in_flight_requests", "gauge");
        let in_flight = u64::try_from(self.in_flight.load(Ordering::Relaxed)).unwrap_or(u64::MAX);
        enc.sample_u64("frankengit_http_in_flight_requests", &[], in_flight);

        enc.help(
            "frankengit_writer_gate_wait_seconds",
            "Time spent waiting for a repository writer-gate admission slot.",
        );
        enc.metric_type("frankengit_writer_gate_wait_seconds", "histogram");
        let (buckets, total_count, total_micros) = self.writer_wait.snapshot();
        let mut cumulative = 0_u64;
        for (index, label) in WRITER_WAIT_BUCKET_LABELS.iter().enumerate() {
            cumulative = cumulative.saturating_add(buckets[index]);
            enc.sample_u64(
                "frankengit_writer_gate_wait_seconds_bucket",
                &[("le", label)],
                cumulative,
            );
        }
        enc.sample_u64(
            "frankengit_writer_gate_wait_seconds_bucket",
            &[("le", "+Inf")],
            total_count,
        );
        enc.sample_micros_as_seconds("frankengit_writer_gate_wait_seconds_sum", &[], total_micros);
        enc.sample_u64(
            "frankengit_writer_gate_wait_seconds_count",
            &[],
            total_count,
        );

        enc.help(
            "frankengit_git_pushes_accepted_total",
            "Accepted Git Smart HTTP receive-pack RPC requests with ref commands.",
        );
        enc.metric_type("frankengit_git_pushes_accepted_total", "counter");
        enc.sample_u64(
            "frankengit_git_pushes_accepted_total",
            &[],
            self.pushes_accepted.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_http_bytes_in_total",
            "Total HTTP request bytes read by the gateway.",
        );
        enc.metric_type("frankengit_http_bytes_in_total", "counter");
        enc.sample_u64(
            "frankengit_http_bytes_in_total",
            &[],
            self.bytes_in.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_http_bytes_out_total",
            "Total HTTP response bytes written by the gateway.",
        );
        enc.metric_type("frankengit_http_bytes_out_total", "counter");
        enc.sample_u64(
            "frankengit_http_bytes_out_total",
            &[],
            self.bytes_out.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_http_head_timeouts_total",
            "HTTP connections closed because the request head did not arrive before head_timeout.",
        );
        enc.metric_type("frankengit_http_head_timeouts_total", "counter");
        enc.sample_u64(
            "frankengit_http_head_timeouts_total",
            &[],
            self.head_timeouts.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_http_pre_request_refusals_total",
            "HTTP connections evicted, closed early, or refused before delivering a valid request head.",
        );
        enc.metric_type("frankengit_http_pre_request_refusals_total", "counter");
        enc.sample_u64(
            "frankengit_http_pre_request_refusals_total",
            &[],
            self.pre_request_refusals.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_http_transient_accept_errors_total",
            "Transient TCP accept errors recovered via bounded backoff without stopping the listener.",
        );
        enc.metric_type("frankengit_http_transient_accept_errors_total", "counter");
        enc.sample_u64(
            "frankengit_http_transient_accept_errors_total",
            &[],
            self.transient_accept_errors.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_http_auth_rate_limited_total",
            "HTTP requests refused with 429 Too Many Requests due to per-peer failed authentication limits.",
        );
        enc.metric_type("frankengit_http_auth_rate_limited_total", "counter");
        enc.sample_u64(
            "frankengit_http_auth_rate_limited_total",
            &[],
            self.auth_rate_limited.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_pack_cache_hits_total",
            "Aggregate pack-computation cache hits across served routes.",
        );
        enc.metric_type("frankengit_pack_cache_hits_total", "counter");
        enc.sample_u64("frankengit_pack_cache_hits_total", &[], pack_hits);

        enc.help(
            "frankengit_pack_cache_misses_total",
            "Aggregate pack-computation cache misses across served routes.",
        );
        enc.metric_type("frankengit_pack_cache_misses_total", "counter");
        enc.sample_u64("frankengit_pack_cache_misses_total", &[], pack_misses);

        enc.help(
            "frankengit_process_uptime_seconds",
            "Elapsed seconds since this HTTP listener started.",
        );
        enc.metric_type("frankengit_process_uptime_seconds", "gauge");
        enc.sample_u64(
            "frankengit_process_uptime_seconds",
            &[],
            self.started_at.elapsed().as_secs(),
        );

        enc.help(
            "frankengit_build_info",
            "Build identification carrying the compile-time build SHA.",
        );
        enc.metric_type("frankengit_build_info", "gauge");
        enc.sample_u64("frankengit_build_info", &[("build_sha", BUILD_SHA)], 1);

        enc.help(
            "frankengit_storage_root_bytes",
            "Sampled storage-root bytes by coarse component.",
        );
        enc.metric_type("frankengit_storage_root_bytes", "gauge");
        for (component, value) in [
            (
                StorageComponent::Authority,
                self.sampled.authority_bytes.load(Ordering::Relaxed),
            ),
            (
                StorageComponent::Objects,
                self.sampled.objects_bytes.load(Ordering::Relaxed),
            ),
            (
                StorageComponent::Indexes,
                self.sampled.indexes_bytes.load(Ordering::Relaxed),
            ),
            (
                StorageComponent::Other,
                self.sampled.other_bytes.load(Ordering::Relaxed),
            ),
        ] {
            enc.sample_u64(
                "frankengit_storage_root_bytes",
                &[("component", component.as_label())],
                value,
            );
        }

        enc.help(
            "frankengit_data_volume_free_bytes",
            "Available non-root free bytes on the data volume sampled off-path.",
        );
        enc.metric_type("frankengit_data_volume_free_bytes", "gauge");
        enc.sample_u64(
            "frankengit_data_volume_free_bytes",
            &[],
            self.sampled.volume_free_bytes.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_data_volume_total_bytes",
            "Total capacity bytes on the data volume sampled off-path.",
        );
        enc.metric_type("frankengit_data_volume_total_bytes", "gauge");
        enc.sample_u64(
            "frankengit_data_volume_total_bytes",
            &[],
            self.sampled.volume_total_bytes.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_imports_total",
            "Count of sampled fg import receipts by outcome.",
        );
        enc.metric_type("frankengit_imports_total", "gauge");
        for (outcome, value) in [
            (
                ImportOutcome::Ok,
                self.sampled.imports_ok.load(Ordering::Relaxed),
            ),
            (
                ImportOutcome::Failed,
                self.sampled.imports_failed.load(Ordering::Relaxed),
            ),
        ] {
            enc.sample_u64(
                "frankengit_imports_total",
                &[("outcome", outcome.as_label())],
                value,
            );
        }

        enc.help(
            "frankengit_backup_latest_age_seconds",
            "Age in seconds of the latest valid backup receipt sampled off-path.",
        );
        enc.metric_type("frankengit_backup_latest_age_seconds", "gauge");
        enc.sample_u64(
            "frankengit_backup_latest_age_seconds",
            &[],
            self.sampled.backup_latest_age_secs.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_backup_receipt_present",
            "Whether a readable backup receipt is present (1) or missing (0).",
        );
        enc.metric_type("frankengit_backup_receipt_present", "gauge");
        enc.sample_u64(
            "frankengit_backup_receipt_present",
            &[],
            self.sampled.backup_present.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_backup_complete",
            "Whether the latest backup receipt explicitly reports complete=true (1) or not (0).",
        );
        enc.metric_type("frankengit_backup_complete", "gauge");
        enc.sample_u64(
            "frankengit_backup_complete",
            &[],
            self.sampled.backup_complete.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_backup_completeness_state",
            "One-hot completeness classification of the latest backup receipt.",
        );
        enc.metric_type("frankengit_backup_completeness_state", "gauge");
        let active_state = self
            .sampled
            .backup_completeness_state
            .load(Ordering::Relaxed);
        for state in BackupCompleteness::ALL {
            enc.sample_u64(
                "frankengit_backup_completeness_state",
                &[("state", state.as_label())],
                u64::from(completeness_code(state) == active_state),
            );
        }

        enc.help(
            "frankengit_backup_complete_present",
            "Whether a verified complete backup timestamp is present (1) or absent/unknown (0).",
        );
        enc.metric_type("frankengit_backup_complete_present", "gauge");
        enc.sample_u64(
            "frankengit_backup_complete_present",
            &[],
            self.sampled.backup_complete_present.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_backup_latest_complete_age_seconds",
            "Age in seconds of the newest complete backup (does not reset on incomplete runs).",
        );
        enc.metric_type("frankengit_backup_latest_complete_age_seconds", "gauge");
        enc.sample_u64(
            "frankengit_backup_latest_complete_age_seconds",
            &[],
            self.sampled
                .backup_latest_complete_age_secs
                .load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_backup_restore_drill_status",
            "One-hot status of the latest scheduled rotation restore drill.",
        );
        enc.metric_type("frankengit_backup_restore_drill_status", "gauge");
        let active_drill = self
            .sampled
            .backup_restore_drill_status
            .load(Ordering::Relaxed);
        for status in RestoreDrillStatus::ALL {
            enc.sample_u64(
                "frankengit_backup_restore_drill_status",
                &[("status", status.as_label())],
                u64::from(drill_status_code(status) == active_drill),
            );
        }

        enc.help(
            "frankengit_backup_restore_drill_failed_repositories",
            "Count of repositories whose latest restore drill detected a damaged archive.",
        );
        enc.metric_type(
            "frankengit_backup_restore_drill_failed_repositories",
            "gauge",
        );
        enc.sample_u64(
            "frankengit_backup_restore_drill_failed_repositories",
            &[],
            self.sampled
                .backup_restore_drill_failed_repos
                .load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_backup_restore_drill_unproven_repositories",
            "Count of repositories whose archive has not been proven restored within threshold.",
        );
        enc.metric_type(
            "frankengit_backup_restore_drill_unproven_repositories",
            "gauge",
        );
        enc.sample_u64(
            "frankengit_backup_restore_drill_unproven_repositories",
            &[],
            self.sampled
                .backup_restore_drill_unproven_repos
                .load(Ordering::Relaxed),
        );

        if let Ok(guard) = self.sampled.backup_drill_routes.read() {
            let visible_failed: Vec<&str> = guard
                .failed_routes
                .iter()
                .filter(|r| authorized_routes.is_none_or(|allowed| allowed.contains(*r)))
                .map(String::as_str)
                .collect();
            let visible_unproven: Vec<&str> = guard
                .unproven_routes
                .iter()
                .filter(|r| authorized_routes.is_none_or(|allowed| allowed.contains(*r)))
                .map(String::as_str)
                .collect();
            if !visible_failed.is_empty() || !visible_unproven.is_empty() {
                enc.help(
                    "frankengit_backup_restore_drill_repository_status",
                    "Per-repository backup restore-drill failure or unproven status (emitted only for affected authorized routes).",
                );
                enc.metric_type("frankengit_backup_restore_drill_repository_status", "gauge");
                for route in visible_failed {
                    enc.sample_u64(
                        "frankengit_backup_restore_drill_repository_status",
                        &[("route", route), ("status", "failed")],
                        1,
                    );
                }
                for route in visible_unproven {
                    enc.sample_u64(
                        "frankengit_backup_restore_drill_repository_status",
                        &[("route", route), ("status", "unproven")],
                        1,
                    );
                }
            }
        }

        enc.help(
            "frankengit_metrics_samples_total",
            "Completed off-path background storage and receipt sampling passes.",
        );
        enc.metric_type("frankengit_metrics_samples_total", "counter");
        enc.sample_u64(
            "frankengit_metrics_samples_total",
            &[],
            self.sampled.samples_total.load(Ordering::Relaxed),
        );

        enc.help(
            "frankengit_metrics_sample_errors_total",
            "Off-path background sampling passes that observed a read error.",
        );
        enc.metric_type("frankengit_metrics_sample_errors_total", "counter");
        enc.sample_u64(
            "frankengit_metrics_sample_errors_total",
            &[],
            self.sampled.sample_errors_total.load(Ordering::Relaxed),
        );

        if let Some(jb) = joint_budget {
            enc.help(
                "frankengit_joint_budget_pool_conserved",
                "Whether cross-process joint budget conservation holds across served storage roots (1 = conserved, 0 = violated/unavailable).",
            );
            enc.metric_type("frankengit_joint_budget_pool_conserved", "gauge");
            enc.sample_u64(
                "frankengit_joint_budget_pool_conserved",
                &[],
                u64::from(jb.all_conserved),
            );

            enc.help(
                "frankengit_joint_budget_slots_total",
                "Total conserved failure-domain slots across served joint budget pools.",
            );
            enc.metric_type("frankengit_joint_budget_slots_total", "gauge");
            enc.sample_u64("frankengit_joint_budget_slots_total", &[], jb.slots_total);

            enc.help(
                "frankengit_joint_budget_slots_available",
                "Currently available failure-domain slots across served joint budget pools.",
            );
            enc.metric_type("frankengit_joint_budget_slots_available", "gauge");
            enc.sample_u64(
                "frankengit_joint_budget_slots_available",
                &[],
                jb.slots_available,
            );

            enc.help(
                "frankengit_joint_budget_outstanding_permits",
                "Currently active joint budget permits by service class across processes.",
            );
            enc.metric_type("frankengit_joint_budget_outstanding_permits", "gauge");
            for class in fgit_resource::ServiceClass::ALL {
                enc.sample_u64(
                    "frankengit_joint_budget_outstanding_permits",
                    &[("class", class.as_str())],
                    jb.outstanding_permits[class.index()],
                );
            }

            enc.help(
                "frankengit_joint_budget_queued_waiters",
                "Currently queued joint budget waiters by service class across processes.",
            );
            enc.metric_type("frankengit_joint_budget_queued_waiters", "gauge");
            for class in fgit_resource::ServiceClass::ALL {
                enc.sample_u64(
                    "frankengit_joint_budget_queued_waiters",
                    &[("class", class.as_str())],
                    jb.queued_waiters[class.index()],
                );
            }

            enc.help(
                "frankengit_joint_budget_oldest_waiter_age_ticks",
                "Oldest currently queued waiter age in 5 ms logical ticks by service class.",
            );
            enc.metric_type("frankengit_joint_budget_oldest_waiter_age_ticks", "gauge");
            for class in fgit_resource::ServiceClass::ALL {
                enc.sample_u64(
                    "frankengit_joint_budget_oldest_waiter_age_ticks",
                    &[("class", class.as_str())],
                    jb.oldest_waiter_age_ticks[class.index()],
                );
            }

            enc.help(
                "frankengit_joint_budget_max_observed_wait_ticks",
                "Peak observed admission wait in 5 ms logical ticks by service class.",
            );
            enc.metric_type("frankengit_joint_budget_max_observed_wait_ticks", "gauge");
            for class in fgit_resource::ServiceClass::ALL {
                enc.sample_u64(
                    "frankengit_joint_budget_max_observed_wait_ticks",
                    &[("class", class.as_str())],
                    jb.max_observed_wait_ticks[class.index()],
                );
            }

            enc.help(
                "frankengit_joint_budget_completed_total",
                "Completed cross-process joint budget permits by service class.",
            );
            enc.metric_type("frankengit_joint_budget_completed_total", "counter");
            for class in fgit_resource::ServiceClass::ALL {
                enc.sample_u64(
                    "frankengit_joint_budget_completed_total",
                    &[("class", class.as_str())],
                    jb.completed_total[class.index()],
                );
            }

            enc.help(
                "frankengit_joint_budget_refused_total",
                "Typed joint budget refusals by service class across processes.",
            );
            enc.metric_type("frankengit_joint_budget_refused_total", "counter");
            for class in fgit_resource::ServiceClass::ALL {
                enc.sample_u64(
                    "frankengit_joint_budget_refused_total",
                    &[("class", class.as_str())],
                    jb.refused_total[class.index()],
                );
            }

            enc.help(
                "frankengit_joint_budget_escalations_total",
                "Starvation-escalated joint budget admissions by service class.",
            );
            enc.metric_type("frankengit_joint_budget_escalations_total", "counter");
            for class in fgit_resource::ServiceClass::ALL {
                enc.sample_u64(
                    "frankengit_joint_budget_escalations_total",
                    &[("class", class.as_str())],
                    jb.escalations_total[class.index()],
                );
            }
        }

        if let Some(statuses) = self.index_maintenance.get() {
            enc.help(
                "frankengit_index_maintenance_running",
                "1 while the server maintains this index, 0 while maintenance is interrupted or has ended.",
            );
            enc.metric_type("frankengit_index_maintenance_running", "gauge");
            for status in statuses {
                enc.sample_u64(
                    "frankengit_index_maintenance_running",
                    &[("index", status.kind().name())],
                    u64::from(status.state() == MaintenanceState::Running),
                );
            }
            enc.help(
                "frankengit_index_maintenance_interruptions_total",
                "Times that maintenance of this index failed and was started again.",
            );
            enc.metric_type(
                "frankengit_index_maintenance_interruptions_total",
                "counter",
            );
            for status in statuses {
                enc.sample_u64(
                    "frankengit_index_maintenance_interruptions_total",
                    &[("index", status.kind().name())],
                    status.interruptions(),
                );
            }
        }

        #[cfg(target_os = "linux")]
        if let Some(status) = self.workflow_service.get() {
            enc.help(
                "frankengit_workflow_service_running",
                "1 while the server looks for new workflow events, 0 while that is interrupted or has ended.",
            );
            enc.metric_type("frankengit_workflow_service_running", "gauge");
            enc.sample_u64(
                "frankengit_workflow_service_running",
                &[],
                u64::from(status.state() == WorkflowServiceState::Running),
            );
            enc.help(
                "frankengit_workflow_service_interruptions_total",
                "Times that the workflow service failed and was started again.",
            );
            enc.metric_type("frankengit_workflow_service_interruptions_total", "counter");
            enc.sample_u64(
                "frankengit_workflow_service_interruptions_total",
                &[],
                status.interruptions(),
            );
        }

        let _ = WRITER_WAIT_BUCKET_MICROS;
        enc.finish()
    }
}

/// RAII drop guard keeping `frankengit_http_in_flight_requests` exact even on
/// early return or panic unwind.
pub(super) struct InFlightGuard {
    registry: Arc<MetricsRegistry>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.registry.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Result of one off-path storage, data-volume, import, and backup sample pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct StorageSample {
    pub(super) authority_bytes: u64,
    pub(super) objects_bytes: u64,
    pub(super) indexes_bytes: u64,
    pub(super) other_bytes: u64,
    pub(super) volume_free_bytes: u64,
    pub(super) volume_total_bytes: u64,
    pub(super) imports_ok: u64,
    pub(super) imports_failed: u64,
    pub(super) backup_latest_age_secs: u64,
    pub(super) backup_present: bool,
    pub(super) backup_complete: bool,
    pub(super) backup_completeness: BackupCompleteness,
    pub(super) backup_complete_present: bool,
    pub(super) backup_latest_complete_age_secs: u64,
    pub(super) backup_restore_drill_status: RestoreDrillStatus,
    pub(super) backup_restore_drill_failed_repos: u64,
    pub(super) backup_restore_drill_unproven_repos: u64,
    pub(super) backup_failed_routes: Vec<String>,
    pub(super) backup_unproven_routes: Vec<String>,
    pub(super) had_error: bool,
}

impl Default for StorageSample {
    fn default() -> Self {
        Self {
            authority_bytes: 0,
            objects_bytes: 0,
            indexes_bytes: 0,
            other_bytes: 0,
            volume_free_bytes: 0,
            volume_total_bytes: 0,
            imports_ok: 0,
            imports_failed: 0,
            backup_latest_age_secs: 0,
            backup_present: false,
            backup_complete: false,
            backup_completeness: BackupCompleteness::Missing,
            backup_complete_present: false,
            backup_latest_complete_age_secs: 0,
            backup_restore_drill_status: RestoreDrillStatus::Unknown,
            backup_restore_drill_failed_repos: 0,
            backup_restore_drill_unproven_repos: 0,
            backup_failed_routes: Vec::new(),
            backup_unproven_routes: Vec::new(),
            had_error: false,
        }
    }
}

/// Background sampler thread that periodically inspects storage roots, volume
/// free space (`rustix::fs::statvfs`), import receipts, and backup receipts
/// completely off the HTTP request path.
pub(super) struct MetricsSampler {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl MetricsSampler {
    pub(super) fn start(
        registry: Arc<MetricsRegistry>,
        roots: Arc<RwLock<Vec<PathBuf>>>,
        config: HttpMetricsConfig,
    ) -> Self {
        Self::start_with_hook(registry, roots, config, None)
    }

    pub(super) fn start_with_hook(
        registry: Arc<MetricsRegistry>,
        roots: Arc<RwLock<Vec<PathBuf>>>,
        config: HttpMetricsConfig,
        hook: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_worker = Arc::clone(&stop);
        let interval = config.sample_interval.max(Duration::from_millis(50));
        let handle = thread::Builder::new()
            .name("fgit-metrics-sampler".to_owned())
            .spawn(move || {
                loop {
                    if let Some(callback) = &hook {
                        callback();
                    }
                    let current_roots = roots
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    let sample =
                        collect_storage_sample(&current_roots, &config, current_unix_seconds());
                    registry.apply_sample(&sample);
                    let (lock, cvar) = &*stop_worker;
                    let guard = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if *guard {
                        break;
                    }
                    let (guard, _) = cvar
                        .wait_timeout(guard, interval)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if *guard {
                        break;
                    }
                }
            })
            .ok();
        Self { stop, handle }
    }

    pub(super) fn stop_and_join(&mut self) {
        let (lock, cvar) = &*self.stop;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = true;
        cvar.notify_all();
        drop(guard);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MetricsSampler {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

pub(super) fn collect_storage_sample(
    roots: &[PathBuf],
    config: &HttpMetricsConfig,
    now_unix: u64,
) -> StorageSample {
    let mut sample = StorageSample::default();
    let unique_roots: BTreeSet<&Path> = roots.iter().map(PathBuf::as_path).collect();
    let mut visited_entries = 0_usize;
    let mut first_valid_root: Option<&Path> = None;
    for root in &unique_roots {
        let meta = match fs::symlink_metadata(root) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                sample.had_error = true;
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            sample.had_error = true;
            continue;
        }
        if first_valid_root.is_none() {
            first_valid_root = Some(root);
        }
        walk_storage_root(root, &mut visited_entries, &mut sample);
    }
    if let Some(first_root) = first_valid_root {
        match sample_volume_space(first_root) {
            Ok((free, total)) => {
                sample.volume_free_bytes = free;
                sample.volume_total_bytes = total;
            }
            Err(()) => sample.had_error = true,
        }
    }
    if let Some(dir) = &config.import_receipts_dir {
        match sample_import_receipts(dir) {
            Ok((ok, failed)) => {
                sample.imports_ok = ok;
                sample.imports_failed = failed;
            }
            Err(()) => sample.had_error = true,
        }
    }
    if let Some(path) = &config.backup_receipt_path {
        match sample_backup_receipt_details(path, now_unix) {
            Ok(Some(details)) => {
                sample.backup_present = true;
                sample.backup_latest_age_secs = details.latest_age_secs;
                sample.backup_complete = details.completeness == BackupCompleteness::Complete;
                sample.backup_completeness = details.completeness;
                sample.backup_complete_present = details.latest_complete_age_secs.is_some();
                sample.backup_latest_complete_age_secs =
                    details.latest_complete_age_secs.unwrap_or(0);
                sample.backup_restore_drill_status = details.restore_drill_status;
                sample.backup_restore_drill_failed_repos = details.failed_routes.len() as u64;
                sample.backup_restore_drill_unproven_repos = details.unproven_routes.len() as u64;
                sample.backup_failed_routes = details.failed_routes;
                sample.backup_unproven_routes = details.unproven_routes;
            }
            Ok(None) => {
                sample.backup_present = false;
                sample.backup_latest_age_secs = 0;
                sample.backup_complete = false;
                sample.backup_completeness = BackupCompleteness::Missing;
                sample.backup_complete_present = false;
                sample.backup_latest_complete_age_secs = 0;
            }
            Err(()) => {
                sample.backup_present = false;
                sample.backup_latest_age_secs = 0;
                sample.backup_complete = false;
                sample.backup_completeness = BackupCompleteness::Missing;
                sample.backup_complete_present = false;
                sample.backup_latest_complete_age_secs = 0;
                sample.had_error = true;
            }
        }
    }
    sample
}

fn walk_storage_root(root: &Path, visited: &mut usize, sample: &mut StorageSample) {
    let mut stack = vec![(root.to_path_buf(), StorageComponent::Other)];
    while let Some((dir, inherited)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            sample.had_error = true;
            continue;
        };
        for entry_res in entries {
            if *visited >= MAX_STORAGE_WALK_ENTRIES {
                return;
            }
            *visited += 1;
            let Ok(entry) = entry_res else {
                sample.had_error = true;
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                sample.had_error = true;
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let component = classify_storage_component(inherited, &name_str);
            if meta.is_dir() {
                stack.push((path, component));
            } else if meta.is_file() {
                let len = meta.len();
                match component {
                    StorageComponent::Authority => {
                        sample.authority_bytes = sample.authority_bytes.saturating_add(len);
                    }
                    StorageComponent::Objects => {
                        sample.objects_bytes = sample.objects_bytes.saturating_add(len);
                    }
                    StorageComponent::Indexes => {
                        sample.indexes_bytes = sample.indexes_bytes.saturating_add(len);
                    }
                    StorageComponent::Other => {
                        sample.other_bytes = sample.other_bytes.saturating_add(len);
                    }
                }
            }
        }
    }
}

fn classify_storage_component(inherited: StorageComponent, name: &str) -> StorageComponent {
    if inherited != StorageComponent::Other {
        return inherited;
    }
    let lower = name.to_ascii_lowercase();
    if lower.contains("authority")
        || lower.ends_with(".fsqlite")
        || lower.ends_with(".fsqlite-wal")
        || lower.ends_with(".fsqlite-shm")
    {
        StorageComponent::Authority
    } else if lower.contains("object") || lower.contains("pack") || lower.contains("fabric") {
        StorageComponent::Objects
    } else if lower.contains("index") || lower.contains("search") || lower.contains("symbol") {
        StorageComponent::Indexes
    } else {
        StorageComponent::Other
    }
}

#[cfg(unix)]
fn sample_volume_space(path: &Path) -> Result<(u64, u64), ()> {
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(());
    }
    let stat = rustix::fs::statvfs(path).map_err(|_| ())?;
    let unit = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    let free = stat.f_bavail.saturating_mul(unit);
    let total = stat.f_blocks.saturating_mul(unit);
    Ok((free, total))
}

#[cfg(not(unix))]
fn sample_volume_space(_path: &Path) -> Result<(u64, u64), ()> {
    Ok((0, 0))
}

fn sample_import_receipts(dir: &Path) -> Result<(u64, u64), ()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(_) => return Err(()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(());
    }
    let entries = fs::read_dir(dir).map_err(|_| ())?;
    let mut ok = 0_u64;
    let mut failed = 0_u64;
    for (count, entry_res) in entries.enumerate() {
        if count >= MAX_IMPORT_RECEIPT_FILES {
            break;
        }
        let Ok(entry) = entry_res else {
            return Err(());
        };
        let path = entry.path();
        let Ok(entry_meta) = fs::symlink_metadata(&path) else {
            return Err(());
        };
        if entry_meta.file_type().is_symlink() || !entry_meta.is_file() {
            continue;
        }
        let Ok(bytes) =
            crate::bounded_file::read_regular_bytes(&path, MAX_RECEIPT_BYTES, "import receipt")
        else {
            failed = failed.saturating_add(1);
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            failed = failed.saturating_add(1);
            continue;
        };
        match classify_import_receipt_text(text) {
            ImportOutcome::Ok => ok = ok.saturating_add(1),
            ImportOutcome::Failed => failed = failed.saturating_add(1),
        }
    }
    Ok((ok, failed))
}

pub(super) fn classify_import_receipt_text(text: &str) -> ImportOutcome {
    let limits = bounded_json::Limits {
        input: MAX_RECEIPT_BYTES,
        ..bounded_json::REQUEST_LIMITS
    };
    let Ok(value) = bounded_json::parse_with(text.as_bytes(), limits) else {
        return ImportOutcome::Failed;
    };
    let Some(obj) = value.object() else {
        return ImportOutcome::Failed;
    };
    let outcome = obj.get("outcome").and_then(bounded_json::Value::text);
    let status = obj.get("status").and_then(bounded_json::Value::text);
    if matches!(outcome, Some("failed" | "refused" | "error"))
        || matches!(status, Some("failed" | "refused" | "error"))
    {
        return ImportOutcome::Failed;
    }
    if matches!(outcome, Some("ok" | "pass" | "committed")) || matches!(status, Some("ok" | "pass"))
    {
        return ImportOutcome::Ok;
    }
    if obj.get("outcome").is_none()
        && obj.get("status").is_none()
        && matches!(
            obj.get("type").and_then(bounded_json::Value::text),
            Some("git_bundle_import" | "import_receipt")
        )
    {
        return ImportOutcome::Ok;
    }
    ImportOutcome::Failed
}

struct BackupReceiptSample {
    latest_age_secs: u64,
    completeness: BackupCompleteness,
    latest_complete_age_secs: Option<u64>,
    restore_drill_status: RestoreDrillStatus,
    failed_routes: Vec<String>,
    unproven_routes: Vec<String>,
}

fn sample_backup_receipt_details(
    path: &Path,
    now_unix: u64,
) -> Result<Option<BackupReceiptSample>, ()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if meta.file_type().is_symlink() {
        return Err(());
    }
    if meta.is_file() {
        return parse_backup_receipt_file(path, &meta, now_unix).map(Some);
    }
    if !meta.is_dir() {
        return Err(());
    }
    let entries = fs::read_dir(path).map_err(|_| ())?;
    let mut newest: Option<(u64, BackupReceiptSample)> = None;
    for (count, entry_res) in entries.enumerate() {
        if count >= MAX_IMPORT_RECEIPT_FILES {
            break;
        }
        let Ok(entry) = entry_res else {
            return Err(());
        };
        let child = entry.path();
        let Ok(child_meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if child_meta.file_type().is_symlink() || !child_meta.is_file() {
            continue;
        }
        if let Ok(parsed) = parse_backup_receipt_file(&child, &child_meta, now_unix) {
            let ts = now_unix.saturating_sub(parsed.latest_age_secs);
            if newest.as_ref().is_none_or(|(best_ts, _)| ts >= *best_ts) {
                newest = Some((ts, parsed));
            }
        }
    }
    Ok(newest.map(|(_, sample)| sample))
}

fn parse_backup_receipt_file(
    path: &Path,
    meta: &fs::Metadata,
    now_unix: u64,
) -> Result<BackupReceiptSample, ()> {
    if let Ok(bytes) =
        crate::bounded_file::read_regular_bytes(path, MAX_RECEIPT_BYTES, "backup receipt")
        && let Ok(parsed) = parse_installation_backup_receipt(&bytes)
    {
        let max_unproven_secs = parsed.max_unproven_days.saturating_mul(86_400).max(1);
        let drill = classify_repository_restore_drills(
            &parsed,
            now_unix,
            if parsed.max_unproven_days == 0 {
                DEFAULT_MAX_UNPROVEN_SECS
            } else {
                max_unproven_secs
            },
        );
        let failed_routes: Vec<String> = drill
            .failed_routes
            .iter()
            .filter_map(|(route, _)| sanitize_route_label(route))
            .collect();
        let unproven_routes: Vec<String> = drill
            .unproven_routes
            .iter()
            .filter_map(|route| sanitize_route_label(route))
            .collect();
        return Ok(BackupReceiptSample {
            latest_age_secs: now_unix.saturating_sub(parsed.created_at_unix),
            completeness: parsed.completeness,
            latest_complete_age_secs: parsed
                .last_complete_created_at_unix
                .map(|ts| now_unix.saturating_sub(ts)),
            restore_drill_status: parsed.restore_drill_status,
            failed_routes,
            unproven_routes,
        });
    }
    // Fallback for damaged/unreadable non-JSON files: report completeness as Unknown
    // and never treat as complete.
    let modified = meta.modified().map_err(|_| ())?;
    let secs = modified
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs();
    Ok(BackupReceiptSample {
        latest_age_secs: now_unix.saturating_sub(secs),
        completeness: BackupCompleteness::Unknown,
        latest_complete_age_secs: None,
        restore_drill_status: RestoreDrillStatus::Unknown,
        failed_routes: Vec::new(),
        unproven_routes: Vec::new(),
    })
}

pub(super) fn is_route(target: &str) -> bool {
    target.split('?').next() == Some(METRICS_PATH)
}

pub(super) struct MetricsRequestContext<'a> {
    pub(super) ingress: &'a Profile,
    pub(super) routes: Option<&'a Profiles>,
    pub(super) metrics: &'a MetricsRegistry,
    pub(super) peer_ip: Option<IpAddr>,
    pub(super) allow_loopback_unauth: bool,
}

/// Serves `GET /metrics` on either the main listener (`allow_loopback_unauth = false`)
/// or the dedicated loopback metrics listener (`allow_loopback_unauth = true`).
///
/// An unauthenticated request from a non-loopback peer is always refused with
/// `401 Unauthorized` before emitting any exposition bytes.
pub(super) fn serve_metrics_request(
    ctx: &MetricsRequestContext<'_>,
    request: &head::Envelope<'_>,
    raw_head: &[u8],
    trailing: &[u8],
    writer: &mut impl Write,
    deadline: &GitDaemonSessionDeadline,
) -> Result<(), Status> {
    let result = (|| -> Result<String, Status> {
        if request.method != "GET" {
            return Err(Status::Method);
        }
        if request.target != METRICS_PATH
            || request.git_protocol.is_some()
            || request.expect_continue
            || !trailing.is_empty()
            || !matches!(
                request.body,
                BodyFraming::Empty | BodyFraming::ContentLength(0)
            )
        {
            return Err(Status::BadRequest);
        }
        if deadline.expired() {
            return Err(Status::Timeout);
        }
        let loopback_allowed =
            ctx.allow_loopback_unauth && ctx.peer_ip.is_some_and(|ip| ip.is_loopback());
        let authorized_routes = if !loopback_allowed {
            let visible = discovery::authenticate_routes(
                ctx.ingress,
                ctx.routes,
                request.authorization(),
                raw_head,
                &mut || !deadline.expired(),
            )?;
            let mut routes_set = BTreeSet::new();
            for (route, profile, principal) in &visible {
                if deadline.expired() {
                    return Err(Status::Timeout);
                }
                profile
                    .source_quota
                    .evaluate(principal)
                    .map_err(|_| Status::RateLimited)?;
                routes_set.insert((*route).to_owned());
            }
            Some(routes_set)
        } else {
            None
        };
        let (pack_hits, pack_misses) = aggregate_pack_cache_stats(ctx.ingress, ctx.routes);
        let joint_budget = aggregate_joint_budget_metrics(ctx.ingress, ctx.routes);
        Ok(ctx.metrics.render_prometheus_with_joint_budget(
            pack_hits,
            pack_misses,
            Some(&joint_budget),
            authorized_routes.as_ref(),
        ))
    })();

    match result {
        Ok(body) => send_metrics_response(
            writer,
            request.version,
            Status::Success,
            "text/plain; version=0.0.4; charset=utf-8",
            &body,
        )
        .map_err(|_| Status::Unavailable),
        Err(status) => {
            ctx.metrics.record_refusal(status);
            let body = format!(
                "{{\"type\":\"metrics_error\",\"schema_version\":1,\"code\":{},\"outcome_unknown\":false}}",
                issues::quote(error_code(status)),
            );
            let _ = send_metrics_response(
                writer,
                request.version,
                status,
                "application/json; charset=utf-8",
                &body,
            );
            Err(status)
        }
    }
}

fn aggregate_pack_cache_stats(ingress: &Profile, routes: Option<&Profiles>) -> (u64, u64) {
    let mut hits = 0_u64;
    let mut misses = 0_u64;
    match routes {
        Some(Profiles::Routed { routes, .. }) => {
            for profile in routes.values() {
                let stats = profile.config.pack_cache_stats();
                hits = hits
                    .saturating_add(stats.compression_hits)
                    .saturating_add(stats.delta_hits);
                misses = misses.saturating_add(stats.misses);
            }
        }
        Some(Profiles::Single(profile)) => {
            let stats = profile.config.pack_cache_stats();
            hits = stats.compression_hits.saturating_add(stats.delta_hits);
            misses = stats.misses;
        }
        None => {
            let stats = ingress.config.pack_cache_stats();
            hits = stats.compression_hits.saturating_add(stats.delta_hits);
            misses = stats.misses;
        }
    }
    (hits, misses)
}

#[derive(Debug, Clone)]
pub(super) struct AggregateJointBudgetMetrics {
    all_conserved: bool,
    slots_total: u64,
    slots_available: u64,
    outstanding_permits: [u64; fgit_resource::SERVICE_CLASS_COUNT],
    queued_waiters: [u64; fgit_resource::SERVICE_CLASS_COUNT],
    oldest_waiter_age_ticks: [u64; fgit_resource::SERVICE_CLASS_COUNT],
    max_observed_wait_ticks: [u64; fgit_resource::SERVICE_CLASS_COUNT],
    completed_total: [u64; fgit_resource::SERVICE_CLASS_COUNT],
    refused_total: [u64; fgit_resource::SERVICE_CLASS_COUNT],
    escalations_total: [u64; fgit_resource::SERVICE_CLASS_COUNT],
}

fn aggregate_joint_budget_metrics(
    ingress: &Profile,
    routes: Option<&Profiles>,
) -> AggregateJointBudgetMetrics {
    let mut unique_roots: BTreeSet<&Path> = BTreeSet::new();
    match routes {
        Some(Profiles::Routed { routes, .. }) => {
            for profile in routes.values() {
                unique_roots.insert(profile.config.storage_root.as_path());
            }
        }
        Some(Profiles::Single(profile)) => {
            unique_roots.insert(profile.config.storage_root.as_path());
        }
        None => {
            unique_roots.insert(ingress.config.storage_root.as_path());
        }
    }
    let mut agg = AggregateJointBudgetMetrics {
        all_conserved: true,
        slots_total: 0,
        slots_available: 0,
        outstanding_permits: [0; fgit_resource::SERVICE_CLASS_COUNT],
        queued_waiters: [0; fgit_resource::SERVICE_CLASS_COUNT],
        oldest_waiter_age_ticks: [0; fgit_resource::SERVICE_CLASS_COUNT],
        max_observed_wait_ticks: [0; fgit_resource::SERVICE_CLASS_COUNT],
        completed_total: [0; fgit_resource::SERVICE_CLASS_COUNT],
        refused_total: [0; fgit_resource::SERVICE_CLASS_COUNT],
        escalations_total: [0; fgit_resource::SERVICE_CLASS_COUNT],
    };
    let default_slots = fgit_resource::JointBudgetProfile::default_node_profile()
        .total_capacity()
        .get(fgit_resource::Grade::FailureDomainSlots);
    for root in unique_roots {
        if let Some(snap) = crate::joint_budget::read_shared_joint_budget_snapshot(root) {
            agg.all_conserved &= snap.pool_conserved;
            agg.slots_total = agg.slots_total.saturating_add(
                snap.total_capacity
                    .get(fgit_resource::Grade::FailureDomainSlots),
            );
            agg.slots_available = agg.slots_available.saturating_add(
                snap.available_capacity
                    .get(fgit_resource::Grade::FailureDomainSlots),
            );
            for class in fgit_resource::ServiceClass::ALL {
                let idx = class.index();
                let c = snap.class(class);
                agg.outstanding_permits[idx] = agg.outstanding_permits[idx].saturating_add(
                    u64::from(c.active_permits)
                        .saturating_add(u64::from(c.ready_unclaimed_permits)),
                );
                agg.queued_waiters[idx] =
                    agg.queued_waiters[idx].saturating_add(u64::from(c.queued_waiters));
                agg.oldest_waiter_age_ticks[idx] =
                    agg.oldest_waiter_age_ticks[idx].max(c.oldest_waiter_age_ticks);
                agg.max_observed_wait_ticks[idx] =
                    agg.max_observed_wait_ticks[idx].max(c.max_observed_wait_ticks);
                agg.completed_total[idx] =
                    agg.completed_total[idx].saturating_add(c.total_completed);
                agg.refused_total[idx] = agg.refused_total[idx].saturating_add(c.total_refused);
                agg.escalations_total[idx] =
                    agg.escalations_total[idx].saturating_add(c.total_escalations);
            }
        } else {
            agg.slots_total = agg.slots_total.saturating_add(default_slots);
            agg.slots_available = agg.slots_available.saturating_add(default_slots);
        }
    }
    agg
}

const fn error_code(status: Status) -> &'static str {
    match status {
        Status::Unauthorized | Status::UnauthorizedMalformedToken => "authentication_required",
        Status::Forbidden => "read_scope_required",
        Status::Method => "method_not_allowed",
        Status::Timeout => "request_timeout",
        Status::RateLimited => "rate_limited",
        Status::Unavailable => "metrics_unavailable",
        _ => "invalid_request",
    }
}

fn send_metrics_response(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    media: &str,
    body: &str,
) -> io::Result<()> {
    let version_str = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let extra = match status {
        Status::Unauthorized | Status::UnauthorizedMalformedToken => {
            "WWW-Authenticate: Bearer realm=\"frankengit\"\r\n"
        }
        Status::RateLimited => "Retry-After: 60\r\n",
        Status::Method => "Allow: GET\r\n",
        _ => "",
    };
    write!(
        writer,
        "{version_str} {}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n{SECURITY_HEADERS}{extra}Connection: close\r\n\r\n{body}",
        status.line(),
        body.len()
    )?;
    writer.flush()
}

/// Dedicated loopback `/metrics` listener thread started when
/// `--metrics-address` is configured, drained cleanly on shutdown.
pub(super) struct MetricsListener {
    bound_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MetricsListener {
    pub(super) fn start(
        listen_addr: SocketAddr,
        profiles: Arc<RwLock<Arc<Profiles>>>,
        metrics: Arc<MetricsRegistry>,
    ) -> Result<Self, io::Error> {
        if !listen_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "metrics listener requires a loopback address",
            ));
        }
        let listener = TcpListener::bind(listen_addr)?;
        let bound_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("fgit-metrics-http".to_owned())
            .spawn(move || {
                while !stop_worker.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let active = Arc::clone(
                                &*profiles
                                    .read()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                            );
                            serve_metrics_tcp_connection(
                                stream,
                                Some(peer.ip()),
                                &active,
                                &metrics,
                            );
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) if crate::is_transient_accept_error(&error) => {
                            metrics.record_transient_accept_error();
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            bound_addr,
            stop,
            handle: Some(handle),
        })
    }

    #[must_use]
    pub(super) const fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub(super) fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MetricsListener {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn serve_metrics_tcp_connection(
    mut stream: TcpStream,
    peer_ip: Option<IpAddr>,
    profiles: &Profiles,
    metrics: &MetricsRegistry,
) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let Ok(mut output) = stream.try_clone() else {
        return;
    };
    let deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let mut reader = DeadlineTcpStream::new(&mut stream, deadline.clone());
    let mut writer = DeadlineTcpStream::new(&mut output, deadline.clone());
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                if buf.len().saturating_add(read) > MAX_METRICS_HEAD_BYTES {
                    let _ = send_metrics_response(
                        &mut writer,
                        HttpVersion::Http11,
                        Status::HeaderTooLarge,
                        "application/json; charset=utf-8",
                        "{\"type\":\"metrics_error\",\"schema_version\":1,\"code\":\"invalid_request\",\"outcome_unknown\":false}",
                    );
                    metrics.record_refusal(Status::HeaderTooLarge);
                    metrics.record_request(ServiceClass::Metrics, RequestOutcome::Refused);
                    return;
                }
                buf.extend_from_slice(&chunk[..read]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let limits = HttpLimits::default();
    let Ok(Some(envelope)) = head::parse(&buf, limits) else {
        let _ = send_metrics_response(
            &mut writer,
            HttpVersion::Http11,
            Status::BadRequest,
            "application/json; charset=utf-8",
            "{\"type\":\"metrics_error\",\"schema_version\":1,\"code\":\"invalid_request\",\"outcome_unknown\":false}",
        );
        metrics.record_refusal(Status::BadRequest);
        metrics.record_request(ServiceClass::Metrics, RequestOutcome::Refused);
        return;
    };
    let ctx = MetricsRequestContext {
        ingress: profiles.first(),
        routes: Some(profiles),
        metrics,
        peer_ip,
        allow_loopback_unauth: true,
    };
    let outcome = serve_metrics_request(
        &ctx,
        &envelope,
        &buf[..envelope.consumed],
        &buf[envelope.consumed..],
        &mut writer,
        &deadline,
    );
    let metric_outcome = if outcome.is_ok() {
        RequestOutcome::Ok
    } else {
        RequestOutcome::Refused
    };
    metrics.record_request(ServiceClass::Metrics, metric_outcome);
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
