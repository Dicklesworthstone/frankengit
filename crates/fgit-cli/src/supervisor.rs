//! Hosted placement supervisor subcommand (`fg supervise`, `frankengit-epic-zy8q.44`).
//!
//! Manages an operator-owned pool of loopback `fg serve-http` listeners on one
//! host: deterministic account-to-listener placement (dedicated vs shared pools),
//! atomic private catalog/credential/dispatch writes, Linux OS resource limits
//! (`prlimit64`), zero-downtime live catalog reload OR isolated per-listener
//! restart, automatic crash recovery, fail-closed child reaping on cancellation,
//! and whole-host placement rebuild from canonical repository roots.
//!
//! Placement is strictly a non-authoritative routing hint (`AGENTS.md` §5.1).

pub mod files;
pub mod limits;
pub mod placement;
pub mod runtime;

#[cfg(test)]
mod tests;

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use fgit_node::smart_http::server::CatalogResidencyPolicy;
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};

use crate::publication_support::quote;
use files::{CredentialGrantRow, render_credentials_v1};
use placement::{
    DEFAULT_LISTENER_IN_FLIGHT, IsolationClass, MAX_LISTENER_IN_FLIGHT, MAX_ROUTES_PER_LISTENER,
    OsResourceLimits, SupervisorSpec, parse_services, rebuild_spec_from_roots,
};
use runtime::{SupervisorConfig, SupervisorRuntime, UpdateMode};

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(value) => value,
    None => concat!("fgit-cli/", env!("CARGO_PKG_VERSION")),
};

const USAGE: &str = "usage:
  fg supervise plan --spec <file> [--max-shared-routes <1..64>]
  fg supervise run --spec <file> --state-dir <private-dir> --dispatch-file <path>
    --stop-file <absent-path> [--reconcile-file <absent-path>]
    [--fg-bin <path>] [--update-mode reload|restart]
    [--poll-ms <10..5000>] [--startup-timeout-secs <1..300>]
    [--drain-timeout-secs <1..300>] [--reload-timeout-secs <1..300>]
    [--session-timeout-secs <1..3600>]
    [--route-idle-timeout-secs <1..86400>] [--max-resident-routes <1..64>] [--max-concurrent-opens <1..16>]
    [--rlimit-memory-mib <64..1048576>] [--rlimit-nofile <64..1048576>] [--rlimit-nproc <8..1048576>]
  fg supervise rebuild --accounts-root <dir> --output-spec <file>
    [--default-isolation dedicated|shared] [--services <services>] [--max-in-flight <1..16>]
  fg supervise write-credentials --output <file> --tenant <hex> --repo <hex>
    --incarnation <hex> [--grant <sha256>:<principal_hex>:<scopes> ...]

Placement is an operator routing hint and holds no repository authority (AGENTS.md §5.1).
Per-repository idle eviction is opt-in and forwarded to every managed `fg serve-http` listener
whenever any of `--route-idle-timeout-secs`, `--max-resident-routes`, or `--max-concurrent-opens`
is specified. Account and repository names are immutable (frankengit-b5ph Option C).
See docs/HOSTED_PLACEMENT_TOPOLOGY.md.";

/// Structured NDJSON audit/telemetry record emitted on stderr for every supervisor event.
///
/// Always carries every required schema field:
/// `sha, account_id, listener_id, port, routes, event, in_flight, rss_bytes,
///  drain_ms, p50_ms, p99_ms, failed_requests, outcome, refusal_cause`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupervisorLogRecord<'a> {
    pub account_id: &'a str,
    pub listener_id: &'a str,
    pub port: u16,
    pub routes: usize,
    pub event: &'a str,
    pub in_flight: u64,
    pub rss_bytes: u64,
    pub drain_ms: u64,
    pub p50_ms: u64,
    pub p99_ms: u64,
    pub failed_requests: u64,
    pub outcome: &'a str,
    pub refusal_cause: Option<&'a str>,
}

impl<'a> SupervisorLogRecord<'a> {
    #[must_use]
    pub const fn info(
        account_id: &'a str,
        listener_id: &'a str,
        port: u16,
        routes: usize,
        event: &'a str,
    ) -> Self {
        Self {
            account_id,
            listener_id,
            port,
            routes,
            event,
            in_flight: 0,
            rss_bytes: 0,
            drain_ms: 0,
            p50_ms: 0,
            p99_ms: 0,
            failed_requests: 0,
            outcome: "ok",
            refusal_cause: None,
        }
    }

    #[must_use]
    pub const fn refused(
        account_id: &'a str,
        listener_id: &'a str,
        port: u16,
        routes: usize,
        event: &'a str,
        cause: &'a str,
    ) -> Self {
        Self {
            account_id,
            listener_id,
            port,
            routes,
            event,
            in_flight: 0,
            rss_bytes: 0,
            drain_ms: 0,
            p50_ms: 0,
            p99_ms: 0,
            failed_requests: 0,
            outcome: "refused",
            refusal_cause: Some(cause),
        }
    }

    /// Format one complete NDJSON line.
    #[must_use]
    pub fn to_ndjson(&self) -> String {
        let refusal = match self.refusal_cause {
            Some(cause) => quote(cause),
            None => "null".to_owned(),
        };
        format!(
            concat!(
                "{{\"schema\":\"frankengit.hosted-supervisor-log.v1\",\"schema_version\":1,",
                "\"sha\":{},\"account_id\":{},\"listener_id\":{},\"port\":{},\"routes\":{},",
                "\"event\":{},\"in_flight\":{},\"rss_bytes\":{},\"drain_ms\":{},",
                "\"p50_ms\":{},\"p99_ms\":{},\"failed_requests\":{},\"outcome\":{},\"refusal_cause\":{}}}"
            ),
            quote(BUILD_SHA),
            quote(self.account_id),
            quote(self.listener_id),
            self.port,
            self.routes,
            quote(self.event),
            self.in_flight,
            self.rss_bytes,
            self.drain_ms,
            self.p50_ms,
            self.p99_ms,
            self.failed_requests,
            quote(self.outcome),
            refusal,
        )
    }
}

pub fn emit_supervisor_log(record: &SupervisorLogRecord<'_>) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{}", record.to_ndjson());
    let _ = stderr.flush();
}

/// CLI entrypoint for `fg supervise <plan|run|rebuild> ...`.
pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h" | "help") {
        println!("{USAGE}");
        return Ok(0);
    }
    match args[0].as_str() {
        "plan" => run_plan(&args[1..]),
        "run" => run_supervisor(&args[1..]),
        "rebuild" => run_rebuild(&args[1..]),
        "write-credentials" => run_write_credentials(&args[1..]),
        other => Err(format!("unknown supervise subcommand {other:?}\n{USAGE}")),
    }
}

fn run_plan(args: &[String]) -> Result<u8, String> {
    let mut spec_path: Option<PathBuf> = None;
    let mut max_shared_override: Option<usize> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--spec" => {
                idx += 1;
                let value = args.get(idx).ok_or("--spec requires a path")?;
                spec_path = Some(PathBuf::from(value));
            }
            "--max-shared-routes" => {
                idx += 1;
                let value = args.get(idx).ok_or("--max-shared-routes requires 1..=64")?;
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-shared-routes {value:?}"))?;
                if parsed == 0 || parsed > MAX_ROUTES_PER_LISTENER {
                    return Err(format!(
                        "--max-shared-routes must be in 1..={MAX_ROUTES_PER_LISTENER}"
                    ));
                }
                max_shared_override = Some(parsed);
            }
            other => return Err(format!("unknown supervise plan option {other:?}")),
        }
        idx += 1;
    }
    let path = spec_path.ok_or("--spec is required")?;
    let text = runtime::read_bounded_spec_file(&path)?;
    let mut spec = SupervisorSpec::parse_text(&text).map_err(|e| e.to_string())?;
    if let Some(cap) = max_shared_override {
        spec.max_routes_per_shared_listener = cap;
    }
    let plan = spec
        .plan(OsResourceLimits::default())
        .map_err(|e| e.to_string())?;

    let mut out = String::from(
        "{\"type\":\"supervisor_plan\",\"schema_version\":1,\"authority\":\"hint_only\",\"listeners\":[",
    );
    for (i, listener) in plan.listeners.values().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "{{\"listener_id\":{},\"isolation\":{},\"requested_port\":{},\"max_in_flight\":{},\"routes\":{},\"accounts\":[",
                quote(&listener.listener_id),
                quote(listener.isolation.as_str()),
                listener.requested_port,
                listener.max_in_flight,
                listener.routes.len(),
            ),
        );
        for (a_idx, acct) in listener.accounts.iter().enumerate() {
            if a_idx > 0 {
                out.push(',');
            }
            out.push_str(&quote(acct));
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    println!("{out}");
    Ok(0)
}

fn parse_run_config(args: &[String]) -> Result<SupervisorConfig, String> {
    let mut spec_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut dispatch_file: Option<PathBuf> = None;
    let mut stop_file: Option<PathBuf> = None;
    let mut reconcile_file: Option<PathBuf> = None;
    let mut fg_bin: Option<PathBuf> = None;
    let mut update_mode = UpdateMode::Reload;
    let mut poll_ms: u64 = 50;
    let mut startup_timeout_secs: u64 = 30;
    let mut drain_timeout_secs: u64 = 30;
    let mut reload_timeout_secs: u64 = 15;
    let mut session_timeout_secs: Option<u64> = None;
    let mut route_idle_timeout_secs: Option<u64> = None;
    let mut max_resident_routes: Option<usize> = None;
    let mut max_concurrent_opens: Option<usize> = None;
    let mut default_limits = OsResourceLimits::default();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        let value = args
            .get(idx)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        idx += 1;
        match flag {
            "--spec" => spec_path = Some(PathBuf::from(value)),
            "--state-dir" => state_dir = Some(PathBuf::from(value)),
            "--dispatch-file" => dispatch_file = Some(PathBuf::from(value)),
            "--stop-file" => stop_file = Some(PathBuf::from(value)),
            "--reconcile-file" => reconcile_file = Some(PathBuf::from(value)),
            "--fg-bin" => fg_bin = Some(PathBuf::from(value)),
            "--update-mode" => update_mode = UpdateMode::parse(value)?,
            "--poll-ms" => {
                poll_ms = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --poll-ms {value:?}"))?;
                if !(10..=5000).contains(&poll_ms) {
                    return Err("--poll-ms must be in 10..=5000".into());
                }
            }
            "--startup-timeout-secs" => {
                startup_timeout_secs = parse_bounded_secs(flag, value, 1, 300)?;
            }
            "--drain-timeout-secs" => {
                drain_timeout_secs = parse_bounded_secs(flag, value, 1, 300)?;
            }
            "--reload-timeout-secs" => {
                reload_timeout_secs = parse_bounded_secs(flag, value, 1, 300)?;
            }
            "--session-timeout-secs" => {
                session_timeout_secs = Some(parse_bounded_secs(flag, value, 1, 3600)?);
            }
            "--route-idle-timeout-secs" => {
                if route_idle_timeout_secs.is_some() {
                    return Err("duplicate --route-idle-timeout-secs".into());
                }
                route_idle_timeout_secs = Some(parse_bounded_secs(flag, value, 1, 86_400)?);
            }
            "--max-resident-routes" => {
                if max_resident_routes.is_some() {
                    return Err("duplicate --max-resident-routes".into());
                }
                let parsed = parse_bounded_secs(flag, value, 1, MAX_ROUTES_PER_LISTENER as u64)?;
                max_resident_routes = Some(
                    usize::try_from(parsed)
                        .map_err(|_| format!("--max-resident-routes out of range: {value:?}"))?,
                );
            }
            "--max-concurrent-opens" => {
                if max_concurrent_opens.is_some() {
                    return Err("duplicate --max-concurrent-opens".into());
                }
                let parsed = parse_bounded_secs(flag, value, 1, u64::from(MAX_LISTENER_IN_FLIGHT))?;
                max_concurrent_opens = Some(
                    usize::try_from(parsed)
                        .map_err(|_| format!("--max-concurrent-opens out of range: {value:?}"))?,
                );
            }
            "--rlimit-memory-mib" => {
                let mib = parse_bounded_secs(flag, value, 64, 1_048_576)?;
                default_limits.memory_bytes = Some(mib.saturating_mul(1024 * 1024));
            }
            "--rlimit-nofile" => {
                default_limits.max_open_files =
                    Some(parse_bounded_secs(flag, value, 64, 1_048_576)?);
            }
            "--rlimit-nproc" => {
                default_limits.max_processes = Some(parse_bounded_secs(flag, value, 8, 1_048_576)?);
            }
            other => return Err(format!("unknown supervise run option {other:?}")),
        }
    }

    default_limits.validate().map_err(|e| e.to_string())?;
    let fg_bin = match fg_bin {
        Some(path) => path,
        None => {
            std::env::current_exe().map_err(|e| format!("cannot locate current fg binary: {e}"))?
        }
    };
    let stop_file = stop_file.ok_or("--stop-file is required")?;
    if let Some(ref rec) = reconcile_file
        && rec == &stop_file
    {
        return Err("--reconcile-file must be distinct from --stop-file".into());
    }
    let residency = if route_idle_timeout_secs.is_some()
        || max_resident_routes.is_some()
        || max_concurrent_opens.is_some()
    {
        Some(
            CatalogResidencyPolicy::try_new(
                max_resident_routes.unwrap_or(16),
                Duration::from_secs(route_idle_timeout_secs.unwrap_or(300)),
                max_concurrent_opens.unwrap_or(4),
            )
            .map_err(str::to_owned)?,
        )
    } else {
        None
    };
    Ok(SupervisorConfig {
        fg_bin,
        spec_path: spec_path.ok_or("--spec is required")?,
        state_dir: state_dir.ok_or("--state-dir is required")?,
        dispatch_file: dispatch_file.ok_or("--dispatch-file is required")?,
        stop_file,
        reconcile_file,
        update_mode,
        default_limits,
        poll_interval: Duration::from_millis(poll_ms),
        startup_timeout: Duration::from_secs(startup_timeout_secs),
        drain_timeout: Duration::from_secs(drain_timeout_secs),
        reload_timeout: Duration::from_secs(reload_timeout_secs),
        session_timeout_secs,
        residency,
    })
}

fn run_supervisor(args: &[String]) -> Result<u8, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    let config = parse_run_config(args)?;
    let runtime = SupervisorRuntime::start(config)?;
    runtime.run_until_stopped()?;
    Ok(0)
}

fn run_rebuild(args: &[String]) -> Result<u8, String> {
    let mut accounts_root: Option<PathBuf> = None;
    let mut output_spec: Option<PathBuf> = None;
    let mut default_isolation = IsolationClass::Dedicated;
    let mut services = parse_services("receive,outcomes").map_err(|e| e.to_string())?;
    let mut max_in_flight = DEFAULT_LISTENER_IN_FLIGHT;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "--accounts-root" => {
                idx += 1;
                let value = args
                    .get(idx)
                    .ok_or("--accounts-root requires a directory")?;
                accounts_root = Some(PathBuf::from(value));
            }
            "--output-spec" => {
                idx += 1;
                let value = args.get(idx).ok_or("--output-spec requires a path")?;
                output_spec = Some(PathBuf::from(value));
            }
            "--default-isolation" => {
                idx += 1;
                let value = args
                    .get(idx)
                    .ok_or("--default-isolation requires dedicated|shared")?;
                default_isolation = IsolationClass::parse(value).map_err(|e| e.to_string())?;
            }
            "--services" => {
                idx += 1;
                let value = args.get(idx).ok_or("--services requires a service list")?;
                services = parse_services(value).map_err(|e| e.to_string())?;
            }
            "--max-in-flight" => {
                idx += 1;
                let value = args.get(idx).ok_or("--max-in-flight requires 1..=16")?;
                let parsed = value
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --max-in-flight {value:?}"))?;
                if parsed == 0 || parsed > MAX_LISTENER_IN_FLIGHT {
                    return Err(format!(
                        "--max-in-flight must be in 1..={MAX_LISTENER_IN_FLIGHT}"
                    ));
                }
                max_in_flight = parsed;
            }
            other => return Err(format!("unknown supervise rebuild option {other:?}")),
        }
        idx += 1;
    }

    let root = accounts_root.ok_or("--accounts-root is required")?;
    let output = output_spec.ok_or("--output-spec is required")?;
    let spec = rebuild_spec_from_roots(&root, default_isolation, services, max_in_flight)
        .map_err(|e| e.to_string())?;
    let rendered = spec.render_text();
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create output dir {}: {e}", parent.display()))?;
    }
    files::write_private_file_atomic(&output, rendered.as_bytes())
        .map_err(|e| format!("cannot write rebuilt spec {}: {e}", output.display()))?;

    let total_repos: usize = spec.accounts.values().map(|a| a.repositories.len()).sum();
    println!(
        "{{\"type\":\"supervisor_rebuilt\",\"schema_version\":1,\"authority\":\"hint_only\",\"accounts\":{},\"repositories\":{},\"output_spec\":{}}}",
        spec.accounts.len(),
        total_repos,
        quote(&output.display().to_string()),
    );
    Ok(0)
}

fn parse_bounded_secs(flag: &str, raw: &str, min: u64, max: u64) -> Result<u64, String> {
    let val = raw
        .parse::<u64>()
        .map_err(|_| format!("invalid {flag} value {raw:?}"))?;
    if !(min..=max).contains(&val) {
        return Err(format!("{flag} must be in {min}..={max}"));
    }
    Ok(val)
}

fn run_write_credentials(args: &[String]) -> Result<u8, String> {
    let mut output: Option<PathBuf> = None;
    let mut tenant: Option<TenantId> = None;
    let mut repo: Option<RepositoryId> = None;
    let mut incarnation: Option<RepositoryIncarnationId> = None;
    let mut grants: Vec<CredentialGrantRow> = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        if flag == "--help" || flag == "-h" {
            println!("{USAGE}");
            return Ok(0);
        }
        idx += 1;
        let value = args
            .get(idx)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        idx += 1;
        match flag {
            "--output" => output = Some(PathBuf::from(value)),
            "--tenant" => {
                tenant = Some(
                    TenantId::from_hex(value).map_err(|_| format!("invalid --tenant {value:?}"))?,
                );
            }
            "--repo" => {
                repo = Some(
                    RepositoryId::from_hex(value)
                        .map_err(|_| format!("invalid --repo {value:?}"))?,
                );
            }
            "--incarnation" => {
                incarnation = Some(
                    RepositoryIncarnationId::from_hex(value)
                        .map_err(|_| format!("invalid --incarnation {value:?}"))?,
                );
            }
            "--grant" => {
                let mut parts = value.splitn(3, ':');
                let hash = parts
                    .next()
                    .ok_or("grant requires <sha256>:<principal>:<scopes>")?;
                let princ_raw = parts
                    .next()
                    .ok_or("grant requires <sha256>:<principal>:<scopes>")?;
                let scopes = parts
                    .next()
                    .ok_or("grant requires <sha256>:<principal>:<scopes>")?;
                let principal_id = PrincipalId::from_hex(princ_raw)
                    .map_err(|_| format!("invalid grant principal {princ_raw:?}"))?;
                grants.push(CredentialGrantRow {
                    token_sha256_hex: hash.to_owned(),
                    principal_id,
                    scopes: scopes.to_owned(),
                });
            }
            other => return Err(format!("unknown write-credentials option {other:?}")),
        }
    }

    let output_path = output.ok_or("--output is required")?;
    let body = render_credentials_v1(
        tenant.ok_or("--tenant is required")?,
        repo.ok_or("--repo is required")?,
        incarnation.ok_or("--incarnation is required")?,
        &grants,
    )
    .map_err(|e| e.to_string())?;
    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        files::ensure_private_dir(parent)
            .map_err(|e| format!("cannot prepare credentials parent dir: {e}"))?;
    }
    files::write_private_file_atomic(&output_path, body.as_bytes())
        .map_err(|e| format!("cannot write credentials {}: {e}", output_path.display()))?;
    println!(
        "{{\"type\":\"supervisor_credentials_written\",\"schema_version\":1,\"output\":{},\"grants\":{}}}",
        quote(&output_path.display().to_string()),
        grants.len(),
    );
    Ok(0)
}
