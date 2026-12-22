//! Display-only support entitlement CLI (`fg entitlement show`) and
//! installation check mode (`fg doctor --installation`).
//!
//! `frankengit-epic-zy8q.65`: the entitlement file never enables or disables
//! features, never blocks upgrades or readiness, and never contacts any server.
//! Production commands always use [`SupportEntitlementVerifier::pinned`] with
//! zero flag or environment variable to substitute the pinned root key.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fgit_identity::entitlement::{
    MAX_ENTITLEMENT_FILE_BYTES, SupportEntitlementReport, SupportEntitlementVerifier, json_quote,
};

use crate::bounded_file::{read_private_regular_bytes_if_present, read_regular_bytes_if_present};
use crate::installation_doctor::{
    DoctorCheckStatus, InstallationConfig, OperationalDoctorCheck, evaluate_operational_checks,
    parse_installation_conf,
};

const MAX_INSTALLATION_CONF_BYTES: usize = 64 * 1024;
const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(value) => value,
    None => concat!("fgit-cli/", env!("CARGO_PKG_VERSION")),
};

const ENTITLEMENT_USAGE: &str = "usage:\n\
  fg entitlement show <file> [--json]\n\n\
Verifies and displays a signed frankengit-entitlement-v1 file offline.\n\
Display-only: never modifies repository, serving, or upgrade behaviour.";

const INSTALLATION_DOCTOR_USAGE: &str = "usage:\n\
  fg doctor --installation <config-dir> [--json]\n\n\
Inspects a single-node FrankenGit installation configuration directory.\n\
Runs the display-only support entitlement check and all seven operational\n\
single-node checks (binary manifest checksum, storage-root permissions,\n\
credential file modes, catalog validity, listener bind profile, data-volume\n\
free space, and latest backup receipt age).";

/// Result of running `fg doctor --installation <config-dir>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallationDoctorReport {
    /// Canonical or supplied configuration directory path.
    pub config_dir: PathBuf,
    /// Optional entitlement file path resolved from configuration, if any.
    pub entitlement_path: Option<PathBuf>,
    /// Display-only support entitlement verification report.
    pub entitlement: SupportEntitlementReport,
    /// Operational single-node installation checks (`frankengit-epic-zy8q.57`).
    pub operational_checks: Vec<OperationalDoctorCheck>,
}

impl InstallationDoctorReport {
    /// Returns `true` iff any operational check failed. Display-only
    /// entitlement status never affects this outcome.
    #[must_use]
    pub fn has_operational_failures(&self) -> bool {
        self.operational_checks
            .iter()
            .any(|check| check.status == DoctorCheckStatus::Fail)
    }

    /// Looks up one operational check by its stable identifier.
    #[must_use]
    pub fn operational_check(&self, id: &str) -> Option<&OperationalDoctorCheck> {
        self.operational_checks.iter().find(|check| check.id == id)
    }

    /// Formats the extensible `installation_doctor` JSON output combining the
    /// display-only entitlement check and all operational packaging checks.
    #[must_use]
    pub fn to_json(&self) -> String {
        let overall = if self.has_operational_failures() {
            "failed"
        } else {
            "ok"
        };
        let mut out = String::from("{\"type\":\"installation_doctor\",\"schema_version\":1");
        out.push_str(",\"config_dir\":");
        out.push_str(&json_quote(&self.config_dir.display().to_string()));
        out.push_str(",\"overall_status\":");
        out.push_str(&json_quote(overall));
        out.push_str(",\"entitlement_path\":");
        match &self.entitlement_path {
            Some(path) => out.push_str(&json_quote(&path.display().to_string())),
            None => out.push_str("null"),
        }
        out.push_str(",\"display_only_entitlement\":true");
        out.push_str(
            ",\"checks\":[{\"id\":\"installation_entitlement\",\"kind\":\"display_only\",\"outcome\":\"ok\",\"entitlement\":",
        );
        out.push_str(&self.entitlement.to_json());
        out.push('}');
        for check in &self.operational_checks {
            out.push(',');
            out.push_str(&check.to_json());
        }
        out.push_str("]}");
        out
    }

    /// Formats a human-readable report for terminal output.
    #[must_use]
    pub fn to_human_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "installation_config_dir: {}",
            self.config_dir.display()
        ));
        if let Some(path) = &self.entitlement_path {
            lines.push(format!("entitlement_file: {}", path.display()));
        } else {
            lines.push("entitlement_file: (none)".to_owned());
        }
        lines.push("check[installation_entitlement]: ok (display-only)".to_owned());
        lines.push(self.entitlement.to_human_text());
        for check in &self.operational_checks {
            lines.push(check.to_human_line());
        }
        lines.join("\n")
    }
}

/// Entrypoint for `fg entitlement ...`.
///
/// # Errors
///
/// Returns a usage or argument refusal if arguments are invalid.
pub fn run_entitlement(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] {
        println!("{}", crate::program_name::format_usage(ENTITLEMENT_USAGE));
        return Ok(0);
    }
    if args[0] != "show" {
        return Err(ENTITLEMENT_USAGE.to_owned());
    }
    let mut file: Option<&str> = None;
    let mut json = false;
    for arg in &args[1..] {
        if arg == "--json" {
            if json {
                return Err("duplicate --json flag".to_owned());
            }
            json = true;
        } else if arg == "--help" {
            println!("{}", crate::program_name::format_usage(ENTITLEMENT_USAGE));
            return Ok(0);
        } else if arg.starts_with('-') {
            return Err(format!("unknown option {arg:?}\n{ENTITLEMENT_USAGE}"));
        } else if file.replace(arg.as_str()).is_some() {
            return Err(format!(
                "unexpected extra argument {arg:?}\n{ENTITLEMENT_USAGE}"
            ));
        }
    }
    let path = file.ok_or_else(|| ENTITLEMENT_USAGE.to_owned())?;
    if path.is_empty() {
        return Err("entitlement file path must not be empty".to_owned());
    }
    let verifier = SupportEntitlementVerifier::pinned();
    let report = inspect_entitlement_file(Path::new(path), &verifier, current_unix_seconds());
    eprintln!("{}", report.to_log_json(BUILD_SHA, "cli_show", "displayed"));
    if json {
        println!("{}", report.to_json());
    } else {
        println!("{}", report.to_human_text());
    }
    Ok(0)
}

/// Entrypoint for `fg doctor --installation <config-dir> [--json]`.
///
/// # Errors
///
/// Returns an actionable error if arguments are invalid or `<config-dir>` is
/// not a readable directory / `installation.conf` is syntactically invalid.
pub fn run_installation_doctor(args: &[String]) -> Result<u8, String> {
    let mut config_dir: Option<&str> = None;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--help" => {
                println!(
                    "{}",
                    crate::program_name::format_usage(INSTALLATION_DOCTOR_USAGE)
                );
                return Ok(0);
            }
            "--json" => {
                if json {
                    return Err("duplicate --json flag".to_owned());
                }
                json = true;
                index += 1;
            }
            "--installation" => {
                let value = args.get(index + 1).ok_or_else(|| {
                    format!("missing directory for --installation\n{INSTALLATION_DOCTOR_USAGE}")
                })?;
                if value.is_empty() || value.starts_with('-') {
                    return Err(format!(
                        "invalid directory {value:?} for --installation\n{INSTALLATION_DOCTOR_USAGE}"
                    ));
                }
                if config_dir.replace(value.as_str()).is_some() {
                    return Err("duplicate --installation flag".to_owned());
                }
                index += 2;
            }
            _ => {
                return Err(format!(
                    "unknown option or argument {arg:?}\n{INSTALLATION_DOCTOR_USAGE}"
                ));
            }
        }
    }
    let dir = config_dir.ok_or_else(|| INSTALLATION_DOCTOR_USAGE.to_owned())?;
    let verifier = SupportEntitlementVerifier::pinned();
    let report = inspect_installation_dir(Path::new(dir), &verifier, current_unix_seconds())?;
    eprintln!(
        "{}",
        report
            .entitlement
            .to_log_json(BUILD_SHA, "doctor_installation", "displayed")
    );
    for check in &report.operational_checks {
        check.emit_stderr_log();
    }
    if json {
        println!("{}", report.to_json());
    } else {
        println!("{}", report.to_human_text());
    }
    Ok(u8::from(report.has_operational_failures()))
}

/// Inspects a single entitlement file path under strict private-file (`0600`)
/// and 64 KiB bounds using the supplied verifier and clock.
#[must_use]
pub fn inspect_entitlement_file(
    path: &Path,
    verifier: &SupportEntitlementVerifier,
    now_unix_secs: u64,
) -> SupportEntitlementReport {
    let started = Instant::now();
    match read_private_regular_bytes_if_present(
        path,
        MAX_ENTITLEMENT_FILE_BYTES,
        "entitlement file",
    ) {
        Ok(None) => verifier.report_absent(elapsed_ms(started)),
        Ok(Some(bytes)) => verifier.verify_bytes(Some(&bytes), now_unix_secs, elapsed_ms(started)),
        Err(error) => verifier.report_malformed(error, None, elapsed_ms(started)),
    }
}

/// Inspects an installation configuration directory (`fg doctor --installation`).
///
/// Reads optional `<config-dir>/installation.conf` (line-oriented `key = value`,
/// `#` comments). If `entitlement_file = <path>` is set, inspects that path
/// (resolving relative paths against `config_dir`). Otherwise, if
/// `<config-dir>/entitlement.json` exists, inspects it; otherwise reports
/// `absent`.
///
/// # Errors
///
/// Returns an error if `config_dir` is not an existing non-symlink directory or
/// if `installation.conf` exists and cannot be read or parsed cleanly.
pub fn inspect_installation_dir(
    config_dir: &Path,
    verifier: &SupportEntitlementVerifier,
    now_unix_secs: u64,
) -> Result<InstallationDoctorReport, String> {
    let meta = fs::symlink_metadata(config_dir)
        .map_err(|error| format!("cannot inspect installation config dir: {error}"))?;
    if !meta.is_dir() {
        return Err(
            "installation config path must be an existing directory, not a symlink or file"
                .to_owned(),
        );
    }
    let conf_path = config_dir.join("installation.conf");
    let config = match read_regular_bytes_if_present(
        &conf_path,
        MAX_INSTALLATION_CONF_BYTES,
        "installation.conf",
    )? {
        Some(bytes) => parse_installation_conf(&bytes, config_dir)?,
        None => InstallationConfig::default(),
    };
    let operational_checks = evaluate_operational_checks(config_dir, &config, now_unix_secs);

    let entitlement_path = if let Some(path) = config.entitlement_file {
        Some(path)
    } else {
        let default_path = config_dir.join("entitlement.json");
        match fs::symlink_metadata(&default_path) {
            Ok(_) => Some(default_path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Ok(InstallationDoctorReport {
                    config_dir: config_dir.to_path_buf(),
                    entitlement_path: Some(default_path),
                    entitlement: verifier.report_malformed(
                        format!("cannot inspect default entitlement file: {error}"),
                        None,
                        0,
                    ),
                    operational_checks,
                });
            }
        }
    };

    let entitlement = match &entitlement_path {
        Some(path) => inspect_entitlement_file(path, verifier, now_unix_secs),
        None => verifier.report_absent(0),
    };

    Ok(InstallationDoctorReport {
        config_dir: config_dir.to_path_buf(),
        entitlement_path,
        entitlement,
        operational_checks,
    })
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
