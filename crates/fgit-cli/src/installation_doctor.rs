//! Operational single-node installation checks for `fg doctor --installation`
//! (`frankengit-epic-zy8q.57`).
//!
//! Complements the display-only support entitlement check in
//! [`crate::entitlement`] by verifying:
//! 1. `binary_manifest_checksum`: installed `fg` binary version & SHA-256
//!    against a signed `fgit-release` manifest (`SignedReleaseManifest`).
//! 2. `storage_root_permissions`: data volume directory existence, non-symlink,
//!    owner, and safe POSIX mode (`0700`/`0750`).
//! 3. `credential_file_modes`: mode `0600` non-symlink checks across every
//!    catalog credential file, setup token file, and optional SSH host key.
//! 4. `catalog_validity`: validates the HTTP repository catalog via the exact
//!    shared [`crate::http_catalog::parse_http_catalog`] validator.
//! 5. `listener_bind_profile`: verifies numeric loopback bind (or explicitly
//!    configured `0600` trusted-proxy profile).
//! 6. `data_volume_free_space`: queries available bytes via `rustix::fs::statvfs`
//!    (`DEP-118`, pure integer arithmetic) against `min_free_bytes`.
//! 7. `latest_backup_receipt_age`: reads the latest backup receipt's
//!    `created_at_unix` / `timestamp_unix` and checks against `max_backup_age_secs`.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fgit_identity::entitlement::json_quote;
use fgit_node::HttpTrustedProxyProfile;
use fgit_node::source_retrieval::backup::installation_receipt::{
    BackupCompleteness, DEFAULT_MAX_UNPROVEN_SECS, classify_repository_restore_drills,
    parse_installation_backup_receipt,
};

use crate::bounded_file::{read_private_regular_bytes, read_regular_bytes};
use crate::http_catalog::{HttpCatalogRecord, MAX_HTTP_CATALOG_BYTES, parse_http_catalog};
use crate::release_rc_commands::{
    PackagingLogEvent, emit_log, verify_binary_against_signed_manifest,
};

const MAX_ENV_FILE_BYTES: usize = 64 * 1024;
const MAX_BACKUP_RECEIPT_BYTES: usize = 256 * 1024;
const DEFAULT_MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;
const DEFAULT_MAX_BACKUP_AGE_SECS: u64 = 90_000;
const MAX_BACKUP_FUTURE_SKEW_SECS: u64 = 300;

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(value) => value,
    None => concat!("fgit-cli/", env!("CARGO_PKG_VERSION")),
};

/// Parsed operational keys from `<config-dir>/installation.conf`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InstallationConfig {
    pub has_operational_keys: bool,
    pub entitlement_file: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub catalog_file: Option<PathBuf>,
    pub env_file: Option<PathBuf>,
    pub listen_address: Option<String>,
    pub trusted_proxy_profile: Option<PathBuf>,
    pub backup_receipt_file: Option<PathBuf>,
    pub max_backup_age_secs: u64,
    pub max_restore_drill_age_secs: u64,
    pub min_free_bytes: u64,
    pub expected_uid: Option<u32>,
    pub setup_token_file: Option<PathBuf>,
    pub ssh_host_key_file: Option<PathBuf>,
    pub artifact_manifest_file: Option<PathBuf>,
    pub artifact_manifest_pubkey: Option<PathBuf>,
    pub binary_path: Option<PathBuf>,
    pub binary_asset_path: Option<String>,
}

/// Typed status for one operational installation doctor check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DoctorCheckStatus {
    Pass,
    Fail,
    NotConfigured,
}

impl DoctorCheckStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::NotConfigured => "not_configured",
        }
    }

    #[must_use]
    pub const fn outcome_str(self) -> &'static str {
        match self {
            Self::Pass => "ok",
            Self::Fail => "refused",
            Self::NotConfigured => "not_configured",
        }
    }
}

/// One typed check entry inside `fg doctor --installation` output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationalDoctorCheck {
    pub id: &'static str,
    pub status: DoctorCheckStatus,
    pub refusal_cause: Option<&'static str>,
    pub elapsed_ms: u64,
    pub detail: String,
    pub artifact_sha256: Option<String>,
    pub backup_age_secs: Option<u64>,
    pub backup_completeness: Option<&'static str>,
    pub last_complete_age_secs: Option<u64>,
    pub available_free_bytes: Option<u64>,
    pub total_volume_bytes: Option<u64>,
    pub binary_version: Option<String>,
}

impl OperationalDoctorCheck {
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"id\":{},\"kind\":\"operational\",\"status\":{},\"outcome\":{},\"refusal_cause\":{},\"elapsed_ms\":{},\"detail\":{}",
            json_quote(self.id),
            json_quote(self.status.as_str()),
            json_quote(self.status.outcome_str()),
            self.refusal_cause
                .map_or_else(|| "null".to_owned(), json_quote),
            self.elapsed_ms,
            json_quote(&self.detail),
        );
        if let Some(sha) = &self.artifact_sha256 {
            out.push_str(",\"artifact_sha256\":");
            out.push_str(&json_quote(sha));
        }
        if let Some(ver) = &self.binary_version {
            out.push_str(",\"binary_version\":");
            out.push_str(&json_quote(ver));
        }
        if let Some(age) = self.backup_age_secs {
            let _ =
                std::fmt::Write::write_fmt(&mut out, format_args!(",\"backup_age_secs\":{age}"));
        }
        if let Some(completeness) = self.backup_completeness {
            out.push_str(",\"backup_completeness\":");
            out.push_str(&json_quote(completeness));
        }
        if let Some(complete_age) = self.last_complete_age_secs {
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(",\"last_complete_age_secs\":{complete_age}"),
            );
        }
        if let Some(avail) = self.available_free_bytes {
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(",\"available_free_bytes\":{avail}"),
            );
        }
        if let Some(total) = self.total_volume_bytes {
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(",\"total_volume_bytes\":{total}"),
            );
        }
        out.push('}');
        out
    }

    #[must_use]
    pub fn to_human_line(&self) -> String {
        match self.refusal_cause {
            Some(cause) => format!(
                "check[{}]: {} ({cause}) - {}",
                self.id,
                self.status.as_str(),
                self.detail
            ),
            None => format!(
                "check[{}]: {} - {}",
                self.id,
                self.status.as_str(),
                self.detail
            ),
        }
    }

    pub fn emit_stderr_log(&self) {
        let target = format!(
            "{}-unknown-{}",
            std::env::consts::ARCH,
            std::env::consts::OS
        );
        emit_log(&PackagingLogEvent {
            sha: BUILD_SHA,
            artifact_sha256: self.artifact_sha256.as_deref().unwrap_or(""),
            target: &target,
            step: "doctor_installation",
            elapsed_ms: self.elapsed_ms,
            doctor_check: self.id,
            status: self.status.as_str(),
            outcome: self.status.outcome_str(),
            refusal_cause: self.refusal_cause,
        });
    }
}

/// Parses `<config-dir>/installation.conf` (line-oriented `key = value`, `#`
/// comments). Unknown keys are refused so typos cannot silently disable checks.
///
/// # Errors
///
/// Returns an actionable syntax or duplicate-key refusal.
pub fn parse_installation_conf(
    bytes: &[u8],
    config_dir: &Path,
) -> Result<InstallationConfig, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "installation.conf must be valid UTF-8".to_owned())?;
    let mut seen = BTreeMap::<String, usize>::new();
    let mut cfg = InstallationConfig {
        max_backup_age_secs: DEFAULT_MAX_BACKUP_AGE_SECS,
        max_restore_drill_age_secs: DEFAULT_MAX_UNPROVEN_SECS,
        min_free_bytes: DEFAULT_MIN_FREE_BYTES,
        ..InstallationConfig::default()
    };

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            format!("installation.conf line {line_no} is malformed (expected `key = value`)")
        })?;
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() {
            return Err(format!(
                "installation.conf line {line_no}: {key} must not be empty"
            ));
        }
        if let Some(prev) = seen.insert(key.to_owned(), line_no) {
            return Err(format!(
                "installation.conf line {line_no}: duplicate {key} entry (first seen on line {prev})"
            ));
        }

        let resolve_path = |raw: &str| {
            let p = Path::new(raw);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                config_dir.join(p)
            }
        };

        match key {
            "entitlement_file" => cfg.entitlement_file = Some(resolve_path(value)),
            "data_dir" => {
                cfg.has_operational_keys = true;
                cfg.data_dir = Some(resolve_path(value));
            }
            "catalog_file" => {
                cfg.has_operational_keys = true;
                cfg.catalog_file = Some(resolve_path(value));
            }
            "env_file" => {
                cfg.has_operational_keys = true;
                cfg.env_file = Some(resolve_path(value));
            }
            "listen_address" => {
                cfg.has_operational_keys = true;
                cfg.listen_address = Some(value.to_owned());
            }
            "trusted_proxy_profile" => {
                cfg.has_operational_keys = true;
                cfg.trusted_proxy_profile = Some(resolve_path(value));
            }
            "backup_receipt_file" => {
                cfg.has_operational_keys = true;
                cfg.backup_receipt_file = Some(resolve_path(value));
            }
            "max_backup_age_secs" => {
                cfg.has_operational_keys = true;
                cfg.max_backup_age_secs = value.parse::<u64>().map_err(|_| {
                    format!(
                        "installation.conf line {line_no}: invalid max_backup_age_secs {value:?}"
                    )
                })?;
            }
            "max_restore_drill_age_secs" => {
                cfg.has_operational_keys = true;
                cfg.max_restore_drill_age_secs = value.parse::<u64>().map_err(|_| {
                    format!(
                        "installation.conf line {line_no}: invalid max_restore_drill_age_secs {value:?}"
                    )
                })?;
            }
            "min_free_bytes" => {
                cfg.has_operational_keys = true;
                cfg.min_free_bytes = value.parse::<u64>().map_err(|_| {
                    format!("installation.conf line {line_no}: invalid min_free_bytes {value:?}")
                })?;
            }
            "expected_uid" => {
                cfg.has_operational_keys = true;
                cfg.expected_uid = Some(value.parse::<u32>().map_err(|_| {
                    format!("installation.conf line {line_no}: invalid expected_uid {value:?}")
                })?);
            }
            "setup_token_file" => {
                cfg.has_operational_keys = true;
                cfg.setup_token_file = Some(resolve_path(value));
            }
            "ssh_host_key_file" => {
                cfg.has_operational_keys = true;
                cfg.ssh_host_key_file = Some(resolve_path(value));
            }
            "artifact_manifest_file" => {
                cfg.has_operational_keys = true;
                cfg.artifact_manifest_file = Some(resolve_path(value));
            }
            "artifact_manifest_pubkey" => {
                cfg.has_operational_keys = true;
                cfg.artifact_manifest_pubkey = Some(resolve_path(value));
            }
            "binary_path" => {
                cfg.has_operational_keys = true;
                cfg.binary_path = Some(resolve_path(value));
            }
            "binary_asset_path" => {
                cfg.has_operational_keys = true;
                cfg.binary_asset_path = Some(value.to_owned());
            }
            other => {
                return Err(format!(
                    "installation.conf line {line_no}: unknown configuration key {other:?}"
                ));
            }
        }
    }
    Ok(cfg)
}

/// Evaluates all seven operational single-node installation checks.
///
/// When `cfg.has_operational_keys` is `false` (for example, an entitlement-only
/// configuration directory), every operational check reports `not_configured`
/// rather than failing the display-only entitlement inspection.
#[must_use]
pub fn evaluate_operational_checks(
    config_dir: &Path,
    cfg: &InstallationConfig,
    now_unix_secs: u64,
) -> Vec<OperationalDoctorCheck> {
    if !cfg.has_operational_keys {
        return [
            "binary_manifest_checksum",
            "storage_root_permissions",
            "credential_file_modes",
            "catalog_validity",
            "listener_bind_profile",
            "data_volume_free_space",
            "latest_backup_receipt_age",
        ]
        .into_iter()
        .map(|id| OperationalDoctorCheck {
            id,
            status: DoctorCheckStatus::NotConfigured,
            refusal_cause: Some("installation_conf_not_configured"),
            elapsed_ms: 0,
            detail: "installation.conf has no operational single-node keys configured".to_owned(),
            artifact_sha256: None,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        })
        .collect();
    }

    let binary_check = check_binary_manifest(cfg);
    let storage_check = check_storage_root_permissions(cfg);
    let (catalog_check, parsed_catalog) = check_catalog_validity(cfg);
    let creds_check = check_credential_file_modes(config_dir, cfg, parsed_catalog.as_deref());
    let listener_check = check_listener_bind_profile(config_dir, cfg);
    let free_space_check = check_data_volume_free_space(cfg);
    let backup_check = check_latest_backup_receipt_age(cfg, now_unix_secs);

    vec![
        binary_check,
        storage_check,
        creds_check,
        catalog_check,
        listener_check,
        free_space_check,
        backup_check,
    ]
}

fn check_binary_manifest(cfg: &InstallationConfig) -> OperationalDoctorCheck {
    let started = Instant::now();
    let version = env!("CARGO_PKG_VERSION").to_owned();
    let Some(manifest_path) = &cfg.artifact_manifest_file else {
        return OperationalDoctorCheck {
            id: "binary_manifest_checksum",
            status: DoctorCheckStatus::Fail,
            refusal_cause: Some("artifact_manifest_unconfigured"),
            elapsed_ms: elapsed_ms(started),
            detail: "artifact_manifest_file is not set in installation.conf".to_owned(),
            artifact_sha256: None,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: Some(version),
        };
    };
    let Some(pubkey_path) = &cfg.artifact_manifest_pubkey else {
        return OperationalDoctorCheck {
            id: "binary_manifest_checksum",
            status: DoctorCheckStatus::Fail,
            refusal_cause: Some("release_pubkey_unconfigured"),
            elapsed_ms: elapsed_ms(started),
            detail: "artifact_manifest_pubkey is not set in installation.conf".to_owned(),
            artifact_sha256: None,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: Some(version),
        };
    };
    let binary_path = match &cfg.binary_path {
        Some(path) => path.clone(),
        None => match std::env::current_exe() {
            Ok(exe) => exe,
            Err(error) => {
                return OperationalDoctorCheck {
                    id: "binary_manifest_checksum",
                    status: DoctorCheckStatus::Fail,
                    refusal_cause: Some("binary_path_unresolvable"),
                    elapsed_ms: elapsed_ms(started),
                    detail: format!("cannot resolve current fg executable path: {error}"),
                    artifact_sha256: None,
                    backup_age_secs: None,
                    backup_completeness: None,
                    last_complete_age_secs: None,
                    available_free_bytes: None,
                    total_volume_bytes: None,
                    binary_version: Some(version),
                };
            }
        },
    };

    match verify_binary_against_signed_manifest(
        manifest_path,
        pubkey_path,
        &binary_path,
        cfg.binary_asset_path.as_deref(),
    ) {
        Ok(verified) => OperationalDoctorCheck {
            id: "binary_manifest_checksum",
            status: DoctorCheckStatus::Pass,
            refusal_cause: None,
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "fg {version} ({}) verified against signed manifest asset {} (commit {}, {} assets)",
                verified.binary_sha256,
                verified.manifest_asset_path,
                verified.source_commit,
                verified.asset_count
            ),
            artifact_sha256: Some(verified.binary_sha256),
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: Some(version),
        },
        Err(refusal) => OperationalDoctorCheck {
            id: "binary_manifest_checksum",
            status: DoctorCheckStatus::Fail,
            refusal_cause: Some(refusal.cause),
            elapsed_ms: elapsed_ms(started),
            detail: refusal.detail,
            artifact_sha256: refusal.observed_sha256,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: Some(version),
        },
    }
}

fn check_storage_root_permissions(cfg: &InstallationConfig) -> OperationalDoctorCheck {
    let started = Instant::now();
    let Some(data_dir) = &cfg.data_dir else {
        return fail_check(
            "storage_root_permissions",
            "data_dir_unconfigured",
            "data_dir is not set in installation.conf".to_owned(),
            started,
        );
    };
    let meta = match fs::symlink_metadata(data_dir) {
        Ok(m) => m,
        Err(error) => {
            return fail_check(
                "storage_root_permissions",
                "storage_root_missing",
                format!("cannot inspect data_dir {}: {error}", data_dir.display()),
                started,
            );
        }
    };
    if meta.file_type().is_symlink() {
        return fail_check(
            "storage_root_permissions",
            "storage_root_symlink",
            format!("data_dir {} must not be a symlink", data_dir.display()),
            started,
        );
    }
    if !meta.is_dir() {
        return fail_check(
            "storage_root_permissions",
            "storage_root_not_directory",
            format!("data_dir {} must be a directory", data_dir.display()),
            started,
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o7777;
        if (mode & 0o7027) != 0 {
            return fail_check(
                "storage_root_permissions",
                "storage_root_unsafe_mode",
                format!(
                    "data_dir {} has unsafe mode {:04o} (expected 0700 or 0750, no special bits, group-write, or world access)",
                    data_dir.display(),
                    mode
                ),
                started,
            );
        }
        if let Some(expected_uid) = cfg.expected_uid
            && meta.uid() != expected_uid
        {
            return fail_check(
                "storage_root_permissions",
                "storage_root_wrong_owner",
                format!(
                    "data_dir {} is owned by uid {} (expected uid {expected_uid})",
                    data_dir.display(),
                    meta.uid()
                ),
                started,
            );
        }
        OperationalDoctorCheck {
            id: "storage_root_permissions",
            status: DoctorCheckStatus::Pass,
            refusal_cause: None,
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "data_dir {} uid={} mode={:04o}",
                data_dir.display(),
                meta.uid(),
                mode
            ),
            artifact_sha256: None,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        }
    }
    #[cfg(not(unix))]
    {
        fail_check(
            "storage_root_permissions",
            "permission_inspection_unsupported",
            "POSIX storage-root permission inspection requires Unix".to_owned(),
            started,
        )
    }
}

fn check_catalog_validity(
    cfg: &InstallationConfig,
) -> (OperationalDoctorCheck, Option<Vec<HttpCatalogRecord>>) {
    let started = Instant::now();
    let Some(catalog_path) = &cfg.catalog_file else {
        return (
            fail_check(
                "catalog_validity",
                "catalog_unconfigured",
                "catalog_file is not set in installation.conf".to_owned(),
                started,
            ),
            None,
        );
    };
    let bytes = match read_private_regular_bytes(
        catalog_path,
        MAX_HTTP_CATALOG_BYTES,
        "HTTP repository catalog",
    ) {
        Ok(bytes) => bytes,
        Err(detail) => {
            let cause =
                if detail.contains("0600") || detail.contains("mode") || detail.contains("group") {
                    "catalog_unsafe_mode"
                } else if detail.contains("symlink") {
                    "catalog_symlink"
                } else {
                    "catalog_unreadable"
                };
            return (fail_check("catalog_validity", cause, detail, started), None);
        }
    };
    let records = match parse_http_catalog(&bytes) {
        Ok(records) => records,
        Err(detail) => {
            return (
                fail_check("catalog_validity", "catalog_invalid", detail, started),
                None,
            );
        }
    };
    for rec in &records {
        match fs::symlink_metadata(&rec.root) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            Ok(_) => {
                return (
                    fail_check(
                        "catalog_validity",
                        "catalog_repo_root_invalid",
                        format!(
                            "catalog route {} root {} is not a regular directory",
                            rec.route,
                            rec.root.display()
                        ),
                        started,
                    ),
                    Some(records),
                );
            }
            Err(error) => {
                return (
                    fail_check(
                        "catalog_validity",
                        "catalog_repo_root_missing",
                        format!(
                            "catalog route {} root {} cannot be inspected: {error}",
                            rec.route,
                            rec.root.display()
                        ),
                        started,
                    ),
                    Some(records),
                );
            }
        }
    }
    let count = records.len();
    (
        OperationalDoctorCheck {
            id: "catalog_validity",
            status: DoctorCheckStatus::Pass,
            refusal_cause: None,
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "catalog {} validated ({count} route(s)) through frankengit-http-repositories-v1",
                catalog_path.display()
            ),
            artifact_sha256: None,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        },
        Some(records),
    )
}

fn check_credential_file_modes(
    config_dir: &Path,
    cfg: &InstallationConfig,
    catalog: Option<&[HttpCatalogRecord]>,
) -> OperationalDoctorCheck {
    let started = Instant::now();
    let mut paths: Vec<(&'static str, PathBuf)> = Vec::new();
    if let Some(records) = catalog {
        for rec in records {
            paths.push(("catalog_credentials", rec.credentials.clone()));
        }
    } else {
        return fail_check(
            "credential_file_modes",
            "catalog_unavailable_for_credential_audit",
            "cannot enumerate repository credential files because catalog_validity failed"
                .to_owned(),
            started,
        );
    }
    if let Some(setup_file) = &cfg.setup_token_file
        && fs::symlink_metadata(setup_file).is_ok()
    {
        paths.push(("setup_token_file", setup_file.clone()));
    }
    let setup_key = config_dir.join(".setup-token.key");
    if fs::symlink_metadata(&setup_key).is_ok() {
        paths.push(("setup_token_key", setup_key));
    }
    if let Some(ssh_key) = &cfg.ssh_host_key_file {
        paths.push(("ssh_host_key_file", ssh_key.clone()));
    }
    if paths.is_empty() {
        return fail_check(
            "credential_file_modes",
            "no_credential_files_found",
            "no credential files were discovered to inspect".to_owned(),
            started,
        );
    }

    for (label, path) in &paths {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(error) => {
                return fail_check(
                    "credential_file_modes",
                    "credential_file_missing",
                    format!("{label} {} cannot be inspected: {error}", path.display()),
                    started,
                );
            }
        };
        if meta.file_type().is_symlink() {
            return fail_check(
                "credential_file_modes",
                "credential_file_symlink",
                format!("{label} {} must not be a symlink", path.display()),
                started,
            );
        }
        if !meta.is_file() {
            return fail_check(
                "credential_file_modes",
                "credential_file_not_regular",
                format!("{label} {} must be a regular file", path.display()),
                started,
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = meta.mode() & 0o7777;
            if (mode & 0o7177) != 0 {
                return fail_check(
                    "credential_file_modes",
                    "credential_file_unsafe_mode",
                    format!(
                        "{label} {} has mode {:04o} (expected 0600 or stricter, no special/execute/group/world bits)",
                        path.display(),
                        mode
                    ),
                    started,
                );
            }
        }
    }

    OperationalDoctorCheck {
        id: "credential_file_modes",
        status: DoctorCheckStatus::Pass,
        refusal_cause: None,
        elapsed_ms: elapsed_ms(started),
        detail: format!(
            "{} private credential/key file(s) verified mode 0600",
            paths.len()
        ),
        artifact_sha256: None,
        backup_age_secs: None,
        backup_completeness: None,
        last_complete_age_secs: None,
        available_free_bytes: None,
        total_volume_bytes: None,
        binary_version: None,
    }
}

fn check_listener_bind_profile(
    config_dir: &Path,
    cfg: &InstallationConfig,
) -> OperationalDoctorCheck {
    let started = Instant::now();
    let mut listen_str = cfg.listen_address.clone();
    let mut proxy_path = cfg.trusted_proxy_profile.clone();

    if let Some(env_file) = &cfg.env_file {
        let bytes = match read_regular_bytes(env_file, MAX_ENV_FILE_BYTES, "frankengit.env") {
            Ok(b) => b,
            Err(detail) => {
                return fail_check(
                    "listener_bind_profile",
                    "env_file_unreadable",
                    detail,
                    started,
                );
            }
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return fail_check(
                "listener_bind_profile",
                "env_file_invalid_utf8",
                format!("{} must be valid UTF-8", env_file.display()),
                started,
            );
        };
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(val) = line.strip_prefix("FG_LISTEN_ADDRESS=") {
                listen_str = Some(val.trim().trim_matches('"').to_owned());
            } else if let Some(val) = line.strip_prefix("FG_TRUSTED_PROXY_PROFILE=") {
                let v = val.trim().trim_matches('"');
                if !v.is_empty() {
                    let p = Path::new(v);
                    proxy_path = Some(if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        config_dir.join(p)
                    });
                }
            }
        }
    }

    let Some(raw_addr) = listen_str else {
        return fail_check(
            "listener_bind_profile",
            "listener_address_missing",
            "neither listen_address in installation.conf nor FG_LISTEN_ADDRESS in env_file is set"
                .to_owned(),
            started,
        );
    };
    let addr: SocketAddr = match raw_addr.parse() {
        Ok(addr) => addr,
        Err(_) => {
            return fail_check(
                "listener_bind_profile",
                "listener_address_invalid",
                format!("listen address {raw_addr:?} is not a numeric IP:port SocketAddr"),
                started,
            );
        }
    };
    if let Some(profile_path) = proxy_path {
        let profile = match HttpTrustedProxyProfile::load(&profile_path) {
            Ok(profile) => profile,
            Err(error) => {
                return fail_check(
                    "listener_bind_profile",
                    "trusted_proxy_profile_invalid",
                    format!("{}: {error}", profile_path.display()),
                    started,
                );
            }
        };
        if let Err(error) = profile.check_requested_bind(addr) {
            return fail_check(
                "listener_bind_profile",
                "trusted_proxy_bind_mismatch",
                format!("{}: {error}", profile_path.display()),
                started,
            );
        }
        return OperationalDoctorCheck {
            id: "listener_bind_profile",
            status: DoctorCheckStatus::Pass,
            refusal_cause: None,
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "listener {addr} verified against trusted proxy profile {} ({})",
                profile_path.display(),
                profile.mode().as_str()
            ),
            artifact_sha256: None,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        };
    }

    if addr.ip().is_loopback() {
        return OperationalDoctorCheck {
            id: "listener_bind_profile",
            status: DoctorCheckStatus::Pass,
            refusal_cause: None,
            elapsed_ms: elapsed_ms(started),
            detail: format!("loopback-only listener bind {addr}"),
            artifact_sha256: None,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        };
    }

    fail_check(
        "listener_bind_profile",
        "listener_non_loopback_without_trusted_proxy",
        format!("non-loopback bind {addr} is refused without a mode-0600 trusted_proxy_profile"),
        started,
    )
}

fn check_data_volume_free_space(cfg: &InstallationConfig) -> OperationalDoctorCheck {
    let started = Instant::now();
    let Some(data_dir) = &cfg.data_dir else {
        return fail_check(
            "data_volume_free_space",
            "data_dir_unconfigured",
            "data_dir is not set in installation.conf".to_owned(),
            started,
        );
    };
    let meta = match fs::symlink_metadata(data_dir) {
        Ok(m) => m,
        Err(error) => {
            return fail_check(
                "data_volume_free_space",
                "storage_root_missing",
                format!("cannot inspect data_dir {}: {error}", data_dir.display()),
                started,
            );
        }
    };
    if meta.file_type().is_symlink() {
        return fail_check(
            "data_volume_free_space",
            "storage_root_symlink",
            format!("data_dir {} must not be a symlink", data_dir.display()),
            started,
        );
    }
    if !meta.is_dir() {
        return fail_check(
            "data_volume_free_space",
            "storage_root_not_directory",
            format!("data_dir {} must be a directory", data_dir.display()),
            started,
        );
    }
    #[cfg(unix)]
    {
        let stat = match rustix::fs::statvfs(data_dir) {
            Ok(stat) => stat,
            Err(error) => {
                return fail_check(
                    "data_volume_free_space",
                    "statvfs_failed",
                    format!(
                        "rustix::fs::statvfs({}) failed: {error}",
                        data_dir.display()
                    ),
                    started,
                );
            }
        };
        let block_size = if stat.f_frsize > 0 {
            u128::from(stat.f_frsize)
        } else {
            u128::from(stat.f_bsize)
        };
        let avail =
            u64::try_from(u128::from(stat.f_bavail).saturating_mul(block_size)).unwrap_or(u64::MAX);
        let total =
            u64::try_from(u128::from(stat.f_blocks).saturating_mul(block_size)).unwrap_or(u64::MAX);
        if avail < cfg.min_free_bytes {
            return OperationalDoctorCheck {
                id: "data_volume_free_space",
                status: DoctorCheckStatus::Fail,
                refusal_cause: Some("data_volume_low_space"),
                elapsed_ms: elapsed_ms(started),
                detail: format!(
                    "data volume {} has {avail} bytes free, below min_free_bytes={}",
                    data_dir.display(),
                    cfg.min_free_bytes
                ),
                artifact_sha256: None,
                backup_age_secs: None,
                backup_completeness: None,
                last_complete_age_secs: None,
                available_free_bytes: Some(avail),
                total_volume_bytes: Some(total),
                binary_version: None,
            };
        }
        OperationalDoctorCheck {
            id: "data_volume_free_space",
            status: DoctorCheckStatus::Pass,
            refusal_cause: None,
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "data volume {} has {avail} / {total} bytes available (min_free_bytes={})",
                data_dir.display(),
                cfg.min_free_bytes
            ),
            artifact_sha256: None,
            backup_age_secs: None,
            backup_completeness: None,
            last_complete_age_secs: None,
            available_free_bytes: Some(avail),
            total_volume_bytes: Some(total),
            binary_version: None,
        }
    }
    #[cfg(not(unix))]
    {
        fail_check(
            "data_volume_free_space",
            "statvfs_unsupported",
            "statvfs data-volume inspection requires Unix".to_owned(),
            started,
        )
    }
}

fn check_latest_backup_receipt_age(
    cfg: &InstallationConfig,
    now_unix_secs: u64,
) -> OperationalDoctorCheck {
    let started = Instant::now();
    let Some(receipt_path) = &cfg.backup_receipt_file else {
        return fail_check(
            "latest_backup_receipt_age",
            "backup_receipt_unconfigured",
            "backup_receipt_file is not set in installation.conf".to_owned(),
            started,
        );
    };
    let bytes = match read_regular_bytes(receipt_path, MAX_BACKUP_RECEIPT_BYTES, "backup receipt") {
        Ok(bytes) => bytes,
        Err(detail) => {
            let cause = if detail.contains("symlink") {
                "backup_receipt_symlink"
            } else {
                "backup_receipt_missing"
            };
            return fail_check("latest_backup_receipt_age", cause, detail, started);
        }
    };
    let parsed = match parse_installation_backup_receipt(&bytes) {
        Ok(parsed) => parsed,
        Err(reason) => {
            return fail_check(
                "latest_backup_receipt_age",
                "backup_receipt_malformed",
                format!(
                    "backup receipt {} failed strict JSON validation ({reason})",
                    receipt_path.display()
                ),
                started,
            );
        }
    };
    let ts = parsed.created_at_unix;
    if ts > now_unix_secs.saturating_add(MAX_BACKUP_FUTURE_SKEW_SECS) {
        return fail_check(
            "latest_backup_receipt_age",
            "backup_receipt_future_timestamp",
            format!(
                "latest backup receipt {} has future timestamp {ts} (now={now_unix_secs}, max skew {MAX_BACKUP_FUTURE_SKEW_SECS}s)",
                receipt_path.display()
            ),
            started,
        );
    }
    let age_secs = now_unix_secs.saturating_sub(ts);
    let last_complete_age_secs = parsed
        .last_complete_created_at_unix
        .map(|complete_ts| now_unix_secs.saturating_sub(complete_ts));
    let completeness_label = parsed.completeness.as_label();

    if age_secs > cfg.max_backup_age_secs {
        return OperationalDoctorCheck {
            id: "latest_backup_receipt_age",
            status: DoctorCheckStatus::Fail,
            refusal_cause: Some("backup_receipt_stale"),
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "latest backup receipt {} is {age_secs}s old (exceeds max_backup_age_secs={}; completeness={completeness_label})",
                receipt_path.display(),
                cfg.max_backup_age_secs
            ),
            artifact_sha256: None,
            backup_age_secs: Some(age_secs),
            backup_completeness: Some(completeness_label),
            last_complete_age_secs,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        };
    }

    match parsed.completeness {
        BackupCompleteness::Unknown | BackupCompleteness::Missing => {
            return OperationalDoctorCheck {
                id: "latest_backup_receipt_age",
                status: DoctorCheckStatus::Fail,
                refusal_cause: Some("backup_completeness_unknown"),
                elapsed_ms: elapsed_ms(started),
                detail: format!(
                    "latest backup receipt {} has completeness unknown (legacy schema_version={} lacks boolean 'complete' field; never treated as complete)",
                    receipt_path.display(),
                    parsed.schema_version
                ),
                artifact_sha256: None,
                backup_age_secs: Some(age_secs),
                backup_completeness: Some("unknown"),
                last_complete_age_secs: None,
                available_free_bytes: None,
                total_volume_bytes: None,
                binary_version: None,
            };
        }
        BackupCompleteness::Incomplete => {
            let reasons: Vec<String> = parsed
                .omitted
                .iter()
                .map(|o| format!("{}:{}: {}", o.scope, o.item, o.reason))
                .collect();
            let reason_summary = if reasons.is_empty() {
                "complete=false".to_owned()
            } else {
                reasons.join("; ")
            };
            let prev_note = match last_complete_age_secs {
                Some(prev_age) => format!("last complete backup age={prev_age}s"),
                None => "no previous complete backup recorded".to_owned(),
            };
            return OperationalDoctorCheck {
                id: "latest_backup_receipt_age",
                status: DoctorCheckStatus::Fail,
                refusal_cause: Some("backup_incomplete"),
                elapsed_ms: elapsed_ms(started),
                detail: format!(
                    "latest backup receipt {} is incomplete ({prev_note}): {reason_summary}",
                    receipt_path.display()
                ),
                artifact_sha256: None,
                backup_age_secs: Some(age_secs),
                backup_completeness: Some("incomplete"),
                last_complete_age_secs,
                available_free_bytes: None,
                total_volume_bytes: None,
                binary_version: None,
            };
        }
        BackupCompleteness::Complete => {}
    }

    if let Some(complete_age) = last_complete_age_secs
        && complete_age > cfg.max_backup_age_secs
    {
        return OperationalDoctorCheck {
            id: "latest_backup_receipt_age",
            status: DoctorCheckStatus::Fail,
            refusal_cause: Some("backup_receipt_stale"),
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "newest complete backup in {} is {complete_age}s old (exceeds max_backup_age_secs={})",
                receipt_path.display(),
                cfg.max_backup_age_secs
            ),
            artifact_sha256: None,
            backup_age_secs: Some(age_secs),
            backup_completeness: Some("complete"),
            last_complete_age_secs: Some(complete_age),
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        };
    }

    let max_unproven_secs = if cfg.max_restore_drill_age_secs > 0 {
        cfg.max_restore_drill_age_secs
    } else {
        parsed.max_unproven_days.saturating_mul(86_400)
    };
    let drill = classify_repository_restore_drills(&parsed, now_unix_secs, max_unproven_secs);
    if !drill.failed_routes.is_empty() {
        let summary: Vec<String> = drill
            .failed_routes
            .iter()
            .map(|(route, detail)| format!("{route} ({detail})"))
            .collect();
        return OperationalDoctorCheck {
            id: "latest_backup_receipt_age",
            status: DoctorCheckStatus::Fail,
            refusal_cause: Some("backup_restore_drill_failed"),
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "backup restore drill detected damaged archive(s): {}",
                summary.join("; ")
            ),
            artifact_sha256: None,
            backup_age_secs: Some(age_secs),
            backup_completeness: Some("complete"),
            last_complete_age_secs,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        };
    }
    if !drill.unproven_routes.is_empty() {
        return OperationalDoctorCheck {
            id: "latest_backup_receipt_age",
            status: DoctorCheckStatus::Fail,
            refusal_cause: Some("backup_restore_drill_unproven"),
            elapsed_ms: elapsed_ms(started),
            detail: format!(
                "backup restore drill unproven beyond {max_unproven_secs}s for repository(ies): {}",
                drill.unproven_routes.join(", ")
            ),
            artifact_sha256: None,
            backup_age_secs: Some(age_secs),
            backup_completeness: Some("complete"),
            last_complete_age_secs,
            available_free_bytes: None,
            total_volume_bytes: None,
            binary_version: None,
        };
    }

    OperationalDoctorCheck {
        id: "latest_backup_receipt_age",
        status: DoctorCheckStatus::Pass,
        refusal_cause: None,
        elapsed_ms: elapsed_ms(started),
        detail: format!(
            "latest complete backup receipt {} age is {age_secs}s (max_backup_age_secs={}, restore_drill={})",
            receipt_path.display(),
            cfg.max_backup_age_secs,
            parsed.restore_drill_status.as_label()
        ),
        artifact_sha256: None,
        backup_age_secs: Some(age_secs),
        backup_completeness: Some("complete"),
        last_complete_age_secs,
        available_free_bytes: None,
        total_volume_bytes: None,
        binary_version: None,
    }
}

fn fail_check(
    id: &'static str,
    cause: &'static str,
    detail: String,
    started: Instant,
) -> OperationalDoctorCheck {
    OperationalDoctorCheck {
        id,
        status: DoctorCheckStatus::Fail,
        refusal_cause: Some(cause),
        elapsed_ms: elapsed_ms(started),
        detail,
        artifact_sha256: None,
        backup_age_secs: None,
        backup_completeness: None,
        last_complete_age_secs: None,
        available_free_bytes: None,
        total_volume_bytes: None,
        binary_version: None,
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
