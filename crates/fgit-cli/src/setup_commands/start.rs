//! One-command local single-node forge startup (`fg setup start <directory>`,
//! `frankengit-one-command-start-m19d3`).
//!
//! Runs the real `setup_init`, `setup_claim`, and catalog HTTP listener in one
//! command:
//! - binds loopback only (refuses non-loopback addresses before touching disk,
//!   explaining why and pointing to `docs/TRUSTED_PROXY_PROFILE.md`);
//! - acquires a kernel-enforced exclusive lock (`<dir>/run/start.lock`) and
//!   binds the TCP listener BEFORE mutating any file on disk;
//! - stores the operator token and Git credential store entry in owner-only
//!   `0600` files so stock `git` commands never place credentials in shell
//!   history or process `argv`;
//! - restarts cleanly in the same directory preserving the exact repository,
//!   incarnation, operator token, and history without printing the plaintext
//!   token a second time;
//! - drains gracefully on `SIGINT`/`SIGTERM` (bounded by
//!   `DEFAULT_SIGNAL_DRAIN_GRACE`, with a second signal stopping immediately)
//!   and honors an optional `--stop-file`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fgit_identity::entitlement::json_quote;
use fgit_node::smart_http::server::{
    CatalogReloadRequest, DEFAULT_SIGNAL_DRAIN_GRACE, HttpDrainControls, HttpRepositoryRoute,
    HttpRepositoryServices, serve_http_catalog_until_stopped_with_reload_and_drain,
};
use fgit_node::{
    GitDaemonReceiveProcessingTimeout, GitDaemonSessionTimeout, MAX_RECEIVE_BLOB_BYTES, NodeConfig,
    OneNode, TerminationSignals,
};
use fgit_types::GitHashAlgorithm;

use super::{
    DEFAULT_SETUP_TOKEN_TTL_SECS, SetupClaimResult, SetupInitOptions, SetupInitResult,
    SetupTokenRecord, SetupTokenState, abs_path_from_arg, current_unix_seconds, ensure_dir_mode,
    setup_claim, setup_init,
};
use crate::bounded_file::read_private_regular_bytes;
use crate::http_catalog::{HttpCatalogRecord, parse_http_catalog};
use crate::release_rc_commands::write_atomic;
use crate::service_stop::{StopControl, StopFile};

const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
const DEFAULT_ROUTE: &str = "/default/initial.git";
const MAX_IN_FLIGHT: usize = 16;
const DEFAULT_RECEIVE_MAX_INPUT_MIB: u64 = 128;
const MAX_RECEIVE_MAX_INPUT_MIB: u64 = 1024;
const DEFAULT_RECEIVE_MAX_EXPANDED_MIB: u64 = 4096;
const MAX_RECEIVE_MAX_EXPANDED_MIB: u64 = 65_536;
const MAX_OPERATOR_TOKEN_FILE_BYTES: usize = 256;
const MAX_CATALOG_FILE_BYTES: usize = 256 * 1024;
const MAX_SETUP_RECORD_READ_BYTES: usize = 16 * 1024;
const SETUP_START_IDEMPOTENCY_KEY: &str = "setup-start-initial-operator";

const START_USAGE: &str = "\
usage:
  fg setup start <directory>
    [--listen <loopback-ip:port>] [--object-format sha1|sha256]
    [--receive-max-input-mib <1..1024>] [--receive-max-expanded-mib <1..65536>]
    [--receive-max-blob-mib <1..1024>] [--stop-file <path>] [--json]";

/// Parsed options for `fg setup start <directory>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupStartOptions {
    pub directory: PathBuf,
    pub listen: SocketAddr,
    pub object_format: Option<GitHashAlgorithm>,
    pub receive_max_input_mib: u64,
    pub receive_max_expanded_mib: u64,
    pub receive_max_blob_mib: Option<u64>,
    pub stop_file: Option<PathBuf>,
    pub json: bool,
}

/// Ready-state metadata emitted when `fg setup start` begins listening.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupStartReady {
    pub directory: PathBuf,
    pub address: SocketAddr,
    pub route: String,
    pub url: String,
    pub object_format: GitHashAlgorithm,
    pub first_start: bool,
    pub token_file: PathBuf,
    pub git_credentials_file: PathBuf,
    pub stop_file: Option<PathBuf>,
    /// Populated ONLY on first start so callers can show the token once.
    pub initial_operator_token: Option<String>,
}

#[derive(Debug)]
enum DirectoryState {
    Missing,
    Empty,
    ExistingForge,
    InterruptedFirstStart,
    Foreign { sample_entry: String },
}

struct InstanceLockGuard {
    _file: File,
}

impl InstanceLockGuard {
    fn acquire(lock_path: &Path, forge_dir: &Path) -> Result<Self, String> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(lock_path).map_err(|error| {
            format!(
                "cannot open forge instance lock {}: {error}",
                lock_path.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(lock_path, fs::Permissions::from_mode(0o600));
        }
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(format!(
                "a FrankenGit forge is already running in {} (lock held on {}); stop the running instance before starting again",
                forge_dir.display(),
                lock_path.display()
            )),
            Err(TryLockError::Error(error)) => Err(format!(
                "cannot lock forge instance {}: {error}",
                lock_path.display()
            )),
        }
    }
}

fn parse_positive_mib_flag(
    flags: &BTreeMap<&str, &str>,
    name: &str,
    default: u64,
    maximum: u64,
) -> Result<u64, String> {
    let Some(value) = flags.get(name) else {
        return Ok(default);
    };
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(format!("{name} requires a canonical positive decimal"));
    }
    let parsed = value
        .parse::<u64>()
        .map_err(|_| format!("{name} is out of range"))?;
    if parsed == 0 || parsed > maximum {
        return Err(format!("{name} must be in 1..={maximum}"));
    }
    Ok(parsed)
}

/// Parses `fg setup start <directory> [...]` arguments without touching disk.
pub fn parse_start_options(args: &[String]) -> Result<SetupStartOptions, String> {
    if args.is_empty() {
        return Err(crate::program_name::format_usage(START_USAGE));
    }
    let mut directory_raw: Option<&str> = None;
    let mut flags = BTreeMap::<&str, &str>::new();
    let mut json = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "--json" => {
                if json {
                    return Err("duplicate --json".into());
                }
                json = true;
                idx += 1;
            }
            "--listen"
            | "--object-format"
            | "--receive-max-input-mib"
            | "--receive-max-expanded-mib"
            | "--receive-max-blob-mib"
            | "--stop-file" => {
                let value = args.get(idx + 1).ok_or_else(|| {
                    format!(
                        "missing value for {arg}\n{}",
                        crate::program_name::format_usage(START_USAGE)
                    )
                })?;
                if value.is_empty() || value.starts_with("--") {
                    return Err(format!("missing value for {arg}"));
                }
                if flags.insert(arg, value.as_str()).is_some() {
                    return Err(format!("duplicate {arg}"));
                }
                idx += 2;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option {other:?}\n{}",
                    crate::program_name::format_usage(START_USAGE)
                ));
            }
            positional => {
                if directory_raw.is_some() {
                    return Err(format!(
                        "unexpected extra argument {positional:?}\n{}",
                        crate::program_name::format_usage(START_USAGE)
                    ));
                }
                directory_raw = Some(positional);
                idx += 1;
            }
        }
    }
    let directory_raw =
        directory_raw.ok_or_else(|| crate::program_name::format_usage(START_USAGE))?;
    let directory = abs_path_from_arg(directory_raw, "directory")?;

    let listen_raw = flags.get("--listen").copied().unwrap_or(DEFAULT_LISTEN);
    let listen: SocketAddr = listen_raw.parse().map_err(|_| {
        format!(
            "invalid --listen address {listen_raw:?}: expected a numeric loopback IP:port such as 127.0.0.1:8080 or [::1]:8080"
        )
    })?;
    if !listen.ip().is_loopback() {
        let prog = crate::program_name::program_name();
        return Err(format!(
            "{prog} setup start binds loopback addresses only (127.0.0.1 or [::1]) because plaintext HTTP carries credentials in the clear; refusing {listen}. For non-loopback deployment behind a TLS reverse proxy, see docs/TRUSTED_PROXY_PROFILE.md and docs/SERVING_PROFILES.md."
        ));
    }

    let object_format = match flags.get("--object-format").copied() {
        None => None,
        Some("sha1") => Some(GitHashAlgorithm::Sha1),
        Some("sha256") => Some(GitHashAlgorithm::Sha256),
        Some(other) => {
            return Err(format!(
                "invalid --object-format {other:?}: expected sha1 or sha256"
            ));
        }
    };

    let receive_max_input_mib = parse_positive_mib_flag(
        &flags,
        "--receive-max-input-mib",
        DEFAULT_RECEIVE_MAX_INPUT_MIB,
        MAX_RECEIVE_MAX_INPUT_MIB,
    )?;
    let receive_max_expanded_mib = parse_positive_mib_flag(
        &flags,
        "--receive-max-expanded-mib",
        DEFAULT_RECEIVE_MAX_EXPANDED_MIB,
        MAX_RECEIVE_MAX_EXPANDED_MIB,
    )?;
    let max_blob_mib = u64::try_from(MAX_RECEIVE_BLOB_BYTES / 1_048_576).unwrap_or(1024);
    let receive_max_blob_mib = if flags.contains_key("--receive-max-blob-mib") {
        Some(parse_positive_mib_flag(
            &flags,
            "--receive-max-blob-mib",
            32,
            max_blob_mib,
        )?)
    } else {
        None
    };

    let stop_file = flags
        .get("--stop-file")
        .map(|raw| abs_path_from_arg(raw, "stop-file"))
        .transpose()?;

    Ok(SetupStartOptions {
        directory,
        listen,
        object_format,
        receive_max_input_mib,
        receive_max_expanded_mib,
        receive_max_blob_mib,
        stop_file,
        json,
    })
}

fn classify_directory(dir: &Path) -> Result<DirectoryState, String> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(DirectoryState::Missing);
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect directory {}: {error}",
                dir.display()
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink forge directory {}; choose a regular directory",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "refusing non-directory path {}: choose an empty directory or an existing FrankenGit forge directory",
            dir.display()
        ));
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)
        .map_err(|error| format!("cannot read directory {}: {error}", dir.display()))?
    {
        let entry =
            entry.map_err(|error| format!("cannot read directory {}: {error}", dir.display()))?;
        entries.push(entry.file_name().to_string_lossy().into_owned());
    }
    entries.sort();
    if entries.is_empty() {
        return Ok(DirectoryState::Empty);
    }

    let config_dir = dir.join("config");
    let store_dir = dir.join("store");
    let catalog = config_dir.join("repositories.table");
    let setup_token = config_dir.join("setup-token.json");
    let operator_token = config_dir.join("operator.token");

    if store_dir.is_dir() && catalog.is_file() && setup_token.is_file() && operator_token.is_file()
    {
        return Ok(DirectoryState::ExistingForge);
    }

    let only_known = entries
        .iter()
        .all(|name| matches!(name.as_str(), "store" | "config" | "run"));
    if only_known && !operator_token.exists() {
        if !setup_token.exists() {
            // Interrupted before setup_init even wrote setup-token.json.
            return Ok(DirectoryState::InterruptedFirstStart);
        }
        if let Ok(bytes) =
            read_private_regular_bytes(&setup_token, MAX_SETUP_RECORD_READ_BYTES, "setup token")
            && let Ok(text) = std::str::from_utf8(&bytes)
            && let Ok((record, _)) = SetupTokenRecord::decode(text)
            && record.state == SetupTokenState::Pending
        {
            return Ok(DirectoryState::InterruptedFirstStart);
        }
    }

    let sample_entry = entries
        .into_iter()
        .next()
        .unwrap_or_else(|| "<entry>".to_owned());
    Ok(DirectoryState::Foreign { sample_entry })
}

fn cleanup_partial_first_start(dir: &Path, created_root: bool) {
    for sub in ["config", "store", "run"] {
        let path = dir.join(sub);
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
    }
    if created_root {
        let _ = fs::remove_dir(dir);
    }
}

fn shell_quote_single(value: &str) -> String {
    if !value.contains('\'') {
        return format!("'{value}'");
    }
    let escaped = value.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

fn format_git_credential_helper_arg(credentials_path: &Path) -> String {
    let raw = credentials_path.display().to_string();
    let is_plain_shell_safe = !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b':')
        });
    let spec = if is_plain_shell_safe {
        format!("store --file={raw}")
    } else {
        // Git executes credential.helper through `/bin/sh -c`, so single-quote
        // the path inside the helper spec (keeping `$`, `;`, backticks, globs,
        // and whitespace literal) and then single-quote the full spec for the
        // outer user shell.
        format!("store --file={}", shell_quote_single(&raw))
    };
    shell_quote_single(&spec)
}

fn format_git_credentials_entry(address: SocketAddr, token: &str) -> String {
    format!("http://operator:{token}@{address}\n")
}

/// Formats human-readable startup instructions printed by `fg setup start`.
#[must_use]
pub fn format_setup_start_human(ready: &SetupStartReady, prog: &str) -> String {
    let fmt = match ready.object_format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    };
    let helper = format_git_credential_helper_arg(&ready.git_credentials_file);
    let dir_arg = shell_quote_single(&ready.directory.display().to_string());
    let mut out = String::new();
    if ready.first_start {
        out.push_str("FrankenGit is running (new forge initialized).\n\n");
    } else {
        out.push_str("FrankenGit is running (existing forge).\n\n");
    }
    let _ = writeln!(out, "  Clone URL:     {}", ready.url);
    let _ = writeln!(out, "  Format:        {fmt}");
    if ready.first_start {
        let _ = writeln!(
            out,
            "  Token file:    {} (mode 0600)",
            ready.token_file.display()
        );
    } else {
        let _ = writeln!(
            out,
            "  Token file:    {} (existing token preserved; not printed again)",
            ready.token_file.display()
        );
    }
    let _ = writeln!(
        out,
        "  Git creds:     {} (mode 0600)",
        ready.git_credentials_file.display()
    );
    if let Some(token) = &ready.initial_operator_token {
        let _ = writeln!(out, "  Operator token (shown once): {token}");
    }
    out.push('\n');
    if ready.first_start {
        out.push_str(
            "First push and clone (reads credentials from the private file; token stays out of shell history and ps):\n",
        );
    } else {
        out.push_str(
            "Push and clone (reads credentials from the private file; token stays out of shell history and ps):\n",
        );
    }
    let _ = writeln!(
        out,
        "  git -c credential.helper={helper} push {} HEAD:refs/heads/main",
        ready.url
    );
    let _ = writeln!(
        out,
        "  git -c credential.helper={helper} clone {}\n",
        ready.url
    );
    if let Some(stop_file) = &ready.stop_file {
        let _ = writeln!(
            out,
            "To stop:        press Ctrl-C (twice to stop immediately) or create {}",
            stop_file.display()
        );
    } else {
        out.push_str("To stop:        press Ctrl-C (twice to stop immediately)\n");
    }
    let _ = writeln!(
        out,
        "To start again: {prog} setup start {dir_arg} --listen {}",
        ready.address
    );
    out
}

/// Formats the `setup_initialized` JSON line emitted under `--json`.
#[must_use]
pub fn format_setup_initialized_json(result: &SetupInitResult) -> String {
    format!(
        "{{\"type\":\"setup_initialized\",\"schema_version\":1,\"setup_token\":{},\"token_sha256\":{},\"issued_at_unix\":{},\"expires_at_unix\":{},\"tenant_id\":{},\"repository_id\":{},\"incarnation_id\":{},\"route\":{},\"storage_root\":{},\"repo_root\":{},\"config_dir\":{},\"setup_token_file\":{},\"catalog_file\":{},\"credentials_file\":{},\"env_file\":{},\"installation_conf\":{}}}",
        json_quote(&result.setup_token),
        json_quote(&result.token_sha256),
        result.issued_at_unix,
        result.expires_at_unix,
        json_quote(&result.tenant_id.to_string()),
        json_quote(&result.repository_id.to_string()),
        json_quote(&result.incarnation_id.to_string()),
        json_quote(&result.route),
        json_quote(&result.storage_root.display().to_string()),
        json_quote(&result.repo_root.display().to_string()),
        json_quote(&result.config_dir.display().to_string()),
        json_quote(&result.setup_token_file.display().to_string()),
        json_quote(&result.catalog_file.display().to_string()),
        json_quote(&result.credentials_file.display().to_string()),
        json_quote(&result.env_file.display().to_string()),
        json_quote(&result.installation_conf.display().to_string()),
    )
}

/// Formats the `setup_claimed` JSON line emitted under `--json`.
#[must_use]
pub fn format_setup_claimed_json(result: &SetupClaimResult) -> String {
    format!(
        "{{\"type\":\"setup_claimed\",\"schema_version\":1,\"outcome\":\"committed\",\"principal_id\":{},\"operator_token\":{},\"operator_token_sha256\":{},\"tx_id\":{},\"claimed_at_unix\":{},\"setup_token_revoked\":{}}}",
        json_quote(&result.principal_id.to_string()),
        json_quote(&result.operator_token),
        json_quote(&result.operator_token_sha256),
        json_quote(&result.tx_id),
        result.claimed_at_unix,
        result.setup_token_revoked,
    )
}

/// Formats the `smart_http_listening` JSON line emitted by `fg setup start --json`.
#[must_use]
pub fn format_setup_start_json_listening(ready: &SetupStartReady) -> String {
    let fmt = match ready.object_format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    };
    format!(
        "{{\"type\":\"smart_http_listening\",\"schema_version\":1,\"address\":{},\"url\":{},\"route\":{},\"object_format\":{},\"first_start\":{},\"token_file\":{},\"git_credentials_file\":{},\"routing\":\"explicit-v1\",\"repositories\":1,\"credential_mode\":\"reloadable\",\"lifetime\":\"continuous\"}}",
        json_quote(&ready.address.to_string()),
        json_quote(&ready.url),
        json_quote(&ready.route),
        json_quote(fmt),
        ready.first_start,
        json_quote(&ready.token_file.display().to_string()),
        json_quote(&ready.git_credentials_file.display().to_string()),
    )
}

fn open_catalog_route(
    record: &HttpCatalogRecord,
    object_format: GitHashAlgorithm,
    options: &SetupStartOptions,
) -> Result<(HttpRepositoryRoute, GitHashAlgorithm), String> {
    let listener_services = HttpRepositoryServices::NONE
        .with_receive(true)
        .with_issues(true)
        .with_outcomes(true)
        .with_pulls(true)
        .with_source(true);
    let timeout = GitDaemonSessionTimeout::try_new(Duration::from_secs(300))
        .map_err(|error| error.to_string())?;
    let processing = GitDaemonReceiveProcessingTimeout::try_new(Duration::from_secs(300))
        .map_err(|error| error.to_string())?;
    let receive_input_bytes = usize::try_from(options.receive_max_input_mib * 1024 * 1024)
        .map_err(|_| "--receive-max-input-mib byte envelope is not supported on this platform")?;
    let receive_expanded_bytes = usize::try_from(options.receive_max_expanded_mib * 1024 * 1024)
        .map_err(
            |_| "--receive-max-expanded-mib byte envelope is not supported on this platform",
        )?;
    let mut config = NodeConfig::new(record.root.clone(), record.tenant, record.repository)
        .with_object_format(object_format)
        .with_expected_repository_incarnation(record.incarnation)
        .with_git_daemon_session_timeout(timeout)
        .with_git_daemon_receive_processing_timeout(processing)
        .with_git_daemon_receive_byte_envelope(
            Some(receive_input_bytes),
            Some(receive_expanded_bytes),
        );
    if let Some(blob_mib) = options.receive_max_blob_mib {
        let blob_bytes = usize::try_from(blob_mib * 1024 * 1024).map_err(
            |_| "--receive-max-blob-mib byte envelope is not supported on this platform",
        )?;
        config = config
            .with_git_daemon_receive_blob_limit(blob_bytes)
            .map_err(|_| {
                format!(
                    "--receive-max-blob-mib must be in 1..={}",
                    MAX_RECEIVE_BLOB_BYTES / 1_048_576
                )
            })?
            .with_selected_pack_blob_limit(blob_bytes);
    }
    let mut node = OneNode::open_existing(config)
        .map_err(|error| format!("cannot open forge repository: {error}"))?;
    let detected_format = node.object_format();
    let prepared = (|| {
        node.validate_smart_http_credentials_file(&record.credentials)
            .map_err(|error| error.to_string())?;
        let generation = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .map_err(|error| error.to_string())?
            .receipt()
            .generation();
        node.bring_into_service(generation)
            .map_err(|error| error.to_string())?;
        HttpRepositoryRoute::try_new(
            record.route.clone(),
            &node,
            &record.credentials,
            record.services.intersect(listener_services),
        )
        .map_err(|error| error.to_string())
    })();
    let shutdown = node.shutdown();
    match (prepared, shutdown) {
        (Ok(route), Ok(())) => Ok((route, detected_format)),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup)) => Err(format!("route startup shutdown failed: {cleanup}")),
        (Err(error), Err(cleanup)) => Err(format!(
            "HTTP route preparation failed ({error}); shutdown failed ({cleanup})"
        )),
    }
}

fn load_existing_setup_format(config_dir: &Path) -> Result<GitHashAlgorithm, String> {
    let setup_token_path = config_dir.join("setup-token.json");
    let bytes = read_private_regular_bytes(
        &setup_token_path,
        MAX_SETUP_RECORD_READ_BYTES,
        "setup token file",
    )?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "existing setup-token.json is not valid UTF-8".to_owned())?;
    let (record, _) = SetupTokenRecord::decode(text)?;
    Ok(record.object_format)
}

fn load_existing_operator_token(token_path: &Path) -> Result<String, String> {
    let bytes = read_private_regular_bytes(
        token_path,
        MAX_OPERATOR_TOKEN_FILE_BYTES,
        "operator token file",
    )?;
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| "existing operator.token is not valid UTF-8".to_owned())?
        .trim()
        .to_owned();
    if token.is_empty() {
        return Err(format!(
            "existing operator token file {} is empty",
            token_path.display()
        ));
    }
    Ok(token)
}

/// Entrypoint for `fg setup start <directory> [...]`.
pub fn run_setup_start(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        if args.iter().any(|a| a == "--help" || a == "-h") {
            println!("{}", crate::program_name::format_usage(START_USAGE));
            return Ok(0);
        }
        return Err(crate::program_name::format_usage(START_USAGE));
    }

    let options = parse_start_options(args)?;

    // Step 1: Arm optional --stop-file before mutating anything on disk.
    let stop_file = options
        .stop_file
        .as_ref()
        .map(|path| StopFile::arm(path))
        .transpose()
        .map_err(|error| format!("cannot arm stop file: {error}"))?;

    // Step 2: Classify directory BEFORE touching disk or binding.
    let state = classify_directory(&options.directory)?;
    if let DirectoryState::Foreign { sample_entry } = state {
        return Err(format!(
            "refusing to initialize in {}: directory is not empty and does not contain a FrankenGit forge (found {sample_entry:?}); choose an empty directory or an existing FrankenGit forge directory",
            options.directory.display()
        ));
    }

    let store_dir = options.directory.join("store");
    let config_dir = options.directory.join("config");
    let run_dir = options.directory.join("run");
    let lock_path = run_dir.join("start.lock");
    let token_file = config_dir.join("operator.token");
    let git_credentials_file = config_dir.join("git-credentials");

    // Step 3: For an existing forge, acquire the exclusive lock BEFORE binding
    // or mutating anything so a second instance fails immediately with a clear
    // message and zero disk modifications.
    let mut lock_guard: Option<InstanceLockGuard> = None;
    if matches!(state, DirectoryState::ExistingForge) {
        if !run_dir.exists() {
            ensure_dir_mode(&run_dir, 0o700)?;
        }
        lock_guard = Some(InstanceLockGuard::acquire(&lock_path, &options.directory)?);
    }

    // Step 4: Bind the loopback TCP listener BEFORE creating or modifying any
    // files on disk so a taken port leaves zero artifacts behind.
    let listener = TcpListener::bind(options.listen).map_err(|error| {
        if error.kind() == io::ErrorKind::AddrInUse {
            format!(
                "cannot bind {}: port is already in use; stop the process using that port or choose another loopback address with --listen 127.0.0.1:<port>",
                options.listen
            )
        } else {
            format!("cannot bind {}: {error}", options.listen)
        }
    })?;
    let bound_addr = listener
        .local_addr()
        .map_err(|error| format!("cannot inspect bound listener address: {error}"))?;

    // Step 5: Install SIGINT/SIGTERM handlers BEFORE initialization so Ctrl-C
    // during startup rolls back or exits cleanly with zero corrupt state.
    let signals = TerminationSignals::install()
        .inspect_err(|error| {
            eprintln!("fg: termination signals not installed ({error})");
        })
        .ok();
    if signals.as_ref().is_some_and(TerminationSignals::requested) {
        return Ok(0);
    }

    let (first_start, object_format, init_result, claim_result, operator_token) = match state {
        DirectoryState::ExistingForge => {
            let existing_format = load_existing_setup_format(&config_dir)?;
            if let Some(requested) = options.object_format
                && requested != existing_format
            {
                return Err(format!(
                    "existing forge in {} uses object format {}, not {}; refusing to re-initialize or convert in place",
                    options.directory.display(),
                    match existing_format {
                        GitHashAlgorithm::Sha1 => "sha1",
                        GitHashAlgorithm::Sha256 => "sha256",
                    },
                    match requested {
                        GitHashAlgorithm::Sha1 => "sha1",
                        GitHashAlgorithm::Sha256 => "sha256",
                    }
                ));
            }
            let existing_token = load_existing_operator_token(&token_file)?;
            (false, existing_format, None, None, existing_token)
        }
        DirectoryState::Missing | DirectoryState::Empty | DirectoryState::InterruptedFirstStart => {
            let created_root = matches!(state, DirectoryState::Missing);
            if matches!(state, DirectoryState::InterruptedFirstStart) {
                if run_dir.exists() {
                    let _ = InstanceLockGuard::acquire(&lock_path, &options.directory)?;
                }
                cleanup_partial_first_start(&options.directory, false);
            }
            let chosen_format = options.object_format.unwrap_or(GitHashAlgorithm::Sha1);
            ensure_dir_mode(&options.directory, 0o700)?;
            ensure_dir_mode(&run_dir, 0o700)?;
            lock_guard = Some(InstanceLockGuard::acquire(&lock_path, &options.directory)?);

            let effective_stop_path = options
                .stop_file
                .clone()
                .unwrap_or_else(|| run_dir.join("stop"));
            let now_unix = current_unix_seconds();

            let init_res = match setup_init(&SetupInitOptions {
                storage_root: store_dir.clone(),
                config_dir: config_dir.clone(),
                tenant: None,
                repository: None,
                route: DEFAULT_ROUTE.to_owned(),
                object_format: chosen_format,
                ttl_secs: DEFAULT_SETUP_TOKEN_TTL_SECS,
                listen_address: bound_addr,
                stop_file: effective_stop_path,
                backup_receipt_file: store_dir.join("backup-receipt.json"),
                min_free_bytes: 1024 * 1024 * 1024,
                max_backup_age_secs: 90_000,
                artifact_manifest_file: None,
                artifact_manifest_pubkey: None,
                binary_path: None,
                now_unix,
            }) {
                Ok(res) => res,
                Err(error) => {
                    cleanup_partial_first_start(&options.directory, created_root);
                    return Err(error);
                }
            };
            // Tighten config_dir to owner-only 0700 for local one-command use.
            ensure_dir_mode(&config_dir, 0o700)?;

            if signals.as_ref().is_some_and(TerminationSignals::requested) {
                drop(lock_guard);
                cleanup_partial_first_start(&options.directory, created_root);
                return Ok(0);
            }

            let claim_res = match setup_claim(
                &config_dir,
                &init_res.setup_token,
                SETUP_START_IDEMPOTENCY_KEY,
                None,
                "initial-operator",
                now_unix,
            ) {
                Ok(res) => res,
                Err(refusal) => {
                    drop(lock_guard);
                    cleanup_partial_first_start(&options.directory, created_root);
                    return Err(format!(
                        "cannot claim initial setup token ({}): {}",
                        refusal.cause, refusal.detail
                    ));
                }
            };

            let token = claim_res.operator_token.clone();
            if let Err(error) = write_atomic(&token_file, format!("{token}\n").as_bytes(), 0o600) {
                drop(lock_guard);
                cleanup_partial_first_start(&options.directory, created_root);
                return Err(error);
            }

            (true, chosen_format, Some(init_res), Some(claim_res), token)
        }
        DirectoryState::Foreign { .. } => unreachable!("foreign directory refused above"),
    };

    // Write/refresh mode-0600 Git credentials entry for the bound address
    // (preserves the exact existing token on restart).
    let creds_entry = format_git_credentials_entry(bound_addr, &operator_token);
    write_atomic(&git_credentials_file, creds_entry.as_bytes(), 0o600)?;

    // Load & validate the canonical catalog route.
    let catalog_path = config_dir.join("repositories.table");
    let catalog_bytes =
        read_private_regular_bytes(&catalog_path, MAX_CATALOG_FILE_BYTES, "HTTP catalog")?;
    let records = parse_http_catalog(&catalog_bytes)?;
    if records.is_empty() {
        return Err(format!(
            "repository catalog {} contains no routes",
            catalog_path.display()
        ));
    }
    let mut routes = Vec::with_capacity(records.len());
    let mut detected_format = object_format;
    for record in &records {
        let (route, fmt) = open_catalog_route(record, object_format, &options)?;
        detected_format = fmt;
        routes.push(route);
    }
    HttpRepositoryRoute::validate_catalog(&routes).map_err(|error| error.to_string())?;

    let control = StopControl::from_installed_signals(stop_file.as_ref(), signals);
    if control
        .should_stop()
        .map_err(|error| format!("cannot inspect stop control: {error}"))?
    {
        return Ok(0);
    }

    let primary_route = records[0].route.clone();
    let url = format!("http://{bound_addr}{primary_route}");
    let ready = SetupStartReady {
        directory: options.directory.clone(),
        address: bound_addr,
        route: primary_route,
        url,
        object_format: detected_format,
        first_start,
        token_file: token_file.clone(),
        git_credentials_file: git_credentials_file.clone(),
        stop_file: options.stop_file.clone(),
        initial_operator_token: if first_start {
            Some(operator_token)
        } else {
            None
        },
    };

    {
        let mut output = io::stdout().lock();
        if options.json {
            if let Some(init_res) = &init_result {
                writeln!(output, "{}", format_setup_initialized_json(init_res))
                    .map_err(|error| format!("cannot write setup_initialized JSON: {error}"))?;
            }
            if let Some(claim_res) = &claim_result {
                writeln!(output, "{}", format_setup_claimed_json(claim_res))
                    .map_err(|error| format!("cannot write setup_claimed JSON: {error}"))?;
            }
            writeln!(output, "{}", format_setup_start_json_listening(&ready))
                .and_then(|()| output.flush())
                .map_err(|error| format!("cannot write readiness JSON: {error}"))?;
        } else {
            let prog = crate::program_name::program_name();
            write!(output, "{}", format_setup_start_human(&ready, prog))
                .and_then(|()| output.flush())
                .map_err(|error| format!("cannot write startup summary: {error}"))?;
        }
    }

    let force_stop = || control.force_stop();
    let stopped_by_signal = || control.stopped_by_signal();
    let drain = HttpDrainControls {
        force_stop: &force_stop,
        stopped_by_signal: &stopped_by_signal,
        signal_drain_grace: DEFAULT_SIGNAL_DRAIN_GRACE,
    };
    let poll_reload = || CatalogReloadRequest::None;
    let receipt = serve_http_catalog_until_stopped_with_reload_and_drain(
        &listener,
        MAX_IN_FLIGHT,
        routes,
        &|| control.should_stop(),
        &poll_reload,
        drain,
    )
    .map_err(|error| error.to_string())?;

    drop(lock_guard);

    let mut output = io::stdout().lock();
    if options.json {
        writeln!(
            output,
            "{{\"type\":\"smart_http_drained\",\"schema_version\":1,\"accepted\":{},\"completed_transports\":{},\"refused_transports\":{}}}",
            receipt.accepted_sessions(),
            receipt.completed_sessions(),
            receipt.refused_sessions()
        )
        .and_then(|()| output.flush())
        .map_err(|error| format!("cannot report drain JSON: {error}"))?;
    } else {
        writeln!(
            output,
            "FrankenGit stopped cleanly ({} accepted, {} completed).",
            receipt.accepted_sessions(),
            receipt.completed_sessions()
        )
        .and_then(|()| output.flush())
        .map_err(|error| format!("cannot report clean stop: {error}"))?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn non_loopback_listen_refused_and_loopback_twin_permitted() {
        let non_loopback = parse_start_options(&vec_args(&[
            "/tmp/fg-start-non-loopback",
            "--listen",
            "0.0.0.0:8080",
        ]))
        .expect_err("non-loopback listen must be refused");
        assert!(
            non_loopback.contains("docs/TRUSTED_PROXY_PROFILE.md"),
            "refusal must point to proxy guide: {non_loopback}"
        );
        assert!(
            non_loopback.contains("loopback"),
            "refusal must explain loopback-only reason: {non_loopback}"
        );

        let public = parse_start_options(&vec_args(&[
            "/tmp/fg-start-public",
            "--listen",
            "10.0.0.5:8080",
        ]))
        .expect_err("RFC1918 address must be refused by setup start");
        assert!(public.contains("docs/TRUSTED_PROXY_PROFILE.md"), "{public}");

        // Near-identical permitted twins: IPv4 and IPv6 loopback.
        let v4 = parse_start_options(&vec_args(&["/tmp/fg-start-v4", "--listen", "127.0.0.1:0"]))
            .expect("IPv4 loopback must be permitted");
        assert_eq!(v4.listen, "127.0.0.1:0".parse::<SocketAddr>().unwrap());
        assert!(!v4.json);
        assert_eq!(v4.object_format, None);
        assert_eq!(v4.receive_max_input_mib, DEFAULT_RECEIVE_MAX_INPUT_MIB);
        assert_eq!(
            v4.receive_max_expanded_mib,
            DEFAULT_RECEIVE_MAX_EXPANDED_MIB
        );
        assert_eq!(v4.receive_max_blob_mib, None);

        let v6 = parse_start_options(&vec_args(&[
            "/tmp/fg-start-v6",
            "--listen",
            "[::1]:0",
            "--object-format",
            "sha256",
            "--receive-max-input-mib",
            "256",
            "--receive-max-expanded-mib",
            "8192",
            "--receive-max-blob-mib",
            "64",
            "--json",
        ]))
        .expect("IPv6 loopback with receive limits must be permitted");
        assert_eq!(v6.listen, "[::1]:0".parse::<SocketAddr>().unwrap());
        assert!(v6.json);
        assert_eq!(v6.object_format, Some(GitHashAlgorithm::Sha256));
        assert_eq!(v6.receive_max_input_mib, 256);
        assert_eq!(v6.receive_max_expanded_mib, 8192);
        assert_eq!(v6.receive_max_blob_mib, Some(64));

        for bad_args in [
            vec!["/tmp/fg-bad", "--receive-max-input-mib", "0"],
            vec!["/tmp/fg-bad", "--receive-max-input-mib", "1025"],
            vec!["/tmp/fg-bad", "--receive-max-input-mib", "064"],
            vec!["/tmp/fg-bad", "--receive-max-expanded-mib", "0"],
            vec!["/tmp/fg-bad", "--receive-max-expanded-mib", "65537"],
            vec!["/tmp/fg-bad", "--receive-max-blob-mib", "0"],
            vec!["/tmp/fg-bad", "--receive-max-blob-mib", "1025"],
        ] {
            assert!(
                parse_start_options(&vec_args(&bad_args)).is_err(),
                "must refuse invalid receive flag: {bad_args:?}"
            );
        }
    }

    #[test]
    fn credential_helper_quotes_spaces_and_shell_metacharacters_for_inner_sh() {
        let plain = Path::new("/srv/my-forge/config/git-credentials");
        assert_eq!(
            format_git_credential_helper_arg(plain),
            "'store --file=/srv/my-forge/config/git-credentials'"
        );

        let with_space = Path::new("/tmp/my forge/config/git-credentials");
        let quoted_space = format_git_credential_helper_arg(with_space);
        assert!(quoted_space.contains("/tmp/my forge/config/git-credentials"));
        assert!(quoted_space.starts_with("'store --file="));

        let with_meta = Path::new("/tmp/forge-$HOME;touch_pwn/config/git-credentials");
        let quoted_meta = format_git_credential_helper_arg(with_meta);
        // Inner path must be single-quoted so Git's `/bin/sh -c` keeps `$` and `;` literal.
        assert_eq!(
            quoted_meta,
            "'store --file='\"'\"'/tmp/forge-$HOME;touch_pwn/config/git-credentials'\"'\"''"
        );
    }

    #[test]
    fn human_output_shows_token_once_uses_credential_helper_and_hides_token_on_restart() {
        let token = format!("fg_pat_{}", "ab".repeat(32));
        let first = SetupStartReady {
            directory: PathBuf::from("/srv/my-forge"),
            address: "127.0.0.1:18476".parse().unwrap(),
            route: "/default/initial.git".to_owned(),
            url: "http://127.0.0.1:18476/default/initial.git".to_owned(),
            object_format: GitHashAlgorithm::Sha1,
            first_start: true,
            token_file: PathBuf::from("/srv/my-forge/config/operator.token"),
            git_credentials_file: PathBuf::from("/srv/my-forge/config/git-credentials"),
            stop_file: None,
            initial_operator_token: Some(token.clone()),
        };
        let first_text = format_setup_start_human(&first, "frankengit");
        assert!(first_text.contains(&token), "first start shows token once");
        assert!(
            first_text.contains(
                "git -c credential.helper='store --file=/srv/my-forge/config/git-credentials' push http://127.0.0.1:18476/default/initial.git HEAD:refs/heads/main"
            ),
            "{first_text}"
        );
        assert!(
            first_text.contains(
                "git -c credential.helper='store --file=/srv/my-forge/config/git-credentials' clone http://127.0.0.1:18476/default/initial.git"
            ),
            "{first_text}"
        );
        assert!(
            first_text.contains("frankengit setup start '/srv/my-forge' --listen 127.0.0.1:18476"),
            "{first_text}"
        );
        assert!(
            !first_text.contains("http.extraHeader"),
            "must never leak token into git argv via http.extraHeader: {first_text}"
        );

        let restart = SetupStartReady {
            first_start: false,
            initial_operator_token: None,
            ..first
        };
        let restart_text = format_setup_start_human(&restart, "frankengit");
        assert!(
            !restart_text.contains(&token),
            "restart must never print plaintext token again: {restart_text}"
        );
        assert!(
            restart_text.contains("existing token preserved; not printed again"),
            "{restart_text}"
        );
    }
}
