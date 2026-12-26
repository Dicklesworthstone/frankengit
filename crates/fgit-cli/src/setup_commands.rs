//! Single-node first-run setup and one-time setup token lifecycle
//! (`frankengit-epic-zy8q.57`).
//!
//! - `fg setup init <storage-root> <config-dir> ...` initializes the storage
//!   root and first repository, writes the single-node installation config,
//!   catalog, empty v1 credential header, and env file (all `0600`), and mints a
//!   one-time `fg_setup_<64hex>` setup token whose SHA-256 digest and MAC-sealed
//!   state live in root-only `0600` files (`setup-token.json` + `.setup-token.key`).
//! - `fg setup claim <config-dir> --token <fg_setup_...> --idempotency-key <key> ...`
//!   acquires an atomic claim lock, verifies MAC integrity, pending state,
//!   expiry, and constant-time token digest, mints the first operator principal's
//!   canonical `fg_pat_<64hex>` token through `RepositoryAuthorityHead` CAS, and
//!   atomically marks the setup token `claimed` so reuse, expiry, or tampering
//!   is always refused with a typed cause.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use asupersync::util::{EntropySource, OsEntropy};
use fgit_authority::IdempotencyKey;
use fgit_crypto::{hmac_sha256, sha256_digest, verify_mac};
use fgit_forge::event::principal_token::{
    KNOWN_TOKEN_SCOPES, PrincipalTokenAction, PrincipalTokenCommand,
};
use fgit_forge::{ExpectedVersion, PrincipalTokenNumber};
use fgit_identity::entitlement::json_quote;
use fgit_node::smart_http::server::HttpRepositoryRoute;
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode, generate_principal_token};
use fgit_schema::json as bounded_json;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId,
};

use crate::bounded_file::read_private_regular_bytes;
use crate::http_catalog::{format_catalog_field, parse_http_catalog};
use crate::release_rc_commands::{
    PackagingLogEvent, emit_log, hex_lower, parse_hex_32, write_atomic,
};

/// Prefix of a one-time single-node setup token (`fg_setup_` + 64 lowercase hex).
pub const SETUP_TOKEN_PREFIX: &str = "fg_setup_";
/// Exact ASCII length of a one-time setup token.
pub const SETUP_TOKEN_LEN: usize = 9 + 64;
/// Default setup token time-to-live (1 hour).
pub const DEFAULT_SETUP_TOKEN_TTL_SECS: u64 = 3600;
/// Minimum allowed setup token TTL (60 seconds).
pub const MIN_SETUP_TOKEN_TTL_SECS: u64 = 60;
/// Maximum allowed setup token TTL (24 hours).
pub const MAX_SETUP_TOKEN_TTL_SECS: u64 = 86_400;
const MAX_SETUP_RECORD_BYTES: usize = 16 * 1024;
const MAX_SETUP_KEY_BYTES: usize = 256;

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(value) => value,
    None => concat!("fgit-cli/", env!("CARGO_PKG_VERSION")),
};

const SETUP_USAGE: &str = "\
usage:
  fg setup start <directory>
    [--listen <loopback-ip:port>] [--object-format sha1|sha256]
    [--receive-max-input-mib <1..1024>] [--receive-max-expanded-mib <1..65536>]
    [--receive-max-blob-mib <1..1024>] [--stop-file <path>] [--json]
  fg setup init <storage-root> <config-dir>
    [--tenant <32hex>] [--repository <32hex>] [--route </tenant/repo.git>]
    [--object-format sha1|sha256] [--ttl-secs <60..86400>]
    [--listen <loopback-ip:port>] [--stop-file <abs-path>]
    [--backup-receipt-file <abs-path>] [--min-free-bytes <bytes>]
    [--max-backup-age-secs <secs>] [--artifact-manifest <path> --artifact-pubkey <path>]
    [--binary-path <abs-path>] [--now-unix <secs>]
  fg setup claim <config-dir> --token <fg_setup_...> --idempotency-key <key>
    [--principal <32hex>] [--label <text>] [--now-unix <secs>]";

mod start;
pub use start::{
    SetupStartOptions, SetupStartReady, format_setup_start_human,
    format_setup_start_json_listening, run_setup_start,
};

/// Typed outcome of [`setup_init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupInitResult {
    pub setup_token: String,
    pub token_sha256: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub incarnation_id: RepositoryIncarnationId,
    pub route: String,
    pub storage_root: PathBuf,
    pub repo_root: PathBuf,
    pub config_dir: PathBuf,
    pub setup_token_file: PathBuf,
    pub catalog_file: PathBuf,
    pub credentials_file: PathBuf,
    pub env_file: PathBuf,
    pub installation_conf: PathBuf,
}

/// Typed outcome of [`setup_claim`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupClaimResult {
    pub principal_id: PrincipalId,
    pub operator_token: String,
    pub operator_token_sha256: String,
    pub tx_id: String,
    pub claimed_at_unix: u64,
    pub setup_token_revoked: bool,
}

/// Typed refusal from claiming a one-time setup token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupClaimRefusal {
    pub cause: &'static str,
    pub detail: String,
}

/// Configuration inputs for [`setup_init`].
#[derive(Clone, Debug)]
pub struct SetupInitOptions {
    pub storage_root: PathBuf,
    pub config_dir: PathBuf,
    pub tenant: Option<TenantId>,
    pub repository: Option<RepositoryId>,
    pub route: String,
    pub object_format: GitHashAlgorithm,
    pub ttl_secs: u64,
    pub listen_address: SocketAddr,
    pub stop_file: PathBuf,
    pub backup_receipt_file: PathBuf,
    pub min_free_bytes: u64,
    pub max_backup_age_secs: u64,
    pub artifact_manifest_file: Option<PathBuf>,
    pub artifact_manifest_pubkey: Option<PathBuf>,
    pub binary_path: Option<PathBuf>,
    pub now_unix: u64,
}

/// Validates exact grammar of a one-time setup token (`fg_setup_` + 64 lowercase hex).
#[must_use]
pub fn valid_setup_token(raw: &[u8]) -> bool {
    raw.len() == SETUP_TOKEN_LEN
        && raw.starts_with(SETUP_TOKEN_PREFIX.as_bytes())
        && raw[SETUP_TOKEN_PREFIX.len()..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn generate_setup_token() -> String {
    let mut secret = [0_u8; 32];
    OsEntropy.fill_bytes(&mut secret);
    format!("{SETUP_TOKEN_PREFIX}{}", hex_lower(&secret))
}

fn random_nonzero_16() -> [u8; 16] {
    loop {
        let mut bytes = [0_u8; 16];
        OsEntropy.fill_bytes(&mut bytes);
        if bytes != [0_u8; 16] {
            return bytes;
        }
    }
}

/// Entrypoint for `fg setup ...`.
///
/// # Errors
///
/// Returns an actionable usage or operational error.
pub fn run_setup(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] {
        println!("{}", crate::program_name::format_usage(SETUP_USAGE));
        return Ok(0);
    }
    match args[0].as_str() {
        "start" => start::run_setup_start(&args[1..]),
        "init" => run_setup_init(&args[1..]),
        "claim" => run_setup_claim(&args[1..]),
        _ => Err(crate::program_name::format_usage(SETUP_USAGE)),
    }
}

fn run_setup_init(args: &[String]) -> Result<u8, String> {
    if args.len() < 2 || args[0] == "--help" {
        if args.first().map(String::as_str) == Some("--help") {
            println!("{}", crate::program_name::format_usage(SETUP_USAGE));
            return Ok(0);
        }
        return Err(crate::program_name::format_usage(SETUP_USAGE));
    }
    let started = Instant::now();
    let storage_root = abs_path_from_arg(&args[0], "storage-root")?;
    let config_dir = abs_path_from_arg(&args[1], "config-dir")?;
    let mut flags = BTreeMap::<&str, &str>::new();
    let mut idx = 2;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args.get(idx + 1).ok_or_else(|| {
            format!(
                "missing value for {flag}\n{}",
                crate::program_name::format_usage(SETUP_USAGE)
            )
        })?;
        idx += 2;
        match flag {
            "--tenant"
            | "--repository"
            | "--route"
            | "--object-format"
            | "--ttl-secs"
            | "--listen"
            | "--stop-file"
            | "--backup-receipt-file"
            | "--min-free-bytes"
            | "--max-backup-age-secs"
            | "--artifact-manifest"
            | "--artifact-pubkey"
            | "--binary-path"
            | "--now-unix" => {
                if flags.insert(flag, value.as_str()).is_some() {
                    return Err(format!("duplicate {flag}"));
                }
            }
            _ => {
                return Err(format!(
                    "unknown option {flag:?}\n{}",
                    crate::program_name::format_usage(SETUP_USAGE)
                ));
            }
        }
    }

    let tenant = flags
        .get("--tenant")
        .map(|v| TenantId::from_hex(v).map_err(|_| "invalid --tenant hex".to_owned()))
        .transpose()?;
    let repository = flags
        .get("--repository")
        .map(|v| RepositoryId::from_hex(v).map_err(|_| "invalid --repository hex".to_owned()))
        .transpose()?;
    let route = flags
        .get("--route")
        .map_or_else(|| "/default/initial.git".to_owned(), |v| (*v).to_owned());
    let object_format = match flags.get("--object-format").copied() {
        None | Some("sha1") => GitHashAlgorithm::Sha1,
        Some("sha256") => GitHashAlgorithm::Sha256,
        Some(other) => return Err(format!("invalid --object-format {other:?}")),
    };
    let ttl_secs = match flags.get("--ttl-secs") {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| format!("invalid --ttl-secs {v:?}"))?,
        None => DEFAULT_SETUP_TOKEN_TTL_SECS,
    };
    let listen_address: SocketAddr = flags
        .get("--listen")
        .copied()
        .unwrap_or("127.0.0.1:8080")
        .parse()
        .map_err(|_| "invalid --listen address (expected numeric IP:port)".to_owned())?;
    let stop_file = flags.get("--stop-file").map_or_else(
        || PathBuf::from("/run/frankengit/stop"),
        |v| PathBuf::from(*v),
    );
    let backup_receipt_file = flags.get("--backup-receipt-file").map_or_else(
        || storage_root.join("backup-receipt.json"),
        |v| PathBuf::from(*v),
    );
    let min_free_bytes = match flags.get("--min-free-bytes") {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| format!("invalid --min-free-bytes {v:?}"))?,
        None => 1024 * 1024 * 1024,
    };
    let max_backup_age_secs = match flags.get("--max-backup-age-secs") {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| format!("invalid --max-backup-age-secs {v:?}"))?,
        None => 90_000,
    };
    let artifact_manifest_file = flags.get("--artifact-manifest").map(PathBuf::from);
    let artifact_manifest_pubkey = flags.get("--artifact-pubkey").map(PathBuf::from);
    let binary_path = flags.get("--binary-path").map(PathBuf::from);
    let now_unix = match flags.get("--now-unix") {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| format!("invalid --now-unix {v:?}"))?,
        None => current_unix_seconds(),
    };

    let result = setup_init(&SetupInitOptions {
        storage_root,
        config_dir,
        tenant,
        repository,
        route,
        object_format,
        ttl_secs,
        listen_address,
        stop_file,
        backup_receipt_file,
        min_free_bytes,
        max_backup_age_secs,
        artifact_manifest_file,
        artifact_manifest_pubkey,
        binary_path,
        now_unix,
    })?;

    emit_log(&PackagingLogEvent {
        sha: BUILD_SHA,
        artifact_sha256: &result.token_sha256,
        target: &host_target(),
        step: "setup_init",
        elapsed_ms: elapsed_ms(started),
        doctor_check: "none",
        status: "pass",
        outcome: "initialized",
        refusal_cause: None,
    });

    println!(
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
    );
    Ok(0)
}

fn run_setup_claim(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args[0] == "--help" {
        if args.first().map(String::as_str) == Some("--help") {
            println!("{}", crate::program_name::format_usage(SETUP_USAGE));
            return Ok(0);
        }
        return Err(crate::program_name::format_usage(SETUP_USAGE));
    }
    let started = Instant::now();
    let config_dir = abs_path_from_arg(&args[0], "config-dir")?;
    let mut flags = BTreeMap::<&str, &str>::new();
    let mut idx = 1;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args.get(idx + 1).ok_or_else(|| {
            format!(
                "missing value for {flag}\n{}",
                crate::program_name::format_usage(SETUP_USAGE)
            )
        })?;
        idx += 2;
        match flag {
            "--token" | "--idempotency-key" | "--principal" | "--label" | "--now-unix" => {
                if flags.insert(flag, value.as_str()).is_some() {
                    return Err(format!("duplicate {flag}"));
                }
            }
            _ => {
                return Err(format!(
                    "unknown option {flag:?}\n{}",
                    crate::program_name::format_usage(SETUP_USAGE)
                ));
            }
        }
    }
    let raw_token = *flags.get("--token").ok_or_else(|| {
        format!(
            "--token is required\n{}",
            crate::program_name::format_usage(SETUP_USAGE)
        )
    })?;
    let idempotency_key = *flags.get("--idempotency-key").ok_or_else(|| {
        format!(
            "--idempotency-key is required\n{}",
            crate::program_name::format_usage(SETUP_USAGE)
        )
    })?;
    let principal = flags
        .get("--principal")
        .map(|v| PrincipalId::from_hex(v).map_err(|_| "invalid --principal hex".to_owned()))
        .transpose()?;
    let label = flags.get("--label").copied().unwrap_or("initial-operator");
    let now_unix = match flags.get("--now-unix") {
        Some(v) => v
            .parse::<u64>()
            .map_err(|_| format!("invalid --now-unix {v:?}"))?,
        None => current_unix_seconds(),
    };

    match setup_claim(
        &config_dir,
        raw_token,
        idempotency_key,
        principal,
        label,
        now_unix,
    ) {
        Ok(result) => {
            emit_log(&PackagingLogEvent {
                sha: BUILD_SHA,
                artifact_sha256: &result.operator_token_sha256,
                target: &host_target(),
                step: "setup_claim",
                elapsed_ms: elapsed_ms(started),
                doctor_check: "none",
                status: "pass",
                outcome: "claimed",
                refusal_cause: None,
            });
            println!(
                "{{\"type\":\"setup_claimed\",\"schema_version\":1,\"outcome\":\"committed\",\"principal_id\":{},\"operator_token\":{},\"operator_token_sha256\":{},\"tx_id\":{},\"claimed_at_unix\":{},\"setup_token_revoked\":{}}}",
                json_quote(&result.principal_id.to_string()),
                json_quote(&result.operator_token),
                json_quote(&result.operator_token_sha256),
                json_quote(&result.tx_id),
                result.claimed_at_unix,
                result.setup_token_revoked,
            );
            Ok(0)
        }
        Err(refusal) => {
            emit_log(&PackagingLogEvent {
                sha: BUILD_SHA,
                artifact_sha256: "",
                target: &host_target(),
                step: "setup_claim",
                elapsed_ms: elapsed_ms(started),
                doctor_check: "none",
                status: "fail",
                outcome: "refused",
                refusal_cause: Some(refusal.cause),
            });
            println!(
                "{{\"type\":\"setup_claimed\",\"schema_version\":1,\"outcome\":\"refused\",\"refusal_cause\":{},\"detail\":{}}}",
                json_quote(refusal.cause),
                json_quote(&refusal.detail),
            );
            Ok(3)
        }
    }
}

/// Initializes a single-node FrankenGit installation: creates the storage root
/// (`0700`), initializes the first canonical repository, writes the validated
/// catalog, `0600` credential header, env file, and `installation.conf`, and
/// writes the MAC-protected one-time setup token file (`0600`).
///
/// # Errors
///
/// Refuses invalid options, non-loopback listen addresses, existing setup token
/// state, or storage initialization failures.
pub fn setup_init(options: &SetupInitOptions) -> Result<SetupInitResult, String> {
    if options.ttl_secs < MIN_SETUP_TOKEN_TTL_SECS || options.ttl_secs > MAX_SETUP_TOKEN_TTL_SECS {
        return Err(format!(
            "--ttl-secs must be within {MIN_SETUP_TOKEN_TTL_SECS}..={MAX_SETUP_TOKEN_TTL_SECS}"
        ));
    }
    if !options.listen_address.ip().is_loopback() {
        return Err(
            "single-node fg setup init requires a numeric loopback --listen address (127.0.0.1 or ::1)"
                .to_owned(),
        );
    }
    HttpRepositoryRoute::validate_path(&options.route).map_err(|error| error.to_string())?;
    reject_control_or_quote(&options.storage_root.to_string_lossy(), "storage-root")?;
    reject_control_or_quote(&options.config_dir.to_string_lossy(), "config-dir")?;
    reject_control_or_quote(&options.stop_file.to_string_lossy(), "stop-file")?;
    reject_control_or_quote(
        &options.backup_receipt_file.to_string_lossy(),
        "backup-receipt-file",
    )?;
    if let Some(manifest) = &options.artifact_manifest_file {
        reject_control_or_quote(&manifest.to_string_lossy(), "artifact-manifest")?;
    }
    if let Some(pubkey) = &options.artifact_manifest_pubkey {
        reject_control_or_quote(&pubkey.to_string_lossy(), "artifact-pubkey")?;
    }
    if let Some(bin) = &options.binary_path {
        reject_control_or_quote(&bin.to_string_lossy(), "binary-path")?;
    }

    if let Ok(meta) = fs::symlink_metadata(&options.storage_root)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(format!(
            "refusing non-directory or symlink storage_root {}",
            options.storage_root.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&options.config_dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(format!(
            "refusing non-directory or symlink config_dir {}",
            options.config_dir.display()
        ));
    }
    let setup_token_file = options.config_dir.join("setup-token.json");
    let setup_key_file = options.config_dir.join(".setup-token.key");
    if fs::symlink_metadata(&setup_token_file).is_ok()
        || fs::symlink_metadata(&setup_key_file).is_ok()
    {
        return Err(format!(
            "setup token state already exists in {}; refusing to overwrite an initialized installation",
            options.config_dir.display()
        ));
    }

    ensure_dir_mode(&options.storage_root, 0o700)?;
    ensure_dir_mode(&options.config_dir, 0o750)?;
    let creds_dir = options.config_dir.join("credentials");
    ensure_dir_mode(&creds_dir, 0o700)?;

    let tenant_id = options
        .tenant
        .unwrap_or_else(|| TenantId::from_bytes(random_nonzero_16()));
    let repository_id = options
        .repository
        .unwrap_or_else(|| RepositoryId::from_bytes(random_nonzero_16()));
    let repo_root = options
        .storage_root
        .join(format!("{tenant_id}-{repository_id}"));
    ensure_dir_mode(&repo_root, 0o700)?;

    let (node, _) = OneNode::init(
        NodeConfig::new(repo_root.clone(), tenant_id, repository_id)
            .with_object_format(options.object_format),
    )
    .map_err(|error| format!("cannot initialize first repository: {error}"))?;
    let incarnation_id = node.repository_incarnation_id();
    node.shutdown()
        .map_err(|error| format!("cannot cleanly shut down initialized repository: {error}"))?;

    let credentials_file = creds_dir.join(format!("{tenant_id}-{repository_id}.tokens"));
    let credentials_body =
        format!("frankengit-http-credentials-v1 {tenant_id} {repository_id} {incarnation_id}\n");
    write_atomic(&credentials_file, credentials_body.as_bytes(), 0o600)?;

    let catalog_file = options.config_dir.join("repositories.table");
    let catalog_body = format!(
        "# FrankenGit single-node HTTP repository catalog\n\
         frankengit-http-repositories-v1\n\
         {} {} {} {} {} {} receive,issues,outcomes,pulls,source -\n",
        options.route,
        format_catalog_field(&repo_root.display().to_string()),
        tenant_id,
        repository_id,
        incarnation_id,
        format_catalog_field(&credentials_file.display().to_string()),
    );
    parse_http_catalog(catalog_body.as_bytes())
        .map_err(|error| format!("generated catalog failed validation: {error}"))?;
    write_atomic(&catalog_file, catalog_body.as_bytes(), 0o600)?;

    let env_file = options.config_dir.join("frankengit.env");
    let env_body = format!(
        "# FrankenGit single-node systemd environment\n\
         FG_LISTEN_ADDRESS={}\n\
         FG_REPOSITORIES_FILE={}\n\
         FG_STOP_FILE={}\n\
         FG_BACKUP_RECEIPT_FILE={}\n\
         FG_CONFIG_DIR={}\n\
         FG_ALLOW_FLAGS=--allow-receive --allow-issues --allow-outcomes --allow-pulls --allow-source\n",
        options.listen_address,
        catalog_file.display(),
        options.stop_file.display(),
        options.backup_receipt_file.display(),
        options.config_dir.display(),
    );
    write_atomic(&env_file, env_body.as_bytes(), 0o600)?;

    let installation_conf = options.config_dir.join("installation.conf");
    let mut conf_body = format!(
        "# FrankenGit single-node installation configuration\n\
         data_dir = {}\n\
         catalog_file = {}\n\
         env_file = {}\n\
         listen_address = {}\n\
         backup_receipt_file = {}\n\
         max_backup_age_secs = {}\n\
         min_free_bytes = {}\n\
         setup_token_file = {}\n",
        options.storage_root.display(),
        catalog_file.display(),
        env_file.display(),
        options.listen_address,
        options.backup_receipt_file.display(),
        options.max_backup_age_secs,
        options.min_free_bytes,
        setup_token_file.display(),
    );
    if let Some(manifest) = &options.artifact_manifest_file {
        let _ = std::fmt::Write::write_fmt(
            &mut conf_body,
            format_args!("artifact_manifest_file = {}\n", manifest.display()),
        );
    }
    if let Some(pubkey) = &options.artifact_manifest_pubkey {
        let _ = std::fmt::Write::write_fmt(
            &mut conf_body,
            format_args!("artifact_manifest_pubkey = {}\n", pubkey.display()),
        );
    }
    if let Some(bin) = &options.binary_path {
        let _ = std::fmt::Write::write_fmt(
            &mut conf_body,
            format_args!("binary_path = {}\n", bin.display()),
        );
    }
    write_atomic(&installation_conf, conf_body.as_bytes(), 0o600)?;

    let setup_token = generate_setup_token();
    let token_sha256_bytes = sha256_digest(setup_token.as_bytes());
    let token_sha256 = hex_lower(&token_sha256_bytes);
    let mut mac_key = [0_u8; 32];
    OsEntropy.fill_bytes(&mut mac_key);
    let expires_at_unix = options.now_unix.saturating_add(options.ttl_secs);

    let record = SetupTokenRecord {
        state: SetupTokenState::Pending,
        tenant_id,
        repository_id,
        incarnation_id,
        object_format: options.object_format,
        route: options.route.clone(),
        repo_root: repo_root.clone(),
        token_sha256: token_sha256_bytes,
        issued_at_unix: options.now_unix,
        expires_at_unix,
        claimed_at_unix: None,
        claimed_principal: None,
    };

    write_exclusive(
        &setup_key_file,
        format!("{}\n", hex_lower(&mac_key)).as_bytes(),
        0o600,
    )?;
    let encoded = record.encode_with_mac(&mac_key);
    if let Err(error) = write_exclusive(&setup_token_file, encoded.as_bytes(), 0o600) {
        let _ = fs::remove_file(&setup_key_file);
        return Err(error);
    }

    Ok(SetupInitResult {
        setup_token,
        token_sha256,
        issued_at_unix: options.now_unix,
        expires_at_unix,
        tenant_id,
        repository_id,
        incarnation_id,
        route: options.route.clone(),
        storage_root: options.storage_root.clone(),
        repo_root,
        config_dir: options.config_dir.clone(),
        setup_token_file,
        catalog_file,
        credentials_file,
        env_file,
        installation_conf,
    })
}

/// Atomically claims a one-time setup token, mints the first operator principal's
/// canonical `fg_pat_<64hex>` token through `RepositoryAuthorityHead` CAS, and
/// permanently marks the setup token as `claimed`.
///
/// # Errors
///
/// Returns [`SetupClaimRefusal`] naming the exact typed cause (`setup_token_missing`,
/// `setup_token_tampered`, `setup_token_reused`, `setup_token_expired`,
/// `setup_token_busy`, or `setup_claim_failed`).
pub fn setup_claim(
    config_dir: &Path,
    presented_token: &str,
    idempotency_key: &str,
    requested_principal: Option<PrincipalId>,
    label: &str,
    now_unix: u64,
) -> Result<SetupClaimResult, SetupClaimRefusal> {
    let lock_path = config_dir.join(".setup-token.claim.lock");
    let _lock = ClaimLockGuard::acquire(&lock_path)?;

    let key_path = config_dir.join(".setup-token.key");
    let token_path = config_dir.join("setup-token.json");
    let key_bytes = read_private_regular_bytes(&key_path, MAX_SETUP_KEY_BYTES, "setup token key")
        .map_err(|detail| SetupClaimRefusal {
        cause: if detail.contains("absent") || detail.contains("No such file") {
            "setup_token_missing"
        } else {
            "setup_token_tampered"
        },
        detail,
    })?;
    let mac_key = parse_hex_32(
        std::str::from_utf8(&key_bytes)
            .map_err(|_| SetupClaimRefusal {
                cause: "setup_token_tampered",
                detail: "setup token key is not valid UTF-8".to_owned(),
            })?
            .trim(),
    )
    .map_err(|detail| SetupClaimRefusal {
        cause: "setup_token_tampered",
        detail,
    })?;

    let record_bytes =
        read_private_regular_bytes(&token_path, MAX_SETUP_RECORD_BYTES, "setup token file")
            .map_err(|detail| SetupClaimRefusal {
                cause: if detail.contains("absent") || detail.contains("No such file") {
                    "setup_token_missing"
                } else {
                    "setup_token_tampered"
                },
                detail,
            })?;
    let record_text = std::str::from_utf8(&record_bytes).map_err(|_| SetupClaimRefusal {
        cause: "setup_token_tampered",
        detail: "setup token file is not valid UTF-8".to_owned(),
    })?;
    let (record, stored_mac) =
        SetupTokenRecord::decode(record_text).map_err(|detail| SetupClaimRefusal {
            cause: "setup_token_tampered",
            detail,
        })?;
    let expected_mac = record.compute_mac(&mac_key);
    if !verify_mac(&stored_mac, &expected_mac) {
        return Err(SetupClaimRefusal {
            cause: "setup_token_tampered",
            detail: "setup token record integrity MAC mismatch".to_owned(),
        });
    }

    if record.state != SetupTokenState::Pending {
        return Err(SetupClaimRefusal {
            cause: "setup_token_reused",
            detail: "setup token has already been claimed and revoked".to_owned(),
        });
    }
    if now_unix >= record.expires_at_unix {
        return Err(SetupClaimRefusal {
            cause: "setup_token_expired",
            detail: format!(
                "setup token expired at unix {} (current unix {})",
                record.expires_at_unix, now_unix
            ),
        });
    }
    if !valid_setup_token(presented_token.as_bytes()) {
        return Err(SetupClaimRefusal {
            cause: "setup_token_tampered",
            detail: "presented setup token does not match fg_setup_<64hex> grammar".to_owned(),
        });
    }
    let presented_digest = sha256_digest(presented_token.as_bytes());
    if !verify_mac(&record.token_sha256, &presented_digest) {
        return Err(SetupClaimRefusal {
            cause: "setup_token_tampered",
            detail: "presented setup token does not match stored digest".to_owned(),
        });
    }

    let principal_id =
        requested_principal.unwrap_or_else(|| PrincipalId::from_bytes(random_nonzero_16()));
    if principal_id.as_bytes() == &[0; 16] {
        return Err(SetupClaimRefusal {
            cause: "setup_claim_failed",
            detail: "operator principal ID must be non-zero".to_owned(),
        });
    }
    let idem_key = IdempotencyKey::new(idempotency_key.as_bytes().to_vec()).map_err(|error| {
        SetupClaimRefusal {
            cause: "setup_claim_failed",
            detail: format!("invalid idempotency key: {error}"),
        }
    })?;

    let mut node = OneNode::open_existing(
        NodeConfig::new(
            record.repo_root.clone(),
            record.tenant_id,
            record.repository_id,
        )
        .with_object_format(record.object_format)
        .with_expected_repository_incarnation(record.incarnation_id),
    )
    .map_err(|error| SetupClaimRefusal {
        cause: "setup_claim_failed",
        detail: format!("cannot open initialized repository: {error}"),
    })?;
    if let Err(error) = node.bring_into_service_at_current_head() {
        let _ = node.shutdown();
        return Err(SetupClaimRefusal {
            cause: "setup_claim_failed",
            detail: format!("cannot bring repository into service: {error}"),
        });
    }

    let operator_token = generate_principal_token();
    let operator_token_digest = sha256_digest(operator_token.as_bytes());
    let mut scopes: Vec<String> = KNOWN_TOKEN_SCOPES.iter().map(|s| (*s).to_owned()).collect();
    scopes.sort();
    scopes.dedup();
    let command = PrincipalTokenCommand {
        number: PrincipalTokenNumber::FIRST,
        expected_version: ExpectedVersion::NewStream,
        action: PrincipalTokenAction::Create {
            principal: principal_id,
            token_sha256: operator_token_digest,
            scopes,
            ref_scope_spec: String::new(),
            expires_at: None,
            label: label.to_owned(),
        },
    };
    let request = crate::command_request_context(&node);
    let session = LoopbackReceiveSession::authenticated(principal_id, idem_key);
    let outcome = node
        .runtime()
        .block_on(node.admit_principal_token_durable_in(
            &request,
            &session,
            &command,
            Default::default(),
        ));
    let shutdown = node.shutdown();
    let (tx_id, terminal) = outcome.map_err(|error| SetupClaimRefusal {
        cause: "setup_claim_failed",
        detail: format!("cannot admit initial operator token: {error}"),
    })?;
    if let Err(error) = shutdown {
        return Err(SetupClaimRefusal {
            cause: "setup_claim_failed",
            detail: format!("repository shutdown failed after admission: {error}"),
        });
    }
    if !matches!(terminal.outcome, DecisionOutcome::Committed { .. }) {
        return Err(SetupClaimRefusal {
            cause: "setup_claim_failed",
            detail: format!(
                "initial operator token admission was refused: {:?}",
                terminal.outcome
            ),
        });
    }

    let claimed_record = SetupTokenRecord {
        state: SetupTokenState::Claimed,
        claimed_at_unix: Some(now_unix),
        claimed_principal: Some(principal_id),
        ..record
    };
    let claimed_encoded = claimed_record.encode_with_mac(&mac_key);
    write_atomic(&token_path, claimed_encoded.as_bytes(), 0o600).map_err(|detail| {
        SetupClaimRefusal {
            cause: "setup_claim_failed",
            detail: format!(
                "operator token committed ({tx_id}) but setup token revocation failed: {detail}"
            ),
        }
    })?;

    Ok(SetupClaimResult {
        principal_id,
        operator_token,
        operator_token_sha256: hex_lower(&operator_token_digest),
        tx_id: tx_id.to_string(),
        claimed_at_unix: now_unix,
        setup_token_revoked: true,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SetupTokenState {
    Pending,
    Claimed,
}

impl SetupTokenState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Claimed => "claimed",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "pending" => Ok(Self::Pending),
            "claimed" => Ok(Self::Claimed),
            other => Err(format!("invalid setup token state {other:?}")),
        }
    }
}

#[derive(Clone, Debug)]
struct SetupTokenRecord {
    state: SetupTokenState,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    incarnation_id: RepositoryIncarnationId,
    object_format: GitHashAlgorithm,
    route: String,
    repo_root: PathBuf,
    token_sha256: [u8; 32],
    issued_at_unix: u64,
    expires_at_unix: u64,
    claimed_at_unix: Option<u64>,
    claimed_principal: Option<PrincipalId>,
}

impl SetupTokenRecord {
    fn canonical_fields(&self) -> String {
        let format_str = match self.object_format {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        format!(
            "state={}\ntenant_id={}\nrepository_id={}\nincarnation_id={}\nobject_format={}\nroute={}\nrepo_root={}\ntoken_sha256={}\nissued_at_unix={}\nexpires_at_unix={}\nclaimed_at_unix={}\nclaimed_principal={}\n",
            self.state.as_str(),
            self.tenant_id,
            self.repository_id,
            self.incarnation_id,
            format_str,
            self.route,
            self.repo_root.display(),
            hex_lower(&self.token_sha256),
            self.issued_at_unix,
            self.expires_at_unix,
            self.claimed_at_unix
                .map_or_else(|| "none".to_owned(), |v| v.to_string()),
            self.claimed_principal
                .map_or_else(|| "none".to_owned(), |p| p.to_string()),
        )
    }

    fn compute_mac(&self, key: &[u8; 32]) -> [u8; 32] {
        let fields = self.canonical_fields();
        let mut msg = Vec::with_capacity(32 + fields.len());
        msg.extend_from_slice(b"frankengit-setup-token-v1\0");
        msg.extend_from_slice(fields.as_bytes());
        hmac_sha256(key, &msg)
    }

    fn encode_with_mac(&self, key: &[u8; 32]) -> String {
        let mac = self.compute_mac(key);
        let format_str = match self.object_format {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        format!(
            "{{\n  \"schema\": \"frankengit-setup-token-v1\",\n  \"state\": {},\n  \"tenant_id\": {},\n  \"repository_id\": {},\n  \"incarnation_id\": {},\n  \"object_format\": {},\n  \"route\": {},\n  \"repo_root\": {},\n  \"token_sha256\": {},\n  \"issued_at_unix\": {},\n  \"expires_at_unix\": {},\n  \"claimed_at_unix\": {},\n  \"claimed_principal\": {},\n  \"integrity_mac\": {}\n}}\n",
            json_quote(self.state.as_str()),
            json_quote(&self.tenant_id.to_string()),
            json_quote(&self.repository_id.to_string()),
            json_quote(&self.incarnation_id.to_string()),
            json_quote(format_str),
            json_quote(&self.route),
            json_quote(&self.repo_root.display().to_string()),
            json_quote(&hex_lower(&self.token_sha256)),
            self.issued_at_unix,
            self.expires_at_unix,
            self.claimed_at_unix
                .map_or_else(|| "null".to_owned(), |v| v.to_string()),
            self.claimed_principal
                .map_or_else(|| "null".to_owned(), |p| json_quote(&p.to_string())),
            json_quote(&hex_lower(&mac)),
        )
    }

    fn decode(text: &str) -> Result<(Self, [u8; 32]), String> {
        const ALLOWED_KEYS: [&str; 14] = [
            "schema",
            "state",
            "tenant_id",
            "repository_id",
            "incarnation_id",
            "object_format",
            "route",
            "repo_root",
            "token_sha256",
            "issued_at_unix",
            "expires_at_unix",
            "claimed_at_unix",
            "claimed_principal",
            "integrity_mac",
        ];
        let parsed = bounded_json::parse(text.as_bytes())
            .map_err(|reason| format!("invalid setup token JSON ({reason})"))?;
        let obj = parsed
            .object()
            .ok_or_else(|| "setup token record must be a JSON object".to_owned())?;
        for key in obj.keys() {
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                return Err(format!("unexpected field {key:?} in setup token record"));
            }
        }
        if json_req_str(obj, "schema")? != "frankengit-setup-token-v1" {
            return Err("unexpected setup token schema".to_owned());
        }
        let state = SetupTokenState::parse(json_req_str(obj, "state")?)?;
        let tenant_id = TenantId::from_hex(json_req_str(obj, "tenant_id")?)
            .map_err(|_| "invalid tenant_id in setup token".to_owned())?;
        let repository_id = RepositoryId::from_hex(json_req_str(obj, "repository_id")?)
            .map_err(|_| "invalid repository_id in setup token".to_owned())?;
        let incarnation_id =
            RepositoryIncarnationId::from_hex(json_req_str(obj, "incarnation_id")?)
                .map_err(|_| "invalid incarnation_id in setup token".to_owned())?;
        let object_format = match json_req_str(obj, "object_format")? {
            "sha1" => GitHashAlgorithm::Sha1,
            "sha256" => GitHashAlgorithm::Sha256,
            _ => return Err("invalid object_format in setup token".to_owned()),
        };
        let route = json_req_str(obj, "route")?.to_owned();
        let repo_root = PathBuf::from(json_req_str(obj, "repo_root")?);
        let token_sha256 = parse_hex_32(json_req_str(obj, "token_sha256")?)?;
        let issued_at_unix = json_req_u64(obj, "issued_at_unix")?;
        let expires_at_unix = json_req_u64(obj, "expires_at_unix")?;
        let claimed_at_unix = json_opt_u64(obj, "claimed_at_unix")?;
        let claimed_principal = json_opt_str(obj, "claimed_principal")?
            .map(|hex| {
                PrincipalId::from_hex(hex)
                    .map_err(|_| "invalid claimed_principal in setup token".to_owned())
            })
            .transpose()?;
        let integrity_mac = parse_hex_32(json_req_str(obj, "integrity_mac")?)?;
        Ok((
            Self {
                state,
                tenant_id,
                repository_id,
                incarnation_id,
                object_format,
                route,
                repo_root,
                token_sha256,
                issued_at_unix,
                expires_at_unix,
                claimed_at_unix,
                claimed_principal,
            },
            integrity_mac,
        ))
    }
}

fn json_req_str<'a>(obj: &'a bounded_json::Object, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing field {key:?} in setup token record"))?
        .text()
        .ok_or_else(|| format!("expected string for {key:?}"))
}

fn json_req_u64(obj: &bounded_json::Object, key: &str) -> Result<u64, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing field {key:?} in setup token record"))?
        .unsigned()
        .ok_or_else(|| format!("expected unsigned integer for {key:?}"))
}

fn json_opt_u64(obj: &bounded_json::Object, key: &str) -> Result<Option<u64>, String> {
    match obj
        .get(key)
        .ok_or_else(|| format!("missing field {key:?} in setup token record"))?
    {
        bounded_json::Value::Null => Ok(None),
        other => other
            .unsigned()
            .map(Some)
            .ok_or_else(|| format!("expected null or unsigned integer for {key:?}")),
    }
}

fn json_opt_str<'a>(obj: &'a bounded_json::Object, key: &str) -> Result<Option<&'a str>, String> {
    match obj
        .get(key)
        .ok_or_else(|| format!("missing field {key:?} in setup token record"))?
    {
        bounded_json::Value::Null => Ok(None),
        other => other
            .text()
            .map(Some)
            .ok_or_else(|| format!("expected null or string for {key:?}")),
    }
}

struct ClaimLockGuard(PathBuf);

impl ClaimLockGuard {
    fn acquire(path: &Path) -> Result<Self, SetupClaimRefusal> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path).map_err(|error| SetupClaimRefusal {
            cause: if error.kind() == std::io::ErrorKind::AlreadyExists {
                "setup_token_busy"
            } else {
                "setup_claim_failed"
            },
            detail: format!(
                "cannot acquire setup claim lock {}: {error}",
                path.display()
            ),
        })?;
        Ok(Self(path.to_path_buf()))
    }
}

impl Drop for ClaimLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn ensure_dir_mode(path: &Path, mode: u32) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink directory {}", path.display()));
            }
            if !meta.is_dir() {
                return Err(format!("expected directory at {}", path.display()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)
                .map_err(|err| format!("cannot create directory {}: {err}", path.display()))?;
            let created = fs::symlink_metadata(path)
                .map_err(|err| format!("cannot inspect directory {}: {err}", path.display()))?;
            if created.file_type().is_symlink() || !created.is_dir() {
                return Err(format!(
                    "refusing non-directory or symlink at {}",
                    path.display()
                ));
            }
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect directory {}: {error}",
                path.display()
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("cannot set mode {mode:o} on {}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn write_exclusive(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

fn reject_control_or_quote(value: &str, name: &str) -> Result<(), String> {
    if value
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    {
        return Err(format!(
            "{name} must not contain control characters, quotes, or backslashes"
        ));
    }
    Ok(())
}

fn abs_path_from_arg(raw: &str, name: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        Ok(path)
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .map_err(|error| format!("cannot resolve {name}: {error}"))
    }
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn host_target() -> String {
    format!(
        "{}-unknown-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}
