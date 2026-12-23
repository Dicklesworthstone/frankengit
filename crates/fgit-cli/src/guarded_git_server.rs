//! Executable `fg serve` binding for the guarded raw Git service. Other CLI
//! commands keep the existing library dispatcher. No repository is initialized
//! implicitly, and a receive principal is never inferred from the peer.

use fgit_cli::CliOutcome;
use fgit_node::{
    GitDaemonReceiveProcessingTimeout, GitDaemonServerLimits, GitDaemonSessionTimeout,
    GitDaemonSessionWorkScaling, NodeConfig, OneNode, RepositoryResolutionInput, UploadKeepalive,
};
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

pub(crate) const USAGE: &str = "usage: fg serve <storage-root> <tenant-id-hex> <repository-id-hex> <listen-address> [--expected-incarnation <id>] [--max-sessions <1..1000000> --max-in-flight <1..16> | --continuous --stop-file <absent-path> [--max-in-flight <1..16>]] [--receive-principal <principal-id-hex> [--allow-unauthenticated-network-push]] [--session-timeout-secs <non-zero>] [--session-secs-per-mib <n>] [--session-max-extension-secs <n>] [--processing-timeout-secs <non-zero>] [--receive-max-input-mib <non-zero>] [--receive-max-expanded-mib <non-zero>] [--receive-max-blob-mib <1..1024>] [--pack-max-expanded-mib <non-zero>] [--upload-max-graph-edges <1..268435456>] [--upload-keepalive-secs <0..300>] [--pack-max-blob-mib <non-zero>] [--pack-compression default|adaptive] [--pack-cache-mib <0..65536>] [--received-pack-cache-mib <0..65536>] [--enable-ref-in-want] [--enable-object-info] [--no-upload-visibility-warmup] [--no-persistent-upload-visibility] [--require-lfs-payloads <absolute-private-directory>]";

struct Prepared {
    /// The operator explicitly accepted that any network peer can push as the
    /// receive principal (the git protocol carries no client authentication).
    unauthenticated_network_push: bool,
    configuration: NodeConfig,
    listen: String,
    limits: GitDaemonServerLimits,
    stop_file: Option<PathBuf>,
    receive_enabled: bool,
}
fn integer(value: &str, flag: &str, zero: bool) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {flag}: expected a decimal integer"));
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|n| zero || *n != 0)
        .ok_or_else(|| format!("invalid {flag}: integer is zero or out of range"))
}
fn mib(value: &str, flag: &str) -> Result<usize, String> {
    integer(value, flag, false)?
        .checked_mul(1_048_576)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| format!("{flag} exceeds the platform byte envelope"))
}
fn parse(arguments: &[String]) -> Result<Prepared, String> {
    if arguments.first().map(String::as_str) != Some("serve") {
        return Err(USAGE.into());
    }
    let mut flags = BTreeMap::new();
    let mut positional = Vec::new();
    let mut unauthenticated_network_push = false;
    let mut continuous = false;
    let mut index = 1;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        if argument == "--continuous" {
            if continuous {
                return Err("duplicate --continuous".into());
            }
            continuous = true;
            index += 1;
            continue;
        }
        if argument == "--allow-unauthenticated-network-push" {
            if unauthenticated_network_push {
                return Err(format!("duplicate {argument}"));
            }
            unauthenticated_network_push = true;
            index += 1;
            continue;
        }
        if UPLOAD_PACK_FEATURE_FLAGS.contains(&argument) {
            if flags.insert(argument, "").is_some() {
                return Err(format!("duplicate {argument}"));
            }
            index += 1;
            continue;
        }
        if argument.starts_with("--") {
            if !matches!(
                argument,
                "--expected-incarnation"
                    | "--receive-principal"
                    | "--max-sessions"
                    | "--max-in-flight"
                    | "--stop-file"
            ) && !SESSION_AND_ENVELOPE_FLAGS.contains(&argument)
            {
                return Err(USAGE.into());
            }
            let value = arguments
                .get(index + 1)
                .ok_or_else(|| USAGE.to_owned())?
                .as_str();
            if flags.insert(argument, value).is_some() {
                return Err(format!("duplicate {argument}"));
            }
            index += 2;
        } else {
            positional.push(argument);
            index += 1;
        }
    }
    let [root, tenant, repository, listen] = positional.as_slice() else {
        return Err(USAGE.into());
    };
    if unauthenticated_network_push && !flags.contains_key("--receive-principal") {
        return Err("--allow-unauthenticated-network-push requires --receive-principal".into());
    }
    if flags.contains_key("--receive-principal") && !unauthenticated_network_push {
        // The git daemon protocol authenticates nobody: every client that can
        // connect pushes as the receive principal. Keep that to this host
        // unless the operator says, by name, that the network is trusted.
        let resolved: Vec<SocketAddr> = (*listen)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve listen address {listen}: {e}"))?
            .collect();
        if resolved.is_empty() || resolved.iter().any(|address| !address.ip().is_loopback()) {
            return Err(format!(
                "refusing to serve receive-pack on non-loopback {listen}: the git protocol \
                 carries no client authentication, so any peer could push as the receive \
                 principal; bind to loopback or pass --allow-unauthenticated-network-push"
            ));
        }
    }
    let stop_file = match (continuous, flags.get("--stop-file")) {
        (false, None) => None,
        (true, Some(path)) if !path.is_empty() && !flags.contains_key("--max-sessions") => {
            Some(PathBuf::from(*path))
        }
        (true, Some(_)) if flags.contains_key("--max-sessions") => {
            return Err("--continuous cannot be combined with --max-sessions".into());
        }
        _ => {
            return Err("--continuous and a nonempty --stop-file must be supplied together".into());
        }
    };
    if !continuous && flags.contains_key("--max-sessions") != flags.contains_key("--max-in-flight")
    {
        return Err("--max-sessions and --max-in-flight must be selected together".into());
    }
    let sessions = flags
        .get("--max-sessions")
        .map(|v| integer(v, "--max-sessions", false))
        .transpose()?
        .unwrap_or(1);
    let in_flight = flags
        .get("--max-in-flight")
        .map(|v| integer(v, "--max-in-flight", false))
        .transpose()?
        .unwrap_or(1);
    if sessions > 1_000_000 || in_flight > 16 {
        return Err(
            "guarded serve supports at most 1000000 sessions and 16 concurrent connections".into(),
        );
    }
    let limits = GitDaemonServerLimits::try_new(sessions as usize, in_flight as usize)
        .map_err(|_| "invalid guarded daemon service limits".to_owned())?;
    let tenant = TenantId::from_hex(tenant).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(repository).map_err(|e| e.to_string())?;
    let mut configuration = NodeConfig::new(PathBuf::from(*root), tenant, repository);
    if let Some(value) = flags.get("--expected-incarnation") {
        configuration =
            configuration.with_resolution_input(RepositoryResolutionInput::TransportTarget(
                RepositoryIncarnationId::from_hex(value).map_err(|e| e.to_string())?,
            ));
    }
    if let Some(value) = flags.get("--receive-principal") {
        configuration = configuration.with_git_daemon_receive_principal(
            PrincipalId::from_hex(value).map_err(|e| e.to_string())?,
        );
    }
    let configuration = apply_session_and_envelope_flags(configuration, &flags)?;
    Ok(Prepared {
        unauthenticated_network_push,
        configuration,
        listen: (*listen).to_owned(),
        limits,
        stop_file,
        receive_enabled: flags.contains_key("--receive-principal"),
    })
}

/// Session-deadline and receive/pack byte-envelope flags shared by every raw
/// Git transport (`fg serve` and `fg serve-ssh`), so the operator bounds each
/// transport identically.
pub const SESSION_AND_ENVELOPE_FLAGS: [&str; 16] = [
    "--session-timeout-secs",
    "--session-secs-per-mib",
    "--session-max-extension-secs",
    "--processing-timeout-secs",
    "--receive-max-input-mib",
    "--receive-max-expanded-mib",
    RECEIVE_BLOB_FLAG,
    "--pack-max-expanded-mib",
    "--pack-max-blob-mib",
    "--pack-compression",
    "--delta-base-mode",
    "--pack-cache-mib",
    "--received-pack-cache-mib",
    "--require-lfs-payloads",
    UPLOAD_GRAPH_EDGES_FLAG,
    UPLOAD_KEEPALIVE_FLAG,
];

/// The typed-edge ceiling of the visible-graph proof every upload-pack session
/// runs (`fgit_node::NodeConfig::with_upload_visible_graph_edges`), shared by
/// every transport. Unset keeps `fgit_node::DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES`.
pub const UPLOAD_GRAPH_EDGES_FLAG: &str = "--upload-max-graph-edges";

/// Apply [`UPLOAD_GRAPH_EDGES_FLAG`] when the operator names it.
pub fn apply_upload_graph_edges(
    configuration: NodeConfig,
    flags: &BTreeMap<&str, &str>,
) -> Result<NodeConfig, String> {
    let Some(value) = flags.get(UPLOAD_GRAPH_EDGES_FLAG) else {
        return Ok(configuration);
    };
    let out_of_range = || {
        format!(
            "invalid {UPLOAD_GRAPH_EDGES_FLAG}: expected 1..={}",
            fgit_node::MAX_UPLOAD_VISIBLE_GRAPH_EDGES
        )
    };
    let edges = usize::try_from(integer(value, UPLOAD_GRAPH_EDGES_FLAG, false)?)
        .map_err(|_| out_of_range())?;
    configuration
        .with_upload_visible_graph_edges(edges)
        .map_err(|_| out_of_range())
}

/// How often an upload session writes a keepalive while its selected pack is
/// still being prepared (`fgit_node::NodeConfig::with_upload_keepalive`,
/// frankengit-bqhn), shared by every transport. Unset keeps upstream's
/// five-second `uploadpack.keepAlive` default; `0` disables keepalives.
pub const UPLOAD_KEEPALIVE_FLAG: &str = "--upload-keepalive-secs";

/// Apply [`UPLOAD_KEEPALIVE_FLAG`]; unset selects the five-second default.
pub fn apply_upload_keepalive(
    configuration: NodeConfig,
    flags: &BTreeMap<&str, &str>,
) -> Result<NodeConfig, String> {
    let seconds = match flags.get(UPLOAD_KEEPALIVE_FLAG) {
        None => UploadKeepalive::DEFAULT_SECS,
        Some(value) => {
            let seconds = integer(value, UPLOAD_KEEPALIVE_FLAG, true)?;
            if seconds > UploadKeepalive::MAX_SECS {
                return Err(format!(
                    "invalid {UPLOAD_KEEPALIVE_FLAG}: expected 0..={}",
                    UploadKeepalive::MAX_SECS
                ));
            }
            seconds
        }
    };
    Ok(configuration.with_upload_keepalive(UploadKeepalive::from_secs(seconds)))
}

/// The largest blob a push may carry, in MiB
/// (`fgit_node::NodeConfig::with_git_daemon_receive_blob_limit`), shared by
/// every transport. Unset keeps the receive envelope's 32 MiB per-object bound
/// for every object; commits, trees and tags keep it either way.
pub const RECEIVE_BLOB_FLAG: &str = "--receive-max-blob-mib";

/// Apply [`RECEIVE_BLOB_FLAG`] when the operator names it.
pub fn apply_receive_blob_limit(
    configuration: NodeConfig,
    flags: &BTreeMap<&str, &str>,
) -> Result<NodeConfig, String> {
    let Some(value) = flags.get(RECEIVE_BLOB_FLAG) else {
        return Ok(configuration);
    };
    let maximum = fgit_node::MAX_RECEIVE_BLOB_BYTES / 1_048_576;
    let out_of_range = || format!("invalid {RECEIVE_BLOB_FLAG}: expected 1..={maximum}");
    let mebibytes = integer(value, RECEIVE_BLOB_FLAG, false).map_err(|_| out_of_range())?;
    let bytes = usize::try_from(mebibytes)
        .ok()
        .filter(|mebibytes| *mebibytes <= maximum)
        .and_then(|mebibytes| mebibytes.checked_mul(1_048_576))
        .ok_or_else(out_of_range)?;
    configuration
        .with_git_daemon_receive_blob_limit(bytes)
        .map_err(|_| out_of_range())
}

/// Optional protocol-v2 extensions (disabled by default like upstream Git)
/// and visible-projection warm-up/persistence opt-outs (enabled by default in
/// CLI listeners, frankengit-bwhf / frankengit-ij46).
pub const UPLOAD_PACK_FEATURE_FLAGS: [&str; 4] = [
    "--enable-ref-in-want",
    "--enable-object-info",
    "--no-upload-visibility-warmup",
    "--no-persistent-upload-visibility",
];

/// Select the same independent upload-pack extensions and warm-up/persistence
/// policy for every transport.
#[must_use]
pub fn apply_upload_pack_features(
    configuration: NodeConfig,
    flags: &BTreeMap<&str, &str>,
) -> NodeConfig {
    configuration
        .with_upload_pack_ref_in_want(flags.contains_key("--enable-ref-in-want"))
        .with_upload_pack_object_info(flags.contains_key("--enable-object-info"))
        .with_upload_visibility_warmup(!flags.contains_key("--no-upload-visibility-warmup"))
        .with_persistent_upload_visibility(!flags.contains_key("--no-persistent-upload-visibility"))
}

/// Validates an `--entitlement-file` path for single-repository and catalog HTTP modes.
pub fn validate_entitlement_file_path(value: &str) -> Result<std::path::PathBuf, String> {
    if value.is_empty() || value.len() > 4096 || value.as_bytes().contains(&0) {
        return Err(
            "--entitlement-file must be a non-empty, non-NUL path of at most 4096 bytes".into(),
        );
    }
    Ok(std::path::PathBuf::from(value))
}

/// Parses optional Prometheus `/metrics` listener and off-path sampler flags
/// shared by single-repository and catalog HTTP modes.
pub fn parse_http_metrics_config(
    flags: &BTreeMap<&str, &str>,
) -> Result<Option<fgit_node::HttpMetricsConfig>, String> {
    let listen_address = if let Some(raw) = flags.get("--metrics-address") {
        let addr = raw
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "--metrics-address requires a numeric IP:port loopback address")?;
        if !addr.ip().is_loopback() {
            return Err("serve-http refuses non-loopback metrics listeners".into());
        }
        Some(addr)
    } else {
        None
    };
    let import_receipts_dir = if let Some(raw) = flags.get("--import-receipts-dir") {
        if raw.is_empty() || raw.len() > 4096 || raw.as_bytes().contains(&0) {
            return Err(
                "--import-receipts-dir must be a non-empty, non-NUL path of at most 4096 bytes"
                    .into(),
            );
        }
        Some(std::path::PathBuf::from(raw))
    } else {
        None
    };
    let backup_receipt_path = if let Some(raw) = flags.get("--backup-receipt-file") {
        if raw.is_empty() || raw.len() > 4096 || raw.as_bytes().contains(&0) {
            return Err(
                "--backup-receipt-file must be a non-empty, non-NUL path of at most 4096 bytes"
                    .into(),
            );
        }
        Some(std::path::PathBuf::from(raw))
    } else {
        None
    };
    if listen_address.is_none() && import_receipts_dir.is_none() && backup_receipt_path.is_none() {
        return Ok(None);
    }
    let bound_address = listen_address.map(|_| std::sync::Arc::new(std::sync::Mutex::new(None)));
    Ok(Some(fgit_node::HttpMetricsConfig {
        listen_address,
        import_receipts_dir,
        backup_receipt_path,
        bound_address,
        ..fgit_node::HttpMetricsConfig::default()
    }))
}

/// Parses and validates optional `--trusted-proxy-profile <file>` shared by
/// single-repository and catalog `fg serve-http` modes (`frankengit-epic-zy8q.58`).
///
/// Without a profile, non-loopback binds are refused unchanged. With a profile,
/// the private profile file is validated under private-file rules and must
/// match `listen` exactly.
pub fn parse_http_trusted_proxy_profile(
    flags: &BTreeMap<&str, &str>,
    listen: SocketAddr,
) -> Result<Option<fgit_node::HttpTrustedProxyProfile>, String> {
    let Some(raw_path) = flags.get("--trusted-proxy-profile") else {
        if !listen.ip().is_loopback() {
            return Err(format!(
                "serve-http refuses non-loopback plaintext listeners (got {listen}); use a loopback address such as 127.0.0.1:0 or pass --trusted-proxy-profile <file>"
            ));
        }
        return Ok(None);
    };
    if raw_path.is_empty() || raw_path.len() > 4096 || raw_path.as_bytes().contains(&0) {
        return Err(
            "--trusted-proxy-profile must be a non-empty, non-NUL path of at most 4096 bytes"
                .into(),
        );
    }
    let profile = fgit_node::HttpTrustedProxyProfile::load(std::path::Path::new(raw_path))
        .map_err(|error| error.to_string())?;
    profile
        .check_requested_bind(listen)
        .map_err(|error| error.to_string())?;
    Ok(Some(profile))
}

/// Parses optional `--serving-cell <32-lowercase-hex>` shared by single-repository
/// and catalog `fg serve-http` modes (`frankengit-api-errors-say-hosted-cktaw`).
///
/// The cell identity is a deployment claim (`Hint<CellId>`) that labels answers
/// as `DeploymentProfile::Hosted`; it grants no authority or privileges.
pub fn parse_http_serving_cell(
    flags: &BTreeMap<&str, &str>,
) -> Result<Option<fgit_types::ServingCell>, String> {
    let Some(raw) = flags.get("--serving-cell") else {
        return Ok(None);
    };
    let cell_id = fgit_types::CellId::from_hex(raw)
        .map_err(|_| "--serving-cell requires 32 lowercase hexadecimal characters".to_owned())?;
    if cell_id.as_bytes().iter().all(|byte| *byte == 0) {
        return Err("--serving-cell must not be all zeroes".into());
    }
    Ok(Some(fgit_types::ServingCell::identified(
        fgit_types::Hint::new(cell_id, fgit_types::HintSource::LocalProjection),
    )))
}

/// Apply [`SESSION_AND_ENVELOPE_FLAGS`] to a node configuration.
pub fn apply_session_and_envelope_flags(
    mut configuration: NodeConfig,
    flags: &BTreeMap<&str, &str>,
) -> Result<NodeConfig, String> {
    if let Some(value) = flags.get("--session-timeout-secs") {
        let seconds = integer(value, "--session-timeout-secs", false)?;
        configuration = configuration.with_git_daemon_session_timeout(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(seconds))
                .map_err(|_| "invalid session timeout".to_owned())?,
        );
    }
    if let Some(value) = flags.get("--processing-timeout-secs") {
        let seconds = integer(value, "--processing-timeout-secs", false)?;
        configuration = configuration.with_git_daemon_receive_processing_timeout(
            GitDaemonReceiveProcessingTimeout::try_new(Duration::from_secs(seconds))
                .map_err(|_| "invalid receive processing timeout".to_owned())?,
        );
    }
    configuration = apply_session_work_scaling(configuration, flags)?;
    let input = flags
        .get("--receive-max-input-mib")
        .map(|v| mib(v, "--receive-max-input-mib"))
        .transpose()?;
    let expanded = flags
        .get("--receive-max-expanded-mib")
        .map(|v| mib(v, "--receive-max-expanded-mib"))
        .transpose()?;
    if input.is_some() || expanded.is_some() {
        configuration = configuration.with_git_daemon_receive_byte_envelope(input, expanded);
    }
    configuration = apply_receive_blob_limit(configuration, flags)?;
    if let Some(value) = flags.get("--pack-max-expanded-mib") {
        configuration =
            configuration.with_selected_pack_byte_envelope(mib(value, "--pack-max-expanded-mib")?);
    }
    if let Some(value) = flags.get("--pack-max-blob-mib") {
        configuration = configuration.with_selected_pack_blob_limit(
            fgit_cli::parse_pack_blob_mib(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--pack-compression") {
        configuration = configuration.with_adaptive_pack_compression(
            fgit_cli::parse_pack_compression(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--delta-base-mode") {
        configuration = configuration.with_delta_base_mode(
            fgit_cli::parse_delta_base_mode(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--pack-cache-mib") {
        configuration = configuration.with_pack_cache_bytes(
            fgit_cli::parse_pack_cache_mib(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--received-pack-cache-mib") {
        configuration = configuration.with_received_pack_cache_bytes(
            fgit_cli::parse_received_pack_cache_mib(value).map_err(|error| error.to_string())?,
        );
    }
    let configuration = apply_upload_graph_edges(configuration, flags)?;
    let configuration = apply_upload_keepalive(configuration, flags)?;
    apply_receive_lfs_flag(apply_upload_pack_features(configuration, flags), flags)
}

/// Apply the same bounded per-byte work extension to Git, SSH and HTTP sessions.
pub fn apply_session_work_scaling(
    mut configuration: NodeConfig,
    flags: &BTreeMap<&str, &str>,
) -> Result<NodeConfig, String> {
    if flags.contains_key("--session-secs-per-mib")
        || flags.contains_key("--session-max-extension-secs")
    {
        let rate = flags
            .get("--session-secs-per-mib")
            .map(|v| integer(v, "--session-secs-per-mib", true))
            .transpose()?
            .unwrap_or(1);
        let extension = flags
            .get("--session-max-extension-secs")
            .map(|v| integer(v, "--session-max-extension-secs", true))
            .transpose()?
            .unwrap_or(if rate == 0 {
                0
            } else {
                GitDaemonSessionWorkScaling::DEFAULT
                    .max_extension()
                    .as_secs()
            });
        let scaling = GitDaemonSessionWorkScaling::try_new(
            Duration::from_secs(rate) / 1_048_576,
            Duration::from_secs(extension),
        )
        .map_err(|_| "invalid session work scaling".to_owned())?;
        configuration = configuration.with_git_daemon_session_work_scaling(scaling);
    }
    Ok(configuration)
}

/// The same explicit custody requirement on HTTP, SSH and raw Git receive.
/// Selecting it does not grant LFS download/upload or enable Git receive.
pub fn apply_receive_lfs_flag(
    configuration: NodeConfig,
    flags: &BTreeMap<&str, &str>,
) -> Result<NodeConfig, String> {
    let Some(root) = flags.get("--require-lfs-payloads") else {
        return Ok(configuration);
    };
    if !cfg!(unix) {
        return Err("receive-side LFS custody requires Unix".into());
    }
    let root = PathBuf::from(*root);
    if !root.is_absolute() || root.as_os_str().len() > 4096 {
        return Err("--require-lfs-payloads needs an absolute bounded private directory".into());
    }
    Ok(configuration.with_receive_lfs_root(root))
}

pub fn run(arguments: &[String]) -> Result<CliOutcome, String> {
    let prepared = parse(arguments)?;
    let stop = prepared
        .stop_file
        .as_ref()
        .map(|path| crate::service_stop::StopFile::arm(path))
        .transpose()
        .map_err(|error| format!("cannot arm git-daemon stop control: {error}"))?;
    if prepared.unauthenticated_network_push {
        eprintln!(
            "fg: WARNING: --allow-unauthenticated-network-push: any client that can reach {} \
             can push as the receive principal",
            prepared.listen
        );
    }
    let prepared_unauthenticated_network_push = prepared.unauthenticated_network_push;
    let lfs_payloads_required = prepared.configuration.receive_lfs_root().is_some();
    let listener = TcpListener::bind(&prepared.listen).map_err(|e| e.to_string())?;
    let listen_address = listener.local_addr().map_err(|e| e.to_string())?;
    let mut node = OneNode::open_existing(prepared.configuration).map_err(|e| e.to_string())?;
    let serving: Result<_, String> = (|| {
        node.validate_receive_lfs_storage().map_err(|code| {
            format!(
                "cannot open required LFS custody: {}",
                fgit_cli::humanize_refusal_code(code)
            )
        })?;
        let selected = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .map_err(|e| e.to_string())?;
        node.bring_into_service(selected.receipt().generation())
            .map_err(|e| e.to_string())?;
        let control = stop.as_ref().map(crate::service_stop::StopControl::new);
        if control.is_some() {
            let mut out = io::stdout().lock();
            writeln!(out, "{{\"type\":\"git_daemon_listening\",\"schema_version\":1,\"address\":\"{listen_address}\",\"lifetime\":\"continuous\",\"repository_incarnation\":\"{}\",\"receive_enabled\":{},\"lfs_payloads_required\":{lfs_payloads_required}}}",
                node.repository_incarnation_id(), prepared.receive_enabled)
                .and_then(|()| out.flush())
                .map_err(|error| format!("cannot report git-daemon readiness: {error}"))?;
        }
        if let Some(control) = control {
            node.serve_guarded_git_daemon_until_stopped(
                listener,
                prepared.limits.max_in_flight(),
                &|| control.should_stop(),
            )
        } else {
            node.serve_guarded_git_daemon_bounded(&listener, prepared.limits)
        }
        .map_err(|e| e.to_string())
    })();
    let cleanup = node.shutdown();
    match (serving, cleanup) {
        (Ok(service), Ok(())) => {
            if stop.is_some() {
                let mut out = io::stdout().lock();
                writeln!(out, "{{\"type\":\"git_daemon_drained\",\"schema_version\":1,\"accepted\":{},\"completed_transports\":{},\"refused_transports\":{},\"lifetime\":\"continuous\"}}",
                    service.accepted_sessions(), service.completed_sessions(), service.refused_sessions())
                    .and_then(|()| out.flush())
                    .map_err(|error| format!("cannot report git-daemon drain: {error}"))?;
            }
            Ok(if stop.is_some() {
                CliOutcome::ContinuouslyServed {
                    listen_address,
                    service,
                    receive_path: "guarded-git-daemon-admission",
                    unauthenticated_network_push: prepared_unauthenticated_network_push,
                }
            } else {
                CliOutcome::Served {
                    listen_address,
                    service,
                    receive_path: "guarded-git-daemon-admission",
                    unauthenticated_network_push: prepared_unauthenticated_network_push,
                }
            })
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(format!(
            "guarded serve completed but node shutdown failed: {error}"
        )),
        (Err(error), Err(cleanup)) => Err(format!(
            "guarded serve failed ({error}); node shutdown also failed ({cleanup})"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn arguments(extra: &[&str]) -> Vec<String> {
        [
            "serve",
            "not-opened",
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
            "127.0.0.1:0",
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .map(str::to_owned)
        .collect()
    }
    fn with_listen(listen: &str, extra: &[&str]) -> Vec<String> {
        let mut arguments = arguments(extra);
        arguments[4] = listen.to_owned();
        arguments
    }

    #[test]
    fn pack_compression_requires_one_explicit_supported_profile() {
        let baseline = parse(&arguments(&[])).unwrap();
        assert!(!baseline.configuration.adaptive_pack_compression());
        for (value, enabled) in [("default", false), ("adaptive", true)] {
            let selected = parse(&arguments(&["--pack-compression", value])).unwrap();
            assert_eq!(selected.configuration.adaptive_pack_compression(), enabled);
            assert_eq!(
                selected.configuration.selected_pack_blob_limit(),
                baseline.configuration.selected_pack_blob_limit()
            );
            assert_eq!(
                selected.configuration.pack_cache_bytes(),
                baseline.configuration.pack_cache_bytes()
            );
            assert_eq!(
                selected.configuration.received_pack_cache_bytes(),
                baseline.configuration.received_pack_cache_bytes()
            );
            assert!(!selected.receive_enabled);
        }
        for extra in [
            vec!["--pack-compression"],
            vec!["--pack-compression", ""],
            vec!["--pack-compression", "ADAPTIVE"],
            vec!["--pack-compression", "fixed"],
            vec!["--pack-compression", "adaptive "],
            vec![
                "--pack-compression",
                "default",
                "--pack-compression",
                "adaptive",
            ],
            vec![
                "--pack-compression",
                "adaptive",
                "--pack-compression",
                "adaptive",
            ],
            vec!["--pack-compression", "--pack-max-expanded-mib", "64"],
        ] {
            assert!(parse(&arguments(&extra)).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn required_lfs_custody_is_explicit_and_does_not_enable_receive() {
        assert!(
            parse(&arguments(&[]))
                .unwrap()
                .configuration
                .receive_lfs_root()
                .is_none()
        );
        #[cfg(unix)]
        {
            let selected = parse(&arguments(&[
                "--require-lfs-payloads",
                "/operator/lfs-custody",
            ]))
            .unwrap();
            assert!(!selected.receive_enabled);
            assert_eq!(
                selected.configuration.receive_lfs_root(),
                Some(std::path::Path::new("/operator/lfs-custody"))
            );
            assert!(selected.configuration.http_lfs_root().is_none());
        }
        for extra in [
            vec!["--require-lfs-payloads"],
            vec!["--require-lfs-payloads", ""],
            vec!["--require-lfs-payloads", "relative-custody"],
            vec![
                "--require-lfs-payloads",
                "/one",
                "--require-lfs-payloads",
                "/two",
            ],
        ] {
            assert!(parse(&arguments(&extra)).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn receive_principal_is_confined_to_loopback_unless_explicitly_opened() {
        const PRINCIPAL: [&str; 2] = ["--receive-principal", "33333333333333333333333333333333"];
        // Refused: unauthenticated push on a routable address.
        let refused = parse(&with_listen("0.0.0.0:9418", &PRINCIPAL))
            .err()
            .unwrap();
        assert!(refused.contains("non-loopback"), "{refused}");
        // Permitted twins: loopback (v4 and v6), and the named override.
        for listen in ["127.0.0.1:9418", "[::1]:9418"] {
            assert!(
                !parse(&with_listen(listen, &PRINCIPAL))
                    .unwrap()
                    .unauthenticated_network_push
            );
        }
        let opened = parse(&with_listen(
            "0.0.0.0:9418",
            &[
                PRINCIPAL[0],
                PRINCIPAL[1],
                "--allow-unauthenticated-network-push",
            ],
        ))
        .unwrap();
        assert!(opened.unauthenticated_network_push);
        // Read-only serving stays unrestricted, and the override is meaningless
        // (so refused) without a receive principal.
        assert!(parse(&with_listen("0.0.0.0:9418", &[])).is_ok());
        assert!(
            parse(&with_listen(
                "0.0.0.0:9418",
                &["--allow-unauthenticated-network-push"]
            ))
            .is_err()
        );
    }

    #[test]
    fn defaults_remain_single_session_and_all_existing_envelope_flags_are_explicit() {
        let default = parse(&arguments(&[])).unwrap();
        assert_eq!(default.limits.max_sessions(), 1);
        assert_eq!(default.limits.max_in_flight(), 1);
        assert!(default.stop_file.is_none());
        let selected = parse(&arguments(&[
            "--max-sessions",
            "7",
            "--max-in-flight",
            "2",
            "--receive-principal",
            "33333333333333333333333333333333",
            "--expected-incarnation",
            "44444444444444444444444444444444",
            "--session-timeout-secs",
            "30",
            "--session-secs-per-mib",
            "0",
            "--session-max-extension-secs",
            "0",
            "--receive-max-input-mib",
            "4",
            "--receive-max-expanded-mib",
            "8",
            "--pack-max-expanded-mib",
            "16",
            "--pack-max-blob-mib",
            "96",
        ]))
        .unwrap();
        assert_eq!(selected.limits.max_sessions(), 7);
        assert_eq!(selected.limits.max_in_flight(), 2);
        assert_eq!(default.configuration.selected_pack_blob_limit(), None);
        assert_eq!(
            selected.configuration.selected_pack_blob_limit(),
            Some(96 << 20)
        );
        assert_eq!(
            default
                .configuration
                .git_daemon_receive_processing_timeout(),
            GitDaemonReceiveProcessingTimeout::DEFAULT
        );
    }

    #[test]
    fn selected_blob_size_has_the_shared_boundaries_and_duplicate_refusals() {
        for (value, bytes) in [
            ("1", 1 << 20),
            ("32", 32 << 20),
            ("33", 33 << 20),
            ("96", 96 << 20),
        ] {
            assert_eq!(
                parse(&arguments(&["--pack-max-blob-mib", value]))
                    .unwrap()
                    .configuration
                    .selected_pack_blob_limit(),
                Some(bytes)
            );
        }
        for flags in [
            vec!["--pack-max-blob-mib", "0"],
            vec!["--pack-max-blob-mib", "18446744073709551615"],
            vec!["--pack-max-blob-mib", "-1"],
            vec!["--pack-max-blob-mib", "+1"],
            vec!["--pack-max-blob-mib", "1.5"],
            vec!["--pack-max-blob-mib", "32", "--pack-max-blob-mib", "96"],
            vec!["--pack-max-blob-mib"],
        ] {
            assert!(parse(&arguments(&flags)).is_err(), "{flags:?}");
        }
    }

    #[test]
    fn upload_keepalives_default_to_five_seconds_and_zero_disables_them() {
        let keepalive = |flags: &[&str]| {
            parse(&arguments(flags)).map(|p| p.configuration.upload_keepalive().interval())
        };
        assert_eq!(keepalive(&[]), Ok(Some(Duration::from_secs(5))));
        assert_eq!(keepalive(&[UPLOAD_KEEPALIVE_FLAG, "0"]), Ok(None));
        assert_eq!(
            keepalive(&[UPLOAD_KEEPALIVE_FLAG, "1"]),
            Ok(Some(Duration::from_secs(1)))
        );
        assert_eq!(
            keepalive(&[UPLOAD_KEEPALIVE_FLAG, "300"]),
            Ok(Some(Duration::from_secs(300)))
        );
        for flags in [
            vec![UPLOAD_KEEPALIVE_FLAG, "301"],
            vec![UPLOAD_KEEPALIVE_FLAG, "-1"],
            vec![UPLOAD_KEEPALIVE_FLAG, "1.5"],
            vec![UPLOAD_KEEPALIVE_FLAG, "5", UPLOAD_KEEPALIVE_FLAG, "6"],
            vec![UPLOAD_KEEPALIVE_FLAG],
        ] {
            assert!(keepalive(&flags).is_err(), "{flags:?}");
        }
    }

    #[test]
    fn the_upload_graph_edge_ceiling_is_explicit_bounded_and_unset_by_default() {
        let edges = |flags: &[&str]| {
            parse(&arguments(flags)).map(|p| p.configuration.upload_visible_graph_edges())
        };
        assert_eq!(
            edges(&[]),
            Ok(fgit_node::DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES)
        );
        let maximum = fgit_node::MAX_UPLOAD_VISIBLE_GRAPH_EDGES.to_string();
        for (value, selected) in [
            ("1", 1),
            ("4000000", 4_000_000),
            ("32000000", 32_000_000),
            (maximum.as_str(), fgit_node::MAX_UPLOAD_VISIBLE_GRAPH_EDGES),
        ] {
            assert_eq!(edges(&[UPLOAD_GRAPH_EDGES_FLAG, value]), Ok(selected));
        }
        let above = (fgit_node::MAX_UPLOAD_VISIBLE_GRAPH_EDGES + 1).to_string();
        for flags in [
            vec![UPLOAD_GRAPH_EDGES_FLAG, "0"],
            vec![UPLOAD_GRAPH_EDGES_FLAG, above.as_str()],
            vec![UPLOAD_GRAPH_EDGES_FLAG, "18446744073709551616"],
            vec![UPLOAD_GRAPH_EDGES_FLAG, "-1"],
            vec![UPLOAD_GRAPH_EDGES_FLAG, "4e6"],
            vec![UPLOAD_GRAPH_EDGES_FLAG, "8", UPLOAD_GRAPH_EDGES_FLAG, "9"],
            vec![UPLOAD_GRAPH_EDGES_FLAG],
        ] {
            assert!(edges(&flags).is_err(), "{flags:?}");
        }
        assert!(
            !parse(&arguments(&[UPLOAD_GRAPH_EDGES_FLAG, "32000000"]))
                .unwrap()
                .receive_enabled
        );
    }

    #[test]
    fn the_receive_blob_ceiling_is_explicit_bounded_and_unset_by_default() {
        let ceiling = |flags: &[&str]| {
            parse(&arguments(flags)).map(|p| p.configuration.git_daemon_receive_blob_limit())
        };
        assert_eq!(ceiling(&[]), Ok(None));
        let maximum_mib = fgit_node::MAX_RECEIVE_BLOB_BYTES >> 20;
        let maximum = maximum_mib.to_string();
        for (value, selected) in [
            ("1", 1 << 20),
            ("48", 48 << 20),
            ("128", 128 << 20),
            (maximum.as_str(), fgit_node::MAX_RECEIVE_BLOB_BYTES),
        ] {
            assert_eq!(ceiling(&[RECEIVE_BLOB_FLAG, value]), Ok(Some(selected)));
        }
        // The ceiling composes with the receive byte envelope in either order.
        let with_envelope = parse(&arguments(&[
            "--receive-max-input-mib",
            "1024",
            RECEIVE_BLOB_FLAG,
            "128",
            "--receive-max-expanded-mib",
            "65536",
        ]))
        .unwrap()
        .configuration;
        assert_eq!(
            with_envelope.git_daemon_receive_blob_limit(),
            Some(128 << 20)
        );
        let above = (maximum_mib + 1).to_string();
        for flags in [
            vec![RECEIVE_BLOB_FLAG, "0"],
            vec![RECEIVE_BLOB_FLAG, above.as_str()],
            vec![RECEIVE_BLOB_FLAG, "18446744073709551616"],
            vec![RECEIVE_BLOB_FLAG, "-1"],
            vec![RECEIVE_BLOB_FLAG, "48M"],
            vec![RECEIVE_BLOB_FLAG, "48", RECEIVE_BLOB_FLAG, "64"],
            vec![RECEIVE_BLOB_FLAG],
        ] {
            assert!(ceiling(&flags).is_err(), "{flags:?}");
        }
        // Naming the ceiling does not by itself open the receive lane.
        assert!(
            !parse(&arguments(&[RECEIVE_BLOB_FLAG, "128"]))
                .unwrap()
                .receive_enabled
        );
    }

    #[test]
    fn optional_upload_pack_features_are_independent_and_do_not_enable_push() {
        for (extra, want_ref, object_info) in [
            (vec![], false, false),
            (vec!["--enable-ref-in-want"], true, false),
            (vec!["--enable-object-info"], false, true),
            (
                vec!["--enable-ref-in-want", "--enable-object-info"],
                true,
                true,
            ),
        ] {
            let selected = parse(&arguments(&extra)).unwrap();
            assert_eq!(
                selected.configuration.upload_pack_ref_in_want_enabled(),
                want_ref
            );
            assert_eq!(
                selected.configuration.upload_pack_object_info_enabled(),
                object_info
            );
            assert!(!selected.receive_enabled);
        }
        for flag in UPLOAD_PACK_FEATURE_FLAGS {
            assert!(parse(&arguments(&[flag, flag])).is_err());
            assert!(parse(&arguments(&[flag, "true"])).is_err());
        }
        assert!(
            parse(&arguments(&[]))
                .unwrap()
                .configuration
                .upload_visibility_warmup()
        );
        assert!(
            !parse(&arguments(&["--no-upload-visibility-warmup"]))
                .unwrap()
                .configuration
                .upload_visibility_warmup()
        );
        assert!(
            parse(&arguments(&[]))
                .unwrap()
                .configuration
                .persistent_upload_visibility()
        );
        assert!(
            !parse(&arguments(&["--no-persistent-upload-visibility"]))
                .unwrap()
                .configuration
                .persistent_upload_visibility()
        );
    }

    #[test]
    fn pack_cache_capacity_is_explicit_bounded_and_can_be_disabled() {
        for (flag, default, capacity) in [
            (
                "--pack-cache-mib",
                64 << 20,
                NodeConfig::pack_cache_bytes as fn(&NodeConfig) -> usize,
            ),
            (
                "--received-pack-cache-mib",
                128 << 20,
                NodeConfig::received_pack_cache_bytes as fn(&NodeConfig) -> usize,
            ),
        ] {
            assert_eq!(
                capacity(&parse(&arguments(&[])).unwrap().configuration),
                default,
            );
            for (value, bytes) in [("0", 0), ("1", 1 << 20), ("128", 128 << 20)] {
                assert_eq!(
                    capacity(&parse(&arguments(&[flag, value])).unwrap().configuration),
                    bytes,
                );
            }
            for flags in [
                vec![flag, "65537"],
                vec![flag, "18446744073709551615"],
                vec![flag, "-1"],
                vec![flag, "+1"],
                vec![flag, "1.5"],
                vec![flag, "0", flag, "1"],
                vec![flag],
            ] {
                assert!(parse(&arguments(&flags)).is_err(), "{flags:?}");
            }
        }
        let independent = parse(&arguments(&[
            "--pack-cache-mib",
            "1",
            "--received-pack-cache-mib",
            "0",
        ]))
        .unwrap()
        .configuration;
        assert_eq!(independent.pack_cache_bytes(), 1 << 20);
        assert_eq!(independent.received_pack_cache_bytes(), 0);
    }

    #[test]
    fn processing_timeout_selects_the_receive_work_budget_and_refuses_zero() {
        let selected = parse(&arguments(&[
            "--receive-principal",
            "33333333333333333333333333333333",
            "--processing-timeout-secs",
            "1800",
        ]))
        .unwrap();
        assert_eq!(
            selected
                .configuration
                .git_daemon_receive_processing_timeout()
                .duration(),
            Duration::from_mins(30)
        );
        for flags in [
            vec!["--processing-timeout-secs", "0"],
            vec!["--processing-timeout-secs", "soon"],
            vec![
                "--processing-timeout-secs",
                "1",
                "--processing-timeout-secs",
                "2",
            ],
            vec!["--processing-timeout-secs"],
        ] {
            assert!(parse(&arguments(&flags)).is_err(), "{flags:?}");
        }
    }
    #[test]
    fn continuous_lifetime_is_explicit_without_widening_receive_authority() {
        let parsed = parse(&arguments(&[
            "--continuous",
            "--stop-file",
            "service.stop",
            "--max-in-flight",
            "2",
        ]))
        .unwrap();
        assert_eq!(parsed.stop_file, Some(PathBuf::from("service.stop")));
        assert_eq!(parsed.limits.max_in_flight(), 2);
        assert!(!parsed.receive_enabled);
        assert!(!parsed.unauthenticated_network_push);
        for flags in [
            vec!["--continuous"],
            vec!["--stop-file", "service.stop"],
            vec!["--continuous", "--stop-file", ""],
            vec![
                "--continuous",
                "--continuous",
                "--stop-file",
                "service.stop",
            ],
            vec![
                "--continuous",
                "--stop-file",
                "service.stop",
                "--max-sessions",
                "1",
            ],
            vec![
                "--continuous",
                "--stop-file",
                "service.stop",
                "--max-in-flight",
                "0",
            ],
            vec![
                "--continuous",
                "--stop-file",
                "service.stop",
                "--max-in-flight",
                "17",
            ],
        ] {
            assert!(parse(&arguments(&flags)).is_err(), "{flags:?}");
        }
    }

    #[test]
    fn malformed_duplicate_overflow_and_unknown_flags_refuse_before_any_open() {
        for flags in [
            vec!["--max-sessions", "2"],
            vec!["--max-in-flight", "2"],
            vec!["--max-sessions", "2", "--max-in-flight", "17"],
            vec!["--session-timeout-secs", "0"],
            vec!["--session-timeout-secs", "1", "--session-timeout-secs", "2"],
            vec!["--receive-max-input-mib", "18446744073709551615"],
            vec!["--receive-principal", "not-a-principal"],
            vec!["--unknown", "true"],
            vec!["--receive-principal"],
        ] {
            assert!(parse(&arguments(&flags)).is_err(), "{flags:?}");
        }
    }
}
