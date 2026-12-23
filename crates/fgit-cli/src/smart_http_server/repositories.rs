//! Explicit multi-repository HTTP deployment. The catalog is an immutable
//! routing hint; each entry authenticates an existing canonical incarnation
//! and keeps its own live credential source and publication boundaries.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(test)]
use fgit_cli::http_catalog::{
    HTTP_CATALOG_HEADER as HEADER, MAX_HTTP_CATALOG_LINE_BYTES as MAX_LINE_BYTES,
    parse_catalog_services as services,
};
use fgit_cli::http_catalog::{
    HttpCatalogRecord as Record, MAX_HTTP_CATALOG_BYTES as MAX_TABLE_BYTES, parse_http_catalog,
    validate_absolute_catalog_path as absolute_path,
};
use fgit_node::smart_http::server::{
    CatalogReloadFailure, CatalogReloadRequest, CatalogResidencyControls, CatalogResidencyPolicy,
    DEFAULT_SIGNAL_DRAIN_GRACE, HttpDrainControls, HttpRepositoryRoute, HttpRepositoryServices,
    MAX_HTTP_REPOSITORY_ROUTES, serve_http_catalog_bounded_with_reload,
    serve_http_catalog_bounded_with_residency,
    serve_http_catalog_until_stopped_with_reload_and_drain,
    serve_http_catalog_until_stopped_with_residency_and_drain,
};
use fgit_node::{
    GitDaemonReceiveProcessingTimeout, GitDaemonServerLimits, GitDaemonServerReceipt,
    GitDaemonSessionTimeout, HttpIngressPolicy, HttpTrustedOrigin, NodeConfig, OneNode,
};
#[cfg(test)]
use fgit_types::{RepositoryId, RepositoryIncarnationId, TenantId};

pub const USAGE: &str = "usage: fg serve-http <numeric-loopback-or-trusted-proxy-address>
  --trusted-local --repositories-file <absolute-private-file>
  [--trusted-proxy-profile <private-file>]
  [--allow-receive] [--allow-issues] [--allow-outcomes] [--allow-pulls] [--allow-source]
  [--max-sessions <1..1000000>] [--max-in-flight <1..16>]
  [--idle-timeout-secs <1..86400>] [--head-timeout-secs <1..300>] [--session-timeout-secs <1..3600>]
  [--max-pre-head-total <1..4096>] [--max-pre-head-per-peer <1..512>]
  [--auth-failure-limit <1..10000>] [--auth-failure-window-secs <1..3600>]
  [--session-secs-per-mib <n>] [--session-max-extension-secs <n>]
  [--processing-timeout-secs <1..3600>] [--continuous --stop-file <absent-path>]
  [--reload-file <absent-path>]
  [--route-idle-timeout-secs <1..86400>] [--max-resident-routes <1..64>] [--max-concurrent-opens <1..16>]
  [--receive-max-input-mib <1..1024>] [--receive-max-expanded-mib <1..65536>] [--receive-max-blob-mib <1..1024>]
  [--pack-max-expanded-mib <1..65536>] [--pack-max-blob-mib <non-zero>]
  [--pack-cache-mib <0..65536>] [--received-pack-cache-mib <0..65536>] [--upload-max-graph-edges <1..268435456>] [--upload-keepalive-secs <0..300>] [--enable-ref-in-want] [--enable-object-info] [--no-upload-visibility-warmup] [--no-persistent-upload-visibility]
  [--trusted-origin <origin>] [--entitlement-file <path>] [--serving-cell <32-hex-cell-id>]
  [--metrics-address <numeric-loopback-address>] [--import-receipts-dir <directory>] [--backup-receipt-file <path>]

The private table begins with frankengit-http-repositories-v1 and has eight fields:
  </tenant/repository.git> <absolute-storage-root> <tenant-id> <repository-id>
  <expected-incarnation> <absolute-credentials-file> <services> <required-lfs-root|->
Services are read-only (Git reads only), or a comma-separated subset in this order:
receive,issues,outcomes,pulls,source. Every selected service also requires its
--allow-* listener flag and the requesting token's independent credential scope.
No service implies another. Git reads always require the selected route's read
credential. At most 64 disjoint existing repositories are accepted. Catalog
paths are exact and never filesystem lookup paths; trigger live catalog reload
via --reload-file or SIGHUP (Unix) without restarting the listener. Live
credential tables reload at each request. The last field enables receive LFS
payload custody only; it grants no LFS transfer endpoint or credential scope.
No global credential, principal, incarnation, LFS, artifact, index or workflow
options are accepted in catalog mode. Continuous mode requires a stop file and
excludes --max-sessions and --idle-timeout-secs. The listener remains loopback-only.
The connection and sign-in limits hold for the whole listener, across all of its
repositories; fg serve-http --help explains them.
See docs/MULTI_REPOSITORY_HTTP.md.";

struct Options<'a> {
    listen: SocketAddr,
    table: PathBuf,
    services: HttpRepositoryServices,
    limits: GitDaemonServerLimits,
    idle_timeout: Duration,
    stop: Option<PathBuf>,
    reload: Option<PathBuf>,
    residency: Option<CatalogResidencyPolicy>,
    trusted_proxy: Option<fgit_node::HttpTrustedProxyProfile>,
    ingress: HttpIngressPolicy,
    flags: BTreeMap<&'a str, &'a str>,
}

const fn intersect(
    row: HttpRepositoryServices,
    listener: HttpRepositoryServices,
) -> HttpRepositoryServices {
    row.intersect(listener)
}

fn records(bytes: &[u8]) -> Result<Vec<Record>, String> {
    parse_http_catalog(bytes)
}

fn number(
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
    let value = value
        .parse::<u64>()
        .map_err(|_| format!("{name} is out of range"))?;
    if value == 0 || value > maximum {
        return Err(format!("{name} must be in 1..={maximum}"));
    }
    Ok(value)
}

/// Connection and sign-in limits of one listener. The one-repository and the
/// multi-repository server share them, so both accept the same values.
pub(super) fn ingress_policy(flags: &BTreeMap<&str, &str>) -> Result<HttpIngressPolicy, String> {
    let head_timeout = Duration::from_secs(number(
        flags,
        "--head-timeout-secs",
        HttpIngressPolicy::DEFAULT_HEAD_TIMEOUT.as_secs(),
        HttpIngressPolicy::MAX_HEAD_TIMEOUT.as_secs(),
    )?);
    let max_pre_head_total = usize::try_from(number(
        flags,
        "--max-pre-head-total",
        HttpIngressPolicy::DEFAULT_MAX_PRE_HEAD_TOTAL as u64,
        HttpIngressPolicy::MAX_PRE_HEAD_TOTAL as u64,
    )?)
    .map_err(|_| "--max-pre-head-total out of range".to_owned())?;
    let max_pre_head_per_peer = usize::try_from(number(
        flags,
        "--max-pre-head-per-peer",
        HttpIngressPolicy::DEFAULT_MAX_PRE_HEAD_PER_PEER as u64,
        HttpIngressPolicy::MAX_PRE_HEAD_PER_PEER as u64,
    )?)
    .map_err(|_| "--max-pre-head-per-peer out of range".to_owned())?;
    let auth_failure_limit = u32::try_from(number(
        flags,
        "--auth-failure-limit",
        u64::from(HttpIngressPolicy::DEFAULT_AUTH_FAILURE_LIMIT),
        u64::from(HttpIngressPolicy::MAX_AUTH_FAILURE_LIMIT),
    )?)
    .map_err(|_| "--auth-failure-limit out of range".to_owned())?;
    let auth_failure_window = Duration::from_secs(number(
        flags,
        "--auth-failure-window-secs",
        HttpIngressPolicy::DEFAULT_AUTH_FAILURE_WINDOW.as_secs(),
        HttpIngressPolicy::MAX_AUTH_FAILURE_WINDOW.as_secs(),
    )?);
    HttpIngressPolicy::new()
        .with_head_timeout(head_timeout)
        .and_then(|p| p.with_max_pre_head_total(max_pre_head_total))
        .and_then(|p| p.with_max_pre_head_per_peer(max_pre_head_per_peer))
        .and_then(|p| p.with_auth_failure_limit(auth_failure_limit, auth_failure_window))
        .map_err(str::to_owned)
}

fn parse(arguments: &[String]) -> Result<Options<'_>, String> {
    if arguments.is_empty()
        || arguments.len() > 64
        || arguments
            .iter()
            .any(|arg| arg.len() > 4096 || arg.as_bytes().contains(&0))
        || arguments.iter().map(String::len).sum::<usize>() > 32768
    {
        return Err(USAGE.into());
    }
    let listen: SocketAddr = arguments[0]
        .parse()
        .map_err(|_| "expected a numeric socket address")?;
    let mut flags = BTreeMap::new();
    let mut index = 1;
    while index < arguments.len() {
        let name = arguments[index].as_str();
        index += 1;
        let boolean = matches!(
            name,
            "--trusted-local"
                | "--allow-receive"
                | "--allow-issues"
                | "--allow-outcomes"
                | "--allow-pulls"
                | "--allow-source"
                | "--continuous"
                | "--enable-ref-in-want"
                | "--enable-object-info"
                | "--no-upload-visibility-warmup"
                | "--no-persistent-upload-visibility"
        );
        if !boolean
            && !matches!(
                name,
                "--repositories-file"
                    | "--max-sessions"
                    | "--max-in-flight"
                    | "--idle-timeout-secs"
                    | "--head-timeout-secs"
                    | "--max-pre-head-total"
                    | "--max-pre-head-per-peer"
                    | "--auth-failure-limit"
                    | "--auth-failure-window-secs"
                    | "--session-timeout-secs"
                    | "--session-secs-per-mib"
                    | "--session-max-extension-secs"
                    | "--processing-timeout-secs"
                    | "--receive-max-input-mib"
                    | "--receive-max-expanded-mib"
                    | "--receive-max-blob-mib"
                    | "--pack-max-expanded-mib"
                    | "--upload-max-graph-edges"
                    | "--upload-keepalive-secs"
                    | "--pack-max-blob-mib"
                    | "--pack-cache-mib"
                    | "--received-pack-cache-mib"
                    | "--trusted-origin"
                    | "--trusted-proxy-profile"
                    | "--entitlement-file"
                    | "--serving-cell"
                    | "--metrics-address"
                    | "--import-receipts-dir"
                    | "--backup-receipt-file"
                    | "--identity-storage-root"
                    | "--identity-tenant"
                    | "--identity-repository"
                    | "--identity-object-format"
                    | "--capacity-state-dir"
                    | "--capacity-account"
                    | "--stop-file"
                    | "--reload-file"
                    | "--route-idle-timeout-secs"
                    | "--max-resident-routes"
                    | "--max-concurrent-opens"
            )
        {
            return Err(format!(
                "unsupported serve-http catalog option {name}\n{USAGE}"
            ));
        }
        let value = if boolean {
            ""
        } else {
            let value = arguments
                .get(index)
                .ok_or_else(|| format!("missing value for {name}"))?;
            index += 1;
            if value.is_empty() || value.starts_with("--") {
                return Err(format!("missing value for {name}"));
            }
            value.as_str()
        };
        if flags.insert(name, value).is_some() {
            return Err(format!("duplicate serve-http catalog option {name}"));
        }
    }
    let trusted_proxy =
        crate::guarded_git_server::parse_http_trusted_proxy_profile(&flags, listen)?;
    if !flags.contains_key("--trusted-local") {
        return Err(
            "--trusted-local is required for this operator-owned capability profile".into(),
        );
    }
    let table = absolute_path(
        flags
            .get("--repositories-file")
            .ok_or_else(|| USAGE.to_owned())?,
    )?;
    let stop = match (flags.contains_key("--continuous"), flags.get("--stop-file")) {
        (false, None) => None,
        (true, Some(path))
            if !flags.contains_key("--max-sessions")
                && !flags.contains_key("--idle-timeout-secs") =>
        {
            Some(PathBuf::from(*path))
        }
        _ => return Err(
            "--continuous requires --stop-file and excludes --max-sessions and --idle-timeout-secs"
                .into(),
        ),
    };
    let reload = flags.get("--reload-file").map(|path| PathBuf::from(*path));
    if let (Some(stop_path), Some(reload_path)) = (&stop, &reload)
        && stop_path == reload_path
    {
        return Err("--reload-file must be distinct from --stop-file".into());
    }
    let limits = GitDaemonServerLimits::try_new(
        number(&flags, "--max-sessions", 1024, 1_000_000)? as usize,
        number(&flags, "--max-in-flight", 4, 16)? as usize,
    )
    .map_err(|error| error.to_string())?;
    let idle_timeout = Duration::from_secs(number(&flags, "--idle-timeout-secs", 300, 86400)?);
    let residency = if flags.contains_key("--route-idle-timeout-secs")
        || flags.contains_key("--max-resident-routes")
        || flags.contains_key("--max-concurrent-opens")
    {
        let max_resident = number(
            &flags,
            "--max-resident-routes",
            4,
            MAX_HTTP_REPOSITORY_ROUTES as u64,
        )? as usize;
        let route_idle =
            Duration::from_secs(number(&flags, "--route-idle-timeout-secs", 300, 86400)?);
        let default_opens = u64::try_from(limits.max_in_flight().clamp(1, 4)).unwrap_or(1);
        let max_opens = number(&flags, "--max-concurrent-opens", default_opens, 16)? as usize;
        Some(
            CatalogResidencyPolicy::try_new(max_resident, route_idle, max_opens)
                .map_err(str::to_owned)?,
        )
    } else {
        None
    };
    Ok(Options {
        listen,
        table,
        services: HttpRepositoryServices::NONE
            .with_receive(flags.contains_key("--allow-receive"))
            .with_issues(flags.contains_key("--allow-issues"))
            .with_outcomes(flags.contains_key("--allow-outcomes"))
            .with_pulls(flags.contains_key("--allow-pulls"))
            .with_source(flags.contains_key("--allow-source")),
        limits,
        idle_timeout,
        stop,
        reload,
        residency,
        trusted_proxy,
        ingress: ingress_policy(&flags)?,
        flags,
    })
}

#[cfg(unix)]
fn read_table(path: &Path) -> Result<Vec<Record>, String> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let private = |meta: &fs::Metadata| {
        meta.is_file()
            && meta.mode().trailing_zeros() >= 6
            && meta.nlink() == 1
            && meta.len() <= MAX_TABLE_BYTES as u64
    };
    let stamp = |meta: &fs::Metadata| {
        (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mode(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    };
    let before = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect HTTP repository table: {error}"))?;
    if !private(&before) {
        return Err("HTTP repository table must be a private regular file, at most 256 KiB".into());
    }
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| format!("cannot open HTTP repository table: {error}"))?;
    let mut file = fs::File::from(fd);
    let opened = file.metadata().map_err(|error| error.to_string())?;
    if !private(&opened) || stamp(&before) != stamp(&opened) {
        return Err("HTTP repository table changed while opening".into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_TABLE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read HTTP repository table: {error}"))?;
    let after = file.metadata().map_err(|error| error.to_string())?;
    let named = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !private(&after)
        || !private(&named)
        || stamp(&opened) != stamp(&after)
        || stamp(&opened) != stamp(&named)
        || bytes.len() as u64 != opened.len()
    {
        return Err("HTTP repository table changed while reading".into());
    }
    records(&bytes)
}

#[cfg(not(unix))]
fn read_table(_path: &Path) -> Result<Vec<Record>, String> {
    Err("multi-repository HTTP requires the Unix private-file profile".into())
}

/// Canonicalize every root before opening any node, rejecting aliases and
/// parent/child layouts. Later open_existing still authenticates each head.
fn resolve_roots(records: &mut [Record]) -> Result<(), String> {
    let mut roots = Vec::<PathBuf>::new();
    for record in records {
        let root = record
            .root
            .canonicalize()
            .map_err(|error| format!("cannot resolve repository root: {error}"))?;
        if !root.is_dir()
            || roots
                .iter()
                .any(|previous| root.starts_with(previous) || previous.starts_with(&root))
        {
            return Err("HTTP repository roots must be existing disjoint directories".into());
        }
        record.root.clone_from(&root);
        roots.push(root);
    }
    Ok(())
}

fn configuration(
    record: &Record,
    options: &Options<'_>,
    count: usize,
) -> Result<NodeConfig, String> {
    if !(1..=MAX_HTTP_REPOSITORY_ROUTES).contains(&count) {
        return Err("HTTP repository table requires 1..64 routes".into());
    }
    let flags = &options.flags;
    let timeout = GitDaemonSessionTimeout::try_new(Duration::from_secs(number(
        flags,
        "--session-timeout-secs",
        300,
        3600,
    )?))
    .map_err(|error| error.to_string())?;
    let processing = GitDaemonReceiveProcessingTimeout::try_new(Duration::from_secs(number(
        flags,
        "--processing-timeout-secs",
        300,
        3600,
    )?))
    .map_err(|error| error.to_string())?;
    let bytes = |name, default, maximum| -> Result<usize, String> {
        usize::try_from(number(flags, name, default, maximum)? * 1024 * 1024)
            .map_err(|_| "byte envelope is not supported on this platform".into())
    };
    let mut config = NodeConfig::new(record.root.clone(), record.tenant, record.repository)
        .with_expected_repository_incarnation(record.incarnation)
        .with_http_ingress_policy(options.ingress)
        .with_git_daemon_session_timeout(timeout)
        .with_git_daemon_receive_processing_timeout(processing)
        .with_git_daemon_receive_byte_envelope(
            Some(bytes("--receive-max-input-mib", 128, 1024)?),
            Some(bytes("--receive-max-expanded-mib", 4096, 65536)?),
        );
    config = crate::guarded_git_server::apply_session_work_scaling(config, flags)?;
    config = crate::guarded_git_server::apply_upload_pack_features(config, flags);
    config = crate::guarded_git_server::apply_upload_graph_edges(config, flags)?;
    config = crate::guarded_git_server::apply_upload_keepalive(config, flags)?;
    config = crate::guarded_git_server::apply_receive_blob_limit(config, flags)?;
    if flags.contains_key("--pack-max-expanded-mib") {
        config =
            config.with_selected_pack_byte_envelope(bytes("--pack-max-expanded-mib", 1, 65536)?);
    }
    if let Some(value) = flags.get("--pack-max-blob-mib") {
        config = config.with_selected_pack_blob_limit(
            fgit_cli::parse_pack_blob_mib(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--pack-cache-mib") {
        config = config.with_pack_cache_bytes(
            fgit_cli::parse_pack_cache_mib(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--received-pack-cache-mib") {
        config = config.with_received_pack_cache_bytes(
            fgit_cli::parse_received_pack_cache_mib(value).map_err(|error| error.to_string())?,
        );
    }
    // These are listener-wide retention budgets, divided across independent
    // repository domains. No cache or node pool is keyed only by a path alias.
    let computed = config.pack_cache_bytes() / count;
    let received = config.received_pack_cache_bytes() / count;
    let ancestry = config.ancestry_metadata_cache_bytes() / count;
    config = config
        .with_pack_cache_bytes(computed)
        .with_received_pack_cache_bytes(received)
        .with_ancestry_metadata_cache_bytes(ancestry);
    if let Some(root) = &record.lfs {
        config = config.with_receive_lfs_root(root.clone());
    }
    if let Some(origin) = flags.get("--trusted-origin") {
        config = config.with_http_trusted_origin(
            HttpTrustedOrigin::try_new(origin).map_err(|error| error.to_string())?,
        );
    }
    if let Some(trusted_proxy) = &options.trusted_proxy {
        config = config.with_http_trusted_proxy(trusted_proxy.clone());
    }
    if let Some(path) = flags.get("--entitlement-file") {
        config = config.with_support_entitlement_file(
            crate::guarded_git_server::validate_entitlement_file_path(path)?,
        );
    }
    if let Some(serving_cell) = crate::guarded_git_server::parse_http_serving_cell(flags)? {
        config = config.with_serving_cell(serving_cell);
    }
    if let Some(metrics_cfg) = crate::guarded_git_server::parse_http_metrics_config(flags)? {
        config = config.with_http_metrics(metrics_cfg);
    }
    match (
        flags.get("--identity-storage-root"),
        flags.get("--identity-tenant"),
        flags.get("--identity-repository"),
    ) {
        (Some(id_root), Some(id_tenant), Some(id_repo)) => {
            let id_tenant = fgit_types::TenantId::from_hex(id_tenant)
                .map_err(|_| "invalid --identity-tenant".to_owned())?;
            let id_repo = fgit_types::RepositoryId::from_hex(id_repo)
                .map_err(|_| "invalid --identity-repository".to_owned())?;
            let id_format = match flags.get("--identity-object-format").copied() {
                None | Some("sha1") => fgit_types::GitHashAlgorithm::Sha1,
                Some("sha256") => fgit_types::GitHashAlgorithm::Sha256,
                Some(_) => {
                    return Err(
                        "invalid field --identity-object-format: expected sha1 or sha256"
                            .to_owned(),
                    );
                }
            };
            config = config.with_identity_authority(fgit_node::IdentityAuthorityConfig::new(
                PathBuf::from(*id_root),
                id_tenant,
                id_repo,
                id_format,
            ));
        }
        (None, None, None) => {
            if flags.contains_key("--identity-object-format") {
                return Err(
                    "--identity-object-format requires --identity-storage-root, --identity-tenant and --identity-repository"
                        .into(),
                );
            }
        }
        _ => {
            return Err(
                "--identity-storage-root, --identity-tenant and --identity-repository must be supplied together"
                    .into(),
            );
        }
    }
    if let Some(cap_dir) = flags.get("--capacity-state-dir") {
        let mut cap_cfg = fgit_node::CapacityQuotaConfig::new(PathBuf::from(*cap_dir));
        if let Some(raw_acct) = flags.get("--capacity-account") {
            let acct = fgit_types::PrincipalId::from_hex(raw_acct)
                .map_err(|_| "invalid --capacity-account".to_owned())?;
            cap_cfg = cap_cfg.with_fallback_account(acct);
        }
        config = config.with_capacity_quota(cap_cfg);
    } else if flags.contains_key("--capacity-account") {
        return Err("--capacity-account requires --capacity-state-dir".into());
    }
    Ok(config)
}

fn open_route(
    record: &Record,
    config: NodeConfig,
    listener: HttpRepositoryServices,
) -> Result<(OneNode, HttpRepositoryRoute), String> {
    let mut node = OneNode::open_existing(config).map_err(|error| error.to_string())?;
    let prepared = (|| {
        node.validate_smart_http_credentials_file(&record.credentials)
            .map_err(|error| error.to_string())?;
        node.validate_receive_lfs_storage().map_err(|code| {
            format!(
                "cannot open required LFS custody: {}",
                fgit_cli::humanize_refusal_code(code)
            )
        })?;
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
            intersect(record.services, listener),
        )
        .map_err(|error| error.to_string())
    })();
    match prepared {
        Ok(route) => Ok((node, route)),
        Err(error) => match node.shutdown() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(format!(
                "HTTP route preparation failed ({error}); shutdown failed ({cleanup})"
            )),
        },
    }
}

fn classify_table_error(error: &str) -> CatalogReloadFailure {
    if error.contains("exceeds 64 routes") {
        CatalogReloadFailure::RouteLimitExceeded
    } else if error.contains("duplicate HTTP route path") {
        CatalogReloadFailure::DuplicateRoute
    } else if error.contains("duplicate HTTP repository identity") {
        CatalogReloadFailure::DuplicateIdentity
    } else if error.contains("cannot inspect")
        || error.contains("cannot open")
        || error.contains("cannot read")
        || error.contains("changed while")
        || error.contains("private regular file")
        || error.contains("exceeds 256 KiB")
        || error.contains("Unix private-file profile")
    {
        CatalogReloadFailure::ReadTableFailed
    } else {
        CatalogReloadFailure::InvalidTableSyntax
    }
}

/// Reread, validate, prepare, and authenticate a complete replacement catalog
/// before atomic swap. On any error, no active catalog state is modified and
/// a closed non-disclosing refusal cause is returned.
fn prepare_reload_catalog(
    options: &Options<'_>,
) -> Result<Vec<HttpRepositoryRoute>, CatalogReloadFailure> {
    let mut records = read_table(&options.table).map_err(|error| classify_table_error(&error))?;
    resolve_roots(&mut records).map_err(|_| CatalogReloadFailure::OverlappingRoots)?;
    let configurations = records
        .iter()
        .map(|record| configuration(record, options, records.len()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CatalogReloadFailure::RoutePreparationFailed)?;
    let mut routes = Vec::with_capacity(records.len());
    for (record, config) in records.iter().zip(configurations) {
        let (node, route) = open_route(record, config, options.services)
            .map_err(|_| CatalogReloadFailure::RoutePreparationFailed)?;
        node.shutdown()
            .map_err(|_| CatalogReloadFailure::RoutePreparationFailed)?;
        routes.push(route);
    }
    HttpRepositoryRoute::validate_catalog(&routes)
        .map_err(|_| CatalogReloadFailure::CatalogValidationFailed)?;
    Ok(routes)
}

pub fn run(arguments: &[String]) -> Result<u8, String> {
    let options = parse(arguments)?;
    let mut records = read_table(&options.table)?;
    resolve_roots(&mut records)?;
    let configurations = records
        .iter()
        .map(|record| configuration(record, &options, records.len()))
        .collect::<Result<Vec<_>, _>>()?;
    let stop = options
        .stop
        .as_ref()
        .map(|path| crate::service_stop::StopFile::arm(path))
        .transpose()
        .map_err(|error| format!("cannot arm HTTP stop control: {error}"))?;
    let reload_file = options
        .reload
        .as_ref()
        .map(|path| crate::service_stop::ReloadFile::arm(path))
        .transpose()
        .map_err(|error| format!("cannot arm HTTP reload control: {error}"))?;
    if let (Some(stop_path), Some(armed_reload)) = (&options.stop, &reload_file)
        && let Ok(stop_parent) = stop_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
        && let Some(stop_name) = stop_path.file_name()
        && stop_parent.join(stop_name) == armed_reload.canonical_path()
    {
        return Err("--reload-file must be distinct from --stop-file".into());
    }
    // Validate every route sequentially (peak open concurrency == 1 <= any
    // configured max_concurrent_opens) and shut down every startup OneNode --
    // including route 0 -- before entering the listener loop so no anchor
    // repository stays permanently resident when idle.
    let mut routes = Vec::with_capacity(records.len());
    for (record, config) in records.iter().zip(configurations) {
        let (node, route) = open_route(record, config, options.services)?;
        node.shutdown()
            .map_err(|error| format!("route startup shutdown failed: {error}"))?;
        routes.push(route);
    }
    HttpRepositoryRoute::validate_catalog(&routes).map_err(|error| error.to_string())?;
    let control = stop.as_ref().map(crate::service_stop::StopControl::new);
    let reload_control = crate::service_stop::ReloadControl::new(reload_file.as_ref());
    if let Some(control) = &control
        && control
            .should_stop()
            .map_err(|error| format!("cannot inspect HTTP stop control: {error}"))?
    {
        return Err("HTTP stop requested during catalog startup".into());
    }
    let listener = TcpListener::bind(options.listen)
        .map_err(|error| format!("cannot bind HTTP listener: {error}"))?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let mut output = io::stdout().lock();
    writeln!(output, "{{\"type\":\"smart_http_listening\",\"schema_version\":1,\"address\":\"{address}\",\"routing\":\"explicit-v1\",\"repositories\":{},\"credential_mode\":\"reloadable\",\"lifetime\":\"{}\"}}",
        routes.len(), if control.is_some() { "continuous" } else { "bounded" })
        .and_then(|()| output.flush()).map_err(|error| format!("cannot report HTTP readiness: {error}"))?;
    drop(output);
    let poll_reload = || match reload_control.take_reload_request() {
        Ok(false) => CatalogReloadRequest::None,
        Ok(true) => CatalogReloadRequest::Requested(prepare_reload_catalog(&options)),
        Err(_) => CatalogReloadRequest::Requested(Err(CatalogReloadFailure::InvalidReloadControl)),
    };
    let receipt: GitDaemonServerReceipt = if let Some(control) = control {
        let force_stop = || control.force_stop();
        let stopped_by_signal = || control.stopped_by_signal();
        let drain = HttpDrainControls {
            force_stop: &force_stop,
            stopped_by_signal: &stopped_by_signal,
            signal_drain_grace: DEFAULT_SIGNAL_DRAIN_GRACE,
        };
        if let Some(policy) = options.residency {
            serve_http_catalog_until_stopped_with_residency_and_drain(
                &listener,
                options.limits.max_in_flight(),
                routes,
                &|| control.should_stop(),
                CatalogResidencyControls {
                    policy,
                    poll_reload: &poll_reload,
                    on_drained: None,
                },
                drain,
            )
        } else {
            serve_http_catalog_until_stopped_with_reload_and_drain(
                &listener,
                options.limits.max_in_flight(),
                routes,
                &|| control.should_stop(),
                &poll_reload,
                drain,
            )
        }
    } else if let Some(policy) = options.residency {
        serve_http_catalog_bounded_with_residency(
            &listener,
            options.limits,
            routes,
            options.idle_timeout,
            CatalogResidencyControls {
                policy,
                poll_reload: &poll_reload,
                on_drained: None,
            },
        )
    } else {
        serve_http_catalog_bounded_with_reload(
            &listener,
            options.limits,
            routes,
            options.idle_timeout,
            &poll_reload,
        )
    }
    .map_err(|error| error.to_string())?;
    let mut output = io::stdout().lock();
    writeln!(output, "{{\"type\":\"smart_http_drained\",\"schema_version\":1,\"accepted\":{},\"completed_transports\":{},\"refused_transports\":{}}}",
        receipt.accepted_sessions(), receipt.completed_sessions(), receipt.refused_sessions())
        .and_then(|()| output.flush()).map_err(|error| format!("cannot report HTTP drain: {error}"))?;
    Ok(0)
}

#[cfg(test)]
#[path = "repositories/tests.rs"]
mod tests;
