//! Explicit multi-repository SSH deployment. Routing is a static operator
//! configuration; every selected node still authenticates its canonical head
//! and expected incarnation. Per-repository deploy-key files remain live.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fgit_cli::CliOutcome;
use fgit_node::{
    CanonicalDeployKeyAuthorizer, FileDeployKeyAuthorizer, IdentityAuthorityConfig,
    MAX_SSH_REPOSITORY_ROUTES, NodeConfig, OneNode, SshRepositoryRoute, SshServerLimits,
    SshServerReceipt, UnownedRepositoryAuthorizer,
};
use fgit_types::{GitHashAlgorithm, RepositoryId, RepositoryIncarnationId, TenantId};

const HEADER: &str = "frankengit-ssh-repositories-v1";
const HEADER_V2: &str = "frankengit-ssh-repositories-v2";
const MAX_TABLE_BYTES: usize = 256 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;

pub(super) const USAGE: &str = "usage: fg serve-ssh <listen-address>
  --repositories-file <absolute-private-file> --host-key-file <path>
  [--canonical-deploy-keys]
  [--identity-storage-root <path> --identity-tenant <id> --identity-repository <id> [--identity-object-format sha1|sha256] | --unowned-repositories]
  [--capacity-state-dir <path> [--capacity-account <principal-id>]]
  [--allow-receive] [--max-sessions <1..1000000>] [--max-in-flight <1..16>]
  [--continuous --stop-file <absent-path>]
  [--session-timeout-secs <non-zero>] [--session-secs-per-mib <n>] [--session-max-extension-secs <n>] [--processing-timeout-secs <non-zero>]
  [--receive-max-input-mib <non-zero>] [--receive-max-expanded-mib <non-zero>] [--receive-max-blob-mib <1..1024>]
  [--pack-max-expanded-mib <non-zero>] [--pack-max-blob-mib <non-zero>]
  [--pack-cache-mib <0..65536>] [--received-pack-cache-mib <0..65536>] [--upload-max-graph-edges <1..268435456>] [--upload-keepalive-secs <0..300>] [--enable-ref-in-want] [--enable-object-info] [--no-upload-visibility-warmup] [--no-persistent-upload-visibility]

The private table begins with frankengit-ssh-repositories-v1 (8 fields) or
frankengit-ssh-repositories-v2 (12 fields):
  v1: <tenant/repository.git> <absolute-storage-root> <tenant-id> <repository-id>
      <expected-incarnation> <absolute-deploy-keys-file|-> <read-only|read-write> <absolute-lfs-root|->
  v2: <v1 fields> <identity-storage-root|-> <identity-tenant|-> <identity-repository|-> <sha1|sha256|->
Each record occupies one line. Paths cannot contain whitespace. At most 64
nonoverlapping repositories are accepted; every incarnation is mandatory.
'-' in the deploy-keys column enables pure canonical account/org/deploy-key auth
without a static file (requires canonical auth via identity authority, local
ownership, or --canonical-deploy-keys). Per-route identity tenants must match
the route tenant. Writes require --allow-receive, read-write in the table, and a
key's write grant. See docs/MULTI_REPOSITORY_SSH.md.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CatalogVersion {
    V1,
    V2,
}

impl CatalogVersion {
    const fn routing_label(self) -> &'static str {
        match self {
            Self::V1 => "explicit-v1",
            Self::V2 => "explicit-v2",
        }
    }
}

#[derive(Clone, Debug)]
struct ParsedCatalog {
    version: CatalogVersion,
    records: Vec<Record>,
}

#[derive(Clone, Debug)]
struct Record {
    route: String,
    root: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    keys: Option<PathBuf>,
    receive: bool,
    lfs: Option<PathBuf>,
    identity: Option<IdentityAuthorityConfig>,
}

struct Options<'a> {
    listen: &'a str,
    table: PathBuf,
    host: &'a Path,
    receive: bool,
    canonical_deploy_keys: bool,
    unowned_repositories: bool,
    identity: Option<IdentityAuthorityConfig>,
    limits: SshServerLimits,
    stop: Option<PathBuf>,
    flags: BTreeMap<&'a str, &'a str>,
}

fn absolute_path(value: &str) -> Result<PathBuf, String> {
    if value.is_empty() || value.len() > 4096 || !Path::new(value).is_absolute() {
        return Err("repository table paths must be absolute and at most 4096 bytes".into());
    }
    if value.as_bytes().contains(&0) {
        return Err("repository table paths cannot contain NUL".into());
    }
    Ok(PathBuf::from(value))
}

fn parse_v2_identity_fields(
    route: &str,
    tenant: TenantId,
    id_root: &str,
    id_tenant: &str,
    id_repo: &str,
    id_format: &str,
) -> Result<Option<IdentityAuthorityConfig>, String> {
    if [id_root, id_tenant, id_repo, id_format]
        .iter()
        .all(|field| *field == "-")
    {
        return Ok(None);
    }
    if [id_root, id_tenant, id_repo, id_format].contains(&"-") {
        return Err(
            "SSH repository table v2 identity fields must either all be '-' or all be specified"
                .into(),
        );
    }
    let storage_root = absolute_path(id_root)?;
    let parsed_tenant =
        TenantId::from_hex(id_tenant).map_err(|_| "invalid route identity tenant ID")?;
    if parsed_tenant != tenant {
        return Err(format!(
            "SSH route {route} identity tenant {parsed_tenant} must match route tenant {tenant}"
        ));
    }
    let parsed_repo =
        RepositoryId::from_hex(id_repo).map_err(|_| "invalid route identity repository ID")?;
    let object_format = match id_format {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        other => {
            return Err(format!(
                "invalid route identity object format {other:?}; expected sha1 or sha256"
            ));
        }
    };
    Ok(Some(IdentityAuthorityConfig::new(
        storage_root,
        parsed_tenant,
        parsed_repo,
        object_format,
    )))
}

fn parse_catalog(bytes: &[u8]) -> Result<ParsedCatalog, String> {
    if bytes.len() > MAX_TABLE_BYTES {
        return Err("SSH repository table exceeds 256 KiB".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "SSH repository table must be UTF-8")?;
    let mut version: Option<CatalogVersion> = None;
    let mut result = Vec::new();
    let mut paths = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for line in text.lines() {
        if line.len() > MAX_LINE_BYTES {
            return Err("SSH repository table line exceeds 16 KiB".into());
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(active_version) = version else {
            version = Some(match line {
                HEADER => CatalogVersion::V1,
                HEADER_V2 => CatalogVersion::V2,
                _ => return Err("SSH repository table requires its v1 or v2 header".into()),
            });
            continue;
        };
        if result.len() >= MAX_SSH_REPOSITORY_ROUTES {
            return Err("SSH repository table exceeds 64 routes".into());
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let (base_fields, v2_identity_fields): (&[&str], Option<[&str; 4]>) = match active_version {
            CatalogVersion::V1 => {
                if fields.len() != 8 {
                    return Err("SSH repository table rows require exactly eight fields".into());
                }
                (&fields[..8], None)
            }
            CatalogVersion::V2 => {
                if fields.len() != 12 {
                    return Err("SSH repository table v2 rows require exactly twelve fields".into());
                }
                (
                    &fields[..8],
                    Some([fields[8], fields[9], fields[10], fields[11]]),
                )
            }
        };
        let [
            route,
            root,
            tenant,
            repository,
            incarnation,
            keys,
            mode,
            lfs,
        ] = base_fields
        else {
            return Err("SSH repository table rows require eight base fields".into());
        };
        SshRepositoryRoute::validate_path(route).map_err(|error| error.to_string())?;
        let parsed_tenant = TenantId::from_hex(tenant).map_err(|_| "invalid route tenant ID")?;
        let identity = match v2_identity_fields {
            Some([id_root, id_tenant, id_repo, id_format]) => parse_v2_identity_fields(
                route,
                parsed_tenant,
                id_root,
                id_tenant,
                id_repo,
                id_format,
            )?,
            None => None,
        };
        let record = Record {
            route: (*route).to_owned(),
            root: absolute_path(root)?,
            tenant: parsed_tenant,
            repository: RepositoryId::from_hex(repository)
                .map_err(|_| "invalid route repository ID")?,
            incarnation: RepositoryIncarnationId::from_hex(incarnation)
                .map_err(|_| "invalid route incarnation ID")?,
            keys: if *keys == "-" {
                None
            } else {
                Some(absolute_path(keys)?)
            },
            receive: match *mode {
                "read-only" => false,
                "read-write" => true,
                _ => return Err("route mode must be read-only or read-write".into()),
            },
            lfs: if *lfs == "-" {
                None
            } else {
                Some(absolute_path(lfs)?)
            },
            identity,
        };
        if !paths.insert(record.route.clone()) {
            return Err("duplicate SSH route path".into());
        }
        if !identities.insert((record.tenant, record.repository, record.incarnation)) {
            return Err("duplicate SSH repository identity".into());
        }
        result.push(record);
    }
    let Some(version) = version else {
        return Err("SSH repository table requires 1..64 routes".into());
    };
    if result.is_empty() {
        return Err("SSH repository table requires 1..64 routes".into());
    }
    Ok(ParsedCatalog {
        version,
        records: result,
    })
}

#[cfg(test)]
fn records(bytes: &[u8]) -> Result<Vec<Record>, String> {
    parse_catalog(bytes).map(|catalog| catalog.records)
}

fn parse(arguments: &[String]) -> Result<Options<'_>, String> {
    if arguments.first().map(String::as_str) != Some("serve-ssh") || arguments.len() > 64 {
        return Err(USAGE.into());
    }
    let mut flags = BTreeMap::new();
    let mut positional = Vec::new();
    let mut receive = false;
    let mut continuous = false;
    let mut canonical_deploy_keys = false;
    let mut unowned_repositories = false;
    let mut index = 1;
    while index < arguments.len() {
        let name = arguments[index].as_str();
        if name.len() > 4096 {
            return Err("SSH option exceeds 4096 bytes".into());
        }
        match name {
            "--allow-receive" if !receive => {
                receive = true;
                index += 1;
            }
            "--continuous" if !continuous => {
                continuous = true;
                index += 1;
            }
            "--canonical-deploy-keys" if !canonical_deploy_keys => {
                canonical_deploy_keys = true;
                index += 1;
            }
            "--unowned-repositories" if !unowned_repositories => {
                unowned_repositories = true;
                flags.insert(name, "");
                index += 1;
            }
            "--allow-receive"
            | "--continuous"
            | "--canonical-deploy-keys"
            | "--unowned-repositories" => {
                return Err(format!("duplicate {name}"));
            }
            value if crate::guarded_git_server::UPLOAD_PACK_FEATURE_FLAGS.contains(&value) => {
                if flags.insert(name, "").is_some() {
                    return Err(format!("duplicate {name}"));
                }
                index += 1;
            }
            value if value.starts_with("--") => {
                if !matches!(
                    name,
                    "--repositories-file"
                        | "--host-key-file"
                        | "--identity-storage-root"
                        | "--identity-tenant"
                        | "--identity-repository"
                        | "--identity-object-format"
                        | "--capacity-state-dir"
                        | "--capacity-account"
                        | "--max-sessions"
                        | "--max-in-flight"
                        | "--stop-file"
                ) && (!crate::guarded_git_server::SESSION_AND_ENVELOPE_FLAGS.contains(&name)
                    || name == "--require-lfs-payloads")
                {
                    return Err(USAGE.into());
                }
                let value = arguments.get(index + 1).ok_or_else(|| USAGE.to_owned())?;
                if value.is_empty() || value.len() > 4096 || value.starts_with("--") {
                    return Err(format!("invalid value for {name}"));
                }
                if flags.insert(name, value.as_str()).is_some() {
                    return Err(format!("duplicate {name}"));
                }
                index += 2;
            }
            value => {
                positional.push(value);
                index += 1;
            }
        }
    }
    let [listen] = positional.as_slice() else {
        return Err(USAGE.into());
    };
    let identity = super::identity::parse_optional(&flags)?;
    let table = absolute_path(
        flags
            .get("--repositories-file")
            .ok_or_else(|| USAGE.to_owned())?,
    )?;
    let host = Path::new(
        *flags
            .get("--host-key-file")
            .ok_or_else(|| USAGE.to_owned())?,
    );
    let sessions = flags
        .get("--max-sessions")
        .map(|value| super::integer(value, "--max-sessions", false))
        .transpose()?
        .unwrap_or(1000);
    let in_flight = flags
        .get("--max-in-flight")
        .map(|value| super::integer(value, "--max-in-flight", false))
        .transpose()?
        .unwrap_or(16);
    let limits = SshServerLimits::try_new(
        usize::try_from(sessions).map_err(|_| "SSH session limit exceeds platform")?,
        usize::try_from(in_flight).map_err(|_| "SSH in-flight limit exceeds platform")?,
    )
    .map_err(|error| error.to_string())?;
    let stop = match (continuous, flags.get("--stop-file")) {
        (false, None) => None,
        (true, Some(path)) if !flags.contains_key("--max-sessions") => Some(PathBuf::from(*path)),
        _ => return Err("--continuous requires --stop-file and excludes --max-sessions".into()),
    };
    let any_identity_flag = [
        "--identity-storage-root",
        "--identity-tenant",
        "--identity-repository",
        "--identity-object-format",
    ]
    .iter()
    .any(|flag| flags.contains_key(flag));
    if unowned_repositories && any_identity_flag {
        return Err("--unowned-repositories cannot be combined with --identity-*".into());
    }
    Ok(Options {
        listen,
        table,
        host,
        receive,
        canonical_deploy_keys,
        unowned_repositories,
        identity,
        limits,
        stop,
        flags,
    })
}

#[cfg(unix)]
fn read_table_catalog(path: &Path) -> Result<ParsedCatalog, String> {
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
        .map_err(|error| format!("cannot inspect SSH repository table: {error}"))?;
    if !private(&before) {
        return Err("SSH repository table must be a private regular file, at most 256 KiB".into());
    }
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| format!("cannot open SSH repository table: {error}"))?;
    let mut file = fs::File::from(fd);
    let opened = file.metadata().map_err(|error| error.to_string())?;
    if !private(&opened) || stamp(&before) != stamp(&opened) {
        return Err("SSH repository table changed while opening".into());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_TABLE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read SSH repository table: {error}"))?;
    let after = file.metadata().map_err(|error| error.to_string())?;
    let named = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !private(&after)
        || !private(&named)
        || stamp(&opened) != stamp(&after)
        || stamp(&opened) != stamp(&named)
        || bytes.len() as u64 != opened.len()
    {
        return Err("SSH repository table changed while reading".into());
    }
    parse_catalog(&bytes)
}

#[cfg(test)]
#[cfg(unix)]
fn read_table(path: &Path) -> Result<Vec<Record>, String> {
    read_table_catalog(path).map(|catalog| catalog.records)
}

#[cfg(not(unix))]
fn read_table_catalog(_path: &Path) -> Result<ParsedCatalog, String> {
    Err("multi-repository SSH requires the Unix private-file profile".into())
}

/// Resolve every root before opening any node. This cannot grant access: later
/// open_existing still verifies each exact expected canonical incarnation.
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
            return Err("SSH repository roots must be existing disjoint directories".into());
        }
        record.root.clone_from(&root);
        roots.push(root);
        if let Some(id_cfg) = &mut record.identity {
            let id_root = id_cfg
                .storage_root
                .canonicalize()
                .map_err(|error| format!("cannot resolve route identity root: {error}"))?;
            if !id_root.is_dir() {
                return Err("SSH route identity root must be an existing directory".into());
            }
            id_cfg.storage_root = id_root;
        }
    }
    Ok(())
}

fn configuration(
    record: &Record,
    options: &Options<'_>,
    count: usize,
) -> Result<NodeConfig, String> {
    let mut config = crate::guarded_git_server::apply_session_and_envelope_flags(
        NodeConfig::new(record.root.clone(), record.tenant, record.repository)
            .with_expected_repository_incarnation(record.incarnation),
        &options.flags,
    )?;
    // Cache flags are budgets for the listener, not a multiplier per route.
    // Each route keeps independent content/authorization domains.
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
    if let Some(cap_dir) = options.flags.get("--capacity-state-dir") {
        let mut cap_cfg = fgit_node::CapacityQuotaConfig::new(PathBuf::from(*cap_dir));
        if let Some(raw_acct) = options.flags.get("--capacity-account") {
            let acct = fgit_types::PrincipalId::from_hex(raw_acct)
                .map_err(|_| "invalid --capacity-account".to_owned())?;
            cap_cfg = cap_cfg.with_fallback_account(acct);
        }
        config = config.with_capacity_quota(cap_cfg);
    } else if options.flags.contains_key("--capacity-account") {
        return Err("--capacity-account requires --capacity-state-dir".into());
    }
    Ok(config)
}

#[cfg(test)]
fn open_route(
    record: &Record,
    config: NodeConfig,
    receive: bool,
) -> Result<(OneNode, SshRepositoryRoute), String> {
    open_route_with_identity(record, config, receive, false, None, true)
}

const MISSING_KEY_SOURCE: &str = "an SSH route without a deploy-key file requires --canonical-deploy-keys or a configured identity authority";

fn validate_key_source(
    record: &Record,
    canonical_deploy_keys: bool,
    identity: Option<&IdentityAuthorityConfig>,
) -> Result<(), String> {
    let effective_identity = record.identity.as_ref().or(identity);
    if record.keys.is_none() && !canonical_deploy_keys && effective_identity.is_none() {
        return Err(MISSING_KEY_SOURCE.into());
    }
    Ok(())
}

fn validate_catalog_key_sources(
    records: &[Record],
    canonical_deploy_keys: bool,
    identity: Option<&IdentityAuthorityConfig>,
) -> Result<(), String> {
    let mut identity_repositories = BTreeSet::new();
    for record in records {
        validate_key_source(record, canonical_deploy_keys, identity)?;
        // Ownership in one identity authority is keyed by RepositoryId.
        // A route's tenant/incarnation cannot disambiguate a repeated ID there.
        if let Some(effective_identity) = record.identity.as_ref().or(identity)
            && !identity_repositories.insert((
                effective_identity.storage_root.clone(),
                effective_identity.tenant_id,
                effective_identity.repository_id,
                effective_identity.object_format,
                record.repository,
            ))
        {
            return Err(
                "a shared SSH identity authority requires distinct repository IDs across routes"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Selects the credential source of one route, by the rule of a single server.
///
/// A key file stays the only source unless `--canonical-deploy-keys` is given,
/// also when the repository records its own owner: a key registered there but
/// missing in the file gets no access.
fn route_authorizer(
    node: &OneNode,
    route: &str,
    file: Option<Arc<dyn fgit_ssh::SshCommandAuthorizer>>,
    canonical_deploy_keys: bool,
    has_identity: bool,
) -> Result<Arc<dyn fgit_ssh::SshCommandAuthorizer>, String> {
    match file {
        file if canonical_deploy_keys => {
            Ok(Arc::new(CanonicalDeployKeyAuthorizer::for_node(node, file)))
        }
        None if has_identity => Ok(Arc::new(CanonicalDeployKeyAuthorizer::for_node(node, None))),
        Some(file) if has_identity => Ok(Arc::new(
            CanonicalDeployKeyAuthorizer::for_explicit_source(node, file),
        )),
        Some(file) => Ok(file),
        None => Err(format!(
            "route {route} omits deploy-keys file ('-') without canonical authorization"
        )),
    }
}

fn open_route_with_identity(
    record: &Record,
    config: NodeConfig,
    receive: bool,
    canonical_deploy_keys: bool,
    identity: Option<&IdentityAuthorityConfig>,
    unowned_repositories: bool,
) -> Result<(OneNode, SshRepositoryRoute), String> {
    if unowned_repositories && record.identity.is_some() {
        return Err(format!(
            "route {} defines per-route identity authority and cannot be combined with --unowned-repositories",
            record.route
        ));
    }
    let effective_identity = record.identity.as_ref().or(identity);
    // `run` refuses this before it opens anything; no route may skip the choice.
    if effective_identity.is_none() && !unowned_repositories {
        return Err(super::identity::REQUIRED.into());
    }
    if let Some(id_cfg) = effective_identity
        && id_cfg.tenant_id != record.tenant
    {
        return Err(format!(
            "identity tenant {} does not match route {} tenant {}",
            id_cfg.tenant_id, record.route, record.tenant
        ));
    }
    if record.keys.is_none() && unowned_repositories && !canonical_deploy_keys {
        return Err(format!(
            "route {} omits deploy-keys file ('-') without canonical authorization (--canonical-deploy-keys, identity authority, or local canonical ownership)",
            record.route
        ));
    }
    let file_authorizer: Option<Arc<dyn fgit_ssh::SshCommandAuthorizer>> = match &record.keys {
        Some(keys_path) => Some(Arc::new(
            FileDeployKeyAuthorizer::try_new(
                keys_path.clone(),
                record.repository,
                record.repository,
            )
            .map_err(|error| format!("invalid route deploy keys: {error}"))?,
        )),
        None => None,
    };
    let config = match effective_identity {
        Some(id_cfg) => config.with_identity_authority(id_cfg.clone()),
        None => config,
    };
    let mut node = OneNode::open_existing(config).map_err(|error| error.to_string())?;
    let prepared = (|| {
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
        let authorizer = route_authorizer(
            &node,
            &record.route,
            file_authorizer,
            canonical_deploy_keys,
            effective_identity.is_some(),
        )?;
        let authorizer: Arc<dyn fgit_ssh::SshCommandAuthorizer> = if unowned_repositories {
            Arc::new(
                UnownedRepositoryAuthorizer::try_for_node(&node, authorizer).map_err(
                    |refusal| {
                        format!(
                            "route {}: {}",
                            record.route,
                            super::unowned_refusal_text(&refusal, &node)
                        )
                    },
                )?,
            )
        } else {
            authorizer
        };
        SshRepositoryRoute::try_new(
            record.route.clone(),
            &node,
            authorizer,
            receive && record.receive,
        )
        .map_err(|error| error.to_string())
    })();
    match prepared {
        Ok(route) => Ok((node, route)),
        Err(error) => match node.shutdown() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(format!(
                "SSH route preparation failed ({error}); shutdown failed ({cleanup})"
            )),
        },
    }
}

pub(super) fn run(arguments: &[String]) -> Result<CliOutcome, String> {
    let options = parse(arguments)?;
    if !options.unowned_repositories && options.identity.is_none() && !options.table.exists() {
        return Err(super::identity::REQUIRED.into());
    }
    let catalog = read_table_catalog(&options.table)?;
    let catalog_version = catalog.version;
    let mut records = catalog.records;
    if !options.unowned_repositories
        && options.identity.is_none()
        && !(catalog_version == CatalogVersion::V2
            && records.iter().all(|record| record.identity.is_some()))
    {
        return Err(super::identity::REQUIRED.into());
    }
    validate_catalog_key_sources(
        &records,
        options.canonical_deploy_keys,
        options.identity.as_ref(),
    )?;
    resolve_roots(&mut records)?;
    let configurations = records
        .iter()
        .map(|record| configuration(record, &options, records.len()))
        .collect::<Result<Vec<_>, _>>()?;
    let host = super::read_host_key(options.host)?;
    let stop = options
        .stop
        .as_ref()
        .map(|path| crate::service_stop::StopFile::arm(path))
        .transpose()
        .map_err(|error| format!("cannot arm SSH stop control: {error}"))?;
    let identity = options.identity.as_ref();
    let mut configurations = configurations.into_iter();
    let first = configurations
        .next()
        .ok_or_else(|| "SSH route table is empty".to_owned())?;
    let (anchor, first_route) = open_route_with_identity(
        &records[0],
        first,
        options.receive,
        options.canonical_deploy_keys,
        identity,
        options.unowned_repositories,
    )?;
    let serving: Result<(std::net::SocketAddr, SshServerReceipt), String> = (|| {
        let mut routes = vec![first_route];
        for (record, config) in records.iter().skip(1).zip(configurations) {
            let (node, route) = open_route_with_identity(
                record,
                config,
                options.receive,
                options.canonical_deploy_keys,
                identity,
                options.unowned_repositories,
            )?;
            node.shutdown()
                .map_err(|error| format!("route startup shutdown failed: {error}"))?;
            routes.push(route);
        }
        let listener = TcpListener::bind(options.listen).map_err(|error| error.to_string())?;
        let address = listener.local_addr().map_err(|error| error.to_string())?;
        let control = stop.as_ref().map(crate::service_stop::StopControl::new);
        let mut out = io::stdout().lock();
        writeln!(out, "{{\"type\":\"ssh_listening\",\"schema_version\":1,\"address\":\"{address}\",\"routing\":\"{}\",\"repositories\":{},\"allow_receive\":{},\"lifetime\":\"{}\"}}",
            catalog_version.routing_label(), routes.len(), options.receive, if control.is_some() { "continuous" } else { "bounded" })
            .and_then(|()| out.flush()).map_err(|error| format!("cannot report SSH readiness: {error}"))?;
        drop(out);
        let receipt = if let Some(control) = control {
            anchor.serve_ssh_routes_until_stopped(
                listener,
                options.limits.max_in_flight,
                host,
                routes,
                &|| control.should_stop(),
            )
        } else {
            anchor.serve_ssh_routes_bounded(&listener, options.limits, host, routes)
        }
        .map_err(|error| error.to_string())?;
        Ok((address, receipt))
    })();
    let cleanup = anchor.shutdown();
    let (address, service) = match (serving, cleanup) {
        (Ok(result), Ok(())) => result,
        (Err(error), Ok(())) => return Err(error),
        (Ok(_), Err(error)) => {
            return Err(format!(
                "SSH service completed but shutdown failed: {error}"
            ));
        }
        (Err(error), Err(cleanup)) => {
            return Err(format!(
                "SSH service failed ({error}); shutdown failed ({cleanup})"
            ));
        }
    };
    if stop.is_some() {
        let mut out = io::stdout().lock();
        writeln!(out, "{{\"type\":\"ssh_drained\",\"schema_version\":1,\"accepted\":{},\"completed_transports\":{},\"refused_transports\":{},\"lifetime\":\"continuous\"}}",
            service.accepted_sessions(), service.completed_sessions(), service.refused_sessions())
            .and_then(|()| out.flush()).map_err(|error| format!("cannot report SSH drain: {error}"))?;
        Ok(CliOutcome::ContinuouslyServed {
            listen_address: address,
            service,
            receive_path: "ssh-routed-admission",
            unauthenticated_network_push: false,
        })
    } else {
        Ok(CliOutcome::Served {
            listen_address: address,
            service,
            receive_path: "ssh-routed-admission",
            unauthenticated_network_push: false,
        })
    }
}

#[cfg(test)]
#[path = "repositories/tests.rs"]
mod tests;
