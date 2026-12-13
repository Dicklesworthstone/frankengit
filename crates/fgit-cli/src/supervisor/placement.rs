//! Hosted account-to-listener placement model (`frankengit-epic-zy8q.44`).
//!
//! Placement is strictly an operator routing hint and holds ZERO repository
//! authority (`AGENTS.md` §5.1). Account and repository names are immutable
//! (`frankengit-b5ph` Option C); renames and ownership transfers are refused
//! with a typed error rather than rewriting routing hints in place.
//!
//! The entire placement spec can be rebuilt cleanly from canonical repository
//! storage roots (`rebuild_spec_from_roots`), authenticating every repository's
//! `(tenant_id, repository_id, repository_incarnation_id)` through `OneNode`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use fgit_node::smart_http::server::{HttpRepositoryServices, MAX_HTTP_REPOSITORY_ROUTES};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{RepositoryId, RepositoryIncarnationId, TenantId};

/// Spec format header for hosted placement definitions.
pub const PLACEMENT_SPEC_HEADER: &str = "frankengit-hosted-placement-v1";
/// Maximum spec file size in bytes (4 MiB).
pub const MAX_SPEC_BYTES: usize = 4 * 1024 * 1024;
/// Maximum single line length in bytes.
pub const MAX_SPEC_LINE_BYTES: usize = 16 * 1024;
/// Maximum routes per single `fg serve-http` catalog listener.
pub const MAX_ROUTES_PER_LISTENER: usize = MAX_HTTP_REPOSITORY_ROUTES;
/// Maximum `--max-in-flight` supported by `fg serve-http`.
pub const MAX_LISTENER_IN_FLIGHT: u16 = 16;
/// Default `--max-in-flight` per listener.
pub const DEFAULT_LISTENER_IN_FLIGHT: u16 = 4;
/// Maximum accounts admitted in one placement plan on one host.
pub const MAX_ACCOUNTS_PER_HOST: usize = 4096;
/// Maximum byte length of a single route (`/<account>/<repo>.git`).
pub const MAX_ROUTE_BYTES: usize = 512;
/// Maximum byte length of an account or repository slug component.
pub const MAX_SLUG_BYTES: usize = 128;

/// Isolation tier for one hosted account.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum IsolationClass {
    /// Dedicated `fg serve-http` listener process(es) exclusively for this account.
    Dedicated,
    /// Packed into shared `fg serve-http` listener pool(s) up to the configured route cap.
    SharedPool,
}

impl IsolationClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dedicated => "dedicated",
            Self::SharedPool => "shared",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, PlacementRefusal> {
        match raw {
            "dedicated" => Ok(Self::Dedicated),
            "shared" => Ok(Self::SharedPool),
            _ => Err(PlacementRefusal::InvalidSpec {
                detail: format!("unknown isolation class {raw:?}; expected dedicated or shared"),
            }),
        }
    }
}

/// Optional OS-level resource limits enforced per listener process via Linux `prlimit64`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OsResourceLimits {
    /// Virtual address space ceiling in bytes (`RLIMIT_AS`), if bounded.
    pub memory_bytes: Option<u64>,
    /// Open file descriptor ceiling (`RLIMIT_NOFILE`), if bounded.
    pub max_open_files: Option<u64>,
    /// Process/thread count ceiling (`RLIMIT_NPROC`), if bounded.
    pub max_processes: Option<u64>,
}

impl OsResourceLimits {
    /// Validate non-zero, safe bounds before spawning or applying `prlimit64`.
    pub fn validate(self) -> Result<(), PlacementRefusal> {
        if let Some(mem) = self.memory_bytes
            && mem < 64 * 1024 * 1024
        {
            return Err(PlacementRefusal::InvalidResourceLimit {
                detail: format!(
                    "memory_bytes limit ({mem}) is below minimum 64 MiB safe floor for fg serve-http"
                ),
            });
        }
        if let Some(nofile) = self.max_open_files
            && nofile < 64
        {
            return Err(PlacementRefusal::InvalidResourceLimit {
                detail: format!("max_open_files ({nofile}) is below minimum safe floor 64"),
            });
        }
        if let Some(nproc) = self.max_processes
            && nproc < 8
        {
            return Err(PlacementRefusal::InvalidResourceLimit {
                detail: format!("max_processes ({nproc}) is below minimum safe floor 8"),
            });
        }
        Ok(())
    }

    /// Merge per-account overrides on top of supervisor defaults.
    #[must_use]
    pub const fn overlay_onto(self, defaults: Self) -> Self {
        Self {
            memory_bytes: match self.memory_bytes {
                Some(v) => Some(v),
                None => defaults.memory_bytes,
            },
            max_open_files: match self.max_open_files {
                Some(v) => Some(v),
                None => defaults.max_open_files,
            },
            max_processes: match self.max_processes {
                Some(v) => Some(v),
                None => defaults.max_processes,
            },
        }
    }

    /// Merge effective limits across multiple accounts sharing one pooled listener:
    /// when both accounts specify a bound, take the larger ceiling so neither account
    /// starves the other; when only one specifies a bound, preserve that bound.
    #[must_use]
    pub const fn merge_for_shared_pool(self, other: Self) -> Self {
        const fn merge_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
            match (a, b) {
                (Some(x), Some(y)) => {
                    if x >= y {
                        Some(x)
                    } else {
                        Some(y)
                    }
                }
                (Some(x), None) | (None, Some(x)) => Some(x),
                (None, None) => None,
            }
        }
        Self {
            memory_bytes: merge_opt(self.memory_bytes, other.memory_bytes),
            max_open_files: merge_opt(self.max_open_files, other.max_open_files),
            max_processes: merge_opt(self.max_processes, other.max_processes),
        }
    }
}

/// One repository route belonging to an account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryRouteSpec {
    /// Exact immutable HTTP route (`/<account>/<repo>.git` or `/<account>/<repo>`).
    pub route: String,
    /// Absolute canonical FrankenGit repository storage root.
    pub storage_root: PathBuf,
    /// Canonical tenant identity.
    pub tenant_id: TenantId,
    /// Canonical repository identity.
    pub repository_id: RepositoryId,
    /// Expected canonical incarnation identity.
    pub incarnation_id: RepositoryIncarnationId,
    /// Absolute private `0600` credentials file path (reloaded per request by `fg serve-http`).
    pub credentials_file: PathBuf,
    /// Service ceiling bitset (`read-only` or ordered subset of `receive,issues,outcomes,pulls,source`).
    pub services: HttpRepositoryServices,
    /// Optional absolute private LFS custody root required on receive.
    pub required_lfs_root: Option<PathBuf>,
}

/// One account entry in the hosted placement spec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSpec {
    /// Immutable account slug (first route component).
    pub account_id: String,
    /// Dedicated listener vs shared pool packing.
    pub isolation: IsolationClass,
    /// Per-listener `--max-in-flight` ceiling (`1..=16`).
    pub max_in_flight: u16,
    /// Optional explicit numeric loopback bind port (`0` = OS-assigned ephemeral loopback port).
    pub preferred_port: u16,
    /// Optional per-account OS resource limits.
    pub limits: OsResourceLimits,
    /// Repositories owned by this account.
    pub repositories: Vec<RepositoryRouteSpec>,
}

/// Complete operator placement specification for one host.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SupervisorSpec {
    /// Maximum routes packed into each shared pool listener (`1..=64`).
    pub max_routes_per_shared_listener: usize,
    /// Accounts sorted by `account_id`.
    pub accounts: BTreeMap<String, AccountSpec>,
}

/// Planned assignment of one `fg serve-http` listener process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerPlan {
    /// Stable listener identifier (`acct-<account>` / `acct-<account>-s<n>` / `pool-<n>`).
    pub listener_id: String,
    /// Isolation tier of this listener.
    pub isolation: IsolationClass,
    /// Accounts served by this listener (sorted).
    pub accounts: Vec<String>,
    /// Requested loopback port (`0` selects an ephemeral port on bind).
    pub requested_port: u16,
    /// `--max-in-flight` passed to `fg serve-http` (`1..=16`).
    pub max_in_flight: u16,
    /// Effective OS resource limits for this listener child.
    pub limits: OsResourceLimits,
    /// Exact routes served by this listener (1..=64, sorted by route).
    pub routes: Vec<RepositoryRouteSpec>,
    /// Union of service flags required on the listener CLI (`--allow-*`).
    pub listener_services: HttpRepositoryServices,
}

/// Deterministic host placement plan (non-authoritative operator routing hint).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementPlan {
    /// Planned listeners sorted by `listener_id`.
    pub listeners: BTreeMap<String, ListenerPlan>,
    /// Exact mapping from `account_id` to listener IDs serving that account.
    pub account_listeners: BTreeMap<String, Vec<String>>,
    /// Exact mapping from immutable route to `listener_id`.
    pub route_listener: BTreeMap<String, String>,
}

/// Typed placement / supervisor configuration refusals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlacementRefusal {
    InvalidSpec {
        detail: String,
    },
    InvalidSlug {
        value: String,
    },
    InvalidRoute {
        route: String,
        detail: String,
    },
    DuplicateRoute {
        route: String,
    },
    DuplicateRepositoryIdentity {
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
    },
    StorageRootOverlap {
        first: PathBuf,
        second: PathBuf,
    },
    CapacityExceeded {
        detail: String,
    },
    InvalidResourceLimit {
        detail: String,
    },
    RouteRenameUnsupported {
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
        previous_route: String,
        proposed_route: String,
    },
    CanonicalDiscoveryFailed {
        path: PathBuf,
        detail: String,
    },
}

impl PlacementRefusal {
    /// Closed machine-readable refusal cause string for structured NDJSON logs.
    #[must_use]
    pub const fn cause(&self) -> &'static str {
        match self {
            Self::InvalidSpec { .. } => "invalid_spec",
            Self::InvalidSlug { .. } => "invalid_slug",
            Self::InvalidRoute { .. } => "invalid_route",
            Self::DuplicateRoute { .. } => "duplicate_route",
            Self::DuplicateRepositoryIdentity { .. } => "duplicate_repository_identity",
            Self::StorageRootOverlap { .. } => "storage_root_overlap",
            Self::CapacityExceeded { .. } => "capacity_exceeded",
            Self::InvalidResourceLimit { .. } => "invalid_resource_limit",
            Self::RouteRenameUnsupported { .. } => "route_rename_unsupported",
            Self::CanonicalDiscoveryFailed { .. } => "canonical_discovery_failed",
        }
    }
}

impl fmt::Display for PlacementRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpec { detail } => write!(f, "invalid placement spec: {detail}"),
            Self::InvalidSlug { value } => write!(f, "invalid immutable slug {value:?}"),
            Self::InvalidRoute { route, detail } => write!(f, "invalid route {route:?}: {detail}"),
            Self::DuplicateRoute { route } => write!(f, "duplicate immutable route {route:?}"),
            Self::DuplicateRepositoryIdentity {
                tenant,
                repository,
                incarnation,
            } => write!(
                f,
                "duplicate repository identity ({tenant}, {repository}, {incarnation})"
            ),
            Self::StorageRootOverlap { first, second } => write!(
                f,
                "overlapping storage roots {} and {}",
                first.display(),
                second.display()
            ),
            Self::CapacityExceeded { detail } => write!(f, "placement capacity exceeded: {detail}"),
            Self::InvalidResourceLimit { detail } => {
                write!(f, "invalid OS resource limit: {detail}")
            }
            Self::RouteRenameUnsupported {
                previous_route,
                proposed_route,
                ..
            } => write!(
                f,
                "repository names are immutable (frankengit-b5ph Option C): cannot rename {previous_route:?} to {proposed_route:?}"
            ),
            Self::CanonicalDiscoveryFailed { path, detail } => write!(
                f,
                "canonical repository authentication failed at {}: {detail}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for PlacementRefusal {}

/// Validate one slug component (`[A-Za-z0-9._-]`, non-empty, <=128 B, not `.` / `..`, not starting with `-`).
#[must_use]
pub fn is_valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SLUG_BYTES
        && slug != "."
        && slug != ".."
        && bytes[0] != b'-'
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate an exact immutable route `/<account>/<repo>[.git]` matching `MULTI_REPOSITORY_HTTP.md`.
pub fn validate_route_for_account(account_id: &str, route: &str) -> Result<(), PlacementRefusal> {
    if !is_valid_slug(account_id) {
        return Err(PlacementRefusal::InvalidSlug {
            value: account_id.to_owned(),
        });
    }
    if route.len() > MAX_ROUTE_BYTES || !route.starts_with('/') {
        return Err(PlacementRefusal::InvalidRoute {
            route: route.to_owned(),
            detail: "route must begin with '/' and be at most 512 bytes".to_owned(),
        });
    }
    let parts: Vec<&str> = route[1..].split('/').collect();
    if parts.len() != 2 || !is_valid_slug(parts[0]) || !is_valid_slug(parts[1]) {
        return Err(PlacementRefusal::InvalidRoute {
            route: route.to_owned(),
            detail: "route must have exactly two valid slug components /<account>/<repo>"
                .to_owned(),
        });
    }
    if parts[0] != account_id {
        return Err(PlacementRefusal::InvalidRoute {
            route: route.to_owned(),
            detail: format!(
                "route owner component {:?} does not match account {:?}",
                parts[0], account_id
            ),
        });
    }
    Ok(())
}

/// Format `HttpRepositoryServices` into the exact canonical `frankengit-http-repositories-v1` token.
#[must_use]
pub fn format_services(services: HttpRepositoryServices) -> String {
    let mut parts = Vec::new();
    if services.receive {
        parts.push("receive");
    }
    if services.issues {
        parts.push("issues");
    }
    if services.outcomes {
        parts.push("outcomes");
    }
    if services.pulls {
        parts.push("pulls");
    }
    if services.source {
        parts.push("source");
    }
    if parts.is_empty() {
        "read-only".to_owned()
    } else {
        parts.join(",")
    }
}

/// Parse the exact canonical `frankengit-http-repositories-v1` services token.
pub fn parse_services(raw: &str) -> Result<HttpRepositoryServices, PlacementRefusal> {
    let mut result = HttpRepositoryServices::default();
    if raw == "read-only" {
        return Ok(result);
    }
    let mut prev = 0_u8;
    for part in raw.split(',') {
        let (ord, flag) = match part {
            "receive" => (1, &mut result.receive),
            "issues" => (2, &mut result.issues),
            "outcomes" => (3, &mut result.outcomes),
            "pulls" => (4, &mut result.pulls),
            "source" => (5, &mut result.source),
            _ => {
                return Err(PlacementRefusal::InvalidSpec {
                    detail: format!("unknown service {part:?}"),
                });
            }
        };
        if ord <= prev {
            return Err(PlacementRefusal::InvalidSpec {
                detail: format!(
                    "services {raw:?} must be unique and in canonical order receive,issues,outcomes,pulls,source"
                ),
            });
        }
        *flag = true;
        prev = ord;
    }
    Ok(result)
}

const fn union_services(
    a: HttpRepositoryServices,
    b: HttpRepositoryServices,
) -> HttpRepositoryServices {
    HttpRepositoryServices {
        receive: a.receive || b.receive,
        issues: a.issues || b.issues,
        outcomes: a.outcomes || b.outcomes,
        pulls: a.pulls || b.pulls,
        source: a.source || b.source,
    }
}

fn validate_absolute_path(raw: &str, label: &str) -> Result<PathBuf, PlacementRefusal> {
    if raw.is_empty()
        || raw.len() > 4096
        || !Path::new(raw).is_absolute()
        || raw.bytes().any(|b| b == 0 || b.is_ascii_whitespace())
    {
        return Err(PlacementRefusal::InvalidSpec {
            detail: format!(
                "{label} must be an absolute path <= 4096 bytes with no NUL or whitespace"
            ),
        });
    }
    Ok(PathBuf::from(raw))
}

fn validate_path_buf(path: &Path, label: &str) -> Result<(), PlacementRefusal> {
    let text = path.to_str().ok_or_else(|| PlacementRefusal::InvalidSpec {
        detail: format!("{label} must be valid UTF-8"),
    })?;
    let _ = validate_absolute_path(text, label)?;
    Ok(())
}

fn parse_optional_u64(raw: &str, field: &str) -> Result<Option<u64>, PlacementRefusal> {
    if raw == "-" {
        return Ok(None);
    }
    raw.parse::<u64>()
        .map(Some)
        .map_err(|_| PlacementRefusal::InvalidSpec {
            detail: format!("invalid integer for {field}: {raw:?}"),
        })
}

impl SupervisorSpec {
    /// Parse a `frankengit-hosted-placement-v1` text specification.
    ///
    /// Format:
    /// ```text
    /// frankengit-hosted-placement-v1
    /// [shared_max_routes <1..64>]
    /// account <account_id> <dedicated|shared> <max_in_flight:1..16> <port:0..65535> <mem_bytes|-> <nofile|-> <nproc|->
    /// repo <account_id> </account/repo.git> <abs_storage_root> <tenant_hex> <repo_hex> <incarnation_hex> <abs_credentials_file> <services> <abs_lfs_root|->
    /// ```
    pub fn parse_text(input: &str) -> Result<Self, PlacementRefusal> {
        if input.len() > MAX_SPEC_BYTES {
            return Err(PlacementRefusal::InvalidSpec {
                detail: format!("placement spec exceeds {MAX_SPEC_BYTES} bytes"),
            });
        }
        let mut saw_header = false;
        let mut max_shared = MAX_ROUTES_PER_LISTENER;
        let mut accounts = BTreeMap::<String, AccountSpec>::new();

        for (line_idx, raw_line) in input.lines().enumerate() {
            let line_no = line_idx + 1;
            if raw_line.len() > MAX_SPEC_LINE_BYTES {
                return Err(PlacementRefusal::InvalidSpec {
                    detail: format!("line {line_no} exceeds {MAX_SPEC_LINE_BYTES} bytes"),
                });
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !saw_header {
                if line != PLACEMENT_SPEC_HEADER {
                    return Err(PlacementRefusal::InvalidSpec {
                        detail: format!(
                            "line {line_no}: expected header {PLACEMENT_SPEC_HEADER:?}, got {line:?}"
                        ),
                    });
                }
                saw_header = true;
                continue;
            }
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            match fields.as_slice() {
                ["shared_max_routes", raw_cap] => {
                    let cap =
                        raw_cap
                            .parse::<usize>()
                            .map_err(|_| PlacementRefusal::InvalidSpec {
                                detail: format!(
                                    "line {line_no}: invalid shared_max_routes {raw_cap:?}"
                                ),
                            })?;
                    if cap == 0 || cap > MAX_ROUTES_PER_LISTENER {
                        return Err(PlacementRefusal::InvalidSpec {
                            detail: format!(
                                "line {line_no}: shared_max_routes must be in 1..={MAX_ROUTES_PER_LISTENER}"
                            ),
                        });
                    }
                    max_shared = cap;
                }
                [
                    "account",
                    account_id,
                    isolation_raw,
                    in_flight_raw,
                    port_raw,
                    mem_raw,
                    nofile_raw,
                    nproc_raw,
                ] => {
                    if !is_valid_slug(account_id) {
                        return Err(PlacementRefusal::InvalidSlug {
                            value: (*account_id).to_owned(),
                        });
                    }
                    if accounts.len() >= MAX_ACCOUNTS_PER_HOST {
                        return Err(PlacementRefusal::CapacityExceeded {
                            detail: format!("exceeds {MAX_ACCOUNTS_PER_HOST} accounts per host"),
                        });
                    }
                    let isolation = IsolationClass::parse(isolation_raw)?;
                    let max_in_flight = in_flight_raw.parse::<u16>().map_err(|_| {
                        PlacementRefusal::InvalidSpec {
                            detail: format!(
                                "line {line_no}: invalid max_in_flight {in_flight_raw:?}"
                            ),
                        }
                    })?;
                    if max_in_flight == 0 || max_in_flight > MAX_LISTENER_IN_FLIGHT {
                        return Err(PlacementRefusal::InvalidSpec {
                            detail: format!(
                                "line {line_no}: max_in_flight must be in 1..={MAX_LISTENER_IN_FLIGHT}"
                            ),
                        });
                    }
                    let preferred_port =
                        port_raw
                            .parse::<u16>()
                            .map_err(|_| PlacementRefusal::InvalidSpec {
                                detail: format!("line {line_no}: invalid port {port_raw:?}"),
                            })?;
                    let limits = OsResourceLimits {
                        memory_bytes: parse_optional_u64(mem_raw, "memory_bytes")?,
                        max_open_files: parse_optional_u64(nofile_raw, "max_open_files")?,
                        max_processes: parse_optional_u64(nproc_raw, "max_processes")?,
                    };
                    limits.validate()?;
                    let spec = AccountSpec {
                        account_id: (*account_id).to_owned(),
                        isolation,
                        max_in_flight,
                        preferred_port,
                        limits,
                        repositories: Vec::new(),
                    };
                    if accounts.insert(spec.account_id.clone(), spec).is_some() {
                        return Err(PlacementRefusal::InvalidSpec {
                            detail: format!("line {line_no}: duplicate account {account_id:?}"),
                        });
                    }
                }
                [
                    "repo",
                    account_id,
                    route,
                    storage_root_raw,
                    tenant_hex,
                    repo_hex,
                    incarnation_hex,
                    creds_raw,
                    services_raw,
                    lfs_raw,
                ] => {
                    validate_route_for_account(account_id, route)?;
                    let Some(account) = accounts.get_mut(*account_id) else {
                        return Err(PlacementRefusal::InvalidSpec {
                            detail: format!(
                                "line {line_no}: repo references undeclared account {account_id:?}"
                            ),
                        });
                    };
                    let storage_root = validate_absolute_path(storage_root_raw, "storage_root")?;
                    let credentials_file = validate_absolute_path(creds_raw, "credentials_file")?;
                    let tenant_id = TenantId::from_hex(tenant_hex).map_err(|_| {
                        PlacementRefusal::InvalidSpec {
                            detail: format!("line {line_no}: invalid tenant_id {tenant_hex:?}"),
                        }
                    })?;
                    let repository_id = RepositoryId::from_hex(repo_hex).map_err(|_| {
                        PlacementRefusal::InvalidSpec {
                            detail: format!("line {line_no}: invalid repository_id {repo_hex:?}"),
                        }
                    })?;
                    let incarnation_id = RepositoryIncarnationId::from_hex(incarnation_hex)
                        .map_err(|_| PlacementRefusal::InvalidSpec {
                            detail: format!(
                                "line {line_no}: invalid incarnation_id {incarnation_hex:?}"
                            ),
                        })?;
                    let services = parse_services(services_raw)?;
                    let required_lfs_root = if *lfs_raw == "-" {
                        None
                    } else {
                        Some(validate_absolute_path(lfs_raw, "required_lfs_root")?)
                    };
                    account.repositories.push(RepositoryRouteSpec {
                        route: (*route).to_owned(),
                        storage_root,
                        tenant_id,
                        repository_id,
                        incarnation_id,
                        credentials_file,
                        services,
                        required_lfs_root,
                    });
                }
                _ => {
                    return Err(PlacementRefusal::InvalidSpec {
                        detail: format!("line {line_no}: unrecognized placement directive"),
                    });
                }
            }
        }
        if !saw_header {
            return Err(PlacementRefusal::InvalidSpec {
                detail: "empty placement spec; missing header".to_owned(),
            });
        }
        let spec = Self {
            max_routes_per_shared_listener: max_shared,
            accounts,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Render the placement spec canonically into `frankengit-hosted-placement-v1` text.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(PLACEMENT_SPEC_HEADER);
        out.push('\n');
        let cap = if self.max_routes_per_shared_listener == 0 {
            MAX_ROUTES_PER_LISTENER
        } else {
            self.max_routes_per_shared_listener
        };
        out.push_str(&format!("shared_max_routes {cap}\n"));
        for account in self.accounts.values() {
            let mem = account
                .limits
                .memory_bytes
                .map_or_else(|| "-".to_owned(), |v| v.to_string());
            let nofile = account
                .limits
                .max_open_files
                .map_or_else(|| "-".to_owned(), |v| v.to_string());
            let nproc = account
                .limits
                .max_processes
                .map_or_else(|| "-".to_owned(), |v| v.to_string());
            out.push_str(&format!(
                "account {} {} {} {} {} {} {}\n",
                account.account_id,
                account.isolation.as_str(),
                account.max_in_flight,
                account.preferred_port,
                mem,
                nofile,
                nproc,
            ));
            let mut repos = account.repositories.clone();
            repos.sort_by(|a, b| a.route.cmp(&b.route));
            for repo in repos {
                let lfs = repo
                    .required_lfs_root
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), |p| p.display().to_string());
                out.push_str(&format!(
                    "repo {} {} {} {} {} {} {} {} {}\n",
                    account.account_id,
                    repo.route,
                    repo.storage_root.display(),
                    repo.tenant_id,
                    repo.repository_id,
                    repo.incarnation_id,
                    repo.credentials_file.display(),
                    format_services(repo.services),
                    lfs,
                ));
            }
        }
        out
    }

    /// Validate all global placement invariants (unique routes, unique canonical triples,
    /// disjoint non-overlapping storage roots, valid limits).
    pub fn validate(&self) -> Result<(), PlacementRefusal> {
        let max_shared = if self.max_routes_per_shared_listener == 0 {
            MAX_ROUTES_PER_LISTENER
        } else {
            self.max_routes_per_shared_listener
        };
        if max_shared > MAX_ROUTES_PER_LISTENER {
            return Err(PlacementRefusal::CapacityExceeded {
                detail: format!("shared_max_routes ({max_shared}) > {MAX_ROUTES_PER_LISTENER}"),
            });
        }
        if self.accounts.len() > MAX_ACCOUNTS_PER_HOST {
            return Err(PlacementRefusal::CapacityExceeded {
                detail: format!(
                    "accounts ({}) > {MAX_ACCOUNTS_PER_HOST}",
                    self.accounts.len()
                ),
            });
        }
        let mut seen_routes = BTreeSet::new();
        let mut seen_identities = BTreeSet::new();
        let mut roots = Vec::<PathBuf>::new();
        let mut seen_ports = BTreeSet::new();

        for (key, account) in &self.accounts {
            if key != &account.account_id || !is_valid_slug(&account.account_id) {
                return Err(PlacementRefusal::InvalidSlug {
                    value: account.account_id.clone(),
                });
            }
            if account.max_in_flight == 0 || account.max_in_flight > MAX_LISTENER_IN_FLIGHT {
                return Err(PlacementRefusal::InvalidSpec {
                    detail: format!(
                        "account {} max_in_flight {} outside 1..={MAX_LISTENER_IN_FLIGHT}",
                        account.account_id, account.max_in_flight
                    ),
                });
            }
            account.limits.validate()?;
            if account.preferred_port != 0 && !seen_ports.insert(account.preferred_port) {
                return Err(PlacementRefusal::InvalidSpec {
                    detail: format!("duplicate preferred port {}", account.preferred_port),
                });
            }
            for repo in &account.repositories {
                validate_route_for_account(&account.account_id, &repo.route)?;
                validate_path_buf(&repo.storage_root, "storage_root")?;
                validate_path_buf(&repo.credentials_file, "credentials_file")?;
                if let Some(lfs_root) = &repo.required_lfs_root {
                    validate_path_buf(lfs_root, "required_lfs_root")?;
                }
                if !seen_routes.insert(repo.route.clone()) {
                    return Err(PlacementRefusal::DuplicateRoute {
                        route: repo.route.clone(),
                    });
                }
                let triple = (repo.tenant_id, repo.repository_id, repo.incarnation_id);
                if !seen_identities.insert(triple) {
                    return Err(PlacementRefusal::DuplicateRepositoryIdentity {
                        tenant: repo.tenant_id,
                        repository: repo.repository_id,
                        incarnation: repo.incarnation_id,
                    });
                }
                let normalized = normalized_root(&repo.storage_root);
                for existing in &roots {
                    if normalized == *existing
                        || normalized.starts_with(existing)
                        || existing.starts_with(&normalized)
                    {
                        return Err(PlacementRefusal::StorageRootOverlap {
                            first: existing.clone(),
                            second: normalized,
                        });
                    }
                }
                roots.push(normalized);
            }
        }
        Ok(())
    }

    /// Enforce immutable account/repository names across spec transitions (`frankengit-b5ph` Option C).
    ///
    /// Adding or removing a repository is permitted; renaming an existing
    /// `(tenant_id, repository_id, incarnation_id)` to a different route is refused.
    pub fn validate_transition(&self, next: &Self) -> Result<(), PlacementRefusal> {
        next.validate()?;
        let mut previous_by_identity = BTreeMap::new();
        for account in self.accounts.values() {
            for repo in &account.repositories {
                previous_by_identity.insert(
                    (repo.tenant_id, repo.repository_id, repo.incarnation_id),
                    repo.route.as_str(),
                );
            }
        }
        for account in next.accounts.values() {
            for repo in &account.repositories {
                let triple = (repo.tenant_id, repo.repository_id, repo.incarnation_id);
                if let Some(&prev_route) = previous_by_identity.get(&triple)
                    && prev_route != repo.route
                {
                    return Err(PlacementRefusal::RouteRenameUnsupported {
                        tenant: repo.tenant_id,
                        repository: repo.repository_id,
                        incarnation: repo.incarnation_id,
                        previous_route: prev_route.to_owned(),
                        proposed_route: repo.route.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Build a deterministic account-to-listener placement plan.
    ///
    /// - `Dedicated` accounts always own isolated listener(s) `acct-<account>` (sharded at 64 routes).
    /// - `SharedPool` accounts are deterministically assigned into `pool-<index>` listeners
    ///   without splitting an account across pools unless that single account exceeds `max_shared`,
    ///   strictly respecting `MAX_HTTP_REPOSITORY_ROUTES = 64`.
    pub fn plan(
        &self,
        default_limits: OsResourceLimits,
    ) -> Result<PlacementPlan, PlacementRefusal> {
        self.validate()?;
        default_limits.validate()?;
        let max_shared = if self.max_routes_per_shared_listener == 0 {
            MAX_ROUTES_PER_LISTENER
        } else {
            self.max_routes_per_shared_listener
        };

        let mut listeners = BTreeMap::<String, ListenerPlan>::new();
        let mut account_listeners = BTreeMap::<String, Vec<String>>::new();
        let mut route_listener = BTreeMap::<String, String>::new();

        // 1. Dedicated accounts get isolated listeners.
        for account in self.accounts.values() {
            if account.isolation != IsolationClass::Dedicated || account.repositories.is_empty() {
                continue;
            }
            let mut repos = account.repositories.clone();
            repos.sort_by(|a, b| a.route.cmp(&b.route));
            let effective_limits = account.limits.overlay_onto(default_limits);
            for (shard_idx, chunk) in repos.chunks(MAX_ROUTES_PER_LISTENER).enumerate() {
                // Disjoint prefix `shard-<n>-<account>` guarantees sharded dedicated
                // listeners can never collide with an account literally named `<foo>-s1`.
                let listener_id = if shard_idx == 0 {
                    format!("acct-{}", account.account_id)
                } else {
                    format!("shard-{shard_idx}-{}", account.account_id)
                };
                let requested_port = if shard_idx == 0 {
                    account.preferred_port
                } else {
                    0
                };
                let mut listener_services = HttpRepositoryServices::default();
                for r in chunk {
                    listener_services = union_services(listener_services, r.services);
                    route_listener.insert(r.route.clone(), listener_id.clone());
                }
                account_listeners
                    .entry(account.account_id.clone())
                    .or_default()
                    .push(listener_id.clone());
                let prev = listeners.insert(
                    listener_id.clone(),
                    ListenerPlan {
                        listener_id: listener_id.clone(),
                        isolation: IsolationClass::Dedicated,
                        accounts: vec![account.account_id.clone()],
                        requested_port,
                        max_in_flight: account.max_in_flight,
                        limits: effective_limits,
                        routes: chunk.to_vec(),
                        listener_services,
                    },
                );
                if prev.is_some() {
                    return Err(PlacementRefusal::InvalidSpec {
                        detail: format!("duplicate listener identifier {listener_id:?}"),
                    });
                }
            }
        }

        // 2. Shared-pool accounts are deterministically bin-packed into `pool-<n>` listeners.
        struct PoolAcc {
            accounts: BTreeSet<String>,
            routes: Vec<RepositoryRouteSpec>,
            max_in_flight: u16,
            limits: Option<OsResourceLimits>,
            services: HttpRepositoryServices,
            requested_port: u16,
        }
        let mut pools: Vec<PoolAcc> = Vec::new();

        for account in self.accounts.values() {
            if account.isolation != IsolationClass::SharedPool || account.repositories.is_empty() {
                continue;
            }
            let mut repos = account.repositories.clone();
            repos.sort_by(|a, b| a.route.cmp(&b.route));
            let effective_limits = account.limits.overlay_onto(default_limits);

            for chunk in repos.chunks(max_shared) {
                let fit_index = pools
                    .iter()
                    .position(|pool| pool.routes.len() + chunk.len() <= max_shared);
                let pool = if let Some(idx) = fit_index {
                    &mut pools[idx]
                } else {
                    pools.push(PoolAcc {
                        accounts: BTreeSet::new(),
                        routes: Vec::new(),
                        max_in_flight: 0,
                        limits: None,
                        services: HttpRepositoryServices::default(),
                        requested_port: 0,
                    });
                    pools.last_mut().expect("just pushed")
                };
                pool.accounts.insert(account.account_id.clone());
                pool.max_in_flight = pool.max_in_flight.max(account.max_in_flight);
                pool.limits = Some(match pool.limits {
                    None => effective_limits,
                    Some(existing) => existing.merge_for_shared_pool(effective_limits),
                });
                if pool.requested_port == 0 && account.preferred_port != 0 {
                    pool.requested_port = account.preferred_port;
                }
                for r in chunk {
                    pool.services = union_services(pool.services, r.services);
                    pool.routes.push(r.clone());
                }
            }
        }

        for (pool_idx, mut pool) in pools.into_iter().enumerate() {
            let listener_id = format!("pool-{pool_idx}");
            pool.routes.sort_by(|a, b| a.route.cmp(&b.route));
            for r in &pool.routes {
                route_listener.insert(r.route.clone(), listener_id.clone());
            }
            for acct in &pool.accounts {
                account_listeners
                    .entry(acct.clone())
                    .or_default()
                    .push(listener_id.clone());
            }
            let prev = listeners.insert(
                listener_id.clone(),
                ListenerPlan {
                    listener_id: listener_id.clone(),
                    isolation: IsolationClass::SharedPool,
                    accounts: pool.accounts.into_iter().collect(),
                    requested_port: pool.requested_port,
                    max_in_flight: pool.max_in_flight.max(1),
                    limits: pool.limits.unwrap_or(default_limits),
                    routes: pool.routes,
                    listener_services: pool.services,
                },
            );
            if prev.is_some() {
                return Err(PlacementRefusal::InvalidSpec {
                    detail: format!("duplicate listener identifier {listener_id:?}"),
                });
            }
        }

        Ok(PlacementPlan {
            listeners,
            account_listeners,
            route_listener,
        })
    }
}

fn normalized_root(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Whole-host recovery helper: rebuild a placement specification purely from
/// canonical FrankenGit repositories on disk without trusting any stale placement file.
///
/// Expected directory layout under `accounts_root` (no symlinks permitted):
///   `<accounts_root>/<account_id>/<repo_slug>/` containing:
///   - `storage/` (the canonical FrankenGit storage root authenticated via `OneNode::open_existing`)
///   - `credentials` (mode `0600` regular file `<= 64 KiB` whose header identifies `tenant_id` and `repository_id`)
///
/// The incarnation is ALWAYS read from canonical authority (`OneNode::open_existing`),
/// never trusted from the credentials file header.
pub fn rebuild_spec_from_roots(
    accounts_root: &Path,
    default_isolation: IsolationClass,
    default_services: HttpRepositoryServices,
    max_in_flight: u16,
) -> Result<SupervisorSpec, PlacementRefusal> {
    let root_meta = fs::symlink_metadata(accounts_root).map_err(|e| {
        PlacementRefusal::CanonicalDiscoveryFailed {
            path: accounts_root.to_path_buf(),
            detail: format!("cannot inspect accounts root: {e}"),
        }
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(PlacementRefusal::CanonicalDiscoveryFailed {
            path: accounts_root.to_path_buf(),
            detail: "accounts root must be a real non-symlink directory".to_owned(),
        });
    }
    let canonical_base = fs::canonicalize(accounts_root).map_err(|e| {
        PlacementRefusal::CanonicalDiscoveryFailed {
            path: accounts_root.to_path_buf(),
            detail: format!("cannot open accounts root: {e}"),
        }
    })?;
    let mut account_entries = Vec::new();
    for entry in
        fs::read_dir(&canonical_base).map_err(|e| PlacementRefusal::CanonicalDiscoveryFailed {
            path: canonical_base.clone(),
            detail: format!("cannot read accounts root: {e}"),
        })?
    {
        let entry = entry.map_err(|e| PlacementRefusal::CanonicalDiscoveryFailed {
            path: canonical_base.clone(),
            detail: format!("cannot inspect accounts root entry: {e}"),
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            PlacementRefusal::CanonicalDiscoveryFailed {
                path: path.clone(),
                detail: format!("cannot inspect account path: {e}"),
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(PlacementRefusal::CanonicalDiscoveryFailed {
                path,
                detail: "symbolic links are refused inside accounts root".to_owned(),
            });
        }
        if meta.is_dir() {
            account_entries.push(path);
        }
    }
    account_entries.sort();

    let mut accounts = BTreeMap::new();
    for acct_dir in account_entries {
        let Some(acct_name) = acct_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_valid_slug(acct_name) {
            continue;
        }
        let mut repo_entries = Vec::new();
        for entry in
            fs::read_dir(&acct_dir).map_err(|e| PlacementRefusal::CanonicalDiscoveryFailed {
                path: acct_dir.clone(),
                detail: format!("cannot read account dir: {e}"),
            })?
        {
            let entry = entry.map_err(|e| PlacementRefusal::CanonicalDiscoveryFailed {
                path: acct_dir.clone(),
                detail: format!("cannot inspect account dir entry: {e}"),
            })?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| {
                PlacementRefusal::CanonicalDiscoveryFailed {
                    path: path.clone(),
                    detail: format!("cannot inspect repo path: {e}"),
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(PlacementRefusal::CanonicalDiscoveryFailed {
                    path,
                    detail: "symbolic links are refused inside account directory".to_owned(),
                });
            }
            if meta.is_dir() {
                repo_entries.push(path);
            }
        }
        repo_entries.sort();

        let mut repos = Vec::new();
        for repo_dir in repo_entries {
            let Some(repo_slug) = repo_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_valid_slug(repo_slug) {
                continue;
            }
            let storage_root = repo_dir.join("storage");
            let credentials_file = repo_dir.join("credentials");
            let Ok(storage_meta) = fs::symlink_metadata(&storage_root) else {
                continue;
            };
            let Ok(creds_meta) = fs::symlink_metadata(&credentials_file) else {
                continue;
            };
            if storage_meta.file_type().is_symlink() {
                return Err(PlacementRefusal::CanonicalDiscoveryFailed {
                    path: storage_root,
                    detail: "storage root must not be a symbolic link".to_owned(),
                });
            }
            if creds_meta.file_type().is_symlink() {
                return Err(PlacementRefusal::CanonicalDiscoveryFailed {
                    path: credentials_file,
                    detail: "credentials file must not be a symbolic link".to_owned(),
                });
            }
            if !storage_meta.is_dir() || !creds_meta.is_file() {
                continue;
            }
            let (tenant_id, repository_id) =
                read_repo_ids_from_credentials_header(&credentials_file)?;
            let node = OneNode::open_existing(NodeConfig::new(
                storage_root.clone(),
                tenant_id,
                repository_id,
            ))
            .map_err(|e| PlacementRefusal::CanonicalDiscoveryFailed {
                path: storage_root.clone(),
                detail: format!("OneNode::open_existing failed: {e}"),
            })?;
            let incarnation_id = node.repository_incarnation_id();
            let _ = node.shutdown();

            let route = if repo_slug.ends_with(".git") {
                format!("/{acct_name}/{repo_slug}")
            } else {
                format!("/{acct_name}/{repo_slug}.git")
            };
            validate_route_for_account(acct_name, &route)?;
            repos.push(RepositoryRouteSpec {
                route,
                storage_root,
                tenant_id,
                repository_id,
                incarnation_id,
                credentials_file,
                services: default_services,
                required_lfs_root: None,
            });
        }
        if !repos.is_empty() {
            accounts.insert(
                acct_name.to_owned(),
                AccountSpec {
                    account_id: acct_name.to_owned(),
                    isolation: default_isolation,
                    max_in_flight,
                    preferred_port: 0,
                    limits: OsResourceLimits::default(),
                    repositories: repos,
                },
            );
        }
    }

    let spec = SupervisorSpec {
        max_routes_per_shared_listener: MAX_ROUTES_PER_LISTENER,
        accounts,
    };
    spec.validate()?;
    Ok(spec)
}

const MAX_DISCOVERY_CREDENTIALS_BYTES: usize = 64 * 1024;

fn read_repo_ids_from_credentials_header(
    creds_path: &Path,
) -> Result<(TenantId, RepositoryId), PlacementRefusal> {
    use std::io::Read as _;

    let meta = fs::symlink_metadata(creds_path).map_err(|e| {
        PlacementRefusal::CanonicalDiscoveryFailed {
            path: creds_path.to_path_buf(),
            detail: format!("cannot inspect credentials file: {e}"),
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PlacementRefusal::CanonicalDiscoveryFailed {
            path: creds_path.to_path_buf(),
            detail: "credentials file must be a regular non-symlink file".to_owned(),
        });
    }
    if meta.len() > MAX_DISCOVERY_CREDENTIALS_BYTES as u64 {
        return Err(PlacementRefusal::CanonicalDiscoveryFailed {
            path: creds_path.to_path_buf(),
            detail: format!(
                "credentials file exceeds {MAX_DISCOVERY_CREDENTIALS_BYTES} byte limit"
            ),
        });
    }
    let file =
        fs::File::open(creds_path).map_err(|e| PlacementRefusal::CanonicalDiscoveryFailed {
            path: creds_path.to_path_buf(),
            detail: format!("cannot open credentials file: {e}"),
        })?;
    let mut buf = Vec::new();
    file.take((MAX_DISCOVERY_CREDENTIALS_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| PlacementRefusal::CanonicalDiscoveryFailed {
            path: creds_path.to_path_buf(),
            detail: format!("cannot read credentials header: {e}"),
        })?;
    if buf.len() > MAX_DISCOVERY_CREDENTIALS_BYTES {
        return Err(PlacementRefusal::CanonicalDiscoveryFailed {
            path: creds_path.to_path_buf(),
            detail: format!(
                "credentials file exceeds {MAX_DISCOVERY_CREDENTIALS_BYTES} byte limit"
            ),
        });
    }
    let raw =
        std::str::from_utf8(&buf).map_err(|_| PlacementRefusal::CanonicalDiscoveryFailed {
            path: creds_path.to_path_buf(),
            detail: "credentials file is not valid UTF-8".to_owned(),
        })?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        if fields.len() >= 4
            && matches!(
                fields[0],
                "frankengit-http-credentials-v1"
                    | "frankengit-http-credentials-v2"
                    | "frankengit-http-credentials-v3"
                    | "frankengit-http-credentials-v4"
            )
        {
            let tenant = TenantId::from_hex(fields[1]).map_err(|_| {
                PlacementRefusal::CanonicalDiscoveryFailed {
                    path: creds_path.to_path_buf(),
                    detail: "invalid tenant ID in credentials header".to_owned(),
                }
            })?;
            let repo = RepositoryId::from_hex(fields[2]).map_err(|_| {
                PlacementRefusal::CanonicalDiscoveryFailed {
                    path: creds_path.to_path_buf(),
                    detail: "invalid repository ID in credentials header".to_owned(),
                }
            })?;
            return Ok((tenant, repo));
        }
        break;
    }
    Err(PlacementRefusal::CanonicalDiscoveryFailed {
        path: creds_path.to_path_buf(),
        detail: "missing frankengit-http-credentials-v* header".to_owned(),
    })
}
