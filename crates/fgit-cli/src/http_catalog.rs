//! Shared authoritative parser and validator for `frankengit-http-repositories-v1`
//! catalog files.
//!
//! Both `fg serve-http --repositories-file` and `fg doctor --installation`
//! validate catalog tables through this single parser so installation checks
//! never drift from runtime route parsing.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use fgit_node::smart_http::server::{
    HttpRepositoryRoute, HttpRepositoryServices, MAX_HTTP_REPOSITORY_ROUTES,
};
use fgit_types::{RepositoryId, RepositoryIncarnationId, TenantId};

/// Required first non-comment line of a multi-repository HTTP catalog table.
pub const HTTP_CATALOG_HEADER: &str = "frankengit-http-repositories-v1";
/// Maximum total size of an HTTP catalog table in bytes.
pub const MAX_HTTP_CATALOG_BYTES: usize = 256 * 1024;
/// Maximum line length inside an HTTP catalog table in bytes.
pub const MAX_HTTP_CATALOG_LINE_BYTES: usize = 16 * 1024;

/// One validated row from a `frankengit-http-repositories-v1` catalog file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpCatalogRecord {
    pub route: String,
    pub root: PathBuf,
    pub tenant: TenantId,
    pub repository: RepositoryId,
    pub incarnation: RepositoryIncarnationId,
    pub credentials: PathBuf,
    pub services: HttpRepositoryServices,
    pub lfs: Option<PathBuf>,
}

/// Validates that `value` is a non-empty, NUL-free absolute path of at most
/// 4096 bytes.
///
/// # Errors
///
/// Returns an actionable reason if any path invariant is violated.
pub fn validate_absolute_catalog_path(value: &str) -> Result<PathBuf, String> {
    if value.is_empty()
        || value.len() > 4096
        || !Path::new(value).is_absolute()
        || value.as_bytes().contains(&0)
    {
        return Err(
            "repository table paths must be absolute, non-NUL and at most 4096 bytes".into(),
        );
    }
    Ok(PathBuf::from(value))
}

/// Parses the canonical service-list column (`read-only` or ordered unique subset
/// of `receive,issues,outcomes,pulls,source`).
///
/// # Errors
///
/// Returns an actionable reason on unknown, duplicate, or out-of-order services.
pub fn parse_catalog_services(value: &str) -> Result<HttpRepositoryServices, String> {
    let mut result = HttpRepositoryServices::default();
    if value == "read-only" {
        return Ok(result);
    }
    let mut previous = 0;
    for name in value.split(',') {
        let (order, flag) = match name {
            "receive" => (1, HttpRepositoryServices::NONE.with_receive(true)),
            "issues" => (2, HttpRepositoryServices::NONE.with_issues(true)),
            "outcomes" => (3, HttpRepositoryServices::NONE.with_outcomes(true)),
            "pulls" => (4, HttpRepositoryServices::NONE.with_pulls(true)),
            "source" => (5, HttpRepositoryServices::NONE.with_source(true)),
            _ => return Err("unknown HTTP repository service".into()),
        };
        if order <= previous {
            return Err("HTTP repository services must be unique and in canonical order".into());
        }
        result = result.union(flag);
        previous = order;
    }
    Ok(result)
}

/// Parses and validates a complete `frankengit-http-repositories-v1` catalog file.
///
/// Enforces the 256 KiB file bound, 16 KiB line bound, v1 header, 1..64 route
/// count, exact 8-column syntax, valid route paths, hex IDs, unique route paths,
/// and unique `(tenant, repository, incarnation)` tuples.
///
/// # Errors
///
/// Returns an actionable reason if the table fails any structural or uniqueness rule.
pub fn parse_http_catalog(bytes: &[u8]) -> Result<Vec<HttpCatalogRecord>, String> {
    if bytes.len() > MAX_HTTP_CATALOG_BYTES {
        return Err("HTTP repository table exceeds 256 KiB".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "HTTP repository table must be UTF-8")?;
    let mut header = false;
    let mut result = Vec::new();
    let mut paths = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for line in text.lines() {
        if line.len() > MAX_HTTP_CATALOG_LINE_BYTES {
            return Err("HTTP repository table line exceeds 16 KiB".into());
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !header {
            if line != HTTP_CATALOG_HEADER {
                return Err("HTTP repository table requires its v1 header".into());
            }
            header = true;
            continue;
        }
        if result.len() >= MAX_HTTP_REPOSITORY_ROUTES {
            return Err("HTTP repository table exceeds 64 routes".into());
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [
            route,
            root,
            tenant,
            repository,
            incarnation,
            credentials,
            selected,
            lfs,
        ] = fields.as_slice()
        else {
            return Err("HTTP repository table rows require exactly eight fields".into());
        };
        HttpRepositoryRoute::validate_path(route).map_err(|error| error.to_string())?;
        let record = HttpCatalogRecord {
            route: (*route).to_owned(),
            root: validate_absolute_catalog_path(root)?,
            tenant: TenantId::from_hex(tenant).map_err(|_| "invalid route tenant ID")?,
            repository: RepositoryId::from_hex(repository)
                .map_err(|_| "invalid route repository ID")?,
            incarnation: RepositoryIncarnationId::from_hex(incarnation)
                .map_err(|_| "invalid route incarnation ID")?,
            credentials: validate_absolute_catalog_path(credentials)?,
            services: parse_catalog_services(selected)?,
            lfs: if *lfs == "-" {
                None
            } else {
                Some(validate_absolute_catalog_path(lfs)?)
            },
        };
        if !paths.insert(record.route.clone()) {
            return Err("duplicate HTTP route path".into());
        }
        if !identities.insert((record.tenant, record.repository, record.incarnation)) {
            return Err("duplicate HTTP repository identity".into());
        }
        result.push(record);
    }
    if !header || result.is_empty() {
        return Err("HTTP repository table requires 1..64 routes".into());
    }
    Ok(result)
}
