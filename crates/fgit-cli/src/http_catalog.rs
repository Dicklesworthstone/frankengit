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

/// Formats one field for a `frankengit-http-repositories-v1` catalog row.
///
/// Plain tokens free of ASCII whitespace, double quotes, and backslashes are
/// emitted verbatim; fields containing spaces are double-quoted with `\\` and
/// `\"` escapes so [`parse_http_catalog`] round-trips them losslessly.
#[must_use]
pub fn format_catalog_field(value: &str) -> String {
    if !value.is_empty()
        && !value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\\'))
    {
        return value.to_owned();
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn split_catalog_fields(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut value = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '"' {
                    closed = true;
                    break;
                }
                if c == '\\' {
                    let escaped = chars.next().ok_or_else(|| {
                        "unterminated escape sequence in HTTP repository table field".to_owned()
                    })?;
                    match escaped {
                        '"' => value.push('"'),
                        '\\' => value.push('\\'),
                        _ => {
                            return Err(
                                "unsupported escape sequence in HTTP repository table field".into(),
                            );
                        }
                    }
                } else if (c as u32) < 0x20 || c as u32 == 0x7f {
                    return Err(
                        "control character is not permitted in quoted HTTP repository table field"
                            .into(),
                    );
                } else {
                    value.push(c);
                }
            }
            if !closed {
                return Err("unterminated quoted field in HTTP repository table".into());
            }
            if let Some(&next) = chars.peek()
                && !next.is_ascii_whitespace()
            {
                return Err(
                    "quoted HTTP repository table field must be followed by whitespace or end of line"
                        .into(),
                );
            }
            fields.push(value);
        } else {
            let mut value = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace() {
                    break;
                }
                if c == '"' {
                    return Err(
                        "unexpected quote inside unquoted HTTP repository table field".into(),
                    );
                }
                value.push(c);
                chars.next();
            }
            fields.push(value);
        }
    }
    Ok(fields)
}

/// Parses and validates a complete `frankengit-http-repositories-v1` catalog file.
///
/// Enforces the 256 KiB file bound, 16 KiB line bound, v1 header, 1..64 route
/// count, exact 8-column syntax (supporting double-quoted paths with spaces),
/// valid route paths, hex IDs, unique route paths, and unique
/// `(tenant, repository, incarnation)` tuples.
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
        let fields = split_catalog_fields(line)?;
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
            route: route.clone(),
            root: validate_absolute_catalog_path(root)?,
            tenant: TenantId::from_hex(tenant).map_err(|_| "invalid route tenant ID")?,
            repository: RepositoryId::from_hex(repository)
                .map_err(|_| "invalid route repository ID")?,
            incarnation: RepositoryIncarnationId::from_hex(incarnation)
                .map_err(|_| "invalid route incarnation ID")?,
            credentials: validate_absolute_catalog_path(credentials)?,
            services: parse_catalog_services(selected)?,
            lfs: if lfs == "-" {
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

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT_HEX: &str = "11111111111111111111111111111111";
    const REPO_HEX: &str = "22222222222222222222222222222222";
    const INC_HEX: &str = "33333333333333333333333333333333";

    #[test]
    fn quoted_paths_with_spaces_and_special_chars_round_trip() {
        let root = "/tmp/my forge/store/repo";
        let creds = "/tmp/my forge/config/credentials/repo.tokens";
        let lfs = "/tmp/my forge $1;2/lfs";
        let row = format!(
            "{HTTP_CATALOG_HEADER}\n/default/initial.git {} {TENANT_HEX} {REPO_HEX} {INC_HEX} {} receive,source {}\n",
            format_catalog_field(root),
            format_catalog_field(creds),
            format_catalog_field(lfs),
        );
        let records = parse_http_catalog(row.as_bytes()).expect("quoted paths must parse");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].root, PathBuf::from(root));
        assert_eq!(records[0].credentials, PathBuf::from(creds));
        assert_eq!(records[0].lfs, Some(PathBuf::from(lfs)));

        // Plain token without spaces stays unquoted.
        assert_eq!(
            format_catalog_field("/srv/frankengit/core"),
            "/srv/frankengit/core"
        );
    }

    #[test]
    fn malformed_quoted_fields_are_refused() {
        for bad_row in [
            format!(
                "{HTTP_CATALOG_HEADER}\n/default/initial.git \"/tmp/unterminated {TENANT_HEX} {REPO_HEX} {INC_HEX} /etc/creds read-only -\n"
            ),
            format!(
                "{HTTP_CATALOG_HEADER}\n/default/initial.git \"/tmp/bad\"extra {TENANT_HEX} {REPO_HEX} {INC_HEX} /etc/creds read-only -\n"
            ),
            format!(
                "{HTTP_CATALOG_HEADER}\n/default/initial.git \"/tmp/bad\\npath\" {TENANT_HEX} {REPO_HEX} {INC_HEX} /etc/creds read-only -\n"
            ),
            format!(
                "{HTTP_CATALOG_HEADER}\n/default/initial.git /tmp/bad\"mid {TENANT_HEX} {REPO_HEX} {INC_HEX} /etc/creds read-only -\n"
            ),
        ] {
            assert!(
                parse_http_catalog(bad_row.as_bytes()).is_err(),
                "must refuse malformed quoted row: {bad_row}"
            );
        }
    }
}
