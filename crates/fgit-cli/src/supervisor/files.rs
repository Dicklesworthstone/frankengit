//! Atomic private file writes for hosted catalogs, credentials, and dispatch tables.
//!
//! Every file written for `fg serve-http` (catalogs, credentials) is created in a
//! private `0700` directory with mode `0600`, `sync_all()`ed to disk, and
//! atomically `rename()`d into place so live listeners and dispatchers never see
//! partial or world-readable state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};

use super::placement::{ListenerPlan, MAX_ROUTES_PER_LISTENER, PlacementRefusal, format_services};
use crate::publication_support::quote;

const CATALOG_HEADER: &str = "frankengit-http-repositories-v1";
const MAX_CATALOG_BYTES: usize = 256 * 1024;
const MAX_CATALOG_LINE_BYTES: usize = 16 * 1024;
const MAX_CREDENTIAL_GRANTS: usize = 256;
const MAX_CREDENTIALS_BYTES: usize = 64 * 1024;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Ensure an operator state directory exists with private Unix mode `0700` and is not a symlink.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "state directory {} must be a real directory, not a symlink",
                    dir.display()
                ),
            ));
        }
    } else {
        fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically write `contents` to `dest` with private Unix mode `0600`.
///
/// Refuses if `dest` or its parent is a symlink, writes to a unique sibling temp
/// file with `0600` (`O_EXCL`), flushes + `sync_all()`, and atomically `rename()`s
/// into `dest`.
pub fn write_private_file_atomic(dest: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = dest.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "atomic write target {} has no parent directory",
                dest.display()
            ),
        )
    })?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "parent {} must be a real directory, not a symlink",
                parent.display()
            ),
        ));
    }
    if let Ok(existing) = fs::symlink_metadata(dest)
        && existing.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink {}", dest.display()),
        ));
    }
    let file_name = dest.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "target file name must be UTF-8",
        )
    })?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp-{pid}-{seq}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    let dir = fs::File::open(parent)?;
    dir.sync_all()?;
    Ok(())
}

/// Render a `frankengit-http-repositories-v1` catalog file strictly obeying
/// every bound in `docs/MULTI_REPOSITORY_HTTP.md` (<=64 routes, <=16 KiB/line, <=256 KiB total).
pub fn render_catalog(plan: &ListenerPlan) -> Result<String, PlacementRefusal> {
    if plan.routes.is_empty() {
        return Err(PlacementRefusal::InvalidSpec {
            detail: format!("listener {} has zero routes", plan.listener_id),
        });
    }
    if plan.routes.len() > MAX_ROUTES_PER_LISTENER {
        return Err(PlacementRefusal::CapacityExceeded {
            detail: format!(
                "listener {} has {} routes (max {MAX_ROUTES_PER_LISTENER})",
                plan.listener_id,
                plan.routes.len()
            ),
        });
    }
    let mut out = String::with_capacity(plan.routes.len() * 256 + 64);
    out.push_str(CATALOG_HEADER);
    out.push('\n');
    for route in &plan.routes {
        let storage_str =
            route
                .storage_root
                .to_str()
                .ok_or_else(|| PlacementRefusal::InvalidSpec {
                    detail: format!("storage_root for {} is not valid UTF-8", route.route),
                })?;
        let creds_str =
            route
                .credentials_file
                .to_str()
                .ok_or_else(|| PlacementRefusal::InvalidSpec {
                    detail: format!("credentials_file for {} is not valid UTF-8", route.route),
                })?;
        let lfs_str = match &route.required_lfs_root {
            None => "-",
            Some(p) => p.to_str().ok_or_else(|| PlacementRefusal::InvalidSpec {
                detail: format!("required_lfs_root for {} is not valid UTF-8", route.route),
            })?,
        };
        if storage_str
            .bytes()
            .any(|b| b == 0 || b.is_ascii_whitespace())
            || creds_str.bytes().any(|b| b == 0 || b.is_ascii_whitespace())
            || lfs_str.bytes().any(|b| b == 0 || b.is_ascii_whitespace())
        {
            return Err(PlacementRefusal::InvalidSpec {
                detail: format!(
                    "catalog paths for {} must not contain whitespace or NUL bytes",
                    route.route
                ),
            });
        }
        let line = format!(
            "{} {} {} {} {} {} {} {}\n",
            route.route,
            storage_str,
            route.tenant_id,
            route.repository_id,
            route.incarnation_id,
            creds_str,
            format_services(route.services),
            lfs_str,
        );
        if line.len() > MAX_CATALOG_LINE_BYTES {
            return Err(PlacementRefusal::CapacityExceeded {
                detail: format!(
                    "catalog line for {} exceeds {MAX_CATALOG_LINE_BYTES} bytes",
                    route.route
                ),
            });
        }
        out.push_str(&line);
    }
    if out.len() > MAX_CATALOG_BYTES {
        return Err(PlacementRefusal::CapacityExceeded {
            detail: format!(
                "catalog for listener {} exceeds {MAX_CATALOG_BYTES} bytes",
                plan.listener_id
            ),
        });
    }
    Ok(out)
}

/// One token hash grant line in a `frankengit-http-credentials-v1` table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialGrantRow {
    /// 64 lowercase hex characters: SHA-256 of the bearer token.
    pub token_sha256_hex: String,
    /// Authenticated principal identity.
    pub principal_id: PrincipalId,
    /// Comma-separated scopes in canonical order.
    pub scopes: String,
}

/// Render a private `frankengit-http-credentials-v1` file bound to exact canonical IDs,
/// enforcing `fg serve-http`'s table limits (`<= 256` unique token hashes, `<= 64 KiB`).
pub fn render_credentials_v1(
    tenant_id: TenantId,
    repository_id: RepositoryId,
    incarnation_id: RepositoryIncarnationId,
    grants: &[CredentialGrantRow],
) -> Result<String, PlacementRefusal> {
    if grants.len() > MAX_CREDENTIAL_GRANTS {
        return Err(PlacementRefusal::CapacityExceeded {
            detail: format!(
                "credentials table has {} grants (max {MAX_CREDENTIAL_GRANTS})",
                grants.len()
            ),
        });
    }
    let mut out =
        format!("frankengit-http-credentials-v1 {tenant_id} {repository_id} {incarnation_id}\n");
    let mut seen_hashes = BTreeSet::new();
    for grant in grants {
        if grant.token_sha256_hex.len() != 64
            || !grant
                .token_sha256_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(PlacementRefusal::InvalidSpec {
                detail: "credential token hash must be 64 lowercase hex characters".to_owned(),
            });
        }
        if !seen_hashes.insert(grant.token_sha256_hex.as_str()) {
            return Err(PlacementRefusal::InvalidSpec {
                detail: "duplicate token_sha256_hex in credentials table".to_owned(),
            });
        }
        if grant.scopes.is_empty() || grant.scopes.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(PlacementRefusal::InvalidSpec {
                detail: "credential scopes must be non-empty without whitespace".to_owned(),
            });
        }
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "{} {} {}\n",
                grant.token_sha256_hex, grant.principal_id, grant.scopes
            ),
        );
    }
    if out.len() > MAX_CREDENTIALS_BYTES {
        return Err(PlacementRefusal::CapacityExceeded {
            detail: format!(
                "rendered credentials table ({} bytes) exceeds {MAX_CREDENTIALS_BYTES} bytes",
                out.len()
            ),
        });
    }
    Ok(out)
}

/// Live listener dispatch entry published atomically for Cloudflare Tunnel / host-side dispatcher.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveListenerDispatch {
    pub listener_id: String,
    pub isolation: &'static str,
    pub bind_address: SocketAddr,
    pub pid: u32,
    pub generation: u64,
    pub accounts: Vec<String>,
    pub routes: Vec<String>,
    pub catalog_path: PathBuf,
}

/// Render the atomic JSON dispatch table (`frankengit.hosted-dispatch.v1`) read by the
/// Worker tunnel ingress or host-side reverse-proxy dispatcher.
///
/// Explicitly marks `authority: "hint_only"` (`AGENTS.md` §5.1).
#[must_use]
pub fn render_dispatch_table_json(
    generation: u64,
    listeners: &BTreeMap<String, ActiveListenerDispatch>,
) -> String {
    let mut out = String::from(
        "{\"schema\":\"frankengit.hosted-dispatch.v1\",\"schema_version\":1,\"authority\":\"hint_only\",\"generation\":",
    );
    out.push_str(&generation.to_string());
    out.push_str(",\"listeners\":{");
    for (idx, (id, entry)) in listeners.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&quote(id));
        out.push_str(":{\"isolation\":");
        out.push_str(&quote(entry.isolation));
        out.push_str(",\"url\":");
        out.push_str(&quote(&format!("http://{}", entry.bind_address)));
        out.push_str(",\"port\":");
        out.push_str(&entry.bind_address.port().to_string());
        out.push_str(",\"pid\":");
        out.push_str(&entry.pid.to_string());
        out.push_str(",\"generation\":");
        out.push_str(&entry.generation.to_string());
        out.push_str(",\"routes_count\":");
        out.push_str(&entry.routes.len().to_string());
        out.push_str(",\"accounts\":[");
        for (a_idx, acct) in entry.accounts.iter().enumerate() {
            if a_idx > 0 {
                out.push(',');
            }
            out.push_str(&quote(acct));
        }
        out.push_str("]}");
    }
    out.push_str("},\"accounts\":{");
    let mut acct_map = BTreeMap::<&str, Vec<(&str, SocketAddr)>>::new();
    let mut route_map = BTreeMap::<&str, (&str, SocketAddr)>::new();
    for entry in listeners.values() {
        for acct in &entry.accounts {
            acct_map
                .entry(acct.as_str())
                .or_default()
                .push((entry.listener_id.as_str(), entry.bind_address));
        }
        for route in &entry.routes {
            route_map.insert(
                route.as_str(),
                (entry.listener_id.as_str(), entry.bind_address),
            );
        }
    }
    for (idx, (acct, targets)) in acct_map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&quote(acct));
        out.push_str(":[");
        for (t_idx, (lid, addr)) in targets.iter().enumerate() {
            if t_idx > 0 {
                out.push(',');
            }
            out.push_str("{\"listener_id\":");
            out.push_str(&quote(lid));
            out.push_str(",\"url\":");
            out.push_str(&quote(&format!("http://{addr}")));
            out.push('}');
        }
        out.push(']');
    }
    out.push_str("},\"routes\":{");
    for (idx, (route, (lid, addr))) in route_map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&quote(route));
        out.push_str(":{\"listener_id\":");
        out.push_str(&quote(lid));
        out.push_str(",\"url\":");
        out.push_str(&quote(&format!("http://{addr}")));
        out.push('}');
    }
    out.push_str("}}\n");
    out
}
