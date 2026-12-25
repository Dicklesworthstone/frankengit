#![forbid(unsafe_code)]
//! Read-only repository backup inventory (`fg backup inventory`) for deriving
//! export limits from the store's own inventory (`frankengit-installation-backup-complete-utb5q`).

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use fgit_object_fabric::ObjectKind as FabricKind;
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};

use crate::{NodeConfig, OneNode};

use super::super::installation_receipt::{MAX_DERIVED_BLOB_BYTES, derive_export_limits};
use super::super::{emit, quote, regular};
use super::profile::Profile;

pub(super) const USAGE: &str =
    "usage: fg backup inventory <storage-root> <tenant-id> <repository-id>
         --trusted-local [--object-format sha1|sha256]

Inspects an existing repository strictly read-only (header scan only; never
mutates storage_root or reads blob bodies) and emits canonical JSON reporting
object_format, incarnation_id, head_generation, object count, total payload
bytes, largest blob bytes, authority database bytes, and derived export limits
with margin up to the documented ceilings.";

struct Options {
    root: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: Option<GitHashAlgorithm>,
}

fn parse(args: &[String]) -> Result<Options, String> {
    if !(5..=7).contains(&args.len())
        || args[0] != "inventory"
        || args.iter().any(|arg| arg.len() > 8192)
        || args[1].is_empty()
    {
        return Err(USAGE.into());
    }
    let mut trusted = false;
    let mut format = None;
    let mut cursor = 4;
    while let Some(flag) = args.get(cursor) {
        cursor += 1;
        match flag.as_str() {
            "--trusted-local" if !trusted => trusted = true,
            "--object-format" if format.is_none() => {
                let value = args
                    .get(cursor)
                    .ok_or("missing value for --object-format")?;
                cursor += 1;
                format = Some(match value.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    _ => return Err("object format must be sha1 or sha256".into()),
                });
            }
            _ => return Err(format!("unknown or duplicate inventory option: {flag}")),
        }
    }
    if !trusted {
        return Err("inventory requires --trusted-local".into());
    }
    Ok(Options {
        root: PathBuf::from(&args[1]),
        tenant: TenantId::from_hex(&args[2]).map_err(|e| e.to_string())?,
        repository: RepositoryId::from_hex(&args[3]).map_err(|e| e.to_string())?,
        format,
    })
}

pub(super) fn run(
    args: &[String],
    output: &mut impl Write,
    timeout: Option<Duration>,
) -> Result<(), String> {
    if args == ["inventory", "--help"] {
        return emit(output, USAGE);
    }
    let options = parse(args)?;
    let profile = Profile::default().with_timeout_cap(timeout)?;
    let deadline = profile.start();
    deadline.check()?;

    let meta = std::fs::symlink_metadata(&options.root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("source root must be an existing directory, not a symlink".into());
    }
    fgit_object_fabric::local::validate_storage_features_read_only(&options.root)
        .map_err(|e| e.to_string())?;
    let database = options.root.join("authority.fsqlite");
    let authority_bytes = regular(&database)?;

    let max_blob_limit = usize::try_from(MAX_DERIVED_BLOB_BYTES)
        .map_err(|_| "inventory blob limit is not representable on this host")?;
    let mut config = NodeConfig::new(options.root.clone(), options.tenant, options.repository)
        .with_selected_pack_blob_limit(max_blob_limit)
        .with_runtime_budgets(profile.node_budgets()?);
    if let Some(format) = options.format {
        config = config.with_object_format(format);
    }

    let mut node = OneNode::open_existing_read_only(config).map_err(|e| e.to_string())?;
    let res = (|| -> Result<String, String> {
        node.bring_into_service_at_current_head()
            .map(|_| ())
            .map_err(|e| e.to_string())?;
        let request = node.session_request_context_with_timeout(deadline.remaining()?);
        let selected = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .map_err(|e| e.to_string())?;
        deadline.in_request(&request)?;

        let objects = selected.selected_closure().closure().objects();
        let mut total_payload_bytes = 0_u64;
        let mut max_blob_bytes = 0_u64;
        for &oid in objects {
            deadline.in_request(&request)?;
            let header = node.git_object_header(oid).map_err(|e| e.to_string())?;
            total_payload_bytes = total_payload_bytes.saturating_add(header.payload_length);
            if header.kind == FabricKind::Blob {
                max_blob_bytes = max_blob_bytes.max(header.payload_length);
            }
        }

        let derived = derive_export_limits(
            objects.len(),
            total_payload_bytes,
            max_blob_bytes,
            authority_bytes,
        );
        let head_generation = selected.authenticated().receipt().generation().get();
        let object_format = node.object_format();
        let incarnation = node.repository_incarnation_id();

        Ok(format!(
            concat!(
                "{{\"type\":\"repository_backup_inventory\",\"schema_version\":1,",
                "\"tenant_id\":{},\"repository_id\":{},\"incarnation_id\":{},",
                "\"object_format\":{},\"head_generation\":{},\"objects\":{},",
                "\"total_payload_bytes\":{},\"max_blob_bytes\":{},\"authority_bytes\":{},",
                "\"derived_max_archive_bytes\":{},\"derived_max_blob_bytes\":{},",
                "\"derived_max_objects\":{},\"exceeds_documented_maximum\":{}}}"
            ),
            quote(&options.tenant.to_string()),
            quote(&options.repository.to_string()),
            quote(&incarnation.to_string()),
            quote(object_format.as_str()),
            head_generation,
            objects.len(),
            total_payload_bytes,
            max_blob_bytes,
            authority_bytes,
            derived.max_archive_bytes,
            derived.max_blob_bytes,
            derived.max_objects,
            derived.exceeds_documented_maximum,
        ))
    })();
    let cleanup = node.shutdown().map_err(|e| e.to_string());
    let report = match (res, cleanup) {
        (Ok(report), Ok(())) => report,
        (Err(err), Ok(())) => return Err(err),
        (Ok(_), Err(err)) => {
            return Err(format!(
                "inventory finished but node shutdown failed: {err}"
            ));
        }
        (Err(err), Err(close)) => return Err(format!("{err}; node shutdown also failed: {close}")),
    };
    emit(output, &report)
}
