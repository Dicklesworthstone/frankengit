#![forbid(unsafe_code)]
//! Whole-selection LFS damage inventory through the native authenticated reader.

use super::{
    Diagnostic, MAX_BYTES, MIB, SizeOption, Unchecked, head_token, not_checked_json, nullable_text,
    parse_head, positive, quote, remark,
};
use fgit_node::source_retrieval::integrity::scrub::lfs::{LfsAuditQuery, SelectedLfsAudit};
use fgit_node::{NodeConfig, OneNode};
use fgit_object_fabric::artifact::storage::lfs::MAX_OBJECT_BYTES;
use fgit_types::{GitHashAlgorithm, HeadGeneration, RepositoryId, TenantId};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

const USAGE: &str = "usage: fg scrub lfs <storage-root> <tenant-id> <repository-id>
  --trusted-local --lfs-root <existing-private-directory>
  [--object-format sha1|sha256] [--expected-head <snapshot-token>]
  [--expected-generation <non-zero>] [--max-selected-objects <1..1000000>]
  [--max-lfs-objects <1..1000000>] [--max-findings <1..1000>]
  [--max-native-bytes <1..1099511627776>] [--max-object-bytes <1..1099511627776>]
  [--max-lfs-object-bytes <1..536870912>] [--max-lfs-bytes <1..1099511627776>]
  [--timeout-secs <1..86400>]

Inventory missing, damaged and unsupported LFS custody referenced by the exact
authenticated native selection, including hidden refs and retained history.
This trusted-local command requires authorization to inspect the whole repository.
It continues after individual native-object and LFS-payload failures, retaining
bounded findings. Repeated pointers to one payload verify that payload once.
All native bytes used to discover pointers and all selected LFS payloads are
verified under independent cumulative budgets and one absolute deadline.
The LFS root must already exist and satisfy the private artifact-store profile.

Defaults: 1000000 selected native objects, 4096 unique LFS payloads, 100 findings,
4 GiB native payload bytes, 32 MiB per native object, 512 MiB per LFS payload,
16 GiB cumulative LFS payload bytes, 300 seconds. Limits are independent.
The native and LFS reads stream through bounded buffers. Deadlines are cooperative
between filesystem calls; an in-progress blocking OS call cannot be interrupted.

One JSON receipt is emitted only after exact-head revalidation and successful
node shutdown. Native failures can hide pointers; a partial inventory or any
finding never certifies healthy custody. Finding-limit termination is explicit.
This command neither repairs nor deletes objects, verifies graph connectivity,
changes authority, nor enumerates physical orphan payloads. fg lfs verify remains
available for an audit that stops at the first failure.

A native object above --max-object-bytes is not a finding. It is listed under
not_checked, and not_checked_detail names the options that would include it.

Exit 0: complete healthy inventory; 3: findings (possibly incomplete inventory);
5: no findings, but native objects above the size limit were not checked;
4: incomplete inventory without findings; 2: invalid input, systemic failure,
limit exhaustion, cancellation, incomplete shutdown or output failure.";

#[derive(Debug)]
struct Options {
    storage: PathBuf,
    lfs_root: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    object_bytes: u64,
    query: LfsAuditQuery,
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 6
        || args.len() > 30
        || args[0].is_empty()
        || args.iter().any(|arg| arg.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 32768
    {
        return Err(USAGE.into());
    }
    let mut query = LfsAuditQuery::default();
    let mut format = GitHashAlgorithm::Sha1;
    let mut object_bytes = 32 * MIB;
    let mut lfs_root = None;
    let mut seen = BTreeSet::new();
    let mut at = 3;
    while let Some(flag) = args.get(at) {
        if !seen.insert(flag.as_str()) {
            return Err(format!("duplicate option: {flag}"));
        }
        at += 1;
        if flag == "--trusted-local" {
            continue;
        }
        let value = args
            .get(at)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        at += 1;
        match flag.as_str() {
            "--lfs-root" if !value.is_empty() => lfs_root = Some(PathBuf::from(value)),
            "--object-format" => {
                format = match value.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    _ => return Err("object format must be sha1 or sha256".into()),
                };
            }
            "--expected-head" => query.expected_head = Some(parse_head(value)?),
            "--expected-generation" => {
                query.expected_generation = Some(
                    HeadGeneration::try_new(positive(value, u64::MAX, flag)?)
                        .map_err(|error| error.to_string())?,
                );
            }
            "--max-selected-objects" => {
                query.max_selected_objects = positive(value, 1_000_000, flag)? as usize;
            }
            "--max-lfs-objects" => {
                query.max_lfs_objects = positive(value, 1_000_000, flag)? as usize;
            }
            "--max-findings" => query.max_findings = positive(value, 1_000, flag)? as usize,
            "--max-native-bytes" => {
                query.max_native_payload_bytes = positive(value, MAX_BYTES, flag)?;
            }
            "--max-object-bytes" => object_bytes = positive(value, MAX_BYTES, flag)?,
            "--max-lfs-object-bytes" => {
                query.max_lfs_object_bytes = positive(value, MAX_OBJECT_BYTES, flag)?;
            }
            "--max-lfs-bytes" => query.max_lfs_payload_bytes = positive(value, MAX_BYTES, flag)?,
            "--timeout-secs" => {
                query.timeout = Duration::from_secs(positive(
                    value,
                    super::MAX_HISTORY_COMMAND_TIME.as_secs(),
                    flag,
                )?)
            }
            _ => return Err(format!("unsupported LFS scrub option: {flag}")),
        }
    }
    if !seen.contains("--trusted-local") {
        return Err("LFS scrub requires --trusted-local and whole-repository authorization".into());
    }
    let lfs_root = lfs_root.ok_or("LFS scrub requires an explicit --lfs-root")?;
    if let Some(cap) = fgit_cli::command_timeout_override_duration() {
        query.timeout = query.timeout.min(cap);
    }
    Ok(Options {
        storage: PathBuf::from(&args[0]),
        lfs_root,
        tenant: TenantId::from_hex(&args[1]).map_err(|error| error.to_string())?,
        repository: RepositoryId::from_hex(&args[2]).map_err(|error| error.to_string())?,
        format,
        object_bytes,
        query,
    })
}

/// What the audit would need to include the native objects it left unchecked.
fn not_checked_text(options: &Options, report: &SelectedLfsAudit) -> Option<String> {
    let unchecked = Unchecked::of(report.not_checked());
    unchecked.text(&[
        SizeOption {
            flag: "--max-object-bytes",
            set: options.object_bytes,
            most: MAX_BYTES,
            needed: unchecked.largest,
        },
        SizeOption {
            flag: "--max-native-bytes",
            set: options.query.max_native_payload_bytes,
            most: MAX_BYTES,
            needed: report
                .native_payload_bytes()
                .saturating_add(unchecked.bytes),
        },
    ])
}

fn receipt(options: &Options, report: &SelectedLfsAudit) -> String {
    let findings = report.findings().iter().map(|finding| {
        let mut detail = Diagnostic { text: String::new(), truncated: false };
        if write!(&mut detail, "{}", finding.cause).is_err() {
            detail.truncated = true;
        }
        let object = finding.object.map_or_else(|| "null".into(), |object| {
            format!("{{\"oid_sha256\":{},\"size\":{}}}", quote(&object.oid.to_string()), object.size)
        });
        format!(
            "{{\"native_oid\":{},\"lfs_object\":{object},\"code\":{},\"detail\":{},\"detail_truncated\":{}}}",
            quote(&finding.pointer.to_string()), quote(finding.cause.code()),
            quote(&detail.text), detail.truncated,
        )
    }).collect::<Vec<_>>().join(",");
    format!(
        concat!(
            "{{\"type\":\"repository_lfs_scrub\",\"schema_version\":1,",
            "\"tenant_id\":{},\"repository_id\":{},\"repository_incarnation_id\":{},",
            "\"object_format\":{},\"authority_generation\":{},\"snapshot_token\":{},",
            "\"selected_closure_root\":{},\"selected_native_objects\":{},",
            "\"native_objects_checked\":{},\"native_objects_verified\":{},\"native_payload_bytes_accounted\":{},",
            "\"pointer_blobs\":{},\"selected_lfs_objects\":{},\"lfs_objects_checked\":{},",
            "\"lfs_objects_verified\":{},\"lfs_payload_bytes_accounted\":{},",
            "\"finding_count\":{},\"findings\":[{}],",
            "\"objects_not_checked\":{},\"not_checked\":[{}],\"not_checked_detail\":{},",
            "\"complete\":{},\"healthy\":{},",
            "\"pointer_inventory_complete\":{},",
            "\"scope\":\"authority_selected_native_pointers_and_lfs_custody\",",
            "\"all_referenced_lfs_payloads_verified\":{},\"head_revalidated\":true,",
            "\"object_graph_verified\":false,\"physical_orphans_scanned\":false,",
            "\"objects_repaired\":false,\"repository_changed\":false,\"node_closed\":true}}"
        ),
        quote(&options.tenant.to_string()),
        quote(&report.repository_id().to_string()),
        quote(&report.repository_incarnation_id().to_string()),
        quote(options.format.as_str()),
        report.generation().get(),
        quote(&head_token(report.head())),
        quote(&report.closure_root().to_string()),
        report.selected_objects(),
        report.checked_native_objects(),
        report.verified_native_objects(),
        report.native_payload_bytes(),
        report.pointer_blobs(),
        report.selected_lfs_objects(),
        report.checked_lfs_objects(),
        report.verified_lfs_objects(),
        report.lfs_payload_bytes(),
        report.findings().len(),
        findings,
        report.not_checked().len(),
        not_checked_json(report.not_checked()),
        nullable_text(not_checked_text(options, report).as_deref()),
        report.complete(),
        report.healthy(),
        report.pointer_inventory_complete(),
        report.healthy(),
    )
}

fn finish(
    output: &mut impl Write,
    options: &Options,
    result: Result<SelectedLfsAudit, String>,
    cleanup: Option<String>,
) -> Result<u8, String> {
    let report = match (result, cleanup) {
        (Ok(report), None) => report,
        (result, cleanup) => {
            return Err(format!(
                "no LFS scrub receipt returned; audit: {}; shutdown: {}",
                result.err().unwrap_or_else(|| "completed".into()),
                cleanup.unwrap_or_else(|| "completed".into()),
            ));
        }
    };
    let code = if !report.findings().is_empty() {
        3
    } else if !report.not_checked().is_empty() {
        5
    } else if report.healthy() {
        0
    } else {
        4
    };
    writeln!(output, "{}", receipt(options, &report))
        .and_then(|()| output.flush())
        .map_err(|error| format!("LFS scrub receipt output incomplete: {error}"))?;
    Ok(code)
}

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{USAGE}")
            .and_then(|()| out.flush())
            .map_err(|error| error.to_string())?;
        return Ok(0);
    }
    let options = parse(args)?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format)
            .with_max_object_bytes(options.object_bytes)
            // Payloads are compared with the ceiling above; stored files are larger.
            .with_selected_pack_blob_limit(usize::try_from(MAX_BYTES).unwrap_or(usize::MAX)),
    )
    .map_err(|error| format!("cannot open LFS scrub node: {error}"))?;
    let result = node
        .bring_into_service_at_current_head()
        .map(|_| ())
        .map_err(|error| error.to_string())
        .and_then(|()| {
            let request = fgit_cli::command_request_context(&node);
            node.runtime()
                .block_on(node.audit_selected_lfs_local_in(
                    &request,
                    &options.lfs_root,
                    options.query,
                ))
                .map_err(|error| error.to_string())
        });
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    let note = result
        .as_ref()
        .ok()
        .and_then(|report| not_checked_text(&options, report));
    let code = finish(&mut std::io::stdout().lock(), &options, result, cleanup)?;
    remark(note);
    Ok(code)
}

#[cfg(test)]
mod tests;
