#![forbid(unsafe_code)]
//! Shared installation backup receipt parser, derived export-limit calculator,
//! and rotation restore-drill selector (`frankengit-installation-backup-complete-utb5q`).
//!
//! Shared between:
//! - `fg backup inventory` / `installation-plan-drill` / `installation-emit-receipt`,
//! - `fg serve-http` off-path `/metrics` sampler (`smart_http::server::metrics`), and
//! - `fg doctor --installation` (`fgit-cli::installation_doctor`).
//!
//! Zero floating-point arithmetic. Strict bounded RFC 8259 JSON validation.

use fgit_schema::json as bounded_json;

/// Maximum accepted size of `latest-receipt.json` (256 KiB).
pub const MAX_INSTALLATION_RECEIPT_BYTES: usize = 256 * 1024;
/// The limits for requests stop at 2,048 values. A receipt has about 35 for each repository and four
/// for each omitted item, and a catalog may have 64 repositories.
const RECEIPT_LIMITS: bounded_json::Limits = bounded_json::Limits {
    input: MAX_INSTALLATION_RECEIPT_BYTES,
    nodes: 16_384,
    items: 1_024,
    ..bounded_json::REQUEST_LIMITS
};
/// Default archive byte floor (1 GiB) and documented hard ceiling (1 TiB).
pub const DEFAULT_DERIVED_ARCHIVE_BYTES: u64 = 1_u64 << 30;
pub const MAX_DERIVED_ARCHIVE_BYTES: u64 = 1_u64 << 40;
/// Default single-blob byte floor (32 MiB) and documented hard ceiling (1 TiB).
pub const DEFAULT_DERIVED_BLOB_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_DERIVED_BLOB_BYTES: u64 = 1_u64 << 40;
/// Default object-count floor (100,000) and documented hard ceiling (1,000,000).
pub const DEFAULT_DERIVED_OBJECTS: usize = 100_000;
pub const MAX_DERIVED_OBJECTS: usize = 1_000_000;
/// Fixed framing/header/checkpoint headroom added before applying percentage margin (64 MiB).
pub const ARCHIVE_FRAMING_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
/// Per-object framing overhead reserve in archive size estimation (128 bytes).
pub const ARCHIVE_PER_OBJECT_OVERHEAD_BYTES: u64 = 128;
/// Minimum extra margin added above the largest blob (4 MiB).
pub const BLOB_MIN_MARGIN_BYTES: u64 = 4 * 1024 * 1024;
/// Minimum extra object headroom above live inventory count.
pub const OBJECTS_MIN_MARGIN: usize = 1_024;
/// Default maximum age (in days / seconds) before an unproven repository archive is flagged.
pub const DEFAULT_MAX_UNPROVEN_DAYS: u64 = 7;
pub const DEFAULT_MAX_UNPROVEN_SECS: u64 = DEFAULT_MAX_UNPROVEN_DAYS * 86_400;

/// Completeness classification of a single-node backup receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackupCompleteness {
    /// Receipt explicitly declares `"complete": true`.
    Complete,
    /// Receipt explicitly declares `"complete": false` (with `omitted` reasons).
    Incomplete,
    /// Legacy v1 receipt lacking the `"complete"` boolean field; NEVER treated as complete.
    Unknown,
    /// Receipt file is absent or unreadable.
    Missing,
}

impl BackupCompleteness {
    pub const ALL: [Self; 4] = [
        Self::Complete,
        Self::Incomplete,
        Self::Unknown,
        Self::Missing,
    ];

    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Unknown => "unknown",
            Self::Missing => "missing",
        }
    }
}

/// Outcome of the scheduled per-run rotation restore drill.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreDrillStatus {
    Passed,
    Failed,
    SkippedScratchSpace,
    Unknown,
}

impl RestoreDrillStatus {
    pub const ALL: [Self; 4] = [
        Self::Passed,
        Self::Failed,
        Self::SkippedScratchSpace,
        Self::Unknown,
    ];

    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::SkippedScratchSpace => "skipped_scratch_space",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw {
            "passed" => Self::Passed,
            "failed" => Self::Failed,
            "skipped_scratch_space" => Self::SkippedScratchSpace,
            _ => Self::Unknown,
        }
    }
}

/// Export limits derived from a repository's own read-only inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DerivedExportLimits {
    pub max_archive_bytes: u64,
    pub max_blob_bytes: u64,
    pub max_objects: usize,
    pub exceeds_documented_maximum: bool,
}

/// Computes `fg backup export` limits from observed store inventory plus a
/// safety margin, clamped up to the documented ceilings.
///
/// Uses pure integer arithmetic only. Sets `exceeds_documented_maximum = true`
/// whenever the observed store inventory itself already exceeds the documented
/// ceilings (`1 TiB` archive/blob or `1,000,000` objects).
#[must_use]
pub fn derive_export_limits(
    objects: usize,
    total_payload_bytes: u64,
    max_blob_bytes: u64,
    authority_bytes: u64,
) -> DerivedExportLimits {
    let framing_bytes = (objects as u64)
        .saturating_mul(ARCHIVE_PER_OBJECT_OVERHEAD_BYTES)
        .saturating_add(ARCHIVE_FRAMING_HEADROOM_BYTES);
    let raw_archive_need = total_payload_bytes
        .saturating_add(authority_bytes)
        .saturating_add(framing_bytes);
    let raw_blob_need = max_blob_bytes;

    let exceeds_documented_maximum = objects > MAX_DERIVED_OBJECTS
        || raw_blob_need > MAX_DERIVED_BLOB_BYTES
        || raw_archive_need > MAX_DERIVED_ARCHIVE_BYTES;

    let archive_with_margin = raw_archive_need.saturating_add(raw_archive_need / 4);
    let derived_archive =
        archive_with_margin.clamp(DEFAULT_DERIVED_ARCHIVE_BYTES, MAX_DERIVED_ARCHIVE_BYTES);

    let blob_margin = (raw_blob_need / 4).max(BLOB_MIN_MARGIN_BYTES);
    let blob_with_margin = raw_blob_need.saturating_add(blob_margin);
    let derived_blob = blob_with_margin.clamp(DEFAULT_DERIVED_BLOB_BYTES, MAX_DERIVED_BLOB_BYTES);

    let objects_margin = (objects / 4).max(OBJECTS_MIN_MARGIN);
    let objects_with_margin = objects.saturating_add(objects_margin);
    let derived_objects = objects_with_margin.clamp(DEFAULT_DERIVED_OBJECTS, MAX_DERIVED_OBJECTS);

    DerivedExportLimits {
        max_archive_bytes: derived_archive,
        max_blob_bytes: derived_blob,
        max_objects: derived_objects,
        exceeds_documented_maximum,
    }
}

/// One omitted item recorded in a schema v2 receipt when a backup is incomplete.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmittedBackupItem {
    pub scope: String,
    pub item: String,
    pub reason: String,
}

/// Per-repository entry parsed from a schema v2 backup receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptRepositoryEntry {
    pub route: String,
    pub tenant: Option<String>,
    pub repository: Option<String>,
    pub object_format: Option<String>,
    pub head_generation: Option<u64>,
    pub objects: Option<usize>,
    pub archive_path: Option<String>,
    pub archive_sha256: Option<String>,
    pub archive_bytes: Option<u64>,
    pub derived_max_archive_bytes: Option<u64>,
    pub derived_max_blob_bytes: Option<u64>,
    pub derived_max_objects: Option<usize>,
    pub lfs_archive_path: Option<String>,
    pub lfs_archive_sha256: Option<String>,
    pub custody_dir: Option<String>,
    pub custody_manifest_sha256: Option<String>,
    pub workflow_artifacts_configured: bool,
    pub complete: Option<bool>,
    pub last_proven_restore_unix: Option<u64>,
    pub last_restore_drill_status: RestoreDrillStatus,
    pub last_restore_drill_detail: Option<String>,
}

/// Strictly validated installation backup receipt (schema v1 legacy or v2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedBackupReceipt {
    pub schema_version: u64,
    pub created_at_unix: u64,
    pub completeness: BackupCompleteness,
    /// Timestamp of the newest verified COMPLETE backup.
    /// Always `None` for legacy v1 receipts (`BackupCompleteness::Unknown`) so
    /// legacy receipts are never treated as complete.
    pub last_complete_created_at_unix: Option<u64>,
    pub omitted: Vec<OmittedBackupItem>,
    pub restore_drill_status: RestoreDrillStatus,
    pub restore_drill_selected_route: Option<String>,
    pub restore_drill_detail: Option<String>,
    pub max_unproven_days: u64,
    pub repositories: Vec<ReceiptRepositoryEntry>,
}

/// Aggregated restore-drill findings across all repositories in a receipt.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RestoreDrillSummary {
    /// `(route, detail)` pairs for repositories whose latest restore drill failed.
    pub failed_routes: Vec<(String, String)>,
    /// Routes whose archive has not been proven restored within `max_unproven_secs`.
    pub unproven_routes: Vec<String>,
}

/// Parse and strictly validate a single-node installation backup receipt.
///
/// - Legacy v1 receipts lacking `"complete"` return
///   `completeness: BackupCompleteness::Unknown` and
///   `last_complete_created_at_unix: None` (NEVER reported as complete).
/// - Schema v2 receipts require `"complete"` to be a JSON boolean when present.
/// - Malformed JSON, trailing bytes, duplicate keys, non-object roots, missing
///   timestamps, or invalid field types return a typed error string.
pub fn parse_installation_backup_receipt(
    bytes: &[u8],
) -> Result<ParsedBackupReceipt, &'static str> {
    let value = bounded_json::parse_with(bytes, RECEIPT_LIMITS)?;
    let obj = value.object().ok_or("expected_json_object")?;

    let created_at_unix = obj
        .get("created_at_unix")
        .or_else(|| obj.get("timestamp_unix"))
        .ok_or("missing_timestamp_field")?
        .unsigned()
        .ok_or("invalid_timestamp_integer")?;

    let schema_version = match obj.get("schema_version") {
        None => 1,
        Some(v) => v.unsigned().ok_or("invalid_schema_version")?,
    };

    let completeness = match obj.get("complete") {
        None => BackupCompleteness::Unknown,
        Some(bounded_json::Value::Bool(true)) => BackupCompleteness::Complete,
        Some(bounded_json::Value::Bool(false)) => BackupCompleteness::Incomplete,
        Some(_) => return Err("invalid_complete_boolean"),
    };

    let last_complete_created_at_unix = match completeness {
        BackupCompleteness::Complete => match obj.get("last_complete_created_at_unix") {
            None | Some(bounded_json::Value::Null) => Some(created_at_unix),
            Some(v) => Some(v.unsigned().ok_or("invalid_last_complete_timestamp")?),
        },
        BackupCompleteness::Incomplete => match obj.get("last_complete_created_at_unix") {
            None | Some(bounded_json::Value::Null) => None,
            Some(v) => Some(v.unsigned().ok_or("invalid_last_complete_timestamp")?),
        },
        BackupCompleteness::Unknown | BackupCompleteness::Missing => None,
    };

    let mut omitted = Vec::new();
    if let Some(omitted_val) = obj.get("omitted") {
        let bounded_json::Value::Array(arr) = omitted_val else {
            return Err("invalid_omitted_array");
        };
        for entry in arr {
            if let Some(text) = entry.text() {
                omitted.push(OmittedBackupItem {
                    scope: "installation".to_owned(),
                    item: text.to_owned(),
                    reason: text.to_owned(),
                });
            } else if let Some(item_obj) = entry.object() {
                let scope = item_obj
                    .get("scope")
                    .and_then(bounded_json::Value::text)
                    .unwrap_or("installation")
                    .to_owned();
                let item = item_obj
                    .get("item")
                    .and_then(bounded_json::Value::text)
                    .ok_or("missing_omitted_item")?
                    .to_owned();
                let reason = item_obj
                    .get("reason")
                    .and_then(bounded_json::Value::text)
                    .ok_or("missing_omitted_reason")?
                    .to_owned();
                omitted.push(OmittedBackupItem {
                    scope,
                    item,
                    reason,
                });
            } else {
                return Err("invalid_omitted_entry");
            }
        }
    }

    let mut restore_drill_status = RestoreDrillStatus::Unknown;
    let mut restore_drill_selected_route = None;
    let mut restore_drill_detail = None;
    let mut max_unproven_days = DEFAULT_MAX_UNPROVEN_DAYS;

    if let Some(drill_val) = obj.get("restore_drill")
        && !matches!(drill_val, bounded_json::Value::Null)
    {
        let drill_obj = drill_val.object().ok_or("invalid_restore_drill_object")?;
        if let Some(st) = drill_obj.get("status").and_then(bounded_json::Value::text) {
            restore_drill_status = RestoreDrillStatus::parse(st);
        }
        restore_drill_selected_route = drill_obj
            .get("selected_route")
            .and_then(bounded_json::Value::text)
            .map(ToOwned::to_owned);
        restore_drill_detail = drill_obj
            .get("detail")
            .and_then(bounded_json::Value::text)
            .map(ToOwned::to_owned);
        if let Some(days) = drill_obj
            .get("max_unproven_days")
            .and_then(bounded_json::Value::unsigned)
            && days > 0
        {
            max_unproven_days = days;
        }
    }

    let mut repositories = Vec::new();
    if let Some(bounded_json::Value::Array(arr)) = obj.get("repositories") {
        for repo_val in arr {
            let repo_obj = repo_val.object().ok_or("invalid_repository_entry")?;
            let route = repo_obj
                .get("route")
                .and_then(bounded_json::Value::text)
                .ok_or("missing_repository_route")?
                .to_owned();
            let derived = repo_obj
                .get("derived_limits")
                .and_then(bounded_json::Value::object);
            let last_proven_restore_unix = match repo_obj.get("last_proven_restore_unix") {
                None | Some(bounded_json::Value::Null) => None,
                Some(v) => Some(v.unsigned().ok_or("invalid_last_proven_restore_unix")?),
            };
            let last_restore_drill_status = repo_obj
                .get("last_restore_drill_status")
                .and_then(bounded_json::Value::text)
                .map_or(RestoreDrillStatus::Unknown, RestoreDrillStatus::parse);
            let complete = match repo_obj.get("complete") {
                None | Some(bounded_json::Value::Null) => None,
                Some(bounded_json::Value::Bool(b)) => Some(*b),
                Some(_) => return Err("invalid_repository_complete_boolean"),
            };
            repositories.push(ReceiptRepositoryEntry {
                route,
                tenant: repo_obj
                    .get("tenant")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                repository: repo_obj
                    .get("repository")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                object_format: repo_obj
                    .get("object_format")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                head_generation: repo_obj
                    .get("head_generation")
                    .and_then(bounded_json::Value::unsigned),
                objects: repo_obj
                    .get("objects")
                    .and_then(bounded_json::Value::unsigned)
                    .and_then(|n| usize::try_from(n).ok()),
                archive_path: repo_obj
                    .get("archive_path")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                archive_sha256: repo_obj
                    .get("archive_sha256")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                archive_bytes: repo_obj
                    .get("archive_bytes")
                    .and_then(bounded_json::Value::unsigned),
                derived_max_archive_bytes: derived
                    .and_then(|d| d.get("max_archive_bytes"))
                    .and_then(bounded_json::Value::unsigned),
                derived_max_blob_bytes: derived
                    .and_then(|d| d.get("max_blob_bytes"))
                    .and_then(bounded_json::Value::unsigned),
                derived_max_objects: derived
                    .and_then(|d| d.get("max_objects"))
                    .and_then(bounded_json::Value::unsigned)
                    .and_then(|n| usize::try_from(n).ok()),
                lfs_archive_path: repo_obj
                    .get("lfs_archive_path")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                lfs_archive_sha256: repo_obj
                    .get("lfs_archive_sha256")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                custody_dir: repo_obj
                    .get("custody_dir")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                custody_manifest_sha256: repo_obj
                    .get("custody_manifest_sha256")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
                workflow_artifacts_configured: matches!(
                    repo_obj.get("workflow_artifacts_configured"),
                    Some(bounded_json::Value::Bool(true))
                ),
                complete,
                last_proven_restore_unix,
                last_restore_drill_status,
                last_restore_drill_detail: repo_obj
                    .get("last_restore_drill_detail")
                    .and_then(bounded_json::Value::text)
                    .map(ToOwned::to_owned),
            });
        }
    }

    Ok(ParsedBackupReceipt {
        schema_version,
        created_at_unix,
        completeness,
        last_complete_created_at_unix,
        omitted,
        restore_drill_status,
        restore_drill_selected_route,
        restore_drill_detail,
        max_unproven_days,
        repositories,
    })
}

/// Evaluates per-repository restore-drill failures and unproven repositories
/// against `now_unix` and `max_unproven_secs`.
#[must_use]
pub fn classify_repository_restore_drills(
    receipt: &ParsedBackupReceipt,
    now_unix: u64,
    max_unproven_secs: u64,
) -> RestoreDrillSummary {
    let mut summary = RestoreDrillSummary::default();
    let mut failed_set = std::collections::BTreeSet::new();

    for repo in &receipt.repositories {
        if repo.last_restore_drill_status == RestoreDrillStatus::Failed {
            failed_set.insert(repo.route.clone());
            summary.failed_routes.push((
                repo.route.clone(),
                repo.last_restore_drill_detail
                    .clone()
                    .unwrap_or_else(|| "restore drill failed".to_owned()),
            ));
        }
    }
    if receipt.restore_drill_status == RestoreDrillStatus::Failed
        && let Some(route) = &receipt.restore_drill_selected_route
        && failed_set.insert(route.clone())
    {
        summary.failed_routes.push((
            route.clone(),
            receipt
                .restore_drill_detail
                .clone()
                .unwrap_or_else(|| "restore drill failed".to_owned()),
        ));
    }

    for repo in &receipt.repositories {
        if failed_set.contains(&repo.route) {
            continue;
        }
        let proven_fresh = repo
            .last_proven_restore_unix
            .is_some_and(|ts| now_unix.saturating_sub(ts) <= max_unproven_secs);
        if !proven_fresh {
            summary.unproven_routes.push(repo.route.clone());
        }
    }
    summary.failed_routes.sort_by(|a, b| a.0.cmp(&b.0));
    summary.unproven_routes.sort();
    summary
}

/// Candidate repository archive eligible for the next rotation restore drill.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreDrillCandidate {
    pub route: String,
    pub last_proven_restore_unix: Option<u64>,
    pub has_retained_previous_archive: bool,
}

/// Deterministically chooses which repository archive to restore next in rotation:
/// 1. Never-proven repositories (`last_proven_restore_unix == None`) come first.
/// 2. Among proven repositories, the oldest `last_proven_restore_unix` comes first.
/// 3. Ties break deterministically by lexicographic `route` order.
#[must_use]
pub fn choose_next_restore_drill_target<'a>(
    candidates: &'a [RestoreDrillCandidate],
) -> Option<&'a RestoreDrillCandidate> {
    candidates.iter().min_by(|a, b| {
        let rank_a = match a.last_proven_restore_unix {
            None => (0_u8, 0_u64),
            Some(ts) => (1_u8, ts),
        };
        let rank_b = match b.last_proven_restore_unix {
            None => (0_u8, 0_u64),
            Some(ts) => (1_u8, ts),
        };
        rank_a.cmp(&rank_b).then_with(|| a.route.cmp(&b.route))
    })
}

/// Sanitizes a repository route for safe Prometheus label inclusion
/// (closed ASCII subset, bounded length; returns `None` if empty or invalid).
#[must_use]
pub fn sanitize_route_label(route: &str) -> Option<String> {
    if route.is_empty() || route.len() > 256 {
        return None;
    }
    if route
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        Some(route.to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_parser_handles_old_v1_as_completeness_unknown_and_never_complete() {
        let v1 = br#"{"type":"single_node_backup_receipt","schema_version":1,"created_at_unix":1700000100,"repositories":1}"#;
        let parsed = parse_installation_backup_receipt(v1).expect("parse v1");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.created_at_unix, 1_700_000_100);
        assert_eq!(parsed.completeness, BackupCompleteness::Unknown);
        assert_eq!(parsed.last_complete_created_at_unix, None);
        assert!(parsed.omitted.is_empty());

        // Even a minimal legacy receipt with only timestamp_unix stays Unknown.
        let minimal = br#"{"timestamp_unix":1700000200}"#;
        let parsed_min = parse_installation_backup_receipt(minimal).expect("parse minimal v1");
        assert_eq!(parsed_min.completeness, BackupCompleteness::Unknown);
        assert_eq!(parsed_min.last_complete_created_at_unix, None);
    }

    #[test]
    fn receipt_parser_handles_new_v2_complete_and_incomplete_preserving_last_complete() {
        let complete = br#"{
            "type":"single_node_backup_receipt",
            "schema_version":2,
            "created_at_unix":1700005000,
            "complete":true,
            "last_complete_created_at_unix":1700005000,
            "omitted":[],
            "restore_drill":{"status":"passed","selected_route":"/acme/a.git","max_unproven_days":7,"detail":"ok"},
            "repositories":[
                {"route":"/acme/a.git","complete":true,"last_proven_restore_unix":1700005000,"last_restore_drill_status":"passed"}
            ]
        }"#;
        let parsed = parse_installation_backup_receipt(complete).expect("parse complete v2");
        assert_eq!(parsed.completeness, BackupCompleteness::Complete);
        assert_eq!(parsed.last_complete_created_at_unix, Some(1_700_005_000));
        assert_eq!(parsed.restore_drill_status, RestoreDrillStatus::Passed);
        let summary =
            classify_repository_restore_drills(&parsed, 1_700_005_100, DEFAULT_MAX_UNPROVEN_SECS);
        assert!(summary.failed_routes.is_empty());
        assert!(summary.unproven_routes.is_empty());

        let incomplete = br#"{
            "type":"single_node_backup_receipt",
            "schema_version":2,
            "created_at_unix":1700010000,
            "complete":false,
            "last_complete_created_at_unix":1700005000,
            "omitted":[{"scope":"/acme/a.git","item":"custody_payloads","reason":"forge-custody unreadable"}],
            "restore_drill":{"status":"failed","selected_route":"/acme/b.git","detail":"archive checksum mismatch"},
            "repositories":[
                {"route":"/acme/a.git","complete":false,"last_proven_restore_unix":1700000000,"last_restore_drill_status":"passed"},
                {"route":"/acme/b.git","complete":true,"last_proven_restore_unix":1700000000,"last_restore_drill_status":"failed","last_restore_drill_detail":"corrupt archive"}
            ]
        }"#;
        let parsed_inc =
            parse_installation_backup_receipt(incomplete).expect("parse incomplete v2");
        assert_eq!(parsed_inc.completeness, BackupCompleteness::Incomplete);
        assert_eq!(
            parsed_inc.last_complete_created_at_unix,
            Some(1_700_005_000)
        );
        assert_eq!(parsed_inc.omitted.len(), 1);
        assert_eq!(parsed_inc.omitted[0].item, "custody_payloads");
        let summary_inc = classify_repository_restore_drills(
            &parsed_inc,
            1_700_000_000 + DEFAULT_MAX_UNPROVEN_SECS + 10,
            DEFAULT_MAX_UNPROVEN_SECS,
        );
        assert_eq!(summary_inc.failed_routes.len(), 1);
        assert_eq!(summary_inc.failed_routes[0].0, "/acme/b.git");
        assert_eq!(summary_inc.unproven_routes, vec!["/acme/a.git".to_owned()]);
    }

    #[test]
    fn receipt_parser_refuses_damaged_malformed_and_wrong_type_receipts() {
        for bad in [
            b"".as_slice(),
            b"not-json",
            b"{",
            b"[]",
            br#"{"created_at_unix":1700000000} trailing"#,
            br#"{"complete":true}"#,
            br#"{"created_at_unix":"1700000000","complete":true}"#,
            br#"{"created_at_unix":1700000000,"complete":"true"}"#,
            br#"{"created_at_unix":1700000000,"complete":false,"last_complete_created_at_unix":"bad"}"#,
            br#"{"created_at_unix":1700000000,"complete":false,"omitted":"not-array"}"#,
            br#"{"created_at_unix":1700000000,"created_at_unix":1700000001}"#,
        ] {
            assert!(
                parse_installation_backup_receipt(bad).is_err(),
                "expected refusal for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn derived_export_limits_respect_floors_margins_and_documented_ceilings_at_every_border() {
        // 1. Empty / small repository stays at documented floors.
        let empty = derive_export_limits(0, 0, 0, 0);
        assert_eq!(empty.max_archive_bytes, DEFAULT_DERIVED_ARCHIVE_BYTES);
        assert_eq!(empty.max_blob_bytes, DEFAULT_DERIVED_BLOB_BYTES);
        assert_eq!(empty.max_objects, DEFAULT_DERIVED_OBJECTS);
        assert!(!empty.exceeds_documented_maximum);

        // 2. 33 MiB blob widens max_blob_bytes above 33 MiB automatically (AC 3).
        let blob_33m = 33 * 1024 * 1024;
        let with_33m = derive_export_limits(50, blob_33m, blob_33m, 64 * 1024);
        assert!(with_33m.max_blob_bytes > blob_33m);
        assert_eq!(with_33m.max_blob_bytes, blob_33m + blob_33m / 4);
        assert_eq!(with_33m.max_archive_bytes, DEFAULT_DERIVED_ARCHIVE_BYTES);
        assert!(!with_33m.exceeds_documented_maximum);

        // 3. >1 GiB repository widens max_archive_bytes above total size + framing + margin (AC 3).
        let over_1gib = (1_u64 << 30) + 128 * 1024 * 1024;
        let big = derive_export_limits(200_000, over_1gib, blob_33m, 8 * 1024 * 1024);
        assert!(big.max_archive_bytes > over_1gib + ARCHIVE_FRAMING_HEADROOM_BYTES);
        assert_eq!(big.max_objects, 250_000);
        assert!(!big.exceeds_documented_maximum);

        // 4. Exact documented ceiling border (1M objects, 1 TiB blob) fits without overflow.
        let at_border = derive_export_limits(
            MAX_DERIVED_OBJECTS,
            MAX_DERIVED_ARCHIVE_BYTES
                - ARCHIVE_FRAMING_HEADROOM_BYTES
                - (MAX_DERIVED_OBJECTS as u64 * ARCHIVE_PER_OBJECT_OVERHEAD_BYTES),
            MAX_DERIVED_BLOB_BYTES,
            0,
        );
        assert_eq!(at_border.max_objects, MAX_DERIVED_OBJECTS);
        assert_eq!(at_border.max_blob_bytes, MAX_DERIVED_BLOB_BYTES);
        assert_eq!(at_border.max_archive_bytes, MAX_DERIVED_ARCHIVE_BYTES);
        assert!(!at_border.exceeds_documented_maximum);

        // 5. One unit beyond each documented ceiling reports exceeds_documented_maximum = true.
        assert!(derive_export_limits(MAX_DERIVED_OBJECTS + 1, 0, 0, 0).exceeds_documented_maximum);
        assert!(
            derive_export_limits(1, 0, MAX_DERIVED_BLOB_BYTES + 1, 0).exceeds_documented_maximum
        );
        assert!(
            derive_export_limits(1, MAX_DERIVED_ARCHIVE_BYTES, 0, 1).exceeds_documented_maximum
        );
    }

    #[test]
    fn restore_drill_rotation_selects_never_proven_first_then_oldest_and_breaks_ties_deterministically()
     {
        assert_eq!(choose_next_restore_drill_target(&[]), None);

        // Never-proven wins over proven; lexicographic route breaks ties among never-proven.
        let candidates = vec![
            RestoreDrillCandidate {
                route: "/org/c.git".to_owned(),
                last_proven_restore_unix: Some(1_000),
                has_retained_previous_archive: true,
            },
            RestoreDrillCandidate {
                route: "/org/b.git".to_owned(),
                last_proven_restore_unix: None,
                has_retained_previous_archive: true,
            },
            RestoreDrillCandidate {
                route: "/org/a.git".to_owned(),
                last_proven_restore_unix: None,
                has_retained_previous_archive: false,
            },
        ];
        assert_eq!(
            choose_next_restore_drill_target(&candidates).unwrap().route,
            "/org/a.git"
        );

        // Once all are proven, oldest timestamp wins; tie-breaks deterministically by route.
        let proven = vec![
            RestoreDrillCandidate {
                route: "/org/c.git".to_owned(),
                last_proven_restore_unix: Some(3_000),
                has_retained_previous_archive: true,
            },
            RestoreDrillCandidate {
                route: "/org/b.git".to_owned(),
                last_proven_restore_unix: Some(1_000),
                has_retained_previous_archive: true,
            },
            RestoreDrillCandidate {
                route: "/org/a.git".to_owned(),
                last_proven_restore_unix: Some(1_000),
                has_retained_previous_archive: true,
            },
        ];
        assert_eq!(
            choose_next_restore_drill_target(&proven).unwrap().route,
            "/org/a.git"
        );

        // Simulated 3-run rotation visits every repository before repeating.
        let mut ring = vec![
            RestoreDrillCandidate {
                route: "/org/a.git".to_owned(),
                last_proven_restore_unix: None,
                has_retained_previous_archive: false,
            },
            RestoreDrillCandidate {
                route: "/org/b.git".to_owned(),
                last_proven_restore_unix: None,
                has_retained_previous_archive: false,
            },
            RestoreDrillCandidate {
                route: "/org/c.git".to_owned(),
                last_proven_restore_unix: None,
                has_retained_previous_archive: false,
            },
        ];
        let mut order = Vec::new();
        for step in 1_u64..=6 {
            let chosen = choose_next_restore_drill_target(&ring)
                .unwrap()
                .route
                .clone();
            order.push(chosen.clone());
            for item in &mut ring {
                if item.route == chosen {
                    item.last_proven_restore_unix = Some(step * 100);
                }
            }
        }
        assert_eq!(
            order,
            vec![
                "/org/a.git",
                "/org/b.git",
                "/org/c.git",
                "/org/a.git",
                "/org/b.git",
                "/org/c.git"
            ]
        );
    }
}
