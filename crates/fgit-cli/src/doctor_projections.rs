//! Read-only Z-Set IVM projection reconciliation handler for
//! `fg doctor <storage-root> <tenant-id-hex> <repository-id-hex> --check-projections [--json] [--explain]`
//! (`frankengit-fqxs`).
//!
//! Strictly non-mutating (`auto_repaired: false`): verifies stored incremental
//! `sqlmodel-frankensqlite` projection rows and watermark digest against a fresh
//! canonical full recompute across Issues, Pull Requests, Reviews, Notifications,
//! and `GRAPH-007` Coordination.

use std::fmt::Write as _;
use std::path::Path;

use fgit_identity::entitlement::json_quote;
use fgit_node::{
    ForgeViewDomain, ProjectionDoctorReport, RepositoryResolutionInput,
    check_repository_projections_at_storage,
};
use fgit_types::{RepositoryId, RepositoryIncarnationId, TenantId};

/// Stable schema identifier for `fg doctor --check-projections --json`.
pub const REPO_PROJECTIONS_DOCTOR_SCHEMA: &str = "frankengit.repo-projections-doctor.v1";

/// Parses arguments and executes read-only `fg doctor --check-projections`.
/// Returns `(exit_code, primary_output, optional_galaxy_brain_card)`.
///
/// Exit codes:
/// - `0`: initialized and bit-for-bit matched with canonical authority, or cleanly uninitialized
/// - `1`: projection drift / digest mismatch detected (re-sync or rebuild required)
/// - `2`: usage or repository-open/authority refusal
#[must_use]
pub fn run_repo_doctor_projections_cli(
    arguments: &[String],
    as_json: bool,
    explain: bool,
) -> (u8, String, Option<String>) {
    let mut positional: Vec<&str> = Vec::new();
    let mut expected_incarnation: Option<&str> = None;
    let mut idx = 1usize;
    while idx < arguments.len() {
        let arg = arguments[idx].as_str();
        match arg {
            "--check-projections" | "--json" => {
                idx += 1;
            }
            "--expected-incarnation" => {
                let Some(val) = arguments.get(idx + 1) else {
                    return usage_error(as_json, "missing value for --expected-incarnation");
                };
                expected_incarnation = Some(val.as_str());
                idx += 2;
            }
            other if other.starts_with('-') => {
                return usage_error(as_json, &format!("unknown flag {other}"));
            }
            pos => {
                positional.push(pos);
                idx += 1;
            }
        }
    }
    if positional.len() != 3 {
        return usage_error(
            as_json,
            "usage: fg doctor <storage-root> <tenant-id-hex> <repository-id-hex> --check-projections [--expected-incarnation <hex>] [--json] [--explain]",
        );
    }

    let storage_root = Path::new(positional[0]);
    let Ok(tenant_id) = TenantId::from_hex(positional[1]) else {
        return usage_error(as_json, "invalid tenant-id-hex");
    };
    let Ok(repository_id) = RepositoryId::from_hex(positional[2]) else {
        return usage_error(as_json, "invalid repository-id-hex");
    };
    let resolution = match expected_incarnation {
        Some(raw) => match RepositoryIncarnationId::from_hex(raw) {
            Ok(inc) => Some(RepositoryResolutionInput::CacheEntry(inc)),
            Err(_) => return usage_error(as_json, "invalid --expected-incarnation hex"),
        },
        None => None,
    };

    match check_repository_projections_at_storage(
        storage_root,
        tenant_id,
        repository_id,
        resolution,
    ) {
        Ok(report) => {
            let matched_or_uninit = match &report.reconciliation {
                Some(rec) => rec.matched && rec.authority_head == report.canonical_head,
                None => true,
            };
            let exit_code = u8::from(!matched_or_uninit);
            let body = if as_json {
                render_projections_json(&report)
            } else {
                render_projections_human(&report)
            };
            let card = if explain {
                Some(if as_json {
                    report.card.to_canonical_json()
                } else {
                    report.card.render_unicode_box()
                })
            } else {
                None
            };
            (exit_code, body, card)
        }
        Err(err) => {
            let body = if as_json {
                format!(
                    "{{\"schema\":{},\"status\":\"refused\",\"auto_repaired\":false,\"error\":{}}}",
                    json_quote(REPO_PROJECTIONS_DOCTOR_SCHEMA),
                    json_quote(&err),
                )
            } else {
                format!("fg: doctor --check-projections refused: {err}\n")
            };
            (2, body, None)
        }
    }
}

fn usage_error(as_json: bool, msg: &str) -> (u8, String, Option<String>) {
    let body = if as_json {
        format!(
            "{{\"schema\":{},\"status\":\"usage_error\",\"auto_repaired\":false,\"error\":{}}}",
            json_quote(REPO_PROJECTIONS_DOCTOR_SCHEMA),
            json_quote(msg),
        )
    } else {
        format!("fg: {msg}\n")
    };
    (2, body, None)
}

/// Renders canonical machine-readable JSON for `fg doctor --check-projections --json`.
#[must_use]
pub fn render_projections_json(report: &ProjectionDoctorReport) -> String {
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        "{{\"schema\":{},\"auto_repaired\":false,\"initialized\":{},\"canonical_head\":{},\"canonical_head_generation\":{},\"galaxy_brain_card_sha256\":{}",
        json_quote(REPO_PROJECTIONS_DOCTOR_SCHEMA),
        report.initialized,
        json_quote(&report.canonical_head),
        report.canonical_head_generation,
        json_quote(&report.card.card_sha256),
    );
    match &report.reconciliation {
        Some(rec) => {
            let _ = write!(
                out,
                ",\"matched\":{},\"stored_digest\":{},\"canonical_digest\":{},\"stored_rows\":{},\"canonical_rows\":{},\"watermark_position\":{},\"watermark_head\":{},\"schema_generation\":{},\"per_domain_counts\":{{",
                rec.matched,
                json_quote(&rec.stored_digest),
                json_quote(&rec.canonical_digest),
                rec.stored_rows,
                rec.canonical_rows,
                rec.watermark_position,
                json_quote(&rec.authority_head),
                rec.schema_generation,
            );
            for (i, domain) in ForgeViewDomain::ALL.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let cnt = rec.per_domain_counts.get(domain).copied().unwrap_or(0);
                let _ = write!(out, "{}:{cnt}", json_quote(domain.as_str()));
            }
            out.push('}');
        }
        None => {
            out.push_str(",\"matched\":null,\"stored_digest\":null,\"canonical_digest\":null,\"stored_rows\":0,\"canonical_rows\":0,\"watermark_position\":0,\"watermark_head\":null,\"schema_generation\":0,\"per_domain_counts\":{}");
        }
    }
    out.push('}');
    out
}

/// Renders a concise human summary of `fg doctor --check-projections`.
#[must_use]
pub fn render_projections_human(report: &ProjectionDoctorReport) -> String {
    let mut out = String::with_capacity(256);
    if let Some(rec) = &report.reconciliation {
        let _ = writeln!(
            out,
            "ivm_projections: initialized=true; matched={}; stored_rows={}; canonical_rows={}; watermark_position={}; schema_generation={}; auto_repaired=false",
            rec.matched,
            rec.stored_rows,
            rec.canonical_rows,
            rec.watermark_position,
            rec.schema_generation,
        );
        let _ = writeln!(
            out,
            "  stored_digest={} canonical_digest={}",
            rec.stored_digest, rec.canonical_digest
        );
        for domain in ForgeViewDomain::ALL {
            let cnt = rec.per_domain_counts.get(&domain).copied().unwrap_or(0);
            let _ = writeln!(out, "  domain {}: {} rows", domain.as_str(), cnt);
        }
    } else {
        let _ = writeln!(
            out,
            "ivm_projections: initialized=false; canonical_head={}; canonical_head_generation={}; auto_repaired=false",
            report.canonical_head, report.canonical_head_generation,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_node::{NodeConfig, OneNode};
    use fgit_types::GitHashAlgorithm;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static PROJ_CLI_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn doctor_check_projections_cli_read_only_json_and_explain_card_sha1_and_sha256() {
        let tenant_hex = "11111111111111111111111111111111";
        let repo_hex = "22222222222222222222222222222222";
        let tenant = TenantId::from_hex(tenant_hex).unwrap();
        let repo = RepositoryId::from_hex(repo_hex).unwrap();
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let dir = std::env::temp_dir().join(format!(
                "fg-cli-proj-{}-{}-{}",
                format.as_str(),
                std::process::id(),
                PROJ_CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            let config = NodeConfig::new(dir.clone(), tenant, repo).with_object_format(format);
            let (node, _) = OneNode::init(config).unwrap();
            let _ = node.shutdown();

            let args = vec![
                "doctor".to_owned(),
                dir.to_string_lossy().into_owned(),
                tenant_hex.to_owned(),
                repo_hex.to_owned(),
                "--check-projections".to_owned(),
                "--json".to_owned(),
            ];
            let (code, body, card) = run_repo_doctor_projections_cli(&args, true, true);
            assert_eq!(code, 0, "body={body}");
            assert!(body.contains(REPO_PROJECTIONS_DOCTOR_SCHEMA));
            assert!(body.contains("\"auto_repaired\":false"));
            assert!(body.contains("\"initialized\":false"));
            let card_json = card.expect("explain card emitted");
            assert!(card_json.contains("\"posterior_core\""));
            assert!(!dir.join("projections").join("ivm_forge.fsqlite").exists());
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
