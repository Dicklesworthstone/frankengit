//! Native canonical JSON finding output for repository `fg doctor`
//! (`frankengit-ighk`, FG-051b).
//!
//! Emits a stable, machine-verifiable JSON envelope (`frankengit.repo-doctor.v1`)
//! directly from production `fg doctor` execution so harnesses and operators
//! consume real native findings rather than scraping human stdout. Read-only
//! invocations strictly emit `auto_repaired: false` and redact all secret token
//! patterns before serialization.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use fgit_identity::entitlement::json_quote;
use fgit_node::{
    DerivedProjectionHealth, DoctorReport, Grade, JointBudgetLedgerRecovery, ServiceClass,
};
use fgit_policy::degradation::{
    AllowedServiceMode, DegradationDecisionReceipt, DegradationPolicy, DeploymentProfile,
    FailureClass, ForbiddenBehavior, ServiceAction,
};

use crate::{CliOutcome, CliRefusal, run};

/// Stable schema identifier for repository `fg doctor --json` output.
pub const REPO_DOCTOR_JSON_SCHEMA: &str = "frankengit.repo-doctor.v1";

/// Human-readable usage text for `fg doctor --help`.
pub const REPO_DOCTOR_USAGE: &str = "\
usage:
  fg doctor <storage-root> <tenant-id-hex> <repository-id-hex> [sample-oid]
            [--expected-incarnation <hex>] [--joint-budget] [--repair-joint-budget]
            [--check-coherence] [--explain] [--json]
  fg doctor --installation <config-dir> [--json]

Inspects canonical repository authority head, optional sampled Git object integrity
(SHA-1 or SHA-256), incarnation binding, joint-budget ledger conservation, and
(--check-coherence) finite cellular sheaf H^1 gluing across all eight subsystem covers.
Read-only by default (auto_repaired=false); `--repair-joint-budget` is explicit opt-in.";

const REPO_DOCTOR_NON_CLAIM: &str = "Single-node local repository inspection against canonical authority and sampled local object custody; does not prove distributed consensus or uninspected object completeness.";

/// Structured native finding entry emitted inside `frankengit.repo-doctor.v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepoDoctorFinding {
    pub code: &'static str,
    pub domain: &'static str,
    pub severity: &'static str,
    pub claim_class: &'static str,
    pub observed_basis: String,
    pub auto_repaired: bool,
    pub remediation: &'static str,
    pub non_claim: &'static str,
    pub passed: bool,
}

impl RepoDoctorFinding {
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"code\":{},\"domain\":{},\"severity\":{},\"claim_class\":{},\"observed_basis\":{},\"auto_repaired\":{},\"remediation\":{},\"non_claim\":{},\"passed\":{}}}",
            json_quote(self.code),
            json_quote(self.domain),
            json_quote(self.severity),
            json_quote(self.claim_class),
            json_quote(&redact_doctor_secrets(&self.observed_basis)),
            self.auto_repaired,
            json_quote(self.remediation),
            json_quote(self.non_claim),
            self.passed,
        )
    }
}

/// Redacts credential/token patterns (`fg_pat_*`, `fg_setup_*`, `Bearer <tok>`,
/// `token=<tok>`, `secret=<tok>`, `password=<tok>`) so repository doctor JSON
/// output never discloses operator or cross-principal secrets.
#[must_use]
pub fn redact_doctor_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if let Some(prefix) = matching_secret_prefix(&bytes[i..]) {
            if matches!(prefix, b"fg_pat_" | b"fg_setup_") {
                out.push_str("[REDACTED]");
                i += prefix.len();
                while i < len && is_token_byte(bytes[i]) {
                    i += 1;
                }
                continue;
            }
            if prefix.eq_ignore_ascii_case(b"Bearer ") {
                out.push_str("Bearer [REDACTED]");
                i += prefix.len();
                while i < len && bytes[i] == b' ' {
                    i += 1;
                }
                while i < len && is_token_byte(bytes[i]) {
                    i += 1;
                }
                continue;
            }
            // Key=value forms: keep key name, redact secret value.
            let prefix_str = std::str::from_utf8(prefix).unwrap_or("");
            out.push_str(prefix_str);
            out.push_str("[REDACTED]");
            i += prefix.len();
            while i < len && is_token_byte(bytes[i]) {
                i += 1;
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn matching_secret_prefix(slice: &[u8]) -> Option<&'static [u8]> {
    for prefix in [
        b"fg_pat_".as_slice(),
        b"fg_setup_".as_slice(),
        b"token=".as_slice(),
        b"secret=".as_slice(),
        b"password=".as_slice(),
    ] {
        if slice.starts_with(prefix) {
            return Some(prefix);
        }
    }
    if slice.len() >= 7 && slice[..7].eq_ignore_ascii_case(b"Bearer ") {
        return Some(b"Bearer ");
    }
    None
}

const fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+' | b'/' | b'=')
}

/// Executes `fg doctor ... --json` (excluding `--installation`) and returns
/// `(exit_code, canonical_json)`.
#[must_use]
pub fn run_repo_doctor_json(arguments: &[String]) -> (u8, String) {
    let mut json_count = 0usize;
    let mut filtered = Vec::with_capacity(arguments.len());
    for arg in arguments {
        if arg == "--json" {
            json_count += 1;
        } else {
            filtered.push(arg.clone());
        }
    }
    if json_count > 1 {
        return (2, render_repo_doctor_refusal_json(&CliRefusal::Usage));
    }
    let storage_root = filtered
        .get(1)
        .filter(|arg| !arg.starts_with('-'))
        .map(Path::new);
    match run(&filtered) {
        Ok(outcome) => render_repo_doctor_outcome_json_with_root(&outcome, storage_root),
        Err(refusal) => {
            let exit_code = refusal_exit_code(&refusal);
            (exit_code, render_repo_doctor_refusal_json(&refusal))
        }
    }
}

/// Renders a successful `CliOutcome::Doctor*` variant into `(exit_code, json)`.
#[must_use]
pub fn render_repo_doctor_outcome_json(outcome: &CliOutcome) -> (u8, String) {
    render_repo_doctor_outcome_json_with_root(outcome, None)
}

fn cold_index_skipped_paths_finding(storage_root: &Path) -> Option<RepoDoctorFinding> {
    const MAX_MANIFESTS: usize = 64;
    const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
    let store_dir = storage_root.join("derived-index-store");
    let entries = fs::read_dir(&store_dir).ok()?;
    let mut manifests_checked = 0usize;
    let mut total_oversized = 0usize;
    let mut total_decl_limit = 0usize;
    let mut manifest_names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with("cold_manifest_") && name.ends_with(".json"))
        .collect();
    manifest_names.sort();
    for name in manifest_names.into_iter().take(MAX_MANIFESTS) {
        let path = store_dir.join(&name);
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
            continue;
        }
        let Ok(body) = fs::read_to_string(&path) else {
            continue;
        };
        manifests_checked += 1;
        total_oversized += body.matches("\"skipped_oversized_blob\"").count();
        total_decl_limit += body.matches("\"skipped_declaration_limit\"").count();
    }
    let total_skipped = total_oversized + total_decl_limit;
    if total_skipped == 0 {
        return None;
    }
    Some(RepoDoctorFinding {
        code: "FG_DOCTOR_COLD_INDEX_SKIPPED_PATHS",
        domain: "cold_index_provenance",
        severity: "info",
        claim_class: "CLAIM-006",
        observed_basis: format!(
            "sharded cold index manifests inspected={manifests_checked}; skipped_paths={total_skipped} (skipped_oversized_blob={total_oversized}; skipped_declaration_limit={total_decl_limit}); excluded paths are NOT silently pretended indexed"
        ),
        auto_repaired: false,
        remediation: "Inspect the persisted derived-index-store/cold_manifest_*.json skipped_paths provenance or raise --max-file-bytes within configured bounds if desired.",
        non_claim: "Skipped paths are explicitly excluded from derived search/symbol coverage and are never silently pretended indexed.",
        passed: true,
    })
}

fn render_repo_doctor_outcome_json_with_root(
    outcome: &CliOutcome,
    storage_root: Option<&Path>,
) -> (u8, String) {
    match outcome {
        CliOutcome::Doctor(report) => {
            let repo_finding = healthy_repo_finding(report);
            let mut findings = vec![repo_finding.clone()];
            let (degradation, mut top_basis) = match report.derived_projection_health() {
                DerivedProjectionHealth::MissingOrWiped {
                    live_index_heads,
                    present_payload_files,
                } => {
                    let receipt = match DegradationPolicy::canonical().evaluate_decision(
                        FailureClass::ProjectionGenerationLost,
                        DeploymentProfile::Embedded,
                        ServiceAction::Allowed(
                            AllowedServiceMode::RebuildFromCanonicalWithDegradedFreshness,
                        ),
                    ) {
                        Ok(r) | Err(r) => r,
                    };
                    let derived_finding = RepoDoctorFinding {
                        code: "FG_DOCTOR_DERIVED_PROJECTION_MISSING",
                        domain: "derived_projection",
                        severity: "warn",
                        claim_class: "CLAIM-006",
                        observed_basis: format!(
                            "canonical authority healthy; derived projection missing/wiped (live_index_heads={live_index_heads}; present_payload_files={present_payload_files}; degradation_mode={})",
                            receipt.degradation_mode,
                        ),
                        auto_repaired: false,
                        remediation: "Rebuild derived lexical/symbol projections from canonical storage (`fg index build` / `fg symbol-index build`); canonical state is intact.",
                        non_claim: REPO_DOCTOR_NON_CLAIM,
                        passed: false,
                    };
                    let combined = format!(
                        "{}; {}",
                        repo_finding.observed_basis, derived_finding.observed_basis
                    );
                    findings.push(derived_finding);
                    (Some(receipt), combined)
                }
                DerivedProjectionHealth::Healthy { .. } | DerivedProjectionHealth::Unbuilt => {
                    (None, repo_finding.observed_basis.clone())
                }
            };
            if let Some(ckpt_finding) = outcome_checkpoint_finding(report) {
                top_basis = format!("{top_basis}; {}", ckpt_finding.observed_basis);
                findings.push(ckpt_finding);
            }
            if let Some(root) = storage_root
                && let Some(cold_finding) = cold_index_skipped_paths_finding(root)
            {
                top_basis = format!("{top_basis}; {}", cold_finding.observed_basis);
                findings.push(cold_finding);
            }
            let json = render_envelope(&EnvelopeParams {
                overall_status: "ok",
                code: repo_finding.code,
                severity: repo_finding.severity,
                observed_basis: &top_basis,
                auto_repaired: false,
                remediation: repo_finding.remediation,
                report: Some(report),
                include_joint_budget: false,
                recovery_status: None,
                degradation,
                findings: &findings,
            });
            (0, json)
        }
        CliOutcome::DoctorWithJointBudget(report) => {
            let repo_finding = healthy_repo_finding(report);
            let jb = report.joint_budget();
            let jb_ok = jb.pool_conserved && !jb.closed;
            let jb_finding = RepoDoctorFinding {
                code: if jb_ok {
                    "FG_DOCTOR_JOINT_BUDGET_HEALTHY"
                } else {
                    "FG_DOCTOR_JOINT_BUDGET_UNHEALTHY"
                },
                domain: "joint_budget",
                severity: if jb_ok { "info" } else { "high" },
                claim_class: "CLAIM-006",
                observed_basis: format!(
                    "pool_conserved={}; closed={}; slots={}/{}; outstanding={}; queued={}",
                    jb.pool_conserved,
                    jb.closed,
                    jb.available_capacity.get(Grade::FailureDomainSlots),
                    jb.total_capacity.get(Grade::FailureDomainSlots),
                    jb.total_outstanding_permits,
                    jb.total_queued_waiters,
                ),
                auto_repaired: false,
                remediation: if jb_ok {
                    "None required; joint-budget conservation holds."
                } else {
                    "Run `fg doctor <storage-root> <tenant> <repo> --repair-joint-budget` explicitly after inspecting the finding."
                },
                non_claim: REPO_DOCTOR_NON_CLAIM,
                passed: jb_ok,
            };
            let (exit_code, overall, top_code, top_sev, top_rem) = if jb_ok {
                (
                    0_u8,
                    "ok",
                    "FG_DOCTOR_REPO_HEALTHY",
                    "info",
                    "None required; canonical authority and joint-budget ledger are healthy.",
                )
            } else {
                (
                    1_u8,
                    "failed",
                    "FG_DOCTOR_JOINT_BUDGET_UNHEALTHY",
                    "high",
                    jb_finding.remediation,
                )
            };
            let top_basis = format!(
                "{}; {}",
                repo_finding.observed_basis, jb_finding.observed_basis
            );
            let findings = [repo_finding, jb_finding];
            let json = render_envelope(&EnvelopeParams {
                overall_status: overall,
                code: top_code,
                severity: top_sev,
                observed_basis: &top_basis,
                auto_repaired: false,
                remediation: top_rem,
                report: Some(report),
                include_joint_budget: true,
                recovery_status: None,
                degradation: None,
                findings: &findings,
            });
            (exit_code, json)
        }
        CliOutcome::DoctorWithJointBudgetRecovery { report, recovery } => {
            let repo_finding = healthy_repo_finding(report);
            let (recovery_status, auto_repaired, detail) = match recovery {
                JointBudgetLedgerRecovery::Healthy { .. } => (
                    "healthy",
                    false,
                    "joint-budget ledger was already healthy".to_owned(),
                ),
                JointBudgetLedgerRecovery::Initialized { .. } => (
                    "initialized",
                    false,
                    "initialized missing joint-budget ledger via explicit opt-in".to_owned(),
                ),
                JointBudgetLedgerRecovery::QuarantinedAndRebuilt {
                    quarantine_path, ..
                } => (
                    "quarantined_and_rebuilt",
                    true,
                    format!(
                        "explicit opt-in quarantined damaged ledger to {} and rebuilt conserved ledger",
                        quarantine_path.display()
                    ),
                ),
            };
            let rec_finding = RepoDoctorFinding {
                code: if auto_repaired {
                    "FG_DOCTOR_JOINT_BUDGET_REPAIRED"
                } else {
                    "FG_DOCTOR_JOINT_BUDGET_HEALTHY"
                },
                domain: "joint_budget_recovery",
                severity: "info",
                claim_class: "CLAIM-006",
                observed_basis: detail,
                auto_repaired,
                remediation: "Inspect quarantined file if present and verify steady-state conservation with `--joint-budget`.",
                non_claim: REPO_DOCTOR_NON_CLAIM,
                passed: true,
            };
            let top_basis = format!(
                "{}; {}",
                repo_finding.observed_basis, rec_finding.observed_basis
            );
            let findings = [repo_finding, rec_finding];
            let json = render_envelope(&EnvelopeParams {
                overall_status: "ok",
                code: findings[1].code,
                severity: "info",
                observed_basis: &top_basis,
                auto_repaired,
                remediation: findings[1].remediation,
                report: Some(report),
                include_joint_budget: true,
                recovery_status: Some(recovery_status),
                degradation: None,
                findings: &findings,
            });
            (0, json)
        }
        CliOutcome::DoctorCoherence(report) => {
            let exit_code = u8::from(!report.h1_trivial);
            (exit_code, report.to_json())
        }
        other => {
            let finding = RepoDoctorFinding {
                code: "FG_DOCTOR_UNEXPECTED_OUTCOME",
                domain: "repository_doctor",
                severity: "high",
                claim_class: "CLAIM-006",
                observed_basis: format!("unexpected non-doctor CLI outcome: {other:?}"),
                auto_repaired: false,
                remediation: "Invoke `fg doctor <storage-root> <tenant> <repo> [--json]`.",
                non_claim: REPO_DOCTOR_NON_CLAIM,
                passed: false,
            };
            let json = render_envelope(&EnvelopeParams {
                overall_status: "failed",
                code: finding.code,
                severity: finding.severity,
                observed_basis: &finding.observed_basis,
                auto_repaired: false,
                remediation: finding.remediation,
                report: None,
                include_joint_budget: false,
                recovery_status: None,
                degradation: None,
                findings: std::slice::from_ref(&finding),
            });
            (2, json)
        }
    }
}

/// Renders a typed `CliRefusal` from `fg doctor` into canonical native JSON.
#[must_use]
pub fn render_repo_doctor_refusal_json(refusal: &CliRefusal) -> String {
    let raw_message = redact_doctor_secrets(&refusal.to_string());
    let (code, domain, severity, remediation) = classify_refusal(refusal, &raw_message);
    let degradation = evaluate_embedded_refusal_degradation(code, &raw_message);
    let finding = RepoDoctorFinding {
        code,
        domain,
        severity,
        claim_class: "CLAIM-006",
        observed_basis: raw_message,
        auto_repaired: false,
        remediation,
        non_claim: REPO_DOCTOR_NON_CLAIM,
        passed: false,
    };
    render_envelope(&EnvelopeParams {
        overall_status: "failed",
        code: finding.code,
        severity: finding.severity,
        observed_basis: &finding.observed_basis,
        auto_repaired: false,
        remediation: finding.remediation,
        report: None,
        include_joint_budget: false,
        recovery_status: None,
        degradation,
        findings: std::slice::from_ref(&finding),
    })
}

/// Evaluates embedded CLI doctor refusals through [`DegradationPolicy`] so
/// every operator refusal carries structured `degradation_mode`,
/// `allowed_operations`, and `refused_operation` fields.
#[must_use]
pub fn evaluate_embedded_refusal_degradation(
    code: &str,
    message: &str,
) -> Option<DegradationDecisionReceipt> {
    let policy = DegradationPolicy::canonical();
    let lower = message.to_ascii_lowercase();
    let (class, action) = match code {
        "FG_DOCTOR_AUTHORITY_UNAVAILABLE_OR_CORRUPT" => (
            FailureClass::AuthorityUnavailable,
            ServiceAction::Forbidden(ForbiddenBehavior::CanonicalMutation),
        ),
        "FG_DOCTOR_HIGHER_UNRESOLVED_ROOT" => (
            FailureClass::HigherAcknowledgedRootUnresolved,
            ServiceAction::Forbidden(ForbiddenBehavior::SilentRollbackToOlderRoot),
        ),
        "FG_DOCTOR_OBJECT_CORRUPT_OR_MISSING" => (
            FailureClass::ObjectPlacementCorrupt,
            ServiceAction::Forbidden(ForbiddenBehavior::ServeOrAdmitCorruptObject),
        ),
        "FG_DOCTOR_NODE_REFUSAL"
            if lower.contains("cas")
                || lower.contains("predecessor")
                || lower.contains("conflict") =>
        {
            (
                FailureClass::CasLoss,
                ServiceAction::Forbidden(ForbiddenBehavior::UncommittedVisibilityOrSealRewrite),
            )
        }
        "FG_DOCTOR_NODE_REFUSAL" if lower.contains("semantic") || lower.contains("refinement") => (
            FailureClass::SemanticRefinementUnavailable,
            ServiceAction::Allowed(
                AllowedServiceMode::ConservativeConflictOrRetryUnchangedCorrectness,
            ),
        ),
        _ => return None,
    };
    Some(
        match policy.evaluate_decision(class, DeploymentProfile::Embedded, action) {
            Ok(receipt) | Err(receipt) => receipt,
        },
    )
}

fn healthy_repo_finding(report: &DoctorReport) -> RepoDoctorFinding {
    let generation = report.authority_head().receipt().generation().get();
    let sample_part = report
        .sampled_object()
        .map_or_else(String::new, |id| format!("; verified_object_sample={id}"));
    RepoDoctorFinding {
        code: "FG_DOCTOR_REPO_HEALTHY",
        domain: "repository_authority",
        severity: "info",
        claim_class: "CLAIM-006",
        observed_basis: format!(
            "authenticated authority head at generation={generation}; repository_incarnation={}; object_format={}{sample_part}",
            report.repository_incarnation_id(),
            report.object_format().as_str(),
        ),
        auto_repaired: false,
        remediation: "None required; canonical authority head verified cleanly.",
        non_claim: REPO_DOCTOR_NON_CLAIM,
        passed: true,
    }
}

const fn refusal_exit_code(refusal: &CliRefusal) -> u8 {
    match refusal {
        CliRefusal::Usage
        | CliRefusal::Tenant(_)
        | CliRefusal::Repository(_)
        | CliRefusal::RepositoryIncarnation(_)
        | CliRefusal::Principal(_)
        | CliRefusal::Object(_) => 2,
        _ => 1,
    }
}

fn classify_refusal(
    refusal: &CliRefusal,
    message: &str,
) -> (&'static str, &'static str, &'static str, &'static str) {
    match refusal {
        CliRefusal::Usage => (
            "FG_DOCTOR_USAGE_ERROR",
            "cli_usage",
            "high",
            "Run `fg doctor --help` and supply `<storage-root> <tenant> <repo>` or `--installation <config-dir>`.",
        ),
        CliRefusal::SampleObjectFormat { .. } => (
            "FG_DOCTOR_SAMPLE_FORMAT_MISMATCH",
            "object_domain",
            "high",
            "Supply a sample object ID in the repository's permanent SHA-1 (40 hex) or SHA-256 (64 hex) domain.",
        ),
        CliRefusal::Object(_) => (
            "FG_DOCTOR_INVALID_OBJECT_ID",
            "object_domain",
            "high",
            "Supply a canonical lowercase hexadecimal Git object ID (40 chars for SHA-1 or 64 chars for SHA-256).",
        ),
        CliRefusal::Tenant(_)
        | CliRefusal::Repository(_)
        | CliRefusal::RepositoryIncarnation(_)
        | CliRefusal::Principal(_) => (
            "FG_DOCTOR_INVALID_IDENTITY",
            "identity_parsing",
            "high",
            "Supply canonical lowercase 32-hex tenant/repository/principal/incarnation identifiers.",
        ),
        CliRefusal::JointBudgetRecovery(_) | CliRefusal::JointBudgetRecoveryCleanup { .. } => (
            "FG_DOCTOR_JOINT_BUDGET_RECOVERY_REFUSED",
            "joint_budget_recovery",
            "critical",
            "Inspect maintenance directory permissions and quarantine files before retrying `--repair-joint-budget`.",
        ),
        _ => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("incarnation") {
                (
                    "FG_DOCTOR_INCARNATION_MISMATCH",
                    "repository_incarnation",
                    "critical",
                    "Verify the target repository incarnation matches the expected repository custody lineage.",
                )
            } else if lower.contains("unresolved")
                || lower.contains("rollback")
                || lower.contains("stale head")
                || lower.contains("higher")
            {
                (
                    "FG_DOCTOR_HIGHER_UNRESOLVED_ROOT",
                    "authority_continuity",
                    "critical",
                    "Do not roll back to an older root; restore missing higher-generation authority/object custody from verified backups.",
                )
            } else if lower.contains("object")
                || lower.contains("digest")
                || lower.contains("checksum")
                || lower.contains("inflate")
                || lower.contains("missing canonical")
            {
                (
                    "FG_DOCTOR_OBJECT_CORRUPT_OR_MISSING",
                    "object_integrity",
                    "critical",
                    "Quarantine damaged object custody and recover exact verified bytes via RaptorQ repair or signed backup.",
                )
            } else if lower.contains("authority")
                || lower.contains("sqlite")
                || lower.contains("fsqlite")
                || lower.contains("database")
                || lower.contains("corrupt")
                || lower.contains("genesis")
                || lower.contains("not initialized")
            {
                (
                    "FG_DOCTOR_AUTHORITY_UNAVAILABLE_OR_CORRUPT",
                    "canonical_authority",
                    "critical",
                    "Inspect `authority.fsqlite` integrity and restore canonical authority from a verified backup without mutating corrupt files in place.",
                )
            } else {
                (
                    "FG_DOCTOR_NODE_REFUSAL",
                    "repository_doctor",
                    "critical",
                    "Inspect typed refusal basis and verify local repository storage custody before retrying.",
                )
            }
        }
    }
}

fn outcome_checkpoint_finding(report: &DoctorReport) -> Option<RepoDoctorFinding> {
    let ckpt = report.outcome_checkpoint_health();
    if ckpt.newest_checkpoint_corrupt_or_missing {
        return Some(RepoDoctorFinding {
            code: "FG_DOCTOR_OUTCOME_CHECKPOINT_CORRUPT",
            domain: "outcome_checkpoint",
            severity: "high",
            claim_class: "CLAIM-006",
            observed_basis: format!(
                "newest acknowledged outcome checkpoint evidence is missing or corrupt at head generation {}; uncheckpointed_depth={}; remaining_headroom_before_65536={}",
                ckpt.head_generation,
                ckpt.uncheckpointed_depth,
                ckpt.remaining_headroom_before_65536
            ),
            auto_repaired: false,
            remediation: "Do not silently roll back to an older checkpoint root; restore verified checkpoint/leaf custody from backup or RaptorQ repair before resuming checkpoint publication.",
            non_claim: REPO_DOCTOR_NON_CLAIM,
            passed: false,
        });
    }
    if let Some(refusal_class) = ckpt.backoff_refusal_class {
        return Some(RepoDoctorFinding {
            code: "FG_DOCTOR_OUTCOME_CHECKPOINT_BACKOFF",
            domain: "outcome_checkpoint",
            severity: "warn",
            claim_class: "CLAIM-006",
            observed_basis: format!(
                "auto outcome checkpoint paused/backed off on head_generation={:?} class={} attempts_on_head={} uncheckpointed_depth={} remaining_headroom_before_65536={}",
                ckpt.backoff_head_generation,
                refusal_class.as_str(),
                ckpt.backoff_attempts_on_head,
                ckpt.uncheckpointed_depth,
                ckpt.remaining_headroom_before_65536,
            ),
            auto_repaired: false,
            remediation: "Inspect the refusal class and checkpoint limits/budget; scheduler stays paused on unchanged head without spinning until head advances or fault is cleared.",
            non_claim: REPO_DOCTOR_NON_CLAIM,
            passed: false,
        });
    }
    if ckpt.priority_escalated() {
        return Some(RepoDoctorFinding {
            code: "FG_DOCTOR_OUTCOME_CHECKPOINT_HEADROOM_LOW",
            domain: "outcome_checkpoint",
            severity: "warn",
            claim_class: "CLAIM-006",
            observed_basis: format!(
                "uncheckpointed_depth={} remaining_headroom_before_65536={} debt_age_secs={}",
                ckpt.uncheckpointed_depth, ckpt.remaining_headroom_before_65536, ckpt.debt_age_secs,
            ),
            auto_repaired: false,
            remediation: "Ensure background auto-checkpointing or `fg checkpoint outcomes` completes before uncheckpointed depth reaches 65536.",
            non_claim: REPO_DOCTOR_NON_CLAIM,
            passed: false,
        });
    }
    None
}

struct EnvelopeParams<'a> {
    overall_status: &'a str,
    code: &'a str,
    severity: &'a str,
    observed_basis: &'a str,
    auto_repaired: bool,
    remediation: &'a str,
    report: Option<&'a DoctorReport>,
    include_joint_budget: bool,
    recovery_status: Option<&'a str>,
    degradation: Option<DegradationDecisionReceipt>,
    findings: &'a [RepoDoctorFinding],
}

fn render_envelope(params: &EnvelopeParams<'_>) -> String {
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        "{{\"schema\":{},\"schema_version\":1,\"overall_status\":{},\"code\":{},\"severity\":{},\"claim_class\":\"CLAIM-006\",\"observed_basis\":{},\"auto_repaired\":{},\"remediation\":{},\"non_claim\":{}",
        json_quote(REPO_DOCTOR_JSON_SCHEMA),
        json_quote(params.overall_status),
        json_quote(params.code),
        json_quote(params.severity),
        json_quote(&redact_doctor_secrets(params.observed_basis)),
        params.auto_repaired,
        json_quote(params.remediation),
        json_quote(REPO_DOCTOR_NON_CLAIM),
    );
    if let Some(rep) = params.report {
        let generation = rep.authority_head().receipt().generation().get();
        let inc = rep.repository_incarnation_id().to_string();
        let fmt = rep.object_format().as_str();
        let _ = write!(
            out,
            ",\"generation\":{generation},\"repository_incarnation\":{},\"object_format\":{}",
            json_quote(&inc),
            json_quote(fmt),
        );
        if let Some(sample) = rep.sampled_object() {
            let sample_text = sample.to_string();
            let _ = write!(out, ",\"sampled_object\":{}", json_quote(&sample_text));
        } else {
            out.push_str(",\"sampled_object\":null");
        }
        if params.include_joint_budget {
            let jb = rep.joint_budget();
            let total_refused: u64 = ServiceClass::ALL
                .into_iter()
                .map(|c| jb.class(c).total_refused)
                .sum();
            let _ = write!(
                out,
                ",\"joint_budget\":{{\"pool_conserved\":{},\"closed\":{},\"available_slots\":{},\"total_slots\":{},\"outstanding_permits\":{},\"queued_waiters\":{},\"refused_total\":{total_refused}}}",
                jb.pool_conserved,
                jb.closed,
                jb.available_capacity.get(Grade::FailureDomainSlots),
                jb.total_capacity.get(Grade::FailureDomainSlots),
                jb.total_outstanding_permits,
                jb.total_queued_waiters,
            );
        } else {
            out.push_str(",\"joint_budget\":null");
        }
    } else {
        out.push_str(",\"generation\":null,\"repository_incarnation\":null,\"object_format\":null,\"sampled_object\":null,\"joint_budget\":null");
    }
    match params.recovery_status {
        Some(status) => {
            let _ = write!(out, ",\"recovery_status\":{}", json_quote(status));
        }
        None => out.push_str(",\"recovery_status\":null"),
    }
    if let Some(rep) = params.report {
        let _ = write!(
            out,
            ",\"derived_projection_status\":{}",
            json_quote(rep.derived_projection_health().tag())
        );
        let ckpt = rep.outcome_checkpoint_health();
        let last_gen = ckpt
            .last_checkpoint_generation
            .map_or_else(|| "null".to_owned(), |n| n.to_string());
        let backoff_gen = ckpt
            .backoff_head_generation
            .map_or_else(|| "null".to_owned(), |n| n.to_string());
        let backoff_class = ckpt
            .backoff_refusal_class
            .map_or_else(|| "null".to_owned(), |c| json_quote(c.as_str()));
        let last_pub_gen = ckpt
            .last_published_head_generation
            .map_or_else(|| "null".to_owned(), |n| n.to_string());
        let _ = write!(
            out,
            ",\"outcome_checkpoint\":{{\"latest_decision_sequence\":{},\"last_checkpoint_sequence\":{},\"last_checkpoint_generation\":{last_gen},\"uncheckpointed_depth\":{},\"remaining_headroom_before_65536\":{},\"newest_checkpoint_corrupt_or_missing\":{},\"debt_age_secs\":{},\"backoff_head_generation\":{backoff_gen},\"backoff_refusal_class\":{backoff_class},\"backoff_attempts_on_head\":{},\"backoff_next_retry_ms\":{},\"auto_checkpoints_published\":{},\"last_published_head_generation\":{last_pub_gen},\"cas_conflicts_yielded\":{},\"priority_escalated\":{}}}",
            ckpt.latest_decision_sequence,
            ckpt.last_checkpoint_sequence,
            ckpt.uncheckpointed_depth,
            ckpt.remaining_headroom_before_65536,
            ckpt.newest_checkpoint_corrupt_or_missing,
            ckpt.debt_age_secs,
            ckpt.backoff_attempts_on_head,
            ckpt.backoff_next_retry_ms,
            ckpt.auto_checkpoints_published,
            ckpt.cas_conflicts_yielded,
            ckpt.priority_escalated(),
        );
    } else {
        out.push_str(",\"derived_projection_status\":null,\"outcome_checkpoint\":null");
    }
    match params.degradation {
        Some(receipt) => {
            let _ = write!(
                out,
                ",\"degradation\":{{{}}},\"degradation_mode\":{}",
                receipt.to_json_fields(),
                json_quote(receipt.degradation_mode.tag()),
            );
        }
        None => {
            out.push_str(",\"degradation\":null,\"degradation_mode\":null");
        }
    }
    out.push_str(",\"findings\":[");
    for (idx, finding) in params.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&finding.to_json());
    }
    out.push_str("]}");
    out
}

/// Executes `fg doctor ... --check-coherence [--json] [--explain]` and returns
/// `(exit_code, primary_output, optional_galaxy_brain_card)`.
#[must_use]
pub fn run_repo_doctor_coherence_cli(
    arguments: &[String],
    as_json: bool,
    explain: bool,
) -> (u8, String, Option<String>) {
    let mut json_count = 0usize;
    let mut filtered = Vec::with_capacity(arguments.len());
    for arg in arguments {
        if arg == "--json" {
            json_count += 1;
        } else {
            filtered.push(arg.clone());
        }
    }
    if json_count > 1 {
        let out = if as_json {
            render_repo_doctor_refusal_json(&CliRefusal::Usage)
        } else {
            format!("{}", CliRefusal::Usage)
        };
        return (2, out, None);
    }
    match run(&filtered) {
        Ok(CliOutcome::DoctorCoherence(report)) => {
            let exit_code = u8::from(!report.h1_trivial);
            let body = if as_json {
                report.to_json()
            } else {
                render_coherence_human(&report)
            };
            let card = if explain {
                report
                    .to_galaxy_brain_card("fg-doctor-coherence", "")
                    .ok()
                    .map(|c| {
                        if as_json {
                            c.to_canonical_json()
                        } else {
                            c.render_unicode_box()
                        }
                    })
            } else {
                None
            };
            (exit_code, body, card)
        }
        Ok(other) => {
            let (code, json) = render_repo_doctor_outcome_json(&other);
            (code, json, None)
        }
        Err(refusal) => {
            let exit_code = refusal_exit_code(&refusal);
            let body = if as_json {
                render_repo_doctor_refusal_json(&refusal)
            } else {
                format!("{refusal}")
            };
            (exit_code, body, None)
        }
    }
}

/// Renders a human-readable summary of a cellular sheaf coherence report.
#[must_use]
pub fn render_coherence_human(report: &fgit_evidence::sheaf_coherence::CoherenceReport) -> String {
    let mut out = String::with_capacity(512);
    let _ = writeln!(
        out,
        "sheaf_coherence: h1_trivial={}; h1_obstruction_rank={}; object_format={}; generation={}; auto_repaired={}",
        report.h1_trivial,
        report.h1_obstruction_rank,
        report.object_format,
        report
            .canonical_generation
            .map_or_else(|| "none".to_owned(), |g| g.to_string()),
        report.auto_repaired,
    );
    for (cover, state) in &report.cover_states {
        let _ = writeln!(out, "  cover {cover}: {state}");
    }
    for obs in &report.obstructions {
        let _ = writeln!(
            out,
            "  obstruction [{} / {}]: {} ({})",
            obs.class,
            obs.class.severity(),
            obs.overlap_label,
            obs.detail
        );
    }
    for step in &report.repair_plan.steps {
        let _ = writeln!(
            out,
            "  repair_step {}: [{}] {} -- {}",
            step.order, step.phase, step.target_cover, step.command_hint
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_evidence::sheaf_coherence::SHEAF_COHERENCE_SCHEMA;
    use fgit_types::GitHashAlgorithm;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COHERENCE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn doctor_check_coherence_cli_handles_healthy_missing_authority_and_explain_card() {
        let tenant = "11111111111111111111111111111111";
        let repo = "22222222222222222222222222222222";
        for fmt in ["sha1", "sha256"] {
            let base = std::env::temp_dir().join(format!(
                "fg-cli-coherence-{fmt}-{}-{}",
                std::process::id(),
                COHERENCE_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&base).expect("create temp dir");
            let root_str = base.to_string_lossy().into_owned();

            // 1. Missing authority.fsqlite -> exit 1, unobserved_cover, recommends_full_fsck=true, ObstructionWitness card!
            let missing_args = vec![
                "doctor".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                "--check-coherence".to_owned(),
                "--json".to_owned(),
            ];
            let (code, body, card) = run_repo_doctor_coherence_cli(&missing_args, true, true);
            assert_eq!(code, 1);
            assert!(body.contains(SHEAF_COHERENCE_SCHEMA));
            assert!(body.contains("\"h1_trivial\":false"));
            assert!(body.contains("\"class\":\"unobserved_cover\""));
            assert!(body.contains("\"recommends_full_fsck\":true"));
            assert!(body.contains("\"auto_repaired\":false"));
            let card_json = card.expect("obstruction_witness galaxy-brain card");
            assert!(card_json.contains("\"card_kind\":\"obstruction_witness\""));

            // 2. Initialize real repository -> H^1 == 0, exit 0, auto_repaired=false.
            let init_args = vec![
                "init".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                fmt.to_owned(),
            ];
            run(&init_args).expect("init repo");
            let (ok_code, ok_body, ok_card) =
                run_repo_doctor_coherence_cli(&missing_args, true, true);
            assert_eq!(ok_code, 0, "expected coherent H^1==0, got {ok_body}");
            assert!(ok_body.contains("\"h1_trivial\":true"));
            assert!(ok_body.contains(&format!("\"object_format\":\"{fmt}\"")));
            assert!(ok_body.contains("\"auto_repaired\":false"));
            assert!(
                ok_card
                    .expect("explain card")
                    .contains("\"card_kind\":\"obstruction_witness\"")
            );

            // 3. Mutually exclusive flag combination refused with exit 2.
            let bad_args = vec![
                "doctor".to_owned(),
                root_str,
                tenant.to_owned(),
                repo.to_owned(),
                "--check-coherence".to_owned(),
                "--repair-joint-budget".to_owned(),
            ];
            let (bad_code, _, _) = run_repo_doctor_coherence_cli(&bad_args, true, false);
            assert_eq!(bad_code, 2);

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn secret_redaction_strips_pat_setup_bearer_and_kv_tokens() {
        let raw = "refused with fg_pat_alpha_999 and fg_setup_beta_123 Authorization: Bearer tok_xyz token=abc123 password=pw9";
        let redacted = redact_doctor_secrets(raw);
        assert!(!redacted.contains("fg_pat_alpha_999"));
        assert!(!redacted.contains("fg_setup_beta_123"));
        assert!(!redacted.contains("tok_xyz"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("pw9"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn refusal_json_emits_required_schema_and_auto_repaired_false() {
        let json = render_repo_doctor_refusal_json(&CliRefusal::SampleObjectFormat {
            repository: GitHashAlgorithm::Sha1,
            sample: GitHashAlgorithm::Sha256,
        });
        assert!(json.contains("\"schema\":\"frankengit.repo-doctor.v1\""));
        assert!(json.contains("\"overall_status\":\"failed\""));
        assert!(json.contains("\"code\":\"FG_DOCTOR_SAMPLE_FORMAT_MISMATCH\""));
        assert!(json.contains("\"claim_class\":\"CLAIM-006\""));
        assert!(json.contains("\"auto_repaired\":false"));
        assert!(json.contains("\"non_claim\":"));
    }

    #[test]
    fn duplicate_json_flag_is_refused_with_typed_usage_error() {
        let args = vec![
            "doctor".to_owned(),
            "--json".to_owned(),
            "--json".to_owned(),
        ];
        let (code, json) = run_repo_doctor_json(&args);
        assert_eq!(code, 2);
        assert!(json.contains("\"code\":\"FG_DOCTOR_USAGE_ERROR\""));
        assert!(json.contains("\"auto_repaired\":false"));
    }
}
