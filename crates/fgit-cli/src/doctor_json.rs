//! Native canonical JSON finding output for repository `fg doctor`
//! (`frankengit-ighk`, FG-051b).
//!
//! Emits a stable, machine-verifiable JSON envelope (`frankengit.repo-doctor.v1`)
//! directly from production `fg doctor` execution so harnesses and operators
//! consume real native findings rather than scraping human stdout. Read-only
//! invocations strictly emit `auto_repaired: false` and redact all secret token
//! patterns before serialization.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, CardScalar, GalaxyBrainCard, GalaxyBrainCardSpec,
    GalaxyBrainRefusal,
};
use fgit_identity::entitlement::json_quote;
use fgit_node::{
    DerivedProjectionHealth, DoctorReport, Grade, JointBudgetLedgerRecovery, ServiceClass,
};
use fgit_policy::degradation::{
    AllowedServiceMode, DegradationDecisionReceipt, DegradationPolicy, DeploymentProfile,
    FailureClass, ForbiddenBehavior, ServiceAction,
};

use crate::{CliOutcome, CliRefusal, DoctorLatencyDiagnosisReport, run};

/// Stable schema identifier for repository `fg doctor --json` output.
pub const REPO_DOCTOR_JSON_SCHEMA: &str = "frankengit.repo-doctor.v1";

/// Human-readable usage text for `fg doctor --help`.
pub const REPO_DOCTOR_USAGE: &str = "\
usage:
  fg doctor <storage-root> <tenant-id-hex> <repository-id-hex> [sample-oid]
            [--expected-incarnation <hex>] [--allow-open-repair]
            [--joint-budget] [--repair-joint-budget]
            [--check-coherence]
            [--diagnose-latency [--causal-mode scm|associative]
                                [--evidence-ledger <path>]
                                [--outcome push-p99|clone-duration]]
            [--explain] [--json]
  fg doctor --installation <config-dir> [--json]

Inspects canonical repository authority head, bounded database integrity
(`PRAGMA quick_check(16)`), configuration, hidden-ref policy, current ref state
(up to 65536 refs), latest outcomes and object closures (up to 16 batches),
optional sampled Git object integrity (SHA-1 or SHA-256), incarnation binding,
joint-budget ledger conservation, (--check-coherence) finite cellular sheaf H^1
gluing across all eight subsystem covers, and (--diagnose-latency) integer-only
SCM backdoor counterfactual latency diagnosis.
Read-only by default (changes nothing on disk; auto_repaired=false);
`--allow-open-repair` and `--repair-joint-budget` are explicit opt-ins that may
modify files on disk.";

const REPO_DOCTOR_NON_CLAIM: &str = "Single-node local repository inspection against canonical authority, bounded ref/outcome bodies, and sampled local object custody; does not prove distributed consensus, uninspected object completeness, or detect a push that vanished without a trace (which requires a witness outside the store).";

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
        .filter(|name| {
            name.starts_with("cold_manifest_")
                && Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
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

fn storage_features_finding(
    root: &Path,
) -> Option<(
    fgit_object_fabric::local::StorageFeaturesSummary,
    RepoDoctorFinding,
)> {
    let summary = fgit_object_fabric::local::inspect_storage_features_read_only(root).ok()?;
    let list = if summary.features.is_empty() {
        "none".to_owned()
    } else {
        summary
            .features
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>()
            .join(",")
    };
    let finding = RepoDoctorFinding {
        code: "FG_DOCTOR_STORAGE_FEATURES",
        domain: "storage_features",
        severity: "info",
        claim_class: "CLAIM-006",
        observed_basis: format!(
            "storage_features={list}; oldest_supported_release={}; record_present={}",
            summary.oldest_release, summary.record_present
        ),
        auto_repaired: false,
        remediation: if summary.features.is_empty() {
            "Store uses baseline loose storage only; rolling back to older compatible releases works in place."
        } else {
            "Store uses post-baseline storage features; rolling back to a release older than oldest_supported_release requires restoring a pre-upgrade backup."
        },
        non_claim: REPO_DOCTOR_NON_CLAIM,
        passed: true,
    };
    Some((summary, finding))
}

fn render_repo_doctor_outcome_json_with_root(
    outcome: &CliOutcome,
    storage_root: Option<&Path>,
) -> (u8, String) {
    let storage_features_info = storage_root.and_then(storage_features_finding);
    let storage_summary = storage_features_info.as_ref().map(|(s, _)| s);
    match outcome {
        CliOutcome::Doctor(report) => {
            let repo_finding = healthy_repo_finding(report);
            let mut findings = Vec::new();
            let authority_summary =
                append_authority_check_findings(report, &repo_finding, &mut findings);
            let mut top_basis = authority_summary.basis;
            let degradation = match report.derived_projection_health() {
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
                    top_basis = format!("{top_basis}; {}", derived_finding.observed_basis);
                    findings.push(derived_finding);
                    Some(receipt)
                }
                DerivedProjectionHealth::Healthy { .. } | DerivedProjectionHealth::Unbuilt => None,
            };
            if let Some(ckpt_finding) = outcome_checkpoint_finding(report)
                && !findings
                    .iter()
                    .any(|existing| existing.code == ckpt_finding.code)
            {
                top_basis = format!("{top_basis}; {}", ckpt_finding.observed_basis);
                findings.push(ckpt_finding);
            }
            if let Some(root) = storage_root
                && let Some(cold_finding) = cold_index_skipped_paths_finding(root)
            {
                top_basis = format!("{top_basis}; {}", cold_finding.observed_basis);
                findings.push(cold_finding);
            }
            if let Some((_, feat_finding)) = &storage_features_info {
                top_basis = format!("{top_basis}; {}", feat_finding.observed_basis);
                findings.push(feat_finding.clone());
            }
            let json = render_envelope(&EnvelopeParams {
                overall_status: authority_summary.overall_status,
                code: authority_summary.code,
                severity: authority_summary.severity,
                observed_basis: &top_basis,
                auto_repaired: authority_summary.auto_repaired,
                remediation: authority_summary.remediation,
                report: Some(report),
                storage_features: storage_summary,
                include_joint_budget: false,
                recovery_status: None,
                degradation,
                findings: &findings,
            });
            (authority_summary.exit_code, json)
        }
        CliOutcome::DoctorWithJointBudget(report) => {
            let repo_finding = healthy_repo_finding(report);
            let mut findings = Vec::new();
            let authority_summary =
                append_authority_check_findings(report, &repo_finding, &mut findings);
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
            let (exit_code, overall, top_code, top_sev, top_rem) =
                if !report.is_healthy() || report.directory_sync_error().is_some() {
                    (
                        authority_summary.exit_code,
                        authority_summary.overall_status,
                        authority_summary.code,
                        authority_summary.severity,
                        authority_summary.remediation,
                    )
                } else if jb_ok {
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
            let top_basis = format!("{}; {}", authority_summary.basis, jb_finding.observed_basis);
            findings.push(jb_finding);
            if let Some((_, feat_finding)) = &storage_features_info {
                findings.push(feat_finding.clone());
            }
            let json = render_envelope(&EnvelopeParams {
                overall_status: overall,
                code: top_code,
                severity: top_sev,
                observed_basis: &top_basis,
                auto_repaired: authority_summary.auto_repaired,
                remediation: top_rem,
                report: Some(report),
                storage_features: storage_summary,
                include_joint_budget: true,
                recovery_status: None,
                degradation: None,
                findings: &findings,
            });
            (exit_code, json)
        }
        CliOutcome::DoctorWithJointBudgetRecovery { report, recovery } => {
            let repo_finding = healthy_repo_finding(report);
            let mut findings = Vec::new();
            let authority_summary =
                append_authority_check_findings(report, &repo_finding, &mut findings);
            let (recovery_status, jb_repaired, detail) = match recovery {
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
                code: if jb_repaired {
                    "FG_DOCTOR_JOINT_BUDGET_REPAIRED"
                } else {
                    "FG_DOCTOR_JOINT_BUDGET_HEALTHY"
                },
                domain: "joint_budget_recovery",
                severity: "info",
                claim_class: "CLAIM-006",
                observed_basis: detail,
                auto_repaired: jb_repaired,
                remediation: "Inspect quarantined file if present and verify steady-state conservation with `--joint-budget`.",
                non_claim: REPO_DOCTOR_NON_CLAIM,
                passed: true,
            };
            let any_repaired = jb_repaired || authority_summary.auto_repaired;
            let top_basis = format!(
                "{}; {}",
                authority_summary.basis, rec_finding.observed_basis
            );
            let rec_code = rec_finding.code;
            let rec_rem = rec_finding.remediation;
            findings.push(rec_finding);
            if let Some((_, feat_finding)) = &storage_features_info {
                findings.push(feat_finding.clone());
            }
            let (exit_code, overall, top_code, top_sev, top_rem) =
                if !report.is_healthy() || report.directory_sync_error().is_some() {
                    (
                        authority_summary.exit_code,
                        authority_summary.overall_status,
                        authority_summary.code,
                        authority_summary.severity,
                        authority_summary.remediation,
                    )
                } else {
                    (0_u8, "ok", rec_code, "info", rec_rem)
                };
            let json = render_envelope(&EnvelopeParams {
                overall_status: overall,
                code: top_code,
                severity: top_sev,
                observed_basis: &top_basis,
                auto_repaired: any_repaired,
                remediation: top_rem,
                report: Some(report),
                storage_features: storage_summary,
                include_joint_budget: true,
                recovery_status: Some(recovery_status),
                degradation: None,
                findings: &findings,
            });
            (exit_code, json)
        }
        CliOutcome::DoctorCoherence(report) => {
            let exit_code = u8::from(!report.h1_trivial);
            (exit_code, report.to_json())
        }
        CliOutcome::DoctorLatencyDiagnosis(report) => (0, render_latency_diagnosis_json(report)),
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
                storage_features: None,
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
        storage_features: None,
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

struct AuthorityFindingsSummary {
    exit_code: u8,
    overall_status: &'static str,
    code: &'static str,
    severity: &'static str,
    remediation: &'static str,
    auto_repaired: bool,
    basis: String,
}

fn append_authority_check_findings(
    report: &DoctorReport,
    repo_finding: &RepoDoctorFinding,
    findings: &mut Vec<RepoDoctorFinding>,
) -> AuthorityFindingsSummary {
    let checks = report.authority_checks();
    let checks_basis = format!(
        "read_only={}; db_integrity={} (bound={}); refs_verified={}/{} (bound={}, bound_hit={}); outcome_batches_verified={} (bound={}, bound_hit={}, reached_genesis={}); object_closures_verified={}; elapsed_ms={}",
        checks.read_only_open,
        if checks.db_integrity_errors.is_empty() {
            "ok"
        } else {
            "failed"
        },
        checks.db_integrity_error_bound,
        checks.refs_verified,
        checks.refs_total,
        checks.refs_bound,
        checks.refs_bound_hit,
        checks.outcome_batches_verified,
        checks.outcome_batches_bound,
        checks.outcome_batches_bound_hit,
        checks.reached_genesis,
        checks.object_closures_verified,
        checks.elapsed_ms,
    );
    let mut top_basis = format!("{}; {checks_basis}", repo_finding.observed_basis);

    if checks.is_healthy() {
        findings.push(repo_finding.clone());
    } else {
        for damage in &checks.damages {
            let finding = RepoDoctorFinding {
                code: damage.stable_code(),
                domain: damage.kind.as_str(),
                severity: "critical",
                claim_class: "CLAIM-006",
                observed_basis: format!(
                    "kind={}; detail={}; affects={}",
                    damage.kind.as_str(),
                    damage.detail,
                    damage.affects()
                ),
                auto_repaired: false,
                remediation: damage.next_step(),
                non_claim: REPO_DOCTOR_NON_CLAIM,
                passed: false,
            };
            top_basis = format!("{top_basis}; {}", finding.observed_basis);
            findings.push(finding);
        }
    }

    if checks.open_repaired_database {
        let detail = checks.open_repair_summary.clone().unwrap_or_else(|| {
            "opening authority.fsqlite applied fsqlite migration repairs".to_owned()
        });
        let repair_finding = RepoDoctorFinding {
            code: "FG_DOCTOR_OPEN_MIGRATION_REPAIRED",
            domain: "canonical_authority",
            severity: "warn",
            claim_class: "CLAIM-006",
            observed_basis: detail,
            auto_repaired: true,
            remediation: "Inspect the preserved `authority.fsqlite.pre-migration-bak` backup and run a fresh read-only `fg doctor` check before serving.",
            non_claim: REPO_DOCTOR_NON_CLAIM,
            passed: true,
        };
        top_basis = format!("{top_basis}; {}", repair_finding.observed_basis);
        findings.push(repair_finding);
    } else if checks.pre_migration_backup_present {
        let backup_desc = checks
            .pre_migration_backup_path
            .as_deref()
            .unwrap_or("authority.fsqlite.pre-migration-bak");
        let backup_finding = RepoDoctorFinding {
            code: "FG_DOCTOR_PRE_MIGRATION_BACKUP_PRESENT",
            domain: "canonical_authority",
            severity: "warn",
            claim_class: "CLAIM-006",
            observed_basis: format!(
                "pre-migration backup present at {backup_desc} from an earlier fsqlite migration repair"
            ),
            auto_repaired: false,
            remediation: "Verify repository state and archive or remove the pre-migration backup once validated.",
            non_claim: REPO_DOCTOR_NON_CLAIM,
            passed: true,
        };
        top_basis = format!("{top_basis}; {}", backup_finding.observed_basis);
        findings.push(backup_finding);
    }

    if checks.unclean_wal_detected {
        let wal_finding = RepoDoctorFinding {
            code: "FG_DOCTOR_UNCLEAN_WAL_UNPROVEN_TAIL",
            domain: "authority_durability",
            severity: "warn",
            claim_class: "CLAIM-006",
            observed_basis: format!(
                "authority.fsqlite-wal has {} uncheckpointed bytes from an unclean stop; doctor cannot prove from inside the store whether the last acknowledged pushes survived a power cut",
                checks.unclean_wal_bytes
            ),
            auto_repaired: false,
            remediation: "Cross-check the last acknowledged push refs against an external witness or client receipt; doctor cannot detect a push that vanished without a trace.",
            non_claim: REPO_DOCTOR_NON_CLAIM,
            passed: true,
        };
        top_basis = format!("{top_basis}; {}", wal_finding.observed_basis);
        findings.push(wal_finding);
    }

    if let Some(layout) = report.root_layout() {
        let layout_name = crate::root_layout_cli_name(layout);
        let summary = crate::root_layout_verified_read_summary(layout);
        let remediation = if layout.admits_ref_state_membership_proof() {
            "Verified blob and ref reads are enabled for this layout; path absence proofs are not implemented yet (tracked by frankengit-prove-path-absence-1cjs4)."
        } else {
            "Repository uses the legacy whole-body layout and cannot serve verified-blob or ref-membership proofs; create a new repository with `fg init <storage-root> <tenant-id> <repository-id> --root-layout ref-merkle-v2` (or `--root-layout authority-object-merkle-v2`)."
        };
        let layout_finding = RepoDoctorFinding {
            code: "FG_DOCTOR_ROOT_LAYOUT",
            domain: "verified_reads",
            severity: "info",
            claim_class: "CLAIM-006",
            observed_basis: format!("root_layout={layout_name}; verified_reads={summary}"),
            auto_repaired: false,
            remediation,
            non_claim: "Path absence is not proven in any layout yet (tracked by frankengit-prove-path-absence-1cjs4); verified-read capability describes what this repository layout can prove against an independently trusted head.",
            passed: true,
        };
        top_basis = format!("{top_basis}; {}", layout_finding.observed_basis);
        findings.push(layout_finding);
    }

    if let Some(dir_sync_err) = report.directory_sync_error() {
        let dir_sync_finding = RepoDoctorFinding {
            code: "FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE",
            domain: "filesystem_durability",
            severity: "high",
            claim_class: "CLAIM-006",
            observed_basis: format!(
                "durability_class=lower_durability; directory_sync_unsupported=true; detail={dir_sync_err}; filesystem refused directory sync_all() so atomic renames are not crash-durable"
            ),
            auto_repaired: false,
            remediation: "Move the repository store onto a local POSIX filesystem that supports directory fsync() (ext4, XFS, ZFS, APFS) before relying on crash durability.",
            non_claim: "Unsupported directory sync lowers crash durability and is never treated as full durability; critical custody writes refuse rather than pretending durable storage.",
            passed: false,
        };
        top_basis = format!("{top_basis}; {}", dir_sync_finding.observed_basis);
        findings.push(dir_sync_finding);
    }

    if let Some(first_damage) = checks.damages.first() {
        AuthorityFindingsSummary {
            exit_code: 1,
            overall_status: "failed",
            code: first_damage.stable_code(),
            severity: "critical",
            remediation: first_damage.next_step(),
            auto_repaired: checks.open_repaired_database,
            basis: top_basis,
        }
    } else if checks.directory_sync_error.is_some() {
        AuthorityFindingsSummary {
            exit_code: 1,
            overall_status: "degraded",
            code: "FG_DOCTOR_DIRECTORY_SYNC_UNAVAILABLE",
            severity: "high",
            remediation: "Move the repository store onto a local POSIX filesystem that supports directory fsync() (ext4, XFS, ZFS, APFS) before relying on crash durability.",
            auto_repaired: checks.open_repaired_database,
            basis: top_basis,
        }
    } else {
        AuthorityFindingsSummary {
            exit_code: 0,
            overall_status: "ok",
            code: repo_finding.code,
            severity: repo_finding.severity,
            remediation: repo_finding.remediation,
            auto_repaired: checks.open_repaired_database,
            basis: top_basis,
        }
    }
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

fn refusal_exit_code(refusal: &CliRefusal) -> u8 {
    match refusal {
        CliRefusal::Usage
        | CliRefusal::Tenant(_)
        | CliRefusal::Repository(_)
        | CliRefusal::RepositoryIncarnation(_)
        | CliRefusal::Principal(_)
        | CliRefusal::Object(_) => 2,
        CliRefusal::Node(fgit_node::NodeRefusal::Fabric(fabric))
            if matches!(
                fabric.as_ref(),
                fgit_object_fabric::fabric::StoreRefusal::UnsupportedStorageFeature { .. }
                    | fgit_object_fabric::fabric::StoreRefusal::StorageFeaturesCorrupt { .. }
            ) =>
        {
            2
        }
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
        CliRefusal::Node(fgit_node::NodeRefusal::AuthorityReadOnlyRecoveryRequired) => (
            "FG_DOCTOR_READ_ONLY_WAL_RECOVERY_REQUIRED",
            "canonical_authority",
            "high",
            "No files were modified on disk. Opening this authority store requires WAL-index or database recovery; back up the directory first, then re-run with `--allow-open-repair` to permit open-time recovery.",
        ),
        CliRefusal::CausalDiagnosis(_) => (
            "FG_DOCTOR_CAUSAL_DIAGNOSIS_REFUSED",
            "causal_scm_diagnosis",
            "high",
            "Verify the `--evidence-ledger` NDJSON path, byte cap, and required integer `push_p99_us` fields before retrying `--diagnose-latency`.",
        ),
        _ => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("unsupported storage feature") {
                (
                    "FG_DOCTOR_UNSUPPORTED_STORAGE_FEATURE",
                    "storage_features",
                    "critical",
                    "Upgrade to at least the release named in the refusal, or restore a pre-upgrade backup taken before the storage feature became active.",
                )
            } else if lower.contains("storage-features record is corrupt") {
                (
                    "FG_DOCTOR_STORAGE_FEATURES_CORRUPT",
                    "storage_features",
                    "critical",
                    "Do not mutate the damaged storage-features.v1 record in place; restore the repository from a verified backup.",
                )
            } else if lower.contains("incarnation") {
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
            } else if lower.contains("configuration") || lower.contains("configurationunresolvable")
            {
                (
                    "FG_DOCTOR_CONFIG_UNREADABLE",
                    "configuration",
                    "critical",
                    "Restore `authority.fsqlite` and its companions from the latest verified backup; the canonical repository configuration body named by the head cannot be read.",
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
    storage_features: Option<&'a fgit_object_fabric::local::StorageFeaturesSummary>,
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
        let layout_json = rep.root_layout().map_or_else(
            || "null".to_owned(),
            |layout| json_quote(crate::root_layout_cli_name(layout)),
        );
        let vr_caps_json = rep.root_layout().map_or_else(
            || "null".to_owned(),
            |layout| json_quote(crate::root_layout_verified_read_summary(layout)),
        );
        let _ = write!(
            out,
            ",\"generation\":{generation},\"repository_incarnation\":{},\"object_format\":{},\"root_layout\":{layout_json},\"verified_read_capabilities\":{vr_caps_json},\"path_absence_proven\":false",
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
        out.push_str(",\"generation\":null,\"repository_incarnation\":null,\"object_format\":null,\"root_layout\":null,\"verified_read_capabilities\":null,\"path_absence_proven\":false,\"sampled_object\":null,\"joint_budget\":null");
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
        let checks = rep.authority_checks();
        let durability_class = if checks.directory_sync_error.is_none() {
            "full"
        } else {
            "lower_durability"
        };
        let _ = write!(
            out,
            ",\"authority_checks\":{{\"healthy\":{},\"read_only_open\":{},\"open_repaired_database\":{},\"pre_migration_backup_present\":{},\"unclean_wal_detected\":{},\"unclean_wal_bytes\":{},\"db_integrity_checked\":{},\"db_integrity_error_bound\":{},\"db_integrity_error_count\":{},\"configuration_verified\":{},\"hidden_ref_policy_verified\":{},\"ref_state_verified\":{},\"refs_total\":{},\"refs_verified\":{},\"refs_bound\":{},\"refs_bound_hit\":{},\"outcome_batches_verified\":{},\"outcome_batches_bound\":{},\"outcome_batches_bound_hit\":{},\"object_closures_verified\":{},\"reached_genesis\":{},\"elapsed_ms\":{},\"damage_count\":{},\"directory_sync_supported\":{},\"durability_class\":{}}}",
            checks.is_healthy(),
            checks.read_only_open,
            checks.open_repaired_database,
            checks.pre_migration_backup_present,
            checks.unclean_wal_detected,
            checks.unclean_wal_bytes,
            checks.db_integrity_checked,
            checks.db_integrity_error_bound,
            checks.db_integrity_errors.len(),
            checks.configuration_verified,
            checks.hidden_ref_policy_verified,
            checks.ref_state_verified,
            checks.refs_total,
            checks.refs_verified,
            checks.refs_bound,
            checks.refs_bound_hit,
            checks.outcome_batches_verified,
            checks.outcome_batches_bound,
            checks.outcome_batches_bound_hit,
            checks.object_closures_verified,
            checks.reached_genesis,
            checks.elapsed_ms,
            checks.damages.len(),
            checks.directory_sync_error.is_none(),
            json_quote(durability_class),
        );
    } else {
        out.push_str(",\"derived_projection_status\":null,\"outcome_checkpoint\":null,\"authority_checks\":null");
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
    match params.storage_features {
        Some(summary) => {
            out.push_str(",\"storage_features\":[");
            for (idx, entry) in summary.features.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"name\":{},\"oldest_release\":{}}}",
                    json_quote(&entry.name),
                    json_quote(&entry.oldest_release)
                );
            }
            let _ = write!(
                out,
                "],\"oldest_supported_release\":{}",
                json_quote(&summary.oldest_release)
            );
        }
        None => {
            out.push_str(",\"storage_features\":null,\"oldest_supported_release\":null");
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

const CAUSAL_DOCTOR_NON_CLAIM: &str = "Read-only single-node SCM backdoor counterfactual latency diagnosis over declared subsystem DAG G_fg and logged observations (auto_repaired=false); never mutates authority or claims unmeasured confounders are absent.";

/// Builds and digest-verifies the Level 2 Galaxy-Brain Causal Diagnosis Card
/// for `fg doctor --diagnose-latency` (`frankengit-gbvi9`).
///
/// # Errors
///
/// Returns [`GalaxyBrainRefusal`] if card bounds or digest verification fail.
pub fn build_causal_diagnosis_galaxy_brain_card(
    report: &DoctorLatencyDiagnosisReport,
) -> Result<GalaxyBrainCard, GalaxyBrainRefusal> {
    let diag = &report.diagnosis;
    let top = diag.top_intervention();
    let runner_up = diag.ranked_interventions.get(1);

    let top_name = top.map_or("none", |entry| entry.intervention.as_str());
    let top_delta = top.map_or(0, |entry| entry.delta_p99_us);
    let top_ess = top.map_or(0, |entry| entry.effective_sample_size);
    let top_cf = top.and_then(|entry| entry.counterfactual_p99_us);

    let substituted = match top_cf {
        Some(cf_us)
            if diag.causal_identifiability
                == fgit_statistics::CausalIdentifiability::IdentifiedBackdoorIps =>
        {
            format!(
                "Δ_p99({top_name}) = {} - {} = {} us (n={}, ess={})",
                diag.observed_mean_p99_us, cf_us, top_delta, diag.samples, top_ess
            )
        }
        _ => format!(
            "identifiability={} (n={}/{}, ope_refusals={}, associative_top={} delta={} us)",
            diag.causal_identifiability.as_str(),
            diag.samples,
            diag.min_samples,
            diag.ope_refusal_count,
            top_name,
            top_delta
        ),
    };

    let counterfactual = match (diag.causal_identifiability, runner_up) {
        (
            fgit_statistics::CausalIdentifiability::IdentifiedBackdoorIps,
            Some(second),
        ) => {
            let margin = top_delta.saturating_sub(second.delta_p99_us);
            format!(
                "Ranking flips to {} if counterfactual recovery shifts by > {} us, or falls back to associative-only if positivity/ESS drops below gate.",
                second.intervention.as_str(),
                margin
            )
        }
        (fgit_statistics::CausalIdentifiability::InsufficientOverlapAssociativeOnly, _) => {
            "Causal attribution unlocks once >= min_samples observations achieve two-sided propensity overlap (50_000..=950_000 ppm) and ESS >= 8 in OffPolicyEvaluator.".to_owned()
        }
        _ => "Re-run with `--causal-mode scm` to enable Pearl backdoor adjustment via integer OffPolicyEvaluator.".to_owned(),
    };

    let mut values = BTreeMap::new();
    values.insert("auto_repaired".to_owned(), CardScalar::Bool(false));
    values.insert(
        "authority_generation".to_owned(),
        CardScalar::Unsigned(u128::from(report.authority_generation)),
    );
    values.insert(
        "backdoor_verified_count".to_owned(),
        CardScalar::Unsigned(u128::try_from(diag.backdoor_verified_count).unwrap_or(0)),
    );
    values.insert(
        "causal_identifiability".to_owned(),
        CardScalar::Text(diag.causal_identifiability.as_str().to_owned()),
    );
    values.insert(
        "causal_mode".to_owned(),
        CardScalar::Text(diag.causal_mode.as_str().to_owned()),
    );
    values.insert(
        "dag_edges".to_owned(),
        CardScalar::Unsigned(u128::try_from(diag.dag_edges).unwrap_or(0)),
    );
    values.insert(
        "fallback_triggered".to_owned(),
        CardScalar::Bool(diag.fallback_triggered),
    );
    values.insert(
        "identified_count".to_owned(),
        CardScalar::Unsigned(u128::try_from(diag.identified_count).unwrap_or(0)),
    );
    values.insert(
        "observed_mean_p99_us".to_owned(),
        CardScalar::Signed(i128::from(diag.observed_mean_p99_us)),
    );
    values.insert(
        "ope_refusal_count".to_owned(),
        CardScalar::Unsigned(u128::try_from(diag.ope_refusal_count).unwrap_or(0)),
    );
    values.insert(
        "outcome".to_owned(),
        CardScalar::Text(diag.outcome.as_str().to_owned()),
    );
    values.insert(
        "samples".to_owned(),
        CardScalar::Unsigned(u128::try_from(diag.samples).unwrap_or(0)),
    );
    values.insert(
        "sheaf_h1_obstruction_rank".to_owned(),
        CardScalar::Unsigned(u128::try_from(report.sheaf_h1_obstruction_rank).unwrap_or(0)),
    );
    values.insert(
        "sheaf_h1_trivial".to_owned(),
        CardScalar::Bool(report.sheaf_h1_trivial),
    );
    values.insert(
        "top_delta_p99_us".to_owned(),
        CardScalar::Signed(i128::from(top_delta)),
    );
    values.insert(
        "top_effective_sample_size".to_owned(),
        CardScalar::Unsigned(u128::from(top_ess)),
    );
    values.insert(
        "top_intervention".to_owned(),
        CardScalar::Text(top_name.to_owned()),
    );

    let evidence_id = format!(
        "causal-{}",
        &diag.report_sha256[..16.min(diag.report_sha256.len())]
    );
    let policy_id = format!("sha256:{}", diag.report_sha256);
    let trace_id = format!("fg-doctor-latency-gen-{}", report.authority_generation);
    let links = ArtifactGraphLinks::try_new(
        "CLM-CAUSAL-SCM-DIAGNOSIS",
        evidence_id,
        policy_id,
        trace_id,
        report.domain_git_sha.clone(),
        report.object_format.as_str(),
    )?;

    let card = GalaxyBrainCard::build(GalaxyBrainCardSpec {
        card_kind: CardKind::Voi,
        title: "Causal SCM Counterfactual Latency Diagnosis".to_owned(),
        equation: "Δ_p99(do(a)) = E[Y] - Σ_z P(Z=z)·E[Y | X=0, Z=z] (OffPolicyEvaluator IPS)"
            .to_owned(),
        substituted,
        values,
        intuition: "Adjusts each candidate operator intervention over its verified Pearl backdoor set Z in G_fg using integer-only OffPolicyEvaluator IPS, refusing causal claims fail-closed whenever positivity or ESS fails.".to_owned(),
        assumptions: vec![
            "subsystem_causal_dag_G_fg_acyclic_and_complete_for_declared_mechanisms".to_owned(),
            "pearl_backdoor_criterion_verified_via_bayes_ball_on_mutilated_G_underline_X".to_owned(),
            "two_sided_positivity_and_ess_enforced_by_integer_OffPolicyEvaluator".to_owned(),
            "strictly_read_only_advisory_auto_repaired_false_never_mutates_authority".to_owned(),
        ],
        counterfactual,
        evidence_links: links,
    })?;
    card.verify_digest()?;
    Ok(card)
}

/// Renders a read-only Causal SCM latency diagnosis report with its embedded
/// Level 2 Galaxy-Brain Causal Diagnosis Card as canonical JSON.
#[must_use]
pub fn render_latency_diagnosis_json(report: &DoctorLatencyDiagnosisReport) -> String {
    let diag = &report.diagnosis;
    let diag_json = diag.to_canonical_json();
    let diag_inner = diag_json
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(&diag_json);
    let card_json = match build_causal_diagnosis_galaxy_brain_card(report) {
        Ok(card) => card.to_canonical_json(),
        Err(refusal) => format!(
            "{{\"error\":{}}}",
            json_quote(&redact_doctor_secrets(&refusal.to_string()))
        ),
    };
    let mut out = String::with_capacity(diag_json.len() + card_json.len() + 512);
    let _ = write!(
        out,
        "{{{diag_inner},\"authority_head\":{},\"authority_generation\":{},\"repository_incarnation\":{},\"object_format\":{},\"sheaf_h1_trivial\":{},\"sheaf_h1_obstruction_rank\":{},\"evidence_ledger_source\":{},\"galaxy_brain_card\":{card_json},\"non_claim\":{}}}",
        json_quote(&report.authority_head_sha256),
        report.authority_generation,
        json_quote(&report.repository_incarnation),
        json_quote(report.object_format.as_str()),
        report.sheaf_h1_trivial,
        report.sheaf_h1_obstruction_rank,
        json_quote(report.evidence_ledger_source),
        json_quote(CAUSAL_DOCTOR_NON_CLAIM),
    );
    redact_doctor_secrets(&out)
}

/// Renders a human-readable summary of a Causal SCM latency diagnosis report.
#[must_use]
pub fn render_latency_diagnosis_human(report: &DoctorLatencyDiagnosisReport) -> String {
    let diag = &report.diagnosis;
    let mut out = String::with_capacity(768);
    let _ = writeln!(
        out,
        "causal_scm_diagnosis: identifiability={}; mode={}; outcome={}; fallback_triggered={}; auto_repaired={}; samples={}; observed_mean_p99_us={}; object_format={}; generation={}; sheaf_h1_trivial={}",
        diag.causal_identifiability.as_str(),
        diag.causal_mode.as_str(),
        diag.outcome.as_str(),
        diag.fallback_triggered,
        diag.auto_repaired,
        diag.samples,
        diag.observed_mean_p99_us,
        report.object_format.as_str(),
        report.authority_generation,
        report.sheaf_h1_trivial,
    );
    for (idx, item) in diag.ranked_interventions.iter().enumerate() {
        let _ = writeln!(
            out,
            "  #{}: {} [{}] delta_p99_us={} associative_delta_us={} ess={} active={}/{} -- {}",
            idx + 1,
            item.intervention.as_str(),
            item.status.as_str(),
            item.delta_p99_us,
            item.associative_delta_us,
            item.effective_sample_size,
            item.active_samples,
            diag.samples,
            item.intervention.operator_hint(),
        );
    }
    out
}

/// Executes `fg doctor ... --diagnose-latency [--json] [--explain]` and returns
/// `(exit_code, primary_output, optional_galaxy_brain_card)`.
#[must_use]
pub fn run_repo_doctor_diagnose_latency_cli(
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
        Ok(CliOutcome::DoctorLatencyDiagnosis(report)) => {
            let body = if as_json {
                render_latency_diagnosis_json(&report)
            } else {
                render_latency_diagnosis_human(&report)
            };
            let card = if explain {
                build_causal_diagnosis_galaxy_brain_card(&report)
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
            (0, body, card)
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

    #[test]
    fn doctor_diagnose_latency_cli_handles_scm_associative_fallback_and_galaxy_brain_card() {
        let tenant = "11111111111111111111111111111111";
        let repo = "22222222222222222222222222222222";
        for fmt in ["sha1", "sha256"] {
            let base = std::env::temp_dir().join(format!(
                "fg-cli-causal-scm-{fmt}-{}-{}",
                std::process::id(),
                COHERENCE_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&base).expect("create temp dir");
            let root_str = base.to_string_lossy().into_owned();
            let init_args = vec![
                "init".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                fmt.to_owned(),
            ];
            run(&init_args).expect("init repo");

            // 1. No evidence ledger -> deterministic insufficient_overlap_associative_only fallback, auto_repaired=false.
            let no_ledger_args = vec![
                "doctor".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                "--diagnose-latency".to_owned(),
                "--json".to_owned(),
            ];
            let (fb_code, fb_body, fb_card) =
                run_repo_doctor_diagnose_latency_cli(&no_ledger_args, true, true);
            assert_eq!(fb_code, 0, "fallback should exit 0: {fb_body}");
            assert!(
                fb_body.contains(
                    "\"causal_identifiability\":\"insufficient_overlap_associative_only\""
                )
            );
            assert!(fb_body.contains("\"fallback_triggered\":true"));
            assert!(fb_body.contains("\"auto_repaired\":false"));
            assert!(fb_body.contains(&format!("\"object_format\":\"{fmt}\"")));
            assert!(
                fb_card
                    .expect("explain card")
                    .contains("\"card_kind\":\"voi\"")
            );

            // 2. Confounded ledger: ArrivalRate confounds CacheMisses & PushP99 while IndexMaintLoad is true root cause.
            let ledger_path = base.join("confounded_ledger.ndjson");
            let mut lines = String::new();
            let mut seq: u64 = 0;
            for rep in 0..16u64 {
                for (arrival, cache, maint) in [
                    (false, false, false),
                    (false, false, true),
                    (false, false, false),
                    (false, false, true),
                    (false, false, false),
                    (false, true, true),
                    (true, true, false),
                    (true, true, true),
                    (true, true, false),
                    (true, true, true),
                    (true, true, false),
                    (true, false, true),
                ] {
                    seq += 1;
                    let push_us = 2_000
                        + if arrival { 42_000 } else { 0 }
                        + if maint { 14_000 } else { 0 }
                        + if cache { 100 } else { 0 }
                        + i64::try_from(rep % 3).unwrap_or(0) * 50;
                    let _ = writeln!(
                        lines,
                        "{{\"seq\":{seq},\"arrival_rate_high\":{arrival},\"repo_size_large\":false,\"pack_work_high\":{arrival},\"combiner_window_high\":false,\"index_maint_active\":{maint},\"repair_active\":false,\"cpu_pressure_high\":{},\"fsync_queue_high\":{maint},\"cache_misses_high\":{cache},\"push_p99_us\":{push_us},\"clone_duration_us\":9000}}",
                        arrival || maint
                    );
                }
            }
            fs::write(&ledger_path, &lines).expect("write ledger");
            let ledger_str = ledger_path.to_string_lossy().into_owned();

            let scm_args = vec![
                "doctor".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                "--diagnose-latency".to_owned(),
                "--evidence-ledger".to_owned(),
                ledger_str.clone(),
                "--json".to_owned(),
            ];
            let (scm_code, scm_body, scm_card) =
                run_repo_doctor_diagnose_latency_cli(&scm_args, true, true);
            assert_eq!(scm_code, 0, "scm should succeed: {scm_body}");
            assert!(scm_body.contains("\"causal_identifiability\":\"identified_backdoor_ips\""));
            assert!(scm_body.contains("\"top_intervention\":\"do(shed_index_maint)\""));
            assert!(scm_body.contains("\"auto_repaired\":false"));
            assert!(scm_body.contains("\"galaxy_brain_card\":{\"assumptions\":["));
            assert!(scm_body.contains("\"card_kind\":\"voi\""));
            assert!(scm_body.contains("\"schema_version\":1"));
            assert!(
                scm_card
                    .expect("scm explain card")
                    .contains("\"card_kind\":\"voi\"")
            );

            // 3. Explicit --causal-mode associative rollback mis-ranks CacheMisses #1.
            let assoc_args = vec![
                "doctor".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                "--diagnose-latency".to_owned(),
                "--causal-mode".to_owned(),
                "associative".to_owned(),
                "--evidence-ledger".to_owned(),
                ledger_str,
                "--json".to_owned(),
            ];
            let (assoc_code, assoc_body, _) =
                run_repo_doctor_diagnose_latency_cli(&assoc_args, true, false);
            assert_eq!(assoc_code, 0);
            assert!(
                assoc_body
                    .contains("\"causal_identifiability\":\"associative_rollback_requested\"")
            );
            assert!(assoc_body.contains("\"top_intervention\":\"do(switch_s3_fifo)\""));

            // 4. Unknown --causal-mode fails closed with exit 2.
            let bad_args = vec![
                "doctor".to_owned(),
                root_str,
                tenant.to_owned(),
                repo.to_owned(),
                "--diagnose-latency".to_owned(),
                "--causal-mode".to_owned(),
                "bogus".to_owned(),
            ];
            let (bad_code, _, _) = run_repo_doctor_diagnose_latency_cli(&bad_args, true, false);
            assert_eq!(bad_code, 2);

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn repo_doctor_json_checks_authority_bodies_preserves_disk_and_flags_damage_dual_hash() {
        let tenant = "11111111111111111111111111111111";
        let repo = "22222222222222222222222222222222";
        for fmt in ["sha1", "sha256"] {
            let base = std::env::temp_dir().join(format!(
                "fg-cli-doctor-00ziy-{fmt}-{}-{}",
                std::process::id(),
                COHERENCE_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&base).expect("create temp dir");
            let root_str = base.to_string_lossy().into_owned();
            let init_args = vec![
                "init".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                fmt.to_owned(),
            ];
            run(&init_args).expect("init repo");

            let db_path = base.join("authority.fsqlite");
            let before = fs::read(&db_path).expect("read db before");
            let args = vec![
                "doctor".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                "--json".to_owned(),
            ];
            let (code, body) = run_repo_doctor_json(&args);
            let after = fs::read(&db_path).expect("read db after");
            assert_eq!(code, 0, "healthy empty repo must pass ({fmt}): {body}");
            assert_eq!(before, after, "read-only doctor must not mutate db ({fmt})");
            assert!(body.contains("\"overall_status\":\"ok\""));
            assert!(body.contains("\"auto_repaired\":false"));
            assert!(
                body.contains("\"authority_checks\":{\"healthy\":true,\"read_only_open\":true")
            );
            assert!(body.contains("\"ref_state_verified\":true"));

            // Duplicate --allow-open-repair is refused with exit 2.
            let dup_args = vec![
                "doctor".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                "--allow-open-repair".to_owned(),
                "--allow-open-repair".to_owned(),
                "--json".to_owned(),
            ];
            let (dup_code, _) = run_repo_doctor_json(&dup_args);
            assert_eq!(dup_code, 2);

            // Explicit single --allow-open-repair is accepted on healthy repo.
            let opt_in_args = vec![
                "doctor".to_owned(),
                root_str.clone(),
                tenant.to_owned(),
                repo.to_owned(),
                "--allow-open-repair".to_owned(),
                "--json".to_owned(),
            ];
            let (opt_code, opt_body) = run_repo_doctor_json(&opt_in_args);
            assert_eq!(
                opt_code, 0,
                "opt-in repair open on healthy repo ({fmt}): {opt_body}"
            );
            assert!(opt_body.contains("\"read_only_open\":false"));

            // Plant an unreadable canonical ref-state body behind the readable head.
            let genesis_refs = fgit_admission::CanonicalRefState::new_with_head_target(
                BTreeMap::new(),
                fgit_types::RefName::try_new(b"refs/heads/main").expect("valid ref"),
            )
            .expect("genesis ref state");
            let encoded = fgit_codec::encode_body(&genesis_refs).expect("encode ref state");
            let mut tampered = fs::read(&db_path).expect("read db");
            let offset = tampered
                .windows(encoded.len())
                .position(|w| w == encoded.as_slice())
                .expect("genesis ref state body present");
            tampered[offset + encoded.len() - 1] ^= 0xff;
            fs::write(&db_path, &tampered).expect("write tampered db");

            let (dmg_code, dmg_body) = run_repo_doctor_json(&args);
            assert_eq!(
                dmg_code, 1,
                "damaged ref_root must exit 1 ({fmt}): {dmg_body}"
            );
            assert!(dmg_body.contains("\"overall_status\":\"failed\""));
            assert!(dmg_body.contains("\"code\":\"FG_DOCTOR_REF_STATE_UNREADABLE\""));
            assert!(dmg_body.contains("\"ref_state_verified\":false"));
            assert!(dmg_body.contains("\"auto_repaired\":false"));
            assert!(dmg_body.contains(&format!("\"object_format\":\"{fmt}\"")));

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn read_only_recovery_refusal_emits_stable_code_and_opt_in_hint() {
        let json = render_repo_doctor_refusal_json(&CliRefusal::Node(
            fgit_node::NodeRefusal::AuthorityReadOnlyRecoveryRequired,
        ));
        assert!(json.contains("\"overall_status\":\"failed\""));
        assert!(json.contains("\"code\":\"FG_DOCTOR_READ_ONLY_WAL_RECOVERY_REQUIRED\""));
        assert!(json.contains("--allow-open-repair"));
        assert!(json.contains("\"auto_repaired\":false"));
    }
}
