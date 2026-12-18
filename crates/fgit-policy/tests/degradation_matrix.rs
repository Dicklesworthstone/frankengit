#![forbid(unsafe_code)]
//! FG-088 policy-layer conformance and negative-control tests for
//! `registries/degradation_modes.tsv` against `ARCHITECTURE.md` section 20.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use fgit_policy::degradation::{
    AllowedServiceMode, DegradationActionRefusal, DegradationMatrix, DegradationMatrixRefusal,
    DeploymentProfile, FailureClass, ForbiddenBehavior, ServiceAction,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/fgit-policy sits two levels under workspace root")
        .to_path_buf()
}

fn parse_architecture_section_20_failures(root: &Path) -> Vec<String> {
    let text = fs::read_to_string(root.join("ARCHITECTURE.md")).expect("read ARCHITECTURE.md");
    let mut in_section = false;
    let mut in_table = false;
    let mut rows = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## 20.") {
            in_section = true;
            continue;
        }
        if in_section && trimmed.starts_with("## ") {
            break;
        }
        if !in_section {
            continue;
        }
        if trimmed.starts_with("| Failure |") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !trimmed.starts_with('|') {
            if !rows.is_empty() {
                break;
            }
            continue;
        }
        let Some(first) = trimmed.trim_matches('|').split('|').next() else {
            continue;
        };
        let label = first.trim();
        if !label.is_empty() && !label.starts_with("---") {
            rows.push(label.to_owned());
        }
    }
    rows
}

#[test]
fn checked_in_degradation_registry_matches_architecture_section_20_exactly() {
    let root = workspace_root();
    let arch_failures = parse_architecture_section_20_failures(&root);
    assert_eq!(
        arch_failures.len(),
        FailureClass::COUNT,
        "ARCHITECTURE.md section 20 must declare exactly 12 failure classes"
    );

    let tsv = fs::read_to_string(root.join("registries/degradation_modes.tsv"))
        .expect("read registries/degradation_modes.tsv");
    let matrix = DegradationMatrix::parse_tsv(&tsv)
        .expect("checked-in registries/degradation_modes.tsv must validate");

    let arch_set: BTreeSet<String> = arch_failures.into_iter().collect();
    let mut reg_set = BTreeSet::new();
    for class in FailureClass::ALL {
        let rule = matrix.rule(class);
        assert_eq!(rule.architecture_failure, class.architecture_failure());
        assert_eq!(rule.allowed_service_mode, class.required_allowed_mode());
        assert_eq!(rule.forbidden_behavior, class.required_forbidden_behavior());
        assert!(rule.profiles.contains(&DeploymentProfile::Embedded));
        assert!(rule.profiles.contains(&DeploymentProfile::Hosted));
        assert!(!rule.owning_suites.is_empty());
        for suite in &rule.owning_suites {
            assert!(
                root.join(suite).is_file(),
                "{} references missing owning suite `{suite}`",
                rule.id
            );
        }
        reg_set.insert(rule.architecture_failure.clone());
    }
    assert_eq!(
        arch_set, reg_set,
        "registries/degradation_modes.tsv must match ARCHITECTURE.md §20 failure labels 1-to-1"
    );
}

#[test]
fn runtime_action_gate_admits_safe_modes_and_refuses_forbidden_behaviors_for_both_profiles() {
    let root = workspace_root();
    let tsv = fs::read_to_string(root.join("registries/degradation_modes.tsv"))
        .expect("read registries/degradation_modes.tsv");
    let matrix = DegradationMatrix::parse_tsv(&tsv).expect("valid matrix");

    for profile in DeploymentProfile::ALL {
        for class in FailureClass::ALL {
            let allowed = class.required_allowed_mode();
            let forbidden = class.required_forbidden_behavior();
            assert_eq!(
                matrix.admit_action(class, profile, ServiceAction::Allowed(allowed)),
                Ok(allowed),
                "safe mode must be admitted for {class} under {profile}"
            );
            assert_eq!(
                matrix.admit_action(class, profile, ServiceAction::Forbidden(forbidden)),
                Err(DegradationActionRefusal::ForbiddenBehavior {
                    failure_class: class,
                    profile,
                    forbidden,
                    allowed,
                }),
                "forbidden behavior must be refused for {class} under {profile}"
            );
        }
    }

    // Mismatched service mode (e.g., trying ATP fallback as an authority-unavailable policy) is refused.
    assert_eq!(
        matrix.admit_action(
            FailureClass::AuthorityUnavailable,
            DeploymentProfile::Embedded,
            ServiceAction::Allowed(AllowedServiceMode::FallbackToOrdinaryGitTransfer),
        ),
        Err(DegradationActionRefusal::MismatchedServiceMode {
            failure_class: FailureClass::AuthorityUnavailable,
            profile: DeploymentProfile::Embedded,
            attempted: AllowedServiceMode::FallbackToOrdinaryGitTransfer,
            required: AllowedServiceMode::VerifiedSnapshotOrBoundedStaleReads,
        })
    );
}

#[test]
fn seeded_over_permissive_and_structural_defects_are_caught() {
    let root = workspace_root();
    let clean = fs::read_to_string(root.join("registries/degradation_modes.tsv"))
        .expect("read registries/degradation_modes.tsv");

    // 1. Seeded over-permissive rule: allowing canonical mutation under authority_unavailable.
    let over_permissive = clean.replace(
        "verified_snapshot_or_bounded_stale_reads",
        "canonical_mutation",
    );
    assert_ne!(over_permissive, clean);
    let err = DegradationMatrix::parse_tsv(&over_permissive)
        .expect_err("over-permissive canonical_mutation under authority_unavailable must fail");
    assert!(matches!(
        err,
        DegradationMatrixRefusal::OverPermissiveOrInvalidAllowedMode {
            failure_class: FailureClass::AuthorityUnavailable,
            ..
        }
    ));

    // 2. Seeded weakened forbidden behavior: replacing canonical_mutation ban with another ban.
    let weakened_ban = clean.replace(
        "\tcanonical_mutation\t",
        "\tunverified_gossip_as_authority\t",
    );
    assert_ne!(weakened_ban, clean);
    let err = DegradationMatrix::parse_tsv(&weakened_ban)
        .expect_err("weakened forbidden_behavior for authority_unavailable must fail");
    assert!(matches!(
        err,
        DegradationMatrixRefusal::WeakenedForbiddenBehavior {
            failure_class: FailureClass::AuthorityUnavailable,
            expected: ForbiddenBehavior::CanonicalMutation,
            ..
        }
    ));

    // 3. Seeded missing embedded profile (hosted-only degradation rule).
    let hosted_only = clean.replacen("\tembedded,hosted\t", "\thosted\t", 1);
    assert_ne!(hosted_only, clean);
    let err = DegradationMatrix::parse_tsv(&hosted_only)
        .expect_err("hosted-only degradation row must fail embedded coverage requirement");
    assert!(matches!(
        err,
        DegradationMatrixRefusal::IncompleteProfiles { .. }
    ));

    // 4. Seeded missing row (11 of 12 failure classes).
    let missing_row: String = clean
        .lines()
        .filter(|line| !line.starts_with("DEG-012\t"))
        .collect::<Vec<_>>()
        .join("\n");
    let err = DegradationMatrix::parse_tsv(&missing_row)
        .expect_err("missing DEG-012 row must fail completeness gate");
    assert_eq!(
        err,
        DegradationMatrixRefusal::MissingFailureClasses {
            missing: vec![FailureClass::HigherAcknowledgedRootUnresolved],
        }
    );
}
