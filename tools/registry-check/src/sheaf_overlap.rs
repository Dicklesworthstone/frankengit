//! Static cross-registry cellular sheaf `H¹` overlap witness (`OverlapWitnessLedger`).
//!
//! Models `registries/{compatibility_ledger,attack_matrix,degradation_modes,invariants,
//! release_profiles,crate_layers}.tsv`, `scripts/e2e/manifests/single-node.tsv`,
//! `proofs/fg041/generated/COVERAGE_INVENTORY.md`, and `.beads/issues.jsonl` as local
//! sections over an explicit overlap graph `U_reg ∩ U_suite ∩ U_code`. Any disagreement
//! on an overlap edge yields a deterministic non-zero cocycle (`δ_ij != 0`) and fails
//! closed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::{Report, json_escape, strip_rust_comments};

/// Schema identifier for serialized `OverlapWitnessLedger` output.
pub const OVERLAP_LEDGER_SCHEMA: &str = "frankengit.sheaf-overlap-ledger.v1";

/// One deterministic cross-registry obstruction (`δ_ij != 0`) on an overlap edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SheafCocycle {
    pub code: &'static str,
    pub left_section: &'static str,
    pub right_section: &'static str,
    pub entity: String,
    pub left_restriction: String,
    pub right_restriction: String,
    pub detail: String,
}

/// Complete `H¹` overlap ledger across all modeled registry/suite/code sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapWitnessLedger {
    pub sections_checked: usize,
    pub overlap_edges_checked: usize,
    pub cocycles: Vec<SheafCocycle>,
}

impl OverlapWitnessLedger {
    /// First Betti obstruction count (`|H¹|` over detected overlap cocycles).
    #[must_use]
    pub const fn h1_obstructions(&self) -> usize {
        self.cocycles.len()
    }

    /// True when every checked overlap restriction glues cleanly (`H¹ == 0`).
    #[must_use]
    pub const fn is_coherent(&self) -> bool {
        self.cocycles.is_empty()
    }

    /// Render deterministic JSON for machine consumers and evidence capture.
    #[must_use]
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        let _ = writeln!(out, "  \"schema\": \"{OVERLAP_LEDGER_SCHEMA}\",");
        let _ = writeln!(out, "  \"coherent\": {},", self.is_coherent());
        let _ = writeln!(out, "  \"h1_obstructions\": {},", self.h1_obstructions());
        let _ = writeln!(out, "  \"sections_checked\": {},", self.sections_checked);
        let _ = writeln!(
            out,
            "  \"overlap_edges_checked\": {},",
            self.overlap_edges_checked
        );
        out.push_str("  \"cocycles\": [");
        for (index, cocycle) in self.cocycles.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str("\n    {");
            let _ = write!(
                out,
                "\"code\":\"{}\",\"left_section\":\"{}\",\"right_section\":\"{}\",\"entity\":\"{}\",\"left_restriction\":\"{}\",\"right_restriction\":\"{}\",\"detail\":\"{}\"",
                json_escape(cocycle.code),
                json_escape(cocycle.left_section),
                json_escape(cocycle.right_section),
                json_escape(&cocycle.entity),
                json_escape(&cocycle.left_restriction),
                json_escape(&cocycle.right_restriction),
                json_escape(&cocycle.detail),
            );
            out.push('}');
        }
        if !self.cocycles.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }

    /// Render deterministic human-readable report.
    #[must_use]
    pub fn render_human(&self) -> String {
        let mut out = String::new();
        if self.is_coherent() {
            let _ = writeln!(
                out,
                "FrankenGit sheaf overlap check passed (H1=0, sections={}, overlap_edges={})",
                self.sections_checked, self.overlap_edges_checked
            );
            return out;
        }
        let _ = writeln!(
            out,
            "FrankenGit sheaf overlap check FAILED (H1={}, sections={}, overlap_edges={}):",
            self.h1_obstructions(),
            self.sections_checked,
            self.overlap_edges_checked
        );
        for cocycle in &self.cocycles {
            let _ = writeln!(
                out,
                "  - [{}] {} ∩ {} ({}): left=`{}` != right=`{}` ({})",
                cocycle.code,
                cocycle.left_section,
                cocycle.right_section,
                cocycle.entity,
                cocycle.left_restriction,
                cocycle.right_restriction,
                cocycle.detail
            );
        }
        out
    }
}

/// Evaluate the cross-registry overlap graph rooted at `root`.
#[must_use]
pub fn evaluate_sheaf_overlap(root: &Path) -> OverlapWitnessLedger {
    let mut ledger = OverlapWitnessLedger {
        sections_checked: 0,
        overlap_edges_checked: 0,
        cocycles: Vec::new(),
    };
    let required_single_node = load_single_node_required_suites(root, &mut ledger);
    let bead_statuses = load_bead_statuses(root, &mut ledger);

    check_compat_overlap(root, &required_single_node, &mut ledger);
    check_degradation_overlap(root, &mut ledger);
    check_attack_overlap(root, &mut ledger);
    check_crate_layer_overlap(root, &mut ledger);
    check_invariants_overlap(root, &mut ledger);
    check_release_profiles_overlap(root, &mut ledger);
    check_proof_inventory_overlap(root, &bead_statuses, &mut ledger);

    ledger.cocycles.sort();
    ledger.cocycles.dedup();
    ledger
}

/// Evaluate overlap coherence and attach every non-zero cocycle to `report`.
pub fn check_sheaf_overlap(root: &Path, report: &mut Report) -> OverlapWitnessLedger {
    let ledger = evaluate_sheaf_overlap(root);
    for cocycle in &ledger.cocycles {
        report.error(format!(
            "sheaf H1 cocycle [{}] on {} ∩ {} for `{}`: left=`{}` != right=`{}` ({})",
            cocycle.code,
            cocycle.left_section,
            cocycle.right_section,
            cocycle.entity,
            cocycle.left_restriction,
            cocycle.right_restriction,
            cocycle.detail,
        ));
    }
    ledger
}

fn load_tsv_rows(path: &Path) -> Option<Vec<Vec<String>>> {
    let text = fs::read_to_string(path).ok()?;
    let mut rows = Vec::new();
    let mut skipped_header = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !skipped_header {
            skipped_header = true;
            continue;
        }
        rows.push(line.split('\t').map(str::to_owned).collect());
    }
    Some(rows)
}

fn load_single_node_required_suites(
    root: &Path,
    ledger: &mut OverlapWitnessLedger,
) -> Option<BTreeSet<String>> {
    let path = root.join("scripts/e2e/manifests/single-node.tsv");
    let text = fs::read_to_string(path).ok()?;
    ledger.sections_checked += 1;
    let mut required = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 6 && fields[5] == "required" {
            required.insert(fields[3].trim().to_owned());
        }
    }
    Some(required)
}

fn load_bead_statuses(
    root: &Path,
    ledger: &mut OverlapWitnessLedger,
) -> Option<BTreeMap<String, String>> {
    let path = root.join(".beads/issues.jsonl");
    let text = fs::read_to_string(path).ok()?;
    ledger.sections_checked += 1;
    let mut statuses = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let (Some(id), Some(status)) = (
            extract_json_string_field(trimmed, "id"),
            extract_json_string_field(trimmed, "status"),
        ) {
            statuses.insert(id, status);
        }
    }
    Some(statuses)
}

fn extract_json_string_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = line.find(&needle)?;
    let rest = line[start + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn check_compat_overlap(
    root: &Path,
    required_single_node: &Option<BTreeSet<String>>,
    ledger: &mut OverlapWitnessLedger,
) {
    let Some(rows) = load_tsv_rows(&root.join("registries/compatibility_ledger.tsv")) else {
        return;
    };
    ledger.sections_checked += 1;
    for row in rows {
        if row.len() < 11 || row[10] != "active" || row[3] != "required-v1" {
            continue;
        }
        let id = &row[0];
        let profiles = &row[5];
        let producers_raw = row[6].trim();
        ledger.overlap_edges_checked += 1;
        let suites = split_suite_pointers(producers_raw);
        if suites.is_empty() {
            ledger.cocycles.push(SheafCocycle {
                code: "COMPAT_REQUIRED_WITHOUT_SUITE",
                left_section: "compatibility_ledger.tsv",
                right_section: "scripts/e2e",
                entity: id.clone(),
                left_restriction: "target_status=required-v1,status=active".to_owned(),
                right_restriction: format!("producer_suites={producers_raw}"),
                detail: "active required-v1 compatibility row binds 0 producer suites".to_owned(),
            });
            continue;
        }
        let mut matched_single_node = false;
        for suite in &suites {
            let file_path = strip_test_selector(suite);
            if !root.join(file_path).is_file() {
                ledger.cocycles.push(SheafCocycle {
                    code: "COMPAT_PRODUCER_SUITE_MISSING",
                    left_section: "compatibility_ledger.tsv",
                    right_section: "workspace_files",
                    entity: format!("{id}::{file_path}"),
                    left_restriction: format!("producer_suite={file_path}"),
                    right_restriction: "file=missing".to_owned(),
                    detail: "compatibility producer suite path does not exist on disk".to_owned(),
                });
            }
            if let Some(required) = required_single_node
                && required.contains(file_path)
            {
                matched_single_node = true;
            }
        }
        let targets_single_node = profiles
            .split(',')
            .any(|profile| profile.trim() == "single-node");
        if targets_single_node && required_single_node.is_some() && !matched_single_node {
            ledger.cocycles.push(SheafCocycle {
                code: "COMPAT_SINGLE_NODE_UNBOUND",
                left_section: "compatibility_ledger.tsv",
                right_section: "single-node.tsv",
                entity: id.clone(),
                left_restriction: format!("profiles={profiles},producers={producers_raw}"),
                right_restriction: "required_single_node_suites=0".to_owned(),
                detail:
                    "single-node required-v1 row has 0 matching required suites in single-node.tsv"
                        .to_owned(),
            });
        }
    }
}

fn check_degradation_overlap(root: &Path, ledger: &mut OverlapWitnessLedger) {
    let Some(rows) = load_tsv_rows(&root.join("registries/degradation_modes.tsv")) else {
        return;
    };
    ledger.sections_checked += 1;
    for row in rows {
        if row.len() < 10 || row[9] != "active" {
            continue;
        }
        let id = &row[0];
        let pointers = split_suite_pointers(&row[8]);
        ledger.overlap_edges_checked += 1;
        if pointers.is_empty() {
            ledger.cocycles.push(SheafCocycle {
                code: "DEGRADATION_SUITE_MISSING",
                left_section: "degradation_modes.tsv",
                right_section: "workspace_files",
                entity: id.clone(),
                left_restriction: "status=active".to_owned(),
                right_restriction: "owning_suite=none".to_owned(),
                detail: "active degradation mode declares no executable owning suite".to_owned(),
            });
            continue;
        }
        for pointer in pointers {
            let file_path = strip_test_selector(&pointer);
            let full = root.join(file_path);
            if !full.is_file() {
                ledger.cocycles.push(SheafCocycle {
                    code: "DEGRADATION_SUITE_MISSING",
                    left_section: "degradation_modes.tsv",
                    right_section: "workspace_files",
                    entity: format!("{id}::{file_path}"),
                    left_restriction: format!("owning_suite={file_path}"),
                    right_restriction: "file=missing".to_owned(),
                    detail: "degradation owning_suite path does not exist on disk".to_owned(),
                });
            } else if Path::new(file_path)
                .extension()
                .is_some_and(|ext| ext == "rs")
                && count_rust_tests_in_file(&full) == 0
            {
                ledger.cocycles.push(SheafCocycle {
                    code: "DEGRADATION_RS_ZERO_TESTS",
                    left_section: "degradation_modes.tsv",
                    right_section: "rust_test_sources",
                    entity: format!("{id}::{file_path}"),
                    left_restriction: format!("owning_suite={file_path}"),
                    right_restriction: "rust_tests=0".to_owned(),
                    detail: "cited Rust degradation suite contains 0 #[test] functions".to_owned(),
                });
            }
        }
    }
}

fn check_attack_overlap(root: &Path, ledger: &mut OverlapWitnessLedger) {
    let Some(rows) = load_tsv_rows(&root.join("registries/attack_matrix.tsv")) else {
        return;
    };
    ledger.sections_checked += 1;
    for row in rows {
        if row.len() < 5 || row[4] != "active" {
            continue;
        }
        let id = &row[0];
        let pointers = split_suite_pointers(&row[3]);
        ledger.overlap_edges_checked += 1;
        if pointers.is_empty() {
            ledger.cocycles.push(SheafCocycle {
                code: "ATTACK_SUITE_MISSING",
                left_section: "attack_matrix.tsv",
                right_section: "workspace_files",
                entity: id.clone(),
                left_restriction: "status=active".to_owned(),
                right_restriction: "owning_suite=none".to_owned(),
                detail: "active attack row declares no owning suite".to_owned(),
            });
            continue;
        }
        for pointer in pointers {
            let file_path = strip_test_selector(&pointer);
            let full = root.join(file_path);
            if !full.is_file() {
                ledger.cocycles.push(SheafCocycle {
                    code: "ATTACK_SUITE_MISSING",
                    left_section: "attack_matrix.tsv",
                    right_section: "workspace_files",
                    entity: format!("{id}::{file_path}"),
                    left_restriction: format!("owning_suite={file_path}"),
                    right_restriction: "file=missing".to_owned(),
                    detail: "attack owning_suite path does not exist on disk".to_owned(),
                });
            } else if Path::new(file_path)
                .extension()
                .is_some_and(|ext| ext == "rs")
                && count_rust_tests_in_file(&full) == 0
            {
                ledger.cocycles.push(SheafCocycle {
                    code: "ATTACK_RS_ZERO_TESTS",
                    left_section: "attack_matrix.tsv",
                    right_section: "rust_test_sources",
                    entity: format!("{id}::{file_path}"),
                    left_restriction: format!("owning_suite={file_path}"),
                    right_restriction: "rust_tests=0".to_owned(),
                    detail: "cited Rust attack suite contains 0 #[test] functions".to_owned(),
                });
            }
        }
    }
}

fn check_crate_layer_overlap(root: &Path, ledger: &mut OverlapWitnessLedger) {
    let Some(rows) = load_tsv_rows(&root.join("registries/crate_layers.tsv")) else {
        return;
    };
    ledger.sections_checked += 1;
    for row in rows {
        if row.len() < 5 || row[4] != "active" {
            continue;
        }
        ledger.overlap_edges_checked += 1;
        if row[1] == "L3" && row[2].split(',').any(|layer| layer.trim() == "L3") {
            ledger.cocycles.push(SheafCocycle {
                code: "LAYER_L3_SELF_EDGE_DECLARED",
                left_section: "crate_layers.tsv",
                right_section: "VERIFY_SPEC.md#5.2",
                entity: row[0].clone(),
                left_restriction: format!("layer=L3,allowed={}", row[2]),
                right_restriction: "l3_siblings=forbidden".to_owned(),
                detail: "L3 crate declares L3 in allowed_dependency_layers".to_owned(),
            });
        }
    }
}

fn check_invariants_overlap(root: &Path, ledger: &mut OverlapWitnessLedger) {
    let Some(rows) = load_tsv_rows(&root.join("registries/invariants.tsv")) else {
        return;
    };
    ledger.sections_checked += 1;
    for row in rows {
        if row.len() < 6 || row[5] != "active" {
            continue;
        }
        ledger.overlap_edges_checked += 1;
        let verification = row[3].trim();
        if verification.is_empty() || verification == "none" {
            ledger.cocycles.push(SheafCocycle {
                code: "INVARIANT_UNVERIFIED",
                left_section: "invariants.tsv",
                right_section: "verification_gates",
                entity: row[0].clone(),
                left_restriction: "status=active".to_owned(),
                right_restriction: format!("verification={verification}"),
                detail: "active invariant lacks verification gate binding".to_owned(),
            });
        }
    }
}

fn check_release_profiles_overlap(root: &Path, ledger: &mut OverlapWitnessLedger) {
    let Some(rows) = load_tsv_rows(&root.join("registries/release_profiles.tsv")) else {
        return;
    };
    ledger.sections_checked += 1;
    for row in rows {
        if row.len() < 4 {
            continue;
        }
        ledger.overlap_edges_checked += 1;
        let owner = row[1].trim();
        if owner.is_empty() || owner == "none" {
            ledger.cocycles.push(SheafCocycle {
                code: "RELEASE_PROFILE_UNOWNED",
                left_section: "release_profiles.tsv",
                right_section: "beads_graph",
                entity: row[0].clone(),
                left_restriction: format!("disposition={}", row[2]),
                right_restriction: format!("owner_bead={owner}"),
                detail: "release profile row lacks owner bead".to_owned(),
            });
        }
    }
}

fn check_proof_inventory_overlap(
    root: &Path,
    bead_statuses: &Option<BTreeMap<String, String>>,
    ledger: &mut OverlapWitnessLedger,
) {
    let path = root.join("proofs/fg041/generated/COVERAGE_INVENTORY.md");
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    ledger.sections_checked += 1;
    let Some(statuses) = bead_statuses else {
        return;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cells.len() < 6 {
            continue;
        }
        let hist_id = cells[0].trim_matches('`');
        let disposition = cells[2].trim_matches('`');
        if !hist_id.starts_with("HIST-")
            || (!disposition.starts_with("planned-")
                && !disposition.starts_with("authority-store-real-component-modelled"))
        {
            continue;
        }
        ledger.overlap_edges_checked += 1;
        let combined = format!("{} {} {}", cells[2], cells[4], cells[5]);
        for bead_id in extract_bead_ids(&combined) {
            match statuses.get(&bead_id).map(String::as_str) {
                Some("closed") => ledger.cocycles.push(SheafCocycle {
                    code: "PROOF_PLANNED_CLOSED_BEAD",
                    left_section: "COVERAGE_INVENTORY.md",
                    right_section: ".beads/issues.jsonl",
                    entity: format!("{hist_id}::{bead_id}"),
                    left_restriction: format!("disposition={disposition}"),
                    right_restriction: "bead_status=closed".to_owned(),
                    detail: "planned proof coverage row cites an already-closed bead".to_owned(),
                }),
                None => ledger.cocycles.push(SheafCocycle {
                    code: "PROOF_PLANNED_MISSING_BEAD",
                    left_section: "COVERAGE_INVENTORY.md",
                    right_section: ".beads/issues.jsonl",
                    entity: format!("{hist_id}::{bead_id}"),
                    left_restriction: format!("disposition={disposition}"),
                    right_restriction: "bead_status=missing".to_owned(),
                    detail:
                        "planned proof coverage row cites a bead absent from .beads/issues.jsonl"
                            .to_owned(),
                }),
                Some(_) => {}
            }
        }
    }
}

fn split_suite_pointers(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "none" {
        return Vec::new();
    }
    trimmed
        .split(';')
        .map(str::trim)
        .filter(|entry| !entry.is_empty() && *entry != "none")
        .map(str::to_owned)
        .collect()
}

fn strip_test_selector(pointer: &str) -> &str {
    pointer.split("::").next().unwrap_or(pointer).trim()
}

fn extract_bead_ids(text: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for token in text.split(|ch: char| {
        ch.is_ascii_whitespace() || matches!(ch, '(' | ')' | ',' | '`' | '[' | ']' | ';')
    }) {
        let candidate = token.trim_end_matches('.');
        if candidate.starts_with("frankengit-")
            && candidate.len() > "frankengit-".len()
            && candidate
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
        {
            ids.insert(candidate.to_owned());
        }
    }
    ids
}

pub(crate) fn count_rust_tests_in_file(path: &Path) -> usize {
    let Ok(text) = fs::read_to_string(path) else {
        return 0;
    };
    let code = strip_rust_comments(&text);
    let mut count = 0usize;
    let mut remaining = code.as_str();
    while let Some(open) = remaining.find("#[") {
        let tail = &remaining[open + 2..];
        let Some(close) = tail.find(']') else {
            break;
        };
        let attr = tail[..close].trim();
        let normalized: String = attr
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect();
        if normalized == "test"
            || normalized.ends_with("::test")
            || normalized.starts_with("test(")
            || normalized.contains("::test(")
        {
            count = count.saturating_add(1);
        }
        remaining = &tail[close + 1..];
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(std::path::PathBuf);

    impl TempRoot {
        fn new(label: &str) -> Self {
            let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos());
            let dir = std::env::temp_dir().join(format!("fgit-sheaf-{label}-{nanos}-{seq}"));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(path, content).expect("write fixture file");
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn populate_clean_fixture(root: &TempRoot) {
        root.write(
            "scripts/e2e/suites/demo.sh",
            "#!/usr/bin/env bash\nexit 0\n",
        );
        root.write(
            "crates/fgit-demo/tests/degrade.rs",
            "#[test]\nfn real_degradation_test() {}\n",
        );
        root.write(
            "scripts/e2e/manifests/single-node.tsv",
            "suites-demo\tfrankengit-open1\tg1\tscripts/e2e/suites/demo.sh\tlinux\trequired\tcore\tpass\n",
        );
        root.write(
            "registries/compatibility_ledger.tsv",
            "# franken-registry-v1\nid\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus\nGCM-001\tgit_semantics\tdemo\trequired-v1\tcore\tsingle-node\tscripts/e2e/suites/demo.sh\te2e_ndjson\tnone\tfrankengit-open1\tactive\n",
        );
        root.write(
            "registries/degradation_modes.tsv",
            "# franken-registry-v1\nid\tfailure_class\tarchitecture_failure\tallowed_service_mode\tforbidden_behavior\tprofiles\towning_subsystem\towning_bead\towning_suite\tstatus\nDEG-001\tfail\tfail\tdegrade\tcorrupt\tembedded\tdemo\tfrankengit-open1\tcrates/fgit-demo/tests/degrade.rs\tactive\n",
        );
        root.write(
            "registries/attack_matrix.tsv",
            "# franken-registry-v1\nid\tthreat_model_ref\tattack_description\towning_suite\tstatus\trequired_test_symbols\nATK-001\t7.1\tattack\tcrates/fgit-demo/tests/degrade.rs\tactive\tdegrade_ok\n",
        );
        root.write(
            "registries/crate_layers.tsv",
            "# franken-registry-v1\ncrate\tlayer\tallowed_dependency_layers\towner\tstatus\nfgit-demo\tL3\tL0,L1,L2\tdemo\tactive\n",
        );
        root.write(
            "registries/invariants.tsv",
            "# franken-registry-v1\nid\towner\tstatement\tverification\trelease_blocking\tstatus\nINV-001\tdemo\tinv\tscripts/e2e/suites/demo.sh\tyes\tactive\n",
        );
        root.write(
            "registries/release_profiles.tsv",
            "# franken-registry-v1\nprofile\towner_bead\tdisposition\tnon_claim\nsingle-node\tfrankengit-open1\trequired\tnone\n",
        );
        root.write(
            ".beads/issues.jsonl",
            "{\"id\":\"frankengit-open1\",\"status\":\"open\"}\n{\"id\":\"frankengit-closed1\",\"status\":\"closed\"}\n",
        );
        root.write(
            "proofs/fg041/generated/COVERAGE_INVENTORY.md",
            "| ID | History class | Disposition | Lean theorem | Rust path bound | Gate / plan | Limit |\n|---|---|---|---|---|---|---|\n| `HIST-01` | demo | `planned-differential` | thm | crates/fgit-demo/src/lib.rs | Planned under frankengit-open1 | limit |\n",
        );
    }

    #[test]
    fn clean_glued_fixture_produces_zero_h1_cocycles() {
        let root = TempRoot::new("clean");
        populate_clean_fixture(&root);
        let mut report = Report::new();
        let ledger = check_sheaf_overlap(&root.0, &mut report);
        assert!(
            ledger.is_coherent(),
            "clean fixture must glue with H1=0, saw: {:?}",
            ledger.cocycles
        );
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(ledger.render_json().contains("\"coherent\": true"));
        assert!(ledger.render_human().contains("H1=0"));
    }

    #[test]
    fn planted_cross_registry_cocycles_fail_closed() {
        let root = TempRoot::new("planted");
        populate_clean_fixture(&root);
        // 1. Active required-v1 compat row with 0 producer suites
        root.write(
            "registries/compatibility_ledger.tsv",
            "# franken-registry-v1\nid\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus\nGCM-035\tgit_semantics\tarchive\trequired-v1\tcore\tsingle-node\tnone\te2e_ndjson\tnone\tfrankengit-open1\tactive\n",
        );
        // 2. Cited .rs file with 0 #[test] functions
        root.write(
            "crates/fgit-demo/tests/degrade.rs",
            "// #[test] in a comment does not count\npub fn helper_only() {}\n",
        );
        // 3. Planned proof row citing an already-closed bead
        root.write(
            "proofs/fg041/generated/COVERAGE_INVENTORY.md",
            "| ID | History class | Disposition | Lean theorem | Rust path bound | Gate / plan | Limit |\n|---|---|---|---|---|---|---|\n| `HIST-05` | demo | `planned-differential` | thm | crates/fgit-demo/src/lib.rs | Planned under frankengit-closed1 | limit |\n",
        );
        // 4. L3 crate declaring L3 sibling layer
        root.write(
            "registries/crate_layers.tsv",
            "# franken-registry-v1\ncrate\tlayer\tallowed_dependency_layers\towner\tstatus\nfgit-demo\tL3\tL0,L1,L2,L3\tdemo\tactive\n",
        );

        let mut report = Report::new();
        let ledger = check_sheaf_overlap(&root.0, &mut report);
        assert!(!ledger.is_coherent());
        let codes: BTreeSet<&str> = ledger.cocycles.iter().map(|c| c.code).collect();
        for expected in [
            "COMPAT_REQUIRED_WITHOUT_SUITE",
            "DEGRADATION_RS_ZERO_TESTS",
            "ATTACK_RS_ZERO_TESTS",
            "PROOF_PLANNED_CLOSED_BEAD",
            "LAYER_L3_SELF_EDGE_DECLARED",
        ] {
            assert!(
                codes.contains(expected),
                "expected cocycle `{expected}`, got {codes:?}"
            );
        }
        assert_eq!(report.errors.len(), ledger.h1_obstructions());
        assert!(ledger.render_json().contains("\"coherent\": false"));
    }

    #[test]
    fn modelled_proof_row_accepts_open_bead_and_refuses_closed_bead() {
        let root_ok = TempRoot::new("modelled_ok");
        populate_clean_fixture(&root_ok);
        root_ok.write(
            "proofs/fg041/generated/COVERAGE_INVENTORY.md",
            "| ID | History class | Disposition | Lean theorem | Rust path bound | Gate / plan | Limit |\n|---|---|---|---|---|---|---|\n| `HIST-06` | combiner | `authority-store-real-component-modelled` (modelled: FlatCombiner; owner: `frankengit-open1`) | thm | real: crates/fgit-authority/src/outcome.rs | Pending frankengit-open1 | limit |\n",
        );
        let mut report_ok = Report::new();
        let ledger_ok = check_sheaf_overlap(&root_ok.0, &mut report_ok);
        assert!(
            ledger_ok.is_coherent(),
            "modelled row citing open bead must glue cleanly, saw: {:?}",
            ledger_ok.cocycles
        );

        let root_bad = TempRoot::new("modelled_bad");
        populate_clean_fixture(&root_bad);
        root_bad.write(
            "proofs/fg041/generated/COVERAGE_INVENTORY.md",
            "| ID | History class | Disposition | Lean theorem | Rust path bound | Gate / plan | Limit |\n|---|---|---|---|---|---|---|\n| `HIST-06` | combiner | `authority-store-real-component-modelled` (modelled: FlatCombiner; owner: `frankengit-closed1`) | thm | real: crates/fgit-authority/src/outcome.rs | Pending frankengit-closed1 | limit |\n",
        );
        let mut report_bad = Report::new();
        let ledger_bad = check_sheaf_overlap(&root_bad.0, &mut report_bad);
        assert!(
            ledger_bad.cocycles.iter().any(|c| {
                c.code == "PROOF_PLANNED_CLOSED_BEAD" && c.entity == "HIST-06::frankengit-closed1"
            }),
            "modelled row citing closed bead must fail closed, saw: {:?}",
            ledger_bad.cocycles
        );
    }
}
