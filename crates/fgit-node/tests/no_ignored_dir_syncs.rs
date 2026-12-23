#![forbid(unsafe_code)]
//! Static guard preventing newly introduced ignored directory `sync_all()` calls
//! in production Rust source (`frankengit-relied-on-errors-dropped-petfr`, AC 5).
//!
//! Scans `crates/*/src/**/*.rs` (excluding `#[cfg(test)]` modules and test-only
//! files) for:
//! 1. Ignored `sync_all()` calls (`let _ = ...sync_all()`, `let _ = File::open(...).and_then(...sync_all())`),
//! 2. Explicit rebuildable-cache bypasses (`sync_dir_rebuildable`).
//!
//! Every allowed occurrence must be listed below with an explicit durability
//! justification. A planted-line unit test proves that adding any unallowlisted
//! ignored `sync_all()` line fails the scan immediately.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Explicitly allowlisted non-propagated directory sync sites in production
/// source, each paired with its durability reason.
const ALLOWED_IGNORED_OR_REBUILDABLE: &[(&str, &str)] = &[
    (
        "crates/fgit-node/src/storage_maintenance/derived_index_store.rs",
        "Rebuildable sharded derived search/symbol index cache; counted and logged once via sync_dir_rebuildable.",
    ),
    (
        "crates/fgit-node/src/ancestry_metadata/persistent.rs",
        "Rebuildable derived ancestry graph metadata cache; counted and logged once via sync_dir_rebuildable.",
    ),
    (
        "crates/fgit-node/src/upload_visibility/persistence.rs",
        "Rebuildable derived upload-visibility projection cache; counted and logged once via sync_dir_rebuildable.",
    ),
    (
        "crates/fgit-node/src/bin/index_maintenance/ownership.rs",
        "Pre-start abort_open cleanup removing an unused run marker before any native work began; release() strictly propagates sync_all().",
    ),
];

#[derive(Debug, Eq, PartialEq)]
struct Finding {
    file: String,
    line: usize,
    snippet: String,
}

fn is_test_only_path(rel: &str) -> bool {
    rel.contains("/tests/")
        || rel.ends_with("/tests.rs")
        || rel.ends_with("_tests.rs")
        || rel.ends_with("_test.rs")
}

fn scan_source(rel: &str, source: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut in_cfg_test = false;
    let mut cfg_test_brace_depth: usize = 0;
    let mut saw_cfg_test_attr = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if !in_cfg_test {
            if trimmed == "#[cfg(test)]" || trimmed.starts_with("#[cfg(test)]") {
                saw_cfg_test_attr = true;
                continue;
            }
            if saw_cfg_test_attr {
                let opens = trimmed.bytes().filter(|&b| b == b'{').count();
                let closes = trimmed.bytes().filter(|&b| b == b'}').count();
                if opens > 0 {
                    in_cfg_test = true;
                    cfg_test_brace_depth = opens.saturating_sub(closes);
                    if cfg_test_brace_depth == 0 {
                        in_cfg_test = false;
                    }
                    saw_cfg_test_attr = false;
                    continue;
                }
                if trimmed.ends_with(';') {
                    // External test module declaration `mod tests;`
                    saw_cfg_test_attr = false;
                    continue;
                }
            }
        } else {
            let opens = trimmed.bytes().filter(|&b| b == b'{').count();
            let closes = trimmed.bytes().filter(|&b| b == b'}').count();
            cfg_test_brace_depth = cfg_test_brace_depth
                .saturating_add(opens)
                .saturating_sub(closes);
            if cfg_test_brace_depth == 0 {
                in_cfg_test = false;
            }
            continue;
        }

        let is_ignored_sync = trimmed.contains("let _ =") && trimmed.contains("sync_all()");
        let is_rebuildable_call = trimmed.contains("sync_dir_rebuildable(")
            && !trimmed.starts_with("pub fn sync_dir_rebuildable");
        if is_ignored_sync || is_rebuildable_call {
            findings.push(Finding {
                file: rel.to_owned(),
                line: idx + 1,
                snippet: trimmed.to_owned(),
            });
        }
    }
    findings
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn production_code_has_no_unallowlisted_ignored_folder_syncs() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crates/fgit-node/../../ is workspace root");
    let crates_dir = workspace_root.join("crates");
    let allowlist: BTreeMap<&str, &str> = ALLOWED_IGNORED_OR_REBUILDABLE.iter().copied().collect();

    let mut files = Vec::new();
    for entry in fs::read_dir(&crates_dir).expect("read crates/") {
        let entry = entry.expect("crates/ entry");
        let src = entry.path().join("src");
        if src.is_dir() {
            collect_rs_files(&src, &mut files);
        }
    }
    files.sort();

    let mut unallowlisted = Vec::new();
    let mut matched_allowed = BTreeMap::<String, usize>::new();
    for file in files {
        let rel = file
            .strip_prefix(workspace_root)
            .expect("relative path")
            .to_string_lossy()
            .replace('\\', "/");
        if is_test_only_path(&rel) {
            continue;
        }
        let content = fs::read_to_string(&file).expect("read source");
        for finding in scan_source(&rel, &content) {
            if allowlist.contains_key(finding.file.as_str()) {
                *matched_allowed.entry(finding.file.clone()).or_insert(0) += 1;
            } else {
                unallowlisted.push(finding);
            }
        }
    }

    assert!(
        unallowlisted.is_empty(),
        "Found unallowlisted ignored folder sync_all() call(s) in production source! \
         Route critical custody files through fgit_node::durable_fs::rename_and_sync_dir / sync_dir_strict \
         (or justify rebuildable caches explicitly in ALLOWED_IGNORED_OR_REBUILDABLE):\n{unallowlisted:#?}"
    );
    for (path, reason) in ALLOWED_IGNORED_OR_REBUILDABLE {
        assert!(
            !reason.is_empty(),
            "allowlisted path {path} must state a durability reason"
        );
        assert!(
            matched_allowed.get(*path).copied().unwrap_or(0) >= 1,
            "stale allowlist entry {path} no longer matches production source; remove it"
        );
    }
}

#[test]
fn planted_ignored_folder_sync_line_is_caught_by_static_guard() {
    let planted = r#"
pub fn save_critical(path: &std::path::Path) -> std::io::Result<()> {
    if let Ok(dir) = std::fs::File::open(path) {
        let _ = dir.sync_all();
    }
    Ok(())
}
"#;
    let found = scan_source("crates/fgit-node/src/planted_probe.rs", planted);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].line, 4);
    assert!(found[0].snippet.contains("let _ = dir.sync_all();"));
}
