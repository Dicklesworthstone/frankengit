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

fn strip_line_comment(line: &str) -> &str {
    // Strip trailing `//` comments outside string literals (sufficient for
    // production Rust source checks; ignores `//` inside `"..."`).
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn scan_source(rel: &str, source: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut in_cfg_test = false;
    let mut cfg_test_brace_depth: usize = 0;
    let mut saw_cfg_test_attr = false;
    let mut pending_let_discard: Option<(usize, String)> = None;
    // Tracks `if let Ok(...) = ...File::open(...) { ... }` where directory open
    // failure is swallowed before `sync_all()` runs.
    let mut pending_if_let_header: Option<(usize, bool, String)> = None;
    let mut if_let_open_block: Option<(usize, usize, String)> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        let code = strip_line_comment(raw_line);
        let trimmed = code.trim();
        if trimmed.is_empty() {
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

        let line_no = idx + 1;

        // 1. Single-line or multi-line `let _ = ... sync_all()`.
        if let Some((start_line, first_snippet)) = pending_let_discard.take() {
            if trimmed.contains("sync_all()") {
                findings.push(Finding {
                    file: rel.to_owned(),
                    line: start_line,
                    snippet: format!("{first_snippet} {trimmed}"),
                });
            } else if !trimmed.contains(';') {
                pending_let_discard = Some((start_line, first_snippet));
            }
        }
        if let Some(pos) = trimmed.find("let _ =") {
            let tail = &trimmed[pos..];
            if tail.contains("sync_all()") {
                findings.push(Finding {
                    file: rel.to_owned(),
                    line: line_no,
                    snippet: trimmed.to_owned(),
                });
            } else if !tail.contains(';') {
                pending_let_discard = Some((line_no, trimmed.to_owned()));
            }
        }

        // 2. `if let Ok(...) = ...File::open(...) { ... sync_all() ... }`
        //    (swallows directory-open errors even when `sync_all()?` is inside).
        let opens = trimmed.bytes().filter(|&b| b == b'{').count();
        let closes = trimmed.bytes().filter(|&b| b == b'}').count();
        if let Some((start_line, depth, header_snippet)) = if_let_open_block.take() {
            if trimmed.contains("sync_all()") {
                findings.push(Finding {
                    file: rel.to_owned(),
                    line: start_line,
                    snippet: format!("{header_snippet} {trimmed}"),
                });
            } else {
                let next_depth = depth.saturating_add(opens).saturating_sub(closes);
                if next_depth > 0 {
                    if_let_open_block = Some((start_line, next_depth, header_snippet));
                }
            }
        }
        if let Some((start_line, mut saw_open, header_snippet)) = pending_if_let_header.take() {
            saw_open |= trimmed.contains("File::open(");
            if opens > 0 {
                if saw_open {
                    if trimmed.contains("sync_all()") {
                        findings.push(Finding {
                            file: rel.to_owned(),
                            line: start_line,
                            snippet: format!("{header_snippet} {trimmed}"),
                        });
                    } else {
                        let depth = opens.saturating_sub(closes);
                        if depth > 0 {
                            if_let_open_block = Some((start_line, depth, header_snippet));
                        }
                    }
                }
            } else if !trimmed.contains(';') {
                pending_if_let_header = Some((start_line, saw_open, header_snippet));
            }
        }
        if trimmed.contains("if let Ok(") {
            let saw_open = trimmed.contains("File::open(");
            if opens > 0 {
                if saw_open {
                    if trimmed.contains("sync_all()") {
                        findings.push(Finding {
                            file: rel.to_owned(),
                            line: line_no,
                            snippet: trimmed.to_owned(),
                        });
                    } else {
                        let depth = opens.saturating_sub(closes);
                        if depth > 0 {
                            if_let_open_block = Some((line_no, depth, trimmed.to_owned()));
                        }
                    }
                }
            } else {
                pending_if_let_header = Some((line_no, saw_open, trimmed.to_owned()));
            }
        }

        // 3. Explicit rebuildable-cache bypass (`sync_dir_rebuildable(`).
        let is_rebuildable_call = trimmed.contains("sync_dir_rebuildable(")
            && !trimmed.starts_with("pub fn sync_dir_rebuildable");
        if is_rebuildable_call {
            findings.push(Finding {
                file: rel.to_owned(),
                line: line_no,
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
    let planted_single = r#"
pub fn save_critical(path: &std::path::Path) -> std::io::Result<()> {
    let dir = std::fs::File::open(path)?;
    let _ = dir.sync_all();
    Ok(())
}
"#;
    let found = scan_source("crates/fgit-node/src/planted_single.rs", planted_single);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].line, 4);
    assert!(found[0].snippet.contains("let _ = dir.sync_all();"));

    let planted_multiline_let = r#"
pub fn save_critical_multiline(path: &std::path::Path) -> std::io::Result<()> {
    let _ =
        std::fs::File::open(path).and_then(|d| d.sync_all());
    Ok(())
}
"#;
    let found_ml = scan_source(
        "crates/fgit-node/src/planted_multiline.rs",
        planted_multiline_let,
    );
    assert_eq!(found_ml.len(), 1, "{found_ml:?}");
    assert_eq!(found_ml[0].line, 3);
    assert!(found_ml[0].snippet.contains("sync_all()"));

    let planted_if_let_open = r#"
pub fn save_critical_if_let(path: &std::path::Path) -> std::io::Result<()> {
    if let Ok(dir) = std::fs::File::open(path) {
        dir.sync_all()?;
    }
    Ok(())
}
"#;
    let found_if_let = scan_source(
        "crates/fgit-node/src/planted_if_let.rs",
        planted_if_let_open,
    );
    assert_eq!(found_if_let.len(), 1, "{found_if_let:?}");
    assert_eq!(found_if_let[0].line, 3);
    assert!(found_if_let[0].snippet.contains("sync_all()"));

    let planted_if_let_single_line = r#"
pub fn save_critical_if_let_one_line(path: &std::path::Path) -> std::io::Result<()> {
    if let Ok(dir) = File::open(path) { dir.sync_all()?; }
    Ok(())
}
"#;
    let found_if_let_1 = scan_source(
        "crates/fgit-node/src/planted_if_let_1.rs",
        planted_if_let_single_line,
    );
    assert_eq!(found_if_let_1.len(), 1, "{found_if_let_1:?}");
    assert_eq!(found_if_let_1[0].line, 3);
}
