//! Release-notes generator with a machine-verifiable `"Known limits"` section
//! derived from open P0 and P1 bugs in `.beads/issues.jsonl`
//! (`frankengit-release-publish-and-install-4x9ar`, deliverable 7 & AC 7).
//!
//! If any new P0 or P1 bug opens after the release notes were generated,
//! [`verify_notes_fresh`] refuses publication until notes are regenerated.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use fgit_crypto::sha256_digest;
use fgit_types::native::GitOid;

use crate::publication::ReleaseChannel;
use crate::sbom::{RELEASE_LICENSE_SPDX, json_string};
use crate::{ReleaseRefusal, hex};

/// Maximum `.beads/issues.jsonl` input size accepted (64 MiB).
pub const MAX_ISSUES_JSONL_BYTES: usize = 64 * 1024 * 1024;

/// Special non-reliance bugs named explicitly in `4x9ar` deliverable 7.
const NON_RELIANCE_WARNINGS: [(&str, &str); 3] = [
    (
        "frankengit-agent-verifier-trust-root-iwv2p",
        "Independent agent verification (`fg agent verify-ecc` / ECC verifier trust roots) must not be relied on while `frankengit-agent-verifier-trust-root-iwv2p` remains open.",
    ),
    (
        "frankengit-evidence-bound-to-commit-8d3np",
        "Imported evidence rules for branch protection must not be relied on while `frankengit-evidence-bound-to-commit-8d3np` remains open.",
    ),
    (
        "frankengit-check-receipt-containment-truth-doa10",
        "Workflow isolation claims in check receipts must not be relied on while `frankengit-check-receipt-containment-truth-doa10` remains open.",
    ),
];

/// One open P0/P1 bug extracted from `.beads/issues.jsonl`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KnownLimitBug {
    pub priority: u8,
    pub id: String,
    pub status: String,
    pub title: String,
}

/// Generated release notes and their machine-verifiable bug-set commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedReleaseNotes {
    pub markdown: String,
    pub known_limit_ids: BTreeSet<String>,
    pub non_reliance_warnings: Vec<String>,
    pub notes_sha256: [u8; 32],
}

impl GeneratedReleaseNotes {
    /// Serializes the freshness commitment metadata JSON stored alongside
    /// `RELEASE_NOTES.md` so the publisher can enforce AC 7.
    #[must_use]
    pub fn metadata_json(&self, channel: ReleaseChannel, source_commit: &GitOid) -> String {
        let mut out = String::with_capacity(512 + self.known_limit_ids.len() * 48);
        out.push_str("{\n");
        out.push_str("  \"schema\": \"frankengit.release-notes-meta.v1\",\n");
        let _ = writeln!(out, "  \"channel\": {},", json_string(channel.as_str()));
        let _ = writeln!(
            out,
            "  \"source_commit\": {},",
            json_string(&source_commit.to_string())
        );
        let _ = writeln!(
            out,
            "  \"notes_sha256\": {},",
            json_string(&hex(&self.notes_sha256))
        );
        out.push_str("  \"known_limit_bug_ids\": [");
        for (idx, id) in self.known_limit_ids.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_string(id));
        }
        out.push_str("]\n}\n");
        out
    }
}

/// Minimal bounded RFC-8259 scanner for top-level string/integer fields on one
/// JSON object line without external dependencies.
fn extract_json_string_field(line: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let bytes = line.as_bytes();
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            idx += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                idx += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                idx += 1;
            }
            b'"' if depth == 1 && line[idx..].starts_with(&needle) => {
                let mut rest = line[idx + needle.len()..].trim_start();
                if let Some(after_colon) = rest.strip_prefix(':') {
                    rest = after_colon.trim_start();
                    if let Some(after_quote) = rest.strip_prefix('"') {
                        return parse_json_string_tail(after_quote);
                    }
                }
                in_string = true;
                idx += 1;
            }
            b'"' => {
                in_string = true;
                idx += 1;
            }
            _ => idx += 1,
        }
    }
    None
}

fn parse_json_string_tail(tail: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = tail.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{08}'),
                'f' => out.push('\u{0c}'),
                'u' => {
                    let mut hex_buf = String::with_capacity(4);
                    for _ in 0..4 {
                        hex_buf.push(chars.next()?);
                    }
                    let code = u32::from_str_radix(&hex_buf, 16).ok()?;
                    if let Some(decoded) = char::from_u32(code) {
                        out.push(decoded);
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn extract_json_u8_field(line: &str, field: &str) -> Option<u8> {
    let needle = format!("\"{field}\"");
    let bytes = line.as_bytes();
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            idx += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                idx += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                idx += 1;
            }
            b'"' if depth == 1 && line[idx..].starts_with(&needle) => {
                let mut rest = line[idx + needle.len()..].trim_start();
                if let Some(after_colon) = rest.strip_prefix(':') {
                    rest = after_colon.trim_start();
                    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                    if !digits.is_empty() {
                        return digits.parse::<u8>().ok();
                    }
                }
                in_string = true;
                idx += 1;
            }
            b'"' => {
                in_string = true;
                idx += 1;
            }
            _ => idx += 1,
        }
    }
    None
}

/// Parses `.beads/issues.jsonl` and returns all non-closed P0 and P1 bugs
/// (`issue_type == "bug"`, `priority <= 1`, `status != "closed" && status != "deferred"`),
/// sorted deterministically by `(priority, id)`.
///
/// # Errors
///
/// Returns [`ReleaseRefusal::ReleaseNotesInputInvalid`] if the JSONL exceeds
/// [`MAX_ISSUES_JSONL_BYTES`] or contains a non-object line.
pub fn parse_open_p0_p1_bugs_from_jsonl(jsonl: &str) -> Result<Vec<KnownLimitBug>, ReleaseRefusal> {
    if jsonl.len() > MAX_ISSUES_JSONL_BYTES {
        return Err(ReleaseRefusal::ReleaseNotesInputInvalid {
            reason: "issues.jsonl exceeds maximum bounded size",
        });
    }
    let mut bugs = Vec::new();
    for raw in jsonl.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with('{') || !line.ends_with('}') {
            return Err(ReleaseRefusal::ReleaseNotesInputInvalid {
                reason: "issues.jsonl contains a non-object line",
            });
        }
        let Some(id) = extract_json_string_field(line, "id") else {
            return Err(ReleaseRefusal::ReleaseNotesInputInvalid {
                reason: "issues.jsonl record missing string id",
            });
        };
        let status = extract_json_string_field(line, "status").unwrap_or_default();
        let issue_type = extract_json_string_field(line, "issue_type").unwrap_or_default();
        let priority = extract_json_u8_field(line, "priority").unwrap_or(9);
        let title = extract_json_string_field(line, "title").unwrap_or_default();

        if issue_type == "bug"
            && priority <= 1
            && status != "closed"
            && status != "deferred"
            && status != "tombstone"
        {
            bugs.push(KnownLimitBug {
                priority,
                id,
                status,
                title,
            });
        }
    }
    bugs.sort();
    Ok(bugs)
}

/// Parses a `release-notes.meta.json` `known_limit_bug_ids` array back into a
/// set for freshness verification during publication.
///
/// # Errors
///
/// Returns [`ReleaseRefusal::ReleaseNotesInputInvalid`] when the metadata file
/// is malformed or missing `known_limit_bug_ids`.
pub fn parse_notes_recorded_bug_ids(meta_json: &str) -> Result<BTreeSet<String>, ReleaseRefusal> {
    let Some(pos) = meta_json.find("\"known_limit_bug_ids\"") else {
        return Err(ReleaseRefusal::ReleaseNotesInputInvalid {
            reason: "release-notes metadata missing known_limit_bug_ids",
        });
    };
    let rest = &meta_json[pos + "\"known_limit_bug_ids\"".len()..];
    let Some(open) = rest.find('[') else {
        return Err(ReleaseRefusal::ReleaseNotesInputInvalid {
            reason: "release-notes metadata known_limit_bug_ids is not an array",
        });
    };
    let after_open = &rest[open + 1..];
    let Some(close) = after_open.find(']') else {
        return Err(ReleaseRefusal::ReleaseNotesInputInvalid {
            reason: "release-notes metadata known_limit_bug_ids array is unterminated",
        });
    };
    let inner = after_open[..close].trim();
    let mut ids = BTreeSet::new();
    if inner.is_empty() {
        return Ok(ids);
    }
    for part in inner.split(',') {
        let trimmed = part.trim();
        let tail = trimmed
            .strip_prefix('"')
            .ok_or(ReleaseRefusal::ReleaseNotesInputInvalid {
                reason: "known_limit_bug_ids element is not a string",
            })?;
        let parsed =
            parse_json_string_tail(tail).ok_or(ReleaseRefusal::ReleaseNotesInputInvalid {
                reason: "known_limit_bug_ids string element is unterminated",
            })?;
        ids.insert(parsed);
    }
    Ok(ids)
}

/// Generates deterministic release notes with an explicit `"Known limits"`
/// section from all open P0 and P1 bugs.
#[must_use]
pub fn generate_release_notes(
    channel: ReleaseChannel,
    release_version: &str,
    source_commit: GitOid,
    open_bugs: &[KnownLimitBug],
) -> GeneratedReleaseNotes {
    let mut sorted: Vec<&KnownLimitBug> = open_bugs.iter().collect();
    sorted.sort();

    let known_limit_ids: BTreeSet<String> = sorted.iter().map(|b| b.id.clone()).collect();
    let mut non_reliance_warnings = Vec::new();
    for (bug_id, warning) in NON_RELIANCE_WARNINGS {
        if known_limit_ids.contains(bug_id) {
            non_reliance_warnings.push(warning.to_owned());
        }
    }

    let mut md = String::with_capacity(2048 + sorted.len() * 192);
    if channel.is_rehearsal() {
        let _ = writeln!(
            md,
            "# FrankenGit {release_version} — REHEARSAL (NOT A RELEASE)\n"
        );
        md.push_str(
            "> **NOT A RELEASE**: This bundle was built on the `rehearsal` channel and signed with a rehearsal test key. Do not deploy it as a production release.\n\n",
        );
    } else {
        let _ = writeln!(md, "# FrankenGit {release_version} (Single-Node Profile)\n");
    }
    let _ = writeln!(md, "- **Source commit**: `{source_commit}`");
    let _ = writeln!(md, "- **Channel**: `{}`", channel.as_str());
    let _ = writeln!(
        md,
        "- **Supported target**: `x86_64-unknown-linux-gnu` only (all other targets are not yet available, with no committed date; see `docs/RELEASE_TARGETS.md`)"
    );
    let _ = writeln!(
        md,
        "- **Licence**: `{RELEASE_LICENSE_SPDX}` (MIT licence plus the OpenAI/Anthropic rider; not OSI-approved open source)\n"
    );

    md.push_str("## Published Non-Claims (Single-Node Profile)\n\n");
    md.push_str("- Distributed multi-region operation (`frankengit-fg036b-distributed-faults-3ab`) is not claimed.\n");
    md.push_str("- Networked ATP-Git multi-endpoint transfer (`frankengit-root-doctrine-x2mv.4.88`) is not claimed.\n");
    md.push_str(
        "- Git LFS transfer and payload custody (`frankengit-fg053-lfs-i3h`) are not claimed.\n",
    );
    md.push_str("- Multi-tenant isolation and cross-tenant existence-oracle defenses (`frankengit-fg071-cross-tenant-oracle-nrpg`) are not claimed.\n\n");

    md.push_str("## Known limits\n\n");
    if !non_reliance_warnings.is_empty() {
        md.push_str("### Features that must not be relied on\n\n");
        for warning in &non_reliance_warnings {
            let _ = writeln!(md, "- {warning}");
        }
        md.push('\n');
    }
    if sorted.is_empty() {
        md.push_str("No open P0 or P1 bugs were recorded in `.beads/issues.jsonl` at release-notes generation time.\n");
    } else {
        md.push_str(
            "Every open P0 and P1 bug recorded in `.beads/issues.jsonl` at release-notes generation time is listed below:\n\n",
        );
        for bug in &sorted {
            let _ = writeln!(
                md,
                "- **`{}` (P{}, {})**: {}",
                bug.id, bug.priority, bug.status, bug.title
            );
            let _ = writeln!(
                md,
                "  - *Who is affected*: Single-node operators exercising this code path."
            );
            let _ = writeln!(
                md,
                "  - *What to do meanwhile*: Avoid relying on this affected behaviour until `{}` is closed; inspect `br show {}` for current mitigation.",
                bug.id, bug.id
            );
        }
    }

    let notes_sha256 = sha256_digest(md.as_bytes());
    GeneratedReleaseNotes {
        markdown: md,
        known_limit_ids,
        non_reliance_warnings,
        notes_sha256,
    }
}

/// Verifies that no new open P0 or P1 bug has appeared since `RELEASE_NOTES.md`
/// was generated (`frankengit-release-publish-and-install-4x9ar` AC 7).
///
/// # Errors
///
/// Returns [`ReleaseRefusal::ReleaseNotesStale`] naming every newly opened P0/P1
/// bug that is absent from `recorded_bug_ids`.
pub fn verify_notes_fresh(
    recorded_bug_ids: &BTreeSet<String>,
    current_open_bugs: &[KnownLimitBug],
) -> Result<(), ReleaseRefusal> {
    let mut newly_opened: Vec<String> = current_open_bugs
        .iter()
        .filter(|bug| bug.priority <= 1 && !recorded_bug_ids.contains(&bug.id))
        .map(|bug| bug.id.clone())
        .collect();
    newly_opened.sort();
    newly_opened.dedup();
    if !newly_opened.is_empty() {
        return Err(ReleaseRefusal::ReleaseNotesStale { newly_opened });
    }
    Ok(())
}
