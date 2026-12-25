//! Deterministic CycloneDX SBOM and SLSA provenance generation bound to one
//! locked `Cargo.lock` dependency graph and [`AttemptIdentity`]
//! (`frankengit-release-publish-and-install-4x9ar`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero external parser crates: `Cargo.lock`
//! is parsed directly from bounded `[[package]]` blocks and emitted in strict
//! sorted canonical order so identical inputs produce bit-identical JSON bytes.

use std::fmt::Write as _;

use crate::publication::ReleaseChannel;
use crate::{Asset, AttemptIdentity, HostFingerprint, ReleaseRefusal, hex};

/// Maximum `Cargo.lock` input accepted by [`parse_cargo_lock`] (16 MiB).
pub const MAX_CARGO_LOCK_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of `[[package]]` entries accepted from a lockfile.
pub const MAX_LOCKED_PACKAGES: usize = 16_384;
/// Canonical SPDX licence expression ratified by Owner Decision D14.
pub const RELEASE_LICENSE_SPDX: &str = "LicenseRef-MIT-OpenAI-Anthropic-Rider";

/// One resolved crate entry parsed from `Cargo.lock`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
    pub dependencies: Vec<String>,
}

/// Escapes a UTF-8 string as a JSON string literal (RFC 8259).
pub(crate) fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_toml_quoted_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let inner = trimmed.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

#[derive(Default)]
struct PendingPackage {
    name: Option<String>,
    version: Option<String>,
    source: Option<String>,
    checksum: Option<String>,
    dependencies: Vec<String>,
}

impl PendingPackage {
    fn finish(mut self) -> Result<LockedPackage, ReleaseRefusal> {
        let name = self.name.ok_or(ReleaseRefusal::SbomInputInvalid {
            reason: "Cargo.lock [[package]] entry missing name",
        })?;
        let version = self.version.ok_or(ReleaseRefusal::SbomInputInvalid {
            reason: "Cargo.lock [[package]] entry missing version",
        })?;
        self.dependencies.sort();
        self.dependencies.dedup();
        Ok(LockedPackage {
            name,
            version,
            source: self.source,
            checksum: self.checksum,
            dependencies: self.dependencies,
        })
    }
}

/// Parses a `Cargo.lock` document into a canonical sorted list of locked
/// packages.
///
/// # Errors
///
/// Returns [`ReleaseRefusal::SbomInputInvalid`] when the lockfile exceeds
/// [`MAX_CARGO_LOCK_BYTES`], declares more than [`MAX_LOCKED_PACKAGES`],
/// contains no packages, or has a malformed `[[package]]` entry.
pub fn parse_cargo_lock(lock_text: &str) -> Result<Vec<LockedPackage>, ReleaseRefusal> {
    if lock_text.len() > MAX_CARGO_LOCK_BYTES {
        return Err(ReleaseRefusal::SbomInputInvalid {
            reason: "Cargo.lock exceeds maximum bounded size",
        });
    }
    let mut packages: Vec<LockedPackage> = Vec::new();
    let mut current: Option<PendingPackage> = None;
    let mut in_deps_array = false;

    for raw_line in lock_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[package]]" {
            if in_deps_array {
                return Err(ReleaseRefusal::SbomInputInvalid {
                    reason: "unterminated dependencies array before next [[package]]",
                });
            }
            if let Some(pending) = current.take() {
                packages.push(pending.finish()?);
                if packages.len() > MAX_LOCKED_PACKAGES {
                    return Err(ReleaseRefusal::SbomInputInvalid {
                        reason: "Cargo.lock package count exceeds bound",
                    });
                }
            }
            current = Some(PendingPackage::default());
            continue;
        }
        let Some(pending) = current.as_mut() else {
            continue;
        };
        if in_deps_array {
            if line == "]" {
                in_deps_array = false;
                continue;
            }
            let item = line.trim_end_matches(',').trim();
            let parsed = parse_toml_quoted_value(item).ok_or(ReleaseRefusal::SbomInputInvalid {
                reason: "malformed string inside Cargo.lock dependencies array",
            })?;
            pending.dependencies.push(parsed);
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "name" => {
                pending.name = Some(parse_toml_quoted_value(val).ok_or(
                    ReleaseRefusal::SbomInputInvalid {
                        reason: "malformed package name in Cargo.lock",
                    },
                )?);
            }
            "version" => {
                pending.version = Some(parse_toml_quoted_value(val).ok_or(
                    ReleaseRefusal::SbomInputInvalid {
                        reason: "malformed package version in Cargo.lock",
                    },
                )?);
            }
            "source" => {
                pending.source = Some(parse_toml_quoted_value(val).ok_or(
                    ReleaseRefusal::SbomInputInvalid {
                        reason: "malformed package source in Cargo.lock",
                    },
                )?);
            }
            "checksum" => {
                pending.checksum = Some(parse_toml_quoted_value(val).ok_or(
                    ReleaseRefusal::SbomInputInvalid {
                        reason: "malformed package checksum in Cargo.lock",
                    },
                )?);
            }
            "dependencies" => {
                if val == "[" {
                    in_deps_array = true;
                } else if val == "[]" {
                    // Empty inline dependency list.
                } else if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                {
                    for part in inner.split(',') {
                        let item = part.trim();
                        if !item.is_empty() {
                            let parsed = parse_toml_quoted_value(item).ok_or(
                                ReleaseRefusal::SbomInputInvalid {
                                    reason: "malformed inline Cargo.lock dependency",
                                },
                            )?;
                            pending.dependencies.push(parsed);
                        }
                    }
                } else {
                    return Err(ReleaseRefusal::SbomInputInvalid {
                        reason: "unsupported dependencies syntax in Cargo.lock",
                    });
                }
            }
            _ => {}
        }
    }

    if in_deps_array {
        return Err(ReleaseRefusal::SbomInputInvalid {
            reason: "unterminated dependencies array at EOF",
        });
    }
    if let Some(pending) = current.take() {
        packages.push(pending.finish()?);
    }
    if packages.is_empty() {
        return Err(ReleaseRefusal::SbomInputInvalid {
            reason: "Cargo.lock declared zero packages",
        });
    }
    if packages.len() > MAX_LOCKED_PACKAGES {
        return Err(ReleaseRefusal::SbomInputInvalid {
            reason: "Cargo.lock package count exceeds bound",
        });
    }
    packages.sort();
    Ok(packages)
}

/// Generates a deterministic CycloneDX 1.5 JSON SBOM bound to the locked
/// dependency graph and [`AttemptIdentity`].
#[must_use]
pub fn generate_cyclonedx_sbom_json(
    attempt: &AttemptIdentity,
    channel: ReleaseChannel,
    release_version: &str,
    packages: &[LockedPackage],
) -> String {
    let mut sorted: Vec<&LockedPackage> = packages.iter().collect();
    sorted.sort();
    let commit_hex = attempt.source_commit().to_string();
    let attempt_hex = hex(&attempt.digest());
    let tree_hex = hex(&attempt.tree_digest());

    let mut out = String::with_capacity(4096 + sorted.len() * 192);
    out.push_str("{\n");
    out.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    out.push_str("  \"specVersion\": \"1.5\",\n");
    out.push_str("  \"version\": 1,\n");
    let _ = writeln!(
        out,
        "  \"serialNumber\": {},",
        json_string(&format!("urn:frankengit:sbom:{attempt_hex}"))
    );
    out.push_str("  \"metadata\": {\n");
    out.push_str("    \"component\": {\n");
    out.push_str("      \"type\": \"application\",\n");
    out.push_str("      \"name\": \"frankengit\",\n");
    let _ = writeln!(out, "      \"version\": {},", json_string(release_version));
    let _ = writeln!(
        out,
        "      \"licenses\": [{{\"expression\": {}}}]",
        json_string(RELEASE_LICENSE_SPDX)
    );
    out.push_str("    },\n");
    out.push_str("    \"properties\": [\n");
    let _ = writeln!(
        out,
        "      {{\"name\": \"frankengit:channel\", \"value\": {}}},",
        json_string(channel.as_str())
    );
    let _ = writeln!(
        out,
        "      {{\"name\": \"frankengit:not_a_release\", \"value\": {}}},",
        json_string(if channel.is_rehearsal() {
            "true"
        } else {
            "false"
        })
    );
    let _ = writeln!(
        out,
        "      {{\"name\": \"frankengit:source_commit\", \"value\": {}}},",
        json_string(&commit_hex)
    );
    let _ = writeln!(
        out,
        "      {{\"name\": \"frankengit:tree_digest\", \"value\": {}}},",
        json_string(&tree_hex)
    );
    let _ = writeln!(
        out,
        "      {{\"name\": \"frankengit:attempt_digest\", \"value\": {}}}",
        json_string(&attempt_hex)
    );
    out.push_str("    ]\n");
    out.push_str("  },\n");
    out.push_str("  \"components\": [\n");
    for (idx, pkg) in sorted.iter().enumerate() {
        let comma = if idx + 1 == sorted.len() { "" } else { "," };
        let purl = format!("pkg:cargo/{}@{}", pkg.name, pkg.version);
        out.push_str("    {\n");
        out.push_str("      \"type\": \"library\",\n");
        let _ = writeln!(out, "      \"name\": {},", json_string(&pkg.name));
        let _ = writeln!(out, "      \"version\": {},", json_string(&pkg.version));
        let _ = writeln!(out, "      \"purl\": {},", json_string(&purl));
        if let Some(checksum) = &pkg.checksum {
            let _ = writeln!(
                out,
                "      \"hashes\": [{{\"alg\": \"SHA-256\", \"content\": {}}}],",
                json_string(checksum)
            );
        }
        let source_val = pkg.source.as_deref().unwrap_or("workspace");
        let _ = writeln!(
            out,
            "      \"properties\": [{{\"name\": \"cargo:source\", \"value\": {}}}]",
            json_string(source_val)
        );
        let _ = writeln!(out, "    }}{comma}");
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Generates a deterministic SLSA v1.0 provenance statement JSON covering the
/// declared release subjects and bound to [`AttemptIdentity`].
#[must_use]
pub fn generate_provenance_json(
    attempt: &AttemptIdentity,
    channel: ReleaseChannel,
    release_version: &str,
    target_triple: &str,
    toolchain_channel: &str,
    host: &HostFingerprint,
    assets: &[Asset],
) -> String {
    let mut sorted_assets: Vec<&Asset> = assets.iter().collect();
    sorted_assets.sort_by(|a, b| a.path().cmp(b.path()));
    let commit_hex = attempt.source_commit().to_string();
    let attempt_hex = hex(&attempt.digest());
    let tree_hex = hex(&attempt.tree_digest());

    let mut out = String::with_capacity(2048 + sorted_assets.len() * 128);
    out.push_str("{\n");
    out.push_str("  \"_type\": \"https://in-toto.io/Statement/v1\",\n");
    out.push_str("  \"predicateType\": \"https://slsa.dev/provenance/v1\",\n");
    out.push_str("  \"subject\": [\n");
    for (idx, asset) in sorted_assets.iter().enumerate() {
        let comma = if idx + 1 == sorted_assets.len() {
            ""
        } else {
            ","
        };
        let _ = writeln!(
            out,
            "    {{\"name\": {}, \"digest\": {{\"sha256\": {}}}}}{comma}",
            json_string(asset.path()),
            json_string(&hex(&asset.digest()))
        );
    }
    out.push_str("  ],\n");
    out.push_str("  \"predicate\": {\n");
    out.push_str("    \"buildDefinition\": {\n");
    out.push_str("      \"buildType\": \"https://frankengit.invalid/dsr/single-node/v1\",\n");
    out.push_str("      \"externalParameters\": {\n");
    let _ = writeln!(
        out,
        "        \"channel\": {},",
        json_string(channel.as_str())
    );
    let _ = writeln!(
        out,
        "        \"not_a_release\": {},",
        if channel.is_rehearsal() {
            "true"
        } else {
            "false"
        }
    );
    let _ = writeln!(
        out,
        "        \"release_version\": {},",
        json_string(release_version)
    );
    let _ = writeln!(
        out,
        "        \"license\": {},",
        json_string(RELEASE_LICENSE_SPDX)
    );
    let _ = writeln!(
        out,
        "        \"target_triple\": {},",
        json_string(target_triple)
    );
    let _ = writeln!(
        out,
        "        \"toolchain_channel\": {}",
        json_string(toolchain_channel)
    );
    out.push_str("      },\n");
    out.push_str("      \"resolvedDependencies\": [\n");
    let _ = writeln!(
        out,
        "        {{\"uri\": \"git+local://frankengit\", \"digest\": {{\"gitCommit\": {}, \"treeSha256\": {}}}}}",
        json_string(&commit_hex),
        json_string(&tree_hex)
    );
    out.push_str("      ]\n");
    out.push_str("    },\n");
    out.push_str("    \"runDetails\": {\n");
    out.push_str("      \"builder\": {\n");
    let _ = writeln!(
        out,
        "        \"id\": {}",
        json_string(&format!(
            "dsr://host/{}/{}/{}",
            host.target, host.os, host.arch
        ))
    );
    out.push_str("      },\n");
    out.push_str("      \"metadata\": {\n");
    let _ = writeln!(
        out,
        "        \"invocationId\": {}",
        json_string(&attempt_hex)
    );
    out.push_str("      }\n");
    out.push_str("    }\n");
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}
