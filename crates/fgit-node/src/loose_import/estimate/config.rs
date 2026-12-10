//! Bounded, read-only inspection of Git repository configuration, object
//! format, shallow grafts, and partial-clone markers for `fg estimate`.
//!
//! No Git configuration command is executed and no remote or external object
//! source is contacted.

use std::path::Path;

use fgit_types::GitHashAlgorithm;

use super::EstimateRefusal;
use crate::loose_import::LooseGitImportRefusal;
use crate::loose_import::control::ImportControl;
use crate::loose_import::source_io::{BoundedInputClass, path_metadata, read_regular_bounded};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_SHALLOW_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RepositoryConfigInfo {
    pub(super) object_format: GitHashAlgorithm,
    pub(super) has_shallow: bool,
    pub(super) has_partial_clone: bool,
}

/// Inspect `<common_dir>/config`, `<common_dir>/shallow`, and `<common_dir>/reftable`
/// read-only to establish the native Git object format and incomplete-history flags.
pub(super) fn inspect_repository(
    common_directory: &Path,
    control: &ImportControl<'_>,
) -> Result<RepositoryConfigInfo, EstimateRefusal> {
    control.checkpoint()?;

    // Reftable ref storage is not supported by the files-based local importer.
    let reftable = common_directory.join("reftable");
    if path_metadata(&reftable, "inspect source ref storage", control)?.is_some() {
        return Err(EstimateRefusal::UnsupportedObjectFormat {
            detail: "repository uses reftable ref storage, which local import does not admit"
                .to_owned(),
        });
    }

    let mut format_version: u32 = 0;
    let mut object_format_name: Option<String> = None;
    let mut has_partial_clone = false;
    let mut unknown_extensions: Vec<String> = Vec::new();
    let mut ref_storage: Option<String> = None;

    let config_path = common_directory.join("config");
    if let Some(metadata) = path_metadata(&config_path, "inspect repository config", control)? {
        if metadata.file_type().is_symlink() {
            return Err(LooseGitImportRefusal::SymbolicLink(Box::new(config_path)).into());
        }
        let bytes = read_regular_bounded(
            &config_path,
            "read repository config",
            "repository config file",
            MAX_CONFIG_BYTES,
            BoundedInputClass::DirectoryControl,
            control,
        )?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| EstimateRefusal::UnsupportedObjectFormat {
                detail: format!(
                    "repository config {} is not valid UTF-8",
                    config_path.display()
                ),
            })?;
        parse_git_config(
            text,
            &mut format_version,
            &mut object_format_name,
            &mut has_partial_clone,
            &mut ref_storage,
            &mut unknown_extensions,
        )?;
    }

    if format_version > 1 {
        return Err(EstimateRefusal::UnsupportedObjectFormat {
            detail: format!(
                "unsupported core.repositoryformatversion={format_version} (only 0 and 1 are supported)"
            ),
        });
    }

    if let Some(storage) = ref_storage.as_deref()
        && !storage.eq_ignore_ascii_case("files")
    {
        return Err(EstimateRefusal::UnsupportedObjectFormat {
            detail: format!("unsupported extensions.refstorage={storage:?}"),
        });
    }

    if format_version >= 1 && !unknown_extensions.is_empty() {
        return Err(EstimateRefusal::UnsupportedObjectFormat {
            detail: format!(
                "unsupported Git repository extension(s): {}",
                unknown_extensions.join(", ")
            ),
        });
    }

    let object_format = match object_format_name.as_deref() {
        None => GitHashAlgorithm::Sha1,
        Some(name) if name.eq_ignore_ascii_case("sha1") => GitHashAlgorithm::Sha1,
        Some(name) if name.eq_ignore_ascii_case("sha256") => {
            if format_version == 0 {
                return Err(EstimateRefusal::UnsupportedObjectFormat {
                    detail:
                        "extensions.objectformat=sha256 requires core.repositoryformatversion=1"
                            .to_owned(),
                });
            }
            GitHashAlgorithm::Sha256
        }
        Some(other) => {
            return Err(EstimateRefusal::UnsupportedObjectFormat {
                detail: format!("unsupported object format {other:?} (supported: sha1, sha256)"),
            });
        }
    };

    let shallow_path = common_directory.join("shallow");
    let has_shallow =
        if let Some(metadata) = path_metadata(&shallow_path, "inspect shallow file", control)? {
            if metadata.file_type().is_symlink() {
                return Err(LooseGitImportRefusal::SymbolicLink(Box::new(shallow_path)).into());
            }
            let bytes = read_regular_bounded(
                &shallow_path,
                "read shallow file",
                "shallow boundary file",
                MAX_SHALLOW_BYTES,
                BoundedInputClass::RefControl,
                control,
            )?;
            bytes.iter().any(|b| !b.is_ascii_whitespace())
        } else {
            false
        };

    Ok(RepositoryConfigInfo {
        object_format,
        has_shallow,
        has_partial_clone,
    })
}

fn parse_git_config(
    text: &str,
    format_version: &mut u32,
    object_format_name: &mut Option<String>,
    has_partial_clone: &mut bool,
    ref_storage: &mut Option<String>,
    unknown_extensions: &mut Vec<String>,
) -> Result<(), EstimateRefusal> {
    let mut section = String::new();
    let mut has_subsection = false;

    for raw_line in text.lines() {
        let line = strip_config_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                let header = rest[..end].trim();
                if let Some((sec, _sub)) = header.split_once(char::is_whitespace) {
                    section = sec.to_ascii_lowercase();
                    has_subsection = true;
                } else {
                    section = header.to_ascii_lowercase();
                    has_subsection = false;
                }
            }
            continue;
        }
        if has_subsection {
            continue;
        }
        let (key_raw, val_raw) = match line.split_once('=') {
            Some((k, v)) => (k.trim(), unquote_config_value(v.trim())),
            None => (line.trim(), String::from("true")),
        };
        let key = key_raw.to_ascii_lowercase();
        if section == "core" && key == "repositoryformatversion" {
            let parsed =
                val_raw
                    .parse::<u32>()
                    .map_err(|_| EstimateRefusal::UnsupportedObjectFormat {
                        detail: format!("invalid core.repositoryformatversion={val_raw:?}"),
                    })?;
            *format_version = parsed;
        } else if section == "extensions" {
            match key.as_str() {
                "objectformat" => *object_format_name = Some(val_raw),
                "partialclone" => {
                    if !val_raw.is_empty() {
                        *has_partial_clone = true;
                    }
                }
                "refstorage" => *ref_storage = Some(val_raw),
                "worktreeconfig" | "relativeworktrees" | "noop" | "preciousobjects" => {}
                other => unknown_extensions.push(other.to_owned()),
            }
        }
    }
    Ok(())
}

fn strip_config_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' | ';' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_config_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => in_quotes = !in_quotes,
            other => out.push(other),
        }
    }
    let _ = in_quotes;
    out
}
