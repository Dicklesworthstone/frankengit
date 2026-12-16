//! Git `.git/config` parser, writer, and credential redaction helpers.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::PorcelainError;

const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// A single key/value entry inside a Git configuration file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigEntry {
    /// Lowercased section name (e.g. `core`, `remote`, `branch`, `user`).
    pub section: String,
    /// Optional case-sensitive subsection name (e.g. `origin`, `main`).
    pub subsection: Option<String>,
    /// Lowercased variable key (e.g. `url`, `bare`, `fetch`).
    pub key: String,
    /// Unescaped string value.
    pub value: String,
}

impl ConfigEntry {
    /// Returns the canonical Git dotted key spelling (`section[.subsection].key`).
    #[must_use]
    pub fn canonical_key(&self) -> String {
        match &self.subsection {
            Some(sub) => format!("{}.{}.{}", self.section, sub, self.key),
            None => format!("{}.{}", self.section, self.key),
        }
    }
}

/// Parsed in-memory representation of a `.git/config` file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GitConfig {
    entries: Vec<ConfigEntry>,
}

impl GitConfig {
    /// Creates an empty configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Loads and parses a `.git/config` file from disk within bounded size.
    pub fn load(path: &Path) -> Result<Self, PorcelainError> {
        let text = crate::read_regular_file_string_bounded(
            path,
            MAX_CONFIG_BYTES,
            "git_config_bytes",
            "read config",
        )?;
        Self::parse(&text)
    }

    /// Parses Git INI-style config text.
    pub fn parse(text: &str) -> Result<Self, PorcelainError> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(PorcelainError::ResourceLimit {
                resource: "git_config_bytes",
                limit: MAX_CONFIG_BYTES,
                observed: text.len(),
            });
        }
        let mut entries = Vec::new();
        let mut current_section: Option<(String, Option<String>)> = None;

        for (line_idx, raw_line) in text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') {
                let Some(close) = trimmed.rfind(']') else {
                    return Err(PorcelainError::InvalidConfig {
                        detail: format!("line {}: unterminated section header", line_idx + 1),
                    });
                };
                let trailing = trimmed[close + 1..].trim();
                if !trailing.is_empty() && !trailing.starts_with('#') && !trailing.starts_with(';')
                {
                    return Err(PorcelainError::InvalidConfig {
                        detail: format!(
                            "line {}: unexpected trailing tokens after ']'",
                            line_idx + 1
                        ),
                    });
                }
                let header = trimmed[1..close].trim();
                let (section, subsection) = parse_section_header(header, line_idx + 1)?;
                current_section = Some((section, subsection));
                continue;
            }

            let Some((section, subsection)) = current_section.as_ref() else {
                return Err(PorcelainError::InvalidConfig {
                    detail: format!("line {}: variable outside any [section]", line_idx + 1),
                });
            };

            let (raw_key, raw_val) = match trimmed.find('=') {
                Some(pos) => (&trimmed[..pos], Some(&trimmed[pos + 1..])),
                None => (trimmed, None),
            };
            let key = raw_key.trim().to_ascii_lowercase();
            validate_var_name(&key, line_idx + 1)?;
            let value = match raw_val {
                Some(v) => unescape_config_value(v.trim(), line_idx + 1)?,
                None => "true".to_owned(),
            };
            entries.push(ConfigEntry {
                section: section.clone(),
                subsection: subsection.clone(),
                key,
                value,
            });
        }

        Ok(Self { entries })
    }

    /// Returns all entries in file order.
    #[must_use]
    pub fn entries(&self) -> &[ConfigEntry] {
        &self.entries
    }

    /// Looks up the last (winning) value for a dotted Git key (`section[.subsection].key`).
    pub fn get_string(&self, full_key: &str) -> Result<Option<&str>, PorcelainError> {
        let (sec, sub, key) = split_full_key(full_key)?;
        Ok(self
            .entries
            .iter()
            .rev()
            .find(|e| e.section == sec && e.subsection == sub && e.key == key)
            .map(|e| e.value.as_str()))
    }

    /// Returns all values for a multi-valued dotted Git key in order.
    pub fn get_all(&self, full_key: &str) -> Result<Vec<&str>, PorcelainError> {
        let (sec, sub, key) = split_full_key(full_key)?;
        Ok(self
            .entries
            .iter()
            .filter(|e| e.section == sec && e.subsection == sub && e.key == key)
            .map(|e| e.value.as_str())
            .collect())
    }

    /// Looks up a boolean Git config key (`true`/`yes`/`on`/`1` vs `false`/`no`/`off`/`0`).
    pub fn get_bool(&self, full_key: &str) -> Result<Option<bool>, PorcelainError> {
        let Some(raw) = self.get_string(full_key)? else {
            return Ok(None);
        };
        let lower = raw.to_ascii_lowercase();
        match lower.as_str() {
            "true" | "yes" | "on" | "1" => Ok(Some(true)),
            "false" | "no" | "off" | "0" | "" => Ok(Some(false)),
            _ => Err(PorcelainError::InvalidConfig {
                detail: format!("invalid boolean value '{raw}' for key '{full_key}'"),
            }),
        }
    }

    /// Replaces any existing entries for `full_key` with a single new value.
    pub fn set(&mut self, full_key: &str, value: &str) -> Result<(), PorcelainError> {
        validate_config_value(value)?;
        let (section, subsection, key) = split_full_key(full_key)?;
        self.entries
            .retain(|e| !(e.section == section && e.subsection == subsection && e.key == key));
        self.entries.push(ConfigEntry {
            section,
            subsection,
            key,
            value: value.to_owned(),
        });
        Ok(())
    }

    /// Appends a multi-valued entry (e.g. multiple `remote.<name>.fetch` refspecs).
    pub fn add(&mut self, full_key: &str, value: &str) -> Result<(), PorcelainError> {
        validate_config_value(value)?;
        let (section, subsection, key) = split_full_key(full_key)?;
        self.entries.push(ConfigEntry {
            section,
            subsection,
            key,
            value: value.to_owned(),
        });
        Ok(())
    }

    /// Removes all entries matching `full_key`, returning whether any existed.
    pub fn unset(&mut self, full_key: &str) -> Result<bool, PorcelainError> {
        let (section, subsection, key) = split_full_key(full_key)?;
        let before = self.entries.len();
        self.entries
            .retain(|e| !(e.section == section && e.subsection == subsection && e.key == key));
        Ok(self.entries.len() < before)
    }

    /// Renders canonical Git INI config text.
    #[must_use]
    pub fn render(&self) -> String {
        type SectionGroup<'a> = ((&'a str, Option<&'a str>), Vec<(&'a str, &'a str)>);
        let mut out = String::new();
        let mut grouped: Vec<SectionGroup<'_>> = Vec::new();
        for entry in &self.entries {
            let group_key = (entry.section.as_str(), entry.subsection.as_deref());
            if let Some((_, vars)) = grouped.iter_mut().find(|(k, _)| *k == group_key) {
                vars.push((entry.key.as_str(), entry.value.as_str()));
            } else {
                grouped.push((group_key, vec![(entry.key.as_str(), entry.value.as_str())]));
            }
        }
        for ((section, subsection), vars) in grouped {
            match subsection {
                Some(sub) => {
                    out.push('[');
                    out.push_str(section);
                    out.push_str(" \"");
                    out.push_str(&escape_config_string(sub));
                    out.push_str("\"]\n");
                }
                None => {
                    out.push('[');
                    out.push_str(section);
                    out.push_str("]\n");
                }
            }
            for (k, v) in vars {
                out.push('\t');
                out.push_str(k);
                out.push_str(" = ");
                out.push_str(&format_config_value(v));
                out.push('\n');
            }
        }
        out
    }

    /// Atomically writes config bytes through `<path>.lock` with fsync and rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), PorcelainError> {
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(PorcelainError::InvalidPath {
                path: path.display().to_string(),
                reason: "refusing to overwrite symlink or non-regular config file",
            });
        }
        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = std::path::PathBuf::from(lock_os);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    PorcelainError::LockBusy {
                        path: lock_path.display().to_string(),
                    }
                } else {
                    PorcelainError::io("create config lock", &err)
                }
            })?;
        let rendered = self.render();
        let write_res = file
            .write_all(rendered.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&lock_path);
            return Err(PorcelainError::io("write config lock", &err));
        }
        fs::rename(&lock_path, path).map_err(|err| {
            let _ = fs::remove_file(&lock_path);
            PorcelainError::io("rename config lock", &err)
        })
    }
}

/// Redacts embedded password/token credentials from URL strings before logging
/// or returning telemetry (e.g. `https://user:secret@host/repo` ->
/// `https://user:[REDACTED]@host/repo`, `https://token@host/repo` ->
/// `https://[REDACTED]@host/repo`).
#[must_use]
pub fn redact_url_credentials(raw: &str) -> String {
    let Some(scheme_pos) = raw.find("://") else {
        return raw.to_owned();
    };
    let authority_start = scheme_pos + 3;
    let rest = &raw[authority_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return raw.to_owned();
    };
    let userinfo = &authority[..at_pos];
    let host_and_tail = &rest[at_pos..];
    let redacted_userinfo = match userinfo.find(':') {
        Some(colon) => format!("{}:[REDACTED]", &userinfo[..colon]),
        None => "[REDACTED]".to_owned(),
    };
    format!(
        "{}{}{}",
        &raw[..authority_start],
        redacted_userinfo,
        host_and_tail
    )
}

/// Returns all configuration entries with URL credentials and sensitive
/// header/token keys redacted for safe logging and evidence reports.
#[must_use]
pub fn redact_config_for_log(config: &GitConfig) -> Vec<(String, String)> {
    config
        .entries()
        .iter()
        .map(|entry| {
            let full = entry.canonical_key();
            let lower_key = entry.key.to_ascii_lowercase();
            let val = if lower_key.contains("password")
                || lower_key.contains("token")
                || lower_key.contains("secret")
                || lower_key == "extraheader"
            {
                "[REDACTED]".to_owned()
            } else {
                redact_url_credentials(&entry.value)
            };
            (full, val)
        })
        .collect()
}

fn split_full_key(full: &str) -> Result<(String, Option<String>, String), PorcelainError> {
    let Some(first_dot) = full.find('.') else {
        return Err(PorcelainError::InvalidConfig {
            detail: format!("config key '{full}' must contain at least one '.'"),
        });
    };
    let Some(last_dot) = full.rfind('.') else {
        return Err(PorcelainError::InvalidConfig {
            detail: format!("config key '{full}' must contain '.'"),
        });
    };
    let section = full[..first_dot].to_ascii_lowercase();
    let key = full[last_dot + 1..].to_ascii_lowercase();
    validate_section_name(&section, 0)?;
    validate_var_name(&key, 0)?;
    let subsection = if first_dot == last_dot {
        None
    } else {
        let sub = &full[first_dot + 1..last_dot];
        if sub.bytes().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
            return Err(PorcelainError::InvalidConfig {
                detail: format!("config subsection '{sub}' contains forbidden control byte"),
            });
        }
        Some(sub.to_owned())
    };
    Ok((section, subsection, key))
}

fn validate_config_value(value: &str) -> Result<(), PorcelainError> {
    if value.bytes().any(|b| matches!(b, 0 | b'\r')) {
        return Err(PorcelainError::InvalidConfig {
            detail: "config value contains forbidden NUL or CR byte".to_owned(),
        });
    }
    Ok(())
}

fn parse_section_header(
    header: &str,
    line_no: usize,
) -> Result<(String, Option<String>), PorcelainError> {
    if let Some(quote_start) = header.find('"') {
        let section = header[..quote_start].trim().to_ascii_lowercase();
        validate_section_name(&section, line_no)?;
        let rest = &header[quote_start + 1..];
        let mut sub = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    let Some(escaped) = chars.next() else {
                        return Err(PorcelainError::InvalidConfig {
                            detail: format!("line {line_no}: dangling escape in subsection"),
                        });
                    };
                    sub.push(escaped);
                }
                '"' => {
                    closed = true;
                    break;
                }
                other => sub.push(other),
            }
        }
        if !closed || !chars.as_str().trim().is_empty() {
            return Err(PorcelainError::InvalidConfig {
                detail: format!("line {line_no}: malformed subsection header"),
            });
        }
        Ok((section, Some(sub)))
    } else if let Some(dot) = header.find('.') {
        let section = header[..dot].to_ascii_lowercase();
        validate_section_name(&section, line_no)?;
        let sub = header[dot + 1..].to_owned();
        Ok((section, Some(sub)))
    } else {
        let section = header.to_ascii_lowercase();
        validate_section_name(&section, line_no)?;
        Ok((section, None))
    }
}

fn validate_section_name(name: &str, line_no: usize) -> Result<(), PorcelainError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(PorcelainError::InvalidConfig {
            detail: format!("line {line_no}: invalid section name '{name}'"),
        });
    }
    Ok(())
}

fn validate_var_name(name: &str, line_no: usize) -> Result<(), PorcelainError> {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err(PorcelainError::InvalidConfig {
            detail: format!("line {line_no}: empty variable name"),
        });
    };
    if !first.is_ascii_alphabetic() || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(PorcelainError::InvalidConfig {
            detail: format!("line {line_no}: invalid variable name '{name}'"),
        });
    }
    Ok(())
}

fn unescape_config_value(raw: &str, line_no: usize) -> Result<String, PorcelainError> {
    let mut out = String::new();
    let mut trimmed_len = 0_usize;
    let mut in_quotes = false;
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                trimmed_len = out.len();
            }
            '\\' => {
                let Some(next) = chars.next() else {
                    return Err(PorcelainError::InvalidConfig {
                        detail: format!("line {line_no}: dangling escape in value"),
                    });
                };
                match next {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => out.push(other),
                }
                trimmed_len = out.len();
            }
            '#' | ';' if !in_quotes => break,
            other => {
                out.push(other);
                if in_quotes || !matches!(other, ' ' | '\t') {
                    trimmed_len = out.len();
                }
            }
        }
    }
    if in_quotes {
        return Err(PorcelainError::InvalidConfig {
            detail: format!("line {line_no}: unterminated quoted value"),
        });
    }
    out.truncate(trimmed_len);
    Ok(out)
}

fn escape_config_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            other => out.push(other),
        }
    }
    out
}

fn format_config_value(raw: &str) -> String {
    let needs_quotes = raw.starts_with(' ')
        || raw.ends_with(' ')
        || raw.starts_with('\t')
        || raw.ends_with('\t')
        || raw.contains('#')
        || raw.contains(';')
        || raw.contains('"')
        || raw.contains('\\')
        || raw.contains('\n')
        || raw.contains('\t')
        || raw.contains('\u{0008}');
    if needs_quotes {
        format!("\"{}\"", escape_config_string(raw))
    } else {
        raw.to_owned()
    }
}
