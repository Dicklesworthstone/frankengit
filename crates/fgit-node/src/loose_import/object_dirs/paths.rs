//! Literal Git alternates paths. No shell, environment, URL or config lookup.
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::super::{ImportControl, LooseGitImportRefusal};

pub(super) fn parse(
    bytes: &[u8],
    control_path: &Path,
    control: &ImportControl<'_>,
) -> Result<Vec<PathBuf>, LooseGitImportRefusal> {
    control.checkpoint()?;
    if bytes.contains(&0) {
        return Err(invalid(control_path, "NUL in alternates control"));
    }
    let mut paths = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        control.checkpoint()?;
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let decoded;
        let path = if line.starts_with(b"\"") {
            decoded =
                unquote(line).ok_or_else(|| invalid(control_path, "malformed quoted path"))?;
            decoded.as_slice()
        } else {
            line
        };
        if path.is_empty() {
            continue;
        }
        if path.contains(&0) || path.windows(3).any(|part| part == b"://") {
            return Err(invalid(
                control_path,
                "expected a literal local directory path",
            ));
        }
        paths.push(PathBuf::from(OsStr::from_bytes(path)));
    }
    control.checkpoint()?;
    Ok(paths)
}

fn unquote(line: &[u8]) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    let mut at = 1;
    while let Some(&byte) = line.get(at) {
        at += 1;
        match byte {
            b'"' => return (at == line.len()).then_some(result),
            b'\\' => {
                let escaped = *line.get(at)?;
                at += 1;
                result.push(match escaped {
                    b'a' => 7,
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 11,
                    b'\\' | b'"' => escaped,
                    b'0'..=b'3' => {
                        let second = *line.get(at)?;
                        let third = *line.get(at + 1)?;
                        if !(b'0'..=b'7').contains(&second) || !(b'0'..=b'7').contains(&third) {
                            return None;
                        }
                        at += 2;
                        ((escaped - b'0') << 6) | ((second - b'0') << 3) | (third - b'0')
                    }
                    _ => return None,
                });
            }
            _ => result.push(byte),
        }
    }
    None
}

fn invalid(path: &Path, reason: &'static str) -> LooseGitImportRefusal {
    LooseGitImportRefusal::ObjectAlternatesInvalid {
        path: Box::new(path.to_path_buf()),
        reason,
    }
}

#[cfg(test)]
mod tests;
