//! Validated relative Git worktree/index paths with traversal refusal.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::PorcelainError;

/// Maximum length in bytes for a single validated repository path.
pub const MAX_REPO_PATH_BYTES: usize = 4096;

/// Canonical relative POSIX path inside a Git worktree or index.
///
/// Always uses `/` as separator, contains no `.`, `..`, empty, or `.git`
/// (ASCII case-insensitive) components, and no NUL/control characters or
/// backslashes.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RepoPath(String);

impl RepoPath {
    /// Validates and constructs a relative repository path.
    pub fn try_new(raw: &str) -> Result<Self, PorcelainError> {
        if raw.is_empty() {
            return Err(PorcelainError::InvalidPath {
                path: raw.to_owned(),
                reason: "path must not be empty",
            });
        }
        if raw.len() > MAX_REPO_PATH_BYTES {
            return Err(PorcelainError::ResourceLimit {
                resource: "repo_path_bytes",
                limit: MAX_REPO_PATH_BYTES,
                observed: raw.len(),
            });
        }
        if raw.starts_with('/') || raw.ends_with('/') {
            return Err(PorcelainError::InvalidPath {
                path: raw.to_owned(),
                reason: "path must be relative without leading or trailing slash",
            });
        }
        for byte in raw.bytes() {
            if byte == 0 || byte < 0x20 || byte == 0x7f || byte == b'\\' {
                return Err(PorcelainError::InvalidPath {
                    path: raw.to_owned(),
                    reason: "path contains forbidden control byte or backslash",
                });
            }
        }
        for component in raw.split('/') {
            if component.is_empty() || component == "." || component == ".." {
                return Err(PorcelainError::InvalidPath {
                    path: raw.to_owned(),
                    reason: "path contains empty, '.', or '..' component",
                });
            }
            if component.eq_ignore_ascii_case(".git") {
                return Err(PorcelainError::InvalidPath {
                    path: raw.to_owned(),
                    reason: "path must not reference .git metadata directory",
                });
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated POSIX path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the validated UTF-8 path bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Iterates over the validated path components.
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    /// Resolves this relative path strictly beneath `worktree_root`.
    #[must_use]
    pub fn join_under(&self, worktree_root: &Path) -> PathBuf {
        let mut out = worktree_root.to_path_buf();
        for comp in self.components() {
            out.push(comp);
        }
        out
    }

    /// Validates that no existing prefix component under `worktree_root` is a
    /// host symlink that could redirect writes outside the worktree.
    pub fn verify_no_symlink_prefix(&self, worktree_root: &Path) -> Result<(), PorcelainError> {
        let mut cur = worktree_root.to_path_buf();
        let parts: Vec<&str> = self.components().collect();
        for (idx, comp) in parts.iter().enumerate() {
            cur.push(comp);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(PorcelainError::InvalidPath {
                            path: self.0.clone(),
                            reason: "symlink encountered along worktree path",
                        });
                    }
                    if idx + 1 < parts.len() && !meta.file_type().is_dir() {
                        return Err(PorcelainError::InvalidPath {
                            path: self.0.clone(),
                            reason: "non-directory parent component in worktree",
                        });
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => return Err(PorcelainError::io("symlink_metadata", &err)),
            }
        }
        Ok(())
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
