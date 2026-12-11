//! Operator-owned staged-file verification for the signed web-plane channel
//! (`frankengit-epic-zy8q.25`).
//!
//! A plane message may reference a local staged file by relative path, exact
//! byte length, and SHA-256 digest. Verification inspects the file directly
//! under the configured `staging_root` (refusing symlinks, traversal, missing
//! files, length mismatches, and digest mismatches) BEFORE a single byte is
//! copied into repository quarantine.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use fgit_crypto::{DigestHasher, Sha256Hasher};

use super::{PlaneChannelRefusal, StagedFileRef};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum byte length of a relative staged-file path.
pub const MAX_STAGED_PATH_BYTES: usize = 512;

/// Validated, verified local staged file ready for bounded consumption.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedStagedFile {
    pub canonical_path: PathBuf,
    pub byte_length: u64,
    pub sha256: [u8; 32],
}

/// Validate a relative path syntax strictly before touching the filesystem.
pub fn validate_relative_staged_path(rel: &str) -> Result<PathBuf, PlaneChannelRefusal> {
    if rel.is_empty()
        || rel.len() > MAX_STAGED_PATH_BYTES
        || rel.contains('\0')
        || rel.starts_with('/')
        || rel.starts_with('\\')
    {
        return Err(PlaneChannelRefusal::StagedFileMissing {
            detail: "staged file path must be a bounded relative path".to_owned(),
        });
    }
    let mut normalized = PathBuf::new();
    let mut components = 0usize;
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(part) => {
                if part.is_empty() {
                    return Err(PlaneChannelRefusal::StagedFileMissing {
                        detail: "empty staged file path component".to_owned(),
                    });
                }
                normalized.push(part);
                components += 1;
            }
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(PlaneChannelRefusal::StagedFileMissing {
                    detail: "staged file path must contain only normal relative path components"
                        .to_owned(),
                });
            }
        }
    }
    if components == 0 || components > 32 {
        return Err(PlaneChannelRefusal::StagedFileMissing {
            detail: "staged file path depth outside allowed bounds".to_owned(),
        });
    }
    Ok(normalized)
}

/// Verify that `reference` resolves to a regular non-symlink file inside
/// `staging_root` whose exact byte length and SHA-256 digest match `reference`.
///
/// Length mismatch fails immediately from file metadata without reading the
/// file body; digest mismatch fails while streaming from the staging file so
/// zero unverified bytes ever enter repository quarantine.
pub fn verify_staged_file(
    staging_root: Option<&Path>,
    reference: &StagedFileRef,
) -> Result<VerifiedStagedFile, PlaneChannelRefusal> {
    let root = staging_root.ok_or_else(|| PlaneChannelRefusal::StagedFileMissing {
        detail: "no operator staging root is configured for plane staged files".to_owned(),
    })?;
    let root_meta =
        fs::symlink_metadata(root).map_err(|_| PlaneChannelRefusal::StagedFileMissing {
            detail: "configured staging root does not exist or is unreadable".to_owned(),
        })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(PlaneChannelRefusal::StagedFileMissing {
            detail: "configured staging root must be a regular non-symlink directory".to_owned(),
        });
    }

    let rel = validate_relative_staged_path(&reference.relative_path)?;
    let parts: Vec<_> = rel.components().collect();
    let mut cursor = root.to_path_buf();
    for part in &parts {
        cursor.push(part);
    }

    // Open descriptor-relative (`openat` + `O_NOFOLLOW | O_NONBLOCK`) on Unix so no
    // concurrent symlink swap, directory replacement, or FIFO substitution can bypass
    // containment between inspection and streaming reads.
    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{Mode, OFlags};

        let mut dir_fd = rustix::fs::open(
            root,
            OFlags::RDONLY
                | OFlags::CLOEXEC
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| PlaneChannelRefusal::StagedFileMissing {
            detail: "configured staging root must be a regular non-symlink directory".to_owned(),
        })?;

        let last_idx = parts.len() - 1;
        for part in &parts[..last_idx] {
            let Component::Normal(seg) = part else {
                return Err(PlaneChannelRefusal::StagedFileMissing {
                    detail: "staged path contains non-normal component".to_owned(),
                });
            };
            dir_fd = rustix::fs::openat(
                &dir_fd,
                *seg,
                OFlags::RDONLY
                    | OFlags::CLOEXEC
                    | OFlags::DIRECTORY
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|_| PlaneChannelRefusal::StagedFileMissing {
                detail: "staged path parent missing, not a directory, or symbolic link".to_owned(),
            })?;
        }
        let Component::Normal(file_seg) = parts[last_idx] else {
            return Err(PlaneChannelRefusal::StagedFileMissing {
                detail: "staged path leaf is not a normal component".to_owned(),
            });
        };
        let leaf_fd = rustix::fs::openat(
            &dir_fd,
            file_seg,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| PlaneChannelRefusal::StagedFileMissing {
            detail: "referenced staged file missing, unreadable, or symbolic link".to_owned(),
        })?;
        File::from(leaf_fd)
    };

    #[cfg(not(unix))]
    let mut file = {
        let mut walk = root.to_path_buf();
        for (idx, part) in parts.iter().enumerate() {
            walk.push(part);
            let meta = fs::symlink_metadata(&walk).map_err(|_| {
                PlaneChannelRefusal::StagedFileMissing {
                    detail: "referenced staged file does not exist under staging root".to_owned(),
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(PlaneChannelRefusal::StagedFileMissing {
                    detail: "symbolic links are refused inside plane staging root".to_owned(),
                });
            }
            let is_last = idx + 1 == parts.len();
            if is_last {
                if !meta.is_file() {
                    return Err(PlaneChannelRefusal::StagedFileMissing {
                        detail: "referenced staged path is not a regular file".to_owned(),
                    });
                }
                if meta.len() != reference.byte_length {
                    return Err(PlaneChannelRefusal::StagedLengthMismatch {
                        declared: reference.byte_length,
                        observed: meta.len(),
                    });
                }
            } else if !meta.is_dir() {
                return Err(PlaneChannelRefusal::StagedFileMissing {
                    detail: "staged path parent is not a directory".to_owned(),
                });
            }
        }
        File::open(&walk).map_err(|_| PlaneChannelRefusal::StagedFileMissing {
            detail: "cannot open referenced staged file".to_owned(),
        })?
    };

    let fd_meta = file
        .metadata()
        .map_err(|_| PlaneChannelRefusal::StagedFileMissing {
            detail: "cannot inspect opened staged file".to_owned(),
        })?;
    if !fd_meta.is_file() {
        return Err(PlaneChannelRefusal::StagedFileMissing {
            detail: "opened staged path is not a regular file".to_owned(),
        });
    }
    if fd_meta.len() != reference.byte_length {
        return Err(PlaneChannelRefusal::StagedLengthMismatch {
            declared: reference.byte_length,
            observed: fd_meta.len(),
        });
    }

    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut total_read = 0_u64;
    loop {
        let n = loop {
            match file.read(&mut buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return Err(PlaneChannelRefusal::StagedFileMissing {
                        detail: "I/O error reading staged file".to_owned(),
                    });
                }
            }
        };
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > reference.byte_length {
            return Err(PlaneChannelRefusal::StagedLengthMismatch {
                declared: reference.byte_length,
                observed: total_read,
            });
        }
        hasher.update(&buf[..n]);
    }
    if total_read != reference.byte_length {
        return Err(PlaneChannelRefusal::StagedLengthMismatch {
            declared: reference.byte_length,
            observed: total_read,
        });
    }
    let observed_sha256 = hasher.finish();
    if observed_sha256 != reference.sha256 {
        return Err(PlaneChannelRefusal::StagedDigestMismatch {
            declared: reference.sha256,
            observed: observed_sha256,
        });
    }
    Ok(VerifiedStagedFile {
        canonical_path: cursor,
        byte_length: total_read,
        sha256: observed_sha256,
    })
}
