//! Git reference store (`.git/HEAD`, loose refs, `packed-refs`) with atomic
//! lockfile compare-and-swap (CAS) updates and stale-expected-ref refusal.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fgit_types::{GitHashAlgorithm, GitOid, RefName};

use crate::PorcelainError;

const MAX_REF_FILE_BYTES: usize = 16 * 1024;
const MAX_PACKED_REFS_BYTES: usize = 16 * 1024 * 1024;
const MAX_REFS_DIR_DEPTH: usize = 64;

/// Expected predecessor value for an atomic compare-and-swap ref mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpectedOldOid {
    /// Unconditional update (used only when caller explicitly requests force).
    Any,
    /// Reference must not exist yet (atomic creation).
    MustNotExist,
    /// Reference must currently resolve to this exact OID.
    Exact(GitOid),
}

/// Decoded contents of `.git/HEAD`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeadTarget {
    /// Symbolic branch reference (e.g. `refs/heads/main`).
    Symbolic(RefName),
    /// Detached commit OID.
    Detached(GitOid),
}

/// Pure-Rust Git reference store rooted at `<git_dir>`.
#[derive(Clone, Debug)]
pub struct RefStore {
    git_dir: PathBuf,
    format: GitHashAlgorithm,
}

impl RefStore {
    /// Opens the reference store for `<git_dir>` and `format`.
    #[must_use]
    pub fn new(git_dir: &Path, format: GitHashAlgorithm) -> Self {
        Self {
            git_dir: git_dir.to_path_buf(),
            format,
        }
    }

    /// Reads `.git/HEAD` as either a symbolic reference or detached OID.
    pub fn read_head(&self) -> Result<HeadTarget, PorcelainError> {
        let head_path = self.git_dir.join("HEAD");
        let text = crate::read_regular_file_string_bounded(
            &head_path,
            MAX_REF_FILE_BYTES,
            "git_ref_bytes",
            "read HEAD",
        )?;
        let trimmed = text.trim();
        if let Some(target) = trimmed.strip_prefix("ref:") {
            let ref_str = target.trim();
            let name = parse_ref_name(ref_str)?;
            Ok(HeadTarget::Symbolic(name))
        } else {
            let oid = GitOid::from_hex(self.format, trimmed).map_err(|err| {
                PorcelainError::InvalidOid {
                    detail: format!("invalid detached HEAD OID: {err}"),
                }
            })?;
            Ok(HeadTarget::Detached(oid))
        }
    }

    /// Resolves `HEAD` to its target OID if unborn returns `Ok(None)`.
    pub fn resolve_head(&self) -> Result<Option<GitOid>, PorcelainError> {
        match self.read_head()? {
            HeadTarget::Detached(oid) => Ok(Some(oid)),
            HeadTarget::Symbolic(ref_name) => self.resolve_ref(&ref_name),
        }
    }

    /// Writes `.git/HEAD` atomically as `ref: <target>\n`.
    pub fn write_symbolic_head(&self, target: &RefName) -> Result<(), PorcelainError> {
        let head_path = self.git_dir.join("HEAD");
        crate::ensure_no_symlink_components_under(&self.git_dir, &head_path)?;
        let lock_path = self.git_dir.join("HEAD.lock");
        let payload = format!("ref: {}\n", target.as_str_lossy());
        write_atomic_lock(&lock_path, &head_path, payload.as_bytes())
    }

    /// Writes `.git/HEAD` atomically as a detached OID.
    pub fn write_detached_head(&self, oid: GitOid) -> Result<(), PorcelainError> {
        self.check_domain(&oid)?;
        let head_path = self.git_dir.join("HEAD");
        crate::ensure_no_symlink_components_under(&self.git_dir, &head_path)?;
        let lock_path = self.git_dir.join("HEAD.lock");
        let payload = format!("{oid}\n");
        write_atomic_lock(&lock_path, &head_path, payload.as_bytes())
    }

    /// Resolves a full validated reference name (loose takes precedence over `packed-refs`).
    pub fn resolve_ref(&self, ref_name: &RefName) -> Result<Option<GitOid>, PorcelainError> {
        let mut current = ref_name.clone();
        for _ in 0..8 {
            let loose_path = self.loose_ref_path(&current);
            crate::ensure_no_symlink_components_under(&self.git_dir, &loose_path)?;
            if let Some(raw_bytes) = crate::read_optional_regular_file_bounded(
                &loose_path,
                MAX_REF_FILE_BYTES,
                "git_ref_bytes",
                "read loose ref",
            )? {
                let text = String::from_utf8(raw_bytes).map_err(|err| PorcelainError::Io {
                    operation: "read loose ref",
                    detail: format!("loose ref is not valid UTF-8: {err}"),
                })?;
                let trimmed = text.trim();
                if let Some(sym) = trimmed.strip_prefix("ref:") {
                    current = parse_ref_name(sym.trim())?;
                    continue;
                }
                let oid = GitOid::from_hex(self.format, trimmed).map_err(|err| {
                    PorcelainError::InvalidOid {
                        detail: format!("invalid ref {}: {err}", current.as_str_lossy()),
                    }
                })?;
                return Ok(Some(oid));
            }
            let packed = self.read_packed_refs()?;
            return Ok(packed.get(&current).copied());
        }
        Err(PorcelainError::InvalidRefName {
            name: ref_name.as_str_lossy(),
            detail: "symbolic reference depth exceeded 8".to_owned(),
        })
    }

    /// Lists all resolved references under `refs/` in canonical ascending `RefName` order.
    pub fn list_refs(&self) -> Result<BTreeMap<RefName, GitOid>, PorcelainError> {
        let mut refs = self.read_packed_refs()?;
        let refs_root = self.git_dir.join("refs");
        match fs::symlink_metadata(&refs_root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(PorcelainError::InvalidPath {
                        path: refs_root.display().to_string(),
                        reason: "refusing symlinked or non-directory refs root",
                    });
                }
                self.collect_loose_refs(&refs_root, "refs", 0, &mut refs)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(PorcelainError::io("stat refs dir", &err)),
        }
        Ok(refs)
    }

    /// Atomically updates `ref_name` to `new_oid` iff the current value matches
    /// `expected`. Fails closed with [`PorcelainError::StaleExpectedRef`]
    /// without mutating the reference on mismatch.
    pub fn update_ref_cas(
        &self,
        ref_name: &RefName,
        expected: ExpectedOldOid,
        new_oid: GitOid,
    ) -> Result<(), PorcelainError> {
        self.check_domain(&new_oid)?;
        if let ExpectedOldOid::Exact(exp) = expected {
            self.check_domain(&exp)?;
        }
        let target_path = self.loose_ref_path(ref_name);
        crate::ensure_no_symlink_components_under(&self.git_dir, &target_path)?;
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| PorcelainError::io("create ref parent dir", &err))?;
        }
        let lock_path = lock_path_for(&target_path);
        let mut lock = LockFileGuard::create(lock_path)?;

        let observed = self.resolve_ref(ref_name)?;
        if !expected_matches(expected, observed) {
            return Err(PorcelainError::StaleExpectedRef {
                reference: ref_name.as_str_lossy(),
                expected: match expected {
                    ExpectedOldOid::Any | ExpectedOldOid::MustNotExist => None,
                    ExpectedOldOid::Exact(oid) => Some(oid),
                },
                observed,
            });
        }

        let payload = format!("{new_oid}\n");
        lock.write_and_rename(payload.as_bytes(), &target_path, "ref lock")
    }

    /// Atomically deletes `ref_name` iff its current value matches `expected`.
    pub fn delete_ref_cas(
        &self,
        ref_name: &RefName,
        expected: ExpectedOldOid,
    ) -> Result<(), PorcelainError> {
        if let ExpectedOldOid::Exact(exp) = expected {
            self.check_domain(&exp)?;
        }
        let target_path = self.loose_ref_path(ref_name);
        crate::ensure_no_symlink_components_under(&self.git_dir, &target_path)?;
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| PorcelainError::io("create ref parent dir", &err))?;
        }
        let lock_path = lock_path_for(&target_path);
        let _lock = LockFileGuard::create(lock_path)?;
        let observed = self.resolve_ref(ref_name)?;
        if !expected_matches(expected, observed) {
            return Err(PorcelainError::StaleExpectedRef {
                reference: ref_name.as_str_lossy(),
                expected: match expected {
                    ExpectedOldOid::Any | ExpectedOldOid::MustNotExist => None,
                    ExpectedOldOid::Exact(oid) => Some(oid),
                },
                observed,
            });
        }
        match fs::symlink_metadata(&target_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(PorcelainError::InvalidPath {
                        path: target_path.display().to_string(),
                        reason: "refusing to delete symlink or non-regular loose ref",
                    });
                }
                fs::remove_file(&target_path)
                    .map_err(|err| PorcelainError::io("remove loose ref", &err))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(PorcelainError::io("stat loose ref", &err)),
        }
        let mut packed = self.read_packed_refs()?;
        if packed.remove(ref_name).is_some() {
            self.write_packed_refs(&packed)?;
        }
        Ok(())
    }

    fn check_domain(&self, oid: &GitOid) -> Result<(), PorcelainError> {
        if oid.algorithm() != self.format {
            return Err(PorcelainError::HashDomainMismatch {
                expected: self.format,
                observed: oid.algorithm(),
            });
        }
        Ok(())
    }

    fn loose_ref_path(&self, ref_name: &RefName) -> PathBuf {
        let mut path = self.git_dir.clone();
        for comp in ref_name.as_str_lossy().split('/') {
            path.push(comp);
        }
        path
    }

    fn collect_loose_refs(
        &self,
        dir: &Path,
        prefix: &str,
        depth: usize,
        out: &mut BTreeMap<RefName, GitOid>,
    ) -> Result<(), PorcelainError> {
        if depth > MAX_REFS_DIR_DEPTH {
            return Err(PorcelainError::ResourceLimit {
                resource: "refs_dir_depth",
                limit: MAX_REFS_DIR_DEPTH,
                observed: depth,
            });
        }
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|err| PorcelainError::io("read refs dir", &err))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| PorcelainError::io("iter refs dir", &err))?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if Path::new(name_str)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
            {
                continue;
            }
            let full_name = format!("{prefix}/{name_str}");
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|err| PorcelainError::io("stat ref entry", &err))?;
            if meta.file_type().is_symlink() {
                return Err(PorcelainError::InvalidPath {
                    path: path.display().to_string(),
                    reason: "refusing symlink inside refs directory",
                });
            }
            if meta.file_type().is_dir() {
                self.collect_loose_refs(&path, &full_name, depth + 1, out)?;
            } else if meta.file_type().is_file() {
                let ref_name = parse_ref_name(&full_name)?;
                if let Some(oid) = self.resolve_ref(&ref_name)? {
                    out.insert(ref_name, oid);
                }
            }
        }
        Ok(())
    }

    fn read_packed_refs(&self) -> Result<BTreeMap<RefName, GitOid>, PorcelainError> {
        let path = self.git_dir.join("packed-refs");
        let Some(raw) = crate::read_optional_regular_file_bounded(
            &path,
            MAX_PACKED_REFS_BYTES,
            "packed_refs_bytes",
            "read packed-refs",
        )?
        else {
            return Ok(BTreeMap::new());
        };
        let text = String::from_utf8(raw).map_err(|err| PorcelainError::Io {
            operation: "read packed-refs",
            detail: format!("packed-refs is not valid UTF-8: {err}"),
        })?;
        let mut out = BTreeMap::new();
        for (line_idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                continue;
            }
            let Some((oid_str, ref_str)) = trimmed.split_once(' ') else {
                return Err(PorcelainError::CorruptObject {
                    detail: format!(
                        "malformed packed-refs line {}: missing space separator",
                        line_idx + 1
                    ),
                });
            };
            let oid = GitOid::from_hex(self.format, oid_str.trim()).map_err(|err| {
                PorcelainError::InvalidOid {
                    detail: format!("invalid packed-refs OID: {err}"),
                }
            })?;
            let ref_name = parse_ref_name(ref_str.trim())?;
            out.insert(ref_name, oid);
        }
        Ok(out)
    }

    fn write_packed_refs(&self, refs: &BTreeMap<RefName, GitOid>) -> Result<(), PorcelainError> {
        let target = self.git_dir.join("packed-refs");
        crate::ensure_no_symlink_components_under(&self.git_dir, &target)?;
        let lock = self.git_dir.join("packed-refs.lock");
        let mut out = String::from("# pack-refs with: peeled fully-peeled sorted \n");
        for (name, oid) in refs {
            use std::fmt::Write as _;
            let _ = writeln!(out, "{oid} {}", name.as_str_lossy());
        }
        write_atomic_lock(&lock, &target, out.as_bytes())
    }
}

/// Validates a full Git reference name (e.g. `refs/heads/main`).
pub fn parse_ref_name(name: &str) -> Result<RefName, PorcelainError> {
    RefName::try_new(name.as_bytes()).map_err(|err| PorcelainError::InvalidRefName {
        name: name.to_owned(),
        detail: err.to_string(),
    })
}

trait RefNameExt {
    fn as_str_lossy(&self) -> String;
}

impl RefNameExt for RefName {
    fn as_str_lossy(&self) -> String {
        String::from_utf8_lossy(self.as_bytes()).into_owned()
    }
}

const fn expected_matches(expected: ExpectedOldOid, observed: Option<GitOid>) -> bool {
    match expected {
        ExpectedOldOid::Any => true,
        ExpectedOldOid::MustNotExist => observed.is_none(),
        ExpectedOldOid::Exact(exp) => match observed {
            Some(obs) => eq_oid(exp, obs),
            None => false,
        },
    }
}

const fn eq_oid(a: GitOid, b: GitOid) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0;
    while i < ab.len() {
        if ab[i] != bb[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn lock_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

struct LockFileGuard {
    path: PathBuf,
    file: Option<fs::File>,
    armed: bool,
}

impl LockFileGuard {
    fn create(path: PathBuf) -> Result<Self, PorcelainError> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    PorcelainError::LockBusy {
                        path: path.display().to_string(),
                    }
                } else {
                    PorcelainError::io("create lockfile", &err)
                }
            })?;
        Ok(Self {
            path,
            file: Some(file),
            armed: true,
        })
    }

    fn write_and_rename(
        &mut self,
        bytes: &[u8],
        target: &Path,
        op: &'static str,
    ) -> Result<(), PorcelainError> {
        let mut file = self.file.take().ok_or_else(|| PorcelainError::Io {
            operation: op,
            detail: "lockfile already consumed".to_owned(),
        })?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|err| PorcelainError::io(op, &err))?;
        drop(file);
        fs::rename(&self.path, target).map_err(|err| PorcelainError::io(op, &err))?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for LockFileGuard {
    fn drop(&mut self) {
        let _ = self.file.take();
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_atomic_lock(
    lock_path: &Path,
    target_path: &Path,
    bytes: &[u8],
) -> Result<(), PorcelainError> {
    let mut lock = LockFileGuard::create(lock_path.to_path_buf())?;
    lock.write_and_rename(bytes, target_path, "lockfile")
}
