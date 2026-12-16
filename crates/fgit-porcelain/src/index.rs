//! Binary Git `.git/index` (`DIRC` v2/v3) codec, staging mutations,
//! `write-tree`, and `read-tree`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use fgit_crypto::{sha1_digest, sha256_digest};
use fgit_git_object::{
    AcceptanceProfile, ObjectType, TreeEntry, compare_tree_entries, emit_tree, parse_tree,
};
use fgit_types::{GitHashAlgorithm, GitOid};

use crate::PorcelainError;
use crate::object_store::{ObjectStore, oid_from_raw_bytes};
use crate::path::RepoPath;

const DIRC_MAGIC: &[u8; 4] = b"DIRC";
const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_INDEX_ENTRIES: usize = 500_000;
const MAX_TREE_DEPTH: usize = 128;

/// Canonical Git file modes recorded in `.git/index` and tree objects.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IndexMode {
    Regular,
    Executable,
    Symlink,
    Gitlink,
}

impl IndexMode {
    /// Returns the 32-bit POSIX mode word encoded in `.git/index`.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::Regular => 0o100_644,
            Self::Executable => 0o100_755,
            Self::Symlink => 0o120_000,
            Self::Gitlink => 0o160_000,
        }
    }

    /// Decodes a 32-bit mode word from `.git/index`.
    #[must_use]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0o100_644 => Some(Self::Regular),
            0o100_755 => Some(Self::Executable),
            0o120_000 => Some(Self::Symlink),
            0o160_000 => Some(Self::Gitlink),
            _ => None,
        }
    }

    /// Returns the canonical ASCII octal mode bytes for Git tree objects.
    #[must_use]
    pub const fn tree_mode_bytes(self) -> &'static [u8] {
        match self {
            Self::Regular => b"100644",
            Self::Executable => b"100755",
            Self::Symlink => b"120000",
            Self::Gitlink => b"160000",
        }
    }

    /// Parses canonical tree mode bytes into an [`IndexMode`].
    pub fn from_tree_mode_bytes(raw: &[u8]) -> Result<Self, PorcelainError> {
        match raw {
            b"100644" => Ok(Self::Regular),
            b"100755" => Ok(Self::Executable),
            b"120000" => Ok(Self::Symlink),
            b"160000" => Ok(Self::Gitlink),
            _ => Err(PorcelainError::InvalidIndex {
                detail: format!(
                    "unsupported tree entry mode '{}'",
                    String::from_utf8_lossy(raw)
                ),
            }),
        }
    }
}

/// One entry in a Git `.git/index` (`DIRC` v2/v3) file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexEntry {
    pub ctime_sec: u32,
    pub ctime_nsec: u32,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
    pub dev: u32,
    pub ino: u32,
    pub mode: IndexMode,
    pub uid: u32,
    pub gid: u32,
    pub file_size: u32,
    pub oid: GitOid,
    pub stage: u8,
    pub assume_valid: bool,
    pub path: RepoPath,
}

impl IndexEntry {
    /// Creates an index entry with zeroed stat cache fields (still fully valid in Git).
    #[must_use]
    pub const fn new_statless(
        path: RepoPath,
        oid: GitOid,
        mode: IndexMode,
        file_size: u32,
    ) -> Self {
        Self {
            ctime_sec: 0,
            ctime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            dev: 0,
            ino: 0,
            mode,
            uid: 0,
            gid: 0,
            file_size,
            oid,
            stage: 0,
            assume_valid: false,
            path,
        }
    }

    /// Populates POSIX stat metadata from a host file's metadata using Git's
    /// low-32-bit truncation semantics (`read-cache.c`).
    #[cfg(unix)]
    #[must_use]
    pub fn with_host_metadata(mut self, meta: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        let low32_u64 = |v: u64| u32::try_from(v & u64::from(u32::MAX)).unwrap_or(0);
        let low32_i64 = |v: i64| low32_u64(u64::from_ne_bytes(v.to_ne_bytes()));
        self.ctime_sec = low32_i64(meta.ctime());
        self.ctime_nsec = low32_i64(meta.ctime_nsec());
        self.mtime_sec = low32_i64(meta.mtime());
        self.mtime_nsec = low32_i64(meta.mtime_nsec());
        self.dev = low32_u64(meta.dev());
        self.ino = low32_u64(meta.ino());
        self.uid = meta.uid();
        self.gid = meta.gid();
        self.file_size = low32_u64(meta.size());
        self
    }
}

/// In-memory representation of a Git `.git/index` file (`DIRC` v2/v3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitIndex {
    format: GitHashAlgorithm,
    version: u32,
    entries: Vec<IndexEntry>,
}

impl GitIndex {
    /// Creates an empty v2 index in the requested hash domain.
    #[must_use]
    pub const fn new(format: GitHashAlgorithm) -> Self {
        Self {
            format,
            version: 2,
            entries: Vec::new(),
        }
    }

    /// Loads `<git_dir>/index` if present, or returns an empty index if unborn.
    pub fn load_or_empty(git_dir: &Path, format: GitHashAlgorithm) -> Result<Self, PorcelainError> {
        let index_path = git_dir.join("index");
        let Some(bytes) = crate::read_optional_regular_file_bounded(
            &index_path,
            MAX_INDEX_BYTES,
            "git_index_bytes",
            "read git index",
        )?
        else {
            return Ok(Self::new(format));
        };
        Self::decode(&bytes, format)
    }

    /// Returns the object format domain (`Sha1` or `Sha256`).
    #[must_use]
    pub const fn format(&self) -> GitHashAlgorithm {
        self.format
    }

    /// Returns the `DIRC` format version (2 or 3).
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Returns index entries in canonical `(path, stage)` order.
    #[must_use]
    pub fn entries(&self) -> &[IndexEntry] {
        &self.entries
    }

    /// Looks up the stage-0 entry for `path`.
    #[must_use]
    pub fn get(&self, path: &RepoPath) -> Option<&IndexEntry> {
        self.entries
            .iter()
            .find(|e| e.path == *path && e.stage == 0)
    }

    /// Inserts or replaces an entry, maintaining canonical Git sort order and
    /// enforcing hash-domain consistency.
    pub fn upsert(&mut self, entry: IndexEntry) -> Result<(), PorcelainError> {
        if entry.oid.algorithm() != self.format {
            return Err(PorcelainError::HashDomainMismatch {
                expected: self.format,
                observed: entry.oid.algorithm(),
            });
        }
        if entry.stage > 3 {
            return Err(PorcelainError::InvalidIndex {
                detail: format!("invalid index stage {}", entry.stage),
            });
        }
        self.entries
            .retain(|e| !(e.path == entry.path && e.stage == entry.stage));
        self.entries.push(entry);
        self.sort_canonical();
        Ok(())
    }

    /// Removes all stage entries for `path`, returning whether any existed.
    pub fn remove(&mut self, path: &RepoPath) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.path != *path);
        self.entries.len() < before
    }

    /// Formats entries in exact `git ls-files --stage` format:
    /// `<mode:06o> <oid> <stage>\t<path>\n`.
    #[must_use]
    pub fn format_ls_files_stage(&self) -> String {
        let mut out = String::new();
        for entry in &self.entries {
            use std::fmt::Write as _;
            let _ = writeln!(
                out,
                "{:06o} {} {}\t{}",
                entry.mode.to_u32(),
                entry.oid,
                entry.stage,
                entry.path
            );
        }
        out
    }

    /// Encodes the index as binary `DIRC` v2 bytes with trailing SHA-1/SHA-256 checksum.
    pub fn encode(&self) -> Result<Vec<u8>, PorcelainError> {
        let count =
            u32::try_from(self.entries.len()).map_err(|_| PorcelainError::InvalidIndex {
                detail: "index entry count exceeds u32".to_owned(),
            })?;
        let mut out = Vec::with_capacity(12 + self.entries.len() * 88 + self.format.digest_len());
        out.extend_from_slice(DIRC_MAGIC);
        out.extend_from_slice(&2_u32.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());

        let oid_len = self.format.digest_len();
        let fixed_before_path = 40 + oid_len + 2;

        for entry in &self.entries {
            if entry.oid.algorithm() != self.format {
                return Err(PorcelainError::HashDomainMismatch {
                    expected: self.format,
                    observed: entry.oid.algorithm(),
                });
            }
            out.extend_from_slice(&entry.ctime_sec.to_be_bytes());
            out.extend_from_slice(&entry.ctime_nsec.to_be_bytes());
            out.extend_from_slice(&entry.mtime_sec.to_be_bytes());
            out.extend_from_slice(&entry.mtime_nsec.to_be_bytes());
            out.extend_from_slice(&entry.dev.to_be_bytes());
            out.extend_from_slice(&entry.ino.to_be_bytes());
            out.extend_from_slice(&entry.mode.to_u32().to_be_bytes());
            out.extend_from_slice(&entry.uid.to_be_bytes());
            out.extend_from_slice(&entry.gid.to_be_bytes());
            out.extend_from_slice(&entry.file_size.to_be_bytes());
            out.extend_from_slice(entry.oid.as_bytes());

            let path_bytes = entry.path.as_bytes();
            let name_len = u16::try_from(path_bytes.len().min(0x0fff)).unwrap_or(0x0fff);
            let assume_bit: u16 = if entry.assume_valid { 0x8000 } else { 0 };
            let stage_bits: u16 = u16::from(entry.stage & 0x03) << 12;
            let flags = assume_bit | stage_bits | name_len;
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(path_bytes);

            let total_before_nul = fixed_before_path + path_bytes.len();
            let pad = 8 - (total_before_nul % 8);
            out.extend(std::iter::repeat_n(0, pad));
        }

        match self.format {
            GitHashAlgorithm::Sha1 => out.extend_from_slice(&sha1_digest(&out)),
            GitHashAlgorithm::Sha256 => out.extend_from_slice(&sha256_digest(&out)),
        }
        Ok(out)
    }

    /// Decodes and checksum-verifies binary `DIRC` v2/v3 `.git/index` bytes.
    pub fn decode(bytes: &[u8], format: GitHashAlgorithm) -> Result<Self, PorcelainError> {
        if bytes.len() > MAX_INDEX_BYTES {
            return Err(PorcelainError::ResourceLimit {
                resource: "git_index_bytes",
                limit: MAX_INDEX_BYTES,
                observed: bytes.len(),
            });
        }
        let oid_len = format.digest_len();
        if bytes.len() < 12 + oid_len {
            return Err(PorcelainError::InvalidIndex {
                detail: "truncated DIRC header or trailer checksum".to_owned(),
            });
        }
        let (body, trailer) = bytes.split_at(bytes.len() - oid_len);
        let checksum_ok = match format {
            GitHashAlgorithm::Sha1 => sha1_digest(body).as_slice() == trailer,
            GitHashAlgorithm::Sha256 => sha256_digest(body).as_slice() == trailer,
        };
        if !checksum_ok {
            return Err(PorcelainError::InvalidIndex {
                detail: "DIRC trailing checksum mismatch".to_owned(),
            });
        }
        if &body[..4] != DIRC_MAGIC {
            return Err(PorcelainError::InvalidIndex {
                detail: "missing DIRC signature".to_owned(),
            });
        }
        let version = read_be_u32(body, 4)?;
        if version != 2 && version != 3 {
            return Err(PorcelainError::InvalidIndex {
                detail: format!("unsupported DIRC index version {version} (supported: 2, 3)"),
            });
        }
        let entry_count = usize::try_from(read_be_u32(body, 8)?).unwrap_or(usize::MAX);
        if entry_count > MAX_INDEX_ENTRIES {
            return Err(PorcelainError::ResourceLimit {
                resource: "git_index_entries",
                limit: MAX_INDEX_ENTRIES,
                observed: entry_count,
            });
        }

        let mut cursor = 12_usize;
        let mut entries = Vec::with_capacity(entry_count.min(4096));
        for _ in 0..entry_count {
            let entry_start = cursor;
            if cursor + 40 + oid_len + 2 > body.len() {
                return Err(PorcelainError::InvalidIndex {
                    detail: "truncated index entry header".to_owned(),
                });
            }
            let ctime_sec = read_be_u32(body, cursor)?;
            let ctime_nsec = read_be_u32(body, cursor + 4)?;
            let mtime_sec = read_be_u32(body, cursor + 8)?;
            let mtime_nsec = read_be_u32(body, cursor + 12)?;
            let dev = read_be_u32(body, cursor + 16)?;
            let ino = read_be_u32(body, cursor + 20)?;
            let raw_mode = read_be_u32(body, cursor + 24)?;
            let mode =
                IndexMode::from_u32(raw_mode).ok_or_else(|| PorcelainError::InvalidIndex {
                    detail: format!("unsupported index mode 0o{raw_mode:o}"),
                })?;
            let uid = read_be_u32(body, cursor + 28)?;
            let gid = read_be_u32(body, cursor + 32)?;
            let file_size = read_be_u32(body, cursor + 36)?;
            cursor += 40;

            let oid = oid_from_raw_bytes(format, &body[cursor..cursor + oid_len])?;
            cursor += oid_len;

            let flags = read_be_u16(body, cursor)?;
            cursor += 2;
            let assume_valid = (flags & 0x8000) != 0;
            let extended = (flags & 0x4000) != 0;
            let stage = u8::try_from((flags >> 12) & 0x03).unwrap_or(0);
            if extended {
                if version < 3 || cursor + 2 > body.len() {
                    return Err(PorcelainError::InvalidIndex {
                        detail: "extended flags present in v2 index or truncated".to_owned(),
                    });
                }
                cursor += 2;
            }

            let nul_rel = body[cursor..].iter().position(|&b| b == 0).ok_or_else(|| {
                PorcelainError::InvalidIndex {
                    detail: "unterminated index entry path".to_owned(),
                }
            })?;
            let path_bytes = &body[cursor..cursor + nul_rel];
            let path_str =
                std::str::from_utf8(path_bytes).map_err(|_| PorcelainError::InvalidIndex {
                    detail: "non-UTF8 index path".to_owned(),
                })?;
            let path = RepoPath::try_new(path_str)?;

            let nul_pos = cursor + nul_rel;
            let entry_len = ((nul_pos - entry_start) + 8) & !7;
            cursor =
                entry_start
                    .checked_add(entry_len)
                    .ok_or_else(|| PorcelainError::InvalidIndex {
                        detail: "index entry offset overflow".to_owned(),
                    })?;
            if cursor > body.len() {
                return Err(PorcelainError::InvalidIndex {
                    detail: "truncated index entry padding".to_owned(),
                });
            }

            entries.push(IndexEntry {
                ctime_sec,
                ctime_nsec,
                mtime_sec,
                mtime_nsec,
                dev,
                ino,
                mode,
                uid,
                gid,
                file_size,
                oid,
                stage,
                assume_valid,
                path,
            });
        }

        // Skip optional trailing Git index cache extensions (e.g. TREE, EOIE, IEOT, UNTR).
        while cursor < body.len() {
            if cursor + 8 > body.len() {
                return Err(PorcelainError::InvalidIndex {
                    detail: "truncated index extension header".to_owned(),
                });
            }
            let sig = &body[cursor..cursor + 4];
            let ext_len = usize::try_from(read_be_u32(body, cursor + 4)?).unwrap_or(usize::MAX);
            cursor = cursor
                .checked_add(8)
                .and_then(|v| v.checked_add(ext_len))
                .ok_or_else(|| PorcelainError::InvalidIndex {
                    detail: "index extension length overflow".to_owned(),
                })?;
            if cursor > body.len() {
                return Err(PorcelainError::InvalidIndex {
                    detail: format!(
                        "truncated index extension '{}'",
                        String::from_utf8_lossy(sig)
                    ),
                });
            }
        }

        let mut index = Self {
            format,
            version,
            entries,
        };
        index.sort_canonical();
        for pair in index.entries.windows(2) {
            if pair[0].path == pair[1].path && pair[0].stage == pair[1].stage {
                return Err(PorcelainError::InvalidIndex {
                    detail: format!(
                        "duplicate index entry '{}' at stage {}",
                        pair[0].path, pair[0].stage
                    ),
                });
            }
        }
        Ok(index)
    }

    /// Atomically persists `<git_dir>/index` via `<git_dir>/index.lock`.
    pub fn save_atomic(&self, git_dir: &Path) -> Result<(), PorcelainError> {
        let encoded = self.encode()?;
        let index_path = git_dir.join("index");
        crate::ensure_no_symlink_components_under(git_dir, &index_path)?;
        let lock_path = git_dir.join("index.lock");
        let mut lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    PorcelainError::LockBusy {
                        path: lock_path.display().to_string(),
                    }
                } else {
                    PorcelainError::io("create index.lock", &err)
                }
            })?;
        let write_res = lock.write_all(&encoded).and_then(|()| lock.sync_all());
        drop(lock);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&lock_path);
            return Err(PorcelainError::io("write index.lock", &err));
        }
        fs::rename(&lock_path, &index_path).map_err(|err| {
            let _ = fs::remove_file(&lock_path);
            PorcelainError::io("rename index.lock", &err)
        })
    }

    /// Builds canonical nested Git tree objects in `store` from stage-0 index entries.
    pub fn write_tree(&self, store: &ObjectStore) -> Result<GitOid, PorcelainError> {
        if store.format() != self.format {
            return Err(PorcelainError::HashDomainMismatch {
                expected: store.format(),
                observed: self.format,
            });
        }
        let mut root = TreeBuildNode::default();
        for entry in &self.entries {
            if entry.stage != 0 {
                return Err(PorcelainError::InvalidIndex {
                    detail: format!(
                        "cannot write-tree with unmerged stage-{} entry '{}'",
                        entry.stage, entry.path
                    ),
                });
            }
            let parts: Vec<&str> = entry.path.components().collect();
            insert_tree_leaf(&mut root, &parts, entry.mode, entry.oid)?;
        }
        emit_tree_node(&root, store)
    }

    /// Reconstructs a clean stage-0 [`GitIndex`] by recursively walking a tree OID.
    pub fn from_tree(store: &ObjectStore, tree_oid: &GitOid) -> Result<Self, PorcelainError> {
        let mut index = Self::new(store.format());
        walk_tree_into_index(store, tree_oid, "", 0, &mut index.entries)?;
        index.sort_canonical();
        Ok(index)
    }

    fn sort_canonical(&mut self) {
        self.entries.sort_by(|a, b| {
            a.path
                .as_bytes()
                .cmp(b.path.as_bytes())
                .then(a.stage.cmp(&b.stage))
        });
    }
}

#[derive(Default)]
struct TreeBuildNode {
    files: BTreeMap<String, (IndexMode, GitOid)>,
    dirs: BTreeMap<String, Self>,
}

fn insert_tree_leaf(
    node: &mut TreeBuildNode,
    parts: &[&str],
    mode: IndexMode,
    oid: GitOid,
) -> Result<(), PorcelainError> {
    match parts {
        [leaf] => {
            if node.dirs.contains_key(*leaf) {
                return Err(PorcelainError::InvalidIndex {
                    detail: format!("file/directory conflict at '{leaf}'"),
                });
            }
            node.files.insert((*leaf).to_owned(), (mode, oid));
            Ok(())
        }
        [dir, rest @ ..] => {
            if node.files.contains_key(*dir) {
                return Err(PorcelainError::InvalidIndex {
                    detail: format!("directory/file conflict at '{dir}'"),
                });
            }
            let child = node.dirs.entry((*dir).to_owned()).or_default();
            insert_tree_leaf(child, rest, mode, oid)
        }
        [] => Err(PorcelainError::InvalidIndex {
            detail: "empty tree path component".to_owned(),
        }),
    }
}

fn emit_tree_node(node: &TreeBuildNode, store: &ObjectStore) -> Result<GitOid, PorcelainError> {
    let mut entries = Vec::with_capacity(node.files.len() + node.dirs.len());
    for (name, &(mode, oid)) in &node.files {
        entries.push(TreeEntry {
            mode: mode.tree_mode_bytes().to_vec(),
            name: name.as_bytes().to_vec(),
            object_id: oid.as_bytes().to_vec(),
        });
    }
    for (name, sub) in &node.dirs {
        let sub_oid = emit_tree_node(sub, store)?;
        entries.push(TreeEntry {
            mode: b"40000".to_vec(),
            name: name.as_bytes().to_vec(),
            object_id: sub_oid.as_bytes().to_vec(),
        });
    }
    entries.sort_by(compare_tree_entries);
    let body = emit_tree(
        &entries,
        AcceptanceProfile::StrictCreate,
        &store.parse_limits(),
    )
    .map_err(|err| PorcelainError::CorruptObject {
        detail: format!("failed emitting canonical tree: {err}"),
    })?;
    store.write_object(ObjectType::Tree, &body)
}

fn walk_tree_into_index(
    store: &ObjectStore,
    tree_oid: &GitOid,
    prefix: &str,
    depth: usize,
    out: &mut Vec<IndexEntry>,
) -> Result<(), PorcelainError> {
    if depth > MAX_TREE_DEPTH {
        return Err(PorcelainError::ResourceLimit {
            resource: "tree_depth",
            limit: MAX_TREE_DEPTH,
            observed: depth,
        });
    }
    let (kind, body) = store.read_object(tree_oid)?;
    if kind != ObjectType::Tree {
        return Err(PorcelainError::CorruptObject {
            detail: format!("expected tree object for {tree_oid}, observed {kind:?}"),
        });
    }
    let entries = parse_tree(
        &body,
        AcceptanceProfile::GitCompatibleImport,
        &store.parse_limits(),
    )
    .map_err(|err| PorcelainError::CorruptObject {
        detail: format!("failed parsing tree {tree_oid}: {err}"),
    })?;

    for entry in entries {
        let name = std::str::from_utf8(&entry.name).map_err(|_| PorcelainError::InvalidIndex {
            detail: "non-UTF8 filename in tree".to_owned(),
        })?;
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let oid = oid_from_raw_bytes(store.format(), &entry.object_id)?;
        if entry.is_tree() {
            walk_tree_into_index(store, &oid, &full, depth + 1, out)?;
        } else {
            if out.len() >= MAX_INDEX_ENTRIES {
                return Err(PorcelainError::ResourceLimit {
                    resource: "git_index_entries",
                    limit: MAX_INDEX_ENTRIES,
                    observed: out.len() + 1,
                });
            }
            let mode = IndexMode::from_tree_mode_bytes(&entry.mode)?;
            let path = RepoPath::try_new(&full)?;
            let file_size = if mode == IndexMode::Gitlink {
                0
            } else {
                let (obj_kind, blob) = store.read_object(&oid)?;
                if obj_kind != ObjectType::Blob {
                    return Err(PorcelainError::CorruptObject {
                        detail: format!(
                            "tree entry '{full}' points to {obj_kind:?}, expected Blob"
                        ),
                    });
                }
                u32::try_from(blob.len()).unwrap_or(u32::MAX)
            };
            out.push(IndexEntry::new_statless(path, oid, mode, file_size));
        }
    }
    Ok(())
}

fn read_be_u32(buf: &[u8], offset: usize) -> Result<u32, PorcelainError> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| PorcelainError::InvalidIndex {
            detail: "truncated u32 in index".to_owned(),
        })?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| PorcelainError::InvalidIndex {
        detail: "u32 slice conversion failed".to_owned(),
    })?;
    Ok(u32::from_be_bytes(arr))
}

fn read_be_u16(buf: &[u8], offset: usize) -> Result<u16, PorcelainError> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or_else(|| PorcelainError::InvalidIndex {
            detail: "truncated u16 in index".to_owned(),
        })?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| PorcelainError::InvalidIndex {
        detail: "u16 slice conversion failed".to_owned(),
    })?;
    Ok(u16::from_be_bytes(arr))
}
