//! Worktree and local repository porcelain operations (`init`, `open`, `add`,
//! `rm --cached`, `commit`, `status --porcelain=v1`, `checkout`, `rev-parse`,
//! `ls-files`, `branch`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use fgit_git_object::{AcceptanceProfile, ObjectType, ParsedObject, parse_object_body};
use fgit_types::{GitHashAlgorithm, GitOid, RefName};

use crate::PorcelainError;
use crate::config::GitConfig;
use crate::hooks::{HookContext, HookKind, HookPolicy, HookRunner};
use crate::index::{GitIndex, IndexEntry, IndexMode};
use crate::object_store::{ObjectStore, oid_from_hex_bytes};
use crate::path::RepoPath;
use crate::refs::{ExpectedOldOid, HeadTarget, RefStore, parse_ref_name};

const MAX_WORKTREE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_COMMIT_MSG_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORKTREE_DEPTH: usize = 128;
const MAX_WORKTREE_FILES: usize = 250_000;

/// Git author or committer identity timestamp line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    pub name: String,
    pub email: String,
    pub timestamp_secs: i64,
    pub tz_offset: String,
}

impl Signature {
    /// Creates a signature with an explicit Unix timestamp and `+HHMM`/`-HHMM` timezone.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        email: impl Into<String>,
        timestamp_secs: i64,
        tz_offset: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            email: email.into(),
            timestamp_secs,
            tz_offset: tz_offset.into(),
        }
    }

    /// Validates that identity fields cannot inject raw commit headers or break Git fsck.
    pub fn validate(&self) -> Result<(), PorcelainError> {
        let bad_char = |s: &str| {
            s.bytes()
                .any(|b| matches!(b, 0 | b'\n' | b'\r' | b'<' | b'>'))
        };
        if self.name.trim().is_empty() || bad_char(&self.name) {
            return Err(PorcelainError::InvalidArguments {
                detail: "invalid signature name (empty or contains forbidden control/angle bytes)"
                    .to_owned(),
            });
        }
        if bad_char(&self.email) {
            return Err(PorcelainError::InvalidArguments {
                detail: "invalid signature email (contains forbidden control/angle bytes)"
                    .to_owned(),
            });
        }
        let tz = self.tz_offset.as_bytes();
        if tz.len() != 5 || !matches!(tz[0], b'+' | b'-') || !tz[1..].iter().all(u8::is_ascii_digit)
        {
            return Err(PorcelainError::InvalidArguments {
                detail: format!(
                    "invalid signature timezone offset '{}' (expected +HHMM or -HHMM)",
                    self.tz_offset
                ),
            });
        }
        Ok(())
    }

    /// Formats the canonical Git commit header identity line (`Name <email> <ts> <tz>`).
    #[must_use]
    pub fn format_git_line(&self) -> String {
        format!(
            "{} <{}> {} {}",
            self.name, self.email, self.timestamp_secs, self.tz_offset
        )
    }
}

/// Single-column status code matching `git status --porcelain=v1`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum StatusCode {
    Unmodified,
    Added,
    Modified,
    Deleted,
    Untracked,
}

impl StatusCode {
    /// Single ASCII character used by `git status --porcelain=v1`.
    #[must_use]
    pub const fn porcelain_char(self) -> char {
        match self {
            Self::Unmodified => ' ',
            Self::Added => 'A',
            Self::Modified => 'M',
            Self::Deleted => 'D',
            Self::Untracked => '?',
        }
    }
}

/// One line in `git status --porcelain=v1` output.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StatusEntry {
    pub path: RepoPath,
    pub staged: StatusCode,
    pub unstaged: StatusCode,
}

impl StatusEntry {
    /// Formats this entry as `XY <path>` (without trailing newline).
    #[must_use]
    pub fn format_porcelain_line(&self) -> String {
        format!(
            "{}{} {}",
            self.staged.porcelain_char(),
            self.unstaged.porcelain_char(),
            self.path
        )
    }
}

/// Handle to a local Git repository (worktree + `.git`, or bare `.git`).
#[derive(Clone, Debug)]
pub struct Repository {
    git_dir: PathBuf,
    worktree: Option<PathBuf>,
    format: GitHashAlgorithm,
    hooks: HookRunner,
}

impl Repository {
    /// Initializes a new non-bare Git repository at `worktree_dir`.
    pub fn init(
        worktree_dir: &Path,
        format: GitHashAlgorithm,
        initial_branch: &str,
    ) -> Result<Self, PorcelainError> {
        let head_ref = parse_ref_name(&format!("refs/heads/{initial_branch}"))?;
        let git_dir = worktree_dir.join(".git");
        init_git_dir(&git_dir, false, format, &head_ref)?;
        Ok(Self {
            git_dir,
            worktree: Some(worktree_dir.to_path_buf()),
            format,
            hooks: HookRunner::default(),
        })
    }

    /// Initializes a new bare Git repository at `git_dir`.
    pub fn init_bare(
        git_dir: &Path,
        format: GitHashAlgorithm,
        initial_branch: &str,
    ) -> Result<Self, PorcelainError> {
        let head_ref = parse_ref_name(&format!("refs/heads/{initial_branch}"))?;
        init_git_dir(git_dir, true, format, &head_ref)?;
        Ok(Self {
            git_dir: git_dir.to_path_buf(),
            worktree: None,
            format,
            hooks: HookRunner::default(),
        })
    }

    /// Opens an existing bare or non-bare Git repository at `path`.
    pub fn open(path: &Path) -> Result<Self, PorcelainError> {
        let dot_git = path.join(".git");
        let (git_dir, default_worktree) = match fs::symlink_metadata(&dot_git) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(PorcelainError::InvalidPath {
                    path: dot_git.display().to_string(),
                    reason: "refusing symlinked .git directory",
                });
            }
            Ok(meta) if meta.file_type().is_dir() => {
                ensure_regular_head(&dot_git)?;
                (dot_git, Some(path.to_path_buf()))
            }
            Ok(_) => {
                return Err(PorcelainError::NotARepository {
                    path: path.display().to_string(),
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let objects_dir = path.join("objects");
                let objects_ok = match fs::symlink_metadata(&objects_dir) {
                    Ok(m) if m.file_type().is_symlink() => {
                        return Err(PorcelainError::InvalidPath {
                            path: objects_dir.display().to_string(),
                            reason: "refusing symlinked objects directory",
                        });
                    }
                    Ok(m) => m.file_type().is_dir(),
                    Err(_) => false,
                };
                if objects_ok && check_regular_head_present(path)? {
                    (path.to_path_buf(), None)
                } else {
                    return Err(PorcelainError::NotARepository {
                        path: path.display().to_string(),
                    });
                }
            }
            Err(err) => return Err(PorcelainError::io("stat .git", &err)),
        };

        let config = GitConfig::load(&git_dir.join("config"))?;
        let is_bare = config.get_bool("core.bare")?.unwrap_or(false);
        let worktree = if is_bare { None } else { default_worktree };
        let format = match config.get_string("extensions.objectformat")? {
            Some("sha256") => GitHashAlgorithm::Sha256,
            Some("sha1") | None => GitHashAlgorithm::Sha1,
            Some(other) => {
                return Err(PorcelainError::InvalidConfig {
                    detail: format!("unsupported extensions.objectformat '{other}'"),
                });
            }
        };

        Ok(Self {
            git_dir,
            worktree,
            format,
            hooks: HookRunner::default(),
        })
    }

    /// Opens a repository with explicit `--git-dir` and optional `--work-tree`.
    pub fn open_explicit(git_dir: &Path, worktree: Option<&Path>) -> Result<Self, PorcelainError> {
        ensure_regular_head(git_dir)?;
        let config = GitConfig::load(&git_dir.join("config"))?;
        let format = match config.get_string("extensions.objectformat")? {
            Some("sha256") => GitHashAlgorithm::Sha256,
            Some("sha1") | None => GitHashAlgorithm::Sha1,
            Some(other) => {
                return Err(PorcelainError::InvalidConfig {
                    detail: format!("unsupported extensions.objectformat '{other}'"),
                });
            }
        };
        Ok(Self {
            git_dir: git_dir.to_path_buf(),
            worktree: worktree.map(Path::to_path_buf),
            format,
            hooks: HookRunner::default(),
        })
    }

    /// Attaches an explicit [`HookPolicy`] to this repository handle.
    #[must_use]
    pub fn with_hook_policy(mut self, policy: HookPolicy) -> Self {
        self.hooks = HookRunner::new(policy);
        self
    }

    /// Returns the `.git` metadata directory path.
    #[must_use]
    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// Returns the worktree root if this repository is non-bare.
    #[must_use]
    pub fn worktree(&self) -> Option<&Path> {
        self.worktree.as_deref()
    }

    /// Returns the repository hash algorithm (`Sha1` or `Sha256`).
    #[must_use]
    pub const fn format(&self) -> GitHashAlgorithm {
        self.format
    }

    /// Returns a handle to this repository's loose/packed object store.
    #[must_use]
    pub fn objects(&self) -> ObjectStore {
        ObjectStore::new(&self.git_dir, self.format)
    }

    /// Returns a handle to this repository's reference store.
    #[must_use]
    pub fn refs(&self) -> RefStore {
        RefStore::new(&self.git_dir, self.format)
    }

    /// Returns this repository's hook runner.
    #[must_use]
    pub const fn hooks(&self) -> &HookRunner {
        &self.hooks
    }

    /// Loads this repository's `.git/config`.
    pub fn load_config(&self) -> Result<GitConfig, PorcelainError> {
        GitConfig::load(&self.git_dir.join("config"))
    }

    /// Saves this repository's `.git/config` atomically.
    pub fn save_config(&self, config: &GitConfig) -> Result<(), PorcelainError> {
        config.save_atomic(&self.git_dir.join("config"))
    }

    /// Loads this repository's `.git/index` (`DIRC`) or returns an empty index.
    pub fn load_index(&self) -> Result<GitIndex, PorcelainError> {
        GitIndex::load_or_empty(&self.git_dir, self.format)
    }

    /// Stages a worktree file into `.git/objects` and `.git/index` (`git add`).
    pub fn add_path(&self, rel: &RepoPath) -> Result<GitOid, PorcelainError> {
        let mut oids = self.add_paths(std::slice::from_ref(rel))?;
        oids.pop().ok_or_else(|| PorcelainError::InvalidPath {
            path: rel.as_str().to_owned(),
            reason: "failed to stage worktree file",
        })
    }

    /// Stages one or more worktree files into `.git/objects` and `.git/index`
    /// atomically (`git add <paths...>`).
    ///
    /// Pre-validates every path (symlink prefixes, regular file type, size
    /// bound) before mutating `.git/index`, and persists `.git/index` once so
    /// a bad trailing path never leaves earlier paths half-staged.
    pub fn add_paths(&self, rels: &[RepoPath]) -> Result<Vec<GitOid>, PorcelainError> {
        let wt = self.require_worktree()?;
        if rels.is_empty() {
            return Ok(Vec::new());
        }
        let mut validated = Vec::with_capacity(rels.len());
        for rel in rels {
            rel.verify_no_symlink_prefix(wt)?;
            let full = rel.join_under(wt);
            let meta = fs::symlink_metadata(&full)
                .map_err(|err| PorcelainError::io("stat worktree file for add", &err))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(PorcelainError::InvalidPath {
                    path: rel.as_str().to_owned(),
                    reason: "only regular files can be staged via add_path",
                });
            }
            let stat_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
            if stat_len > MAX_WORKTREE_FILE_BYTES {
                return Err(PorcelainError::ResourceLimit {
                    resource: "worktree_file_bytes",
                    limit: MAX_WORKTREE_FILE_BYTES,
                    observed: stat_len,
                });
            }
            validated.push((rel, full, meta));
        }

        let store = self.objects();
        let mut index = self.load_index()?;
        let mut oids = Vec::with_capacity(validated.len());
        for (rel, full, meta) in validated {
            let body = crate::read_regular_file_bounded(
                &full,
                MAX_WORKTREE_FILE_BYTES,
                "worktree_file_bytes",
                "read worktree file",
            )?;
            let oid = store.write_object(ObjectType::Blob, &body)?;
            let mode = host_file_mode(&meta);
            let entry = IndexEntry::new_statless(
                rel.clone(),
                oid,
                mode,
                u32::try_from(body.len()).unwrap_or(u32::MAX),
            );
            #[cfg(unix)]
            let entry = entry.with_host_metadata(&meta);
            index.upsert(entry)?;
            oids.push(oid);
        }
        index.save_atomic(&self.git_dir)?;
        Ok(oids)
    }

    /// Removes a path from `.git/index` without deleting the worktree file (`git rm --cached`).
    pub fn remove_cached(&self, rel: &RepoPath) -> Result<bool, PorcelainError> {
        Ok(self.remove_paths(std::slice::from_ref(rel), true)? > 0)
    }

    /// Removes a path from `.git/index` AND deletes it from the worktree (`git rm`).
    ///
    /// Fails closed without mutating `.git/index` if the worktree path is a
    /// symlink or non-regular entry, and NEVER deletes untracked files that are
    /// absent from `.git/index`.
    pub fn remove_path(&self, rel: &RepoPath) -> Result<bool, PorcelainError> {
        Ok(self.remove_paths(std::slice::from_ref(rel), false)? > 0)
    }

    /// Removes one or more tracked paths from `.git/index` (and, when `cached`
    /// is `false`, deletes their worktree files) atomically.
    ///
    /// Pre-validates every tracked path before mutating `.git/index` or
    /// unlinking any worktree file so a symlink/non-regular trailing path never
    /// deletes earlier paths. Deduplicates repeated path arguments and never
    /// touches untracked files absent from `.git/index`.
    pub fn remove_paths(&self, rels: &[RepoPath], cached: bool) -> Result<usize, PorcelainError> {
        let wt = if cached {
            None
        } else {
            Some(self.require_worktree()?)
        };
        let mut index = self.load_index()?;
        let mut seen = BTreeSet::new();
        let mut tracked_rels = Vec::new();
        let mut to_unlink = Vec::new();
        for rel in rels {
            if !seen.insert(rel) || !index.entries().iter().any(|e| e.path == *rel) {
                continue;
            }
            if let Some(worktree) = wt {
                rel.verify_no_symlink_prefix(worktree)?;
                let full = rel.join_under(worktree);
                match fs::symlink_metadata(&full) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                            return Err(PorcelainError::InvalidPath {
                                path: rel.as_str().to_owned(),
                                reason: "refusing to remove symlink or non-regular worktree entry",
                            });
                        }
                        to_unlink.push(full);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(PorcelainError::io("stat worktree file for rm", &err)),
                }
            }
            tracked_rels.push(rel);
        }

        let mut removed = 0;
        for rel in tracked_rels {
            if index.remove(rel) {
                removed += 1;
            }
        }
        if removed > 0 {
            index.save_atomic(&self.git_dir)?;
            if let Some(worktree) = wt {
                for full in to_unlink {
                    fs::remove_file(&full)
                        .map_err(|err| PorcelainError::io("remove worktree file", &err))?;
                    prune_empty_parents(&full, worktree);
                }
            }
        }
        Ok(removed)
    }

    /// Creates a commit from the current `.git/index`, executes `PreCommit` and
    /// `CommitMsg` hooks under policy, and atomically updates `HEAD` via CAS.
    pub fn commit(
        &self,
        message: &str,
        author: &Signature,
        committer: &Signature,
        allow_empty: bool,
    ) -> Result<GitOid, PorcelainError> {
        author.validate()?;
        committer.validate()?;

        self.hooks.execute(&HookContext {
            kind: HookKind::PreCommit,
            git_dir: self.git_dir.clone(),
            worktree: self.worktree.clone(),
            args: Vec::new(),
            stdin_lines: Vec::new(),
        })?;

        let msg_path = self.git_dir.join("COMMIT_EDITMSG");
        crate::ensure_no_symlink_components_under(&self.git_dir, &msg_path)?;
        if let Ok(meta) = fs::symlink_metadata(&msg_path)
            && !meta.file_type().is_file()
        {
            return Err(PorcelainError::InvalidPath {
                path: msg_path.display().to_string(),
                reason: "COMMIT_EDITMSG is not a regular file",
            });
        }
        if message.len() > MAX_COMMIT_MSG_BYTES {
            return Err(PorcelainError::ResourceLimit {
                resource: "commit_message_bytes",
                limit: MAX_COMMIT_MSG_BYTES,
                observed: message.len(),
            });
        }
        fs::write(&msg_path, message.as_bytes())
            .map_err(|err| PorcelainError::io("write COMMIT_EDITMSG", &err))?;
        self.hooks.execute(&HookContext {
            kind: HookKind::CommitMsg,
            git_dir: self.git_dir.clone(),
            worktree: self.worktree.clone(),
            args: vec![msg_path.display().to_string()],
            stdin_lines: Vec::new(),
        })?;
        let final_msg = crate::read_regular_file_string_bounded(
            &msg_path,
            MAX_COMMIT_MSG_BYTES,
            "commit_message_bytes",
            "read COMMIT_EDITMSG",
        )?;

        let index = self.load_index()?;
        let store = self.objects();
        let tree_oid = index.write_tree(&store)?;
        let refs = self.refs();
        let head_target = refs.read_head()?;
        let parent_oid = refs.resolve_head()?;

        if !allow_empty {
            match parent_oid {
                Some(parent) => {
                    let parent_tree = self.commit_tree_oid(&parent)?;
                    if parent_tree == tree_oid {
                        return Err(PorcelainError::NothingToCommit);
                    }
                }
                None if index.entries().is_empty() => {
                    return Err(PorcelainError::NothingToCommit);
                }
                None => {}
            }
        }

        let mut body = String::new();
        {
            use std::fmt::Write as _;
            let _ = writeln!(body, "tree {tree_oid}");
            if let Some(parent) = parent_oid {
                let _ = writeln!(body, "parent {parent}");
            }
            let _ = writeln!(body, "author {}", author.format_git_line());
            let _ = writeln!(body, "committer {}\n", committer.format_git_line());
        }
        body.push_str(&final_msg);
        if !final_msg.ends_with('\n') {
            body.push('\n');
        }

        parse_object_body(
            ObjectType::Commit,
            body.as_bytes(),
            AcceptanceProfile::StrictCreate,
            &store.parse_limits(),
        )
        .map_err(|err| PorcelainError::CorruptObject {
            detail: format!("refusing invalid commit object body: {err}"),
        })?;

        let commit_oid = store.write_object(ObjectType::Commit, body.as_bytes())?;
        let expected = parent_oid.map_or(ExpectedOldOid::MustNotExist, ExpectedOldOid::Exact);
        match head_target {
            HeadTarget::Symbolic(ref_name) => {
                refs.update_ref_cas(&ref_name, expected, commit_oid)?;
            }
            HeadTarget::Detached(_) => refs.write_detached_head(commit_oid)?,
        }
        Ok(commit_oid)
    }

    /// Computes exact `git status --porcelain=v1` entries comparing HEAD,
    /// `.git/index`, and the host worktree.
    pub fn status(&self) -> Result<Vec<StatusEntry>, PorcelainError> {
        let wt = self.require_worktree()?;
        let store = self.objects();
        let index = self.load_index()?;

        let head_entries: BTreeMap<RepoPath, (IndexMode, GitOid)> =
            if let Some(head_commit) = self.refs().resolve_head()? {
                let tree_oid = self.commit_tree_oid(&head_commit)?;
                let head_idx = GitIndex::from_tree(&store, &tree_oid)?;
                head_idx
                    .entries()
                    .iter()
                    .map(|e| (e.path.clone(), (e.mode, e.oid)))
                    .collect()
            } else {
                BTreeMap::new()
            };

        let index_entries: BTreeMap<RepoPath, &IndexEntry> = index
            .entries()
            .iter()
            .filter(|e| e.stage == 0)
            .map(|e| (e.path.clone(), e))
            .collect();

        let mut worktree_files: BTreeMap<RepoPath, (IndexMode, GitOid)> = BTreeMap::new();
        scan_worktree_files(wt, wt, 0, &store, &mut worktree_files)?;

        let mut tracked_paths: BTreeSet<RepoPath> = BTreeSet::new();
        for p in head_entries.keys() {
            tracked_paths.insert(p.clone());
        }
        for p in index_entries.keys() {
            tracked_paths.insert(p.clone());
        }

        let mut out = Vec::new();
        for path in tracked_paths {
            let in_head = head_entries.get(&path);
            let in_index = index_entries.get(&path);
            let in_wt = worktree_files.get(&path);

            let staged = match (in_head, in_index) {
                (None, Some(_)) => StatusCode::Added,
                (Some(_), None) => StatusCode::Deleted,
                (Some(&(hm, hoid)), Some(ie)) if hm != ie.mode || hoid != ie.oid => {
                    StatusCode::Modified
                }
                _ => StatusCode::Unmodified,
            };

            let unstaged = match (in_index, in_wt) {
                (Some(_), None) => StatusCode::Deleted,
                (Some(ie), Some(&(wm, woid))) if wm != ie.mode || woid != ie.oid => {
                    StatusCode::Modified
                }
                _ => StatusCode::Unmodified,
            };

            if staged != StatusCode::Unmodified || unstaged != StatusCode::Unmodified {
                out.push(StatusEntry {
                    path: path.clone(),
                    staged,
                    unstaged,
                });
            }
            // Git emits BOTH `D  <path>` and `?? <path>` when a tracked file is
            // removed from the index (`rm --cached`) while remaining on disk.
            if in_head.is_some() && in_index.is_none() && in_wt.is_some() {
                out.push(StatusEntry {
                    path,
                    staged: StatusCode::Untracked,
                    unstaged: StatusCode::Untracked,
                });
            }
        }

        for path in worktree_files.keys() {
            if !index_entries.contains_key(path) && !head_entries.contains_key(path) {
                out.push(StatusEntry {
                    path: path.clone(),
                    staged: StatusCode::Untracked,
                    unstaged: StatusCode::Untracked,
                });
            }
        }

        out.sort_by(|a, b| {
            let a_untracked = a.staged == StatusCode::Untracked;
            let b_untracked = b.staged == StatusCode::Untracked;
            a_untracked
                .cmp(&b_untracked)
                .then_with(|| a.path.as_bytes().cmp(b.path.as_bytes()))
        });
        Ok(out)
    }

    /// Formats `status()` in exact `git status --porcelain=v1` wire text.
    pub fn status_porcelain_v1(&self) -> Result<String, PorcelainError> {
        let entries = self.status()?;
        let mut out = String::new();
        for entry in entries {
            out.push_str(&entry.format_porcelain_line());
            out.push('\n');
        }
        Ok(out)
    }

    /// Materializes `tree_oid` cleanly into the worktree and updates `.git/index`
    /// with live host file metadata.
    pub fn checkout_tree(&self, tree_oid: &GitOid) -> Result<(), PorcelainError> {
        self.checkout_tree_internal(tree_oid, None)
    }

    fn checkout_tree_internal(
        &self,
        tree_oid: &GitOid,
        head_entries: Option<&BTreeMap<RepoPath, (IndexMode, GitOid)>>,
    ) -> Result<(), PorcelainError> {
        let wt = self.require_worktree()?;
        let store = self.objects();
        let old_index = self.load_index()?;
        if old_index.entries().iter().any(|e| e.stage != 0) {
            return Err(PorcelainError::InvalidIndex {
                detail: "cannot checkout while index contains unmerged entries".to_owned(),
            });
        }
        let target_index = GitIndex::from_tree(&store, tree_oid)?;

        let old_by_path: BTreeMap<&RepoPath, &IndexEntry> =
            old_index.entries().iter().map(|e| (&e.path, e)).collect();
        let target_by_path: BTreeMap<&RepoPath, &IndexEntry> = target_index
            .entries()
            .iter()
            .map(|e| (&e.path, e))
            .collect();
        let old_to_remove: BTreeSet<&RepoPath> = old_by_path
            .keys()
            .copied()
            .filter(|p| !target_by_path.contains_key(p))
            .collect();

        // Pre-validate every staged/local change, removed old entry, and target
        // entry BEFORE deleting or writing any worktree file so unsupported
        // entries, symlink hazards, untracked collisions, or dirty changes fail
        // closed without leaving the worktree half-mutated.
        check_checkout_preconditions(
            wt,
            &store,
            &old_by_path,
            &target_by_path,
            &old_to_remove,
            head_entries,
        )?;

        for old_entry in old_index.entries() {
            if old_to_remove.contains(&old_entry.path) {
                old_entry.path.verify_no_symlink_prefix(wt)?;
                let old_path = old_entry.path.join_under(wt);
                match fs::symlink_metadata(&old_path) {
                    Ok(meta) if meta.file_type().is_file() => {
                        fs::remove_file(&old_path)
                            .map_err(|err| PorcelainError::io("remove old tracked file", &err))?;
                        prune_empty_parents(&old_path, wt);
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(PorcelainError::InvalidPath {
                            path: old_entry.path.as_str().to_owned(),
                            reason: "refusing to remove symlinked tracked worktree path",
                        });
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(PorcelainError::io("stat old tracked file", &err));
                    }
                }
            }
        }

        let mut updated_index = GitIndex::new(self.format);
        for entry in target_index.entries() {
            if let Some(old_entry) = old_by_path.get(&entry.path)
                && old_entry.mode == entry.mode
                && old_entry.oid == entry.oid
            {
                updated_index.upsert((*old_entry).clone())?;
                continue;
            }
            entry.path.verify_no_symlink_prefix(wt)?;
            let dest = entry.path.join_under(wt);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| PorcelainError::io("create worktree parent dir", &err))?;
            }
            if entry.mode == IndexMode::Gitlink {
                fs::create_dir_all(&dest)
                    .map_err(|err| PorcelainError::io("create gitlink dir", &err))?;
                updated_index.upsert(entry.clone())?;
                continue;
            }
            if entry.mode == IndexMode::Symlink {
                return Err(PorcelainError::InvalidPath {
                    path: entry.path.as_str().to_owned(),
                    reason: "symlink checkout is unsupported",
                });
            }
            if let Ok(meta) = fs::symlink_metadata(&dest)
                && meta.file_type().is_dir()
            {
                remove_empty_dir_tree(&dest, 0)?;
            }
            let (kind, body) = store.read_object(&entry.oid)?;
            if kind != ObjectType::Blob {
                return Err(PorcelainError::CorruptObject {
                    detail: format!("tree entry {} does not point to a blob", entry.path),
                });
            }
            fs::write(&dest, &body)
                .map_err(|err| PorcelainError::io("materialize worktree blob", &err))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perm = if entry.mode == IndexMode::Executable {
                    0o755
                } else {
                    0o644
                };
                fs::set_permissions(&dest, fs::Permissions::from_mode(perm))
                    .map_err(|err| PorcelainError::io("set worktree file permissions", &err))?;
            }
            let meta = fs::symlink_metadata(&dest)
                .map_err(|err| PorcelainError::io("stat materialized file", &err))?;
            #[cfg(unix)]
            let refreshed = entry.clone().with_host_metadata(&meta);
            #[cfg(not(unix))]
            let refreshed = entry.clone();
            updated_index.upsert(refreshed)?;
        }

        updated_index.save_atomic(&self.git_dir)?;
        Ok(())
    }

    /// Switches `HEAD` to a branch name, full ref, or commit OID and checks out its tree.
    pub fn checkout(&self, target: &str) -> Result<GitOid, PorcelainError> {
        let prev = self.refs().resolve_head()?;
        let (head_target, oid, branch_flag) = if let Some(branch_ref) =
            parse_ref_name(&format!("refs/heads/{target}")).ok()
            && let Some(oid) = self.refs().resolve_ref(&branch_ref)?
        {
            (HeadTarget::Symbolic(branch_ref), oid, "1")
        } else {
            let oid = self.rev_parse(target)?;
            (HeadTarget::Detached(oid), oid, "0")
        };

        let store = self.objects();
        let head_entries: BTreeMap<RepoPath, (IndexMode, GitOid)> = if let Some(prev_oid) = prev {
            let prev_tree = self.commit_tree_oid(&prev_oid)?;
            GitIndex::from_tree(&store, &prev_tree)?
                .entries()
                .iter()
                .map(|e| (e.path.clone(), (e.mode, e.oid)))
                .collect()
        } else {
            BTreeMap::new()
        };
        let tree_oid = self.commit_tree_oid(&oid)?;
        self.checkout_tree_internal(&tree_oid, Some(&head_entries))?;
        match head_target {
            HeadTarget::Symbolic(ref_name) => self.refs().write_symbolic_head(&ref_name)?,
            HeadTarget::Detached(oid) => self.refs().write_detached_head(oid)?,
        }
        self.hooks.execute(&HookContext {
            kind: HookKind::PostCheckout,
            git_dir: self.git_dir.clone(),
            worktree: self.worktree.clone(),
            args: vec![
                prev.map_or_else(|| zero_hex(self.format), |o| o.to_string()),
                oid.to_string(),
                branch_flag.to_owned(),
            ],
            stdin_lines: Vec::new(),
        })?;
        Ok(oid)
    }

    /// Creates a branch at the current `HEAD` commit (fails if it already exists).
    pub fn create_branch(&self, name: &str) -> Result<GitOid, PorcelainError> {
        let oid = self
            .refs()
            .resolve_head()?
            .ok_or_else(|| PorcelainError::RefNotFound {
                reference: "HEAD".to_owned(),
            })?;
        let ref_name = parse_ref_name(&format!("refs/heads/{name}"))?;
        self.refs()
            .update_ref_cas(&ref_name, ExpectedOldOid::MustNotExist, oid)?;
        Ok(oid)
    }

    /// Resolves `HEAD`, full refs (`refs/...`), short branch/remote refs, or exact hex OIDs.
    pub fn rev_parse(&self, spec: &str) -> Result<GitOid, PorcelainError> {
        if spec == "HEAD" {
            return self
                .refs()
                .resolve_head()?
                .ok_or_else(|| PorcelainError::RefNotFound {
                    reference: "HEAD".to_owned(),
                });
        }
        if let Ok(full_ref) = parse_ref_name(spec)
            && let Some(oid) = self.refs().resolve_ref(&full_ref)?
        {
            return Ok(oid);
        }
        for prefix in ["refs/heads/", "refs/tags/", "refs/remotes/"] {
            if let Ok(candidate) = parse_ref_name(&format!("{prefix}{spec}"))
                && let Some(oid) = self.refs().resolve_ref(&candidate)?
            {
                return Ok(oid);
            }
        }
        if let Ok(oid) = GitOid::from_hex(self.format, spec)
            && self.objects().has_object(&oid)?
        {
            return Ok(oid);
        }
        Err(PorcelainError::RefNotFound {
            reference: spec.to_owned(),
        })
    }

    /// Returns whether `ancestor` is reachable from `descendant` via parent links.
    pub fn is_ancestor(
        &self,
        ancestor: &GitOid,
        descendant: &GitOid,
    ) -> Result<bool, PorcelainError> {
        if ancestor.algorithm() != self.format {
            return Err(PorcelainError::HashDomainMismatch {
                expected: self.format,
                observed: ancestor.algorithm(),
            });
        }
        if descendant.algorithm() != self.format {
            return Err(PorcelainError::HashDomainMismatch {
                expected: self.format,
                observed: descendant.algorithm(),
            });
        }
        if ancestor == descendant {
            return Ok(true);
        }
        let store = self.objects();
        let limits = store.parse_limits();
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(*descendant);
        queue.push_back(*descendant);
        while let Some(cur) = queue.pop_front() {
            let (kind, body) = store.read_object(&cur)?;
            if kind != ObjectType::Commit {
                continue;
            }
            let ParsedObject::Commit(commit) = parse_object_body(
                ObjectType::Commit,
                &body,
                AcceptanceProfile::GitCompatibleImport,
                &limits,
            )
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!("failed parsing commit {cur}: {err}"),
            })?
            else {
                continue;
            };
            for parent_hex in commit.parent_references() {
                let p = oid_from_hex_bytes(self.format, parent_hex)?;
                if p == *ancestor {
                    return Ok(true);
                }
                if visited.insert(p) {
                    queue.push_back(p);
                }
            }
        }
        Ok(false)
    }

    /// Reads the root tree OID of a commit object.
    pub fn commit_tree_oid(&self, commit_oid: &GitOid) -> Result<GitOid, PorcelainError> {
        let store = self.objects();
        let (kind, body) = store.read_object(commit_oid)?;
        if kind != ObjectType::Commit {
            return Err(PorcelainError::CorruptObject {
                detail: format!("expected commit for {commit_oid}, observed {kind:?}"),
            });
        }
        let ParsedObject::Commit(commit) = parse_object_body(
            ObjectType::Commit,
            &body,
            AcceptanceProfile::GitCompatibleImport,
            &store.parse_limits(),
        )
        .map_err(|err| PorcelainError::CorruptObject {
            detail: format!("failed parsing commit {commit_oid}: {err}"),
        })?
        else {
            return Err(PorcelainError::CorruptObject {
                detail: "expected commit body".to_owned(),
            });
        };
        let tree_hex = commit
            .tree_reference()
            .ok_or_else(|| PorcelainError::CorruptObject {
                detail: format!("commit {commit_oid} missing tree header"),
            })?;
        oid_from_hex_bytes(self.format, tree_hex)
    }

    fn require_worktree(&self) -> Result<&Path, PorcelainError> {
        self.worktree
            .as_deref()
            .ok_or(PorcelainError::BareRepository)
    }
}

fn init_git_dir(
    git_dir: &Path,
    bare: bool,
    format: GitHashAlgorithm,
    head_ref: &RefName,
) -> Result<(), PorcelainError> {
    fs::create_dir_all(git_dir.join("refs").join("heads"))
        .map_err(|err| PorcelainError::io("create refs/heads", &err))?;
    fs::create_dir_all(git_dir.join("refs").join("tags"))
        .map_err(|err| PorcelainError::io("create refs/tags", &err))?;
    fs::create_dir_all(git_dir.join("hooks"))
        .map_err(|err| PorcelainError::io("create hooks dir", &err))?;
    ObjectStore::new(git_dir, format).ensure_layout()?;

    let refs = RefStore::new(git_dir, format);
    if !git_dir.join("HEAD").exists() {
        refs.write_symbolic_head(head_ref)?;
    }

    let config_path = git_dir.join("config");
    if !config_path.exists() {
        let mut cfg = GitConfig::new();
        match format {
            GitHashAlgorithm::Sha1 => {
                cfg.set("core.repositoryformatversion", "0")?;
                cfg.set("core.filemode", "true")?;
                cfg.set("core.bare", if bare { "true" } else { "false" })?;
            }
            GitHashAlgorithm::Sha256 => {
                cfg.set("core.repositoryformatversion", "1")?;
                cfg.set("core.filemode", "true")?;
                cfg.set("core.bare", if bare { "true" } else { "false" })?;
                cfg.set("extensions.objectformat", "sha256")?;
            }
        }
        cfg.save_atomic(&config_path)?;
    }
    Ok(())
}

fn ensure_regular_head(git_dir: &Path) -> Result<(), PorcelainError> {
    if !check_regular_head_present(git_dir)? {
        return Err(PorcelainError::NotARepository {
            path: git_dir.display().to_string(),
        });
    }
    Ok(())
}

fn check_regular_head_present(git_dir: &Path) -> Result<bool, PorcelainError> {
    let head = git_dir.join("HEAD");
    match fs::symlink_metadata(&head) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PorcelainError::InvalidPath {
                    path: head.display().to_string(),
                    reason: "refusing symlinked HEAD file",
                });
            }
            Ok(meta.file_type().is_file())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(PorcelainError::io("stat HEAD", &err)),
    }
}

fn scan_worktree_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    store: &ObjectStore,
    out: &mut BTreeMap<RepoPath, (IndexMode, GitOid)>,
) -> Result<(), PorcelainError> {
    if depth > MAX_WORKTREE_DEPTH {
        return Err(PorcelainError::ResourceLimit {
            resource: "worktree_depth",
            limit: MAX_WORKTREE_DEPTH,
            observed: depth,
        });
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|err| PorcelainError::io("read worktree dir", &err))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| PorcelainError::io("iter worktree dir", &err))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.eq_ignore_ascii_case(".git") {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| PorcelainError::io("stat worktree entry", &err))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            scan_worktree_files(root, &path, depth + 1, store, out)?;
        } else if meta.file_type().is_file() {
            if out.len() >= MAX_WORKTREE_FILES {
                return Err(PorcelainError::ResourceLimit {
                    resource: "worktree_files",
                    limit: MAX_WORKTREE_FILES,
                    observed: out.len() + 1,
                });
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|_| PorcelainError::InvalidPath {
                    path: path.display().to_string(),
                    reason: "worktree file outside root",
                })?;
            let rel_str = rel.to_str().ok_or_else(|| PorcelainError::InvalidPath {
                path: path.display().to_string(),
                reason: "non-UTF8 worktree path",
            })?;
            let repo_path = RepoPath::try_new(rel_str)?;
            let body = crate::read_regular_file_bounded(
                &path,
                MAX_WORKTREE_FILE_BYTES,
                "worktree_file_bytes",
                "read worktree file",
            )?;
            let oid = store.hash_object(ObjectType::Blob, &body);
            let mode = host_file_mode(&meta);
            out.insert(repo_path, (mode, oid));
        }
    }
    Ok(())
}

fn host_file_mode(meta: &fs::Metadata) -> IndexMode {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 != 0 {
            return IndexMode::Executable;
        }
    }
    IndexMode::Regular
}

fn prune_empty_parents(file_path: &Path, stop_at: &Path) {
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir == stop_at {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn check_checkout_preconditions(
    wt: &Path,
    store: &ObjectStore,
    old_by_path: &BTreeMap<&RepoPath, &IndexEntry>,
    target_by_path: &BTreeMap<&RepoPath, &IndexEntry>,
    old_to_remove: &BTreeSet<&RepoPath>,
    head_entries: Option<&BTreeMap<RepoPath, (IndexMode, GitOid)>>,
) -> Result<(), PorcelainError> {
    if let Some(head_map) = head_entries {
        for (path, old_entry) in old_by_path {
            let matches_head = head_map
                .get(*path)
                .is_some_and(|&(hm, hoid)| hm == old_entry.mode && hoid == old_entry.oid);
            if !matches_head {
                let matches_target = target_by_path
                    .get(path)
                    .is_some_and(|te| te.mode == old_entry.mode && te.oid == old_entry.oid);
                if !matches_target {
                    return Err(PorcelainError::InvalidPath {
                        path: path.as_str().to_owned(),
                        reason: "staged changes to tracked file would be overwritten by checkout",
                    });
                }
            }
        }
        for path in head_map.keys() {
            if !old_by_path.contains_key(path) && target_by_path.contains_key(path) {
                return Err(PorcelainError::InvalidPath {
                    path: path.as_str().to_owned(),
                    reason: "staged deletion would be overwritten by checkout",
                });
            }
        }
    }

    for old_path in old_to_remove {
        old_path.verify_no_symlink_prefix(wt)?;
        let full = old_path.join_under(wt);
        match fs::symlink_metadata(&full) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(PorcelainError::InvalidPath {
                    path: old_path.as_str().to_owned(),
                    reason: "refusing to remove symlinked tracked worktree path",
                });
            }
            Ok(meta) if meta.file_type().is_file() => {
                if let Some(old_entry) = old_by_path.get(old_path)
                    && old_entry.mode != IndexMode::Gitlink
                    && worktree_file_differs_from_entry(&full, &meta, store, old_entry)?
                {
                    return Err(PorcelainError::InvalidPath {
                        path: old_path.as_str().to_owned(),
                        reason: "local changes to tracked file would be overwritten by checkout",
                    });
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(PorcelainError::io("stat old tracked file", &err)),
        }
    }

    for entry in target_by_path.values() {
        if entry.mode == IndexMode::Symlink {
            return Err(PorcelainError::InvalidPath {
                path: entry.path.as_str().to_owned(),
                reason: "symlink checkout is unsupported",
            });
        }
        verify_checkout_target_path(wt, &entry.path, entry.mode, old_to_remove)?;
        let dest = entry.path.join_under(wt);
        match old_by_path.get(&entry.path) {
            None => match fs::symlink_metadata(&dest) {
                Ok(meta) if meta.file_type().is_file() => {
                    return Err(PorcelainError::InvalidPath {
                        path: entry.path.as_str().to_owned(),
                        reason: "untracked working tree file would be overwritten by checkout",
                    });
                }
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) => {}
                Err(err) => return Err(PorcelainError::io("stat checkout target", &err)),
            },
            Some(old_entry) if old_entry.mode != entry.mode || old_entry.oid != entry.oid => {
                if old_entry.mode != IndexMode::Gitlink {
                    match fs::symlink_metadata(&dest) {
                        Ok(meta) if meta.file_type().is_file() => {
                            if worktree_file_differs_from_entry(&dest, &meta, store, old_entry)? {
                                return Err(PorcelainError::InvalidPath {
                                    path: entry.path.as_str().to_owned(),
                                    reason: "local changes to tracked file would be overwritten by checkout",
                                });
                            }
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            return Err(PorcelainError::InvalidPath {
                                path: entry.path.as_str().to_owned(),
                                reason: "local deletion of tracked file would be overwritten by checkout",
                            });
                        }
                        Err(err) => return Err(PorcelainError::io("stat checkout target", &err)),
                    }
                }
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn worktree_file_differs_from_entry(
    path: &Path,
    meta: &fs::Metadata,
    store: &ObjectStore,
    entry: &IndexEntry,
) -> Result<bool, PorcelainError> {
    if host_file_mode(meta) != entry.mode {
        return Ok(true);
    }
    let body = crate::read_regular_file_bounded(
        path,
        MAX_WORKTREE_FILE_BYTES,
        "worktree_file_bytes",
        "read worktree file",
    )?;
    Ok(store.hash_object(ObjectType::Blob, &body) != entry.oid)
}

fn verify_checkout_target_path(
    wt: &Path,
    target: &RepoPath,
    mode: IndexMode,
    old_to_remove: &BTreeSet<&RepoPath>,
) -> Result<(), PorcelainError> {
    let mut cur = wt.to_path_buf();
    let mut prefix = String::new();
    let parts: Vec<&str> = target.components().collect();
    for (idx, comp) in parts.iter().enumerate() {
        cur.push(comp);
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PorcelainError::InvalidPath {
                        path: target.as_str().to_owned(),
                        reason: "symlink encountered along worktree path",
                    });
                }
                if idx + 1 < parts.len() {
                    if meta.file_type().is_dir() {
                        continue;
                    }
                    if meta.file_type().is_file() {
                        let prefix_path = RepoPath::try_new(&prefix)?;
                        if old_to_remove.contains(&prefix_path) {
                            return Ok(());
                        }
                    }
                    return Err(PorcelainError::InvalidPath {
                        path: target.as_str().to_owned(),
                        reason: "non-directory parent component in worktree",
                    });
                }
                if mode != IndexMode::Gitlink && meta.file_type().is_dir() {
                    ensure_dir_contains_only_removable_tracked(wt, &cur, 0, old_to_remove)?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(PorcelainError::io("symlink_metadata", &err)),
        }
    }
    Ok(())
}

fn ensure_dir_contains_only_removable_tracked(
    wt: &Path,
    dir: &Path,
    depth: usize,
    old_to_remove: &BTreeSet<&RepoPath>,
) -> Result<(), PorcelainError> {
    if depth > MAX_WORKTREE_DEPTH {
        return Err(PorcelainError::ResourceLimit {
            resource: "worktree_depth",
            limit: MAX_WORKTREE_DEPTH,
            observed: depth,
        });
    }
    for entry in fs::read_dir(dir).map_err(|err| PorcelainError::io("read worktree dir", &err))? {
        let entry = entry.map_err(|err| PorcelainError::io("iter worktree dir", &err))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| PorcelainError::io("stat worktree entry", &err))?;
        if meta.file_type().is_symlink() {
            return Err(PorcelainError::InvalidPath {
                path: path.display().to_string(),
                reason: "symlink inside directory blocking checkout target",
            });
        }
        if meta.file_type().is_dir() {
            ensure_dir_contains_only_removable_tracked(wt, &path, depth + 1, old_to_remove)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(wt)
                .map_err(|_| PorcelainError::InvalidPath {
                    path: path.display().to_string(),
                    reason: "worktree file outside root",
                })?;
            let rel_str = rel.to_str().ok_or_else(|| PorcelainError::InvalidPath {
                path: path.display().to_string(),
                reason: "non-UTF8 worktree path",
            })?;
            let repo_path = RepoPath::try_new(rel_str)?;
            if !old_to_remove.contains(&repo_path) {
                return Err(PorcelainError::InvalidPath {
                    path: repo_path.as_str().to_owned(),
                    reason: "untracked file inside directory blocks checkout target",
                });
            }
        } else {
            return Err(PorcelainError::InvalidPath {
                path: path.display().to_string(),
                reason: "non-regular entry inside directory blocks checkout target",
            });
        }
    }
    Ok(())
}

fn remove_empty_dir_tree(dir: &Path, depth: usize) -> Result<(), PorcelainError> {
    if depth > MAX_WORKTREE_DEPTH {
        return Err(PorcelainError::ResourceLimit {
            resource: "worktree_depth",
            limit: MAX_WORKTREE_DEPTH,
            observed: depth,
        });
    }
    for entry in fs::read_dir(dir).map_err(|err| PorcelainError::io("read empty dir", &err))? {
        let entry = entry.map_err(|err| PorcelainError::io("iter empty dir", &err))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| PorcelainError::io("stat empty dir", &err))?;
        if meta.file_type().is_dir() {
            remove_empty_dir_tree(&path, depth + 1)?;
        } else {
            return Err(PorcelainError::InvalidPath {
                path: path.display().to_string(),
                reason: "unexpected entry remained in directory blocking checkout target",
            });
        }
    }
    fs::remove_dir(dir).map_err(|err| PorcelainError::io("remove replaced empty dir", &err))
}

fn zero_hex(format: GitHashAlgorithm) -> String {
    "0".repeat(format.digest_len() * 2)
}
