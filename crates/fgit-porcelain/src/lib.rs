#![forbid(unsafe_code)]
//! Pure-Rust Git client porcelain crate family (`frankengit-fos-ucr-13-d7z`).
//!
//! Exposes the client-side Git surface built strictly on FrankenGit's pure-Rust
//! L0/L1 primitives (`fgit-types`, `fgit-crypto`, `fgit-deflate`,
//! `fgit-git-object`, `fgit-pack`, `fgit-wire`) with zero `unsafe`, zero FFI,
//! and zero shell-out to external Git binaries:
//!
//! - [`path`]: validated relative Git repository paths with traversal refusal.
//! - [`config`]: `.git/config` parser/writer and credential redaction helpers.
//! - [`object_store`]: loose and packed `.git/objects/` store using `fgit-deflate`,
//!   `fgit-git-object`, and `fgit-pack` with SHA-1 and SHA-256 verification.
//! - [`refs`]: `.git/HEAD`, loose refs, `packed-refs`, and atomic lockfile CAS
//!   ref updates with typed stale-ref refusal.
//! - [`index`]: binary Git `DIRC` v2/v3 `.git/index` codec, staging mutations,
//!   tree materialization (`write-tree`), and tree loading (`read-tree`).
//! - [`hooks`]: explicit opt-in in-process and allowlisted hook execution
//!   (disabled by default; untrusted repository hooks never run implicitly).
//! - [`repo`]: worktree lifecycle (`init`, `open`, `add`, `rm --cached`,
//!   `commit`, `status --porcelain=v1`, `checkout`, `rev-parse`, `ls-files`).
//! - [`transport`]: pluggable [`RemoteTransport`] plus pure-Rust local packfile
//!   `clone`, `fetch`, and CAS-checked `push` (rejecting stale expected refs).
//! - [`cli_compat`]: `git`-compatible argument parsing and dispatch returning
//!   typed refusals for unsupported subcommands.

pub mod cli_compat;
pub mod config;
pub mod hooks;
pub mod index;
pub mod object_store;
pub mod path;
pub mod refs;
pub mod repo;
pub mod transport;

pub use cli_compat::{
    GitCommand, GitCommandOutput, GitGlobalOptions, ParsedGitInvocation, parse_git_args,
    run_git_command,
};
pub use config::{ConfigEntry, GitConfig, redact_config_for_log, redact_url_credentials};
pub use hooks::{HookContext, HookDecision, HookHandler, HookKind, HookPolicy, HookRunner};
pub use index::{GitIndex, IndexEntry, IndexMode};
pub use object_store::ObjectStore;
pub use path::RepoPath;
pub use refs::{ExpectedOldOid, HeadTarget, RefStore};
pub use repo::{Repository, Signature, StatusCode, StatusEntry};
pub use transport::{
    AdvertisedRef, CloneOptions, FetchReport, LocalTransport, PushRefUpdate, PushReport,
    RemoteAdvertisement, RemoteTransport, clone_repository, fetch_remote, push_remote,
};

pub use fgit_git_object::ObjectType;
pub use fgit_types::{GitHashAlgorithm, GitOid, RefName};

use std::fmt;

/// Typed error and refusal surface for the client porcelain crate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PorcelainError {
    /// Invalid or unsafe relative repository path.
    InvalidPath { path: String, reason: &'static str },
    /// Invalid Git reference name.
    InvalidRefName { name: String, detail: String },
    /// Invalid hexadecimal object ID or hash domain mismatch.
    InvalidOid { detail: String },
    /// Hash algorithm domain mismatch between repository and object/remote.
    HashDomainMismatch {
        expected: GitHashAlgorithm,
        observed: GitHashAlgorithm,
    },
    /// Object was not found in loose or packed object storage.
    ObjectNotFound { oid: GitOid },
    /// Stored or transferred object failed cryptographic identity or structure verification.
    CorruptObject { detail: String },
    /// Corrupt or unsupported `.git/index` (`DIRC`) binary payload.
    InvalidIndex { detail: String },
    /// Malformed `.git/config` syntax or invalid config key.
    InvalidConfig { detail: String },
    /// Reference was not found.
    RefNotFound { reference: String },
    /// Atomic compare-and-swap ref update or push was rejected because the
    /// remote/local reference moved away from the expected predecessor OID.
    StaleExpectedRef {
        reference: String,
        expected: Option<GitOid>,
        observed: Option<GitOid>,
    },
    /// Non-fast-forward push rejected without matching explicit lease or force.
    NonFastForward {
        reference: String,
        remote_oid: GitOid,
        local_oid: GitOid,
    },
    /// Lockfile already exists (concurrent writer or stale lock).
    LockBusy { path: String },
    /// Hook rejected the operation or violated configured hook policy.
    HookRejected { hook: HookKind, reason: String },
    /// Repository has no worktree (bare repository) for a worktree operation.
    BareRepository,
    /// Commit attempted with no staged changes when `allow_empty` is false.
    NothingToCommit,
    /// Repository directory does not exist or is not a valid Git repository.
    NotARepository { path: String },
    /// Destination path already exists and is non-empty for `clone`.
    DestinationExists { path: String },
    /// Unsupported Git subcommand or flag (typed refusal, never shell-out fallback).
    UnsupportedCommand { detail: String },
    /// Invalid CLI arguments.
    InvalidArguments { detail: String },
    /// Bounded resource ceiling exceeded.
    ResourceLimit {
        resource: &'static str,
        limit: usize,
        observed: usize,
    },
    /// Host filesystem or transport I/O error.
    Io {
        operation: &'static str,
        detail: String,
    },
}

impl PorcelainError {
    pub(crate) fn io(operation: &'static str, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            detail: err.to_string(),
        }
    }
}

impl fmt::Display for PorcelainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { path, reason } => {
                write!(f, "invalid repository path '{path}': {reason}")
            }
            Self::InvalidRefName { name, detail } => {
                write!(f, "invalid ref name '{name}': {detail}")
            }
            Self::InvalidOid { detail } => write!(f, "invalid object id: {detail}"),
            Self::HashDomainMismatch { expected, observed } => {
                write!(
                    f,
                    "hash domain mismatch: expected {expected:?}, observed {observed:?}"
                )
            }
            Self::ObjectNotFound { oid } => write!(f, "object not found: {oid}"),
            Self::CorruptObject { detail } => write!(f, "corrupt object: {detail}"),
            Self::InvalidIndex { detail } => write!(f, "invalid git index: {detail}"),
            Self::InvalidConfig { detail } => write!(f, "invalid git config: {detail}"),
            Self::RefNotFound { reference } => write!(f, "reference not found: {reference}"),
            Self::StaleExpectedRef {
                reference,
                expected,
                observed,
            } => write!(
                f,
                "stale expected ref '{reference}': expected {}, observed {}",
                expected.map_or_else(|| "<absent>".to_owned(), |id| id.to_string()),
                observed.map_or_else(|| "<absent>".to_owned(), |id| id.to_string()),
            ),
            Self::NonFastForward {
                reference,
                remote_oid,
                local_oid,
            } => write!(
                f,
                "non-fast-forward update on '{reference}': remote={remote_oid} local={local_oid}"
            ),
            Self::LockBusy { path } => write!(f, "lockfile busy: {path}"),
            Self::HookRejected { hook, reason } => {
                write!(f, "hook '{}' rejected operation: {reason}", hook.as_str())
            }
            Self::BareRepository => write!(f, "operation requires a worktree (repository is bare)"),
            Self::NothingToCommit => write!(f, "nothing to commit (no staged changes)"),
            Self::NotARepository { path } => write!(f, "not a git repository: {path}"),
            Self::DestinationExists { path } => {
                write!(f, "destination path already exists: {path}")
            }
            Self::UnsupportedCommand { detail } => write!(f, "unsupported git command: {detail}"),
            Self::InvalidArguments { detail } => write!(f, "invalid git arguments: {detail}"),
            Self::ResourceLimit {
                resource,
                limit,
                observed,
            } => write!(
                f,
                "resource limit exceeded for {resource}: observed {observed} > limit {limit}"
            ),
            Self::Io { operation, detail } => write!(f, "I/O error during {operation}: {detail}"),
        }
    }
}

impl std::error::Error for PorcelainError {}
