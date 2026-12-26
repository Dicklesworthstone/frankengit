//! Account export and fresh-node re-import verification (`frankengit-epic-zy8q.41`).
//!
//! Exports every repository owned by a canonical account directly from `fg`'s
//! own stores without mutating canonical state (working identically when nodes
//! are in `CellState::VerifiedReadOnly` or served read-only over HTTP):
//!
//! - Git bundle (`repositories/<repo-id>/git.bundle`, or empty marker `git-empty-v1`)
//! - Issue + milestone archive v2 (`repositories/<repo-id>/issues/`, schema
//!   `frankengit-issue-read-archive-v2`, compatible with `scripts/archive_native_issues.mjs`
//!   and `scripts/migrate_native_issues.mjs`)
//! - Pull-request archive (`repositories/<repo-id>/pulls/`, schema
//!   `frankengit-pull-read-archive-v1`, compatible with `scripts/archive_native_pulls.mjs`
//!   and `scripts/migrate_native_pulls.mjs`)
//! - Discussion archive (`repositories/<repo-id>/discussions/`, schema
//!   `frankengit-discussion-read-archive-v1`, compatible with
//!   `scripts/archive_native_discussions.mjs` and `scripts/migrate_native_discussions.mjs`)
//! - Releases and attachments sidecar (`repositories/<repo-id>/releases_attachments/`,
//!   schema `frankengit.forge-records-sidecar.v1`)
//! - Root manifest (`manifest.json`, schema `frankengit.account-export-manifest.v1`)
//!   written LAST after every part succeeds and binding every file's byte length,
//!   SHA-256 digest, and exact `RepositoryAuthorityHead` snapshot.

pub mod format;
mod git_limits;
mod parts;
pub mod verify;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fgit_crypto::{sha256_digest, verify_mac};
use fgit_forge::aggregate::AccountNumber;
use fgit_forge::event::account::{AccountKind, AccountSnapshot};
use fgit_forge::event::repository_access::AccessRequirement;
use fgit_types::cell::{CellRefusal, CellState, CellTransitionCause};
use fgit_types::{
    GitHashAlgorithm, HeadGeneration, PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId,
};

use crate::{
    BringIntoServiceRefusal, GitDaemonSessionTimeout, NodeConfig, NodeRequestContext, OneNode,
    valid_account_session_token, valid_principal_token,
};

pub use format::{
    MAX_ACCOUNT_MANIFEST_BYTES, build_archive_href, canonicalize_json_ecma262,
    format_snapshot_token, hex_16, hex_32, json_quote_ecma262, parse_account_manifest_json,
    parse_hex_32, render_account_manifest_json, sanitize_export_route,
    verify_manifest_files_offline,
};
pub use verify::{
    AccountExportVerificationReceipt, VerifiedRepositoryReimport, verify_account_export_by_reimport,
};

/// Canonical schema identifier for `manifest.json`.
pub const ACCOUNT_EXPORT_MANIFEST_SCHEMA: &str = "frankengit.account-export-manifest.v1";
/// Issue + milestone archive v2 schema matching `docs/NATIVE_ISSUE_ARCHIVE.md`.
pub const ISSUE_ARCHIVE_SCHEMA_V2: &str = "frankengit-issue-read-archive-v2";
/// Pull-request archive schema matching `docs/NATIVE_PULL_ARCHIVE.md`.
pub const PULL_ARCHIVE_SCHEMA: &str = "frankengit-pull-read-archive-v1";
/// Standalone discussion archive schema matching `docs/NATIVE_DISCUSSION_ARCHIVE.md`.
pub const DISCUSSION_ARCHIVE_SCHEMA: &str = "frankengit-discussion-read-archive-v1";
/// Default offline source URL prefix embedded in archive manifests.
pub const DEFAULT_SOURCE_URL_PREFIX: &str = "https://export.local";

/// Which part of a repository export a record, manifest entry, or refusal belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ExportPartKind {
    Git,
    Issues,
    Pulls,
    Discussions,
    ReleasesAttachments,
}

impl ExportPartKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Issues => "issues",
            Self::Pulls => "pulls",
            Self::Discussions => "discussions",
            Self::ReleasesAttachments => "releases_attachments",
        }
    }
}

/// Named resource bound enforced during streaming account export.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportBoundKind {
    InvalidPageSize,
    MaxIssues,
    MaxMilestones,
    MaxPulls,
    MaxReviews,
    MaxComments,
    MaxDiscussions,
    MaxEvents,
    MaxPagesPerPart,
    MaxPageBytes,
    MaxPartBytes,
    MaxTotalBytes,
    MaxGitBundleBytes,
    MaxGitContentBytes,
    MaxGitObjects,
    MaxGitLinks,
    MaxGitRefs,
    MaxReleases,
    MaxAttachments,
}

impl ExportBoundKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPageSize => "page_size",
            Self::MaxIssues => "max_issues",
            Self::MaxMilestones => "max_milestones",
            Self::MaxPulls => "max_pulls",
            Self::MaxReviews => "max_reviews",
            Self::MaxComments => "max_comments",
            Self::MaxDiscussions => "max_discussions",
            Self::MaxEvents => "max_events",
            Self::MaxPagesPerPart => "max_pages_per_part",
            Self::MaxPageBytes => "max_page_bytes",
            Self::MaxPartBytes => "max_part_bytes",
            Self::MaxTotalBytes => "max_total_bytes",
            Self::MaxGitBundleBytes => "max_git_bundle_bytes",
            Self::MaxGitContentBytes => "max_git_content_bytes",
            Self::MaxGitObjects => "max_git_objects",
            Self::MaxGitLinks => "max_git_links",
            Self::MaxGitRefs => "max_git_refs",
            Self::MaxReleases => "max_releases",
            Self::MaxAttachments => "max_attachments",
        }
    }
}

/// Explicit, independently configurable streaming export bounds.
///
/// Defaults raise the Node operator script ceilings (4,096 records / 64 MiB)
/// by streaming pages and bundles directly to disk with bounded memory, while
/// keeping every single page and archive manifest bounded and allowing callers
/// to tighten or raise limits explicitly. Exceeding any bound refuses with
/// [`AccountExportRefusal::BoundExceeded`] naming the exact bound, and never
/// publishes `manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountExportBounds {
    pub max_issues: u64,
    pub max_milestones: u64,
    pub max_pulls: u64,
    pub max_reviews: u64,
    pub max_comments: u64,
    pub max_discussions: u64,
    pub max_events: u64,
    pub max_pages_per_part: u64,
    pub max_page_bytes: usize,
    pub max_pull_manifest_bytes: usize,
    pub max_part_bytes: u64,
    pub max_total_bytes: u64,
    pub max_git_bundle_bytes: u64,
    /// Sum of the sizes of all exported Git objects, not compressed. Read and
    /// written as a stream, so it bounds work and time, not memory. One file
    /// has no smaller limit of its own.
    pub max_git_content_bytes: u64,
    /// Commits, trees, files and annotated tags. Their IDs stay in memory.
    pub max_git_objects: u64,
    /// Tree entries, parents, trees of commits and targets of tags. A history
    /// has far more links than objects: 23 for each object in FrankenGit's own
    /// repository, 67 in one with larger folders. Each takes about 16 bytes of memory.
    pub max_git_links: u64,
    /// Branches, tags and other visible refs. HEAD counts as one more.
    pub max_git_refs: u64,
    pub max_releases: u64,
    pub max_attachments: u64,
}

impl Default for AccountExportBounds {
    fn default() -> Self {
        Self {
            max_issues: 65_536,
            max_milestones: 65_536,
            max_pulls: 65_536,
            max_reviews: 262_144,
            max_comments: 262_144,
            max_discussions: 65_536,
            max_events: 1_048_576,
            max_pages_per_part: 131_072,
            max_page_bytes: 1024 * 1024,
            max_pull_manifest_bytes: 4 * 1024 * 1024,
            max_part_bytes: 512 * 1024 * 1024,
            max_total_bytes: 4 * 1024 * 1024 * 1024,
            max_git_bundle_bytes: 2 * 1024 * 1024 * 1024,
            max_git_content_bytes: 16 * 1024 * 1024 * 1024,
            max_git_objects: 1_000_000,
            max_git_links: fgit_git_object::MAX_GRAPH_EDGES as u64,
            max_git_refs: 65_536,
            max_releases: 65_536,
            max_attachments: 262_144,
        }
    }
}

impl AccountExportBounds {
    /// The value of one bound. `None` for the page size, whose range is fixed.
    #[must_use]
    pub const fn value_of(&self, bound: ExportBoundKind) -> Option<u64> {
        Some(match bound {
            ExportBoundKind::InvalidPageSize => return None,
            ExportBoundKind::MaxIssues => self.max_issues,
            ExportBoundKind::MaxMilestones => self.max_milestones,
            ExportBoundKind::MaxPulls => self.max_pulls,
            ExportBoundKind::MaxReviews => self.max_reviews,
            ExportBoundKind::MaxComments => self.max_comments,
            ExportBoundKind::MaxDiscussions => self.max_discussions,
            ExportBoundKind::MaxEvents => self.max_events,
            ExportBoundKind::MaxPagesPerPart => self.max_pages_per_part,
            ExportBoundKind::MaxPageBytes => self.max_page_bytes as u64,
            ExportBoundKind::MaxPartBytes => self.max_part_bytes,
            ExportBoundKind::MaxTotalBytes => self.max_total_bytes,
            ExportBoundKind::MaxGitBundleBytes => self.max_git_bundle_bytes,
            ExportBoundKind::MaxGitContentBytes => self.max_git_content_bytes,
            ExportBoundKind::MaxGitObjects => self.max_git_objects,
            ExportBoundKind::MaxGitLinks => self.max_git_links,
            ExportBoundKind::MaxGitRefs => self.max_git_refs,
            ExportBoundKind::MaxReleases => self.max_releases,
            ExportBoundKind::MaxAttachments => self.max_attachments,
        })
    }
}

/// Caller credential verified live against canonical account & repository access
/// records for every repository being exported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountExportCredential {
    /// Canonical `fg_pat_<64hex>` personal access token (must be active,
    /// unexpired, grant `read` scope, and have read access to every target repo).
    PersonalAccessToken(String),
    /// Canonical `fg_sess_<64hex>` account session token (must be active,
    /// unexpired, and its principal must have read access to every target repo).
    AccountSession(String),
}

/// Configuration for [`export_account_with_nodes_in`] and
/// [`export_account_from_storage`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountExportOptions {
    /// Pagination size (`1..=100`, default `10`) for issue/PR/discussion pages.
    pub page_size: u16,
    /// Origin prefix embedded in archive `href` fields (default `https://export.local`).
    pub source_url_prefix: String,
    /// Current UNIX epoch seconds for live credential expiry checks.
    pub now_secs: u64,
    /// Optional subset filter of owned repository IDs to export (`None` = all
    /// repositories owned by the account).
    pub only_repositories: Option<Vec<RepositoryId>>,
    /// Explicit resource ceilings.
    pub bounds: AccountExportBounds,
    /// Time for each repository, all of its parts together. `None` gives the
    /// time of any other command, [`GitDaemonSessionTimeout::DEFAULT`]. The Git
    /// part takes one hour at most.
    pub repository_timeout: Option<GitDaemonSessionTimeout>,
}

impl AccountExportOptions {
    #[must_use]
    pub fn new(now_secs: u64) -> Self {
        Self {
            page_size: 10,
            source_url_prefix: DEFAULT_SOURCE_URL_PREFIX.to_owned(),
            now_secs,
            only_repositories: None,
            bounds: AccountExportBounds::default(),
            repository_timeout: None,
        }
    }
}

/// One exported file bound in `manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportedFileEntry {
    pub path: String,
    pub byte_length: u64,
    pub sha256: [u8; 32],
}

/// One part's manifest binding in `manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportPartManifest {
    pub part: ExportPartKind,
    pub schema: String,
    pub snapshot: String,
    pub snapshot_token: String,
    pub records: u64,
    pub bytes_out: u64,
    pub root_file: Option<String>,
    pub root_sha256: Option<[u8; 32]>,
    pub files: Vec<ExportedFileEntry>,
}

/// One repository's complete part inventory in `manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportRepositoryManifest {
    pub repository_id: RepositoryId,
    pub repository_incarnation: RepositoryIncarnationId,
    pub object_format: GitHashAlgorithm,
    pub route: String,
    pub git: ExportPartManifest,
    pub issues: ExportPartManifest,
    pub pulls: ExportPartManifest,
    pub discussions: ExportPartManifest,
    pub releases_attachments: ExportPartManifest,
}

/// Complete root manifest written LAST to `<export_dir>/manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountExportManifest {
    pub schema: String,
    pub tenant_id: TenantId,
    pub account_number: u64,
    pub account_principal: PrincipalId,
    pub identity_repository_id: RepositoryId,
    pub identity_snapshot: String,
    pub identity_snapshot_token: String,
    pub total_files: u64,
    pub total_bytes: u64,
    pub repositories: Vec<ExportRepositoryManifest>,
}

/// Structured per-part telemetry emitted for every exported repository part.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartExportEvent {
    pub account_id: u64,
    pub repository_id: RepositoryId,
    pub part: ExportPartKind,
    pub bytes_out: u64,
    pub file_sha256: Option<[u8; 32]>,
    pub snapshot: String,
    pub records: u64,
    pub outcome: &'static str,
    pub refusal_cause: Option<String>,
    pub elapsed_ms: u64,
}

/// Result returned when an entire account export succeeds and `manifest.json`
/// has been durably published.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountExportReceipt {
    pub export_dir: PathBuf,
    pub manifest_sha256: [u8; 32],
    pub manifest_bytes: u64,
    pub manifest: AccountExportManifest,
    pub events: Vec<PartExportEvent>,
}

/// Typed refusal returned by account export. On any refusal, `manifest.json` is
/// NOT written and no partial export is reported complete.
#[derive(Debug)]
pub enum AccountExportRefusal {
    Unauthenticated {
        reason: &'static str,
    },
    ReadAccessDenied {
        repository_id: RepositoryId,
        reason: &'static str,
    },
    UnknownAccount(AccountNumber),
    RepositoryNotOwnedByAccount {
        repository_id: RepositoryId,
        account: AccountNumber,
    },
    InvalidRequest(String),
    DestinationExists,
    UnsafePath(&'static str),
    Cell(CellRefusal),
    SnapshotMoved {
        repository_id: RepositoryId,
        part: ExportPartKind,
    },
    BoundExceeded {
        repository_id: RepositoryId,
        part: ExportPartKind,
        bound: ExportBoundKind,
        limit: u64,
        observed: u64,
    },
    /// The time that one repository may take ran out during this part.
    TimeExpired {
        repository_id: RepositoryId,
        part: ExportPartKind,
        allowed: Duration,
    },
    Source {
        repository_id: RepositoryId,
        part: ExportPartKind,
        detail: String,
    },
    Io {
        operation: &'static str,
        detail: String,
    },
    IdentityAuthority(String),
}

impl AccountExportRefusal {
    /// Stable machine-readable refusal cause string for CLI/NDJSON logs.
    #[must_use]
    pub fn cause_code(&self) -> String {
        match self {
            Self::Unauthenticated { .. } => "unauthenticated".to_owned(),
            Self::ReadAccessDenied { .. } => "read_access_denied".to_owned(),
            Self::UnknownAccount(_) => "unknown_account".to_owned(),
            Self::RepositoryNotOwnedByAccount { .. } => {
                "repository_not_owned_by_account".to_owned()
            }
            Self::InvalidRequest(_) => "invalid_request".to_owned(),
            Self::DestinationExists => "destination_exists".to_owned(),
            Self::UnsafePath(_) => "unsafe_path".to_owned(),
            Self::Cell(_) => "cell_read_refused".to_owned(),
            Self::SnapshotMoved { .. } => "snapshot_moved".to_owned(),
            Self::BoundExceeded { bound, .. } => format!("bound_exceeded:{}", bound.as_str()),
            Self::TimeExpired { .. } => "deadline_exceeded".to_owned(),
            Self::Source { .. } => "source_read_error".to_owned(),
            Self::Io { .. } => "io_error".to_owned(),
            Self::IdentityAuthority(_) => "identity_authority_error".to_owned(),
        }
    }
}

impl fmt::Display for AccountExportRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated { reason } => write!(f, "authentication failed: {reason}"),
            Self::ReadAccessDenied {
                repository_id,
                reason,
            } => write!(
                f,
                "read access denied for repository {repository_id}: {reason}"
            ),
            Self::UnknownAccount(n) => write!(f, "unknown account {}", n.get()),
            Self::RepositoryNotOwnedByAccount {
                repository_id,
                account,
            } => write!(
                f,
                "repository {repository_id} is not owned by account {}",
                account.get()
            ),
            Self::InvalidRequest(msg) => write!(f, "invalid account export request: {msg}"),
            Self::DestinationExists => f.write_str("export destination directory already exists"),
            Self::UnsafePath(msg) => write!(f, "unsafe export path: {msg}"),
            Self::Cell(cell) => write!(f, "cell state refused read: {cell:?}"),
            Self::SnapshotMoved {
                repository_id,
                part,
            } => write!(
                f,
                "snapshot moved while exporting {} for repository {repository_id}",
                part.as_str()
            ),
            Self::BoundExceeded {
                repository_id,
                part,
                bound,
                limit,
                observed,
            } => write!(
                f,
                "export bound {} exceeded for repository {repository_id} part {}: observed {observed} > limit {limit}",
                bound.as_str(),
                part.as_str()
            ),
            Self::TimeExpired {
                repository_id,
                part,
                allowed,
            } => write!(
                f,
                "the {allowed:?} that one repository may take ran out while exporting {} for repository {repository_id}",
                part.as_str()
            ),
            Self::Source {
                repository_id,
                part,
                detail,
            } => write!(
                f,
                "failed exporting {} for repository {repository_id}: {detail}",
                part.as_str()
            ),
            Self::Io { operation, detail } => write!(f, "export I/O error ({operation}): {detail}"),
            Self::IdentityAuthority(detail) => {
                write!(f, "identity authority error: {detail}")
            }
        }
    }
}

impl std::error::Error for AccountExportRefusal {}

/// Typed refusal returned by offline manifest verification and fresh-node
/// re-import verification.
#[derive(Debug)]
pub enum AccountExportVerifyRefusal {
    MissingFile(String),
    UnexpectedFile(String),
    UnsafeCustody(String),
    ManifestPinMismatch {
        expected: [u8; 32],
        observed: [u8; 32],
    },
    FileLengthMismatch {
        path: String,
        expected: u64,
        observed: u64,
    },
    FileDigestMismatch {
        path: String,
        expected: [u8; 32],
        observed: [u8; 32],
    },
    InvalidManifest(String),
    ImportFailed {
        repository_id: RepositoryId,
        part: &'static str,
        detail: String,
    },
    /// The time that one repository may take ran out during its test import.
    TimeExpired {
        repository_id: RepositoryId,
        part: &'static str,
        allowed: Duration,
    },
    ComparisonMismatch {
        repository_id: RepositoryId,
        part: &'static str,
        detail: String,
    },
    Io {
        operation: &'static str,
        detail: String,
    },
}

impl AccountExportVerifyRefusal {
    #[must_use]
    pub const fn cause_code(&self) -> &'static str {
        match self {
            Self::MissingFile(_) => "missing_file",
            Self::UnexpectedFile(_) => "unexpected_file",
            Self::UnsafeCustody(_) => "unsafe_custody",
            Self::ManifestPinMismatch { .. } => "manifest_pin_mismatch",
            Self::FileLengthMismatch { .. } => "file_length_mismatch",
            Self::FileDigestMismatch { .. } => "file_digest_mismatch",
            Self::InvalidManifest(_) => "invalid_manifest",
            Self::ImportFailed { .. } => "import_failed",
            Self::TimeExpired { .. } => "deadline_exceeded",
            Self::ComparisonMismatch { .. } => "comparison_mismatch",
            Self::Io { .. } => "io_error",
        }
    }
}

impl fmt::Display for AccountExportVerifyRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFile(p) => write!(f, "missing export file: {p}"),
            Self::UnexpectedFile(p) => write!(f, "unexpected file in export tree: {p}"),
            Self::UnsafeCustody(msg) => write!(f, "unsafe export custody: {msg}"),
            Self::ManifestPinMismatch { expected, observed } => write!(
                f,
                "manifest SHA-256 mismatch: expected {}, observed {}",
                hex_32(expected),
                hex_32(observed)
            ),
            Self::FileLengthMismatch {
                path,
                expected,
                observed,
            } => write!(
                f,
                "file length mismatch for {path}: expected {expected}, observed {observed}"
            ),
            Self::FileDigestMismatch {
                path,
                expected,
                observed,
            } => write!(
                f,
                "file SHA-256 mismatch for {path}: expected {}, observed {}",
                hex_32(expected),
                hex_32(observed)
            ),
            Self::InvalidManifest(msg) => write!(f, "invalid export manifest: {msg}"),
            Self::ImportFailed {
                repository_id,
                part,
                detail,
            } => write!(
                f,
                "re-import failed for repository {repository_id} part {part}: {detail}"
            ),
            Self::TimeExpired {
                repository_id,
                part,
                allowed,
            } => write!(
                f,
                "the {allowed:?} that one repository may take ran out while importing {part} for repository {repository_id}"
            ),
            Self::ComparisonMismatch {
                repository_id,
                part,
                detail,
            } => write!(
                f,
                "re-import comparison mismatch for repository {repository_id} part {part}: {detail}"
            ),
            Self::Io { operation, detail } => write!(f, "verify I/O error ({operation}): {detail}"),
        }
    }
}

impl std::error::Error for AccountExportVerifyRefusal {}

impl OneNode {
    /// Authenticate the persisted `RepositoryAuthorityHead` and transition ONLY
    /// from `Bootstrapping` into `CellState::VerifiedReadOnly` (never `Serving`).
    ///
    /// Used by read-only operators such as `fg account export` so canonical
    /// writes are refused at the cell state boundary.
    pub fn verify_read_only_at_current_head(
        &mut self,
    ) -> Result<HeadGeneration, BringIntoServiceRefusal> {
        let request = self.request_context();
        let authenticated = self
            .runtime()
            .block_on(self.authenticate_authority_head_in(&request))
            .map_err(BringIntoServiceRefusal::Node)?;
        let generation = authenticated.receipt().generation();
        self.transition_cell_state(
            CellState::VerifiedReadOnly,
            CellTransitionCause::ServiceBringUp,
            generation,
        )
        .map_err(BringIntoServiceRefusal::Cell)?;
        Ok(generation)
    }
}

/// Verify whether `caller` is the target account's principal itself or a member
/// of the uniquely resolved canonical organisation when `target_account.kind ==
/// AccountKind::Organisation`. Ambiguous bindings fail closed.
async fn caller_has_account_membership_in(
    identity_node: &OneNode,
    request: &NodeRequestContext,
    target_account: &AccountSnapshot,
    caller: PrincipalId,
) -> Result<bool, AccountExportRefusal> {
    if caller == target_account.principal {
        return Ok(true);
    }
    if target_account.kind != AccountKind::Organisation {
        return Ok(false);
    }
    let all_orgs = identity_node
        .read_organisations_in(request)
        .await
        .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;
    match crate::account_records::resolve_owner_organisation(target_account, &all_orgs) {
        Ok(Some(org)) => Ok(org.members.contains_key(&caller)),
        Ok(None) | Err(_) => Ok(false),
    }
}

enum AuthenticatedExportCaller<'a> {
    PersonalAccessToken {
        principal: PrincipalId,
        raw_bytes: &'a [u8],
        has_read_scope: bool,
    },
    AccountSession {
        principal: PrincipalId,
    },
}

impl AuthenticatedExportCaller<'_> {
    const fn principal(&self) -> PrincipalId {
        match self {
            Self::PersonalAccessToken { principal, .. } | Self::AccountSession { principal } => {
                *principal
            }
        }
    }
}

/// Authenticate `credential` against `identity_node` BEFORE reading target
/// account existence or repository ownership so invalid, revoked, expired,
/// deleted, or deprovisioned credentials never act as an account or
/// repository-ownership existence oracle.
async fn authenticate_export_caller_in<'a>(
    identity_node: &OneNode,
    request: &NodeRequestContext,
    credential: &'a AccountExportCredential,
    now_secs: u64,
) -> Result<AuthenticatedExportCaller<'a>, AccountExportRefusal> {
    match credential {
        AccountExportCredential::PersonalAccessToken(raw) => {
            let raw_bytes = raw.as_bytes();
            if !valid_principal_token(raw_bytes) {
                return Err(AccountExportRefusal::Unauthenticated {
                    reason: "malformed personal access token",
                });
            }
            let candidate_digest = sha256_digest(raw_bytes);
            let tokens = identity_node
                .read_principal_tokens_in(request)
                .await
                .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;
            let mut matched = None;
            let mut match_count: usize = 0;
            for snap in tokens {
                if verify_mac(&snap.token_sha256, &candidate_digest) {
                    match_count = match_count.saturating_add(1);
                    matched = Some(snap);
                }
            }
            if match_count != 1 {
                return Err(AccountExportRefusal::Unauthenticated {
                    reason: "unknown personal access token",
                });
            }
            let token = matched.ok_or(AccountExportRefusal::Unauthenticated {
                reason: "unknown personal access token",
            })?;
            if !token.is_active() {
                return Err(AccountExportRefusal::Unauthenticated {
                    reason: "personal access token is revoked",
                });
            }
            if token.expires_at.is_some_and(|exp| now_secs >= exp) {
                return Err(AccountExportRefusal::Unauthenticated {
                    reason: "personal access token is expired",
                });
            }
            if identity_node
                .read_account_by_principal_in(request, token.principal)
                .await
                .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?
                .is_some_and(|acc| acc.lifecycle.is_deleted())
            {
                return Err(AccountExportRefusal::Unauthenticated {
                    reason: "caller account is deleted",
                });
            }
            if identity_node
                .is_any_principal_deprovisioned_in(request, &[token.principal])
                .await
                .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?
            {
                return Err(AccountExportRefusal::Unauthenticated {
                    reason: "token principal is deprovisioned",
                });
            }
            let has_read_scope = token
                .scopes
                .iter()
                .any(|s| s == "read" || s == "source-read");
            Ok(AuthenticatedExportCaller::PersonalAccessToken {
                principal: token.principal,
                raw_bytes,
                has_read_scope,
            })
        }
        AccountExportCredential::AccountSession(raw) => {
            let raw_bytes = raw.as_bytes();
            if !valid_account_session_token(raw_bytes) {
                return Err(AccountExportRefusal::Unauthenticated {
                    reason: "malformed account session token",
                });
            }
            let session = identity_node
                .authenticate_account_session_in(request, raw_bytes, now_secs, None)
                .await
                .map_err(|_| AccountExportRefusal::Unauthenticated {
                    reason: "invalid, ended, or expired account session token",
                })?;
            Ok(AuthenticatedExportCaller::AccountSession {
                principal: session.principal,
            })
        }
    }
}

/// Verify an already-authenticated caller holds live read access to
/// `target_account` and EVERY repository in `target_repos` BEFORE any
/// repository store is opened, any export directory is created, or any data
/// byte is written.
async fn authorize_authenticated_caller_for_repositories(
    identity_node: &OneNode,
    request: &NodeRequestContext,
    target_account: &AccountSnapshot,
    caller: &AuthenticatedExportCaller<'_>,
    now_secs: u64,
    target_repos: &[RepositoryId],
) -> Result<PrincipalId, AccountExportRefusal> {
    if target_account.lifecycle.is_deleted() {
        return Err(AccountExportRefusal::Unauthenticated {
            reason: "target account is deleted",
        });
    }
    match *caller {
        AuthenticatedExportCaller::PersonalAccessToken {
            principal,
            raw_bytes,
            has_read_scope,
        } => {
            if !has_read_scope {
                return Err(AccountExportRefusal::ReadAccessDenied {
                    repository_id: target_repos
                        .first()
                        .copied()
                        .unwrap_or(identity_node.repository_id),
                    reason: "personal access token lacks required read scope",
                });
            }
            if target_repos.is_empty() {
                if !caller_has_account_membership_in(
                    identity_node,
                    request,
                    target_account,
                    principal,
                )
                .await?
                {
                    return Err(AccountExportRefusal::ReadAccessDenied {
                        repository_id: identity_node.repository_id,
                        reason: "token principal lacks read access to target account",
                    });
                }
                return Ok(principal);
            }
            for &repo_id in target_repos {
                let ctx = identity_node
                    .read_repository_access_org_context_in(request, repo_id)
                    .await
                    .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;
                if ctx.deleted_principals.contains(&principal)
                    || ctx
                        .owner_account
                        .as_ref()
                        .is_some_and(|owner| owner.lifecycle.is_deleted())
                {
                    return Err(AccountExportRefusal::Unauthenticated {
                        reason: "account lifecycle is deleted",
                    });
                }
                let decision = crate::account_records::evaluate_repository_access_with_org(
                    ctx.ownership.as_ref(),
                    ctx.access.as_ref(),
                    ctx.owner_organisation.as_ref(),
                    Some(principal),
                    AccessRequirement::Read,
                );
                if !decision.is_allowed() {
                    return Err(AccountExportRefusal::ReadAccessDenied {
                        repository_id: repo_id,
                        reason: "token principal lacks read access to repository",
                    });
                }
                // Cross-check through canonical live token authentication too.
                if identity_node
                    .authenticate_principal_token_for_target_in(
                        request, raw_bytes, now_secs, repo_id,
                    )
                    .await
                    .is_err()
                {
                    return Err(AccountExportRefusal::ReadAccessDenied {
                        repository_id: repo_id,
                        reason: "canonical token verification denied repository read",
                    });
                }
            }
            Ok(principal)
        }
        AuthenticatedExportCaller::AccountSession { principal } => {
            if target_repos.is_empty() {
                if !caller_has_account_membership_in(
                    identity_node,
                    request,
                    target_account,
                    principal,
                )
                .await?
                {
                    return Err(AccountExportRefusal::ReadAccessDenied {
                        repository_id: identity_node.repository_id,
                        reason: "session principal lacks read access to target account",
                    });
                }
                return Ok(principal);
            }
            for &repo_id in target_repos {
                let ctx = identity_node
                    .read_repository_access_org_context_in(request, repo_id)
                    .await
                    .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;
                if ctx.deleted_principals.contains(&principal)
                    || ctx
                        .owner_account
                        .as_ref()
                        .is_some_and(|owner| owner.lifecycle.is_deleted())
                {
                    return Err(AccountExportRefusal::Unauthenticated {
                        reason: "account lifecycle is deleted",
                    });
                }
                let decision = crate::account_records::evaluate_repository_access_with_org(
                    ctx.ownership.as_ref(),
                    ctx.access.as_ref(),
                    ctx.owner_organisation.as_ref(),
                    Some(principal),
                    AccessRequirement::Read,
                );
                if !decision.is_allowed() {
                    return Err(AccountExportRefusal::ReadAccessDenied {
                        repository_id: repo_id,
                        reason: "session principal lacks read access to repository",
                    });
                }
            }
            Ok(principal)
        }
    }
}

/// Export all (or selected) repositories owned by `account_number` using
/// already-open `OneNode` handles supplied in `repository_nodes` (which may be
/// in `CellState::VerifiedReadOnly` or `CellState::Serving`).
///
/// Authenticates `credential` against `identity_node` for EVERY target
/// repository BEFORE creating `export_dir`. Writes `manifest.json` LAST after
/// every repository part succeeds within all bounds.
pub async fn export_account_with_nodes_in(
    identity_node: &OneNode,
    identity_request: &NodeRequestContext,
    account_number: AccountNumber,
    credential: &AccountExportCredential,
    repository_nodes: &BTreeMap<RepositoryId, &OneNode>,
    export_dir: &Path,
    options: &AccountExportOptions,
) -> Result<AccountExportReceipt, AccountExportRefusal> {
    if !(1..=100).contains(&options.page_size) {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: identity_node.repository_id,
            part: ExportPartKind::Issues,
            bound: ExportBoundKind::InvalidPageSize,
            limit: 100,
            observed: u64::from(options.page_size),
        });
    }
    // Validate URL prefix up front before creating any files.
    let _ = build_archive_href(&options.source_url_prefix, "/probe", "/ui/issues/")?;

    let identity_head = identity_node
        .authenticate_authority_head_in(identity_request)
        .await
        .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;
    let identity_body = identity_head
        .body()
        .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;
    let identity_head_id = fgit_authority::authority_head_identity(&identity_body)
        .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;

    // Authenticate the caller credential FIRST before looking up target
    // account existence or repository ownership (closing pre-auth account and
    // repository-ownership existence oracles).
    let caller = authenticate_export_caller_in(
        identity_node,
        identity_request,
        credential,
        options.now_secs,
    )
    .await?;

    let account = identity_node
        .read_account_in(identity_request, account_number)
        .await
        .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?
        .ok_or(AccountExportRefusal::UnknownAccount(account_number))?;
    if account.lifecycle.is_deleted() {
        return Err(AccountExportRefusal::Unauthenticated {
            reason: "target account is deleted",
        });
    }

    let mut owned = identity_node
        .list_account_repositories_in(identity_request, account_number)
        .await
        .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;
    owned.sort_by_key(|snap| snap.repository_id);

    if let Some(filter) = &options.only_repositories {
        for &wanted in filter {
            if !owned.iter().any(|snap| snap.repository_id == wanted) {
                if caller_has_account_membership_in(
                    identity_node,
                    identity_request,
                    &account,
                    caller.principal(),
                )
                .await?
                {
                    return Err(AccountExportRefusal::RepositoryNotOwnedByAccount {
                        repository_id: wanted,
                        account: account_number,
                    });
                }
                return Err(AccountExportRefusal::ReadAccessDenied {
                    repository_id: wanted,
                    reason: "caller lacks read access to requested repository",
                });
            }
        }
        owned.retain(|snap| filter.contains(&snap.repository_id));
    }

    let target_ids: Vec<RepositoryId> = owned.iter().map(|snap| snap.repository_id).collect();
    // Authorize EVERY target repository BEFORE creating export_dir or writing a single byte.
    let _caller_principal = authorize_authenticated_caller_for_repositories(
        identity_node,
        identity_request,
        &account,
        &caller,
        options.now_secs,
        &target_ids,
    )
    .await?;

    // Verify all repository nodes are available before creating output custody.
    for snap in &owned {
        if !repository_nodes.contains_key(&snap.repository_id) {
            return Err(AccountExportRefusal::InvalidRequest(format!(
                "missing open node for owned repository {}",
                snap.repository_id
            )));
        }
    }

    // Create private root directory (0700, create-new).
    format::create_private_dir_new(export_dir)?;
    let repos_root = export_dir.join("repositories");
    format::create_private_subdir(&repos_root)?;

    let mut budget = parts::ExportByteBudget::new(options.bounds.max_total_bytes);
    let mut repo_manifests = Vec::with_capacity(owned.len());
    let mut events = Vec::with_capacity(owned.len().saturating_mul(5));
    let mut total_files: u64 = 0;

    for snap in &owned {
        let repo_id = snap.repository_id;
        let repo_node = repository_nodes[&repo_id];
        // One allowance for all parts of this repository. The clock of the
        // refusal starts first, so it never reads less than the request's own.
        let allowed = options
            .repository_timeout
            .unwrap_or(repo_node.git_daemon_session_timeout)
            .duration();
        let repo_started = Instant::now();
        let repo_req = repo_node.command_request_context(options.repository_timeout);
        let timed = |error| match error {
            AccountExportRefusal::Source {
                repository_id,
                part,
                ..
            } if repo_started.elapsed() >= allowed => AccountExportRefusal::TimeExpired {
                repository_id,
                part,
                allowed,
            },
            other => other,
        };
        let route = sanitize_export_route(&snap.route, repo_id);
        let repo_rel = format!("repositories/{repo_id}");
        let repo_dir = repos_root.join(repo_id.to_string());
        format::create_private_subdir(&repo_dir)?;

        let t0 = Instant::now();
        let git = parts::export_git_part_in(
            repo_node,
            &repo_req,
            &repo_dir,
            &repo_rel,
            &options.bounds,
            &mut budget,
            allowed,
        )
        .await
        .map_err(timed)?;
        events.push(part_event(account_number.get(), repo_id, &git, t0));

        let t0 = Instant::now();
        let issues = parts::export_issues_v2_part_in(
            repo_node,
            &repo_req,
            &repo_dir,
            &repo_rel,
            &route,
            &options.source_url_prefix,
            options.page_size,
            &options.bounds,
            &mut budget,
        )
        .await
        .map_err(timed)?;
        events.push(part_event(account_number.get(), repo_id, &issues, t0));

        let t0 = Instant::now();
        let pulls = parts::export_pulls_part_in(
            repo_node,
            &repo_req,
            &repo_dir,
            &repo_rel,
            &route,
            &options.source_url_prefix,
            options.page_size,
            &options.bounds,
            &mut budget,
        )
        .await
        .map_err(timed)?;
        events.push(part_event(account_number.get(), repo_id, &pulls, t0));

        let t0 = Instant::now();
        let discussions = parts::export_discussions_part_in(
            repo_node,
            &repo_req,
            &repo_dir,
            &repo_rel,
            &route,
            &options.source_url_prefix,
            options.page_size,
            &options.bounds,
            &mut budget,
        )
        .await
        .map_err(timed)?;
        events.push(part_event(account_number.get(), repo_id, &discussions, t0));

        let t0 = Instant::now();
        let releases_attachments = parts::export_releases_attachments_part_in(
            repo_node,
            &repo_req,
            &repo_dir,
            &repo_rel,
            &options.bounds,
            &mut budget,
            allowed,
        )
        .await
        .map_err(timed)?;
        events.push(part_event(
            account_number.get(),
            repo_id,
            &releases_attachments,
            t0,
        ));

        for part in [&git, &issues, &pulls, &discussions, &releases_attachments] {
            total_files = total_files.saturating_add(part.files.len() as u64);
        }

        repo_manifests.push(ExportRepositoryManifest {
            repository_id: repo_id,
            repository_incarnation: repo_node.repository_incarnation_id(),
            object_format: repo_node.object_format,
            route,
            git,
            issues,
            pulls,
            discussions,
            releases_attachments,
        });
    }

    let manifest = AccountExportManifest {
        schema: ACCOUNT_EXPORT_MANIFEST_SCHEMA.to_owned(),
        tenant_id: identity_node.tenant_id,
        account_number: account_number.get(),
        account_principal: account.principal,
        identity_repository_id: identity_node.repository_id,
        identity_snapshot: identity_head_id.to_string(),
        identity_snapshot_token: format_snapshot_token(identity_head_id),
        total_files,
        total_bytes: budget.total_bytes,
        repositories: repo_manifests,
    };

    let manifest_json = render_account_manifest_json(&manifest);
    let manifest_bytes = manifest_json.into_bytes();
    if manifest_bytes.len() > MAX_ACCOUNT_MANIFEST_BYTES {
        return Err(AccountExportRefusal::BoundExceeded {
            repository_id: identity_node.repository_id,
            part: ExportPartKind::Issues,
            bound: ExportBoundKind::MaxTotalBytes,
            limit: MAX_ACCOUNT_MANIFEST_BYTES as u64,
            observed: manifest_bytes.len() as u64,
        });
    }
    // Root-last publication: `manifest.json` is written ONLY after every
    // repository and every part succeeded within all bounds.
    let (manifest_sha256, manifest_len) =
        format::write_new_private_file(&export_dir.join("manifest.json"), &manifest_bytes)?;

    Ok(AccountExportReceipt {
        export_dir: export_dir.to_path_buf(),
        manifest_sha256,
        manifest_bytes: manifest_len,
        manifest,
        events,
    })
}

fn part_event(
    account_id: u64,
    repository_id: RepositoryId,
    part: &ExportPartManifest,
    started: Instant,
) -> PartExportEvent {
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    PartExportEvent {
        account_id,
        repository_id,
        part: part.part,
        bytes_out: part.bytes_out,
        file_sha256: part.root_sha256,
        snapshot: part.snapshot.clone(),
        records: part.records,
        outcome: "exported",
        refusal_cause: None,
        elapsed_ms,
    }
}

/// Convenience entry point for `fg account export` that opens the identity node
/// and every owned repository node strictly in `CellState::VerifiedReadOnly`,
/// runs the complete export, and explicitly closes every opened node.
///
/// `repository_storage_roots` may override the storage root for specific
/// repositories (for multi-storage deployments); any repository absent from the
/// map defaults to `default_repo_storage_root`.
pub fn export_account_from_storage(
    identity_storage_root: &Path,
    tenant_id: TenantId,
    identity_repository_id: RepositoryId,
    default_repo_storage_root: &Path,
    repository_storage_roots: &BTreeMap<RepositoryId, PathBuf>,
    account_number: AccountNumber,
    credential: &AccountExportCredential,
    export_dir: &Path,
    options: &AccountExportOptions,
) -> Result<AccountExportReceipt, AccountExportRefusal> {
    // Every node may serve a repository of the account, the identity node too.
    // Without this a node reads no file over 32 MiB.
    let source = |storage: &Path, repository_id| {
        NodeConfig::new(storage.to_path_buf(), tenant_id, repository_id)
            .with_selected_pack_blob_limit(git_limits::size(options.bounds.max_git_content_bytes))
    };
    let mut identity_node =
        OneNode::open_existing(source(identity_storage_root, identity_repository_id))
            .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;
    identity_node
        .verify_read_only_at_current_head()
        .map_err(|err| AccountExportRefusal::IdentityAuthority(err.to_string()))?;

    let identity_req = identity_node.command_request_context(options.repository_timeout);
    // Authenticate the caller credential FIRST before reading account existence
    // or repository ownership (closing pre-auth existence oracles).
    let caller = match identity_node
        .runtime()
        .block_on(authenticate_export_caller_in(
            &identity_node,
            &identity_req,
            credential,
            options.now_secs,
        )) {
        Ok(caller) => caller,
        Err(err) => {
            let _ = identity_node.shutdown();
            return Err(err);
        }
    };
    let target_account = match identity_node
        .runtime()
        .block_on(identity_node.read_account_in(&identity_req, account_number))
    {
        Ok(Some(account)) => account,
        Ok(None) => {
            let _ = identity_node.shutdown();
            return Err(AccountExportRefusal::UnknownAccount(account_number));
        }
        Err(err) => {
            let _ = identity_node.shutdown();
            return Err(AccountExportRefusal::IdentityAuthority(err.to_string()));
        }
    };
    if target_account.lifecycle.is_deleted() {
        let _ = identity_node.shutdown();
        return Err(AccountExportRefusal::Unauthenticated {
            reason: "target account is deleted",
        });
    }
    let owned = identity_node
        .runtime()
        .block_on(identity_node.list_account_repositories_in(&identity_req, account_number));
    let owned = match owned {
        Ok(list) => list,
        Err(crate::AccountOperationRefusal::UnknownAccount(n)) => {
            let _ = identity_node.shutdown();
            return Err(AccountExportRefusal::UnknownAccount(n));
        }
        Err(err) => {
            let _ = identity_node.shutdown();
            return Err(AccountExportRefusal::IdentityAuthority(err.to_string()));
        }
    };

    let mut target_repos: Vec<RepositoryId> = owned.iter().map(|s| s.repository_id).collect();
    target_repos.sort();
    if let Some(filter) = &options.only_repositories {
        for &wanted in filter {
            if !target_repos.contains(&wanted) {
                let is_member = identity_node
                    .runtime()
                    .block_on(caller_has_account_membership_in(
                        &identity_node,
                        &identity_req,
                        &target_account,
                        caller.principal(),
                    ));
                let _ = identity_node.shutdown();
                return match is_member {
                    Ok(true) => Err(AccountExportRefusal::RepositoryNotOwnedByAccount {
                        repository_id: wanted,
                        account: account_number,
                    }),
                    Ok(false) => Err(AccountExportRefusal::ReadAccessDenied {
                        repository_id: wanted,
                        reason: "caller lacks read access to requested repository",
                    }),
                    Err(err) => Err(err),
                };
            }
        }
        target_repos.retain(|id| filter.contains(id));
    }

    // Authorize BEFORE opening any owned repository SQLite handles on disk.
    if let Err(err) =
        identity_node
            .runtime()
            .block_on(authorize_authenticated_caller_for_repositories(
                &identity_node,
                &identity_req,
                &target_account,
                &caller,
                options.now_secs,
                &target_repos,
            ))
    {
        let _ = identity_node.shutdown();
        return Err(err);
    }

    // Open each distinct owned repository in `CellState::VerifiedReadOnly`.
    // When an owned repository IS the identity repository itself, reuse
    // `identity_node` directly so we never open two SQLite handles concurrently
    // on the exact same repository database.
    let mut owned_nodes: BTreeMap<RepositoryId, OneNode> = BTreeMap::new();
    for &repo_id in &target_repos {
        let storage = repository_storage_roots
            .get(&repo_id)
            .map(PathBuf::as_path)
            .unwrap_or(default_repo_storage_root);
        if repo_id == identity_repository_id && storage == identity_storage_root {
            continue;
        }
        let mut repo_node = match OneNode::open_existing(source(storage, repo_id)) {
            Ok(node) => node,
            Err(err) => {
                for (_, n) in owned_nodes {
                    let _ = n.shutdown();
                }
                let _ = identity_node.shutdown();
                return Err(AccountExportRefusal::Source {
                    repository_id: repo_id,
                    part: ExportPartKind::Git,
                    detail: err.to_string(),
                });
            }
        };
        if let Err(err) = repo_node.verify_read_only_at_current_head() {
            let _ = repo_node.shutdown();
            for (_, n) in owned_nodes {
                let _ = n.shutdown();
            }
            let _ = identity_node.shutdown();
            return Err(AccountExportRefusal::Source {
                repository_id: repo_id,
                part: ExportPartKind::Git,
                detail: err.to_string(),
            });
        }
        owned_nodes.insert(repo_id, repo_node);
    }

    let export_result = {
        let mut node_refs: BTreeMap<RepositoryId, &OneNode> = BTreeMap::new();
        for &repo_id in &target_repos {
            if let Some(n) = owned_nodes.get(&repo_id) {
                node_refs.insert(repo_id, n);
            } else if repo_id == identity_repository_id {
                node_refs.insert(repo_id, &identity_node);
            }
        }
        // Opening many repositories takes a while. The second check of the
        // credential gets its own time.
        let identity_req = identity_node.command_request_context(options.repository_timeout);
        identity_node
            .runtime()
            .block_on(export_account_with_nodes_in(
                &identity_node,
                &identity_req,
                account_number,
                credential,
                &node_refs,
                export_dir,
                options,
            ))
    };

    for (_, n) in owned_nodes {
        let _ = n.shutdown();
    }
    let _ = identity_node.shutdown();

    export_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fg-account-export-unit-{label}-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn ecma262_canonicalizer_matches_v8_json_stringify_and_strips_spaces() {
        // Matches issues::output::quote (\u000a, \u000d, \u0009, \u200e) AND pulls::output::show trailing space!
        let input = r#"{ "type" : "pull_request" , "body" : "line1\u000aline2\u000d\u000atab\u0009bs\u0008ff\u000cctrl\u0001bidi\u200e🦀\"\\/end" , "pull_request" : null }"#;
        let canonical = String::from_utf8(canonicalize_json_ecma262(input).unwrap()).unwrap();
        assert_eq!(
            canonical,
            "{\"type\":\"pull_request\",\"body\":\"line1\\nline2\\r\\ntab\\tbs\\bff\\fctrl\\u0001bidi\u{200e}🦀\\\"\\\\/end\",\"pull_request\":null}\n"
        );
    }

    #[test]
    fn ecma262_canonicalizer_rejects_floats_and_duplicate_keys_paired_with_integer_twin() {
        assert!(canonicalize_json_ecma262("{\"a\":1.5}").is_err());
        assert!(canonicalize_json_ecma262("{\"a\":1,\"a\":2}").is_err());
        assert_eq!(
            String::from_utf8(canonicalize_json_ecma262("{\"a\":1,\"b\":2}").unwrap()).unwrap(),
            "{\"a\":1,\"b\":2}\n"
        );
    }

    #[test]
    fn archive_href_refuses_non_https_remote_paired_with_https_and_loopback_twins() {
        assert!(build_archive_href("http://forge.example", "/org/repo", "/ui/issues/").is_err());
        assert!(
            build_archive_href(
                "https://user:pass@forge.example",
                "/org/repo",
                "/ui/issues/"
            )
            .is_err()
        );
        assert!(
            build_archive_href("https://forge.example?q=1", "/org/repo", "/ui/issues/").is_err()
        );
        assert_eq!(
            build_archive_href("https://export.local", "/org/repo", "/ui/issues/").unwrap(),
            "https://export.local/org/repo/ui/issues/"
        );
        assert_eq!(
            build_archive_href("http://127.0.0.1:8080", "/org/repo", "/ui/pulls/").unwrap(),
            "http://127.0.0.1:8080/org/repo/ui/pulls/"
        );
    }

    #[test]
    fn sanitize_export_route_falls_back_deterministically_for_unsafe_segments() {
        let repo = RepositoryId::from_bytes([0xab; 16]);
        assert_eq!(sanitize_export_route("alice/app", repo), "/alice/app");
        assert_eq!(sanitize_export_route("/alice/app/", repo), "/alice/app");
        assert_eq!(
            sanitize_export_route("../escape", repo),
            format!("/repo-{repo}")
        );
        assert_eq!(sanitize_export_route("", repo), format!("/repo-{repo}"));
    }

    #[test]
    fn manifest_roundtrip_and_offline_verification_refuse_tampering_with_passing_twin() {
        let parent = unique_temp_dir("manifest");
        let export_dir = parent.join("export-ok");
        format::create_private_dir_new(&export_dir).unwrap();
        let repo_id = RepositoryId::from_bytes([0x22; 16]);
        let repo_dir = export_dir.join("repositories").join(repo_id.to_string());
        format::create_private_subdir(&export_dir.join("repositories")).unwrap();
        format::create_private_subdir(&repo_dir).unwrap();
        format::create_private_subdir(&repo_dir.join("issues")).unwrap();
        format::create_private_subdir(&repo_dir.join("pulls")).unwrap();
        format::create_private_subdir(&repo_dir.join("discussions")).unwrap();
        format::create_private_subdir(&repo_dir.join("releases_attachments")).unwrap();

        let (iss_sha, iss_len) =
            format::write_new_private_file(&repo_dir.join("issues/archive.json"), b"{}\n").unwrap();
        let (pr_sha, pr_len) =
            format::write_new_private_file(&repo_dir.join("pulls/archive.json"), b"{}\n").unwrap();
        let (disc_sha, disc_len) =
            format::write_new_private_file(&repo_dir.join("discussions/archive.json"), b"{}\n")
                .unwrap();
        let (rel_sha, rel_len) = format::write_new_private_file(
            &repo_dir.join("releases_attachments/sidecar.json"),
            b"{}\n",
        )
        .unwrap();

        let mk_part = |kind: ExportPartKind, schema: &str, rel: String, sha: [u8; 32], len: u64| {
            ExportPartManifest {
                part: kind,
                schema: schema.to_owned(),
                snapshot: "head:test".to_owned(),
                snapshot_token: "alg:2:00".to_owned(),
                records: 0,
                bytes_out: len,
                root_file: Some(rel.clone()),
                root_sha256: Some(sha),
                files: vec![ExportedFileEntry {
                    path: rel,
                    byte_length: len,
                    sha256: sha,
                }],
            }
        };
        let repo_rel = format!("repositories/{repo_id}");
        let manifest = AccountExportManifest {
            schema: ACCOUNT_EXPORT_MANIFEST_SCHEMA.to_owned(),
            tenant_id: TenantId::from_bytes([0x11; 16]),
            account_number: 1,
            account_principal: PrincipalId::from_bytes([0x33; 16]),
            identity_repository_id: RepositoryId::from_bytes([0x44; 16]),
            identity_snapshot: "head:id".to_owned(),
            identity_snapshot_token: "alg:2:11".to_owned(),
            total_files: 4,
            total_bytes: iss_len + pr_len + disc_len + rel_len,
            repositories: vec![ExportRepositoryManifest {
                repository_id: repo_id,
                repository_incarnation: RepositoryIncarnationId::from_bytes([0x55; 16]),
                object_format: GitHashAlgorithm::Sha1,
                route: "/alice/repo".to_owned(),
                git: ExportPartManifest {
                    part: ExportPartKind::Git,
                    schema: "git-empty-v1".to_owned(),
                    snapshot: "head:test".to_owned(),
                    snapshot_token: "alg:2:00".to_owned(),
                    records: 0,
                    bytes_out: 0,
                    root_file: None,
                    root_sha256: None,
                    files: Vec::new(),
                },
                issues: mk_part(
                    ExportPartKind::Issues,
                    ISSUE_ARCHIVE_SCHEMA_V2,
                    format!("{repo_rel}/issues/archive.json"),
                    iss_sha,
                    iss_len,
                ),
                pulls: mk_part(
                    ExportPartKind::Pulls,
                    PULL_ARCHIVE_SCHEMA,
                    format!("{repo_rel}/pulls/archive.json"),
                    pr_sha,
                    pr_len,
                ),
                discussions: mk_part(
                    ExportPartKind::Discussions,
                    DISCUSSION_ARCHIVE_SCHEMA,
                    format!("{repo_rel}/discussions/archive.json"),
                    disc_sha,
                    disc_len,
                ),
                releases_attachments: mk_part(
                    ExportPartKind::ReleasesAttachments,
                    crate::releases_attachments::RECORDS_SIDECAR_SCHEMA,
                    format!("{repo_rel}/releases_attachments/sidecar.json"),
                    rel_sha,
                    rel_len,
                ),
            }],
        };

        let rendered = render_account_manifest_json(&manifest);
        let parsed = parse_account_manifest_json(rendered.as_bytes()).unwrap();
        assert_eq!(parsed, manifest);

        let (m_sha, _) =
            format::write_new_private_file(&export_dir.join("manifest.json"), rendered.as_bytes())
                .unwrap();

        // Permitted twin: exact pin passes offline verification.
        let (verified, verified_sha) =
            verify_manifest_files_offline(&export_dir, Some(m_sha)).unwrap();
        assert_eq!(verified, manifest);
        assert_eq!(verified_sha, m_sha);

        // Refusal 1: wrong manifest pin.
        let err = verify_manifest_files_offline(&export_dir, Some([0xff; 32])).unwrap_err();
        assert_eq!(err.cause_code(), "manifest_pin_mismatch");

        // Refusal 2: unexpected extra file inside export tree.
        let extra = export_dir.join("rogue.txt");
        format::write_new_private_file(&extra, b"extra").unwrap();
        let err = verify_manifest_files_offline(&export_dir, Some(m_sha)).unwrap_err();
        assert_eq!(err.cause_code(), "unexpected_file");
        fs::remove_file(&extra).unwrap();

        // Refusal 3: tampered file byte (same length, wrong SHA-256).
        let target = repo_dir.join("issues/archive.json");
        fs::write(&target, b"[]\n").unwrap();
        let err = verify_manifest_files_offline(&export_dir, Some(m_sha)).unwrap_err();
        assert_eq!(err.cause_code(), "file_digest_mismatch");

        // Refusal 4: missing file.
        fs::remove_file(&target).unwrap();
        let err = verify_manifest_files_offline(&export_dir, Some(m_sha)).unwrap_err();
        assert_eq!(err.cause_code(), "missing_file");

        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn parse_manifest_refuses_path_traversal_and_total_mismatch() {
        let bad = concat!(
            "{\"schema\":\"frankengit.account-export-manifest.v1\",",
            "\"tenant_id\":\"11111111111111111111111111111111\",\"account_number\":1,",
            "\"account_principal\":\"33333333333333333333333333333333\",",
            "\"identity_repository_id\":\"44444444444444444444444444444444\",",
            "\"identity_snapshot\":\"h\",\"identity_snapshot_token\":\"alg:2:00\",",
            "\"total_files\":99,\"total_bytes\":0,\"repositories\":[]}\n"
        );
        let err = parse_account_manifest_json(bad.as_bytes()).unwrap_err();
        assert_eq!(err.cause_code(), "invalid_manifest");

        assert!(format::validate_manifest_rel_path("../escape").is_err());
        assert!(format::validate_manifest_rel_path("/abs/path").is_err());
        assert!(format::validate_manifest_rel_path("repositories/repo/git.bundle").is_ok());
    }
}
