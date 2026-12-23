//! Crash-resumable authenticated account close, retention deletion, and
//! complete storage purge (`frankengit-epic-zy8q.40`).
//!
//! Architecture & Constitutional Invariants:
//! - Only an explicit authenticated [`AccountAction::CommitDeletion`] decision
//!   published through the single canonical `RepositoryAuthorityHead` CAS loop
//!   on or after the account's canonical `deletion_date` authorizes data
//!   removal. Entitlement changes, expiries, or missed pushes never delete data.
//! - GC roots come strictly from the authenticated registry and current basis;
//!   derived indexes never decide what is deleted.
//! - Physical object & batch-segment reclamation paginates cleanly via
//!   [`LocalFilesystemFabric::purge_namespace_for_deleted_repository`], removing
//!   the former `65_536` scan cliff.
//! - Every deletion step is idempotent and crash-resumable: re-running after a
//!   crash at any point re-authenticates the `Deleted` decision directly from
//!   the canonical identity authority head (never trusting a checkpoint file as
//!   authority) and drains every remaining object, forge database, custody file,
//!   index, cache, and derived credential entry.
//! - Generated pages live in external edge KV outside `fg`; `fg` neither scans
//!   nor deletes them and instead records an explicit citation in the deletion
//!   receipt. Encrypted backups follow their own documented retention schedule.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Display, Formatter, Write as _};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::sha256_digest;
use fgit_forge::aggregate::AccountNumber;
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountLifecycleState};
use fgit_object_fabric::fabric::{
    AuthenticatedRetentionRegistry, RetentionRootProposal, StoreRefusal,
};
use fgit_types::{
    DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, PrincipalId,
    RefusalCode, RepositoryAuthorityHeadId, RepositoryId, RepositoryIncarnationId, TenantId, TxId,
};

use crate::account_records::{AccountOperationRefusal, write_private_derived_file_atomic};
use crate::plane_channel::{hex_32, json_quote};
use crate::{LoopbackReceiveSession, NodeConfig, NodeReceiveTransportRefusal, OneNode};

/// Canonical schema identifier for immutable account deletion receipts.
pub const ACCOUNT_DELETION_RECEIPT_SCHEMA: &str = "frankengit-account-deletion-receipt-v1";
/// Minimal marker-free sentinel file written atomically inside a purged
/// repository root after authenticated retention deletion completes.
pub const REPOSITORY_DELETION_TOMBSTONE_FILE: &str = "retention-tombstone.json";
/// Default backup retention disclosure recorded on every deletion receipt.
pub const DEFAULT_BACKUP_RETENTION_STATEMENT: &str = "Encrypted backup snapshots follow their own documented retention schedule and are not retroactively rewritten by live account deletion.";
/// Default edge generated-page non-claim recorded on every deletion receipt.
pub const DEFAULT_EDGE_GENERATED_PAGES_NOTE: &str = "Generated pages live in Workers KV outside fg, so fg neither scans nor deletes them. The private-repository edge service (frankengit-epic-zy8q.28 split) stops serving them once fg reports the account closing; see its edge log for confirmation.";

const DEFAULT_SCAN_PAGE_SIZE: usize = 4_096;
const MAX_RECURSIVE_DEPTH: usize = 32;

/// Target derived HTTP credentials file to regenerate atomically after account
/// deletion so no token hash or principal of the deleted account survives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpCredentialRegenTarget {
    pub path: PathBuf,
    pub target_tenant: TenantId,
    pub target_repository: RepositoryId,
    pub target_incarnation: RepositoryIncarnationId,
}

/// Target derived SSH deploy-keys file to regenerate atomically after account
/// deletion so no SSH public key or principal of the deleted account survives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshKeyRegenTarget {
    pub path: PathBuf,
    pub target_repository: RepositoryId,
}

/// Deterministic crash injection points for crash-and-resume integration tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountDeletionCrashPoint {
    /// Fail immediately after the canonical `CommitDeletion` decision commits on
    /// the identity node, before any repository purge begins.
    AfterDecisionCommit,
    /// Fail after checkpointing and revoking tokens/agent credentials, right
    /// before starting physical repository GC/purge.
    BeforeRepoGc,
    /// Fail after purging physical objects/segments of the first repository,
    /// before purging its custody, indexes, caches, and authority DB.
    AfterRepoObjectPurgeBeforeAuthorityPurge,
    /// Fail after purging all repositories and external index/cache dirs, right
    /// before regenerating derived credential files and publishing the receipt.
    BeforeCredentialRegen,
}

impl AccountDeletionCrashPoint {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AfterDecisionCommit => "after_decision_commit",
            Self::BeforeRepoGc => "before_repo_gc",
            Self::AfterRepoObjectPurgeBeforeAuthorityPurge => {
                "after_repo_object_purge_before_authority_purge"
            }
            Self::BeforeCredentialRegen => "before_credential_regen",
        }
    }
}

/// Options governing authenticated account deletion execution.
#[derive(Clone, Debug)]
pub struct AccountDeletionOptions {
    /// Authoritative current Unix timestamp (seconds) checked against `deletion_date`.
    pub now_secs: u64,
    /// Human-readable audit reason recorded on the deletion decision.
    pub reason: String,
    /// Permit resuming an already-committed `Deleted` decision after a crash.
    pub resume: bool,
    /// Physical loose/segment scan page size (`>= 1`). Eliminates the 65,536 cap.
    pub physical_scan_page_size: usize,
    /// Per-repository storage root overrides (defaults to `default_repo_storage`).
    pub repository_storage_overrides: BTreeMap<RepositoryId, PathBuf>,
    /// Per-repository object format overrides (defaults to `Sha1`).
    pub repository_object_formats: BTreeMap<RepositoryId, GitHashAlgorithm>,
    /// Additional external search/source index directories owned by the account to purge.
    pub external_index_dirs: Vec<PathBuf>,
    /// Additional external cache directories owned by the account to purge.
    pub external_cache_dirs: Vec<PathBuf>,
    /// Derived HTTP credentials files to regenerate cleanly after deletion.
    pub http_credential_targets: Vec<HttpCredentialRegenTarget>,
    /// Derived SSH deploy-keys files to regenerate cleanly after deletion.
    pub ssh_deploy_key_targets: Vec<SshKeyRegenTarget>,
    /// Optional citation to the private-repository edge service audit log.
    pub edge_log_reference: Option<String>,
    /// Explicit backup retention schedule statement included in the deletion receipt.
    pub backup_retention_statement: String,
    /// Optional destination file to write the immutable deletion receipt JSON (`0600`).
    pub receipt_out: Option<PathBuf>,
    /// Optional deterministic crash injection point (always `None` in production).
    pub crash_point: Option<AccountDeletionCrashPoint>,
}

impl AccountDeletionOptions {
    #[must_use]
    pub fn new(now_secs: u64) -> Self {
        Self {
            now_secs,
            reason: "authenticated_account_deletion".to_owned(),
            resume: false,
            physical_scan_page_size: DEFAULT_SCAN_PAGE_SIZE,
            repository_storage_overrides: BTreeMap::new(),
            repository_object_formats: BTreeMap::new(),
            external_index_dirs: Vec::new(),
            external_cache_dirs: Vec::new(),
            http_credential_targets: Vec::new(),
            ssh_deploy_key_targets: Vec::new(),
            edge_log_reference: None,
            backup_retention_statement: DEFAULT_BACKUP_RETENTION_STATEMENT.to_owned(),
            receipt_out: None,
            crash_point: None,
        }
    }
}

/// Typed refusals for authenticated account deletion and storage purge.
#[derive(Debug)]
pub enum AccountDeletionRefusal {
    AccountOperation(AccountOperationRefusal),
    UnauthorizedDeletionDecision {
        actor: Option<PrincipalId>,
        account: AccountNumber,
    },
    AccountNotClosing {
        account: AccountNumber,
        state: String,
    },
    DeletionDateNotReached {
        account: AccountNumber,
        deletion_date: u64,
        now_secs: u64,
    },
    AlreadyDeletedRequiresResume {
        account: AccountNumber,
    },
    RetentionDecisionMismatch(String),
    MissingRepositoryStorage {
        repository_id: RepositoryId,
        path: PathBuf,
    },
    UnsafePath(String),
    InjectedCrash(AccountDeletionCrashPoint),
    Fabric(Box<StoreRefusal>),
    Transport(Box<NodeReceiveTransportRefusal>),
    Io {
        operation: &'static str,
        detail: String,
    },
}

impl AccountDeletionRefusal {
    #[must_use]
    pub const fn refusal_cause(&self) -> &'static str {
        match self {
            Self::AccountOperation(err) => err.refusal_cause(),
            Self::UnauthorizedDeletionDecision { .. } => "unauthorized_deletion_decision",
            Self::AccountNotClosing { .. } => "account_not_closing",
            Self::DeletionDateNotReached { .. } => "deletion_date_not_reached",
            Self::AlreadyDeletedRequiresResume { .. } => "already_deleted_requires_resume",
            Self::RetentionDecisionMismatch(_) => "retention_decision_mismatch",
            Self::MissingRepositoryStorage { .. } => "missing_repository_storage",
            Self::UnsafePath(_) => "unsafe_path",
            Self::InjectedCrash(_) => "injected_crash",
            Self::Fabric(_) => "fabric_refusal",
            Self::Transport(_) => "transport_refusal",
            Self::Io { .. } => "io_error",
        }
    }
}

impl Display for AccountDeletionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccountOperation(err) => write!(f, "{err}"),
            Self::UnauthorizedDeletionDecision { actor, account } => write!(
                f,
                "unauthenticated or unauthorized deletion decision for account {account} by {actor:?}"
            ),
            Self::AccountNotClosing { account, state } => write!(
                f,
                "account {account} is in state {state:?}; deletion requires canonical closing state"
            ),
            Self::DeletionDateNotReached {
                account,
                deletion_date,
                now_secs,
            } => write!(
                f,
                "deletion of account {account} refused at {now_secs}; scheduled deletion date {deletion_date} has not been reached"
            ),
            Self::AlreadyDeletedRequiresResume { account } => write!(
                f,
                "account {account} is already marked deleted; pass --resume to complete an interrupted purge"
            ),
            Self::RetentionDecisionMismatch(msg) => {
                write!(f, "retention decision verification failed: {msg}")
            }
            Self::MissingRepositoryStorage {
                repository_id,
                path,
            } => write!(
                f,
                "repository {repository_id} storage directory does not exist: {}",
                path.display()
            ),
            Self::UnsafePath(msg) => write!(f, "unsafe deletion path: {msg}"),
            Self::InjectedCrash(point) => {
                write!(f, "injected deletion crash at {}", point.as_str())
            }
            Self::Fabric(err) => write!(f, "fabric purge failed: {err}"),
            Self::Transport(err) => write!(f, "transport error: {err}"),
            Self::Io { operation, detail } => write!(f, "I/O error ({operation}): {detail}"),
        }
    }
}

impl std::error::Error for AccountDeletionRefusal {}

impl From<AccountOperationRefusal> for AccountDeletionRefusal {
    fn from(err: AccountOperationRefusal) -> Self {
        Self::AccountOperation(err)
    }
}

impl From<NodeReceiveTransportRefusal> for AccountDeletionRefusal {
    fn from(err: NodeReceiveTransportRefusal) -> Self {
        Self::Transport(Box::new(err))
    }
}

impl From<StoreRefusal> for AccountDeletionRefusal {
    fn from(err: StoreRefusal) -> Self {
        Self::Fabric(Box::new(err))
    }
}

/// Per-repository storage purge accounting included in [`AccountDeletionReceipt`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryPurgeReceipt {
    pub repository_id: RepositoryId,
    pub storage_root: PathBuf,
    pub objects_and_segments_reclaimed: u64,
    pub object_bytes_reclaimed: u64,
    pub custody_files_reclaimed: u64,
    pub custody_bytes_reclaimed: u64,
    pub index_files_reclaimed: u64,
    pub index_bytes_reclaimed: u64,
    pub cache_files_reclaimed: u64,
    pub cache_bytes_reclaimed: u64,
    pub authority_bytes_reclaimed: u64,
    pub total_bytes_reclaimed: u64,
    pub gc_pages_scanned: usize,
    pub tombstone_written: bool,
}

/// Immutable receipt documenting what was removed during authenticated account
/// deletion, when it happened, and the exact non-claims for external KV / backups.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountDeletionReceipt {
    pub schema: String,
    pub account_number: u64,
    pub principal: PrincipalId,
    pub state_before: String,
    pub state_after: String,
    pub requested_by: Option<PrincipalId>,
    pub notice_recorded_at: Option<u64>,
    pub deletion_date: u64,
    pub decided_by: PrincipalId,
    pub decided_at: u64,
    pub completed_at: u64,
    pub identity_authority_head: RepositoryAuthorityHeadId,
    pub deletion_decision_tx_id: Option<TxId>,
    pub retention_root_sha256: [u8; 32],
    pub resumed: bool,
    pub tokens_revoked: u64,
    pub agent_credentials_revoked: u64,
    pub repositories: Vec<RepositoryPurgeReceipt>,
    pub external_index_bytes_reclaimed: u64,
    pub external_cache_bytes_reclaimed: u64,
    pub credential_files_regenerated: Vec<PathBuf>,
    pub total_bytes_reclaimed: u64,
    pub edge_generated_pages_note: String,
    pub backup_retention_statement: String,
}

impl AccountDeletionReceipt {
    /// Render canonical compact JSON receipt.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let req_by = self
            .requested_by
            .map_or_else(|| "null".to_owned(), |p| json_quote(&p.to_string()));
        let notice_at = self
            .notice_recorded_at
            .map_or_else(|| "null".to_owned(), |ts| ts.to_string());
        let tx_id = self
            .deletion_decision_tx_id
            .map_or_else(|| "null".to_owned(), |id| json_quote(&id.to_string()));
        let _ = write!(
            out,
            concat!(
                "{{\"schema\":{},\"account_number\":{},\"principal\":{},",
                "\"state_before\":{},\"state_after\":{},\"requested_by\":{},",
                "\"notice_recorded_at\":{},\"deletion_date\":{},\"decided_by\":{},",
                "\"decided_at\":{},\"completed_at\":{},\"identity_authority_head\":{},",
                "\"deletion_decision_tx_id\":{},\"retention_root_sha256\":{},",
                "\"resumed\":{},\"tokens_revoked\":{},\"agent_credentials_revoked\":{},",
                "\"external_index_bytes_reclaimed\":{},\"external_cache_bytes_reclaimed\":{},",
                "\"total_bytes_reclaimed\":{},\"edge_generated_pages_note\":{},",
                "\"backup_retention_statement\":{},\"credential_files_regenerated\":["
            ),
            json_quote(&self.schema),
            self.account_number,
            json_quote(&self.principal.to_string()),
            json_quote(&self.state_before),
            json_quote(&self.state_after),
            req_by,
            notice_at,
            self.deletion_date,
            json_quote(&self.decided_by.to_string()),
            self.decided_at,
            self.completed_at,
            json_quote(&self.identity_authority_head.to_string()),
            tx_id,
            json_quote(&hex_32(&self.retention_root_sha256)),
            self.resumed,
            self.tokens_revoked,
            self.agent_credentials_revoked,
            self.external_index_bytes_reclaimed,
            self.external_cache_bytes_reclaimed,
            self.total_bytes_reclaimed,
            json_quote(&self.edge_generated_pages_note),
            json_quote(&self.backup_retention_statement),
        );
        for (i, p) in self.credential_files_regenerated.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_quote(&p.display().to_string()));
        }
        out.push_str("],\"repositories\":[");
        for (i, r) in self.repositories.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                concat!(
                    "{{\"repository_id\":{},\"storage_root\":{},",
                    "\"objects_and_segments_reclaimed\":{},\"object_bytes_reclaimed\":{},",
                    "\"custody_files_reclaimed\":{},\"custody_bytes_reclaimed\":{},",
                    "\"index_files_reclaimed\":{},\"index_bytes_reclaimed\":{},",
                    "\"cache_files_reclaimed\":{},\"cache_bytes_reclaimed\":{},",
                    "\"authority_bytes_reclaimed\":{},\"total_bytes_reclaimed\":{},",
                    "\"gc_pages_scanned\":{},\"tombstone_written\":{}}}"
                ),
                json_quote(&r.repository_id.to_string()),
                json_quote(&r.storage_root.display().to_string()),
                r.objects_and_segments_reclaimed,
                r.object_bytes_reclaimed,
                r.custody_files_reclaimed,
                r.custody_bytes_reclaimed,
                r.index_files_reclaimed,
                r.index_bytes_reclaimed,
                r.cache_files_reclaimed,
                r.cache_bytes_reclaimed,
                r.authority_bytes_reclaimed,
                r.total_bytes_reclaimed,
                r.gc_pages_scanned,
                r.tombstone_written,
            );
        }
        out.push_str("]}");
        out
    }
}

/// Deterministic canonical retention root digest binding an account deletion
/// decision to `(tenant_id, account_number, principal, deletion_date, sorted repo IDs)`.
#[must_use]
pub fn compute_account_deletion_retention_root(
    tenant_id: TenantId,
    account_number: AccountNumber,
    principal: PrincipalId,
    deletion_date: u64,
    repository_ids: &[RepositoryId],
) -> [u8; 32] {
    let mut sorted = repository_ids.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"fgit.account.deletion.retention_root.v1\0");
    preimage.extend_from_slice(tenant_id.as_bytes());
    preimage.extend_from_slice(&account_number.get().to_be_bytes());
    preimage.extend_from_slice(principal.as_bytes());
    preimage.extend_from_slice(&deletion_date.to_be_bytes());
    preimage.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
    for repo in sorted {
        preimage.extend_from_slice(repo.as_bytes());
    }
    sha256_digest(&preimage)
}

/// Authenticated empty-root retention registry constructible ONLY inside this
/// module after live verification of a canonical `AccountLifecycleState::Deleted`
/// decision on the identity authority node.
struct AuthenticatedDeletedRepoRegistry {
    expected_head: RepositoryAuthorityHeadId,
    expected_root: Digest,
}

impl AuthenticatedRetentionRegistry for AuthenticatedDeletedRepoRegistry {
    fn revalidate_root(&self, proposal: &RetentionRootProposal) -> Result<(), StoreRefusal> {
        if proposal.authority_head() != self.expected_head
            || proposal.retention_root() != self.expected_root
        {
            return Err(StoreRefusal::RetentionRevalidationFailed);
        }
        Ok(())
    }

    fn permits_placement_deletion(&self, _object: GitOid) -> Result<(), StoreRefusal> {
        // Every object in a canonically deleted repository is unretained under
        // this authenticated empty retention root.
        Ok(())
    }
}

/// Execute (or crash-resume) authenticated account deletion against on-disk
/// storage roots (`frankengit-epic-zy8q.40`).
///
/// Steps:
/// 1. Authenticates the operator/admin session and live `AccountSnapshot` on the
///    canonical identity node.
/// 2. Refuses unauthenticated callers, non-administrators (when protection
///    policy is installed), non-closing accounts, and calls before `deletion_date`.
/// 3. Commits `AccountAction::CommitDeletion` through the single canonical CAS
///    loop (or, on `--resume`, re-verifies the already-committed `Deleted`
///    decision and its `retention_root_sha256` directly from the identity node).
/// 4. Persists a private crash-resumable checkpoint, revokes remaining PATs and
///    sponsored agent credentials idempotently, purges every owned repository's
///    objects (paginated past 65,536), segments, compacted generations, custody,
///    derived indexes, caches, and `authority.fsqlite` leaving only a minimal
///    marker-free `retention-tombstone.json`.
/// 5. Purges configured external index/cache directories and atomically
///    regenerates derived HTTP/SSH credential files so zero bytes of the
///    deleted account survive.
/// 6. Writes and returns an immutable [`AccountDeletionReceipt`].
pub fn execute_account_deletion_from_storage(
    identity_storage: &Path,
    tenant_id: TenantId,
    identity_repository_id: RepositoryId,
    default_repo_storage: &Path,
    account_number: AccountNumber,
    session: &LoopbackReceiveSession,
    options: &AccountDeletionOptions,
) -> Result<AccountDeletionReceipt, AccountDeletionRefusal> {
    let authenticated = session.authenticated_session().ok_or(
        AccountDeletionRefusal::UnauthorizedDeletionDecision {
            actor: None,
            account: account_number,
        },
    )?;
    let actor = authenticated.principal_id();

    let mut id_node = OneNode::open_existing(NodeConfig::new(
        identity_storage.to_path_buf(),
        tenant_id,
        identity_repository_id,
    ))
    .map_err(|err| AccountDeletionRefusal::Io {
        operation: "open_identity_node",
        detail: err.to_string(),
    })?;
    id_node
        .bring_into_service_at_current_head()
        .map_err(|err| AccountDeletionRefusal::Io {
            operation: "bring_identity_node_into_service",
            detail: err.to_string(),
        })?;

    let ctx = DeletionExecutionContext {
        id_node: &id_node,
        identity_storage,
        tenant_id,
        default_repo_storage,
        account_number,
        actor,
        session,
        options,
    };
    let result = execute_account_deletion_with_node(&ctx);
    let _ = id_node.shutdown();
    result
}

struct DeletionExecutionContext<'a> {
    id_node: &'a OneNode,
    identity_storage: &'a Path,
    tenant_id: TenantId,
    default_repo_storage: &'a Path,
    account_number: AccountNumber,
    actor: PrincipalId,
    session: &'a LoopbackReceiveSession,
    options: &'a AccountDeletionOptions,
}

fn execute_account_deletion_with_node(
    ctx: &DeletionExecutionContext<'_>,
) -> Result<AccountDeletionReceipt, AccountDeletionRefusal> {
    let DeletionExecutionContext {
        id_node,
        identity_storage,
        tenant_id,
        default_repo_storage,
        account_number,
        actor,
        session,
        options,
    } = *ctx;
    let req = id_node.request_context();
    let Some(account) = id_node
        .runtime()
        .block_on(id_node.read_account_in(&req, account_number))?
    else {
        return Err(AccountOperationRefusal::UnknownAccount(account_number).into());
    };

    // Verify caller authorization against canonical protection policy if installed.
    let protection = id_node
        .runtime()
        .block_on(id_node.read_review_protection_in(&req))
        .map_err(|err| AccountDeletionRefusal::Transport(Box::new(err)))?;
    if let Some(policy) = protection.protection()
        && !policy.administrators.contains(&actor)
    {
        return Err(AccountDeletionRefusal::UnauthorizedDeletionDecision {
            actor: Some(actor),
            account: account_number,
        });
    }

    let owned_repos = id_node
        .runtime()
        .block_on(id_node.list_account_repositories_in(&req, account_number))?;
    let mut repo_ids: Vec<RepositoryId> = owned_repos.iter().map(|r| r.repository_id).collect();
    repo_ids.sort();
    repo_ids.dedup();

    let state_before = account.lifecycle.as_str().to_owned();
    let checkpoint_dir = identity_storage
        .join("maintenance")
        .join("account-deletions");
    let checkpoint_path =
        checkpoint_dir.join(format!("acct-{}.checkpoint.json", account_number.get()));
    let checkpoint_exists = checkpoint_path.is_file();

    let (
        requested_by,
        notice_recorded_at,
        deletion_date,
        decided_by,
        decided_at,
        retention_root_sha256,
        deletion_decision_tx_id,
        resumed,
    ) = match &account.lifecycle {
        AccountLifecycleState::Closing {
            requested_by,
            requested_at,
            deletion_date,
            ..
        } => {
            if options.now_secs < *deletion_date {
                return Err(AccountDeletionRefusal::DeletionDateNotReached {
                    account: account_number,
                    deletion_date: *deletion_date,
                    now_secs: options.now_secs,
                });
            }
            let root_sha = compute_account_deletion_retention_root(
                tenant_id,
                account_number,
                account.principal,
                *deletion_date,
                &repo_ids,
            );
            let command = AccountCommand {
                number: account_number,
                expected_version: fgit_forge::aggregate::ExpectedVersion::Exactly(account.version),
                action: AccountAction::CommitDeletion {
                    decided_at: options.now_secs,
                    retention_root_sha256: root_sha,
                    reason: options.reason.clone(),
                },
            };
            let (tx_id, terminal) =
                id_node
                    .runtime()
                    .block_on(id_node.admit_account_durable_in(
                        &req,
                        session,
                        &command,
                        AdmissionLimits::default(),
                    ))?;
            match terminal.outcome {
                DecisionOutcome::Committed { .. } => {}
                DecisionOutcome::Refused {
                    code: RefusalCode::ProtectedRefTransitionDenied,
                    ..
                } => {
                    return Err(AccountDeletionRefusal::UnauthorizedDeletionDecision {
                        actor: Some(actor),
                        account: account_number,
                    });
                }
                DecisionOutcome::Refused { code, .. } => {
                    return Err(AccountDeletionRefusal::RetentionDecisionMismatch(format!(
                        "CommitDeletion refused by admission: {code:?}"
                    )));
                }
            }
            (
                Some(*requested_by),
                Some(*requested_at),
                *deletion_date,
                actor,
                options.now_secs,
                root_sha,
                Some(tx_id),
                false,
            )
        }
        AccountLifecycleState::Deleted {
            decided_by,
            decided_at,
            deletion_date,
            retention_root_sha256,
            ..
        } => {
            if !options.resume && !checkpoint_exists {
                return Err(AccountDeletionRefusal::AlreadyDeletedRequiresResume {
                    account: account_number,
                });
            }
            let expected_root = compute_account_deletion_retention_root(
                tenant_id,
                account_number,
                account.principal,
                *deletion_date,
                &repo_ids,
            );
            if expected_root != *retention_root_sha256 {
                return Err(AccountDeletionRefusal::RetentionDecisionMismatch(format!(
                    "canonical Deleted retention root {} disagrees with recomputed root {}",
                    hex_32(retention_root_sha256),
                    hex_32(&expected_root)
                )));
            }
            (
                None,
                None,
                *deletion_date,
                *decided_by,
                *decided_at,
                *retention_root_sha256,
                None,
                true,
            )
        }
        AccountLifecycleState::Active | AccountLifecycleState::ReadOnly { .. } => {
            return Err(AccountDeletionRefusal::AccountNotClosing {
                account: account_number,
                state: account.lifecycle.as_str().to_owned(),
            });
        }
    };

    // Re-authenticate the identity authority head AFTER the deletion decision committed.
    let identity_head = id_node
        .runtime()
        .block_on(id_node.materialize_admission_in(&req))
        .map_err(|err| AccountDeletionRefusal::Io {
            operation: "authenticate_identity_head",
            detail: err.to_string(),
        })?
        .basis()
        .id();

    // Persist durable crash-resumable checkpoint (never treated as authority on resume).
    ensure_private_dir(&checkpoint_dir)?;
    let checkpoint_body = format!(
        concat!(
            "{{\"schema\":\"frankengit-account-deletion-checkpoint-v1\",",
            "\"account_number\":{},\"principal\":{},\"identity_authority_head\":{},",
            "\"deletion_date\":{},\"decided_at\":{},\"retention_root_sha256\":{}}}\n"
        ),
        account_number.get(),
        json_quote(&account.principal.to_string()),
        json_quote(&identity_head.to_string()),
        deletion_date,
        decided_at,
        json_quote(&hex_32(&retention_root_sha256)),
    );
    write_private_derived_file_atomic(&checkpoint_path, checkpoint_body.as_bytes()).map_err(
        |err| AccountDeletionRefusal::Io {
            operation: "write_deletion_checkpoint",
            detail: err.to_string(),
        },
    )?;

    if options.crash_point == Some(AccountDeletionCrashPoint::AfterDecisionCommit) {
        return Err(AccountDeletionRefusal::InjectedCrash(
            AccountDeletionCrashPoint::AfterDecisionCommit,
        ));
    }

    // Revoke any still-active canonical PATs and sponsored agent credentials idempotently.
    let mut tokens_revoked = 0_u64;
    let tokens = id_node
        .runtime()
        .block_on(id_node.list_account_tokens_in(&req, account_number))?;
    for tok in tokens {
        if !tok.is_active() {
            continue;
        }
        let key_str = format!(
            "acct-del-{}-{}-tok-{}",
            account_number.get(),
            hex_32(&retention_root_sha256)[..12].to_owned(),
            tok.number.get()
        );
        let idem = IdempotencyKey::new(key_str.into_bytes()).map_err(|_| {
            AccountDeletionRefusal::RetentionDecisionMismatch("invalid token revoke key".to_owned())
        })?;
        let tok_session = LoopbackReceiveSession::authenticated(actor, idem);
        let (_, outcome) = id_node.runtime().block_on(id_node.revoke_account_token_in(
            &req,
            &tok_session,
            account_number,
            tok.number,
            Some(tok.version),
            "account_deleted".to_owned(),
            AdmissionLimits::default(),
        ))?;
        if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) {
            tokens_revoked = tokens_revoked.saturating_add(1);
        }
    }

    let mut agent_credentials_revoked = 0_u64;
    let creds = id_node
        .runtime()
        .block_on(id_node.list_account_agent_credentials_in(&req, account_number))?;
    for cred in creds {
        if cred.revoked {
            continue;
        }
        let cred_hex = hex_32(cred.id.as_bytes());
        let key_str = format!(
            "acct-del-{}-{}-ag-{}",
            account_number.get(),
            &hex_32(&retention_root_sha256)[..12],
            &cred_hex[..16]
        );
        let idem = IdempotencyKey::new(key_str.into_bytes()).map_err(|_| {
            AccountDeletionRefusal::RetentionDecisionMismatch("invalid agent revoke key".to_owned())
        })?;
        let ag_session = LoopbackReceiveSession::authenticated(actor, idem);
        let (_, outcome) =
            id_node
                .runtime()
                .block_on(id_node.revoke_account_agent_credential_in(
                    &req,
                    &ag_session,
                    account_number,
                    cred.id,
                    AdmissionLimits::default(),
                ))?;
        if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) {
            agent_credentials_revoked = agent_credentials_revoked.saturating_add(1);
        }
    }

    if options.crash_point == Some(AccountDeletionCrashPoint::BeforeRepoGc) {
        return Err(AccountDeletionRefusal::InjectedCrash(
            AccountDeletionCrashPoint::BeforeRepoGc,
        ));
    }

    // Purge every owned repository through the authenticated empty retention root.
    let scan_page_size = options.physical_scan_page_size.max(1);
    let mut repo_receipts = Vec::with_capacity(repo_ids.len());
    let mut total_bytes_reclaimed = 0_u64;
    let id_storage_canon = fs::canonicalize(identity_storage).ok();

    for (repo_idx, &repo_id) in repo_ids.iter().enumerate() {
        let repo_root = options
            .repository_storage_overrides
            .get(&repo_id)
            .cloned()
            .unwrap_or_else(|| default_repo_storage.to_path_buf());
        if !repo_root.exists() {
            return Err(AccountDeletionRefusal::MissingRepositoryStorage {
                repository_id: repo_id,
                path: repo_root,
            });
        }
        // Guard: never purge the separate identity node's own authority DB.
        let same_as_identity = id_storage_canon
            .as_ref()
            .is_some_and(|canon| fs::canonicalize(&repo_root).ok().as_ref() == Some(canon));
        let repo_format = options
            .repository_object_formats
            .get(&repo_id)
            .copied()
            .unwrap_or(GitHashAlgorithm::Sha1);

        let purge = purge_one_deleted_repository(&PurgeRepositoryParams {
            repo_root: &repo_root,
            tenant_id,
            repository_id: repo_id,
            object_format: repo_format,
            account_number,
            decided_at,
            retention_root_sha256,
            scan_page_size,
            same_as_identity,
            crash_before_authority_purge: repo_idx == 0
                && options.crash_point
                    == Some(AccountDeletionCrashPoint::AfterRepoObjectPurgeBeforeAuthorityPurge),
        })?;
        total_bytes_reclaimed = total_bytes_reclaimed.saturating_add(purge.total_bytes_reclaimed);
        repo_receipts.push(purge);
    }

    // Purge any configured external search/source index directories and cache directories.
    let mut external_index_bytes_reclaimed = 0_u64;
    for dir in &options.external_index_dirs {
        let (_, bytes) = purge_directory_tree_contents(dir, None)?;
        external_index_bytes_reclaimed = external_index_bytes_reclaimed.saturating_add(bytes);
    }
    let mut external_cache_bytes_reclaimed = 0_u64;
    for dir in &options.external_cache_dirs {
        let (_, bytes) = purge_directory_tree_contents(dir, None)?;
        external_cache_bytes_reclaimed = external_cache_bytes_reclaimed.saturating_add(bytes);
    }
    total_bytes_reclaimed = total_bytes_reclaimed
        .saturating_add(external_index_bytes_reclaimed)
        .saturating_add(external_cache_bytes_reclaimed);

    if options.crash_point == Some(AccountDeletionCrashPoint::BeforeCredentialRegen) {
        return Err(AccountDeletionRefusal::InjectedCrash(
            AccountDeletionCrashPoint::BeforeCredentialRegen,
        ));
    }

    // Atomically regenerate all configured derived HTTP/SSH credential files so
    // zero hashes, principals, or markers of the deleted account remain.
    let mut regenerated = Vec::new();
    for target in &options.http_credential_targets {
        let rendered = id_node
            .runtime()
            .block_on(id_node.render_http_credentials_v4_in(
                &req,
                target.target_tenant,
                target.target_repository,
                target.target_incarnation,
                options.now_secs,
            ))?;
        write_private_derived_file_atomic(&target.path, rendered.as_bytes()).map_err(|err| {
            AccountDeletionRefusal::Io {
                operation: "regenerate_http_credentials",
                detail: err.to_string(),
            }
        })?;
        regenerated.push(target.path.clone());
    }
    for target in &options.ssh_deploy_key_targets {
        let rendered = id_node
            .runtime()
            .block_on(id_node.render_ssh_deploy_keys_v2_in(&req, target.target_repository))?;
        write_private_derived_file_atomic(&target.path, rendered.as_bytes()).map_err(|err| {
            AccountDeletionRefusal::Io {
                operation: "regenerate_ssh_deploy_keys",
                detail: err.to_string(),
            }
        })?;
        regenerated.push(target.path.clone());
    }

    let edge_note = match &options.edge_log_reference {
        Some(citation) if !citation.trim().is_empty() => format!(
            "{DEFAULT_EDGE_GENERATED_PAGES_NOTE} Edge audit reference: {}",
            citation.trim()
        ),
        _ => DEFAULT_EDGE_GENERATED_PAGES_NOTE.to_owned(),
    };

    let receipt = AccountDeletionReceipt {
        schema: ACCOUNT_DELETION_RECEIPT_SCHEMA.to_owned(),
        account_number: account_number.get(),
        principal: account.principal,
        state_before,
        state_after: "deleted".to_owned(),
        requested_by,
        notice_recorded_at,
        deletion_date,
        decided_by,
        decided_at,
        completed_at: options.now_secs,
        identity_authority_head: identity_head,
        deletion_decision_tx_id,
        retention_root_sha256,
        resumed,
        tokens_revoked,
        agent_credentials_revoked,
        repositories: repo_receipts,
        external_index_bytes_reclaimed,
        external_cache_bytes_reclaimed,
        credential_files_regenerated: regenerated,
        total_bytes_reclaimed,
        edge_generated_pages_note: edge_note,
        backup_retention_statement: options.backup_retention_statement.clone(),
    };

    let mut receipt_json = receipt.to_json();
    receipt_json.push('\n');
    let internal_receipt_path =
        checkpoint_dir.join(format!("acct-{}.receipt.json", account_number.get()));
    write_private_derived_file_atomic(&internal_receipt_path, receipt_json.as_bytes()).map_err(
        |err| AccountDeletionRefusal::Io {
            operation: "write_internal_deletion_receipt",
            detail: err.to_string(),
        },
    )?;
    if let Some(out_path) = &options.receipt_out {
        write_private_derived_file_atomic(out_path, receipt_json.as_bytes()).map_err(|err| {
            AccountDeletionRefusal::Io {
                operation: "write_deletion_receipt",
                detail: err.to_string(),
            }
        })?;
    }
    // Clear the crash checkpoint now that the full deletion has completed.
    match fs::remove_file(&checkpoint_path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(AccountDeletionRefusal::Io {
                operation: "remove_deletion_checkpoint",
                detail: err.to_string(),
            });
        }
    }

    Ok(receipt)
}

struct PurgeRepositoryParams<'a> {
    repo_root: &'a Path,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    object_format: GitHashAlgorithm,
    account_number: AccountNumber,
    decided_at: u64,
    retention_root_sha256: [u8; 32],
    scan_page_size: usize,
    same_as_identity: bool,
    crash_before_authority_purge: bool,
}

fn purge_one_deleted_repository(
    params: &PurgeRepositoryParams<'_>,
) -> Result<RepositoryPurgeReceipt, AccountDeletionRefusal> {
    let PurgeRepositoryParams {
        repo_root,
        tenant_id,
        repository_id,
        object_format,
        account_number,
        decided_at,
        retention_root_sha256,
        scan_page_size,
        same_as_identity,
        crash_before_authority_purge,
    } = *params;
    let mut objects_and_segments_reclaimed = 0_u64;
    let mut object_bytes_reclaimed = 0_u64;
    let mut gc_pages_scanned = 0_usize;

    let authority_db = repo_root.join(crate::AUTHORITY_DATABASE_FILE);
    if authority_db.is_file() {
        let mut repo_node = OneNode::open_existing(
            NodeConfig::new(repo_root.to_path_buf(), tenant_id, repository_id)
                .with_object_format(object_format),
        )
        .map_err(|err| AccountDeletionRefusal::Io {
            operation: "open_deleted_repository_node",
            detail: err.to_string(),
        })?;
        if let Err(err) = repo_node.bring_into_service_at_current_head() {
            let _ = repo_node.shutdown();
            return Err(AccountDeletionRefusal::Io {
                operation: "bring_deleted_repository_into_service",
                detail: err.to_string(),
            });
        }
        let repo_req = repo_node.request_context();
        let repo_head = match repo_node
            .runtime()
            .block_on(repo_node.materialize_admission_in(&repo_req))
        {
            Ok(mat) => mat.basis().id(),
            Err(err) => {
                drop(repo_req);
                let _ = repo_node.shutdown();
                return Err(AccountDeletionRefusal::Io {
                    operation: "authenticate_deleted_repository_head",
                    detail: err.to_string(),
                });
            }
        };
        drop(repo_req);
        let sha256_alg =
            DigestAlgorithmId::try_new(2).expect("SHA-256 digest algorithm code point 2 is valid");
        let retention_digest = Digest::new(
            sha256_alg,
            DigestBytes::try_new(&retention_root_sha256).expect("32-byte sha256 digest"),
        );
        let proposal = RetentionRootProposal::new(repo_head, retention_digest, Vec::new())?;
        let registry = AuthenticatedDeletedRepoRegistry {
            expected_head: repo_head,
            expected_root: retention_digest,
        };
        let purge_res = repo_node.fabric.purge_namespace_for_deleted_repository(
            &registry,
            &proposal,
            scan_page_size,
            &mut || true,
        );
        let _ = repo_node.shutdown();
        let (items, bytes, pages) = purge_res?;
        objects_and_segments_reclaimed = objects_and_segments_reclaimed.saturating_add(items);
        object_bytes_reclaimed = object_bytes_reclaimed.saturating_add(bytes);
        gc_pages_scanned = gc_pages_scanned.saturating_add(pages);
    }

    if crash_before_authority_purge {
        return Err(AccountDeletionRefusal::InjectedCrash(
            AccountDeletionCrashPoint::AfterRepoObjectPurgeBeforeAuthorityPurge,
        ));
    }

    // Sweep any leftover fabric directories (handles mid-purge crash resume after
    // `authority.fsqlite` was already removed, or multiple algorithm/incarnation dirs).
    if !same_as_identity {
        for fabric_subdir in [
            "objects",
            "segments",
            "compacted",
            "manifests",
            "staging",
            "retention_bodies",
            "retention_roots",
        ] {
            let (f, b) = purge_directory_tree_contents(&repo_root.join(fabric_subdir), None)?;
            objects_and_segments_reclaimed = objects_and_segments_reclaimed.saturating_add(f);
            object_bytes_reclaimed = object_bytes_reclaimed.saturating_add(b);
        }
    }

    // Release & attachment custody (and optional LFS/workflow artifact custody).
    let mut custody_files_reclaimed = 0_u64;
    let mut custody_bytes_reclaimed = 0_u64;
    for custody_dir in [
        "releases-custody",
        "attachments-custody",
        "lfs",
        "workflow-artifacts",
    ] {
        let (f, b) = purge_directory_tree_contents(&repo_root.join(custody_dir), None)?;
        custody_files_reclaimed = custody_files_reclaimed.saturating_add(f);
        custody_bytes_reclaimed = custody_bytes_reclaimed.saturating_add(b);
    }

    // Derived lexical/symbol search and source indexes inside the repository root.
    let mut index_files_reclaimed = 0_u64;
    let mut index_bytes_reclaimed = 0_u64;
    for index_dir in [
        "derived-index-store",
        "lexical-index",
        "symbol-index",
        "indexes",
    ] {
        let (f, b) = purge_directory_tree_contents(&repo_root.join(index_dir), None)?;
        index_files_reclaimed = index_files_reclaimed.saturating_add(f);
        index_bytes_reclaimed = index_bytes_reclaimed.saturating_add(b);
    }

    // Maintenance caches, ancestry graphs, pack caches, projection caches, quotas.
    let mut cache_files_reclaimed = 0_u64;
    let mut cache_bytes_reclaimed = 0_u64;
    let cache_dirs: &[&str] = if same_as_identity {
        &[
            "upload-visibility",
            "received-pack-cache",
            "projection-cache",
            "caches",
        ]
    } else {
        &[
            "maintenance",
            "upload-visibility",
            "received-pack-cache",
            "projection-cache",
            "capacity-quota",
            "caches",
        ]
    };
    for cache_dir in cache_dirs {
        let (f, b) = purge_directory_tree_contents(&repo_root.join(cache_dir), None)?;
        cache_files_reclaimed = cache_files_reclaimed.saturating_add(f);
        cache_bytes_reclaimed = cache_bytes_reclaimed.saturating_add(b);
    }

    // Purge repository authority database (contains all canonical forge records,
    // issues, milestones, PRs, comments, discussions, releases, attachments, refs)
    // and any remaining stray files under `repo_root` EXCEPT our marker-free tombstone.
    let mut authority_bytes_reclaimed = 0_u64;
    if !same_as_identity {
        let (_f, b) =
            purge_directory_tree_contents(repo_root, Some(REPOSITORY_DELETION_TOMBSTONE_FILE))?;
        authority_bytes_reclaimed = authority_bytes_reclaimed.saturating_add(b);
    }

    // Write minimal marker-free authenticated deletion tombstone atomically (`0600`).
    let tombstone_path = repo_root.join(REPOSITORY_DELETION_TOMBSTONE_FILE);
    let tombstone_json = format!(
        concat!(
            "{{\"schema\":\"frankengit-repository-retention-tombstone-v1\",",
            "\"tenant_id\":{},\"repository_id\":{},\"account_number\":{},",
            "\"decided_at\":{},\"retention_root_sha256\":{}}}\n"
        ),
        json_quote(&tenant_id.to_string()),
        json_quote(&repository_id.to_string()),
        account_number.get(),
        decided_at,
        json_quote(&hex_32(&retention_root_sha256)),
    );
    write_private_derived_file_atomic(&tombstone_path, tombstone_json.as_bytes()).map_err(
        |err| AccountDeletionRefusal::Io {
            operation: "write_repository_retention_tombstone",
            detail: err.to_string(),
        },
    )?;

    let total_bytes_reclaimed = object_bytes_reclaimed
        .saturating_add(custody_bytes_reclaimed)
        .saturating_add(index_bytes_reclaimed)
        .saturating_add(cache_bytes_reclaimed)
        .saturating_add(authority_bytes_reclaimed);

    Ok(RepositoryPurgeReceipt {
        repository_id,
        storage_root: repo_root.to_path_buf(),
        objects_and_segments_reclaimed,
        object_bytes_reclaimed,
        custody_files_reclaimed,
        custody_bytes_reclaimed,
        index_files_reclaimed,
        index_bytes_reclaimed,
        cache_files_reclaimed,
        cache_bytes_reclaimed,
        authority_bytes_reclaimed,
        total_bytes_reclaimed,
        gc_pages_scanned,
        tombstone_written: true,
    })
}

/// Summary returned by [`scan_paths_for_markers`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MarkerScanReport {
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub marker_hits: u64,
    pub matched_files: Vec<PathBuf>,
}

/// Recursively scan all regular files in `paths` (files or directories) for any
/// byte occurrence of `markers`, using streaming 64 KiB overlapped reads so
/// markers crossing chunk boundaries are never missed.
pub fn scan_paths_for_markers(
    paths: &[&Path],
    markers: &[&[u8]],
) -> Result<MarkerScanReport, AccountDeletionRefusal> {
    let mut report = MarkerScanReport::default();
    let max_marker_len = markers.iter().map(|m| m.len()).max().unwrap_or(0);
    if max_marker_len == 0 {
        return Ok(report);
    }
    let mut seen_files: BTreeSet<PathBuf> = BTreeSet::new();
    for &root in paths {
        scan_path_recursive(
            root,
            0,
            markers,
            max_marker_len,
            &mut seen_files,
            &mut report,
        )?;
    }
    Ok(report)
}

fn scan_path_recursive(
    path: &Path,
    depth: usize,
    markers: &[&[u8]],
    max_marker_len: usize,
    seen_files: &mut BTreeSet<PathBuf>,
    report: &mut MarkerScanReport,
) -> Result<(), AccountDeletionRefusal> {
    if depth > MAX_RECURSIVE_DEPTH {
        return Err(AccountDeletionRefusal::UnsafePath(format!(
            "directory nesting exceeds {MAX_RECURSIVE_DEPTH}: {}",
            path.display()
        )));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(AccountDeletionRefusal::Io {
                operation: "stat_marker_scan_path",
                detail: format!("{}: {err}", path.display()),
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.file_type().is_dir() {
        let entries = fs::read_dir(path).map_err(|err| AccountDeletionRefusal::Io {
            operation: "read_dir_marker_scan",
            detail: format!("{}: {err}", path.display()),
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| AccountDeletionRefusal::Io {
                operation: "read_dir_entry_marker_scan",
                detail: err.to_string(),
            })?;
            scan_path_recursive(
                &entry.path(),
                depth + 1,
                markers,
                max_marker_len,
                seen_files,
                report,
            )?;
        }
        return Ok(());
    }
    if !meta.file_type().is_file() {
        return Ok(());
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !seen_files.insert(canonical) {
        return Ok(());
    }

    let mut file = File::open(path).map_err(|err| AccountDeletionRefusal::Io {
        operation: "open_marker_scan_file",
        detail: format!("{}: {err}", path.display()),
    })?;
    report.files_scanned = report.files_scanned.saturating_add(1);
    let overlap = max_marker_len.saturating_sub(1);
    let mut window = Vec::with_capacity(64 * 1024 + overlap);
    let mut chunk = vec![0_u8; 64 * 1024];
    let mut file_hit = false;
    loop {
        let n = file
            .read(&mut chunk)
            .map_err(|err| AccountDeletionRefusal::Io {
                operation: "read_marker_scan_file",
                detail: format!("{}: {err}", path.display()),
            })?;
        if n == 0 {
            break;
        }
        report.bytes_scanned = report.bytes_scanned.saturating_add(n as u64);
        let prev_len = window.len();
        window.extend_from_slice(&chunk[..n]);
        for &marker in markers {
            if marker.is_empty() || window.len() < marker.len() {
                continue;
            }
            // Start scanning early enough to catch boundary-spanning matches without
            // double-counting matches already fully inside the previous tail.
            let start_at = prev_len.saturating_sub(marker.len().saturating_sub(1));
            let slice = &window[start_at..];
            let mut pos = 0_usize;
            while pos + marker.len() <= slice.len() {
                if &slice[pos..pos + marker.len()] == marker {
                    report.marker_hits = report.marker_hits.saturating_add(1);
                    file_hit = true;
                    pos += marker.len();
                } else {
                    pos += 1;
                }
            }
        }
        if window.len() > overlap {
            let keep_from = window.len() - overlap;
            window.copy_within(keep_from.., 0);
            window.truncate(overlap);
        }
    }
    if file_hit {
        report.matched_files.push(path.to_path_buf());
    }
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), AccountDeletionRefusal> {
    if dir.exists() {
        let meta = fs::symlink_metadata(dir).map_err(|err| AccountDeletionRefusal::Io {
            operation: "stat_private_dir",
            detail: err.to_string(),
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(AccountDeletionRefusal::UnsafePath(format!(
                "path is not a real directory: {}",
                dir.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|err| AccountDeletionRefusal::Io {
        operation: "create_private_dir",
        detail: err.to_string(),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            AccountDeletionRefusal::Io {
                operation: "chmod_private_dir",
                detail: err.to_string(),
            }
        })?;
    }
    Ok(())
}

fn purge_directory_tree_contents(
    dir: &Path,
    preserve_top_file: Option<&str>,
) -> Result<(u64, u64), AccountDeletionRefusal> {
    purge_directory_tree_depth(dir, 0, preserve_top_file)
}

fn purge_directory_tree_depth(
    dir: &Path,
    depth: usize,
    preserve_top_file: Option<&str>,
) -> Result<(u64, u64), AccountDeletionRefusal> {
    if depth > MAX_RECURSIVE_DEPTH {
        return Err(AccountDeletionRefusal::UnsafePath(format!(
            "directory nesting exceeds {MAX_RECURSIVE_DEPTH}: {}",
            dir.display()
        )));
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => {
            return Err(AccountDeletionRefusal::Io {
                operation: "stat_purge_dir",
                detail: format!("{}: {err}", dir.display()),
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(AccountDeletionRefusal::UnsafePath(format!(
            "refusing to traverse symlink during account purge: {}",
            dir.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Ok((0, 0));
    }
    let entries = fs::read_dir(dir).map_err(|err| AccountDeletionRefusal::Io {
        operation: "read_purge_dir",
        detail: format!("{}: {err}", dir.display()),
    })?;
    let mut files_removed = 0_u64;
    let mut bytes_reclaimed = 0_u64;
    for entry in entries {
        let entry = entry.map_err(|err| AccountDeletionRefusal::Io {
            operation: "read_purge_entry",
            detail: err.to_string(),
        })?;
        let name = entry.file_name();
        if depth == 0 && preserve_top_file.is_some_and(|keep| name.to_str() == Some(keep)) {
            continue;
        }
        let path = entry.path();
        let child_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(AccountDeletionRefusal::Io {
                    operation: "stat_purge_child",
                    detail: format!("{}: {err}", path.display()),
                });
            }
        };
        if child_meta.file_type().is_symlink() {
            return Err(AccountDeletionRefusal::UnsafePath(format!(
                "refusing to unlink symlink during account purge: {}",
                path.display()
            )));
        }
        if child_meta.file_type().is_dir() {
            let (f, b) = purge_directory_tree_depth(&path, depth + 1, None)?;
            files_removed = files_removed.saturating_add(f);
            bytes_reclaimed = bytes_reclaimed.saturating_add(b);
            match fs::remove_dir(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(AccountDeletionRefusal::Io {
                        operation: "remove_empty_dir",
                        detail: format!("{}: {err}", path.display()),
                    });
                }
            }
        } else if child_meta.file_type().is_file() {
            let len = child_meta.len();
            match fs::remove_file(&path) {
                Ok(()) => {
                    files_removed = files_removed.saturating_add(1);
                    bytes_reclaimed = bytes_reclaimed.saturating_add(len);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(AccountDeletionRefusal::Io {
                        operation: "remove_purged_file",
                        detail: format!("{}: {err}", path.display()),
                    });
                }
            }
        }
    }
    crate::durable_fs::sync_dir_strict(dir, "purge_account_dir", "account_deletion_purge")
        .map_err(|err| AccountDeletionRefusal::Io {
            operation: "sync_purged_dir",
            detail: format!("{}: {err}", dir.display()),
        })?;
    Ok((files_removed, bytes_reclaimed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_root_is_order_independent_and_domain_separated() {
        let tenant = TenantId::from_bytes([0x11; 16]);
        let principal = PrincipalId::from_bytes([0x22; 16]);
        let r1 = RepositoryId::from_bytes([0xaa; 16]);
        let r2 = RepositoryId::from_bytes([0xbb; 16]);
        let acct = AccountNumber::FIRST;

        let d1 =
            compute_account_deletion_retention_root(tenant, acct, principal, 1_900_000, &[r1, r2]);
        let d2 = compute_account_deletion_retention_root(
            tenant,
            acct,
            principal,
            1_900_000,
            &[r2, r1, r2],
        );
        let d3 =
            compute_account_deletion_retention_root(tenant, acct, principal, 1_900_001, &[r1, r2]);
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert_ne!(d1, [0; 32]);
    }

    #[test]
    fn marker_scanner_detects_chunk_boundary_spanning_marker_and_cleans_to_zero() {
        let dir = std::env::temp_dir().join(format!(
            "fgit-zy8q40-scan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("boundary.bin");
        let marker = b"FGIT-BOUNDARY-MARKER-ZY8Q40";
        // Place the marker straddling the 64 KiB read boundary!
        let mut payload = vec![b'x'; 64 * 1024 - 10];
        payload.extend_from_slice(marker);
        payload.extend_from_slice(&vec![b'y'; 1024]);
        fs::write(&file_path, &payload).unwrap();

        let hit = scan_paths_for_markers(&[dir.as_path()], &[marker.as_slice()]).unwrap();
        assert_eq!(hit.marker_hits, 1);
        assert_eq!(hit.files_scanned, 1);

        let (removed, reclaimed) = purge_directory_tree_contents(&dir, None).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(reclaimed, payload.len() as u64);

        let after = scan_paths_for_markers(&[dir.as_path()], &[marker.as_slice()]).unwrap();
        assert_eq!(after.marker_hits, 0);
        assert_eq!(after.files_scanned, 0);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn purge_directory_refuses_dir_sync_failure_and_succeeds_on_retry() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fg-acct-close-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("secret.dat"), b"gone").unwrap();

        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err = purge_directory_tree_contents(&dir, None)
                .expect_err("injected folder sync failure must refuse account purge");
            assert!(matches!(err, AccountDeletionRefusal::Io { .. }));
        }
        purge_directory_tree_contents(&dir, None).expect("permitted twin must succeed");
        assert_eq!(
            fs::read_dir(&dir).unwrap().filter_map(Result::ok).count(),
            0
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
