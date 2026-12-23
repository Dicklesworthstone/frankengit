//! Canonical external-subject link table and single-operation principal
//! deprovisioning fan-out + membership-only reactivation (`frankengit-epic-zy8q.69`).
//!
//! Provides:
//! 1. Canonical 1:1 external-subject linking (`link_external_subject_in`,
//!    `unlink_external_subject_in`, `resolve_external_subject_in`,
//!    `read_all_external_subject_links_in`) stored in `RepositoryAuthorityHead`
//!    under `AggregateId::ExternalSubjectLink(PrincipalId)`.
//! 2. Durable, idempotent single-operation principal deprovisioning
//!    (`deprovision_principal_in`) that fans out across:
//!    - canonical Account sessions (`EndAllSessions`)
//!    - canonical Account SSH keys (`RemoveSshKey`)
//!    - canonical Personal Access Tokens (`PrincipalTokenAction::Revoke`, including standalone/orphan PATs)
//!    - canonical SSH Deploy Keys (`DeployKeyAction::Revoke`, including standalone/orphan deploy keys)
//!    - canonical Sponsored Agent Credentials (`AgentCredentialAction::revocation`, both sponsor & agent, across primary & target repositories)
//!    - canonical Repository Collaborator grants (`RepositoryAccessAction::RevokeCollaborator`)
//!    - canonical Team and Organisation memberships (`RemoveMember`, recording removed memberships for membership-only reactivation)
//!    - per-route derived HTTP credentials files (`frankengit-http-credentials-v1..v4`) and SSH deploy-keys files (`frankengit-ssh-deploy-keys-v1..v2`), catching and atomically stripping any planted orphan file-only entries for the target principal.
//! 3. Honest post-fan-out live verification: if any credential or membership
//!    remains live (e.g., sole org owner, unwritable credential file, or
//!    permission refusal), the receipt is still durably committed for audit
//!    and idempotency and the call fails closed with
//!    `PrincipalDeprovisionRefusal::ContainmentFailure(receipt)` naming every
//!    still-live item.
//! 4. Membership-only reactivation (`reactivate_principal_in`), which restores
//!    recorded organisation and team memberships ONLY and never restores any
//!    revoked credential.

use std::collections::BTreeSet;
use std::fmt::{self, Display, Formatter, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fgit_admission::merge::native::{
    accounts, agent_credentials, deploy_keys, external_subject_link, organisations,
    principal_lifecycle, principal_tokens, protection, repository_access, teams,
};
use fgit_admission::{AdmissionContext, AdmissionError, AdmissionLimits};
use fgit_authority::{IdempotencyKey, OutcomeLookup, TerminalOutcome};
use fgit_crypto::sha256_digest;
use fgit_forge::aggregate::ExpectedVersion;
use fgit_forge::event::account::{AccountAction, AccountCommand};
use fgit_forge::event::agent_credential::{AgentCredentialAction, AgentCredentialCommand};
use fgit_forge::event::deploy_key::{DeployKeyAction, DeployKeyCommand};
use fgit_forge::event::external_subject_link::{
    ExternalSubjectLinkAction, ExternalSubjectLinkCommand, ExternalSubjectLinkSnapshot,
};
use fgit_forge::event::organisation::{OrganisationAction, OrganisationCommand};
use fgit_forge::event::principal_lifecycle::{
    CanonicalDeprovisionReceipt, CanonicalReactivationRecord, ContainmentFailureEntry,
    DeprovisionedCredentialKind, PrincipalLifecycleAction, PrincipalLifecycleCommand,
    PrincipalLifecycleSnapshot, PrincipalLifecycleStatus, RemovedOrganisationMembership,
    RevokedCredentialEntry,
};
use fgit_forge::event::principal_token::{PrincipalTokenAction, PrincipalTokenCommand};
use fgit_forge::event::repository_access::{RepositoryAccessAction, RepositoryAccessCommand};
use fgit_forge::event::team::{TeamAction, TeamCommand};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RefusalCode, RepositoryId, TenantId, TxId,
};

use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use crate::{
    AuthenticatedReceiveSession, LoopbackReceiveSession, NodeConfig, NodeReceiveTransportRefusal,
    NodeRequestContext, OneNode,
};

const MAX_CREDENTIAL_FILE_BYTES: u64 = 16 * 1024 * 1024;
static FILE_REWRITE_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
mod tests;

/// Typed refusals for canonical external-subject link operations.
#[derive(Debug)]
pub enum ExternalSubjectLinkRefusal {
    PrincipalAlreadyLinked {
        principal: PrincipalId,
    },
    SubjectAlreadyLinked {
        issuer: String,
        subject: String,
        existing_principal: PrincipalId,
    },
    LinkNotActive {
        principal: PrincipalId,
    },
    InvalidInput(String),
    Transport(Box<NodeReceiveTransportRefusal>),
}

impl ExternalSubjectLinkRefusal {
    #[must_use]
    pub const fn refusal_cause(&self) -> &'static str {
        match self {
            Self::PrincipalAlreadyLinked { .. } => "principal_already_linked",
            Self::SubjectAlreadyLinked { .. } => "subject_already_linked",
            Self::LinkNotActive { .. } => "link_not_active",
            Self::InvalidInput(_) => "invalid_input",
            Self::Transport(_) => "admission_unavailable",
        }
    }
}

impl Display for ExternalSubjectLinkRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrincipalAlreadyLinked { principal } => {
                write!(
                    f,
                    "principal {principal} already has an active external-subject link"
                )
            }
            Self::SubjectAlreadyLinked {
                issuer,
                subject,
                existing_principal,
            } => write!(
                f,
                "external subject ({issuer}, {subject}) is already linked to principal {existing_principal}"
            ),
            Self::LinkNotActive { principal } => {
                write!(
                    f,
                    "principal {principal} has no active external-subject link to unlink"
                )
            }
            Self::InvalidInput(msg) => write!(f, "invalid external-subject link input: {msg}"),
            Self::Transport(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ExternalSubjectLinkRefusal {}

impl From<NodeReceiveTransportRefusal> for ExternalSubjectLinkRefusal {
    fn from(value: NodeReceiveTransportRefusal) -> Self {
        Self::Transport(Box::new(value))
    }
}

/// Optional additional repository root to include in a principal deprovisioning
/// fan-out. Each selected authority retains its own complete canonical receipt,
/// lifecycle state and membership restoration inventory. Reactivation remains
/// an explicit operation on each repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeprovisionTargetRepository {
    pub storage_root: PathBuf,
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
}

/// Input parameters for [`OneNode::deprovision_principal_in`].
#[derive(Clone, Debug)]
pub struct DeprovisionPrincipalRequest {
    pub target_principal: PrincipalId,
    pub reason: String,
    pub http_credentials_files: Vec<PathBuf>,
    pub ssh_deploy_keys_files: Vec<PathBuf>,
    pub target_repositories: Vec<DeprovisionTargetRepository>,
}

/// Durable receipt returned by [`OneNode::deprovision_principal_in`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalDeprovisionReceipt {
    pub principal: PrincipalId,
    pub tx_id: Option<TxId>,
    pub idempotent_replay: bool,
    pub receipt: CanonicalDeprovisionReceipt,
}

/// Durable receipt returned by [`OneNode::reactivate_principal_in`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalReactivationReceipt {
    pub principal: PrincipalId,
    pub tx_id: Option<TxId>,
    pub idempotent_replay: bool,
    pub record: CanonicalReactivationRecord,
}

/// Typed refusals for principal deprovisioning and reactivation.
#[derive(Debug)]
pub enum PrincipalDeprovisionRefusal {
    /// One or more credentials or memberships could not be revoked and remain
    /// live. The enclosed receipt names every revoked item AND every still-live
    /// containment failure.
    ContainmentFailure(Box<PrincipalDeprovisionReceipt>),
    /// Principal is not currently deprovisioned (for reactivation).
    NotDeprovisioned { principal: PrincipalId },
    /// Invalid operator input (e.g., zero principal or bad idempotency key).
    InvalidInput(String),
    /// Canonical admission refused the lifecycle transition.
    AdmissionRefused(RefusalCode),
    /// Underlying node/authority transport failure.
    Transport(Box<NodeReceiveTransportRefusal>),
}

impl PrincipalDeprovisionRefusal {
    #[must_use]
    pub const fn refusal_cause(&self) -> &'static str {
        match self {
            Self::ContainmentFailure(_) => "containment_failure",
            Self::NotDeprovisioned { .. } => "not_deprovisioned",
            Self::InvalidInput(_) => "invalid_input",
            Self::AdmissionRefused(_) => "admission_refused",
            Self::Transport(_) => "admission_unavailable",
        }
    }
}

impl Display for PrincipalDeprovisionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContainmentFailure(receipt) => write!(
                f,
                "principal {} deprovisioning containment failure (receipt {}): {} item(s) still live",
                receipt.principal,
                receipt.receipt.receipt_id,
                receipt.receipt.containment_failures.len()
            ),
            Self::NotDeprovisioned { principal } => {
                write!(f, "principal {principal} is not currently deprovisioned")
            }
            Self::InvalidInput(msg) => write!(f, "invalid principal deprovision input: {msg}"),
            Self::AdmissionRefused(code) => {
                write!(f, "principal lifecycle admission refused: {code:?}")
            }
            Self::Transport(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PrincipalDeprovisionRefusal {}

impl From<NodeReceiveTransportRefusal> for PrincipalDeprovisionRefusal {
    fn from(value: NodeReceiveTransportRefusal) -> Self {
        Self::Transport(Box::new(value))
    }
}

fn refused(code: RefusalCode) -> NodeReceiveTransportRefusal {
    NodeReceiveTransportRefusal::Admission(Box::new(AdmissionError::AsyncProjectionUnavailable(
        code,
    )))
}

fn checkpoint(request: &NodeRequestContext) -> Result<(), NodeReceiveTransportRefusal> {
    match crate::checkpoint_pack_context(request.authority()) {
        crate::PackContextCheckpoint::Live => Ok(()),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: Some(_),
        } => Err(refused(RefusalCode::ResourceBudgetExceeded)),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: None,
        } => Err(refused(RefusalCode::CancellationInProgress)),
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn sanitize_bounded_text(raw: &str, max_bytes: usize, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        let next_len = out.len() + mapped.len_utf8();
        if next_len > max_bytes {
            break;
        }
        out.push(mapped);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.chars().take(max_bytes).collect()
    } else if trimmed.len() == out.len() {
        out
    } else {
        trimmed.to_owned()
    }
}

fn format_refused_outcome(outcome: &DecisionOutcome) -> String {
    match outcome {
        DecisionOutcome::Refused { code, .. } => format!("admission refused: {code:?}"),
        DecisionOutcome::Committed { .. } => "unexpected committed outcome".to_owned(),
    }
}

fn normalize_receipt_entries(
    revoked: &mut [RevokedCredentialEntry],
    failures: &mut [ContainmentFailureEntry],
) {
    use fgit_forge::event::principal_lifecycle::{
        MAX_ID_DIGEST_BYTES, MAX_LABEL_BYTES, MAX_LOCATION_BYTES, MAX_REASON_BYTES,
    };
    for entry in revoked {
        entry.id_digest = sanitize_bounded_text(&entry.id_digest, MAX_ID_DIGEST_BYTES, "unknown");
        entry.label = sanitize_bounded_text(&entry.label, MAX_LABEL_BYTES, "");
        entry.location = sanitize_bounded_text(&entry.location, MAX_LOCATION_BYTES, "unknown");
    }
    for entry in failures {
        entry.id_digest = sanitize_bounded_text(&entry.id_digest, MAX_ID_DIGEST_BYTES, "unknown");
        entry.location = sanitize_bounded_text(&entry.location, MAX_LOCATION_BYTES, "unknown");
        entry.reason = sanitize_bounded_text(&entry.reason, MAX_REASON_BYTES, "revocation failed");
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn derive_sub_session(
    authenticated: &AuthenticatedReceiveSession,
    step_label: &str,
) -> LoopbackReceiveSession {
    let base = authenticated.client_idempotency_key().as_bytes();
    let mut preimage = Vec::with_capacity(24 + base.len() + 1 + step_label.len());
    preimage.extend_from_slice(b"fgit-deprov-subkey-v1:");
    preimage.extend_from_slice(base);
    preimage.push(b':');
    preimage.extend_from_slice(step_label.as_bytes());
    let digest = sha256_digest(&preimage);
    let key_hex = encode_hex(&digest);
    let key = IdempotencyKey::new(key_hex.into_bytes())
        .expect("64-byte lowercase hex digest is always a valid IdempotencyKey");
    LoopbackReceiveSession::Authenticated(
        AuthenticatedReceiveSession::new(authenticated.principal_id(), key)
            .with_authentication(authenticated.authentication()),
    )
}

fn derive_receipt_id(
    tenant: TenantId,
    repository: RepositoryId,
    principal: PrincipalId,
    idempotency_key: &str,
) -> String {
    let mut preimage = Vec::with_capacity(64 + idempotency_key.len());
    preimage.extend_from_slice(b"fgit-deprov-receipt-v1:");
    preimage.extend_from_slice(tenant.as_bytes());
    preimage.extend_from_slice(repository.as_bytes());
    preimage.extend_from_slice(principal.as_bytes());
    preimage.extend_from_slice(idempotency_key.as_bytes());
    let digest = sha256_digest(&preimage);
    format!("rcpt-{}", encode_hex(&digest[..16]))
}

#[cfg(unix)]
fn create_private_temp(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_temp(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn ensure_not_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "credential file path must not be a symlink",
        )),
        Ok(_) => Ok(()),
        Err(err) => Err(err),
    }
}

fn read_bounded_regular_file(path: &Path) -> io::Result<String> {
    ensure_not_symlink(path)?;
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_CREDENTIAL_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "credential file is not a bounded regular file",
        ));
    }
    let mut text = String::new();
    file.take(MAX_CREDENTIAL_FILE_BYTES + 1)
        .read_to_string(&mut text)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CREDENTIAL_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "credential file exceeded read ceiling",
        ));
    }
    Ok(text)
}

fn rewrite_private_file_atomic(path: &Path, content: &str) -> io::Result<()> {
    ensure_not_symlink(path)?;
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "credential file has no parent")
    })?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;
    let seq = FILE_REWRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.deprov.{}.{seq}.tmp",
        std::process::id()
    ));
    let mut tmp = create_private_temp(&tmp_path)?;
    if let Err(err) = tmp
        .write_all(content.as_bytes())
        .and_then(|()| tmp.sync_all())
    {
        drop(tmp);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(tmp);
    crate::durable_fs::rename_and_sync_dir(
        &tmp_path,
        path,
        "rewrite_deprovision_file",
        "account_principal_deprovision",
    )?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DerivedFileKind {
    HttpCredentials,
    SshDeployKeys,
}

impl DerivedFileKind {
    const fn credential_kind(self) -> DeprovisionedCredentialKind {
        match self {
            Self::HttpCredentials => DeprovisionedCredentialKind::HttpFileToken,
            Self::SshDeployKeys => DeprovisionedCredentialKind::SshFileDeployKey,
        }
    }

    const fn header_prefix(self) -> &'static str {
        match self {
            Self::HttpCredentials => "frankengit-http-credentials-v",
            Self::SshDeployKeys => "frankengit-ssh-deploy-keys-v",
        }
    }
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[idx * 2] as char).to_digit(16)?;
        let lo = (bytes[idx * 2 + 1] as char).to_digit(16)?;
        *slot = u8::try_from((hi << 4) | lo).ok()?;
    }
    Some(out)
}

/// Scans a per-route HTTP credentials file or SSH deploy-keys file for entries
/// belonging to `target_principal`, returning `(matching_digests, remaining_content)`.
fn filter_derived_file_entries(
    kind: DerivedFileKind,
    text: &str,
    target_principal: PrincipalId,
) -> Result<(Vec<String>, String), String> {
    let target_hex = target_principal.to_string();
    let mut out = String::with_capacity(text.len());
    let mut header_seen = false;
    let mut matched_digests = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if !header_seen {
            if !trimmed.starts_with(kind.header_prefix()) {
                return Err(format!(
                    "unrecognized credential file header (expected {}*)",
                    kind.header_prefix()
                ));
            }
            header_seen = true;
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 2 && cols[1].eq_ignore_ascii_case(&target_hex) {
            let digest = match kind {
                DerivedFileKind::HttpCredentials => cols[0].to_ascii_lowercase(),
                DerivedFileKind::SshDeployKeys => {
                    if let Some(raw_pk) = decode_hex_32(cols[0]) {
                        encode_hex(&sha256_digest(&raw_pk))
                    } else {
                        encode_hex(&sha256_digest(cols[0].to_ascii_lowercase().as_bytes()))
                    }
                }
            };
            matched_digests.push(digest);
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !header_seen {
        return Err("empty credential file".to_owned());
    }
    Ok((matched_digests, out))
}

fn prune_derived_file(
    kind: DerivedFileKind,
    path: &Path,
    target_principal: PrincipalId,
    now: u64,
    revoked: &mut Vec<RevokedCredentialEntry>,
    failures: &mut Vec<ContainmentFailureEntry>,
) {
    let location = format!("file:{}", path.display());
    let text = match read_bounded_regular_file(path) {
        Ok(text) => text,
        Err(err) => {
            failures.push(ContainmentFailureEntry {
                kind: kind.credential_kind(),
                id_digest: encode_hex(&sha256_digest(location.as_bytes())),
                location,
                reason: format!("unable to read credential file: {err}"),
            });
            return;
        }
    };
    let (matched_digests, rewritten) =
        match filter_derived_file_entries(kind, &text, target_principal) {
            Ok(res) => res,
            Err(err) => {
                failures.push(ContainmentFailureEntry {
                    kind: kind.credential_kind(),
                    id_digest: encode_hex(&sha256_digest(location.as_bytes())),
                    location,
                    reason: format!("unable to parse credential file: {err}"),
                });
                return;
            }
        };
    if matched_digests.is_empty() {
        return;
    }
    if let Err(err) = rewrite_private_file_atomic(path, &rewritten) {
        for digest in matched_digests {
            failures.push(ContainmentFailureEntry {
                kind: kind.credential_kind(),
                id_digest: digest,
                location: location.clone(),
                reason: format!("failed to atomically remove live file credential: {err}"),
            });
        }
        return;
    }
    for digest in matched_digests {
        revoked.push(RevokedCredentialEntry {
            kind: kind.credential_kind(),
            id_digest: digest,
            label: "derived-file-entry".to_owned(),
            location: location.clone(),
            revoked_at: now,
        });
    }
}

fn verify_derived_file_clean(
    kind: DerivedFileKind,
    path: &Path,
    target_principal: PrincipalId,
    failures: &mut Vec<ContainmentFailureEntry>,
) {
    let location = format!("file:{}", path.display());
    let text = match read_bounded_regular_file(path) {
        Ok(text) => text,
        Err(err) => {
            if !failures
                .iter()
                .any(|f| f.kind == kind.credential_kind() && f.location == location)
            {
                failures.push(ContainmentFailureEntry {
                    kind: kind.credential_kind(),
                    id_digest: encode_hex(&sha256_digest(location.as_bytes())),
                    location,
                    reason: format!("unable to verify derived credential file: {err}"),
                });
            }
            return;
        }
    };
    let (remaining, _) = match filter_derived_file_entries(kind, &text, target_principal) {
        Ok(res) => res,
        Err(err) => {
            if !failures
                .iter()
                .any(|f| f.kind == kind.credential_kind() && f.location == location)
            {
                failures.push(ContainmentFailureEntry {
                    kind: kind.credential_kind(),
                    id_digest: encode_hex(&sha256_digest(location.as_bytes())),
                    location,
                    reason: format!("unable to parse derived credential file during verify: {err}"),
                });
            }
            return;
        }
    };
    for digest in remaining {
        if !failures
            .iter()
            .any(|f| f.kind == kind.credential_kind() && f.id_digest == digest)
        {
            failures.push(ContainmentFailureEntry {
                kind: kind.credential_kind(),
                id_digest: digest,
                location: location.clone(),
                reason: "credential still present in derived file after fan-out".to_owned(),
            });
        }
    }
}

struct FanoutRevokeContext<'a> {
    authenticated: &'a AuthenticatedReceiveSession,
    target: PrincipalId,
    reason: &'a str,
    now: u64,
    limits: AdmissionLimits,
    repo_tag: &'a str,
}

impl OneNode {
    /// Admit one canonical external-subject link/unlink command through
    /// conditional replacement of `RepositoryAuthorityHead`.
    pub async fn admit_external_subject_link_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &ExternalSubjectLinkCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let (_, attempt) = external_subject_link::proposal(&context, command)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;
        if let OutcomeLookup::Decided(outcome) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            return Ok((tx, outcome));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&context.principal_id)?;
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let terminal = Box::pin(external_subject_link::admit_external_subject_link_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((tx, terminal))
    }

    /// Link exact `(issuer, subject)` 1:1 to `target_principal`.
    /// Refuses if `target_principal` already has an active link OR if
    /// `(issuer, subject)` is already actively linked to another principal.
    pub async fn link_external_subject_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        target_principal: PrincipalId,
        issuer: String,
        subject: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), ExternalSubjectLinkRefusal> {
        if target_principal.as_bytes() == &[0; 16] {
            return Err(ExternalSubjectLinkRefusal::InvalidInput(
                "target principal cannot be zero".to_owned(),
            ));
        }
        let action = ExternalSubjectLinkAction::Link {
            issuer: issuer.clone(),
            subject: subject.clone(),
        };
        action
            .validate()
            .map_err(|err| ExternalSubjectLinkRefusal::InvalidInput(err.to_string()))?;

        let all = self.read_all_external_subject_links_in(request).await?;
        let current = all.iter().find(|snap| snap.principal == target_principal);
        if current.is_some_and(ExternalSubjectLinkSnapshot::is_active) {
            return Err(ExternalSubjectLinkRefusal::PrincipalAlreadyLinked {
                principal: target_principal,
            });
        }
        if let Some(other) = all.iter().find(|snap| {
            snap.active
                .as_ref()
                .is_some_and(|b| b.issuer == issuer && b.subject == subject)
        }) {
            return Err(ExternalSubjectLinkRefusal::SubjectAlreadyLinked {
                issuer,
                subject,
                existing_principal: other.principal,
            });
        }
        let expected_version = match current {
            None => ExpectedVersion::NewStream,
            Some(snap) => ExpectedVersion::Exactly(snap.version),
        };
        let command = ExternalSubjectLinkCommand {
            principal: target_principal,
            expected_version,
            action,
        };
        Ok(self
            .admit_external_subject_link_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Explicitly unlink an active external `(issuer, subject)` binding from
    /// `target_principal`.
    pub async fn unlink_external_subject_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        target_principal: PrincipalId,
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), ExternalSubjectLinkRefusal> {
        let action = ExternalSubjectLinkAction::Unlink { reason };
        action
            .validate()
            .map_err(|err| ExternalSubjectLinkRefusal::InvalidInput(err.to_string()))?;
        let Some(current) = self
            .read_external_subject_link_in(request, target_principal)
            .await?
        else {
            return Err(ExternalSubjectLinkRefusal::LinkNotActive {
                principal: target_principal,
            });
        };
        if !current.is_active() {
            return Err(ExternalSubjectLinkRefusal::LinkNotActive {
                principal: target_principal,
            });
        }
        let command = ExternalSubjectLinkCommand {
            principal: target_principal,
            expected_version: ExpectedVersion::Exactly(current.version),
            action,
        };
        Ok(self
            .admit_external_subject_link_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Read one principal's canonical external-subject link state at current head.
    pub async fn read_external_subject_link_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
    ) -> Result<Option<ExternalSubjectLinkSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        external_subject_link::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            principal,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Read all canonical external-subject links ordered by `PrincipalId`.
    pub async fn read_all_external_subject_links_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<ExternalSubjectLinkSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        external_subject_link::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Resolve an active `(issuer, subject)` pair to its canonical principal link.
    pub async fn resolve_external_subject_in(
        &self,
        request: &NodeRequestContext,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<ExternalSubjectLinkSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        external_subject_link::lookup_by_issuer_subject_at(
            &self.authority,
            request.authority(),
            &basis,
            issuer,
            subject,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Read one principal's canonical lifecycle (deprovision/reactivation) snapshot.
    pub async fn read_principal_lifecycle_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
    ) -> Result<Option<PrincipalLifecycleSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        principal_lifecycle::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            principal,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    async fn admit_principal_lifecycle_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &PrincipalLifecycleCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let (_, attempt) = principal_lifecycle::proposal(&context, command)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;
        if let OutcomeLookup::Decided(outcome) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            return Ok((tx, outcome));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&context.principal_id)?;
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let terminal = Box::pin(principal_lifecycle::admit_principal_lifecycle_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((tx, terminal))
    }

    /// Execute the single-operation principal deprovisioning fan-out for
    /// `params.target_principal`, revoking every active session, personal
    /// access token, account SSH key, canonical deploy key, sponsored/owned
    /// agent credential, repository collaborator grant, team/organisation
    /// membership, and per-route HTTP/SSH derived file entry (including
    /// planted orphan credentials), then committing a durable idempotent
    /// canonical receipt.
    ///
    /// - A rerun with the same `session` idempotency key returns the exact
    ///   original receipt verbatim and revokes nothing new.
    /// - If any credential or membership cannot be revoked and remains live,
    ///   returns `Err(PrincipalDeprovisionRefusal::ContainmentFailure(receipt))`
    ///   naming every still-live item.
    pub async fn deprovision_principal_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        params: &DeprovisionPrincipalRequest,
        limits: AdmissionLimits,
    ) -> Result<PrincipalDeprovisionReceipt, PrincipalDeprovisionRefusal> {
        Box::pin(self.deprovision_principal_inner_in(request, session, params, limits)).await
    }

    async fn deprovision_principal_inner_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        params: &DeprovisionPrincipalRequest,
        limits: AdmissionLimits,
    ) -> Result<PrincipalDeprovisionReceipt, PrincipalDeprovisionRefusal> {
        let authenticated =
            session
                .authenticated_session()
                .ok_or(PrincipalDeprovisionRefusal::Transport(Box::new(
                    NodeReceiveTransportRefusal::Unauthenticated,
                )))?;
        let target = params.target_principal;
        if target.as_bytes() == &[0; 16] {
            return Err(PrincipalDeprovisionRefusal::InvalidInput(
                "target principal cannot be zero".to_owned(),
            ));
        }
        let key_str = std::str::from_utf8(authenticated.client_idempotency_key().as_bytes())
            .map_err(|_| {
                PrincipalDeprovisionRefusal::InvalidInput(
                    "idempotency key must be valid UTF-8".to_owned(),
                )
            })?
            .to_owned();
        if key_str.is_empty()
            || key_str.len() > fgit_forge::event::principal_lifecycle::MAX_DEPROVISION_KEY_BYTES
            || key_str.chars().any(char::is_control)
        {
            return Err(PrincipalDeprovisionRefusal::InvalidInput(
                "idempotency key is empty, too long, or contains control characters".to_owned(),
            ));
        }
        let reason = if params.reason.trim().is_empty() {
            "principal deprovisioned".to_owned()
        } else {
            params.reason.clone()
        };

        // 0. Fail-closed authorization check BEFORE touching any canonical
        //    aggregate or derived file.
        self.ensure_lifecycle_operator_authorized(request, authenticated.principal_id())
            .await?;

        // 1. Idempotent replay check FIRST: return original receipt verbatim
        //    without revoking anything new!
        let existing_lifecycle = self.read_principal_lifecycle_in(request, target).await?;
        if let Some(prev) = existing_lifecycle.as_ref()
            && let Some(original) = prev.receipt_for_key(&key_str)
        {
            let replay = PrincipalDeprovisionReceipt {
                principal: target,
                tx_id: None,
                idempotent_replay: true,
                receipt: original.clone(),
            };
            return if original.is_complete() {
                Ok(replay)
            } else {
                Err(PrincipalDeprovisionRefusal::ContainmentFailure(Box::new(
                    replay,
                )))
            };
        }

        let now = now_unix_secs();
        let receipt_id = derive_receipt_id(self.tenant_id, self.repository_id, target, &key_str);
        let mut revoked: Vec<RevokedCredentialEntry> = Vec::new();
        let mut removed_organisations: Vec<RemovedOrganisationMembership> = Vec::new();
        let mut removed_teams: Vec<fgit_forge::aggregate::TeamNumber> = Vec::new();
        let mut failures: Vec<ContainmentFailureEntry> = Vec::new();

        // 2A. Account sessions + Account SSH keys.
        let all_accounts = self.read_accounts_in(request).await?;
        for acct in all_accounts.into_iter().filter(|a| a.principal == target) {
            let mut version = acct.version;
            let active_sessions: Vec<_> = acct
                .sessions
                .values()
                .filter(|s| !s.revoked)
                .cloned()
                .collect();
            if !active_sessions.is_empty() {
                let sub =
                    derive_sub_session(authenticated, &format!("acct:{}:end-all", acct.number));
                let cmd = AccountCommand {
                    number: acct.number,
                    expected_version: ExpectedVersion::Exactly(version),
                    action: AccountAction::EndAllSessions {
                        reason: reason.clone(),
                    },
                };
                match self
                    .admit_account_durable_in(request, &sub, &cmd, limits)
                    .await
                {
                    Ok((_, outcome))
                        if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) =>
                    {
                        if let Some(next_v) =
                            fgit_forge::aggregate::AggregateVersion::try_new(version.get() + 1)
                        {
                            version = next_v;
                        }
                        for sess in active_sessions {
                            revoked.push(RevokedCredentialEntry {
                                kind: DeprovisionedCredentialKind::AccountSession,
                                id_digest: encode_hex(&sess.token_sha256),
                                label: sess.label,
                                location: format!(
                                    "canonical:account/{}/session/{}",
                                    acct.number, sess.session_id
                                ),
                                revoked_at: now,
                            });
                        }
                    }
                    Ok((_, outcome)) => {
                        for sess in active_sessions {
                            failures.push(ContainmentFailureEntry {
                                kind: DeprovisionedCredentialKind::AccountSession,
                                id_digest: encode_hex(&sess.token_sha256),
                                location: format!(
                                    "canonical:account/{}/session/{}",
                                    acct.number, sess.session_id
                                ),
                                reason: format_refused_outcome(&outcome.outcome),
                            });
                        }
                    }
                    Err(err) => {
                        for sess in active_sessions {
                            failures.push(ContainmentFailureEntry {
                                kind: DeprovisionedCredentialKind::AccountSession,
                                id_digest: encode_hex(&sess.token_sha256),
                                location: format!(
                                    "canonical:account/{}/session/{}",
                                    acct.number, sess.session_id
                                ),
                                reason: err.to_string(),
                            });
                        }
                    }
                }
            }

            let active_keys: Vec<_> = acct
                .ssh_keys
                .values()
                .filter(|k| k.is_active())
                .cloned()
                .collect();
            for key in active_keys {
                let sub = derive_sub_session(
                    authenticated,
                    &format!("acct:{}:ssh:{}", acct.number, key.key_id),
                );
                let cmd = AccountCommand {
                    number: acct.number,
                    expected_version: ExpectedVersion::Exactly(version),
                    action: AccountAction::RemoveSshKey {
                        key_id: key.key_id,
                        reason: reason.clone(),
                    },
                };
                let digest = encode_hex(&sha256_digest(&key.public_key));
                let location = format!("canonical:account/{}/ssh-key/{}", acct.number, key.key_id);
                match self
                    .admit_account_durable_in(request, &sub, &cmd, limits)
                    .await
                {
                    Ok((_, outcome))
                        if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) =>
                    {
                        if let Some(next_v) =
                            fgit_forge::aggregate::AggregateVersion::try_new(version.get() + 1)
                        {
                            version = next_v;
                        }
                        revoked.push(RevokedCredentialEntry {
                            kind: DeprovisionedCredentialKind::AccountSshKey,
                            id_digest: digest,
                            label: key.label,
                            location,
                            revoked_at: now,
                        });
                    }
                    Ok((_, outcome)) => {
                        failures.push(ContainmentFailureEntry {
                            kind: DeprovisionedCredentialKind::AccountSshKey,
                            id_digest: digest,
                            location,
                            reason: format_refused_outcome(&outcome.outcome),
                        });
                    }
                    Err(err) => {
                        failures.push(ContainmentFailureEntry {
                            kind: DeprovisionedCredentialKind::AccountSshKey,
                            id_digest: digest,
                            location,
                            reason: err.to_string(),
                        });
                    }
                }
            }
        }

        // 2B–2D. Canonical PATs, Deploy Keys, and Sponsored Agent Credentials on primary node.
        let primary_fanout = FanoutRevokeContext {
            authenticated,
            target,
            reason: &reason,
            now,
            limits,
            repo_tag: "primary",
        };
        self.revoke_canonical_pats_for_principal(
            request,
            &primary_fanout,
            &mut revoked,
            &mut failures,
        )
        .await?;
        self.revoke_canonical_deploy_keys_for_principal(
            request,
            &primary_fanout,
            &mut revoked,
            &mut failures,
        )
        .await?;
        self.revoke_canonical_agent_credentials_for_principal(
            request,
            &primary_fanout,
            &mut revoked,
            &mut failures,
        )
        .await?;

        // 2E. Canonical Repository Collaborator Grants on primary node.
        self.revoke_canonical_collaborators_for_principal(
            request,
            &primary_fanout,
            &mut revoked,
            &mut failures,
        )
        .await?;

        // 2F. Team memberships FIRST (before removing org memberships, since org
        //     owner permissions govern teams).
        let all_teams = self.read_teams_in(request).await?;
        for team in all_teams
            .into_iter()
            .filter(|t| t.members.contains(&target))
        {
            let sub = derive_sub_session(authenticated, &format!("team:{}:rm", team.number));
            let cmd = TeamCommand {
                number: team.number,
                expected_version: ExpectedVersion::Exactly(team.version),
                action: TeamAction::RemoveMember { principal: target },
            };
            let digest = encode_hex(&sha256_digest(
                format!("team:{}:{}", team.number, target).as_bytes(),
            ));
            let location = format!("canonical:team/{}", team.number);
            match self
                .admit_team_durable_in(request, &sub, &cmd, limits)
                .await
            {
                Ok((_, outcome))
                    if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) =>
                {
                    removed_teams.push(team.number);
                    revoked.push(RevokedCredentialEntry {
                        kind: DeprovisionedCredentialKind::TeamMembership,
                        id_digest: digest,
                        label: team.slug,
                        location,
                        revoked_at: now,
                    });
                }
                Ok((_, outcome)) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::TeamMembership,
                        id_digest: digest,
                        location,
                        reason: format_refused_outcome(&outcome.outcome),
                    });
                }
                Err(err) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::TeamMembership,
                        id_digest: digest,
                        location,
                        reason: err.to_string(),
                    });
                }
            }
        }

        // 2G. Organisation memberships.
        let all_orgs = self.read_organisations_in(request).await?;
        for org in all_orgs {
            let Some(&role) = org.members.get(&target) else {
                continue;
            };
            let sub = derive_sub_session(authenticated, &format!("org:{}:rm", org.number));
            let cmd = OrganisationCommand {
                number: org.number,
                expected_version: ExpectedVersion::Exactly(org.version),
                action: OrganisationAction::RemoveMember { principal: target },
            };
            let digest = encode_hex(&sha256_digest(
                format!("org:{}:{}", org.number, target).as_bytes(),
            ));
            let location = format!("canonical:org/{}", org.number);
            match self
                .admit_organisation_durable_in(request, &sub, &cmd, limits)
                .await
            {
                Ok((_, outcome))
                    if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) =>
                {
                    removed_organisations.push(RemovedOrganisationMembership {
                        organisation: org.number,
                        role,
                    });
                    revoked.push(RevokedCredentialEntry {
                        kind: DeprovisionedCredentialKind::OrganisationMembership,
                        id_digest: digest,
                        label: format!("{}:{}", org.slug, role.label()),
                        location,
                        revoked_at: now,
                    });
                }
                Ok((_, outcome)) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::OrganisationMembership,
                        id_digest: digest,
                        location,
                        reason: format_refused_outcome(&outcome.outcome),
                    });
                }
                Err(err) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::OrganisationMembership,
                        id_digest: digest,
                        location,
                        reason: err.to_string(),
                    });
                }
            }
        }

        // 2H. Each additional authority performs the same complete local
        //     operation. Its durable lifecycle blocks new issuance there and
        //     its own receipt retains local membership restoration inventory.
        //     These are separate canonical publications, not a cross-repository
        //     atomic transaction. A completed child receipt survives a retry of
        //     the parent before the parent's receipt has been published.
        let current_root = fs::canonicalize(&self.service_config.storage_root).ok();
        let mut visited_targets = BTreeSet::new();
        for extra in &params.target_repositories {
            checkpoint(request)?;
            let repo_tag = format!("repository:{}:{}", extra.tenant_id, extra.repository_id);
            let target_location = format!("{repo_tag}:{}", extra.storage_root.display());
            let target_digest = encode_hex(&sha256_digest(repo_tag.as_bytes()));
            let target_root = match fs::canonicalize(&extra.storage_root) {
                Ok(root) => root,
                Err(err) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::AgentCredential,
                        id_digest: target_digest,
                        location: target_location,
                        reason: format!("unable to resolve target repository: {err}"),
                    });
                    continue;
                }
            };
            if current_root.as_ref() == Some(&target_root) {
                if extra.tenant_id == self.tenant_id
                    && extra.repository_id == self.repository_id
                    && extra.object_format == self.object_format
                {
                    continue;
                }
                failures.push(ContainmentFailureEntry {
                    kind: DeprovisionedCredentialKind::AgentCredential,
                    id_digest: target_digest,
                    location: target_location,
                    reason: format!(
                        "unable to open target repository: configured identity ({}, {}, {}) contradicts current root ({}, {}, {})",
                        extra.tenant_id,
                        extra.repository_id,
                        extra.object_format.as_str(),
                        self.tenant_id,
                        self.repository_id,
                        self.object_format.as_str(),
                    ),
                });
                continue;
            }
            if !visited_targets.insert((
                target_root.clone(),
                extra.tenant_id,
                extra.repository_id,
                extra.object_format,
            )) {
                continue;
            }
            let cfg = NodeConfig::new(target_root, extra.tenant_id, extra.repository_id)
                .with_object_format(extra.object_format);
            let mut extra_node = match Self::open_existing(cfg) {
                Ok(n) => n,
                Err(err) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::AgentCredential,
                        id_digest: target_digest,
                        location: target_location,
                        reason: format!("unable to open target repository: {err}"),
                    });
                    continue;
                }
            };
            if let Err(err) = extra_node.bring_into_service_at_current_head() {
                let _ = extra_node.shutdown();
                failures.push(ContainmentFailureEntry {
                    kind: DeprovisionedCredentialKind::AgentCredential,
                    id_digest: target_digest,
                    location: target_location,
                    reason: format!("unable to bring target repository into service: {err}"),
                });
                continue;
            }
            // Bind retry identity to authenticated repository identities, not
            // mutable heads, path spellings, or the order of catalog entries.
            let receipt_tag = format!("{repo_tag}:{}", extra_node.repository_incarnation_id());
            let child_session = derive_sub_session(
                authenticated,
                &format!(
                    "repository:{}:{}:{}:deprovision:{receipt_tag}",
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id(),
                ),
            );
            let child_params = DeprovisionPrincipalRequest {
                target_principal: target,
                reason: reason.clone(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            };
            let extra_req = extra_node.request_context();
            let step_res =
                extra_node
                    .runtime()
                    .block_on(Box::pin(extra_node.deprovision_principal_in(
                        &extra_req,
                        &child_session,
                        &child_params,
                        limits,
                    )));
            let child_receipt = match step_res {
                Ok(receipt) => Some(receipt.receipt),
                Err(PrincipalDeprovisionRefusal::ContainmentFailure(receipt)) => {
                    Some(receipt.receipt)
                }
                Err(err) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::AgentCredential,
                        id_digest: target_digest.clone(),
                        location: target_location.clone(),
                        reason: format!("target repository deprovisioning failed: {err}"),
                    });
                    None
                }
            };
            if let Some(receipt) = child_receipt {
                // An original child receipt may outlive explicit reactivation.
                // Preserve its retry result without sweeping later credentials,
                // but never turn it into a newly completed parent operation
                // while the child's currently observed lifecycle is active.
                let lifecycle_error = match extra_node
                    .runtime()
                    .block_on(extra_node.read_principal_lifecycle_in(&extra_req, target))
                {
                    Ok(Some(snapshot))
                        if snapshot.status == PrincipalLifecycleStatus::Deprovisioned =>
                    {
                        None
                    }
                    Ok(_) => {
                        Some("target principal is no longer canonically deprovisioned".to_owned())
                    }
                    Err(err) => Some(format!(
                        "unable to verify target principal lifecycle: {err}"
                    )),
                };
                if let Some(reason) = lifecycle_error {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::AgentCredential,
                        id_digest: target_digest.clone(),
                        location: format!("{receipt_tag}:principal-lifecycle/{target}"),
                        reason,
                    });
                }
                // Membership numbers belong to the child's authority. Copy
                // audit entries only; reactivation reads the child's receipt.
                for mut entry in receipt.revoked_credentials {
                    entry.location = format!("{receipt_tag}:{}", entry.location);
                    revoked.push(entry);
                }
                for mut entry in receipt.containment_failures {
                    entry.location = format!("{receipt_tag}:{}", entry.location);
                    failures.push(entry);
                }
            }
            drop(extra_req);
            if let Err(err) = extra_node.shutdown() {
                failures.push(ContainmentFailureEntry {
                    kind: DeprovisionedCredentialKind::AgentCredential,
                    id_digest: target_digest,
                    location: target_location,
                    reason: format!("target repository shutdown failed: {err}"),
                });
            }
        }

        // 2I. Derived HTTP credential files and SSH deploy-keys files (catches
        //     and strips any planted orphan file-only credentials!).
        for http_file in &params.http_credentials_files {
            prune_derived_file(
                DerivedFileKind::HttpCredentials,
                http_file,
                target,
                now,
                &mut revoked,
                &mut failures,
            );
        }
        for ssh_file in &params.ssh_deploy_keys_files {
            prune_derived_file(
                DerivedFileKind::SshDeployKeys,
                ssh_file,
                target,
                now,
                &mut revoked,
                &mut failures,
            );
        }

        // 3. Post-fan-out live verification pass: assert ZERO active credentials
        //    or memberships remain on canonical state or derived files.
        self.verify_no_live_credentials_remain(request, target, "primary", &mut failures)
            .await?;
        for http_file in &params.http_credentials_files {
            verify_derived_file_clean(
                DerivedFileKind::HttpCredentials,
                http_file,
                target,
                &mut failures,
            );
        }
        for ssh_file in &params.ssh_deploy_keys_files {
            verify_derived_file_clean(
                DerivedFileKind::SshDeployKeys,
                ssh_file,
                target,
                &mut failures,
            );
        }

        // Sync capacity-quota active agent credential count if configured so
        // usage views and agent credential caps immediately reflect revocations.
        if let Ok(Some(store)) = self.open_capacity_quota_store()
            && let Ok(all_agents) = self.read_agent_credentials_in(request).await
        {
            let active = all_agents
                .iter()
                .filter(|c| c.grant.sponsor == target && !c.revoked && c.grant.expires_at > now)
                .count();
            let _ = store
                .record_active_agent_credentials(target, u64::try_from(active).unwrap_or(u64::MAX));
        }

        // 4. Durably commit the canonical receipt into `PrincipalLifecycle(target)`.
        checkpoint(request)?;
        normalize_receipt_entries(&mut revoked, &mut failures);
        let reason = sanitize_bounded_text(
            &reason,
            fgit_forge::event::principal_lifecycle::MAX_REASON_BYTES,
            "principal deprovisioned",
        );
        let canonical_receipt = CanonicalDeprovisionReceipt {
            idempotency_key: key_str,
            receipt_id,
            recorded_at: now,
            reason,
            revoked_credentials: revoked,
            removed_organisations,
            removed_teams,
            containment_failures: failures,
        };
        let expected_version = match existing_lifecycle {
            None => ExpectedVersion::NewStream,
            Some(prev) => ExpectedVersion::Exactly(prev.version),
        };
        let lifecycle_cmd = PrincipalLifecycleCommand {
            principal: target,
            expected_version,
            action: PrincipalLifecycleAction::RecordDeprovision(canonical_receipt.clone()),
        };
        let (tx_id, terminal) = self
            .admit_principal_lifecycle_durable_in(request, session, &lifecycle_cmd, limits)
            .await?;
        if let DecisionOutcome::Refused { code, .. } = terminal.outcome {
            return Err(PrincipalDeprovisionRefusal::AdmissionRefused(code));
        }

        let full_receipt = PrincipalDeprovisionReceipt {
            principal: target,
            tx_id: Some(tx_id),
            idempotent_replay: false,
            receipt: canonical_receipt,
        };
        if full_receipt.receipt.is_complete() {
            Ok(full_receipt)
        } else {
            Err(PrincipalDeprovisionRefusal::ContainmentFailure(Box::new(
                full_receipt,
            )))
        }
    }

    /// Reactivate a deprovisioned principal: restores ONLY the organisation and
    /// team memberships recorded by its deprovisioning receipt and NEVER
    /// restores any revoked session, PAT, SSH key, deploy key, or agent
    /// credential.
    pub async fn reactivate_principal_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        target_principal: PrincipalId,
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<PrincipalReactivationReceipt, PrincipalDeprovisionRefusal> {
        Box::pin(self.reactivate_principal_inner_in(
            request,
            session,
            target_principal,
            reason,
            limits,
        ))
        .await
    }

    async fn reactivate_principal_inner_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        target_principal: PrincipalId,
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<PrincipalReactivationReceipt, PrincipalDeprovisionRefusal> {
        let authenticated =
            session
                .authenticated_session()
                .ok_or(PrincipalDeprovisionRefusal::Transport(Box::new(
                    NodeReceiveTransportRefusal::Unauthenticated,
                )))?;
        if target_principal.as_bytes() == &[0; 16] {
            return Err(PrincipalDeprovisionRefusal::InvalidInput(
                "target principal cannot be zero".to_owned(),
            ));
        }
        let key_str = std::str::from_utf8(authenticated.client_idempotency_key().as_bytes())
            .map_err(|_| {
                PrincipalDeprovisionRefusal::InvalidInput(
                    "idempotency key must be valid UTF-8".to_owned(),
                )
            })?
            .to_owned();
        if key_str.is_empty()
            || key_str.len() > fgit_forge::event::principal_lifecycle::MAX_DEPROVISION_KEY_BYTES
            || key_str.chars().any(char::is_control)
        {
            return Err(PrincipalDeprovisionRefusal::InvalidInput(
                "idempotency key is empty, too long, or contains control characters".to_owned(),
            ));
        }
        self.ensure_lifecycle_operator_authorized(request, authenticated.principal_id())
            .await?;
        let Some(lifecycle) = self
            .read_principal_lifecycle_in(request, target_principal)
            .await?
        else {
            return Err(PrincipalDeprovisionRefusal::NotDeprovisioned {
                principal: target_principal,
            });
        };
        if let Some(existing) = lifecycle.reactivation_for_key(&key_str) {
            return Ok(PrincipalReactivationReceipt {
                principal: target_principal,
                tx_id: None,
                idempotent_replay: true,
                record: existing.clone(),
            });
        }
        if lifecycle.status != PrincipalLifecycleStatus::Deprovisioned {
            return Err(PrincipalDeprovisionRefusal::NotDeprovisioned {
                principal: target_principal,
            });
        }

        let now = now_unix_secs();
        let mut restored_orgs = Vec::new();
        let mut restored_teams = Vec::new();

        // Restore organisation memberships first.
        let all_orgs = self.read_organisations_in(request).await?;
        for membership in &lifecycle.restorable_organisations {
            let Some(org) = all_orgs
                .iter()
                .find(|o| o.number == membership.organisation)
            else {
                continue;
            };
            if org.members.contains_key(&target_principal) {
                restored_orgs.push(*membership);
                continue;
            }
            let sub = derive_sub_session(
                authenticated,
                &format!("react:org:{}", membership.organisation),
            );
            let cmd = OrganisationCommand {
                number: membership.organisation,
                expected_version: ExpectedVersion::Exactly(org.version),
                action: OrganisationAction::AddMember {
                    principal: target_principal,
                    role: membership.role,
                },
            };
            let (_, outcome) = self
                .admit_organisation_durable_in(request, &sub, &cmd, limits)
                .await?;
            if let DecisionOutcome::Refused { code, .. } = outcome.outcome {
                return Err(PrincipalDeprovisionRefusal::AdmissionRefused(code));
            }
            restored_orgs.push(*membership);
        }

        // Restore team memberships.
        let all_teams = self.read_teams_in(request).await?;
        for &team_number in &lifecycle.restorable_teams {
            let Some(team) = all_teams.iter().find(|t| t.number == team_number) else {
                continue;
            };
            if team.members.contains(&target_principal) {
                restored_teams.push(team_number);
                continue;
            }
            let sub = derive_sub_session(authenticated, &format!("react:team:{team_number}"));
            let cmd = TeamCommand {
                number: team_number,
                expected_version: ExpectedVersion::Exactly(team.version),
                action: TeamAction::AddMember {
                    principal: target_principal,
                },
            };
            let (_, outcome) = self
                .admit_team_durable_in(request, &sub, &cmd, limits)
                .await?;
            if let DecisionOutcome::Refused { code, .. } = outcome.outcome {
                return Err(PrincipalDeprovisionRefusal::AdmissionRefused(code));
            }
            restored_teams.push(team_number);
        }

        let sanitized_reason = sanitize_bounded_text(
            &reason,
            fgit_forge::event::principal_lifecycle::MAX_REASON_BYTES,
            "principal reactivated (membership only)",
        );
        let record = CanonicalReactivationRecord {
            idempotency_key: key_str,
            recorded_at: now,
            reason: sanitized_reason,
            restored_organisations: restored_orgs,
            restored_teams,
        };
        let cmd = PrincipalLifecycleCommand {
            principal: target_principal,
            expected_version: ExpectedVersion::Exactly(lifecycle.version),
            action: PrincipalLifecycleAction::Reactivate(record.clone()),
        };
        let (tx_id, terminal) = self
            .admit_principal_lifecycle_durable_in(request, session, &cmd, limits)
            .await?;
        if let DecisionOutcome::Refused { code, .. } = terminal.outcome {
            return Err(PrincipalDeprovisionRefusal::AdmissionRefused(code));
        }

        Ok(PrincipalReactivationReceipt {
            principal: target_principal,
            tx_id: Some(tx_id),
            idempotent_replay: false,
            record,
        })
    }

    async fn ensure_lifecycle_operator_authorized(
        &self,
        request: &NodeRequestContext,
        actor: PrincipalId,
    ) -> Result<(), PrincipalDeprovisionRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        let cancelled = || checkpoint(request).is_err();
        let policy = protection::read_at(&self.authority, request.authority(), &basis, &cancelled)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        if let Some(p) = policy.protection()
            && !p.administrators.contains(&actor)
        {
            return Err(PrincipalDeprovisionRefusal::AdmissionRefused(
                RefusalCode::ProtectedRefTransitionDenied,
            ));
        }
        Ok(())
    }

    async fn revoke_canonical_pats_for_principal(
        &self,
        request: &NodeRequestContext,
        ctx: &FanoutRevokeContext<'_>,
        revoked: &mut Vec<RevokedCredentialEntry>,
        failures: &mut Vec<ContainmentFailureEntry>,
    ) -> Result<(), NodeReceiveTransportRefusal> {
        let tokens = self.read_principal_tokens_in(request).await?;
        for tok in tokens
            .into_iter()
            .filter(|t| t.principal == ctx.target && t.is_active())
        {
            let sub = derive_sub_session(
                ctx.authenticated,
                &format!("{}:pat:{}", ctx.repo_tag, tok.number),
            );
            let cmd = PrincipalTokenCommand {
                number: tok.number,
                expected_version: ExpectedVersion::Exactly(tok.version),
                action: PrincipalTokenAction::Revoke {
                    reason: ctx.reason.to_owned(),
                },
            };
            let digest = encode_hex(&tok.token_sha256);
            let location = format!("canonical:{}:principal-token/{}", ctx.repo_tag, tok.number);
            match self
                .admit_principal_token_durable_in(request, &sub, &cmd, ctx.limits)
                .await
            {
                Ok((_, outcome))
                    if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) =>
                {
                    revoked.push(RevokedCredentialEntry {
                        kind: DeprovisionedCredentialKind::PersonalAccessToken,
                        id_digest: digest,
                        label: tok.label,
                        location,
                        revoked_at: ctx.now,
                    });
                }
                Ok((_, outcome)) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::PersonalAccessToken,
                        id_digest: digest,
                        location,
                        reason: format_refused_outcome(&outcome.outcome),
                    });
                }
                Err(err) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::PersonalAccessToken,
                        id_digest: digest,
                        location,
                        reason: err.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    async fn revoke_canonical_deploy_keys_for_principal(
        &self,
        request: &NodeRequestContext,
        ctx: &FanoutRevokeContext<'_>,
        revoked: &mut Vec<RevokedCredentialEntry>,
        failures: &mut Vec<ContainmentFailureEntry>,
    ) -> Result<(), NodeReceiveTransportRefusal> {
        let keys = self.read_deploy_keys_in(request).await?;
        for dk in keys
            .into_iter()
            .filter(|k| k.principal == ctx.target && k.is_active())
        {
            let sub = derive_sub_session(
                ctx.authenticated,
                &format!("{}:dk:{}", ctx.repo_tag, dk.number),
            );
            let cmd = DeployKeyCommand {
                number: dk.number,
                expected_version: ExpectedVersion::Exactly(dk.version),
                action: DeployKeyAction::Revoke {
                    reason: ctx.reason.to_owned(),
                },
            };
            let digest = encode_hex(&sha256_digest(&dk.public_key));
            let location = format!("canonical:{}:deploy-key/{}", ctx.repo_tag, dk.number);
            match self
                .admit_deploy_key_durable_in(request, &sub, &cmd, ctx.limits)
                .await
            {
                Ok((_, outcome))
                    if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) =>
                {
                    revoked.push(RevokedCredentialEntry {
                        kind: DeprovisionedCredentialKind::CanonicalDeployKey,
                        id_digest: digest,
                        label: dk.label,
                        location,
                        revoked_at: ctx.now,
                    });
                }
                Ok((_, outcome)) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::CanonicalDeployKey,
                        id_digest: digest,
                        location,
                        reason: format_refused_outcome(&outcome.outcome),
                    });
                }
                Err(err) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::CanonicalDeployKey,
                        id_digest: digest,
                        location,
                        reason: err.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    async fn revoke_canonical_agent_credentials_for_principal(
        &self,
        request: &NodeRequestContext,
        ctx: &FanoutRevokeContext<'_>,
        revoked: &mut Vec<RevokedCredentialEntry>,
        failures: &mut Vec<ContainmentFailureEntry>,
    ) -> Result<(), NodeReceiveTransportRefusal> {
        let creds = self.read_agent_credentials_in(request).await?;
        for cred in creds.into_iter().filter(|c| {
            !c.revoked && (c.grant.sponsor == ctx.target || c.grant.agent == ctx.target)
        }) {
            let sub = derive_sub_session(
                ctx.authenticated,
                &format!("{}:agent:{}", ctx.repo_tag, cred.id),
            );
            let cmd = AgentCredentialCommand {
                id: cred.id,
                expected_version: ExpectedVersion::Exactly(cred.version),
                action: AgentCredentialAction::revocation(cred.grant, cred.source_scope),
            };
            let digest = cred.id.to_string();
            let location = format!("canonical:{}:agent-credential/{}", ctx.repo_tag, cred.id);
            match self
                .admit_agent_credential_durable_in(request, &sub, &cmd, ctx.limits)
                .await
            {
                Ok((_, outcome))
                    if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) =>
                {
                    revoked.push(RevokedCredentialEntry {
                        kind: DeprovisionedCredentialKind::AgentCredential,
                        id_digest: digest,
                        label: format!("agent:{}", cred.grant.agent),
                        location,
                        revoked_at: ctx.now,
                    });
                }
                Ok((_, outcome)) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::AgentCredential,
                        id_digest: digest,
                        location,
                        reason: format_refused_outcome(&outcome.outcome),
                    });
                }
                Err(err) => {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::AgentCredential,
                        id_digest: digest,
                        location,
                        reason: err.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    async fn revoke_canonical_collaborators_for_principal(
        &self,
        request: &NodeRequestContext,
        ctx: &FanoutRevokeContext<'_>,
        revoked: &mut Vec<RevokedCredentialEntry>,
        failures: &mut Vec<ContainmentFailureEntry>,
    ) -> Result<(), NodeReceiveTransportRefusal> {
        let all_access = self.read_all_repository_access_in(request).await?;
        for access_snap in all_access {
            let matching_grants: Vec<_> = access_snap
                .collaborators
                .values()
                .filter(|g| g.principal == ctx.target)
                .cloned()
                .collect();
            let mut access_version = access_snap.version;
            for grant in matching_grants {
                let sub = derive_sub_session(
                    ctx.authenticated,
                    &format!(
                        "{}:collab:{}:{}",
                        ctx.repo_tag, access_snap.repository_id, grant.account
                    ),
                );
                let cmd = RepositoryAccessCommand {
                    repository_id: access_snap.repository_id,
                    expected_version: ExpectedVersion::Exactly(access_version),
                    action: RepositoryAccessAction::RevokeCollaborator {
                        account: grant.account,
                    },
                };
                let digest = encode_hex(&sha256_digest(
                    format!("collab:{}:{}", access_snap.repository_id, grant.account).as_bytes(),
                ));
                let location = if ctx.repo_tag == "primary" {
                    format!(
                        "canonical:repo-access/{}/account/{}",
                        access_snap.repository_id, grant.account
                    )
                } else {
                    format!(
                        "canonical:{}:repo-access/{}/account/{}",
                        ctx.repo_tag, access_snap.repository_id, grant.account
                    )
                };
                match self
                    .admit_repository_access_durable_in(request, &sub, &cmd, ctx.limits)
                    .await
                {
                    Ok((_, outcome))
                        if matches!(outcome.outcome, DecisionOutcome::Committed { .. }) =>
                    {
                        if let Some(next_v) = fgit_forge::aggregate::AggregateVersion::try_new(
                            access_version.get() + 1,
                        ) {
                            access_version = next_v;
                        }
                        revoked.push(RevokedCredentialEntry {
                            kind: DeprovisionedCredentialKind::RepositoryCollaborator,
                            id_digest: digest,
                            label: grant.permission.as_str().to_owned(),
                            location,
                            revoked_at: ctx.now,
                        });
                    }
                    Ok((_, outcome)) => {
                        failures.push(ContainmentFailureEntry {
                            kind: DeprovisionedCredentialKind::RepositoryCollaborator,
                            id_digest: digest,
                            location,
                            reason: format_refused_outcome(&outcome.outcome),
                        });
                    }
                    Err(err) => {
                        failures.push(ContainmentFailureEntry {
                            kind: DeprovisionedCredentialKind::RepositoryCollaborator,
                            id_digest: digest,
                            location,
                            reason: err.to_string(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    async fn verify_no_live_credentials_remain(
        &self,
        request: &NodeRequestContext,
        target: PrincipalId,
        repo_tag: &str,
        failures: &mut Vec<ContainmentFailureEntry>,
    ) -> Result<(), NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        let cancelled = || checkpoint(request).is_err();

        let all_accounts =
            accounts::read_all_at(&self.authority, request.authority(), &basis, &cancelled)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        for acct in all_accounts.into_iter().filter(|a| a.principal == target) {
            for sess in acct.sessions.values().filter(|s| !s.revoked) {
                let digest = encode_hex(&sess.token_sha256);
                if !failures.iter().any(|f| {
                    f.kind == DeprovisionedCredentialKind::AccountSession && f.id_digest == digest
                }) {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::AccountSession,
                        id_digest: digest,
                        location: format!(
                            "canonical:account/{}/session/{}",
                            acct.number, sess.session_id
                        ),
                        reason: "account session still live after fan-out".to_owned(),
                    });
                }
            }
            for key in acct.ssh_keys.values().filter(|k| k.is_active()) {
                let digest = encode_hex(&sha256_digest(&key.public_key));
                if !failures.iter().any(|f| {
                    f.kind == DeprovisionedCredentialKind::AccountSshKey && f.id_digest == digest
                }) {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::AccountSshKey,
                        id_digest: digest,
                        location: format!(
                            "canonical:account/{}/ssh-key/{}",
                            acct.number, key.key_id
                        ),
                        reason: "account SSH key still live after fan-out".to_owned(),
                    });
                }
            }
        }

        let pats =
            principal_tokens::read_all_at(&self.authority, request.authority(), &basis, &cancelled)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        for tok in pats
            .into_iter()
            .filter(|t| t.principal == target && t.is_active())
        {
            let digest = encode_hex(&tok.token_sha256);
            if !failures.iter().any(|f| {
                f.kind == DeprovisionedCredentialKind::PersonalAccessToken && f.id_digest == digest
            }) {
                failures.push(ContainmentFailureEntry {
                    kind: DeprovisionedCredentialKind::PersonalAccessToken,
                    id_digest: digest,
                    location: format!("canonical:{repo_tag}:principal-token/{}", tok.number),
                    reason: "personal access token still live after fan-out".to_owned(),
                });
            }
        }

        let dks =
            deploy_keys::read_all_at(&self.authority, request.authority(), &basis, &cancelled)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        for dk in dks
            .into_iter()
            .filter(|k| k.principal == target && k.is_active())
        {
            let digest = encode_hex(&sha256_digest(&dk.public_key));
            if !failures.iter().any(|f| {
                f.kind == DeprovisionedCredentialKind::CanonicalDeployKey && f.id_digest == digest
            }) {
                failures.push(ContainmentFailureEntry {
                    kind: DeprovisionedCredentialKind::CanonicalDeployKey,
                    id_digest: digest,
                    location: format!("canonical:{repo_tag}:deploy-key/{}", dk.number),
                    reason: "deploy key still live after fan-out".to_owned(),
                });
            }
        }

        let agents = agent_credentials::read_all_at(
            &self.authority,
            request.authority(),
            &basis,
            &cancelled,
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        for cred in agents
            .into_iter()
            .filter(|c| !c.revoked && (c.grant.sponsor == target || c.grant.agent == target))
        {
            let digest = cred.id.to_string();
            if !failures.iter().any(|f| {
                f.kind == DeprovisionedCredentialKind::AgentCredential && f.id_digest == digest
            }) {
                failures.push(ContainmentFailureEntry {
                    kind: DeprovisionedCredentialKind::AgentCredential,
                    id_digest: digest,
                    location: format!("canonical:{repo_tag}:agent-credential/{}", cred.id),
                    reason: "agent credential still live after fan-out".to_owned(),
                });
            }
        }

        let all_teams =
            teams::read_all_at(&self.authority, request.authority(), &basis, &cancelled)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        for team in all_teams
            .into_iter()
            .filter(|t| t.members.contains(&target))
        {
            let digest = encode_hex(&sha256_digest(
                format!("team:{}:{}", team.number, target).as_bytes(),
            ));
            if !failures.iter().any(|f| {
                f.kind == DeprovisionedCredentialKind::TeamMembership && f.id_digest == digest
            }) {
                failures.push(ContainmentFailureEntry {
                    kind: DeprovisionedCredentialKind::TeamMembership,
                    id_digest: digest,
                    location: format!("canonical:team/{}", team.number),
                    reason: "team membership still live after fan-out".to_owned(),
                });
            }
        }

        let all_orgs =
            organisations::read_all_at(&self.authority, request.authority(), &basis, &cancelled)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        for org in all_orgs
            .into_iter()
            .filter(|o| o.members.contains_key(&target))
        {
            let digest = encode_hex(&sha256_digest(
                format!("org:{}:{}", org.number, target).as_bytes(),
            ));
            if !failures.iter().any(|f| {
                f.kind == DeprovisionedCredentialKind::OrganisationMembership
                    && f.id_digest == digest
            }) {
                failures.push(ContainmentFailureEntry {
                    kind: DeprovisionedCredentialKind::OrganisationMembership,
                    id_digest: digest,
                    location: format!("canonical:org/{}", org.number),
                    reason: "organisation membership still live after fan-out".to_owned(),
                });
            }
        }

        let all_access = repository_access::read_all_at(
            &self.authority,
            request.authority(),
            &basis,
            &cancelled,
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        for acc in all_access {
            for grant in acc.collaborators.values().filter(|g| g.principal == target) {
                let digest = encode_hex(&sha256_digest(
                    format!("collab:{}:{}", acc.repository_id, grant.account).as_bytes(),
                ));
                if !failures.iter().any(|f| {
                    f.kind == DeprovisionedCredentialKind::RepositoryCollaborator
                        && f.id_digest == digest
                }) {
                    failures.push(ContainmentFailureEntry {
                        kind: DeprovisionedCredentialKind::RepositoryCollaborator,
                        id_digest: digest,
                        location: if repo_tag == "primary" {
                            format!(
                                "canonical:repo-access/{}/account/{}",
                                acc.repository_id, grant.account
                            )
                        } else {
                            format!(
                                "canonical:{repo_tag}:repo-access/{}/account/{}",
                                acc.repository_id, grant.account
                            )
                        },
                        reason: "collaborator grant still live after fan-out".to_owned(),
                    });
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    #[test]
    fn deprovision_rewrite_refuses_dir_sync_failure_and_succeeds_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-deprov-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let dest = root.join("credentials.txt");
        // Deprovisioning rewrites a file that exists; a missing one is refused.
        fs::write(&dest, "with the departed principal\n").unwrap();

        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err = rewrite_private_file_atomic(&dest, "cleaned\n")
                .expect_err("injected folder sync failure must refuse deprovision rewrite");
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        }
        rewrite_private_file_atomic(&dest, "cleaned\n").expect("permitted twin must succeed");
        assert_eq!(fs::read_to_string(&dest).unwrap(), "cleaned\n");
        assert_eq!(
            fs::read_dir(&root).unwrap().filter_map(Result::ok).count(),
            1
        );
        let _ = fs::remove_dir_all(&root);
    }
}
