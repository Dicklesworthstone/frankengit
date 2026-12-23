//! Operator-owned credential grants for the loopback HTTP deployment profile.
//!
//! This is an authentication-boundary configuration, NOT a repository-state
//! database, account directory, organization model, or forge authority. Only
//! token digests are stored. Each request reads one complete file, checks its
//! tenant/repository/incarnation binding, and selects an explicit principal
//! and service scopes. Missing/corrupt configuration never falls back to a
//! previously accepted grant. Revocation applies to subsequent authentication;
//! already authenticated in-flight requests retain their bounded grant.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fgit_authority::IdempotencyKey;
use fgit_crypto::{
    DsseEd25519SigningKey, DsseSignatureError, SignatureError, VerifyingKey, sha256_digest,
    verify_dsse_ed25519, verify_mac,
};
use fgit_identity::reauth::MAX_ELEVATION_WINDOW_SECONDS;
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};
use fgit_wire::smart_http::Service;

use crate::ref_write_scope::RefWriteScope;
use crate::{AuthenticatedReceiveSession, LoopbackReceiveSession};
use fgit_admission::evidence::AdmissionAuthentication;

const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_GRANTS: usize = 256;
const HEADER: &str = "frankengit-http-credentials-v1";
const HEADER_V2: &str = "frankengit-http-credentials-v2";
const HEADER_V3: &str = "frankengit-http-credentials-v3";
const HEADER_V4: &str = "frankengit-http-credentials-v4";
/// HTTP header carrying a short-lived Ed25519 MFA step-up proof bound to the
/// tenant, repository, incarnation, principal, and bearer token digest.
pub const HTTP_MFA_PROOF_HEADER: &str = "X-FrankenGit-Mfa-Proof";
const MFA_PROOF_PAYLOAD_TYPE: &str = "application/vnd.frankengit.http-mfa-proof.v1";
const MAX_MFA_PROOF_HEADER_BYTES: usize = 256;

/// Canonical fixed-width payload signed by a second-factor Ed25519 key for
/// `X-FrankenGit-Mfa-Proof`. Binds tenant, repository, incarnation, principal,
/// token digest, and explicit half-open validity window `[issued_at, expires_at)`.
#[must_use]
pub fn http_mfa_proof_payload(
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    principal: PrincipalId,
    token_sha256: &[u8; 32],
    issued_at: u64,
    expires_at: u64,
) -> [u8; 112] {
    let mut payload = [0_u8; 112];
    payload[0..16].copy_from_slice(tenant.as_bytes());
    payload[16..32].copy_from_slice(repository.as_bytes());
    payload[32..48].copy_from_slice(incarnation.as_bytes());
    payload[48..64].copy_from_slice(principal.as_bytes());
    payload[64..96].copy_from_slice(token_sha256);
    payload[96..104].copy_from_slice(&issued_at.to_be_bytes());
    payload[104..112].copy_from_slice(&expires_at.to_be_bytes());
    payload
}

/// Sign an HTTP MFA step-up proof header value (`<issued_at>:<expires_at>:<sig_hex>`)
/// with an Ed25519 signing key under DSSE PAE domain separation.
pub fn sign_http_mfa_proof(
    signing_key: &DsseEd25519SigningKey,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    principal: PrincipalId,
    token_sha256: &[u8; 32],
    issued_at: u64,
    expires_at: u64,
) -> Result<String, &'static str> {
    if issued_at == 0
        || expires_at <= issued_at
        || expires_at.saturating_sub(issued_at) > MAX_ELEVATION_WINDOW_SECONDS
    {
        return Err("invalid_mfa_proof_window");
    }
    let payload = http_mfa_proof_payload(
        tenant,
        repository,
        incarnation,
        principal,
        token_sha256,
        issued_at,
        expires_at,
    );
    let sig = signing_key
        .sign(MFA_PROOF_PAYLOAD_TYPE, &payload)
        .map_err(|_| "mfa_proof_sign_failed")?;
    let mut sig_hex = String::with_capacity(128);
    for byte in sig {
        use std::fmt::Write as _;
        let _ = write!(sig_hex, "{byte:02x}");
    }
    Ok(format!("{issued_at}:{expires_at}:{sig_hex}"))
}

#[cfg(all(test, unix))]
mod file_open_tests;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Binding {
    pub tenant: TenantId,
    pub repository: RepositoryId,
    pub incarnation: RepositoryIncarnationId,
}

// No Debug implementation: credentials must not be printed in diagnostics.
#[derive(Clone)]
pub(super) enum CredentialSource {
    /// Verified against canonical state for one request, never saved as config.
    AgentRequest {
        digest: [u8; 32],
        grant: Grant,
    },
    /// Verified against canonical principal token records for one request.
    CanonicalToken {
        digest: [u8; 32],
        grant: Grant,
    },
    /// One-request anonymous read grant synthesized ONLY for a non-mutating
    /// request against a canonically `Public` repository. Never carries write,
    /// receive, outcomes, or administrative scopes.
    PublicAnonymousRead {
        grant: Grant,
    },
    /// Already-authenticated file/static grant attenuated strictly to read-only
    /// scopes (for `Read` collaborators, `ReadOnly`/`Closing` owners, or
    /// authenticated callers on a canonically `Public` repository). Carries the
    /// verified token SHA-256 digest so downstream `bearer_only()` checks still
    /// fail closed on `Authorization: Basic` headers.
    AttenuatedGrant {
        digest: [u8; 32],
        grant: Grant,
    },
    /// Accepts only live canonical principal tokens (`fg_pat_...`) and agent
    /// credentials (`fgagent_...`), with no static or file-based table.
    CanonicalOnly,
    Static {
        digest: [u8; 32],
        principal: PrincipalId,
    },
    File {
        path: PathBuf,
        binding: Binding,
    },
    /// Wraps an inner credential source to attach the canonical repository
    /// owner resolved at the transport boundary for capacity-quota accounting.
    WithCapacityAccount {
        inner: Box<Self>,
        storage_account: PrincipalId,
    },
}

// Declaration order is the existing credential grammar's canonical scope order.
// These positions are private memory representation, never serialized evidence.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Scope {
    Read,
    Receive,
    IssuesRead,
    IssuesWrite,
    OutcomesRead,
    PullsRead,
    PullsWrite,
    ReviewsRead,
    ReviewsWrite,
    MergesWrite,
    ProtectionRead,
    ProtectionWrite,
    LfsRead,
    LfsWrite,
    ArtifactRead,
    QueuesRead,
    QueuesWrite,
    QueuesLand,
    NotificationsWrite,
    DiscussionsRead,
    DiscussionsWrite,
    SourceRead,
    SourceHistoryRead,
    SourceCandidates,
    SourcePublish,
    DefaultBranchWrite,
    SourceVerifiedRead,
    PullsDiffRead,
    PullsFeedbackRead,
    SourceBranchCreate,
    PullsCheckEvidenceRead,
    ReleasesRead,
    ReleasesWrite,
    AttachmentsRead,
    AttachmentsWrite,
    MilestonesRead,
    MilestonesWrite,
}

const VALID_FILE_SCOPES_V1_V3: &str = "read, receive, issues-read, issues-write, outcomes-read, pulls-read, pulls-write, reviews-read, reviews-write, merges-write, protection-read, protection-write, lfs-read, lfs-write, artifact-read, queues-read, queues-write, queues-land, notifications-write, discussions-read, discussions-write, default-branch-write, releases-read, releases-write, attachments-read, attachments-write";
const VALID_FILE_SCOPES_V4: &str = "read, receive, issues-read, issues-write, outcomes-read, pulls-read, pulls-write, reviews-read, reviews-write, merges-write, protection-read, protection-write, lfs-read, lfs-write, artifact-read, queues-read, queues-write, queues-land, notifications-write, discussions-read, discussions-write, source-read, source-history-read, source-candidates, source-publish, default-branch-write, source-verified-read, pulls-diff-read, pulls-feedback-read, source-branch-create, pulls-check-evidence-read, releases-read, releases-write, attachments-read, attachments-write, milestones-read, milestones-write";

fn safe_unknown_scope_label(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.len() > 40 {
        return None;
    }
    if raw.starts_with(fgit_forge::event::principal_token::PRINCIPAL_TOKEN_PREFIX)
        || raw.starts_with(crate::agent_credentials::TOKEN_PREFIX)
        || raw.starts_with(fgit_forge::event::account::ACCOUNT_SESSION_TOKEN_PREFIX)
    {
        return None;
    }
    if raw.len() >= 32
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    if raw.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
    }) {
        Some(raw)
    } else {
        None
    }
}

fn unknown_scope_error(line_no: usize, raw: &str, canonical_scopes: bool) -> CredentialFailure {
    let valid = if canonical_scopes {
        VALID_FILE_SCOPES_V4
    } else {
        VALID_FILE_SCOPES_V1_V3
    };
    let reason = if raw.is_empty() {
        "empty scope name".to_owned()
    } else if let Some(safe) = safe_unknown_scope_label(raw) {
        format!("unknown scope '{safe}'")
    } else {
        "unknown or malformed scope name".to_owned()
    };
    CredentialFailure::InvalidFile(format!(
        "HTTP credential file line {line_no}, field scopes: {reason}; valid scopes are: {valid}; replace with valid comma-separated scope names in canonical order"
    ))
}

impl Scope {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "read" => Some(Self::Read),
            "receive" => Some(Self::Receive),
            "issues-read" => Some(Self::IssuesRead),
            "issues-write" => Some(Self::IssuesWrite),
            "outcomes-read" => Some(Self::OutcomesRead),
            "pulls-read" => Some(Self::PullsRead),
            "pulls-write" => Some(Self::PullsWrite),
            "reviews-read" => Some(Self::ReviewsRead),
            "reviews-write" => Some(Self::ReviewsWrite),
            "merges-write" => Some(Self::MergesWrite),
            "protection-read" => Some(Self::ProtectionRead),
            "protection-write" => Some(Self::ProtectionWrite),
            "lfs-read" => Some(Self::LfsRead),
            "lfs-write" => Some(Self::LfsWrite),
            "artifact-read" => Some(Self::ArtifactRead),
            "queues-read" => Some(Self::QueuesRead),
            "queues-write" => Some(Self::QueuesWrite),
            "queues-land" => Some(Self::QueuesLand),
            "notifications-write" => Some(Self::NotificationsWrite),
            "discussions-read" => Some(Self::DiscussionsRead),
            "discussions-write" => Some(Self::DiscussionsWrite),
            "default-branch-write" => Some(Self::DefaultBranchWrite),
            "releases-read" => Some(Self::ReleasesRead),
            "releases-write" => Some(Self::ReleasesWrite),
            "attachments-read" => Some(Self::AttachmentsRead),
            "attachments-write" => Some(Self::AttachmentsWrite),
            _ => None,
        }
    }

    fn parse_canonical(text: &str) -> Option<Self> {
        match text {
            "source-read" => Some(Self::SourceRead),
            "source-history-read" => Some(Self::SourceHistoryRead),
            "source-candidates" => Some(Self::SourceCandidates),
            "source-publish" => Some(Self::SourcePublish),
            "source-verified-read" => Some(Self::SourceVerifiedRead),
            "pulls-diff-read" => Some(Self::PullsDiffRead),
            "pulls-feedback-read" => Some(Self::PullsFeedbackRead),
            "source-branch-create" => Some(Self::SourceBranchCreate),
            "pulls-check-evidence-read" => Some(Self::PullsCheckEvidenceRead),
            "milestones-read" => Some(Self::MilestonesRead),
            "milestones-write" => Some(Self::MilestonesWrite),
            other => Self::parse(other),
        }
    }

    const fn mask(self) -> u64 {
        1_u64 << (self as u8)
    }

    const ALL: [Self; 37] = [
        Self::Read,
        Self::Receive,
        Self::IssuesRead,
        Self::IssuesWrite,
        Self::OutcomesRead,
        Self::PullsRead,
        Self::PullsWrite,
        Self::ReviewsRead,
        Self::ReviewsWrite,
        Self::MergesWrite,
        Self::ProtectionRead,
        Self::ProtectionWrite,
        Self::LfsRead,
        Self::LfsWrite,
        Self::ArtifactRead,
        Self::QueuesRead,
        Self::QueuesWrite,
        Self::QueuesLand,
        Self::NotificationsWrite,
        Self::DiscussionsRead,
        Self::DiscussionsWrite,
        Self::SourceRead,
        Self::SourceHistoryRead,
        Self::SourceCandidates,
        Self::SourcePublish,
        Self::DefaultBranchWrite,
        Self::SourceVerifiedRead,
        Self::PullsDiffRead,
        Self::PullsFeedbackRead,
        Self::SourceBranchCreate,
        Self::PullsCheckEvidenceRead,
        Self::ReleasesRead,
        Self::ReleasesWrite,
        Self::AttachmentsRead,
        Self::AttachmentsWrite,
        Self::MilestonesRead,
        Self::MilestonesWrite,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Receive => "receive",
            Self::IssuesRead => "issues-read",
            Self::IssuesWrite => "issues-write",
            Self::OutcomesRead => "outcomes-read",
            Self::PullsRead => "pulls-read",
            Self::PullsWrite => "pulls-write",
            Self::ReviewsRead => "reviews-read",
            Self::ReviewsWrite => "reviews-write",
            Self::MergesWrite => "merges-write",
            Self::ProtectionRead => "protection-read",
            Self::ProtectionWrite => "protection-write",
            Self::LfsRead => "lfs-read",
            Self::LfsWrite => "lfs-write",
            Self::ArtifactRead => "artifact-read",
            Self::QueuesRead => "queues-read",
            Self::QueuesWrite => "queues-write",
            Self::QueuesLand => "queues-land",
            Self::NotificationsWrite => "notifications-write",
            Self::DiscussionsRead => "discussions-read",
            Self::DiscussionsWrite => "discussions-write",
            Self::SourceRead => "source-read",
            Self::SourceHistoryRead => "source-history-read",
            Self::SourceCandidates => "source-candidates",
            Self::SourcePublish => "source-publish",
            Self::DefaultBranchWrite => "default-branch-write",
            Self::SourceVerifiedRead => "source-verified-read",
            Self::PullsDiffRead => "pulls-diff-read",
            Self::PullsFeedbackRead => "pulls-feedback-read",
            Self::SourceBranchCreate => "source-branch-create",
            Self::PullsCheckEvidenceRead => "pulls-check-evidence-read",
            Self::ReleasesRead => "releases-read",
            Self::ReleasesWrite => "releases-write",
            Self::AttachmentsRead => "attachments-read",
            Self::AttachmentsWrite => "attachments-write",
            Self::MilestonesRead => "milestones-read",
            Self::MilestonesWrite => "milestones-write",
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Scopes(u64);

impl Scopes {
    const fn git_transport() -> Self {
        Self(Scope::Read.mask() | Scope::Receive.mask())
    }

    /// Read-only scopes eligible for anonymous callers and non-collaborator
    /// strangers on a canonically `Public` repository. Explicitly excludes
    /// `Scope::ArtifactRead`, which spans the full workflow artifact custody
    /// namespace including hidden-ref outputs.
    const fn public_read_only() -> Self {
        Self(
            Scope::Read.mask()
                | Scope::IssuesRead.mask()
                | Scope::PullsRead.mask()
                | Scope::ReviewsRead.mask()
                | Scope::ProtectionRead.mask()
                | Scope::LfsRead.mask()
                | Scope::QueuesRead.mask()
                | Scope::DiscussionsRead.mask()
                | Scope::SourceRead.mask()
                | Scope::SourceHistoryRead.mask()
                | Scope::SourceVerifiedRead.mask()
                | Scope::PullsDiffRead.mask()
                | Scope::PullsFeedbackRead.mask()
                | Scope::PullsCheckEvidenceRead.mask()
                | Scope::ReleasesRead.mask()
                | Scope::AttachmentsRead.mask()
                | Scope::MilestonesRead.mask(),
        )
    }

    /// Read-only scopes retained when attenuating an explicit `Read`
    /// collaborator or a `ReadOnly`/`Closing` repository owner. Preserves an
    /// explicit `artifact-read` grant while stripping every write, receive,
    /// and administrative scope.
    const fn collaborator_read_only() -> Self {
        Self(Self::public_read_only().0 | Scope::ArtifactRead.mask())
    }

    const fn contains(self, scope: Scope) -> bool {
        self.0 & scope.mask() != 0
    }

    const fn insert(&mut self, scope: Scope) {
        self.0 |= scope.mask();
    }

    fn names(self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for scope in Scope::ALL {
            if self.contains(scope) {
                out.insert(scope.name().to_owned());
            }
        }
        out
    }
}

/// Non-secret grant summary parsed through the production `CredentialSource::File`
/// loader (`frankengit-http-credentials-v1..v4`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadedHttpCredentialGrant {
    pub token_sha256: [u8; 32],
    pub principal: PrincipalId,
    pub scopes: BTreeSet<String>,
    pub ref_write_scope: Option<RefWriteScope>,
    pub expires_at: Option<u64>,
}

#[derive(Clone)]
pub(super) struct Grant {
    pub principal: PrincipalId,
    scopes: Scopes,
    ref_write_scope: Option<Arc<RefWriteScope>>,
    authentication: AdmissionAuthentication,
    agent_deadline: Option<std::time::Instant>,
    pub(super) capacity_storage_account: Option<PrincipalId>,
}
impl Grant {
    pub(super) fn agent(request: &crate::agent_credentials::AgentRequest) -> Self {
        use fgit_identity::agent::{
            ATTACHMENTS_READ, ATTACHMENTS_WRITE, DISCUSSIONS_READ, DISCUSSIONS_WRITE, ISSUES_READ,
            ISSUES_WRITE, MILESTONES_READ, MILESTONES_WRITE, OUTCOMES_READ,
            PULLS_CHECK_EVIDENCE_READ, PULLS_DIFF_READ, PULLS_FEEDBACK_READ, PULLS_READ,
            PULLS_WRITE, RELEASES_READ, RELEASES_WRITE, SOURCE_BRANCH_CREATE, SOURCE_CANDIDATES,
            SOURCE_HISTORY_READ, SOURCE_PUBLISH, SOURCE_READ, SOURCE_VERIFIED_READ,
        };
        let mut scopes = Scopes::default();
        let scope = match request.operation {
            // The closed route classifier has already authenticated exactly
            // one operation. These adapter scopes only select the existing
            // issue-service ceiling for this request; they cannot grant its
            // other routes to the sponsored credential.
            ISSUES_READ | MILESTONES_READ => Scope::IssuesRead,
            ISSUES_WRITE | MILESTONES_WRITE => Scope::IssuesWrite,
            PULLS_READ => Scope::PullsRead,
            PULLS_WRITE => Scope::PullsWrite,
            DISCUSSIONS_READ => Scope::DiscussionsRead,
            DISCUSSIONS_WRITE => Scope::DiscussionsWrite,
            OUTCOMES_READ => Scope::OutcomesRead,
            SOURCE_READ => Scope::SourceRead,
            SOURCE_HISTORY_READ => Scope::SourceHistoryRead,
            SOURCE_CANDIDATES => Scope::SourceCandidates,
            SOURCE_PUBLISH => Scope::SourcePublish,
            SOURCE_BRANCH_CREATE => Scope::SourceBranchCreate,
            SOURCE_VERIFIED_READ => Scope::SourceVerifiedRead,
            PULLS_DIFF_READ => Scope::PullsDiffRead,
            PULLS_FEEDBACK_READ => Scope::PullsFeedbackRead,
            PULLS_CHECK_EVIDENCE_READ => Scope::PullsCheckEvidenceRead,
            RELEASES_READ => Scope::ReleasesRead,
            RELEASES_WRITE => Scope::ReleasesWrite,
            ATTACHMENTS_READ => Scope::AttachmentsRead,
            ATTACHMENTS_WRITE => Scope::AttachmentsWrite,
            _ => unreachable!("node authenticated a closed operation"),
        };
        scopes.insert(scope);
        Self {
            principal: request.authentication.agent(),
            scopes,
            ref_write_scope: None,
            authentication: AdmissionAuthentication::AgentCredential(request.authentication),
            agent_deadline: Some(request.deadline()),
            capacity_storage_account: None,
        }
    }
    pub(super) fn canonical_token(
        authenticated: &crate::identity_records::AuthenticatedCanonicalToken,
    ) -> Result<Self, CredentialFailure> {
        let mut scopes = Scopes::default();
        for raw_scope in &authenticated.scopes {
            let scope = Scope::parse_canonical(raw_scope)
                .ok_or_else(|| unknown_scope_error(1, raw_scope, true))?;
            scopes.insert(scope);
        }
        let ref_write_scope = match authenticated.ref_write_scope.as_deref() {
            Some(spec) => RefWriteScope::parse(spec)
                .map_err(|_| {
                    CredentialFailure::InvalidFile(
                        "canonical token ref-write scope specification is invalid; specify all, none, or comma-separated exact:<hex>/prefix:<hex> selectors".to_owned(),
                    )
                })?
                .map(Arc::new),
            None => None,
        };
        Ok(Self {
            principal: authenticated.principal,
            scopes,
            ref_write_scope,
            authentication: AdmissionAuthentication::HttpToken,
            agent_deadline: None,
            capacity_storage_account: None,
        })
    }

    /// Deterministic non-zero sentinel principal used solely for anonymous
    /// reads on canonically `Public` repositories.
    pub(super) const PUBLIC_ANONYMOUS_PRINCIPAL: PrincipalId = PrincipalId::from_bytes([0xFE; 16]);

    /// Synthesize a strictly read-only grant for one anonymous request to a
    /// canonically `Public` repository. Carries zero write, receive, outcomes,
    /// candidate, publish, landing, or administrative scopes.
    #[must_use]
    pub(super) const fn public_anonymous_read() -> Self {
        Self {
            principal: Self::PUBLIC_ANONYMOUS_PRINCIPAL,
            scopes: Scopes::public_read_only(),
            ref_write_scope: None,
            authentication: AdmissionAuthentication::HttpToken,
            agent_deadline: None,
            capacity_storage_account: None,
        }
    }

    /// Attenuate an already-authenticated grant strictly to member read-only
    /// scopes (for explicit `Read` collaborators or a `ReadOnly`/`Closing`
    /// repository owner).
    pub(super) fn attenuate_to_read_only(&mut self) {
        self.scopes.0 &= Scopes::collaborator_read_only().0;
        self.ref_write_scope = None;
    }

    /// Attenuate an already-authenticated non-collaborator stranger grant on a
    /// `Public` repository strictly to public read-only scopes (excluding
    /// `Scope::ArtifactRead`, which includes hidden-ref workflow outputs).
    pub(super) fn attenuate_to_public_read_only(&mut self) {
        self.scopes.0 &= Scopes::public_read_only().0;
        self.ref_write_scope = None;
    }

    pub const fn permits(&self, service: Service) -> bool {
        match service {
            Service::UploadPack => self.scopes.contains(Scope::Read),
            Service::ReceivePack => self.scopes.contains(Scope::Receive),
        }
    }
    /// Source API disclosure is separate from Git transport access. Existing
    /// operator read grants retain their scope; sponsored source readers never
    /// acquire upload-pack authority by passing this check.
    pub const fn permits_source_read(&self) -> bool {
        self.scopes.contains(Scope::Read) || self.scopes.contains(Scope::SourceRead)
    }
    /// Historical source and comparisons require their own sponsored grant.
    /// Neither current-source access nor history access implies the other, and
    /// neither grants a Git transport. Existing operator reads retain both.
    pub const fn permits_source_history_read(&self) -> bool {
        self.scopes.contains(Scope::Read) || self.scopes.contains(Scope::SourceHistoryRead)
    }
    /// Original tree witnesses disclose sibling names. Sponsored proofs need
    /// their own grant; existing ordinary repository reads retain this API.
    pub const fn permits_source_verified_read(&self) -> bool {
        self.scopes.contains(Scope::Read) || self.scopes.contains(Scope::SourceVerifiedRead)
    }
    /// Only the sponsored exact-PR comparison operation. Ordinary credentials
    /// continue through their independently checked source and PR read grants.
    pub const fn permits_pull_diff_read(&self) -> bool {
        self.scopes.contains(Scope::PullsDiffRead)
    }
    /// Sponsored review pages and check summaries, without general PR reads,
    /// review writes, execution-output disclosure or merge authority.
    pub const fn permits_pull_feedback_read(&self) -> bool {
        self.scopes.contains(Scope::PullsFeedbackRead)
    }
    /// Exact canonical check evidence only, without general artifact custody,
    /// PR metadata, review approval, execution or merge authority.
    pub const fn permits_pull_check_evidence_read(&self) -> bool {
        self.scopes.contains(Scope::PullsCheckEvidenceRead)
    }
    /// Candidate preparation and inspection disclose source through a separate
    /// sponsored scope. They confer neither current-source APIs nor publication.
    pub const fn permits_source_candidates(&self) -> bool {
        self.scopes.contains(Scope::Read) || self.scopes.contains(Scope::SourceCandidates)
    }
    /// A sponsored publisher may only enter the exact candidate Apply route.
    /// This does not confer receive-pack or other source writes.
    pub const fn permits_source_publication(&self) -> bool {
        self.scopes.contains(Scope::Receive) || self.scopes.contains(Scope::SourcePublish)
    }
    /// Sponsored branch creation has its own explicit grant. It never implies
    /// candidate publication, other branch mutations, or receive-pack access.
    pub const fn permits_source_branch_creation(&self) -> bool {
        self.scopes.contains(Scope::Receive) || self.scopes.contains(Scope::SourceBranchCreate)
    }
    pub const fn permits_issues(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::IssuesWrite)
        } else {
            self.scopes.contains(Scope::IssuesRead)
        }
    }
    /// Discussion grants never follow from issue, source, or publication access.
    pub const fn permits_discussions(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::DiscussionsWrite)
        } else {
            self.scopes.contains(Scope::DiscussionsRead)
        }
    }
    /// Self-owned preferences require disclosure plus their own write scope.
    /// Neither issue editing nor Git publication implies this grant.
    pub const fn permits_notifications_for(
        &self,
        kind: fgit_forge::event::notification::NotificationTargetKind,
        mutation: bool,
    ) -> bool {
        let read = match kind {
            fgit_forge::event::notification::NotificationTargetKind::Issue => {
                self.scopes.contains(Scope::IssuesRead)
            }
            fgit_forge::event::notification::NotificationTargetKind::Discussion => {
                self.scopes.contains(Scope::DiscussionsRead)
            }
            fgit_forge::event::notification::NotificationTargetKind::PullRequest => {
                // Counts and unread state include review activity, which has
                // its own disclosure grant. Never vary the canonical prefix
                // according to the caller's available scopes.
                self.scopes.contains(Scope::PullsRead) && self.scopes.contains(Scope::ReviewsRead)
            }
        };
        read && (!mutation || self.scopes.contains(Scope::NotificationsWrite))
    }
    /// PR metadata authority is separate from code publication and reviews.
    pub const fn permits_pulls(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::PullsWrite)
        } else {
            self.scopes.contains(Scope::PullsRead)
        }
    }
    /// Queue intent is independent of PR, review and code publication authority.
    pub const fn permits_queues(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::QueuesWrite)
        } else {
            self.scopes.contains(Scope::QueuesRead)
        }
    }
    /// Queue-head code publication is independent of membership and PR merges.
    /// The target's reference ceiling and canonical protection remain mandatory.
    pub const fn permits_queue_landing(&self) -> bool {
        self.scopes.contains(Scope::QueuesLand)
    }
    /// A vote always uses this credential's principal, not a form field.
    pub const fn permits_reviews(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::ReviewsWrite)
        } else {
            self.scopes.contains(Scope::ReviewsRead)
        }
    }
    /// Allows reviewed code publication and selection of additional named
    /// reviewers. Mandatory repository protection remains enforced at CAS.
    pub const fn permits_reviewed_merge(&self) -> bool {
        self.scopes.contains(Scope::MergesWrite)
    }
    /// Policy inspection and administration require independent explicit grants.
    pub const fn permits_protection(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::ProtectionWrite)
        } else {
            self.scopes.contains(Scope::ProtectionRead)
        }
    }
    /// Canonical symbolic HEAD is repository administration, not a ref write
    /// or a side effect of policy editing. Only an explicit, unscoped operator
    /// HTTP grant may enter the separate native administrator profile.
    pub const fn permits_default_branch_write(&self) -> bool {
        self.scopes.contains(Scope::DefaultBranchWrite)
            && self.ref_write_scope.is_none()
            && matches!(
                self.authentication,
                AdmissionAuthentication::HttpToken | AdmissionAuthentication::HttpMultiFactor
            )
    }
    /// Recovery is separately grantable after write access has been withdrawn.
    /// It never permits inspecting another principal's transaction namespace.
    pub const fn permits_outcomes(&self) -> bool {
        self.scopes.contains(Scope::OutcomesRead)
    }
    /// Reads the complete explicitly selected workflow artifact custody namespace.
    /// This separate grant does not inherit Git visibility or grant a check.
    pub const fn permits_artifact_read(&self) -> bool {
        self.scopes.contains(Scope::ArtifactRead)
    }
    /// Artifact custody is independent from Git ref publication and metadata.
    pub const fn permits_lfs(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::LfsWrite)
        } else {
            self.scopes.contains(Scope::LfsRead)
        }
    }
    /// Native release reads and writes are independent grants; neither implies
    /// the other, and neither follows from Git, issue, artifact, or attachment grants.
    pub const fn permits_releases(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::ReleasesWrite)
        } else {
            self.scopes.contains(Scope::ReleasesRead)
        }
    }
    /// Native attachment reads and writes are independent grants; neither implies
    /// the other, and neither follows from Git, issue, artifact, or release grants.
    pub const fn permits_attachments(&self, mutation: bool) -> bool {
        if mutation {
            self.scopes.contains(Scope::AttachmentsWrite)
        } else {
            self.scopes.contains(Scope::AttachmentsRead)
        }
    }

    /// Carry the selected write ceiling across Git and native API dispatch.
    /// No request payload may replace it or widen another service grant.
    pub(super) fn session(&self, key: IdempotencyKey) -> LoopbackReceiveSession {
        LoopbackReceiveSession::Authenticated(
            AuthenticatedReceiveSession::new(self.principal, key)
                .with_authentication(self.authentication)
                .with_agent_deadline(self.agent_deadline)
                .with_ref_write_scope(self.ref_write_scope.clone())
                .with_capacity_storage_account(self.capacity_storage_account),
        )
    }
}

struct Entry {
    digest: [u8; 32],
    grant: Grant,
    mfa_key: Option<VerifyingKey>,
    expires_at: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum CredentialFailure {
    UnknownCredential,
    MalformedTokenFormat,
    Unavailable,
    InvalidFile(String),
    WrongRepository,
    UnsafeFile,
}
impl Display for CredentialFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCredential => f.write_str("HTTP credential is not accepted"),
            Self::MalformedTokenFormat => f.write_str(
                "HTTP token has an unsupported format; accepted token formats are 64 lowercase hexadecimal characters, fg_pat_<64 lowercase hex>, or fgagent_<64 lowercase hex>",
            ),
            Self::Unavailable => f.write_str("HTTP credential file is unavailable"),
            Self::InvalidFile(detail) => f.write_str(detail),
            Self::WrongRepository => f.write_str(
                "HTTP credential file selects a different repository incarnation; regenerate the header with `fg serve-http ... --print-credentials-header`",
            ),
            Self::UnsafeFile => f.write_str(
                "HTTP credential file must be a stable private regular file (mode 0600, no symlinks); fix permissions with `chmod 600 <credentials-file>`",
            ),
        }
    }
}
impl Error for CredentialFailure {}

impl CredentialSource {
    #[must_use]
    pub(super) fn with_capacity_storage_account(self, storage_account: PrincipalId) -> Self {
        let inner = match self {
            Self::WithCapacityAccount { inner, .. } => inner,
            other => Box::new(other),
        };
        Self::WithCapacityAccount {
            inner,
            storage_account,
        }
    }

    #[must_use]
    pub(super) const fn capacity_storage_account(&self) -> Option<PrincipalId> {
        match self {
            Self::WithCapacityAccount {
                storage_account, ..
            } => Some(*storage_account),
            _ => None,
        }
    }

    pub fn validate(&self) -> Result<(), CredentialFailure> {
        match self {
            Self::WithCapacityAccount { inner, .. } => inner.validate(),
            Self::AgentRequest { .. }
            | Self::CanonicalToken { .. }
            | Self::PublicAnonymousRead { .. }
            | Self::AttenuatedGrant { .. }
            | Self::CanonicalOnly
            | Self::Static { .. } => Ok(()),
            Self::File { path, binding } => load(path, *binding).map(|_| ()),
        }
    }

    pub fn load_file_grants(&self) -> Result<Vec<LoadedHttpCredentialGrant>, CredentialFailure> {
        if let Self::WithCapacityAccount { inner, .. } = self {
            return inner.load_file_grants();
        }
        let Self::File { path, binding } = self else {
            return Err(CredentialFailure::Unavailable);
        };
        let entries = load(path, *binding)?;
        Ok(entries
            .into_iter()
            .map(|entry| LoadedHttpCredentialGrant {
                token_sha256: entry.digest,
                principal: entry.grant.principal,
                scopes: entry.grant.scopes.names(),
                ref_write_scope: entry.grant.ref_write_scope.map(|scope| (*scope).clone()),
                expires_at: entry.expires_at,
            })
            .collect())
    }

    pub fn authenticate_file_token_at(
        &self,
        authorization: Option<&str>,
        now: u64,
    ) -> Result<LoadedHttpCredentialGrant, CredentialFailure> {
        if let Self::WithCapacityAccount { inner, .. } = self {
            return inner.authenticate_file_token_at(authorization, now);
        }
        let Self::File { path, binding } = self else {
            return Err(CredentialFailure::Unavailable);
        };
        let candidate = credential_digest(authorization)?;
        let entries = load(path, *binding)?;
        let mut selected: Option<Entry> = None;
        for entry in entries {
            if verify_mac(&entry.digest, &candidate) {
                selected = Some(entry);
            }
        }
        let entry = selected.ok_or(CredentialFailure::UnknownCredential)?;
        if entry.expires_at.is_some_and(|exp| now >= exp) {
            return Err(CredentialFailure::UnknownCredential);
        }
        Ok(LoadedHttpCredentialGrant {
            token_sha256: entry.digest,
            principal: entry.grant.principal,
            scopes: entry.grant.scopes.names(),
            ref_write_scope: entry.grant.ref_write_scope.map(|scope| (*scope).clone()),
            expires_at: entry.expires_at,
        })
    }

    #[cfg(test)]
    pub fn authenticate(&self, authorization: Option<&str>) -> Result<Grant, CredentialFailure> {
        self.authenticate_with_mfa(authorization, None)
    }

    pub fn authenticate_head(
        &self,
        authorization: Option<&str>,
        raw_head: &[u8],
    ) -> Result<Grant, CredentialFailure> {
        let proof = extract_mfa_proof(raw_head)?;
        self.authenticate_with_mfa(authorization, proof)
    }

    pub fn authenticate_with_mfa(
        &self,
        authorization: Option<&str>,
        mfa_proof: Option<&str>,
    ) -> Result<Grant, CredentialFailure> {
        if let Self::WithCapacityAccount {
            inner,
            storage_account,
        } = self
        {
            let mut grant = inner.authenticate_with_mfa(authorization, mfa_proof)?;
            grant.capacity_storage_account = Some(*storage_account);
            return Ok(grant);
        }
        let now = if mfa_proof.is_some() || matches!(self, Self::File { .. }) {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| CredentialFailure::Unavailable)?
                .as_secs()
        } else {
            0
        };
        self.authenticate_with_mfa_at(authorization, mfa_proof, now)
    }

    fn authenticate_with_mfa_at(
        &self,
        authorization: Option<&str>,
        mfa_proof: Option<&str>,
        now: u64,
    ) -> Result<Grant, CredentialFailure> {
        if let Self::WithCapacityAccount {
            inner,
            storage_account,
        } = self
        {
            let mut grant = inner.authenticate_with_mfa_at(authorization, mfa_proof, now)?;
            grant.capacity_storage_account = Some(*storage_account);
            return Ok(grant);
        }
        if let Self::AgentRequest { digest, grant } = self {
            if mfa_proof.is_some() {
                return Err(CredentialFailure::UnknownCredential);
            }
            let token = authorization
                .and_then(|value| value.split_once(' '))
                .filter(|(scheme, token)| {
                    scheme.eq_ignore_ascii_case("bearer")
                        && crate::agent_credentials::valid_agent_credential_token(token.as_bytes())
                })
                .map(|(_, token)| token)
                .ok_or(CredentialFailure::UnknownCredential)?;
            return if verify_mac(digest, &sha256_digest(token.as_bytes())) {
                Ok(grant.clone())
            } else {
                Err(CredentialFailure::UnknownCredential)
            };
        }
        if let Self::CanonicalToken { digest, grant } = self {
            if mfa_proof.is_some() {
                return Err(CredentialFailure::UnknownCredential);
            }
            let raw = extract_canonical_pat(authorization)
                .filter(|bytes| crate::identity_records::valid_principal_token(bytes))
                .ok_or(CredentialFailure::UnknownCredential)?;
            return if verify_mac(digest, &sha256_digest(&raw)) {
                Ok(grant.clone())
            } else {
                Err(CredentialFailure::UnknownCredential)
            };
        }
        if let Self::PublicAnonymousRead { grant } = self {
            if mfa_proof.is_some() {
                return Err(CredentialFailure::UnknownCredential);
            }
            return Ok(grant.clone());
        }
        if let Self::AttenuatedGrant { digest, grant } = self {
            if mfa_proof.is_some()
                && grant.authentication != AdmissionAuthentication::HttpMultiFactor
            {
                return Err(CredentialFailure::UnknownCredential);
            }
            let candidate = credential_digest(authorization)?;
            return if verify_mac(digest, &candidate) {
                Ok(grant.clone())
            } else {
                Err(CredentialFailure::UnknownCredential)
            };
        }
        if matches!(self, Self::CanonicalOnly) {
            // Check token format first so a syntactically invalid Bearer/Basic
            // token still receives the format-guidance 401 without consulting
            // any credential store.
            let _ = credential_digest(authorization)?;
            return Err(CredentialFailure::UnknownCredential);
        }
        let candidate = credential_digest(authorization)?;
        match self {
            Self::WithCapacityAccount { .. }
            | Self::AgentRequest { .. }
            | Self::CanonicalToken { .. }
            | Self::PublicAnonymousRead { .. }
            | Self::AttenuatedGrant { .. }
            | Self::CanonicalOnly => Err(CredentialFailure::UnknownCredential),
            Self::Static { digest, principal } => {
                if mfa_proof.is_some() || !verify_mac(digest, &candidate) {
                    return Err(CredentialFailure::UnknownCredential);
                }
                // Preserve the static Git profile without silently granting any
                // newly added metadata authority to an existing credential.
                Ok(Grant {
                    principal: *principal,
                    scopes: Scopes::git_transport(),
                    ref_write_scope: None,
                    authentication: AdmissionAuthentication::HttpToken,
                    agent_deadline: None,
                    capacity_storage_account: None,
                })
            }
            Self::File { path, binding } => {
                let entries = load(path, *binding)?;
                let mut selected: Option<(Grant, Option<VerifyingKey>, Option<u64>)> = None;
                // Inspect the complete bounded table. No prefix comparison and
                // no early return based on where the matching token is stored.
                // This is not a measured whole-request constant-time guarantee.
                for entry in entries {
                    if verify_mac(&entry.digest, &candidate) {
                        selected = Some((entry.grant, entry.mfa_key, entry.expires_at));
                    }
                }
                let (mut grant, mfa_key, expires_at) =
                    selected.ok_or(CredentialFailure::UnknownCredential)?;
                if expires_at.is_some_and(|exp| now >= exp) {
                    return Err(CredentialFailure::UnknownCredential);
                }
                if let Some(proof) = mfa_proof {
                    let key = mfa_key.ok_or(CredentialFailure::UnknownCredential)?;
                    verify_mfa_proof_header(
                        proof,
                        *binding,
                        grant.principal,
                        &candidate,
                        &key,
                        now,
                    )?;
                    grant.authentication = AdmissionAuthentication::HttpMultiFactor;
                }
                Ok(grant)
            }
        }
    }
}

/// Extract at most one `X-FrankenGit-Mfa-Proof` header from a validated HTTP head.
/// Duplicate, malformed, or hop-by-hop `Connection`-nominated headers fail closed.
pub(super) fn extract_mfa_proof(raw_head: &[u8]) -> Result<Option<&str>, CredentialFailure> {
    let text = std::str::from_utf8(raw_head).map_err(|_| CredentialFailure::UnknownCredential)?;
    let mut found: Option<&str> = None;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(CredentialFailure::UnknownCredential)?;
        if name.eq_ignore_ascii_case("Connection")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(HTTP_MFA_PROOF_HEADER))
        {
            return Err(CredentialFailure::UnknownCredential);
        }
        if name.eq_ignore_ascii_case(HTTP_MFA_PROOF_HEADER) {
            if found.is_some() {
                return Err(CredentialFailure::UnknownCredential);
            }
            let trimmed = value.trim_matches(|c| c == ' ' || c == '\t');
            if trimmed.is_empty()
                || trimmed.len() > MAX_MFA_PROOF_HEADER_BYTES
                || !trimmed.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(CredentialFailure::UnknownCredential);
            }
            found = Some(trimmed);
        }
    }
    Ok(found)
}

fn parse_canonical_u64(text: &str) -> Result<u64, CredentialFailure> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CredentialFailure::UnknownCredential);
    }
    text.parse()
        .map_err(|_| CredentialFailure::UnknownCredential)
}

fn verify_mfa_proof_header(
    proof: &str,
    binding: Binding,
    principal: PrincipalId,
    token_sha256: &[u8; 32],
    verifying_key: &VerifyingKey,
    now: u64,
) -> Result<(), CredentialFailure> {
    let mut parts = proof.split(':');
    let issued_at = parse_canonical_u64(parts.next().ok_or(CredentialFailure::UnknownCredential)?)?;
    let expires_at =
        parse_canonical_u64(parts.next().ok_or(CredentialFailure::UnknownCredential)?)?;
    let sig_hex = parts.next().ok_or(CredentialFailure::UnknownCredential)?;
    if parts.next().is_some() {
        return Err(CredentialFailure::UnknownCredential);
    }
    if issued_at == 0
        || now == 0
        || expires_at <= issued_at
        || expires_at.saturating_sub(issued_at) > MAX_ELEVATION_WINDOW_SECONDS
        || now < issued_at
        || now >= expires_at
    {
        return Err(CredentialFailure::UnknownCredential);
    }
    let signature: [u8; 64] =
        lower_hex(sig_hex).map_err(|_| CredentialFailure::UnknownCredential)?;
    let payload = http_mfa_proof_payload(
        binding.tenant,
        binding.repository,
        binding.incarnation,
        principal,
        token_sha256,
        issued_at,
        expires_at,
    );
    verify_dsse_ed25519(verifying_key, MFA_PROOF_PAYLOAD_TYPE, &payload, &signature)
        .map_err(|_| CredentialFailure::UnknownCredential)
}

// Basic transports the existing token as the password for ordinary Git
// credential helpers. The username is syntax only: it MUST NOT select a
// principal or widen a grant. This remains the loopback/TLS-proxy profile;
// base64 does not protect a credential on an unencrypted network.
const MAX_BASIC_USERNAME_BYTES: usize = 256;
#[cfg(test)]
const MAX_BASIC_BYTES: usize = MAX_BASIC_USERNAME_BYTES + 1 + 64;
const MAX_CANONICAL_BASIC_BYTES: usize =
    MAX_BASIC_USERNAME_BYTES + 1 + fgit_forge::event::principal_token::PRINCIPAL_TOKEN_LEN;

/// Extracts a raw token string from either `Bearer <token>` or
/// `Basic <base64(user:token)>` for canonical `fg_pat_` token verification.
pub(super) fn extract_canonical_pat(authorization: Option<&str>) -> Option<Vec<u8>> {
    let (scheme, value) = authorization.and_then(|value| value.split_once(' '))?;
    if scheme.eq_ignore_ascii_case("bearer") {
        if value.len() > fgit_forge::event::principal_token::PRINCIPAL_TOKEN_LEN {
            if value.starts_with(fgit_forge::event::principal_token::PRINCIPAL_TOKEN_PREFIX) {
                return Some(
                    fgit_forge::event::principal_token::PRINCIPAL_TOKEN_PREFIX
                        .as_bytes()
                        .to_vec(),
                );
            }
            return None;
        }
        return Some(value.as_bytes().to_vec());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let mut decoded = [0_u8; MAX_CANONICAL_BASIC_BYTES];
    let length = decode_basic_into(value.as_bytes(), &mut decoded)?;
    let user_pass = &decoded[..length];
    let separator = user_pass.iter().position(|byte| *byte == b':')?;
    if separator == 0
        || separator > MAX_BASIC_USERNAME_BYTES
        || user_pass[..separator].iter().any(u8::is_ascii_control)
        || std::str::from_utf8(&user_pass[..separator]).is_err()
    {
        return None;
    }
    Some(user_pass[separator + 1..].to_vec())
}

pub(super) fn credential_digest(
    authorization: Option<&str>,
) -> Result<[u8; 32], CredentialFailure> {
    let (scheme, value) = authorization
        .and_then(|value| value.split_once(' '))
        .ok_or(CredentialFailure::UnknownCredential)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return token_digest(value.as_bytes());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(CredentialFailure::UnknownCredential);
    }
    let mut decoded = [0_u8; MAX_CANONICAL_BASIC_BYTES];
    let length = decode_basic_into(value.as_bytes(), &mut decoded)
        .ok_or(CredentialFailure::UnknownCredential)?;
    let user_pass = &decoded[..length];
    let separator = user_pass
        .iter()
        .position(|byte| *byte == b':')
        .ok_or(CredentialFailure::UnknownCredential)?;
    if separator == 0
        || separator > MAX_BASIC_USERNAME_BYTES
        || user_pass[..separator].iter().any(u8::is_ascii_control)
        || std::str::from_utf8(&user_pass[..separator]).is_err()
    {
        return Err(CredentialFailure::UnknownCredential);
    }
    token_digest(&user_pass[separator + 1..])
}

/// Whether the request carries a token that no repository could accept. This
/// depends on the request alone, never on the repository that it names.
pub(super) fn has_malformed_token(authorization: Option<&str>) -> bool {
    matches!(
        credential_digest(authorization),
        Err(CredentialFailure::MalformedTokenFormat)
    )
}

fn token_digest(token: &[u8]) -> Result<[u8; 32], CredentialFailure> {
    let is_legacy_hex = token.len() == 64
        && token
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte));
    let is_canonical_pat = crate::identity_records::valid_principal_token(token);
    if !is_legacy_hex && !is_canonical_pat {
        if token.starts_with(fgit_forge::event::account::ACCOUNT_SESSION_TOKEN_PREFIX.as_bytes())
            || crate::agent_credentials::valid_agent_credential_token(token)
        {
            return Err(CredentialFailure::UnknownCredential);
        }
        return Err(CredentialFailure::MalformedTokenFormat);
    }
    Ok(sha256_digest(token))
}

// A fixed-size RFC 4648 decoder for the bounded Basic user-pass field only.
// Reject truncated input, whitespace, URL-safe alphabets, internal/extra
// padding and nonzero unused bits. No allocation depends on hostile input.
#[cfg(test)]
fn decode_basic(input: &[u8], output: &mut [u8; MAX_BASIC_BYTES]) -> Option<usize> {
    decode_basic_into(input, output)
}

fn decode_basic_into(input: &[u8], output: &mut [u8]) -> Option<usize> {
    if input.is_empty()
        || input.len() > output.len().div_ceil(3) * 4
        || !input.len().is_multiple_of(4)
    {
        return None;
    }
    const fn sextet(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut written = 0;
    for (index, quartet) in input.as_chunks::<4>().0.iter().enumerate() {
        let a = sextet(quartet[0])?;
        let b = sextet(quartet[1])?;
        let last = index + 1 == input.len() / 4;
        let (c, d, count) = match (quartet[2], quartet[3]) {
            (b'=', b'=') if last && b.is_multiple_of(16) => (0, 0, 1),
            (c, b'=') if last => {
                let c = sextet(c)?;
                if c & 3 != 0 {
                    return None;
                }
                (c, 0, 2)
            }
            (c, d) => (sextet(c)?, sextet(d)?, 3),
        };
        if written + count > output.len() {
            return None;
        }
        output[written] = (a << 2) | (b >> 4);
        if count > 1 {
            output[written + 1] = (b << 4) | (c >> 2);
        }
        if count > 2 {
            output[written + 2] = (c << 6) | d;
        }
        written += count;
    }
    Some(written)
}

fn safe_metadata(metadata: &Metadata) -> Result<(), CredentialFailure> {
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES as u64 {
        return Err(CredentialFailure::UnsafeFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(CredentialFailure::UnsafeFile);
        }
    }
    Ok(())
}

fn open_credential_file(
    path: &Path,
    before: &Metadata,
) -> Result<(File, Metadata), CredentialFailure> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        // The entry can change after lstat. Refuse a substituted symlink and
        // never wait for a substituted FIFO's writer before checking fstat.
        // Parent directories remain operator-owned; these flags do not impose
        // a kernel-level deadline on an unavailable filesystem.
        let descriptor = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| CredentialFailure::Unavailable)?;
        File::from(descriptor)
    };
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|_| CredentialFailure::Unavailable)?;
    let opened = file
        .metadata()
        .map_err(|_| CredentialFailure::Unavailable)?;
    safe_metadata(&opened)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(CredentialFailure::UnsafeFile);
        }
    }
    #[cfg(not(unix))]
    let _ = before;
    Ok((file, opened))
}

fn load(path: &Path, binding: Binding) -> Result<Vec<Entry>, CredentialFailure> {
    // Operator-controlled local path, not a hostile-filesystem containment API.
    // Update it with atomic rename, not in-place edits. The opened file owns
    // this request's snapshot; a later replacement applies to the next request.
    let before = fs::symlink_metadata(path).map_err(|_| CredentialFailure::Unavailable)?;
    safe_metadata(&before)?;
    let (mut file, opened) = open_credential_file(path, &before)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(MAX_FILE_BYTES + 1)
        .map_err(|_| CredentialFailure::Unavailable)?;
    (&mut file)
        .take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CredentialFailure::Unavailable)?;
    let after = file
        .metadata()
        .map_err(|_| CredentialFailure::Unavailable)?;
    safe_metadata(&after)?;
    if opened.len() != after.len()
        || after.len() != bytes.len() as u64
        || opened.modified().ok() != after.modified().ok()
    {
        return Err(CredentialFailure::UnsafeFile);
    }
    parse(&bytes, binding)
}

fn lower_hex<const N: usize>(text: &str) -> Result<[u8; N], ()> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    let mut result = [0; N];
    for (out, pair) in result
        .iter_mut()
        .zip(text.as_bytes().as_chunks::<2>().0.iter())
    {
        *out = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    Ok(result)
}

fn invalid_field(line_no: usize, field: &str, detail: impl fmt::Display) -> CredentialFailure {
    CredentialFailure::InvalidFile(format!(
        "HTTP credential file line {line_no}, field {field}: {detail}"
    ))
}

#[cfg(test)]
fn grant(principal: PrincipalId, scopes: &str) -> Result<Grant, CredentialFailure> {
    grant_with_scopes(principal, scopes, false, 2)
}

fn grant_with_scopes(
    principal: PrincipalId,
    scopes: &str,
    canonical_scopes: bool,
    line_no: usize,
) -> Result<Grant, CredentialFailure> {
    let mut grant = Grant {
        principal,
        scopes: Scopes::default(),
        ref_write_scope: None,
        authentication: AdmissionAuthentication::HttpToken,
        agent_deadline: None,
        capacity_storage_account: None,
    };
    let mut previous: Option<Scope> = None;
    for name in scopes.split(',') {
        // Preserve strict canonical order and refusal of duplicate/unknown scopes.
        let scope = if canonical_scopes {
            Scope::parse_canonical(name)
        } else {
            Scope::parse(name)
        }
        .ok_or_else(|| unknown_scope_error(line_no, name, canonical_scopes))?;
        if grant.scopes.contains(scope) {
            return Err(invalid_field(
                line_no,
                "scopes",
                format!(
                    "duplicate scope '{}'; list each scope at most once in canonical order",
                    scope.name()
                ),
            ));
        }
        if let Some(prev) = previous
            && scope < prev
        {
            return Err(invalid_field(
                line_no,
                "scopes",
                format!(
                    "scope '{}' is out of canonical order (must appear before '{}'); reorder scopes into canonical order",
                    scope.name(),
                    prev.name()
                ),
            ));
        }
        grant.scopes.insert(scope);
        previous = Some(scope);
    }
    Ok(grant)
}

fn parse(bytes: &[u8], binding: Binding) -> Result<Vec<Entry>, CredentialFailure> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(CredentialFailure::InvalidFile(format!(
            "HTTP credential file exceeds maximum size of {MAX_FILE_BYTES} bytes; remove unused grants so the file stays within {MAX_FILE_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        CredentialFailure::InvalidFile(
            "HTTP credential file is not valid UTF-8; save the file as plain UTF-8/ASCII text"
                .to_owned(),
        )
    })?;
    let mut lines = text.lines();
    let mut header = lines
        .next()
        .ok_or_else(|| {
            invalid_field(
                1,
                "header",
                "file is empty; generate the header with `fg serve-http ... --print-credentials-header`",
            )
        })?
        .split(' ');
    let (scoped_refs, with_mfa_column, with_canonical_scopes, with_expiry_column, expected_cols) =
        match header.next() {
            Some(HEADER) => (false, false, false, false, 3_usize),
            Some(HEADER_V2) => (true, false, false, false, 4_usize),
            Some(HEADER_V3) => (true, true, false, false, 5_usize),
            Some(HEADER_V4) => (true, true, true, true, 6_usize),
            _ => {
                return Err(invalid_field(
                    1,
                    "header",
                    format!(
                        "unsupported credential file version header; expected {HEADER}, {HEADER_V2}, {HEADER_V3}, or {HEADER_V4} (generate with `fg serve-http ... --print-credentials-header`)"
                    ),
                ));
            }
        };
    let selected = Binding {
        tenant: TenantId::from_bytes(
            lower_hex(header.next().ok_or_else(|| {
                invalid_field(
                    1,
                    "tenant_id",
                    "missing tenant ID in header; generate with `fg serve-http ... --print-credentials-header`",
                )
            })?)
            .map_err(|()| {
                invalid_field(
                    1,
                    "tenant_id",
                    "expected 32 lowercase hexadecimal characters; generate the header with `fg serve-http ... --print-credentials-header`",
                )
            })?,
        ),
        repository: RepositoryId::from_bytes(
            lower_hex(header.next().ok_or_else(|| {
                invalid_field(
                    1,
                    "repository_id",
                    "missing repository ID in header; generate with `fg serve-http ... --print-credentials-header`",
                )
            })?)
            .map_err(|()| {
                invalid_field(
                    1,
                    "repository_id",
                    "expected 32 lowercase hexadecimal characters; generate the header with `fg serve-http ... --print-credentials-header`",
                )
            })?,
        ),
        incarnation: RepositoryIncarnationId::from_bytes(
            lower_hex(header.next().ok_or_else(|| {
                invalid_field(
                    1,
                    "incarnation_id",
                    "missing repository incarnation ID in header; generate with `fg serve-http ... --print-credentials-header`",
                )
            })?)
            .map_err(|()| {
                invalid_field(
                    1,
                    "incarnation_id",
                    "expected 32 lowercase hexadecimal characters; generate the header with `fg serve-http ... --print-credentials-header`",
                )
            })?,
        ),
    };
    if header.next().is_some() {
        return Err(invalid_field(
            1,
            "header",
            "unexpected extra field after incarnation_id; header must contain exactly 4 space-separated fields",
        ));
    }
    if selected != binding {
        return Err(CredentialFailure::WrongRepository);
    }
    let mut entries = Vec::new();
    let mut digests = BTreeSet::new();
    for (idx, line) in lines.enumerate() {
        let line_no = idx + 2;
        if entries.len() == MAX_GRANTS {
            return Err(invalid_field(
                line_no,
                "row",
                format!("exceeds maximum of {MAX_GRANTS} credential rows; remove unused grants"),
            ));
        }
        let mut fields = line.split(' ');
        let digest = lower_hex(fields.next().ok_or_else(|| {
            invalid_field(
                line_no,
                "token_digest",
                "missing token digest; supply the 64 lowercase hexadecimal SHA-256 of the ASCII bearer token (never the plaintext token)",
            )
        })?)
        .map_err(|()| {
            invalid_field(
                line_no,
                "token_digest",
                "expected 64 lowercase hexadecimal characters (SHA-256 of the ASCII bearer token, never the plaintext token); compute with `printf '%s' \"$TOKEN\" | sha256sum`",
            )
        })?;
        let principal = PrincipalId::from_bytes(
            lower_hex(fields.next().ok_or_else(|| {
                invalid_field(
                    line_no,
                    "principal_id",
                    "missing principal ID; supply the 32 lowercase hexadecimal principal ID",
                )
            })?)
            .map_err(|()| {
                invalid_field(
                    line_no,
                    "principal_id",
                    "expected 32 lowercase hexadecimal characters; supply a canonical principal ID",
                )
            })?,
        );
        let mut grant = grant_with_scopes(
            principal,
            fields.next().ok_or_else(|| {
                invalid_field(
                    line_no,
                    "scopes",
                    "missing comma-separated scope list; supply valid scopes such as `read`",
                )
            })?,
            with_canonical_scopes,
            line_no,
        )?;
        if scoped_refs {
            let raw_ref_scope = fields.next().ok_or_else(|| {
                invalid_field(
                    line_no,
                    "ref_write_scope",
                    "missing 4th field; specify `all`, `none`, or comma-separated `exact:<lowercase-hex>` / `prefix:<lowercase-hex>` selectors",
                )
            })?;
            grant.ref_write_scope = RefWriteScope::parse(raw_ref_scope)
                .map_err(|_| {
                    invalid_field(
                        line_no,
                        "ref_write_scope",
                        "invalid ref-write ceiling; specify `all`, `none`, or comma-separated `exact:<lowercase-hex>` / `prefix:<lowercase-hex>` selectors rooted in `refs/` (prefixes must end in `/`)",
                    )
                })?
                .map(Arc::new);
        }
        let mfa_key = if with_mfa_column {
            match fields.next().ok_or_else(|| {
                invalid_field(
                    line_no,
                    "mfa",
                    "missing 5th field; specify `token` or `mfa:<64-lowercase-hex-ed25519-verifying-key>`",
                )
            })? {
                "token" => None,
                other => {
                    let hex_key = other.strip_prefix("mfa:").ok_or_else(|| {
                        invalid_field(
                            line_no,
                            "mfa",
                            "expected `token` or `mfa:<64-lowercase-hex-ed25519-verifying-key>`",
                        )
                    })?;
                    let bytes: [u8; 32] = lower_hex(hex_key).map_err(|()| {
                        invalid_field(
                            line_no,
                            "mfa",
                            "MFA verifying key must be 64 lowercase hexadecimal characters after `mfa:`",
                        )
                    })?;
                    if bytes == [0; 32]
                        || (bytes[0] >= 0xed
                            && bytes[1..31] == [0xff; 30]
                            && (bytes[31] & 0x7f) == 0x7f)
                    {
                        return Err(invalid_field(
                            line_no,
                            "mfa",
                            "MFA verifying key is not a valid canonical Ed25519 public key; supply a valid Ed25519 public key in 64 lowercase hex characters",
                        ));
                    }
                    let key = VerifyingKey::from_bytes(bytes);
                    match verify_dsse_ed25519(&key, MFA_PROOF_PAYLOAD_TYPE, b"", &[0_u8; 64]) {
                        Err(DsseSignatureError::Signature(SignatureError::Invalid)) => Some(key),
                        _ => {
                            return Err(invalid_field(
                                line_no,
                                "mfa",
                                "MFA verifying key is not on the Ed25519 curve; supply a valid Ed25519 public key in 64 lowercase hex characters",
                            ));
                        }
                    }
                }
            }
        } else {
            None
        };
        let expires_at = if with_expiry_column {
            match fields.next().ok_or_else(|| {
                invalid_field(
                    line_no,
                    "expires",
                    "missing 6th field; specify `never` or `expires:<positive-unix-seconds>`",
                )
            })? {
                "never" => None,
                other => {
                    let raw = other.strip_prefix("expires:").ok_or_else(|| {
                        invalid_field(
                            line_no,
                            "expires",
                            "expected `never` or `expires:<positive-unix-seconds>`",
                        )
                    })?;
                    let ts = parse_canonical_u64(raw).map_err(|_| {
                        invalid_field(
                            line_no,
                            "expires",
                            "expiry timestamp must be a canonical positive decimal Unix timestamp without leading zeros",
                        )
                    })?;
                    if ts == 0 {
                        return Err(invalid_field(
                            line_no,
                            "expires",
                            "expiry timestamp must be greater than 0; use `never` for non-expiring grants",
                        ));
                    }
                    Some(ts)
                }
            }
        } else {
            None
        };
        if fields.next().is_some() {
            return Err(invalid_field(
                line_no,
                "row",
                format!(
                    "unexpected extra field(s); this credential file version expects exactly {expected_cols} space-separated fields per row"
                ),
            ));
        }
        if !digests.insert(digest) {
            return Err(invalid_field(
                line_no,
                "token_digest",
                "duplicate token digest already declared on an earlier line; keep only one row per token digest",
            ));
        }
        entries
            .try_reserve(1)
            .map_err(|_| CredentialFailure::Unavailable)?;
        entries.push(Entry {
            digest,
            grant,
            mfa_key,
            expires_at,
        });
    }
    // A header with zero entries is a valid revoke-all configuration.
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_publish_permission_never_grants_git_or_other_source_operations() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let mut value = grant(principal, "receive").unwrap();
        assert!(value.permits_source_publication());
        value.scopes = Scopes(Scope::SourcePublish.mask());
        assert!(value.permits_source_publication());
        assert!(!value.permits_source_branch_creation());
        assert!(!value.permits(Service::UploadPack));
        assert!(!value.permits(Service::ReceivePack));
        assert!(!value.permits_source_read());
        assert!(!value.permits_source_history_read());
        assert!(!value.permits_source_verified_read());
        assert!(!value.permits_source_candidates());
        assert!(!value.permits_pull_diff_read());
        assert!(!value.permits_pull_feedback_read());
        assert!(!value.permits_reviewed_merge());
        assert!(!value.permits_queue_landing());
        assert!(!value.permits_outcomes());
        for mutation in [false, true] {
            assert!(!value.permits_issues(mutation));
            assert!(!value.permits_pulls(mutation));
            assert!(!value.permits_reviews(mutation));
            assert!(!value.permits_protection(mutation));
            assert!(!value.permits_queues(mutation));
            assert!(!value.permits_discussions(mutation));
        }
        for scope in [
            Scope::Read,
            Scope::SourceRead,
            Scope::SourceHistoryRead,
            Scope::SourceCandidates,
            Scope::SourceVerifiedRead,
            Scope::PullsDiffRead,
            Scope::PullsFeedbackRead,
            Scope::SourceBranchCreate,
        ] {
            value.scopes = Scopes(scope.mask());
            assert!(!value.permits_source_publication());
        }
        // A file grant cannot synthesize canonical sponsorship and path scope.
        assert!(Scope::parse("source-publish").is_none());
    }

    #[test]
    fn source_branch_creation_permission_is_independent_of_publication_and_git() {
        let mut value = grant(PrincipalId::from_bytes([7; 16]), "receive").unwrap();
        assert!(value.permits_source_branch_creation());
        value.scopes = Scopes(Scope::SourceBranchCreate.mask());
        assert!(value.permits_source_branch_creation());
        assert!(!value.permits_source_publication());
        assert!(!value.permits(Service::UploadPack));
        assert!(!value.permits(Service::ReceivePack));
        assert!(!value.permits_source_read());
        assert!(!value.permits_source_history_read());
        assert!(!value.permits_source_verified_read());
        assert!(!value.permits_source_candidates());
        assert!(!value.permits_pull_diff_read());
        assert!(!value.permits_pull_feedback_read());
        assert!(!value.permits_outcomes());
        assert!(!value.permits_reviewed_merge());
        assert!(!value.permits_queue_landing());
        for mutation in [false, true] {
            assert!(!value.permits_issues(mutation));
            assert!(!value.permits_pulls(mutation));
            assert!(!value.permits_reviews(mutation));
            assert!(!value.permits_protection(mutation));
            assert!(!value.permits_queues(mutation));
            assert!(!value.permits_discussions(mutation));
        }
        for scope in [
            Scope::Read,
            Scope::SourceRead,
            Scope::SourceHistoryRead,
            Scope::SourceCandidates,
            Scope::SourcePublish,
            Scope::SourceVerifiedRead,
            Scope::PullsDiffRead,
            Scope::PullsFeedbackRead,
        ] {
            value.scopes = Scopes(scope.mask());
            assert!(!value.permits_source_branch_creation());
        }
        assert!(Scope::parse("source-branch-create").is_none());
    }

    #[test]
    fn source_read_permission_does_not_grant_git_or_metadata_services() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let mut value = grant(principal, "read").unwrap();
        assert!(value.permits_source_read());
        assert!(value.permits_source_history_read());
        assert!(value.permits_source_candidates());
        assert!(value.permits(Service::UploadPack));

        value.scopes = Scopes(Scope::SourceRead.mask());
        assert!(value.permits_source_read());
        assert!(!value.permits_source_history_read());
        assert!(!value.permits_source_candidates());
        assert!(!value.permits(Service::UploadPack));
        assert!(!value.permits(Service::ReceivePack));
        for mutation in [false, true] {
            assert!(!value.permits_issues(mutation));
            assert!(!value.permits_pulls(mutation));
            assert!(!value.permits_discussions(mutation));
            assert!(!value.permits_reviews(mutation));
            assert!(!value.permits_protection(mutation));
            assert!(!value.permits_lfs(mutation));
            assert!(!value.permits_queues(mutation));
        }
        assert!(!value.permits_outcomes());
        assert!(!value.permits_reviewed_merge());
        assert!(!value.permits_queue_landing());
        assert!(!value.permits_artifact_read());

        for scopes in ["receive", "issues-read", "pulls-read", "discussions-read"] {
            assert!(!grant(principal, scopes).unwrap().permits_source_read());
            assert!(
                !grant(principal, scopes)
                    .unwrap()
                    .permits_source_history_read()
            );
        }
    }

    #[test]
    fn source_history_permission_never_promotes_current_source_or_other_services() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let mut value = grant(principal, "read").unwrap();
        value.scopes = Scopes(Scope::SourceHistoryRead.mask());
        assert!(value.permits_source_history_read());
        assert!(!value.permits_source_read());
        assert!(!value.permits_source_candidates());
        assert!(!value.permits(Service::UploadPack));
        assert!(!value.permits(Service::ReceivePack));
        for mutation in [false, true] {
            assert!(!value.permits_issues(mutation));
            assert!(!value.permits_pulls(mutation));
            assert!(!value.permits_discussions(mutation));
            assert!(!value.permits_reviews(mutation));
            assert!(!value.permits_protection(mutation));
            assert!(!value.permits_lfs(mutation));
            assert!(!value.permits_queues(mutation));
        }
        assert!(!value.permits_outcomes());
        assert!(!value.permits_reviewed_merge());
        assert!(!value.permits_queue_landing());
        assert!(!value.permits_artifact_read());
    }

    #[test]
    fn source_candidate_permission_never_grants_source_tools_or_publication() {
        let mut value = grant(PrincipalId::from_bytes([7; 16]), "read").unwrap();
        value.scopes = Scopes(Scope::SourceCandidates.mask());
        assert!(value.permits_source_candidates());
        assert!(!value.permits_source_read());
        assert!(!value.permits_source_history_read());
        assert!(!value.permits(Service::UploadPack));
        assert!(!value.permits(Service::ReceivePack));
        for mutation in [false, true] {
            assert!(!value.permits_issues(mutation));
            assert!(!value.permits_pulls(mutation));
            assert!(!value.permits_reviews(mutation));
            assert!(!value.permits_protection(mutation));
            assert!(!value.permits_queues(mutation));
        }
        assert!(!value.permits_reviewed_merge());
        assert!(!value.permits_queue_landing());
        assert!(Scope::parse("source-candidates").is_none());
    }

    #[test]
    fn discussion_scopes_are_independent_and_keep_canonical_credential_order() {
        let principal = PrincipalId::from_bytes([7; 16]);
        for scopes in [
            "read",
            "receive",
            "issues-read,issues-write",
            "pulls-read,pulls-write",
        ] {
            let value = grant(principal, scopes).unwrap();
            assert!(!value.permits_discussions(false));
            assert!(!value.permits_discussions(true));
        }
        for (scopes, read, write) in [
            ("discussions-read", true, false),
            ("discussions-write", false, true),
            ("discussions-read,discussions-write", true, true),
        ] {
            let value = grant(principal, scopes).unwrap();
            assert_eq!(value.permits_discussions(false), read);
            assert_eq!(value.permits_discussions(true), write);
            assert!(!value.permits_issues(false));
            assert!(!value.permits_issues(true));
            assert!(!value.permits(Service::ReceivePack));
        }
        assert!(
            grant(
                principal,
                "notifications-write,discussions-read,discussions-write"
            )
            .is_ok()
        );
        for scopes in [
            "discussions-write,discussions-read",
            "discussions-read,discussions-read",
            "discussions-read,issues-write",
            "discussion-read",
        ] {
            assert!(grant(principal, scopes).is_err(), "{scopes}");
        }
    }
    #[test]
    fn pull_notification_disclosure_requires_both_content_scopes() {
        use fgit_forge::event::notification::NotificationTargetKind as Kind;
        let principal = PrincipalId::from_bytes([7; 16]);
        for (scopes, read, write) in [
            ("pulls-read", false, false),
            ("reviews-read", false, false),
            ("notifications-write", false, false),
            ("pulls-read,notifications-write", false, false),
            ("reviews-read,notifications-write", false, false),
            (
                "pulls-write,reviews-write,notifications-write",
                false,
                false,
            ),
            ("pulls-read,reviews-read", true, false),
            ("pulls-read,reviews-read,notifications-write", true, true),
        ] {
            let selected = grant(principal, scopes).unwrap();
            assert_eq!(
                selected.permits_notifications_for(Kind::PullRequest, false),
                read,
                "{scopes}"
            );
            assert_eq!(
                selected.permits_notifications_for(Kind::PullRequest, true),
                write,
                "{scopes}"
            );
            assert!(!selected.permits_notifications_for(Kind::Issue, false));
            assert!(!selected.permits_notifications_for(Kind::Discussion, false));
        }
    }

    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn binding() -> Binding {
        Binding {
            tenant: TenantId::from_bytes([1; 16]),
            repository: RepositoryId::from_bytes([2; 16]),
            incarnation: RepositoryIncarnationId::from_bytes([3; 16]),
        }
    }
    fn header() -> String {
        let b = binding();
        format!("{HEADER} {} {} {}\n", b.tenant, b.repository, b.incarnation)
    }
    fn row(token: &str, principal: u8, scope: &str) -> String {
        let digest: String = sha256_digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!(
            "{digest} {} {scope}\n",
            PrincipalId::from_bytes([principal; 16])
        )
    }
    fn private_write(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    fn scoped_header() -> String {
        header().replacen(HEADER, HEADER_V2, 1)
    }
    fn scoped_row(token: &str, scope: &str, references: &str) -> String {
        let legacy = row(token, 4, scope);
        format!("{} {references}\n", legacy.trim_end())
    }
    fn selected_session(grant: &Grant) -> AuthenticatedReceiveSession {
        let LoopbackReceiveSession::Authenticated(session) =
            grant.session(IdempotencyKey::new(b"stable-retry-key".to_vec()).unwrap())
        else {
            panic!("credential must supply authentication");
        };
        session
    }

    #[test]
    fn v2_ref_ceiling_is_explicit_and_independent_from_service_permissions() {
        let token = "a".repeat(64);
        let reference = fgit_types::RefName::try_new(b"refs/heads/main").unwrap();
        for field in ["all", "none", "exact:726566732f68656164732f6d61696e"] {
            let text = scoped_header() + &scoped_row(&token, "read,receive,issues-write", field);
            let entries = parse(text.as_bytes(), binding()).unwrap();
            let selected = &entries[0].grant;
            assert!(selected.permits(Service::UploadPack));
            assert!(selected.permits(Service::ReceivePack));
            assert!(selected.permits_issues(true));
            assert!(!selected.permits_reviewed_merge());
            let session = selected_session(selected);
            assert_eq!(session.principal_id(), PrincipalId::from_bytes([4; 16]));
            assert_eq!(
                session.client_idempotency_key().as_bytes(),
                b"stable-retry-key"
            );
            assert_eq!(session.permits_ref_write(&reference), field != "none");
            assert_eq!(
                session.permits_ref_write_bytes(b"refs/heads/elsewhere"),
                field == "all"
            );
        }
        let legacy = parse(
            (header() + &row(&token, 4, "receive")).as_bytes(),
            binding(),
        )
        .unwrap();
        assert!(selected_session(&legacy[0].grant).permits_ref_write(&reference));
        // A matching selector never manufactures receive/merge or read access.
        let read_only = parse(
            (scoped_header() + &scoped_row(&token, "issues-write", "all")).as_bytes(),
            binding(),
        )
        .unwrap();
        assert!(!read_only[0].grant.permits(Service::UploadPack));
        assert!(!read_only[0].grant.permits(Service::ReceivePack));
        assert!(!read_only[0].grant.permits_reviewed_merge());
    }

    #[test]
    fn malformed_v2_ref_fields_refuse_the_complete_table_without_legacy_fallback() {
        let token = "a".repeat(64);
        let first = scoped_row(&token, "receive", "all");
        for bad in [
            scoped_row(&"b".repeat(64), "receive", ""),
            row(&"b".repeat(64), 4, "receive"),
            scoped_row(&"b".repeat(64), "receive", "all extra"),
            scoped_row(
                &"b".repeat(64),
                "receive",
                "prefix:726566732f68656164732f6167656e74",
            ),
            scoped_row(&"b".repeat(64), "receive", "exact:48454144"),
        ] {
            assert!(matches!(
                parse((scoped_header() + &first + &bad).as_bytes(), binding()),
                Err(CredentialFailure::InvalidFile(_))
            ));
        }
        assert!(matches!(
            parse((header() + &first).as_bytes(), binding()),
            Err(CredentialFailure::InvalidFile(_))
        ));
        assert!(
            parse(scoped_header().as_bytes(), binding())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn v2_atomic_reload_narrows_future_sessions_and_revokes_without_changing_identity() {
        let path = std::env::temp_dir().join(format!(
            "fg-http-scoped-grants-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let source = CredentialSource::File {
            path: path.clone(),
            binding: binding(),
        };
        let token = "a".repeat(64);
        let authorization = format!("Bearer {token}");
        private_write(
            &path,
            (scoped_header() + &scoped_row(&token, "read,receive,outcomes-read", "all")).as_bytes(),
        );
        let original = selected_session(&source.authenticate(Some(&authorization)).unwrap());
        let replacement = path.with_extension("replacement");
        private_write(
            &replacement,
            (scoped_header() + &scoped_row(&token, "read,receive,outcomes-read", "none"))
                .as_bytes(),
        );
        fs::rename(&replacement, &path).unwrap();
        let narrowed = source.authenticate(Some(&authorization)).unwrap();
        let current = selected_session(&narrowed);
        assert_eq!(current.principal_id(), original.principal_id());
        assert_eq!(
            current.client_idempotency_key(),
            original.client_idempotency_key()
        );
        assert!(original.permits_ref_write_bytes(b"refs/heads/main"));
        assert!(!current.permits_ref_write_bytes(b"refs/heads/main"));
        assert!(narrowed.permits(Service::UploadPack) && narrowed.permits_outcomes());
        private_write(&replacement, b"broken replacement");
        fs::rename(&replacement, &path).unwrap();
        assert!(matches!(
            source.authenticate(Some(&authorization)),
            Err(CredentialFailure::InvalidFile(_))
        ));
        private_write(&replacement, scoped_header().as_bytes());
        fs::rename(&replacement, &path).unwrap();
        assert!(matches!(
            source.authenticate(Some(&authorization)),
            Err(CredentialFailure::UnknownCredential)
        ));
        fs::remove_file(path).unwrap();
    }
    fn basic(user_pass: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut encoded = String::from("Basic ");
        for chunk in user_pass.chunks(3) {
            let first = chunk[0];
            let second = chunk.get(1).copied().unwrap_or(0);
            let third = chunk.get(2).copied().unwrap_or(0);
            encoded.push(char::from(ALPHABET[usize::from(first >> 2)]));
            encoded.push(char::from(
                ALPHABET[usize::from(((first & 3) << 4) | (second >> 4))],
            ));
            encoded.push(if chunk.len() > 1 {
                char::from(ALPHABET[usize::from(((second & 15) << 2) | (third >> 6))])
            } else {
                '='
            });
            encoded.push(if chunk.len() > 2 {
                char::from(ALPHABET[usize::from(third & 63)])
            } else {
                '='
            });
        }
        encoded
    }

    #[test]
    fn queue_scopes_are_independent_and_preserve_all_existing_scope_meanings() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let old = "read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write,reviews-read,reviews-write,merges-write,protection-read,protection-write,lfs-read,lfs-write,artifact-read";
        let legacy = grant(principal, old).unwrap();
        assert!(!legacy.permits_queues(false) && !legacy.permits_queues(true));
        assert!(!legacy.permits_queue_landing());
        for (scope, read, write) in [
            ("queues-read", true, false),
            ("queues-write", false, true),
            ("queues-read,queues-write", true, true),
        ] {
            let selected = grant(principal, scope).unwrap();
            assert_eq!(selected.permits_queues(false), read);
            assert_eq!(selected.permits_queues(true), write);
            assert_eq!(
                selected_session(&selected).authentication(),
                AdmissionAuthentication::HttpToken
            );
            assert!(
                !selected.permits(Service::UploadPack) && !selected.permits(Service::ReceivePack)
            );
            assert!(!selected.permits_issues(false) && !selected.permits_issues(true));
            assert!(!selected.permits_pulls(false) && !selected.permits_pulls(true));
            assert!(!selected.permits_reviews(false) && !selected.permits_reviews(true));
            assert!(!selected.permits_protection(false) && !selected.permits_protection(true));
            assert!(!selected.permits_lfs(false) && !selected.permits_lfs(true));
            assert!(!selected.permits_outcomes() && !selected.permits_reviewed_merge());
            assert!(!selected.permits_artifact_read());
            assert!(!selected.permits_queue_landing());
        }
        let all = grant(principal, &format!("{old},queues-read,queues-write")).unwrap();
        assert!(all.permits_queues(false) && all.permits_queues(true));
        assert!(all.permits(Service::UploadPack) && all.permits(Service::ReceivePack));
        assert!(all.permits_artifact_read());
        for invalid in [
            "queues-write,queues-read",
            "queues-read,queues-read",
            "queues-write,read",
            "queue-write",
            "queue-land",
            "queues-land,queues-write",
            "queues-land,queues-land",
        ] {
            assert!(matches!(
                grant(principal, invalid),
                Err(CredentialFailure::InvalidFile(_))
            ));
        }
        let token = "a".repeat(64);
        let source = CredentialSource::Static {
            digest: sha256_digest(token.as_bytes()),
            principal,
        };
        let static_grant = source
            .authenticate(Some(&format!("Bearer {token}")))
            .unwrap();
        assert!(!static_grant.permits_queues(false) && !static_grant.permits_queues(true));
        assert!(!static_grant.permits_queue_landing());
        let landing = grant(principal, "queues-land").unwrap();
        assert!(landing.permits_queue_landing());
        assert!(!landing.permits_queues(false) && !landing.permits_queues(true));
        assert!(!landing.permits(Service::UploadPack) && !landing.permits(Service::ReceivePack));
        assert!(!landing.permits_pulls(false) && !landing.permits_pulls(true));
        assert!(!landing.permits_reviews(false) && !landing.permits_reviews(true));
        assert!(!landing.permits_protection(false) && !landing.permits_protection(true));
        assert!(!landing.permits_outcomes() && !landing.permits_reviewed_merge());
        assert!(!landing.permits_issues(false) && !landing.permits_issues(true));
        assert!(!landing.permits_lfs(false) && !landing.permits_lfs(true));
        assert!(!landing.permits_artifact_read());
        assert_eq!(
            selected_session(&landing).authentication(),
            AdmissionAuthentication::HttpToken
        );
        assert!(
            grant(
                principal,
                &format!("{old},queues-read,queues-write,queues-land")
            )
            .unwrap()
            .permits_queue_landing()
        );
    }

    #[test]
    fn artifact_reads_require_their_own_scope_without_widening_existing_grants() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let old_scopes = "read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write,reviews-read,reviews-write,merges-write,protection-read,protection-write,lfs-read,lfs-write";
        assert!(
            !grant(principal, old_scopes)
                .unwrap()
                .permits_artifact_read()
        );
        let selected = grant(principal, "artifact-read").unwrap();
        assert!(selected.permits_artifact_read());
        assert_eq!(selected.principal, principal);
        assert!(!selected.permits(Service::UploadPack) && !selected.permits(Service::ReceivePack));
        assert!(!selected.permits_issues(false) && !selected.permits_issues(true));
        assert!(!selected.permits_pulls(false) && !selected.permits_pulls(true));
        assert!(!selected.permits_reviews(false) && !selected.permits_reviews(true));
        assert!(!selected.permits_protection(false) && !selected.permits_protection(true));
        assert!(!selected.permits_outcomes() && !selected.permits_reviewed_merge());
        assert!(!selected.permits_lfs(false) && !selected.permits_lfs(true));
        assert!(
            grant(principal, &format!("{old_scopes},artifact-read"))
                .unwrap()
                .permits_artifact_read()
        );
        for invalid in [
            "artifact-read,artifact-read",
            "artifact-read,read",
            "artifact-write",
            "artifacts-read",
        ] {
            assert!(matches!(
                grant(principal, invalid),
                Err(CredentialFailure::InvalidFile(_))
            ));
        }
        let token = "a".repeat(64);
        let source = CredentialSource::Static {
            digest: sha256_digest(token.as_bytes()),
            principal,
        };
        assert!(
            !source
                .authenticate(Some(&format!("Bearer {token}")))
                .unwrap()
                .permits_artifact_read()
        );
    }

    #[test]
    fn basic_decoder_matches_rfc_vectors_and_checks_all_padding_forms() {
        let mut output = [0; MAX_BASIC_BYTES];
        for (encoded, decoded) in [
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE=", "fooba"),
            ("Zm9vYmFy", "foobar"),
            ("QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "Aladdin:open sesame"),
        ] {
            let length = decode_basic(encoded.as_bytes(), &mut output).unwrap();
            assert_eq!(&output[..length], decoded.as_bytes());
        }
        for invalid in [
            "",
            "Zg",
            "Zg=",
            "Zg===",
            "Zh==",
            "Zm9=",
            "Zg==AAAA",
            "Zm=8",
            "=m9v",
            "Zm9v\n",
            "Zm9v YmFy",
            "____",
            "----",
            "====",
        ] {
            assert!(decode_basic(invalid.as_bytes(), &mut output).is_none());
        }
        // Exercise every byte value and every possible final-quantum length.
        for length in 1..=MAX_BASIC_BYTES {
            let original: Vec<u8> = (0..length).map(|index| index.to_le_bytes()[0]).collect();
            let encoded = basic(&original);
            let size = decode_basic(&encoded.as_bytes()[6..], &mut output).unwrap();
            assert_eq!(&output[..size], original);
        }
        assert!(
            decode_basic(
                &basic(&vec![b'x'; MAX_BASIC_BYTES + 1]).as_bytes()[6..],
                &mut output
            )
            .is_none()
        );
    }

    #[test]
    fn basic_and_bearer_select_the_same_token_not_the_supplied_username() {
        let token = "a".repeat(64);
        let principal = PrincipalId::from_bytes([7; 16]);
        let source = CredentialSource::Static {
            digest: sha256_digest(token.as_bytes()),
            principal,
        };
        for username in [
            "git".to_owned(),
            "admin".to_owned(),
            PrincipalId::from_bytes([9; 16]).to_string(),
            "u".repeat(MAX_BASIC_USERNAME_BYTES),
            "utilisateur-é".to_owned(),
        ] {
            let authorization = basic(format!("{username}:{token}").as_bytes());
            let selected = source.authenticate(Some(&authorization)).unwrap();
            assert_eq!(selected.principal, principal);
            assert_eq!(
                selected_session(&selected).authentication(),
                AdmissionAuthentication::HttpToken,
            );
            assert!(
                selected.permits(Service::UploadPack) && selected.permits(Service::ReceivePack)
            );
            assert!(!selected.permits_issues(false) && !selected.permits_issues(true));
            assert!(!selected.permits_pulls(false) && !selected.permits_pulls(true));
            assert!(!selected.permits_reviews(false) && !selected.permits_reviews(true));
            assert!(!selected.permits_outcomes() && !selected.permits_reviewed_merge());
            assert_eq!(
                credential_digest(Some(&authorization)),
                credential_digest(Some(&format!("bEaReR {token}")))
            );
            assert!(
                source
                    .authenticate(Some(&authorization.replacen("Basic", "bAsIc", 1)))
                    .is_ok()
            );
        }
        for user_pass in [
            format!(":{token}"),
            format!("{}:{token}", "u".repeat(MAX_BASIC_USERNAME_BYTES + 1)),
            format!("user\n:{token}"),
            format!("user\0:{token}"),
            format!("user\u{7f}:{token}"),
            token.clone(),
            format!("user:{}", "b".repeat(64)),
        ] {
            assert!(matches!(
                source.authenticate(Some(&basic(user_pass.as_bytes()))),
                Err(CredentialFailure::UnknownCredential)
            ));
        }
        for malformed_user_pass in [
            format!("user:{token}:extra"),
            format!("user:{}", "a".repeat(63)),
            format!("user:{}", "A".repeat(64)),
        ] {
            assert!(matches!(
                source.authenticate(Some(&basic(malformed_user_pass.as_bytes()))),
                Err(CredentialFailure::MalformedTokenFormat)
            ));
        }
        assert!(matches!(
            source.authenticate(Some(&basic(&[0xff, b':', b'a']))),
            Err(CredentialFailure::UnknownCredential)
        ));
        for authorization in [
            None,
            Some(""),
            Some("Basic"),
            Some("Digest token"),
            Some("Basic  Zg=="),
        ] {
            assert!(matches!(
                source.authenticate(authorization),
                Err(CredentialFailure::UnknownCredential)
            ));
        }
        assert!(matches!(
            source.authenticate(Some("Bearer invalid")),
            Err(CredentialFailure::MalformedTokenFormat)
        ));
    }

    #[test]
    fn basic_file_grants_preserve_scopes_rotation_revocation_and_incarnation_binding() {
        let path = std::env::temp_dir().join(format!(
            "fg-http-basic-grants-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let source = CredentialSource::File {
            path: path.clone(),
            binding: binding(),
        };
        let first = basic(format!("admin:{}", "a".repeat(64)).as_bytes());
        let rotated = basic(format!("other:{}", "b".repeat(64)).as_bytes());
        private_write(
            &path,
            (header() + &row(&"a".repeat(64), 4, "read")).as_bytes(),
        );
        let selected = source.authenticate(Some(&first)).unwrap();
        assert_eq!(selected.principal, PrincipalId::from_bytes([4; 16]));
        assert!(selected.permits(Service::UploadPack));
        assert!(!selected.permits(Service::ReceivePack) && !selected.permits_reviewed_merge());
        let mut foreign = binding();
        foreign.incarnation = RepositoryIncarnationId::from_bytes([9; 16]);
        assert!(matches!(
            CredentialSource::File {
                path: path.clone(),
                binding: foreign
            }
            .authenticate(Some(&first)),
            Err(CredentialFailure::WrongRepository)
        ));
        private_write(
            &path,
            (header() + &row(&"b".repeat(64), 4, "outcomes-read")).as_bytes(),
        );
        assert!(matches!(
            source.authenticate(Some(&first)),
            Err(CredentialFailure::UnknownCredential)
        ));
        let recovery = source.authenticate(Some(&rotated)).unwrap();
        assert_eq!(recovery.principal, selected.principal);
        assert!(recovery.permits_outcomes());
        assert!(!recovery.permits(Service::UploadPack) && !recovery.permits(Service::ReceivePack));
        private_write(&path, b"malformed");
        assert!(matches!(
            source.authenticate(Some(&rotated)),
            Err(CredentialFailure::InvalidFile(_))
        ));
        private_write(&path, header().as_bytes());
        assert!(matches!(
            source.authenticate(Some(&rotated)),
            Err(CredentialFailure::UnknownCredential)
        ));
        fs::remove_file(path).unwrap();
        assert!(matches!(
            source.authenticate(Some(&rotated)),
            Err(CredentialFailure::Unavailable)
        ));
    }

    #[test]
    fn scopes_are_explicit_and_receive_does_not_imply_fetch() {
        let text = header()
            + &row(&"a".repeat(64), 4, "read")
            + &row(&"b".repeat(64), 5, "receive")
            + &row(&"c".repeat(64), 6, "read,receive");
        let entries = parse(text.as_bytes(), binding()).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].grant.permits(Service::UploadPack));
        assert!(!entries[0].grant.permits(Service::ReceivePack));
        assert!(!entries[1].grant.permits(Service::UploadPack));
        assert!(entries[1].grant.permits(Service::ReceivePack));
        assert!(entries[2].grant.permits(Service::UploadPack));
        assert!(entries[2].grant.permits(Service::ReceivePack));
        assert_ne!(entries[0].grant.principal, entries[1].grant.principal);
        for entry in entries {
            assert!(!entry.grant.permits_issues(false));
            assert!(!entry.grant.permits_issues(true));
            assert!(!entry.grant.permits_outcomes());
        }
    }
    #[test]
    fn every_named_scope_grants_only_its_own_service_operation() {
        let names = [
            "read",
            "receive",
            "issues-read",
            "issues-write",
            "outcomes-read",
            "pulls-read",
            "pulls-write",
            "reviews-read",
            "reviews-write",
            "merges-write",
            "protection-read",
            "protection-write",
            "lfs-read",
            "lfs-write",
            "artifact-read",
        ];
        let principal = PrincipalId::from_bytes([7; 16]);
        for (index, name) in names.iter().enumerate() {
            let selected = grant(principal, name).unwrap();
            let observed = [
                selected.permits(Service::UploadPack),
                selected.permits(Service::ReceivePack),
                selected.permits_issues(false),
                selected.permits_issues(true),
                selected.permits_outcomes(),
                selected.permits_pulls(false),
                selected.permits_pulls(true),
                selected.permits_reviews(false),
                selected.permits_reviews(true),
                selected.permits_reviewed_merge(),
                selected.permits_protection(false),
                selected.permits_protection(true),
                selected.permits_lfs(false),
                selected.permits_lfs(true),
                selected.permits_artifact_read(),
            ];
            let mut expected = [false; 15];
            expected[index] = true;
            assert_eq!(
                observed, expected,
                "scope {name} must not imply another grant"
            );
            assert!(matches!(
                grant(principal, &format!("{name},{name}")),
                Err(CredentialFailure::InvalidFile(_))
            ));
        }
        assert!(grant(principal, &names.join(",")).is_ok());
        let mut reversed = names;
        reversed.reverse();
        assert!(matches!(
            grant(principal, &reversed.join(",")),
            Err(CredentialFailure::InvalidFile(_))
        ));
    }

    #[test]
    fn lfs_grants_are_independent_and_never_implicit() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let read = grant(principal, "lfs-read").unwrap();
        assert!(read.permits_lfs(false));
        assert!(!read.permits_lfs(true));
        let write = grant(principal, "lfs-write").unwrap();
        assert!(!write.permits_lfs(false));
        assert!(write.permits_lfs(true));
        let both = grant(principal, "lfs-read,lfs-write").unwrap();
        assert!(both.permits_lfs(false) && both.permits_lfs(true));
        for selected in [read, write, both] {
            assert!(!selected.permits(Service::UploadPack));
            assert!(!selected.permits(Service::ReceivePack));
            assert!(!selected.permits_reviewed_merge());
            assert!(!selected.permits_protection(true));
        }
        for scopes in ["read", "receive", "read,receive", "protection-write"] {
            let selected = grant(principal, scopes).unwrap();
            assert!(!selected.permits_lfs(false) && !selected.permits_lfs(true));
        }
        for scopes in ["lfs-write,lfs-read", "lfs-read,lfs-read", "lfs-read,read"] {
            assert!(grant(principal, scopes).is_err());
        }
        let token = "a".repeat(64);
        let selected = CredentialSource::Static {
            digest: sha256_digest(token.as_bytes()),
            principal,
        }
        .authenticate(Some(&format!("Bearer {token}")))
        .unwrap();
        assert!(!selected.permits_lfs(false) && !selected.permits_lfs(true));
    }
    #[test]
    fn issue_grants_never_imply_git_or_each_other() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let read = grant(principal, "issues-read").unwrap();
        let write = grant(principal, "issues-write").unwrap();
        assert!(read.permits_issues(false));
        assert!(!read.permits_issues(true));
        assert!(write.permits_issues(true));
        assert!(!write.permits_issues(false));
        for grant in [read, write] {
            assert!(!grant.permits(Service::UploadPack));
            assert!(!grant.permits(Service::ReceivePack));
            assert!(!grant.permits_outcomes());
        }
        assert!(
            grant(principal, "issues-read,issues-write")
                .unwrap()
                .permits_issues(true)
        );
        assert!(grant(principal, "issues-write,read").is_err());
        assert!(grant(principal, "issues-read,issues-read").is_err());
        let token = "a".repeat(64);
        let source = CredentialSource::Static {
            digest: sha256_digest(token.as_bytes()),
            principal,
        };
        let legacy = source
            .authenticate(Some(&format!("Bearer {token}")))
            .unwrap();
        assert!(!legacy.permits_issues(false) && !legacy.permits_issues(true));
        assert!(!legacy.permits_outcomes());
    }
    #[test]
    fn recovery_scope_can_survive_write_withdrawal_without_restoring_other_access() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let recovery = grant(principal, "outcomes-read").unwrap();
        assert!(recovery.permits_outcomes());
        assert!(!recovery.permits(Service::UploadPack));
        assert!(!recovery.permits(Service::ReceivePack));
        assert!(!recovery.permits_issues(false));
        assert!(!recovery.permits_issues(true));
        let full = grant(
            principal,
            "read,receive,issues-read,issues-write,outcomes-read",
        )
        .unwrap();
        assert!(full.permits_outcomes() && full.permits_issues(true));
        assert!(grant(principal, "outcomes-read,read").is_err());
        assert!(grant(principal, "outcomes-read,outcomes-read").is_err());
    }
    #[test]
    fn pull_request_scopes_do_not_imply_each_other_or_any_existing_service() {
        let principal = PrincipalId::from_bytes([7; 16]);
        for scope in [
            "read",
            "receive",
            "issues-read",
            "issues-write",
            "outcomes-read",
        ] {
            let old = grant(principal, scope).unwrap();
            assert!(!old.permits_pulls(false) && !old.permits_pulls(true));
        }
        for (scope, write) in [("pulls-read", false), ("pulls-write", true)] {
            let selected = grant(principal, scope).unwrap();
            assert!(selected.permits_pulls(write));
            assert!(!selected.permits_pulls(!write));
            assert!(
                !selected.permits(Service::UploadPack) && !selected.permits(Service::ReceivePack)
            );
            assert!(!selected.permits_issues(false) && !selected.permits_issues(true));
            assert!(!selected.permits_outcomes());
        }
        assert!(grant(principal, "outcomes-read,pulls-read,pulls-write").is_ok());
        for scopes in [
            "pulls-write,pulls-read",
            "pulls-read,pulls-read",
            "pulls-read,read",
            "pulls-merge",
        ] {
            assert!(grant(principal, scopes).is_err());
        }
        let token = "a".repeat(64);
        let source = CredentialSource::Static {
            digest: sha256_digest(token.as_bytes()),
            principal,
        };
        let legacy = source
            .authenticate(Some(&format!("Bearer {token}")))
            .unwrap();
        assert!(!legacy.permits_pulls(false) && !legacy.permits_pulls(true));
    }
    #[test]
    fn review_and_merge_grants_are_independent_of_each_other_and_all_old_scopes() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let old = grant(
            principal,
            "read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write",
        )
        .unwrap();
        assert!(
            !old.permits_reviews(false)
                && !old.permits_reviews(true)
                && !old.permits_reviewed_merge()
        );
        for scope in ["reviews-read", "reviews-write", "merges-write"] {
            let selected = grant(principal, scope).unwrap();
            assert_eq!(selected.permits_reviews(false), scope == "reviews-read");
            assert_eq!(selected.permits_reviews(true), scope == "reviews-write");
            assert_eq!(selected.permits_reviewed_merge(), scope == "merges-write");
            assert!(!selected.permits_pulls(false) && !selected.permits_pulls(true));
            assert!(
                !selected.permits(Service::UploadPack) && !selected.permits(Service::ReceivePack)
            );
            assert!(
                !selected.permits_issues(false)
                    && !selected.permits_issues(true)
                    && !selected.permits_outcomes()
            );
        }
        assert!(grant(principal, "reviews-read,reviews-write,merges-write").is_ok());
        assert!(grant(principal, "merges-write,reviews-write").is_err());
        assert!(grant(principal, "reviews-read,reviews-read").is_err());
        let token = "a".repeat(64);
        let legacy = CredentialSource::Static {
            digest: sha256_digest(token.as_bytes()),
            principal,
        }
        .authenticate(Some(&format!("Bearer {token}")))
        .unwrap();
        assert!(
            !legacy.permits_reviews(false)
                && !legacy.permits_reviews(true)
                && !legacy.permits_reviewed_merge()
        );
    }
    #[test]
    fn protection_grants_are_explicit_independent_and_do_not_grant_other_services() {
        let principal = PrincipalId::from_bytes([7; 16]);
        let old = grant(
            principal,
            "read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write,reviews-read,reviews-write,merges-write",
        )
        .unwrap();
        assert!(!old.permits_protection(false) && !old.permits_protection(true));
        for (scope, mutation) in [("protection-read", false), ("protection-write", true)] {
            let selected = grant(principal, scope).unwrap();
            assert!(selected.permits_protection(mutation));
            assert!(!selected.permits_protection(!mutation));
            assert!(
                !selected.permits(Service::UploadPack) && !selected.permits(Service::ReceivePack)
            );
            assert!(!selected.permits_issues(false) && !selected.permits_issues(true));
            assert!(!selected.permits_pulls(false) && !selected.permits_pulls(true));
            assert!(!selected.permits_reviews(false) && !selected.permits_reviews(true));
            assert!(!selected.permits_outcomes() && !selected.permits_reviewed_merge());
        }
        let both = grant(principal, "protection-read,protection-write").unwrap();
        assert!(both.permits_protection(false) && both.permits_protection(true));
        assert!(grant(principal, "merges-write,protection-read,protection-write").is_ok());
        for scopes in [
            "protection-write,protection-read",
            "protection-read,protection-read",
            "protection-write,protection-write",
            "protection-read,read",
            "protection",
        ] {
            assert!(grant(principal, scopes).is_err());
        }
        let token = "a".repeat(64);
        let legacy = CredentialSource::Static {
            digest: sha256_digest(token.as_bytes()),
            principal,
        }
        .authenticate(Some(&format!("Bearer {token}")))
        .unwrap();
        assert!(!legacy.permits_protection(false) && !legacy.permits_protection(true));
    }
    #[test]
    fn default_branch_grant_is_independent_and_never_widens_ref_scoped_credentials() {
        let principal = PrincipalId::from_bytes([7; 16]);
        for old in [
            "read",
            "receive",
            "protection-write",
            "merges-write",
            "outcomes-read",
        ] {
            assert!(
                !grant(principal, old)
                    .unwrap()
                    .permits_default_branch_write()
            );
        }
        let selected = grant(principal, "default-branch-write").unwrap();
        assert!(selected.permits_default_branch_write());
        assert!(!selected.permits_source_read() && !selected.permits_outcomes());
        assert!(!selected.permits(Service::ReceivePack) && !selected.permits_protection(true));
        assert!(grant(principal, "read,outcomes-read,default-branch-write").is_ok());
        assert!(grant(principal, "default-branch-write,read").is_err());
        assert!(grant(principal, "default-branch-write,default-branch-write").is_err());
        for references in ["all", "none", "exact:726566732f68656164732f6d61696e"] {
            let text =
                scoped_header() + &scoped_row(&"a".repeat(64), "default-branch-write", references);
            let entries = parse(text.as_bytes(), binding()).unwrap();
            assert_eq!(
                entries[0].grant.permits_default_branch_write(),
                references == "all"
            );
        }
    }

    #[test]
    fn duplicate_tokens_bad_scopes_and_foreign_bindings_fail_closed() {
        let row = row(&"a".repeat(64), 4, "read");
        for text in [
            header() + &row + &row,
            header() + &row.replace(" read", " write"),
            header() + &row.replace(" read", " read,read"),
            header() + "\n",
            String::new(),
        ] {
            assert!(parse(text.as_bytes(), binding()).is_err());
        }
        let mut foreign = binding();
        foreign.incarnation = RepositoryIncarnationId::from_bytes([9; 16]);
        assert!(matches!(
            parse((header() + &row).as_bytes(), foreign),
            Err(CredentialFailure::WrongRepository)
        ));
        assert!(parse(header().as_bytes(), binding()).unwrap().is_empty());
        assert!(parse(&vec![b'x'; MAX_FILE_BYTES + 1], binding()).is_err());
    }
    #[test]
    fn grants_reload_for_rotation_revocation_and_invalid_configuration() {
        let path = std::env::temp_dir().join(format!(
            "fg-http-grants-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let source = CredentialSource::File {
            path: path.clone(),
            binding: binding(),
        };
        let first = format!("Bearer {}", "a".repeat(64));
        let rotated = format!("Bearer {}", "b".repeat(64));
        private_write(
            &path,
            (header() + &row(&"a".repeat(64), 4, "receive")).as_bytes(),
        );
        let principal = source.authenticate(Some(&first)).unwrap().principal;
        private_write(
            &path,
            (header() + &row(&"b".repeat(64), 4, "receive")).as_bytes(),
        );
        assert!(matches!(
            source.authenticate(Some(&first)),
            Err(CredentialFailure::UnknownCredential)
        ));
        assert_eq!(
            source.authenticate(Some(&rotated)).unwrap().principal,
            principal
        );
        private_write(&path, b"malformed");
        assert!(matches!(
            source.authenticate(Some(&rotated)),
            Err(CredentialFailure::InvalidFile(_))
        ));
        private_write(&path, header().as_bytes());
        assert!(matches!(
            source.authenticate(Some(&rotated)),
            Err(CredentialFailure::UnknownCredential)
        ));
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            source.authenticate(Some(&rotated)),
            Err(CredentialFailure::Unavailable)
        ));
    }
    #[cfg(unix)]
    #[test]
    fn public_files_and_symlinks_are_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let path = std::env::temp_dir().join(format!(
            "fg-http-grant-perms-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_write(&path, header().as_bytes());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load(&path, binding()),
            Err(CredentialFailure::UnsafeFile)
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = path.with_extension("link");
        symlink(&path, &link).unwrap();
        assert!(matches!(
            load(&link, binding()),
            Err(CredentialFailure::UnsafeFile)
        ));
        fs::remove_file(link).unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn v3_credentials_verify_ed25519_mfa_proofs_and_fail_closed_on_missing_or_forged_proofs() {
        let b = binding();
        let principal = PrincipalId::from_bytes([0x77; 16]);
        let token = "a".repeat(64);
        let other_token = "b".repeat(64);
        let token_hash = sha256_digest(token.as_bytes());
        let other_hash = sha256_digest(other_token.as_bytes());
        let signing = DsseEd25519SigningKey::from_seed([0x42; 32]);
        let wrong_signing = DsseEd25519SigningKey::from_seed([0x99; 32]);
        let pub_hex: String = signing
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let hex32 = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let table = format!(
            "{HEADER_V3} {} {} {}\n{} {} read,receive,merges-write all mfa:{pub_hex}\n{} {} read,receive all token\n",
            b.tenant,
            b.repository,
            b.incarnation,
            hex32(&token_hash),
            principal,
            hex32(&other_hash),
            principal,
        );
        let path = std::env::temp_dir().join(format!(
            "fg-http-mfa-v3-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_write(&path, table.as_bytes());
        let source = CredentialSource::File {
            path: path.clone(),
            binding: b,
        };
        let auth = format!("Bearer {token}");
        let token_only_auth = format!("Bearer {other_token}");

        // Without MFA header, even an MFA-enrolled credential stays SingleFactor HttpToken.
        let without_mfa = source
            .authenticate_with_mfa_at(Some(&auth), None, 1_750_000_050)
            .unwrap();
        assert_eq!(
            without_mfa.authentication,
            AdmissionAuthentication::HttpToken
        );

        // Live Ed25519 MFA proof elevates to HttpMultiFactor.
        let proof = sign_http_mfa_proof(
            &signing,
            b.tenant,
            b.repository,
            b.incarnation,
            principal,
            &token_hash,
            1_750_000_000,
            1_750_000_120,
        )
        .unwrap();
        let elevated = source
            .authenticate_with_mfa_at(Some(&auth), Some(&proof), 1_750_000_050)
            .unwrap();
        assert_eq!(
            elevated.authentication,
            AdmissionAuthentication::HttpMultiFactor
        );

        // Boundary instants: before issued_at and at/after expires_at fail closed.
        for bad_now in [1_749_999_999_u64, 1_750_000_120_u64, 1_750_000_500_u64] {
            assert_eq!(
                source
                    .authenticate_with_mfa_at(Some(&auth), Some(&proof), bad_now)
                    .err(),
                Some(CredentialFailure::UnknownCredential)
            );
        }

        // Wrong signing key, wrong token binding, or token-only row all refuse (never downgrade!).
        let wrong_key_proof = sign_http_mfa_proof(
            &wrong_signing,
            b.tenant,
            b.repository,
            b.incarnation,
            principal,
            &token_hash,
            1_750_000_000,
            1_750_000_120,
        )
        .unwrap();
        assert_eq!(
            source
                .authenticate_with_mfa_at(Some(&auth), Some(&wrong_key_proof), 1_750_000_050)
                .err(),
            Some(CredentialFailure::UnknownCredential)
        );
        assert_eq!(
            source
                .authenticate_with_mfa_at(Some(&token_only_auth), Some(&proof), 1_750_000_050)
                .err(),
            Some(CredentialFailure::UnknownCredential)
        );

        // Window exceeding MAX_ELEVATION_WINDOW_SECONDS (300s) is refused by both signer and verifier.
        assert!(
            sign_http_mfa_proof(
                &signing,
                b.tenant,
                b.repository,
                b.incarnation,
                principal,
                &token_hash,
                1_750_000_000,
                1_750_000_301,
            )
            .is_err()
        );

        // Duplicate or Connection-nominated X-FrankenGit-Mfa-Proof headers fail closed.
        let dup_head = format!(
            "POST /repo/git-receive-pack HTTP/1.1\r\n{HTTP_MFA_PROOF_HEADER}: {proof}\r\n{HTTP_MFA_PROOF_HEADER}: {proof}\r\n\r\n"
        );
        assert_eq!(
            extract_mfa_proof(dup_head.as_bytes()),
            Err(CredentialFailure::UnknownCredential)
        );
        let hop_head = format!(
            "POST /repo/git-receive-pack HTTP/1.1\r\nConnection: keep-alive, {HTTP_MFA_PROOF_HEADER}\r\n{HTTP_MFA_PROOF_HEADER}: {proof}\r\n\r\n"
        );
        assert_eq!(
            extract_mfa_proof(hop_head.as_bytes()),
            Err(CredentialFailure::UnknownCredential)
        );

        // Off-curve Ed25519 y-coordinate (y = 2, Legendre symbol -1) and non-canonical
        // y >= 2^255 - 19 each reject the entire v3 credential table at parse time.
        for bad_key_hex in [format!("02{}", "00".repeat(31)), "ff".repeat(32)] {
            let bad_table = format!(
                "{HEADER_V3} {} {} {}\n{} {} read,receive all mfa:{bad_key_hex}\n",
                b.tenant,
                b.repository,
                b.incarnation,
                hex32(&token_hash),
                principal,
            );
            assert!(
                matches!(
                    parse(bad_table.as_bytes(), b),
                    Err(CredentialFailure::InvalidFile(_))
                ),
                "expected InvalidFile for malformed Ed25519 key {bad_key_hex}"
            );
        }

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn every_known_canonical_token_scope_parses_in_http_credentials() {
        for &scope in fgit_forge::event::principal_token::KNOWN_TOKEN_SCOPES {
            assert!(
                Scope::parse_canonical(scope).is_some(),
                "KNOWN_TOKEN_SCOPES entry {scope:?} must parse in Scope::parse_canonical"
            );
        }
    }

    #[test]
    fn v4_preserves_all_canonical_scopes_and_enforces_expiry_bounds() {
        let b = Binding {
            tenant: TenantId::from_bytes([0x11; 16]),
            repository: RepositoryId::from_bytes([0x22; 16]),
            incarnation: RepositoryIncarnationId::from_bytes([0x33; 16]),
        };
        let principal = PrincipalId::from_bytes([0x44; 16]);
        let tok_expiring =
            "fg_pat_1111111111111111111111111111111111111111111111111111111111111111";
        let tok_never = "fg_pat_2222222222222222222222222222222222222222222222222222222222222222";
        let hash_expiring = sha256_digest(tok_expiring.as_bytes());
        let hash_never = sha256_digest(tok_never.as_bytes());
        let hex32 = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

        let mut all_scopes: Vec<(Scope, &str)> =
            fgit_forge::event::principal_token::KNOWN_TOKEN_SCOPES
                .iter()
                .map(|&s| (Scope::parse_canonical(s).expect("known scope"), s))
                .collect();
        all_scopes.sort_by_key(|(scope, _)| *scope);
        let csv: String = all_scopes
            .iter()
            .map(|(_, s)| *s)
            .collect::<Vec<_>>()
            .join(",");

        let table = format!(
            "{HEADER_V4} {} {} {}\n{} {} {csv} all token expires:2000\n{} {} source-read,source-history-read,source-candidates,source-publish,source-branch-create,milestones-read,milestones-write all token never\n",
            b.tenant,
            b.repository,
            b.incarnation,
            hex32(&hash_expiring),
            principal,
            hex32(&hash_never),
            principal,
        );
        let path = std::env::temp_dir().join(format!(
            "fgit-creds-v4-test-{}-{}.creds",
            std::process::id(),
            tok_expiring.len()
        ));
        let _ = fs::remove_file(&path);
        fs::write(&path, table.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let source = CredentialSource::File {
            path: path.clone(),
            binding: b,
        };
        source.validate().unwrap();

        let auth_exp = format!("Bearer {tok_expiring}");
        let auth_nev = format!("Bearer {tok_never}");
        // Before expiry: accepted with all 33 canonical scopes intact.
        let grant_before = source
            .authenticate_with_mfa_at(Some(&auth_exp), None, 1999)
            .unwrap();
        assert_eq!(grant_before.principal, principal);
        assert!(grant_before.permits_source_read());
        assert!(grant_before.permits_source_history_read());
        assert!(grant_before.permits_source_candidates());
        assert!(grant_before.permits_source_publication());
        assert!(grant_before.permits_source_branch_creation());
        assert!(grant_before.scopes.contains(Scope::MilestonesRead));
        assert!(grant_before.scopes.contains(Scope::MilestonesWrite));

        // Exact half-open boundary [0, expires_at): refused at now == 2000 and 2001.
        assert_eq!(
            source
                .authenticate_with_mfa_at(Some(&auth_exp), None, 2000)
                .err(),
            Some(CredentialFailure::UnknownCredential)
        );
        assert_eq!(
            source
                .authenticate_with_mfa_at(Some(&auth_exp), None, 2001)
                .err(),
            Some(CredentialFailure::UnknownCredential)
        );
        // Never-expiring entry still succeeds at 2001 with all 7 previously-v3-dropped scopes!
        let grant_never = source
            .authenticate_with_mfa_at(Some(&auth_nev), None, 2001)
            .unwrap();
        assert!(grant_never.permits_source_read());
        assert!(grant_never.permits_source_history_read());
        assert!(grant_never.permits_source_candidates());
        assert!(grant_never.permits_source_publication());
        assert!(grant_never.permits_source_branch_creation());
        assert!(grant_never.scopes.contains(Scope::MilestonesRead));
        assert!(grant_never.scopes.contains(Scope::MilestonesWrite));
        assert!(!grant_never.permits(Service::UploadPack));
        assert!(!grant_never.permits(Service::ReceivePack));

        // Malformed expiry columns fail closed at parse time.
        for bad_expiry in ["expires:0", "expires:01", "expires:abc", "soon", ""] {
            let bad = format!(
                "{HEADER_V4} {} {} {}\n{} {} read all token {bad_expiry}\n",
                b.tenant,
                b.repository,
                b.incarnation,
                hex32(&hash_expiring),
                principal,
            );
            assert!(
                matches!(
                    parse(bad.as_bytes(), b),
                    Err(CredentialFailure::InvalidFile(_))
                ),
                "expected InvalidFile for bad expiry {bad_expiry:?}"
            );
        }

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn credential_file_parse_errors_name_line_field_reason_remedy_and_never_echo_secrets() {
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let b = binding();
        let secret_token = "a".repeat(64);
        let secret_digest = hex(&sha256_digest(secret_token.as_bytes()));
        let canary_pat = "fg_pat_1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let canary_upper = "SECRET_CANARY_987654321";

        // 1. Unknown safe scope names line, field, safe token, and valid scopes; permitted twin succeeds.
        let unknown_scope = format!(
            "{}{} {} write\n",
            header(),
            secret_digest,
            PrincipalId::from_bytes([4; 16])
        );
        let err = parse(unknown_scope.as_bytes(), b)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("line 2"), "{err}");
        assert!(err.contains("field scopes"), "{err}");
        assert!(err.contains("'write'"), "{err}");
        assert!(err.contains("valid scopes are:"), "{err}");
        assert!(err.contains("read, receive"), "{err}");
        assert!(!err.contains(&secret_digest), "digest leaked: {err}");
        let valid_twin = format!(
            "{}{} {} read\n",
            header(),
            secret_digest,
            PrincipalId::from_bytes([4; 16])
        );
        assert_eq!(parse(valid_twin.as_bytes(), b).unwrap().len(), 1);

        // 2. Out-of-order scopes name line 3, field scopes, and the first out-of-order scope + predecessor.
        let out_of_order = format!(
            "{}{} {} read\n{} {} receive,read\n",
            header(),
            secret_digest,
            PrincipalId::from_bytes([4; 16]),
            hex(&sha256_digest("b".repeat(64).as_bytes())),
            PrincipalId::from_bytes([5; 16]),
        );
        let err = parse(out_of_order.as_bytes(), b).err().unwrap().to_string();
        assert!(err.contains("line 3"), "{err}");
        assert!(err.contains("field scopes"), "{err}");
        assert!(err.contains("'read'"), "{err}");
        assert!(err.contains("'receive'"), "{err}");
        assert!(err.contains("canonical order"), "{err}");
        let ordered_twin = format!(
            "{}{} {} read\n{} {} read,receive\n",
            header(),
            secret_digest,
            PrincipalId::from_bytes([4; 16]),
            hex(&sha256_digest("b".repeat(64).as_bytes())),
            PrincipalId::from_bytes([5; 16]),
        );
        assert_eq!(parse(ordered_twin.as_bytes(), b).unwrap().len(), 2);

        // 3. Secret-like values in digest or scopes columns are NEVER echoed.
        for bad_row in [
            format!("{canary_pat} {} read\n", PrincipalId::from_bytes([4; 16])),
            format!("{canary_upper} {} read\n", PrincipalId::from_bytes([4; 16])),
            format!(
                "{secret_digest} {} {canary_pat}\n",
                PrincipalId::from_bytes([4; 16])
            ),
            format!(
                "{secret_digest} {} {canary_upper}\n",
                PrincipalId::from_bytes([4; 16])
            ),
            format!(
                "{secret_digest} {} {secret_token}\n",
                PrincipalId::from_bytes([4; 16])
            ),
        ] {
            let table = format!("{}{bad_row}", header());
            let err = parse(table.as_bytes(), b).err().unwrap().to_string();
            assert!(err.contains("line 2"), "{err}");
            assert!(!err.contains(canary_pat), "PAT leaked: {err}");
            assert!(!err.contains(canary_upper), "canary leaked: {err}");
            assert!(!err.contains(&secret_token), "token leaked: {err}");
            assert!(!err.contains(&secret_digest), "digest leaked: {err}");
        }

        // 4. Duplicate digest on line 3 never prints the digest.
        let dup_digest = format!(
            "{}{} {} read\n{} {} receive\n",
            header(),
            secret_digest,
            PrincipalId::from_bytes([4; 16]),
            secret_digest,
            PrincipalId::from_bytes([5; 16]),
        );
        let err = parse(dup_digest.as_bytes(), b).err().unwrap().to_string();
        assert!(err.contains("line 3"), "{err}");
        assert!(err.contains("field token_digest"), "{err}");
        assert!(!err.contains(&secret_digest), "digest leaked: {err}");
    }

    #[test]
    fn attenuated_grant_enforces_token_digest_bearer_only_and_mfa_binding() {
        let token = "b".repeat(64);
        let other = "c".repeat(64);
        let digest = sha256_digest(token.as_bytes());
        let principal = PrincipalId::from_bytes([0x42; 16]);
        let mut base_grant = grant(principal, "read,issues-read").unwrap();
        base_grant.attenuate_to_read_only();

        let attenuated = CredentialSource::AttenuatedGrant {
            digest,
            grant: base_grant.clone(),
        };
        let bearer_ok = format!("Bearer {token}");
        let bearer_wrong = format!("Bearer {other}");
        let basic_ok = basic(format!("git:{token}").as_bytes());
        let basic_wrong = basic(format!("git:{other}").as_bytes());

        // Native API routes pass `bearer_only(Some("Basic ...")) == None`:
        // `AttenuatedGrant` MUST fail closed with UnknownCredential (never
        // fall through like `PublicAnonymousRead`).
        assert_eq!(
            attenuated
                .authenticate(super::super::bearer_only(Some(&basic_ok)))
                .err(),
            Some(CredentialFailure::UnknownCredential),
        );
        assert_eq!(
            attenuated.authenticate(None).err(),
            Some(CredentialFailure::UnknownCredential),
        );
        // Wrong tokens fail closed for both Bearer and Basic.
        assert_eq!(
            attenuated.authenticate(Some(&bearer_wrong)).err(),
            Some(CredentialFailure::UnknownCredential),
        );
        assert_eq!(
            attenuated.authenticate(Some(&basic_wrong)).err(),
            Some(CredentialFailure::UnknownCredential),
        );
        // Matching Bearer (native API + Git) and matching Basic (Git/LFS) succeed.
        assert_eq!(
            attenuated
                .authenticate(super::super::bearer_only(Some(&bearer_ok)))
                .unwrap()
                .principal,
            principal,
        );
        assert_eq!(
            attenuated.authenticate(Some(&basic_ok)).unwrap().principal,
            principal,
        );
        // Unverified MFA proof on a non-MFA attenuated grant fails closed.
        assert_eq!(
            attenuated
                .authenticate_with_mfa(Some(&bearer_ok), Some("1:2:00"))
                .err(),
            Some(CredentialFailure::UnknownCredential),
        );
        // Already-verified MFA attenuated grant preserves its MFA proof path.
        let mut mfa_grant = base_grant;
        mfa_grant.authentication = AdmissionAuthentication::HttpMultiFactor;
        let mfa_attenuated = CredentialSource::AttenuatedGrant {
            digest,
            grant: mfa_grant,
        };
        assert_eq!(
            mfa_attenuated
                .authenticate_with_mfa(Some(&bearer_ok), Some("1:2:00"))
                .unwrap()
                .authentication,
            AdmissionAuthentication::HttpMultiFactor,
        );
        // `PublicAnonymousRead` still permits `None` while refusing MFA proofs.
        let anon = CredentialSource::PublicAnonymousRead {
            grant: Grant::public_anonymous_read(),
        };
        assert_eq!(
            anon.authenticate(None).unwrap().principal,
            Grant::PUBLIC_ANONYMOUS_PRINCIPAL,
        );
        assert_eq!(
            anon.authenticate_with_mfa(None, Some("1:2:00")).err(),
            Some(CredentialFailure::UnknownCredential),
        );
    }
}
