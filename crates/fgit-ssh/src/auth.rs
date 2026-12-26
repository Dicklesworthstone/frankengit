//! SSH public-key authentication wired to FrankenGit identity and deploy keys.
//!
//! Ties an authenticated SSH Ed25519 public key to [`DeployKeyBinding`]s
//! defined in `fgit-identity`, returning the authoritative [`PrincipalId`].

use core::fmt::{self, Display, Formatter};
use std::sync::Arc;

use fgit_crypto::sha256_digest;
use fgit_identity::deploy_key::{DeployKeyBinding, DeployKeyRefusal, DeployKeyScope};
use fgit_identity::revocation::RevocationEvidence;
use fgit_types::ref_write_scope::RefWriteScope;
use fgit_types::{PrincipalId, RepositoryId};

use crate::command::{SshGitCommand, SshGitService};
use crate::crypto::{CryptoError, parse_ed25519_public_key, verify_ed25519};
use crate::wire::WireWriter;

/// Refusals during SSH authentication and deploy key authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthRefusal {
    /// Public key cryptographic verification failed.
    Crypto(CryptoError),
    /// Deploy key policy refused authorization.
    DeployKey(DeployKeyRefusal),
    /// No public key was presented before command execution.
    Unauthenticated,
    /// Requested service not permitted by credential scope.
    ScopeNotGranted { requested: DeployKeyScope },
    /// The current authorization source could not be checked completely.
    ///
    /// A missing, malformed, interrupted or unavailable source never permits
    /// reuse of an earlier grant. The diagnostic is fixed so filesystem paths
    /// and untrusted source contents cannot escape through the SSH response.
    AuthorizationSourceUnavailable,
    /// A principal-only caller cannot preserve this grant's reference ceiling.
    RefWriteScopeRequired,
}

impl Display for AuthRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(err) => write!(formatter, "SSH cryptographic auth refusal: {err}"),
            Self::DeployKey(err) => write!(formatter, "deploy key authorization refusal: {err}"),
            Self::Unauthenticated => {
                formatter.write_str("command execution attempted before SSH key authentication")
            }
            Self::ScopeNotGranted { requested } => {
                write!(
                    formatter,
                    "deploy key does not grant required scope `{requested}`"
                )
            }
            Self::RefWriteScopeRequired => {
                formatter.write_str("SSH write authorization requires its ref-write scope")
            }
            Self::AuthorizationSourceUnavailable => {
                formatter.write_str("SSH command authorization source is unavailable")
            }
        }
    }
}

impl core::error::Error for AuthRefusal {}

impl From<CryptoError> for AuthRefusal {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<DeployKeyRefusal> for AuthRefusal {
    fn from(err: DeployKeyRefusal) -> Self {
        Self::DeployKey(err)
    }
}

/// The exact principal and native ref ceiling selected for one verified command.
/// Service and repository authorization must succeed before constructing this
/// value. Ref ceilings can narrow writes but never confer read or write service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshCommandGrant {
    principal: PrincipalId,
    ref_write_scope: Option<Arc<RefWriteScope>>,
}

impl SshCommandGrant {
    /// Preserve the historical unrestricted ref ceiling of a legacy authorizer.
    #[must_use]
    pub const fn unrestricted(principal: PrincipalId) -> Self {
        Self {
            principal,
            ref_write_scope: None,
        }
    }

    /// Select the principal and ceiling atomically from one authorization snapshot.
    #[must_use]
    pub fn new(principal: PrincipalId, ref_write_scope: Option<RefWriteScope>) -> Self {
        Self {
            principal,
            ref_write_scope: ref_write_scope.map(Arc::new),
        }
    }

    /// The principal authenticated by the command boundary.
    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// A shared immutable ceiling held for the admitted command's lifetime.
    #[must_use]
    pub const fn ref_write_scope(&self) -> Option<&Arc<RefWriteScope>> {
        self.ref_write_scope.as_ref()
    }

    /// Refuse a principal-only write consumer rather than discarding a ceiling.
    pub fn principal_without_scope(
        &self,
        service: SshGitService,
    ) -> Result<PrincipalId, AuthRefusal> {
        if service == SshGitService::ReceivePack && self.ref_write_scope.is_some() {
            return Err(AuthRefusal::RefWriteScopeRequired);
        }
        Ok(self.principal)
    }
}

/// Resolves a verified peer's grant at the Git command boundary.
///
/// [`crate::session::SshServerSession`] calls this only after verifying the
/// peer's signature and parsing the repository and service. No principal,
/// active Git command or successful exec response is installed until it returns
/// `Ok`. The verified key, repository and service must all participate in the
/// authorization decision; the SSH username never selects a principal.
///
/// The session owns no authorization I/O, executor or cache. This synchronous
/// capability is supplied by its transport owner. A source performing bounded
/// blocking I/O must run on the owner's blocking worker, with that owner's
/// cancellation/deadline checks; it must not create a runtime or bridge async
/// work with `block_on`. Failed checks must never fall back to a previous grant.
///
/// One successful call authorizes the session's single Git command. Its
/// principal remains fixed through that command and rekey. Later sessions must
/// consult their source again, so a live source can observe revocation,
/// rotation and scope changes without altering an already admitted command.
/// A transport that checks one push again at a newer repository head must ask
/// again for the same key and command first, and may continue only with an
/// equal grant (frankengit-2i710).
pub trait SshCommandAuthorizer: Send + Sync {
    /// Authorize the complete parsed repository path and service for one
    /// cryptographically authenticated key. The session invokes this boundary
    /// before installing an active command or reporting exec success.
    ///
    /// A multi-repository transport overrides this method to resolve the exact
    /// normalized path against its route catalog. It must preserve the selected
    /// tenant, repository and incarnation through dispatch; a path-derived
    /// identifier is never authority for a different repository. Wrappers must
    /// forward this method rather than independently deriving a repository ID.
    ///
    /// The default preserves the single-repository deploy-key convention:
    /// hexadecimal repository IDs may have a `.git` suffix; other paths use
    /// their historical truncated SHA-256 alias. Existing grant implementations
    /// still select the principal and full ref-write ceiling together.
    fn authorize_repository_command(
        &self,
        authenticated_key: &[u8; 32],
        command: &SshGitCommand,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        let clean_path = command
            .repository_path()
            .trim_start_matches('/')
            .strip_suffix(".git")
            .unwrap_or_else(|| command.repository_path().trim_start_matches('/'));
        let repository = if let Ok(id) = RepositoryId::from_hex(&clean_path.to_ascii_lowercase()) {
            id
        } else {
            let digest = sha256_digest(command.repository_path().as_bytes());
            let mut bytes = [0_u8; 16];
            bytes.copy_from_slice(&digest[..16]);
            RepositoryId::from_bytes(bytes)
        };
        self.authorize_command_grant(authenticated_key, repository, command.service())
    }

    fn authorize_command(
        &self,
        authenticated_key: &[u8; 32],
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<PrincipalId, AuthRefusal>;

    /// Resolve one complete command grant. Legacy sources grant their historical
    /// unrestricted ceiling; scoped sources override this method and refuse
    /// scoped writes through the principal-only compatibility method.
    fn authorize_command_grant(
        &self,
        authenticated_key: &[u8; 32],
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        self.authorize_command(authenticated_key, repository_id, service)
            .map(SshCommandGrant::unrestricted)
    }
}

/// Explicit fixed deploy-key grants for the lifetime of this source.
///
/// The caller declares this complete table to be the current authorization
/// configuration. Replacing or revoking one of these static grants requires
/// replacing the source. Continuously reloadable credentials instead provide
/// their own [`SshCommandAuthorizer`] at the transport boundary.
#[derive(Clone, Debug)]
pub struct StaticDeployKeyAuthorizer {
    bindings: Vec<DeployKeyBinding>,
}

impl StaticDeployKeyAuthorizer {
    #[must_use]
    pub const fn new(bindings: Vec<DeployKeyBinding>) -> Self {
        Self { bindings }
    }
}

impl SshCommandAuthorizer for StaticDeployKeyAuthorizer {
    fn authorize_command(
        &self,
        authenticated_key: &[u8; 32],
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<PrincipalId, AuthRefusal> {
        authorize_deploy_key(
            &self.bindings,
            authenticated_key,
            repository_id,
            service,
            RevocationEvidence::Live,
        )
    }
}

/// Builds the RFC 4252 signed preimage for publickey user authentication.
///
/// Preimage format:
/// string    session_id
/// byte      SSH_MSG_USERAUTH_REQUEST (50)
/// string    user_name
/// string    service_name ("ssh-connection")
/// string    method_name ("publickey")
/// boolean   true
/// string    public_key_algorithm ("ssh-ed25519")
/// string    public_key_blob
#[must_use]
pub fn build_userauth_signature_preimage(
    session_id: &[u8; 32],
    user_name: &str,
    service_name: &str,
    public_key_blob: &[u8],
) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.write_string(session_id);
    writer.write_u8(50); // SSH_MSG_USERAUTH_REQUEST
    writer.write_utf8(user_name);
    writer.write_utf8(service_name);
    writer.write_utf8("publickey");
    writer.write_bool(true);
    writer.write_utf8("ssh-ed25519");
    writer.write_string(public_key_blob);
    writer.into_bytes()
}

/// Verifies client's SSH publickey authentication signature over the RFC 4252 preimage.
pub fn verify_client_signature(
    session_id: &[u8; 32],
    user_name: &str,
    service_name: &str,
    public_key_blob: &[u8],
    sig_blob: &[u8],
) -> Result<[u8; 32], AuthRefusal> {
    let pub_key_bytes = parse_ed25519_public_key(public_key_blob)?;
    let preimage =
        build_userauth_signature_preimage(session_id, user_name, service_name, public_key_blob);
    verify_ed25519(&pub_key_bytes, &preimage, sig_blob)?;
    Ok(pub_key_bytes)
}

/// Authorizes an authenticated public key against a repository and requested service.
///
/// # Errors
///
/// Returns [`AuthRefusal`] if the key is not registered for the repository, does not carry
/// the required scope, is ambiguous, or has been revoked.
pub fn authorize_deploy_key(
    bindings: &[DeployKeyBinding],
    pub_key_bytes: &[u8; 32],
    repository_id: RepositoryId,
    service: SshGitService,
    revocation: RevocationEvidence,
) -> Result<PrincipalId, AuthRefusal> {
    let fgit_key = fgit_crypto::VerifyingKey::from_bytes(*pub_key_bytes);

    let scope = match service {
        SshGitService::UploadPack => DeployKeyScope::Read,
        SshGitService::ReceivePack => DeployKeyScope::Write,
    };

    let binding = DeployKeyBinding::resolve(bindings, &fgit_key, repository_id)?;
    let principal = binding.authorize(&fgit_key, repository_id, scope, revocation)?;

    Ok(principal)
}
