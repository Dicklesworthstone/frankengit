//! Live verification of an explicitly unowned SSH repository profile.
//!
//! This guard can discover ownership recorded in the served repository's own
//! authority. Ownership in a separate authority still requires the operator to
//! configure that authority; a local absence never proves an external absence.

use std::sync::Arc;

use fgit_identity::deploy_key::DeployKeyRefusal;
use fgit_ssh::command::SshGitCommand;
use fgit_ssh::{AuthRefusal, SshCommandAuthorizer, SshCommandGrant, SshGitService};
use fgit_types::{PrincipalId, RepositoryId};

use crate::OneNode;
use crate::node_lanes::NodeLanes;

/// Preserves an explicit key source while requiring authenticated local owner
/// absence at startup and for every subsequent SSH Git command.
///
/// Local ownership assignment invalidates this profile immediately for new
/// commands. The operator must configure an identity authority before serving
/// an owned repository. This guard grants no credentials or additional scopes.
pub struct UnownedRepositoryAuthorizer {
    lanes: NodeLanes,
    repository_id: RepositoryId,
    route_repository_id: RepositoryId,
    authorizer: Arc<dyn SshCommandAuthorizer>,
}

impl UnownedRepositoryAuthorizer {
    /// Bind the selected source to this repository incarnation and standard
    /// hexadecimal SSH path, refusing an already owned repository or an
    /// unavailable ownership source. Catalog routes pass their selected actual
    /// repository ID to `authorize_command_grant` after resolving their path.
    pub fn try_for_node(
        node: &OneNode,
        authorizer: Arc<dyn SshCommandAuthorizer>,
    ) -> Result<Self, AuthRefusal> {
        Self::require_unowned(node)?;
        let configuration = node
            .service_config
            .clone()
            .with_expected_repository_incarnation(node.repository_incarnation_id());
        let route_digest =
            fgit_crypto::sha256_digest(format!("{}.git", node.repository_id()).as_bytes());
        let mut route_bytes = [0_u8; 16];
        route_bytes.copy_from_slice(&route_digest[..16]);
        Ok(Self {
            lanes: NodeLanes::new(configuration, 2, "SSH-UnownedOwnership"),
            repository_id: node.repository_id(),
            route_repository_id: RepositoryId::from_bytes(route_bytes),
            authorizer,
        })
    }

    fn require_unowned(node: &OneNode) -> Result<(), AuthRefusal> {
        let request = node.request_context();
        let ownership = node
            .runtime()
            .block_on(node.read_repository_ownership_in(&request, node.repository_id()));
        drop(request);
        match ownership {
            Ok(None) => Ok(()),
            Ok(Some(_)) | Err(_) => Err(AuthRefusal::AuthorizationSourceUnavailable),
        }
    }

    fn check_current_ownership(&self) -> Result<(), AuthRefusal> {
        let node = self
            .lanes
            .lease()
            .ok_or(AuthRefusal::AuthorizationSourceUnavailable)?;
        let outcome = Self::require_unowned(&node);
        // This read has completed, including on refusal. Return its lease
        // through the pool so denial cannot leak active-lane accounting. The
        // next lease and ownership read authenticate current authority again.
        if let Err(error) = self.lanes.restore(node) {
            eprintln!("SSH unowned ownership guard cleanup failed: {error}");
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
        }
        outcome
    }
}

impl SshCommandAuthorizer for UnownedRepositoryAuthorizer {
    fn authorize_repository_command(
        &self,
        authenticated_key: &[u8; 32],
        command: &SshGitCommand,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        let path = command.repository_path().trim_start_matches('/');
        let path = path.strip_suffix(".git").unwrap_or(path);
        if RepositoryId::from_hex(&path.to_ascii_lowercase()).ok() != Some(self.repository_id) {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey));
        }
        // Preserve any path-specific restriction or scope selected by the
        // inner source; the principal-only callback is not an equivalent check.
        let grant = self
            .authorizer
            .authorize_repository_command(authenticated_key, command)?;
        self.check_current_ownership()?;
        Ok(grant)
    }

    fn authorize_command(
        &self,
        authenticated_key: &[u8; 32],
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<PrincipalId, AuthRefusal> {
        self.authorize_command_grant(authenticated_key, repository_id, service)?
            .principal_without_scope(service)
    }

    fn authorize_command_grant(
        &self,
        authenticated_key: &[u8; 32],
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        if repository_id != self.repository_id && repository_id != self.route_repository_id {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey));
        }
        let grant =
            self.authorizer
                .authorize_command_grant(authenticated_key, repository_id, service)?;
        self.check_current_ownership()?;
        Ok(grant)
    }
}

impl Drop for UnownedRepositoryAuthorizer {
    fn drop(&mut self) {
        if let Err(error) = self.lanes.close() {
            eprintln!("SSH unowned ownership guard could not close pooled nodes: {error}");
        }
    }
}
