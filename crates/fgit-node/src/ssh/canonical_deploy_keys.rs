//! Live canonical deploy-key authorization for SSH repositories.
//!
//! Unlike `StaticDeployKeyAuthorizer`, every SSH Git command authenticates the
//! current persisted `RepositoryAuthorityHead` and reads canonical deploy-key
//! records via `OneNode::authorize_canonical_deploy_key_in`. No key table is
//! cached across commands: revoking or rotating a deploy key takes effect on
//! the very next SSH command.

use std::sync::Arc;

use fgit_identity::deploy_key::DeployKeyRefusal;
use fgit_ssh::command::SshGitService;
use fgit_ssh::{AuthRefusal, SshCommandAuthorizer, SshCommandGrant};
use fgit_types::{PrincipalId, RepositoryId};

use crate::node_lanes::NodeLanes;
use crate::{NodeConfig, OneNode};

/// Authorizes SSH Git commands against canonical `DeployKey` records stored in
/// the repository's authenticated authority state, with an optional fallback
/// authorizer (for combined canonical + file-table deployments).
///
/// An explicitly revoked canonical deploy key ALWAYS fails closed with
/// `DeployKeyRefusal::Revoked` and never falls back to a file table.
pub struct CanonicalDeployKeyAuthorizer {
    lanes: NodeLanes,
    repository_id: RepositoryId,
    route_repository_id: RepositoryId,
    fallback: Option<Arc<dyn SshCommandAuthorizer>>,
}

impl CanonicalDeployKeyAuthorizer {
    /// Constructs a live canonical deploy-key authorizer bound to the given
    /// repository configuration and exact route alias.
    #[must_use]
    pub fn new(
        configuration: NodeConfig,
        repository_id: RepositoryId,
        route_repository_id: RepositoryId,
        fallback: Option<Arc<dyn SshCommandAuthorizer>>,
    ) -> Self {
        Self {
            lanes: NodeLanes::new(configuration, 2, "SSH-CanonicalAuth"),
            repository_id,
            route_repository_id,
            fallback,
        }
    }

    /// Constructs a live canonical deploy-key authorizer for `node`'s current
    /// incarnation and route alias (`{repository_id}.git`).
    #[must_use]
    pub fn for_node(node: &OneNode, fallback: Option<Arc<dyn SshCommandAuthorizer>>) -> Self {
        let route_digest = fgit_crypto::sha256_digest(format!("{}.git", node.repository_id).as_bytes());
        let mut route_bytes = [0_u8; 16];
        route_bytes.copy_from_slice(&route_digest[..16]);
        let route_repository_id = RepositoryId::from_bytes(route_bytes);
        let configuration = node
            .service_config
            .clone()
            .with_expected_repository_incarnation(node.repository_incarnation_id());
        Self::new(
            configuration,
            node.repository_id,
            route_repository_id,
            fallback,
        )
    }
}

impl Drop for CanonicalDeployKeyAuthorizer {
    fn drop(&mut self) {
        if let Err(error) = self.lanes.close() {
            eprintln!("SSH canonical authorizer could not close pooled nodes: {error}");
        }
    }
}

impl SshCommandAuthorizer for CanonicalDeployKeyAuthorizer {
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
        let node = self
            .lanes
            .lease()
            .ok_or(AuthRefusal::AuthorizationSourceUnavailable)?;
        let request = node.request_context();
        let outcome = node.runtime().block_on(node.authorize_canonical_deploy_key_in(
            &request,
            authenticated_key,
            repository_id,
            self.route_repository_id,
            service,
        ));
        drop(request);
        let cleanup = if !matches!(outcome, Err(AuthRefusal::AuthorizationSourceUnavailable)) {
            self.lanes.restore(node)
        } else {
            node.shutdown()
        };
        if let Err(error) = cleanup {
            eprintln!("SSH canonical authorizer cleanup failed: {error}");
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
        }
        match outcome {
            Ok(grant) => Ok(grant),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)) => {
                if let Some(fallback) = &self.fallback {
                    fallback.authorize_command_grant(authenticated_key, repository_id, service)
                } else {
                    Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
                }
            }
            Err(other) => Err(other),
        }
    }
}
