//! Live canonical account SSH key and deploy-key authorization for SSH
//! repositories (`frankengit-root-doctrine-x2mv.4.13`, `frankengit-epic-zy8q.26`).
//!
//! The default constructors authenticate the current persisted
//! `RepositoryAuthorityHead` for every SSH Git command and check canonical
//! account SSH keys (against the optional shared identity authority store or
//! the repository itself) followed by canonical deploy-key records. No key
//! table is cached across commands: removing an account SSH key or
//! revoking/rotating a deploy key takes effect on the very next SSH command.
//!
//! In canonical mode, an explicitly removed account SSH key or revoked deploy
//! key fails closed with `DeployKeyRefusal::Revoked` and never falls back to a
//! file-based key table. The explicit-source constructor instead uses canonical
//! state only for owner lifecycle; its supplied source controls key grants.

use std::sync::Arc;

use fgit_identity::deploy_key::DeployKeyRefusal;
use fgit_ssh::command::SshGitService;
use fgit_ssh::{AuthRefusal, SshCommandAuthorizer, SshCommandGrant};
use fgit_types::{PrincipalId, RepositoryId};

use crate::node_lanes::NodeLanes;
use crate::{IdentityAuthorityConfig, NodeConfig, OneNode};

/// Authorizes SSH Git commands against canonical `Account` SSH keys and
/// canonical `DeployKey` records stored in authenticated authority state, with
/// an optional fallback authorizer (for combined canonical + file-table
/// deployments). The explicit-source constructor instead preserves one source's
/// exact grants and uses canonical state only to enforce owner lifecycle.
pub struct CanonicalDeployKeyAuthorizer {
    lanes: NodeLanes,
    identity_lanes: Option<NodeLanes>,
    repository_id: RepositoryId,
    route_repository_id: RepositoryId,
    fallback: Option<Arc<dyn SshCommandAuthorizer>>,
    explicit_source_only: bool,
}

impl CanonicalDeployKeyAuthorizer {
    /// Constructs a live canonical authorizer bound to the given repository
    /// configuration and exact route alias.
    #[must_use]
    pub fn new(
        configuration: NodeConfig,
        repository_id: RepositoryId,
        route_repository_id: RepositoryId,
        fallback: Option<Arc<dyn SshCommandAuthorizer>>,
    ) -> Self {
        let identity_lanes = configuration
            .identity_authority()
            .map(|id_cfg| NodeLanes::new(id_cfg.to_node_config(), 2, "SSH-CanonicalIdentity"));
        Self {
            lanes: NodeLanes::new(configuration, 2, "SSH-CanonicalAuth"),
            identity_lanes,
            repository_id,
            route_repository_id,
            fallback,
            explicit_source_only: false,
        }
    }

    /// Constructs a live canonical authorizer for `node`'s current incarnation
    /// and route alias (`{repository_id}.git`).
    #[must_use]
    pub fn for_node(node: &OneNode, fallback: Option<Arc<dyn SshCommandAuthorizer>>) -> Self {
        let route_digest =
            fgit_crypto::sha256_digest(format!("{}.git", node.repository_id).as_bytes());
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

    /// Guard one explicitly selected credential source with live owner
    /// lifecycle checks, without admitting additional canonical keys or
    /// widening the source's principal, service scopes or ref-write ceiling.
    /// This mode does not consult canonical key registrations or principal
    /// revocation; those remain the selected source's responsibility.
    #[must_use]
    pub fn for_explicit_source(node: &OneNode, source: Arc<dyn SshCommandAuthorizer>) -> Self {
        let mut authorizer = Self::for_node(node, Some(source));
        authorizer.explicit_source_only = true;
        authorizer
    }

    /// Attach a shared canonical identity/account authority store
    /// (`frankengit-epic-zy8q.26`) so removing an account SSH key takes effect
    /// immediately across every repository owned by that account.
    #[must_use]
    pub fn with_identity_authority(mut self, identity: IdentityAuthorityConfig) -> Self {
        self.identity_lanes = Some(NodeLanes::new(
            identity.to_node_config(),
            2,
            "SSH-CanonicalIdentity",
        ));
        self
    }

    fn check_account_keys(
        &self,
        authenticated_key: &[u8; 32],
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        let lanes = self.identity_lanes.as_ref().unwrap_or(&self.lanes);
        let node = lanes
            .lease()
            .ok_or(AuthRefusal::AuthorizationSourceUnavailable)?;
        let request = node.request_context();
        let outcome = node.runtime().block_on(node.authorize_account_ssh_key_in(
            &request,
            authenticated_key,
            self.repository_id,
            repository_id,
            service,
        ));
        drop(request);
        let cleanup = if !matches!(outcome, Err(AuthRefusal::AuthorizationSourceUnavailable)) {
            lanes.restore(node)
        } else {
            node.shutdown()
        };
        if let Err(error) = cleanup {
            eprintln!("SSH canonical identity authorizer cleanup failed: {error}");
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
        }
        outcome
    }

    fn check_deploy_keys(
        &self,
        authenticated_key: &[u8; 32],
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        let node = self
            .lanes
            .lease()
            .ok_or(AuthRefusal::AuthorizationSourceUnavailable)?;
        let request = node.request_context();
        let outcome = node
            .runtime()
            .block_on(node.authorize_canonical_deploy_key_local_in(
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
        outcome
    }

    fn check_owner_lifecycle(&self, service: SshGitService) -> Result<(), AuthRefusal> {
        let lanes = self.identity_lanes.as_ref().unwrap_or(&self.lanes);
        let node = lanes
            .lease()
            .ok_or(AuthRefusal::AuthorizationSourceUnavailable)?;
        let request = node.request_context();
        let outcome = node
            .runtime()
            .block_on(node.enforce_repository_owner_ssh_lifecycle_in(
                &request,
                self.repository_id,
                service,
            ));
        drop(request);
        let cleanup = if !matches!(outcome, Err(AuthRefusal::AuthorizationSourceUnavailable)) {
            lanes.restore(node)
        } else {
            node.shutdown()
        };
        if let Err(error) = cleanup {
            eprintln!("SSH canonical owner-lifecycle cleanup failed: {error}");
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
        }
        outcome
    }
}

impl Drop for CanonicalDeployKeyAuthorizer {
    fn drop(&mut self) {
        if let Err(error) = self.lanes.close() {
            eprintln!("SSH canonical authorizer could not close pooled nodes: {error}");
        }
        if let Some(identity_lanes) = &self.identity_lanes
            && let Err(error) = identity_lanes.close()
        {
            eprintln!("SSH canonical identity authorizer could not close pooled nodes: {error}");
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
        if self.explicit_source_only {
            let source = self
                .fallback
                .as_ref()
                .ok_or(AuthRefusal::AuthorizationSourceUnavailable)?;
            let grant = source.authorize_command_grant(
                authenticated_key,
                repository_id,
                service,
            )?;
            self.check_owner_lifecycle(service)?;
            return Ok(grant);
        }
        // 1. Check canonical Account SSH keys first; a removed account key
        //    fails closed immediately (`DeployKeyRefusal::Revoked`) and never
        //    falls back to deploy keys or files.
        match self.check_account_keys(authenticated_key, repository_id, service) {
            Ok(grant) => return Ok(grant),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)) => {}
            Err(other) => return Err(other),
        }
        // 2. Check repository-local canonical deploy keys, enforcing the owning
        //    account's canonical lifecycle against pooled `identity_lanes` when
        //    identity state lives in a separate authority store.
        match self.check_deploy_keys(authenticated_key, repository_id, service) {
            Ok(grant) => {
                if self.identity_lanes.is_some() {
                    self.check_owner_lifecycle(service)?;
                }
                Ok(grant)
            }
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)) => {
                if let Some(fallback) = &self.fallback {
                    let grant = fallback.authorize_command_grant(
                        authenticated_key,
                        repository_id,
                        service,
                    )?;
                    // File-based / static deploy keys for an owned repository
                    // must also honor the owner's ReadOnly/Closing/Deleted state.
                    self.check_owner_lifecycle(service)?;
                    Ok(grant)
                } else {
                    Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
                }
            }
            Err(other) => Err(other),
        }
    }
}
