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
use fgit_types::{PrincipalId, RepositoryId, TenantId};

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
    tenant_id: TenantId,
    identity_tenant_mismatch: bool,
    repository_id: RepositoryId,
    route_repository_id: RepositoryId,
    fallback: Option<Arc<dyn SshCommandAuthorizer>>,
    explicit_source_only: bool,
}

impl CanonicalDeployKeyAuthorizer {
    /// Constructs a live canonical authorizer bound to the given repository
    /// configuration and exact route alias.
    ///
    /// If `configuration` carries an `IdentityAuthorityConfig` whose `tenant_id`
    /// disagrees with `configuration.tenant_id`, the authorizer fails closed
    /// with `AuthRefusal::AuthorizationSourceUnavailable` on every command to
    /// prevent cross-tenant identity leakage.
    #[must_use]
    pub fn new(
        configuration: NodeConfig,
        repository_id: RepositoryId,
        route_repository_id: RepositoryId,
        fallback: Option<Arc<dyn SshCommandAuthorizer>>,
    ) -> Self {
        let tenant_id = configuration.tenant_id;
        let (identity_lanes, identity_tenant_mismatch) = match configuration.identity_authority() {
            Some(id_cfg) if id_cfg.tenant_id != tenant_id => (None, true),
            Some(id_cfg) => (
                Some(NodeLanes::new(
                    id_cfg.to_node_config(),
                    2,
                    "SSH-CanonicalIdentity",
                )),
                false,
            ),
            None => (None, false),
        };
        Self {
            lanes: NodeLanes::new(configuration, 2, "SSH-CanonicalAuth"),
            identity_lanes,
            tenant_id,
            identity_tenant_mismatch,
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
    ///
    /// Enforces exact tenant boundary: if `identity.tenant_id != self.tenant_id`,
    /// every authorization request fails closed with
    /// `AuthRefusal::AuthorizationSourceUnavailable`.
    #[must_use]
    pub fn with_identity_authority(mut self, identity: IdentityAuthorityConfig) -> Self {
        if let Some(old_lanes) = self.identity_lanes.take()
            && let Err(error) = old_lanes.close()
        {
            eprintln!("SSH canonical identity authorizer could not close replaced lanes: {error}");
        }
        if identity.tenant_id == self.tenant_id {
            self.identity_lanes = Some(NodeLanes::new(
                identity.to_node_config(),
                2,
                "SSH-CanonicalIdentity",
            ));
            self.identity_tenant_mismatch = false;
        } else {
            self.identity_tenant_mismatch = true;
        }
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
        let cleanup = if matches!(outcome, Err(AuthRefusal::AuthorizationSourceUnavailable)) {
            node.shutdown()
        } else {
            lanes.restore(node)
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
        let cleanup = if matches!(outcome, Err(AuthRefusal::AuthorizationSourceUnavailable)) {
            node.shutdown()
        } else {
            self.lanes.restore(node)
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
        let cleanup = if matches!(outcome, Err(AuthRefusal::AuthorizationSourceUnavailable)) {
            node.shutdown()
        } else {
            lanes.restore(node)
        };
        if let Err(error) = cleanup {
            eprintln!("SSH canonical owner-lifecycle cleanup failed: {error}");
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
        }
        outcome
    }

    fn check_principal_not_deprovisioned_in_lanes(
        lanes: &NodeLanes,
        principal: PrincipalId,
    ) -> Result<(), AuthRefusal> {
        let node = lanes
            .lease()
            .ok_or(AuthRefusal::AuthorizationSourceUnavailable)?;
        let request = node.request_context();
        let outcome = node
            .runtime()
            .block_on(node.is_any_principal_deprovisioned_in(&request, &[principal]));
        drop(request);
        let cleanup = if outcome.is_ok() {
            lanes.restore(node)
        } else {
            node.shutdown()
        };
        if let Err(error) = cleanup {
            eprintln!("SSH canonical principal-deprovision cleanup failed: {error}");
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
        }
        let deprovisioned = outcome.map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        if deprovisioned {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked));
        }
        Ok(())
    }

    fn check_principal_not_deprovisioned(&self, principal: PrincipalId) -> Result<(), AuthRefusal> {
        if let Some(identity_lanes) = &self.identity_lanes {
            Self::check_principal_not_deprovisioned_in_lanes(identity_lanes, principal)?;
        }
        Self::check_principal_not_deprovisioned_in_lanes(&self.lanes, principal)
    }

    fn check_principal_account_lifecycle_in_lanes(
        lanes: &NodeLanes,
        principal: PrincipalId,
        service: SshGitService,
    ) -> Result<(), AuthRefusal> {
        let node = lanes
            .lease()
            .ok_or(AuthRefusal::AuthorizationSourceUnavailable)?;
        let request = node.request_context();
        let outcome = node.runtime().block_on(
            node.enforce_principal_account_ssh_lifecycle_in(&request, principal, service),
        );
        drop(request);
        let cleanup = if matches!(outcome, Err(AuthRefusal::AuthorizationSourceUnavailable)) {
            node.shutdown()
        } else {
            lanes.restore(node)
        };
        if let Err(error) = cleanup {
            eprintln!("SSH canonical principal-lifecycle cleanup failed: {error}");
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
        }
        outcome
    }

    fn check_principal_account_lifecycle(
        &self,
        principal: PrincipalId,
        service: SshGitService,
    ) -> Result<(), AuthRefusal> {
        if let Some(identity_lanes) = &self.identity_lanes {
            Self::check_principal_account_lifecycle_in_lanes(identity_lanes, principal, service)?;
        }
        Self::check_principal_account_lifecycle_in_lanes(&self.lanes, principal, service)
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
        if self.identity_tenant_mismatch {
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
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
        //    falls back to deploy keys or files. When identity state lives in
        //    a separate authority store, also enforce repo-local principal
        //    deprovisioning before returning the grant.
        match self.check_account_keys(authenticated_key, repository_id, service) {
            Ok(grant) => {
                if self.identity_lanes.is_some() {
                    Self::check_principal_not_deprovisioned_in_lanes(
                        &self.lanes,
                        grant.principal(),
                    )?;
                }
                return Ok(grant);
            }
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)) => {}
            Err(other) => return Err(other),
        }
        // 2. Check repository-local canonical deploy keys, enforcing principal
        //    deprovisioning and the owning account's canonical lifecycle
        //    against pooled `identity_lanes` when identity state lives in a
        //    separate authority store.
        match self.check_deploy_keys(authenticated_key, repository_id, service) {
            Ok(grant) => {
                if let Some(identity_lanes) = &self.identity_lanes {
                    Self::check_principal_not_deprovisioned_in_lanes(
                        identity_lanes,
                        grant.principal(),
                    )?;
                    Self::check_principal_account_lifecycle_in_lanes(
                        identity_lanes,
                        grant.principal(),
                        service,
                    )?;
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
                    // Restored/stale file-based or static deploy keys must
                    // never resurrect a canonically deprovisioned principal,
                    // and must honor both the key principal's and repository
                    // owner's ReadOnly/Closing/Deleted account lifecycle.
                    self.check_principal_not_deprovisioned(grant.principal())?;
                    self.check_principal_account_lifecycle(grant.principal(), service)?;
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
