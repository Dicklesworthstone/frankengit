//! Resolve account sponsorship and prepare a canonical agent credential.

use fgit_admission::merge::native::plane_channel::PlaneCommand;
use fgit_forge::ExpectedVersion;
use fgit_forge::event::account::AccountKind;
use fgit_identity::agent::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, SponsorKind,
    agent_credential_id,
};
use fgit_types::{PrincipalId, RefusalCode};

use super::{
    CreateAgentCredentialIntent, IssuedPlaneCredential, PlaneChannelRefusal, PlaneCredentialKey,
    VerifiedPlaneMessage,
};
use crate::{NodeRequestContext, OneNode};

impl OneNode {
    pub(super) async fn prepare_plane_agent_credential_in(
        &self,
        request: &NodeRequestContext,
        verified: &VerifiedPlaneMessage,
        intent: &CreateAgentCredentialIntent,
        credential_key: Option<&PlaneCredentialKey>,
    ) -> Result<(PrincipalId, PlaneCommand, Option<IssuedPlaneCredential>), PlaneChannelRefusal>
    {
        let key = credential_key.ok_or(PlaneChannelRefusal::CredentialKeyUnavailable)?;
        if intent.expected_incarnation != self.repository_incarnation_id {
            return Err(PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::ProtectedRefTransitionDenied,
            });
        }
        let account = self
            .read_account_in(request, intent.account_number)
            .await
            .map_err(|error| PlaneChannelRefusal::Unavailable {
                detail: error.to_string(),
            })?
            .ok_or(PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::EvidenceStale,
            })?;
        if account.principal != intent.actor || !account.lifecycle.is_active() {
            return Err(PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::ProtectedRefTransitionDenied,
            });
        }
        let sponsor_kind = match account.kind {
            AccountKind::Human => SponsorKind::Human,
            AccountKind::Organisation => SponsorKind::Service,
        };
        let token = key.mint(
            verified,
            self.repository_incarnation_id,
            &intent.credential_key_id,
            "fgagent_",
        )?;
        let credential_id = agent_credential_id(token.as_bytes()).map_err(|_| {
            PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::EvidenceInvalid,
            }
        })?;
        let grant = AgentCredentialGrant {
            agent: intent.agent_principal,
            sponsor: account.principal,
            sponsor_kind,
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id,
            issued_at: intent.issued_at,
            expires_at: intent.expires_at,
            operations: intent.operations,
        };
        let command = AgentCredentialCommand {
            id: credential_id,
            expected_version: ExpectedVersion::NewStream,
            action: AgentCredentialAction::issuance(grant, intent.source_scope.clone()),
        };
        // The ordinary validator checks current administrator authority, sponsor
        // lifecycle, delegation cycles and canonical active count on every CAS
        // basis. No wrapper-only precheck is relied upon for those decisions.
        Ok((
            intent.actor,
            PlaneCommand::AgentCredential(command),
            Some(IssuedPlaneCredential::AgentCredential {
                account_number: account.number,
                principal: account.principal,
                credential_id,
                agent: intent.agent_principal,
                issued_at: intent.issued_at,
                expires_at: intent.expires_at,
                token,
            }),
        ))
    }

    pub(super) async fn refresh_plane_agent_capacity_in(
        &self,
        request: &NodeRequestContext,
        sponsor: PrincipalId,
    ) {
        let Ok(Some(store)) = self.open_capacity_quota_store() else {
            return;
        };
        let Some(now) = crate::agent_credentials::epoch_seconds() else {
            return;
        };
        let Ok(credentials) = self.read_agent_credentials_in(request).await else {
            return;
        };
        let active = credentials
            .iter()
            .filter(|credential| {
                credential.grant.sponsor == sponsor
                    && !credential.revoked
                    && credential.grant.expires_at > now
            })
            .count();
        let _ = store
            .record_active_agent_credentials(sponsor, u64::try_from(active).unwrap_or(u64::MAX));
    }
}
