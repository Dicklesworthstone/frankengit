//! Core-owned credential preparation for one atomically published plane intent.
use std::fmt;

use fgit_admission::merge::native::plane_channel::PlaneCommand;
use fgit_crypto::sha256_digest;
use fgit_forge::event::account::{AccountAction, AccountCommand};
use fgit_forge::event::principal_token::{PrincipalTokenAction, PrincipalTokenCommand};
use fgit_forge::{AccountNumber, ExpectedVersion, PrincipalTokenNumber};
use fgit_identity::agent::AgentCredentialId;
use fgit_types::{PrincipalId, RefusalCode};

use super::{
    PlaneChannelRefusal, PlaneCredentialKey, VerifiedPlaneIntent, VerifiedPlaneMessage, json_quote,
};
use crate::{NodeRequestContext, OneNode};

/// A secret returned only by the request that confirms its canonical publication.
/// Neither audit records nor Debug representations contain the token. The core
/// stores only the token digest in the ordinary account or principal-token event.
#[derive(Clone, Eq, PartialEq)]
pub enum IssuedPlaneCredential {
    AccountSession {
        account_number: AccountNumber,
        principal: PrincipalId,
        session_id: u64,
        issued_at: u64,
        expires_at: u64,
        token: String,
    },
    PersonalAccessToken {
        account_number: AccountNumber,
        principal: PrincipalId,
        token_number: PrincipalTokenNumber,
        expires_at: Option<u64>,
        token: String,
    },
    AgentCredential {
        account_number: AccountNumber,
        principal: PrincipalId,
        credential_id: AgentCredentialId,
        agent: PrincipalId,
        issued_at: u64,
        expires_at: u64,
        token: String,
    },
}

impl IssuedPlaneCredential {
    /// The one-time response secret. Callers must not log this value.
    #[must_use]
    pub fn token(&self) -> &str {
        match self {
            Self::AccountSession { token, .. }
            | Self::PersonalAccessToken { token, .. }
            | Self::AgentCredential { token, .. } => token,
        }
    }

    pub(crate) fn response_json(&self) -> String {
        match self {
            Self::AgentCredential {
                account_number,
                principal,
                credential_id,
                agent,
                issued_at,
                expires_at,
                token,
            } => format!(
                "{{\"kind\":\"agent_credential\",\"account_number\":{},\"principal_id\":{},\"credential_id\":{},\"agent_principal_id\":{},\"issued_at\":{},\"expires_at\":{},\"token\":{}}}",
                account_number.get(),
                json_quote(&principal.to_string()),
                json_quote(&credential_id.to_string()),
                json_quote(&agent.to_string()),
                issued_at,
                expires_at,
                json_quote(token),
            ),
            Self::AccountSession {
                account_number,
                principal,
                session_id,
                issued_at,
                expires_at,
                token,
            } => format!(
                "{{\"kind\":\"account_session\",\"account_number\":{},\"principal_id\":{},\"session_id\":{},\"issued_at\":{},\"expires_at\":{},\"token\":{}}}",
                account_number.get(),
                json_quote(&principal.to_string()),
                session_id,
                issued_at,
                expires_at,
                json_quote(token),
            ),
            Self::PersonalAccessToken {
                account_number,
                principal,
                token_number,
                expires_at,
                token,
            } => format!(
                "{{\"kind\":\"personal_access_token\",\"account_number\":{},\"principal_id\":{},\"token_number\":{},\"expires_at\":{},\"token\":{}}}",
                account_number.get(),
                json_quote(&principal.to_string()),
                token_number.get(),
                expires_at.map_or_else(|| "null".to_owned(), |value| value.to_string()),
                json_quote(token),
            ),
        }
    }
}

impl fmt::Debug for IssuedPlaneCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AgentCredential {
                account_number,
                principal,
                credential_id,
                agent,
                expires_at,
                ..
            } => f
                .debug_struct("AgentCredential")
                .field("account_number", account_number)
                .field("principal", principal)
                .field("credential_id", credential_id)
                .field("agent", agent)
                .field("expires_at", expires_at)
                .field("token", &"[REDACTED]")
                .finish(),
            Self::AccountSession {
                account_number,
                principal,
                session_id,
                expires_at,
                ..
            } => f
                .debug_struct("AccountSession")
                .field("account_number", account_number)
                .field("principal", principal)
                .field("session_id", session_id)
                .field("expires_at", expires_at)
                .field("token", &"[REDACTED]")
                .finish(),
            Self::PersonalAccessToken {
                account_number,
                principal,
                token_number,
                expires_at,
                ..
            } => f
                .debug_struct("PersonalAccessToken")
                .field("account_number", account_number)
                .field("principal", principal)
                .field("token_number", token_number)
                .field("expires_at", expires_at)
                .field("token", &"[REDACTED]")
                .finish(),
        }
    }
}

fn unavailable(error: impl fmt::Display) -> PlaneChannelRefusal {
    PlaneChannelRefusal::Unavailable {
        detail: error.to_string(),
    }
}

fn refused(code: RefusalCode) -> PlaneChannelRefusal {
    PlaneChannelRefusal::IntentRefused { code }
}

impl OneNode {
    pub(super) async fn prepare_plane_credential_in(
        &self,
        request: &NodeRequestContext,
        verified: &VerifiedPlaneMessage,
        credential_key: Option<&PlaneCredentialKey>,
    ) -> Result<(PrincipalId, PlaneCommand, Option<IssuedPlaneCredential>), PlaneChannelRefusal>
    {
        match &verified.intent {
            VerifiedPlaneIntent::CreateAgentCredential(intent) => {
                self.prepare_plane_agent_credential_in(request, verified, intent, credential_key)
                    .await
            }
            VerifiedPlaneIntent::StartAccountSession(intent) => {
                let key = credential_key.ok_or(PlaneChannelRefusal::CredentialKeyUnavailable)?;
                let token = key.mint(
                    verified,
                    self.repository_incarnation_id,
                    &intent.credential_key_id,
                    "fg_ses_",
                )?;
                let account = self
                    .read_account_in(request, intent.account_number)
                    .await
                    .map_err(unavailable)?
                    .ok_or_else(|| refused(RefusalCode::EvidenceStale))?;
                let command = AccountCommand {
                    number: intent.account_number,
                    expected_version: ExpectedVersion::Exactly(intent.expected_version),
                    action: AccountAction::StartSession {
                        session_id: intent.session_id,
                        token_sha256: sha256_digest(token.as_bytes()),
                        strength_tag: u32::from(intent.strength_tag),
                        issued_at: intent.issued_at,
                        expires_at: intent.expires_at,
                        label: intent.label.clone(),
                    },
                };
                Ok((
                    intent.actor,
                    PlaneCommand::Account(command),
                    Some(IssuedPlaneCredential::AccountSession {
                        account_number: account.number,
                        principal: account.principal,
                        session_id: intent.session_id,
                        issued_at: intent.issued_at,
                        expires_at: intent.expires_at,
                        token,
                    }),
                ))
            }
            VerifiedPlaneIntent::CreateAccountToken(intent) => {
                let key = credential_key.ok_or(PlaneChannelRefusal::CredentialKeyUnavailable)?;
                let token = key.mint(
                    verified,
                    self.repository_incarnation_id,
                    &intent.credential_key_id,
                    "fg_pat_",
                )?;
                let account = self
                    .read_account_in(request, intent.account_number)
                    .await
                    .map_err(unavailable)?
                    .ok_or_else(|| refused(RefusalCode::EvidenceStale))?;
                // This precheck avoids preparing a known-refused token. The ordinary
                // token validator checks lifecycle again on every deciding CAS basis.
                if !account.lifecycle.is_active() {
                    return Err(refused(RefusalCode::ProtectedRefTransitionDenied));
                }
                let command = PrincipalTokenCommand {
                    number: intent.token_number,
                    expected_version: ExpectedVersion::NewStream,
                    action: PrincipalTokenAction::Create {
                        principal: account.principal,
                        token_sha256: sha256_digest(token.as_bytes()),
                        scopes: intent.scopes.clone(),
                        ref_scope_spec: intent.ref_scope_spec.clone(),
                        expires_at: intent.expires_at,
                        label: intent.label.clone(),
                    },
                };
                Ok((
                    intent.actor,
                    PlaneCommand::PrincipalToken(command),
                    Some(IssuedPlaneCredential::PersonalAccessToken {
                        account_number: account.number,
                        principal: account.principal,
                        token_number: intent.token_number,
                        expires_at: intent.expires_at,
                        token,
                    }),
                ))
            }
            VerifiedPlaneIntent::RevokeAccountToken(intent) => {
                let account = self
                    .read_account_in(request, intent.account_number)
                    .await
                    .map_err(unavailable)?
                    .ok_or_else(|| refused(RefusalCode::EvidenceStale))?;
                let tokens = self
                    .read_principal_tokens_in(request)
                    .await
                    .map_err(unavailable)?;
                let token = tokens
                    .iter()
                    .find(|token| token.number == intent.token_number)
                    .ok_or_else(|| refused(RefusalCode::EvidenceStale))?;
                // Account and token principal bindings are immutable. Version and
                // actor policy are still checked by canonical token admission.
                if token.principal != account.principal {
                    return Err(refused(RefusalCode::ProtectedRefTransitionDenied));
                }
                let command = PrincipalTokenCommand {
                    number: intent.token_number,
                    expected_version: ExpectedVersion::Exactly(intent.expected_version),
                    action: PrincipalTokenAction::Revoke {
                        reason: intent.reason.clone(),
                    },
                };
                Ok((intent.actor, PlaneCommand::PrincipalToken(command), None))
            }
            _ => Err(super::accounts::malformed(
                "intent does not prepare an account credential",
            )),
        }
    }
}
