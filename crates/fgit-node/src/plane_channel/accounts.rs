//! Typed account intents carried by the authenticated plane channel.
use super::{
    MAX_INTENT_BODY_BYTES, PlaneChannelRefusal, PlaneIntentKind, take_array_16, take_array_32,
    take_slice, take_u16, take_u64,
};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion};
use fgit_types::PrincipalId;

/// An exact-version account command asserted by a capability-granted plane key.
/// Session issuance uses a separate server-minted credential contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountPlaneIntent {
    pub actor: PrincipalId,
    pub command: AccountCommand,
}

impl AccountPlaneIntent {
    pub fn kind(&self) -> Result<PlaneIntentKind, PlaneChannelRefusal> {
        match &self.command.action {
            AccountAction::Create { .. } => Ok(PlaneIntentKind::CreateAccount),
            AccountAction::UpdateAttribution { .. } => {
                Ok(PlaneIntentKind::UpdateAccountAttribution)
            }
            AccountAction::EndSession { .. } => Ok(PlaneIntentKind::EndAccountSession),
            AccountAction::EndAllSessions { .. } => Ok(PlaneIntentKind::EndAllAccountSessions),
            AccountAction::AddSshKey { .. } => Ok(PlaneIntentKind::AddAccountSshKey),
            AccountAction::RemoveSshKey { .. } => Ok(PlaneIntentKind::RemoveAccountSshKey),
            AccountAction::StartSession { .. } => Err(malformed(
                "session credentials must be minted by fg, not supplied by the plane",
            )),
            AccountAction::SetReadOnly { .. }
            | AccountAction::RestoreActive { .. }
            | AccountAction::RequestClose { .. }
            | AccountAction::CancelClose { .. }
            | AccountAction::CommitDeletion { .. } => Err(malformed(
                "account lifecycle transitions use canonical account API or trusted-local operator commands",
            )),
        }
    }

    /// Encode a bounded v1 command: big-endian scalars and u16-length UTF-8 strings.
    pub fn encode(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        self.kind()?;
        self.command
            .proposed_event(self.actor)
            .map_err(|_| malformed("invalid account command"))?;
        let mut out = Vec::new();
        out.extend_from_slice(self.actor.as_bytes());
        out.extend_from_slice(&self.command.number.get().to_be_bytes());
        let expected = match self.command.expected_version {
            ExpectedVersion::NewStream => 0,
            ExpectedVersion::Exactly(version) => version.get(),
        };
        out.extend_from_slice(&expected.to_be_bytes());
        match &self.command.action {
            AccountAction::Create {
                principal,
                kind,
                identity,
            } => {
                out.extend_from_slice(principal.as_bytes());
                out.push(match kind {
                    AccountKind::Human => 1,
                    AccountKind::Organisation => 2,
                });
                match identity {
                    AccountIdentityKey::ExternalNumericId {
                        provider,
                        external_id,
                        login,
                    } => {
                        out.push(1);
                        put_string(&mut out, provider)?;
                        out.extend_from_slice(&external_id.to_be_bytes());
                        put_string(&mut out, login)?;
                    }
                    AccountIdentityKey::VerifiedEmail { email } => {
                        out.push(2);
                        put_string(&mut out, email)?;
                    }
                    AccountIdentityKey::OperatorHandle { handle } => {
                        out.push(3);
                        put_string(&mut out, handle)?;
                    }
                }
            }
            AccountAction::UpdateAttribution { login } => put_string(&mut out, login)?,
            AccountAction::EndSession { session_id, reason } => {
                out.extend_from_slice(&session_id.to_be_bytes());
                put_string(&mut out, reason)?;
            }
            AccountAction::EndAllSessions { reason } => put_string(&mut out, reason)?,
            AccountAction::AddSshKey {
                key_id,
                public_key,
                label,
            } => {
                out.extend_from_slice(&key_id.to_be_bytes());
                out.extend_from_slice(public_key);
                put_string(&mut out, label)?;
            }
            AccountAction::RemoveSshKey { key_id, reason } => {
                out.extend_from_slice(&key_id.to_be_bytes());
                put_string(&mut out, reason)?;
            }
            AccountAction::StartSession { .. } => {
                return Err(malformed("session credentials must be minted by fg"));
            }
            AccountAction::SetReadOnly { .. }
            | AccountAction::RestoreActive { .. }
            | AccountAction::RequestClose { .. }
            | AccountAction::CancelClose { .. }
            | AccountAction::CommitDeletion { .. } => {
                return Err(malformed(
                    "account lifecycle transitions use canonical account API or trusted-local operator commands",
                ));
            }
        }
        check_length(out.len())?;
        Ok(out)
    }

    /// Decode an already authenticated and capability-checked kind. Account,
    /// session and key IDs must be positive; trailing bytes are refused.
    pub fn decode(kind: PlaneIntentKind, bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        check_length(bytes.len())?;
        let mut cursor = 0;
        let actor = PrincipalId::from_bytes(take_array_16(bytes, &mut cursor, "account.actor")?);
        let number = AccountNumber::try_new(take_u64(bytes, &mut cursor, "account.number")?)
            .ok_or_else(|| malformed("account number must be positive"))?;
        let expected = take_u64(bytes, &mut cursor, "account.expected_version")?;
        let expected_version = match AggregateVersion::try_new(expected) {
            Some(version) => ExpectedVersion::Exactly(version),
            None => ExpectedVersion::NewStream,
        };
        let action = match kind {
            PlaneIntentKind::CreateAccount => {
                let principal = PrincipalId::from_bytes(take_array_16(
                    bytes,
                    &mut cursor,
                    "account.principal",
                )?);
                let kind = match take_slice(bytes, &mut cursor, 1, "account.kind")?[0] {
                    1 => AccountKind::Human,
                    2 => AccountKind::Organisation,
                    _ => return Err(malformed("unknown account kind")),
                };
                let identity = match take_slice(bytes, &mut cursor, 1, "account.identity")?[0] {
                    1 => AccountIdentityKey::ExternalNumericId {
                        provider: get_string(bytes, &mut cursor, "account.provider")?,
                        external_id: take_u64(bytes, &mut cursor, "account.external_id")?,
                        login: get_string(bytes, &mut cursor, "account.login")?,
                    },
                    2 => AccountIdentityKey::VerifiedEmail {
                        email: get_string(bytes, &mut cursor, "account.email")?,
                    },
                    3 => AccountIdentityKey::OperatorHandle {
                        handle: get_string(bytes, &mut cursor, "account.handle")?,
                    },
                    _ => return Err(malformed("unknown account identity kind")),
                };
                AccountAction::Create {
                    principal,
                    kind,
                    identity,
                }
            }
            PlaneIntentKind::UpdateAccountAttribution => AccountAction::UpdateAttribution {
                login: get_string(bytes, &mut cursor, "account.login")?,
            },
            PlaneIntentKind::EndAccountSession => AccountAction::EndSession {
                session_id: take_u64(bytes, &mut cursor, "account.session_id")?,
                reason: get_string(bytes, &mut cursor, "account.reason")?,
            },
            PlaneIntentKind::EndAllAccountSessions => AccountAction::EndAllSessions {
                reason: get_string(bytes, &mut cursor, "account.reason")?,
            },
            PlaneIntentKind::AddAccountSshKey => AccountAction::AddSshKey {
                key_id: take_u64(bytes, &mut cursor, "account.ssh_key_id")?,
                public_key: take_array_32(bytes, &mut cursor, "account.ssh_public_key")?,
                label: get_string(bytes, &mut cursor, "account.label")?,
            },
            PlaneIntentKind::RemoveAccountSshKey => AccountAction::RemoveSshKey {
                key_id: take_u64(bytes, &mut cursor, "account.ssh_key_id")?,
                reason: get_string(bytes, &mut cursor, "account.reason")?,
            },
            _ => return Err(malformed("intent kind is not an account command")),
        };
        if cursor != bytes.len() {
            return Err(malformed("trailing bytes after account intent"));
        }
        let command = AccountCommand {
            number,
            expected_version,
            action,
        };
        command
            .proposed_event(actor)
            .map_err(|_| malformed("invalid account command"))?;
        Ok(Self { actor, command })
    }
}

const fn check_length(observed: usize) -> Result<(), PlaneChannelRefusal> {
    if observed > MAX_INTENT_BODY_BYTES {
        Err(PlaneChannelRefusal::OversizedBody {
            observed,
            limit: MAX_INTENT_BODY_BYTES,
        })
    } else {
        Ok(())
    }
}
pub(super) fn malformed(detail: &str) -> PlaneChannelRefusal {
    PlaneChannelRefusal::MalformedMessage {
        detail: detail.to_owned(),
    }
}
pub(super) fn put_string(out: &mut Vec<u8>, value: &str) -> Result<(), PlaneChannelRefusal> {
    let len =
        u16::try_from(value.len()).map_err(|_| malformed("account string exceeds wire bound"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}
pub(super) fn get_string(
    bytes: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<String, PlaneChannelRefusal> {
    let len = usize::from(take_u16(bytes, cursor, field)?);
    std::str::from_utf8(take_slice(bytes, cursor, len, field)?)
        .map(str::to_owned)
        .map_err(|_| malformed("account string is not UTF-8"))
}
