//! Canonical immutable repository ownership (`frankengit-epic-zy8q.26`).
//!
//! Records which canonical account (human or organisation) owns a repository.
//! Each repository has its own aggregate stream
//! `AggregateId::RepositoryOwnership(RepositoryId)` (`repo-owner/<32hex>`),
//! written once at `AggregateVersion::FIRST` when the repository is created or
//! imported for that account. Any second owner assignment is structurally
//! refused while the routing-authority decision `frankengit-b5ph` remains open.
//!
//! This is an authorization attribute only — never a placement record, never a
//! local database row, and never the economic tenant / billing domain (FG-104).
//! Downstream consumers (`zy8q.28` private repos, `zy8q.38` capacity caps,
//! `zy8q.40` account close, `zy8q.41` account export) read an account's
//! repositories directly from this canonical state and define no other.

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode, RepositoryId};

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AccountNumber, AggregateId, AggregateVersion, ExpectedVersion};

/// Maximum UTF-8 byte length of an optional human-readable route label recorded
/// alongside immutable `RepositoryId` ownership (e.g. `/acme/app.git`).
pub const MAX_OWNERSHIP_ROUTE_BYTES: usize = 512;

/// Canonical mutation on one repository's ownership stream.
///
/// Only a single immutable `Assign` transition at `AggregateVersion::FIRST` is
/// admitted while `frankengit-b5ph` is open.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepositoryOwnershipAction {
    Assign {
        owner_account: AccountNumber,
        owner_principal: PrincipalId,
        route: String,
    },
}

impl RepositoryOwnershipAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Assign {
                owner_principal,
                route,
                ..
            } => {
                if owner_principal.as_bytes() == &[0; 16] {
                    return Err(invalid_native("repository_ownership.owner_principal"));
                }
                if route.len() > MAX_OWNERSHIP_ROUTE_BYTES || route.chars().any(char::is_control) {
                    return Err(invalid_native("repository_ownership.route"));
                }
                Ok(())
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Assign {
                owner_account,
                owner_principal,
                route,
            } => {
                out.write_scalar(1_u32);
                out.write_scalar(owner_account.get());
                out.write_opaque_id(owner_principal.as_bytes());
                out.write_bytes("repository_ownership.route", route.as_bytes())?;
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("repository_ownership.action")? {
            1 => {
                let raw_account = input.read_scalar::<u64>("repository_ownership.owner_account")?;
                let owner_account = AccountNumber::try_new(raw_account)
                    .ok_or_else(|| invalid_native("repository_ownership.owner_account"))?;
                let owner_principal = PrincipalId::from_bytes(
                    input.read_opaque_id("repository_ownership.owner_principal")?,
                );
                let raw_route = input.read_bytes("repository_ownership.route")?;
                if raw_route.len() > MAX_OWNERSHIP_ROUTE_BYTES {
                    return Err(CodecRefusal::ValueUnrepresentable {
                        field: "repository_ownership.route",
                        observed: raw_route.len() as u64,
                        limit: MAX_OWNERSHIP_ROUTE_BYTES as u64,
                    });
                }
                let route = std::str::from_utf8(raw_route)
                    .map(str::to_owned)
                    .map_err(|_| invalid_native("repository_ownership.route"))?;
                Self::Assign {
                    owner_account,
                    owner_principal,
                    route,
                }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "repository_ownership.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload recording immutable repository ownership.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeRepositoryOwnershipEvent {
    pub actor: PrincipalId,
    pub action: RepositoryOwnershipAction,
}

impl NativeRepositoryOwnershipEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("repository_ownership.actor")?);
        let action = RepositoryOwnershipAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version command assigning one canonical repository owner once.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryOwnershipCommand {
    pub repository_id: RepositoryId,
    pub expected_version: ExpectedVersion,
    pub action: RepositoryOwnershipAction,
}

impl RepositoryOwnershipCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        if self.repository_id.as_bytes() == &[0; 16] {
            return Err(RefusalCode::CanonicalFramingInvalid);
        }
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, RepositoryOwnershipAction::Assign { .. }) => {
                AggregateVersion::FIRST
            }
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::RepositoryOwnership(self.repository_id),
            version,
            payload: ForgeEventPayload::RepositoryOwnershipChangedNative(
                NativeRepositoryOwnershipEvent {
                    actor,
                    action: self.action.clone(),
                },
            ),
        })
    }
}

/// Materialized canonical ownership record for one repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryOwnershipSnapshot {
    pub repository_id: RepositoryId,
    pub version: AggregateVersion,
    pub owner_account: AccountNumber,
    pub owner_principal: PrincipalId,
    pub route: String,
    pub assigned_by: PrincipalId,
}

/// Pure deterministic state transition for immutable repository ownership.
///
/// Only the initial `Assign` at `AggregateVersion::FIRST` is admitted; any
/// subsequent assignment is refused with [`RefusalCode::EvidenceStale`].
pub fn apply_event(
    previous: Option<&RepositoryOwnershipSnapshot>,
    event: &ForgeEvent,
) -> Result<RepositoryOwnershipSnapshot, RefusalCode> {
    let (
        AggregateId::RepositoryOwnership(repository_id),
        ForgeEventPayload::RepositoryOwnershipChangedNative(ev),
    ) = (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    if repository_id.as_bytes() == &[0; 16] {
        return Err(RefusalCode::CanonicalFramingInvalid);
    }
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    if previous.is_some() || event.version != AggregateVersion::FIRST {
        return Err(RefusalCode::EvidenceStale);
    }
    let RepositoryOwnershipAction::Assign {
        owner_account,
        owner_principal,
        route,
    } = &ev.action;
    Ok(RepositoryOwnershipSnapshot {
        repository_id,
        version: event.version,
        owner_account: *owner_account,
        owner_principal: *owner_principal,
        route: route.clone(),
        assigned_by: ev.actor,
    })
}

pub fn validate_event_shape(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::RepositoryOwnership(_));
    let is_payload = matches!(
        event.payload,
        ForgeEventPayload::RepositoryOwnershipChangedNative(_)
    );
    if is_agg != is_payload {
        return Err(invalid_native("repository_ownership.aggregate"));
    }
    if let AggregateId::RepositoryOwnership(repo_id) = event.aggregate
        && repo_id.as_bytes() == &[0; 16]
    {
        return Err(invalid_native("repository_ownership.repository_id"));
    }
    if let ForgeEventPayload::RepositoryOwnershipChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_codec::DecodeLimits;
    use fgit_codec::wire::{decode_body, encode_body};

    #[test]
    fn first_owner_assignment_is_accepted_and_second_assignment_is_refused() {
        let admin = PrincipalId::from_bytes([1; 16]);
        let alice = PrincipalId::from_bytes([2; 16]);
        let bob = PrincipalId::from_bytes([3; 16]);
        let repo = RepositoryId::from_bytes([0x44; 16]);

        let first = RepositoryOwnershipCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::NewStream,
            action: RepositoryOwnershipAction::Assign {
                owner_account: AccountNumber::FIRST,
                owner_principal: alice,
                route: "/alice/app.git".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        let encoded = encode_body(&first).unwrap();
        let decoded: ForgeEvent = decode_body(&encoded, DecodeLimits::DEFAULT).unwrap();
        assert_eq!(first, decoded);

        let snap = apply_event(None, &decoded).unwrap();
        assert_eq!(snap.repository_id, repo);
        assert_eq!(snap.owner_account, AccountNumber::FIRST);
        assert_eq!(snap.owner_principal, alice);
        assert_eq!(snap.route, "/alice/app.git");

        // Second owner assignment (even for another account) is refused.
        let second = RepositoryOwnershipCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::NewStream,
            action: RepositoryOwnershipAction::Assign {
                owner_account: AccountNumber::try_new(2).unwrap(),
                owner_principal: bob,
                route: "/bob/app.git".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap), &second),
            Err(RefusalCode::EvidenceStale)
        );

        // Even attempting version 2 at command-build time is refused.
        let v2_cmd = RepositoryOwnershipCommand {
            repository_id: repo,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: RepositoryOwnershipAction::Assign {
                owner_account: AccountNumber::try_new(2).unwrap(),
                owner_principal: bob,
                route: "/bob/app.git".into(),
            },
        }
        .proposed_event(admin);
        assert_eq!(v2_cmd, Err(RefusalCode::EvidenceStale));
    }
}
