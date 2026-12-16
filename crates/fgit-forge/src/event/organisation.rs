//! Canonical organisations and membership/role transitions
//! (`frankengit-root-doctrine-x2mv.4.13`).
//!
//! Organisations use the pre-existing `AggregateId::Organisation(OrganisationNumber)`
//! stream and publish every membership change through ordinary `RepositoryAuthorityHead`
//! CAS so historical membership is inspectable at any head via `fg at`.

use std::collections::BTreeMap;

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode};

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AggregateId, AggregateVersion, ExpectedVersion, OrganisationNumber};

/// Maximum length of an organisation slug (half of `AsciiSlug`'s 64 bytes so
/// `<org_slug>/<team_slug>` always fits cleanly into `fgit_policy::LabelName`).
pub const MAX_ORG_SLUG_BYTES: usize = 31;
pub const MAX_ORG_DISPLAY_NAME_BYTES: usize = 128;
pub const MAX_ORG_MEMBERS: usize = 256;

/// Role held by a principal within a canonical organisation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OrganisationRole {
    Owner,
    Maintainer,
    Member,
}

impl OrganisationRole {
    #[must_use]
    pub const fn code_point(self) -> u8 {
        match self {
            Self::Owner => 1,
            Self::Maintainer => 2,
            Self::Member => 3,
        }
    }

    pub const fn from_code_point(v: u8) -> Result<Self, CodecRefusal> {
        match v {
            1 => Ok(Self::Owner),
            2 => Ok(Self::Maintainer),
            3 => Ok(Self::Member),
            _ => Err(invalid_native("organisation.role")),
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Maintainer => "maintainer",
            Self::Member => "member",
        }
    }

    #[must_use]
    pub fn parse_label(raw: &str) -> Option<Self> {
        match raw {
            "owner" => Some(Self::Owner),
            "maintainer" => Some(Self::Maintainer),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
}

/// Canonical organisation mutations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrganisationAction {
    Create {
        slug: String,
        display_name: String,
        /// Sorted, unique, non-empty initial owner principals.
        initial_owners: Vec<PrincipalId>,
    },
    AddMember {
        principal: PrincipalId,
        role: OrganisationRole,
    },
    SetRole {
        principal: PrincipalId,
        role: OrganisationRole,
    },
    RemoveMember {
        principal: PrincipalId,
    },
}

impl OrganisationAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Create {
                slug,
                display_name,
                initial_owners,
            } => {
                validate_slug(slug, "organisation.slug")?;
                if display_name.trim().is_empty()
                    || display_name.len() > MAX_ORG_DISPLAY_NAME_BYTES
                    || display_name.chars().any(char::is_control)
                {
                    return Err(invalid_native("organisation.display_name"));
                }
                if initial_owners.is_empty()
                    || initial_owners.len() > MAX_ORG_MEMBERS
                    || initial_owners.windows(2).any(|p| p[0] >= p[1])
                    || initial_owners.iter().any(|p| p.as_bytes() == &[0; 16])
                {
                    return Err(invalid_native("organisation.initial_owners"));
                }
                Ok(())
            }
            Self::AddMember { principal, .. }
            | Self::SetRole { principal, .. }
            | Self::RemoveMember { principal } => {
                if principal.as_bytes() == &[0; 16] {
                    return Err(invalid_native("organisation.member"));
                }
                Ok(())
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Create {
                slug,
                display_name,
                initial_owners,
            } => {
                out.write_scalar(1_u32);
                out.write_bytes("organisation.slug", slug.as_bytes())?;
                out.write_bytes("organisation.display_name", display_name.as_bytes())?;
                out.write_scalar(
                    u32::try_from(initial_owners.len())
                        .map_err(|_| invalid_native("organisation.initial_owners"))?,
                );
                for owner in initial_owners {
                    out.write_opaque_id(owner.as_bytes());
                }
            }
            Self::AddMember { principal, role } => {
                out.write_scalar(2_u32);
                out.write_opaque_id(principal.as_bytes());
                out.write_scalar(role.code_point());
            }
            Self::SetRole { principal, role } => {
                out.write_scalar(3_u32);
                out.write_opaque_id(principal.as_bytes());
                out.write_scalar(role.code_point());
            }
            Self::RemoveMember { principal } => {
                out.write_scalar(4_u32);
                out.write_opaque_id(principal.as_bytes());
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("organisation.action")? {
            1 => {
                let slug = read_utf8(input, "organisation.slug", MAX_ORG_SLUG_BYTES)?;
                let display_name = read_utf8(
                    input,
                    "organisation.display_name",
                    MAX_ORG_DISPLAY_NAME_BYTES,
                )?;
                let count = input.read_scalar::<u32>("organisation.initial_owners.len")? as usize;
                if count == 0 || count > MAX_ORG_MEMBERS {
                    return Err(invalid_native("organisation.initial_owners"));
                }
                let mut initial_owners = Vec::with_capacity(count);
                for _ in 0..count {
                    initial_owners.push(PrincipalId::from_bytes(
                        input.read_opaque_id("organisation.owner")?,
                    ));
                }
                Self::Create {
                    slug,
                    display_name,
                    initial_owners,
                }
            }
            2 => {
                let principal =
                    PrincipalId::from_bytes(input.read_opaque_id("organisation.member")?);
                let role = OrganisationRole::from_code_point(
                    input.read_scalar::<u8>("organisation.role")?,
                )?;
                Self::AddMember { principal, role }
            }
            3 => {
                let principal =
                    PrincipalId::from_bytes(input.read_opaque_id("organisation.member")?);
                let role = OrganisationRole::from_code_point(
                    input.read_scalar::<u8>("organisation.role")?,
                )?;
                Self::SetRole { principal, role }
            }
            4 => {
                let principal =
                    PrincipalId::from_bytes(input.read_opaque_id("organisation.member")?);
                Self::RemoveMember { principal }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "organisation.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for an organisation transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeOrganisationEvent {
    pub actor: PrincipalId,
    pub action: OrganisationAction,
}

impl NativeOrganisationEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("organisation.actor")?);
        let action = OrganisationAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version command submitted to canonical admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrganisationCommand {
    pub number: OrganisationNumber,
    pub expected_version: ExpectedVersion,
    pub action: OrganisationAction,
}

impl OrganisationCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, OrganisationAction::Create { .. }) => {
                AggregateVersion::FIRST
            }
            (
                ExpectedVersion::Exactly(prev),
                OrganisationAction::AddMember { .. }
                | OrganisationAction::SetRole { .. }
                | OrganisationAction::RemoveMember { .. },
            ) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::Organisation(self.number),
            version,
            payload: ForgeEventPayload::OrganisationChangedNative(NativeOrganisationEvent {
                actor,
                action: self.action.clone(),
            }),
        })
    }
}

/// Materialized canonical state of one organisation at an authenticated head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrganisationSnapshot {
    pub number: OrganisationNumber,
    pub version: AggregateVersion,
    pub slug: String,
    pub display_name: String,
    pub members: BTreeMap<PrincipalId, OrganisationRole>,
    pub created_by: PrincipalId,
    pub last_actor: PrincipalId,
}

impl OrganisationSnapshot {
    #[must_use]
    pub fn is_owner(&self, principal: PrincipalId) -> bool {
        self.members.get(&principal) == Some(&OrganisationRole::Owner)
    }

    #[must_use]
    pub fn can_manage_teams(&self, principal: PrincipalId) -> bool {
        matches!(
            self.members.get(&principal),
            Some(OrganisationRole::Owner | OrganisationRole::Maintainer)
        )
    }
}

/// Apply one canonical organisation event to its exact predecessor snapshot.
pub fn apply_event(
    previous: Option<&OrganisationSnapshot>,
    event: &ForgeEvent,
) -> Result<OrganisationSnapshot, RefusalCode> {
    let (AggregateId::Organisation(number), ForgeEventPayload::OrganisationChangedNative(ev)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    match (previous, &ev.action) {
        (
            None,
            OrganisationAction::Create {
                slug,
                display_name,
                initial_owners,
            },
        ) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut members = BTreeMap::new();
            for &owner in initial_owners {
                members.insert(owner, OrganisationRole::Owner);
            }
            Ok(OrganisationSnapshot {
                number,
                version: event.version,
                slug: slug.clone(),
                display_name: display_name.clone(),
                members,
                created_by: ev.actor,
                last_actor: ev.actor,
            })
        }
        (Some(prev), OrganisationAction::AddMember { principal, role }) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.members.contains_key(principal)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if !prev.is_owner(ev.actor) {
                return Err(RefusalCode::ProtectedRefTransitionDenied);
            }
            if prev.members.len() >= MAX_ORG_MEMBERS {
                return Err(RefusalCode::ResourceBudgetExceeded);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.members.insert(*principal, *role);
            next.last_actor = ev.actor;
            Ok(next)
        }
        (Some(prev), OrganisationAction::SetRole { principal, role }) => {
            if prev.number != number || !prev.version.is_immediate_predecessor_of(event.version) {
                return Err(RefusalCode::EvidenceStale);
            }
            if !prev.is_owner(ev.actor) {
                return Err(RefusalCode::ProtectedRefTransitionDenied);
            }
            let Some(&existing) = prev.members.get(principal) else {
                return Err(RefusalCode::EvidenceStale);
            };
            if existing == *role {
                return Err(RefusalCode::EvidenceStale);
            }
            if existing == OrganisationRole::Owner
                && *role != OrganisationRole::Owner
                && owner_count(&prev.members) <= 1
            {
                return Err(RefusalCode::ProtectedRefTransitionDenied);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.members.insert(*principal, *role);
            next.last_actor = ev.actor;
            Ok(next)
        }
        (Some(prev), OrganisationAction::RemoveMember { principal }) => {
            if prev.number != number || !prev.version.is_immediate_predecessor_of(event.version) {
                return Err(RefusalCode::EvidenceStale);
            }
            if !prev.is_owner(ev.actor) {
                return Err(RefusalCode::ProtectedRefTransitionDenied);
            }
            let Some(&existing) = prev.members.get(principal) else {
                return Err(RefusalCode::EvidenceStale);
            };
            if existing == OrganisationRole::Owner && owner_count(&prev.members) <= 1 {
                return Err(RefusalCode::ProtectedRefTransitionDenied);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.members.remove(principal);
            next.last_actor = ev.actor;
            Ok(next)
        }
        _ => Err(RefusalCode::EvidenceStale),
    }
}

fn owner_count(members: &BTreeMap<PrincipalId, OrganisationRole>) -> usize {
    members
        .values()
        .filter(|role| **role == OrganisationRole::Owner)
        .count()
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::Organisation(_));
    let is_payload = matches!(
        event.payload,
        ForgeEventPayload::OrganisationChangedNative(_)
    );
    if is_agg != is_payload {
        return Err(invalid_native("organisation.aggregate_kind"));
    }
    if let ForgeEventPayload::OrganisationChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

pub(crate) fn validate_slug(slug: &str, field: &'static str) -> Result<(), CodecRefusal> {
    if slug.is_empty()
        || slug.len() > MAX_ORG_SLUG_BYTES
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        || slug.starts_with('-')
        || slug.ends_with('-')
    {
        return Err(invalid_native(field));
    }
    Ok(())
}

fn read_utf8(
    input: &mut Decoder<'_>,
    field: &'static str,
    max_len: usize,
) -> Result<String, CodecRefusal> {
    let raw = input.read_bytes(field)?;
    if raw.len() > max_len {
        return Err(CodecRefusal::ValueUnrepresentable {
            field,
            observed: raw.len() as u64,
            limit: max_len as u64,
        });
    }
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| invalid_native(field))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ForgeEventBatch;
    use fgit_codec::{DecodeLimits, decode_body, encode_body};

    fn p(b: u8) -> PrincipalId {
        PrincipalId::from_bytes([b; 16])
    }

    #[test]
    fn organisation_membership_roles_and_last_owner_protection() {
        let create = OrganisationCommand {
            number: OrganisationNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: OrganisationAction::Create {
                slug: "acme".into(),
                display_name: "Acme Corp".into(),
                initial_owners: vec![p(1)],
            },
        };
        let ev1 = create.proposed_event(p(1)).unwrap();
        let bytes = encode_body(&ForgeEventBatch::of_one(ev1.clone())).unwrap();
        let decoded: ForgeEventBatch = decode_body(&bytes, DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded.events, vec![ev1.clone()]);
        let snap1 = apply_event(None, &ev1).unwrap();
        assert!(snap1.is_owner(p(1)));

        // Non-owner cannot add members; owner can.
        let add_by_non_owner = OrganisationCommand {
            number: OrganisationNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: OrganisationAction::AddMember {
                principal: p(2),
                role: OrganisationRole::Member,
            },
        }
        .proposed_event(p(9))
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap1), &add_by_non_owner),
            Err(RefusalCode::ProtectedRefTransitionDenied)
        );

        let add = OrganisationCommand {
            number: OrganisationNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: OrganisationAction::AddMember {
                principal: p(2),
                role: OrganisationRole::Member,
            },
        }
        .proposed_event(p(1))
        .unwrap();
        let snap2 = apply_event(Some(&snap1), &add).unwrap();
        assert_eq!(snap2.members.get(&p(2)), Some(&OrganisationRole::Member));

        // Cannot remove the sole owner.
        let rem_owner = OrganisationCommand {
            number: OrganisationNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: OrganisationAction::RemoveMember { principal: p(1) },
        }
        .proposed_event(p(1))
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap2), &rem_owner),
            Err(RefusalCode::ProtectedRefTransitionDenied)
        );

        // Removing non-owner succeeds.
        let rem_member = OrganisationCommand {
            number: OrganisationNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: OrganisationAction::RemoveMember { principal: p(2) },
        }
        .proposed_event(p(1))
        .unwrap();
        let snap3 = apply_event(Some(&snap2), &rem_member).unwrap();
        assert!(!snap3.members.contains_key(&p(2)));
    }
}
