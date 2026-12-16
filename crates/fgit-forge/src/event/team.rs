//! Canonical teams and membership transitions
//! (`frankengit-root-doctrine-x2mv.4.13`).
//!
//! Teams use the pre-existing `AggregateId::Team(TeamNumber)` stream. Every
//! team belongs to a canonical [`OrganisationNumber`] and exposes the canonical
//! policy label `<org_slug>/<team_slug>` (always `<= 63` bytes, valid as
//! `fgit_policy::LabelName`) for `actor.teams` evaluation and `fg at` history.

use std::collections::BTreeSet;

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode};

use super::organisation::{MAX_ORG_DISPLAY_NAME_BYTES, MAX_ORG_SLUG_BYTES, validate_slug};
use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{
    AggregateId, AggregateVersion, ExpectedVersion, OrganisationNumber, TeamNumber,
};

pub const MAX_TEAM_SLUG_BYTES: usize = MAX_ORG_SLUG_BYTES;
pub const MAX_TEAM_DISPLAY_NAME_BYTES: usize = MAX_ORG_DISPLAY_NAME_BYTES;
pub const MAX_TEAM_MEMBERS: usize = 256;

/// Canonical mutations on one team stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TeamAction {
    Create {
        organisation: OrganisationNumber,
        slug: String,
        display_name: String,
        /// Sorted, unique initial member principals (may be empty).
        initial_members: Vec<PrincipalId>,
    },
    AddMember {
        principal: PrincipalId,
    },
    RemoveMember {
        principal: PrincipalId,
    },
}

impl TeamAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Create {
                slug,
                display_name,
                initial_members,
                ..
            } => {
                validate_slug(slug, "team.slug")?;
                if display_name.trim().is_empty()
                    || display_name.len() > MAX_TEAM_DISPLAY_NAME_BYTES
                    || display_name.chars().any(char::is_control)
                {
                    return Err(invalid_native("team.display_name"));
                }
                if initial_members.len() > MAX_TEAM_MEMBERS
                    || initial_members.windows(2).any(|p| p[0] >= p[1])
                    || initial_members.iter().any(|p| p.as_bytes() == &[0; 16])
                {
                    return Err(invalid_native("team.initial_members"));
                }
                Ok(())
            }
            Self::AddMember { principal } | Self::RemoveMember { principal } => {
                if principal.as_bytes() == &[0; 16] {
                    return Err(invalid_native("team.member"));
                }
                Ok(())
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Create {
                organisation,
                slug,
                display_name,
                initial_members,
            } => {
                out.write_scalar(1_u32);
                out.write_scalar(organisation.get());
                out.write_bytes("team.slug", slug.as_bytes())?;
                out.write_bytes("team.display_name", display_name.as_bytes())?;
                out.write_scalar(
                    u32::try_from(initial_members.len())
                        .map_err(|_| invalid_native("team.initial_members"))?,
                );
                for member in initial_members {
                    out.write_opaque_id(member.as_bytes());
                }
            }
            Self::AddMember { principal } => {
                out.write_scalar(2_u32);
                out.write_opaque_id(principal.as_bytes());
            }
            Self::RemoveMember { principal } => {
                out.write_scalar(3_u32);
                out.write_opaque_id(principal.as_bytes());
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("team.action")? {
            1 => {
                let org_raw = input.read_scalar::<u64>("team.organisation")?;
                let organisation = OrganisationNumber::try_new(org_raw)
                    .ok_or_else(|| invalid_native("team.organisation"))?;
                let slug = read_utf8(input, "team.slug", MAX_TEAM_SLUG_BYTES)?;
                let display_name =
                    read_utf8(input, "team.display_name", MAX_TEAM_DISPLAY_NAME_BYTES)?;
                let count = input.read_scalar::<u32>("team.initial_members.len")? as usize;
                if count > MAX_TEAM_MEMBERS {
                    return Err(invalid_native("team.initial_members"));
                }
                let mut initial_members = Vec::with_capacity(count);
                for _ in 0..count {
                    initial_members.push(PrincipalId::from_bytes(
                        input.read_opaque_id("team.member")?,
                    ));
                }
                Self::Create {
                    organisation,
                    slug,
                    display_name,
                    initial_members,
                }
            }
            2 => Self::AddMember {
                principal: PrincipalId::from_bytes(input.read_opaque_id("team.member")?),
            },
            3 => Self::RemoveMember {
                principal: PrincipalId::from_bytes(input.read_opaque_id("team.member")?),
            },
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "team.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for a team transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTeamEvent {
    pub actor: PrincipalId,
    pub action: TeamAction,
}

impl NativeTeamEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("team.actor")?);
        let action = TeamAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version command submitted to canonical admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TeamCommand {
    pub number: TeamNumber,
    pub expected_version: ExpectedVersion,
    pub action: TeamAction,
}

impl TeamCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, TeamAction::Create { .. }) => AggregateVersion::FIRST,
            (
                ExpectedVersion::Exactly(prev),
                TeamAction::AddMember { .. } | TeamAction::RemoveMember { .. },
            ) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::Team(self.number),
            version,
            payload: ForgeEventPayload::TeamChangedNative(NativeTeamEvent {
                actor,
                action: self.action.clone(),
            }),
        })
    }
}

/// Materialized canonical state of one team at an authenticated head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TeamSnapshot {
    pub number: TeamNumber,
    pub version: AggregateVersion,
    pub organisation: OrganisationNumber,
    pub slug: String,
    pub display_name: String,
    pub members: BTreeSet<PrincipalId>,
    pub created_by: PrincipalId,
    pub last_actor: PrincipalId,
}

impl TeamSnapshot {
    /// Canonical policy label `<org_slug>/<team_slug>` (always valid as `fgit_policy::LabelName`).
    #[must_use]
    pub fn policy_label(&self, org_slug: &str) -> String {
        format!("{org_slug}/{}", self.slug)
    }
}

/// Apply one canonical team event to its exact predecessor snapshot.
pub fn apply_event(
    previous: Option<&TeamSnapshot>,
    event: &ForgeEvent,
) -> Result<TeamSnapshot, RefusalCode> {
    let (AggregateId::Team(number), ForgeEventPayload::TeamChangedNative(ev)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    match (previous, &ev.action) {
        (
            None,
            TeamAction::Create {
                organisation,
                slug,
                display_name,
                initial_members,
            },
        ) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(TeamSnapshot {
                number,
                version: event.version,
                organisation: *organisation,
                slug: slug.clone(),
                display_name: display_name.clone(),
                members: initial_members.iter().copied().collect(),
                created_by: ev.actor,
                last_actor: ev.actor,
            })
        }
        (Some(prev), TeamAction::AddMember { principal }) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.members.contains(principal)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if prev.members.len() >= MAX_TEAM_MEMBERS {
                return Err(RefusalCode::ResourceBudgetExceeded);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.members.insert(*principal);
            next.last_actor = ev.actor;
            Ok(next)
        }
        (Some(prev), TeamAction::RemoveMember { principal }) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || !prev.members.contains(principal)
            {
                return Err(RefusalCode::EvidenceStale);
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

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::Team(_));
    let is_payload = matches!(event.payload, ForgeEventPayload::TeamChangedNative(_));
    if is_agg != is_payload {
        return Err(invalid_native("team.aggregate_kind"));
    }
    if let ForgeEventPayload::TeamChangedNative(ev) = &event.payload {
        ev.validate()?;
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
    fn team_create_add_remove_and_policy_label() {
        let create = TeamCommand {
            number: TeamNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: TeamAction::Create {
                organisation: OrganisationNumber::FIRST,
                slug: "maintainers".into(),
                display_name: "Maintainers".into(),
                initial_members: vec![p(1)],
            },
        };
        let ev1 = create.proposed_event(p(1)).unwrap();
        let bytes = encode_body(&ForgeEventBatch::of_one(ev1.clone())).unwrap();
        let decoded: ForgeEventBatch = decode_body(&bytes, DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded.events, vec![ev1.clone()]);
        let snap1 = apply_event(None, &ev1).unwrap();
        assert_eq!(snap1.policy_label("acme"), "acme/maintainers");
        assert!(fgit_policy::LabelName::try_new(snap1.policy_label("acme").as_bytes()).is_ok());

        let add = TeamCommand {
            number: TeamNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: TeamAction::AddMember { principal: p(2) },
        }
        .proposed_event(p(1))
        .unwrap();
        let snap2 = apply_event(Some(&snap1), &add).unwrap();
        assert!(snap2.members.contains(&p(2)));

        let rem = TeamCommand {
            number: TeamNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: TeamAction::RemoveMember { principal: p(2) },
        }
        .proposed_event(p(1))
        .unwrap();
        let snap3 = apply_event(Some(&snap2), &rem).unwrap();
        assert!(!snap3.members.contains(&p(2)));
    }
}
