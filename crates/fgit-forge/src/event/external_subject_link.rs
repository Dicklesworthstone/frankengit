//! Canonical external-subject link table for `fg` principals
//! (`frankengit-epic-zy8q.69`).
//!
//! Maps external identity provider `(issuer, subject)` pairs 1:1 to canonical
//! [`PrincipalId`]s inside the same `RepositoryAuthorityHead` event log that
//! owns principal tokens, deploy keys, accounts, organisations, and teams.
//! Native sign-in (`zy8q.63`), edge SSO (`zy8q.62`), and both SCIM endpoints
//! (`zy8q.43`, `zy8q.64`) share this single canonical table and define no other.

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode};

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AggregateId, AggregateVersion, ExpectedVersion};

/// Maximum UTF-8 byte length of an identity provider issuer string (e.g., OIDC `iss` URL).
pub const MAX_EXTERNAL_ISSUER_BYTES: usize = 256;
/// Maximum UTF-8 byte length of an identity provider subject identifier (`sub`).
pub const MAX_EXTERNAL_SUBJECT_BYTES: usize = 256;
/// Maximum UTF-8 byte length of an operator unlink reason.
pub const MAX_UNLINK_REASON_BYTES: usize = 256;

/// Canonical `(issuer, subject)` binding attached to one `fg` principal.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ExternalSubjectBinding {
    pub issuer: String,
    pub subject: String,
}

impl ExternalSubjectBinding {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        validate_nonempty_token(
            &self.issuer,
            MAX_EXTERNAL_ISSUER_BYTES,
            "ext_subject.issuer",
        )?;
        validate_nonempty_subject(
            &self.subject,
            MAX_EXTERNAL_SUBJECT_BYTES,
            "ext_subject.subject",
        )?;
        Ok(())
    }
}

/// Canonical mutations on one principal's external-subject link stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExternalSubjectLinkAction {
    /// Link exact `(issuer, subject)` to `principal`.
    /// Fails closed if `principal` already has an active link or if
    /// `(issuer, subject)` is already actively linked to another principal.
    Link { issuer: String, subject: String },
    /// Explicit operator unlink removing the active `(issuer, subject)` link.
    Unlink { reason: String },
}

impl ExternalSubjectLinkAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Link { issuer, subject } => ExternalSubjectBinding {
                issuer: issuer.clone(),
                subject: subject.clone(),
            }
            .validate(),
            Self::Unlink { reason } => {
                if reason.len() > MAX_UNLINK_REASON_BYTES || reason.chars().any(char::is_control) {
                    return Err(invalid_native("ext_subject.unlink_reason"));
                }
                Ok(())
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Link { issuer, subject } => {
                out.write_scalar(1_u32);
                out.write_bytes("ext_subject.issuer", issuer.as_bytes())?;
                out.write_bytes("ext_subject.subject", subject.as_bytes())?;
            }
            Self::Unlink { reason } => {
                out.write_scalar(2_u32);
                out.write_bytes("ext_subject.unlink_reason", reason.as_bytes())?;
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("ext_subject.action")? {
            1 => {
                let issuer = read_utf8(input, "ext_subject.issuer", MAX_EXTERNAL_ISSUER_BYTES)?;
                let subject = read_utf8(input, "ext_subject.subject", MAX_EXTERNAL_SUBJECT_BYTES)?;
                Self::Link { issuer, subject }
            }
            2 => {
                let reason =
                    read_utf8(input, "ext_subject.unlink_reason", MAX_UNLINK_REASON_BYTES)?;
                Self::Unlink { reason }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "ext_subject.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for an external-subject link transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeExternalSubjectLinkEvent {
    pub actor: PrincipalId,
    pub action: ExternalSubjectLinkAction,
}

impl NativeExternalSubjectLinkEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.actor.as_bytes() == &[0; 16] {
            return Err(invalid_native("ext_subject.actor"));
        }
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("ext_subject.actor")?);
        let action = ExternalSubjectLinkAction::read(input)?;
        let ev = Self { actor, action };
        ev.validate()?;
        Ok(ev)
    }
}

/// Exact-version command targeting one principal's external-subject link stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalSubjectLinkCommand {
    pub principal: PrincipalId,
    pub expected_version: ExpectedVersion,
    pub action: ExternalSubjectLinkAction,
}

impl ExternalSubjectLinkCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        if self.principal.as_bytes() == &[0; 16] || actor.as_bytes() == &[0; 16] {
            return Err(RefusalCode::CanonicalFramingInvalid);
        }
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, ExternalSubjectLinkAction::Link { .. }) => {
                AggregateVersion::FIRST
            }
            (
                ExpectedVersion::Exactly(prev),
                ExternalSubjectLinkAction::Link { .. } | ExternalSubjectLinkAction::Unlink { .. },
            ) => AggregateVersion::try_new(
                prev.get()
                    .checked_add(1)
                    .ok_or(RefusalCode::ResourceBudgetExceeded)?,
            )
            .ok_or(RefusalCode::ResourceBudgetExceeded)?,
            (ExpectedVersion::NewStream, ExternalSubjectLinkAction::Unlink { .. }) => {
                return Err(RefusalCode::EvidenceStale);
            }
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::ExternalSubjectLink(self.principal),
            version,
            payload: ForgeEventPayload::ExternalSubjectLinkChangedNative(
                NativeExternalSubjectLinkEvent {
                    actor,
                    action: self.action.clone(),
                },
            ),
        })
    }
}

/// Materialized canonical external-subject link state for one principal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalSubjectLinkSnapshot {
    pub principal: PrincipalId,
    pub version: AggregateVersion,
    pub active: Option<ExternalSubjectBinding>,
    pub last_actor: PrincipalId,
    pub last_unlink_reason: Option<String>,
}

impl ExternalSubjectLinkSnapshot {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active.is_some()
    }
}

/// Pure deterministic state-machine transition for one principal's
/// external-subject link stream.
pub fn apply_event(
    previous: Option<&ExternalSubjectLinkSnapshot>,
    event: &ForgeEvent,
) -> Result<ExternalSubjectLinkSnapshot, RefusalCode> {
    let (
        AggregateId::ExternalSubjectLink(principal),
        ForgeEventPayload::ExternalSubjectLinkChangedNative(ev),
    ) = (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    if principal.as_bytes() == &[0; 16] {
        return Err(RefusalCode::CanonicalFramingInvalid);
    }
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;

    match (previous, &ev.action) {
        (None, ExternalSubjectLinkAction::Link { issuer, subject }) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(ExternalSubjectLinkSnapshot {
                principal,
                version: event.version,
                active: Some(ExternalSubjectBinding {
                    issuer: issuer.clone(),
                    subject: subject.clone(),
                }),
                last_actor: ev.actor,
                last_unlink_reason: None,
            })
        }
        (Some(prev), ExternalSubjectLinkAction::Link { issuer, subject }) => {
            if prev.principal != principal
                || !prev.version.is_immediate_predecessor_of(event.version)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            // A second subject claiming an already-linked principal MUST be refused!
            if prev.active.is_some() {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(ExternalSubjectLinkSnapshot {
                principal,
                version: event.version,
                active: Some(ExternalSubjectBinding {
                    issuer: issuer.clone(),
                    subject: subject.clone(),
                }),
                last_actor: ev.actor,
                last_unlink_reason: None,
            })
        }
        (Some(prev), ExternalSubjectLinkAction::Unlink { reason }) => {
            if prev.principal != principal
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.active.is_none()
            {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(ExternalSubjectLinkSnapshot {
                principal,
                version: event.version,
                active: None,
                last_actor: ev.actor,
                last_unlink_reason: Some(reason.clone()),
            })
        }
        (None, ExternalSubjectLinkAction::Unlink { .. }) => Err(RefusalCode::EvidenceStale),
    }
}

pub(super) fn validate_event_shape(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::ExternalSubjectLink(_));
    let is_payload = matches!(
        event.payload,
        ForgeEventPayload::ExternalSubjectLinkChangedNative(_)
    );
    if is_agg != is_payload {
        return Err(invalid_native("ext_subject.aggregate_kind"));
    }
    if let AggregateId::ExternalSubjectLink(principal) = event.aggregate
        && principal.as_bytes() == &[0; 16]
    {
        return Err(invalid_native("ext_subject.principal"));
    }
    if let ForgeEventPayload::ExternalSubjectLinkChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

fn validate_nonempty_token(raw: &str, max: usize, field: &'static str) -> Result<(), CodecRefusal> {
    if raw.is_empty() || raw.len() > max || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid_native(field));
    }
    Ok(())
}

fn validate_nonempty_subject(
    raw: &str,
    max: usize,
    field: &'static str,
) -> Result<(), CodecRefusal> {
    if raw.trim().is_empty() || raw.len() > max || raw.chars().any(char::is_control) {
        return Err(invalid_native(field));
    }
    Ok(())
}

fn read_utf8(
    input: &mut Decoder<'_>,
    field: &'static str,
    max: usize,
) -> Result<String, CodecRefusal> {
    let bytes = input.read_bytes(field)?;
    if bytes.len() > max {
        return Err(invalid_native(field));
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| invalid_native(field))
}

#[cfg(test)]
mod tests {
    use fgit_codec::DecodeLimits;
    use fgit_codec::wire::{decode_body, encode_body};

    use super::*;

    const ADMIN: PrincipalId = PrincipalId::from_bytes([0x11; 16]);
    const ALICE: PrincipalId = PrincipalId::from_bytes([0x22; 16]);

    #[test]
    fn fresh_link_succeeds_and_second_subject_on_already_linked_principal_refuses() {
        let link_1 = ExternalSubjectLinkCommand {
            principal: ALICE,
            expected_version: ExpectedVersion::NewStream,
            action: ExternalSubjectLinkAction::Link {
                issuer: "https://idp.example.invalid".to_owned(),
                subject: "sub-alice-001".to_owned(),
            },
        }
        .proposed_event(ADMIN)
        .expect("fresh link event");

        let wire = encode_body(&link_1).expect("encode link");
        let decoded: ForgeEvent = decode_body(&wire, DecodeLimits::DEFAULT).expect("decode link");
        assert_eq!(decoded, link_1);

        let snap_1 = apply_event(None, &link_1).expect("fresh link succeeds");
        assert!(snap_1.is_active());
        assert_eq!(
            snap_1.active,
            Some(ExternalSubjectBinding {
                issuer: "https://idp.example.invalid".to_owned(),
                subject: "sub-alice-001".to_owned(),
            })
        );

        // Paired refusal: second subject claiming already-linked ALICE MUST refuse!
        let conflicting = ExternalSubjectLinkCommand {
            principal: ALICE,
            expected_version: ExpectedVersion::Exactly(snap_1.version),
            action: ExternalSubjectLinkAction::Link {
                issuer: "https://idp.example.invalid".to_owned(),
                subject: "sub-alice-002".to_owned(),
            },
        }
        .proposed_event(ADMIN)
        .expect("conflicting link event");
        assert_eq!(
            apply_event(Some(&snap_1), &conflicting),
            Err(RefusalCode::EvidenceStale)
        );

        // Explicit unlink succeeds, and fresh re-link after unlink succeeds!
        let unlink = ExternalSubjectLinkCommand {
            principal: ALICE,
            expected_version: ExpectedVersion::Exactly(snap_1.version),
            action: ExternalSubjectLinkAction::Unlink {
                reason: "idp migration".to_owned(),
            },
        }
        .proposed_event(ADMIN)
        .expect("unlink event");
        let snap_2 = apply_event(Some(&snap_1), &unlink).expect("unlink succeeds");
        assert!(!snap_2.is_active());

        let relink = ExternalSubjectLinkCommand {
            principal: ALICE,
            expected_version: ExpectedVersion::Exactly(snap_2.version),
            action: ExternalSubjectLinkAction::Link {
                issuer: "https://idp2.example.invalid".to_owned(),
                subject: "sub-alice-migrated".to_owned(),
            },
        }
        .proposed_event(ADMIN)
        .expect("relink event");
        let snap_3 = apply_event(Some(&snap_2), &relink).expect("relink succeeds");
        assert_eq!(
            snap_3.active,
            Some(ExternalSubjectBinding {
                issuer: "https://idp2.example.invalid".to_owned(),
                subject: "sub-alice-migrated".to_owned(),
            })
        );
    }
}
