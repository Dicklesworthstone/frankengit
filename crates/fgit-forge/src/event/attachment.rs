//! Canonical repository attachment records (`frankengit-epic-zy8q.32`).
//!
//! An attachment record references an existing issue, pull request, or comment
//! and commits to an immutable uploaded payload stored in
//! `fgit_object_fabric::artifact::storage` under `(tenant, repository,
//! incarnation, "forge-attachments-v1")`. Deletion publishes a canonical
//! `Delete` event so bytes become unreachable and are reclaimed only through
//! the authenticated `fg gc` path.

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode};

use super::release::{
    DEFAULT_MAX_ASSET_BYTES, HARD_MAX_ASSET_BYTES, MAX_ASSET_NAME_BYTES, MAX_MEDIA_TYPE_BYTES,
    validate_media_type, validate_safe_filename,
};
use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{
    AggregateId, AggregateVersion, AttachmentNumber, ExpectedVersion, IssueNumber,
    PullRequestNumber,
};

/// Default per-attachment byte ceiling matching `LocalArtifactStore` default (64 MiB).
pub const DEFAULT_MAX_ATTACHMENT_BYTES: u64 = DEFAULT_MAX_ASSET_BYTES;
/// Hard per-attachment byte ceiling matching `LocalArtifactStore` maximum (512 MiB).
pub const HARD_MAX_ATTACHMENT_BYTES: u64 = HARD_MAX_ASSET_BYTES;

/// Lifecycle state of a canonical attachment record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentState {
    Live,
    Deleted,
}

/// Canonical repository entity that owns/references an attachment.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AttachmentTarget {
    Issue(IssueNumber),
    PullRequest(PullRequestNumber),
    IssueComment {
        issue: IssueNumber,
        comment_index: u64,
    },
    PullRequestComment {
        pull_request: PullRequestNumber,
        comment_index: u64,
    },
}

impl AttachmentTarget {
    pub const fn validate(self) -> Result<(), CodecRefusal> {
        match self {
            Self::Issue(_) | Self::PullRequest(_) => Ok(()),
            Self::IssueComment { comment_index, .. }
            | Self::PullRequestComment { comment_index, .. } => {
                if comment_index == 0 {
                    return Err(invalid_native("attachment.target.comment_index"));
                }
                Ok(())
            }
        }
    }

    /// Canonical wire string representation (`issue:1`, `pull:2`, `issue-comment:1:3`, `pull-comment:2:1`).
    #[must_use]
    pub fn wire_label(self) -> String {
        match self {
            Self::Issue(n) => format!("issue:{n}"),
            Self::PullRequest(n) => format!("pull:{n}"),
            Self::IssueComment {
                issue,
                comment_index,
            } => format!("issue-comment:{issue}:{comment_index}"),
            Self::PullRequestComment {
                pull_request,
                comment_index,
            } => format!("pull-comment:{pull_request}:{comment_index}"),
        }
    }

    /// Parse canonical target syntax (`issue:<n>`, `pull:<n>`, `issue-comment:<n>:<idx>`, `pull-comment:<n>:<idx>`).
    #[must_use]
    pub fn parse_wire_label(raw: &str) -> Option<Self> {
        let parts: Vec<&str> = raw.split(':').collect();
        match parts.as_slice() {
            ["issue", n] => Some(Self::Issue(IssueNumber::try_new(n.parse::<u64>().ok()?)?)),
            ["pull", n] => Some(Self::PullRequest(PullRequestNumber::try_new(
                n.parse::<u64>().ok()?,
            )?)),
            ["issue-comment", n, idx] => {
                let comment_index = idx.parse::<u64>().ok()?;
                if comment_index == 0 {
                    return None;
                }
                Some(Self::IssueComment {
                    issue: IssueNumber::try_new(n.parse::<u64>().ok()?)?,
                    comment_index,
                })
            }
            ["pull-comment", n, idx] => {
                let comment_index = idx.parse::<u64>().ok()?;
                if comment_index == 0 {
                    return None;
                }
                Some(Self::PullRequestComment {
                    pull_request: PullRequestNumber::try_new(n.parse::<u64>().ok()?)?,
                    comment_index,
                })
            }
            _ => None,
        }
    }

    fn write(self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Issue(n) => {
                out.write_scalar(1_u32);
                out.write_scalar(n.get());
            }
            Self::PullRequest(n) => {
                out.write_scalar(2_u32);
                out.write_scalar(n.get());
            }
            Self::IssueComment {
                issue,
                comment_index,
            } => {
                out.write_scalar(3_u32);
                out.write_scalar(issue.get());
                out.write_scalar(comment_index);
            }
            Self::PullRequestComment {
                pull_request,
                comment_index,
            } => {
                out.write_scalar(4_u32);
                out.write_scalar(pull_request.get());
                out.write_scalar(comment_index);
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let target = match input.read_scalar::<u32>("attachment.target.kind")? {
            1 => {
                let raw = input.read_scalar::<u64>("attachment.target.issue")?;
                Self::Issue(
                    IssueNumber::try_new(raw)
                        .ok_or_else(|| invalid_native("attachment.target.issue"))?,
                )
            }
            2 => {
                let raw = input.read_scalar::<u64>("attachment.target.pull_request")?;
                Self::PullRequest(
                    PullRequestNumber::try_new(raw)
                        .ok_or_else(|| invalid_native("attachment.target.pull_request"))?,
                )
            }
            3 => {
                let raw = input.read_scalar::<u64>("attachment.target.issue")?;
                let comment_index = input.read_scalar::<u64>("attachment.target.comment_index")?;
                Self::IssueComment {
                    issue: IssueNumber::try_new(raw)
                        .ok_or_else(|| invalid_native("attachment.target.issue"))?,
                    comment_index,
                }
            }
            4 => {
                let raw = input.read_scalar::<u64>("attachment.target.pull_request")?;
                let comment_index = input.read_scalar::<u64>("attachment.target.comment_index")?;
                Self::PullRequestComment {
                    pull_request: PullRequestNumber::try_new(raw)
                        .ok_or_else(|| invalid_native("attachment.target.pull_request"))?,
                    comment_index,
                }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "attachment.target.kind",
                    observed,
                    offset,
                });
            }
        };
        target.validate()?;
        Ok(target)
    }
}

/// Canonical attachment mutations admitted through ordinary repository admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttachmentAction {
    Create {
        target: AttachmentTarget,
        filename: String,
        media_type: String,
        byte_length: u64,
        sha256: [u8; 32],
    },
    Delete,
}

impl AttachmentAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Create {
                target,
                filename,
                media_type,
                byte_length,
                ..
            } => {
                target.validate()?;
                validate_safe_filename(filename, "attachment.filename")?;
                validate_media_type(media_type, "attachment.media_type")?;
                if *byte_length > HARD_MAX_ATTACHMENT_BYTES {
                    return Err(CodecRefusal::ValueUnrepresentable {
                        field: "attachment.byte_length",
                        observed: *byte_length,
                        limit: HARD_MAX_ATTACHMENT_BYTES,
                    });
                }
                Ok(())
            }
            Self::Delete => Ok(()),
        }
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Delete => "delete",
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_scalar(match self {
            Self::Create { .. } => 1_u32,
            Self::Delete => 2_u32,
        });
        if let Self::Create {
            target,
            filename,
            media_type,
            byte_length,
            sha256,
        } = self
        {
            target.write(out)?;
            out.write_bytes("attachment.filename", filename.as_bytes())?;
            out.write_bytes("attachment.media_type", media_type.as_bytes())?;
            out.write_scalar(*byte_length);
            out.write_raw(sha256);
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("attachment.action")? {
            1 => {
                let target = AttachmentTarget::read(input)?;
                let filename = read_utf8(input, "attachment.filename", MAX_ASSET_NAME_BYTES)?;
                let media_type = read_utf8(input, "attachment.media_type", MAX_MEDIA_TYPE_BYTES)?;
                let byte_length = input.read_scalar::<u64>("attachment.byte_length")?;
                let mut sha256 = [0_u8; 32];
                sha256.copy_from_slice(input.take("attachment.sha256", 32)?);
                Self::Create {
                    target,
                    filename,
                    media_type,
                    byte_length,
                    sha256,
                }
            }
            2 => Self::Delete,
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "attachment.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for a native attachment transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAttachmentEvent {
    pub actor: PrincipalId,
    pub action: AttachmentAction,
}

impl NativeAttachmentEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("attachment.actor")?);
        let action = AttachmentAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version command submitted to canonical repository admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachmentCommand {
    pub number: AttachmentNumber,
    pub expected_version: ExpectedVersion,
    pub action: AttachmentAction,
}

impl AttachmentCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, AttachmentAction::Create { .. }) => {
                AggregateVersion::FIRST
            }
            (ExpectedVersion::Exactly(prev), AttachmentAction::Delete) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::Attachment(self.number),
            version,
            payload: ForgeEventPayload::AttachmentChangedNative(NativeAttachmentEvent {
                actor,
                action: self.action.clone(),
            }),
        })
    }
}

/// Materialized canonical state of one attachment record at an authenticated head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachmentSnapshot {
    pub number: AttachmentNumber,
    pub version: AggregateVersion,
    pub state: AttachmentState,
    pub target: AttachmentTarget,
    pub filename: String,
    pub media_type: String,
    pub byte_length: u64,
    pub sha256: [u8; 32],
    pub created_by: PrincipalId,
    pub last_actor: PrincipalId,
}

impl AttachmentSnapshot {
    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self.state, AttachmentState::Live)
    }

    #[must_use]
    pub const fn live_bytes(&self) -> u64 {
        if self.is_live() { self.byte_length } else { 0 }
    }
}

/// Apply one canonical attachment event to its exact predecessor snapshot.
pub fn apply_event(
    previous: Option<&AttachmentSnapshot>,
    event: &ForgeEvent,
) -> Result<AttachmentSnapshot, RefusalCode> {
    let (AggregateId::Attachment(number), ForgeEventPayload::AttachmentChangedNative(change)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    change
        .validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    match (previous, &change.action) {
        (
            None,
            AttachmentAction::Create {
                target,
                filename,
                media_type,
                byte_length,
                sha256,
            },
        ) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(AttachmentSnapshot {
                number,
                version: event.version,
                state: AttachmentState::Live,
                target: *target,
                filename: filename.clone(),
                media_type: media_type.clone(),
                byte_length: *byte_length,
                sha256: *sha256,
                created_by: change.actor,
                last_actor: change.actor,
            })
        }
        (Some(prev), AttachmentAction::Delete) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.state != AttachmentState::Live
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.state = AttachmentState::Deleted;
            next.last_actor = change.actor;
            Ok(next)
        }
        _ => Err(RefusalCode::EvidenceStale),
    }
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::Attachment(_));
    let is_payload = matches!(event.payload, ForgeEventPayload::AttachmentChangedNative(_));
    if is_agg != is_payload {
        return Err(invalid_native("attachment.aggregate_kind"));
    }
    if let ForgeEventPayload::AttachmentChangedNative(change) = &event.payload {
        change.validate()?;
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
    use fgit_codec::{decode_body, encode_body};

    fn actor() -> PrincipalId {
        PrincipalId::from_bytes([0xB2; 16])
    }

    #[test]
    fn attachment_encoding_targets_transitions_and_paired_refusals() {
        for (target, label) in [
            (AttachmentTarget::Issue(IssueNumber::FIRST), "issue:1"),
            (
                AttachmentTarget::PullRequest(PullRequestNumber::try_new(4).unwrap()),
                "pull:4",
            ),
            (
                AttachmentTarget::IssueComment {
                    issue: IssueNumber::try_new(2).unwrap(),
                    comment_index: 3,
                },
                "issue-comment:2:3",
            ),
            (
                AttachmentTarget::PullRequestComment {
                    pull_request: PullRequestNumber::try_new(7).unwrap(),
                    comment_index: 1,
                },
                "pull-comment:7:1",
            ),
        ] {
            assert_eq!(target.wire_label(), label);
            assert_eq!(AttachmentTarget::parse_wire_label(label), Some(target));
        }
        assert_eq!(AttachmentTarget::parse_wire_label("issue:0"), None);
        assert_eq!(
            AttachmentTarget::parse_wire_label("issue-comment:1:0"),
            None
        );

        let create = AttachmentCommand {
            number: AttachmentNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: AttachmentAction::Create {
                target: AttachmentTarget::Issue(IssueNumber::FIRST),
                filename: "screenshot.png".to_owned(),
                media_type: "image/png".to_owned(),
                byte_length: 4096,
                sha256: [0xCD; 32],
            },
        };
        let ev1 = create.proposed_event(actor()).unwrap();
        let encoded = encode_body(&ForgeEventBatch::of_one(ev1.clone())).unwrap();
        let decoded: ForgeEventBatch =
            decode_body(&encoded, fgit_codec::DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded.events, vec![ev1.clone()]);

        let snap1 = apply_event(None, &ev1).unwrap();
        assert!(snap1.is_live());
        assert_eq!(snap1.live_bytes(), 4096);

        let del = AttachmentCommand {
            number: AttachmentNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: AttachmentAction::Delete,
        }
        .proposed_event(actor())
        .unwrap();
        let snap2 = apply_event(Some(&snap1), &del).unwrap();
        assert!(!snap2.is_live());
        assert_eq!(snap2.live_bytes(), 0);

        // Double delete refused.
        let del2 = AttachmentCommand {
            number: AttachmentNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: AttachmentAction::Delete,
        }
        .proposed_event(actor())
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap2), &del2),
            Err(RefusalCode::EvidenceStale)
        );

        // Over-ceiling attachment refused, paired with at-ceiling accepted.
        let over = AttachmentAction::Create {
            target: AttachmentTarget::Issue(IssueNumber::FIRST),
            filename: "huge.bin".to_owned(),
            media_type: "application/octet-stream".to_owned(),
            byte_length: HARD_MAX_ATTACHMENT_BYTES + 1,
            sha256: [0x11; 32],
        };
        assert!(over.validate().is_err());
        let at_cap = AttachmentAction::Create {
            target: AttachmentTarget::Issue(IssueNumber::FIRST),
            filename: "cap.bin".to_owned(),
            media_type: "application/octet-stream".to_owned(),
            byte_length: HARD_MAX_ATTACHMENT_BYTES,
            sha256: [0x11; 32],
        };
        assert!(at_cap.validate().is_ok());
    }
}
