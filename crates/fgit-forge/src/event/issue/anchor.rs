//! Canonical `fgit-doc` (`fg027`) anchor coordinates for issue comments (`FG-045`).
//!
//! Anchors bind an issue comment to a specific historical version of the same
//! issue, an exact half-open byte span `[byte_start, byte_end)` within that
//! version's canonical body text, the SHA-256 digest of the `fgit-doc`
//! `AnchorId::canonical_bytes()` preimage, and the SHA-256 digest of the
//! `fgit-doc` `ProfileId::canonical_bytes()`.

use crate::aggregate::AggregateVersion;
use crate::event::invalid_native;
use crate::event::issue::MAX_BODY_BYTES;
use fgit_codec::{CodecRefusal, Decoder, Encoder};

/// Canonical document-lineage anchor attached to an issue comment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssueCommentAnchor {
    /// Exact prior aggregate version of this issue whose body text is anchored.
    pub target_version: AggregateVersion,
    /// Zero-based inclusive byte offset into the anchored body text.
    pub byte_start: u32,
    /// Zero-based exclusive byte offset into the anchored body text.
    pub byte_end: u32,
    /// SHA-256 of `fgit_doc::Anchor::id().canonical_bytes()`.
    pub anchor_id: [u8; 32],
    /// SHA-256 of `fgit_doc::ParseProfile::id().canonical_bytes()`.
    pub parse_profile_sha256: [u8; 32],
}

impl IssueCommentAnchor {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        let max_bytes = u32::try_from(MAX_BODY_BYTES).unwrap_or(u32::MAX);
        if self.byte_start >= self.byte_end
            || self.byte_end > max_bytes
            || self.anchor_id == [0u8; 32]
            || self.parse_profile_sha256 == [0u8; 32]
        {
            return Err(invalid_native("issue.comment_anchor"));
        }
        Ok(())
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_scalar(self.target_version.get());
        out.write_scalar(self.byte_start);
        out.write_scalar(self.byte_end);
        out.write_bytes("issue.anchor_id", &self.anchor_id)?;
        out.write_bytes("issue.parse_profile_sha256", &self.parse_profile_sha256)?;
        Ok(())
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let target_version =
            AggregateVersion::try_new(input.read_scalar::<u64>("issue.anchor.target_version")?)
                .ok_or_else(|| invalid_native("issue.anchor.target_version"))?;
        let byte_start = input.read_scalar::<u32>("issue.anchor.byte_start")?;
        let byte_end = input.read_scalar::<u32>("issue.anchor.byte_end")?;
        let anchor_bytes = input.read_bytes("issue.anchor_id")?;
        let profile_bytes = input.read_bytes("issue.parse_profile_sha256")?;
        let anchor_id: [u8; 32] = anchor_bytes
            .try_into()
            .map_err(|_| invalid_native("issue.anchor_id"))?;
        let parse_profile_sha256: [u8; 32] = profile_bytes
            .try_into()
            .map_err(|_| invalid_native("issue.parse_profile_sha256"))?;
        let value = Self {
            target_version,
            byte_start,
            byte_end,
            anchor_id,
            parse_profile_sha256,
        };
        value.validate()?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::{ExpectedVersion, IssueNumber};
    use crate::event::issue::{IssueAction, IssueCommand, apply_event};
    use fgit_codec::{decode_body, encode_body};
    use fgit_types::{PrincipalId, RefusalCode};

    fn actor(byte: u8) -> PrincipalId {
        PrincipalId::from_bytes([byte; 16])
    }

    fn valid_anchor(target_version: u64) -> IssueCommentAnchor {
        IssueCommentAnchor {
            target_version: AggregateVersion::try_new(target_version).unwrap(),
            byte_start: 0,
            byte_end: 12,
            anchor_id: [0x11; 32],
            parse_profile_sha256: [0x22; 32],
        }
    }

    #[test]
    fn anchored_issue_comment_roundtrips_and_enforces_lock_and_target_version() {
        let open = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: "Anchored issue".into(),
                body: "# Heading\n\nParagraph text.\n".into(),
                labels: Vec::new(),
            },
        }
        .proposed_event(actor(1))
        .unwrap();
        let state = apply_event(None, &open).unwrap();

        // Anchoring a future version refuses EvidenceStale.
        let future = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(state.version),
            action: IssueAction::CommentAnchored {
                body: "future target".into(),
                anchor: valid_anchor(2),
            },
        }
        .proposed_event(actor(2))
        .unwrap();
        assert_eq!(
            apply_event(Some(&state), &future),
            Err(RefusalCode::EvidenceStale)
        );

        // Valid anchored comment round-trips through canonical codec and increments comments.
        let anchored = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(state.version),
            action: IssueAction::CommentAnchored {
                body: "comment on heading".into(),
                anchor: valid_anchor(1),
            },
        }
        .proposed_event(actor(2))
        .unwrap();
        let bytes = encode_body(&anchored).unwrap();
        let decoded: crate::ForgeEvent =
            decode_body(&bytes, fgit_codec::DecodeLimits::default()).unwrap();
        assert_eq!(decoded, anchored);
        let state = apply_event(Some(&state), &decoded).unwrap();
        assert_eq!(state.comments, 1);

        // Locking blocks anchored comments too.
        let lock = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(state.version),
            action: IssueAction::Lock,
        }
        .proposed_event(actor(1))
        .unwrap();
        let locked = apply_event(Some(&state), &lock).unwrap();
        let blocked = IssueCommand {
            number: IssueNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(locked.version),
            action: IssueAction::CommentAnchored {
                body: "blocked while locked".into(),
                anchor: valid_anchor(1),
            },
        }
        .proposed_event(actor(2))
        .unwrap();
        assert_eq!(
            apply_event(Some(&locked), &blocked),
            Err(RefusalCode::ProtectedRefTransitionDenied)
        );
    }
}
