//! Typed cross-reference edges for canonical issues (`FG-045`).
//!
//! Cross-references are explicit canonical edges emitted by `IssueAction::AddCrossReference`
//! and removed by `IssueAction::RemoveCrossReference` — NEVER derived by string-parsing
//! issue titles, bodies, or comments at read time.

use crate::aggregate::{AggregateVersion, DiscussionNumber, IssueNumber, PullRequestNumber};
use crate::event::invalid_native;
use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{GitOid, PrincipalId};

/// Maximum distinct typed cross-references retained on one issue snapshot.
pub const MAX_CROSS_REFERENCES: usize = 64;

/// Maximum UTF-8 byte length of an optional cross-reference note (pure data).
pub const MAX_CROSS_REFERENCE_NOTE_BYTES: usize = 256;

/// Canonical typed target of a cross-reference edge from an issue.
///
/// Ordering is total and canonical (variant tag, then numeric ID / native OID
/// algorithm + raw digest bytes) so `IssueSnapshot::cross_references` is
/// always deterministically sorted without relying on hash iteration order.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CrossReferenceTarget {
    PullRequest(PullRequestNumber),
    Issue(IssueNumber),
    Discussion(DiscussionNumber),
    Commit(GitOid),
}

impl CrossReferenceTarget {
    /// Stable wire tag and canonical kind name.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::PullRequest(_) => "pull_request",
            Self::Issue(_) => "issue",
            Self::Discussion(_) => "discussion",
            Self::Commit(_) => "commit",
        }
    }

    /// Canonical string rendering of the target identifier (for JSON/CLI output).
    #[must_use]
    pub fn target_id_string(&self) -> String {
        match self {
            Self::PullRequest(n) => n.get().to_string(),
            Self::Issue(n) => n.get().to_string(),
            Self::Discussion(n) => n.get().to_string(),
            Self::Commit(oid) => oid.to_string(),
        }
    }

    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::PullRequest(_) | Self::Issue(_) | Self::Discussion(_) => Ok(()),
            Self::Commit(oid) => {
                if oid.is_zero() {
                    return Err(invalid_native("issue.cross_ref.commit"));
                }
                Ok(())
            }
        }
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::PullRequest(number) => {
                out.write_scalar(1u32);
                out.write_scalar(number.get());
            }
            Self::Issue(number) => {
                out.write_scalar(2u32);
                out.write_scalar(number.get());
            }
            Self::Discussion(number) => {
                out.write_scalar(3u32);
                out.write_scalar(number.get());
            }
            Self::Commit(oid) => {
                out.write_scalar(4u32);
                out.write_git_oid(oid);
            }
        }
        Ok(())
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let target = match input.read_scalar::<u32>("issue.cross_ref.kind")? {
            1 => Self::PullRequest(
                PullRequestNumber::try_new(input.read_scalar::<u64>("issue.cross_ref.pr")?)
                    .ok_or_else(|| invalid_native("issue.cross_ref.pr"))?,
            ),
            2 => Self::Issue(
                IssueNumber::try_new(input.read_scalar::<u64>("issue.cross_ref.issue")?)
                    .ok_or_else(|| invalid_native("issue.cross_ref.issue"))?,
            ),
            3 => Self::Discussion(
                DiscussionNumber::try_new(input.read_scalar::<u64>("issue.cross_ref.discussion")?)
                    .ok_or_else(|| invalid_native("issue.cross_ref.discussion"))?,
            ),
            4 => Self::Commit(input.read_git_oid()?),
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "issue.cross_ref.kind",
                    observed,
                    offset,
                });
            }
        };
        target.validate()?;
        Ok(target)
    }
}

/// One active canonical cross-reference edge projected onto an `IssueSnapshot`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrossReferenceEdge {
    pub target: CrossReferenceTarget,
    pub added_by: PrincipalId,
    pub added_at_version: AggregateVersion,
    pub note: String,
}

pub(super) fn validate_note(note: &str) -> Result<(), CodecRefusal> {
    if note.len() > MAX_CROSS_REFERENCE_NOTE_BYTES
        || note.chars().any(|ch| ch.is_control() && ch != '\t')
    {
        return Err(invalid_native("issue.cross_ref.note"));
    }
    Ok(())
}

pub fn validate_edges(edges: &[CrossReferenceEdge]) -> Result<(), CodecRefusal> {
    if edges.len() > MAX_CROSS_REFERENCES
        || edges
            .windows(2)
            .any(|pair| pair[0].target >= pair[1].target)
    {
        return Err(invalid_native("issue.cross_refs"));
    }
    for edge in edges {
        edge.target.validate()?;
        validate_note(&edge.note)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::{ExpectedVersion, IssueNumber};
    use crate::event::issue::{IssueAction, IssueCommand, apply_event};
    use fgit_codec::{decode_body, encode_body};
    use fgit_types::{GitHashAlgorithm, RefusalCode};

    fn actor(byte: u8) -> PrincipalId {
        PrincipalId::from_bytes([byte; 16])
    }

    fn oid(format: GitHashAlgorithm, hex_char: char) -> GitOid {
        let hex: String = std::iter::repeat_n(hex_char, format.digest_len() * 2).collect();
        GitOid::from_hex(format, &hex).unwrap()
    }

    #[test]
    fn typed_cross_references_roundtrip_and_never_parse_comment_text() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let open = IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Mentions #2 and PR #7".into(),
                    body: format!("fixes #2, PR #7, commit {}", oid(format, 'a')),
                    labels: Vec::new(),
                },
            }
            .proposed_event(actor(1))
            .unwrap();
            let snapshot = apply_event(None, &open).unwrap();
            assert!(
                snapshot.cross_references.is_empty(),
                "raw body/title text must never fabricate typed cross-reference edges"
            );

            let comment = IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(snapshot.version),
                action: IssueAction::Comment {
                    body: format!("see PR #7 and {}", oid(format, 'b')),
                },
            }
            .proposed_event(actor(2))
            .unwrap();
            let snapshot = apply_event(Some(&snapshot), &comment).unwrap();
            assert!(
                snapshot.cross_references.is_empty(),
                "raw comment text must never fabricate typed cross-reference edges"
            );

            let commit_target = CrossReferenceTarget::Commit(oid(format, 'a'));
            let pr_target =
                CrossReferenceTarget::PullRequest(PullRequestNumber::try_new(7).unwrap());
            let issue_target = CrossReferenceTarget::Issue(IssueNumber::try_new(2).unwrap());
            let disc_target =
                CrossReferenceTarget::Discussion(DiscussionNumber::try_new(3).unwrap());

            let mut state = snapshot;
            for (target, note) in [
                (commit_target.clone(), "introducing commit"),
                (pr_target.clone(), "fix PR"),
                (issue_target.clone(), "related issue"),
                (disc_target.clone(), "design discussion"),
            ] {
                let cmd = IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(state.version),
                    action: IssueAction::AddCrossReference {
                        target,
                        note: note.into(),
                    },
                };
                let event = cmd.proposed_event(actor(3)).unwrap();
                let bytes = encode_body(&event).unwrap();
                let decoded: crate::ForgeEvent =
                    decode_body(&bytes, fgit_codec::DecodeLimits::default()).unwrap();
                assert_eq!(decoded, event);
                state = apply_event(Some(&state), &decoded).unwrap();
            }

            assert_eq!(state.cross_references.len(), 4);
            assert_eq!(
                state
                    .cross_references
                    .iter()
                    .map(|e| &e.target)
                    .collect::<Vec<_>>(),
                vec![&pr_target, &issue_target, &disc_target, &commit_target]
            );

            // Duplicate target refuses cleanly.
            let dup = IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(state.version),
                action: IssueAction::AddCrossReference {
                    target: pr_target.clone(),
                    note: "dup".into(),
                },
            }
            .proposed_event(actor(3))
            .unwrap();
            assert_eq!(
                apply_event(Some(&state), &dup),
                Err(RefusalCode::ProtectedRefTransitionDenied)
            );

            // Self-reference refuses before proposal and in replay.
            let self_ref = IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(state.version),
                action: IssueAction::AddCrossReference {
                    target: CrossReferenceTarget::Issue(IssueNumber::FIRST),
                    note: String::new(),
                },
            };
            assert_eq!(
                self_ref.proposed_event(actor(3)),
                Err(RefusalCode::EvidenceInvalid)
            );

            // Zero commit OID refuses.
            let zero_oid = oid(format, '0');
            let zero_ref = IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(state.version),
                action: IssueAction::AddCrossReference {
                    target: CrossReferenceTarget::Commit(zero_oid),
                    note: String::new(),
                },
            };
            assert_eq!(
                zero_ref.proposed_event(actor(3)),
                Err(RefusalCode::EvidenceInvalid)
            );

            // Remove existing edge succeeds; removing absent edge refuses EvidenceStale.
            let remove = IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(state.version),
                action: IssueAction::RemoveCrossReference {
                    target: pr_target.clone(),
                },
            }
            .proposed_event(actor(3))
            .unwrap();
            let bytes = encode_body(&remove).unwrap();
            let decoded: crate::ForgeEvent =
                decode_body(&bytes, fgit_codec::DecodeLimits::default()).unwrap();
            assert_eq!(decoded, remove);
            let after_remove = apply_event(Some(&state), &decoded).unwrap();
            assert_eq!(after_remove.cross_references.len(), 3);
            assert!(
                after_remove
                    .cross_references
                    .iter()
                    .all(|e| e.target != pr_target)
            );

            let remove_again = IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(after_remove.version),
                action: IssueAction::RemoveCrossReference { target: pr_target },
            }
            .proposed_event(actor(3))
            .unwrap();
            assert_eq!(
                apply_event(Some(&after_remove), &remove_again),
                Err(RefusalCode::EvidenceStale)
            );
        }
    }
}
