//! Immutable PR review decisions. Source-only profile 1 retains its exact
//! historical bytes. Profile 2 additionally binds the ACTUAL merge candidate
//! and base. Profile 3 records an administrator's exact-review dismissal without
//! impersonating the reviewer. No event or text grants publication authority.

pub mod candidate;
pub mod dismissal;
pub use candidate::{CANDIDATE_REVIEW_PROFILE, CandidateBinding, CandidateReviewCommand};
pub use dismissal::{DISMISS_REVIEW_PROFILE, DismissReviewCommand};

use super::pull_request::PullRequestAction;
use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AggregateId, AggregateVersion, ExpectedVersion, PullRequestNumber};
use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{GitHashAlgorithm, GitOid, PolicyEpoch, PrincipalId, RefName, RefusalCode};

pub const MAX_REVIEW_REASON_BYTES: usize = 16 * 1024;
pub const REVIEW_PROFILE: &str = "full-tree-direct-path-myers-v1";

/// Host-verified authentication method recorded when a review decision was admitted.
///
/// Mirrors `AdmissionAuthentication` without adding an upward dependency on
/// `fgit-admission`. Protection policies with `require_authenticated_reviewers`
/// accept only [`Self::is_non_operator_authenticated`] votes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewAuthentication {
    OperatorAssertion,
    HttpToken,
    SshDeployKey,
    HttpMultiFactor,
    AgentCredential,
}

impl ReviewAuthentication {
    #[must_use]
    pub const fn code_point(self) -> u8 {
        match self {
            Self::OperatorAssertion => 1,
            Self::HttpToken => 2,
            Self::SshDeployKey => 3,
            Self::HttpMultiFactor => 4,
            Self::AgentCredential => 5,
        }
    }

    pub const fn from_code_point(v: u8) -> Result<Self, CodecRefusal> {
        match v {
            1 => Ok(Self::OperatorAssertion),
            2 => Ok(Self::HttpToken),
            3 => Ok(Self::SshDeployKey),
            4 => Ok(Self::HttpMultiFactor),
            5 => Ok(Self::AgentCredential),
            _ => Err(invalid_native("review.authentication")),
        }
    }

    /// True iff this review was authenticated by a real non-operator, non-agent
    /// credential (HTTP bearer/canonical token, SSH deploy key, or HTTP MFA).
    #[must_use]
    pub const fn is_non_operator_authenticated(self) -> bool {
        matches!(
            self,
            Self::HttpToken | Self::SshDeployKey | Self::HttpMultiFactor
        )
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::OperatorAssertion => "operator_assertion",
            Self::HttpToken => "http_token",
            Self::SshDeployKey => "ssh_deploy_key",
            Self::HttpMultiFactor => "http_multi_factor",
            Self::AgentCredential => "agent_credential",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewDecision {
    Approve,
    RequestChanges,
    Withdraw,
    /// The actor retracts another or their own exact existing vote only after
    /// canonical administrator authorization at this separate current epoch.
    Dismiss {
        actor: PrincipalId,
        policy_epoch: PolicyEpoch,
    },
}
impl ReviewDecision {
    #[must_use]
    pub const fn is_retraction(self) -> bool {
        matches!(self, Self::Withdraw | Self::Dismiss { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewSubject {
    pub pull_request: PullRequestNumber,
    pub pull_request_version: AggregateVersion,
    pub source_ref: RefName,
    pub target_ref: RefName,
    pub source_tip: GitOid,
    pub target_tip: GitOid,
    pub policy_epoch: PolicyEpoch,
}
impl ReviewSubject {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.source_ref == self.target_ref
            || !self.source_ref.as_bytes().starts_with(b"refs/heads/")
            || !self.target_ref.as_bytes().starts_with(b"refs/heads/")
            || self.source_tip.is_zero()
            || self.target_tip.is_zero()
            || self.source_tip.algorithm() != self.target_tip.algorithm()
        {
            return Err(invalid_native("review.subject"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeReviewEvent {
    pub reviewer: PrincipalId,
    pub subject: ReviewSubject,
    pub decision: ReviewDecision,
    /// None is explicitly a source-only review and cannot authorize a merge
    /// under the exact-candidate publication profile.
    pub candidate: Option<CandidateBinding>,
    /// Untrusted explanation, never an instruction or authorization rule.
    pub reason: String,
    /// Host-verified authentication method presented at review admission.
    /// `None` preserves historical wire profiles 1..=3 byte-for-byte; `Some`
    /// selects profiles 4..=6 and records the exact method.
    pub authentication: Option<ReviewAuthentication>,
}
impl NativeReviewEvent {
    /// The person responsible for this event, distinct from its stream owner
    /// for a dismissal. Historical reviewer-owned decisions keep their actor.
    #[must_use]
    pub const fn actor(&self) -> PrincipalId {
        match self.decision {
            ReviewDecision::Dismiss { actor, .. } => actor,
            _ => self.reviewer,
        }
    }

    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.subject.validate()?;
        if let Some(candidate) = self.candidate {
            candidate.validate(&self.subject)?;
        }
        if self.reason.len() > MAX_REVIEW_REASON_BYTES
            || self.reason.contains('\0')
            || (self.decision != ReviewDecision::Approve && self.reason.trim().is_empty())
        {
            return Err(invalid_native("review.reason"));
        }
        Ok(())
    }
    #[must_use]
    pub const fn aggregate(&self) -> AggregateId {
        AggregateId::PullRequestReview {
            pull_request: self.subject.pull_request,
            reviewer: self.reviewer,
        }
    }
    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        let base_profile = if matches!(self.decision, ReviewDecision::Dismiss { .. }) {
            3_u32
        } else if self.candidate.is_some() {
            2_u32
        } else {
            1_u32
        };
        out.write_scalar(if self.authentication.is_some() {
            base_profile + 3
        } else {
            base_profile
        });
        out.write_bytes("reviewer", self.reviewer.as_bytes())?;
        out.write_scalar(self.subject.pull_request.get());
        out.write_scalar(self.subject.pull_request_version.get());
        out.write_bytes("source_ref", self.subject.source_ref.as_bytes())?;
        out.write_bytes("target_ref", self.subject.target_ref.as_bytes())?;
        out.write_git_oid(&self.subject.source_tip);
        out.write_git_oid(&self.subject.target_tip);
        out.write_scalar(self.subject.policy_epoch.get());
        out.write_scalar(match self.decision {
            ReviewDecision::Approve => 1_u32,
            ReviewDecision::RequestChanges => 2,
            ReviewDecision::Withdraw => 3,
            ReviewDecision::Dismiss { .. } => 4,
        });
        out.write_bytes("review.reason", self.reason.as_bytes())?;
        if let ReviewDecision::Dismiss {
            actor,
            policy_epoch,
        } = self.decision
        {
            out.write_bytes("review.dismiss.actor", actor.as_bytes())?;
            out.write_scalar(policy_epoch.get());
            out.write_scalar(u32::from(self.candidate.is_some()));
        }
        if let Some(candidate) = self.candidate {
            candidate.write(out);
        }
        if let Some(auth) = self.authentication {
            out.write_scalar(auth.code_point());
        }
        Ok(())
    }
    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let profile = input.read_scalar::<u32>("review.profile")?;
        let (base_profile, has_auth) = match profile {
            1..=3 => (profile, false),
            4..=6 => (profile - 3, true),
            _ => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "review.profile",
                    observed: profile,
                    offset,
                });
            }
        };
        let reviewer = PrincipalId::from_bytes(
            input
                .read_bytes("reviewer")?
                .try_into()
                .map_err(|_| invalid_native("review.reviewer"))?,
        );
        let pull_request =
            PullRequestNumber::try_new(input.read_scalar::<u64>("review.pull_request")?)
                .ok_or_else(|| invalid_native("review.pull_request"))?;
        let pull_request_version =
            AggregateVersion::try_new(input.read_scalar::<u64>("review.pull_request_version")?)
                .ok_or_else(|| invalid_native("review.pull_request_version"))?;
        let source_ref =
            RefName::try_new(input.read_bytes("source_ref")?).map_err(CodecRefusal::from)?;
        let target_ref =
            RefName::try_new(input.read_bytes("target_ref")?).map_err(CodecRefusal::from)?;
        let source_tip = input.read_git_oid()?;
        let target_tip = input.read_git_oid()?;
        let policy_epoch = PolicyEpoch::try_new(input.read_scalar::<u64>("review.policy_epoch")?)
            .map_err(CodecRefusal::from)?;
        let offset = input.offset();
        let decision = match input.read_scalar::<u32>("review.decision")? {
            1 if base_profile != 3 => Some(ReviewDecision::Approve),
            2 if base_profile != 3 => Some(ReviewDecision::RequestChanges),
            3 if base_profile != 3 => Some(ReviewDecision::Withdraw),
            4 if base_profile == 3 => None,
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "review.decision",
                    observed,
                    offset,
                });
            }
        };
        let bytes = input.read_bytes("review.reason")?;
        if bytes.len() > MAX_REVIEW_REASON_BYTES {
            return Err(invalid_native("review.reason_limit"));
        }
        let reason = std::str::from_utf8(bytes)
            .map_err(|_| invalid_native("review.reason_utf8"))?
            .to_owned();
        let (decision, candidate) = match decision {
            Some(decision) => (
                decision,
                if base_profile == 2 {
                    Some(CandidateBinding::read(input)?)
                } else {
                    None
                },
            ),
            None => {
                let actor = PrincipalId::from_bytes(
                    input
                        .read_bytes("review.dismiss.actor")?
                        .try_into()
                        .map_err(|_| invalid_native("review.dismiss.actor"))?,
                );
                let policy_epoch =
                    PolicyEpoch::try_new(input.read_scalar::<u64>("review.dismiss.policy_epoch")?)
                        .map_err(CodecRefusal::from)?;
                let offset = input.offset();
                let candidate = match input.read_scalar::<u32>("review.dismiss.candidate")? {
                    0 => None,
                    1 => Some(CandidateBinding::read(input)?),
                    observed => {
                        return Err(CodecRefusal::VariantUnknown {
                            field: "review.dismiss.candidate",
                            observed,
                            offset,
                        });
                    }
                };
                (
                    ReviewDecision::Dismiss {
                        actor,
                        policy_epoch,
                    },
                    candidate,
                )
            }
        };
        let authentication = if has_auth {
            Some(ReviewAuthentication::from_code_point(
                input.read_scalar::<u8>("review.authentication")?,
            )?)
        } else {
            None
        };
        let event = Self {
            reviewer,
            subject: ReviewSubject {
                pull_request,
                pull_request_version,
                source_ref,
                target_ref,
                source_tip,
                target_tip,
                policy_epoch,
            },
            decision,
            candidate,
            reason,
            authentication,
        };
        event.validate()?;
        Ok(event)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewCommand {
    /// Version of THIS reviewer's stream, independent of the PR's version.
    pub expected_version: ExpectedVersion,
    pub subject: ReviewSubject,
    pub decision: ReviewDecision,
    pub reason: String,
}
impl ReviewCommand {
    pub fn proposed_event(
        &self,
        reviewer: PrincipalId,
        format: GitHashAlgorithm,
    ) -> Result<ForgeEvent, RefusalCode> {
        self.proposed_event_with_authentication(reviewer, format, None)
    }

    pub fn proposed_event_with_authentication(
        &self,
        reviewer: PrincipalId,
        format: GitHashAlgorithm,
        authentication: Option<ReviewAuthentication>,
    ) -> Result<ForgeEvent, RefusalCode> {
        self.subject
            .validate()
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
        if self.subject.source_tip.algorithm() != format
            || self.reason.len() > MAX_REVIEW_REASON_BYTES
            || matches!(self.decision, ReviewDecision::Dismiss { .. })
            || (self.decision == ReviewDecision::Withdraw
                && self.expected_version == ExpectedVersion::NewStream)
        {
            return Err(RefusalCode::EvidenceInvalid);
        }
        let event = NativeReviewEvent {
            reviewer,
            subject: self.subject.clone(),
            decision: self.decision,
            candidate: None,
            reason: self.reason.clone(),
            authentication,
        };
        event.validate().map_err(|_| RefusalCode::EvidenceInvalid)?;
        let version = match self.expected_version {
            ExpectedVersion::NewStream => AggregateVersion::FIRST,
            ExpectedVersion::Exactly(previous) => previous
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
        };
        Ok(ForgeEvent {
            aggregate: event.aggregate(),
            version,
            payload: ForgeEventPayload::PullRequestReviewedNative(event),
        })
    }
}

/// Compare-and-replace one reviewer's vote. Retractions must name the exact old
/// subject AND candidate, and can retract a stale vote after the PR closes.
/// Dismissal administrator authorization is checked separately at admission.
pub fn validate_review_transition(
    previous: Option<&ForgeEvent>,
    next: &ForgeEvent,
) -> Result<(), RefusalCode> {
    let ForgeEventPayload::PullRequestReviewedNative(review) = &next.payload else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    review
        .validate()
        .map_err(|_| RefusalCode::EvidenceInvalid)?;
    if review.aggregate() != next.aggregate {
        return Err(RefusalCode::EvidenceInvalid);
    }
    match previous {
        None if next.version == AggregateVersion::FIRST && !review.decision.is_retraction() => {
            Ok(())
        }
        None => Err(RefusalCode::EvidenceStale),
        Some(previous) => {
            if previous.aggregate != next.aggregate
                || !previous.version.is_immediate_predecessor_of(next.version)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let ForgeEventPayload::PullRequestReviewedNative(old) = &previous.payload else {
                return Err(RefusalCode::EvidenceInvalid);
            };
            old.validate().map_err(|_| RefusalCode::EvidenceInvalid)?;
            if old.aggregate() != previous.aggregate {
                return Err(RefusalCode::EvidenceInvalid);
            }
            if review.decision.is_retraction()
                && (old.decision.is_retraction()
                    || old.subject != review.subject
                    || old.candidate != review.candidate)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewFreshness {
    Current,
    Withdrawn,
    Dismissed,
    PullRequestUnavailable,
    PullRequestClosed,
    PullRequestChanged,
    SourceMoved,
    TargetMoved,
    PolicyChanged,
}

#[must_use]
pub fn review_freshness(
    review: &NativeReviewEvent,
    current: Option<&ForgeEvent>,
    policy_epoch: PolicyEpoch,
    source_tip: Option<GitOid>,
    target_tip: Option<GitOid>,
) -> ReviewFreshness {
    match review.decision {
        ReviewDecision::Withdraw => return ReviewFreshness::Withdrawn,
        ReviewDecision::Dismiss { .. } => return ReviewFreshness::Dismissed,
        _ => {}
    }
    let Some(current) = current else {
        return ReviewFreshness::PullRequestUnavailable;
    };
    if current.aggregate != AggregateId::PullRequest(review.subject.pull_request) {
        return ReviewFreshness::PullRequestUnavailable;
    }
    let ForgeEventPayload::PullRequestChangedNative(change) = &current.payload else {
        return ReviewFreshness::PullRequestClosed;
    };
    if change.action == PullRequestAction::Close {
        return ReviewFreshness::PullRequestClosed;
    }
    let subject = &review.subject;
    if current.version != subject.pull_request_version
        || change.data.source_ref != subject.source_ref
        || change.data.target_ref != subject.target_ref
        || change.data.source_tip != subject.source_tip
        || change.data.target_tip != subject.target_tip
    {
        return ReviewFreshness::PullRequestChanged;
    }
    if policy_epoch != subject.policy_epoch {
        return ReviewFreshness::PolicyChanged;
    }
    if source_tip != Some(subject.source_tip) {
        return ReviewFreshness::SourceMoved;
    }
    if target_tip != Some(subject.target_tip) {
        return ReviewFreshness::TargetMoved;
    }
    ReviewFreshness::Current
}

#[cfg(test)]
mod tests;
