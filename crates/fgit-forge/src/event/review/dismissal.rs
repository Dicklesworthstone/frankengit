//! Exact-review administrator dismissal. The actor is authenticated separately
//! from the owner of the reviewer stream; command construction grants no rights.
use super::{
    AggregateVersion, CandidateBinding, ForgeEvent, ForgeEventPayload, GitHashAlgorithm,
    MAX_REVIEW_REASON_BYTES, NativeReviewEvent, PolicyEpoch, PrincipalId, RefusalCode,
    ReviewDecision, ReviewSubject,
};

pub const DISMISS_REVIEW_PROFILE: &str = "administrator-review-dismissal-v1";

/// Retract precisely the latest active decision in the target reviewer's stream.
/// The old subject keeps its original epoch; `policy_epoch` names the CURRENT
/// policy used to authorize the authenticated administrator at publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DismissReviewCommand {
    pub expected_version: AggregateVersion,
    pub reviewer: PrincipalId,
    pub subject: ReviewSubject,
    pub candidate: Option<CandidateBinding>,
    pub policy_epoch: PolicyEpoch,
    pub reason: String,
}

impl DismissReviewCommand {
    pub fn proposed_event(
        &self,
        actor: PrincipalId,
        format: GitHashAlgorithm,
    ) -> Result<ForgeEvent, RefusalCode> {
        self.proposed_event_with_authentication(actor, format, None)
    }

    pub fn proposed_event_with_authentication(
        &self,
        actor: PrincipalId,
        format: GitHashAlgorithm,
        authentication: Option<super::ReviewAuthentication>,
    ) -> Result<ForgeEvent, RefusalCode> {
        self.subject
            .validate()
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
        if self.subject.source_tip.algorithm() != format
            || self.reason.len() > MAX_REVIEW_REASON_BYTES
            || self.reason.contains('\0')
            || self.reason.trim().is_empty()
        {
            return Err(RefusalCode::EvidenceInvalid);
        }
        if let Some(candidate) = self.candidate {
            candidate
                .validate(&self.subject)
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
        }
        let version = self
            .expected_version
            .next()
            .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
        let event = NativeReviewEvent {
            reviewer: self.reviewer,
            subject: self.subject.clone(),
            decision: ReviewDecision::Dismiss {
                actor,
                policy_epoch: self.policy_epoch,
            },
            candidate: self.candidate,
            reason: self.reason.clone(),
            authentication,
        };
        event.validate().map_err(|_| RefusalCode::EvidenceInvalid)?;
        Ok(ForgeEvent {
            aggregate: event.aggregate(),
            version,
            payload: ForgeEventPayload::PullRequestReviewedNative(event),
        })
    }
}

#[cfg(test)]
mod tests;
