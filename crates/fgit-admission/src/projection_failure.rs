//! Keep interrupted or resource-limited reads distinct from malformed evidence
//! at the projection boundary. These conversions are for preparation only: the
//! publisher retains the full authority error after a possible head CAS.

use fgit_authority::{
    AmbiguityReason, AuthorityFailure, AuthorityRefusal, CapabilityRevocationAuthorityFailure,
    CapabilityRevocationTransitionRefusal, ImmutableBatchFailure, OutcomeFailure, SealFailure,
};
use fgit_pack::{PackError, PackWriteError};
use fgit_types::RefusalCode;

use crate::{AdmissionError, ProjectionFailure};

impl ProjectionFailure {
    /// Retain the typed cause of a failed canonical object read during
    /// pre-publication validation. A size limit or failed allocation says
    /// nothing about whether the selected object exists.
    ///
    /// Callers must first check their request context and any source-specific
    /// budget exhaustion: a source may use `DeadlineExceeded` to stop work
    /// after either cancellation or a runtime budget checkpoint. Those exact
    /// context reasons take precedence over this source-only classification.
    #[must_use]
    pub const fn from_object_read(error: PackWriteError) -> Self {
        let code = match error {
            PackWriteError::Pack(PackError::DeadlineExceeded) => {
                RefusalCode::CancellationInProgress
            }
            PackWriteError::Pack(
                PackError::ObjectSizeLimit { .. } | PackError::AllocationFailed { .. },
            ) => RefusalCode::ResourceBudgetExceeded,
            _ => RefusalCode::EvidenceMissing,
        };
        Self::Unavailable(code)
    }
}

impl AdmissionError {
    /// Convert a failed pre-publication dependency into a nonterminal projection
    /// failure while retaining its known infrastructure cause.
    ///
    /// The fallback describes an invalid receipt or evidence at this particular
    /// boundary. It applies only when the error carries no more specific
    /// infrastructure or projection reason. In particular, cancellation and
    /// deadline expiry from a store, including through seal/history wrappers,
    /// are never evidence that the repository is corrupt or an object is absent.
    ///
    /// This does not create a canonical refusal or prove non-commit. A sealed
    /// request remains subject to normal outcome lookup on retry. Do not use
    /// this conversion for the publisher's CAS response: its original
    /// `AuthorityFailure::Ambiguous` must retain effect-unknown guidance.
    #[must_use]
    pub fn into_projection_unavailable(self, fallback: RefusalCode) -> ProjectionFailure {
        let code = match self {
            Self::AsyncProjectionUnavailable(code) | Self::ProjectionUnavailable { code, .. } => {
                code
            }
            Self::Authority(failure) => authority_code(failure, fallback),
            Self::Seal(failure) => seal_code(&failure, fallback),
            Self::Outcome(failure) => outcome_code(&failure, fallback),
            Self::RevocationTransition(failure) => match *failure {
                CapabilityRevocationTransitionRefusal::Authority(failure) => {
                    revocation_code(&failure, fallback)
                }
                _ => fallback,
            },
            _ => fallback,
        };
        ProjectionFailure::Unavailable(code)
    }
}

/// Revocation generation reads and staging use their own wrapper, but remain
/// ordinary authority operations. Keep the source failure until the caller's
/// projection boundary; malformed or missing generation evidence retains the
/// existing hidden-ref policy classification.
impl From<CapabilityRevocationAuthorityFailure> for AdmissionError {
    fn from(failure: CapabilityRevocationAuthorityFailure) -> Self {
        match failure {
            CapabilityRevocationAuthorityFailure::Authority(failure) => Self::Authority(failure),
            CapabilityRevocationAuthorityFailure::Configuration(failure) => Self::Outcome(failure),
            CapabilityRevocationAuthorityFailure::BodyKey(failure) => Self::Seal(failure),
            _ => Self::AsyncProjectionUnavailable(RefusalCode::EvidenceInvalid),
        }
    }
}

fn revocation_code(
    failure: &CapabilityRevocationAuthorityFailure,
    fallback: RefusalCode,
) -> RefusalCode {
    match failure {
        CapabilityRevocationAuthorityFailure::Authority(failure) => {
            authority_code(*failure, fallback)
        }
        CapabilityRevocationAuthorityFailure::Configuration(failure) => {
            outcome_code(failure, fallback)
        }
        CapabilityRevocationAuthorityFailure::BodyKey(failure) => seal_code(failure, fallback),
        _ => fallback,
    }
}

fn outcome_code(failure: &OutcomeFailure, fallback: RefusalCode) -> RefusalCode {
    match failure {
        OutcomeFailure::Seal(failure) => seal_code(failure, fallback),
        OutcomeFailure::ReplayBoundExceeded { .. } => RefusalCode::ResourceBudgetExceeded,
        _ => fallback,
    }
}

fn seal_code(failure: &SealFailure, fallback: RefusalCode) -> RefusalCode {
    match failure {
        SealFailure::Store(failure) => authority_code(*failure, fallback),
        SealFailure::Batch(failure) => match failure.as_ref() {
            ImmutableBatchFailure::Bounds(_) => RefusalCode::ResourceBudgetExceeded,
            ImmutableBatchFailure::Interrupted { source, .. } => authority_code(*source, fallback),
        },
        _ => fallback,
    }
}

const fn authority_code(failure: AuthorityFailure, fallback: RefusalCode) -> RefusalCode {
    match failure {
        AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled | AmbiguityReason::Timeout) => {
            RefusalCode::CancellationInProgress
        }
        AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse) => {
            RefusalCode::ExternalEffectIndeterminate
        }
        AuthorityFailure::Refused(
            AuthorityRefusal::Throttled
            | AuthorityRefusal::CapacityExhausted { .. }
            | AuthorityRefusal::BodyTooLarge { .. },
        ) => RefusalCode::ResourceBudgetExceeded,
        AuthorityFailure::Refused(
            AuthorityRefusal::Unavailable | AuthorityRefusal::OperationUnsupported,
        ) => RefusalCode::DurabilityProfileUnavailable,
        AuthorityFailure::Refused(_) => fallback,
    }
}

#[cfg(test)]
mod tests;
