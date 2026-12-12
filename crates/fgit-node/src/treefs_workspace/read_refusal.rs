//! Preserve known interruption and exhaustion causes during read-only candidate
//! preparation. These predicates never classify publication or execution: an
//! ambiguous write retains its original reconciliation obligations.

use crate::AdmissionMaterializationRefusal;
use fgit_admission::{AdmissionError, ProjectionFailure};
use fgit_authority::{
    AmbiguityReason, AuthorityFailure, AuthorityRefusal, ImmutableBatchFailure, OutcomeFailure,
    SealFailure,
};
use fgit_forge::preparation::PreparationError;
use fgit_forge::preparation::resolution::ResolutionError;
use fgit_pack::PackWriteError;
use fgit_resource::CacheGrantRefusal;
use fgit_types::RefusalCode;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadRefusalClass {
    Cancelled,
    Resource,
}

pub(super) fn preparation(error: &PreparationError) -> Option<ReadRefusalClass> {
    if error.is_resource_limit() {
        Some(ReadRefusalClass::Resource)
    } else if error.is_cancelled() {
        Some(ReadRefusalClass::Cancelled)
    } else {
        None
    }
}

pub(super) fn resolution(error: &ResolutionError) -> Option<ReadRefusalClass> {
    match error {
        ResolutionError::Budget => Some(ReadRefusalClass::Resource),
        ResolutionError::Preparation(error) => preparation(error),
        _ => None,
    }
}

pub(super) const fn projection(error: &ProjectionFailure) -> Option<ReadRefusalClass> {
    match error {
        ProjectionFailure::Unavailable(RefusalCode::CancellationInProgress) => {
            Some(ReadRefusalClass::Cancelled)
        }
        ProjectionFailure::Unavailable(RefusalCode::ResourceBudgetExceeded)
        | ProjectionFailure::Refuse(RefusalCode::ResourceBudgetExceeded) => {
            Some(ReadRefusalClass::Resource)
        }
        _ => None,
    }
}

pub(super) const fn pack(error: &PackWriteError) -> Option<ReadRefusalClass> {
    if error.is_resource_limit() {
        Some(ReadRefusalClass::Resource)
    } else if error.is_cancelled() {
        Some(ReadRefusalClass::Cancelled)
    } else {
        None
    }
}

pub(crate) fn materialization(error: &AdmissionMaterializationRefusal) -> Option<ReadRefusalClass> {
    match error {
        AdmissionMaterializationRefusal::Cancelled => Some(ReadRefusalClass::Cancelled),
        AdmissionMaterializationRefusal::Authority(error) => authority(error),
        AdmissionMaterializationRefusal::ImmutableBatch(error) => immutable_batch(error),
        AdmissionMaterializationRefusal::DecisionHistory(error) => outcome(error),
        AdmissionMaterializationRefusal::Delivery(error) => admission(error),
        AdmissionMaterializationRefusal::Resource(_)
        | AdmissionMaterializationRefusal::CacheGrant(CacheGrantRefusal::MissingRequiredGrade(_)) => {
            Some(ReadRefusalClass::Resource)
        }
        AdmissionMaterializationRefusal::CanonicalRoot(code) => refusal_code(*code),
        _ => None,
    }
}

const fn refusal_code(code: RefusalCode) -> Option<ReadRefusalClass> {
    match code {
        RefusalCode::CancellationInProgress => Some(ReadRefusalClass::Cancelled),
        RefusalCode::ResourceBudgetExceeded => Some(ReadRefusalClass::Resource),
        _ => None,
    }
}

const fn authority(error: &AuthorityFailure) -> Option<ReadRefusalClass> {
    match error {
        AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled | AmbiguityReason::Timeout) => {
            Some(ReadRefusalClass::Cancelled)
        }
        AuthorityFailure::Refused(
            AuthorityRefusal::Throttled
            | AuthorityRefusal::BodyTooLarge { .. }
            | AuthorityRefusal::CapacityExhausted { .. },
        ) => Some(ReadRefusalClass::Resource),
        _ => None,
    }
}

const fn immutable_batch(error: &ImmutableBatchFailure) -> Option<ReadRefusalClass> {
    match error {
        ImmutableBatchFailure::Bounds(_) => Some(ReadRefusalClass::Resource),
        ImmutableBatchFailure::Interrupted { source, .. } => authority(source),
    }
}

fn seal(error: &SealFailure) -> Option<ReadRefusalClass> {
    match error {
        SealFailure::Store(error) => authority(error),
        SealFailure::Batch(error) => immutable_batch(error),
        _ => None,
    }
}

fn outcome(error: &OutcomeFailure) -> Option<ReadRefusalClass> {
    match error {
        OutcomeFailure::ReplayBoundExceeded { .. } => Some(ReadRefusalClass::Resource),
        OutcomeFailure::Seal(error) => seal(error),
        _ => None,
    }
}

fn admission(error: &AdmissionError) -> Option<ReadRefusalClass> {
    match error {
        AdmissionError::Authority(error) => authority(error),
        AdmissionError::Seal(error) => seal(error),
        AdmissionError::Outcome(error) => outcome(error),
        AdmissionError::AsyncProjectionUnavailable(code)
        | AdmissionError::ProjectionUnavailable { code, .. } => refusal_code(*code),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_authority::ImmutableBatchRefusal;
    use fgit_resource::{Grade, ResourceError};

    #[test]
    fn read_materialization_preserves_nested_cancellation() {
        let cancelled = AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled);
        for error in [
            AdmissionMaterializationRefusal::Cancelled,
            AdmissionMaterializationRefusal::Authority(cancelled),
            AdmissionMaterializationRefusal::Authority(AuthorityFailure::Ambiguous(
                AmbiguityReason::Timeout,
            )),
            AdmissionMaterializationRefusal::ImmutableBatch(ImmutableBatchFailure::Interrupted {
                completed: 1,
                source: cancelled,
            }),
            AdmissionMaterializationRefusal::DecisionHistory(Box::new(OutcomeFailure::Seal(
                Box::new(SealFailure::Store(cancelled)),
            ))),
            AdmissionMaterializationRefusal::Delivery(Box::new(AdmissionError::Authority(
                cancelled,
            ))),
            AdmissionMaterializationRefusal::Delivery(Box::new(AdmissionError::Seal(Box::new(
                SealFailure::Batch(Box::new(ImmutableBatchFailure::Interrupted {
                    completed: 1,
                    source: cancelled,
                })),
            )))),
            AdmissionMaterializationRefusal::Delivery(Box::new(AdmissionError::Outcome(Box::new(
                OutcomeFailure::Seal(Box::new(SealFailure::Store(cancelled))),
            )))),
            AdmissionMaterializationRefusal::Delivery(Box::new(
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::CancellationInProgress),
            )),
            AdmissionMaterializationRefusal::CanonicalRoot(RefusalCode::CancellationInProgress),
        ] {
            assert_eq!(
                materialization(&error),
                Some(ReadRefusalClass::Cancelled),
                "{error:?}"
            );
        }
    }

    #[test]
    fn read_materialization_preserves_explicit_resource_bounds() {
        for error in [
            AdmissionMaterializationRefusal::Authority(AuthorityFailure::Refused(
                AuthorityRefusal::Throttled,
            )),
            AdmissionMaterializationRefusal::Authority(AuthorityFailure::Refused(
                AuthorityRefusal::BodyTooLarge { len: 2, limit: 1 },
            )),
            AdmissionMaterializationRefusal::Authority(AuthorityFailure::Refused(
                AuthorityRefusal::CapacityExhausted {
                    occupancy: 1,
                    limit: 1,
                },
            )),
            AdmissionMaterializationRefusal::ImmutableBatch(ImmutableBatchFailure::Bounds(
                ImmutableBatchRefusal::TooManyItems {
                    observed: 2,
                    limit: 1,
                },
            )),
            AdmissionMaterializationRefusal::DecisionHistory(Box::new(
                OutcomeFailure::ReplayBoundExceeded { limit: 1 },
            )),
            AdmissionMaterializationRefusal::Delivery(Box::new(AdmissionError::Outcome(Box::new(
                OutcomeFailure::ReplayBoundExceeded { limit: 1 },
            )))),
            AdmissionMaterializationRefusal::Delivery(Box::new(AdmissionError::Seal(Box::new(
                SealFailure::Store(AuthorityFailure::Refused(AuthorityRefusal::Throttled)),
            )))),
            AdmissionMaterializationRefusal::Delivery(Box::new(
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::ResourceBudgetExceeded),
            )),
            AdmissionMaterializationRefusal::Resource(ResourceError::Conservation {
                grade: Grade::MemoryBytes,
                available: 1,
                requested: 2,
            }),
            AdmissionMaterializationRefusal::CacheGrant(CacheGrantRefusal::MissingRequiredGrade(
                Grade::MemoryBytes,
            )),
            AdmissionMaterializationRefusal::CanonicalRoot(RefusalCode::ResourceBudgetExceeded),
        ] {
            assert_eq!(
                materialization(&error),
                Some(ReadRefusalClass::Resource),
                "{error:?}"
            );
        }
    }

    #[test]
    fn read_materialization_does_not_hide_integrity_or_unavailability() {
        for error in [
            AdmissionMaterializationRefusal::HeadAbsent,
            AdmissionMaterializationRefusal::ExactBasisMismatch,
            AdmissionMaterializationRefusal::ImmutableConflict,
            AdmissionMaterializationRefusal::Authority(AuthorityFailure::Ambiguous(
                AmbiguityReason::NoResponse,
            )),
            AdmissionMaterializationRefusal::Authority(AuthorityFailure::Refused(
                AuthorityRefusal::Unavailable,
            )),
            AdmissionMaterializationRefusal::Authority(AuthorityFailure::Refused(
                AuthorityRefusal::UnknownVersionToken,
            )),
            AdmissionMaterializationRefusal::Authority(AuthorityFailure::Refused(
                AuthorityRefusal::OperationUnsupported,
            )),
            AdmissionMaterializationRefusal::DecisionHistory(Box::new(
                OutcomeFailure::StreamBodyMissing {
                    link: "predecessor",
                },
            )),
            AdmissionMaterializationRefusal::DecisionHistory(Box::new(
                OutcomeFailure::CheckpointRootMismatch,
            )),
            AdmissionMaterializationRefusal::DecisionHistory(Box::new(OutcomeFailure::Seal(
                Box::new(SealFailure::SlotContentUnexpected { slot: "head" }),
            ))),
            AdmissionMaterializationRefusal::Delivery(Box::new(
                AdmissionError::MaterializationMismatch("selected root"),
            )),
            AdmissionMaterializationRefusal::CanonicalRoot(RefusalCode::EvidenceInvalid),
            AdmissionMaterializationRefusal::CacheGrant(CacheGrantRefusal::BasisMismatch),
            AdmissionMaterializationRefusal::CacheGrant(CacheGrantRefusal::Unmaterialized),
            AdmissionMaterializationRefusal::CacheContainment,
            AdmissionMaterializationRefusal::CachePoisoned,
        ] {
            assert_eq!(materialization(&error), None, "{error:?}");
        }
    }
}
