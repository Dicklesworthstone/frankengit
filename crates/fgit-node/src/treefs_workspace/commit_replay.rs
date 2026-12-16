//! Authority-selected cherry-pick/revert preparation. The artifact is a normal
//! single-parent candidate; all mutation remains in workspace admission.
use std::cell::Cell;

use fgit_admission::ProjectionFailure;
use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_forge::preparation::replay::{
    PreparedReplay, ReplayError, ReplayPreparation, ReplayProfile, ReplayRequest,
    prepare_replay_with_profile, prepare_resolved_replay_with_profile,
};
use fgit_forge::preparation::resolution::{ConflictResolution, ResolvedPath, validate_resolutions};
use fgit_forge::preparation::{
    MergeMetadata, MergeObjectSource, MergeSourceError, PreparationLimits,
};
use fgit_git_object::{AcceptanceProfile, ParseLimits};
use fgit_pack::{
    PackLimits, PackPlanner, PackWriteError, PackWriteProfile, PackWriter, verify_native_object,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitHashAlgorithm, RefName, RepositoryAuthorityHeadId};
use fgit_wire::visibility::RefVisibility;

use super::{CandidateFrontierHeaders, CandidateSource, SelectedSource};
use crate::treefs_workspace::read_refusal::{self, ReadRefusalClass};
use crate::{
    AdmissionMaterializationRefusal, NodeRequestContext, OneNode, VerifiedFabricPackSource,
};

#[derive(Debug)]
pub struct PreparedReplayBundle {
    pub source_head: RepositoryAuthorityHeadId,
    pub outcome: ReplayPreparation,
    pub bundle: Option<Vec<u8>>,
    pub pack_objects: usize,
    /// Needed native objects borrowed from source history rather than generated.
    pub borrowed_objects: usize,
}

/// Explicit resolution receipt plus the ordinary, independently validated
/// single-parent artifact. No artifact means a net no-change resolution.
#[derive(Debug)]
pub struct ResolvedReplayBundle {
    pub artifact: PreparedReplayBundle,
    pub resolutions: Vec<ResolvedPath>,
}

#[derive(Debug)]
pub enum ReplayPreparationRefusal {
    Cell(CellRefusal),
    Authority(Box<AdmissionMaterializationRefusal>),
    Preparation(Box<ReplayError>),
    Source(MergeSourceError),
    Validation(ProjectionFailure),
    Pack(Box<PackWriteError>),
    SnapshotMoved,
    RefUnavailable,
    TipMoved,
    InvalidInput(&'static str),
    BudgetExceeded,
}
impl std::fmt::Display for ReplayPreparationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "commit replay preparation refused: {self:?}")
    }
}
impl std::error::Error for ReplayPreparationRefusal {}
impl ReplayPreparationRefusal {
    // External transport adapters classify typed failures without exposing private
    // object owners, formatting Debug strings, or disclosing internal object IDs.
    pub const fn is_snapshot_moved(&self) -> bool {
        matches!(self, Self::SnapshotMoved)
    }
    pub const fn is_tip_moved(&self) -> bool {
        matches!(self, Self::TipMoved)
    }
    pub const fn is_unavailable(&self) -> bool {
        matches!(self, Self::RefUnavailable)
    }
    pub const fn is_invalid_input(&self) -> bool {
        matches!(self, Self::InvalidInput(_))
    }
    pub fn is_resource_refusal(&self) -> bool {
        self.read_refusal_class() == Some(ReadRefusalClass::Resource)
    }
    pub fn is_cancelled(&self) -> bool {
        self.read_refusal_class() == Some(ReadRefusalClass::Cancelled)
    }
    fn read_refusal_class(&self) -> Option<ReadRefusalClass> {
        match self {
            Self::BudgetExceeded | Self::Source(MergeSourceError::BudgetExceeded) => {
                Some(ReadRefusalClass::Resource)
            }
            Self::Source(MergeSourceError::Cancelled) => Some(ReadRefusalClass::Cancelled),
            Self::Validation(error) => read_refusal::projection(error),
            Self::Pack(error) => read_refusal::pack(error),
            Self::Authority(error) => read_refusal::materialization(error),
            Self::Preparation(error) => match error.as_ref() {
                ReplayError::Preparation(error) => read_refusal::preparation(error),
                ReplayError::Resolution(error) => read_refusal::resolution(error),
                _ => None,
            },
            _ => None,
        }
    }
    pub const fn source_refusal(&self) -> Option<&MergeSourceError> {
        if let Self::Source(error) = self {
            Some(error)
        } else {
            None
        }
    }
    pub fn preparation_refusal(&self) -> Option<&ReplayError> {
        if let Self::Preparation(error) = self {
            Some(error)
        } else {
            None
        }
    }
}
impl From<MergeSourceError> for ReplayPreparationRefusal {
    fn from(error: MergeSourceError) -> Self {
        Self::Source(error)
    }
}
fn preparation(error: impl Into<ReplayError>) -> ReplayPreparationRefusal {
    ReplayPreparationRefusal::Preparation(Box::new(error.into()))
}

impl OneNode {
    /// Select both branch tips at one authenticated head and replay one exact
    /// historical change. The selected commit must be reachable from the visible
    /// source branch; an arbitrary admitted object ID is not selection authority.
    /// Same-ref operation is allowed for reverting a historical commit.
    ///
    /// The returned pack contains every candidate dependency absent from the
    /// TARGET history, including borrowed source blobs/trees. The source commit
    /// is not a parent, and is never an implicit artifact prerequisite. No seal,
    /// object staging, ref update, forge append or outbox mutation occurs here.
    pub async fn prepare_replay_bundle_in(
        &self,
        request: &NodeRequestContext,
        target: &RefName,
        source_ref: &RefName,
        inputs: ReplayRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        metadata: &MergeMetadata,
        limits: PreparationLimits,
    ) -> Result<PreparedReplayBundle, ReplayPreparationRefusal> {
        self.prepare_replay_bundle_with_profile_in(
            request,
            target,
            source_ref,
            inputs,
            visibility,
            expected_head,
            metadata,
            limits,
            ReplayProfile::PathMergeV1,
        )
        .await
    }

    /// Replay using an explicit merge algorithm while preserving exact source selection.
    pub async fn prepare_replay_bundle_with_profile_in(
        &self,
        request: &NodeRequestContext,
        target: &RefName,
        source_ref: &RefName,
        inputs: ReplayRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        metadata: &MergeMetadata,
        limits: PreparationLimits,
        profile: ReplayProfile,
    ) -> Result<PreparedReplayBundle, ReplayPreparationRefusal> {
        self.prepare_replay_bundle_inner_in(
            request,
            target,
            source_ref,
            inputs,
            visibility,
            expected_head,
            metadata,
            limits,
            None,
            profile,
        )
        .await
        .map(|result| result.artifact)
    }

    /// Reproduce conflicts from the same exact historical replay, apply explicit
    /// choices, and independently validate a complete target-only bundle. Both
    /// current tips and the optional authority head are checked before planning.
    /// Choices cannot alter clean paths or authorize objects outside the source.
    pub async fn prepare_resolved_replay_bundle_in(
        &self,
        request: &NodeRequestContext,
        target: &RefName,
        source_ref: &RefName,
        inputs: ReplayRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        resolutions: &[ConflictResolution],
        metadata: &MergeMetadata,
        limits: PreparationLimits,
    ) -> Result<ResolvedReplayBundle, ReplayPreparationRefusal> {
        self.prepare_resolved_replay_bundle_with_profile_in(
            request,
            target,
            source_ref,
            inputs,
            visibility,
            expected_head,
            resolutions,
            metadata,
            limits,
            ReplayProfile::PathMergeV1,
        )
        .await
    }

    /// Replay using an explicit merge algorithm while preserving exact source selection.
    pub async fn prepare_resolved_replay_bundle_with_profile_in(
        &self,
        request: &NodeRequestContext,
        target: &RefName,
        source_ref: &RefName,
        inputs: ReplayRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        resolutions: &[ConflictResolution],
        metadata: &MergeMetadata,
        limits: PreparationLimits,
        profile: ReplayProfile,
    ) -> Result<ResolvedReplayBundle, ReplayPreparationRefusal> {
        self.prepare_replay_bundle_inner_in(
            request,
            target,
            source_ref,
            inputs,
            visibility,
            expected_head,
            metadata,
            limits,
            Some(resolutions),
            profile,
        )
        .await
    }

    async fn prepare_replay_bundle_inner_in(
        &self,
        request: &NodeRequestContext,
        target: &RefName,
        source_ref: &RefName,
        inputs: ReplayRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        metadata: &MergeMetadata,
        limits: PreparationLimits,
        resolutions: Option<&[ConflictResolution]>,
        profile: ReplayProfile,
    ) -> Result<ResolvedReplayBundle, ReplayPreparationRefusal> {
        limits.validate().map_err(preparation)?;
        if let Some(choices) = resolutions {
            validate_resolutions(choices, limits).map_err(preparation)?;
        }
        metadata.validate().map_err(preparation)?;
        if [target, source_ref]
            .iter()
            .any(|name| !name.as_bytes().starts_with(b"refs/heads/"))
            || [inputs.target, inputs.source_tip, inputs.selected_commit]
                .iter()
                .any(|id| id.is_zero() || id.algorithm() != self.object_format)
            || inputs.mainline == Some(0)
        {
            return Err(ReplayPreparationRefusal::InvalidInput(
                "exact native branch/commit/mainline inputs required",
            ));
        }
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(ReplayPreparationRefusal::Cell)?;
        if visibility.hides(target.as_bytes()) || visibility.hides(source_ref.as_bytes()) {
            return Err(ReplayPreparationRefusal::RefUnavailable);
        }
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| ReplayPreparationRefusal::Authority(Box::new(error)))?;
        if expected_head.is_some_and(|head| head != selected.basis().id()) {
            return Err(ReplayPreparationRefusal::SnapshotMoved);
        }
        if selected.snapshot().hidden_refs.hides(target.as_bytes())
            || selected.snapshot().hidden_refs.hides(source_ref.as_bytes())
        {
            return Err(ReplayPreparationRefusal::RefUnavailable);
        }
        let actual_target = selected
            .snapshot()
            .refs
            .get(target)
            .ok_or(ReplayPreparationRefusal::RefUnavailable)?;
        let actual_source = selected
            .snapshot()
            .refs
            .get(source_ref)
            .ok_or(ReplayPreparationRefusal::RefUnavailable)?;
        if *actual_target != inputs.target || *actual_source != inputs.source_tip {
            return Err(ReplayPreparationRefusal::TipMoved);
        }
        let exhaustion = Cell::new(None);
        let max_bytes = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let original = SelectedSource {
            inner: VerifiedFabricPackSource {
                fabric: &self.fabric,
                object_format: self.object_format,
                maximum_object_bytes: max_bytes,
                database_context: request.authority(),
                database_exhaustion: &exhaustion,
                session_is_live: None,
            },
            selected: selected.selected_closure(),
            ancestry: None,
            limits: ParseLimits {
                tree_reference_bytes: self.object_format.digest_len(),
                max_tree_entries: limits.max_tree_entries,
                max_object_bytes: max_bytes,
                // Header syntax and total graph edges are independent budgets.
                ..ParseLimits::default()
            },
            read_bytes: Cell::new(0),
            budget_failed: Cell::new(false),
        };
        let (outcome, resolutions) = match resolutions {
            Some(choices) => {
                let result = prepare_resolved_replay_with_profile(
                    &original,
                    self.object_format,
                    inputs,
                    choices,
                    metadata,
                    limits,
                    profile,
                )
                .map_err(preparation)?;
                (result.outcome, result.resolutions)
            }
            None => (
                prepare_replay_with_profile(
                    &original,
                    self.object_format,
                    inputs,
                    metadata,
                    limits,
                    profile,
                )
                .map_err(preparation)?,
                Vec::new(),
            ),
        };
        let (bundle, pack_objects, borrowed_objects) = match &outcome {
            ReplayPreparation::Clean(plan) => {
                let (bytes, count, borrowed) = replay_bundle(
                    &original,
                    target,
                    plan,
                    limits,
                    self.reused_merge_blob_limit(),
                )?;
                (Some(bytes), count, borrowed)
            }
            ReplayPreparation::Conflicted { .. } | ReplayPreparation::NoChange { .. } => {
                (None, 0, 0)
            }
        };
        original.checkpoint()?;
        Ok(ResolvedReplayBundle {
            artifact: PreparedReplayBundle {
                source_head: selected.basis().id(),
                outcome,
                bundle,
                pack_objects,
                borrowed_objects,
            },
            resolutions,
        })
    }
}

fn replay_bundle(
    original: &SelectedSource<'_>,
    reference: &RefName,
    plan: &PreparedReplay,
    limits: PreparationLimits,
    maximum_reused_blob_bytes: usize,
) -> Result<(Vec<u8>, usize, usize), ReplayPreparationRefusal> {
    let validation_limits = MergeObjectLimits {
        max_object_bytes: original.limits.max_object_bytes,
        max_reused_blob_bytes: maximum_reused_blob_bytes,
        ..MergeObjectLimits::default()
    };
    let mut live = || original.checkpoint().is_ok();
    let candidate = CandidateSource {
        original,
        generated: plan
            .objects
            .iter()
            .map(|object| (object.id, object))
            .collect(),
    };
    let headers = CandidateFrontierHeaders {
        source: &candidate,
        maximum_blob_bytes: maximum_reused_blob_bytes,
    };
    for object in &plan.objects {
        original.checkpoint()?;
        verify_native_object(
            original.inner.object_format,
            object.kind,
            &object.body,
            &object.id,
            AcceptanceProfile::StrictCreate,
            &original.limits,
        )
        .map_err(|_| {
            ReplayPreparationRefusal::InvalidInput("constructed object failed strict validation")
        })?;
    }
    let needed = super::sparse_bundle::objects_above_target(
        &headers,
        plan.coordinates.request.target,
        plan.commit,
        1,
        validation_limits,
        &mut live,
    );
    original.checkpoint()?;
    let needed = needed.map_err(ReplayPreparationRefusal::Validation)?;
    // A one-parent candidate cannot rely on the selected source commit being
    // fetched. Include all dependencies outside the proved target-tree frontier,
    // including source-only borrowed objects; never just the planner's output.
    let needed: Vec<_> = needed.into_iter().collect();
    if needed.len() > limits.max_objects || !needed.contains(&plan.commit) {
        return Err(ReplayPreparationRefusal::BudgetExceeded);
    }
    let borrowed = needed
        .iter()
        .filter(|id| !candidate.generated.contains_key(*id))
        .count();
    let pack_limits = PackLimits {
        max_entries: u32::try_from(limits.max_objects)
            .map_err(|_| ReplayPreparationRefusal::BudgetExceeded)?,
        max_total_expanded_bytes: limits.max_output_bytes,
        max_cached_bytes: limits.max_output_bytes,
        ..PackLimits::default()
    };
    let packed = PackPlanner::new(
        original.inner.object_format,
        PackWriteProfile::COMPRESSED_NO_DELTA_V1,
        pack_limits.clone(),
    )
    .plan_selected(&candidate, &needed, &mut live);
    original.checkpoint()?;
    let packed = packed.map_err(|error| ReplayPreparationRefusal::Pack(Box::new(error)))?;
    let packed = PackWriter::new(pack_limits).write(&packed, &mut live);
    original.checkpoint()?;
    let (pack, _) = packed.map_err(|error| ReplayPreparationRefusal::Pack(Box::new(error)))?;
    let mut bundle = match original.inner.object_format {
        GitHashAlgorithm::Sha1 => b"# v2 git bundle\n".to_vec(),
        GitHashAlgorithm::Sha256 => b"# v3 git bundle\n@object-format=sha256\n".to_vec(),
    };
    bundle.extend_from_slice(
        format!(
            "-{} target\n{} ",
            plan.coordinates.request.target, plan.commit
        )
        .as_bytes(),
    );
    bundle.extend_from_slice(reference.as_bytes());
    bundle.extend_from_slice(b"\n\n");
    bundle
        .try_reserve(pack.len())
        .map_err(|_| ReplayPreparationRefusal::BudgetExceeded)?;
    bundle.extend_from_slice(&pack);
    Ok((bundle, needed.len(), borrowed))
}

#[cfg(test)]
#[path = "commit_replay/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "commit_replay/resolution_tests.rs"]
mod resolution_tests;

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use fgit_diff::{ContentMergeError, DiffError};
    use fgit_forge::preparation::PreparationError;
    use fgit_forge::preparation::resolution::ResolutionError;

    #[test]
    fn replay_preparation_preserves_resource_and_cancellation_classification() {
        for error in [
            ReplayError::Preparation(PreparationError::Budget("history commits")),
            ReplayError::Preparation(PreparationError::Source(MergeSourceError::BudgetExceeded)),
            ReplayError::Resolution(Box::new(ResolutionError::Budget)),
            ReplayError::Resolution(Box::new(ResolutionError::Preparation(
                PreparationError::Budget("resolved output"),
            ))),
            ReplayError::Preparation(PreparationError::Content {
                path: b"large.txt".to_vec(),
                error: ContentMergeError::Diff(DiffError::WorkExceeded { limit: 1 }),
            }),
            ReplayError::Resolution(Box::new(ResolutionError::Preparation(
                PreparationError::Content {
                    path: b"resolved.txt".to_vec(),
                    error: ContentMergeError::OutputBytesExceeded { limit: 1 },
                },
            ))),
        ] {
            let refused = preparation(error);
            assert!(refused.is_resource_refusal(), "{refused:?}");
            assert!(!refused.is_cancelled(), "{refused:?}");
        }
        for error in [
            ReplayError::Preparation(PreparationError::Source(MergeSourceError::Cancelled)),
            ReplayError::Resolution(Box::new(ResolutionError::Preparation(
                PreparationError::Source(MergeSourceError::Cancelled),
            ))),
            ReplayError::Preparation(PreparationError::Content {
                path: b"large.txt".to_vec(),
                error: ContentMergeError::Cancelled,
            }),
            ReplayError::Resolution(Box::new(ResolutionError::Preparation(
                PreparationError::Content {
                    path: b"resolved.txt".to_vec(),
                    error: ContentMergeError::Diff(DiffError::Cancelled),
                },
            ))),
        ] {
            let refused = preparation(error);
            assert!(refused.is_cancelled(), "{refused:?}");
            assert!(!refused.is_resource_refusal(), "{refused:?}");
        }
    }

    #[test]
    fn replay_invalid_objects_and_resolution_choices_keep_their_own_refusal() {
        let id = fgit_crypto::git_object_id(
            GitHashAlgorithm::Sha1,
            fgit_crypto::GitObjectKind::Blob,
            b"source",
        );
        for error in [
            ReplayError::Preparation(PreparationError::InvalidMetadata),
            ReplayError::Preparation(PreparationError::Source(MergeSourceError::InvalidObject(
                id,
            ))),
            ReplayError::Resolution(Box::new(ResolutionError::InvalidResolution { index: 0 })),
            ReplayError::Resolution(Box::new(ResolutionError::ReconstructionMismatch)),
            ReplayError::CommitOutsideSourceHistory,
            ReplayError::MainlineRequired { parents: 2 },
            ReplayError::Preparation(PreparationError::Content {
                path: b"invalid.txt".to_vec(),
                error: ContentMergeError::ArithmeticOverflow,
            }),
            ReplayError::Resolution(Box::new(ResolutionError::Preparation(
                PreparationError::Content {
                    path: b"invalid.txt".to_vec(),
                    error: ContentMergeError::Diff(DiffError::MalformedScript),
                },
            ))),
        ] {
            let refused = preparation(error);
            assert!(!refused.is_resource_refusal(), "{refused:?}");
            assert!(!refused.is_cancelled(), "{refused:?}");
        }
    }

    #[test]
    fn replay_read_artifact_refusals_keep_pack_authority_and_validation_causes() {
        use fgit_authority::{AmbiguityReason, AuthorityFailure};
        use fgit_pack::PackError;
        use fgit_types::RefusalCode;

        for refused in [
            ReplayPreparationRefusal::Pack(Box::new(PackWriteError::Pack(
                PackError::ObjectSizeLimit {
                    actual: 2,
                    limit: 1,
                },
            ))),
            ReplayPreparationRefusal::Authority(Box::new(
                AdmissionMaterializationRefusal::CanonicalRoot(RefusalCode::ResourceBudgetExceeded),
            )),
            ReplayPreparationRefusal::Validation(ProjectionFailure::Refuse(
                RefusalCode::ResourceBudgetExceeded,
            )),
        ] {
            assert!(refused.is_resource_refusal(), "{refused:?}");
            assert!(!refused.is_cancelled(), "{refused:?}");
        }
        for refused in [
            ReplayPreparationRefusal::Pack(Box::new(PackWriteError::Pack(
                PackError::DeadlineExceeded,
            ))),
            ReplayPreparationRefusal::Authority(Box::new(
                AdmissionMaterializationRefusal::Authority(AuthorityFailure::Ambiguous(
                    AmbiguityReason::Cancelled,
                )),
            )),
            ReplayPreparationRefusal::Validation(ProjectionFailure::Unavailable(
                RefusalCode::CancellationInProgress,
            )),
        ] {
            assert!(refused.is_cancelled(), "{refused:?}");
            assert!(!refused.is_resource_refusal(), "{refused:?}");
        }
        for refused in [
            ReplayPreparationRefusal::Pack(Box::new(PackWriteError::Pack(
                PackError::NativeObjectIdMismatch,
            ))),
            ReplayPreparationRefusal::Authority(Box::new(
                AdmissionMaterializationRefusal::ExactBasisMismatch,
            )),
            ReplayPreparationRefusal::Validation(ProjectionFailure::Refuse(
                RefusalCode::EvidenceInvalid,
            )),
        ] {
            assert!(!refused.is_resource_refusal(), "{refused:?}");
            assert!(!refused.is_cancelled(), "{refused:?}");
        }
    }
}
