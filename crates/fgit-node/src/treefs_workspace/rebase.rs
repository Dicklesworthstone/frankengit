//! Read-only, exact-snapshot linear rebase and complete onto-only artifacts.
use super::{CandidateFrontierHeaders, CandidateSource, SelectedSource};
use crate::treefs_workspace::read_refusal::{self, ReadRefusalClass};
use crate::{
    AdmissionMaterializationRefusal, NodeRequestContext, OneNode, VerifiedFabricPackSource,
};
use fgit_admission::ProjectionFailure;
use fgit_admission::merge::native::objects::{MergeObjectLimits, ObjectFrontier};
use fgit_forge::preparation::rebase::resolutions::{
    RebaseCommitResolution, RebaseResolvedStep, prepare_resolved_rebase_with_profile,
    validate_rebase_resolutions,
};
use fgit_forge::preparation::rebase::{
    PreparedRebase, RebaseCommitMetadata, RebaseCommitter, RebaseError, RebaseObjectSource,
    RebasePreparation, RebaseRequest, RebaseStepKind,
};
use fgit_forge::preparation::replay::ReplayProfile;
use fgit_forge::preparation::{MergeObjectSource, MergeSourceError, PreparationLimits};
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, ParsedObject, parse_object_body,
};
use fgit_pack::{
    PackLimits, PackPlanner, PackWriteError, PackWriteProfile, PackWriter, verify_native_object,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId};
use fgit_wire::visibility::RefVisibility;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub struct PreparedRebaseBundle {
    pub source_head: RepositoryAuthorityHeadId,
    pub outcome: RebasePreparation,
    pub bundle: Option<Vec<u8>>,
    pub pack_objects: usize,
    pub borrowed_objects: usize,
}
#[derive(Debug)]
pub enum RebasePreparationRefusal {
    Cell(CellRefusal),
    Authority(Box<AdmissionMaterializationRefusal>),
    Preparation(Box<RebaseError>),
    Source(MergeSourceError),
    Validation(ProjectionFailure),
    Pack(Box<PackWriteError>),
    SnapshotMoved,
    RefUnavailable,
    TipMoved,
    InvalidInput(&'static str),
    BudgetExceeded,
}
impl RebasePreparationRefusal {
    /// Transport classification without exposing backend details or object IDs.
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
                RebaseError::Preparation(error) => read_refusal::preparation(error),
                RebaseError::Resolution { error, .. } => read_refusal::resolution(error),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn preparation_refusal(&self) -> Option<&RebaseError> {
        match self {
            Self::Preparation(error) => Some(error),
            _ => None,
        }
    }
    pub const fn source_refusal(&self) -> Option<&MergeSourceError> {
        match self {
            Self::Source(error) => Some(error),
            _ => None,
        }
    }
}
impl From<MergeSourceError> for RebasePreparationRefusal {
    fn from(error: MergeSourceError) -> Self {
        Self::Source(error)
    }
}
impl std::fmt::Display for RebasePreparationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rebase preparation refused: {self:?}")
    }
}
impl std::error::Error for RebasePreparationRefusal {}
fn preparation(error: impl Into<RebaseError>) -> RebasePreparationRefusal {
    RebasePreparationRefusal::Preparation(Box::new(error.into()))
}

impl RebaseObjectSource for SelectedSource<'_> {
    fn rebase_metadata(&self, id: GitOid) -> Result<RebaseCommitMetadata, MergeSourceError> {
        let (_, body) = self.read(id, Some(ObjectType::Commit))?;
        let result = original_metadata(id, &body, &self.limits);
        self.checkpoint()?;
        result
    }
}

fn original_metadata(
    id: GitOid,
    body: &[u8],
    limits: &ParseLimits,
) -> Result<RebaseCommitMetadata, MergeSourceError> {
    let invalid = || MergeSourceError::InvalidObject(id);
    let ParsedObject::Commit(commit) = parse_object_body(
        ObjectType::Commit,
        body,
        AcceptanceProfile::GitCompatibleImport,
        limits,
    )
    .map_err(|_| invalid())?
    else {
        return Err(invalid());
    };
    let mut author = None;
    let mut encoding = None;
    let mut committers = 0;
    for header in commit.headers() {
        match header.name.as_slice() {
            b"tree" | b"parent" => {
                if !header.continuations.is_empty() {
                    return Err(invalid());
                }
            }
            b"author" => {
                if author.is_some() || !header.continuations.is_empty() {
                    return Err(invalid());
                }
                author = Some(header.value.clone());
            }
            b"committer" => {
                committers += 1;
                if committers != 1 || !header.continuations.is_empty() {
                    return Err(invalid());
                }
            }
            b"encoding" => {
                if encoding.is_some() || !header.continuations.is_empty() {
                    return Err(invalid());
                }
                encoding = Some(header.value.clone());
            }
            // These attest to old bytes, not the newly constructed commit.
            // Unknown extension headers refuse rather than silently losing data.
            b"gpgsig" | b"gpgsig-sha256" => {}
            _ => return Err(invalid()),
        }
    }
    if committers != 1 {
        return Err(invalid());
    }
    Ok(RebaseCommitMetadata {
        author: author.ok_or_else(invalid)?,
        encoding,
        message: commit.message().to_vec(),
    })
}

impl OneNode {
    /// Select source and onto branches from one authenticated current snapshot,
    /// prove the explicit upstream-to-source linear suffix, and construct a
    /// complete candidate chain. Preparation changes no canonical or fabric state.
    /// The artifact advertises the SOURCE branch, with onto as its only external
    /// prerequisite. Publish separately through the existing expected-old receive
    /// gate; the single-parent workspace apply API is deliberately not weakened.
    pub async fn prepare_rebase_bundle_in(
        &self,
        request: &NodeRequestContext,
        source_ref: &RefName,
        onto_ref: &RefName,
        inputs: RebaseRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        committer: &RebaseCommitter,
        limits: PreparationLimits,
    ) -> Result<PreparedRebaseBundle, RebasePreparationRefusal> {
        self.prepare_rebase_bundle_with_profile_in(
            request,
            source_ref,
            onto_ref,
            inputs,
            visibility,
            expected_head,
            committer,
            limits,
            ReplayProfile::PathMergeV1,
        )
        .await
    }

    /// Prepare using an explicit replay merge algorithm under the same selection and budgets.
    pub async fn prepare_rebase_bundle_with_profile_in(
        &self,
        request: &NodeRequestContext,
        source_ref: &RefName,
        onto_ref: &RefName,
        inputs: RebaseRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        committer: &RebaseCommitter,
        limits: PreparationLimits,
        profile: ReplayProfile,
    ) -> Result<PreparedRebaseBundle, RebasePreparationRefusal> {
        self.prepare_resolved_rebase_bundle_with_profile_in(
            request,
            source_ref,
            onto_ref,
            inputs,
            visibility,
            expected_head,
            committer,
            limits,
            &[],
            profile,
        )
        .await
        .map(|(bundle, _)| bundle)
    }

    /// Prepare a complete linear rebase with explicit original-commit-bound
    /// conflict decisions. Returns the artifact plus byte-ordered resolution
    /// explanations. The original source/onto pins, visibility and one selected
    /// authority snapshot remain mandatory. Every call reconstructs the whole
    /// suffix; no mutable sequencer or partial publication is introduced.
    ///
    /// An unresolved later conflict returns no bundle even after earlier steps
    /// were resolved. A clean bundle remains untrusted transport and requires
    /// independent candidate review and ordinary atomic receive admission.
    pub async fn prepare_resolved_rebase_bundle_in(
        &self,
        request: &NodeRequestContext,
        source_ref: &RefName,
        onto_ref: &RefName,
        inputs: RebaseRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        committer: &RebaseCommitter,
        limits: PreparationLimits,
        resolutions: &[RebaseCommitResolution],
    ) -> Result<(PreparedRebaseBundle, Vec<RebaseResolvedStep>), RebasePreparationRefusal> {
        self.prepare_resolved_rebase_bundle_with_profile_in(
            request,
            source_ref,
            onto_ref,
            inputs,
            visibility,
            expected_head,
            committer,
            limits,
            resolutions,
            ReplayProfile::PathMergeV1,
        )
        .await
    }

    /// Prepare using an explicit replay merge algorithm under the same selection and budgets.
    pub async fn prepare_resolved_rebase_bundle_with_profile_in(
        &self,
        request: &NodeRequestContext,
        source_ref: &RefName,
        onto_ref: &RefName,
        inputs: RebaseRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        committer: &RebaseCommitter,
        limits: PreparationLimits,
        resolutions: &[RebaseCommitResolution],
        profile: ReplayProfile,
    ) -> Result<(PreparedRebaseBundle, Vec<RebaseResolvedStep>), RebasePreparationRefusal> {
        self.prepare_resolved_rebase_bundle_for_reference_with_profile_in(
            request,
            source_ref,
            onto_ref,
            source_ref,
            inputs,
            visibility,
            expected_head,
            committer,
            limits,
            resolutions,
            profile,
        )
        .await
    }

    /// The PR profile exports the same immutable series for the target branch.
    /// This selects an artifact name only; neither profile publishes a ref.
    pub(in crate::treefs_workspace) async fn prepare_resolved_rebase_bundle_for_reference_in(
        &self,
        request: &NodeRequestContext,
        source_ref: &RefName,
        onto_ref: &RefName,
        bundle_ref: &RefName,
        inputs: RebaseRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        committer: &RebaseCommitter,
        limits: PreparationLimits,
        resolutions: &[RebaseCommitResolution],
    ) -> Result<(PreparedRebaseBundle, Vec<RebaseResolvedStep>), RebasePreparationRefusal> {
        self.prepare_resolved_rebase_bundle_for_reference_with_profile_in(
            request,
            source_ref,
            onto_ref,
            bundle_ref,
            inputs,
            visibility,
            expected_head,
            committer,
            limits,
            resolutions,
            ReplayProfile::PathMergeV1,
        )
        .await
    }

    /// Prepare using an explicit replay merge algorithm under the same selection and budgets.
    pub(in crate::treefs_workspace) async fn prepare_resolved_rebase_bundle_for_reference_with_profile_in(
        &self,
        request: &NodeRequestContext,
        source_ref: &RefName,
        onto_ref: &RefName,
        bundle_ref: &RefName,
        inputs: RebaseRequest,
        visibility: &RefVisibility,
        expected_head: Option<RepositoryAuthorityHeadId>,
        committer: &RebaseCommitter,
        limits: PreparationLimits,
        resolutions: &[RebaseCommitResolution],
        profile: ReplayProfile,
    ) -> Result<(PreparedRebaseBundle, Vec<RebaseResolvedStep>), RebasePreparationRefusal> {
        if bundle_ref != source_ref && bundle_ref != onto_ref {
            return Err(RebasePreparationRefusal::InvalidInput(
                "rebase artifact must name source or target",
            ));
        }
        validate_rebase_resolutions(self.object_format, limits, resolutions)
            .map_err(preparation)?;
        committer.validate().map_err(preparation)?;
        if source_ref == onto_ref
            || [source_ref, onto_ref]
                .iter()
                .any(|r| !r.as_bytes().starts_with(b"refs/heads/"))
            || [inputs.source_tip, inputs.upstream, inputs.onto]
                .iter()
                .any(|id| id.is_zero() || id.algorithm() != self.object_format)
        {
            return Err(RebasePreparationRefusal::InvalidInput(
                "two distinct native branches and exact same-format tips required",
            ));
        }
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(RebasePreparationRefusal::Cell)?;
        if visibility.hides(source_ref.as_bytes()) || visibility.hides(onto_ref.as_bytes()) {
            return Err(RebasePreparationRefusal::RefUnavailable);
        }
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| RebasePreparationRefusal::Authority(Box::new(e)))?;
        if expected_head.is_some_and(|head| head != selected.basis().id()) {
            return Err(RebasePreparationRefusal::SnapshotMoved);
        }
        if selected.snapshot().hidden_refs.hides(source_ref.as_bytes())
            || selected.snapshot().hidden_refs.hides(onto_ref.as_bytes())
        {
            return Err(RebasePreparationRefusal::RefUnavailable);
        }
        let source_tip = selected
            .snapshot()
            .refs
            .get(source_ref)
            .ok_or(RebasePreparationRefusal::RefUnavailable)?;
        let onto = selected
            .snapshot()
            .refs
            .get(onto_ref)
            .ok_or(RebasePreparationRefusal::RefUnavailable)?;
        if *source_tip != inputs.source_tip || *onto != inputs.onto {
            return Err(RebasePreparationRefusal::TipMoved);
        }
        let exhaustion = Cell::new(None);
        let maximum = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let original = SelectedSource {
            inner: VerifiedFabricPackSource {
                fabric: &self.fabric,
                object_format: self.object_format,
                maximum_object_bytes: maximum,
                database_context: request.authority(),
                database_exhaustion: &exhaustion,
                session_is_live: None,
            },
            selected: selected.selected_closure(),
            ancestry: None,
            limits: ParseLimits {
                tree_reference_bytes: self.object_format.digest_len(),
                max_tree_entries: limits.max_tree_entries,
                max_object_bytes: maximum,
                ..ParseLimits::default()
            },
            read_bytes: Cell::new(0),
            budget_failed: Cell::new(false),
        };
        let resolved = prepare_resolved_rebase_with_profile(
            &original,
            self.object_format,
            inputs,
            committer,
            limits,
            resolutions,
            profile,
        )
        .map_err(preparation)?;
        let outcome = resolved.preparation;
        let (bundle, pack_objects, borrowed_objects) = match &outcome {
            RebasePreparation::Clean(plan) => {
                let merge = if bundle_ref == onto_ref {
                    if plan.commit == inputs.onto {
                        return Err(RebasePreparationRefusal::InvalidInput(
                            "an entirely dropped PR rebase cannot publish a merge",
                        ));
                    }
                    Some(fgit_forge::event::NativeMerge {
                        source_ref: source_ref.clone(),
                        source_tip: inputs.source_tip,
                        base_tip: inputs.upstream,
                        target_ref: onto_ref.clone(),
                        target_tip_before: inputs.onto,
                        merge_commit: plan.commit,
                    })
                } else {
                    None
                };
                let (bytes, count, borrowed) = rebase_bundle(
                    &original,
                    bundle_ref,
                    plan,
                    limits,
                    self.reused_merge_blob_limit(),
                    merge.as_ref(),
                )?;
                (Some(bytes), count, borrowed)
            }
            RebasePreparation::Stopped { .. } => (None, 0, 0),
        };
        original.checkpoint()?;
        Ok((
            PreparedRebaseBundle {
                source_head: selected.basis().id(),
                outcome,
                bundle,
                pack_objects,
                borrowed_objects,
            },
            resolved.resolutions,
        ))
    }
}

/// Check every rewritten parent from native bytes, not caller-declared edges.
/// This is a read-only artifact check; no new publication bypass is created.
fn verify_chain(
    original: &SelectedSource<'_>,
    plan: &PreparedRebase,
) -> Result<(), RebasePreparationRefusal> {
    let invalid = || {
        RebasePreparationRefusal::InvalidInput(
            "rewritten native chain differs from the complete rebase receipt",
        )
    };
    let objects: BTreeMap<_, _> = plan.objects.iter().map(|o| (o.id, o)).collect();
    if objects.len() != plan.objects.len() {
        return Err(invalid());
    }
    let mut parent = plan.request.onto;
    let mut tree = original.commit(parent)?.tree;
    let mut seen = BTreeSet::new();
    for step in &plan.steps {
        original.checkpoint()?;
        if !seen.insert(step.original) {
            return Err(invalid());
        }
        if step.kind == RebaseStepKind::DroppedEmpty {
            if step.rewritten != parent || step.tree != tree {
                return Err(invalid());
            }
            continue;
        }
        let object = objects.get(&step.rewritten).ok_or_else(invalid)?;
        verify_native_object(
            original.inner.object_format,
            object.kind,
            &object.body,
            &object.id,
            AcceptanceProfile::StrictCreate,
            &original.limits,
        )
        .map_err(|_| invalid())?;
        let ParsedObject::Commit(commit) = parse_object_body(
            object.kind,
            &object.body,
            AcceptanceProfile::StrictCreate,
            &original.limits,
        )
        .map_err(|_| invalid())?
        else {
            return Err(invalid());
        };
        let parents = commit
            .parent_references()
            .map(|p| original.oid(p, object.id))
            .collect::<Result<Vec<_>, _>>()?;
        let actual_tree = original.oid(commit.tree_reference().ok_or_else(invalid)?, object.id)?;
        if parents != [parent] || actual_tree != step.tree {
            return Err(invalid());
        }
        parent = step.rewritten;
        tree = step.tree;
    }
    if plan.commit != parent
        || plan.tree != tree
        || plan
            .steps
            .last()
            .is_some_and(|s| s.original != plan.request.source_tip)
        || (plan.steps.is_empty() && plan.request.source_tip != plan.request.upstream)
    {
        return Err(invalid());
    }
    Ok(())
}

fn rebase_bundle(
    original: &SelectedSource<'_>,
    reference: &RefName,
    plan: &PreparedRebase,
    limits: PreparationLimits,
    maximum_reused_blob_bytes: usize,
    pull_request_merge: Option<&fgit_forge::event::NativeMerge>,
) -> Result<(Vec<u8>, usize, usize), RebasePreparationRefusal> {
    verify_chain(original, plan)?;
    let candidate = CandidateSource {
        original,
        generated: plan.objects.iter().map(|o| (o.id, o)).collect(),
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
            RebasePreparationRefusal::InvalidInput("constructed object failed strict validation")
        })?;
    }
    let validation = MergeObjectLimits {
        max_object_bytes: original.limits.max_object_bytes,
        max_reused_blob_bytes: maximum_reused_blob_bytes,
        ..MergeObjectLimits::default()
    };
    let mut live = || original.checkpoint().is_ok();
    if let Some(merge) = pull_request_merge {
        let verified = fgit_admission::merge::native::objects::validate_rebase_objects_above(
            &candidate,
            merge,
            ObjectFrontier::with_headers(original.selected.closure().objects(), &headers),
            validation,
            &mut live,
        );
        original.checkpoint()?;
        verified.map_err(RebasePreparationRefusal::Validation)?;
    }
    let needed = super::sparse_bundle::objects_above_target(
        &headers,
        plan.request.onto,
        plan.commit,
        limits.max_commits,
        validation,
        &mut live,
    );
    original.checkpoint()?;
    let needed: Vec<_> = needed
        .map_err(RebasePreparationRefusal::Validation)?
        .into_iter()
        .collect();
    if needed.len() > limits.max_objects {
        return Err(RebasePreparationRefusal::BudgetExceeded);
    }
    let borrowed = needed
        .iter()
        .filter(|id| !candidate.generated.contains_key(*id))
        .count();
    let pack_limits = PackLimits {
        max_entries: u32::try_from(limits.max_objects)
            .map_err(|_| RebasePreparationRefusal::BudgetExceeded)?,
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
    let packed = packed.map_err(|e| RebasePreparationRefusal::Pack(Box::new(e)))?;
    let result = PackWriter::new(pack_limits).write(&packed, &mut live);
    original.checkpoint()?;
    let (pack, _) = result.map_err(|e| RebasePreparationRefusal::Pack(Box::new(e)))?;
    let mut bundle = match original.inner.object_format {
        GitHashAlgorithm::Sha1 => b"# v2 git bundle\n".to_vec(),
        GitHashAlgorithm::Sha256 => b"# v3 git bundle\n@object-format=sha256\n".to_vec(),
    };
    bundle.extend_from_slice(format!("-{} onto\n{} ", plan.request.onto, plan.commit).as_bytes());
    bundle.extend_from_slice(reference.as_bytes());
    bundle.extend_from_slice(b"\n\n");
    if bundle
        .len()
        .checked_add(pack.len())
        .is_none_or(|n| n > limits.max_output_bytes)
    {
        return Err(RebasePreparationRefusal::BudgetExceeded);
    }
    bundle
        .try_reserve_exact(pack.len())
        .map_err(|_| RebasePreparationRefusal::BudgetExceeded)?;
    bundle.extend_from_slice(&pack);
    Ok((bundle, needed.len(), borrowed))
}

#[cfg(test)]
#[path = "rebase/tests.rs"]
mod tests;

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use fgit_diff::{ContentMergeError, DiffError};
    use fgit_forge::preparation::PreparationError;
    use fgit_forge::preparation::resolution::ResolutionError;

    #[test]
    fn rebase_preparation_preserves_resource_and_cancellation_classification() {
        let original = fgit_crypto::git_object_id(
            GitHashAlgorithm::Sha1,
            fgit_crypto::GitObjectKind::Blob,
            b"source",
        );
        for error in [
            RebaseError::Preparation(PreparationError::Budget("rebase history commits")),
            RebaseError::Preparation(PreparationError::Source(MergeSourceError::BudgetExceeded)),
            RebaseError::Resolution {
                original,
                error: ResolutionError::Budget,
            },
            RebaseError::Resolution {
                original,
                error: ResolutionError::Preparation(PreparationError::Budget("resolved output")),
            },
            RebaseError::Preparation(PreparationError::Content {
                path: b"large.txt".to_vec(),
                error: ContentMergeError::WorkLimitExceeded { limit: 1 },
            }),
            RebaseError::Resolution {
                original,
                error: ResolutionError::Preparation(PreparationError::Content {
                    path: b"resolved.txt".to_vec(),
                    error: ContentMergeError::Diff(DiffError::AllocationFailed { requested: 2 }),
                }),
            },
        ] {
            let refused = preparation(error);
            assert!(refused.is_resource_refusal(), "{refused:?}");
            assert!(!refused.is_cancelled(), "{refused:?}");
        }
        for error in [
            RebaseError::Preparation(PreparationError::Source(MergeSourceError::Cancelled)),
            RebaseError::Resolution {
                original,
                error: ResolutionError::Preparation(PreparationError::Source(
                    MergeSourceError::Cancelled,
                )),
            },
            RebaseError::Preparation(PreparationError::Content {
                path: b"large.txt".to_vec(),
                error: ContentMergeError::Diff(DiffError::Cancelled),
            }),
            RebaseError::Resolution {
                original,
                error: ResolutionError::Preparation(PreparationError::Content {
                    path: b"resolved.txt".to_vec(),
                    error: ContentMergeError::Cancelled,
                }),
            },
        ] {
            let refused = preparation(error);
            assert!(refused.is_cancelled(), "{refused:?}");
            assert!(!refused.is_resource_refusal(), "{refused:?}");
        }
    }

    #[test]
    fn rebase_invalid_objects_and_resolution_choices_keep_their_own_refusal() {
        let original = fgit_crypto::git_object_id(
            GitHashAlgorithm::Sha1,
            fgit_crypto::GitObjectKind::Blob,
            b"source",
        );
        for error in [
            RebaseError::Preparation(PreparationError::InvalidMetadata),
            RebaseError::Preparation(PreparationError::Source(MergeSourceError::InvalidObject(
                original,
            ))),
            RebaseError::Resolution {
                original,
                error: ResolutionError::InvalidResolution { index: 0 },
            },
            RebaseError::Resolution {
                original,
                error: ResolutionError::ReconstructionMismatch,
            },
            RebaseError::UpstreamOutsideLinearHistory,
            RebaseError::InvalidOriginalMetadata(original),
            RebaseError::Preparation(PreparationError::Content {
                path: b"invalid.txt".to_vec(),
                error: ContentMergeError::MalformedDiffHunk,
            }),
            RebaseError::Resolution {
                original,
                error: ResolutionError::Preparation(PreparationError::Content {
                    path: b"invalid.txt".to_vec(),
                    error: ContentMergeError::Diff(DiffError::ArithmeticOverflow),
                }),
            },
        ] {
            let refused = preparation(error);
            assert!(!refused.is_resource_refusal(), "{refused:?}");
            assert!(!refused.is_cancelled(), "{refused:?}");
        }
    }

    #[test]
    fn rebase_read_artifact_refusals_keep_pack_authority_and_validation_causes() {
        use fgit_authority::{AmbiguityReason, AuthorityFailure, AuthorityRefusal};
        use fgit_pack::PackError;
        use fgit_types::RefusalCode;

        for refused in [
            RebasePreparationRefusal::Pack(Box::new(PackWriteError::OutputLimit {
                attempted: 2,
                limit: 1,
            })),
            RebasePreparationRefusal::Authority(Box::new(
                AdmissionMaterializationRefusal::Authority(AuthorityFailure::Refused(
                    AuthorityRefusal::Throttled,
                )),
            )),
            RebasePreparationRefusal::Validation(ProjectionFailure::Unavailable(
                RefusalCode::ResourceBudgetExceeded,
            )),
        ] {
            assert!(refused.is_resource_refusal(), "{refused:?}");
            assert!(!refused.is_cancelled(), "{refused:?}");
        }
        for refused in [
            RebasePreparationRefusal::Pack(Box::new(PackWriteError::Pack(
                PackError::DeadlineExceeded,
            ))),
            RebasePreparationRefusal::Authority(Box::new(
                AdmissionMaterializationRefusal::Authority(AuthorityFailure::Ambiguous(
                    AmbiguityReason::Timeout,
                )),
            )),
            RebasePreparationRefusal::Validation(ProjectionFailure::Unavailable(
                RefusalCode::CancellationInProgress,
            )),
        ] {
            assert!(refused.is_cancelled(), "{refused:?}");
            assert!(!refused.is_resource_refusal(), "{refused:?}");
        }
        for refused in [
            RebasePreparationRefusal::Pack(Box::new(PackWriteError::TemporaryReadRefused)),
            RebasePreparationRefusal::Authority(Box::new(
                AdmissionMaterializationRefusal::Authority(AuthorityFailure::Ambiguous(
                    AmbiguityReason::NoResponse,
                )),
            )),
            RebasePreparationRefusal::Validation(ProjectionFailure::Refuse(
                RefusalCode::EvidenceInvalid,
            )),
        ] {
            assert!(!refused.is_resource_refusal(), "{refused:?}");
            assert!(!refused.is_cancelled(), "{refused:?}");
        }
    }
}
