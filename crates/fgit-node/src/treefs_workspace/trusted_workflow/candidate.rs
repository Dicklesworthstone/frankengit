//! Candidate execution enters the same preflight, journal and job driver as
//! canonical source. Only input provenance and the host plan constructor differ.
mod merge;
mod rebase;
use super::{
    Arc, ByteCount, FETCH_BYTES, FETCH_OBJECTS, Format, GitHashAlgorithm, GitOid, HostRefusal,
    Instant, NativeObjectIdentity, NodeRequestContext, OneNode, Path, RefName,
    RepositoryAuthorityHeadId, RepositoryCommitId, SOURCE_LIMITS, Sha1, Sha256, SparseManifest,
    SparseWorkspacePlan, TreeCapability, TreePath, TrustedWorkflowArtifactConfig,
    TrustedWorkflowCandidate, TrustedWorkflowFailure, TrustedWorkflowRebase, TrustedWorkflowRun,
    WorkflowLimits, WorkspaceId, artifacts, hex, run_inputs, validate_inputs,
    workspace_request_live,
};
use fgit_forge::event::NativeMerge;
use fgit_forge::preparation::MergeCommitStyle;
use fgit_treefs::{SparseCandidateManifest, SparseEntry};

pub(super) enum WorkflowInputs<A: GitHashAlgorithm> {
    Canonical(Arc<SparseManifest<A>>),
    Candidate {
        manifest: Arc<SparseCandidateManifest<A>>,
        bundle_sha256: [u8; 32],
        merge: Option<(NativeMerge, MergeCommitStyle)>,
        /// The branch to create, for a candidate that does not update one.
        destination: Option<RefName>,
    },
    Rebase {
        manifest: Arc<SparseCandidateManifest<A>>,
        bundle_sha256: [u8; 32],
        rebase: TrustedWorkflowRebase,
    },
}
impl<A: GitHashAlgorithm> WorkflowInputs<A> {
    // Each workflow gets fresh host copies, while immutable verified input bytes
    // and their provenance remain shared across the dispatch.
    pub(super) fn shared(&self) -> Self {
        match self {
            Self::Canonical(manifest) => Self::Canonical(Arc::clone(manifest)),
            Self::Candidate {
                manifest,
                bundle_sha256,
                merge,
                destination,
            } => Self::Candidate {
                manifest: Arc::clone(manifest),
                bundle_sha256: *bundle_sha256,
                merge: merge.clone(),
                destination: destination.clone(),
            },
            Self::Rebase {
                manifest,
                bundle_sha256,
                rebase,
            } => Self::Rebase {
                manifest: Arc::clone(manifest),
                bundle_sha256: *bundle_sha256,
                rebase: rebase.clone(),
            },
        }
    }
    pub(super) fn entries(&self) -> &[SparseEntry<A>] {
        match self {
            Self::Canonical(m) => m.entries(),
            Self::Candidate { manifest, .. } | Self::Rebase { manifest, .. } => manifest.entries(),
        }
    }
    pub(super) fn payload_bytes(&self) -> usize {
        match self {
            Self::Canonical(m) => m.receipt().payload_bytes(),
            Self::Candidate { manifest, .. } | Self::Rebase { manifest, .. } => {
                manifest.payload_bytes()
            }
        }
    }
    pub(super) fn host_plan(
        &self,
        capability: &TreeCapability,
    ) -> Result<SparseWorkspacePlan<A>, HostRefusal> {
        match self {
            Self::Canonical(m) => {
                SparseWorkspacePlan::new(Arc::clone(m), Vec::new(), capability, 0, SOURCE_LIMITS)
            }
            Self::Candidate { manifest, .. } | Self::Rebase { manifest, .. } => {
                SparseWorkspacePlan::for_candidate(
                    Arc::clone(manifest),
                    capability,
                    0,
                    SOURCE_LIMITS,
                )
            }
        }
    }
    pub(super) const fn merge(&self) -> Option<&NativeMerge> {
        match self {
            Self::Canonical(_) | Self::Rebase { .. } => None,
            Self::Candidate { merge, .. } => match merge {
                Some((m, _)) => Some(m),
                None => None,
            },
        }
    }
    pub(super) const fn rebase(&self) -> Option<&TrustedWorkflowRebase> {
        match self {
            Self::Rebase { rebase, .. } => Some(rebase),
            _ => None,
        }
    }
    pub(super) const fn merge_style(&self) -> MergeCommitStyle {
        match self {
            Self::Candidate {
                merge: Some((_, style)),
                ..
            } => *style,
            _ => MergeCommitStyle::TwoParent,
        }
    }
    pub(super) fn coordinates(
        &self,
        format: Format,
    ) -> Result<
        (
            RepositoryCommitId,
            GitOid,
            GitOid,
            Option<TrustedWorkflowCandidate>,
        ),
        TrustedWorkflowFailure,
    > {
        let native = |bytes: &[u8]| {
            GitOid::from_hex(format, &hex(bytes))
                .map_err(|_| TrustedWorkflowFailure::InvalidInput("source identity width"))
        };
        match self {
            Self::Canonical(m) => Ok((
                m.receipt().source_rcr_id(),
                native(m.receipt().source_commit_oid().digest_bytes())?,
                native(m.receipt().source_tree_oid().digest_bytes())?,
                None,
            )),
            Self::Candidate {
                manifest: m,
                bundle_sha256,
                merge,
                destination,
            } => {
                let base = native(m.base_commit_oid().digest_bytes())?;
                let commit = native(m.candidate_commit_oid().digest_bytes())?;
                let parents = m
                    .parents()
                    .iter()
                    .map(|id| native(id.digest_bytes()))
                    .collect::<Result<Vec<_>, _>>()?;
                match merge {
                    Some((merge, style))
                        if base == merge.target_tip_before
                            && commit == merge.merge_commit
                            && match style {
                                MergeCommitStyle::TwoParent => {
                                    parents == [merge.target_tip_before, merge.source_tip]
                                }
                                MergeCommitStyle::Squash => parents == [merge.target_tip_before],
                            } => {}
                    None if parents == [base] => {}
                    _ => {
                        return Err(TrustedWorkflowFailure::InvalidInput(
                            "workflow provenance differs from verified native parents",
                        ));
                    }
                }
                Ok((
                    m.base_rcr_id(),
                    base,
                    native(m.base_tree_oid().digest_bytes())?,
                    Some(TrustedWorkflowCandidate {
                        commit,
                        tree: native(m.candidate_tree_oid().digest_bytes())?,
                        bundle_sha256: *bundle_sha256,
                        destination: destination.clone(),
                    }),
                ))
            }
            Self::Rebase {
                manifest,
                bundle_sha256,
                rebase,
            } => {
                let base = native(manifest.base_commit_oid().digest_bytes())?;
                let commit = native(manifest.candidate_commit_oid().digest_bytes())?;
                let parents = manifest
                    .parents()
                    .iter()
                    .map(|id| native(id.digest_bytes()))
                    .collect::<Result<Vec<_>, _>>()?;
                if base != rebase.merge.target_tip_before
                    || commit != rebase.merge.merge_commit
                    || parents != [rebase.parent]
                {
                    return Err(TrustedWorkflowFailure::InvalidInput(
                        "workflow provenance differs from verified rebase series",
                    ));
                }
                Ok((
                    manifest.base_rcr_id(),
                    base,
                    native(manifest.base_tree_oid().digest_bytes())?,
                    Some(TrustedWorkflowCandidate {
                        commit,
                        tree: native(manifest.candidate_tree_oid().digest_bytes())?,
                        bundle_sha256: *bundle_sha256,
                        destination: None,
                    }),
                ))
            }
        }
    }
}
pub(super) fn merge_json(merge: Option<&NativeMerge>, style: MergeCommitStyle) -> String {
    merge.map_or_else(
        || "null".to_owned(),
        |m| {
            // Preserve the complete historical two-parent identity byte-for-byte.
            let parents = match style {
                MergeCommitStyle::TwoParent => {
                    format!("\"{}\",\"{}\"", m.target_tip_before, m.source_tip)
                }
                MergeCommitStyle::Squash => format!("\"{}\"", m.target_tip_before),
            };
            let method = if style == MergeCommitStyle::Squash {
                "\"method\":\"squash\","
            } else {
                ""
            };
            format!(
                concat!(
                    "{{\"target_ref_hex\":\"{}\",\"target_tip\":\"{}\",\"source_ref_hex\":\"{}\",",
                    "\"source_tip\":\"{}\",\"merge_base\":\"{}\",\"candidate_commit\":\"{}\",",
                    "{}\"parents\":[{}],\"published\":false,\"approval_created\":false}}"
                ),
                hex(m.target_ref.as_bytes()),
                m.target_tip_before,
                hex(m.source_ref.as_bytes()),
                m.source_tip,
                m.base_tip,
                m.merge_commit,
                method,
                parents
            )
        },
    )
}

impl OneNode {
    /// Execute an explicitly trusted unpublished single-parent candidate without
    /// staging objects, updating refs, or creating canonical check evidence.
    /// `coordinates` is (expected canonical base, independently reviewed candidate).
    /// The workflow AND all inputs come from the verified candidate tree. The
    /// local owner must therefore trust candidate scripts, not just base scripts.
    ///
    /// Exact base/ref/head checks and full native bundle validation finish before
    /// any attempt directory or process. All subsequent execution, fresh job
    /// copies, limits, journals, no-replay rules and cleanup use the ordinary
    /// trusted workflow driver. Preparation/validation consumes the run deadline.
    /// This is not a network endpoint or hostile-code sandbox.
    pub async fn run_trusted_candidate_workflow_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        coordinates: (GitOid, GitOid),
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        self.run_trusted_candidate_workflow_with_artifacts_in(
            request,
            reference,
            coordinates,
            bundle,
            workflow_path,
            run_id,
            parent,
            read_prefixes,
            expected_head,
            limits,
            None,
        )
        .await
    }

    /// Retain explicitly selected candidate outputs with exact producing-attempt
    /// provenance. Artifact custody does not publish objects, refs or checks.
    pub async fn run_trusted_candidate_workflow_with_artifacts_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        coordinates: (GitOid, GitOid),
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        self.run_candidate_in(
            request,
            (reference, None),
            coordinates,
            bundle,
            workflow_path,
            run_id,
            parent,
            read_prefixes,
            expected_head,
            limits,
            artifacts,
        )
        .await
    }

    /// Execute a trusted single-parent candidate for a branch that does not
    /// exist yet.
    ///
    /// `source` holds the exact base and stays as it is. The bundle must name
    /// `destination`, which must be absent and visible at the same authenticated
    /// head. The report names both branches. Otherwise this is
    /// [`Self::run_trusted_candidate_workflow_in`]; it creates no branch.
    pub async fn run_trusted_new_branch_candidate_workflow_in(
        &self,
        request: &NodeRequestContext,
        source: &RefName,
        destination: &RefName,
        coordinates: (GitOid, GitOid),
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        self.run_candidate_in(
            request,
            (source, Some(destination)),
            coordinates,
            bundle,
            workflow_path,
            run_id,
            parent,
            read_prefixes,
            expected_head,
            limits,
            None,
        )
        .await
    }

    /// `branches` is (branch that holds the base, branch to create if any).
    async fn run_candidate_in(
        &self,
        request: &NodeRequestContext,
        branches: (&RefName, Option<&RefName>),
        coordinates: (GitOid, GitOid),
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        if artifacts.is_some_and(|config| {
            config
                .selected_workflows()
                .any(|path| path != workflow_path)
        }) {
            return Err(TrustedWorkflowFailure::InvalidInput(
                "single-run artifact selections must name the selected workflow",
            ));
        }
        limits
            .validate()
            .map_err(TrustedWorkflowFailure::Workflow)?;
        let paths = validate_inputs(workflow_path, run_id, parent, read_prefixes)?;
        let started = Instant::now();
        match self.object_format {
            Format::Sha1 => {
                self.run_candidate_format::<Sha1>(
                    request,
                    branches,
                    coordinates,
                    bundle,
                    workflow_path,
                    run_id,
                    parent,
                    paths,
                    expected_head,
                    limits,
                    started,
                    artifacts,
                )
                .await
            }
            Format::Sha256 => {
                self.run_candidate_format::<Sha256>(
                    request,
                    branches,
                    coordinates,
                    bundle,
                    workflow_path,
                    run_id,
                    parent,
                    paths,
                    expected_head,
                    limits,
                    started,
                    artifacts,
                )
                .await
            }
        }
    }
    async fn run_candidate_format<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        (reference, destination): (&RefName, Option<&RefName>),
        coordinates: (GitOid, GitOid),
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        paths: Vec<TreePath>,
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
        started: Instant,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        let bytes = ByteCount::try_new("candidate workflow source", FETCH_BYTES, FETCH_BYTES)
            .map_err(|_| TrustedWorkflowFailure::InvalidInput("source budget"))?;
        let declared = paths
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let mut capability = TreeCapability::new(
            WorkspaceId::from_bytes(run_id),
            self.repository_id(),
            paths,
            Vec::new(),
        )
        .with_fetch_budget(bytes)
        .with_file_budget(FETCH_OBJECTS);
        let visibility = Default::default();
        let inputs = match destination {
            None => {
                self.sparse_candidate_manifest_in::<A>(
                    request,
                    reference,
                    coordinates.0,
                    coordinates.1,
                    bundle,
                    &visibility,
                    expected_head,
                    &mut capability,
                    0,
                    SOURCE_LIMITS,
                )
                .await
            }
            Some(destination) => {
                self.sparse_new_branch_candidate_manifest_in::<A>(
                    request,
                    reference,
                    destination,
                    coordinates.0,
                    coordinates.1,
                    bundle,
                    &visibility,
                    expected_head,
                    &mut capability,
                    0,
                    SOURCE_LIMITS,
                )
                .await
            }
        };
        let (head, manifest, bundle_sha256) =
            inputs.map_err(|error| TrustedWorkflowFailure::Candidate(Box::new(error)))?;
        if !workspace_request_live(request) || started.elapsed() >= limits.run_timeout {
            return Err(TrustedWorkflowFailure::InvalidInput(
                "request stopped before artifact capture setup",
            ));
        }
        let artifact_session = artifacts
            .map(|config| artifacts::Session::open(self, config))
            .transpose()?;
        run_inputs(
            self,
            request,
            WorkflowInputs::Candidate {
                manifest: Arc::new(manifest),
                bundle_sha256,
                merge: None,
                destination: destination.cloned(),
            },
            &capability,
            head,
            reference,
            workflow_path,
            &declared,
            run_id,
            parent,
            limits,
            started,
            artifact_session.as_ref(),
            None,
            true,
            None,
        )
    }
}
