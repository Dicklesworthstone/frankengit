//! Explicit trusted execution of the actual reviewed merge result.
use super::{
    Arc, ByteCount, FETCH_BYTES, FETCH_OBJECTS, Format, GitHashAlgorithm, Instant, NativeMerge,
    NodeRequestContext, OneNode, Path, RepositoryAuthorityHeadId, SOURCE_LIMITS, Sha1, Sha256,
    TreeCapability, TreePath, TrustedWorkflowArtifactConfig, TrustedWorkflowFailure,
    TrustedWorkflowRun, WorkflowInputs, WorkflowLimits, WorkspaceId, artifacts, run_inputs,
    validate_inputs, workspace_request_live,
};
use fgit_forge::preparation::MergeCommitStyle;

impl OneNode {
    /// Run checks on a two-parent candidate WITHOUT publishing it or creating a
    /// temporary canonical ref. The caller is the trusted local operator and
    /// must review the candidate's workflow, not just either parent version.
    ///
    /// Validate both current branch pins at one head, ordered native parents,
    /// common-base ancestry, full object closure and exact prerequisites before
    /// any host attempt. Sparse inputs, graph preflight, fresh job copies,
    /// execution, timeout, no-replay journal and cleanup all use the existing
    /// trusted workflow implementation. Validation consumes the run deadline.
    ///
    /// The persisted attempt/result names target, incoming, common base, actual
    /// candidate and bundle bytes. It is not a PR-version attestation or green
    /// check; later publication must pass its independent current policy/CAS.
    /// No remote endpoint, hostile-code isolation or automatic retry is added.
    pub async fn run_trusted_merge_workflow_in(
        &self,
        request: &NodeRequestContext,
        merge: &NativeMerge,
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        self.run_trusted_merge_workflow_with_artifacts_in(
            request,
            merge,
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
    pub async fn run_trusted_merge_workflow_with_artifacts_in(
        &self,
        request: &NodeRequestContext,
        merge: &NativeMerge,
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        self.run_trusted_merge_workflow_with_options_in(
            request,
            merge,
            bundle,
            workflow_path,
            run_id,
            parent,
            read_prefixes,
            expected_head,
            limits,
            artifacts,
            MergeCommitStyle::TwoParent,
        )
        .await
    }

    /// Execute an explicitly selected squash or two-parent candidate. The method
    /// is verified before any attempt is reserved; it is never guessed from a
    /// rejected bundle. Squash keeps both branch/base pins and input closures,
    /// and records its actual single parent in the journal and artifact provenance.
    /// Existing entry points retain their strict two-parent contract and bytes.
    pub async fn run_trusted_merge_workflow_with_options_in(
        &self,
        request: &NodeRequestContext,
        merge: &NativeMerge,
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
        style: MergeCommitStyle,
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
                self.run_merge_candidate_format::<Sha1>(
                    request,
                    merge,
                    bundle,
                    workflow_path,
                    run_id,
                    parent,
                    paths,
                    expected_head,
                    limits,
                    started,
                    artifacts,
                    style,
                )
                .await
            }
            Format::Sha256 => {
                self.run_merge_candidate_format::<Sha256>(
                    request,
                    merge,
                    bundle,
                    workflow_path,
                    run_id,
                    parent,
                    paths,
                    expected_head,
                    limits,
                    started,
                    artifacts,
                    style,
                )
                .await
            }
        }
    }

    async fn run_merge_candidate_format<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        merge: &NativeMerge,
        bundle: &[u8],
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        paths: Vec<TreePath>,
        expected_head: Option<RepositoryAuthorityHeadId>,
        limits: WorkflowLimits,
        started: Instant,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
        style: MergeCommitStyle,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        let bytes = ByteCount::try_new("merge workflow source", FETCH_BYTES, FETCH_BYTES)
            .map_err(|_| TrustedWorkflowFailure::InvalidInput("source budget"))?;
        let declared = paths
            .iter()
            .map(|path| path.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let mut capability = TreeCapability::new(
            WorkspaceId::from_bytes(run_id),
            self.repository_id(),
            paths,
            Vec::new(),
        )
        .with_fetch_budget(bytes)
        .with_file_budget(FETCH_OBJECTS);
        let (head, manifest, bundle_sha256) = self
            .sparse_merge_candidate_manifest_with_style_in::<A>(
                request,
                merge,
                bundle,
                &Default::default(),
                expected_head,
                &mut capability,
                0,
                SOURCE_LIMITS,
                style,
            )
            .await
            .map_err(|error| TrustedWorkflowFailure::Candidate(Box::new(error)))?;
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
                merge: Some((merge.clone(), style)),
                destination: None,
            },
            &capability,
            head,
            &merge.target_ref,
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
