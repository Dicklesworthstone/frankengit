//! Repository-bound execution of the existing trusted workflow profile.
//! Never expose this local-owner operation as a remote or hostile CI endpoint.

use std::fmt::Write as _;
pub(super) mod artifacts;
mod candidate;
mod completion;
mod durable;
mod shared_inputs;
use artifacts::TrustedWorkflowArtifactConfig;
use candidate::WorkflowInputs;
pub use durable::workflow_watch;

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use fgit_crypto::{GitHashAlgorithm, NativeObjectIdentity, Sha1, Sha256};
use fgit_resource::{LeakDisposition, ObligationLedger, RegionCloseOutcome, RegionId};
use fgit_runner::sparse_workspace::{
    HostRefusal, SharedInputCacheStats, SparseWorkspace, SparseWorkspacePlan,
};
use fgit_runner::workflow::{
    StepExecution, StepLimits, StepObservation, StepOutputCapture, TrustedStepOutputFile,
    WorkerFailure, WorkflowExecutor, WorkflowJob, WorkflowLimits, WorkflowPlan, WorkflowReport,
    run_trusted_step_with_output_values,
};
use fgit_treefs::{
    BaseView, SparseEntryKind, SparseLimits, SparseManifest, TreeCapability, TreePath, WorkspaceId,
};
use fgit_types::{
    ByteCount, GitHashAlgorithm as Format, GitOid, RefName, RepositoryAuthorityHeadId,
    RepositoryCommitId, RepositoryId, RepositoryIncarnationId, TenantId,
};

use super::{NodeTreeSource, NodeWorkspaceRefusal, WorkspaceSourceBinding, workspace_request_live};
use crate::{NodeRequestContext, OneNode};

const FETCH_BYTES: u64 = 256 * 1024 * 1024;
const FETCH_OBJECTS: u64 = 100_000;
const SOURCE_LIMITS: SparseLimits = SparseLimits {
    max_entries: 10_000,
    max_entry_bytes: 16 * 1024 * 1024,
    max_payload_bytes: 64 * 1024 * 1024,
};
const MAX_REPLICATED_BYTES: usize = 256 * 1024 * 1024;
const MAX_REPLICATED_ENTRIES: usize = 100_000;

#[cfg(test)]
mod input_tests;

#[derive(Debug)]
pub enum TrustedWorkflowFailure {
    /// A cooperative checkpoint stopped inspection of retained watch custody.
    /// The caller still owns any previously observed execution or publication.
    WatchRecoveryStopped,
    InvalidInput(&'static str),
    Source(NodeWorkspaceRefusal),
    Candidate(Box<super::candidate_inspection::BundleInspectionRefusal>),
    Workflow(fgit_runner::workflow::WorkflowError),
    Host(HostRefusal),
    Artifacts(fgit_object_fabric::artifact::storage::ArtifactStorageError),
    /// Never reuse an occupied slot: it can contain an interrupted execution.
    AttemptExists(PathBuf),
    Io {
        operation: &'static str,
        source: std::io::Error,
    },
    /// An attempt directory was created. This does not prove non-execution;
    /// inspect its marker/report and reconcile external effects before retry.
    Journal {
        directory: PathBuf,
        detail: String,
    },
}
impl std::fmt::Display for TrustedWorkflowFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "trusted workflow failed: {self:?}")
    }
}
impl std::error::Error for TrustedWorkflowFailure {}

impl OneNode {
    // Tag execution is a read-only workflow selection. It does not widen the
    // generic workspace editor, trusted tool, or candidate publication paths.
    async fn workflow_tag_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<fgit_forge::tags::TagRead, NodeWorkspaceRefusal> {
        let tag = self
            .read_tag_in(
                request,
                reference,
                &Default::default(),
                expected_head,
                fgit_forge::tags::TagReadLimits::default(),
            )
            .await
            .map_err(|error| match error {
                NodeWorkspaceRefusal::Tag(fgit_forge::tags::TagRefusal::SnapshotMoved) => {
                    NodeWorkspaceRefusal::SourceBrowse(Box::new(
                        fgit_forge::source_browse::SourceBrowseError::SnapshotMoved,
                    ))
                }
                error => error,
            })?;
        if tag.peeled_kind != fgit_crypto::GitObjectKind::Commit {
            return Err(NodeWorkspaceRefusal::CommitRequired);
        }
        Ok(tag)
    }

    async fn with_workflow_snapshot_in<A: GitHashAlgorithm, T>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        visibility: &fgit_wire::visibility::RefVisibility,
        capability: &mut TreeCapability,
        now: u64,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        ancestor_of: Option<GitOid>,
        maximum_object_bytes: usize,
        consume: impl FnOnce(
            &BaseView<A>,
            &NodeTreeSource<'_>,
            &mut TreeCapability,
            RepositoryAuthorityHeadId,
            u64,
            Option<GitOid>,
        ) -> Result<T, NodeWorkspaceRefusal>
        + Send,
    ) -> Result<T, NodeWorkspaceRefusal> {
        if let Some(tip) = ancestor_of {
            let commit = expected_commit.ok_or(NodeWorkspaceRefusal::CommitRequired)?;
            return self
                .with_workspace_snapshot_from_in(
                    request,
                    reference,
                    visibility,
                    capability,
                    now,
                    expected_head,
                    Some(commit),
                    Some(WorkspaceSourceBinding::Ancestor { tip, commit }),
                    maximum_object_bytes,
                    |base, source, capability, head, bytes| {
                        consume(base, source, capability, head, bytes, None)
                    },
                )
                .await;
        }
        if !reference.as_bytes().starts_with(b"refs/tags/") {
            return self
                .with_workspace_snapshot_in(
                    request,
                    reference,
                    visibility,
                    capability,
                    now,
                    expected_head,
                    expected_commit,
                    maximum_object_bytes,
                    |base, source, capability, head, bytes| {
                        consume(base, source, capability, head, bytes, None)
                    },
                )
                .await;
        }
        if capability.repository_id() != self.repository_id() {
            return Err(NodeWorkspaceRefusal::RepositoryMismatch);
        }
        if visibility.hides(reference.as_bytes()) {
            return Err(NodeWorkspaceRefusal::RefUnavailable);
        }
        capability.authorize_root(now).map_err(|error| {
            NodeWorkspaceRefusal::Manifest(fgit_treefs::SparseRefusal::Capability(error))
        })?;
        let tag = self
            .workflow_tag_in(request, reference, expected_head)
            .await?;
        let annotation_bytes = tag
            .annotations
            .iter()
            .map(|tag| tag.body.len() as u64)
            .sum();
        capability.charge_fetch(annotation_bytes).map_err(|error| {
            NodeWorkspaceRefusal::Manifest(fgit_treefs::SparseRefusal::Capability(error))
        })?;
        self.with_workspace_snapshot_from_in(
            request,
            reference,
            visibility,
            capability,
            now,
            Some(tag.head),
            expected_commit,
            Some(WorkspaceSourceBinding::Tag {
                tip: tag.tip,
                commit: tag.peeled,
            }),
            maximum_object_bytes,
            |base, source, capability, head, bytes| {
                consume(base, source, capability, head, bytes, Some(tag.tip))
            },
        )
        .await
    }
}

/// Exact unpublished inputs, not an RCR admitting their native identities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedWorkflowCandidate {
    pub commit: GitOid,
    pub tree: GitOid,
    pub bundle_sha256: [u8; 32],
    /// The branch that this candidate is to create. The run's source reference
    /// then names the branch that holds the base. `None` for an update.
    pub destination: Option<RefName>,
}
impl TrustedWorkflowCandidate {
    /// The bytes for an update are the historical ones.
    fn to_json(&self) -> String {
        let destination = self.destination.as_ref().map_or_else(String::new, |name| {
            format!(",\"destination_ref_hex\":\"{}\"", hex(name.as_bytes()))
        });
        format!(
            "{{\"commit\":\"{}\",\"tree\":\"{}\",\"bundle_sha256\":\"{}\",\"admitted\":false{destination}}}",
            self.commit,
            self.tree,
            hex(&self.bundle_sha256),
        )
    }
}

/// Verified original branch coordinates and the final rewritten parent. This
/// execution provenance is not a PR-version attestation or approval to merge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedWorkflowRebase {
    /// Original source, target, common base and final rewritten commit.
    pub merge: fgit_forge::event::NativeMerge,
    /// Verified immediate parent of the final rewritten commit. This may be an
    /// unpublished intermediate commit, rather than the canonical target tip.
    pub parent: GitOid,
}
impl TrustedWorkflowRebase {
    fn to_json(&self) -> String {
        let merge = &self.merge;
        format!(
            concat!(
                "{{\"method\":\"rebase\",\"target_ref_hex\":\"{}\",\"target_tip\":\"{}\",",
                "\"source_ref_hex\":\"{}\",\"source_tip\":\"{}\",\"merge_base\":\"{}\",",
                "\"candidate_commit\":\"{}\",\"parents\":[\"{}\"],\"published\":false,\"approval_created\":false}}"
            ),
            hex(merge.target_ref.as_bytes()),
            merge.target_tip_before,
            hex(merge.source_ref.as_bytes()),
            merge.source_tip,
            merge.base_tip,
            merge.merge_commit,
            self.parent,
        )
    }
}

/// A local observation, not a forge check, approval, or signed runner evidence.
/// Source fields identify the canonical BASE from one authenticated head.
/// A candidate is recorded separately; executed_commit/tree identify actual input.
#[derive(Debug)]
pub struct TrustedWorkflowRun {
    pub tenant: TenantId,
    pub repository: RepositoryId,
    pub incarnation: RepositoryIncarnationId,
    pub source_head: RepositoryAuthorityHeadId,
    pub source_rcr: RepositoryCommitId,
    pub source_commit: GitOid,
    pub source_tree: GitOid,
    pub source_reference: Vec<u8>,
    /// Canonical raw tag tip, distinct from the peeled source commit. Absent
    /// for branch and candidate inputs to preserve their historical identity.
    pub source_tag_tip: Option<GitOid>,
    pub candidate: Option<TrustedWorkflowCandidate>,
    /// Both branch selections and native ancestry checked before merge execution.
    /// This is not a PR-version attestation or authorization to publish.
    pub merge: Option<fgit_forge::event::NativeMerge>,
    /// Verified parent shape for `merge`; ignored for non-merge runs.
    pub merge_style: fgit_forge::preparation::MergeCommitStyle,
    /// Explicit complete-series input profile, disjoint from `merge` and its
    /// two-parent/squash style. Does not attest a PR version or grant approval.
    pub rebase: Option<TrustedWorkflowRebase>,
    pub workflow_blob: GitOid,
    pub workflow_path: Vec<u8>,
    pub read_prefixes: Vec<Vec<u8>>,
    pub run_id: [u8; 16],
    pub run_directory: PathBuf,
    pub workspaces_closed: bool,
    pub request_interrupted: bool,
    /// Explicit operator output contract, included in the immutable attempt identity.
    pub artifact_contract: Option<TrustedWorkflowArtifactConfig>,
    pub artifacts: Vec<artifacts::TrustedWorkflowJobArtifacts>,
    /// Immutable custody for exact captured step streams, separate from outputs.
    pub artifact_logs: Vec<artifacts::TrustedWorkflowJobLogs>,
    /// Verified copies supplied to started consumers in their private namespace.
    pub artifact_inputs: Vec<artifacts::TrustedWorkflowJobArtifactInputs>,
    /// Attempt-wide source materialization work, recorded only after cache
    /// drain. Cloned bytes are logical bytes, not measured physical disk usage.
    /// This local observation is excluded from the immutable attempt identity.
    pub shared_inputs: Option<SharedInputCacheStats>,
    pub execution: WorkflowReport,
}
impl TrustedWorkflowRun {
    fn persist_report(&self) -> Result<(), TrustedWorkflowFailure> {
        File::open(&self.run_directory)
            .and_then(|root| publish_report(&root, &self.run_directory, self.to_json().as_bytes()))
            .map_err(|error| TrustedWorkflowFailure::Journal {
                directory: self.run_directory.clone(),
                detail: format!(
                    "execution finished but report durability failed: {error}; do not replay this attempt"
                ),
            })
    }

    /// Whether the run came to an end that may be recorded for good: every
    /// process group was seen to end, and each workspace is closed or was kept
    /// on purpose because a step was ended by force. This is not success.
    #[must_use]
    pub(super) fn settles(&self) -> bool {
        let jobs = &self.execution.jobs;
        !jobs.iter().any(|job| job.containment_unresolved())
            && (self.workspaces_closed || jobs.iter().any(|job| job.requires_containment()))
    }

    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.workspaces_closed
            && !self.request_interrupted
            && Self::observation_succeeded(&self.execution)
    }
    /// Evaluate the existing whole-workflow success rules on a report.
    ///
    /// This does not authenticate execution, custody, cleanup or authority.
    /// Recovery callers must first verify the original owner and check journal,
    /// and independently require completed cleanup and an uninterrupted request.
    #[must_use]
    pub fn observation_succeeded(report: &WorkflowReport) -> bool {
        completion::succeeded(report)
    }
    #[must_use]
    pub fn executed_commit(&self) -> GitOid {
        self.candidate
            .as_ref()
            .map_or(self.source_commit, |c| c.commit)
    }
    #[must_use]
    pub fn executed_tree(&self) -> GitOid {
        self.candidate.as_ref().map_or(self.source_tree, |c| c.tree)
    }
    fn identity_json(&self) -> String {
        let prefixes = self
            .read_prefixes
            .iter()
            .map(|p| format!("\"{}\"", hex(p)))
            .collect::<Vec<_>>()
            .join(",");
        let candidate = self
            .candidate
            .as_ref()
            .map_or_else(|| "null".to_owned(), TrustedWorkflowCandidate::to_json);
        let mut identity = format!(
            concat!(
                "\"schema_version\":1,\"tenant_id\":\"{}\",\"repository_id\":\"{}\",",
                "\"repository_incarnation\":\"{}\",\"source_head\":\"{}\",\"source_rcr\":\"{}\",",
                "\"object_format\":\"{}\",\"source_commit\":\"{}\",\"source_tree\":\"{}\",\"source_ref_hex\":\"{}\",",
                "\"workflow_blob\":\"{}\",\"workflow_path_hex\":\"{}\",\"read_prefixes_hex\":[{}],",
                "\"run_id\":\"{}\",\"run_directory_hex\":\"{}\",",
                "\"hostile_code_isolated\":false,\"authoritative_check\":false,\"published\":false,",
                "\"input_kind\":\"{}\",\"executed_commit\":\"{}\",\"executed_tree\":\"{}\",\"candidate\":{},\"merge\":{}"
            ),
            self.tenant,
            self.repository,
            self.incarnation,
            self.source_head,
            self.source_rcr,
            self.source_commit.algorithm().as_str(),
            self.source_commit,
            self.source_tree,
            hex(&self.source_reference),
            self.workflow_blob,
            hex(&self.workflow_path),
            prefixes,
            hex(&self.run_id),
            hex(self.run_directory.as_os_str().as_bytes()),
            if self.candidate.is_some() {
                "unpublished_candidate"
            } else {
                "canonical"
            },
            self.executed_commit(),
            self.executed_tree(),
            candidate,
            candidate::merge_json(self.merge.as_ref(), self.merge_style)
        );
        if let Some(rebase) = &self.rebase {
            write!(identity, ",\"rebase\":{}", rebase.to_json())
                .expect("writing to a String cannot fail");
        }
        if let Some(tip) = self.source_tag_tip {
            write!(identity, ",\"source_tag_tip\":\"{tip}\"")
                .expect("writing to a String cannot fail");
        }
        if let Some(contract) = &self.artifact_contract {
            write!(identity, ",\"artifact_contract\":{}", contract.to_json())
                .expect("writing to a String cannot fail");
        }
        identity
    }
    // Identity remains stable after execution fills in the job observations.
    // Retain the historical marker bytes for the original empty plan exactly.
    fn attempt_marker(&self) -> String {
        let empty = WorkflowReport {
            source: self.execution.source,
            graph: self.execution.graph,
            limits: self.execution.limits,
            jobs: Vec::new(),
        };
        format!(
            "{{\"type\":\"trusted_workflow_attempt\",{},\"state\":\"started\",\"execution_plan\":{}}}",
            self.identity_json(),
            empty.to_json()
        )
    }

    /// Output stays bounded by the native workflow report and source profile.
    /// All arbitrary source/output/path bytes use lossless hexadecimal encoding.
    pub fn to_json(&self) -> String {
        let mut artifacts = self
            .artifact_contract
            .as_ref()
            .map_or_else(String::new, |_| {
                format!(
                    ",\"artifacts\":[{}]",
                    self.artifacts
                        .iter()
                        .map(artifacts::TrustedWorkflowJobArtifacts::to_json)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            });
        if self
            .artifact_contract
            .as_ref()
            .is_some_and(|config| config.capture_logs())
        {
            write!(
                artifacts,
                ",\"artifact_logs\":[{}]",
                self.artifact_logs
                    .iter()
                    .map(artifacts::TrustedWorkflowJobLogs::to_json)
                    .collect::<Vec<_>>()
                    .join(","),
            )
            .expect("writing to a String cannot fail");
        }
        if self
            .artifact_contract
            .as_ref()
            .is_some_and(|config| config.has_inputs())
        {
            write!(
                artifacts,
                ",\"artifact_inputs\":[{}]",
                self.artifact_inputs
                    .iter()
                    .map(artifacts::TrustedWorkflowJobArtifactInputs::to_json)
                    .collect::<Vec<_>>()
                    .join(",")
            )
            .expect("writing to a String cannot fail");
        }
        if let Some(stats) = &self.shared_inputs {
            write!(
                artifacts,
                ",\"shared_inputs\":{}",
                shared_inputs::statistics_json(stats)
            )
            .expect("writing to a String cannot fail");
        }
        format!(
            concat!(
                "{{\"type\":\"trusted_workflow_run\",{},\"succeeded\":{},",
                "\"workspaces_closed\":{},\"request_interrupted\":{},\"execution\":{}{}}}"
            ),
            self.identity_json(),
            self.succeeded(),
            self.workspaces_closed,
            self.request_interrupted,
            self.execution.to_json(),
            artifacts
        )
    }
}

impl OneNode {
    /// Compile and execute a repository workflow at one verified source head.
    ///
    /// The caller MUST be the explicitly trusted local owner. Scripts run with
    /// host-user privileges and must join their own descendants. Read prefixes
    /// select inputs, NOT a process sandbox. No secrets, network isolation,
    /// canonical check publication, or automatic retry is provided.
    ///
    /// The workflow itself must be a regular file within the declared
    /// input prefixes. Validate the entire graph and all host inputs before any
    /// script starts. Each job gets fresh descriptor-relative TreeFS files;
    /// supporting filesystems share immutable extents through copy-on-write.
    /// Steps in one job share only that job's files. No edited source is imported.
    ///
    /// An exclusive, persistent workflow-<run_id> directory prevents accidental
    /// replay. A synced attempt marker precedes all processes. report.json is
    /// installed without replacement after every started workspace is closed or
    /// explicitly retained. The existing durable runner additionally records an
    /// execution start fence and journals every closed job before a dependent
    /// starts. These local proposals never grant a canonical successful check.
    /// An incomplete attempt is never automatically rerun.
    pub async fn run_trusted_workflow_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected: (Option<RepositoryAuthorityHeadId>, Option<GitOid>),
        limits: WorkflowLimits,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        self.run_trusted_workflow_with_artifacts_in(
            request,
            reference,
            workflow_path,
            run_id,
            parent,
            read_prefixes,
            expected,
            limits,
            None,
        )
        .await
    }

    /// Execute with an optional exact output contract. Verified payloads and a
    /// producing-job provenance manifest are durable before the job can succeed.
    /// Only the explicitly trusted local owner may select the protected store.
    pub async fn run_trusted_workflow_with_artifacts_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected: (Option<RepositoryAuthorityHeadId>, Option<GitOid>),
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
                self.run_workflow_format::<Sha1>(
                    request,
                    reference,
                    workflow_path,
                    run_id,
                    parent,
                    paths,
                    expected,
                    limits,
                    started,
                    artifacts,
                )
                .await
            }
            Format::Sha256 => {
                self.run_workflow_format::<Sha256>(
                    request,
                    reference,
                    workflow_path,
                    run_id,
                    parent,
                    paths,
                    expected,
                    limits,
                    started,
                    artifacts,
                )
                .await
            }
        }
    }

    async fn run_workflow_format<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        workflow_path: &[u8],
        run_id: [u8; 16],
        parent: &Path,
        paths: Vec<TreePath>,
        expected: (Option<RepositoryAuthorityHeadId>, Option<GitOid>),
        limits: WorkflowLimits,
        started: Instant,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
    ) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
        let bytes = ByteCount::try_new("workflow source", FETCH_BYTES, FETCH_BYTES)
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
        // Preserve execution/cleanup observations if the shared read boundary
        // notices cancellation at its final checkpoint. Nothing is published.
        let observed = Mutex::new(None);
        let selected = self
            .with_workflow_snapshot_in::<A, _>(
                request,
                reference,
                &Default::default(),
                &mut capability,
                0,
                expected.0,
                expected.1,
                None,
                SOURCE_LIMITS.max_entry_bytes,
                |base, source, capability, head, _, tag_tip| {
                    let result = run_at(
                        self,
                        request,
                        base,
                        source,
                        capability,
                        head,
                        reference,
                        workflow_path,
                        &declared,
                        run_id,
                        parent,
                        limits,
                        started,
                        artifacts,
                        tag_tip,
                    );
                    *observed
                        .lock()
                        .map_err(|_| NodeWorkspaceRefusal::UnsupportedWorkspaceEdit)? =
                        Some(result);
                    Ok(())
                },
            )
            .await;
        let observed = observed
            .into_inner()
            .map_err(|_| TrustedWorkflowFailure::InvalidInput("result lock poisoned"))?;
        match (selected, observed) {
            (_, Some(Err(error))) => Err(error),
            (Ok(()) | Err(NodeWorkspaceRefusal::Cancelled { .. }), Some(Ok(report))) => {
                // A completed local observation wins over cancellation noticed
                // after its report was persisted. Do not contradict that report
                // or treat a lost response as permission to execute again.
                Ok(report)
            }
            (Err(error), Some(Ok(report))) => Err(TrustedWorkflowFailure::Journal {
                directory: report.run_directory,
                detail: format!(
                    "source finalization failed after execution: {error}; inspect report.json, do not replay"
                ),
            }),
            (Err(error), None) => Err(TrustedWorkflowFailure::Source(error)),
            (Ok(()), None) => Err(TrustedWorkflowFailure::InvalidInput(
                "source consumer did not complete",
            )),
        }
    }
}

fn validate_inputs(
    workflow: &[u8],
    run_id: [u8; 16],
    parent: &Path,
    prefixes: &[Vec<u8>],
) -> Result<Vec<TreePath>, TrustedWorkflowFailure> {
    let invalid = TrustedWorkflowFailure::InvalidInput;
    if run_id == [0; 16] || !parent.is_absolute() || prefixes.is_empty() || prefixes.len() > 1024 {
        return Err(invalid(
            "nonzero run ID, absolute private parent and 1..1024 input prefixes required",
        ));
    }
    if prefixes
        .iter()
        .try_fold(0_usize, |n, p| n.checked_add(p.len()))
        .is_none_or(|n| n > 64 * 1024)
    {
        return Err(invalid("input prefix bytes exceed 64 KiB"));
    }
    let workflow =
        TreePath::parse_default(workflow).map_err(|_| invalid("invalid workflow path"))?;
    let mut paths = BTreeSet::new();
    for prefix in prefixes {
        let path = TreePath::parse_default(prefix).map_err(|_| invalid("invalid input prefix"))?;
        if !paths.insert(path) {
            return Err(invalid("input prefixes must be distinct repository paths"));
        }
    }
    for path in &paths {
        let mut ancestor = path.parent();
        while let Some(parent) = ancestor {
            if paths.contains(&parent) {
                return Err(invalid("input prefixes must not overlap"));
            }
            ancestor = parent.parent();
        }
    }
    if !paths.iter().any(|path| workflow.starts_with(path)) {
        return Err(invalid("workflow must be within declared inputs"));
    }
    Ok(paths.into_iter().collect())
}

fn run_at<A: GitHashAlgorithm>(
    node: &OneNode,
    request: &NodeRequestContext,
    base: &BaseView<A>,
    source: &NodeTreeSource<'_>,
    capability: &mut TreeCapability,
    head: RepositoryAuthorityHeadId,
    reference: &RefName,
    workflow_path: &[u8],
    declared: &[Vec<u8>],
    run_id: [u8; 16],
    parent: &Path,
    limits: WorkflowLimits,
    started: Instant,
    artifacts: Option<&TrustedWorkflowArtifactConfig>,
    tag_tip: Option<GitOid>,
) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
    if !workspace_request_live(request) || started.elapsed() >= limits.run_timeout {
        return Err(TrustedWorkflowFailure::InvalidInput(
            "request stopped before source discovery",
        ));
    }
    let manifest = Arc::new(
        SparseManifest::build(base, source, capability, 0, SOURCE_LIMITS).map_err(|error| {
            TrustedWorkflowFailure::Source(NodeWorkspaceRefusal::Manifest(error))
        })?,
    );
    let artifact_session = artifacts
        .map(|config| artifacts::Session::open(node, config))
        .transpose()?;
    run_inputs(
        node,
        request,
        WorkflowInputs::Canonical(manifest),
        capability,
        head,
        reference,
        workflow_path,
        declared,
        run_id,
        parent,
        limits,
        started,
        artifact_session.as_ref(),
        tag_tip,
        true,
        None,
    )
}

fn run_inputs<A: GitHashAlgorithm>(
    node: &OneNode,
    request: &NodeRequestContext,
    inputs: WorkflowInputs<A>,
    capability: &TreeCapability,
    head: RepositoryAuthorityHeadId,
    reference: &RefName,
    workflow_path: &[u8],
    declared: &[Vec<u8>],
    run_id: [u8; 16],
    parent: &Path,
    limits: WorkflowLimits,
    started: Instant,
    artifact_session: Option<&artifacts::Session<'_>>,
    tag_tip: Option<GitOid>,
    persist_report_now: bool,
    prepared_plan: Option<WorkflowPlan>,
) -> Result<TrustedWorkflowRun, TrustedWorkflowFailure> {
    let live = || workspace_request_live(request) && started.elapsed() < limits.run_timeout;
    if !live() {
        return Err(TrustedWorkflowFailure::InvalidInput(
            "request stopped before workflow preflight",
        ));
    }
    let entry = inputs
        .entries()
        .iter()
        .find(|entry| entry.path().as_bytes() == workflow_path)
        .ok_or(TrustedWorkflowFailure::InvalidInput(
            "workflow is not in the selected inputs",
        ))?;
    let SparseEntryKind::File { body, .. } = entry.kind() else {
        return Err(TrustedWorkflowFailure::InvalidInput(
            "workflow must be a regular file",
        ));
    };
    // A dispatch passes the exact immutable plan admitted during whole-batch
    // preflight. Never recompile it with empty/default manual parameters.
    let plan = match prepared_plan {
        Some(plan) if plan.source_commitment() == fgit_runner::Commitment::of_bytes(body) => plan,
        Some(_) => {
            return Err(TrustedWorkflowFailure::InvalidInput(
                "prepared workflow does not match the pinned source blob",
            ));
        }
        None => WorkflowPlan::compile(
            std::str::from_utf8(body)
                .map_err(|_| TrustedWorkflowFailure::InvalidInput("workflow is not UTF-8"))?,
        )
        .map_err(TrustedWorkflowFailure::Workflow)?,
    };
    if let Some(session) = artifact_session {
        session.config.validate_workflow(workflow_path, &plan)?;
    }
    if inputs
        .payload_bytes()
        .checked_mul(plan.graph().jobs.len())
        .is_none_or(|n| n > MAX_REPLICATED_BYTES)
        || inputs
            .entries()
            .len()
            .checked_mul(plan.graph().jobs.len())
            .is_none_or(|n| n > MAX_REPLICATED_ENTRIES)
    {
        return Err(TrustedWorkflowFailure::InvalidInput(
            "aggregate job materialization exceeds profile",
        ));
    }
    if let Some(session) = artifact_session {
        session.restrict_input_materialization(
            inputs.payload_bytes() * plan.graph().jobs.len(),
            inputs.entries().len() * plan.graph().jobs.len(),
        );
    }
    // Refuse unsupported host entries before even the first independent job.
    // Each job clones this immutable plan, then rechecks capability at materialize.
    let host_plan = inputs
        .host_plan(capability)
        .map_err(TrustedWorkflowFailure::Host)?;
    if artifact_session.is_some_and(|session| session.config.has_inputs())
        && inputs
            .entries()
            .iter()
            .any(|entry| entry.path().components().next() == Some(b".fgit-artifacts".as_slice()))
    {
        return Err(TrustedWorkflowFailure::InvalidInput(
            "selected source overlaps the reserved artifact input namespace",
        ));
    }
    let format = node.object_format;
    let native = |bytes: &[u8]| {
        GitOid::from_hex(format, &hex(bytes))
            .map_err(|_| TrustedWorkflowFailure::InvalidInput("source identity width"))
    };
    let (source_rcr, source_commit, source_tree, candidate) = inputs.coordinates(format)?;
    let mut report = TrustedWorkflowRun {
        tenant: node.tenant_id,
        repository: node.repository_id(),
        incarnation: node.repository_incarnation_id(),
        source_head: head,
        source_rcr,
        source_commit,
        source_tree,
        candidate,
        merge: inputs.merge().cloned(),
        merge_style: inputs.merge_style(),
        rebase: inputs.rebase().cloned(),
        source_reference: reference.as_bytes().to_vec(),
        source_tag_tip: tag_tip,
        workflow_blob: native(entry.source_oid().digest_bytes())?,
        workflow_path: workflow_path.to_vec(),
        read_prefixes: declared.to_vec(),
        run_id,
        run_directory: parent.join(format!("workflow-{}", hex(&run_id))),
        workspaces_closed: false,
        request_interrupted: false,
        artifact_contract: artifact_session.map(|session| session.config.clone()),
        artifacts: Vec::new(),
        artifact_logs: Vec::new(),
        artifact_inputs: Vec::new(),
        shared_inputs: None,
        execution: WorkflowReport {
            source: plan.source_commitment(),
            graph: plan.graph_commitment(),
            limits,
            jobs: Vec::new(),
        },
    };
    if !live() {
        return Err(TrustedWorkflowFailure::InvalidInput(
            "request stopped during preflight",
        ));
    }
    let coordinated = durable::Prepared::new(&report, plan)?;
    let metadata = fs::symlink_metadata(parent).map_err(|source| TrustedWorkflowFailure::Io {
        operation: "inspect private run parent",
        source,
    })?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(TrustedWorkflowFailure::InvalidInput(
            "run parent must be a nonsymlink 0700 directory",
        ));
    }
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(&report.run_directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(TrustedWorkflowFailure::AttemptExists(report.run_directory));
        }
        Err(source) => {
            return Err(TrustedWorkflowFailure::Io {
                operation: "reserve unique workflow attempt",
                source,
            });
        }
    }
    let run_directory = report.run_directory.clone();
    let journal_error = |detail| TrustedWorkflowFailure::Journal {
        directory: run_directory.clone(),
        detail,
    };
    let root = File::open(&report.run_directory).map_err(|e| journal_error(e.to_string()))?;
    let marker = report.attempt_marker();
    write_new(
        &report.run_directory.join("attempt.json"),
        marker.as_bytes(),
    )
    .and_then(|()| root.sync_all())
    .and_then(|()| File::open(parent)?.sync_all())
    .map_err(|e| {
        journal_error(format!(
            "attempt marker durability failed before any job: {e}"
        ))
    })?;
    let collector = artifact_session.map(|session| artifacts::Collector::new(session, &report));
    let shared_inputs = shared_inputs::SharedInputs::open(&host_plan, &root, &live)
        .map_err(|error| journal_error(format!("shared input preparation before jobs: {error}")))?;
    let mut worker = Executor {
        plan: host_plan,
        request,
        started,
        control: &node.workflow_control,
        source_bytes: inputs.payload_bytes(),
        capability,
        parent: root,
        directory: report.run_directory.clone(),
        current: None,
        capture_paths: Vec::new(),
        retained: false,
        job_index: 0,
        current_job_usage: artifacts::JobMeasuredUsage::default(),
        artifacts: collector,
        shared_inputs,
    };
    // The scheduler charges the run limit, and counts what source discovery took
    // through `run_time_spent`. It hears only of a stop that somebody asked for,
    // so that a run out of time is not recorded as cancelled.
    let requested = || workspace_request_live(request);
    // The scheduler owns every begun job and always calls non-cancellable close.
    // Queue custody and a durable Started fence precede the first process.
    // Each normalized job result is synced before a dependent scope can open.
    let execution = coordinated.execute(&report.run_directory, &mut worker, &requested);
    // Finalization is independent of run cancellation or a journal error.
    // The cache never owns job files: every clone has a distinct private inode.
    let drained = worker.shared_inputs.close();
    match (execution, drained) {
        (Ok(execution), Ok(stats)) => {
            report.execution = execution;
            report.shared_inputs = Some(stats);
        }
        (Err(error), Ok(_)) => return Err(error),
        (result, Err(error)) => {
            return Err(journal_error(format!(
                "shared input cache did not settle after execution: {error}; execution error: {:?}; inspect this attempt, do not replay",
                result.err()
            )));
        }
    }
    if let Some(collector) = &mut worker.artifacts {
        report.artifacts = std::mem::take(&mut collector.jobs);
        report.artifact_logs = std::mem::take(&mut collector.logs);
        report.artifact_inputs = std::mem::take(&mut collector.inputs);
    }
    report.workspaces_closed = !worker.retained && worker.current.is_none();
    report.request_interrupted =
        !workspace_request_live(request) || started.elapsed() >= limits.run_timeout;
    if persist_report_now {
        report.persist_report()?;
    }
    Ok(report)
}

fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
fn publish_report(root: &File, directory: &Path, bytes: &[u8]) -> std::io::Result<()> {
    publish_workflow_custody(root, directory, ".report.pending", "report.json", bytes)
}
fn publish_workflow_custody(
    root: &File,
    directory: &Path,
    pending: &str,
    name: &str,
    bytes: &[u8],
) -> std::io::Result<()> {
    let temporary = directory.join(pending);
    write_new(&temporary, bytes)?;
    // A completed result can never be replaced by a rerun or later failure.
    fs::hard_link(&temporary, directory.join(name))?;
    root.sync_all()?;
    fs::remove_file(temporary)?;
    root.sync_all()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Executor<'a, A: GitHashAlgorithm> {
    plan: SparseWorkspacePlan<A>,
    request: &'a NodeRequestContext,
    started: Instant,
    control: &'a workflow_watch::WorkflowWatchControl,
    source_bytes: usize,
    capability: &'a TreeCapability,
    parent: File,
    directory: PathBuf,
    current: Option<(SparseWorkspace<A>, ObligationLedger)>,
    capture_paths: Vec<PathBuf>,
    retained: bool,
    job_index: usize,
    current_job_usage: artifacts::JobMeasuredUsage,
    artifacts: Option<artifacts::Collector<'a>>,
    shared_inputs: shared_inputs::SharedInputs,
}
impl<A: GitHashAlgorithm> WorkflowExecutor for Executor<'_, A> {
    fn run_time_spent(&self) -> std::time::Duration {
        self.started.elapsed()
    }

    fn begin_job(
        &mut self,
        index: usize,
        job: &WorkflowJob,
        live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        if self.current.is_some() || self.retained {
            return Err(WorkerFailure::new("previous job is not quiescent", true));
        }
        self.job_index = index;
        self.current_job_usage = artifacts::JobMeasuredUsage::default();
        let (plan, input_receipt) = match &self.artifacts {
            Some(collector) => match collector.prepare_inputs(
                self.plan.clone(),
                self.source_bytes,
                index,
                job,
                &self.parent,
                &self.directory,
                live,
            ) {
                Ok(prepared) => prepared,
                Err(error) => {
                    self.retained |= error.retain_workspace;
                    return Err(error);
                }
            },
            None => (self.plan.clone(), None),
        };
        let parent = self
            .parent
            .try_clone()
            .map_err(|e| WorkerFailure::new(e.to_string(), false))?;
        let slot = TreePath::parse_default(format!("job-{index:03}").as_bytes())
            .map_err(|e| WorkerFailure::new(e.to_string(), false))?;
        let cache = match self.shared_inputs.cache() {
            Ok(cache) => cache,
            Err(error) => {
                self.retained = true;
                return Err(WorkerFailure::new(error.to_string(), true));
            }
        };
        let ledger = ObligationLedger::root(
            RegionId::new(index as u64 + 1),
            LeakDisposition::RecordAndContinue,
            plan.budget(),
        );
        let granted = ledger
            .grant(plan.budget())
            .map_err(|e| WorkerFailure::new(e.to_string(), false))?;
        let reserved = ledger
            .reserve(plan.reservation(), granted)
            .map_err(|e| WorkerFailure::new(e.to_string(), false))?;
        match SparseWorkspace::materialize_with_cache(
            plan,
            parent,
            slot,
            reserved,
            self.capability,
            0,
            &|_| !live(),
            cache,
        ) {
            Ok(workspace) => {
                self.current = Some((workspace, ledger));
                if let Some(collector) = &mut self.artifacts {
                    collector.prepare_job_capsule(job, input_receipt.as_ref())?;
                    if let Some(receipt) = input_receipt {
                        collector.inputs.push(receipt);
                    }
                }
                Ok(())
            }
            Err(error) => {
                let settled = matches!(ledger.close(), RegionCloseOutcome::Quiescent(_));
                self.retained |= matches!(&error, HostRefusal::Containment { .. }) || !settled;
                Err(WorkerFailure::new(error.to_string(), self.retained))
            }
        }
    }
    fn execute_step(
        &mut self,
        index: usize,
        script: &str,
        limits: StepLimits,
        live: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        self.execute_step_with_context(
            index,
            script,
            &fgit_runner::workflow::StepContext::default(),
            limits,
            live,
        )
    }
    fn supports_step_context(&self) -> bool {
        true
    }
    fn supports_step_shell(&self) -> bool {
        true
    }
    fn supports_output_values(&self) -> bool {
        true
    }
    fn execute_step_with_context(
        &mut self,
        index: usize,
        script: &str,
        context: &fgit_runner::workflow::StepContext,
        limits: StepLimits,
        live: &dyn Fn() -> bool,
    ) -> Result<StepObservation, WorkerFailure> {
        self.execute_step_with_output_values(index, script, context, limits, None, live)
            .map(|execution| execution.observation)
    }
    fn execute_step_with_output_values(
        &mut self,
        index: usize,
        script: &str,
        context: &fgit_runner::workflow::StepContext,
        limits: StepLimits,
        capture: Option<StepOutputCapture<'_>>,
        live: &dyn Fn() -> bool,
    ) -> Result<StepExecution, WorkerFailure> {
        if capture.as_ref().is_some_and(|capture| {
            !fgit_schema::workflow::outputs::valid_output_identifier(capture.step_id)
        }) {
            return Err(WorkerFailure::new(
                "invalid step output capture identity",
                false,
            ));
        }
        let (workspace, _) = self
            .current
            .as_ref()
            .ok_or_else(|| WorkerFailure::new("no active job", true))?;
        let mut open = |stream: &str| {
            let path = self.directory.join(format!(
                "job-{:03}-step-{index:03}-{stream}",
                self.job_index
            ));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| WorkerFailure::new(format!("create capture: {e}"), false))?;
            self.capture_paths.push(path.clone());
            Ok::<_, WorkerFailure>((path, file))
        };
        let (_, stdout) = open("stdout")?;
        let (_, stderr) = open("stderr")?;
        let output = capture
            .map(|capture| open("outputs").map(|(path, file)| (path, file, capture.max_bytes)))
            .transpose()?;
        // This is the step admission boundary. After admission a drain leaves
        // the runner's own liveness, deadlines and containment checks intact.
        let step = self.control.enter_step();
        if self.control.is_stopped() {
            self.request.cancel();
        }
        let executed = run_trusted_step_with_output_values(
            &workspace.tool_directory(),
            script,
            context,
            limits,
            &stdout,
            &stderr,
            output
                .as_ref()
                .map(|(path, file, max_bytes)| TrustedStepOutputFile {
                    path,
                    file,
                    max_bytes: *max_bytes,
                }),
            &|| !self.control.interrupt_requested() && live(),
        );
        drop(step);
        if let Ok(ref execution) = executed {
            self.current_job_usage.record_step(
                execution.observation.elapsed_millis,
                execution.process_usage,
            );
        }
        // Keep the actual step observation, including any retention duty.
        // The scheduler observes cancellation before another step or a green
        // job result, and still owns workspace close and the terminal journal.
        if self.control.is_stopped() {
            self.request.cancel();
        }
        executed
    }
    fn has_job_outputs(&self, job: &WorkflowJob) -> bool {
        self.plan.has_opaque_inputs()
            || self
                .artifacts
                .as_ref()
                .is_some_and(|collector| collector.selects(&job.id))
    }
    fn observe_job(&mut self, report: &fgit_runner::workflow::JobReport) {
        if let Some(collector) = &mut self.artifacts {
            collector.observe(report);
        }
    }
    fn capture_job_outputs(
        &mut self,
        job: &WorkflowJob,
        live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        self.capture_job_outputs_for_outcome(
            job,
            fgit_runner::workflow::JobOutcome::Succeeded,
            live,
        )
    }
    fn capture_job_outputs_for_outcome(
        &mut self,
        job: &WorkflowJob,
        outcome: fgit_runner::workflow::JobOutcome,
        live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        let (workspace, _) = self
            .current
            .as_ref()
            .ok_or_else(|| WorkerFailure::new("artifact workspace missing", true))?;
        // Gitlinks are opaque parent-repository inputs. A successful command
        // may not turn their empty directories into implicit submodule output,
        // even when no artifact collection was requested. Perform this check
        // in the cancellable observation phase; finish_job still owns cleanup.
        workspace
            .verify_opaque_inputs(&|_| !live())
            .map_err(|error| WorkerFailure::new(format!("opaque inputs: {error}"), false))?;
        let Some(collector) = &mut self.artifacts else {
            return Ok(());
        };
        collector.capture(
            workspace,
            self.job_index,
            &job.id,
            outcome,
            &self.current_job_usage,
            &self.parent,
            &self.directory,
            &mut self.capture_paths,
            live,
        )
    }
    fn has_job_logs(&self) -> bool {
        self.artifacts
            .as_ref()
            .is_some_and(|collector| collector.logs_enabled())
    }
    fn capture_job_logs(
        &mut self,
        report: &fgit_runner::workflow::JobReport,
        live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        let Some(collector) = &mut self.artifacts else {
            return Err(WorkerFailure::new("log custody contract missing", false));
        };
        // The job workspace has closed (or is explicitly retained). The collector
        // reads only owned StepObservation bytes and settles its new stage files.
        let captured = collector.capture_logs_with_usage(
            self.job_index,
            report,
            Some(&self.current_job_usage),
            &self.parent,
            &self.directory,
            &mut self.capture_paths,
            live,
        );
        if captured
            .as_ref()
            .is_err_and(|failure| failure.retain_workspace)
        {
            self.retained = true;
        }
        captured
    }
    fn finish_job(&mut self, retain: bool) -> Result<(), WorkerFailure> {
        let Some((workspace, ledger)) = self.current.take() else {
            self.retained = true;
            return Err(WorkerFailure::new(
                "job responsibility missing during close",
                true,
            ));
        };
        if retain {
            // Keep the workspace and captures as evidence and admit no later
            // job here. This says nothing about the processes: the scheduler
            // has recorded that itself, in the job's failure if their end was
            // not seen, and otherwise in the step that was ended by force.
            self.retained = true;
            drop(workspace);
            let _unsettled = ledger.close();
            return Ok(());
        }
        let closed = workspace.close();
        let settled = matches!(ledger.close(), RegionCloseOutcome::Quiescent(_));
        if let Err(error) = closed {
            self.retained = true;
            return Err(WorkerFailure::new(
                format!("workspace close: {error}"),
                true,
            ));
        }
        if !settled {
            self.retained = true;
            return Err(WorkerFailure::new(
                "workspace obligation did not settle",
                true,
            ));
        }
        for path in &self.capture_paths {
            if let Err(error) = fs::remove_file(path) {
                self.retained = true;
                return Err(WorkerFailure::new(
                    format!("capture cleanup: {error}"),
                    true,
                ));
            }
        }
        self.capture_paths.clear();
        Ok(())
    }
}
