//! Authority-selected TreeFS input discovery over the production object fabric.

mod branches;
mod candidate;
pub mod candidate_inspection;
mod default_branch;
mod full_bundle;
pub use full_bundle::{
    SelectedStreamBundleExport, StreamBundleExportQuery, StreamBundleExportReceipt,
    StreamBundleExportRefusal, StreamBundleImportQuery, StreamBundleImportRefusal,
    StreamBundleReuse, StreamIncrementalBundleImportQuery,
};
mod initial_commit;
mod merge_prepare;
pub use merge_prepare::{
    BatchBlobOutcome, BatchCommitDiffEntry, CommitDiffsBatchOptions, CommitDiffsBatchReport,
    DEFAULT_BATCH_BLOB_MAX_BYTES, DEFAULT_BATCH_BLOBS_MAX_TOTAL_BYTES,
    DEFAULT_BATCH_COMMIT_DIFF_LINES, DEFAULT_BATCH_COMMIT_DIFF_OUTPUT_BYTES,
    MAX_BATCH_BLOB_BYTES_CEILING, MAX_BATCH_BLOBS, MAX_BATCH_BLOBS_TOTAL_BYTES_CEILING,
    MAX_BATCH_COMMIT_DIFF_LINES_CEILING, MAX_BATCH_COMMIT_DIFF_OUTPUT_BYTES_CEILING,
    MAX_BATCH_COMMIT_DIFFS, NodeBrowseApiRefusal, PreparedQueuePrefixBundle, QueuePrefixEntry,
    SourceBlobsOptions, SourceBlobsReport, SourceBrowseAnchor,
};
pub mod native_merge;
mod outbox_delivery;
pub use outbox_delivery::RetiredForgeDeliveryReceipt;
mod patch;
mod tags;
pub use patch::{
    AgentWorkspacePatchInput, AgentWorkspacePatchRefusal, PatchPathReceipt,
    PreparedAgentPatchCandidate, WorkspacePatchCandidate,
};
mod discussions;
mod events;
mod issues;
mod milestones;
mod notifications;
mod protection;
mod publication;
mod pull_request;
mod queue;
pub mod read_refusal;
mod review_dismissal;
pub use discussions::DiscussionReadRefusal;
pub use events::{ForgeEventDisclosureProfile, ForgeEventReadGrants};
pub use issues::IssueReadRefusal;
pub use merge_prepare::{PreparedRebaseBundle, RebasePreparationRefusal};
pub use milestones::MilestoneReadRefusal;
pub use notifications::{
    InboxSyncOutcome, NotificationInboxPage, NotificationReadRefusal, NotificationThreadState,
    NotificationThreadView,
};
pub use pull_request::PreparedPullRequestRebaseBundle;
pub use pull_request::ReviewedMergePublication;
pub use pull_request::{
    PullRequestCheckEvidence, PullRequestChecksPage, PullRequestChecksReadRefusal,
    WorkflowCheckSummary,
};
pub use pull_request::{
    PullRequestCommentView, PullRequestCommentsPage, PullRequestCommentsReadRefusal,
};
pub use pull_request::{PullRequestSearchPage, PullRequestSearchRefusal};
pub use queue::{
    AutonomousLandingNodeError, AutonomousLandingRequest, PreparedQueueHeadBundle,
    PreparedQueueHeadRebaseBundle, QueueRead, QueueReadRefusal,
};
mod session_state;
mod sessions;
mod source_browse;
pub(crate) mod source_search;
use fgit_forge::source_browse::SourceBrowseError;
mod transaction_recovery;
pub use session_state::WorkspaceSessionRefusal;
pub use sessions::NodeWorkspaceSessions;
pub use sessions::{MergeWorkspaceReceipt, WorkspaceShutdownBlocked};
#[cfg(target_os = "linux")]
mod shared_bench;
#[cfg(target_os = "linux")]
pub use shared_bench::{SharedHostBenchmarkReport, SharedHostBenchmarkRequest};
#[cfg(target_os = "linux")]
mod trusted_tool;
#[cfg(target_os = "linux")]
pub use trusted_tool::{
    WorkspaceBatchJob, WorkspaceBatchResult, WorkspaceHostTelemetry, WorkspaceInputSharing,
    WorkspaceSymlinkInputs, WorkspaceToolFailure, WorkspaceToolResult,
};
#[cfg(target_os = "linux")]
mod trusted_workflow;
#[cfg(target_os = "linux")]
pub use trusted_workflow::artifacts::{
    DEFAULT_ARTIFACT_BYTES, DEFAULT_ARTIFACT_INPUT_TOTAL_BYTES, DEFAULT_ARTIFACT_TOTAL_BYTES,
    TrustedWorkflowArtifactConfig, TrustedWorkflowArtifactInput,
    TrustedWorkflowArtifactInputReceipt, TrustedWorkflowArtifactOutput,
    TrustedWorkflowArtifactSelection, TrustedWorkflowJobArtifactInputs,
    TrustedWorkflowJobArtifacts, TrustedWorkflowJobLogs, TrustedWorkflowLogStream,
    TrustedWorkflowRetainedArtifactInput, TrustedWorkflowRetainedArtifactProvenance,
    TrustedWorkflowStepLog, active_trusted_shell_reuse_policy, open_output_store_custody,
    output_store_directory, output_store_scope, read_output_store_pin,
};
#[cfg(target_os = "linux")]
pub use trusted_workflow::workflow_watch;
#[cfg(target_os = "linux")]
pub use trusted_workflow::{TrustedWorkflowFailure, TrustedWorkflowRebase, TrustedWorkflowRun};

use crate::{
    AdmissionMaterializationRefusal, AuthoritySelectedClosure, ClosureSelectionSource,
    NodeRequestContext, OneNode, PackContextCheckpoint, VerifiedFabricPackSource,
    checkpoint_pack_context,
};
use fgit_crypto::{GitHashAlgorithm, GitObjectKind, GitOid, NativeObjectIdentity};
use fgit_git_object::{AcceptanceProfile, ObjectType, ParsedObject, parse_object_body};
use fgit_runtime::Exhaustion;
use fgit_treefs::{
    BaseView, ObjectSource, ObjectSourceError, PathPolicy, ReadGrant, SparseLimits, SparseManifest,
    SparseRefusal, TreeCapability, WorkspaceId,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitHashAlgorithm as ObjectFormat, GitOid as AnyOid, RefName};
use fgit_wire::visibility::RefVisibility;
use std::cell::Cell;

/// An unavailable/hidden ref is intentionally one indistinguishable outcome.
#[derive(Debug)]
pub enum NodeWorkspaceRefusal {
    /// Exact creation-only patch or root-commit construction refused.
    InitialCommit(fgit_forge::initial_commit::InitialCommitError),
    /// Native tag construction or verified peeling refused.
    Tag(fgit_forge::tags::TagRefusal),
    /// An exact source browse request failed without returning partial data.
    SourceBrowse(Box<SourceBrowseError>),
    /// A bounded native Git bundle cannot be parsed, selected or constructed.
    FullBundle(Box<fgit_pack::full_bundle::FullBundleError>),
    /// The selected visible Git graph could not be read completely.
    BundleGraph(Box<crate::NodePackMaterializationRefusal>),
    /// A local branch operation has an invalid shape or unsupported transition.
    BranchOperation(&'static str),
    /// This workspace is currently owned by another edit/publication/recovery.
    WorkspaceBusy,
    /// The node's finite session or export capacity was exceeded.
    WorkspaceCapacity,
    /// The opaque handle is absent, belongs to another node, or was closed.
    WorkspaceHandleUnavailable,
    /// The authenticated principal does not own this local workspace.
    WorkspaceOwnerMismatch,
    /// A mutable session refused an edit or obligation transition.
    WorkspaceSession(WorkspaceSessionRefusal),
    Cell(CellRefusal),
    Authority(Box<AdmissionMaterializationRefusal>),
    RefUnavailable,
    RepositoryMismatch,
    ObjectFormatMismatch,
    CommitRequired,
    Object(ObjectSourceError),
    Manifest(SparseRefusal),
    /// An immutable source search failed; this is not a no-match result.
    SourceSearch(Box<fgit_forge::source_search::SearchError>),
    /// Persistent derived-index failure, never an empty search or a rollback claim.
    SourceIndex(Box<fgit_graph::lexical::IndexError>),
    /// The index describes different canonical source; explicit rebuilding is required.
    SourceIndexStale,
    /// Candidate identity retained when derived publication could not be confirmed.
    /// Recover this identity instead of interpreting an error as non-publication.
    SourceIndexPublication {
        candidate: fgit_graph::GraphGenerationId,
        error: Box<fgit_graph::lexical::IndexError>,
    },
    Cancelled {
        exhaustion: Option<Exhaustion>,
    },
    /// The current ref no longer names the commit the edits were based on.
    StaleWorkspaceBase,
    /// A requested file operation is not supported by this export profile.
    UnsupportedWorkspaceEdit,
    /// The edit log exceeds the caller's declared construction envelope.
    WorkspaceEditLimit,
    /// Exact patch parsing/application refused without publishing any edits.
    WorkspacePatch(fgit_forge::patch::PatchError),
    /// A filtered listing would omit siblings from a rebuilt directory.
    /// No undisclosed path is included in this refusal.
    IncompleteWorkspaceExportScope,
    /// The existing deterministic export engine refused the candidate.
    WorkspaceExport(fgit_treefs::ExportRefusal),
    /// Native merge construction refused its bounded inputs or source.
    MergePreparation(fgit_forge::preparation::PreparationError),
    /// A linear PR rebase could not produce a complete reviewable artifact.
    RebasePreparation(Box<RebasePreparationRefusal>),
    /// The independently checked generated merge failed native validation.
    MergeValidation(fgit_admission::ProjectionFailure),
    /// Packing a fully validated in-memory merge candidate failed.
    MergePack(Box<fgit_pack::PackWriteError>),
    /// The untrusted candidate differs from its explicit review expectations
    /// or is outside the supported bounded single-parent bundle profile.
    InvalidWorkspaceCandidate(&'static str),
    /// Candidate verification could not read an immutable native object.
    WorkspaceCandidateRead(Box<crate::NodeRefusal>),
    /// The existing receive/admission boundary refused or could not complete.
    /// This preserves infrastructure ambiguity, not an assertion of non-commit.
    WorkspacePublication(Box<crate::NodeReceiveTransportRefusal>),
}
impl std::fmt::Display for NodeWorkspaceRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InitialCommit(error) => write!(f, "initial commit refused: {error}"),
            Self::Tag(error) => write!(f, "tag operation refused: {error}"),
            Self::SourceBrowse(error) => write!(f, "source browse refused: {error}"),
            Self::FullBundle(error) => write!(f, "bundle refused: {error}"),
            Self::BundleGraph(error) => write!(f, "bundle graph read refused: {error}"),
            Self::BranchOperation(detail) => write!(f, "branch operation refused: {detail}"),
            Self::WorkspaceBusy => f.write_str(
                "workspace is busy with another operation; retry once the active operation finishes",
            ),
            Self::WorkspaceCapacity => f.write_str(
                "workspace session or export capacity limit reached; close unused workspaces and retry",
            ),
            Self::WorkspaceHandleUnavailable => f.write_str(
                "workspace handle is absent, closed, or belongs to another node; open a new workspace and retry",
            ),
            Self::WorkspaceOwnerMismatch => {
                f.write_str("authenticated principal does not own this local workspace")
            }
            Self::WorkspaceSession(error) => write!(f, "workspace session refused: {error}"),
            Self::Cell(error) => write!(f, "cell state refused workspace operation: {error}"),
            Self::Authority(error) => write!(f, "authority read refused: {error}"),
            Self::RefUnavailable => f.write_str(
                "requested branch or reference does not exist or is not visible; check the full ref name (for example refs/heads/main) and retry",
            ),
            Self::RepositoryMismatch => f.write_str(
                "storage directory belongs to a different repository; verify the tenant and repository IDs",
            ),
            Self::ObjectFormatMismatch => f.write_str(
                "requested object format does not match the repository's configured format; specify the matching --object-format",
            ),
            Self::CommitRequired => f.write_str(
                "requested reference does not point to a commit; supply a branch or commit reference",
            ),
            Self::Object(error) => write!(f, "object read refused: {error}"),
            Self::Manifest(error) => write!(f, "sparse workspace manifest refused: {error}"),
            Self::SourceSearch(error) => write!(f, "source search refused: {error}"),
            Self::SourceIndex(error) => write!(f, "source index refused: {error}"),
            Self::SourceIndexStale => f.write_str(
                "derived source index is stale for the current authority head; rebuild the index before querying",
            ),
            Self::SourceIndexPublication { candidate, error } => write!(
                f,
                "derived source index publication for candidate generation {candidate} could not be confirmed: {error}; recover that candidate before retrying"
            ),
            Self::Cancelled { .. } => {
                f.write_str("workspace operation was cancelled or exceeded its deadline before completion")
            }
            Self::StaleWorkspaceBase => f.write_str(
                "target branch moved since this workspace was opened; re-read the current branch tip and retry",
            ),
            Self::UnsupportedWorkspaceEdit => {
                f.write_str("requested file edit is not supported by this workspace export profile")
            }
            Self::WorkspaceEditLimit => {
                f.write_str("workspace edit log exceeds the declared size limit")
            }
            Self::WorkspacePatch(error) => write!(f, "workspace patch refused: {error}"),
            Self::IncompleteWorkspaceExportScope => f.write_str(
                "filtered workspace listing omits sibling entries required to rebuild the directory",
            ),
            Self::WorkspaceExport(error) => write!(f, "workspace export refused: {error}"),
            Self::MergePreparation(error) => write!(f, "merge preparation refused: {error}"),
            Self::RebasePreparation(error) => write!(f, "rebase preparation refused: {error}"),
            Self::MergeValidation(failure) => match failure {
                fgit_admission::ProjectionFailure::Refuse(code) => write!(
                    f,
                    "generated merge candidate failed native validation ({})",
                    code.as_str()
                ),
                fgit_admission::ProjectionFailure::Unavailable(code) => write!(
                    f,
                    "native merge validation could not read required repository state ({})",
                    code.as_str()
                ),
            },
            Self::MergePack(error) => write!(f, "merge bundle pack construction failed: {error}"),
            Self::InvalidWorkspaceCandidate(detail) => {
                write!(f, "invalid workspace candidate: {detail}")
            }
            Self::WorkspaceCandidateRead(error) => {
                write!(f, "could not read candidate object: {error}")
            }
            Self::WorkspacePublication(error) => {
                write!(f, "workspace publication refused: {error}")
            }
        }
    }
}
impl std::error::Error for NodeWorkspaceRefusal {}

impl OneNode {
    /// Select a visible ref from authenticated current authority and derive its
    /// capability-visible TreeFS manifest using verified admitted objects.
    /// The caller supplies current disclosure policy from its authentication
    /// boundary. Neither policy nor a path capability can unhide a canonical
    /// hidden ref. No caller-computed RCR, commit, tree, or closure is accepted.
    ///
    /// This is a synchronous bounded object-read phase after asynchronous
    /// authority selection, like the node's selected-pack path. It retains
    /// object-fabric limits and checkpoints before/after reads. Returned source
    /// coordinates stay pinned even if a later transaction moves the ref.
    /// Commit discovery consumes the same shared capability fetch quota as
    /// tree and blob reads, before its body is parsed or traversal begins.
    pub async fn sparse_workspace_manifest_in<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        visibility: &RefVisibility,
        capability: &mut TreeCapability,
        now: u64,
        limits: SparseLimits,
    ) -> Result<SparseManifest<A>, NodeWorkspaceRefusal> {
        self.with_workspace_base_in(
            request,
            reference,
            visibility,
            capability,
            now,
            |base, source, capability| {
                SparseManifest::build(base, source, capability, now, limits)
                    .map_err(NodeWorkspaceRefusal::Manifest)
            },
        )
        .await
    }

    /// One shared authority-selection and verified-base boundary for workspace
    /// readers and exporters. The consumer runs synchronously while the exact
    /// selected closure and request-owned database context remain alive.
    async fn with_workspace_base_in<A: GitHashAlgorithm, T>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        visibility: &RefVisibility,
        capability: &mut TreeCapability,
        now: u64,
        consume: impl FnOnce(
            &BaseView<A>,
            &NodeTreeSource<'_>,
            &mut TreeCapability,
        ) -> Result<T, NodeWorkspaceRefusal>
        + Send,
    ) -> Result<T, NodeWorkspaceRefusal> {
        self.with_workspace_snapshot_in(
            request,
            reference,
            visibility,
            capability,
            now,
            None,
            None,
            usize::MAX,
            |base, source, capability, _head, _metadata_bytes| consume(base, source, capability),
        )
        .await
    }

    /// Shared single-selection variant for snapshot-pinned source consumers.
    async fn with_workspace_snapshot_in<A: GitHashAlgorithm, T>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        visibility: &RefVisibility,
        capability: &mut TreeCapability,
        now: u64,
        expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
        expected_commit: Option<AnyOid>,
        maximum_object_bytes: usize,
        consume: impl FnOnce(
            &BaseView<A>,
            &NodeTreeSource<'_>,
            &mut TreeCapability,
            fgit_types::RepositoryAuthorityHeadId,
            u64,
        ) -> Result<T, NodeWorkspaceRefusal>
        + Send,
    ) -> Result<T, NodeWorkspaceRefusal> {
        self.with_workspace_snapshot_from_in(
            request,
            reference,
            visibility,
            capability,
            now,
            expected_head,
            expected_commit,
            None,
            maximum_object_bytes,
            consume,
        )
        .await
    }

    // Workflow readers can bind a verified tag or a bounded ancestor of a
    // current branch. Ordinary workspace callers select the current commit.
    async fn with_workspace_snapshot_from_in<A: GitHashAlgorithm, T>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        visibility: &RefVisibility,
        capability: &mut TreeCapability,
        now: u64,
        expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
        expected_commit: Option<AnyOid>,
        binding: Option<WorkspaceSourceBinding>,
        maximum_object_bytes: usize,
        consume: impl FnOnce(
            &BaseView<A>,
            &NodeTreeSource<'_>,
            &mut TreeCapability,
            fgit_types::RepositoryAuthorityHeadId,
            u64,
        ) -> Result<T, NodeWorkspaceRefusal>
        + Send,
    ) -> Result<T, NodeWorkspaceRefusal> {
        self.with_workspace_snapshot_for_destination_in(
            request,
            reference,
            visibility,
            capability,
            now,
            expected_head,
            expected_commit,
            binding,
            None,
            maximum_object_bytes,
            consume,
        )
        .await
    }

    /// The creation profile checks source and absent destination in one
    /// authenticated selection, before reading any source commit/tree/blob.
    /// All other workspace consumers preserve their existing selection path.
    async fn with_workspace_snapshot_for_destination_in<A: GitHashAlgorithm, T>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        visibility: &RefVisibility,
        capability: &mut TreeCapability,
        now: u64,
        expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
        expected_commit: Option<AnyOid>,
        binding: Option<WorkspaceSourceBinding>,
        absent_destination: Option<&RefName>,
        maximum_object_bytes: usize,
        consume: impl FnOnce(
            &BaseView<A>,
            &NodeTreeSource<'_>,
            &mut TreeCapability,
            fgit_types::RepositoryAuthorityHeadId,
            u64,
        ) -> Result<T, NodeWorkspaceRefusal>
        + Send,
    ) -> Result<T, NodeWorkspaceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeWorkspaceRefusal::Cell)?;
        if capability.repository_id() != self.repository_id() {
            return Err(NodeWorkspaceRefusal::RepositoryMismatch);
        }
        let width = match self.object_format {
            ObjectFormat::Sha1 => 20,
            ObjectFormat::Sha256 => 32,
        };
        if A::DIGEST_LEN != width {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch);
        }
        if visibility.hides(reference.as_bytes())
            || absent_destination.is_some_and(|name| visibility.hides(name.as_bytes()))
        {
            return Err(NodeWorkspaceRefusal::RefUnavailable);
        }
        capability
            .authorize_root(now)
            .map_err(|e| NodeWorkspaceRefusal::Manifest(SparseRefusal::Capability(e)))?;
        if let PackContextCheckpoint::Stopped { budget_exhaustion } =
            checkpoint_pack_context(request.authority())
        {
            return Err(NodeWorkspaceRefusal::Cancelled {
                exhaustion: budget_exhaustion,
            });
        }
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| NodeWorkspaceRefusal::Authority(Box::new(e)))?;
        if selected.snapshot().hidden_refs.hides(reference.as_bytes()) {
            return Err(NodeWorkspaceRefusal::RefUnavailable);
        }
        let tip = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or(NodeWorkspaceRefusal::RefUnavailable)?;
        let commit = match binding {
            Some(WorkspaceSourceBinding::Tag { tip: raw, commit })
                if reference.as_bytes().starts_with(b"refs/tags/") && tip == raw =>
            {
                commit
            }
            Some(WorkspaceSourceBinding::Ancestor {
                tip: current,
                commit,
            }) if reference.as_bytes().starts_with(b"refs/heads/") && tip == current => commit,
            Some(_) => {
                return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                    SourceBrowseError::CommitMoved,
                )));
            }
            None => tip,
        };
        if expected_head.is_some_and(|head| head != selected.basis().id()) {
            return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                SourceBrowseError::SnapshotMoved,
            )));
        }
        if expected_commit.is_some_and(|expected| expected != commit) {
            return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                SourceBrowseError::CommitMoved,
            )));
        }
        if let Some(destination) = absent_destination {
            if selected
                .snapshot()
                .hidden_refs
                .hides(destination.as_bytes())
            {
                return Err(NodeWorkspaceRefusal::RefUnavailable);
            }
            if selected.snapshot().refs.contains_key(destination) {
                return Err(NodeWorkspaceRefusal::BranchOperation(
                    "new branch destination already exists",
                ));
            }
        }
        let rcr = match selected.selected_closure().source() {
            ClosureSelectionSource::RepositoryCommit(rcr)
            | ClosureSelectionSource::CumulativeHistory { latest: rcr, .. }
            | ClosureSelectionSource::CapsuleCheckpoint {
                latest: Some(rcr), ..
            } => rcr,
            ClosureSelectionSource::EmptyGenesis
            | ClosureSelectionSource::CapsuleCheckpoint { latest: None, .. } => {
                return Err(NodeWorkspaceRefusal::RefUnavailable);
            }
        };
        let exhaustion = Cell::new(None);
        let source = NodeTreeSource {
            inner: VerifiedFabricPackSource {
                fabric: &self.fabric,
                object_format: self.object_format,
                maximum_object_bytes: usize::try_from(self.max_object_bytes)
                    .unwrap_or(usize::MAX)
                    .min(maximum_object_bytes),
                database_context: request.authority(),
                database_exhaustion: &exhaustion,
                session_is_live: None,
            },
            selected: selected.selected_closure(),
            workspace: capability.workspace_id(),
        };
        let built = (|| {
            let commit_oid = A::parse_hex(&commit.to_string())
                .map_err(|_| NodeWorkspaceRefusal::ObjectFormatMismatch)?;
            let (body, metadata_bytes) =
                if matches!(binding, Some(WorkspaceSourceBinding::Ancestor { .. })) {
                    let proof = source_browse::ancestor::select(&source, request, tip, commit)?;
                    (proof.body, proof.bytes)
                } else {
                    let grant = capability.authorize_root(now).map_err(|e| {
                        NodeWorkspaceRefusal::Manifest(SparseRefusal::Capability(e))
                    })?;
                    let body = source
                        .read_object::<A>(&commit_oid, GitObjectKind::Commit, &grant)
                        .map_err(NodeWorkspaceRefusal::Object)?;
                    let bytes = body.len() as u64;
                    (body, bytes)
                };
            capability
                .charge_fetch(metadata_bytes)
                .map_err(|e| NodeWorkspaceRefusal::Manifest(SparseRefusal::Capability(e)))?;
            let ParsedObject::Commit(parsed) = parse_object_body(
                ObjectType::Commit,
                &body,
                AcceptanceProfile::GitCompatibleImport,
                &source.inner.parse_limits(),
            )
            .map_err(|_| NodeWorkspaceRefusal::CommitRequired)?
            else {
                return Err(NodeWorkspaceRefusal::CommitRequired);
            };
            let tree = parsed
                .tree_reference()
                .ok_or(NodeWorkspaceRefusal::CommitRequired)?;
            let mut tree_lower = [0_u8; 64];
            if A::HEX_LEN > tree_lower.len() || tree.len() != A::HEX_LEN {
                return Err(NodeWorkspaceRefusal::CommitRequired);
            }
            for (dst, &src) in tree_lower[..A::HEX_LEN].iter_mut().zip(tree.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            let tree = std::str::from_utf8(&tree_lower[..A::HEX_LEN])
                .map_err(|_| NodeWorkspaceRefusal::CommitRequired)?;
            let tree = A::parse_hex(tree).map_err(|_| NodeWorkspaceRefusal::CommitRequired)?;
            let base = BaseView::new(
                self.repository_id(),
                rcr,
                commit_oid,
                tree,
                source.inner.parse_limits(),
                PathPolicy::default(),
            );
            consume(
                &base,
                &source,
                capability,
                selected.basis().id(),
                metadata_bytes,
            )
        })();
        if let PackContextCheckpoint::Stopped { budget_exhaustion } =
            checkpoint_pack_context(request.authority())
        {
            return Err(NodeWorkspaceRefusal::Cancelled {
                exhaustion: budget_exhaustion.or(exhaustion.get()),
            });
        }
        built
    }
}

#[derive(Clone, Copy)]
enum WorkspaceSourceBinding {
    Tag { tip: AnyOid, commit: AnyOid },
    Ancestor { tip: AnyOid, commit: AnyOid },
}

fn workspace_request_live(request: &NodeRequestContext) -> bool {
    !matches!(
        checkpoint_pack_context(request.authority()),
        PackContextCheckpoint::Stopped { .. }
    )
}

// This source is deliberately private. External callers cannot pair an
// arbitrary admitted OID with a grant for a different path: BaseView derives
// all requested identities while traversing the selected commit's tree.
struct NodeTreeSource<'a> {
    inner: VerifiedFabricPackSource<'a>,
    selected: &'a AuthoritySelectedClosure,
    workspace: WorkspaceId,
}
impl NodeTreeSource<'_> {
    fn read_object<A: GitHashAlgorithm>(
        &self,
        oid: &GitOid<A>,
        kind: GitObjectKind,
        grant: &ReadGrant,
    ) -> Result<Vec<u8>, ObjectSourceError> {
        if grant.workspace_id() != self.workspace {
            return Err(refused("workspace grant mismatch"));
        }
        let hex: String = oid
            .digest_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let id = AnyOid::from_hex(self.inner.object_format, &hex)
            .map_err(|_| refused("object format mismatch"))?;
        if !self.selected.closure().objects().contains(&id) {
            return Err(refused("object is outside the authority-selected closure"));
        }
        let (actual, body) = self.inner.read_object(&id).map_err(|error| match error {
            crate::PackWriteError::Pack(crate::PackError::ObjectSizeLimit { actual, limit }) => {
                ObjectSourceError::TooLarge {
                    observed: actual,
                    limit,
                }
            }
            other => refused(&other.to_string()),
        })?;
        let expected = match kind {
            GitObjectKind::Blob => ObjectType::Blob,
            GitObjectKind::Tree => ObjectType::Tree,
            GitObjectKind::Commit => ObjectType::Commit,
            GitObjectKind::Tag => ObjectType::Tag,
        };
        if actual != expected {
            return Err(refused("object kind mismatch"));
        }
        Ok(body)
    }

    fn verify_oversized_blob_length<A: GitHashAlgorithm>(
        &self,
        oid: &GitOid<A>,
        grant: &ReadGrant,
        maximum_bytes: usize,
    ) -> Result<usize, ObjectSourceError> {
        if grant.workspace_id() != self.workspace {
            return Err(refused("workspace grant mismatch"));
        }
        let hex: String = oid
            .digest_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let id = AnyOid::from_hex(self.inner.object_format, &hex)
            .map_err(|_| refused("object format mismatch"))?;
        if !self.selected.closure().objects().contains(&id) {
            return Err(refused("object is outside the authority-selected closure"));
        }
        let (actual, length) = self
            .inner
            .verify_blob_length_within(&id, maximum_bytes)
            .map_err(|error| match error {
                crate::PackWriteError::Pack(crate::PackError::ObjectSizeLimit {
                    actual,
                    limit,
                }) => ObjectSourceError::TooLarge {
                    observed: actual,
                    limit,
                },
                other => refused(&other.to_string()),
            })?;
        if actual != ObjectType::Blob {
            return Err(refused("object kind mismatch"));
        }
        Ok(length)
    }
}
impl<A: GitHashAlgorithm> ObjectSource<A> for NodeTreeSource<'_> {
    fn read_object(
        &self,
        oid: &GitOid<A>,
        kind: GitObjectKind,
        grant: &ReadGrant,
    ) -> Result<Vec<u8>, ObjectSourceError> {
        self.read_object::<A>(oid, kind, grant)
    }

    fn verify_oversized_blob_length(
        &self,
        oid: &GitOid<A>,
        grant: &ReadGrant,
        maximum_bytes: usize,
    ) -> Result<usize, ObjectSourceError> {
        self.verify_oversized_blob_length::<A>(oid, grant, maximum_bytes)
    }
}
fn refused(reason: &str) -> ObjectSourceError {
    ObjectSourceError::Refused {
        reason: reason.to_owned(),
    }
}
