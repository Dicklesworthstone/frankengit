//! One explicit local dispatch, not an unattended or remotely trusted trigger.
//! All definitions and inputs come from one immutable authenticated snapshot.

use std::collections::BTreeMap;
use std::fmt::Write as _;
mod merge_candidate;
mod parameters;

use super::super::{
    Arc, BTreeSet, ByteCount, DirBuilderExt, FETCH_BYTES, FETCH_OBJECTS, File, Format,
    GitHashAlgorithm, GitOid, Instant, MAX_REPLICATED_BYTES, MAX_REPLICATED_ENTRIES, Mutex,
    NativeObjectIdentity, NodeRequestContext, NodeWorkspaceRefusal, OneNode, OsStrExt, Path,
    PathBuf, PermissionsExt, RefName, RepositoryAuthorityHeadId, SOURCE_LIMITS, Sha1, Sha256,
    SparseEntryKind, SparseManifest, TreeCapability, TreePath, TrustedWorkflowArtifactConfig,
    TrustedWorkflowFailure, TrustedWorkflowRun, WorkflowInputs, WorkflowLimits, WorkflowPlan,
    WorkspaceId, artifacts, candidate, fs, hex, publish_report, publish_workflow_custody,
    run_inputs, validate_inputs, workspace_request_live, write_new,
};
use fgit_crypto::sha256_digest;
use fgit_forge::review::{ComparisonMode, SourcePathChanges};
// An admitted candidate executes its own tree while PR filters compare the
// original incoming branch. The override is supplied only by native selection.
type PathBasis = (Option<GitOid>, ComparisonMode, Option<GitOid>);
use fgit_runner::workflow::{
    JobOutcome, MAX_JOBS, MAX_STEPS, StepOutcome, WorkflowDefinition, WorkflowError,
};

type DispatchInputs = BTreeMap<Vec<u8>, Vec<(String, String)>>;

pub(super) const MAX_WORKFLOWS: usize = 32;
pub(super) const WORKFLOW_DEFINITION_LIMIT: &str = "workflow_definition_limit";
pub(super) const WORKFLOW_DEFINITION_SYMLINK: &str = "workflow_definition_symlink";
const NON_REGULAR_DEFINITION: &str = "dispatch definitions must be regular files";
const MAX_WORKFLOW_BYTES: usize = 1024 * 1024;

pub(super) struct Snapshot {
    pub(super) head: RepositoryAuthorityHeadId,
    pub(super) commit: GitOid,
    pub(super) ancestor_of: Option<GitOid>,
    pub(super) settle_definition_refusal: bool,
    pub(super) settle_definition_limit: bool,
    pub(super) watch_owns_completion: bool,
}

impl From<(RepositoryAuthorityHeadId, GitOid)> for Snapshot {
    fn from((head, commit): (RepositoryAuthorityHeadId, GitOid)) -> Self {
        Self {
            head,
            commit,
            ancestor_of: None,
            settle_definition_refusal: false,
            settle_definition_limit: false,
            watch_owns_completion: false,
        }
    }
}

#[derive(Debug)]
struct Definition {
    path: Vec<u8>,
    blob: GitOid,
    graph: [u8; 32],
    run_id: [u8; 16],
    selected: bool,
    plan: Option<WorkflowPlan>,
}

/// Durable multi-workflow execution observations. No member grants approval.
#[derive(Debug)]
pub struct TrustedWorkflowDispatch {
    /// Exclusive batch directory; retain it even when execution is interrupted.
    pub run_directory: PathBuf,
    identity: String,
    definitions: Vec<Definition>,
    runs: Vec<TrustedWorkflowRun>,
    stop_reason: Option<&'static str>,
}

impl TrustedWorkflowDispatch {
    /// Empty selection is explicitly reported, never turned into a check.
    pub fn succeeded(&self) -> bool {
        self.stop_reason.is_none()
            && self.runs.len() == self.definitions.iter().filter(|d| d.selected).count()
            && self.runs.iter().all(TrustedWorkflowRun::succeeded)
    }

    /// Completed child observations in their deterministic dispatch order.
    pub fn runs(&self) -> &[TrustedWorkflowRun] {
        &self.runs
    }

    pub(super) fn persist_report(&self) -> Result<(), TrustedWorkflowFailure> {
        File::open(&self.run_directory)
            .and_then(|root| publish_report(&root, &self.run_directory, self.to_json().as_bytes()))
            .map_err(|error| TrustedWorkflowFailure::Journal {
                directory: self.run_directory.clone(),
                detail: format!(
                    "dispatch finished but report durability failed: {error}; do not replay"
                ),
            })
    }

    /// After the command's signal monitor and node both close successfully,
    /// retain the exact report digest before returning any stdout bytes.
    pub fn retain_finalized_reply(&self) -> Result<String, TrustedWorkflowFailure> {
        let report = self.to_json();
        let digest = hex(&sha256_digest(report.as_bytes()));
        let finalized = format!(
            "{{\"type\":\"workflow_dispatch_finalization\",\"schema_version\":1,\"node_closed\":true,\"report_sha256\":\"{digest}\"}}"
        );
        File::open(&self.run_directory)
            .and_then(|root| {
                publish_workflow_custody(
                    &root,
                    &self.run_directory,
                    ".finalization.pending",
                    "finalization.json",
                    finalized.as_bytes(),
                )
            })
            .map_err(|error| TrustedWorkflowFailure::Journal {
                directory: self.run_directory.clone(),
                detail: format!("dispatch finalization record failed: {error}; do not replay"),
            })?;
        Ok(report)
    }

    fn persist_child_reports(&self) -> Result<(), TrustedWorkflowFailure> {
        let mut first = Ok(());
        for run in &self.runs {
            first = first.and(run.persist_report());
        }
        first
    }

    pub(super) fn persist_watch_reports(&self) -> Result<(), TrustedWorkflowFailure> {
        // Attempt every diagnostic report, keeping the original write error.
        self.persist_child_reports().and(self.persist_report())
    }

    /// Only the native dispatcher constructs this terminal description. A
    /// stopped empty prefix must retain the exact selected plan and reason;
    /// absence of child directories is never proof that execution terminated.
    pub(super) fn stopped_custody(&self) -> Option<(usize, &'static str, [u8; 32])> {
        self.stop_reason.map(|reason| {
            (
                self.definitions
                    .iter()
                    .filter(|definition| definition.selected)
                    .count(),
                reason,
                sha256_digest(self.manifest_json().as_bytes()),
            )
        })
    }

    fn manifest_json(&self) -> String {
        let definitions = self.definitions.iter().map(|d| format!(
            "{{\"path_hex\":\"{}\",\"blob\":\"{}\",\"graph_sha256\":\"{}\",\"run_id\":\"{}\",\"selected\":{}{}}}",
            hex(&d.path), d.blob, hex(&d.graph), hex(&d.run_id), d.selected,
            parameters::resolved_json(d.plan.as_ref()),
        )).collect::<Vec<_>>().join(",");
        format!(
            "{{\"type\":\"trusted_workflow_dispatch_plan\",{},\"workflows\":[{definitions}]}}",
            self.identity
        )
    }

    /// Bounded, lossless JSON; all untrusted paths and output remain hexadecimal.
    pub fn to_json(&self) -> String {
        let runs = self
            .runs
            .iter()
            .map(TrustedWorkflowRun::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let reason = self
            .stop_reason
            .map_or_else(|| "null".to_owned(), |s| format!("\"{s}\""));
        format!(
            "{{\"type\":\"trusted_workflow_dispatch\",\"plan\":{},\"matched_count\":{},\"executed_count\":{},\"succeeded\":{},\"stop_reason\":{reason},\"runs\":[{runs}]}}",
            self.manifest_json(),
            self.definitions.iter().filter(|d| d.selected).count(),
            self.runs.len(),
            self.succeeded(),
        )
    }
}

fn event_supported(event: &str) -> bool {
    matches!(event, "push" | "workflow_dispatch" | "pull_request")
}

pub(super) fn workflow_child(path: &[u8], directory: &[u8]) -> bool {
    path.strip_prefix(directory)
        .and_then(|rest| rest.strip_prefix(b"/"))
        .is_some_and(|name| {
            !name.contains(&b'/') && (name.ends_with(b".yml") || name.ends_with(b".yaml"))
        })
}

pub(super) fn child_id(batch: [u8; 16], event: &str, path: &[u8]) -> [u8; 16] {
    let mut input = b"frankengit/workflow-dispatch-child/v1\0".to_vec();
    input.extend_from_slice(&batch);
    input.extend_from_slice(&(event.len() as u64).to_be_bytes());
    input.extend_from_slice(event.as_bytes());
    input.extend_from_slice(&(path.len() as u64).to_be_bytes());
    input.extend_from_slice(path);
    let mut id = [0; 16];
    id.copy_from_slice(&sha256_digest(&input)[..16]);
    id
}

impl OneNode {
    /// Discover direct YAML children of an explicit workflow directory, select
    /// their declared trigger, and run them against ONE pinned canonical source.
    ///
    /// The operator MUST trust every selected script with host-user privileges.
    /// `event` is an operator-selected matching key, NOT proof of an admitted
    /// push, a webhook signature, or authorization to execute untrusted code.
    /// No remote listener, scheduler retry, or canonical check is introduced.
    /// Every discovered definition is compiled before the exclusive batch is
    /// reserved. Unsupported definitions refuse the entire dispatch preflight.
    ///
    /// Existing workflow attempt fences/journals own each execution. An occupied
    /// batch always refuses, including after a crash before the first child.
    /// `dispatch.json` lists exact child IDs for offline recovery/publication.
    pub async fn dispatch_trusted_workflows_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        event: &str,
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected: (RepositoryAuthorityHeadId, GitOid),
        limits: WorkflowLimits,
    ) -> Result<TrustedWorkflowDispatch, TrustedWorkflowFailure> {
        self.dispatch_trusted_workflows_with_artifacts_in(
            request,
            reference,
            directory,
            event,
            run_id,
            parent,
            read_prefixes,
            expected,
            limits,
            None,
        )
        .await
    }

    /// Dispatch with one explicit output contract and a cumulative artifact byte
    /// allowance shared by all selected workflows. Every selector is resolved
    /// before batch reservation; output custody precedes successful job evidence.
    pub async fn dispatch_trusted_workflows_with_artifacts_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        event: &str,
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected: (RepositoryAuthorityHeadId, GitOid),
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
    ) -> Result<TrustedWorkflowDispatch, TrustedWorkflowFailure> {
        self.dispatch_trusted_workflows_with_inputs_in(
            request,
            reference,
            directory,
            event,
            run_id,
            parent,
            read_prefixes,
            expected,
            limits,
            artifacts,
            &BTreeMap::new(),
        )
        .await
    }

    /// Bind manual parameters by exact workflow path before reserving a batch.
    /// Every supplied workflow must be discovered and selected; unknown names,
    /// duplicates, invalid values and missing required inputs refuse all work.
    /// Values are environment data, never script text or injected secrets.
    pub async fn dispatch_trusted_workflows_with_inputs_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        event: &str,
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected: (RepositoryAuthorityHeadId, GitOid),
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
        dispatch_inputs: &BTreeMap<Vec<u8>, Vec<(String, String)>>,
    ) -> Result<TrustedWorkflowDispatch, TrustedWorkflowFailure> {
        self.dispatch_workflows_with_parameters(
            request,
            reference,
            directory,
            event,
            run_id,
            parent,
            read_prefixes,
            expected,
            limits,
            artifacts,
            None,
            None,
            None::<fn() -> Result<(), TrustedWorkflowFailure>>,
            dispatch_inputs,
        )
        .await
    }

    // Only the canonical PR watcher supplies a target. Explicit local PR
    // dispatch has no authenticated target and refuses branch-filtered graphs.
    pub(super) async fn dispatch_trusted_workflows_with_trigger_branch_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        event: &str,
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected: impl Into<Snapshot>,
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
        pull_target: Option<&RefName>,
        path_basis: Option<PathBasis>,
        reserve: Option<impl FnOnce() -> Result<(), TrustedWorkflowFailure> + Send>,
    ) -> Result<TrustedWorkflowDispatch, TrustedWorkflowFailure> {
        self.dispatch_workflows_with_parameters(
            request,
            reference,
            directory,
            event,
            run_id,
            parent,
            read_prefixes,
            expected,
            limits,
            artifacts,
            pull_target,
            path_basis,
            reserve,
            &BTreeMap::new(),
        )
        .await
    }

    async fn dispatch_workflows_with_parameters(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        event: &str,
        run_id: [u8; 16],
        parent: &Path,
        read_prefixes: &[Vec<u8>],
        expected: impl Into<Snapshot>,
        limits: WorkflowLimits,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
        pull_target: Option<&RefName>,
        path_basis: Option<PathBasis>,
        reserve: Option<impl FnOnce() -> Result<(), TrustedWorkflowFailure> + Send>,
        dispatch_inputs: &DispatchInputs,
    ) -> Result<TrustedWorkflowDispatch, TrustedWorkflowFailure> {
        parameters::validate(directory, event, dispatch_inputs)?;
        let expected = expected.into();
        if !event_supported(event) {
            return Err(TrustedWorkflowFailure::InvalidInput(
                "unsupported dispatch event",
            ));
        }
        if event == "pull_request" && reference.as_bytes().starts_with(b"refs/tags/") {
            return Err(TrustedWorkflowFailure::InvalidInput(
                "pull_request dispatch requires a branch source",
            ));
        }
        limits
            .validate()
            .map_err(TrustedWorkflowFailure::Workflow)?;
        let paths = validate_inputs(directory, run_id, parent, read_prefixes)?;
        let started = Instant::now();
        let trigger_reference = match event {
            "push" => Some(reference),
            "pull_request" => pull_target,
            _ => None,
        };
        match self.object_format {
            Format::Sha1 => {
                self.dispatch_workflow_format::<Sha1>(
                    request,
                    reference,
                    directory,
                    event,
                    run_id,
                    parent,
                    paths,
                    expected,
                    limits,
                    started,
                    artifacts,
                    trigger_reference,
                    path_basis,
                    reserve,
                    dispatch_inputs,
                )
                .await
            }
            Format::Sha256 => {
                self.dispatch_workflow_format::<Sha256>(
                    request,
                    reference,
                    directory,
                    event,
                    run_id,
                    parent,
                    paths,
                    expected,
                    limits,
                    started,
                    artifacts,
                    trigger_reference,
                    path_basis,
                    reserve,
                    dispatch_inputs,
                )
                .await
            }
        }
    }

    async fn dispatch_workflow_format<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        directory: &[u8],
        event: &str,
        run_id: [u8; 16],
        parent: &Path,
        paths: Vec<TreePath>,
        expected: Snapshot,
        limits: WorkflowLimits,
        started: Instant,
        artifacts: Option<&TrustedWorkflowArtifactConfig>,
        trigger_reference: Option<&RefName>,
        path_basis: Option<PathBasis>,
        reserve: Option<impl FnOnce() -> Result<(), TrustedWorkflowFailure> + Send>,
        dispatch_inputs: &DispatchInputs,
    ) -> Result<TrustedWorkflowDispatch, TrustedWorkflowFailure> {
        let (reserve_before_discovery, reserve_after_preflight) =
            if expected.settle_definition_refusal {
                (None, reserve)
            } else {
                (reserve, None)
            };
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
        let observed = Mutex::new(None);
        let selected = self
            .with_workflow_snapshot_in::<A, _>(
                request,
                reference,
                &Default::default(),
                &mut capability,
                0,
                Some(expected.head),
                Some(expected.commit),
                expected.ancestor_of,
                SOURCE_LIMITS.max_entry_bytes,
                |base, source, capability, head, _, tag_tip| {
                    let result = (|| {
                        if !workspace_request_live(request)
                            || started.elapsed() >= limits.run_timeout
                        {
                            return Err(TrustedWorkflowFailure::InvalidInput(
                                "dispatch stopped before discovery",
                            ));
                        }
                        // A merge watch keeps its durable start fence before
                        // discovery. An ordinary watch reserves after preflight.
                        if let Some(reserve) = reserve_before_discovery {
                            reserve()?;
                        }
                        let manifest = Arc::new(
                            SparseManifest::build(base, source, capability, 0, SOURCE_LIMITS)
                                .map_err(|e| {
                                    TrustedWorkflowFailure::Source(NodeWorkspaceRefusal::Manifest(
                                        e,
                                    ))
                                })?,
                        );
                        let report = dispatch_at(
                            self,
                            request,
                            WorkflowInputs::Canonical(manifest),
                            capability,
                            head,
                            reference,
                            directory,
                            event,
                            run_id,
                            parent,
                            &declared,
                            limits,
                            started,
                            artifacts,
                            trigger_reference,
                            source,
                            path_basis,
                            tag_tip,
                            reserve_after_preflight,
                            expected.settle_definition_limit,
                            expected.watch_owns_completion,
                            dispatch_inputs,
                        )?;
                        if !expected.watch_owns_completion {
                            report.persist_report()?;
                        }
                        Ok(report)
                    })();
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
            .map_err(|_| TrustedWorkflowFailure::InvalidInput("dispatch result lock poisoned"))?;
        match (selected, observed) {
            (_, Some(Err(error))) => Err(error),
            (Ok(()) | Err(NodeWorkspaceRefusal::Cancelled { .. }), Some(Ok(report))) => Ok(report),
            (Err(error), Some(Ok(report))) => {
                let mut detail = format!(
                    "dispatch source finalization failed after execution: {error}; inspect saved reports, do not replay"
                );
                if expected.watch_owns_completion
                    && let Err(error) = report.persist_watch_reports()
                {
                    write!(detail, ". Report delivery also failed: {error}")
                        .expect("writing to a String cannot fail");
                }
                Err(TrustedWorkflowFailure::Journal {
                    directory: report.run_directory,
                    detail,
                })
            }
            (Err(error), None) => Err(TrustedWorkflowFailure::Source(error)),
            (Ok(()), None) => Err(TrustedWorkflowFailure::InvalidInput(
                "dispatch source consumer did not complete",
            )),
        }
    }
}

fn dispatch_at<A: GitHashAlgorithm>(
    node: &OneNode,
    request: &NodeRequestContext,
    inputs: WorkflowInputs<A>,
    capability: &TreeCapability,
    head: RepositoryAuthorityHeadId,
    reference: &RefName,
    directory: &[u8],
    event: &str,
    run_id: [u8; 16],
    parent: &Path,
    declared: &[Vec<u8>],
    limits: WorkflowLimits,
    started: Instant,
    artifacts: Option<&TrustedWorkflowArtifactConfig>,
    trigger_reference: Option<&RefName>,
    source: &crate::treefs_workspace::NodeTreeSource<'_>,
    path_basis: Option<PathBasis>,
    tag_tip: Option<GitOid>,
    reserve_after_preflight: Option<impl FnOnce() -> Result<(), TrustedWorkflowFailure>>,
    settle_definition_limit: bool,
    watch_owns_completion: bool,
    dispatch_inputs: &DispatchInputs,
) -> Result<TrustedWorkflowDispatch, TrustedWorkflowFailure> {
    let invalid = TrustedWorkflowFailure::InvalidInput;
    let live = || workspace_request_live(request) && started.elapsed() < limits.run_timeout;
    let mut entries = inputs
        .entries()
        .iter()
        .filter(|e| workflow_child(e.path().as_bytes(), directory))
        .collect::<Vec<_>>();
    let excess_definitions = match entries.len() {
        count if count <= MAX_WORKFLOWS => None,
        count if settle_definition_limit && reserve_after_preflight.is_some() => {
            // The authenticated source count is fixed for this event. Settle
            // it before compiling any prefix or preparing execution effects.
            entries.clear();
            Some(count)
        }
        _ => return Err(invalid("dispatch exceeds 32 workflow definitions")),
    };
    entries.sort_by(|a, b| a.path().as_bytes().cmp(b.path().as_bytes()));
    let (source_rcr, source_commit, source_tree, candidate) =
        inputs.coordinates(node.object_format)?;
    let mut definitions = Vec::new();
    let mut ids = BTreeSet::new();
    let (mut source_bytes, mut jobs, mut steps) = (0usize, 0usize, 0usize);
    let mut reference_filtered = false;
    let mut path_changes: Option<SourcePathChanges> = None;
    let mut definition_refusal = None;
    for entry in entries {
        if !live() {
            return Err(invalid("dispatch stopped during definition preflight"));
        }
        let compiled = match entry.kind() {
            SparseEntryKind::File { body, .. } => {
                source_bytes = source_bytes
                    .checked_add(body.len())
                    .filter(|n| *n <= MAX_WORKFLOW_BYTES)
                    .ok_or_else(|| invalid("dispatch workflow sources exceed 1 MiB"))?;
                std::str::from_utf8(body)
                    .map_err(|_| invalid("workflow is not UTF-8"))
                    .and_then(|source| {
                        WorkflowDefinition::compile(source)
                            .map_err(TrustedWorkflowFailure::Workflow)
                    })
            }
            // Git symlink text is a verified blob in the original source.
            // Retain its refusal without resolving the link or opening a job.
            SparseEntryKind::Symlink { .. } if reserve_after_preflight.is_some() => {
                Err(invalid(NON_REGULAR_DEFINITION))
            }
            _ => return Err(invalid(NON_REGULAR_DEFINITION)),
        };
        let plan = match compiled {
            Ok(plan) => plan,
            Err(error) if reserve_after_preflight.is_some() => {
                // Validation happens before any child or artifact session is
                // opened. Preserve the rejected definition and discard the
                // partially compiled plan so no earlier valid job can run.
                definition_refusal = Some((entry, error));
                definitions.clear();
                jobs = 0;
                reference_filtered = false;
                path_changes = None;
                break;
            }
            Err(error) => return Err(error),
        };
        reference_filtered |= plan.graph().triggers.iter().any(|trigger| {
            trigger.name == event
                && (trigger.branch_filter.is_some() || trigger.tag_filter.is_some())
        });
        if !(event == "push" && reference.as_bytes().starts_with(b"refs/tags/"))
            && plan
                .graph()
                .triggers
                .iter()
                .any(|t| t.name == event && t.path_filter.is_some())
            && path_changes.is_none()
        {
            let (before, mode, after) = path_basis.ok_or_else(|| invalid("path-filtered dispatch requires canonical event coordinates; use workflow watch"))?;
            path_changes = Some(
                crate::treefs_workspace::merge_prepare::changed_paths(
                    source,
                    before,
                    after.unwrap_or_else(|| {
                        inputs
                            .merge()
                            .map_or(source_commit, |merge| merge.source_tip)
                    }),
                    mode,
                )
                .map_err(|_| invalid("complete canonical changed-path comparison unavailable"))?,
            );
        }
        let selected = plan.graph().selects_event_with_paths(
            event, trigger_reference.map(RefName::as_bytes), path_changes.as_ref().map(|c| c.paths.as_slice()), &|| !live(),
        ).map_err(|error| match error {
            fgit_runner::workflow::TriggerSelectionError::MissingBranchReference =>
                invalid("filtered pull_request dispatch requires a canonical target; use workflow watch --pull-request"),
            fgit_runner::workflow::TriggerSelectionError::MissingPushReference =>
                invalid("filtered push dispatch requires a canonical branch or tag"),
            fgit_runner::workflow::TriggerSelectionError::ReferenceTooLong =>
                invalid("workflow trigger reference exceeds profile"),
            fgit_runner::workflow::TriggerSelectionError::MissingChangedPaths |
            fgit_runner::workflow::TriggerSelectionError::InvalidChangedPaths |
            fgit_runner::workflow::TriggerSelectionError::PathMatchBudget =>
                invalid("workflow changed-path evidence missing, invalid or over budget"),
            fgit_runner::workflow::TriggerSelectionError::Cancelled =>
                invalid("dispatch stopped during branch selection"),
        })?;
        let mut graph = sha256_digest(plan.graph().canonical_bytes().as_bytes());
        if selected {
            jobs += plan.graph().jobs.len();
            steps += plan
                .graph()
                .jobs
                .iter()
                .map(|job| job.steps.len())
                .sum::<usize>();
            if jobs > MAX_JOBS || steps > MAX_STEPS {
                return Err(invalid("dispatch aggregate job or step limit exceeded"));
            }
        }
        let path = entry.path().as_bytes().to_vec();
        let prepared = if selected {
            let supplied = dispatch_inputs.get(&path).map_or(&[][..], Vec::as_slice);
            match parameters::bind(plan, event, supplied) {
                Ok(bound) => {
                    graph = sha256_digest(bound.graph().canonical_bytes().as_bytes());
                    Some(bound)
                }
                Err(error) if reserve_after_preflight.is_some() => {
                    definition_refusal = Some((entry, error));
                    definitions.clear();
                    jobs = 0;
                    reference_filtered = false;
                    path_changes = None;
                    break;
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        if let Some(config) = artifacts {
            if let Some(bound) = &prepared {
                config.validate_workflow(&path, bound)?;
            } else if config.selected_workflows().any(|selected| selected == path) {
                return Err(invalid(
                    "artifact workflow is not selected by this dispatch event",
                ));
            }
        }
        let child = child_id(run_id, event, &path);
        if child == [0; 16] || !ids.insert(child) {
            return Err(invalid("dispatch child identity collision"));
        }
        definitions.push(Definition {
            path,
            blob: GitOid::from_hex(node.object_format, &hex(entry.source_oid().digest_bytes()))
                .map_err(|_| invalid("workflow blob identity width"))?,
            graph,
            run_id: child,
            selected,
            plan: prepared,
        });
    }
    let preflight_admitted = definition_refusal.is_none() && excess_definitions.is_none();
    if preflight_admitted
        && dispatch_inputs.keys().any(|path| {
            !definitions
                .iter()
                .any(|definition| definition.selected && &definition.path == path)
        })
    {
        return Err(invalid(
            "manual input selector names an absent or unselected workflow",
        ));
    }
    if preflight_admitted
        && artifacts.is_some_and(|config| {
            config
                .selected_workflows()
                .any(|path| !definitions.iter().any(|d| d.selected && d.path == path))
        })
    {
        return Err(invalid(
            "artifact selection names an absent dispatch workflow",
        ));
    }
    if inputs
        .payload_bytes()
        .checked_mul(jobs)
        .is_none_or(|n| n > MAX_REPLICATED_BYTES)
        || inputs
            .entries()
            .len()
            .checked_mul(jobs)
            .is_none_or(|n| n > MAX_REPLICATED_ENTRIES)
    {
        return Err(invalid(
            "dispatch aggregate workspace materialization exceeds profile",
        ));
    }
    if jobs != 0 {
        inputs
            .host_plan(capability)
            .map_err(TrustedWorkflowFailure::Host)?;
        if artifacts.is_some_and(|config| config.has_inputs())
            && inputs.entries().iter().any(|entry| {
                entry.path().components().next() == Some(b".fgit-artifacts".as_slice())
            })
        {
            return Err(invalid(
                "selected source overlaps the reserved artifact input namespace",
            ));
        }
    }
    let artifact_session = artifacts
        .filter(|_| preflight_admitted)
        .map(|config| artifacts::Session::open(node, config))
        .transpose()?;
    if let Some(session) = &artifact_session {
        session.restrict_input_materialization(
            inputs.payload_bytes() * jobs,
            inputs.entries().len() * jobs,
        );
    }
    let run_directory = parent.join(format!("dispatch-{}", hex(&run_id)));
    let prefixes = declared
        .iter()
        .map(|p| format!("\"{}\"", hex(p)))
        .collect::<Vec<_>>()
        .join(",");
    let mut identity = format!(
        concat!(
            "\"schema_version\":1,\"tenant_id\":\"{}\",\"repository_id\":\"{}\",\"repository_incarnation\":\"{}\",",
            "\"source_head\":\"{}\",\"source_rcr\":\"{}\",\"source_commit\":\"{}\",\"source_tree\":\"{}\",\"object_format\":\"{}\",",
            "\"source_ref_hex\":\"{}\",\"workflow_directory_hex\":\"{}\",\"read_prefixes_hex\":[{}],\"event\":\"{}\",",
            "\"trigger_provenance\":\"explicit_local_operator\",\"run_id\":\"{}\",\"run_directory_hex\":\"{}\",",
            "\"authoritative_check\":false,\"hostile_code_isolated\":false,\"published\":false,\"execution_retried\":false,",
            "\"run_timeout_ms\":{},\"total_output_bytes\":{}"
        ),
        node.tenant_id,
        node.repository_id(),
        node.repository_incarnation_id(),
        head,
        source_rcr,
        source_commit,
        source_tree,
        node.object_format.as_str(),
        hex(reference.as_bytes()),
        hex(directory),
        prefixes,
        event,
        hex(&run_id),
        hex(run_directory.as_os_str().as_bytes()),
        limits.run_timeout.as_millis(),
        limits.total_output_bytes,
    );
    if let Some(tip) = tag_tip {
        write!(identity, ",\"source_tag_tip\":\"{tip}\"").expect("writing to a String cannot fail");
    }
    if let Some(candidate) = candidate {
        write!(identity,
            ",\"input_kind\":\"unpublished_candidate\",\"executed_commit\":\"{}\",\"executed_tree\":\"{}\",\"candidate\":{{\"commit\":\"{}\",\"tree\":\"{}\",\"bundle_sha256\":\"{}\",\"admitted\":false}},\"merge\":{}",
            candidate.commit, candidate.tree, candidate.commit, candidate.tree,
            hex(&candidate.bundle_sha256),
            candidate::merge_json(inputs.merge(), inputs.merge_style())
        ).expect("writing to a String cannot fail");
    }
    if let Some(changes) = &path_changes {
        let profile = match path_basis {
            Some((_, ComparisonMode::Direct, _)) => "canonical-ref-difference-v1",
            Some((_, ComparisonMode::MergeBase, _)) => "unique-merge-base-v1",
            None => return Err(invalid("changed paths have no comparison basis")),
        };
        let mut bytes = b"frankengit/workflow-changed-paths/v1\0".to_vec();
        for path in &changes.paths {
            bytes.extend_from_slice(&(path.len() as u64).to_be_bytes());
            bytes.extend_from_slice(path);
        }
        let oid =
            |id: Option<GitOid>| id.map_or_else(|| "null".to_owned(), |id| format!("\"{id}\""));
        write!(identity,
            ",\"changed_paths\":{{\"profile\":\"{}\",\"requested_before\":{},\"compared_before\":{},\"after\":\"{}\",\"before_tree\":{},\"after_tree\":\"{}\",\"count\":{},\"sha256\":\"{}\",\"complete\":true}}",
            profile, oid(changes.requested_before), oid(changes.compared_before), changes.after,
            oid(changes.before_tree), changes.after_tree, changes.paths.len(), hex(&sha256_digest(&bytes))
        ).expect("writing to a String cannot fail");
    }
    if reference_filtered {
        let selected_ref = trigger_reference.ok_or_else(|| invalid("missing trigger reference"))?;
        write!(
            identity,
            ",\"trigger_ref_hex\":\"{}\"",
            hex(selected_ref.as_bytes())
        )
        .expect("writing to a String cannot fail");
    }

    if let Some(config) = artifacts {
        write!(identity, ",\"artifact_contract\":{}", config.to_json())
            .expect("writing to a String cannot fail");
    }
    let definition_stop = definition_refusal.map(|(entry, error)| {
        let code = match &error {
            TrustedWorkflowFailure::Workflow(WorkflowError::UnsupportedRunner(_)) => {
                "unsupported_runner"
            }
            TrustedWorkflowFailure::InvalidInput(NON_REGULAR_DEFINITION) => {
                WORKFLOW_DEFINITION_SYMLINK
            }
            TrustedWorkflowFailure::InvalidInput("workflow is not UTF-8") => "invalid_utf8",
            TrustedWorkflowFailure::InvalidInput(_) => "workflow_compile_refused",
            _ => "workflow_compile_refused",
        };
        let diagnostic = error.to_string().chars().take(256).collect::<String>();
        write!(
            identity,
            ",\"definition_refusal\":{{\"code\":\"{code}\",\"path_hex\":\"{}\",\"blob\":\"{}\",\"diagnostic_hex\":\"{}\"}}",
            hex(entry.path().as_bytes()),
            hex(entry.source_oid().digest_bytes()),
            hex(diagnostic.as_bytes())
        )
        .expect("writing to a String cannot fail");
        "definition_refused"
    });
    let stop_reason = if let Some(observed) = excess_definitions {
        write!(
            identity,
            ",\"dispatch_refusal\":{{\"code\":\"{WORKFLOW_DEFINITION_LIMIT}\",\"observed\":{observed},\"maximum\":{MAX_WORKFLOWS}}}"
        )
        .expect("writing to a String cannot fail");
        Some(WORKFLOW_DEFINITION_LIMIT)
    } else {
        definition_stop
    };
    let mut report = TrustedWorkflowDispatch {
        run_directory,
        identity,
        definitions,
        runs: Vec::new(),
        stop_reason,
    };
    if !live() {
        return Err(invalid("dispatch stopped before batch reservation"));
    }
    if let Some(reserve) = reserve_after_preflight {
        // The pinned snapshot supplied read-only preflight. Acquire event
        // custody before storing a dispatch plan or opening any child.
        reserve()?;
    }
    let metadata = fs::symlink_metadata(parent).map_err(|source| TrustedWorkflowFailure::Io {
        operation: "inspect dispatch parent",
        source,
    })?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(invalid(
            "dispatch parent must be a nonsymlink 0700 directory",
        ));
    }
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(&report.run_directory) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(TrustedWorkflowFailure::AttemptExists(report.run_directory));
        }
        Err(source) => {
            return Err(TrustedWorkflowFailure::Io {
                operation: "reserve dispatch batch",
                source,
            });
        }
    }
    let batch_directory = report.run_directory.clone();
    let failed = |detail| TrustedWorkflowFailure::Journal {
        directory: batch_directory.clone(),
        detail,
    };
    let root = File::open(&batch_directory).map_err(|e| failed(e.to_string()))?;
    write_new(
        &batch_directory.join("dispatch.json"),
        report.manifest_json().as_bytes(),
    )
    .and_then(|()| root.sync_all())
    .and_then(|()| File::open(parent)?.sync_all())
    .map_err(|e| {
        failed(format!(
            "dispatch plan durability failed before execution: {e}"
        ))
    })?;
    let execution: Result<(), String> = (|| {
        let mut remaining = limits.total_output_bytes;
        for definition in report.definitions.iter().filter(|d| d.selected) {
            if !live() {
                report.stop_reason = Some("request_stopped");
                break;
            }
            if remaining < 2 {
                report.stop_reason = Some("output_budget_exhausted");
                break;
            }
            let child_limits = WorkflowLimits {
                total_output_bytes: remaining,
                ..limits
            };
            let run = run_inputs(
                node,
                request,
                inputs.shared(),
                capability,
                head,
                reference,
                &definition.path,
                declared,
                definition.run_id,
                &batch_directory,
                child_limits,
                started,
                artifact_session.as_ref(),
                tag_tip,
                !watch_owns_completion,
                Some(definition.plan.as_ref().ok_or_else(||
                    "selected workflow lost its preflight plan".to_owned()
                )?.clone()),
            )
            .map_err(|error| {
                format!(
                    "dispatch child {} failed: {error}; retain the batch and inspect its child journals, do not replay",
                    hex(&definition.run_id),
                )
            })?;
            let captured = run
                .execution
                .jobs
                .iter()
                .flat_map(|job| &job.steps)
                .map(|step| step.observation.stdout.len() + step.observation.stderr.len())
                .sum::<usize>();
            report.stop_reason = stop_after(&run);
            report.runs.push(run);
            remaining = remaining.checked_sub(captured).ok_or_else(|| {
                "dispatch output accounting exceeded its budget; retain all children".to_owned()
            })?;
            if report.stop_reason.is_some() {
                break;
            }
        }
        Ok(())
    })();
    if let Err(mut detail) = execution {
        if watch_owns_completion && let Err(error) = report.persist_child_reports() {
            write!(detail, ". Child report delivery also failed: {error}")
                .expect("writing to a String cannot fail");
        }
        return Err(failed(detail));
    }
    Ok(report)
}

/// A job was killed by a signal or left processes behind. All of them were seen
/// to end, but the job did not end by itself, so no later workflow is started.
pub(super) const WORKFLOW_CONTAINMENT_FAILURE: &str = "workflow_containment_failure";

fn stop_after(run: &TrustedWorkflowRun) -> Option<&'static str> {
    if !run.settles() {
        return Some("containment_unproved");
    }
    if run.request_interrupted {
        return Some("request_stopped");
    }
    let jobs = &run.execution.jobs;
    // This precedes the outcomes: jobs that were not admitted afterwards are
    // recorded as cancelled, and would otherwise name a stop nobody requested.
    if jobs
        .iter()
        .flat_map(|job| &job.steps)
        .any(|step| step.observation.outcome == StepOutcome::ContainmentFailure)
    {
        return Some(WORKFLOW_CONTAINMENT_FAILURE);
    }
    jobs.iter()
        .find_map(|job| match job.outcome {
            JobOutcome::Refused => Some("workflow_refused"),
            JobOutcome::Cancelled => Some("request_stopped"),
            JobOutcome::TimedOut => Some("workflow_timed_out"),
            JobOutcome::OutputLimit => Some("workflow_output_limit"),
            JobOutcome::Succeeded | JobOutcome::Failed | JobOutcome::Skipped => None,
        })
        .or((!run.workspaces_closed).then_some(WORKFLOW_CONTAINMENT_FAILURE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_runner::workflow::{JobReport, StepObservation, StepReport, WorkerFailure};

    #[test]
    fn discovery_is_direct_lossless_and_has_no_prefix_aliases() {
        for name in [
            b".github/workflows/a.yml".as_slice(),
            b".github/workflows/\xff.yaml",
        ] {
            assert!(workflow_child(name, b".github/workflows"));
        }
        for name in [
            b".github/workflows-old/a.yml".as_slice(),
            b".github/workflows/sub/a.yml",
            b".github/workflows/a.yml.txt",
            b".github/workflows",
        ] {
            assert!(!workflow_child(name, b".github/workflows"));
        }
    }

    /// Only a run whose end was seen is recorded for good. A folder kept on
    /// purpose does not prevent that; an unseen end or an open folder that no
    /// step explains does, whatever else the report says.
    #[test]
    fn a_run_settles_only_when_the_end_of_every_job_was_seen() {
        let temp = super::super::tests::Temp::new();
        let job = |outcome, failure, step: Option<StepOutcome>| JobReport {
            id: "build".to_owned(),
            outcome,
            steps: step
                .map(|outcome| StepReport {
                    index: 0,
                    id: None,
                    outputs: None,
                    name: None,
                    script: super::super::tests::report(&temp).execution.source,
                    shell: None,
                    continue_on_error: false,
                    outcome_tolerated: false,
                    observation: StepObservation {
                        outcome,
                        exit_code: (outcome == StepOutcome::Succeeded).then_some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        elapsed_millis: 1,
                        output_complete: true,
                        retain_workspace: outcome != StepOutcome::Succeeded,
                    },
                })
                .into_iter()
                .collect(),
            failure,
            output_values: None,
        };
        let unseen = || Some(WorkerFailure::new("process-group cleanup unresolved", true));
        let good = || job(JobOutcome::Succeeded, None, Some(StepOutcome::Succeeded));
        let ended = || job(JobOutcome::TimedOut, None, Some(StepOutcome::TimedOut));
        let lost = || job(JobOutcome::Refused, unseen(), None);
        for (name, closed, interrupted, jobs, settles, reason) in [
            ("success", true, false, vec![good()], true, None),
            (
                "ended by force, folder kept",
                false,
                false,
                vec![ended()],
                true,
                Some("workflow_timed_out"),
            ),
            (
                "refused without a process",
                true,
                false,
                vec![job(
                    JobOutcome::Refused,
                    Some(WorkerFailure::new("no such folder", false)),
                    None,
                )],
                true,
                Some("workflow_refused"),
            ),
            (
                "end not seen",
                false,
                false,
                vec![lost()],
                false,
                Some("containment_unproved"),
            ),
            (
                "end not seen after a job that was ended by force",
                false,
                false,
                vec![ended(), lost()],
                false,
                Some("containment_unproved"),
            ),
            (
                "end not seen during a requested stop",
                false,
                true,
                vec![good(), lost()],
                false,
                Some("containment_unproved"),
            ),
            (
                "open folder that no step explains",
                false,
                false,
                vec![good()],
                false,
                Some("containment_unproved"),
            ),
        ] {
            let mut run = super::super::tests::report(&temp);
            run.workspaces_closed = closed;
            run.request_interrupted = interrupted;
            run.execution.jobs = jobs;
            assert_eq!(run.settles(), settles, "{name}");
            assert_eq!(stop_after(&run), reason, "{name}");
            assert_eq!(run.succeeded(), reason.is_none(), "{name}");
        }
    }

    #[test]
    fn dispatch_identity_binds_every_nonce_bit_event_and_raw_path() {
        let first = child_id([1; 16], "push", b"ci/a.yml");
        assert_eq!(first, child_id([1; 16], "push", b"ci/a.yml"));
        for index in 0..16 {
            let mut different = [1; 16];
            different[index] = 2;
            assert_ne!(first, child_id(different, "push", b"ci/a.yml"));
        }
        assert_ne!(first, child_id([1; 16], "workflow_dispatch", b"ci/a.yml"));
        assert_ne!(first, child_id([1; 16], "push", b"ci/b.yml"));
        assert_ne!(
            child_id([1; 16], "push", b"ci/\xff.yml"),
            child_id([1; 16], "push", b"ci/\xfe.yml")
        );
        assert_ne!(first, [0; 16]);
    }

    #[test]
    fn event_selection_uses_compiled_triggers_not_script_text() {
        let plan = WorkflowPlan::compile("name: dispatch-test\non: workflow_dispatch\njobs:\n  test:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: echo push\n").unwrap();
        assert!(!plan.graph().triggers.iter().any(|t| t.name == "push"));
        assert!(
            plan.graph()
                .triggers
                .iter()
                .any(|t| t.name == "workflow_dispatch")
        );
        assert!(event_supported("push") && event_supported("workflow_dispatch"));
        assert!(event_supported("pull_request"));
        for event in ["", "pull_request_target", "schedule", "Push", "push\n"] {
            assert!(!event_supported(event));
        }
    }
}
