//! Explicit output custody for the trusted local script profile.
//! Stored bytes and provenance do not grant a BuildInputCapsule cache hit or a
//! canonical check. The producing attempt must still close and publish normally.

use super::{
    BTreeSet, DirBuilderExt, File, GitHashAlgorithm, MAX_REPLICATED_BYTES, MAX_REPLICATED_ENTRIES,
    OneNode, OpenOptions, OpenOptionsExt, OsStrExt, Path, PathBuf, SOURCE_LIMITS, SparseWorkspace,
    SparseWorkspacePlan, TreePath, TrustedWorkflowFailure, TrustedWorkflowRun, WorkerFailure,
    WorkflowJob, WorkflowPlan, Write, fs, hex,
};
use super::{
    GitOid, RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryId, RepositoryIncarnationId,
    TenantId,
};
#[cfg(test)]
use super::{StepObservation, WorkflowLimits, WorkflowReport};
use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_object_fabric::artifact::storage::{ArtifactOperation, ArtifactScope, LocalArtifactStore};
use fgit_object_fabric::artifact::{
    ArtifactIdentity, ArtifactPayloadKind, MediaType, RetentionProfile,
};
use fgit_runner::output_store::{
    OutputStoreLimits, OutputStorePin, OutputStoreRefusal, RetainedOutputExecution,
};
use fgit_runner::workflow::JobOutcome;
use fgit_runner::{BuildInputCapsule, Commitment};
use fgit_treefs::FileMode;
use fgit_types::{Digest, DigestBytes};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;
mod inputs;
mod logs;
mod output_custody;
mod retained;
pub use inputs::{
    DEFAULT_ARTIFACT_INPUT_TOTAL_BYTES, TrustedWorkflowArtifactInput,
    TrustedWorkflowArtifactInputReceipt, TrustedWorkflowJobArtifactInputs,
};
pub use logs::{TrustedWorkflowJobLogs, TrustedWorkflowLogStream, TrustedWorkflowStepLog};
pub(super) use output_custody::JobMeasuredUsage;
pub use output_custody::{
    active_trusted_shell_reuse_policy, open_output_store_custody, output_store_directory,
    output_store_scope, read_output_store_pin,
};
pub use retained::{
    TrustedWorkflowRetainedArtifactInput, TrustedWorkflowRetainedArtifactProvenance,
};

/// Filesystem namespace selected with fg artifact inspect/export --trust-domain.
pub use crate::TRUSTED_WORKFLOW_ARTIFACT_TRUST;
pub const DEFAULT_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_ARTIFACT_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARTIFACT_TOTAL_BYTES: usize = 512 * 1024 * 1024;
const MAX_SELECTIONS: usize = 64;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// An exact workflow, expanded job ID and regular output path, never a glob.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct TrustedWorkflowArtifactSelection {
    workflow: TreePath,
    job: String,
    output: TreePath,
}
impl TrustedWorkflowArtifactSelection {
    pub fn new(workflow: &[u8], job: &str, output: &[u8]) -> Result<Self, &'static str> {
        if job.is_empty()
            || job.len() > 256
            || !job
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err("artifact job must be a 1..256-byte ASCII identifier");
        }
        let parse = |bytes: &[u8]| {
            if bytes.len() > 4096 {
                return Err("artifact path exceeds 4096 bytes");
            }
            TreePath::parse_default(bytes).map_err(|_| "invalid artifact path")
        };
        let workflow = parse(workflow)?;
        let output = parse(output)?;
        if output.as_bytes() == b".fgit-host-receipt" {
            return Err("workspace ownership marker is not an artifact");
        }
        Ok(Self {
            workflow,
            job: job.to_owned(),
            output,
        })
    }
    #[must_use]
    pub fn workflow_path(&self) -> &[u8] {
        self.workflow.as_bytes()
    }
    #[must_use]
    pub fn job_id(&self) -> &str {
        &self.job
    }
    #[must_use]
    pub fn output_path(&self) -> &[u8] {
        self.output.as_bytes()
    }
}

/// Operator-owned output contract. Construction is bounded and performs no I/O.
/// The root and its ancestors must be protected by the trusted local owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedWorkflowArtifactConfig {
    root: PathBuf,
    trust_domain: String,
    selections: Vec<TrustedWorkflowArtifactSelection>,
    maximum_bytes: usize,
    total_bytes: usize,
    capture_logs: bool,
    inputs: Vec<TrustedWorkflowArtifactInput>,
    retained_inputs: Vec<TrustedWorkflowRetainedArtifactInput>,
    input_total_bytes: usize,
    output_store_max_entries: Option<usize>,
}
impl TrustedWorkflowArtifactConfig {
    pub fn new(
        root: PathBuf,
        selections: Vec<TrustedWorkflowArtifactSelection>,
        maximum_bytes: usize,
        total_bytes: usize,
    ) -> Result<Self, &'static str> {
        Self::build(root, selections, maximum_bytes, total_bytes, false, false)
    }

    /// Retain bounded stdout/stderr observations as well as selected outputs.
    /// Empty output selections explicitly request logs only. Log bytes are raw,
    /// possibly incomplete process output and never authorize a successful check.
    pub fn new_with_logs(
        root: PathBuf,
        selections: Vec<TrustedWorkflowArtifactSelection>,
        maximum_bytes: usize,
        total_bytes: usize,
    ) -> Result<Self, &'static str> {
        Self::build(root, selections, maximum_bytes, total_bytes, true, false)
    }

    fn build(
        root: PathBuf,
        mut selections: Vec<TrustedWorkflowArtifactSelection>,
        maximum_bytes: usize,
        total_bytes: usize,
        capture_logs: bool,
        retained_inputs: bool,
    ) -> Result<Self, &'static str> {
        if !root.is_absolute() || root.as_os_str().as_bytes().len() > 4096 {
            return Err("artifact root must be an absolute bounded private directory");
        }
        if (selections.is_empty() && !capture_logs && !retained_inputs)
            || selections.len() > MAX_SELECTIONS
            || maximum_bytes == 0
            || maximum_bytes > MAX_ARTIFACT_BYTES
            || total_bytes == 0
            || total_bytes > MAX_ARTIFACT_TOTAL_BYTES
        {
            return Err("artifact contract exceeds its file, byte or selection envelope");
        }
        let path_bytes = selections.iter().try_fold(0usize, |n, s| {
            n.checked_add(s.workflow.as_bytes().len())?
                .checked_add(s.output.as_bytes().len())
        });
        if path_bytes.is_none_or(|n| n > 64 * 1024) {
            return Err("artifact selection paths exceed 64 KiB");
        }
        selections.sort();
        if selections.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("artifact selections must be distinct");
        }
        Ok(Self {
            root,
            trust_domain: TRUSTED_WORKFLOW_ARTIFACT_TRUST.to_owned(),
            selections,
            maximum_bytes,
            total_bytes,
            capture_logs,
            inputs: Vec::new(),
            retained_inputs: Vec::new(),
            input_total_bytes: DEFAULT_ARTIFACT_INPUT_TOTAL_BYTES,
            output_store_max_entries: None,
        })
    }
    /// Selects an explicit isolated trust domain (e.g., fork vs trusted branch)
    /// partitioning both `LocalArtifactStore` and `fgit_runner::output_store`.
    pub fn with_trust_domain(
        mut self,
        trust_domain: impl Into<String>,
    ) -> Result<Self, &'static str> {
        let trust_domain = trust_domain.into();
        output_custody::validate_trust_domain(&trust_domain)?;
        self.trust_domain = trust_domain;
        Ok(self)
    }
    /// Sets the per-segment entry ceiling (`1..=16_384`) before the output
    /// store rotates to a chained archive segment.
    pub fn with_output_store_max_entries(
        mut self,
        max_entries: usize,
    ) -> Result<Self, &'static str> {
        if !(1..=16_384).contains(&max_entries) {
            return Err("output store max entries must be in 1..=16384");
        }
        self.output_store_max_entries = Some(max_entries);
        Ok(self)
    }
    #[must_use]
    pub const fn output_store_max_entries(&self) -> Option<usize> {
        self.output_store_max_entries
    }
    pub(super) fn output_store_limits(&self) -> OutputStoreLimits {
        let mut limits = OutputStoreLimits::default();
        if let Some(entries) = self.output_store_max_entries {
            limits.entries = entries;
            limits.records = limits.records.max(entries);
        }
        limits
    }
    /// Searches the active output store segment and any chained archived
    /// segments for a retained execution matching `receipt_digest`.
    pub fn find_retained_execution_by_receipt_digest(
        artifact_root: &Path,
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
        trust_domain: &str,
        receipt_digest: Digest,
        live: &dyn Fn() -> bool,
    ) -> Result<Option<RetainedOutputExecution>, OutputStoreRefusal> {
        output_custody::find_retained_execution_by_receipt_digest(
            artifact_root,
            tenant,
            repository,
            incarnation,
            trust_domain,
            receipt_digest,
            live,
        )
    }
    /// Moves a damaged output store directory aside to a sibling
    /// `.quarantined-*` directory beneath `artifact_root` without deleting any
    /// files or altering retained artifacts, allowing subsequent runs to start
    /// a fresh active journal.
    pub fn quarantine_damaged_output_store(
        artifact_root: &Path,
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
        trust_domain: &str,
    ) -> Result<Option<PathBuf>, String> {
        output_custody::quarantine_damaged_output_store(
            artifact_root,
            tenant,
            repository,
            incarnation,
            trust_domain,
        )
    }
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
    #[must_use]
    pub fn selections(&self) -> &[TrustedWorkflowArtifactSelection] {
        &self.selections
    }
    #[must_use]
    pub const fn maximum_bytes(&self) -> usize {
        self.maximum_bytes
    }
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }
    #[must_use]
    pub const fn capture_logs(&self) -> bool {
        self.capture_logs
    }

    pub(super) fn to_json(&self) -> String {
        let selections = self.selections.iter().map(|s| format!(
            "{{\"workflow_path_hex\":\"{}\",\"job_id_hex\":\"{}\",\"output_path_hex\":\"{}\"}}",
            hex(s.workflow_path()), hex(s.job.as_bytes()), hex(s.output_path()),
        )).collect::<Vec<_>>().join(",");
        let mut json = format!(
            "{{\"schema_version\":1,\"root_hex\":\"{}\",\"trust_domain\":\"{}\",\"maximum_file_bytes\":{},\"total_payload_bytes\":{},\"retention_ttl_seconds\":86400,\"selections\":[{}]}}",
            hex(self.root.as_os_str().as_bytes()),
            self.trust_domain,
            self.maximum_bytes,
            self.total_bytes,
            selections,
        );
        if !self.inputs.is_empty() {
            json.pop();
            write!(json, ",\"input_delivery\":{}}}", self.inputs_json())
                .expect("writing to a String cannot fail");
        }
        if !self.retained_inputs.is_empty() {
            json.pop();
            write!(
                json,
                ",\"retained_input_delivery\":{}}}",
                self.retained_inputs_json()
            )
            .expect("writing to a String cannot fail");
        }
        if self.capture_logs {
            json.pop();
            json.push_str(
                ",\"log_capture\":{\"schema_version\":1,\"streams\":[\"stdout\",\"stderr\"]}}",
            );
        }
        if let Some(entries) = self.output_store_max_entries {
            json.pop();
            write!(json, ",\"output_store_max_entries\":{entries}}}")
                .expect("writing to a String cannot fail");
        }
        json
    }

    pub(super) fn validate_workflow(
        &self,
        path: &[u8],
        plan: &WorkflowPlan,
    ) -> Result<(), TrustedWorkflowFailure> {
        if self
            .selections
            .iter()
            .filter(|s| s.workflow_path() == path)
            .any(|s| !plan.graph().jobs.iter().any(|job| job.id == s.job))
        {
            return Err(TrustedWorkflowFailure::InvalidInput(
                "artifact selection names an absent expanded workflow job",
            ));
        }
        self.validate_inputs(path, plan)?;
        self.validate_retained_inputs(path, plan)?;
        Ok(())
    }

    pub(super) const fn has_inputs(&self) -> bool {
        !self.inputs.is_empty() || !self.retained_inputs.is_empty()
    }

    pub(super) fn selected_workflows(&self) -> impl Iterator<Item = &[u8]> {
        self.selections
            .iter()
            .map(|selection| selection.workflow_path())
            .chain(self.inputs.iter().map(|input| input.workflow_path()))
            .chain(
                self.retained_inputs
                    .iter()
                    .map(|input| input.workflow_path()),
            )
    }
}

/// Cumulative capture and input allowances, shared by every dispatch child.
pub(super) struct Session<'a> {
    pub(super) config: &'a TrustedWorkflowArtifactConfig,
    store: LocalArtifactStore,
    remaining: Cell<usize>,
    input_remaining: Cell<usize>,
    input_materialization_remaining: Cell<usize>,
    input_entry_remaining: Cell<usize>,
}
impl<'a> Session<'a> {
    pub(super) fn open(
        node: &OneNode,
        config: &'a TrustedWorkflowArtifactConfig,
    ) -> Result<Self, TrustedWorkflowFailure> {
        let scope = ArtifactScope::new(
            node.tenant_id,
            node.repository_id(),
            node.repository_incarnation_id(),
            config.trust_domain(),
        )
        .map_err(TrustedWorkflowFailure::Artifacts)?;
        let store = LocalArtifactStore::open(&config.root, scope)
            .map_err(TrustedWorkflowFailure::Artifacts)?;
        Ok(Self {
            config,
            store,
            remaining: Cell::new(config.total_bytes),
            input_remaining: Cell::new(config.input_total_bytes),
            input_materialization_remaining: Cell::new(MAX_REPLICATED_BYTES),
            input_entry_remaining: Cell::new(MAX_REPLICATED_ENTRIES),
        })
    }

    /// Preflight reserves all potential source replicas before delivery. The
    /// dispatch installs its whole-batch ceiling before any child; later child
    /// preflights may only tighten it, never replenish a spent allowance.
    pub(super) fn restrict_input_materialization(
        &self,
        source_bytes: usize,
        source_entries: usize,
    ) {
        if !self.config.has_inputs() {
            return;
        }
        self.input_materialization_remaining.set(
            self.input_materialization_remaining
                .get()
                .min(MAX_REPLICATED_BYTES.saturating_sub(source_bytes)),
        );
        self.input_entry_remaining.set(
            self.input_entry_remaining
                .get()
                .min(MAX_REPLICATED_ENTRIES.saturating_sub(source_entries)),
        );
    }

    fn charge_input(&self, bytes: usize) -> Result<(), String> {
        let delivery = self
            .input_remaining
            .get()
            .checked_sub(bytes)
            .ok_or_else(|| "aggregate artifact input delivery limit exceeded".to_owned())?;
        let materialization = self
            .input_materialization_remaining
            .get()
            .checked_sub(bytes)
            .ok_or_else(|| {
                "aggregate source-plus-artifact materialization limit exceeded".to_owned()
            })?;
        let entries = self
            .input_entry_remaining
            .get()
            .checked_sub(1)
            .ok_or_else(|| "aggregate source-plus-artifact entry limit exceeded".to_owned())?;
        self.input_remaining.set(delivery);
        self.input_materialization_remaining.set(materialization);
        self.input_entry_remaining.set(entries);
        Ok(())
    }

    fn charge(&self, bytes: usize) -> Result<(), String> {
        let remaining = self
            .remaining
            .get()
            .checked_sub(bytes)
            .ok_or_else(|| "aggregate artifact payload limit exceeded".to_owned())?;
        self.remaining.set(remaining);
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct TrustedWorkflowArtifactOutput {
    pub path: Vec<u8>,
    pub artifact_id: Digest,
    pub payload_sha256: Digest,
    pub payload_bytes: usize,
    pub executable: bool,
}
impl TrustedWorkflowArtifactOutput {
    fn to_json(&self) -> String {
        format!(
            "{{\"path_hex\":\"{}\",\"artifact_id_sha256\":\"{}\",\"payload_sha256\":\"{}\",\"payload_bytes\":{},\"executable\":{}}}",
            hex(&self.path),
            digest_hex(self.artifact_id),
            digest_hex(self.payload_sha256),
            self.payload_bytes,
            self.executable,
        )
    }
}

/// A durable provenance manifest for one producing attempt/job, not a check.
#[derive(Clone, Debug)]
pub struct TrustedWorkflowJobArtifacts {
    pub job_id: String,
    pub manifest_id: Digest,
    pub build_input_capsule_id: Digest,
    pub check_receipt_id: Digest,
    pub output_store_pin: Option<OutputStorePin>,
    pub output_store_omitted_reason: Option<String>,
    pub outputs: Vec<TrustedWorkflowArtifactOutput>,
}
impl TrustedWorkflowJobArtifacts {
    pub(super) fn to_json(&self) -> String {
        let mut json = format!(
            "{{\"job_id_hex\":\"{}\",\"manifest_id_sha256\":\"{}\",\"outputs\":[{}]}}",
            hex(self.job_id.as_bytes()),
            digest_hex(self.manifest_id),
            self.outputs
                .iter()
                .map(TrustedWorkflowArtifactOutput::to_json)
                .collect::<Vec<_>>()
                .join(","),
        );
        append_output_store_omission(&mut json, self.output_store_omitted_reason.as_deref());
        json
    }
}

pub(super) struct Collector<'a> {
    session: &'a Session<'a>,
    output_store: output_custody::RunOutputStoreSession,
    source_head: RepositoryAuthorityHeadId,
    source_rcr_id: RepositoryCommitId,
    source_commit: GitOid,
    executed_commit: GitOid,
    executed_tree: GitOid,
    workflow_blob: GitOid,
    run_id: [u8; 16],
    contract_json: String,
    producer: String,
    attempt_sha256: [u8; 32],
    workflow_source: String,
    workflow_source_commitment: Commitment,
    workflow_graph: String,
    workflow_graph_commitment: Commitment,
    workflow: Vec<u8>,
    source_rcr: Option<Digest>,
    object_format: fgit_types::GitHashAlgorithm,
    pub(super) jobs: Vec<TrustedWorkflowJobArtifacts>,
    pub(super) logs: Vec<TrustedWorkflowJobLogs>,
    pub(super) inputs: Vec<TrustedWorkflowJobArtifactInputs>,
    job_capsules: BTreeMap<String, BuildInputCapsule>,
    completed: BTreeMap<String, fgit_runner::workflow::JobOutcome>,
}
impl<'a> Collector<'a> {
    pub(super) fn new(session: &'a Session<'a>, report: &TrustedWorkflowRun) -> Self {
        let source = report.source_rcr.as_internal_object_id();
        // The current local payload codec only accepts SHA-256 optional IDs.
        // Never relabel another algorithm's bytes. The complete qualified RCR
        // always remains in the immutable producer manifest, including its codec.
        let source_rcr = (source.algorithm() == DigestAlgorithm::Sha256.id()
            && source.digest().as_bytes().len() == 32)
            .then(|| Digest::new(source.algorithm(), *source.digest()));
        let output_store = output_custody::RunOutputStoreSession::new(
            session.config.root().to_path_buf(),
            report.tenant,
            report.repository,
            report.incarnation,
            session.config.trust_domain().to_owned(),
            session.config.output_store_limits(),
        );
        Self {
            session,
            output_store,
            source_head: report.source_head,
            source_rcr_id: report.source_rcr,
            source_commit: report.source_commit,
            executed_commit: report.executed_commit(),
            executed_tree: report.executed_tree(),
            workflow_blob: report.workflow_blob,
            run_id: report.run_id,
            contract_json: session.config.to_json(),
            producer: report.identity_json(),
            attempt_sha256: sha256_digest(report.attempt_marker().as_bytes()),
            workflow_source: hex(report.execution.source.digest().bytes().as_bytes()),
            workflow_source_commitment: report.execution.source,
            workflow_graph: hex(report.execution.graph.digest().bytes().as_bytes()),
            workflow_graph_commitment: report.execution.graph,
            workflow: report.workflow_path.clone(),
            source_rcr,
            object_format: report.source_commit.algorithm(),
            jobs: Vec::new(),
            logs: Vec::new(),
            inputs: Vec::new(),
            job_capsules: BTreeMap::new(),
            completed: BTreeMap::new(),
        }
    }

    fn capsule_context(&self) -> output_custody::JobCapsuleContext<'_> {
        output_custody::JobCapsuleContext {
            source_head: self.source_head,
            source_rcr: self.source_rcr_id,
            source_commit: self.source_commit,
            executed_commit: self.executed_commit,
            executed_tree: self.executed_tree,
            workflow_blob: self.workflow_blob,
            workflow_path: &self.workflow,
            workflow_source: self.workflow_source_commitment,
            workflow_graph: self.workflow_graph_commitment,
            object_format: self.object_format,
            trust_domain: self.session.config.trust_domain(),
            artifact_contract_json: &self.contract_json,
        }
    }

    /// Computes and binds the canonical [`BuildInputCapsule`] at workflow job
    /// launch BEFORE executing steps.
    pub(super) fn prepare_job_capsule(
        &mut self,
        job: &WorkflowJob,
        job_inputs: Option<&TrustedWorkflowJobArtifactInputs>,
    ) -> Result<(), WorkerFailure> {
        let capsule = output_custody::build_job_capsule(
            &self.capsule_context(),
            &job.id,
            Some(job),
            None,
            job_inputs,
        )
        .map_err(|detail| WorkerFailure::new(format!("build input capsule: {detail}"), false))?;
        self.job_capsules.insert(job.id.clone(), capsule);
        Ok(())
    }

    pub(super) fn capsule_for_job(
        &self,
        job_id: &str,
        report: Option<&fgit_runner::workflow::JobReport>,
    ) -> Result<BuildInputCapsule, String> {
        if let Some(existing) = self.job_capsules.get(job_id) {
            return Ok(existing.clone());
        }
        let job_inputs = self.inputs.iter().find(|inputs| inputs.job_id == job_id);
        output_custody::build_job_capsule(&self.capsule_context(), job_id, None, report, job_inputs)
    }

    pub(super) fn record_output_store_receipt(
        &mut self,
        index: usize,
        job_id: &str,
        capsule: &BuildInputCapsule,
        receipt: &fgit_runner::CheckReceipt,
        live: &dyn Fn() -> bool,
    ) -> Result<(Option<OutputStorePin>, Option<String>), String> {
        match self
            .output_store
            .record(self.run_id, index, job_id, capsule, receipt, live)?
        {
            output_custody::OutputStoreRecordOutcome::Recorded(pin) => Ok((Some(pin), None)),
            output_custody::OutputStoreRecordOutcome::Omitted { reason } => {
                Ok((None, Some(reason)))
            }
        }
    }

    /// Persists an immutable, tamper-checked [`CheckReceipt`] sidecar without
    /// admitting non-cacheable observations (failed/cancelled/timed-out runs or
    /// companion log receipts) into [`FileOutputStore`] cache state.
    pub(super) fn record_receipt_sidecar(
        &mut self,
        index: usize,
        capsule: &BuildInputCapsule,
        receipt: &fgit_runner::CheckReceipt,
        live: &dyn Fn() -> bool,
    ) -> Result<Option<String>, String> {
        self.output_store
            .record_receipt_sidecar(self.run_id, index, capsule, receipt, live)
    }

    pub(super) fn selects(&self, job: &str) -> bool {
        self.session
            .config
            .selections
            .iter()
            .any(|s| s.workflow_path() == self.workflow && s.job == job)
    }

    pub(super) fn capture<A: GitHashAlgorithm>(
        &mut self,
        workspace: &SparseWorkspace<A>,
        index: usize,
        job: &str,
        outcome: JobOutcome,
        measured: &JobMeasuredUsage,
        root: &File,
        directory: &Path,
        stages: &mut Vec<PathBuf>,
        live: &dyn Fn() -> bool,
    ) -> Result<(), WorkerFailure> {
        self.capture_inner(
            workspace, index, job, outcome, measured, root, directory, stages, live,
        )
        .map_err(|detail| WorkerFailure::new(format!("artifact custody: {detail}"), false))
    }

    fn capture_inner<A: GitHashAlgorithm>(
        &mut self,
        workspace: &SparseWorkspace<A>,
        index: usize,
        job: &str,
        outcome: JobOutcome,
        measured: &JobMeasuredUsage,
        root: &File,
        directory: &Path,
        stages: &mut Vec<PathBuf>,
        live: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        let selected = self
            .session
            .config
            .selections
            .iter()
            .filter(|s| s.workflow_path() == self.workflow && s.job == job)
            .collect::<Vec<_>>();
        if selected.is_empty() {
            return Ok(());
        }
        if self.jobs.iter().any(|saved| saved.job_id == job) {
            return Err("job outputs were already captured; replay refused".into());
        }
        let op = ArtifactOperation::new(
            self.session.config.maximum_bytes.max(MAX_MANIFEST_BYTES) as u64,
            Duration::from_secs(3600),
            live,
        )
        .map_err(|e| e.to_string())?;
        // 1. Read, validate, and budget-charge every selected output before
        //    minting the runner CheckReceipt or publishing any custody record.
        let mut captured_files = Vec::with_capacity(selected.len());
        for selection in selected {
            let maximum = self
                .session
                .config
                .maximum_bytes
                .min(self.session.remaining.get());
            let (body, mode) = workspace
                .read_artifact_output(&selection.output, maximum, &|_| !live())
                .map_err(|e| e.to_string())?
                .ok_or_else(|| {
                    format!(
                        "selected output is missing: {}",
                        hex(selection.output_path())
                    )
                })?;
            self.session.charge(body.len())?;
            let payload_sha256 = digest(&body);
            captured_files.push((selection, body, mode, payload_sha256));
        }
        // 2. Bind canonical BuildInputCapsule & runner CheckReceipt before
        //    storing ArtifactIdentities so every payload carries real provenance.
        let capsule = self.capsule_for_job(job, None)?;
        let bindings: Vec<(&[u8], Digest)> = captured_files
            .iter()
            .map(|(selection, _, _, payload_sha256)| (selection.output_path(), *payload_sha256))
            .collect();
        let mut output_root_bytes = Vec::new();
        output_root_bytes.extend_from_slice(capsule.id().commitment().digest().bytes().as_bytes());
        output_root_bytes.extend_from_slice(job.as_bytes());
        for (slot_path, payload_sha256) in &bindings {
            output_root_bytes.push(0);
            output_root_bytes.extend_from_slice(slot_path);
            output_root_bytes.push(0);
            output_root_bytes.extend_from_slice(payload_sha256.bytes().as_bytes());
        }
        let check_receipt = output_custody::emit_check_receipt(
            &capsule,
            self.session.config.trust_domain(),
            &output_custody::JobReceiptObservation {
                job_index: index,
                outcome,
                output_bindings: &bindings,
                elapsed_millis: measured.elapsed_millis,
                cpu_micros: measured.cpu_micros,
                peak_rss_bytes: measured.peak_rss_bytes,
                processes_reaped: measured.steps_executed,
                log_root_bytes: &output_root_bytes,
            },
        )?;
        let build_input_capsule_id = capsule.id().commitment().digest();
        let check_receipt_id = output_custody::check_receipt_digest(&check_receipt);

        let mut outputs = Vec::with_capacity(captured_files.len());
        for (number, (selection, body, mode, _)) in captured_files.into_iter().enumerate() {
            let identity = self.identity(
                &body,
                ArtifactPayloadKind::CiArtifact,
                "application/octet-stream",
                Some(build_input_capsule_id),
                Some(check_receipt_id),
            );
            self.store_payload(
                directory,
                &format!("job-{index:03}-artifact-{number:03}.pending"),
                &body,
                &identity,
                stages,
                &op,
                live,
            )?;
            outputs.push(TrustedWorkflowArtifactOutput {
                path: selection.output_path().to_vec(),
                artifact_id: *identity.artifact_id(),
                payload_sha256: *identity.payload_digest(),
                payload_bytes: body.len(),
                executable: mode == FileMode::Executable,
            });
        }
        let manifest = self.manifest(job, build_input_capsule_id, check_receipt_id, &outputs);
        if manifest.len() > MAX_MANIFEST_BYTES {
            return Err("artifact provenance manifest exceeds 1 MiB".into());
        }
        let identity = self.identity(
            manifest.as_bytes(),
            ArtifactPayloadKind::Provenance,
            "application/json",
            Some(build_input_capsule_id),
            Some(check_receipt_id),
        );
        self.store_payload(
            directory,
            &format!("job-{index:03}-provenance.pending"),
            manifest.as_bytes(),
            &identity,
            stages,
            &op,
            live,
        )?;
        // 3. Persist the canonical BuildInputCapsule + CheckReceipt durably in
        //    fgit_runner::output_store::FileOutputStore (root-last, trust-scoped)
        //    ONLY for successful jobs (matching logs.rs). For failed/cancelled/
        //    timed-out jobs, persist the honest CheckReceipt as an immutable
        //    content-addressed sidecar so `fg artifact inspect` shows the real
        //    terminal outcome and measurements without polluting reuse state.
        let (output_store_pin, output_store_omitted_reason) = if outcome == JobOutcome::Succeeded {
            self.record_output_store_receipt(index, job, &capsule, &check_receipt, live)?
        } else {
            let omitted = self.record_receipt_sidecar(index, &capsule, &check_receipt, live)?;
            (None, omitted)
        };
        let saved = TrustedWorkflowJobArtifacts {
            job_id: job.to_owned(),
            manifest_id: *identity.artifact_id(),
            build_input_capsule_id,
            check_receipt_id,
            output_store_pin,
            output_store_omitted_reason,
            outputs,
        };
        let mut receipt = format!(
            "{{\"type\":\"trusted_workflow_artifact_receipt\",\"manifest_id_sha256\":\"{}\",\"manifest\":{}}}",
            digest_hex(saved.manifest_id),
            manifest,
        );
        append_output_store_omission(&mut receipt, saved.output_store_omitted_reason.as_deref());
        if !live() {
            return Err("request stopped before artifact receipt publication".into());
        }
        let pending = format!(".job-{index:03}-artifacts.pending");
        stage_bytes(directory, &pending, receipt.as_bytes(), stages, live)?;
        fs::hard_link(
            directory.join(&pending),
            directory.join(format!("job-{index:03}-artifacts.json")),
        )
        .and_then(|()| root.sync_all())
        .map_err(|e| format!("artifact receipt durability: {e}"))?;
        remove_stage(stages)?;
        root.sync_all()
            .map_err(|e| format!("artifact receipt cleanup durability: {e}"))?;
        // This immutable local manifest and the verified payload roots precede
        // the durable successful job observation. A lost response never replays.
        self.jobs.push(saved);
        Ok(())
    }

    fn manifest(
        &self,
        job: &str,
        build_input_capsule_id: Digest,
        check_receipt_id: Digest,
        outputs: &[TrustedWorkflowArtifactOutput],
    ) -> String {
        let mut manifest = format!(
            "{{\"type\":\"trusted_workflow_artifact_provenance\",\"schema_version\":1,\"producer\":{{{}}},\"attempt_sha256\":\"{}\",\"workflow_source_sha256\":\"{}\",\"workflow_graph_sha256\":\"{}\",\"job_id_hex\":\"{}\",\"build_input_capsule_id\":\"{}\",\"check_receipt_id\":\"{}\",\"cache_reuse_authorized\":false,\"job_success_asserted\":false,\"outputs\":[{}]}}",
            self.producer,
            hex(&self.attempt_sha256),
            self.workflow_source,
            self.workflow_graph,
            hex(job.as_bytes()),
            digest_hex(build_input_capsule_id),
            digest_hex(check_receipt_id),
            outputs
                .iter()
                .map(TrustedWorkflowArtifactOutput::to_json)
                .collect::<Vec<_>>()
                .join(","),
        );
        if let Some(inputs) = self.inputs.iter().find(|inputs| inputs.job_id == job) {
            manifest.pop();
            write!(manifest, ",\"artifact_inputs\":{}}}", inputs.to_json())
                .expect("writing to a String cannot fail");
        }
        manifest
    }

    fn identity(
        &self,
        bytes: &[u8],
        kind: ArtifactPayloadKind,
        media: &str,
        build_capsule_id: Option<Digest>,
        check_receipt_id: Option<Digest>,
    ) -> ArtifactIdentity {
        ArtifactIdentity::new(
            digest(bytes),
            bytes.len() as u64,
            MediaType::parse(media).expect("static media type"),
            kind,
            build_capsule_id,
            check_receipt_id,
            self.source_rcr,
            RetentionProfile::HotEphemeral { ttl_seconds: 86400 },
        )
    }

    fn store_payload(
        &self,
        directory: &Path,
        name: &str,
        bytes: &[u8],
        identity: &ArtifactIdentity,
        stages: &mut Vec<PathBuf>,
        op: &ArtifactOperation<'_>,
        live: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        let mut file = stage_bytes(directory, name, bytes, stages, live)?;
        self.session
            .store
            .put(identity, &mut file, op)
            .map_err(|e| e.to_string())?;
        drop(file);
        remove_stage(stages)
    }
}

fn stage_bytes(
    directory: &Path,
    name: &str,
    bytes: &[u8],
    stages: &mut Vec<PathBuf>,
    live: &dyn Fn() -> bool,
) -> Result<File, String> {
    if !live() {
        return Err("request stopped before artifact staging".into());
    }
    let path = directory.join(name);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("create artifact stage: {e}"))?;
    stages.push(path);
    for chunk in bytes.chunks(64 * 1024) {
        if !live() {
            return Err("request stopped during artifact staging".into());
        }
        file.write_all(chunk)
            .map_err(|e| format!("write artifact stage: {e}"))?;
    }
    if !live() {
        return Err("request stopped before artifact stage sync".into());
    }
    file.sync_all()
        .map_err(|e| format!("sync artifact stage: {e}"))?;
    Ok(file)
}
fn remove_stage(stages: &mut Vec<PathBuf>) -> Result<(), String> {
    let path = stages
        .last()
        .ok_or_else(|| "artifact stage responsibility missing".to_owned())?;
    fs::remove_file(path).map_err(|e| format!("artifact stage cleanup: {e}"))?;
    stages.pop();
    Ok(())
}
fn digest(bytes: &[u8]) -> Digest {
    Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&sha256_digest(bytes)).expect("SHA-256 width"),
    )
}
fn digest_hex(value: Digest) -> String {
    hex(value.bytes().as_bytes())
}

pub(super) fn append_output_store_omission(json: &mut String, reason: Option<&str>) {
    if let Some(reason) = reason {
        json.pop();
        write!(
            json,
            ",\"output_store_record_missing\":true,\"output_store_omitted_reason\":{}}}",
            json_string(reason)
        )
        .expect("writing to a String cannot fail");
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                write!(out, "\\u{:04x}", c as u32).expect("writing to a String cannot fail");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests;
