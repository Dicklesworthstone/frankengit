//! Durable exact-capsule execution custody over `fgit_runner::output_store`.
//!
//! Computes canonical [`BuildInputCapsule`] and [`CheckReceipt`] evidence for
//! every trusted workflow job and records successful executions root-last into
//! a `(tenant_id, repository_id, incarnation_id, trust_domain)`-isolated
//! [`FileOutputStore`] with atomic anti-rollback [`OutputStorePin`] tracking.
//!
//! This preserves the constitutional boundary of `fgit_runner::output_store`:
//! - Raw artifact payloads remain in [`LocalArtifactStore`] with strict path
//!   containment and byte caps.
//! - Trust domains (e.g., fork vs trusted branch) never share a custody
//!   directory, [`OutputStoreScope`], or [`TrustDomain`].
//! - Trusted shell workflows keep `cache_reuse_authorized = false` under
//!   [`active_trusted_shell_reuse_policy`] (`VerificationLane::ReleaseVerification`),
//!   so recording provenance never silently authorizes shell-workflow reuse.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_resource::kinds::{ContainmentClass, ExitClass, RunnerReaped};
use fgit_runner::output_store::{
    DetachedOutputStore, FileOutputStore, OutputStoreLimits, OutputStorePin, OutputStoreRefusal,
    OutputStoreScope, RetainedOutputExecution, decode_retained_receipt, encode_retained_receipt,
};
use fgit_runner::workflow::{JobOutcome, JobReport, StepProcessUsage};
use fgit_runner::{
    BuildCommand, BuildInputCapsule, CheckReceipt, Commitment, ContainmentSubstrate,
    DeterminismDeclaration, EnvironmentBinding, ExecutionRunId, JobRequest, LogRedactionReceipt,
    LoweredWorkflowStep, ResourceCeilings, ResourceMeasurement, ResourceUsage, ReusePolicy,
    RunnerControlPlane, RunnerPolicy, RunnerText, SandboxPlan, SecretBroker, SourceObject,
    SpotCheckSchedule, SubstrateObservation, SubstrateRefusal, TrustDomain,
    WorkflowStepDeclaration,
};
use fgit_types::{
    Digest, DigestBytes, GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RepositoryCommitId,
    RepositoryId, RepositoryIncarnationId, TenantId,
};

use super::super::{WorkflowJob, hex};
use super::TrustedWorkflowJobArtifactInputs;

const STORE_ID_DOMAIN: &[u8] = b"frankengit/trusted-workflow-output-store/v1\0";
const AUTHORITY_HEAD_DOMAIN: &[u8] = b"frankengit/trusted-workflow-authority-head/v1\0";
const DEPENDENCY_LOCK_DOMAIN: &[u8] = b"frankengit/trusted-workflow-dependency-lock/v1\0";
const SOURCE_ENTRY_DOMAIN: &[u8] = b"frankengit/trusted-workflow-source-entry/v1\0";
const STEP_SCRIPT_DOMAIN: &[u8] = b"frankengit/trusted-workflow-step-scripts/v1\0";
const OUTPUT_SLOT_DOMAIN: &[u8] = b"frankengit/trusted-workflow-output-slot/v1\0";
const LOG_ROOT_DOMAIN: &[u8] = b"frankengit/trusted-workflow-log-root/v1\0";
const SPOT_CHECK_SEED_DOMAIN: &[u8] = b"frankengit/trusted-workflow-spot-check-seed/v1\0";
const PIN_MAGIC: &[u8; 8] = b"FGOP0001";
const PIN_BYTES: usize = 8 + 8 + 32;
const CHAIN_MAGIC: &[u8; 8] = b"FGOC0001";
const CHAIN_LINK_DOMAIN: &[u8] = b"frankengit/trusted-workflow-output-store-chain/v1\0";
const CHAIN_HEADER_BYTES: usize = 8 + 32;
const CHAIN_ENTRY_BYTES: usize = 8 + 8 + 32 + 32;
const MAX_ARCHIVED_SEGMENTS: usize = 100_000;
const HEADER_BYTES: u64 = 72;
const STORE_LOCK_WAIT: Duration = Duration::from_secs(10);
const STORE_LOCK_POLL: Duration = Duration::from_millis(10);
const POLICY_EPOCH_V1: &str = "trusted-local-policy-epoch-v1";
const TOOLCHAIN_V1: &str = "fgit-trusted-local/v1";
static NEXT_PENDING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Inputs bound into a job's canonical [`BuildInputCapsule`].
pub(super) struct JobCapsuleContext<'a> {
    pub(super) source_head: RepositoryAuthorityHeadId,
    pub(super) source_rcr: RepositoryCommitId,
    pub(super) source_commit: GitOid,
    pub(super) executed_commit: GitOid,
    pub(super) executed_tree: GitOid,
    pub(super) workflow_blob: GitOid,
    pub(super) workflow_path: &'a [u8],
    pub(super) workflow_source: Commitment,
    pub(super) workflow_graph: Commitment,
    pub(super) object_format: GitHashAlgorithm,
    pub(super) trust_domain: &'a str,
    pub(super) artifact_contract_json: &'a str,
}

/// Cumulative host-measured resource observations across the executed steps of
/// one trusted-host workflow job.
///
/// Any dimension that was not observed for every executed step stays `None`
/// (emitted as [`ResourceMeasurement::NotMeasured`]) rather than being
/// underreported or fabricated.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::treefs_workspace::trusted_workflow) struct JobMeasuredUsage {
    pub(super) steps_executed: u32,
    pub(super) elapsed_millis: Option<u64>,
    pub(super) cpu_micros: Option<u64>,
    pub(super) peak_rss_bytes: Option<u64>,
    cpu_complete: bool,
    rss_complete: bool,
}

impl JobMeasuredUsage {
    /// Folds one executed step's wall time and platform-measured process usage
    /// into this job's running totals.
    pub(in crate::treefs_workspace::trusted_workflow) fn record_step(
        &mut self,
        elapsed_millis: u64,
        usage: StepProcessUsage,
    ) {
        let first = self.steps_executed == 0;
        self.steps_executed = self.steps_executed.saturating_add(1);
        self.elapsed_millis = Some(
            self.elapsed_millis
                .unwrap_or(0)
                .saturating_add(elapsed_millis),
        );
        if first {
            self.cpu_complete = usage.cpu_micros.is_some();
            self.cpu_micros = usage.cpu_micros;
            self.rss_complete = usage.peak_rss_bytes.is_some();
            self.peak_rss_bytes = usage.peak_rss_bytes;
        } else {
            if self.cpu_complete {
                match usage.cpu_micros {
                    Some(step_cpu) => {
                        self.cpu_micros =
                            Some(self.cpu_micros.unwrap_or(0).saturating_add(step_cpu));
                    }
                    None => {
                        self.cpu_complete = false;
                        self.cpu_micros = None;
                    }
                }
            }
            if self.rss_complete {
                match usage.peak_rss_bytes {
                    Some(step_rss) => {
                        self.peak_rss_bytes = Some(self.peak_rss_bytes.unwrap_or(0).max(step_rss));
                    }
                    None => {
                        self.rss_complete = false;
                        self.peak_rss_bytes = None;
                    }
                }
            }
        }
    }
}

/// Verified execution observation folded into a canonical [`CheckReceipt`].
pub(super) struct JobReceiptObservation<'a> {
    pub(super) job_index: usize,
    pub(super) outcome: JobOutcome,
    pub(super) output_bindings: &'a [(&'a [u8], Digest)],
    pub(super) elapsed_millis: Option<u64>,
    pub(super) cpu_micros: Option<u64>,
    pub(super) peak_rss_bytes: Option<u64>,
    pub(super) processes_reaped: u32,
    pub(super) log_root_bytes: &'a [u8],
}

/// Derives the deterministic [`OutputStoreScope`] for one `(tenant, repository,
/// incarnation, trust_domain)` partition so distinct repositories or trust
/// domains (e.g. fork vs protected branch) can never open each other's store.
#[must_use]
pub fn output_store_scope(
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    trust_domain: &str,
) -> OutputStoreScope {
    let mut preimage =
        Vec::with_capacity(STORE_ID_DOMAIN.len() + 16 + 16 + 16 + trust_domain.len());
    preimage.extend_from_slice(STORE_ID_DOMAIN);
    preimage.extend_from_slice(tenant.as_bytes());
    preimage.extend_from_slice(repository.as_bytes());
    preimage.extend_from_slice(incarnation.as_bytes());
    preimage.extend_from_slice(trust_domain.as_bytes());
    OutputStoreScope {
        tenant,
        repository,
        store_id: Commitment::of_bytes(&preimage),
    }
}

/// Returns the isolated directory path holding `custody.fgos` and `custody.pin`
/// beneath `artifact_root` for the given scope.
#[must_use]
pub fn output_store_directory(artifact_root: &Path, scope: OutputStoreScope) -> PathBuf {
    artifact_root.join(format!(
        "output-store-{}",
        hex(scope.store_id.digest().bytes().as_bytes())
    ))
}

/// Active lookup policy for trusted local shell workflows: always uses
/// [`fgit_runner::VerificationLane::ReleaseVerification`] so
/// `FileOutputStore::decide` refuses cache reuse (`ReuseMiss::PolicyDenied`)
/// matching `cache_reuse_authorized: false`.
#[must_use]
pub fn active_trusted_shell_reuse_policy() -> ReusePolicy {
    let seed = Commitment::of_bytes(SPOT_CHECK_SEED_DOMAIN);
    let schedule =
        SpotCheckSchedule::new(0, 1, seed).expect("0/1 spot check schedule is always valid");
    ReusePolicy::release_verification(schedule)
}

/// Reads the persisted anti-rollback [`OutputStorePin`] sidecar if present.
/// Returns `Ok(None)` when the output store has not yet been initialized.
pub fn read_output_store_pin(
    artifact_root: &Path,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    trust_domain: &str,
) -> Result<Option<OutputStorePin>, OutputStoreRefusal> {
    let scope = output_store_scope(tenant, repository, incarnation, trust_domain);
    let dir = output_store_directory(artifact_root, scope);
    read_pin_file(&dir.join("custody.pin"))
}

fn read_pin_file(pin_path: &Path) -> Result<Option<OutputStorePin>, OutputStoreRefusal> {
    match fs::symlink_metadata(pin_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(OutputStoreRefusal::StorageUnavailable),
        Ok(meta) => {
            if !meta.file_type().is_file()
                || (meta.mode() & 0o077) != 0
                || meta.nlink() != 1
                || meta.len() != PIN_BYTES as u64
            {
                return Err(OutputStoreRefusal::CorruptJournal);
            }
            let bytes = fs::read(pin_path).map_err(|_| OutputStoreRefusal::StorageUnavailable)?;
            decode_pin(&bytes).map(Some)
        }
    }
}

/// Opens the private `(tenant, repository, incarnation, trust_domain)`-scoped
/// [`FileOutputStore`] and replays all operations against `minimum_pin`.
///
/// When `minimum_pin` is `None`, loads the persisted `custody.pin` sidecar (if
/// present) so truncation/rollback of `custody.fgos` fails closed with
/// [`OutputStoreRefusal::CheckpointMismatch`].
pub fn open_output_store_custody(
    artifact_root: &Path,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    trust_domain: &str,
    minimum_pin: Option<OutputStorePin>,
    live: &dyn Fn() -> bool,
) -> Result<FileOutputStore, OutputStoreRefusal> {
    let scope = output_store_scope(tenant, repository, incarnation, trust_domain);
    let dir = output_store_directory(artifact_root, scope);
    verify_private_directory(&dir)?;
    let pin = match minimum_pin {
        Some(explicit) => Some(explicit),
        None => {
            read_output_store_pin(artifact_root, tenant, repository, incarnation, trust_domain)?
        }
    };
    FileOutputStore::open(
        &dir.join("custody.fgos"),
        scope,
        OutputStoreLimits::default(),
        pin,
        live,
    )
}

/// Searches the active output store segment and any chained archived segments
/// (`custody.seg-NNNNNN.fgos`, verified against `custody.chain` and their
/// segment pins) for a retained execution matching `receipt_digest`.
///
/// Returns `Ok(None)` when no output store exists for the scope (including
/// after a damaged store has been quarantined) or when the digest is absent.
/// Fails closed if the active segment, chain file, or any checked archived
/// segment is damaged, mismatched in scope, or rolled back.
pub(super) fn find_retained_execution_by_receipt_digest(
    artifact_root: &Path,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    trust_domain: &str,
    receipt_digest: Digest,
    live: &dyn Fn() -> bool,
) -> Result<Option<RetainedOutputExecution>, OutputStoreRefusal> {
    if !live() {
        return Err(OutputStoreRefusal::Cancelled);
    }
    let scope = output_store_scope(tenant, repository, incarnation, trust_domain);
    let dir = output_store_directory(artifact_root, scope);
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
        Ok(meta) => {
            if !meta.file_type().is_dir() || (meta.mode() & 0o077) != 0 {
                return Err(OutputStoreRefusal::StorageUnavailable);
            }
        }
    }
    let _dir_lock = acquire_store_lock(&dir, false, true, live)?;
    let trust = TrustDomain::new(
        RunnerText::parse("trust_domain", trust_domain)
            .map_err(|_| OutputStoreRefusal::StorageUnavailable)?,
    );
    let journal_path = dir.join("custody.fgos");
    let pin_path = dir.join("custody.pin");
    let mut unchained_cut_a_segment: Option<u64> = None;
    match fs::symlink_metadata(&journal_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(pin) = read_pin_file(&pin_path)? {
                let chain = read_segment_chain(&dir, scope)?;
                let matches_chain_tip = chain.last().is_some_and(|last| last.archived_pin == pin);
                if !matches_chain_tip {
                    let next_segment = (chain.len() as u64) + 1;
                    let seg_journal_path = dir.join(segment_journal_name(next_segment));
                    if fs::symlink_metadata(&seg_journal_path).is_ok() {
                        let seg_pin_path = dir.join(segment_pin_name(next_segment));
                        if let Some(stored_pin) = read_pin_file(&seg_pin_path)?
                            && stored_pin != pin
                        {
                            return Err(OutputStoreRefusal::CheckpointMismatch);
                        }
                        let seg_store = open_readonly_bounded(
                            &seg_journal_path,
                            scope,
                            OutputStoreLimits::default(),
                            Some(pin),
                            live,
                        )?;
                        if seg_store.pin() != pin {
                            return Err(OutputStoreRefusal::CheckpointMismatch);
                        }
                        if let Some(found) = seg_store
                            .retained_execution_by_receipt_digest(&trust, receipt_digest)?
                        {
                            return Ok(Some(found.clone()));
                        }
                        unchained_cut_a_segment = Some(next_segment);
                    }
                }
            }
        }
        Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
        Ok(_) => {
            let pin = read_pin_file(&pin_path)?;
            match open_readonly_bounded(
                &journal_path,
                scope,
                OutputStoreLimits::default(),
                pin,
                live,
            ) {
                Ok(store) => {
                    if let Some(found) =
                        store.retained_execution_by_receipt_digest(&trust, receipt_digest)?
                    {
                        return Ok(Some(found.clone()));
                    }
                }
                Err(OutputStoreRefusal::CheckpointMismatch)
                    if pin.is_some_and(|expected_pin| {
                        is_cut_b_empty_journal(&dir, &journal_path, scope, expected_pin, live)
                            .unwrap_or(false)
                    }) =>
                {
                    let empty_store = open_readonly_bounded(
                        &journal_path,
                        scope,
                        OutputStoreLimits::default(),
                        None,
                        live,
                    )?;
                    if empty_store.pin().byte_len() != HEADER_BYTES {
                        return Err(OutputStoreRefusal::CheckpointMismatch);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    let chain = read_segment_chain(&dir, scope)?;
    for entry in chain.iter().rev() {
        if !live() {
            return Err(OutputStoreRefusal::Cancelled);
        }
        if unchained_cut_a_segment == Some(entry.segment_number) {
            continue;
        }
        let seg_pin_path = dir.join(segment_pin_name(entry.segment_number));
        let seg_journal_path = dir.join(segment_journal_name(entry.segment_number));
        let stored_pin = read_pin_file(&seg_pin_path)?.ok_or(OutputStoreRefusal::CorruptJournal)?;
        if stored_pin != entry.archived_pin {
            return Err(OutputStoreRefusal::CheckpointMismatch);
        }
        let seg_store = open_readonly_bounded(
            &seg_journal_path,
            scope,
            OutputStoreLimits::default(),
            Some(entry.archived_pin),
            live,
        )?;
        if let Some(found) =
            seg_store.retained_execution_by_receipt_digest(&trust, receipt_digest)?
        {
            return Ok(Some(found.clone()));
        }
    }
    read_receipt_sidecar(&dir, &trust, receipt_digest, live)
}

/// Moves a damaged or unwanted output-store directory aside to a sibling
/// timestamped `.quarantined-*` directory beneath `artifact_root` without
/// deleting any files or modifying stored artifact payloads, then synchronizes
/// `artifact_root` so future workflow runs can start a fresh output store.
///
/// Returns `Ok(None)` when no output-store directory exists for the scope.
pub(super) fn quarantine_damaged_output_store(
    artifact_root: &Path,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    trust_domain: &str,
) -> Result<Option<PathBuf>, String> {
    validate_trust_domain(trust_domain).map_err(str::to_owned)?;
    if !artifact_root.is_absolute() {
        return Err("artifact root must be an absolute private directory".into());
    }
    let root_meta = fs::symlink_metadata(artifact_root)
        .map_err(|e| format!("inspect artifact root for output store quarantine: {e}"))?;
    if !root_meta.file_type().is_dir() || (root_meta.mode() & 0o077) != 0 {
        return Err("artifact root must be a private 0700 directory".into());
    }
    let scope = output_store_scope(tenant, repository, incarnation, trust_domain);
    let dir = output_store_directory(artifact_root, scope);
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("inspect output store directory: {error}")),
        Ok(meta) => {
            if !meta.file_type().is_dir() || (meta.mode() & 0o077) != 0 {
                return Err("output store directory must be a private 0700 directory".into());
            }
        }
    }
    let base_name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "invalid output store directory name".to_owned())?;
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let pid = std::process::id();
    for seq in 0u32..1000 {
        let candidate =
            artifact_root.join(format!("{base_name}.quarantined-{unix_secs}-{pid}-{seq}"));
        match fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::rename(&dir, &candidate)
                    .map_err(|e| format!("move damaged output store into quarantine: {e}"))?;
                File::open(artifact_root)
                    .and_then(|root| root.sync_all())
                    .map_err(|e| {
                        format!("sync artifact root after output store quarantine: {e}")
                    })?;
                return Ok(Some(candidate));
            }
            Err(error) => {
                return Err(format!("inspect quarantine destination: {error}"));
            }
            Ok(_) => {}
        }
    }
    Err("could not allocate unique quarantine directory name".into())
}

/// Canonical lowered step identifier derived for a workflow job ID.
pub(super) fn lowered_job_step(job_id: &str) -> Result<LoweredWorkflowStep, String> {
    let text = canonical_step_runner_text(job_id)?;
    Ok(WorkflowStepDeclaration::new(text, DeterminismDeclaration::DeclaredDeterministic).lower())
}

/// Builds the canonical [`BuildInputCapsule`] binding source commits/trees,
/// workflow source/graph, lowered job steps, declared inputs, runner toolchain,
/// trust domain, object format, and policy epoch.
pub(super) fn build_job_capsule(
    ctx: &JobCapsuleContext<'_>,
    job_id: &str,
    job_def: Option<&WorkflowJob>,
    report_steps: Option<&JobReport>,
    job_inputs: Option<&TrustedWorkflowJobArtifactInputs>,
) -> Result<BuildInputCapsule, String> {
    let authority_head = {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(AUTHORITY_HEAD_DOMAIN);
        bytes.extend_from_slice(ctx.source_head.to_string().as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(ctx.source_rcr.to_string().as_bytes());
        Commitment::of_bytes(&bytes)
    };

    // Deduplicate source commitments deterministically in BTreeMap order so
    // BuildInputCapsule::new never rejects equal commit/tree or identical input digests.
    let mut sources: BTreeMap<Commitment, u64> = BTreeMap::new();
    let mut add_source = |tag: &[u8], payload: &[u8], declared_len: u64| {
        let mut buf = Vec::with_capacity(SOURCE_ENTRY_DOMAIN.len() + tag.len() + 1 + payload.len());
        buf.extend_from_slice(SOURCE_ENTRY_DOMAIN);
        buf.extend_from_slice(tag);
        buf.push(0);
        buf.extend_from_slice(payload);
        let commitment = Commitment::of_bytes(&buf);
        sources.entry(commitment).or_insert(declared_len);
    };
    add_source(
        b"source_commit",
        ctx.source_commit.as_bytes(),
        ctx.source_commit.as_bytes().len() as u64,
    );
    add_source(
        b"executed_commit",
        ctx.executed_commit.as_bytes(),
        ctx.executed_commit.as_bytes().len() as u64,
    );
    add_source(
        b"executed_tree",
        ctx.executed_tree.as_bytes(),
        ctx.executed_tree.as_bytes().len() as u64,
    );
    add_source(
        b"workflow_blob",
        ctx.workflow_blob.as_bytes(),
        ctx.workflow_blob.as_bytes().len() as u64,
    );
    add_source(
        b"workflow_source",
        ctx.workflow_source.digest().bytes().as_bytes(),
        32,
    );
    add_source(
        b"workflow_graph",
        ctx.workflow_graph.digest().bytes().as_bytes(),
        32,
    );
    if let Some(inputs) = job_inputs {
        for (idx, input) in inputs.inputs.iter().enumerate() {
            let tag = format!("artifact_input_{idx:03}");
            let mut body = Vec::new();
            body.extend_from_slice(input.producer_manifest_id.bytes().as_bytes());
            body.extend_from_slice(input.output.artifact_id.bytes().as_bytes());
            body.extend_from_slice(input.output.payload_sha256.bytes().as_bytes());
            body.extend_from_slice(&input.destination);
            add_source(tag.as_bytes(), &body, input.output.payload_bytes as u64);
        }
    }
    let source_objects: Vec<SourceObject> = sources
        .into_iter()
        .map(|(commitment, byte_len)| SourceObject::new(commitment, byte_len))
        .collect();

    let steps_commitment = compute_steps_commitment(job_id, job_def, report_steps);

    let dependency_lock = {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(DEPENDENCY_LOCK_DOMAIN);
        bytes.extend_from_slice(ctx.workflow_path);
        bytes.push(0);
        bytes.extend_from_slice(ctx.workflow_graph.digest().bytes().as_bytes());
        bytes.extend_from_slice(steps_commitment.digest().bytes().as_bytes());
        bytes.extend_from_slice(ctx.trust_domain.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(format_token(ctx.object_format).as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(POLICY_EPOCH_V1.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(ctx.artifact_contract_json.as_bytes());
        if let Some(inputs) = job_inputs {
            bytes.push(0);
            bytes.extend_from_slice(&inputs.workspace_plan_sha256);
        }
        Commitment::of_bytes(&bytes)
    };

    let toolchain = RunnerText::parse("toolchain", TOOLCHAIN_V1)
        .map_err(|e| format!("runner toolchain text: {e}"))?;
    let program = RunnerText::parse("program", "trusted-workflow-job")
        .map_err(|e| format!("runner program text: {e}"))?;
    let workflow_path_digest = hex(&sha256_digest(ctx.workflow_path));
    let args = vec![
        RunnerText::parse("arg_workflow", &format!("workflow:{workflow_path_digest}"))
            .map_err(|e| format!("runner workflow arg: {e}"))?,
        RunnerText::parse(
            "arg_job",
            &format!("job:{}", canonical_step_runner_text(job_id)?.as_str()),
        )
        .map_err(|e| format!("runner job arg: {e}"))?,
        RunnerText::parse(
            "arg_steps",
            &format!(
                "steps:{}",
                hex(steps_commitment.digest().bytes().as_bytes())
            ),
        )
        .map_err(|e| format!("runner steps arg: {e}"))?,
        RunnerText::parse(
            "arg_format",
            &format!("format:{}", format_token(ctx.object_format)),
        )
        .map_err(|e| format!("runner format arg: {e}"))?,
        RunnerText::parse("arg_trust", &format!("trust:{}", ctx.trust_domain))
            .map_err(|e| format!("runner trust arg: {e}"))?,
    ];
    let command = BuildCommand::new(program, args).map_err(|e| format!("runner command: {e}"))?;

    let make_env = |name: &str, value: &str| -> Result<EnvironmentBinding, String> {
        let k = RunnerText::parse("env_name", name).map_err(|e| format!("env name {name}: {e}"))?;
        let v =
            RunnerText::parse("env_value", value).map_err(|e| format!("env value {name}: {e}"))?;
        EnvironmentBinding::new(k, v).map_err(|e| format!("env binding {name}: {e}"))
    };
    let environment = vec![
        make_env("FGIT_OBJECT_FORMAT", format_token(ctx.object_format))?,
        make_env("FGIT_POLICY_EPOCH", POLICY_EPOCH_V1)?,
        make_env("FGIT_TRUST_DOMAIN", ctx.trust_domain)?,
        make_env(
            "FGIT_WORKFLOW_GRAPH_SHA256",
            &hex(ctx.workflow_graph.digest().bytes().as_bytes()),
        )?,
        make_env(
            "FGIT_WORKFLOW_SOURCE_SHA256",
            &hex(ctx.workflow_source.digest().bytes().as_bytes()),
        )?,
    ];

    BuildInputCapsule::new(
        authority_head,
        source_objects,
        dependency_lock,
        toolchain,
        command,
        environment,
    )
    .map_err(|e| format!("build input capsule: {e}"))
}

/// Runs [`RunnerControlPlane`] admission and terminal settlement over the real
/// observed trusted-host job outcome and captured output/log commitments,
/// returning a cryptographically verified [`CheckReceipt`].
///
/// Trusted-host execution enforces no sandbox isolation and no network egress
/// restriction; the emitted receipt states `UnsandboxedTrustedHost` and
/// `Unrestricted`, records real platform-measured quantities where available,
/// and leaves unmeasured quantities explicitly `NotMeasured`.
pub(super) fn emit_check_receipt(
    capsule: &BuildInputCapsule,
    trust_domain: &str,
    obs: &JobReceiptObservation<'_>,
) -> Result<CheckReceipt, String> {
    let trust = TrustDomain::new(
        RunnerText::parse("trust_domain", trust_domain)
            .map_err(|e| format!("runner trust domain: {e}"))?,
    );
    let wall_ceiling = obs.elapsed_millis.unwrap_or(0).saturating_add(3_600_000);
    let cpu_ceiling = obs
        .cpu_micros
        .unwrap_or(0)
        .saturating_add(u64::MAX / 4)
        .max(1);
    let memory_ceiling = obs
        .peak_rss_bytes
        .unwrap_or(0)
        .saturating_add(u64::MAX / 4)
        .max(1);
    let ceilings = ResourceCeilings::new(
        cpu_ceiling,
        memory_ceiling,
        u64::MAX / 4,
        u64::MAX / 4,
        obs.processes_reaped.saturating_add(64).max(1),
        wall_ceiling.max(1),
    )
    .map_err(|e| format!("runner ceilings: {e}"))?;
    let policy = RunnerPolicy::trusted_host_unsandboxed(trust, ceilings)
        .map_err(|e| format!("runner policy: {e}"))?;

    let mut artifacts = Vec::with_capacity(obs.output_bindings.len());
    for (slot_tag, payload_digest) in obs.output_bindings {
        let mut preimage = Vec::with_capacity(OUTPUT_SLOT_DOMAIN.len() + slot_tag.len() + 1 + 32);
        preimage.extend_from_slice(OUTPUT_SLOT_DOMAIN);
        preimage.extend_from_slice(slot_tag);
        preimage.push(0);
        preimage.extend_from_slice(payload_digest.bytes().as_bytes());
        artifacts.push(Commitment::of_bytes(&preimage));
    }
    let mut log_preimage = Vec::with_capacity(LOG_ROOT_DOMAIN.len() + obs.log_root_bytes.len());
    log_preimage.extend_from_slice(LOG_ROOT_DOMAIN);
    log_preimage.extend_from_slice(obs.log_root_bytes);
    let log_redaction = LogRedactionReceipt::new(
        Commitment::of_bytes(&log_preimage),
        obs.log_root_bytes.len() as u64,
        0,
    );

    let exit = match obs.outcome {
        JobOutcome::Succeeded => ExitClass::Succeeded,
        JobOutcome::Failed => ExitClass::Failed,
        JobOutcome::Cancelled
        | JobOutcome::TimedOut
        | JobOutcome::OutputLimit
        | JobOutcome::Skipped
        | JobOutcome::Refused => ExitClass::Cancelled,
    };
    let observation = SubstrateObservation {
        exit,
        usage: ResourceUsage {
            cpu_micros: ResourceMeasurement::from_option(obs.cpu_micros),
            memory_bytes: ResourceMeasurement::from_option(obs.peak_rss_bytes),
            disk_bytes: ResourceMeasurement::NotMeasured,
            network_bytes: ResourceMeasurement::NotMeasured,
            processes: ResourceMeasurement::NotMeasured,
            wall_clock_millis: ResourceMeasurement::from_option(obs.elapsed_millis),
        },
        reaped: RunnerReaped {
            processes_reaped: obs.processes_reaped,
            containment: ContainmentClass::Cooperative,
        },
        log_redaction,
        artifacts,
    };

    let logical_order = (obs.job_index as u64).saturating_add(1);
    let request = JobRequest::new(false, Vec::new(), Vec::new(), logical_order)
        .map_err(|e| format!("runner job request: {e}"))?;
    let mut control_plane =
        RunnerControlPlane::new(ceilings, 1).map_err(|e| format!("runner control plane: {e}"))?;
    let mut broker = SecretBroker::default();
    let admitted = control_plane
        .admit(capsule.clone(), policy, request, &mut broker, logical_order)
        .map_err(|e| format!("runner admit: {e}"))?;
    let mut substrate = ObservedJobSubstrate(Some(observation));
    let receipt = control_plane
        .execute(admitted, &mut substrate, &mut broker)
        .map_err(|e| format!("runner execute: {e}"))?;
    receipt
        .verify_evidence()
        .map_err(|e| format!("runner receipt evidence verify: {e}"))?;
    Ok(receipt)
}

/// Extracts the canonical SHA-256 [`Digest`] from a [`CheckReceipt`]'s verified
/// evidence identity.
#[must_use]
pub(super) const fn check_receipt_digest(receipt: &CheckReceipt) -> Digest {
    let id = receipt.evidence().id();
    let internal = id.as_internal_object_id();
    Digest::new(internal.algorithm(), *internal.digest())
}

/// Outcome of recording a successful execution into the run-scoped output store.
///
/// While `cache_reuse_authorized == false`, non-cancellation store failures
/// (e.g. a damaged journal or unavailable filesystem) omit the record and report
/// why rather than turning a successful job into a failed/refused one.
pub(super) enum OutputStoreRecordOutcome {
    Recorded(OutputStorePin),
    Omitted { reason: String },
}

enum RunOutputStoreState {
    Unopened,
    Detached { store: DetachedOutputStore },
    Unavailable { reason: String },
}

/// Retains validated output-store state across jobs of one workflow run without
/// holding any file descriptor or advisory lock between job recordings:
/// - Acquires `custody.lock` (bounded wait) only while recording a job, then
///   detaches and drops both `custody.fgos` and `custody.lock` immediately so
///   sleeping/long-running jobs never block `fg artifact inspect` or concurrent
///   `fg workflow run` processes.
/// - Reattaches in O(1) when uncontended (or replays only frames appended by
///   concurrent runs since the last record).
/// - Automatically rotates full segments into a hash-chained archive
///   (`custody.seg-NNNNNN.{fgos,pin}` + `custody.chain`) and deterministically
///   completes rotations interrupted at Cut A, Cut B, or Cut C.
pub(super) struct RunOutputStoreSession {
    artifact_root: PathBuf,
    scope: OutputStoreScope,
    dir: PathBuf,
    trust_domain: String,
    limits: OutputStoreLimits,
    state: RunOutputStoreState,
}

impl RunOutputStoreSession {
    pub(super) fn new(
        artifact_root: PathBuf,
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
        trust_domain: String,
        limits: OutputStoreLimits,
    ) -> Self {
        let scope = output_store_scope(tenant, repository, incarnation, &trust_domain);
        let dir = output_store_directory(&artifact_root, scope);
        Self {
            artifact_root,
            scope,
            dir,
            trust_domain,
            limits,
            state: RunOutputStoreState::Unopened,
        }
    }

    pub(super) fn record(
        &mut self,
        run_id: [u8; 16],
        job_index: usize,
        job_id: &str,
        capsule: &BuildInputCapsule,
        receipt: &CheckReceipt,
        live: &dyn Fn() -> bool,
    ) -> Result<OutputStoreRecordOutcome, String> {
        if !live() {
            return Err("request stopped before output store custody publication".into());
        }
        if let RunOutputStoreState::Unavailable { reason } = &self.state {
            return Ok(OutputStoreRecordOutcome::Omitted {
                reason: reason.clone(),
            });
        }

        let trust = match RunnerText::parse("trust_domain", &self.trust_domain) {
            Ok(text) => TrustDomain::new(text),
            Err(error) => {
                return Ok(self.mark_unavailable(format!("runner trust domain: {error}")));
            }
        };
        let step = match lowered_job_step(job_id) {
            Ok(step) => step,
            Err(error) => return Ok(self.mark_unavailable(error)),
        };
        if let Err(error) = ensure_private_directory(&self.artifact_root, &self.dir) {
            if !live() {
                return Err(error);
            }
            return Ok(self.mark_unavailable(error));
        }

        let _dir_lock = match acquire_store_lock(&self.dir, true, false, live) {
            Ok(lock) => lock,
            Err(OutputStoreRefusal::Cancelled) => {
                return Err("request stopped waiting for output store lock".into());
            }
            Err(OutputStoreRefusal::LockUnavailable) => {
                // Transient busy condition: omit this job's record without
                // permanently poisoning later jobs in the same run.
                return Ok(OutputStoreRecordOutcome::Omitted {
                    reason: format_custody_omission(
                        "lock output store",
                        OutputStoreRefusal::LockUnavailable,
                    ),
                });
            }
            Err(refusal) => {
                return Ok(
                    self.mark_unavailable(format_custody_omission("lock output store", refusal))
                );
            }
        };

        let (mut store, pin_synced) = match self.acquire_active_store_locked(live)? {
            AcquireStoreOutcome::Active { store, pin_synced } => (store, pin_synced),
            AcquireStoreOutcome::Omitted(reason) => {
                return Ok(OutputStoreRecordOutcome::Omitted { reason });
            }
        };

        let pin_path = self.dir.join("custody.pin");
        let already_retained = match store.retained_execution(&trust, capsule, &step) {
            Ok(found) => found.is_some(),
            Err(OutputStoreRefusal::Cancelled) => {
                return Err("request stopped while inspecting output store".into());
            }
            Err(error) => {
                return Ok(self.mark_unavailable(format_custody_omission(
                    "inspect retained execution",
                    error,
                )));
            }
        };

        if already_retained {
            let pin = store.pin();
            if !pin_synced {
                match write_pin_atomic(&self.dir, &pin_path, pin, live) {
                    Ok(()) => {}
                    Err(error) if !live() => return Err(error),
                    Err(error) => return Ok(self.mark_unavailable(error)),
                }
            }
            self.stash_detached(store);
            // A repeated run with the same (trust, capsule, step) can produce a
            // distinct CheckReceipt digest (e.g. different measured CPU/wall
            // time). Retain it in the immutable receipts/ sidecar so `fg
            // artifact inspect` still resolves the exact producing receipt.
            let exec_run_id =
                match ExecutionRunId::parse(&format!("run-{}-j{job_index:03}", hex(&run_id))) {
                    Ok(id) => id,
                    Err(error) => {
                        return Ok(self.mark_unavailable(format!("output store run id: {error}")));
                    }
                };
            if let Some(reason) = persist_receipt_sidecar_locked(
                &self.dir,
                &trust,
                capsule,
                exec_run_id,
                receipt,
                self.limits,
                live,
            )? {
                return Ok(self.mark_unavailable(reason));
            }
            return Ok(OutputStoreRecordOutcome::Recorded(pin));
        }

        let seed = Commitment::of_bytes(SPOT_CHECK_SEED_DOMAIN);
        let schedule = match SpotCheckSchedule::new(0, 1, seed) {
            Ok(schedule) => schedule,
            Err(error) => {
                return Ok(self.mark_unavailable(format!("output store schedule: {error}")));
            }
        };
        let record_policy = match ReusePolicy::new(vec![step.step_id().clone()], schedule) {
            Ok(policy) => policy,
            Err(error) => {
                return Ok(self.mark_unavailable(format!("output store record policy: {error}")));
            }
        };
        let exec_run_id =
            match ExecutionRunId::parse(&format!("run-{}-j{job_index:03}", hex(&run_id))) {
                Ok(id) => id,
                Err(error) => {
                    return Ok(self.mark_unavailable(format!("output store run id: {error}")));
                }
            };

        match store.record_execution(
            trust.clone(),
            capsule,
            &step,
            &record_policy,
            exec_run_id.clone(),
            receipt,
            live,
        ) {
            Ok(()) => {
                let pin = store.pin();
                match write_pin_atomic(&self.dir, &pin_path, pin, live) {
                    Ok(()) => {
                        self.stash_detached(store);
                        Ok(OutputStoreRecordOutcome::Recorded(pin))
                    }
                    Err(error) if !live() => Err(error),
                    Err(error) => Ok(self.mark_unavailable(error)),
                }
            }
            Err(OutputStoreRefusal::Cancelled) => {
                Err("request stopped during output store custody record".into())
            }
            Err(OutputStoreRefusal::JournalFull) => {
                if store.pin().byte_len() <= HEADER_BYTES {
                    return Ok(self.mark_unavailable(format_custody_omission(
                        "record output store execution",
                        OutputStoreRefusal::JournalFull,
                    )));
                }
                let mut rotated =
                    match rotate_active_segment(&self.dir, self.scope, self.limits, store, live) {
                        Ok(fresh) => fresh,
                        Err(error) if !live() => return Err(error),
                        Err(error) => return Ok(self.mark_unavailable(error)),
                    };
                match rotated.record_execution(
                    trust,
                    capsule,
                    &step,
                    &record_policy,
                    exec_run_id,
                    receipt,
                    live,
                ) {
                    Ok(()) => {
                        let pin = rotated.pin();
                        match write_pin_atomic(&self.dir, &pin_path, pin, live) {
                            Ok(()) => {
                                self.stash_detached(rotated);
                                Ok(OutputStoreRecordOutcome::Recorded(pin))
                            }
                            Err(error) if !live() => Err(error),
                            Err(error) => Ok(self.mark_unavailable(error)),
                        }
                    }
                    Err(OutputStoreRefusal::Cancelled) => {
                        Err("request stopped during rotated output store custody record".into())
                    }
                    Err(error) => Ok(self.mark_unavailable(format_custody_omission(
                        "record rotated output store execution",
                        error,
                    ))),
                }
            }
            Err(error) => Ok(self.mark_unavailable(format_custody_omission(
                "record output store execution",
                error,
            ))),
        }
    }

    /// Persists an immutable, content-addressed, trust-domain-bound
    /// [`CheckReceipt`] sidecar (`receipts/<receipt_digest_hex>.fgrc`) without
    /// writing into [`FileOutputStore`] cache state.
    ///
    /// Used for non-succeeded runs (failed, cancelled, timed-out) and companion
    /// log receipts on jobs that also captured artifacts, so `fg artifact
    /// inspect` always resolves the exact producing receipt while keeping cache
    /// reuse journals strictly limited to succeeded primary records.
    pub(super) fn record_receipt_sidecar(
        &mut self,
        run_id: [u8; 16],
        job_index: usize,
        capsule: &BuildInputCapsule,
        receipt: &CheckReceipt,
        live: &dyn Fn() -> bool,
    ) -> Result<Option<String>, String> {
        if !live() {
            return Err("request stopped before receipt sidecar persistence".into());
        }
        if let RunOutputStoreState::Unavailable { reason } = &self.state {
            return Ok(Some(reason.clone()));
        }
        let trust = match RunnerText::parse("trust_domain", &self.trust_domain) {
            Ok(text) => TrustDomain::new(text),
            Err(error) => {
                let reason = format!("runner trust domain: {error}");
                self.mark_unavailable(reason.clone());
                return Ok(Some(reason));
            }
        };
        if let Err(error) = ensure_private_directory(&self.artifact_root, &self.dir) {
            if !live() {
                return Err(error);
            }
            self.mark_unavailable(error.clone());
            return Ok(Some(error));
        }
        let _dir_lock = match acquire_store_lock(&self.dir, true, false, live) {
            Ok(lock) => lock,
            Err(OutputStoreRefusal::Cancelled) => {
                return Err("request stopped waiting for output store lock".into());
            }
            Err(OutputStoreRefusal::LockUnavailable) => {
                return Ok(Some(format_custody_omission(
                    "lock output store for receipt sidecar",
                    OutputStoreRefusal::LockUnavailable,
                )));
            }
            Err(refusal) => {
                let reason =
                    format_custody_omission("lock output store for receipt sidecar", refusal);
                self.mark_unavailable(reason.clone());
                return Ok(Some(reason));
            }
        };
        let exec_run_id =
            match ExecutionRunId::parse(&format!("run-{}-j{job_index:03}", hex(&run_id))) {
                Ok(id) => id,
                Err(error) => {
                    let reason = format!("output store run id: {error}");
                    self.mark_unavailable(reason.clone());
                    return Ok(Some(reason));
                }
            };
        persist_receipt_sidecar_locked(
            &self.dir,
            &trust,
            capsule,
            exec_run_id,
            receipt,
            self.limits,
            live,
        )
    }

    fn stash_detached(&mut self, store: FileOutputStore) {
        match store.detach() {
            Ok(detached) => {
                self.state = RunOutputStoreState::Detached { store: detached };
            }
            Err(_) => {
                self.state = RunOutputStoreState::Unopened;
            }
        }
    }

    fn mark_unavailable(&mut self, reason: String) -> OutputStoreRecordOutcome {
        self.state = RunOutputStoreState::Unavailable {
            reason: reason.clone(),
        };
        OutputStoreRecordOutcome::Omitted { reason }
    }

    /// Reattaches the detached store (O(1) when uncontended; incremental tail
    /// replay if concurrent runs appended) or opens/recovers from disk. Caller
    /// holds the exclusive `custody.lock`.
    fn acquire_active_store_locked(
        &mut self,
        live: &dyn Fn() -> bool,
    ) -> Result<AcquireStoreOutcome, String> {
        let journal_path = self.dir.join("custody.fgos");
        let pin_path = self.dir.join("custody.pin");
        let previous = std::mem::replace(&mut self.state, RunOutputStoreState::Unopened);
        if let RunOutputStoreState::Detached { store } = previous {
            if fs::symlink_metadata(&journal_path).is_ok() {
                let minimum = match read_pin_file(&pin_path) {
                    Ok(pin) => pin,
                    Err(refusal) => {
                        let reason = format_custody_omission("read output store pin", refusal);
                        self.state = RunOutputStoreState::Unavailable {
                            reason: reason.clone(),
                        };
                        return Ok(AcquireStoreOutcome::Omitted(reason));
                    }
                };
                match store.reattach(&journal_path, minimum, live) {
                    Ok(active) => {
                        let pin_synced = minimum == Some(active.pin());
                        return Ok(AcquireStoreOutcome::Active {
                            store: active,
                            pin_synced,
                        });
                    }
                    Err(OutputStoreRefusal::Cancelled) => {
                        return Err("request stopped while reattaching output store".into());
                    }
                    Err(OutputStoreRefusal::LockUnavailable) => {
                        return Ok(AcquireStoreOutcome::Omitted(format_custody_omission(
                            "reattach output store",
                            OutputStoreRefusal::LockUnavailable,
                        )));
                    }
                    Err(
                        OutputStoreRefusal::JournalFull | OutputStoreRefusal::CheckpointMismatch,
                    ) => {
                        // Fall through to full open so tight-limit rotation and
                        // deterministic Cut B recovery run cleanly.
                    }
                    Err(refusal) => {
                        let reason = format_custody_omission("open output store", refusal);
                        self.state = RunOutputStoreState::Unavailable {
                            reason: reason.clone(),
                        };
                        return Ok(AcquireStoreOutcome::Omitted(reason));
                    }
                }
            }
        }
        self.open_from_disk_locked(live)
    }

    fn open_from_disk_locked(
        &mut self,
        live: &dyn Fn() -> bool,
    ) -> Result<AcquireStoreOutcome, String> {
        if !live() {
            return Err("request stopped before opening output store".into());
        }
        let journal_path = self.dir.join("custody.fgos");
        let pin_path = self.dir.join("custody.pin");
        match fs::symlink_metadata(&journal_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let existing_pin = match read_pin_file(&pin_path) {
                    Ok(pin) => pin,
                    Err(refusal) => {
                        let reason = format_custody_omission("read output store pin", refusal);
                        self.state = RunOutputStoreState::Unavailable {
                            reason: reason.clone(),
                        };
                        return Ok(AcquireStoreOutcome::Omitted(reason));
                    }
                };
                if let Some(pin) = existing_pin {
                    // Recover automatically if a prior crash occurred at:
                    // - Cut C: after updating custody.chain, before creating custody.fgos.
                    // - Cut A: after renaming custody.fgos -> custody.seg-N.fgos, before
                    //          updating custody.chain (proven by exact pin + next segment).
                    let cut_c = verify_interrupted_rotation(&self.dir, self.scope, pin, live)?;
                    let cut_a = if cut_c {
                        false
                    } else {
                        recover_cut_a_interrupted_rotation(&self.dir, self.scope, pin, live)?
                    };
                    if !cut_c && !cut_a {
                        let reason = "output store custody journal missing while anti-rollback pin exists; run `fg artifact quarantine-output-store` to set aside the damaged store and continue".to_owned();
                        self.state = RunOutputStoreState::Unavailable {
                            reason: reason.clone(),
                        };
                        return Ok(AcquireStoreOutcome::Omitted(reason));
                    }
                }
                match FileOutputStore::create(&journal_path, self.scope, self.limits) {
                    Ok(store) => {
                        let pin = store.pin();
                        match write_pin_atomic(&self.dir, &pin_path, pin, live) {
                            Ok(()) => Ok(AcquireStoreOutcome::Active {
                                store,
                                pin_synced: true,
                            }),
                            Err(error) if !live() => Err(error),
                            Err(error) => {
                                self.state = RunOutputStoreState::Unavailable {
                                    reason: error.clone(),
                                };
                                Ok(AcquireStoreOutcome::Omitted(error))
                            }
                        }
                    }
                    Err(OutputStoreRefusal::Cancelled) => {
                        Err("request stopped while creating output store".into())
                    }
                    Err(OutputStoreRefusal::LockUnavailable) => {
                        Ok(AcquireStoreOutcome::Omitted(format_custody_omission(
                            "create output store",
                            OutputStoreRefusal::LockUnavailable,
                        )))
                    }
                    Err(refusal) => {
                        let reason = format_custody_omission("create output store", refusal);
                        self.state = RunOutputStoreState::Unavailable {
                            reason: reason.clone(),
                        };
                        Ok(AcquireStoreOutcome::Omitted(reason))
                    }
                }
            }
            Err(error) => {
                let reason = format!("inspect output store journal: {error}");
                self.state = RunOutputStoreState::Unavailable {
                    reason: reason.clone(),
                };
                Ok(AcquireStoreOutcome::Omitted(reason))
            }
            Ok(_) => {
                let minimum = match read_pin_file(&pin_path) {
                    Ok(pin) => pin,
                    Err(refusal) => {
                        let reason = format_custody_omission("read output store pin", refusal);
                        self.state = RunOutputStoreState::Unavailable {
                            reason: reason.clone(),
                        };
                        return Ok(AcquireStoreOutcome::Omitted(reason));
                    }
                };
                match FileOutputStore::open(&journal_path, self.scope, self.limits, minimum, live) {
                    Ok(store) => {
                        let pin_synced = minimum == Some(store.pin());
                        Ok(AcquireStoreOutcome::Active { store, pin_synced })
                    }
                    Err(OutputStoreRefusal::Cancelled) => {
                        Err("request stopped while opening output store".into())
                    }
                    Err(OutputStoreRefusal::LockUnavailable) => {
                        Ok(AcquireStoreOutcome::Omitted(format_custody_omission(
                            "open output store",
                            OutputStoreRefusal::LockUnavailable,
                        )))
                    }
                    Err(OutputStoreRefusal::CheckpointMismatch)
                        if minimum.is_some()
                            && is_cut_b_empty_journal(
                                &self.dir,
                                &journal_path,
                                self.scope,
                                minimum.expect("checked is_some"),
                                live,
                            )? =>
                    {
                        // Cut B: fresh header-only custody.fgos was created after
                        // custody.chain was updated, but process exited before
                        // custody.pin was rewritten. Reopen with no minimum,
                        // verify empty header, and commit the new custody.pin.
                        match FileOutputStore::open(&journal_path, self.scope, self.limits, None, live)
                        {
                            Ok(store) if store.pin().byte_len() == HEADER_BYTES => {
                                match write_pin_atomic(&self.dir, &pin_path, store.pin(), live) {
                                    Ok(()) => Ok(AcquireStoreOutcome::Active {
                                        store,
                                        pin_synced: true,
                                    }),
                                    Err(error) if !live() => Err(error),
                                    Err(error) => {
                                        self.state = RunOutputStoreState::Unavailable {
                                            reason: error.clone(),
                                        };
                                        Ok(AcquireStoreOutcome::Omitted(error))
                                    }
                                }
                            }
                            Ok(_) => {
                                let reason = format_custody_omission(
                                    "open output store",
                                    OutputStoreRefusal::CheckpointMismatch,
                                );
                                self.state = RunOutputStoreState::Unavailable {
                                    reason: reason.clone(),
                                };
                                Ok(AcquireStoreOutcome::Omitted(reason))
                            }
                            Err(OutputStoreRefusal::Cancelled) => Err(
                                "request stopped while completing interrupted output store rotation"
                                    .into(),
                            ),
                            Err(refusal) => {
                                let reason = format_custody_omission("open output store", refusal);
                                self.state = RunOutputStoreState::Unavailable {
                                    reason: reason.clone(),
                                };
                                Ok(AcquireStoreOutcome::Omitted(reason))
                            }
                        }
                    }
                    Err(OutputStoreRefusal::JournalFull) => {
                        // A valid journal created under a higher entry limit
                        // can be safely rotated when reopened with a tighter
                        // configured limit; corrupt journals still fail closed.
                        match FileOutputStore::open(
                            &journal_path,
                            self.scope,
                            OutputStoreLimits::default(),
                            minimum,
                            live,
                        ) {
                            Ok(existing) if existing.pin().byte_len() > HEADER_BYTES => {
                                match rotate_active_segment(
                                    &self.dir,
                                    self.scope,
                                    self.limits,
                                    existing,
                                    live,
                                ) {
                                    Ok(fresh) => Ok(AcquireStoreOutcome::Active {
                                        store: fresh,
                                        pin_synced: true,
                                    }),
                                    Err(error) if !live() => Err(error),
                                    Err(error) => {
                                        self.state = RunOutputStoreState::Unavailable {
                                            reason: error.clone(),
                                        };
                                        Ok(AcquireStoreOutcome::Omitted(error))
                                    }
                                }
                            }
                            Ok(_) => {
                                let reason = format_custody_omission(
                                    "open output store",
                                    OutputStoreRefusal::JournalFull,
                                );
                                self.state = RunOutputStoreState::Unavailable {
                                    reason: reason.clone(),
                                };
                                Ok(AcquireStoreOutcome::Omitted(reason))
                            }
                            Err(OutputStoreRefusal::Cancelled) => {
                                Err("request stopped while verifying full output store".into())
                            }
                            Err(refusal) => {
                                let reason = format_custody_omission("open output store", refusal);
                                self.state = RunOutputStoreState::Unavailable {
                                    reason: reason.clone(),
                                };
                                Ok(AcquireStoreOutcome::Omitted(reason))
                            }
                        }
                    }
                    Err(refusal) => {
                        let reason = format_custody_omission("open output store", refusal);
                        self.state = RunOutputStoreState::Unavailable {
                            reason: reason.clone(),
                        };
                        Ok(AcquireStoreOutcome::Omitted(reason))
                    }
                }
            }
        }
    }
}

enum AcquireStoreOutcome {
    Active {
        store: FileOutputStore,
        pin_synced: bool,
    },
    Omitted(String),
}

fn format_custody_omission(phase: &str, refusal: OutputStoreRefusal) -> String {
    let hint = match refusal {
        OutputStoreRefusal::CorruptJournal
        | OutputStoreRefusal::CheckpointMismatch
        | OutputStoreRefusal::ScopeMismatch
        | OutputStoreRefusal::FailedJournal => {
            "; run `fg artifact quarantine-output-store` to set aside the damaged store and continue"
        }
        _ => "",
    };
    format!("{phase}: {refusal}{hint}")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SegmentChainEntry {
    segment_number: u64,
    archived_pin: OutputStorePin,
    link_hash: [u8; 32],
}

fn segment_journal_name(segment_number: u64) -> String {
    format!("custody.seg-{segment_number:06}.fgos")
}

fn segment_pin_name(segment_number: u64) -> String {
    format!("custody.seg-{segment_number:06}.pin")
}

fn chain_header_bytes(scope: OutputStoreScope) -> [u8; CHAIN_HEADER_BYTES] {
    let mut header = [0u8; CHAIN_HEADER_BYTES];
    header[..8].copy_from_slice(CHAIN_MAGIC);
    header[8..40].copy_from_slice(scope.store_id.digest().bytes().as_bytes());
    header
}

fn compute_chain_link_hash(
    previous_link: &[u8; 32],
    segment_number: u64,
    archived_pin: OutputStorePin,
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(CHAIN_LINK_DOMAIN.len() + 32 + 8 + 8 + 32);
    preimage.extend_from_slice(CHAIN_LINK_DOMAIN);
    preimage.extend_from_slice(previous_link);
    preimage.extend_from_slice(&segment_number.to_be_bytes());
    preimage.extend_from_slice(&archived_pin.byte_len().to_be_bytes());
    preimage.extend_from_slice(archived_pin.tail().digest().bytes().as_bytes());
    sha256_digest(&preimage)
}

fn read_segment_chain(
    dir: &Path,
    scope: OutputStoreScope,
) -> Result<Vec<SegmentChainEntry>, OutputStoreRefusal> {
    let chain_path = dir.join("custody.chain");
    let meta = match fs::symlink_metadata(&chain_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
        Ok(meta) => meta,
    };
    let max_bytes = (CHAIN_HEADER_BYTES + MAX_ARCHIVED_SEGMENTS * CHAIN_ENTRY_BYTES) as u64;
    if !meta.file_type().is_file()
        || (meta.mode() & 0o077) != 0
        || meta.nlink() != 1
        || meta.len() < CHAIN_HEADER_BYTES as u64
        || meta.len() > max_bytes
    {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    let body_len = (meta.len() as usize) - CHAIN_HEADER_BYTES;
    if !body_len.is_multiple_of(CHAIN_ENTRY_BYTES) {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    let bytes = fs::read(&chain_path).map_err(|_| OutputStoreRefusal::StorageUnavailable)?;
    if bytes.len() != meta.len() as usize {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    let expected_header = chain_header_bytes(scope);
    if &bytes[..8] != CHAIN_MAGIC {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    if &bytes[8..CHAIN_HEADER_BYTES] != &expected_header[8..CHAIN_HEADER_BYTES] {
        return Err(OutputStoreRefusal::ScopeMismatch);
    }
    let mut previous_link = sha256_digest(&expected_header);
    let count = body_len / CHAIN_ENTRY_BYTES;
    let mut entries = Vec::with_capacity(count);
    for idx in 0..count {
        let base = CHAIN_HEADER_BYTES + idx * CHAIN_ENTRY_BYTES;
        let segment_number = u64::from_be_bytes(
            bytes[base..base + 8]
                .try_into()
                .map_err(|_| OutputStoreRefusal::CorruptJournal)?,
        );
        if segment_number != (idx as u64) + 1 {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        let archived_byte_len = u64::from_be_bytes(
            bytes[base + 8..base + 16]
                .try_into()
                .map_err(|_| OutputStoreRefusal::CorruptJournal)?,
        );
        let tail_bytes = DigestBytes::try_new(&bytes[base + 16..base + 48])
            .map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        let tail_digest = Digest::new(DigestAlgorithm::Sha256.id(), tail_bytes);
        let tail = Commitment::try_from_digest(tail_digest)
            .map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        let archived_pin = OutputStorePin::new(archived_byte_len, tail);
        let expected_link = compute_chain_link_hash(&previous_link, segment_number, archived_pin);
        let stored_link: [u8; 32] = bytes[base + 48..base + 80]
            .try_into()
            .map_err(|_| OutputStoreRefusal::CorruptJournal)?;
        if stored_link != expected_link {
            return Err(OutputStoreRefusal::CorruptJournal);
        }
        previous_link = stored_link;
        entries.push(SegmentChainEntry {
            segment_number,
            archived_pin,
            link_hash: stored_link,
        });
    }
    Ok(entries)
}

fn write_segment_chain_atomic(
    dir: &Path,
    scope: OutputStoreScope,
    entries: &[SegmentChainEntry],
    live: &dyn Fn() -> bool,
) -> Result<(), String> {
    if !live() {
        return Err("request stopped before output store chain persistence".into());
    }
    let header = chain_header_bytes(scope);
    let mut encoded = Vec::with_capacity(CHAIN_HEADER_BYTES + entries.len() * CHAIN_ENTRY_BYTES);
    encoded.extend_from_slice(&header);
    for entry in entries {
        encoded.extend_from_slice(&entry.segment_number.to_be_bytes());
        encoded.extend_from_slice(&entry.archived_pin.byte_len().to_be_bytes());
        encoded.extend_from_slice(entry.archived_pin.tail().digest().bytes().as_bytes());
        encoded.extend_from_slice(&entry.link_hash);
    }
    let chain_path = dir.join("custody.chain");
    let seq = NEXT_PENDING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pending = dir.join(format!(
        ".custody.chain.{}.{seq}.pending",
        std::process::id()
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        if !live() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "request stopped before output store chain rename",
            ));
        }
        fs::rename(&pending, &chain_path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_res {
        let _ = fs::remove_file(&pending);
        return Err(format!("persist output store segment chain: {error}"));
    }
    Ok(())
}

fn open_readonly_bounded(
    path: &Path,
    scope: OutputStoreScope,
    limits: OutputStoreLimits,
    minimum: Option<OutputStorePin>,
    live: &dyn Fn() -> bool,
) -> Result<FileOutputStore, OutputStoreRefusal> {
    let started = Instant::now();
    loop {
        if !live() {
            return Err(OutputStoreRefusal::Cancelled);
        }
        match FileOutputStore::open_readonly(path, scope, limits, minimum, live) {
            Err(OutputStoreRefusal::LockUnavailable) if started.elapsed() < STORE_LOCK_WAIT => {
                std::thread::sleep(STORE_LOCK_POLL);
            }
            other => return other,
        }
    }
}

/// Acquires a shared (reader) or exclusive (writer) advisory lock on
/// `custody.lock` inside `dir` with bounded wait and cooperative cancellation.
/// Readers pass `create_if_missing = false` so `fg artifact inspect` never
/// creates files in an existing directory.
fn acquire_store_lock(
    dir: &Path,
    create_if_missing: bool,
    shared: bool,
    live: &dyn Fn() -> bool,
) -> Result<Option<File>, OutputStoreRefusal> {
    if !live() {
        return Err(OutputStoreRefusal::Cancelled);
    }
    let lock_path = dir.join("custody.lock");
    let started = Instant::now();
    loop {
        if !live() {
            return Err(OutputStoreRefusal::Cancelled);
        }
        let file = match fs::symlink_metadata(&lock_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !create_if_missing {
                    return Ok(None);
                }
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&lock_path)
                {
                    Ok(created) => {
                        File::open(dir)
                            .and_then(|d| d.sync_all())
                            .map_err(|_| OutputStoreRefusal::StorageUnavailable)?;
                        created
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
                }
            }
            Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
            Ok(meta) => {
                if !meta.file_type().is_file() || (meta.mode() & 0o077) != 0 || meta.nlink() != 1 {
                    return Err(OutputStoreRefusal::StorageUnavailable);
                }
                let mut opts = OpenOptions::new();
                opts.read(true);
                if !shared {
                    opts.write(true);
                }
                match opts.open(&lock_path) {
                    Ok(opened) => opened,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
                }
            }
        };
        let locked = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match locked {
            Ok(()) => {
                let actual = file
                    .metadata()
                    .map_err(|_| OutputStoreRefusal::StorageUnavailable)?;
                let named = match fs::symlink_metadata(&lock_path) {
                    Ok(meta) => meta,
                    Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
                };
                if !actual.is_file()
                    || !named.is_file()
                    || (actual.mode() & 0o077) != 0
                    || actual.nlink() != 1
                    || (actual.dev(), actual.ino()) != (named.dev(), named.ino())
                {
                    return Err(OutputStoreRefusal::StorageUnavailable);
                }
                return Ok(Some(file));
            }
            Err(std::fs::TryLockError::WouldBlock) if started.elapsed() < STORE_LOCK_WAIT => {
                std::thread::sleep(STORE_LOCK_POLL);
            }
            Err(_) => return Err(OutputStoreRefusal::LockUnavailable),
        }
    }
}

fn verify_interrupted_rotation(
    dir: &Path,
    scope: OutputStoreScope,
    pin: OutputStorePin,
    live: &dyn Fn() -> bool,
) -> Result<bool, String> {
    let chain = match read_segment_chain(dir, scope) {
        Ok(entries) => entries,
        Err(_) => return Ok(false),
    };
    let Some(last) = chain.last() else {
        return Ok(false);
    };
    if last.archived_pin != pin {
        return Ok(false);
    }
    let seg_pin_path = dir.join(segment_pin_name(last.segment_number));
    match read_pin_file(&seg_pin_path) {
        Ok(Some(stored_pin)) if stored_pin == pin => {}
        _ => return Ok(false),
    }
    let seg_journal = dir.join(segment_journal_name(last.segment_number));
    match open_readonly_bounded(
        &seg_journal,
        scope,
        OutputStoreLimits::default(),
        Some(pin),
        live,
    ) {
        Ok(seg_store) => Ok(seg_store.pin() == pin),
        Err(OutputStoreRefusal::Cancelled) => {
            Err("request stopped while verifying archived output store segment".into())
        }
        Err(_) => Ok(false),
    }
}

/// Deterministically recognizes Cut A (process killed after renaming
/// `custody.fgos` -> `custody.seg-N.fgos` and before `custody.chain` was
/// written) and completes chain persistence without losing any receipts.
fn recover_cut_a_interrupted_rotation(
    dir: &Path,
    scope: OutputStoreScope,
    pin: OutputStorePin,
    live: &dyn Fn() -> bool,
) -> Result<bool, String> {
    let mut chain = match read_segment_chain(dir, scope) {
        Ok(entries) => entries,
        Err(_) => return Ok(false),
    };
    if chain.len() >= MAX_ARCHIVED_SEGMENTS {
        return Ok(false);
    }
    let next_segment = (chain.len() as u64) + 1;
    let seg_journal = dir.join(segment_journal_name(next_segment));
    let seg_pin_path = dir.join(segment_pin_name(next_segment));
    if fs::symlink_metadata(&seg_journal).is_err() {
        return Ok(false);
    }
    match open_readonly_bounded(
        &seg_journal,
        scope,
        OutputStoreLimits::default(),
        Some(pin),
        live,
    ) {
        Ok(seg_store) if seg_store.pin() == pin => {}
        Err(OutputStoreRefusal::Cancelled) => {
            return Err("request stopped while verifying unchained archived segment".into());
        }
        _ => return Ok(false),
    }
    match read_pin_file(&seg_pin_path) {
        Ok(Some(existing)) if existing == pin => {}
        Ok(None) => {
            write_pin_atomic(dir, &seg_pin_path, pin, live)?;
        }
        _ => return Ok(false),
    }
    let previous_link = chain.last().map_or_else(
        || sha256_digest(&chain_header_bytes(scope)),
        |e| e.link_hash,
    );
    let link_hash = compute_chain_link_hash(&previous_link, next_segment, pin);
    chain.push(SegmentChainEntry {
        segment_number: next_segment,
        archived_pin: pin,
        link_hash,
    });
    write_segment_chain_atomic(dir, scope, &chain, live)?;
    Ok(true)
}

/// Deterministically recognizes Cut B (process killed after creating the new
/// 72-byte header-only `custody.fgos`, before rewriting `custody.pin`, while
/// `custody.pin` still matches the verified tip of `custody.chain`).
fn is_cut_b_empty_journal(
    dir: &Path,
    journal_path: &Path,
    scope: OutputStoreScope,
    pin: OutputStorePin,
    live: &dyn Fn() -> bool,
) -> Result<bool, String> {
    let Ok(meta) = fs::symlink_metadata(journal_path) else {
        return Ok(false);
    };
    if !meta.file_type().is_file()
        || (meta.mode() & 0o077) != 0
        || meta.nlink() != 1
        || meta.len() != HEADER_BYTES
    {
        return Ok(false);
    }
    verify_interrupted_rotation(dir, scope, pin, live)
}

fn rotate_active_segment(
    dir: &Path,
    scope: OutputStoreScope,
    limits: OutputStoreLimits,
    active_store: FileOutputStore,
    live: &dyn Fn() -> bool,
) -> Result<FileOutputStore, String> {
    if !live() {
        return Err("request stopped before output store segment rotation".into());
    }
    let archived_pin = active_store.pin();
    let mut chain = read_segment_chain(dir, scope)
        .map_err(|e| format_custody_omission("read output store segment chain", e))?;
    if chain.len() >= MAX_ARCHIVED_SEGMENTS {
        return Err("output store archived segment limit exceeded".into());
    }
    let next_segment = (chain.len() as u64) + 1;
    let seg_journal_path = dir.join(segment_journal_name(next_segment));
    let seg_pin_path = dir.join(segment_pin_name(next_segment));
    if fs::symlink_metadata(&seg_journal_path).is_ok()
        || fs::symlink_metadata(&seg_pin_path).is_ok()
    {
        return Err(format!(
            "output store archived segment {next_segment:06} already exists; run `fg artifact quarantine-output-store` to set aside the damaged store and continue"
        ));
    }

    // Release the exclusive advisory lock on custody.fgos before renaming it.
    drop(active_store);

    let seq = NEXT_PENDING_SEQ.fetch_add(1, Ordering::Relaxed);
    let seg_pin_pending = dir.join(format!(
        ".custody.seg-{next_segment:06}.pin.{}.{seq}.pending",
        std::process::id()
    ));
    let encoded_pin = encode_pin(archived_pin);
    let stage_pin = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&seg_pin_pending)?;
        file.write_all(&encoded_pin)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = stage_pin {
        let _ = fs::remove_file(&seg_pin_pending);
        return Err(format!("stage archived output store pin: {error}"));
    }

    let journal_path = dir.join("custody.fgos");
    let pin_path = dir.join("custody.pin");
    if let Err(error) = fs::rename(&journal_path, &seg_journal_path) {
        let _ = fs::remove_file(&seg_pin_pending);
        return Err(format!("archive full output store segment: {error}"));
    }
    if let Err(error) = fs::rename(&seg_pin_pending, &seg_pin_path) {
        let _ = fs::remove_file(&seg_pin_pending);
        return Err(format!("install archived output store pin: {error}"));
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("sync archived output store segment: {e}"))?;

    let previous_link = chain.last().map_or_else(
        || sha256_digest(&chain_header_bytes(scope)),
        |e| e.link_hash,
    );
    let link_hash = compute_chain_link_hash(&previous_link, next_segment, archived_pin);
    chain.push(SegmentChainEntry {
        segment_number: next_segment,
        archived_pin,
        link_hash,
    });
    write_segment_chain_atomic(dir, scope, &chain, live)?;

    let fresh_store = FileOutputStore::create(&journal_path, scope, limits)
        .map_err(|e| format_custody_omission("create rotated output store segment", e))?;
    write_pin_atomic(dir, &pin_path, fresh_store.pin(), live)?;
    Ok(fresh_store)
}

/// Validates a custom or default trust domain string for BOTH `LocalArtifactStore`
/// (`ArtifactScope`) and `fgit_runner::TrustDomain` (`RunnerText`).
pub(super) fn validate_trust_domain(trust_domain: &str) -> Result<(), &'static str> {
    if trust_domain.is_empty() || trust_domain.len() > 64 {
        return Err("artifact trust domain must be 1..=64 ASCII graphic bytes");
    }
    if !trust_domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("artifact trust domain must contain only ASCII [A-Za-z0-9._-]");
    }
    RunnerText::parse("trust_domain", trust_domain)
        .map(|_| ())
        .map_err(|_| "artifact trust domain rejected by runner trust parser")
}

struct ObservedJobSubstrate(Option<SubstrateObservation>);

impl ContainmentSubstrate for ObservedJobSubstrate {
    fn launch(&mut self, _plan: &SandboxPlan) -> Result<SubstrateObservation, SubstrateRefusal> {
        self.0.take().ok_or(SubstrateRefusal::NoCapacity)
    }
}

fn canonical_step_runner_text(job_id: &str) -> Result<RunnerText, String> {
    if let Ok(text) = RunnerText::parse("step_id", job_id) {
        return Ok(text);
    }
    let hashed = format!("job-sha256-{}", hex(&sha256_digest(job_id.as_bytes())));
    RunnerText::parse("step_id", &hashed).map_err(|e| format!("canonical job step id: {e}"))
}

fn compute_steps_commitment(
    job_id: &str,
    job_def: Option<&WorkflowJob>,
    report_steps: Option<&JobReport>,
) -> Commitment {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(STEP_SCRIPT_DOMAIN);
    bytes.extend_from_slice(job_id.as_bytes());
    bytes.push(0);
    if let Some(job) = job_def {
        bytes.extend_from_slice(job.runs_on.as_bytes());
        bytes.push(0);
        for need in &job.needs {
            bytes.extend_from_slice(need.as_bytes());
            bytes.push(0);
        }
        bytes.extend_from_slice(&(job.steps.len() as u32).to_be_bytes());
        for step in &job.steps {
            let script_digest = sha256_digest(step.run.as_bytes());
            bytes.extend_from_slice(&script_digest);
            bytes.push(u8::from(step.continue_on_error));
            if let Some(id) = &step.id {
                bytes.extend_from_slice(id.as_bytes());
            }
            bytes.push(0);
            if let Some(dir) = step.context.working_directory() {
                bytes.extend_from_slice(dir.as_bytes());
            }
            bytes.push(0);
            for (k, v) in step.context.environment() {
                bytes.extend_from_slice(k.as_bytes());
                bytes.push(b'=');
                bytes.extend_from_slice(v.as_bytes());
                bytes.push(0);
            }
        }
    } else if let Some(report) = report_steps {
        bytes.extend_from_slice(&(report.steps.len() as u32).to_be_bytes());
        for step in &report.steps {
            bytes.extend_from_slice(&(step.index as u32).to_be_bytes());
            bytes.extend_from_slice(step.script.digest().bytes().as_bytes());
            bytes.push(u8::from(step.continue_on_error));
        }
    }
    Commitment::of_bytes(&bytes)
}

const fn format_token(format: GitHashAlgorithm) -> &'static str {
    match format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    }
}

fn verify_private_directory(dir: &Path) -> Result<(), OutputStoreRefusal> {
    let meta = fs::symlink_metadata(dir).map_err(|_| OutputStoreRefusal::StorageUnavailable)?;
    if !meta.file_type().is_dir() || (meta.mode() & 0o077) != 0 {
        return Err(OutputStoreRefusal::StorageUnavailable);
    }
    Ok(())
}

fn ensure_private_directory(artifact_root: &Path, dir: &Path) -> Result<(), String> {
    let root_meta = fs::symlink_metadata(artifact_root)
        .map_err(|e| format!("inspect artifact root for output store: {e}"))?;
    if !root_meta.file_type().is_dir() || (root_meta.mode() & 0o077) != 0 {
        return Err("artifact root must be a private 0700 directory".into());
    }
    match fs::symlink_metadata(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("create output store directory: {e}"))?;
            File::open(artifact_root)
                .and_then(|root| root.sync_all())
                .map_err(|e| format!("sync artifact root after output store creation: {e}"))?;
            Ok(())
        }
        Err(error) => Err(format!("inspect output store directory: {error}")),
        Ok(meta) => {
            if !meta.file_type().is_dir() || (meta.mode() & 0o077) != 0 {
                return Err("output store directory must be a private 0700 directory".into());
            }
            Ok(())
        }
    }
}

fn decode_pin(bytes: &[u8]) -> Result<OutputStorePin, OutputStoreRefusal> {
    if bytes.len() != PIN_BYTES || &bytes[..8] != PIN_MAGIC {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    let byte_len = u64::from_be_bytes(
        bytes[8..16]
            .try_into()
            .map_err(|_| OutputStoreRefusal::CorruptJournal)?,
    );
    let digest_bytes =
        DigestBytes::try_new(&bytes[16..48]).map_err(|_| OutputStoreRefusal::CorruptJournal)?;
    let digest = Digest::new(DigestAlgorithm::Sha256.id(), digest_bytes);
    let tail =
        Commitment::try_from_digest(digest).map_err(|_| OutputStoreRefusal::CorruptJournal)?;
    Ok(OutputStorePin::new(byte_len, tail))
}

fn encode_pin(pin: OutputStorePin) -> [u8; PIN_BYTES] {
    let mut encoded = [0u8; PIN_BYTES];
    encoded[..8].copy_from_slice(PIN_MAGIC);
    encoded[8..16].copy_from_slice(&pin.byte_len().to_be_bytes());
    encoded[16..48].copy_from_slice(pin.tail().digest().bytes().as_bytes());
    encoded
}

fn write_pin_atomic(
    dir: &Path,
    pin_path: &Path,
    pin: OutputStorePin,
    live: &dyn Fn() -> bool,
) -> Result<(), String> {
    if !live() {
        return Err("request stopped before output store pin persistence".into());
    }
    let encoded = encode_pin(pin);

    let seq = NEXT_PENDING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pending = dir.join(format!(".custody.pin.{}.{seq}.pending", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        if !live() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "request stopped before output store pin rename",
            ));
        }
        fs::rename(&pending, pin_path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_res {
        let _ = fs::remove_file(&pending);
        return Err(format!("persist output store pin: {error}"));
    }
    Ok(())
}

fn persist_receipt_sidecar_locked(
    dir: &Path,
    trust: &TrustDomain,
    capsule: &BuildInputCapsule,
    run_id: ExecutionRunId,
    receipt: &CheckReceipt,
    limits: OutputStoreLimits,
    live: &dyn Fn() -> bool,
) -> Result<Option<String>, String> {
    if !live() {
        return Err("request stopped before receipt sidecar write".into());
    }
    let receipt_digest = check_receipt_digest(receipt);
    let receipt_hex = hex(receipt_digest.bytes().as_bytes());
    let receipts_dir = dir.join("receipts");
    match fs::symlink_metadata(&receipts_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Err(error) = fs::DirBuilder::new().mode(0o700).create(&receipts_dir) {
                return Ok(Some(format!("create receipt sidecar directory: {error}")));
            }
            if let Err(error) = File::open(dir).and_then(|d| d.sync_all()) {
                return Ok(Some(format!(
                    "sync output store directory after creating receipts/: {error}"
                )));
            }
        }
        Err(error) => {
            return Ok(Some(format!("inspect receipt sidecar directory: {error}")));
        }
        Ok(meta) => {
            if !meta.file_type().is_dir() || (meta.mode() & 0o077) != 0 {
                return Ok(Some(
                    "receipt sidecar directory must be a private 0700 directory".into(),
                ));
            }
        }
    }

    let execution =
        match RetainedOutputExecution::new(trust, capsule.clone(), run_id, receipt.clone()) {
            Ok(execution) => execution,
            Err(refusal) => {
                return Ok(Some(format_custody_omission(
                    "validate receipt sidecar",
                    refusal,
                )));
            }
        };
    let encoded = match encode_retained_receipt(trust, &execution, limits, live) {
        Ok(bytes) => bytes,
        Err(OutputStoreRefusal::Cancelled) => {
            return Err("request stopped while encoding receipt sidecar".into());
        }
        Err(refusal) => {
            return Ok(Some(format_custody_omission(
                "encode receipt sidecar",
                refusal,
            )));
        }
    };

    let final_path = receipts_dir.join(format!("{receipt_hex}.fgrc"));
    match fs::symlink_metadata(&final_path) {
        Ok(meta) => {
            if meta.file_type().is_file()
                && (meta.mode() & 0o077) == 0
                && meta.nlink() == 1
                && meta.len() == encoded.len() as u64
                && fs::read(&final_path).ok().as_deref() == Some(encoded.as_slice())
            {
                return Ok(None);
            }
            return Ok(Some(
                "existing receipt sidecar file conflicts with verified receipt bytes; run `fg artifact quarantine-output-store` to set aside the damaged store".into(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Ok(Some(format!("inspect receipt sidecar file: {error}")));
        }
    }

    let seq = NEXT_PENDING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pending = receipts_dir.join(format!(
        ".{receipt_hex}.{}.{seq}.pending",
        std::process::id()
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        if !live() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "request stopped before receipt sidecar rename",
            ));
        }
        fs::rename(&pending, &final_path)?;
        File::open(&receipts_dir)?.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_res {
        let _ = fs::remove_file(&pending);
        if !live() {
            return Err(format!(
                "request stopped persisting receipt sidecar: {error}"
            ));
        }
        return Ok(Some(format!("persist receipt sidecar: {error}")));
    }
    Ok(None)
}

fn read_receipt_sidecar(
    dir: &Path,
    trust: &TrustDomain,
    receipt_digest: Digest,
    live: &dyn Fn() -> bool,
) -> Result<Option<RetainedOutputExecution>, OutputStoreRefusal> {
    if !live() {
        return Err(OutputStoreRefusal::Cancelled);
    }
    let receipts_dir = dir.join("receipts");
    match fs::symlink_metadata(&receipts_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
        Ok(meta) => {
            if !meta.file_type().is_dir() || (meta.mode() & 0o077) != 0 {
                return Err(OutputStoreRefusal::StorageUnavailable);
            }
        }
    }
    let receipt_hex = hex(receipt_digest.bytes().as_bytes());
    let sidecar_path = receipts_dir.join(format!("{receipt_hex}.fgrc"));
    let limits = OutputStoreLimits::default();
    match fs::symlink_metadata(&sidecar_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(OutputStoreRefusal::StorageUnavailable),
        Ok(meta) => {
            if !meta.file_type().is_file()
                || (meta.mode() & 0o077) != 0
                || meta.nlink() != 1
                || meta.len() > limits.record_bytes as u64
            {
                return Err(OutputStoreRefusal::CorruptJournal);
            }
        }
    }
    let bytes = fs::read(&sidecar_path).map_err(|_| OutputStoreRefusal::StorageUnavailable)?;
    let execution = decode_retained_receipt(trust, &bytes, limits, live)?;
    if check_receipt_digest(execution.receipt()) != receipt_digest {
        return Err(OutputStoreRefusal::CorruptJournal);
    }
    Ok(Some(execution))
}
