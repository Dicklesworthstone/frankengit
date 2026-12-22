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

use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_resource::kinds::{ContainmentClass, ExitClass, RunnerReaped};
use fgit_runner::output_store::{
    FileOutputStore, OutputStoreLimits, OutputStorePin, OutputStoreRefusal, OutputStoreScope,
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
const POLICY_EPOCH_V1: &str = "trusted-local-policy-epoch-v1";
const TOOLCHAIN_V1: &str = "fgit-trusted-local/v1";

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
    let pin_path = dir.join("custody.pin");
    match fs::symlink_metadata(&pin_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(OutputStoreRefusal::StorageUnavailable),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.len() != PIN_BYTES as u64 {
                return Err(OutputStoreRefusal::CorruptJournal);
            }
            let bytes = fs::read(&pin_path).map_err(|_| OutputStoreRefusal::StorageUnavailable)?;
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

/// Persists one successful `(capsule, check_receipt)` into the isolated
/// [`FileOutputStore`] root-last, enforcing anti-rollback via `custody.pin`.
pub(super) fn record_in_file_output_store(
    artifact_root: &Path,
    tenant: TenantId,
    repository: RepositoryId,
    incarnation: RepositoryIncarnationId,
    trust_domain: &str,
    run_id: [u8; 16],
    job_index: usize,
    job_id: &str,
    capsule: &BuildInputCapsule,
    receipt: &CheckReceipt,
    live: &dyn Fn() -> bool,
) -> Result<OutputStorePin, String> {
    if !live() {
        return Err("request stopped before output store custody publication".into());
    }
    let scope = output_store_scope(tenant, repository, incarnation, trust_domain);
    let dir = output_store_directory(artifact_root, scope);
    ensure_private_directory(artifact_root, &dir)?;
    let journal_path = dir.join("custody.fgos");
    let pin_path = dir.join("custody.pin");
    let limits = OutputStoreLimits::default();

    let mut store = match fs::symlink_metadata(&journal_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if fs::symlink_metadata(&pin_path).is_ok() {
                return Err(
                    "output store custody journal missing while anti-rollback pin exists".into(),
                );
            }
            FileOutputStore::create(&journal_path, scope, limits)
                .map_err(|e| format!("create output store: {e}"))?
        }
        Err(error) => return Err(format!("inspect output store journal: {error}")),
        Ok(_) => {
            let minimum =
                read_output_store_pin(artifact_root, tenant, repository, incarnation, trust_domain)
                    .map_err(|e| format!("read output store pin: {e}"))?;
            FileOutputStore::open(&journal_path, scope, limits, minimum, live)
                .map_err(|e| format!("open output store: {e}"))?
        }
    };

    let trust = TrustDomain::new(
        RunnerText::parse("trust_domain", trust_domain)
            .map_err(|e| format!("runner trust domain: {e}"))?,
    );
    let step = lowered_job_step(job_id)?;
    let already_retained = store
        .retained_execution(&trust, capsule, &step)
        .map_err(|e| format!("inspect retained execution: {e}"))?
        .is_some();

    if !already_retained {
        let seed = Commitment::of_bytes(SPOT_CHECK_SEED_DOMAIN);
        let schedule = SpotCheckSchedule::new(0, 1, seed)
            .map_err(|e| format!("output store schedule: {e}"))?;
        let record_policy = ReusePolicy::new(vec![step.step_id().clone()], schedule)
            .map_err(|e| format!("output store record policy: {e}"))?;
        let exec_run_id = ExecutionRunId::parse(&format!("run-{}-j{job_index:03}", hex(&run_id)))
            .map_err(|e| format!("output store run id: {e}"))?;
        store
            .record_execution(
                trust,
                capsule,
                &step,
                &record_policy,
                exec_run_id,
                receipt,
                live,
            )
            .map_err(|e| format!("record output store execution: {e}"))?;
    }

    let pin = store.pin();
    write_pin_atomic(&dir, &pin_path, pin, live)?;
    Ok(pin)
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

fn write_pin_atomic(
    dir: &Path,
    pin_path: &Path,
    pin: OutputStorePin,
    live: &dyn Fn() -> bool,
) -> Result<(), String> {
    if !live() {
        return Err("request stopped before output store pin persistence".into());
    }
    let mut encoded = Vec::with_capacity(PIN_BYTES);
    encoded.extend_from_slice(PIN_MAGIC);
    encoded.extend_from_slice(&pin.byte_len().to_be_bytes());
    encoded.extend_from_slice(pin.tail().digest().bytes().as_bytes());

    let pending = dir.join(format!(".custody.pin.{}.pending", std::process::id()));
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
