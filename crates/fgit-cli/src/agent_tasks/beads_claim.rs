//! Real `br 0.7.6` Beads claim preparation, execution, and read-only
//! fresh-process reconciliation through `fgit_agent::beads` and `BeadsProcess`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fgit_agent::beads::{
    BEADS_PROFILE, BeadsClaimOutcome, BeadsClaimRequest, BeadsReadSource, BeadsTaskRecord,
    BeadsTransport, MAX_BEADS_JSON_BYTES, beads_adapter_identity, execute_beads_claim,
    reconcile_prepared_beads_claim,
};
use fgit_agent::run_checkpoint::RunCheckpoint;
use fgit_agent::{
    AgentChangePlan, AgentChangePlanSpec, AgentControlPulse, AgentSituationReceipt,
    AuthorityReadReceipt, ClassSet, EvidenceClass, IntentRun, LogicalTime, OperationClass,
    PlanApproval, PlanCheckpoint, PlanCheckpointId, PlanCheckpointPurpose, PlanEvidenceRequirement,
    PlanRequirementId, PlanStopConditionSet, PlanSurface, PlanSurfaceKind, RejectedShortcutSet,
    RunId, SituationComponent, SituationComponentKind, SituationOmissionReason, WorkConflict,
    WorkEligibilityInputs, WorkFrontier, WorkItem, WorkRankingInputs,
};
use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_node::{
    GitDaemonSessionTimeout, NodeConfig, NodeRequestContext, OneNode, TerminationSignals,
};
use fgit_resource::{Grade, ResourceVector};
use fgit_schema::json::{Value, number, object, text};
use fgit_types::{Digest, DigestBytes, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

use super::native::files;
use super::{Clock, hex, process};

const MAGIC: &[u8; 8] = b"FGBREQ01";
const MAX_BEADS_REQUEST_BYTES: usize = MAX_BEADS_JSON_BYTES + 128 * 1024;

pub(super) const CLAIM_USAGE: &str =
    "usage: fg agent task <prepare-claim|claim|reconcile> <storage-root> <tenant-id> <repository-id> <exact-beads-id>
  --trusted-local --sponsor <principal-id>
  --beads-root <absolute-beads-directory> --br <absolute-br-0.7.6-executable>
  [--object-format sha1|sha256] [--expires-after-secs <1..300>] [--max-output-bytes <1..8388608>]

  prepare-claim: --lease-secs <1..300> --approval-root <64-hex> --request-file <new-private-file>
  claim:         --request-file <file> --expected-request <64-hex> --expected-run <64-hex>
  reconcile:     --request-file <file> --expected-request <64-hex> --expected-run <64-hex>

Exit 0: confirmed/prepared; 2: refusal; 3: conflict; 4: needs reconciliation (never blindly retried).";

enum Action {
    PrepareClaim {
        lease_secs: u64,
        approval_root: Digest,
        request_file: PathBuf,
    },
    Claim {
        request_file: PathBuf,
        expected_request: [u8; 32],
        expected_run: [u8; 32],
    },
    Reconcile {
        request_file: PathBuf,
        expected_request: [u8; 32],
        expected_run: [u8; 32],
    },
}

struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    task: String,
    format: GitHashAlgorithm,
    sponsor: PrincipalId,
    beads_root: PathBuf,
    program: PathBuf,
    timeout: Duration,
    maximum: usize,
    action: Action,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredBeadsRequest {
    repository: RepositoryId,
    sponsor: PrincipalId,
    beads_id: String,
    beads_root: String,
    before_json: Vec<u8>,
    claimed_at: LogicalTime,
    expires_at: LogicalTime,
    approval_root: Digest,
    checkpoint: RunCheckpoint,
    expected_envelope_id: [u8; 32],
}

impl StoredBeadsRequest {
    fn encode(&self) -> Result<Vec<u8>, String> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(self.repository.as_bytes());
        out.extend_from_slice(self.sponsor.as_bytes());
        put_bytes(&mut out, self.beads_id.as_bytes())?;
        put_bytes(&mut out, self.beads_root.as_bytes())?;
        put_bytes(&mut out, &self.before_json)?;
        out.extend_from_slice(&self.claimed_at.value().to_be_bytes());
        out.extend_from_slice(&self.expires_at.value().to_be_bytes());
        out.extend_from_slice(self.approval_root.bytes().as_bytes());
        let checkpoint_bytes = self
            .checkpoint
            .encode()
            .map_err(|error| format!("cannot encode run checkpoint: {error}"))?;
        put_bytes(&mut out, &checkpoint_bytes)?;
        out.extend_from_slice(&self.expected_envelope_id);
        if out.len() > MAX_BEADS_REQUEST_BYTES {
            return Err("prepared Beads request exceeds byte bound".into());
        }
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BEADS_REQUEST_BYTES {
            return Err("prepared Beads request exceeds byte bound".into());
        }
        let mut input = bytes;
        if take(&mut input, 8)? != MAGIC {
            return Err("invalid Beads request file magic".into());
        }
        let repository = RepositoryId::from_bytes(take_array(&mut input)?);
        let sponsor = PrincipalId::from_bytes(take_array(&mut input)?);
        let beads_id = std::str::from_utf8(take_bytes(&mut input, 256)?)
            .map_err(|_| "invalid UTF-8 beads_id")?
            .to_owned();
        let beads_root = std::str::from_utf8(take_bytes(&mut input, 4096)?)
            .map_err(|_| "invalid UTF-8 beads_root")?
            .to_owned();
        let before_json = take_bytes(&mut input, MAX_BEADS_JSON_BYTES)?.to_vec();
        let claimed_at = LogicalTime::new(u64::from_be_bytes(take_array(&mut input)?));
        let expires_at = LogicalTime::new(u64::from_be_bytes(take_array(&mut input)?));
        let approval_bytes = take_array::<32>(&mut input)?;
        let approval_root = Digest::new(
            DigestAlgorithm::Sha256.id(),
            DigestBytes::try_new(&approval_bytes)
                .map_err(|_| "invalid approval_root digest bytes")?,
        );
        let checkpoint_bytes = take_bytes(&mut input, 64 * 1024)?;
        let checkpoint = RunCheckpoint::decode(checkpoint_bytes)
            .map_err(|error| format!("corrupt Beads run checkpoint: {error}"))?;
        let expected_envelope_id = take_array::<32>(&mut input)?;
        if !input.is_empty() {
            return Err("trailing bytes in prepared Beads request".into());
        }
        if beads_id.is_empty()
            || !Path::new(&beads_root).is_absolute()
            || before_json.is_empty()
            || approval_bytes == [0; 32]
            || expires_at <= claimed_at
            || expected_envelope_id == [0; 32]
        {
            return Err("corrupt prepared Beads request bounds".into());
        }
        let value = Self {
            repository,
            sponsor,
            beads_id,
            beads_root,
            before_json,
            claimed_at,
            expires_at,
            approval_root,
            checkpoint,
            expected_envelope_id,
        };
        if value.encode()? != bytes {
            return Err("non-canonical prepared Beads request".into());
        }
        Ok(value)
    }
}

pub(super) fn run_with(
    operation: &str,
    args: &[String],
    output: &mut impl Write,
) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(output, "{CLAIM_USAGE}").map_err(|error| error.to_string())?;
        return Ok(0);
    }
    let options = parse(operation, args)?;
    let lifetime = options.timeout.min(crate::command_timeout_duration());
    let clock = Clock::start(lifetime)?;
    let signals = TerminationSignals::install().map_err(|error| error.to_string())?;
    let node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|error| error.to_string())?;
    let request = node.command_request_context(Some(
        GitDaemonSessionTimeout::try_new(lifetime).map_err(|error| error.to_string())?,
    ));
    let outcome = signals
        .run_request(node.runtime(), &request, |request| {
            execute(&node, request, &clock, &options)
        })
        .map_err(|error| error.to_string())
        .and_then(|(operation, cleanup)| match (operation, cleanup) {
            (Ok(res), Ok(())) => Ok(res),
            (Err(error), Ok(())) => Err(error),
            (Ok(_), Err(error)) => {
                Err(format!("agent task signal monitor cleanup failed: {error}"))
            }
            (Err(error), Err(cleanup)) => {
                Err(format!("{error}; monitor cleanup failed: {cleanup}"))
            }
        });
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    let (document, exit) = match (outcome, cleanup) {
        (Ok(res), None) => res,
        (Err(error), None) => return Err(error),
        (Ok(_), Some(error)) => return Err(format!("agent task node shutdown failed: {error}")),
        (Err(error), Some(cleanup)) => {
            return Err(format!("{error}; node shutdown failed: {cleanup}"));
        }
    };
    output
        .write_all(document.as_bytes())
        .map_err(|error| error.to_string())?;
    if document.len() < options.maximum {
        output.write_all(b"\n").map_err(|error| error.to_string())?;
    }
    output.flush().map_err(|error| error.to_string())?;
    Ok(exit)
}

fn execute(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
) -> Result<(String, u8), String> {
    match &options.action {
        Action::PrepareClaim {
            lease_secs,
            approval_root,
            request_file,
        } => prepare_claim(
            node,
            request,
            clock,
            options,
            *lease_secs,
            *approval_root,
            request_file,
        ),
        Action::Claim {
            request_file,
            expected_request,
            expected_run,
        } => claim(
            node,
            request,
            clock,
            options,
            request_file,
            *expected_request,
            *expected_run,
        ),
        Action::Reconcile {
            request_file,
            expected_request,
            expected_run,
        } => reconcile(
            node,
            request,
            clock,
            options,
            request_file,
            *expected_request,
            *expected_run,
        ),
    }
}

fn prepare_claim(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    lease_secs: u64,
    approval_root: Digest,
    request_file: &Path,
) -> Result<(String, u8), String> {
    clock.check(request)?;
    let destination = files::Destination::prepare(request_file, &options.beads_root)?;
    let authenticated = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(request))
        .map_err(|error| error.to_string())?;
    let claimed_at = clock.now();
    let authority = AuthorityReadReceipt::from_authenticated_head(
        &authenticated,
        claimed_at,
        sha256_digest(b"frankengit/native-agent-beads-claim/v1"),
    )
    .map_err(|error| error.to_string())?;
    let live = || request.is_live();
    let now = || clock.now();
    let mut transport = process::BeadsProcess::open(
        &options.program,
        &options.beads_root,
        clock.deadline,
        &live,
        &now,
    )
    .map_err(|error| format!("Beads process profile refused: {error:?}"))?;
    let canonical_root = transport
        .root()
        .to_str()
        .ok_or("Beads root is not UTF-8")?
        .to_owned();
    let before_json = transport
        .show(&options.task, BeadsReadSource::Database)
        .map_err(|error| format!("Beads task read refused: {error:?}"))?;
    let record = BeadsTaskRecord::parse_show_json(&options.task, &before_json)
        .map_err(|error| error.to_string())?;

    let expires_at = LogicalTime::new(
        lease_secs
            .checked_mul(1_000_000_000)
            .and_then(|nanos| claimed_at.value().checked_add(nanos))
            .ok_or("Beads lease expiry overflow")?,
    );
    let scope = ClassSet::from_classes(&[
        OperationClass::TreeFsWorkspace,
        OperationClass::SubmitEvidence,
        OperationClass::ConsumeBudget,
    ]);
    let budget = ResourceVector::from_grades(&[
        (Grade::Bytes, MAX_BEADS_JSON_BYTES as u64),
        (Grade::CpuMicros, 30_000_000),
    ]);
    let seed =
        IntentRun::new_authenticated(RunId::new(0), authority.clone(), scope, budget, expires_at)
            .map_err(|error| error.to_string())?;
    let mut run_preimage = b"frankengit/agent-beads-claim-run/v1\0".to_vec();
    run_preimage.extend_from_slice(
        seed.commitment()
            .map_err(|error| error.to_string())?
            .as_bytes(),
    );
    run_preimage.extend_from_slice(options.sponsor.as_bytes());
    run_preimage.extend_from_slice(canonical_root.as_bytes());
    run_preimage.extend_from_slice(options.task.as_bytes());
    run_preimage.extend_from_slice(approval_root.bytes().as_bytes());
    run_preimage.extend_from_slice(&claimed_at.value().to_be_bytes());
    let digest = sha256_digest(&run_preimage);
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&digest[..16]);
    let run = IntentRun::new_authenticated(
        RunId::new(u128::from_be_bytes(id_bytes)),
        authority.clone(),
        scope,
        budget,
        expires_at,
    )
    .map_err(|error| error.to_string())?;
    let checkpoint = RunCheckpoint::capture(&run, &authenticated)
        .map_err(|error| format!("cannot capture run checkpoint: {error}"))?;
    let prepared = build_beads_claim_request(
        &record,
        &authority,
        &run,
        claimed_at,
        expires_at,
        approval_root,
    )?;
    let expected_envelope_id = *prepared.envelope().envelope_id().as_bytes();
    let stored = StoredBeadsRequest {
        repository: options.repository,
        sponsor: options.sponsor,
        beads_id: options.task.clone(),
        beads_root: canonical_root.clone(),
        before_json,
        claimed_at,
        expires_at,
        approval_root,
        checkpoint,
        expected_envelope_id,
    };
    let encoded = stored.encode()?;
    let request_id = sha256_digest(&encoded);
    clock.check(request)?;
    destination.write(&encoded)?;

    let body = object([
        ("type", text("agent_task_beads_claim")),
        ("schema_version", number(1)),
        ("profile", text(BEADS_PROFILE)),
        ("operation", text("prepare-claim")),
        ("status", text("prepared")),
        ("complete", Value::Bool(true)),
        ("task_mutated", Value::Bool(false)),
        ("publication_authorized", Value::Bool(false)),
        ("request_file", text(destination.path().to_string_lossy())),
        ("request_id", text(hex(&request_id))),
        (
            "expected_run",
            text(hex(run
                .commitment()
                .map_err(|error| error.to_string())?
                .as_bytes())),
        ),
        ("run_id", text(run.run_id().to_string())),
        ("beads_id", text(prepared.id())),
        ("beads_root", text(canonical_root)),
        ("actor", text(prepared.actor())),
        ("before_updated_at", text(prepared.updated_at())),
        ("agent_context_json", text(prepared.agent_context_json())),
        ("envelope_id", text(hex(&expected_envelope_id))),
        (
            "previous_generation",
            text(hex(prepared.history().previous_generation())),
        ),
        (
            "claimed_generation",
            text(hex(prepared.history().claimed_generation())),
        ),
        ("claimed_at_logical_time", number(claimed_at.value())),
        ("expires_at_logical_time", number(expires_at.value())),
        ("authority_receipt", authority_json(&authority)?),
    ])
    .encode(options.maximum)
    .map_err(str::to_owned)?;
    Ok((body, 0))
}

fn claim(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    request_file: &Path,
    expected_request: [u8; 32],
    expected_run: [u8; 32],
) -> Result<(String, u8), String> {
    let live = || request.is_live();
    let now = || clock.now();
    let mut transport = process::BeadsProcess::open(
        &options.program,
        &options.beads_root,
        clock.deadline,
        &live,
        &now,
    )
    .map_err(|error| format!("Beads process profile refused: {error:?}"))?;
    let (stored, run, prepared, canonical_root) = load_and_restore(
        node,
        request,
        clock,
        options,
        transport.root(),
        request_file,
        expected_request,
        expected_run,
    )?;

    // Check whether the repository authority head is still current. If it
    // advanced, allow idempotent flush-and-confirm ONLY when the Beads DB
    // already holds our exact prepared claim; refuse any new mutation.
    let current_head = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(request))
        .map_err(|error| error.to_string())?;
    let current_authority = AuthorityReadReceipt::from_authenticated_head(
        &current_head,
        clock.now(),
        sha256_digest(b"frankengit/native-agent-beads-claim/v1"),
    )
    .map_err(|error| error.to_string())?;
    let run_authority = run
        .authority_read_receipt()
        .ok_or("restored run lacks authority receipt")?;
    let head_unchanged = current_authority.authority_head_id() == run_authority.authority_head_id()
        && current_authority.authority_head_generation()
            == run_authority.authority_head_generation()
        && current_authority.backend_version_token() == run_authority.backend_version_token();
    if !head_unchanged {
        let current_bytes = transport
            .show(prepared.id(), BeadsReadSource::Database)
            .map_err(|error| format!("Beads database read refused: {error:?}"))?;
        let current_record = BeadsTaskRecord::parse_show_json(prepared.id(), &current_bytes)
            .map_err(|error| error.to_string())?;
        let already_ours = current_record.history() == Some(prepared.history())
            && current_record.status() == "in_progress"
            && current_record.assignee() == Some(prepared.actor());
        if !already_ours {
            return Err(
                "repository source head advanced; original scope cannot authorize new Beads claim"
                    .into(),
            );
        }
    }

    let outcome =
        execute_beads_claim(&mut transport, prepared).map_err(|error| error.to_string())?;
    render_outcome(
        "claim",
        false,
        &stored,
        &run,
        &canonical_root,
        &outcome,
        options.maximum,
    )
}

fn reconcile(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    request_file: &Path,
    expected_request: [u8; 32],
    expected_run: [u8; 32],
) -> Result<(String, u8), String> {
    let live = || request.is_live();
    let now = || clock.now();
    let mut transport = process::BeadsProcess::open(
        &options.program,
        &options.beads_root,
        clock.deadline,
        &live,
        &now,
    )
    .map_err(|error| format!("Beads process profile refused: {error:?}"))?;
    let (stored, run, prepared, canonical_root) = load_and_restore(
        node,
        request,
        clock,
        options,
        transport.root(),
        request_file,
        expected_request,
        expected_run,
    )?;
    let outcome = reconcile_prepared_beads_claim(&mut transport, prepared);
    render_outcome(
        "reconcile",
        true,
        &stored,
        &run,
        &canonical_root,
        &outcome,
        options.maximum,
    )
}

fn load_and_restore(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    validated_beads_root: &Path,
    request_file: &Path,
    expected_request: [u8; 32],
    expected_run: [u8; 32],
) -> Result<(StoredBeadsRequest, IntentRun, BeadsClaimRequest, String), String> {
    clock.check(request)?;
    let bytes = files::read(request_file, MAX_BEADS_REQUEST_BYTES, true)?;
    if sha256_digest(&bytes) != expected_request {
        return Err("Beads request file differs from --expected-request".into());
    }
    let stored = StoredBeadsRequest::decode(&bytes)?;
    let canonical_root = validated_beads_root
        .to_str()
        .ok_or("Beads root is not UTF-8")?
        .to_owned();
    if stored.repository != options.repository
        || stored.sponsor != options.sponsor
        || stored.beads_id != options.task
        || stored.beads_root != canonical_root
        || stored.checkpoint.claimed_run_commitment() != &expected_run
    {
        return Err("Beads request repository/sponsor/task/root/run binding mismatch".into());
    }
    let run = node
        .runtime()
        .block_on(node.restore_agent_run_checkpoint_in(request, &stored.checkpoint, &expected_run))
        .map_err(|error| error.to_string())?;
    let authority = run
        .authority_read_receipt()
        .ok_or("restored run lacks authority receipt")?;
    let before = BeadsTaskRecord::parse_show_json(&stored.beads_id, &stored.before_json)
        .map_err(|error| error.to_string())?;
    let prepared = build_beads_claim_request(
        &before,
        authority,
        &run,
        stored.claimed_at,
        stored.expires_at,
        stored.approval_root,
    )?;
    if prepared.envelope().envelope_id().as_bytes() != &stored.expected_envelope_id {
        return Err("reconstructed Beads claim envelope disagrees with retained pin".into());
    }
    Ok((stored, run, prepared, canonical_root))
}

fn build_beads_claim_request(
    record: &BeadsTaskRecord,
    authority: &AuthorityReadReceipt,
    run: &IntentRun,
    claimed_at: LogicalTime,
    expires_at: LogicalTime,
    approval_root: Digest,
) -> Result<BeadsClaimRequest, String> {
    let before = record
        .unclaimed_snapshot(authority, claimed_at)
        .map_err(|error| error.to_string())?;
    let components = std::array::from_fn(|index| {
        let kind = SituationComponentKind::ALL[index];
        if kind == SituationComponentKind::TaskProjection {
            SituationComponent::observed(kind, authority.authority_head_id(), *before.generation())
        } else {
            let mut omitted = b"beads-rust-0.7.6-native-claim-v1/not-configured/".to_vec();
            omitted.extend_from_slice(kind.to_string().as_bytes());
            SituationComponent::omitted(
                kind,
                SituationOmissionReason::NotConfigured,
                sha256_digest(&omitted),
            )
        }
    });
    let situation =
        AgentSituationReceipt::build(authority.clone(), Some(run), None, claimed_at, components)
            .map_err(|error| format!("Beads situation refused: {error:?}"))?;
    let item = WorkItem::new(
        before.task_id(),
        *before.generation(),
        before.phase(),
        WorkRankingInputs::new(0, 1, 1),
        WorkEligibilityInputs::new(0, None, None, true, WorkConflict::Clear),
    );
    let frontier = WorkFrontier::build_action_scoped(&situation, vec![item])
        .map_err(|error| format!("Beads frontier refused: {error:?}"))?;
    let pulse = AgentControlPulse::build(&situation, &frontier, Some(run))
        .map_err(|error| format!("Beads pulse refused: {error:?}"))?;
    let surface = PlanSurface::new(
        PlanSurfaceKind::ExternalEffect,
        sha256_digest_type(record.id().as_bytes()),
    );
    let spec = AgentChangePlanSpec::new(
        sha256_digest_type(record.title().as_bytes()),
        run.allowed_operation_classes(),
        run.resource_budget(),
        PlanStopConditionSet::MANDATORY,
        RejectedShortcutSet::BASELINE,
        PlanApproval::Granted { approval_root },
    )
    .with_surfaces(vec![surface], vec![surface])
    .with_checkpoints(vec![PlanCheckpoint::new(
        PlanCheckpointId::from_bytes(sha256_digest(record.id().as_bytes())),
        PlanCheckpointPurpose::ImplementSlice,
        sha256_digest_type(record.title().as_bytes()),
        approval_root,
    )])
    .with_evidence_plan(vec![PlanEvidenceRequirement::new(
        PlanRequirementId::from_bytes(sha256_digest(b"beads-export-confirmation")),
        EvidenceClass::Executed,
        approval_root,
        false,
    )]);
    let plan = AgentChangePlan::build(&pulse, run, &[], spec)
        .map_err(|error| format!("Beads plan refused: {error:?}"))?;
    let application = before
        .claim(
            &pulse,
            &plan,
            run,
            claimed_at,
            expires_at,
            beads_adapter_identity(),
            approval_root,
        )
        .map_err(|error| format!("Beads claim application refused: {error:?}"))?;
    BeadsClaimRequest::prepare(record, &application, &pulse, &plan, run)
        .map_err(|error| error.to_string())
}

fn render_outcome(
    operation: &str,
    read_only: bool,
    stored: &StoredBeadsRequest,
    run: &IntentRun,
    canonical_root: &str,
    outcome: &BeadsClaimOutcome,
    maximum: usize,
) -> Result<(String, u8), String> {
    let authority = run
        .authority_read_receipt()
        .ok_or("restored run lacks authority receipt")?;
    let run_commitment = hex(run
        .commitment()
        .map_err(|error| error.to_string())?
        .as_bytes());
    let (status, exit, detail) = match outcome {
        BeadsClaimOutcome::Confirmed(conf) => (
            "confirmed",
            0,
            object([
                ("beads_id", text(conf.request().id())),
                ("actor", text(conf.request().actor())),
                (
                    "envelope_id",
                    text(hex(conf.request().envelope().envelope_id().as_bytes())),
                ),
                (
                    "previous_generation",
                    text(hex(conf.request().history().previous_generation())),
                ),
                (
                    "claimed_generation",
                    text(hex(conf.request().history().claimed_generation())),
                ),
                ("database_status", text(conf.database().status())),
                ("database_updated_at", text(conf.database().updated_at())),
                ("export_status", text(conf.export().status())),
                ("export_updated_at", text(conf.export().updated_at())),
                (
                    "export_matches_database",
                    Value::Bool(
                        conf.database().updated_at() == conf.export().updated_at()
                            && conf.database().history() == conf.export().history()
                            && conf.database().assignee() == conf.export().assignee(),
                    ),
                ),
            ]),
        ),
        BeadsClaimOutcome::Conflict { request, observed } => (
            "conflict",
            3,
            object([
                ("beads_id", text(request.id())),
                (
                    "envelope_id",
                    text(hex(request.envelope().envelope_id().as_bytes())),
                ),
                ("observed_status", text(observed.status())),
                (
                    "observed_assignee",
                    observed.assignee().map_or(Value::Null, text),
                ),
                ("observed_updated_at", text(observed.updated_at())),
            ]),
        ),
        BeadsClaimOutcome::NeedsReconciliation {
            request,
            stage,
            reason,
        } => (
            "needs_reconciliation",
            4,
            object([
                ("beads_id", text(request.id())),
                (
                    "envelope_id",
                    text(hex(request.envelope().envelope_id().as_bytes())),
                ),
                ("stage", text(format!("{stage:?}"))),
                ("reason", text(reason.to_string())),
            ]),
        ),
        BeadsClaimOutcome::NotApplied { request, reason } => (
            "not_applied",
            2,
            object([
                ("beads_id", text(request.id())),
                (
                    "envelope_id",
                    text(hex(request.envelope().envelope_id().as_bytes())),
                ),
                ("reason", text(format!("{reason:?}"))),
            ]),
        ),
    };
    let document = object([
        ("type", text("agent_task_beads_claim")),
        ("schema_version", number(1)),
        ("profile", text(BEADS_PROFILE)),
        ("operation", text(operation)),
        ("status", text(status)),
        ("complete", Value::Bool(exit == 0)),
        ("read_only", Value::Bool(read_only)),
        ("publication_authorized", Value::Bool(false)),
        ("task_claim_activation_authorized", Value::Bool(false)),
        ("beads_root", text(canonical_root)),
        ("beads_id", text(&stored.beads_id)),
        ("run_id", text(run.run_id().to_string())),
        ("run_commitment", text(run_commitment)),
        ("authority_receipt", authority_json(authority)?),
        ("outcome", detail),
    ])
    .encode(maximum)
    .map_err(str::to_owned)?;
    Ok((document, exit))
}

fn authority_json(authority: &AuthorityReadReceipt) -> Result<Value, String> {
    Ok(object([
        (
            "receipt_id",
            text(hex(authority
                .receipt_id()
                .map_err(|error| error.to_string())?
                .as_bytes())),
        ),
        ("head_id", text(authority.authority_head_id().to_string())),
        (
            "generation",
            number(authority.authority_head_generation().get()),
        ),
        ("repository_id", text(authority.repository_id().to_string())),
    ]))
}

fn parse(operation: &str, args: &[String]) -> Result<Options, String> {
    if args.len() < 4
        || args.len() > 28
        || args
            .iter()
            .any(|arg| arg.len() > 4096 || arg.contains('\0'))
        || args.iter().map(String::len).sum::<usize>() > 32 * 1024
    {
        return Err(CLAIM_USAGE.into());
    }
    if args[0].is_empty() {
        return Err("storage root must be nonempty".into());
    }
    let tenant = TenantId::from_hex(&args[1]).map_err(|error| error.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|error| error.to_string())?;
    let task = args[3].clone();
    if task.is_empty()
        || task.len() > 256
        || task.starts_with('-')
        || !task
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return Err("an exact Beads task identifier is required".into());
    }
    let mut flags = BTreeMap::new();
    let mut trusted = false;
    let mut at = 4;
    while let Some(flag) = args.get(at) {
        at += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        let allowed = match operation {
            "prepare-claim" => matches!(
                flag.as_str(),
                "--sponsor"
                    | "--beads-root"
                    | "--br"
                    | "--object-format"
                    | "--expires-after-secs"
                    | "--max-output-bytes"
                    | "--lease-secs"
                    | "--approval-root"
                    | "--request-file"
            ),
            "claim" | "reconcile" => matches!(
                flag.as_str(),
                "--sponsor"
                    | "--beads-root"
                    | "--br"
                    | "--object-format"
                    | "--expires-after-secs"
                    | "--max-output-bytes"
                    | "--request-file"
                    | "--expected-request"
                    | "--expected-run"
            ),
            _ => return Err(CLAIM_USAGE.into()),
        };
        if !allowed {
            return Err(format!("unknown agent task {operation} option {flag}"));
        }
        let value = args
            .get(at)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        at += 1;
        if flags.insert(flag.as_str(), value.as_str()).is_some() {
            return Err(format!("duplicate {flag}"));
        }
    }
    if !trusted {
        return Err(
            "--trusted-local is required to authorize local repository and Beads operations".into(),
        );
    }
    let required = |name| {
        flags
            .get(name)
            .copied()
            .ok_or_else(|| format!("{name} is required"))
    };
    let sponsor =
        PrincipalId::from_hex(required("--sponsor")?).map_err(|error| error.to_string())?;
    let program = PathBuf::from(required("--br")?);
    if !program.is_absolute() {
        return Err("--br must name an absolute, explicitly trusted Beads executable".into());
    }
    let beads_root = PathBuf::from(required("--beads-root")?);
    if !beads_root.is_absolute() {
        return Err("--beads-root must name an absolute Beads directory".into());
    }
    let format = match flags.get("--object-format").copied().unwrap_or("sha1") {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err("object format must be sha1 or sha256".into()),
    };
    let integer = |flag: &str, fallback, minimum, maximum| {
        let value = flags
            .get(flag)
            .map(|text| fgit_schema::json::decimal(text))
            .transpose()
            .map_err(|error| format!("{flag}: {error}"))?
            .unwrap_or(fallback);
        if value < minimum || value > maximum {
            return Err(format!("{flag} must be between {minimum} and {maximum}"));
        }
        Ok(value)
    };
    let request_file = PathBuf::from(required("--request-file")?);
    if !request_file.is_absolute() {
        return Err("--request-file must be an absolute path".into());
    }
    let action = match operation {
        "prepare-claim" => {
            let lease_secs = integer("--lease-secs", 60, 1, 300)?;
            let approval_bytes = parse_hex32("--approval-root", required("--approval-root")?)?;
            let approval_root = Digest::new(
                DigestAlgorithm::Sha256.id(),
                DigestBytes::try_new(&approval_bytes).map_err(|_| "invalid --approval-root")?,
            );
            Action::PrepareClaim {
                lease_secs,
                approval_root,
                request_file,
            }
        }
        "claim" => Action::Claim {
            request_file,
            expected_request: parse_hex32("--expected-request", required("--expected-request")?)?,
            expected_run: parse_hex32("--expected-run", required("--expected-run")?)?,
        },
        "reconcile" => Action::Reconcile {
            request_file,
            expected_request: parse_hex32("--expected-request", required("--expected-request")?)?,
            expected_run: parse_hex32("--expected-run", required("--expected-run")?)?,
        },
        _ => return Err(CLAIM_USAGE.into()),
    };
    Ok(Options {
        storage: PathBuf::from(&args[0]),
        tenant,
        repository,
        task,
        format,
        sponsor,
        beads_root,
        program,
        timeout: Duration::from_secs(integer("--expires-after-secs", 30, 1, 300)?),
        maximum: usize::try_from(integer(
            "--max-output-bytes",
            2 * 1024 * 1024,
            1,
            8 * 1024 * 1024,
        )?)
        .map_err(|_| "output limit is not representable")?,
        action,
    })
}

fn parse_hex32(flag: &str, value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!("{flag} must be 64 lowercase hex characters"));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = nibble(chunk[0]).ok_or_else(|| format!("{flag} contains non-hex character"))?;
        let lo = nibble(chunk[1]).ok_or_else(|| format!("{flag} contains non-hex character"))?;
        out[idx] = (hi << 4) | lo;
    }
    if out == [0; 32] {
        return Err(format!("{flag} must be non-zero"));
    }
    Ok(out)
}

const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn sha256_digest_type(bytes: &[u8]) -> Digest {
    Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&sha256_digest(bytes)).expect("SHA-256 has fixed supported width"),
    )
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    out.extend_from_slice(
        &u32::try_from(bytes.len())
            .map_err(|_| "length overflow")?
            .to_be_bytes(),
    );
    out.extend_from_slice(bytes);
    Ok(())
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
    let chunk = input
        .get(..n)
        .ok_or_else(|| "truncated prepared Beads request".to_owned())?;
    *input = &input[n..];
    Ok(chunk)
}

fn take_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], String> {
    take(input, N)?
        .try_into()
        .map_err(|_| "truncated fixed field in Beads request".to_owned())
}

fn take_bytes<'a>(input: &mut &'a [u8], max: usize) -> Result<&'a [u8], String> {
    let len = u32::from_be_bytes(take_array::<4>(input)?) as usize;
    if len > max {
        return Err("field exceeds bound in prepared Beads request".into());
    }
    take(input, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_authority::{
        AuthorityStore, HeadInit, HeadKey, MemoryAuthorityStore, StoreInstanceId,
        initialize_repository, outcome_index_root,
    };
    use fgit_codec::RepositoryAuthorityHeadBody;
    use fgit_types::{HeadGeneration, PolicyEpoch, RegistryEpoch};

    fn base_args(extra: &[&str]) -> Vec<String> {
        let mut args: Vec<String> = [
            "/private/node",
            &"11".repeat(16),
            &"22".repeat(16),
            "fg-101",
            "--trusted-local",
            "--sponsor",
            &"33".repeat(16),
            "--beads-root",
            "/private/.beads",
            "--br",
            "/usr/local/bin/br",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args
    }

    #[test]
    fn beads_claim_and_reconcile_option_parsing_enforces_pins_and_bounds() {
        let prep = parse(
            "prepare-claim",
            &base_args(&[
                "--lease-secs",
                "60",
                "--approval-root",
                &"aa".repeat(32),
                "--request-file",
                "/private/beads.req",
            ]),
        )
        .unwrap();
        assert!(matches!(
            prep.action,
            Action::PrepareClaim { lease_secs: 60, .. }
        ));

        // Refusal twins: zero approval root, relative request file, missing --trusted-local.
        assert!(
            parse(
                "prepare-claim",
                &base_args(&[
                    "--lease-secs",
                    "60",
                    "--approval-root",
                    &"00".repeat(32),
                    "--request-file",
                    "/private/beads.req",
                ]),
            )
            .is_err()
        );
        assert!(
            parse(
                "prepare-claim",
                &base_args(&[
                    "--lease-secs",
                    "60",
                    "--approval-root",
                    &"aa".repeat(32),
                    "--request-file",
                    "relative.req",
                ]),
            )
            .is_err()
        );

        for op in ["claim", "reconcile"] {
            let parsed = parse(
                op,
                &base_args(&[
                    "--request-file",
                    "/private/beads.req",
                    "--expected-request",
                    &"bb".repeat(32),
                    "--expected-run",
                    &"cc".repeat(32),
                ]),
            )
            .unwrap();
            assert_eq!(parsed.task, "fg-101");
            // Missing --expected-run must refuse.
            assert!(
                parse(
                    op,
                    &base_args(&[
                        "--request-file",
                        "/private/beads.req",
                        "--expected-request",
                        &"bb".repeat(32),
                    ]),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn stored_beads_request_round_trips_and_rejects_truncation_or_tampering() {
        let root = outcome_index_root(&[]).unwrap();
        let body = RepositoryAuthorityHeadBody {
            repository_id: RepositoryId::from_bytes([0x22; 16]),
            generation: HeadGeneration::FIRST,
            predecessor_head_id: None,
            decision_tail_id: None,
            latest_decision_sequence: None,
            latest_committed_rcr_id: None,
            latest_repository_sequence: None,
            ref_root: root,
            forge_position_root: root,
            outcome_index_root: root,
            retention_root: root,
            outbox_root: root,
            configuration_root: sha256_digest_type(b"cfg"),
            policy_epoch: PolicyEpoch::FIRST,
            format_registry_epoch: RegistryEpoch::FIRST,
            last_checkpoint_id: None,
        };
        let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(707));
        let key = HeadKey::new(b"beads-req-codec-test".to_vec()).unwrap();
        let HeadInit::Created(read) = initialize_repository(&store, &key, &body).unwrap() else {
            panic!("fresh store");
        };
        let auth = store.authenticate_head_receipt(&read).unwrap();
        let authority =
            AuthorityReadReceipt::from_authenticated_head(&auth, LogicalTime::new(10), [0x44; 32])
                .unwrap();
        let run = IntentRun::new_authenticated(
            RunId::new(42),
            authority,
            ClassSet::from_classes(&[OperationClass::TreeFsWorkspace]),
            ResourceVector::single(Grade::Bytes, 4096),
            LogicalTime::new(100),
        )
        .unwrap();
        let checkpoint = RunCheckpoint::capture(&run, &auth).unwrap();
        let original = StoredBeadsRequest {
            repository: RepositoryId::from_bytes([0x22; 16]),
            sponsor: PrincipalId::from_bytes([0x33; 16]),
            beads_id: "fg-101".into(),
            beads_root: "/private/.beads".into(),
            before_json: br#"[{"id":"fg-101"}]"#.to_vec(),
            claimed_at: LogicalTime::new(20),
            expires_at: LogicalTime::new(80),
            approval_root: sha256_digest_type(b"approval"),
            checkpoint,
            expected_envelope_id: [0x55; 32],
        };
        let encoded = original.encode().unwrap();
        assert_eq!(StoredBeadsRequest::decode(&encoded).unwrap(), original);
        // Truncated bytes and trailing garbage both refuse.
        assert!(StoredBeadsRequest::decode(&encoded[..encoded.len() - 1]).is_err());
        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert!(StoredBeadsRequest::decode(&with_trailing).is_err());
        // Bad magic refuses.
        let mut bad_magic = encoded;
        bad_magic[0] ^= 1;
        assert!(StoredBeadsRequest::decode(&bad_magic).is_err());

        // Empty beads_id, relative beads_root, empty before_json, and zero approval_root refuse.
        let mut bad_id = original.clone();
        bad_id.beads_id.clear();
        assert!(StoredBeadsRequest::decode(&bad_id.encode().unwrap()).is_err());

        let mut bad_root = original.clone();
        bad_root.beads_root = "relative/.beads".into();
        assert!(StoredBeadsRequest::decode(&bad_root.encode().unwrap()).is_err());

        let mut bad_before = original.clone();
        bad_before.before_json.clear();
        assert!(StoredBeadsRequest::decode(&bad_before.encode().unwrap()).is_err());

        let mut bad_approval = original;
        bad_approval.approval_root = Digest::new(
            DigestAlgorithm::Sha256.id(),
            DigestBytes::try_new(&[0; 32]).unwrap(),
        );
        assert!(StoredBeadsRequest::decode(&bad_approval.encode().unwrap()).is_err());
    }
}
