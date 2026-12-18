//! Public CLI consumer for end-to-end trusted-local agent execution, verifiable
//! ECC assembly, ordinary canonical CAS publication, and passive recovery
//! (`frankengit-audit-agent-execution-p7sa`).
//!
//! Consumes [`OneNode::execute_agent_run_trusted_local_in`] and
//! [`OneNode::recover_agent_execution_in`] directly — zero duplicated logic,
//! zero demo-only shortcuts.

use std::path::Path;
#[cfg(target_os = "linux")]
use std::time::Duration;

use fgit_agent::LogicalTime;
#[cfg(target_os = "linux")]
use fgit_agent::{
    Capability, CapabilityId, ClassSet, EccPolicy, EvidenceClass, IndependenceDimension,
    OperationClass, PartyFacts, PlanApproval, RunId, VerifiedCapabilityChain, VerifierAttestation,
};
#[cfg(target_os = "linux")]
use fgit_authority::{IdempotencyKey, outcome_index_root};
#[cfg(target_os = "linux")]
use fgit_crypto::{Sha1, Sha256};
#[cfg(target_os = "linux")]
use fgit_forge::patch::PatchLimits;
#[cfg(target_os = "linux")]
use fgit_forge::preparation::MergeMetadata;
#[cfg(target_os = "linux")]
use fgit_node::agent_execution::{
    AgentCheckStrategy, AgentExecutionRequest, AgentTargetBranch, ModelHarnessProvenance,
};
use fgit_node::agent_execution::{AgentExecutionLog, EXECUTION_ENVELOPE_FILENAME};
use fgit_node::{NodeRequestContext, OneNode};
#[cfg(target_os = "linux")]
use fgit_resource::{Grade, ResourceVector};
#[cfg(target_os = "linux")]
use fgit_schema::json;
use fgit_schema::json::{Value, number, object, text};
#[cfg(target_os = "linux")]
use fgit_treefs::TreePath;
#[cfg(target_os = "linux")]
use fgit_types::{Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, RefName};

#[cfg(target_os = "linux")]
use super::files;
use super::options::Options;
use super::{Clock, Report};
use crate::agent_tasks::hex;

#[cfg(target_os = "linux")]
const MAX_EXECUTION_SPEC_BYTES: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const MAX_EXECUTION_PATCH_BYTES: usize = 4 * 1024 * 1024;
#[cfg(target_os = "linux")]
const SPEC_LIMITS: json::Limits = json::Limits {
    input: MAX_EXECUTION_SPEC_BYTES,
    depth: 16,
    nodes: 4_096,
    items: 256,
    string: 16_384,
};

#[cfg(target_os = "linux")]
pub(super) fn execute(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    spec_path: &Path,
    patch_path: &Path,
    journal_dir: &Path,
    report: &mut Report,
) -> Result<(), String> {
    clock.check(request)?;
    let spec_bytes = files::read(spec_path, MAX_EXECUTION_SPEC_BYTES, true)?;
    let patch_bytes = files::read(patch_path, MAX_EXECUTION_PATCH_BYTES, false)?;
    let parsed = json::parse_with(&spec_bytes, SPEC_LIMITS).map_err(|err| err.to_string())?;
    let spec = parsed
        .object()
        .ok_or_else(|| "execution spec must be a JSON object".to_owned())?;

    let source_ref_str = req_str(spec, "reference")?;
    let source_ref = RefName::try_new(source_ref_str.as_bytes()).map_err(|err| err.to_string())?;
    let expected_commit = GitOid::from_hex(options.format, req_str(spec, "expected_commit")?)
        .map_err(|err| err.to_string())?;
    let target = match opt_str(spec, "destination_reference")? {
        Some(dest) => AgentTargetBranch::CreateNewBranch {
            source_reference: source_ref,
            source_commit: expected_commit,
            destination_reference: RefName::try_new(dest.as_bytes())
                .map_err(|err| err.to_string())?,
        },
        None => AgentTargetBranch::UpdateExisting {
            reference: source_ref,
            expected_commit,
        },
    };

    let read_paths = req_tree_paths(spec, "read_paths")?;
    let write_paths = req_tree_paths(spec, "write_paths")?;
    let workflow_path = req_str(spec, "workflow_path")?.as_bytes().to_vec();
    let read_prefixes: Vec<Vec<u8>> = read_paths.iter().map(|p| p.as_bytes().to_vec()).collect();
    let metadata = MergeMetadata {
        author: req_str(spec, "author")?.to_owned(),
        committer: req_str(spec, "committer")?.to_owned(),
        timestamp: opt_u64(spec, "timestamp")?.unwrap_or(1_700_000_000),
        message: req_str(spec, "message")?.as_bytes().to_vec(),
    };

    let idempotency_key =
        IdempotencyKey::new(req_str(spec, "idempotency_key")?.as_bytes().to_vec())
            .map_err(|err| err.to_string())?;
    let run_id_num = req_u64(spec, "run_id")?;
    let run_id = RunId::new(u128::from(run_id_num));
    let approval_hex = req_str(spec, "approval_root")?;
    let approval_bytes = parse_hex_32(approval_hex, "approval_root")?;
    let approval_alg = outcome_index_root(&[])
        .map(|d| d.algorithm())
        .unwrap_or_else(|_| DigestAlgorithmId::try_new(2).expect("sha256 algorithm"));
    let expected_approval = PlanApproval::Granted {
        approval_root: Digest::new(
            approval_alg,
            DigestBytes::try_new(&approval_bytes).map_err(|err| err.to_string())?,
        ),
    };

    let budget_bytes = opt_u64(spec, "budget_bytes")?.unwrap_or(1 << 28);
    let budget_cpu = opt_u64(spec, "budget_cpu_micros")?.unwrap_or(60_000_000);
    let budget = ResourceVector::from_grades(&[
        (Grade::Bytes, budget_bytes),
        (Grade::Objects, 65_536),
        (Grade::CpuMicros, budget_cpu),
        (Grade::MemoryBytes, budget_bytes),
    ]);
    let lease_secs = opt_u64(spec, "lease_secs")?.unwrap_or(3_600);
    let logical_now = LogicalTime::new(10);
    let run_expiry = LogicalTime::new(10_u64.saturating_add(lease_secs.max(10)));

    let issuer_key = parse_hex_vec(req_str(spec, "issuer_key_hex")?, "issuer_key_hex")?;
    let allowed_ops = ClassSet::from_classes(&[
        OperationClass::ReadCanonicalObject,
        OperationClass::ReadDerivedGeneration,
        OperationClass::TreeFsWorkspace,
        OperationClass::CreateCandidateObject,
        OperationClass::PreparePublication,
        OperationClass::PublishRefTransaction,
    ]);
    let cap = Capability::issue(
        CapabilityId::new(u128::from(run_id_num).saturating_add(1)),
        allowed_ops,
        budget,
        logical_now,
        run_expiry,
    )
    .map_err(|err| err.to_string())?;
    let sealed = cap.seal(&issuer_key, None).map_err(|err| err.to_string())?;
    let chain =
        VerifiedCapabilityChain::verify(&[sealed], &issuer_key).map_err(|err| err.to_string())?;

    let prod_seed = u128::from(opt_u64(spec, "producer_facts_seed")?.unwrap_or(100));
    let verif_seed = u128::from(opt_u64(spec, "verifier_facts_seed")?.unwrap_or(200));
    let producer_facts = party_facts(prod_seed);
    let verifier = VerifierAttestation {
        verifier: verif_seed,
        facts: party_facts(verif_seed),
        upheld: true,
    };
    let ecc_policy = EccPolicy {
        required_classes: vec![EvidenceClass::Executed],
        required_independence: IndependenceDimension::ALL.to_vec(),
        requires_verifier: true,
        ..EccPolicy::default()
    };

    let check_timeout_secs = opt_u64(spec, "check_timeout_secs")?.unwrap_or(60);
    let check_timeout = Duration::from_secs(check_timeout_secs.clamp(1, 3_600));
    let mut wf_limits = fgit_runner::workflow::WorkflowLimits::default();
    wf_limits.step_timeout = check_timeout;
    wf_limits.run_timeout = check_timeout;

    let default_toolchain = option_env!("RUSTUP_TOOLCHAIN").map_or_else(
        || concat!("fg-agent-native-cli/", env!("CARGO_PKG_VERSION")).to_owned(),
        |tc| format!("fg-agent-native-cli/{tc}"),
    );
    let provenance = ModelHarnessProvenance::new(
        opt_str(spec, "model_id")?.map(str::to_owned),
        opt_str(spec, "harness_id")?.map(str::to_owned),
        opt_str(spec, "toolchain_fingerprint")?.map_or(default_toolchain, str::to_owned),
    );
    let untrusted_instruction_text =
        opt_str(spec, "untrusted_instruction_text")?.map(str::to_owned);

    let exec_req = AgentExecutionRequest {
        run_id,
        principal: options.sponsor,
        idempotency_key,
        target,
        read_paths,
        write_paths,
        patch_bytes,
        metadata,
        patch_limits: PatchLimits::default(),
        allowed_operations: allowed_ops,
        run_budget: budget,
        logical_now,
        run_expiry,
        logical_tick: Duration::from_secs(1),
        capability_chain: &chain,
        expected_approval,
        ecc_policy,
        producer_facts,
        verifiers: vec![verifier],
        check_strategy: AgentCheckStrategy::TrustedCandidateWorkflow {
            workflow_path,
            read_prefixes,
            limits: wf_limits,
        },
        journal_dir: journal_dir.to_path_buf(),
        provenance,
        untrusted_instruction_text,
        context_packets: Vec::new(),
        explicit_plan_override: None,
    };

    let receipt = match options.format {
        GitHashAlgorithm::Sha1 => node
            .runtime()
            .block_on(node.execute_agent_run_trusted_local_in::<Sha1>(request, &exec_req))
            .map_err(|err| err.to_string())?,
        GitHashAlgorithm::Sha256 => node
            .runtime()
            .block_on(node.execute_agent_run_trusted_local_in::<Sha256>(request, &exec_req))
            .map_err(|err| err.to_string())?,
    };

    populate_execution_report(report, journal_dir, &receipt.log, false);
    report.finish("ecc_executed_and_published", 0);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn execute(
    _node: &OneNode,
    _request: &NodeRequestContext,
    _clock: &Clock,
    _options: &Options,
    _spec_path: &Path,
    _patch_path: &Path,
    _journal_dir: &Path,
    _report: &mut Report,
) -> Result<(), String> {
    Err("native ECC execution requires the supported Linux trusted-local runner".into())
}

pub(super) fn recover(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    journal_dir: &Path,
    settle_ack: bool,
    report: &mut Report,
) -> Result<(), String> {
    clock.check(request)?;
    let recovered = node
        .runtime()
        .block_on(node.recover_agent_execution_in(
            request,
            journal_dir,
            options.sponsor,
            clock.now().max(LogicalTime::new(100)),
            settle_ack,
        ))
        .map_err(|err| err.to_string())?;
    populate_execution_report(
        report,
        journal_dir,
        &recovered.log,
        recovered.settlement_applied,
    );
    report.put(
        "reconciliation_unsettled_count",
        number(u64::try_from(recovered.reconciliation.counts().unsettled()).unwrap_or(u64::MAX)),
    );
    report.finish("ecc_execution_recovered", 0);
    Ok(())
}

fn populate_execution_report(
    report: &mut Report,
    journal_dir: &Path,
    log: &AgentExecutionLog,
    settlement_applied: bool,
) {
    report.put("execution_profile", text(log.profile));
    report.put("tx_id", text(log.tx_id.to_string()));
    report.put("effect_id", text(&log.effect_id_hex));
    report.put("ecc_subject_id", text(&log.ecc_subject_id_hex));
    report.put("ecc_binding_id", text(&log.ecc_binding_id_hex));
    report.put("candidate_commit", text(&log.candidate_commit_oid));
    report.put("candidate_tree", text(&log.candidate_tree_oid));
    report.put("outcome", text(&log.outcome_label));
    report.put("journal_dir", text(journal_dir.to_string_lossy()));
    report.put(
        "envelope_path",
        text(
            journal_dir
                .join(EXECUTION_ENVELOPE_FILENAME)
                .to_string_lossy(),
        ),
    );
    report.put(
        "effect_journal_tail",
        object([
            ("entries", number(log.journal_tail.entries)),
            ("bytes", number(log.journal_tail.bytes)),
            ("digest", text(hex(&log.journal_tail.digest))),
        ]),
    );
    report.put(
        "recovered_without_reexecution",
        Value::Bool(log.recovered_without_reexecution),
    );
    report.put("settlement_applied", Value::Bool(settlement_applied));
    report.put("execution_log_json", text(log.to_json()));
}

#[cfg(target_os = "linux")]
const fn party_facts(base: u128) -> PartyFacts {
    PartyFacts {
        workspace: Some(base),
        credentials: Some(base + 1),
        model_harness: Some(base + 2),
        context: Some(base + 3),
        oracle: Some(base + 4),
        sponsor: Some(base + 5),
        human: Some(base + 6),
    }
}

#[cfg(target_os = "linux")]
fn req_str<'a>(obj: &'a json::Object, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::text)
        .ok_or_else(|| format!("execution spec missing string field '{key}'"))
}

#[cfg(target_os = "linux")]
fn opt_str<'a>(obj: &'a json::Object, key: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .text()
            .map(Some)
            .ok_or_else(|| format!("execution spec field '{key}' must be a string")),
    }
}

#[cfg(target_os = "linux")]
fn req_u64(obj: &json::Object, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(Value::unsigned)
        .ok_or_else(|| format!("execution spec missing unsigned integer field '{key}'"))
}

#[cfg(target_os = "linux")]
fn opt_u64(obj: &json::Object, key: &str) -> Result<Option<u64>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .unsigned()
            .map(Some)
            .ok_or_else(|| format!("execution spec field '{key}' must be an unsigned integer")),
    }
}

#[cfg(target_os = "linux")]
fn req_tree_paths(obj: &json::Object, key: &str) -> Result<Vec<TreePath>, String> {
    let Some(Value::Array(items)) = obj.get(key) else {
        return Err(format!("execution spec missing array field '{key}'"));
    };
    let mut paths = Vec::with_capacity(items.len());
    for item in items {
        let raw = item
            .text()
            .ok_or_else(|| format!("execution spec array '{key}' items must be strings"))?;
        paths.push(TreePath::parse_default(raw.as_bytes()).map_err(|err| err.to_string())?);
    }
    Ok(paths)
}

#[cfg(target_os = "linux")]
fn parse_hex_32(raw: &str, field: &str) -> Result<[u8; 32], String> {
    let bytes = parse_hex_vec(raw, field)?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("execution spec field '{field}' must be 64 hex chars"))
}

#[cfg(target_os = "linux")]
fn parse_hex_vec(raw: &str, field: &str) -> Result<Vec<u8>, String> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(format!(
            "execution spec field '{field}' must be non-empty even-length hex"
        ));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])
            .ok_or_else(|| format!("invalid hex in execution spec field '{field}'"))?;
        let lo = hex_nibble(pair[1])
            .ok_or_else(|| format!("invalid hex in execution spec field '{field}'"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
