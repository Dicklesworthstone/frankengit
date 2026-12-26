//! Trusted-local MCP orchestration tools delegating directly to
//! [`OneNode::collect_agent_situation_in`],
//! [`OneNode::execute_agent_run_with_attenuated_capability_in`],
//! [`OneNode::verify_attenuated_capability_submission_in`],
//! [`OneNode::execute_agent_run_trusted_local_in`], and
//! [`OneNode::recover_agent_execution_in`] (`frankengit-rtqa`, `frankengit-8259`).
//!
//! Launch grants and launch-bound principal govern all authorization; caller
//! arguments cannot widen grants, bypass capability revocations, mint
//! self-signed verifier attestations, or leak secret key material.

use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::Duration;

use fgit_agent::{
    AuthorityReadReceipt, ClassSet, IntentRun, LogicalTime, OperationClass, RunId,
    SituationComponentKind,
};
#[cfg(target_os = "linux")]
use fgit_agent::{
    Capability, CapabilityGrantPolicyMode, CapabilityId, EccPolicy, EvidenceClass,
    IndependenceDimension, MAX_VERIFIER_ATTESTATION_BYTES, PartyFacts, PlanApproval,
    VerifiedCapabilityChain, VerifierAttestationEnvelope, VerifierAttestationRefusal,
    revocation_id_to_capability_id,
};
#[cfg(target_os = "linux")]
use fgit_authority::outcome_index_root;
#[cfg(target_os = "linux")]
use fgit_crypto::{
    DelegationChainRevocationProof, SealedCapabilitySubmission, Sha1, Sha256,
    VerifiedAttenuatedCapability,
};
use fgit_crypto::{
    MAX_ENCODED_CAPABILITY_CHAIN_BYTES, MAX_ENCODED_REVOCATION_PROOF_BYTES, sha256_digest,
};
#[cfg(target_os = "linux")]
use fgit_forge::patch::PatchLimits;
#[cfg(target_os = "linux")]
use fgit_forge::preparation::MergeMetadata;
use fgit_node::agent_execution::{
    AGENT_EXECUTION_PROFILE, AgentExecutionRefusal, current_authority_unix_seconds,
};
#[cfg(target_os = "linux")]
use fgit_node::agent_execution::{
    AgentCheckStrategy, AgentExecutionRequest, AgentTargetBranch, CheckReceiptProvenance,
    ContainmentEvidence, ExecutedCheckEvidence, ModelHarnessProvenance,
};
use fgit_node::agent_situation::{
    AgentSituationCollectionRequest, AgentSituationDisclosurePolicy, ComponentDisclosureLevel,
};
#[cfg(target_os = "linux")]
use fgit_node::{
    AgentWorkspacePatchRefusal, NodeCapabilityAdmissionExpectation, NodeWorkspaceRefusal, OneNode,
};
#[cfg(target_os = "linux")]
use fgit_node::{BundleInspectionRefusal, TrustedWorkflowFailure};
use fgit_resource::{Grade, ResourceVector};
use fgit_schema::json::number;
#[cfg(target_os = "linux")]
use fgit_treefs::TreePath;
use fgit_types::RefName;
#[cfg(target_os = "linux")]
use fgit_types::{
    DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid,
};

use super::mutations as common;
use super::{
    NodeTools, Object, Tool, ToolError, Value, head_token, hex, object, parse_head, require_fields,
    string, text, unhex,
};

pub(super) const EXECUTE_ECC: &str = "frankengit_agent_execute_ecc";
pub(super) const RECOVER_ECC: &str = "frankengit_agent_recover_ecc";
pub(super) const SITUATION: &str = "frankengit_agent_situation";

const MAX_PATCH_BYTES: usize = 196_608;
const MAX_PATH_ITEMS: usize = 64;
const MAX_VERIFIER_ATTESTATIONS: usize = 8;

pub(super) fn situation_tool() -> Tool {
    let mut props = Object::new();
    props.insert(
        "reference".into(),
        object([
            ("type", text("string")),
            ("minLength", number(1)),
            ("maxLength", number(4096)),
        ]),
    );
    props.insert(
        "disclosure_mode".into(),
        object([
            ("type", text("string")),
            (
                "enum",
                Value::Array(vec![
                    text("restricted"),
                    text("canonical-only"),
                    text("authorized"),
                ]),
            ),
        ]),
    );
    props.insert(
        "run_id".into(),
        object([("type", text("integer")), ("minimum", number(1))]),
    );
    props.insert(
        "expected_head".into(),
        object([
            ("type", text("string")),
            ("minLength", number(1)),
            ("maxLength", number(256)),
        ]),
    );
    Tool {
        name: SITUATION,
        description: "Collect a live 10-component generation-bound AgentSituationReceipt directly from OneNode::collect_agent_situation_in under explicit disclosure policy and launch-bound principal authorization. Read-only; fails closed on authority, ref, or incarnation mismatch.",
        schema: common::input_schema(props, &["reference"]),
    }
}

pub(super) fn execute_tool() -> Tool {
    let mut props = Object::new();
    for (name, max_len) in [
        ("reference", 4096_u64),
        ("expected_commit", 64),
        ("destination_reference", 4096),
        ("patch", MAX_PATCH_BYTES as u64),
        ("workflow_path", 4096),
        ("author", 512),
        ("committer", 512),
        ("message", 8192),
        ("approval_root", 64),
        ("issuer_key_hex", 256),
        (
            "capability_submission_hex",
            (MAX_ENCODED_CAPABILITY_CHAIN_BYTES * 2) as u64,
        ),
        ("issuer_pubkey_hex", 64),
        (
            "capability_revocation_proof_hex",
            (MAX_ENCODED_REVOCATION_PROOF_BYTES * 2) as u64,
        ),
        ("capability_request_binding_hex", 64),
        ("capability_ecc_commitment_hex", 64),
        ("journal_dir", 4096),
        ("producer_pubkey_hex", 64),
        ("sponsor_pubkey_hex", 64),
        ("untrusted_instruction_text", 8192),
        ("candidate_manifest_json", 65_536),
    ] {
        props.insert(
            name.into(),
            object([("type", text("string")), ("maxLength", number(max_len))]),
        );
    }
    props.insert("idempotency_key".into(), common::key_schema());
    for arr_name in ["read_paths", "write_paths", "verifier_attestations_json"] {
        props.insert(
            arr_name.into(),
            object([
                ("type", text("array")),
                ("items", object([("type", text("string"))])),
            ]),
        );
    }
    for int_name in [
        "run_id",
        "capability_id",
        "capability_current_epoch",
        "budget_bytes",
        "budget_cpu_micros",
        "timestamp",
    ] {
        props.insert(
            int_name.into(),
            object([("type", text("integer")), ("minimum", number(1))]),
        );
    }
    props.insert(
        "stage_candidate_only".into(),
        object([("type", text("boolean"))]),
    );
    Tool {
        name: EXECUTE_ECC,
        description: "Run one bounded trusted-local agent change through OneNode::execute_agent_run_with_attenuated_capability_in (when capability_submission_hex + issuer_pubkey_hex are supplied for zero-shared-secret Biscuit Ed25519 verification) or OneNode::execute_agent_run_trusted_local_in with live situation capture, capability revocation checks, TreeFS patch staging, bounded workflow verification, external Ed25519 verifier attestation, and ordinary canonical CAS publication. Set stage_candidate_only to stage commitments without publishing.",
        schema: common::input_schema(
            props,
            &[
                "reference",
                "expected_commit",
                "patch",
                "read_paths",
                "write_paths",
                "workflow_path",
                "author",
                "committer",
                "message",
                "idempotency_key",
                "run_id",
                "approval_root",
                "journal_dir",
            ],
        ),
    }
}

pub(super) fn recover_tool() -> Tool {
    let mut props = Object::new();
    props.insert("idempotency_key".into(), common::key_schema());
    props.insert(
        "journal_dir".into(),
        object([
            ("type", text("string")),
            ("minLength", number(1)),
            ("maxLength", number(4096)),
        ]),
    );
    props.insert("settle_ack".into(), object([("type", text("boolean"))]));
    props.insert(
        "observed_at".into(),
        object([("type", text("integer")), ("minimum", number(1))]),
    );
    Tool {
        name: RECOVER_ECC,
        description: "Recover a persisted trusted-local agent execution via OneNode::recover_agent_execution_in without re-running checks or duplicating irreversible side effects. Absence or undecided observations never prove non-commit.",
        schema: common::input_schema(props, &["idempotency_key", "journal_dir"]),
    }
}

pub(super) fn call_situation(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.agent_context()
        || !backend.options.reads.source()
        || backend.options.agent_token_file.is_some()
    {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if backend.options.incarnation != Some(backend.node.repository_incarnation_id()) {
        return Err(ToolError::failed("incarnation_mismatch"));
    }
    require_fields(
        args,
        &["reference", "disclosure_mode", "run_id", "expected_head"],
    )?;
    let principal = backend
        .options
        .principal
        .ok_or(ToolError::invalid("principal_not_bound"))?;

    let ref_str = string(args, "reference")?.ok_or(ToolError::invalid("invalid_argument"))?;
    let target_ref =
        RefName::try_new(ref_str.as_bytes()).map_err(|_| ToolError::invalid("invalid_argument"))?;
    let disclosure_mode = string(args, "disclosure_mode")?.unwrap_or("canonical-only");
    let disclosure_policy = match disclosure_mode {
        "restricted" => AgentSituationDisclosurePolicy::redacted(),
        "canonical-only" => AgentSituationDisclosurePolicy {
            task_projection: ComponentDisclosureLevel::Authorized,
            registries: ComponentDisclosureLevel::Authorized,
            source_graph: ComponentDisclosureLevel::Redacted,
            symbol_graph: ComponentDisclosureLevel::Redacted,
            ownership: ComponentDisclosureLevel::Redacted,
            search: ComponentDisclosureLevel::Redacted,
            test_evidence: ComponentDisclosureLevel::Redacted,
            active_peers: ComponentDisclosureLevel::Redacted,
            obligations: ComponentDisclosureLevel::Authorized,
        },
        "authorized" => AgentSituationDisclosurePolicy::full_authorized(),
        _ => return Err(ToolError::invalid("invalid_argument")),
    };
    let run_id_num = opt_u64(args, "run_id")?.unwrap_or(1);
    let expected_head = string(args, "expected_head")?.map(parse_head).transpose()?;

    let request = backend.command_context();
    if !request.is_live() {
        return Err(ToolError::failed("cancelled"));
    }
    let authenticated = backend
        .node
        .runtime()
        .block_on(backend.node.authenticate_authority_head_in(&request))
        .map_err(|_| ToolError::failed("situation_refused"))?;
    let authority_receipt = AuthorityReadReceipt::from_authenticated_head(
        &authenticated,
        LogicalTime::new(10),
        sha256_digest(AGENT_EXECUTION_PROFILE.as_bytes()),
    )
    .map_err(|_| ToolError::failed("situation_refused"))?;
    let current_head = authority_receipt.authority_head_id();
    if expected_head.is_some_and(|exp| exp != current_head) {
        return Err(ToolError::failed("snapshot_mismatch"));
    }
    let budget = ResourceVector::from_grades(&[
        (Grade::Bytes, 1 << 24),
        (Grade::Objects, 4_096),
        (Grade::CpuMicros, 30_000_000),
        (Grade::MemoryBytes, 1 << 24),
    ]);
    let ops = ClassSet::from_classes(&[
        OperationClass::ReadCanonicalObject,
        OperationClass::ReadDerivedGeneration,
    ]);
    let run = IntentRun::new_authenticated(
        RunId::new(u128::from(run_id_num)),
        authority_receipt,
        ops,
        budget,
        LogicalTime::new(3_610),
    )
    .map_err(|_| ToolError::failed("situation_refused"))?;

    let mut live_req =
        AgentSituationCollectionRequest::new(&run, LogicalTime::new(10), target_ref.clone());
    live_req.principal = Some(principal);
    live_req.disclosure = disclosure_policy;
    let live = backend
        .node
        .runtime()
        .block_on(backend.node.collect_agent_situation_in(&request, &live_req))
        .map_err(|_| ToolError::failed("situation_refused"))?;

    let mut out = backend.header(current_head);
    out.insert("type".into(), text("agent_situation"));
    out.insert(
        "situation_id".into(),
        text(hex(live.receipt.situation_id().as_bytes())),
    );
    out.insert(
        "target_ref".into(),
        text(String::from_utf8_lossy(target_ref.as_bytes())),
    );
    out.insert("disclosure_mode".into(), text(disclosure_mode));
    out.insert(
        "observed_component_count".into(),
        number(live.receipt.observed_component_count() as u64),
    );
    out.insert(
        "omitted_component_count".into(),
        number(live.receipt.omitted_component_count() as u64),
    );
    out.insert(
        "task_projection_observed".into(),
        Value::Bool(
            live.receipt
                .component(SituationComponentKind::TaskProjection)
                .is_observed(),
        ),
    );
    out.insert(
        "pinned_commit_oid".into(),
        live.pinned_commit_oid
            .map(|oid| text(oid.to_string()))
            .unwrap_or(Value::Null),
    );
    out.insert("snapshot_token".into(), text(head_token(current_head)));
    out.insert("log_line_json".into(), text(live.to_json_log_line()));
    out.insert("read_only".into(), Value::Bool(true));
    Ok(Value::Object(out))
}

#[cfg(target_os = "linux")]
pub(super) fn call_execute(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.agent_context()
        || !backend.options.writes.source()
        || backend.options.agent_token_file.is_some()
    {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if backend.options.incarnation != Some(backend.node.repository_incarnation_id()) {
        return Err(ToolError::failed("incarnation_mismatch"));
    }
    require_fields(
        args,
        &[
            "reference",
            "expected_commit",
            "destination_reference",
            "patch",
            "read_paths",
            "write_paths",
            "workflow_path",
            "author",
            "committer",
            "message",
            "idempotency_key",
            "run_id",
            "approval_root",
            "issuer_key_hex",
            "capability_submission_hex",
            "issuer_pubkey_hex",
            "capability_revocation_proof_hex",
            "capability_request_binding_hex",
            "capability_current_epoch",
            "capability_ecc_commitment_hex",
            "journal_dir",
            "capability_id",
            "stage_candidate_only",
            "verifier_attestations_json",
            "candidate_manifest_json",
            "producer_pubkey_hex",
            "sponsor_pubkey_hex",
            "untrusted_instruction_text",
            "budget_bytes",
            "budget_cpu_micros",
            "timestamp",
        ],
    )?;
    let principal = backend
        .options
        .principal
        .ok_or(ToolError::invalid("principal_not_bound"))?;

    let ref_str = req_str(args, "reference")?;
    let source_ref =
        RefName::try_new(ref_str.as_bytes()).map_err(|_| ToolError::invalid("invalid_argument"))?;
    let expected_commit =
        GitOid::from_hex(backend.options.format, req_str(args, "expected_commit")?)
            .map_err(|_| ToolError::invalid("invalid_argument"))?;
    let target = match string(args, "destination_reference")? {
        Some(dest) => AgentTargetBranch::CreateNewBranch {
            source_reference: source_ref,
            source_commit: expected_commit,
            destination_reference: RefName::try_new(dest.as_bytes())
                .map_err(|_| ToolError::invalid("invalid_argument"))?,
        },
        None => AgentTargetBranch::UpdateExisting {
            reference: source_ref,
            expected_commit,
        },
    };

    let patch_str = req_str(args, "patch")?;
    if patch_str.len() > MAX_PATCH_BYTES {
        return Err(ToolError::invalid("invalid_argument"));
    }
    let patch_bytes = patch_str.as_bytes().to_vec();
    let read_paths = req_tree_paths(args, "read_paths")?;
    let write_paths = req_tree_paths(args, "write_paths")?;
    let workflow_path = req_str(args, "workflow_path")?.as_bytes().to_vec();
    let read_prefixes: Vec<Vec<u8>> = read_paths.iter().map(|p| p.as_bytes().to_vec()).collect();
    let metadata = MergeMetadata {
        author: req_str(args, "author")?.to_owned(),
        committer: req_str(args, "committer")?.to_owned(),
        timestamp: opt_u64(args, "timestamp")?.unwrap_or(1_700_000_000),
        message: req_str(args, "message")?.as_bytes().to_vec(),
    };
    let idempotency_key_str = req_str(args, "idempotency_key")?;
    let idempotency_key = common::key(args)?;
    let run_id_num = req_u64(args, "run_id")?;
    let run_id = RunId::new(u128::from(run_id_num));
    let approval_bytes = parse_hex_32(req_str(args, "approval_root")?)?;
    let approval_alg = outcome_index_root(&[])
        .map(|d| d.algorithm())
        .unwrap_or_else(|_| DigestAlgorithmId::try_new(2).expect("sha256 algorithm"));
    let expected_approval = PlanApproval::Granted {
        approval_root: Digest::new(
            approval_alg,
            DigestBytes::try_new(&approval_bytes)
                .map_err(|_| ToolError::invalid("invalid_argument"))?,
        ),
    };
    let journal_dir = PathBuf::from(req_str(args, "journal_dir")?);
    let stage_candidate_only = opt_bool(args, "stage_candidate_only")?.unwrap_or(false);

    let budget_bytes = opt_u64(args, "budget_bytes")?.unwrap_or(1 << 28);
    let budget_cpu = opt_u64(args, "budget_cpu_micros")?.unwrap_or(60_000_000);
    let requested_budget = ResourceVector::from_grades(&[
        (Grade::Bytes, budget_bytes),
        (Grade::Objects, 65_536),
        (Grade::CpuMicros, budget_cpu),
        (Grade::MemoryBytes, budget_bytes),
    ]);
    let authority_now_unix = current_authority_unix_seconds();
    let default_logical_now = LogicalTime::new(authority_now_unix);
    let allowed_ops = ClassSet::from_classes(&[
        OperationClass::ReadCanonicalObject,
        OperationClass::ReadDerivedGeneration,
        OperationClass::TreeFsWorkspace,
        OperationClass::CreateCandidateObject,
        OperationClass::PreparePublication,
        OperationClass::PublishRefTransaction,
    ]);

    let producer_pubkey = string(args, "producer_pubkey_hex")?
        .map(parse_hex_32)
        .transpose()?;
    let sponsor_pubkey = string(args, "sponsor_pubkey_hex")?
        .map(parse_hex_32)
        .transpose()?;
    // Producer independence facts are derived server-side inside OneNode from
    // canonical repository incarnation, workspace, and required keys.
    let producer_facts = PartyFacts::all_unreported();
    let ecc_policy = EccPolicy {
        required_classes: vec![EvidenceClass::Executed],
        required_independence: IndependenceDimension::ALL.to_vec(),
        requires_verifier: true,
        ..EccPolicy::default()
    };
    let mut wf_limits = fgit_runner::workflow::WorkflowLimits::default();
    wf_limits.step_timeout = Duration::from_secs(60);
    wf_limits.run_timeout = Duration::from_secs(60);
    let provenance = ModelHarnessProvenance::new(
        Some("fg-mcp-client".to_owned()),
        Some("fg-mcp-orchestrator".to_owned()),
        concat!("fg-mcp/", env!("CARGO_PKG_VERSION")).to_owned(),
    );
    let untrusted_instruction_text = string(args, "untrusted_instruction_text")?.map(str::to_owned);

    let request = backend.command_context();
    if !request.is_live() {
        return Err(ToolError::failed("cancelled"));
    }

    let manifest_receipt = if stage_candidate_only {
        None
    } else {
        string(args, "candidate_manifest_json")?
            .map(|raw| parse_check_evidence_from_manifest_json(&backend.node, raw))
            .transpose()?
    };

    let mut asymmetric_submission: Option<SealedCapabilitySubmission> = None;
    let mut asymmetric_issuer_pubkey: Option<[u8; 32]> = None;
    let mut asymmetric_revocation_proof: Option<DelegationChainRevocationProof> = None;
    let mut asymmetric_verified: Option<VerifiedAttenuatedCapability> = None;
    let mut asymmetric_binding_digest = [0_u8; 32];
    let mut asymmetric_ecc_commitment: Option<[u8; 32]> = None;

    let (budget, logical_now, run_expiry, chain) =
        if let Some(sub_hex) = string(args, "capability_submission_hex")? {
            if string(args, "issuer_key_hex")?.is_some() {
                return Err(ToolError::invalid(
                    "asymmetric_capability_downgrade_refused",
                ));
            }
            let issuer_pk = parse_hex_32(req_str(args, "issuer_pubkey_hex")?)?;
            let sub_bytes = unhex(sub_hex, MAX_ENCODED_CAPABILITY_CHAIN_BYTES)
                .map_err(|_| ToolError::invalid("invalid_argument"))?;
            let submission = SealedCapabilitySubmission::decode(&sub_bytes)
                .map_err(|_| ToolError::failed("asymmetric_capability_refused"))?;
            let supplied_proof = match string(args, "capability_revocation_proof_hex")? {
                Some(proof_hex) => {
                    let proof_bytes = unhex(proof_hex, MAX_ENCODED_REVOCATION_PROOF_BYTES)
                        .map_err(|_| ToolError::invalid("invalid_argument"))?;
                    Some(
                        DelegationChainRevocationProof::decode(&proof_bytes)
                            .map_err(|_| ToolError::failed("asymmetric_capability_refused"))?,
                    )
                }
                None => None,
            };
            let target_ref_name = match &target {
                AgentTargetBranch::CreateNewBranch {
                    destination_reference,
                    ..
                } => destination_reference,
                AgentTargetBranch::UpdateExisting { reference, .. } => reference,
            };
            let request_binding_digest = match string(args, "capability_request_binding_hex")? {
                Some(raw) => parse_hex_32(raw)?,
                None => crate::agent_tasks::default_execute_ecc_request_binding(
                    backend.options.tenant,
                    backend.options.repository,
                    backend.options.format,
                    target_ref_name,
                    &expected_commit,
                    run_id,
                    idempotency_key_str.as_bytes(),
                ),
            };
            let cap_logical_now = match opt_u64(args, "capability_current_epoch")? {
                Some(supplied) if supplied < authority_now_unix => {
                    return Err(ToolError::failed("caller_clock_override_refused"));
                }
                Some(supplied) => LogicalTime::new(supplied),
                None => default_logical_now,
            };
            let cap_ecc_commitment = match string(args, "capability_ecc_commitment_hex")? {
                Some(raw) => Some(parse_hex_32(raw)?),
                None => manifest_receipt.as_ref().map(|r| r.subject_id),
            };
            let expectation = NodeCapabilityAdmissionExpectation {
                trusted_issuer_pubkey: issuer_pk,
                producer_pubkey,
                target_ref: Some(target_ref_name),
                requested_quota: requested_budget,
                requested_operations: allowed_ops,
                logical_now: cap_logical_now,
                request_binding_digest,
                ecc_commitment: cap_ecc_commitment,
                supplied_revocation_proof: supplied_proof.as_ref(),
            };
            let verified = backend
                .node
                .runtime()
                .block_on(backend.node.verify_attenuated_capability_submission_in(
                    &request,
                    Some(&submission),
                    CapabilityGrantPolicyMode::RequireAsymmetricChain,
                    &expectation,
                ))
                .map_err(map_exec_refusal)?
                .ok_or(ToolError::failed("asymmetric_capability_refused"))?;

            let exec_budget_bytes = budget_bytes.min(verified.effective_scope.max_bytes);
            let exec_budget = ResourceVector::from_grades(&[
                (Grade::Bytes, exec_budget_bytes),
                (Grade::Objects, 65_536),
                (Grade::CpuMicros, budget_cpu),
                (Grade::MemoryBytes, exec_budget_bytes),
            ]);
            let exec_expiry = LogicalTime::new(
                cap_logical_now
                    .value()
                    .saturating_add(3_600)
                    .min(verified.effective_scope.expires_at_epoch),
            );
            let exec_cap_id = revocation_id_to_capability_id(verified.root_token_id);
            let mut ephemeral_seal_preimage =
                b"frankengit/mcp-execute-ecc-verified-asymmetric/v1\0".to_vec();
            ephemeral_seal_preimage.extend_from_slice(&verified.final_chain_transcript_digest);
            let ephemeral_seal_key = sha256_digest(&ephemeral_seal_preimage);
            let cap = Capability::issue(
                exec_cap_id,
                allowed_ops,
                exec_budget,
                cap_logical_now,
                exec_expiry,
            )
            .map_err(|_| ToolError::failed("asymmetric_capability_refused"))?;
            let sealed = cap
                .seal(&ephemeral_seal_key, None)
                .map_err(|_| ToolError::failed("asymmetric_capability_refused"))?;
            let chain = VerifiedCapabilityChain::verify(&[sealed], &ephemeral_seal_key)
                .map_err(|_| ToolError::failed("asymmetric_capability_refused"))?;

            asymmetric_submission = Some(submission);
            asymmetric_issuer_pubkey = Some(issuer_pk);
            asymmetric_revocation_proof = supplied_proof;
            asymmetric_verified = Some(verified);
            asymmetric_binding_digest = request_binding_digest;
            asymmetric_ecc_commitment = cap_ecc_commitment;
            (exec_budget, cap_logical_now, exec_expiry, chain)
        } else {
            for aux in [
                "issuer_pubkey_hex",
                "capability_revocation_proof_hex",
                "capability_request_binding_hex",
                "capability_current_epoch",
                "capability_ecc_commitment_hex",
            ] {
                if args.contains_key(aux) {
                    return Err(ToolError::invalid("invalid_argument"));
                }
            }
            let issuer_key = unhex(req_str(args, "issuer_key_hex")?, 128)
                .map_err(|_| ToolError::invalid("invalid_argument"))?;
            if issuer_key.is_empty() {
                return Err(ToolError::invalid("invalid_argument"));
            }
            let run_expiry = LogicalTime::new(authority_now_unix.saturating_add(3_600));
            let cap_id_val = opt_u64(args, "capability_id")?
                .map(u128::from)
                .unwrap_or_else(|| u128::from(run_id_num).saturating_add(1));
            let cap = Capability::issue(
                CapabilityId::new(cap_id_val),
                allowed_ops,
                requested_budget,
                default_logical_now,
                run_expiry,
            )
            .map_err(|_| ToolError::invalid("invalid_argument"))?;
            let sealed = cap
                .seal(&issuer_key, None)
                .map_err(|_| ToolError::invalid("invalid_argument"))?;
            let chain = VerifiedCapabilityChain::verify(&[sealed], &issuer_key)
                .map_err(|_| ToolError::invalid("invalid_argument"))?;
            (requested_budget, default_logical_now, run_expiry, chain)
        };

    if stage_candidate_only {
        let stage_req = AgentExecutionRequest {
            run_id,
            principal,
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
            verifiers: Vec::new(),
            signed_verifiers: Vec::new(),
            producer_pubkey,
            sponsor_pubkey,
            require_signed_verifier_attestations: false,
            task_view: None,
            check_strategy: AgentCheckStrategy::TrustedCandidateWorkflow {
                workflow_path,
                read_prefixes,
                limits: wf_limits,
            },
            journal_dir,
            provenance,
            untrusted_instruction_text,
            context_packets: Vec::new(),
            explicit_plan_override: None,
        };
        let staged = match backend.options.format {
            GitHashAlgorithm::Sha1 => backend
                .node
                .runtime()
                .block_on(
                    backend
                        .node
                        .stage_agent_candidate_for_verification_in::<Sha1>(&request, &stage_req),
                )
                .map_err(map_exec_refusal)?,
            GitHashAlgorithm::Sha256 => backend
                .node
                .runtime()
                .block_on(
                    backend
                        .node
                        .stage_agent_candidate_for_verification_in::<Sha256>(&request, &stage_req),
                )
                .map_err(map_exec_refusal)?,
        };
        let mut out = common::binding(backend, principal, true);
        out.insert("type".into(), text("agent_execute_ecc"));
        out.insert("published".into(), Value::Bool(false));
        out.insert("outcome".into(), text("staged"));
        out.insert("ecc_id".into(), text(hex(&staged.ecc_id)));
        out.insert("base_head_id".into(), text(hex(&staged.base_head_id)));
        out.insert(
            "proposed_closure_root".into(),
            text(hex(&staged.proposed_closure_root)),
        );
        out.insert(
            "check_report_sha256".into(),
            text(hex(&staged.check_evidence.report_sha256)),
        );
        out.insert(
            "candidate_commit".into(),
            text(&staged.candidate_commit_oid),
        );
        out.insert("candidate_tree".into(), text(&staged.candidate_tree_oid));
        out.insert("staged_manifest_json".into(), text(staged.to_json()));
        if let Some(verified) = &asymmetric_verified {
            insert_asymmetric_capability_fields(&mut out, verified);
        }
        return Ok(Value::Object(out));
    }

    let signed_verifiers = parse_signed_verifiers(args)?;
    if signed_verifiers.is_empty() {
        return Err(ToolError::invalid("verifier_attestation_required"));
    }

    let check_strategy = match manifest_receipt {
        Some(receipt) => {
            let expected_sha = receipt.report_sha256;
            AgentCheckStrategy::VerifiedExternalReceipt {
                receipt,
                expected_report_sha256: expected_sha,
                requested_workflow_path: Some(workflow_path),
            }
        }
        None => AgentCheckStrategy::TrustedCandidateWorkflow {
            workflow_path,
            read_prefixes,
            limits: wf_limits,
        },
    };

    let target_ref_for_cap = match &target {
        AgentTargetBranch::CreateNewBranch {
            destination_reference,
            ..
        } => destination_reference.clone(),
        AgentTargetBranch::UpdateExisting { reference, .. } => reference.clone(),
    };

    let exec_req = AgentExecutionRequest {
        run_id,
        principal,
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
        verifiers: Vec::new(),
        signed_verifiers,
        producer_pubkey,
        sponsor_pubkey,
        require_signed_verifier_attestations: true,
        task_view: None,
        check_strategy,
        journal_dir,
        provenance,
        untrusted_instruction_text,
        context_packets: Vec::new(),
        explicit_plan_override: None,
    };

    let (receipt, final_verified) = if let (Some(issuer_pk), Some(submission)) =
        (asymmetric_issuer_pubkey, asymmetric_submission.as_ref())
    {
        let expectation = NodeCapabilityAdmissionExpectation {
            trusted_issuer_pubkey: issuer_pk,
            producer_pubkey,
            target_ref: Some(&target_ref_for_cap),
            requested_quota: requested_budget,
            requested_operations: allowed_ops,
            logical_now,
            request_binding_digest: asymmetric_binding_digest,
            ecc_commitment: asymmetric_ecc_commitment,
            supplied_revocation_proof: asymmetric_revocation_proof.as_ref(),
        };
        let (receipt, verified_opt) = match backend.options.format {
            GitHashAlgorithm::Sha1 => backend
                .node
                .runtime()
                .block_on(
                    backend
                        .node
                        .execute_agent_run_with_attenuated_capability_in::<Sha1>(
                            &request,
                            &exec_req,
                            Some(submission),
                            CapabilityGrantPolicyMode::RequireAsymmetricChain,
                            &expectation,
                        ),
                )
                .map_err(map_exec_refusal)?,
            GitHashAlgorithm::Sha256 => backend
                .node
                .runtime()
                .block_on(
                    backend
                        .node
                        .execute_agent_run_with_attenuated_capability_in::<Sha256>(
                            &request,
                            &exec_req,
                            Some(submission),
                            CapabilityGrantPolicyMode::RequireAsymmetricChain,
                            &expectation,
                        ),
                )
                .map_err(map_exec_refusal)?,
        };
        (receipt, verified_opt.or(asymmetric_verified))
    } else {
        let receipt = match backend.options.format {
            GitHashAlgorithm::Sha1 => backend
                .node
                .runtime()
                .block_on(
                    backend
                        .node
                        .execute_agent_run_trusted_local_in::<Sha1>(&request, &exec_req),
                )
                .map_err(map_exec_refusal)?,
            GitHashAlgorithm::Sha256 => backend
                .node
                .runtime()
                .block_on(
                    backend
                        .node
                        .execute_agent_run_trusted_local_in::<Sha256>(&request, &exec_req),
                )
                .map_err(map_exec_refusal)?,
        };
        (receipt, None)
    };

    let committed = matches!(
        receipt.terminal_outcome.outcome,
        DecisionOutcome::Committed { .. }
    );
    if !committed {
        return Err(ToolError::failed("publication_refused"));
    }

    let mut out = common::binding(backend, principal, false);
    out.insert("type".into(), text("agent_execute_ecc"));
    out.insert("published".into(), Value::Bool(true));
    out.insert("outcome".into(), text(&receipt.log.outcome_label));
    out.insert("tx_id".into(), text(receipt.tx_id.to_string()));
    out.insert("ecc_id".into(), text(hex(&receipt.subject_id)));
    out.insert(
        "ecc_binding_id".into(),
        text(hex(&receipt.publication_binding_id)),
    );
    out.insert(
        "candidate_commit".into(),
        text(receipt.candidate_commit.to_string()),
    );
    out.insert(
        "candidate_tree".into(),
        text(receipt.candidate_tree.to_string()),
    );
    out.insert(
        "obligations_outstanding".into(),
        number(receipt.containment.obligations_outstanding),
    );
    out.insert(
        "check_receipt_provenance".into(),
        text(receipt.log.check_receipt_provenance),
    );
    out.insert(
        "deciding_verifier_keys".into(),
        Value::Array(
            receipt
                .log
                .deciding_verifier_keys
                .iter()
                .map(text)
                .collect(),
        ),
    );
    out.insert("deciding_rule".into(), text(&receipt.log.deciding_rule));
    out.insert(
        "unestablished_dimensions".into(),
        Value::Array(
            receipt
                .log
                .unestablished_dimensions
                .iter()
                .map(text)
                .collect(),
        ),
    );
    out.insert("log_line_json".into(), text(receipt.log.to_json()));
    if let Some(verified) = &final_verified {
        insert_asymmetric_capability_fields(&mut out, verified);
    }
    Ok(Value::Object(out))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn call_execute(_backend: &NodeTools, _args: &Object) -> Result<Value, ToolError> {
    Err(ToolError::failed("execution_refused"))
}

pub(super) fn call_recover(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.agent_context()
        || !backend.options.reads.outcomes()
        || backend.options.agent_token_file.is_some()
    {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    if backend.options.incarnation != Some(backend.node.repository_incarnation_id()) {
        return Err(ToolError::failed("incarnation_mismatch"));
    }
    require_fields(
        args,
        &[
            "idempotency_key",
            "journal_dir",
            "settle_ack",
            "observed_at",
        ],
    )?;
    let principal = backend
        .options
        .principal
        .ok_or(ToolError::invalid("principal_not_bound"))?;
    let _key = common::key(args)?;
    let journal_dir = PathBuf::from(req_str(args, "journal_dir")?);
    let settle_ack = opt_bool(args, "settle_ack")?.unwrap_or(true);
    // A run records the real time, and a recovery from before it is refused.
    let observed_at = opt_u64(args, "observed_at")?.unwrap_or_else(current_authority_unix_seconds);

    let request = backend.command_context();
    if !request.is_live() {
        return Err(ToolError::failed("cancelled"));
    }

    let recovered = backend
        .node
        .runtime()
        .block_on(backend.node.recover_agent_execution_in(
            &request,
            &journal_dir,
            principal,
            LogicalTime::new(observed_at),
            settle_ack,
        ))
        .map_err(map_recover_refusal)?;

    let mut out = common::binding(backend, principal, true);
    out.insert("type".into(), text("agent_recover_ecc"));
    out.insert("outcome".into(), text(&recovered.log.outcome_label));
    out.insert("tx_id".into(), text(recovered.envelope.tx_id.to_string()));
    out.insert("ecc_id".into(), text(hex(&recovered.envelope.subject_id)));
    out.insert(
        "candidate_commit".into(),
        text(&recovered.envelope.candidate_commit_hex),
    );
    out.insert(
        "settlement_applied".into(),
        Value::Bool(recovered.settlement_applied),
    );
    out.insert(
        "recovered_without_reexecution".into(),
        Value::Bool(recovered.log.recovered_without_reexecution),
    );
    out.insert("absence_proves_non_commit".into(), Value::Bool(false));
    out.insert(
        "obligations_outstanding".into(),
        number(recovered.log.containment.obligations_outstanding),
    );
    out.insert("log_line_json".into(), text(recovered.log.to_json()));
    Ok(Value::Object(out))
}

#[cfg(target_os = "linux")]
fn insert_asymmetric_capability_fields(out: &mut Object, verified: &VerifiedAttenuatedCapability) {
    out.insert(
        "capability_auth_mode".into(),
        text("asymmetric_ed25519_chain"),
    );
    out.insert(
        "capability_root_token_id".into(),
        text(hex(&verified.root_token_id)),
    );
    out.insert(
        "capability_chain_hop_count".into(),
        number(u64::try_from(verified.hop_count).unwrap_or(u64::MAX)),
    );
    out.insert(
        "capability_transcript_digest".into(),
        text(hex(&verified.final_chain_transcript_digest)),
    );
    out.insert(
        "capability_effective_max_bytes".into(),
        number(verified.effective_scope.max_bytes),
    );
    out.insert(
        "capability_revocation_epoch".into(),
        number(verified.verified_revocation_epoch),
    );
    out.insert(
        "capability_verified_verifier_count".into(),
        number(u64::try_from(verified.verified_verifier_key_ids.len()).unwrap_or(u64::MAX)),
    );
}

fn map_exec_refusal(err: AgentExecutionRefusal) -> ToolError {
    match err {
        AgentExecutionRefusal::Cancelled => ToolError::failed("cancelled"),
        AgentExecutionRefusal::CapabilityRevoked { .. } => ToolError::failed("capability_revoked"),
        AgentExecutionRefusal::AsymmetricCapability(_) => {
            ToolError::failed("asymmetric_capability_refused")
        }
        AgentExecutionRefusal::PromptInjectionEscalation(_) => {
            ToolError::failed("prompt_injection_refused")
        }
        AgentExecutionRefusal::LeaseExpired { .. } => ToolError::failed("lease_expired"),
        AgentExecutionRefusal::OperatorAssertedCheckReceiptRefused(_) => {
            ToolError::failed("operator_asserted_check_receipt_refused")
        }
        AgentExecutionRefusal::AlteredCandidateManifest(_) => {
            ToolError::failed("altered_candidate_manifest")
        }
        AgentExecutionRefusal::StagedCandidateChanged { .. } => {
            ToolError::failed("staged_candidate_changed")
        }
        AgentExecutionRefusal::VerifierAttestation(ref inner) => match inner {
            VerifierAttestationRefusal::VerifierKeyNotEnrolled { .. } => {
                ToolError::failed("verifier_key_not_enrolled")
            }
            VerifierAttestationRefusal::VerifierKeyOutOfScope { .. } => {
                ToolError::failed("verifier_key_out_of_scope")
            }
            VerifierAttestationRefusal::RevokedVerifierKey { .. } => {
                ToolError::failed("verifier_key_revoked")
            }
            VerifierAttestationRefusal::SelfSignedByProducer => {
                ToolError::failed("self_signed_by_producer")
            }
            VerifierAttestationRefusal::SignedBySponsor => ToolError::failed("signed_by_sponsor"),
            VerifierAttestationRefusal::MissingProducerPubkey => {
                ToolError::failed("missing_producer_pubkey")
            }
            VerifierAttestationRefusal::MissingSponsorPubkey => {
                ToolError::failed("missing_sponsor_pubkey")
            }
            VerifierAttestationRefusal::Expired { .. } => {
                ToolError::failed("verifier_attestation_expired")
            }
            VerifierAttestationRefusal::NotYetValid { .. } => {
                ToolError::failed("verifier_attestation_not_yet_valid")
            }
            VerifierAttestationRefusal::LegacyAttestationUnverified { .. } => {
                ToolError::failed("legacy_attestation_unverified")
            }
            VerifierAttestationRefusal::CrossTenantReplay
            | VerifierAttestationRefusal::CrossRepositoryReplay
            | VerifierAttestationRefusal::CrossHashDomainReplay { .. }
            | VerifierAttestationRefusal::BaseHeadMismatch
            | VerifierAttestationRefusal::EccIdMismatch
            | VerifierAttestationRefusal::ClosureRootMismatch
            | VerifierAttestationRefusal::CheckReceiptMismatch => {
                ToolError::failed("verifier_attestation_context_mismatch")
            }
            _ => ToolError::failed("verifier_attestation_required"),
        },
        AgentExecutionRefusal::InvalidInput(_) => ToolError::invalid("invalid_argument"),
        AgentExecutionRefusal::Workspace(error) => match *error {
            AgentWorkspacePatchRefusal::Workspace(error) => match *error {
                NodeWorkspaceRefusal::BranchOperation(reason) => {
                    ToolError::failed_with_detail("branch_unavailable", reason)
                }
                error => super::candidate::preparation_error(error),
            },
            AgentWorkspacePatchRefusal::RunExpired => ToolError::failed("lease_expired"),
            _ => ToolError::failed("execution_refused"),
        },
        #[cfg(target_os = "linux")]
        AgentExecutionRefusal::WorkflowCheck(error) => check_error(*error),
        AgentExecutionRefusal::CheckFailed { exit_code } => ToolError::failed_with_detail(
            "candidate_check_failed",
            format!("the check of the candidate ended with exit code {exit_code}"),
        ),
        _ => ToolError::failed("execution_refused"),
    }
}

/// Why the node could not run its own check of a candidate. The names are those
/// of the preparation of a change wherever the reason is the same.
#[cfg(target_os = "linux")]
fn check_error(error: TrustedWorkflowFailure) -> ToolError {
    let candidate = match error {
        TrustedWorkflowFailure::Candidate(error) => *error,
        TrustedWorkflowFailure::InvalidInput(reason) => {
            return ToolError::failed_with_detail("candidate_check_not_run", reason);
        }
        TrustedWorkflowFailure::Workflow(_) => return ToolError::failed("invalid_workflow"),
        _ => return ToolError::failed("candidate_check_not_run"),
    };
    match candidate {
        BundleInspectionRefusal::RefUnavailable => ToolError::failed("reference_unavailable"),
        BundleInspectionRefusal::ParentMoved => ToolError::failed("source_commit_moved"),
        BundleInspectionRefusal::SnapshotMoved => ToolError::failed("source_snapshot_moved"),
        BundleInspectionRefusal::DestinationExists => ToolError::failed_with_detail(
            "branch_unavailable",
            "new branch destination already exists",
        ),
        BundleInspectionRefusal::InvalidCandidate(reason) => {
            ToolError::failed_with_detail("invalid_candidate", reason)
        }
        BundleInspectionRefusal::BudgetExceeded => ToolError::failed("resource_limit"),
        _ => ToolError::failed("candidate_check_not_run"),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod refusal_tests {
    use super::*;

    /// A caller can tell what to change without reading the server's log.
    #[test]
    fn a_refused_check_names_its_reason() {
        use BundleInspectionRefusal as Candidate;
        use NodeWorkspaceRefusal as Workspace;
        let check = |error| {
            AgentExecutionRefusal::WorkflowCheck(Box::new(TrustedWorkflowFailure::Candidate(
                Box::new(error),
            )))
        };
        let workspace = |error| {
            AgentExecutionRefusal::Workspace(Box::new(AgentWorkspacePatchRefusal::Workspace(
                Box::new(error),
            )))
        };
        let exists = "new branch destination already exists";
        let ended = "the check of the candidate ended with exit code 7";
        for (refusal, code, detail) in [
            (
                check(Candidate::RefUnavailable),
                "reference_unavailable",
                None,
            ),
            (check(Candidate::ParentMoved), "source_commit_moved", None),
            (
                check(Candidate::SnapshotMoved),
                "source_snapshot_moved",
                None,
            ),
            (
                check(Candidate::DestinationExists),
                "branch_unavailable",
                Some(exists),
            ),
            (
                check(Candidate::InvalidCandidate("why")),
                "invalid_candidate",
                Some("why"),
            ),
            (check(Candidate::BudgetExceeded), "resource_limit", None),
            (
                workspace(Workspace::RefUnavailable),
                "reference_unavailable",
                None,
            ),
            (
                workspace(Workspace::StaleWorkspaceBase),
                "source_commit_moved",
                None,
            ),
            (
                workspace(Workspace::BranchOperation(exists)),
                "branch_unavailable",
                Some(exists),
            ),
            (
                AgentExecutionRefusal::CheckFailed { exit_code: 7 },
                "candidate_check_failed",
                Some(ended),
            ),
        ] {
            let error = map_exec_refusal(refusal);
            assert_eq!((error.code, error.detail.as_deref()), (code, detail));
            assert!(!error.invalid, "{code}");
            let tool = fgit_schema::mcp::find_tool("frankengit_agent_execute_ecc").unwrap();
            assert!(
                tool.refusal_codes.contains(&code),
                "{code} is not registered"
            );
        }
    }
}

fn map_recover_refusal(err: AgentExecutionRefusal) -> ToolError {
    match err {
        AgentExecutionRefusal::Cancelled => ToolError::failed("cancelled"),
        AgentExecutionRefusal::EnvelopeIo(_) | AgentExecutionRefusal::CorruptEnvelope(_) => {
            ToolError::failed("envelope_unreadable")
        }
        _ => ToolError::failed("recovery_refused"),
    }
}

fn req_str<'a>(args: &'a Object, name: &str) -> Result<&'a str, ToolError> {
    string(args, name)?.ok_or(ToolError::invalid("invalid_argument"))
}

fn opt_u64(args: &Object, name: &str) -> Result<Option<u64>, ToolError> {
    match args.get(name) {
        None => Ok(None),
        Some(v) => v
            .unsigned()
            .filter(|n| *n >= 1)
            .map(Some)
            .ok_or(ToolError::invalid("invalid_argument")),
    }
}

#[cfg(target_os = "linux")]
fn req_u64(args: &Object, name: &str) -> Result<u64, ToolError> {
    opt_u64(args, name)?.ok_or(ToolError::invalid("invalid_argument"))
}

fn opt_bool(args: &Object, name: &str) -> Result<Option<bool>, ToolError> {
    match args.get(name) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ToolError::invalid("invalid_argument")),
    }
}

#[cfg(target_os = "linux")]
fn parse_hex_32(raw: &str) -> Result<[u8; 32], ToolError> {
    let bytes = unhex(raw, 32).map_err(|_| ToolError::invalid("invalid_argument"))?;
    let mut out = [0_u8; 32];
    if bytes.len() != 32 {
        return Err(ToolError::invalid("invalid_argument"));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(target_os = "linux")]
fn req_tree_paths(args: &Object, name: &str) -> Result<Vec<TreePath>, ToolError> {
    let Some(Value::Array(items)) = args.get(name) else {
        return Err(ToolError::invalid("invalid_argument"));
    };
    if items.is_empty() || items.len() > MAX_PATH_ITEMS {
        return Err(ToolError::invalid("invalid_argument"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let s = item.text().ok_or(ToolError::invalid("invalid_argument"))?;
        let p = TreePath::parse_default(s.as_bytes())
            .map_err(|_| ToolError::invalid("invalid_argument"))?;
        out.push(p);
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn parse_signed_verifiers(args: &Object) -> Result<Vec<VerifierAttestationEnvelope>, ToolError> {
    let Some(val) = args.get("verifier_attestations_json") else {
        return Ok(Vec::new());
    };
    let Value::Array(items) = val else {
        return Err(ToolError::invalid("invalid_argument"));
    };
    if items.len() > MAX_VERIFIER_ATTESTATIONS {
        return Err(ToolError::invalid("invalid_argument"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item.text().ok_or(ToolError::invalid("invalid_argument"))?;
        if raw.len() > MAX_VERIFIER_ATTESTATION_BYTES {
            return Err(ToolError::invalid("invalid_argument"));
        }
        let env = VerifierAttestationEnvelope::from_json_bounded(raw.as_bytes())
            .map_err(|_| ToolError::invalid("verifier_attestation_required"))?;
        out.push(env);
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn parse_check_evidence_from_manifest_json(
    node: &OneNode,
    raw: &str,
) -> Result<ExecutedCheckEvidence, ToolError> {
    if raw.len() > MAX_VERIFIER_ATTESTATION_BYTES {
        return Err(ToolError::invalid("invalid_argument"));
    }
    let limits = fgit_schema::json::Limits {
        input: MAX_VERIFIER_ATTESTATION_BYTES,
        depth: 16,
        nodes: 4_096,
        items: 256,
        string: 16_384,
    };
    let parsed = fgit_schema::json::parse_with(raw.as_bytes(), limits)
        .map_err(|_| ToolError::invalid("invalid_argument"))?;
    let obj = parsed
        .object()
        .ok_or(ToolError::invalid("invalid_argument"))?;
    let subject_id = parse_hex_32(req_str(obj, "ecc_id")?)?;
    let command_label = req_str(obj, "check_command_label")?.to_owned();
    let workflow_blob_hex = req_str(obj, "check_workflow_blob_hex")?.to_owned();
    let exit_code_u64 = obj
        .get("check_exit_code")
        .and_then(Value::unsigned)
        .ok_or(ToolError::invalid("invalid_argument"))?;
    let exit_code =
        i32::try_from(exit_code_u64).map_err(|_| ToolError::invalid("invalid_argument"))?;
    let Some(Value::Bool(succeeded)) = obj.get("check_succeeded") else {
        return Err(ToolError::invalid("invalid_argument"));
    };
    let report_sha256 = parse_hex_32(req_str(obj, "check_report_sha256")?)?;
    let processes_reaped = obj
        .get("check_processes_reaped")
        .and_then(Value::unsigned)
        .ok_or(ToolError::invalid("invalid_argument"))?;
    let Some(Value::Bool(workspaces_closed)) = obj.get("check_workspaces_closed") else {
        return Err(ToolError::invalid("invalid_argument"));
    };
    let containment_note = req_str(obj, "check_containment_note")?.to_owned();
    let evidence = ExecutedCheckEvidence {
        subject_id,
        command_label,
        workflow_blob_hex,
        exit_code,
        succeeded: *succeeded,
        report_sha256,
        containment: ContainmentEvidence {
            processes_reaped,
            workspaces_closed: *workspaces_closed,
            obligations_outstanding: 0,
            secrets_revoked: true,
            containment_note,
        },
        provenance: CheckReceiptProvenance::OperatorAsserted,
    };
    node.check_candidate_manifest_times(
        &evidence,
        opt_u64(obj, "staged_at_unix")?,
        opt_u64(obj, "run_expires_at_unix")?,
    )
    .map_err(map_exec_refusal)?;
    Ok(evidence)
}
