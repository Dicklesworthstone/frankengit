//! Public CLI consumer for end-to-end trusted-local agent execution, verifiable
//! ECC assembly, ordinary canonical CAS publication, and passive recovery
//! (`frankengit-audit-agent-execution-p7sa`, `frankengit-8259`).
//!
//! Consumes [`OneNode::execute_agent_run_with_attenuated_capability_in`] (when
//! `--capability-submission` is supplied for zero-shared-secret Biscuit-style
//! asymmetric Ed25519 capability verification),
//! [`OneNode::verify_attenuated_capability_submission_in`],
//! [`OneNode::execute_agent_run_trusted_local_in`], and
//! [`OneNode::recover_agent_execution_in`] directly — zero duplicated logic,
//! zero demo-only shortcuts.

use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::Duration;

use fgit_agent::LogicalTime;
#[cfg(target_os = "linux")]
use fgit_agent::{
    Capability, CapabilityGrantPolicyMode, CapabilityId, ClassSet, EccPolicy, EvidenceClass,
    IndependenceDimension, MAX_VERIFIER_ATTESTATION_BYTES, OperationClass, PartyFacts,
    PlanApproval, RunId, VerifiedCapabilityChain, VerifierAttestationEnvelope,
    revocation_id_to_capability_id,
};
#[cfg(target_os = "linux")]
use fgit_authority::{IdempotencyKey, outcome_index_root};
#[cfg(target_os = "linux")]
use fgit_crypto::{
    DelegationChainRevocationProof, MAX_ENCODED_CAPABILITY_CHAIN_BYTES,
    MAX_ENCODED_REVOCATION_PROOF_BYTES, SealedCapabilitySubmission, Sha1, Sha256,
    VerifiedAttenuatedCapability, sha256_digest,
};
#[cfg(target_os = "linux")]
use fgit_forge::patch::PatchLimits;
#[cfg(target_os = "linux")]
use fgit_forge::preparation::MergeMetadata;
#[cfg(target_os = "linux")]
use fgit_node::NodeCapabilityAdmissionExpectation;
#[cfg(target_os = "linux")]
use fgit_node::agent_execution::{
    AgentCheckStrategy, AgentExecutionRequest, AgentTargetBranch, CheckReceiptProvenance,
    ContainmentEvidence, ExecutedCheckEvidence, ModelHarnessProvenance,
    current_authority_unix_seconds,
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
use fgit_types::{
    DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, RefName,
};

#[cfg(target_os = "linux")]
use super::files;
use super::options::{AsymmetricCapabilitySubmissionOptions, Options};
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

pub(super) struct ExecuteEccArgs<'a> {
    pub spec_path: &'a Path,
    pub patch_path: &'a Path,
    pub journal_dir: &'a Path,
    pub verifier_attestations: &'a [PathBuf],
    pub stage_candidate_only: bool,
    pub candidate_manifest_out: Option<&'a Path>,
    pub candidate_manifest: Option<&'a Path>,
    pub producer_pubkey: Option<[u8; 32]>,
    pub sponsor_pubkey: Option<[u8; 32]>,
    pub asymmetric_capability: Option<&'a AsymmetricCapabilitySubmissionOptions>,
}

/// Deterministic request binding digest used when `--capability-request-binding`
/// is omitted in `execute-ecc --capability-submission` mode.
#[cfg(target_os = "linux")]
pub fn default_execute_ecc_request_binding(
    tenant: fgit_types::TenantId,
    repository: fgit_types::RepositoryId,
    format: GitHashAlgorithm,
    target_ref: &RefName,
    expected_commit: &GitOid,
    run_id: RunId,
    idempotency_key: &[u8],
) -> [u8; 32] {
    let mut preimage = b"frankengit/execute-ecc-capability-binding/v1\0".to_vec();
    preimage.extend_from_slice(tenant.as_bytes());
    preimage.extend_from_slice(repository.as_bytes());
    preimage.push(match format {
        GitHashAlgorithm::Sha1 => 1,
        GitHashAlgorithm::Sha256 => 2,
    });
    preimage.extend_from_slice(
        &u64::try_from(target_ref.as_bytes().len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    preimage.extend_from_slice(target_ref.as_bytes());
    preimage.extend_from_slice(expected_commit.as_bytes());
    preimage.extend_from_slice(&run_id.value().to_be_bytes());
    preimage.extend_from_slice(
        &u64::try_from(idempotency_key.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    preimage.extend_from_slice(idempotency_key);
    sha256_digest(&preimage)
}

#[cfg(target_os = "linux")]
pub(super) fn execute(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    args: ExecuteEccArgs<'_>,
    report: &mut Report,
) -> Result<(), String> {
    let spec_path = args.spec_path;
    let patch_path = args.patch_path;
    let journal_dir = args.journal_dir;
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

    let idempotency_key_str = req_str(spec, "idempotency_key")?;
    let idempotency_key = IdempotencyKey::new(idempotency_key_str.as_bytes().to_vec())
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
    let requested_budget = ResourceVector::from_grades(&[
        (Grade::Bytes, budget_bytes),
        (Grade::Objects, 65_536),
        (Grade::CpuMicros, budget_cpu),
        (Grade::MemoryBytes, budget_bytes),
    ]);
    let authority_now_unix = current_authority_unix_seconds();
    let default_logical_now = LogicalTime::new(authority_now_unix);
    let explicit_expiry_unix = match opt_u64(spec, "lease_expires_at_unix")? {
        Some(ts) => Some(ts),
        None => opt_u64(spec, "expires_at_unix")?,
    };
    let lease_secs = opt_u64(spec, "lease_secs")?.unwrap_or(3_600);
    let compute_run_expiry = |now_unix: u64| -> Result<LogicalTime, String> {
        if let Some(abs_exp) = explicit_expiry_unix {
            if abs_exp <= now_unix {
                return Err(format!(
                    "agent execution lease expired at unix={abs_exp} (authority_now={now_unix})"
                ));
            }
            Ok(LogicalTime::new(abs_exp))
        } else {
            if lease_secs == 0 {
                return Err(format!(
                    "agent execution lease expired (lease_secs=0, authority_now={now_unix})"
                ));
            }
            Ok(LogicalTime::new(now_unix.saturating_add(lease_secs)))
        }
    };
    let allowed_ops = ClassSet::from_classes(&[
        OperationClass::ReadCanonicalObject,
        OperationClass::ReadDerivedGeneration,
        OperationClass::TreeFsWorkspace,
        OperationClass::CreateCandidateObject,
        OperationClass::PreparePublication,
        OperationClass::PublishRefTransaction,
    ]);

    let producer_pubkey = match args.producer_pubkey {
        Some(k) => Some(k),
        None => opt_str(spec, "producer_pubkey_hex")?
            .map(|h| parse_hex_32(h, "producer_pubkey_hex"))
            .transpose()?,
    };
    let sponsor_pubkey = match args.sponsor_pubkey {
        Some(k) => Some(k),
        None => opt_str(spec, "sponsor_pubkey_hex")?
            .map(|h| parse_hex_32(h, "sponsor_pubkey_hex"))
            .transpose()?,
    };

    let manifest_receipt = if args.stage_candidate_only {
        None
    } else {
        args.candidate_manifest
            .map(|path| load_check_evidence_from_manifest(node, path))
            .transpose()?
    };

    let mut asymmetric_submission: Option<SealedCapabilitySubmission> = None;
    let mut asymmetric_revocation_proof: Option<DelegationChainRevocationProof> = None;
    let mut asymmetric_verified: Option<VerifiedAttenuatedCapability> = None;
    let mut asymmetric_binding_digest = [0_u8; 32];
    let mut asymmetric_ecc_commitment: Option<[u8; 32]> = None;

    let (budget, logical_now, run_expiry, chain) = if let Some(cap_opts) =
        args.asymmetric_capability
    {
        if opt_str(spec, "issuer_key_hex")?.is_some() {
            return Err(
                "execution spec must not include symmetric 'issuer_key_hex' when --capability-submission is supplied (asymmetric mode forbids symmetric key downgrade)"
                    .into(),
            );
        }
        let sub_bytes = files::read(
            &cap_opts.submission,
            MAX_ENCODED_CAPABILITY_CHAIN_BYTES,
            false,
        )?;
        let submission = SealedCapabilitySubmission::decode(&sub_bytes)
            .map_err(|err| format!("invalid capability submission: {err}"))?;
        let supplied_proof = match cap_opts.revocation_proof.as_deref() {
            Some(proof_path) => {
                let proof_bytes =
                    files::read(proof_path, MAX_ENCODED_REVOCATION_PROOF_BYTES, false)?;
                Some(
                    DelegationChainRevocationProof::decode(&proof_bytes)
                        .map_err(|err| format!("invalid capability revocation proof: {err}"))?,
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
        let request_binding_digest = cap_opts.request_binding.unwrap_or_else(|| {
            default_execute_ecc_request_binding(
                options.tenant,
                options.repository,
                options.format,
                target_ref_name,
                &expected_commit,
                run_id,
                idempotency_key_str.as_bytes(),
            )
        });
        let cap_logical_now = match cap_opts.current_epoch {
            Some(supplied) if supplied < authority_now_unix => {
                return Err(format!(
                    "--capability-current-epoch {supplied} cannot backdate real authority clock {authority_now_unix}"
                ));
            }
            Some(supplied) => LogicalTime::new(supplied),
            None => default_logical_now,
        };
        let cap_ecc_commitment = cap_opts
            .ecc_commitment
            .or_else(|| manifest_receipt.as_ref().map(|r| r.subject_id));
        let expectation = NodeCapabilityAdmissionExpectation {
            trusted_issuer_pubkey: cap_opts.issuer_pubkey,
            producer_pubkey,
            target_ref: Some(target_ref_name),
            requested_quota: requested_budget,
            requested_operations: allowed_ops,
            logical_now: cap_logical_now,
            request_binding_digest,
            ecc_commitment: cap_ecc_commitment,
            supplied_revocation_proof: supplied_proof.as_ref(),
        };
        let verified = node
            .runtime()
            .block_on(node.verify_attenuated_capability_submission_in(
                request,
                Some(&submission),
                CapabilityGrantPolicyMode::RequireAsymmetricChain,
                &expectation,
            ))
            .map_err(|err| err.to_string())?
            .ok_or("asymmetric capability verification returned no verified grant")?;

        let exec_budget_bytes = budget_bytes.min(verified.effective_scope.max_bytes);
        let exec_budget = ResourceVector::from_grades(&[
            (Grade::Bytes, exec_budget_bytes),
            (Grade::Objects, 65_536),
            (Grade::CpuMicros, budget_cpu),
            (Grade::MemoryBytes, exec_budget_bytes),
        ]);
        let requested_expiry = compute_run_expiry(cap_logical_now.value())?;
        let exec_expiry = LogicalTime::new(
            requested_expiry
                .value()
                .min(verified.effective_scope.expires_at_epoch),
        );
        if exec_expiry <= cap_logical_now {
            return Err(format!(
                "asymmetric capability lease expired at unix={} (authority_now={})",
                exec_expiry.value(),
                cap_logical_now.value()
            ));
        }
        let exec_cap_id = revocation_id_to_capability_id(verified.root_token_id);
        let mut ephemeral_seal_preimage =
            b"frankengit/execute-ecc-verified-asymmetric/v1\0".to_vec();
        ephemeral_seal_preimage.extend_from_slice(&verified.final_chain_transcript_digest);
        let ephemeral_seal_key = sha256_digest(&ephemeral_seal_preimage);
        let cap = Capability::issue(
            exec_cap_id,
            allowed_ops,
            exec_budget,
            cap_logical_now,
            exec_expiry,
        )
        .map_err(|err| err.to_string())?;
        let sealed = cap
            .seal(&ephemeral_seal_key, None)
            .map_err(|err| err.to_string())?;
        let chain = VerifiedCapabilityChain::verify(&[sealed], &ephemeral_seal_key)
            .map_err(|err| err.to_string())?;

        asymmetric_submission = Some(submission);
        asymmetric_revocation_proof = supplied_proof;
        asymmetric_verified = Some(verified);
        asymmetric_binding_digest = request_binding_digest;
        asymmetric_ecc_commitment = cap_ecc_commitment;
        (exec_budget, cap_logical_now, exec_expiry, chain)
    } else {
        let run_expiry = compute_run_expiry(default_logical_now.value())?;
        let issuer_key = parse_hex_vec(req_str(spec, "issuer_key_hex")?, "issuer_key_hex")?;
        let cap_id_val = opt_u64(spec, "capability_id")?
            .map(u128::from)
            .unwrap_or_else(|| u128::from(run_id_num).saturating_add(1));
        let cap = Capability::issue(
            CapabilityId::new(cap_id_val),
            allowed_ops,
            requested_budget,
            default_logical_now,
            run_expiry,
        )
        .map_err(|err| err.to_string())?;
        let sealed = cap.seal(&issuer_key, None).map_err(|err| err.to_string())?;
        let chain = VerifiedCapabilityChain::verify(&[sealed], &issuer_key)
            .map_err(|err| err.to_string())?;
        (requested_budget, default_logical_now, run_expiry, chain)
    };
    // Producer independence facts are derived server-side inside OneNode from
    // canonical repository incarnation, workspace, and required keys; any
    // caller `producer_facts_seed` in the spec is ignored.
    let producer_facts = PartyFacts::all_unreported();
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

    if args.stage_candidate_only {
        let manifest_out = args
            .candidate_manifest_out
            .ok_or("--candidate-manifest-out is required with --stage-candidate-only")?;
        let stage_req = AgentExecutionRequest {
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
            journal_dir: journal_dir.to_path_buf(),
            provenance,
            untrusted_instruction_text,
            context_packets: Vec::new(),
            explicit_plan_override: None,
        };
        let staged = match options.format {
            GitHashAlgorithm::Sha1 => node
                .runtime()
                .block_on(
                    node.stage_agent_candidate_for_verification_in::<Sha1>(request, &stage_req),
                )
                .map_err(|err| err.to_string())?,
            GitHashAlgorithm::Sha256 => node
                .runtime()
                .block_on(
                    node.stage_agent_candidate_for_verification_in::<Sha256>(request, &stage_req),
                )
                .map_err(|err| err.to_string())?,
        };
        let rendered = staged.to_json();
        crate::agent_verify_ecc::write_atomic_private(manifest_out, rendered.as_bytes())?;
        report.put("published", Value::Bool(false));
        report.put("ecc_id", text(hex(&staged.ecc_id)));
        report.put("base_head_id", text(hex(&staged.base_head_id)));
        report.put(
            "proposed_closure_root",
            text(hex(&staged.proposed_closure_root)),
        );
        report.put(
            "check_report_sha256",
            text(hex(&staged.check_evidence.report_sha256)),
        );
        report.put("candidate_commit", text(&staged.candidate_commit_oid));
        report.put("candidate_tree", text(&staged.candidate_tree_oid));
        report.put(
            "candidate_manifest_path",
            text(manifest_out.to_string_lossy()),
        );
        if let Some(verified) = &asymmetric_verified {
            populate_asymmetric_capability_report(report, verified);
        }
        report.finish("ecc_candidate_staged", 0);
        return Ok(());
    }

    if args.verifier_attestations.is_empty() {
        return Err(
            "execute-ecc requires >= 1 external Ed25519-signed --verifier-attestation <path> (self-minted verifier attestations are forbidden)"
                .into(),
        );
    }
    let mut signed_verifiers = Vec::with_capacity(args.verifier_attestations.len());
    for att_path in args.verifier_attestations {
        let raw = files::read(att_path, MAX_VERIFIER_ATTESTATION_BYTES, false)?;
        let env = VerifierAttestationEnvelope::from_json_bounded(&raw)
            .map_err(|err| format!("invalid verifier attestation {}: {err}", att_path.display()))?;
        signed_verifiers.push(env);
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
        verifiers: Vec::new(),
        signed_verifiers,
        producer_pubkey,
        sponsor_pubkey,
        require_signed_verifier_attestations: true,
        task_view: None,
        check_strategy,
        journal_dir: journal_dir.to_path_buf(),
        provenance,
        untrusted_instruction_text,
        context_packets: Vec::new(),
        explicit_plan_override: None,
    };

    let (receipt, final_verified) = if let (Some(cap_opts), Some(submission)) =
        (args.asymmetric_capability, asymmetric_submission.as_ref())
    {
        let expectation = NodeCapabilityAdmissionExpectation {
            trusted_issuer_pubkey: cap_opts.issuer_pubkey,
            producer_pubkey,
            target_ref: Some(&target_ref_for_cap),
            requested_quota: requested_budget,
            requested_operations: allowed_ops,
            logical_now,
            request_binding_digest: asymmetric_binding_digest,
            ecc_commitment: asymmetric_ecc_commitment,
            supplied_revocation_proof: asymmetric_revocation_proof.as_ref(),
        };
        let (receipt, verified_opt) = match options.format {
            GitHashAlgorithm::Sha1 => node
                .runtime()
                .block_on(
                    node.execute_agent_run_with_attenuated_capability_in::<Sha1>(
                        request,
                        &exec_req,
                        Some(submission),
                        CapabilityGrantPolicyMode::RequireAsymmetricChain,
                        &expectation,
                    ),
                )
                .map_err(|err| err.to_string())?,
            GitHashAlgorithm::Sha256 => node
                .runtime()
                .block_on(
                    node.execute_agent_run_with_attenuated_capability_in::<Sha256>(
                        request,
                        &exec_req,
                        Some(submission),
                        CapabilityGrantPolicyMode::RequireAsymmetricChain,
                        &expectation,
                    ),
                )
                .map_err(|err| err.to_string())?,
        };
        (receipt, verified_opt.or(asymmetric_verified))
    } else {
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
        (receipt, None)
    };

    populate_execution_report(report, journal_dir, &receipt.log, false);
    if let Some(verified) = &final_verified {
        populate_asymmetric_capability_report(report, verified);
    }
    if matches!(
        receipt.terminal_outcome.outcome,
        DecisionOutcome::Committed { .. }
    ) {
        report.finish("ecc_executed_and_published", 0);
    } else {
        report.finish("ecc_publication_refused", 3);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn execute(
    _node: &OneNode,
    _request: &NodeRequestContext,
    _clock: &Clock,
    _options: &Options,
    _args: ExecuteEccArgs<'_>,
    _report: &mut Report,
) -> Result<(), String> {
    Err("native ECC execution requires the supported Linux trusted-local runner".into())
}

pub(super) fn abort_reservation(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    journal_dir: &Path,
    observed_at: Option<u64>,
    report: &mut Report,
) -> Result<(), String> {
    clock.check(request)?;
    let at = observed_at
        .map(LogicalTime::new)
        .unwrap_or_else(|| clock.now().max(LogicalTime::new(100)));
    let aborted = node
        .runtime()
        .block_on(node.abort_agent_execution_reservation_in(
            request,
            journal_dir,
            options.sponsor,
            at,
        ))
        .map_err(|err| err.to_string())?;
    let tail = aborted.recovered.journal().position();
    report.put("journal_dir", text(journal_dir.to_string_lossy()));
    report.put("principal", text(options.sponsor.to_string()));
    report.put(
        "effect_journal_tail",
        object([
            ("entries", number(tail.entries)),
            ("bytes", number(tail.bytes)),
            ("digest", text(hex(&tail.digest))),
        ]),
    );
    report.put("aborted", Value::Bool(true));
    report.finish("reservation_aborted", 0);
    Ok(())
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

#[cfg(target_os = "linux")]
fn populate_asymmetric_capability_report(
    report: &mut Report,
    verified: &VerifiedAttenuatedCapability,
) {
    report.put("capability_auth_mode", text("asymmetric_ed25519_chain"));
    report.put(
        "capability_root_token_id",
        text(hex(&verified.root_token_id)),
    );
    report.put(
        "capability_chain_hop_count",
        number(u64::try_from(verified.hop_count).unwrap_or(u64::MAX)),
    );
    report.put(
        "capability_transcript_digest",
        text(hex(&verified.final_chain_transcript_digest)),
    );
    report.put(
        "capability_effective_max_bytes",
        number(verified.effective_scope.max_bytes),
    );
    report.put(
        "capability_revocation_epoch",
        number(verified.verified_revocation_epoch),
    );
    report.put(
        "capability_verified_verifier_count",
        number(u64::try_from(verified.verified_verifier_key_ids.len()).unwrap_or(u64::MAX)),
    );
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
    // A retry that returns the first decision writes no envelope of its own.
    let envelope_path = journal_dir.join(EXECUTION_ENVELOPE_FILENAME);
    report.put(
        "envelope_path",
        if envelope_path.exists() {
            text(envelope_path.to_string_lossy())
        } else {
            Value::Null
        },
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
    report.put(
        "check_receipt_provenance",
        text(log.check_receipt_provenance),
    );
    report.put(
        "deciding_verifier_keys",
        Value::Array(log.deciding_verifier_keys.iter().map(text).collect()),
    );
    report.put("deciding_rule", text(&log.deciding_rule));
    report.put(
        "unestablished_dimensions",
        Value::Array(log.unestablished_dimensions.iter().map(text).collect()),
    );
    report.put("execution_log_json", text(log.to_json()));
}

#[cfg(target_os = "linux")]
fn load_check_evidence_from_manifest(
    node: &OneNode,
    path: &Path,
) -> Result<ExecutedCheckEvidence, String> {
    let raw = files::read(path, MAX_VERIFIER_ATTESTATION_BYTES, false)?;
    let parsed = json::parse_with(&raw, SPEC_LIMITS).map_err(|err| err.to_string())?;
    let obj = parsed
        .object()
        .ok_or_else(|| "candidate manifest must be a JSON object".to_owned())?;
    let subject_id = parse_hex_32(req_str(obj, "ecc_id")?, "ecc_id")?;
    let command_label = req_str(obj, "check_command_label")?.to_owned();
    let workflow_blob_hex = req_str(obj, "check_workflow_blob_hex")?.to_owned();
    let exit_code_u64 = req_u64(obj, "check_exit_code")?;
    let exit_code = i32::try_from(exit_code_u64)
        .map_err(|_| "candidate manifest check_exit_code out of range".to_owned())?;
    let Some(Value::Bool(succeeded)) = obj.get("check_succeeded") else {
        return Err("candidate manifest missing bool check_succeeded".into());
    };
    let report_sha256 = parse_hex_32(req_str(obj, "check_report_sha256")?, "check_report_sha256")?;
    let processes_reaped = req_u64(obj, "check_processes_reaped")?;
    let Some(Value::Bool(workspaces_closed)) = obj.get("check_workspaces_closed") else {
        return Err("candidate manifest missing bool check_workspaces_closed".into());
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
        // Caller-supplied manifests ALWAYS enter as OperatorAsserted; OneNode
        // only promotes to NodeProduced after matching its own persisted check
        // execution record byte-for-byte.
        provenance: CheckReceiptProvenance::OperatorAsserted,
    };
    node.check_candidate_manifest_times(
        &evidence,
        opt_u64(obj, "staged_at_unix")?,
        opt_u64(obj, "run_expires_at_unix")?,
    )
    .map_err(|err| err.to_string())?;
    Ok(evidence)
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
