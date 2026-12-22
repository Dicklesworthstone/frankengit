//! CLI entrypoint for `fg queue land-autonomous` (Plan §25.9, `frankengit-ckw6`,
//! `frankengit-agent-verifier-trust-root-iwv2p`).
//!
//! Passes candidate coordinates, mandatory `--producer-pubkey` and
//! `--sponsor-pubkey`, and the signed external `VerifierAttestationEnvelope`
//! directly to `OneNode::land_queue_head_autonomous_durable_in`, which reads:
//! - branch policy & trusted check publishers from canonical repository state
//!   (`AggregateId::AutonomousMergePolicy`);
//! - verifier enrollment, scope, revocations, and independence facts from
//!   canonical repository state (`AggregateId::VerifierKey`);
//! - exact-candidate CI check conclusions from canonical repository workflow
//!   check records (`WorkflowCheckObservedNative` /
//!   `CandidateWorkflowCheckObservedNative`);
//! - expiry from the node's real authority clock.
//!
//! Caller-supplied `--policy-json`, `--check-result`, `--producer-facts-seed`,
//! and `--current-attestation-epoch` are explicitly refused fail-closed (exit 3).

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use fgit_admission::merge::native::queue::QueueLandingCommand;
use fgit_agent::{MAX_VERIFIER_ATTESTATION_BYTES, VerifierAttestationEnvelope};
use fgit_authority::IdempotencyKey;
use fgit_forge::{AggregateVersion, PullRequestNumber, QueueNumber};
use fgit_node::{
    AutonomousLandingNodeError, AutonomousLandingRequest, LoopbackReceiveSession, NodeConfig,
    OneNode,
};
use fgit_schema::json::{Value, number, object, text};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PolicyEpoch, PrincipalId, RefName, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

pub(super) const USAGE: &str = "\
usage: fg queue land-autonomous <storage-root> <tenant-id> <repository-id> <queue-number>
  --trusted-local --principal <agent-id> --sponsor <sponsor-id>
  --producer-pubkey <64hex> --sponsor-pubkey <64hex>
  --expected-incarnation <id> --idempotency-key <key>
  --expected-version <positive-version> --expected-policy-epoch <positive-epoch>
  --pull-request <number> --expected-pull-version <positive-version>
  --source-ref <refs/heads/source> --target-ref <refs/heads/target>
  --expected-source-tip <oid> --expected-target-tip <oid>
  --verifier-attestation <path>
  [--autonomy-budget-used <u64>] [--unresolved-findings <u64>]
  [--advisory-model-score-ppm <0..1000000>] [--attempt-model-score-override]
  [--object-format sha1|sha256]

Lands the exact queue-head PR autonomously in ONE atomic RCR only when the
repository's canonical autonomous merge policy opts in and every deterministic
precondition holds (canonical branch policy, canonical enrolled verifier key,
canonical exact-candidate workflow checks, native tree-diff exclusion, mandatory
producer/sponsor keys, real authority clock, and rollback-ready RCR attribution).
Caller overrides (--policy-json, --check-result, --producer-facts-seed,
--current-attestation-epoch) are always refused.
Exit 0: committed/recovered; 3: canonical/policy/verifier refusal; 2: input/infra error.";

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn parse_hex_32(raw: &str, flag: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!("{flag} must be 64 hex chars"));
    }
    let mut out = [0_u8; 32];
    for (idx, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => return Err(format!("invalid hex in {flag}")),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => return Err(format!("invalid hex in {flag}")),
        };
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn emit_refusal(
    out: &mut impl Write,
    code: &str,
    detail: &str,
    verifier_key_id: Option<u128>,
    incarnation: Option<RepositoryIncarnationId>,
    format: GitHashAlgorithm,
) -> Result<u8, String> {
    let doc = object([
        ("schema", text("frankengit.queue_autonomous_landing.v1")),
        ("status", text("refused")),
        ("refusal_code", text(code)),
        ("refusal", text(detail)),
        (
            "verifier_key_id",
            verifier_key_id.map_or(Value::Null, |k| text(format!("{k:032x}"))),
        ),
        (
            "repository_incarnation",
            incarnation.map_or(Value::Null, |i| text(i.to_string())),
        ),
        ("object_format", text(format.as_str())),
    ]);
    let rendered = doc
        .encode(32 * 1024)
        .map_err(|err| format!("failed to encode refusal JSON: {err}"))?;
    writeln!(out, "{rendered}").map_err(|e| format!("write error: {e}"))?;
    Ok(3)
}

pub(super) fn run(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(out, "{USAGE}").map_err(|e| format!("write error: {e}"))?;
        return Ok(0);
    }
    if args.len() < 4 {
        return Err(USAGE.to_owned());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let queue_num_raw: u64 = args[3]
        .parse()
        .map_err(|_| "queue number must be a positive integer")?;
    let queue_number =
        QueueNumber::try_new(queue_num_raw).ok_or("queue number must be positive")?;

    let mut trusted = false;
    let mut principal_str: Option<String> = None;
    let mut sponsor_str: Option<String> = None;
    let mut producer_pubkey_str: Option<String> = None;
    let mut sponsor_pubkey_str: Option<String> = None;
    let mut incarnation_str: Option<String> = None;
    let mut key_str: Option<String> = None;
    let mut expected_version_raw: Option<u64> = None;
    let mut expected_policy_epoch_raw: Option<u64> = None;
    let mut pr_raw: Option<u64> = None;
    let mut pr_ver_raw: Option<u64> = None;
    let mut source_ref_str: Option<String> = None;
    let mut target_ref_str: Option<String> = None;
    let mut source_tip_str: Option<String> = None;
    let mut target_tip_str: Option<String> = None;
    let mut attestation_path: Option<PathBuf> = None;
    let mut autonomy_budget_used: u64 = 100;
    let mut unresolved_findings: u64 = 0;
    let mut advisory_model_score_ppm: Option<u32> = None;
    let mut attempted_model_score_override = false;
    let mut format = GitHashAlgorithm::Sha1;
    let mut forbidden_caller_input: Option<(&'static str, &'static str)> = None;

    let mut idx = 4;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        let next = |i: &mut usize, name: &str| -> Result<String, String> {
            let val = args
                .get(*i)
                .ok_or_else(|| format!("missing value for {name}"))?
                .clone();
            *i += 1;
            Ok(val)
        };
        match flag {
            "--trusted-local" => trusted = true,
            "--principal" => principal_str = Some(next(&mut idx, flag)?),
            "--sponsor" => sponsor_str = Some(next(&mut idx, flag)?),
            "--producer-pubkey" => producer_pubkey_str = Some(next(&mut idx, flag)?),
            "--sponsor-pubkey" => sponsor_pubkey_str = Some(next(&mut idx, flag)?),
            "--expected-incarnation" => incarnation_str = Some(next(&mut idx, flag)?),
            "--idempotency-key" => key_str = Some(next(&mut idx, flag)?),
            "--expected-version" => {
                expected_version_raw = Some(
                    next(&mut idx, flag)?
                        .parse()
                        .map_err(|_| "invalid --expected-version")?,
                );
            }
            "--expected-policy-epoch" => {
                expected_policy_epoch_raw = Some(
                    next(&mut idx, flag)?
                        .parse()
                        .map_err(|_| "invalid --expected-policy-epoch")?,
                );
            }
            "--pull-request" => {
                pr_raw = Some(
                    next(&mut idx, flag)?
                        .parse()
                        .map_err(|_| "invalid --pull-request")?,
                );
            }
            "--expected-pull-version" => {
                pr_ver_raw = Some(
                    next(&mut idx, flag)?
                        .parse()
                        .map_err(|_| "invalid --expected-pull-version")?,
                );
            }
            "--source-ref" => source_ref_str = Some(next(&mut idx, flag)?),
            "--target-ref" => target_ref_str = Some(next(&mut idx, flag)?),
            "--expected-source-tip" => source_tip_str = Some(next(&mut idx, flag)?),
            "--expected-target-tip" => target_tip_str = Some(next(&mut idx, flag)?),
            "--verifier-attestation" => {
                attestation_path = Some(PathBuf::from(next(&mut idx, flag)?));
            }
            "--policy-json" => {
                let _ = next(&mut idx, flag)?;
                forbidden_caller_input.get_or_insert((
                    "caller_policy_override_refused",
                    "--policy-json is forbidden: autonomous merge reads canonical repository policy only",
                ));
            }
            "--check-result" => {
                let _ = next(&mut idx, flag)?;
                forbidden_caller_input.get_or_insert((
                    "caller_check_result_refused",
                    "--check-result is forbidden: autonomous merge reads canonical repository workflow check records only",
                ));
            }
            "--producer-facts-seed" => {
                let _ = next(&mut idx, flag)?;
                forbidden_caller_input.get_or_insert((
                    "caller_producer_facts_seed_refused",
                    "--producer-facts-seed is forbidden: producer independence facts are derived from canonical authority only",
                ));
            }
            "--current-attestation-epoch" => {
                let _ = next(&mut idx, flag)?;
                forbidden_caller_input.get_or_insert((
                    "caller_clock_override_refused",
                    "--current-attestation-epoch is forbidden: expiry is evaluated against the node's real authority clock",
                ));
            }
            "--autonomy-budget-used" => {
                autonomy_budget_used = next(&mut idx, flag)?
                    .parse()
                    .map_err(|_| "invalid --autonomy-budget-used")?;
            }
            "--unresolved-findings" => {
                unresolved_findings = next(&mut idx, flag)?
                    .parse()
                    .map_err(|_| "invalid --unresolved-findings")?;
            }
            "--advisory-model-score-ppm" => {
                let score: u32 = next(&mut idx, flag)?
                    .parse()
                    .map_err(|_| "invalid --advisory-model-score-ppm")?;
                if score > 1_000_000 {
                    return Err("--advisory-model-score-ppm must be <= 1000000".into());
                }
                advisory_model_score_ppm = Some(score);
            }
            "--attempt-model-score-override" => attempted_model_score_override = true,
            "--object-format" => {
                format = match next(&mut idx, flag)?.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    other => return Err(format!("unsupported --object-format {other:?}")),
                };
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
    }

    if let Some((code, detail)) = forbidden_caller_input {
        return emit_refusal(out, code, detail, None, None, format);
    }

    if !trusted {
        return Err("--trusted-local is required for local autonomous queue landing".into());
    }
    let agent_principal =
        PrincipalId::from_hex(principal_str.as_deref().ok_or("--principal is required")?)
            .map_err(|_| "invalid --principal")?;
    let sponsor_principal =
        PrincipalId::from_hex(sponsor_str.as_deref().ok_or("--sponsor is required")?)
            .map_err(|_| "invalid --sponsor")?;
    let producer_pubkey = producer_pubkey_str
        .as_deref()
        .map(|s| parse_hex_32(s, "--producer-pubkey"))
        .transpose()?;
    let sponsor_pubkey = sponsor_pubkey_str
        .as_deref()
        .map(|s| parse_hex_32(s, "--sponsor-pubkey"))
        .transpose()?;
    let incarnation = RepositoryIncarnationId::from_hex(
        incarnation_str
            .as_deref()
            .ok_or("--expected-incarnation is required")?,
    )
    .map_err(|_| "invalid --expected-incarnation")?;
    let key = IdempotencyKey::new(key_str.ok_or("--idempotency-key is required")?.into_bytes())
        .map_err(|_| "invalid --idempotency-key")?;
    let expected_version =
        AggregateVersion::try_new(expected_version_raw.ok_or("--expected-version is required")?)
            .ok_or("--expected-version must be positive")?;
    let expected_policy_epoch = PolicyEpoch::try_new(
        expected_policy_epoch_raw.ok_or("--expected-policy-epoch is required")?,
    )
    .map_err(|_| "--expected-policy-epoch must be positive")?;
    let pull_request = PullRequestNumber::try_new(pr_raw.ok_or("--pull-request is required")?)
        .ok_or("--pull-request must be positive")?;
    let expected_pull_request_version =
        AggregateVersion::try_new(pr_ver_raw.ok_or("--expected-pull-version is required")?)
            .ok_or("--expected-pull-version must be positive")?;
    let source_ref = RefName::try_new(
        source_ref_str
            .as_deref()
            .ok_or("--source-ref is required")?
            .as_bytes(),
    )
    .map_err(|_| "invalid --source-ref")?;
    let target_ref = RefName::try_new(
        target_ref_str
            .as_deref()
            .ok_or("--target-ref is required")?
            .as_bytes(),
    )
    .map_err(|_| "invalid --target-ref")?;
    let head_tip = GitOid::from_hex(
        format,
        source_tip_str
            .as_deref()
            .ok_or("--expected-source-tip is required")?,
    )
    .map_err(|_| "invalid --expected-source-tip")?;
    let expected_target_tip = GitOid::from_hex(
        format,
        target_tip_str
            .as_deref()
            .ok_or("--expected-target-tip is required")?,
    )
    .map_err(|_| "invalid --expected-target-tip")?;

    let att_path = attestation_path.ok_or("--verifier-attestation is required")?;
    let att_meta = fs::metadata(&att_path).map_err(|err| {
        format!(
            "cannot stat --verifier-attestation {}: {err}",
            att_path.display()
        )
    })?;
    if usize::try_from(att_meta.len()).unwrap_or(usize::MAX) > MAX_VERIFIER_ATTESTATION_BYTES {
        return Err("verifier attestation exceeds 64 KiB pre-allocation limit".into());
    }
    let att_raw = fs::read(&att_path).map_err(|err| {
        format!(
            "cannot read --verifier-attestation {}: {err}",
            att_path.display()
        )
    })?;
    let verifier_envelope = VerifierAttestationEnvelope::from_json_bounded(&att_raw)
        .map_err(|err| format!("invalid verifier attestation: {err}"))?;
    let verifier_key_id = verifier_envelope.payload.verifier_key_id;

    let auto_req = AutonomousLandingRequest {
        queue: QueueLandingCommand {
            number: queue_number,
            expected_version,
            expected_policy_epoch,
            pull_request,
            expected_pull_request_version,
            source_ref,
            head_tip,
            target_ref,
            expected_target_tip,
        },
        sponsor_principal,
        agent_principal,
        producer_pubkey,
        sponsor_pubkey,
        verifier_envelope,
        autonomy_budget_used,
        unresolved_security_findings: unresolved_findings,
        advisory_model_score_ppm,
        attempted_model_score_override,
    };

    let configuration = NodeConfig::new(storage, tenant, repository)
        .with_object_format(format)
        .with_expected_repository_incarnation(incarnation);
    let mut node = OneNode::open_existing(configuration)
        .map_err(|err| format!("cannot open queue node: {err}"))?;
    let live_incarnation = node.repository_incarnation_id();
    let _service = node.bring_into_service_at_current_head();
    let request = fgit_cli::command_request_context(&node);
    let session = LoopbackReceiveSession::authenticated(agent_principal, key);

    let outcome = node
        .runtime()
        .block_on(node.land_queue_head_autonomous_durable_in(
            &request,
            &session,
            &auto_req,
            Default::default(),
        ));
    let shutdown_res = node.shutdown();

    match (outcome, shutdown_res) {
        (Ok((tx_id, landed)), Ok(())) => {
            let committed = matches!(landed.terminal.outcome, DecisionOutcome::Committed { .. });
            let dims_arr: Vec<Value> = landed
                .receipt
                .verified_dimensions
                .iter()
                .map(|d| text(d.token()))
                .collect();
            let checks_arr: Vec<Value> = landed
                .receipt
                .verified_checks
                .iter()
                .map(|c| text(c.as_str()))
                .collect();
            let doc = object([
                ("schema", text("frankengit.queue_autonomous_landing.v1")),
                (
                    "status",
                    text(if committed { "committed" } else { "refused" }),
                ),
                ("recovered_existing", Value::Bool(landed.recovered_existing)),
                ("repository_incarnation", text(live_incarnation.to_string())),
                ("object_format", text(format.as_str())),
                ("tx_id", text(tx_id.to_string())),
                ("verifier_key_id", text(format!("{verifier_key_id:032x}"))),
                (
                    "deciding_rule",
                    text(
                        "canonical_autonomous_policy+canonical_verifier_key+canonical_workflow_checks",
                    ),
                ),
                (
                    "policy_digest",
                    text(encode_hex(&landed.receipt.policy_digest)),
                ),
                (
                    "receipt_digest",
                    text(encode_hex(&landed.receipt.receipt_digest)),
                ),
                (
                    "ecc_commitment_digest",
                    text(encode_hex(&landed.receipt.ecc_commitment_digest)),
                ),
                (
                    "candidate_commit",
                    text(landed.receipt.candidate_commit.to_string()),
                ),
                (
                    "target_tip_before",
                    text(landed.receipt.target_tip_before.to_string()),
                ),
                ("policy_epoch", number(landed.receipt.policy_epoch.get())),
                (
                    "sponsor_principal",
                    text(landed.receipt.sponsor_principal.to_string()),
                ),
                (
                    "agent_principal",
                    text(landed.receipt.agent_principal.to_string()),
                ),
                ("verified_dimensions", Value::Array(dims_arr)),
                ("verified_checks", Value::Array(checks_arr)),
                (
                    "changed_files",
                    number(u64::from(landed.receipt.changed_files)),
                ),
                (
                    "changed_lines",
                    number(u64::from(landed.receipt.changed_lines)),
                ),
                (
                    "autonomy_budget_used",
                    number(landed.receipt.autonomy_budget_used),
                ),
            ]);
            let rendered = doc
                .encode(64 * 1024)
                .map_err(|err| format!("failed to encode JSON output: {err}"))?;
            writeln!(out, "{rendered}").map_err(|e| format!("write error: {e}"))?;
            Ok(if committed { 0 } else { 3 })
        }
        (Err(AutonomousLandingNodeError::PolicyRefused(refusal)), Ok(())) => emit_refusal(
            out,
            "policy_refused",
            &refusal.to_string(),
            Some(verifier_key_id),
            Some(live_incarnation),
            format,
        ),
        (Err(AutonomousLandingNodeError::VerifierRefused(refusal)), Ok(())) => emit_refusal(
            out,
            "verifier_refused",
            &refusal.to_string(),
            Some(verifier_key_id),
            Some(live_incarnation),
            format,
        ),
        (Err(AutonomousLandingNodeError::Cancelled), Ok(())) => emit_refusal(
            out,
            "cancelled",
            "autonomous queue landing cancelled cleanly",
            Some(verifier_key_id),
            Some(live_incarnation),
            format,
        ),
        (Err(other), Ok(())) => Err(other.to_string()),
        (Ok(_), Err(clean)) => Err(format!("node shutdown failed: {clean}")),
        (Err(err), Err(clean)) => Err(format!("{err}; node shutdown failed: {clean}")),
    }
}
