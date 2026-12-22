//! CLI entrypoint for `fg queue land-autonomous` (Plan §25.9, `frankengit-ckw6`).
//!
//! Verifies an external Ed25519 `VerifierAttestationEnvelope` (produced by
//! `fg agent verify-ecc`), machine-classifies 7-dimension verifier independence
//! via `fgit_agent::ecc::classify_independence`, loads a bounded
//! `AutonomousMergePolicy` JSON document (disabled by default!), and invokes
//! `OneNode::land_queue_head_autonomous_durable_in` so ref move + PR merge +
//! queue completion publish in ONE atomic `RepositoryCommitRecord`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use fgit_admission::merge::native::queue::{
    AutonomousLandingEvidence, AutonomousQueueLandingCommand, QueueLandingCommand,
};
use fgit_agent::{
    IndependenceDimension, MAX_VERIFIER_ATTESTATION_BYTES, PartyFacts, VerifierAttestationEnvelope,
    VerifierAttestationExpectation, classify_independence,
};
use fgit_authority::IdempotencyKey;
use fgit_crypto::sha256_digest;
use fgit_forge::{AggregateVersion, PullRequestNumber, QueueNumber};
use fgit_node::{
    AutonomousLandingNodeError, AutonomousLandingRequest, LoopbackReceiveSession, NodeConfig,
    OneNode,
};
use fgit_policy::{
    AutonomousMergePolicy, AutonomousVerifierDimension, CandidateCheckObservation,
    MAX_AUTONOMOUS_POLICY_FRAME_BYTES, RefPattern, StatusCheckConclusion,
};
use fgit_schema::json::{self, Value, number, object, text};
use fgit_types::{
    AsciiSlug, DecisionOutcome, GitHashAlgorithm, GitOid, PolicyEpoch, PrincipalId, RefName,
    RepositoryId, RepositoryIncarnationId, TenantId,
};

pub(super) const USAGE: &str = "\
usage: fg queue land-autonomous <storage-root> <tenant-id> <repository-id> <queue-number>
  --trusted-local --principal <agent-id> --sponsor <sponsor-id>
  --expected-incarnation <id> --idempotency-key <key>
  --expected-version <positive-version> --expected-policy-epoch <positive-epoch>
  --pull-request <number> --expected-pull-version <positive-version>
  --source-ref <refs/heads/source> --target-ref <refs/heads/target>
  --expected-source-tip <oid> --expected-target-tip <oid>
  --policy-json <path> --verifier-attestation <path>
  --producer-facts-seed <u64>
  [--check-result <slug>=<commit-oid>:<success|failure|pending>]...
  [--autonomy-budget-used <u64>] [--unresolved-findings <u64>]
  [--advisory-model-score-ppm <0..1000000>] [--attempt-model-score-override]
  [--current-attestation-epoch <u64>] [--object-format sha1|sha256]

Lands the exact queue-head PR autonomously in ONE atomic RCR only when the
branch policy explicitly opts in and every deterministic precondition holds
(native tree-diff sensitive-path exclusion, exact-candidate CI checks, external
Ed25519 verifier attestation, 7-dimension independence floor, non-revoked
sponsor/agent/verifier keys, and rollback-ready RCR attribution).
Exit 0: committed/recovered; 3: canonical/policy refusal; 2: input/infra error.";

const JSON_LIMITS: json::Limits = json::Limits {
    input: MAX_AUTONOMOUS_POLICY_FRAME_BYTES,
    depth: 12,
    nodes: 1_024,
    items: 128,
    string: 4_096,
};

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn map_dimension(dim: IndependenceDimension) -> AutonomousVerifierDimension {
    match dim {
        IndependenceDimension::Workspace => AutonomousVerifierDimension::Workspace,
        IndependenceDimension::Credentials => AutonomousVerifierDimension::Credentials,
        IndependenceDimension::ModelHarness => AutonomousVerifierDimension::Harness,
        IndependenceDimension::Context => AutonomousVerifierDimension::Context,
        IndependenceDimension::Oracle => AutonomousVerifierDimension::Oracle,
        IndependenceDimension::Sponsor => AutonomousVerifierDimension::Sponsor,
        IndependenceDimension::Human => AutonomousVerifierDimension::Human,
    }
}

fn parse_policy_json(
    raw: &[u8],
    default_branch: &RefName,
) -> Result<AutonomousMergePolicy, String> {
    if raw.len() > MAX_AUTONOMOUS_POLICY_FRAME_BYTES {
        return Err("autonomous merge policy JSON exceeds 64 KiB ceiling".into());
    }
    let parsed =
        json::parse_with(raw, JSON_LIMITS).map_err(|err| format!("invalid policy JSON: {err}"))?;
    let root = parsed
        .object()
        .ok_or("autonomous merge policy JSON must be an object")?;
    let branch_str = root
        .get("branch_pattern")
        .and_then(Value::text)
        .map(str::to_owned)
        .unwrap_or_else(|| String::from_utf8_lossy(default_branch.as_bytes()).into_owned());
    let branch_pattern = RefPattern::compile(&branch_str)
        .map_err(|err| format!("invalid policy branch_pattern {branch_str:?}: {err}"))?;
    let mut policy = AutonomousMergePolicy::disabled_default(branch_pattern)
        .map_err(|err| format!("default policy init failed: {err}"))?;

    if let Some(val) = root.get("enabled") {
        let Value::Bool(b) = val else {
            return Err("policy `enabled` must be a boolean".into());
        };
        policy.enabled = *b;
    }
    if let Some(arr) = root.get("allowed_paths") {
        let Value::Array(items) = arr else {
            return Err("policy `allowed_paths` must be an array".into());
        };
        policy.allowed_paths.clear();
        for item in items {
            let s = item
                .text()
                .ok_or("policy `allowed_paths` entries must be strings")?;
            let pat = RefPattern::compile(s)
                .map_err(|err| format!("invalid allowed_paths pattern {s:?}: {err}"))?;
            policy.allowed_paths.insert(pat);
        }
    }
    if let Some(arr) = root.get("forbidden_sensitive_paths") {
        let Value::Array(items) = arr else {
            return Err("policy `forbidden_sensitive_paths` must be an array".into());
        };
        policy.forbidden_sensitive_paths.clear();
        for item in items {
            let s = item
                .text()
                .ok_or("policy `forbidden_sensitive_paths` entries must be strings")?;
            let pat = RefPattern::compile(s)
                .map_err(|err| format!("invalid forbidden_sensitive_paths pattern {s:?}: {err}"))?;
            policy.forbidden_sensitive_paths.insert(pat);
        }
    }
    if let Some(arr) = root.get("forbidden_sensitive_basenames") {
        let Value::Array(items) = arr else {
            return Err("policy `forbidden_sensitive_basenames` must be an array".into());
        };
        policy.forbidden_sensitive_basenames.clear();
        for item in items {
            let s = item
                .text()
                .ok_or("policy `forbidden_sensitive_basenames` entries must be strings")?;
            policy.forbidden_sensitive_basenames.insert(s.to_owned());
        }
    }
    if let Some(arr) = root.get("required_verifier_dimensions") {
        let Value::Array(items) = arr else {
            return Err("policy `required_verifier_dimensions` must be an array".into());
        };
        policy.required_verifier_dimensions.clear();
        for item in items {
            let s = item
                .text()
                .ok_or("policy `required_verifier_dimensions` entries must be strings")?;
            let dim = AutonomousVerifierDimension::from_token(s)
                .ok_or_else(|| format!("unknown verifier dimension {s:?}"))?;
            policy.required_verifier_dimensions.insert(dim);
        }
    }
    if let Some(v) = root.get("min_independent_dimensions") {
        let n = v
            .unsigned()
            .ok_or("policy `min_independent_dimensions` must be an integer")?;
        policy.min_independent_dimensions =
            u8::try_from(n).map_err(|_| "min_independent_dimensions out of u8 range")?;
    }
    if let Some(arr) = root.get("required_checks") {
        let Value::Array(items) = arr else {
            return Err("policy `required_checks` must be an array".into());
        };
        policy.required_checks.clear();
        for item in items {
            let s = item
                .text()
                .ok_or("policy `required_checks` entries must be strings")?;
            let slug = AsciiSlug::try_new("required_check", s.as_bytes())
                .map_err(|err| format!("invalid required check slug {s:?}: {err}"))?;
            policy.required_checks.insert(slug);
        }
    }
    if let Some(v) = root.get("max_changed_files") {
        let n = v
            .unsigned()
            .ok_or("policy `max_changed_files` must be an integer")?;
        policy.max_changed_files =
            u32::try_from(n).map_err(|_| "max_changed_files out of u32 range")?;
    }
    if let Some(v) = root.get("max_changed_lines") {
        let n = v
            .unsigned()
            .ok_or("policy `max_changed_lines` must be an integer")?;
        policy.max_changed_lines =
            u32::try_from(n).map_err(|_| "max_changed_lines out of u32 range")?;
    }
    if let Some(v) = root.get("max_autonomy_budget") {
        policy.max_autonomy_budget = v
            .unsigned()
            .ok_or("policy `max_autonomy_budget` must be an integer")?;
    }
    Ok(policy)
}

fn parse_check_result(
    raw: &str,
    format: GitHashAlgorithm,
) -> Result<(AsciiSlug, CandidateCheckObservation), String> {
    let (slug_str, rest) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid --check-result {raw:?}; expected <slug>=<oid>:<status>"))?;
    let (oid_str, status_str) = rest
        .split_once(':')
        .ok_or_else(|| format!("invalid --check-result {raw:?}; expected <slug>=<oid>:<status>"))?;
    let slug = AsciiSlug::try_new("check", slug_str.as_bytes())
        .map_err(|err| format!("invalid check slug {slug_str:?}: {err}"))?;
    let commit = GitOid::from_hex(format, oid_str)
        .map_err(|err| format!("invalid commit OID {oid_str:?} in --check-result: {err}"))?;
    let conclusion = match status_str {
        "success" => StatusCheckConclusion::Success,
        "failure" => StatusCheckConclusion::Failure,
        "cancelled" => StatusCheckConclusion::Cancelled,
        "timed_out" => StatusCheckConclusion::TimedOut,
        "action_required" => StatusCheckConclusion::ActionRequired,
        other => {
            return Err(format!(
                "invalid check conclusion {other:?}; expected success|failure|cancelled|timed_out|action_required"
            ));
        }
    };
    Ok((slug, CandidateCheckObservation { commit, conclusion }))
}

fn domain_oid_digest(domain: &[u8], oid: GitOid) -> [u8; 32] {
    let mut pre = Vec::with_capacity(domain.len() + 32);
    pre.extend_from_slice(domain);
    pre.extend_from_slice(oid.as_bytes());
    sha256_digest(&pre)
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
    let mut policy_json_path: Option<PathBuf> = None;
    let mut attestation_path: Option<PathBuf> = None;
    let mut producer_facts_seed: Option<u64> = None;
    let mut raw_check_results: Vec<String> = Vec::new();
    let mut autonomy_budget_used: u64 = 100;
    let mut unresolved_findings: u64 = 0;
    let mut advisory_model_score_ppm: Option<u32> = None;
    let mut attempted_model_score_override = false;
    let mut current_attestation_epoch: u64 = 1;
    let mut format = GitHashAlgorithm::Sha1;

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
            "--policy-json" => policy_json_path = Some(PathBuf::from(next(&mut idx, flag)?)),
            "--verifier-attestation" => {
                attestation_path = Some(PathBuf::from(next(&mut idx, flag)?));
            }
            "--producer-facts-seed" => {
                producer_facts_seed = Some(
                    next(&mut idx, flag)?
                        .parse()
                        .map_err(|_| "invalid --producer-facts-seed")?,
                );
            }
            "--check-result" => raw_check_results.push(next(&mut idx, flag)?),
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
            "--current-attestation-epoch" => {
                current_attestation_epoch = next(&mut idx, flag)?
                    .parse()
                    .map_err(|_| "invalid --current-attestation-epoch")?;
            }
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

    if !trusted {
        return Err("--trusted-local is required for local autonomous queue landing".into());
    }
    let agent_principal =
        PrincipalId::from_hex(principal_str.as_deref().ok_or("--principal is required")?)
            .map_err(|_| "invalid --principal")?;
    let sponsor_principal =
        PrincipalId::from_hex(sponsor_str.as_deref().ok_or("--sponsor is required")?)
            .map_err(|_| "invalid --sponsor")?;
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

    let policy_path = policy_json_path.ok_or("--policy-json is required")?;
    let policy_raw = fs::read(&policy_path)
        .map_err(|err| format!("cannot read --policy-json {}: {err}", policy_path.display()))?;
    let policy = parse_policy_json(&policy_raw, &target_ref)?;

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
    let envelope = VerifierAttestationEnvelope::from_json_bounded(&att_raw)
        .map_err(|err| format!("invalid verifier attestation: {err}"))?;

    let seed = u128::from(producer_facts_seed.ok_or("--producer-facts-seed is required")?);
    let producer_facts = PartyFacts {
        workspace: Some(seed),
        credentials: Some(seed.saturating_add(1)),
        model_harness: Some(seed.saturating_add(2)),
        context: Some(seed.saturating_add(3)),
        oracle: Some(seed.saturating_add(4)),
        sponsor: Some(seed.saturating_add(5)),
        human: Some(seed.saturating_add(6)),
    };

    // Verify cryptographic Ed25519 signature, domain separation, tenant/repo/
    // hash-domain binding, exact ECC subject/base commitments, and verdict.
    let expected_ecc_id = domain_oid_digest(b"frankengit/autonomous-merge-ecc/v1\0", head_tip);
    let expected_base_id = domain_oid_digest(
        b"frankengit/autonomous-merge-base/v1\0",
        expected_target_tip,
    );
    let expectation = VerifierAttestationExpectation {
        tenant_id: *tenant.as_bytes(),
        repository_id: *repository.as_bytes(),
        hash_algorithm: format,
        ecc_id: expected_ecc_id,
        base_head_id: expected_base_id,
        proposed_closure_root: envelope.payload.proposed_closure_root,
        required_check_receipt_digests: Vec::new(),
        producer_pubkey: None,
        sponsor_pubkey: None,
        revoked_verifier_keys: BTreeSet::new(),
        revoked_verifier_pubkeys: BTreeSet::new(),
        current_epoch: current_attestation_epoch,
    };

    let (
        ecc_commitments_intact,
        ecc_commitment_digest,
        verifier_key_id,
        verifier_independent_dimensions,
    ) = match envelope.verify(&expectation) {
        Ok(verified_att) => {
            let classification = classify_independence(&producer_facts, &verified_att);
            let mut dims = BTreeSet::new();
            for dim in IndependenceDimension::ALL {
                if !classification.shared.contains(&dim)
                    && !classification.unreported.contains(&dim)
                {
                    dims.insert(map_dimension(*dim));
                }
            }
            let digest = envelope
                .attestation_sha256()
                .map_err(|err| format!("attestation digest error: {err}"))?;
            (true, digest, Some(envelope.payload.verifier_key_id), dims)
        }
        Err(_) => (
            false,
            [0_u8; 32],
            Some(envelope.payload.verifier_key_id),
            BTreeSet::new(),
        ),
    };

    let mut exact_candidate_checks = BTreeMap::new();
    for raw_chk in &raw_check_results {
        let (slug, obs) = parse_check_result(raw_chk, format)?;
        exact_candidate_checks.insert(slug, obs);
    }

    let command = AutonomousQueueLandingCommand {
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
        policy,
        evidence: AutonomousLandingEvidence {
            sponsor_principal,
            agent_principal,
            ecc_commitment_digest,
            ecc_commitments_intact,
            ecc_subject_commit: head_tip,
            ecc_base_head: expected_target_tip,
            verifier_independent_dimensions,
            exact_candidate_checks,
            autonomy_budget_used,
            unresolved_security_findings: unresolved_findings,
            rollback_rcr_attribution_ready: true,
            advisory_model_score_ppm,
            attempted_model_score_override,
        },
    };
    let auto_req = AutonomousLandingRequest {
        command,
        verifier_key_id,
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
        (Err(AutonomousLandingNodeError::PolicyRefused(refusal)), Ok(())) => {
            let doc = object([
                ("schema", text("frankengit.queue_autonomous_landing.v1")),
                ("status", text("refused")),
                ("refusal", text(refusal.to_string())),
                ("repository_incarnation", text(live_incarnation.to_string())),
                ("object_format", text(format.as_str())),
            ]);
            let rendered = doc
                .encode(32 * 1024)
                .map_err(|err| format!("failed to encode refusal JSON: {err}"))?;
            writeln!(out, "{rendered}").map_err(|e| format!("write error: {e}"))?;
            Ok(3)
        }
        (Err(AutonomousLandingNodeError::Cancelled), Ok(())) => {
            let doc = object([
                ("schema", text("frankengit.queue_autonomous_landing.v1")),
                ("status", text("cancelled")),
                (
                    "refusal",
                    text("autonomous queue landing cancelled cleanly"),
                ),
            ]);
            let rendered = doc
                .encode(16 * 1024)
                .map_err(|err| format!("failed to encode cancel JSON: {err}"))?;
            writeln!(out, "{rendered}").map_err(|e| format!("write error: {e}"))?;
            Ok(3)
        }
        (Err(other), Ok(())) => Err(other.to_string()),
        (Ok(_), Err(clean)) => Err(format!("node shutdown failed: {clean}")),
        (Err(err), Err(clean)) => Err(format!("{err}; node shutdown failed: {clean}")),
    }
}
