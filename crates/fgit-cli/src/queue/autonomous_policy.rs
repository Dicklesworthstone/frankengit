//! Canonical repository-controlled autonomous merge policy CLI
//! (`fg queue autonomous-policy <set|show>`)
//! (`frankengit-agent-verifier-trust-root-iwv2p`, `frankengit-ckw6`).

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use fgit_authority::IdempotencyKey;
use fgit_forge::event::autonomous_merge_policy::{
    AutonomousCheckPublisherRule, AutonomousMergePolicyCommand, CanonicalAutonomousBranchRule,
    CanonicalAutonomousMergePolicy,
};
use fgit_forge::{AggregateVersion, ExpectedVersion};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_policy::{
    AutonomousMergePolicy, AutonomousVerifierDimension, MAX_AUTONOMOUS_POLICY_FRAME_BYTES,
    RefPattern,
};
use fgit_schema::json::{self, Value, number, object, text};
use fgit_types::{
    AsciiSlug, DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

pub(super) const USAGE: &str = "\
usage:
  fg queue autonomous-policy set <storage-root> <tenant-id> <repository-id>
    --trusted-local --principal <admin-id> --expected-incarnation <incarnation-id>
    --idempotency-key <key> --expected-version <0-for-first-or-positive-version>
    --policy-file <canonical-policy-json-path> [--object-format <sha1|sha256>]

  fg queue autonomous-policy show <storage-root> <tenant-id> <repository-id>
    --trusted-local [--expected-incarnation <incarnation-id>]
    [--object-format <sha1|sha256>]

Manages canonical repository-controlled autonomous merge branch policies and
administrator-selected workflow check publishers (`AggregateId::AutonomousMergePolicy`).
Exit 0: committed/read; 3: canonical refusal; 2: input or infrastructure error.";

const JSON_LIMITS: json::Limits = json::Limits {
    input: MAX_AUTONOMOUS_POLICY_FRAME_BYTES,
    depth: 16,
    nodes: 2_048,
    items: 256,
    string: 4_096,
};

pub(super) fn run(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(out, "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    match args[0].as_str() {
        "set" => run_set(&args[1..], out),
        "show" => run_show(&args[1..], out),
        other => Err(format!(
            "unknown `fg queue autonomous-policy` subcommand {other:?}\n{USAGE}"
        )),
    }
}

fn parse_canonical_policy_file(raw: &[u8]) -> Result<CanonicalAutonomousMergePolicy, String> {
    if raw.len() > MAX_AUTONOMOUS_POLICY_FRAME_BYTES {
        return Err("canonical autonomous policy JSON exceeds 64 KiB ceiling".into());
    }
    let parsed =
        json::parse_with(raw, JSON_LIMITS).map_err(|e| format!("invalid policy JSON: {e}"))?;
    let root = parsed
        .object()
        .ok_or("canonical autonomous policy JSON must be an object")?;
    let Some(Value::Array(items)) = root.get("rules") else {
        return Err("canonical autonomous policy JSON must contain a `rules` array".into());
    };
    let mut rules = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .object()
            .ok_or("each rule in `rules` must be a JSON object")?;
        let branch_str = obj
            .get("branch_pattern")
            .and_then(Value::text)
            .ok_or("rule missing `branch_pattern` string")?;
        let pattern = RefPattern::compile(branch_str)
            .map_err(|e| format!("invalid `branch_pattern` {branch_str:?}: {e}"))?;
        let mut policy = AutonomousMergePolicy::disabled_default(pattern)
            .map_err(|e| format!("default policy init failed: {e}"))?;
        if let Some(val) = obj.get("enabled") {
            let Value::Bool(b) = val else {
                return Err("rule `enabled` must be a boolean".into());
            };
            policy.enabled = *b;
        }
        if let Some(arr) = obj.get("allowed_paths") {
            let Value::Array(list) = arr else {
                return Err("rule `allowed_paths` must be an array".into());
            };
            policy.allowed_paths.clear();
            for p in list {
                let s = p.text().ok_or("`allowed_paths` items must be strings")?;
                policy.allowed_paths.insert(
                    RefPattern::compile(s)
                        .map_err(|e| format!("invalid `allowed_paths` pattern {s:?}: {e}"))?,
                );
            }
        }
        if let Some(arr) = obj.get("forbidden_sensitive_paths") {
            let Value::Array(list) = arr else {
                return Err("rule `forbidden_sensitive_paths` must be an array".into());
            };
            policy.forbidden_sensitive_paths.clear();
            for p in list {
                let s = p
                    .text()
                    .ok_or("`forbidden_sensitive_paths` items must be strings")?;
                policy
                    .forbidden_sensitive_paths
                    .insert(RefPattern::compile(s).map_err(|e| {
                        format!("invalid `forbidden_sensitive_paths` pattern {s:?}: {e}")
                    })?);
            }
        }
        if let Some(arr) = obj.get("forbidden_sensitive_basenames") {
            let Value::Array(list) = arr else {
                return Err("rule `forbidden_sensitive_basenames` must be an array".into());
            };
            policy.forbidden_sensitive_basenames.clear();
            for p in list {
                let s = p
                    .text()
                    .ok_or("`forbidden_sensitive_basenames` items must be strings")?;
                policy.forbidden_sensitive_basenames.insert(s.to_owned());
            }
        }
        if let Some(arr) = obj.get("required_verifier_dimensions") {
            let Value::Array(list) = arr else {
                return Err("rule `required_verifier_dimensions` must be an array".into());
            };
            policy.required_verifier_dimensions.clear();
            for d in list {
                let s = d
                    .text()
                    .ok_or("`required_verifier_dimensions` items must be strings")?;
                let dim = AutonomousVerifierDimension::from_token(s)
                    .ok_or_else(|| format!("unknown verifier dimension {s:?}"))?;
                policy.required_verifier_dimensions.insert(dim);
            }
        }
        if let Some(v) = obj.get("min_independent_dimensions") {
            let n = v
                .unsigned()
                .ok_or("`min_independent_dimensions` must be an integer")?;
            policy.min_independent_dimensions =
                u8::try_from(n).map_err(|_| "`min_independent_dimensions` out of range")?;
        }
        if let Some(arr) = obj.get("required_checks") {
            let Value::Array(list) = arr else {
                return Err("rule `required_checks` must be an array".into());
            };
            policy.required_checks.clear();
            for c in list {
                let s = c.text().ok_or("`required_checks` items must be strings")?;
                let slug = AsciiSlug::try_new("required_check", s.as_bytes())
                    .map_err(|e| format!("invalid required check slug {s:?}: {e}"))?;
                policy.required_checks.insert(slug);
            }
        }
        if let Some(v) = obj.get("max_changed_files") {
            let n = v
                .unsigned()
                .ok_or("`max_changed_files` must be an integer")?;
            policy.max_changed_files =
                u32::try_from(n).map_err(|_| "`max_changed_files` out of range")?;
        }
        if let Some(v) = obj.get("max_changed_lines") {
            let n = v
                .unsigned()
                .ok_or("`max_changed_lines` must be an integer")?;
            policy.max_changed_lines =
                u32::try_from(n).map_err(|_| "`max_changed_lines` out of range")?;
        }
        if let Some(v) = obj.get("max_autonomy_budget") {
            policy.max_autonomy_budget = v
                .unsigned()
                .ok_or("`max_autonomy_budget` must be an integer")?;
        }
        let mut required_check_publishers = Vec::new();
        if let Some(arr) = obj.get("required_check_publishers") {
            let Value::Array(list) = arr else {
                return Err("rule `required_check_publishers` must be an array".into());
            };
            for entry in list {
                let eobj = entry
                    .object()
                    .ok_or("each `required_check_publishers` item must be an object")?;
                let slug_str = eobj
                    .get("check_slug")
                    .and_then(Value::text)
                    .ok_or("publisher entry missing `check_slug`")?;
                let check_slug = AsciiSlug::try_new("check_slug", slug_str.as_bytes())
                    .map_err(|e| format!("invalid `check_slug` {slug_str:?}: {e}"))?;
                let pub_str = eobj
                    .get("publisher")
                    .and_then(Value::text)
                    .ok_or("publisher entry missing `publisher` principal hex")?;
                let publisher = PrincipalId::from_hex(pub_str)
                    .map_err(|e| format!("invalid publisher principal {pub_str:?}: {e}"))?;
                let job = eobj
                    .get("job")
                    .and_then(Value::text)
                    .ok_or("publisher entry missing `job` string")?
                    .to_owned();
                let graph_root = match eobj.get("graph_root") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let s = v
                            .text()
                            .ok_or("`graph_root` must be 64-hex string or null")?;
                        Some(parse_hex_32(s, "graph_root")?)
                    }
                };
                required_check_publishers.push(AutonomousCheckPublisherRule {
                    check_slug,
                    publisher,
                    job,
                    graph_root,
                });
            }
        }
        required_check_publishers.sort_by(|a, b| a.check_slug.cmp(&b.check_slug));
        rules.push(CanonicalAutonomousBranchRule {
            policy,
            required_check_publishers,
        });
    }
    rules.sort_by(|a, b| {
        a.policy
            .branch_pattern
            .as_str()
            .cmp(b.policy.branch_pattern.as_str())
    });
    let canonical = CanonicalAutonomousMergePolicy { rules };
    canonical
        .validate()
        .map_err(|e| format!("invalid canonical autonomous merge policy: {e}"))?;
    Ok(canonical)
}

fn run_set(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args.len() < 3 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;

    let mut trusted = false;
    let mut principal: Option<PrincipalId> = None;
    let mut incarnation: Option<RepositoryIncarnationId> = None;
    let mut key_str: Option<String> = None;
    let mut expected_version_raw: Option<u64> = None;
    let mut policy_file: Option<PathBuf> = None;
    let mut format = GitHashAlgorithm::Sha1;

    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let next = |idx: &mut usize, name: &str| -> Result<String, String> {
            let v = args
                .get(*idx)
                .ok_or_else(|| format!("missing value for {name}"))?
                .clone();
            *idx += 1;
            Ok(v)
        };
        match flag {
            "--trusted-local" => trusted = true,
            "--principal" => {
                principal = Some(
                    PrincipalId::from_hex(&next(&mut i, flag)?)
                        .map_err(|_| "invalid --principal")?,
                );
            }
            "--expected-incarnation" => {
                incarnation = Some(
                    RepositoryIncarnationId::from_hex(&next(&mut i, flag)?)
                        .map_err(|_| "invalid --expected-incarnation")?,
                );
            }
            "--idempotency-key" => key_str = Some(next(&mut i, flag)?),
            "--expected-version" => {
                expected_version_raw = Some(
                    next(&mut i, flag)?
                        .parse()
                        .map_err(|_| "invalid --expected-version")?,
                );
            }
            "--policy-file" => policy_file = Some(PathBuf::from(next(&mut i, flag)?)),
            "--object-format" => {
                format = match next(&mut i, flag)?.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    other => return Err(format!("unsupported --object-format {other:?}")),
                };
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
    }

    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let actor = principal.ok_or("--principal is required")?;
    let inc = incarnation.ok_or("--expected-incarnation is required")?;
    let key = IdempotencyKey::new(key_str.ok_or("--idempotency-key is required")?.into_bytes())
        .map_err(|_| "invalid --idempotency-key")?;
    let expected_version = match expected_version_raw.ok_or("--expected-version is required")? {
        0 => ExpectedVersion::NewStream,
        v => ExpectedVersion::Exactly(
            AggregateVersion::try_new(v).ok_or("--expected-version must be positive")?,
        ),
    };
    let path = policy_file.ok_or("--policy-file is required")?;
    let raw = fs::read(&path)
        .map_err(|e| format!("cannot read --policy-file {}: {e}", path.display()))?;
    let policy = parse_canonical_policy_file(&raw)?;

    let command = AutonomousMergePolicyCommand {
        expected_version,
        policy,
    };

    let cfg = NodeConfig::new(storage, tenant, repository)
        .with_object_format(format)
        .with_expected_repository_incarnation(inc);
    let mut node = OneNode::open_existing(cfg).map_err(|e| format!("cannot open node: {e}"))?;
    let _ = node.bring_into_service_at_current_head();
    let request = fgit_cli::command_request_context(&node);
    let session = LoopbackReceiveSession::authenticated(actor, key);
    let res = node
        .runtime()
        .block_on(node.admit_autonomous_merge_policy_durable_in(
            &request,
            &session,
            &command,
            Default::default(),
        ));
    let shutdown = node.shutdown();
    match (res, shutdown) {
        (Ok((tx_id, terminal)), Ok(())) => {
            let committed = matches!(terminal.outcome, DecisionOutcome::Committed { .. });
            let doc = object([
                ("type", text("queue_autonomous_policy_set")),
                ("schema_version", number(1)),
                ("complete", Value::Bool(committed)),
                (
                    "outcome",
                    text(if committed { "committed" } else { "refused" }),
                ),
                ("tx_id", text(tx_id.to_string())),
                ("rule_count", number(command.policy.rules.len() as u64)),
                (
                    "refusal_code",
                    match terminal.outcome {
                        DecisionOutcome::Committed { .. } => Value::Null,
                        DecisionOutcome::Refused { code, .. } => text(format!("{code:?}")),
                    },
                ),
            ]);
            writeln!(out, "{}", doc.encode(16_384).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            Ok(if committed { 0 } else { 3 })
        }
        (Err(e), _) => Err(e.to_string()),
        (Ok(_), Err(e)) => Err(format!("node shutdown failed: {e}")),
    }
}

fn run_show(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args.len() < 3 {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;

    let mut trusted = false;
    let mut incarnation: Option<RepositoryIncarnationId> = None;
    let mut format = GitHashAlgorithm::Sha1;

    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let next = |idx: &mut usize, name: &str| -> Result<String, String> {
            let v = args
                .get(*idx)
                .ok_or_else(|| format!("missing value for {name}"))?
                .clone();
            *idx += 1;
            Ok(v)
        };
        match flag {
            "--trusted-local" => trusted = true,
            "--expected-incarnation" => {
                incarnation = Some(
                    RepositoryIncarnationId::from_hex(&next(&mut i, flag)?)
                        .map_err(|_| "invalid --expected-incarnation")?,
                );
            }
            "--object-format" => {
                format = match next(&mut i, flag)?.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    other => return Err(format!("unsupported --object-format {other:?}")),
                };
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
    }
    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let mut cfg = NodeConfig::new(storage, tenant, repository).with_object_format(format);
    if let Some(inc) = incarnation {
        cfg = cfg.with_expected_repository_incarnation(inc);
    }
    let node = OneNode::open_existing(cfg).map_err(|e| format!("cannot open node: {e}"))?;
    let request = fgit_cli::command_request_context(&node);
    let res = node
        .runtime()
        .block_on(node.read_autonomous_merge_policy_in(&request));
    let shutdown = node.shutdown();
    match (res, shutdown) {
        (Ok(snap_opt), Ok(())) => {
            let doc = match snap_opt {
                Some(snap) => {
                    let rules: Vec<Value> = snap
                        .policy
                        .rules
                        .iter()
                        .map(|r| {
                            object([
                                ("branch_pattern", text(r.policy.branch_pattern.as_str())),
                                ("enabled", Value::Bool(r.policy.enabled)),
                                (
                                    "required_check_publishers",
                                    number(r.required_check_publishers.len() as u64),
                                ),
                            ])
                        })
                        .collect();
                    object([
                        ("type", text("queue_autonomous_policy_show")),
                        ("schema_version", number(1)),
                        ("configured", Value::Bool(true)),
                        ("version", number(snap.version.get())),
                        ("updated_by", text(snap.updated_by.to_string())),
                        ("rules", Value::Array(rules)),
                    ])
                }
                None => object([
                    ("type", text("queue_autonomous_policy_show")),
                    ("schema_version", number(1)),
                    ("configured", Value::Bool(false)),
                    ("rules", Value::Array(Vec::new())),
                ]),
            };
            writeln!(out, "{}", doc.encode(32_768).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            Ok(0)
        }
        (Err(e), _) => Err(e.to_string()),
        (Ok(_), Err(e)) => Err(format!("node shutdown failed: {e}")),
    }
}

fn parse_hex_32(raw: &str, field: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!("{field} must be 64 hex chars"));
    }
    let mut out = [0_u8; 32];
    for (idx, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => return Err(format!("invalid hex in {field}")),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => return Err(format!("invalid hex in {field}")),
        };
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}
