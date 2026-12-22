#![forbid(unsafe_code)]

//! Canonical repository-controlled agent verifier-key management CLI
//! (`fg agent verifier <enroll|revoke|list>`)
//! (`frankengit-agent-verifier-trust-root-iwv2p`).
//!
//! Enrolls, revokes, and lists repository-controlled Ed25519 verifier keys via
//! ordinary `RepositoryAuthorityHead` CAS (`AggregateId::VerifierKey`),
//! matching `fg deploy-key` and `RequiredWorkflowCheck`:
//! - Only the 32-byte public verifying key is ever stored in canonical state.
//! - Any independence dimension not explicitly established during enrollment
//!   defaults to `None` (`"not_established"`) and counts as NOT independent.
//! - Revocation is permanent and takes effect immediately at both verification
//!   and final publication checks.

use std::io::Write;
use std::path::PathBuf;

use fgit_agent::derive_verifier_key_id;
use fgit_authority::IdempotencyKey;
use fgit_forge::event::verifier_key::{
    EnrolledVerifierFacts, VERIFIER_SCOPE_ALL, VERIFIER_SCOPE_AUTONOMOUS_MERGE, VERIFIER_SCOPE_ECC,
    VerifierKeyAction, VerifierKeyCommand, VerifierKeyState,
};
use fgit_forge::{AggregateVersion, ExpectedVersion, VerifierKeyNumber};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_schema::json::{Value, number, object, text};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId,
};

pub const VERIFIER_USAGE: &str = "\
usage:
  fg agent verifier enroll <storage-root> <tenant-id> <repository-id>
    --trusted-local --principal <admin-id> --expected-incarnation <incarnation-id>
    --idempotency-key <key> --number <positive-number>
    --verifier-principal <principal-id> --public-key <64hex> --label <label>
    [--scope <ecc|autonomous-merge|all>] [--ref-scope <all|none|refs/...>]
    [--sponsor-principal <principal-id>]
    [--workspace-id <u128>] [--credentials-id <u128>] [--harness-id <u128>]
    [--context-id <u128>] [--oracle-id <u128>] [--sponsor-id <u128>] [--human-id <u128>]
    [--object-format <sha1|sha256>]

  fg agent verifier revoke <storage-root> <tenant-id> <repository-id>
    --trusted-local --principal <admin-id> --expected-incarnation <incarnation-id>
    --idempotency-key <key> --number <positive-number> --expected-version <positive-version>
    [--reason <text>] [--object-format <sha1|sha256>]

  fg agent verifier list <storage-root> <tenant-id> <repository-id>
    --trusted-local [--expected-incarnation <incarnation-id>]
    [--object-format <sha1|sha256>]

Manages canonical repository-controlled Ed25519 agent verifier keys.
Exit 0: committed/read; 3: canonical refusal; 2: usage or infrastructure error.";

#[must_use]
pub fn error_json(action: &str, error: &str) -> String {
    let doc = object([
        ("type", text(format!("agent_verifier_{action}_error"))),
        ("schema_version", number(1)),
        ("complete", Value::Bool(false)),
        ("error", text(error)),
    ]);
    doc.encode(16_384).unwrap_or_else(|_| {
        "{\"type\":\"agent_verifier_error\",\"schema_version\":1,\"complete\":false}".into()
    })
}

pub fn run(args: &[String]) -> Result<u8, String> {
    run_to(args, &mut std::io::stdout().lock())
}

fn run_to(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(out, "{VERIFIER_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    match args[0].as_str() {
        "enroll" => run_enroll(&args[1..], out),
        "revoke" => run_revoke(&args[1..], out),
        "list" => run_list(&args[1..], out),
        other => Err(format!(
            "unknown `fg agent verifier` subcommand {other:?}\n{VERIFIER_USAGE}"
        )),
    }
}

fn run_enroll(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(out, "{VERIFIER_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 3 {
        return Err(VERIFIER_USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| format!("invalid tenant id: {e}"))?;
    let repository =
        RepositoryId::from_hex(&args[2]).map_err(|e| format!("invalid repository id: {e}"))?;

    let mut trusted = false;
    let mut principal: Option<PrincipalId> = None;
    let mut incarnation: Option<RepositoryIncarnationId> = None;
    let mut key_str: Option<String> = None;
    let mut number_raw: Option<u64> = None;
    let mut verifier_principal: Option<PrincipalId> = None;
    let mut sponsor_principal: Option<PrincipalId> = None;
    let mut public_key: Option<[u8; 32]> = None;
    let mut label: Option<String> = None;
    let mut scope_bits = VERIFIER_SCOPE_ALL;
    let mut ref_scope_spec = "all".to_owned();
    let mut facts = EnrolledVerifierFacts::all_not_established();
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
                        .map_err(|e| format!("invalid --principal: {e}"))?,
                );
            }
            "--expected-incarnation" => {
                incarnation = Some(
                    RepositoryIncarnationId::from_hex(&next(&mut i, flag)?)
                        .map_err(|e| format!("invalid --expected-incarnation: {e}"))?,
                );
            }
            "--idempotency-key" => key_str = Some(next(&mut i, flag)?),
            "--number" => {
                number_raw = Some(
                    next(&mut i, flag)?
                        .parse()
                        .map_err(|_| "invalid --number")?,
                );
            }
            "--verifier-principal" => {
                verifier_principal = Some(
                    PrincipalId::from_hex(&next(&mut i, flag)?)
                        .map_err(|e| format!("invalid --verifier-principal: {e}"))?,
                );
            }
            "--sponsor-principal" => {
                sponsor_principal = Some(
                    PrincipalId::from_hex(&next(&mut i, flag)?)
                        .map_err(|e| format!("invalid --sponsor-principal: {e}"))?,
                );
            }
            "--public-key" => {
                public_key = Some(parse_hex_32(&next(&mut i, flag)?, flag)?);
            }
            "--label" => label = Some(next(&mut i, flag)?),
            "--scope" => {
                scope_bits = match next(&mut i, flag)?.as_str() {
                    "ecc" => VERIFIER_SCOPE_ECC,
                    "autonomous-merge" | "autonomous_merge" => VERIFIER_SCOPE_AUTONOMOUS_MERGE,
                    "all" => VERIFIER_SCOPE_ALL,
                    other => {
                        return Err(format!(
                            "invalid --scope {other:?}; expected ecc|autonomous-merge|all"
                        ));
                    }
                };
            }
            "--ref-scope" => ref_scope_spec = next(&mut i, flag)?,
            "--workspace-id" => facts.workspace = Some(parse_u128_arg(&next(&mut i, flag)?, flag)?),
            "--credentials-id" => {
                facts.credentials = Some(parse_u128_arg(&next(&mut i, flag)?, flag)?);
            }
            "--harness-id" => {
                facts.model_harness = Some(parse_u128_arg(&next(&mut i, flag)?, flag)?);
            }
            "--context-id" => facts.context = Some(parse_u128_arg(&next(&mut i, flag)?, flag)?),
            "--oracle-id" => facts.oracle = Some(parse_u128_arg(&next(&mut i, flag)?, flag)?),
            "--sponsor-id" => facts.sponsor = Some(parse_u128_arg(&next(&mut i, flag)?, flag)?),
            "--human-id" => facts.human = Some(parse_u128_arg(&next(&mut i, flag)?, flag)?),
            "--object-format" => format = parse_hash_alg(&next(&mut i, flag)?)?,
            other => {
                return Err(format!(
                    "unknown flag for `fg agent verifier enroll`: {other}"
                ));
            }
        }
    }

    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let actor = principal.ok_or("--principal is required")?;
    let inc = incarnation.ok_or("--expected-incarnation is required")?;
    let key = IdempotencyKey::new(key_str.ok_or("--idempotency-key is required")?.into_bytes())
        .map_err(|e| format!("invalid --idempotency-key: {e}"))?;
    let key_number = VerifierKeyNumber::try_new(number_raw.ok_or("--number is required")?)
        .ok_or("--number must be positive")?;
    let v_principal = verifier_principal.ok_or("--verifier-principal is required")?;
    let pubkey = public_key.ok_or("--public-key is required")?;
    let label = label.ok_or("--label is required")?;

    let command = VerifierKeyCommand {
        number: key_number,
        expected_version: ExpectedVersion::NewStream,
        action: VerifierKeyAction::Enroll {
            principal: v_principal,
            sponsor_principal,
            public_key: pubkey,
            scope_bits,
            ref_scope_spec: ref_scope_spec.clone(),
            established_facts: facts,
            label: label.clone(),
        },
    };
    let verifier_key_id = derive_verifier_key_id(&pubkey);

    let cfg = NodeConfig::new(storage, tenant, repository)
        .with_object_format(format)
        .with_expected_repository_incarnation(inc);
    let mut node = OneNode::open_existing(cfg).map_err(|e| format!("cannot open node: {e}"))?;
    let _ = node.bring_into_service_at_current_head();
    let request = crate::command_request_context(&node);
    let session = LoopbackReceiveSession::authenticated(actor, key);
    let res = node.runtime().block_on(node.admit_verifier_key_durable_in(
        &request,
        &session,
        &command,
        Default::default(),
    ));
    let shutdown = node.shutdown();
    match (res, shutdown) {
        (Ok((tx_id, terminal)), Ok(())) => {
            let committed = matches!(terminal.outcome, DecisionOutcome::Committed { .. });
            let unestablished: Vec<Value> = facts
                .unestablished_dimension_names()
                .into_iter()
                .map(text)
                .collect();
            let doc = object([
                ("type", text("agent_verifier_enroll")),
                ("schema_version", number(1)),
                ("complete", Value::Bool(committed)),
                (
                    "outcome",
                    text(if committed { "committed" } else { "refused" }),
                ),
                ("tx_id", text(tx_id.to_string())),
                ("number", number(command.number.get())),
                ("verifier_key_id", text(format!("{verifier_key_id:032x}"))),
                ("public_key", text(encode_hex(&pubkey))),
                ("label", text(label)),
                ("ref_scope", text(ref_scope_spec)),
                ("unestablished_dimensions", Value::Array(unestablished)),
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

fn run_revoke(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(out, "{VERIFIER_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 3 {
        return Err(VERIFIER_USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| format!("invalid tenant id: {e}"))?;
    let repository =
        RepositoryId::from_hex(&args[2]).map_err(|e| format!("invalid repository id: {e}"))?;

    let mut trusted = false;
    let mut principal: Option<PrincipalId> = None;
    let mut incarnation: Option<RepositoryIncarnationId> = None;
    let mut key_str: Option<String> = None;
    let mut number_raw: Option<u64> = None;
    let mut expected_version_raw: Option<u64> = None;
    let mut reason = "revoked by repository administrator".to_owned();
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
                        .map_err(|e| format!("invalid --principal: {e}"))?,
                );
            }
            "--expected-incarnation" => {
                incarnation = Some(
                    RepositoryIncarnationId::from_hex(&next(&mut i, flag)?)
                        .map_err(|e| format!("invalid --expected-incarnation: {e}"))?,
                );
            }
            "--idempotency-key" => key_str = Some(next(&mut i, flag)?),
            "--number" => {
                number_raw = Some(
                    next(&mut i, flag)?
                        .parse()
                        .map_err(|_| "invalid --number")?,
                );
            }
            "--expected-version" => {
                expected_version_raw = Some(
                    next(&mut i, flag)?
                        .parse()
                        .map_err(|_| "invalid --expected-version")?,
                );
            }
            "--reason" => reason = next(&mut i, flag)?,
            "--object-format" => format = parse_hash_alg(&next(&mut i, flag)?)?,
            other => {
                return Err(format!(
                    "unknown flag for `fg agent verifier revoke`: {other}"
                ));
            }
        }
    }

    if !trusted {
        return Err("--trusted-local is required".into());
    }
    let actor = principal.ok_or("--principal is required")?;
    let inc = incarnation.ok_or("--expected-incarnation is required")?;
    let key = IdempotencyKey::new(key_str.ok_or("--idempotency-key is required")?.into_bytes())
        .map_err(|e| format!("invalid --idempotency-key: {e}"))?;
    let key_number = VerifierKeyNumber::try_new(number_raw.ok_or("--number is required")?)
        .ok_or("--number must be positive")?;
    let prev_ver =
        AggregateVersion::try_new(expected_version_raw.ok_or("--expected-version is required")?)
            .ok_or("--expected-version must be positive")?;

    let command = VerifierKeyCommand {
        number: key_number,
        expected_version: ExpectedVersion::Exactly(prev_ver),
        action: VerifierKeyAction::Revoke { reason },
    };

    let cfg = NodeConfig::new(storage, tenant, repository)
        .with_object_format(format)
        .with_expected_repository_incarnation(inc);
    let mut node = OneNode::open_existing(cfg).map_err(|e| format!("cannot open node: {e}"))?;
    let _ = node.bring_into_service_at_current_head();
    let request = crate::command_request_context(&node);
    let session = LoopbackReceiveSession::authenticated(actor, key);
    let res = node.runtime().block_on(node.admit_verifier_key_durable_in(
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
                ("type", text("agent_verifier_revoke")),
                ("schema_version", number(1)),
                ("complete", Value::Bool(committed)),
                (
                    "outcome",
                    text(if committed { "committed" } else { "refused" }),
                ),
                ("tx_id", text(tx_id.to_string())),
                ("number", number(command.number.get())),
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

fn run_list(args: &[String], out: &mut impl Write) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(out, "{VERIFIER_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 3 {
        return Err(VERIFIER_USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| format!("invalid tenant id: {e}"))?;
    let repository =
        RepositoryId::from_hex(&args[2]).map_err(|e| format!("invalid repository id: {e}"))?;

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
                        .map_err(|e| format!("invalid --expected-incarnation: {e}"))?,
                );
            }
            "--object-format" => format = parse_hash_alg(&next(&mut i, flag)?)?,
            other => {
                return Err(format!(
                    "unknown flag for `fg agent verifier list`: {other}"
                ));
            }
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
    let request = crate::command_request_context(&node);
    let res = node
        .runtime()
        .block_on(node.read_verifier_keys_in(&request));
    let shutdown = node.shutdown();
    match (res, shutdown) {
        (Ok(keys), Ok(())) => {
            let items: Vec<Value> = keys
                .iter()
                .map(|k| {
                    let unest: Vec<Value> = k
                        .established_facts
                        .unestablished_dimension_names()
                        .into_iter()
                        .map(text)
                        .collect();
                    object([
                        ("number", number(k.number.get())),
                        ("version", number(k.version.get())),
                        (
                            "state",
                            text(match k.state {
                                VerifierKeyState::Active => "active",
                                VerifierKeyState::Revoked => "revoked",
                            }),
                        ),
                        ("principal", text(k.principal.to_string())),
                        ("public_key", text(encode_hex(&k.public_key))),
                        (
                            "verifier_key_id",
                            text(format!("{:032x}", k.verifier_key_id())),
                        ),
                        ("permits_ecc", Value::Bool(k.permits_ecc())),
                        (
                            "permits_autonomous_merge",
                            Value::Bool(k.permits_autonomous_merge()),
                        ),
                        ("ref_scope", text(&k.ref_scope_spec)),
                        ("label", text(&k.label)),
                        ("unestablished_dimensions", Value::Array(unest)),
                        (
                            "revoke_reason",
                            k.revoke_reason.as_deref().map_or(Value::Null, text),
                        ),
                    ])
                })
                .collect();
            let doc = object([
                ("type", text("agent_verifier_list")),
                ("schema_version", number(1)),
                ("complete", Value::Bool(true)),
                ("verifiers", Value::Array(items)),
            ]);
            writeln!(out, "{}", doc.encode(65_536).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            Ok(0)
        }
        (Err(e), _) => Err(e.to_string()),
        (Ok(_), Err(e)) => Err(format!("node shutdown failed: {e}")),
    }
}

fn parse_hash_alg(raw: &str) -> Result<GitHashAlgorithm, String> {
    match raw {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        other => Err(format!("unsupported --object-format {other:?}")),
    }
}

fn parse_u128_arg(raw: &str, flag: &str) -> Result<u128, String> {
    if let Ok(v) = raw.parse::<u128>() {
        return Ok(v);
    }
    if raw.len() == 32
        && let Ok(v) = u128::from_str_radix(raw, 16)
    {
        return Ok(v);
    }
    Err(format!("invalid {flag} value {raw:?}"))
}

fn parse_hex_32(raw: &str, field: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!("{field} must be 64 hex chars"));
    }
    let mut out = [0_u8; 32];
    for (idx, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0]).ok_or_else(|| format!("invalid hex in {field}"))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| format!("invalid hex in {field}"))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}
