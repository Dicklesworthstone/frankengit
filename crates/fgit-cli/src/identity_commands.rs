//! Canonical principal identity lifecycle commands:
//! - `fg token create|list|rotate|revoke`
//! - `fg deploy-key create|list|rotate|revoke`
//! - `fg org create|add-member|set-role|remove-member|list`
//! - `fg team create|add-member|remove-member|list`
//!
//! Every write commits through the single canonical `RepositoryAuthorityHead`
//! CAS loop and records the exact authentication method (`OperatorAssertion`
//! for `--trusted-local`, `HttpToken` when authenticating with `--token`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use fgit_authority::{IdempotencyKey, TerminalOutcome};
use fgit_crypto::sha256_digest;
use fgit_forge::event::deploy_key::{
    DEPLOY_KEY_SCOPE_READ, DEPLOY_KEY_SCOPE_WRITE, DeployKeyAction, DeployKeyCommand,
    DeployKeySnapshot, DeployKeyState, MAX_DEPLOY_KEY_LABEL_BYTES, MAX_DEPLOY_KEY_REF_SCOPE_BYTES,
    MAX_DEPLOY_KEY_REVOKE_REASON_BYTES,
};
use fgit_forge::event::organisation::{
    OrganisationAction, OrganisationCommand, OrganisationRole, OrganisationSnapshot,
};
use fgit_forge::event::principal_token::{
    KNOWN_TOKEN_SCOPES, MAX_TOKEN_LABEL_BYTES, MAX_TOKEN_REF_SCOPE_BYTES,
    MAX_TOKEN_REVOKE_REASON_BYTES, MAX_TOKEN_SCOPES, PrincipalTokenAction, PrincipalTokenCommand,
    PrincipalTokenSnapshot, PrincipalTokenState, valid_principal_token_secret,
};
use fgit_forge::event::team::{TeamAction, TeamCommand, TeamSnapshot};
use fgit_forge::{
    AggregateVersion, DeployKeyNumber, ExpectedVersion, OrganisationNumber, PrincipalTokenNumber,
    TeamNumber,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode, generate_principal_token};
use fgit_types::{DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId, TxId};

use crate::publication_support::{quote, write_terminal_receipt};

const TOKEN_USAGE: &str = "\
usage: fg token create <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --for-principal <id> --scopes <csv> --label <text>
  [--ref-scope <spec>] [--expires-at <unix-secs>] [--object-format sha1|sha256]
usage: fg token rotate <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> [--expires-at <unix-secs>] [--object-format sha1|sha256]
usage: fg token revoke <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> [--reason <text>] [--object-format sha1|sha256]
usage: fg token list <storage-root> <tenant-id> <repository-id> --trusted-local [--object-format sha1|sha256]";

const DEPLOY_KEY_USAGE: &str = "\
usage: fg deploy-key create <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --for-principal <id> --public-key <64hex> --scopes <read|write|read,write> --label <text>
  [--ref-scope <spec>] [--object-format sha1|sha256]
usage: fg deploy-key rotate <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> --public-key <64hex> [--object-format sha1|sha256]
usage: fg deploy-key revoke <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> [--reason <text>] [--object-format sha1|sha256]
usage: fg deploy-key list <storage-root> <tenant-id> <repository-id> --trusted-local [--object-format sha1|sha256]";

const ORG_USAGE: &str = "\
usage: fg org create <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --slug <slug> --display-name <name> [--owner <id> ...] [--object-format sha1|sha256]
usage: fg org add-member <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> --member <id> --role <owner|maintainer|member> [--object-format sha1|sha256]
usage: fg org set-role <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> --member <id> --role <owner|maintainer|member> [--object-format sha1|sha256]
usage: fg org remove-member <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> --member <id> [--object-format sha1|sha256]
usage: fg org list <storage-root> <tenant-id> <repository-id> --trusted-local [--object-format sha1|sha256]";

const TEAM_USAGE: &str = "\
usage: fg team create <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --org <1..> --slug <slug> --display-name <name> [--member <id> ...] [--object-format sha1|sha256]
usage: fg team add-member <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> --member <id> [--object-format sha1|sha256]
usage: fg team remove-member <storage-root> <tenant-id> <repository-id> (--trusted-local --principal <id> | --token <fg_pat_...>)
  --idempotency-key <key> --number <1..> --expected-version <1..> --member <id> [--object-format sha1|sha256]
usage: fg team list <storage-root> <tenant-id> <repository-id> --trusted-local [--object-format sha1|sha256]";

struct ParsedFlags {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    trusted_local: bool,
    single: BTreeMap<String, String>,
    multi: BTreeMap<String, Vec<String>>,
}

fn safe_label_token(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.len() > 40 {
        return None;
    }
    if raw.starts_with("fg_pat_") || raw.starts_with("fgagent_") || raw.starts_with("fg_ses_") {
        return None;
    }
    if raw.len() >= 32
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    if raw.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
    }) {
        Some(raw)
    } else {
        None
    }
}

fn validate_nonempty_label(
    flags: &ParsedFlags,
    kind: &str,
    max_bytes: usize,
) -> Result<String, String> {
    let Some(label) = flags.single.get("--label") else {
        return Err(format!(
            "missing required field --label: {kind} creation requires a non-empty label (1..={max_bytes} printable characters); pass --label <text>, for example --label ci-deploy"
        ));
    };
    if label.trim().is_empty() || label.len() > max_bytes || label.chars().any(char::is_control) {
        return Err(format!(
            "invalid field --label: {kind} label must be 1..={max_bytes} printable non-blank characters; pass a descriptive label such as --label ci-deploy"
        ));
    }
    Ok(label.clone())
}

fn validate_ref_scope_field(raw: &str, max_bytes: usize) -> Result<String, String> {
    if raw.len() > max_bytes || raw.chars().any(char::is_control) {
        return Err(format!(
            "invalid field --ref-scope: ref-write scope must be at most {max_bytes} printable characters; pass all, none, or comma-separated exact:<hex>/prefix:<hex> selectors"
        ));
    }
    Ok(raw.to_owned())
}

fn validate_reason_field(raw: &str, max_bytes: usize) -> Result<String, String> {
    if raw.len() > max_bytes || raw.chars().any(char::is_control) {
        return Err(format!(
            "invalid field --reason: revocation reason must be at most {max_bytes} printable characters"
        ));
    }
    Ok(raw.to_owned())
}

fn parse_common(
    args: &[String],
    usage: &str,
    allowed_single: &[&str],
    allowed_multi: &[&str],
) -> Result<(String, ParsedFlags), String> {
    if args.len() < 4 {
        return Err(usage.to_owned());
    }
    let sub = args[0].clone();
    let storage = PathBuf::from(&args[1]);
    if args[1].is_empty() {
        return Err(
            "missing required field storage-root: supply the repository storage directory path"
                .into(),
        );
    }
    let tenant = TenantId::from_hex(&args[2]).map_err(|_| {
        "invalid field tenant-id: expected 32 lowercase hexadecimal characters; pass the repository tenant ID"
    })?;
    let repository = RepositoryId::from_hex(&args[3]).map_err(|_| {
        "invalid field repository-id: expected 32 lowercase hexadecimal characters; pass the repository ID"
    })?;
    let mut trusted_local = false;
    let mut single = BTreeMap::new();
    let mut multi: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut idx = 4;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        if flag == "--trusted-local" {
            if trusted_local {
                return Err("duplicate option --trusted-local; supply it at most once".into());
            }
            trusted_local = true;
            continue;
        }
        let is_single = flag == "--object-format"
            || flag == "--principal"
            || flag == "--token"
            || flag == "--idempotency-key"
            || allowed_single.contains(&flag);
        let is_multi = allowed_multi.contains(&flag);
        if !is_single && !is_multi {
            let shown = safe_label_token(flag.trim_start_matches('-'))
                .map(|safe| format!(" '--{safe}'"))
                .unwrap_or_default();
            return Err(format!(
                "unknown option{shown}; run with --help to list supported options"
            ));
        }
        let value = args
            .get(idx)
            .ok_or_else(|| format!("missing value for {flag}; supply an argument after {flag}"))?
            .clone();
        idx += 1;
        if is_multi {
            multi.entry(flag.to_owned()).or_default().push(value);
        } else if single.insert(flag.to_owned(), value).is_some() {
            return Err(format!(
                "duplicate option {flag}; supply {flag} at most once"
            ));
        }
    }
    let format = match single.get("--object-format").map(String::as_str) {
        None | Some("sha1") => GitHashAlgorithm::Sha1,
        Some("sha256") => GitHashAlgorithm::Sha256,
        Some(other) => {
            let shown = safe_label_token(other)
                .map(|safe| format!(" '{safe}'"))
                .unwrap_or_default();
            return Err(format!(
                "invalid field --object-format{shown}: expected sha1 or sha256"
            ));
        }
    };
    Ok((
        sub,
        ParsedFlags {
            storage,
            tenant,
            repository,
            format,
            trusted_local,
            single,
            multi,
        },
    ))
}

fn required<'a>(flags: &'a ParsedFlags, key: &str) -> Result<&'a str, String> {
    flags
        .single
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required field {key}; pass {key} <value>"))
}

fn parse_u64(raw: &str, name: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid field {name}: expected a non-negative decimal integer"))
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!("{label} must be 64 lowercase hex characters"));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|_| format!("invalid hex in {label}"))?;
        out[idx] = u8::from_str_radix(text, 16).map_err(|_| format!("invalid hex in {label}"))?;
    }
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn resolve_session(
    node: &OneNode,
    request: &fgit_node::NodeRequestContext,
    flags: &ParsedFlags,
) -> Result<(PrincipalId, LoopbackReceiveSession), String> {
    let key_str = required(flags, "--idempotency-key")?;
    let key = IdempotencyKey::new(key_str.as_bytes().to_vec())
        .map_err(|e| format!("invalid --idempotency-key: {e}"))?;
    if let Some(raw_token) = flags.single.get("--token") {
        if flags.trusted_local || flags.single.contains_key("--principal") {
            return Err("--token cannot be combined with --trusted-local or --principal".into());
        }
        if !valid_principal_token_secret(raw_token.as_bytes()) {
            return Err(
                "invalid field --token: expected canonical personal access token format fg_pat_<64 lowercase hex>; obtain one from `fg token create`"
                    .into(),
            );
        }
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "system clock precedes UNIX epoch")?
            .as_secs();
        let authenticated = node
            .runtime()
            .block_on(node.authenticate_principal_token_in(request, raw_token.as_bytes(), now_secs))
            .map_err(|_| {
                "token authentication refused: --token was not accepted, is revoked, or has expired; verify the token or authenticate with --trusted-local --principal <id>"
                    .to_owned()
            })?;
        if !authenticated.scopes.iter().any(|s| s == "protection-write") {
            return Err(
                "token does not carry required administrative scope (protection-write)".into(),
            );
        }
        let principal = authenticated.principal;
        let session = authenticated.receive_session(key);
        return Ok((principal, session));
    }
    if !flags.trusted_local {
        return Err(
            "either --trusted-local --principal <id> or --token <fg_pat_...> is required".into(),
        );
    }
    let principal = PrincipalId::from_hex(required(flags, "--principal")?)
        .map_err(|_| "invalid --principal")?;
    Ok((
        principal,
        LoopbackReceiveSession::authenticated(principal, key),
    ))
}

fn open_serving_node(flags: &ParsedFlags) -> Result<OneNode, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(flags.storage.clone(), flags.tenant, flags.repository)
            .with_object_format(flags.format),
    )
    .map_err(|e| e.to_string())?;
    if let Err(err) = node.bring_into_service_at_current_head() {
        let _ = node.shutdown();
        return Err(err.to_string());
    }
    Ok(node)
}

fn mutation_receipt_json(
    kind: &str,
    tx: TxId,
    terminal: &TerminalOutcome,
    extra_fields: &str,
    cleanup: Option<&str>,
) -> String {
    let (outcome, committed, commit_id, refusal_id, refusal_code) = match terminal.outcome {
        DecisionOutcome::Committed {
            repository_commit_id,
        } => (
            "committed",
            true,
            quote(&repository_commit_id.to_string()),
            "null".to_owned(),
            "null".to_owned(),
        ),
        DecisionOutcome::Refused {
            code,
            refusal_record_id,
        } => (
            "refused",
            false,
            "null".to_owned(),
            quote(&refusal_record_id.to_string()),
            quote(&format!("{code:?}")),
        ),
    };
    format!(
        "{{\"type\":{},\"schema_version\":1,\"tx_id\":{},\"decision_sequence\":{},\"outcome\":{},\"committed\":{},\"repository_commit_id\":{},\"refusal_record_id\":{},\"refusal_code\":{}{},\"node_closed\":{},\"cleanup_error\":{}}}",
        quote(kind),
        quote(&tx.to_string()),
        terminal.decision_sequence.get(),
        quote(outcome),
        committed,
        commit_id,
        refusal_id,
        refusal_code,
        extra_fields,
        cleanup.is_none(),
        cleanup.map(quote).unwrap_or_else(|| "null".to_owned()),
    )
}

fn finish_mutation(
    node: OneNode,
    kind: &str,
    result: Result<(TxId, TerminalOutcome, String), String>,
) -> Result<u8, String> {
    let cleanup = node.shutdown().err().map(|e| e.to_string());
    match result {
        Ok((tx, terminal, extra)) => {
            let committed = matches!(terminal.outcome, DecisionOutcome::Committed { .. });
            let report = mutation_receipt_json(kind, tx, &terminal, &extra, cleanup.as_deref());
            write_terminal_receipt(&mut std::io::stdout().lock(), &report, tx, &terminal).map_err(
                |e| match cleanup.as_deref() {
                    Some(ce) => format!("{e}; shutdown failed: {ce}"),
                    None => e,
                },
            )?;
            if let Some(err) = cleanup {
                return Err(format!("transaction {tx} settled, shutdown failed: {err}"));
            }
            Ok(if committed { 0 } else { 3 })
        }
        Err(err) => Err(match cleanup {
            Some(ce) => format!("{err}; shutdown failed: {ce}"),
            None => err,
        }),
    }
}

fn finish_read(node: OneNode, result: Result<String, String>) -> Result<u8, String> {
    let cleanup = node.shutdown().err().map(|e| e.to_string());
    match result {
        Ok(report) => {
            if let Some(err) = cleanup {
                return Err(format!("read shutdown failed: {err}"));
            }
            let mut out = std::io::stdout().lock();
            writeln!(out, "{report}")
                .and_then(|()| out.flush())
                .map_err(|e| e.to_string())?;
            Ok(0)
        }
        Err(err) => Err(match cleanup {
            Some(ce) => format!("{err}; shutdown failed: {ce}"),
            None => err,
        }),
    }
}

pub fn run_token(args: &[String]) -> Result<u8, String> {
    if args.is_empty()
        || args == ["--help"]
        || args == ["-h"]
        || (args.len() == 2 && matches!(args[1].as_str(), "--help" | "-h"))
    {
        writeln!(std::io::stdout().lock(), "{TOKEN_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let (sub, flags) = parse_common(
        args,
        TOKEN_USAGE,
        &[
            "--number",
            "--expected-version",
            "--for-principal",
            "--scopes",
            "--ref-scope",
            "--expires-at",
            "--label",
            "--reason",
        ],
        &[],
    )?;
    if sub == "list" {
        if !flags.trusted_local {
            return Err("fg token list requires --trusted-local".into());
        }
        let node = open_serving_node(&flags)?;
        let request = fgit_cli::command_request_context(&node);
        let out = node
            .runtime()
            .block_on(node.read_principal_tokens_in(&request))
            .map_err(|e| e.to_string())
            .map(|tokens| format_tokens_json(&tokens));
        return finish_read(node, out);
    }
    if !matches!(sub.as_str(), "create" | "rotate" | "revoke") {
        return Err(TOKEN_USAGE.to_owned());
    }
    // Validate CLI fields BEFORE opening repository storage so operator mistakes
    // fail fast with field, reason, and next step instead of surfacing internal
    // codec framing errors.
    let key_str = required(&flags, "--idempotency-key")?;
    IdempotencyKey::new(key_str.as_bytes().to_vec())
        .map_err(|e| format!("invalid field --idempotency-key: {e}"))?;
    if let Some(raw_token) = flags.single.get("--token") {
        if flags.trusted_local || flags.single.contains_key("--principal") {
            return Err("--token cannot be combined with --trusted-local or --principal".into());
        }
        if !valid_principal_token_secret(raw_token.as_bytes()) {
            return Err(
                "invalid field --token: expected canonical personal access token format fg_pat_<64 lowercase hex>; obtain one from `fg token create`"
                    .into(),
            );
        }
    } else if !flags.trusted_local {
        return Err(
            "missing authentication: supply either --trusted-local --principal <id> or --token <fg_pat_...>"
                .into(),
        );
    } else {
        PrincipalId::from_hex(required(&flags, "--principal")?).map_err(
            |_| "invalid field --principal: expected 32 lowercase hexadecimal characters",
        )?;
    }
    let num = PrincipalTokenNumber::try_new(parse_u64(required(&flags, "--number")?, "--number")?)
        .ok_or("invalid field --number: must be a positive integer (>= 1)")?;
    let (cmd, secret_if_committed) = match sub.as_str() {
        "create" => {
            let for_principal = PrincipalId::from_hex(required(&flags, "--for-principal")?)
                .map_err(|_| {
                    "invalid field --for-principal: expected 32 lowercase hexadecimal characters"
                })?;
            if for_principal.as_bytes() == &[0; 16] {
                return Err(
                    "invalid field --for-principal: principal ID must be non-zero; supply a canonical 32-hex principal ID"
                        .into(),
                );
            }
            let raw_scopes = required(&flags, "--scopes")?;
            let mut scopes = Vec::new();
            for part in raw_scopes.split(',') {
                let scope = part.trim();
                if scope.is_empty() {
                    return Err(format!(
                        "invalid field --scopes: empty scope entry; valid scopes are: {}",
                        KNOWN_TOKEN_SCOPES.join(", ")
                    ));
                }
                if !KNOWN_TOKEN_SCOPES.contains(&scope) {
                    let shown = safe_label_token(scope)
                        .map(|safe| format!(" '{safe}'"))
                        .unwrap_or_default();
                    return Err(format!(
                        "invalid field --scopes: unknown scope{shown}; valid scopes are: {}",
                        KNOWN_TOKEN_SCOPES.join(", ")
                    ));
                }
                scopes.push(scope.to_owned());
            }
            scopes.sort();
            scopes.dedup();
            if scopes.is_empty() || scopes.len() > MAX_TOKEN_SCOPES {
                return Err(format!(
                    "invalid field --scopes: supply between 1 and {MAX_TOKEN_SCOPES} valid comma-separated scopes"
                ));
            }
            let ref_scope_spec = validate_ref_scope_field(
                flags.single.get("--ref-scope").map_or("", String::as_str),
                MAX_TOKEN_REF_SCOPE_BYTES,
            )?;
            let expires_at = flags
                .single
                .get("--expires-at")
                .map(|s| parse_u64(s, "--expires-at"))
                .transpose()?;
            let label = validate_nonempty_label(&flags, "token", MAX_TOKEN_LABEL_BYTES)?;
            let raw_secret = generate_principal_token();
            let digest = sha256_digest(raw_secret.as_bytes());
            let cmd = PrincipalTokenCommand {
                number: num,
                expected_version: ExpectedVersion::NewStream,
                action: PrincipalTokenAction::Create {
                    principal: for_principal,
                    token_sha256: digest,
                    scopes,
                    ref_scope_spec,
                    expires_at,
                    label,
                },
            };
            (cmd, Some((raw_secret, digest)))
        }
        "rotate" => {
            let expected = AggregateVersion::try_new(parse_u64(
                required(&flags, "--expected-version")?,
                "--expected-version",
            )?)
            .ok_or("invalid field --expected-version: must be a positive integer (>= 1)")?;
            let expires_at = flags
                .single
                .get("--expires-at")
                .map(|s| parse_u64(s, "--expires-at"))
                .transpose()?;
            let raw_secret = generate_principal_token();
            let digest = sha256_digest(raw_secret.as_bytes());
            let cmd = PrincipalTokenCommand {
                number: num,
                expected_version: ExpectedVersion::Exactly(expected),
                action: PrincipalTokenAction::Rotate {
                    new_token_sha256: digest,
                    expires_at,
                },
            };
            (cmd, Some((raw_secret, digest)))
        }
        "revoke" => {
            let expected = AggregateVersion::try_new(parse_u64(
                required(&flags, "--expected-version")?,
                "--expected-version",
            )?)
            .ok_or("invalid field --expected-version: must be a positive integer (>= 1)")?;
            let reason = validate_reason_field(
                flags.single.get("--reason").map_or("", String::as_str),
                MAX_TOKEN_REVOKE_REASON_BYTES,
            )?;
            let cmd = PrincipalTokenCommand {
                number: num,
                expected_version: ExpectedVersion::Exactly(expected),
                action: PrincipalTokenAction::Revoke { reason },
            };
            (cmd, None)
        }
        _ => unreachable!(),
    };
    let node = open_serving_node(&flags)?;
    let request = fgit_cli::command_request_context(&node);
    let result = (|| -> Result<(TxId, TerminalOutcome, String), String> {
        let (_, session) = resolve_session(&node, &request, &flags)?;
        let (tx, terminal) = node
            .runtime()
            .block_on(node.admit_principal_token_durable_in(
                &request,
                &session,
                &cmd,
                Default::default(),
            ))
            .map_err(|e| e.to_string())?;
        let extra = match (
            matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
            secret_if_committed,
        ) {
            (true, Some((raw, digest))) => format!(
                ",\"number\":{},\"token\":{},\"token_sha256\":{}",
                num.get(),
                quote(&raw),
                quote(&hex_lower(&digest))
            ),
            _ => format!(",\"number\":{}", num.get()),
        };
        Ok((tx, terminal, extra))
    })();
    finish_mutation(node, "principal_token_publication", result)
}

fn format_tokens_json(tokens: &[PrincipalTokenSnapshot]) -> String {
    let items: Vec<String> = tokens
        .iter()
        .map(|t| {
            let state = match t.state {
                PrincipalTokenState::Active => "active",
                PrincipalTokenState::Revoked => "revoked",
            };
            let scopes = t
                .scopes
                .iter()
                .map(|s| quote(s))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"number\":{},\"version\":{},\"state\":{},\"principal\":{},\"token_sha256\":{},\"scopes\":[{}],\"ref_scope_spec\":{},\"expires_at\":{},\"label\":{},\"rotation_count\":{},\"revoke_reason\":{}}}",
                t.number.get(),
                t.version.get(),
                quote(state),
                quote(&t.principal.to_string()),
                quote(&hex_lower(&t.token_sha256)),
                scopes,
                quote(&t.ref_scope_spec),
                t.expires_at
                    .map_or_else(|| "null".to_owned(), |v| v.to_string()),
                quote(&t.label),
                t.rotation_count,
                t.revoke_reason
                    .as_deref()
                    .map(quote)
                    .unwrap_or_else(|| "null".to_owned()),
            )
        })
        .collect();
    format!(
        "{{\"type\":\"principal_tokens\",\"schema_version\":1,\"tokens\":[{}]}}",
        items.join(",")
    )
}

pub fn run_deploy_key(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || (args.len() == 2 && args[1] == "--help") {
        writeln!(std::io::stdout().lock(), "{DEPLOY_KEY_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let (sub, flags) = parse_common(
        args,
        DEPLOY_KEY_USAGE,
        &[
            "--number",
            "--expected-version",
            "--for-principal",
            "--public-key",
            "--scopes",
            "--ref-scope",
            "--label",
            "--reason",
        ],
        &[],
    )?;
    let node = open_serving_node(&flags)?;
    let request = fgit_cli::command_request_context(&node);
    if sub == "list" {
        if !flags.trusted_local {
            let _ = node.shutdown();
            return Err("fg deploy-key list requires --trusted-local".into());
        }
        let out = node
            .runtime()
            .block_on(node.read_deploy_keys_in(&request))
            .map_err(|e| e.to_string())
            .map(|keys| format_deploy_keys_json(&keys));
        return finish_read(node, out);
    }
    let result = (|| -> Result<(TxId, TerminalOutcome, String), String> {
        let (_, session) = resolve_session(&node, &request, &flags)?;
        let num = DeployKeyNumber::try_new(parse_u64(required(&flags, "--number")?, "--number")?)
            .ok_or("--number must be >= 1")?;
        let cmd = match sub.as_str() {
            "create" => {
                let for_principal = PrincipalId::from_hex(required(&flags, "--for-principal")?)
                    .map_err(|_| "invalid --for-principal")?;
                let public_key = parse_hex_32(required(&flags, "--public-key")?, "--public-key")?;
                let mut scope_bits = 0_u8;
                for part in required(&flags, "--scopes")?.split(',') {
                    match part.trim() {
                        "read" => scope_bits |= DEPLOY_KEY_SCOPE_READ,
                        "write" => scope_bits |= DEPLOY_KEY_SCOPE_WRITE,
                        other => {
                            let shown = safe_label_token(other)
                                .map(|safe| format!(" '{safe}'"))
                                .unwrap_or_default();
                            return Err(format!(
                                "invalid field --scopes: unknown deploy-key scope{shown}; expected read, write, or read,write"
                            ));
                        }
                    }
                }
                if scope_bits == 0 {
                    return Err("invalid field --scopes: must include read and/or write".into());
                }
                let ref_scope_spec = validate_ref_scope_field(
                    flags.single.get("--ref-scope").map_or("", String::as_str),
                    MAX_DEPLOY_KEY_REF_SCOPE_BYTES,
                )?;
                let label =
                    validate_nonempty_label(&flags, "deploy-key", MAX_DEPLOY_KEY_LABEL_BYTES)?;
                DeployKeyCommand {
                    number: num,
                    expected_version: ExpectedVersion::NewStream,
                    action: DeployKeyAction::Create {
                        principal: for_principal,
                        public_key,
                        scope_bits,
                        ref_scope_spec,
                        label,
                    },
                }
            }
            "rotate" => {
                let expected = AggregateVersion::try_new(parse_u64(
                    required(&flags, "--expected-version")?,
                    "--expected-version",
                )?)
                .ok_or("--expected-version must be >= 1")?;
                let new_public_key =
                    parse_hex_32(required(&flags, "--public-key")?, "--public-key")?;
                DeployKeyCommand {
                    number: num,
                    expected_version: ExpectedVersion::Exactly(expected),
                    action: DeployKeyAction::Rotate { new_public_key },
                }
            }
            "revoke" => {
                let expected = AggregateVersion::try_new(parse_u64(
                    required(&flags, "--expected-version")?,
                    "--expected-version",
                )?)
                .ok_or("--expected-version must be >= 1")?;
                let reason = validate_reason_field(
                    flags.single.get("--reason").map_or("", String::as_str),
                    MAX_DEPLOY_KEY_REVOKE_REASON_BYTES,
                )?;
                DeployKeyCommand {
                    number: num,
                    expected_version: ExpectedVersion::Exactly(expected),
                    action: DeployKeyAction::Revoke { reason },
                }
            }
            _ => return Err(DEPLOY_KEY_USAGE.to_owned()),
        };
        let (tx, terminal) = node
            .runtime()
            .block_on(node.admit_deploy_key_durable_in(
                &request,
                &session,
                &cmd,
                Default::default(),
            ))
            .map_err(|e| e.to_string())?;
        Ok((tx, terminal, format!(",\"number\":{}", num.get())))
    })();
    finish_mutation(node, "deploy_key_publication", result)
}

fn format_deploy_keys_json(keys: &[DeployKeySnapshot]) -> String {
    let items: Vec<String> = keys
        .iter()
        .map(|k| {
            let state = match k.state {
                DeployKeyState::Active => "active",
                DeployKeyState::Revoked => "revoked",
            };
            let mut scopes = Vec::new();
            if (k.scope_bits & DEPLOY_KEY_SCOPE_READ) != 0 {
                scopes.push("\"read\"");
            }
            if (k.scope_bits & DEPLOY_KEY_SCOPE_WRITE) != 0 {
                scopes.push("\"write\"");
            }
            format!(
                "{{\"number\":{},\"version\":{},\"state\":{},\"principal\":{},\"public_key\":{},\"scopes\":[{}],\"ref_scope_spec\":{},\"label\":{},\"rotation_count\":{},\"revoke_reason\":{}}}",
                k.number.get(),
                k.version.get(),
                quote(state),
                quote(&k.principal.to_string()),
                quote(&hex_lower(&k.public_key)),
                scopes.join(","),
                quote(&k.ref_scope_spec),
                quote(&k.label),
                k.rotation_count,
                k.revoke_reason
                    .as_deref()
                    .map(quote)
                    .unwrap_or_else(|| "null".to_owned()),
            )
        })
        .collect();
    format!(
        "{{\"type\":\"deploy_keys\",\"schema_version\":1,\"deploy_keys\":[{}]}}",
        items.join(",")
    )
}

fn parse_org_role(raw: &str) -> Result<OrganisationRole, String> {
    match raw {
        "owner" => Ok(OrganisationRole::Owner),
        "maintainer" => Ok(OrganisationRole::Maintainer),
        "member" => Ok(OrganisationRole::Member),
        other => {
            let shown = safe_label_token(other)
                .map(|safe| format!(" '{safe}'"))
                .unwrap_or_default();
            Err(format!(
                "invalid field --role: unknown organisation role{shown}; expected owner, maintainer, or member"
            ))
        }
    }
}

pub fn run_org(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || (args.len() == 2 && args[1] == "--help") {
        writeln!(std::io::stdout().lock(), "{ORG_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let (sub, flags) = parse_common(
        args,
        ORG_USAGE,
        &[
            "--number",
            "--expected-version",
            "--slug",
            "--display-name",
            "--member",
            "--role",
        ],
        &["--owner"],
    )?;
    let node = open_serving_node(&flags)?;
    let request = fgit_cli::command_request_context(&node);
    if sub == "list" {
        if !flags.trusted_local {
            let _ = node.shutdown();
            return Err("fg org list requires --trusted-local".into());
        }
        let out = node
            .runtime()
            .block_on(node.read_organisations_in(&request))
            .map_err(|e| e.to_string())
            .map(|orgs| format_orgs_json(&orgs));
        return finish_read(node, out);
    }
    let result = (|| -> Result<(TxId, TerminalOutcome, String), String> {
        let (actor, session) = resolve_session(&node, &request, &flags)?;
        let num =
            OrganisationNumber::try_new(parse_u64(required(&flags, "--number")?, "--number")?)
                .ok_or("--number must be >= 1")?;
        let cmd = match sub.as_str() {
            "create" => {
                let slug = required(&flags, "--slug")?.to_owned();
                let display_name = required(&flags, "--display-name")?.to_owned();
                let mut initial_owners: Vec<PrincipalId> = match flags.multi.get("--owner") {
                    Some(values) => values
                        .iter()
                        .map(|s| PrincipalId::from_hex(s).map_err(|_| "invalid --owner".to_owned()))
                        .collect::<Result<Vec<_>, _>>()?,
                    None => vec![actor],
                };
                initial_owners.sort();
                initial_owners.dedup();
                OrganisationCommand {
                    number: num,
                    expected_version: ExpectedVersion::NewStream,
                    action: OrganisationAction::Create {
                        slug,
                        display_name,
                        initial_owners,
                    },
                }
            }
            "add-member" => {
                let expected = AggregateVersion::try_new(parse_u64(
                    required(&flags, "--expected-version")?,
                    "--expected-version",
                )?)
                .ok_or("--expected-version must be >= 1")?;
                let member = PrincipalId::from_hex(required(&flags, "--member")?)
                    .map_err(|_| "invalid --member")?;
                let role = parse_org_role(required(&flags, "--role")?)?;
                OrganisationCommand {
                    number: num,
                    expected_version: ExpectedVersion::Exactly(expected),
                    action: OrganisationAction::AddMember {
                        principal: member,
                        role,
                    },
                }
            }
            "set-role" => {
                let expected = AggregateVersion::try_new(parse_u64(
                    required(&flags, "--expected-version")?,
                    "--expected-version",
                )?)
                .ok_or("--expected-version must be >= 1")?;
                let member = PrincipalId::from_hex(required(&flags, "--member")?)
                    .map_err(|_| "invalid --member")?;
                let role = parse_org_role(required(&flags, "--role")?)?;
                OrganisationCommand {
                    number: num,
                    expected_version: ExpectedVersion::Exactly(expected),
                    action: OrganisationAction::SetRole {
                        principal: member,
                        role,
                    },
                }
            }
            "remove-member" => {
                let expected = AggregateVersion::try_new(parse_u64(
                    required(&flags, "--expected-version")?,
                    "--expected-version",
                )?)
                .ok_or("--expected-version must be >= 1")?;
                let member = PrincipalId::from_hex(required(&flags, "--member")?)
                    .map_err(|_| "invalid --member")?;
                OrganisationCommand {
                    number: num,
                    expected_version: ExpectedVersion::Exactly(expected),
                    action: OrganisationAction::RemoveMember { principal: member },
                }
            }
            _ => return Err(ORG_USAGE.to_owned()),
        };
        let (tx, terminal) = node
            .runtime()
            .block_on(node.admit_organisation_durable_in(
                &request,
                &session,
                &cmd,
                Default::default(),
            ))
            .map_err(|e| e.to_string())?;
        Ok((tx, terminal, format!(",\"number\":{}", num.get())))
    })();
    finish_mutation(node, "organisation_publication", result)
}

fn format_orgs_json(orgs: &[OrganisationSnapshot]) -> String {
    let items: Vec<String> = orgs
        .iter()
        .map(|o| {
            let members = o
                .members
                .iter()
                .map(|(id, role)| {
                    let role_str = match role {
                        OrganisationRole::Owner => "owner",
                        OrganisationRole::Maintainer => "maintainer",
                        OrganisationRole::Member => "member",
                    };
                    format!(
                        "{{\"principal\":{},\"role\":{}}}",
                        quote(&id.to_string()),
                        quote(role_str)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"number\":{},\"version\":{},\"slug\":{},\"display_name\":{},\"members\":[{}]}}",
                o.number.get(),
                o.version.get(),
                quote(&o.slug),
                quote(&o.display_name),
                members,
            )
        })
        .collect();
    format!(
        "{{\"type\":\"organisations\",\"schema_version\":1,\"organisations\":[{}]}}",
        items.join(",")
    )
}

pub fn run_team(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || (args.len() == 2 && args[1] == "--help") {
        writeln!(std::io::stdout().lock(), "{TEAM_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let (sub, flags) = parse_common(
        args,
        TEAM_USAGE,
        &[
            "--number",
            "--expected-version",
            "--org",
            "--slug",
            "--display-name",
        ],
        &["--member", "--initial-member"],
    )?;
    let node = open_serving_node(&flags)?;
    let request = fgit_cli::command_request_context(&node);
    if sub == "list" {
        if !flags.trusted_local {
            let _ = node.shutdown();
            return Err("fg team list requires --trusted-local".into());
        }
        let out = node
            .runtime()
            .block_on(node.read_teams_in(&request))
            .map_err(|e| e.to_string())
            .map(|teams| format_teams_json(&teams));
        return finish_read(node, out);
    }
    let result = (|| -> Result<(TxId, TerminalOutcome, String), String> {
        let (_, session) = resolve_session(&node, &request, &flags)?;
        let num = TeamNumber::try_new(parse_u64(required(&flags, "--number")?, "--number")?)
            .ok_or("--number must be >= 1")?;
        let cmd = match sub.as_str() {
            "create" => {
                let org =
                    OrganisationNumber::try_new(parse_u64(required(&flags, "--org")?, "--org")?)
                        .ok_or("--org must be >= 1")?;
                let slug = required(&flags, "--slug")?.to_owned();
                let display_name = required(&flags, "--display-name")?.to_owned();
                let mut initial_members: Vec<PrincipalId> = Vec::new();
                for flag_name in ["--initial-member", "--member"] {
                    if let Some(values) = flags.multi.get(flag_name) {
                        for s in values {
                            initial_members.push(
                                PrincipalId::from_hex(s)
                                    .map_err(|_| format!("invalid {flag_name}"))?,
                            );
                        }
                    }
                }
                initial_members.sort();
                initial_members.dedup();
                TeamCommand {
                    number: num,
                    expected_version: ExpectedVersion::NewStream,
                    action: TeamAction::Create {
                        organisation: org,
                        slug,
                        display_name,
                        initial_members,
                    },
                }
            }
            "add-member" => {
                let expected = AggregateVersion::try_new(parse_u64(
                    required(&flags, "--expected-version")?,
                    "--expected-version",
                )?)
                .ok_or("--expected-version must be >= 1")?;
                let members = flags.multi.get("--member").ok_or("--member is required")?;
                if members.len() != 1 {
                    return Err("specify exactly one --member for add-member".into());
                }
                let member = PrincipalId::from_hex(&members[0]).map_err(|_| "invalid --member")?;
                TeamCommand {
                    number: num,
                    expected_version: ExpectedVersion::Exactly(expected),
                    action: TeamAction::AddMember { principal: member },
                }
            }
            "remove-member" => {
                let expected = AggregateVersion::try_new(parse_u64(
                    required(&flags, "--expected-version")?,
                    "--expected-version",
                )?)
                .ok_or("--expected-version must be >= 1")?;
                let members = flags.multi.get("--member").ok_or("--member is required")?;
                if members.len() != 1 {
                    return Err("specify exactly one --member for remove-member".into());
                }
                let member = PrincipalId::from_hex(&members[0]).map_err(|_| "invalid --member")?;
                TeamCommand {
                    number: num,
                    expected_version: ExpectedVersion::Exactly(expected),
                    action: TeamAction::RemoveMember { principal: member },
                }
            }
            _ => return Err(TEAM_USAGE.to_owned()),
        };
        let (tx, terminal) = node
            .runtime()
            .block_on(node.admit_team_durable_in(&request, &session, &cmd, Default::default()))
            .map_err(|e| e.to_string())?;
        Ok((tx, terminal, format!(",\"number\":{}", num.get())))
    })();
    finish_mutation(node, "team_publication", result)
}

fn format_teams_json(teams: &[TeamSnapshot]) -> String {
    let items: Vec<String> = teams
        .iter()
        .map(|t| {
            let members = t
                .members
                .iter()
                .map(|id| quote(&id.to_string()))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"number\":{},\"version\":{},\"organisation\":{},\"slug\":{},\"display_name\":{},\"members\":[{}]}}",
                t.number.get(),
                t.version.get(),
                t.organisation.get(),
                quote(&t.slug),
                quote(&t.display_name),
                members,
            )
        })
        .collect();
    format!(
        "{{\"type\":\"teams\",\"schema_version\":1,\"teams\":[{}]}}",
        items.join(",")
    )
}
