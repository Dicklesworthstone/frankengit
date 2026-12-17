//! Trusted-local operator CLI commands for canonical accounts as `fg`
//! principals (`frankengit-epic-zy8q.26`):
//!
//! - `fg account create|show|update-attribution`
//! - `fg account session start|end|end-all`
//! - `fg account token create|list|revoke`
//! - `fg account ssh-key add|list|remove`
//! - `fg account agent-credential create|list|revoke`
//! - `fg account repo assign|list`
//! - `fg account render-credentials`
//!
//! Every write commits through the single canonical `RepositoryAuthorityHead`
//! CAS loop and records `AdmissionAuthentication::OperatorAssertion` when
//! driven via `--trusted-local --principal <actor-id>`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use asupersync::util::{EntropySource, OsEntropy};
use fgit_admission::AdmissionLimits;
use fgit_authority::{IdempotencyKey, TerminalOutcome};
use fgit_crypto::sha256_digest;
use fgit_forge::aggregate::{
    AccountNumber, AggregateVersion, ExpectedVersion, PrincipalTokenNumber,
};
use fgit_forge::event::account::{
    AccountAction, AccountCommand, AccountIdentityKey, AccountKind, AccountSnapshot,
    MAX_ACCOUNT_SESSION_LIFETIME_SECONDS,
};
use fgit_forge::event::agent_credential::{
    ATTACHMENTS_READ, ATTACHMENTS_WRITE, AgentCredentialId, DISCUSSIONS_READ, DISCUSSIONS_WRITE,
    ISSUES_READ, ISSUES_WRITE, MAX_LIFETIME_SECONDS, MILESTONES_READ, MILESTONES_WRITE,
    OUTCOMES_READ, PULLS_CHECK_EVIDENCE_READ, PULLS_DIFF_READ, PULLS_FEEDBACK_READ, PULLS_READ,
    PULLS_WRITE, RELEASES_READ, RELEASES_WRITE, SOURCE_BRANCH_CREATE, SOURCE_CANDIDATES,
    SOURCE_HISTORY_READ, SOURCE_PUBLISH, SOURCE_READ, SOURCE_VERIFIED_READ,
};
use fgit_forge::event::principal_token::{KNOWN_TOKEN_SCOPES, PrincipalTokenState};
use fgit_forge::event::repository_access::{
    CollaboratorPermission, RepositoryVisibility, effective_visibility,
};
use fgit_identity::session::AuthenticationStrength;
use fgit_node::account_records::RepositoryAccessRefusal;
use fgit_node::{
    AccountOperationRefusal, CreateAccountAgentCredentialRequest, CreateAccountTokenRequest,
    LoopbackReceiveSession, NodeConfig, OneNode, generate_account_session_token,
    write_private_derived_file_atomic,
};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId,
    TenantId, TxId,
};

use crate::publication_support::{quote, write_terminal_receipt};

const ACCOUNT_USAGE: &str = "\
usage: fg account create <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --number <1..> [--account-principal <principal-id>] [--kind human|organisation]
  (--external-provider <slug> --external-id <1..> --login <text> | --email <email> | --handle <handle>)
  [--object-format sha1|sha256]
usage: fg account show <storage-root> <tenant-id> <repository-id> --trusted-local
  [--number <1..>] [--object-format sha1|sha256]
usage: fg account update-attribution <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --number <1..> --login <text> [--object-format sha1|sha256]
usage: fg account session start <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> [--ttl-secs <1..604800>]
  [--strength deploy-key|token|single-factor|multi-factor] [--issued-at <unix-secs>] [--label <text>]
  [--object-format sha1|sha256]
usage: fg account session end <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> --session-id <1..> [--reason <text>] [--object-format sha1|sha256]
usage: fg account session end-all <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> [--reason <text>] [--object-format sha1|sha256]
usage: fg account token create <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> --scopes <csv> [--number <1..>]
  [--ref-scope <spec>] [--expires-at <unix-secs>] [--label <text>] [--object-format sha1|sha256]
usage: fg account token list <storage-root> <tenant-id> <repository-id> --trusted-local --account <1..>
  [--object-format sha1|sha256]
usage: fg account token revoke <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> --number <1..> [--reason <text>] [--object-format sha1|sha256]
usage: fg account ssh-key add <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> --public-key <64hex-or-ssh-ed25519> --label <text>
  [--object-format sha1|sha256]
usage: fg account ssh-key list <storage-root> <tenant-id> <repository-id> --trusted-local --account <1..>
  [--object-format sha1|sha256]
usage: fg account ssh-key remove <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> --key-id <1..> [--reason <text>] [--object-format sha1|sha256]
usage: fg account agent-credential create <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> --agent <principal-id> --operations <csv>
  [--ttl-secs <1..2592000>] [--issued-at <unix-secs>] [--expires-at <unix-secs>] [--object-format sha1|sha256]
usage: fg account agent-credential list <storage-root> <tenant-id> <repository-id> --trusted-local --account <1..>
  [--object-format sha1|sha256]
usage: fg account agent-credential revoke <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> --credential-id <64hex> [--object-format sha1|sha256]
usage: fg account repo assign <storage-root> <tenant-id> <repository-id> --trusted-local --principal <actor-id>
  --idempotency-key <key> --account <1..> --repo-id <32hex> [--route <text>] [--object-format sha1|sha256]
usage: fg account repo list <storage-root> <tenant-id> <repository-id> --trusted-local --account <1..>
  [--object-format sha1|sha256]
usage: fg account repo set-visibility <storage-root> <tenant-id> <repository-id> --trusted-local --principal <owner-id>
  --idempotency-key <key> --repo-id <32hex> --visibility private|public [--expected-version <1..>] [--object-format sha1|sha256]
usage: fg account repo visibility <storage-root> <tenant-id> <repository-id> --trusted-local --repo-id <32hex>
  [--object-format sha1|sha256]
usage: fg account repo grant-collaborator <storage-root> <tenant-id> <repository-id> --trusted-local --principal <owner-id>
  --idempotency-key <key> --repo-id <32hex> --account <1..> --permission read|write [--expected-version <1..>] [--object-format sha1|sha256]
usage: fg account repo revoke-collaborator <storage-root> <tenant-id> <repository-id> --trusted-local --principal <owner-id>
  --idempotency-key <key> --repo-id <32hex> --account <1..> [--expected-version <1..>] [--object-format sha1|sha256]
usage: fg account repo list-collaborators <storage-root> <tenant-id> <repository-id> --trusted-local --repo-id <32hex>
  [--object-format sha1|sha256]
usage: fg account render-credentials <storage-root> <tenant-id> <repository-id> --trusted-local
  [--target-tenant <32hex>] [--target-repo <32hex>] [--target-incarnation <32hex>]
  [--http-credentials-out <path>] [--ssh-deploy-keys-out <path>] [--object-format sha1|sha256]
usage: fg account export <identity-storage-root> <tenant-id> <identity-repository-id>
  --account <1..> (--token-file <0600-file> | --session-token-file <0600-file>)
  --out <new-export-dir> [--repo-storage-root <dir>] [--repo-storage <repo-id>=<dir>]...
  [--repo <repo-id>]... [--page-size <1..100>] [--ndjson-log <path>] [--sha <commit-sha>]
usage: fg account verify-export <export-dir> [--confirm <manifest-sha256>]
  [--offline-only | --fresh-storage-root <dir> --principal <32hex> --idempotency-prefix <text>]
usage: fg account set-read-only|restore-active|close|cancel-close|delete --help";

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{ACCOUNT_USAGE}");
        return Ok(0);
    }
    match args[0].as_str() {
        "create" => run_create(&args[1..]),
        "show" => run_show(&args[1..]),
        "update-attribution" => run_update_attribution(&args[1..]),
        "session" => run_session(&args[1..]),
        "token" => run_token(&args[1..]),
        "ssh-key" => run_ssh_key(&args[1..]),
        "agent-credential" => run_agent_credential(&args[1..]),
        "repo" => run_repo(&args[1..]),
        "render-credentials" => run_render_credentials(&args[1..]),
        "export" => crate::account_export_commands::run_export(&args[1..]),
        "verify-export" => crate::account_export_commands::run_verify_export(&args[1..]),
        "set-read-only" => crate::account_close_commands::run_set_read_only(&args[1..]),
        "restore-active" => crate::account_close_commands::run_restore_active(&args[1..]),
        "close" => crate::account_close_commands::run_close(&args[1..]),
        "cancel-close" => crate::account_close_commands::run_cancel_close(&args[1..]),
        "delete" => crate::account_close_commands::run_delete(&args[1..]),
        other => Err(format!(
            "unknown account subcommand {other:?}\n{ACCOUNT_USAGE}"
        )),
    }
}

struct CommonArgs {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    trusted_local: bool,
    flags: BTreeMap<String, String>,
}

fn parse_common(args: &[String], allowed: &[&str]) -> Result<CommonArgs, String> {
    if args.len() < 3 {
        return Err(ACCOUNT_USAGE.to_owned());
    }
    if args[0].is_empty() {
        return Err("storage root is required".into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut trusted_local = false;
    let mut flags = BTreeMap::new();
    let mut idx = 3;
    while idx < args.len() {
        let name = args[idx].as_str();
        idx += 1;
        if name == "--trusted-local" {
            if trusted_local {
                return Err("duplicate --trusted-local".into());
            }
            trusted_local = true;
            continue;
        }
        if name != "--object-format"
            && name != "--principal"
            && name != "--idempotency-key"
            && name != "--capacity-state-dir"
            && !allowed.contains(&name)
        {
            return Err(format!("unknown option {name:?}"));
        }
        let value = args
            .get(idx)
            .ok_or_else(|| format!("missing value for {name}"))?
            .clone();
        idx += 1;
        if flags.insert(name.to_owned(), value).is_some() {
            return Err(format!("duplicate option {name}"));
        }
    }
    let format = match flags.get("--object-format").map(String::as_str) {
        None | Some("sha1") => GitHashAlgorithm::Sha1,
        Some("sha256") => GitHashAlgorithm::Sha256,
        Some(other) => return Err(format!("invalid --object-format {other:?}")),
    };
    Ok(CommonArgs {
        storage,
        tenant,
        repository,
        format,
        trusted_local,
        flags,
    })
}

fn req<'a>(common: &'a CommonArgs, key: &str) -> Result<&'a str, String> {
    common
        .flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option {key}"))
}

fn parse_u64(raw: &str, name: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {name}: {raw:?}"))
}

fn parse_account_number(common: &CommonArgs, key: &str) -> Result<AccountNumber, String> {
    let n = parse_u64(req(common, key)?, key)?;
    AccountNumber::try_new(n).ok_or_else(|| format!("{key} must be >= 1"))
}

fn open_serving(common: &CommonArgs) -> Result<OneNode, String> {
    let mut cfg = NodeConfig::new(common.storage.clone(), common.tenant, common.repository)
        .with_object_format(common.format);
    if let Some(dir) = common.flags.get("--capacity-state-dir") {
        cfg = cfg.with_capacity_quota(fgit_node::CapacityQuotaConfig::new(PathBuf::from(dir)));
    }
    let mut node = OneNode::open_existing(cfg).map_err(|e| e.to_string())?;
    node.bring_into_service_at_current_head()
        .map_err(|e| e.to_string())?;
    Ok(node)
}

fn operator_session(common: &CommonArgs) -> Result<LoopbackReceiveSession, String> {
    if !common.trusted_local {
        return Err("operator account commands require --trusted-local".into());
    }
    let principal =
        PrincipalId::from_hex(req(common, "--principal")?).map_err(|_| "invalid --principal")?;
    let idem = IdempotencyKey::new(req(common, "--idempotency-key")?.as_bytes().to_vec())
        .map_err(|_| "invalid --idempotency-key")?;
    Ok(LoopbackReceiveSession::authenticated(principal, idem))
}

fn now_epoch_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock precedes UNIX_EPOCH".into())
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn random_nonzero_principal() -> PrincipalId {
    let mut bytes = [0_u8; 16];
    while bytes == [0_u8; 16] {
        OsEntropy.fill_bytes(&mut bytes);
    }
    PrincipalId::from_bytes(bytes)
}

fn print_account_refusal(operation: &str, refusal: &AccountOperationRefusal) -> Result<u8, String> {
    let extra = match refusal {
        AccountOperationRefusal::CapacityCapExceeded(cap) => format!(
            ",\"cap_kind\":{},\"cap_value\":{},\"current_usage\":{},\"request_size\":{}",
            quote(cap.cap_kind.as_str()),
            cap.cap_value,
            cap.current_usage,
            cap.request_size,
        ),
        _ => String::new(),
    };
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "{{\"type\":\"account_refusal\",\"schema_version\":1,\"operation\":{},\"refusal_cause\":{},\"error\":{}{}}}",
        quote(operation),
        quote(refusal.refusal_cause()),
        quote(&refusal.to_string()),
        extra,
    )
    .map_err(|e| e.to_string())?;
    Ok(3)
}

fn render_identity_json(identity: &AccountIdentityKey) -> String {
    match identity {
        AccountIdentityKey::ExternalNumericId {
            provider,
            external_id,
            login,
        } => format!(
            "{{\"kind\":\"external_numeric_id\",\"provider\":{},\"external_id\":{},\"login\":{}}}",
            quote(provider),
            external_id,
            quote(login),
        ),
        AccountIdentityKey::VerifiedEmail { email } => {
            format!("{{\"kind\":\"verified_email\",\"email\":{}}}", quote(email))
        }
        AccountIdentityKey::OperatorHandle { handle } => {
            format!(
                "{{\"kind\":\"operator_handle\",\"handle\":{}}}",
                quote(handle)
            )
        }
    }
}

fn render_account_summary_json(
    account: &AccountSnapshot,
    repo_ids: &[String],
    now_secs: u64,
) -> String {
    let mut repos_json = String::from("[");
    for (idx, repo) in repo_ids.iter().enumerate() {
        if idx > 0 {
            repos_json.push(',');
        }
        repos_json.push_str(&quote(repo));
    }
    repos_json.push(']');
    let active_sessions = account
        .sessions
        .values()
        .filter(|s| s.is_active_at(now_secs))
        .count();
    let del_date_json = account
        .lifecycle
        .deletion_date()
        .map_or_else(|| "null".to_owned(), |ts| ts.to_string());
    format!(
        "{{\"number\":{},\"version\":{},\"principal_id\":{},\"kind\":{},\"state\":{},\"writes_permitted\":{},\"deletion_date\":{},\"identity\":{},\"sessions\":{},\"active_sessions\":{},\"ssh_keys\":{},\"repositories\":{}}}",
        account.number.get(),
        account.version.get(),
        quote(&account.principal.to_string()),
        quote(account.kind.as_str()),
        quote(account.lifecycle.as_str()),
        account.lifecycle.permits_writes(),
        del_date_json,
        render_identity_json(&account.identity),
        account.sessions.len(),
        active_sessions,
        account.active_ssh_key_count(),
        repos_json,
    )
}

fn emit_outcome(tx: TxId, outcome: &TerminalOutcome) -> Result<u8, String> {
    let mut out = std::io::stdout().lock();
    write_terminal_receipt(&mut out, "account_command", tx, outcome)?;
    Ok(match outcome.outcome {
        DecisionOutcome::Committed { .. } => 0,
        DecisionOutcome::Refused { .. } => 3,
    })
}

fn run_create(args: &[String]) -> Result<u8, String> {
    let common = parse_common(
        args,
        &[
            "--number",
            "--account-principal",
            "--kind",
            "--external-provider",
            "--external-id",
            "--login",
            "--email",
            "--handle",
        ],
    )?;
    let session = operator_session(&common)?;
    let number = parse_account_number(&common, "--number")?;
    let account_principal = match common.flags.get("--account-principal") {
        Some(hex) => PrincipalId::from_hex(hex).map_err(|_| "invalid --account-principal")?,
        None => random_nonzero_principal(),
    };
    let kind = match common.flags.get("--kind").map(String::as_str) {
        None => AccountKind::Human,
        Some(raw) => AccountKind::parse(raw)
            .ok_or_else(|| format!("invalid --kind {raw:?}; expected human or organisation"))?,
    };
    let has_external = common.flags.contains_key("--external-provider")
        || common.flags.contains_key("--external-id")
        || common.flags.contains_key("--login");
    let has_email = common.flags.contains_key("--email");
    let has_handle = common.flags.contains_key("--handle");
    let selected_modes =
        usize::from(has_external) + usize::from(has_email) + usize::from(has_handle);
    if selected_modes != 1 {
        return Err(
            "specify exactly one identity key: (--external-provider + --external-id + --login), --email, or --handle"
                .into(),
        );
    }
    let identity = if has_external {
        AccountIdentityKey::ExternalNumericId {
            provider: req(&common, "--external-provider")?.to_owned(),
            external_id: parse_u64(req(&common, "--external-id")?, "--external-id")?,
            login: req(&common, "--login")?.to_owned(),
        }
    } else if has_email {
        AccountIdentityKey::VerifiedEmail {
            email: req(&common, "--email")?.to_ascii_lowercase(),
        }
    } else {
        AccountIdentityKey::OperatorHandle {
            handle: req(&common, "--handle")?.to_owned(),
        }
    };
    identity
        .validate()
        .map_err(|err| format!("invalid account identity key: {err:?}"))?;

    let command = AccountCommand {
        number,
        expected_version: ExpectedVersion::NewStream,
        action: AccountAction::Create {
            principal: account_principal,
            kind,
            identity: identity.clone(),
        },
    };
    let node = open_serving(&common)?;
    let request = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.admit_account_durable_in(
        &request,
        &session,
        &command,
        AdmissionLimits::default(),
    ));
    drop(request);
    let _ = node.shutdown();
    let (tx, outcome) = res.map_err(|e| e.to_string())?;
    let mut out = std::io::stdout().lock();
    let committed = matches!(outcome.outcome, DecisionOutcome::Committed { .. });
    writeln!(
        out,
        "{{\"type\":\"account_created\",\"schema_version\":1,\"committed\":{},\"number\":{},\"principal_id\":{},\"kind\":{},\"identity\":{},\"tx_id\":{}}}",
        committed,
        number.get(),
        quote(&account_principal.to_string()),
        quote(kind.as_str()),
        render_identity_json(&identity),
        quote(&tx.to_string()),
    )
    .map_err(|e| e.to_string())?;
    Ok(if committed { 0 } else { 3 })
}

fn run_show(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &["--number"])?;
    if !common.trusted_local {
        return Err("fg account show requires --trusted-local".into());
    }
    let now_secs = now_epoch_secs()?;
    let node = open_serving(&common)?;
    let request = fgit_cli::command_request_context(&node);
    let all_ownerships = node
        .runtime()
        .block_on(node.read_all_repository_ownerships_in(&request))
        .map_err(|e| e.to_string())?;
    if let Some(raw_num) = common.flags.get("--number") {
        let number = AccountNumber::try_new(parse_u64(raw_num, "--number")?)
            .ok_or_else(|| "--number must be >= 1".to_owned())?;
        let found = node
            .runtime()
            .block_on(node.read_account_in(&request, number))
            .map_err(|e| e.to_string())?;
        drop(request);
        let _ = node.shutdown();
        match found {
            Some(account) => {
                let repos: Vec<String> = all_ownerships
                    .iter()
                    .filter(|o| o.owner_account == account.number)
                    .map(|o| o.repository_id.to_string())
                    .collect();
                println!(
                    "{{\"type\":\"account\",\"schema_version\":1,\"account\":{}}}",
                    render_account_summary_json(&account, &repos, now_secs)
                );
                Ok(0)
            }
            None => print_account_refusal(
                "account_show",
                &AccountOperationRefusal::UnknownAccount(number),
            ),
        }
    } else {
        let accounts = node
            .runtime()
            .block_on(node.read_accounts_in(&request))
            .map_err(|e| e.to_string())?;
        drop(request);
        let _ = node.shutdown();
        let mut items = String::from("[");
        for (idx, account) in accounts.iter().enumerate() {
            if idx > 0 {
                items.push(',');
            }
            let repos: Vec<String> = all_ownerships
                .iter()
                .filter(|o| o.owner_account == account.number)
                .map(|o| o.repository_id.to_string())
                .collect();
            items.push_str(&render_account_summary_json(account, &repos, now_secs));
        }
        items.push(']');
        println!("{{\"type\":\"account_list\",\"schema_version\":1,\"accounts\":{items}}}");
        Ok(0)
    }
}

fn run_update_attribution(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &["--number", "--login"])?;
    let session = operator_session(&common)?;
    let number = parse_account_number(&common, "--number")?;
    let login = req(&common, "--login")?.to_owned();
    let node = open_serving(&common)?;
    let request = fgit_cli::command_request_context(&node);
    let existing = node
        .runtime()
        .block_on(node.read_account_in(&request, number))
        .map_err(|e| e.to_string())?;
    let Some(account) = existing else {
        drop(request);
        let _ = node.shutdown();
        return print_account_refusal(
            "account_update_attribution",
            &AccountOperationRefusal::UnknownAccount(number),
        );
    };
    let command = AccountCommand {
        number,
        expected_version: ExpectedVersion::Exactly(account.version),
        action: AccountAction::UpdateAttribution { login },
    };
    let res = node.runtime().block_on(node.admit_account_durable_in(
        &request,
        &session,
        &command,
        AdmissionLimits::default(),
    ));
    drop(request);
    let _ = node.shutdown();
    let (tx, outcome) = res.map_err(|e| e.to_string())?;
    emit_outcome(tx, &outcome)
}

fn run_session(args: &[String]) -> Result<u8, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(ACCOUNT_USAGE.to_owned());
    };
    match sub {
        "start" => {
            let common = parse_common(
                &args[1..],
                &[
                    "--account",
                    "--ttl-secs",
                    "--strength",
                    "--issued-at",
                    "--label",
                ],
            )?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let ttl_secs = match common.flags.get("--ttl-secs") {
                Some(raw) => parse_u64(raw, "--ttl-secs")?,
                None => 3600,
            };
            if ttl_secs == 0 || ttl_secs > MAX_ACCOUNT_SESSION_LIFETIME_SECONDS {
                return Err(format!(
                    "--ttl-secs must be in 1..={MAX_ACCOUNT_SESSION_LIFETIME_SECONDS}"
                ));
            }
            let strength = match common.flags.get("--strength").map(String::as_str) {
                None | Some("single-factor") => AuthenticationStrength::SingleFactor,
                Some("deploy-key") => AuthenticationStrength::DeployKey,
                Some("token") => AuthenticationStrength::Token,
                Some("multi-factor") => AuthenticationStrength::MultiFactor,
                Some(other) => return Err(format!("invalid --strength {other:?}")),
            };
            let issued_at = match common.flags.get("--issued-at") {
                Some(raw) => parse_u64(raw, "--issued-at")?,
                None => now_epoch_secs()?,
            };
            let expires_at = issued_at
                .checked_add(ttl_secs)
                .ok_or_else(|| "session expires_at overflow".to_owned())?;
            let label = common
                .flags
                .get("--label")
                .cloned()
                .unwrap_or_else(|| "operator-session".to_owned());

            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let existing = node
                .runtime()
                .block_on(node.read_account_in(&request, account_num))
                .map_err(|e| e.to_string())?;
            let Some(account) = existing else {
                drop(request);
                let _ = node.shutdown();
                return print_account_refusal(
                    "account_session_start",
                    &AccountOperationRefusal::UnknownAccount(account_num),
                );
            };
            let session_id = account
                .next_session_id()
                .ok_or_else(|| "session ID space exhausted".to_owned())?;
            let raw_secret = generate_account_session_token();
            let token_sha256 = sha256_digest(raw_secret.as_bytes());
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::StartSession {
                    session_id,
                    token_sha256,
                    strength_tag: strength.tag(),
                    issued_at,
                    expires_at,
                    label: label,
                },
            };
            let res = node.runtime().block_on(node.admit_account_durable_in(
                &request,
                &session,
                &command,
                AdmissionLimits::default(),
            ));
            drop(request);
            let _ = node.shutdown();
            let (tx, outcome) = res.map_err(|e| e.to_string())?;
            let committed = matches!(outcome.outcome, DecisionOutcome::Committed { .. });
            let token_json = if committed {
                quote(&raw_secret)
            } else {
                "null".to_owned()
            };
            println!(
                "{{\"type\":\"account_session_started\",\"schema_version\":1,\"committed\":{},\"account_number\":{},\"principal_id\":{},\"session_id\":{},\"token\":{},\"token_sha256\":{},\"issued_at\":{},\"expires_at\":{},\"tx_id\":{}}}",
                committed,
                account.number.get(),
                quote(&account.principal.to_string()),
                session_id,
                token_json,
                quote(&hex_bytes(&token_sha256)),
                issued_at,
                expires_at,
                quote(&tx.to_string()),
            );
            Ok(if committed { 0 } else { 3 })
        }
        "end" => {
            let common = parse_common(&args[1..], &["--account", "--session-id", "--reason"])?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let session_id = parse_u64(req(&common, "--session-id")?, "--session-id")?;
            let reason = common.flags.get("--reason").cloned().unwrap_or_default();
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let Some(account) = node
                .runtime()
                .block_on(node.read_account_in(&request, account_num))
                .map_err(|e| e.to_string())?
            else {
                drop(request);
                let _ = node.shutdown();
                return print_account_refusal(
                    "account_session_end",
                    &AccountOperationRefusal::UnknownAccount(account_num),
                );
            };
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::EndSession { session_id, reason },
            };
            let res = node.runtime().block_on(node.admit_account_durable_in(
                &request,
                &session,
                &command,
                AdmissionLimits::default(),
            ));
            drop(request);
            let _ = node.shutdown();
            let (tx, outcome) = res.map_err(|e| e.to_string())?;
            emit_outcome(tx, &outcome)
        }
        "end-all" => {
            let common = parse_common(&args[1..], &["--account", "--reason"])?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let reason = common.flags.get("--reason").cloned().unwrap_or_default();
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let Some(account) = node
                .runtime()
                .block_on(node.read_account_in(&request, account_num))
                .map_err(|e| e.to_string())?
            else {
                drop(request);
                let _ = node.shutdown();
                return print_account_refusal(
                    "account_session_end_all",
                    &AccountOperationRefusal::UnknownAccount(account_num),
                );
            };
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::EndAllSessions { reason },
            };
            let res = node.runtime().block_on(node.admit_account_durable_in(
                &request,
                &session,
                &command,
                AdmissionLimits::default(),
            ));
            drop(request);
            let _ = node.shutdown();
            let (tx, outcome) = res.map_err(|e| e.to_string())?;
            emit_outcome(tx, &outcome)
        }
        other => Err(format!(
            "unknown account session subcommand {other:?}\n{ACCOUNT_USAGE}"
        )),
    }
}

fn run_token(args: &[String]) -> Result<u8, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(ACCOUNT_USAGE.to_owned());
    };
    match sub {
        "create" => {
            let common = parse_common(
                &args[1..],
                &[
                    "--account",
                    "--scopes",
                    "--number",
                    "--ref-scope",
                    "--expires-at",
                    "--label",
                ],
            )?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let explicit_number = match common.flags.get("--number") {
                Some(raw) => Some(
                    PrincipalTokenNumber::try_new(parse_u64(raw, "--number")?)
                        .ok_or_else(|| "--number must be >= 1".to_owned())?,
                ),
                None => None,
            };
            let scopes: Vec<String> = req(&common, "--scopes")?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if scopes.is_empty() {
                return Err("--scopes must name at least one scope".into());
            }
            for scope in &scopes {
                if !KNOWN_TOKEN_SCOPES.contains(&scope.as_str()) {
                    return Err(format!("unknown token scope {scope:?}"));
                }
            }
            let ref_scope = common.flags.get("--ref-scope").cloned().unwrap_or_default();
            let expires_at = match common.flags.get("--expires-at") {
                Some(raw) => Some(parse_u64(raw, "--expires-at")?),
                None => None,
            };
            let label = common
                .flags
                .get("--label")
                .cloned()
                .unwrap_or_else(|| "account-pat".to_owned());
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node.runtime().block_on(node.create_account_token_in(
                &request,
                &session,
                CreateAccountTokenRequest {
                    account_number: account_num,
                    explicit_number,
                    scopes,
                    ref_scope_spec: ref_scope,
                    expires_at,
                    label,
                },
                AdmissionLimits::default(),
            ));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok(issued) => {
                    let committed =
                        matches!(issued.outcome.outcome, DecisionOutcome::Committed { .. });
                    let token_json = if committed {
                        quote(&issued.raw_token)
                    } else {
                        "null".to_owned()
                    };
                    println!(
                        "{{\"type\":\"account_token_created\",\"schema_version\":1,\"committed\":{},\"account_number\":{},\"number\":{},\"token\":{},\"token_sha256\":{},\"tx_id\":{}}}",
                        committed,
                        account_num.get(),
                        issued.number.get(),
                        token_json,
                        quote(&hex_bytes(&issued.token_sha256)),
                        quote(&issued.tx_id.to_string()),
                    );
                    Ok(if committed { 0 } else { 3 })
                }
                Err(refusal) => print_account_refusal("account_token_create", &refusal),
            }
        }
        "list" => {
            let common = parse_common(&args[1..], &["--account"])?;
            if !common.trusted_local {
                return Err("fg account token list requires --trusted-local".into());
            }
            let account_num = parse_account_number(&common, "--account")?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node
                .runtime()
                .block_on(node.list_account_tokens_in(&request, account_num));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok(tokens) => {
                    let mut items = String::from("[");
                    for (idx, tok) in tokens.iter().enumerate() {
                        if idx > 0 {
                            items.push(',');
                        }
                        let state = match tok.state {
                            PrincipalTokenState::Active => "active",
                            PrincipalTokenState::Revoked => "revoked",
                        };
                        let _ = write!(
                            items,
                            "{{\"number\":{},\"version\":{},\"state\":{},\"scopes\":[{}],\"label\":{}}}",
                            tok.number.get(),
                            tok.version.get(),
                            quote(state),
                            tok.scopes
                                .iter()
                                .map(|s| quote(s))
                                .collect::<Vec<_>>()
                                .join(","),
                            quote(&tok.label),
                        );
                    }
                    items.push(']');
                    println!(
                        "{{\"type\":\"account_token_list\",\"schema_version\":1,\"account_number\":{},\"tokens\":{items}}}",
                        account_num.get()
                    );
                    Ok(0)
                }
                Err(refusal) => print_account_refusal("account_token_list", &refusal),
            }
        }
        "revoke" => {
            let common = parse_common(&args[1..], &["--account", "--number", "--reason"])?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let token_num =
                PrincipalTokenNumber::try_new(parse_u64(req(&common, "--number")?, "--number")?)
                    .ok_or_else(|| "--number must be >= 1".to_owned())?;
            let reason = common.flags.get("--reason").cloned().unwrap_or_default();
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node.runtime().block_on(node.revoke_account_token_in(
                &request,
                &session,
                account_num,
                token_num,
                None,
                reason,
                AdmissionLimits::default(),
            ));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok((tx, outcome)) => emit_outcome(tx, &outcome),
                Err(refusal) => print_account_refusal("account_token_revoke", &refusal),
            }
        }
        other => Err(format!(
            "unknown account token subcommand {other:?}\n{ACCOUNT_USAGE}"
        )),
    }
}

fn run_ssh_key(args: &[String]) -> Result<u8, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(ACCOUNT_USAGE.to_owned());
    };
    match sub {
        "add" => {
            let common = parse_common(&args[1..], &["--account", "--public-key", "--label"])?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let public_key = parse_ed25519_key(req(&common, "--public-key")?)?;
            let label = req(&common, "--label")?.to_owned();
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let all_accounts = node
                .runtime()
                .block_on(node.read_accounts_in(&request))
                .map_err(|e| e.to_string())?;
            if all_accounts
                .iter()
                .any(|acc| acc.ssh_keys.values().any(|k| k.public_key == public_key))
            {
                drop(request);
                let _ = node.shutdown();
                return print_account_refusal(
                    "account_ssh_key_add",
                    &AccountOperationRefusal::DuplicateSshKey,
                );
            }
            let Some(account) = all_accounts.into_iter().find(|a| a.number == account_num) else {
                drop(request);
                let _ = node.shutdown();
                return print_account_refusal(
                    "account_ssh_key_add",
                    &AccountOperationRefusal::UnknownAccount(account_num),
                );
            };
            let key_id = account
                .next_ssh_key_id()
                .ok_or_else(|| "SSH key IDs exhausted".to_owned())?;
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::AddSshKey {
                    key_id,
                    public_key,
                    label: label.clone(),
                },
            };
            let res = node.runtime().block_on(node.admit_account_durable_in(
                &request,
                &session,
                &command,
                AdmissionLimits::default(),
            ));
            drop(request);
            let _ = node.shutdown();
            let (tx, outcome) = res.map_err(|e| e.to_string())?;
            let committed = matches!(outcome.outcome, DecisionOutcome::Committed { .. });
            println!(
                "{{\"type\":\"account_ssh_key_added\",\"schema_version\":1,\"committed\":{},\"account_number\":{},\"key_id\":{},\"public_key\":{},\"label\":{},\"tx_id\":{}}}",
                committed,
                account.number.get(),
                key_id,
                quote(&hex_bytes(&public_key)),
                quote(&label),
                quote(&tx.to_string()),
            );
            Ok(if committed { 0 } else { 3 })
        }
        "list" => {
            let common = parse_common(&args[1..], &["--account"])?;
            if !common.trusted_local {
                return Err("fg account ssh-key list requires --trusted-local".into());
            }
            let account_num = parse_account_number(&common, "--account")?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let found = node
                .runtime()
                .block_on(node.read_account_in(&request, account_num))
                .map_err(|e| e.to_string())?;
            drop(request);
            let _ = node.shutdown();
            let Some(account) = found else {
                return print_account_refusal(
                    "account_ssh_key_list",
                    &AccountOperationRefusal::UnknownAccount(account_num),
                );
            };
            let mut items = String::from("[");
            for (idx, key) in account.ssh_keys.values().enumerate() {
                if idx > 0 {
                    items.push(',');
                }
                let _ = write!(
                    items,
                    "{{\"key_id\":{},\"public_key\":{},\"label\":{},\"active\":{}}}",
                    key.key_id,
                    quote(&hex_bytes(&key.public_key)),
                    quote(&key.label),
                    key.is_active(),
                );
            }
            items.push(']');
            println!(
                "{{\"type\":\"account_ssh_key_list\",\"schema_version\":1,\"account_number\":{},\"ssh_keys\":{items}}}",
                account.number.get()
            );
            Ok(0)
        }
        "remove" => {
            let common = parse_common(&args[1..], &["--account", "--key-id", "--reason"])?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let key_id = parse_u64(req(&common, "--key-id")?, "--key-id")?;
            let reason = common.flags.get("--reason").cloned().unwrap_or_default();
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let Some(account) = node
                .runtime()
                .block_on(node.read_account_in(&request, account_num))
                .map_err(|e| e.to_string())?
            else {
                drop(request);
                let _ = node.shutdown();
                return print_account_refusal(
                    "account_ssh_key_remove",
                    &AccountOperationRefusal::UnknownAccount(account_num),
                );
            };
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::RemoveSshKey { key_id, reason },
            };
            let res = node.runtime().block_on(node.admit_account_durable_in(
                &request,
                &session,
                &command,
                AdmissionLimits::default(),
            ));
            drop(request);
            let _ = node.shutdown();
            let (tx, outcome) = res.map_err(|e| e.to_string())?;
            emit_outcome(tx, &outcome)
        }
        other => Err(format!(
            "unknown account ssh-key subcommand {other:?}\n{ACCOUNT_USAGE}"
        )),
    }
}

fn run_agent_credential(args: &[String]) -> Result<u8, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(ACCOUNT_USAGE.to_owned());
    };
    match sub {
        "create" => {
            let common = parse_common(
                &args[1..],
                &[
                    "--account",
                    "--agent",
                    "--operations",
                    "--ttl-secs",
                    "--issued-at",
                    "--expires-at",
                ],
            )?;
            if !common.trusted_local {
                return Err("fg account agent-credential create requires --trusted-local".into());
            }
            let account_num = parse_account_number(&common, "--account")?;
            let agent =
                PrincipalId::from_hex(req(&common, "--agent")?).map_err(|_| "invalid --agent")?;
            let operations = parse_agent_operations(req(&common, "--operations")?)?;
            let idem = IdempotencyKey::new(req(&common, "--idempotency-key")?.as_bytes().to_vec())
                .map_err(|_| "invalid --idempotency-key")?;
            let explicit_principal = common
                .flags
                .get("--principal")
                .map(|raw| PrincipalId::from_hex(raw).map_err(|_| "invalid --principal"))
                .transpose()?;
            let issued_at = match common.flags.get("--issued-at") {
                Some(raw) => parse_u64(raw, "--issued-at")?,
                None => now_epoch_secs()?,
            };
            let expires_at = match (
                common.flags.get("--expires-at"),
                common.flags.get("--ttl-secs"),
            ) {
                (Some(exp), None) => parse_u64(exp, "--expires-at")?,
                (None, Some(ttl)) => issued_at
                    .checked_add(parse_u64(ttl, "--ttl-secs")?)
                    .ok_or_else(|| "expires_at overflow".to_owned())?,
                (None, None) => issued_at.saturating_add(MAX_LIFETIME_SECONDS),
                (Some(_), Some(_)) => {
                    return Err("specify at most one of --ttl-secs or --expires-at".into());
                }
            };
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let account = node
                .runtime()
                .block_on(node.read_account_in(&request, account_num))
                .map_err(|e| e.to_string())?;
            let Some(account) = account else {
                drop(request);
                let _ = node.shutdown();
                return print_account_refusal(
                    "account_agent_credential_create",
                    &AccountOperationRefusal::UnknownAccount(account_num),
                );
            };
            let sponsor_actor = explicit_principal.unwrap_or(account.principal);
            let session = LoopbackReceiveSession::authenticated(sponsor_actor, idem);
            let res = node
                .runtime()
                .block_on(node.create_account_agent_credential_in(
                    &request,
                    &session,
                    CreateAccountAgentCredentialRequest {
                        account_number: account_num,
                        agent_principal: agent,
                        issued_at,
                        expires_at,
                        operations,
                        source_scope: None,
                    },
                    AdmissionLimits::default(),
                ));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok(issued) => {
                    let committed =
                        matches!(issued.outcome.outcome, DecisionOutcome::Committed { .. });
                    let token_json = if committed {
                        quote(&issued.raw_token)
                    } else {
                        "null".to_owned()
                    };
                    println!(
                        "{{\"type\":\"account_agent_credential_created\",\"schema_version\":1,\"committed\":{},\"account_number\":{},\"credential_id\":{},\"token\":{},\"issued_at\":{},\"expires_at\":{},\"tx_id\":{}}}",
                        committed,
                        account_num.get(),
                        quote(&issued.credential_id.to_string()),
                        token_json,
                        issued_at,
                        expires_at,
                        quote(&issued.tx_id.to_string()),
                    );
                    Ok(if committed { 0 } else { 3 })
                }
                Err(refusal) => print_account_refusal("account_agent_credential_create", &refusal),
            }
        }
        "list" => {
            let common = parse_common(&args[1..], &["--account"])?;
            if !common.trusted_local {
                return Err("fg account agent-credential list requires --trusted-local".into());
            }
            let account_num = parse_account_number(&common, "--account")?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node
                .runtime()
                .block_on(node.list_account_agent_credentials_in(&request, account_num));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok(creds) => {
                    let mut items = String::from("[");
                    for (idx, cred) in creds.iter().enumerate() {
                        if idx > 0 {
                            items.push(',');
                        }
                        let _ = write!(
                            items,
                            "{{\"credential_id\":{},\"agent\":{},\"sponsor\":{},\"issued_at\":{},\"expires_at\":{},\"revoked\":{}}}",
                            quote(&cred.id.to_string()),
                            quote(&cred.grant.agent.to_string()),
                            quote(&cred.grant.sponsor.to_string()),
                            cred.grant.issued_at,
                            cred.grant.expires_at,
                            cred.revoked,
                        );
                    }
                    items.push(']');
                    println!(
                        "{{\"type\":\"account_agent_credential_list\",\"schema_version\":1,\"account_number\":{},\"credentials\":{items}}}",
                        account_num.get()
                    );
                    Ok(0)
                }
                Err(refusal) => print_account_refusal("account_agent_credential_list", &refusal),
            }
        }
        "revoke" => {
            let common = parse_common(&args[1..], &["--account", "--credential-id"])?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let id_bytes = parse_hex_32(req(&common, "--credential-id")?, "--credential-id")?;
            let credential_id = AgentCredentialId::try_new(id_bytes)
                .ok_or_else(|| "invalid zero --credential-id".to_owned())?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node
                .runtime()
                .block_on(node.revoke_account_agent_credential_in(
                    &request,
                    &session,
                    account_num,
                    credential_id,
                    AdmissionLimits::default(),
                ));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok((tx, outcome)) => emit_outcome(tx, &outcome),
                Err(refusal) => print_account_refusal("account_agent_credential_revoke", &refusal),
            }
        }
        other => Err(format!(
            "unknown account agent-credential subcommand {other:?}\n{ACCOUNT_USAGE}"
        )),
    }
}

fn run_repo(args: &[String]) -> Result<u8, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(ACCOUNT_USAGE.to_owned());
    };
    match sub {
        "assign" => {
            let common = parse_common(&args[1..], &["--account", "--repo-id", "--route"])?;
            let session = operator_session(&common)?;
            let account_num = parse_account_number(&common, "--account")?;
            let repo_id = RepositoryId::from_hex(req(&common, "--repo-id")?)
                .map_err(|_| "invalid --repo-id")?;
            let route = common.flags.get("--route").cloned().unwrap_or_default();
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node.runtime().block_on(node.assign_repository_owner_in(
                &request,
                &session,
                repo_id,
                account_num,
                route.clone(),
                AdmissionLimits::default(),
            ));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok((tx, outcome)) => {
                    let committed = matches!(outcome.outcome, DecisionOutcome::Committed { .. });
                    println!(
                        "{{\"type\":\"account_repo_assigned\",\"schema_version\":1,\"committed\":{},\"account_number\":{},\"repository_id\":{},\"route\":{},\"tx_id\":{}}}",
                        committed,
                        account_num.get(),
                        quote(&repo_id.to_string()),
                        quote(&route),
                        quote(&tx.to_string()),
                    );
                    Ok(if committed { 0 } else { 3 })
                }
                Err(refusal) => print_account_refusal("account_repo_assign", &refusal),
            }
        }
        "list" => {
            let common = parse_common(&args[1..], &["--account"])?;
            if !common.trusted_local {
                return Err("fg account repo list requires --trusted-local".into());
            }
            let account_num = parse_account_number(&common, "--account")?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node
                .runtime()
                .block_on(node.list_account_repositories_in(&request, account_num));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok(repos) => {
                    let mut items = String::from("[");
                    for (idx, repo) in repos.iter().enumerate() {
                        if idx > 0 {
                            items.push(',');
                        }
                        let _ = write!(
                            items,
                            "{{\"repository_id\":{},\"owner_account\":{},\"owner_principal\":{},\"route\":{}}}",
                            quote(&repo.repository_id.to_string()),
                            repo.owner_account.get(),
                            quote(&repo.owner_principal.to_string()),
                            quote(&repo.route),
                        );
                    }
                    items.push(']');
                    println!(
                        "{{\"type\":\"account_repo_list\",\"schema_version\":1,\"account_number\":{},\"repositories\":{items}}}",
                        account_num.get()
                    );
                    Ok(0)
                }
                Err(refusal) => print_account_refusal("account_repo_list", &refusal),
            }
        }
        "set-visibility" => {
            let common = parse_common(
                &args[1..],
                &["--repo-id", "--visibility", "--expected-version"],
            )?;
            let session = operator_session(&common)?;
            let repo_id = RepositoryId::from_hex(req(&common, "--repo-id")?)
                .map_err(|_| "invalid --repo-id")?;
            let visibility = RepositoryVisibility::parse(req(&common, "--visibility")?)
                .ok_or_else(|| "invalid --visibility (expected private or public)".to_owned())?;
            let expected_version = parse_optional_aggregate_version(&common)?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node.runtime().block_on(node.set_repository_visibility_in(
                &request,
                &session,
                repo_id,
                visibility,
                expected_version,
                AdmissionLimits::default(),
            ));
            let after = if res.is_ok() {
                node.runtime()
                    .block_on(node.read_repository_access_in(&request, repo_id))
                    .ok()
                    .flatten()
            } else {
                None
            };
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok((tx, outcome)) => {
                    let committed = matches!(outcome.outcome, DecisionOutcome::Committed { .. });
                    let version = after.as_ref().map_or(0, |s| s.version.get());
                    println!(
                        "{{\"type\":\"account_repo_visibility_set\",\"schema_version\":1,\"committed\":{},\"repository_id\":{},\"visibility\":{},\"version\":{},\"tx_id\":{}}}",
                        committed,
                        quote(&repo_id.to_string()),
                        quote(visibility.as_str()),
                        version,
                        quote(&tx.to_string()),
                    );
                    Ok(if committed { 0 } else { 3 })
                }
                Err(refusal) => Ok(print_access_refusal(
                    "account_repo_set_visibility",
                    &refusal,
                )),
            }
        }
        "visibility" => {
            let common = parse_common(&args[1..], &["--repo-id"])?;
            if !common.trusted_local {
                return Err("fg account repo visibility requires --trusted-local".into());
            }
            let repo_id = RepositoryId::from_hex(req(&common, "--repo-id")?)
                .map_err(|_| "invalid --repo-id")?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node
                .runtime()
                .block_on(node.read_repository_access_context_in(&request, repo_id));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok((ownership, access)) => {
                    let eff = effective_visibility(ownership.as_ref(), access.as_ref());
                    let (controlled, vis_str, version) = match eff {
                        Some(vis) => (
                            true,
                            vis.as_str(),
                            access.as_ref().map_or(0, |s| s.version.get()),
                        ),
                        None => (false, "uncontrolled", 0),
                    };
                    println!(
                        "{{\"type\":\"account_repo_visibility\",\"schema_version\":1,\"repository_id\":{},\"visibility\":{},\"version\":{version},\"controlled\":{controlled}}}",
                        quote(&repo_id.to_string()),
                        quote(vis_str),
                    );
                    Ok(0)
                }
                Err(err) => Err(err.to_string()),
            }
        }
        "grant-collaborator" => {
            let common = parse_common(
                &args[1..],
                &[
                    "--repo-id",
                    "--account",
                    "--permission",
                    "--expected-version",
                ],
            )?;
            let session = operator_session(&common)?;
            let repo_id = RepositoryId::from_hex(req(&common, "--repo-id")?)
                .map_err(|_| "invalid --repo-id")?;
            let account_num = parse_account_number(&common, "--account")?;
            let permission = CollaboratorPermission::parse(req(&common, "--permission")?)
                .ok_or_else(|| "invalid --permission (expected read or write)".to_owned())?;
            let expected_version = parse_optional_aggregate_version(&common)?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node
                .runtime()
                .block_on(node.grant_repository_collaborator_in(
                    &request,
                    &session,
                    repo_id,
                    account_num,
                    permission,
                    expected_version,
                    AdmissionLimits::default(),
                ));
            let after = if res.is_ok() {
                node.runtime()
                    .block_on(node.read_repository_access_in(&request, repo_id))
                    .ok()
                    .flatten()
            } else {
                None
            };
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok((tx, outcome)) => {
                    let committed = matches!(outcome.outcome, DecisionOutcome::Committed { .. });
                    let version = after.as_ref().map_or(0, |s| s.version.get());
                    println!(
                        "{{\"type\":\"account_repo_collaborator_granted\",\"schema_version\":1,\"committed\":{},\"repository_id\":{},\"account_number\":{},\"permission\":{},\"version\":{},\"tx_id\":{}}}",
                        committed,
                        quote(&repo_id.to_string()),
                        account_num.get(),
                        quote(permission.as_str()),
                        version,
                        quote(&tx.to_string()),
                    );
                    Ok(if committed { 0 } else { 3 })
                }
                Err(refusal) => Ok(print_access_refusal(
                    "account_repo_grant_collaborator",
                    &refusal,
                )),
            }
        }
        "revoke-collaborator" => {
            let common = parse_common(
                &args[1..],
                &["--repo-id", "--account", "--expected-version"],
            )?;
            let session = operator_session(&common)?;
            let repo_id = RepositoryId::from_hex(req(&common, "--repo-id")?)
                .map_err(|_| "invalid --repo-id")?;
            let account_num = parse_account_number(&common, "--account")?;
            let expected_version = parse_optional_aggregate_version(&common)?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node
                .runtime()
                .block_on(node.revoke_repository_collaborator_in(
                    &request,
                    &session,
                    repo_id,
                    account_num,
                    expected_version,
                    AdmissionLimits::default(),
                ));
            let after = if res.is_ok() {
                node.runtime()
                    .block_on(node.read_repository_access_in(&request, repo_id))
                    .ok()
                    .flatten()
            } else {
                None
            };
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok((tx, outcome)) => {
                    let committed = matches!(outcome.outcome, DecisionOutcome::Committed { .. });
                    let version = after.as_ref().map_or(0, |s| s.version.get());
                    println!(
                        "{{\"type\":\"account_repo_collaborator_revoked\",\"schema_version\":1,\"committed\":{},\"repository_id\":{},\"account_number\":{},\"version\":{},\"tx_id\":{}}}",
                        committed,
                        quote(&repo_id.to_string()),
                        account_num.get(),
                        version,
                        quote(&tx.to_string()),
                    );
                    Ok(if committed { 0 } else { 3 })
                }
                Err(refusal) => Ok(print_access_refusal(
                    "account_repo_revoke_collaborator",
                    &refusal,
                )),
            }
        }
        "list-collaborators" => {
            let common = parse_common(&args[1..], &["--repo-id"])?;
            if !common.trusted_local {
                return Err("fg account repo list-collaborators requires --trusted-local".into());
            }
            let repo_id = RepositoryId::from_hex(req(&common, "--repo-id")?)
                .map_err(|_| "invalid --repo-id")?;
            let node = open_serving(&common)?;
            let request = fgit_cli::command_request_context(&node);
            let res = node
                .runtime()
                .block_on(node.read_repository_access_context_in(&request, repo_id));
            drop(request);
            let _ = node.shutdown();
            match res {
                Ok((ownership, access)) => {
                    let eff = effective_visibility(ownership.as_ref(), access.as_ref());
                    let vis_str = eff.map_or("uncontrolled", RepositoryVisibility::as_str);
                    let version = access.as_ref().map_or(0, |s| s.version.get());
                    let mut items = String::from("[");
                    if let Some(snap) = &access {
                        for (idx, grant) in snap.collaborators.values().enumerate() {
                            if idx > 0 {
                                items.push(',');
                            }
                            let _ = write!(
                                items,
                                "{{\"account_number\":{},\"principal\":{},\"permission\":{},\"granted_by\":{}}}",
                                grant.account.get(),
                                quote(&grant.principal.to_string()),
                                quote(grant.permission.as_str()),
                                quote(&grant.granted_by.to_string()),
                            );
                        }
                    }
                    items.push(']');
                    println!(
                        "{{\"type\":\"account_repo_collaborator_list\",\"schema_version\":1,\"repository_id\":{},\"visibility\":{},\"version\":{version},\"collaborators\":{items}}}",
                        quote(&repo_id.to_string()),
                        quote(vis_str),
                    );
                    Ok(0)
                }
                Err(err) => Err(err.to_string()),
            }
        }
        other => Err(format!(
            "unknown account repo subcommand {other:?}\n{ACCOUNT_USAGE}"
        )),
    }
}

fn parse_optional_aggregate_version(
    common: &CommonArgs,
) -> Result<Option<AggregateVersion>, String> {
    let Some(raw) = common.flags.get("--expected-version") else {
        return Ok(None);
    };
    let n = parse_u64(raw, "--expected-version")?;
    let v = AggregateVersion::try_new(n)
        .ok_or_else(|| "invalid --expected-version (must be >= 1)".to_owned())?;
    Ok(Some(v))
}

fn print_access_refusal(operation: &str, refusal: &RepositoryAccessRefusal) -> u8 {
    println!(
        "{{\"type\":\"account_operation_refused\",\"schema_version\":1,\"operation\":{},\"refusal_cause\":{},\"message\":{}}}",
        quote(operation),
        quote(refusal.refusal_cause()),
        quote(&refusal.to_string()),
    );
    3
}

fn run_render_credentials(args: &[String]) -> Result<u8, String> {
    let common = parse_common(
        args,
        &[
            "--target-tenant",
            "--target-repo",
            "--target-incarnation",
            "--http-credentials-out",
            "--ssh-deploy-keys-out",
        ],
    )?;
    if !common.trusted_local {
        return Err("fg account render-credentials requires --trusted-local".into());
    }
    let http_out = common
        .flags
        .get("--http-credentials-out")
        .map(PathBuf::from);
    let ssh_out = common.flags.get("--ssh-deploy-keys-out").map(PathBuf::from);
    if http_out.is_none() && ssh_out.is_none() {
        return Err(
            "supply at least one of --http-credentials-out or --ssh-deploy-keys-out".into(),
        );
    }
    let node = open_serving(&common)?;
    let target_tenant = match common.flags.get("--target-tenant") {
        Some(hex) => TenantId::from_hex(hex).map_err(|_| "invalid --target-tenant")?,
        None => node.tenant_id(),
    };
    let target_repo = match common.flags.get("--target-repo") {
        Some(hex) => RepositoryId::from_hex(hex).map_err(|_| "invalid --target-repo")?,
        None => node.repository_id(),
    };
    let target_incarnation = match common.flags.get("--target-incarnation") {
        Some(hex) => {
            RepositoryIncarnationId::from_hex(hex).map_err(|_| "invalid --target-incarnation")?
        }
        None => node.repository_incarnation_id(),
    };
    let now_secs = now_epoch_secs()?;
    let request = fgit_cli::command_request_context(&node);
    let http_sha = if let Some(path) = &http_out {
        let rendered = node
            .runtime()
            .block_on(node.render_http_credentials_v4_in(
                &request,
                target_tenant,
                target_repo,
                target_incarnation,
                now_secs,
            ))
            .map_err(|e| e.to_string())?;
        write_private_derived_file_atomic(path, rendered.as_bytes())
            .map_err(|e| format!("write HTTP credentials file: {e}"))?;
        Some(hex_bytes(&sha256_digest(rendered.as_bytes())))
    } else {
        None
    };
    let ssh_sha = if let Some(path) = &ssh_out {
        let rendered = node
            .runtime()
            .block_on(node.render_ssh_deploy_keys_v2_in(&request, target_repo))
            .map_err(|e| e.to_string())?;
        write_private_derived_file_atomic(path, rendered.as_bytes())
            .map_err(|e| format!("write SSH deploy-keys file: {e}"))?;
        Some(hex_bytes(&sha256_digest(rendered.as_bytes())))
    } else {
        None
    };
    drop(request);
    let _ = node.shutdown();
    println!(
        "{{\"type\":\"account_credentials_rendered\",\"schema_version\":1,\"http_credentials_sha256\":{},\"ssh_deploy_keys_sha256\":{}}}",
        http_sha.map_or_else(|| "null".to_owned(), |s| quote(&s)),
        ssh_sha.map_or_else(|| "null".to_owned(), |s| quote(&s)),
    );
    Ok(0)
}

fn parse_agent_operations(csv: &str) -> Result<u32, String> {
    let mut mask = 0_u32;
    for raw in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let bit = match raw {
            "issues-read" => ISSUES_READ,
            "issues-write" => ISSUES_WRITE,
            "pulls-read" => PULLS_READ,
            "pulls-write" => PULLS_WRITE,
            "discussions-read" => DISCUSSIONS_READ,
            "discussions-write" => DISCUSSIONS_WRITE,
            "outcomes-read" => OUTCOMES_READ,
            "source-read" => SOURCE_READ,
            "source-history-read" => SOURCE_HISTORY_READ,
            "source-candidates" => SOURCE_CANDIDATES,
            "milestones-read" => MILESTONES_READ,
            "milestones-write" => MILESTONES_WRITE,
            "source-publish" => SOURCE_PUBLISH,
            "source-verified-read" => SOURCE_VERIFIED_READ,
            "pulls-diff-read" => PULLS_DIFF_READ,
            "pulls-feedback-read" => PULLS_FEEDBACK_READ,
            "source-branch-create" => SOURCE_BRANCH_CREATE,
            "pulls-check-evidence-read" => PULLS_CHECK_EVIDENCE_READ,
            "releases-read" => RELEASES_READ,
            "releases-write" => RELEASES_WRITE,
            "attachments-read" => ATTACHMENTS_READ,
            "attachments-write" => ATTACHMENTS_WRITE,
            other => return Err(format!("unknown agent operation {other:?}")),
        };
        mask |= bit;
    }
    if mask == 0 {
        return Err("--operations must name at least one operation".into());
    }
    Ok(mask)
}

fn parse_hex_32(raw: &str, name: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!("{name} must be 64 lowercase hex characters"));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| format!("invalid hex in {name}"))?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| format!("invalid hex in {name}"))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn parse_ed25519_key(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_hex_32(trimmed, "--public-key");
    }
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(algo) = parts.next() else {
        return Err("empty --public-key".into());
    };
    if algo != "ssh-ed25519" {
        return Err("expected 64-hex Ed25519 key or ssh-ed25519 <base64>".into());
    }
    let b64 = parts
        .next()
        .ok_or_else(|| "missing base64 payload in ssh-ed25519 key".to_owned())?;
    let blob = decode_base64_strict(b64)?;
    const PREFIX: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
    if blob.len() != PREFIX.len() + 32 || !blob.starts_with(PREFIX) {
        return Err("malformed OpenSSH ssh-ed25519 key blob".into());
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(&blob[PREFIX.len()..]);
    Ok(key)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_strict(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > 512 || !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = (chunk_idx + 1) * 4 == bytes.len();
        let a = b64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let b = b64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_owned())?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return Err("invalid base64 padding".into());
            }
            break;
        }
        let c = b64_val(chunk[2]).ok_or_else(|| "invalid base64 character".to_owned())?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !last || (c & 0x03) != 0 {
                return Err("invalid base64 padding".into());
            }
            break;
        }
        let d = b64_val(chunk[3]).ok_or_else(|| "invalid base64 character".to_owned())?;
        out.push((c << 6) | d);
    }
    Ok(out)
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ed25519_key_accepts_hex_and_openssh_and_rejects_malformed() {
        let raw = [0x5a_u8; 32];
        let hex = hex_bytes(&raw);
        assert_eq!(parse_ed25519_key(&hex).unwrap(), raw);
        let mut blob = Vec::from(&b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"[..]);
        blob.extend_from_slice(&raw);
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in blob.as_chunks::<3>().0.iter() {
            let n =
                u32::from((chunk[0]) << 16) | u32::from((chunk[1]) << 8) | u32::from((chunk[2]));
            b64.push(char::from(alphabet[((n >> 18) & 63) as usize]));
            b64.push(char::from(alphabet[((n >> 12) & 63) as usize]));
            b64.push(char::from(alphabet[((n >> 6) & 63) as usize]));
            b64.push(char::from(alphabet[(n & 63) as usize]));
        }
        assert_eq!(
            parse_ed25519_key(&format!("ssh-ed25519 {b64} comment")).unwrap(),
            raw
        );
        assert!(parse_ed25519_key("ssh-rsa AAAAB3Nza").is_err());
        assert!(parse_ed25519_key("not-a-key").is_err());
    }

    #[test]
    fn parse_agent_operations_maps_known_and_rejects_unknown() {
        let mask = parse_agent_operations("issues-read, pulls-write").unwrap();
        assert_eq!(mask, ISSUES_READ | PULLS_WRITE);
        assert!(parse_agent_operations("").is_err());
        assert!(parse_agent_operations("protection-write").is_err());
    }
}
