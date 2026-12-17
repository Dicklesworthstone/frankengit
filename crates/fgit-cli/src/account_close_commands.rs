//! Trusted-local operator CLI commands for canonical account lifecycle state
//! transitions, close notices, and crash-resumable authenticated retention
//! deletion (`frankengit-epic-zy8q.40`):
//!
//! - `fg account set-read-only`
//! - `fg account restore-active`
//! - `fg account close`
//! - `fg account cancel-close`
//! - `fg account delete`
//!
//! Every transition and deletion emits structured NDJSON logs (when
//! `--ndjson-log <path>` is passed) containing all 12 required fields:
//! `sha`, `account_id`, `state_before`, `state_after`, `notice_recorded_at`,
//! `deletion_date`, `repository`, `bytes_reclaimed`, `marker_hits`, `outcome`,
//! `refusal_cause`, `elapsed_ms`.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_forge::aggregate::AccountNumber;
use fgit_forge::event::account::{AccountLifecycleState, DEFAULT_ACCOUNT_CLOSE_NOTICE_SECS};
use fgit_node::account_close::{
    AccountDeletionOptions, AccountDeletionRefusal, HttpCredentialRegenTarget, SshKeyRegenTarget,
    execute_account_deletion_from_storage, scan_paths_for_markers,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId,
};

use crate::publication_support::quote;

const LIFECYCLE_USAGE: &str = "\
usage: fg account set-read-only <storage-root> <tenant-id> <repository-id> --trusted-local
  --principal <admin-id> --idempotency-key <key> --account <1..>
  [--now-secs <unix-secs>] [--reason <text>] [--object-format sha1|sha256]
  [--ndjson-log <path>] [--sha <commit-sha>]
usage: fg account restore-active <storage-root> <tenant-id> <repository-id> --trusted-local
  --principal <admin-id> --idempotency-key <key> --account <1..>
  [--now-secs <unix-secs>] [--reason <text>] [--object-format sha1|sha256]
  [--ndjson-log <path>] [--sha <commit-sha>]
usage: fg account close <storage-root> <tenant-id> <repository-id> --trusted-local
  --principal <owner-or-admin-id> --idempotency-key <key> --account <1..>
  [--deletion-date <unix-secs>] [--notice-period-secs <1..31536000>]
  [--now-secs <unix-secs>] [--reason <text>] [--object-format sha1|sha256]
  [--ndjson-log <path>] [--sha <commit-sha>]
usage: fg account cancel-close <storage-root> <tenant-id> <repository-id> --trusted-local
  --principal <owner-or-admin-id> --idempotency-key <key> --account <1..>
  [--now-secs <unix-secs>] [--reason <text>] [--object-format sha1|sha256]
  [--ndjson-log <path>] [--sha <commit-sha>]
usage: fg account delete <identity-storage-root> <tenant-id> <identity-repository-id> --trusted-local
  --principal <admin-id> --idempotency-key <key> --account <1..>
  [--repo-storage-root <dir>] [--repo-storage <repo-id>=<dir>]...
  [--repo-format <repo-id>=sha1|sha256]...
  [--index-dir <dir>]... [--cache-dir <dir>]...
  [--http-credentials-target <path>:<tenant>:<repo>:<incarnation>]...
  [--ssh-deploy-keys-target <path>:<repo>]...
  [--scan-page-size <1..65536>] [--edge-log-ref <text>] [--backup-retention <text>]
  [--receipt-out <path>] [--verify-marker <text>]... [--resume]
  [--now-secs <unix-secs>] [--reason <text>] [--ndjson-log <path>] [--sha <commit-sha>]";

struct LifecycleLogRow<'a> {
    sha: &'a str,
    account_id: u64,
    state_before: &'a str,
    state_after: &'a str,
    notice_recorded_at: Option<u64>,
    deletion_date: Option<u64>,
    repository: Option<&'a str>,
    bytes_reclaimed: u64,
    marker_hits: u64,
    outcome: &'a str,
    refusal_cause: Option<&'a str>,
    elapsed_ms: u64,
}

fn append_ndjson_row(path: &Path, row: &LifecycleLogRow<'_>) -> Result<(), String> {
    let notice_json = row
        .notice_recorded_at
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    let del_json = row
        .deletion_date
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    let repo_json = row.repository.map_or_else(|| "null".to_owned(), quote);
    let refusal_json = row.refusal_cause.map_or_else(|| "null".to_owned(), quote);
    let line = format!(
        concat!(
            "{{\"sha\":{},\"account_id\":{},\"state_before\":{},\"state_after\":{},",
            "\"notice_recorded_at\":{},\"deletion_date\":{},\"repository\":{},",
            "\"bytes_reclaimed\":{},\"marker_hits\":{},\"outcome\":{},",
            "\"refusal_cause\":{},\"elapsed_ms\":{}}}\n"
        ),
        quote(row.sha),
        row.account_id,
        quote(row.state_before),
        quote(row.state_after),
        notice_json,
        del_json,
        repo_json,
        row.bytes_reclaimed,
        row.marker_hits,
        quote(row.outcome),
        refusal_json,
        row.elapsed_ms,
    );
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| format!("failed to open ndjson log {}: {err}", path.display()))?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.flush())
        .map_err(|err| format!("failed to write ndjson log {}: {err}", path.display()))
}

fn current_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock precedes UNIX_EPOCH".to_owned())
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: {raw:?}"))
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .map_err(|_| format!("invalid integer for {flag}: {raw:?}"))
}

fn parse_format(raw: &str) -> Result<GitHashAlgorithm, String> {
    match raw {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        other => Err(format!(
            "invalid --object-format {other:?} (expected sha1 or sha256)"
        )),
    }
}

fn open_identity_node(
    storage: PathBuf,
    tenant: TenantId,
    repo: RepositoryId,
    format: GitHashAlgorithm,
) -> Result<OneNode, String> {
    let mut node =
        OneNode::open_existing(NodeConfig::new(storage, tenant, repo).with_object_format(format))
            .map_err(|e| e.to_string())?;
    node.bring_into_service_at_current_head()
        .map_err(|e| e.to_string())?;
    Ok(node)
}

#[derive(Clone, Copy)]
enum TransitionKind {
    SetReadOnly,
    RestoreActive,
    Close,
    CancelClose,
}

pub fn run_set_read_only(args: &[String]) -> Result<u8, String> {
    run_lifecycle_transition(args, TransitionKind::SetReadOnly)
}

pub fn run_restore_active(args: &[String]) -> Result<u8, String> {
    run_lifecycle_transition(args, TransitionKind::RestoreActive)
}

pub fn run_close(args: &[String]) -> Result<u8, String> {
    run_lifecycle_transition(args, TransitionKind::Close)
}

pub fn run_cancel_close(args: &[String]) -> Result<u8, String> {
    run_lifecycle_transition(args, TransitionKind::CancelClose)
}

fn run_lifecycle_transition(args: &[String], kind: TransitionKind) -> Result<u8, String> {
    if args == ["--help"] || args == ["-h"] {
        println!("{LIFECYCLE_USAGE}");
        return Ok(0);
    }
    if args.len() < 3 {
        return Err(LIFECYCLE_USAGE.to_owned());
    }
    let t0 = Instant::now();
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID".to_owned())?;
    let repo = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID".to_owned())?;

    let mut trusted_local = false;
    let mut principal: Option<PrincipalId> = None;
    let mut idem_key: Option<IdempotencyKey> = None;
    let mut account_num: Option<AccountNumber> = None;
    let mut now_secs: Option<u64> = None;
    let mut deletion_date: Option<u64> = None;
    let mut notice_period_secs: Option<u64> = None;
    let mut reason = String::new();
    let mut format = GitHashAlgorithm::Sha1;
    let mut ndjson_log: Option<PathBuf> = None;
    let mut sha_label = "unknown".to_owned();

    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        if flag == "--trusted-local" {
            trusted_local = true;
            continue;
        }
        let val = args
            .get(idx)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        idx += 1;
        match flag {
            "--principal" => {
                principal = Some(
                    PrincipalId::from_hex(val)
                        .map_err(|_| format!("invalid --principal {val:?}"))?,
                );
            }
            "--idempotency-key" => {
                idem_key = Some(
                    IdempotencyKey::new(val.as_bytes().to_vec())
                        .map_err(|_| format!("invalid --idempotency-key {val:?}"))?,
                );
            }
            "--account" => {
                let n = parse_u64(val, "--account")?;
                account_num = Some(
                    AccountNumber::try_new(n).ok_or_else(|| "--account must be >= 1".to_owned())?,
                );
            }
            "--now-secs" => now_secs = Some(parse_u64(val, "--now-secs")?),
            "--deletion-date" => deletion_date = Some(parse_u64(val, "--deletion-date")?),
            "--notice-period-secs" => {
                notice_period_secs = Some(parse_u64(val, "--notice-period-secs")?);
            }
            "--reason" => reason.clone_from(val),
            "--object-format" => format = parse_format(val)?,
            "--ndjson-log" => ndjson_log = Some(PathBuf::from(val)),
            "--sha" => sha_label.clone_from(val),
            other => return Err(format!("unknown option {other:?}\n{LIFECYCLE_USAGE}")),
        }
    }

    if !trusted_local {
        return Err("--trusted-local is required".to_owned());
    }
    let principal = principal.ok_or_else(|| "missing required --principal".to_owned())?;
    let idem_key = idem_key.ok_or_else(|| "missing required --idempotency-key".to_owned())?;
    let account = account_num.ok_or_else(|| "missing required --account".to_owned())?;
    let now = match now_secs {
        Some(ts) => ts,
        None => current_unix_secs()?,
    };
    let node = open_identity_node(storage, tenant, repo, format)?;
    let req = fgit_cli::command_request_context(&node);

    let before_snap = node
        .runtime()
        .block_on(node.read_account_in(&req, account))
        .map_err(|e| e.to_string())?;
    let state_before = before_snap
        .as_ref()
        .map_or("unknown", |s| s.lifecycle.as_str())
        .to_owned();
    let before_del_date = before_snap
        .as_ref()
        .and_then(|s| s.lifecycle.deletion_date());
    let before_notice_at = before_snap.as_ref().and_then(|s| match s.lifecycle {
        AccountLifecycleState::Closing { requested_at, .. } => Some(requested_at),
        _ => None,
    });

    let session = LoopbackReceiveSession::authenticated(principal, idem_key);
    let result = match kind {
        TransitionKind::SetReadOnly => node.runtime().block_on(node.set_account_read_only_in(
            &req,
            &session,
            account,
            now,
            reason,
            AdmissionLimits::default(),
        )),
        TransitionKind::RestoreActive => node.runtime().block_on(node.restore_account_active_in(
            &req,
            &session,
            account,
            now,
            reason,
            AdmissionLimits::default(),
        )),
        TransitionKind::Close => {
            let notice = notice_period_secs.unwrap_or(DEFAULT_ACCOUNT_CLOSE_NOTICE_SECS);
            let del = deletion_date.unwrap_or_else(|| now.saturating_add(notice));
            node.runtime().block_on(node.request_account_close_in(
                &req,
                &session,
                account,
                now,
                del,
                notice,
                reason,
                AdmissionLimits::default(),
            ))
        }
        TransitionKind::CancelClose => node.runtime().block_on(node.cancel_account_close_in(
            &req,
            &session,
            account,
            now,
            reason,
            AdmissionLimits::default(),
        )),
    };

    let after_snap = node
        .runtime()
        .block_on(node.read_account_in(&req, account))
        .ok()
        .flatten();
    drop(req);
    let _ = node.shutdown();

    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let state_after = after_snap
        .as_ref()
        .map_or(state_before.as_str(), |s| s.lifecycle.as_str())
        .to_owned();
    let after_del_date = after_snap
        .as_ref()
        .and_then(|s| s.lifecycle.deletion_date())
        .or(before_del_date);
    let after_notice_at = after_snap
        .as_ref()
        .and_then(|s| match s.lifecycle {
            AccountLifecycleState::Closing { requested_at, .. } => Some(requested_at),
            _ => None,
        })
        .or(before_notice_at);

    match result {
        Ok((tx_id, terminal)) => {
            let committed = matches!(terminal.outcome, DecisionOutcome::Committed { .. });
            let (outcome_str, refusal_cause) = match terminal.outcome {
                DecisionOutcome::Committed { .. } => ("committed", None),
                DecisionOutcome::Refused { code, .. } => ("refused", Some(code.as_str())),
            };
            if let Some(ref log_path) = ndjson_log {
                append_ndjson_row(
                    log_path,
                    &LifecycleLogRow {
                        sha: &sha_label,
                        account_id: account.get(),
                        state_before: &state_before,
                        state_after: &state_after,
                        notice_recorded_at: after_notice_at,
                        deletion_date: after_del_date,
                        repository: None,
                        bytes_reclaimed: 0,
                        marker_hits: 0,
                        outcome: outcome_str,
                        refusal_cause,
                        elapsed_ms,
                    },
                )?;
            }
            let notice_json = after_notice_at.map_or_else(|| "null".to_owned(), |v| v.to_string());
            let del_json = after_del_date.map_or_else(|| "null".to_owned(), |v| v.to_string());
            let refusal_json = refusal_cause.map_or_else(|| "null".to_owned(), quote);
            println!(
                "{{\"type\":\"account_lifecycle\",\"schema_version\":1,\"committed\":{},\"account_number\":{},\"state_before\":{},\"state_after\":{},\"notice_recorded_at\":{},\"deletion_date\":{},\"tx_id\":{},\"refusal_cause\":{}}}",
                committed,
                account.get(),
                quote(&state_before),
                quote(&state_after),
                notice_json,
                del_json,
                quote(&tx_id.to_string()),
                refusal_json,
            );
            Ok(if committed { 0 } else { 3 })
        }
        Err(refusal) => {
            if let Some(ref log_path) = ndjson_log {
                append_ndjson_row(
                    log_path,
                    &LifecycleLogRow {
                        sha: &sha_label,
                        account_id: account.get(),
                        state_before: &state_before,
                        state_after: &state_before,
                        notice_recorded_at: before_notice_at,
                        deletion_date: before_del_date,
                        repository: None,
                        bytes_reclaimed: 0,
                        marker_hits: 0,
                        outcome: "refused",
                        refusal_cause: Some(refusal.refusal_cause()),
                        elapsed_ms,
                    },
                )?;
            }
            eprintln!(
                "{{\"type\":\"account_lifecycle_refusal\",\"schema_version\":1,\"account_number\":{},\"refusal_cause\":{},\"detail\":{}}}",
                account.get(),
                quote(refusal.refusal_cause()),
                quote(&refusal.to_string()),
            );
            Ok(2)
        }
    }
}

pub fn run_delete(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] || args == ["-h"] {
        println!("{LIFECYCLE_USAGE}");
        return Ok(0);
    }
    if args.len() < 3 {
        return Err(LIFECYCLE_USAGE.to_owned());
    }
    let t0 = Instant::now();
    let id_storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID".to_owned())?;
    let id_repo = RepositoryId::from_hex(&args[2])
        .map_err(|_| "invalid identity repository ID".to_owned())?;

    let mut trusted_local = false;
    let mut principal: Option<PrincipalId> = None;
    let mut idem_key: Option<IdempotencyKey> = None;
    let mut account_num: Option<AccountNumber> = None;
    let mut default_repo_storage: Option<PathBuf> = None;
    let mut now_secs: Option<u64> = None;
    let mut ndjson_log: Option<PathBuf> = None;
    let mut sha_label = "unknown".to_owned();
    let mut verify_markers: Vec<Vec<u8>> = Vec::new();
    let mut options = AccountDeletionOptions::new(0);

    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                trusted_local = true;
                continue;
            }
            "--resume" => {
                options.resume = true;
                continue;
            }
            _ => {}
        }
        let val = args
            .get(idx)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        idx += 1;
        match flag {
            "--principal" => {
                principal = Some(
                    PrincipalId::from_hex(val)
                        .map_err(|_| format!("invalid --principal {val:?}"))?,
                );
            }
            "--idempotency-key" => {
                idem_key = Some(
                    IdempotencyKey::new(val.as_bytes().to_vec())
                        .map_err(|_| format!("invalid --idempotency-key {val:?}"))?,
                );
            }
            "--account" => {
                let n = parse_u64(val, "--account")?;
                account_num = Some(
                    AccountNumber::try_new(n).ok_or_else(|| "--account must be >= 1".to_owned())?,
                );
            }
            "--repo-storage-root" => default_repo_storage = Some(PathBuf::from(val)),
            "--repo-storage" => {
                let Some((repo_hex, path_str)) = val.split_once('=') else {
                    return Err("--repo-storage requires <repo-id-32hex>=<dir>".to_owned());
                };
                let rid = RepositoryId::from_hex(repo_hex)
                    .map_err(|_| format!("invalid repo ID in --repo-storage: {repo_hex:?}"))?;
                options
                    .repository_storage_overrides
                    .insert(rid, PathBuf::from(path_str));
            }
            "--repo-format" => {
                let Some((repo_hex, fmt_str)) = val.split_once('=') else {
                    return Err("--repo-format requires <repo-id-32hex>=sha1|sha256".to_owned());
                };
                let rid = RepositoryId::from_hex(repo_hex)
                    .map_err(|_| format!("invalid repo ID in --repo-format: {repo_hex:?}"))?;
                options
                    .repository_object_formats
                    .insert(rid, parse_format(fmt_str)?);
            }
            "--index-dir" => options.external_index_dirs.push(PathBuf::from(val)),
            "--cache-dir" => options.external_cache_dirs.push(PathBuf::from(val)),
            "--http-credentials-target" => {
                let parts: Vec<&str> = val.rsplitn(4, ':').collect();
                if parts.len() != 4 {
                    return Err(
                        "--http-credentials-target requires <path>:<tenant>:<repo>:<incarnation>"
                            .to_owned(),
                    );
                }
                let inc = RepositoryIncarnationId::from_hex(parts[0])
                    .map_err(|_| format!("invalid incarnation in {val:?}"))?;
                let rid = RepositoryId::from_hex(parts[1])
                    .map_err(|_| format!("invalid repository in {val:?}"))?;
                let tid = TenantId::from_hex(parts[2])
                    .map_err(|_| format!("invalid tenant in {val:?}"))?;
                options
                    .http_credential_targets
                    .push(HttpCredentialRegenTarget {
                        path: PathBuf::from(parts[3]),
                        target_tenant: tid,
                        target_repository: rid,
                        target_incarnation: inc,
                    });
            }
            "--ssh-deploy-keys-target" => {
                let parts: Vec<&str> = val.rsplitn(2, ':').collect();
                if parts.len() != 2 {
                    return Err("--ssh-deploy-keys-target requires <path>:<repo>".to_owned());
                }
                let rid = RepositoryId::from_hex(parts[0])
                    .map_err(|_| format!("invalid repository in {val:?}"))?;
                options.ssh_deploy_key_targets.push(SshKeyRegenTarget {
                    path: PathBuf::from(parts[1]),
                    target_repository: rid,
                });
            }
            "--scan-page-size" => {
                let sz = parse_usize(val, "--scan-page-size")?;
                if sz == 0 || sz > 65_536 {
                    return Err("--scan-page-size must be within 1..=65536".to_owned());
                }
                options.physical_scan_page_size = sz;
            }
            "--edge-log-ref" => options.edge_log_reference = Some(val.clone()),
            "--backup-retention" => options.backup_retention_statement.clone_from(val),
            "--receipt-out" => options.receipt_out = Some(PathBuf::from(val)),
            "--verify-marker" => verify_markers.push(val.as_bytes().to_vec()),
            "--now-secs" => now_secs = Some(parse_u64(val, "--now-secs")?),
            "--reason" => options.reason.clone_from(val),
            "--ndjson-log" => ndjson_log = Some(PathBuf::from(val)),
            "--sha" => sha_label.clone_from(val),
            other => return Err(format!("unknown option {other:?}\n{LIFECYCLE_USAGE}")),
        }
    }

    if !trusted_local {
        return Err("--trusted-local is required".to_owned());
    }
    let principal = principal.ok_or_else(|| "missing required --principal".to_owned())?;
    let idem_key = idem_key.ok_or_else(|| "missing required --idempotency-key".to_owned())?;
    let account = account_num.ok_or_else(|| "missing required --account".to_owned())?;
    options.now_secs = match now_secs {
        Some(ts) => ts,
        None => current_unix_secs()?,
    };
    let repo_storage = default_repo_storage.unwrap_or_else(|| id_storage.clone());
    let session = LoopbackReceiveSession::authenticated(principal, idem_key);

    let outcome = execute_account_deletion_from_storage(
        &id_storage,
        tenant,
        id_repo,
        &repo_storage,
        account,
        &session,
        &options,
    );
    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);

    match outcome {
        Ok(receipt) => {
            let marker_hits = if verify_markers.is_empty() {
                0
            } else {
                let mut scan_roots: Vec<PathBuf> = receipt
                    .repositories
                    .iter()
                    .map(|r| r.storage_root.clone())
                    .collect();
                scan_roots.extend(options.external_index_dirs.iter().cloned());
                scan_roots.extend(options.external_cache_dirs.iter().cloned());
                scan_roots.extend(receipt.credential_files_regenerated.iter().cloned());
                let path_refs: Vec<&Path> = scan_roots.iter().map(PathBuf::as_path).collect();
                let marker_refs: Vec<&[u8]> = verify_markers.iter().map(Vec::as_slice).collect();
                let scan =
                    scan_paths_for_markers(&path_refs, &marker_refs).map_err(|e| e.to_string())?;
                scan.marker_hits
            };
            if let Some(ref log_path) = ndjson_log {
                if receipt.repositories.is_empty() {
                    append_ndjson_row(
                        log_path,
                        &LifecycleLogRow {
                            sha: &sha_label,
                            account_id: receipt.account_number,
                            state_before: &receipt.state_before,
                            state_after: &receipt.state_after,
                            notice_recorded_at: receipt.notice_recorded_at,
                            deletion_date: Some(receipt.deletion_date),
                            repository: None,
                            bytes_reclaimed: receipt.total_bytes_reclaimed,
                            marker_hits,
                            outcome: "deleted",
                            refusal_cause: None,
                            elapsed_ms,
                        },
                    )?;
                } else {
                    for repo_r in &receipt.repositories {
                        let repo_hex = repo_r.repository_id.to_string();
                        append_ndjson_row(
                            log_path,
                            &LifecycleLogRow {
                                sha: &sha_label,
                                account_id: receipt.account_number,
                                state_before: &receipt.state_before,
                                state_after: &receipt.state_after,
                                notice_recorded_at: receipt.notice_recorded_at,
                                deletion_date: Some(receipt.deletion_date),
                                repository: Some(&repo_hex),
                                bytes_reclaimed: repo_r.total_bytes_reclaimed,
                                marker_hits,
                                outcome: "deleted",
                                refusal_cause: None,
                                elapsed_ms,
                            },
                        )?;
                    }
                }
            }
            println!("{}", receipt.to_json());
            if marker_hits > 0 {
                eprintln!(
                    "{{\"type\":\"account_deletion_marker_leak\",\"marker_hits\":{marker_hits}}}"
                );
                return Ok(2);
            }
            Ok(0)
        }
        Err(refusal) => {
            let (state_before, del_date) = match &refusal {
                AccountDeletionRefusal::AccountNotClosing { state, .. } => (state.as_str(), None),
                AccountDeletionRefusal::DeletionDateNotReached { deletion_date, .. } => {
                    ("closing", Some(*deletion_date))
                }
                _ => ("unknown", None),
            };
            if let Some(ref log_path) = ndjson_log {
                append_ndjson_row(
                    log_path,
                    &LifecycleLogRow {
                        sha: &sha_label,
                        account_id: account.get(),
                        state_before,
                        state_after: state_before,
                        notice_recorded_at: None,
                        deletion_date: del_date,
                        repository: None,
                        bytes_reclaimed: 0,
                        marker_hits: 0,
                        outcome: "refused",
                        refusal_cause: Some(refusal.refusal_cause()),
                        elapsed_ms,
                    },
                )?;
            }
            eprintln!(
                "{{\"type\":\"account_deletion_refusal\",\"schema_version\":1,\"account_number\":{},\"refusal_cause\":{},\"detail\":{}}}",
                account.get(),
                quote(refusal.refusal_cause()),
                quote(&refusal.to_string()),
            );
            Ok(2)
        }
    }
}
