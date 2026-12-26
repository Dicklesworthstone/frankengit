//! CLI entrypoints for `fg account export` and `fg account verify-export`
//! (`frankengit-epic-zy8q.41`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_forge::aggregate::AccountNumber;
use fgit_node::account_export::format::{hex_32, json_quote_ecma262, parse_hex_32};
use fgit_node::{
    AccountExportBounds, AccountExportCredential, AccountExportOptions, AccountExportRefusal,
    AccountExportVerifyRefusal, GitDaemonSessionTimeout, PartExportEvent,
    export_account_from_storage, verify_account_export_by_reimport, verify_manifest_files_offline,
};
use fgit_types::{PrincipalId, RepositoryId, TenantId};

pub const EXPORT_USAGE: &str = "\
usage: fg account export <identity-storage-root> <tenant-id> <identity-repository-id>
  --account <1..> (--token-file <0600-file> | --session-token-file <0600-file>)
  --out <new-export-dir>
  [--repo-storage-root <dir>]
  [--repo-storage <repo-id>=<dir>]...
  [--repo <repo-id>]...
  [--source-url-prefix <https-or-loopback-origin>]
  [--page-size <1..100>]
  [--max-issues <N>] [--max-milestones <N>] [--max-pulls <N>] [--max-reviews <N>]
  [--max-comments <N>] [--max-discussions <N>] [--max-events <N>]
  [--max-pages-per-part <N>] [--max-page-bytes <N>] [--max-part-bytes <N>]
  [--max-total-bytes <N>] [--max-git-bundle-bytes <N>]
  [--max-git-content-bytes <N>] [--max-git-objects <N>]
  [--max-git-links <N>] [--max-git-refs <N>]
  [--max-releases <N>] [--max-attachments <N>]
  [--now-secs <unix-secs>]
  [--ndjson-log <path>] [--sha <commit-sha>]
usage: fg account verify-export <export-dir>
  [--confirm <manifest-sha256>]
  [--offline-only]
  [--fresh-storage-root <dir> --principal <32hex> --idempotency-prefix <text>]
  [--ndjson-log <path>] [--sha <commit-sha>]
time: each repository may take 300 seconds, all of its parts together;
  fg --timeout-secs <seconds> account export|verify-export ... changes that
  (the Git part of one repository takes at most 3600 seconds)";

pub fn run_export(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{EXPORT_USAGE}");
        return Ok(0);
    }
    if args.len() < 3 {
        return Err(EXPORT_USAGE.to_owned());
    }
    let identity_storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID".to_owned())?;
    let identity_repo = RepositoryId::from_hex(&args[2])
        .map_err(|_| "invalid identity repository ID".to_owned())?;

    let mut account_num: Option<AccountNumber> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut session_token_file: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut default_repo_storage: Option<PathBuf> = None;
    let mut repo_storage_overrides: BTreeMap<RepositoryId, PathBuf> = BTreeMap::new();
    let mut only_repos: Vec<RepositoryId> = Vec::new();
    let mut now_secs: Option<u64> = None;
    let mut ndjson_log: Option<PathBuf> = None;
    let mut sha_label = String::from("unpinned");

    let mut options = AccountExportOptions::new(0);
    let mut bounds = AccountExportBounds::default();

    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        if flag == "--trusted-local" {
            continue;
        }
        let val = args
            .get(idx)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        idx += 1;
        match flag {
            "--account" => {
                let n = parse_u64(val, "--account")?;
                account_num = Some(
                    AccountNumber::try_new(n).ok_or_else(|| "--account must be >= 1".to_owned())?,
                );
            }
            "--token-file" => token_file = Some(PathBuf::from(val)),
            "--session-token-file" => session_token_file = Some(PathBuf::from(val)),
            "--out" => out_dir = Some(PathBuf::from(val)),
            "--repo-storage-root" => default_repo_storage = Some(PathBuf::from(val)),
            "--repo-storage" => {
                let Some((repo_hex, path_str)) = val.split_once('=') else {
                    return Err("--repo-storage requires <repo-id-32hex>=<path>".to_owned());
                };
                let rid = RepositoryId::from_hex(repo_hex).map_err(|_| {
                    format!("invalid repository ID in --repo-storage: {repo_hex:?}")
                })?;
                if path_str.is_empty() {
                    return Err("empty storage path in --repo-storage".to_owned());
                }
                repo_storage_overrides.insert(rid, PathBuf::from(path_str));
            }
            "--repo" => {
                let rid = RepositoryId::from_hex(val)
                    .map_err(|_| format!("invalid repository ID in --repo: {val:?}"))?;
                if !only_repos.contains(&rid) {
                    only_repos.push(rid);
                }
            }
            "--source-url-prefix" => options.source_url_prefix.clone_from(val),
            "--page-size" => {
                let ps = parse_u64(val, "--page-size")?;
                options.page_size = u16::try_from(ps).unwrap_or(u16::MAX);
            }
            "--max-issues" => bounds.max_issues = parse_u64(val, "--max-issues")?,
            "--max-milestones" => bounds.max_milestones = parse_u64(val, "--max-milestones")?,
            "--max-pulls" => bounds.max_pulls = parse_u64(val, "--max-pulls")?,
            "--max-reviews" => bounds.max_reviews = parse_u64(val, "--max-reviews")?,
            "--max-comments" => bounds.max_comments = parse_u64(val, "--max-comments")?,
            "--max-discussions" => bounds.max_discussions = parse_u64(val, "--max-discussions")?,
            "--max-events" => bounds.max_events = parse_u64(val, "--max-events")?,
            "--max-pages-per-part" => {
                bounds.max_pages_per_part = parse_u64(val, "--max-pages-per-part")?;
            }
            "--max-page-bytes" => {
                bounds.max_page_bytes = parse_usize(val, "--max-page-bytes")?;
            }
            "--max-part-bytes" => bounds.max_part_bytes = parse_u64(val, "--max-part-bytes")?,
            "--max-total-bytes" => bounds.max_total_bytes = parse_u64(val, "--max-total-bytes")?,
            "--max-git-bundle-bytes" => {
                bounds.max_git_bundle_bytes = parse_u64(val, "--max-git-bundle-bytes")?;
            }
            "--max-git-content-bytes" => {
                bounds.max_git_content_bytes = parse_u64(val, "--max-git-content-bytes")?;
            }
            "--max-git-objects" => bounds.max_git_objects = parse_u64(val, "--max-git-objects")?,
            "--max-git-links" => bounds.max_git_links = parse_u64(val, "--max-git-links")?,
            "--max-git-refs" => bounds.max_git_refs = parse_u64(val, "--max-git-refs")?,
            "--max-releases" => bounds.max_releases = parse_u64(val, "--max-releases")?,
            "--max-attachments" => bounds.max_attachments = parse_u64(val, "--max-attachments")?,
            "--now-secs" => now_secs = Some(parse_u64(val, "--now-secs")?),
            "--ndjson-log" => ndjson_log = Some(PathBuf::from(val)),
            "--sha" => sha_label.clone_from(val),
            other => return Err(format!("unknown option {other:?}\n{EXPORT_USAGE}")),
        }
    }

    let account = account_num.ok_or_else(|| "missing required --account".to_owned())?;
    let out_dir = out_dir.ok_or_else(|| "missing required --out".to_owned())?;
    let credential = match (token_file, session_token_file) {
        (Some(path), None) => {
            AccountExportCredential::PersonalAccessToken(read_private_secret(&path)?)
        }
        (None, Some(path)) => AccountExportCredential::AccountSession(read_private_secret(&path)?),
        (Some(_), Some(_)) => {
            return Err("supply only one of --token-file or --session-token-file".to_owned());
        }
        (None, None) => {
            return Err("missing required --token-file or --session-token-file".to_owned());
        }
    };
    let now = match now_secs {
        Some(ts) => ts,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| "system clock precedes UNIX_EPOCH".to_owned())?,
    };
    options.now_secs = now;
    options.bounds = bounds;
    options.repository_timeout = repository_timeout()?;
    if !only_repos.is_empty() {
        options.only_repositories = Some(only_repos);
    }
    let repo_storage = default_repo_storage.unwrap_or_else(|| identity_storage.clone());

    let started = Instant::now();
    match export_account_from_storage(
        &identity_storage,
        tenant,
        identity_repo,
        &repo_storage,
        &repo_storage_overrides,
        account,
        &credential,
        &out_dir,
        &options,
    ) {
        Ok(receipt) => {
            if let Some(log_path) = &ndjson_log {
                for ev in &receipt.events {
                    append_ndjson_event(log_path, &sha_label, ev)?;
                }
            }
            let mut repos_json = String::new();
            for (idx, repo) in receipt.manifest.repositories.iter().enumerate() {
                if idx != 0 {
                    repos_json.push(',');
                }
                let _ = write!(
                    repos_json,
                    concat!(
                        "{{\"repository_id\":{},\"object_format\":{},\"route\":{},",
                        "\"git_sha256\":{},\"issues_archive_sha256\":{},",
                        "\"pulls_archive_sha256\":{},\"discussions_archive_sha256\":{},",
                        "\"releases_attachments_sidecar_sha256\":{}}}"
                    ),
                    json_quote_ecma262(&repo.repository_id.to_string()),
                    json_quote_ecma262(repo.object_format.as_str()),
                    json_quote_ecma262(&repo.route),
                    opt_sha_json(repo.git.root_sha256),
                    opt_sha_json(repo.issues.root_sha256),
                    opt_sha_json(repo.pulls.root_sha256),
                    opt_sha_json(repo.discussions.root_sha256),
                    opt_sha_json(repo.releases_attachments.root_sha256),
                );
            }
            println!(
                concat!(
                    "{{\"type\":\"account_export_completed\",\"complete\":true,",
                    "\"schema\":{},\"export_dir\":{},\"manifest_sha256\":{},",
                    "\"manifest_bytes\":{},\"account_number\":{},\"account_principal\":{},",
                    "\"total_files\":{},\"total_bytes\":{},\"repositories\":[{}]}}"
                ),
                json_quote_ecma262(&receipt.manifest.schema),
                json_quote_ecma262(&receipt.export_dir.display().to_string()),
                json_quote_ecma262(&hex_32(&receipt.manifest_sha256)),
                receipt.manifest_bytes,
                receipt.manifest.account_number,
                json_quote_ecma262(&receipt.manifest.account_principal.to_string()),
                receipt.manifest.total_files,
                receipt.manifest.total_bytes,
                repos_json,
            );
            Ok(0)
        }
        Err(refusal) => {
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let cause = refusal.cause_code();
            let (refusal_repo, refusal_part) = refusal_target(&refusal, identity_repo);
            if let Some(log_path) = &ndjson_log {
                let row = format!(
                    concat!(
                        "{{\"sha\":{},\"account_id\":{},\"repository\":{},\"part\":{},",
                        "\"bytes_out\":0,\"file_sha256\":null,\"snapshot\":null,\"records\":0,",
                        "\"outcome\":\"refused\",\"refusal_cause\":{},\"elapsed_ms\":{}}}\n"
                    ),
                    json_quote_ecma262(&sha_label),
                    account.get(),
                    json_quote_ecma262(&refusal_repo.to_string()),
                    json_quote_ecma262(refusal_part),
                    json_quote_ecma262(&cause),
                    elapsed_ms,
                );
                let _ = append_raw_line(log_path, &row);
            }
            eprintln!(
                concat!(
                    "{{\"type\":\"account_export_refused\",\"complete\":false,",
                    "\"refusal_cause\":{},\"message\":{}}}"
                ),
                json_quote_ecma262(&cause),
                json_quote_ecma262(&format!("{refusal}{}", advice(&refusal, &options.bounds))),
            );
            Ok(2)
        }
    }
}

pub fn run_verify_export(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{EXPORT_USAGE}");
        return Ok(0);
    }
    let export_dir = PathBuf::from(&args[0]);
    let mut confirm: Option<[u8; 32]> = None;
    let mut offline_only = false;
    let mut fresh_storage_root: Option<PathBuf> = None;
    let mut principal: Option<PrincipalId> = None;
    let mut idempotency_prefix = String::from("verify-export");
    let mut ndjson_log: Option<PathBuf> = None;
    let mut sha_label = String::from("unpinned");

    let mut idx = 1;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        if flag == "--offline-only" {
            offline_only = true;
            continue;
        }
        let val = args
            .get(idx)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        idx += 1;
        match flag {
            "--confirm" => confirm = Some(parse_hex_32(val)?),
            "--fresh-storage-root" => fresh_storage_root = Some(PathBuf::from(val)),
            "--principal" => {
                principal =
                    Some(PrincipalId::from_hex(val).map_err(|_| "invalid --principal".to_owned())?);
            }
            "--idempotency-prefix" => idempotency_prefix.clone_from(val),
            "--ndjson-log" => ndjson_log = Some(PathBuf::from(val)),
            "--sha" => sha_label.clone_from(val),
            other => return Err(format!("unknown option {other:?}\n{EXPORT_USAGE}")),
        }
    }

    let started = Instant::now();
    if offline_only {
        match verify_manifest_files_offline(&export_dir, confirm) {
            Ok((manifest, sha)) => {
                println!(
                    concat!(
                        "{{\"type\":\"account_export_verified_offline\",\"verified\":true,",
                        "\"manifest_sha256\":{},\"account_number\":{},",
                        "\"total_files\":{},\"total_bytes\":{},\"repositories\":{}}}"
                    ),
                    json_quote_ecma262(&hex_32(&sha)),
                    manifest.account_number,
                    manifest.total_files,
                    manifest.total_bytes,
                    manifest.repositories.len(),
                );
                return Ok(0);
            }
            Err(err) => {
                eprintln!(
                    "{{\"type\":\"account_export_verify_refused\",\"verified\":false,\"refusal_cause\":{},\"message\":{}}}",
                    json_quote_ecma262(err.cause_code()),
                    json_quote_ecma262(&err.to_string()),
                );
                return Ok(2);
            }
        }
    }

    let fresh_root = fresh_storage_root.ok_or_else(|| {
        "missing required --fresh-storage-root (or pass --offline-only)".to_owned()
    })?;
    let principal = principal
        .ok_or_else(|| "missing required --principal for re-import verification".to_owned())?;

    match verify_account_export_by_reimport(
        &export_dir,
        confirm,
        &fresh_root,
        principal,
        &idempotency_prefix,
        AdmissionLimits::default(),
        repository_timeout()?,
    ) {
        Ok(receipt) => {
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(log_path) = &ndjson_log {
                for repo in &receipt.repositories {
                    let row = format!(
                        concat!(
                            "{{\"sha\":{},\"account_id\":{},\"repository\":{},\"part\":\"reimport_verify\",",
                            "\"bytes_out\":{},\"file_sha256\":{},\"snapshot\":\"verified\",",
                            "\"records\":{},\"outcome\":\"verified\",\"refusal_cause\":null,\"elapsed_ms\":{}}}\n"
                        ),
                        json_quote_ecma262(&sha_label),
                        receipt.account_number,
                        json_quote_ecma262(&repo.repository_id.to_string()),
                        receipt.total_bytes_verified,
                        json_quote_ecma262(&hex_32(&receipt.manifest_sha256)),
                        repo.refs_verified
                            .saturating_add(repo.milestones_verified)
                            .saturating_add(repo.issues_verified)
                            .saturating_add(repo.pull_requests_verified)
                            .saturating_add(repo.discussions_verified)
                            .saturating_add(repo.releases_verified)
                            .saturating_add(repo.attachments_verified),
                        elapsed_ms,
                    );
                    append_raw_line(log_path, &row)?;
                }
            }
            let mut repos_json = String::new();
            for (idx, repo) in receipt.repositories.iter().enumerate() {
                if idx != 0 {
                    repos_json.push(',');
                }
                let _ = write!(
                    repos_json,
                    concat!(
                        "{{\"repository_id\":{},\"object_format\":{},\"refs_verified\":{},",
                        "\"milestones_verified\":{},\"issues_verified\":{},\"issue_comments_verified\":{},",
                        "\"pull_requests_verified\":{},\"pull_reviews_observed\":{},\"pull_comments_verified\":{},",
                        "\"discussions_verified\":{},\"discussion_comments_verified\":{},",
                        "\"releases_verified\":{},\"release_assets_verified\":{},\"attachments_verified\":{}}}"
                    ),
                    json_quote_ecma262(&repo.repository_id.to_string()),
                    json_quote_ecma262(repo.object_format.as_str()),
                    repo.refs_verified,
                    repo.milestones_verified,
                    repo.issues_verified,
                    repo.issue_comments_verified,
                    repo.pull_requests_verified,
                    repo.pull_reviews_observed,
                    repo.pull_comments_verified,
                    repo.discussions_verified,
                    repo.discussion_comments_verified,
                    repo.releases_verified,
                    repo.release_assets_verified,
                    repo.attachments_verified,
                );
            }
            println!(
                concat!(
                    "{{\"type\":\"account_export_reimport_verified\",\"verified\":true,",
                    "\"manifest_sha256\":{},\"account_number\":{},",
                    "\"total_files_verified\":{},\"total_bytes_verified\":{},",
                    "\"repositories\":[{}]}}"
                ),
                json_quote_ecma262(&hex_32(&receipt.manifest_sha256)),
                receipt.account_number,
                receipt.total_files_verified,
                receipt.total_bytes_verified,
                repos_json,
            );
            Ok(0)
        }
        Err(err) => {
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(log_path) = &ndjson_log {
                let row = format!(
                    concat!(
                        "{{\"sha\":{},\"account_id\":0,\"repository\":\"all\",\"part\":\"reimport_verify\",",
                        "\"bytes_out\":0,\"file_sha256\":null,\"snapshot\":null,\"records\":0,",
                        "\"outcome\":\"refused\",\"refusal_cause\":{},\"elapsed_ms\":{}}}\n"
                    ),
                    json_quote_ecma262(&sha_label),
                    json_quote_ecma262(err.cause_code()),
                    elapsed_ms,
                );
                let _ = append_raw_line(log_path, &row);
            }
            eprintln!(
                "{{\"type\":\"account_export_verify_refused\",\"verified\":false,\"refusal_cause\":{},\"message\":{}}}",
                json_quote_ecma262(err.cause_code()),
                json_quote_ecma262(&match &err {
                    AccountExportVerifyRefusal::TimeExpired { .. } => format!("{err}{MORE_TIME}"),
                    _ => err.to_string(),
                }),
            );
            Ok(2)
        }
    }
}

const MORE_TIME: &str = "; fg --timeout-secs <seconds> account ... sets the time per repository";

/// The global `--timeout-secs`, if the user gave one.
fn repository_timeout() -> Result<Option<GitDaemonSessionTimeout>, String> {
    fgit_cli::command_timeout_override_duration()
        .map(GitDaemonSessionTimeout::try_new)
        .transpose()
        .map_err(|error| error.to_string())
}

/// The option of this command that moves the limit which ended it. A limit
/// that no option can move gets no advice.
fn advice(refusal: &AccountExportRefusal, bounds: &AccountExportBounds) -> String {
    match refusal {
        AccountExportRefusal::BoundExceeded { bound, limit, .. }
            if bounds.value_of(*bound) == Some(*limit) =>
        {
            format!("; --{} sets this limit", bound.as_str().replace('_', "-"))
        }
        AccountExportRefusal::TimeExpired { .. } => MORE_TIME.to_owned(),
        _ => String::new(),
    }
}

fn read_private_secret(path: &Path) -> Result<String, String> {
    let buf = fgit_node::bounded_file::read_private_regular_bytes(path, 256, "credential file")?;
    let text = String::from_utf8(buf)
        .map_err(|_| format!("credential file {} is not valid UTF-8", path.display()))?;
    let trimmed = text.trim_end_matches(['\r', '\n']).to_owned();
    if trimmed.is_empty() {
        return Err(format!("credential file {} is empty", path.display()));
    }
    Ok(trimmed)
}

fn append_ndjson_event(path: &Path, sha: &str, ev: &PartExportEvent) -> Result<(), String> {
    let refusal = ev
        .refusal_cause
        .as_deref()
        .map_or_else(|| "null".to_owned(), json_quote_ecma262);
    let line = format!(
        concat!(
            "{{\"sha\":{},\"account_id\":{},\"repository\":{},\"part\":{},",
            "\"bytes_out\":{},\"file_sha256\":{},\"snapshot\":{},\"records\":{},",
            "\"outcome\":{},\"refusal_cause\":{},\"elapsed_ms\":{}}}\n"
        ),
        json_quote_ecma262(sha),
        ev.account_id,
        json_quote_ecma262(&ev.repository_id.to_string()),
        json_quote_ecma262(ev.part.as_str()),
        ev.bytes_out,
        opt_sha_json(ev.file_sha256),
        json_quote_ecma262(&ev.snapshot),
        ev.records,
        json_quote_ecma262(ev.outcome),
        refusal,
        ev.elapsed_ms,
    );
    append_raw_line(path, &line)
}

fn append_raw_line(path: &Path, line: &str) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|err| format!("failed to open NDJSON log {}: {err}", path.display()))?;
    file.write_all(line.as_bytes())
        .map_err(|err| format!("failed to write NDJSON log {}: {err}", path.display()))?;
    Ok(())
}

fn opt_sha_json(digest: Option<[u8; 32]>) -> String {
    digest.map_or_else(|| "null".to_owned(), |d| json_quote_ecma262(&hex_32(&d)))
}

const fn refusal_target(
    refusal: &AccountExportRefusal,
    fallback_repo: RepositoryId,
) -> (RepositoryId, &'static str) {
    match refusal {
        AccountExportRefusal::ReadAccessDenied { repository_id, .. }
        | AccountExportRefusal::RepositoryNotOwnedByAccount { repository_id, .. } => {
            (*repository_id, "auth")
        }
        AccountExportRefusal::SnapshotMoved {
            repository_id,
            part,
        }
        | AccountExportRefusal::BoundExceeded {
            repository_id,
            part,
            ..
        }
        | AccountExportRefusal::TimeExpired {
            repository_id,
            part,
            ..
        }
        | AccountExportRefusal::Source {
            repository_id,
            part,
            ..
        } => (*repository_id, part.as_str()),
        _ => (fallback_repo, "account"),
    }
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: {raw:?}"))
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .map_err(|_| format!("invalid integer for {flag}: {raw:?}"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use fgit_node::{ExportBoundKind, ExportPartKind};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn a_refusal_names_the_option_only_if_that_option_set_the_limit() {
        let bounds = AccountExportBounds::default();
        let repository_id = RepositoryId::from_bytes([7; 16]);
        let over = |bound, limit| AccountExportRefusal::BoundExceeded {
            repository_id,
            part: ExportPartKind::Git,
            bound,
            limit,
            observed: limit + 1,
        };
        for (bound, option) in [
            (ExportBoundKind::MaxIssues, "--max-issues"),
            (ExportBoundKind::MaxPageBytes, "--max-page-bytes"),
            (ExportBoundKind::MaxTotalBytes, "--max-total-bytes"),
            (ExportBoundKind::MaxGitBundleBytes, "--max-git-bundle-bytes"),
            (
                ExportBoundKind::MaxGitContentBytes,
                "--max-git-content-bytes",
            ),
            (ExportBoundKind::MaxGitObjects, "--max-git-objects"),
            (ExportBoundKind::MaxGitLinks, "--max-git-links"),
            (ExportBoundKind::MaxGitRefs, "--max-git-refs"),
        ] {
            let value = bounds.value_of(bound).unwrap();
            let said = advice(&over(bound, value), &bounds);
            assert_eq!(said, format!("; {option} sets this limit"));
            assert!(EXPORT_USAGE.contains(&format!("[{option} <N>]")));
            // The same bound with a fixed value of its own: no option helps.
            assert_eq!(advice(&over(bound, value - 1), &bounds), "");
        }
        assert_eq!(
            advice(&over(ExportBoundKind::InvalidPageSize, 100), &bounds),
            ""
        );
        let late = AccountExportRefusal::TimeExpired {
            repository_id,
            part: ExportPartKind::Git,
            allowed: std::time::Duration::from_secs(2),
        };
        assert!(advice(&late, &bounds).contains("fg --timeout-secs"));
    }

    #[test]
    fn read_private_secret_enforces_mode_symlink_and_size_bounds() {
        let dir = std::env::temp_dir().join(format!(
            "fgit-acct-export-secret-{}-{}",
            std::process::id(),
            NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&dir).unwrap();

        let ok_file = dir.join("ok.tok");
        fs::write(&ok_file, b"fg_pat_example_secret\n").unwrap();
        fs::set_permissions(&ok_file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_private_secret(&ok_file).unwrap(),
            "fg_pat_example_secret"
        );

        let wide_file = dir.join("wide.tok");
        fs::write(&wide_file, b"fg_pat_example_secret\n").unwrap();
        fs::set_permissions(&wide_file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_secret(&wide_file).is_err());

        let link_file = dir.join("link.tok");
        symlink(&ok_file, &link_file).unwrap();
        assert!(read_private_secret(&link_file).is_err());

        let huge_file = dir.join("huge.tok");
        fs::write(&huge_file, vec![b'a'; 300]).unwrap();
        fs::set_permissions(&huge_file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_private_secret(&huge_file).is_err());

        let empty_file = dir.join("empty.tok");
        fs::write(&empty_file, b"\n").unwrap();
        fs::set_permissions(&empty_file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_private_secret(&empty_file).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
