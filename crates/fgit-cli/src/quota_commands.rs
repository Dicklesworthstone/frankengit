//! Operator CLI commands for per-account capacity caps, usage inspection,
//! exact store reconciliation, and daily usage logs (`frankengit-epic-zy8q.38`).
//!
//! Subcommands:
//! - `fg quota set-caps --state-dir <dir> --account <32hex> [--account-stored-bytes <N|none>] [--repo-stored-bytes <N|none>] [--writes-per-window <N|none>] [--write-window-secs <N>] [--active-agent-credentials <N|none>]`
//! - `fg quota show --state-dir <dir> --account <32hex>`
//! - `fg quota reconcile <storage_root> <tenant_hex> <repo_hex> --state-dir <dir> --account <32hex> [--object-format sha1|sha256] [--http-lfs-root <dir>] [--receive-lfs-root <dir>] [--apply]`
//! - `fg quota repair-ledger --state-dir <dir>`
//! - `fg quota daily --state-dir <dir> [--date YYYY-MM-DD]`

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use fgit_node::{CapacityQuotaConfig, CapacityQuotaStore, NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

const USAGE: &str = "\
usage:
  fg quota set-caps --state-dir <dir> --account <32hex> [--account-stored-bytes <N|none>] [--repo-stored-bytes <N|none>] [--writes-per-window <N|none>] [--write-window-secs <N>] [--active-agent-credentials <N|none>]
  fg quota show --state-dir <dir> --account <32hex>
  fg quota reconcile <storage_root> <tenant_hex> <repo_hex> --state-dir <dir> --account <32hex> [--object-format sha1|sha256] [--http-lfs-root <dir>] [--receive-lfs-root <dir>] [--apply]
  fg quota repair-ledger --state-dir <dir>
  fg quota daily --state-dir <dir> [--date YYYY-MM-DD]";

pub fn run(args: &[String]) -> Result<u8, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(USAGE.to_owned());
    };
    match sub {
        "set-caps" => run_set_caps(&args[1..]),
        "show" => run_show(&args[1..]),
        "reconcile" => run_reconcile(&args[1..]),
        "repair-ledger" => run_repair_ledger(&args[1..]),
        "daily" => run_daily(&args[1..]),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(0)
        }
        other => Err(format!("unknown quota subcommand {other:?}\n{USAGE}")),
    }
}

type ParsedQuotaFlags = (BTreeMap<String, String>, BTreeMap<String, bool>);

fn parse_flags(
    args: &[String],
    allowed_value: &[&str],
    allowed_bool: &[&str],
) -> Result<ParsedQuotaFlags, String> {
    let mut values = BTreeMap::new();
    let mut bools = BTreeMap::new();
    let mut idx = 0;
    while idx < args.len() {
        let name = args[idx].as_str();
        if allowed_bool.contains(&name) {
            if bools.insert(name.to_owned(), true).is_some() {
                return Err(format!("duplicate flag {name}"));
            }
            idx += 1;
            continue;
        }
        if !allowed_value.contains(&name) {
            return Err(format!("unknown option {name:?}\n{USAGE}"));
        }
        let val = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {name}"))?;
        if values.insert(name.to_owned(), val.clone()).is_some() {
            return Err(format!("duplicate option {name}"));
        }
        idx += 2;
    }
    Ok((values, bools))
}

fn req<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    flags
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option {name}"))
}

fn parse_opt_cap(raw: &str, name: &str) -> Result<Option<u64>, String> {
    if raw.eq_ignore_ascii_case("none") || raw == "-" {
        Ok(None)
    } else {
        raw.parse::<u64>()
            .map(Some)
            .map_err(|_| format!("invalid integer or 'none' for {name}: {raw:?}"))
    }
}

fn run_set_caps(args: &[String]) -> Result<u8, String> {
    let (flags, _) = parse_flags(
        args,
        &[
            "--state-dir",
            "--account",
            "--account-stored-bytes",
            "--repo-stored-bytes",
            "--writes-per-window",
            "--write-window-secs",
            "--active-agent-credentials",
        ],
        &[],
    )?;
    let state_dir = PathBuf::from(req(&flags, "--state-dir")?);
    let account = PrincipalId::from_hex(req(&flags, "--account")?)
        .map_err(|_| "invalid --account (expected 32 hex chars)".to_owned())?;
    let store = CapacityQuotaStore::open(state_dir).map_err(|e| e.to_string())?;
    let mut caps = store
        .read_account_usage(account)
        .map_err(|e| e.to_string())?
        .caps;
    if let Some(raw) = flags.get("--account-stored-bytes") {
        caps.account_stored_bytes_cap = parse_opt_cap(raw, "--account-stored-bytes")?;
    }
    if let Some(raw) = flags.get("--repo-stored-bytes") {
        caps.repo_stored_bytes_cap = parse_opt_cap(raw, "--repo-stored-bytes")?;
    }
    if let Some(raw) = flags.get("--writes-per-window") {
        caps.writes_per_window_cap = parse_opt_cap(raw, "--writes-per-window")?;
    }
    if let Some(raw) = flags.get("--write-window-secs") {
        let secs = raw
            .parse::<u64>()
            .map_err(|_| format!("invalid --write-window-secs: {raw:?}"))?;
        if secs == 0 {
            return Err("--write-window-secs must be >= 1".to_owned());
        }
        caps.write_window_secs = secs;
    }
    if let Some(raw) = flags.get("--active-agent-credentials") {
        caps.active_agent_credentials_cap = parse_opt_cap(raw, "--active-agent-credentials")?;
    }
    let view = store
        .set_account_caps(account, caps)
        .map_err(|e| e.to_string())?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", view.to_json()).map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_show(args: &[String]) -> Result<u8, String> {
    let (flags, _) = parse_flags(args, &["--state-dir", "--account"], &[])?;
    let state_dir = PathBuf::from(req(&flags, "--state-dir")?);
    let account = PrincipalId::from_hex(req(&flags, "--account")?)
        .map_err(|_| "invalid --account (expected 32 hex chars)".to_owned())?;
    let store = CapacityQuotaStore::open(state_dir).map_err(|e| e.to_string())?;
    let view = store
        .read_account_usage(account)
        .map_err(|e| e.to_string())?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", view.to_json()).map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_reconcile(args: &[String]) -> Result<u8, String> {
    if args.len() < 3 {
        return Err(USAGE.to_owned());
    }
    let storage_root = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant_hex".to_owned())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repo_hex".to_owned())?;
    let (flags, bools) = parse_flags(
        &args[3..],
        &[
            "--state-dir",
            "--account",
            "--object-format",
            "--http-lfs-root",
            "--receive-lfs-root",
        ],
        &["--apply"],
    )?;
    let state_dir = PathBuf::from(req(&flags, "--state-dir")?);
    let account = PrincipalId::from_hex(req(&flags, "--account")?)
        .map_err(|_| "invalid --account (expected 32 hex chars)".to_owned())?;
    let format = match flags.get("--object-format").map(String::as_str) {
        None | Some("sha1") => GitHashAlgorithm::Sha1,
        Some("sha256") => GitHashAlgorithm::Sha256,
        Some(other) => return Err(format!("invalid --object-format {other:?}")),
    };
    let apply = bools.contains_key("--apply");
    let mut cfg = NodeConfig::new(storage_root, tenant, repository)
        .with_object_format(format)
        .with_capacity_quota(CapacityQuotaConfig::new(state_dir).with_fallback_account(account));
    if let Some(root) = flags.get("--http-lfs-root") {
        cfg = cfg.with_http_lfs_root(PathBuf::from(root));
    }
    if let Some(root) = flags.get("--receive-lfs-root") {
        cfg = cfg.with_receive_lfs_root(PathBuf::from(root));
    }
    let mut node = OneNode::open_existing(cfg).map_err(|e| e.to_string())?;
    node.bring_into_service_at_current_head()
        .map_err(|e| e.to_string())?;
    let request = fgit_cli::command_request_context(&node);
    let result = node
        .runtime()
        .block_on(node.reconcile_capacity_usage_in(&request, account, apply));
    let shutdown = node.shutdown();
    let report = result.map_err(|e| e.to_string())?;
    shutdown.map_err(|e| e.to_string())?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", report.to_json()).map_err(|e| e.to_string())?;
    if !apply && !report.is_zero_drift() {
        Ok(3)
    } else {
        Ok(0)
    }
}

fn run_repair_ledger(args: &[String]) -> Result<u8, String> {
    let (flags, _) = parse_flags(args, &["--state-dir"], &[])?;
    let state_dir = PathBuf::from(req(&flags, "--state-dir")?);
    let store = CapacityQuotaStore::open(state_dir).map_err(|e| e.to_string())?;
    let report = store
        .repair_unreadable_ledger()
        .map_err(|e| e.to_string())?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", report.to_json()).map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_daily(args: &[String]) -> Result<u8, String> {
    let (flags, _) = parse_flags(args, &["--state-dir", "--date"], &[])?;
    let state_dir = PathBuf::from(req(&flags, "--state-dir")?);
    let date = flags.get("--date").map(String::as_str);
    if let Some(d) = date {
        let valid = d.len() == 10
            && d.as_bytes()[4] == b'-'
            && d.as_bytes()[7] == b'-'
            && d.bytes()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
        if !valid {
            return Err(format!("invalid --date {d:?} (expected YYYY-MM-DD)"));
        }
    }
    let store = CapacityQuotaStore::open(state_dir).map_err(|e| e.to_string())?;
    let raw = store
        .read_daily_records_raw(date)
        .map_err(|e| e.to_string())?;
    let mut out = std::io::stdout().lock();
    out.write_all(raw.as_bytes()).map_err(|e| e.to_string())?;
    Ok(0)
}
