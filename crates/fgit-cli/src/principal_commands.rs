//! Trusted-local operator CLI commands for canonical principal deprovisioning,
//! membership-only reactivation, and 1:1 external-subject links
//! (`frankengit-epic-zy8q.69`):
//!
//! - `fg principal deprovision <storage-root> <tenant-id> <repository-id> <target-principal> ...`
//! - `fg principal reactivate <storage-root> <tenant-id> <repository-id> <target-principal> ...`
//! - `fg principal status <storage-root> <tenant-id> <repository-id> <target-principal> ...`
//! - `fg principal link <storage-root> <tenant-id> <repository-id> <target-principal> ...`
//! - `fg principal unlink <storage-root> <tenant-id> <repository-id> <target-principal> ...`
//! - `fg principal resolve-subject <storage-root> <tenant-id> <repository-id> ...`
//! - `fg principal list-links <storage-root> <tenant-id> <repository-id> ...`
//!
//! Every write commits through the single canonical `RepositoryAuthorityHead`
//! CAS loop and records `AdmissionAuthentication::OperatorAssertion` when
//! driven via `--trusted-local --principal <actor-id>`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_forge::event::principal_lifecycle::{
    CanonicalDeprovisionReceipt, CanonicalReactivationRecord,
};
use fgit_node::{
    DeprovisionPrincipalRequest, DeprovisionTargetRepository, ExternalSubjectLinkRefusal,
    LoopbackReceiveSession, NodeConfig, OneNode, PrincipalDeprovisionReceipt,
    PrincipalDeprovisionRefusal, PrincipalReactivationReceipt,
};
use fgit_types::{GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

use crate::publication_support::quote;

const PRINCIPAL_USAGE: &str = "\
usage: fg principal deprovision <storage-root> <tenant-id> <repository-id> <target-principal>
  --trusted-local --principal <actor-id> --idempotency-key <key>
  [--reason <text>] [--http-credentials-file <path>]... [--ssh-deploy-keys-file <path>]...
  [--repositories-file <catalog-path>] [--target-repo <root>:<tenant>:<repo>[:sha1|sha256]]...
  [--object-format sha1|sha256] [--json]
usage: fg principal reactivate <storage-root> <tenant-id> <repository-id> <target-principal>
  --trusted-local --principal <actor-id> --idempotency-key <key>
  [--reason <text>] [--object-format sha1|sha256] [--json]
usage: fg principal status <storage-root> <tenant-id> <repository-id> <target-principal>
  --trusted-local [--object-format sha1|sha256] [--json]
usage: fg principal link <storage-root> <tenant-id> <repository-id> <target-principal>
  --trusted-local --principal <actor-id> --idempotency-key <key>
  --issuer <url> --subject <subject-id> [--object-format sha1|sha256] [--json]
usage: fg principal unlink <storage-root> <tenant-id> <repository-id> <target-principal>
  --trusted-local --principal <actor-id> --idempotency-key <key>
  [--reason <text>] [--object-format sha1|sha256] [--json]
usage: fg principal resolve-subject <storage-root> <tenant-id> <repository-id>
  --trusted-local --issuer <url> --subject <subject-id> [--object-format sha1|sha256] [--json]
usage: fg principal list-links <storage-root> <tenant-id> <repository-id>
  --trusted-local [--object-format sha1|sha256] [--json]";

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{PRINCIPAL_USAGE}");
        return Ok(0);
    }
    if args.get(1).is_some_and(|a| a == "--help" || a == "-h") {
        println!("{PRINCIPAL_USAGE}");
        return Ok(0);
    }
    match args[0].as_str() {
        "deprovision" => run_deprovision(&args[1..]),
        "reactivate" => run_reactivate(&args[1..]),
        "status" => run_status(&args[1..]),
        "link" => run_link(&args[1..]),
        "unlink" => run_unlink(&args[1..]),
        "resolve-subject" => run_resolve_subject(&args[1..]),
        "list-links" => run_list_links(&args[1..]),
        other => Err(format!(
            "unknown principal subcommand {other:?}\n{PRINCIPAL_USAGE}"
        )),
    }
}

struct ParsedArgs {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    target_principal: Option<PrincipalId>,
    format: GitHashAlgorithm,
    trusted_local: bool,
    flags: BTreeMap<String, String>,
    repeated: BTreeMap<String, Vec<String>>,
}

fn parse_args(
    args: &[String],
    with_target_principal: bool,
    allowed_single: &[&str],
    allowed_repeated: &[&str],
) -> Result<ParsedArgs, String> {
    let min_pos = if with_target_principal { 4 } else { 3 };
    if args.len() < min_pos {
        return Err(PRINCIPAL_USAGE.to_owned());
    }
    if args[0].is_empty() {
        return Err("storage root is required".into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let target_principal = if with_target_principal {
        Some(PrincipalId::from_hex(&args[3]).map_err(|_| "invalid target principal ID")?)
    } else {
        None
    };

    let mut trusted_local = false;
    let mut flags = BTreeMap::new();
    let mut repeated: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut idx = min_pos;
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
        if name == "--json" {
            continue;
        }
        if allowed_repeated.contains(&name) {
            let value = args
                .get(idx)
                .ok_or_else(|| format!("missing value for {name}"))?
                .clone();
            idx += 1;
            repeated.entry(name.to_owned()).or_default().push(value);
            continue;
        }
        if name != "--object-format"
            && name != "--principal"
            && name != "--idempotency-key"
            && !allowed_single.contains(&name)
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
    Ok(ParsedArgs {
        storage,
        tenant,
        repository,
        target_principal,
        format,
        trusted_local,
        flags,
        repeated,
    })
}

fn req<'a>(parsed: &'a ParsedArgs, key: &str) -> Result<&'a str, String> {
    parsed
        .flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option {key}"))
}

fn open_serving(parsed: &ParsedArgs) -> Result<OneNode, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(parsed.storage.clone(), parsed.tenant, parsed.repository)
            .with_object_format(parsed.format),
    )
    .map_err(|e| e.to_string())?;
    if let Err(e) = node.bring_into_service_at_current_head() {
        let _ = node.shutdown();
        return Err(e.to_string());
    }
    Ok(node)
}

fn operator_session(parsed: &ParsedArgs) -> Result<LoopbackReceiveSession, String> {
    if !parsed.trusted_local {
        return Err("operator principal commands require --trusted-local".into());
    }
    let principal =
        PrincipalId::from_hex(req(parsed, "--principal")?).map_err(|_| "invalid --principal")?;
    let idem = IdempotencyKey::new(req(parsed, "--idempotency-key")?.as_bytes().to_vec())
        .map_err(|_| "invalid --idempotency-key")?;
    Ok(LoopbackReceiveSession::authenticated(principal, idem))
}

fn parse_target_repo_spec(
    raw: &str,
    default_format: GitHashAlgorithm,
) -> Result<DeprovisionTargetRepository, String> {
    // Format: <storage-root>:<tenant-32hex>:<repo-32hex>[:sha1|sha256]
    // Parse from the right so storage paths containing ':' still work when possible.
    let mut parts: Vec<&str> = raw.rsplitn(4, ':').collect();
    parts.reverse();
    let (storage_str, tenant_str, repo_str, fmt) = match parts.as_slice() {
        [s, t, r] => (*s, *t, *r, default_format),
        [s, t, r, f] if matches!(*f, "sha1" | "sha256") => {
            let parsed_fmt = if *f == "sha256" {
                GitHashAlgorithm::Sha256
            } else {
                GitHashAlgorithm::Sha1
            };
            (*s, *t, *r, parsed_fmt)
        }
        [a, b, c, d] => {
            // Storage path itself contained a ':' and no trailing format suffix.
            let joined = format!("{a}:{b}");
            return parse_target_repo_fields(&joined, c, d, default_format);
        }
        _ => {
            return Err(format!(
                "invalid --target-repo {raw:?}; expected <storage-root>:<tenant-id>:<repo-id>[:sha1|sha256]"
            ));
        }
    };
    parse_target_repo_fields(storage_str, tenant_str, repo_str, fmt)
}

fn parse_target_repo_fields(
    storage_str: &str,
    tenant_str: &str,
    repo_str: &str,
    object_format: GitHashAlgorithm,
) -> Result<DeprovisionTargetRepository, String> {
    if storage_str.is_empty() {
        return Err("target repository storage root cannot be empty".into());
    }
    let tenant_id = TenantId::from_hex(tenant_str).map_err(|_| "invalid --target-repo tenant")?;
    let repository_id =
        RepositoryId::from_hex(repo_str).map_err(|_| "invalid --target-repo repository")?;
    Ok(DeprovisionTargetRepository {
        storage_root: PathBuf::from(storage_str),
        tenant_id,
        repository_id,
        object_format,
    })
}

fn format_deprovision_receipt_json(receipt: &PrincipalDeprovisionReceipt) -> String {
    let inner: &CanonicalDeprovisionReceipt = &receipt.receipt;
    let complete = inner.is_complete();
    let outcome = if complete {
        "revoked"
    } else {
        "containment_failure"
    };
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"type\":\"principal_deprovision_receipt\",\"schema_version\":1,\"principal\":{},\"receipt_id\":{},\"idempotency_key\":{},\"recorded_at\":{},\"reason\":{},\"idempotent_replay\":{},\"complete\":{},\"outcome\":{},\"tx_id\":",
        quote(&receipt.principal.to_string()),
        quote(&inner.receipt_id),
        quote(&inner.idempotency_key),
        inner.recorded_at,
        quote(&inner.reason),
        receipt.idempotent_replay,
        complete,
        quote(outcome),
    );
    match receipt.tx_id {
        Some(tx) => {
            let _ = write!(out, "{}", quote(&tx.to_string()));
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"revoked_credentials\":[");
    for (idx, item) in inner.revoked_credentials.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"kind\":{},\"id_digest\":{},\"label\":{},\"location\":{},\"revoked_at\":{}}}",
            quote(item.kind.as_str()),
            quote(&item.id_digest),
            quote(&item.label),
            quote(&item.location),
            item.revoked_at,
        );
    }
    out.push_str("],\"removed_organisations\":[");
    for (idx, org) in inner.removed_organisations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"organisation\":{},\"role\":{}}}",
            org.organisation,
            quote(org.role.label()),
        );
    }
    out.push_str("],\"removed_teams\":[");
    for (idx, team) in inner.removed_teams.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{team}");
    }
    out.push_str("],\"containment_failures\":[");
    for (idx, fail) in inner.containment_failures.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"kind\":{},\"id_digest\":{},\"location\":{},\"reason\":{}}}",
            quote(fail.kind.as_str()),
            quote(&fail.id_digest),
            quote(&fail.location),
            quote(&fail.reason),
        );
    }
    out.push_str("]}");
    out
}

fn format_reactivation_receipt_json(receipt: &PrincipalReactivationReceipt) -> String {
    let rec: &CanonicalReactivationRecord = &receipt.record;
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"type\":\"principal_reactivation_receipt\",\"schema_version\":1,\"principal\":{},\"idempotency_key\":{},\"recorded_at\":{},\"reason\":{},\"idempotent_replay\":{},\"credentials_restored\":0,\"tx_id\":",
        quote(&receipt.principal.to_string()),
        quote(&rec.idempotency_key),
        rec.recorded_at,
        quote(&rec.reason),
        receipt.idempotent_replay,
    );
    match receipt.tx_id {
        Some(tx) => {
            let _ = write!(out, "{}", quote(&tx.to_string()));
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"restored_organisations\":[");
    for (idx, org) in rec.restored_organisations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"organisation\":{},\"role\":{}}}",
            org.organisation,
            quote(org.role.label()),
        );
    }
    out.push_str("],\"restored_teams\":[");
    for (idx, team) in rec.restored_teams.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{team}");
    }
    out.push_str("]}");
    out
}

fn run_deprovision(args: &[String]) -> Result<u8, String> {
    let parsed = parse_args(
        args,
        true,
        &["--reason", "--repositories-file"],
        &[
            "--http-credentials-file",
            "--ssh-deploy-keys-file",
            "--target-repo",
        ],
    )?;
    let target_principal = parsed
        .target_principal
        .ok_or_else(|| "target principal is required".to_owned())?;
    let session = operator_session(&parsed)?;
    let reason = parsed
        .flags
        .get("--reason")
        .cloned()
        .unwrap_or_else(|| "operator principal deprovision".to_owned());

    let mut http_files = BTreeSet::<PathBuf>::new();
    if let Some(paths) = parsed.repeated.get("--http-credentials-file") {
        for p in paths {
            http_files.insert(PathBuf::from(p));
        }
    }
    let mut ssh_files = BTreeSet::<PathBuf>::new();
    if let Some(paths) = parsed.repeated.get("--ssh-deploy-keys-file") {
        for p in paths {
            ssh_files.insert(PathBuf::from(p));
        }
    }
    let mut target_repos: Vec<DeprovisionTargetRepository> = Vec::new();
    if let Some(specs) = parsed.repeated.get("--target-repo") {
        for spec in specs {
            let parsed_repo = parse_target_repo_spec(spec, parsed.format)?;
            if !target_repos.contains(&parsed_repo) {
                target_repos.push(parsed_repo);
            }
        }
    }
    if let Some(catalog_path) = parsed.flags.get("--repositories-file") {
        let bytes = fgit_node::bounded_file::read_regular_bytes(
            Path::new(catalog_path),
            fgit_cli::http_catalog::MAX_HTTP_CATALOG_BYTES,
            "--repositories-file",
        )?;
        let records = fgit_cli::http_catalog::parse_http_catalog(&bytes)
            .map_err(|err| format!("invalid --repositories-file {catalog_path:?}: {err}"))?;
        for rec in records {
            http_files.insert(rec.credentials);
            let target_repo = DeprovisionTargetRepository {
                storage_root: rec.root,
                tenant_id: rec.tenant,
                repository_id: rec.repository,
                object_format: parsed.format,
            };
            if !target_repos.contains(&target_repo) {
                target_repos.push(target_repo);
            }
        }
    }

    let request_params = DeprovisionPrincipalRequest {
        target_principal,
        reason,
        http_credentials_files: http_files.into_iter().collect(),
        ssh_deploy_keys_files: ssh_files.into_iter().collect(),
        target_repositories: target_repos,
    };

    let node = open_serving(&parsed)?;
    let req_cx = fgit_cli::command_request_context(&node);
    let result = node.runtime().block_on(node.deprovision_principal_in(
        &req_cx,
        &session,
        &request_params,
        AdmissionLimits::default(),
    ));
    drop(req_cx);
    let _ = node.shutdown();

    match result {
        Ok(receipt) => {
            println!("{}", format_deprovision_receipt_json(&receipt));
            Ok(0)
        }
        Err(PrincipalDeprovisionRefusal::ContainmentFailure(receipt)) => {
            println!("{}", format_deprovision_receipt_json(&receipt));
            Ok(4)
        }
        Err(other) => {
            eprintln!(
                "{{\"type\":\"principal_deprovision_refusal\",\"schema_version\":1,\"refusal_cause\":{},\"error\":{}}}",
                quote(other.refusal_cause()),
                quote(&other.to_string()),
            );
            Ok(3)
        }
    }
}

fn run_reactivate(args: &[String]) -> Result<u8, String> {
    let parsed = parse_args(args, true, &["--reason"], &[])?;
    let target_principal = parsed
        .target_principal
        .ok_or_else(|| "target principal is required".to_owned())?;
    let session = operator_session(&parsed)?;
    let reason = parsed
        .flags
        .get("--reason")
        .cloned()
        .unwrap_or_else(|| "operator principal reactivate (membership only)".to_owned());

    let node = open_serving(&parsed)?;
    let req_cx = fgit_cli::command_request_context(&node);
    let result = node.runtime().block_on(node.reactivate_principal_in(
        &req_cx,
        &session,
        target_principal,
        reason,
        AdmissionLimits::default(),
    ));
    drop(req_cx);
    let _ = node.shutdown();

    match result {
        Ok(receipt) => {
            println!("{}", format_reactivation_receipt_json(&receipt));
            Ok(0)
        }
        Err(err) => {
            eprintln!(
                "{{\"type\":\"principal_reactivation_refusal\",\"schema_version\":1,\"refusal_cause\":{},\"error\":{}}}",
                quote(err.refusal_cause()),
                quote(&err.to_string()),
            );
            Ok(3)
        }
    }
}

fn run_status(args: &[String]) -> Result<u8, String> {
    let parsed = parse_args(args, true, &[], &[])?;
    if !parsed.trusted_local {
        return Err("principal status requires --trusted-local".into());
    }
    let target_principal = parsed
        .target_principal
        .ok_or_else(|| "target principal is required".to_owned())?;
    let node = open_serving(&parsed)?;
    let req_cx = fgit_cli::command_request_context(&node);
    let lifecycle = node
        .runtime()
        .block_on(node.read_principal_lifecycle_in(&req_cx, target_principal))
        .map_err(|e| e.to_string())?;
    let link = node
        .runtime()
        .block_on(node.read_external_subject_link_in(&req_cx, target_principal))
        .map_err(|e| e.to_string())?;
    drop(req_cx);
    let _ = node.shutdown();

    let status_str = lifecycle
        .as_ref()
        .map_or("active", |snap| snap.status.as_str());
    let receipts_count = lifecycle
        .as_ref()
        .map_or(0, |snap| snap.deprovision_receipts.len());
    let reactivations_count = lifecycle
        .as_ref()
        .map_or(0, |snap| snap.reactivations.len());
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"type\":\"principal_status\",\"schema_version\":1,\"principal\":{},\"status\":{},\"receipt_count\":{},\"reactivation_count\":{},\"external_subject_link\":",
        quote(&target_principal.to_string()),
        quote(status_str),
        receipts_count,
        reactivations_count,
    );
    match link.and_then(|l| l.active.map(|b| (b, l.version))) {
        Some((active, version)) => {
            let _ = write!(
                out,
                "{{\"issuer\":{},\"subject\":{},\"version\":{}}}",
                quote(&active.issuer),
                quote(&active.subject),
                version.get(),
            );
        }
        None => out.push_str("null"),
    }
    out.push('}');
    println!("{out}");
    Ok(0)
}

fn run_link(args: &[String]) -> Result<u8, String> {
    let parsed = parse_args(args, true, &["--issuer", "--subject"], &[])?;
    let target_principal = parsed
        .target_principal
        .ok_or_else(|| "target principal is required".to_owned())?;
    let session = operator_session(&parsed)?;
    let issuer = req(&parsed, "--issuer")?.to_owned();
    let subject = req(&parsed, "--subject")?.to_owned();

    let node = open_serving(&parsed)?;
    let req_cx = fgit_cli::command_request_context(&node);
    let result = node.runtime().block_on(node.link_external_subject_in(
        &req_cx,
        &session,
        target_principal,
        issuer.clone(),
        subject.clone(),
        AdmissionLimits::default(),
    ));
    drop(req_cx);
    let _ = node.shutdown();

    match result {
        Ok((tx_id, outcome)) => {
            println!(
                "{{\"type\":\"principal_external_subject_linked\",\"schema_version\":1,\"principal\":{},\"issuer\":{},\"subject\":{},\"tx_id\":{},\"outcome\":{}}}",
                quote(&target_principal.to_string()),
                quote(&issuer),
                quote(&subject),
                quote(&tx_id.to_string()),
                quote(&format!("{:?}", outcome.outcome)),
            );
            Ok(0)
        }
        Err(refusal) => {
            print_link_refusal(&refusal);
            Ok(3)
        }
    }
}

fn run_unlink(args: &[String]) -> Result<u8, String> {
    let parsed = parse_args(args, true, &["--reason"], &[])?;
    let target_principal = parsed
        .target_principal
        .ok_or_else(|| "target principal is required".to_owned())?;
    let session = operator_session(&parsed)?;
    let reason = parsed
        .flags
        .get("--reason")
        .cloned()
        .unwrap_or_else(|| "operator unlink".to_owned());

    let node = open_serving(&parsed)?;
    let req_cx = fgit_cli::command_request_context(&node);
    let result = node.runtime().block_on(node.unlink_external_subject_in(
        &req_cx,
        &session,
        target_principal,
        reason.clone(),
        AdmissionLimits::default(),
    ));
    drop(req_cx);
    let _ = node.shutdown();

    match result {
        Ok((tx_id, outcome)) => {
            println!(
                "{{\"type\":\"principal_external_subject_unlinked\",\"schema_version\":1,\"principal\":{},\"reason\":{},\"tx_id\":{},\"outcome\":{}}}",
                quote(&target_principal.to_string()),
                quote(&reason),
                quote(&tx_id.to_string()),
                quote(&format!("{:?}", outcome.outcome)),
            );
            Ok(0)
        }
        Err(refusal) => {
            print_link_refusal(&refusal);
            Ok(3)
        }
    }
}

fn run_resolve_subject(args: &[String]) -> Result<u8, String> {
    let parsed = parse_args(args, false, &["--issuer", "--subject"], &[])?;
    if !parsed.trusted_local {
        return Err("principal resolve-subject requires --trusted-local".into());
    }
    let issuer = req(&parsed, "--issuer")?;
    let subject = req(&parsed, "--subject")?;

    let node = open_serving(&parsed)?;
    let req_cx = fgit_cli::command_request_context(&node);
    let resolved = node
        .runtime()
        .block_on(node.resolve_external_subject_in(&req_cx, issuer, subject))
        .map_err(|e| e.to_string())?;
    drop(req_cx);
    let _ = node.shutdown();

    match resolved.and_then(|s| s.active.map(|b| (s.principal, b, s.version))) {
        Some((principal, binding, version)) => {
            println!(
                "{{\"type\":\"principal_external_subject_resolve\",\"schema_version\":1,\"found\":true,\"principal\":{},\"issuer\":{},\"subject\":{},\"version\":{}}}",
                quote(&principal.to_string()),
                quote(&binding.issuer),
                quote(&binding.subject),
                version.get(),
            );
        }
        None => {
            println!(
                "{{\"type\":\"principal_external_subject_resolve\",\"schema_version\":1,\"found\":false,\"principal\":null,\"issuer\":{},\"subject\":{}}}",
                quote(issuer),
                quote(subject),
            );
        }
    }
    Ok(0)
}

fn run_list_links(args: &[String]) -> Result<u8, String> {
    let parsed = parse_args(args, false, &[], &[])?;
    if !parsed.trusted_local {
        return Err("principal list-links requires --trusted-local".into());
    }
    let node = open_serving(&parsed)?;
    let req_cx = fgit_cli::command_request_context(&node);
    let links = node
        .runtime()
        .block_on(node.read_all_external_subject_links_in(&req_cx))
        .map_err(|e| e.to_string())?;
    drop(req_cx);
    let _ = node.shutdown();

    let mut out = String::from(
        "{\"type\":\"principal_external_subject_links\",\"schema_version\":1,\"links\":[",
    );
    for (idx, snap) in links.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let (issuer_json, subject_json) = match snap.active.as_ref() {
            Some(binding) => (quote(&binding.issuer), quote(&binding.subject)),
            None => ("null".to_owned(), "null".to_owned()),
        };
        let _ = write!(
            out,
            "{{\"principal\":{},\"issuer\":{issuer_json},\"subject\":{subject_json},\"active\":{},\"version\":{}}}",
            quote(&snap.principal.to_string()),
            snap.is_active(),
            snap.version.get(),
        );
    }
    out.push_str("]}");
    println!("{out}");
    Ok(0)
}

fn print_link_refusal(refusal: &ExternalSubjectLinkRefusal) {
    eprintln!(
        "{{\"type\":\"principal_external_subject_refusal\",\"schema_version\":1,\"refusal_cause\":{},\"error\":{}}}",
        quote(refusal.refusal_cause()),
        quote(&refusal.to_string()),
    );
}
