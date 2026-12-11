//! Trusted-local CLI subcommands for native release and attachment records
//! (`fg release ...` and `fg attachment ...`, `frankengit-epic-zy8q.32`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_forge::event::attachment::AttachmentTarget;
use fgit_forge::event::release::ReleaseAssetMeta;
use fgit_forge::{AggregateVersion, AttachmentNumber, ExpectedVersion, ReleaseNumber};
use fgit_node::releases_attachments::custody::open_regular_file_nofollow;
use fgit_node::releases_attachments::sidecar::{
    json_quote, parse_hex_32, render_attachment_json, render_release_json, render_totals_json,
};
use fgit_node::{
    AttachReleaseAssetInput, CreateAttachmentInput, CreateReleaseInput, DEFAULT_MAX_CUSTODY_BYTES,
    HARD_MAX_CUSTODY_BYTES, LoopbackReceiveSession, NodeConfig, OneNode,
};
use fgit_types::{GitHashAlgorithm, HeadGeneration, PrincipalId, RefName, RepositoryId, TenantId};

const RELEASE_USAGE: &str = "\
usage:
  fg release create <storage> <tenant> <repo> --trusted-local --principal <id> --idempotency-key <key> --number <n> --tag <refs/tags/...> --name <name> [--body <text>] [--draft] [--prerelease] [--object-format sha1|sha256]
  fg release attach-asset <storage> <tenant> <repo> --trusted-local --principal <id> --idempotency-key <key> --number <n> --expected-version <v> --name <filename> --file <path> [--media-type <mime>] [--sha256 <64hex>] [--byte-length <bytes>] [--max-asset-bytes <bytes>] [--object-format sha1|sha256]
  fg release read <storage> <tenant> <repo> --trusted-local --number <n> [--object-format sha1|sha256]
  fg release list <storage> <tenant> <repo> --trusted-local [--include-deleted] [--object-format sha1|sha256]
  fg release download-asset <storage> <tenant> <repo> --trusted-local --number <n> --name <filename> --out <path> [--object-format sha1|sha256]
  fg release delete <storage> <tenant> <repo> --trusted-local --principal <id> --idempotency-key <key> --number <n> --expected-version <v> [--object-format sha1|sha256]
  fg release totals <storage> <tenant> <repo> --trusted-local [--object-format sha1|sha256]
  fg release export-sidecar <storage> <tenant> <repo> --trusted-local --out <dir> [--object-format sha1|sha256]
  fg release import-sidecar <storage> <tenant> <repo> --trusted-local --principal <id> --idempotency-key <prefix> --in <dir> [--max-asset-bytes <bytes>] [--object-format sha1|sha256]
";

const ATTACHMENT_USAGE: &str = "\
usage:
  fg attachment create <storage> <tenant> <repo> --trusted-local --principal <id> --idempotency-key <key> --number <n> --target <issue:N|pull:N|issue-comment:N:I|pull-comment:N:I> --filename <name> --file <path> [--media-type <mime>] [--sha256 <64hex>] [--byte-length <bytes>] [--max-asset-bytes <bytes>] [--object-format sha1|sha256]
  fg attachment read <storage> <tenant> <repo> --trusted-local --number <n> [--object-format sha1|sha256]
  fg attachment list <storage> <tenant> <repo> --trusted-local [--include-deleted] [--object-format sha1|sha256]
  fg attachment download <storage> <tenant> <repo> --trusted-local --number <n> --out <path> [--object-format sha1|sha256]
  fg attachment delete <storage> <tenant> <repo> --trusted-local --principal <id> --idempotency-key <key> --number <n> --expected-version <v> [--object-format sha1|sha256]
  fg attachment totals <storage> <tenant> <repo> --trusted-local [--object-format sha1|sha256]
  fg attachment export-sidecar <storage> <tenant> <repo> --trusted-local --out <dir> [--object-format sha1|sha256]
  fg attachment import-sidecar <storage> <tenant> <repo> --trusted-local --principal <id> --idempotency-key <prefix> --in <dir> [--max-asset-bytes <bytes>] [--object-format sha1|sha256]
";

pub fn run_release(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        writeln!(std::io::stdout().lock(), "{RELEASE_USAGE}").map_err(|e| e.to_string())?;
        return Ok(if args.is_empty() { 2 } else { 0 });
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    if rest.first().is_some_and(|a| a == "--help" || a == "-h") {
        writeln!(std::io::stdout().lock(), "{RELEASE_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    match sub {
        "create" => cmd_release_create(rest),
        "attach-asset" => cmd_release_attach_asset(rest),
        "read" => cmd_release_read(rest),
        "list" => cmd_release_list(rest),
        "download-asset" => cmd_release_download_asset(rest),
        "delete" => cmd_release_delete(rest),
        "totals" => cmd_totals(rest),
        "export-sidecar" => cmd_export_sidecar(rest),
        "import-sidecar" => cmd_import_sidecar(rest),
        _ => Err(format!(
            "unknown fg release subcommand '{sub}'\n{RELEASE_USAGE}"
        )),
    }
}

pub fn run_attachment(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        writeln!(std::io::stdout().lock(), "{ATTACHMENT_USAGE}").map_err(|e| e.to_string())?;
        return Ok(if args.is_empty() { 2 } else { 0 });
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    if rest.first().is_some_and(|a| a == "--help" || a == "-h") {
        writeln!(std::io::stdout().lock(), "{ATTACHMENT_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    match sub {
        "create" => cmd_attachment_create(rest),
        "read" => cmd_attachment_read(rest),
        "list" => cmd_attachment_list(rest),
        "download" => cmd_attachment_download(rest),
        "delete" => cmd_attachment_delete(rest),
        "totals" => cmd_totals(rest),
        "export-sidecar" => cmd_export_sidecar(rest),
        "import-sidecar" => cmd_import_sidecar(rest),
        _ => Err(format!(
            "unknown fg attachment subcommand '{sub}'\n{ATTACHMENT_USAGE}"
        )),
    }
}

struct CommonArgs {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    max_asset_bytes: u64,
    flags: std::collections::BTreeMap<String, String>,
    bools: std::collections::BTreeSet<String>,
}

fn parse_common(
    args: &[String],
    allowed_value_flags: &[&str],
    bool_flags: &[&str],
) -> Result<CommonArgs, String> {
    if args.len() < 4 {
        return Err("expected <storage> <tenant> <repo> --trusted-local ...".into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let mut flags = std::collections::BTreeMap::new();
    let mut bools = std::collections::BTreeSet::new();
    let mut i = 3;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--trusted-local" || bool_flags.contains(&arg) {
            bools.insert(arg.to_owned());
            i += 1;
            continue;
        }
        if !arg.starts_with("--") {
            return Err(format!("unexpected positional argument '{arg}'"));
        }
        if arg != "--object-format"
            && arg != "--max-asset-bytes"
            && !allowed_value_flags.contains(&arg)
        {
            return Err(format!("unknown option '{arg}'"));
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for option {arg}"))?;
        if flags.insert(arg.to_owned(), val.clone()).is_some() {
            return Err(format!("duplicate option {arg}"));
        }
        i += 2;
    }
    if !bools.contains("--trusted-local") {
        return Err("--trusted-local is required".into());
    }
    let format = match flags.get("--object-format").map(String::as_str) {
        None | Some("sha1") => GitHashAlgorithm::Sha1,
        Some("sha256") => GitHashAlgorithm::Sha256,
        Some(other) => return Err(format!("unsupported --object-format '{other}'")),
    };
    let max_asset_bytes = match flags.get("--max-asset-bytes") {
        None => DEFAULT_MAX_CUSTODY_BYTES,
        Some(raw) => {
            let v = raw
                .parse::<u64>()
                .map_err(|_| "--max-asset-bytes must be a positive integer")?;
            if v == 0 || v > HARD_MAX_CUSTODY_BYTES {
                return Err(format!(
                    "--max-asset-bytes must be in 1..={HARD_MAX_CUSTODY_BYTES}"
                ));
            }
            v
        }
    };
    Ok(CommonArgs {
        storage,
        tenant,
        repository,
        format,
        max_asset_bytes,
        flags,
        bools,
    })
}

fn open_node(common: &CommonArgs) -> Result<OneNode, String> {
    let config = NodeConfig::new(common.storage.clone(), common.tenant, common.repository)
        .with_object_format(common.format)
        .with_forge_custody_max_bytes(common.max_asset_bytes);
    let mut node = OneNode::open_existing(config).map_err(|e| e.to_string())?;
    if let Err(e) = node.bring_into_service(HeadGeneration::FIRST) {
        let _ = node.shutdown();
        return Err(e.to_string());
    }
    Ok(node)
}

fn req_flag<'a>(common: &'a CommonArgs, key: &str) -> Result<&'a str, String> {
    common
        .flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option {key}"))
}

fn build_session(common: &CommonArgs) -> Result<LoopbackReceiveSession, String> {
    let principal =
        PrincipalId::from_hex(req_flag(common, "--principal")?).map_err(|e| e.to_string())?;
    let key = IdempotencyKey::new(req_flag(common, "--idempotency-key")?.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    Ok(LoopbackReceiveSession::authenticated(principal, key))
}

fn parse_expected_version(raw: &str) -> Result<ExpectedVersion, String> {
    let v = raw
        .parse::<u64>()
        .ok()
        .and_then(AggregateVersion::try_new)
        .ok_or_else(|| "--expected-version must be a positive integer".to_owned())?;
    Ok(ExpectedVersion::Exactly(v))
}

/// Open a regular non-symlink upload file once (preventing TOCTOU re-open) and
/// optionally compute its exact `(byte_length, sha256)` bounded by `ceiling` before
/// rewinding to offset 0 for streaming custody staging.
fn open_and_prepare_upload(
    path: &Path,
    ceiling: u64,
    explicit_len: Option<&str>,
    explicit_sha: Option<&str>,
) -> Result<(File, u64, [u8; 32]), String> {
    let mut file = open_regular_file_nofollow(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let file_len = meta.len();
    let parsed_len = match explicit_len {
        Some(raw) => Some(
            raw.parse::<u64>()
                .map_err(|_| "--byte-length must be an unsigned integer".to_owned())?,
        ),
        None => None,
    };
    let parsed_sha = match explicit_sha {
        Some(raw) => Some(parse_hex_32(raw).map_err(|e| e.to_string())?),
        None => None,
    };
    if let (Some(len), Some(sha)) = (parsed_len, parsed_sha) {
        return Ok((file, len, sha));
    }
    if file_len > ceiling {
        return Err(format!(
            "payload size {file_len} bytes exceeds active custody ceiling of {ceiling} bytes"
        ));
    }
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > ceiling {
            return Err(format!(
                "payload size {total} bytes exceeds active custody ceiling of {ceiling} bytes"
            ));
        }
        DigestHasher::update(&mut hasher, &buf[..n]);
    }
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Ok((
        file,
        parsed_len.unwrap_or(total),
        parsed_sha.unwrap_or_else(|| DigestHasher::finish(hasher)),
    ))
}

fn cmd_release_create(args: &[String]) -> Result<u8, String> {
    let common = parse_common(
        args,
        &[
            "--principal",
            "--idempotency-key",
            "--number",
            "--tag",
            "--name",
            "--body",
        ],
        &["--draft", "--prerelease"],
    )?;
    let session = build_session(&common)?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(ReleaseNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let tag_name =
        RefName::try_new(req_flag(&common, "--tag")?.as_bytes()).map_err(|e| e.to_string())?;
    let name = req_flag(&common, "--name")?.to_owned();
    let body = common.flags.get("--body").cloned().unwrap_or_default();
    let draft = common.bools.contains("--draft");
    let prerelease = common.bools.contains("--prerelease");

    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.create_release_in(
        &req,
        &session,
        CreateReleaseInput {
            number,
            tag_name,
            name,
            body,
            draft,
            prerelease,
        },
        AdmissionLimits::default(),
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let (tx, snap) = res.map_err(|e| e.to_string())?;
    let out = format!(
        "{{\"tx_id\":{},\"release\":{}}}",
        json_quote(&tx.to_string()),
        render_release_json(&snap),
    );
    writeln!(std::io::stdout().lock(), "{out}").map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_release_attach_asset(args: &[String]) -> Result<u8, String> {
    let common = parse_common(
        args,
        &[
            "--principal",
            "--idempotency-key",
            "--number",
            "--expected-version",
            "--name",
            "--file",
            "--media-type",
            "--sha256",
            "--byte-length",
        ],
        &[],
    )?;
    let session = build_session(&common)?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(ReleaseNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let expected_version = parse_expected_version(req_flag(&common, "--expected-version")?)?;
    let name = req_flag(&common, "--name")?.to_owned();
    let file_path = PathBuf::from(req_flag(&common, "--file")?);
    let media_type = common
        .flags
        .get("--media-type")
        .cloned()
        .unwrap_or_else(|| "application/octet-stream".to_owned());

    let (mut file, declared_len, declared_sha) = open_and_prepare_upload(
        &file_path,
        common.max_asset_bytes,
        common.flags.get("--byte-length").map(String::as_str),
        common.flags.get("--sha256").map(String::as_str),
    )?;
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.attach_release_asset_reader_in(
        &req,
        &session,
        AttachReleaseAssetInput {
            number,
            expected_version,
            asset: ReleaseAssetMeta {
                name,
                media_type,
                byte_length: declared_len,
                sha256: declared_sha,
            },
        },
        &mut file,
        AdmissionLimits::default(),
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let (tx, snap) = res.map_err(|e| e.to_string())?;
    let out = format!(
        "{{\"tx_id\":{},\"release\":{}}}",
        json_quote(&tx.to_string()),
        render_release_json(&snap),
    );
    writeln!(std::io::stdout().lock(), "{out}").map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_release_read(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &["--number"], &[])?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(ReleaseNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.read_release_in(&req, number));
    let close = node.shutdown().err().map(|e| e.to_string());
    let snap = res
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("release {} not found", number.get()))?;
    writeln!(std::io::stdout().lock(), "{}", render_release_json(&snap))
        .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_release_list(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &[], &["--include-deleted"])?;
    let include_deleted = common.bools.contains("--include-deleted");
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node
        .runtime()
        .block_on(node.list_releases_in(&req, include_deleted));
    let totals_res = node.runtime().block_on(node.custody_byte_totals_in(&req));
    let close = node.shutdown().err().map(|e| e.to_string());
    let releases = res.map_err(|e| e.to_string())?;
    let totals = totals_res.map_err(|e| e.to_string())?;
    let items: Vec<String> = releases.iter().map(render_release_json).collect();
    writeln!(
        std::io::stdout().lock(),
        "{{\"releases\":[{}],\"totals\":{}}}",
        items.join(","),
        render_totals_json(&totals),
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_release_download_asset(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &["--number", "--name", "--out"], &[])?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(ReleaseNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let name = req_flag(&common, "--name")?;
    let out_path = PathBuf::from(req_flag(&common, "--out")?);

    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node
        .runtime()
        .block_on(node.export_release_asset_to_file_in(&req, number, name, &out_path));
    let close = node.shutdown().err().map(|e| e.to_string());
    let meta = res.map_err(|e| e.to_string())?;
    writeln!(
        std::io::stdout().lock(),
        "{{\"downloaded\":{},\"byte_length\":{},\"sha256\":{}}}",
        json_quote(&meta.name),
        meta.byte_length,
        json_quote(&fgit_node::releases_attachments::sidecar::hex_32(
            &meta.sha256
        )),
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_release_delete(args: &[String]) -> Result<u8, String> {
    let common = parse_common(
        args,
        &[
            "--principal",
            "--idempotency-key",
            "--number",
            "--expected-version",
        ],
        &[],
    )?;
    let session = build_session(&common)?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(ReleaseNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let expected_version = parse_expected_version(req_flag(&common, "--expected-version")?)?;

    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.delete_release_in(
        &req,
        &session,
        number,
        expected_version,
        AdmissionLimits::default(),
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let (tx, snap) = res.map_err(|e| e.to_string())?;
    writeln!(
        std::io::stdout().lock(),
        "{{\"tx_id\":{},\"release\":{}}}",
        json_quote(&tx.to_string()),
        render_release_json(&snap),
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_attachment_create(args: &[String]) -> Result<u8, String> {
    let common = parse_common(
        args,
        &[
            "--principal",
            "--idempotency-key",
            "--number",
            "--target",
            "--filename",
            "--file",
            "--media-type",
            "--sha256",
            "--byte-length",
        ],
        &[],
    )?;
    let session = build_session(&common)?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(AttachmentNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let target_str = req_flag(&common, "--target")?;
    let target = AttachmentTarget::parse_wire_label(target_str)
        .ok_or_else(|| format!("invalid --target '{target_str}'"))?;
    let filename = req_flag(&common, "--filename")?.to_owned();
    let file_path = PathBuf::from(req_flag(&common, "--file")?);
    let media_type = common
        .flags
        .get("--media-type")
        .cloned()
        .unwrap_or_else(|| "application/octet-stream".to_owned());

    let (mut file, declared_len, declared_sha) = open_and_prepare_upload(
        &file_path,
        common.max_asset_bytes,
        common.flags.get("--byte-length").map(String::as_str),
        common.flags.get("--sha256").map(String::as_str),
    )?;
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.create_attachment_reader_in(
        &req,
        &session,
        CreateAttachmentInput {
            number,
            target,
            filename,
            media_type,
            byte_length: declared_len,
            sha256: declared_sha,
        },
        &mut file,
        AdmissionLimits::default(),
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let (tx, snap) = res.map_err(|e| e.to_string())?;
    writeln!(
        std::io::stdout().lock(),
        "{{\"tx_id\":{},\"attachment\":{}}}",
        json_quote(&tx.to_string()),
        render_attachment_json(&snap),
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_attachment_read(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &["--number"], &[])?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(AttachmentNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node
        .runtime()
        .block_on(node.read_attachment_in(&req, number));
    let close = node.shutdown().err().map(|e| e.to_string());
    let snap = res
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("attachment {} not found", number.get()))?;
    writeln!(
        std::io::stdout().lock(),
        "{}",
        render_attachment_json(&snap)
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_attachment_list(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &[], &["--include-deleted"])?;
    let include_deleted = common.bools.contains("--include-deleted");
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node
        .runtime()
        .block_on(node.list_attachments_in(&req, include_deleted));
    let totals_res = node.runtime().block_on(node.custody_byte_totals_in(&req));
    let close = node.shutdown().err().map(|e| e.to_string());
    let attachments = res.map_err(|e| e.to_string())?;
    let totals = totals_res.map_err(|e| e.to_string())?;
    let items: Vec<String> = attachments.iter().map(render_attachment_json).collect();
    writeln!(
        std::io::stdout().lock(),
        "{{\"attachments\":[{}],\"totals\":{}}}",
        items.join(","),
        render_totals_json(&totals),
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_attachment_download(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &["--number", "--out"], &[])?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(AttachmentNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let out_path = PathBuf::from(req_flag(&common, "--out")?);

    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node
        .runtime()
        .block_on(node.export_attachment_to_file_in(&req, number, &out_path));
    let close = node.shutdown().err().map(|e| e.to_string());
    let snap = res.map_err(|e| e.to_string())?;
    writeln!(
        std::io::stdout().lock(),
        "{{\"downloaded\":{},\"byte_length\":{},\"sha256\":{}}}",
        json_quote(&snap.filename),
        snap.byte_length,
        json_quote(&fgit_node::releases_attachments::sidecar::hex_32(
            &snap.sha256
        )),
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_attachment_delete(args: &[String]) -> Result<u8, String> {
    let common = parse_common(
        args,
        &[
            "--principal",
            "--idempotency-key",
            "--number",
            "--expected-version",
        ],
        &[],
    )?;
    let session = build_session(&common)?;
    let number = req_flag(&common, "--number")?
        .parse::<u64>()
        .ok()
        .and_then(AttachmentNumber::try_new)
        .ok_or_else(|| "--number must be a positive integer".to_owned())?;
    let expected_version = parse_expected_version(req_flag(&common, "--expected-version")?)?;

    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.delete_attachment_in(
        &req,
        &session,
        number,
        expected_version,
        AdmissionLimits::default(),
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let (tx, snap) = res.map_err(|e| e.to_string())?;
    writeln!(
        std::io::stdout().lock(),
        "{{\"tx_id\":{},\"attachment\":{}}}",
        json_quote(&tx.to_string()),
        render_attachment_json(&snap),
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_totals(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &[], &[])?;
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.custody_byte_totals_in(&req));
    let close = node.shutdown().err().map(|e| e.to_string());
    let totals = res.map_err(|e| e.to_string())?;
    writeln!(std::io::stdout().lock(), "{}", render_totals_json(&totals))
        .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_export_sidecar(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &["--out"], &[])?;
    let out_dir = PathBuf::from(req_flag(&common, "--out")?);
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node
        .runtime()
        .block_on(node.export_records_sidecar_in(&req, &out_dir));
    let close = node.shutdown().err().map(|e| e.to_string());
    let receipt = res.map_err(|e| e.to_string())?;
    writeln!(
        std::io::stdout().lock(),
        "{{\"schema\":{},\"live_releases\":{},\"live_release_assets\":{},\"unique_release_asset_files\":{},\"live_attachments\":{},\"unique_attachment_files\":{},\"totals\":{}}}",
        json_quote(fgit_node::RECORDS_SIDECAR_SCHEMA),
        receipt.live_releases,
        receipt.live_release_assets,
        receipt.unique_release_asset_files,
        receipt.live_attachments,
        receipt.unique_attachment_files,
        render_totals_json(&receipt.totals),
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}

fn cmd_import_sidecar(args: &[String]) -> Result<u8, String> {
    let common = parse_common(args, &["--principal", "--idempotency-key", "--in"], &[])?;
    let principal =
        PrincipalId::from_hex(req_flag(&common, "--principal")?).map_err(|e| e.to_string())?;
    let prefix = req_flag(&common, "--idempotency-key")?;
    let in_dir = PathBuf::from(req_flag(&common, "--in")?);
    let node = open_node(&common)?;
    let req = fgit_cli::command_request_context(&node);
    let res = node.runtime().block_on(node.import_records_sidecar_in(
        &req,
        principal,
        prefix,
        &in_dir,
        AdmissionLimits::default(),
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let receipt = res.map_err(|e| e.to_string())?;
    writeln!(
        std::io::stdout().lock(),
        "{{\"schema\":{},\"releases_imported\":{},\"release_assets_imported\":{},\"attachments_imported\":{},\"total_bytes_imported\":{}}}",
        json_quote(fgit_node::RECORDS_SIDECAR_SCHEMA),
        receipt.releases_imported,
        receipt.release_assets_imported,
        receipt.attachments_imported,
        receipt.total_bytes_imported,
    )
    .map_err(|e| e.to_string())?;
    if let Some(err) = close {
        return Err(err);
    }
    Ok(0)
}
