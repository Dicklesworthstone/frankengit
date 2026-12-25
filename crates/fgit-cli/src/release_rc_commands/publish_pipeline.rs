//! CLI commands for `frankengit-release-publish-and-install-4x9ar`:
//! - `fg release sbom`
//! - `fg release provenance`
//! - `fg release notes`
//! - `fg release prepare-sign`
//! - `fg release offline-sign`
//! - `fg release assemble-signed`
//! - `fg release publish-bundle`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fgit_crypto::sha256_digest;
use fgit_identity::entitlement::json_quote;
use fgit_release::{
    Asset, AttemptInputs, DEFAULT_MANIFEST_FILENAME, DirectoryPublicationStore, EntryState,
    FileReleaseKeyProvider, GateReceipt, HostFingerprint, PreparedSigningBody, PublishInputs,
    ReleaseChannel, ReleaseKeyProvider, ReleaseManifest, SigningKeyRole, SourceEntry,
    ToolchainIdentity, TreeSnapshot, assemble_signed_manifest, attempt_identity,
    generate_cyclonedx_sbom_json, generate_provenance_json, generate_release_notes,
    parse_cargo_lock, parse_notes_recorded_bug_ids, parse_open_p0_p1_bugs_from_jsonl,
    publish_verified_release, sign_prepared_body_offline,
};

use super::{
    hex_lower, load_verifying_key_file, parse_commit_oid, set_once, sha256_file, write_atomic,
};
use crate::bounded_file::read_regular_bytes;

const MAX_CARGO_LOCK_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ISSUES_JSONL_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_GATE_RECEIPT_BYTES: usize = 256 * 1024;
const MAX_NOTES_META_BYTES: usize = 4 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_SIG_BYTES: usize = 4096;

pub(super) const PUBLISH_USAGE: &str = "\
  fg release sbom --cargo-lock <Cargo.lock> --source-commit <40|64hex>
    --channel rehearsal|release --version <semver> --output <sbom.cdx.json>
    [--target <triple>] [--toolchain <channel>]
  fg release provenance --source-commit <40|64hex> --channel rehearsal|release
    --version <semver> --output <provenance.slsa.json>
    [--target <triple>] [--toolchain <channel>] --asset <path>=<file> [--asset ...]
  fg release notes --issues-jsonl <.beads/issues.jsonl> --source-commit <40|64hex>
    --channel rehearsal|release --version <semver>
    --output <RELEASE_NOTES.md> --meta-output <release-notes.meta.json>
  fg release prepare-sign --channel rehearsal|release --source-commit <40|64hex>
    --output-body <manifest.body.bin> [--target <triple>] [--toolchain <channel>]
    --asset <path>=<file> [--asset ...]
  fg release offline-sign --key-file <FGIT_RELEASE_KEY_V1>
    --body <manifest.body.bin> --output-signature <manifest.sig.bin>
    [--pubkey-output <release-key.pub>]
  fg release assemble-signed --channel rehearsal|release --key-role rehearsal|release
    --source-commit <40|64hex> --signature <manifest.sig.bin>
    --pubkey-file <release-key.pub> --output <manifest.signed>
    [--target <triple>] [--toolchain <channel>] --asset <path>=<file> [--asset ...]
  fg release publish-bundle --channel rehearsal|release --key-role rehearsal|release
    --manifest <manifest.signed> --pubkey-file <release-key.pub>
    --gate-receipt <gate.json> --notes-meta <release-notes.meta.json>
    --issues-jsonl <.beads/issues.jsonl> --destination <dir>
    [--manifest-name manifest.signed] --asset <path>=<file> [--asset ...]";

pub(super) fn run_subcommand(sub: &str, args: &[String]) -> Result<u8, String> {
    match sub {
        "sbom" => run_sbom(args),
        "provenance" => run_provenance(args),
        "notes" => run_notes(args),
        "prepare-sign" => run_prepare_sign(args),
        "offline-sign" => run_offline_sign(args),
        "assemble-signed" => run_assemble_signed(args),
        "publish-bundle" => run_publish_bundle(args),
        _ => Err(format!(
            "unknown release subcommand {sub:?}\n{PUBLISH_USAGE}"
        )),
    }
}

fn default_target() -> String {
    format!(
        "{}-unknown-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}

fn build_manifest_from_assets(
    source_commit_hex: &str,
    channel: ReleaseChannel,
    target: &str,
    toolchain: &str,
    assets: &[(String, PathBuf)],
) -> Result<(fgit_release::AttemptIdentity, ReleaseManifest), String> {
    let commit_oid = parse_commit_oid(source_commit_hex)?;
    let mut sorted_assets: Vec<&(String, PathBuf)> = assets.iter().collect();
    sorted_assets.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifest_assets = Vec::with_capacity(sorted_assets.len());
    let mut signed_paths = BTreeSet::new();
    let mut tree = TreeSnapshot::new();
    for (logical, local) in sorted_assets {
        let digest = sha256_file(local)?;
        tree = tree.with(SourceEntry::new(logical.clone(), digest, EntryState::Clean));
        signed_paths.insert(logical.clone());
        manifest_assets.push(Asset::new(logical.clone(), digest));
    }
    let attempt = attempt_identity(&AttemptInputs {
        source_commit: commit_oid,
        tree,
        toolchain: ToolchainIdentity {
            rustc: toolchain.to_owned(),
            cargo: toolchain.to_owned(),
            pinned_channel: toolchain.to_owned(),
        },
        host: HostFingerprint {
            target: target.to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
        },
        command: vec![
            "fg".to_owned(),
            "release".to_owned(),
            "prepare-sign".to_owned(),
        ],
        env: BTreeMap::from([("FG_RELEASE_CHANNEL".to_owned(), channel.as_str().to_owned())]),
    })
    .map_err(|error| error.to_string())?;
    let manifest = ReleaseManifest::new(attempt.clone(), manifest_assets, signed_paths)
        .map_err(|error| error.to_string())?;
    Ok((attempt, manifest))
}

fn parse_asset_arg(value: &str) -> Result<(String, PathBuf), String> {
    let (logical, local) = value
        .split_once('=')
        .ok_or_else(|| format!("--asset requires <manifest-path>=<local-file>, got {value:?}"))?;
    if logical.is_empty() || local.is_empty() {
        return Err("--asset path and file must both be non-empty".to_owned());
    }
    Ok((logical.to_owned(), PathBuf::from(local)))
}

fn run_sbom(args: &[String]) -> Result<u8, String> {
    let mut cargo_lock: Option<PathBuf> = None;
    let mut source_commit: Option<String> = None;
    let mut channel_raw: Option<String> = None;
    let mut version: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut toolchain: Option<String> = None;

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{PUBLISH_USAGE}"))?;
        idx += 2;
        match flag {
            "--cargo-lock" => set_once(&mut cargo_lock, PathBuf::from(value), flag)?,
            "--source-commit" => set_once(&mut source_commit, value.clone(), flag)?,
            "--channel" => set_once(&mut channel_raw, value.clone(), flag)?,
            "--version" => set_once(&mut version, value.clone(), flag)?,
            "--output" => set_once(&mut output, PathBuf::from(value), flag)?,
            "--target" => set_once(&mut target, value.clone(), flag)?,
            "--toolchain" => set_once(&mut toolchain, value.clone(), flag)?,
            _ => return Err(format!("unknown option {flag:?}\n{PUBLISH_USAGE}")),
        }
    }

    let cargo_lock = cargo_lock.ok_or("--cargo-lock is required")?;
    let commit_hex = source_commit.ok_or("--source-commit is required")?;
    let channel = ReleaseChannel::parse(channel_raw.as_deref().ok_or("--channel is required")?)
        .map_err(|e| e.to_string())?;
    let version = version.ok_or("--version is required")?;
    let output = output.ok_or("--output is required")?;
    let target = target.unwrap_or_else(default_target);
    let toolchain =
        toolchain.unwrap_or_else(|| crate::pinned_toolchain::pinned_toolchain_channel().to_owned());

    let lock_bytes = read_regular_bytes(&cargo_lock, MAX_CARGO_LOCK_FILE_BYTES, "Cargo.lock")?;
    let lock_text = std::str::from_utf8(&lock_bytes)
        .map_err(|_| "Cargo.lock must be valid UTF-8".to_owned())?;
    let packages = parse_cargo_lock(lock_text).map_err(|e| e.to_string())?;

    let commit_oid = parse_commit_oid(&commit_hex)?;
    let lock_digest = sha256_digest(&lock_bytes);
    let attempt = attempt_identity(&AttemptInputs {
        source_commit: commit_oid,
        tree: TreeSnapshot::new().with(SourceEntry::new(
            "Cargo.lock",
            lock_digest,
            EntryState::Clean,
        )),
        toolchain: ToolchainIdentity {
            rustc: toolchain.clone(),
            cargo: toolchain.clone(),
            pinned_channel: toolchain,
        },
        host: HostFingerprint {
            target,
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
        },
        command: vec!["fg".to_owned(), "release".to_owned(), "sbom".to_owned()],
        env: BTreeMap::from([("FG_RELEASE_CHANNEL".to_owned(), channel.as_str().to_owned())]),
    })
    .map_err(|e| e.to_string())?;

    let sbom_json = generate_cyclonedx_sbom_json(&attempt, channel, &version, &packages);
    let sbom_sha = hex_lower(&sha256_digest(sbom_json.as_bytes()));
    write_atomic(&output, sbom_json.as_bytes(), 0o644)?;
    println!(
        "{{\"type\":\"release_sbom_generated\",\"schema_version\":1,\"channel\":{},\"packages\":{},\"sha256\":{},\"output\":{}}}",
        json_quote(channel.as_str()),
        packages.len(),
        json_quote(&sbom_sha),
        json_quote(&output.display().to_string())
    );
    Ok(0)
}

fn run_provenance(args: &[String]) -> Result<u8, String> {
    let mut source_commit: Option<String> = None;
    let mut channel_raw: Option<String> = None;
    let mut version: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut toolchain: Option<String> = None;
    let mut assets = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{PUBLISH_USAGE}"))?;
        idx += 2;
        match flag {
            "--source-commit" => set_once(&mut source_commit, value.clone(), flag)?,
            "--channel" => set_once(&mut channel_raw, value.clone(), flag)?,
            "--version" => set_once(&mut version, value.clone(), flag)?,
            "--output" => set_once(&mut output, PathBuf::from(value), flag)?,
            "--target" => set_once(&mut target, value.clone(), flag)?,
            "--toolchain" => set_once(&mut toolchain, value.clone(), flag)?,
            "--asset" => assets.push(parse_asset_arg(value)?),
            _ => return Err(format!("unknown option {flag:?}\n{PUBLISH_USAGE}")),
        }
    }

    let commit_hex = source_commit.ok_or("--source-commit is required")?;
    let channel = ReleaseChannel::parse(channel_raw.as_deref().ok_or("--channel is required")?)
        .map_err(|e| e.to_string())?;
    let version = version.ok_or("--version is required")?;
    let output = output.ok_or("--output is required")?;
    if assets.is_empty() {
        return Err("at least one --asset is required".to_owned());
    }
    let target = target.unwrap_or_else(default_target);
    let toolchain =
        toolchain.unwrap_or_else(|| crate::pinned_toolchain::pinned_toolchain_channel().to_owned());
    let (attempt, manifest) =
        build_manifest_from_assets(&commit_hex, channel, &target, &toolchain, &assets)?;
    let host = HostFingerprint {
        target: target.clone(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
    };
    let provenance_json = generate_provenance_json(
        &attempt,
        channel,
        &version,
        &target,
        &toolchain,
        &host,
        manifest.assets(),
    );
    let prov_sha = hex_lower(&sha256_digest(provenance_json.as_bytes()));
    write_atomic(&output, provenance_json.as_bytes(), 0o644)?;
    println!(
        "{{\"type\":\"release_provenance_generated\",\"schema_version\":1,\"channel\":{},\"subjects\":{},\"sha256\":{},\"output\":{}}}",
        json_quote(channel.as_str()),
        manifest.assets().len(),
        json_quote(&prov_sha),
        json_quote(&output.display().to_string())
    );
    Ok(0)
}

fn run_notes(args: &[String]) -> Result<u8, String> {
    let mut issues_jsonl: Option<PathBuf> = None;
    let mut source_commit: Option<String> = None;
    let mut channel_raw: Option<String> = None;
    let mut version: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut meta_output: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{PUBLISH_USAGE}"))?;
        idx += 2;
        match flag {
            "--issues-jsonl" => set_once(&mut issues_jsonl, PathBuf::from(value), flag)?,
            "--source-commit" => set_once(&mut source_commit, value.clone(), flag)?,
            "--channel" => set_once(&mut channel_raw, value.clone(), flag)?,
            "--version" => set_once(&mut version, value.clone(), flag)?,
            "--output" => set_once(&mut output, PathBuf::from(value), flag)?,
            "--meta-output" => set_once(&mut meta_output, PathBuf::from(value), flag)?,
            _ => return Err(format!("unknown option {flag:?}\n{PUBLISH_USAGE}")),
        }
    }

    let issues_jsonl = issues_jsonl.ok_or("--issues-jsonl is required")?;
    let commit_hex = source_commit.ok_or("--source-commit is required")?;
    let channel = ReleaseChannel::parse(channel_raw.as_deref().ok_or("--channel is required")?)
        .map_err(|e| e.to_string())?;
    let version = version.ok_or("--version is required")?;
    let output = output.ok_or("--output is required")?;
    let meta_output = meta_output.ok_or("--meta-output is required")?;

    let commit_oid = parse_commit_oid(&commit_hex)?;
    let raw = read_regular_bytes(&issues_jsonl, MAX_ISSUES_JSONL_FILE_BYTES, "issues.jsonl")?;
    let text =
        std::str::from_utf8(&raw).map_err(|_| "issues.jsonl must be valid UTF-8".to_owned())?;
    let bugs = parse_open_p0_p1_bugs_from_jsonl(text).map_err(|e| e.to_string())?;
    let generated = generate_release_notes(channel, &version, commit_oid, &bugs);
    let meta_json = generated.metadata_json(channel, &commit_oid);
    write_atomic(&output, generated.markdown.as_bytes(), 0o644)?;
    write_atomic(&meta_output, meta_json.as_bytes(), 0o644)?;
    println!(
        "{{\"type\":\"release_notes_generated\",\"schema_version\":1,\"channel\":{},\"open_p0_p1_bugs\":{},\"non_reliance_warnings\":{},\"notes_sha256\":{},\"output\":{},\"meta_output\":{}}}",
        json_quote(channel.as_str()),
        generated.known_limit_ids.len(),
        generated.non_reliance_warnings.len(),
        json_quote(&hex_lower(&generated.notes_sha256)),
        json_quote(&output.display().to_string()),
        json_quote(&meta_output.display().to_string())
    );
    Ok(0)
}

fn run_prepare_sign(args: &[String]) -> Result<u8, String> {
    let mut channel_raw: Option<String> = None;
    let mut source_commit: Option<String> = None;
    let mut output_body: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut toolchain: Option<String> = None;
    let mut assets = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{PUBLISH_USAGE}"))?;
        idx += 2;
        match flag {
            "--channel" => set_once(&mut channel_raw, value.clone(), flag)?,
            "--source-commit" => set_once(&mut source_commit, value.clone(), flag)?,
            "--output-body" => set_once(&mut output_body, PathBuf::from(value), flag)?,
            "--target" => set_once(&mut target, value.clone(), flag)?,
            "--toolchain" => set_once(&mut toolchain, value.clone(), flag)?,
            "--asset" => assets.push(parse_asset_arg(value)?),
            _ => return Err(format!("unknown option {flag:?}\n{PUBLISH_USAGE}")),
        }
    }

    let channel = ReleaseChannel::parse(channel_raw.as_deref().ok_or("--channel is required")?)
        .map_err(|e| e.to_string())?;
    let commit_hex = source_commit.ok_or("--source-commit is required")?;
    let output_body = output_body.ok_or("--output-body is required")?;
    if assets.is_empty() {
        return Err("at least one --asset is required".to_owned());
    }
    let target = target.unwrap_or_else(default_target);
    let toolchain =
        toolchain.unwrap_or_else(|| crate::pinned_toolchain::pinned_toolchain_channel().to_owned());
    let (_attempt, manifest) =
        build_manifest_from_assets(&commit_hex, channel, &target, &toolchain, &assets)?;
    let prepared = match PreparedSigningBody::prepare(manifest, channel) {
        Ok(p) => p,
        Err(error) => {
            println!(
                "{{\"type\":\"release_prepare_sign\",\"schema_version\":1,\"outcome\":\"refused\",\"detail\":{}}}",
                json_quote(&error.to_string())
            );
            return Ok(3);
        }
    };
    write_atomic(&output_body, prepared.canonical_body(), 0o644)?;
    println!(
        "{{\"type\":\"release_prepare_sign\",\"schema_version\":1,\"outcome\":\"prepared\",\"channel\":{},\"body_sha256\":{},\"body_bytes\":{},\"assets\":{},\"output_body\":{}}}",
        json_quote(channel.as_str()),
        json_quote(&hex_lower(&prepared.body_sha256())),
        prepared.canonical_body().len(),
        prepared.manifest().assets().len(),
        json_quote(&output_body.display().to_string())
    );
    Ok(0)
}

fn run_offline_sign(args: &[String]) -> Result<u8, String> {
    let mut key_file: Option<PathBuf> = None;
    let mut body_path: Option<PathBuf> = None;
    let mut output_sig: Option<PathBuf> = None;
    let mut pubkey_output: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{PUBLISH_USAGE}"))?;
        idx += 2;
        match flag {
            "--key-file" => set_once(&mut key_file, PathBuf::from(value), flag)?,
            "--body" => set_once(&mut body_path, PathBuf::from(value), flag)?,
            "--output-signature" => set_once(&mut output_sig, PathBuf::from(value), flag)?,
            "--pubkey-output" => set_once(&mut pubkey_output, PathBuf::from(value), flag)?,
            _ => return Err(format!("unknown option {flag:?}\n{PUBLISH_USAGE}")),
        }
    }

    let key_file = key_file.ok_or("--key-file is required")?;
    let body_path = body_path.ok_or("--body is required")?;
    let output_sig = output_sig.ok_or("--output-signature is required")?;

    let key = FileReleaseKeyProvider::new(&key_file)
        .load_release_key()
        .map_err(|error| format!("cannot load release key: {error}"))?;
    let body_bytes = read_regular_bytes(&body_path, MAX_BODY_BYTES, "prepared manifest body")?;
    let sig_bytes = sign_prepared_body_offline(&body_bytes, &key);
    let verifying_key_hex = hex_lower(key.verifying_key().as_bytes());

    write_atomic(&output_sig, &sig_bytes, 0o644)?;
    if let Some(pubkey_path) = &pubkey_output {
        write_atomic(
            pubkey_path,
            format!("# FrankenGit offline release verifying key (Ed25519)\n{verifying_key_hex}\n")
                .as_bytes(),
            0o644,
        )?;
    }
    println!(
        "{{\"type\":\"release_offline_signed\",\"schema_version\":1,\"body_sha256\":{},\"signature_sha256\":{},\"verifying_key\":{},\"output_signature\":{}}}",
        json_quote(&hex_lower(&sha256_digest(&body_bytes))),
        json_quote(&hex_lower(&sha256_digest(&sig_bytes))),
        json_quote(&verifying_key_hex),
        json_quote(&output_sig.display().to_string())
    );
    Ok(0)
}

fn run_assemble_signed(args: &[String]) -> Result<u8, String> {
    let mut channel_raw: Option<String> = None;
    let mut key_role_raw: Option<String> = None;
    let mut source_commit: Option<String> = None;
    let mut sig_path: Option<PathBuf> = None;
    let mut pubkey_file: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut toolchain: Option<String> = None;
    let mut assets = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{PUBLISH_USAGE}"))?;
        idx += 2;
        match flag {
            "--channel" => set_once(&mut channel_raw, value.clone(), flag)?,
            "--key-role" => set_once(&mut key_role_raw, value.clone(), flag)?,
            "--source-commit" => set_once(&mut source_commit, value.clone(), flag)?,
            "--signature" => set_once(&mut sig_path, PathBuf::from(value), flag)?,
            "--pubkey-file" => set_once(&mut pubkey_file, PathBuf::from(value), flag)?,
            "--output" => set_once(&mut output, PathBuf::from(value), flag)?,
            "--target" => set_once(&mut target, value.clone(), flag)?,
            "--toolchain" => set_once(&mut toolchain, value.clone(), flag)?,
            "--asset" => assets.push(parse_asset_arg(value)?),
            _ => return Err(format!("unknown option {flag:?}\n{PUBLISH_USAGE}")),
        }
    }

    let channel = ReleaseChannel::parse(channel_raw.as_deref().ok_or("--channel is required")?)
        .map_err(|e| e.to_string())?;
    let key_role = SigningKeyRole::parse(key_role_raw.as_deref().ok_or("--key-role is required")?)
        .map_err(|e| e.to_string())?;
    let commit_hex = source_commit.ok_or("--source-commit is required")?;
    let sig_path = sig_path.ok_or("--signature is required")?;
    let pubkey_file = pubkey_file.ok_or("--pubkey-file is required")?;
    let output = output.ok_or("--output is required")?;
    if assets.is_empty() {
        return Err("at least one --asset is required".to_owned());
    }
    let target = target.unwrap_or_else(default_target);
    let toolchain =
        toolchain.unwrap_or_else(|| crate::pinned_toolchain::pinned_toolchain_channel().to_owned());

    let (_attempt, manifest) =
        build_manifest_from_assets(&commit_hex, channel, &target, &toolchain, &assets)?;
    let sig_bytes = read_regular_bytes(&sig_path, MAX_SIG_BYTES, "detached signature")?;
    let (trusted_key, verifying_key_hex) = load_verifying_key_file(&pubkey_file)?;
    let signed = match assemble_signed_manifest(
        manifest,
        &sig_bytes,
        &trusted_key,
        channel,
        key_role,
    ) {
        Ok(s) => s,
        Err(error) => {
            println!(
                "{{\"type\":\"release_assemble_signed\",\"schema_version\":1,\"outcome\":\"refused\",\"detail\":{}}}",
                json_quote(&error.to_string())
            );
            return Ok(3);
        }
    };
    let canonical = signed.canonical_bytes();
    let manifest_sha = hex_lower(&sha256_digest(&canonical));
    write_atomic(&output, &canonical, 0o644)?;
    println!(
        "{{\"type\":\"release_assemble_signed\",\"schema_version\":1,\"outcome\":\"assembled\",\"channel\":{},\"key_role\":{},\"manifest_sha256\":{},\"verifying_key\":{},\"output\":{}}}",
        json_quote(channel.as_str()),
        json_quote(key_role.as_str()),
        json_quote(&manifest_sha),
        json_quote(&verifying_key_hex),
        json_quote(&output.display().to_string())
    );
    Ok(0)
}

fn parse_gate_receipt_file(path: &Path) -> Result<GateReceipt, String> {
    let bytes = read_regular_bytes(path, MAX_GATE_RECEIPT_BYTES, "gate receipt")?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "gate receipt must be valid UTF-8".to_owned())?;
    let get_str = |key: &str| -> Result<String, String> {
        let needle = format!("\"{key}\"");
        let pos = text
            .find(&needle)
            .ok_or_else(|| format!("gate receipt missing {key}"))?;
        let rest = text[pos + needle.len()..].trim_start();
        let after_colon = rest
            .strip_prefix(':')
            .ok_or_else(|| format!("gate receipt malformed {key}"))?
            .trim_start();
        let after_quote = after_colon
            .strip_prefix('"')
            .ok_or_else(|| format!("gate receipt {key} must be a string"))?;
        let end = after_quote
            .find('"')
            .ok_or_else(|| format!("gate receipt {key} unterminated"))?;
        Ok(after_quote[..end].to_owned())
    };
    let get_bool = |key: &str| -> Result<bool, String> {
        let needle = format!("\"{key}\"");
        let pos = text
            .find(&needle)
            .ok_or_else(|| format!("gate receipt missing {key}"))?;
        let rest = text[pos + needle.len()..].trim_start();
        let after_colon = rest
            .strip_prefix(':')
            .ok_or_else(|| format!("gate receipt malformed {key}"))?
            .trim_start();
        if after_colon.starts_with("true") {
            Ok(true)
        } else if after_colon.starts_with("false") {
            Ok(false)
        } else {
            Err(format!("gate receipt {key} must be boolean"))
        }
    };
    let get_u32 = |key: &str| -> Result<u32, String> {
        let needle = format!("\"{key}\"");
        let pos = text
            .find(&needle)
            .ok_or_else(|| format!("gate receipt missing {key}"))?;
        let rest = text[pos + needle.len()..].trim_start();
        let after_colon = rest
            .strip_prefix(':')
            .ok_or_else(|| format!("gate receipt malformed {key}"))?
            .trim_start();
        let digits: String = after_colon
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits
            .parse::<u32>()
            .map_err(|_| format!("gate receipt {key} must be an unsigned integer"))
    };

    let commit_hex = get_str("source_commit")?;
    let source_commit = parse_commit_oid(&commit_hex)?;
    let channel = ReleaseChannel::parse(&get_str("channel")?).map_err(|e| e.to_string())?;
    Ok(GateReceipt {
        source_commit,
        channel,
        passed: get_bool("passed")?,
        required_suites: get_u32("required_suites")?,
        passed_suites: get_u32("passed_suites")?,
        failed_suites: get_u32("failed_suites")?,
        skipped_suites: get_u32("skipped_suites")?,
        unsupported_suites: get_u32("unsupported_suites")?,
    })
}

fn run_publish_bundle(args: &[String]) -> Result<u8, String> {
    let mut channel_raw: Option<String> = None;
    let mut key_role_raw: Option<String> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut pubkey_file: Option<PathBuf> = None;
    let mut gate_receipt_path: Option<PathBuf> = None;
    let mut notes_meta_path: Option<PathBuf> = None;
    let mut issues_jsonl_path: Option<PathBuf> = None;
    let mut destination: Option<PathBuf> = None;
    let mut manifest_name = DEFAULT_MANIFEST_FILENAME.to_owned();
    let mut assets = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{PUBLISH_USAGE}"))?;
        idx += 2;
        match flag {
            "--channel" => set_once(&mut channel_raw, value.clone(), flag)?,
            "--key-role" => set_once(&mut key_role_raw, value.clone(), flag)?,
            "--manifest" => set_once(&mut manifest_path, PathBuf::from(value), flag)?,
            "--pubkey-file" => set_once(&mut pubkey_file, PathBuf::from(value), flag)?,
            "--gate-receipt" => set_once(&mut gate_receipt_path, PathBuf::from(value), flag)?,
            "--notes-meta" => set_once(&mut notes_meta_path, PathBuf::from(value), flag)?,
            "--issues-jsonl" => set_once(&mut issues_jsonl_path, PathBuf::from(value), flag)?,
            "--destination" => set_once(&mut destination, PathBuf::from(value), flag)?,
            "--manifest-name" => manifest_name.clone_from(value),
            "--asset" => assets.push(parse_asset_arg(value)?),
            _ => return Err(format!("unknown option {flag:?}\n{PUBLISH_USAGE}")),
        }
    }

    let channel = ReleaseChannel::parse(channel_raw.as_deref().ok_or("--channel is required")?)
        .map_err(|e| e.to_string())?;
    let key_role = SigningKeyRole::parse(key_role_raw.as_deref().ok_or("--key-role is required")?)
        .map_err(|e| e.to_string())?;
    let manifest_path = manifest_path.ok_or("--manifest is required")?;
    let pubkey_file = pubkey_file.ok_or("--pubkey-file is required")?;
    let notes_meta_path = notes_meta_path.ok_or("--notes-meta is required")?;
    let issues_jsonl_path = issues_jsonl_path.ok_or("--issues-jsonl is required")?;
    let destination = destination.ok_or("--destination is required")?;
    if assets.is_empty() {
        return Err("at least one --asset is required".to_owned());
    }

    let manifest_bytes = read_regular_bytes(&manifest_path, MAX_BODY_BYTES, "signed manifest")?;
    let signed = fgit_release::SignedReleaseManifest::from_canonical_bytes(&manifest_bytes)
        .map_err(|e| e.to_string())?;
    let (trusted_key, _) = load_verifying_key_file(&pubkey_file)?;
    let gate_receipt = gate_receipt_path
        .as_deref()
        .map(parse_gate_receipt_file)
        .transpose()?;

    let meta_bytes = read_regular_bytes(&notes_meta_path, MAX_NOTES_META_BYTES, "notes meta")?;
    let meta_text = std::str::from_utf8(&meta_bytes)
        .map_err(|_| "notes meta must be valid UTF-8".to_owned())?;
    let notes_recorded_ids = parse_notes_recorded_bug_ids(meta_text).map_err(|e| e.to_string())?;

    let issues_bytes = read_regular_bytes(
        &issues_jsonl_path,
        MAX_ISSUES_JSONL_FILE_BYTES,
        "issues.jsonl",
    )?;
    let issues_text = std::str::from_utf8(&issues_bytes)
        .map_err(|_| "issues.jsonl must be valid UTF-8".to_owned())?;
    let current_open_bugs =
        parse_open_p0_p1_bugs_from_jsonl(issues_text).map_err(|e| e.to_string())?;

    let mut local_assets = BTreeMap::new();
    for (logical, local_path) in &assets {
        let bytes = fs::read(local_path).map_err(|error| {
            format!("cannot read staged asset {}: {error}", local_path.display())
        })?;
        if local_assets.insert(logical.clone(), bytes).is_some() {
            return Err(format!("duplicate --asset path {logical:?}"));
        }
    }

    let mut store = DirectoryPublicationStore::new(&destination);
    match publish_verified_release(
        &PublishInputs {
            signed: &signed,
            trusted_key: &trusted_key,
            channel,
            key_role,
            gate_receipt: gate_receipt.as_ref(),
            notes_recorded_bug_ids: &notes_recorded_ids,
            current_open_bugs: &current_open_bugs,
            local_assets: &local_assets,
            manifest_name: &manifest_name,
        },
        &mut store,
    ) {
        Ok(report) => {
            println!(
                "{{\"type\":\"release_bundle_published\",\"schema_version\":1,\"outcome\":\"published\",\"channel\":{},\"uploaded\":{},\"resumed\":{},\"verified_assets\":{},\"manifest_name\":{},\"manifest_sha256\":{}}}",
                json_quote(report.channel.as_str()),
                report.uploaded_assets.len(),
                report.resumed_assets.len(),
                report.verified_asset_count,
                json_quote(&report.manifest_name),
                json_quote(&hex_lower(&report.manifest_sha256))
            );
            Ok(0)
        }
        Err(error) => {
            println!(
                "{{\"type\":\"release_bundle_published\",\"schema_version\":1,\"outcome\":\"refused\",\"detail\":{}}}",
                json_quote(&error.to_string())
            );
            Ok(3)
        }
    }
}
