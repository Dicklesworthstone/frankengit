//! Single-node release-candidate manifest signing and verification built
//! directly on the FG-035 `fgit-release` boundary (`frankengit-epic-zy8q.57`).
//!
//! No second signing format or key boundary exists here: every manifest is a
//! canonical [`fgit_release::SignedReleaseManifest`] signed with a
//! [`fgit_release::FileReleaseKeyProvider`] (`FGIT_RELEASE_KEY_V1`) key and
//! verified against an independently supplied Ed25519 `VerifyingKey` plus
//! [`fgit_release::reconcile_mirror`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fgit_crypto::{DigestHasher, Sha256Hasher, VerifyingKey};
use fgit_identity::entitlement::json_quote;
use fgit_release::{
    Asset, AttemptInputs, EntryState, FileReleaseKeyProvider, HostFingerprint, ReleaseKeyProvider,
    ReleaseManifest, SignedReleaseManifest, SourceEntry, ToolchainIdentity, TreeSnapshot,
    attempt_identity, reconcile_mirror,
};
use fgit_types::{GitHashAlgorithm, GitOid};

use crate::bounded_file::{read_regular_bytes, read_regular_bytes_if_present};

mod publish_pipeline;

const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_PUBKEY_FILE_BYTES: usize = 256;
const HASH_CHUNK_BYTES: usize = 64 * 1024;

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(value) => value,
    None => concat!("fgit-cli/", env!("CARGO_PKG_VERSION")),
};

const USAGE: &str = "\
usage:
  fg release rc-manifest sign --key-file <FGIT_RELEASE_KEY_V1> --source-commit <40|64hex>
    --target <triple> --toolchain <channel> --output <manifest.bin>
    [--pubkey-output <pubkey.hex>] --asset <manifest-path>=<local-file> [--asset ...]
  fg release rc-manifest verify --manifest <manifest.bin> --pubkey-file <pubkey.hex>
    --asset <manifest-path>=<local-file> [--asset ...]

Signs or verifies a single-node release-candidate manifest through the canonical
fgit-release SignedReleaseManifest + FileReleaseKeyProvider boundary (test release key).";

/// Outcome of verifying a binary file against a signed `fgit-release` manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBinaryManifest {
    pub binary_sha256: String,
    pub manifest_asset_path: String,
    pub source_commit: String,
    pub asset_count: usize,
    pub verifying_key_hex: String,
}

/// Typed refusal from verifying a binary or asset set against a signed manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryManifestRefusal {
    pub cause: &'static str,
    pub detail: String,
    pub observed_sha256: Option<String>,
}

/// Computes the lowercase hex SHA-256 digest of a regular non-symlink file by
/// streaming in bounded chunks (zero full-file allocation for large binaries).
///
/// # Errors
///
/// Returns an actionable reason if the path is missing, a symlink, not a regular
/// file, or unreadable.
pub fn sha256_file(path: &Path) -> Result<[u8; 32], String> {
    let before = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "cannot inspect release artifact {}: {error}",
            path.display()
        )
    })?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(format!(
            "release artifact {} must be a regular non-symlink file",
            path.display()
        ));
    }
    let mut file = crate::bounded_file::open_readonly(path)
        .map_err(|error| format!("cannot open release artifact {}: {error}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("cannot stat release artifact {}: {error}", path.display()))?;
    if !opened.is_file() || !crate::bounded_file::same_identity(&before, &opened) {
        return Err(format!(
            "release artifact {} changed identity on open",
            path.display()
        ));
    }
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0_u8; HASH_CHUNK_BYTES];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finish())
}

/// Parses a 64-hex Ed25519 verifying key from a regular file (ignoring leading/
/// trailing whitespace and `#` comment lines).
///
/// # Errors
///
/// Returns an actionable refusal if the key file is absent, unreadable, or not
/// a 64-hex Ed25519 verifying key.
pub fn load_verifying_key_file(path: &Path) -> Result<(VerifyingKey, String), String> {
    let bytes = read_regular_bytes(path, MAX_PUBKEY_FILE_BYTES, "release verifying key")?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "release verifying key file must be valid UTF-8".to_owned())?;
    let mut non_comment_lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let hex_line = non_comment_lines
        .next()
        .ok_or_else(|| "release verifying key file contains no key".to_owned())?;
    if non_comment_lines.next().is_some() {
        return Err("release verifying key file must contain exactly one key line".to_owned());
    }
    let raw = parse_hex_32(hex_line)?;
    Ok((VerifyingKey::from_bytes(raw), hex_lower(&raw)))
}

/// Verifies a single installed `fg` binary against a signed `fgit-release`
/// manifest and independently configured verifying key file.
///
/// # Errors
///
/// Returns [`BinaryManifestRefusal`] naming the exact typed cause on missing
/// manifest/key/binary, malformed encoding, invalid signature, missing declared
/// asset, or checksum mismatch.
pub fn verify_binary_against_signed_manifest(
    manifest_path: &Path,
    pubkey_path: &Path,
    binary_path: &Path,
    expected_asset_path: Option<&str>,
) -> Result<VerifiedBinaryManifest, BinaryManifestRefusal> {
    let manifest_bytes = match read_regular_bytes_if_present(
        manifest_path,
        MAX_MANIFEST_BYTES,
        "signed release manifest",
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(BinaryManifestRefusal {
                cause: "artifact_manifest_missing",
                detail: format!("signed manifest {} is absent", manifest_path.display()),
                observed_sha256: None,
            });
        }
        Err(detail) => {
            return Err(BinaryManifestRefusal {
                cause: "artifact_manifest_unreadable",
                detail,
                observed_sha256: None,
            });
        }
    };

    let (trusted_key, verifying_key_hex) =
        load_verifying_key_file(pubkey_path).map_err(|detail| BinaryManifestRefusal {
            cause: "release_pubkey_invalid",
            detail,
            observed_sha256: None,
        })?;

    let signed = SignedReleaseManifest::from_canonical_bytes(&manifest_bytes).map_err(|error| {
        BinaryManifestRefusal {
            cause: "artifact_manifest_malformed",
            detail: error.to_string(),
            observed_sha256: None,
        }
    })?;

    signed
        .verify(&trusted_key)
        .map_err(|error| BinaryManifestRefusal {
            cause: "artifact_manifest_signature_invalid",
            detail: error.to_string(),
            observed_sha256: None,
        })?;

    let observed_digest = sha256_file(binary_path).map_err(|detail| BinaryManifestRefusal {
        cause: "binary_unreadable",
        detail,
        observed_sha256: None,
    })?;
    let observed_hex = hex_lower(&observed_digest);

    let selected_asset = if let Some(expected_name) = expected_asset_path {
        signed
            .manifest()
            .assets()
            .iter()
            .find(|asset| asset.path() == expected_name)
            .ok_or_else(|| BinaryManifestRefusal {
                cause: "binary_asset_undeclared",
                detail: format!(
                    "manifest does not declare expected binary asset {expected_name:?}"
                ),
                observed_sha256: Some(observed_hex.clone()),
            })?
    } else {
        let arch_hint = std::env::consts::ARCH;
        signed
            .manifest()
            .assets()
            .iter()
            .find(|asset| {
                let p = asset.path();
                is_binary_asset_candidate(p)
                    && (p.contains(arch_hint)
                        || (arch_hint == "x86_64" && p.contains("amd64"))
                        || (arch_hint == "aarch64" && p.contains("arm64"))
                        || p == "fg")
            })
            .or_else(|| {
                signed
                    .manifest()
                    .assets()
                    .iter()
                    .find(|asset| asset.path() == "fg" || asset.path().ends_with("/fg"))
            })
            .ok_or_else(|| BinaryManifestRefusal {
                cause: "binary_asset_undeclared",
                detail: "signed manifest declares no matching fg binary asset".to_owned(),
                observed_sha256: Some(observed_hex.clone()),
            })?
    };

    if selected_asset.digest() != observed_digest {
        return Err(BinaryManifestRefusal {
            cause: "binary_checksum_mismatch",
            detail: format!(
                "binary {} sha256 {} does not match signed manifest asset {} ({})",
                binary_path.display(),
                observed_hex,
                selected_asset.path(),
                hex_lower(&selected_asset.digest())
            ),
            observed_sha256: Some(observed_hex),
        });
    }

    Ok(VerifiedBinaryManifest {
        binary_sha256: observed_hex,
        manifest_asset_path: selected_asset.path().to_owned(),
        source_commit: signed.manifest().attempt().source_commit().to_string(),
        asset_count: signed.manifest().assets().len(),
        verifying_key_hex,
    })
}

/// Entrypoint for `fg release ...`.
///
/// # Errors
///
/// Returns an actionable usage or verification error.
pub fn run_release(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] {
        println!("{USAGE}\n{}", publish_pipeline::PUBLISH_USAGE);
        return Ok(0);
    }
    match args[0].as_str() {
        "rc-manifest" => match args.get(1).map(String::as_str) {
            Some("sign") => run_sign(&args[2..]),
            Some("verify") => run_verify(&args[2..]),
            _ => Err(USAGE.to_owned()),
        },
        sub @ ("sbom" | "provenance" | "notes" | "prepare-sign" | "offline-sign"
        | "assemble-signed" | "publish-bundle") => {
            publish_pipeline::run_subcommand(sub, &args[1..])
        }
        _ => Err(format!("{USAGE}\n{}", publish_pipeline::PUBLISH_USAGE)),
    }
}

fn run_sign(args: &[String]) -> Result<u8, String> {
    let started = Instant::now();
    let mut key_file: Option<PathBuf> = None;
    let mut source_commit: Option<String> = None;
    let mut target: Option<String> = None;
    let mut toolchain: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut pubkey_output: Option<PathBuf> = None;
    let mut assets: Vec<(String, PathBuf)> = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{USAGE}"))?;
        idx += 2;
        match flag {
            "--key-file" => set_once(&mut key_file, PathBuf::from(value), flag)?,
            "--source-commit" => set_once(&mut source_commit, value.clone(), flag)?,
            "--target" => set_once(&mut target, value.clone(), flag)?,
            "--toolchain" => set_once(&mut toolchain, value.clone(), flag)?,
            "--output" => set_once(&mut output, PathBuf::from(value), flag)?,
            "--pubkey-output" => set_once(&mut pubkey_output, PathBuf::from(value), flag)?,
            "--asset" => {
                let (logical, local) = value.split_once('=').ok_or_else(|| {
                    format!("--asset requires <manifest-path>=<local-file>, got {value:?}")
                })?;
                if logical.is_empty() || local.is_empty() {
                    return Err("--asset path and file must both be non-empty".to_owned());
                }
                assets.push((logical.to_owned(), PathBuf::from(local)));
            }
            _ => return Err(format!("unknown option {flag:?}\n{USAGE}")),
        }
    }

    let key_file = key_file.ok_or_else(|| format!("--key-file is required\n{USAGE}"))?;
    let source_commit_hex =
        source_commit.ok_or_else(|| format!("--source-commit is required\n{USAGE}"))?;
    let target = target.unwrap_or_else(|| {
        format!(
            "{}-unknown-{}",
            std::env::consts::ARCH,
            std::env::consts::OS
        )
    });
    let toolchain =
        toolchain.unwrap_or_else(|| crate::pinned_toolchain::pinned_toolchain_channel().to_owned());
    let output = output.ok_or_else(|| format!("--output is required\n{USAGE}"))?;
    if assets.is_empty() {
        return Err(format!("at least one --asset is required\n{USAGE}"));
    }

    let commit_oid = parse_commit_oid(&source_commit_hex)?;
    let key = FileReleaseKeyProvider::new(&key_file)
        .load_release_key()
        .map_err(|error| format!("cannot load release key: {error}"))?;
    let verifying_key_hex = hex_lower(key.verifying_key().as_bytes());

    let mut manifest_assets = Vec::with_capacity(assets.len());
    let mut signed_paths = BTreeSet::new();
    let mut tree = TreeSnapshot::new();
    let mut first_asset_sha = String::new();
    for (logical, local) in &assets {
        let digest = sha256_file(local)?;
        if first_asset_sha.is_empty() {
            first_asset_sha = hex_lower(&digest);
        }
        tree = tree.with(SourceEntry::new(logical.clone(), digest, EntryState::Clean));
        signed_paths.insert(logical.clone());
        manifest_assets.push(Asset::new(logical.clone(), digest));
    }

    let attempt = attempt_identity(&AttemptInputs {
        source_commit: commit_oid,
        tree,
        toolchain: ToolchainIdentity {
            rustc: toolchain.clone(),
            cargo: toolchain.clone(),
            pinned_channel: toolchain,
        },
        host: HostFingerprint {
            target: target.clone(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
        },
        command: vec![
            "fg".to_owned(),
            "release".to_owned(),
            "rc-manifest".to_owned(),
            "sign".to_owned(),
        ],
        env: BTreeMap::from([(
            "FG_RELEASE_CHANNEL".to_owned(),
            "release_candidate_test_key".to_owned(),
        )]),
    })
    .map_err(|error| error.to_string())?;

    let manifest = ReleaseManifest::new(attempt, manifest_assets, signed_paths)
        .map_err(|error| error.to_string())?;
    let signed = manifest.sign(&key).map_err(|error| error.to_string())?;
    signed
        .verify(&key.verifying_key())
        .map_err(|error| error.to_string())?;
    let canonical = signed.canonical_bytes();
    let manifest_sha256 = hex_lower(&fgit_crypto::sha256_digest(&canonical));

    write_atomic(&output, &canonical, 0o644)?;
    if let Some(pubkey_path) = &pubkey_output {
        write_atomic(
            pubkey_path,
            format!("# FrankenGit single-node RC test release verifying key (Ed25519)\n{verifying_key_hex}\n").as_bytes(),
            0o644,
        )?;
    }

    let elapsed = elapsed_ms(started);
    emit_log(&PackagingLogEvent {
        sha: &source_commit_hex,
        artifact_sha256: &first_asset_sha,
        target: &target,
        step: "rc_manifest_sign",
        elapsed_ms: elapsed,
        doctor_check: "none",
        status: "pass",
        outcome: "signed",
        refusal_cause: None,
    });

    let asset_json: Vec<String> = signed
        .manifest()
        .assets()
        .iter()
        .map(|a| {
            format!(
                "{{\"path\":{},\"sha256\":{}}}",
                json_quote(a.path()),
                json_quote(&hex_lower(&a.digest()))
            )
        })
        .collect();
    println!(
        "{{\"type\":\"release_candidate_manifest_signed\",\"schema_version\":1,\"release_channel\":\"release_candidate_test_key\",\"source_commit\":{},\"target\":{},\"manifest_path\":{},\"manifest_sha256\":{},\"verifying_key\":{},\"assets\":[{}]}}",
        json_quote(&source_commit_hex),
        json_quote(&target),
        json_quote(&output.display().to_string()),
        json_quote(&manifest_sha256),
        json_quote(&verifying_key_hex),
        asset_json.join(",")
    );
    Ok(0)
}

fn run_verify(args: &[String]) -> Result<u8, String> {
    let started = Instant::now();
    let mut manifest_path: Option<PathBuf> = None;
    let mut pubkey_file: Option<PathBuf> = None;
    let mut assets: Vec<(String, PathBuf)> = Vec::new();
    let mut target = format!(
        "{}-unknown-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );

    let mut idx = 0;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let value = args
            .get(idx + 1)
            .ok_or_else(|| format!("missing value for {flag}\n{USAGE}"))?;
        idx += 2;
        match flag {
            "--manifest" => set_once(&mut manifest_path, PathBuf::from(value), flag)?,
            "--pubkey-file" => set_once(&mut pubkey_file, PathBuf::from(value), flag)?,
            "--target" => target.clone_from(value),
            "--asset" => {
                let (logical, local) = value.split_once('=').ok_or_else(|| {
                    format!("--asset requires <manifest-path>=<local-file>, got {value:?}")
                })?;
                if logical.is_empty() || local.is_empty() {
                    return Err("--asset path and file must both be non-empty".to_owned());
                }
                assets.push((logical.to_owned(), PathBuf::from(local)));
            }
            _ => return Err(format!("unknown option {flag:?}\n{USAGE}")),
        }
    }

    let manifest_path = manifest_path.ok_or_else(|| format!("--manifest is required\n{USAGE}"))?;
    let pubkey_file = pubkey_file.ok_or_else(|| format!("--pubkey-file is required\n{USAGE}"))?;
    if assets.is_empty() {
        return Err(format!("at least one --asset is required\n{USAGE}"));
    }

    let manifest_bytes = read_regular_bytes(&manifest_path, MAX_MANIFEST_BYTES, "signed manifest")?;
    let (trusted_key, verifying_key_hex) = load_verifying_key_file(&pubkey_file)?;
    let signed = match SignedReleaseManifest::from_canonical_bytes(&manifest_bytes) {
        Ok(parsed) => parsed,
        Err(error) => {
            emit_log(&PackagingLogEvent {
                sha: BUILD_SHA,
                artifact_sha256: "",
                target: &target,
                step: "rc_manifest_verify",
                elapsed_ms: elapsed_ms(started),
                doctor_check: "binary_manifest_checksum",
                status: "fail",
                outcome: "refused",
                refusal_cause: Some("artifact_manifest_malformed"),
            });
            println!(
                "{{\"type\":\"release_candidate_manifest_verification\",\"schema_version\":1,\"outcome\":\"refused\",\"refusal_cause\":\"artifact_manifest_malformed\",\"detail\":{}}}",
                json_quote(&error.to_string())
            );
            return Ok(3);
        }
    };

    let commit_str = signed.manifest().attempt().source_commit().to_string();
    if let Err(error) = signed.verify(&trusted_key) {
        emit_log(&PackagingLogEvent {
            sha: &commit_str,
            artifact_sha256: "",
            target: &target,
            step: "rc_manifest_verify",
            elapsed_ms: elapsed_ms(started),
            doctor_check: "binary_manifest_checksum",
            status: "fail",
            outcome: "refused",
            refusal_cause: Some("artifact_manifest_signature_invalid"),
        });
        println!(
            "{{\"type\":\"release_candidate_manifest_verification\",\"schema_version\":1,\"source_commit\":{},\"outcome\":\"refused\",\"refusal_cause\":\"artifact_manifest_signature_invalid\",\"detail\":{}}}",
            json_quote(&commit_str),
            json_quote(&error.to_string())
        );
        return Ok(3);
    }

    let mut observed = BTreeMap::new();
    let mut first_sha = String::new();
    for (logical, local) in &assets {
        let digest = sha256_file(local)?;
        if first_sha.is_empty() {
            first_sha = hex_lower(&digest);
        }
        if observed.insert(logical.clone(), digest).is_some() {
            return Err(format!("duplicate --asset path {logical:?}"));
        }
    }

    if let Err(error) = reconcile_mirror(signed.manifest(), &observed) {
        let cause = match error {
            fgit_release::ReleaseRefusal::MirrorMissingAsset { .. } => "artifact_missing",
            fgit_release::ReleaseRefusal::MirrorUndeclaredAsset { .. } => "artifact_undeclared",
            fgit_release::ReleaseRefusal::MirrorDigestMismatch { .. } => {
                "artifact_checksum_mismatch"
            }
            _ => "artifact_reconcile_failed",
        };
        emit_log(&PackagingLogEvent {
            sha: &commit_str,
            artifact_sha256: &first_sha,
            target: &target,
            step: "rc_manifest_verify",
            elapsed_ms: elapsed_ms(started),
            doctor_check: "binary_manifest_checksum",
            status: "fail",
            outcome: "refused",
            refusal_cause: Some(cause),
        });
        println!(
            "{{\"type\":\"release_candidate_manifest_verification\",\"schema_version\":1,\"source_commit\":{},\"outcome\":\"refused\",\"refusal_cause\":{},\"detail\":{}}}",
            json_quote(&commit_str),
            json_quote(cause),
            json_quote(&error.to_string())
        );
        return Ok(3);
    }

    let elapsed = elapsed_ms(started);
    emit_log(&PackagingLogEvent {
        sha: &commit_str,
        artifact_sha256: &first_sha,
        target: &target,
        step: "rc_manifest_verify",
        elapsed_ms: elapsed,
        doctor_check: "binary_manifest_checksum",
        status: "pass",
        outcome: "verified",
        refusal_cause: None,
    });
    println!(
        "{{\"type\":\"release_candidate_manifest_verification\",\"schema_version\":1,\"source_commit\":{},\"verifying_key\":{},\"verified_assets\":{},\"outcome\":\"verified\"}}",
        json_quote(&commit_str),
        json_quote(&verifying_key_hex),
        observed.len()
    );
    Ok(0)
}

fn is_binary_asset_candidate(path: &str) -> bool {
    const NON_BINARY_SUFFIXES: [&str; 14] = [
        ".tar.gz", ".tgz", ".tar.xz", ".tar.zst", ".zip", ".sha256", ".sha512", ".sig", ".asc",
        ".json", ".txt", ".deb", ".rpm", ".msi",
    ];
    let name_matches = path == "fg" || path.ends_with("/fg") || path.starts_with("fg-");
    name_matches
        && !NON_BINARY_SUFFIXES
            .iter()
            .any(|suffix| path.ends_with(suffix))
}

pub(crate) fn parse_commit_oid(raw: &str) -> Result<GitOid, String> {
    let alg = match raw.len() {
        40 => GitHashAlgorithm::Sha1,
        64 => GitHashAlgorithm::Sha256,
        _ => {
            return Err(format!(
                "--source-commit must be 40-hex (SHA-1) or 64-hex (SHA-256), got {} bytes",
                raw.len()
            ));
        }
    };
    GitOid::from_hex(alg, raw).map_err(|_| format!("invalid --source-commit hex {raw:?}"))
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("duplicate {flag}"));
    }
    Ok(())
}

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create directory {}: {error}", parent.display()))?;
    }
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts
        .open(&tmp)
        .map_err(|error| format!("cannot create temp file {}: {error}", tmp.display()))?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {error}", tmp.display()));
    }
    drop(file);
    fs::rename(&tmp, path).map_err(|error| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {error}", path.display())
    })
}

pub(crate) struct PackagingLogEvent<'a> {
    pub sha: &'a str,
    pub artifact_sha256: &'a str,
    pub target: &'a str,
    pub step: &'a str,
    pub elapsed_ms: u64,
    pub doctor_check: &'a str,
    pub status: &'a str,
    pub outcome: &'a str,
    pub refusal_cause: Option<&'a str>,
}

pub(crate) fn emit_log(event: &PackagingLogEvent<'_>) {
    let refusal = event
        .refusal_cause
        .map_or_else(|| "null".to_owned(), json_quote);
    eprintln!(
        "{{\"type\":\"packaging_log\",\"schema_version\":1,\"sha\":{},\"artifact_sha256\":{},\"target\":{},\"step\":{},\"elapsed_ms\":{},\"doctor_check\":{},\"status\":{},\"outcome\":{},\"refusal_cause\":{refusal}}}",
        json_quote(event.sha),
        json_quote(event.artifact_sha256),
        json_quote(event.target),
        json_quote(event.step),
        event.elapsed_ms,
        json_quote(event.doctor_check),
        json_quote(event.status),
        json_quote(event.outcome),
    );
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

pub(crate) fn parse_hex_32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err("expected 64 lowercase hex characters".to_owned());
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| "invalid hex character".to_owned())?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| "invalid hex character".to_owned())?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}
