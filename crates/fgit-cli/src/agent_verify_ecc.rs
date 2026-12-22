#![forbid(unsafe_code)]

//! Independent external Ed25519 verifier attestation CLI (`fg agent verify-ecc`)
//! and operator monotonic capability/verifier-key revocation CLI
//! (`fg agent revoke-capability`) (`frankengit-harden-agent-ecc-verifier-graph007-ig0k`).
//!
//! Security & containment invariants:
//! - Private key files (`--verifier-key-file`) reject symlinks/FIFOs and require
//!   private permissions (`0600` on Unix) before reading; key bytes are NEVER echoed.
//! - Output attestation files are written via private temp-file + `fsync` + atomic
//!   rename so cancellation/SIGINT can never leave a partial/corrupt attestation.
//! - `fg agent revoke-capability` passes the explicit authenticated `--principal`
//!   directly to `OneNode::publish_capability_revocations_durable_in` (eliminating
//!   any hardcoded sentinel principal) and cleanly drains `node.shutdown()`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fgit_agent::{
    CapabilityId, MAX_VERIFIER_ATTESTATION_BYTES, PartyFacts, VERIFIER_ATTESTATION_DOMAIN_V2,
    VERIFIER_ATTESTATION_SCHEMA_VERSION, VerifierAttestationEnvelope, VerifierAttestationPayload,
    derive_verifier_key_id,
};
use fgit_crypto::{DigestAlgorithm, DsseEd25519SigningKey, sha256_digest};
use fgit_node::{
    GitDaemonSessionTimeout, NodeConfig, OneNode, TerminationSignals,
    current_authority_unix_seconds,
};
use fgit_schema::json::{self, Value, number, object, text};
use fgit_types::{
    Digest, DigestBytes, GitHashAlgorithm, PrincipalId, RepositoryId, RepositoryIncarnationId,
    TenantId,
};

const MAX_KEY_FILE_BYTES: usize = 4 * 1024;
const MAX_MANIFEST_BYTES: usize = MAX_VERIFIER_ATTESTATION_BYTES;
static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(1);

const JSON_LIMITS: json::Limits = json::Limits {
    input: MAX_MANIFEST_BYTES,
    depth: 12,
    nodes: 1_024,
    items: 128,
    string: 8_192,
};

pub const VERIFY_ECC_USAGE: &str = "\
usage:
  fg agent verify-ecc --verifier-key-file <private-0600-hex-seed-file> --output <attestation-json-path>
    (--candidate-manifest <candidate-manifest-json>
     | --tenant <32hex> --repository <32hex> --object-format <sha1|sha256>
       --ecc-id <64hex> --base-head-id <64hex> --closure-root <64hex>
       --check-receipt <64hex> [--check-receipt <64hex>...])
    [--verifier-facts-seed <u64>]
    [--workspace-id <u128>] [--credentials-id <u128>] [--harness-id <u128>]
    [--context-id <u128>] [--oracle-id <u128>] [--sponsor-id <u128>] [--human-id <u128>]
    [--issued-at-epoch <u64>] [--expires-at-epoch <u64>]
    [--verdict <upheld|rejected>]

Independently signs a domain-separated (frankengit/verifier-attestation/v1) Ed25519
VerifierAttestationEnvelope over exact candidate commitments and writes it atomically (0600).
Exit 0: attestation written; 2: refusal or usage error.";

pub const REVOKE_CAPABILITY_USAGE: &str = "\
usage:
  fg agent revoke-capability <absolute-storage-root> <tenant-id-hex> <repository-id-hex>
    --trusted-local --principal <32hex> --expected-incarnation <32hex>
    [--object-format <sha1|sha256>]
    (--capability-id <u128-or-32hex> | --verifier-pubkey <64hex>)...
    [--evidence-root <64hex>]

Durably publishes monotonic capability and/or verifier-key revocations via ordinary
RepositoryAuthorityHead CAS under the explicit authenticated --principal.
Exit 0: published; 2: refusal or usage error.";

/// Formats a structured JSON error line for `fg agent verify-ecc` / `revoke-capability`.
#[must_use]
pub fn error_json(action: &str, error: &str) -> String {
    let doc = object([
        ("type", text(format!("agent_{action}_error"))),
        ("schema_version", number(1)),
        ("complete", Value::Bool(false)),
        ("error", text(error)),
    ]);
    doc.encode(16_384).unwrap_or_else(|_| {
        "{\"type\":\"agent_error\",\"schema_version\":1,\"complete\":false}".into()
    })
}

/// Executes `fg agent verify-ecc ...`.
pub fn run_verify_ecc(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{VERIFY_ECC_USAGE}");
        return Ok(0);
    }
    let mut key_file: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut tenant_hex: Option<String> = None;
    let mut repo_hex: Option<String> = None;
    let mut format_str: Option<String> = None;
    let mut ecc_id_hex: Option<String> = None;
    let mut base_head_hex: Option<String> = None;
    let mut closure_root_hex: Option<String> = None;
    let mut check_receipts_hex: Vec<String> = Vec::new();
    let mut facts_seed: Option<u64> = None;
    let mut workspace_id: Option<u128> = None;
    let mut credentials_id: Option<u128> = None;
    let mut harness_id: Option<u128> = None;
    let mut context_id: Option<u128> = None;
    let mut oracle_id: Option<u128> = None;
    let mut sponsor_id: Option<u128> = None;
    let mut human_id: Option<u128> = None;
    let mut issued_at_epoch: Option<u64> = None;
    let mut expires_at_epoch: Option<u64> = None;
    let mut upheld = true;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            let v = args
                .get(*idx)
                .ok_or_else(|| format!("missing value for {name}"))?;
            *idx += 1;
            Ok(v.clone())
        };
        match flag {
            "--help" | "-h" => {
                println!("{VERIFY_ECC_USAGE}");
                return Ok(0);
            }
            "--verifier-key-file" => key_file = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--output" => output_path = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--candidate-manifest" => manifest_path = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--tenant" => tenant_hex = Some(next_val(&mut i, flag)?),
            "--repository" => repo_hex = Some(next_val(&mut i, flag)?),
            "--object-format" => format_str = Some(next_val(&mut i, flag)?),
            "--ecc-id" => ecc_id_hex = Some(next_val(&mut i, flag)?),
            "--base-head-id" => base_head_hex = Some(next_val(&mut i, flag)?),
            "--closure-root" => closure_root_hex = Some(next_val(&mut i, flag)?),
            "--check-receipt" => {
                if check_receipts_hex.len() >= fgit_agent::MAX_ATTESTATION_CHECK_RECEIPTS {
                    return Err("too many --check-receipt flags".into());
                }
                check_receipts_hex.push(next_val(&mut i, flag)?);
            }
            "--verifier-facts-seed" => {
                let raw = next_val(&mut i, flag)?;
                facts_seed = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --verifier-facts-seed {raw:?}"))?,
                );
            }
            "--workspace-id" => {
                workspace_id = Some(parse_u128_arg(&next_val(&mut i, flag)?, flag)?)
            }
            "--credentials-id" => {
                credentials_id = Some(parse_u128_arg(&next_val(&mut i, flag)?, flag)?);
            }
            "--harness-id" => harness_id = Some(parse_u128_arg(&next_val(&mut i, flag)?, flag)?),
            "--context-id" => context_id = Some(parse_u128_arg(&next_val(&mut i, flag)?, flag)?),
            "--oracle-id" => oracle_id = Some(parse_u128_arg(&next_val(&mut i, flag)?, flag)?),
            "--sponsor-id" => sponsor_id = Some(parse_u128_arg(&next_val(&mut i, flag)?, flag)?),
            "--human-id" => human_id = Some(parse_u128_arg(&next_val(&mut i, flag)?, flag)?),
            "--issued-at-epoch" => {
                let raw = next_val(&mut i, flag)?;
                issued_at_epoch = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --issued-at-epoch {raw:?}"))?,
                );
            }
            "--expires-at-epoch" => {
                let raw = next_val(&mut i, flag)?;
                expires_at_epoch = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --expires-at-epoch {raw:?}"))?,
                );
            }
            "--verdict" => match next_val(&mut i, flag)?.as_str() {
                "upheld" => upheld = true,
                "rejected" => upheld = false,
                other => {
                    return Err(format!(
                        "--verdict must be upheld or rejected, got {other:?}"
                    ));
                }
            },
            other => return Err(format!("unknown flag for `fg agent verify-ecc`: {other}")),
        }
    }

    let key_path = key_file.ok_or("--verifier-key-file is required")?;
    let out_path = output_path.ok_or("--output is required")?;

    let seed_bytes = read_private_ed25519_seed(&key_path)?;
    let signing_key = DsseEd25519SigningKey::from_seed(seed_bytes);
    let verifier_pubkey = *signing_key.verifying_key().as_bytes();
    let verifier_key_id = derive_verifier_key_id(&verifier_pubkey);

    let (
        tenant_id,
        repository_id,
        hash_algorithm,
        ecc_id,
        base_head_id,
        proposed_closure_root,
        check_receipt_digests,
    ) = if let Some(mpath) = manifest_path {
        let raw = read_regular_bounded(&mpath, MAX_MANIFEST_BYTES, false)?;
        let parsed = json::parse_with(&raw, JSON_LIMITS).map_err(|e| e.to_string())?;
        let obj = parsed
            .object()
            .ok_or("candidate manifest must be a JSON object")?;
        let tenant = parse_hex_16(req_str(obj, "tenant_id")?, "tenant_id")?;
        let repo = parse_hex_16(req_str(obj, "repository_id")?, "repository_id")?;
        let alg = parse_hash_alg(req_str(obj, "hash_algorithm")?)?;
        let ecc = parse_hex_32(req_str(obj, "ecc_id")?, "ecc_id")?;
        let head = parse_hex_32(req_str(obj, "base_head_id")?, "base_head_id")?;
        let closure = parse_hex_32(
            req_str(obj, "proposed_closure_root")?,
            "proposed_closure_root",
        )?;
        let mut receipts = vec![parse_hex_32(
            req_str(obj, "check_report_sha256")?,
            "check_report_sha256",
        )?];
        for extra in &check_receipts_hex {
            receipts.push(parse_hex_32(extra, "--check-receipt")?);
        }
        (tenant, repo, alg, ecc, head, closure, receipts)
    } else {
        let tenant = parse_hex_16(
            tenant_hex.as_deref().ok_or("--tenant is required")?,
            "--tenant",
        )?;
        let repo = parse_hex_16(
            repo_hex.as_deref().ok_or("--repository is required")?,
            "--repository",
        )?;
        let alg = parse_hash_alg(format_str.as_deref().ok_or("--object-format is required")?)?;
        let ecc = parse_hex_32(
            ecc_id_hex.as_deref().ok_or("--ecc-id is required")?,
            "--ecc-id",
        )?;
        let head = parse_hex_32(
            base_head_hex
                .as_deref()
                .ok_or("--base-head-id is required")?,
            "--base-head-id",
        )?;
        let closure = parse_hex_32(
            closure_root_hex
                .as_deref()
                .ok_or("--closure-root is required")?,
            "--closure-root",
        )?;
        if check_receipts_hex.is_empty() {
            return Err("at least one --check-receipt is required".into());
        }
        let mut receipts = Vec::with_capacity(check_receipts_hex.len());
        for r in &check_receipts_hex {
            receipts.push(parse_hex_32(r, "--check-receipt")?);
        }
        (tenant, repo, alg, ecc, head, closure, receipts)
    };

    let now_unix = current_authority_unix_seconds();
    let issued_at_epoch = issued_at_epoch.unwrap_or(now_unix);
    let expires_at_epoch =
        expires_at_epoch.unwrap_or_else(|| issued_at_epoch.saturating_add(3_600));

    // Signing never establishes independence: caller-supplied flags are stored
    // strictly as audit metadata while `OneNode` derives independence ONLY from
    // canonical repository verifier-key enrollment (`AggregateId::VerifierKey`).
    let _ = facts_seed;
    let verifier_party_facts = PartyFacts {
        workspace: workspace_id,
        credentials: credentials_id,
        model_harness: harness_id,
        context: context_id,
        oracle: oracle_id,
        sponsor: sponsor_id,
        human: human_id,
    };

    let payload = VerifierAttestationPayload {
        schema_version: VERIFIER_ATTESTATION_SCHEMA_VERSION,
        tenant_id,
        repository_id,
        hash_algorithm,
        ecc_id,
        base_head_id,
        proposed_closure_root,
        check_receipt_digests,
        verifier_pubkey,
        verifier_key_id,
        verifier_party_facts,
        issued_at_epoch,
        expires_at_epoch,
        upheld,
    };
    let envelope =
        VerifierAttestationEnvelope::sign(payload, &signing_key).map_err(|e| e.to_string())?;
    let attestation_sha256 = envelope.attestation_sha256().map_err(|e| e.to_string())?;
    let json_text = envelope.to_json().map_err(|e| e.to_string())?;
    write_atomic_private(&out_path, json_text.as_bytes())?;

    let receipt = object([
        ("type", text("agent_verify_ecc")),
        (
            "schema_version",
            number(u64::from(VERIFIER_ATTESTATION_SCHEMA_VERSION)),
        ),
        ("complete", Value::Bool(true)),
        ("domain", text(VERIFIER_ATTESTATION_DOMAIN_V2)),
        ("verifier_pubkey", text(encode_hex(&verifier_pubkey))),
        ("verifier_key_id", text(format!("{verifier_key_id:032x}"))),
        ("hash_algorithm", text(hash_algorithm.as_str())),
        ("ecc_id", text(encode_hex(&ecc_id))),
        ("base_head_id", text(encode_hex(&base_head_id))),
        (
            "proposed_closure_root",
            text(encode_hex(&proposed_closure_root)),
        ),
        ("issued_at_epoch", number(issued_at_epoch)),
        ("expires_at_epoch", number(expires_at_epoch)),
        ("attestation_sha256", text(encode_hex(&attestation_sha256))),
        ("upheld", Value::Bool(upheld)),
        ("independence_source", text("canonical_enrollment_only")),
        ("output_path", text(out_path.to_string_lossy())),
    ]);
    let rendered = receipt
        .encode(16_384)
        .map_err(|e| format!("failed to encode receipt: {e}"))?;
    println!("{rendered}");
    Ok(0)
}

/// Executes `fg agent revoke-capability ...`.
pub fn run_revoke_capability(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{REVOKE_CAPABILITY_USAGE}");
        return Ok(0);
    }
    if args.len() < 4 {
        return Err(REVOKE_CAPABILITY_USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    if !storage.is_absolute() {
        return Err("storage root must be an absolute path".into());
    }
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| format!("invalid tenant id: {e}"))?;
    let repository =
        RepositoryId::from_hex(&args[2]).map_err(|e| format!("invalid repository id: {e}"))?;

    let mut trusted = false;
    let mut principal: Option<PrincipalId> = None;
    let mut incarnation: Option<RepositoryIncarnationId> = None;
    let mut format = GitHashAlgorithm::Sha1;
    let mut capability_ids: Vec<CapabilityId> = Vec::new();
    let mut evidence_root_bytes: Option<[u8; 32]> = None;

    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            let v = args
                .get(*idx)
                .ok_or_else(|| format!("missing value for {name}"))?;
            *idx += 1;
            Ok(v.clone())
        };
        match flag {
            "--help" | "-h" => {
                println!("{REVOKE_CAPABILITY_USAGE}");
                return Ok(0);
            }
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--principal" => {
                let raw = next_val(&mut i, flag)?;
                principal = Some(
                    PrincipalId::from_hex(&raw).map_err(|e| format!("invalid --principal: {e}"))?,
                );
            }
            "--expected-incarnation" => {
                let raw = next_val(&mut i, flag)?;
                incarnation = Some(
                    RepositoryIncarnationId::from_hex(&raw)
                        .map_err(|e| format!("invalid --expected-incarnation: {e}"))?,
                );
            }
            "--object-format" => {
                format = parse_hash_alg(&next_val(&mut i, flag)?)?;
            }
            "--capability-id" => {
                let raw = next_val(&mut i, flag)?;
                capability_ids.push(CapabilityId::new(parse_u128_arg(&raw, flag)?));
            }
            "--verifier-pubkey" => {
                let raw = next_val(&mut i, flag)?;
                let pubkey = parse_hex_32(&raw, flag)?;
                capability_ids.push(CapabilityId::new(derive_verifier_key_id(&pubkey)));
            }
            "--evidence-root" => {
                let raw = next_val(&mut i, flag)?;
                evidence_root_bytes = Some(parse_hex_32(&raw, flag)?);
            }
            other => {
                return Err(format!(
                    "unknown flag for `fg agent revoke-capability`: {other}"
                ));
            }
        }
    }

    if !trusted {
        return Err("--trusted-local is required for local capability revocation".into());
    }
    let revoker_principal = principal.ok_or("--principal is required")?;
    let expected_incarnation = incarnation.ok_or("--expected-incarnation is required")?;
    if capability_ids.is_empty() {
        return Err("at least one --capability-id or --verifier-pubkey is required".into());
    }
    let evidence_bytes = evidence_root_bytes.unwrap_or_else(|| {
        let mut preimage = b"frankengit/cli-capability-revocation-evidence/v1\0".to_vec();
        preimage.extend_from_slice(revoker_principal.as_bytes());
        for cap in &capability_ids {
            preimage.extend_from_slice(&cap.value().to_be_bytes());
        }
        sha256_digest(&preimage)
    });
    let evidence_root = Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&evidence_bytes).map_err(|e| e.to_string())?,
    );

    let signals = TerminationSignals::install().map_err(|e| e.to_string())?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(storage, tenant, repository)
            .with_object_format(format)
            .with_expected_repository_incarnation(expected_incarnation),
    )
    .map_err(|e| e.to_string())?;
    node.bring_into_service_at_current_head()
        .map_err(|e| e.to_string())?;

    let lifetime = Duration::from_secs(30).min(crate::command_timeout_duration());
    let request = node.command_request_context(Some(
        GitDaemonSessionTimeout::try_new(lifetime).map_err(|e| e.to_string())?,
    ));

    let outcome = signals
        .run_request_with_liveness(node.runtime(), &request, |req| {
            node.runtime()
                .block_on(node.publish_capability_revocations_durable_in(
                    req,
                    revoker_principal,
                    &capability_ids,
                    evidence_root,
                ))
        })
        .map_err(|e| e.to_string())?;
    let shutdown = node.shutdown().map_err(|e| e.to_string());
    let (pub_result, cleanup, _live) = outcome;
    cleanup.map_err(|e| e.to_string())?;
    shutdown?;

    let new_head = pub_result.map_err(|e| e.to_string())?;
    let revoked_vals: Vec<Value> = capability_ids
        .iter()
        .map(|c| text(format!("{:032x}", c.value())))
        .collect();
    let doc = object([
        ("type", text("agent_revoke_capability")),
        ("schema_version", number(1)),
        ("complete", Value::Bool(true)),
        ("revoker_principal", text(revoker_principal.to_string())),
        ("new_head_id", text(new_head.to_string())),
        ("revoked_capability_ids", Value::Array(revoked_vals)),
    ]);
    let rendered = doc
        .encode(16_384)
        .map_err(|e| format!("failed to encode revocation receipt: {e}"))?;
    println!("{rendered}");
    Ok(0)
}

fn read_private_ed25519_seed(path: &Path) -> Result<[u8; 32], String> {
    let raw = read_regular_bounded(path, MAX_KEY_FILE_BYTES, true)?;
    let trimmed = core::str::from_utf8(&raw)
        .map_err(|_| "verifier key file must be valid UTF-8 hex")?
        .trim();
    parse_hex_32(trimmed, "--verifier-key-file")
}

fn read_regular_bounded(
    path: &Path,
    max_bytes: usize,
    require_private: bool,
) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("unable to stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{} must be a regular file (symlinks/FIFOs refused)",
            path.display()
        ));
    }
    #[cfg(unix)]
    if require_private {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "{} must have private permissions (0600); observed {:04o}",
                path.display(),
                meta.mode() & 0o777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private;
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{} is {} bytes; exceeds {} byte ceiling",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("unable to read {}: {e}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "{} grew past {} byte ceiling during read",
            path.display(),
            max_bytes
        ));
    }
    Ok(bytes)
}

pub(crate) fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("output path {} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("unable to create parent dir {}: {e}", parent.display()))?;
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".fgit-atomic-{}-{}-{seq}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("out"),
        std::process::id(),
    );
    let tmp_path = parent.join(tmp_name);
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file: File = open
        .open(&tmp_path)
        .map_err(|e| format!("unable to create temp file {}: {e}", tmp_path.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("unable to write {}: {err}", tmp_path.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "unable to rename temp file to {}: {err}",
            path.display()
        ));
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn parse_hash_alg(raw: &str) -> Result<GitHashAlgorithm, String> {
    match raw {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        other => Err(format!(
            "--object-format must be sha1 or sha256, got {other:?}"
        )),
    }
}

fn parse_u128_arg(raw: &str, flag: &str) -> Result<u128, String> {
    if raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(u128::from_be_bytes(parse_hex_16(raw, flag)?));
    }
    raw.parse::<u128>()
        .map_err(|_| format!("invalid u128 or 32-hex value for {flag}: {raw:?}"))
}

fn req_str<'a>(obj: &'a json::Object, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::text)
        .ok_or_else(|| format!("candidate manifest missing string field '{key}'"))
}

fn parse_hex_16(raw: &str, field: &str) -> Result<[u8; 16], String> {
    let bytes = decode_hex_exact(raw, 16, field)?;
    <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| format!("invalid 16-byte {field}"))
}

fn parse_hex_32(raw: &str, field: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex_exact(raw, 32, field)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| format!("invalid 32-byte {field}"))
}

fn decode_hex_exact(raw: &str, expected: usize, field: &str) -> Result<Vec<u8>, String> {
    if raw.len() != expected * 2 {
        return Err(format!(
            "{field} must be {} hex chars (got {})",
            expected * 2,
            raw.len()
        ));
    }
    let mut out = Vec::with_capacity(expected);
    for pair in raw.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| format!("invalid hex in {field}"))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| format!("invalid hex in {field}"))?;
        out.push((hi << 4) | lo);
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
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_agent::VerifierAttestationExpectation;
    use std::collections::BTreeSet;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn verify_ecc_cli_writes_atomic_signed_envelope_and_refuses_non_private_key() {
        let dir = std::env::temp_dir().join(format!("fgit-verify-ecc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let key_path = dir.join("verifier.key");
        let seed_hex = "33".repeat(32);
        write_atomic_private(&key_path, seed_hex.as_bytes()).expect("write private key");

        let out_path = dir.join("att.json");
        let args = vec_s(&[
            "--verifier-key-file",
            key_path.to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
            "--tenant",
            &"aa".repeat(16),
            "--repository",
            &"bb".repeat(16),
            "--object-format",
            "sha256",
            "--ecc-id",
            &"cc".repeat(32),
            "--base-head-id",
            &"dd".repeat(32),
            "--closure-root",
            &"ee".repeat(32),
            "--check-receipt",
            &"77".repeat(32),
            "--issued-at-epoch",
            "5",
            "--expires-at-epoch",
            "500",
        ]);
        assert_eq!(run_verify_ecc(&args).expect("verify-ecc"), 0);
        let raw = fs::read(&out_path).expect("read att");
        let env = VerifierAttestationEnvelope::from_json_bounded(&raw).expect("parse att");
        let prod_pk = *DsseEd25519SigningKey::from_seed([0x11; 32])
            .verifying_key()
            .as_bytes();
        let spon_pk = *DsseEd25519SigningKey::from_seed([0x22; 32])
            .verifying_key()
            .as_bytes();
        let exp = VerifierAttestationExpectation {
            tenant_id: [0xaa; 16],
            repository_id: [0xbb; 16],
            hash_algorithm: GitHashAlgorithm::Sha256,
            ecc_id: [0xcc; 32],
            base_head_id: [0xdd; 32],
            proposed_closure_root: [0xee; 32],
            required_check_receipt_digests: vec![[0x77; 32]],
            producer_pubkey: Some(prod_pk),
            sponsor_pubkey: Some(spon_pk),
            enrolled_verifiers: vec![fgit_agent::EnrolledVerifierTrustRecord {
                verifier_key_id: env.payload.verifier_key_id,
                public_key: env.payload.verifier_pubkey,
                established_facts: PartyFacts::all_unreported(),
            }],
            revoked_verifier_keys: BTreeSet::new(),
            revoked_verifier_pubkeys: BTreeSet::new(),
            current_epoch: 10,
        };
        assert!(env.verify(&exp).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod");
            assert!(
                run_verify_ecc(&args).is_err(),
                "world-readable verifier key file must be refused"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
