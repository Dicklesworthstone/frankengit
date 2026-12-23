#![forbid(unsafe_code)]

//! Biscuit-style asymmetric ephemeral Ed25519 capability-attenuation and
//! third-party discharge verification CLIs (`frankengit-8259`):
//!
//! - `fg agent mint-capability`: mints a root asymmetric capability token signed
//!   by `--issuer-key-file` (0600) and persists its initial ephemeral key (0600).
//! - `fg agent attenuate-capability`: unilateral OFFLINE attenuation (zero
//!   issuer secret, zero server round-trip), enforcing monotonic narrowing,
//!   consuming/zeroizing `--holder-key-file`, and deriving immutable `hop_capability_id`.
//! - `fg agent issue-discharge`: independent third-party Ed25519 verifier
//!   issues a bound `ThirdPartyDischargeBlock` over the final chain transcript
//!   and exact ECC commitment.
//! - `fg agent seal-capability`: current bearer produces the mandatory
//!   `FinalPossessionSeal` (defeating suffix-truncation attacks).
//! - `fg agent export-revocation-proof`: exports canonical `RevocationRootCommitment`
//!   and compact `O(log N)` `DelegationChainRevocationProof` from live storage.
//! - `fg agent verify-discharge`: verifies a complete submission either 100%
//!   OFFLINE (zero shared secrets!) or against live canonical `OneNode` storage.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fgit_agent::{CapabilityGrantPolicyMode, ClassSet, LogicalTime, OperationClass};
use fgit_crypto::{
    CapabilityToken, CapabilityVerificationContext, ChainCaveat, DelegationChainRevocationProof,
    EphemeralCapabilityKey, MAX_ENCODED_CAPABILITY_CHAIN_BYTES, MAX_ENCODED_REVOCATION_PROOF_BYTES,
    REVOCATION_ROOT_ENCODED_LEN, RevocationId, RevocationRootCommitment, RootCapabilityParams,
    SealedCapabilitySubmission, ThirdPartyCaveatSpec, ThirdPartyDischargeBlock,
    ThirdPartyDischargeParams, submission_revocable_ids, verify_sealed_capability_chain,
    zeroize_bytes_best_effort,
};
use fgit_node::{
    GitDaemonSessionTimeout, NodeCapabilityAdmissionExpectation, NodeConfig, OneNode,
    TerminationSignals,
};
use fgit_resource::{Grade, ResourceVector};
use fgit_schema::json::{Value, number, object, text};
use fgit_types::{GitHashAlgorithm, RefName, RepositoryId, RepositoryIncarnationId, TenantId};

use crate::agent_verify_ecc::write_atomic_private;

const MAX_KEY_FILE_BYTES: usize = 4 * 1024;

pub const MINT_USAGE: &str = "\
usage:
  fg agent mint-capability --issuer-key-file <0600-hex-seed> --ephemeral-key-out <0600-path>
    --token-out <path> --root-token-id <32hex-or-u128>
    --tenant <32hex> --repository <32hex> --object-format <sha1|sha256>
    --not-before-epoch <u64> --expires-epoch <u64> --max-bytes <u64> --ops <mask-or-csv>
    [--ephemeral-seed-file <0600-hex-seed>] [--ref-prefix <prefix>]...
    [--require-verifier-pubkey <64hex> [--expected-ecc <64hex>] [--max-discharge-expires <u64>]]...";

pub const ATTENUATE_USAGE: &str = "\
usage:
  fg agent attenuate-capability --token-in <path> --holder-key-file <0600-hex-seed>
    --next-key-out <0600-path> --token-out <path>
    [--next-seed-file <0600-hex-seed>]
    [--ref-prefix <prefix>]... [--max-bytes <u64>]
    [--not-before-epoch <u64>] [--expires-epoch <u64>] [--ops <mask-or-csv>]
    [--require-verifier-pubkey <64hex> [--expected-ecc <64hex>] [--max-discharge-expires <u64>]]...";

pub const ISSUE_DISCHARGE_USAGE: &str = "\
usage:
  fg agent issue-discharge --token-in <path> --verifier-key-file <0600-hex-seed>
    --discharge-out <path> --ecc-commitment <64hex>
    --tenant <32hex> --repository <32hex> --object-format <sha1|sha256>
    --issued-at-epoch <u64> --expires-epoch <u64>";

pub const SEAL_USAGE: &str = "\
usage:
  fg agent seal-capability --token-in <path> --holder-key-file <0600-hex-seed>
    --request-binding <64hex> [--discharge <path>]... --submission-out <path>";

pub const EXPORT_REVOCATION_USAGE: &str = "\
usage:
  fg agent export-revocation-proof <absolute-storage-root> <tenant-32hex> <repository-32hex>
    --trusted-local --expected-incarnation <32hex> [--object-format <sha1|sha256>]
    (--submission <path> | --token <path> | --id <32hex-or-u128>...)
    --root-out <path> --proof-out <path>";

pub const VERIFY_DISCHARGE_USAGE: &str = "\
usage:
  fg agent verify-discharge --submission <path> --issuer-pubkey <64hex>
    --tenant <32hex> --repository <32hex> --object-format <sha1|sha256>
    --requested-bytes <u64> --ops <mask-or-csv> --current-epoch <u64>
    --request-binding <64hex> [--target-ref <ref>] [--ecc-commitment <64hex>]
    [--producer-pubkey <64hex>]
    (--revocation-root <path> --revocation-proof <path> [--min-revocation-epoch <u64>]
     | --storage-root <abs-path> --expected-incarnation <32hex>)";

/// Formats a structured JSON error line for capability-chain CLI actions.
#[must_use]
pub fn error_json(action: &str, error: &str) -> String {
    let doc = object([
        ("type", text(format!("agent_{action}_error"))),
        ("schema_version", number(1)),
        ("complete", Value::Bool(false)),
        ("error", text(error)),
    ]);
    doc.encode(16_384).unwrap_or_else(|_| {
        "{\"type\":\"agent_capability_error\",\"schema_version\":1,\"complete\":false}".into()
    })
}

/// Executes `fg agent mint-capability ...`.
pub fn run_mint_capability(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{MINT_USAGE}");
        return Ok(0);
    }
    let mut issuer_key_file: Option<PathBuf> = None;
    let mut eph_key_out: Option<PathBuf> = None;
    let mut eph_seed_file: Option<PathBuf> = None;
    let mut token_out: Option<PathBuf> = None;
    let mut root_id_raw: Option<String> = None;
    let mut tenant_raw: Option<String> = None;
    let mut repo_raw: Option<String> = None;
    let mut format_raw: Option<String> = None;
    let mut not_before: Option<u64> = None;
    let mut expires: Option<u64> = None;
    let mut max_bytes: Option<u64> = None;
    let mut ops_raw: Option<String> = None;
    let mut caveats: Vec<ChainCaveat> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--help" | "-h" => {
                println!("{MINT_USAGE}");
                return Ok(0);
            }
            "--issuer-key-file" => {
                issuer_key_file = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--ephemeral-key-out" => {
                eph_key_out = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--ephemeral-seed-file" => {
                eph_seed_file = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--token-out" => token_out = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--root-token-id" => root_id_raw = Some(next_arg(args, &mut i, flag)?),
            "--tenant" => tenant_raw = Some(next_arg(args, &mut i, flag)?),
            "--repository" => repo_raw = Some(next_arg(args, &mut i, flag)?),
            "--object-format" => format_raw = Some(next_arg(args, &mut i, flag)?),
            "--not-before-epoch" => {
                not_before = Some(parse_u64(&next_arg(args, &mut i, flag)?, flag)?);
            }
            "--expires-epoch" => expires = Some(parse_u64(&next_arg(args, &mut i, flag)?, flag)?),
            "--max-bytes" => max_bytes = Some(parse_u64(&next_arg(args, &mut i, flag)?, flag)?),
            "--ops" => ops_raw = Some(next_arg(args, &mut i, flag)?),
            "--ref-prefix" => {
                let prefix = next_arg(args, &mut i, flag)?;
                caveats.push(ChainCaveat::RefPrefix(prefix.into_bytes()));
            }
            "--require-verifier-pubkey" => {
                let spec = parse_third_party_caveat(args, &mut i)?;
                caveats.push(ChainCaveat::ThirdPartyDischarge(spec));
            }
            other => {
                return Err(format!(
                    "unknown flag for `fg agent mint-capability`: {other}"
                ));
            }
        }
    }

    let mut issuer_seed =
        read_private_seed(&issuer_key_file.ok_or("--issuer-key-file is required")?)?;
    let mut eph_seed = match eph_seed_file {
        Some(path) => read_private_seed(&path)?,
        None => read_os_random_32()?,
    };
    let eph_out_path = eph_key_out.ok_or("--ephemeral-key-out is required")?;
    let tok_out_path = token_out.ok_or("--token-out is required")?;
    let root_token_id = parse_revocation_id(
        root_id_raw
            .as_deref()
            .ok_or("--root-token-id is required")?,
        "--root-token-id",
    )?;
    let tenant_id = parse_hex_16(
        tenant_raw.as_deref().ok_or("--tenant is required")?,
        "--tenant",
    )?;
    let repository_id = parse_hex_16(
        repo_raw.as_deref().ok_or("--repository is required")?,
        "--repository",
    )?;
    let hash_algorithm =
        parse_hash_alg(format_raw.as_deref().ok_or("--object-format is required")?)?;
    let ops_mask = parse_ops_mask(ops_raw.as_deref().ok_or("--ops is required")?)?;

    let mint_res = CapabilityToken::mint(
        &issuer_seed,
        eph_seed,
        RootCapabilityParams {
            root_token_id,
            tenant_id,
            repository_id,
            hash_algorithm,
            not_before_epoch: not_before.ok_or("--not-before-epoch is required")?,
            expires_at_epoch: expires.ok_or("--expires-epoch is required")?,
            max_bytes: max_bytes.ok_or("--max-bytes is required")?,
            allowed_operations_mask: ops_mask,
            caveats,
        },
    );
    zeroize_bytes_best_effort(&mut issuer_seed);
    zeroize_bytes_best_effort(&mut eph_seed);
    let (token, eph_key) = mint_res.map_err(|e| e.to_string())?;

    let encoded = token.encode().map_err(|e| e.to_string())?;
    let transcript = token
        .final_chain_transcript_digest()
        .map_err(|e| e.to_string())?;
    write_atomic_private(&tok_out_path, &encoded)?;
    write_private_seed_atomic(&eph_out_path, eph_key.seed_bytes_for_private_storage())?;

    let doc = object([
        ("type", text("agent_mint_capability")),
        ("schema_version", number(1)),
        ("issuer_pubkey", text(hex_bytes(&token.root.issuer_pubkey))),
        ("issuer_key_id", text(hex_bytes(&token.root.issuer_key_id))),
        ("root_token_id", text(hex_bytes(&token.root.root_token_id))),
        (
            "active_ephemeral_pubkey",
            text(hex_bytes(&token.active_ephemeral_pk())),
        ),
        (
            "final_chain_transcript_digest",
            text(hex_bytes(&transcript)),
        ),
        (
            "token_bytes",
            number(u64::try_from(encoded.len()).unwrap_or(u64::MAX)),
        ),
    ]);
    println!("{}", doc.encode(16_384).map_err(|e| e.to_string())?);
    Ok(0)
}

/// Executes `fg agent attenuate-capability ...` (100% OFFLINE unilateral narrowing).
pub fn run_attenuate_capability(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{ATTENUATE_USAGE}");
        return Ok(0);
    }
    let mut token_in: Option<PathBuf> = None;
    let mut holder_key_file: Option<PathBuf> = None;
    let mut next_key_out: Option<PathBuf> = None;
    let mut next_seed_file: Option<PathBuf> = None;
    let mut token_out: Option<PathBuf> = None;
    let mut caveats: Vec<ChainCaveat> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--help" | "-h" => {
                println!("{ATTENUATE_USAGE}");
                return Ok(0);
            }
            "--token-in" => token_in = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--holder-key-file" => {
                holder_key_file = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--next-key-out" => next_key_out = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--next-seed-file" => {
                next_seed_file = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--token-out" => token_out = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--ref-prefix" => {
                let prefix = next_arg(args, &mut i, flag)?;
                caveats.push(ChainCaveat::RefPrefix(prefix.into_bytes()));
            }
            "--max-bytes" => {
                caveats.push(ChainCaveat::MaxBytes(parse_u64(
                    &next_arg(args, &mut i, flag)?,
                    flag,
                )?));
            }
            "--not-before-epoch" => {
                caveats.push(ChainCaveat::NotBeforeEpoch(parse_u64(
                    &next_arg(args, &mut i, flag)?,
                    flag,
                )?));
            }
            "--expires-epoch" => {
                caveats.push(ChainCaveat::ExpiresAtEpoch(parse_u64(
                    &next_arg(args, &mut i, flag)?,
                    flag,
                )?));
            }
            "--ops" => {
                caveats.push(ChainCaveat::AllowedOperationsMask(parse_ops_mask(
                    &next_arg(args, &mut i, flag)?,
                )?));
            }
            "--require-verifier-pubkey" => {
                let spec = parse_third_party_caveat(args, &mut i)?;
                caveats.push(ChainCaveat::ThirdPartyDischarge(spec));
            }
            other => {
                return Err(format!(
                    "unknown flag for `fg agent attenuate-capability`: {other}"
                ));
            }
        }
    }

    let tok_bytes = read_regular_bounded(
        &token_in.ok_or("--token-in is required")?,
        MAX_ENCODED_CAPABILITY_CHAIN_BYTES,
        false,
    )?;
    let token = CapabilityToken::decode(&tok_bytes).map_err(|e| e.to_string())?;
    let mut holder_seed =
        read_private_seed(&holder_key_file.ok_or("--holder-key-file is required")?)?;
    let holder_key = EphemeralCapabilityKey::from_seed(holder_seed);
    zeroize_bytes_best_effort(&mut holder_seed);

    let mut next_seed = match next_seed_file {
        Some(path) => read_private_seed(&path)?,
        None => read_os_random_32()?,
    };
    let next_out_path = next_key_out.ok_or("--next-key-out is required")?;
    let tok_out_path = token_out.ok_or("--token-out is required")?;

    let att_res = token.attenuate(holder_key, next_seed, caveats);
    zeroize_bytes_best_effort(&mut next_seed);
    let (attenuated, next_key, hop_id) = att_res.map_err(|e| e.to_string())?;

    let encoded = attenuated.encode().map_err(|e| e.to_string())?;
    let transcript = attenuated
        .final_chain_transcript_digest()
        .map_err(|e| e.to_string())?;
    let chain_ids = attenuated
        .delegation_chain_ids()
        .map_err(|e| e.to_string())?;
    write_atomic_private(&tok_out_path, &encoded)?;
    write_private_seed_atomic(&next_out_path, next_key.seed_bytes_for_private_storage())?;

    let id_values: Vec<Value> = chain_ids.iter().map(|id| text(hex_bytes(id))).collect();
    let doc = object([
        ("type", text("agent_attenuate_capability")),
        ("schema_version", number(1)),
        (
            "hop_count",
            number(u64::try_from(attenuated.blocks.len()).unwrap_or(u64::MAX)),
        ),
        ("hop_capability_id", text(hex_bytes(&hop_id))),
        ("delegation_chain_ids", Value::Array(id_values)),
        (
            "active_ephemeral_pubkey",
            text(hex_bytes(&attenuated.active_ephemeral_pk())),
        ),
        (
            "final_chain_transcript_digest",
            text(hex_bytes(&transcript)),
        ),
        (
            "token_bytes",
            number(u64::try_from(encoded.len()).unwrap_or(u64::MAX)),
        ),
    ]);
    println!("{}", doc.encode(16_384).map_err(|e| e.to_string())?);
    Ok(0)
}

/// Executes `fg agent issue-discharge ...` (independent third-party verifier).
pub fn run_issue_discharge(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{ISSUE_DISCHARGE_USAGE}");
        return Ok(0);
    }
    let mut token_in: Option<PathBuf> = None;
    let mut verifier_key_file: Option<PathBuf> = None;
    let mut discharge_out: Option<PathBuf> = None;
    let mut ecc_raw: Option<String> = None;
    let mut tenant_raw: Option<String> = None;
    let mut repo_raw: Option<String> = None;
    let mut format_raw: Option<String> = None;
    let mut issued_at: Option<u64> = None;
    let mut expires_at: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--help" | "-h" => {
                println!("{ISSUE_DISCHARGE_USAGE}");
                return Ok(0);
            }
            "--token-in" => token_in = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--verifier-key-file" => {
                verifier_key_file = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--discharge-out" => discharge_out = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--ecc-commitment" => ecc_raw = Some(next_arg(args, &mut i, flag)?),
            "--tenant" => tenant_raw = Some(next_arg(args, &mut i, flag)?),
            "--repository" => repo_raw = Some(next_arg(args, &mut i, flag)?),
            "--object-format" => format_raw = Some(next_arg(args, &mut i, flag)?),
            "--issued-at-epoch" => {
                issued_at = Some(parse_u64(&next_arg(args, &mut i, flag)?, flag)?);
            }
            "--expires-epoch" => {
                expires_at = Some(parse_u64(&next_arg(args, &mut i, flag)?, flag)?);
            }
            other => {
                return Err(format!(
                    "unknown flag for `fg agent issue-discharge`: {other}"
                ));
            }
        }
    }

    let tok_bytes = read_regular_bounded(
        &token_in.ok_or("--token-in is required")?,
        MAX_ENCODED_CAPABILITY_CHAIN_BYTES,
        false,
    )?;
    let token = CapabilityToken::decode(&tok_bytes).map_err(|e| e.to_string())?;
    let mut verifier_seed =
        read_private_seed(&verifier_key_file.ok_or("--verifier-key-file is required")?)?;
    let out_path = discharge_out.ok_or("--discharge-out is required")?;

    let discharge_res = ThirdPartyDischargeBlock::issue(
        &verifier_seed,
        &token,
        ThirdPartyDischargeParams {
            ecc_commitment: parse_hex_32(
                ecc_raw.as_deref().ok_or("--ecc-commitment is required")?,
                "--ecc-commitment",
            )?,
            tenant_id: parse_hex_16(
                tenant_raw.as_deref().ok_or("--tenant is required")?,
                "--tenant",
            )?,
            repository_id: parse_hex_16(
                repo_raw.as_deref().ok_or("--repository is required")?,
                "--repository",
            )?,
            hash_algorithm: parse_hash_alg(
                format_raw.as_deref().ok_or("--object-format is required")?,
            )?,
            issued_at_epoch: issued_at.ok_or("--issued-at-epoch is required")?,
            expires_at_epoch: expires_at.ok_or("--expires-epoch is required")?,
        },
    );
    zeroize_bytes_best_effort(&mut verifier_seed);
    let discharge = discharge_res.map_err(|e| e.to_string())?;

    let encoded = discharge.encode();
    write_atomic_private(&out_path, &encoded)?;
    let doc = object([
        ("type", text("agent_issue_discharge")),
        ("schema_version", number(1)),
        (
            "verifier_pubkey",
            text(hex_bytes(&discharge.verifier_pubkey)),
        ),
        (
            "verifier_key_id",
            text(hex_bytes(&discharge.verifier_key_id)),
        ),
        (
            "final_chain_transcript_digest",
            text(hex_bytes(&discharge.final_chain_transcript_digest)),
        ),
        ("ecc_commitment", text(hex_bytes(&discharge.ecc_commitment))),
        (
            "discharge_bytes",
            number(u64::try_from(encoded.len()).unwrap_or(u64::MAX)),
        ),
    ]);
    println!("{}", doc.encode(16_384).map_err(|e| e.to_string())?);
    Ok(0)
}

/// Executes `fg agent seal-capability ...`.
pub fn run_seal_capability(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{SEAL_USAGE}");
        return Ok(0);
    }
    let mut token_in: Option<PathBuf> = None;
    let mut holder_key_file: Option<PathBuf> = None;
    let mut request_binding_raw: Option<String> = None;
    let mut discharge_paths: Vec<PathBuf> = Vec::new();
    let mut submission_out: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--help" | "-h" => {
                println!("{SEAL_USAGE}");
                return Ok(0);
            }
            "--token-in" => token_in = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--holder-key-file" => {
                holder_key_file = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--request-binding" => request_binding_raw = Some(next_arg(args, &mut i, flag)?),
            "--discharge" => discharge_paths.push(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--submission-out" => {
                submission_out = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            other => {
                return Err(format!(
                    "unknown flag for `fg agent seal-capability`: {other}"
                ));
            }
        }
    }

    let tok_bytes = read_regular_bounded(
        &token_in.ok_or("--token-in is required")?,
        MAX_ENCODED_CAPABILITY_CHAIN_BYTES,
        false,
    )?;
    let token = CapabilityToken::decode(&tok_bytes).map_err(|e| e.to_string())?;
    let mut holder_seed =
        read_private_seed(&holder_key_file.ok_or("--holder-key-file is required")?)?;
    let holder_key = EphemeralCapabilityKey::from_seed(holder_seed);
    zeroize_bytes_best_effort(&mut holder_seed);

    let request_binding = parse_hex_32(
        request_binding_raw
            .as_deref()
            .ok_or("--request-binding is required")?,
        "--request-binding",
    )?;
    let mut discharges = Vec::with_capacity(discharge_paths.len());
    for dpath in &discharge_paths {
        let dbytes = read_regular_bounded(dpath, MAX_ENCODED_CAPABILITY_CHAIN_BYTES, false)?;
        discharges.push(ThirdPartyDischargeBlock::decode(&dbytes).map_err(|e| e.to_string())?);
    }

    let out_path = submission_out.ok_or("--submission-out is required")?;
    let submission = token
        .seal_submission(&holder_key, request_binding, discharges)
        .map_err(|e| e.to_string())?;
    drop(holder_key);

    let encoded = submission.encode().map_err(|e| e.to_string())?;
    let transcript = submission
        .token
        .final_chain_transcript_digest()
        .map_err(|e| e.to_string())?;
    write_atomic_private(&out_path, &encoded)?;

    let doc = object([
        ("type", text("agent_seal_capability")),
        ("schema_version", number(1)),
        (
            "hop_count",
            number(u64::try_from(submission.token.blocks.len()).unwrap_or(u64::MAX)),
        ),
        (
            "final_chain_transcript_digest",
            text(hex_bytes(&transcript)),
        ),
        (
            "request_binding_digest",
            text(hex_bytes(&submission.final_seal.request_binding_digest)),
        ),
        (
            "discharge_count",
            number(u64::try_from(submission.discharges.len()).unwrap_or(u64::MAX)),
        ),
        (
            "submission_bytes",
            number(u64::try_from(encoded.len()).unwrap_or(u64::MAX)),
        ),
    ]);
    println!("{}", doc.encode(16_384).map_err(|e| e.to_string())?);
    Ok(0)
}

/// Executes `fg agent export-revocation-proof ...` against live canonical `OneNode` storage.
pub fn run_export_revocation_proof(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{EXPORT_REVOCATION_USAGE}");
        return Ok(0);
    }
    if args.len() < 3 {
        return Err(
            "usage requires <absolute-storage-root> <tenant-32hex> <repository-32hex>".into(),
        );
    }
    let storage_root = PathBuf::from(&args[0]);
    if !storage_root.is_absolute() {
        return Err("storage root must be an absolute path".into());
    }
    let tenant = TenantId::from_bytes(parse_hex_16(&args[1], "<tenant-id>")?);
    let repository = RepositoryId::from_bytes(parse_hex_16(&args[2], "<repository-id>")?);

    let mut trusted_local = false;
    let mut expected_incarnation: Option<RepositoryIncarnationId> = None;
    let mut object_format = GitHashAlgorithm::Sha256;
    let mut submission_path: Option<PathBuf> = None;
    let mut token_path: Option<PathBuf> = None;
    let mut explicit_ids: Vec<RevocationId> = Vec::new();
    let mut root_out: Option<PathBuf> = None;
    let mut proof_out: Option<PathBuf> = None;

    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--help" | "-h" => {
                println!("{EXPORT_REVOCATION_USAGE}");
                return Ok(0);
            }
            "--trusted-local" => trusted_local = true,
            "--expected-incarnation" => {
                expected_incarnation = Some(RepositoryIncarnationId::from_bytes(parse_hex_16(
                    &next_arg(args, &mut i, flag)?,
                    flag,
                )?));
            }
            "--object-format" => {
                object_format = parse_hash_alg(&next_arg(args, &mut i, flag)?)?;
            }
            "--submission" => submission_path = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--token" => token_path = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--id" => {
                explicit_ids.push(parse_revocation_id(&next_arg(args, &mut i, flag)?, flag)?);
            }
            "--root-out" => root_out = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--proof-out" => proof_out = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            other => {
                return Err(format!(
                    "unknown flag for `fg agent export-revocation-proof`: {other}"
                ));
            }
        }
    }

    if !trusted_local {
        return Err("--trusted-local is required for local storage proof export".into());
    }
    let expected_inc = expected_incarnation.ok_or("--expected-incarnation is required")?;
    let root_out_path = root_out.ok_or("--root-out is required")?;
    let proof_out_path = proof_out.ok_or("--proof-out is required")?;

    let mut ids = explicit_ids;
    if let Some(spath) = submission_path {
        let sbytes = read_regular_bounded(&spath, MAX_ENCODED_CAPABILITY_CHAIN_BYTES, false)?;
        let sub = SealedCapabilitySubmission::decode(&sbytes).map_err(|e| e.to_string())?;
        ids.extend(submission_revocable_ids(&sub).map_err(|e| e.to_string())?);
    }
    if let Some(tpath) = token_path {
        let tbytes = read_regular_bounded(&tpath, MAX_ENCODED_CAPABILITY_CHAIN_BYTES, false)?;
        let tok = CapabilityToken::decode(&tbytes).map_err(|e| e.to_string())?;
        ids.extend(tok.all_revocable_ids().map_err(|e| e.to_string())?);
    }
    if ids.is_empty() {
        return Err("provide --submission, --token, or at least one --id".into());
    }

    let _signals =
        TerminationSignals::install().map_err(|e| format!("install termination signals: {e}"))?;
    let cfg = NodeConfig::new(storage_root, tenant, repository)
        .with_object_format(object_format)
        .with_expected_repository_incarnation(expected_inc)
        .with_git_daemon_session_timeout(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(30))
                .map_err(|e| format!("session timeout: {e}"))?,
        );
    let node = OneNode::open_existing(cfg).map_err(|e| format!("open repository: {e}"))?;
    let res = {
        let req = crate::command_request_context(&node);
        node.runtime()
            .block_on(node.prove_capability_chain_non_revocation_in(&req, &ids))
    };
    let shutdown_res = node.shutdown();
    let (root, proof) = res.map_err(|e| format!("export revocation proof refused: {e}"))?;
    shutdown_res.map_err(|e| format!("node shutdown failed: {e}"))?;

    let root_bytes = root.encode();
    let proof_bytes = proof.encode().map_err(|e| e.to_string())?;
    write_atomic_private(&root_out_path, &root_bytes)?;
    write_atomic_private(&proof_out_path, &proof_bytes)?;

    let checked: Vec<Value> = proof
        .entries
        .iter()
        .map(|e| text(hex_bytes(&e.id)))
        .collect();
    let doc = object([
        ("type", text("agent_export_revocation_proof")),
        ("schema_version", number(1)),
        ("revocation_root_epoch", number(root.revocation_root_epoch)),
        ("leaf_count", number(root.leaf_count)),
        (
            "merkle_root",
            text(hex_bytes(root.merkle_root.bytes().as_bytes())),
        ),
        ("checked_ids", Value::Array(checked)),
        (
            "proof_bytes",
            number(u64::try_from(proof_bytes.len()).unwrap_or(u64::MAX)),
        ),
    ]);
    println!("{}", doc.encode(16_384).map_err(|e| e.to_string())?);
    Ok(0)
}

/// Executes `fg agent verify-discharge ...` — 100% OFFLINE zero-shared-secret
/// verifier (or live `OneNode` authority verifier when `--storage-root` is given).
pub fn run_verify_discharge(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!("{VERIFY_DISCHARGE_USAGE}");
        return Ok(0);
    }
    let mut submission_path: Option<PathBuf> = None;
    let mut issuer_pk_raw: Option<String> = None;
    let mut producer_pk_raw: Option<String> = None;
    let mut tenant_raw: Option<String> = None;
    let mut repo_raw: Option<String> = None;
    let mut format_raw: Option<String> = None;
    let mut target_ref_raw: Option<String> = None;
    let mut requested_bytes: Option<u64> = None;
    let mut ops_raw: Option<String> = None;
    let mut current_epoch: Option<u64> = None;
    let mut req_binding_raw: Option<String> = None;
    let mut ecc_raw: Option<String> = None;
    let mut rev_root_path: Option<PathBuf> = None;
    let mut rev_proof_path: Option<PathBuf> = None;
    let mut min_rev_epoch: u64 = 0;
    let mut storage_root: Option<PathBuf> = None;
    let mut expected_incarnation: Option<RepositoryIncarnationId> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--help" | "-h" => {
                println!("{VERIFY_DISCHARGE_USAGE}");
                return Ok(0);
            }
            "--submission" => submission_path = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--issuer-pubkey" => issuer_pk_raw = Some(next_arg(args, &mut i, flag)?),
            "--producer-pubkey" => producer_pk_raw = Some(next_arg(args, &mut i, flag)?),
            "--tenant" => tenant_raw = Some(next_arg(args, &mut i, flag)?),
            "--repository" => repo_raw = Some(next_arg(args, &mut i, flag)?),
            "--object-format" => format_raw = Some(next_arg(args, &mut i, flag)?),
            "--target-ref" => target_ref_raw = Some(next_arg(args, &mut i, flag)?),
            "--requested-bytes" => {
                requested_bytes = Some(parse_u64(&next_arg(args, &mut i, flag)?, flag)?);
            }
            "--ops" => ops_raw = Some(next_arg(args, &mut i, flag)?),
            "--current-epoch" => {
                current_epoch = Some(parse_u64(&next_arg(args, &mut i, flag)?, flag)?);
            }
            "--request-binding" => req_binding_raw = Some(next_arg(args, &mut i, flag)?),
            "--ecc-commitment" => ecc_raw = Some(next_arg(args, &mut i, flag)?),
            "--revocation-root" => {
                rev_root_path = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--revocation-proof" => {
                rev_proof_path = Some(PathBuf::from(next_arg(args, &mut i, flag)?));
            }
            "--min-revocation-epoch" => {
                min_rev_epoch = parse_u64(&next_arg(args, &mut i, flag)?, flag)?;
            }
            "--storage-root" => storage_root = Some(PathBuf::from(next_arg(args, &mut i, flag)?)),
            "--expected-incarnation" => {
                expected_incarnation = Some(RepositoryIncarnationId::from_bytes(parse_hex_16(
                    &next_arg(args, &mut i, flag)?,
                    flag,
                )?));
            }
            other => {
                return Err(format!(
                    "unknown flag for `fg agent verify-discharge`: {other}"
                ));
            }
        }
    }

    let sub_bytes = read_regular_bounded(
        &submission_path.ok_or("--submission is required")?,
        MAX_ENCODED_CAPABILITY_CHAIN_BYTES,
        false,
    )?;
    let submission = SealedCapabilitySubmission::decode(&sub_bytes).map_err(|e| e.to_string())?;
    let trusted_issuer_pubkey = parse_hex_32(
        issuer_pk_raw
            .as_deref()
            .ok_or("--issuer-pubkey is required")?,
        "--issuer-pubkey",
    )?;
    let producer_pubkey = match producer_pk_raw.as_deref() {
        Some(hex) => Some(parse_hex_32(hex, "--producer-pubkey")?),
        None => None,
    };
    let tenant_bytes = parse_hex_16(
        tenant_raw.as_deref().ok_or("--tenant is required")?,
        "--tenant",
    )?;
    let repo_bytes = parse_hex_16(
        repo_raw.as_deref().ok_or("--repository is required")?,
        "--repository",
    )?;
    let hash_algorithm =
        parse_hash_alg(format_raw.as_deref().ok_or("--object-format is required")?)?;
    let req_bytes = requested_bytes.ok_or("--requested-bytes is required")?;
    let ops_mask = parse_ops_mask(ops_raw.as_deref().ok_or("--ops is required")?)?;
    let now_epoch = current_epoch.ok_or("--current-epoch is required")?;
    let request_binding_digest = parse_hex_32(
        req_binding_raw
            .as_deref()
            .ok_or("--request-binding is required")?,
        "--request-binding",
    )?;
    let ecc_commitment = match ecc_raw.as_deref() {
        Some(hex) => Some(parse_hex_32(hex, "--ecc-commitment")?),
        None => None,
    };

    let (verified, mode_label) = if let Some(sroot) = storage_root {
        if !sroot.is_absolute() {
            return Err("--storage-root must be an absolute path".into());
        }
        let expected_inc = expected_incarnation.ok_or("--expected-incarnation is required")?;
        let target_ref_parsed = match target_ref_raw.as_deref() {
            Some(r) => Some(
                RefName::try_new(r.as_bytes()).map_err(|e| format!("invalid --target-ref: {e}"))?,
            ),
            None => None,
        };
        let supplied_proof = match rev_proof_path {
            Some(ppath) => {
                let pbytes =
                    read_regular_bounded(&ppath, MAX_ENCODED_REVOCATION_PROOF_BYTES, false)?;
                Some(DelegationChainRevocationProof::decode(&pbytes).map_err(|e| e.to_string())?)
            }
            None => None,
        };
        let raw_ops_u16 = u16::try_from(ops_mask)
            .map_err(|_| "--ops contains bits outside fgit-agent ClassSet".to_owned())?;
        let class_set = ClassSet::from_bits(raw_ops_u16).map_err(|e| e.to_string())?;
        let cfg = NodeConfig::new(
            sroot,
            TenantId::from_bytes(tenant_bytes),
            RepositoryId::from_bytes(repo_bytes),
        )
        .with_object_format(hash_algorithm)
        .with_expected_repository_incarnation(expected_inc)
        .with_git_daemon_session_timeout(
            GitDaemonSessionTimeout::try_new(Duration::from_secs(30))
                .map_err(|e| format!("session timeout: {e}"))?,
        );
        let node = OneNode::open_existing(cfg).map_err(|e| format!("open repository: {e}"))?;
        let expectation = NodeCapabilityAdmissionExpectation {
            trusted_issuer_pubkey,
            producer_pubkey,
            target_ref: target_ref_parsed.as_ref(),
            requested_quota: ResourceVector::single(Grade::Bytes, req_bytes),
            requested_operations: class_set,
            logical_now: LogicalTime::new(now_epoch),
            request_binding_digest,
            ecc_commitment,
            supplied_revocation_proof: supplied_proof.as_ref(),
        };
        let res = {
            let req = crate::command_request_context(&node);
            node.runtime()
                .block_on(node.verify_attenuated_capability_submission_in(
                    &req,
                    Some(&submission),
                    CapabilityGrantPolicyMode::RequireAsymmetricChain,
                    &expectation,
                ))
        };
        let shutdown_res = node.shutdown();
        let verified_opt = res.map_err(|e| e.to_string())?;
        shutdown_res.map_err(|e| format!("node shutdown failed: {e}"))?;
        let verified = verified_opt.ok_or("missing verified capability artifact")?;
        (verified, "live_authority_node")
    } else {
        let root_bytes = read_regular_bounded(
            &rev_root_path.ok_or("--revocation-root is required for offline verification")?,
            REVOCATION_ROOT_ENCODED_LEN,
            false,
        )?;
        let rev_root = RevocationRootCommitment::decode(&root_bytes).map_err(|e| e.to_string())?;
        let proof_bytes = read_regular_bounded(
            &rev_proof_path.ok_or("--revocation-proof is required for offline verification")?,
            MAX_ENCODED_REVOCATION_PROOF_BYTES,
            false,
        )?;
        let rev_proof =
            DelegationChainRevocationProof::decode(&proof_bytes).map_err(|e| e.to_string())?;

        let ctx = CapabilityVerificationContext {
            trusted_issuer_pubkey,
            producer_pubkey,
            tenant_id: tenant_bytes,
            repository_id: repo_bytes,
            hash_algorithm,
            target_ref: target_ref_raw.as_deref().map(str::as_bytes),
            requested_bytes: req_bytes,
            requested_operations_mask: ops_mask,
            current_epoch: now_epoch,
            request_binding_digest,
            ecc_commitment,
            revocation_root: &rev_root,
            min_revocation_epoch: min_rev_epoch,
            revocation_proof: &rev_proof,
        };
        let verified =
            verify_sealed_capability_chain(&submission, &ctx).map_err(|e| e.to_string())?;
        (verified, "offline_zero_secret")
    };

    let chain_ids: Vec<Value> = verified
        .delegation_chain_ids
        .iter()
        .map(|id| text(hex_bytes(id)))
        .collect();
    let verifier_ids: Vec<Value> = verified
        .verified_verifier_key_ids
        .iter()
        .map(|id| text(hex_bytes(id)))
        .collect();
    let doc = object([
        ("type", text("agent_verify_discharge")),
        ("schema", text("frankengit.agent.capability_verify.v1")),
        ("schema_version", number(1)),
        ("verified", Value::Bool(true)),
        ("mode", text(mode_label)),
        (
            "hop_count",
            number(u64::try_from(verified.hop_count).unwrap_or(u64::MAX)),
        ),
        ("root_token_id", text(hex_bytes(&verified.root_token_id))),
        ("delegation_chain_ids", Value::Array(chain_ids)),
        ("verified_verifier_key_ids", Value::Array(verifier_ids)),
        (
            "final_chain_transcript_digest",
            text(hex_bytes(&verified.final_chain_transcript_digest)),
        ),
        (
            "effective_max_bytes",
            number(verified.effective_scope.max_bytes),
        ),
        (
            "effective_not_before_epoch",
            number(verified.effective_scope.not_before_epoch),
        ),
        (
            "effective_expires_at_epoch",
            number(verified.effective_scope.expires_at_epoch),
        ),
        (
            "effective_operations_mask",
            number(verified.effective_scope.allowed_operations_mask),
        ),
        (
            "verified_revocation_epoch",
            number(verified.verified_revocation_epoch),
        ),
    ]);
    println!("{}", doc.encode(16_384).map_err(|e| e.to_string())?);
    Ok(0)
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    let val = args
        .get(*idx)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    *idx += 1;
    Ok(val.clone())
}

fn parse_third_party_caveat(
    args: &[String],
    i: &mut usize,
) -> Result<ThirdPartyCaveatSpec, String> {
    let pubkey_hex = next_arg(args, i, "--require-verifier-pubkey")?;
    let verifier_pubkey = parse_hex_32(&pubkey_hex, "--require-verifier-pubkey")?;
    let mut expected_ecc: Option<[u8; 32]> = None;
    let mut max_expires: Option<u64> = None;
    while let Some(peek) = args.get(*i).map(String::as_str) {
        match peek {
            "--expected-ecc" => {
                *i += 1;
                expected_ecc = Some(parse_hex_32(
                    &next_arg(args, i, "--expected-ecc")?,
                    "--expected-ecc",
                )?);
            }
            "--max-discharge-expires" => {
                *i += 1;
                max_expires = Some(parse_u64(
                    &next_arg(args, i, "--max-discharge-expires")?,
                    "--max-discharge-expires",
                )?);
            }
            _ => break,
        }
    }
    ThirdPartyCaveatSpec::new(verifier_pubkey, expected_ecc, max_expires).map_err(|e| e.to_string())
}

fn read_private_seed(path: &Path) -> Result<[u8; 32], String> {
    let mut raw = read_regular_bounded(path, MAX_KEY_FILE_BYTES, true)?;
    let trimmed = core::str::from_utf8(&raw)
        .map_err(|_| format!("{} must be valid UTF-8 hex", path.display()))?
        .trim()
        .to_owned();
    for b in &mut raw {
        *b = core::hint::black_box(0);
    }
    parse_hex_32(&trimmed, "private key file")
}

fn write_private_seed_atomic(path: &Path, seed: &[u8; 32]) -> Result<(), String> {
    let mut encoded = format!("{}\n", hex_bytes(seed)).into_bytes();
    let res = write_atomic_private(path, &encoded);
    for b in &mut encoded {
        *b = core::hint::black_box(0);
    }
    res
}

fn read_os_random_32() -> Result<[u8; 32], String> {
    let mut file = File::open("/dev/urandom")
        .map_err(|e| format!("unable to open /dev/urandom for ephemeral keygen: {e}"))?;
    let mut buf = [0_u8; 32];
    file.read_exact(&mut buf)
        .map_err(|e| format!("unable to read 32 bytes from /dev/urandom: {e}"))?;
    Ok(buf)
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

fn parse_u64(raw: &str, label: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid u64 for {label}: {raw:?}"))
}

fn parse_ops_mask(raw: &str) -> Result<u64, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex --ops mask {raw:?}"));
    }
    if let Ok(num) = raw.parse::<u64>() {
        return Ok(num);
    }
    let mut mask = 0_u64;
    for token in raw.split(',') {
        let name = token.trim();
        let matched = OperationClass::ALL
            .iter()
            .find(|c| c.as_str() == name)
            .ok_or_else(|| format!("unknown operation class in --ops: {name:?}"))?;
        mask |= u64::from(matched.bit());
    }
    if mask == 0 {
        return Err("--ops must select at least one operation class".into());
    }
    Ok(mask)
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

fn parse_revocation_id(raw: &str, label: &str) -> Result<RevocationId, String> {
    if raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_hex_16(raw, label);
    }
    let val = raw
        .parse::<u128>()
        .map_err(|_| format!("invalid {label}: expected 32 hex chars or decimal u128"))?;
    Ok(val.to_be_bytes())
}

fn parse_hex_16(raw: &str, label: &str) -> Result<[u8; 16], String> {
    let bytes = decode_hex(raw, 16, label)?;
    let mut out = [0_u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex(raw, 32, label)?;
    let mut out = [0_u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_hex(raw: &str, expected_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    if raw.len() != expected_bytes * 2 {
        return Err(format!(
            "{label} must be exactly {} hex characters (got {})",
            expected_bytes * 2,
            raw.len()
        ));
    }
    let mut out = Vec::with_capacity(expected_bytes);
    let bytes = raw.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or_else(|| format!("{label} contains non-hex byte"))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| format!("{label} contains non-hex byte"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_crypto::{DsseEd25519SigningKey, RevocationTree};

    #[test]
    fn cli_end_to_end_mint_attenuate_discharge_seal_and_offline_zero_secret_verify() {
        let dir =
            std::env::temp_dir().join(format!("fgit-cap-chain-cli-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let issuer_seed = [0x11_u8; 32];
        let verifier_seed = [0x22_u8; 32];
        let issuer_pk = *DsseEd25519SigningKey::from_seed(issuer_seed)
            .verifying_key()
            .as_bytes();
        let verifier_pk = *DsseEd25519SigningKey::from_seed(verifier_seed)
            .verifying_key()
            .as_bytes();

        let issuer_key_path = dir.join("issuer.key");
        let verifier_key_path = dir.join("verifier.key");
        write_private_seed_atomic(&issuer_key_path, &issuer_seed).unwrap();
        write_private_seed_atomic(&verifier_key_path, &verifier_seed).unwrap();

        let ek1_path = dir.join("ek1.key");
        let ek2_path = dir.join("ek2.key");
        let root_tok_path = dir.join("root.tok");
        let worker_tok_path = dir.join("worker.tok");
        let discharge_path = dir.join("discharge.bin");
        let sub_path = dir.join("submission.bin");
        let rev_root_path = dir.join("rev.root");
        let rev_proof_path = dir.join("rev.proof");

        let tenant_hex = "11".repeat(16);
        let repo_hex = "22".repeat(16);
        let ecc_hex = "88".repeat(32);
        let bind_hex = "77".repeat(32);

        // 1. Mint root token.
        let mint_args: Vec<String> = [
            "--issuer-key-file",
            issuer_key_path.to_str().unwrap(),
            "--ephemeral-key-out",
            ek1_path.to_str().unwrap(),
            "--token-out",
            root_tok_path.to_str().unwrap(),
            "--root-token-id",
            "00000000000000000000000000000007",
            "--tenant",
            &tenant_hex,
            "--repository",
            &repo_hex,
            "--object-format",
            "sha256",
            "--not-before-epoch",
            "1",
            "--expires-epoch",
            "1000",
            "--max-bytes",
            "65536",
            "--ops",
            "treefs_workspace,prepare_publication,publish_ref_transaction",
            "--ref-prefix",
            "refs/heads/agent/",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(run_mint_capability(&mint_args).unwrap(), 0);

        // 2. Offline unilateral attenuation (zero issuer secret!).
        let att_args: Vec<String> = [
            "--token-in",
            root_tok_path.to_str().unwrap(),
            "--holder-key-file",
            ek1_path.to_str().unwrap(),
            "--next-key-out",
            ek2_path.to_str().unwrap(),
            "--token-out",
            worker_tok_path.to_str().unwrap(),
            "--ref-prefix",
            "refs/heads/agent/task-1",
            "--max-bytes",
            "8192",
            "--expires-epoch",
            "500",
            "--ops",
            "prepare_publication,publish_ref_transaction",
            "--require-verifier-pubkey",
            &hex_bytes(&verifier_pk),
            "--expected-ecc",
            &ecc_hex,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(run_attenuate_capability(&att_args).unwrap(), 0);

        // 3. Independent third-party verifier issues bound discharge.
        let dis_args: Vec<String> = [
            "--token-in",
            worker_tok_path.to_str().unwrap(),
            "--verifier-key-file",
            verifier_key_path.to_str().unwrap(),
            "--discharge-out",
            discharge_path.to_str().unwrap(),
            "--ecc-commitment",
            &ecc_hex,
            "--tenant",
            &tenant_hex,
            "--repository",
            &repo_hex,
            "--object-format",
            "sha256",
            "--issued-at-epoch",
            "10",
            "--expires-epoch",
            "400",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(run_issue_discharge(&dis_args).unwrap(), 0);

        // 4. Worker seals submission with ek2.
        let seal_args: Vec<String> = [
            "--token-in",
            worker_tok_path.to_str().unwrap(),
            "--holder-key-file",
            ek2_path.to_str().unwrap(),
            "--request-binding",
            &bind_hex,
            "--discharge",
            discharge_path.to_str().unwrap(),
            "--submission-out",
            sub_path.to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(run_seal_capability(&seal_args).unwrap(), 0);

        // 5. Build offline revocation root & proof (with zero secrets!) and verify-discharge!
        let sub = SealedCapabilitySubmission::decode(&fs::read(&sub_path).unwrap()).unwrap();
        let rev_tree = RevocationTree::build([0x11; 16], [0x22; 16], 3, [0x44; 32], []).unwrap();
        let ids = submission_revocable_ids(&sub).unwrap();
        let rev_proof = rev_tree.prove_chain_non_revocation(&ids).unwrap();
        write_atomic_private(&rev_root_path, &rev_tree.root().encode()).unwrap();
        write_atomic_private(&rev_proof_path, &rev_proof.encode().unwrap()).unwrap();

        let ver_args: Vec<String> = [
            "--submission",
            sub_path.to_str().unwrap(),
            "--issuer-pubkey",
            &hex_bytes(&issuer_pk),
            "--tenant",
            &tenant_hex,
            "--repository",
            &repo_hex,
            "--object-format",
            "sha256",
            "--target-ref",
            "refs/heads/agent/task-1",
            "--requested-bytes",
            "4096",
            "--ops",
            "publish_ref_transaction",
            "--current-epoch",
            "100",
            "--request-binding",
            &bind_hex,
            "--ecc-commitment",
            &ecc_hex,
            "--revocation-root",
            rev_root_path.to_str().unwrap(),
            "--revocation-proof",
            rev_proof_path.to_str().unwrap(),
            "--min-revocation-epoch",
            "3",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(run_verify_discharge(&ver_args).unwrap(), 0);

        // Widening target ref to refs/heads/main MUST fail!
        let mut bad_ref_args = ver_args;
        for slot in &mut bad_ref_args {
            if slot == "refs/heads/agent/task-1" {
                *slot = "refs/heads/main".to_owned();
            }
        }
        assert!(run_verify_discharge(&bad_ref_args).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
