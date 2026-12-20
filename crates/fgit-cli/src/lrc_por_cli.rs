#![forbid(unsafe_code)]
//! CLI surface for Hierarchical LRC (`DUR-002-LRC-V3`, `--erasure-profile lrc-8-2-2|lrc-6-2-2`,
//! rollback `--erasure-profile striped-raptorq`), zero-download `fg repair audit-por`, and
//! `fg doctor --audit-durability` emitting SHA-256-committed `GalaxyBrainCard` durability
//! receipts (`frankengit-1vgmt`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, CardScalar, GalaxyBrainCard, GalaxyBrainCardSpec,
};
use fgit_node::storage_maintenance::{
    LrcPoRAuditOptions, LrcPoRAuditReport, LrcProtectOptions, LrcRepairOptions,
    StripedProtectOptions, StripedRepairOptions,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_raptorq::{LrcGeometry, StripeGeometry};
use fgit_repair::{DEFAULT_POR_CHALLENGES, MAX_POR_CHALLENGES, MAX_POR_PROOF_WIRE_BYTES};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitHashAlgorithm, RepositoryAuthorityHeadId, RepositoryId, TenantId,
};

const AUDIT_POR_USAGE: &str =
    "usage: fg repair audit-por <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--expected-head <snapshot-token>]
  [--erasure-profile lrc-8-2-2|lrc-6-2-2]
  --domain-store <dir>... [--allow-logical-domain-test-only]
  [--key-file <private-key-file>]
  [--nonce-hex <64-hex-chars>] [--challenges <1..64>]
  [--heal | --apply] [--explain] [--json]

Runs zero-download challenge-response Proofs of Retrievability (PoR §11.10) across
every DUR-002-LRC-V3 shard (< 32 KiB proof wire budget per shard). Dry-run by default:
reports failed domains without writing. Pass --heal (or --apply) to repair failed
shards via O(k/l) local XOR (50% bandwidth cut) or global RFC 6330 RaptorQ fallback
after live RepositoryAuthorityHead revalidation.
Exit 0: all shards verified (or healed when --heal); 3: unhealed corruption detected; 2: error.";

const DOCTOR_DURABILITY_USAGE: &str =
    "usage: fg doctor --audit-durability <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--expected-head <snapshot-token>]
  [--erasure-profile lrc-8-2-2|lrc-6-2-2]
  --domain-store <dir>... [--allow-logical-domain-test-only]
  [--key-file <private-key-file>]
  [--nonce-hex <64-hex-chars>] [--challenges <1..64>]
  [--heal | --apply] [--explain] [--json]

Executes a live zero-download PoR durability audit over DUR-002-LRC-V3 custody and
emits a SHA-256-committed GalaxyBrainCard receipt (`frankengit-1vgmt`/`frankengit-gj1zu`).
Exit 0: healthy (or healed when --heal); 3: unhealed corruption detected; 2: error.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ErasureProfileChoice {
    Lrc(LrcGeometry),
    StripedRollback,
}

fn parse_erasure_profile(raw: &str) -> Result<ErasureProfileChoice, String> {
    match raw {
        "lrc-8-2-2" => Ok(ErasureProfileChoice::Lrc(LrcGeometry::preset_8_2_2())),
        "lrc-6-2-2" => Ok(ErasureProfileChoice::Lrc(LrcGeometry::preset_6_2_2())),
        "striped-raptorq" => Ok(ErasureProfileChoice::StripedRollback),
        other => Err(format!(
            "unknown --erasure-profile {other:?}; expected lrc-8-2-2, lrc-6-2-2, or striped-raptorq"
        )),
    }
}

/// Returns true if `fg repair <subcmd> ...` should be handled by the LRC/PoR
/// dispatcher (either `audit-por`, an explicit `--erasure-profile`, or
/// `--profile lrc-8-2-2|lrc-6-2-2`). Legacy `fg repair` invocations pass through
/// untouched to `maintenance::run_repair`.
#[must_use]
pub fn should_handle_repair(args: &[String]) -> bool {
    let Some(sub) = args.first().map(String::as_str) else {
        return false;
    };
    if sub == "audit-por" {
        return true;
    }
    if matches!(sub, "protect" | "run") {
        let mut idx = 1_usize;
        while idx < args.len() {
            if args[idx] == "--erasure-profile" {
                return true;
            }
            if args[idx] == "--profile"
                && args
                    .get(idx + 1)
                    .is_some_and(|v| matches!(v.as_str(), "lrc-8-2-2" | "lrc-6-2-2"))
            {
                return true;
            }
            idx += 1;
        }
    }
    false
}

/// Dispatches `fg repair` LRC/PoR commands (`protect`/`run` with `--erasure-profile`,
/// and `audit-por`).
pub fn run_repair_lrc_or_por(args: &[String]) -> Result<u8, String> {
    match args.first().map(String::as_str) {
        Some("protect") => run_lrc_or_rollback_protect(&args[1..]),
        Some("run") => run_lrc_or_rollback_repair(&args[1..]),
        Some("audit-por") => run_audit_por(&args[1..], false),
        _ => Err("unsupported LRC/PoR repair subcommand".into()),
    }
}

/// Dispatches `fg doctor --audit-durability ...`, stripping the `--audit-durability`
/// marker and running the live PoR durability audit with a SHA-256 `GalaxyBrainCard`.
pub fn run_doctor_audit_durability(args: &[String]) -> Result<u8, String> {
    let filtered: Vec<String> = args
        .iter()
        .filter(|a| a.as_str() != "--audit-durability")
        .cloned()
        .collect();
    if filtered.iter().any(|a| a == "--help" || a == "-h") {
        writeln!(std::io::stdout().lock(), "{DOCTOR_DURABILITY_USAGE}")
            .map_err(|e| e.to_string())?;
        return Ok(0);
    }
    run_audit_por(&filtered, true)
}

fn open_service_node(
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
) -> Result<OneNode, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(storage, tenant, repository).with_object_format(format),
    )
    .map_err(|e| e.to_string())?;
    node.bring_into_service_at_current_head()
        .map(|_| ())
        .map_err(|e| e.to_string())?;
    Ok(node)
}

fn run_lrc_or_rollback_protect(args: &[String]) -> Result<u8, String> {
    if args.len() < 4 || args[0].is_empty() {
        return Err("usage: fg repair protect <storage-root> <tenant-id> <repository-id> --trusted-local --erasure-profile lrc-8-2-2|lrc-6-2-2|striped-raptorq --domain-store <dir>... [--allow-logical-domain-test-only]".into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;

    let mut format = None;
    let mut trusted = false;
    let mut expected_head = None;
    let mut erasure_profile: Option<ErasureProfileChoice> = None;
    let mut domain_stores: Vec<PathBuf> = Vec::new();
    let mut allow_logical = false;
    let mut key_file = None;
    let mut stripe_k = None;
    let mut stripe_m = None;
    let mut migrate_from_unstriped = false;

    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => trusted = true,
            "--allow-logical-domain-test-only" => allow_logical = true,
            "--migrate-from-unstriped" => migrate_from_unstriped = true,
            _ => {
                let value = args
                    .get(idx)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                idx += 1;
                match flag {
                    "--object-format" => set_once(&mut format, parse_format(value)?, flag)?,
                    "--expected-head" => set_once(&mut expected_head, parse_head(value)?, flag)?,
                    "--erasure-profile" | "--profile" => {
                        set_once(&mut erasure_profile, parse_erasure_profile(value)?, flag)?;
                    }
                    "--domain-store" | "--custody-dir" => domain_stores.push(PathBuf::from(value)),
                    "--key-file" => set_once(&mut key_file, PathBuf::from(value), flag)?,
                    "--stripe-k" => {
                        let parsed: u16 = value
                            .parse()
                            .map_err(|_| "invalid --stripe-k integer".to_owned())?;
                        set_once(&mut stripe_k, parsed, flag)?;
                    }
                    "--stripe-m" => {
                        let parsed: u16 = value
                            .parse()
                            .map_err(|_| "invalid --stripe-m integer".to_owned())?;
                        set_once(&mut stripe_m, parsed, flag)?;
                    }
                    _ => return Err(format!("unknown fg repair protect option {flag}")),
                }
            }
        }
    }
    if !trusted {
        return Err("--trusted-local is required for fg repair protect".into());
    }
    let choice = erasure_profile.ok_or("missing --erasure-profile")?;
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = crate::command_request_context(&node);

    match choice {
        ErasureProfileChoice::Lrc(geometry) => {
            let options = LrcProtectOptions {
                expected_head,
                domain_stores,
                geometry,
                allow_logical_domain_test_only: allow_logical,
                key_file,
                key_ring: None,
            };
            let result = node
                .runtime()
                .block_on(node.protect_raptorq_lrc_in(&request, options));
            let close = node.shutdown().err().map(|e| e.to_string());
            let report = result.map_err(|e| e.to_string())?;
            let line = format!(
                "{{\"schema\":\"frankengit.cli.repair.protect_lrc.v1\",\"authority_head\":{},\"snapshot_token\":{},\"durable_class\":{},\"coding_profile\":{},\"lrc_k\":{},\"lrc_l\":{},\"lrc_g\":{},\"domain_count\":{},\"key_epoch\":{},\"all_distinct_devices\":{},\"non_claim\":{},\"objects_in_closure\":{},\"objects_protected\":{},\"chunked_large_objects_protected\":{},\"chunks_created\":{},\"raw_object_bytes\":{},\"total_lrc_shard_bytes\":{},\"total_manifest_bytes\":{},\"total_lrc_stored_bytes\":{},\"total_storage_amplification_per_mille\":{},\"node_closed\":{}}}",
                quote(&report.authority_head.to_string()),
                quote(&head_token(report.authority_head)),
                quote(report.durable_class),
                quote(report.coding_profile),
                report.lrc_k,
                report.lrc_l,
                report.lrc_g,
                report.domain_count,
                report.key_epoch,
                report.all_distinct_devices,
                report.non_claim.map_or_else(|| "null".to_owned(), quote),
                report.objects_in_closure,
                report.objects_protected,
                report.chunked_large_objects_protected,
                report.chunks_created,
                report.raw_object_bytes,
                report.total_lrc_shard_bytes,
                report.total_manifest_bytes,
                report.total_lrc_stored_bytes,
                report.total_storage_amplification_per_mille,
                close.is_none(),
            );
            writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
            if let Some(error) = close {
                return Err(error);
            }
            Ok(0)
        }
        ErasureProfileChoice::StripedRollback => {
            let geometry = match (stripe_k, stripe_m) {
                (Some(k), Some(m)) => StripeGeometry::new(k, m).map_err(|e| e.to_string())?,
                (Some(k), None) => StripeGeometry::new(k, 2).map_err(|e| e.to_string())?,
                (None, Some(m)) => StripeGeometry::new(6, m).map_err(|e| e.to_string())?,
                (None, None) => StripeGeometry::preset_6_2(),
            };
            let options = StripedProtectOptions {
                expected_head,
                domain_stores,
                geometry,
                allow_logical_domain_test_only: allow_logical,
                key_file,
                key_ring: None,
                migrate_from_unstriped,
            };
            let result = node
                .runtime()
                .block_on(node.protect_raptorq_striped_in(&request, options));
            let close = node.shutdown().err().map(|e| e.to_string());
            let report = result.map_err(|e| e.to_string())?;
            let line = format!(
                "{{\"schema\":\"frankengit.cli.repair.protect_striped.v1\",\"authority_head\":{},\"snapshot_token\":{},\"durable_class\":{},\"coding_profile\":{},\"erasure_profile_rollback\":\"striped-raptorq\",\"stripe_k\":{},\"stripe_m\":{},\"domain_count\":{},\"key_epoch\":{},\"all_distinct_devices\":{},\"non_claim\":{},\"objects_in_closure\":{},\"objects_protected\":{},\"chunked_large_objects_protected\":{},\"chunks_created\":{},\"raw_object_bytes\":{},\"total_striped_shard_bytes\":{},\"total_manifest_bytes\":{},\"total_striped_stored_bytes\":{},\"total_storage_amplification_per_mille\":{},\"migration_activated\":{},\"legacy_unstriped_retained\":{},\"node_closed\":{}}}",
                quote(&report.authority_head.to_string()),
                quote(&head_token(report.authority_head)),
                quote(report.durable_class),
                quote(report.coding_profile),
                report.stripe_k,
                report.stripe_m,
                report.domain_count,
                report.key_epoch,
                report.all_distinct_devices,
                report.non_claim.map_or_else(|| "null".to_owned(), quote),
                report.objects_in_closure,
                report.objects_protected,
                report.chunked_large_objects_protected,
                report.chunks_created,
                report.raw_object_bytes,
                report.total_striped_shard_bytes,
                report.total_manifest_bytes,
                report.total_striped_stored_bytes,
                report.total_storage_amplification_per_mille,
                report.migration_activated,
                report.legacy_unstriped_retained,
                close.is_none(),
            );
            writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
            if let Some(error) = close {
                return Err(error);
            }
            Ok(0)
        }
    }
}

fn run_lrc_or_rollback_repair(args: &[String]) -> Result<u8, String> {
    if args.len() < 4 || args[0].is_empty() {
        return Err("usage: fg repair run <storage-root> <tenant-id> <repository-id> --trusted-local --erasure-profile lrc-8-2-2|lrc-6-2-2|striped-raptorq --domain-store <dir>... [--apply] [--allow-logical-domain-test-only]".into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;

    let mut format = None;
    let mut trusted = false;
    let mut apply = false;
    let mut expected_head = None;
    let mut erasure_profile: Option<ErasureProfileChoice> = None;
    let mut domain_stores: Vec<PathBuf> = Vec::new();
    let mut allow_logical = false;
    let mut heal_missing_domains = true;
    let mut key_file = None;
    let mut stripe_k = None;
    let mut stripe_m = None;

    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => trusted = true,
            "--apply" => apply = true,
            "--allow-logical-domain-test-only" => allow_logical = true,
            "--no-heal-domains" => heal_missing_domains = false,
            _ => {
                let value = args
                    .get(idx)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                idx += 1;
                match flag {
                    "--object-format" => set_once(&mut format, parse_format(value)?, flag)?,
                    "--expected-head" => set_once(&mut expected_head, parse_head(value)?, flag)?,
                    "--erasure-profile" | "--profile" => {
                        set_once(&mut erasure_profile, parse_erasure_profile(value)?, flag)?;
                    }
                    "--domain-store" | "--custody-dir" => domain_stores.push(PathBuf::from(value)),
                    "--key-file" => set_once(&mut key_file, PathBuf::from(value), flag)?,
                    "--stripe-k" => {
                        let parsed: u16 = value
                            .parse()
                            .map_err(|_| "invalid --stripe-k integer".to_owned())?;
                        set_once(&mut stripe_k, parsed, flag)?;
                    }
                    "--stripe-m" => {
                        let parsed: u16 = value
                            .parse()
                            .map_err(|_| "invalid --stripe-m integer".to_owned())?;
                        set_once(&mut stripe_m, parsed, flag)?;
                    }
                    _ => return Err(format!("unknown fg repair run option {flag}")),
                }
            }
        }
    }
    if !trusted {
        return Err("--trusted-local is required for fg repair run".into());
    }
    let choice = erasure_profile.ok_or("missing --erasure-profile")?;
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = crate::command_request_context(&node);

    match choice {
        ErasureProfileChoice::Lrc(geometry) => {
            let options = LrcRepairOptions {
                apply,
                expected_head,
                domain_stores,
                geometry,
                allow_logical_domain_test_only: allow_logical,
                heal_missing_domains,
                key_file,
                key_ring: None,
            };
            let result = node
                .runtime()
                .block_on(node.repair_raptorq_lrc_in(&request, options));
            let close = node.shutdown().err().map(|e| e.to_string());
            let report = result.map_err(|e| e.to_string())?;
            let epochs_json = format_u32_array(&report.key_epochs_verified);
            let line = format!(
                "{{\"schema\":\"frankengit.cli.repair.run_lrc.v1\",\"authority_head\":{},\"snapshot_token\":{},\"generation\":{},\"apply\":{},\"durable_class\":{},\"coding_profile\":{},\"lrc_k\":{},\"lrc_l\":{},\"lrc_g\":{},\"all_distinct_devices\":{},\"non_claim\":{},\"key_epochs_verified\":{epochs_json},\"objects_checked\":{},\"objects_missing_or_corrupt\":{},\"objects_repaired\":{},\"chunked_large_objects_repaired\":{},\"domain_shards_healed\":{},\"local_xor_repairs\":{},\"global_raptorq_decodes\":{},\"repair_shards_read\":{},\"repair_bytes_read\":{},\"global_equivalent_bytes\":{},\"bandwidth_reduction_per_mille\":{},\"dry_run_repairable_objects\":{},\"surviving_domains_min\":{},\"node_closed\":{}}}",
                quote(&report.authority_head.to_string()),
                quote(&head_token(report.authority_head)),
                report.generation,
                report.apply,
                quote(report.durable_class),
                quote(report.coding_profile),
                report.lrc_k,
                report.lrc_l,
                report.lrc_g,
                report.all_distinct_devices,
                report.non_claim.map_or_else(|| "null".to_owned(), quote),
                report.objects_checked,
                report.objects_missing_or_corrupt,
                report.objects_repaired,
                report.chunked_large_objects_repaired,
                report.domain_shards_healed,
                report.local_xor_repairs,
                report.global_raptorq_decodes,
                report.repair_shards_read,
                report.repair_bytes_read,
                report.global_equivalent_bytes,
                report.bandwidth_reduction_per_mille,
                report.dry_run_repairable_objects,
                report.surviving_domains_min,
                close.is_none(),
            );
            writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
            if let Some(error) = close {
                return Err(error);
            }
            let unresolved = report.dry_run_repairable_objects > 0
                || report.objects_missing_or_corrupt > report.objects_repaired;
            Ok(if unresolved { 3 } else { 0 })
        }
        ErasureProfileChoice::StripedRollback => {
            let geometry = match (stripe_k, stripe_m) {
                (Some(k), Some(m)) => StripeGeometry::new(k, m).map_err(|e| e.to_string())?,
                (Some(k), None) => StripeGeometry::new(k, 2).map_err(|e| e.to_string())?,
                (None, Some(m)) => StripeGeometry::new(6, m).map_err(|e| e.to_string())?,
                (None, None) => StripeGeometry::preset_6_2(),
            };
            let options = StripedRepairOptions {
                apply,
                expected_head,
                domain_stores,
                geometry,
                allow_logical_domain_test_only: allow_logical,
                heal_missing_domains,
                key_file,
                key_ring: None,
            };
            let result = node
                .runtime()
                .block_on(node.repair_raptorq_striped_in(&request, options));
            let close = node.shutdown().err().map(|e| e.to_string());
            let report = result.map_err(|e| e.to_string())?;
            let epochs_json = format_u32_array(&report.key_epochs_verified);
            let line = format!(
                "{{\"schema\":\"frankengit.cli.repair.run_striped.v1\",\"authority_head\":{},\"snapshot_token\":{},\"generation\":{},\"apply\":{},\"durable_class\":{},\"coding_profile\":{},\"erasure_profile_rollback\":\"striped-raptorq\",\"stripe_k\":{},\"stripe_m\":{},\"all_distinct_devices\":{},\"non_claim\":{},\"key_epochs_verified\":{epochs_json},\"objects_checked\":{},\"objects_missing_or_corrupt\":{},\"objects_repaired\":{},\"chunked_large_objects_repaired\":{},\"domain_shards_healed\":{},\"dry_run_repairable_objects\":{},\"repairs_refused\":{},\"surviving_domains_min\":{},\"node_closed\":{}}}",
                quote(&report.authority_head.to_string()),
                quote(&head_token(report.authority_head)),
                report.generation,
                report.apply,
                quote(report.durable_class),
                quote(report.coding_profile),
                report.stripe_k,
                report.stripe_m,
                report.all_distinct_devices,
                report.non_claim.map_or_else(|| "null".to_owned(), quote),
                report.objects_checked,
                report.objects_missing_or_corrupt,
                report.objects_repaired,
                report.chunked_large_objects_repaired,
                report.domain_shards_healed,
                report.dry_run_repairable_objects,
                report.repairs_refused,
                report.surviving_domains_min,
                close.is_none(),
            );
            writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
            if let Some(error) = close {
                return Err(error);
            }
            let unresolved = report.dry_run_repairable_objects > 0
                || report.objects_missing_or_corrupt > report.objects_repaired;
            Ok(if unresolved { 3 } else { 0 })
        }
    }
}

fn run_audit_por(args: &[String], doctor_mode: bool) -> Result<u8, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        let usage = if doctor_mode {
            DOCTOR_DURABILITY_USAGE
        } else {
            AUDIT_POR_USAGE
        };
        writeln!(std::io::stdout().lock(), "{usage}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(if doctor_mode {
            DOCTOR_DURABILITY_USAGE.into()
        } else {
            AUDIT_POR_USAGE.into()
        });
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;

    let mut format = None;
    let mut trusted = false;
    let mut expected_head = None;
    let mut geometry = None;
    let mut domain_stores: Vec<PathBuf> = Vec::new();
    let mut allow_logical = false;
    let mut key_file = None;
    let mut explicit_nonce: Option<[u8; 32]> = None;
    let mut challenges = None;
    let mut heal = false;
    let mut explain = doctor_mode;
    let mut as_json = !doctor_mode;

    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => trusted = true,
            "--allow-logical-domain-test-only" => allow_logical = true,
            "--heal" | "--apply" => heal = true,
            "--explain" => explain = true,
            "--json" => as_json = true,
            _ => {
                let value = args
                    .get(idx)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                idx += 1;
                match flag {
                    "--object-format" => set_once(&mut format, parse_format(value)?, flag)?,
                    "--expected-head" => set_once(&mut expected_head, parse_head(value)?, flag)?,
                    "--erasure-profile" | "--profile" => match parse_erasure_profile(value)? {
                        ErasureProfileChoice::Lrc(g) => set_once(&mut geometry, g, flag)?,
                        ErasureProfileChoice::StripedRollback => {
                            return Err(
                                "PoR audit requires a DUR-002-LRC-V3 profile (lrc-8-2-2 or lrc-6-2-2)"
                                    .into(),
                            );
                        }
                    },
                    "--domain-store" | "--custody-dir" => domain_stores.push(PathBuf::from(value)),
                    "--key-file" => set_once(&mut key_file, PathBuf::from(value), flag)?,
                    "--nonce-hex" => {
                        set_once(&mut explicit_nonce, parse_hex_32(value)?, flag)?;
                    }
                    "--challenges" => {
                        let parsed: u16 = value
                            .parse()
                            .map_err(|_| "invalid --challenges integer".to_owned())?;
                        if parsed == 0 || parsed > MAX_POR_CHALLENGES {
                            return Err(format!(
                                "--challenges must be within 1..={MAX_POR_CHALLENGES}"
                            ));
                        }
                        set_once(&mut challenges, parsed, flag)?;
                    }
                    _ => return Err(format!("unknown audit-por option {flag}")),
                }
            }
        }
    }
    if !trusted {
        return Err("--trusted-local is required for PoR durability audit".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let geometry = geometry.unwrap_or_else(LrcGeometry::preset_8_2_2);
    let challenge_count = challenges.unwrap_or(DEFAULT_POR_CHALLENGES);

    let node = open_service_node(storage, tenant, repository, format)?;
    let request = crate::command_request_context(&node);
    let base_nonce = match explicit_nonce {
        Some(n) => n,
        None => derive_fresh_operator_nonce(tenant, repository),
    };
    let options = LrcPoRAuditOptions {
        expected_head,
        domain_stores,
        geometry,
        allow_logical_domain_test_only: allow_logical,
        base_nonce,
        challenge_count,
        heal,
        key_file,
        key_ring: None,
    };

    let result = node
        .runtime()
        .block_on(node.audit_por_lrc_in(&request, options));
    let close = node.shutdown().err().map(|e| e.to_string());
    let report = result.map_err(|e| e.to_string())?;

    let card = build_durability_galaxy_brain_card(&report, format)?;
    let schema = if doctor_mode {
        "frankengit.cli.doctor.audit_durability.v1"
    } else {
        "frankengit.cli.repair.audit_por.v1"
    };
    let card_json = card.to_canonical_json();
    let failed_json = format_u16_array(&report.failed_domains);
    let healed_json = format_u16_array(&report.healed_domains);
    let json_line = format!(
        "{{\"schema\":{},\"authority_head\":{},\"snapshot_token\":{},\"generation\":{},\"durable_class\":{},\"coding_profile\":{},\"lrc_k\":{},\"lrc_l\":{},\"lrc_g\":{},\"all_distinct_devices\":{},\"non_claim\":{},\"base_nonce_hex\":{},\"challenge_count\":{},\"heal\":{},\"objects_audited\":{},\"chunks_audited\":{},\"shards_audited\":{},\"shards_verified\":{},\"shards_failed\":{},\"shards_healed\":{},\"failed_domains\":{failed_json},\"healed_domains\":{healed_json},\"max_proof_wire_bytes\":{},\"proof_wire_budget_bytes\":{MAX_POR_PROOF_WIRE_BYTES},\"total_proof_wire_bytes\":{},\"total_shard_bytes_covered\":{},\"local_xor_repairs\":{},\"global_raptorq_decodes\":{},\"repair_shards_read\":{},\"repair_bytes_read\":{},\"global_equivalent_bytes\":{},\"bandwidth_reduction_per_mille\":{},\"receipt_digest\":{},\"galaxy_brain_card\":{card_json},\"node_closed\":{}}}",
        quote(schema),
        quote(&report.authority_head.to_string()),
        quote(&head_token(report.authority_head)),
        report.generation,
        quote(report.durable_class),
        quote(report.coding_profile),
        report.lrc_k,
        report.lrc_l,
        report.lrc_g,
        report.all_distinct_devices,
        report.non_claim.map_or_else(|| "null".to_owned(), quote),
        quote(&hex_encode(&report.base_nonce)),
        report.challenge_count,
        report.heal,
        report.objects_audited,
        report.chunks_audited,
        report.shards_audited,
        report.shards_verified,
        report.shards_failed,
        report.shards_healed,
        report.max_proof_wire_bytes,
        report.total_proof_wire_bytes,
        report.total_shard_bytes_covered,
        report.local_xor_repairs,
        report.global_raptorq_decodes,
        report.repair_shards_read,
        report.repair_bytes_read,
        report.global_equivalent_bytes,
        report.bandwidth_reduction_per_mille,
        quote(&hex_encode(&report.receipt_digest)),
        close.is_none(),
    );

    if as_json {
        writeln!(std::io::stdout().lock(), "{json_line}").map_err(|e| e.to_string())?;
        if explain {
            writeln!(std::io::stderr().lock(), "{}", card.render_unicode_box())
                .map_err(|e| e.to_string())?;
        }
    } else {
        writeln!(std::io::stdout().lock(), "{}", card.render_unicode_box())
            .map_err(|e| e.to_string())?;
        writeln!(std::io::stdout().lock(), "{json_line}").map_err(|e| e.to_string())?;
    }

    if let Some(error) = close {
        return Err(error);
    }
    let unhealed = report.shards_failed > report.shards_healed;
    Ok(if unhealed { 3 } else { 0 })
}

/// Builds the canonical SHA-256-committed [`GalaxyBrainCard`] (`frankengit-gj1zu`)
/// for a zero-download PoR durability audit receipt (`frankengit-1vgmt`).
pub fn build_durability_galaxy_brain_card(
    report: &LrcPoRAuditReport,
    format: GitHashAlgorithm,
) -> Result<GalaxyBrainCard, String> {
    let format_slug = match format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    };
    let receipt_hex = hex_encode(&report.receipt_digest);
    let git_sha = match format {
        GitHashAlgorithm::Sha1 => receipt_hex[..40].to_owned(),
        GitHashAlgorithm::Sha256 => receipt_hex.clone(),
    };
    let mut values = BTreeMap::new();
    values.insert(
        "bandwidth_reduction_per_mille".to_owned(),
        CardScalar::Unsigned(u128::from(report.bandwidth_reduction_per_mille)),
    );
    values.insert(
        "challenge_count".to_owned(),
        CardScalar::Unsigned(u128::from(report.challenge_count)),
    );
    values.insert(
        "global_raptorq_decodes".to_owned(),
        CardScalar::Unsigned(report.global_raptorq_decodes as u128),
    );
    values.insert("heal_applied".to_owned(), CardScalar::Bool(report.heal));
    values.insert(
        "local_xor_repairs".to_owned(),
        CardScalar::Unsigned(report.local_xor_repairs as u128),
    );
    values.insert(
        "lrc_g".to_owned(),
        CardScalar::Unsigned(u128::from(report.lrc_g)),
    );
    values.insert(
        "lrc_k".to_owned(),
        CardScalar::Unsigned(u128::from(report.lrc_k)),
    );
    values.insert(
        "lrc_l".to_owned(),
        CardScalar::Unsigned(u128::from(report.lrc_l)),
    );
    values.insert(
        "max_proof_wire_bytes".to_owned(),
        CardScalar::Unsigned(report.max_proof_wire_bytes as u128),
    );
    values.insert(
        "proof_wire_budget_bytes".to_owned(),
        CardScalar::Unsigned(MAX_POR_PROOF_WIRE_BYTES as u128),
    );
    values.insert(
        "repair_bytes_read".to_owned(),
        CardScalar::Unsigned(u128::from(report.repair_bytes_read)),
    );
    values.insert(
        "shards_audited".to_owned(),
        CardScalar::Unsigned(report.shards_audited as u128),
    );
    values.insert(
        "shards_failed".to_owned(),
        CardScalar::Unsigned(report.shards_failed as u128),
    );
    values.insert(
        "shards_healed".to_owned(),
        CardScalar::Unsigned(report.shards_healed as u128),
    );
    values.insert(
        "shards_verified".to_owned(),
        CardScalar::Unsigned(report.shards_verified as u128),
    );
    values.insert(
        "total_proof_wire_bytes".to_owned(),
        CardScalar::Unsigned(u128::from(report.total_proof_wire_bytes)),
    );
    values.insert(
        "total_shard_bytes_covered".to_owned(),
        CardScalar::Unsigned(u128::from(report.total_shard_bytes_covered)),
    );

    let mut assumptions = vec![
        format!(
            "Durable class {} profile {} across {} failure domains (all_distinct_devices={})",
            report.durable_class,
            report.coding_profile,
            u16::from(report.lrc_k) + u16::from(report.lrc_l) + u16::from(report.lrc_g),
            report.all_distinct_devices
        ),
        format!(
            "Fresh non-zero verifier nonce {} with {} 4-KiB sub-block spot checks per shard (< 32 KiB wire budget)",
            &hex_encode(&report.base_nonce)[..16],
            report.challenge_count
        ),
        "fgit_crypto::merkle 2-level SHA-256 commitments (zero blake3 outside authority-fsqlite)"
            .to_owned(),
    ];
    if let Some(non_claim) = report.non_claim {
        assumptions.push(format!("Non-claim scope: {non_claim}"));
    }

    let links = ArtifactGraphLinks::try_new(
        "CLM-DURABILITY-LRC-POR-V3",
        format!("por-audit-{}", &receipt_hex[..16]),
        format!("policy-lrc-{}", report.coding_profile),
        format!(
            "gen-{}-nonce-{}",
            report.generation,
            &hex_encode(&report.base_nonce)[..12]
        ),
        git_sha,
        format_slug,
    )
    .map_err(|e| e.to_string())?;

    let substituted = format!(
        "verified={}/{}, failed={}, healed={}, max_proof={}B <= {}B, local_xor={}, global_rq={}, bw_cut={}permille",
        report.shards_verified,
        report.shards_audited,
        report.shards_failed,
        report.shards_healed,
        report.max_proof_wire_bytes,
        MAX_POR_PROOF_WIRE_BYTES,
        report.local_xor_repairs,
        report.global_raptorq_decodes,
        report.bandwidth_reduction_per_mille,
    );
    let spec = GalaxyBrainCardSpec {
        card_kind: CardKind::InfoBudget,
        title: format!(
            "Hierarchical LRC ({},{},{}) + Zero-Download PoR Durability Audit",
            report.lrc_k, report.lrc_l, report.lrc_g
        ),
        equation: "P_detect(c, p) = 1 - (1 - p)^c; L_proof <= 32 KiB; BW_local = (k/l)/k = 50%"
            .to_owned(),
        substituted,
        values,
        intuition: "Spot-checking c=64 unpredictable 4 KiB sub-blocks via 2-level SHA-256 Merkle proofs detects silent bit-rot in <32 KiB without downloading shards, and local XOR parity heals any single failed shard by reading only k/l local peers.".to_owned(),
        assumptions,
        counterfactual: if report.shards_failed == 0 {
            "Any 1-bit flip in a challenged 4 KiB sub-block or missing shard flips verified < audited and triggers targeted O(k/l) local XOR repair under --heal.".to_owned()
        } else if report.shards_healed >= report.shards_failed {
            "Disabling --heal leaves failed shards unhealed (exit 3); losing >=2 shards in the same local group escalates from O(k/l) local XOR to global RFC 6330 RaptorQ decode.".to_owned()
        } else {
            "Re-running with --heal triggers O(k/l) local XOR repair (50% fewer read bytes) and restores full k+l+g durability after live authority head revalidation.".to_owned()
        },
        evidence_links: links,
    };
    GalaxyBrainCard::build(spec).map_err(|e| e.to_string())
}

fn derive_fresh_operator_nonce(tenant: TenantId, repository: RepositoryId) -> [u8; 32] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let mut h = Sha256Hasher::new();
    h.update(b"frankengit/cli-por-operator-nonce/v1\0");
    h.update(tenant.as_bytes());
    h.update(repository.as_bytes());
    h.update(&std::process::id().to_be_bytes());
    h.update(&nanos.to_be_bytes());
    let mut digest = h.finish();
    if digest.iter().all(|&b| b == 0) {
        digest[0] = 1;
    }
    digest
}

fn parse_format(value: &str) -> Result<GitHashAlgorithm, String> {
    match value {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        _ => Err("object format must be sha1 or sha256".into()),
    }
}

fn parse_head(token: &str) -> Result<RepositoryAuthorityHeadId, String> {
    let (algorithm, digest) = token
        .strip_prefix("alg:")
        .and_then(|value| value.split_once(':'))
        .ok_or("expected an algorithm-qualified snapshot_token (alg:<code_point>:<hex>)")?;
    if algorithm.starts_with('0') || algorithm.is_empty() {
        return Err("snapshot algorithm must be canonical positive decimal".into());
    }
    let code: u16 = algorithm
        .parse()
        .map_err(|_| "invalid snapshot algorithm code".to_owned())?;
    let algorithm =
        DigestAlgorithmId::try_new(code).map_err(|_| "invalid snapshot algorithm".to_owned())?;
    if digest.is_empty()
        || digest.len() > 128
        || !digest.len().is_multiple_of(2)
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("snapshot digest must be bounded lowercase hex".into());
    }
    let mut bytes = Vec::with_capacity(digest.len() / 2);
    for pair in digest.as_bytes().chunks_exact(2) {
        bytes.push((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?);
    }
    let digest = DigestBytes::try_new(&bytes).map_err(|_| "invalid snapshot digest width")?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        algorithm,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}

fn head_token(head: RepositoryAuthorityHeadId) -> String {
    let id = head.as_internal_object_id();
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex_encode(id.digest().as_bytes())
    )
}

fn parse_hex_32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!(
            "expected 64 lowercase/uppercase hex chars (32 bytes), got {} chars",
            raw.len()
        ));
    }
    let mut out = [0_u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit {:?}", b as char)),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate {flag}"));
    }
    *slot = Some(value);
    Ok(())
}

fn format_u32_array(items: &[u32]) -> String {
    let mut out = String::from("[");
    for (idx, v) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&v.to_string());
    }
    out.push(']');
    out
}

fn format_u16_array(items: &[u16]) -> String {
    let mut out = String::from("[");
    for (idx, v) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&v.to_string());
    }
    out.push(']');
    out
}
