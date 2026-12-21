//! Opt-in ATP-Git offline (`fg bundle atp-*`) and live networked Asupersync TCP
//! (`fg serve-atp`, `fg fetch-atp`, `fg bundle atp-sync`) CLI commands
//! (`frankengit-root-doctrine-x2mv.4.88`).
//!
//! Wires `fgit-atp-git`'s inventory, planning, real multi-endpoint path racing,
//! live `fgit-statistics` CUSUM/e-process telemetry & fallback gating, durable
//! node-custody effect broker, trust-scoped cache, compact thin-delta segments,
//! and exact repair rounds onto `OneNode` through ordinary basis-bound atomic
//! admission. Standard Git transfer remains the semantic reference.

use std::collections::BTreeSet;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use asupersync::sync::Notify;
use fgit_admission::{AdmissionLimits, MAX_ADMISSION_COMMANDS};
use fgit_atp_git::secure_channel::AtpTransportSecurityPolicy;
use fgit_atp_git::{PathId, TransferPlanKind};
use fgit_authority::{IdempotencyKey, MAX_IDEMPOTENCY_KEY_BYTES, TerminalOutcome};
use fgit_crypto::{VerifyingKey, X25519PublicKey};
use fgit_node::atp_transfer::multipath::AtpRemoteEndpoint;
use fgit_node::atp_transfer::network::{AtpBearerToken, AtpTcpServerConfig};
use fgit_node::atp_transfer::telemetry::AtpTelemetrySample;
use fgit_node::atp_transfer::wire::MAX_ATP_WIRE_BYTES;
use fgit_node::atp_transfer::{
    AtpAdaptiveInput, AtpExportQuery, AtpImportOutcome, AtpImportQuery, AtpInventoryMode,
    AtpRemoteFetchQuery, default_atp_transfer_limits,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_statistics::{FallbackTrigger, PolicyGate};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId, TxId,
};
use fgit_wire::visibility::RefVisibility;

use super::incremental::arguments_fit;
use super::{
    Key, describe, key_bytes, publish_new_bundle, quote, read_bundle, require_absent, set_once,
    write_terminal_receipt,
};

pub(super) const USAGE: &str =
    "usage: fg bundle atp-inventory <storage> <tenant> <repository> <new-inventory-file>
  --trusted-local [--object-format sha1|sha256] [--bloom-bits <N> | --compact [--iblt-cells <N>]]
usage: fg bundle atp-export <storage> <tenant> <repository> <new-package-file>
  --trusted-local [--object-format sha1|sha256] [--inventory <inventory-file>]
  [--ref <refs/name>...] [--compact-v2] [--no-compression]
  [--fallback-trigger <evidence-gap|support-failure|regime-alarm|numeric-bound|stale-window>]
  [--telemetry-sample <overhead_ppm:0|1>...]
usage: fg bundle atp-repair <storage> <tenant> <repository> <new-repair-file>
  --trusted-local [--object-format sha1|sha256] --oid <object-oid>...
usage: fg bundle atp-import <storage> <tenant> <repository> <package-file>
  --trusted-local --principal <id> (--idempotency-key <key>|--key-stdin)
  --allow-ref-updates --expect <refs/name=old-oid|refs/name=absent>...
  [--repair <repair-file>...] [--object-format sha1|sha256]
usage: fg serve-atp <storage> <tenant> <repository>
  --trusted-local --listen <ip:port> --token-file <path>
  [--object-format sha1|sha256] [--ready-file <path>]
  [--atp-security encrypted|insecure-loopback-only | --insecure-loopback-only]
  [--static-key-file <path>] [--manifest-signing-key-file <path>]
  [--allowed-client-static-pubkey <64-hex>...]
  [--max-sessions <N>] [--session-timeout-secs <N>]
usage: fg fetch-atp <storage> <tenant> <repository>
  (alias: fg bundle atp-sync <storage> <tenant> <repository>)
  --trusted-local --remote <ip:port>... --token-file <path>
  --principal <id> (--idempotency-key <key>|--key-stdin) --allow-ref-updates
  [--expect <refs/name=old-oid|refs/name=absent>...] [--ref <refs/name>...]
  [--atp-security encrypted|insecure-loopback-only | --insecure-loopback-only]
  [--peer-static-pubkey <64-hex>] [--client-static-key-file <path>]
  [--manifest-verifying-key <64-hex>] [--no-merkle-fountain]
  [--git-http-fallback <http://ip:port/path>] [--git-http-fallback-token-file <path>]
  [--inventory-mode compact|iblt|exact|bloom] [--iblt-cells <N>] [--bloom-bits <N>]
  [--no-compact-v2] [--no-compression] [--object-format sha1|sha256]
  [--fallback-trigger <evidence-gap|support-failure|regime-alarm|numeric-bound|stale-window>]
  [--telemetry-sample <overhead_ppm:0|1>...] [--probe-timeout-ms <N>]
  [--transfer-timeout-secs <N>]

ATP-Git transfer is opt-in, bounded, replayable, and semantically identical to
standard Git transfer. Existing output files are never replaced.
Exit 0: ok/committed; 3: canonical refusal; 4: exact repair required; 2: error.";

enum CommandKind {
    Inventory,
    Export,
    Repair,
    Import,
}

struct AtpOptions {
    kind: CommandKind,
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    path: PathBuf,
    format: GitHashAlgorithm,
    principal: Option<PrincipalId>,
    key: Option<Key>,
    bloom_bits: Option<u32>,
    compact_inventory: bool,
    iblt_cells: Option<usize>,
    prefer_compact_v2: bool,
    inventory_path: Option<PathBuf>,
    references: Vec<RefName>,
    fallback_trigger: Option<FallbackTrigger>,
    telemetry_samples: Vec<AtpTelemetrySample>,
    no_compression: bool,
    oids: Vec<GitOid>,
    expectations: Vec<(RefName, Option<GitOid>)>,
    repair_paths: Vec<PathBuf>,
}

struct ServeAtpOptions {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    listen: SocketAddr,
    token_file: PathBuf,
    ready_file: Option<PathBuf>,
    security_policy: AtpTransportSecurityPolicy,
    static_key_file: Option<PathBuf>,
    manifest_signing_key_file: Option<PathBuf>,
    allowed_client_static_keys: Option<BTreeSet<X25519PublicKey>>,
    max_sessions: Option<usize>,
    session_timeout: Duration,
}

struct FetchAtpOptions {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    remotes: Vec<SocketAddr>,
    token_file: PathBuf,
    principal: PrincipalId,
    key: Key,
    references: Vec<RefName>,
    expectations: Option<Vec<(RefName, Option<GitOid>)>>,
    inventory_mode: AtpInventoryMode,
    security_policy: AtpTransportSecurityPolicy,
    peer_static_pubkey: Option<X25519PublicKey>,
    client_static_key_file: Option<PathBuf>,
    manifest_verifying_key: Option<VerifyingKey>,
    prefer_merkle_fountain: bool,
    git_http_fallback_url: Option<String>,
    git_http_fallback_token_file: Option<PathBuf>,
    prefer_compact_v2: bool,
    allow_compression: bool,
    fallback_trigger: Option<FallbackTrigger>,
    telemetry_samples: Vec<AtpTelemetrySample>,
    probe_timeout: Duration,
    transfer_timeout: Duration,
}

fn parse_security_policy(value: &str) -> Result<AtpTransportSecurityPolicy, String> {
    match value {
        "encrypted" => Ok(AtpTransportSecurityPolicy::Encrypted),
        "insecure-loopback-only" => Ok(AtpTransportSecurityPolicy::InsecureLoopbackOnly),
        _ => Err(format!(
            "unknown --atp-security '{value}'; expected encrypted or insecure-loopback-only"
        )),
    }
}

fn parse_hex_32(value: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 {
        return Err(format!("{label} must be 64 hex characters"));
    }
    let nibble = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("{label} contains non-hex character")),
        }
    };
    let mut out = [0_u8; 32];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[idx] = (nibble(chunk[0])? << 4) | nibble(chunk[1])?;
    }
    Ok(out)
}

fn read_secret_key_file_32(path: &std::path::Path, label: &str) -> Result<[u8; 32], String> {
    let raw = std::fs::read(path).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if raw.len() == 32 {
        let mut out = [0_u8; 32];
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| format!("{label} must be 32 raw bytes or 64 hex characters"))?;
    parse_hex_32(text, label)
}

const fn security_policy_label(policy: AtpTransportSecurityPolicy) -> &'static str {
    match policy {
        AtpTransportSecurityPolicy::Encrypted => "encrypted",
        AtpTransportSecurityPolicy::InsecureLoopbackOnly => "insecure-loopback-only",
    }
}

fn parse_fallback_trigger(value: &str) -> Result<FallbackTrigger, String> {
    match value {
        "evidence-gap" => Ok(FallbackTrigger::EvidenceGap),
        "support-failure" => Ok(FallbackTrigger::SupportFailure),
        "regime-alarm" => Ok(FallbackTrigger::RegimeAlarm),
        "numeric-bound" => Ok(FallbackTrigger::NumericBoundViolation),
        "stale-window" => Ok(FallbackTrigger::StaleWindow),
        _ => Err(format!(
            "unknown --fallback-trigger '{value}'; expected evidence-gap, support-failure, regime-alarm, numeric-bound, or stale-window"
        )),
    }
}

fn parse_telemetry_sample(value: &str, sequence: u64) -> Result<AtpTelemetrySample, String> {
    let (ppm_str, fault_str) = value
        .split_once(':')
        .ok_or_else(|| format!("invalid --telemetry-sample '{value}'; expected <ppm>:<0|1>"))?;
    let overhead_ppm: i64 = ppm_str
        .parse()
        .map_err(|_| format!("invalid ppm integer in --telemetry-sample '{value}'"))?;
    let fault_observed = match fault_str {
        "0" | "false" => false,
        "1" | "true" => true,
        _ => {
            return Err(format!(
                "invalid fault flag in --telemetry-sample '{value}'; expected 0 or 1"
            ));
        }
    };
    Ok(AtpTelemetrySample {
        sequence,
        overhead_ppm,
        fault_observed,
    })
}

fn parse_ref(text: &str) -> Result<RefName, String> {
    let name = RefName::try_new(text.as_bytes()).map_err(|e| e.to_string())?;
    if !name.as_bytes().starts_with(b"refs/") {
        return Err("references must start with refs/".into());
    }
    Ok(name)
}

fn parse_oid(format: GitHashAlgorithm, text: &str) -> Result<GitOid, String> {
    let oid = GitOid::from_hex(format, text).map_err(|e| e.to_string())?;
    if oid.is_zero() {
        return Err("zero OID is not valid; use absent for missing refs".into());
    }
    Ok(oid)
}

fn parse_atp(args: &[String]) -> Result<AtpOptions, String> {
    if args.len() < 5 || !arguments_fit(args, 64 * 1024) {
        return Err(USAGE.into());
    }
    let kind = match args[0].as_str() {
        "atp-inventory" => CommandKind::Inventory,
        "atp-export" => CommandKind::Export,
        "atp-repair" => CommandKind::Repair,
        "atp-import" => CommandKind::Import,
        _ => return Err(USAGE.into()),
    };
    if args[1].is_empty() || args[4].is_empty() {
        return Err("storage and artifact paths must be nonempty".into());
    }
    let storage = PathBuf::from(&args[1]);
    let tenant = TenantId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[3]).map_err(|e| e.to_string())?;
    let path = PathBuf::from(&args[4]);

    let mut format = None;
    let mut trusted = false;
    let mut principal = None;
    let mut key = None;
    let mut bloom_bits = None;
    let mut compact_inventory = false;
    let mut iblt_cells = None;
    let mut prefer_compact_v2 = false;
    let mut inventory_path = None;
    let mut raw_refs = Vec::new();
    let mut fallback_trigger = None;
    let mut telemetry_samples = Vec::new();
    let mut no_compression = false;
    let mut raw_oids = Vec::new();
    let mut allow_ref_updates = false;
    let mut raw_expects = Vec::new();
    let mut repair_paths = Vec::new();

    let mut cursor = 5;
    while cursor < args.len() {
        let flag = args[cursor].as_str();
        cursor += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--key-stdin" => set_once(&mut key, Key::Stdin, flag)?,
            "--allow-ref-updates" => {
                if allow_ref_updates {
                    return Err("duplicate --allow-ref-updates".into());
                }
                allow_ref_updates = true;
            }
            "--no-compression" => {
                if no_compression {
                    return Err("duplicate --no-compression".into());
                }
                no_compression = true;
            }
            "--compact" => {
                if compact_inventory {
                    return Err("duplicate --compact".into());
                }
                compact_inventory = true;
            }
            "--compact-v2" => {
                if prefer_compact_v2 {
                    return Err("duplicate --compact-v2".into());
                }
                prefer_compact_v2 = true;
            }
            _ => {
                let value = args
                    .get(cursor)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                cursor += 1;
                match flag {
                    "--object-format" => set_once(
                        &mut format,
                        match value.as_str() {
                            "sha1" => GitHashAlgorithm::Sha1,
                            "sha256" => GitHashAlgorithm::Sha256,
                            _ => return Err("object format must be sha1 or sha256".into()),
                        },
                        flag,
                    )?,
                    "--principal" => set_once(
                        &mut principal,
                        PrincipalId::from_hex(value).map_err(|e| e.to_string())?,
                        flag,
                    )?,
                    "--idempotency-key" => {
                        let bytes = value.as_bytes();
                        if bytes.is_empty() || bytes.len() > MAX_IDEMPOTENCY_KEY_BYTES {
                            return Err("key must contain 1..256 bytes".into());
                        }
                        set_once(&mut key, Key::Bytes(bytes.to_vec()), flag)?;
                    }
                    "--bloom-bits" => {
                        let parsed: u32 = value
                            .parse()
                            .map_err(|_| "invalid --bloom-bits integer".to_owned())?;
                        set_once(&mut bloom_bits, parsed, flag)?;
                    }
                    "--iblt-cells" => {
                        let parsed: usize = value
                            .parse()
                            .map_err(|_| "invalid --iblt-cells integer".to_owned())?;
                        set_once(&mut iblt_cells, parsed, flag)?;
                    }
                    "--inventory" => {
                        if value.is_empty() {
                            return Err("inventory path must be nonempty".into());
                        }
                        set_once(&mut inventory_path, PathBuf::from(value), flag)?;
                    }
                    "--ref" => {
                        if raw_refs.len() == MAX_ADMISSION_COMMANDS {
                            return Err("too many --ref values".into());
                        }
                        raw_refs.push(value.clone());
                    }
                    "--fallback-trigger" => {
                        set_once(&mut fallback_trigger, parse_fallback_trigger(value)?, flag)?;
                    }
                    "--telemetry-sample" => {
                        if telemetry_samples.len() >= 1024 {
                            return Err("too many --telemetry-sample values".into());
                        }
                        let seq = (telemetry_samples.len() + 1) as u64;
                        telemetry_samples.push(parse_telemetry_sample(value, seq)?);
                    }
                    "--oid" => {
                        if raw_oids.len() == MAX_ADMISSION_COMMANDS {
                            return Err("too many --oid values".into());
                        }
                        raw_oids.push(value.clone());
                    }
                    "--expect" => {
                        if raw_expects.len() == MAX_ADMISSION_COMMANDS {
                            return Err("too many --expect values".into());
                        }
                        raw_expects.push(value.clone());
                    }
                    "--repair" => {
                        if value.is_empty() || repair_paths.len() == 64 {
                            return Err("invalid or excessive --repair paths".into());
                        }
                        repair_paths.push(PathBuf::from(value));
                    }
                    _ => return Err(format!("unknown ATP bundle option {flag}")),
                }
            }
        }
    }

    if !trusted {
        return Err("--trusted-local is required for repository disclosure or mutation".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);

    let mut references = Vec::with_capacity(raw_refs.len());
    let mut seen_refs = BTreeSet::new();
    for raw in &raw_refs {
        let r = parse_ref(raw)?;
        if !seen_refs.insert(r.clone()) {
            return Err("duplicate --ref value".into());
        }
        references.push(r);
    }

    let mut oids = Vec::with_capacity(raw_oids.len());
    let mut seen_oids = BTreeSet::new();
    for raw in &raw_oids {
        let oid = parse_oid(format, raw)?;
        if !seen_oids.insert(oid) {
            return Err("duplicate --oid value".into());
        }
        oids.push(oid);
    }

    let mut expectations = Vec::with_capacity(raw_expects.len());
    let mut seen_expects = BTreeSet::new();
    for raw in &raw_expects {
        let (name_str, old_str) = raw.split_once('=').ok_or_else(|| {
            "expectation must be refs/name=old-oid or refs/name=absent".to_owned()
        })?;
        let name = parse_ref(name_str)?;
        if !seen_expects.insert(name.clone()) {
            return Err("duplicate --expect reference".into());
        }
        let old = if old_str == "absent" {
            None
        } else {
            Some(parse_oid(format, old_str)?)
        };
        expectations.push((name, old));
    }

    match kind {
        CommandKind::Inventory => {
            if principal.is_some()
                || key.is_some()
                || inventory_path.is_some()
                || !references.is_empty()
                || fallback_trigger.is_some()
                || !telemetry_samples.is_empty()
                || prefer_compact_v2
                || no_compression
                || !oids.is_empty()
                || allow_ref_updates
                || !expectations.is_empty()
                || !repair_paths.is_empty()
                || (bloom_bits.is_some() && (compact_inventory || iblt_cells.is_some()))
            {
                return Err(
                    "atp-inventory only accepts --trusted-local, --object-format, and --bloom-bits OR --compact [--iblt-cells]"
                        .into(),
                );
            }
        }
        CommandKind::Export => {
            if principal.is_some()
                || key.is_some()
                || bloom_bits.is_some()
                || compact_inventory
                || iblt_cells.is_some()
                || !oids.is_empty()
                || allow_ref_updates
                || !expectations.is_empty()
                || !repair_paths.is_empty()
            {
                return Err("atp-export does not accept import or repair-only flags".into());
            }
        }
        CommandKind::Repair => {
            if oids.is_empty()
                || principal.is_some()
                || key.is_some()
                || bloom_bits.is_some()
                || compact_inventory
                || iblt_cells.is_some()
                || prefer_compact_v2
                || inventory_path.is_some()
                || !references.is_empty()
                || fallback_trigger.is_some()
                || !telemetry_samples.is_empty()
                || no_compression
                || allow_ref_updates
                || !expectations.is_empty()
                || !repair_paths.is_empty()
            {
                return Err("atp-repair requires at least one --oid and accepts no import/export-only flags".into());
            }
        }
        CommandKind::Import => {
            if principal.is_none()
                || key.is_none()
                || !allow_ref_updates
                || expectations.is_empty()
                || bloom_bits.is_some()
                || compact_inventory
                || iblt_cells.is_some()
                || prefer_compact_v2
                || inventory_path.is_some()
                || !references.is_empty()
                || fallback_trigger.is_some()
                || !telemetry_samples.is_empty()
                || no_compression
                || !oids.is_empty()
            {
                return Err(
                    "atp-import requires --principal, an exact retry key, --allow-ref-updates, and --expect for every ref"
                        .into(),
                );
            }
        }
    }

    Ok(AtpOptions {
        kind,
        storage,
        tenant,
        repository,
        path,
        format,
        principal,
        key,
        bloom_bits,
        compact_inventory,
        iblt_cells,
        prefer_compact_v2,
        inventory_path,
        references,
        fallback_trigger,
        telemetry_samples,
        no_compression,
        oids,
        expectations,
        repair_paths,
    })
}

fn parse_serve_atp(args: &[String]) -> Result<ServeAtpOptions, String> {
    if args.len() < 3 || !arguments_fit(args, 64 * 1024) {
        return Err(USAGE.into());
    }
    if args[0].is_empty() {
        return Err("storage path must be nonempty".into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;

    let mut trusted = false;
    let mut format = None;
    let mut listen: Option<SocketAddr> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut ready_file: Option<PathBuf> = None;
    let mut security_policy: Option<AtpTransportSecurityPolicy> = None;
    let mut static_key_file: Option<PathBuf> = None;
    let mut manifest_signing_key_file: Option<PathBuf> = None;
    let mut allowed_clients: BTreeSet<X25519PublicKey> = BTreeSet::new();
    let mut max_sessions: Option<usize> = None;
    let mut session_timeout_secs: Option<u64> = None;

    let mut cursor = 3;
    while cursor < args.len() {
        let flag = args[cursor].as_str();
        cursor += 1;
        if flag == "--trusted-local" {
            if trusted {
                return Err("duplicate --trusted-local".into());
            }
            trusted = true;
            continue;
        }
        if flag == "--insecure-loopback-only" {
            set_once(
                &mut security_policy,
                AtpTransportSecurityPolicy::InsecureLoopbackOnly,
                "--atp-security",
            )?;
            continue;
        }
        let value = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag {
            "--object-format" => set_once(
                &mut format,
                match value.as_str() {
                    "sha1" => GitHashAlgorithm::Sha1,
                    "sha256" => GitHashAlgorithm::Sha256,
                    _ => return Err("object format must be sha1 or sha256".into()),
                },
                flag,
            )?,
            "--listen" => {
                let addr: SocketAddr = value
                    .parse()
                    .map_err(|_| format!("invalid --listen socket address '{value}'"))?;
                set_once(&mut listen, addr, flag)?;
            }
            "--token-file" => {
                if value.is_empty() {
                    return Err("--token-file must be nonempty".into());
                }
                set_once(&mut token_file, PathBuf::from(value), flag)?;
            }
            "--ready-file" => {
                if value.is_empty() {
                    return Err("--ready-file must be nonempty".into());
                }
                set_once(&mut ready_file, PathBuf::from(value), flag)?;
            }
            "--atp-security" => {
                set_once(&mut security_policy, parse_security_policy(value)?, flag)?;
            }
            "--static-key-file" => {
                if value.is_empty() {
                    return Err("--static-key-file must be nonempty".into());
                }
                set_once(&mut static_key_file, PathBuf::from(value), flag)?;
            }
            "--manifest-signing-key-file" => {
                if value.is_empty() {
                    return Err("--manifest-signing-key-file must be nonempty".into());
                }
                set_once(&mut manifest_signing_key_file, PathBuf::from(value), flag)?;
            }
            "--allowed-client-static-pubkey" => {
                if allowed_clients.len() >= 256 {
                    return Err("too many --allowed-client-static-pubkey values".into());
                }
                let bytes = parse_hex_32(value, "--allowed-client-static-pubkey")?;
                allowed_clients.insert(X25519PublicKey::from_bytes(bytes));
            }
            "--max-sessions" => {
                let n: usize = value
                    .parse()
                    .map_err(|_| "invalid --max-sessions integer".to_owned())?;
                if n == 0 {
                    return Err("--max-sessions must be >= 1".into());
                }
                set_once(&mut max_sessions, n, flag)?;
            }
            "--session-timeout-secs" => {
                let s: u64 = value
                    .parse()
                    .map_err(|_| "invalid --session-timeout-secs integer".to_owned())?;
                if s == 0 || s > 3600 {
                    return Err("--session-timeout-secs must be in 1..=3600".into());
                }
                set_once(&mut session_timeout_secs, s, flag)?;
            }
            _ => return Err(format!("unknown serve-atp option {flag}")),
        }
    }

    if !trusted {
        return Err("--trusted-local is required for serve-atp".into());
    }
    let listen = listen.ok_or_else(|| "missing --listen <ip:port>".to_owned())?;
    let token_file = token_file.ok_or_else(|| "missing --token-file <path>".to_owned())?;
    let security_policy = security_policy.unwrap_or(AtpTransportSecurityPolicy::Encrypted);
    security_policy
        .validate_endpoint_ip(listen.ip())
        .map_err(|e| e.to_string())?;

    Ok(ServeAtpOptions {
        storage,
        tenant,
        repository,
        format: format.unwrap_or(GitHashAlgorithm::Sha1),
        listen,
        token_file,
        ready_file,
        security_policy,
        static_key_file,
        manifest_signing_key_file,
        allowed_client_static_keys: if allowed_clients.is_empty() {
            None
        } else {
            Some(allowed_clients)
        },
        max_sessions,
        session_timeout: Duration::from_secs(session_timeout_secs.unwrap_or(30)),
    })
}

fn parse_fetch_atp(args: &[String]) -> Result<FetchAtpOptions, String> {
    if args.len() < 3 || !arguments_fit(args, 64 * 1024) {
        return Err(USAGE.into());
    }
    if args[0].is_empty() {
        return Err("storage path must be nonempty".into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;

    let mut trusted = false;
    let mut format = None;
    let mut remotes: Vec<SocketAddr> = Vec::new();
    let mut token_file: Option<PathBuf> = None;
    let mut principal: Option<PrincipalId> = None;
    let mut key: Option<Key> = None;
    let mut allow_ref_updates = false;
    let mut raw_refs = Vec::new();
    let mut raw_expects = Vec::new();
    let mut inv_mode_str: Option<String> = None;
    let mut iblt_cells: Option<usize> = None;
    let mut bloom_bits: Option<u32> = None;
    let mut security_policy: Option<AtpTransportSecurityPolicy> = None;
    let mut peer_static_pubkey: Option<X25519PublicKey> = None;
    let mut client_static_key_file: Option<PathBuf> = None;
    let mut manifest_verifying_key: Option<VerifyingKey> = None;
    let mut no_merkle_fountain = false;
    let mut git_http_fallback_url: Option<String> = None;
    let mut git_http_fallback_token_file: Option<PathBuf> = None;
    let mut no_compact_v2 = false;
    let mut no_compression = false;
    let mut fallback_trigger = None;
    let mut telemetry_samples = Vec::new();
    let mut probe_timeout_ms: Option<u64> = None;
    let mut transfer_timeout_secs: Option<u64> = None;

    let mut cursor = 3;
    while cursor < args.len() {
        let flag = args[cursor].as_str();
        cursor += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--key-stdin" => set_once(&mut key, Key::Stdin, flag)?,
            "--allow-ref-updates" => {
                if allow_ref_updates {
                    return Err("duplicate --allow-ref-updates".into());
                }
                allow_ref_updates = true;
            }
            "--insecure-loopback-only" => set_once(
                &mut security_policy,
                AtpTransportSecurityPolicy::InsecureLoopbackOnly,
                "--atp-security",
            )?,
            "--no-merkle-fountain" => {
                if no_merkle_fountain {
                    return Err("duplicate --no-merkle-fountain".into());
                }
                no_merkle_fountain = true;
            }
            "--no-compact-v2" => {
                if no_compact_v2 {
                    return Err("duplicate --no-compact-v2".into());
                }
                no_compact_v2 = true;
            }
            "--no-compression" => {
                if no_compression {
                    return Err("duplicate --no-compression".into());
                }
                no_compression = true;
            }
            _ => {
                let value = args
                    .get(cursor)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                cursor += 1;
                match flag {
                    "--object-format" => set_once(
                        &mut format,
                        match value.as_str() {
                            "sha1" => GitHashAlgorithm::Sha1,
                            "sha256" => GitHashAlgorithm::Sha256,
                            _ => return Err("object format must be sha1 or sha256".into()),
                        },
                        flag,
                    )?,
                    "--remote" => {
                        if remotes.len() >= 16 {
                            return Err("at most 16 --remote endpoints are supported".into());
                        }
                        let addr: SocketAddr = value
                            .parse()
                            .map_err(|_| format!("invalid --remote address '{value}'"))?;
                        remotes.push(addr);
                    }
                    "--token-file" => {
                        if value.is_empty() {
                            return Err("--token-file must be nonempty".into());
                        }
                        set_once(&mut token_file, PathBuf::from(value), flag)?;
                    }
                    "--atp-security" => {
                        set_once(&mut security_policy, parse_security_policy(value)?, flag)?;
                    }
                    "--peer-static-pubkey" => {
                        let bytes = parse_hex_32(value, "--peer-static-pubkey")?;
                        set_once(
                            &mut peer_static_pubkey,
                            X25519PublicKey::from_bytes(bytes),
                            flag,
                        )?;
                    }
                    "--client-static-key-file" => {
                        if value.is_empty() {
                            return Err("--client-static-key-file must be nonempty".into());
                        }
                        set_once(&mut client_static_key_file, PathBuf::from(value), flag)?;
                    }
                    "--manifest-verifying-key" => {
                        let bytes = parse_hex_32(value, "--manifest-verifying-key")?;
                        let vk = VerifyingKey::from_bytes(bytes);
                        set_once(&mut manifest_verifying_key, vk, flag)?;
                    }
                    "--git-http-fallback" => {
                        if value.is_empty() || !value.starts_with("http://") {
                            return Err(
                                "--git-http-fallback must be an http://ip:port/... URL".into()
                            );
                        }
                        set_once(&mut git_http_fallback_url, value.clone(), flag)?;
                    }
                    "--git-http-fallback-token-file" => {
                        if value.is_empty() {
                            return Err("--git-http-fallback-token-file must be nonempty".into());
                        }
                        set_once(
                            &mut git_http_fallback_token_file,
                            PathBuf::from(value),
                            flag,
                        )?;
                    }
                    "--principal" => set_once(
                        &mut principal,
                        PrincipalId::from_hex(value).map_err(|e| e.to_string())?,
                        flag,
                    )?,
                    "--idempotency-key" => {
                        let bytes = value.as_bytes();
                        if bytes.is_empty() || bytes.len() > MAX_IDEMPOTENCY_KEY_BYTES {
                            return Err("key must contain 1..256 bytes".into());
                        }
                        set_once(&mut key, Key::Bytes(bytes.to_vec()), flag)?;
                    }
                    "--ref" => {
                        if raw_refs.len() == MAX_ADMISSION_COMMANDS {
                            return Err("too many --ref values".into());
                        }
                        raw_refs.push(value.clone());
                    }
                    "--expect" => {
                        if raw_expects.len() == MAX_ADMISSION_COMMANDS {
                            return Err("too many --expect values".into());
                        }
                        raw_expects.push(value.clone());
                    }
                    "--inventory-mode" => {
                        set_once(&mut inv_mode_str, value.clone(), flag)?;
                    }
                    "--iblt-cells" => {
                        let n: usize = value
                            .parse()
                            .map_err(|_| "invalid --iblt-cells integer".to_owned())?;
                        set_once(&mut iblt_cells, n, flag)?;
                    }
                    "--bloom-bits" => {
                        let n: u32 = value
                            .parse()
                            .map_err(|_| "invalid --bloom-bits integer".to_owned())?;
                        set_once(&mut bloom_bits, n, flag)?;
                    }
                    "--fallback-trigger" => {
                        set_once(&mut fallback_trigger, parse_fallback_trigger(value)?, flag)?;
                    }
                    "--telemetry-sample" => {
                        if telemetry_samples.len() >= 1024 {
                            return Err("too many --telemetry-sample values".into());
                        }
                        let seq = (telemetry_samples.len() + 1) as u64;
                        telemetry_samples.push(parse_telemetry_sample(value, seq)?);
                    }
                    "--probe-timeout-ms" => {
                        let ms: u64 = value
                            .parse()
                            .map_err(|_| "invalid --probe-timeout-ms integer".to_owned())?;
                        if ms == 0 || ms > 600_000 {
                            return Err("--probe-timeout-ms must be in 1..=600000".into());
                        }
                        set_once(&mut probe_timeout_ms, ms, flag)?;
                    }
                    "--transfer-timeout-secs" => {
                        let s: u64 = value
                            .parse()
                            .map_err(|_| "invalid --transfer-timeout-secs integer".to_owned())?;
                        if s == 0 || s > 3600 {
                            return Err("--transfer-timeout-secs must be in 1..=3600".into());
                        }
                        set_once(&mut transfer_timeout_secs, s, flag)?;
                    }
                    _ => return Err(format!("unknown fetch-atp option {flag}")),
                }
            }
        }
    }

    if !trusted {
        return Err("--trusted-local is required for fetch-atp".into());
    }
    if remotes.is_empty() {
        return Err("at least one --remote <ip:port> is required".into());
    }
    let token_file = token_file.ok_or_else(|| "missing --token-file <path>".to_owned())?;
    let principal = principal.ok_or_else(|| "missing --principal <id>".to_owned())?;
    let key = key.ok_or_else(|| "missing --idempotency-key or --key-stdin".to_owned())?;
    if !allow_ref_updates {
        return Err("--allow-ref-updates is required for fetch-atp".into());
    }

    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let mut references = Vec::with_capacity(raw_refs.len());
    let mut seen_refs = BTreeSet::new();
    for raw in &raw_refs {
        let r = parse_ref(raw)?;
        if !seen_refs.insert(r.clone()) {
            return Err("duplicate --ref value".into());
        }
        references.push(r);
    }

    let expectations = if raw_expects.is_empty() {
        None
    } else {
        let mut parsed = Vec::with_capacity(raw_expects.len());
        let mut seen = BTreeSet::new();
        for raw in &raw_expects {
            let (name_str, old_str) = raw.split_once('=').ok_or_else(|| {
                "expectation must be refs/name=old-oid or refs/name=absent".to_owned()
            })?;
            let name = parse_ref(name_str)?;
            if !seen.insert(name.clone()) {
                return Err("duplicate --expect reference".into());
            }
            let old = if old_str == "absent" {
                None
            } else {
                Some(parse_oid(format, old_str)?)
            };
            parsed.push((name, old));
        }
        Some(parsed)
    };

    let inventory_mode = match inv_mode_str.as_deref().unwrap_or("compact") {
        "compact" => AtpInventoryMode::CompactSegment { iblt_cells },
        "iblt" => AtpInventoryMode::CompactSegment {
            iblt_cells: Some(iblt_cells.unwrap_or(256)),
        },
        "exact" => AtpInventoryMode::ExactObjects,
        "bloom" => AtpInventoryMode::ProbabilisticBloom {
            bit_count: bloom_bits.unwrap_or(1024),
        },
        other => {
            return Err(format!(
                "unknown --inventory-mode '{other}'; expected compact, iblt, exact, or bloom"
            ));
        }
    };

    let security_policy = security_policy.unwrap_or(AtpTransportSecurityPolicy::Encrypted);
    for remote in &remotes {
        security_policy
            .validate_endpoint_ip(remote.ip())
            .map_err(|e| e.to_string())?;
    }

    Ok(FetchAtpOptions {
        storage,
        tenant,
        repository,
        format,
        remotes,
        token_file,
        principal,
        key,
        references,
        expectations,
        inventory_mode,
        security_policy,
        peer_static_pubkey,
        client_static_key_file,
        manifest_verifying_key,
        prefer_merkle_fountain: !no_merkle_fountain,
        git_http_fallback_url,
        git_http_fallback_token_file,
        prefer_compact_v2: !no_compact_v2,
        allow_compression: !no_compression,
        fallback_trigger,
        telemetry_samples,
        probe_timeout: Duration::from_millis(probe_timeout_ms.unwrap_or(10_000)),
        transfer_timeout: Duration::from_secs(transfer_timeout_secs.unwrap_or(60)),
    })
}

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    if args.len() == 2 && args[1] == "--help" {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.first().is_some_and(|a| a == "atp-sync") {
        return run_fetch_atp(&args[1..]);
    }
    let options = parse_atp(args)?;
    match options.kind {
        CommandKind::Inventory => run_inventory(&options),
        CommandKind::Export => run_export(&options),
        CommandKind::Repair => run_repair(&options),
        CommandKind::Import => run_import(&options),
    }
}

/// Top-level `fg serve-atp` entrypoint.
pub fn run_serve_atp(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let options = parse_serve_atp(args)?;
    let token = AtpBearerToken::from_file(&options.token_file).map_err(|e| e.to_string())?;
    let node = open_node_parts(
        &options.storage,
        options.tenant,
        options.repository,
        options.format,
    )?;
    let mut cfg = AtpTcpServerConfig::new(options.listen, token);
    cfg.security_policy = options.security_policy;
    if let Some(ref key_path) = options.static_key_file {
        cfg.server_static_key = Some(read_secret_key_file_32(key_path, "--static-key-file")?);
    }
    if let Some(ref key_path) = options.manifest_signing_key_file {
        cfg.manifest_signing_key = Some(read_secret_key_file_32(
            key_path,
            "--manifest-signing-key-file",
        )?);
    }
    cfg.allowed_client_static_keys = options.allowed_client_static_keys;
    cfg.ready_file = options.ready_file;
    cfg.max_sessions = options.max_sessions;
    cfg.session_timeout = options.session_timeout;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    let stats =
        node.runtime()
            .block_on(node.serve_atp_tcp_in(cfg, shutdown, shutdown_notify, None));
    let close = node.shutdown().err().map(|e| e.to_string());
    let stats = stats.map_err(|e| e.to_string())?;
    let line = format!(
        "{{\"schema\":\"frankengit.cli.atp_serve.v1\",\"listen\":{},\"security_policy\":{},\"server_static_pubkey\":{},\"manifest_verifying_key\":{},\"accepted_connections\":{},\"encrypted_sessions\":{},\"noise_auth_failures\":{},\"probe_requests\":{},\"export_requests\":{},\"fountain_export_requests\":{},\"repair_requests\":{},\"fallback_requests\":{},\"unauthorized_rejections\":{},\"bytes_sent\":{},\"bytes_received\":{},\"node_closed\":{}}}",
        quote(&stats.local_addr.to_string()),
        quote(security_policy_label(stats.security_policy)),
        quote(&hex_bytes(stats.server_static_pubkey.as_bytes())),
        quote(&hex_bytes(stats.manifest_verifying_key.as_bytes())),
        stats.accepted_connections,
        stats.encrypted_sessions,
        stats.noise_auth_failures,
        stats.probe_requests,
        stats.export_requests,
        stats.fountain_export_requests,
        stats.repair_requests,
        stats.fallback_requests,
        stats.unauthorized_rejections,
        stats.bytes_sent,
        stats.bytes_received,
        close.is_none(),
    );
    writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
    if let Some(error) = close {
        return Err(error);
    }
    Ok(0)
}

/// Top-level `fg fetch-atp` (and `fg bundle atp-sync`) entrypoint.
pub fn run_fetch_atp(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let options = parse_fetch_atp(args)?;
    let token = AtpBearerToken::from_file(&options.token_file).map_err(|e| e.to_string())?;
    let key = IdempotencyKey::new(key_bytes(&options.key, &mut std::io::stdin().lock())?)
        .map_err(|e| e.to_string())?;
    let session = LoopbackReceiveSession::authenticated(options.principal, key);

    let client_static_key = match &options.client_static_key_file {
        Some(path) => Some(read_secret_key_file_32(path, "--client-static-key-file")?),
        None => None,
    };
    let git_http_fallback_token = match &options.git_http_fallback_token_file {
        Some(path) => Some(
            AtpBearerToken::from_file(path)
                .map_err(|e| e.to_string())?
                .as_str()
                .to_owned(),
        ),
        None => None,
    };

    let endpoints: Vec<AtpRemoteEndpoint> = options
        .remotes
        .iter()
        .enumerate()
        .map(|(idx, &addr)| {
            let mut ep = AtpRemoteEndpoint::direct_tcp(
                PathId::new((idx + 1) as u32),
                addr,
                token.clone(),
                u16::try_from(idx + 1).unwrap_or(u16::MAX),
                format!("remote-{}", idx + 1),
            );
            ep.security_policy = options.security_policy;
            ep.client_static_key = client_static_key;
            ep.expected_server_static_pub = options.peer_static_pubkey;
            ep.manifest_verifying_key = options.manifest_verifying_key;
            ep
        })
        .collect();

    let mut gate = PolicyGate::all_clear();
    if let Some(trigger) = options.fallback_trigger {
        gate.set(trigger);
    }
    let mut query = AtpRemoteFetchQuery::new(endpoints);
    query.references = options.references;
    query.inventory_mode = options.inventory_mode;
    query.prefer_compact_v2 = options.prefer_compact_v2;
    query.prefer_merkle_fountain = options.prefer_merkle_fountain;
    query.allow_compression = options.allow_compression;
    query.git_http_fallback_url = options.git_http_fallback_url;
    query.git_http_fallback_token = git_http_fallback_token;
    query.adaptive_gate = gate;
    query.extra_telemetry_samples = options.telemetry_samples;
    query.probe_timeout = options.probe_timeout;
    query.transfer_timeout = options.transfer_timeout;
    query.expectations_override = options.expectations;

    let node = open_node_parts(
        &options.storage,
        options.tenant,
        options.repository,
        options.format,
    )?;
    let request = fgit_cli::command_request_context(&node);
    let outcome = node
        .runtime()
        .block_on(node.fetch_atp_remote_in(&request, &session, query));
    let close = node.shutdown().err().map(|e| e.to_string());
    let outcome = outcome.map_err(|e| e.to_string())?;

    let command = outcome
        .admission
        .commands
        .first()
        .ok_or_else(|| "missing admission outcome".to_owned())?;
    let tx_id: TxId = command.tx_id;
    let terminal: &TerminalOutcome = &command.terminal;
    let committed = matches!(terminal.outcome, DecisionOutcome::Committed { .. });
    let r = &outcome.receipt;
    let t = &outcome.telemetry;
    let started_json = join_u32_json(
        outcome
            .race_report
            .receipt
            .started()
            .iter()
            .map(|p| p.get()),
    );
    let drained_json = join_u32_json(
        outcome
            .race_report
            .receipt
            .drained_losers()
            .iter()
            .map(|p| p.get()),
    );
    let winning_path_json = outcome
        .race_report
        .receipt
        .winner()
        .map_or_else(|| "null".to_owned(), |p| p.get().to_string());
    let fallback_label = r
        .controller_fallback
        .map_or_else(|| "none".to_owned(), |f| format!("{f:?}"));

    let demoted_json = join_u32_json(outcome.demoted_paths.iter().map(|p| p.get()));
    let line = format!(
        "{{\"schema\":\"frankengit.cli.atp_fetch.v1\",\"tx_id\":{},\"decision_sequence\":{},\"command_committed\":{},\"outcome\":{},\"source_head\":{},\"reference_count\":{},\"staged_objects\":{},\"reused_objects\":{},\"closure_objects\":{},\"plan_kind\":{},\"security_policy\":{},\"merkle_fountain_used\":{},\"polluted_symbols_rejected\":{},\"demoted_paths\":[{}],\"git_http_fallback_used\":{},\"winning_path\":{},\"started_paths\":[{}],\"drained_loser_paths\":[{}],\"winning_rtt_micros\":{},\"loser_drain_micros\":{},\"losers_quiescent\":{},\"cusum_high\":{},\"cusum_low\":{},\"cusum_alarmed\":{},\"e_process_wealth_ppm\":{},\"e_process_alarmed\":{},\"controller_fallback\":{},\"used_pack_fallback\":{},\"telemetry_samples\":{},\"telemetry_evidence_digest\":{},\"inventory_wire_bytes\":{},\"package_wire_bytes\":{},\"wire_bytes\":{},\"repair_rounds\":{},\"recovered_abandoned_effects\":{},\"replayed_from_persisted_receipt\":{},\"settled_effects\":{},\"cache_hits\":{},\"cache_writes\":{},\"node_closed\":{}}}",
        quote(&tx_id.to_string()),
        terminal.decision_sequence.get(),
        committed,
        quote(&describe(tx_id, terminal)),
        quote(&r.source_head.to_string()),
        r.reference_count,
        r.staged().len(),
        r.reused_verified().len(),
        r.closure().len(),
        quote(r.plan_kind_label()),
        quote(security_policy_label(outcome.security_policy)),
        outcome.merkle_fountain_used,
        outcome.polluted_symbols_rejected.len(),
        demoted_json,
        outcome.git_http_fallback_used,
        winning_path_json,
        started_json,
        drained_json,
        r.winning_rtt_micros,
        r.loser_drain_micros,
        r.losers_quiescent,
        t.cusum_high,
        t.cusum_low,
        t.cusum_alarmed,
        t.e_process_wealth_ppm,
        t.e_process_alarmed,
        quote(&fallback_label),
        outcome.used_pack_fallback,
        t.samples_observed,
        quote(&hex_bytes(&t.evidence_digest)),
        outcome.inventory_wire_bytes,
        outcome.package_wire_bytes,
        outcome.total_wire_bytes,
        outcome.repair_rounds,
        outcome.recovered_abandoned_effects,
        r.replayed_from_persisted_receipt,
        r.settled_effects(),
        r.cache_hits,
        r.cache_writes,
        close.is_none(),
    );
    write_terminal_receipt(&mut std::io::stdout().lock(), &line, tx_id, terminal)?;
    if let Some(error) = close {
        return Err(format!(
            "{}; node close failed: {error}",
            describe(tx_id, terminal)
        ));
    }
    Ok(if committed { 0 } else { 3 })
}

fn open_node_parts(
    storage: &std::path::Path,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
) -> Result<OneNode, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(storage.to_path_buf(), tenant, repository).with_object_format(format),
    )
    .map_err(|e| e.to_string())?;
    node.bring_into_service_at_current_head()
        .map(|_| ())
        .map_err(|e| e.to_string())?;
    Ok(node)
}

fn open_node(options: &AtpOptions) -> Result<OneNode, String> {
    open_node_parts(
        &options.storage,
        options.tenant,
        options.repository,
        options.format,
    )
}

fn run_inventory(options: &AtpOptions) -> Result<u8, String> {
    require_absent(&options.path)?;
    let mode = if options.compact_inventory || options.iblt_cells.is_some() {
        AtpInventoryMode::CompactSegment {
            iblt_cells: options.iblt_cells,
        }
    } else if let Some(bit_count) = options.bloom_bits {
        AtpInventoryMode::ProbabilisticBloom { bit_count }
    } else {
        AtpInventoryMode::ExactObjects
    };
    let node = open_node(options)?;
    let request = fgit_cli::command_request_context(&node);
    let output = node.runtime().block_on(node.atp_have_summary_in(
        &request,
        &RefVisibility::new(),
        mode,
        None,
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let output = output.map_err(|e| e.to_string())?;
    publish_new_bundle(&options.path, &output.wire_bytes)?;
    if let Some(error) = close {
        return Err(error);
    }
    let mode_label = match output.mode {
        AtpInventoryMode::ExactObjects => "exact_objects".to_owned(),
        AtpInventoryMode::ProbabilisticBloom { bit_count } => {
            format!("probabilistic_bloom:{bit_count}")
        }
        AtpInventoryMode::CompactSegment { iblt_cells: None } => "compact_segment".to_owned(),
        AtpInventoryMode::CompactSegment {
            iblt_cells: Some(cells),
        } => format!("compact_segment_iblt:{cells}"),
    };
    let line = format!(
        "{{\"schema\":\"frankengit.cli.atp_inventory.v1\",\"authority_head\":{},\"visible_object_count\":{},\"mode\":{},\"wire_bytes\":{},\"output\":{}}}",
        quote(&output.authority_head.to_string()),
        output.visible_object_count,
        quote(&mode_label),
        output.wire_bytes.len(),
        quote(&options.path.display().to_string()),
    );
    writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_export(options: &AtpOptions) -> Result<u8, String> {
    require_absent(&options.path)?;
    let receiver_inventory = match &options.inventory_path {
        Some(inv_path) => Some(read_bundle(inv_path, MAX_ATP_WIRE_BYTES)?),
        None => None,
    };
    let mut gate = PolicyGate::all_clear();
    if let Some(trigger) = options.fallback_trigger {
        gate.set(trigger);
    }
    let query = AtpExportQuery {
        references: options.references.clone(),
        receiver_inventory,
        expected_head: None,
        adaptive: AtpAdaptiveInput {
            gate,
            regime_samples_ppm: Vec::new(),
            enable_compression: !options.no_compression,
        },
        prefer_compact_v2: options.prefer_compact_v2,
        telemetry_samples: options.telemetry_samples.clone(),
        limits: default_atp_transfer_limits(),
        ..AtpExportQuery::default()
    };
    let node = open_node(options)?;
    let request = fgit_cli::command_request_context(&node);
    let output = node.runtime().block_on(node.export_atp_transfer_in(
        &request,
        &RefVisibility::new(),
        query,
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let output = output.map_err(|e| e.to_string())?;
    publish_new_bundle(&options.path, &output.package_bytes)?;
    if let Some(error) = close {
        return Err(error);
    }
    let r = &output.receipt;
    let plan_kind = if r.compact_v2 {
        if r.payload_count == 0 {
            "already_in_sync"
        } else {
            "compact_delta_segment"
        }
    } else {
        plan_kind_label(r.plan.plan_kind())
    };
    let fallback_label = r
        .controller_fallback
        .map(|f| format!("{:?}", f.trigger()))
        .unwrap_or_else(|| "none".to_owned());
    let line = format!(
        "{{\"schema\":\"frankengit.cli.atp_export.v1\",\"source_head\":{},\"reference_count\":{},\"manifest_object_count\":{},\"payload_count\":{},\"compressed_payload_count\":{},\"total_logical_bytes\":{},\"wire_bytes\":{},\"compact_v2\":{},\"plan_kind\":{},\"controller_fallback\":{},\"cusum_high\":{},\"cusum_alarmed\":{},\"e_process_wealth_ppm\":{},\"e_process_alarmed\":{},\"telemetry_samples\":{},\"telemetry_evidence_digest\":{},\"settled_effects\":{},\"cache_hits\":{},\"manifest_digest\":{},\"output\":{}}}",
        quote(&r.source_head.to_string()),
        r.reference_count,
        r.manifest_object_count,
        r.payload_count,
        r.compressed_payload_count,
        r.total_logical_bytes,
        r.wire_bytes_len,
        r.compact_v2,
        quote(plan_kind),
        quote(&fallback_label),
        r.telemetry.cusum_high,
        r.telemetry.cusum_alarmed,
        r.telemetry.e_process_wealth_ppm,
        r.telemetry.e_process_alarmed,
        r.telemetry.samples_observed,
        quote(&hex_bytes(&r.telemetry.evidence_digest)),
        r.actor.settled_effects(),
        r.cache_hits,
        quote(&hex_bytes(&r.manifest_digest)),
        quote(&options.path.display().to_string()),
    );
    writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_repair(options: &AtpOptions) -> Result<u8, String> {
    require_absent(&options.path)?;
    let node = open_node(options)?;
    let request = fgit_cli::command_request_context(&node);
    let output = node.runtime().block_on(node.export_atp_repair_in(
        &request,
        &RefVisibility::new(),
        &options.oids,
        None,
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let output = output.map_err(|e| e.to_string())?;
    publish_new_bundle(&options.path, &output.wire_bytes)?;
    if let Some(error) = close {
        return Err(error);
    }
    let line = format!(
        "{{\"schema\":\"frankengit.cli.atp_repair.v1\",\"source_head\":{},\"payload_count\":{},\"wire_bytes\":{},\"output\":{}}}",
        quote(&output.source_head.to_string()),
        output.payload_count,
        output.wire_bytes.len(),
        quote(&options.path.display().to_string()),
    );
    writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_import(options: &AtpOptions) -> Result<u8, String> {
    let package_bytes = read_bundle(&options.path, MAX_ATP_WIRE_BYTES)?;
    let mut repair_packages = Vec::with_capacity(options.repair_paths.len());
    for repair_path in &options.repair_paths {
        repair_packages.push(read_bundle(repair_path, MAX_ATP_WIRE_BYTES)?);
    }
    let principal = options
        .principal
        .ok_or_else(|| "missing --principal".to_owned())?;
    let key_source = options
        .key
        .as_ref()
        .ok_or_else(|| "missing idempotency key".to_owned())?;
    let key = IdempotencyKey::new(key_bytes(key_source, &mut std::io::stdin().lock())?)
        .map_err(|e| e.to_string())?;
    let session = LoopbackReceiveSession::authenticated(principal, key);
    let query = AtpImportQuery {
        repair_packages,
        ..AtpImportQuery::default()
    };

    let node = open_node(options)?;
    let request = fgit_cli::command_request_context(&node);
    let outcome = node.runtime().block_on(node.import_atp_transfer_durable_in(
        &request,
        &session,
        &package_bytes,
        &options.expectations,
        query,
        AdmissionLimits::default(),
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let outcome = outcome.map_err(|e| e.to_string())?;

    match outcome {
        AtpImportOutcome::RepairRequired { request, actor } => {
            let missing_json: Vec<String> = request
                .missing()
                .iter()
                .map(|oid| quote(&oid.to_string()))
                .collect();
            let line = format!(
                "{{\"schema\":\"frankengit.cli.atp_import.v1\",\"repair_required\":true,\"missing_count\":{},\"missing_oids\":[{}],\"settled_effects\":{},\"node_closed\":{}}}",
                request.missing().len(),
                missing_json.join(","),
                actor.settled_effects(),
                close.is_none(),
            );
            writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
            if let Some(error) = close {
                return Err(error);
            }
            Ok(4)
        }
        AtpImportOutcome::Committed { admission, receipt } => {
            let command = admission
                .commands
                .first()
                .ok_or_else(|| "missing admission outcome".to_owned())?;
            let tx_id: TxId = command.tx_id;
            let terminal: &TerminalOutcome = &command.terminal;
            let committed = matches!(terminal.outcome, DecisionOutcome::Committed { .. });
            let line = format!(
                "{{\"schema\":\"frankengit.cli.atp_import.v1\",\"repair_required\":false,\"tx_id\":{},\"decision_sequence\":{},\"command_committed\":{},\"outcome\":{},\"source_head\":{},\"reference_count\":{},\"staged_objects\":{},\"reused_objects\":{},\"closure_objects\":{},\"plan_kind\":{},\"wire_bytes\":{},\"winning_rtt_micros\":{},\"loser_drain_micros\":{},\"replayed_from_persisted_receipt\":{},\"settled_effects\":{},\"cache_hits\":{},\"cache_writes\":{},\"node_closed\":{}}}",
                quote(&tx_id.to_string()),
                terminal.decision_sequence.get(),
                committed,
                quote(&describe(tx_id, terminal)),
                quote(&receipt.source_head.to_string()),
                receipt.reference_count,
                receipt.staged().len(),
                receipt.reused_verified().len(),
                receipt.closure().len(),
                quote(receipt.plan_kind_label()),
                receipt.wire_bytes_len,
                receipt.winning_rtt_micros,
                receipt.loser_drain_micros,
                receipt.replayed_from_persisted_receipt,
                receipt.settled_effects(),
                receipt.cache_hits,
                receipt.cache_writes,
                close.is_none(),
            );
            write_terminal_receipt(&mut std::io::stdout().lock(), &line, tx_id, terminal)?;
            if let Some(error) = close {
                return Err(format!(
                    "{}; node close failed: {error}",
                    describe(tx_id, terminal)
                ));
            }
            Ok(if committed { 0 } else { 3 })
        }
    }
}

const fn plan_kind_label(kind: TransferPlanKind) -> &'static str {
    match kind {
        TransferPlanKind::AlreadyInSync => "already_in_sync",
        TransferPlanKind::ObjectDelta => "object_delta",
        TransferPlanKind::UniqueContentDelta => "unique_content_delta",
        TransferPlanKind::FullClosureFallback(_) => "full_closure_fallback",
    }
}

fn join_u32_json(iter: impl Iterator<Item = u32>) -> String {
    iter.map(|v| v.to_string()).collect::<Vec<_>>().join(",")
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_atp_cli_options_and_refuses_missing_trust_or_mismatched_flags() {
        let tenant = "11".repeat(16);
        let repo = "22".repeat(16);
        let principal = "33".repeat(16);
        let base = vec![
            "atp-inventory".to_owned(),
            "/tmp/storage".to_owned(),
            tenant.clone(),
            repo.clone(),
            "/tmp/inv.atp".to_owned(),
            "--trusted-local".to_owned(),
            "--bloom-bits".to_owned(),
            "256".to_owned(),
        ];
        let inv = parse_atp(&base).expect("valid inventory options");
        assert_eq!(inv.bloom_bits, Some(256));

        let compact_inv = vec![
            "atp-inventory".to_owned(),
            "/tmp/storage".to_owned(),
            tenant.clone(),
            repo.clone(),
            "/tmp/inv2.atp".to_owned(),
            "--trusted-local".to_owned(),
            "--compact".to_owned(),
            "--iblt-cells".to_owned(),
            "128".to_owned(),
        ];
        let parsed_compact = parse_atp(&compact_inv).expect("valid compact inventory options");
        assert!(parsed_compact.compact_inventory);
        assert_eq!(parsed_compact.iblt_cells, Some(128));

        let mut no_trust = base;
        no_trust.retain(|arg| arg != "--trusted-local");
        assert!(parse_atp(&no_trust).is_err());

        let export = vec![
            "atp-export".to_owned(),
            "/tmp/storage".to_owned(),
            tenant.clone(),
            repo.clone(),
            "/tmp/pkg.atp".to_owned(),
            "--trusted-local".to_owned(),
            "--compact-v2".to_owned(),
            "--fallback-trigger".to_owned(),
            "regime-alarm".to_owned(),
            "--telemetry-sample".to_owned(),
            "900000:1".to_owned(),
            "--no-compression".to_owned(),
        ];
        let parsed_export = parse_atp(&export).expect("valid export options");
        assert!(parsed_export.prefer_compact_v2);
        assert_eq!(
            parsed_export.fallback_trigger,
            Some(FallbackTrigger::RegimeAlarm)
        );
        assert_eq!(parsed_export.telemetry_samples.len(), 1);
        assert!(parsed_export.telemetry_samples[0].fault_observed);
        assert!(parsed_export.no_compression);

        let import = vec![
            "atp-import".to_owned(),
            "/tmp/storage".to_owned(),
            tenant.clone(),
            repo.clone(),
            "/tmp/pkg.atp".to_owned(),
            "--trusted-local".to_owned(),
            "--principal".to_owned(),
            principal.clone(),
            "--idempotency-key".to_owned(),
            "retry-key-1".to_owned(),
            "--allow-ref-updates".to_owned(),
            "--expect".to_owned(),
            "refs/heads/main=absent".to_owned(),
        ];
        let parsed_import = parse_atp(&import).expect("valid import options");
        assert_eq!(parsed_import.expectations.len(), 1);
        assert!(parsed_import.expectations[0].1.is_none());

        let serve = vec![
            "/tmp/storage".to_owned(),
            tenant.clone(),
            repo.clone(),
            "--trusted-local".to_owned(),
            "--listen".to_owned(),
            "127.0.0.1:0".to_owned(),
            "--token-file".to_owned(),
            "/tmp/tok".to_owned(),
            "--max-sessions".to_owned(),
            "4".to_owned(),
        ];
        let parsed_serve = parse_serve_atp(&serve).expect("valid serve-atp options");
        assert_eq!(parsed_serve.max_sessions, Some(4));
        assert_eq!(
            parsed_serve.security_policy,
            AtpTransportSecurityPolicy::Encrypted
        );

        let mut serve_non_loopback_plain = serve.clone();
        serve_non_loopback_plain[5] = "203.0.113.10:9418".to_owned();
        serve_non_loopback_plain.push("--insecure-loopback-only".to_owned());
        assert!(
            parse_serve_atp(&serve_non_loopback_plain).is_err(),
            "non-loopback plaintext serve-atp must fail closed"
        );

        let fetch = vec![
            "/tmp/storage".to_owned(),
            tenant,
            repo,
            "--trusted-local".to_owned(),
            "--remote".to_owned(),
            "127.0.0.1:19001".to_owned(),
            "--remote".to_owned(),
            "127.0.0.1:19002".to_owned(),
            "--token-file".to_owned(),
            "/tmp/tok".to_owned(),
            "--principal".to_owned(),
            principal,
            "--idempotency-key".to_owned(),
            "fetch-1".to_owned(),
            "--allow-ref-updates".to_owned(),
            "--inventory-mode".to_owned(),
            "iblt".to_owned(),
            "--iblt-cells".to_owned(),
            "256".to_owned(),
            "--git-http-fallback".to_owned(),
            "http://127.0.0.1:18080/repo".to_owned(),
        ];
        let parsed_fetch = parse_fetch_atp(&fetch).expect("valid fetch-atp options");
        assert_eq!(parsed_fetch.remotes.len(), 2);
        assert_eq!(
            parsed_fetch.security_policy,
            AtpTransportSecurityPolicy::Encrypted
        );
        assert!(parsed_fetch.prefer_merkle_fountain);
        assert_eq!(
            parsed_fetch.git_http_fallback_url.as_deref(),
            Some("http://127.0.0.1:18080/repo")
        );
        assert_eq!(
            parsed_fetch.inventory_mode,
            AtpInventoryMode::CompactSegment {
                iblt_cells: Some(256)
            }
        );

        let mut fetch_non_loopback_plain = fetch;
        fetch_non_loopback_plain[5] = "198.51.100.7:19001".to_owned();
        fetch_non_loopback_plain.push("--insecure-loopback-only".to_owned());
        assert!(
            parse_fetch_atp(&fetch_non_loopback_plain).is_err(),
            "non-loopback plaintext fetch-atp must fail closed"
        );
    }
}
