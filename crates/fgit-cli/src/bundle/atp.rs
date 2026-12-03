//! Opt-in ATP-Git offline transfer CLI (`fg bundle atp-*`).
//!
//! Wires `fgit-atp-git`'s conservative whole-object have/delta/dedupe transfer,
//! deterministic receipts, `fgit-statistics` fallback gating, trust-scoped cache,
//! and exact repair rounds onto `OneNode` through create-only files and ordinary
//! basis-bound atomic admission. Standard Git transfer remains the reference.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

use fgit_admission::{AdmissionLimits, MAX_ADMISSION_COMMANDS};
use fgit_atp_git::TransferPlanKind;
use fgit_authority::{IdempotencyKey, MAX_IDEMPOTENCY_KEY_BYTES, TerminalOutcome};
use fgit_node::atp_transfer::wire::MAX_ATP_WIRE_BYTES;
use fgit_node::atp_transfer::{
    AtpAdaptiveInput, AtpExportQuery, AtpImportOutcome, AtpImportQuery, AtpInventoryMode,
    default_atp_transfer_limits,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_statistics::{FallbackTrigger, PolicyGate};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PrincipalId, RefName, RepositoryId,
    TenantId, TxId,
};
use fgit_wire::visibility::RefVisibility;

use super::incremental::arguments_fit;
use super::{
    Key, describe, key_bytes, publish_new_bundle, quote, read_bundle, require_absent, set_once,
    write_terminal_receipt,
};

pub(super) const USAGE: &str = "usage: fg bundle atp-inventory <storage> <tenant> <repository> <new-inventory-file>
  --trusted-local [--object-format sha1|sha256] [--bloom-bits <N>]
usage: fg bundle atp-export <storage> <tenant> <repository> <new-package-file>
  --trusted-local [--object-format sha1|sha256] [--inventory <inventory-file>]
  [--ref <refs/name>...] [--fallback-trigger <evidence-gap|support-failure|regime-alarm|numeric-bound|stale-window>]
  [--no-compression]
usage: fg bundle atp-repair <storage> <tenant> <repository> <new-repair-file>
  --trusted-local [--object-format sha1|sha256] --oid <object-oid>...
usage: fg bundle atp-import <storage> <tenant> <repository> <package-file>
  --trusted-local --principal <id> (--idempotency-key <key>|--key-stdin)
  --allow-ref-updates --expect <refs/name=old-oid|refs/name=absent>...
  [--repair <repair-file>...] [--object-format sha1|sha256]

ATP-Git conservative transfer is opt-in, bounded, replayable, and semantically
identical to standard Git transfer. Existing output files are never replaced.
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
    inventory_path: Option<PathBuf>,
    references: Vec<RefName>,
    fallback_trigger: Option<FallbackTrigger>,
    no_compression: bool,
    oids: Vec<GitOid>,
    expectations: Vec<(RefName, Option<GitOid>)>,
    repair_paths: Vec<PathBuf>,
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
    let mut inventory_path = None;
    let mut raw_refs = Vec::new();
    let mut fallback_trigger = None;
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
    let parse_oid = |text: &str| -> Result<GitOid, String> {
        let oid = GitOid::from_hex(format, text).map_err(|e| e.to_string())?;
        if oid.is_zero() {
            return Err("zero OID is not valid; use absent for missing refs".into());
        }
        Ok(oid)
    };
    let parse_ref = |text: &str| -> Result<RefName, String> {
        let name = RefName::try_new(text.as_bytes()).map_err(|e| e.to_string())?;
        if !name.as_bytes().starts_with(b"refs/") {
            return Err("references must start with refs/".into());
        }
        Ok(name)
    };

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
        let oid = parse_oid(raw)?;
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
            Some(parse_oid(old_str)?)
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
                || no_compression
                || !oids.is_empty()
                || allow_ref_updates
                || !expectations.is_empty()
                || !repair_paths.is_empty()
            {
                return Err(
                    "atp-inventory only accepts --trusted-local, --object-format, and --bloom-bits"
                        .into(),
                );
            }
        }
        CommandKind::Export => {
            if principal.is_some()
                || key.is_some()
                || bloom_bits.is_some()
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
                || inventory_path.is_some()
                || !references.is_empty()
                || fallback_trigger.is_some()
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
                || inventory_path.is_some()
                || !references.is_empty()
                || fallback_trigger.is_some()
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
        inventory_path,
        references,
        fallback_trigger,
        no_compression,
        oids,
        expectations,
        repair_paths,
    })
}

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    if args.len() == 2 && args[1] == "--help" {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let options = parse_atp(args)?;
    match options.kind {
        CommandKind::Inventory => run_inventory(&options),
        CommandKind::Export => run_export(&options),
        CommandKind::Repair => run_repair(&options),
        CommandKind::Import => run_import(&options),
    }
}

fn open_node(options: &AtpOptions) -> Result<OneNode, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|e| e.to_string())?;
    node.bring_into_service(HeadGeneration::FIRST)
        .map_err(|e| e.to_string())?;
    Ok(node)
}

fn run_inventory(options: &AtpOptions) -> Result<u8, String> {
    require_absent(&options.path)?;
    let mode = match options.bloom_bits {
        Some(bit_count) => AtpInventoryMode::ProbabilisticBloom { bit_count },
        None => AtpInventoryMode::ExactObjects,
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
    let plan_kind = plan_kind_label(r.plan.plan_kind());
    let fallback_label = r
        .controller_fallback
        .map(|f| format!("{:?}", f.trigger()))
        .unwrap_or_else(|| "none".to_owned());
    let line = format!(
        "{{\"schema\":\"frankengit.cli.atp_export.v1\",\"source_head\":{},\"reference_count\":{},\"manifest_object_count\":{},\"payload_count\":{},\"compressed_payload_count\":{},\"total_logical_bytes\":{},\"wire_bytes\":{},\"plan_kind\":{},\"controller_fallback\":{},\"settled_effects\":{},\"cache_hits\":{},\"manifest_digest\":{},\"output\":{}}}",
        quote(&r.source_head.to_string()),
        r.reference_count,
        r.manifest_object_count,
        r.payload_count,
        r.compressed_payload_count,
        r.total_logical_bytes,
        r.wire_bytes_len,
        quote(plan_kind),
        quote(&fallback_label),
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
                "{{\"schema\":\"frankengit.cli.atp_import.v1\",\"repair_required\":false,\"tx_id\":{},\"decision_sequence\":{},\"command_committed\":{},\"outcome\":{},\"source_head\":{},\"reference_count\":{},\"staged_objects\":{},\"reused_objects\":{},\"closure_objects\":{},\"plan_kind\":{},\"wire_bytes\":{},\"settled_effects\":{},\"cache_hits\":{},\"cache_writes\":{},\"node_closed\":{}}}",
                quote(&tx_id.to_string()),
                terminal.decision_sequence.get(),
                committed,
                quote(&describe(tx_id, terminal)),
                quote(&receipt.source_head.to_string()),
                receipt.reference_count,
                receipt.reconstruction.staged().len(),
                receipt.reconstruction.reused_verified().len(),
                receipt.reconstruction.closure().len(),
                quote(plan_kind_label(receipt.plan.plan_kind())),
                receipt.wire_bytes_len,
                receipt.actor.settled_effects(),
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

        let mut no_trust = base.clone();
        no_trust.retain(|arg| arg != "--trusted-local");
        assert!(parse_atp(&no_trust).is_err());

        let export = vec![
            "atp-export".to_owned(),
            "/tmp/storage".to_owned(),
            tenant.clone(),
            repo.clone(),
            "/tmp/pkg.atp".to_owned(),
            "--trusted-local".to_owned(),
            "--fallback-trigger".to_owned(),
            "regime-alarm".to_owned(),
            "--no-compression".to_owned(),
        ];
        let parsed_export = parse_atp(&export).expect("valid export options");
        assert_eq!(
            parsed_export.fallback_trigger,
            Some(FallbackTrigger::RegimeAlarm)
        );
        assert!(parsed_export.no_compression);

        let import = vec![
            "atp-import".to_owned(),
            "/tmp/storage".to_owned(),
            tenant,
            repo,
            "/tmp/pkg.atp".to_owned(),
            "--trusted-local".to_owned(),
            "--principal".to_owned(),
            principal,
            "--idempotency-key".to_owned(),
            "retry-key-1".to_owned(),
            "--allow-ref-updates".to_owned(),
            "--expect".to_owned(),
            "refs/heads/main=absent".to_owned(),
        ];
        let parsed_import = parse_atp(&import).expect("valid import options");
        assert_eq!(parsed_import.expectations.len(), 1);
        assert!(parsed_import.expectations[0].1.is_none());
    }
}
