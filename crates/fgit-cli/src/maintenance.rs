//! Operator CLI for authenticated GC/retention (`fg gc`), RaptorQ protection
//! and authority-governed scrub/repair (`fg repair`), and equivalence-checked
//! compaction (`fg compact`). All mutating operations are dry-run by default.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

use fgit_node::storage_maintenance::{
    MAX_NODE_REPAIR_PAGES, NodeCompactionOptions, NodeGcOptions, NodeRepairCursor,
    NodeRepairOptions, RaptorProtectOptions,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{
    GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RepositoryId, TenantId,
};

use super::fsck::{head_token, parse_head};
use super::publication_support::{quote, set_once};

const GC_USAGE: &str = "usage: fg gc <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--apply] [--grace-generations <N>]
  [--max-candidates <1..65535>] [--hold <native-oid>...]

Dry-run by default: runs authenticated root-mark-grace-revalidate via fgit-repair
against the live RepositoryAuthorityHead and reports exact reclaimable bytes without
deleting files. Pass --apply to publish the retention root and physically reclaim
unreferenced objects, custody-verified abandoned staging files, and derived
search-index bodies that no live index head or reader pin retains. Legacy staging
and other derived caches without an ownership-aware eviction path are retained.
Exit 0: ok; 2: error or refusal.";

const REPAIR_USAGE: &str =
    "usage: fg repair protect <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--expected-head <snapshot-token>]
usage: fg repair run <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--apply] [--expected-head <snapshot-token>]
  [--max-targets <1..65535>] [--max-pages <1..65536>] [--cursor <fgrq1-token>]
  [--drop-source-symbols <N>]

`protect` encodes eligible node objects (<=8 KiB microsegments) using fgit-raptorq
(DUR-016 / microsegment_v1) and prints exact storage-amplification metrics.
`run` drives fgit-repair's ScrubWorker + RaptorQ quarantine repair (dry-run by
default). Pass --apply to restore damaged/missing objects only after verifying
original commitments and revalidating the current RepositoryAuthorityHead.
Repair validates the complete inventory (at most 65536 entries), then loads
at most 512 targets and 8 MiB of decoded target storage per page. --max-targets
is an additional upper bound. A moved head or changed custody refuses success.
--max-pages bounds this call; --cursor resumes the same head, inventory and
repair settings. Every call still validates the complete inventory first.
Exit 0: selected suffix complete and clean/repaired; 4: more targets remain;
3: suspect targets remain or dry-run repairable (takes precedence over 4); 2: error.";

const COMPACT_USAGE: &str =
    "usage: fg compact <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--apply] [--reclaim-loose] [--expected-head <snapshot-token>]

Dry-run by default: packs eligible objects into multi-tier immutable segments
(Tier 1 <=64 KiB microsegments, Tier 2 <=4 MiB medium segments), independently
verifies source/output LogicalEquivalenceProof and SourceOutputTotalityMap via
fgit-compaction, and emits the deterministic GenerationId. Pass --apply to stage
segments, verify disk readback, publish root-last through RepositoryAuthorityHead
CAS with anti-rollback activation, and optionally pass --reclaim-loose (or run
`fg gc --apply`) to reclaim superseded loose object files after fresh readback.
Exit 0: ok; 2: error or refusal.";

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
    node.bring_into_service_at_current_head().map(|_| ())
        .map_err(|e| e.to_string())?;
    Ok(node)
}

pub fn run_gc(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{GC_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(GC_USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let mut format = None;
    let mut trusted = false;
    let mut apply = false;
    let mut grace_generations = None;
    let mut max_candidates = None;
    let mut raw_holds = Vec::new();
    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--apply" => {
                if apply {
                    return Err("duplicate --apply".into());
                }
                apply = true;
            }
            _ => {
                let value = args
                    .get(idx)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                idx += 1;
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
                    "--grace-generations" => {
                        let parsed: u64 = value
                            .parse()
                            .map_err(|_| "invalid --grace-generations integer".to_owned())?;
                        set_once(&mut grace_generations, parsed, flag)?;
                    }
                    "--max-candidates" => {
                        let parsed: u16 = value
                            .parse()
                            .map_err(|_| "invalid --max-candidates integer".to_owned())?;
                        if parsed == 0 {
                            return Err("--max-candidates must be >= 1".into());
                        }
                        set_once(&mut max_candidates, parsed, flag)?;
                    }
                    "--hold" => raw_holds.push(value.clone()),
                    _ => return Err(format!("unknown fg gc option {flag}")),
                }
            }
        }
    }
    if !trusted {
        return Err("--trusted-local is required for fg gc".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let mut held_objects = BTreeSet::new();
    for raw in &raw_holds {
        let oid = GitOid::from_hex(format, raw).map_err(|e| e.to_string())?;
        held_objects.insert(oid);
    }
    let options = NodeGcOptions {
        apply,
        grace_generations: grace_generations.unwrap_or(0),
        max_candidates: max_candidates.unwrap_or(4096),
        held_objects,
        ..NodeGcOptions::default()
    };
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);
    let result = node.runtime().block_on(node.run_gc_in(&request, options));
    let close = node.shutdown().err().map(|e| e.to_string());
    let report = result.map_err(|e| e.to_string())?;
    let line = format!(
        "{{\"schema\":\"frankengit.cli.gc.v1\",\"authority_head\":{},\"snapshot_token\":{},\"generation\":{},\"apply\":{},\"retention_root_published\":{},\"total_candidates\":{},\"retained_objects\":{},\"retained_on_revalidation\":{},\"tombstoned_in_grace\":{},\"physically_deleted_objects\":{},\"reclaimable_object_bytes\":{},\"freed_object_bytes\":{},\"abandoned_staging_entries\":{},\"freed_staging_bytes\":{},\"superseded_cache_entries\":{},\"freed_cache_bytes\":{},\"superseded_index_bodies\":{},\"deleted_index_bodies\":{},\"reclaimable_index_bytes\":{},\"freed_index_bytes\":{},\"reclaimable_custody_entries\":{},\"deleted_custody_entries\":{},\"reclaimable_custody_bytes\":{},\"freed_custody_bytes\":{},\"reclaimable_compacted_loose_objects\":{},\"reclaimed_compacted_loose_objects\":{},\"reclaimable_compacted_loose_bytes\":{},\"freed_compacted_loose_bytes\":{},\"total_reclaimable_bytes\":{},\"total_freed_bytes\":{},\"node_closed\":{}}}",
        quote(&report.authority_head.to_string()),
        quote(&head_token(report.authority_head)),
        report.generation,
        report.apply,
        report.retention_root_published,
        report.total_candidates,
        report.retained_objects,
        report.retained_on_revalidation,
        report.tombstoned_in_grace,
        report.physically_deleted_objects,
        report.reclaimable_object_bytes,
        report.freed_object_bytes,
        report.abandoned_staging_entries,
        report.freed_staging_bytes,
        report.superseded_cache_entries,
        report.freed_cache_bytes,
        report.superseded_index_bodies,
        report.deleted_index_bodies,
        report.reclaimable_index_bytes,
        report.freed_index_bytes,
        report.reclaimable_custody_entries,
        report.deleted_custody_entries,
        report.reclaimable_custody_bytes,
        report.freed_custody_bytes,
        report.reclaimable_compacted_loose_objects,
        report.reclaimed_compacted_loose_objects,
        report.reclaimable_compacted_loose_bytes,
        report.freed_compacted_loose_bytes,
        report.total_reclaimable_bytes,
        report.total_freed_bytes,
        close.is_none(),
    );
    writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
    if let Some(error) = close {
        return Err(error);
    }
    Ok(0)
}

pub fn run_repair(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] || args.is_empty() {
        writeln!(std::io::stdout().lock(), "{REPAIR_USAGE}").map_err(|e| e.to_string())?;
        return Ok(if args == ["--help"] { 0 } else { 2 });
    }
    let protect_mode = match args[0].as_str() {
        "protect" => true,
        "run" => false,
        _ => return Err(REPAIR_USAGE.into()),
    };
    if args.len() == 2 && args[1] == "--help" {
        writeln!(std::io::stdout().lock(), "{REPAIR_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 5 || args[1].is_empty() {
        return Err(REPAIR_USAGE.into());
    }
    let storage = PathBuf::from(&args[1]);
    let tenant = TenantId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[3]).map_err(|e| e.to_string())?;
    let mut format = None;
    let mut trusted = false;
    let mut apply = false;
    let mut expected_head: Option<RepositoryAuthorityHeadId> = None;
    let mut max_targets = None;
    let mut max_pages = None;
    let mut cursor = None;
    let mut drop_source_symbols = None;
    let mut idx = 4;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--apply" if !protect_mode => {
                if apply {
                    return Err("duplicate --apply".into());
                }
                apply = true;
            }
            _ => {
                let value = args
                    .get(idx)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                idx += 1;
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
                    "--expected-head" => set_once(&mut expected_head, parse_head(value)?, flag)?,
                    "--max-targets" if !protect_mode => {
                        let parsed: u16 = value
                            .parse()
                            .map_err(|_| "invalid --max-targets integer".to_owned())?;
                        if parsed == 0 {
                            return Err("--max-targets must be >= 1".into());
                        }
                        set_once(&mut max_targets, parsed, flag)?;
                    }
                    "--max-pages" if !protect_mode => {
                        let parsed: u32 = value
                            .parse()
                            .map_err(|_| "invalid --max-pages integer".to_owned())?;
                        if parsed == 0 || parsed > MAX_NODE_REPAIR_PAGES {
                            return Err("--max-pages must be in 1..=65536".into());
                        }
                        set_once(&mut max_pages, parsed, flag)?;
                    }
                    "--cursor" if !protect_mode => {
                        set_once(
                            &mut cursor,
                            NodeRepairCursor::parse(value).map_err(|error| error.to_string())?,
                            flag,
                        )?;
                    }
                    "--drop-source-symbols" if !protect_mode => {
                        let parsed: usize = value
                            .parse()
                            .map_err(|_| "invalid --drop-source-symbols integer".to_owned())?;
                        set_once(&mut drop_source_symbols, parsed, flag)?;
                    }
                    _ => return Err(format!("unknown fg repair option {flag}")),
                }
            }
        }
    }
    if !trusted {
        return Err("--trusted-local is required for fg repair".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);

    if protect_mode {
        let result =
            node.runtime()
                .block_on(node.protect_raptorq_microsegments_in(
                    &request,
                    RaptorProtectOptions { expected_head },
                ));
        let close = node.shutdown().err().map(|e| e.to_string());
        let report = result.map_err(|e| e.to_string())?;
        let line = format!(
            "{{\"schema\":\"frankengit.cli.repair_protect.v1\",\"authority_head\":{},\"snapshot_token\":{},\"durable_class\":{},\"coding_profile\":{},\"objects_in_closure\":{},\"objects_protected\":{},\"objects_oversized_skipped\":{},\"microsegments_created\":{},\"raw_object_bytes\":{},\"microsegment_bytes\":{},\"raptorq_symbol_bytes\":{},\"persisted_bundle_bytes\":{},\"triple_replica_bytes\":{},\"coding_amplification_per_mille\":{},\"coding_beats_triple_replica\":{},\"node_closed\":{}}}",
            quote(&report.authority_head.to_string()),
            quote(&head_token(report.authority_head)),
            quote(report.durable_class),
            quote(report.coding_profile),
            report.objects_in_closure,
            report.objects_protected,
            report.objects_oversized_skipped,
            report.microsegments_created,
            report.raw_object_bytes,
            report.microsegment_bytes,
            report.raptorq_symbol_bytes,
            report.persisted_bundle_bytes,
            report.triple_replica_bytes,
            report.coding_amplification_per_mille,
            report.coding_beats_triple_replica,
            close.is_none(),
        );
        writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
        if let Some(error) = close {
            return Err(error);
        }
        return Ok(0);
    }

    let options = NodeRepairOptions {
        apply,
        expected_head,
        max_targets: max_targets.unwrap_or(512),
        max_pages,
        cursor,
        drop_source_symbols_for_drill: drop_source_symbols.unwrap_or(0),
    };
    let result = node
        .runtime()
        .block_on(node.scrub_and_repair_in(&request, options));
    let close = node.shutdown().err().map(|e| e.to_string());
    let report = result.map_err(|e| e.to_string())?;
    let line = format!(
        "{{\"schema\":\"frankengit.cli.repair_run.v1\",\"authority_head\":{},\"snapshot_token\":{},\"generation\":{},\"apply\":{},\"targets_loaded\":{},\"inventory_digest\":{},\"skipped_before_cursor\":{},\"remaining_targets\":{},\"inventory_complete\":{},\"next_cursor\":{},\"inventory_entries\":{},\"inventory_metadata_bytes\":{},\"peak_loaded_targets\":{},\"peak_loaded_bundle_bytes\":{},\"peak_loaded_target_bytes\":{},\"scrub_pages\":{},\"checked_targets\":{},\"suspect_targets\":{},\"repairs_published\":{},\"repairs_refused\":{},\"repairs_deferred\":{},\"objects_repaired\":{},\"dry_run_repairable_targets\":{},\"node_closed\":{}}}",
        quote(&report.authority_head.to_string()),
        quote(&head_token(report.authority_head)),
        report.generation,
        report.apply,
        report.targets_loaded,
        quote(&fgit_crypto::lowercase_hex(&report.inventory_digest)),
        report.skipped_before_cursor,
        report.remaining_targets,
        report.inventory_complete,
        report
            .next_cursor
            .as_ref()
            .map(|cursor| quote(&cursor.encode()))
            .unwrap_or_else(|| "null".to_owned()),
        report.inventory_entries,
        report.inventory_metadata_bytes,
        report.peak_loaded_targets,
        report.peak_loaded_bundle_bytes,
        report.peak_loaded_target_bytes,
        report.scrub_pages.len(),
        report.health.checked_targets,
        report.health.suspect_targets,
        report.health.repairs_published,
        report.health.repairs_refused,
        report.health.repairs_deferred,
        report.objects_repaired,
        report.dry_run_repairable_targets,
        close.is_none(),
    );
    writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
    if let Some(error) = close {
        return Err(error);
    }
    let unresolved = report.health.suspect_targets > report.health.repairs_published;
    Ok(if unresolved {
        3
    } else if report.inventory_complete {
        0
    } else {
        4
    })
}

pub fn run_compact(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{COMPACT_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(COMPACT_USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let mut format = None;
    let mut trusted = false;
    let mut apply = false;
    let mut reclaim_loose = false;
    let mut expected_head = None;
    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--apply" => {
                if apply {
                    return Err("duplicate --apply".into());
                }
                apply = true;
            }
            "--reclaim-loose" => {
                if reclaim_loose {
                    return Err("duplicate --reclaim-loose".into());
                }
                reclaim_loose = true;
            }
            _ => {
                let value = args
                    .get(idx)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                idx += 1;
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
                    "--expected-head" => set_once(&mut expected_head, parse_head(value)?, flag)?,
                    _ => return Err(format!("unknown fg compact option {flag}")),
                }
            }
        }
    }
    if !trusted {
        return Err("--trusted-local is required for fg compact".into());
    }
    if reclaim_loose && !apply {
        return Err("--reclaim-loose requires --apply".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);
    let result = node.runtime().block_on(node.compact_segments_in(
        &request,
        NodeCompactionOptions {
            apply,
            reclaim_loose,
            expected_head,
            ..NodeCompactionOptions::default()
        },
    ));
    let close = node.shutdown().err().map(|e| e.to_string());
    let report = result.map_err(|e| e.to_string())?;
    let successor_json = report
        .successor_head
        .map_or_else(|| "null".to_owned(), |h| quote(&h.to_string()));
    let sequence_json = report
        .compaction_sequence
        .map_or_else(|| "null".to_owned(), |s| s.to_string());
    let line = format!(
        "{{\"schema\":\"frankengit.cli.compact.v1\",\"authority_head\":{},\"successor_head\":{successor_json},\"snapshot_token\":{},\"generation_id\":{},\"compaction_sequence\":{sequence_json},\"apply\":{},\"published\":{},\"durable\":{},\"objects_in_closure\":{},\"objects_packed\":{},\"objects_documented_oversized\":{},\"output_segments\":{},\"tier1_segments\":{},\"tier2_segments\":{},\"raw_object_bytes\":{},\"compacted_segment_bytes\":{},\"reclaimed_loose_objects\":{},\"reclaimed_loose_bytes\":{},\"logical_equivalence_verified\":{},\"totality_entries\":{},\"toolchain_identity\":{},\"node_closed\":{}}}",
        quote(&report.authority_head.to_string()),
        quote(&head_token(report.successor_head.unwrap_or(report.authority_head))),
        quote(&report.generation_id.to_string()),
        report.apply,
        report.published,
        report.durable,
        report.objects_in_closure,
        report.objects_packed,
        report.objects_documented_oversized,
        report.output_segments,
        report.tier1_segments,
        report.tier2_segments,
        report.raw_object_bytes,
        report.compacted_segment_bytes,
        report.reclaimed_loose_objects,
        report.reclaimed_loose_bytes,
        report.logical_equivalence_verified,
        report.totality_entries,
        quote(&report.toolchain_identity),
        close.is_none(),
    );
    writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
    if let Some(error) = close {
        return Err(error);
    }
    Ok(0)
}
