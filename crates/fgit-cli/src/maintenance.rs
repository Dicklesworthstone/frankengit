//! Operator CLI for authenticated GC/retention (`fg gc`), RaptorQ protection
//! and authority-governed scrub/repair (`fg repair`), and equivalence-checked
//! compaction (`fg compact`). All mutating operations are dry-run by default.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;

use fgit_node::storage_maintenance::{
    MAX_NODE_REPAIR_PAGES, NodeCompactionOptions, NodeGcOptions, NodeRepairCursor,
    NodeRepairOptions, RaptorKeyRing, RaptorProtectOptions, RaptorSegmentProfileMode,
    StripedProtectOptions, StripedRepairOptions,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_raptorq::StripeGeometry;
use fgit_types::{GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId, RepositoryId, TenantId};

use super::fsck::{head_token, parse_head};
use super::publication_support::{quote, set_once};

const GC_USAGE: &str = "usage: fg gc <storage-root> <tenant-id> <repository-id> --trusted-local
  [--object-format sha1|sha256] [--apply] [--grace-generations <N>]
  [--max-candidates <1..65535>] [--scan-page-size <1..65536>] [--hold <native-oid>...]

Dry-run by default: runs authenticated root-mark-grace-revalidate via fgit-repair
against the live RepositoryAuthorityHead and reports exact reclaimable bytes without
deleting files. Pass --apply to publish the retention root and physically reclaim
unreferenced objects, custody-verified abandoned staging files, and derived
search-index bodies that no live index head or reader pin retains. Legacy staging
and other derived caches without an ownership-aware eviction path are retained.
Exit 0: ok; 2: error or refusal.";

const REPAIR_USAGE: &str = "usage: fg repair keygen <private-key-file>
       fg repair rotate-key <private-key-file>
       fg repair revoke-key <private-key-file> --epoch <N>
       fg repair erase-key <private-key-file> --epoch <N>
       fg repair protect <storage-root> <tenant-id> <repository-id> --trusted-local
         [--object-format sha1|sha256] [--expected-head <snapshot-token>]
         [--profile striped-v2|multi-tier|microsegment]
         [--stripe-k <2..16>] [--stripe-m <1..8>]
         [--domain-store <dir>...] [--allow-logical-domain-test-only]
         [--migrate-from-unstriped]
         [--repair-store <external-dir>] [--failure-domain <label>]
         [--require-distinct-failure-domain] [--require-distinct-device]
         [--key-file <private-key-file>]
         [--repair-overhead-per-mille <50..500>] [--allow-oversized-skip]
       fg repair run <storage-root> <tenant-id> <repository-id> --trusted-local
         [--object-format sha1|sha256] [--apply] [--expected-head <snapshot-token>]
         [--repair-store <external-dir>] [--failure-domain <label>]
         [--require-distinct-failure-domain] [--require-distinct-device]
         [--key-file <private-key-file>] [--profile striped-v2]
         [--stripe-k <2..16>] [--stripe-m <1..8>]
         [--domain-store <dir>...] [--allow-logical-domain-test-only]
         [--no-heal-domains]
         [--max-targets <1..65535>] [--max-pages <1..65536>] [--cursor <fgrq1-token>]
         [--drop-source-symbols <N>]

`protect` defaults to DUR-002-STRIPED-V2 (`striped-v2`, systematic (k, m)
multi-domain striping + 4 MiB Merkle-bound ChunkedRaptorQManifest for arbitrary
large blobs at <1.5x total storage across k+m strictly distinct failure domains,
default k=6 m=2 -> 8 `--domain-store` directories). With fewer failure domains,
`protect` refuses and explains instead of claiming protection. To convert an
existing legacy unstriped store safely without removing old copies before
readback verification completes, pass `--migrate-from-unstriped` with k+m
`--domain-store` directories. Legacy unstriped profiles (`--profile multi-tier`
or `--profile microsegment`) remain available explicitly; skipping any object
exceeding their 4.125 MiB ceiling reports `\"protection_complete\":false` and
exits 5 unless `--allow-oversized-skip` is passed. LRC profiles remain opt-in
and are never selected by default.
`run` drives fgit-repair's ScrubWorker + RaptorQ quarantine repair (dry-run by
default); existing legacy unstriped stores remain readable and repairable
without `--profile`. Pass --apply to restore damaged/missing objects only after
verifying symbol MACs, original commitments, and revalidating the live
RepositoryAuthorityHead.
Repair validates the complete sorted inventory (at most 65536 entries), then loads
at most 512 targets and 8 MiB of decoded target storage per page. --max-targets
is an additional upper bound. A moved head, revoked/unknown key epoch, or changed
custody refuses success.
Exit 0: complete and clean/repaired; 5: incomplete protection (oversized objects
skipped without --allow-oversized-skip); 4: more targets remain;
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
    node.bring_into_service_at_current_head()
        .map(|_| ())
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
    let mut scan_page_size = None;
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
                    "--scan-page-size" => {
                        let parsed: usize = value
                            .parse()
                            .map_err(|_| "invalid --scan-page-size integer".to_owned())?;
                        if parsed == 0 || parsed > 65_536 {
                            return Err("--scan-page-size must be within 1..=65536".into());
                        }
                        set_once(&mut scan_page_size, parsed, flag)?;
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
        physical_scan_page_size: scan_page_size
            .unwrap_or(NodeGcOptions::default().physical_scan_page_size),
        ..NodeGcOptions::default()
    };
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);
    let result = node.runtime().block_on(node.run_gc_in(&request, options));
    let close = node.shutdown().err().map(|e| e.to_string());
    let report = result.map_err(|e| e.to_string())?;
    let line = format!(
        "{{\"schema\":\"frankengit.cli.gc.v1\",\"authority_head\":{},\"snapshot_token\":{},\"generation\":{},\"apply\":{},\"retention_root_published\":{},\"physical_scan_pages\":{},\"total_candidates\":{},\"retained_objects\":{},\"retained_on_revalidation\":{},\"tombstoned_in_grace\":{},\"physically_deleted_objects\":{},\"reclaimable_object_bytes\":{},\"freed_object_bytes\":{},\"abandoned_staging_entries\":{},\"freed_staging_bytes\":{},\"superseded_cache_entries\":{},\"freed_cache_bytes\":{},\"superseded_index_bodies\":{},\"deleted_index_bodies\":{},\"reclaimable_index_bytes\":{},\"freed_index_bytes\":{},\"reclaimable_custody_entries\":{},\"deleted_custody_entries\":{},\"reclaimable_custody_bytes\":{},\"freed_custody_bytes\":{},\"reclaimable_compacted_loose_objects\":{},\"reclaimed_compacted_loose_objects\":{},\"reclaimable_compacted_loose_bytes\":{},\"freed_compacted_loose_bytes\":{},\"total_reclaimable_bytes\":{},\"total_freed_bytes\":{},\"node_closed\":{}}}",
        quote(&report.authority_head.to_string()),
        quote(&head_token(report.authority_head)),
        report.generation,
        report.apply,
        report.retention_root_published,
        report.physical_scan_pages,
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

fn format_keyring_epochs_json(ring: &RaptorKeyRing) -> String {
    let mut out = String::from("[");
    for (idx, (epoch, lifecycle)) in ring.epochs().into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "{{\"epoch\":{},\"lifecycle\":{}}}",
                epoch.get(),
                quote(lifecycle.token())
            ),
        );
    }
    out.push(']');
    out
}

fn run_repair_key_command(action: &str, args: &[String]) -> Result<u8, String> {
    if args.len() == 1 && args[0] == "--help" {
        writeln!(std::io::stdout().lock(), "{REPAIR_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.is_empty() || args[0].is_empty() {
        return Err(REPAIR_USAGE.into());
    }
    let path = PathBuf::from(&args[0]);
    match action {
        "keygen" => {
            if args.len() != 1 {
                return Err("fg repair keygen takes exactly <private-key-file>".into());
            }
            if path.symlink_metadata().is_ok() {
                return Err("refusing to overwrite existing repair key file".into());
            }
            let ring = RaptorKeyRing::generate_random().map_err(|e| e.to_string())?;
            ring.save_private_file(&path).map_err(|e| e.to_string())?;
            let active = ring.active_epoch().map_err(|e| e.to_string())?.get();
            writeln!(
                std::io::stdout().lock(),
                "{{\"schema\":\"frankengit.cli.repair_key.v1\",\"action\":\"keygen\",\"active_epoch\":{active},\"epochs\":{}}}",
                format_keyring_epochs_json(&ring)
            )
            .map_err(|e| e.to_string())?;
            Ok(0)
        }
        "rotate-key" => {
            if args.len() != 1 {
                return Err("fg repair rotate-key takes exactly <private-key-file>".into());
            }
            let mut ring = RaptorKeyRing::load_private_file(&path).map_err(|e| e.to_string())?;
            let next = ring.rotate_random().map_err(|e| e.to_string())?.get();
            ring.save_private_file(&path).map_err(|e| e.to_string())?;
            writeln!(
                std::io::stdout().lock(),
                "{{\"schema\":\"frankengit.cli.repair_key.v1\",\"action\":\"rotate-key\",\"active_epoch\":{next},\"epochs\":{}}}",
                format_keyring_epochs_json(&ring)
            )
            .map_err(|e| e.to_string())?;
            Ok(0)
        }
        "revoke-key" | "erase-key" => {
            if args.len() != 3 || args[1] != "--epoch" {
                return Err(format!(
                    "usage: fg repair {action} <private-key-file> --epoch <N>"
                ));
            }
            let raw_epoch: u32 = args[2]
                .parse()
                .map_err(|_| "invalid --epoch integer".to_owned())?;
            let epoch = fgit_crypto::KeyEpoch::new(raw_epoch)
                .ok_or_else(|| "--epoch must be >= 1".to_owned())?;
            let mut ring = RaptorKeyRing::load_private_file(&path).map_err(|e| e.to_string())?;
            if action == "revoke-key" {
                ring.revoke(epoch).map_err(|e| e.to_string())?;
            } else {
                ring.erase(epoch).map_err(|e| e.to_string())?;
            }
            ring.save_private_file(&path).map_err(|e| e.to_string())?;
            let active_json = ring
                .active_epoch()
                .map_or_else(|_| "null".to_owned(), |e| e.get().to_string());
            writeln!(
                std::io::stdout().lock(),
                "{{\"schema\":\"frankengit.cli.repair_key.v1\",\"action\":{},\"target_epoch\":{},\"active_epoch\":{active_json},\"epochs\":{}}}",
                quote(action),
                epoch.get(),
                format_keyring_epochs_json(&ring)
            )
            .map_err(|e| e.to_string())?;
            Ok(0)
        }
        _ => Err(REPAIR_USAGE.into()),
    }
}

pub fn run_repair(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] || args.is_empty() {
        writeln!(std::io::stdout().lock(), "{REPAIR_USAGE}").map_err(|e| e.to_string())?;
        return Ok(if args == ["--help"] { 0 } else { 2 });
    }
    let protect_mode = match args[0].as_str() {
        "keygen" | "rotate-key" | "revoke-key" | "erase-key" => {
            return run_repair_key_command(&args[0], &args[1..]);
        }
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
    let mut repair_store: Option<PathBuf> = None;
    let mut failure_domain_label: Option<String> = None;
    let mut require_distinct_failure_domain = false;
    let mut require_distinct_device = false;
    let mut key_file: Option<PathBuf> = None;
    let mut segment_profile_mode: Option<RaptorSegmentProfileMode> = None;
    let mut striped_profile = false;
    let mut stripe_k: Option<u16> = None;
    let mut stripe_m: Option<u16> = None;
    let mut domain_stores: Vec<PathBuf> = Vec::new();
    let mut allow_logical_domain_test_only = false;
    let mut migrate_from_unstriped = false;
    let mut no_heal_domains = false;
    let mut allow_oversized_skip = false;
    let mut repair_overhead_per_mille: Option<u16> = None;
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
            "--apply" if protect_mode => {
                return Err("--apply is only valid for fg repair run".into());
            }
            "--apply" if !protect_mode => {
                if apply {
                    return Err("duplicate --apply".into());
                }
                apply = true;
            }
            "--require-distinct-failure-domain" => {
                if require_distinct_failure_domain {
                    return Err("duplicate --require-distinct-failure-domain".into());
                }
                require_distinct_failure_domain = true;
            }
            "--require-distinct-device" => {
                if require_distinct_device {
                    return Err("duplicate --require-distinct-device".into());
                }
                require_distinct_device = true;
            }
            "--allow-logical-domain-test-only" => {
                if allow_logical_domain_test_only {
                    return Err("duplicate --allow-logical-domain-test-only".into());
                }
                allow_logical_domain_test_only = true;
            }
            "--migrate-from-unstriped" if protect_mode => {
                if migrate_from_unstriped {
                    return Err("duplicate --migrate-from-unstriped".into());
                }
                migrate_from_unstriped = true;
            }
            "--no-heal-domains" if !protect_mode => {
                if no_heal_domains {
                    return Err("duplicate --no-heal-domains".into());
                }
                no_heal_domains = true;
            }
            "--allow-oversized-skip" if protect_mode => {
                if allow_oversized_skip {
                    return Err("duplicate --allow-oversized-skip".into());
                }
                allow_oversized_skip = true;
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
                    "--repair-store" => {
                        if value.is_empty() {
                            return Err("--repair-store must not be empty".into());
                        }
                        set_once(&mut repair_store, PathBuf::from(value), flag)?;
                    }
                    "--failure-domain" => {
                        if value.is_empty() {
                            return Err("--failure-domain must not be empty".into());
                        }
                        set_once(&mut failure_domain_label, value.clone(), flag)?;
                    }
                    "--key-file" => {
                        if value.is_empty() {
                            return Err("--key-file must not be empty".into());
                        }
                        set_once(&mut key_file, PathBuf::from(value), flag)?;
                    }
                    "--profile" => match value.as_str() {
                        "striped-v2" => {
                            if striped_profile || segment_profile_mode.is_some() {
                                return Err("duplicate --profile".into());
                            }
                            striped_profile = true;
                        }
                        "multi-tier" if protect_mode => {
                            if striped_profile {
                                return Err("duplicate --profile".into());
                            }
                            set_once(
                                &mut segment_profile_mode,
                                RaptorSegmentProfileMode::MultiTier,
                                flag,
                            )?;
                        }
                        "microsegment" if protect_mode => {
                            if striped_profile {
                                return Err("duplicate --profile".into());
                            }
                            set_once(
                                &mut segment_profile_mode,
                                RaptorSegmentProfileMode::MicrosegmentOnly,
                                flag,
                            )?;
                        }
                        _ => {
                            return Err(if protect_mode {
                                "--profile must be multi-tier, microsegment, or striped-v2".into()
                            } else {
                                "--profile on fg repair run must be striped-v2".into()
                            });
                        }
                    },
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
                    "--domain-store" => {
                        if value.is_empty() {
                            return Err("--domain-store must not be empty".into());
                        }
                        domain_stores.push(PathBuf::from(value));
                    }
                    "--repair-overhead-per-mille" if protect_mode => {
                        let parsed: u16 = value.parse().map_err(|_| {
                            "invalid --repair-overhead-per-mille integer".to_owned()
                        })?;
                        if !(50..=500).contains(&parsed) {
                            return Err("--repair-overhead-per-mille must be in 50..=500".into());
                        }
                        set_once(&mut repair_overhead_per_mille, parsed, flag)?;
                    }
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
    let effective_striped = if protect_mode {
        // `fg repair protect` defaults to `striped-v2` whenever no legacy
        // unstriped profile (`--profile multi-tier|microsegment`) was chosen.
        striped_profile || segment_profile_mode.is_none()
    } else {
        striped_profile
    };
    if effective_striped {
        if repair_store.is_some()
            || failure_domain_label.is_some()
            || require_distinct_failure_domain
            || require_distinct_device
            || repair_overhead_per_mille.is_some()
            || allow_oversized_skip
            || max_targets.is_some()
            || max_pages.is_some()
            || cursor.is_some()
            || drop_source_symbols.is_some()
        {
            return Err(if striped_profile {
                "unstriped repair flags cannot be combined with --profile striped-v2".into()
            } else {
                "fg repair protect defaults to striped-v2 (1.413x overhead, full large-object support across k+m failure domains); legacy unstriped flags require explicitly passing --profile multi-tier or --profile microsegment".into()
            });
        }
        let geometry = StripeGeometry::new(stripe_k.unwrap_or(6), stripe_m.unwrap_or(2))
            .map_err(|e| e.to_string())?;
        if domain_stores.len() != usize::from(geometry.total_shards()) {
            let required = geometry.total_shards();
            return Err(if striped_profile {
                format!(
                    "--profile striped-v2 requires exactly {required} --domain-store directories (k={} + m={}), got {}",
                    geometry.k,
                    geometry.m,
                    domain_stores.len()
                )
            } else {
                format!(
                    "fg repair protect defaults to striped-v2, which requires {required} separate --domain-store failure domains (k={} + m={}), got {}; refusing to claim protection with fewer failure domains (supply {required} --domain-store directories, or opt into legacy unstriped custody explicitly with --profile multi-tier or --profile microsegment)",
                    geometry.k,
                    geometry.m,
                    domain_stores.len()
                )
            });
        }
        let format = format.unwrap_or(GitHashAlgorithm::Sha1);
        let node = open_service_node(storage, tenant, repository, format)?;
        let request = fgit_cli::command_request_context(&node);
        if protect_mode {
            let result = node.runtime().block_on(node.protect_raptorq_striped_in(
                &request,
                StripedProtectOptions {
                    expected_head,
                    domain_stores,
                    geometry,
                    allow_logical_domain_test_only,
                    key_file,
                    key_ring: None,
                    migrate_from_unstriped,
                },
            ));
            let close = node.shutdown().err().map(|e| e.to_string());
            let report = result.map_err(|e| e.to_string())?;
            let non_claim_json = report.non_claim.map_or_else(|| "null".to_owned(), quote);
            let line = format!(
                "{{\"schema\":\"frankengit.cli.repair_protect_striped.v1\",\"authority_head\":{},\"snapshot_token\":{},\"durable_class\":{},\"coding_profile\":{},\"stripe_k\":{},\"stripe_m\":{},\"domain_count\":{},\"key_epoch\":{},\"all_distinct_devices\":{},\"non_claim\":{non_claim_json},\"objects_in_closure\":{},\"objects_protected\":{},\"chunked_large_objects_protected\":{},\"chunks_created\":{},\"raw_object_bytes\":{},\"total_striped_shard_bytes\":{},\"total_manifest_bytes\":{},\"total_striped_stored_bytes\":{},\"total_storage_amplification_per_mille\":{},\"migration_activated\":{},\"legacy_unstriped_retained\":{},\"node_closed\":{}}}",
                quote(&report.authority_head.to_string()),
                quote(&head_token(report.authority_head)),
                quote(report.durable_class),
                quote(report.coding_profile),
                report.stripe_k,
                report.stripe_m,
                report.domain_count,
                report.key_epoch,
                report.all_distinct_devices,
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
            return Ok(0);
        }

        let result = node.runtime().block_on(node.repair_raptorq_striped_in(
            &request,
            StripedRepairOptions {
                apply,
                expected_head,
                domain_stores,
                geometry,
                allow_logical_domain_test_only,
                heal_missing_domains: !no_heal_domains,
                key_file,
                key_ring: None,
            },
        ));
        let close = node.shutdown().err().map(|e| e.to_string());
        let report = result.map_err(|e| e.to_string())?;
        let non_claim_json = report.non_claim.map_or_else(|| "null".to_owned(), quote);
        let epochs_json = format!(
            "[{}]",
            report
                .key_epochs_verified
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        let line = format!(
            "{{\"schema\":\"frankengit.cli.repair_run_striped.v1\",\"authority_head\":{},\"snapshot_token\":{},\"generation\":{},\"apply\":{},\"durable_class\":{},\"coding_profile\":{},\"stripe_k\":{},\"stripe_m\":{},\"all_distinct_devices\":{},\"non_claim\":{non_claim_json},\"key_epochs_verified\":{epochs_json},\"objects_checked\":{},\"objects_missing_or_corrupt\":{},\"objects_repaired\":{},\"chunked_large_objects_repaired\":{},\"domain_shards_healed\":{},\"dry_run_repairable_objects\":{},\"repairs_refused\":{},\"surviving_domains_min\":{},\"node_closed\":{}}}",
            quote(&report.authority_head.to_string()),
            quote(&head_token(report.authority_head)),
            report.generation,
            report.apply,
            quote(report.durable_class),
            quote(report.coding_profile),
            report.stripe_k,
            report.stripe_m,
            report.all_distinct_devices,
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
        let unresolved = report.objects_missing_or_corrupt > report.objects_repaired
            || report.repairs_refused > 0;
        return Ok(if unresolved { 3 } else { 0 });
    }
    if stripe_k.is_some()
        || stripe_m.is_some()
        || !domain_stores.is_empty()
        || allow_logical_domain_test_only
        || migrate_from_unstriped
        || no_heal_domains
    {
        return Err(
            "--stripe-k, --stripe-m, --domain-store, --allow-logical-domain-test-only, --migrate-from-unstriped, and --no-heal-domains require --profile striped-v2"
                .into(),
        );
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);

    if protect_mode {
        let mut protect_opts = RaptorProtectOptions {
            expected_head,
            repair_store,
            failure_domain_label,
            require_distinct_failure_domain,
            require_distinct_device,
            key_file,
            segment_profile_mode: segment_profile_mode
                .unwrap_or(RaptorSegmentProfileMode::MultiTier),
            ..RaptorProtectOptions::default()
        };
        if let Some(overhead) = repair_overhead_per_mille {
            protect_opts.repair_overhead_per_mille = overhead;
        }
        let result = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(&request, protect_opts));
        let close = node.shutdown().err().map(|e| e.to_string());
        let report = result.map_err(|e| e.to_string())?;
        let protection_complete = report.objects_oversized_skipped == 0;
        let line = format!(
            "{{\"schema\":\"frankengit.cli.repair_protect.v1\",\"authority_head\":{},\"snapshot_token\":{},\"durable_class\":{},\"coding_profile\":{},\"key_epoch\":{},\"failure_domain\":{},\"distinct_failure_domain_path\":{},\"distinct_failure_domain_device\":{},\"same_device_warning\":{},\"objects_in_closure\":{},\"objects_protected\":{},\"objects_oversized_skipped\":{},\"protection_complete\":{},\"oversized_skip_allowed\":{},\"microsegments_created\":{},\"tier0_microsegments_created\":{},\"tier1_medium_segments_created\":{},\"tier2_large_segments_created\":{},\"raw_object_bytes\":{},\"microsegment_bytes\":{},\"raptorq_symbol_bytes\":{},\"persisted_bundle_bytes\":{},\"triple_replica_bytes\":{},\"coding_amplification_per_mille\":{},\"total_storage_amplification_per_mille\":{},\"coding_beats_triple_replica\":{},\"node_closed\":{}}}",
            quote(&report.authority_head.to_string()),
            quote(&head_token(report.authority_head)),
            quote(report.durable_class),
            quote(report.coding_profile),
            report.key_epoch,
            quote(&report.failure_domain),
            report.failure_domain_isolation.distinct_path,
            report.failure_domain_isolation.distinct_device,
            report.failure_domain_isolation.same_device_warning,
            report.objects_in_closure,
            report.objects_protected,
            report.objects_oversized_skipped,
            protection_complete,
            allow_oversized_skip,
            report.microsegments_created,
            report.tier0_microsegments_created,
            report.tier1_medium_segments_created,
            report.tier2_large_segments_created,
            report.raw_object_bytes,
            report.microsegment_bytes,
            report.raptorq_symbol_bytes,
            report.persisted_bundle_bytes,
            report.triple_replica_bytes,
            report.coding_amplification_per_mille,
            report.total_storage_amplification_per_mille,
            report.coding_beats_triple_replica,
            close.is_none(),
        );
        if !protection_complete {
            let _ = writeln!(
                std::io::stderr().lock(),
                "warning: fg repair protect skipped {} object(s) exceeding the 4.125 MiB legacy unstriped RaptorQ segment ceiling; primary loss of those objects will NOT be recoverable from external custody (use default striped-v2 across k+m failure domains for full large-object protection, or pass --allow-oversized-skip to accept incomplete protection)",
                report.objects_oversized_skipped
            );
        }
        writeln!(std::io::stdout().lock(), "{line}").map_err(|e| e.to_string())?;
        if let Some(error) = close {
            return Err(error);
        }
        return Ok(legacy_protect_exit_code(
            report.objects_oversized_skipped,
            allow_oversized_skip,
        ));
    }

    let options = NodeRepairOptions {
        apply,
        expected_head,
        repair_store,
        failure_domain_label,
        require_distinct_failure_domain,
        require_distinct_device,
        key_file,
        key_ring: None,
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
    let epochs_json = format!(
        "[{}]",
        report
            .key_epochs_verified
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    let line = format!(
        "{{\"schema\":\"frankengit.cli.repair_run.v1\",\"authority_head\":{},\"snapshot_token\":{},\"generation\":{},\"apply\":{},\"failure_domain\":{},\"distinct_failure_domain_path\":{},\"distinct_failure_domain_device\":{},\"same_device_warning\":{},\"key_epochs_verified\":{epochs_json},\"targets_loaded\":{},\"inventory_digest\":{},\"skipped_before_cursor\":{},\"remaining_targets\":{},\"inventory_complete\":{},\"next_cursor\":{},\"inventory_entries\":{},\"inventory_metadata_bytes\":{},\"peak_loaded_targets\":{},\"peak_loaded_bundle_bytes\":{},\"peak_loaded_target_bytes\":{},\"scrub_pages\":{},\"checked_targets\":{},\"suspect_targets\":{},\"repairs_published\":{},\"repairs_refused\":{},\"repairs_deferred\":{},\"objects_repaired\":{},\"dry_run_repairable_targets\":{},\"node_closed\":{}}}",
        quote(&report.authority_head.to_string()),
        quote(&head_token(report.authority_head)),
        report.generation,
        report.apply,
        quote(&report.failure_domain),
        report.failure_domain_isolation.distinct_path,
        report.failure_domain_isolation.distinct_device,
        report.failure_domain_isolation.same_device_warning,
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

const fn legacy_protect_exit_code(
    objects_oversized_skipped: usize,
    allow_oversized_skip: bool,
) -> u8 {
    if objects_oversized_skipped > 0 && !allow_oversized_skip {
        5
    } else {
        0
    }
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
        quote(&head_token(
            report.successor_head.unwrap_or(report.authority_head)
        )),
        quote(&report.generation_id.to_string()),
        report.apply,
        report.publication.published,
        report.publication.durable,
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fg-maint-unit-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn repair_key_lifecycle_commands_enforce_private_custody_and_refusals() {
        let dir = temp_dir("key-cli");
        let key_path = dir.join("operator.key");
        let key_str = key_path.to_str().expect("utf8");

        assert_eq!(run_repair(&s(&["keygen", key_str])).expect("keygen"), 0);
        assert_eq!(
            std::fs::symlink_metadata(&key_path).unwrap().mode() & 0o777,
            0o600
        );
        assert!(run_repair(&s(&["keygen", key_str])).is_err());

        // Dangling symlink must also be refused by keygen.
        let dangling = dir.join("dangling.key");
        std::os::unix::fs::symlink(dir.join("missing-target"), &dangling).expect("symlink");
        assert!(run_repair(&s(&["keygen", dangling.to_str().unwrap()])).is_err());

        assert_eq!(
            run_repair(&s(&["rotate-key", key_str])).expect("rotate-key"),
            0
        );
        assert!(run_repair(&s(&["revoke-key", key_str, "--epoch", "0"])).is_err());
        assert!(run_repair(&s(&["revoke-key", key_str, "--epoch", "99"])).is_err());
        assert_eq!(
            run_repair(&s(&["revoke-key", key_str, "--epoch", "1"])).expect("revoke-key"),
            0
        );
        assert_eq!(
            run_repair(&s(&["erase-key", key_str, "--epoch", "1"])).expect("erase-key"),
            0
        );
        let ring = RaptorKeyRing::load_private_file(&key_path).expect("reload ring");
        assert_eq!(ring.active_epoch().unwrap().get(), 2);
        assert!(
            std::fs::read_to_string(&key_path)
                .unwrap()
                .contains("epoch 1 erased -")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repair_flag_validation_rejects_invalid_profile_overhead_and_protect_apply() {
        let base = [
            "protect",
            "/tmp/unused",
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
            "--trusted-local",
        ];
        let mut with_apply = s(&base);
        with_apply.push("--apply".to_owned());
        assert!(run_repair(&with_apply).is_err());

        let mut bad_profile = s(&base);
        bad_profile.extend(s(&["--profile", "unknown"]));
        assert!(run_repair(&bad_profile).is_err());

        let mut bad_overhead = s(&base);
        bad_overhead.extend(s(&["--repair-overhead-per-mille", "10"]));
        assert!(run_repair(&bad_overhead).is_err());

        // Plain `fg repair protect` defaults to striped-v2 and refuses with
        // fewer than k+m (8) failure domains instead of silently claiming
        // legacy protection.
        let plain_err =
            run_repair(&s(&base)).expect_err("plain protect must refuse without 8 domains");
        assert!(
            plain_err.contains("striped-v2") && plain_err.contains("8 separate --domain-store"),
            "unexpected plain protect refusal: {plain_err}"
        );

        // Fewer than k+m domains under default striped-v2 refuses and explains.
        let mut seven_domains = s(&base);
        for i in 0..7 {
            seven_domains.extend(s(&["--domain-store", &format!("/tmp/d{i}")]));
        }
        let seven_err = run_repair(&seven_domains).expect_err("7 domains must refuse for k=6,m=2");
        assert!(seven_err.contains("got 7") && seven_err.contains("striped-v2"));

        // Legacy unstriped flags without explicit `--profile multi-tier|microsegment`
        // refuse rather than silently falling back from striped-v2.
        let mut implicit_legacy = s(&base);
        implicit_legacy.extend(s(&["--repair-store", "/tmp/ext"]));
        let legacy_err = run_repair(&implicit_legacy)
            .expect_err("unstriped flags without --profile must refuse");
        assert!(
            legacy_err.contains("--profile multi-tier")
                && legacy_err.contains("--profile microsegment"),
            "unexpected implicit legacy refusal: {legacy_err}"
        );

        // Striped-v2 flags on explicit `--profile multi-tier` are refused.
        let mut stray_striped = s(&base);
        stray_striped.extend(s(&["--profile", "multi-tier", "--stripe-k", "6"]));
        assert!(run_repair(&stray_striped).is_err());

        // Mixing unstriped --repair-store or --allow-oversized-skip with striped-v2 is refused.
        let mut mixed = s(&base);
        mixed.extend(s(&[
            "--profile",
            "striped-v2",
            "--repair-store",
            "/tmp/ext",
        ]));
        assert!(run_repair(&mixed).is_err());

        let mut striped_skip = s(&base);
        striped_skip.extend(s(&["--profile", "striped-v2", "--allow-oversized-skip"]));
        assert!(run_repair(&striped_skip).is_err());

        // Striped-v2 requires exactly k + m --domain-store flags.
        let mut too_few_domains = s(&base);
        too_few_domains.extend(s(&[
            "--profile",
            "striped-v2",
            "--stripe-k",
            "6",
            "--stripe-m",
            "2",
            "--domain-store",
            "/tmp/d0",
        ]));
        assert!(run_repair(&too_few_domains).is_err());

        // Skipping any object under legacy unstriped protection exits non-zero (5)
        // unless `--allow-oversized-skip` is explicitly set.
        assert_eq!(legacy_protect_exit_code(0, false), 0);
        assert_eq!(legacy_protect_exit_code(0, true), 0);
        assert_eq!(legacy_protect_exit_code(1, false), 5);
        assert_eq!(legacy_protect_exit_code(3, true), 0);
    }
}
