#![forbid(unsafe_code)]
//! CLI surface for opt-in cross-repository object deduplication (Plan §12.5).
//!
//! Subcommands:
//! - `fg dedup attach <pool-root> --storage-root <dir> --tenant <hex> --repository <hex> --policy tenant-scoped|explicit-shared-pool [--pool-id <slug>] [--allowed-tenant <hex>...] --encryption-domain <slug> [--object-format sha1|sha256]`
//! - `fg dedup detach <pool-root> --tenant <hex> --repository <hex> (--storage-root <dir> [--object-format sha1|sha256] | --incarnation <hex>)`
//! - `fg dedup sync <pool-root> --storage-root <dir> --tenant <hex> --repository <hex> [--object-format sha1|sha256]`
//! - `fg dedup gc <pool-root> [--member <storage_root>:<tenant>:<repository>[:sha1|sha256]...] [--apply]`
//! - `fg dedup status <pool-root>`
//! - `fg dedup verify <pool-root>`
//! - `fg dedup admit-probe <pool-root> --storage-root <dir> --tenant <hex> --repository <hex> --kind blob|tree|commit|tag --payload-file <path> --declared-oid <hex> [--object-format sha1|sha256]`

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use fgit_node::storage_maintenance::{
    NodeDedupGcMemberSpec, inspect_dedup_pool_status, run_dedup_pool_gc, verify_dedup_pool,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_object_fabric::{
    CrossRepoDedupPool, DedupPoolPolicy, EncryptionDomainId, ObjectKind, PoolId, PoolMemberKey,
    SegmentLimits,
};
use fgit_schema::json::{Value, number, object, text};
use fgit_types::{GitHashAlgorithm, RepositoryId, RepositoryIncarnationId, TenantId};

use super::publication_support::{parse_oid, set_once};

const USAGE: &str =
    "usage: fg dedup <attach|detach|sync|gc|status|verify|admit-probe> <pool-root> [options]";

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("{USAGE}");
        return Ok(0);
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    match sub {
        "attach" => run_attach(rest),
        "detach" => run_detach(rest),
        "sync" => run_sync(rest),
        "gc" => run_gc(rest),
        "status" => run_status(rest),
        "verify" => run_verify(rest),
        "admit-probe" => run_admit_probe(rest),
        other => Err(format!("unknown fg dedup subcommand: {other}\n{USAGE}")),
    }
}

fn parse_format(raw: &str) -> Result<GitHashAlgorithm, String> {
    match raw {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        other => Err(format!("unsupported --object-format: {other}")),
    }
}

const fn format_name(alg: GitHashAlgorithm) -> &'static str {
    match alg {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn emit_json(value: Value) -> Result<u8, String> {
    let encoded = value
        .encode(1024 * 1024)
        .map_err(|err| format!("failed to encode dedup JSON receipt: {err}"))?;
    println!("{encoded}");
    Ok(0)
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    let Some(val) = args.get(*idx) else {
        return Err(format!("missing value for {flag}"));
    };
    *idx += 1;
    Ok(val.as_str())
}

fn open_node(
    storage_root: PathBuf,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    object_format: Option<GitHashAlgorithm>,
) -> Result<OneNode, String> {
    let mut config = NodeConfig::new(storage_root, tenant_id, repository_id);
    if let Some(format) = object_format {
        config = config.with_object_format(format);
    }
    let mut node = OneNode::open_existing(config).map_err(|err| err.to_string())?;
    if let Err(err) = node.bring_into_service_at_current_head() {
        let _ = node.shutdown();
        return Err(err.to_string());
    }
    Ok(node)
}

fn run_attach(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("fg dedup attach requires <pool-root>".to_owned());
    }
    let pool_root = PathBuf::from(&args[0]);
    let mut storage_root: Option<PathBuf> = None;
    let mut tenant: Option<TenantId> = None;
    let mut repository: Option<RepositoryId> = None;
    let mut policy_kind: Option<String> = None;
    let mut policy_tenant: Option<TenantId> = None;
    let mut pool_id: Option<PoolId> = None;
    let mut allowed_tenants: BTreeSet<TenantId> = BTreeSet::new();
    let mut encryption_domain: Option<EncryptionDomainId> = None;
    let mut format: Option<GitHashAlgorithm> = None;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--storage-root" => {
                set_once(
                    &mut storage_root,
                    PathBuf::from(next_arg(args, &mut i, flag)?),
                    flag,
                )?;
            }
            "--tenant" => {
                let id = TenantId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut tenant, id, flag)?;
            }
            "--policy-tenant" => {
                let id = TenantId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut policy_tenant, id, flag)?;
            }
            "--repository" => {
                let id = RepositoryId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut repository, id, flag)?;
            }
            "--policy" => {
                set_once(
                    &mut policy_kind,
                    next_arg(args, &mut i, flag)?.to_owned(),
                    flag,
                )?;
            }
            "--pool-id" => {
                let parsed =
                    PoolId::parse(next_arg(args, &mut i, flag)?).map_err(|err| err.to_string())?;
                set_once(&mut pool_id, parsed, flag)?;
            }
            "--allowed-tenant" => {
                let id = TenantId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                allowed_tenants.insert(id);
            }
            "--encryption-domain" => {
                let parsed = EncryptionDomainId::parse(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut encryption_domain, parsed, flag)?;
            }
            "--object-format" => {
                set_once(
                    &mut format,
                    parse_format(next_arg(args, &mut i, flag)?)?,
                    flag,
                )?;
            }
            "--json" => {}
            other => return Err(format!("unknown flag for fg dedup attach: {other}")),
        }
    }

    let storage_root = storage_root.ok_or("missing --storage-root")?;
    let tenant_id = tenant.ok_or("missing --tenant")?;
    let repository_id = repository.ok_or("missing --repository")?;
    let enc = encryption_domain.ok_or("missing --encryption-domain")?;
    let policy_str = policy_kind.as_deref().unwrap_or("disabled");
    let policy = match policy_str {
        "disabled" => DedupPoolPolicy::Disabled,
        "tenant-scoped" => DedupPoolPolicy::TenantScoped {
            tenant_id: policy_tenant.unwrap_or(tenant_id),
            encryption_domain: enc.clone(),
        },
        "explicit-shared-pool" => {
            let pid = pool_id.ok_or("--policy explicit-shared-pool requires --pool-id")?;
            DedupPoolPolicy::ExplicitSharedPool {
                pool_id: pid,
                allowed_tenants,
                encryption_domain: enc.clone(),
            }
        }
        other => return Err(format!("unsupported --policy: {other}")),
    };

    let mut node = open_node(storage_root, tenant_id, repository_id, format)?;
    let res = node.attach_to_dedup_pool(pool_root, policy, enc);
    let shutdown_res = node.shutdown();
    let report = res.map_err(|err| err.to_string())?;
    shutdown_res.map_err(|err| err.to_string())?;

    emit_json(object([
        ("type", text("dedup_attach")),
        ("schema_version", number(1)),
        (
            "pool_root",
            text(report.pool_root.to_string_lossy().as_ref()),
        ),
        ("policy_kind", text(report.policy_kind)),
        ("object_format", text(format_name(report.hash_algorithm))),
        ("encryption_domain", text(report.encryption_domain.as_str())),
        ("tenant_id", text(report.member.tenant_id.to_string())),
        (
            "repository_id",
            text(report.member.repository_id.to_string()),
        ),
        (
            "repository_incarnation_id",
            text(report.member.repository_incarnation_id.to_string()),
        ),
        ("pool_namespace_hex", text(report.pool_namespace_hex)),
    ]))
}

fn run_detach(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("fg dedup detach requires <pool-root>".to_owned());
    }
    let pool_root = PathBuf::from(&args[0]);
    let mut storage_root: Option<PathBuf> = None;
    let mut tenant: Option<TenantId> = None;
    let mut repository: Option<RepositoryId> = None;
    let mut incarnation: Option<RepositoryIncarnationId> = None;
    let mut format: Option<GitHashAlgorithm> = None;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--storage-root" => {
                set_once(
                    &mut storage_root,
                    PathBuf::from(next_arg(args, &mut i, flag)?),
                    flag,
                )?;
            }
            "--tenant" => {
                let id = TenantId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut tenant, id, flag)?;
            }
            "--repository" => {
                let id = RepositoryId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut repository, id, flag)?;
            }
            "--incarnation" => {
                let id = RepositoryIncarnationId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut incarnation, id, flag)?;
            }
            "--object-format" => {
                set_once(
                    &mut format,
                    parse_format(next_arg(args, &mut i, flag)?)?,
                    flag,
                )?;
            }
            "--json" => {}
            other => return Err(format!("unknown flag for fg dedup detach: {other}")),
        }
    }

    let tenant_id = tenant.ok_or("missing --tenant")?;
    let repository_id = repository.ok_or("missing --repository")?;
    let (detached, inc_id) = if let Some(storage_root) = storage_root {
        let mut node = open_node(storage_root, tenant_id, repository_id, format)?;
        let inc = node.repository_incarnation_id();
        let res = node.detach_from_dedup_pool(pool_root.clone());
        let shutdown_res = node.shutdown();
        let existed = res.map_err(|err| err.to_string())?;
        shutdown_res.map_err(|err| err.to_string())?;
        (existed, inc)
    } else {
        let inc = incarnation.ok_or("fg dedup detach requires --storage-root or --incarnation")?;
        let mut pool = CrossRepoDedupPool::open_existing(
            pool_root.clone(),
            64 * 1024 * 1024,
            SegmentLimits::default(),
        )
        .map_err(|err| err.to_string())?;
        let existed = pool
            .detach_member(&PoolMemberKey {
                tenant_id,
                repository_id,
                repository_incarnation_id: inc,
            })
            .map_err(|err| err.to_string())?;
        (existed, inc)
    };

    emit_json(object([
        ("type", text("dedup_detach")),
        ("schema_version", number(1)),
        ("pool_root", text(pool_root.to_string_lossy().as_ref())),
        ("tenant_id", text(tenant_id.to_string())),
        ("repository_id", text(repository_id.to_string())),
        ("repository_incarnation_id", text(inc_id.to_string())),
        ("detached", Value::Bool(detached)),
    ]))
}

fn run_sync(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("fg dedup sync requires <pool-root>".to_owned());
    }
    let pool_root = PathBuf::from(&args[0]);
    let mut storage_root: Option<PathBuf> = None;
    let mut tenant: Option<TenantId> = None;
    let mut repository: Option<RepositoryId> = None;
    let mut format: Option<GitHashAlgorithm> = None;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--storage-root" => {
                set_once(
                    &mut storage_root,
                    PathBuf::from(next_arg(args, &mut i, flag)?),
                    flag,
                )?;
            }
            "--tenant" => {
                let id = TenantId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut tenant, id, flag)?;
            }
            "--repository" => {
                let id = RepositoryId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut repository, id, flag)?;
            }
            "--object-format" => {
                set_once(
                    &mut format,
                    parse_format(next_arg(args, &mut i, flag)?)?,
                    flag,
                )?;
            }
            "--json" => {}
            other => return Err(format!("unknown flag for fg dedup sync: {other}")),
        }
    }

    let storage_root = storage_root.ok_or("missing --storage-root")?;
    let tenant_id = tenant.ok_or("missing --tenant")?;
    let repository_id = repository.ok_or("missing --repository")?;

    let node = open_node(storage_root, tenant_id, repository_id, format)?;
    let sync_res = node.runtime().block_on(async {
        let req = fgit_cli::command_request_context(&node);
        let mut live = || true;
        node.sync_objects_to_dedup_pool_in(&req, pool_root.clone(), &mut live)
            .await
    });
    let shutdown_res = node.shutdown();
    let report = sync_res.map_err(|err| err.to_string())?;
    shutdown_res.map_err(|err| err.to_string())?;

    emit_json(object([
        ("type", text("dedup_sync")),
        ("schema_version", number(1)),
        ("pool_root", text(pool_root.to_string_lossy().as_ref())),
        ("object_format", text(format_name(report.hash_algorithm))),
        ("generation", number(report.generation)),
        ("admitted_objects", number(report.admitted_objects as u64)),
        (
            "removed_loose_objects",
            number(report.removed_loose_objects as u64),
        ),
        (
            "removed_batch_segments",
            number(report.removed_batch_segments as u64),
        ),
        (
            "reclaimed_local_bytes",
            number(report.reclaimed_local_bytes),
        ),
        (
            "pool_physical_objects",
            number(report.pool_physical_objects as u64),
        ),
        ("pool_physical_bytes", number(report.pool_physical_bytes)),
    ]))
}

fn parse_member_spec(raw: &str) -> Result<NodeDedupGcMemberSpec, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err(format!(
            "invalid --member {raw}; expected <storage_root>:<tenant_hex>:<repository_hex>[:sha1|sha256]"
        ));
    }
    let storage_root = PathBuf::from(parts[0]);
    let tenant_id = TenantId::from_hex(parts[1]).map_err(|err| err.to_string())?;
    let repository_id = RepositoryId::from_hex(parts[2]).map_err(|err| err.to_string())?;
    let object_format = if parts.len() == 4 {
        Some(parse_format(parts[3])?)
    } else {
        None
    };
    Ok(NodeDedupGcMemberSpec {
        storage_root,
        tenant_id,
        repository_id,
        object_format,
    })
}

fn run_gc(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("fg dedup gc requires <pool-root>".to_owned());
    }
    let pool_root = PathBuf::from(&args[0]);
    let mut members: Vec<NodeDedupGcMemberSpec> = Vec::new();
    let mut apply = false;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--member" => {
                members.push(parse_member_spec(next_arg(args, &mut i, flag)?)?);
            }
            "--apply" => apply = true,
            "--json" => {}
            other => return Err(format!("unknown flag for fg dedup gc: {other}")),
        }
    }

    let mut live = || true;
    let report = run_dedup_pool_gc(pool_root.clone(), &members, apply, &mut live)
        .map_err(|err| err.to_string())?;

    emit_json(object([
        ("type", text("dedup_gc")),
        ("schema_version", number(1)),
        ("pool_root", text(pool_root.to_string_lossy().as_ref())),
        ("apply", Value::Bool(report.apply)),
        ("active_members", number(report.active_members as u64)),
        ("retained_objects", number(report.retained_objects as u64)),
        (
            "unreferenced_objects",
            number(report.unreferenced_objects as u64),
        ),
        ("deleted_objects", number(report.deleted_objects as u64)),
        ("reclaimable_bytes", number(report.reclaimable_bytes)),
        ("freed_bytes", number(report.freed_bytes)),
        ("remaining_objects", number(report.remaining_objects as u64)),
        ("remaining_bytes", number(report.remaining_bytes)),
        (
            "swept_staging_files",
            number(report.swept_staging_files as u64),
        ),
        (
            "retention_root_digest",
            text(hex_bytes(&report.retention_root_digest)),
        ),
    ]))
}

fn run_status(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("fg dedup status requires <pool-root>".to_owned());
    }
    let pool_root = PathBuf::from(&args[0]);
    let snap = inspect_dedup_pool_status(pool_root.clone()).map_err(|err| err.to_string())?;
    let members_json: Vec<Value> = snap
        .active_members
        .iter()
        .map(|m| {
            object([
                ("tenant_id", text(m.tenant_id.to_string())),
                ("repository_id", text(m.repository_id.to_string())),
                (
                    "repository_incarnation_id",
                    text(m.repository_incarnation_id.to_string()),
                ),
            ])
        })
        .collect();
    emit_json(object([
        ("type", text("dedup_status")),
        ("schema_version", number(1)),
        ("pool_root", text(pool_root.to_string_lossy().as_ref())),
        ("policy_kind", text(snap.policy.kind_name())),
        ("object_format", text(format_name(snap.hash_algorithm))),
        ("encryption_domain", text(snap.encryption_domain.as_str())),
        ("pool_namespace_hex", text(snap.pool_namespace_hex)),
        (
            "active_member_count",
            number(snap.active_members.len() as u64),
        ),
        ("active_members", Value::Array(members_json)),
        ("physical_objects", number(snap.physical_objects as u64)),
        ("physical_bytes", number(snap.physical_bytes)),
    ]))
}

fn run_verify(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("fg dedup verify requires <pool-root>".to_owned());
    }
    let pool_root = PathBuf::from(&args[0]);
    let mut live = || true;
    let report = verify_dedup_pool(pool_root.clone(), &mut live).map_err(|err| err.to_string())?;
    emit_json(object([
        ("type", text("dedup_verify")),
        ("schema_version", number(1)),
        ("pool_root", text(pool_root.to_string_lossy().as_ref())),
        ("object_format", text(format_name(report.hash_algorithm))),
        ("active_members", number(report.active_members as u64)),
        ("verified_objects", number(report.verified_objects as u64)),
        ("verified_bytes", number(report.verified_bytes)),
    ]))
}

fn run_admit_probe(args: &[String]) -> Result<u8, String> {
    if args.is_empty() {
        return Err("fg dedup admit-probe requires <pool-root>".to_owned());
    }
    let pool_root = PathBuf::from(&args[0]);
    let mut storage_root: Option<PathBuf> = None;
    let mut tenant: Option<TenantId> = None;
    let mut repository: Option<RepositoryId> = None;
    let mut kind_str: Option<String> = None;
    let mut payload_file: Option<PathBuf> = None;
    let mut declared_oid: Option<fgit_types::GitOid> = None;
    let mut format: Option<GitHashAlgorithm> = None;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        match flag {
            "--storage-root" => {
                set_once(
                    &mut storage_root,
                    PathBuf::from(next_arg(args, &mut i, flag)?),
                    flag,
                )?;
            }
            "--tenant" => {
                let id = TenantId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut tenant, id, flag)?;
            }
            "--repository" => {
                let id = RepositoryId::from_hex(next_arg(args, &mut i, flag)?)
                    .map_err(|err| err.to_string())?;
                set_once(&mut repository, id, flag)?;
            }
            "--kind" => {
                set_once(
                    &mut kind_str,
                    next_arg(args, &mut i, flag)?.to_owned(),
                    flag,
                )?;
            }
            "--payload-file" => {
                set_once(
                    &mut payload_file,
                    PathBuf::from(next_arg(args, &mut i, flag)?),
                    flag,
                )?;
            }
            "--declared-oid" => {
                set_once(
                    &mut declared_oid,
                    parse_oid(next_arg(args, &mut i, flag)?)?,
                    flag,
                )?;
            }
            "--object-format" => {
                set_once(
                    &mut format,
                    parse_format(next_arg(args, &mut i, flag)?)?,
                    flag,
                )?;
            }
            "--json" => {}
            other => return Err(format!("unknown flag for fg dedup admit-probe: {other}")),
        }
    }

    let storage_root = storage_root.ok_or("missing --storage-root")?;
    let tenant_id = tenant.ok_or("missing --tenant")?;
    let repository_id = repository.ok_or("missing --repository")?;
    let payload_file = payload_file.ok_or("missing --payload-file")?;
    let declared_oid = declared_oid.ok_or("missing --declared-oid")?;
    let kind = match kind_str.as_deref().unwrap_or("blob") {
        "blob" => ObjectKind::Blob,
        "tree" => ObjectKind::Tree,
        "commit" => ObjectKind::Commit,
        "tag" => ObjectKind::Tag,
        other => return Err(format!("unsupported --kind: {other}")),
    };
    let payload =
        fs::read(&payload_file).map_err(|err| format!("read payload file failed: {err}"))?;

    let node = open_node(storage_root, tenant_id, repository_id, format)?;
    let res = node.admit_object_to_dedup_pool_quarantined(pool_root, kind, &payload, declared_oid);
    let shutdown_res = node.shutdown();
    let receipt = res.map_err(|err| err.to_string())?;
    shutdown_res.map_err(|err| err.to_string())?;

    // Indistinguishable JSON receipt: never leaks whether the object was already in the pool!
    emit_json(object([
        ("type", text("dedup_admit_receipt")),
        ("schema_version", number(1)),
        ("identity", text(receipt.identity.to_string())),
        ("payload_length", number(receipt.payload_length)),
        (
            "payload_commitment",
            text(hex_bytes(&receipt.payload_commitment)),
        ),
    ]))
}
