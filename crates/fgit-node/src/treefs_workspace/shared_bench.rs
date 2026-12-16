//! Measured TreeFS shared host materialization benchmark over one real
//! authority-selected repository tree, comparing shared (reflink or read-only
//! CAS hardlink + copy-on-write) host storage and latency against private copy
//! mode on the exact same tree and host filesystem.

use super::trusted_tool::{SharedCacheOwner, close_workspace_and_ledger};
use super::{
    NodeTreeSource, NodeWorkspaceRefusal, WorkspaceInputSharing, WorkspaceToolFailure,
    workspace_request_live,
};
use crate::{NodeRequestContext, OneNode};
use fgit_crypto::{GitHashAlgorithm, NativeObjectIdentity, Sha1, Sha256};
use fgit_resource::{LeakDisposition, ObligationLedger, RegionId};
use fgit_runner::sparse_workspace::{
    PhysicalHostFootprint, SharedInputCacheStats, SparseWorkspace, SparseWorkspacePlan,
    measure_physical_host_footprint, parent_filesystem_free_bytes,
};
use fgit_treefs::{
    BaseView, FileMode, SparseEntryKind, SparseLimits, SparseManifest, TreeCapability,
    TreeEditIntent, TreePath, WorkspaceId,
};
use fgit_types::numeric::ByteCount;
use fgit_types::{GitHashAlgorithm as ObjectFormat, GitOid as AnyOid, RefName, RepositoryCommitId};
use fgit_wire::visibility::RefVisibility;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BENCH_FETCH_BYTES: u64 = 256 * 1024 * 1024;
const BENCH_FETCH_OBJECTS: u64 = 100_000;
const BENCH_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_BENCH_WORKSPACES: usize = 2_000;
const MAX_BASELINE_COPY_WORKSPACES: usize = 64;

/// Configuration for [`OneNode::benchmark_shared_host_materialization_in`].
#[derive(Clone, Debug)]
pub struct SharedHostBenchmarkRequest {
    pub reads: Vec<Vec<u8>>,
    pub changed_path: Vec<u8>,
    pub workspaces: usize,
    pub baseline_copy_workspaces: usize,
    pub sharing: WorkspaceInputSharing,
    pub timeout: Duration,
}

/// Pure-integer measured host storage, latency, and isolation report from
/// materializing `workspaces` simultaneously live workspaces over one real
/// committed TreeFS tree with copy-on-write edits, compared against real
/// private copy mode on the same tree and host filesystem.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedHostBenchmarkReport {
    pub object_format: ObjectFormat,
    pub source_commit: AnyOid,
    pub source_rcr: RepositoryCommitId,
    pub sharing_mode: WorkspaceInputSharing,
    pub reflink_supported: bool,
    pub hardlink_fallback_active: bool,
    pub tree_file_count: u64,
    pub tree_logical_bytes: u64,
    pub workspaces: u64,
    pub baseline_copy_workspaces: u64,
    pub changed_path: Vec<u8>,
    pub copy_up_operations: u64,
    pub copy_up_bytes: u64,
    pub cache_stats: SharedInputCacheStats,
    pub first_shared_footprint: PhysicalHostFootprint,
    pub shared_footprint: PhysicalHostFootprint,
    pub baseline_copy_footprint: PhysicalHostFootprint,
    pub shared_per_additional_file_allocated_bytes: u64,
    pub shared_per_additional_total_allocated_bytes: u64,
    pub baseline_copy_per_workspace_file_allocated_bytes: u64,
    pub baseline_copy_per_workspace_total_allocated_bytes: u64,
    pub projected_copy_total_file_allocated_bytes: u64,
    pub projected_copy_total_allocated_bytes: u64,
    pub statvfs_shared_delta_bytes: u64,
    pub first_workspace_creation_ns: u64,
    pub additional_creation_p50_ns: u64,
    pub additional_creation_p95_ns: u64,
    pub additional_creation_p99_ns: u64,
    pub additional_creation_mean_ns: u64,
    pub baseline_copy_creation_mean_ns: u64,
    pub copy_up_p50_ns: u64,
    pub copy_up_p95_ns: u64,
    pub copy_up_p99_ns: u64,
    pub cleanup_total_ns: u64,
    pub cas_verified_entries: u64,
    pub sample_imports_verified: u64,
    pub cross_workspace_isolation_verified: bool,
    pub leaked_entries_after_close: u64,
}

impl OneNode {
    /// Materialize `config.workspaces` simultaneously live workspaces over one
    /// authority-selected committed tree, execute a unique copy-on-write edit
    /// in every workspace, verify zero cross-workspace or cache leakage, and
    /// measure real kernel physical allocation and latency against private
    /// copy mode on the same tree and host filesystem.
    pub async fn benchmark_shared_host_materialization_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        parent: &Path,
        config: &SharedHostBenchmarkRequest,
    ) -> Result<SharedHostBenchmarkReport, WorkspaceToolFailure> {
        if config.reads.is_empty() || config.reads.len() > 1024 {
            return Err(WorkspaceToolFailure::InvalidInput(
                "require 1..1024 top-level read prefixes",
            ));
        }
        if config.workspaces == 0 || config.workspaces > MAX_BENCH_WORKSPACES {
            return Err(WorkspaceToolFailure::InvalidInput(
                "workspaces must be 1..2000",
            ));
        }
        if config.baseline_copy_workspaces == 0
            || config.baseline_copy_workspaces > MAX_BASELINE_COPY_WORKSPACES
        {
            return Err(WorkspaceToolFailure::InvalidInput(
                "baseline_copy_workspaces must be 1..64",
            ));
        }
        if config.sharing == WorkspaceInputSharing::Copy {
            return Err(WorkspaceToolFailure::InvalidInput(
                "bench-shared requires a sharing policy (reflink-or-hardlink, require-hardlink, prefer-reflink, or require-reflink)",
            ));
        }
        if config.timeout.is_zero() || config.timeout > Duration::from_secs(3600) {
            return Err(WorkspaceToolFailure::InvalidInput(
                "timeout must be 1..3600 seconds",
            ));
        }
        match self.object_format {
            ObjectFormat::Sha1 => {
                self.benchmark_shared_format::<Sha1>(request, reference, parent, config)
                    .await
            }
            ObjectFormat::Sha256 => {
                self.benchmark_shared_format::<Sha256>(request, reference, parent, config)
                    .await
            }
        }
    }

    async fn benchmark_shared_format<A: GitHashAlgorithm>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        parent: &Path,
        config: &SharedHostBenchmarkRequest,
    ) -> Result<SharedHostBenchmarkReport, WorkspaceToolFailure> {
        let reads = parse_unique_paths(&config.reads)?;
        if reads.iter().any(|path| path.component_count() != 1) {
            return Err(WorkspaceToolFailure::InvalidInput(
                "read prefixes must be top-level files or directories",
            ));
        }
        let changed_path = TreePath::parse_default(&config.changed_path)
            .map_err(|_| WorkspaceToolFailure::InvalidInput("invalid changed path"))?;
        if !reads.iter().any(|prefix| changed_path.starts_with(prefix)) {
            return Err(WorkspaceToolFailure::InvalidInput(
                "changed path must lie within a declared read prefix",
            ));
        }
        let started = Instant::now();
        let mut seed = bench_capability(
            WorkspaceId::from_bytes([0x01; 16]),
            self.repository_id(),
            reads.clone(),
            vec![changed_path.clone()],
        )?;
        let operation = Mutex::new(None);
        let selection = self
            .with_workspace_snapshot_in::<A, _>(
                request,
                reference,
                &RefVisibility::new(),
                &mut seed,
                0,
                None,
                None,
                usize::MAX,
                |base, source, seed, _head, _metadata_bytes| {
                    let result = run_benchmark_at_base(
                        base,
                        source,
                        seed,
                        request,
                        &BenchTarget {
                            parent,
                            reads: &reads,
                            changed_path: &changed_path,
                            config,
                        },
                        started,
                    );
                    *operation
                        .lock()
                        .map_err(|_| NodeWorkspaceRefusal::UnsupportedWorkspaceEdit)? =
                        Some(result);
                    Ok(())
                },
            )
            .await;
        let operation = operation
            .into_inner()
            .map_err(|_| WorkspaceToolFailure::InvalidInput("benchmark result lock poisoned"))?;
        match (selection, operation) {
            (_, Some(Err(error))) => Err(error),
            (Ok(()), Some(Ok(report))) => Ok(report),
            (Err(error), _) => Err(WorkspaceToolFailure::Node(error)),
            (Ok(()), None) => Err(WorkspaceToolFailure::InvalidInput(
                "benchmark did not complete",
            )),
        }
    }
}

struct LiveBenchWorkspace<A: GitHashAlgorithm> {
    workspace: SparseWorkspace<A>,
    ledger: ObligationLedger,
    capability: TreeCapability,
    slot: String,
    expected_payload: Vec<u8>,
}

fn reap_live<A: GitHashAlgorithm>(
    items: Vec<LiveBenchWorkspace<A>>,
    primary: WorkspaceToolFailure,
) -> WorkspaceToolFailure {
    let mut failure = primary;
    for item in items {
        if let Err(cleanup) = close_workspace_and_ledger(item.workspace, item.ledger) {
            failure = WorkspaceToolFailure::Cleanup {
                workspace: item.slot.into(),
                operation: Some(Box::new(failure)),
                cleanup: Box::new(cleanup),
            };
        }
    }
    failure
}

struct BenchTarget<'a> {
    parent: &'a Path,
    reads: &'a [TreePath],
    changed_path: &'a TreePath,
    config: &'a SharedHostBenchmarkRequest,
}

fn run_benchmark_at_base<A: GitHashAlgorithm>(
    base: &BaseView<A>,
    source: &NodeTreeSource<'_>,
    seed: &mut TreeCapability,
    request: &NodeRequestContext,
    target: &BenchTarget<'_>,
    started: Instant,
) -> Result<SharedHostBenchmarkReport, WorkspaceToolFailure> {
    let BenchTarget {
        parent,
        reads,
        changed_path,
        config,
    } = *target;
    let live = || started.elapsed() < config.timeout && workspace_request_live(request);
    if !live() {
        return Err(WorkspaceToolFailure::InvalidInput(
            "request expired before benchmark start",
        ));
    }
    let limits = SparseLimits {
        max_entries: 10_000,
        max_entry_bytes: 64 * 1024 * 1024,
        max_payload_bytes: BENCH_PAYLOAD_BYTES,
    };
    let manifest = Arc::new(
        SparseManifest::build(base, source, seed, 0, limits)
            .map_err(|e| WorkspaceToolFailure::Node(NodeWorkspaceRefusal::Manifest(e)))?,
    );
    let mut tree_file_count = 0_u64;
    let mut tree_logical_bytes = 0_u64;
    let mut unchanged_sample_path: Option<(TreePath, Vec<u8>)> = None;
    for entry in manifest.entries() {
        if let SparseEntryKind::File { body, .. } = entry.kind() {
            tree_file_count += 1;
            tree_logical_bytes = tree_logical_bytes.saturating_add(body.len() as u64);
            if unchanged_sample_path.is_none() && entry.path() != changed_path {
                unchanged_sample_path = Some((entry.path().clone(), body.clone()));
            }
        }
    }

    let parent_fd = Arc::new(
        File::open(parent).map_err(|source| WorkspaceToolFailure::Io {
            operation: "open private benchmark parent",
            source,
        })?,
    );
    let max_footprint_entries = (config.workspaces + config.baseline_copy_workspaces + 4)
        .saturating_mul(manifest.entries().len().saturating_add(16));

    // Phase A: Real private copy-mode baseline over the exact same tree.
    let mut baseline_live = Vec::with_capacity(config.baseline_copy_workspaces);
    let mut baseline_creation_ns = Vec::with_capacity(config.baseline_copy_workspaces);
    for idx in 0..config.baseline_copy_workspaces {
        let ws_id = bench_workspace_id(0x10, idx);
        let cap = bench_capability(
            ws_id,
            base.repository_id(),
            reads.to_vec(),
            vec![changed_path.clone()],
        )?;
        let plan = SparseWorkspacePlan::new(
            Arc::clone(&manifest),
            vec![changed_path.clone()],
            &cap,
            0,
            limits,
        )
        .map_err(WorkspaceToolFailure::Host)?;
        let slot = format!("copy-{idx:04}");
        let slot_path = TreePath::parse_default(slot.as_bytes())
            .map_err(|_| WorkspaceToolFailure::InvalidInput("baseline slot"))?;
        let ledger = ObligationLedger::root(
            RegionId::new((idx as u64) + 1),
            LeakDisposition::RecordAndContinue,
            plan.budget(),
        );
        let reserved = ledger
            .grant(plan.budget())
            .map_err(|_| WorkspaceToolFailure::InvalidInput("baseline budget grant"))
            .and_then(|grant| {
                ledger
                    .reserve(plan.reservation(), grant)
                    .map_err(|_| WorkspaceToolFailure::InvalidInput("baseline reservation"))
            })?;
        let t0 = Instant::now();
        let mut ws = match SparseWorkspace::materialize_with_shared_parent(
            plan,
            Arc::clone(&parent_fd),
            slot_path,
            reserved,
            &cap,
            0,
            &|_| !live(),
            None,
        ) {
            Ok(ws) => ws,
            Err(error) => {
                let _ = ledger.close();
                return Err(reap_live(baseline_live, WorkspaceToolFailure::Host(error)));
            }
        };
        baseline_creation_ns.push(elapsed_ns(t0));
        let payload = format!("baseline-copy-workspace-{idx:04}\n").into_bytes();
        if let Err(error) = ws.write_file(changed_path, &payload, FileMode::Regular, &cap, 0) {
            let _ = close_workspace_and_ledger(ws, ledger);
            return Err(reap_live(baseline_live, WorkspaceToolFailure::Host(error)));
        }
        baseline_live.push(LiveBenchWorkspace {
            workspace: ws,
            ledger,
            capability: cap,
            slot,
            expected_payload: payload,
        });
    }
    let baseline_names: Vec<&[u8]> = baseline_live.iter().map(|w| w.slot.as_bytes()).collect();
    let baseline_copy_footprint =
        match measure_physical_host_footprint(&parent_fd, &baseline_names, max_footprint_entries) {
            Ok(fp) => fp,
            Err(error) => {
                return Err(reap_live(baseline_live, WorkspaceToolFailure::Host(error)));
            }
        };
    for item in baseline_live {
        close_workspace_and_ledger(item.workspace, item.ledger)?;
    }

    // Phase B: Real shared-mode run with `config.workspaces` simultaneously live.
    let policy = config
        .sharing
        .cache_policy()
        .ok_or(WorkspaceToolFailure::InvalidInput(
            "sharing policy required",
        ))?;
    let seed_cap = bench_capability(
        bench_workspace_id(0x20, 0),
        base.repository_id(),
        reads.to_vec(),
        vec![changed_path.clone()],
    )?;
    let seed_plan = SparseWorkspacePlan::new(
        Arc::clone(&manifest),
        vec![changed_path.clone()],
        &seed_cap,
        0,
        limits,
    )
    .map_err(WorkspaceToolFailure::Host)?;

    let statvfs_free_before =
        parent_filesystem_free_bytes(&parent_fd).map_err(WorkspaceToolFailure::Host)?;
    let mut cache_owner = SharedCacheOwner::open(&seed_plan, &parent_fd, policy, &live)?;

    let mut shared_live = Vec::with_capacity(config.workspaces);
    let mut creation_samples_ns = Vec::with_capacity(config.workspaces);
    let mut copy_up_samples_ns = Vec::with_capacity(config.workspaces);
    let mut first_shared_footprint = PhysicalHostFootprint::default();

    for idx in 0..config.workspaces {
        if !live() {
            let _ = cache_owner.close();
            return Err(reap_live(
                shared_live,
                WorkspaceToolFailure::InvalidInput("request expired during shared materialization"),
            ));
        }
        let (cap, plan) = if idx == 0 {
            (seed_cap.clone(), seed_plan.clone())
        } else {
            let cap = bench_capability(
                bench_workspace_id(0x20, idx),
                base.repository_id(),
                reads.to_vec(),
                vec![changed_path.clone()],
            )?;
            let plan = SparseWorkspacePlan::new(
                Arc::clone(&manifest),
                vec![changed_path.clone()],
                &cap,
                0,
                limits,
            )
            .map_err(WorkspaceToolFailure::Host)?;
            (cap, plan)
        };
        let slot = format!("shared-{idx:04}");
        let slot_path = TreePath::parse_default(slot.as_bytes())
            .map_err(|_| WorkspaceToolFailure::InvalidInput("shared slot"))?;
        let ledger = ObligationLedger::root(
            RegionId::new((idx as u64) + 10_000),
            LeakDisposition::RecordAndContinue,
            plan.budget(),
        );
        let reserved = match ledger
            .grant(plan.budget())
            .map_err(|_| ())
            .and_then(|grant| ledger.reserve(plan.reservation(), grant).map_err(|_| ()))
        {
            Ok(reserved) => reserved,
            Err(()) => {
                let _ = ledger.close();
                let _ = cache_owner.close();
                return Err(reap_live(
                    shared_live,
                    WorkspaceToolFailure::InvalidInput("shared workspace reservation"),
                ));
            }
        };
        let t0 = Instant::now();
        let ws = match cache_owner.cache_mut() {
            Ok(cache) => SparseWorkspace::materialize_with_shared_parent(
                plan,
                Arc::clone(&parent_fd),
                slot_path,
                reserved,
                &cap,
                0,
                &|_| !live(),
                Some(cache),
            ),
            Err(error) => {
                let _ = reserved.abort_unused(
                    fgit_runner::sparse_workspace::HostRefusal::SharedInputCacheUnusable,
                );
                let _ = ledger.close();
                let _ = cache_owner.close();
                return Err(reap_live(shared_live, error));
            }
        };
        let mut ws = match ws {
            Ok(ws) => ws,
            Err(error) => {
                let _ = ledger.close();
                let _ = cache_owner.close();
                return Err(reap_live(shared_live, WorkspaceToolFailure::Host(error)));
            }
        };
        creation_samples_ns.push(elapsed_ns(t0));

        let payload = format!("shared-cow-workspace-{idx:04}\n").into_bytes();
        let t_cow = Instant::now();
        if let Err(error) = ws.write_file(changed_path, &payload, FileMode::Regular, &cap, 0) {
            let _ = close_workspace_and_ledger(ws, ledger);
            let _ = cache_owner.close();
            return Err(reap_live(shared_live, WorkspaceToolFailure::Host(error)));
        }
        copy_up_samples_ns.push(elapsed_ns(t_cow));
        shared_live.push(LiveBenchWorkspace {
            workspace: ws,
            ledger,
            capability: cap,
            slot,
            expected_payload: payload,
        });

        if idx == 0 {
            let mut first_names: Vec<&[u8]> = vec![shared_live[0].slot.as_bytes()];
            if let Some(cas_name) = cache_owner.cache_ref()?.cas_dir_name() {
                first_names.push(cas_name.as_bytes());
            }
            first_shared_footprint = match measure_physical_host_footprint(
                &parent_fd,
                &first_names,
                max_footprint_entries,
            ) {
                Ok(fp) => fp,
                Err(error) => {
                    let _ = cache_owner.close();
                    return Err(reap_live(shared_live, WorkspaceToolFailure::Host(error)));
                }
            };
        }
    }

    let statvfs_free_after =
        parent_filesystem_free_bytes(&parent_fd).map_err(WorkspaceToolFailure::Host)?;
    let statvfs_shared_delta_bytes = statvfs_free_before.saturating_sub(statvfs_free_after);

    let cas_dir_name = cache_owner.cache_ref()?.cas_dir_name().map(str::to_owned);
    let cas_inodes = cache_owner.cache_ref()?.cas_inodes();
    let hardlink_fallback_active = cache_owner.cache_ref()?.stats().hardlink_fallback_active;

    let mut all_names: Vec<&[u8]> = shared_live.iter().map(|w| w.slot.as_bytes()).collect();
    if let Some(cas_name) = cas_dir_name.as_deref() {
        all_names.push(cas_name.as_bytes());
    }
    let shared_footprint =
        match measure_physical_host_footprint(&parent_fd, &all_names, max_footprint_entries) {
            Ok(fp) => fp,
            Err(error) => {
                let _ = cache_owner.close();
                return Err(reap_live(shared_live, WorkspaceToolFailure::Host(error)));
            }
        };

    // Cryptographically verify every CAS entry is untouched after all COW writes.
    let cas_verified_entries = match cache_owner.cache_ref()?.verify_cas_integrity() {
        Ok(count) => count,
        Err(error) => {
            let _ = cache_owner.close();
            return Err(reap_live(shared_live, WorkspaceToolFailure::Host(error)));
        }
    };

    // Verify cross-workspace isolation across ALL simultaneously live workspaces.
    let mut isolation_ok = true;
    for item in &shared_live {
        let ws_dir = parent.join(&item.slot);
        let edited_host = ws_dir.join(OsStr::from_bytes(changed_path.as_bytes()));
        let observed = fs::read(&edited_host).map_err(|source| WorkspaceToolFailure::Io {
            operation: "read benchmark edited output",
            source,
        })?;
        let edited_meta =
            fs::symlink_metadata(&edited_host).map_err(|source| WorkspaceToolFailure::Io {
                operation: "stat benchmark edited output",
                source,
            })?;
        if observed != item.expected_payload
            || edited_meta.nlink() != 1
            || cas_inodes.contains(&(edited_meta.dev(), edited_meta.ino()))
        {
            isolation_ok = false;
            break;
        }
        if let Some((sample_path, _)) = &unchanged_sample_path {
            let sample_host = ws_dir.join(OsStr::from_bytes(sample_path.as_bytes()));
            let sample_meta =
                fs::symlink_metadata(&sample_host).map_err(|source| WorkspaceToolFailure::Io {
                    operation: "stat benchmark unchanged input",
                    source,
                })?;
            if hardlink_fallback_active
                && (!cas_inodes.contains(&(sample_meta.dev(), sample_meta.ino()))
                    || sample_meta.mode() & 0o222 != 0
                    || sample_meta.nlink() < 2)
            {
                isolation_ok = false;
                break;
            }
        }
    }

    // Full import verification on first, middle, and last live workspaces.
    let mut sample_indices = BTreeSet::new();
    sample_indices.insert(0);
    sample_indices.insert(shared_live.len() / 2);
    sample_indices.insert(shared_live.len() - 1);
    let mut sample_imports_verified = 0_u64;
    for idx in sample_indices {
        let item = &mut shared_live[idx];
        let log = match item.workspace.import(&item.capability, 0, &|_| !live()) {
            Ok(log) => log,
            Err(error) => {
                let _ = cache_owner.close();
                return Err(reap_live(shared_live, WorkspaceToolFailure::Host(error)));
            }
        };
        let matches_expected = log.intents().len() == 1
            && matches!(
                &log.intents()[0],
                TreeEditIntent::Write { path, content, .. }
                    if path == changed_path && content == &item.expected_payload
            );
        if !matches_expected {
            isolation_ok = false;
        } else {
            sample_imports_verified += 1;
        }
    }

    // Settle all workspaces and cache cleanly; check zero leaks on disk.
    let cleanup_started = Instant::now();
    let mut copy_up_operations = 0_u64;
    let mut copy_up_bytes = 0_u64;
    let mut first_close_err: Option<WorkspaceToolFailure> = None;
    for item in shared_live {
        match close_workspace_and_ledger(item.workspace, item.ledger) {
            Ok(closed) => {
                copy_up_operations = copy_up_operations.saturating_add(closed.copy_up_operations);
                copy_up_bytes = copy_up_bytes.saturating_add(closed.copy_up_bytes);
            }
            Err(err) => {
                if first_close_err.is_none() {
                    first_close_err = Some(err);
                }
            }
        }
    }
    let cache_stats = cache_owner.close()?;
    let cleanup_total_ns = elapsed_ns(cleanup_started);
    if let Some(err) = first_close_err {
        return Err(err);
    }

    let leaked_entries_after_close = fs::read_dir(parent)
        .map_err(|source| WorkspaceToolFailure::Io {
            operation: "inspect parent after benchmark cleanup",
            source,
        })?
        .count() as u64;

    let workspaces_u64 = config.workspaces as u64;
    let baseline_u64 = config.baseline_copy_workspaces as u64;
    let baseline_copy_per_workspace_file_allocated_bytes =
        baseline_copy_footprint.unique_file_allocated_bytes / baseline_u64;
    let baseline_copy_per_workspace_total_allocated_bytes =
        baseline_copy_footprint.total_allocated_bytes / baseline_u64;
    let projected_copy_total_file_allocated_bytes =
        baseline_copy_per_workspace_file_allocated_bytes.saturating_mul(workspaces_u64);
    let projected_copy_total_allocated_bytes =
        baseline_copy_per_workspace_total_allocated_bytes.saturating_mul(workspaces_u64);

    let (shared_per_additional_file_allocated_bytes, shared_per_additional_total_allocated_bytes) =
        if workspaces_u64 > 1 {
            let extra_ws = workspaces_u64 - 1;
            (
                shared_footprint
                    .unique_file_allocated_bytes
                    .saturating_sub(first_shared_footprint.unique_file_allocated_bytes)
                    / extra_ws,
                shared_footprint
                    .total_allocated_bytes
                    .saturating_sub(first_shared_footprint.total_allocated_bytes)
                    / extra_ws,
            )
        } else {
            (0, 0)
        };

    let first_workspace_creation_ns = creation_samples_ns[0];
    let mut additional_creation = if creation_samples_ns.len() > 1 {
        creation_samples_ns[1..].to_vec()
    } else {
        creation_samples_ns.clone()
    };
    additional_creation.sort_unstable();
    let additional_creation_mean_ns = mean_u64(&additional_creation);
    let additional_creation_p50_ns = percentile(&additional_creation, 50);
    let additional_creation_p95_ns = percentile(&additional_creation, 95);
    let additional_creation_p99_ns = percentile(&additional_creation, 99);
    let baseline_copy_creation_mean_ns = mean_u64(&baseline_creation_ns);

    copy_up_samples_ns.sort_unstable();
    let copy_up_p50_ns = percentile(&copy_up_samples_ns, 50);
    let copy_up_p95_ns = percentile(&copy_up_samples_ns, 95);
    let copy_up_p99_ns = percentile(&copy_up_samples_ns, 99);

    let source_commit = AnyOid::from_hex(
        source.inner.object_format,
        &hex(base.base_commit_oid().digest_bytes()),
    )
    .map_err(|_| WorkspaceToolFailure::InvalidInput("source commit oid format"))?;

    Ok(SharedHostBenchmarkReport {
        object_format: source.inner.object_format,
        source_commit,
        source_rcr: base.base_rcr_id(),
        sharing_mode: config.sharing,
        reflink_supported: cache_stats.reflink_supported,
        hardlink_fallback_active: cache_stats.hardlink_fallback_active,
        tree_file_count,
        tree_logical_bytes,
        workspaces: workspaces_u64,
        baseline_copy_workspaces: baseline_u64,
        changed_path: changed_path.as_bytes().to_vec(),
        copy_up_operations,
        copy_up_bytes,
        cache_stats,
        first_shared_footprint,
        shared_footprint,
        baseline_copy_footprint,
        shared_per_additional_file_allocated_bytes,
        shared_per_additional_total_allocated_bytes,
        baseline_copy_per_workspace_file_allocated_bytes,
        baseline_copy_per_workspace_total_allocated_bytes,
        projected_copy_total_file_allocated_bytes,
        projected_copy_total_allocated_bytes,
        statvfs_shared_delta_bytes,
        first_workspace_creation_ns,
        additional_creation_p50_ns,
        additional_creation_p95_ns,
        additional_creation_p99_ns,
        additional_creation_mean_ns,
        baseline_copy_creation_mean_ns,
        copy_up_p50_ns,
        copy_up_p95_ns,
        copy_up_p99_ns,
        cleanup_total_ns,
        cas_verified_entries,
        sample_imports_verified,
        cross_workspace_isolation_verified: isolation_ok,
        leaked_entries_after_close,
    })
}

fn bench_capability(
    id: WorkspaceId,
    repository: fgit_types::RepositoryId,
    reads: Vec<TreePath>,
    writes: Vec<TreePath>,
) -> Result<TreeCapability, WorkspaceToolFailure> {
    let bytes = ByteCount::try_new(
        "workspace_bench_fetch_bytes",
        BENCH_FETCH_BYTES,
        BENCH_FETCH_BYTES,
    )
    .map_err(|_| WorkspaceToolFailure::InvalidInput("benchmark fetch budget invalid"))?;
    Ok(TreeCapability::new(id, repository, reads, writes)
        .with_fetch_budget(bytes)
        .with_file_budget(BENCH_FETCH_OBJECTS))
}

fn bench_workspace_id(domain: u8, index: usize) -> WorkspaceId {
    let mut bytes = [0_u8; 16];
    bytes[0] = domain;
    bytes[8..16].copy_from_slice(&(index as u64).to_be_bytes());
    WorkspaceId::from_bytes(bytes)
}

fn parse_unique_paths(paths: &[Vec<u8>]) -> Result<Vec<TreePath>, WorkspaceToolFailure> {
    let mut out = BTreeSet::new();
    for raw in paths {
        let parsed = TreePath::parse_default(raw)
            .map_err(|_| WorkspaceToolFailure::InvalidInput("invalid repository path"))?;
        if !out.insert(parsed) {
            return Err(WorkspaceToolFailure::InvalidInput(
                "duplicate repository path",
            ));
        }
    }
    Ok(out.into_iter().collect())
}

fn elapsed_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn mean_u64(samples: &[u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
    u64::try_from(sum / (samples.len() as u128)).unwrap_or(u64::MAX)
}

const fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
