//! Durable, trusted-local candidate work for one exact persisted task claim.
//! One original run has one create-only attempt slot. Recovery only exports
//! already acknowledged bytes; it never opens another issuing broker.
mod artifact;
mod checks;
mod custody;
mod publication;
mod recovery;
mod spec;
pub(super) use checks::{check, recover_check};
pub(super) use publication::{publish, recover_publication};
pub(super) use recovery::reconcile;

use super::options::{Options, OriginalRequest};
use super::{Clock, Report, files, output};
use crate::agent_tasks::hex;
use fgit_agent::effect_journal::EffectJournalPosition;
use fgit_agent::native_tasks::{NativeTaskClaimRequest, NativeTaskRefusal, NativeTaskStore};
use fgit_agent::workspace_effect::{
    WORKSPACE_EFFECT_OPERATIONS, WorkspaceAbortReason, WorkspaceCompletionRefused,
    WorkspaceEffectFailure, WorkspaceEffectOutcome, WorkspaceEffectOutput, WorkspaceEffectReceipt,
    WorkspaceEffectRequest, WorkspaceFailureReason, WorkspaceStartRefused,
    verify_retained_workspace_outcome,
};
use fgit_agent::{
    AgentInstanceId, Capability, CapabilityId, ClassSet,
    CurrentAuthorityRevocationCheckedEffectBroker, EffectId, IntentRun, LogicalTime,
};
use fgit_crypto::{GitHashAlgorithm, Sha1, Sha256, sha256_digest};
use fgit_forge::patch::PatchLimits;
use fgit_node::{
    AgentWorkspacePatchInput, AgentWorkspacePatchRefusal, NodeRequestContext, NodeWorkspaceRefusal,
    OneNode, WorkspacePatchCandidate,
};
use fgit_resource::{Grade, RegionId};
use fgit_schema::json::{self, Value, number, object, text};
use fgit_treefs::{TreeCapability, WorkspaceId};
#[cfg(target_os = "linux")]
use fgit_types::GitOid;
use fgit_types::{ByteCount, GitHashAlgorithm as Format};
use fgit_wire::visibility::RefVisibility;
use std::path::Path;
use std::time::{Duration, Instant};

/// Observe only the original node-owned attempt slot, never an arbitrary
/// same-run journal whose empty history could hide this attempt's debt.
pub(super) fn with_situation_journal<T>(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    run: &IntentRun,
    selected: &Path,
    tail: EffectJournalPosition,
    observe: impl FnOnce(&fgit_agent::effect_journal::RecoveredEffectJournal) -> Result<T, String>,
) -> Result<T, String> {
    clock.check(request)?;
    let directory = custody::Directory::open(node.storage_root(), run.run_id(), false)?;
    if selected != directory.path() {
        return Err(
            "--effect-journal must name this run's original node-owned attempt directory".into(),
        );
    }
    directory.check()?;
    let expected_run = run.commitment().map_err(|error| error.to_string())?;
    let recovered = node
        .runtime()
        .block_on(node.recover_agent_journal_in(
            request,
            directory.path(),
            run.run_id(),
            expected_run.as_bytes(),
            tail,
        ))
        .map_err(|error| error.to_string())?;
    if recovered.original_run() != run {
        return Err("effect inventory restored a different original run".into());
    }
    directory.check()?;
    clock.check(request)?;
    let observed = observe(recovered.journal())?;
    directory.check()?;
    clock.check(request)?;
    Ok(observed)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    spec_path: &Path,
    patch_path: &Path,
    report: &mut Report,
) -> Result<(), String> {
    let (saved, run) = super::restore(node, request, clock, options, original)?;
    report.put("request", output::request(&saved, &original.file));
    report.put("run", output::run(&run)?);
    let spec = spec::Spec::parse(
        &files::read(spec_path, spec::MAX_SPEC_BYTES, true)?,
        options.format,
    )?;
    let patch = files::read(patch_path, spec::MAX_PATCH_BYTES, false)?;
    clock.check(request)?;
    spec.check_paths(&saved, &patch, &|| clock.check(request).is_err())?;
    let (context_bytes, context_cpu) = super::context::candidate_allowance(&saved)?;
    let required_bytes = spec::MIN_BUDGET_BYTES + context_bytes;
    let required_cpu = spec::MIN_CPU_MICROS + context_cpu;
    if run.resource_budget().get(Grade::Bytes) < required_bytes
        || run.resource_budget().get(Grade::CpuMicros) < required_cpu
        || !WORKSPACE_EFFECT_OPERATIONS
            .iter()
            .all(|class| run.allowed_operation_classes().contains(*class))
    {
        return Err(format!(
            "original run needs all three candidate operations, at least {required_bytes} budget bytes and {required_cpu} CPU microseconds including its retained context allowance; prepare a new explicitly granted run"
        ));
    }
    if context_bytes != 0 {
        report.put(
            "context_preparation_allowance",
            object([
                ("reserved_bytes", number(context_bytes)),
                ("reserved_cpu_micros", number(context_cpu)),
                ("included_in_full_run_reservation", Value::Bool(true)),
                ("source_reads_reissued", Value::Bool(false)),
            ]),
        );
    }
    let now = || {
        clock
            .check(request)
            .map(|()| clock.now())
            .map_err(|_| NativeTaskRefusal::Cancelled)
    };
    let mut task = NativeTaskStore::open(
        &options.directory,
        run.authority_read_receipt()
            .ok_or("original authority missing")?,
        options.sponsor,
        Some(saved.claimed_position()),
        &now,
    )
    .map_err(|error| error.to_string())?;
    let view = task.view().map_err(|error| error.to_string())?;
    report.observe(&view, false);
    if view.position != saved.claimed_position() {
        return Err("patch work requires the exact current claimed task position".into());
    }
    super::current_source(node, request, clock, &run)?;
    let claimed = task
        .persist_claim(&saved, &run)
        .map_err(|error| error.to_string())?;
    let active = claimed
        .activation
        .ok_or("original task claim cannot currently activate")?;
    super::current_source(node, request, clock, &run)?;
    if !active.is_live_at(clock.now()) {
        return Err("original task claim expired before candidate work".into());
    }
    report.put("claim_id", text(hex(active.claim_id().as_bytes())));
    report.put("journal_position", output::position(task.position()));
    let input = spec.commitment(&saved, &patch);
    let effect_id = effect_id(&saved.expected_run());
    let effect =
        WorkspaceEffectRequest::new(effect_id, None, spec.expected, input, run.resource_budget());
    report.put("candidate_input", text(hex(&input)));
    report.put("effect_id", text(effect_id.to_string()));
    report.put("effect_input", text(hex(&effect.input_commitment())));
    report.put(
        "attempt_directory",
        text(
            node.storage_root()
                .join(format!("patch-{:032x}", run.run_id().value()))
                .to_string_lossy(),
        ),
    );
    // The task descriptor remains exclusively locked through source work,
    // outcome durability, broker settlement and the last responsibility read.
    task.verify_directory_binding(&options.directory)
        .map_err(|error| error.to_string())?;
    // One node-owned issuing slot also covers copied/relocated task journals.
    // The same original run can never obtain another budget through a different
    // task-directory spelling. Recovery never removes this permanent slot.
    let directory = custody::Directory::open(node.storage_root(), run.run_id(), true)?;
    report.finish("candidate_attempt_setup", 4);
    directory.write_new("input.json", spec.canonical())?;
    let mut broker = node
        .runtime()
        .block_on(node.create_agent_broker_from_checkpoint_in(
            request,
            directory.path(),
            saved.checkpoint(),
            &original.run,
            RegionId::new(1),
            AgentInstanceId::new(effect_id.value()),
        ))
        .map_err(|error| error.to_string())?;
    directory.check()?;
    task.verify_directory_binding(&options.directory)
        .map_err(|error| error.to_string())?;
    let mut attempted = attempt(
        node,
        request,
        clock,
        &run,
        &saved,
        active.expires_at(),
        &spec,
        &patch,
        input,
        effect,
        &directory,
        &mut broker,
        report,
    );
    if let Err(error) = task.verify_directory_binding(&options.directory) {
        report.put("task_custody_changed", Value::Bool(true));
        report.finish("task_custody_requires_reconciliation", 4);
        attempted = Err(error.to_string());
    }
    let tail = broker.durable_position();
    match tail {
        Ok(Some(position)) => report.put("effect_position", effect_position(position)),
        Ok(None) => {
            report.put("effect_position", Value::Null);
            report.finish("needs_reconciliation", 4);
            report.error("candidate broker did not retain a durable journal position");
        }
        Err(error) => {
            report.put("effect_position", Value::Null);
            report.finish("needs_reconciliation", 4);
            report.error(&format!(
                "candidate journal persistence is unresolved: {error}"
            ));
        }
    }
    let quiescent = broker.close().is_quiescent();
    report.put("effect_responsibility_quiescent", Value::Bool(quiescent));
    if !quiescent {
        report.finish("needs_reconciliation", 4);
        report.error(
            "original candidate attempt retains unresolved responsibility; do not reissue it",
        );
    }
    // Keep the task lock until after the broker can no longer issue effects.
    drop(task);
    attempted
}

#[allow(clippy::too_many_arguments)]
fn attempt(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    run: &IntentRun,
    original: &NativeTaskClaimRequest,
    claim_expiry: LogicalTime,
    spec: &spec::Spec,
    patch: &[u8],
    input: [u8; 32],
    effect: WorkspaceEffectRequest,
    directory: &custody::Directory,
    broker: &mut CurrentAuthorityRevocationCheckedEffectBroker,
    report: &mut Report,
) -> Result<(), String> {
    clock.check(request)?;
    let capability = Capability::issue(
        CapabilityId::new(effect.effect_id().value()),
        ClassSet::from_classes(&WORKSPACE_EFFECT_OPERATIONS),
        run.resource_budget(),
        run.base_authority().verified_at,
        run.expiry().min(claim_expiry),
    )
    .map_err(|error| error.to_string())?;
    let reserved = broker
        .reserve_workspace_effect(&capability, clock.now(), effect)
        .map_err(|error| error.to_string())?;
    if let Err(error) = clock.check(request) {
        let abort = reserved.abort(WorkspaceAbortReason::Cancelled);
        report.finish(
            if abort.is_ok() {
                "aborted_before_start"
            } else {
                "needs_reconciliation"
            },
            if abort.is_ok() { 2 } else { 4 },
        );
        return Err(error);
    }
    if let Err(error) = directory.check() {
        let abort = reserved.abort(WorkspaceAbortReason::Refused);
        report.finish(
            if abort.is_ok() {
                "aborted_before_start"
            } else {
                "needs_reconciliation"
            },
            if abort.is_ok() { 2 } else { 4 },
        );
        return Err(error);
    }
    let started = match reserved.start(clock.now()) {
        Ok(started) => started,
        Err(WorkspaceStartRefused::Before {
            reservation,
            reason,
        }) => {
            let abort = (*reservation).abort(WorkspaceAbortReason::Expired);
            report.finish(
                if abort.is_ok() {
                    "aborted_before_start"
                } else {
                    "needs_reconciliation"
                },
                if abort.is_ok() { 2 } else { 4 },
            );
            return Err(reason.to_string());
        }
        Err(error @ WorkspaceStartRefused::After { .. }) => {
            report.finish("needs_reconciliation", 4);
            return Err(error.to_string());
        }
    };
    // Retain the independently observable committed predecessor before native
    // work or ACK persistence can fail. A poisoned sink cannot later disclose
    // this position through durable_position(), even when the outcome survives.
    let committed = broker
        .durable_position()
        .map_err(|error| error.to_string())?
        .ok_or("started candidate attempt has no durable committed prefix")?;
    report.put("effect_reconciliation_basis", effect_position(committed));
    report.put("agent_execution_started", Value::Bool(true));
    report.put("execution_profile", text("native-patch-candidate-only"));
    report.put("process_execution_started", Value::Bool(false));
    report.put("checks_executed", Value::Bool(false));
    report.finish("candidate_attempt_started", 4);
    let mut workspace = TreeCapability::new(
        WorkspaceId::from_bytes(effect.effect_id().value().to_be_bytes()),
        original.repository(),
        spec.read_prefixes.clone(),
        spec.paths.clone(),
    )
    .with_fetch_budget(
        ByteCount::try_new("task-candidate-fetch", spec::FETCH_BYTES, spec::FETCH_BYTES)
            .map_err(|error| error.to_string())?,
    )
    .with_file_budget(10_000)
    .with_expiry(run.expiry().min(claim_expiry).value());
    let remaining = run
        .expiry()
        .min(claim_expiry)
        .value()
        .saturating_sub(clock.now().value());
    let stop = Instant::now()
        .checked_add(Duration::from_nanos(remaining))
        .ok_or("candidate deadline overflow")?;
    let work = request.run_until_stopped(
        node.runtime(),
        move || Instant::now() >= stop,
        |bounded| match spec.expected.algorithm() {
            Format::Sha1 => {
                evaluate::<Sha1>(node, bounded, clock, run, spec, patch, &mut workspace)
            }
            Format::Sha256 => {
                evaluate::<Sha256>(node, bounded, clock, run, spec, patch, &mut workspace)
            }
        },
    );
    let (candidate, monitor_clean) = match work {
        Ok((candidate, cleanup)) => {
            let clean = cleanup.is_ok();
            if let Err(error) = cleanup {
                report.put(
                    "candidate_monitor_cleanup_error",
                    text(output::bounded_error(&error.to_string())),
                );
            }
            (
                candidate.map_err(|error| (evaluation_failure(&error), error.to_string())),
                clean,
            )
        }
        Err(error) => (
            Err((
                WorkspaceFailureReason::Refused,
                format!("candidate stop observer refused before evaluation: {error}"),
            )),
            false,
        ),
    };
    let candidate = match candidate {
        Ok(candidate) => candidate,
        Err((cause, error)) => {
            let reason = if !run.is_open_at(clock.now())
                || clock.now() >= claim_expiry
                || clock.now() >= clock.expiry
            {
                WorkspaceFailureReason::Cancelled
            } else if cause == WorkspaceFailureReason::ResourceLimit {
                // Runtime quota exhaustion can also stop request liveness.
                // Preserve its typed resource cause rather than relabeling it.
                cause
            } else if clock.check(request).is_err() {
                WorkspaceFailureReason::Cancelled
            } else {
                cause
            };
            let failure = failure_receipt(original, input, reason, &error)?;
            directory.write_new("failure.json", &failure)?;
            report.put("candidate", Value::Null);
            settle(started.fail(reason, &failure), report)?;
            report.finish(
                if monitor_clean {
                    "candidate_attempt_failed"
                } else {
                    "candidate_cleanup_incomplete"
                },
                2,
            );
            return Err(error);
        }
    };
    let receipt = artifact::receipt(
        original,
        spec,
        input,
        patch,
        artifact::CandidateFacts {
            source_commit: candidate.source_commit,
            source_rcr: candidate.source_rcr,
            candidate_commit: candidate.candidate_commit,
            root_tree: candidate.root_tree,
            bundle: candidate.bundle_bytes(),
            commit_body: candidate.commit_body(),
            object_count: candidate.object_count,
            paths: candidate
                .paths
                .iter()
                .map(|path| path.path.as_slice())
                .collect(),
        },
    )?;
    let archive = artifact::encode(candidate.bundle_bytes(), &receipt)?;
    directory.write_new("candidate.fgpatch", &archive)?;
    report.put("candidate_retained", Value::Bool(true));
    report.put(
        "candidate",
        object([
            ("commit", text(candidate.candidate_commit.to_string())),
            ("tree", text(candidate.root_tree.to_string())),
            (
                "bundle_bytes",
                number(candidate.bundle_bytes().len() as u64),
            ),
            (
                "bundle_sha256",
                text(hex(&sha256_digest(candidate.bundle_bytes()))),
            ),
            ("artifact_sha256", text(hex(&sha256_digest(&archive)))),
            (
                "artifact",
                text(directory.path().join("candidate.fgpatch").to_string_lossy()),
            ),
        ]),
    );
    let output = WorkspaceEffectOutput::from_retained_bytes(
        candidate.candidate_commit,
        candidate.root_tree,
        candidate.bundle_bytes(),
        &receipt,
    )
    .map_err(|error| error.to_string())?;
    settle(started.finish(output), report)?;
    report.finish(
        if monitor_clean {
            "candidate_prepared"
        } else {
            "candidate_cleanup_incomplete"
        },
        if monitor_clean { 0 } else { 2 },
    );
    Ok(())
}

fn evaluate<A: GitHashAlgorithm>(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    run: &IntentRun,
    spec: &spec::Spec,
    patch: &[u8],
    capability: &mut TreeCapability,
) -> Result<WorkspacePatchCandidate, AgentWorkspacePatchRefusal> {
    node.runtime()
        .block_on(node.prepare_agent_workspace_candidate_in::<A, _>(
            request,
            AgentWorkspacePatchInput {
                run,
                reference: &spec.reference,
                expected_commit: spec.expected,
                visibility: &RefVisibility::new(),
                capability,
                patch_bytes: patch,
                metadata: &spec.metadata,
                limits: PatchLimits::default(),
            },
            &|| clock.now(),
        ))
}

fn evaluation_failure(error: &AgentWorkspacePatchRefusal) -> WorkspaceFailureReason {
    use fgit_forge::patch::PatchError;
    use fgit_treefs::{
        BaseError, CapabilityRefusal as CapabilityError, ExportRefusal, ObjectSourceError,
        SparseRefusal,
    };
    if matches!(error, AgentWorkspacePatchRefusal::RunExpired) {
        return WorkspaceFailureReason::Cancelled;
    }
    let AgentWorkspacePatchRefusal::Workspace(error) = error else {
        return WorkspaceFailureReason::Refused;
    };
    match error.as_ref() {
        NodeWorkspaceRefusal::Cancelled {
            exhaustion: Some(cause),
        } if matches!(cause.code(), "poll_quota" | "cost_quota") => {
            WorkspaceFailureReason::ResourceLimit
        }
        NodeWorkspaceRefusal::Cancelled { .. }
        | NodeWorkspaceRefusal::WorkspacePatch(PatchError::Cancelled)
        | NodeWorkspaceRefusal::WorkspaceExport(ExportRefusal::Cancelled)
        | NodeWorkspaceRefusal::Manifest(
            SparseRefusal::Capability(CapabilityError::Expired { .. })
            | SparseRefusal::Base(BaseError::Capability(CapabilityError::Expired { .. })),
        ) => WorkspaceFailureReason::Cancelled,
        NodeWorkspaceRefusal::WorkspaceCapacity
        | NodeWorkspaceRefusal::WorkspaceEditLimit
        | NodeWorkspaceRefusal::WorkspacePatch(PatchError::Budget(_))
        | NodeWorkspaceRefusal::Object(ObjectSourceError::TooLarge { .. })
        | NodeWorkspaceRefusal::Manifest(
            SparseRefusal::Capability(
                CapabilityError::FetchBudgetExceeded { .. }
                | CapabilityError::FileBudgetExceeded { .. },
            )
            | SparseRefusal::Base(
                BaseError::Capability(
                    CapabilityError::FetchBudgetExceeded { .. }
                    | CapabilityError::FileBudgetExceeded { .. },
                )
                | BaseError::Source(ObjectSourceError::TooLarge { .. }),
            )
            | SparseRefusal::Source(ObjectSourceError::TooLarge { .. })
            | SparseRefusal::EntryLimitExceeded { .. }
            | SparseRefusal::EntryBytesExceeded { .. }
            | SparseRefusal::PayloadBytesExceeded { .. }
            | SparseRefusal::AllocationFailed { .. }
            | SparseRefusal::SizeOverflow,
        )
        | NodeWorkspaceRefusal::WorkspaceExport(
            ExportRefusal::ObjectBudgetExceeded { .. }
            | ExportRefusal::ByteBudgetExceeded { .. }
            | ExportRefusal::TreeTooWide { .. },
        ) => WorkspaceFailureReason::ResourceLimit,
        NodeWorkspaceRefusal::MergePack(error)
            if matches!(
                error.as_ref(),
                fgit_pack::PackWriteError::OutputLimit { .. }
            ) =>
        {
            WorkspaceFailureReason::ResourceLimit
        }
        _ => WorkspaceFailureReason::Refused,
    }
}

fn settle(
    outcome: Result<WorkspaceEffectReceipt, WorkspaceCompletionRefused>,
    report: &mut Report,
) -> Result<(), String> {
    match outcome {
        Ok(receipt) => {
            report.put("effect_receipt", text(hex(receipt.commitment())));
            report.put("effect_settled", Value::Bool(true));
            report.put("attempt_budget_consumed", Value::Bool(true));
            Ok(())
        }
        Err(WorkspaceCompletionRefused::After { receipt, reason }) => {
            report.put("effect_receipt", text(hex(receipt.commitment())));
            report.put("local_outcome_retained", Value::Bool(true));
            report.finish("needs_reconciliation", 4);
            Err(reason.to_string())
        }
        Err(error) => {
            report.finish("needs_reconciliation", 4);
            Err(error.to_string())
        }
    }
}

/// Fully verified retained bytes borrowed while original task/node custody stays locked.
/// Construction is private to the acknowledged original effect recovery path.
struct RetainedCandidate<'a> {
    #[cfg(target_os = "linux")]
    original: &'a NativeTaskClaimRequest,
    #[cfg(target_os = "linux")]
    run: &'a IntentRun,
    #[cfg(target_os = "linux")]
    spec: &'a spec::Spec,
    directory: &'a custody::Directory,
    #[cfg(target_os = "linux")]
    candidate: GitOid,
    #[cfg(target_os = "linux")]
    tree: GitOid,
    bundle: &'a [u8],
    #[cfg(target_os = "linux")]
    effect_receipt: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
pub(super) fn recover(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    input: [u8; 32],
    tail: EffectJournalPosition,
    bundle_output: &Path,
    report: &mut Report,
) -> Result<(), String> {
    with_recovered_candidate(
        node,
        request,
        clock,
        options,
        original,
        input,
        tail,
        report,
        |candidate, report| {
            let destination = files::Destination::prepare(bundle_output, &options.directory)?;
            let node_root = node
                .storage_root()
                .canonicalize()
                .map_err(|error| error.to_string())?;
            if destination.path().starts_with(&node_root) {
                return Err(
                    "recovered bundle must be exported outside the node's custody root".into(),
                );
            }
            clock.check(request)?;
            candidate.directory.check()?;
            report.put("bundle_output", text(destination.path().to_string_lossy()));
            report.finish("bundle_export_persistence_unresolved", 4);
            destination.write(candidate.bundle)?;
            clock.check(request)?;
            report.put("effect_responsibility_quiescent", Value::Bool(true));
            report.put("attempt_budget_consumed", Value::Bool(true));
            report.put("repository_published", Value::Bool(false));
            report.finish("candidate_recovered", 0);
            Ok(())
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn with_recovered_candidate(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    input: [u8; 32],
    tail: EffectJournalPosition,
    report: &mut Report,
    consume: impl FnOnce(RetainedCandidate<'_>, &mut Report) -> Result<(), String>,
) -> Result<(), String> {
    let (saved, run) = super::restore(node, request, clock, options, original)?;
    report.put("request", output::request(&saved, &original.file));
    report.put("run", output::run(&run)?);
    let now = || {
        clock
            .check(request)
            .map(|()| clock.now())
            .map_err(|_| NativeTaskRefusal::Cancelled)
    };
    let mut task = NativeTaskStore::open(
        &options.directory,
        run.authority_read_receipt()
            .ok_or("original authority missing")?,
        options.sponsor,
        Some(saved.claimed_position()),
        &now,
    )
    .map_err(|error| error.to_string())?;
    report.observe(&task.view().map_err(|error| error.to_string())?, false);
    task.verify_directory_binding(&options.directory)
        .map_err(|error| error.to_string())?;
    let directory = custody::Directory::open(node.storage_root(), run.run_id(), false)?;
    report.put(
        "attempt_directory",
        text(directory.path().to_string_lossy()),
    );
    let spec = spec::Spec::parse(
        &directory.read("input.json", spec::MAX_SPEC_BYTES)?,
        options.format,
    )?;
    let recovered = node
        .runtime()
        .block_on(node.recover_agent_journal_in(
            request,
            directory.path(),
            run.run_id(),
            &original.run,
            tail,
        ))
        .map_err(|error| error.to_string())?;
    report.put(
        "effect_position",
        effect_position(recovered.journal().position()),
    );
    report.put("independent_effect_tail_verified", Value::Bool(true));
    let effect = WorkspaceEffectRequest::new(
        effect_id(&saved.expected_run()),
        None,
        spec.expected,
        input,
        run.resource_budget(),
    );
    let [record] = recovered.journal().records() else {
        return Err("candidate attempt must have exactly one original effect".into());
    };
    report.put(
        "effect_state",
        text(format!("{:?}", record.obligation_state)),
    );
    if record.terminal_outcome != Some(fgit_agent::EffectTerminalOutcome::Acknowledged) {
        report.finish("needs_reconciliation", 4);
        return Err(
            "candidate attempt has no acknowledged retained outcome; recovery will not rerun it"
                .into(),
        );
    }
    if directory.has("failure.json")? {
        let bytes = directory.read("failure.json", artifact::MAX_RECEIPT_BYTES)?;
        let (reason, error) = parse_failure(&bytes, &saved, input)?;
        let failure = WorkspaceEffectFailure::from_retained_bytes(reason, &bytes)
            .map_err(|error| error.to_string())?;
        let observed = verify_retained_workspace_outcome(
            &run,
            &effect,
            WorkspaceEffectOutcome::Failed(failure),
            record,
        )
        .map_err(|error| error.to_string())?;
        report.put("effect_receipt", text(hex(observed.commitment())));
        report.put("candidate", Value::Null);
        report.put("failure", text(error));
        report.put("attempt_budget_consumed", Value::Bool(true));
        report.put("effect_responsibility_quiescent", Value::Bool(true));
        report.finish("failed_attempt_recovered", 2);
        return Ok(());
    }
    let bytes = directory.read("candidate.fgpatch", artifact::MAX_ARTIFACT_BYTES)?;
    let archive = artifact::decode(&bytes, &saved, &spec, input, options.format)?;
    let output = WorkspaceEffectOutput::from_retained_bytes(
        archive.candidate,
        archive.tree,
        archive.bundle,
        archive.receipt,
    )
    .map_err(|error| error.to_string())?;
    let observed = verify_retained_workspace_outcome(
        &run,
        &effect,
        WorkspaceEffectOutcome::Candidate(output),
        record,
    )
    .map_err(|error| error.to_string())?;
    report.put("effect_receipt", text(hex(observed.commitment())));
    report.put(
        "candidate",
        object([
            ("commit", text(archive.candidate.to_string())),
            ("tree", text(archive.tree.to_string())),
            ("bundle_sha256", text(hex(&sha256_digest(archive.bundle)))),
            ("bundle_bytes", number(archive.bundle.len() as u64)),
        ]),
    );
    clock.check(request)?;
    directory.check()?;
    task.verify_directory_binding(&options.directory)
        .map_err(|error| error.to_string())?;
    let result = consume(
        RetainedCandidate {
            #[cfg(target_os = "linux")]
            original: &saved,
            #[cfg(target_os = "linux")]
            run: &run,
            #[cfg(target_os = "linux")]
            spec: &spec,
            directory: &directory,
            #[cfg(target_os = "linux")]
            candidate: archive.candidate,
            #[cfg(target_os = "linux")]
            tree: archive.tree,
            bundle: archive.bundle,
            #[cfg(target_os = "linux")]
            effect_receipt: *observed.commitment(),
        },
        report,
    );
    if let Err(error) = directory.check().and_then(|()| {
        task.verify_directory_binding(&options.directory)
            .map_err(|error| error.to_string())
    }) {
        report.finish("task_custody_requires_reconciliation", 4);
        return Err(error);
    }
    result
}

fn effect_id(run: &[u8; 32]) -> EffectId {
    let mut bytes = b"frankengit/native-task-candidate-effect/v1\0".to_vec();
    bytes.extend_from_slice(run);
    let digest = sha256_digest(&bytes);
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    EffectId::new(u128::from_be_bytes(id))
}

fn effect_position(position: EffectJournalPosition) -> Value {
    object([
        ("entries", number(position.entries)),
        ("bytes", number(position.bytes)),
        ("digest", text(hex(&position.digest))),
    ])
}

fn failure_receipt(
    original: &NativeTaskClaimRequest,
    input: [u8; 32],
    reason: WorkspaceFailureReason,
    error: &str,
) -> Result<Vec<u8>, String> {
    object([
        ("profile", text("native-task-candidate-failure-v1")),
        ("request_id", text(hex(&original.request_id()))),
        ("run_commitment", text(hex(&original.expected_run()))),
        ("input_commitment", text(hex(&input))),
        ("reason", text(failure_name(reason))),
        ("error", text(output::bounded_error(error))),
        ("candidate", Value::Null),
    ])
    .encode(artifact::MAX_RECEIPT_BYTES)
    .map(String::into_bytes)
    .map_err(str::to_owned)
}

fn parse_failure(
    bytes: &[u8],
    original: &NativeTaskClaimRequest,
    input: [u8; 32],
) -> Result<(WorkspaceFailureReason, String), String> {
    let value = json::parse(bytes).map_err(str::to_owned)?;
    let fields = value.object().ok_or("invalid failure receipt")?;
    let string = |name: &str| {
        fields
            .get(name)
            .and_then(Value::text)
            .ok_or("invalid failure receipt")
    };
    if fields.len() != 7
        || string("profile")? != "native-task-candidate-failure-v1"
        || string("request_id")? != hex(&original.request_id())
        || string("run_commitment")? != hex(&original.expected_run())
        || string("input_commitment")? != hex(&input)
        || fields.get("candidate") != Some(&Value::Null)
    {
        return Err("failure receipt differs from original candidate request".into());
    }
    let reason = match string("reason")? {
        "cancelled" => WorkspaceFailureReason::Cancelled,
        "refused" => WorkspaceFailureReason::Refused,
        "resource_limit" => WorkspaceFailureReason::ResourceLimit,
        "persistence" => WorkspaceFailureReason::Persistence,
        _ => return Err("unsupported candidate failure reason".into()),
    };
    Ok((reason, output::bounded_error(string("error")?)))
}

const fn failure_name(reason: WorkspaceFailureReason) -> &'static str {
    match reason {
        WorkspaceFailureReason::Cancelled => "cancelled",
        WorkspaceFailureReason::Refused => "refused",
        WorkspaceFailureReason::ResourceLimit => "resource_limit",
        WorkspaceFailureReason::Persistence => "persistence",
    }
}

#[cfg(test)]
mod tests;
