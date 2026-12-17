//! Finish only a retained native outcome's original ACK. The committed prefix
//! and live typed receipt must have survived independently of the local files.

use super::{
    Clock, EffectJournalPosition, Format, NativeTaskClaimRequest, NativeTaskRefusal,
    NativeTaskStore, NodeRequestContext, OneNode, Options, OriginalRequest, Report, Value,
    WorkspaceEffectFailure, WorkspaceEffectOutcome, WorkspaceEffectOutput, WorkspaceEffectRequest,
    artifact, custody, effect_id, effect_position, hex, number, object, output, parse_failure,
    sha256_digest, spec, text,
};
use fgit_node::agent_journal::NativeRecoveredWorkspaceRefusal;

pub(in super::super) fn reconcile(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    input: [u8; 32],
    tail: EffectJournalPosition,
    expected_receipt: [u8; 32],
    report: &mut Report,
) -> Result<(), String> {
    let (saved, run) = super::super::restore(node, request, clock, options, original)?;
    report.put("request", output::request(&saved, &original.file));
    report.put("run", output::run(&run)?);
    let now = || {
        clock
            .check(request)
            .map(|()| clock.now())
            .map_err(|_| NativeTaskRefusal::Cancelled)
    };
    // Observe historical claim custody; do not persist or activate a claim.
    // Later release, another owner, or source advancement does not erase debt.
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
    report.put("native_attempt_reissuable", Value::Bool(false));
    let owner = node
        .runtime()
        .block_on(node.open_recovered_agent_workspace_in(
            request,
            directory.path(),
            run.run_id(),
            &original.run,
            tail,
        ))
        .map_err(|error| error.to_string())?;
    if owner.original_run() != &run {
        return Err("workspace cleanup restored a different original run".into());
    }
    report.put("effect_reconciliation_basis", effect_position(tail));
    report.put("independent_effect_prefix_verified", Value::Bool(true));
    // The journal owner holds its exclusive lock during these actual reads.
    let spec = spec::Spec::parse(
        &directory.read("input.json", spec::MAX_SPEC_BYTES)?,
        options.format,
    )?;
    let retained = read_outcome(&directory, &saved, &spec, input, options.format)?;
    let effect = WorkspaceEffectRequest::new(
        effect_id(&saved.expected_run()),
        None,
        spec.expected,
        input,
        run.resource_budget(),
    );
    clock.check(request)?;
    directory.check()?;
    task.verify_directory_binding(&options.directory)
        .map_err(|error| error.to_string())?;
    report.finish("outcome_acknowledgement_pending", 4);
    let settled = match owner.acknowledge(&effect, retained.outcome, &expected_receipt, clock.now())
    {
        Ok(settled) => settled,
        Err(error @ NativeRecoveredWorkspaceRefusal::Persistence(_)) => {
            // This pin was checked against the original typed receipt before
            // persistence. Keep the known local outcome and unknown ACK distinct.
            report.put("effect_receipt", text(hex(&expected_receipt)));
            report.put("local_outcome_retained", Value::Bool(true));
            report.finish("needs_reconciliation", 4);
            return Err(error.to_string());
        }
        Err(error) => {
            report.finish("outcome_acknowledgement_refused", 2);
            return Err(error.to_string());
        }
    };
    report.put(
        "effect_position",
        effect_position(settled.recovered.journal().position()),
    );
    report.put(
        "effect_receipt",
        text(hex(settled.observation.commitment())),
    );
    report.put("independent_effect_receipt_verified", Value::Bool(true));
    report.put("effect_settled", Value::Bool(true));
    report.put(
        "already_acknowledged",
        Value::Bool(settled.already_acknowledged),
    );
    report.put("attempt_budget_consumed", Value::Bool(true));
    report.put("candidate", retained.candidate);
    if let Some(failure) = retained.failure {
        report.put("failure", text(failure));
    }
    let reconciled = settled
        .recovered
        .reconciliation_report(clock.now())
        .map_err(|error| error.to_string())?;
    report.put(
        "effect_responsibility_quiescent",
        Value::Bool(matches!(
            reconciled.readiness(),
            fgit_agent::RunReconciliationReadiness::Ready,
        )),
    );
    // The durable facts remain in the response even if final custody or request
    // checks fail. They must never be mistaken for a rollback or a fresh slot.
    directory.check()?;
    task.verify_directory_binding(&options.directory)
        .map_err(|error| error.to_string())?;
    clock.check(request)?;
    report.finish("outcome_acknowledged", 0);
    Ok(())
}

pub(super) struct RetainedOutcome {
    pub(super) outcome: WorkspaceEffectOutcome,
    candidate: Value,
    failure: Option<String>,
}

pub(super) fn read_outcome(
    directory: &custody::Directory,
    original: &NativeTaskClaimRequest,
    spec: &spec::Spec,
    input: [u8; 32],
    format: Format,
) -> Result<RetainedOutcome, String> {
    match (
        directory.has("candidate.fgpatch")?,
        directory.has("failure.json")?,
    ) {
        (true, false) => {
            let bytes = directory.read("candidate.fgpatch", artifact::MAX_ARTIFACT_BYTES)?;
            let archive = artifact::decode(&bytes, original, spec, input, format)?;
            let output = WorkspaceEffectOutput::from_retained_bytes(
                archive.candidate,
                archive.tree,
                archive.bundle,
                archive.receipt,
            )
            .map_err(|error| error.to_string())?;
            Ok(RetainedOutcome {
                outcome: WorkspaceEffectOutcome::Candidate(output),
                candidate: object([
                    ("commit", text(archive.candidate.to_string())),
                    ("tree", text(archive.tree.to_string())),
                    ("bundle_sha256", text(hex(&sha256_digest(archive.bundle)))),
                    ("bundle_bytes", number(archive.bundle.len() as u64)),
                ]),
                failure: None,
            })
        }
        (false, true) => {
            let bytes = directory.read("failure.json", artifact::MAX_RECEIPT_BYTES)?;
            let (reason, error) = parse_failure(&bytes, original, input)?;
            let failure = WorkspaceEffectFailure::from_retained_bytes(reason, &bytes)
                .map_err(|error| error.to_string())?;
            Ok(RetainedOutcome {
                outcome: WorkspaceEffectOutcome::Failed(failure),
                candidate: Value::Null,
                failure: Some(error),
            })
        }
        (false, false) => {
            Err("original attempt has no retained outcome; cleanup cannot rerun it".into())
        }
        (true, true) => Err("original attempt has conflicting retained outcome files".into()),
    }
}
