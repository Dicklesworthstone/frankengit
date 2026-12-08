//! Durable native task history, cross-head transfer, and passive transfer recovery.

use std::path::Path;

use fgit_agent::native_tasks::{
    NativeTaskHistoryEntry, NativeTaskHistoryKind, NativeTaskPosition, NativeTaskRefusal,
    NativeTaskStore,
};
use fgit_agent::run_checkpoint::RunCheckpoint;
use fgit_agent::{
    AuthorityReadReceipt, ClassSet, CrossHeadTaskTransferExecution,
    CrossHeadTaskTransferPersistenceOutcome, IntentRun, LogicalTime, RunId, TaskPhase,
    TaskProjectionAssignment,
};
use fgit_crypto::sha256_digest;
use fgit_node::{NodeRequestContext, OneNode};
use fgit_resource::ResourceVector;
use fgit_schema::json::{Value, number, object, text};

use super::{Clock, Options, OriginalRequest, Report, authenticate, files, output, restore};
use crate::agent_tasks::hex;

pub(super) fn history(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    expected: Option<NativeTaskPosition>,
    report: &mut Report,
    now: &dyn Fn() -> Result<LogicalTime, NativeTaskRefusal>,
) -> Result<(), String> {
    report.put("task_mutated", Value::Bool(false));
    report.put("read_only", Value::Bool(true));
    let (_, authority) = authenticate(node, request, clock)?;
    let mut store = NativeTaskStore::open(
        &options.directory,
        &authority,
        options.sponsor,
        expected,
        now,
    )
    .map_err(|error| error.to_string())?;
    let entries = store.history().map_err(|error| error.to_string())?;
    let view = store.view().map_err(|error| error.to_string())?;
    report.put("authority_receipt", output::authority(&authority)?);
    report.put("entry_count", number(entries.len() as u64));
    report.put(
        "entries",
        Value::Array(entries.iter().map(history_entry).collect()),
    );
    report.observe(&view, false);
    clock.check(request)?;
    report.finish("observed", 0);
    Ok(())
}

pub(super) struct TransferParams<'a> {
    pub source: &'a OriginalRequest,
    pub scope: ClassSet,
    pub budget: ResourceVector,
    pub lifetime_secs: u64,
    pub max_hops: usize,
    pub receiver_run_file: &'a Path,
}

pub(super) fn transfer(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    params: TransferParams<'_>,
    report: &mut Report,
    now: &dyn Fn() -> Result<LogicalTime, NativeTaskRefusal>,
) -> Result<(), String> {
    let TransferParams {
        source,
        scope,
        budget,
        lifetime_secs,
        max_hops,
        receiver_run_file,
    } = params;
    let destination = files::Destination::prepare(receiver_run_file, &options.directory)?;
    let (source_prepared, source_run) = restore(node, request, clock, options, source)?;
    report.put(
        "source_request",
        output::request(&source_prepared, &source.file),
    );
    report.put("source_run", output::run(&source_run)?);
    let source_authority = source_run
        .authority_read_receipt()
        .ok_or("source run lacks authority receipt")?;

    let current = node
        .runtime()
        .block_on(node.authenticate_authority_head_descendant_in(
            request,
            source_authority.authority_head_id(),
            source_authority.authority_head_generation(),
            max_hops,
        ))
        .map_err(|error| format!("descendant authority proof refused: {error}"))?;
    let transferred_at = clock.now();
    let receiver_authority = AuthorityReadReceipt::from_authenticated_head(
        current.authenticated(),
        transferred_at,
        sha256_digest(b"frankengit/native-agent-task-host/v1"),
    )
    .map_err(|error| error.to_string())?;
    report.put(
        "receiver_authority_receipt",
        output::authority(&receiver_authority)?,
    );

    let requested_expiry = LogicalTime::new(
        lifetime_secs
            .checked_mul(1_000_000_000)
            .and_then(|nanos| transferred_at.value().checked_add(nanos))
            .ok_or("receiver run expiry overflow")?,
    );
    // Attenuation: clamp expiry to both the source run and source claim lease
    // expiry so a transfer never outlives the source lease; refuse if expired.
    let receiver_expiry = LogicalTime::new(
        requested_expiry
            .value()
            .min(source_run.expiry().value())
            .min(source_prepared.expires_at().value()),
    );
    if receiver_expiry <= transferred_at {
        return Err("source run has already expired; cross-head transfer refused".into());
    }
    let seed = IntentRun::new_authenticated(
        RunId::new(0),
        receiver_authority.clone(),
        scope,
        budget,
        receiver_expiry,
    )
    .map_err(|error| error.to_string())?;
    let mut id_preimage = b"frankengit/native-agent-task-transfer-run/v1\0".to_vec();
    id_preimage.extend_from_slice(
        seed.commitment()
            .map_err(|error| error.to_string())?
            .as_bytes(),
    );
    id_preimage.extend_from_slice(&source.request_id);
    id_preimage.extend_from_slice(current.ancestry().receipt_id().as_bytes());
    let digest = sha256_digest(&id_preimage);
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&digest[..16]);
    let receiver_run = IntentRun::new_authenticated(
        RunId::new(u128::from_be_bytes(id_bytes)),
        receiver_authority.clone(),
        scope,
        budget,
        receiver_expiry,
    )
    .map_err(|error| error.to_string())?;

    let receiver_checkpoint = RunCheckpoint::capture(&receiver_run, current.authenticated())
        .map_err(|error| format!("cannot capture receiver run checkpoint: {error}"))?;
    let checkpoint_bytes = receiver_checkpoint
        .encode()
        .map_err(|error| format!("cannot encode receiver run checkpoint: {error}"))?;

    let mut store = NativeTaskStore::open(
        &options.directory,
        &receiver_authority,
        options.sponsor,
        Some(source_prepared.claimed_position()),
        now,
    )
    .map_err(|error| error.to_string())?;
    // Validate the complete handoff capsule, attenuation, descendant ancestry,
    // and journal bindings under the held lock BEFORE writing any file on disk.
    let envelope = store
        .prepare_cross_head_transfer(
            &source_prepared,
            &source_run,
            &receiver_run,
            current.ancestry(),
            transferred_at,
        )
        .map_err(|error| error.to_string())?;
    report.put("receiver_run", output::run(&receiver_run)?);
    report.put("receiver_run_file", Value::Null);
    report.put("status", text("transfer_pending"));

    // Only persist the receiver run checkpoint when the locked task row still
    // matches the transfer predecessor; on a stale/conflicting row, skip file
    // creation so commit_cross_head_transfer returns a clean Conflict (exit 3)
    // without leaving a stray checkpoint file on disk.
    let current_view = store.view().map_err(|error| error.to_string())?;
    let will_apply = *current_view.snapshot.generation() == envelope.previous_generation()
        && current_view.snapshot.lease().is_some();
    let mut wrote_receiver_file = false;
    if will_apply {
        clock.check(request)?;
        destination.write(&checkpoint_bytes)?;
        wrote_receiver_file = true;
        report.put(
            "receiver_run_file",
            text(destination.path().to_string_lossy()),
        );
    }

    let outcome = store
        .commit_cross_head_transfer(envelope)
        .map_err(|error| error.to_string())?;
    report.put("journal_position", output::position(outcome.position));
    report.put("activation", Value::Null);
    report.put("activation_required", Value::Bool(true));
    report.put("receiver_plan_inherited", Value::Bool(false));

    match &outcome.persistence {
        CrossHeadTaskTransferPersistenceOutcome::Persisted(persisted) => {
            if !wrote_receiver_file {
                clock.check(request)?;
                destination.write(&checkpoint_bytes)?;
                report.put(
                    "receiver_run_file",
                    text(destination.path().to_string_lossy()),
                );
            }
            let receipt = persisted.receipt();
            report.put(
                "transfer",
                object([
                    ("status", text("confirmed")),
                    (
                        "transfer_receipt_id",
                        text(hex(receipt.receipt_id().as_bytes())),
                    ),
                    ("envelope_id", text(hex(receipt.envelope_id().as_bytes()))),
                    (
                        "acceptance_id",
                        text(hex(receipt.acceptance_id().as_bytes())),
                    ),
                    (
                        "ancestry_receipt_id",
                        text(hex(receipt.ancestry_receipt_id().as_bytes())),
                    ),
                    (
                        "previous_generation",
                        text(hex(&receipt.previous_generation())),
                    ),
                    (
                        "resulting_generation",
                        text(hex(&receipt.resulting_generation())),
                    ),
                    ("write", output::write(persisted.write_disposition())),
                    ("flush", output::flush(persisted.flush_disposition())),
                ]),
            );
            report.put("snapshot", output::snapshot(persisted.snapshot()));
            report.finish("transferred", 0);
        }
        CrossHeadTaskTransferPersistenceOutcome::Conflict { execution, .. } => {
            report.put("transfer", transfer_execution(execution));
            report.finish("conflict", 3);
        }
        CrossHeadTaskTransferPersistenceOutcome::NeedsReconciliation { execution, .. } => {
            report.put("transfer", transfer_execution(execution));
            report.finish("needs_reconciliation", 4);
        }
    }
    clock.check(request)?;
    Ok(())
}

pub(super) fn recover_transfer(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    expected_envelope: &[u8; 32],
    expected: Option<NativeTaskPosition>,
    report: &mut Report,
    now: &dyn Fn() -> Result<LogicalTime, NativeTaskRefusal>,
) -> Result<(), String> {
    report.put("task_mutated", Value::Bool(false));
    report.put("recovery_only", Value::Bool(true));
    report.put("activation", Value::Null);
    let (_, authority) = authenticate(node, request, clock)?;
    let mut store = NativeTaskStore::open(
        &options.directory,
        &authority,
        options.sponsor,
        expected,
        now,
    )
    .map_err(|error| error.to_string())?;
    report.put("authority_receipt", output::authority(&authority)?);
    match store.recover_cross_head_transfer(expected_envelope) {
        Ok(recovered) => {
            report.observe(&recovered.current, false);
            report.put(
                "original_transfer",
                object([
                    ("status", text("observed")),
                    ("envelope_id", text(hex(&recovered.envelope_id))),
                    ("acceptance_id", text(hex(&recovered.acceptance_id))),
                    (
                        "ancestry_receipt_id",
                        text(hex(&recovered.ancestry_receipt_id)),
                    ),
                    (
                        "receiver_run_id",
                        text(recovered.receiver_run_id.to_string()),
                    ),
                    (
                        "receiver_run_commitment",
                        text(hex(&recovered.receiver_run_commitment)),
                    ),
                    (
                        "previous_generation",
                        text(hex(&recovered.previous_generation)),
                    ),
                    (
                        "resulting_generation",
                        text(hex(&recovered.resulting_generation)),
                    ),
                    (
                        "observed_at_logical_time",
                        number(recovered.observed_at.value()),
                    ),
                    ("position", output::position(recovered.position)),
                ]),
            );
            report.put(
                "transfer_is_current",
                Value::Bool(recovered.transfer_is_current),
            );
            report.finish("recovered", 0);
            clock.check(request)?;
        }
        Err(NativeTaskRefusal::NotObserved) => {
            report.observe(&store.view().map_err(|error| error.to_string())?, false);
            report.put("original_transfer", Value::Null);
            report.finish("not_observed", 2);
            clock.check(request)?;
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

fn transfer_execution(execution: &CrossHeadTaskTransferExecution) -> Value {
    match execution {
        CrossHeadTaskTransferExecution::Confirmed {
            receipt,
            write,
            flush,
        } => object([
            ("status", text("confirmed")),
            ("envelope_id", text(hex(receipt.envelope_id().as_bytes()))),
            ("write", output::write(*write)),
            ("flush", output::flush(*flush)),
        ]),
        CrossHeadTaskTransferExecution::Conflict {
            envelope_id,
            write,
            current_generation,
            ..
        } => object([
            ("status", text("conflict")),
            ("envelope_id", text(hex(envelope_id.as_bytes()))),
            ("write", output::write(*write)),
            ("current_generation", text(hex(current_generation))),
        ]),
        CrossHeadTaskTransferExecution::NeedsReconciliation {
            envelope_id,
            stage,
            write,
            flush,
            cause,
            ..
        } => object([
            ("status", text("needs_reconciliation")),
            ("envelope_id", text(hex(envelope_id.as_bytes()))),
            ("stage", text(format!("{stage:?}"))),
            ("write", output::write(*write)),
            ("flush", output::flush(*flush)),
            ("cause", text(format!("{cause:?}"))),
        ]),
    }
}

fn history_entry(entry: &NativeTaskHistoryEntry) -> Value {
    let kind = match entry.kind {
        NativeTaskHistoryKind::Claim => "claim",
        NativeTaskHistoryKind::Release => "release",
        NativeTaskHistoryKind::CrossHeadTransfer => "cross_head_transfer",
    };
    object([
        ("entry_index", number(entry.entry_index)),
        ("kind", text(kind)),
        ("before_generation", text(hex(&entry.before_generation))),
        ("after_generation", text(hex(&entry.after_generation))),
        ("before_phase", text(phase_str(entry.before_phase))),
        ("after_phase", text(phase_str(entry.after_phase))),
        (
            "before_assignment",
            assignment_json(entry.before_assignment),
        ),
        ("after_assignment", assignment_json(entry.after_assignment)),
        ("has_lease_after", Value::Bool(entry.has_lease_after)),
        ("envelope_id", text(hex(&entry.envelope_id))),
        (
            "transition_or_acceptance_id",
            text(hex(&entry.transition_or_acceptance_id)),
        ),
        (
            "inner_or_ancestry_id",
            text(hex(&entry.inner_or_ancestry_id)),
        ),
        (
            "observed_at_logical_time",
            number(entry.observed_at.value()),
        ),
        ("position", output::position(entry.position)),
    ])
}

fn assignment_json(assignment: TaskProjectionAssignment) -> Value {
    match assignment {
        TaskProjectionAssignment::Unassigned => text("unassigned"),
        TaskProjectionAssignment::Assigned {
            run_id,
            run_commitment,
        } => object([
            ("run_id", text(run_id.to_string())),
            ("run_commitment", text(hex(run_commitment.as_bytes()))),
        ]),
    }
}

const fn phase_str(phase: TaskPhase) -> &'static str {
    match phase {
        TaskPhase::Open => "open",
        TaskPhase::InProgress => "in_progress",
        TaskPhase::ImplementationReady => "implementation_ready",
        TaskPhase::VerificationPending => "verification_pending",
        TaskPhase::Rework => "rework",
        TaskPhase::Verified => "verified",
        TaskPhase::Closed => "closed",
        TaskPhase::Superseded => "superseded",
    }
}
