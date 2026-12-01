//! Passive recovery of an exact historical task transition.
use super::{
    Clock, NativeTaskRefusal, NativeTaskStore, NodeRequestContext, OneNode, Options,
    OriginalRequest, Report, output, restore,
};
use fgit_agent::native_tasks::NativeTaskTransitionReceipt;
use fgit_agent::{LogicalTime, TaskReleaseDisposition};
use fgit_schema::json::{Value, object, text};

pub(super) fn recover(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    disposition: Option<TaskReleaseDisposition>,
    report: &mut Report,
    now: &dyn Fn() -> Result<LogicalTime, NativeTaskRefusal>,
) -> Result<(), String> {
    report.put("task_mutated", Value::Bool(false));
    report.put("activation", Value::Null);
    report.put("recovery_only", Value::Bool(true));
    let (prepared, run) = restore(node, request, clock, options, original)?;
    report.put("request", output::request(&prepared, &original.file));
    report.put("run", output::run(&run)?);
    let authority = run
        .authority_read_receipt()
        .ok_or("original run lacks authority")?;
    let mut store = NativeTaskStore::open(
        &options.directory,
        authority,
        options.sponsor,
        Some(prepared.before_position()),
        now,
    )
    .map_err(|error| error.to_string())?;
    let recovered = match disposition {
        Some(disposition) => store
            .recover_release(
                &prepared,
                &run,
                &original.request_id,
                &original.run,
                disposition,
            )
            .map(|outcome| {
                report.observe(&outcome.current, false);
                report.put("original_claim", transition(&outcome.original_claim));
                report.put("original_outcome", transition(&outcome.original));
                report.put(
                    "original_is_current",
                    Value::Bool(outcome.release_is_current),
                );
                report.put(
                    "disposition",
                    text(match outcome.disposition {
                        TaskReleaseDisposition::ReturnToOpen => "open",
                        TaskReleaseDisposition::RequireRework => "rework",
                    }),
                );
                report.put("controller_cancellation_certified", Value::Bool(false));
            }),
        None => store
            .recover_claim(&prepared, &run, &original.request_id, &original.run)
            .map(|outcome| {
                report.observe(&outcome.current, false);
                report.put("original_outcome", transition(&outcome.original));
                report.put("original_is_current", Value::Bool(outcome.claim_is_current));
            }),
    };
    match recovered {
        Ok(()) => {
            report.finish("recovered", 0);
            // A later cancellation cannot erase the verified historical fact.
            clock.check(request)?;
        }
        Err(NativeTaskRefusal::NotObserved) => {
            report.observe(&store.view().map_err(|error| error.to_string())?, false);
            report.put("original_outcome", Value::Null);
            report.finish("not_observed", 2);
            clock.check(request)?;
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

fn transition(value: &NativeTaskTransitionReceipt) -> Value {
    object([
        ("status", text("observed")),
        (
            "envelope_id",
            text(crate::agent_tasks::hex(
                value.envelope.envelope_id().as_bytes(),
            )),
        ),
        ("journal_position", output::position(value.position)),
        ("before", output::snapshot(value.envelope.before_snapshot())),
        ("after", output::snapshot(value.envelope.after_snapshot())),
    ])
}
