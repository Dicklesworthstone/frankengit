//! Passive observation of one original native task run and its responsibility.
use super::options::{EffectObservation, Options, OriginalRequest};
use super::{Clock, Report, output};
use crate::agent_tasks::hex;
use fgit_agent::native_tasks::{
    NativeTaskRefusal, NativeTaskSituation, NativeTaskStore, SITUATION_PROFILE,
};
use fgit_agent::{EffectResolutionAction, RunReconciliationReadiness, RunReconciliationReport};
use fgit_node::agent_situation::{AgentSituationCollectionRequest, AgentSituationDisclosurePolicy};
use fgit_node::{NodeRequestContext, OneNode};
use fgit_resource::ResourceVector;
use fgit_schema::json::{Value, number, object, text};
use fgit_types::RefName;

pub(super) fn collect(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    journal: Option<&EffectObservation>,
    report: &mut Report,
) -> Result<(), String> {
    let (saved, run) = super::restore(node, request, clock, options, original)?;
    report.put("request", output::request(&saved, &original.file));
    report.put("run", output::run(&run)?);
    super::current_source(node, request, clock, &run)?;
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
        Some(saved.before_position()),
        &now,
    )
    .map_err(|error| error.to_string())?;
    let observed = match journal {
        Some(selected) => super::patch::with_situation_journal(
            node,
            request,
            clock,
            &run,
            &selected.directory,
            selected.tail,
            |history| {
                task.collect_situation(&run, Some(history))
                    .map_err(|error| error.to_string())
            },
        )?,
        None => task
            .collect_situation(&run, None)
            .map_err(|error| error.to_string())?,
    };
    // Do not label a historical source read as current after either the task
    // directory or repository head changes during the observation.
    super::current_source(node, request, clock, &run)?;
    task.verify_directory_binding(&options.directory)
        .map_err(|error| error.to_string())?;
    clock.check(request)?;
    report.observe(observed.view(), false);
    report.put("situation", receipt(&observed));
    report.put("situation_readiness", text(observed.readiness().label()));
    // Collect live 10-component generation-bound situation from real node
    // product sources (`OneNode::collect_agent_situation_in`), without
    // disturbing the locked task-store observation above.
    if let Ok(target_ref) = RefName::try_new(b"refs/heads/main") {
        let mut live_req = AgentSituationCollectionRequest::new(
            &run,
            observed.receipt().observed_at(),
            target_ref,
        );
        live_req.principal = Some(options.sponsor);
        live_req.disclosure = AgentSituationDisclosurePolicy::full_authorized();
        if let Ok(live) = node
            .runtime()
            .block_on(node.collect_agent_situation_in(request, &live_req))
        {
            report.put(
                "live_node_situation",
                object([
                    (
                        "situation_id",
                        text(hex(live.receipt.situation_id().as_bytes())),
                    ),
                    (
                        "observed_component_count",
                        number(live.receipt.observed_component_count() as u64),
                    ),
                    (
                        "omitted_component_count",
                        number(live.receipt.omitted_component_count() as u64),
                    ),
                    (
                        "pinned_commit_oid",
                        live.pinned_commit_oid
                            .map(|oid| text(oid.to_string()))
                            .unwrap_or(Value::Null),
                    ),
                    ("log_line_json", text(live.to_json_log_line())),
                ]),
            );
        }
    }
    report.put("work_eligibility", text("not_observed"));
    report.put("control_pulse", Value::Null);
    report.put("fresh_claim_authorized", Value::Bool(false));
    report.put("dispatch_authorized", Value::Bool(false));
    report.put("budget_replenished", Value::Bool(false));
    report.put(
        "native_attempt_reissuable",
        journal.map(|_| Value::Bool(false)).unwrap_or(Value::Null),
    );
    report.put(
        "effect_journal",
        journal
            .map(|selected| text(selected.directory.to_string_lossy()))
            .unwrap_or(Value::Null),
    );
    report.put(
        "independent_effect_tail_verified",
        Value::Bool(observed.effect_position().is_some()),
    );
    report.put("observation_only", Value::Bool(true));
    report.finish("situation_observed", 0);
    Ok(())
}

fn receipt(value: &NativeTaskSituation) -> Value {
    let receipt = value.receipt();
    object([
        ("profile", text(SITUATION_PROFILE)),
        ("situation_id", text(hex(receipt.situation_id().as_bytes()))),
        (
            "observed_at_logical_time",
            number(receipt.observed_at().value()),
        ),
        (
            "source_head_id",
            text(
                receipt
                    .authority_read_receipt()
                    .authority_head_id()
                    .to_string(),
            ),
        ),
        (
            "source_head_generation",
            number(
                receipt
                    .authority_read_receipt()
                    .authority_head_generation()
                    .get(),
            ),
        ),
        (
            "observed_component_count",
            number(receipt.observed_component_count() as u64),
        ),
        (
            "omitted_component_count",
            number(receipt.omitted_component_count() as u64),
        ),
        (
            "components",
            Value::Array(
                receipt
                    .components()
                    .iter()
                    .map(|component| {
                        object([
                            ("kind", text(component.kind().label())),
                            ("observed", Value::Bool(component.is_observed())),
                            (
                                "basis_head_id",
                                component
                                    .basis_head_id()
                                    .map(|head| text(head.to_string()))
                                    .unwrap_or(Value::Null),
                            ),
                            (
                                "generation_commitment",
                                component
                                    .generation_commitment()
                                    .map(|root| text(hex(&root)))
                                    .unwrap_or(Value::Null),
                            ),
                            (
                                "omission_reason",
                                component
                                    .omission_reason()
                                    .map(|reason| text(reason.label()))
                                    .unwrap_or(Value::Null),
                            ),
                            (
                                "omission_detail_commitment",
                                component
                                    .omission_detail_commitment()
                                    .map(|root| text(hex(&root)))
                                    .unwrap_or(Value::Null),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "effect_inventory_complete",
            Value::Bool(value.reconciliation().is_some()),
        ),
        (
            "effect_position",
            value
                .effect_position()
                .map(|position| {
                    object([
                        ("entries", number(position.entries)),
                        ("bytes", number(position.bytes)),
                        ("digest", text(hex(&position.digest))),
                    ])
                })
                .unwrap_or(Value::Null),
        ),
        (
            "obligations",
            value
                .reconciliation()
                .map(obligations)
                .unwrap_or(Value::Null),
        ),
    ])
}

fn obligations(value: &RunReconciliationReport) -> Value {
    // Native attempts normally have one effect. Keep a strict disclosure bound
    // for a larger valid history while retaining complete accounting and root.
    const MAX_EFFECT_DETAILS: usize = 32;
    let counts = value.counts();
    object([
        ("report_id", text(hex(value.report_id().as_bytes()))),
        (
            "run_open_at_observation",
            Value::Bool(value.run_open_at_observation()),
        ),
        (
            "readiness",
            text(match value.readiness() {
                RunReconciliationReadiness::Ready => "ready",
                RunReconciliationReadiness::ReservationAbortRequired => {
                    "reservation_abort_required"
                }
                RunReconciliationReadiness::EffectReconciliationRequired => {
                    "effect_reconciliation_required"
                }
                RunReconciliationReadiness::EscalationResolutionRequired => {
                    "escalation_resolution_required"
                }
                RunReconciliationReadiness::ContainmentFailure => "containment_failure",
            }),
        ),
        ("total", number(u64::from(counts.total()))),
        ("unsettled", number(u64::from(counts.unsettled()))),
        ("reserved", number(u64::from(counts.reserved()))),
        (
            "committed_or_deferred",
            number(u64::from(counts.committed_or_deferred())),
        ),
        ("escalated", number(u64::from(counts.escalated()))),
        ("acknowledged", number(u64::from(counts.acknowledged()))),
        ("aborted", number(u64::from(counts.aborted()))),
        (
            "terminally_failed",
            number(u64::from(counts.terminally_failed())),
        ),
        ("leaked", number(u64::from(counts.leaked()))),
        (
            "cumulative_budget_reserved",
            budget(value.cumulative_budget_reserved()),
        ),
        (
            "cumulative_budget_consumed",
            budget(value.cumulative_budget_consumed()),
        ),
        (
            "omitted_effect_details",
            number(value.effects().len().saturating_sub(MAX_EFFECT_DETAILS) as u64),
        ),
        (
            "effects",
            Value::Array(
                value
                    .effects()
                    .iter()
                    .take(MAX_EFFECT_DETAILS)
                    .map(|effect| {
                        let record = effect.record();
                        object([
                            ("effect_id", text(record.effect_id.to_string())),
                            ("operation", text(record.operation.as_str())),
                            ("input_commitment", text(hex(&record.input_commitment))),
                            ("state", text(format!("{:?}", record.obligation_state))),
                            (
                                "required_action",
                                text(match effect.required_action() {
                                    EffectResolutionAction::NoFurtherAction => "none",
                                    EffectResolutionAction::AbortReservation => "abort_reservation",
                                    EffectResolutionAction::ReconcileCommittedEffect => {
                                        "reconcile_committed_effect"
                                    }
                                    EffectResolutionAction::ResolveEscalation => {
                                        "resolve_escalation"
                                    }
                                    EffectResolutionAction::ContainLeak => "contain_leak",
                                }),
                            ),
                            (
                                "terminal_outcome",
                                record
                                    .terminal_outcome
                                    .map(|outcome| text(format!("{outcome:?}")))
                                    .unwrap_or(Value::Null),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn budget(value: ResourceVector) -> Value {
    Value::Object(
        value
            .pairs()
            .into_iter()
            .map(|(grade, amount)| (grade.as_str().to_owned(), number(amount)))
            .collect(),
    )
}
