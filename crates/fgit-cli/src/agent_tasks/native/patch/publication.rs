//! Separately approved exact checked-candidate publication through native
//! admission. The ordinary seal/terminal history owns retry responsibility;
//! this adapter creates no second publication journal or authority protocol.
mod spec;
use super::super::options::{CheckRequest, PublicationRequest};
use super::{Clock, NodeRequestContext, OneNode, Options, Report, files, hex};
use fgit_admission::AdmissionResult;
use fgit_schema::json::{Value, number, object, text};
use fgit_types::DecisionOutcome;
use spec::{MAX_SPEC_BYTES, Spec};
#[cfg(target_os = "linux")]
use std::cell::Cell;

fn begin(report: &mut Report) {
    report.put("process_execution_started", Value::Bool(false));
    report.put("observed_process_execution_started", Value::Null);
    report.put("execution_retried", Value::Bool(false));
    report.put("original_run_resumed", Value::Bool(false));
    report.put("publication_authorized", Value::Bool(false));
    report.put("publication_authority", text("trusted-local-operator"));
    report.put("publication_dispatched", Value::Bool(false));
    report.put("publication_recovered", Value::Bool(false));
    report.put("publication_outcome_known", Value::Bool(false));
    report.put("repository_published", Value::Null);
    report.put("publication_terminal", Value::Null);
    report.put("canonical_check_published", Value::Bool(false));
    report.finish("publication_refused", 2);
}

fn selection(
    options: &Options,
    publication: &PublicationRequest,
    report: &mut Report,
) -> Result<(Spec, [u8; 32]), String> {
    let spec = Spec::parse(
        &files::read(&publication.spec, MAX_SPEC_BYTES, true)?,
        &publication.expected_spec,
        options.format,
    )?;
    let key = spec.idempotency_key(options, &publication.approval)?;
    report.put("publication_idempotency_key", text(hex(&key)));
    report.put(
        "publication_spec_sha256",
        text(hex(&publication.expected_spec)),
    );
    report.put(
        "publication_approval_root",
        text(hex(&publication.approval)),
    );
    report.put(
        "publication_request",
        object([
            ("publisher", text(spec.publisher.to_string())),
            ("source_ref_hex", text(hex(spec.reference.as_bytes()))),
            ("expected_base", text(spec.base.to_string())),
            ("candidate_commit", text(spec.candidate.to_string())),
            ("candidate_tree", text(spec.tree.to_string())),
            ("bundle_sha256", text(hex(&spec.bundle_sha256))),
            (
                "check_receipt_sha256",
                text(hex(&spec.check_receipt_sha256)),
            ),
            ("dispatch_before_unix_nanos", number(spec.dispatch_before())),
        ]),
    );
    Ok((spec, key))
}

/// Resolve before opening task/check/candidate files or consulting approval
/// expiry. Undecided is never evidence of non-publication or permission to
/// change identity. Any fresh continuation uses the SAME ordinary native key.
fn historical(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    spec: &Spec,
    key: &[u8; 32],
    report: &mut Report,
) -> Result<Option<AdmissionResult>, String> {
    clock.check(request)?;
    node.runtime()
        .block_on(node.recover_workspace_bundle_publication_in(
            request,
            spec.publisher,
            key,
            &spec.reference,
            spec.base,
            spec.candidate,
        ))
        .map_err(|error| {
            report.finish("publication_needs_reconciliation", 4);
            error.to_string()
        })
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(in crate::agent_tasks::native) fn publish(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    check: &CheckRequest,
    expected_receipt: [u8; 32],
    publication: &PublicationRequest,
    report: &mut Report,
) -> Result<(), String> {
    begin(report);
    let (spec, key) = selection(options, publication, report)?;
    if let Some(result) = historical(node, request, clock, &spec, &key, report)? {
        return terminal(report, result, true);
    }
    spec.authorize_now(clock)?;
    if spec.check_receipt_sha256 != expected_receipt {
        return Err(
            "publication and check recovery require the same independent receipt pin".into(),
        );
    }
    let entered = Cell::new(false);
    let result = super::checks::with_recovered_check(
        node,
        request,
        clock,
        options,
        &check.original,
        check.input,
        check.tail,
        &check.spec,
        check.expected_spec,
        check.approval,
        expected_receipt,
        report,
        |checked, report| {
            entered.set(true);
            report.finish("publication_refused", 2);
            spec.bind(&checked)?;
            clock.check(request)?;
            spec.authorize_now(clock)?;
            report.put("publication_authorized", Value::Bool(true));
            report.put("original_budget_consumed", Value::Bool(true));
            report.put("publication_dispatched", Value::Bool(true));
            report.finish("publication_needs_reconciliation", 4);
            let candidate = checked.candidate();
            let admitted = node
                .runtime()
                .block_on(node.apply_workspace_bundle_durable_in(
                    request,
                    spec.publisher,
                    &key,
                    &spec.reference,
                    spec.base,
                    spec.candidate,
                    candidate.bundle,
                ))
                .map_err(|error| error.to_string())?;
            // An observed canonical decision survives later clock, custody,
            // shutdown or output failures. Never turn a commit back into null.
            terminal(report, admitted, false)
        },
    );
    if let Err(error) = result {
        let unresolved = report.exit >= 4;
        report.finish(
            if unresolved {
                "publication_needs_reconciliation"
            } else {
                "publication_refused"
            },
            if unresolved { 4 } else { 2 },
        );
        return Err(error);
    }
    if !entered.get() {
        // Original failed patch recovery returns a retained failure without
        // invoking consumers. Ok from that reader does not mean publication.
        report.finish("publication_refused", 2);
        return Err("no acknowledged checked candidate is available for publication".into());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
pub(in crate::agent_tasks::native) fn publish(
    _node: &OneNode,
    _request: &NodeRequestContext,
    _clock: &Clock,
    _options: &Options,
    _check: &CheckRequest,
    _expected_receipt: [u8; 32],
    _publication: &PublicationRequest,
    report: &mut Report,
) -> Result<(), String> {
    begin(report);
    Err("fresh checked task publication requires the supported Linux native check profile".into())
}

/// Read-only original-outcome recovery. In particular, this never reads the
/// positional task directory, original request, candidate bundle or check files.
pub(in crate::agent_tasks::native) fn recover_publication(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    publication: &PublicationRequest,
    report: &mut Report,
) -> Result<(), String> {
    begin(report);
    let (spec, key) = selection(options, publication, report)?;
    match historical(node, request, clock, &spec, &key, report)? {
        Some(result) => terminal(report, result, true),
        None => {
            report.finish("publication_needs_reconciliation", 4);
            Err("no canonical terminal outcome is established; recovery will not dispatch or change the original key".into())
        }
    }
}

fn terminal(report: &mut Report, result: AdmissionResult, recovered: bool) -> Result<(), String> {
    let [command] = result.commands.as_slice() else {
        report.finish("publication_needs_reconciliation", 4);
        return Err("native publication returned an unexpected outcome mapping".into());
    };
    if !result.session.atomic || result.session.tx_ids.as_slice() != [command.tx_id] {
        report.finish("publication_needs_reconciliation", 4);
        return Err("native publication returned inconsistent transaction custody".into());
    }
    let (published, outcome, rcr, code, refusal) = match command.terminal.outcome {
        DecisionOutcome::Committed {
            repository_commit_id,
        } => (
            true,
            "committed",
            text(repository_commit_id.to_string()),
            Value::Null,
            Value::Null,
        ),
        DecisionOutcome::Refused {
            code,
            refusal_record_id,
        } => (
            false,
            "refused",
            Value::Null,
            text(format!("{code:?}")),
            text(refusal_record_id.to_string()),
        ),
    };
    report.put("publication_outcome_known", Value::Bool(true));
    report.put("publication_recovered", Value::Bool(recovered));
    report.put("repository_published", Value::Bool(published));
    report.put(
        "publication_terminal",
        object([
            ("outcome", text(outcome)),
            ("tx_id", text(command.tx_id.to_string())),
            (
                "decision_sequence",
                number(command.terminal.decision_sequence.get()),
            ),
            ("repository_commit_id", rcr),
            ("refusal_code", code),
            ("refusal_record_id", refusal),
        ]),
    );
    report.finish(
        if recovered && published {
            "publication_recovered"
        } else if recovered {
            "refused_publication_recovered"
        } else if published {
            "patch_published"
        } else {
            "publication_refused"
        },
        if published { 0 } else { 2 },
    );
    Ok(())
}

#[cfg(test)]
#[path = "publication/tests.rs"]
mod tests;
