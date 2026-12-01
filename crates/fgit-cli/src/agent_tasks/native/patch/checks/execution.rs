//! One separately approved native workflow; recovery never acquires execution.
//! The independent receipt pin authenticates this local host's retained result,
//! not a canonical check, ECC, publisher, or hostile-code isolation boundary.
use super::super::{
    Clock, EffectJournalPosition, NodeRequestContext, OneNode, Options, OriginalRequest, Path,
    Report, RetainedCandidate, files, hex, with_recovered_candidate,
};
use super::spec::{MAX_SPEC_BYTES, Spec};
use fgit_crypto::{Digest, DigestAlgorithm, DigestBytes, sha256_digest};
use fgit_node::TrustedWorkflowRun;
use fgit_runner::Commitment;
use fgit_runner::coordinator::CheckRunStatus;
use fgit_runner::coordinator::delivery::journal::attempt::{
    FileWorkflowAttempt, MAX_ATTEMPT_RECEIPT_BYTES,
};
use fgit_runner::coordinator::delivery::journal::history::{
    MAX_OBSERVATION_BYTES, VerifiedLocalObservation, decode_trusted_observation,
};
use fgit_runner::coordinator::delivery::journal::{CheckJournalPin, CheckJournalScope};
use fgit_runner::workflow::{JobOutcome, LOG_FINALIZATION_TIMEOUT, WorkflowLimits, WorkflowReport};
use fgit_schema::json::{self, Value, number, object, text};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

const MAX_RECEIPT_BYTES: usize = 64 * 1024;

struct Grant {
    bytes: Vec<u8>,
    identity: [u8; 32],
    nonce: [u8; 16],
}

impl Grant {
    fn new(
        candidate: &RetainedCandidate<'_>,
        options: &Options,
        spec: &Spec,
        expected_spec: [u8; 32],
        approval: [u8; 32],
        input: [u8; 32],
        tail: EffectJournalPosition,
    ) -> Result<Self, String> {
        if approval == [0; 32] {
            return Err("check approval root must be independently supplied and nonzero".into());
        }
        let bytes = object([
            ("profile", text("native-task-check-grant-v1")),
            ("tenant_id", text(options.tenant.to_string())),
            ("repository_id", text(options.repository.to_string())),
            (
                "repository_incarnation",
                text(options.incarnation.to_string()),
            ),
            ("sponsor", text(options.sponsor.to_string())),
            ("request_id", text(hex(&candidate.original.request_id()))),
            (
                "original_run",
                text(hex(&candidate.original.expected_run())),
            ),
            ("candidate_input", text(hex(&input))),
            ("effect_entries", number(tail.entries)),
            ("effect_bytes", number(tail.bytes)),
            ("effect_digest", text(hex(&tail.digest))),
            ("effect_receipt", text(hex(&candidate.effect_receipt))),
            (
                "source_ref_hex",
                text(hex(candidate.spec.reference.as_bytes())),
            ),
            ("source_commit", text(candidate.spec.expected.to_string())),
            ("candidate_commit", text(candidate.candidate.to_string())),
            ("candidate_tree", text(candidate.tree.to_string())),
            ("bundle_sha256", text(hex(&sha256_digest(candidate.bundle)))),
            ("check_spec_sha256", text(hex(&expected_spec))),
            ("check_approval_root", text(hex(&approval))),
            ("check_spec", spec.value.clone()),
        ])
        .encode(MAX_RECEIPT_BYTES)
        .map_err(str::to_owned)?
        .into_bytes();
        let mut domain = b"frankengit/native-task-check-continuation/v1\0".to_vec();
        domain.extend_from_slice(&bytes);
        let identity = sha256_digest(&domain);
        let mut nonce = [0; 16];
        nonce.copy_from_slice(&identity[..16]);
        if nonce == [0; 16] {
            return Err("check continuation has an unsupported zero workflow identity".into());
        }
        Ok(Self {
            bytes,
            identity,
            nonce,
        })
    }

    fn workflow_directory(&self, slot: &Path) -> PathBuf {
        slot.join(format!("workflow-{}", hex(&self.nonce)))
    }

    fn disclose(&self, slot: &Path, report: &mut Report) {
        report.put("check_continuation_id", text(hex(&self.identity)));
        report.put("check_directory", text(slot.to_string_lossy()));
        report.put(
            "workflow_directory",
            text(self.workflow_directory(slot).to_string_lossy()),
        );
    }
}

fn begin(report: &mut Report) {
    report.put("process_execution_started", Value::Bool(false));
    report.put("observed_process_execution_started", Value::Null);
    report.put("execution_retried", Value::Bool(false));
    report.put("original_run_resumed", Value::Bool(false));
    report.put("check_observation_complete", Value::Bool(false));
    report.put("check_succeeded", Value::Null);
    report.put("canonical_check_published", Value::Bool(false));
    report.put("repository_published", Value::Bool(false));
}

#[allow(clippy::too_many_arguments)]
pub(in crate::agent_tasks::native) fn check(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    input: [u8; 32],
    tail: EffectJournalPosition,
    check_spec: &Path,
    expected_spec: [u8; 32],
    approval: [u8; 32],
    report: &mut Report,
) -> Result<(), String> {
    begin(report);
    let spec = Spec::parse(
        &files::read(check_spec, MAX_SPEC_BYTES, true)?,
        &expected_spec,
    )?;
    spec.remaining_limits(clock)?;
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
            let grant = Grant::new(
                &candidate,
                options,
                &spec,
                expected_spec,
                approval,
                input,
                tail,
            )?;
            clock.check(request)?;
            spec.remaining_limits(clock)?;
            let slot = candidate.directory.check_slot(&grant.identity, true)?;
            grant.disclose(slot.path(), report);
            report.put("original_budget_consumed", Value::Bool(true));
            // From this point an occupied grant is permanently non-replayable,
            // even if persistence, validation, execution or delivery later fails.
            report.finish("check_needs_reconciliation", 4);
            slot.write_new("grant.json", &grant.bytes)?;
            let limits = spec.remaining_limits(clock)?;
            let head = candidate
                .run
                .authority_read_receipt()
                .ok_or("original candidate authority is missing")?
                .authority_head_id();
            slot.check()?;
            clock.check(request)?;
            report.put("process_execution_started", Value::Null);
            let run = node
                .runtime()
                .block_on(node.run_trusted_candidate_workflow_in(
                    request,
                    &candidate.spec.reference,
                    (candidate.spec.expected, candidate.candidate),
                    candidate.bundle,
                    &spec.workflow,
                    grant.nonce,
                    slot.path(),
                    &spec.prefixes,
                    Some(head),
                    limits,
                ))
                .map_err(|error| error.to_string())?;
            validate_run(
                &run,
                &candidate,
                options,
                &spec,
                &grant,
                slot.path(),
                limits,
            )?;
            // Once execution has returned, persist its terminal custody even if
            // the request deadline expired. This settles evidence, not new work.
            let drain_deadline = Instant::now()
                .checked_add(LOG_FINALIZATION_TIMEOUT)
                .ok_or("check evidence settlement deadline overflow")?;
            let draining = || Instant::now() < drain_deadline;
            let verified = verify_native(
                &grant.workflow_directory(slot.path()),
                &candidate,
                options,
                &spec,
                run.check_journal_scope(),
                None,
                None,
                &draining,
            )?;
            if verified.observation.report() != &run.execution {
                return Err("native owner observation differs from returned execution".into());
            }
            settlement_checkpoint(&draining)?;
            let native_report = files::read(
                &run.run_directory.join("report.json"),
                MAX_OBSERVATION_BYTES,
                true,
            )?;
            settlement_checkpoint(&draining)?;
            if native_report != run.to_json().as_bytes() {
                return Err("native retained report differs from completed execution".into());
            }
            let final_state = Completion {
                workflow_blob: run.workflow_blob.to_string(),
                native_report_sha256: sha256_digest(&native_report),
                workspaces_closed: run.workspaces_closed,
                request_interrupted: run.request_interrupted,
            };
            let receipt = receipt(&grant, &verified, &final_state)?;
            settlement_checkpoint(&draining)?;
            slot.check()?;
            slot.write_new("receipt.json", &receipt)?;
            settlement_checkpoint(&draining)?;
            slot.check()?;
            finish(report, &verified, &final_state, &receipt, false);
            Ok(())
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::agent_tasks::native) fn recover_check(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    input: [u8; 32],
    tail: EffectJournalPosition,
    check_spec: &Path,
    expected_spec: [u8; 32],
    approval: [u8; 32],
    expected_receipt: [u8; 32],
    report: &mut Report,
) -> Result<(), String> {
    begin(report);
    with_recovered_check(
        node,
        request,
        clock,
        options,
        original,
        input,
        tail,
        check_spec,
        expected_spec,
        approval,
        expected_receipt,
        report,
        |_, _| Ok(()),
    )
}

/// Borrowed exact candidate plus a fully verified terminal native check.
/// Only the retained owner/journal verifier can construct this value.
pub(in crate::agent_tasks::native::patch) struct RetainedCheck<'a> {
    candidate: RetainedCandidate<'a>,
    receipt_sha256: [u8; 32],
    succeeded: bool,
    requires_containment: bool,
}

impl<'a> RetainedCheck<'a> {
    pub(in crate::agent_tasks::native::patch) fn candidate(&self) -> &RetainedCandidate<'a> {
        &self.candidate
    }
    pub(in crate::agent_tasks::native::patch) fn receipt_sha256(&self) -> [u8; 32] {
        self.receipt_sha256
    }
    pub(in crate::agent_tasks::native::patch) fn succeeded(&self) -> bool {
        self.succeeded
    }
    pub(in crate::agent_tasks::native::patch) fn requires_containment(&self) -> bool {
        self.requires_containment
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::agent_tasks::native::patch) fn with_recovered_check(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    input: [u8; 32],
    tail: EffectJournalPosition,
    check_spec: &Path,
    expected_spec: [u8; 32],
    approval: [u8; 32],
    expected_receipt: [u8; 32],
    report: &mut Report,
    consume: impl FnOnce(RetainedCheck<'_>, &mut Report) -> Result<(), String>,
) -> Result<(), String> {
    // Expired approval cannot start work, but never erases retained history.
    let spec = Spec::parse(
        &files::read(check_spec, MAX_SPEC_BYTES, true)?,
        &expected_spec,
    )?;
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
            let grant = Grant::new(
                &candidate,
                options,
                &spec,
                expected_spec,
                approval,
                input,
                tail,
            )?;
            let slot = candidate.directory.check_slot(&grant.identity, false)?;
            grant.disclose(slot.path(), report);
            report.put("original_budget_consumed", Value::Bool(true));
            report.finish("check_needs_reconciliation", 4);
            if slot.read("grant.json", MAX_RECEIPT_BYTES)? != grant.bytes {
                return Err(
                    "retained check grant differs from independent original selectors".into(),
                );
            }
            let bytes = slot.read("receipt.json", MAX_RECEIPT_BYTES)?;
            if sha256_digest(&bytes) != expected_receipt {
                return Err("check receipt differs from its independently retained SHA-256".into());
            }
            let saved = json::parse_with(
                &bytes,
                json::Limits {
                    input: MAX_RECEIPT_BYTES,
                    depth: 3,
                    nodes: 128,
                    items: 64,
                    string: 4096,
                },
            )
            .map_err(str::to_owned)?;
            let fields = saved.object().ok_or("invalid check receipt")?;
            let root = |name: &str| -> Result<[u8; 32], String> {
                parse_root(
                    fields
                        .get(name)
                        .and_then(Value::text)
                        .ok_or("missing check receipt root")?,
                )
            };
            let boolean = |name: &str| -> Result<bool, String> {
                match fields.get(name) {
                    Some(Value::Bool(value)) => Ok(*value),
                    _ => Err("missing check receipt flag".into()),
                }
            };
            let scope = CheckJournalScope {
                tenant: options.tenant,
                repository: options.repository,
                journal_id: commitment(root("native_marker_sha256")?)?,
            };
            let pin = CheckJournalPin::new(
                fields
                    .get("native_journal_bytes")
                    .and_then(Value::unsigned)
                    .ok_or("missing check journal byte pin")?,
                commitment(root("native_journal_tail")?)?,
            );
            let completion = Completion {
                workflow_blob: fields
                    .get("workflow_blob")
                    .and_then(Value::text)
                    .ok_or("missing checked workflow identity")?
                    .to_owned(),
                native_report_sha256: root("native_report_sha256")?,
                workspaces_closed: boolean("workspaces_closed")?,
                request_interrupted: boolean("request_interrupted")?,
            };
            let directory = grant.workflow_directory(slot.path());
            let native_report =
                files::read(&directory.join("report.json"), MAX_OBSERVATION_BYTES, true)?;
            if sha256_digest(&native_report) != completion.native_report_sha256 {
                return Err(
                    "retained native report differs from independently pinned check receipt".into(),
                );
            }
            let verified = verify_native(
                &directory,
                &candidate,
                options,
                &spec,
                scope,
                Some(pin),
                Some(commitment(root("native_observation_sha256")?)?),
                &|| clock.check(request).is_ok(),
            )?;
            // Rebuild from typed observed facts: no JSON success bit or partial
            // proposal list can manufacture a completed successful workflow.
            if receipt(&grant, &verified, &completion)? != bytes {
                return Err("retained check receipt differs from verified native execution".into());
            }
            slot.check()?;
            clock.check(request)?;
            finish(report, &verified, &completion, &bytes, true);
            let result = consume(
                RetainedCheck {
                    candidate,
                    receipt_sha256: expected_receipt,
                    succeeded: succeeded(&verified, &completion),
                    requires_containment: verified.observation.requires_containment()
                        || !completion.workspaces_closed,
                },
                report,
            );
            if let Err(error) = slot.check() {
                // A caller may have observed a canonical publication already.
                // Preserve its terminal facts while recording local custody debt.
                report.finish("check_custody_requires_reconciliation", 4);
                return Err(error);
            }
            result
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_run(
    run: &TrustedWorkflowRun,
    candidate: &RetainedCandidate<'_>,
    options: &Options,
    spec: &Spec,
    grant: &Grant,
    slot: &Path,
    limits: WorkflowLimits,
) -> Result<(), String> {
    let authority = candidate
        .run
        .authority_read_receipt()
        .ok_or("original candidate authority is missing")?;
    if run.tenant != options.tenant
        || run.repository != options.repository
        || run.incarnation != options.incarnation
        || run.source_head != authority.authority_head_id()
        || run.source_commit != candidate.spec.expected
        || run.source_reference != candidate.spec.reference.as_bytes()
        || run.executed_commit() != candidate.candidate
        || run.executed_tree() != candidate.tree
        || run
            .candidate
            .is_none_or(|value| value.bundle_sha256 != sha256_digest(candidate.bundle))
        || run.workflow_path != spec.workflow
        || run.read_prefixes != spec.prefixes
        || run.run_id != grant.nonce
        || run.run_directory != grant.workflow_directory(slot)
        || run.execution.limits != limits
        || run.artifact_contract.is_some()
        || run.merge.is_some()
        || run.rebase.is_some()
        || run.source_tag_tip.is_some()
    {
        return Err(
            "native workflow result differs from independently approved candidate execution".into(),
        );
    }
    Ok(())
}

struct Verified {
    scope: CheckJournalScope,
    pin: CheckJournalPin,
    request: Commitment,
    observation: VerifiedLocalObservation,
}

#[allow(clippy::too_many_arguments)]
fn verify_native(
    directory: &Path,
    candidate: &RetainedCandidate<'_>,
    options: &Options,
    spec: &Spec,
    scope: CheckJournalScope,
    expected_pin: Option<CheckJournalPin>,
    expected_observation: Option<Commitment>,
    live: &dyn Fn() -> bool,
) -> Result<Verified, String> {
    let recorded = FileWorkflowAttempt::read_completed_scoped(
        &directory.join("execution.owner"),
        scope,
        None,
        MAX_ATTEMPT_RECEIPT_BYTES,
        live,
    )
    .map_err(|error| error.to_string())?;
    let pin = recorded.journal_pin();
    if expected_pin.is_some_and(|expected| expected != pin)
        || expected_observation.is_some_and(|expected| expected != recorded.commitment())
    {
        return Err("native completed owner differs from retained independent receipt".into());
    }
    let mut journal = OneNode::open_trusted_workflow_journal(directory, scope, Some(pin), live)
        .map_err(|error| error.to_string())?;
    if journal.pin() != pin {
        return Err("native check journal no longer has the exact completed execution tail".into());
    }
    let observation = decode_trusted_observation(
        recorded.frame(),
        recorded.commitment(),
        MAX_OBSERVATION_BYTES,
        live,
    )
    .map_err(|error| error.to_string())?;
    let head_id = candidate
        .run
        .authority_read_receipt()
        .ok_or("original candidate authority is missing")?
        .authority_head_id();
    let head = head_id.as_internal_object_id();
    let expected_head = Commitment::try_from_digest(Digest::new(head.algorithm(), *head.digest()))
        .map_err(|error| error.to_string())?;
    let binding = recorded.binding();
    let limits = observation.report().limits;
    if observation.tenant() != options.tenant
        || observation.repository() != options.repository
        || observation.source_commit() != candidate.candidate
        || observation.authority_head() != expected_head
        || observation.run_id() != binding.run_id()
        || observation.attempt_id() != binding.attempt_id()
        || binding.journal_scope() != scope
        || recorded.requires_containment() != observation.requires_containment()
        || limits.run_timeout.is_zero()
        || limits.run_timeout > spec.limits.run_timeout
        || limits.step_timeout != spec.limits.step_timeout.min(limits.run_timeout)
        || limits.stream_bytes != spec.limits.stream_bytes
        || limits.total_output_bytes != spec.limits.total_output_bytes
    {
        return Err("native observation is not the selected bounded candidate check".into());
    }
    // A complete owner must be backed by exactly one completed proposal/evidence
    // for each observed job. Queued or InProgress history alone is insufficient.
    let mut completed = BTreeSet::new();
    let mut after = None;
    loop {
        let page = journal
            .read_history(Some(pin), after, 128, 8 * 1024 * 1024, live)
            .map_err(|error| error.to_string())?;
        for entry in page.entries() {
            let batch = entry.batch();
            if batch.run_id() != observation.run_id() {
                return Err("native check journal contains another workflow".into());
            }
            for (index, fact) in batch.facts().iter().enumerate() {
                if fact.status != CheckRunStatus::Completed {
                    continue;
                }
                if !completed.insert(fact.job_id.clone()) {
                    return Err("native check journal duplicates a completed job".into());
                }
                let job = observation
                    .report()
                    .jobs
                    .iter()
                    .find(|job| job.id == fact.job_id)
                    .ok_or("native check journal names an unobserved job")?;
                let evidence = journal
                    .read_trusted_job(pin, batch.id(), index, MAX_OBSERVATION_BYTES, live)
                    .map_err(|error| error.to_string())?;
                if evidence.run_id() != observation.run_id()
                    || evidence.attempt_id() != observation.attempt_id()
                    || evidence.report().limits != limits
                    || evidence.report().source != observation.report().source
                    || evidence.report().graph != observation.report().graph
                    || evidence.report().jobs.as_slice() != std::slice::from_ref(job)
                {
                    return Err("native job custody differs from whole-workflow observation".into());
                }
            }
        }
        after = page.next_after();
        if after.is_none() {
            break;
        }
    }
    if completed.len() != observation.report().jobs.len() {
        return Err("native completed workflow is missing retained job custody".into());
    }
    Ok(Verified {
        scope,
        pin,
        request: binding.request_commitment(),
        observation,
    })
}

fn settlement_checkpoint(live: &dyn Fn() -> bool) -> Result<(), String> {
    if live() {
        Ok(())
    } else {
        Err("check evidence settlement deadline expired; retain custody without replay".into())
    }
}

struct Completion {
    workflow_blob: String,
    native_report_sha256: [u8; 32],
    workspaces_closed: bool,
    request_interrupted: bool,
}

fn succeeded(verified: &Verified, completion: &Completion) -> bool {
    completion.workspaces_closed
        && !completion.request_interrupted
        && !verified.observation.requires_containment()
        && TrustedWorkflowRun::observation_succeeded(verified.observation.report())
}

/// Positive observations prove a process ran. A silent cancelled/timed-out
/// attempted step can have been reaped without an exit code, so absence of a
/// positive observation is not proof that no process started.
fn process_started(report: &WorkflowReport) -> Option<bool> {
    if report.jobs.iter().flat_map(|job| &job.steps).any(|step| {
        step.observation.exit_code.is_some()
            || !step.observation.stdout.is_empty()
            || !step.observation.stderr.is_empty()
    }) {
        Some(true)
    } else if report.jobs.iter().all(|job| {
        job.outcome == JobOutcome::Skipped && job.steps.is_empty() && job.failure.is_none()
    }) {
        Some(false)
    } else {
        None
    }
}

fn observed_process_value(report: &WorkflowReport) -> Value {
    process_started(report).map_or(Value::Null, Value::Bool)
}

fn receipt(grant: &Grant, verified: &Verified, completion: &Completion) -> Result<Vec<u8>, String> {
    let observed = &verified.observation;
    let limits = observed.report().limits;
    object([
        ("profile", text("native-task-check-receipt-v1")),
        ("continuation_id", text(hex(&grant.identity))),
        ("grant_sha256", text(hex(&sha256_digest(&grant.bytes)))),
        ("workflow_blob", text(&completion.workflow_blob)),
        (
            "native_marker_sha256",
            root_value(verified.scope.journal_id),
        ),
        ("native_journal_bytes", number(verified.pin.byte_len())),
        ("native_journal_tail", root_value(verified.pin.tail())),
        ("native_observation_sha256", root_value(observed.evidence())),
        ("native_request_commitment", root_value(verified.request)),
        (
            "native_run_commitment",
            root_value(observed.run_id().commitment()),
        ),
        (
            "native_attempt_commitment",
            root_value(observed.attempt_id().commitment()),
        ),
        (
            "native_report_sha256",
            text(hex(&completion.native_report_sha256)),
        ),
        (
            "executed_commit",
            text(observed.source_commit().to_string()),
        ),
        (
            "run_timeout_nanos",
            number(limits.run_timeout.as_nanos() as u64),
        ),
        (
            "step_timeout_nanos",
            number(limits.step_timeout.as_nanos() as u64),
        ),
        ("stream_bytes", number(limits.stream_bytes as u64)),
        (
            "total_output_bytes",
            number(limits.total_output_bytes as u64),
        ),
        ("observed_jobs", number(observed.report().jobs.len() as u64)),
        (
            "observed_steps",
            number(
                observed
                    .report()
                    .jobs
                    .iter()
                    .map(|job| job.steps.len() as u64)
                    .sum(),
            ),
        ),
        (
            "observed_process_execution_started",
            observed_process_value(observed.report()),
        ),
        (
            "check_succeeded",
            Value::Bool(succeeded(verified, completion)),
        ),
        (
            "requires_containment",
            Value::Bool(observed.requires_containment()),
        ),
        (
            "workspaces_closed",
            Value::Bool(completion.workspaces_closed),
        ),
        (
            "request_interrupted",
            Value::Bool(completion.request_interrupted),
        ),
        ("authoritative_check", Value::Bool(false)),
        ("published", Value::Bool(false)),
    ])
    .encode(MAX_RECEIPT_BYTES)
    .map(String::into_bytes)
    .map_err(str::to_owned)
}

fn finish(
    report: &mut Report,
    verified: &Verified,
    completion: &Completion,
    bytes: &[u8],
    recovery: bool,
) {
    let green = succeeded(verified, completion);
    let containment = verified.observation.requires_containment() || !completion.workspaces_closed;
    let started = observed_process_value(verified.observation.report());
    report.put(
        "process_execution_started",
        if recovery {
            Value::Bool(false)
        } else {
            started.clone()
        },
    );
    report.put("observed_process_execution_started", started);
    report.put("check_receipt_sha256", text(hex(&sha256_digest(bytes))));
    report.put("check_observation_complete", Value::Bool(true));
    report.put("check_succeeded", Value::Bool(green));
    report.put("check_requires_containment", Value::Bool(containment));
    report.put("workflow_blob", text(&completion.workflow_blob));
    report.put(
        "checked_commit",
        text(verified.observation.source_commit().to_string()),
    );
    report.finish(
        if containment {
            "check_needs_reconciliation"
        } else if recovery && green {
            "check_recovered"
        } else if recovery {
            "failed_check_recovered"
        } else if green {
            "check_completed"
        } else {
            "check_failed"
        },
        if containment {
            4
        } else if green {
            0
        } else {
            1
        },
    );
}

fn root_value(root: Commitment) -> Value {
    text(hex(root.digest().bytes().as_bytes()))
}

fn commitment(bytes: [u8; 32]) -> Result<Commitment, String> {
    let bytes = DigestBytes::try_new(&bytes).map_err(|error| error.to_string())?;
    Commitment::try_from_digest(Digest::new(DigestAlgorithm::Sha256.id(), bytes))
        .map_err(|error| error.to_string())
}

fn parse_root(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("check receipt requires canonical SHA-256 roots".into());
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| "invalid check receipt root")?;
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "execution_tests.rs"]
mod tests;
