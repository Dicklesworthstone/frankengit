//! Durable native task custody, original recovery and separately approved checks.
mod context;
mod execution;
pub(super) mod files;
mod options;
mod output;
mod patch;
mod recovery;
mod situation;
mod transfer;

#[cfg(target_os = "linux")]
pub(crate) use execution::default_execute_ecc_request_binding;

use super::Clock;
use fgit_agent::native_tasks::{
    MAX_DEFINITION_BYTES, MAX_REQUEST_BYTES, NativeTaskClaimRequest, NativeTaskDefinition,
    NativeTaskRefusal, NativeTaskStore,
};
use fgit_agent::{
    AuthorityReadReceipt, IntentRun, LogicalTime, RunId, TaskClaimPersistenceOutcome,
};
use fgit_authority::AuthenticatedHead;
use fgit_crypto::sha256_digest;
use fgit_node::{
    GitDaemonSessionTimeout, NodeConfig, NodeRequestContext, OneNode, TerminationSignals,
};
use fgit_schema::json::{Value, object, text};
use options::{Action, Options, OriginalRequest};
use output::Report;
use std::io::Write;
use std::time::Duration;

const USAGE: &str = "usage: fg agent task native <operation> <absolute-storage-root> <tenant-id> <repository-id> <absolute-task-directory>
  --trusted-local --sponsor <principal-id> --expected-incarnation <incarnation-id>
  [--object-format sha1|sha256] [--max-output-bytes <65536..1048576>]

Operations:
  create --definition <absolute-json-file>
  show [--expected-tail-entries N --expected-tail-bytes N --expected-tail-digest HEX]
  history [--expected-tail-entries N --expected-tail-bytes N --expected-tail-digest HEX]
  situation --request-file <absolute-file> --expected-request HEX --expected-run HEX
    [--ref <full-ref>] [--disclosure-mode restricted|canonical-only|authorized]
    [--effect-journal <original-native-attempt-directory> --expected-effect-entries N
     --expected-effect-bytes N --expected-effect-digest HEX]
  prepare-claim --expected-tail-entries N --expected-tail-bytes N --expected-tail-digest HEX
    --expected-generation HEX (--allow-operations <names> --budget-bytes <N> --budget-cpu-micros <N>
      | --receiver-run-file <absolute-file> --expected-run HEX)
    --lease-secs <1..86400> --approval-root HEX --request-file <new-absolute-file>
    [--context-spec <absolute-private-json-file>]
  context --request-file <absolute-file> --expected-request HEX --expected-run HEX
  claim --request-file <absolute-file> --expected-request HEX --expected-run HEX
  recover-claim --request-file <absolute-file> --expected-request HEX --expected-run HEX
  transfer --request-file <source-request-file> --expected-request HEX --expected-run HEX
    --allow-operations <comma-separated-operation-class-names>
    --budget-bytes <1..1073741824> --budget-cpu-micros <1..3600000000>
    --lease-secs <1..86400> --receiver-run-file <new-absolute-file> [--max-ancestry-hops <1..1024>]
  recover-transfer --expected-envelope HEX
    [--expected-tail-entries N --expected-tail-bytes N --expected-tail-digest HEX]
  release --request-file <absolute-file> --expected-request HEX --expected-run HEX
    --disposition open|rework
  recover-release --request-file <absolute-file> --expected-request HEX --expected-run HEX
    --disposition open|rework
  prepare-patch --request-file <absolute-file> --expected-request HEX --expected-run HEX
    --patch-spec <absolute-private-json-file> --patch-file <absolute-patch-file>
  recover-patch --request-file <absolute-file> --expected-request HEX --expected-run HEX
    --expected-input HEX --expected-effect-entries N --expected-effect-bytes N
    --expected-effect-digest HEX --bundle-output <new-absolute-file>
  reconcile-patch --request-file <absolute-file> --expected-request HEX --expected-run HEX
    --expected-input HEX --expected-effect-entries N --expected-effect-bytes N
    --expected-effect-digest HEX --expected-effect-receipt HEX
  check-patch --request-file <absolute-file> --expected-request HEX --expected-run HEX
    --expected-input HEX --expected-effect-entries N --expected-effect-bytes N
    --expected-effect-digest HEX --check-spec <absolute-private-json-file>
    --expected-check-spec HEX --check-approval-root HEX
  recover-check <same original candidate and check selectors>
    --expected-check-receipt HEX
  publish-patch <same original candidate and check selectors>
    --expected-check-receipt HEX --publication-spec <absolute-private-json-file>
    --expected-publication-spec HEX --publication-approval-root HEX
  recover-publication --publication-spec <absolute-private-json-file>
    --expected-publication-spec HEX --publication-approval-root HEX
  execute-ecc --execution-spec <absolute-private-json-file>
    --patch-file <absolute-patch-file> --journal-dir <absolute-private-directory>
    [--capability-submission <absolute-file> --issuer-pubkey HEX
     [--capability-revocation-proof <absolute-file>] [--capability-request-binding HEX]
     [--capability-current-epoch N] [--capability-ecc-commitment HEX]]
    (--stage-candidate-only --candidate-manifest-out <absolute-file>
     | --verifier-attestation <absolute-file> [--verifier-attestation <absolute-file>...]
       [--candidate-manifest <absolute-file>] [--producer-pubkey HEX] [--sponsor-pubkey HEX])
  recover-ecc --journal-dir <absolute-private-directory> [--settle-ack]
  abort-reservation --journal-dir <absolute-private-directory> [--observed-at N]

The existing task directory and the request-file parent must be private (0700).
The definition contains exactly name, objective, acceptance, paths, and checks.
Definition text is untrusted; checks are descriptions and are never executed.
prepare-claim saves a new private request file outside the task directory before
any claim mutation. Independently retain request_id, expected_run, and tail pins.
Optional --context-spec acquires indexed source for that exact original run before
saving its request. It requires explicit read_canonical_object and
read_derived_generation grants, 26214400 budget bytes and 30000000 CPU microseconds.
The private JSON specifies reference, terms, path_prefixes, and optional
token_profile, selection, symbol {name, match, policy}. Existing indexes must
match the exact original source head. The fixed profile bounds selection to
4 files, 8 KiB excerpts, 16 MiB index and 8 MiB source reads. Coverage omissions
remain explicit. Context, provenance, and omissions are retained in the private
request and bind the claim plan and later candidate identity. Repository text
is untrusted. context reads only that saved observation, including after expiry
or source advancement; it neither refreshes indexes nor reissues source reads.
Context preparation has its own retained allowance outside the effect journal.
A context-backed patch requires the candidate minimum PLUS that allowance;
the patch broker still charges the original full-run budget once.
claim/release reauthenticate the original run through the real authority store;
they never refresh its scope, budget, expiry, or source receipt. New claims require
the original source head to remain current; historical cleanup remains possible.
recover-claim/recover-release only observe the exact original journal transition,
including after later owners or source changes and original lease expiry. They
report the original outcome separately from the current task snapshot, never
write a task transition or activate a claim, and require the original request/run
pins. An unobserved transition returns exit 2, not a successful recovery.
situation reads the locked current task and optionally the actual node-owned
patch-<run-id> effect journal at an independently retained exact final tail.
The effect-journal group is all-or-none; an anchored empty history may have zero
entries. Missing history is unknown debt. The output retains unresolved effects,
expiry, actual claim ownership, and consumed budget. The remaining eight situation
components are explicitly not configured. An empty or aborted journal still
occupies the permanent native attempt slot and cannot authorize its reissue.
This same-head read does not assess work eligibility, produce a control pulse,
claim, activate, dispatch, resume a broker, replenish budget, or publish.
Exit 0 for situation means the observation completed.
Sponsor identity and approval-root are explicit local operator assertions, not
remote identity authentication or independent authentication of an approver.
prepare-patch requires a current claim with read_canonical_object, treefs_workspace,
and create_candidate_object, at least 402653184 budget bytes and 30000000 CPU
microseconds. The private patch spec independently grants exact writable paths
and top-level read prefixes and pins the source ref, commit, and commit metadata.
The native broker charges the original run's full byte/CPU budget before work;
each run has one permanent attempt slot in the selected node's storage root.
Retain candidate_input and effect_position independently for recover-patch.
Also retain effect_reconciliation_basis and the live effect_receipt. If the
outcome was retained but its ACK failed, reconcile-patch uses those two separate
pins to finish only the exact missing journal ACK under exclusive custody.
It accepts an absent, partial, or complete matching ACK suffix and refuses any
different suffix without truncation. Losing those pins in a hard kill is not
recoverable by inferring them from local files. No work or budget is reissued.
The returned effect_position is the exact final tail for recover-patch. A
reconciled failure has no candidate; the original attempt slot remains consumed.
Recovery verifies the retained outcome and exact original journal tail, then
exports its bundle to a new private file outside node/task custody. It issues
no new work and remains available after task release or source advancement.
Candidate preparation and recovery do not execute task check text, publish
repository state, or assert independent review or approval.
check-patch separately authorizes the existing trusted-local workflow runner over
the exact recovered candidate. Review the candidate workflow and all scripts it
invokes before approving the pinned check spec. This host execution is not a
hostile-code sandbox and does not use or replenish the original task budget.
The spec pins workflow/read selection, expiry and finite time/output limits;
--expected-check-spec is its exact file SHA-256, and --check-approval-root records
the local operator's separate approval. Retain check_receipt_sha256 for recovery.
recover-check verifies retained execution custody and never starts a process.
Checks do not publish a ref, canonical check, ECC, or task completion.
publish-patch separately approves ordinary source publication by a local operator.
Its private specification pins the publisher, exact branch/base/candidate/tree,
bundle and check receipt, dispatch cutoff and nonce; pin its exact SHA-256
and separate approval root. A new update requires verified successful checks and
uses ordinary current policy and exact-old admission. It cannot force or retarget.
The same specification and approval derive one stable native idempotency key.
recover-publication only observes the original canonical outcome. It needs no
old task, candidate, check or request files and never starts or submits work.
Unknown outcomes remain unresolved; changing a key is not a recovery method.
Operator publication does not mint agent ECC or close the original task.
Global --timeout-secs bounds check-patch (at most 3600 seconds) and may shorten
the shared 30-second lifetime of every other native task command.
Exit 0: complete successful operation; 1: completed non-green check;
2: refusal/incomplete activation or cleanup;
3: exact task conflict; 4: persistence requires reconciliation. A nonzero exit
never proves rollback: inspect persistence, journal position, and original pins.";

pub(super) fn run_with(arguments: &[String], writer: &mut impl Write) -> Result<u8, String> {
    if arguments == ["--help"] || (arguments.len() == 2 && arguments[1] == "--help") {
        writeln!(writer, "{USAGE}").map_err(|error| error.to_string())?;
        return Ok(0);
    }
    let options = options::parse(arguments)?;
    let lifetime = command_lifetime(&options.action, crate::command_timeout_duration());
    let clock = Clock::start(lifetime)?;
    let signals = TerminationSignals::install().map_err(|error| error.to_string())?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format)
            .with_expected_repository_incarnation(options.incarnation),
    )
    .map_err(|error| error.to_string())?;
    // Only the explicitly submitting operations enable native receive intake.
    // Passive recovery opens the existing node without bringing it into service.
    let publication_activation_error = if matches!(
        &options.action,
        Action::PublishPatch { .. } | Action::ExecuteEcc { .. }
    ) {
        node.bring_into_service_at_current_head()
            .map(|_| ())
            .err()
            .map(|error| error.to_string())
    } else {
        None
    };
    let request = node.command_request_context(Some(
        GitDaemonSessionTimeout::try_new(lifetime).map_err(|error| error.to_string())?,
    ));
    // Indexed context, workspace candidate preparation and the candidate check
    // workflow all need current source reads. Activate before a candidate or a
    // check can consume its one attempt: a check refused for want of reads would
    // otherwise burn its grant and leave a slot needing reconciliation.
    // Passive recovery (including recover-check) does not select source or
    // enable receive intake.
    let read_activation_error = if matches!(
        &options.action,
        Action::PrepareClaim {
            context_spec: Some(_),
            ..
        } | Action::PreparePatch { .. }
            | Action::CheckPatch(_)
            | Action::Situation { .. }
    ) {
        node.runtime()
            .block_on(node.authenticate_authority_head_in(&request))
            .map_err(|error| error.to_string())
            .and_then(|head| {
                node.transition_cell_state(
                    fgit_types::cell::CellState::VerifiedReadOnly,
                    fgit_types::cell::CellTransitionCause::ServiceBringUp,
                    head.receipt().generation(),
                )
                .map(|_| ())
                .map_err(|error| error.to_string())
            })
            .err()
    } else {
        None
    };
    let outcome = signals.run_request_with_liveness(node.runtime(), &request, |request| {
        let mut report = Report::new(&options);
        // Failed new-intake activation cannot erase an original canonical
        // decision. The native apply owner still refuses fresh unserving work.
        if let Some(error) = &publication_activation_error {
            report.put(
                "publication_activation_error",
                text(output::bounded_error(error)),
            );
        }
        if let Some(error) = &read_activation_error {
            report.error(&format!("native source read activation refused: {error}"));
        } else if let Err(error) = perform(&node, request, &clock, &options, &mut report) {
            report.error(&error);
        }
        report
    });
    let (mut report, request_live_after_signal_drain) = match outcome {
        Ok((mut report, cleanup, derived_live)) => {
            if let Err(error) = cleanup {
                report.put(
                    "signal_cleanup_error",
                    text(output::bounded_error(&error.to_string())),
                );
                report.put("complete", Value::Bool(false));
                report.exit = report.exit.max(2);
            }
            (report, derived_live)
        }
        Err(error) => {
            let mut report = Report::new(&options);
            report.error(&format!("signal monitor refused before task work: {error}"));
            (report, false)
        }
    };
    if let Err(error) = node.shutdown() {
        report.put(
            "node_cleanup_error",
            text(output::bounded_error(&error.to_string())),
        );
        report.put("complete", Value::Bool(false));
        report.exit = report.exit.max(2);
    }
    // Preserve the signal-derived request's settled liveness before shutting
    // down the owning runtime; shutdown may cancel the otherwise-live root.
    report.settle_activation(
        clock.now(),
        request_live_after_signal_drain && clock.now() < clock.expiry,
    );
    let document = report.encode(options.maximum)?;
    writer.write_all(document.as_bytes()).and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|error| format!("task response delivery failed; do not infer rollback; inspect the same task/request pins: {error}"))?;
    Ok(report.exit)
}

fn command_lifetime(action: &Action, command_limit: Duration) -> Duration {
    let ceiling = if matches!(action, Action::CheckPatch(_) | Action::ExecuteEcc { .. }) {
        Duration::from_secs(3600)
    } else {
        Duration::from_secs(30)
    };
    ceiling.min(command_limit)
}

fn perform(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    report: &mut Report,
) -> Result<(), String> {
    clock.check(request)?;
    let now = || {
        clock
            .check(request)
            .map(|()| clock.now())
            .map_err(|_| NativeTaskRefusal::Cancelled)
    };
    match &options.action {
        Action::Create { definition } => {
            let definition =
                NativeTaskDefinition::parse(&files::read(definition, MAX_DEFINITION_BYTES, false)?)
                    .map_err(|error| error.to_string())?;
            let (_, authority) = authenticate(node, request, clock)?;
            report.put("authority_receipt", output::authority(&authority)?);
            clock.check(request)?;
            report.put("status", text("creation_pending"));
            let mut store = NativeTaskStore::create(
                &options.directory,
                &authority,
                options.sponsor,
                definition,
                &now,
            )
            .map_err(|error| error.to_string())?;
            // Record the durable position before a later cancelled read can fail.
            report.put("journal_position", output::position(store.position()));
            report.finish("created", 0);
            report.observe(&store.view().map_err(|error| error.to_string())?, false);
        }
        Action::Show { expected } => {
            let (_, authority) = authenticate(node, request, clock)?;
            let mut store = NativeTaskStore::open(
                &options.directory,
                &authority,
                options.sponsor,
                *expected,
                &now,
            )
            .map_err(|error| error.to_string())?;
            report.put("authority_receipt", output::authority(&authority)?);
            report.put(
                "independent_prefix_verified",
                Value::Bool(expected.is_some()),
            );
            report.observe(&store.view().map_err(|error| error.to_string())?, true);
            clock.check(request)?;
            report.finish("observed", 0);
        }
        Action::History { expected } => {
            transfer::history(node, request, clock, options, *expected, report, &now)?;
        }
        Action::Situation {
            original,
            journal,
            target_ref,
            disclosure_mode,
        } => {
            situation::collect(
                node,
                request,
                clock,
                options,
                original,
                journal.as_ref(),
                target_ref.as_deref(),
                disclosure_mode.as_deref(),
                report,
            )?;
        }
        Action::PrepareClaim {
            expected,
            generation,
            scope,
            budget,
            lifetime_secs,
            approval,
            request_file,
            receiver_run,
            context_spec,
        } => {
            let context_spec = context_spec
                .as_deref()
                .map(context::Spec::read)
                .transpose()?;
            let destination = files::Destination::prepare(request_file, &options.directory)?;
            let (authenticated, authority) = authenticate(node, request, clock)?;
            let (run, claim_authority, expiry) = match receiver_run {
                Some((run_file, expected_run)) => {
                    let checkpoint_bytes = files::read(run_file, MAX_REQUEST_BYTES, true)?;
                    let checkpoint =
                        fgit_agent::run_checkpoint::RunCheckpoint::decode(&checkpoint_bytes)
                            .map_err(|error| format!("corrupt receiver run checkpoint: {error}"))?;
                    let restored = node
                        .runtime()
                        .block_on(node.restore_agent_run_checkpoint_in(
                            request,
                            &checkpoint,
                            expected_run,
                        ))
                        .map_err(|error| error.to_string())?;
                    let restored_authority = restored
                        .authority_read_receipt()
                        .ok_or("restored receiver run lacks authority receipt")?
                        .clone();
                    if authority.authority_head_id() != restored_authority.authority_head_id()
                        || authority.authority_head_generation()
                            != restored_authority.authority_head_generation()
                        || authority.backend_version_token()
                            != restored_authority.backend_version_token()
                    {
                        return Err(
                            "repository source head advanced; original scope cannot authorize new work"
                                .into(),
                        );
                    }
                    let prep_now = clock.now();
                    let requested_expiry = LogicalTime::new(
                        lifetime_secs
                            .checked_mul(1_000_000_000)
                            .and_then(|nanos| prep_now.value().checked_add(nanos))
                            .ok_or("run lease expiry overflow")?,
                    );
                    let expiry =
                        LogicalTime::new(requested_expiry.value().min(restored.expiry().value()));
                    if expiry <= prep_now {
                        return Err("receiver run has already expired".into());
                    }
                    (restored, restored_authority, expiry)
                }
                None => {
                    let scope = scope.ok_or("--allow-operations is required")?;
                    let budget = budget.ok_or("--budget-bytes and --budget-cpu-micros required")?;
                    let expiry = LogicalTime::new(
                        lifetime_secs
                            .checked_mul(1_000_000_000)
                            .and_then(|nanos| clock.now().value().checked_add(nanos))
                            .ok_or("run lease expiry overflow")?,
                    );
                    let seed = IntentRun::new_authenticated(
                        RunId::new(0),
                        authority.clone(),
                        scope,
                        budget,
                        expiry,
                    )
                    .map_err(|error| error.to_string())?;
                    let mut identity = b"frankengit/native-agent-task-run/v1\0".to_vec();
                    identity.extend_from_slice(
                        seed.commitment()
                            .map_err(|error| error.to_string())?
                            .as_bytes(),
                    );
                    identity.extend_from_slice(options.sponsor.as_bytes());
                    identity.extend_from_slice(options.directory.as_os_str().as_encoded_bytes());
                    identity.extend_from_slice(generation);
                    identity.extend_from_slice(approval.bytes().as_bytes());
                    if let Some(spec) = &context_spec {
                        identity.extend_from_slice(b"/native-task-context-spec/v1\0");
                        identity.extend_from_slice(&spec.identity());
                    }
                    let digest = sha256_digest(&identity);
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&digest[..16]);
                    let fresh = IntentRun::new_authenticated(
                        RunId::new(u128::from_be_bytes(id)),
                        authority.clone(),
                        scope,
                        budget,
                        expiry,
                    )
                    .map_err(|error| error.to_string())?;
                    (fresh, authority, expiry)
                }
            };
            let mut store = NativeTaskStore::open(
                &options.directory,
                &claim_authority,
                options.sponsor,
                Some(*expected),
                &now,
            )
            .map_err(|error| error.to_string())?;
            if receiver_run.is_some()
                && !matches!(
                    store
                        .view()
                        .map_err(|error| error.to_string())?
                        .snapshot
                        .assignment(),
                    fgit_agent::TaskProjectionAssignment::Assigned { .. }
                )
            {
                return Err(
                    "--receiver-run-file may only claim a task with a persisted transfer assignment"
                        .into(),
                );
            }
            let prepared = if let Some(spec) = context_spec {
                let (packet, evidence, complete) = spec.acquire(node, request, clock, &run)?;
                current_source(node, request, clock, &run)?;
                let prepared = store
                    .prepare_claim_with_context(
                        &run,
                        &authenticated,
                        *generation,
                        *approval,
                        expiry,
                        &[packet],
                        &[evidence],
                    )
                    .map_err(|error| error.to_string())?;
                report.put(
                    "context_preparation",
                    object([
                        ("profile", text(context::PROFILE)),
                        ("coverage_complete", Value::Bool(complete)),
                        ("limits", context::limits()),
                        (
                            "reserved_bytes",
                            fgit_schema::json::number(context::RESERVED_BYTES),
                        ),
                        (
                            "reserved_cpu_micros",
                            fgit_schema::json::number(context::RESERVED_CPU_MICROS),
                        ),
                        ("effect_journaled", Value::Bool(false)),
                        ("source_text_is_untrusted", Value::Bool(true)),
                    ]),
                );
                prepared
            } else {
                store
                    .prepare_claim(&run, &authenticated, *generation, *approval, expiry)
                    .map_err(|error| error.to_string())?
            };
            let bytes = prepared.encode().map_err(|error| error.to_string())?;
            report.put("run", output::run(&run)?);
            report.put("request", output::request(&prepared, destination.path()));
            report.put("journal_position", output::position(store.position()));
            report.put(
                "approval_authentication",
                text("operator-asserted-evidence-root"),
            );
            report.put("task_mutated", Value::Bool(false));
            clock.check(request)?;
            report.put("status", text("request_persistence_unresolved"));
            destination.write(&bytes)?;
            report.finish("prepared", 0);
            // Cancellation after fsync does not erase the saved request/pins.
            clock.check(request)?;
        }
        Action::Transfer {
            source,
            scope,
            budget,
            lifetime_secs,
            max_hops,
            receiver_run_file,
        } => {
            transfer::transfer(
                node,
                request,
                clock,
                options,
                transfer::TransferParams {
                    source,
                    scope: *scope,
                    budget: *budget,
                    lifetime_secs: *lifetime_secs,
                    max_hops: *max_hops,
                    receiver_run_file,
                },
                report,
                &now,
            )?;
        }
        Action::RecoverTransfer {
            expected_envelope,
            expected,
        } => {
            transfer::recover_transfer(
                node,
                request,
                clock,
                options,
                expected_envelope,
                *expected,
                report,
                &now,
            )?;
        }
        Action::Context(original) => {
            context::observe(node, request, clock, options, original, report)?;
        }
        Action::Claim(original) => claim(node, request, clock, options, original, report, &now)?,
        Action::RecoverClaim(original) => {
            recovery::recover(node, request, clock, options, original, None, report, &now)?;
        }
        Action::RecoverRelease {
            original,
            disposition,
        } => {
            recovery::recover(
                node,
                request,
                clock,
                options,
                original,
                Some(*disposition),
                report,
                &now,
            )?;
        }
        Action::PreparePatch {
            original,
            spec,
            patch,
        } => {
            patch::prepare(node, request, clock, options, original, spec, patch, report)?;
        }
        Action::RecoverPatch {
            original,
            input,
            tail,
            bundle_output,
        } => {
            patch::recover(
                node,
                request,
                clock,
                options,
                original,
                *input,
                *tail,
                bundle_output,
                report,
            )?;
        }
        Action::ReconcilePatch {
            original,
            input,
            tail,
            receipt,
        } => {
            patch::reconcile(
                node, request, clock, options, original, *input, *tail, *receipt, report,
            )?;
        }
        Action::CheckPatch(check) => {
            patch::check(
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
                report,
            )?;
        }
        Action::RecoverCheck { check, receipt } => {
            patch::recover_check(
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
                *receipt,
                report,
            )?;
        }
        Action::PublishPatch {
            check,
            receipt,
            publication,
        } => {
            patch::publish(
                node,
                request,
                clock,
                options,
                check,
                *receipt,
                publication,
                report,
            )?;
        }
        Action::RecoverPublication(publication) => {
            patch::recover_publication(node, request, clock, options, publication, report)?;
        }
        Action::ExecuteEcc {
            spec,
            patch,
            journal_dir,
            verifier_attestations,
            stage_candidate_only,
            candidate_manifest_out,
            candidate_manifest,
            producer_pubkey,
            sponsor_pubkey,
            asymmetric_capability,
        } => {
            execution::execute(
                node,
                request,
                clock,
                options,
                execution::ExecuteEccArgs {
                    spec_path: spec,
                    patch_path: patch,
                    journal_dir,
                    verifier_attestations,
                    stage_candidate_only: *stage_candidate_only,
                    candidate_manifest_out: candidate_manifest_out.as_deref(),
                    candidate_manifest: candidate_manifest.as_deref(),
                    producer_pubkey: *producer_pubkey,
                    sponsor_pubkey: *sponsor_pubkey,
                    asymmetric_capability: asymmetric_capability.as_ref(),
                },
                report,
            )?;
        }
        Action::RecoverEcc {
            journal_dir,
            settle_ack,
        } => {
            execution::recover(
                node,
                request,
                clock,
                options,
                journal_dir,
                *settle_ack,
                report,
            )?;
        }
        Action::AbortReservation {
            journal_dir,
            observed_at,
        } => {
            execution::abort_reservation(
                node,
                request,
                clock,
                options,
                journal_dir,
                *observed_at,
                report,
            )?;
        }
        Action::Release {
            original,
            disposition,
        } => {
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
                Some(prepared.claimed_position()),
                &now,
            )
            .map_err(|error| error.to_string())?;
            report.put("journal_position", output::position(store.position()));
            report.put("status", text("release_pending"));
            let released = store
                .release_claim(&prepared, &run, *disposition)
                .map_err(|error| error.to_string())?;
            let (persistence, exit) = output::execution(&released.persistence);
            report.put("persistence", persistence);
            report.put("journal_position", output::position(released.position));
            if exit == 0 {
                report.put(
                    "snapshot",
                    output::snapshot(released.envelope.after_snapshot()),
                );
            }
            report.put("controller_cancellation_certified", Value::Bool(false));
            report.finish(
                if exit == 0 {
                    "released"
                } else if exit == 3 {
                    "conflict"
                } else {
                    "needs_reconciliation"
                },
                exit,
            );
        }
    }
    Ok(())
}

fn authenticate(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
) -> Result<(AuthenticatedHead, AuthorityReadReceipt), String> {
    clock.check(request)?;
    let authenticated = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(request))
        .map_err(|error| error.to_string())?;
    clock.check(request)?;
    let authority = AuthorityReadReceipt::from_authenticated_head(
        &authenticated,
        clock.now(),
        sha256_digest(b"frankengit/native-agent-task-host/v1"),
    )
    .map_err(|error| error.to_string())?;
    Ok((authenticated, authority))
}

fn restore(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
) -> Result<(NativeTaskClaimRequest, IntentRun), String> {
    let bytes = files::read(&original.file, MAX_REQUEST_BYTES, true)?;
    if sha256_digest(&bytes) != original.request_id {
        return Err("request file differs from the independently retained request pin".into());
    }
    let prepared = NativeTaskClaimRequest::decode(&bytes).map_err(|error| error.to_string())?;
    if prepared.request_id() != original.request_id
        || prepared.expected_run() != original.run
        || prepared.repository() != options.repository
        || prepared.sponsor() != options.sponsor
    {
        return Err("original request/run/repository/sponsor binding mismatch".into());
    }
    clock.check(request)?;
    let run = node
        .runtime()
        .block_on(node.restore_agent_run_checkpoint_in(
            request,
            prepared.checkpoint(),
            &original.run,
        ))
        .map_err(|error| error.to_string())?;
    clock.check(request)?;
    // Decoding context is not authentication: rebuild it only after restoring
    // the exact independently pinned original run through native authority.
    prepared
        .context_packets(&run)
        .map_err(|error| error.to_string())?;
    Ok((prepared, run))
}

fn current_source(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    run: &IntentRun,
) -> Result<(), String> {
    let (_, current) = authenticate(node, request, clock)?;
    let original = run
        .authority_read_receipt()
        .ok_or("original run lacks authority")?;
    if current.authority_head_id() != original.authority_head_id()
        || current.authority_head_generation() != original.authority_head_generation()
        || current.backend_version_token() != original.backend_version_token()
    {
        return Err(
            "repository source head advanced; original scope cannot authorize new work".into(),
        );
    }
    Ok(())
}

fn claim(
    node: &OneNode,
    request: &NodeRequestContext,
    clock: &Clock,
    options: &Options,
    original: &OriginalRequest,
    report: &mut Report,
    now: &dyn Fn() -> Result<LogicalTime, NativeTaskRefusal>,
) -> Result<(), String> {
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
    let view = store.view().map_err(|error| error.to_string())?;
    report.observe(&view, false);
    let source = current_source(node, request, clock, &run);
    if source.is_err() && view.position != prepared.claimed_position() {
        return Err(source.err().unwrap_or_else(|| "source unavailable".into()));
    }
    // With the journal lock held, exact predicted position proves this request
    // was already applied. A stale source permits confirmation only; every new
    // mutation still requires a fresh successful original-source comparison.
    report.put("status", text("claim_pending"));
    let mut outcome = store
        .persist_claim(&prepared, &run)
        .map_err(|error| error.to_string())?;
    report.put("journal_position", output::position(outcome.position));
    match &outcome.persistence {
        TaskClaimPersistenceOutcome::Persisted(persisted) => {
            report.put(
                "persistence",
                object([
                    ("status", text("confirmed")),
                    (
                        "envelope_id",
                        text(super::hex(persisted.envelope().envelope_id().as_bytes())),
                    ),
                    (
                        "receipt_id",
                        text(super::hex(
                            persisted.persistence_receipt().receipt_id().as_bytes(),
                        )),
                    ),
                    ("write", output::write(persisted.write_disposition())),
                    ("flush", output::flush(persisted.flush_disposition())),
                ]),
            );
            report.put("snapshot", output::snapshot(persisted.snapshot()));
            report.finish("persisted", 0);
            let refreshed = source.and_then(|()| current_source(node, request, clock, &run));
            if let Err(error) = refreshed {
                outcome.activation = None;
                report.put(
                    "activation_unavailable",
                    text(output::bounded_error(&error)),
                );
            }
            if let Some(active) = outcome.activation {
                if active.is_live_at(clock.now()) && clock.check(request).is_ok() {
                    report.activation_expiry = Some(active.expires_at());
                    report.put(
                        "activation",
                        object([
                            (
                                "activation_id",
                                text(super::hex(active.activation_id().as_bytes())),
                            ),
                            ("claim_id", text(super::hex(active.claim_id().as_bytes()))),
                            ("plan_id", text(super::hex(active.plan_id().as_bytes()))),
                            ("receipt_only", Value::Bool(true)),
                        ]),
                    );
                } else {
                    report.put("activation", Value::Null);
                    report.put(
                        "activation_unavailable",
                        text("claim expired or request cancelled before response"),
                    );
                    report.put("complete", Value::Bool(false));
                    report.exit = 2;
                }
            } else {
                report.put("activation", Value::Null);
                if let Some(error) = outcome.activation_refusal {
                    report.put("activation_refusal", text(error.to_string()));
                }
                report.put("complete", Value::Bool(false));
                report.exit = 2;
            }
        }
        TaskClaimPersistenceOutcome::Conflict { execution, .. }
        | TaskClaimPersistenceOutcome::NeedsReconciliation { execution, .. } => {
            let (persistence, exit) = output::execution(execution);
            report.put("persistence", persistence);
            report.put("activation", Value::Null);
            report.finish(
                if exit == 3 {
                    "conflict"
                } else {
                    "needs_reconciliation"
                },
                exit,
            );
        }
    }
    Ok(())
}
