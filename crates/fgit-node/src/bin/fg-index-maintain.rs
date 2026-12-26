#![forbid(unsafe_code)]
//! Bounded foreground maintenance over one existing node. No subprocess,
//! second async runtime, remote index-write grant, or query-side mutation.
#[path = "index_maintenance/backend.rs"]
mod backend;
#[path = "index_maintenance/service.rs"]
mod service;
#[path = "index_maintenance/state.rs"]
mod state;
#[path = "index_maintenance/supervision.rs"]
mod supervision;
use backend::AttemptFailure;
pub use backend::{IndexKind, config_digest};
use fgit_crypto::{IdentityDomain, internal_algorithm_id, internal_domain_tag};
use fgit_forge::source_search::SearchLimits;
use fgit_graph::lexical::{IndexError, LexicalError, LexicalTokenProfile};
use fgit_graph::{
    GenerationActivation, GenerationAuthorityError, GenerationRecovery, GraphGenerationId,
};
use fgit_node::source_retrieval::command_budget::{
    OperatorDeadline, index_coverage_fields, index_node_config, lexical_coverage_fields,
    split_index_blob_limit,
};
use fgit_node::{NodeConfig, NodeRequestContext, NodeWorkspaceRefusal, OneNode};
use fgit_runtime::BudgetClass;
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestBytes, GitHashAlgorithm, GitOid, HeadGeneration,
    InternalObjectId, RefName, RepositoryAuthorityHeadId, RepositoryId, TenantId,
};
pub use service::{
    MaintenanceConfig, MaintenanceControl, MaintenanceError, MaintenanceGroup, MaintenanceReceipt,
    run_service, run_service_with_ready,
};
use state::{
    Pin as IndexPin, ProgressFile, State, SuppressedRefusalWatermark, decimal, hex, unhex,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::future::{Future, poll_fn};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::ExitCode;
use std::task::Poll;
use std::time::Duration;
pub use supervision::{MaintenanceState, MaintenanceStatus, maintenance_notice, supervise_service};

const USAGE: &str = "fg-index-maintain [--symbols | --token-profile PROFILE] ROOT TENANT_HEX REPOSITORY_HEX sha1|sha256 PRIVATE_STATE_DIR init|resume PASSES INTERVAL_SECONDS FULL_REF [FULL_REF ...] [--pack-max-blob-mib 1..256]\nExplicit scope: 1-32 refs, 1-3600 passes, up to 24 hours of scheduled waits.\nCreate PRIVATE_STATE_DIR with mode 0700. Create its stop file to request drain.\n--symbols selects Rust declarations; use a separate state directory from lexical maintenance.\n--token-profile pins ascii-word-postings-v1 or unicode-word-postings-v1. Repeat on resume. Default: ASCII genesis, inherit existing profile.\nResume never resets missing progress or takes over a live owner. It looks up a candidate that an earlier owner left behind: if it was not published, the next pass builds again.";
const TICK: Duration = Duration::from_millis(250);
const STOP_POLL_TICK: Duration = Duration::from_millis(25);
const MAX_TRANSIENT_BACKOFF: Duration = Duration::from_secs(300);

/// Deterministic truncated binary exponential backoff for transient refusals.
/// Uses pure integer arithmetic and never shrinks below the operator's interval.
pub(crate) fn transient_backoff_duration(
    base_interval: Duration,
    consecutive_transient: u32,
    max_backoff: Duration,
) -> Duration {
    if consecutive_transient == 0 {
        return base_interval;
    }
    let shift = consecutive_transient.min(30);
    let factor = 1u64 << shift;
    let base_ms = base_interval.as_millis().min(u128::from(u64::MAX)) as u64;
    let cap_ms = max_backoff.as_millis().min(u128::from(u64::MAX)) as u64;
    let bounded_ms = base_ms.saturating_mul(factor).min(cap_ms.max(base_ms));
    Duration::from_millis(bounded_ms)
}

#[derive(Default)]
pub(crate) struct ControllerSession {
    announced_suppressions: BTreeMap<Vec<u8>, SuppressedRefusalWatermark>,
    last_observed_targets: BTreeMap<Vec<u8>, (RepositoryAuthorityHeadId, Option<GitOid>)>,
    consecutive_transient: u32,
}

impl ControllerSession {
    pub(crate) fn next_wait(&self, base_interval: Duration) -> Duration {
        transient_backoff_duration(
            base_interval,
            self.consecutive_transient,
            MAX_TRANSIENT_BACKOFF,
        )
    }
}

#[derive(Clone, Copy)]
enum ProgressOutput {
    Stdout,
    Stderr,
}
struct Options {
    root: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    directory: PathBuf,
    initialize: bool,
    passes: u64,
    interval: Duration,
    refs: Vec<RefName>,
    profile: IndexKind,
    token_profile: Option<LexicalTokenProfile>,
    search_limits: SearchLimits,
    output: ProgressOutput,
}
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
// Service workers already own their node configuration. Only the standalone
// foreground command selects a local storage allowance here.
fn parse_foreground(args: &[OsString]) -> io::Result<(Options, Option<usize>)> {
    let (args, pack_blob_limit) = split_index_blob_limit(args).map_err(invalid)?;
    Ok((parse(args)?, pack_blob_limit))
}
fn parse_token_profile(value: &str) -> io::Result<LexicalTokenProfile> {
    match value {
        "ascii-word-postings-v1" => Ok(LexicalTokenProfile::AsciiWordV1),
        "unicode-word-postings-v1" => Ok(LexicalTokenProfile::UnicodeWordV1),
        _ => Err(invalid(
            "Expected ascii-word-postings-v1 or unicode-word-postings-v1.",
        )),
    }
}
fn parse(args: &[OsString]) -> io::Result<Options> {
    let (profile, token_profile, args) = match args {
        [flag, rest @ ..] if flag == "--symbols" => (IndexKind::Symbols, None, rest),
        [flag, value, rest @ ..] if flag == "--token-profile" => {
            let value = parse_token_profile(value.to_str().ok_or_else(|| invalid(USAGE))?)?;
            (IndexKind::Lexical, Some(value), rest)
        }
        _ => (IndexKind::Lexical, None, args),
    };
    if args.len() < 9 || args.len() > 8 + state::MAX_REFS || args.iter().any(|a| a.len() > 4096) {
        return Err(invalid(USAGE));
    }
    let text = |n: usize| {
        args[n]
            .to_str()
            .ok_or_else(|| invalid("Only filesystem paths may contain non-UTF-8 bytes."))
    };
    let id = |n| -> io::Result<[u8; 16]> {
        unhex(text(n)?, 16)?
            .try_into()
            .map_err(|_| invalid("Identity must be 16 bytes."))
    };
    let tenant = TenantId::from_bytes(id(1)?);
    let repository = RepositoryId::from_bytes(id(2)?);
    let format = match text(3)? {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err(invalid(USAGE)),
    };
    let initialize = match text(5)? {
        "init" => true,
        "resume" => false,
        _ => return Err(invalid(USAGE)),
    };
    let passes = decimal(text(6)?, 3600)?;
    let seconds = decimal(text(7)?, 3600)?;
    if passes == 0 || (passes > 1 && seconds == 0) || passes.saturating_sub(1) * seconds > 86_400 {
        return Err(invalid(USAGE));
    }
    let mut refs = (8..args.len())
        .map(|n| RefName::try_new(text(n)?.as_bytes()).map_err(|_| invalid("Invalid full ref.")))
        .collect::<io::Result<Vec<_>>>()?;
    refs.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    if refs.windows(2).any(|pair| pair[0] == pair[1])
        || refs
            .iter()
            .any(|r| r.as_bytes().len() > 1024 || !r.as_bytes().starts_with(b"refs/"))
        || refs.iter().map(|r| r.as_bytes().len()).sum::<usize>() > 16 * 1024
    {
        return Err(invalid("Invalid or duplicate reference scope."));
    }
    Ok(Options {
        root: PathBuf::from(&args[0]),
        tenant,
        repository,
        format,
        directory: PathBuf::from(&args[4]),
        initialize,
        passes,
        interval: Duration::from_secs(seconds),
        refs,
        profile,
        token_profile,
        search_limits: SearchLimits::default(),
        output: ProgressOutput::Stdout,
    })
}
fn generation(digest: [u8; 32]) -> io::Result<GraphGenerationId> {
    GraphGenerationId::from_internal_object_id(InternalObjectId::new(
        internal_algorithm_id(IdentityDomain::Generation),
        internal_domain_tag(IdentityDomain::Generation),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&digest).map_err(|e| invalid(e.to_string()))?,
    ))
    .map_err(|e| invalid(e.to_string()))
}
fn activation(value: &IndexPin) -> io::Result<GenerationActivation> {
    Ok(GenerationActivation {
        generation_id: generation(value.digest)?,
        authority_generation: HeadGeneration::try_new(value.number)
            .map_err(|e| invalid(e.to_string()))?,
    })
}
fn checkpoint(value: &GenerationActivation) -> io::Result<IndexPin> {
    let id = value.generation_id.as_internal_object_id();
    if id.algorithm().code_point() != 2 || id.codec_version() != CANONICAL_CODEC_VERSION {
        return Err(invalid("Unsupported progress identity profile."));
    }
    Ok(IndexPin {
        digest: id
            .digest()
            .as_bytes()
            .try_into()
            .map_err(|_| invalid("Unsupported generation width."))?,
        number: value.authority_generation.get(),
    })
}
fn token(id: &InternalObjectId) -> String {
    format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    )
}
#[derive(Default)]
struct Stop {
    budget: OperatorDeadline,
    deadline_expired: bool,
    control: Option<MaintenanceControl>,
    requested: bool,
    error: Option<String>,
}
impl Stop {
    fn observe(&mut self, directory: &Path) {
        if self.budget.checkpoint().is_err() {
            self.deadline_expired = true;
            self.requested = true;
        }
        if self
            .control
            .as_ref()
            .is_some_and(MaintenanceControl::is_stop_requested)
        {
            self.requested = true;
        }
        if self.requested {
            return;
        }
        match std::fs::symlink_metadata(directory.join("stop")) {
            Ok(_) => self.requested = true, // Contents and symlink targets are never read.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                self.requested = true;
                self.error = Some(e.to_string());
            }
        }
    }
}
/// Cancellation requests do not drop the native future. Keep polling it until
/// the owning node returns; a confirmed result always wins over a later stop.
fn drive<F: Future>(
    node: &OneNode,
    request: &NodeRequestContext,
    directory: &Path,
    future: F,
    stop: &mut Stop,
) -> F::Output {
    let mut future = pin!(future);
    let mut tick = pin!(asupersync::time::sleep(node.runtime().now(), TICK));
    stop.observe(directory);
    if stop.requested {
        request.cancel();
    }
    node.runtime().block_on(poll_fn(|cx| {
        if let Poll::Ready(result) = future.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if tick.as_mut().poll(cx).is_ready() {
            stop.observe(directory);
            if stop.requested {
                request.cancel();
            }
            tick.set(asupersync::time::sleep(node.runtime().now(), TICK));
            let _ = tick.as_mut().poll(cx); // Register the replacement timer's wake.
        }
        Poll::Pending
    }))
}
fn wait(node: &OneNode, directory: &Path, mut remaining: Duration, stop: &mut Stop) {
    stop.observe(directory);
    while !remaining.is_zero() && !stop.requested {
        let step = remaining.min(STOP_POLL_TICK);
        node.runtime().wait_for(step);
        remaining = remaining.saturating_sub(step);
        stop.observe(directory);
    }
}
fn suppression_fields(
    source_head: &RepositoryAuthorityHeadId,
    tip_commit: Option<GitOid>,
    config_digest: &[u8; 32],
    refusal_class: &str,
) -> String {
    let mut out = format!(
        ",\"snapshot_token\":\"{}\"",
        token(source_head.as_internal_object_id())
    );
    if let Some(commit) = tip_commit {
        out.push_str(&format!(",\"source_commit\":\"{commit}\""));
    }
    out.push_str(&format!(
        ",\"refusal_class\":\"{refusal_class}\",\"config_digest\":\"{}\"",
        hex(config_digest)
    ));
    out
}
/// A diagnostic that cannot be written must not end the controller. The log may
/// lie on the same full disk as the progress it reports about.
fn say(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{message}");
}
fn emit(options: &Options, reference: &RefName, status: &str, fields: &str) -> io::Result<()> {
    let line = format!(
        "{{\"type\":\"index_maintenance\",\"index_kind\":\"{}\",\"ref_hex\":\"{}\",\"state\":\"{status}\",\"repository_transaction_created\":false{fields}}}",
        options.profile.name(),
        hex(reference.as_bytes())
    );
    match options.output {
        ProgressOutput::Stdout => writeln!(io::stdout().lock(), "{line}"),
        ProgressOutput::Stderr => {
            say(format_args!("{line}"));
            Ok(())
        }
    }
}
fn pin_fields(value: &IndexPin) -> String {
    format!(
        ",\"index_token\":\"alg:2:{}\",\"index_number\":{}",
        hex(&value.digest),
        value.number
    )
}
const fn definite_race(error: &IndexError) -> bool {
    matches!(
        error,
        IndexError::Generation(
            GenerationAuthorityError::PredecessorMismatch { .. }
                | GenerationAuthorityError::ConcurrentActivation
                | GenerationAuthorityError::HeadAlreadyInitialized
        )
    )
}
fn candidate_digest(candidate: GraphGenerationId) -> io::Result<[u8; 32]> {
    let id = candidate.as_internal_object_id();
    if id.algorithm().code_point() != 2 || id.codec_version() != CANONICAL_CODEC_VERSION {
        return Err(invalid("Unsupported write-ahead candidate profile."));
    }
    let digest: [u8; 32] = id
        .digest()
        .as_bytes()
        .try_into()
        .map_err(|_| invalid("Unsupported candidate width."))?;
    if digest == [0; 32] {
        return Err(invalid("Zero write-ahead candidate."));
    }
    Ok(digest)
}
fn run_controlled_with_session(
    node: &OneNode,
    options: &Options,
    progress: &mut ProgressFile,
    control: Option<MaintenanceControl>,
    receipt: &mut MaintenanceReceipt,
    session: &mut ControllerSession,
) -> io::Result<bool> {
    run_controlled_with_budget(
        node,
        options,
        progress,
        control,
        receipt,
        OperatorDeadline::default(),
        session,
    )
}
fn run_controlled_with_budget(
    node: &OneNode,
    options: &Options,
    progress: &mut ProgressFile,
    control: Option<MaintenanceControl>,
    receipt: &mut MaintenanceReceipt,
    budget: OperatorDeadline,
    session: &mut ControllerSession,
) -> io::Result<bool> {
    let mut stop = Stop {
        budget,
        control,
        ..Stop::default()
    };
    let mut healthy = true;
    // References whose unpublished candidate was cleared and not yet rebuilt.
    let mut unbuilt = BTreeSet::new();
    let cfg_digest = backend::config_digest(
        options.profile,
        options.token_profile,
        options.format,
        options.search_limits,
    );
    'passes: for pass in 0..options.passes {
        stop.observe(&options.directory);
        if stop.requested {
            break;
        }
        service::increment(&mut receipt.passes)?;
        let mut saw_transient = false;
        let mut saw_target_change = false;
        let mut unsettled = false;
        let mut pass_head_id: Option<RepositoryAuthorityHeadId> = None;
        for reference in &options.refs {
            stop.observe(&options.directory);
            if stop.requested {
                break 'passes;
            }
            let row = progress
                .state
                .rows
                .get(reference.as_bytes())
                .ok_or_else(|| invalid("Missing progress row."))?
                .clone();
            if row.running {
                return Err(invalid(
                    "An interrupted attempt has no recorded candidate. Inspect it before resuming; do not reset the checkpoint.",
                ));
            }
            if row.preparing {
                // The v2 barrier could not permit any index write while this
                // durable phase remained selected. Legacy running stays blocked.
                progress.state.abandon_preparation(reference.as_bytes())?;
                progress.save()?;
                emit(options, reference, "preparation_recovered", "")?;
            }
            let floor = row.floor.as_ref().map(activation).transpose()?;
            // One finite background-controller budget per independent attempt.
            // Never replace the context of an in-flight or draining attempt.
            let request = match budget.request(node, BudgetClass::BackgroundController) {
                Ok(request) => request,
                Err(error) => {
                    stop.observe(&options.directory);
                    say(format_args!("{error}"));
                    break 'passes;
                }
            };
            // Armed pending recovery strictly takes precedence over suppression.
            if let Some(candidate) = row.pending {
                service::increment(&mut receipt.attempts)?;
                let result = drive(
                    node,
                    &request,
                    &options.directory,
                    options.profile.recover(
                        node,
                        &request,
                        reference,
                        generation(candidate)?,
                        floor.as_ref(),
                    ),
                    &mut stop,
                );
                match result {
                    Ok(
                        GenerationRecovery::Active { selected }
                        | GenerationRecovery::Superseded { selected, .. },
                    ) => {
                        let pin = checkpoint(selected.activation())?;
                        progress.state.acknowledge(
                            reference.as_bytes(),
                            pin.clone(),
                            Some(candidate),
                        )?;
                        progress.save()?;
                        session.announced_suppressions.remove(reference.as_bytes());
                        service::increment(&mut receipt.recovered)?;
                        emit(options, reference, "recovered", &pin_fields(&pin))?;
                    }
                    Ok(
                        GenerationRecovery::Uninitialized
                        | GenerationRecovery::NotInSelectedHistory { .. },
                    ) => {
                        // The owner of an inherited candidate has ended, so this
                        // lookup saw its final result: it was not published. Even
                        // a commit that the database restores later costs nothing.
                        // The next build replaces an exact predecessor, so it
                        // follows that generation or loses the race against it.
                        // For a candidate of this owner the lookup proves nothing:
                        // its write may still be on its way.
                        let cleared =
                            progress.clear_unpublished(reference.as_bytes(), candidate)?;
                        let state = if cleared {
                            service::increment(&mut receipt.cleared)?;
                            unbuilt.insert(reference.as_bytes());
                            "unpublished_candidate_cleared"
                        } else {
                            healthy = false;
                            unsettled = true;
                            "pending"
                        };
                        emit(
                            options,
                            reference,
                            state,
                            &format!(",\"candidate_token\":\"alg:2:{}\"", hex(&candidate)),
                        )?;
                    }
                    Err(error) => {
                        healthy = false;
                        saw_transient = true;
                        service::increment(&mut receipt.refused)?;
                        emit(options, reference, "recovery_unavailable", "")?;
                        say(format_args!("Index recovery: {error}"));
                    }
                }
                continue; // Recovery and a new build are separate invocations.
            }
            // O(1) authenticated head-id fast path: once a suppression
            // watermark for this ref has been verified in this session against
            // the live materialized target (confirming both source_head and
            // tip_commit), subsequent passes only need a single authenticated
            // head read (shared across all refs in this pass) — zero immutable
            // ref-state, config, or history materialization while the canonical
            // authority head is unchanged.
            if let Some(watermark) = row.suppressed_refusal.as_ref()
                && watermark.config_digest == cfg_digest
                && session.announced_suppressions.get(reference.as_bytes()) == Some(watermark)
            {
                let head_result = match pass_head_id {
                    Some(cached) => Ok(cached),
                    None => match drive(
                        node,
                        &request,
                        &options.directory,
                        backend::observe_authority_head_id(node, &request),
                        &mut stop,
                    ) {
                        Ok(id) => {
                            pass_head_id = Some(id);
                            Ok(id)
                        }
                        Err(error) => Err(error),
                    },
                };
                match head_result {
                    Ok(current_head_id)
                        if backend::head_digest(&current_head_id)? == watermark.source_head =>
                    {
                        healthy = false;
                        service::increment(&mut receipt.suppressed_refusals)?;
                        continue;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        healthy = false;
                        saw_transient = true;
                        service::increment(&mut receipt.refused)?;
                        emit(
                            options,
                            reference,
                            "refused",
                            ",\"refusal_class\":\"authority_unavailable\"",
                        )?;
                        say(format_args!(
                            "Index maintenance: authority observation refused: {error}"
                        ));
                        continue;
                    }
                }
            }
            // Cheap O(1) authenticated head+ref observation before any write-ahead
            // checkpoint save or tree traversal.
            let target = match drive(
                node,
                &request,
                &options.directory,
                backend::observe_source_target(node, &request, reference),
                &mut stop,
            ) {
                Ok(target) => target,
                Err(error) => {
                    healthy = false;
                    saw_transient = true;
                    service::increment(&mut receipt.refused)?;
                    emit(
                        options,
                        reference,
                        "refused",
                        ",\"refusal_class\":\"authority_unavailable\"",
                    )?;
                    say(format_args!(
                        "Index maintenance: authority observation refused: {error}"
                    ));
                    continue;
                }
            };
            let current_pair = (target.source_head, target.tip_commit);
            if session
                .last_observed_targets
                .get(reference.as_bytes())
                .is_some_and(|prev| *prev != current_pair)
            {
                saw_target_change = true;
            }
            session
                .last_observed_targets
                .insert(reference.as_bytes().to_vec(), current_pair);
            let head_bytes = target.head_digest()?;
            let tip_bytes = target.tip_bytes();
            if let Some(watermark) = row.suppressed_refusal.as_ref()
                && watermark.source_head == head_bytes
                && watermark.tip_commit == tip_bytes
                && watermark.config_digest == cfg_digest
            {
                healthy = false;
                service::increment(&mut receipt.suppressed_refusals)?;
                if session.announced_suppressions.get(reference.as_bytes()) != Some(watermark) {
                    emit(
                        options,
                        reference,
                        "refused_suppressed_for_head",
                        &suppression_fields(
                            &target.source_head,
                            target.tip_commit,
                            &cfg_digest,
                            &watermark.refusal_class,
                        ),
                    )?;
                    session
                        .announced_suppressions
                        .insert(reference.as_bytes().to_vec(), watermark.clone());
                }
                continue;
            }
            session.announced_suppressions.remove(reference.as_bytes());
            service::increment(&mut receipt.attempts)?;
            // Guarded preparation is restartable; only a durable original
            // candidate permits the native builder to proceed to any index put.
            progress.state.begin_preparation(reference.as_bytes())?;
            progress.save()?;
            let mut barrier_error = None;
            let result = {
                let mut before_publish = |candidate| match candidate_digest(candidate)
                    .and_then(|id| progress.arm(reference.as_bytes(), id))
                {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        barrier_error = Some(error);
                        Err(NodeWorkspaceRefusal::SourceIndex(Box::new(
                            IndexError::Lexical(LexicalError::Invalid(
                                "operator write-ahead checkpoint failed",
                            )),
                        )))
                    }
                };
                drive(
                    node,
                    &request,
                    &options.directory,
                    options.profile.reconcile(
                        node,
                        &request,
                        reference,
                        Some(&target),
                        floor.as_ref(),
                        options.search_limits,
                        options.token_profile,
                        cfg_digest,
                        &mut before_publish,
                    ),
                    &mut stop,
                )
            };
            // Do not turn a failed checkpoint write into an ordinary refusal
            // or release its lock, even though the native barrier prevented puts.
            if let Some(error) = barrier_error {
                return Err(error);
            }
            let armed = progress
                .state
                .rows
                .get(reference.as_bytes())
                .ok_or_else(|| invalid("Missing progress row after preparation."))?
                .pending;
            match result {
                Ok((source, activation)) => {
                    let pin = checkpoint(&activation)?;
                    progress
                        .state
                        .completed(reference.as_bytes(), pin.clone())?;
                    progress.save()?; // Durably retain the floor BEFORE acknowledging it.
                    unbuilt.remove(reference.as_bytes());
                    session.announced_suppressions.remove(reference.as_bytes());
                    service::increment(&mut receipt.observed_current)?;
                    emit(
                        options,
                        reference,
                        "observed_current",
                        &format!(
                            "{},\"snapshot_token\":\"{}\",\"source_commit\":\"{}\"{}",
                            pin_fields(&pin),
                            token(source.source_head.as_internal_object_id()),
                            source.commit,
                            match source.token_profile {
                                Some(profile) => lexical_coverage_fields(source.coverage, profile),
                                None => index_coverage_fields(source.coverage),
                            }
                        ),
                    )?;
                }
                Err(AttemptFailure::Publication {
                    candidate,
                    error,
                    definite_race,
                }) => {
                    let candidate = candidate_digest(candidate)?;
                    if armed != Some(candidate) {
                        return Err(invalid(
                            "Publication identity bypassed the durable barrier; preserve progress.",
                        ));
                    }
                    healthy = false;
                    if definite_race {
                        progress
                            .state
                            .publication_refused(reference.as_bytes(), candidate)?;
                        progress.save()?;
                        saw_transient = true;
                        service::increment(&mut receipt.refused)?;
                        emit(options, reference, "refused", "")?;
                    } else {
                        // Already durable BEFORE the first possible publication
                        // effect. A lost return path needs no second identity write.
                        unsettled = true;
                        emit(
                            options,
                            reference,
                            "pending",
                            &format!(",\"candidate_token\":\"alg:2:{}\"", hex(&candidate)),
                        )?;
                    }
                    say(format_args!("Index publication not confirmed: {error}"));
                }
                Err(AttemptFailure::PermanentForSource {
                    source_head,
                    tip_commit,
                    config_digest,
                    refusal_class,
                    message,
                }) => {
                    if armed.is_some() {
                        return Err(invalid(format!(
                            "Unexpected failure after candidate recording; preserve pending state: {message}"
                        )));
                    }
                    let watermark = SuppressedRefusalWatermark {
                        source_head: backend::head_digest(&source_head)?,
                        tip_commit: tip_commit.map(|oid| oid.as_bytes().to_vec()),
                        config_digest,
                        refusal_class: refusal_class.to_owned(),
                    };
                    progress
                        .state
                        .refuse_with_suppression(reference.as_bytes(), watermark)?;
                    progress.save()?;
                    healthy = false;
                    service::increment(&mut receipt.refused)?;
                    let fields = format!(
                        "{},\"suppressed_for_head\":true",
                        suppression_fields(&source_head, tip_commit, &config_digest, refusal_class)
                    );
                    emit(options, reference, "refused", &fields)?;
                    say(format_args!("Index maintenance: {message}"));
                }
                Err(AttemptFailure::Transient {
                    refusal_class,
                    message,
                }) => {
                    if armed.is_some() {
                        return Err(invalid(format!(
                            "Unexpected failure after candidate recording; preserve pending state: {message}"
                        )));
                    }
                    progress.state.refuse(reference.as_bytes())?;
                    progress.save()?;
                    healthy = false;
                    saw_transient = true;
                    service::increment(&mut receipt.refused)?;
                    emit(
                        options,
                        reference,
                        "refused",
                        &format!(",\"refusal_class\":\"{refusal_class}\""),
                    )?;
                    say(format_args!("Index maintenance: {message}"));
                }
            }
        }
        stop.observe(&options.directory);
        if unsettled && stop.control.is_some() && !stop.requested {
            return Err(io::Error::other(
                "The publication of an index candidate got no definite answer. The next run looks it up.",
            ));
        }
        if saw_transient {
            session.consecutive_transient = if saw_target_change {
                1
            } else {
                session.consecutive_transient.saturating_add(1)
            };
        } else {
            session.consecutive_transient = 0;
        }
        if pass + 1 < options.passes {
            wait(
                node,
                &options.directory,
                session.next_wait(options.interval),
                &mut stop,
            );
        }
    }
    stop.observe(&options.directory);
    if let Some(error) = stop.error {
        return Err(invalid(format!("Stop control failed after drain: {error}")));
    }
    if stop.deadline_expired {
        say(format_args!(
            "ResourceBudgetExceeded: operator command deadline expired; native work drained; preserve recorded candidates"
        ));
    }
    Ok(healthy
        && unbuilt.is_empty()
        && !stop.deadline_expired
        && progress
            .state
            .rows
            .values()
            .all(|row| !row.running && !row.preparing && row.pending.is_none()))
}

#[must_use]
pub fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .take(8 + state::MAX_REFS + 4)
        .collect();
    run_os_cli(&args)
}
#[must_use]
pub fn run_cli(args: &[String]) -> ExitCode {
    run_cli_with_timeout(args, None)
}
#[must_use]
pub fn run_cli_with_timeout(args: &[String], timeout: Option<Duration>) -> ExitCode {
    let args: Vec<OsString> = args
        .iter()
        .take(8 + state::MAX_REFS + 4)
        .map(OsString::from)
        .collect();
    run_os_cli_with_timeout(&args, timeout)
}
#[must_use]
pub fn run_os_cli(args: &[OsString]) -> ExitCode {
    run_os_cli_with_timeout(args, None)
}
fn run_os_cli_with_timeout(args: &[OsString], timeout: Option<Duration>) -> ExitCode {
    if args.len() == 1 && matches!(args[0].to_str(), Some("--help" | "-h")) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let budget = match OperatorDeadline::new(timeout) {
        Ok(budget) => budget,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let (options, pack_blob_limit) = match parse_foreground(args) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if !cfg!(unix)
        || internal_algorithm_id(IdentityDomain::Generation).code_point() != 2
        || CANONICAL_CODEC_VERSION != fgit_types::CodecVersion::new(1, 0)
    {
        eprintln!("This progress profile requires Unix and SHA-256 generation codec v1.");
        return ExitCode::FAILURE;
    }
    if let Err(error) =
        fgit_object_fabric::local::validate_storage_features_read_only(&options.root)
    {
        eprintln!("Open failed: {error}");
        return ExitCode::from(2);
    }
    let config = index_node_config(
        &options.root,
        options.tenant,
        options.repository,
        options.format,
        pack_blob_limit,
    );
    let mut node = match OneNode::open_existing(config) {
        Ok(node) => node,
        Err(e) => {
            eprintln!("Open failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ready = budget
        .request(&node, BudgetClass::Database)
        .and_then(|request| {
            node.runtime()
                .block_on(node.authenticate_authority_head_in(&request))
                .map_err(|e| e.to_string())
                .and_then(|head| {
                    node.bring_into_service(head.receipt().generation())
                        .map_err(|e| e.to_string())
                })
        });
    if let Err(error) = ready {
        eprintln!("Authority unavailable: {error}");
        if let Err(error) = node.shutdown() {
            eprintln!("Shutdown also failed: {error}");
        }
        return ExitCode::FAILURE;
    }
    let binding = options.profile.bind(
        format!(
            "{} {} {} {}",
            options.tenant,
            options.repository,
            node.repository_incarnation_id(),
            options.format.as_str()
        ),
        options.token_profile,
    );
    let refs = options
        .refs
        .iter()
        .map(|r| r.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let progress = State::new(binding, &refs)
        .and_then(|state| ProgressFile::open(&options.directory, options.initialize, state));
    let mut progress = match progress {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Progress unavailable: {error}");
            if let Err(error) = node.shutdown() {
                eprintln!("Shutdown also failed: {error}");
            }
            return ExitCode::FAILURE;
        }
    };
    let mut session = ControllerSession::default();
    let result = run_controlled_with_budget(
        &node,
        &options,
        &mut progress,
        None,
        &mut MaintenanceReceipt::default(),
        budget,
        &mut session,
    );
    let shutdown = node.shutdown(); // Explicit after success, refusal or stop; no live future is dropped.
    if let Err(error) = shutdown {
        eprintln!("Shutdown failed; run.lock retained: {error}. No rollback is implied.");
        return ExitCode::FAILURE;
    }
    match result {
        Ok(healthy) => {
            if let Err(error) = progress.release() {
                eprintln!("Progress release failed: {error}");
                return ExitCode::FAILURE;
            }
            if healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!(
                "Maintenance stopped; run.lock retained for inspection: {error}. Confirmed activations are not undone."
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "index_maintenance/worker_tests.rs"]
mod tests;
