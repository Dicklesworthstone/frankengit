//! Explicit local-owner entry point for repository-bound workflow execution.
//! Parsing never opens a repository or interprets workflow text as authority.

pub mod artifacts;
mod dispatch;
mod events;
#[cfg(target_os = "linux")]
mod fusion;
mod merge;
mod merge_dispatch;
mod publish;
mod publish_candidate;
mod publish_run;
mod rebase;
mod recovery;
mod watch;
use super::publication_support::quote;
#[cfg(target_os = "linux")]
use fgit_cli::job_time::{JobTime, LimitKind, ReachedLimit};
#[cfg(target_os = "linux")]
use fgit_runner::workflow::WorkflowLimits;
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, RefName,
    RepositoryAuthorityHeadId, RepositoryId, RepositoryIncarnationId, TenantId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;

const USAGE: &str = "usage: fg workflow run <storage-root> <tenant-id> <repository-id> <ref>
  --trusted-local --workflow <repository-path> --run-parent <absolute-private-directory>
  --run-id <32-lowercase-hex> --input <repository-path> [--input <repository-path> ...]
  [--object-format sha1|sha256] [--expected-head <snapshot-token>]
  [--expected-commit <native-oid>] [--expected-incarnation <id>]
  [--ref-hex] [--workflow-hex <hex> instead of --workflow]
  [--input-hex <hex> instead of each --input]
  [--workflow-step-timeout-secs <1..3600>] [--workflow-run-timeout-secs <1..3600>]
  [--workflow-stream-bytes <1..2097152>] [--workflow-total-output-bytes <2..16777216>]
  [--artifact-root <absolute-private-directory>]
  [--artifact-logs] [--artifact <workflow:job:output> ...]
  [--artifact-hex <workflow-path-hex:job:output-path-hex> ...]
  [--max-artifact-mib <1..64>] [--max-artifact-total-mib <1..512>]
  [--output-store-max-entries <1..16384>]
  [--artifact-input <workflow:consumer:producer:output:destination> ...]
  [--artifact-retained-input <workflow:consumer:manifest-sha256:artifact-sha256:output:destination> ...]
  [--artifact-retained-input-hex <workflow-hex:consumer:manifest-sha256:artifact-sha256:output-hex:destination-hex> ...]
  [--artifact-input-hex <workflow-hex:consumer:producer:output-hex:destination-hex> ...]
  [--max-artifact-input-total-mib <1..512>]

Batch merge/squash candidate: fg workflow dispatch-merge-candidate --help.

Unpublished candidate: replace run with run-candidate and also supply
  --bundle <stable-local-file> --candidate-commit <reviewed-native-oid>
  --expected-commit <canonical-base-oid> (mandatory for run-candidate).
Only an exact single-parent candidate with the base as its prerequisite is
supported. Workflow scripts AND copied inputs come from the candidate, not the
base. Review and trust those candidate scripts before invoking. The bundle is
validated without object import, ref publication, or a canonical green check.
Canonical base provenance and actual executed candidate remain separate in JSON.
For explicit merge-commit or squash inputs: fg workflow run-merge-candidate --help.
For a complete linear rebase candidate: fg workflow run-rebase-candidate --help.
For all selected candidate workflows: fg workflow dispatch-merge-candidate --help.
For event-matched directory dispatch: fg workflow dispatch --help.
For canonical ref-change polling: fg workflow watch --help.
For events that a killed watch left without a result: fg workflow events --help.
For offline saved results/evidence (without replay): fg workflow recover --help.
For certified FG-095 DAG fusion & certificate checks: fg workflow fuse-dag --help, fg workflow verify-fusion --help.
To record a saved job observation on its canonical branch: fg workflow publish --help.
To record an exact unpublished PR candidate observation: fg workflow publish-candidate --help.
To publish all completed jobs in an exact saved snapshot: fg workflow publish-run --help.

Linux only. The run parent must already exist with mode 0700. Review and trust
ALL scripts before invoking: jobs run as your host user, not inside a hostile-code
sandbox. Inputs select copied repository files; they do not restrict host access.
Input prefixes are normalized repository file/directory paths and must not overlap.
The workflow must be included in those explicit input prefixes. Its entire graph
must use runs-on: fgit-trusted-local and the native supported YAML subset.

One pinned source snapshot; fresh private copies for jobs; ordered steps within
jobs. No automatic retries, source publication, secret injection, remote listener,
trigger service, or authoritative green check. Native defaults: 60 seconds per
step, 600 seconds per run, 256 KiB per captured stream, 16 MiB total captured output.
The four --workflow-* budget options select explicit native execution limits.
The step timeout must fit the run timeout. Request/service deadlines and workflow
timeout-minutes can only tighten these budgets; they never extend them.
The whole command may take the selected run timeout plus 300 seconds for the work
around it. fg --timeout-secs <seconds> workflow run ... replaces that sum and always
wins, also when it is shorter. A limit that ends a workflow is named on stderr.

Optional capture requires an existing nonsymlink 0700 artifact root and either
--artifact-logs or 1..64 exact workflow/job/file selections, or both. Matrix jobs
use their expanded IDs. --artifact-logs retains every executed step's bounded raw
stdout/stderr, including failed-step diagnostics, as immutable BuildLog artifacts.
It does not require any file selector. Empty streams are valid; output_complete
records whether the runner captured a complete stream. Logs are not redacted.
Regular selected files are verified and retained before workspace cleanup; missing,
unsafe, oversized or corrupt payloads prevent success. Defaults: 16 MiB per payload,
64 MiB cumulative file/log payloads, including all children of a dispatch. Provenance
manifests bind exact producing attempts and sources. Log custody appears separately
in artifact_logs and job-NNN-logs.json; it never changes a failed job into success.
Use fg artifact inspect/export with --trust-domain trusted-workflow-local-owner to
retrieve immutable bytes.
This script profile does not create a BuildInputCapsule or authorize cache reuse.
Capture and explicit inputs also support run-candidate and run-merge-candidate;
provenance retains the exact unpublished candidate and canonical base identity.
Explicit artifact inputs copy a successful direct dependency's captured output to
.fgit-artifacts/<destination> in the consumer's fresh workspace. The entire contract
is validated before any job starts. Payload and current-attempt provenance are
reverified before materialization. Fan-out copies share a separate 64 MiB delivery
allowance by default, including every child of a dispatch. Destinations cannot
overlap source inputs. Delivery refusal prevents the consumer from starting.

Each run creates workflow-<run-id>/attempt.json before starting any process and
report.json after close or explicit containment. Occupied run IDs always refuse.
A missing report after interruption is NOT proof that no command ran. Do not
remove an interrupted slot or choose a new run ID until effects and descendants
are reconciled. Uncertain workspaces are retained, not silently erased.

Stdout is one JSON result after explicit node shutdown; raw tool bytes are hex.
Exit 0: all jobs succeeded and cleanup completed; 1: non-green completed report;
2: input, infrastructure, receipt-output or node-cleanup failure.";

#[derive(Debug)]
struct Candidate {
    bundle: PathBuf,
    base: GitOid,
    commit: GitOid,
}
#[derive(Debug)]
struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    reference: RefName,
    format: GitHashAlgorithm,
    workflow: Vec<u8>,
    inputs: Vec<Vec<u8>>,
    parent: PathBuf,
    run_id: [u8; 16],
    head: Option<RepositoryAuthorityHeadId>,
    commit: Option<GitOid>,
    incarnation: Option<RepositoryIncarnationId>,
    candidate: Option<Candidate>,
    artifacts: Option<artifacts::Options>,
    #[cfg(target_os = "linux")]
    limits: WorkflowLimits,
}

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.first().is_some_and(|action| action == "fuse-dag") {
        #[cfg(target_os = "linux")]
        {
            return fusion::run_fuse(args);
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(
                "certified workflow DAG fusion CLI requires Linux; no fallback is selected".into(),
            );
        }
    }
    if args.first().is_some_and(|action| action == "verify-fusion") {
        #[cfg(target_os = "linux")]
        {
            return fusion::run_verify(args);
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(
                "certified workflow DAG fusion verification requires Linux; no fallback is selected"
                    .into(),
            );
        }
    }
    if args
        .first()
        .is_some_and(|action| action == "run-rebase-candidate")
    {
        return rebase::run(args);
    }
    if args
        .first()
        .is_some_and(|action| action == "publish-candidate")
    {
        return publish_candidate::run(args, &mut std::io::stdout().lock());
    }
    if args
        .first()
        .is_some_and(|action| action == "dispatch-merge-candidate")
    {
        return merge_dispatch::run(args);
    }
    if args.first().is_some_and(|action| action == "publish-run") {
        return publish_run::run(args, &mut std::io::stdout().lock());
    }
    if args.first().is_some_and(|action| action == "watch") {
        return watch::run(args);
    }
    if args.first().is_some_and(|action| action == "events") {
        return events::run(args);
    }
    if args.first().is_some_and(|action| action == "dispatch") {
        return dispatch::run(args);
    }
    if args.first().is_some_and(|action| action == "publish") {
        return publish::run(args, &mut std::io::stdout().lock());
    }
    if args.first().is_some_and(|action| action == "recover") {
        return recovery::run(args);
    }
    if args
        .first()
        .is_some_and(|action| action == "run-merge-candidate")
    {
        return merge::run(args);
    }
    if args == ["--help"] || args == ["run", "--help"] || args == ["run-candidate", "--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let options = parse(args)?;
    #[cfg(target_os = "linux")]
    {
        execute(options, None)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = options;
        Err("trusted workflow execution requires Linux; no alternative runner is selected".into())
    }
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 5
        || !matches!(
            args.first().map(String::as_str),
            Some("run" | "run-candidate" | "watch")
        )
    {
        return Err(USAGE.into());
    }
    let candidate_mode = args[0] == "run-candidate";
    let watch_mode = args[0] == "watch";
    if args.len() > 2100
        || args.iter().any(|s| s.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 128 * 1024
    {
        return Err("workflow arguments exceed the bounded profile".into());
    }
    if args[1].is_empty() || args[1].len() > 4096 {
        return Err("invalid storage path".into());
    }
    let tenant = TenantId::from_hex(&args[2]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[3]).map_err(|_| "invalid repository ID")?;
    let mut flags = BTreeMap::new();
    let mut inputs = BTreeSet::new();
    let mut artifact_selections = Vec::new();
    let mut artifact_inputs = Vec::new();
    let mut retained_artifact_inputs = Vec::new();
    let mut cursor = 5;
    while cursor < args.len() {
        let flag = args[cursor].as_str();
        cursor += 1;
        if matches!(flag, "--trusted-local" | "--ref-hex" | "--artifact-logs") {
            if flags.insert(flag, "").is_some() {
                return Err(format!("duplicate {flag}"));
            }
            continue;
        }
        if !matches!(
            flag,
            "--workflow"
                | "--workflow-hex"
                | "--input"
                | "--input-hex"
                | "--run-parent"
                | "--run-id"
                | "--object-format"
                | "--expected-head"
                | "--expected-commit"
                | "--expected-incarnation"
                | "--artifact-root"
                | "--artifact"
                | "--artifact-hex"
                | "--max-artifact-mib"
                | "--max-artifact-total-mib"
                | "--output-store-max-entries"
                | "--artifact-input"
                | "--artifact-input-hex"
                | "--artifact-retained-input"
                | "--artifact-retained-input-hex"
                | "--max-artifact-input-total-mib"
                | "--dag-fusion"
        ) && !crate::workflow_limits::is_option(flag)
            && !(candidate_mode && matches!(flag, "--bundle" | "--candidate-commit"))
        {
            return Err(format!("unknown workflow option {flag:?}"));
        }
        let value = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        if matches!(flag, "--input" | "--input-hex") {
            let bytes = if flag == "--input-hex" {
                unhex(value, 4096)?
            } else {
                value.as_bytes().to_vec()
            };
            validate_path(&bytes)?;
            if inputs.len() >= 1024 || !inputs.insert(bytes) {
                return Err(
                    "inputs must be distinct repository file/directory paths, at most 1024".into(),
                );
            }
        } else if matches!(flag, "--artifact" | "--artifact-hex") {
            if artifact_selections.len() >= 64 {
                return Err("at most 64 artifact selections are permitted".into());
            }
            artifact_selections.push(artifacts::selection(value, flag == "--artifact-hex")?);
        } else if matches!(flag, "--artifact-input" | "--artifact-input-hex") {
            if artifact_inputs.len() + retained_artifact_inputs.len() >= 64 {
                return Err("at most 64 artifact input selections are permitted".into());
            }
            artifact_inputs.push(artifacts::input_selection(
                value,
                flag == "--artifact-input-hex",
            )?);
        } else if matches!(
            flag,
            "--artifact-retained-input" | "--artifact-retained-input-hex"
        ) {
            if artifact_inputs.len() + retained_artifact_inputs.len() >= 64 {
                return Err("at most 64 combined artifact input selections are permitted".into());
            }
            retained_artifact_inputs.push(artifacts::retained_input_selection(
                value,
                flag == "--artifact-retained-input-hex",
            )?);
        } else if flags.insert(flag, value.as_str()).is_some() {
            return Err(format!("duplicate {flag}"));
        }
    }
    if !flags.contains_key("--trusted-local") {
        return Err("--trusted-local is mandatory: scripts have host-user privileges".into());
    }
    if let Some(raw_mode) = flags.get("--dag-fusion").copied() {
        let _ = fgit_admission::workflow_fusion::DagFusionMode::parse(raw_mode)
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "linux")]
    let limits = crate::workflow_limits::parse(&flags)?;
    let value = |flag: &str| {
        flags
            .get(flag)
            .copied()
            .ok_or_else(|| format!("missing {flag}"))
    };
    let format = match flags.get("--object-format").copied().unwrap_or("sha1") {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err("object format must be sha1 or sha256".into()),
    };
    let reference = if flags.contains_key("--ref-hex") {
        unhex(&args[4], 4096)?
    } else {
        args[4].as_bytes().to_vec()
    };
    let reference = RefName::try_new(&reference).map_err(|_| "invalid reference bytes")?;
    let workflow = match (flags.get("--workflow"), flags.get("--workflow-hex")) {
        (Some(path), None) => path.as_bytes().to_vec(),
        (None, Some(path)) => unhex(path, 4096)?,
        _ => return Err("supply exactly one of --workflow and --workflow-hex".into()),
    };
    validate_path(&workflow)?;
    if inputs.iter().any(|prefix| {
        prefix
            .iter()
            .enumerate()
            .any(|(offset, byte)| *byte == b'/' && inputs.contains(&prefix[..offset]))
    }) {
        return Err("input prefixes must not overlap".into());
    }
    if inputs.is_empty()
        || inputs.iter().map(Vec::len).sum::<usize>() > 64 * 1024
        || !inputs.iter().any(|prefix| {
            workflow == *prefix
                || workflow
                    .strip_prefix(prefix.as_slice())
                    .is_some_and(|rest| rest.starts_with(b"/"))
        })
    {
        return Err("bounded explicit inputs must include the workflow path".into());
    }
    // Watch execution IDs come only from authenticated decision history. The
    // compatibility field is never passed to the native watch dispatcher.
    let run_id: [u8; 16] = if watch_mode {
        if ["--run-id", "--expected-head", "--expected-commit"]
            .iter()
            .any(|flag| flags.contains_key(flag))
        {
            return Err("watch derives event and source identity; run IDs and fixed head/commit flags are not accepted".into());
        }
        [1; 16]
    } else {
        unhex(value("--run-id")?, 16)?
            .try_into()
            .map_err(|_| "run ID must have 32 hex digits")?
    };
    if run_id == [0; 16] {
        return Err("run ID cannot be zero".into());
    }
    let parent = PathBuf::from(value("--run-parent")?);
    if !parent.is_absolute() {
        return Err("run parent must be an absolute private directory".into());
    }
    let head = flags
        .get("--expected-head")
        .map(|text| parse_head(text))
        .transpose()?;
    let commit = flags
        .get("--expected-commit")
        .map(|text| native_oid(text, format))
        .transpose()?;
    let incarnation = flags
        .get("--expected-incarnation")
        .map(|text| {
            RepositoryIncarnationId::from_hex(text).map_err(|_| "invalid incarnation ID".to_owned())
        })
        .transpose()?;
    let artifacts = artifacts::options_with_retained_inputs(
        &flags,
        artifact_selections,
        artifact_inputs,
        retained_artifact_inputs,
    )?;
    let candidate = if candidate_mode {
        let base = commit.ok_or("--expected-commit is mandatory for run-candidate")?;
        let candidate = native_oid(value("--candidate-commit")?, format)?;
        let bundle = value("--bundle")?;
        if bundle.is_empty() || bundle.len() > 4096 {
            return Err("bundle must be a bounded local file path".into());
        }
        if candidate == base
            || !reference.as_bytes().starts_with(b"refs/heads/")
            || reference.as_bytes().len() > 4096
        {
            return Err(
                "candidate requires a bounded branch and must differ from the canonical base"
                    .into(),
            );
        }
        Some(Candidate {
            bundle: bundle.into(),
            base,
            commit: candidate,
        })
    } else {
        None
    };
    Ok(Options {
        #[cfg(target_os = "linux")]
        limits,
        storage: args[1].clone().into(),
        tenant,
        repository,
        reference,
        format,
        workflow,
        inputs: inputs.into_iter().collect(),
        parent,
        run_id,
        head,
        commit,
        incarnation,
        candidate,
        artifacts,
    })
}
fn native_oid(text: &str, format: GitHashAlgorithm) -> Result<GitOid, String> {
    if unhex(text, format.digest_len())?.len() != format.digest_len() {
        return Err("invalid expected commit width".into());
    }
    let oid = GitOid::from_hex(format, text).map_err(|_| "invalid expected commit")?;
    if oid.is_zero() {
        return Err("expected commit cannot be zero".into());
    }
    Ok(oid)
}
fn validate_path(path: &[u8]) -> Result<(), String> {
    if path.is_empty()
        || path.len() > 4096
        || path.contains(&0)
        || path
            .split(|b| *b == b'/')
            .any(|p| p.is_empty() || p == b"." || p == b"..")
    {
        return Err("invalid repository path".into());
    }
    Ok(())
}
pub fn unhex(text: &str, maximum: usize) -> Result<Vec<u8>, String> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || text.len() > maximum * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected bounded lowercase hexadecimal".into());
    }
    let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    Ok(text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| (digit(p[0]) << 4) | digit(p[1]))
        .collect())
}
fn parse_head(text: &str) -> Result<RepositoryAuthorityHeadId, String> {
    let (algorithm, digest) = text
        .strip_prefix("head:")
        .unwrap_or(text)
        .strip_prefix("alg:")
        .and_then(|s| s.split_once(':'))
        .ok_or("expected algorithm-qualified snapshot token")?;
    if algorithm.is_empty()
        || !algorithm.bytes().all(|b| b.is_ascii_digit())
        || (algorithm.len() > 1 && algorithm.starts_with('0'))
    {
        return Err("invalid head algorithm".into());
    }
    let algorithm =
        DigestAlgorithmId::try_new(algorithm.parse().map_err(|_| "head algorithm overflow")?)
            .map_err(|_| "invalid head algorithm")?;
    let digest = DigestBytes::try_new(&unhex(digest, 64)?).map_err(|_| "invalid head digest")?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        algorithm,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}

#[cfg(target_os = "linux")]
fn execute(
    options: Options,
    merge: Option<(
        fgit_forge::event::NativeMerge,
        fgit_forge::preparation::MergeCommitStyle,
    )>,
) -> Result<u8, String> {
    execute_selected(options, merge, None, None)
}

#[cfg(target_os = "linux")]
fn execute_selected(
    options: Options,
    merge: Option<(
        fgit_forge::event::NativeMerge,
        fgit_forge::preparation::MergeCommitStyle,
    )>,
    dispatch_event: Option<&str>,
    rebase: Option<fgit_forge::event::NativeMerge>,
) -> Result<u8, String> {
    use fgit_node::{NodeConfig, OneNode};
    let artifact_config = options
        .artifacts
        .as_ref()
        .map(artifacts::Options::node_config)
        .transpose()?;
    // Complete bounded local intake before opening repository state. The file
    // is transport only; native validation still precedes host execution.
    let bundle = options
        .candidate
        .as_ref()
        .map(|candidate| {
            super::publication_support::read_bundle(&candidate.bundle, 128 * 1024 * 1024)
        })
        .transpose()?;
    let signals = fgit_node::TerminationSignals::install()
        .map_err(|e| format!("workflow signal registration failed: {e}"))?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage, options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|e| e.to_string())?;
    let mut monitor_cleanup = None;
    let mut time_limit = None;
    let operation = (|| -> Result<_, String> {
        if options
            .incarnation
            .is_some_and(|expected| expected != node.repository_incarnation_id())
        {
            return Err("repository incarnation changed; no workflow started".into());
        }
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .map_err(|e| e.to_string())?;
        node.bring_into_service(head.receipt().generation())
            .map_err(|e| e.to_string())?;
        let limits = options.limits;
        let (result, cleanup) = with_job_request(&node, signals, &limits, |request, time| {
            if let Some(event) = dispatch_event {
                let (merge, style) = merge.as_ref().ok_or("merge dispatch coordinates missing")?;
                let bytes = bundle.as_deref().ok_or("merge dispatch bundle missing")?;
                return node
                    .runtime()
                    .block_on(node.dispatch_trusted_merge_workflows_in(
                        request,
                        merge,
                        bytes,
                        *style,
                        &options.workflow,
                        event,
                        options.run_id,
                        &options.parent,
                        &options.inputs,
                        options.head,
                        options.limits,
                        artifact_config.as_ref(),
                    ))
                    .map(|report| {
                        if !report.succeeded() {
                            let runs = report.runs().iter().map(|run| &run.execution);
                            time_limit = time_limit_event(&limits, time.reached(), runs);
                        }
                        (report.to_json(), report.succeeded(), report.run_directory)
                    })
                    .map_err(|e| time.explain(e.to_string()));
            }
            let mut settle = |report: fgit_node::TrustedWorkflowRun| {
                if !report.succeeded() {
                    let reached = time.reached().filter(|_| report.request_interrupted);
                    time_limit = time_limit_event(&limits, reached, [&report.execution]);
                }
                (report.to_json(), report.succeeded(), report.run_directory)
            };
            if let Some(rebase) = &rebase {
                let bytes = bundle.as_deref().ok_or("rebase candidate bundle missing")?;
                return node
                    .runtime()
                    .block_on(node.run_trusted_rebase_workflow_in(
                        request,
                        rebase,
                        bytes,
                        &options.workflow,
                        options.run_id,
                        &options.parent,
                        &options.inputs,
                        options.head,
                        options.limits,
                        artifact_config.as_ref(),
                    ))
                    .map(&mut settle)
                    .map_err(|e| time.explain(e.to_string()));
            }
            match (merge.as_ref(), &options.candidate, bundle.as_deref()) {
                (Some((merge, style)), Some(_), Some(bytes)) => {
                    node.runtime()
                        .block_on(node.run_trusted_merge_workflow_with_options_in(
                            request,
                            merge,
                            bytes,
                            &options.workflow,
                            options.run_id,
                            &options.parent,
                            &options.inputs,
                            options.head,
                            options.limits,
                            artifact_config.as_ref(),
                            *style,
                        ))
                }
                (None, Some(candidate), Some(bytes)) => {
                    node.runtime()
                        .block_on(node.run_trusted_candidate_workflow_with_artifacts_in(
                            request,
                            &options.reference,
                            (candidate.base, candidate.commit),
                            bytes,
                            &options.workflow,
                            options.run_id,
                            &options.parent,
                            &options.inputs,
                            options.head,
                            options.limits,
                            artifact_config.as_ref(),
                        ))
                }
                (None, None, None) => {
                    node.runtime()
                        .block_on(node.run_trusted_workflow_with_artifacts_in(
                            request,
                            &options.reference,
                            &options.workflow,
                            options.run_id,
                            &options.parent,
                            &options.inputs,
                            (options.head, options.commit),
                            options.limits,
                            artifact_config.as_ref(),
                        ))
                }
                _ => return Err("candidate input was not loaded; no workflow started".into()),
            }
            .map(&mut settle)
            .map_err(|e| time.explain(e.to_string()))
        })?;
        monitor_cleanup = cleanup;
        result
    })();
    let cleanup = workflow_cleanup(
        monitor_cleanup,
        node.shutdown().err().map(|e| e.to_string()),
    );
    match operation {
        Ok((report, succeeded, directory)) => {
            report_time_limit(time_limit.as_deref());
            let result = if dispatch_event.is_some() {
                dispatch::finish(
                    &mut std::io::stdout().lock(),
                    &report,
                    succeeded,
                    cleanup.as_deref(),
                )
            } else {
                finish(
                    &mut std::io::stdout().lock(),
                    &report,
                    succeeded,
                    cleanup.as_deref(),
                )
            };
            result.map_err(|e| {
                format!(
                    "{e}; completed report remains at {}; do not replay the attempt",
                    directory.join("report.json").display()
                )
            })
        }
        Err(error) => Err(format!(
            "{error}{}; inspect any existing attempt directory before retrying; an error is not proof that no command ran",
            cleanup.map_or_else(String::new, |e| format!("; node shutdown also failed: {e}"))
        )),
    }
}
#[cfg(target_os = "linux")]
fn with_signal_request<T>(
    node: &fgit_node::OneNode,
    signals: fgit_node::TerminationSignals,
    work: impl FnOnce(&fgit_node::NodeRequestContext) -> T,
) -> Result<(T, Option<String>), String> {
    let parent = fgit_cli::command_request_context(node);
    let (result, cleanup) = signals
        .run_request(node.runtime(), &parent, work)
        .map_err(|e| e.to_string())?;
    Ok((result, cleanup.err().map(|e| e.to_string())))
}

/// Runs a job under a request that covers the selected run limit, unless the
/// operator chose a limit for the whole command (frankengit-lv8ri).
#[cfg(target_os = "linux")]
fn with_job_request<T>(
    node: &fgit_node::OneNode,
    signals: fgit_node::TerminationSignals,
    limits: &WorkflowLimits,
    work: impl FnOnce(&fgit_node::NodeRequestContext, &JobTime) -> T,
) -> Result<(T, Option<String>), String> {
    let (time, parent) = JobTime::start(
        node,
        "workflow run",
        "--workflow-run-timeout-secs",
        limits.run_timeout,
    );
    let (result, cleanup) = signals
        .run_request(node.runtime(), &parent, |request| work(request, &time))
        .map_err(|e| e.to_string())?;
    Ok((result, cleanup.err().map(|e| e.to_string())))
}

/// The time limit that kept a workflow from succeeding, as one JSON line for
/// stderr. A stop by a signal and an ordinary failure name none.
#[cfg(target_os = "linux")]
fn time_limit_event<'a>(
    limits: &WorkflowLimits,
    reached: Option<ReachedLimit>,
    executions: impl IntoIterator<Item = &'a fgit_runner::workflow::WorkflowReport>,
) -> Option<String> {
    let (kind, limit, message) = match reached {
        Some(reached) => (
            match reached.kind {
                LimitKind::Command => "command",
                LimitKind::Job => "run",
            },
            reached.limit,
            reached.message,
        ),
        None => ("step", limits.step_timeout, step_limit(limits, executions)?),
    };
    Some(format!(
        "{{\"type\":\"workflow_time_limit\",\"schema_version\":1,\"limit\":\"{kind}\",\"limit_seconds\":\"{}\",\"message\":{}}}",
        fgit_cli::decimal_seconds(limit),
        quote(&message),
    ))
}

#[cfg(target_os = "linux")]
fn step_limit<'a>(
    limits: &WorkflowLimits,
    executions: impl IntoIterator<Item = &'a fgit_runner::workflow::WorkflowReport>,
) -> Option<String> {
    use fgit_runner::workflow::StepOutcome;
    executions.into_iter().find_map(|execution| {
        execution.jobs.iter().find_map(|job| {
            let step = job
                .steps
                .iter()
                .find(|step| step.observation.outcome == StepOutcome::TimedOut)?;
            Some(format!(
                "step {} of job {} reached its time limit. A step may take {} s: choose a longer \
                 limit with --workflow-step-timeout-secs (at most 3600, and no more than the run \
                 limit). A smaller timeout-minutes in the workflow file comes first",
                step.index + 1,
                job.id,
                limits.step_timeout.as_secs(),
            ))
        })
    })
}

/// The result is on stdout already or follows there, so a closed stderr must
/// not turn it into a failure.
#[cfg(target_os = "linux")]
fn report_time_limit(event: Option<&str>) {
    if let Some(event) = event {
        let _ = writeln!(std::io::stderr().lock(), "{event}");
    }
}

#[cfg(target_os = "linux")]
fn workflow_cleanup(monitor: Option<String>, node: Option<String>) -> Option<String> {
    match (monitor, node) {
        (Some(monitor), Some(node)) => {
            Some(format!("{monitor}; node shutdown also failed: {node}"))
        }
        (Some(error), None) | (None, Some(error)) => Some(error),
        (None, None) => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn finish(
    output: &mut impl Write,
    report: &str,
    succeeded: bool,
    cleanup: Option<&str>,
) -> Result<u8, String> {
    let error = cleanup.map_or_else(|| "null".to_owned(), quote);
    writeln!(output, "{{\"type\":\"workflow_result\",\"schema_version\":1,\"node_closed\":{},\"node_cleanup_error\":{error},\"run\":{report}}}", cleanup.is_none())
        .and_then(|()| output.flush()).map_err(|e| format!("workflow receipt output incomplete: {e}"))?;
    Ok(if cleanup.is_some() {
        2
    } else {
        u8::from(!succeeded)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_time_limit_is_reported_with_its_value_and_its_option() {
        use fgit_runner::Commitment;
        use fgit_runner::workflow::{
            JobOutcome, JobReport, StepObservation, StepOutcome, StepReport, WorkflowReport,
        };
        let execution = |outcome| WorkflowReport {
            source: Commitment::of_bytes(b"source"),
            graph: Commitment::of_bytes(b"graph"),
            limits: WorkflowLimits::default(),
            jobs: vec![JobReport {
                id: "build".into(),
                outcome: JobOutcome::Failed,
                steps: vec![StepReport {
                    index: 1,
                    id: None,
                    outputs: None,
                    name: None,
                    script: Commitment::of_bytes(b"script"),
                    shell: None,
                    continue_on_error: false,
                    outcome_tolerated: false,
                    observation: StepObservation {
                        outcome,
                        exit_code: None,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        elapsed_millis: 1,
                        output_complete: true,
                        retain_workspace: false,
                    },
                }],
                failure: None,
                output_values: None,
            }],
        };
        let fields = |event: &str| {
            let parsed = fgit_schema::json::parse(event.as_bytes()).unwrap();
            let object = parsed.object().unwrap();
            ["type", "limit", "limit_seconds", "message"].map(|name| {
                object
                    .get(name)
                    .and_then(fgit_schema::json::Value::text)
                    .unwrap()
                    .to_owned()
            })
        };
        let limits = WorkflowLimits::default();
        // Neither an ordinary failure nor a stop by a signal names a limit.
        for outcome in [StepOutcome::Failed, StepOutcome::Cancelled] {
            assert_eq!(time_limit_event(&limits, None, [&execution(outcome)]), None);
        }
        let quiet = execution(StepOutcome::Succeeded);
        let timed_out = execution(StepOutcome::TimedOut);
        let event = time_limit_event(&limits, None, [&quiet, &timed_out]).unwrap();
        let [kind, limit, seconds, message] = fields(&event);
        assert_eq!(
            [&*kind, &*limit, &*seconds],
            ["workflow_time_limit", "step", "60"]
        );
        assert!(message.contains("step 2 of job build reached its time limit"));
        assert!(message.contains("--workflow-step-timeout-secs"));

        // A limit of the whole run or command comes before that of a step.
        for (kind, name) in [(LimitKind::Job, "run"), (LimitKind::Command, "command")] {
            let reached = ReachedLimit {
                kind,
                limit: std::time::Duration::from_millis(2500),
                message: "why \"it\" ended".into(),
            };
            let event = time_limit_event(&limits, Some(reached), [&timed_out]).unwrap();
            assert_eq!(
                fields(&event),
                ["workflow_time_limit", name, "2.5", "why \"it\" ended"]
            );
        }
    }

    fn args() -> Vec<String> {
        vec![
            "run".into(),
            "node".into(),
            "11".repeat(16),
            "22".repeat(16),
            "refs/heads/main".into(),
            "--trusted-local".into(),
            "--workflow".into(),
            "ci/run.yml".into(),
            "--input".into(),
            "ci".into(),
            "--input".into(),
            "src".into(),
            "--run-id".into(),
            "33".repeat(16),
            "--run-parent".into(),
            std::env::temp_dir().to_string_lossy().into_owned(),
        ]
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn operator_budgets_survive_canonical_and_candidate_intake_with_artifact_capture() {
        assert_eq!(parse(&args()).unwrap().limits, WorkflowLimits::default());
        for candidate in [false, true] {
            let mut input = args();
            if candidate {
                input[0] = "run-candidate".into();
                input.extend([
                    "--bundle".into(),
                    "--workflow-stream-bytes".into(),
                    "--expected-commit".into(),
                    "a".repeat(40),
                    "--candidate-commit".into(),
                    "b".repeat(40),
                ]);
            }
            for (flag, value) in [
                ("--workflow-step-timeout-secs", "900"),
                ("--workflow-run-timeout-secs", "1800"),
                ("--workflow-stream-bytes", "524288"),
                ("--workflow-total-output-bytes", "2097152"),
                ("--artifact-root", "/not-opened-artifacts"),
            ] {
                input.extend([flag.into(), value.into()]);
            }
            input.push("--artifact-logs".into());
            let options = parse(&input).unwrap();
            assert_eq!(options.limits.step_timeout.as_secs(), 900);
            assert_eq!(options.limits.run_timeout.as_secs(), 1800);
            assert_eq!(options.limits.stream_bytes, 512 * 1024);
            assert_eq!(options.limits.total_output_bytes, 2 * 1024 * 1024);
            assert!(options.artifacts.is_some());
            if let Some(candidate) = options.candidate {
                assert_eq!(candidate.bundle, PathBuf::from("--workflow-stream-bytes"));
            }
        }
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn malformed_duplicate_and_missing_budget_options_refuse_before_io() {
        for flag in crate::workflow_limits::FLAGS {
            for values in [
                vec![flag],
                vec![flag, "0"],
                vec![flag, "01"],
                vec![flag, "2", flag, "2"],
            ] {
                let mut input = args();
                input.extend(values.into_iter().map(str::to_owned));
                assert!(parse(&input).is_err());
            }
        }
        let mut invalid = args();
        invalid.extend(["--workflow-step-timeout-secs".into(), "601".into()]);
        assert!(parse(&invalid).is_err());
        invalid.extend(["--workflow-run-timeout-secs".into(), "601".into()]);
        assert_eq!(parse(&invalid).unwrap().limits.step_timeout.as_secs(), 601);
    }
    #[test]
    fn explicit_trust_exact_selection_and_byte_paths_parse_before_io() {
        let options = parse(&args()).unwrap();
        assert_eq!(options.inputs, [b"ci".to_vec(), b"src".to_vec()]);
        let mut raw = args();
        raw[6] = "--workflow-hex".into();
        raw[7] = "63692fff".into();
        raw[4] = "726566732f68656164732fff".into();
        raw.push("--ref-hex".into());
        raw.extend([
            "--expected-head".into(),
            format!("alg:1:{}", "ab".repeat(32)),
        ]);
        let options = parse(&raw).unwrap();
        assert_eq!(options.workflow, b"ci/\xff");
        assert_eq!(options.reference.as_bytes(), b"refs/heads/\xff");
        assert!(options.head.is_some());
    }
    #[test]
    fn ambiguous_paths_flags_and_replay_identifiers_refuse() {
        for extra in [
            vec!["--trusted-local"],
            vec!["--input", "ci"],
            vec!["--input", "../secret"],
            vec!["--input", "src/deep"],
            vec!["--workflow-hex", "6162"],
            vec!["--force"],
            vec!["--object-format", "sha512"],
            vec!["--expected-commit", "abc"],
        ] {
            let mut input = args();
            input.extend(extra.into_iter().map(str::to_owned));
            assert!(parse(&input).is_err());
        }
        let mut input = args();
        input.remove(5);
        assert!(parse(&input).is_err());
        let mut input = args();
        input[13] = "00".repeat(16);
        assert!(parse(&input).is_err());
        let mut input = args();
        input[7] = "outside/run.yml".into();
        assert!(parse(&input).is_err());
        let mut input = args();
        input[15] = "relative".into();
        assert!(parse(&input).is_err());
    }
    #[test]
    fn nested_input_paths_are_explicit_disjoint_and_byte_preserving() {
        let mut input = args();
        input[7] = ".github/workflows/run.yml".into();
        input[9] = ".github/workflows".into();
        input[11] = "crates/component".into();
        let options = parse(&input).unwrap();
        assert_eq!(
            options.inputs,
            [b".github/workflows".to_vec(), b"crates/component".to_vec()]
        );
        input.extend(["--input".into(), "crates/component-old".into()]);
        assert!(
            parse(&input).is_ok(),
            "prefix boundaries are path components"
        );
        for parent_first in [false, true] {
            let mut overlap = input.clone();
            let extra = ["--input".to_owned(), "crates".to_owned()];
            if parent_first {
                overlap.splice(5..5, extra);
            } else {
                overlap.extend(extra);
            }
            assert!(parse(&overlap).unwrap_err().contains("overlap"));
        }
        let mut raw = args();
        raw[8] = "--input-hex".into();
        raw[9] = "63692fff2e796d6c".into();
        raw[6] = "--workflow-hex".into();
        raw[7] = "63692fff2e796d6c".into();
        assert_eq!(parse(&raw).unwrap().inputs[0], b"ci/\xff.yml");
    }
    #[test]
    fn known_execution_survives_cleanup_failure_and_broken_output_never_succeeds() {
        let mut out = Vec::new();
        assert_eq!(
            finish(&mut out, "{}", true, Some("close\nfailed")).unwrap(),
            2
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"node_closed\":false"));
        assert!(text.contains("\"run\":{}"));
        let mut out = Vec::new();
        assert_eq!(finish(&mut out, "{}", false, None).unwrap(), 1);
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("broken pipe"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(finish(&mut Broken, "{}", true, None).is_err());
    }
    #[test]
    fn candidate_command_requires_independent_base_candidate_and_bundle_before_io() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let mut input = args();
            input[0] = "run-candidate".into();
            let base = "a".repeat(format.digest_len() * 2);
            let candidate = "b".repeat(format.digest_len() * 2);
            input.extend([
                "--object-format".into(),
                format.as_str().into(),
                "--expected-commit".into(),
                base.clone(),
                "--candidate-commit".into(),
                candidate.clone(),
                "--bundle".into(),
                "not-opened-at-parse.bundle".into(),
            ]);
            let options = parse(&input).unwrap();
            let selected = options.candidate.unwrap();
            assert_eq!(selected.base.to_string(), base);
            assert_eq!(selected.commit.to_string(), candidate);
            for flag in ["--bundle", "--expected-commit", "--candidate-commit"] {
                let mut missing = input.clone();
                let at = missing.iter().position(|s| s == flag).unwrap();
                missing.drain(at..at + 2);
                assert!(parse(&missing).is_err());
            }
            let mut canonical = input.clone();
            canonical[0] = "run".into();
            assert!(parse(&canonical).is_err());
            let mut untrusted = input.clone();
            untrusted.remove(5);
            assert!(parse(&untrusted).is_err());
            let mut same = input.clone();
            let at = same.iter().position(|s| s == "--candidate-commit").unwrap();
            same[at + 1] = base;
            assert!(parse(&same).is_err());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn run_routes_explicit_artifact_contract_and_limits_before_node_io() {
        let mut input = args();
        input.extend([
            "--artifact-root".into(),
            "/not-opened-artifact-root".into(),
            "--artifact".into(),
            "ci/run.yml:build:out.bin".into(),
            "--artifact-hex".into(),
            "63692f72756e2e796d6c:build__matrix_007:6f75742fff".into(),
            "--max-artifact-mib".into(),
            "2".into(),
            "--max-artifact-total-mib".into(),
            "3".into(),
            "--output-store-max-entries".into(),
            "4".into(),
        ]);
        let options = parse(&input).unwrap();
        let contract = options.artifacts.unwrap().node_config().unwrap();
        assert!(!contract.capture_logs());
        assert_eq!(contract.output_store_max_entries(), Some(4));
        assert_eq!(
            contract.root(),
            std::path::Path::new("/not-opened-artifact-root")
        );
        assert_eq!(contract.maximum_bytes(), 2 * 1024 * 1024);
        assert_eq!(contract.total_bytes(), 3 * 1024 * 1024);
        assert_eq!(contract.selections().len(), 2);
        assert_eq!(contract.selections()[1].job_id(), "build__matrix_007");
        assert_eq!(contract.selections()[1].output_path(), b"out/\xff");
        assert!(parse(&args()).unwrap().artifacts.is_none());
        let mut missing_root = input.clone();
        let at = missing_root
            .iter()
            .position(|s| s == "--artifact-root")
            .unwrap();
        missing_root.drain(at..at + 2);
        assert!(parse(&missing_root).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn run_and_candidate_route_log_only_capture_without_consuming_adjacent_flags() {
        for candidate in [false, true] {
            let mut input = args();
            if candidate {
                input[0] = "run-candidate".into();
                input.extend([
                    "--expected-commit".into(),
                    "aa".repeat(20),
                    "--candidate-commit".into(),
                    "bb".repeat(20),
                    "--bundle".into(),
                    "not-opened.bundle".into(),
                ]);
            }
            input.insert(5, "--artifact-logs".into());
            input.extend([
                "--artifact-root".into(),
                "/not-opened-log-artifacts".into(),
                "--max-artifact-total-mib".into(),
                "3".into(),
            ]);
            let config = parse(&input)
                .unwrap()
                .artifacts
                .unwrap()
                .node_config()
                .unwrap();
            assert!(config.capture_logs());
            assert!(config.selections().is_empty());
            assert_eq!(config.total_bytes(), 3 * 1024 * 1024);
            let mut combined = input.clone();
            combined.extend(["--artifact".into(), "ci/run.yml:build:result".into()]);
            let config = parse(&combined)
                .unwrap()
                .artifacts
                .unwrap()
                .node_config()
                .unwrap();
            assert!(config.capture_logs());
            assert_eq!(config.selections().len(), 1);
            let mut duplicate = input.clone();
            duplicate.push("--artifact-logs".into());
            assert!(parse(&duplicate).is_err());
            let mut missing_root = input.clone();
            let at = missing_root
                .iter()
                .position(|s| s == "--artifact-root")
                .unwrap();
            missing_root.drain(at..at + 2);
            assert!(parse(&missing_root).is_err());
            let mut valued_boolean = input.clone();
            valued_boolean.insert(6, "true".into());
            assert!(parse(&valued_boolean).is_err());
        }
    }
}
