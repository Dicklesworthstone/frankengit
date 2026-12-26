//! Explicit local batch dispatch. Matching an event is not proof it happened.

use super::{Options, parse};
use std::io::Write;
mod parameters;
type DispatchInputs = std::collections::BTreeMap<Vec<u8>, Vec<(String, String)>>;

const USAGE: &str = "usage: fg workflow dispatch <storage-root> <tenant-id> <repository-id> <ref>
  --trusted-local --event push|workflow_dispatch
  --workflow <repository-directory> --input <repository-path> [--input ...]
  --run-parent <absolute-private-directory> --run-id <32-lowercase-hex>
  --expected-head <snapshot-token> --expected-commit <native-oid>
  [--expected-incarnation <id>] [--object-format sha1|sha256]
  [--ref-hex] [--workflow-hex <hex> instead of --workflow] [--input-hex <hex>]
  [--dispatch-input <workflow-path:NAME=VALUE> ...]
  [--dispatch-input-hex <workflow-path-hex:NAME=VALUE> ...]
  [--workflow-step-timeout-secs <1..3600>] [--workflow-run-timeout-secs <1..3600>]
  [--workflow-stream-bytes <1..2097152>] [--workflow-total-output-bytes <2..16777216>]
  [--artifact-root <absolute-private-directory>]
  [--artifact-logs] [--artifact <workflow:job:output> ...]
  [--artifact-hex <workflow-path-hex:job:output-path-hex> ...]
  [--max-artifact-mib <1..64>] [--max-artifact-total-mib <1..512>]
  [--artifact-input <workflow:consumer:producer:output:destination> ...]
  [--artifact-retained-input <workflow:consumer:manifest-sha256:artifact-sha256:output:destination> ...]
  [--artifact-retained-input-hex <workflow-hex:consumer:manifest-sha256:artifact-sha256:output-hex:destination-hex> ...]
  [--artifact-input-hex <workflow-hex:consumer:producer:output-hex:destination-hex> ...]
  [--max-artifact-input-total-mib <1..512>]

Unlike workflow run, --workflow selects a directory (usually .github/workflows).
Discover its direct .yml/.yaml children from ONE pinned canonical commit, compile
all of them, and execute those declaring the selected event. All selected code
must be trusted with your host-user privileges. This is NOT a hostile-code sandbox.
The event is an operator-supplied selection key, not evidence of an accepted push.
No unattended trigger, automatic retry, secret injection or green check is created.
Manual input values require --event workflow_dispatch and name exact workflow
files. Every supplied name/type and required/defaulted value is validated before
any child starts. Values enter declared env bindings, never shell interpolation.
At most 64 explicit values and 64 KiB total; saved plans retain them (not secrets).

At most 32 definitions, 1 MiB workflow text, 128 selected jobs and 512 selected
steps. Workflows share the selected run and captured-output budgets, defaulting
to 600 seconds and 16 MiB. The whole command may take the run timeout plus 300 seconds;
fg --timeout-secs <seconds> workflow dispatch ... replaces that sum and always wins.
Selected artifact files and --artifact-logs share one cumulative byte allowance
across every child: 16 MiB per payload and 64 MiB total by default. Log-only capture
requires --artifact-root but no file selector; bounded raw stdout/stderr from each
executed step is retained, including failed-step diagnostics. Explicit file selectors
name full workflow paths and expanded job IDs. All selectors are validated before
any child starts.
Verified payloads and immutable producing-job provenance are saved before cleanup;
a capture failure prevents success. See fg workflow run --help for retrieval.
Artifact-input selectors require a direct needs dependency in that same workflow.
They materialize verified copies inside .fgit-artifacts/ before consumer scripts.
All child deliveries share a separate 64 MiB default allowance; each consumer
still fits the existing 64 MiB source-plus-input workspace envelope.
Ordinary job failure does not suppress independent workflows. A step ended by force
(cancellation, exhausted time/output, a signal, a leftover process) or an
infrastructure failure stops later work.

The parent must already be a nonsymlink 0700 directory. An exclusive
 dispatch-<run-id>/dispatch.json records the plan BEFORE any job. Each selected
child uses the existing workflow-<derived-id> marker, execution fence, proposal
journal and report. Occupied batch IDs always refuse; an interrupted dispatch
is NOT automatically resumed. Inspect child reports and use workflow recover or
workflow publish on their original directories; do not erase/replay the batch.
No matching triggers yields an explicit zero-run report, not a passing check.

Exit 0: selected runs succeeded (possibly zero); 1: non-green/stopped dispatch;
2: invalid request, infrastructure, output or node-close failure.";

fn options(args: &[String]) -> Result<(Options, String, DispatchInputs), String> {
    if args.first().map(String::as_str) != Some("dispatch") || args.len() < 5 {
        return Err(USAGE.into());
    }
    if args.len() > 2102
        || args.iter().any(|s| s.len() > 16384)
        || args.iter().map(String::len).sum::<usize>() > 128 * 1024
    {
        return Err("dispatch arguments exceed the bounded profile".into());
    }
    // Preserve the ordinary parser's input, byte-name, trust and size rules.
    // Consume only option positions; an option-looking path is still a value.
    let mut ordinary = args[..5].to_vec();
    ordinary[0] = "run".into();
    let mut event = None;
    let mut dispatch_inputs = DispatchInputs::new();
    let mut cursor = 5;
    while cursor < args.len() {
        let flag = &args[cursor];
        if flag == "--event" {
            let value = args.get(cursor + 1).ok_or("missing --event value")?;
            if event.is_some() || !matches!(value.as_str(), "push" | "workflow_dispatch") {
                return Err("supply one --event: push or workflow_dispatch".into());
            }
            event = Some(value.clone());
            cursor += 2;
        } else if matches!(flag.as_str(), "--dispatch-input" | "--dispatch-input-hex") {
            let value = args
                .get(cursor + 1)
                .ok_or("missing dispatch input selector")?;
            parameters::insert(&mut dispatch_inputs, value, flag == "--dispatch-input-hex")?;
            cursor += 2;
        } else {
            ordinary.push(flag.clone());
            cursor += 1;
            if !matches!(
                flag.as_str(),
                "--trusted-local" | "--ref-hex" | "--artifact-logs"
            ) && let Some(value) = args.get(cursor)
            {
                ordinary.push(value.clone());
                cursor += 1;
            }
        }
    }
    let parsed = parse(&ordinary)?;
    if parsed.head.is_none() || parsed.commit.is_none() {
        return Err(
            "dispatch requires --expected-head and --expected-commit; no moving-source discovery"
                .into(),
        );
    }
    let event = event.ok_or("--event is mandatory")?;
    parameters::validate(&dispatch_inputs, &parsed.workflow, &event)?;
    Ok((parsed, event, dispatch_inputs))
}

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    if args == ["dispatch", "--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let (options, event, dispatch_inputs) = options(args)?;
    #[cfg(target_os = "linux")]
    {
        execute(options, &event, &dispatch_inputs)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (options, event, dispatch_inputs);
        Err("trusted workflow dispatch requires Linux; no alternative runner is selected".into())
    }
}

#[cfg(target_os = "linux")]
fn execute(options: Options, event: &str, dispatch_inputs: &DispatchInputs) -> Result<u8, String> {
    use fgit_node::{NodeConfig, OneNode};
    let artifact_config = options
        .artifacts
        .as_ref()
        .map(super::artifacts::Options::node_config)
        .transpose()?;
    let expected = (
        options.head.ok_or("missing dispatch head")?,
        options.commit.ok_or("missing dispatch commit")?,
    );
    let signals = fgit_node::TerminationSignals::install()
        .map_err(|e| format!("workflow signal registration failed: {e}"))?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage, options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|e| e.to_string())?;
    let mut monitor_cleanup = None;
    let mut time_limit = None;
    let operation = (|| {
        if options
            .incarnation
            .is_some_and(|id| id != node.repository_incarnation_id())
        {
            return Err("repository incarnation changed; no dispatch started".to_owned());
        }
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .map_err(|e| e.to_string())?;
        node.bring_into_service(head.receipt().generation())
            .map_err(|e| e.to_string())?;
        let limits = options.limits;
        let (result, cleanup) =
            super::with_job_request(&node, signals, &limits, |request, time| {
                node.runtime()
                    .block_on(node.dispatch_trusted_workflows_with_inputs_in(
                        request,
                        &options.reference,
                        &options.workflow,
                        event,
                        options.run_id,
                        &options.parent,
                        &options.inputs,
                        expected,
                        options.limits,
                        artifact_config.as_ref(),
                        dispatch_inputs,
                    ))
                    .inspect(|report| {
                        if !report.succeeded() {
                            let runs = report.runs().iter().map(|run| &run.execution);
                            time_limit = super::time_limit_event(&limits, time.reached(), runs);
                        }
                    })
                    .map_err(|e| time.explain(e.to_string()))
            })?;
        monitor_cleanup = cleanup;
        result
    })();
    let cleanup = super::workflow_cleanup(
        monitor_cleanup,
        node.shutdown().err().map(|e| e.to_string()),
    );
    match operation {
        Ok(report) => {
            super::report_time_limit(time_limit.as_deref());
            let json = if cleanup.is_none() {
                report
                    .retain_finalized_reply()
                    .map_err(|error| error.to_string())?
            } else {
                report.to_json()
            };
            finish(
                &mut std::io::stdout().lock(),
                &json,
                report.succeeded(),
                cleanup.as_deref(),
            )
            .map_err(|e| {
                format!(
                    "{e}; dispatch report remains at {}; do not replay the batch",
                    report.run_directory.join("report.json").display()
                )
            })
        }
        Err(error) => Err(format!(
            "{error}{}; inspect any existing dispatch/child journals before retrying; an error is not proof that no job ran",
            cleanup.map_or_else(String::new, |e| format!("; node shutdown also failed: {e}"))
        )),
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn finish(
    output: &mut impl Write,
    report: &str,
    succeeded: bool,
    cleanup: Option<&str>,
) -> Result<u8, String> {
    let error = cleanup.map_or_else(|| "null".to_owned(), super::quote);
    writeln!(output, "{{\"type\":\"workflow_dispatch_result\",\"schema_version\":1,\"node_closed\":{},\"node_cleanup_error\":{error},\"dispatch\":{report}}}", cleanup.is_none())
        .and_then(|()| output.flush()).map_err(|e| format!("dispatch receipt output incomplete: {e}"))?;
    Ok(if cleanup.is_some() {
        2
    } else {
        u8::from(!succeeded)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_parameters_are_distinct_from_source_prefixes_and_survive_intake() {
        let mut input = args();
        input[7] = "workflow_dispatch".into();
        input.extend([
            "--dispatch-input".into(),
            ".github/workflows/release.yml:version=1.2=3:beta".into(),
            "--dispatch-input-hex".into(),
            "2e6769746875622f776f726b666c6f77732fff2e796d6c:ship=false".into(),
        ]);
        let (parsed, event, values) = options(&input).unwrap();
        assert_eq!(event, "workflow_dispatch");
        assert_eq!(parsed.inputs, [b".github".to_vec()]);
        assert_eq!(
            values[b".github/workflows/release.yml".as_slice()],
            [("version".into(), "1.2=3:beta".into())]
        );
        assert_eq!(
            values[b".github/workflows/\xff.yml".as_slice()],
            [("ship".into(), "false".into())]
        );
        input[7] = "push".into();
        assert!(options(&input).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn dispatch_preserves_shared_execution_budgets_and_refuses_ambiguous_flags() {
        assert_eq!(options(&args()).unwrap().0.limits, Default::default());
        let mut input = args();
        for (flag, value) in [
            ("--workflow-step-timeout-secs", "900"),
            ("--workflow-run-timeout-secs", "1800"),
            ("--workflow-stream-bytes", "1048576"),
            ("--workflow-total-output-bytes", "4194304"),
        ] {
            input.extend([flag.into(), value.into()]);
        }
        let (parsed, event, _) = options(&input).unwrap();
        assert_eq!(event, "push");
        assert_eq!(parsed.limits.step_timeout.as_secs(), 900);
        assert_eq!(parsed.limits.run_timeout.as_secs(), 1800);
        assert_eq!(parsed.limits.stream_bytes, 1024 * 1024);
        assert_eq!(parsed.limits.total_output_bytes, 4 * 1024 * 1024);
        input.extend(["--workflow-run-timeout-secs".into(), "1800".into()]);
        assert!(options(&input).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn retained_input_only_dispatch_parses_through_shared_cli_and_keeps_both_pins() {
        let mut input = args();
        input.extend([
            "--artifact-root".into(),
            "/not-opened-artifacts".into(),
            "--artifact-retained-input".into(),
            format!(
                ".github/workflows/package.yml:package:{}:{}:dist/program:bin/program",
                "ab".repeat(32),
                "cd".repeat(32)
            ),
            "--max-artifact-input-total-mib".into(),
            "2".into(),
        ]);
        let (parsed, event, _) = options(&input).unwrap();
        assert_eq!(event, "push");
        let config = parsed.artifacts.unwrap().node_config().unwrap();
        assert!(config.selections().is_empty());
        assert!(!config.capture_logs());
        assert_eq!(config.input_total_bytes(), 2 * 1024 * 1024);
        assert_eq!(
            config.retained_inputs()[0]
                .producer_manifest_id()
                .bytes()
                .as_bytes(),
            &[0xab; 32]
        );
        assert_eq!(
            config.retained_inputs()[0].artifact_id().bytes().as_bytes(),
            &[0xcd; 32]
        );
    }

    fn args() -> Vec<String> {
        [
            "dispatch",
            "/not-opened",
            &"11".repeat(16),
            &"22".repeat(16),
            "refs/heads/main",
            "--trusted-local",
            "--event",
            "push",
            "--workflow",
            ".github/workflows",
            "--input",
            ".github",
            "--run-parent",
            "/private",
            "--run-id",
            &"33".repeat(16),
            "--expected-head",
            &format!("alg:2:{}", "44".repeat(32)),
            "--expected-commit",
            &"55".repeat(20),
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn dispatch_preserves_explicit_trust_source_pins_and_directory_selection() {
        let (parsed, event, _) = options(&args()).unwrap();
        assert_eq!(event, "push");
        assert_eq!(parsed.workflow, b".github/workflows");
        assert_eq!(parsed.inputs, [b".github".to_vec()]);
        assert!(parsed.head.is_some() && parsed.commit.is_some() && parsed.candidate.is_none());
        let mut raw = args();
        raw[7] = "workflow_dispatch".into();
        raw[8] = "--workflow-hex".into();
        raw[9] = "2e6769746875622fff".into();
        assert_eq!(options(&raw).unwrap().0.workflow, b".github/\xff");
    }

    #[test]
    fn dispatch_refuses_ambiguous_events_unpinned_sources_and_candidate_modes() {
        for flag in ["--event", "--expected-head", "--expected-commit"] {
            let mut missing = args();
            let at = missing.iter().position(|s| s == flag).unwrap();
            missing.drain(at..at + 2);
            assert!(options(&missing).is_err());
        }
        let mut untrusted = args();
        untrusted.remove(5);
        assert!(options(&untrusted).is_err());
        for extra in [
            vec!["--event", "push"],
            vec!["--event", "pull_request"],
            vec!["--bundle", "candidate.bundle"],
            vec!["--force"],
            vec!["--input", ".github"],
            vec!["--input", "../host"],
        ] {
            let mut input = args();
            input.extend(extra.into_iter().map(str::to_owned));
            assert!(options(&input).is_err());
        }
        for event in ["Push", "schedule", "push\n", ""] {
            let mut input = args();
            input[7] = event.into();
            assert!(options(&input).is_err());
        }
    }

    #[test]
    fn option_looking_values_do_not_become_dispatch_controls() {
        let mut input = args();
        input[13] = "--event".into();
        assert!(
            options(&input).is_err(),
            "a run-parent value is not another event flag"
        );
        let mut input = args();
        input[9] = "--event".into();
        input[11] = "--event".into();
        let (parsed, event, _) = options(&input).unwrap();
        assert_eq!(event, "push");
        assert_eq!(parsed.workflow, b"--event");
    }

    #[test]
    fn non_green_cleanup_and_output_loss_never_report_success() {
        let mut output = Vec::new();
        assert_eq!(finish(&mut output, "{}", false, None).unwrap(), 1);
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("\"dispatch\":{}")
        );
        let mut output = Vec::new();
        assert_eq!(
            finish(&mut output, "{}", true, Some("close\nfailed")).unwrap(),
            2
        );
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("\"node_closed\":false")
        );
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("broken"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(finish(&mut Broken, "{}", true, None).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn dispatch_routes_artifact_selectors_and_one_shared_budget() {
        let mut input = args();
        input.extend([
            "--artifact-root".into(),
            "/not-opened-dispatch-artifacts".into(),
            "--artifact".into(),
            ".github/workflows/a.yml:build:first.bin".into(),
            "--artifact".into(),
            ".github/workflows/b.yml:build:second.bin".into(),
            "--max-artifact-mib".into(),
            "4".into(),
            "--max-artifact-total-mib".into(),
            "6".into(),
        ]);
        let (parsed, event, _) = options(&input).unwrap();
        assert_eq!(event, "push");
        let contract = parsed.artifacts.unwrap().node_config().unwrap();
        assert_eq!(contract.selections().len(), 2);
        assert_eq!(contract.maximum_bytes(), 4 * 1024 * 1024);
        assert_eq!(contract.total_bytes(), 6 * 1024 * 1024);
        assert!(options(&args()).unwrap().0.artifacts.is_none());
        let mut duplicate = input.clone();
        duplicate.extend(["--artifact-root".into(), "/another-root".into()]);
        assert!(options(&duplicate).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn dispatch_log_only_flag_preserves_event_and_shared_budget() {
        let mut input = args();
        let event_at = input.iter().position(|s| s == "--event").unwrap();
        input.insert(event_at, "--artifact-logs".into());
        input.extend([
            "--artifact-root".into(),
            "/not-opened-dispatch-logs".into(),
            "--max-artifact-total-mib".into(),
            "6".into(),
        ]);
        let (parsed, event, _) = options(&input).unwrap();
        assert_eq!(event, "push");
        let config = parsed.artifacts.unwrap().node_config().unwrap();
        assert!(config.capture_logs());
        assert!(config.selections().is_empty());
        assert_eq!(config.total_bytes(), 6 * 1024 * 1024);
        input.push("--artifact-logs".into());
        assert!(options(&input).is_err());
    }
}
