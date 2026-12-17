//! Explicit batch selection reuses merge intake and the shared signal/node owner.
#[cfg(test)]
use super::PathBuf;
use super::{Options, Write};
use fgit_forge::{event::NativeMerge, preparation::MergeCommitStyle};
const USAGE: &str = "usage: fg workflow dispatch-merge-candidate <storage-root> <tenant-id> <repository-id> <target-ref>
  --trusted-local --event pull_request|workflow_dispatch
  --bundle <reviewed-file> --candidate-commit <reviewed-oid> --expected-commit <target-tip>
  --source-ref <incoming-branch> --expected-source <incoming-tip> --merge-base <common-base>
  --workflow <candidate-directory> --input <repository-path> [--input ...]
  --run-parent <absolute-private-0700-directory> --run-id <32-lowercase-hex>
  [--method merge-commit|squash] [--object-format sha1|sha256]
  [--expected-head <snapshot-token>] [--expected-incarnation <id>]
  [--ref-hex] [--source-ref-hex <hex> instead of --source-ref]
  [--workflow-hex <hex> instead of --workflow] [--input-hex <hex>]
  [workflow execution budget options from fg workflow run --help]
  [--artifact-root <absolute-private-directory>]
  [--artifact-logs] [--artifact <workflow:job:output> ...]
  [--artifact-input <workflow:consumer:producer:output:destination> ...]
  [--artifact-retained-input <workflow:consumer:manifest-sha256:artifact-sha256:output:destination> ...]
  [--artifact-retained-input-hex <workflow-hex:consumer:manifest-sha256:artifact-sha256:output-hex:destination-hex> ...]
  [artifact hex selectors and byte ceilings from fg workflow run --help]

Execute ALL selected direct .yml/.yaml children from one verified unpublished
merge or squash candidate. Both branch tips, merge base, native parents and
bundle prerequisites are checked before any batch reservation or host script.
Definitions and inputs come from the actual candidate, not either parent.
pull_request branch filters match the target; path filters compare canonical
incoming source changes from its unique merge base. This is an explicit local
selection key, not an automatic PR trigger or a PR-version attestation.

Scripts run with trusted host-user privileges. Review candidate code before
execution. There is no hostile isolation, temporary ref, automatic check grant,
merge publication or automatic retry. Source-head watchers are unchanged.
All definitions and artifact selectors are checked before the first child.
Workflows share the selected deadline and captured-output allowance (defaults:
600 seconds and 16 MiB),
aggregate jobs/steps/materialization limits and artifact budgets. --artifact-logs
with --artifact-root captures bounded raw step stdout/stderr from every executed
child, including failed-step diagnostics; file selectors are optional. Files and
logs share one cumulative artifact allowance. Ordinary job
failure preserves independent results; timeout, cancellation or unproved
containment stops later work. A zero-match report does not produce checks.

The create-only dispatch-ID directory contains dispatch.json before execution
and original child journals for workflow recover/publish-run. An occupied batch
always refuses. Missing output never authorizes script replay; retain custody.
SIGTERM/SIGINT drain through the same request owner as single-workflow execution.
Exit 0: selected runs succeeded (possibly zero); 1: non-green/stopped;
2: invalid input, infrastructure, cleanup or report-output failure.";

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    if args == ["dispatch-merge-candidate", "--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let (options, merge, style, event) = parse(args)?;
    #[cfg(target_os = "linux")]
    {
        super::execute_selected(options, Some((merge, style)), Some(&event), None)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (options, merge, style, event);
        Err("trusted merge dispatch requires Linux; no alternative runner is selected".into())
    }
}
fn parse(args: &[String]) -> Result<(Options, NativeMerge, MergeCommitStyle, String), String> {
    if args.first().map(String::as_str) != Some("dispatch-merge-candidate") || args.len() < 5 {
        return Err(USAGE.into());
    }
    if args.len() > 2112
        || args.iter().any(|s| s.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 128 * 1024
    {
        return Err("merge dispatch arguments exceed bounded profile".into());
    }
    let mut common = args[..5].to_vec();
    common[0] = "run-merge-candidate".into();
    let mut event = None;
    let mut at = 5;
    while at < args.len() {
        let flag = &args[at];
        at += 1;
        if matches!(
            flag.as_str(),
            "--trusted-local" | "--ref-hex" | "--artifact-logs"
        ) {
            common.push(flag.clone());
            continue;
        }
        let value = args
            .get(at)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        at += 1;
        if flag == "--event" {
            if event.is_some() || !matches!(value.as_str(), "pull_request" | "workflow_dispatch") {
                return Err("supply exactly one --event: pull_request or workflow_dispatch".into());
            }
            event = Some(value.clone());
        } else {
            common.extend([flag.clone(), value.clone()]);
        }
    }
    let event = event.ok_or("--event is mandatory")?;
    let (options, merge, style) = super::merge::parse(&common)?;
    Ok((options, merge, style, event))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn args(width: usize) -> Vec<String> {
        [
            "dispatch-merge-candidate",
            "not-opened",
            &"11".repeat(16),
            &"22".repeat(16),
            "refs/heads/main",
            "--trusted-local",
            "--event",
            "pull_request",
            "--workflow",
            "ci",
            "--input",
            "ci",
            "--run-id",
            &"33".repeat(16),
            "--run-parent",
            "/private",
            "--bundle",
            "not-opened.bundle",
            "--expected-commit",
            &"a".repeat(width),
            "--candidate-commit",
            &"b".repeat(width),
            "--source-ref",
            "refs/heads/topic",
            "--expected-source",
            &"c".repeat(width),
            "--merge-base",
            &"d".repeat(width),
            "--object-format",
            if width == 40 { "sha1" } else { "sha256" },
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn merge_dispatch_preserves_all_operator_budgets_through_both_parsers() {
        for width in [40, 64] {
            let mut input = args(width);
            input.extend([
                "--workflow-step-timeout-secs".into(),
                "800".into(),
                "--workflow-run-timeout-secs".into(),
                "1600".into(),
                "--workflow-stream-bytes".into(),
                "1048576".into(),
                "--workflow-total-output-bytes".into(),
                "8388608".into(),
            ]);
            let (options, _, _, _) = parse(&input).unwrap();
            assert_eq!(options.limits.step_timeout.as_secs(), 800);
            assert_eq!(options.limits.run_timeout.as_secs(), 1600);
            assert_eq!(options.limits.stream_bytes, 1024 * 1024);
            assert_eq!(options.limits.total_output_bytes, 8 * 1024 * 1024);
        }
    }
    #[test]
    fn explicit_merge_and_squash_batches_parse_both_hash_domains_without_io() {
        for width in [40, 64] {
            for event in ["pull_request", "workflow_dispatch"] {
                for method in ["merge-commit", "squash"] {
                    let mut argv = args(width);
                    argv[7] = event.into();
                    argv.extend(["--method".into(), method.into()]);
                    let (parsed, merge_info, style, parsed_event) = parse(&argv).unwrap();
                    assert_eq!(parsed.workflow, b"ci");
                    assert_eq!(parsed_event, event);
                    assert_eq!(merge_info.merge_commit, parsed.candidate.unwrap().commit);
                    assert_eq!(
                        style,
                        if method == "squash" {
                            MergeCommitStyle::Squash
                        } else {
                            MergeCommitStyle::TwoParent
                        }
                    );
                }
            }
        }
    }
    #[test]
    fn events_cannot_forge_pushes_or_escape_option_value_positions() {
        for value in ["push", "pull_request_target", "", "auto", "Pull_Request"] {
            let mut a = args(40);
            a[7] = value.into();
            assert!(parse(&a).is_err());
        }
        let mut a = args(40);
        a.extend(["--event".into(), "pull_request".into()]);
        assert!(parse(&a).is_err());
        let mut a = args(40);
        a.drain(6..8);
        assert!(parse(&a).is_err());
        let mut a = args(40);
        let at = a.iter().position(|s| s == "--bundle").unwrap();
        a[at + 1] = "--event".into();
        assert_eq!(
            parse(&a).unwrap().0.candidate.unwrap().bundle,
            PathBuf::from("--event")
        );
    }
    #[test]
    fn no_authority_or_parent_pin_is_inferred_and_other_modes_reject_batch_flags() {
        for flag in [
            "--trusted-local",
            "--expected-commit",
            "--expected-source",
            "--source-ref",
            "--merge-base",
            "--candidate-commit",
            "--bundle",
        ] {
            let mut a = args(64);
            let at = a.iter().position(|s| s == flag).unwrap();
            a.drain(at..at + if flag == "--trusted-local" { 1 } else { 2 });
            assert!(parse(&a).is_err(), "{flag}");
        }
        for mode in ["run", "run-candidate", "run-merge-candidate", "watch"] {
            let mut a = args(40);
            a[0] = mode.into();
            assert!(parse(&a).is_err());
            if mode == "run-merge-candidate" {
                assert!(super::super::merge::parse(&a).is_err());
            } else {
                assert!(super::super::parse(&a).is_err());
            }
        }
        let mut a = args(40);
        a.extend(["--force".into(), "true".into()]);
        assert!(parse(&a).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn merge_dispatch_log_only_capture_survives_both_argument_adapters() {
        let mut input = args(40);
        let event_at = input.iter().position(|s| s == "--event").unwrap();
        input.insert(event_at, "--artifact-logs".into());
        input.extend([
            "--artifact-root".into(),
            "/not-opened-merge-dispatch-logs".into(),
            "--max-artifact-total-mib".into(),
            "5".into(),
        ]);
        let (parsed, merge, _, event) = parse(&input).unwrap();
        assert_eq!(event, "pull_request");
        assert_eq!(merge.source_ref.as_bytes(), b"refs/heads/topic");
        let config = parsed.artifacts.unwrap().node_config().unwrap();
        assert!(config.capture_logs());
        assert!(config.selections().is_empty());
        assert_eq!(config.total_bytes(), 5 * 1024 * 1024);
    }
}
