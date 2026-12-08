//! Shared operator-selected native workflow budgets.
//!
//! These limits bound execution inside the independently bounded request or
//! service attempt. An outer deadline can only shorten them. Workflow YAML may
//! tighten the selected limits but cannot enlarge an operator's allowance.
#[cfg(target_os = "linux")]
use fgit_runner::workflow::{MAX_REPORT_OUTPUT_BYTES, WorkflowLimits};
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::time::Duration;

pub(crate) const FLAGS: [&str; 4] = [
    "--workflow-step-timeout-secs",
    "--workflow-run-timeout-secs",
    "--workflow-stream-bytes",
    "--workflow-total-output-bytes",
];

pub(crate) fn is_option(flag: &str) -> bool {
    FLAGS.contains(&flag)
}

/// Parse only this module's flags; the caller owns unknown-option and duplicate
/// rejection while collecting its option map. Omission retains native defaults.
#[cfg(target_os = "linux")]
pub(crate) fn parse(flags: &BTreeMap<&str, &str>) -> Result<WorkflowLimits, String> {
    let defaults = WorkflowLimits::default();
    let limits = WorkflowLimits {
        step_timeout: Duration::from_secs(number(
            flags,
            FLAGS[0],
            defaults.step_timeout.as_secs(),
            1,
            3600,
        )?),
        run_timeout: Duration::from_secs(number(
            flags,
            FLAGS[1],
            defaults.run_timeout.as_secs(),
            1,
            3600,
        )?),
        stream_bytes: number(
            flags,
            FLAGS[2],
            defaults.stream_bytes as u64,
            1,
            2 * 1024 * 1024,
        )? as usize,
        total_output_bytes: number(
            flags,
            FLAGS[3],
            defaults.total_output_bytes as u64,
            2,
            MAX_REPORT_OUTPUT_BYTES as u64,
        )? as usize,
    };
    if limits.step_timeout > limits.run_timeout {
        return Err(
            "--workflow-step-timeout-secs must not exceed --workflow-run-timeout-secs".into(),
        );
    }
    limits
        .validate()
        .map_err(|error| format!("workflow execution limits refused: {error}"))?;
    Ok(limits)
}

#[cfg(target_os = "linux")]
fn number(
    flags: &BTreeMap<&str, &str>,
    name: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, String> {
    let Some(value) = flags.get(name) else {
        return Ok(default);
    };
    if value.is_empty()
        || value.len() > 20
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!(
            "{name} requires a canonical decimal integer in {minimum}..={maximum}"
        ));
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|value| (minimum..=maximum).contains(value))
        .ok_or_else(|| {
            format!("{name} requires a canonical decimal integer in {minimum}..={maximum}")
        })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn omission_and_unrelated_options_preserve_native_defaults() {
        assert_eq!(parse(&BTreeMap::new()).unwrap(), WorkflowLimits::default());
        assert_eq!(
            parse(&BTreeMap::from([
                ("--trusted-local", ""),
                ("--workflow", "ci"),
                ("--workflow-attempt-timeout-secs", "300"),
            ]))
            .unwrap(),
            WorkflowLimits::default()
        );
        for flag in FLAGS {
            assert!(is_option(flag));
        }
        for flag in [
            "--timeout-secs",
            "--workflow-attempt-timeout-secs",
            "--workflow",
        ] {
            assert!(!is_option(flag));
        }
    }

    #[test]
    fn operators_can_admit_longer_jobs_and_larger_streams_within_native_bounds() {
        let limits = parse(&BTreeMap::from([
            (FLAGS[0], "900"),
            (FLAGS[1], "1800"),
            (FLAGS[2], "1048576"),
            (FLAGS[3], "8388608"),
        ]))
        .unwrap();
        assert_eq!(limits.step_timeout, Duration::from_secs(900));
        assert_eq!(limits.run_timeout, Duration::from_secs(1800));
        assert_eq!(limits.stream_bytes, 1024 * 1024);
        assert_eq!(limits.total_output_bytes, 8 * 1024 * 1024);
        assert!(limits.validate().is_ok());
    }

    #[test]
    fn each_option_changes_only_its_selected_native_limit() {
        for (flag, value, expected) in [
            (
                FLAGS[0],
                "120",
                WorkflowLimits {
                    step_timeout: Duration::from_secs(120),
                    ..Default::default()
                },
            ),
            (
                FLAGS[1],
                "1200",
                WorkflowLimits {
                    run_timeout: Duration::from_secs(1200),
                    ..Default::default()
                },
            ),
            (
                FLAGS[2],
                "524288",
                WorkflowLimits {
                    stream_bytes: 512 * 1024,
                    ..Default::default()
                },
            ),
            (
                FLAGS[3],
                "2097152",
                WorkflowLimits {
                    total_output_bytes: 2 * 1024 * 1024,
                    ..Default::default()
                },
            ),
        ] {
            assert_eq!(parse(&BTreeMap::from([(flag, value)])).unwrap(), expected);
        }
    }

    #[test]
    fn exact_lower_and_upper_envelopes_are_accepted_without_clamping() {
        let smallest = parse(&BTreeMap::from([
            (FLAGS[0], "1"),
            (FLAGS[1], "1"),
            (FLAGS[2], "1"),
            (FLAGS[3], "2"),
        ]))
        .unwrap();
        assert_eq!(smallest.step_timeout, Duration::from_secs(1));
        assert_eq!(smallest.run_timeout, Duration::from_secs(1));
        assert_eq!(smallest.stream_bytes, 1);
        assert_eq!(smallest.total_output_bytes, 2);
        let largest = parse(&BTreeMap::from([
            (FLAGS[0], "3600"),
            (FLAGS[1], "3600"),
            (FLAGS[2], "2097152"),
            (FLAGS[3], "16777216"),
        ]))
        .unwrap();
        assert_eq!(largest.step_timeout, Duration::from_secs(3600));
        assert_eq!(largest.run_timeout, Duration::from_secs(3600));
        assert_eq!(largest.stream_bytes, 2 * 1024 * 1024);
        assert_eq!(largest.total_output_bytes, MAX_REPORT_OUTPUT_BYTES);
    }

    #[test]
    fn malformed_overflowing_and_out_of_range_values_refuse() {
        for flag in FLAGS {
            for value in [
                "",
                "0",
                "00",
                "01",
                "060",
                "+1",
                "-1",
                "1.0",
                " 1",
                "1 ",
                "1\n",
                "１",
                "18446744073709551616",
                "999999999999999999999999999999",
            ] {
                assert!(
                    parse(&BTreeMap::from([(flag, value)])).is_err(),
                    "{flag} {value:?}"
                );
            }
        }
        for (flag, value) in [
            (FLAGS[0], "3601"),
            (FLAGS[1], "3601"),
            (FLAGS[2], "2097153"),
            (FLAGS[3], "16777217"),
            (FLAGS[3], "1"),
        ] {
            assert!(parse(&BTreeMap::from([(flag, value)])).is_err());
        }
    }

    #[test]
    fn step_deadline_must_fit_the_selected_or_default_run_deadline() {
        assert!(parse(&BTreeMap::from([(FLAGS[0], "601")])).is_err());
        assert!(parse(&BTreeMap::from([(FLAGS[1], "59")])).is_err());
        assert!(parse(&BTreeMap::from([(FLAGS[0], "10"), (FLAGS[1], "9")])).is_err());
        assert_eq!(
            parse(&BTreeMap::from([(FLAGS[0], "601"), (FLAGS[1], "601")]))
                .unwrap()
                .step_timeout,
            Duration::from_secs(601)
        );
    }
}
