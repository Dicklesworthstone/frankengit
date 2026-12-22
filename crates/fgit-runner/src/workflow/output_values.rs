//! Native output dataflow. Values never become expressions or commands.
use super::{JobReport, StepObservation, StepOutcome, StepReport, WorkerFailure, hex, quote};
use fgit_schema::workflow::{ContextRefusal, Job, OutputValues, StepContext, StepOutputReference};

#[derive(Clone, Copy, Debug)]
pub struct StepOutputCapture<'a> {
    pub step_id: &'a str,
    pub max_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepOutputObservation {
    pub values: OutputValues,
    /// Raw file bytes consumed, including separators and values not exported.
    pub captured_bytes: usize,
}

/// Platform-measured resource observations for one trusted-host step process
/// group. Unmeasured dimensions remain `None` rather than being fabricated.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StepProcessUsage {
    /// Child CPU time (user + system, including reaped descendants) observed
    /// from `/proc/<pid>/stat` at reap, in microseconds.
    pub cpu_micros: Option<u64>,
    /// Peak resident set size (`VmHWM`) observed for the child process, in bytes.
    pub peak_rss_bytes: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepExecution {
    pub observation: StepObservation,
    pub outputs: Option<StepOutputObservation>,
    pub process_usage: StepProcessUsage,
}

/// Normalize an adapter's capture before arithmetic or dependency resolution.
/// Invalid evidence consumes its whole reservation and can never yield values.
pub(super) fn normalize_capture(
    capture: Option<StepOutputCapture<'_>>,
    outputs: &mut Option<StepOutputObservation>,
) -> bool {
    match (capture, outputs.as_ref()) {
        (None, None) => false,
        (Some(capture), Some(output))
            if output.captured_bytes <= capture.max_bytes
                && output.values.decoded_bytes() <= output.captured_bytes =>
        {
            false
        }
        (capture, _) => {
            *outputs = capture.map(|capture| StepOutputObservation {
                values: OutputValues::default(),
                captured_bytes: capture.max_bytes,
            });
            true
        }
    }
}

pub(super) fn export_job(job: &Job, report: &JobReport) -> Result<OutputValues, WorkerFailure> {
    let mut values = Vec::with_capacity(job.outputs.len());
    for (name, reference) in &job.outputs {
        let value = observed_step_value(report, reference).ok_or_else(|| {
            WorkerFailure::new(
                "declared job output has no successful observed producer value",
                false,
            )
        })?;
        values.push((name.clone(), value.to_owned()));
    }
    OutputValues::new(values)
        .map_err(|_| WorkerFailure::new("exported job outputs exceed their native bounds", false))
}

/// Only this job's already settled observations can satisfy a local binding.
/// Captures are never reread: later commands cannot replace an earlier value
/// by mutating its old output file, and matrix siblings cannot share a context.
pub(super) fn resolve_step_environment(
    context: StepContext,
    report: &JobReport,
) -> Result<StepContext, ContextRefusal> {
    if context.step_environment().is_empty() {
        return Ok(context);
    }
    context.resolve_step_outputs(|reference| observed_step_value(report, reference))
}

pub(super) fn observed_step_value<'a>(
    report: &'a JobReport,
    reference: &StepOutputReference,
) -> Option<&'a str> {
    report
        .steps
        .iter()
        .find(|step| step.id.as_deref() == Some(reference.step_id()))
        .filter(|step| {
            step.observation.outcome == StepOutcome::Succeeded
                && step.observation.exit_code == Some(0)
                && step.observation.output_complete
                && !step.observation.retain_workspace
        })
        .and_then(|step| step.outputs.as_ref())
        .and_then(|output| output.values.get(reference.output_name()))
}

pub(super) fn values_json(values: &OutputValues) -> String {
    let rows = values
        .entries()
        .iter()
        .map(|(name, value)| {
            format!(
                "{{\"name\":{},\"value_hex\":\"{}\"}}",
                quote(name),
                hex(value.as_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("[{rows}]")
}

pub(super) fn step_fields(step: &StepReport) -> String {
    let id = step
        .id
        .as_ref()
        .map_or_else(|| "null".into(), |id| quote(id));
    let values = step.outputs.as_ref().map_or_else(
        || "null".into(),
        |output| {
            format!(
                "{{\"captured_bytes\":{},\"values\":{}}}",
                output.captured_bytes,
                values_json(&output.values)
            )
        },
    );
    format!(",\"step_id\":{id},\"output_values\":{values}")
}

#[cfg(test)]
mod tests;
