//! Decoder for the exact versioned WorkflowReport emitter, not general JSON.
use super::{MAX_JOB_BYTES, ObservationRefusal, checkpoint, commitment, valid_job};
use crate::Commitment;
use crate::workflow::{
    JobOutcome, JobReport, MAX_JOBS, MAX_STEPS, StepObservation, StepOutcome,
    StepOutputObservation, StepReport, StepShell, WorkerFailure, WorkflowLimits, WorkflowReport,
    shell_fields,
};
use fgit_schema::workflow::outputs::{
    MAX_OUTPUT_BYTES, MAX_OUTPUT_ENTRIES, MAX_OUTPUT_NAME_BYTES, MAX_OUTPUT_VALUE_BYTES,
    OutputValues, valid_output_identifier,
};
use std::collections::BTreeSet;
use std::time::Duration;

type Result<T> = std::result::Result<T, ObservationRefusal>;
const BAD: ObservationRefusal = ObservationRefusal::InvalidReport;
const MAX_NAME_BYTES: usize = fgit_schema::workflow::Limits::DEFAULT.max_scalar_bytes;

pub(super) fn report(
    bytes: &[u8],
    step_timeout: Duration,
    run_timeout: Duration,
    live: &dyn Fn() -> bool,
) -> Result<WorkflowReport> {
    let mut input = Json {
        bytes,
        position: 0,
        live,
        per_step_shells: false,
        step_failure_policy: false,
        output_values: false,
    };
    input.literal(br#"{"schema_version":"#)?;
    match input.number()? {
        1 => {}
        2 => input.per_step_shells = true,
        3 => {
            input.per_step_shells = true;
            input.step_failure_policy = true;
        }
        4 => {
            input.per_step_shells = true;
            input.step_failure_policy = true;
            input.output_values = true;
        }
        _ => return Err(BAD),
    }
    input.literal(br#","profile":"trusted-local-foreground-v1","authoritative_check":false,"workflow_source":"#)?;
    let source = input.root()?;
    input.literal(b",\"workflow_graph\":")?;
    let graph = input.root()?;
    if input.per_step_shells {
        input.literal(b",\"shell\":null,\"shell_flags\":null")?;
    } else {
        input.literal(shell_fields(None).as_bytes())?;
    }
    input.literal(
        b",\"environment\":{\"PATH\":\"/usr/bin:/bin\",\"LANG\":\"C\"},\"step_timeout_millis\":",
    )?;
    if u128::from(input.number()?) != step_timeout.as_millis() {
        return Err(BAD);
    }
    input.literal(b",\"run_timeout_millis\":")?;
    if u128::from(input.number()?) != run_timeout.as_millis() {
        return Err(BAD);
    }
    input.literal(b",\"stream_bytes\":")?;
    let stream_bytes = input.size()?;
    input.literal(b",\"total_output_bytes\":")?;
    let total_output_bytes = input.size()?;
    let limits = WorkflowLimits {
        step_timeout,
        run_timeout,
        stream_bytes,
        total_output_bytes,
    };
    limits.validate().map_err(|_| BAD)?;
    input.literal(b",\"succeeded\":")?;
    let succeeded = input.boolean()?;
    input.literal(b",\"jobs\":[")?;
    let mut jobs = Vec::new();
    let mut remaining_output = limits.total_output_bytes;
    let mut remaining_steps = MAX_STEPS;
    if input.peek() != Some(b']') {
        loop {
            checkpoint(live)?;
            if jobs.len() == MAX_JOBS {
                return Err(BAD);
            }
            jobs.try_reserve(1)
                .map_err(|_| ObservationRefusal::AllocationFailed)?;
            jobs.push(input.job(limits, &mut remaining_output, &mut remaining_steps)?);
            if input.peek() == Some(b']') {
                break;
            }
            input.literal(b",")?;
        }
    }
    input.literal(b"]}")?;
    let report = WorkflowReport {
        source,
        graph,
        limits,
        jobs,
    };
    if input.position != bytes.len()
        || report.succeeded() != succeeded
        || report.has_output_values() != input.output_values
        || (!input.output_values
            && (report.has_continue_on_error() != input.step_failure_policy
                || (!input.step_failure_policy
                    && report.has_step_shells() != input.per_step_shells)))
    {
        return Err(BAD);
    }
    Ok(report)
}

struct Json<'a> {
    bytes: &'a [u8],
    position: usize,
    live: &'a dyn Fn() -> bool,
    per_step_shells: bool,
    step_failure_policy: bool,
    output_values: bool,
}
impl Json<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }
    fn literal(&mut self, literal: &[u8]) -> Result<()> {
        if !self.bytes[self.position..].starts_with(literal) {
            return Err(BAD);
        }
        self.position += literal.len();
        Ok(())
    }
    fn boolean(&mut self) -> Result<bool> {
        if self.peek() == Some(b't') {
            self.literal(b"true")?;
            Ok(true)
        } else {
            self.literal(b"false")?;
            Ok(false)
        }
    }
    fn number(&mut self) -> Result<u64> {
        let start = self.position;
        let mut value = 0u64;
        while let Some(byte @ b'0'..=b'9') = self.peek() {
            if self.position - start == 20 {
                return Err(BAD);
            }
            value = value
                .checked_mul(10)
                .and_then(|n| n.checked_add(u64::from(byte - b'0')))
                .ok_or(BAD)?;
            self.position += 1;
        }
        if start == self.position || (self.position - start > 1 && self.bytes[start] == b'0') {
            return Err(BAD);
        }
        Ok(value)
    }
    fn size(&mut self) -> Result<usize> {
        usize::try_from(self.number()?).map_err(|_| BAD)
    }
    fn exit(&mut self) -> Result<Option<i32>> {
        if self.peek() == Some(b'n') {
            self.literal(b"null")?;
            return Ok(None);
        }
        let negative = self.peek() == Some(b'-');
        if negative {
            self.position += 1;
        }
        let absolute = i64::try_from(self.number()?).map_err(|_| BAD)?;
        let value = if negative { -absolute } else { absolute };
        Ok(Some(i32::try_from(value).map_err(|_| BAD)?))
    }
    fn text(&mut self, maximum: usize) -> Result<String> {
        self.literal(b"\"")?;
        let mut result = Vec::new();
        loop {
            if self.position.is_multiple_of(1024) {
                checkpoint(self.live)?;
            }
            let byte = self.peek().ok_or(BAD)?;
            self.position += 1;
            if byte == b'"' {
                break;
            }
            let decoded = match byte {
                0..=31 => return Err(BAD),
                b'\\' => {
                    let escaped = self.peek().ok_or(BAD)?;
                    self.position += 1;
                    match escaped {
                        b'"' | b'\\' => escaped,
                        b'u' => {
                            // The emitter escapes only U+0000..U+001F. Other
                            // scalars are UTF-8, not surrogate or escape aliases.
                            self.literal(b"00")?;
                            let high = nibble(self.peek().ok_or(BAD)?)?;
                            self.position += 1;
                            let low = nibble(self.peek().ok_or(BAD)?)?;
                            self.position += 1;
                            let value = high * 16 + low;
                            if value >= 32 {
                                return Err(BAD);
                            }
                            value
                        }
                        _ => return Err(BAD),
                    }
                }
                byte => byte,
            };
            if result.len() == maximum {
                return Err(BAD);
            }
            result
                .try_reserve(1)
                .map_err(|_| ObservationRefusal::AllocationFailed)?;
            result.push(decoded);
        }
        String::from_utf8(result).map_err(|_| BAD)
    }
    fn optional_text(&mut self, maximum: usize) -> Result<Option<String>> {
        if self.peek() == Some(b'n') {
            self.literal(b"null")?;
            Ok(None)
        } else {
            self.text(maximum).map(Some)
        }
    }
    fn root(&mut self) -> Result<Commitment> {
        let text = self.text(128)?;
        // Display's tagged digest spelling remains owned by fgit-crypto. Only
        // its final fixed-width hex field is decoded, then the whole spelling
        // is checked against that same Display implementation.
        let hex = text.rsplit(':').next().ok_or(BAD)?.as_bytes();
        if hex.len() != 64 {
            return Err(BAD);
        }
        let mut bytes = [0u8; 32];
        for (slot, [high, low]) in bytes.iter_mut().zip(hex.as_chunks::<2>().0) {
            *slot = nibble(*high)? * 16 + nibble(*low)?;
        }
        let root = commitment(&bytes)?;
        if root.to_string() != text {
            return Err(BAD);
        }
        Ok(root)
    }
    fn output(&mut self, maximum: usize, remaining: &mut usize) -> Result<Vec<u8>> {
        self.literal(b"\"")?;
        // Scan the borrowed field before any allocation. No escaped hex and
        // no odd nibble or alternate-case spelling can hide a different body.
        let start = self.position;
        let ceiling = maximum.min(*remaining).checked_mul(2).ok_or(BAD)?;
        loop {
            if self.position.is_multiple_of(1024) {
                checkpoint(self.live)?;
            }
            let byte = self.peek().ok_or(BAD)?;
            if byte == b'"' {
                break;
            }
            if self.position - start == ceiling {
                return Err(BAD);
            }
            nibble(byte)?;
            self.position += 1;
        }
        let length = self.position - start;
        if !length.is_multiple_of(2) {
            return Err(BAD);
        }
        let mut output = Vec::new();
        output
            .try_reserve_exact(length / 2)
            .map_err(|_| ObservationRefusal::AllocationFailed)?;
        for (index, pair) in self.bytes[start..self.position]
            .as_chunks::<2>()
            .0
            .iter()
            .enumerate()
        {
            if index % 1024 == 0 {
                checkpoint(self.live)?;
            }
            output.push(nibble(pair[0])? * 16 + nibble(pair[1])?);
        }
        self.position += 1;
        *remaining -= output.len();
        Ok(output)
    }
    fn job(
        &mut self,
        limits: WorkflowLimits,
        remaining: &mut usize,
        steps_left: &mut usize,
    ) -> Result<JobReport> {
        self.literal(b"{\"id\":")?;
        let id = self.text(MAX_JOB_BYTES)?;
        if !valid_job(&id) {
            return Err(BAD);
        }
        self.literal(b",\"outcome\":")?;
        let outcome = match self.text(32)?.as_str() {
            "succeeded" => JobOutcome::Succeeded,
            "failed" => JobOutcome::Failed,
            "skipped" => JobOutcome::Skipped,
            "cancelled" => JobOutcome::Cancelled,
            "timed_out" => JobOutcome::TimedOut,
            "output_limit" => JobOutcome::OutputLimit,
            "refused" => JobOutcome::Refused,
            _ => return Err(BAD),
        };
        self.literal(b",\"steps\":[")?;
        let mut steps: Vec<StepReport> = Vec::new();
        let mut step_ids = BTreeSet::new();
        if self.peek() != Some(b']') {
            loop {
                checkpoint(self.live)?;
                if *steps_left == 0 {
                    return Err(BAD);
                }
                *steps_left -= 1;
                let step = self.step(limits, remaining)?;
                if let Some(id) = &step.id
                    && !step_ids.insert(id.clone())
                {
                    return Err(BAD);
                }
                if steps
                    .last()
                    .is_some_and(|previous| previous.index >= step.index)
                {
                    return Err(BAD);
                }
                steps
                    .try_reserve(1)
                    .map_err(|_| ObservationRefusal::AllocationFailed)?;
                steps.push(step);
                if self.peek() == Some(b']') {
                    break;
                }
                self.literal(b",")?;
            }
        }
        self.literal(b"],\"failure\":")?;
        let failure = if self.peek() == Some(b'n') {
            self.literal(b"null")?;
            None
        } else {
            self.literal(b"{\"detail\":")?;
            let detail = self.text(4096)?;
            self.literal(b",\"workspace_retained\":")?;
            let retain_workspace = self.boolean()?;
            self.literal(b"}")?;
            Some(WorkerFailure {
                detail,
                retain_workspace,
            })
        };
        let output_values = if self.output_values {
            self.literal(b",\"output_values\":")?;
            if self.peek() == Some(b'n') {
                self.literal(b"null")?;
                None
            } else {
                let values = self.values(*remaining)?;
                *remaining = remaining.checked_sub(values.decoded_bytes()).ok_or(BAD)?;
                if outcome != JobOutcome::Succeeded && !values.is_empty() {
                    return Err(BAD);
                }
                Some(values)
            }
        } else {
            None
        };
        self.literal(b"}")?;
        if outcome == JobOutcome::Succeeded
            && (failure.is_some()
                || steps.iter().any(|step| {
                    step.observation.outcome != StepOutcome::Succeeded && !step.outcome_tolerated
                }))
        {
            return Err(BAD);
        }
        Ok(JobReport {
            id,
            outcome,
            steps,
            failure,
            output_values,
        })
    }
    fn step(&mut self, limits: WorkflowLimits, remaining: &mut usize) -> Result<StepReport> {
        self.literal(b"{\"index\":")?;
        let index = self.size()?;
        if index >= MAX_STEPS {
            return Err(BAD);
        }
        self.literal(b",\"name\":")?;
        let name = self.optional_text(MAX_NAME_BYTES)?;
        self.literal(b",\"script\":")?;
        let script = self.root()?;
        let shell = if self.per_step_shells {
            self.shell()?
        } else {
            None
        };
        let (continue_on_error, outcome_tolerated) = if self.step_failure_policy {
            self.literal(b",\"continue_on_error\":")?;
            let policy = self.boolean()?;
            self.literal(b",\"outcome_tolerated\":")?;
            (policy, self.boolean()?)
        } else {
            (false, false)
        };
        self.literal(b",\"outcome\":")?;
        let outcome = match self.text(32)?.as_str() {
            "succeeded" => StepOutcome::Succeeded,
            "failed" => StepOutcome::Failed,
            "cancelled" => StepOutcome::Cancelled,
            "timed_out" => StepOutcome::TimedOut,
            "output_limit" => StepOutcome::OutputLimit,
            "containment_failure" => StepOutcome::ContainmentFailure,
            _ => return Err(BAD),
        };
        self.literal(b",\"exit_code\":")?;
        let exit_code = self.exit()?;
        self.literal(b",\"stdout_hex\":")?;
        let stdout = self.output(limits.stream_bytes, remaining)?;
        self.literal(b",\"stderr_hex\":")?;
        let stderr = self.output(limits.stream_bytes, remaining)?;
        self.literal(b",\"elapsed_millis\":")?;
        let elapsed_millis = self.number()?;
        self.literal(b",\"output_complete\":")?;
        let output_complete = self.boolean()?;
        self.literal(b",\"workspace_retained\":")?;
        let retain_workspace = self.boolean()?;
        let (id, outputs) = if self.output_values {
            self.literal(b",\"step_id\":")?;
            let id = self.optional_text(MAX_OUTPUT_NAME_BYTES)?;
            if id.as_deref().is_some_and(|id| !valid_output_identifier(id)) {
                return Err(BAD);
            }
            self.literal(b",\"output_values\":")?;
            let outputs = if self.peek() == Some(b'n') {
                self.literal(b"null")?;
                None
            } else {
                self.literal(b"{\"captured_bytes\":")?;
                let captured_bytes = self.size()?;
                if captured_bytes > MAX_OUTPUT_BYTES || captured_bytes > *remaining {
                    return Err(BAD);
                }
                self.literal(b",\"values\":")?;
                let values = self.values(captured_bytes)?;
                self.literal(b"}")?;
                if outcome != StepOutcome::Succeeded && !values.is_empty() {
                    return Err(BAD);
                }
                *remaining -= captured_bytes;
                Some(StepOutputObservation {
                    values,
                    captured_bytes,
                })
            };
            if id.is_some() != outputs.is_some() {
                return Err(BAD);
            }
            (id, outputs)
        } else {
            (None, None)
        };
        self.literal(b"}")?;
        if outcome == StepOutcome::Succeeded
            && (exit_code != Some(0) || !output_complete || retain_workspace)
        {
            return Err(BAD);
        }
        let step = StepReport {
            id,
            outputs,
            index,
            name,
            script,
            shell,
            continue_on_error,
            outcome_tolerated,
            observation: StepObservation {
                outcome,
                exit_code,
                stdout,
                stderr,
                elapsed_millis,
                output_complete,
                retain_workspace,
            },
        };
        // The selected policy changes control flow, never the raw observation.
        // No interruption, incomplete output or unclosed workspace is tolerated.
        if step.outcome_tolerated != step.can_tolerate_failure() {
            return Err(BAD);
        }
        Ok(step)
    }

    /// Values are literal UTF-8 carried as canonical lowercase hex. Charge the
    /// local map budget before growth; callers separately charge raw capture or
    /// exported copies to the same cumulative run-output allowance as logs.
    fn values(&mut self, maximum: usize) -> Result<OutputValues> {
        self.literal(b"[")?;
        let mut entries: Vec<(String, String)> = Vec::new();
        let mut remaining = maximum.min(MAX_OUTPUT_BYTES);
        if self.peek() != Some(b']') {
            loop {
                checkpoint(self.live)?;
                if entries.len() == MAX_OUTPUT_ENTRIES {
                    return Err(BAD);
                }
                self.literal(b"{\"name\":")?;
                let name = self.text(MAX_OUTPUT_NAME_BYTES)?;
                if !valid_output_identifier(&name)
                    || entries
                        .last()
                        .is_some_and(|(previous, _)| previous >= &name)
                {
                    return Err(BAD);
                }
                remaining = remaining.checked_sub(name.len()).ok_or(BAD)?;
                self.literal(b",\"value_hex\":")?;
                let value = String::from_utf8(self.output(MAX_OUTPUT_VALUE_BYTES, &mut remaining)?)
                    .map_err(|_| BAD)?;
                self.literal(b"}")?;
                entries
                    .try_reserve(1)
                    .map_err(|_| ObservationRefusal::AllocationFailed)?;
                entries.push((name, value));
                if self.peek() == Some(b']') {
                    break;
                }
                self.literal(b",")?;
            }
        }
        self.literal(b"]")?;
        OutputValues::new(entries).map_err(|_| BAD)
    }

    fn shell(&mut self) -> Result<Option<StepShell>> {
        for selected in [None, Some(StepShell::Sh), Some(StepShell::Bash)] {
            let fields = shell_fields(selected);
            if self.bytes[self.position..].starts_with(fields.as_bytes()) {
                self.literal(fields.as_bytes())?;
                return Ok(selected);
            }
        }
        Err(BAD)
    }
}
const fn nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(BAD),
    }
}
