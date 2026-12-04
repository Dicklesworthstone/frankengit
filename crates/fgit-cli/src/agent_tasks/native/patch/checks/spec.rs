//! Independently supplied, byte-pinned host authorization for one workflow.
use super::super::Clock;
use fgit_crypto::sha256_digest;
use fgit_runner::workflow::WorkflowLimits;
use fgit_schema::json::{self, Value};
use fgit_treefs::TreePath;
use std::time::Duration;

pub(super) const MAX_SPEC_BYTES: usize = 64 * 1024;

pub(super) struct Spec {
    pub workflow: Vec<u8>,
    pub prefixes: Vec<Vec<u8>>,
    pub expires_at: u64,
    pub limits: WorkflowLimits,
    pub value: Value,
}

impl Spec {
    pub fn parse(bytes: &[u8], expected: &[u8; 32]) -> Result<Self, String> {
        if bytes.len() > MAX_SPEC_BYTES || sha256_digest(bytes) != *expected {
            return Err("check spec differs from its independently retained SHA-256".into());
        }
        let value = json::parse_with(
            bytes,
            json::Limits {
                input: MAX_SPEC_BYTES,
                depth: 3,
                nodes: 256,
                items: 128,
                string: 4096,
            },
        )
        .map_err(str::to_owned)?;
        let fields = value.object().ok_or("check spec must be an object")?;
        let names = [
            "schema",
            "workflow_path",
            "read_prefixes",
            "expires_at_unix_nanos",
            "run_timeout_secs",
            "step_timeout_secs",
            "stream_bytes",
            "total_output_bytes",
        ];
        if fields.len() != names.len() || names.iter().any(|name| !fields.contains_key(*name)) {
            return Err("check spec has unknown or missing fields".into());
        }
        let string = |name: &str| -> Result<&str, String> {
            fields
                .get(name)
                .and_then(Value::text)
                .ok_or_else(|| format!("check spec {name} must be text"))
        };
        if string("schema")? != "native-task-check-v1" {
            return Err("unsupported check spec schema".into());
        }
        let workflow = string("workflow_path")?;
        if workflow.is_empty()
            || workflow.len() > 4096
            || workflow.contains('\\')
            || workflow.chars().any(char::is_control)
        {
            return Err("check workflow must be an exact relative source path".into());
        }
        let workflow_path =
            TreePath::parse_default(workflow.as_bytes()).map_err(|error| error.to_string())?;
        let Some(Value::Array(values)) = fields.get("read_prefixes") else {
            return Err("check spec requires explicit read_prefixes".into());
        };
        if values.is_empty() || values.len() > 64 {
            return Err("check spec requires 1..64 top-level read prefixes".into());
        }
        let mut prefixes = Vec::with_capacity(values.len());
        let mut bytes = 0usize;
        for value in values {
            let name = value.text().ok_or("check read prefix must be text")?;
            bytes = bytes
                .checked_add(name.len())
                .ok_or("check prefix size overflow")?;
            if name.is_empty()
                || name.len() > 1024
                || bytes > 32 * 1024
                || name.contains('/')
                || name.contains('\\')
                || name.chars().any(char::is_control)
            {
                return Err("check read prefixes must be bounded exact top-level names".into());
            }
            TreePath::parse_default(name.as_bytes()).map_err(|error| error.to_string())?;
            prefixes.push(name.as_bytes().to_vec());
        }
        prefixes.sort();
        if prefixes.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate check read prefix".into());
        }
        if !prefixes.iter().any(|prefix| {
            TreePath::parse_default(prefix).is_ok_and(|prefix| workflow_path.starts_with(&prefix))
        }) {
            return Err("check workflow lacks an independent read prefix".into());
        }
        let integer = |name: &str, minimum: u64, maximum: u64| -> Result<u64, String> {
            fields
                .get(name)
                .and_then(Value::unsigned)
                .filter(|value| (minimum..=maximum).contains(value))
                .ok_or_else(|| format!("check spec {name} is outside its exact integer bound"))
        };
        let run = integer("run_timeout_secs", 1, 3600)?;
        let step = integer("step_timeout_secs", 1, run)?;
        let stream = integer("stream_bytes", 1, 2 * 1024 * 1024)? as usize;
        let total = integer("total_output_bytes", stream.max(2) as u64, 16 * 1024 * 1024)? as usize;
        let expires_at = integer("expires_at_unix_nanos", 1, u64::MAX)?;
        let limits = WorkflowLimits {
            run_timeout: Duration::from_secs(run),
            step_timeout: Duration::from_secs(step),
            stream_bytes: stream,
            total_output_bytes: total,
        };
        limits.validate().map_err(|error| error.to_string())?;
        let workflow = workflow.as_bytes().to_vec();
        Ok(Self {
            workflow,
            prefixes,
            expires_at,
            limits,
            value,
        })
    }

    /// Intake and candidate recovery spend the same original command lifetime.
    /// Neither calling the runner nor retrying this spec starts another clock.
    pub fn remaining_limits(&self, clock: &Clock) -> Result<WorkflowLimits, String> {
        let grant_deadline = clock
            .logical_origin
            .checked_add(
                u64::try_from(self.limits.run_timeout.as_nanos())
                    .map_err(|_| "check deadline overflow")?,
            )
            .ok_or("check deadline overflow")?;
        let deadline = grant_deadline
            .min(clock.expiry.value())
            .min(self.expires_at);
        let remaining = deadline
            .checked_sub(clock.now().value())
            .filter(|value| *value > 0)
            .ok_or("separately approved check lifetime expired before execution")?;
        let run_timeout = Duration::from_nanos(remaining);
        let limits = WorkflowLimits {
            run_timeout,
            step_timeout: self.limits.step_timeout.min(run_timeout),
            ..self.limits
        };
        limits.validate().map_err(|error| error.to_string())?;
        Ok(limits)
    }
}

#[cfg(test)]
#[path = "spec_tests.rs"]
mod tests;
