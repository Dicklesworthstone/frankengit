//! Owned named-step output files. Values are literal data, never shell source.
//! This shares the trusted host-user profile; private custody and inode checks
//! are not an atomic sandbox against a hostile process with the same account.

use super::super::{StepObservation, StepOutcome, StepOutputObservation, WorkerFailure};
use fgit_schema::workflow::OutputValues;
use fgit_schema::workflow::outputs::{MAX_OUTPUT_BYTES, MAX_OUTPUT_ENTRIES};
use std::fs::{File, Metadata};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::time::Instant;

/// A fresh private capture supplied by the workflow's custody owner. It must
/// remain bound to this descriptor until the process group has settled. The
/// owner removes it only during ordinary workspace/capture cleanup.
#[derive(Clone, Copy, Debug)]
pub struct TrustedStepOutputFile<'a> {
    pub path: &'a Path,
    pub file: &'a File,
    /// Raw file allowance, including names, separators and line endings. Zero
    /// permits an empty file; any write then exhausts the allowance.
    pub max_bytes: usize,
}

pub(super) struct Capture<'a> {
    selected: TrustedStepOutputFile<'a>,
    identity: (u64, u64),
}

impl<'a> Capture<'a> {
    pub(super) fn new(
        selected: TrustedStepOutputFile<'a>,
        stdout: &Metadata,
        stderr: &Metadata,
    ) -> Result<Self, WorkerFailure> {
        if !selected.path.is_absolute() || selected.max_bytes > MAX_OUTPUT_BYTES {
            return Err(failure("invalid named-step output envelope", false));
        }
        let parent = selected
            .path
            .parent()
            .ok_or_else(|| failure("missing output parent", false))?;
        let parent = std::fs::symlink_metadata(parent)
            .map_err(|_| failure("output parent unavailable", false))?;
        if !parent.is_dir() || parent.file_type().is_symlink() || parent.mode() & 0o077 != 0 {
            return Err(failure(
                "output parent must be a private real directory",
                false,
            ));
        }
        let metadata = selected
            .file
            .metadata()
            .map_err(|_| failure("output descriptor unavailable", false))?;
        let capture_identity = identity(&metadata);
        if metadata.len() != 0
            || capture_identity == identity(stdout)
            || capture_identity == identity(stderr)
        {
            return Err(failure(
                "output capture must be empty and distinct from log captures",
                false,
            ));
        }
        let capture = Self {
            selected,
            identity: capture_identity,
        };
        capture.check(false)?;
        Ok(capture)
    }

    pub(super) const fn path(&self) -> &Path {
        self.selected.path
    }

    pub(super) const fn max_bytes(&self) -> usize {
        self.selected.max_bytes
    }

    /// Observe the original descriptor and independently reject replaced path
    /// names, symlinks, additional hardlinks and widened file permissions.
    pub(super) fn monitor(&self) -> Result<u64, WorkerFailure> {
        self.check(true).map(|metadata| metadata.len())
    }

    fn check(&self, retain: bool) -> Result<Metadata, WorkerFailure> {
        let descriptor = self
            .selected
            .file
            .metadata()
            .map_err(|_| failure("output descriptor metadata unavailable", retain))?;
        let named = std::fs::symlink_metadata(self.selected.path)
            .map_err(|_| failure("output capture path unavailable", retain))?;
        if !descriptor.is_file()
            || !named.is_file()
            || named.file_type().is_symlink()
            || descriptor.nlink() != 1
            || named.nlink() != 1
            || descriptor.mode() & 0o077 != 0
            || named.mode() & 0o077 != 0
            || identity(&descriptor) != self.identity
            || identity(&named) != self.identity
        {
            return Err(failure("output capture custody changed", retain));
        }
        Ok(descriptor)
    }

    pub(super) fn finish(
        &self,
        observation: &mut StepObservation,
        deadline: Instant,
        live: &dyn Fn() -> bool,
    ) -> Result<StepOutputObservation, WorkerFailure> {
        let before = self.check(true)?;
        let mut result = StepOutputObservation {
            values: OutputValues::default(),
            captured_bytes: usize::try_from(before.len().min(self.max_bytes() as u64)).map_err(
                |_| {
                    failure(
                        "output byte accounting overflow",
                        observation.retain_workspace,
                    )
                },
            )?,
        };
        if before.len() > self.max_bytes() as u64 {
            observation.output_complete = false;
            if matches!(
                observation.outcome,
                StepOutcome::Succeeded | StepOutcome::Failed
            ) {
                observation.outcome = StepOutcome::OutputLimit;
            }
            return Ok(result);
        }
        // A live escaped child may still hold this descriptor. Metadata can
        // charge observed custody, but no unsettled bytes become output data.
        if observation.retain_workspace
            || !observation.output_complete
            || observation.outcome == StepOutcome::ContainmentFailure
        {
            return Ok(result);
        }
        let mut bytes = vec![0; result.captured_bytes];
        let mut offset = 0;
        while offset < bytes.len() {
            if !checkpoint(observation, deadline, live) {
                return Ok(result);
            }
            let end = (offset + 4096).min(bytes.len());
            let read = self
                .selected
                .file
                .read_at(&mut bytes[offset..end], offset as u64)
                .map_err(|_| failure("output capture read failed", false))?;
            if read == 0 {
                return Err(failure("output capture changed during read", true));
            }
            offset += read;
        }
        let after = self.check(true)?;
        if before.len() != after.len()
            || (
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) != (
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
        {
            return Err(failure("output capture changed during read", true));
        }
        if !checkpoint(observation, deadline, live) {
            return Ok(result);
        }
        let values = parse(&bytes)?;
        if !checkpoint(observation, deadline, live) {
            return Ok(result);
        }
        if observation.outcome == StepOutcome::Succeeded {
            result.values = values;
        }
        Ok(result)
    }
}

fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn failure(detail: &str, retain: bool) -> WorkerFailure {
    WorkerFailure::new(detail, retain)
}

fn checkpoint(
    observation: &mut StepObservation,
    deadline: Instant,
    live: &dyn Fn() -> bool,
) -> bool {
    if !live() {
        observation.outcome = StepOutcome::Cancelled;
        return false;
    }
    if Instant::now() >= deadline {
        observation.outcome = StepOutcome::TimedOut;
        return false;
    }
    true
}

/// Closed LF/CRLF NAME=VALUE records. The final record may omit its newline.
/// Empty files and values are valid. Blank lines, comments, duplicate names,
/// multiline heredocs and malformed UTF-8 refuse; values are not evaluated.
fn parse(bytes: &[u8]) -> Result<OutputValues, WorkerFailure> {
    if bytes.len() > MAX_OUTPUT_BYTES {
        return Err(failure("output capture exceeds byte limit", false));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| failure("output capture must contain UTF-8 records", false))?;
    let mut entries = Vec::new();
    for raw in text.split_inclusive('\n') {
        if entries.len() == MAX_OUTPUT_ENTRIES {
            return Err(failure("output capture exceeds entry limit", false));
        }
        let line = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| failure("output capture requires NAME=VALUE records", false))?;
        entries.push((name.to_owned(), value.to_owned()));
    }
    OutputValues::new(entries)
        .map_err(|_| failure("output capture contains invalid or duplicate values", false))
}

#[cfg(test)]
mod tests;
