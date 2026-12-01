//! Separate trusted-local checks for an acknowledged candidate.
//! The original agent run is only recovered, never resumed or refunded.
#[cfg(target_os = "linux")]
mod execution;
#[cfg(target_os = "linux")]
mod spec;
#[cfg(target_os = "linux")]
pub(in crate::agent_tasks::native::patch) use execution::{RetainedCheck, with_recovered_check};
#[cfg(target_os = "linux")]
pub(in crate::agent_tasks::native) use execution::{check, recover_check};

#[cfg(not(target_os = "linux"))]
use super::{
    Clock, EffectJournalPosition, NodeRequestContext, OneNode, Options, OriginalRequest, Path,
    Report,
};

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
pub(in crate::agent_tasks::native) fn check(
    _node: &OneNode,
    _request: &NodeRequestContext,
    _clock: &Clock,
    _options: &Options,
    _original: &OriginalRequest,
    _input: [u8; 32],
    _tail: EffectJournalPosition,
    _spec: &Path,
    _expected_spec: [u8; 32],
    _approval: [u8; 32],
    _report: &mut Report,
) -> Result<(), String> {
    Err("native task workflow checks require the supported Linux trusted-local runner".into())
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
pub(in crate::agent_tasks::native) fn recover_check(
    _node: &OneNode,
    _request: &NodeRequestContext,
    _clock: &Clock,
    _options: &Options,
    _original: &OriginalRequest,
    _input: [u8; 32],
    _tail: EffectJournalPosition,
    _spec: &Path,
    _expected_spec: [u8; 32],
    _approval: [u8; 32],
    _expected_receipt: [u8; 32],
    _report: &mut Report,
) -> Result<(), String> {
    Err("native task workflow check recovery requires the supported Linux profile".into())
}
