//! Literal commit-message search over a verified, selected commit DAG.
//!
//! Matching is case-sensitive and byte-exact, after the native header/message
//! separator. It does not search author, committer or signature headers, decode
//! an encoding header, normalize Unicode, or interpret regular expressions.
//! The complete DAG and every examined commit body consume the existing
//! traversal and metadata bounds, including nonmatches and skipped matches.

mod matcher;
#[cfg(test)]
mod tests;

use super::{HistoryError, HistoryPage, HistorySource, LogOptions, graph, record};
use fgit_types::{GitHashAlgorithm, GitOid};
pub(super) use matcher::Matcher;

/// Maximum literal query size. The linear matcher uses at most this many
/// `usize` entries of temporary prefix state; it retains no message index.
pub const MAX_MESSAGE_CONTAINS_BYTES: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageLogOptions {
    pub message_contains: Vec<u8>,
    pub log: LogOptions,
}
impl MessageLogOptions {
    pub fn validate(&self) -> Result<(), HistoryError> {
        self.log.validate()?;
        validate_needle(&self.message_contains)
    }
}

pub(super) const fn validate_needle(needle: &[u8]) -> Result<(), HistoryError> {
    if needle.is_empty() || needle.len() > MAX_MESSAGE_CONTAINS_BYTES {
        return Err(HistoryError::InvalidOptions);
    }
    Ok(())
}

/// Check a bounded native body with the same predicate used by the reader.
/// Adapters use this to reject an inconsistent filtered response. The body
/// must independently be authenticated to its native ID by its object owner.
/// Git-compatible commits without a separator have an empty message.
pub fn message_contains(body: &[u8], needle: &[u8]) -> Result<bool, HistoryError> {
    validate_needle(needle)?;
    if body.len() > 64 * 1024 {
        return Err(HistoryError::Budget("commit metadata"));
    }
    Matcher::new(needle)
        .ok_or(HistoryError::InvalidOptions)?
        .contains(body, || Ok(()))
}

/// Filter BEFORE offset/limit in the full DAG's child-before-parent order.
/// `total_commits` counts matches; `tip` remains the selected visible ref tip.
/// Original parents are never rewritten. No matches is a complete empty page.
/// Missing/corrupt required objects, cancellation and exhausted bounds refuse
/// the entire query, even if an earlier matching page was already found.
/// The host must authorize the ref and pin continuations to its exact head;
/// callers must retain the same query and bounds for every continuation.
pub fn message_history(
    source: &impl HistorySource,
    format: GitHashAlgorithm,
    tip: GitOid,
    options: &MessageLogOptions,
) -> Result<HistoryPage, HistoryError> {
    options.validate()?;
    let log = options.log;
    let graph = graph(source, format, tip, log.limits)?;
    let matcher = Matcher::new(&options.message_contains).ok_or(HistoryError::InvalidOptions)?;
    let mut metadata_bytes = 0;
    let mut total_commits = 0;
    let mut commits = Vec::with_capacity(log.limit);
    for id in &graph.order {
        let commit = record(
            source,
            &graph,
            *id,
            &mut metadata_bytes,
            log.limits.max_metadata_bytes,
        )?;
        if matcher.contains(&commit.body, || {
            source.checkpoint().map_err(HistoryError::Source)
        })? {
            if total_commits >= log.after && commits.len() < log.limit {
                commits.push(commit);
            }
            total_commits += 1;
        }
    }
    if log.after > total_commits {
        return Err(HistoryError::LineRange);
    }
    let end = log.after + commits.len();
    source.checkpoint()?;
    Ok(HistoryPage {
        tip,
        total_commits,
        after: log.after,
        next_after: (end < total_commits).then_some(end),
        commits,
    })
}
