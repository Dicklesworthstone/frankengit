//! The limits of the Git part, and which one of them ended an export.
//!
//! `fg bundle export` starts from limits for one bundle. An account export has
//! to take every repository of an account, so each limit that can refuse is a
//! value of [`AccountExportBounds`] here, with its own default. A refusal can
//! then name the bound that was too small instead of an encoder detail.

use std::time::Duration;

use fgit_pack::full_bundle::FullBundleError;
use fgit_pack::full_bundle::stream::StreamFullBundleError;
use fgit_pack::{PackError, PackWriteError};
use fgit_types::MAX_REF_NAME_LEN;

use super::{AccountExportBounds, ExportBoundKind};
use crate::{
    NodePackMaterializationRefusal, NodeWorkspaceRefusal, StreamBundleExportQuery,
    StreamBundleExportRefusal,
};

/// Export and import of one bundle accept no longer time than this.
pub(super) const LONGEST_STREAM: Duration =
    crate::source_retrieval::integrity::MAX_HISTORY_COMMAND_TIME;
/// Object ID, separators and the longest ref name.
const LONGEST_HEADER_RECORD: usize = MAX_REF_NAME_LEN + 66;

/// A bound, its value, and an amount that was over it.
pub(super) type Reached = (ExportBoundKind, u64, u64);

pub(super) fn size(bytes: u64) -> usize {
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

pub(super) fn count(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Room for a header with this many refs and HEAD, however long their names are.
pub(super) fn header_bytes(refs: u64) -> usize {
    size(refs)
        .saturating_add(1)
        .saturating_mul(LONGEST_HEADER_RECORD)
        .saturating_add(1024)
}

/// The stream limits for one repository. What has no bound of its own follows
/// one that has: a file and the compression work follow the content, the bundle
/// header follows the refs. None of those can refuse first.
pub(super) fn query(bounds: &AccountExportBounds, allowed: Duration) -> StreamBundleExportQuery {
    let mut query = StreamBundleExportQuery::default();
    let limits = &mut query.limits;
    let bundle = size(bounds.max_git_bundle_bytes);
    // The export's own writer refuses a bundle over a smaller bound.
    limits.pack.max_input_bytes = limits.pack.max_input_bytes.max(bundle);
    limits.envelope.max_bundle_bytes = limits.envelope.max_bundle_bytes.max(bundle);
    limits.pack.max_total_expanded_bytes = size(bounds.max_git_content_bytes);
    limits.max_streamed_blob_bytes = size(bounds.max_git_content_bytes);
    limits.pack.max_entries = count(bounds.max_git_objects);
    limits.pack.max_index_entries = size(bounds.max_git_objects);
    limits.max_graph_edges = size(bounds.max_git_links);
    limits.envelope.max_references = size(bounds.max_git_refs);
    limits.envelope.max_header_bytes = header_bytes(bounds.max_git_refs);
    limits.max_compression_work = limits.ample_compression_work();
    query.timeout = allowed.min(LONGEST_STREAM);
    query
}

/// The bound that ended the export. `None` for every other refusal, and for a
/// limit of the node itself that no bound of the export can move.
pub(super) fn reached(
    error: &StreamBundleExportRefusal,
    bounds: &AccountExportBounds,
) -> Option<Reached> {
    match error {
        StreamBundleExportRefusal::Stream(StreamFullBundleError::Bundle(error)) => {
            of_bundle(error, bounds)
        }
        StreamBundleExportRefusal::Source(error) => match error.as_ref() {
            NodeWorkspaceRefusal::FullBundle(error) => of_bundle(error, bounds),
            NodeWorkspaceRefusal::BundleGraph(error) => match error.as_ref() {
                NodePackMaterializationRefusal::Pack(error) => of_write(error, bounds),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

fn over(bound: ExportBoundKind, limit: u64) -> Option<Reached> {
    Some((bound, limit, limit.saturating_add(1)))
}

fn of_bundle(error: &FullBundleError, bounds: &AccountExportBounds) -> Option<Reached> {
    match error {
        FullBundleError::Pack(error) => of_pack(error, bounds),
        FullBundleError::Write(error) => of_write(error, bounds),
        // The header has room for every ref that `max_git_refs` admits, so only
        // the size of the whole bundle can cut it off.
        FullBundleError::Limit("bundle bytes" | "pack bytes" | "header bytes") => over(
            ExportBoundKind::MaxGitBundleBytes,
            bounds.max_git_bundle_bytes,
        ),
        FullBundleError::Limit("references") => {
            over(ExportBoundKind::MaxGitRefs, bounds.max_git_refs)
        }
        FullBundleError::Limit("objects") => {
            over(ExportBoundKind::MaxGitObjects, bounds.max_git_objects)
        }
        FullBundleError::Limit("graph edges") => {
            over(ExportBoundKind::MaxGitLinks, bounds.max_git_links)
        }
        _ => None,
    }
}

fn of_write(error: &PackWriteError, bounds: &AccountExportBounds) -> Option<Reached> {
    match error {
        PackWriteError::Pack(error) => of_pack(error, bounds),
        PackWriteError::OutputLimit { .. } => over(
            ExportBoundKind::MaxGitBundleBytes,
            bounds.max_git_bundle_bytes,
        ),
        _ => None,
    }
}

fn of_pack(error: &PackError, bounds: &AccountExportBounds) -> Option<Reached> {
    match error {
        PackError::TotalExpandedLimit { actual, .. } => Some((
            ExportBoundKind::MaxGitContentBytes,
            bounds.max_git_content_bytes,
            *actual as u64,
        )),
        // One file alone is larger than the content of the whole repository may
        // be. A smaller limit is the node's own, for trees, commits and tags.
        PackError::ObjectSizeLimit { actual, limit }
            if *limit == size(bounds.max_git_content_bytes) =>
        {
            Some((
                ExportBoundKind::MaxGitContentBytes,
                bounds.max_git_content_bytes,
                *actual as u64,
            ))
        }
        // The graph walk has one refusal for both counts and gives the limit.
        // With equal limits it means the links: a repository has at least as
        // many of them as objects, apart from its branch and tag tips.
        PackError::EntryCountLimit { limit, .. } if *limit == count(bounds.max_git_links) => {
            over(ExportBoundKind::MaxGitLinks, bounds.max_git_links)
        }
        PackError::EntryCountLimit { limit, .. } if *limit == count(bounds.max_git_objects) => {
            over(ExportBoundKind::MaxGitObjects, bounds.max_git_objects)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bounds() -> AccountExportBounds {
        AccountExportBounds {
            max_git_bundle_bytes: 5 << 30,
            max_git_content_bytes: 6 << 30,
            max_git_objects: 7,
            max_git_links: 8,
            max_git_refs: 9,
            ..AccountExportBounds::default()
        }
    }

    fn stream(error: impl Into<StreamFullBundleError>) -> StreamBundleExportRefusal {
        StreamBundleExportRefusal::Stream(error.into())
    }

    fn selection(error: FullBundleError) -> StreamBundleExportRefusal {
        NodeWorkspaceRefusal::FullBundle(Box::new(error)).into()
    }

    fn walk(error: PackError) -> StreamBundleExportRefusal {
        NodeWorkspaceRefusal::BundleGraph(Box::new(NodePackMaterializationRefusal::Pack(Box::new(
            PackWriteError::Pack(error),
        ))))
        .into()
    }

    #[test]
    fn every_bound_reaches_the_stream_limit_and_no_hidden_limit_is_smaller() {
        let bounds = bounds();
        let query = query(&bounds, Duration::from_secs(120));
        let limits = &query.limits;
        assert_eq!(limits.pack.max_input_bytes, 5 << 30);
        assert_eq!(limits.envelope.max_bundle_bytes, 5 << 30);
        assert_eq!(limits.pack.max_total_expanded_bytes, 6 << 30);
        assert_eq!(limits.max_streamed_blob_bytes, 6 << 30);
        assert_eq!(limits.pack.max_entries, 7);
        assert_eq!(limits.pack.max_index_entries, 7);
        assert_eq!(limits.max_graph_edges, 8);
        assert_eq!(limits.envelope.max_references, 9);
        assert_eq!(limits.max_compression_work, limits.ample_compression_work());
        assert_eq!(query.timeout, Duration::from_secs(120));

        let many = AccountExportBounds {
            max_git_refs: 100_000,
            ..AccountExportBounds::default()
        };
        let header = super::query(&many, Duration::from_secs(1))
            .limits
            .envelope
            .max_header_bytes;
        assert!(header >= 100_000 * (64 + 1 + MAX_REF_NAME_LEN + 1));
        assert_eq!(
            super::query(&many, LONGEST_STREAM + Duration::from_secs(1)).timeout,
            LONGEST_STREAM
        );
    }

    #[test]
    fn a_reached_limit_names_its_bound_with_the_value_that_the_caller_set() {
        use ExportBoundKind::{
            MaxGitBundleBytes, MaxGitContentBytes, MaxGitLinks, MaxGitObjects, MaxGitRefs,
        };
        let bounds = bounds();
        let total = || PackError::TotalExpandedLimit {
            actual: (6 << 30) + 5,
            limit: 6 << 30,
        };
        let entries = |limit| PackError::EntryCountLimit { actual: 99, limit };
        for (error, bound) in [
            (walk(total()), MaxGitContentBytes),
            (stream(total()), MaxGitContentBytes),
            (
                walk(PackError::ObjectSizeLimit {
                    actual: 7 << 30,
                    limit: 6 << 30,
                }),
                MaxGitContentBytes,
            ),
            (walk(entries(7)), MaxGitObjects),
            (walk(entries(8)), MaxGitLinks),
            (stream(FullBundleError::Limit("objects")), MaxGitObjects),
            (stream(FullBundleError::Limit("graph edges")), MaxGitLinks),
            (selection(FullBundleError::Limit("references")), MaxGitRefs),
            (
                stream(FullBundleError::Limit("bundle bytes")),
                MaxGitBundleBytes,
            ),
            (
                stream(PackWriteError::OutputLimit {
                    attempted: 9,
                    limit: 8,
                }),
                MaxGitBundleBytes,
            ),
        ] {
            let (named, limit, observed) = reached(&error, &bounds).expect("a bound");
            assert_eq!(named, bound, "{error}");
            assert_eq!(Some(limit), bounds.value_of(bound), "{error}");
            assert!(observed > limit, "{error}");
        }
    }

    #[test]
    fn a_limit_of_the_node_and_other_refusals_name_no_bound() {
        let bounds = bounds();
        for error in [
            walk(PackError::ObjectSizeLimit {
                actual: 33 << 20,
                limit: 32 << 20,
            }),
            walk(PackError::TrailerChecksumMismatch),
            walk(PackError::EntryCountLimit {
                actual: 99,
                limit: 77,
            }),
            stream(FullBundleError::FormatMismatch),
            StreamBundleExportRefusal::Deadline,
            NodeWorkspaceRefusal::RefUnavailable.into(),
        ] {
            assert_eq!(reached(&error, &bounds), None, "{error}");
        }
    }
}
