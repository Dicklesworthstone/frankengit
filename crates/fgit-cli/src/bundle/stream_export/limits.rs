//! The words for a limit that ended a streaming export.
//!
//! The refusals come from three layers: object selection, the graph walk that
//! uploads share, and the encoder. Each names its limit in its own terms, and
//! the shared walk even advises an option of `fg serve`. A user of this command
//! can only change this command's options, so every message names one of them
//! with the value that was too small.

use fgit_node::{
    NodePackMaterializationRefusal, NodeWorkspaceRefusal, StreamBundleExportQuery,
    StreamBundleExportRefusal,
};
use fgit_pack::full_bundle::FullBundleError;
use fgit_pack::full_bundle::stream::{StreamFullBundleError, StreamFullBundleLimits};
use fgit_pack::{PackError, PackWriteError};
use fgit_types::RefusalCode;

use super::MIB;

/// The error text for the user. Anything but a limit keeps its own text.
pub(super) fn refusal_text(
    error: &StreamBundleExportRefusal,
    query: &StreamBundleExportQuery,
) -> String {
    let limits = &query.limits;
    let reached = match error {
        StreamBundleExportRefusal::Stream(StreamFullBundleError::Bundle(error)) => {
            of_bundle(error, limits)
        }
        StreamBundleExportRefusal::Source(error) => match error.as_ref() {
            NodeWorkspaceRefusal::FullBundle(error) => of_bundle(error, limits),
            NodeWorkspaceRefusal::BundleGraph(error) => of_graph(error, limits),
            _ => None,
        },
        _ => None,
    };
    reached.unwrap_or_else(|| error.to_string())
}

fn mebibytes(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX) / MIB
}

fn of_graph(
    error: &NodePackMaterializationRefusal,
    limits: &StreamFullBundleLimits,
) -> Option<String> {
    match error {
        NodePackMaterializationRefusal::Pack(error) => of_write(error, limits),
        NodePackMaterializationRefusal::BufferedObjectLimit { actual, .. } => {
            Some(large_metadata(*actual, limits))
        }
        // This walk has one code for all of its limits.
        NodePackMaterializationRefusal::DisclosureGraph(RefusalCode::ResourceBudgetExceeded) => {
            Some(format!(
                "reading the history needs more than one of these limits allows: --max-objects ({}), --max-edges ({}, at most 4000000 count in sync-export), --max-expanded-mib ({}), --max-object-mib ({})",
                limits.pack.max_entries,
                limits.max_graph_edges,
                mebibytes(limits.pack.max_total_expanded_bytes),
                mebibytes(limits.pack.max_object_bytes),
            ))
        }
        _ => None,
    }
}

fn of_bundle(error: &FullBundleError, limits: &StreamFullBundleLimits) -> Option<String> {
    match error {
        FullBundleError::Pack(error) => of_pack(error, limits),
        FullBundleError::Write(error) => of_write(error, limits),
        FullBundleError::CompressionWork {
            limit,
            objects,
            bytes,
        } => Some(format!(
            "compression needs more than the {limit} work units that --max-compression-work allows; {objects} objects with {bytes} bytes were done. Without this option the allowance follows --max-expanded-mib"
        )),
        FullBundleError::Limit("bundle bytes" | "pack bytes") => Some(large_output(limits)),
        FullBundleError::Limit("references" | "visible references") => Some(format!(
            "the repository shows more refs than the {} that --max-refs allows; HEAD counts as one",
            limits.envelope.max_references,
        )),
        FullBundleError::Limit("objects") => Some(many_objects(limits)),
        FullBundleError::Limit("graph edges") => Some(many_edges(limits)),
        _ => None,
    }
}

fn of_write(error: &PackWriteError, limits: &StreamFullBundleLimits) -> Option<String> {
    match error {
        PackWriteError::Pack(error) => of_pack(error, limits),
        PackWriteError::OutputLimit { .. } => Some(large_output(limits)),
        _ => None,
    }
}

fn of_pack(error: &PackError, limits: &StreamFullBundleLimits) -> Option<String> {
    match error {
        PackError::TotalExpandedLimit { actual, .. } => Some(format!(
            "the objects need at least {actual} bytes, more than the {} MiB that --max-expanded-mib allows",
            mebibytes(limits.pack.max_total_expanded_bytes),
        )),
        // The refusal does not say what kind of object it was. A file is meant
        // whenever its limit is the one that refused: with equal limits a tree,
        // commit or tag of that size is the far less likely reading.
        PackError::ObjectSizeLimit { actual, limit }
            if *limit == limits.max_streamed_blob_bytes =>
        {
            Some(format!(
                "a file of {actual} bytes is larger than the {} MiB that --max-blob-mib allows",
                mebibytes(limits.max_streamed_blob_bytes),
            ))
        }
        PackError::ObjectSizeLimit { actual, .. } => Some(large_metadata(*actual, limits)),
        PackError::EntryCountLimit { limit, .. } => {
            let limit = usize::try_from(*limit).unwrap_or(usize::MAX);
            let objects = usize::try_from(limits.pack.max_entries).unwrap_or(usize::MAX);
            match (limit == objects, limit == limits.max_graph_edges) {
                (true, false) => Some(many_objects(limits)),
                (false, true) => Some(many_edges(limits)),
                (true, true) => Some(format!(
                    "the export needs more objects, or more links between them, than the {limit} that --max-objects and --max-edges each allow"
                )),
                (false, false) => None,
            }
        }
        _ => None,
    }
}

fn large_metadata(actual: usize, limits: &StreamFullBundleLimits) -> String {
    format!(
        "a tree, commit or tag of {actual} bytes is larger than the {} MiB that --max-object-mib allows",
        mebibytes(limits.pack.max_object_bytes),
    )
}

fn large_output(limits: &StreamFullBundleLimits) -> String {
    format!(
        "the bundle would be larger than the {} MiB that --max-output-mib allows",
        mebibytes(limits.envelope.max_bundle_bytes),
    )
}

fn many_objects(limits: &StreamFullBundleLimits) -> String {
    format!(
        "the export needs more than the {} objects that --max-objects allows",
        limits.pack.max_entries,
    )
}

fn many_edges(limits: &StreamFullBundleLimits) -> String {
    format!(
        "the export needs more than the {} links between objects that --max-edges allows",
        limits.max_graph_edges,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(error: StreamBundleExportRefusal) -> String {
        let mut query = StreamBundleExportQuery::default();
        query.limits.pack.max_total_expanded_bytes = 5 << 20;
        query.limits.pack.max_object_bytes = 6 << 20;
        query.limits.max_streamed_blob_bytes = 7 << 20;
        query.limits.envelope.max_bundle_bytes = 8 << 20;
        query.limits.pack.max_entries = 9;
        query.limits.max_graph_edges = 10;
        query.limits.envelope.max_references = 11;
        refusal_text(&error, &query)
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
    fn every_limit_names_its_own_option_and_value_and_no_server_option() {
        let count = |limit| PackError::EntryCountLimit { actual: 12, limit };
        let size = |limit| PackError::ObjectSizeLimit {
            actual: 99 << 20,
            limit,
        };
        let total = || PackError::TotalExpandedLimit {
            actual: 5_242_881,
            limit: 5 << 20,
        };
        for (error, option, value) in [
            (walk(total()), "--max-expanded-mib", "5 MiB"),
            (stream(total()), "--max-expanded-mib", "5 MiB"),
            (selection(total().into()), "--max-expanded-mib", "5242881"),
            (walk(size(6 << 20)), "--max-object-mib", "6 MiB"),
            (walk(size(7 << 20)), "--max-blob-mib", "7 MiB"),
            (walk(count(9)), "--max-objects", "9 objects"),
            (walk(count(10)), "--max-edges", "10 links"),
            (
                stream(FullBundleError::Limit("bundle bytes")),
                "--max-output-mib",
                "8 MiB",
            ),
            (
                stream(PackWriteError::OutputLimit {
                    attempted: 9,
                    limit: 8,
                }),
                "--max-output-mib",
                "8 MiB",
            ),
            (
                selection(FullBundleError::Limit("references")),
                "--max-refs",
                "the 11 that",
            ),
            (
                selection(FullBundleError::Limit("visible references")),
                "--max-refs",
                "the 11 that",
            ),
            (
                stream(FullBundleError::CompressionWork {
                    limit: 1000,
                    objects: 3,
                    bytes: 512,
                }),
                "--max-compression-work",
                "1000 work units",
            ),
        ] {
            let said = text(error);
            assert!(said.contains(option), "{option}: {said}");
            assert!(said.contains(value), "{value}: {said}");
            assert!(!said.contains("fg serve"), "{said}");
            assert!(!said.contains('{'), "{said}");
        }
    }

    #[test]
    fn a_shared_code_names_every_limit_that_it_can_mean() {
        let said = text(
            NodeWorkspaceRefusal::BundleGraph(Box::new(
                NodePackMaterializationRefusal::DisclosureGraph(
                    RefusalCode::ResourceBudgetExceeded,
                ),
            ))
            .into(),
        );
        for part in [
            "--max-objects (9)",
            "--max-edges (10",
            "--max-expanded-mib (5)",
            "--max-object-mib (6)",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        let mut query = StreamBundleExportQuery::default();
        query.limits.pack.max_entries = 4;
        query.limits.max_graph_edges = 4;
        let both = refusal_text(
            &walk(PackError::EntryCountLimit {
                actual: 5,
                limit: 4,
            }),
            &query,
        );
        assert!(both.contains("--max-objects") && both.contains("--max-edges"));
    }

    #[test]
    fn a_refusal_that_is_not_a_limit_keeps_its_text() {
        for error in [
            StreamBundleExportRefusal::Deadline,
            StreamBundleExportRefusal::ExpectedHead,
            NodeWorkspaceRefusal::RefUnavailable.into(),
            stream(FullBundleError::FormatMismatch),
            walk(PackError::TrailerChecksumMismatch),
        ] {
            let own = error.to_string();
            assert_eq!(text(error), own);
        }
    }
}
