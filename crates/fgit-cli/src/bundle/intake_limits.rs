//! The words for a size limit that ended the reading of a bundle.
//!
//! The pack reader names its limits as fields of a Rust type. A user can only
//! change the options of the command, so every message names one of them
//! (frankengit-j0cs5). Import, fetch, sync-import and the file-backed verify
//! share these options.

use fgit_node::StreamBundleImportRefusal;
use fgit_node::source_retrieval::integrity::bundle_verify::{
    BundleRecoveryError, BundleVerifyError, BundleVerifyLimits,
};
use fgit_node::source_retrieval::integrity::{
    GraphRefusal, MAX_GRAPH_EDGES, MAX_HISTORY_COMMAND_TIME,
};
use fgit_pack::{PackError, PackLimits};

const MIB: usize = 1024 * 1024;

/// The largest value, in MiB, of every size option of a file-backed bundle
/// command. An import cannot take more, so an export does not offer more.
pub(super) const MAX_MIB: u64 = fgit_node::MAX_IMPORT_EXPANDED_BYTES / (1024 * 1024);

/// The largest value of `--timeout-secs` for the same commands.
pub(super) const MAX_SECONDS: u64 = MAX_HISTORY_COMMAND_TIME.as_secs();

/// The error text of an import. Anything but a limit keeps its own text.
pub(super) fn import_text(
    error: &StreamBundleImportRefusal,
    limits: &BundleVerifyLimits,
) -> String {
    match error {
        StreamBundleImportRefusal::Verification(error) => verify_text(error, limits),
        _ => error.to_string(),
    }
}

/// The error text of a file-backed verification.
pub(super) fn verify_text(error: &BundleVerifyError, limits: &BundleVerifyLimits) -> String {
    let pack = match error {
        BundleVerifyError::Pack(pack) => pack,
        BundleVerifyError::Graph(GraphRefusal::Limit(name)) if name.ends_with("edges") => {
            return format!("bundle_graph: {}", links_text(limits.graph.max_edges));
        }
        BundleVerifyError::Graph(GraphRefusal::Limit(name)) => {
            return existing_text(name).map_or_else(
                || error.to_string(),
                |words| {
                    format!("bundle_graph: the existing history that the bundle builds on {words}")
                },
            );
        }
        _ => return error.to_string(),
    };
    let words = match pack {
        // The refusal does not say what kind of object it was. A file is meant
        // whenever its limit is the one that refused: with equal limits a tree,
        // commit or tag of that size is the far less likely reading.
        PackError::ObjectSizeLimit { actual, limit }
            if *limit == limits.max_streamed_blob_bytes =>
        {
            format!(
                "a file of {actual} bytes is larger than the {} MiB that --max-blob-mib allows; it needs --max-blob-mib {}",
                limit / MIB,
                actual.div_ceil(MIB),
            )
        }
        // Only an import has this option, and it can only lower the limit.
        PackError::ObjectSizeLimit { actual, limit }
            if *limit < PackLimits::default().max_object_bytes =>
        {
            format!(
                "a tree, commit, tag or delta of {actual} bytes is larger than the {} MiB that --max-object-mib allows",
                limit / MIB,
            )
        }
        PackError::ObjectSizeLimit { actual, limit } => format!(
            "a tree, commit, tag or delta of {actual} bytes is larger than {} MiB, the most that fg accepts for one",
            limit / MIB,
        ),
        PackError::TotalExpandedLimit { actual, limit } => format!(
            "the objects need at least {actual} bytes, more than the {} MiB that --max-expanded-mib allows",
            limit / MIB,
        ),
        PackError::InputLimit { limit, .. } => format!(
            "the bundle is larger than the {} MiB that --max-input-mib allows",
            limit / MIB,
        ),
        PackError::EntryCountLimit { actual, limit } => format!(
            "the bundle has {actual} objects, more than the {limit} that --max-objects allows"
        ),
        PackError::DeltaWorkLimit { limit, .. } => format!(
            "rebuilding the objects from their differences needs more than {limit} bytes of copying; a larger --max-expanded-mib allows more"
        ),
        error => match error.inflate_work_limit() {
            Some(limit) => format!(
                "one object needs more than {limit} decompression steps; a larger --max-blob-mib allows more for a file"
            ),
            None => return pack_text(error),
        },
    };
    format!("bundle_pack: {words}")
}

/// The error text of a file-backed recovery, which verifies the bundle first.
pub(super) fn recovery_text(error: &BundleRecoveryError, limits: &BundleVerifyLimits) -> String {
    match error {
        BundleRecoveryError::Verification(error) => verify_text(error, limits),
        _ => error.to_string(),
    }
}

/// The limits for reading the history that is in the repository already. Only
/// sync-import and an incremental fetch read it.
fn existing_text(limit: &str) -> Option<&'static str> {
    Some(match limit {
        "original read bytes" => "has more content than --max-original-mib allows",
        "original blob bytes" => "has a file larger than --max-blob-mib allows",
        "original objects" => "has more objects than --max-objects allows",
        _ => return None,
    })
}

/// Only an import has an option for the links, and it can only lower the limit.
fn links_text(limit: usize) -> String {
    let ceiling = if limit < MAX_GRAPH_EDGES {
        "the limit that --max-edges sets"
    } else {
        "the most that fg follows"
    };
    format!(
        "there are more than {limit} links between the objects (tree entries, parents and tag targets), {ceiling}"
    )
}

/// The help of a history command must state the link and time limits in force.
#[cfg(test)]
pub(super) fn names_the_limits_in_force(help: &str) {
    assert!(help.contains(&MAX_GRAPH_EDGES.to_string()), "{help}");
    assert!(help.contains(&format!("1..{MAX_SECONDS}")), "{help}");
}

fn pack_text(error: &PackError) -> String {
    format!("bundle_pack: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_help_of_every_file_backed_command_names_the_ceiling_in_force() {
        for (help, times) in [
            (super::super::stream_import::USAGE, 2),
            (super::super::stream_export::USAGE, 2),
            (super::super::verify::USAGE, 4),
            (super::super::recover::USAGE, 3),
        ] {
            assert_eq!(help.matches(&MAX_MIB.to_string()).count(), times, "{help}");
        }
    }

    #[test]
    fn too_many_links_name_the_option_only_when_it_can_help() {
        let refusal = |name| BundleVerifyError::Graph(GraphRefusal::Limit(name));
        let mut limits = BundleVerifyLimits::default();
        for name in [
            "edges",
            "selected graph edges",
            "original discovery edges",
            "original closure edges",
        ] {
            let text = verify_text(&refusal(name), &limits);
            assert_eq!(
                text,
                "bundle_graph: there are more than 134217728 links between the objects (tree entries, parents and tag targets), the most that fg follows"
            );
        }
        limits.graph.max_edges = 7;
        let text = import_text(
            &StreamBundleImportRefusal::Verification(refusal("edges")),
            &limits,
        );
        assert!(text.contains("more than 7 links"), "{text}");
        assert!(text.ends_with("the limit that --max-edges sets"), "{text}");
        for (name, words) in [
            (
                "original read bytes",
                "has more content than --max-original-mib allows",
            ),
            (
                "original blob bytes",
                "has a file larger than --max-blob-mib allows",
            ),
            (
                "original objects",
                "has more objects than --max-objects allows",
            ),
        ] {
            assert_eq!(
                import_text(
                    &StreamBundleImportRefusal::Verification(refusal(name)),
                    &limits
                ),
                format!("bundle_graph: the existing history that the bundle builds on {words}")
            );
        }
        for other in ["objects", "payload bytes", "original metadata bytes"] {
            assert_eq!(
                verify_text(&refusal(other), &limits),
                refusal(other).to_string()
            );
        }
    }

    #[test]
    fn the_help_of_every_history_command_names_the_link_and_time_limits_in_force() {
        for help in [
            super::super::stream_import::USAGE,
            super::super::stream_export::USAGE,
            super::super::verify::USAGE,
            super::super::recover::USAGE,
        ] {
            names_the_limits_in_force(help);
        }
    }

    /// Every row: the refusal, and the end of its text.
    #[test]
    fn a_reached_limit_names_the_option_of_this_command_and_damage_keeps_its_text() {
        let mut limits = BundleVerifyLimits::default();
        limits.max_streamed_blob_bytes = 64 * MIB;
        let steps = |resource| {
            PackError::Inflate(fgit_pack::InflateRefusal::ResourceLimit {
                resource,
                limit: 1_000,
                observed: 1_001,
            })
        };
        let rows = [
            (
                PackError::ObjectSizeLimit {
                    actual: 90 * MIB + 1,
                    limit: 64 * MIB,
                },
                "a file of 94371841 bytes is larger than the 64 MiB that --max-blob-mib allows; it needs --max-blob-mib 91",
            ),
            (
                PackError::ObjectSizeLimit {
                    actual: 40 * MIB,
                    limit: 32 * MIB,
                },
                "a tree, commit, tag or delta of 41943040 bytes is larger than 32 MiB, the most that fg accepts for one",
            ),
            (
                PackError::ObjectSizeLimit {
                    actual: 2 * MIB,
                    limit: MIB,
                },
                "a tree, commit, tag or delta of 2097152 bytes is larger than the 1 MiB that --max-object-mib allows",
            ),
            (
                PackError::TotalExpandedLimit {
                    actual: 129 * MIB,
                    limit: 128 * MIB,
                },
                "the objects need at least 135266304 bytes, more than the 128 MiB that --max-expanded-mib allows",
            ),
            (
                PackError::InputLimit {
                    actual: 128 * MIB + 1,
                    limit: 128 * MIB,
                },
                "the bundle is larger than the 128 MiB that --max-input-mib allows",
            ),
            (
                PackError::EntryCountLimit {
                    actual: 100_001,
                    limit: 100_000,
                },
                "the bundle has 100001 objects, more than the 100000 that --max-objects allows",
            ),
            (
                steps(fgit_pack::InflateResource::WorkUnits),
                "one object needs more than 1000 decompression steps; a larger --max-blob-mib allows more for a file",
            ),
            (
                PackError::DeltaWorkLimit {
                    attempted: 1_001,
                    limit: 1_000,
                },
                "rebuilding the objects from their differences needs more than 1000 bytes of copying; a larger --max-expanded-mib allows more",
            ),
        ];
        for (error, expected) in rows {
            let refusal = StreamBundleImportRefusal::Verification(BundleVerifyError::Pack(error));
            assert_eq!(
                import_text(&refusal, &limits),
                format!("bundle_pack: {expected}")
            );
            let StreamBundleImportRefusal::Verification(error) = refusal else {
                unreachable!()
            };
            assert_eq!(
                recovery_text(&BundleRecoveryError::Verification(error), &limits),
                format!("bundle_pack: {expected}")
            );
        }
        let own = BundleRecoveryError::HeadNotAdvertised;
        assert_eq!(recovery_text(&own, &limits), own.to_string());
        for other in [
            BundleVerifyError::Pack(PackError::TrailerChecksumMismatch),
            BundleVerifyError::Pack(steps(fgit_pack::InflateResource::OutputBytes)),
            BundleVerifyError::Stopped,
        ] {
            let own = other.to_string();
            assert_eq!(verify_text(&other, &limits), own);
        }
    }
}
