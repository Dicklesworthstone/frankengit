#![forbid(unsafe_code)]
//! Sizes of the selected objects, so that a refusal can say what is enough.
//!
//! The numbers come from stored envelopes; nothing here verifies a payload.
//! The names of a command's options come from that command.

use std::collections::BTreeSet;
use std::fmt;

use crate::OneNode;
use fgit_object_fabric::ObjectKind;
use fgit_types::GitOid;

/// A selected object with a larger payload than the limit in force.
///
/// The limit belongs to the reader and says nothing about the health of the
/// object, which has not been read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectOverLimit {
    pub oid: GitOid,
    pub payload_bytes: u64,
    pub maximum: u64,
}
impl fmt::Display for ObjectOverLimit {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "object {} has {} bytes; the limit is {}",
            self.oid, self.payload_bytes, self.maximum
        )
    }
}

/// The limits that a complete read of one selection needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelectionSizes {
    pub largest_blob: u64,
    /// The largest commit, tree or tag.
    pub largest_metadata: u64,
    pub payload_bytes: u64,
}

/// One size option of a command, and the value that the refused read needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizeOption {
    pub flag: &'static str,
    /// The value in force, given or by default.
    pub set: u64,
    /// The largest value that the command accepts.
    pub most: u64,
    pub needed: u64,
}

/// The options with which the same command gets past its size limits. Options
/// that already allow enough are left out. When an option cannot be raised far
/// enough, the text says so instead of naming a command that would fail again.
#[must_use]
pub fn sufficient_options(options: &[SizeOption]) -> String {
    let raised = || options.iter().filter(|option| option.needed > option.set);
    if let Some(option) = raised().find(|option| option.needed > option.most) {
        return format!(
            "{} would have to be {}, but at most {} is accepted",
            option.flag, option.needed, option.most
        );
    }
    raised().fold("run again with".to_owned(), |text, option| {
        format!("{text} {} {}", option.flag, option.needed)
    })
}

impl OneNode {
    /// Read the declared size of every selected object.
    ///
    /// None means that no complete answer exists: an envelope could not be
    /// read, or `live` ended the walk. A caller then names only what it knows.
    pub(crate) fn selection_sizes(
        &self,
        objects: &BTreeSet<GitOid>,
        live: &mut impl FnMut() -> bool,
    ) -> Option<SelectionSizes> {
        let mut sizes = SelectionSizes::default();
        for &oid in objects {
            if !live() {
                return None;
            }
            let header = self.git_object_header(oid).ok()?;
            let largest = if header.kind == ObjectKind::Blob {
                &mut sizes.largest_blob
            } else {
                &mut sizes.largest_metadata
            };
            *largest = header.payload_length.max(*largest);
            sizes.payload_bytes = sizes.payload_bytes.checked_add(header.payload_length)?;
        }
        Some(sizes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_types::GitHashAlgorithm;

    const BLOB: SizeOption = SizeOption {
        flag: "--max-blob-bytes",
        set: 32,
        most: 1_000,
        needed: 50,
    };
    const TOTAL: SizeOption = SizeOption {
        flag: "--max-bytes",
        set: 64,
        most: 2_000,
        needed: 70,
    };

    #[test]
    fn only_options_that_are_too_small_are_named_and_with_the_needed_value() {
        assert_eq!(
            sufficient_options(&[BLOB, TOTAL]),
            "run again with --max-blob-bytes 50 --max-bytes 70"
        );
        for enough in [70, 71] {
            let total = SizeOption {
                set: enough,
                ..TOTAL
            };
            assert_eq!(
                sufficient_options(&[BLOB, total]),
                "run again with --max-blob-bytes 50"
            );
        }
        let larger = SizeOption {
            needed: 1_000,
            ..BLOB
        };
        assert_eq!(
            sufficient_options(&[larger]),
            "run again with --max-blob-bytes 1000"
        );
    }

    #[test]
    fn a_value_that_the_command_refuses_is_never_proposed() {
        let beyond = SizeOption {
            needed: 1_001,
            ..BLOB
        };
        assert_eq!(
            sufficient_options(&[TOTAL, beyond]),
            "--max-blob-bytes would have to be 1001, but at most 1000 is accepted"
        );
    }

    #[test]
    fn the_object_its_size_and_the_limit_are_all_in_the_text() {
        let oid = GitOid::from_hex(GitHashAlgorithm::Sha1, &"1192".repeat(10)).unwrap();
        for (payload_bytes, maximum) in [(52_428_800, 33_554_432), (7, 6)] {
            assert_eq!(
                ObjectOverLimit {
                    oid,
                    payload_bytes,
                    maximum
                }
                .to_string(),
                format!(
                    "object {} has {payload_bytes} bytes; the limit is {maximum}",
                    "1192".repeat(10)
                )
            );
        }
    }
}
