//! The operator's receive blob ceiling (frankengit-8llu).
//!
//! A pushed pack's objects are bounded by the receive envelope's per-object
//! limit, 32 MiB by default, and nothing raised it: asupersync's
//! `.beads/issues.jsonl` grew past 32 MiB at 00baf573 and every later push of
//! that history was refused, thin or not. The ceiling raises the bound for
//! blobs only. Commits, trees and tags keep the buffered object ceiling,
//! because receive validation parses them and holds them for the closure walk;
//! a blob is identified, then spooled and staged.
//!
//! The wire framing scan and the delta resolver see one per-object bound, so
//! the node widens the receive pack bound to the ceiling when it opens
//! ([`widened_receive_limits`]); the receive validator then applies the exact
//! per-type bounds ([`ReceiveBlobCeiling`]). The decompression steps of one
//! object grow with it (frankengit-j0cs5).

use fgit_wire::receive::ReceiveLimits;

use crate::{GitOid, NodeRefusal, OneNode, StoreRefusal, VerifiedObject};

/// The largest receive blob ceiling an operator may select: 1 GiB.
pub const MAX_RECEIVE_BLOB_BYTES: usize = 1 << 30;

/// The per-type object bounds of a receive validator under the ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveBlobCeiling {
    /// The largest blob body admitted, exactly as the operator selected it.
    pub(crate) blob: usize,
    /// The largest commit, tree or tag body admitted: the node's buffered
    /// object ceiling, narrowed by the receive envelope's own per-object bound.
    pub(crate) metadata: usize,
}

/// The receive limits a node serves: the configured envelope with its
/// per-object pack bounds, bytes and decompression steps, widened to `blob`,
/// when one is selected. Applied at open, so the result does not depend on the
/// order of the receive setters.
pub fn widened_receive_limits(mut limits: ReceiveLimits, blob: Option<usize>) -> ReceiveLimits {
    if let Some(blob) = blob {
        limits.pack = limits.pack.raised_to_object(blob);
    }
    limits
}

impl OneNode {
    /// This node's receive blob ceiling, or `None` when the operator selected
    /// none and every type keeps the receive envelope's per-object bound.
    pub(crate) fn receive_blob_ceiling(&self) -> Option<ReceiveBlobCeiling> {
        let blob = self.service_config.receive_blob_limit?;
        let buffered = usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX);
        Some(ReceiveBlobCeiling {
            blob,
            metadata: buffered.min(
                self.service_config
                    .git_daemon_receive_limits
                    .pack
                    .max_object_bytes,
            ),
        })
    }

    /// [`Self::read_git_object`] under an explicit allocation bound, for a
    /// receive whose thin pack names an existing blob above the buffered
    /// ceiling as a delta base. The caller checks the kind-specific bound.
    pub(crate) fn read_git_object_within(
        &self,
        identity: GitOid,
        maximum: u64,
    ) -> Result<VerifiedObject, NodeRefusal> {
        if identity.algorithm() != self.object_format {
            return Err(NodeRefusal::from(
                StoreRefusal::NativeObjectIdentityMismatch,
            ));
        }
        self.fabric
            .read_whole_bounded(identity, maximum)
            .map(|read| read.object)
            .map_err(NodeRefusal::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEFAULT_MAX_OBJECT_BYTES, NodeConfig};
    use fgit_types::{RepositoryId, TenantId};

    const MIB: usize = 1 << 20;

    fn config() -> NodeConfig {
        NodeConfig::new(
            "unused".into(),
            TenantId::from_bytes([0x41; 16]),
            RepositoryId::from_bytes([0x42; 16]),
        )
    }

    #[test]
    fn the_receive_blob_ceiling_is_explicit_bounded_and_unset_by_default() {
        let base = config();
        assert_eq!(base.git_daemon_receive_blob_limit(), None);
        assert_eq!(base.fabric_stored_object_limit(), DEFAULT_MAX_OBJECT_BYTES);
        let unchanged = widened_receive_limits(base.git_daemon_receive_limits.clone(), None);
        assert_eq!(unchanged, base.git_daemon_receive_limits);

        for refused in [0, MAX_RECEIVE_BLOB_BYTES + 1, usize::MAX] {
            assert_eq!(
                config()
                    .with_git_daemon_receive_blob_limit(refused)
                    .map(|c| c.git_daemon_receive_blob_limit()),
                Err(refused)
            );
        }
        for accepted in [1, 16 * MIB, 64 * MIB, MAX_RECEIVE_BLOB_BYTES] {
            let selected = config()
                .with_git_daemon_receive_blob_limit(accepted)
                .unwrap();
            assert_eq!(selected.git_daemon_receive_blob_limit(), Some(accepted));
            // The fabric must be able to store what receive now admits; the
            // buffered ceiling and every other receive bound are unchanged.
            assert!(selected.fabric_stored_object_limit() >= accepted as u64);
            assert!(selected.fabric_stored_object_limit() >= DEFAULT_MAX_OBJECT_BYTES);
            assert_eq!(selected.max_object_bytes, DEFAULT_MAX_OBJECT_BYTES);
            assert_eq!(
                selected.git_daemon_receive_limits,
                base.git_daemon_receive_limits
            );
        }
    }

    /// The node widens only the per-object pack bounds, never below the
    /// envelope's own, and the result is the same in either setter order.
    #[test]
    fn the_widened_receive_envelope_is_independent_of_setter_order() {
        let input = Some(512 * MIB);
        let expanded = Some(4096 * MIB);
        let before = config()
            .with_git_daemon_receive_blob_limit(96 * MIB)
            .unwrap()
            .with_git_daemon_receive_byte_envelope(input, expanded);
        let after = config()
            .with_git_daemon_receive_byte_envelope(input, expanded)
            .with_git_daemon_receive_blob_limit(96 * MIB)
            .unwrap();
        let widen = |c: &NodeConfig| {
            widened_receive_limits(c.git_daemon_receive_limits.clone(), c.receive_blob_limit)
        };
        assert_eq!(widen(&before), widen(&after));
        let widened = widen(&before);
        assert_eq!(widened.pack.max_object_bytes, 96 * MIB);
        assert_eq!(widened.pack.max_input_bytes, 512 * MIB);
        assert_eq!(widened.pack.max_total_expanded_bytes, 4096 * MIB);
        let mut expected = before.git_daemon_receive_limits;
        expected.pack.max_object_bytes = 96 * MIB;
        // 16 steps for each byte, as for the default of 32 MiB.
        expected.pack.max_inflate_work = 16 * 96 * MIB as u64;
        assert_eq!(widened, expected);

        // A ceiling below the envelope's own bound narrows blobs in the
        // validator, not the framing bound commits and trees still need.
        let narrow = config().with_git_daemon_receive_blob_limit(MIB).unwrap();
        assert_eq!(
            widen(&narrow).pack.max_object_bytes,
            narrow.git_daemon_receive_limits.pack.max_object_bytes
        );
    }
}
