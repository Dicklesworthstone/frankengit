//! Bounded-RAM sharded cold index ingestion wired onto [`OneNode`]'s verified
//! `ObjectFabric` (`frankengit-mfu9`).
//!
//! Uses constant-RAM streaming integrity verification
//! (`ObjectFabric::verify_object_integrity_bounded`) for oversized blobs so
//! 45-48 MiB blobs never allocate 48 MiB in memory, persists resumable shard
//! checkpoints in staging, falls back deterministically to single-shard scan on
//! corrupt staging checkpoints, and publishes the merged generation manifest
//! atomically root-last (`tmp -> fsync -> rename`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use fgit_crypto::sha256_digest;
use fgit_forge::source_search::sharded_cold::{
    AuthorizedColdIndexView, ColdBlobRead, ColdIndexError, ColdSourceReader, ShardConfig,
    ShardedColdIndexManifest, run_sharded_cold_ingestion, write_manifest_json_atomic,
};
use fgit_git_object::{AcceptanceProfile, ParseLimits, parse_tree};
use fgit_object_fabric::ObjectKind;
use fgit_types::cell::{ReadMode, admits_read, admits_staging_intake};
use fgit_types::{GitHashAlgorithm, GitOid, RefName};

use crate::{NodeRequestContext, OneNode};

/// Streaming verification cap for oversized blobs (`512 MiB`, verified without
/// holding payload bytes in memory).
const OVERSIZED_STREAM_VERIFY_CAP_BYTES: u64 = 512 * 1024 * 1024;

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Verified `ObjectFabric` reader implementing [`ColdSourceReader`] for both
/// SHA-1 and SHA-256 repositories with zero oversized-blob heap allocation.
pub struct NodeColdFabricReader<'a> {
    node: &'a OneNode,
    parse_limits: ParseLimits,
}

impl<'a> NodeColdFabricReader<'a> {
    /// Creates a cold-ingestion reader bound to `node`'s verified object fabric.
    #[must_use]
    pub fn new(node: &'a OneNode) -> Self {
        let mut parse_limits = ParseLimits::default();
        parse_limits.tree_reference_bytes = match node.object_format {
            GitHashAlgorithm::Sha1 => 20,
            GitHashAlgorithm::Sha256 => 32,
        };
        Self { node, parse_limits }
    }

    fn decode_oid(&self, raw: &[u8]) -> Result<GitOid, ColdIndexError> {
        GitOid::from_hex(self.node.object_format, &hex_lower(raw))
            .map_err(|e| ColdIndexError::Source(format!("invalid tree entry oid: {e}")))
    }

    fn walk_tree(
        &self,
        tree_oid: GitOid,
        prefix: &[u8],
        depth: usize,
        max_depth: usize,
        cancelled: &dyn Fn() -> bool,
        files: &mut Vec<(Vec<u8>, GitOid)>,
        non_regular: &mut u64,
    ) -> Result<(), ColdIndexError> {
        if cancelled() {
            return Err(ColdIndexError::Cancelled);
        }
        if depth > max_depth {
            return Err(ColdIndexError::Source(format!(
                "tree depth {depth} exceeds max_depth {max_depth}"
            )));
        }
        let verified = self
            .node
            .fabric
            .read_whole_bounded(tree_oid, 8 * 1024 * 1024)
            .map_err(|e| ColdIndexError::Source(format!("read tree {tree_oid}: {e}")))?;
        if verified.object.envelope().object_kind() != ObjectKind::Tree {
            return Err(ColdIndexError::Source(format!(
                "object {tree_oid} is not a Git tree"
            )));
        }
        let entries = parse_tree(
            verified.object.payload(),
            AcceptanceProfile::GitCompatibleImport,
            &self.parse_limits,
        )
        .map_err(|e| ColdIndexError::Source(format!("parse tree {tree_oid}: {e}")))?;
        for entry in entries {
            if cancelled() {
                return Err(ColdIndexError::Cancelled);
            }
            let oid = self.decode_oid(&entry.object_id)?;
            let mut full_path = Vec::with_capacity(prefix.len() + 1 + entry.name.len());
            if !prefix.is_empty() {
                full_path.extend_from_slice(prefix);
                full_path.push(b'/');
            }
            full_path.extend_from_slice(&entry.name);
            if entry.is_tree() {
                self.walk_tree(
                    oid,
                    &full_path,
                    depth + 1,
                    max_depth,
                    cancelled,
                    files,
                    non_regular,
                )?;
            } else if entry.mode == b"100644" || entry.mode == b"100755" {
                files.push((full_path, oid));
            } else {
                // Symlinks (`120000`) and submodule gitlinks (`160000`) are
                // counted honestly and never dereferenced.
                *non_regular = non_regular.saturating_add(1);
            }
        }
        Ok(())
    }
}

impl ColdSourceReader for NodeColdFabricReader<'_> {
    fn list_regular_files(
        &self,
        tree_oid: GitOid,
        max_depth: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Vec<(Vec<u8>, GitOid)>, u64), ColdIndexError> {
        let mut files = Vec::new();
        let mut non_regular = 0u64;
        self.walk_tree(
            tree_oid,
            b"",
            0,
            max_depth,
            cancelled,
            &mut files,
            &mut non_regular,
        )?;
        Ok((files, non_regular))
    }

    fn read_or_skip_oversized(
        &self,
        blob_oid: GitOid,
        max_file_bytes: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ColdBlobRead, ColdIndexError> {
        if cancelled() {
            return Err(ColdIndexError::Cancelled);
        }
        // Fast bounded read within `max_file_bytes` first: oversized blobs refuse
        // BEFORE allocating their payload in RAM!
        match self
            .node
            .fabric
            .read_whole_bounded(blob_oid, max_file_bytes as u64)
        {
            Ok(read) => {
                if read.object.envelope().object_kind() != ObjectKind::Blob {
                    return Err(ColdIndexError::Source(format!(
                        "object {blob_oid} is not a Git blob"
                    )));
                }
                Ok(ColdBlobRead::Loaded(read.object.payload().to_vec()))
            }
            Err(_) => {
                // Stream-verify exact canonical integrity & byte length in O(1) RAM!
                let mut live = || !cancelled();
                let verified = self
                    .node
                    .fabric
                    .verify_object_integrity_bounded(
                        blob_oid,
                        OVERSIZED_STREAM_VERIFY_CAP_BYTES,
                        &mut live,
                    )
                    .map_err(|e| {
                        if cancelled() {
                            ColdIndexError::Cancelled
                        } else {
                            ColdIndexError::Source(format!("verify blob {blob_oid}: {e}"))
                        }
                    })?;
                if verified.object_kind() != ObjectKind::Blob {
                    return Err(ColdIndexError::Source(format!(
                        "object {blob_oid} is not a Git blob"
                    )));
                }
                let byte_len = verified.payload_length();
                if byte_len > max_file_bytes as u64 {
                    Ok(ColdBlobRead::Oversized { byte_len })
                } else {
                    // Retry read if another error occurred for a small object.
                    let read = self
                        .node
                        .fabric
                        .read_whole_bounded(blob_oid, max_file_bytes as u64)
                        .map_err(|e| {
                            ColdIndexError::Source(format!("read blob {blob_oid}: {e}"))
                        })?;
                    Ok(ColdBlobRead::Loaded(read.object.payload().to_vec()))
                }
            }
        }
    }
}

impl OneNode {
    /// Deterministic path of the persisted root-last cold-index generation
    /// manifest for `reference`.
    #[must_use]
    pub fn sharded_cold_manifest_path(&self, reference: &RefName) -> PathBuf {
        let ref_hash = hex_lower(&sha256_digest(reference.as_bytes()));
        self.fabric
            .root()
            .join("derived-index-store")
            .join(format!("cold_manifest_{}.json", &ref_hash[..24]))
    }

    /// Executes bounded-RAM checkpointed sharded cold index ingestion for
    /// `reference`, authenticating canonical ref visibility FIRST, persisting
    /// resumable shard checkpoints inside `staging_dir`, and publishing the
    /// merged manifest atomically root-last (`tmp -> fsync -> rename`).
    ///
    /// # Errors
    /// Returns [`ColdIndexError`] on hidden/missing ref, cell refusal,
    /// cancellation, or storage failure.
    pub async fn build_sharded_cold_index_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        config: ShardConfig,
        staging_dir: Option<&Path>,
    ) -> Result<ShardedColdIndexManifest, ColdIndexError> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(|e| ColdIndexError::Source(format!("cell read refused: {e}")))?;
        admits_staging_intake(self.cell_state())
            .map_err(|e| ColdIndexError::Source(format!("staging intake refused: {e}")))?;

        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| ColdIndexError::Source(format!("materialize admission: {e}")))?;
        if selected.snapshot().hidden_refs.hides(reference.as_bytes()) {
            return Err(ColdIndexError::Source(
                "reference hidden by canonical policy".to_owned(),
            ));
        }
        let commit_oid = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or_else(|| ColdIndexError::Source("reference absent".to_owned()))?;
        drop(selected);

        let tree_oid = self
            .resolve_commit_tree_oid(commit_oid)
            .map_err(|e| ColdIndexError::Source(format!("resolve commit tree: {e}")))?;
        let reader = NodeColdFabricReader::new(self);
        let default_staging = self
            .fabric
            .root()
            .join("derived-index-store")
            .join("cold_staging");
        let effective_staging = staging_dir.unwrap_or(default_staging.as_path());
        let cancelled = || request.authority().checkpoint().is_err();

        let manifest = run_sharded_cold_ingestion(
            commit_oid,
            tree_oid,
            &reader,
            config,
            Some(effective_staging),
            &cancelled,
        )?;

        // Root-last atomic manifest publication (`Staged -> Visible`).
        let manifest_path = self.sharded_cold_manifest_path(reference);
        write_manifest_json_atomic(&manifest_path, &manifest)?;
        Ok(manifest)
    }

    /// Executes [`Self::build_sharded_cold_index_in`] and immediately applies
    /// caller-supplied principal ACL filtering BEFORE disclosing ANY indexed
    /// document or skipped-path provenance (`AGENTS.md` §8).
    ///
    /// # Errors
    /// Propagates [`ColdIndexError`] from cold ingestion.
    pub async fn build_authorized_cold_index_view_in<F>(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        config: ShardConfig,
        staging_dir: Option<&Path>,
        admit_path: F,
    ) -> Result<AuthorizedColdIndexView, ColdIndexError>
    where
        F: FnMut(&[u8]) -> bool,
    {
        let manifest = self
            .build_sharded_cold_index_in(request, reference, config, staging_dir)
            .await?;
        Ok(manifest.filter_authorized(admit_path))
    }
}
