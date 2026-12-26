//! A complete file proof from one authenticated, currently selected source
//! basis. Ref authorization precedes any ref lookup or object disclosure.

use super::{DisclosureScope, VerifiedReadServingRefusal};
use crate::{
    AdmissionMaterializationRefusal, NodeRequestContext, OneNode, PackContextCheckpoint,
    VerifiedFabricPackSource, checkpoint_pack_context,
};
use fgit_authority::read_authority_head_body_async;
use fgit_codec::encode_body;
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, ParsedObject, parse_object_body, parse_tree,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitOid, RefName, RepositoryAuthorityHeadId};
use fgit_verified_read::blob::{
    MAX_VERIFIED_BLOB_BYTES, MAX_VERIFIED_BLOB_METADATA_BYTES, MAX_VERIFIED_BLOB_TREE_ENTRIES,
    VerifiedBlobEnvelope, VerifiedBlobRefusal, blob_edge_oid, validate_blob_path,
    verify_blob_against_head_while,
};
use fgit_verified_read::{ReadResponse, RefDisclosurePolicy, VerifiedReadCapability};
use fgit_wire::visibility::RefVisibility;
use std::cell::Cell;

/// Typed refusal before the verified-blob transport can disclose a body.
#[derive(Debug)]
pub enum VerifiedBlobReadRefusal {
    InvalidRequest(Box<VerifiedBlobRefusal>),
    State(CellRefusal),
    Cancelled,
    RefUnavailable,
    PathUnavailable,
    SnapshotMoved,
    UnknownHead,
    UnsupportedLayout,
    Materialization(Box<AdmissionMaterializationRefusal>),
    RefProof(Box<VerifiedReadServingRefusal>),
    ObjectUnavailable,
    Proof(Box<VerifiedBlobRefusal>),
}
impl std::fmt::Display for VerifiedBlobReadRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "verified blob read refused: {self:?}")
    }
}
impl std::error::Error for VerifiedBlobReadRefusal {}

/// Maximum number of predecessor edges served in one bounded authority
/// head-chain request (`GET /api/v1/source/head-chain`). Larger gaps are
/// bridged by the client across multiple bounded chunks walking backward via
/// each verified chunk's `predecessor_head_id`.
pub const MAX_VERIFIED_HEAD_CHAIN_HOPS: usize = 256;

/// One bounded ordered chunk of canonical `RepositoryAuthorityHeadBody`
/// frames returned by [`OneNode::verified_head_chain_chunk_in`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedHeadChainChunk {
    /// Ordered canonical bodies ending at `to_head`. When `complete` is `true`,
    /// `bodies[0].predecessor_head_id == Some(from_head)`; when `complete` is
    /// `false`, `bodies` holds the newest [`MAX_VERIFIED_HEAD_CHAIN_HOPS`]
    /// bodies ending at `to_head`.
    pub bodies: Vec<Vec<u8>>,
    /// `true` iff this chunk directly reaches `from_head`.
    pub complete: bool,
}

/// Typed refusal for [`OneNode::verified_head_chain_in`].
#[derive(Debug)]
pub enum VerifiedHeadChainRefusal {
    InvalidRequest,
    State(CellRefusal),
    Cancelled,
    UnknownHead,
    NotDescendant,
    ChainUnavailable,
}

impl std::fmt::Display for VerifiedHeadChainRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "verified head chain refused: {self:?}")
    }
}
impl std::error::Error for VerifiedHeadChainRefusal {}

fn live(request: &NodeRequestContext) -> bool {
    !matches!(
        checkpoint_pack_context(request.authority()),
        PackContextCheckpoint::Stopped { .. }
    )
}
fn checkpoint(request: &NodeRequestContext) -> Result<(), VerifiedBlobReadRefusal> {
    if live(request) {
        Ok(())
    } else {
        Err(VerifiedBlobReadRefusal::Cancelled)
    }
}
fn proof_error(error: VerifiedBlobRefusal) -> VerifiedBlobReadRefusal {
    match error {
        VerifiedBlobRefusal::Cancelled => VerifiedBlobReadRefusal::Cancelled,
        other => VerifiedBlobReadRefusal::Proof(Box::new(other)),
    }
}

impl OneNode {
    /// Serves an exact current-head ref/path proof to an already authenticated
    /// repository reader. The caller supplies an additional deny-only visibility
    /// scope and an independently retained head pin; neither can broaden the
    /// canonical policy. A moved head refuses instead of selecting fresh bytes.
    ///
    /// This read-only boundary accepts no object identity, workspace, host path,
    /// approval, or publication key. Symlinks are complete data; gitlinks and
    /// directories are not blobs. Legacy whole-body ref roots refuse without
    /// revealing the ref-state map or fabric contents.
    pub async fn verified_blob_in(
        &self,
        request: &NodeRequestContext,
        visibility: &RefVisibility,
        reference: &RefName,
        path: &[u8],
        expected_head: RepositoryAuthorityHeadId,
    ) -> Result<VerifiedBlobEnvelope, VerifiedBlobReadRefusal> {
        checkpoint(request)?;
        let components = validate_blob_path(path)
            .map_err(|e| VerifiedBlobReadRefusal::InvalidRequest(Box::new(e)))?;
        if visibility.hides(reference.as_bytes()) {
            return Err(VerifiedBlobReadRefusal::RefUnavailable);
        }
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(VerifiedBlobReadRefusal::State)?;
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| VerifiedBlobReadRefusal::Materialization(Box::new(e)))?;
        checkpoint(request)?;
        let scope = DisclosureScope {
            snapshot: &materialized.snapshot().hidden_refs,
            current: visibility,
            current_canonical: None,
        };
        if !scope.permits_ref_disclosure(reference) {
            return Err(VerifiedBlobReadRefusal::RefUnavailable);
        }
        if !materialized
            .root_layout()
            .admits_ref_state_membership_proof()
        {
            return Err(VerifiedBlobReadRefusal::UnsupportedLayout);
        }
        if materialized.basis().id() != expected_head {
            // Distinguish a real superseded historical head of this repository
            // (`SnapshotMoved`) from a head that was never published in this
            // repository/incarnation (`UnknownHead`).
            let is_stale_historical = matches!(
                read_authority_head_body_async(&self.authority, request.authority(), expected_head)
                    .await,
                Ok(historical)
                    if historical.repository_id == self.repository_id
                        && historical.generation.get()
                            < materialized.basis().body().generation.get()
            );
            return Err(if is_stale_historical {
                VerifiedBlobReadRefusal::SnapshotMoved
            } else {
                VerifiedBlobReadRefusal::UnknownHead
            });
        }
        let commit_id = *materialized
            .snapshot()
            .refs
            .get(reference)
            .ok_or(VerifiedBlobReadRefusal::RefUnavailable)?;
        if commit_id.algorithm() != self.object_format {
            return Err(VerifiedBlobReadRefusal::ObjectUnavailable);
        }
        // This helper consumes exactly the selected materialization. Calling a
        // second current-read endpoint here would permit a mixed-head response.
        let response = self
            .serve_ref_verified_read_in(
                request,
                &materialized,
                &scope,
                VerifiedReadCapability::EnvelopeV1,
                reference.clone(),
            )
            .await
            .map_err(|e| VerifiedBlobReadRefusal::RefProof(Box::new(e)))?;
        checkpoint(request)?;
        let ReadResponse::Verified(ref_proof) = response else {
            return Err(VerifiedBlobReadRefusal::UnsupportedLayout);
        };
        let exhaustion = Cell::new(None);
        let is_live = || live(request);
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes: MAX_VERIFIED_BLOB_BYTES
                .min(usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX)),
            database_context: request.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: Some(&is_live),
        };
        let read = |id: GitOid, expected: ObjectType, remaining: usize| {
            checkpoint(request)?;
            if !materialized
                .selected_closure()
                .closure()
                .objects()
                .contains(&id)
            {
                return Err(VerifiedBlobReadRefusal::ObjectUnavailable);
            }
            let bounded = VerifiedFabricPackSource {
                maximum_object_bytes: source.maximum_object_bytes.min(remaining),
                ..source
            };
            let result = bounded.read_object(&id);
            checkpoint(request)?;
            let (kind, bytes) = result.map_err(|_| VerifiedBlobReadRefusal::ObjectUnavailable)?;
            if kind != expected {
                return Err(VerifiedBlobReadRefusal::ObjectUnavailable);
            }
            Ok(bytes)
        };
        let commit = read(
            commit_id,
            ObjectType::Commit,
            MAX_VERIFIED_BLOB_METADATA_BYTES,
        )?;
        let parse = |entries| ParseLimits {
            max_object_bytes: MAX_VERIFIED_BLOB_METADATA_BYTES,
            max_tree_entries: entries,
            tree_reference_bytes: self.object_format.digest_len(),
            ..ParseLimits::default()
        };
        let ParsedObject::Commit(parsed) = parse_object_body(
            ObjectType::Commit,
            &commit,
            AcceptanceProfile::GitCompatibleImport,
            &parse(0),
        )
        .map_err(|_| VerifiedBlobReadRefusal::ObjectUnavailable)?
        else {
            return Err(VerifiedBlobReadRefusal::ObjectUnavailable);
        };
        if parsed
            .headers()
            .iter()
            .filter(|header| header.name == b"tree")
            .count()
            != 1
        {
            return Err(VerifiedBlobReadRefusal::ObjectUnavailable);
        }
        let tree_text = parsed
            .tree_reference()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or(VerifiedBlobReadRefusal::ObjectUnavailable)?;
        let mut next = GitOid::from_hex(self.object_format, &tree_text.to_ascii_lowercase())
            .map_err(|_| VerifiedBlobReadRefusal::ObjectUnavailable)?;
        let mut remaining_bytes = MAX_VERIFIED_BLOB_METADATA_BYTES - commit.len();
        let mut remaining_entries = MAX_VERIFIED_BLOB_TREE_ENTRIES;
        let mut trees = Vec::with_capacity(components);
        for (index, component) in path.split(|byte| *byte == b'/').enumerate() {
            checkpoint(request)?;
            let body = read(next, ObjectType::Tree, remaining_bytes)?;
            remaining_bytes = remaining_bytes
                .checked_sub(body.len())
                .ok_or_else(|| proof_error(VerifiedBlobRefusal::BoundExceeded("metadata bytes")))?;
            let entries = parse_tree(
                &body,
                AcceptanceProfile::GitCompatibleImport,
                &parse(remaining_entries),
            )
            .map_err(|_| VerifiedBlobReadRefusal::ObjectUnavailable)?;
            remaining_entries = remaining_entries
                .checked_sub(entries.len())
                .ok_or_else(|| proof_error(VerifiedBlobRefusal::BoundExceeded("tree entries")))?;
            checkpoint(request)?;
            let mut matching = entries.iter().filter(|entry| entry.name == component);
            let entry = matching
                .next()
                .ok_or(VerifiedBlobReadRefusal::PathUnavailable)?;
            if matching.next().is_some() {
                return Err(VerifiedBlobReadRefusal::ObjectUnavailable);
            }
            next = blob_edge_oid(self.object_format, &entry.object_id).map_err(proof_error)?;
            if index + 1 < components {
                if !entry.is_tree() {
                    return Err(VerifiedBlobReadRefusal::PathUnavailable);
                }
            } else if !matches!(entry.mode.as_slice(), b"100644" | b"100755" | b"120000") {
                return Err(VerifiedBlobReadRefusal::PathUnavailable);
            }
            trees.push(body);
        }
        let blob = read(next, ObjectType::Blob, MAX_VERIFIED_BLOB_BYTES)?;
        checkpoint(request)?;
        let envelope =
            VerifiedBlobEnvelope::from_parts(*ref_proof, path.to_vec(), commit, trees, blob)
                .map_err(proof_error)?;
        // The same independently usable verifier checks the final production
        // frame before it can leave the authenticated read boundary.
        verify_blob_against_head_while(expected_head, reference, path, &envelope, &is_live)
            .map_err(proof_error)?;
        checkpoint(request)?;
        Ok(envelope)
    }

    /// Returns one bounded ordered chunk of canonical
    /// `RepositoryAuthorityHeadBody` frames ending at `to_head` (at most
    /// [`MAX_VERIFIED_HEAD_CHAIN_HOPS`] bodies). When the gap from `from_head`
    /// to `to_head` exceeds [`MAX_VERIFIED_HEAD_CHAIN_HOPS`], `complete` is
    /// `false` and the caller may issue a follow-up request with `to_head` set
    /// to the decoded `predecessor_head_id` of `bodies[0]`.
    pub async fn verified_head_chain_chunk_in(
        &self,
        request: &NodeRequestContext,
        from_head: RepositoryAuthorityHeadId,
        to_head: RepositoryAuthorityHeadId,
    ) -> Result<VerifiedHeadChainChunk, VerifiedHeadChainRefusal> {
        if !live(request) {
            return Err(VerifiedHeadChainRefusal::Cancelled);
        }
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(VerifiedHeadChainRefusal::State)?;
        if from_head == to_head {
            return Ok(VerifiedHeadChainChunk {
                bodies: Vec::new(),
                complete: true,
            });
        }
        let Ok(to_body) =
            read_authority_head_body_async(&self.authority, request.authority(), to_head).await
        else {
            return Err(VerifiedHeadChainRefusal::UnknownHead);
        };
        if !live(request) {
            return Err(VerifiedHeadChainRefusal::Cancelled);
        }
        if to_body.repository_id != self.repository_id {
            return Err(VerifiedHeadChainRefusal::UnknownHead);
        }
        let Ok(from_body) =
            read_authority_head_body_async(&self.authority, request.authority(), from_head).await
        else {
            return Err(VerifiedHeadChainRefusal::NotDescendant);
        };
        if from_body.repository_id != self.repository_id {
            return Err(VerifiedHeadChainRefusal::NotDescendant);
        }
        if to_body.generation.get() <= from_body.generation.get() {
            return Err(VerifiedHeadChainRefusal::NotDescendant);
        }
        let needed_hops = to_body
            .generation
            .get()
            .saturating_sub(from_body.generation.get());
        let chunk_hops = usize::try_from(needed_hops)
            .map_or(MAX_VERIFIED_HEAD_CHAIN_HOPS, |hops| {
                hops.min(MAX_VERIFIED_HEAD_CHAIN_HOPS)
            });
        let reaches_from_head = needed_hops <= MAX_VERIFIED_HEAD_CHAIN_HOPS as u64;
        let mut descending = Vec::with_capacity(chunk_hops);
        let mut cursor_body = to_body;
        for step in 0..chunk_hops {
            if !live(request) {
                return Err(VerifiedHeadChainRefusal::Cancelled);
            }
            let encoded = encode_body(&cursor_body)
                .map_err(|_| VerifiedHeadChainRefusal::ChainUnavailable)?;
            descending.push(encoded);
            let Some(predecessor_id) = cursor_body.predecessor_head_id else {
                return Err(VerifiedHeadChainRefusal::NotDescendant);
            };
            if predecessor_id == from_head {
                descending.reverse();
                return Ok(VerifiedHeadChainChunk {
                    bodies: descending,
                    complete: true,
                });
            }
            if step + 1 == chunk_hops {
                if reaches_from_head {
                    return Err(VerifiedHeadChainRefusal::NotDescendant);
                }
                descending.reverse();
                return Ok(VerifiedHeadChainChunk {
                    bodies: descending,
                    complete: false,
                });
            }
            let Ok(pred_body) = read_authority_head_body_async(
                &self.authority,
                request.authority(),
                predecessor_id,
            )
            .await
            else {
                return Err(VerifiedHeadChainRefusal::ChainUnavailable);
            };
            if pred_body.repository_id != self.repository_id
                || pred_body.generation.get().saturating_add(1) != cursor_body.generation.get()
            {
                return Err(VerifiedHeadChainRefusal::NotDescendant);
            }
            cursor_body = pred_body;
        }
        Err(VerifiedHeadChainRefusal::NotDescendant)
    }

    /// Returns the ordered canonical `RepositoryAuthorityHeadBody` sequence
    /// `(from_head, to_head]` linking an earlier trusted head to a newer head
    /// in this repository when the gap fits within a single
    /// [`MAX_VERIFIED_HEAD_CHAIN_HOPS`] chunk.
    pub async fn verified_head_chain_in(
        &self,
        request: &NodeRequestContext,
        from_head: RepositoryAuthorityHeadId,
        to_head: RepositoryAuthorityHeadId,
    ) -> Result<Vec<Vec<u8>>, VerifiedHeadChainRefusal> {
        let chunk = self
            .verified_head_chain_chunk_in(request, from_head, to_head)
            .await?;
        if chunk.complete {
            Ok(chunk.bodies)
        } else {
            Err(VerifiedHeadChainRefusal::ChainUnavailable)
        }
    }
}
