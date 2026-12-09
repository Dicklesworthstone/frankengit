//! Logical-equivalence and totality-verified segment compaction for `OneNode`.
//!
//! Wires `fgit-compaction` (`CompactionRecord`, `CompactionOutputs`,
//! `LogicalEquivalenceProof`, `SourceOutputTotalityMap`, `OutputStageReceipt`,
//! `StagedCompaction`) directly onto `OneNode`'s authenticated closure and
//! `LocalFilesystemFabric`. Dry-run by default (`apply = false`).

use std::collections::BTreeSet;

use fgit_admission::{PermittedObjectClosure, permitted_object_closure_root};
use fgit_compaction::{
    CompactionAlgorithm, CompactionOutputs, CompactionProfile, CompactionRecord, DecisionRange,
    LogicalEquivalenceProof, OutputDisposition, OutputStageReceipt, SourceEntry,
    SourceOutputTotalityMap, StagedCompaction, TotalityEntry,
};
use fgit_object_fabric::fabric::{
    ImmutableObjectFabric, ManifestLimits, PlacementBackend, PlacementReceipt, PublicationState,
    SegmentManifest,
};
use fgit_object_fabric::{
    CryptoDigest, MicrosegmentBuilder, MicrosegmentReader, SegmentRecordInput,
};
use fgit_resource::OpaqueHandle;
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{
    DecisionSequence, Digest, GenerationId, GitOid, RepositoryAuthorityHeadId, SegmentManifestId,
};

use super::{
    StorageMaintenanceRefusal, atomic_write_synced, hex_encode, microsegment_limits,
    sha256_type_digest,
};
use crate::{NodeRequestContext, OneNode};

/// Configuration for `OneNode::compact_segments_controlled_in`.
#[derive(Clone, Debug, Default)]
pub struct NodeCompactionOptions {
    /// Dry-run by default (`false`). When `true`, writes compacted microsegment
    /// bundles, `SegmentManifest`s, and staged `CompactionRecord` metadata.
    pub apply: bool,
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
}

/// Receipt emitted after building and verifying a `StagedCompaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCompactionReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation_id: GenerationId,
    pub compaction_generation_link: Digest,
    pub apply: bool,
    pub objects_in_closure: usize,
    pub objects_packed: usize,
    pub objects_documented_oversized: usize,
    pub output_segments: usize,
    pub raw_object_bytes: u64,
    pub compacted_segment_bytes: u64,
    pub logical_equivalence_verified: bool,
    pub totality_entries: usize,
    pub segment_manifests: Vec<SegmentManifestId>,
}

impl OneNode {
    /// Compacts eligible objects from the authenticated repository closure into
    /// canonical microsegments, proves `source_logical_root == output_logical_root`
    /// by independently re-reading every compacted output segment, constructs a
    /// complete `SourceOutputTotalityMap`, and stages a validated
    /// `StagedCompaction` via `fgit-compaction`. Dry-run by default.
    pub async fn compact_segments_in(
        &self,
        request: &NodeRequestContext,
        options: NodeCompactionOptions,
    ) -> Result<NodeCompactionReport, StorageMaintenanceRefusal> {
        self.compact_segments_controlled_in(request, options, &mut || true)
            .await
    }

    /// Cancellable compaction run with `caller_live` checkpoints.
    pub async fn compact_segments_controlled_in(
        &self,
        request: &NodeRequestContext,
        options: NodeCompactionOptions,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<NodeCompactionReport, StorageMaintenanceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(StorageMaintenanceRefusal::Cell)?;
        if !caller_live() || !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        let authority_head = materialized.basis().id();
        let head_generation = materialized.basis().generation();
        if let Some(expected) = options.expected_head
            && expected != authority_head
        {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected,
                current: authority_head,
            });
        }

        let closure_ids: Vec<GitOid> = materialized
            .selected_closure()
            .closure()
            .objects()
            .iter()
            .copied()
            .collect();
        if closure_ids.is_empty() {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "cannot compact an empty repository closure",
            ));
        }

        let seg_limits = microsegment_limits(self);
        let mut raw_object_bytes = 0_u64;
        let mut compacted_segment_bytes = 0_u64;
        let mut packed_oids = BTreeSet::new();
        let mut oversized_oids = BTreeSet::new();
        let mut pack_roots = Vec::new();
        let mut segment_manifests = Vec::new();
        let mut totality_entries = Vec::new();
        let mut built_segments: Vec<(SegmentManifestId, SegmentManifest, Vec<u8>)> = Vec::new();

        let mut current_batch: Vec<GitOid> = Vec::new();
        let mut builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());

        let flush_compacted =
            |builder: MicrosegmentBuilder<'_, CryptoDigest>,
             batch: &mut Vec<GitOid>,
             compacted_segment_bytes: &mut u64,
             pack_roots: &mut Vec<Digest>,
             segment_manifests: &mut Vec<SegmentManifestId>,
             totality_entries: &mut Vec<TotalityEntry>,
             packed_oids: &mut BTreeSet<GitOid>,
             built_segments: &mut Vec<(SegmentManifestId, SegmentManifest, Vec<u8>)>|
             -> Result<(), StorageMaintenanceRefusal> {
                if batch.is_empty() {
                    return Ok(());
                }
                let segment = builder.build()?;
                let bytes = segment.as_bytes().to_vec();
                // Independently re-read every output microsegment to reconstruct its
                // exact logical object set for LogicalEquivalenceProof!
                let reader = MicrosegmentReader::open(&bytes, &CryptoDigest, &seg_limits)?;
                let locator = OpaqueHandle::new(&segment.segment_digest())
                    .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("segment locator"))?;
                let failure_domain = OpaqueHandle::new(b"local-node-compaction-v1")
                    .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("failure domain"))?;
                let encryption_dep = OpaqueHandle::new(b"none")
                    .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("encryption handle"))?;
                let placement = PlacementReceipt::new(
                    PlacementBackend::LocalFilesystem,
                    locator,
                    failure_domain,
                    encryption_dep,
                );
                let manifest = SegmentManifest::from_verified_segment(
                    &reader,
                    vec![placement],
                    &ManifestLimits::default(),
                )?;
                let manifest_id = manifest.identity()?;
                let pack_root = sha256_type_digest(&bytes);

                for idx in 0..reader.len() {
                    let record = reader
                        .record(idx)
                        .ok_or(StorageMaintenanceRefusal::InvalidQuery("missing record"))?;
                    let oid = record.envelope.object_identity();
                    packed_oids.insert(oid);
                    totality_entries.push(TotalityEntry {
                        source: SourceEntry::Object(oid),
                        disposition: OutputDisposition::Stored {
                            pack_root,
                            segment_manifest: manifest_id,
                        },
                    });
                }

                *compacted_segment_bytes =
                    compacted_segment_bytes.saturating_add(bytes.len() as u64);
                pack_roots.push(pack_root);
                segment_manifests.push(manifest_id);
                built_segments.push((manifest_id, manifest, bytes));
                batch.clear();
                Ok(())
            };

        for &oid in &closure_ids {
            if !caller_live() || !request.is_live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let whole = self.fabric.read_whole_bounded(oid, self.max_object_bytes)?;
            let record = SegmentRecordInput {
                envelope: whole.object.envelope().clone(),
                payload: whole.object.payload().to_vec(),
            };
            match builder.push(record.clone()) {
                Ok(()) => {
                    raw_object_bytes = raw_object_bytes.saturating_add(record.payload.len() as u64);
                    current_batch.push(oid);
                }
                Err(_) if !current_batch.is_empty() => {
                    flush_compacted(
                        builder,
                        &mut current_batch,
                        &mut compacted_segment_bytes,
                        &mut pack_roots,
                        &mut segment_manifests,
                        &mut totality_entries,
                        &mut packed_oids,
                        &mut built_segments,
                    )?;
                    builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());
                    if builder.push(record.clone()).is_ok() {
                        raw_object_bytes =
                            raw_object_bytes.saturating_add(record.payload.len() as u64);
                        current_batch.push(oid);
                    } else {
                        oversized_oids.insert(oid);
                    }
                }
                Err(_) => {
                    oversized_oids.insert(oid);
                }
            }
        }
        flush_compacted(
            builder,
            &mut current_batch,
            &mut compacted_segment_bytes,
            &mut pack_roots,
            &mut segment_manifests,
            &mut totality_entries,
            &mut packed_oids,
            &mut built_segments,
        )?;

        if segment_manifests.is_empty() {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "no objects fit within microsegment_v1 compaction profile",
            ));
        }

        // DocumentedDrop entries for objects exceeding the 8 KiB microsegment profile
        // (never silent omission — every closure object is accounted for exactly once).
        for &oid in &oversized_oids {
            let mut drop_preimage = Vec::new();
            drop_preimage.extend_from_slice(b"fgit.compaction.oversized_loose_retained.v1\0");
            drop_preimage.extend_from_slice(oid.as_bytes());
            totality_entries.push(TotalityEntry {
                source: SourceEntry::Object(oid),
                disposition: OutputDisposition::DocumentedDrop {
                    evidence_root: sha256_type_digest(&drop_preimage),
                },
            });
        }

        // Compute source_logical_root from the authenticated closure subset packed,
        // and output_logical_root independently from the re-read microsegment records.
        let expected_packed_set: BTreeSet<GitOid> = closure_ids
            .iter()
            .copied()
            .filter(|oid| !oversized_oids.contains(oid))
            .collect();
        let source_logical_root =
            permitted_object_closure_root(&PermittedObjectClosure::new(expected_packed_set))
                .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("source logical root"))?;
        let output_logical_root =
            permitted_object_closure_root(&PermittedObjectClosure::new(packed_oids.clone()))
                .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("output logical root"))?;
        let proof_root = sha256_type_digest(source_logical_root.bytes().as_bytes());
        let equivalence_proof = LogicalEquivalenceProof::construct(
            source_logical_root,
            output_logical_root,
            proof_root,
        )?;

        pack_roots.sort();
        segment_manifests.sort();
        totality_entries.sort();
        let totality = SourceOutputTotalityMap::new(totality_entries)?;
        let decision_last = DecisionSequence::try_new(head_generation.get().max(1))
            .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("decision sequence"))?;
        let decision_range = DecisionRange::new(DecisionSequence::FIRST, decision_last)?;
        let outputs = CompactionOutputs {
            pack_roots: pack_roots.clone(),
            segment_manifests: segment_manifests.clone(),
            index_roots: Vec::new(),
        };
        let record = CompactionRecord {
            input_head: authority_head,
            input_head_generation: head_generation,
            decision_range,
            input_segment_root: source_logical_root,
            input_decision_root: sha256_type_digest(
                authority_head.as_internal_object_id().digest().as_bytes(),
            ),
            algorithm: CompactionAlgorithm::DeterministicReencodeV1,
            profile: CompactionProfile::ConservativeInterimV1,
            toolchain_fingerprint: sha256_type_digest(b"frankengit-compaction-nightly-2026-08-31"),
            outputs,
            equivalence_proof,
            totality,
            resource_receipt_root: sha256_type_digest(&compacted_segment_bytes.to_be_bytes()),
            rejected_layout_evidence_root: sha256_type_digest(b"none"),
        };

        // Stage outputs & validate every CompactionRecord cross-field invariant!
        let output_count = pack_roots.len().saturating_add(segment_manifests.len());
        let stage_states = vec![PublicationState::new(true, false, false); output_count];
        let staged = StagedCompaction::stage(record, OutputStageReceipt::new(stage_states)?)?;
        let generation_id = staged.generation();
        let compaction_generation_link = staged.compaction_generation_link();

        if options.apply {
            let comp_dir = self.maintenance_root().join("compaction");
            for (manifest_id, manifest, seg_bytes) in &built_segments {
                if !caller_live() || !request.is_live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let _ = self.fabric.write_manifest(manifest)?;
                let seg_name = format!(
                    "{}.microseg",
                    hex_encode(manifest_id.as_internal_object_id().digest().as_bytes())
                );
                atomic_write_synced(
                    &self.storage_root,
                    &comp_dir.join(seg_name),
                    seg_bytes,
                    &mut || caller_live() && request.is_live(),
                )?;
            }
            let meta_name = format!(
                "{}.gen.json",
                hex_encode(generation_id.as_internal_object_id().digest().as_bytes())
            );
            let manifest_digests_json: Vec<String> = segment_manifests
                .iter()
                .map(|id| {
                    format!(
                        "\"{}\"",
                        hex_encode(id.as_internal_object_id().digest().as_bytes())
                    )
                })
                .collect();
            let meta = format!(
                "{{\"schema\":\"frankengit.compaction_generation.v1\",\"generation_id\":\"{generation_id}\",\"input_head\":\"{authority_head}\",\"segments\":{},\"objects_packed\":{},\"raw_object_bytes\":{},\"compacted_segment_bytes\":{},\"manifest_digests\":[{}]}}\n",
                segment_manifests.len(),
                packed_oids.len(),
                raw_object_bytes,
                compacted_segment_bytes,
                manifest_digests_json.join(","),
            );
            atomic_write_synced(
                &self.storage_root,
                &comp_dir.join(meta_name),
                meta.as_bytes(),
                &mut || caller_live() && request.is_live(),
            )?;
        }

        Ok(NodeCompactionReport {
            authority_head,
            generation_id,
            compaction_generation_link,
            apply: options.apply,
            objects_in_closure: closure_ids.len(),
            objects_packed: packed_oids.len(),
            objects_documented_oversized: oversized_oids.len(),
            output_segments: segment_manifests.len(),
            raw_object_bytes,
            compacted_segment_bytes,
            logical_equivalence_verified: true,
            totality_entries: staged.record().totality.entries().len(),
            segment_manifests,
        })
    }
}
