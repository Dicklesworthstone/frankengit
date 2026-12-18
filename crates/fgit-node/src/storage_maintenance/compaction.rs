//! Logical-equivalence and totality-verified, root-last multi-tier segment
//! compaction for `OneNode` (`frankengit-root-doctrine-x2mv.4.87`).
//!
//! Wires `fgit-compaction` (`CompactionRecord`, `CompactionOutputs`,
//! `LogicalEquivalenceProof`, `SourceOutputTotalityMap`, `OutputStageReceipt`,
//! `StagedCompaction::publish_async`, `VisibleCompaction::confirm_durability`,
//! `DurableCompaction`) directly onto `OneNode`'s canonical
//! `RepositoryAuthorityHead` and `LocalFilesystemFabric`.
//!
//! Closed multi-tier interim conservative profiles (ADR-0004):
//! - Tier 1 (microsegments): objects `<= 64 KiB` packed into `<= 1 MiB` segments
//!   (up to 4,096 records per segment).
//! - Tier 2 (medium segments): objects `> 64 KiB && <= 4 MiB` (capped by
//!   `self.max_object_bytes`) packed into `<= 16 MiB` segments (up to 256 records).
//! - Objects strictly `> 4 MiB` remain explicit `OutputDisposition::DocumentedDrop`
//!   and their loose placements are never reclaimed.

use std::collections::BTreeSet;

use fgit_admission::evidence::DecisionEvidenceBodies;
use fgit_admission::{
    AdmissionContext, AdmissionEvidence, CanonicalRefState, PermittedObjectClosure,
    ValidatedClosure, permitted_object_closure_root,
    prepare_canonical_commit_for_layout_reusing_closure,
};
use fgit_authority::{
    IdempotencyKey, RECEIVE_ADMISSION_SCHEMA, ScopedEntry, SealAttempt, SemanticRequest,
    canonical_request_digest, seal_request_async,
};
use fgit_chronicle::{PublicationPlan, ResultingRoots};
use fgit_codec::CryptoBodyIdentity;
use fgit_compaction::{
    CompactionAlgorithm, CompactionExecution, CompactionOutputs, CompactionProfile,
    CompactionRecord, DecisionRange, DurabilityReceipt, LogicalEquivalenceProof, OutputDisposition,
    OutputStageReceipt, SourceEntry, SourceOutputTotalityMap, StagedCompaction, TotalityEntry,
};
use fgit_object_fabric::fabric::{
    ManifestLimits, PlacementBackend, PlacementReceipt, PublicationState, SegmentManifest,
};
use fgit_object_fabric::local::{
    COMPACTED_MAX_OBJECT_PAYLOAD_BYTES, COMPACTED_MAX_RECORD_BYTES, COMPACTED_MAX_RECORDS,
    COMPACTED_MAX_SEGMENT_BYTES, CompactionActivationRequest, compacted_segment_limits,
};
use fgit_object_fabric::{
    CryptoDigest, MicrosegmentBuilder, MicrosegmentReader, SegmentLimits, SegmentRecordInput,
};
use fgit_reference::effect::FoldBasis;
use fgit_reference::intent::{
    DurabilityProfile, IdempotencyKey as ModelIdempotencyKey, TransactionRequest,
};
use fgit_resource::OpaqueHandle;
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{
    AsciiSlug, DecisionSequence, Digest, GenerationId, GitOid, PrincipalId,
    RepositoryAuthorityHeadId, SegmentManifestId,
};

use super::{StorageMaintenanceRefusal, atomic_write_synced, hex_encode, sha256_type_digest};
use crate::{DurableAdmissionEvidence, NodeRequestContext, OneNode};

/// Tier-1 microsegment payload ceiling (64 KiB).
pub const COMPACTION_TIER1_MAX_PAYLOAD_BYTES: u64 = 64 * 1024;
/// Tier-2 medium-segment payload ceiling (4 MiB).
pub const COMPACTION_TIER2_MAX_PAYLOAD_BYTES: u64 = COMPACTED_MAX_OBJECT_PAYLOAD_BYTES as u64;
const TIER1_MAX_SEGMENT_BYTES: usize = 1024 * 1024;
const TIER1_MAX_RECORD_BYTES: usize = 64 * 1024 + 4096;
const TIER2_MAX_RECORDS: u32 = 256;

const RUST_TOOLCHAIN_TOML: &str = include_str!("../../../../rust-toolchain.toml");
const BUILD_SOURCE_REV: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(rev) => rev,
    None => "workspace-local",
};

/// Returns the authoritative dated nightly toolchain channel pinned in
/// `rust-toolchain.toml` (never a hardcoded date literal).
#[must_use]
pub fn pinned_toolchain_channel() -> &'static str {
    RUST_TOOLCHAIN_TOML
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .find_map(|line| {
            let rest = line.strip_prefix("channel")?.trim_start();
            let rest = rest.strip_prefix('=')?.trim();
            let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
            let date = inner.strip_prefix("nightly-")?;
            let bytes = date.as_bytes();
            let valid_shape = bytes.len() == 10
                && bytes[4] == b'-'
                && bytes[7] == b'-'
                && bytes[0..4].iter().all(u8::is_ascii_digit)
                && bytes[5..7].iter().all(u8::is_ascii_digit)
                && bytes[8..10].iter().all(u8::is_ascii_digit);
            valid_shape.then_some(inner)
        })
        .unwrap_or("unpinned")
}

/// Derives the deterministic build/toolchain identity string for compaction
/// provenance from the pinned `rust-toolchain.toml`, crate version, target
/// architecture/OS, and build source revision (never a hardcoded date string).
#[must_use]
pub fn compaction_toolchain_identity() -> String {
    let channel = pinned_toolchain_channel();
    format!(
        "{}/{}|toolchain={channel}|target={}-{}|source={BUILD_SOURCE_REV}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS,
    )
}

/// Deterministic crash-point injection hooks for compaction durability and
/// anti-rollback verification. Production callers always leave this `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompactionCrashPoint {
    #[default]
    None,
    /// Abort cleanly AFTER writing `.seg` and `SegmentManifest` files to disk,
    /// BEFORE publishing `RepositoryAuthorityHead` or updating `active.ptr`.
    AfterSegmentWriteBeforePublish,
    /// Abort cleanly AFTER `StagedCompaction::publish_async` commits the
    /// successor `RepositoryAuthorityHead`, BEFORE writing `active.ptr`.
    AfterAuthorityPublishBeforePointer,
}

/// Configuration for `OneNode::compact_segments_controlled_in`.
#[derive(Clone, Debug, Default)]
pub struct NodeCompactionOptions {
    /// Dry-run by default (`false`). When `true`, stages compacted segments,
    /// verifies readback, executes `StagedCompaction::publish_async` root-last,
    /// confirms durability, and activates the anti-rollback generation pointer.
    pub apply: bool,
    /// When `true` alongside `apply`, immediately reclaims superseded loose
    /// object files through the fenced fresh-readback reclamation path after
    /// durable compaction activation completes.
    pub reclaim_loose: bool,
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Optional deterministic crash injection point for recovery tests.
    pub crash_point: CompactionCrashPoint,
}

/// Root-last publication status of a compaction generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompactionPublicationStatus {
    pub published: bool,
    pub durable: bool,
}

/// Receipt emitted after building, verifying, and (when `apply`) publishing
/// a root-last multi-tier compaction generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCompactionReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub successor_head: Option<RepositoryAuthorityHeadId>,
    pub generation_id: GenerationId,
    pub compaction_generation_link: Digest,
    pub compaction_sequence: Option<u64>,
    pub apply: bool,
    pub publication: CompactionPublicationStatus,
    pub objects_in_closure: usize,
    pub objects_packed: usize,
    pub objects_documented_oversized: usize,
    pub output_segments: usize,
    pub tier1_segments: usize,
    pub tier2_segments: usize,
    pub raw_object_bytes: u64,
    pub compacted_segment_bytes: u64,
    pub reclaimed_loose_objects: usize,
    pub reclaimed_loose_bytes: u64,
    pub logical_equivalence_verified: bool,
    pub totality_entries: usize,
    pub toolchain_identity: String,
    pub segment_manifests: Vec<SegmentManifestId>,
}

const fn tier1_limits(base: &SegmentLimits) -> SegmentLimits {
    SegmentLimits {
        max_segment_bytes: TIER1_MAX_SEGMENT_BYTES,
        max_records: COMPACTED_MAX_RECORDS,
        max_namespace_bytes: base.max_namespace_bytes,
        max_object_identity_bytes: base.max_object_identity_bytes,
        max_envelope_bytes: base.max_envelope_bytes,
        max_record_bytes: TIER1_MAX_RECORD_BYTES,
    }
}

const fn tier2_limits(base: &SegmentLimits) -> SegmentLimits {
    SegmentLimits {
        max_segment_bytes: COMPACTED_MAX_SEGMENT_BYTES,
        max_records: TIER2_MAX_RECORDS,
        max_namespace_bytes: base.max_namespace_bytes,
        max_object_identity_bytes: base.max_object_identity_bytes,
        max_envelope_bytes: base.max_envelope_bytes,
        max_record_bytes: COMPACTED_MAX_RECORD_BYTES,
    }
}

impl OneNode {
    /// Compacts eligible objects from the authenticated repository closure into
    /// multi-tier immutable segments (`<= 64 KiB` microsegments + `<= 4 MiB`
    /// medium segments), proves `source_logical_root == output_logical_root` by
    /// independently re-reading every compacted segment, constructs a complete
    /// `SourceOutputTotalityMap`, and when `apply` is true executes
    /// `StagedCompaction::publish_async` root-last with anti-rollback activation.
    pub async fn compact_segments_in(
        &self,
        request: &NodeRequestContext,
        options: NodeCompactionOptions,
    ) -> Result<NodeCompactionReport, StorageMaintenanceRefusal> {
        Box::pin(self.compact_segments_controlled_in(request, options, &mut || true)).await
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
        // Fail closed immediately if existing compaction pointer/hwm state is
        // corrupt or rolled back (INV-012) before planning any work.
        let _existing_compaction = self.fabric.active_compaction_info()?;

        // When applying, hold the exclusive object-publication custody fence
        // across `.seg` staging, readback, root-last authority CAS, and
        // `active.ptr` activation so no concurrent GC can sweep in-flight
        // segments and no concurrent writer can race the basis head.
        let pub_lease = if options.apply {
            Some(self.try_object_publication_custody().map_err(|err| {
                StorageMaintenanceRefusal::Node(Box::new(err.into_node_refusal()))
            })?)
        } else {
            None
        };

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

        let tier2_payload_ceiling = COMPACTION_TIER2_MAX_PAYLOAD_BYTES.min(self.max_object_bytes);
        let mut tier1_oids = Vec::new();
        let mut tier2_oids = Vec::new();
        let mut oversized_oids = BTreeSet::new();

        // Classify objects by payload length using header-only reads (no full
        // payload allocation during classification), preserving strictly
        // ascending GitOid order inside each tier.
        for &oid in &closure_ids {
            if !caller_live() || !request.is_live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let header = self
                .fabric
                .read_header_bounded(oid, self.max_object_bytes)?;
            if header.payload_length <= COMPACTION_TIER1_MAX_PAYLOAD_BYTES {
                tier1_oids.push(oid);
            } else if header.payload_length <= tier2_payload_ceiling {
                tier2_oids.push(oid);
            } else {
                oversized_oids.insert(oid);
            }
        }

        let read_limits = compacted_segment_limits(&self.segment_limits);
        let manifest_limits = ManifestLimits {
            max_namespace_bytes: self.segment_limits.max_namespace_bytes,
            max_entries: COMPACTED_MAX_RECORDS,
            max_placements: 16,
        };

        let mut raw_object_bytes = 0_u64;
        let mut compacted_segment_bytes = 0_u64;
        let mut packed_oids = BTreeSet::new();
        let mut pack_roots = Vec::new();
        let mut segment_manifests = Vec::new();
        let mut totality_entries = Vec::new();
        let mut tier1_segments = 0_usize;
        let mut tier2_segments = 0_usize;

        let tiers = [
            (tier1_oids, tier1_limits(&self.segment_limits), true),
            (tier2_oids, tier2_limits(&self.segment_limits), false),
        ];

        for (oids, seg_limits, is_tier1) in tiers {
            if oids.is_empty() {
                continue;
            }
            let mut current_batch: Vec<GitOid> = Vec::new();
            let mut builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());

            let flush_compacted = |builder: MicrosegmentBuilder<'_, CryptoDigest>,
                                   batch: &mut Vec<GitOid>,
                                   compacted_segment_bytes: &mut u64,
                                   pack_roots: &mut Vec<Digest>,
                                   segment_manifests: &mut Vec<SegmentManifestId>,
                                   totality_entries: &mut Vec<TotalityEntry>,
                                   packed_oids: &mut BTreeSet<GitOid>,
                                   tier_counter: &mut usize|
             -> Result<(), StorageMaintenanceRefusal> {
                if batch.is_empty() {
                    return Ok(());
                }
                let segment = builder.build()?;
                let bytes = segment.as_bytes().to_vec();
                // Independently re-read every output segment to verify all
                // commitments and reconstruct the exact logical object set.
                let reader = MicrosegmentReader::open(&bytes, &CryptoDigest, &read_limits)?;
                let locator = OpaqueHandle::new(&segment.segment_digest())
                    .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("segment locator"))?;
                let failure_domain = OpaqueHandle::new(b"local-node-compaction-v2")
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
                    &manifest_limits,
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
                *tier_counter = tier_counter.saturating_add(1);
                pack_roots.push(pack_root);
                segment_manifests.push(manifest_id);
                if options.apply {
                    // Stream each finished segment directly onto disk as
                    // immutable body-first storage rather than retaining
                    // all multi-MiB segments in memory at once.
                    let (staged_id, _) = self.fabric.stage_compacted_segment(&manifest, &bytes)?;
                    if staged_id != manifest_id {
                        return Err(StorageMaintenanceRefusal::InvalidQuery(
                            "staged manifest identity mismatch",
                        ));
                    }
                }
                batch.clear();
                Ok(())
            };

            let tier_counter = if is_tier1 {
                &mut tier1_segments
            } else {
                &mut tier2_segments
            };

            for oid in oids {
                if !caller_live() || !request.is_live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let whole = self.fabric.read_whole_bounded(oid, self.max_object_bytes)?;
                let payload_len = whole.object.payload().len() as u64;
                let record = SegmentRecordInput {
                    envelope: whole.object.envelope().clone(),
                    payload: whole.object.payload().to_vec(),
                };
                match builder.push(record.clone()) {
                    Ok(()) => {
                        raw_object_bytes = raw_object_bytes.saturating_add(payload_len);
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
                            tier_counter,
                        )?;
                        builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());
                        if builder.push(record).is_ok() {
                            raw_object_bytes = raw_object_bytes.saturating_add(payload_len);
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
                tier_counter,
            )?;
        }

        if segment_manifests.is_empty() {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "no objects fit within multi-tier compaction profiles",
            ));
        }

        // DocumentedDrop entries only for objects exceeding the 4 MiB Tier-2
        // ceiling (never silent omission — every closure object is accounted once).
        for &oid in &oversized_oids {
            let mut drop_preimage = Vec::new();
            drop_preimage.extend_from_slice(b"fgit.compaction.oversized_loose_retained.v2\0");
            drop_preimage.extend_from_slice(oid.as_bytes());
            totality_entries.push(TotalityEntry {
                source: SourceEntry::Object(oid),
                disposition: OutputDisposition::DocumentedDrop {
                    evidence_root: sha256_type_digest(&drop_preimage),
                },
            });
        }

        // Compute source_logical_root from the authenticated closure subset packed,
        // and output_logical_root independently from the re-read segments.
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
        let toolchain_identity = compaction_toolchain_identity();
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
            toolchain_fingerprint: sha256_type_digest(toolchain_identity.as_bytes()),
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
        let totality_len = staged.record().totality.entries().len();

        if !options.apply {
            return Ok(NodeCompactionReport {
                authority_head,
                successor_head: None,
                generation_id,
                compaction_generation_link,
                compaction_sequence: None,
                apply: false,
                publication: CompactionPublicationStatus {
                    published: false,
                    durable: false,
                },
                objects_in_closure: closure_ids.len(),
                objects_packed: packed_oids.len(),
                objects_documented_oversized: oversized_oids.len(),
                output_segments: segment_manifests.len(),
                tier1_segments,
                tier2_segments,
                raw_object_bytes,
                compacted_segment_bytes,
                reclaimed_loose_objects: 0,
                reclaimed_loose_bytes: 0,
                logical_equivalence_verified: true,
                totality_entries: totality_len,
                toolchain_identity,
                segment_manifests,
            });
        }

        // Fresh on-disk readback verification of every staged .seg file BEFORE
        // publishing to RepositoryAuthorityHead.
        let mut disk_verified_oids = BTreeSet::new();
        for &manifest_id in &segment_manifests {
            if !caller_live() || !request.is_live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let verified_ids = self.fabric.verify_compacted_segment_file(manifest_id)?;
            disk_verified_oids.extend(verified_ids);
        }
        if disk_verified_oids != packed_oids {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "on-disk compacted segment readback diverged from logical equivalence proof",
            ));
        }

        if options.crash_point == CompactionCrashPoint::AfterSegmentWriteBeforePublish {
            return Err(StorageMaintenanceRefusal::Io {
                operation: "compaction_crash_after_segment_write_before_publish",
                detail: "injected crash after segment staging before root-last publish".to_owned(),
            });
        }

        if !caller_live() || !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }

        let fresh = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        if fresh.basis().id() != authority_head {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected: authority_head,
                current: fresh.basis().id(),
            });
        }

        let expected_token = fresh.authenticated().receipt().token();
        let publication = self
            .build_compaction_publication_in(
                request,
                &fresh,
                generation_id,
                compaction_generation_link,
                caller_live,
            )
            .await?;

        let visible = match staged
            .publish_async(
                &self.authority,
                request.authority(),
                &self.head_key,
                expected_token,
                &publication,
                self.tenant_id,
            )
            .await
        {
            CompactionExecution::Visible(visible) => visible,
            CompactionExecution::Unpublished(unpublished) => {
                return Err(StorageMaintenanceRefusal::CompactionPublication(
                    unpublished.reason().clone(),
                ));
            }
            CompactionExecution::Indeterminate(indeterminate) => {
                return Err(StorageMaintenanceRefusal::Io {
                    operation: "publish_compaction_authority_head",
                    detail: format!("{:?}", indeterminate.failure()),
                });
            }
        };

        let successor_head = visible.successor_head();
        let successor_generation = publication.head().generation.get();

        // Confirm durability across all staged, visible, fsynced outputs to
        // mint the typed `DurableCompaction` capability.
        let durable_states = vec![PublicationState::new(true, true, true); output_count];
        let durability_evidence_root =
            sha256_type_digest(successor_head.as_internal_object_id().digest().as_bytes());
        let durable = visible
            .confirm_durability(DurabilityReceipt::new(
                generation_id,
                CompactionProfile::ConservativeInterimV1,
                durable_states,
                durability_evidence_root,
            ))
            .map_err(|err| StorageMaintenanceRefusal::Io {
                operation: "confirm_compaction_durability",
                detail: err.to_string(),
            })?;

        if options.crash_point == CompactionCrashPoint::AfterAuthorityPublishBeforePointer {
            return Err(StorageMaintenanceRefusal::Io {
                operation: "compaction_crash_after_authority_publish_before_pointer",
                detail: "injected crash after authority head publish before active.ptr activation"
                    .to_owned(),
            });
        }

        let mut head_digest = [0_u8; 32];
        let raw_head_digest = successor_head.as_internal_object_id().digest().as_bytes();
        if raw_head_digest.len() != 32 {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "unexpected successor head digest width",
            ));
        }
        head_digest.copy_from_slice(raw_head_digest);

        let active_info =
            self.fabric
                .activate_compaction_generation(&CompactionActivationRequest {
                    generation_id: durable.generation(),
                    compaction_generation_link,
                    authority_head_digest: head_digest,
                    authority_generation: successor_generation,
                    manifest_ids: segment_manifests.clone(),
                })?;
        drop(pub_lease);

        // Record auditable generation summary under maintenance/compaction/.
        let comp_dir = self.maintenance_root().join("compaction");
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
        let escaped_toolchain = toolchain_identity
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let meta = format!(
            "{{\"schema\":\"frankengit.compaction_generation.v2\",\"sequence\":{},\"generation_id\":\"{generation_id}\",\"input_head\":\"{authority_head}\",\"successor_head\":\"{successor_head}\",\"durable\":true,\"segments\":{},\"tier1_segments\":{},\"tier2_segments\":{},\"objects_packed\":{},\"raw_object_bytes\":{},\"compacted_segment_bytes\":{},\"toolchain_identity\":\"{}\",\"manifest_digests\":[{}]}}\n",
            active_info.sequence,
            segment_manifests.len(),
            tier1_segments,
            tier2_segments,
            packed_oids.len(),
            raw_object_bytes,
            compacted_segment_bytes,
            escaped_toolchain,
            manifest_digests_json.join(","),
        );
        atomic_write_synced(
            &self.storage_root,
            &comp_dir.join(meta_name),
            meta.as_bytes(),
            &mut || caller_live() && request.is_live(),
        )?;

        let (reclaimed_loose_objects, reclaimed_loose_bytes) = if options.reclaim_loose {
            let summary = self
                .reclaim_compacted_loose_objects_in(request, &BTreeSet::new(), true, &mut || {
                    caller_live() && request.is_live()
                })
                .await?;
            (summary.reclaimed_objects, summary.freed_bytes)
        } else {
            (0, 0)
        };

        Ok(NodeCompactionReport {
            authority_head,
            successor_head: Some(successor_head),
            generation_id,
            compaction_generation_link,
            compaction_sequence: Some(active_info.sequence),
            apply: true,
            publication: CompactionPublicationStatus {
                published: true,
                durable: true,
            },
            objects_in_closure: closure_ids.len(),
            objects_packed: packed_oids.len(),
            objects_documented_oversized: oversized_oids.len(),
            output_segments: segment_manifests.len(),
            tier1_segments,
            tier2_segments,
            raw_object_bytes,
            compacted_segment_bytes,
            reclaimed_loose_objects,
            reclaimed_loose_bytes,
            logical_equivalence_verified: true,
            totality_entries: totality_len,
            toolchain_identity,
            segment_manifests,
        })
    }

    async fn build_compaction_publication_in(
        &self,
        request: &NodeRequestContext,
        materialized: &crate::MaterializedAdmission,
        generation_id: GenerationId,
        compaction_generation_link: Digest,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<fgit_chronicle::VerifiedPublication, StorageMaintenanceRefusal> {
        let basis = materialized.basis();
        let gen_hex = hex_encode(generation_id.as_internal_object_id().digest().as_bytes());
        let idem_bytes = format!("fgit-compaction-v2:{gen_hex}:{}", basis.generation().get());
        let idempotency_key = IdempotencyKey::new(idem_bytes.into_bytes())
            .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("compaction idempotency key"))?;
        let compaction_principal = PrincipalId::from_bytes([0x43; 16]);
        let scoped = ScopedEntry::new(
            AsciiSlug::from_static("compaction"),
            AsciiSlug::from_static("generation"),
            generation_id
                .as_internal_object_id()
                .digest()
                .as_bytes()
                .to_vec(),
        )
        .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("compaction scoped entry"))?;
        let semantic = SemanticRequest::build(
            RECEIVE_ADMISSION_SCHEMA,
            self.object_format,
            true,
            Vec::new(),
            Vec::new(),
            vec![scoped],
        )
        .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("compaction semantic request"))?;
        let sealed = seal_request_async(
            &self.authority,
            request.authority(),
            &SealAttempt {
                tenant_id: self.tenant_id,
                repository_id: self.repository_id,
                authenticated_principal_id: compaction_principal,
                idempotency_key: idempotency_key.clone(),
                request: semantic.clone(),
            },
        )
        .await
        .map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "seal_compaction_transaction",
            detail: format!("{err:?}"),
        })?;
        let req_digest = canonical_request_digest(&semantic)
            .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("compaction request digest"))?;

        let tx_request = TransactionRequest {
            tx_id: sealed.tx_id(),
            tenant: self.tenant_id,
            repository: self.repository_id,
            principal: compaction_principal,
            schema: semantic.request_schema(),
            idempotency_key: ModelIdempotencyKey::new(AsciiSlug::from_static("compaction")),
            canonical_request_digest: req_digest,
            statements: Vec::new(),
            promised_closure: BTreeSet::new(),
            atomic: true,
            durability: DurabilityProfile::CanonicalSource,
        };

        let snapshot = materialized.snapshot();
        let current_refs = match &snapshot.head_target {
            Some(target) => {
                CanonicalRefState::new_with_head_target(snapshot.refs.clone(), target.clone())
                    .map_err(|_| {
                        StorageMaintenanceRefusal::InvalidQuery("invalid repository HEAD target")
                    })?
            }
            None => CanonicalRefState::new(snapshot.refs.clone()),
        };
        let fold = fgit_txn::IntentEvaluator::new().evaluate(
            FoldBasis {
                refs: &snapshot.refs,
                forge_positions: &snapshot.forge_positions,
                retention: &snapshot.retention,
                outbox: &snapshot.outbox,
            },
            &tx_request,
        );
        if fold.effects().is_none() {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "compaction no-op fold refused",
            ));
        }

        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: compaction_principal,
            idempotency_key,
            object_format: self.object_format,
        };
        let bodies = DecisionEvidenceBodies::derive(&context, basis, &tx_request, &fold)
            .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("compaction evidence bodies"))?;
        let provider = DurableAdmissionEvidence::from_bodies(context, basis, &tx_request, bodies)
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        let mut evidence = provider
            .commit_evidence(basis, &tx_request, &fold)
            .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("compaction commit evidence"))?;
        // Bind the RCR's invariant_evidence_root directly to this exact
        // compaction generation link, as required by StagedCompaction::validate_publication.
        evidence.invariant_evidence_root = compaction_generation_link;

        let empty_closure = ValidatedClosure {
            objects: BTreeSet::new(),
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::default())
                .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("empty closure root"))?,
        };
        let mut prepared = prepare_canonical_commit_for_layout_reusing_closure(
            basis,
            &tx_request,
            &fold,
            &empty_closure,
            current_refs,
            materialized.root_layout(),
            Some(materialized.selected_closure().closure()),
            evidence,
            None,
        )
        .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("prepare compaction commit"))?;

        if !caller_live() || !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let stage_ctx = request.authority().create_child();
        let is_cancelled = || stage_ctx.checkpoint().is_err();
        crate::evidence_staging::prepare_commit_in(
            &self.authority,
            &stage_ctx,
            &provider.bodies,
            &mut prepared,
            &is_cancelled,
            None,
        )
        .await
        .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;

        let committed = prepared.into_materialization();
        let outcomes = crate::outcome_collection::collect_at_head(
            &self.authority,
            request.authority(),
            materialized.authenticated(),
            &self.fabric,
        )
        .await
        .map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "collect_compaction_cumulative_outcomes",
            detail: format!("{err:?}"),
        })?;

        let mut plan = PublicationPlan::open(basis.clone())
            .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("open compaction plan"))?;
        plan.commit(committed.record);
        let mut roots = ResultingRoots::carried_forward(basis);
        roots.ref_root = committed.roots.ref_root;
        roots.forge_position_root = committed.roots.forge_position_root;
        roots.retention_root = committed.roots.retention_root;
        roots.outbox_root = committed.roots.outbox_root;
        roots.policy_epoch = committed.roots.policy_epoch;
        roots.compaction_generation_link = Some(compaction_generation_link);

        plan.seal(
            &CryptoBodyIdentity,
            roots,
            &outcomes,
            materialized.authenticated().receipt().token(),
        )
        .map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "seal_compaction_publication",
            detail: format!("{err:?}"),
        })
    }
}
