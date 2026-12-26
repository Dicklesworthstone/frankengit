//! Read-only pre-import storage footprint prediction (`fg estimate`, `frankengit-epic-zy8q.47`).
//!
//! Reuses `loose_import`'s source layout, ref snapshot, pack/index validation,
//! and native graph edge parser so `fg estimate` and `fg import` agree on what
//! is reachable and what is refused. Blobs are never reconstructed in memory:
//! sizes come exclusively from loose headers, pack entry headers, and delta
//! result-size varints. Per-object envelope overhead is computed dynamically
//! through `fgit_object_fabric::ObjectEnvelope::encode()` with zero hard-coded
//! per-object byte constants.

mod config;
mod packs;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::path::Path;
use std::time::Instant;

use fgit_admission::{CanonicalRefState, MAX_ADMISSION_COMMANDS, PermittedObjectClosure};
use fgit_codec::{Encoder, encode_body};
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, ParsedObject, parse_object_body,
};
use fgit_object_fabric::local::{
    BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES, BATCH_SEGMENT_MAX_PAYLOAD_BYTES,
    BATCH_SEGMENT_MAX_RECORDS, compacted_segment_limits,
};
use fgit_object_fabric::{
    CryptoDigest, DigestAlgorithm, MicrosegmentBuilder, ObjectEnvelope, ObjectKind, SegmentLimits,
    SegmentRecordInput,
};
use fgit_types::{
    GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, RefName, RefusalCode, RepositoryId,
    RepositoryIncarnationId,
};

use super::control::ImportControl;
use super::graph;
use super::layout::{SourceHead, SourceLayout};
use super::metadata;
use super::placement;
use super::source_io::parse_limits;
use super::{LooseGitImportRefusal, MAX_IMPORT_OBJECTS, MAX_IMPORT_REFS};

/// JSON schema identifier for `fg estimate --json`.
pub const ESTIMATE_SCHEMA: &str = "frankengit.estimate.v1";
/// Structural non-object model version printed with every prediction.
///
/// Coefficients are derived mechanically from FrankenGit's exact storage formats
/// plus out-of-sample synthetic repository calibration (never fitted on the
/// acceptance ladder in `scripts/bench/amplification_ladder.tsv`):
/// - `objects`: for small imports (`< SEGMENT_BATCH_MIN_OBJECTS`), exact
///   `expanded_bytes + count * fgob_frame_bytes(object_format)` via
///   `ObjectEnvelope::encode()`. For bulk imports (`>= SEGMENT_BATCH_MIN_OBJECTS`,
///   `frankengit-pc9g`), objects `<= 4 MiB` are packed into immutable
///   `Microsegment` files under `segments/<ns>/*.seg` whose per-record and
///   per-segment framing bytes are computed dynamically through
///   `MicrosegmentBuilder::build()`, while objects `> 4 MiB` stay loose FGOB
///   files under `objects/<ns>/`.
/// - `other` (`received_pack_cache`): exact `ReceivedPackCache` admission rule
///   (`raw_bytes <= 64 MiB`, `raw_bytes + objects * 512 + 1024 <= 128 MiB`, max 64
///   packs) and exact `persistence.rs` record size (`134 + raw + objects * (oid_len + 9)`).
/// - `authority_db`: base FrankenSQLite schema/WAL (`340_000` B) + `2.1x` canonical
///   `PermittedObjectClosure` + `CanonicalRefState` bytes (table + WAL copy).
/// - `derived_index`: `16_384` B manifest/root overhead + `52%` of regular tip-tree
///   files up to `1.5 MiB` (out-of-sample synthetic lexical density; files above
///   single-segment capacity become typed `segment_bytes` omissions under `1v5k`)
///   + `128 B` per tip file/omission + `96 B` per commit (ancestry graph).
pub const ESTIMATE_MODEL_VERSION: &str = "fg-estimate-structural-v2";

/// The largest `--max-expanded-mib` of every import, and of every file-backed
/// bundle command (1 TiB).
pub const MAX_IMPORT_EXPANDED_BYTES: u64 = graph::MAX_EXPLICIT_OBJECT_BYTES;
/// Default `ReceivedPackCache` budget (`crates/fgit-node/src/lib.rs`).
const RECEIVED_PACK_CACHE_MAX_BYTES: u64 = 128 * 1024 * 1024;
const RECEIVED_PACK_CAPTURE_MAX_BYTES: u64 = 64 * 1024 * 1024;
const RECEIVED_PACK_MAX_ENTRIES: usize = 64;
const RECEIVED_PACK_ENTRY_OVERHEAD: u64 = 1_024;
const RECEIVED_PACK_OBJECT_OVERHEAD: u64 = 512;
/// `persistence.rs`: `HEADER_BYTES (102) + FOOTER_BYTES (32)`.
const RECEIVED_PACK_PERSIST_FRAMING: u64 = 134;
/// Base FrankenSQLite schema + WAL footprint after `fg init` + initial import.
const AUTHORITY_DB_BASE_BYTES: u64 = 340_000;
/// Single-file lexical indexing cap derived from `MAX_SEGMENT_BYTES = 1 MiB`
/// and out-of-sample synthetic posting density (~0.52-0.65 bytes/source byte).
const DERIVED_INDEX_SINGLE_FILE_CAP_BYTES: u64 = 1_572_864;
const DERIVED_INDEX_BASE_BYTES: u64 = 16_384;
const DERIVED_INDEX_DENSITY_NUM: u64 = 52;
const DERIVED_INDEX_DENSITY_DEN: u64 = 100;
const DERIVED_INDEX_PER_TIP_FILE_BYTES: u64 = 128;
const DERIVED_INDEX_PER_COMMIT_BYTES: u64 = 96;
/// Fixed FGOB binary frame prefix: 4-byte `"FGOB"` magic + 4-byte big-endian envelope length.
const FGOB_PREFIX_BYTES: u64 = 8;
/// Default authority metadata body bound matching `NodeConfig::new`.
const DEFAULT_AUTHORITY_BODY_BYTES: usize = 16 * 1024 * 1024;
/// The same limit as the import, or the estimate would promise what it refuses.
const MAX_ESTIMATE_GRAPH_EDGES: usize = fgit_git_object::MAX_GRAPH_EDGES;

/// Typed refusal produced by `fg estimate` (CLI exits 3).
#[derive(Debug)]
pub enum EstimateRefusal {
    /// Reuse of the exact local import refusal taxonomy (not a repo, unreadable
    /// path, symlink, corrupt pack/idx, missing object, changed layout, timeout).
    Import(Box<LooseGitImportRefusal>),
    /// Source repository uses an unsupported Git format version, object format,
    /// ref storage backend, or repository extension.
    UnsupportedObjectFormat { detail: String },
    /// Shallow source repository lacks parent history required for full import.
    ShallowSourceMissingHistory { missing: GitOid },
    /// Partial-clone / promisor repository lacks an object required for full import.
    PromisorSourceMissingObject { missing: GitOid },
    /// Object envelope encoder refused while computing exact FGOB framing bytes.
    EnvelopeEncoding { detail: String },
}

impl From<LooseGitImportRefusal> for EstimateRefusal {
    fn from(value: LooseGitImportRefusal) -> Self {
        Self::Import(Box::new(value))
    }
}

impl EstimateRefusal {
    /// Stable machine-readable refusal cause code for JSON and e2e logs.
    #[must_use]
    pub fn cause_code(&self) -> &'static str {
        match self {
            Self::UnsupportedObjectFormat { .. } => "unsupported_object_format",
            Self::ShallowSourceMissingHistory { .. } => "shallow_source_missing_history",
            Self::PromisorSourceMissingObject { .. } => "promisor_source_missing_object",
            Self::EnvelopeEncoding { .. } => "envelope_encoding_failed",
            Self::Import(inner) => match inner.as_ref() {
                LooseGitImportRefusal::GitDirectoryMissing(_)
                | LooseGitImportRefusal::HeadMissing(_)
                | LooseGitImportRefusal::DirectoryControlInvalid { .. }
                | LooseGitImportRefusal::PathKind { .. } => "not_a_repository",
                LooseGitImportRefusal::Io { .. } => "unreadable_path",
                LooseGitImportRefusal::SymbolicLink(_) => "symbolic_link",
                LooseGitImportRefusal::PackedObject { .. }
                | LooseGitImportRefusal::PackPairMissing(_)
                | LooseGitImportRefusal::PackDirectoryEntryUnsupported(_)
                | LooseGitImportRefusal::PackFileLimitExceeded { .. }
                | LooseGitImportRefusal::PackInputBytesExceeded { .. } => "corrupt_pack_or_index",
                LooseGitImportRefusal::ObjectMissing(_) => "missing_object",
                LooseGitImportRefusal::ObjectIdentityMismatch { .. }
                | LooseGitImportRefusal::LooseObject(_)
                | LooseGitImportRefusal::ObjectStructure(_)
                | LooseGitImportRefusal::ObjectGraph { .. }
                | LooseGitImportRefusal::CommitTreeMissing(_)
                | LooseGitImportRefusal::TagObjectMissing(_) => "corrupt_object",
                LooseGitImportRefusal::Interrupted { .. } => "interrupted",
                LooseGitImportRefusal::SourceLayoutChanged(_) => "source_layout_changed",
                _ => "import_source_refused",
            },
        }
    }
}

impl Display for EstimateRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Import(inner) => write!(formatter, "{inner}"),
            Self::UnsupportedObjectFormat { detail } => {
                write!(formatter, "unsupported Git object format: {detail}")
            }
            Self::ShallowSourceMissingHistory { missing } => write!(
                formatter,
                "shallow Git source is missing ancestor object {missing}; full import requires complete history"
            ),
            Self::PromisorSourceMissingObject { missing } => write!(
                formatter,
                "partial-clone/promisor Git source is missing object {missing}; full import requires all reachable objects locally"
            ),
            Self::EnvelopeEncoding { detail } => {
                write!(
                    formatter,
                    "cannot compute FGOB object envelope length: {detail}"
                )
            }
        }
    }
}

impl Error for EstimateRefusal {}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EstimateByKind {
    pub commit: u64,
    pub tree: u64,
    pub blob: u64,
    pub tag: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EstimateObjects {
    pub count: u64,
    pub by_kind: EstimateByKind,
    pub expanded_bytes: u64,
    pub envelope_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EstimateComponents {
    pub objects: u64,
    pub authority_db: u64,
    pub derived_index: u64,
    pub other: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EstimateTotals {
    pub with_index: u64,
    pub without_index: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportAdmissionRefusal {
    pub cause: &'static str,
    pub observed: u64,
    pub limit: u64,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportAdmission {
    pub admitted: bool,
    pub refusals: Vec<ImportAdmissionRefusal>,
}

/// Complete read-only footprint prediction returned by `estimate_local_git_repository`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FootprintEstimate {
    pub object_format: GitHashAlgorithm,
    pub objects: EstimateObjects,
    pub packed_bytes: u64,
    pub refs: u64,
    pub commits: u64,
    pub tip_tree_bytes: u64,
    pub components: EstimateComponents,
    pub totals: EstimateTotals,
    /// Amplification ratios scaled by `1_000_000` (ppm) for deterministic float-free formatting.
    pub a_obj_ppm: Option<u128>,
    pub a_total_with_index_ppm: Option<u128>,
    pub a_total_without_index_ppm: Option<u128>,
    pub import_admission: ImportAdmission,
    pub model_version: &'static str,
    pub elapsed_ms: u64,
}

impl FootprintEstimate {
    /// Render the canonical `frankengit.estimate.v1` JSON object.
    #[must_use]
    pub fn to_json(&self, fg_sha: &str) -> String {
        let format_str = match self.object_format {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        let mut refusals_json = String::from("[");
        for (idx, r) in self.import_admission.refusals.iter().enumerate() {
            if idx > 0 {
                refusals_json.push(',');
            }
            let _ = std::fmt::Write::write_fmt(
                &mut refusals_json,
                format_args!(
                    "{{\"cause\":{},\"observed\":{},\"limit\":{},\"message\":{}}}",
                    json_quote(r.cause),
                    r.observed,
                    r.limit,
                    json_quote(&r.message),
                ),
            );
        }
        refusals_json.push(']');

        format!(
            concat!(
                "{{\"schema\":{},\"schema_version\":1,\"fg_sha\":{},\"object_format\":{},",
                "\"objects\":{{\"count\":{},\"by_kind\":{{\"commit\":{},\"tree\":{},\"blob\":{},\"tag\":{}}},",
                "\"expanded_bytes\":{},\"envelope_bytes\":{}}},",
                "\"packed_bytes\":{},\"refs\":{},\"commits\":{},\"tip_tree_bytes\":{},",
                "\"components\":{{\"objects\":{},\"authority_db\":{},\"derived_index\":{},\"other\":{}}},",
                "\"totals\":{{\"with_index\":{},\"without_index\":{}}},",
                "\"a_obj\":{},\"a_total_with_index\":{},\"a_total_without_index\":{},",
                "\"import_admission\":{{\"admitted\":{},\"refusals\":{}}},",
                "\"model_version\":{},\"elapsed_ms\":{}}}"
            ),
            json_quote(ESTIMATE_SCHEMA),
            json_quote(fg_sha),
            json_quote(format_str),
            self.objects.count,
            self.objects.by_kind.commit,
            self.objects.by_kind.tree,
            self.objects.by_kind.blob,
            self.objects.by_kind.tag,
            self.objects.expanded_bytes,
            self.objects.envelope_bytes,
            self.packed_bytes,
            self.refs,
            self.commits,
            self.tip_tree_bytes,
            self.components.objects,
            self.components.authority_db,
            self.components.derived_index,
            self.components.other,
            self.totals.with_index,
            self.totals.without_index,
            format_optional_ratio_ppm(self.a_obj_ppm),
            format_optional_ratio_ppm(self.a_total_with_index_ppm),
            format_optional_ratio_ppm(self.a_total_without_index_ppm),
            self.import_admission.admitted,
            refusals_json,
            json_quote(self.model_version),
            self.elapsed_ms,
        )
    }

    /// Render a concise operator-friendly plain-text summary.
    #[must_use]
    pub fn to_human_summary(&self) -> String {
        let format_str = match self.object_format {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        let mut out = String::new();
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "object_format: {format_str}\nobjects: {} (commit={} tree={} blob={} tag={})\n",
                self.objects.count,
                self.objects.by_kind.commit,
                self.objects.by_kind.tree,
                self.objects.by_kind.blob,
                self.objects.by_kind.tag,
            ),
        );
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "expanded_bytes: {}\nenvelope_bytes: {}\npacked_bytes: {}\nrefs: {}\ncommits: {}\ntip_tree_bytes: {}\n",
                self.objects.expanded_bytes,
                self.objects.envelope_bytes,
                self.packed_bytes,
                self.refs,
                self.commits,
                self.tip_tree_bytes,
            ),
        );
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "components:\n  objects: {}\n  authority_db: {}\n  derived_index: {}\n  other: {}\n",
                self.components.objects,
                self.components.authority_db,
                self.components.derived_index,
                self.components.other,
            ),
        );
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "totals:\n  without_index: {}\n  with_index: {}\n",
                self.totals.without_index, self.totals.with_index,
            ),
        );
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "amplification:\n  a_obj: {}\n  a_total_without_index: {}\n  a_total_with_index: {}\n",
                format_optional_ratio_ppm(self.a_obj_ppm),
                format_optional_ratio_ppm(self.a_total_without_index_ppm),
                format_optional_ratio_ppm(self.a_total_with_index_ppm),
            ),
        );
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "import_admission: {}\n",
                if self.import_admission.admitted {
                    "admitted"
                } else {
                    "refused"
                }
            ),
        );
        for refusal in &self.import_admission.refusals {
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "  - {}: {} (observed={}, limit={})\n",
                    refusal.cause, refusal.message, refusal.observed, refusal.limit
                ),
            );
        }
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "model_version: {}\nelapsed_ms: {}\n",
                self.model_version, self.elapsed_ms
            ),
        );
        out
    }
}

/// Compute the exact FGOB on-disk overhead per object for `format` by running
/// `fgit_object_fabric::ObjectEnvelope::encode()` directly (no hard-coded constant).
pub fn fgob_per_object_envelope_bytes(format: GitHashAlgorithm) -> Result<u64, EstimateRefusal> {
    let namespace = crate::object_namespace(
        RepositoryId::from_bytes([0_u8; 16]),
        RepositoryIncarnationId::from_bytes([0_u8; 16]),
    );
    let dummy_oid = match format {
        GitHashAlgorithm::Sha1 => GitOid::from_hex(format, &"11".repeat(20)),
        GitHashAlgorithm::Sha256 => GitOid::from_hex(format, &"11".repeat(32)),
    }
    .map_err(|err| EstimateRefusal::EnvelopeEncoding {
        detail: err.to_string(),
    })?;
    let envelope = ObjectEnvelope::new(
        namespace,
        dummy_oid,
        ObjectKind::Blob,
        0,
        [0_u8; 32],
        crate::OBJECT_CODEC_NAMESPACE.to_vec(),
        [0_u8; 32],
        None,
        &SegmentLimits::default(),
    )
    .map_err(|err| EstimateRefusal::EnvelopeEncoding {
        detail: err.to_string(),
    })?;
    let encoded = envelope
        .encode()
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?;
    Ok(FGOB_PREFIX_BYTES.saturating_add(encoded.len() as u64))
}

/// Exact framing overhead for immutable batch microsegments (`segments/<ns>/*.seg`),
/// derived dynamically from `MicrosegmentBuilder` with zero hard-coded constants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatchSegmentFramingBytes {
    /// Fixed per-segment header + index header + footer bytes.
    pub per_segment_bytes: u64,
    /// Fixed per-record envelope + record frame + index entry bytes (excluding payload).
    pub per_record_bytes: u64,
}

/// Compute exact `Microsegment` framing overhead for `format` by building a
/// 1-record and 2-record segment directly through `fgit_object_fabric::MicrosegmentBuilder`.
pub fn batch_segment_framing_bytes(
    format: GitHashAlgorithm,
) -> Result<BatchSegmentFramingBytes, EstimateRefusal> {
    let namespace = crate::object_namespace(
        RepositoryId::from_bytes([0_u8; 16]),
        RepositoryIncarnationId::from_bytes([0_u8; 16]),
    );
    let limits = compacted_segment_limits(&SegmentLimits::default());
    let hasher = CryptoDigest;
    let empty_commitment = hasher
        .payload_commitment(ObjectKind::Blob, &[])
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?;
    let make_record = |fill_hex: &str| -> Result<SegmentRecordInput, EstimateRefusal> {
        let oid = match format {
            GitHashAlgorithm::Sha1 => GitOid::from_hex(format, &fill_hex.repeat(20)),
            GitHashAlgorithm::Sha256 => GitOid::from_hex(format, &fill_hex.repeat(32)),
        }
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?;
        let envelope = ObjectEnvelope::new(
            namespace.clone(),
            oid,
            ObjectKind::Blob,
            0,
            empty_commitment,
            crate::OBJECT_CODEC_NAMESPACE.to_vec(),
            empty_commitment,
            None,
            &limits,
        )
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?;
        Ok(SegmentRecordInput {
            envelope,
            payload: Vec::new(),
        })
    };

    let rec1 = make_record("11")?;
    let rec2 = make_record("22")?;

    let mut b1 = MicrosegmentBuilder::new(&hasher, limits.clone());
    b1.push(rec1.clone())
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?;
    let seg1_len = b1
        .build()
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?
        .as_bytes()
        .len() as u64;

    let mut b2 = MicrosegmentBuilder::new(&hasher, limits);
    b2.push(rec1)
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?;
    b2.push(rec2)
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?;
    let seg2_len = b2
        .build()
        .map_err(|err| EstimateRefusal::EnvelopeEncoding {
            detail: err.to_string(),
        })?
        .as_bytes()
        .len() as u64;

    let per_record_bytes = seg2_len.saturating_sub(seg1_len);
    let per_segment_bytes = seg1_len.saturating_sub(per_record_bytes);
    Ok(BatchSegmentFramingBytes {
        per_segment_bytes,
        per_record_bytes,
    })
}

/// Predict the FrankenGit stored footprint of a local Git source directory
/// without writing to the source, any storage root, or any temporary directory.
pub fn estimate_local_git_repository(
    source: &Path,
    live: &mut impl FnMut() -> bool,
) -> Result<FootprintEstimate, EstimateRefusal> {
    let started = Instant::now();
    let control = ImportControl::new(live);
    control.checkpoint()?;

    let layout = SourceLayout::resolve(source, &control)?;
    let repo_info = config::inspect_repository(layout.common_directory(), &control)?;
    let object_format = repo_info.object_format;

    let snapshot = layout.read_snapshot(object_format, MAX_IMPORT_REFS, &control)?;
    let mut reader = packs::EstimateObjectReader::open(
        layout.object_directories(),
        object_format,
        repo_info.has_shallow,
        repo_info.has_partial_clone,
        &control,
    )?;

    // Collect graph roots matching `fg import`: every direct/resolved snapshot ref
    // with its namespace-required object kind, plus detached HEAD if present.
    let mut required_kinds: HashMap<GitOid, Option<ObjectType>> = HashMap::new();
    let mut pending_queue: VecDeque<GitOid> = VecDeque::new();

    for (name, oid) in &snapshot.refs {
        control.checkpoint()?;
        let req_kind = fgit_git_object::required_ref_target_kind(name.as_bytes());
        enqueue_oid(
            *oid,
            req_kind,
            object_format,
            &mut required_kinds,
            &mut pending_queue,
        )?;
    }
    if let SourceHead::Detached(oid) = &snapshot.head {
        enqueue_oid(
            *oid,
            Some(ObjectType::Commit),
            object_format,
            &mut required_kinds,
            &mut pending_queue,
        )?;
    }

    let parse_cfg = parse_limits(object_format, 64 * 1024 * 1024);
    let mut visited_structural: HashSet<GitOid> = HashSet::new();
    let mut observed_kinds: HashMap<GitOid, ObjectType> = HashMap::new();
    let mut blob_sizes: HashMap<GitOid, u64> = HashMap::new();
    let mut by_kind = EstimateByKind::default();
    let mut expanded_bytes: u64 = 0;
    let mut max_object_bytes: u64 = 0;
    let mut oversized_for_segment_count: u64 = 0;
    let mut segmentable_payload_bytes: u64 = 0;
    let segment_object_limit = BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES as u64;
    let mut record_size = |size: u64| {
        expanded_bytes = expanded_bytes.saturating_add(size);
        max_object_bytes = max_object_bytes.max(size);
        if size > segment_object_limit {
            oversized_for_segment_count = oversized_for_segment_count.saturating_add(1);
        } else {
            segmentable_payload_bytes = segmentable_payload_bytes.saturating_add(size);
        }
    };
    let mut edges_left = MAX_ESTIMATE_GRAPH_EDGES;

    // Walk the complete reachable closure. Blobs are inspected by header only;
    // only commits, trees, and annotated tags have their bodies parsed.
    while let Some(oid) = pending_queue.pop_front() {
        control.checkpoint()?;
        if visited_structural.contains(&oid) || blob_sizes.contains_key(&oid) {
            if let (Some(Some(req)), Some(actual)) =
                (required_kinds.get(&oid), observed_kinds.get(&oid))
            {
                require_kind(oid, *req, *actual)?;
            }
            continue;
        }

        // Always inspect the header first so even an unconstrained ref or tag
        // pointing directly to a multi-gigabyte blob never loads the blob body.
        let (header_kind, header_size) = reader.inspect_object_header(oid, &control)?;
        if let Some(Some(req)) = required_kinds.get(&oid) {
            require_kind(oid, *req, header_kind)?;
        }

        if header_kind == ObjectType::Blob {
            blob_sizes.insert(oid, header_size);
            observed_kinds.insert(oid, ObjectType::Blob);
            by_kind.blob = by_kind.blob.saturating_add(1);
            record_size(header_size);
            continue;
        }

        let (actual_kind, body) = reader.load_structural_object(oid, &control)?;
        require_kind(oid, header_kind, actual_kind)?;
        let body_len = body.len() as u64;

        let parsed = parse_object_body(
            actual_kind,
            &body,
            AcceptanceProfile::GitCompatibleImport,
            &parse_cfg,
        )
        .map_err(|error| LooseGitImportRefusal::ObjectStructure(Box::new(error)))?;

        match &parsed {
            ParsedObject::Commit(commit) if commit.tree_reference().is_none() => {
                return Err(LooseGitImportRefusal::CommitTreeMissing(oid).into());
            }
            ParsedObject::Tag(tag)
                if tag.headers().iter().filter(|h| h.name == b"object").count() != 1 =>
            {
                return Err(LooseGitImportRefusal::TagObjectMissing(oid).into());
            }
            _ => {}
        }

        let edges = graph::references(
            object_format,
            &parsed,
            &body,
            &parse_cfg,
            &mut edges_left,
            &mut || control.is_live(),
        );
        let edges = control.after(edges, |code| LooseGitImportRefusal::ObjectGraph {
            identity: oid,
            code,
        })?;

        visited_structural.insert(oid);
        observed_kinds.insert(oid, actual_kind);
        match actual_kind {
            ObjectType::Commit => by_kind.commit = by_kind.commit.saturating_add(1),
            ObjectType::Tree => by_kind.tree = by_kind.tree.saturating_add(1),
            ObjectType::Tag => by_kind.tag = by_kind.tag.saturating_add(1),
            ObjectType::Blob => {}
        }
        record_size(body_len);

        for (child, child_kind) in edges {
            control.checkpoint()?;
            if let Some(&known) = observed_kinds.get(&child) {
                require_kind(child, child_kind, known)?;
                continue;
            }
            if child_kind == ObjectType::Blob {
                // Fast header-only leaf path: never enqueue blob bodies.
                if let Some(Some(prev)) = required_kinds.get(&child) {
                    require_kind(child, *prev, ObjectType::Blob)?;
                }
                required_kinds.insert(child, Some(ObjectType::Blob));
                let (actual_blob_kind, blob_size) =
                    reader.inspect_object_header(child, &control)?;
                require_kind(child, ObjectType::Blob, actual_blob_kind)?;
                blob_sizes.insert(child, blob_size);
                observed_kinds.insert(child, ObjectType::Blob);
                by_kind.blob = by_kind.blob.saturating_add(1);
                record_size(blob_size);
            } else {
                enqueue_oid(
                    child,
                    Some(child_kind),
                    object_format,
                    &mut required_kinds,
                    &mut pending_queue,
                )?;
            }
        }
    }

    // Revalidate the source layout and snapshot identically to `fg import`
    // before finalizing numbers so concurrent source mutations refuse cleanly.
    layout.revalidate(object_format, MAX_IMPORT_REFS, &snapshot, &control)?;

    let object_count = by_kind
        .commit
        .saturating_add(by_kind.tree)
        .saturating_add(by_kind.blob)
        .saturating_add(by_kind.tag);
    let per_object_envelope = fgob_per_object_envelope_bytes(object_format)?;
    let envelope_bytes = if object_count >= placement::SEGMENT_BATCH_MIN_OBJECTS as u64 {
        let seg_framing = batch_segment_framing_bytes(object_format)?;
        let segmented_count = object_count.saturating_sub(oversized_for_segment_count);
        let estimated_segments = if segmented_count == 0 {
            0
        } else {
            let by_records = segmented_count.div_ceil(BATCH_SEGMENT_MAX_RECORDS as u64);
            let by_raw_payload = segmentable_payload_bytes
                .max(1)
                .div_ceil(BATCH_SEGMENT_MAX_PAYLOAD_BYTES);
            let est_encoded = segmented_count
                .saturating_mul(placement::SEGMENT_ESTIMATED_OVERHEAD_PER_OBJECT as u64)
                .saturating_add(segmentable_payload_bytes);
            let by_encoded = est_encoded
                .max(1)
                .div_ceil(placement::SEGMENT_TARGET_ENCODED_BYTES as u64);
            by_records.max(by_raw_payload).max(by_encoded).max(1)
        };
        oversized_for_segment_count
            .saturating_mul(per_object_envelope)
            .saturating_add(segmented_count.saturating_mul(seg_framing.per_record_bytes))
            .saturating_add(estimated_segments.saturating_mul(seg_framing.per_segment_bytes))
    } else {
        object_count.saturating_mul(per_object_envelope)
    };
    let objects_component = expanded_bytes.saturating_add(envelope_bytes);

    // Walk the HEAD tip tree (reusing cached structural trees + blob_sizes,
    // zero blob body reads) to measure tip_tree_bytes and indexable files.
    let tip_commit = select_tip_commit(&snapshot.head, &snapshot.refs);
    let tip_stats = if let Some(commit_oid) = tip_commit {
        measure_tip_tree(
            commit_oid,
            object_format,
            &parse_cfg,
            &mut reader,
            &blob_sizes,
            &control,
        )?
    } else {
        TipTreeStats::default()
    };

    let packed_bytes = reader.packed_bytes();
    let other_component =
        predict_received_pack_cache_bytes(&reader.pack_summaries(), object_format);

    let canonical_refs = build_canonical_ref_state(&snapshot.head, &snapshot.refs);
    let authority_db_component =
        predict_authority_db_bytes(object_format, object_count, &canonical_refs)?;
    let derived_index_component = predict_derived_index_bytes(tip_stats, by_kind.commit);

    let total_without_index = objects_component
        .saturating_add(authority_db_component)
        .saturating_add(other_component);
    let total_with_index = total_without_index.saturating_add(derived_index_component);

    let a_obj_ppm = ratio_ppm(objects_component, packed_bytes);
    let a_total_without_index_ppm = ratio_ppm(total_without_index, packed_bytes);
    let a_total_with_index_ppm = ratio_ppm(total_with_index, packed_bytes);

    let import_admission = evaluate_import_admission(
        AdmissionCheckInput {
            format: object_format,
            object_count,
            expanded_bytes,
            max_object_bytes,
            ref_count: snapshot.refs.len() as u64,
            head: &snapshot.head,
            canonical_refs: &canonical_refs,
        },
        &control,
    )?;

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(FootprintEstimate {
        object_format,
        objects: EstimateObjects {
            count: object_count,
            by_kind,
            expanded_bytes,
            envelope_bytes,
        },
        packed_bytes,
        refs: snapshot.refs.len() as u64,
        commits: by_kind.commit,
        tip_tree_bytes: tip_stats.tip_tree_bytes,
        components: EstimateComponents {
            objects: objects_component,
            authority_db: authority_db_component,
            derived_index: derived_index_component,
            other: other_component,
        },
        totals: EstimateTotals {
            with_index: total_with_index,
            without_index: total_without_index,
        },
        a_obj_ppm,
        a_total_with_index_ppm,
        a_total_without_index_ppm,
        import_admission,
        model_version: ESTIMATE_MODEL_VERSION,
        elapsed_ms,
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct TipTreeStats {
    tip_tree_bytes: u64,
    indexable_tip_bytes: u64,
    tip_files: u64,
}

fn select_tip_commit(head: &SourceHead, refs: &BTreeMap<RefName, GitOid>) -> Option<GitOid> {
    match head {
        SourceHead::Branch(branch) => refs.get(branch).copied(),
        SourceHead::Detached(oid) => Some(*oid),
    }
    .or_else(|| {
        refs.iter()
            .find(|(name, _)| name.as_bytes().starts_with(b"refs/heads/"))
            .map(|(_, oid)| *oid)
    })
}

fn measure_tip_tree(
    commit_oid: GitOid,
    object_format: GitHashAlgorithm,
    parse_cfg: &ParseLimits,
    reader: &mut packs::EstimateObjectReader,
    blob_sizes: &HashMap<GitOid, u64>,
    control: &ImportControl<'_>,
) -> Result<TipTreeStats, EstimateRefusal> {
    let (kind, commit_body) = reader.load_structural_object(commit_oid, control)?;
    if kind != ObjectType::Commit {
        return Ok(TipTreeStats::default());
    }
    let parsed = parse_object_body(
        ObjectType::Commit,
        &commit_body,
        AcceptanceProfile::GitCompatibleImport,
        parse_cfg,
    )
    .map_err(|error| LooseGitImportRefusal::ObjectStructure(Box::new(error)))?;
    let ParsedObject::Commit(commit) = parsed else {
        return Ok(TipTreeStats::default());
    };
    let Some(tree_hex) = commit.tree_reference() else {
        return Ok(TipTreeStats::default());
    };
    let Some(root_tree) = super::graph::parse_commit_oid_hex(object_format, tree_hex) else {
        return Ok(TipTreeStats::default());
    };

    const MAX_TREE_DEPTH: usize = 256;
    let mut stats = TipTreeStats::default();
    let mut stack = vec![(root_tree, 0_usize)];

    while let Some((tree_oid, depth)) = stack.pop() {
        control.checkpoint()?;
        if depth > MAX_TREE_DEPTH || stats.tip_files >= MAX_IMPORT_OBJECTS as u64 {
            break;
        }
        let (t_kind, t_body) = reader.load_structural_object(tree_oid, control)?;
        if t_kind != ObjectType::Tree {
            continue;
        }
        let entries =
            fgit_git_object::parse_tree(&t_body, AcceptanceProfile::GitCompatibleImport, parse_cfg)
                .map_err(|error| LooseGitImportRefusal::ObjectStructure(Box::new(error)))?;
        for entry in entries {
            control.checkpoint()?;
            let Ok(mode_str) = std::str::from_utf8(&entry.mode) else {
                continue;
            };
            let Ok(mode) = u32::from_str_radix(mode_str, 8) else {
                continue;
            };
            if mode == 0o160000 {
                continue;
            }
            let child_oid = oid_from_raw(object_format, &entry.object_id)?;
            if entry.is_tree() {
                stack.push((child_oid, depth.saturating_add(1)));
            } else if mode == 0o100644 || mode == 0o100755 {
                let size = blob_sizes.get(&child_oid).copied().unwrap_or(0);
                stats.tip_tree_bytes = stats.tip_tree_bytes.saturating_add(size);
                stats.tip_files = stats.tip_files.saturating_add(1);
                if size <= DERIVED_INDEX_SINGLE_FILE_CAP_BYTES {
                    stats.indexable_tip_bytes = stats.indexable_tip_bytes.saturating_add(size);
                }
            }
        }
    }
    Ok(stats)
}

fn predict_received_pack_cache_bytes(
    packs: &[packs::PackMetadataSummary],
    object_format: GitHashAlgorithm,
) -> u64 {
    let mut remaining = RECEIVED_PACK_CACHE_MAX_BYTES;
    let mut admitted_entries = 0_usize;
    let mut total_persisted = 0_u64;
    let per_object_hint = (object_format.digest_len() as u64).saturating_add(9);

    for pack in packs {
        if !pack.all_entries_reachable
            || pack.raw_pack_bytes == 0
            || pack.object_count == 0
            || pack.raw_pack_bytes > RECEIVED_PACK_CAPTURE_MAX_BYTES
            || admitted_entries >= RECEIVED_PACK_MAX_ENTRIES
        {
            continue;
        }
        let charge = (pack.object_count as u64)
            .saturating_mul(RECEIVED_PACK_OBJECT_OVERHEAD)
            .saturating_add(RECEIVED_PACK_ENTRY_OVERHEAD)
            .saturating_add(pack.raw_pack_bytes);
        if charge > remaining {
            continue;
        }
        remaining = remaining.saturating_sub(charge);
        admitted_entries += 1;
        let persisted = RECEIVED_PACK_PERSIST_FRAMING
            .saturating_add(pack.raw_pack_bytes)
            .saturating_add((pack.object_count as u64).saturating_mul(per_object_hint));
        total_persisted = total_persisted.saturating_add(persisted);
    }
    total_persisted
}

fn predict_authority_db_bytes(
    format: GitHashAlgorithm,
    object_count: u64,
    refs: &CanonicalRefState,
) -> Result<u64, EstimateRefusal> {
    let empty_closure = encode_body(&PermittedObjectClosure::default()).map_err(|err| {
        LooseGitImportRefusal::PublicationMetadataInvalid {
            body: "object-closure",
            source: Box::new(err),
        }
    })?;
    let mut alg_enc = Encoder::new();
    alg_enc.write_git_hash_algorithm(format);
    let id_width = (alg_enc.as_bytes().len() + format.digest_len()) as u64;
    let closure_bytes =
        (empty_closure.len() as u64).saturating_add(object_count.saturating_mul(id_width));

    let ref_bytes = encode_body(refs)
        .map(|b| b.len() as u64)
        .unwrap_or_else(|_| (refs.refs().len() as u64).saturating_mul(64));

    // Table copy + active WAL copy + ~5% B-tree page framing overhead.
    let dynamic_bytes = closure_bytes.saturating_add(ref_bytes).saturating_mul(21) / 10;
    Ok(AUTHORITY_DB_BASE_BYTES.saturating_add(dynamic_bytes))
}

const fn predict_derived_index_bytes(tip: TipTreeStats, commits: u64) -> u64 {
    let lexical = tip
        .indexable_tip_bytes
        .saturating_mul(DERIVED_INDEX_DENSITY_NUM)
        / DERIVED_INDEX_DENSITY_DEN;
    let file_meta = tip
        .tip_files
        .saturating_mul(DERIVED_INDEX_PER_TIP_FILE_BYTES);
    let graph = commits.saturating_mul(DERIVED_INDEX_PER_COMMIT_BYTES);
    DERIVED_INDEX_BASE_BYTES
        .saturating_add(lexical)
        .saturating_add(file_meta)
        .saturating_add(graph)
}

struct AdmissionCheckInput<'a> {
    format: GitHashAlgorithm,
    object_count: u64,
    expanded_bytes: u64,
    max_object_bytes: u64,
    ref_count: u64,
    head: &'a SourceHead,
    canonical_refs: &'a CanonicalRefState,
}

fn evaluate_import_admission(
    input: AdmissionCheckInput<'_>,
    control: &ImportControl<'_>,
) -> Result<ImportAdmission, EstimateRefusal> {
    let AdmissionCheckInput {
        format,
        object_count,
        expanded_bytes,
        max_object_bytes,
        ref_count,
        head,
        canonical_refs,
    } = input;
    let mut refusals = Vec::new();

    if max_object_bytes > crate::DEFAULT_MAX_OBJECT_BYTES {
        refusals.push(ImportAdmissionRefusal {
            cause: "ObjectSizeLimit",
            observed: max_object_bytes,
            limit: crate::DEFAULT_MAX_OBJECT_BYTES,
            message: format!(
                "largest reachable object ({max_object_bytes} bytes) exceeds fg import per-object limit ({} bytes)",
                crate::DEFAULT_MAX_OBJECT_BYTES
            ),
        });
    }

    if expanded_bytes > MAX_IMPORT_EXPANDED_BYTES {
        refusals.push(ImportAdmissionRefusal {
            cause: "TotalExpandedLimit",
            observed: expanded_bytes,
            limit: MAX_IMPORT_EXPANDED_BYTES,
            message: format!(
                "expanded reachable object bytes ({expanded_bytes}) exceed largest fg import profile ({MAX_IMPORT_EXPANDED_BYTES} bytes / {} MiB)",
                MAX_IMPORT_EXPANDED_BYTES / (1024 * 1024)
            ),
        });
    }

    let max_commands = MAX_ADMISSION_COMMANDS as u64;
    if ref_count > max_commands {
        refusals.push(ImportAdmissionRefusal {
            cause: "CommandLimitExceeded",
            observed: ref_count,
            limit: max_commands,
            message: format!(
                "source ref count ({ref_count}) exceeds fg import admission command limit ({max_commands})"
            ),
        });
    }

    let max_objects = MAX_IMPORT_OBJECTS as u64;
    if object_count > max_objects {
        refusals.push(ImportAdmissionRefusal {
            cause: "ObjectLimitExceeded",
            observed: object_count,
            limit: max_objects,
            message: format!(
                "reachable object count ({object_count}) exceeds fg import object limit ({max_objects})"
            ),
        });
    }

    match metadata::preflight(
        format,
        usize::try_from(object_count).unwrap_or(usize::MAX),
        canonical_refs,
        DEFAULT_AUTHORITY_BODY_BYTES,
        control,
    ) {
        Ok(()) => {}
        Err(LooseGitImportRefusal::PublicationMetadataTooLarge {
            body,
            observed,
            limit,
        }) => {
            refusals.push(ImportAdmissionRefusal {
                cause: "PublicationMetadataTooLarge",
                observed,
                limit,
                message: format!(
                    "canonical {body} metadata ({observed} bytes) exceeds publication metadata limit ({limit} bytes)"
                ),
            });
        }
        Err(other) => return Err(other.into()),
    }

    if matches!(head, SourceHead::Detached(_)) {
        refusals.push(ImportAdmissionRefusal {
            cause: "HeadNotSymbolic",
            observed: 1,
            limit: 0,
            message: "source HEAD is detached; unmapped fg import requires a symbolic refs/heads/* HEAD (mapped fetch --map accepts detached HEAD)".to_owned(),
        });
    }

    Ok(ImportAdmission {
        admitted: refusals.is_empty(),
        refusals,
    })
}

fn build_canonical_ref_state(
    head: &SourceHead,
    refs: &BTreeMap<RefName, GitOid>,
) -> CanonicalRefState {
    match head {
        SourceHead::Branch(target) => {
            CanonicalRefState::new_with_head_target(refs.clone(), target.clone())
                .unwrap_or_else(|_| CanonicalRefState::new(refs.clone()))
        }
        SourceHead::Detached(_) => CanonicalRefState::new(refs.clone()),
    }
}

fn enqueue_oid(
    id: GitOid,
    kind: Option<ObjectType>,
    format: GitHashAlgorithm,
    required: &mut HashMap<GitOid, Option<ObjectType>>,
    pending: &mut VecDeque<GitOid>,
) -> Result<(), EstimateRefusal> {
    if id.is_zero() || id.algorithm() != format {
        return Err(LooseGitImportRefusal::ObjectGraph {
            identity: id,
            code: RefusalCode::ObjectHeaderInvalid,
        }
        .into());
    }
    if let Some(prev) = required.get_mut(&id) {
        if let (Some(first), Some(next)) = (*prev, kind) {
            require_kind(id, first, next)?;
        }
        if prev.is_none() {
            *prev = kind;
        }
        return Ok(());
    }
    required.insert(id, kind);
    pending.push_back(id);
    Ok(())
}

fn require_kind(
    id: GitOid,
    expected: ObjectType,
    actual: ObjectType,
) -> Result<(), EstimateRefusal> {
    if expected == actual {
        Ok(())
    } else {
        Err(LooseGitImportRefusal::ObjectGraph {
            identity: id,
            code: RefusalCode::EvidenceInvalid,
        }
        .into())
    }
}

fn oid_from_raw(format: GitHashAlgorithm, raw: &[u8]) -> Result<GitOid, EstimateRefusal> {
    let mut hex = String::with_capacity(raw.len() * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in raw {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    GitOid::from_hex(format, &hex).map_err(|_| {
        let zero = match format {
            GitHashAlgorithm::Sha1 => GitOid::Sha1(GitOidSha1::from_bytes([0_u8; 20])),
            GitHashAlgorithm::Sha256 => GitOid::Sha256(GitOidSha256::from_bytes([0_u8; 32])),
        };
        LooseGitImportRefusal::ObjectGraph {
            identity: zero,
            code: RefusalCode::ObjectHeaderInvalid,
        }
        .into()
    })
}

fn ratio_ppm(numerator: u64, denominator: u64) -> Option<u128> {
    if denominator == 0 {
        return None;
    }
    Some(
        u128::from(numerator)
            .saturating_mul(1_000_000)
            .saturating_add(u128::from(denominator) / 2)
            / u128::from(denominator),
    )
}

fn format_optional_ratio_ppm(ppm: Option<u128>) -> String {
    match ppm {
        None => "null".to_owned(),
        Some(v) => format!("{}.{:06}", v / 1_000_000, v % 1_000_000),
    }
}

fn json_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
