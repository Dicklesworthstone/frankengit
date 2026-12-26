#![forbid(unsafe_code)]

//! Safe, bounded parsing and reconstruction primitives for Git pack v2 and
//! idx v1/v2 files. This crate deliberately does not implement DEFLATE or Git
//! hashing: callers supply those dependency-owned operations at the
//! quarantine boundary.

pub mod binary_patch;
mod bitmap;
mod bundle;
mod bundle_uri;
mod celf_bitmap;
mod commit_graph;
mod delta;
pub mod delta_arborescence;
mod fst_table;
pub mod full_bundle;
mod idx;
mod idx_write;
mod midx;
mod pack;
mod reachability;
mod reader;
mod roaring;
mod scan;
mod stream;
mod surf_filter;
mod verify;
mod writer;

pub use bitmap::{
    PackBitmapCompleteness, PackBitmapLimits, PackBitmapProfile, PackBitmapRefusal,
    PackBitmapSource, PackBitmapV1, PackBitmapV1Receipt, PackBitmapVerification,
};
pub use bundle::{
    BundleProfile, BundleReference, BundleSource, BundleV2, BundleV2Limits, BundleV2Receipt,
    BundleV2Refusal, QuarantinedBundleV2,
};
pub use bundle_uri::{
    BundleUriCompleteness, BundleUriEntry, BundleUriLimits, BundleUriListReceipt, BundleUriListV1,
    BundleUriProfile, BundleUriReadLimits, BundleUriRefusal, BundleUriVerification,
    QuarantinedBundleUriEntry, QuarantinedBundleUriListV1,
};
pub use celf_bitmap::{
    BitmapSelectionPolicy, CELF_CERT_SCHEMA, CelfCommitNode, CelfQueryTip, CelfRefusal,
    EffectiveSelectionMode, KNAPSACK_CELF_GUARANTEE_PPM, MAX_CELF_COMMITS, MAX_CELF_EVAL_BUDGET,
    SelectedBitmapCommit, SubmodularMarginalGainCertificate, UNIFORM_CELF_GUARANTEE_PPM,
    build_celf_nodes_from_commit_graph, evaluate_walk_avoidance_objective,
    select_bitmap_commits_celf,
};
pub use commit_graph::{
    CommitGraphCompleteness, CommitGraphInput, CommitGraphLimits, CommitGraphProfile,
    CommitGraphRefusal, CommitGraphSource, CommitGraphV1, CommitGraphV1Receipt,
    CommitGraphVerification,
};
pub use delta::{
    CacheSpill, CachedResolver, DeltaBase, DeltaObject, DeltaStreamIo, ExternalBaseLookup,
    IdentifiedPackEntries, PackObject, ResidentCache, ResolutionBudget, STREAM_DELTA_CHUNK_BYTES,
    ScalarResolver, SpillHandle, StreamDeltaError, apply_delta,
    apply_delta_streamed_to_charged_base_with_budget, apply_delta_to_charged_base_with_budget,
    apply_delta_with_budget, delta_declared_sizes,
};
/// The bounded compression primitives shared by pack and transport envelopes.
/// Adapters use the same admitted decoder rather than a second DEFLATE engine.
pub use delta_arborescence::{
    ARBORESCENCE_SKETCH_SIZE, ArborescenceClusterPlan, ArborescenceClusterStats,
    ArborescenceConfig, ArborescenceEmissionDelta, ArborescenceEmissionItem,
    ArborescenceFallbackReason, ArborescenceRefusal, ArborescenceSolution,
    DEFAULT_ARBORESCENCE_OUT_DEGREE, DeltaBaseMode, DepthBoundedArborescence, DirectedGraphEdge,
    MAX_ARBORESCENCE_DELTA_DEPTH, MAX_ARBORESCENCE_WORKSPACE_BYTES, chu_liu_edmonds_arborescence,
    enforce_max_delta_depth, plan_cluster_delta_arborescence, validate_arborescence_plan,
};
/// The bounded compression primitives shared by pack and transport envelopes.
/// Adapters use the same admitted decoder rather than a second DEFLATE engine.
pub use fgit_deflate::{
    CancellationProbe, InflateLimits, InflateRefusal, Inflater, Resource as InflateResource,
    StreamProgress,
};
pub use fgit_types::native::{GitHashAlgorithm as ObjectFormat, GitOid as ObjectId};
pub use fst_table::{
    FstRefPathTable, FstRefusal, FstTableBuilder, MAX_FST_BYTES, MAX_FST_KEY_BYTES,
};
pub use idx::{
    IdxChecksumVerifier, IdxEntry, IdxV2, SourcePackIndex, SourcePackIndexEntry,
    validate_idx_checksum, validate_idx_entry_crc, validate_idx_pack_count,
};
pub use idx_write::{StreamPackIndexEntry, build_pack_index_v2, build_streamed_pack_index_v2};
pub use midx::{
    MidxCompleteness, MidxLimits, MidxLocation, MidxProfile, MidxRefusal, MidxSource, MidxV1,
    MidxV1Receipt, MidxVerification,
};
pub use pack::{
    EntryKind, PackEntryHeader, PackHeader, PackTrailerVerifier, ParsedDeltaBase,
    decode_entry_header, decode_ofs_delta_base, parse_delta_base, parse_pack_header,
    split_pack_trailer, validate_object_count, validate_pack_trailer,
    validate_pack_trailer_with_deadline,
};
pub use reachability::{
    ClosureFallbackReason, ClosureFilter, ClosureMode, ClosureQuery, ClosureResult,
    ClosureTelemetry, MAX_BITMAP_BUILD_TIME_MS, MAX_BITMAP_MEMORY_BYTES, MAX_COMMIT_SELECT_COUNT,
    MemoryObjectGraph, ReachabilityBitmapIndexV2, ReachabilityBitmapLimits, ReachabilityGraphNode,
    ReachabilityIndexRefusal, ReachabilityObjectGraph, bfs_reference_closure,
    compute_upload_pack_closure, compute_upload_pack_closure_from_file, sorted_oids_sha256_hex,
};
pub use reader::{
    QuarantinedEntry, QuarantinedPack, RetainedPackBytes, parse_quarantined_pack,
    read_verified_pack, read_verified_pack_owned,
};
pub use roaring::{
    BITSET_WORDS, Container, MAX_ROARING_BYTES, ROARING_ARRAY_MAX_LEN, RoaringBitmap,
    RoaringRefusal, Run16,
};
pub use scan::{PackBoundaryScanner, ScanStatus};
pub use stream::{
    STREAM_PACK_CHUNK_BYTES, StreamPackEntry, StreamPackEntryEnd, StreamPackEntryStart,
    StreamPackError, StreamPackEvent, StreamPackReceipt, read_streamed_pack,
    read_streamed_pack_chunks,
};
pub use surf_filter::{
    MAX_SURF_BYTES, MAX_SURF_KEY_BYTES, MAX_SURF_KEYS, SURF_MAGIC, SURF_VERSION, SurfRangeFilter,
    SurfRefusal, point_lookup_with_exact_fallback, range_exists_with_exact_fallback,
};
pub use verify::{
    NativeChecksumVerifier, object_type_from_base_entry, verify_base_entry, verify_native_object,
    verify_native_object_structure, verify_native_object_structure_with_detector,
    verify_native_object_with_detector,
};
pub use writer::{
    CanonicalBlobReader, CanonicalBlobStream, CanonicalObjectSource, CanonicalPackObject,
    DeltaSearch, DeltaWorkBudget, DeterministicPackEncoder, IndexedDeltaBase,
    MAX_THIN_BASES_PER_TARGET, MAX_WINNOWED_INDEX_BYTES, MaterializedPack, MemoizedPackEncoder,
    PackArtifactSink, PackCacheStats, PackComputationCache, PackEntryEncoder, PackEvictionPolicy,
    PackOrderKey, PackOrderingSource, PackPlan, PackPlanEntry, PackPlanner, PackWriteError,
    PackWriteProfile, PackWriteReceipt, PackWriter, PlannedDelta, PlannedDeltaBase, ThinBase,
    WINNOWING_WINDOW_BYTES, basename_path_hash, encode_delta_program,
};

use std::error::Error;
use std::fmt;

/// Git accepts either case in a commit's tree and parent headers. Normalize
/// only a bounded copy. The original bytes still determine the commit ID.
fn commit_reference(format: ObjectFormat, bytes: &[u8]) -> Option<ObjectId> {
    let mut scratch = [0_u8; 64];
    let hex = scratch.get_mut(..format.digest_len() * 2)?;
    if bytes.len() != hex.len() {
        return None;
    }
    hex.copy_from_slice(bytes);
    hex.make_ascii_lowercase();
    ObjectId::from_hex(format, std::str::from_utf8(hex).ok()?).ok()
}

pub(crate) fn object_id_from_bytes(
    format: ObjectFormat,
    bytes: &[u8],
) -> Result<ObjectId, PackError> {
    use fgit_types::native::{GitOidSha1, GitOidSha256};

    match format {
        ObjectFormat::Sha1 => {
            let array: [u8; 20] = bytes.try_into().map_err(|_| PackError::ObjectIdLength {
                expected: 20,
                actual: bytes.len(),
            })?;
            Ok(GitOidSha1::from_bytes(array).into())
        }
        ObjectFormat::Sha256 => {
            let array: [u8; 32] = bytes.try_into().map_err(|_| PackError::ObjectIdLength {
                expected: 32,
                actual: bytes.len(),
            })?;
            Ok(GitOidSha256::from_bytes(array).into())
        }
    }
}

/// Limits that must be selected by the quarantine caller before parsing or
/// resolving untrusted pack material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackLimits {
    pub max_input_bytes: usize,
    pub max_entries: u32,
    pub max_object_bytes: usize,
    pub max_delta_depth: usize,
    pub max_delta_fanout: usize,
    pub max_total_expanded_bytes: usize,
    /// Maximum output/input ratio accepted while streaming one DEFLATE member.
    ///
    /// This does not apply to delta programs: a delta copy instruction can
    /// legitimately reconstruct a large object from a few bytes. Delta
    /// reconstruction is instead bounded by object, aggregate, depth, and
    /// work limits before its result allocation.
    pub max_expansion_ratio: usize,
    pub max_delta_work: usize,
    /// Decompression steps that one object may take. The decoder counts one
    /// for each Huffman bit and one for each decoded item, so a byte takes at
    /// most 16 (one literal with the longest code) and in ordinary streams 1 to
    /// 9. The default allows 16 for each byte of the default `max_object_bytes`.
    /// A stream of longest codes that fills the object limit exactly is refused,
    /// because the description of the codes takes steps too; no ordinary encoder
    /// writes one, since the plain bytes are shorter.
    ///
    /// This does not bound a pack. The steps of all objects together are at
    /// most about three for each bit of input, which `max_input_bytes` limits.
    /// A caller that raises the object limit uses [`Self::raised_to_object`].
    pub max_inflate_work: u64,
    pub max_cached_bytes: usize,
    pub max_index_entries: usize,
}

const DEFAULT_DELTA_WORK: usize = 256 * 1024 * 1024;

impl Default for PackLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024 * 1024,
            max_entries: 1_000_000,
            max_object_bytes: 32 * 1024 * 1024,
            max_delta_depth: 64,
            max_delta_fanout: 4096,
            max_total_expanded_bytes: 128 * 1024 * 1024,
            // Git 2.54.0 corpus evidence includes a 2,757:1 delta and an
            // incremental inflater observation of 2,582:1. Keep a bounded
            // DEFLATE admission policy without treating ordinary Git output
            // as a bomb; object and aggregate byte limits remain independent.
            max_expansion_ratio: 16 * 1024,
            max_delta_work: DEFAULT_DELTA_WORK,
            max_inflate_work: 512 * 1024 * 1024,
            max_cached_bytes: 128 * 1024 * 1024,
            max_index_entries: 1_000_000,
        }
    }
}

impl PackLimits {
    /// These limits for objects of up to `bytes`. The decompression steps grow
    /// in the same proportion as the object limit; otherwise a file within the
    /// new limit would still be refused (frankengit-j0cs5). A limit that already
    /// allows `bytes` stays as it is, and so does every total.
    #[must_use]
    pub fn raised_to_object(mut self, bytes: usize) -> Self {
        if bytes > self.max_object_bytes {
            let before = self.max_object_bytes.max(1) as u128;
            let steps = u128::from(self.max_inflate_work)
                .saturating_mul(bytes as u128)
                .div_ceil(before);
            self.max_inflate_work = u64::try_from(steps).unwrap_or(u64::MAX);
            self.max_object_bytes = bytes;
        }
        self
    }

    /// The delta work that a pack of ordinary history within these limits needs.
    ///
    /// A delta costs its base and its result, and one base can serve many
    /// deltas, so the sum has no strict bound in terms of the content. Six real
    /// repositories with 4 to 187 GiB of content cost 0.8 to 1.99 times their
    /// content. A large file that is rebuilt through a disk file costs its base
    /// once more, and an import reads trees, commits and tags again. Four times
    /// the content covers all of that. In addition each entry costs one step in
    /// every pass, and there is one pass more than the longest chain has deltas.
    ///
    /// An incremental pack can also build on objects of the existing history,
    /// which these limits do not count: a small change to a file of 33 MiB costs
    /// 33 MiB. So the value is never below the default.
    ///
    /// The work of a hostile pack stays proportional to what the caller allowed.
    /// A caller that raises `max_total_expanded_bytes` or `max_entries` sets
    /// `max_delta_work` to this value again. Otherwise the fixed default ends
    /// the command long before the raised limit (frankengit-48u0z).
    #[must_use]
    pub const fn ample_delta_work(&self) -> usize {
        let work = self
            .max_total_expanded_bytes
            .saturating_mul(4)
            .saturating_add(
                (self.max_entries as usize).saturating_mul(self.max_delta_depth.saturating_add(2)),
            );
        if work < DEFAULT_DELTA_WORK {
            DEFAULT_DELTA_WORK
        } else {
            work
        }
    }

    pub(crate) const fn input(&self, actual: usize) -> Result<(), PackError> {
        if actual > self.max_input_bytes {
            return Err(PackError::InputLimit {
                actual,
                limit: self.max_input_bytes,
            });
        }
        Ok(())
    }

    pub(crate) const fn object_size(&self, actual: usize) -> Result<(), PackError> {
        if actual > self.max_object_bytes {
            return Err(PackError::ObjectSizeLimit {
                actual,
                limit: self.max_object_bytes,
            });
        }
        Ok(())
    }
}

/// Caller-owned time/cancellation boundary. Parsers call this before each
/// allocation and bounded unit of work; an expired deadline becomes a stable
/// typed refusal rather than an ambient timeout.
pub trait Deadline {
    fn checkpoint(&mut self) -> bool;
}

impl<F> Deadline for F
where
    F: FnMut() -> bool,
{
    fn checkpoint(&mut self) -> bool {
        self()
    }
}

pub(crate) fn checkpoint(deadline: &mut (impl Deadline + ?Sized)) -> Result<(), PackError> {
    if deadline.checkpoint() {
        Ok(())
    } else {
        Err(PackError::DeadlineExceeded)
    }
}

/// Typed refusal/error results for all supported pack and index boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    InputLimit {
        actual: usize,
        limit: usize,
    },
    EntryCountLimit {
        actual: u32,
        limit: u32,
    },
    ObjectSizeLimit {
        actual: usize,
        limit: usize,
    },
    TotalExpandedLimit {
        actual: usize,
        limit: usize,
    },
    ObjectIdLength {
        expected: usize,
        actual: usize,
    },
    Truncated {
        context: &'static str,
    },
    InvalidPackSignature,
    UnsupportedPackVersion(u32),
    InvalidEntryType(u8),
    InvalidVarint {
        context: &'static str,
    },
    IntegerOverflow {
        context: &'static str,
    },
    InvalidOfsDelta,
    InvalidDeltaInstruction,
    DeltaBaseSizeMismatch {
        declared: usize,
        actual: usize,
    },
    DeltaResultSizeLimit {
        declared: usize,
        limit: usize,
    },
    DeltaResultSizeMismatch {
        declared: usize,
        actual: usize,
    },
    DeltaCopyOutOfRange {
        offset: usize,
        length: usize,
        base_len: usize,
    },
    DeltaDepthLimit {
        depth: usize,
        limit: usize,
    },
    DeltaFanoutLimit {
        fanout: usize,
        limit: usize,
    },
    DeltaCycle,
    MissingDeltaBase,
    DuplicateObjectOffset(u64),
    DuplicateObjectId,
    DeltaWorkLimit {
        attempted: usize,
        limit: usize,
    },
    TrailerChecksumMismatch,
    IndexChecksumMismatch,
    IndexEntryCrcMismatch {
        expected: u32,
        actual: u32,
    },
    ObjectCountMismatch {
        declared: u32,
        actual: u32,
    },
    InflatedEntrySizeMismatch {
        declared: usize,
        actual: usize,
    },
    Inflate(fgit_deflate::InflateRefusal),
    ObjectParse(fgit_git_object::ObjectError),
    ObjectFormatMismatch {
        expected: ObjectFormat,
        actual: ObjectFormat,
    },
    NativeObjectIdMismatch,
    DeltaObjectTypeUnavailable,
    UntypedInPackBase,
    UntypedExternalDeltaBase,
    TrailingPackData,
    AllocationFailed {
        requested: usize,
    },
    DeadlineExceeded,
    InvalidIndexSignature,
    UnsupportedIndexVersion(u32),
    InvalidIndexFanout,
    InvalidIndexOrdering,
    InvalidLargeOffset {
        index: usize,
    },
    TrailingIndexBytes,
}

impl fmt::Display for PackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(limit) = self.inflate_work_limit() {
            return write!(
                formatter,
                "one object needs more than {limit} decompression steps"
            );
        }
        write!(formatter, "{self:?}")
    }
}

impl PackError {
    /// The number of decompression steps that was not enough for one object,
    /// if that is what ended the reading.
    #[must_use]
    pub const fn inflate_work_limit(&self) -> Option<u64> {
        match self {
            Self::Inflate(InflateRefusal::ResourceLimit {
                resource: InflateResource::WorkUnits,
                limit,
                ..
            }) => Some(*limit),
            _ => None,
        }
    }
}

impl Error for PackError {}
