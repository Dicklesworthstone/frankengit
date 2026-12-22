//! Read-only loose and packed Git object header/size inspector for `fg estimate`.
//!
//! Blobs are NEVER reconstructed or buffered in memory:
//! - Loose objects stream-inflate only up to the first NUL byte (`"<type> <size>\0"`).
//! - Non-delta pack entries read only the pack entry varint header (zero inflate).
//! - `OFS_DELTA` and `REF_DELTA` pack entries resolve their base `ObjectType` by
//!   walking entry-header type tags only (zero inflate) and stream-inflate only the
//!   first two LEB128 varints (`base_size`, `result_size`) of the delta program
//!   (<= 24 decoded bytes).
//!
//! Only structural graph objects (commits, trees, and annotated tags) are decoded
//! into memory (under a bounded 32 MiB structural cache) so their reachability edges
//! and native identities can be verified.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use fgit_crypto::{DigestHasher, Sha1Hasher, Sha256Hasher};
use fgit_deflate::{InflateLimits, Inflater, StreamProgress};
use fgit_git_object::ObjectType;
use fgit_pack::{
    EntryKind, NativeChecksumVerifier, PackError, PackLimits, ParsedDeltaBase, SourcePackIndex,
    apply_delta, decode_entry_header, parse_delta_base, parse_pack_header,
};
use fgit_types::{GitHashAlgorithm, GitOid};

use super::EstimateRefusal;
use crate::loose_import::control::ImportControl;
use crate::loose_import::object_dirs::ObjectDirectories;
use crate::loose_import::source_io::{
    BoundedInputClass, bounded_directory_entries_with_budget, io_refusal,
    is_git_temporary_pack_file, is_ignored_pack_accelerator, open_regular_bounded, pack_refusal,
    path_metadata, read_regular_bounded, require_directory,
};
use crate::loose_import::{
    LooseGitImportRefusal, MAX_IMPORT_DIRECTORY_ENTRIES, MAX_IMPORT_INDEX_FILE_BYTES,
    MAX_IMPORT_PACKS, MAX_IMPORT_TOTAL_INDEX_BYTES,
};

const HASH_CHUNK_BYTES: usize = 64 * 1024;
const PACK_HEADER_PROBE_BYTES: usize = 64;
const LOOSE_HEADER_MAX_DECODED_BYTES: usize = 64;
const LOOSE_HEADER_CHUNK_BYTES: usize = 32;
const DELTA_HEADER_MAX_DECODED_BYTES: usize = 32;
const DELTA_HEADER_CHUNK_BYTES: usize = 32;
const MAX_DELTA_CHAIN_DEPTH: usize = 512;
const MAX_STRUCTURAL_OBJECT_BYTES: usize = 64 * 1024 * 1024;
const MAX_STRUCTURAL_CACHE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default)]
struct PackPairPaths {
    index: Option<PathBuf>,
    pack: Option<PathBuf>,
}

pub(super) struct PackMetadataSummary {
    pub(super) raw_pack_bytes: u64,
    pub(super) object_count: usize,
    pub(super) all_entries_reachable: bool,
}

struct ReadOnlyPack {
    directory_index: usize,
    pack_path: PathBuf,
    pack_file: File,
    raw_pack_bytes: u64,
    /// Sorted by `GitOid` for `O(log N)` lookup.
    entries_by_oid: Vec<(GitOid, u64)>,
    /// Sorted ascending by `pack_offset` to compute each entry's bounded span.
    offsets_sorted: Vec<u64>,
    /// Reachable unique offsets observed in this pack (for exact received-pack-cache prediction).
    visited_offsets: HashSet<u64>,
}

impl ReadOnlyPack {
    fn lookup_offset(&self, oid: &GitOid) -> Option<u64> {
        self.entries_by_oid
            .binary_search_by_key(oid, |(id, _)| *id)
            .ok()
            .map(|idx| self.entries_by_oid[idx].1)
    }

    fn entry_span(&self, offset: u64, digest_len: u64) -> Option<u64> {
        let pos = self.offsets_sorted.binary_search(&offset).ok()?;
        let end = self
            .offsets_sorted
            .get(pos + 1)
            .copied()
            .unwrap_or_else(|| self.raw_pack_bytes.saturating_sub(digest_len));
        end.checked_sub(offset)
    }
}

struct StructuralCache {
    entries: HashMap<(usize, u64), (ObjectType, Vec<u8>)>,
    order: VecDeque<(usize, u64)>,
    resident_bytes: usize,
}

impl StructuralCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            resident_bytes: 0,
        }
    }

    fn get(&self, key: &(usize, u64)) -> Option<&(ObjectType, Vec<u8>)> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: (usize, u64), value: (ObjectType, Vec<u8>)) {
        let size = value.1.len();
        if size > MAX_STRUCTURAL_CACHE_BYTES / 2 || self.entries.contains_key(&key) {
            return;
        }
        while self.resident_bytes.saturating_add(size) > MAX_STRUCTURAL_CACHE_BYTES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, bytes)) = self.entries.remove(&oldest) {
                self.resident_bytes = self.resident_bytes.saturating_sub(bytes.len());
            }
        }
        self.resident_bytes = self.resident_bytes.saturating_add(size);
        self.order.push_back(key);
        self.entries.insert(key, value);
    }
}

/// Read-only object header/size inspector across loose directories and verified packs.
pub(super) struct EstimateObjectReader {
    object_directories: Vec<PathBuf>,
    object_format: GitHashAlgorithm,
    packs: Vec<ReadOnlyPack>,
    has_shallow: bool,
    has_promisor: bool,
    offset_kind_cache: HashMap<(usize, u64), ObjectType>,
    structural_cache: StructuralCache,
}

impl EstimateObjectReader {
    pub(super) fn open(
        directories: &ObjectDirectories,
        object_format: GitHashAlgorithm,
        has_shallow: bool,
        has_partial_clone: bool,
        control: &ImportControl<'_>,
    ) -> Result<Self, EstimateRefusal> {
        control.checkpoint()?;
        let object_directories: Vec<PathBuf> = directories.paths().map(Path::to_path_buf).collect();
        let mut packs = Vec::new();
        let mut has_promisor = has_partial_clone;
        let mut total_index_bytes = 0_u64;
        let mut directory_entries_left = MAX_IMPORT_DIRECTORY_ENTRIES;

        let idx_limits = PackLimits {
            max_input_bytes: usize::try_from(MAX_IMPORT_INDEX_FILE_BYTES).unwrap_or(usize::MAX),
            max_entries: 10_000_000,
            ..PackLimits::default()
        };

        for (dir_idx, object_directory) in object_directories.iter().enumerate() {
            control.checkpoint()?;
            let pack_directory = object_directory.join("pack");
            let Some(metadata) =
                path_metadata(&pack_directory, "inspect packed-object directory", control)?
            else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                return Err(LooseGitImportRefusal::SymbolicLink(Box::new(pack_directory)).into());
            }
            if !metadata.is_dir() {
                return Err(LooseGitImportRefusal::PathKind {
                    expected: "packed-object directory",
                    path: Box::new(pack_directory),
                }
                .into());
            }

            let mut pairs = BTreeMap::<OsString, PackPairPaths>::new();
            for entry in bounded_directory_entries_with_budget(
                &pack_directory,
                &mut directory_entries_left,
                control,
            )? {
                control.checkpoint()?;
                let path = entry.path();
                let metadata = control
                    .run(|| fs::symlink_metadata(&path))?
                    .map_err(|error| {
                        io_refusal("inspect pack-directory entry", path.clone(), error)
                    })?;
                if metadata.file_type().is_symlink() {
                    return Err(LooseGitImportRefusal::SymbolicLink(Box::new(path)).into());
                }
                let file_name = path.file_name().unwrap_or_else(|| OsStr::new(""));
                if metadata.is_dir() && file_name == OsStr::new("multi-pack-index.d") {
                    continue;
                }
                if !metadata.is_file() {
                    return Err(LooseGitImportRefusal::PathKind {
                        expected: "regular pack-directory file",
                        path: Box::new(path),
                    }
                    .into());
                }
                if path.extension().and_then(OsStr::to_str) == Some("promisor") {
                    has_promisor = true;
                }
                if file_name == OsStr::new("multi-pack-index")
                    || is_ignored_pack_accelerator(&path)
                    || is_git_temporary_pack_file(file_name)
                {
                    continue;
                }
                let Some(extension) = path.extension().and_then(OsStr::to_str) else {
                    return Err(
                        LooseGitImportRefusal::PackDirectoryEntryUnsupported(Box::new(path)).into(),
                    );
                };
                if !matches!(extension, "idx" | "pack") {
                    return Err(
                        LooseGitImportRefusal::PackDirectoryEntryUnsupported(Box::new(path)).into(),
                    );
                }
                let Some(stem) = path.file_stem() else {
                    return Err(
                        LooseGitImportRefusal::PackDirectoryEntryUnsupported(Box::new(path)).into(),
                    );
                };
                let pair = pairs.entry(stem.to_os_string()).or_default();
                let slot = if extension == "idx" {
                    &mut pair.index
                } else {
                    &mut pair.pack
                };
                if slot.replace(path.clone()).is_some() {
                    return Err(
                        LooseGitImportRefusal::PackDirectoryEntryUnsupported(Box::new(path)).into(),
                    );
                }
            }

            if pairs.len().saturating_add(packs.len()) > MAX_IMPORT_PACKS {
                return Err(LooseGitImportRefusal::PackFileLimitExceeded {
                    limit: MAX_IMPORT_PACKS,
                }
                .into());
            }

            for (_, pair) in pairs {
                control.checkpoint()?;
                let (index_path, pack_path) = match (pair.index, pair.pack) {
                    (Some(index), Some(pack)) => (index, pack),
                    (Some(index), None) => {
                        return Err(LooseGitImportRefusal::PackPairMissing(Box::new(index)).into());
                    }
                    (None, Some(pack)) => {
                        return Err(LooseGitImportRefusal::PackPairMissing(Box::new(pack)).into());
                    }
                    (None, None) => {
                        unreachable!("pack pair created only for idx or pack");
                    }
                };
                let index_bytes = read_regular_bounded(
                    &index_path,
                    "read pack index",
                    "regular pack index file",
                    MAX_IMPORT_INDEX_FILE_BYTES,
                    BoundedInputClass::PackOrIndex,
                    control,
                )?;
                total_index_bytes = total_index_bytes
                    .saturating_add(u64::try_from(index_bytes.len()).unwrap_or(u64::MAX));
                if total_index_bytes > MAX_IMPORT_TOTAL_INDEX_BYTES {
                    return Err(LooseGitImportRefusal::PackInputBytesExceeded {
                        path: Box::new(pack_directory),
                        limit: MAX_IMPORT_TOTAL_INDEX_BYTES,
                        observed: total_index_bytes,
                    }
                    .into());
                }
                let index = SourcePackIndex::parse_verified(
                    &index_bytes,
                    object_format,
                    &idx_limits,
                    &mut control.cpu_probe(),
                    &NativeChecksumVerifier,
                )
                .map_err(|source| pack_refusal(index_path.clone(), source))?;

                let (mut pack_file, raw_pack_bytes) = open_regular_bounded(
                    &pack_path,
                    "open pack file",
                    "regular pack file",
                    u64::MAX,
                    BoundedInputClass::PackOrIndex,
                    control,
                )?;

                verify_pack_header_and_trailer(
                    &mut pack_file,
                    raw_pack_bytes,
                    &pack_path,
                    &index,
                    object_format,
                    control,
                )?;

                let mut entries_by_oid = Vec::with_capacity(index.entries().len());
                let mut offsets_sorted = Vec::with_capacity(index.entries().len());
                let digest_len = object_format.digest_len() as u64;
                let max_valid_offset = raw_pack_bytes.saturating_sub(digest_len);
                for row in index.entries() {
                    if row.pack_offset < 12 || row.pack_offset >= max_valid_offset {
                        return Err(pack_refusal(
                            pack_path.clone(),
                            PackError::Truncated {
                                context: "pack entry offset out of range",
                            },
                        )
                        .into());
                    }
                    entries_by_oid.push((row.oid, row.pack_offset));
                    offsets_sorted.push(row.pack_offset);
                }
                offsets_sorted.sort_unstable();
                if let Some(dup) = offsets_sorted.windows(2).find(|w| w[0] == w[1]) {
                    return Err(pack_refusal(
                        pack_path.clone(),
                        PackError::DuplicateObjectOffset(dup[0]),
                    )
                    .into());
                }

                packs.push(ReadOnlyPack {
                    directory_index: dir_idx,
                    pack_path,
                    pack_file,
                    raw_pack_bytes,
                    entries_by_oid,
                    offsets_sorted,
                    visited_offsets: HashSet::new(),
                });
            }
        }

        Ok(Self {
            object_directories,
            object_format,
            packs,
            has_shallow,
            has_promisor,
            offset_kind_cache: HashMap::new(),
            structural_cache: StructuralCache::new(),
        })
    }

    pub(super) fn packed_bytes(&self) -> u64 {
        self.packs
            .iter()
            .fold(0_u64, |acc, p| acc.saturating_add(p.raw_pack_bytes))
    }

    pub(super) fn pack_summaries(&self) -> Vec<PackMetadataSummary> {
        self.packs
            .iter()
            .map(|pack| PackMetadataSummary {
                raw_pack_bytes: pack.raw_pack_bytes,
                object_count: pack.entries_by_oid.len(),
                all_entries_reachable: !pack.entries_by_oid.is_empty()
                    && pack.visited_offsets.len() == pack.entries_by_oid.len(),
            })
            .collect()
    }

    pub(super) fn missing_object_refusal(&self, oid: GitOid) -> EstimateRefusal {
        if self.has_shallow {
            EstimateRefusal::ShallowSourceMissingHistory { missing: oid }
        } else if self.has_promisor {
            EstimateRefusal::PromisorSourceMissingObject { missing: oid }
        } else {
            LooseGitImportRefusal::ObjectMissing(oid).into()
        }
    }

    /// Inspect an object's `(ObjectType, expanded_size)` without reconstructing blob bodies.
    pub(super) fn inspect_object_header(
        &mut self,
        oid: GitOid,
        control: &ImportControl<'_>,
    ) -> Result<(ObjectType, u64), EstimateRefusal> {
        control.checkpoint()?;
        for dir_idx in 0..self.object_directories.len() {
            let dir = self.object_directories[dir_idx].clone();
            if let Some(header) = read_loose_header(&dir, oid, control)? {
                return Ok(header);
            }
            for pack_idx in 0..self.packs.len() {
                if self.packs[pack_idx].directory_index != dir_idx {
                    continue;
                }
                if let Some(offset) = self.packs[pack_idx].lookup_offset(&oid) {
                    self.packs[pack_idx].visited_offsets.insert(offset);
                    return self.inspect_pack_entry_header(pack_idx, offset, control);
                }
            }
        }
        Err(self.missing_object_refusal(oid))
    }

    /// Load a verified structural object (Commit, Tree, or Tag) for graph traversal.
    /// Callers must check `inspect_object_header` first and never pass Blob OIDs here.
    pub(super) fn load_structural_object(
        &mut self,
        oid: GitOid,
        control: &ImportControl<'_>,
    ) -> Result<(ObjectType, Vec<u8>), EstimateRefusal> {
        self.load_structural_object_with_depth(oid, 0, control)
    }

    fn load_structural_object_with_depth(
        &mut self,
        oid: GitOid,
        depth: usize,
        control: &ImportControl<'_>,
    ) -> Result<(ObjectType, Vec<u8>), EstimateRefusal> {
        control.checkpoint()?;
        if depth >= MAX_DELTA_CHAIN_DEPTH {
            return Err(LooseGitImportRefusal::ObjectGraph {
                identity: oid,
                code: fgit_types::RefusalCode::ResourceBudgetExceeded,
            }
            .into());
        }
        for dir_idx in 0..self.object_directories.len() {
            let dir = self.object_directories[dir_idx].clone();
            if let Some((kind, body)) = read_loose_full_structural(&dir, oid, control)? {
                let actual = fgit_crypto::screened_git_object_id(self.object_format, kind, &body)
                    .map_err(|error| {
                    let evidence = match error {
                        fgit_crypto::CollisionDefenseError::Suspected(evidence) => evidence,
                        fgit_crypto::CollisionDefenseError::DetectorUnavailable => {
                            fgit_crypto::CollisionEvidence {
                                block_index: 0,
                                disturbance_vector: None,
                                detail: "SHA-1 collision detector unavailable",
                            }
                        }
                    };
                    LooseGitImportRefusal::ObjectStructure(Box::new(
                        fgit_git_object::ObjectError::CollisionAttackDetected(evidence),
                    ))
                })?;
                if actual != oid {
                    return Err(LooseGitImportRefusal::ObjectIdentityMismatch {
                        expected: oid,
                        observed: actual,
                    }
                    .into());
                }
                return Ok((kind, body));
            }
            for pack_idx in 0..self.packs.len() {
                if self.packs[pack_idx].directory_index != dir_idx {
                    continue;
                }
                if let Some(offset) = self.packs[pack_idx].lookup_offset(&oid) {
                    self.packs[pack_idx].visited_offsets.insert(offset);
                    let (kind, body) =
                        self.resolve_pack_structural(pack_idx, offset, depth, control)?;
                    let actual =
                        fgit_crypto::screened_git_object_id(self.object_format, kind, &body)
                            .map_err(|error| {
                                let evidence = match error {
                                    fgit_crypto::CollisionDefenseError::Suspected(evidence) => {
                                        evidence
                                    }
                                    fgit_crypto::CollisionDefenseError::DetectorUnavailable => {
                                        fgit_crypto::CollisionEvidence {
                                            block_index: 0,
                                            disturbance_vector: None,
                                            detail: "SHA-1 collision detector unavailable",
                                        }
                                    }
                                };
                                LooseGitImportRefusal::ObjectStructure(Box::new(
                                    fgit_git_object::ObjectError::CollisionAttackDetected(evidence),
                                ))
                            })?;
                    if actual != oid {
                        return Err(LooseGitImportRefusal::ObjectIdentityMismatch {
                            expected: oid,
                            observed: actual,
                        }
                        .into());
                    }
                    return Ok((kind, body));
                }
            }
        }
        Err(self.missing_object_refusal(oid))
    }

    fn inspect_pack_entry_header(
        &mut self,
        pack_idx: usize,
        offset: u64,
        control: &ImportControl<'_>,
    ) -> Result<(ObjectType, u64), EstimateRefusal> {
        control.checkpoint()?;
        let (entry_kind, entry_size, header_len, delta_base, pack_path) =
            self.read_pack_entry_prefix(pack_idx, offset, control)?;
        match entry_kind {
            EntryKind::Commit => {
                self.offset_kind_cache
                    .insert((pack_idx, offset), ObjectType::Commit);
                Ok((ObjectType::Commit, entry_size))
            }
            EntryKind::Tree => {
                self.offset_kind_cache
                    .insert((pack_idx, offset), ObjectType::Tree);
                Ok((ObjectType::Tree, entry_size))
            }
            EntryKind::Blob => {
                self.offset_kind_cache
                    .insert((pack_idx, offset), ObjectType::Blob);
                Ok((ObjectType::Blob, entry_size))
            }
            EntryKind::Tag => {
                self.offset_kind_cache
                    .insert((pack_idx, offset), ObjectType::Tag);
                Ok((ObjectType::Tag, entry_size))
            }
            EntryKind::OfsDelta | EntryKind::RefDelta => {
                let base_ref = delta_base.ok_or_else(|| {
                    pack_refusal(
                        pack_path.clone(),
                        PackError::Truncated {
                            context: "delta base header",
                        },
                    )
                })?;
                let base_len = parsed_delta_base_consumed(&base_ref);
                let zlib_offset = offset
                    .checked_add((header_len + base_len) as u64)
                    .ok_or_else(|| {
                        pack_refusal(
                            pack_path.clone(),
                            PackError::IntegerOverflow {
                                context: "delta zlib offset",
                            },
                        )
                    })?;
                let result_size = self.read_delta_result_size_only(
                    pack_idx,
                    offset,
                    zlib_offset,
                    &pack_path,
                    control,
                )?;
                let resolved_kind = self.resolve_delta_kind_only(pack_idx, base_ref, 0, control)?;
                self.offset_kind_cache
                    .insert((pack_idx, offset), resolved_kind);
                Ok((resolved_kind, result_size))
            }
        }
    }

    fn read_pack_entry_prefix(
        &mut self,
        pack_idx: usize,
        offset: u64,
        control: &ImportControl<'_>,
    ) -> Result<(EntryKind, u64, usize, Option<ParsedDeltaBase>, PathBuf), EstimateRefusal> {
        let pack_path = self.packs[pack_idx].pack_path.clone();
        let digest_len = self.object_format.digest_len() as u64;
        let span = self.packs[pack_idx]
            .entry_span(offset, digest_len)
            .ok_or_else(|| {
                pack_refusal(
                    pack_path.clone(),
                    PackError::Truncated {
                        context: "pack entry span",
                    },
                )
            })?;
        let probe_len = usize::try_from(span.min(PACK_HEADER_PROBE_BYTES as u64))
            .unwrap_or(PACK_HEADER_PROBE_BYTES);
        let mut buf = [0_u8; PACK_HEADER_PROBE_BYTES];
        read_exact_at(
            &mut self.packs[pack_idx].pack_file,
            offset,
            &mut buf[..probe_len],
            &pack_path,
            control,
        )?;
        let header_limits = PackLimits {
            max_object_bytes: usize::MAX,
            ..PackLimits::default()
        };
        let (header, header_len) =
            decode_entry_header(&buf[..probe_len], &header_limits, &mut control.cpu_probe())
                .map_err(|source| pack_refusal(pack_path.clone(), source))?;
        let delta_base = match header.kind {
            EntryKind::OfsDelta | EntryKind::RefDelta => {
                let parsed = parse_delta_base(
                    header.kind,
                    offset,
                    &buf[header_len..probe_len],
                    self.object_format,
                    &mut control.cpu_probe(),
                )
                .map_err(|source| pack_refusal(pack_path.clone(), source))?;
                Some(parsed)
            }
            _ => None,
        };
        Ok((
            header.kind,
            u64::try_from(header.declared_size).unwrap_or(u64::MAX),
            header_len,
            delta_base,
            pack_path,
        ))
    }

    fn resolve_delta_kind_only(
        &mut self,
        pack_idx: usize,
        base: ParsedDeltaBase,
        depth: usize,
        control: &ImportControl<'_>,
    ) -> Result<ObjectType, EstimateRefusal> {
        control.checkpoint()?;
        if depth >= MAX_DELTA_CHAIN_DEPTH {
            return Err(pack_refusal(
                self.packs[pack_idx].pack_path.clone(),
                PackError::DeltaDepthLimit {
                    depth,
                    limit: MAX_DELTA_CHAIN_DEPTH,
                },
            )
            .into());
        }
        let (base_pack_idx, base_offset) = match base {
            ParsedDeltaBase::Ofs { base_offset, .. } => (pack_idx, base_offset),
            ParsedDeltaBase::Ref { base: base_oid, .. } => {
                if let Some(found) = self.find_pack_entry(base_oid) {
                    found
                } else {
                    for dir in &self.object_directories {
                        if let Some((kind, _)) = read_loose_header(dir, base_oid, control)? {
                            return Ok(kind);
                        }
                    }
                    return Err(self.missing_object_refusal(base_oid));
                }
            }
        };

        if let Some(&cached) = self.offset_kind_cache.get(&(base_pack_idx, base_offset)) {
            return Ok(cached);
        }

        let (entry_kind, _, _, next_base, pack_path) =
            self.read_pack_entry_prefix(base_pack_idx, base_offset, control)?;
        let kind = match entry_kind {
            EntryKind::Commit => ObjectType::Commit,
            EntryKind::Tree => ObjectType::Tree,
            EntryKind::Blob => ObjectType::Blob,
            EntryKind::Tag => ObjectType::Tag,
            EntryKind::OfsDelta | EntryKind::RefDelta => {
                let base_ref = next_base.ok_or_else(|| {
                    pack_refusal(
                        pack_path,
                        PackError::Truncated {
                            context: "delta base header",
                        },
                    )
                })?;
                self.resolve_delta_kind_only(base_pack_idx, base_ref, depth + 1, control)?
            }
        };
        self.offset_kind_cache
            .insert((base_pack_idx, base_offset), kind);
        Ok(kind)
    }

    fn read_delta_result_size_only(
        &mut self,
        pack_idx: usize,
        entry_offset: u64,
        zlib_offset: u64,
        pack_path: &Path,
        control: &ImportControl<'_>,
    ) -> Result<u64, EstimateRefusal> {
        let digest_len = self.object_format.digest_len() as u64;
        let span = self.packs[pack_idx]
            .entry_span(entry_offset, digest_len)
            .ok_or_else(|| {
                pack_refusal(
                    pack_path.to_path_buf(),
                    PackError::Truncated {
                        context: "delta entry span",
                    },
                )
            })?;
        let entry_end = entry_offset.saturating_add(span);
        let remaining_compressed = entry_end.saturating_sub(zlib_offset);

        let limits = InflateLimits {
            max_input_bytes: usize::try_from(remaining_compressed.min(65_536))
                .unwrap_or(65_536)
                .max(64),
            max_pending_input_bytes: 65_536,
            max_output_bytes: 2 * 1024 * 1024,
            max_expansion_ratio: Some(8_192),
            ..InflateLimits::GIT_OBJECT
        };
        let mut inflater = Inflater::new_framed(limits).map_err(|_| {
            pack_refusal(
                pack_path.to_path_buf(),
                PackError::Truncated {
                    context: "delta inflate init",
                },
            )
        })?;
        let mut file_pos = zlib_offset;
        let mut chunk = [0_u8; DELTA_HEADER_CHUNK_BYTES];
        let mut decoded = Vec::with_capacity(DELTA_HEADER_MAX_DECODED_BYTES);

        while decoded.len() < DELTA_HEADER_MAX_DECODED_BYTES {
            control.checkpoint()?;
            let to_read = usize::try_from(
                entry_end
                    .saturating_sub(file_pos)
                    .min(DELTA_HEADER_CHUNK_BYTES as u64),
            )
            .unwrap_or(0);
            if to_read == 0 {
                break;
            }
            read_exact_at(
                &mut self.packs[pack_idx].pack_file,
                file_pos,
                &mut chunk[..to_read],
                pack_path,
                control,
            )?;
            file_pos = file_pos.saturating_add(to_read as u64);

            let pushed = inflater.push(&chunk[..to_read]);
            let produced = inflater.take_output();
            if !produced.is_empty() {
                let avail = DELTA_HEADER_MAX_DECODED_BYTES.saturating_sub(decoded.len());
                decoded.extend_from_slice(&produced[..produced.len().min(avail)]);
            }
            if let Some((_base_len, result_len)) = parse_two_delta_varints(&decoded)? {
                return Ok(result_len);
            }
            match pushed {
                Ok(StreamProgress::Finished) => break,
                Ok(StreamProgress::NeedInput) => {}
                Err(_) => {
                    return Err(pack_refusal(
                        pack_path.to_path_buf(),
                        PackError::Truncated {
                            context: "delta header inflate",
                        },
                    )
                    .into());
                }
            }
        }

        if let Some((_base_len, result_len)) = parse_two_delta_varints(&decoded)? {
            return Ok(result_len);
        }
        Err(pack_refusal(
            pack_path.to_path_buf(),
            PackError::Truncated {
                context: "delta header varints",
            },
        )
        .into())
    }

    fn resolve_pack_structural(
        &mut self,
        pack_idx: usize,
        offset: u64,
        depth: usize,
        control: &ImportControl<'_>,
    ) -> Result<(ObjectType, Vec<u8>), EstimateRefusal> {
        control.checkpoint()?;
        if let Some(cached) = self.structural_cache.get(&(pack_idx, offset)) {
            return Ok(cached.clone());
        }
        if depth >= MAX_DELTA_CHAIN_DEPTH {
            return Err(pack_refusal(
                self.packs[pack_idx].pack_path.clone(),
                PackError::DeltaDepthLimit {
                    depth,
                    limit: MAX_DELTA_CHAIN_DEPTH,
                },
            )
            .into());
        }
        let (entry_kind, entry_size, header_len, delta_base, pack_path) =
            self.read_pack_entry_prefix(pack_idx, offset, control)?;
        let digest_len = self.object_format.digest_len() as u64;
        let span = self.packs[pack_idx]
            .entry_span(offset, digest_len)
            .ok_or_else(|| {
                pack_refusal(
                    pack_path.clone(),
                    PackError::Truncated {
                        context: "structural pack entry span",
                    },
                )
            })?;
        let base_len = delta_base.as_ref().map_or(0, parsed_delta_base_consumed);
        let zlib_offset = offset.saturating_add((header_len + base_len) as u64);
        let compressed_len = offset.saturating_add(span).saturating_sub(zlib_offset);
        let max_compressed_bytes = MAX_STRUCTURAL_OBJECT_BYTES.saturating_add(1024 * 1024);
        let compressed_usize = usize::try_from(compressed_len)
            .ok()
            .filter(|&n| n <= max_compressed_bytes)
            .ok_or_else(|| {
                pack_refusal(
                    pack_path.clone(),
                    PackError::InputLimit {
                        actual: usize::try_from(compressed_len).unwrap_or(usize::MAX),
                        limit: max_compressed_bytes,
                    },
                )
            })?;
        let mut compressed = vec![0_u8; compressed_usize];
        read_exact_at(
            &mut self.packs[pack_idx].pack_file,
            zlib_offset,
            &mut compressed,
            &pack_path,
            control,
        )?;

        let result = match entry_kind {
            EntryKind::Commit | EntryKind::Tree | EntryKind::Tag => {
                let kind = match entry_kind {
                    EntryKind::Commit => ObjectType::Commit,
                    EntryKind::Tree => ObjectType::Tree,
                    EntryKind::Tag => ObjectType::Tag,
                    _ => unreachable!(),
                };
                let inflated = inflate_structural_zlib(&compressed, &pack_path, control)?;
                if inflated.len() as u64 != entry_size {
                    return Err(pack_refusal(
                        pack_path,
                        PackError::Truncated {
                            context: "structural object length mismatch",
                        },
                    )
                    .into());
                }
                (kind, inflated)
            }
            EntryKind::Blob => {
                return Err(pack_refusal(
                    pack_path,
                    PackError::Truncated {
                        context: "unexpected blob in structural loader",
                    },
                )
                .into());
            }
            EntryKind::OfsDelta | EntryKind::RefDelta => {
                let base_ref = delta_base.ok_or_else(|| {
                    pack_refusal(
                        pack_path.clone(),
                        PackError::Truncated {
                            context: "delta base header",
                        },
                    )
                })?;
                let delta_program = inflate_structural_zlib(&compressed, &pack_path, control)?;
                let (base_kind, base_bytes) = match base_ref {
                    ParsedDeltaBase::Ofs { base_offset, .. } => {
                        self.resolve_pack_structural(pack_idx, base_offset, depth + 1, control)?
                    }
                    ParsedDeltaBase::Ref { base: base_oid, .. } => {
                        self.load_structural_object_with_depth(base_oid, depth + 1, control)?
                    }
                };
                let delta_limits = PackLimits {
                    max_object_bytes: MAX_STRUCTURAL_OBJECT_BYTES,
                    ..PackLimits::default()
                };
                let patched = apply_delta(
                    &base_bytes,
                    &delta_program,
                    &delta_limits,
                    &mut control.cpu_probe(),
                )
                .map_err(|source| pack_refusal(pack_path.clone(), source))?;
                (base_kind, patched)
            }
        };

        self.offset_kind_cache.insert((pack_idx, offset), result.0);
        self.structural_cache
            .insert((pack_idx, offset), result.clone());
        Ok(result)
    }

    fn find_pack_entry(&self, oid: GitOid) -> Option<(usize, u64)> {
        for (pack_idx, pack) in self.packs.iter().enumerate() {
            if let Some(offset) = pack.lookup_offset(&oid) {
                return Some((pack_idx, offset));
            }
        }
        None
    }
}

const fn parsed_delta_base_consumed(base: &ParsedDeltaBase) -> usize {
    match base {
        ParsedDeltaBase::Ofs { consumed, .. } | ParsedDeltaBase::Ref { consumed, .. } => *consumed,
    }
}

fn verify_pack_header_and_trailer(
    pack_file: &mut File,
    raw_pack_bytes: u64,
    pack_path: &Path,
    index: &SourcePackIndex,
    object_format: GitHashAlgorithm,
    control: &ImportControl<'_>,
) -> Result<(), EstimateRefusal> {
    let digest_len = object_format.digest_len() as u64;
    if raw_pack_bytes < 12 + digest_len {
        return Err(pack_refusal(
            pack_path.to_path_buf(),
            PackError::Truncated {
                context: "pack header and trailer",
            },
        )
        .into());
    }
    let mut header_bytes = [0_u8; 12];
    read_exact_at(pack_file, 0, &mut header_bytes, pack_path, control)?;
    let header_limits = PackLimits {
        max_entries: 10_000_000,
        ..PackLimits::default()
    };
    let header = parse_pack_header(&header_bytes, &header_limits)
        .map_err(|source| pack_refusal(pack_path.to_path_buf(), source))?;
    index
        .validate_pack_count(header)
        .map_err(|source| pack_refusal(pack_path.to_path_buf(), source))?;

    let body_len = raw_pack_bytes - digest_len;
    control
        .run(|| pack_file.seek(SeekFrom::Start(0)))?
        .map_err(|error| io_refusal("seek pack file", pack_path.to_path_buf(), error))?;

    let mut buf = vec![0_u8; HASH_CHUNK_BYTES];
    let mut remaining = body_len;

    let computed = match object_format {
        GitHashAlgorithm::Sha1 => {
            let mut hasher = Sha1Hasher::new();
            while remaining > 0 {
                control.checkpoint()?;
                let want = usize::try_from(remaining.min(HASH_CHUNK_BYTES as u64))
                    .unwrap_or(HASH_CHUNK_BYTES);
                read_exact_stream(pack_file, &mut buf[..want], pack_path, control)?;
                hasher.update(&buf[..want]);
                remaining -= want as u64;
            }
            hasher.finish().to_vec()
        }
        GitHashAlgorithm::Sha256 => {
            let mut hasher = Sha256Hasher::new();
            while remaining > 0 {
                control.checkpoint()?;
                let want = usize::try_from(remaining.min(HASH_CHUNK_BYTES as u64))
                    .unwrap_or(HASH_CHUNK_BYTES);
                read_exact_stream(pack_file, &mut buf[..want], pack_path, control)?;
                hasher.update(&buf[..want]);
                remaining -= want as u64;
            }
            hasher.finish().to_vec()
        }
    };

    let mut trailer = vec![0_u8; object_format.digest_len()];
    read_exact_stream(pack_file, &mut trailer, pack_path, control)?;

    if computed.as_slice() != trailer.as_slice()
        || trailer.as_slice() != index.pack_checksum().as_bytes()
    {
        return Err(
            pack_refusal(pack_path.to_path_buf(), PackError::TrailerChecksumMismatch).into(),
        );
    }
    Ok(())
}

fn loose_object_path(
    object_directory: &Path,
    oid: GitOid,
    control: &ImportControl<'_>,
) -> Result<Option<PathBuf>, EstimateRefusal> {
    let text = oid.to_string();
    let (shard, rest) = text.split_at(2);
    let parent = object_directory.join(shard);
    let path = parent.join(rest);
    if path_metadata(&parent, "inspect loose-object directory", control)?.is_some() {
        require_directory(&parent, "loose-object directory", control)?;
    } else {
        return Ok(None);
    }
    match path_metadata(&path, "inspect loose object", control)? {
        None => Ok(None),
        Some(meta) if meta.file_type().is_symlink() => {
            Err(LooseGitImportRefusal::SymbolicLink(Box::new(path)).into())
        }
        Some(meta) if !meta.is_file() => Err(LooseGitImportRefusal::PathKind {
            expected: "loose object file",
            path: Box::new(path),
        }
        .into()),
        Some(_) => Ok(Some(path)),
    }
}

/// Read ONLY the Git loose object header (`"<type> <size>\0"`) via streaming inflate.
/// Never inflates or allocates the object payload, so memory is O(1) for any blob size.
fn read_loose_header(
    object_directory: &Path,
    oid: GitOid,
    control: &ImportControl<'_>,
) -> Result<Option<(ObjectType, u64)>, EstimateRefusal> {
    let Some(path) = loose_object_path(object_directory, oid, control)? else {
        return Ok(None);
    };
    let (mut file, _len) = open_regular_bounded(
        &path,
        "open loose object",
        "loose object file",
        u64::MAX,
        BoundedInputClass::CompressedLooseObject,
        control,
    )?;

    let limits = InflateLimits {
        max_input_bytes: 65_536,
        max_pending_input_bytes: 65_536,
        max_output_bytes: 2 * 1024 * 1024,
        max_expansion_ratio: Some(8_192),
        ..InflateLimits::GIT_OBJECT
    };
    let mut inflater = Inflater::new_framed(limits).map_err(|_| {
        LooseGitImportRefusal::ObjectStructure(Box::new(
            fgit_git_object::ObjectError::MalformedLooseHeader,
        ))
    })?;
    let mut in_buf = [0_u8; LOOSE_HEADER_CHUNK_BYTES];
    let mut decoded = Vec::with_capacity(LOOSE_HEADER_MAX_DECODED_BYTES);

    loop {
        control.checkpoint()?;
        let n = loop {
            match control.run(|| file.read(&mut in_buf))? {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_refusal("read loose object header", path, e).into()),
            }
        };
        if n == 0 {
            break;
        }
        let pushed = inflater.push(&in_buf[..n]);
        let produced = inflater.take_output();
        if !produced.is_empty() {
            let avail = LOOSE_HEADER_MAX_DECODED_BYTES.saturating_sub(decoded.len());
            decoded.extend_from_slice(&produced[..produced.len().min(avail)]);
        }
        if let Some(nul) = decoded.iter().position(|&b| b == 0) {
            return parse_loose_header_bytes(&decoded[..nul]).map(Some);
        }
        match pushed {
            Ok(StreamProgress::Finished) => break,
            Ok(StreamProgress::NeedInput) => {
                if decoded.len() >= LOOSE_HEADER_MAX_DECODED_BYTES {
                    break;
                }
            }
            Err(_) => {
                return Err(LooseGitImportRefusal::ObjectStructure(Box::new(
                    fgit_git_object::ObjectError::MalformedLooseHeader,
                ))
                .into());
            }
        }
    }

    Err(LooseGitImportRefusal::ObjectStructure(Box::new(
        fgit_git_object::ObjectError::MissingLooseHeaderTerminator,
    ))
    .into())
}

fn read_loose_full_structural(
    object_directory: &Path,
    oid: GitOid,
    control: &ImportControl<'_>,
) -> Result<Option<(ObjectType, Vec<u8>)>, EstimateRefusal> {
    let Some(path) = loose_object_path(object_directory, oid, control)? else {
        return Ok(None);
    };
    let compressed = read_regular_bounded(
        &path,
        "read loose structural object",
        "loose object file",
        MAX_STRUCTURAL_OBJECT_BYTES as u64,
        BoundedInputClass::CompressedLooseObject,
        control,
    )?;
    let inflated = inflate_structural_zlib(&compressed, &path, control)?;
    let Some(nul) = inflated.iter().position(|&b| b == 0) else {
        return Err(LooseGitImportRefusal::ObjectStructure(Box::new(
            fgit_git_object::ObjectError::MissingLooseHeaderTerminator,
        ))
        .into());
    };
    let (kind, declared_size) = parse_loose_header_bytes(&inflated[..nul])?;
    let body = inflated[nul + 1..].to_vec();
    if body.len() as u64 != declared_size {
        return Err(LooseGitImportRefusal::ObjectStructure(Box::new(
            fgit_git_object::ObjectError::LooseLengthMismatch {
                declared: usize::try_from(declared_size).unwrap_or(usize::MAX),
                actual: body.len(),
            },
        ))
        .into());
    }
    Ok(Some((kind, body)))
}

fn parse_loose_header_bytes(header: &[u8]) -> Result<(ObjectType, u64), EstimateRefusal> {
    let Some(space) = header.iter().position(|&b| b == b' ') else {
        return Err(LooseGitImportRefusal::ObjectStructure(Box::new(
            fgit_git_object::ObjectError::MalformedLooseHeader,
        ))
        .into());
    };
    let kind = match &header[..space] {
        b"commit" => ObjectType::Commit,
        b"tree" => ObjectType::Tree,
        b"blob" => ObjectType::Blob,
        b"tag" => ObjectType::Tag,
        _ => {
            return Err(LooseGitImportRefusal::ObjectStructure(Box::new(
                fgit_git_object::ObjectError::MalformedLooseHeader,
            ))
            .into());
        }
    };
    let size_bytes = &header[space + 1..];
    if size_bytes.is_empty()
        || !size_bytes.iter().all(u8::is_ascii_digit)
        || (size_bytes.len() > 1 && size_bytes[0] == b'0')
    {
        return Err(LooseGitImportRefusal::ObjectStructure(Box::new(
            fgit_git_object::ObjectError::MalformedLooseHeader,
        ))
        .into());
    }
    let size_str = std::str::from_utf8(size_bytes).map_err(|_| {
        LooseGitImportRefusal::ObjectStructure(Box::new(
            fgit_git_object::ObjectError::MalformedLooseHeader,
        ))
    })?;
    let size = size_str.parse::<u64>().map_err(|_| {
        LooseGitImportRefusal::ObjectStructure(Box::new(
            fgit_git_object::ObjectError::MalformedLooseHeader,
        ))
    })?;
    Ok((kind, size))
}

fn parse_two_delta_varints(bytes: &[u8]) -> Result<Option<(u64, u64)>, EstimateRefusal> {
    let Some((base_len, pos)) = decode_delta_varint(bytes, 0)? else {
        return Ok(None);
    };
    let Some((result_len, _)) = decode_delta_varint(bytes, pos)? else {
        return Ok(None);
    };
    Ok(Some((base_len, result_len)))
}

fn decode_delta_varint(
    bytes: &[u8],
    start: usize,
) -> Result<Option<(u64, usize)>, EstimateRefusal> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    let mut cursor = start;
    loop {
        let Some(&byte) = bytes.get(cursor) else {
            return Ok(None);
        };
        cursor += 1;
        if shift >= 64 {
            return Err(LooseGitImportRefusal::ObjectStructure(Box::new(
                fgit_git_object::ObjectError::MalformedHeader,
            ))
            .into());
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(Some((value, cursor)));
        }
        shift += 7;
    }
}

fn inflate_structural_zlib(
    compressed: &[u8],
    path: &Path,
    control: &ImportControl<'_>,
) -> Result<Vec<u8>, EstimateRefusal> {
    let limits = InflateLimits {
        max_input_bytes: compressed.len().max(64),
        max_pending_input_bytes: compressed.len().max(64),
        max_output_bytes: MAX_STRUCTURAL_OBJECT_BYTES,
        max_expansion_ratio: Some(8_192),
        ..InflateLimits::GIT_OBJECT
    };
    let mut inflater = Inflater::new_framed(limits).map_err(|_| {
        pack_refusal(
            path.to_path_buf(),
            PackError::Truncated {
                context: "zlib init",
            },
        )
    })?;
    let mut out = Vec::new();
    for chunk in compressed.chunks(16 * 1024) {
        control.checkpoint()?;
        let progress = inflater.push(chunk).map_err(|_| {
            pack_refusal(
                path.to_path_buf(),
                PackError::Truncated {
                    context: "zlib stream decode",
                },
            )
        })?;
        out.extend_from_slice(&inflater.take_output());
        if progress == StreamProgress::Finished {
            inflater.finish().map_err(|_| {
                pack_refusal(
                    path.to_path_buf(),
                    PackError::Truncated {
                        context: "zlib stream finish",
                    },
                )
            })?;
            out.extend_from_slice(&inflater.take_output());
            return Ok(out);
        }
    }
    inflater.finish().map_err(|_| {
        pack_refusal(
            path.to_path_buf(),
            PackError::Truncated {
                context: "truncated zlib stream",
            },
        )
    })?;
    out.extend_from_slice(&inflater.take_output());
    Ok(out)
}

fn read_exact_at(
    file: &mut File,
    offset: u64,
    buf: &mut [u8],
    path: &Path,
    control: &ImportControl<'_>,
) -> Result<(), EstimateRefusal> {
    control
        .run(|| file.seek(SeekFrom::Start(offset)))?
        .map_err(|error| io_refusal("seek pack file", path.to_path_buf(), error))?;
    read_exact_stream(file, buf, path, control)
}

fn read_exact_stream(
    file: &mut File,
    mut buf: &mut [u8],
    path: &Path,
    control: &ImportControl<'_>,
) -> Result<(), EstimateRefusal> {
    while !buf.is_empty() {
        control.checkpoint()?;
        match control.run(|| file.read(buf))? {
            Ok(0) => {
                return Err(pack_refusal(
                    path.to_path_buf(),
                    PackError::Truncated {
                        context: "unexpected EOF reading pack",
                    },
                )
                .into());
            }
            Ok(n) => {
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_refusal("read pack file", path.to_path_buf(), e).into()),
        }
    }
    Ok(())
}
