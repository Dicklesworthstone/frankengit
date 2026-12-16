//! 100% read-only streaming object corpus reader for both stock Git bare mirrors
//! (`.pack`/`.idx` + loose objects) and existing FrankenGit `fg` storage roots
//! (read through `fgit_object_fabric::LocalFilesystemFabric` across loose
//! objects, `pc9g` batch microsegments, and compacted segments), plus in-memory
//! synthetic corpora for tests.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fgit_git_object::{AcceptanceProfile, ObjectType, ParseLimits, parse_tree};
use fgit_object_fabric::local::LocalFilesystemFabric;
use fgit_object_fabric::{ObjectKind, SegmentLimits};
use fgit_pack::{
    EntryKind, IdxV2, ObjectFormat, PackLimits, ParsedDeltaBase, apply_delta, basename_path_hash,
    decode_entry_header, parse_delta_base, parse_pack_header,
};
use fgit_types::native::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

use super::codec::{compute_native_oid, decompress_zlib};

const PACK_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024 * 1024;
const MAX_FG_ROOT_NAMESPACES: usize = 1_024;
const MAX_FG_ROOT_BATCH_SEGMENTS: usize = 65_536;
const MAX_FG_ROOT_LOOSE_OBJECTS: usize = 4_000_000;
const MAX_FG_ROOT_OBJECT_BYTES: u64 = 512 * 1024 * 1024;
/// Exact loose FGOB per-object framing overhead measured in `frankengit-epic-zy8q.49`
/// (187 B for SHA-1, 199 B for SHA-256 = +12 B digest difference).
pub const SHA1_FGOB_OVERHEAD_BYTES: u64 = 187;
pub const SHA256_FGOB_OVERHEAD_BYTES: u64 = 199;

/// Lightweight metadata for one object in the corpus (kept in RAM; bodies load on demand).
#[derive(Clone, Debug)]
pub struct ObjectMeta {
    pub oid: GitOid,
    pub object_type: ObjectType,
    pub expanded_len: usize,
    pub path_hash: u64,
    /// Exact on-disk FGOB frame bytes when read from an `fg` root, or exact
    /// `expanded_len + fgob_overhead` when read from a Git mirror.
    pub baseline_fgob_bytes: u64,
}

#[derive(Clone, Debug)]
struct PackEntryLocation {
    pack_idx: usize,
    offset: u64,
}

struct PackFileState {
    data: Vec<u8>,
}

type PackCacheEntry = (ObjectType, Arc<Vec<u8>>);

struct PackLruCache {
    entries: HashMap<(usize, u64), PackCacheEntry>,
    order: VecDeque<(usize, u64)>,
    total_bytes: usize,
}

impl PackLruCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
        }
    }

    fn get(&self, key: &(usize, u64)) -> Option<(ObjectType, Arc<Vec<u8>>)> {
        self.entries
            .get(key)
            .map(|(kind, bytes)| (*kind, Arc::clone(bytes)))
    }

    fn insert(&mut self, key: (usize, u64), value: (ObjectType, Arc<Vec<u8>>)) {
        if self.entries.contains_key(&key) {
            return;
        }
        let sz = value.1.len();
        if sz > PACK_CACHE_MAX_BYTES / 4 {
            return;
        }
        while self.total_bytes.saturating_add(sz) > PACK_CACHE_MAX_BYTES {
            if let Some(oldest) = self.order.pop_front() {
                if let Some((_, evicted)) = self.entries.remove(&oldest) {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
                }
            } else {
                break;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(sz);
        self.order.push_back(key);
        self.entries.insert(key, value);
    }
}

enum CorpusBackend {
    FgRoot {
        fabrics: Vec<LocalFilesystemFabric>,
        oid_to_fabric: HashMap<GitOid, usize>,
    },
    GitMirror {
        packs: Vec<PackFileState>,
        oid_to_pack: HashMap<GitOid, PackEntryLocation>,
        loose_paths: HashMap<GitOid, PathBuf>,
        /// Only pack entries referenced as a delta base by another entry enter `cache`,
        /// preventing leaf blobs from evicting shared delta roots on multi-GiB repos.
        base_offsets: HashSet<(usize, u64)>,
        cache: Mutex<PackLruCache>,
    },
    InMemory {
        bodies: HashMap<GitOid, (ObjectType, Vec<u8>)>,
    },
}

/// Read-only streaming corpus backing all candidate encoding experiments.
pub struct ObjectCorpus {
    pub algorithm: GitHashAlgorithm,
    pub packed_bytes: u64,
    pub objects: Vec<ObjectMeta>,
    backend: CorpusBackend,
}

impl ObjectCorpus {
    /// Do not divide a whole-corpus size by a pack covering only part of it.
    pub(super) fn measured_pack_bytes(&self) -> Result<NonZeroU64, String> {
        if let CorpusBackend::GitMirror { loose_paths, .. } = &self.backend
            && !loose_paths.is_empty()
        {
            return Err("repack the mirror before measurement: loose objects outside packs".into());
        }
        NonZeroU64::new(self.packed_bytes)
            .ok_or_else(|| "expected a positive packed Git reference size".into())
    }

    /// Opens an existing FrankenGit `fg` storage root strictly read-only
    /// through [`LocalFilesystemFabric`], covering compacted segments, `pc9g`
    /// batch microsegments (`segments/<ns>/*.seg`), and loose `FGOB` objects.
    /// Never creates, writes, or renames any file inside `root`.
    pub fn open_fg_root(root: &Path, packed_bytes_override: Option<u64>) -> Result<Self, String> {
        let packed_bytes = packed_bytes_override
            .filter(|&n| n != 0)
            .ok_or("fg root measurement requires a positive --packed-bytes reference")?;
        let namespaces =
            LocalFilesystemFabric::discover_namespaces_read_only(root, MAX_FG_ROOT_NAMESPACES)
                .map_err(|e| format!("discover fg root namespaces {}: {e}", root.display()))?;
        if namespaces.is_empty() {
            return Err(format!(
                "no Git objects found in fg root: {}",
                root.display()
            ));
        }

        let limits = SegmentLimits::default();
        let mut fabrics: Vec<LocalFilesystemFabric> = Vec::with_capacity(namespaces.len());
        let mut oid_to_fabric: HashMap<GitOid, usize> = HashMap::new();
        let mut metas: Vec<ObjectMeta> = Vec::new();
        let mut detected_algo: Option<GitHashAlgorithm> = None;

        for namespace in namespaces {
            let fabric = LocalFilesystemFabric::open_read_only_for_inspection(
                root.to_path_buf(),
                namespace,
                MAX_FG_ROOT_OBJECT_BYTES,
                limits.clone(),
            )
            .map_err(|e| format!("open read-only fg fabric {}: {e}", root.display()))?;
            let fabric_idx = fabrics.len();

            // 1. Active compacted segment objects (if a compacted generation is published).
            let compacted_oids = fabric
                .active_compacted_object_ids()
                .map_err(|e| format!("list compacted objects: {e}"))?;
            if !compacted_oids.is_empty() {
                let total_compacted_bytes = fabric
                    .active_compaction_info()
                    .map_err(|e| format!("read active compaction info: {e}"))?
                    .map_or(0, |info| info.total_segment_bytes);
                let mut group: Vec<(GitOid, ObjectType, usize)> = Vec::new();
                for oid in compacted_oids {
                    if oid_to_fabric.contains_key(&oid) {
                        continue;
                    }
                    let header = fabric
                        .read_header_bounded(oid, MAX_FG_ROOT_OBJECT_BYTES)
                        .map_err(|e| format!("read compacted header {oid}: {e}"))?;
                    let Some(object_type) = object_kind_to_type(header.kind) else {
                        continue;
                    };
                    check_or_set_algo(&mut detected_algo, oid.algorithm())?;
                    let expanded_len = usize::try_from(header.payload_length)
                        .map_err(|_| "object length overflow".to_owned())?;
                    group.push((oid, object_type, expanded_len));
                }
                append_segment_group_metas(
                    &group,
                    total_compacted_bytes,
                    fabric_idx,
                    &mut oid_to_fabric,
                    &mut metas,
                );
            }

            // 2. Immutable batch microsegments (`frankengit-pc9g`, under `segments/<ns>/*.seg`).
            let batch_segments = fabric
                .list_batch_segment_candidates(MAX_FG_ROOT_BATCH_SEGMENTS)
                .map_err(|e| format!("list batch segments: {e}"))?;
            for (_name, _path, seg_file_len, seg_oids) in batch_segments {
                let mut group: Vec<(GitOid, ObjectType, usize)> = Vec::new();
                let mut seen_in_seg: HashSet<GitOid> = HashSet::new();
                for oid in seg_oids {
                    if oid_to_fabric.contains_key(&oid) || !seen_in_seg.insert(oid) {
                        continue;
                    }
                    let header = fabric
                        .read_header_bounded(oid, MAX_FG_ROOT_OBJECT_BYTES)
                        .map_err(|e| format!("read batch-segment header {oid}: {e}"))?;
                    let Some(object_type) = object_kind_to_type(header.kind) else {
                        continue;
                    };
                    check_or_set_algo(&mut detected_algo, oid.algorithm())?;
                    let expanded_len = usize::try_from(header.payload_length)
                        .map_err(|_| "object length overflow".to_owned())?;
                    group.push((oid, object_type, expanded_len));
                }
                append_segment_group_metas(
                    &group,
                    seg_file_len,
                    fabric_idx,
                    &mut oid_to_fabric,
                    &mut metas,
                );
            }

            // 3. Loose `FGOB` objects (`objects/<ns>/<fmt>/<oid>`, e.g. >4 MiB blobs or pre-pc9g roots).
            for algo in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
                let loose_candidates = fabric
                    .list_untrusted_physical_object_candidates(algo, MAX_FG_ROOT_LOOSE_OBJECTS)
                    .map_err(|e| format!("list loose objects: {e}"))?;
                for (oid, file_len) in loose_candidates {
                    if oid_to_fabric.contains_key(&oid) {
                        continue;
                    }
                    let header = fabric
                        .read_header_bounded(oid, MAX_FG_ROOT_OBJECT_BYTES)
                        .map_err(|e| format!("read loose header {oid}: {e}"))?;
                    let Some(object_type) = object_kind_to_type(header.kind) else {
                        continue;
                    };
                    check_or_set_algo(&mut detected_algo, oid.algorithm())?;
                    let expanded_len = usize::try_from(header.payload_length)
                        .map_err(|_| "object length overflow".to_owned())?;
                    oid_to_fabric.insert(oid, fabric_idx);
                    metas.push(ObjectMeta {
                        oid,
                        object_type,
                        expanded_len,
                        path_hash: 0,
                        baseline_fgob_bytes: file_len,
                    });
                }
            }

            fabrics.push(fabric);
        }

        let algorithm =
            detected_algo.ok_or_else(|| "no Git objects found in fg root".to_owned())?;
        metas.sort_by_key(|m| m.oid);
        let mut corpus = Self {
            algorithm,
            packed_bytes,
            objects: metas,
            backend: CorpusBackend::FgRoot {
                fabrics,
                oid_to_fabric,
            },
        };
        corpus.populate_path_hashes()?;
        Ok(corpus)
    }

    /// Opens a stock Git bare mirror (or `.git` directory) strictly read-only.
    pub fn open_git_mirror(mirror_dir: &Path) -> Result<Self, String> {
        let git_dir = if mirror_dir.join("objects").is_dir() {
            mirror_dir.to_path_buf()
        } else if mirror_dir.join(".git").join("objects").is_dir() {
            mirror_dir.join(".git")
        } else {
            return Err(format!(
                "not a Git repository or bare mirror: {}",
                mirror_dir.display()
            ));
        };
        let algorithm = detect_git_algorithm(&git_dir);
        let fgob_overhead = match algorithm {
            GitHashAlgorithm::Sha1 => SHA1_FGOB_OVERHEAD_BYTES,
            GitHashAlgorithm::Sha256 => SHA256_FGOB_OVERHEAD_BYTES,
        };
        let pack_dir = git_dir.join("objects").join("pack");
        let mut packs: Vec<PackFileState> = Vec::new();
        let mut oid_to_pack: HashMap<GitOid, PackEntryLocation> = HashMap::new();
        let mut packed_bytes: u64 = 0;

        if pack_dir.is_dir() {
            let mut idx_files: Vec<PathBuf> = Vec::new();
            for entry in
                fs::read_dir(&pack_dir).map_err(|e| format!("read {}: {e}", pack_dir.display()))?
            {
                let entry = entry.map_err(|e| format!("pack dir entry: {e}"))?;
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("idx") {
                    idx_files.push(p);
                }
            }
            idx_files.sort();
            let limits = PackLimits {
                max_input_bytes: 2 * 1024 * 1024 * 1024,
                max_entries: 4_000_000,
                ..PackLimits::default()
            };
            let mut no_deadline = || true;
            for idx_path in idx_files {
                let pack_path = idx_path.with_extension("pack");
                if !pack_path.is_file() {
                    return Err(format!(
                        "missing matching .pack file for {}",
                        idx_path.display()
                    ));
                }
                let pack_data = fs::read(&pack_path)
                    .map_err(|e| format!("read {}: {e}", pack_path.display()))?;
                let pack_len = pack_data.len() as u64;
                packed_bytes = packed_bytes.saturating_add(pack_len);

                // Validate pack header read-only
                if pack_data.len() < 12 {
                    return Err(format!("truncated pack header in {}", pack_path.display()));
                }
                let _ = parse_pack_header(&pack_data[..12], &limits)
                    .map_err(|e| format!("parse pack header {}: {e}", pack_path.display()))?;

                let idx_bytes =
                    fs::read(&idx_path).map_err(|e| format!("read {}: {e}", idx_path.display()))?;
                let parsed = IdxV2::parse(&idx_bytes, algorithm, &limits, &mut no_deadline)
                    .map_err(|e| format!("parse idx {}: {e}", idx_path.display()))?;

                let pack_idx = packs.len();
                for entry in parsed.entries() {
                    oid_to_pack.entry(entry.oid).or_insert(PackEntryLocation {
                        pack_idx,
                        offset: entry.pack_offset,
                    });
                }
                packs.push(PackFileState { data: pack_data });
            }
        }

        // Also scan loose objects under objects/??/*
        let mut loose_paths: HashMap<GitOid, PathBuf> = HashMap::new();
        let objects_dir = git_dir.join("objects");
        for fanout_entry in fs::read_dir(&objects_dir)
            .map_err(|e| format!("read {}: {e}", objects_dir.display()))?
        {
            let fanout_entry = fanout_entry.map_err(|e| format!("objects entry: {e}"))?;
            let fname = fanout_entry.file_name();
            let Some(fname_str) = fname.to_str() else {
                continue;
            };
            if !fanout_entry.path().is_dir()
                || fname_str.len() != 2
                || !fname_str.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            for obj_entry in
                fs::read_dir(fanout_entry.path()).map_err(|e| format!("read fanout: {e}"))?
            {
                let obj_entry = obj_entry.map_err(|e| format!("loose entry: {e}"))?;
                let Some(rest) = obj_entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let hex = format!("{fname_str}{rest}");
                if let Some(oid) = parse_oid_hex(algorithm, &hex)
                    && !oid_to_pack.contains_key(&oid)
                {
                    loose_paths.insert(oid, obj_entry.path());
                }
            }
        }

        let all_oids: Vec<GitOid> = {
            let mut set: Vec<GitOid> = oid_to_pack
                .keys()
                .copied()
                .chain(loose_paths.keys().copied())
                .collect();
            set.sort();
            set.dedup();
            // Order by exact pack-file offset so delta bases precede children and
            // streaming passes enjoy near-100% PackLruCache hit rates.
            set.sort_by_key(|oid| {
                oid_to_pack
                    .get(oid)
                    .map_or((usize::MAX, u64::MAX, *oid), |loc| {
                        (loc.pack_idx, loc.offset, *oid)
                    })
            });
            set
        };
        if all_oids.is_empty() {
            return Err(format!("no Git objects found in {}", git_dir.display()));
        }

        let mut corpus = Self {
            algorithm,
            packed_bytes,
            objects: Vec::with_capacity(all_oids.len()),
            backend: CorpusBackend::GitMirror {
                packs,
                oid_to_pack,
                loose_paths,
                base_offsets: HashSet::new(),
                cache: Mutex::new(PackLruCache::new()),
            },
        };

        // Pass 1: discover exact (object_type, expanded_len) without holding blob bodies in RAM,
        // and record every `(pack_idx, offset)` referenced as a delta base so `PackLruCache`
        // caches ONLY shared delta parents and never evicts them for leaf blobs.
        let mut kind_cache: HashMap<(usize, u64), ObjectType> =
            HashMap::with_capacity(all_oids.len());
        let mut discovered_bases: HashSet<(usize, u64)> = HashSet::new();
        let mut metas = Vec::with_capacity(all_oids.len());
        for oid in all_oids {
            let (object_type, expanded_len) =
                corpus.inspect_object_header(oid, &mut kind_cache, &mut discovered_bases)?;
            metas.push(ObjectMeta {
                oid,
                object_type,
                expanded_len,
                path_hash: 0,
                baseline_fgob_bytes: (expanded_len as u64).saturating_add(fgob_overhead),
            });
        }
        if let CorpusBackend::GitMirror { base_offsets, .. } = &mut corpus.backend {
            *base_offsets = discovered_bases;
        }
        corpus.objects = metas;
        corpus.populate_path_hashes()?;
        Ok(corpus)
    }

    /// Builds an in-memory corpus for unit and synthetic integration tests.
    pub fn from_in_memory(
        algorithm: GitHashAlgorithm,
        entries: Vec<(ObjectType, Vec<u8>, u64)>,
        packed_bytes: u64,
    ) -> Result<Self, String> {
        let fgob_overhead = match algorithm {
            GitHashAlgorithm::Sha1 => SHA1_FGOB_OVERHEAD_BYTES,
            GitHashAlgorithm::Sha256 => SHA256_FGOB_OVERHEAD_BYTES,
        };
        let mut bodies: HashMap<GitOid, (ObjectType, Vec<u8>)> = HashMap::new();
        let mut metas_map: BTreeMap<GitOid, ObjectMeta> = BTreeMap::new();
        for (kind, body, path_hash) in entries {
            let oid = compute_native_oid(algorithm, kind, &body);
            let len = body.len();
            bodies.entry(oid).or_insert((kind, body));
            metas_map.entry(oid).or_insert(ObjectMeta {
                oid,
                object_type: kind,
                expanded_len: len,
                path_hash,
                baseline_fgob_bytes: (len as u64).saturating_add(fgob_overhead),
            });
        }
        Ok(Self {
            algorithm,
            packed_bytes,
            objects: metas_map.into_values().collect(),
            backend: CorpusBackend::InMemory { bodies },
        })
    }

    /// Loads one object's verified uncompressed payload bytes on demand (read-only).
    pub fn load_object(&self, oid: GitOid) -> Result<(ObjectType, Vec<u8>), String> {
        match &self.backend {
            CorpusBackend::InMemory { bodies } => bodies
                .get(&oid)
                .cloned()
                .ok_or_else(|| format!("missing in-memory object {oid}")),
            CorpusBackend::FgRoot {
                fabrics,
                oid_to_fabric,
            } => {
                let &idx = oid_to_fabric
                    .get(&oid)
                    .ok_or_else(|| format!("missing fg fabric object {oid}"))?;
                let whole = fabrics[idx]
                    .read_whole_bounded(oid, MAX_FG_ROOT_OBJECT_BYTES)
                    .map_err(|e| format!("read fg fabric object {oid}: {e}"))?;
                let kind = object_kind_to_type(whole.object.envelope().object_kind())
                    .ok_or_else(|| format!("non-Git object kind for {oid}"))?;
                Ok((kind, whole.object.payload().to_vec()))
            }
            CorpusBackend::GitMirror {
                packs,
                oid_to_pack,
                loose_paths,
                base_offsets,
                cache,
            } => {
                if let Some(loc) = oid_to_pack.get(&oid) {
                    let (kind, arc_bytes) = load_pack_object_at(
                        packs,
                        oid_to_pack,
                        loose_paths,
                        base_offsets,
                        cache,
                        self.algorithm,
                        loc.pack_idx,
                        loc.offset,
                        0,
                    )?;
                    return Ok((kind, (*arc_bytes).clone()));
                }
                if let Some(path) = loose_paths.get(&oid) {
                    return load_loose_git_object(path);
                }
                Err(format!("object {oid} not found in mirror"))
            }
        }
    }

    fn inspect_object_header(
        &self,
        oid: GitOid,
        kind_cache: &mut HashMap<(usize, u64), ObjectType>,
        base_offsets: &mut HashSet<(usize, u64)>,
    ) -> Result<(ObjectType, usize), String> {
        match &self.backend {
            CorpusBackend::GitMirror {
                packs,
                oid_to_pack,
                loose_paths,
                ..
            } => {
                if let Some(loc) = oid_to_pack.get(&oid) {
                    return inspect_pack_header_at(
                        packs,
                        oid_to_pack,
                        loose_paths,
                        kind_cache,
                        base_offsets,
                        self.algorithm,
                        loc.pack_idx,
                        loc.offset,
                    );
                }
                if let Some(path) = loose_paths.get(&oid) {
                    let (kind, body) = load_loose_git_object(path)?;
                    return Ok((kind, body.len()));
                }
                Err(format!("object {oid} not found"))
            }
            _ => {
                let (kind, body) = self.load_object(oid)?;
                Ok((kind, body.len()))
            }
        }
    }

    /// Walks ONLY `tree` objects (never loading blobs) to assign every tree and
    /// blob its deterministic `basename_path_hash` for path-history delta ordering.
    ///
    /// A rename can give the same object several basenames. Use the first entry
    /// in the lowest-OID parent tree, as in an OID-ordered storage root. Keep
    /// reading mirrors in pack order so delta bases stay hot in the reader.
    pub(super) fn populate_path_hashes(&mut self) -> Result<(), String> {
        let mut children = HashMap::with_capacity(self.objects.len());
        for (idx, meta) in self.objects.iter().enumerate() {
            children.insert(meta.oid, (idx, None::<usize>));
        }
        let parse_limits = ParseLimits {
            tree_reference_bytes: self.algorithm.digest_len(),
            ..ParseLimits::default()
        };
        for tree_idx in 0..self.objects.len() {
            if self.objects[tree_idx].object_type != ObjectType::Tree {
                continue;
            }
            let tree_oid = self.objects[tree_idx].oid;
            let (kind, body) = self.load_object(tree_oid)?;
            if kind != ObjectType::Tree {
                continue;
            }
            let Ok(entries) =
                parse_tree(&body, AcceptanceProfile::GitCompatibleImport, &parse_limits)
            else {
                continue;
            };
            for entry in entries {
                let Some(target_oid) = oid_from_raw(self.algorithm, &entry.object_id) else {
                    continue;
                };
                if let Some((child_idx, parent)) = children.get_mut(&target_oid)
                    && parent.is_none_or(|prev| tree_oid < self.objects[prev].oid)
                {
                    *parent = Some(tree_idx);
                    self.objects[*child_idx].path_hash = basename_path_hash(&entry.name).max(1);
                }
            }
        }
        Ok(())
    }
}

fn check_or_set_algo(
    detected_algo: &mut Option<GitHashAlgorithm>,
    algo: GitHashAlgorithm,
) -> Result<(), String> {
    if let Some(prev) = *detected_algo {
        if prev != algo {
            return Err("mixed SHA-1 and SHA-256 objects in fg root".into());
        }
    } else {
        *detected_algo = Some(algo);
    }
    Ok(())
}

fn append_segment_group_metas(
    group: &[(GitOid, ObjectType, usize)],
    total_segment_bytes: u64,
    fabric_idx: usize,
    oid_to_fabric: &mut HashMap<GitOid, usize>,
    metas: &mut Vec<ObjectMeta>,
) {
    if group.is_empty() {
        return;
    }
    let count = group.len() as u64;
    let sum_expanded: u64 = group
        .iter()
        .map(|(_, _, len)| *len as u64)
        .fold(0u64, u64::saturating_add);
    let framing_bytes = total_segment_bytes.saturating_sub(sum_expanded);
    let per_obj_framing = framing_bytes / count;
    let remainder = framing_bytes % count;
    for (idx, &(oid, object_type, expanded_len)) in group.iter().enumerate() {
        let extra = u64::from((idx as u64) < remainder);
        oid_to_fabric.insert(oid, fabric_idx);
        metas.push(ObjectMeta {
            oid,
            object_type,
            expanded_len,
            path_hash: 0,
            baseline_fgob_bytes: (expanded_len as u64)
                .saturating_add(per_obj_framing)
                .saturating_add(extra),
        });
    }
}

const fn object_kind_to_type(kind: ObjectKind) -> Option<ObjectType> {
    match kind {
        ObjectKind::Commit => Some(ObjectType::Commit),
        ObjectKind::Tree => Some(ObjectType::Tree),
        ObjectKind::Blob => Some(ObjectType::Blob),
        ObjectKind::Tag => Some(ObjectType::Tag),
        ObjectKind::Internal => None,
    }
}

fn detect_git_algorithm(git_dir: &Path) -> GitHashAlgorithm {
    let config_path = git_dir.join("config");
    if let Ok(text) = fs::read_to_string(&config_path) {
        for line in text.lines() {
            let trimmed = line.trim().to_ascii_lowercase();
            if trimmed.starts_with("objectformat") && trimmed.contains("sha256") {
                return GitHashAlgorithm::Sha256;
            }
        }
    }
    GitHashAlgorithm::Sha1
}

fn parse_oid_hex(algorithm: GitHashAlgorithm, hex: &str) -> Option<GitOid> {
    let expected_hex = algorithm.digest_len() * 2;
    if hex.len() != expected_hex {
        return None;
    }
    let mut bytes = Vec::with_capacity(algorithm.digest_len());
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        bytes.push((hi << 4) | lo);
    }
    match algorithm {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = bytes.try_into().ok()?;
            Some(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = bytes.try_into().ok()?;
            Some(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn load_loose_git_object(path: &Path) -> Result<(ObjectType, Vec<u8>), String> {
    let compressed = fs::read(path).map_err(|e| format!("read loose {}: {e}", path.display()))?;
    let (raw, _) = decompress_zlib(&compressed)?;
    let Some(nul) = raw.iter().position(|&b| b == 0) else {
        return Err(format!(
            "loose object missing NUL header: {}",
            path.display()
        ));
    };
    let header = std::str::from_utf8(&raw[..nul])
        .map_err(|_| format!("non-UTF-8 loose header: {}", path.display()))?;
    let Some((kind_str, len_str)) = header.split_once(' ') else {
        return Err(format!("malformed loose header: {}", path.display()));
    };
    let kind = match kind_str {
        "commit" => ObjectType::Commit,
        "tree" => ObjectType::Tree,
        "blob" => ObjectType::Blob,
        "tag" => ObjectType::Tag,
        other => return Err(format!("unknown loose object type {other}")),
    };
    let declared: usize = len_str
        .parse()
        .map_err(|_| format!("invalid loose object length {len_str}"))?;
    let body = raw[nul + 1..].to_vec();
    if body.len() != declared {
        return Err(format!(
            "loose object size mismatch in {}: declared {declared}, got {}",
            path.display(),
            body.len()
        ));
    }
    Ok((kind, body))
}

fn pack_slice_from(pack: &PackFileState, offset: u64) -> Result<&[u8], String> {
    let start = usize::try_from(offset).map_err(|_| "pack offset overflow".to_owned())?;
    pack.data
        .get(start..)
        .ok_or_else(|| format!("pack offset {offset} >= len {}", pack.data.len()))
}

fn oid_from_raw(algorithm: GitHashAlgorithm, raw: &[u8]) -> Option<GitOid> {
    match algorithm {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = raw.try_into().ok()?;
            Some(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = raw.try_into().ok()?;
            Some(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

fn header_pack_limits() -> PackLimits {
    PackLimits {
        max_input_bytes: 2 * 1024 * 1024 * 1024,
        max_object_bytes: 128 * 1024 * 1024,
        max_total_expanded_bytes: 512 * 1024 * 1024,
        max_entries: 4_000_000,
        ..PackLimits::default()
    }
}

fn read_pack_entry_inflated(
    pack: &PackFileState,
    offset: u64,
    format: ObjectFormat,
) -> Result<(EntryKind, Option<ParsedDeltaBase>, Vec<u8>), String> {
    let mut no_deadline = || true;
    let limits = header_pack_limits();
    let slice = pack_slice_from(pack, offset)?;
    let (header, hdr_consumed) = decode_entry_header(slice, &limits, &mut no_deadline)
        .map_err(|e| format!("decode pack entry header at {offset}: {e}"))?;
    let mut cursor = hdr_consumed;
    let delta_base = match header.kind {
        EntryKind::OfsDelta | EntryKind::RefDelta => {
            let base = parse_delta_base(
                header.kind,
                offset,
                &slice[cursor..],
                format,
                &mut no_deadline,
            )
            .map_err(|e| format!("parse delta base at {offset}: {e}"))?;
            cursor += match &base {
                ParsedDeltaBase::Ofs { consumed, .. } | ParsedDeltaBase::Ref { consumed, .. } => {
                    *consumed
                }
            };
            Some(base)
        }
        _ => None,
    };
    let (inflated, _) = decompress_zlib(&slice[cursor..])
        .map_err(|e| format!("inflate pack entry at {offset}: {e}"))?;
    Ok((header.kind, delta_base, inflated))
}

fn resolve_pack_kind_at(
    packs: &[PackFileState],
    oid_to_pack: &HashMap<GitOid, PackEntryLocation>,
    loose_paths: &HashMap<GitOid, PathBuf>,
    kind_cache: &mut HashMap<(usize, u64), ObjectType>,
    base_offsets: &mut HashSet<(usize, u64)>,
    format: ObjectFormat,
    pack_idx: usize,
    offset: u64,
    depth: usize,
) -> Result<ObjectType, String> {
    if let Some(&cached) = kind_cache.get(&(pack_idx, offset)) {
        return Ok(cached);
    }
    if depth > 256 {
        return Err("pack delta chain exceeded 256 while resolving kind".into());
    }
    let pack = &packs[pack_idx];
    let slice = pack_slice_from(pack, offset)?;
    let limits = header_pack_limits();
    let mut no_deadline = || true;
    let (header, hdr_consumed) = decode_entry_header(slice, &limits, &mut no_deadline)
        .map_err(|e| format!("decode header at {offset}: {e}"))?;
    let kind = match header.kind {
        EntryKind::Commit => ObjectType::Commit,
        EntryKind::Tree => ObjectType::Tree,
        EntryKind::Blob => ObjectType::Blob,
        EntryKind::Tag => ObjectType::Tag,
        EntryKind::OfsDelta | EntryKind::RefDelta => {
            let base = parse_delta_base(
                header.kind,
                offset,
                &slice[hdr_consumed..],
                format,
                &mut no_deadline,
            )
            .map_err(|e| format!("parse delta base at {offset}: {e}"))?;
            match &base {
                ParsedDeltaBase::Ofs { base_offset, .. } => {
                    base_offsets.insert((pack_idx, *base_offset));
                    resolve_pack_kind_at(
                        packs,
                        oid_to_pack,
                        loose_paths,
                        kind_cache,
                        base_offsets,
                        format,
                        pack_idx,
                        *base_offset,
                        depth + 1,
                    )?
                }
                ParsedDeltaBase::Ref { base: base_oid, .. } => {
                    if let Some(loc) = oid_to_pack.get(base_oid) {
                        base_offsets.insert((loc.pack_idx, loc.offset));
                        resolve_pack_kind_at(
                            packs,
                            oid_to_pack,
                            loose_paths,
                            kind_cache,
                            base_offsets,
                            format,
                            loc.pack_idx,
                            loc.offset,
                            depth + 1,
                        )?
                    } else if let Some(path) = loose_paths.get(base_oid) {
                        load_loose_git_object(path)?.0
                    } else {
                        return Err(format!("missing REF_DELTA base {base_oid}"));
                    }
                }
            }
        }
    };
    kind_cache.insert((pack_idx, offset), kind);
    Ok(kind)
}

fn inspect_pack_header_at(
    packs: &[PackFileState],
    oid_to_pack: &HashMap<GitOid, PackEntryLocation>,
    loose_paths: &HashMap<GitOid, PathBuf>,
    kind_cache: &mut HashMap<(usize, u64), ObjectType>,
    base_offsets: &mut HashSet<(usize, u64)>,
    format: ObjectFormat,
    pack_idx: usize,
    offset: u64,
) -> Result<(ObjectType, usize), String> {
    let pack = &packs[pack_idx];
    let slice = pack_slice_from(pack, offset)?;
    let limits = header_pack_limits();
    let mut no_deadline = || true;
    let (header, _) = decode_entry_header(slice, &limits, &mut no_deadline)
        .map_err(|e| format!("decode header at {offset}: {e}"))?;
    match header.kind {
        EntryKind::Commit => {
            kind_cache.insert((pack_idx, offset), ObjectType::Commit);
            Ok((ObjectType::Commit, header.declared_size))
        }
        EntryKind::Tree => {
            kind_cache.insert((pack_idx, offset), ObjectType::Tree);
            Ok((ObjectType::Tree, header.declared_size))
        }
        EntryKind::Blob => {
            kind_cache.insert((pack_idx, offset), ObjectType::Blob);
            Ok((ObjectType::Blob, header.declared_size))
        }
        EntryKind::Tag => {
            kind_cache.insert((pack_idx, offset), ObjectType::Tag);
            Ok((ObjectType::Tag, header.declared_size))
        }
        EntryKind::OfsDelta | EntryKind::RefDelta => {
            let base_kind = resolve_pack_kind_at(
                packs,
                oid_to_pack,
                loose_paths,
                kind_cache,
                base_offsets,
                format,
                pack_idx,
                offset,
                0,
            )?;
            // Inflate ONLY this leaf delta program once to read exact target result size varint
            let (_, _, delta_program) = read_pack_entry_inflated(pack, offset, format)?;
            let (_, target_len) = fgit_pack::delta_declared_sizes(&delta_program, &mut no_deadline)
                .map_err(|e| format!("delta declared sizes at {offset}: {e}"))?;
            Ok((base_kind, target_len))
        }
    }
}

fn load_pack_object_at(
    packs: &[PackFileState],
    oid_to_pack: &HashMap<GitOid, PackEntryLocation>,
    loose_paths: &HashMap<GitOid, PathBuf>,
    base_offsets: &HashSet<(usize, u64)>,
    cache: &Mutex<PackLruCache>,
    format: ObjectFormat,
    pack_idx: usize,
    offset: u64,
    depth: usize,
) -> Result<(ObjectType, Arc<Vec<u8>>), String> {
    if depth > 256 {
        return Err("pack delta chain exceeded 256 while loading object".into());
    }
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(&(pack_idx, offset))
    {
        return Ok(hit);
    }
    let pack = &packs[pack_idx];
    let (kind, delta_base, inflated) = read_pack_entry_inflated(pack, offset, format)?;
    let resolved = match kind {
        EntryKind::Commit => (ObjectType::Commit, inflated),
        EntryKind::Tree => (ObjectType::Tree, inflated),
        EntryKind::Blob => (ObjectType::Blob, inflated),
        EntryKind::Tag => (ObjectType::Tag, inflated),
        EntryKind::OfsDelta | EntryKind::RefDelta => {
            let base_ref = delta_base.ok_or_else(|| "missing delta base".to_owned())?;
            let (base_type, base_bytes) = match base_ref {
                ParsedDeltaBase::Ofs { base_offset, .. } => load_pack_object_at(
                    packs,
                    oid_to_pack,
                    loose_paths,
                    base_offsets,
                    cache,
                    format,
                    pack_idx,
                    base_offset,
                    depth + 1,
                )?,
                ParsedDeltaBase::Ref { base, .. } => {
                    if let Some(loc) = oid_to_pack.get(&base) {
                        load_pack_object_at(
                            packs,
                            oid_to_pack,
                            loose_paths,
                            base_offsets,
                            cache,
                            format,
                            loc.pack_idx,
                            loc.offset,
                            depth + 1,
                        )?
                    } else if let Some(path) = loose_paths.get(&base) {
                        let (k, b) = load_loose_git_object(path)?;
                        (k, Arc::new(b))
                    } else {
                        return Err(format!("missing REF_DELTA base {base}"));
                    }
                }
            };
            let limits = PackLimits {
                max_object_bytes: 128 * 1024 * 1024,
                max_total_expanded_bytes: 512 * 1024 * 1024,
                max_delta_work: 512 * 1024 * 1024,
                ..PackLimits::default()
            };
            let mut no_deadline = || true;
            let result = apply_delta(&base_bytes, &inflated, &limits, &mut no_deadline)
                .map_err(|e| format!("apply_delta at {offset}: {e}"))?;
            (base_type, result)
        }
    };
    let shared = (resolved.0, Arc::new(resolved.1));
    if base_offsets.contains(&(pack_idx, offset))
        && let Ok(mut guard) = cache.lock()
    {
        guard.insert((pack_idx, offset), (shared.0, Arc::clone(&shared.1)));
    }
    Ok(shared)
}
