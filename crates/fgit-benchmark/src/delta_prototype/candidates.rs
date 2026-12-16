//! Candidate stored-object encodings for `frankengit-epic-zy8q.50`:
//! - Baseline: whole uncompressed FGOB objects (`baseline_whole_fgob`)
//! - Candidate A: Git pack delta programs (`crates/fgit-pack/src/delta.rs`) at
//!   bounded chain depths (10, 50), stored raw and `fgit-deflate`-compressed
//! - Candidate B: First-party Gear-hash content-defined blocks at 4/16/64 KiB
//!   deduplicated by SHA-256 digest and compressed with `fgit-deflate`
//! - Candidate C: Per-object `fgit-deflate` compression only (control)

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Instant;

use fgit_crypto::sha256_digest;
use fgit_git_object::ObjectType;
use fgit_pack::{DeltaSearch, IndexedDeltaBase, PackLimits, apply_delta, encode_delta_program};
use fgit_types::native::{GitHashAlgorithm, GitOid};

use super::codec::{
    CdcProfile, StreamingGitOidHasher, chunk_boundaries, compress_zlib, compute_native_oid,
    decompress_zlib,
};
use super::source::{ObjectCorpus, ObjectMeta};

/// Sliding window size matching Git's default `--window=10`.
pub const DELTA_WINDOW_SIZE: usize = 10;
/// Store-level per-object index entry overhead (32 B OID + 8 B segment + 8 B offset + 8 B len + 4 B meta + 4 B CRC).
pub const INDEX_ENTRY_BYTES: u64 = 64;
/// Per-record framing header overhead in a packed store segment.
pub const RECORD_HEADER_BYTES: u64 = 8;
/// Per-unique-block index entry overhead (32 B block digest + 8 B offset/len).
pub const BLOCK_INDEX_ENTRY_BYTES: u64 = 40;
/// Per-unique-block segment header overhead.
pub const BLOCK_HEADER_BYTES: u64 = 8;
/// Per-chunk digest reference stored inside an object's block manifest.
pub const CHUNK_REF_BYTES: u64 = 32;
/// Exhaustive cold reconstruction threshold: repositories with expanded bytes <= 1 GiB
/// time every single object cold; larger multi-GiB corpora (`frankengit`, `beads_rust`,
/// `asupersync`) still verify 100% of OIDs exhaustively and time a deterministic stratified
/// cold sample (all max-depth entries + top 128 largest + 2,048 stride).
const EXHAUSTIVE_COLD_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024;
const STRATIFIED_COLD_TARGET_SAMPLES: usize = 2_048;
/// Partition very large single-path groups (>= 16 MiB and > 128 versions, e.g.
/// `.beads/issues.jsonl`) into deterministic contiguous chunks so all worker threads
/// encode them in parallel without adding more than < 0.8% extra bases.
const LARGE_GROUP_PARALLEL_SPLIT_BYTES: u64 = 16 * 1024 * 1024;
const LARGE_GROUP_CHUNK_OBJECTS: usize = 128;

/// Closed enumeration of all evaluated stored-object encodings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodingSpec {
    BaselineWholeFgob,
    CandidateADelta { max_depth: u16, compress: bool },
    CandidateBCdc(CdcProfile),
    CandidateCDeflateOnly,
}

impl EncodingSpec {
    #[must_use]
    pub const fn all() -> [Self; 9] {
        [
            Self::BaselineWholeFgob,
            Self::CandidateADelta {
                max_depth: 10,
                compress: false,
            },
            Self::CandidateADelta {
                max_depth: 10,
                compress: true,
            },
            Self::CandidateADelta {
                max_depth: 50,
                compress: false,
            },
            Self::CandidateADelta {
                max_depth: 50,
                compress: true,
            },
            Self::CandidateBCdc(CdcProfile::TARGET_4K),
            Self::CandidateBCdc(CdcProfile::TARGET_16K),
            Self::CandidateBCdc(CdcProfile::TARGET_64K),
            Self::CandidateCDeflateOnly,
        ]
    }

    #[must_use]
    pub const fn encoding_name(self) -> &'static str {
        match self {
            Self::BaselineWholeFgob => "baseline_whole_fgob",
            Self::CandidateADelta { .. } => "candidate_a_git_delta",
            Self::CandidateBCdc(_) => "candidate_b_cdc_blocks",
            Self::CandidateCDeflateOnly => "candidate_c_deflate_only",
        }
    }

    #[must_use]
    pub fn params_label(self) -> String {
        match self {
            Self::BaselineWholeFgob => "fgob_uncompressed".to_owned(),
            Self::CandidateADelta {
                max_depth,
                compress,
            } => format!(
                "depth={max_depth},window={DELTA_WINDOW_SIZE},compression={}",
                if compress { "fgit-deflate" } else { "raw" }
            ),
            Self::CandidateBCdc(profile) => {
                format!("target={},compression=fgit-deflate", profile.name)
            }
            Self::CandidateCDeflateOnly => "compression=fgit-deflate".to_owned(),
        }
    }
}

/// Complete exact measurement for one `(repo, encoding)` pass.
#[derive(Clone, Debug)]
pub struct CandidateMeasurement {
    pub spec: EncodingSpec,
    pub objects: u64,
    pub expanded_bytes: u64,
    pub packed_bytes: u64,
    pub stored_bytes: u64,
    pub payload_bytes: u64,
    pub index_and_envelope_bytes: u64,
    /// `stored_bytes * 1_000_000 / packed_bytes` (exact integer parts-per-million).
    pub a_obj_ppm: u64,
    pub encode_ns: u64,
    pub reconstruct_ns_p50: u64,
    pub reconstruct_ns_p99: u64,
    pub reconstruct_ns_max: u64,
    pub reconstruct_bytes_read_p50: u64,
    pub reconstruct_bytes_read_p99: u64,
    pub reconstruct_bytes_read_max: u64,
    pub chain_depth_p50: u16,
    pub chain_depth_p99: u16,
    pub chain_depth_max: u16,
    pub worst_object_oid: String,
    pub worst_object_bytes: u64,
    pub worst_object_depth: u16,
    pub clone_pack_entries: u64,
    pub direct_delta_reusable_entries: u64,
    pub new_delta_needed_entries: u64,
    pub direct_delta_reuse_ppm: u64,
    pub unique_blocks: Option<u64>,
    pub total_chunk_refs: Option<u64>,
    pub verified_objects: u64,
    pub cold_timed_objects: u64,
    pub oid_mismatches: u64,
    pub peak_rss_bytes: u64,
    pub elapsed_ns: u64,
}

/// Stored representation of one object in Candidate A.
#[derive(Clone, Debug)]
pub enum DeltaStoredPayload {
    Base { data: Vec<u8> },
    Delta { base: GitOid, program: Vec<u8> },
}

#[derive(Clone, Debug)]
pub struct DeltaStoreEntry {
    pub oid: GitOid,
    pub object_type: ObjectType,
    pub expanded_len: usize,
    pub depth: u16,
    pub payload: DeltaStoredPayload,
}

/// In-memory encoded Candidate A store (exposed for unit & planted-corruption tests).
#[derive(Clone, Debug)]
pub struct DeltaStore {
    pub algorithm: GitHashAlgorithm,
    pub compress: bool,
    pub max_depth: u16,
    pub entries: BTreeMap<GitOid, DeltaStoreEntry>,
}

impl DeltaStore {
    /// Cold-reconstructs `oid` from its stored chain, returning
    /// `(reconstructed_bytes, stored_bytes_read, chain_depth)` after verifying native OID.
    pub fn reconstruct_and_verify(&self, oid: GitOid) -> Result<(Vec<u8>, u64, u16), String> {
        let mut chain: Vec<&DeltaStoreEntry> = Vec::new();
        let mut cur = oid;
        loop {
            let entry = self
                .entries
                .get(&cur)
                .ok_or_else(|| format!("missing delta entry {cur}"))?;
            chain.push(entry);
            if chain.len() > usize::from(self.max_depth) + 1 {
                return Err(format!(
                    "delta chain for {oid} exceeded max_depth {}",
                    self.max_depth
                ));
            }
            match &entry.payload {
                DeltaStoredPayload::Base { .. } => break,
                DeltaStoredPayload::Delta { base, .. } => cur = *base,
            }
        }
        let target_entry = chain[0];
        let depth = u16::try_from(chain.len() - 1).unwrap_or(u16::MAX);
        let mut bytes_read: u64 = 0;

        // Start from root base at the back of `chain`
        let root = chain.pop().ok_or_else(|| "empty delta chain".to_owned())?;
        let mut current_bytes = match &root.payload {
            DeltaStoredPayload::Base { data } => {
                bytes_read = bytes_read.saturating_add(data.len() as u64);
                if self.compress {
                    decompress_zlib(data)?.0
                } else {
                    data.clone()
                }
            }
            DeltaStoredPayload::Delta { .. } => {
                return Err("delta chain root was not a Base".into());
            }
        };

        let limits = PackLimits {
            max_object_bytes: 128 * 1024 * 1024,
            max_total_expanded_bytes: 512 * 1024 * 1024,
            max_delta_work: 512 * 1024 * 1024,
            ..PackLimits::default()
        };
        let mut no_deadline = || true;

        while let Some(step) = chain.pop() {
            let DeltaStoredPayload::Delta { program, .. } = &step.payload else {
                return Err("non-delta entry mid-chain".into());
            };
            bytes_read = bytes_read.saturating_add(program.len() as u64);
            let raw_program = if self.compress {
                decompress_zlib(program)?.0
            } else {
                program.clone()
            };
            current_bytes = apply_delta(&current_bytes, &raw_program, &limits, &mut no_deadline)
                .map_err(|e| format!("apply_delta for {}: {e}", step.oid))?;
        }

        let actual_oid =
            compute_native_oid(self.algorithm, target_entry.object_type, &current_bytes);
        if actual_oid != target_entry.oid {
            return Err(format!(
                "OID mismatch on delta reconstruction: expected {}, got {actual_oid}",
                target_entry.oid
            ));
        }
        Ok((current_bytes, bytes_read, depth))
    }

    #[must_use]
    pub fn byte_accounting(&self) -> (u64, u64, u64, u64) {
        let oid_len = self.algorithm.digest_len() as u64;
        let mut payload_bytes = 0u64;
        let mut overhead_bytes = 0u64;
        let mut delta_count = 0u64;
        for entry in self.entries.values() {
            overhead_bytes = overhead_bytes
                .saturating_add(INDEX_ENTRY_BYTES)
                .saturating_add(RECORD_HEADER_BYTES);
            match &entry.payload {
                DeltaStoredPayload::Base { data } => {
                    payload_bytes = payload_bytes.saturating_add(data.len() as u64);
                }
                DeltaStoredPayload::Delta { program, .. } => {
                    delta_count += 1;
                    overhead_bytes = overhead_bytes.saturating_add(oid_len);
                    payload_bytes = payload_bytes.saturating_add(program.len() as u64);
                }
            }
        }
        (
            payload_bytes.saturating_add(overhead_bytes),
            payload_bytes,
            overhead_bytes,
            delta_count,
        )
    }
}

/// Stored manifest of one object in Candidate B (content-defined blocks).
#[derive(Clone, Debug)]
pub struct CdcObjectManifest {
    pub oid: GitOid,
    pub object_type: ObjectType,
    pub expanded_len: usize,
    pub chunks: Vec<[u8; 32]>,
}

/// In-memory encoded Candidate B store (exposed for unit & planted-corruption tests).
#[derive(Clone, Debug)]
pub struct CdcBlockStore {
    pub algorithm: GitHashAlgorithm,
    pub profile: CdcProfile,
    pub blocks: BTreeMap<[u8; 32], Vec<u8>>,
    pub manifests: BTreeMap<GitOid, CdcObjectManifest>,
}

impl CdcBlockStore {
    /// Reconstructs `oid` by fetching and decompressing each block in manifest order,
    /// verifies exact native Git OID, and returns `(reconstructed_bytes, stored_bytes_read)`.
    pub fn reconstruct_and_verify(&self, oid: GitOid) -> Result<(Vec<u8>, u64), String> {
        let manifest = self
            .manifests
            .get(&oid)
            .ok_or_else(|| format!("missing CDC manifest for {oid}"))?;
        let mut out = Vec::with_capacity(manifest.expanded_len);
        let mut bytes_read = (manifest.chunks.len() as u64).saturating_mul(CHUNK_REF_BYTES);
        for digest in &manifest.chunks {
            let compressed = self
                .blocks
                .get(digest)
                .ok_or_else(|| format!("missing CDC block for {oid}"))?;
            bytes_read = bytes_read.saturating_add(compressed.len() as u64);
            let (plain, _) = decompress_zlib(compressed)?;
            out.extend_from_slice(&plain);
        }
        let actual_oid = compute_native_oid(self.algorithm, manifest.object_type, &out);
        if actual_oid != manifest.oid {
            return Err(format!(
                "OID mismatch on CDC reconstruction: expected {}, got {actual_oid}",
                manifest.oid
            ));
        }
        Ok((out, bytes_read))
    }

    /// Streaming verification without allocating a multi-MiB combined buffer.
    pub fn verify_streaming(&self, oid: GitOid) -> Result<u64, String> {
        let manifest = self
            .manifests
            .get(&oid)
            .ok_or_else(|| format!("missing CDC manifest for {oid}"))?;
        let mut hasher =
            StreamingGitOidHasher::new(self.algorithm, manifest.object_type, manifest.expanded_len);
        let mut bytes_read = (manifest.chunks.len() as u64).saturating_mul(CHUNK_REF_BYTES);
        let mut total_plain = 0usize;
        for digest in &manifest.chunks {
            let compressed = self
                .blocks
                .get(digest)
                .ok_or_else(|| format!("missing CDC block for {oid}"))?;
            bytes_read = bytes_read.saturating_add(compressed.len() as u64);
            let (plain, _) = decompress_zlib(compressed)?;
            total_plain = total_plain.saturating_add(plain.len());
            hasher.update(&plain);
        }
        if total_plain != manifest.expanded_len {
            return Err(format!(
                "CDC length mismatch for {oid}: expected {}, got {total_plain}",
                manifest.expanded_len
            ));
        }
        let actual = hasher.finish();
        if actual != manifest.oid {
            return Err(format!(
                "OID mismatch on CDC streaming verification: expected {}, got {actual}",
                manifest.oid
            ));
        }
        Ok(bytes_read)
    }

    #[must_use]
    pub fn byte_accounting(&self) -> (u64, u64, u64, u64) {
        let block_payload: u64 = self
            .blocks
            .values()
            .map(|b| b.len() as u64)
            .fold(0u64, u64::saturating_add);
        let block_overhead = (self.blocks.len() as u64)
            .saturating_mul(BLOCK_INDEX_ENTRY_BYTES.saturating_add(BLOCK_HEADER_BYTES));
        let mut total_chunk_refs = 0u64;
        let mut manifest_overhead = 0u64;
        for m in self.manifests.values() {
            let refs = m.chunks.len() as u64;
            total_chunk_refs = total_chunk_refs.saturating_add(refs);
            manifest_overhead = manifest_overhead
                .saturating_add(INDEX_ENTRY_BYTES)
                .saturating_add(RECORD_HEADER_BYTES)
                .saturating_add(refs.saturating_mul(CHUNK_REF_BYTES));
        }
        let overhead = block_overhead.saturating_add(manifest_overhead);
        (
            block_payload.saturating_add(overhead),
            block_payload,
            overhead,
            total_chunk_refs,
        )
    }
}

/// Encodes an `ObjectCorpus` into a `DeltaStore` using first-party `fgit-pack`
/// delta encoding (`DeltaSearch::IndexedBlocks`) over path-history sliding windows.
pub fn encode_delta_store(
    corpus: &ObjectCorpus,
    max_depth: u16,
    compress: bool,
    threads: usize,
) -> Result<DeltaStore, String> {
    // Partition into independent `(object_type_code, path_hash)` groups.
    let mut groups: BTreeMap<(u8, u64), Vec<&ObjectMeta>> = BTreeMap::new();
    for meta in &corpus.objects {
        groups
            .entry((object_type_rank(meta.object_type), meta.path_hash))
            .or_default()
            .push(meta);
    }
    // Sort each group by (expanded_len DESC, oid ASC) matching Git pack-objects window order,
    // and split massive single-path groups (e.g. rewritten JSONL ledgers) into deterministic
    // contiguous chunks so all threads stay busy rather than bottlenecking on 1 core.
    let mut group_list: Vec<Vec<&ObjectMeta>> = Vec::new();
    for mut v in groups.into_values() {
        v.sort_by(|a, b| {
            b.expanded_len
                .cmp(&a.expanded_len)
                .then_with(|| a.oid.cmp(&b.oid))
        });
        let total_bytes: u64 = v
            .iter()
            .map(|m| m.expanded_len as u64)
            .fold(0u64, u64::saturating_add);
        if v.len() > LARGE_GROUP_CHUNK_OBJECTS && total_bytes >= LARGE_GROUP_PARALLEL_SPLIT_BYTES {
            for chunk in v.chunks(LARGE_GROUP_CHUNK_OBJECTS) {
                group_list.push(chunk.to_vec());
            }
        } else {
            group_list.push(v);
        }
    }
    // Schedule largest groups first across worker threads to avoid straggler tails.
    group_list.sort_by(|a, b| {
        let sa: u64 = a.iter().map(|m| m.expanded_len as u64).sum();
        let sb: u64 = b.iter().map(|m| m.expanded_len as u64).sum();
        sb.cmp(&sa)
    });

    let workers = threads.max(1).min(group_list.len().max(1));
    let next_idx = Mutex::new(0usize);
    let results: Mutex<Vec<DeltaStoreEntry>> = Mutex::new(Vec::with_capacity(corpus.objects.len()));
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local_entries = Vec::new();
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        return;
                    }
                    let idx = {
                        let Ok(mut guard) = next_idx.lock() else {
                            return;
                        };
                        if *guard >= group_list.len() {
                            break;
                        }
                        let i = *guard;
                        *guard += 1;
                        i
                    };
                    match encode_delta_group(corpus, &group_list[idx], max_depth, compress) {
                        Ok(mut group_entries) => local_entries.append(&mut group_entries),
                        Err(err) => {
                            if let Ok(mut g) = first_err.lock()
                                && g.is_none()
                            {
                                *g = Some(err);
                            }
                            return;
                        }
                    }
                }
                if let Ok(mut guard) = results.lock() {
                    guard.append(&mut local_entries);
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or(None) {
        return Err(err);
    }
    let mut entries = BTreeMap::new();
    for entry in results.into_inner().unwrap_or_default() {
        entries.insert(entry.oid, entry);
    }
    Ok(DeltaStore {
        algorithm: corpus.algorithm,
        compress,
        max_depth,
        entries,
    })
}

struct WindowCandidate {
    oid: GitOid,
    depth: u16,
    body: Vec<u8>,
    indexed: Option<IndexedDeltaBase>,
    index_built: bool,
}

fn encode_delta_group(
    corpus: &ObjectCorpus,
    group: &[&ObjectMeta],
    max_depth: u16,
    compress: bool,
) -> Result<Vec<DeltaStoreEntry>, String> {
    let pack_limits = PackLimits {
        max_object_bytes: 128 * 1024 * 1024,
        max_total_expanded_bytes: 512 * 1024 * 1024,
        max_index_entries: 65_536,
        ..PackLimits::default()
    };
    let oid_len = corpus.algorithm.digest_len();
    let mut window: VecDeque<WindowCandidate> = VecDeque::with_capacity(DELTA_WINDOW_SIZE + 1);
    let mut out = Vec::with_capacity(group.len());
    let mut no_deadline = || true;

    for meta in group {
        let (kind, body) = corpus.load_object(meta.oid)?;
        // Follow upstream Git `pack-objects` (`try_delta`): select the smallest raw delta
        // strictly below the raw size ceiling (half of uncompressed target minus base OID
        // reference when compressing, or strictly below raw body length when uncompressed),
        // then apply `fgit-deflate` ONCE to the winning representation only. This produces
        // deterministic delta graphs and avoids wasting CPU compressing rejected candidates
        // or discarded multi-MiB standalone blobs.
        let mut best_raw_delta: Option<(GitOid, u16, Vec<u8>)> = None;
        let initial_raw_ceiling = if compress {
            (body.len() / 2).saturating_sub(oid_len)
        } else {
            body.len().saturating_sub(oid_len)
        };
        let mut best_raw_len = initial_raw_ceiling;

        if max_depth > 0 && best_raw_len > 0 {
            let t_len = body.len();
            // Iterate newest-to-oldest (closest size first) so tight deltas shrink bounds early.
            for cand in window.iter_mut().rev() {
                if cand.depth >= max_depth {
                    continue;
                }
                // Standard Git size-ratio window guard: skip candidates > 4x larger or < 1/4 size
                let b_len = cand.body.len();
                if b_len == 0 || b_len > t_len.saturating_mul(4) || t_len > b_len.saturating_mul(4)
                {
                    continue;
                }
                let raw_bound = best_raw_len.saturating_sub(1);
                if raw_bound == 0 {
                    break;
                }
                let mut candidate_prog = encode_delta_program(
                    &cand.body,
                    &body,
                    DeltaSearch::PrefixSuffix,
                    None,
                    raw_bound,
                    &mut no_deadline,
                )
                .map_err(|e| format!("prefix/suffix delta for {}: {e}", meta.oid))?;

                let fast_enough = t_len >= 65_536
                    && candidate_prog
                        .as_ref()
                        .is_some_and(|p| p.len().saturating_mul(32) < t_len);
                if !fast_enough {
                    if !cand.index_built {
                        cand.indexed =
                            IndexedDeltaBase::build(&cand.body, &pack_limits, &mut no_deadline)
                                .map_err(|e| format!("build delta index: {e}"))?;
                        cand.index_built = true;
                    }
                    let indexed_bound = candidate_prog
                        .as_ref()
                        .map_or(raw_bound, |p| p.len().saturating_sub(1).min(raw_bound));
                    if indexed_bound > 0
                        && let Some(better) = encode_delta_program(
                            &cand.body,
                            &body,
                            DeltaSearch::IndexedBlocks,
                            cand.indexed.as_ref(),
                            indexed_bound,
                            &mut no_deadline,
                        )
                        .map_err(|e| format!("indexed delta for {}: {e}", meta.oid))?
                    {
                        candidate_prog = Some(better);
                    }
                }

                if let Some(prog) = candidate_prog
                    && prog.len() < best_raw_len
                {
                    best_raw_len = prog.len();
                    best_raw_delta = Some((cand.oid, cand.depth + 1, prog));
                    // Once an adjacent version yields a >32x raw delta on a >=64 KiB blob,
                    // scanning older window versions yields negligible gain.
                    if t_len >= 65_536 && best_raw_len.saturating_mul(32) < t_len {
                        break;
                    }
                }
            }
        }

        let (entry_depth, payload) = match best_raw_delta {
            Some((base, depth, raw_prog)) => {
                let stored_prog = if compress {
                    compress_zlib(&raw_prog)?
                } else {
                    raw_prog
                };
                (
                    depth,
                    DeltaStoredPayload::Delta {
                        base,
                        program: stored_prog,
                    },
                )
            }
            None => {
                let standalone_data = if compress {
                    compress_zlib(&body)?
                } else {
                    body.clone()
                };
                (
                    0,
                    DeltaStoredPayload::Base {
                        data: standalone_data,
                    },
                )
            }
        };
        out.push(DeltaStoreEntry {
            oid: meta.oid,
            object_type: kind,
            expanded_len: body.len(),
            depth: entry_depth,
            payload,
        });

        if entry_depth < max_depth {
            if window.len() >= DELTA_WINDOW_SIZE {
                let _ = window.pop_front();
            }
            window.push_back(WindowCandidate {
                oid: meta.oid,
                depth: entry_depth,
                body,
                indexed: None,
                index_built: false,
            });
        }
    }
    Ok(out)
}

/// Encodes an `ObjectCorpus` into a deduplicated, `fgit-deflate`-compressed
/// `CdcBlockStore` using first-party Gear-hash chunking.
pub fn encode_cdc_store(
    corpus: &ObjectCorpus,
    profile: CdcProfile,
    threads: usize,
) -> Result<CdcBlockStore, String> {
    let workers = threads.max(1).min(corpus.objects.len().max(1));
    let batch_size = 256usize;
    let mut blocks: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    let mut manifests: BTreeMap<GitOid, CdcObjectManifest> = BTreeMap::new();

    for batch in corpus.objects.chunks(batch_size) {
        // Step 1: parallel chunk + digest per object in this batch (bounded memory!)
        let next_idx = Mutex::new(0usize);
        let batch_out: Mutex<Vec<(CdcObjectManifest, Vec<([u8; 32], Vec<u8>)>)>> =
            Mutex::new(Vec::with_capacity(batch.len()));
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        // Snapshot which digests are already stored so workers don't clone already-known chunks
        let known_blocks = &blocks;

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                            return;
                        }
                        let idx = {
                            let Ok(mut g) = next_idx.lock() else {
                                return;
                            };
                            if *g >= batch.len() {
                                break;
                            }
                            let i = *g;
                            *g += 1;
                            i
                        };
                        let meta = &batch[idx];
                        match corpus.load_object(meta.oid) {
                            Ok((kind, body)) => {
                                let ranges = chunk_boundaries(&body, profile);
                                let mut chunk_digests = Vec::with_capacity(ranges.len());
                                let mut novel: Vec<([u8; 32], Vec<u8>)> = Vec::new();
                                for (s, e) in ranges {
                                    let slice = &body[s..e];
                                    let digest = sha256_digest(slice);
                                    chunk_digests.push(digest);
                                    if !known_blocks.contains_key(&digest) {
                                        novel.push((digest, slice.to_vec()));
                                    }
                                }
                                local.push((
                                    CdcObjectManifest {
                                        oid: meta.oid,
                                        object_type: kind,
                                        expanded_len: body.len(),
                                        chunks: chunk_digests,
                                    },
                                    novel,
                                ));
                            }
                            Err(err) => {
                                if let Ok(mut g) = first_err.lock()
                                    && g.is_none()
                                {
                                    *g = Some(err);
                                }
                                return;
                            }
                        }
                    }
                    if let Ok(mut g) = batch_out.lock() {
                        g.append(&mut local);
                    }
                });
            }
        });
        if let Some(err) = first_err.into_inner().unwrap_or(None) {
            return Err(err);
        }

        // Deduplicate novel raw blocks within this batch, then compress novel unique blocks in parallel
        let mut novel_unique: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        let mut seen_batch: HashMap<[u8; 32], ()> = HashMap::new();
        for (manifest, novel_list) in batch_out.into_inner().unwrap_or_default() {
            manifests.insert(manifest.oid, manifest);
            for (digest, raw) in novel_list {
                if !blocks.contains_key(&digest) && seen_batch.insert(digest, ()).is_none() {
                    novel_unique.push((digest, raw));
                }
            }
        }

        if !novel_unique.is_empty() {
            let next_blk = Mutex::new(0usize);
            let comp_out: Mutex<Vec<([u8; 32], Vec<u8>)>> =
                Mutex::new(Vec::with_capacity(novel_unique.len()));
            let blk_err: Mutex<Option<String>> = Mutex::new(None);
            let blk_workers = workers.min(novel_unique.len());
            std::thread::scope(|scope| {
                for _ in 0..blk_workers {
                    scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            if blk_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                                return;
                            }
                            let i = {
                                let Ok(mut g) = next_blk.lock() else {
                                    return;
                                };
                                if *g >= novel_unique.len() {
                                    break;
                                }
                                let cur = *g;
                                *g += 1;
                                cur
                            };
                            let (digest, ref raw) = novel_unique[i];
                            match compress_zlib(raw) {
                                Ok(z) => local.push((digest, z)),
                                Err(err) => {
                                    if let Ok(mut g) = blk_err.lock()
                                        && g.is_none()
                                    {
                                        *g = Some(err);
                                    }
                                    return;
                                }
                            }
                        }
                        if let Ok(mut g) = comp_out.lock() {
                            g.append(&mut local);
                        }
                    });
                }
            });
            if let Some(err) = blk_err.into_inner().unwrap_or(None) {
                return Err(err);
            }
            for (digest, z) in comp_out.into_inner().unwrap_or_default() {
                blocks.insert(digest, z);
            }
        }
    }

    Ok(CdcBlockStore {
        algorithm: corpus.algorithm,
        profile,
        blocks,
        manifests,
    })
}

/// Evaluates one `EncodingSpec` end-to-end on `corpus`: encode, verify 100% of
/// object IDs, measure cold reconstruction latency/bytes/depth, and compute clone reuse.
pub fn measure_candidate(
    corpus: &ObjectCorpus,
    spec: EncodingSpec,
    threads: usize,
) -> Result<CandidateMeasurement, String> {
    if threads == 0 || corpus.objects.is_empty() {
        return Err("measurement requires a worker and a nonempty corpus".into());
    }
    let packed = corpus.measured_pack_bytes()?;
    let total_start = Instant::now();
    let total_objects = corpus.objects.len() as u64;
    let total_expanded: u64 = corpus
        .objects
        .iter()
        .map(|m| m.expanded_len as u64)
        .fold(0u64, u64::saturating_add);

    match spec {
        EncodingSpec::BaselineWholeFgob => {
            let t_enc = Instant::now();
            let mut stored_bytes = 0u64;
            let mut payload_bytes = 0u64;
            for meta in &corpus.objects {
                stored_bytes = stored_bytes.saturating_add(meta.baseline_fgob_bytes);
                payload_bytes = payload_bytes.saturating_add(meta.expanded_len as u64);
            }
            let overhead_bytes = stored_bytes.saturating_sub(payload_bytes);
            let encode_ns = u64::try_from(t_enc.elapsed().as_nanos()).unwrap_or(u64::MAX);

            let (lat_ns, read_bytes, worst, mismatches, verified) =
                verify_baseline_parallel(corpus, threads)?;
            if mismatches > 0 {
                return Err(format!("baseline had {mismatches} OID mismatches"));
            }
            Ok(build_measurement_from(MeasureParams {
                spec,
                objects: total_objects,
                expanded_bytes: total_expanded,
                packed_bytes: packed,
                stored_bytes,
                payload_bytes,
                index_and_envelope_bytes: overhead_bytes,
                encode_ns,
                lat_ns: &lat_ns,
                read_bytes: &read_bytes,
                depths: &[0u16],
                worst,
                direct_delta_reusable: 0,
                unique_blocks: None,
                total_chunk_refs: None,
                verified_objects: verified,
                cold_timed_objects: lat_ns.len() as u64,
                oid_mismatches: mismatches,
                elapsed_ns: u64::try_from(total_start.elapsed().as_nanos()).unwrap_or(u64::MAX),
            }))
        }
        EncodingSpec::CandidateCDeflateOnly => {
            let t_enc = Instant::now();
            let stats = run_deflate_only_streaming(corpus, threads)?;
            let encode_ns = stats.encode_ns;
            let _ = t_enc;
            if stats.mismatches > 0 {
                return Err(format!(
                    "candidate_c_deflate_only had {} OID mismatches",
                    stats.mismatches
                ));
            }
            Ok(build_measurement_from(MeasureParams {
                spec,
                objects: total_objects,
                expanded_bytes: total_expanded,
                packed_bytes: packed,
                stored_bytes: stats.stored_bytes,
                payload_bytes: stats.payload_bytes,
                index_and_envelope_bytes: stats.overhead_bytes,
                encode_ns,
                lat_ns: &stats.reconstruct_ns,
                read_bytes: &stats.reconstruct_bytes_read,
                depths: &[0u16],
                worst: stats.worst,
                direct_delta_reusable: 0,
                unique_blocks: None,
                total_chunk_refs: None,
                verified_objects: stats.verified_objects,
                cold_timed_objects: stats.reconstruct_ns.len() as u64,
                oid_mismatches: stats.mismatches,
                elapsed_ns: u64::try_from(total_start.elapsed().as_nanos()).unwrap_or(u64::MAX),
            }))
        }
        EncodingSpec::CandidateADelta {
            max_depth,
            compress,
        } => {
            let t_enc = Instant::now();
            let store = encode_delta_store(corpus, max_depth, compress, threads)?;
            let encode_ns = u64::try_from(t_enc.elapsed().as_nanos()).unwrap_or(u64::MAX);

            let (stored_bytes, payload_bytes, overhead_bytes, delta_count) =
                store.byte_accounting();
            let depths: Vec<u16> = store.entries.values().map(|e| e.depth).collect();

            // Step 1: 100% exhaustive OID verification in O(1) delta step per object
            let (verified_objects, mismatches) = verify_delta_store_exhaustive(&store, threads)?;
            if mismatches > 0 {
                return Err(format!(
                    "candidate_a_git_delta ({}) had {mismatches} OID mismatches",
                    spec.params_label()
                ));
            }

            // Step 2: cold root-to-leaf reconstruction timing
            let cold_oids = select_cold_sample_oids(&store, total_expanded);
            let (lat_ns, read_bytes, worst) =
                time_delta_cold_reconstruct(&store, &cold_oids, threads)?;

            Ok(build_measurement_from(MeasureParams {
                spec,
                objects: total_objects,
                expanded_bytes: total_expanded,
                packed_bytes: packed,
                stored_bytes,
                payload_bytes,
                index_and_envelope_bytes: overhead_bytes,
                encode_ns,
                lat_ns: &lat_ns,
                read_bytes: &read_bytes,
                depths: &depths,
                worst,
                direct_delta_reusable: delta_count,
                unique_blocks: None,
                total_chunk_refs: None,
                verified_objects,
                cold_timed_objects: cold_oids.len() as u64,
                oid_mismatches: mismatches,
                elapsed_ns: u64::try_from(total_start.elapsed().as_nanos()).unwrap_or(u64::MAX),
            }))
        }
        EncodingSpec::CandidateBCdc(profile) => {
            let t_enc = Instant::now();
            let store = encode_cdc_store(corpus, profile, threads)?;
            let encode_ns = u64::try_from(t_enc.elapsed().as_nanos()).unwrap_or(u64::MAX);

            let (stored_bytes, payload_bytes, overhead_bytes, total_chunk_refs) =
                store.byte_accounting();
            let unique_blocks = store.blocks.len() as u64;

            let (lat_ns, read_bytes, worst, mismatches, verified) =
                verify_and_time_cdc_store(&store, threads)?;
            if mismatches > 0 {
                return Err(format!(
                    "candidate_b_cdc_blocks ({}) had {mismatches} OID mismatches",
                    profile.name
                ));
            }
            Ok(build_measurement_from(MeasureParams {
                spec,
                objects: total_objects,
                expanded_bytes: total_expanded,
                packed_bytes: packed,
                stored_bytes,
                payload_bytes,
                index_and_envelope_bytes: overhead_bytes,
                encode_ns,
                lat_ns: &lat_ns,
                read_bytes: &read_bytes,
                depths: &[0u16],
                worst,
                direct_delta_reusable: 0,
                unique_blocks: Some(unique_blocks),
                total_chunk_refs: Some(total_chunk_refs),
                verified_objects: verified,
                cold_timed_objects: lat_ns.len() as u64,
                oid_mismatches: mismatches,
                elapsed_ns: u64::try_from(total_start.elapsed().as_nanos()).unwrap_or(u64::MAX),
            }))
        }
    }
}

struct WorstObject {
    oid: String,
    bytes: u64,
    depth: u16,
    reconstruct_ns: u64,
}

impl Default for WorstObject {
    fn default() -> Self {
        Self {
            oid: String::new(),
            bytes: 0,
            depth: 0,
            reconstruct_ns: 0,
        }
    }
}

struct DeflateOnlyStats {
    stored_bytes: u64,
    payload_bytes: u64,
    overhead_bytes: u64,
    encode_ns: u64,
    reconstruct_ns: Vec<u64>,
    reconstruct_bytes_read: Vec<u64>,
    worst: WorstObject,
    verified_objects: u64,
    mismatches: u64,
}

fn verify_baseline_parallel(
    corpus: &ObjectCorpus,
    threads: usize,
) -> Result<(Vec<u64>, Vec<u64>, WorstObject, u64, u64), String> {
    let workers = threads.max(1).min(corpus.objects.len().max(1));
    let next_idx = Mutex::new(0usize);
    let agg: Mutex<(Vec<u64>, Vec<u64>, WorstObject, u64, u64)> = Mutex::new((
        Vec::with_capacity(corpus.objects.len()),
        Vec::with_capacity(corpus.objects.len()),
        WorstObject::default(),
        0u64,
        0u64,
    ));
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local_lat = Vec::new();
                let mut local_read = Vec::new();
                let mut local_worst = WorstObject::default();
                let mut local_mismatch = 0u64;
                let mut local_verified = 0u64;
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        return;
                    }
                    let (start, end) = {
                        let Ok(mut g) = next_idx.lock() else {
                            return;
                        };
                        if *g >= corpus.objects.len() {
                            break;
                        }
                        let s = *g;
                        let e = s.saturating_add(32).min(corpus.objects.len());
                        *g = e;
                        (s, e)
                    };
                    for i in start..end {
                        let meta = &corpus.objects[i];
                        let t0 = Instant::now();
                        match corpus.load_object(meta.oid) {
                            Ok((kind, body)) => {
                                let actual = compute_native_oid(corpus.algorithm, kind, &body);
                                let dt = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
                                if actual != meta.oid {
                                    local_mismatch += 1;
                                }
                                local_verified += 1;
                                local_lat.push(dt);
                                local_read.push(meta.baseline_fgob_bytes);
                                if dt >= local_worst.reconstruct_ns {
                                    local_worst = WorstObject {
                                        oid: meta.oid.to_string(),
                                        bytes: meta.expanded_len as u64,
                                        depth: 0,
                                        reconstruct_ns: dt,
                                    };
                                }
                            }
                            Err(err) => {
                                if let Ok(mut g) = first_err.lock()
                                    && g.is_none()
                                {
                                    *g = Some(err);
                                }
                                return;
                            }
                        }
                    }
                }
                if let Ok(mut g) = agg.lock() {
                    g.0.extend_from_slice(&local_lat);
                    g.1.extend_from_slice(&local_read);
                    if local_worst.reconstruct_ns >= g.2.reconstruct_ns {
                        g.2 = local_worst;
                    }
                    g.3 += local_mismatch;
                    g.4 += local_verified;
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().unwrap_or(None) {
        return Err(err);
    }
    Ok(agg.into_inner().unwrap_or_default())
}

fn run_deflate_only_streaming(
    corpus: &ObjectCorpus,
    threads: usize,
) -> Result<DeflateOnlyStats, String> {
    let workers = threads.max(1).min(corpus.objects.len().max(1));
    let next_idx = Mutex::new(0usize);
    let agg: Mutex<DeflateOnlyStats> = Mutex::new(DeflateOnlyStats {
        stored_bytes: 0,
        payload_bytes: 0,
        overhead_bytes: 0,
        encode_ns: 0,
        reconstruct_ns: Vec::with_capacity(corpus.objects.len()),
        reconstruct_bytes_read: Vec::with_capacity(corpus.objects.len()),
        worst: WorstObject::default(),
        verified_objects: 0,
        mismatches: 0,
    });
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let wall_start = Instant::now();

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut payload = 0u64;
                let mut overhead = 0u64;
                let mut lats = Vec::new();
                let mut reads = Vec::new();
                let mut worst = WorstObject::default();
                let mut verified = 0u64;
                let mut mismatches = 0u64;
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        return;
                    }
                    let (start, end) = {
                        let Ok(mut g) = next_idx.lock() else {
                            return;
                        };
                        if *g >= corpus.objects.len() {
                            break;
                        }
                        let s = *g;
                        let e = s.saturating_add(32).min(corpus.objects.len());
                        *g = e;
                        (s, e)
                    };
                    for i in start..end {
                        let meta = &corpus.objects[i];
                        let (kind, body) = match corpus.load_object(meta.oid) {
                            Ok(pair) => pair,
                            Err(err) => {
                                if let Ok(mut g) = first_err.lock()
                                    && g.is_none()
                                {
                                    *g = Some(err);
                                }
                                return;
                            }
                        };
                        let compressed = match compress_zlib(&body) {
                            Ok(z) => z,
                            Err(err) => {
                                if let Ok(mut g) = first_err.lock()
                                    && g.is_none()
                                {
                                    *g = Some(err);
                                }
                                return;
                            }
                        };
                        let clen = compressed.len() as u64;
                        payload = payload.saturating_add(clen);
                        overhead = overhead
                            .saturating_add(INDEX_ENTRY_BYTES)
                            .saturating_add(RECORD_HEADER_BYTES);

                        let t_rec = Instant::now();
                        let inflated = match decompress_zlib(&compressed) {
                            Ok((plain, _)) => plain,
                            Err(err) => {
                                if let Ok(mut g) = first_err.lock()
                                    && g.is_none()
                                {
                                    *g = Some(err);
                                }
                                return;
                            }
                        };
                        let actual = compute_native_oid(corpus.algorithm, kind, &inflated);
                        let dt = u64::try_from(t_rec.elapsed().as_nanos()).unwrap_or(u64::MAX);
                        if actual != meta.oid {
                            mismatches += 1;
                        }
                        verified += 1;
                        lats.push(dt);
                        reads.push(clen);
                        if dt >= worst.reconstruct_ns {
                            worst = WorstObject {
                                oid: meta.oid.to_string(),
                                bytes: meta.expanded_len as u64,
                                depth: 0,
                                reconstruct_ns: dt,
                            };
                        }
                    }
                }
                if let Ok(mut g) = agg.lock() {
                    g.payload_bytes = g.payload_bytes.saturating_add(payload);
                    g.overhead_bytes = g.overhead_bytes.saturating_add(overhead);
                    g.stored_bytes = g.payload_bytes.saturating_add(g.overhead_bytes);
                    g.reconstruct_ns.extend_from_slice(&lats);
                    g.reconstruct_bytes_read.extend_from_slice(&reads);
                    if worst.reconstruct_ns >= g.worst.reconstruct_ns {
                        g.worst = worst;
                    }
                    g.verified_objects += verified;
                    g.mismatches += mismatches;
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().unwrap_or(None) {
        return Err(err);
    }
    let mut stats = agg.into_inner().unwrap();
    stats.encode_ns = u64::try_from(wall_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    Ok(stats)
}

/// Top-down tree traversal verifying 100% of delta-store entries in O(1) delta step each.
fn verify_delta_store_exhaustive(store: &DeltaStore, threads: usize) -> Result<(u64, u64), String> {
    let mut children: HashMap<GitOid, Vec<GitOid>> = HashMap::new();
    let mut roots: Vec<GitOid> = Vec::new();
    for entry in store.entries.values() {
        match &entry.payload {
            DeltaStoredPayload::Base { .. } => roots.push(entry.oid),
            DeltaStoredPayload::Delta { base, .. } => {
                children.entry(*base).or_default().push(entry.oid);
            }
        }
    }
    let workers = threads.max(1).min(roots.len().max(1));
    let next_root = Mutex::new(0usize);
    let counts = Mutex::new((0u64, 0u64));
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    let limits = PackLimits {
        max_object_bytes: 128 * 1024 * 1024,
        max_total_expanded_bytes: 512 * 1024 * 1024,
        max_delta_work: 512 * 1024 * 1024,
        ..PackLimits::default()
    };

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local_verified = 0u64;
                let mut local_mismatches = 0u64;
                let mut no_deadline = || true;
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        return;
                    }
                    let root_idx = {
                        let Ok(mut g) = next_root.lock() else {
                            return;
                        };
                        if *g >= roots.len() {
                            break;
                        }
                        let cur = *g;
                        *g += 1;
                        cur
                    };
                    let root_oid = roots[root_idx];
                    let Some(root_entry) = store.entries.get(&root_oid) else {
                        continue;
                    };
                    let root_bytes = match &root_entry.payload {
                        DeltaStoredPayload::Base { data } => {
                            if store.compress {
                                match decompress_zlib(data) {
                                    Ok((b, _)) => b,
                                    Err(err) => {
                                        if let Ok(mut g) = first_err.lock()
                                            && g.is_none()
                                        {
                                            *g = Some(err);
                                        }
                                        return;
                                    }
                                }
                            } else {
                                data.clone()
                            }
                        }
                        DeltaStoredPayload::Delta { .. } => continue,
                    };
                    if compute_native_oid(store.algorithm, root_entry.object_type, &root_bytes)
                        != root_entry.oid
                    {
                        local_mismatches += 1;
                    }
                    local_verified += 1;

                    // DFS stack of (parent_oid, parent_bytes) keeps depth <= max_depth (<= 50)
                    let mut stack: Vec<(GitOid, Vec<u8>)> = vec![(root_oid, root_bytes)];
                    while let Some((parent_oid, parent_bytes)) = stack.pop() {
                        let Some(kids) = children.get(&parent_oid) else {
                            continue;
                        };
                        for &kid_oid in kids {
                            let Some(kid) = store.entries.get(&kid_oid) else {
                                continue;
                            };
                            let DeltaStoredPayload::Delta { program, .. } = &kid.payload else {
                                continue;
                            };
                            let raw_prog = if store.compress {
                                match decompress_zlib(program) {
                                    Ok((b, _)) => b,
                                    Err(err) => {
                                        if let Ok(mut g) = first_err.lock()
                                            && g.is_none()
                                        {
                                            *g = Some(err);
                                        }
                                        return;
                                    }
                                }
                            } else {
                                program.clone()
                            };
                            let kid_bytes = match apply_delta(
                                &parent_bytes,
                                &raw_prog,
                                &limits,
                                &mut no_deadline,
                            ) {
                                Ok(b) => b,
                                Err(err) => {
                                    if let Ok(mut g) = first_err.lock()
                                        && g.is_none()
                                    {
                                        *g = Some(format!("apply_delta {kid_oid}: {err}"));
                                    }
                                    return;
                                }
                            };
                            if compute_native_oid(store.algorithm, kid.object_type, &kid_bytes)
                                != kid.oid
                            {
                                local_mismatches += 1;
                            }
                            local_verified += 1;
                            if children.contains_key(&kid_oid) {
                                stack.push((kid_oid, kid_bytes));
                            }
                        }
                    }
                }
                if let Ok(mut g) = counts.lock() {
                    g.0 += local_verified;
                    g.1 += local_mismatches;
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().unwrap_or(None) {
        return Err(err);
    }
    Ok(counts.into_inner().unwrap_or((0, 0)))
}

fn select_cold_sample_oids(store: &DeltaStore, total_expanded: u64) -> Vec<GitOid> {
    if total_expanded <= EXHAUSTIVE_COLD_THRESHOLD_BYTES {
        return store.entries.keys().copied().collect();
    }
    // Deterministic stratified sample: all max-depth entries + top 128 largest + uniform stride
    let max_d = store.entries.values().map(|e| e.depth).max().unwrap_or(0);
    let mut selected: BTreeMap<GitOid, ()> = BTreeMap::new();
    let mut by_size: Vec<(usize, GitOid)> = Vec::with_capacity(store.entries.len());
    let all_oids: Vec<GitOid> = store.entries.keys().copied().collect();
    for entry in store.entries.values() {
        if entry.depth == max_d && max_d > 0 && selected.len() < 512 {
            selected.insert(entry.oid, ());
        }
        by_size.push((entry.expanded_len, entry.oid));
    }
    by_size.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, oid) in by_size.into_iter().take(128) {
        selected.insert(oid, ());
    }
    let stride = (all_oids.len() / STRATIFIED_COLD_TARGET_SAMPLES).max(1);
    for oid in all_oids.into_iter().step_by(stride) {
        selected.insert(oid, ());
    }
    selected.into_keys().collect()
}

fn time_delta_cold_reconstruct(
    store: &DeltaStore,
    oids: &[GitOid],
    threads: usize,
) -> Result<(Vec<u64>, Vec<u64>, WorstObject), String> {
    let workers = threads.max(1).min(oids.len().max(1));
    let next_idx = Mutex::new(0usize);
    let agg: Mutex<(Vec<u64>, Vec<u64>, WorstObject)> = Mutex::new((
        Vec::with_capacity(oids.len()),
        Vec::with_capacity(oids.len()),
        WorstObject::default(),
    ));
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut lats = Vec::new();
                let mut reads = Vec::new();
                let mut worst = WorstObject::default();
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        return;
                    }
                    let i = {
                        let Ok(mut g) = next_idx.lock() else {
                            return;
                        };
                        if *g >= oids.len() {
                            break;
                        }
                        let cur = *g;
                        *g += 1;
                        cur
                    };
                    let oid = oids[i];
                    let t0 = Instant::now();
                    match store.reconstruct_and_verify(oid) {
                        Ok((bytes, read, depth)) => {
                            let dt = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
                            lats.push(dt);
                            reads.push(read);
                            if dt >= worst.reconstruct_ns {
                                worst = WorstObject {
                                    oid: oid.to_string(),
                                    bytes: bytes.len() as u64,
                                    depth,
                                    reconstruct_ns: dt,
                                };
                            }
                        }
                        Err(err) => {
                            if let Ok(mut g) = first_err.lock()
                                && g.is_none()
                            {
                                *g = Some(err);
                            }
                            return;
                        }
                    }
                }
                if let Ok(mut g) = agg.lock() {
                    g.0.extend_from_slice(&lats);
                    g.1.extend_from_slice(&reads);
                    if worst.reconstruct_ns >= g.2.reconstruct_ns {
                        g.2 = worst;
                    }
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().unwrap_or(None) {
        return Err(err);
    }
    Ok(agg.into_inner().unwrap_or_default())
}

fn verify_and_time_cdc_store(
    store: &CdcBlockStore,
    threads: usize,
) -> Result<(Vec<u64>, Vec<u64>, WorstObject, u64, u64), String> {
    let oids: Vec<GitOid> = store.manifests.keys().copied().collect();
    let workers = threads.max(1).min(oids.len().max(1));
    let next_idx = Mutex::new(0usize);
    let agg: Mutex<(Vec<u64>, Vec<u64>, WorstObject, u64, u64)> = Mutex::new((
        Vec::with_capacity(oids.len()),
        Vec::with_capacity(oids.len()),
        WorstObject::default(),
        0u64,
        0u64,
    ));
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut lats = Vec::new();
                let mut reads = Vec::new();
                let mut worst = WorstObject::default();
                let mut mismatches = 0u64;
                let mut verified = 0u64;
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        return;
                    }
                    let i = {
                        let Ok(mut g) = next_idx.lock() else {
                            return;
                        };
                        if *g >= oids.len() {
                            break;
                        }
                        let cur = *g;
                        *g += 1;
                        cur
                    };
                    let oid = oids[i];
                    let exp_len = store.manifests.get(&oid).map_or(0, |m| m.expanded_len);
                    let t0 = Instant::now();
                    match store.verify_streaming(oid) {
                        Ok(read) => {
                            let dt = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
                            lats.push(dt);
                            reads.push(read);
                            verified += 1;
                            if dt >= worst.reconstruct_ns {
                                worst = WorstObject {
                                    oid: oid.to_string(),
                                    bytes: exp_len as u64,
                                    depth: 0,
                                    reconstruct_ns: dt,
                                };
                            }
                        }
                        Err(_) => {
                            mismatches += 1;
                            verified += 1;
                        }
                    }
                }
                if let Ok(mut g) = agg.lock() {
                    g.0.extend_from_slice(&lats);
                    g.1.extend_from_slice(&reads);
                    if worst.reconstruct_ns >= g.2.reconstruct_ns {
                        g.2 = worst;
                    }
                    g.3 += mismatches;
                    g.4 += verified;
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().unwrap_or(None) {
        return Err(err);
    }
    Ok(agg.into_inner().unwrap_or_default())
}

const fn object_type_rank(kind: ObjectType) -> u8 {
    match kind {
        ObjectType::Commit => 1,
        ObjectType::Tree => 2,
        ObjectType::Blob => 3,
        ObjectType::Tag => 4,
    }
}

fn percentile_u64(values: &[u64], pct: u8) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let count = sorted.len();
    let rank = usize::from(pct)
        .saturating_mul(count)
        .saturating_add(99)
        .checked_div(100)
        .unwrap_or(count)
        .clamp(1, count);
    sorted[rank - 1]
}

fn percentile_u16(values: &[u16], pct: u8) -> u16 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let count = sorted.len();
    let rank = usize::from(pct)
        .saturating_mul(count)
        .saturating_add(99)
        .checked_div(100)
        .unwrap_or(count)
        .clamp(1, count);
    sorted[rank - 1]
}

/// Reads Linux peak resident set size (`VmHWM`) from `/proc/self/status` in bytes.
#[must_use]
pub fn read_peak_rss_bytes() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib = rest
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<u64>().ok())
                .unwrap_or(0);
            return kib.saturating_mul(1024);
        }
    }
    0
}

struct MeasureParams<'a> {
    spec: EncodingSpec,
    objects: u64,
    expanded_bytes: u64,
    packed_bytes: std::num::NonZeroU64,
    stored_bytes: u64,
    payload_bytes: u64,
    index_and_envelope_bytes: u64,
    encode_ns: u64,
    lat_ns: &'a [u64],
    read_bytes: &'a [u64],
    depths: &'a [u16],
    worst: WorstObject,
    direct_delta_reusable: u64,
    unique_blocks: Option<u64>,
    total_chunk_refs: Option<u64>,
    verified_objects: u64,
    cold_timed_objects: u64,
    oid_mismatches: u64,
    elapsed_ns: u64,
}

fn build_measurement_from(p: MeasureParams<'_>) -> CandidateMeasurement {
    let a_obj_ppm =
        u64::try_from(u128::from(p.stored_bytes) * 1_000_000 / u128::from(p.packed_bytes.get()))
            .unwrap_or(u64::MAX);
    let new_delta_needed = p.objects.saturating_sub(p.direct_delta_reusable);
    let direct_delta_reuse_ppm = u64::try_from(
        u128::from(p.direct_delta_reusable)
            .saturating_mul(1_000_000)
            .checked_div(u128::from(p.objects.max(1)))
            .unwrap_or(0),
    )
    .unwrap_or(0);

    CandidateMeasurement {
        spec: p.spec,
        objects: p.objects,
        expanded_bytes: p.expanded_bytes,
        packed_bytes: p.packed_bytes.get(),
        stored_bytes: p.stored_bytes,
        payload_bytes: p.payload_bytes,
        index_and_envelope_bytes: p.index_and_envelope_bytes,
        a_obj_ppm,
        encode_ns: p.encode_ns,
        reconstruct_ns_p50: percentile_u64(p.lat_ns, 50),
        reconstruct_ns_p99: percentile_u64(p.lat_ns, 99),
        reconstruct_ns_max: p.lat_ns.iter().copied().max().unwrap_or(0),
        reconstruct_bytes_read_p50: percentile_u64(p.read_bytes, 50),
        reconstruct_bytes_read_p99: percentile_u64(p.read_bytes, 99),
        reconstruct_bytes_read_max: p.read_bytes.iter().copied().max().unwrap_or(0),
        chain_depth_p50: percentile_u16(p.depths, 50),
        chain_depth_p99: percentile_u16(p.depths, 99),
        chain_depth_max: p.depths.iter().copied().max().unwrap_or(0),
        worst_object_oid: p.worst.oid,
        worst_object_bytes: p.worst.bytes,
        worst_object_depth: p.worst.depth,
        clone_pack_entries: p.objects,
        direct_delta_reusable_entries: p.direct_delta_reusable,
        new_delta_needed_entries: new_delta_needed,
        direct_delta_reuse_ppm,
        unique_blocks: p.unique_blocks,
        total_chunk_refs: p.total_chunk_refs,
        verified_objects: p.verified_objects,
        cold_timed_objects: p.cold_timed_objects,
        oid_mismatches: p.oid_mismatches,
        peak_rss_bytes: read_peak_rss_bytes(),
        elapsed_ns: p.elapsed_ns,
    }
}
