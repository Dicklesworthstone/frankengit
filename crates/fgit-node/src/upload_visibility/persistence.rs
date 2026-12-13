//! Compact, checksum-authenticated, disposable derived persistence for
//! [`super::VisibleProjection`] (frankengit-ij46).
//!
//! Stored under `<storage_root>/derived-index-generations/` as one atomically
//! replaced file per `(repository_id, repository_incarnation_id)`. Every load
//! verifies file type (`O_NOFOLLOW | O_NONBLOCK | is_file()`), byte ceilings,
//! trailing SHA-256 integrity checksum, exact scope (`tenant_id`,
//! `repository_id`, `repository_incarnation_id`, `object_format`), exact limit
//! terms (`PackLimits`, `maximum_object_bytes`, `max_edges`), and structural
//! invariants before exposing any facts.
//!
//! This file is strictly derived state: it never decides disclosure on its own.
//! Any missing, truncated, corrupted, symlinked, or incompatible file is
//! ignored so the caller rebuilds cleanly from canonical authority.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use fgit_crypto::{DigestHasher, Sha256Hasher};
use fgit_pack::basename_path_hash;
use fgit_types::{
    CodecVersion, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, GitOidSha1,
    GitOidSha256, HeadGeneration, RepositoryAuthorityHeadId, RepositoryId, RepositoryIncarnationId,
    TenantId,
};

use super::partial_clone::{FilterObject, SharedSlice};
use super::{
    CacheBinding, CacheScope, NodePackMaterializationRefusal, ObjectType, OpaqueHandle, PackLimits,
    PermittedObjectClosure, ProjectionKey, StoredKey, VISIBLE_PROJECTION_CACHE_SCOPE,
    VisibleProjection, WalkFacts, WalkTotals,
};

const DERIVED_DIR_NAME: &str = "derived-index-generations";
const FILE_MAGIC: [u8; 8] = *b"FGUV0001";
const FORMAT_VERSION: u32 = 1;
const TRAILER_SHA256_BYTES: usize = 32;
/// Hard ceiling on one persisted derived projection file (512 MiB). Even a
/// ~14M-edge repository encodes to ~60-75 MiB with dense object/name tables.
const MAX_PERSISTED_PROJECTION_BYTES: usize = 512 * 1024 * 1024;
const MAX_NAME_TABLE_ENTRIES: usize = 16_777_216;
const MAX_OBJECT_ENTRIES: usize = 16_777_216;
const MAX_ROOT_ENTRIES: usize = 1_048_576;
const CHECKPOINT_STRIDE: usize = 4096;
const PERSISTENCE_CHUNK_BYTES: usize = 1024 * 1024;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Totals at the actual file, never a rolling allowance reset on every
/// in-memory publication. Only the incremental walk proves monotonicity.
#[derive(Clone, Copy, Debug)]
struct ReplayCost {
    generation: u64,
    objects: usize,
    edges: usize,
    bytes: usize,
}

impl ReplayCost {
    fn of(projection: &VisibleProjection) -> Option<Self> {
        Some(Self {
            generation: projection.generation()?.get(),
            objects: projection.objects.len(),
            edges: projection.totals.total_edges,
            bytes: projection.totals.total_bytes,
        })
    }

    fn covers(self, next: Self) -> bool {
        // Keep exact restart for small histories. For larger ones limit
        // cumulative replay to 1/16 of the base edges and independent hard
        // caps on generations, edge visits, object opens and verified bytes.
        self.edges >= 65_536
            && matches!(next.generation.checked_sub(self.generation), Some(1..=64))
            && matches!(next.objects.checked_sub(self.objects), Some(0..=1024))
            && next
                .edges
                .checked_sub(self.edges)
                .is_some_and(|n| n <= (self.edges / 16).min(65_536))
            && next
                .bytes
                .checked_sub(self.bytes)
                .is_some_and(|n| n <= 4 * 1024 * 1024)
    }
}

/// A fixed-size hint carried by a verified disk load or successful rename.
/// It never participates in cache selection, reachability or admission.
#[derive(Clone, Copy, Debug)]
pub(super) struct Checkpoint {
    base: ReplayCost,
    len: u64,
    trailer: [u8; TRAILER_SHA256_BYTES],
}

impl Checkpoint {
    fn record(projection: &VisibleProjection, encoded: &[u8]) {
        let Some(base) = ReplayCost::of(projection) else {
            return;
        };
        let Some(trailer) = encoded.last_chunk() else {
            return;
        };
        let Ok(len) = u64::try_from(encoded.len()) else {
            return;
        };
        let _ = projection.checkpoint.set(Self {
            base,
            len,
            trailer: *trailer,
        });
    }

    /// A changed or vanished file is a reason to save a fresh checkpoint.
    /// Matching length and trailer only avoids a redundant write. On reopen
    /// the regular reader must still verify the entire body and current basis.
    pub(super) fn retain_for_delta(
        self,
        root: &Path,
        scope: PersistenceScope,
        next: &VisibleProjection,
    ) -> bool {
        if !ReplayCost::of(next).is_some_and(|cost| self.base.covers(cost)) {
            return false;
        }
        let path = persisted_projection_path(root, scope.repository_id, scope.incarnation_id);
        let Some(mut file) = open_regular_readonly(&path) else {
            return false;
        };
        let mut trailer = [0; TRAILER_SHA256_BYTES];
        file.metadata().is_ok_and(|m| m.len() == self.len)
            && file
                .seek(SeekFrom::Start(self.len - TRAILER_SHA256_BYTES as u64))
                .is_ok()
            && file.read_exact(&mut trailer).is_ok()
            && trailer == self.trailer
            && next.checkpoint.set(self).is_ok()
    }
}

/// Identity scope binding one persisted upload-visibility projection file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PersistenceScope {
    pub(super) tenant_id: TenantId,
    pub(super) repository_id: RepositoryId,
    pub(super) incarnation_id: RepositoryIncarnationId,
}

/// Outcome of probing the persisted derived upload-visibility projection file.
pub(super) enum PersistedLoad {
    /// File verified and matched the exact requested basis, roots, limits, and
    /// current admitted closure subset.
    ExactHit(Arc<VisibleProjection>),
    /// File verified under the exact same scope and limits at an earlier or
    /// different head/roots; its content-addressed facts can seed an
    /// incremental delta or full seeded walk without re-reading unchanged objects.
    Seed(Arc<VisibleProjection>),
    /// File was absent, unreadable, corrupted, incompatible, or under different
    /// limit terms; caller must walk from canonical authority.
    Miss,
}

/// Canonical derived-file path for one repository incarnation's persisted
/// upload-visibility projection.
pub(super) fn persisted_projection_path(
    storage_root: &Path,
    repository_id: RepositoryId,
    incarnation_id: RepositoryIncarnationId,
) -> PathBuf {
    storage_root.join(DERIVED_DIR_NAME).join(format!(
        "upload-visibility-{}-{}.fguv1",
        hex_encode(repository_id.as_bytes()),
        hex_encode(incarnation_id.as_bytes()),
    ))
}

/// Loads and cryptographically verifies a persisted upload-visibility
/// projection if present and compatible.
///
/// Propagates `Err` ONLY when `checkpoint()` reports deadline/cancellation; all
/// I/O, corruption, truncation, symlink, checksum, and scope mismatches fail
/// closed as `Ok(PersistedLoad::Miss)`.
pub(super) fn load_persisted_projection(
    storage_root: &Path,
    scope: PersistenceScope,
    requested_key: &ProjectionKey<'_>,
    admitted: &PermittedObjectClosure,
    checkpoint: &dyn Fn() -> Result<(), NodePackMaterializationRefusal>,
) -> Result<PersistedLoad, NodePackMaterializationRefusal> {
    checkpoint()?;
    let path = persisted_projection_path(storage_root, scope.repository_id, scope.incarnation_id);
    let Some(bytes) = read_bounded_regular_file(&path, checkpoint)? else {
        return Ok(PersistedLoad::Miss);
    };
    checkpoint()?;
    decode_and_verify_projection(&bytes, scope, requested_key, admitted, checkpoint)
}

/// Atomically encodes and replaces the persisted derived upload-visibility
/// projection file when `can_commit()` still holds under `commit_lock`.
///
/// Encoding, writing the temporary file, and `sync_all()` run outside the
/// commit lock. Stop obsolete work before staging and between bounded chunks.
/// A peer or warm-up probe can run transport code, so poll it only outside
/// the lock. The locked check uses only local cancellation and cache state.
/// These checks are only for shedding work. Even after the last chunk,
/// `commit_lock` serializes only the final freshness check and atomic rename so
/// a slower earlier generation can never overwrite a newer persisted file.
/// Returns `Ok(true)` when replaced, `Ok(false)` when superseded or stopped, and
/// `Err` for non-fatal I/O or limit diagnostics.
pub(super) fn store_persisted_projection(
    storage_root: &Path,
    scope: PersistenceScope,
    projection: &VisibleProjection,
    commit_lock: &Mutex<()>,
    peer_alive: &dyn Fn() -> bool,
    can_commit: impl Fn() -> bool,
) -> Result<bool, String> {
    let live = || can_commit() && peer_alive();
    let started = Instant::now();
    let mut indexed = started;
    let Some(encoded) = encode_projection(scope, projection, &live, &mut indexed)? else {
        return Ok(false);
    };
    let encoded_at = Instant::now();
    if !live() {
        return Ok(false);
    }
    let path = persisted_projection_path(storage_root, scope.repository_id, scope.incarnation_id);
    let Some(dir) = path.parent() else {
        return Err("persisted projection path has no parent directory".to_owned());
    };
    fs::create_dir_all(dir).map_err(|err| format!("create derived dir: {err}"))?;
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".upload-visibility-{}-{}-{}-{}.tmp",
        hex_encode(scope.repository_id.as_bytes()),
        hex_encode(scope.incarnation_id.as_bytes()),
        std::process::id(),
        seq,
    );
    let tmp_path = dir.join(tmp_name);
    // Only a successful create gives this invocation cleanup responsibility.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| format!("create temp file: {err}"))?;
    let mut sync_us = 0;
    let write_result = (|| -> Result<bool, String> {
        for chunk in encoded.chunks(PERSISTENCE_CHUNK_BYTES) {
            if !live() {
                return Ok(false);
            }
            file.write_all(chunk)
                .map_err(|err| format!("write temp file: {err}"))?;
        }
        if !live() {
            return Ok(false);
        }
        let sync_started = Instant::now();
        let synced = file.sync_all();
        sync_us = sync_started.elapsed().as_micros();
        synced.map_err(|err| format!("sync temp file: {err}"))?;
        drop(file);
        if !peer_alive() {
            return Ok(false);
        }
        let _guard = commit_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if !can_commit() {
            return Ok(false);
        }
        fs::rename(&tmp_path, &path).map_err(|err| format!("rename persisted file: {err}"))?;
        Checkpoint::record(projection, &encoded);
        if let Ok(dir_file) = File::open(dir) {
            let _ = dir_file.sync_all();
        }
        Ok(true)
    })();
    if !matches!(write_result, Ok(true)) {
        fs::remove_file(&tmp_path).map_err(|err| format!("clean up stopped projection: {err}"))?;
    }
    // Report only after dropping the publication lock. A stopped writer
    // may have encoded everything without replacing the checkpoint.
    if super::trace_visibility() {
        let state = match &write_result {
            Ok(true) => "replaced",
            Ok(false) => "stopped",
            Err(_) => "failed",
        };
        let _ = writeln!(
            std::io::stderr().lock(),
            "{{\"type\":\"upload_visibility_write\",\"state\":\"{state}\",\"index_us\":{},\"encode_us\":{},\"encoded_bytes\":{},\"file_sync_us\":{sync_us},\"total_us\":{}}}",
            indexed.duration_since(started).as_micros(),
            encoded_at.duration_since(indexed).as_micros(),
            encoded.len(),
            started.elapsed().as_micros(),
        );
    }
    write_result
}

/// Checks whether sorted `oids` is a subset of `admitted.objects()` in linear
/// time over the sorted sets, honoring cancellation checkpoints periodically.
fn sorted_oids_subset_of(
    oids: &[GitOid],
    admitted: &PermittedObjectClosure,
    checkpoint: &dyn Fn() -> Result<(), NodePackMaterializationRefusal>,
) -> Result<bool, NodePackMaterializationRefusal> {
    let admitted_set = admitted.objects();
    if oids.len() > admitted_set.len() {
        return Ok(false);
    }
    let mut admitted_iter = admitted_set.iter();
    let mut current = admitted_iter.next();
    for (idx, needed) in oids.iter().enumerate() {
        if idx.is_multiple_of(CHECKPOINT_STRIDE) {
            checkpoint()?;
        }
        loop {
            match current {
                None => return Ok(false),
                Some(candidate) if candidate < needed => {
                    current = admitted_iter.next();
                }
                Some(candidate) if candidate == needed => {
                    current = admitted_iter.next();
                    break;
                }
                Some(_) => return Ok(false),
            }
        }
    }
    Ok(true)
}

/// Checks whether every OID in `subset` is in `admitted` in linear merge order.
pub(super) fn btreeset_subset_of_admitted(
    subset: &std::collections::BTreeSet<GitOid>,
    admitted: &PermittedObjectClosure,
    checkpoint: &dyn Fn() -> Result<(), NodePackMaterializationRefusal>,
) -> Result<bool, NodePackMaterializationRefusal> {
    let admitted_set = admitted.objects();
    if subset.len() > admitted_set.len() {
        return Ok(false);
    }
    let mut admitted_iter = admitted_set.iter();
    let mut current = admitted_iter.next();
    for (idx, needed) in subset.iter().enumerate() {
        if idx.is_multiple_of(CHECKPOINT_STRIDE) {
            checkpoint()?;
        }
        loop {
            match current {
                None => return Ok(false),
                Some(candidate) if candidate < needed => {
                    current = admitted_iter.next();
                }
                Some(candidate) if candidate == needed => {
                    current = admitted_iter.next();
                    break;
                }
                Some(_) => return Ok(false),
            }
        }
    }
    Ok(true)
}

fn encode_projection(
    scope: PersistenceScope,
    projection: &VisibleProjection,
    current: &impl Fn() -> bool,
    indexed: &mut Instant,
) -> Result<Option<Vec<u8>>, String> {
    if !current() {
        return Ok(None);
    }
    // Share one stride across walks, including the children of wide trees.
    // Per-tree strides alone can miss millions of short adjacency lists.
    let mut steps = 0usize;
    let mut superseded = || {
        steps += 1;
        steps.is_multiple_of(CHECKPOINT_STRIDE) && !current()
    };
    let Some(key) = projection.key.as_ref() else {
        return Err("cannot persist projection without StoredKey".to_owned());
    };
    if key.binding.repository() != scope.repository_id {
        return Err("projection repository id mismatch".to_owned());
    }
    let object_count = projection.objects.len();
    if object_count > MAX_OBJECT_ENTRIES {
        return Err("projection object count exceeds persistence cap".to_owned());
    }
    let object_count_u32 =
        u32::try_from(object_count).map_err(|_| "projection object count overflows u32")?;
    let roots_count_u32 =
        u32::try_from(key.roots.len()).map_err(|_| "projection roots count overflows u32")?;

    // Assign dense deterministic object indices (0..object_count) paired with
    // verified ObjectType in sorted GitOid order, and intern unique tree entry
    // basenames in the same deterministic traversal order. Caching interned
    // Arc<[u8]> pointer addresses avoids re-hashing millions of repeated tree
    // names while preserving exact content-based canonical indices.
    let mut oid_to_idx: HashMap<GitOid, (u32, ObjectType)> = HashMap::new();
    oid_to_idx
        .try_reserve(object_count)
        .map_err(|_| "allocation failed for oid index table".to_owned())?;
    for (idx, (&oid, object)) in projection.objects.iter().enumerate() {
        if superseded() {
            return Ok(None);
        }
        oid_to_idx.insert(
            oid,
            (
                u32::try_from(idx).map_err(|_| "object index overflow")?,
                object.kind,
            ),
        );
    }

    let mut name_to_idx: HashMap<&[u8], u32> = HashMap::new();
    let mut ptr_to_name_idx: HashMap<usize, u32> = HashMap::new();
    let mut unique_names: Vec<&[u8]> = Vec::new();
    for (oid, object) in projection.objects.iter() {
        if superseded() {
            return Ok(None);
        }
        if object.kind == ObjectType::Tree {
            let Some(facts) = projection.facts.get(oid) else {
                return Err("tree missing WalkFacts during persistence encode".to_owned());
            };
            if facts.names.len() != object.edges.len() {
                return Err("tree edge/name length mismatch during persistence encode".to_owned());
            }
            for name in facts.names.iter() {
                if superseded() {
                    return Ok(None);
                }
                let ptr_key = Arc::as_ptr(name).cast::<u8>() as usize;
                if ptr_to_name_idx.contains_key(&ptr_key) {
                    continue;
                }
                let slice = name.as_ref();
                let name_idx = if let Some(&existing) = name_to_idx.get(slice) {
                    existing
                } else {
                    let next_idx = u32::try_from(unique_names.len())
                        .map_err(|_| "name table index overflow")?;
                    if unique_names.len() >= MAX_NAME_TABLE_ENTRIES {
                        return Err("name table exceeds persistence cap".to_owned());
                    }
                    name_to_idx.insert(slice, next_idx);
                    unique_names.push(slice);
                    next_idx
                };
                ptr_to_name_idx.insert(ptr_key, name_idx);
            }
        }
    }

    *indexed = Instant::now();
    let estimated_bytes = 4096_usize
        .saturating_add(object_count.saturating_mul(36))
        .saturating_add(projection.totals.total_edges.saturating_mul(5))
        .min(MAX_PERSISTED_PROJECTION_BYTES);
    let mut out = Vec::new();
    let _ = out.try_reserve(estimated_bytes);
    // Fixed header + identity binding.
    out.extend_from_slice(&FILE_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(scope.tenant_id.as_bytes());
    out.extend_from_slice(scope.repository_id.as_bytes());
    out.extend_from_slice(scope.incarnation_id.as_bytes());

    let authority_head = key.binding.authority_head();
    let head_internal = authority_head.as_internal_object_id();
    out.extend_from_slice(&head_internal.algorithm().code_point().to_le_bytes());
    out.extend_from_slice(&head_internal.codec_version().major().to_le_bytes());
    out.extend_from_slice(&head_internal.codec_version().minor().to_le_bytes());
    let head_digest = head_internal.digest().as_bytes();
    let head_digest_len =
        u8::try_from(head_digest.len()).map_err(|_| "head digest length overflow")?;
    out.push(head_digest_len);
    out.extend_from_slice(head_digest);

    out.extend_from_slice(&key.binding.generation().get().to_le_bytes());
    out.push(format_tag(key.format));

    encode_pack_limits(&mut out, &key.limits)?;
    push_usize_u64(&mut out, key.maximum_object_bytes)?;
    push_usize_u64(&mut out, key.max_edges)?;
    push_usize_u64(&mut out, projection.totals.total_bytes)?;
    push_usize_u64(&mut out, projection.totals.total_edges)?;
    out.push(u8::from(projection.totals.has_untyped_blob_root));

    // Roots.
    push_varint_u32(&mut out, roots_count_u32);
    for root in &key.roots {
        if superseded() {
            return Ok(None);
        }
        if root.algorithm() != key.format {
            return Err("root format mismatch during persistence encode".to_owned());
        }
        out.extend_from_slice(root.as_bytes());
    }

    // Interned basename table.
    let name_count_u32 =
        u32::try_from(unique_names.len()).map_err(|_| "name table count overflow")?;
    push_varint_u32(&mut out, name_count_u32);
    for name in &unique_names {
        if superseded() {
            return Ok(None);
        }
        let len_u32 = u32::try_from(name.len()).map_err(|_| "tree entry name length overflow")?;
        push_varint_u32(&mut out, len_u32);
        out.extend_from_slice(name);
        if out.len() + TRAILER_SHA256_BYTES > MAX_PERSISTED_PROJECTION_BYTES {
            return Err("persisted projection exceeds size cap".to_owned());
        }
    }

    // Pass 1: Sorted object metadata.
    push_varint_u32(&mut out, object_count_u32);
    for (oid, object) in projection.objects.iter() {
        if superseded() {
            return Ok(None);
        }
        if oid.algorithm() != key.format {
            return Err("object format mismatch during persistence encode".to_owned());
        }
        let facts = projection.facts.get(oid);
        let mut flags = object_type_tag(object.kind);
        if object.commit_time.is_some() {
            flags |= 0x04;
        }
        if facts.is_some() {
            flags |= 0x08;
        }
        out.extend_from_slice(oid.as_bytes());
        out.push(flags);
        let size_u64 = u64::try_from(object.size).map_err(|_| "object size overflow")?;
        push_varint_u64(&mut out, size_u64);
        if let Some(commit_time) = object.commit_time {
            out.extend_from_slice(&commit_time.to_le_bytes());
        }
        if let Some(facts) = facts {
            let charged_u64 = u64::try_from(facts.charged).map_err(|_| "charged edges overflow")?;
            push_varint_u64(&mut out, charged_u64);
        }
    }
    if out.len() + TRAILER_SHA256_BYTES > MAX_PERSISTED_PROJECTION_BYTES {
        return Err("persisted projection exceeds size cap".to_owned());
    }

    // Pass 2: Edges (dense u32 target indices) + tree basename indices.
    for (oid, object) in projection.objects.iter() {
        if superseded() {
            return Ok(None);
        }
        if object.kind == ObjectType::Blob {
            if !object.edges.is_empty() {
                return Err("blob has non-empty edges during persistence encode".to_owned());
            }
            continue;
        }
        let edge_count_u32 =
            u32::try_from(object.edges.len()).map_err(|_| "object edge count overflow")?;
        push_varint_u32(&mut out, edge_count_u32);
        for &(child, expected) in object.edges.iter() {
            if superseded() {
                return Ok(None);
            }
            let Some(&(target_idx, target_kind)) = oid_to_idx.get(&child) else {
                return Err("edge target missing from object table".to_owned());
            };
            if target_kind != expected {
                return Err("edge target kind mismatch during persistence encode".to_owned());
            }
            push_varint_u32(&mut out, target_idx);
        }
        if object.kind == ObjectType::Tree {
            let Some(facts) = projection.facts.get(oid) else {
                return Err("tree missing WalkFacts during edge encode".to_owned());
            };
            for name in facts.names.iter() {
                if superseded() {
                    return Ok(None);
                }
                let ptr_key = Arc::as_ptr(name).cast::<u8>() as usize;
                let Some(&name_idx) = ptr_to_name_idx
                    .get(&ptr_key)
                    .or_else(|| name_to_idx.get(name.as_ref()))
                else {
                    return Err("tree name missing from interned table".to_owned());
                };
                push_varint_u32(&mut out, name_idx);
            }
        }
        if out.len() + TRAILER_SHA256_BYTES > MAX_PERSISTED_PROJECTION_BYTES {
            return Err("persisted projection exceeds size cap".to_owned());
        }
    }

    let mut digest = Sha256Hasher::new();
    for chunk in out.chunks(PERSISTENCE_CHUNK_BYTES) {
        if !current() {
            return Ok(None);
        }
        digest.update(chunk);
    }
    out.extend_from_slice(&digest.finish());
    Ok(Some(out))
}

fn decode_and_verify_projection(
    bytes: &[u8],
    scope: PersistenceScope,
    requested_key: &ProjectionKey<'_>,
    admitted: &PermittedObjectClosure,
    checkpoint: &dyn Fn() -> Result<(), NodePackMaterializationRefusal>,
) -> Result<PersistedLoad, NodePackMaterializationRefusal> {
    if bytes.len() > MAX_PERSISTED_PROJECTION_BYTES
        || bytes.len() < FILE_MAGIC.len() + 4 + TRAILER_SHA256_BYTES
    {
        return Ok(PersistedLoad::Miss);
    }
    let split = bytes.len() - TRAILER_SHA256_BYTES;
    let payload = &bytes[..split];
    let trailer = &bytes[split..];
    let mut digest = Sha256Hasher::new();
    for chunk in payload.chunks(PERSISTENCE_CHUNK_BYTES) {
        checkpoint()?;
        digest.update(chunk);
    }
    if digest.finish().as_slice() != trailer {
        return Ok(PersistedLoad::Miss);
    }
    checkpoint()?;

    let mut reader = Cursor::new(payload);
    let Some(magic) = reader.take(8) else {
        return Ok(PersistedLoad::Miss);
    };
    if magic != FILE_MAGIC {
        return Ok(PersistedLoad::Miss);
    }
    let Some(version) = reader.read_u32_le() else {
        return Ok(PersistedLoad::Miss);
    };
    if version != FORMAT_VERSION {
        return Ok(PersistedLoad::Miss);
    }

    let Some(tenant_bytes) = reader.take(16) else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(repo_bytes) = reader.take(16) else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(incarnation_bytes) = reader.take(16) else {
        return Ok(PersistedLoad::Miss);
    };
    if tenant_bytes != scope.tenant_id.as_bytes()
        || repo_bytes != scope.repository_id.as_bytes()
        || incarnation_bytes != scope.incarnation_id.as_bytes()
    {
        return Ok(PersistedLoad::Miss);
    }

    let Some(alg_code) = reader.read_u16_le() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(codec_major) = reader.read_u16_le() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(codec_minor) = reader.read_u16_le() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(head_digest_len) = reader.read_u8() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(head_digest_raw) = reader.take(usize::from(head_digest_len)) else {
        return Ok(PersistedLoad::Miss);
    };
    let Ok(head_alg) = DigestAlgorithmId::try_new(alg_code) else {
        return Ok(PersistedLoad::Miss);
    };
    let Ok(head_digest) = DigestBytes::try_new(head_digest_raw) else {
        return Ok(PersistedLoad::Miss);
    };
    let stored_head_id = RepositoryAuthorityHeadId::from_digest(
        head_alg,
        CodecVersion::new(codec_major, codec_minor),
        head_digest,
    );

    let Some(generation_raw) = reader.read_u64_le() else {
        return Ok(PersistedLoad::Miss);
    };
    let Ok(stored_generation) = HeadGeneration::try_new(generation_raw) else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(format_byte) = reader.read_u8() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(stored_format) = format_from_tag(format_byte) else {
        return Ok(PersistedLoad::Miss);
    };
    if stored_format != requested_key.format {
        return Ok(PersistedLoad::Miss);
    }

    let Some(stored_limits) = decode_pack_limits(&mut reader) else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(stored_max_object_bytes) = reader.read_usize_u64() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(stored_max_edges) = reader.read_usize_u64() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(header_total_bytes) = reader.read_usize_u64() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(header_total_edges) = reader.read_usize_u64() else {
        return Ok(PersistedLoad::Miss);
    };
    let Some(blob_root_flag) = reader.read_u8() else {
        return Ok(PersistedLoad::Miss);
    };
    let has_untyped_blob_root = match blob_root_flag {
        0 => false,
        1 => true,
        _ => return Ok(PersistedLoad::Miss),
    };

    // Fail closed immediately on any limit/term mismatch BEFORE allocating or
    // decoding the object/edge tables.
    if stored_limits != *requested_key.limits
        || stored_max_object_bytes != requested_key.maximum_object_bytes
        || stored_max_edges != requested_key.max_edges
    {
        return Ok(PersistedLoad::Miss);
    }

    let Ok(cache_scope) = OpaqueHandle::new(VISIBLE_PROJECTION_CACHE_SCOPE) else {
        return Ok(PersistedLoad::Miss);
    };

    // Decode roots.
    let Some(roots_count_u32) = reader.read_varint_u32() else {
        return Ok(PersistedLoad::Miss);
    };
    let roots_count = roots_count_u32 as usize;
    let max_roots = usize::try_from(stored_limits.max_entries)
        .unwrap_or(MAX_ROOT_ENTRIES)
        .min(MAX_ROOT_ENTRIES);
    if roots_count > max_roots {
        return Ok(PersistedLoad::Miss);
    }
    let oid_len = stored_format.digest_len();
    let mut stored_roots = Vec::new();
    if stored_roots.try_reserve_exact(roots_count).is_err() {
        return Ok(PersistedLoad::Miss);
    }
    for idx in 0..roots_count {
        if idx.is_multiple_of(CHECKPOINT_STRIDE) {
            checkpoint()?;
        }
        let Some(raw) = reader.take(oid_len) else {
            return Ok(PersistedLoad::Miss);
        };
        let Some(oid) = git_oid_from_bytes(stored_format, raw) else {
            return Ok(PersistedLoad::Miss);
        };
        stored_roots.push(oid);
    }

    // Decode interned basename table and precompute basename path hashes once
    // per unique name.
    let Some(name_count_u32) = reader.read_varint_u32() else {
        return Ok(PersistedLoad::Miss);
    };
    let name_count = name_count_u32 as usize;
    if name_count > MAX_NAME_TABLE_ENTRIES {
        return Ok(PersistedLoad::Miss);
    }
    let mut name_table: Vec<Arc<[u8]>> = Vec::new();
    let mut name_hashes: Vec<u64> = Vec::new();
    if name_table.try_reserve_exact(name_count).is_err()
        || name_hashes.try_reserve_exact(name_count).is_err()
    {
        return Ok(PersistedLoad::Miss);
    }
    for idx in 0..name_count {
        if idx.is_multiple_of(CHECKPOINT_STRIDE) {
            checkpoint()?;
        }
        let Some(len_u32) = reader.read_varint_u32() else {
            return Ok(PersistedLoad::Miss);
        };
        let len = len_u32 as usize;
        if len > stored_max_object_bytes {
            return Ok(PersistedLoad::Miss);
        }
        let Some(raw) = reader.take(len) else {
            return Ok(PersistedLoad::Miss);
        };
        name_hashes.push(basename_path_hash(raw));
        name_table.push(Arc::from(raw));
    }

    // Pass 1: Decode sorted object metadata.
    let Some(object_count_u32) = reader.read_varint_u32() else {
        return Ok(PersistedLoad::Miss);
    };
    let object_count = object_count_u32 as usize;
    let max_objects = usize::try_from(stored_limits.max_entries)
        .unwrap_or(MAX_OBJECT_ENTRIES)
        .min(MAX_OBJECT_ENTRIES);
    if object_count > max_objects {
        return Ok(PersistedLoad::Miss);
    }

    let mut oids: Vec<GitOid> = Vec::new();
    let mut kinds: Vec<ObjectType> = Vec::new();
    let mut sizes: Vec<usize> = Vec::new();
    let mut commit_times: Vec<Option<i64>> = Vec::new();
    let mut charged_opt: Vec<Option<usize>> = Vec::new();
    if oids.try_reserve_exact(object_count).is_err()
        || kinds.try_reserve_exact(object_count).is_err()
        || sizes.try_reserve_exact(object_count).is_err()
        || commit_times.try_reserve_exact(object_count).is_err()
        || charged_opt.try_reserve_exact(object_count).is_err()
    {
        return Ok(PersistedLoad::Miss);
    }

    let mut decoded_total_bytes = 0_usize;
    let mut decoded_total_edges = 0_usize;
    let mut previous_oid: Option<GitOid> = None;
    for idx in 0..object_count {
        if idx.is_multiple_of(CHECKPOINT_STRIDE) {
            checkpoint()?;
        }
        let Some(raw_oid) = reader.take(oid_len) else {
            return Ok(PersistedLoad::Miss);
        };
        let Some(oid) = git_oid_from_bytes(stored_format, raw_oid) else {
            return Ok(PersistedLoad::Miss);
        };
        if oid.is_zero() || previous_oid.is_some_and(|prev| oid <= prev) {
            return Ok(PersistedLoad::Miss);
        }
        previous_oid = Some(oid);

        let Some(flags) = reader.read_u8() else {
            return Ok(PersistedLoad::Miss);
        };
        if flags & !0x0f != 0 {
            return Ok(PersistedLoad::Miss);
        }
        let Some(kind) = object_type_from_tag(flags & 0x03) else {
            return Ok(PersistedLoad::Miss);
        };
        let has_commit_time = (flags & 0x04) != 0;
        let has_facts = (flags & 0x08) != 0;
        if has_commit_time && kind != ObjectType::Commit {
            return Ok(PersistedLoad::Miss);
        }
        if kind != ObjectType::Blob && !has_facts {
            return Ok(PersistedLoad::Miss);
        }
        if kind == ObjectType::Blob && has_facts && !has_untyped_blob_root {
            return Ok(PersistedLoad::Miss);
        }
        let Some(size_u64) = reader.read_varint_u64() else {
            return Ok(PersistedLoad::Miss);
        };
        let Ok(size) = usize::try_from(size_u64) else {
            return Ok(PersistedLoad::Miss);
        };
        let commit_time = if has_commit_time {
            let Some(ts) = reader.read_i64_le() else {
                return Ok(PersistedLoad::Miss);
            };
            Some(ts)
        } else {
            None
        };
        let charged = if has_facts {
            if size > stored_max_object_bytes {
                return Ok(PersistedLoad::Miss);
            }
            let Some(next_bytes) = decoded_total_bytes.checked_add(size) else {
                return Ok(PersistedLoad::Miss);
            };
            if next_bytes > stored_limits.max_total_expanded_bytes {
                return Ok(PersistedLoad::Miss);
            }
            decoded_total_bytes = next_bytes;
            let Some(charged_u64) = reader.read_varint_u64() else {
                return Ok(PersistedLoad::Miss);
            };
            let Ok(charged_usize) = usize::try_from(charged_u64) else {
                return Ok(PersistedLoad::Miss);
            };
            if kind == ObjectType::Blob && charged_usize != 0 {
                return Ok(PersistedLoad::Miss);
            }
            let Some(next_edges) = decoded_total_edges.checked_add(charged_usize) else {
                return Ok(PersistedLoad::Miss);
            };
            let edge_budget = stored_limits.max_total_expanded_bytes.min(stored_max_edges);
            if next_edges > edge_budget {
                return Ok(PersistedLoad::Miss);
            }
            decoded_total_edges = next_edges;
            Some(charged_usize)
        } else {
            None
        };

        oids.push(oid);
        kinds.push(kind);
        sizes.push(size);
        commit_times.push(commit_time);
        charged_opt.push(charged);
    }

    if decoded_total_bytes != header_total_bytes || decoded_total_edges != header_total_edges {
        return Ok(PersistedLoad::Miss);
    }

    // Pass 2: Decode edges, tree names, tag targets, and array-indexed path hashes.
    let mut path_hashes_vec: Vec<Option<u64>> = vec![None; object_count];
    let mut objects = BTreeMap::new();
    let mut facts = BTreeMap::new();
    let mut tag_targets = BTreeMap::new();
    let empty_edges: SharedSlice<(GitOid, ObjectType)> = SharedSlice::default();
    let empty_hints: Arc<[u64]> = Arc::from([]);
    let empty_names: Arc<[Arc<[u8]>]> = Arc::from([]);

    let mut total_decoded_edges = 0_usize;
    let edge_budget = stored_limits.max_total_expanded_bytes.min(stored_max_edges);
    for idx in 0..object_count {
        if idx.is_multiple_of(CHECKPOINT_STRIDE) {
            checkpoint()?;
        }
        let oid = oids[idx];
        let kind = kinds[idx];
        let size = sizes[idx];
        let commit_time = commit_times[idx];
        let charged = charged_opt[idx];

        if kind == ObjectType::Blob {
            objects.insert(
                oid,
                FilterObject {
                    kind,
                    commit_time,
                    size,
                    edges: empty_edges.clone(),
                },
            );
            if let Some(charged_val) = charged {
                facts.insert(
                    oid,
                    WalkFacts {
                        charged: charged_val,
                        hints: Arc::clone(&empty_hints),
                        names: Arc::clone(&empty_names),
                    },
                );
            }
            continue;
        }

        let Some(charged_val) = charged else {
            return Ok(PersistedLoad::Miss);
        };
        let Some(edge_count_u32) = reader.read_varint_u32() else {
            return Ok(PersistedLoad::Miss);
        };
        let edge_count = edge_count_u32 as usize;
        if edge_count > charged_val {
            return Ok(PersistedLoad::Miss);
        }
        let Some(next_decoded_edges) = total_decoded_edges.checked_add(edge_count) else {
            return Ok(PersistedLoad::Miss);
        };
        if next_decoded_edges > edge_budget {
            return Ok(PersistedLoad::Miss);
        }
        let start = total_decoded_edges;
        total_decoded_edges = next_decoded_edges;

        let mut target_indices: Vec<usize> = Vec::new();
        let mut edge_vec: Vec<(GitOid, ObjectType)> = Vec::new();
        if target_indices.try_reserve_exact(edge_count).is_err()
            || edge_vec.try_reserve_exact(edge_count).is_err()
        {
            return Ok(PersistedLoad::Miss);
        }
        for offset in start..total_decoded_edges {
            if offset.is_multiple_of(CHECKPOINT_STRIDE) {
                checkpoint()?;
            }
            let Some(target_idx_u32) = reader.read_varint_u32() else {
                return Ok(PersistedLoad::Miss);
            };
            let target_idx = target_idx_u32 as usize;
            if target_idx >= object_count {
                return Ok(PersistedLoad::Miss);
            }
            target_indices.push(target_idx);
            edge_vec.push((oids[target_idx], kinds[target_idx]));
        }

        if kind == ObjectType::Tag {
            let [(target_oid, _)] = edge_vec.as_slice() else {
                return Ok(PersistedLoad::Miss);
            };
            tag_targets.insert(oid, *target_oid);
        } else if kind == ObjectType::Commit {
            let Some((_, first_kind)) = edge_vec.first() else {
                return Ok(PersistedLoad::Miss);
            };
            if *first_kind != ObjectType::Tree
                || edge_vec[1..]
                    .iter()
                    .any(|&(_, parent_kind)| parent_kind != ObjectType::Commit)
            {
                return Ok(PersistedLoad::Miss);
            }
        } else if kind == ObjectType::Tree
            && edge_vec
                .iter()
                .any(|&(_, entry_kind)| !matches!(entry_kind, ObjectType::Tree | ObjectType::Blob))
        {
            return Ok(PersistedLoad::Miss);
        }

        let (hints, names) = if kind == ObjectType::Tree {
            let mut hints_vec: Vec<u64> = Vec::new();
            let mut names_vec: Vec<Arc<[u8]>> = Vec::new();
            if hints_vec.try_reserve_exact(edge_count).is_err()
                || names_vec.try_reserve_exact(edge_count).is_err()
            {
                return Ok(PersistedLoad::Miss);
            }
            for (offset, &target_idx) in (start..total_decoded_edges).zip(&target_indices) {
                if offset.is_multiple_of(CHECKPOINT_STRIDE) {
                    checkpoint()?;
                }
                let Some(name_idx_u32) = reader.read_varint_u32() else {
                    return Ok(PersistedLoad::Miss);
                };
                let name_idx = name_idx_u32 as usize;
                if name_idx >= name_count {
                    return Ok(PersistedLoad::Miss);
                }
                let hint = name_hashes[name_idx];
                hints_vec.push(hint);
                names_vec.push(Arc::clone(&name_table[name_idx]));
                let slot = &mut path_hashes_vec[target_idx];
                *slot = Some(slot.map_or(hint, |prev| prev.min(hint)));
            }
            (Arc::from(hints_vec), Arc::from(names_vec))
        } else {
            (Arc::clone(&empty_hints), Arc::clone(&empty_names))
        };

        objects.insert(
            oid,
            FilterObject {
                kind,
                commit_time,
                size,
                edges: SharedSlice::from(edge_vec),
            },
        );
        facts.insert(
            oid,
            WalkFacts {
                charged: charged_val,
                hints,
                names,
            },
        );
    }

    // Reject trailing garbage bytes and ensure every recorded root is present
    // in the verified sorted object table.
    if reader.remaining() != 0 {
        return Ok(PersistedLoad::Miss);
    }
    for (idx, root) in stored_roots.iter().enumerate() {
        if idx.is_multiple_of(CHECKPOINT_STRIDE) {
            checkpoint()?;
        }
        if oids.binary_search(root).is_err() {
            return Ok(PersistedLoad::Miss);
        }
    }
    checkpoint()?;

    let mut path_hashes = BTreeMap::new();
    for (idx, (oid, hint_opt)) in oids.iter().copied().zip(path_hashes_vec).enumerate() {
        if idx.is_multiple_of(CHECKPOINT_STRIDE) {
            checkpoint()?;
        }
        if let Some(hint) = hint_opt {
            path_hashes.insert(oid, hint);
        }
    }

    let stored_key = StoredKey {
        binding: CacheBinding::new(
            scope.repository_id,
            stored_head_id,
            stored_generation,
            CacheScope::new(cache_scope),
        ),
        format: stored_format,
        limits: stored_limits,
        maximum_object_bytes: stored_max_object_bytes,
        max_edges: stored_max_edges,
        roots: stored_roots,
    };
    let exact_key_match = stored_key.matches(requested_key);
    let subset_ok = if exact_key_match {
        sorted_oids_subset_of(&oids, admitted, checkpoint)?
    } else {
        false
    };
    let closure = PermittedObjectClosure::new(oids.into_iter().collect());
    let projection = Arc::new(VisibleProjection {
        key: Some(stored_key),
        checkpoint: std::sync::OnceLock::new(),
        closure: Arc::new(closure),
        tag_targets: Arc::new(tag_targets),
        path_hashes: Arc::new(path_hashes),
        objects: Arc::new(objects),
        facts: Arc::new(facts),
        totals: WalkTotals {
            total_bytes: decoded_total_bytes,
            total_edges: decoded_total_edges,
            has_untyped_blob_root,
        },
    });

    Checkpoint::record(&projection, bytes);
    if exact_key_match && subset_ok {
        Ok(PersistedLoad::ExactHit(projection))
    } else {
        Ok(PersistedLoad::Seed(projection))
    }
}

fn read_bounded_regular_file(
    path: &Path,
    checkpoint: &dyn Fn() -> Result<(), NodePackMaterializationRefusal>,
) -> Result<Option<Vec<u8>>, NodePackMaterializationRefusal> {
    let Some(mut file) = open_regular_readonly(path) else {
        return Ok(None);
    };
    let Some(len) = file
        .metadata()
        .ok()
        .and_then(|m| usize::try_from(m.len()).ok())
    else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    if len > MAX_PERSISTED_PROJECTION_BYTES || bytes.try_reserve_exact(len).is_err() {
        return Ok(None);
    }
    // The writer replaces whole files by rename. A change of size on
    // this open descriptor is a miss, never a reason to grow the buffer.
    while bytes.len() < len {
        checkpoint()?;
        let start = bytes.len();
        bytes.resize(len.min(start + PERSISTENCE_CHUNK_BYTES), 0);
        if file.read_exact(&mut bytes[start..]).is_err() {
            return Ok(None);
        }
    }
    Ok(matches!(file.read(&mut [0]), Ok(0)).then_some(bytes))
}

fn open_regular_readonly(path: &Path) -> Option<File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .ok()?;
        let file = File::from(fd);
        if file.metadata().ok()?.file_type().is_file() {
            Some(file)
        } else {
            None
        }
    }
    #[cfg(not(unix))]
    {
        if !fs::symlink_metadata(path).ok()?.file_type().is_file() {
            return None;
        }
        let file = File::open(path).ok()?;
        if file.metadata().ok()?.file_type().is_file() {
            Some(file)
        } else {
            None
        }
    }
}

fn encode_pack_limits(out: &mut Vec<u8>, limits: &PackLimits) -> Result<(), String> {
    push_usize_u64(out, limits.max_input_bytes)?;
    out.extend_from_slice(&limits.max_entries.to_le_bytes());
    push_usize_u64(out, limits.max_object_bytes)?;
    push_usize_u64(out, limits.max_delta_depth)?;
    push_usize_u64(out, limits.max_delta_fanout)?;
    push_usize_u64(out, limits.max_total_expanded_bytes)?;
    push_usize_u64(out, limits.max_expansion_ratio)?;
    push_usize_u64(out, limits.max_delta_work)?;
    out.extend_from_slice(&limits.max_inflate_work.to_le_bytes());
    push_usize_u64(out, limits.max_cached_bytes)?;
    push_usize_u64(out, limits.max_index_entries)?;
    Ok(())
}

fn decode_pack_limits(reader: &mut Cursor<'_>) -> Option<PackLimits> {
    Some(PackLimits {
        max_input_bytes: reader.read_usize_u64()?,
        max_entries: reader.read_u32_le()?,
        max_object_bytes: reader.read_usize_u64()?,
        max_delta_depth: reader.read_usize_u64()?,
        max_delta_fanout: reader.read_usize_u64()?,
        max_total_expanded_bytes: reader.read_usize_u64()?,
        max_expansion_ratio: reader.read_usize_u64()?,
        max_delta_work: reader.read_usize_u64()?,
        max_inflate_work: reader.read_u64_le()?,
        max_cached_bytes: reader.read_usize_u64()?,
        max_index_entries: reader.read_usize_u64()?,
    })
}

fn push_usize_u64(out: &mut Vec<u8>, value: usize) -> Result<(), String> {
    let v = u64::try_from(value).map_err(|_| "usize overflows u64")?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

fn push_varint_u32(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_varint_u64(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn read_u8(&mut self) -> Option<u8> {
        self.take(1).map(|slice| slice[0])
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let arr: [u8; 2] = self.take(2)?.try_into().ok()?;
        Some(u16::from_le_bytes(arr))
    }

    fn read_u32_le(&mut self) -> Option<u32> {
        let arr: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(arr))
    }

    fn read_u64_le(&mut self) -> Option<u64> {
        let arr: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(arr))
    }

    fn read_i64_le(&mut self) -> Option<i64> {
        let arr: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(i64::from_le_bytes(arr))
    }

    fn read_usize_u64(&mut self) -> Option<usize> {
        usize::try_from(self.read_u64_le()?).ok()
    }

    fn read_varint_u32(&mut self) -> Option<u32> {
        let mut out = 0_u32;
        let mut shift = 0_u32;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            let low = u32::from(byte & 0x7f);
            if shift == 28 && (byte & 0x70) != 0 {
                return None;
            }
            out |= low << shift;
            if (byte & 0x80) == 0 {
                return Some(out);
            }
            shift += 7;
        }
        None
    }

    fn read_varint_u64(&mut self) -> Option<u64> {
        let mut out = 0_u64;
        let mut shift = 0_u32;
        for _ in 0..10 {
            let byte = self.read_u8()?;
            let low = u64::from(byte & 0x7f);
            if shift == 63 && (byte & 0x7e) != 0 {
                return None;
            }
            out |= low << shift;
            if (byte & 0x80) == 0 {
                return Some(out);
            }
            shift += 7;
        }
        None
    }
}

const fn format_tag(format: GitHashAlgorithm) -> u8 {
    match format {
        GitHashAlgorithm::Sha1 => 1,
        GitHashAlgorithm::Sha256 => 2,
    }
}

const fn format_from_tag(tag: u8) -> Option<GitHashAlgorithm> {
    match tag {
        1 => Some(GitHashAlgorithm::Sha1),
        2 => Some(GitHashAlgorithm::Sha256),
        _ => None,
    }
}

const fn object_type_tag(kind: ObjectType) -> u8 {
    match kind {
        ObjectType::Commit => 0,
        ObjectType::Tree => 1,
        ObjectType::Blob => 2,
        ObjectType::Tag => 3,
    }
}

const fn object_type_from_tag(tag: u8) -> Option<ObjectType> {
    match tag {
        0 => Some(ObjectType::Commit),
        1 => Some(ObjectType::Tree),
        2 => Some(ObjectType::Blob),
        3 => Some(ObjectType::Tag),
        _ => None,
    }
}

fn git_oid_from_bytes(format: GitHashAlgorithm, raw: &[u8]) -> Option<GitOid> {
    match format {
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

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    #[test]
    fn replay_cost_is_cumulative_and_bounded_in_every_dimension() {
        let base = ReplayCost {
            generation: 77,
            objects: 105,
            edges: 1 << 20,
            bytes: 32 << 20,
        };
        let last = ReplayCost {
            generation: base.generation + 64,
            objects: base.objects + 1024,
            edges: base.edges + 65_536,
            bytes: base.bytes + (4 << 20),
        };
        assert!(base.covers(last));
        for outside in [
            ReplayCost {
                generation: last.generation + 1,
                ..last
            },
            ReplayCost {
                objects: last.objects + 1,
                ..last
            },
            ReplayCost {
                edges: last.edges + 1,
                ..last
            },
            ReplayCost {
                bytes: last.bytes + 1,
                ..last
            },
            ReplayCost {
                generation: base.generation,
                ..last
            },
            ReplayCost {
                generation: base.generation - 1,
                ..last
            },
            ReplayCost {
                objects: base.objects - 1,
                ..last
            },
            ReplayCost {
                edges: base.edges - 1,
                ..last
            },
            ReplayCost {
                bytes: base.bytes - 1,
                ..last
            },
            ReplayCost {
                bytes: usize::MAX,
                ..last
            },
        ] {
            assert!(!base.covers(outside), "{outside:?}");
        }
        let small = ReplayCost {
            edges: 65_535,
            ..base
        };
        assert!(!small.covers(ReplayCost {
            generation: 78,
            ..small
        }));
        let minimum = ReplayCost {
            edges: 65_536,
            ..base
        };
        assert!(minimum.covers(ReplayCost {
            generation: 78,
            edges: 65_536 + 4096,
            ..minimum
        }));
        assert!(!minimum.covers(ReplayCost {
            generation: 78,
            edges: 65_536 + 4097,
            ..minimum
        }));
        let large = ReplayCost {
            edges: 1 << 24,
            ..base
        };
        assert!(!large.covers(ReplayCost {
            generation: 78,
            edges: large.edges + 65_537,
            ..large
        }));
    }
}
