//! Loose and packed `.git/objects/` store backed by `fgit-crypto`,
//! `fgit-deflate`, `fgit-git-object`, and `fgit-pack`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_crypto::{git_object_id, sha1_digest, sha256_digest};
use fgit_deflate::{DeflateLimits, DeflateProfile, InflateLimits, deflate_zlib};
use fgit_git_object::{
    AcceptanceProfile, ObjectType, ParseLimits, ParsedObject, emit_loose_framed, parse_object_body,
    parse_tree, parse_zlib_loose,
};
use fgit_pack::{
    CachedResolver, CanonicalObjectSource, CanonicalPackObject, ExternalBaseLookup, IdxV2,
    NativeChecksumVerifier, PackLimits, PackPlanner, PackWriteError, PackWriteProfile, PackWriter,
    ResidentCache, ResolutionBudget, ScalarResolver, basename_path_hash, read_verified_pack,
};
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

use crate::PorcelainError;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_LOOSE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_PACK_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Pure-Rust Git object store rooted at `<git-dir>/objects`.
#[derive(Clone, Debug)]
pub struct ObjectStore {
    objects_dir: PathBuf,
    format: GitHashAlgorithm,
}

impl ObjectStore {
    /// Opens an object store at `<git_dir>/objects` for the specified hash format.
    #[must_use]
    pub fn new(git_dir: &Path, format: GitHashAlgorithm) -> Self {
        Self {
            objects_dir: git_dir.join("objects"),
            format,
        }
    }

    /// Ensures `objects/`, `objects/info/`, and `objects/pack/` directories exist.
    pub fn ensure_layout(&self) -> Result<(), PorcelainError> {
        fs::create_dir_all(self.objects_dir.join("info"))
            .map_err(|err| PorcelainError::io("create objects/info", &err))?;
        fs::create_dir_all(self.objects_dir.join("pack"))
            .map_err(|err| PorcelainError::io("create objects/pack", &err))?;
        Ok(())
    }

    /// Returns the object format domain (`Sha1` or `Sha256`).
    #[must_use]
    pub const fn format(&self) -> GitHashAlgorithm {
        self.format
    }

    /// Returns the `<git_dir>/objects` path.
    #[must_use]
    pub fn objects_dir(&self) -> &Path {
        &self.objects_dir
    }

    /// Computes the canonical native Git object ID without writing to disk.
    #[must_use]
    pub fn hash_object(&self, kind: ObjectType, body: &[u8]) -> GitOid {
        git_object_id(self.format, kind, body)
    }

    /// Writes a canonical loose object atomically and returns its verified OID.
    pub fn write_object(&self, kind: ObjectType, body: &[u8]) -> Result<GitOid, PorcelainError> {
        let oid = self.hash_object(kind, body);
        let loose_path = self.loose_path(&oid);
        crate::ensure_no_symlink_components_under(&self.objects_dir, &loose_path)?;
        if loose_path.exists() {
            // Verify existing loose object matches expected identity rather than trusting blindly.
            let (existing_kind, existing_body) = self.read_loose_path(&loose_path, &oid)?;
            if existing_kind != kind || existing_body != body {
                return Err(PorcelainError::CorruptObject {
                    detail: format!("existing loose object {oid} content disagrees with hash"),
                });
            }
            return Ok(oid);
        }

        let limits = self.parse_limits();
        let framed = emit_loose_framed(kind, body, &limits).map_err(|err| {
            PorcelainError::CorruptObject {
                detail: format!("failed to frame loose object: {err}"),
            }
        })?;
        let compressed = deflate_zlib(&framed, DeflateLimits::GIT_OBJECT, DeflateProfile::DEFAULT)
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!("failed to zlib-compress loose object: {err}"),
            })?;

        let parent = loose_path.parent().ok_or_else(|| PorcelainError::Io {
            operation: "loose object parent",
            detail: "missing fanout directory".to_owned(),
        })?;
        fs::create_dir_all(parent)
            .map_err(|err| PorcelainError::io("create object fanout dir", &err))?;

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".tmp-fgit-{}-{seq}", std::process::id()));
        let mut tmp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| PorcelainError::io("create temp loose object", &err))?;
        let write_res = tmp.write_all(&compressed).and_then(|()| tmp.sync_all());
        drop(tmp);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(PorcelainError::io("write temp loose object", &err));
        }

        if let Err(err) = fs::rename(&tmp_path, &loose_path) {
            let _ = fs::remove_file(&tmp_path);
            if loose_path.exists() {
                let _ = self.read_loose_path(&loose_path, &oid)?;
                return Ok(oid);
            }
            return Err(PorcelainError::io("rename loose object", &err));
        }
        Ok(oid)
    }

    /// Returns whether `oid` exists in either loose or packed storage.
    pub fn has_object(&self, oid: &GitOid) -> Result<bool, PorcelainError> {
        self.check_domain(oid)?;
        let loose_path = self.loose_path(oid);
        crate::ensure_no_symlink_components_under(&self.objects_dir, &loose_path)?;
        match fs::symlink_metadata(&loose_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(PorcelainError::InvalidPath {
                        path: loose_path.display().to_string(),
                        reason: "refusing symlink or non-regular loose object",
                    });
                }
                return Ok(true);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(PorcelainError::io("stat loose object", &err)),
        }
        match self.read_from_packs(oid) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Reads and cryptographically verifies an object from loose or packed storage.
    pub fn read_object(&self, oid: &GitOid) -> Result<(ObjectType, Vec<u8>), PorcelainError> {
        self.check_domain(oid)?;
        let loose_path = self.loose_path(oid);
        crate::ensure_no_symlink_components_under(&self.objects_dir, &loose_path)?;
        match fs::symlink_metadata(&loose_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(PorcelainError::InvalidPath {
                        path: loose_path.display().to_string(),
                        reason: "refusing symlink or non-regular loose object",
                    });
                }
                return self.read_loose_path(&loose_path, oid);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(PorcelainError::io("stat loose object", &err)),
        }
        if let Some(found) = self.read_from_packs(oid)? {
            return Ok(found);
        }
        Err(PorcelainError::ObjectNotFound { oid: *oid })
    }

    /// Lists all object IDs reachable from `wants` excluding anything reachable from `haves`.
    pub fn collect_closure(
        &self,
        wants: &[GitOid],
        haves: &[GitOid],
    ) -> Result<Vec<GitOid>, PorcelainError> {
        let mut excluded = BTreeSet::new();
        let mut have_queue = VecDeque::new();
        for &have in haves {
            self.check_domain(&have)?;
            if self.has_object(&have)? && excluded.insert(have) {
                have_queue.push_back(have);
            }
        }
        while let Some(oid) = have_queue.pop_front() {
            for child in self.outgoing_references(&oid)? {
                if excluded.insert(child) && self.has_object(&child)? {
                    have_queue.push_back(child);
                }
            }
        }

        let mut selected = BTreeSet::new();
        let mut want_queue = VecDeque::new();
        for &want in wants {
            self.check_domain(&want)?;
            if !excluded.contains(&want) && selected.insert(want) {
                want_queue.push_back(want);
            }
        }
        while let Some(oid) = want_queue.pop_front() {
            for child in self.outgoing_references(&oid)? {
                if !excluded.contains(&child) && selected.insert(child) {
                    want_queue.push_back(child);
                }
            }
        }

        Ok(selected.into_iter().collect())
    }

    /// Encodes a deterministic, checksum-verified Git v2 packfile for `oids`
    /// using `fgit-pack::PackPlanner` and `PackWriter`.
    pub fn pack_objects(&self, oids: &[GitOid]) -> Result<Vec<u8>, PorcelainError> {
        let mut unique = BTreeSet::new();
        for &oid in oids {
            self.check_domain(&oid)?;
            unique.insert(oid);
        }
        if unique.is_empty() {
            return Ok(build_empty_pack(self.format));
        }

        let source = SelectedStoreSource {
            store: self,
            allowed: &unique,
        };
        let roots: Vec<GitOid> = unique.iter().copied().collect();
        let limits = PackLimits::default();
        let planner =
            PackPlanner::new(self.format, PackWriteProfile::COMPRESSED_V1, limits.clone());
        let mut deadline = || true;
        let plan = planner
            .plan(&source, &roots, &mut deadline)
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!("pack planner failed: {err}"),
            })?;
        let writer = PackWriter::new(limits);
        let (bytes, _receipt) =
            writer
                .write(&plan, &mut deadline)
                .map_err(|err| PorcelainError::CorruptObject {
                    detail: format!("pack writer failed: {err}"),
                })?;
        Ok(bytes)
    }

    /// Quarantines, verifies, resolves deltas, and unpacks a Git v2 packfile
    /// into verified loose objects inside this store.
    pub fn unpack_packfile(&self, pack_bytes: &[u8]) -> Result<usize, PorcelainError> {
        if pack_bytes.len() > MAX_PACK_FILE_BYTES {
            return Err(PorcelainError::ResourceLimit {
                resource: "pack_bytes",
                limit: MAX_PACK_FILE_BYTES,
                observed: pack_bytes.len(),
            });
        }
        let limits = PackLimits::default();
        let mut deadline = || true;
        let quarantined = read_verified_pack(
            pack_bytes,
            self.format,
            &limits,
            &mut deadline,
            &NativeChecksumVerifier,
        )
        .map_err(|err| PorcelainError::CorruptObject {
            detail: format!("pack verification failed: {err}"),
        })?;

        // Preload any external REF_DELTA base OIDs already present in the store.
        let mut external_bases: BTreeMap<GitOid, (ObjectType, Vec<u8>)> = BTreeMap::new();
        for entry in quarantined.entries() {
            if let Some(fgit_pack::ParsedDeltaBase::Ref { base, .. }) = &entry.delta_base
                && !external_bases.contains_key(base)
                && self.has_object(base)?
            {
                let loaded = self.read_object(base)?;
                external_bases.insert(*base, loaded);
            }
        }

        let pack_objects = quarantined.into_scalar_objects(|_| None).map_err(|err| {
            PorcelainError::CorruptObject {
                detail: format!("pack scalar conversion failed: {err}"),
            }
        })?;
        let external_lookup = MapExternalBases(&external_bases);
        let mut resolver = CachedResolver::with_resident_recency(
            &pack_objects,
            &external_lookup,
            &limits,
            ResidentCache,
            limits.max_cached_bytes,
            &mut deadline,
        )
        .map_err(|err| PorcelainError::CorruptObject {
            detail: format!("pack delta resolver init failed: {err}"),
        })?;

        let parse_limits = self.parse_limits();
        let mut budget = ResolutionBudget::new();
        let mut walk = resolver
            .identified_entries(self.format, &mut budget, &mut deadline)
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!("pack identity discovery init failed: {err}"),
            })?;
        let mut unpacked = Vec::with_capacity(pack_objects.len());
        while let Some((offset, identified)) = walk
            .next_with_budget(&mut budget, &mut deadline)
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!("pack delta resolution failed: {err}"),
            })?
        {
            let kind = identified.kind();
            let body = identified.into_body();
            parse_object_body(
                kind,
                &body,
                AcceptanceProfile::GitCompatibleImport,
                &parse_limits,
            )
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!(
                    "unpacked object at offset {offset} failed structure validation: {err}"
                ),
            })?;
            unpacked.push((kind, body));
        }

        self.ensure_layout()?;
        for (kind, body) in &unpacked {
            let _ = self.write_object(*kind, body)?;
        }
        Ok(unpacked.len())
    }

    /// Returns all direct outgoing object references (tree/parent/entry/tag target).
    pub fn outgoing_references(&self, oid: &GitOid) -> Result<Vec<GitOid>, PorcelainError> {
        let (kind, body) = self.read_object(oid)?;
        self.extract_references(kind, &body)
    }

    pub(crate) fn extract_references(
        &self,
        kind: ObjectType,
        body: &[u8],
    ) -> Result<Vec<GitOid>, PorcelainError> {
        let limits = self.parse_limits();
        match kind {
            ObjectType::Blob => Ok(Vec::new()),
            ObjectType::Tree => {
                let entries = parse_tree(body, AcceptanceProfile::GitCompatibleImport, &limits)
                    .map_err(|err| PorcelainError::CorruptObject {
                        detail: format!("failed parsing tree: {err}"),
                    })?;
                let mut refs = Vec::new();
                for entry in entries {
                    if entry.mode == b"160000" {
                        continue;
                    }
                    refs.push(oid_from_raw_bytes(self.format, &entry.object_id)?);
                }
                Ok(refs)
            }
            ObjectType::Commit => {
                let parsed = parse_object_body(
                    ObjectType::Commit,
                    body,
                    AcceptanceProfile::GitCompatibleImport,
                    &limits,
                )
                .map_err(|err| PorcelainError::CorruptObject {
                    detail: format!("failed parsing commit: {err}"),
                })?;
                let ParsedObject::Commit(commit) = parsed else {
                    return Err(PorcelainError::CorruptObject {
                        detail: "expected commit body".to_owned(),
                    });
                };
                let mut refs = Vec::new();
                if let Some(tree_hex) = commit.tree_reference() {
                    refs.push(oid_from_hex_bytes(self.format, tree_hex)?);
                }
                for parent_hex in commit.parent_references() {
                    refs.push(oid_from_hex_bytes(self.format, parent_hex)?);
                }
                Ok(refs)
            }
            ObjectType::Tag => {
                let parsed = parse_object_body(
                    ObjectType::Tag,
                    body,
                    AcceptanceProfile::GitCompatibleImport,
                    &limits,
                )
                .map_err(|err| PorcelainError::CorruptObject {
                    detail: format!("failed parsing tag: {err}"),
                })?;
                let ParsedObject::Tag(tag) = parsed else {
                    return Err(PorcelainError::CorruptObject {
                        detail: "expected tag body".to_owned(),
                    });
                };
                let mut refs = Vec::new();
                for header in tag.headers() {
                    if header.name == b"object" {
                        refs.push(oid_from_hex_bytes(self.format, &header.value)?);
                    }
                }
                Ok(refs)
            }
        }
    }

    pub(crate) fn parse_limits(&self) -> ParseLimits {
        ParseLimits {
            tree_reference_bytes: self.format.digest_len(),
            ..ParseLimits::default()
        }
    }

    fn check_domain(&self, oid: &GitOid) -> Result<(), PorcelainError> {
        if oid.algorithm() != self.format {
            return Err(PorcelainError::HashDomainMismatch {
                expected: self.format,
                observed: oid.algorithm(),
            });
        }
        Ok(())
    }

    fn loose_path(&self, oid: &GitOid) -> PathBuf {
        let hex = oid.to_string();
        self.objects_dir.join(&hex[..2]).join(&hex[2..])
    }

    fn read_loose_path(
        &self,
        path: &Path,
        expected_oid: &GitOid,
    ) -> Result<(ObjectType, Vec<u8>), PorcelainError> {
        let compressed = crate::read_regular_file_bounded(
            path,
            MAX_LOOSE_FILE_BYTES,
            "loose_object_bytes",
            "read loose object",
        )?;
        let loose = parse_zlib_loose(&compressed, InflateLimits::GIT_OBJECT, self.parse_limits())
            .map_err(|err| PorcelainError::CorruptObject {
            detail: format!("failed decoding loose object {expected_oid}: {err}"),
        })?;
        let observed = self.hash_object(loose.object_type, &loose.body);
        if observed != *expected_oid {
            return Err(PorcelainError::CorruptObject {
                detail: format!(
                    "loose object digest mismatch: expected {expected_oid}, observed {observed}"
                ),
            });
        }
        Ok((loose.object_type, loose.body))
    }

    fn read_from_packs(
        &self,
        oid: &GitOid,
    ) -> Result<Option<(ObjectType, Vec<u8>)>, PorcelainError> {
        let pack_dir = self.objects_dir.join("pack");
        match fs::symlink_metadata(&pack_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(PorcelainError::InvalidPath {
                        path: pack_dir.display().to_string(),
                        reason: "refusing symlinked or non-directory objects/pack",
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(PorcelainError::io("stat objects/pack", &err)),
        }
        let dir = match fs::read_dir(&pack_dir) {
            Ok(d) => d,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(PorcelainError::io("read objects/pack", &err)),
        };

        let mut idx_paths = Vec::new();
        for entry in dir {
            let entry = entry.map_err(|err| PorcelainError::io("iter objects/pack", &err))?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("idx") {
                idx_paths.push(path);
            }
        }
        idx_paths.sort();

        let limits = PackLimits::default();
        let mut deadline = || true;
        for idx_path in idx_paths {
            let idx_bytes = crate::read_regular_file_bounded(
                &idx_path,
                MAX_PACK_FILE_BYTES,
                "pack_idx_bytes",
                "read pack idx",
            )?;
            let idx = IdxV2::parse_verified(
                &idx_bytes,
                self.format,
                &limits,
                &mut deadline,
                &NativeChecksumVerifier,
            )
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!("corrupt pack index {}: {err}", idx_path.display()),
            })?;
            let Some(found) = idx.lookup(oid) else {
                continue;
            };
            let pack_path = idx_path.with_extension("pack");
            let pack_bytes = crate::read_regular_file_bounded(
                &pack_path,
                MAX_PACK_FILE_BYTES,
                "pack_bytes",
                "read packfile",
            )?;
            let quarantined = read_verified_pack(
                &pack_bytes,
                self.format,
                &limits,
                &mut deadline,
                &NativeChecksumVerifier,
            )
            .map_err(|err| PorcelainError::CorruptObject {
                detail: format!("corrupt packfile {}: {err}", pack_path.display()),
            })?;
            let offset_to_oid: BTreeMap<u64, GitOid> = idx
                .entries()
                .iter()
                .map(|e| (e.pack_offset, e.oid))
                .collect();
            let pack_objects = quarantined
                .into_scalar_objects(|off| offset_to_oid.get(&off).copied())
                .map_err(|err| PorcelainError::CorruptObject {
                    detail: format!("pack object index conversion failed: {err}"),
                })?;
            let resolver = ScalarResolver::new(&pack_objects, &(), &limits, &mut deadline)
                .map_err(|err| PorcelainError::CorruptObject {
                    detail: format!("pack resolver failed: {err}"),
                })?;
            let (kind, body) = resolver
                .resolve_offset_typed(found.pack_offset, &mut deadline)
                .map_err(|err| PorcelainError::CorruptObject {
                    detail: format!("pack object resolve failed for {oid}: {err}"),
                })?;
            let actual = self.hash_object(kind, &body);
            if actual != *oid {
                return Err(PorcelainError::CorruptObject {
                    detail: format!("packed object {oid} verified as {actual}"),
                });
            }
            return Ok(Some((kind, body)));
        }
        Ok(None)
    }
}

struct SelectedStoreSource<'a> {
    store: &'a ObjectStore,
    allowed: &'a BTreeSet<GitOid>,
}

impl CanonicalObjectSource for SelectedStoreSource<'_> {
    fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
        let (kind, body) = self
            .store
            .read_object(id)
            .map_err(|_| PackWriteError::MissingCanonicalObject(*id))?;
        let refs: Vec<GitOid> = self
            .store
            .extract_references(kind, &body)
            .map_err(|_| PackWriteError::CanonicalObjectUnreadable {
                id: *id,
                cause: "reference_extraction_failed",
            })?
            .into_iter()
            .filter(|r| self.allowed.contains(r))
            .collect();
        Ok(CanonicalPackObject::new(
            *id,
            kind,
            body,
            refs,
            0,
            basename_path_hash(id.as_bytes()),
        ))
    }
}

struct MapExternalBases<'a>(&'a BTreeMap<GitOid, (ObjectType, Vec<u8>)>);

impl ExternalBaseLookup for MapExternalBases<'_> {
    fn lookup(&self, id: &GitOid) -> Option<&[u8]> {
        self.0.get(id).map(|(_, b)| b.as_slice())
    }

    fn lookup_typed(&self, id: &GitOid) -> Option<(ObjectType, &[u8])> {
        self.0.get(id).map(|(k, b)| (*k, b.as_slice()))
    }
}

fn build_empty_pack(format: GitHashAlgorithm) -> Vec<u8> {
    let mut header = [0_u8; 12];
    header[..4].copy_from_slice(b"PACK");
    header[4..8].copy_from_slice(&2_u32.to_be_bytes());
    header[8..12].copy_from_slice(&0_u32.to_be_bytes());
    let mut out = Vec::with_capacity(12 + format.digest_len());
    out.extend_from_slice(&header);
    match format {
        GitHashAlgorithm::Sha1 => out.extend_from_slice(&sha1_digest(&header)),
        GitHashAlgorithm::Sha256 => out.extend_from_slice(&sha256_digest(&header)),
    }
    out
}

pub(crate) fn oid_from_raw_bytes(
    format: GitHashAlgorithm,
    raw: &[u8],
) -> Result<GitOid, PorcelainError> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = raw.try_into().map_err(|_| PorcelainError::CorruptObject {
                detail: format!("expected 20-byte SHA-1 OID, got {}", raw.len()),
            })?;
            Ok(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = raw.try_into().map_err(|_| PorcelainError::CorruptObject {
                detail: format!("expected 32-byte SHA-256 OID, got {}", raw.len()),
            })?;
            Ok(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

pub(crate) fn oid_from_hex_bytes(
    format: GitHashAlgorithm,
    raw: &[u8],
) -> Result<GitOid, PorcelainError> {
    let hex_len = format.digest_len() * 2;
    let mut lower = [0_u8; 64];
    if hex_len > lower.len() || raw.len() != hex_len {
        return Err(PorcelainError::InvalidOid {
            detail: format!("expected {hex_len} hex bytes, observed {}", raw.len()),
        });
    }
    for (dst, &src) in lower[..hex_len].iter_mut().zip(raw.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let text = std::str::from_utf8(&lower[..hex_len]).map_err(|_| PorcelainError::InvalidOid {
        detail: "non-UTF8 hex object ID".to_owned(),
    })?;
    GitOid::from_hex(format, text).map_err(|err| PorcelainError::InvalidOid {
        detail: err.to_string(),
    })
}

#[cfg(test)]
mod oid_hex_tests {
    use super::{GitHashAlgorithm, GitOid, PorcelainError, oid_from_hex_bytes};

    #[test]
    fn commit_header_hex_accepts_upper_and_mixed_case_and_refuses_whitespace_or_wrong_width() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let len = format.digest_len() * 2;
            let lower = "de09".repeat(len / 4);
            let upper = lower.to_ascii_uppercase();
            let mixed = format!("D{}", &lower[1..]);
            let expected = GitOid::from_hex(format, &lower).unwrap();

            assert_eq!(
                oid_from_hex_bytes(format, lower.as_bytes()).unwrap(),
                expected
            );
            assert_eq!(
                oid_from_hex_bytes(format, upper.as_bytes()).unwrap(),
                expected
            );
            assert_eq!(
                oid_from_hex_bytes(format, mixed.as_bytes()).unwrap(),
                expected
            );

            for bad in [
                lower[..len - 1].to_owned(),
                format!("{lower}a"),
                format!("G{}", &upper[1..]),
                format!(" {lower}"),
                format!("{lower}\n"),
            ] {
                assert!(matches!(
                    oid_from_hex_bytes(format, bad.as_bytes()),
                    Err(PorcelainError::InvalidOid { .. })
                ));
            }
        }
    }
}
