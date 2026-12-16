//! Bounded local observations of unreachable placements, never retention authority.
//!
//! A saved observation can preserve or extend grace; it cannot make an object
//! unreachable. The caller supplies exact authenticated retention and must still
//! fence publication, revalidate authority, and recheck the placement at deletion.
//! One authenticated snapshot basis bounds all first-observation generations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fgit_authority::read_current_authority_head_descendant_async;
use fgit_codec::{DecodeLimits, Decoder, Encoder};
use fgit_crypto::sha256_digest;
use fgit_repair::gc::{GcCandidate, GcCreationReceipt, GcGraceHorizons};
use fgit_types::{GitOid, HeadGeneration, RepositoryAuthorityHeadId};

use crate::storage_maintenance::StorageMaintenanceRefusal;
use crate::{NodeRequestContext, OneNode};

#[cfg(unix)]
use rustix::fs::{AtFlags, Mode, OFlags};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

const MAGIC: &[u8; 8] = b"FGGCGR01";
const STATE_FILE: &str = "gc-grace.v1";
const LOCK_FILE: &str = "gc-grace.lock";
const PENDING_FILE: &str = "gc-grace.pending";
const MAX_ENTRIES: usize = 65_536;
const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
const CHECKSUM_BYTES: usize = 32;
const MIN_RECORD_BYTES: usize = 22 + 16 + 56;

/// Identity and version of one immutable physical placement. Replacing the
/// placement, even with the same Git bytes, starts a new grace observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PlacementVersion {
    device: u64,
    inode: u64,
    length: u64,
    modified_seconds: i64,
    modified_nanos: i64,
    changed_seconds: i64,
    changed_nanos: i64,
}

impl PlacementVersion {
    fn from_metadata(metadata: &Metadata) -> Result<Self, StorageMaintenanceRefusal> {
        if !metadata.is_file() {
            return Err(invalid("GC grace placement is not a regular file"));
        }
        #[cfg(unix)]
        {
            Ok(Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                length: metadata.len(),
                modified_seconds: metadata.mtime(),
                modified_nanos: metadata.mtime_nsec(),
                changed_seconds: metadata.ctime(),
                changed_nanos: metadata.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        Err(invalid(
            "GC grace requires stable Unix placement identities",
        ))
    }

    fn encode(self, out: &mut Encoder) {
        out.write_scalar(self.device);
        out.write_scalar(self.inode);
        out.write_scalar(self.length);
        out.write_scalar(self.modified_seconds);
        out.write_scalar(self.modified_nanos);
        out.write_scalar(self.changed_seconds);
        out.write_scalar(self.changed_nanos);
    }

    fn decode(input: &mut Decoder<'_>) -> Result<Self, StorageMaintenanceRefusal> {
        let result = Self {
            device: input.read_scalar("device").map_err(codec)?,
            inode: input.read_scalar("inode").map_err(codec)?,
            length: input.read_scalar("length").map_err(codec)?,
            modified_seconds: input.read_scalar("mtime").map_err(codec)?,
            modified_nanos: input.read_scalar("mtime_nanos").map_err(codec)?,
            changed_seconds: input.read_scalar("ctime").map_err(codec)?,
            changed_nanos: input.read_scalar("ctime_nanos").map_err(codec)?,
        };
        if !(0..1_000_000_000).contains(&result.modified_nanos)
            || !(0..1_000_000_000).contains(&result.changed_nanos)
        {
            return Err(invalid("GC grace placement timestamp is noncanonical"));
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Observation {
    first_generation: u64,
    horizon: u64,
    placement: PlacementVersion,
}

struct Snapshot {
    binding: [u8; 50],
    head: RepositoryAuthorityHeadId,
    generation: u64,
    entries: BTreeMap<GitOid, Observation>,
}

impl Snapshot {
    fn encode(
        &self,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<u8>, StorageMaintenanceRefusal> {
        checkpoint(live)?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(invalid("GC grace observation bound exceeded"));
        }
        let mut out = Encoder::new();
        out.write_raw(MAGIC);
        out.write_raw(&self.binding);
        out.write_internal_object_id(self.head.as_internal_object_id())
            .map_err(codec)?;
        out.write_scalar(self.generation);
        out.write_scalar(self.entries.len() as u32);
        for (oid, observation) in &self.entries {
            checkpoint(live)?;
            out.write_git_oid(oid);
            out.write_scalar(observation.first_generation);
            out.write_scalar(observation.horizon);
            observation.placement.encode(&mut out);
        }
        let digest = sha256_digest(out.as_bytes());
        out.write_raw(&digest);
        if out.len() > MAX_STATE_BYTES {
            return Err(invalid("GC grace snapshot byte bound exceeded"));
        }
        Ok(out.into_bytes())
    }

    fn decode(
        bytes: &[u8],
        binding: [u8; 50],
        live: &mut impl FnMut() -> bool,
    ) -> Result<Self, StorageMaintenanceRefusal> {
        checkpoint(live)?;
        if bytes.len() > MAX_STATE_BYTES || bytes.len() < CHECKSUM_BYTES {
            return Err(invalid("GC grace snapshot length is outside bounds"));
        }
        let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM_BYTES);
        if sha256_digest(body).as_slice() != checksum {
            return Err(invalid("GC grace snapshot checksum mismatch"));
        }
        let mut input = Decoder::new(
            body,
            DecodeLimits {
                frame_bytes: MAX_STATE_BYTES as u64,
                byte_string_bytes: 1024,
                elements: MAX_ENTRIES as u64,
                depth: 4,
            },
        );
        if input.take("magic", MAGIC.len()).map_err(codec)? != MAGIC {
            return Err(invalid("GC grace snapshot schema mismatch"));
        }
        if input.take("binding", binding.len()).map_err(codec)? != binding {
            return Err(invalid("GC grace snapshot repository scope mismatch"));
        }
        let head = RepositoryAuthorityHeadId::from_internal_object_id(
            input.read_internal_object_id().map_err(codec)?,
        )
        .map_err(|_| invalid("GC grace snapshot head domain mismatch"))?;
        let generation = input.read_scalar::<u64>("generation").map_err(codec)?;
        HeadGeneration::try_new(generation)
            .map_err(|_| invalid("GC grace snapshot generation is invalid"))?;
        let count = input.read_scalar::<u32>("count").map_err(codec)? as usize;
        if count > MAX_ENTRIES || count > input.remaining() / MIN_RECORD_BYTES {
            return Err(invalid(
                "GC grace snapshot observation count is outside bounds",
            ));
        }
        let mut entries = BTreeMap::new();
        let mut previous = None;
        for _ in 0..count {
            checkpoint(live)?;
            let oid = input.read_git_oid().map_err(codec)?;
            if oid.algorithm().code_point().to_be_bytes() != binding[48..]
                || previous.is_some_and(|last| oid <= last)
            {
                return Err(invalid(
                    "GC grace observations have invalid format or order",
                ));
            }
            let first_generation = input.read_scalar("first_generation").map_err(codec)?;
            let horizon = input.read_scalar("horizon").map_err(codec)?;
            if first_generation == 0 || first_generation > generation || horizon < first_generation
            {
                return Err(invalid(
                    "GC grace observation generation or horizon is invalid",
                ));
            }
            let placement = PlacementVersion::decode(&mut input)?;
            entries.insert(
                oid,
                Observation {
                    first_generation,
                    horizon,
                    placement,
                },
            );
            previous = Some(oid);
        }
        input.finish().map_err(codec)?;
        Ok(Self {
            binding,
            head,
            generation,
            entries,
        })
    }
}

/// One GC invocation's local grace observations and exclusive snapshot custody.
/// The custody file is never removed, including when this owner exits.
pub(super) struct GraceState {
    snapshot: Snapshot,
    placements: BTreeMap<GitOid, PlacementVersion>,
    placement_paths: BTreeMap<GitOid, PathBuf>,
    store: Option<LocalStore>,
    apply: bool,
}

impl GraceState {
    pub(super) async fn load(
        node: &OneNode,
        request: &NodeRequestContext,
        head: RepositoryAuthorityHeadId,
        generation: u64,
        apply: bool,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<Self, StorageMaintenanceRefusal> {
        let mut live = || caller_live() && request.is_live();
        checkpoint(&mut live)?;
        let binding = binding(node);
        let store = LocalStore::open(
            &node.storage_root,
            &node.maintenance_root(),
            apply,
            &mut live,
        )?;
        let saved = match &store {
            Some(store) => store.read(&mut live)?,
            None => None,
        };
        let mut snapshot = match saved {
            Some(bytes) => Snapshot::decode(&bytes, binding, &mut live)?,
            None => Snapshot {
                binding,
                head,
                generation,
                entries: BTreeMap::new(),
            },
        };
        if snapshot.head != head || snapshot.generation != generation {
            let previous = HeadGeneration::try_new(snapshot.generation)
                .map_err(|_| invalid("GC grace snapshot generation is invalid"))?;
            let current = read_current_authority_head_descendant_async(
                &node.authority,
                request.authority(),
                &node.head_key,
                node.repository_id,
                snapshot.head,
                previous,
                fgit_authority::MAX_AUTHORITY_HEAD_ANCESTRY_HOPS,
            )
            .await
            .map_err(|error| io_error("verify_gc_grace_ancestry", error))?;
            checkpoint(&mut live)?;
            if current.head_id() != head || current.body().generation.get() != generation {
                return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                    expected: head,
                    current: current.head_id(),
                });
            }
        }
        snapshot.head = head;
        snapshot.generation = generation;
        Ok(Self {
            snapshot,
            placements: BTreeMap::new(),
            placement_paths: BTreeMap::new(),
            store,
            apply,
        })
    }

    /// Call only after exact initial retention has been authenticated. Held,
    /// absent and replaced placements cannot inherit an old observation.
    pub(super) fn observe(
        &mut self,
        node: &OneNode,
        oid: GitOid,
        retained: bool,
        grace_generations: u64,
    ) -> Result<GcCandidate, StorageMaintenanceRefusal> {
        let path = node.local_object_file_path(oid);
        self.observe_at_path(node, oid, &path, retained, grace_generations)
    }

    /// Same as [`Self::observe`], pinning the placement identity to `path`
    /// (used for batch-segment-only objects whose physical backing file is a
    /// content-addressed `.seg` rather than a loose object file).
    pub(super) fn observe_at_path(
        &mut self,
        node: &OneNode,
        oid: GitOid,
        path: &Path,
        retained: bool,
        grace_generations: u64,
    ) -> Result<GcCandidate, StorageMaintenanceRefusal> {
        if oid.algorithm() != node.object_format() {
            return Err(invalid("GC grace candidate object format mismatch"));
        }
        let generation = self.snapshot.generation;
        let mut horizon = generation.saturating_add(grace_generations);
        if retained {
            self.snapshot.entries.remove(&oid);
            self.placements.remove(&oid);
            self.placement_paths.remove(&oid);
        } else if let Some(placement) = placement_version(path)? {
            let observation = match self.snapshot.entries.get(&oid) {
                Some(previous) if previous.placement == placement => Observation {
                    horizon: previous
                        .horizon
                        .max(previous.first_generation.saturating_add(grace_generations)),
                    ..*previous
                },
                _ => Observation {
                    first_generation: generation,
                    horizon,
                    placement,
                },
            };
            if !self.snapshot.entries.contains_key(&oid)
                && self.snapshot.entries.len() >= MAX_ENTRIES
            {
                return Err(invalid("GC grace observation bound exceeded"));
            }
            horizon = observation.horizon;
            self.snapshot.entries.insert(oid, observation);
            self.placements.insert(oid, placement);
            self.placement_paths.insert(oid, path.to_path_buf());
        } else {
            self.snapshot.entries.remove(&oid);
            self.placements.remove(&oid);
            self.placement_paths.remove(&oid);
        }
        Ok(GcCandidate::new(
            oid,
            // This remains the current worker basis. A local first observation
            // is deliberately not represented as an authenticated creation.
            GcCreationReceipt::new(self.snapshot.head, generation),
            GcGraceHorizons::new(horizon, horizon, horizon, horizon, horizon),
        ))
    }

    /// Forget absent/unobserved candidates. An incomplete inventory can only
    /// lengthen future grace by forgetting an observation, never shorten it.
    pub(super) fn retain_candidates(&mut self, present: &BTreeSet<GitOid>) {
        self.snapshot.entries.retain(|oid, _| present.contains(oid));
        self.placements.retain(|oid, _| present.contains(oid));
        self.placement_paths.retain(|oid, _| present.contains(oid));
    }

    /// Retire mature marks belonging to `page_oids` (or all mature marks when
    /// `page_oids` is `None`) durably before any possible physical deletion,
    /// except OIDs in `defer_retire` whose shared batch segment cannot yet be
    /// unlinked (because a sibling OID in the same `.seg` is still retained or
    /// still in grace). Keeping unvisited pages' mature marks intact preserves
    /// matured grace horizons across paginated sweeps.
    pub(super) fn prepare_sweep_for_page_retaining(
        &mut self,
        page_oids: Option<&BTreeSet<GitOid>>,
        defer_retire: &BTreeSet<GitOid>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        if self.apply {
            let generation = self.snapshot.generation;
            self.snapshot.entries.retain(|oid, mark| {
                let on_page = page_oids.is_none_or(|page| page.contains(oid));
                !on_page || mark.horizon > generation || defer_retire.contains(oid)
            });
        }
        self.persist(live)
    }

    #[cfg(test)]
    pub(super) fn prepare_sweep_retaining(
        &mut self,
        defer_retire: &BTreeSet<GitOid>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        self.prepare_sweep_for_page_retaining(None, defer_retire, live)
    }

    pub(super) fn persist(
        &self,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        checkpoint(live)?;
        if !self.apply {
            return Ok(());
        }
        let bytes = self.snapshot.encode(live)?;
        self.store
            .as_ref()
            .ok_or_else(|| invalid("GC grace snapshot has no write custody"))?
            .write(&bytes, live)
    }

    pub(super) fn placement_unchanged(
        &self,
        node: &OneNode,
        oid: GitOid,
    ) -> Result<bool, StorageMaintenanceRefusal> {
        let current = match self.placement_paths.get(&oid) {
            Some(path) => placement_version(path)?,
            None => placement_version(&node.local_object_file_path(oid))?,
        };
        Ok(match current {
            // Absence is not custody over a future placement of the same OID.
            // Refuse this candidate instead of racing a newly created file.
            None => false,
            Some(current) => self.placements.get(&oid) == Some(&current),
        })
    }

    /// Usually a cheap no-op after prepare_sweep. Also supports invalidating a
    /// mark if a caller observes new retention during final revalidation.
    pub(super) fn retire(
        &mut self,
        oid: GitOid,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        self.placements.remove(&oid);
        self.placement_paths.remove(&oid);
        if self.snapshot.entries.remove(&oid).is_some() {
            self.persist(live)?;
        }
        checkpoint(live)
    }
}

fn binding(node: &OneNode) -> [u8; 50] {
    let mut binding = [0; 50];
    binding[..16].copy_from_slice(node.tenant_id().as_bytes());
    binding[16..32].copy_from_slice(node.repository_id().as_bytes());
    binding[32..48].copy_from_slice(node.repository_incarnation_id().as_bytes());
    binding[48..].copy_from_slice(&node.object_format().code_point().to_be_bytes());
    binding
}

fn placement_version(path: &Path) -> Result<Option<PlacementVersion>, StorageMaintenanceRefusal> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => PlacementVersion::from_metadata(&metadata).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error("read_gc_placement_version", error)),
    }
}

#[cfg(unix)]
struct ExclusiveFlock(File);

#[cfg(unix)]
impl Drop for ExclusiveFlock {
    fn drop(&mut self) {
        // Explicit `LOCK_UN` releases the open-file-description lock immediately
        // even if a concurrent thread forked a child process before `execve`.
        let _ = self.0.unlock();
    }
}

struct LocalStore {
    #[cfg(unix)]
    directory: File,
    #[cfg(unix)]
    _lock: ExclusiveFlock,
}

impl LocalStore {
    #[cfg(unix)]
    fn open(
        root: &Path,
        path: &Path,
        create: bool,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Self>, StorageMaintenanceRefusal> {
        let Some(directory) = open_directory(root, path, create, live)? else {
            return Ok(None);
        };
        checkpoint(live)?;
        let flags = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let flags = if create {
            flags | OFlags::CREATE
        } else {
            flags
        };
        let lock =
            match rustix::fs::openat(&directory, LOCK_FILE, flags, Mode::from_raw_mode(0o600)) {
                Ok(file) => File::from(file),
                Err(rustix::io::Errno::NOENT) if !create => {
                    if open_file(&directory, STATE_FILE)?.is_some() {
                        return Err(invalid("GC grace snapshot is missing its custody file"));
                    }
                    return Ok(None);
                }
                Err(error) => return Err(io_error("open_gc_grace_lock", error)),
            };
        let metadata = private_file(&lock)?;
        if metadata.len() != 0 {
            return Err(invalid("GC grace custody file is not empty"));
        }
        lock.try_lock()
            .map_err(|error| io_error("lock_gc_grace", format!("{error:?}")))?;
        let lock = ExclusiveFlock(lock);
        verify_named(&directory, LOCK_FILE, &metadata)?;
        checkpoint(live)?;
        Ok(Some(Self {
            directory,
            _lock: lock,
        }))
    }

    #[cfg(not(unix))]
    fn open(
        _root: &Path,
        _path: &Path,
        _create: bool,
        _live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Self>, StorageMaintenanceRefusal> {
        Err(invalid(
            "durable GC grace requires the Unix local-store profile",
        ))
    }

    #[cfg(unix)]
    fn read(
        &self,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Vec<u8>>, StorageMaintenanceRefusal> {
        checkpoint(live)?;
        let Some(mut file) = open_file(&self.directory, STATE_FILE)? else {
            return Ok(None);
        };
        let metadata = private_file(&file)?;
        if metadata.len() > MAX_STATE_BYTES as u64 {
            return Err(invalid("GC grace snapshot byte bound exceeded"));
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(metadata.len() as usize)
            .map_err(|_| invalid("GC grace snapshot allocation refused"))?;
        let mut chunk = vec![0; CHUNK_BYTES];
        loop {
            checkpoint(live)?;
            let count = file
                .read(&mut chunk)
                .map_err(|error| io_error("read_gc_grace", error))?;
            if count == 0 {
                break;
            }
            if count > MAX_STATE_BYTES.saturating_sub(bytes.len()) {
                return Err(invalid("GC grace snapshot grew beyond its byte bound"));
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
        if PlacementVersion::from_metadata(&metadata)?
            != PlacementVersion::from_metadata(
                &file
                    .metadata()
                    .map_err(|error| io_error("stat_gc_grace", error))?,
            )?
        {
            return Err(invalid("GC grace snapshot changed while reading"));
        }
        verify_named(&self.directory, STATE_FILE, &metadata)?;
        checkpoint(live)?;
        Ok(Some(bytes))
    }

    #[cfg(not(unix))]
    fn read(
        &self,
        _live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Vec<u8>>, StorageMaintenanceRefusal> {
        Err(invalid(
            "durable GC grace requires the Unix local-store profile",
        ))
    }

    #[cfg(unix)]
    fn write(
        &self,
        bytes: &[u8],
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        checkpoint(live)?;
        if let Some(pending) = open_file(&self.directory, PENDING_FILE)? {
            let metadata = private_file(&pending)?;
            verify_named(&self.directory, PENDING_FILE, &metadata)?;
            rustix::fs::unlinkat(&self.directory, PENDING_FILE, AtFlags::empty())
                .map_err(|error| io_error("retire_gc_grace_pending", error))?;
        }
        let mut file = File::from(
            rustix::fs::openat(
                &self.directory,
                PENDING_FILE,
                OFlags::RDWR
                    | OFlags::CREATE
                    | OFlags::EXCL
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|error| io_error("stage_gc_grace", error))?,
        );
        for chunk in bytes.chunks(CHUNK_BYTES) {
            checkpoint(live)?;
            file.write_all(chunk)
                .map_err(|error| io_error("write_gc_grace", error))?;
        }
        file.sync_all()
            .map_err(|error| io_error("sync_gc_grace", error))?;
        let metadata = private_file(&file)?;
        verify_named(&self.directory, PENDING_FILE, &metadata)?;
        checkpoint(live)?;
        rustix::fs::renameat(&self.directory, PENDING_FILE, &self.directory, STATE_FILE)
            .map_err(|error| io_error("publish_gc_grace", error))?;
        self.directory
            .sync_all()
            .map_err(|error| io_error("sync_gc_grace_directory", error))?;
        checkpoint(live)
    }

    #[cfg(not(unix))]
    fn write(
        &self,
        _bytes: &[u8],
        _live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        Err(invalid(
            "durable GC grace requires the Unix local-store profile",
        ))
    }
}

#[cfg(unix)]
fn read_flags() -> OFlags {
    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK
}

#[cfg(unix)]
fn open_directory(
    root: &Path,
    path: &Path,
    create: bool,
    live: &mut impl FnMut() -> bool,
) -> Result<Option<File>, StorageMaintenanceRefusal> {
    super::super::local_io::open_directory(root, path, create, live).map_err(|error| {
        if error.kind() == std::io::ErrorKind::Interrupted {
            StorageMaintenanceRefusal::Cancelled
        } else {
            io_error("open_gc_grace_directory", error)
        }
    })
}

#[cfg(unix)]
fn open_file(directory: &File, name: &str) -> Result<Option<File>, StorageMaintenanceRefusal> {
    match rustix::fs::openat(directory, name, read_flags(), Mode::empty()) {
        Ok(file) => Ok(Some(File::from(file))),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(io_error("open_gc_grace_file", error)),
    }
}

#[cfg(unix)]
fn private_file(file: &File) -> Result<Metadata, StorageMaintenanceRefusal> {
    let metadata = file
        .metadata()
        .map_err(|error| io_error("stat_gc_grace_file", error))?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o777 != 0o600 {
        return Err(invalid("GC grace custody requires a private regular file"));
    }
    Ok(metadata)
}

#[cfg(unix)]
fn verify_named(
    directory: &File,
    name: &str,
    expected: &Metadata,
) -> Result<(), StorageMaintenanceRefusal> {
    let named = rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|error| io_error("revalidate_gc_grace_file", error))?;
    if !super::super::local_io::same_file_identity(&named, expected)
        || named.st_mode & 0o170000 != 0o100000
    {
        return Err(invalid("GC grace custody file was replaced"));
    }
    Ok(())
}

fn checkpoint(live: &mut impl FnMut() -> bool) -> Result<(), StorageMaintenanceRefusal> {
    if live() {
        Ok(())
    } else {
        Err(StorageMaintenanceRefusal::Cancelled)
    }
}

const fn invalid(detail: &'static str) -> StorageMaintenanceRefusal {
    StorageMaintenanceRefusal::InvalidQuery(detail)
}

fn codec(error: fgit_codec::CodecRefusal) -> StorageMaintenanceRefusal {
    io_error("decode_gc_grace", error)
}

fn io_error(operation: &'static str, error: impl std::fmt::Display) -> StorageMaintenanceRefusal {
    StorageMaintenanceRefusal::Io {
        operation,
        detail: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_types::{CANONICAL_CODEC_VERSION, DigestBytes, GitHashAlgorithm};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-gc-grace-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir_all(&path).expect("scratch directory");
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _cleanup = fs::remove_dir_all(&self.0);
        }
    }

    fn snapshot(format: GitHashAlgorithm) -> Snapshot {
        let head = RepositoryAuthorityHeadId::from_digest(
            fgit_codec::harness::algorithm(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[9; 32]).expect("head digest"),
        );
        let mut binding = [0; 50];
        binding[48..].copy_from_slice(&format.code_point().to_be_bytes());
        let placement = PlacementVersion {
            device: 2,
            inode: 3,
            length: 17,
            modified_seconds: 100,
            modified_nanos: 101,
            changed_seconds: 100,
            changed_nanos: 102,
        };
        let entries = [1_u8, 2]
            .into_iter()
            .map(|byte| {
                let oid =
                    GitOid::from_hex(format, &format!("{byte:02x}").repeat(format.digest_len()))
                        .expect("fixture OID");
                (
                    oid,
                    Observation {
                        first_generation: 4,
                        horizon: 8,
                        placement,
                    },
                )
            })
            .collect();
        Snapshot {
            binding,
            head,
            generation: 6,
            entries,
        }
    }

    fn resign(bytes: &mut [u8]) {
        let end = bytes.len() - CHECKSUM_BYTES;
        let hash = sha256_digest(&bytes[..end]);
        bytes[end..].copy_from_slice(&hash);
    }

    #[test]
    fn persisted_observations_round_trip_and_reject_corruption_and_foreign_scope() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let saved = snapshot(format);
            let bytes = saved.encode(&mut || true).expect("encode valid snapshot");
            let reopened =
                Snapshot::decode(&bytes, saved.binding, &mut || true).expect("reopen snapshot");
            assert_eq!(reopened.head, saved.head);
            assert_eq!(reopened.generation, saved.generation);
            assert_eq!(reopened.entries, saved.entries);

            let mut foreign = saved.binding;
            foreign[16] ^= 1;
            assert!(Snapshot::decode(&bytes, foreign, &mut || true).is_err());
            let mut damaged = bytes.clone();
            damaged[10] ^= 1;
            assert!(Snapshot::decode(&damaged, saved.binding, &mut || true).is_err());
            assert!(
                Snapshot::decode(&bytes[..bytes.len() - 1], saved.binding, &mut || true).is_err()
            );
            assert!(matches!(
                Snapshot::decode(&bytes, saved.binding, &mut || false),
                Err(StorageMaintenanceRefusal::Cancelled)
            ));
        }
    }

    #[test]
    fn checksummed_but_impossible_horizons_counts_and_duplicate_ids_refuse() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let mut saved = snapshot(format);
            let first = *saved.entries.keys().next().unwrap();
            saved.entries.get_mut(&first).unwrap().first_generation = 7;
            let bytes = saved.encode(&mut || true).unwrap();
            assert!(Snapshot::decode(&bytes, saved.binding, &mut || true).is_err());
            saved.entries.get_mut(&first).unwrap().first_generation = 4;
            saved.entries.get_mut(&first).unwrap().horizon = 3;
            let bytes = saved.encode(&mut || true).unwrap();
            assert!(Snapshot::decode(&bytes, saved.binding, &mut || true).is_err());

            let saved = snapshot(format);
            let bytes = saved.encode(&mut || true).unwrap();
            let row_bytes = 2 + format.digest_len() + 16 + 56;
            let rows_start = bytes.len() - CHECKSUM_BYTES - row_bytes * 2;
            let mut excessive = bytes.clone();
            excessive[rows_start - 4..rows_start].copy_from_slice(&u32::MAX.to_be_bytes());
            resign(&mut excessive);
            assert!(Snapshot::decode(&excessive, saved.binding, &mut || true).is_err());
            let mut duplicate = bytes.clone();
            duplicate.copy_within(
                rows_start..rows_start + 2 + format.digest_len(),
                rows_start + row_bytes,
            );
            resign(&mut duplicate);
            assert!(Snapshot::decode(&duplicate, saved.binding, &mut || true).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn custody_serializes_writers_and_interrupted_snapshot_preserves_prior_state() {
        let scratch = Scratch::new();
        let path = scratch.0.join("maintenance");
        assert!(
            LocalStore::open(&scratch.0, &path, false, &mut || true)
                .unwrap()
                .is_none()
        );
        assert!(!path.exists(), "a fresh dry-run cannot create custody");
        let store = LocalStore::open(&scratch.0, &path, true, &mut || true)
            .unwrap()
            .unwrap();
        assert!(LocalStore::open(&scratch.0, &path, true, &mut || true).is_err());
        assert!(LocalStore::open(&scratch.0, &path, false, &mut || true).is_err());
        let first = snapshot(GitHashAlgorithm::Sha1)
            .encode(&mut || true)
            .unwrap();
        store.write(&first, &mut || true).unwrap();
        let second = snapshot(GitHashAlgorithm::Sha256)
            .encode(&mut || true)
            .unwrap();
        let mut checkpoints = 0;
        let interrupted = store.write(&second, &mut || {
            checkpoints += 1;
            checkpoints < 3
        });
        assert!(matches!(
            interrupted,
            Err(StorageMaintenanceRefusal::Cancelled)
        ));
        assert_eq!(store.read(&mut || true).unwrap().unwrap(), first);
        assert!(
            path.join(PENDING_FILE).exists(),
            "interruption happened before publication"
        );
        drop(store);

        let reopened = LocalStore::open(&scratch.0, &path, true, &mut || true)
            .unwrap()
            .unwrap();
        assert_eq!(reopened.read(&mut || true).unwrap().unwrap(), first);
        reopened.write(&second, &mut || true).unwrap();
        assert_eq!(reopened.read(&mut || true).unwrap().unwrap(), second);
        assert!(!path.join(PENDING_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn mature_marks_are_retired_before_unlink_and_dry_run_preserves_them() {
        let scratch = Scratch::new();
        let store = LocalStore::open(
            &scratch.0,
            &scratch.0.join("maintenance"),
            true,
            &mut || true,
        )
        .unwrap()
        .unwrap();
        let mut saved = snapshot(GitHashAlgorithm::Sha1);
        saved.generation = 8;
        let fingerprints = saved
            .entries
            .iter()
            .map(|(oid, entry)| (*oid, entry.placement))
            .collect();
        let mut state = GraceState {
            snapshot: saved,
            placements: fingerprints,
            placement_paths: BTreeMap::new(),
            store: Some(store),
            apply: true,
        };
        state.persist(&mut || true).unwrap();
        let original = state
            .store
            .as_ref()
            .unwrap()
            .read(&mut || true)
            .unwrap()
            .unwrap();
        state.apply = false;
        state
            .prepare_sweep_retaining(&BTreeSet::new(), &mut || true)
            .unwrap();
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .read(&mut || true)
                .unwrap()
                .unwrap(),
            original
        );
        state.apply = true;
        state
            .prepare_sweep_retaining(&BTreeSet::new(), &mut || true)
            .unwrap();
        assert_eq!(
            state.placements.len(),
            2,
            "deletion still checks the original placement"
        );
        let persisted = state
            .store
            .as_ref()
            .unwrap()
            .read(&mut || true)
            .unwrap()
            .unwrap();
        let restored = Snapshot::decode(&persisted, state.snapshot.binding, &mut || true).unwrap();
        assert!(
            restored.entries.is_empty(),
            "a crash cannot transfer old grace to a new placement"
        );
    }

    #[cfg(unix)]
    #[test]
    fn custody_accepts_the_selected_root_alias_and_reopens_the_same_snapshot() {
        use std::os::unix::fs::symlink;

        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let scratch = Scratch::new();
            let physical = scratch.0.join("physical-root");
            fs::create_dir(&physical).unwrap();
            let selected = scratch.0.join("selected-root");
            symlink(&physical, &selected).unwrap();
            let path = selected.join("maintenance");
            assert!(
                LocalStore::open(&selected, &path, false, &mut || true)
                    .unwrap()
                    .is_none()
            );
            assert!(!path.exists());
            let store = LocalStore::open(&selected, &path, true, &mut || true)
                .unwrap()
                .unwrap();
            let bytes = snapshot(format).encode(&mut || true).unwrap();
            store.write(&bytes, &mut || true).unwrap();
            drop(store);

            let reopened =
                LocalStore::open(&physical, &physical.join("maintenance"), false, &mut || {
                    true
                })
                .unwrap()
                .unwrap();
            assert_eq!(reopened.read(&mut || true).unwrap().unwrap(), bytes);
            assert!(selected.is_symlink());
        }
    }

    #[cfg(unix)]
    #[test]
    fn custody_refuses_symlinked_state_and_directory_without_touching_targets() {
        use std::os::unix::fs::symlink;
        let scratch = Scratch::new();
        let outside = scratch.0.join("unrelated");
        fs::write(&outside, b"preserve these bytes").unwrap();
        let path = scratch.0.join("maintenance");
        let store = LocalStore::open(&scratch.0, &path, true, &mut || true)
            .unwrap()
            .unwrap();
        symlink(&outside, path.join(STATE_FILE)).unwrap();
        assert!(store.read(&mut || true).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"preserve these bytes");
        let alias = scratch.0.join("alias");
        symlink(&path, &alias).unwrap();
        assert!(LocalStore::open(&scratch.0, &alias, true, &mut || true).is_err());
    }
}
