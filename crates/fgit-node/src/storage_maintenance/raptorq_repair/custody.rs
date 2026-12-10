//! Complete, bounded inventory and descriptor-relative reads of repair symbols.
//!
//! Entries only locate candidates. The caller verifies their manifest, selected
//! authority membership, encoded scope and original commitments. Unreadable or
//! truncated custody must never become a successful empty repair walk.

#[cfg(unix)]
use std::fs::{File, Metadata};
use std::io;
#[cfg(unix)]
use std::io::Read;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
use fgit_crypto::sha256_digest;
#[cfg(unix)]
use fgit_raptorq::MicrosegmentRaptorProfile;
use fgit_types::SegmentManifestId;

use super::StorageMaintenanceRefusal;
#[cfg(unix)]
use super::parse_manifest_id_hex;

/// Complete inventory work bound, including unknown names. Symbol bodies are
/// loaded independently in bounded pages; this is not a target-payload budget.
#[cfg(unix)]
pub(super) const MAX_CUSTODY_ENTRIES: usize = 65_536;

/// Logical metadata allocation bound: allocated entry slots plus filename
/// capacities. Directory/kernel state and allocator overhead are not RSS claims.
#[cfg(unix)]
pub(super) const MAX_CUSTODY_METADATA_BYTES: usize = 16 * 1024 * 1024;

/// Maximum FGRQMS01 frame accepted by its decoder plus the custody checksum:
/// fixed header, 256-byte namespace, 72 bounded symbols and a 32-byte digest.
#[cfg(unix)]
pub(super) const MAX_PROTECTED_BUNDLE_BYTES: usize = 8
    + 2
    + 256
    + 8
    + 32
    + 32
    + 4
    + 2
    + MicrosegmentRaptorProfile::MAX_DECODE_SYMBOLS
        * (1 + 4 + 1 + 32 + 2 + MicrosegmentRaptorProfile::SYMBOL_BYTES as usize)
    + 32;

/// Compact descriptor metadata captured only after a complete bounded read.
/// It detects custody changes; the caller still verifies bytes cryptographically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BundleStamp {
    device: u64,
    inode: u64,
    length: u64,
    mode: u32,
    links: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[cfg(unix)]
impl BundleStamp {
    fn of(metadata: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            mode: metadata.mode(),
            links: metadata.nlink(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        }
    }
}

#[derive(Debug)]
pub(super) struct ProtectedInventory {
    #[cfg(unix)]
    directory: File,
    #[cfg(unix)]
    baseline: Metadata,
    #[cfg(unix)]
    directory_entries_fingerprint: [u8; 32],
    #[cfg(unix)]
    storage_root: PathBuf,
    #[cfg(unix)]
    path: PathBuf,
    entries: Vec<(SegmentManifestId, String)>,
    scanned_entries: usize,
    metadata_bytes: usize,
}

impl ProtectedInventory {
    #[cfg(unix)]
    pub(super) fn open(
        storage_root: &Path,
        path: &Path,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Self>, StorageMaintenanceRefusal> {
        Self::open_bounded(
            storage_root,
            path,
            MAX_CUSTODY_ENTRIES,
            MAX_CUSTODY_METADATA_BYTES,
            live,
        )
    }

    #[cfg(unix)]
    fn open_bounded(
        storage_root: &Path,
        path: &Path,
        maximum_entries: usize,
        maximum_metadata_bytes: usize,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Self>, StorageMaintenanceRefusal> {
        let Some(directory) = open_directory(storage_root, path, "open_raptorq_custody", live)?
        else {
            return Ok(None);
        };
        let baseline = directory
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_custody", error))?;
        let mut entries = Vec::new();
        let mut name_bytes = 0_usize;
        let directory_entries = rustix::fs::Dir::read_from(&directory)
            .map_err(|error| io_refusal("inventory_raptorq_bundles", error.into()))?;
        let mut scanned = 0_usize;
        let mut directory_entries_fingerprint = [0_u8; 32];
        for entry in directory_entries {
            check_live(live)?;
            let entry =
                entry.map_err(|error| io_refusal("inventory_raptorq_bundles", error.into()))?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if scanned == maximum_entries {
                return Err(io_refusal(
                    "inventory_raptorq_bundles",
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "repair custody exceeds the {maximum_entries}-entry inventory limit; no repair was attempted"
                        ),
                    ),
                ));
            }
            scanned += 1;
            mix_directory_entry(&mut directory_entries_fingerprint, entry.ino(), name);
            if name.ends_with(b".rq") {
                let name = std::str::from_utf8(name).map_err(|_| {
                    io_refusal(
                        "inventory_raptorq_bundles",
                        invalid("invalid repair bundle name"),
                    )
                })?;
                // Parse before allocating: an owned name is exactly 64 ASCII
                // hexadecimal digits plus `.rq`. Unknown names consume scan
                // work, but never grow retained metadata.
                let stem = name.strip_suffix(".rq").ok_or_else(|| {
                    io_refusal(
                        "inventory_raptorq_bundles",
                        invalid("invalid repair bundle suffix"),
                    )
                })?;
                let identity = parse_manifest_id_hex(stem)?;
                push_inventory_entry(
                    &mut entries,
                    &mut name_bytes,
                    identity,
                    name,
                    maximum_entries,
                    maximum_metadata_bytes,
                )?;
            }
        }
        // Enumeration order cannot select the first target or page boundary.
        // In-place sorting needs no second inventory-sized allocation. Detect
        // aliases across the complete inventory before any repair is attempted.
        entries.sort_unstable_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
        check_live(live)?;
        if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(fgit_repair::ScrubRefusal::DuplicateTarget.into());
        }
        let inventory = Self {
            directory,
            baseline,
            directory_entries_fingerprint,
            storage_root: storage_root.to_owned(),
            path: path.to_owned(),
            metadata_bytes: inventory_metadata_bytes(entries.capacity(), name_bytes)?,
            entries,
            scanned_entries: scanned,
        };
        inventory.verify_unchanged(live)?;
        Ok(Some(inventory))
    }

    #[cfg(not(unix))]
    pub(super) fn open(
        _storage_root: &Path,
        _path: &Path,
        _live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Self>, StorageMaintenanceRefusal> {
        Err(unsupported())
    }

    pub(super) fn entries(&self) -> &[(SegmentManifestId, String)] {
        &self.entries
    }

    pub(super) const fn scanned_entries(&self) -> usize {
        self.scanned_entries
    }

    pub(super) const fn metadata_bytes(&self) -> usize {
        self.metadata_bytes
    }

    pub(super) fn read_bundle(
        &self,
        name: &str,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<u8>, StorageMaintenanceRefusal> {
        self.read_bundle_stamped(name, live).map(|(bytes, _)| bytes)
    }

    #[cfg(unix)]
    fn require_selected_name(&self, name: &str) -> Result<(), StorageMaintenanceRefusal> {
        let stem = name.strip_suffix(".rq").ok_or_else(|| {
            io_refusal(
                "read_raptorq_bundle",
                invalid("invalid repair bundle suffix"),
            )
        })?;
        let identity = parse_manifest_id_hex(stem)?;
        let selected = self
            .entries
            .binary_search_by_key(&identity, |entry| entry.0);
        if !selected.is_ok_and(|index| self.entries[index].1 == name) {
            return Err(io_refusal(
                "read_raptorq_bundle",
                invalid("repair bundle is outside the selected inventory"),
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(super) fn read_bundle_stamped(
        &self,
        name: &str,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(Vec<u8>, BundleStamp), StorageMaintenanceRefusal> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags};
        use std::os::unix::fs::MetadataExt;

        check_live(live)?;
        self.require_selected_name(name)?;
        let mut file = File::from(
            rustix::fs::openat(
                &self.directory,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|error| io_refusal("read_raptorq_bundle", error.into()))?,
        );
        let before = file
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_bundle", error))?;
        if !before.is_file() || before.nlink() != 1 {
            return Err(io_refusal(
                "inspect_raptorq_bundle",
                invalid("repair bundle must be a private regular file"),
            ));
        }
        let maximum = u64::try_from(MAX_PROTECTED_BUNDLE_BYTES).expect("wire profile fits u64");
        if before.len() > maximum {
            return Err(io_refusal(
                "read_raptorq_bundle",
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "repair bundle has {} bytes; profile limit is {maximum}",
                        before.len()
                    ),
                ),
            ));
        }
        let length = usize::try_from(before.len()).expect("bounded wire length fits usize");
        let mut bytes = vec![0; length];
        for chunk in bytes.chunks_mut(4096) {
            check_live(live)?;
            file.read_exact(chunk)
                .map_err(|error| io_refusal("read_raptorq_bundle", error))?;
        }
        check_live(live)?;
        let mut extra = [0];
        if file
            .read(&mut extra)
            .map_err(|error| io_refusal("read_raptorq_bundle", error))?
            != 0
        {
            return Err(io_refusal(
                "read_raptorq_bundle",
                invalid("repair bundle grew during its bounded read"),
            ));
        }
        let after = file
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_bundle", error))?;
        let named = rustix::fs::statat(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| io_refusal("inspect_raptorq_bundle", error.into()))?;
        if !same_metadata(&before, &after)
            || !super::super::local_io::same_file_identity(&named, &after)
            || named.st_nlink != 1
            || FileType::from_raw_mode(named.st_mode) != FileType::RegularFile
        {
            return Err(io_refusal(
                "inspect_raptorq_bundle",
                invalid("repair bundle changed during its bounded read"),
            ));
        }
        check_live(live)?;
        Ok((bytes, BundleStamp::of(&after)))
    }

    #[cfg(not(unix))]
    pub(super) fn read_bundle_stamped(
        &self,
        _name: &str,
        _live: &mut impl FnMut() -> bool,
    ) -> Result<(Vec<u8>, BundleStamp), StorageMaintenanceRefusal> {
        Err(unsupported())
    }

    #[cfg(unix)]
    pub(super) fn verify_bundle_unchanged(
        &self,
        name: &str,
        expected: &BundleStamp,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags};
        use std::os::unix::fs::MetadataExt;

        check_live(live)?;
        self.require_selected_name(name)?;
        let file = File::from(
            rustix::fs::openat(
                &self.directory,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|error| io_refusal("inspect_raptorq_bundle", error.into()))?,
        );
        let before = file
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_bundle", error))?;
        check_live(live)?;
        let named = rustix::fs::statat(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| io_refusal("inspect_raptorq_bundle", error.into()))?;
        let after = file
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_bundle", error))?;
        if !after.is_file()
            || after.nlink() != 1
            || BundleStamp::of(&before) != *expected
            || !same_metadata(&before, &after)
            || !super::super::local_io::same_file_identity(&named, &after)
            || named.st_nlink != 1
            || FileType::from_raw_mode(named.st_mode) != FileType::RegularFile
        {
            return Err(io_refusal(
                "inspect_raptorq_bundle",
                invalid("repair bundle changed after preflight; retry the complete walk"),
            ));
        }
        check_live(live)
    }

    #[cfg(not(unix))]
    pub(super) fn verify_bundle_unchanged(
        &self,
        _name: &str,
        _expected: &BundleStamp,
        _live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        Err(unsupported())
    }

    #[cfg(unix)]
    pub(super) fn verify_unchanged(
        &self,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        use std::os::unix::fs::MetadataExt;

        check_live(live)?;
        let Some(named) = open_directory(
            &self.storage_root,
            &self.path,
            "inspect_raptorq_custody",
            live,
        )?
        else {
            return Err(io_refusal(
                "inspect_raptorq_custody",
                invalid("repair custody disappeared"),
            ));
        };
        let named_meta = named
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_custody", error))?;
        let after = self
            .directory
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_custody", error))?;
        if !same_metadata(&self.baseline, &after)
            || (after.dev(), after.ino()) != (named_meta.dev(), named_meta.ino())
        {
            return Err(io_refusal(
                "inspect_raptorq_custody",
                invalid("repair custody changed during inventory or read; retry the complete walk"),
            ));
        }
        // Filesystem coarse-tick timestamps (e.g. Linux jiffy / ZFS) can remain
        // identical across a rename+recreate within the same millisecond tick
        // while preserving entry count and `st_size`. Re-verify the exact
        // order-independent `(ino, name)` directory fingerprint against the
        // freshly opened descriptor.
        let directory_entries = rustix::fs::Dir::read_from(&named)
            .map_err(|error| io_refusal("inspect_raptorq_custody", error.into()))?;
        let mut scanned = 0_usize;
        let mut fingerprint = [0_u8; 32];
        for entry in directory_entries {
            check_live(live)?;
            let entry =
                entry.map_err(|error| io_refusal("inspect_raptorq_custody", error.into()))?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            scanned += 1;
            if scanned > self.scanned_entries {
                return Err(io_refusal(
                    "inspect_raptorq_custody",
                    invalid(
                        "repair custody changed during inventory or read; retry the complete walk",
                    ),
                ));
            }
            mix_directory_entry(&mut fingerprint, entry.ino(), name);
        }
        if scanned != self.scanned_entries || fingerprint != self.directory_entries_fingerprint {
            return Err(io_refusal(
                "inspect_raptorq_custody",
                invalid("repair custody changed during inventory or read; retry the complete walk"),
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    pub(super) fn verify_unchanged(
        &self,
        _live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        Err(unsupported())
    }
}

#[cfg(unix)]
fn inventory_metadata_bytes(
    capacity: usize,
    name_bytes: usize,
) -> Result<usize, StorageMaintenanceRefusal> {
    capacity
        .checked_mul(std::mem::size_of::<(SegmentManifestId, String)>())
        .and_then(|entry_bytes| entry_bytes.checked_add(name_bytes))
        .ok_or_else(metadata_limit)
}

#[cfg(unix)]
fn push_inventory_entry(
    entries: &mut Vec<(SegmentManifestId, String)>,
    name_bytes: &mut usize,
    identity: SegmentManifestId,
    name: &str,
    maximum_entries: usize,
    maximum_metadata_bytes: usize,
) -> Result<(), StorageMaintenanceRefusal> {
    let required_entries = entries.len().checked_add(1).ok_or_else(metadata_limit)?;
    let next_name_bytes = name_bytes
        .checked_add(name.len())
        .ok_or_else(metadata_limit)?;
    let available_entry_bytes = maximum_metadata_bytes
        .checked_sub(next_name_bytes)
        .ok_or_else(metadata_limit)?;
    let maximum_capacity = maximum_entries
        .min(available_entry_bytes / std::mem::size_of::<(SegmentManifestId, String)>());
    if required_entries > maximum_capacity || entries.capacity() > maximum_capacity {
        return Err(metadata_limit());
    }
    if required_entries > entries.capacity() {
        // Reserve geometrically, but charge capacity rather than length and
        // clamp before allocation. Vec::push must never select an unbudgeted
        // doubling on its own.
        let capacity = entries
            .capacity()
            .max(1)
            .saturating_mul(2)
            .max(required_entries)
            .min(maximum_capacity);
        entries
            .try_reserve_exact(capacity - entries.len())
            .map_err(|error| io_refusal("allocate_raptorq_inventory", io::Error::other(error)))?;
    }
    let mut owned_name = String::new();
    owned_name
        .try_reserve_exact(name.len())
        .map_err(|error| io_refusal("allocate_raptorq_inventory", io::Error::other(error)))?;
    owned_name.push_str(name);
    let next_name_bytes = name_bytes
        .checked_add(owned_name.capacity())
        .ok_or_else(metadata_limit)?;
    if inventory_metadata_bytes(entries.capacity(), next_name_bytes)? > maximum_metadata_bytes {
        return Err(metadata_limit());
    }
    entries.push((identity, owned_name));
    *name_bytes = next_name_bytes;
    Ok(())
}

#[cfg(unix)]
fn metadata_limit() -> StorageMaintenanceRefusal {
    io_refusal(
        "inventory_raptorq_bundles",
        invalid("repair custody exceeds its metadata byte budget; no repair was attempted"),
    )
}

#[cfg(unix)]
fn mix_directory_entry(fingerprint: &mut [u8; 32], ino: u64, name: &[u8]) {
    const PREFIX: &[u8] = b"fg-raptorq-custody-entry-v1\0";
    let ino_bytes = ino.to_le_bytes();
    let len_bytes = (name.len() as u64).to_le_bytes();
    let total = PREFIX.len() + ino_bytes.len() + len_bytes.len() + name.len();
    let digest = if total <= 192 {
        let mut stack = [0_u8; 192];
        let mut cursor = 0;
        stack[cursor..cursor + PREFIX.len()].copy_from_slice(PREFIX);
        cursor += PREFIX.len();
        stack[cursor..cursor + ino_bytes.len()].copy_from_slice(&ino_bytes);
        cursor += ino_bytes.len();
        stack[cursor..cursor + len_bytes.len()].copy_from_slice(&len_bytes);
        cursor += len_bytes.len();
        stack[cursor..cursor + name.len()].copy_from_slice(name);
        sha256_digest(&stack[..total])
    } else {
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(PREFIX);
        buf.extend_from_slice(&ino_bytes);
        buf.extend_from_slice(&len_bytes);
        buf.extend_from_slice(name);
        sha256_digest(&buf)
    };
    for (slot, byte) in fingerprint.iter_mut().zip(digest.iter()) {
        *slot ^= *byte;
    }
}

#[cfg(unix)]
fn same_metadata(before: &Metadata, after: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (
        before.dev(),
        before.ino(),
        before.len(),
        before.mode(),
        before.nlink(),
    ) == (
        after.dev(),
        after.ino(),
        after.len(),
        after.mode(),
        after.nlink(),
    ) && (
        before.mtime(),
        before.mtime_nsec(),
        before.ctime(),
        before.ctime_nsec(),
    ) == (
        after.mtime(),
        after.mtime_nsec(),
        after.ctime(),
        after.ctime_nsec(),
    )
}

#[cfg(unix)]
fn open_directory(
    storage_root: &Path,
    path: &Path,
    operation: &'static str,
    live: &mut impl FnMut() -> bool,
) -> Result<Option<File>, StorageMaintenanceRefusal> {
    let mut cancelled = false;
    let result = super::super::local_io::open_directory(storage_root, path, false, &mut || {
        let current = live();
        cancelled |= !current;
        current
    });
    if cancelled {
        return Err(StorageMaintenanceRefusal::Cancelled);
    }
    result.map_err(|error| io_refusal(operation, error))
}

fn io_refusal(operation: &'static str, error: io::Error) -> StorageMaintenanceRefusal {
    StorageMaintenanceRefusal::Io {
        operation,
        detail: error.to_string(),
    }
}

#[cfg(unix)]
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(unix)]
fn check_live(live: &mut impl FnMut() -> bool) -> Result<(), StorageMaintenanceRefusal> {
    if live() {
        Ok(())
    } else {
        Err(StorageMaintenanceRefusal::Cancelled)
    }
}

#[cfg(not(unix))]
fn unsupported() -> StorageMaintenanceRefusal {
    io_refusal(
        "open_raptorq_custody",
        io::Error::new(
            io::ErrorKind::Unsupported,
            "repair symbol custody requires the Unix local-store profile",
        ),
    )
}

#[cfg(all(test, unix))]
mod tests;
