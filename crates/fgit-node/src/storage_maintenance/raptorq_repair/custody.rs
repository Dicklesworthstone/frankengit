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
use fgit_raptorq::MicrosegmentRaptorProfile;
use fgit_types::SegmentManifestId;

use super::StorageMaintenanceRefusal;
#[cfg(unix)]
use super::parse_manifest_id_hex;

/// Count unknown names too, so unrelated files cannot cause an unbounded scan.
#[cfg(unix)]
pub(super) const MAX_CUSTODY_ENTRIES: usize = 4096;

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

#[derive(Debug)]
pub(super) struct ProtectedInventory {
    #[cfg(unix)]
    directory: File,
    #[cfg(unix)]
    baseline: Metadata,
    #[cfg(unix)]
    storage_root: PathBuf,
    #[cfg(unix)]
    path: PathBuf,
    entries: Vec<(SegmentManifestId, String)>,
}

impl ProtectedInventory {
    #[cfg(unix)]
    pub(super) fn open(
        storage_root: &Path,
        path: &Path,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Option<Self>, StorageMaintenanceRefusal> {
        let Some(directory) = open_directory(storage_root, path, "open_raptorq_custody", live)?
        else {
            return Ok(None);
        };
        let baseline = directory
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_custody", error))?;
        let mut names = Vec::new();
        let entries = rustix::fs::Dir::read_from(&directory)
            .map_err(|error| io_refusal("inventory_raptorq_bundles", error.into()))?;
        let mut scanned = 0_usize;
        for entry in entries {
            check_live(live)?;
            let entry =
                entry.map_err(|error| io_refusal("inventory_raptorq_bundles", error.into()))?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if scanned == MAX_CUSTODY_ENTRIES {
                return Err(io_refusal(
                    "inventory_raptorq_bundles",
                    invalid(
                        "repair custody exceeds the 4096-entry inventory limit; no repair was attempted",
                    ),
                ));
            }
            scanned += 1;
            if name.ends_with(b".rq") {
                let name = std::str::from_utf8(name).map_err(|_| {
                    io_refusal(
                        "inventory_raptorq_bundles",
                        invalid("invalid repair bundle name"),
                    )
                })?;
                names.push(name.to_owned());
            }
        }
        // Enumeration order cannot select the first target or page boundary.
        // Detect malformed names and aliases before any repair is attempted.
        names.sort();
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            check_live(live)?;
            let stem = name.strip_suffix(".rq").ok_or_else(|| {
                io_refusal(
                    "inventory_raptorq_bundles",
                    invalid("invalid repair bundle suffix"),
                )
            })?;
            entries.push((parse_manifest_id_hex(stem)?, name));
        }
        entries.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
        if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(fgit_repair::ScrubRefusal::DuplicateTarget.into());
        }
        let inventory = Self {
            directory,
            baseline,
            storage_root: storage_root.to_owned(),
            path: path.to_owned(),
            entries,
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

    #[cfg(unix)]
    pub(super) fn read_bundle(
        &self,
        name: &str,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<u8>, StorageMaintenanceRefusal> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags};
        use std::os::unix::fs::MetadataExt;

        check_live(live)?;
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
        Ok(bytes)
    }

    #[cfg(not(unix))]
    pub(super) fn read_bundle(
        &self,
        _name: &str,
        _live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<u8>, StorageMaintenanceRefusal> {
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
        let named = named
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_custody", error))?;
        let after = self
            .directory
            .metadata()
            .map_err(|error| io_refusal("inspect_raptorq_custody", error))?;
        if !same_metadata(&self.baseline, &after)
            || (after.dev(), after.ino()) != (named.dev(), named.ino())
        {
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
